# -*- coding: utf-8 -*-
"""基线推导与持久化。

核心思路：不预设任何平台的文案，而是从"这个目标自己的响应"里学习基线。

三条基线：
  spa       —— 首页正文。任何与它逐字相同的响应都是 nginx try_files 回退，路径不存在。
  notfound  —— 请求一个必然不存在的随机路径得到的响应，用于识别"应用层的 404"。
  gate      —— 拒绝基线。即"未登录时被拦下"长什么样。

gate 的推导方式是本模块的关键，且与平台无关，有两条路：

  A. 有可用登录态时（首选，证据强）：
     只看"登录后响应与匿名响应不同"的那些接口 —— 这类接口说明鉴权确实参与了判定。
     在这个子集里，匿名态出现最多的那种响应，就是拒绝响应。
     （逻辑：绝大多数接口都是受保护的，所以拒绝响应的出现频次一定最高。）

  B. 无登录态时（退化路径）：
     只看"不含业务载荷"的响应（json 里 data 为空 / html / 空响应），
     取其中最大的簇，且必须同时满足最小条数与占比，避免把业务数据误当拒绝基线。

为什么不直接把 401 当拒绝基线：真实平台有大量"HTTP 200 + 业务码"的鉴权实现，
也有反过来的"HTTP 404 + 未登录 JSON"，按状态码会全判错。
"""
import json
import os
import time
from collections import Counter

from core import normalize as nz


def valid(fp):
    """指纹是否来自一次真实响应（避开 token 缺失 / 熔断 / 连接失败）。"""
    return bool(fp) and fp.get("st") not in (0, None) and fp.get("kind") != "error"


def cluster(fps):
    """按结构键聚类，返回 [(代表指纹, 条数), ...] 按条数降序。"""
    groups = {}
    for fp in fps:
        groups.setdefault(nz.skeleton_key(fp), []).append(fp)
    out = []
    for _, items in groups.items():
        out.append((items[0], len(items)))
    out.sort(key=lambda x: -x[1])
    return out


class Baseline:
    def __init__(self, name="target"):
        self.name = name
        self.spa = None
        self.notfound = None
        self.gate = None
        self.source = ""
        self.sample = 0
        self.built_at = ""

    # ---------- 序列化 ----------
    def to_dict(self):
        return {"name": self.name, "spa": nz.to_json_safe(self.spa),
                "notfound": nz.to_json_safe(self.notfound),
                "gate": nz.to_json_safe(self.gate),
                "source": self.source, "sample": self.sample, "built_at": self.built_at}

    @classmethod
    def from_dict(cls, d):
        b = cls((d or {}).get("name") or "target")
        b.spa = (d or {}).get("spa")
        b.notfound = (d or {}).get("notfound")
        b.gate = (d or {}).get("gate")
        b.source = (d or {}).get("source") or ""
        b.sample = (d or {}).get("sample") or 0
        b.built_at = (d or {}).get("built_at") or ""
        return b

    def save(self, path):
        d = os.path.dirname(os.path.abspath(path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=1)

    @classmethod
    def load(cls, path):
        if not path or not os.path.exists(path):
            return None
        try:
            return cls.from_dict(json.load(open(path, encoding="utf-8")))
        except Exception:
            return None

    # ---------- 锚点 ----------
    def learn_anchors(self, client, cfg, log=None):
        """采集 spa 与 notfound 两个锚点。"""
        r = client.req("GET", "/", token=None, retry_auth=False)
        if valid(nz.fingerprint(r)):
            self.spa = nz.fingerprint(r)
        token = "".join([cfg.get("scan.probe_prefix") or "probe",
                         str(int(time.time()))[-6:]])
        path = "/%s_not_exist_%s" % (cfg.get("scan.probe_prefix") or "probe", token)
        r2 = client.req("GET", path, token=None, retry_auth=False)
        fp2 = nz.fingerprint(r2)
        if valid(fp2) or fp2.get("st") not in (0, None):
            self.notfound = fp2
        if log:
            log("  锚点: spa=%s | notfound=%s" % (nz.describe(self.spa, 34),
                                                 nz.describe(self.notfound, 34)))
        return self

    # ---------- gate 推导 ----------
    def learn_gate(self, rows, cfg, has_login=False, log=None):
        """从探测结果推导拒绝基线。

        rows 元素至少含 anon_fp；有登录态时还需 admin_fp。
        """
        min_cluster = int(cfg.get("baseline.min_cluster") or 3)
        min_ratio = float(cfg.get("baseline.min_ratio") or 0.05)

        anon_all = [r["anon_fp"] for r in rows
                    if valid(r.get("anon_fp")) and r["anon_fp"].get("kind") != "html"]

        # A 路：登录态与匿名态表现不同的接口里取多数派
        if has_login:
            diff = [r["anon_fp"] for r in rows
                    if valid(r.get("anon_fp")) and valid(r.get("admin_fp"))
                    and r["anon_fp"].get("kind") != "html"
                    and not nz.same(r["anon_fp"], r["admin_fp"])]
            picked = self._pick(diff, min_cluster, min_ratio, prefer_no_payload=True)
            if picked:
                self.gate, cnt = picked
                self.source = "auth-diff(%d/%d)" % (cnt, len(diff))
                self.sample = len(diff)
                if log:
                    log("  拒绝基线: %s ← 登录/匿名表现不同的 %d 条接口里占 %d 条"
                        % (nz.describe(self.gate, 46), len(diff), cnt))
                return self

        # B 路：无登录态，退化为"不含业务载荷"的最大簇
        no_payload = [fp for fp in anon_all if not fp.get("payload")]
        picked = self._pick(no_payload, min_cluster, min_ratio, prefer_no_payload=False)
        if picked:
            self.gate, cnt = picked
            self.source = "majority-nopayload(%d/%d)" % (cnt, len(anon_all))
            self.sample = len(anon_all)
            if log:
                log("  拒绝基线: %s ← %d 条无载荷响应里占 %d 条"
                    % (nz.describe(self.gate, 46), len(anon_all), cnt))
            return self

        self.source = "none"
        if log:
            log("  未能推导拒绝基线（样本不足），判定将退化为按载荷与规则")
        return self

    def _pick(self, fps, min_cluster, min_ratio, prefer_no_payload=True):
        fps = [fp for fp in fps if valid(fp)]
        if len(fps) < min_cluster:
            return None
        cl = cluster(fps)
        if prefer_no_payload:
            cl = [(fp, c) for fp, c in cl if not fp.get("payload")] or cl
        top, cnt = cl[0]
        if cnt < min_cluster:
            return None
        if len(fps) >= 10 and cnt / float(len(fps)) < min_ratio:
            return None
        return top, cnt

    def save_path(self, cfg):
        return cfg.abspath(cfg.get("baseline.file") or "data/baseline.json")

    def summary(self):
        return {"gate": nz.describe(self.gate), "spa": nz.describe(self.spa, 40),
                "notfound": nz.describe(self.notfound, 40),
                "source": self.source, "sample": self.sample, "built_at": self.built_at}
