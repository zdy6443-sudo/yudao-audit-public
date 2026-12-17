# -*- coding: utf-8 -*-
"""双账号交叉越权（水平越权 / IDOR）：用两个真实企业账号互相读取对方资源。

与 idor.py 的分工
----------------
idor.py 靠芋道的注册接口自动造两个探针账号，generic 平台（本目标）用不了；
本模块直接用客户提供的两个【不同企业】的真实账号，所以不需要新建任何数据。

判定思路
--------
1. 两个账号分别登录，取到 userId / enterpriseId，确认确实属于不同企业；
2. 用 B 的 token 拉取它看得到的列表接口，收集 B 名下的真实资源 ID；
3. 拿 B 的 ID，用 A 的 token 去请求详情接口：
   - 返回成功且数据非空 → A 读到了别人的资源；
   - 若返回记录里的 enterpriseId/companyId 等于 B 的企业 → 证据确凿（不是"公共数据"）。
4. 反向再跑一遍（B 读 A 的），双向确认。

全程只读 GET，不做任何写操作。
"""
import re

from .base import BaseModule
from core.cases import load_cases
from core.client import code, msg, data, short
from core.findings import Finding

ID_KEY_HINTS = ("id", "deviceId", "orderId", "billId", "assetId", "customerId",
                "userId", "enterpriseId", "companyId")
OWNER_KEYS = ("enterpriseId", "companyId", "tenantId", "orgId")


class CrossAccountModule(BaseModule):
    name = "cross_account"

    # ---------- 入口 ----------
    def run(self):
        if not self.cfg.get("cross_account.enabled", True):
            self.log("已在配置中关闭")
            return
        if "cross_account" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return

        a = self._login(self.cfg.get("target.username"), self.cfg.get("target.password"), "A")
        b = self._login(self.cfg.get("target.username2"), self.cfg.get("target.password2"), "B")
        if not a or not b:
            self.R["cross_account"] = {"skipped": True, "reason": "两个账号登录失败，缺少账号 B?"}
            self.save()
            self.log("跳过：账号 A/B 未全部登录成功")
            return

        who = self.cfg.get("cross_account.whoami_path") or ""
        for acct in (a, b):
            acct["identity"] = self._whoami(acct["token"], who)
        self.log("A: user=%s enterprise=%s | B: user=%s enterprise=%s" % (
            a["identity"].get("userId"), a["identity"].get("enterpriseId"),
            b["identity"].get("userId"), b["identity"].get("enterpriseId")))
        if a["identity"].get("enterpriseId") == b["identity"].get("enterpriseId"):
            self.log("注意：两个账号属于同一企业，水平越权结论将不可用")
            self.R["cross_account"] = {"skipped": True, "reason": "两个账号同企业，无法验证跨企业越权"}
            self.save()
            return

        cases, _ = load_cases(self.cfg)
        list_cases, detail_cases = self._pick_cases(cases)
        self.log("候选：列表接口 %d 条，详情接口 %d 条" % (len(list_cases), len(detail_cases)))

        b_ids = self._harvest(b, list_cases)
        a_ids = self._harvest(a, list_cases)
        self.log("采到 B 的 ID %d 个，A 的 ID %d 个" % (len(b_ids), len(a_ids)))

        rows = []
        rows += self._cross(a, b, detail_cases, b_ids)     # A 读 B
        rows += self._cross(b, a, detail_cases, a_ids)     # B 读 A

        self.R["cross_account"] = {
            "accounts": {"A": {"user": self.cfg.get("target.username"), **a["identity"]},
                         "B": {"user": self.cfg.get("target.username2"), **b["identity"]}},
            "harvested": {"B": len(b_ids), "A": len(a_ids)},
            "tested": len(rows), "cross_read": rows}
        self.save()
        self._analyze(rows)

    # ---------- 登录 / 身份 ----------
    def _login(self, username, password, tag):
        if not username or not password:
            return None
        body = self.c.login_body(username, password)
        r = self.c.req("POST", self.cfg.get("target.login_path"), body=body, token=None)
        j = r.get("json") or {}
        tok = self.c._extract_token(j)
        if not tok:
            self.log("  %s 登录失败：code=%s %s" % (tag, code(r), short(msg(r), 60)))
            return None
        self.log("  %s 登录成功" % tag)
        return {"tag": tag, "token": tok}

    def _whoami(self, tok, path):
        if not path:
            return {}
        r = self.c.req("GET", path, token=tok)
        d = data(r) or {}
        if not isinstance(d, dict):
            return {}
        return {k: d.get(k) for k in ("userId", "id", "enterpriseId", "companyId",
                                      "userType", "name") if k in d}

    # ---------- 选接口 ----------
    def _pick_cases(self, cases):
        limit_list = int(self.cfg.get("cross_account.list_sample") or 12)
        limit_detail = int(self.cfg.get("cross_account.detail_sample") or 20)
        lists, details = [], []
        for c in cases or []:
            if str(c.get("method", "")).upper() != "GET":
                continue
            p = c.get("path") or ""
            if self.is_destructive(p):
                continue
            params = c.get("params") or []
            names = {str(x.get("name") or "").lower() for x in params}
            req = [x for x in params if x.get("required") and x.get("in") == "query"]
            if names & {"pageno", "pagesize", "pageindex", "current"}:
                # 列表接口：只用分页参数，避免带必填业务条件
                if len(req) <= 1:
                    lists.append(p)
            elif len(req) == 1 and str(req[0].get("name") or "").lower().endswith("id"):
                details.append((p, str(req[0].get("name"))))
        # 列表接口优先取"设备/订单/账单/资产"这类业务列表
        def score(p):
            s = 0
            for kw in ("/page", "/list", "device", "order", "bill", "asset"):
                if kw in p:
                    s += 1
            return -s
        lists = sorted(dict.fromkeys(lists), key=score)[:limit_list]
        details = list({(p, k) for p, k in details})
        details = sorted(details, key=lambda x: score(x[0]))[:limit_detail]
        return lists, details

    # ---------- 采集 ID ----------
    def _harvest(self, acct, list_paths):
        found = []
        for p in list_paths:
            u = self.upath(p) + ("&" if "?" in self.upath(p) else "?") + "pageNo=1&pageSize=10"
            r = self.c.req("GET", u, token=acct["token"])
            if not self._ok(r):
                continue
            for key, val in self._collect_ids(data(r)):
                found.append({"key": key, "id": val, "from": p, "owner": acct["tag"]})
                if len(found) >= 40:
                    return found
        return found

    @staticmethod
    def _collect_ids(node, depth=0):
        out = []
        if depth > 4:
            return out
        if isinstance(node, list):
            for it in node[:5]:
                out += CrossAccountModule._collect_ids(it, depth + 1)
        elif isinstance(node, dict):
            for k, v in node.items():
                if k in ID_KEY_HINTS or k.lower().endswith("id"):
                    if isinstance(v, (int, str)) and str(v).strip() and str(v) not in ("0", "None"):
                        out.append((k, v))
                elif isinstance(v, (dict, list)):
                    out += CrossAccountModule._collect_ids(v, depth + 1)
        return out

    # ---------- 交叉读取 ----------
    def _cross(self, reader, owner, detail_cases, owner_ids):
        rows = []
        reader_ent = reader["identity"].get("enterpriseId")
        for path, pname in detail_cases:
            if self.c.circuit_open:
                break
            cand = [x for x in owner_ids if x["key"].lower() == pname.lower()]
            if not cand:
                cand = owner_ids[:2]          # 语义对不上时，用对方的业务 ID 兜底试
            if not cand:
                continue
            for item in cand[:2]:
                uu = self.upath(path)
                u = uu + ("&" if "?" in uu else "?") + "%s=%s" % (pname, item["id"])
                r = self.c.req("GET", u, token=reader["token"])
                d = data(r)
                owner_ent = None
                if isinstance(d, dict):
                    for k in OWNER_KEYS:
                        if d.get(k) is not None:
                            owner_ent = d.get(k)
                            break
                leaked = self._ok(r) and d not in (None, "", {}, [])
                rows.append({
                    "reader": reader["tag"], "owner": owner["tag"],
                    "path": path, "param": pname, "tested_id": item["id"],
                    "from": item.get("from"), "code": code(r), "status": r["status"],
                    "granted": leaked,
                    "data_owner": owner_ent,
                    "cross_owner": bool(leaked and owner_ent is not None
                                        and str(owner_ent) != str(reader_ent)),
                    "msg": short(msg(r), 40),
                })
        return rows

    # ---------- 判定 ----------
    @staticmethod
    def _ok(r):
        if r.get("status") != 200:
            return False
        j = r.get("json") or {}
        if not isinstance(j, dict):
            return False
        c = j.get("code")
        if c is not None:
            return c in (0, 200, "0", "200") or (isinstance(c, int) and 200 <= c < 300)
        return j.get("success") is not False

    def _analyze(self, rows):
        grants = [x for x in rows if x["granted"]]
        cross = [x for x in grants if x["cross_owner"]]
        self.log("  交叉读取成功 %d 条，其中属主确认为对方企业的 %d 条" % (len(grants), len(cross)))
        if not grants:
            self.safe("S-15", "双账号水平越权",
                      "A/B 互相访问对方资源 ID，%d 次尝试均被拒绝" % len(rows))
            return
        ev = "| 读取方 | 接口 | 参数 | 被测ID | 业务码 | 返回属主企业 | 判定 |\n|---|---|---|---|---|---|---|\n"
        for x in (cross or grants)[:20]:
            ev += "| %s | `%s` | %s | %s | %s | %s | %s |\n" % (
                x["reader"], short(x["path"], 42), x["param"], x["tested_id"], x["code"],
                x["data_owner"] if x["data_owner"] is not None else "-",
                "越权读到对方企业数据" if x["cross_owner"] else "读到数据（属主未标注，需人工确认）")
        self.F.add(Finding(
            "IDOR-01",
            "企业账号可越权读取其他企业数据（%d 处）" % (len(cross) or len(grants)),
            "严重" if cross else "高危",
            "用 A 企业的账号携带 B 企业资源 ID 请求详情接口，接口返回成功且带数据%s。" % (
                "，返回记录中的企业标识确认为 B 企业" if cross else "，但响应未回显属主字段，需人工确认"),
            ev,
            "任意一个企业账号即可按 ID 遍历读取其他企业的设备、订单、账单等业务数据，"
            "构成跨企业数据泄露；ID 越小越容易命中，攻击成本极低。",
            "1. 详情接口必须校验资源归属（SQL 里带 enterprise_id = 当前登录企业），只靠登录态不够。\n"
            "2. 资源 ID 改为不可枚举（雪花/UUID），并对同一账号的 ID 遍历做频次管控。\n"
            "3. 用 MyBatis 拦截器或数据权限注解自动注入企业过滤条件，避免逐个接口漏写。",
            comparison="本项目第一阶段已证实上传文件接口可匿名遍历，此处进一步证实登录后跨企业可读。",
            category="越权", target=self.c.base))
