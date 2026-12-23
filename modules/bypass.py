# -*- coding: utf-8 -*-
"""鉴权绕过对抗矩阵（解析差异）：只读 GET 探测「鉴权看规范路径、后端按变体路径处理」。

对匿名访问被拒绝（401/403 或业务码 / 业务错误壳拒绝）的受保护接口，构造常见解析差异变体：
末尾斜杠、.json 后缀、;.json 矩阵参数、双斜杠、/./ 段、首段大小写；
任一 2xx 且返回非空 JSON 业务数据，即判定为鉴权绕过（BYP-01）。

安全边界：
  - 只发 GET、不带请求体、不带 Cookie；
  - 自动跳过 scan.skip_path_regex 中的危险路径与登录/验证码等接口；
  - SPA 回退 HTML、404/错误壳、业务码 401/403 都不算命中。
命中只说明「匿名拿到了业务数据」，是否可进一步利用需结合数据敏感度人工确认。
"""
import re

from .base import BaseModule
from core.client import code, short
from core.defense import denial_kind
from core.findings import Finding

VARIANT_LABEL = {
    "trailing_slash": "末尾加 /",
    "dot_json": "追加 .json 后缀",
    "semicolon": "追加 ;.json（矩阵参数）",
    "double_slash": "路径前缀 //",
    "dot_segment": "插入 /./ 段",
    "case": "首段大小写变化",
}
VARIANT_DESC = {
    "trailing_slash": "路径 / → //",
    "dot_json": "Spring 后缀匹配历史行为",
    "semicolon": "矩阵参数 / 分号截断",
    "double_slash": "网关与后端归一化差异",
    "dot_segment": "路径遍历归一化差异",
    "case": "大小写敏感差异",
}
_SKIP_PATH_RE = re.compile(
    r"/(auth/(login|logout|register|refresh|reset)|captcha|send-sms|sms|upload)(/|$|\?)", re.I)


def _variant_path(name, path):
    p = path.rstrip("/") or "/"
    if name == "trailing_slash":
        return p + "/"
    if name == "dot_json":
        return p + ".json"
    if name == "semicolon":
        return p + ";.json"
    if name == "double_slash":
        return "//" + p.lstrip("/")
    if name == "dot_segment":
        return "/./" + p.lstrip("/")
    if name == "case":
        parts = p.split("/")
        if len(parts) > 1 and parts[1]:
            parts[1] = parts[1].lower() if parts[1].isupper() else parts[1].upper()
        return "/".join(parts)
    return p


def _is_reject(r):
    """规范路径匿名访问是否被明确拒绝：HTTP 401/403、业务码 401/403 或业务错误壳拒绝。"""
    st = int((r or {}).get("status") or 0)
    if st in (401, 403):
        return True
    if denial_kind(r):
        return True
    c = code(r or {})
    if isinstance(c, bool):
        return False
    if isinstance(c, str) and c.strip().lstrip("-").isdigit():
        c = int(c.strip())
    return c in (401, 403)


def _looks_like_data(r):
    """变体是否真的返回了业务数据：2xx + 非 HTML + JSON 且非错误壳/非空 data。"""
    r = r or {}
    st = int(r.get("status") or 0)
    if not (200 <= st < 300):
        return False
    txt = (r.get("text") or "")[:4000]
    low = txt.lstrip()[:500].lower()
    if low.startswith("<!doctype") or low.startswith("<html") or 'type="password"' in low:
        return False
    j = r.get("json")
    if j is None:
        return False
    if isinstance(j, dict):
        c = j.get("code")
        if isinstance(c, bool):
            c = None
        if isinstance(c, str) and c.strip().lstrip("-").isdigit():
            c = int(c.strip())
        if c is not None and c not in (0, 200):
            return False
        if j.get("success") is False or j.get("error"):
            return False
        d = j.get("data")
        if isinstance(d, (dict, list, str)):
            return bool(d)
        if isinstance(d, (int, float)) and not isinstance(d, bool):
            return True
        if c is None:
            # 无 code/data 包装的 REST JSON：非空对象即视为业务数据
            return bool(j)
        return False
    if isinstance(j, list):
        return bool(j)
    return False


class BypassModule(BaseModule):
    name = "bypass"

    def run(self):
        if not self.cfg.get("bypass.enabled", True):
            self.log("已在配置中关闭")
            return
        if "bypass" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        paths = self._pick_paths()
        raw_v = self.cfg.get("bypass.variants") or list(VARIANT_LABEL)
        vnames = [v for v in raw_v if v in VARIANT_LABEL]
        vnames = [v for v in VARIANT_LABEL if v in vnames] or list(VARIANT_LABEL)
        self.log("绕过对抗矩阵：候选路径 %d 条 × 变体 %d 种（只读 GET）" % (len(paths), len(vnames)))
        stats = {v: {"label": VARIANT_LABEL[v], "desc": VARIANT_DESC[v],
                     "tested": 0, "hit": 0, "rejected": 0} for v in vnames}
        checked, protected, bypasses = [], [], []
        for path in paths:
            if self.c.circuit_open:
                break
            base, sep, qs = str(path).partition("?")
            canon = self.c.req("GET", path, token=None, no_cookie=True, retry_auth=False)
            item = {"path": path, "canonical_status": canon.get("status"),
                    "canonical_code": code(canon), "protected": False, "variants": []}
            if not _is_reject(canon):
                checked.append(item)
                continue
            item["protected"] = True
            protected.append(path)
            for v in vnames:
                if self.c.circuit_open:
                    break
                vp = _variant_path(v, base) + (("?" + qs) if sep else "")
                r = self.c.req("GET", vp, token=None, no_cookie=True, retry_auth=False)
                hit = _looks_like_data(r)
                st = stats[v]
                st["tested"] += 1
                st["hit" if hit else "rejected"] += 1
                item["variants"].append({"variant": v, "path": vp,
                                         "status": r.get("status"), "code": code(r),
                                         "hit": hit})
                if hit:
                    bypasses.append({
                        "path": path, "variant": v, "variant_path": vp,
                        "canonical_status": canon.get("status"), "canonical_code": code(canon),
                        "variant_status": r.get("status"), "variant_code": code(r),
                        "variant_short": short(msg_of(r), 60),
                    })
            checked.append(item)
        self.R["bypass"] = {
            "checked": checked,
            "protected_paths": len(protected),
            "variants_tested": sum(s["tested"] for s in stats.values()),
            "variant_stats": stats,
            "bypasses": bypasses,
            "note": ("先确认规范路径匿名态被拒（HTTP 401/403 或业务码 401/403），"
                     "再比对同一接口的路径变体；命中要求 2xx 且返回非空 JSON 业务数据，"
                     "HTML/SPA 回退页与错误壳不算。只发 GET，不带 body 与 Cookie。"),
        }
        self.save()

        if not protected:
            self.skip_capability(
                "绕过对抗矩阵（路径变体绕过）",
                "候选路径中未找到匿名态被拒（401/403）的受保护接口，无法验证路径解析差异")
            return
        if bypasses:
            ev = "| 规范接口（匿名被拒） | 变体 | 变体路径 | 变体响应 |\n|---|---|---|---|\n"
            ev += "\n".join("| `%s`（%s/%s） | %s | `%s` | HTTP %s / code=%s / %s |" % (
                short(b["path"], 42), b["canonical_status"], b["canonical_code"],
                VARIANT_LABEL.get(b["variant"], b["variant"]), short(b["variant_path"], 52),
                b["variant_status"], b["variant_code"], short(b["variant_short"], 30))
                for b in bypasses[:20])
            self.F.add(Finding(
                "BYP-01", "鉴权绕过：路径变体绕过鉴权（%d 处）" % len(bypasses), "高危",
                "同一受保护接口在规范路径下匿名访问被拒绝，但使用路径解析差异变体"
                "（%s 等）后返回了 2xx 业务数据。说明鉴权/网关按规范路径匹配，"
                "而路由器或框架按变体路径放行，攻击者可跳过登录直接读取业务接口。"
                % "、".join(sorted({VARIANT_LABEL.get(b["variant"], b["variant"]) for b in bypasses})),
                ev,
                "匿名攻击者无需账号即可绕过鉴权读取（甚至写入）受保护业务数据，"
                "并可进一步用于越权访问与敏感信息批量导出。",
                "1. 在鉴权拦截器之前统一归一化请求路径（去除 ;矩阵参数、多余斜杠、/./ 段、"
                "后缀与大小写差异），并拒绝无法归一化的路径。\n"
                "2. 关闭框架的后缀匹配（Spring Boot 3 默认已关闭；旧版检查 "
                "useSuffixPatternMatch=false / 禁止 .json 映射绕过）。\n"
                "3. 网关与后端使用同一份路径白名单，鉴权以「归一化后的路径 + 方法」为准。\n"
                "4. 为受保护接口补回归用例：同一接口的变体路径必须返回与规范路径一致的拒绝响应。",
                comparison="路径解析差异绕过是「配置了鉴权却仍可匿名访问」的常见根因，"
                           "单点接口探测与 Nuclei 模板都很难发现；本矩阵通过差分响应确认。",
                category="鉴权", target=self.c.base,
                confidence="confirmed", evidence_type="status", owasp="API5",
                affected=[{"method": "GET", "path": b["variant_path"], "status": b["variant_status"],
                           "detail": "规范路径匿名返回 %s(code=%s)，变体 %s 返回 %s(code=%s)" % (
                               b["canonical_status"], b["canonical_code"],
                               VARIANT_LABEL.get(b["variant"], b["variant"]),
                               b["variant_status"], b["variant_code"])}
                          for b in bypasses]))
        else:
            self.safe("S-19", "鉴权路径变体绕过",
                      "%d 个受保护接口 × %d 个路径变体探测，未发现解析差异绕过"
                      % (len(protected), len(vnames)))

    def _pick_paths(self):
        cfg = self.cfg
        raw = list(cfg.get("bypass.paths") or [])
        # 优先用 api_probe 已判定为「被鉴权拦截（gated）」的路径：命中率最高、请求最省
        for x in self.R.get("api_probe") or []:
            if (x.get("verdict") == "gated" or x.get("anon_denied")
                    or x.get("anon_status") in (401, 403)):
                raw.append(x.get("path") or x.get("req_path"))
        raw += list(cfg.get("idor.resource_paths") or [])
        raw += list(cfg.get("method_auth.probe_paths") or [])
        raw += list(self.R.get("discovered_paths") or [])
        pool = []
        for p in raw:
            if not p:
                continue
            up = self.upath(str(p))
            if not up or up in pool:
                continue
            if self.is_destructive(up) or _SKIP_PATH_RE.search(up):
                continue
            pool.append(up)
        sample = int(cfg.get("bypass.sample") or 6)
        return pool[:sample] if sample > 0 else pool


def msg_of(r):
    j = (r or {}).get("json")
    if isinstance(j, dict):
        for k in ("msg", "message", "detail", "error"):
            if j.get(k):
                return str(j.get(k))
    return ""
