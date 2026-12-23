# -*- coding: utf-8 -*-
"""防守验证矩阵（以攻代防）。

把攻击/探测类模块经客户端发出的每次请求，按目标返回的"防守动作"归类并汇总，
回答一个与漏洞列表互补的问题：防线对攻击请求有没有反应、反应得对不对。

归类原则（全部基于可观测的状态码与响应形态，不做语义猜测）：
  - 明确拦截：401 未认证 / 403 权限拒绝 / 429 限流 / 被重定向到登录页；
  - 业务码拒绝：HTTP 200 但 JSON 业务码为 401/403/429（国内平台常见包装），
    或自定义错误壳内明确给出「未登录 / NO_LOGIN / 无权限 / Forbidden」等业务拒绝语义；
  - 未暴露：404；
  - 请求被拒：400/405/415 等参数或方法级拒绝；
  - 放行：2xx 且非错误包装 —— 只说明请求到达业务，不等于漏洞（是否漏洞以 findings 为准）；
  - 服务端异常：5xx（可能是拦截器异常或被打挂，必须人工复核）；
  - 未送达：status=0（网络/代理/熔断），绝不算作防守生效。

同时区分「匿名请求」与「登录态探测」：
  - 匿名拦截率才是攻击者无凭据时的真实防守强度；
  - 登录态请求放行 2xx 是正常业务通过认证，不代表防守失效（如用无效 ID 做的无害探针）。
只统计 DEFENSE_MODULES 中的攻击/探测类模块；登录、健康检查等内部请求不计入。
"""

# 这些模块的请求本身就是在"扮演攻击者"（匿名探测、越权、注入、暴力破解、绕过等）。
# web_basics / api_discovery / swagger_cases 等属于信息收集与正常基线，不计入。
DEFENSE_MODULES = (
    "auth", "api_probe", "method_auth", "bypass", "idor", "cross_account",
    "param_fuzz", "session_security", "storage", "attack_path",
)
_DEFENSE_SET = set(DEFENSE_MODULES)

OUTCOMES = (
    ("unauth", "未认证拒绝 401"),
    ("forbidden", "权限拒绝 403"),
    ("rate", "限流 429"),
    ("login_redirect", "跳转登录页"),
    ("not_found", "未暴露 404"),
    ("rejected", "参数/方法被拒"),
    ("server_error", "服务端异常 5xx"),
    ("passed", "放行 2xx"),
    ("no_response", "未送达"),
    ("redirect", "其他重定向"),
    ("other", "其他"),
)
OUTCOME_KEYS = tuple(k for k, _ in OUTCOMES)
OUTCOME_LABEL = dict(OUTCOMES)
BLOCKED_KEYS = ("unauth", "forbidden", "rate", "login_redirect")

_LOGIN_WORDS = ("login", "signin", "sign-in", "sign_in", "passport", "sso",
                "cas/login", "auth/login", "authorize")
_AUTH_WORDS = ("未登录", "请登录", "请先登录", "需要登录", "登录失效", "登录超时",
               "no_login", "not_login", "not logged in", "unauthorized",
               "authentication required", "login required")
_FORBID_WORDS = ("无权限", "没有权限", "没有该操作权限", "权限不足", "拒绝访问",
                 "forbidden", "permission denied", "access denied")


def _biz_code(j):
    if not isinstance(j, dict):
        return None
    c = j.get("code")
    if isinstance(c, bool):
        return None
    if isinstance(c, int):
        return c
    if isinstance(c, str) and c.strip().lstrip("-").isdigit():
        return int(c.strip())
    return None


def _looks_login_page(r):
    txt = (r.get("text") or "")[:4000].lower()
    if 'type="password"' in txt or "type='password'" in txt:
        return True
    st = int(r.get("status") or 0)
    if st in (301, 302, 303, 307, 308):
        loc = ""
        for k, v in (r.get("headers") or {}).items():
            if str(k).lower() == "location":
                loc = str(v).lower()
                break
        if any(w in loc for w in _LOGIN_WORDS):
            return True
    final = str(r.get("url_final") or "").lower()
    if r.get("redirected") and any(w in final for w in _LOGIN_WORDS):
        return True
    return False


def denial_kind(r):
    """识别 HTTP 200 业务壳内的未认证 / 权限拒绝。

    部分平台（如 Springfox/Spring Boot 二开）用自定义业务码表达未登录，
    例如 {"code":-4,"resultCode":"NO_LOGIN","message":"您未登录","success":false}，
    并不返回 401/403。只检查明确的错误壳字段，避免把业务数据误判为拦截。
    返回 "unauth" / "forbidden" / None。
    """
    j = (r or {}).get("json")
    if not isinstance(j, dict):
        return None
    c = _biz_code(j)
    rc = str(j.get("resultCode") or j.get("errorCode") or j.get("status") or "").lower()
    err_shell = ((c is not None and c not in (0, 200))
                 or j.get("success") is False
                 or bool(j.get("error"))
                 or any(w in rc for w in ("no_login", "not_login", "unauth", "forbidden", "login")))
    if not err_shell:
        return None
    blob = " ".join(str(j.get(k) or "") for k in (
        "message", "msg", "resultCode", "errorCode", "error", "errmsg", "detail"
    )).lower()
    if any(w in blob for w in _AUTH_WORDS):
        return "unauth"
    if any(w in blob for w in _FORBID_WORDS):
        return "forbidden"
    return None


def outcome_of(r):
    """把一次响应归为一种防守动作。"""
    r = r or {}
    st = int(r.get("status") or 0)
    if st == 0:
        return "no_response"
    if st == 401:
        return "unauth"
    if st == 403:
        return "forbidden"
    if st == 429:
        return "rate"
    if st == 404:
        return "not_found"
    if st in (301, 302, 303, 307, 308):
        return "login_redirect" if _looks_login_page(r) else "redirect"
    if 400 <= st < 500:
        return "rejected"
    if st >= 500:
        return "server_error"
    if 200 <= st < 300:
        if _looks_login_page(r):
            return "login_redirect"
        c = _biz_code(r.get("json"))
        if c == 401:
            return "unauth"
        if c == 403:
            return "forbidden"
        if c == 429:
            return "rate"
        dk = denial_kind(r)
        if dk:
            return dk
        return "passed"
    return "other"


def _sorted_modules(mods):
    order = {m: i for i, m in enumerate(DEFENSE_MODULES)}
    return sorted(set(mods), key=lambda m: (order.get(m, 99), m))


def _pct(n, d):
    return round(n * 100.0 / d, 1) if d else 0.0


def build(defense_log, uncovered_modules=None):
    """汇总防守验证矩阵。

    defense_log: [{module, method, path, status, outcome, authed}]
    """
    rows_in = [e for e in (defense_log or []) if e.get("module") in _DEFENSE_SET]
    mods = _sorted_modules(e.get("module") for e in rows_in)
    modules = []
    totals = {k: 0 for k in OUTCOME_KEYS}
    anon_totals = {k: 0 for k in OUTCOME_KEYS}
    total_attempts = total_anon = 0
    for m in mods:
        entries = [e for e in rows_in if e.get("module") == m]
        cnt = {k: 0 for k in OUTCOME_KEYS}
        acnt = {k: 0 for k in OUTCOME_KEYS}
        anon_n = 0
        passed_paths, err_paths = [], []
        for e in entries:
            oc = e.get("outcome") or "other"
            if oc not in cnt:
                oc = "other"
            cnt[oc] += 1
            totals[oc] += 1
            if not e.get("authed"):
                anon_n += 1
                acnt[oc] += 1
                anon_totals[oc] += 1
            if oc == "passed":
                p = str(e.get("path") or "")
                if p and p not in passed_paths:
                    passed_paths.append(p)
            if oc == "server_error":
                p = str(e.get("path") or "")
                if p and p not in err_paths:
                    err_paths.append(p)
        attempts = len(entries)
        total_attempts += attempts
        total_anon += anon_n
        blocked = sum(cnt[k] for k in BLOCKED_KEYS)
        anon_blocked = sum(acnt[k] for k in BLOCKED_KEYS)
        modules.append({
            "module": m,
            "attempts": attempts,
            "anon_attempts": anon_n,
            "authed_attempts": attempts - anon_n,
            "counts": cnt,
            "anon_counts": acnt,
            "blocked": blocked,
            "anon_blocked": anon_blocked,
            "blocked_rate": _pct(blocked, attempts),
            "anon_blocked_rate": _pct(anon_blocked, anon_n),
            "passed": cnt["passed"],
            "anon_passed": acnt["passed"],
            "passed_paths": passed_paths[:5],
            "server_error_paths": err_paths[:3],
        })
    blocked_total = sum(totals[k] for k in BLOCKED_KEYS)
    anon_blocked_total = sum(anon_totals[k] for k in BLOCKED_KEYS)
    uncovered = [m for m in (uncovered_modules or []) if m in _DEFENSE_SET]
    return {
        "modules": modules,
        "totals": {
            "attempts": total_attempts,
            "anon_attempts": total_anon,
            "authed_attempts": total_attempts - total_anon,
            "blocked": blocked_total,
            "anon_blocked": anon_blocked_total,
            "blocked_rate": _pct(blocked_total, total_attempts),
            "anon_blocked_rate": _pct(anon_blocked_total, total_anon),
            "passed": totals["passed"],
            "anon_passed": anon_totals["passed"],
            "not_found": totals["not_found"],
            "rejected": totals["rejected"],
            "server_error": totals["server_error"],
            "no_response": totals["no_response"],
            "counts": totals,
            "anon_counts": anon_totals,
        },
        "uncovered": uncovered,
        "note": ("仅统计攻击/探测类模块经客户端发出的请求（本轮进程内），"
                 "不含登录、健康检查与信息收集请求。"
                 "「放行」只表示请求穿过了鉴权/网关到达业务，不等于漏洞；"
                 "是否成立以发现项为准。匿名拦截率按匿名请求计算，"
                 "登录态请求放行属于正常认证通过；5xx 与未送达（status=0）不计入拦截。"),
    }
