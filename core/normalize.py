# -*- coding: utf-8 -*-
"""响应规范化与指纹。

目的：让"这个响应到底算不算拒绝"不再依赖某个平台的文案或状态码习惯。

真实平台上遇到的四类反常识行为，都会让按状态码/关键字的判定失效：
  1) SPA 的 nginx try_files 全量回退 —— 任意路径都返回同一份 index.html，HTTP 200；
  2) 鉴权失败不返 401，而是 HTTP 200 + {"code":-4,"message":"您未登录"}；
  3) 只支持 POST 的接口被 GET 打，返回业务码而非 405；
  4) 参数类型转换失败被当成业务错误甚至 SQL 报错。

做法：先剥掉易变部分，再抽结构（状态类别/内容类型/业务码/字段骨架/消息/是否含业务载荷/体积档），
最后给一个规范化哈希。判定层只比较指纹，不读具体文案。
"""
import hashlib
import json
import re
import urllib.parse

# 易变内容：每次请求都可能不同，不剥离会导致同一语义的响应被判为"不同"
VOLATILE = [
    # UUID
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<UUID>"),
    # 日期时间
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?\b"), "<TS>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), "<DATE>"),
    # 13 位毫秒时间戳（短数字保留，可能是业务 ID 或分页信息）
    (re.compile(r"\b\d{13}\b"), "<EPOCH>"),
    # 长十六进制（traceId / 哈希）
    (re.compile(r"\b[0-9a-fA-F]{24,}\b"), "<HEX>"),
    # 长 token / base64 串
    (re.compile(r"\b[A-Za-z0-9_\-]{32,}\b"), "<BLOB>"),
]

# 业务码候选键：不同框架叫法不同，统一抽取
CODE_KEYS = ("code", "errCode", "errcode", "errno", "ret", "resultCode", "statusCode")
# 业务载荷候选键：出现且非空即认为"这个响应真的给了数据"
PAYLOAD_KEYS = ("data", "result", "rows", "list", "items", "records", "content", "payload", "results")
# 消息候选键
MSG_KEYS = ("msg", "message", "error", "detail", "errmsg", "error_msg", "errorMessage", "resultMsg")

SAMPLE_LIMIT = 8192


def normalized_text(text):
    """剥离易变内容并压缩空白，得到可直接比较的正文。"""
    s = text or ""
    if len(s) > SAMPLE_LIMIT:
        s = s[:SAMPLE_LIMIT]
    for pat, rep in VOLATILE:
        s = pat.sub(rep, s)
    return re.sub(r"\s+", " ", s).strip()


def _kind(resp):
    if resp.get("err") or resp.get("status") in (0, None):
        return "error"
    j = resp.get("json")
    if isinstance(j, (dict, list)):
        return "json"
    t = (resp.get("text") or "").lstrip()[:200].lower()
    if t.startswith("<") and ("<html" in t or "<!doctype" in t or "<div" in t):
        return "html"
    if not resp.get("len"):
        return "empty"
    return "binary"


def _code(j):
    if not isinstance(j, dict):
        return None
    for k in CODE_KEYS:
        if k in j:
            return str(j[k])[:40]
    if "success" in j:
        return "success=%s" % (str(j["success"]).lower())
    return None


def _payload(j, kind):
    """是否含业务载荷。

    html / empty 不算载荷（SPA 回退和空响应都不是数据）；
    binary 算载荷（可能是未鉴权就能下载的文件流）。
    """
    if kind == "html" or kind == "empty":
        return False
    if kind == "binary":
        return True
    if isinstance(j, list):
        return len(j) > 0
    if not isinstance(j, dict):
        return False
    for k in PAYLOAD_KEYS:
        if k in j:
            v = j[k]
            if isinstance(v, (list, dict)) and len(v) > 0:
                return True
            if isinstance(v, str) and v.strip():
                return True
            if isinstance(v, (int, float)) and v > 0:
                return True
    return False


def _msg(j, text):
    if isinstance(j, dict):
        for k in MSG_KEYS:
            v = j.get(k)
            if isinstance(v, str) and v.strip():
                return normalized_text(v)[:150]
    nt = normalized_text(text)
    return nt[:150] if len(nt) <= 300 else ""


def _shape(j):
    if isinstance(j, dict):
        return ",".join(sorted(str(k) for k in j.keys()))[:220]
    if isinstance(j, list):
        return "[list:%d]" % len(j) if len(j) < 100 else "[list]"
    return ""


def _bucket(n):
    """体积按 2 的幂分档，避免长度微差被判成不同响应。"""
    n = int(n or 0)
    b, v = 0, 1
    while v <= n and b < 40:
        v <<= 1
        b += 1
    return b


LOGIN_HINTS = ("login", "signin", "sign-in", "passport", "sso", "auth/")


def _final_path(resp):
    """跟随重定向后的路径。Cookie 会话下"拒绝"往往表现为 302→登录页，
    只看 status 会把这种响应当成 200 正常响应。"""
    u = resp.get("url_final") or ""
    if not u:
        return ""
    try:
        p = urllib.parse.urlsplit(u)
        return (p.path or "/") + (("?" + p.query) if p.query else "")
    except Exception:
        return ""


def _is_login_page(resp):
    """是不是登录页：页面里有密码输入框是硬特征，比匹配"登录"两个字可靠。"""
    if _kind(resp) != "html":
        return False
    t = (resp.get("text") or "")[:6000].lower()
    if 'type="password"' in t or "type='password'" in t:
        return True
    fp = _final_path(resp).lower()
    return bool(fp) and any(h in fp for h in LOGIN_HINTS)


def fingerprint(resp):
    """把一个完整响应压成可比较的指纹 dict。"""
    if not isinstance(resp, dict):
        return {"st": 0, "kind": "error", "code": None, "keys": "", "msg": "",
                "payload": False, "size": 0, "sha": "", "final": "", "login": False}
    kind = _kind(resp)
    j = resp.get("json")
    nt = normalized_text(resp.get("text"))
    return {
        "st": int(resp.get("status") or 0),
        "kind": kind,
        "code": _code(j) if kind == "json" else None,
        "keys": _shape(j) if kind == "json" else "",
        "msg": _msg(j, resp.get("text")),
        "payload": _payload(j, kind),
        "size": _bucket(resp.get("len")),
        "sha": hashlib.sha256(nt.encode("utf-8", "replace")).hexdigest()[:16] if nt else "",
        "final": _final_path(resp),
        "login": _is_login_page(resp),
    }


def same(a, b):
    """两个响应是否在规范化后完全一致（最强证据：连正文都一样）。"""
    if not a or not b:
        return False
    if a.get("sha") and b.get("sha"):
        return a["sha"] == b["sha"]
    return skeleton_key(a) == skeleton_key(b)


def skeleton_key(fp):
    """结构键：忽略正文细节，只保留"像不像同一类响应"。用于聚类。"""
    if not fp:
        return ("",)
    return (fp.get("st"), fp.get("kind"), fp.get("code"), fp.get("keys"),
            fp.get("msg"), bool(fp.get("payload")))


def skeleton_equal(a, b):
    return skeleton_key(a) == skeleton_key(b)


def describe(fp, limit=70):
    """人读的单行描述，写进证据里。"""
    if not fp:
        return "-"
    bits = ["HTTP %s" % fp.get("st"), fp.get("kind")]
    if fp.get("code"):
        bits.append("code=%s" % fp["code"])
    if fp.get("msg"):
        bits.append(str(fp["msg"])[:limit])
    if fp.get("payload"):
        bits.append("含载荷")
    return " ".join(bits)


def to_json_safe(fp):
    """落盘用：骨架字段即可，sha 保留以便复算。"""
    if not fp:
        return None
    return {k: fp.get(k) for k in ("st", "kind", "code", "keys", "msg", "payload", "size", "sha")}
