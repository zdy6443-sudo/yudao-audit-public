# -*- coding: utf-8 -*-
"""原始请求/响应留证。

为什么要有这个：报告里的 evidence 字段是模块代码拼出来的**描述**，不是**原始报文**。
研发拿到"接口返回 SUCCESS"这句话，没法自己判断到底写没写——之前 R-02 那类争议
（无参 GET 命中写接口返回 SUCCESS，但无法自证是否真下发）根子就在这。

本模块把每一条实际发出的请求连同响应一起落盘，产出两个文件：
  - requests.jsonl  机器可读，逐条含请求头/体、响应头/体、状态码、耗时
  - curl.txt        人可读，按路径去重，每条都是可直接粘贴执行的 curl

两个必须遵守的边界：
  1) 敏感信息一律脱敏。Authorization / Cookie / X-Token 等头只保留方案名；
     请求体与**响应体**里的 password / token / code 等字段替换为 <MASKED>
     （字段名保留，因此"响应确实返回了 token"这件事仍然可证）。
     留证文件默认不放进对外交付包——响应体里仍有真实业务数据。
  2) 有上限。单条正文截断到 max_body，总条数封顶 max_records，
     避免几千条接口全量探测时把磁盘写爆。
"""
import json
import os
import re
import time

# 整值必须完全掩掉的头：Cookie 是 name=value 串，按空格切一半仍会漏出会话值
FULL_MASK_HEADERS = {"cookie", "set-cookie"}
# 值必须脱敏的请求/响应头
MASK_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-token", "token",
    "x-auth-token", "proxy-authorization", "x-access-token",
}
# 请求体/响应体里必须脱敏的字段名（小写比较）
MASK_FIELDS = {
    "password", "passwd", "pwd", "oldpassword", "newpassword", "confirmpassword",
    "secret", "clientsecret", "token", "accesstoken", "refreshtoken",
    "code", "captcha", "verificationcode", "privatekey", "apikey",
}
# `code` 只在请求体里掩：请求里的 code 通常是短信/图形验证码，属于要护住的短期凭据；
# 响应的 code 往往是状态码、角色码、权限码（"code": "admin"），掩掉就把业务语义抹了。
MASK_FIELDS_REQ = set(MASK_FIELDS)
MASK_FIELDS_RESP = MASK_FIELDS - {"code"}


def _mask_value(v):
    s = str(v or "")
    if " " in s:
        # 形如 "Bearer xxx"：保留方案名，隐藏凭据
        return s.split(" ", 1)[0] + " <MASKED>"
    return "<MASKED>"


def mask_headers(h):
    out = {}
    for k, v in (h or {}).items():
        low = str(k).lower()
        if low in FULL_MASK_HEADERS:
            out[k] = "<MASKED>"
        elif low in MASK_HEADERS:
            out[k] = _mask_value(v)
        else:
            out[k] = v
    return out


def _mask_obj(o, depth=0, fields=None):
    fields = MASK_FIELDS_RESP if fields is None else fields
    if depth > 6:
        return o
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            # 只掩字符串值。数字/布尔一律保留——芋道响应里 "code": 0 是成功标志，
            # 掩掉它等于把最关键的状态位抹了，留证就没法核对了。
            if (str(k).lower() in fields and isinstance(v, str) and v):
                out[k] = "<MASKED>"
            else:
                out[k] = _mask_obj(v, depth + 1, fields)
        return out
    if isinstance(o, list):
        return [_mask_obj(x, depth + 1, fields) for x in o[:50]]
    return o


def mask_body(text):
    """请求体脱敏：能解析成 JSON 就按字段脱敏，否则原样（多半是二进制或表单）。"""
    if not text:
        return ""
    try:
        return json.dumps(_mask_obj(json.loads(text), fields=MASK_FIELDS_REQ),
                          ensure_ascii=False)
    except Exception:
        return text


# 纯文本兜底：处理被截断/非法 JSON。只认「"字段名": "字符串值"」这种形态，
# 所以 "code": 0 这类数字状态码不受影响。
def _build_patterns(fields):
    alts = "|".join(sorted(fields))
    body = re.compile(r'("(?:%s)"\s*:\s*")([^"]{1,2000})(")' % alts, re.I)
    # 截断发生在值中间时上面那条匹配不到（缺收尾引号），这条兜住末尾半截
    tail = re.compile(r'("(?:%s)"\s*:\s*")[^"]*$' % alts, re.I)
    return body, tail


_PAT_REQ = _build_patterns(MASK_FIELDS_REQ)
_PAT_RESP = _build_patterns(MASK_FIELDS_RESP)


def mask_text(text, pats=None):
    """对已损坏/截断的 JSON 文本做正则兜底脱敏。"""
    if not text:
        return ""
    body_re, tail_re = pats or _PAT_RESP
    text = body_re.sub(lambda m: m.group(1) + "<MASKED>" + m.group(3), text)
    return tail_re.sub(lambda m: m.group(1) + "<MASKED>", text)


def mask_response(text, limit):
    """响应体脱敏 + 截断。

    为什么要脱敏响应体：登录接口的响应本身就是明文 accessToken。只掩请求头
    会导致一份"留证文件"里躺着几十个仍然有效的令牌——这比不留证更危险。
    字段名保留，所以"响应里确实返回了 token"这个事实依然可证。

    为什么要 limit 检查：大响应用 json.loads 全量解析会拖慢整体耗时，
    超长且解析失败的走正则兜底，保证不会退回明文。
    """
    if not text:
        return "", False
    trunc = len(text) > limit
    if len(text) <= 200000:
        try:
            return json.dumps(_mask_obj(json.loads(text)), ensure_ascii=False)[:limit], trunc
        except Exception:
            pass
    return mask_text(text, _PAT_RESP)[:limit], trunc


def to_curl(rec):
    """把一条留证记录还原成可粘贴的 curl。"""
    parts = ["curl -X %s" % rec["method"]]
    url = rec.get("url") or rec.get("path") or ""
    parts.append("'%s'" % url)
    for k, v in (rec.get("req", {}).get("headers") or {}).items():
        low = str(k).lower()
        if low in ("connection", "accept-encoding"):
            continue
        # 值在落盘时已经脱敏过，这里原样还原即可
        parts.append("-H '%s: %s'" % (k, v))
    body = (rec.get("req", {}) or {}).get("body") or ""
    if body:
        parts.append("--data-raw '%s'" % body.replace("'", "'\\''"))
    return " ".join(parts)


class Evidence:
    def __init__(self, outdir, enabled=True, max_body=4096, max_records=8000,
                 reveal_secrets=False):
        self.dir = outdir
        self.enabled = bool(enabled)
        self.max_body = int(max_body)
        self.max_records = int(max_records)
        self.reveal = bool(reveal_secrets)
        self.records = []
        self.dropped = 0
        self.started = time.strftime("%Y-%m-%d %H:%M:%S")

    def add(self, method, path, url, req_headers, req_body, r, module="", note=""):
        """登记一条实际发出的请求。返回序号，供模块引用。"""
        if not self.enabled:
            return 0
        if len(self.records) >= self.max_records:
            self.dropped += 1
            return 0
        seq = len(self.records) + 1
        body_txt = req_body if isinstance(req_body, str) else (
            json.dumps(req_body, ensure_ascii=False) if req_body is not None else "")
        resp_txt = (r.get("text") or "")
        if self.reveal:
            resp_out, trunc = resp_txt[:self.max_body], len(resp_txt) > self.max_body
        else:
            resp_out, trunc = mask_response(resp_txt, self.max_body)
        rec = {
            "seq": seq,
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "module": module,
            "method": method,
            "path": path,
            "url": url,
            "req": {
                "headers": mask_headers(req_headers),
                "body": body_txt if self.reveal else mask_body(body_txt),
            },
            "status": r.get("status"),
            "ms": r.get("ms"),
            "len": r.get("len"),
            "err": r.get("err"),
            "resp": {
                "headers": mask_headers(r.get("headers")),
                "body": resp_out,
                "truncated": trunc,
            },
        }
        if note:
            rec["note"] = note
        self.records.append(rec)
        return seq

    def flush(self):
        """落盘。返回写入的文件路径与条数，供报告引用。"""
        if not self.enabled:
            return {}
        try:
            os.makedirs(self.dir, exist_ok=True)
        except Exception:
            return {}
        jl = os.path.join(self.dir, "requests.jsonl")
        cu = os.path.join(self.dir, "curl.txt")
        # 断点续跑时本轮可能只发了几十条请求（探测结果命中缓存），
        # 用 "w" 直接覆盖会把上一轮的取证全部抹掉。这里改成"保留已有 + 追加新增"，
        # 按 方法+路径+请求体 去重，重跑同一轮不会产生重复记录。
        prev = []
        if os.path.exists(jl):
            try:
                for line in open(jl, encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if line:
                        prev.append(json.loads(line))
            except Exception:
                prev = []
        if prev:
            def _k(r):
                return (r.get("method"), r.get("path"), (r.get("req") or {}).get("body") or "")
            have = {_k(r) for r in prev}
            merged = prev + [r for r in self.records if _k(r) not in have]
        else:
            merged = list(self.records)
        try:
            with open(jl, "w", encoding="utf-8", errors="replace") as f:
                for rec in merged:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            jl = ""
        records = merged

        # curl.txt 按 方法+路径+请求体 去重，几千条探测才不至于变成天书
        seen = {}
        order = []
        for rec in records:
            key = (rec["method"], rec["path"], (rec.get("req") or {}).get("body") or "")
            if key in seen:
                seen[key]["n"] += 1
                continue
            seen[key] = {"rec": rec, "n": 1}
            order.append(key)
        try:
            with open(cu, "w", encoding="utf-8", errors="replace") as f:
                f.write("# 原始请求复现命令（自动生成）\n")
                f.write("# 说明：Authorization 等凭据已脱敏为 <MASKED>，执行前请替换为你的有效 token。\n")
                f.write("# 完整请求/响应报文见同目录 requests.jsonl\n")
                # 口径说明：一条记录 = 一个"逻辑请求"。urllib 会自动跟随 3xx，
                # 每一跳都是一次真实出网请求，但只有第一条被记录（落点见 url_final）。
                # 所以代理/网关/WAF 侧统计到的请求数会比这里多，别当成漏记。
                f.write("# 计数口径：自动跟随的 3xx 每跳不单独记录（落点见 url_final），"
                        "代理/网关侧看到的请求数会多于本文件\n")
                f.write("# 生成时间：%s　记录数：%d\n\n" % (self.started, len(records)))
                for key in order:
                    it = seen[key]
                    rec, n = it["rec"], it["n"]
                    head = "[#%d] %s %s  -> %s" % (rec["seq"], rec["method"], rec["path"],
                                                   rec.get("status"))
                    if n > 1:
                        head += "（相同请求 %d 次）" % n
                    if rec.get("module"):
                        head += "  [模块 %s]" % rec["module"]
                    f.write(head + "\n")
                    f.write(to_curl(rec) + "\n\n")
        except Exception:
            cu = ""
        return {"dir": self.dir, "jsonl": jl, "curl": cu,
                "count": len(records), "dropped": self.dropped,
                # 连接失败/超时的记录 status=0，会计入留证但不计入 client.requests_sent，
                # 单独报出来，避免"留证条数"和"总请求数"对不上时被当成 bug。
                "failed": sum(1 for r in records if not r.get("status"))}
