# -*- coding: utf-8 -*-
"""离线响应检测器：复用已抓响应，零请求增量。

挂载点：Evidence.add() 在 mask_response() 之前调用 ObservationCollector.observe()。
三条硬约束：
  1) 绝不把原始响应正文写进留证或发现项——只回传命中的模式名、字段名与路径；
  2) 任何异常都吞掉，绝不影响主扫描流程；
  3) 只做"已抓响应"的判断，不额外发包，因此不会破坏"检查干净"的定位。

产出两类发现（在扫描结束后由 audit.py 统一汇总）：
  - ERR-01 错误信息泄露（堆栈 / SQL / 内网地址 / 绝对路径 / 连接串）
  - PII-01 敏感字段回显（密钥字段 / 身份证 / 银行卡 / AKIA）
以及给 session_security 模块用的 Cookie 属性观察（Set-Cookie 属性名，不含值）。
"""
import re

MAX_SCAN_CHARS = 20000

ERROR_PATTERNS = [
    ("java_stack", re.compile(r"java\.lang\.[A-Za-z]+Exception|org\.springframework\.|at com\.|Caused by:")),
    ("python_stack", re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+")),
    ("sql_error", re.compile(r"SQLSyntaxErrorException|ORA-\d{5}|BadSqlGrammar|MySQLSyntaxErrorException|psycopg2\.errors")),
    ("abs_path", re.compile(r"(?:/home/[A-Za-z0-9_.-]+|/opt/[A-Za-z0-9_.-]+|/var/www/[A-Za-z0-9_.-]+|C:\\[A-Za-z0-9_.\\-]+)")),
    ("intranet_ip", re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b")),
    ("debug_config", re.compile(r"spring\.datasource|heapdump|SECRET_KEY\s*[:=]")),
    ("db_conn", re.compile(r"jdbc:mysql://|mongodb(?:\+srv)?://|postgres(?:ql)?://")),
]
# 只有数据库连接串/堆栈+SQL 同时出现才升高危；debug_config 单独命中仅作线索，
# 避免前端静态资源里的 SECRET_KEY 字样造成假高危。
HIGH_RISK_ERROR_TYPES = {"db_conn"}

# 仅匹配 JSON 形态且值非空的响应字段，避免把 HTML/JS 单词或空值参数当成敏感字段回显
PII_KEY_RE = re.compile(
    r'"([A-Za-z0-9_.-]*(?:password|passwd|idcard|bankcard|accesskey|secretkey|privatekey|apikey)[A-Za-z0-9_.-]*)"\s*:\s*"([^"]{1,})"',
    re.I)
PII_VALUE_PATTERNS = [
    ("id_card", re.compile(r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b")),
    ("aws_ak", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bank_card", re.compile(r"\b\d{13,19}\b")),
]
AUTH_HEADER_KEYS = {"authorization", "cookie", "x-token", "x-auth-token",
                    "proxy-authorization", "x-access-token"}


def _content_kind(text, headers, path=""):
    """粗分响应内容形态：json / js / html / other。防前端 JS/HTML 误报。"""
    ctype = str(headers.get("Content-Type") or headers.get("content-type") or "").lower()
    head = (text or "").lstrip()[:64].lower()
    if "javascript" in ctype or "ecmascript" in ctype or str(path or "").lower().endswith(".js"):
        return "js"
    if "json" in ctype or head[:1] in ("{", "["):
        return "json"
    if "html" in ctype or head.startswith("<!doctype") or head.startswith("<html"):
        return "html"
    return "other"


def _error_types(text, headers, status, path=""):
    """按内容类型与状态码分级扫描错误特征，JS 一律不扫。"""
    kind = _content_kind(text, headers, path)
    if kind == "js":
        return []
    # 堆栈/SQL 报错：JSON 永远扫；HTML/纯文本仅在错误响应里扫
    allow_trace = kind == "json" or status >= 400
    # 调试配置/连接串：仅 JSON 或 5xx 扫，且 debug_config 不单独升高危
    allow_config = kind == "json" or status >= 500
    # 路径/内网 IP：仅 JSON 或错误响应扫，避免帮助页/业务数据误报
    allow_context = kind == "json" or status >= 400
    groups = [
        (allow_trace, ("java_stack", "python_stack", "sql_error")),
        (allow_config, ("debug_config", "db_conn")),
        (allow_context, ("abs_path", "intranet_ip")),
    ]
    out = []
    for allowed, names in groups:
        if allowed:
            out.extend(name for name, pat in ERROR_PATTERNS if name in names and pat.search(text))
    return sorted(set(out))


def _luhn_ok(s):
    """银行卡号 Luhn 校验，降低把订单号/时间戳当卡号的误报。"""
    if not (13 <= len(s) <= 19) or not s.isdigit():
        return False
    total, alt = 0, False
    for ch in reversed(s):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _id_card_ok(s):
    """GB 11643 校验位，降低把18位数字编号当身份证的误报。"""
    if len(s) != 18 or not s[:17].isdigit() or s[17].upper() not in "0123456789X":
        return False
    w = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check = "10X98765432"
    n = sum(int(s[i]) * w[i] for i in range(17)) % 11
    return check[n] == s[17].upper()


def _is_anonymous(req_headers):
    return not any(str(k).lower() in AUTH_HEADER_KEYS for k in (req_headers or {}))


def _parse_set_cookie(raw):
    """提取 Set-Cookie 属性名，绝不返回 cookie 值。"""
    if not raw:
        return []
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    out = []
    for line in items:
        s = str(line or "")
        if not s:
            continue
        head = s.split(";", 1)[0]
        name = head.split("=", 1)[0].strip()
        if not name:
            continue
        attrs = {}
        for part in s.split(";")[1:]:
            part = part.strip()
            if not part:
                continue
            k, _, v = part.partition("=")
            attrs[k.strip().lower()] = v.strip() if v.strip() else True
        # Max-Age=0 的 Set-Cookie 是"清除 Cookie"指令，不是下发新会话，
        # 不该拿它的属性去判定会话安全配置。
        clearing = str(attrs.get("max-age") or "").strip() in ("0", "-1") or \
                   (isinstance(attrs.get("expires"), str) and "1970" in attrs["expires"])
        out.append({"name": name[:80],
                    "httponly": "httponly" in attrs,
                    "secure": "secure" in attrs,
                    "samesite": attrs.get("samesite") if isinstance(attrs.get("samesite"), str) else "",
                    "path": attrs.get("path") if isinstance(attrs.get("path"), str) else "",
                    "clearing": clearing})
    return out


class ObservationCollector:
    """在脱敏前观察响应，只保留脱敏后的命中摘要。"""

    def __init__(self, enabled=True, scan_error=True, scan_pii=True, scan_cookie=True):
        self.enabled = bool(enabled)          # 离线内容分析总开关（ERR-01 / PII-01）
        self.scan_error = bool(scan_error)
        self.scan_pii = bool(scan_pii)
        self.scan_cookie = bool(scan_cookie)  # Cookie 属性观察与内容分析开关解耦
        self.error_hits = []
        self.pii_hits = []
        self.cookie_obs = []

    def observe(self, method, path, status, req_headers, r):
        try:
            headers = r.get("headers") or {}
            anon = _is_anonymous(req_headers)
            text = (r.get("text") or "")[:MAX_SCAN_CHARS]
            if self.enabled and text:
                if self.scan_error:
                    types = _error_types(text, headers, status, str(path or ""))
                    if types:
                        self.error_hits.append({
                            "method": str(method or "").upper(), "path": str(path or ""),
                            "status": status, "types": types, "anonymous": anon,
                        })
                if self.scan_pii:
                    is_json = _content_kind(text, headers, str(path or "")) == "json"
                    if is_json:
                        keys = sorted({m.group(1) for m in PII_KEY_RE.finditer(text)
                                       if m.group(2).strip()})
                        vals = set()
                        id_spans = []
                        for kind, pat in PII_VALUE_PATTERNS:
                            for m in pat.finditer(text):
                                v = m.group(0)
                                # 18 位身份证同为 18 位数字，先判身份证并记下区间，
                                # 避免再被 Luhn 规则重复算成银行卡。
                                if any(m.start() < e and s < m.end() for s, e in id_spans):
                                    continue
                                if kind == "id_card" and _id_card_ok(v):
                                    vals.add(kind)
                                    id_spans.append((m.start(), m.end()))
                                elif kind == "bank_card" and _luhn_ok(v):
                                    vals.add(kind)
                                elif kind == "aws_ak":
                                    vals.add(kind)
                        if keys or vals:
                            self.pii_hits.append({
                                "method": str(method or "").upper(), "path": str(path or ""),
                                "status": status, "keys": keys[:10], "value_types": sorted(vals),
                                "anonymous": anon,
                            })
            # Set-Cookie 属性观察：登录接口、鉴权响应都可能下发 Cookie，
            # 不依赖具体模块，由 session_security 汇总判定。
            if self.scan_cookie:
                sc = r.get("set_cookie") or headers.get("Set-Cookie") or headers.get("set-cookie")
                if sc:
                    for c in _parse_set_cookie(sc):
                        c.update({"method": str(method or "").upper(),
                                  "path": str(path or ""), "status": status})
                        self.cookie_obs.append(c)
        except Exception:
            pass

    def summary(self):
        return {"error_hits": len(self.error_hits),
                "pii_hits": len(self.pii_hits),
                "cookie_observations": len(self.cookie_obs)}


def build_findings(collector, ctx, cfg):
    """把离线观察汇总成 Finding，返回新增发现列表（不直接改 ctx.findings）。"""
    from core.findings import Finding
    out = []
    if not collector.enabled:
        return out

    # ERR-01 错误信息泄露
    if collector.scan_error and collector.error_hits:
        hits = collector.error_hits
        types = sorted({t for h in hits for t in h["types"]})
        high = bool(set(types) & HIGH_RISK_ERROR_TYPES) or \
               ("sql_error" in types and "java_stack" in types)
        f = Finding(
            "ERR-01", "响应中泄露详细错误信息", "高危" if high else "低危",
            "已抓响应中出现详细错误/调试信息（%s），可能暴露技术栈、内网地址、数据库结构或连接串。"
            % "、".join(types),
            "离线分析 %d 条已抓响应，命中特征：%s；未额外发包，未留存原始正文。"
            % (len(hits), "、".join(types)),
            "攻击者可据此绘制内网拓扑、定位组件版本并辅助注入攻击。",
            "1. 生产环境关闭详细异常堆栈与 SQL 报错回显，统一返回通用错误码。\n"
            "2. 网关/框架层过滤 Traceback、堆栈、连接串与内网 IP。",
            category="信息泄露", target=cfg.base_url,
            confidence="likely", evidence_type="error", owasp="API8",
            module="offline_detectors")
        for h in hits:
            f.add_affected(h["method"], h["path"], h["status"], ",".join(h["types"]))
        out.append(f)

    # PII-01 敏感字段回显
    if collector.scan_pii and collector.pii_hits:
        hits = collector.pii_hits
        keys = sorted({k for h in hits for k in h["keys"]})
        vtypes = sorted({v for h in hits for v in h["value_types"]})
        anon = any(h.get("anonymous") for h in hits)
        f = Finding(
            "PII-01", "响应回显敏感字段或凭据", "高危" if anon else "信息级",
            "已抓响应中出现敏感字段%s%s。%s" % (
                ("（字段名：%s）" % "、".join(keys)) if keys else "",
                ("及特征值（%s）" % "、".join(vtypes)) if vtypes else "",
                "其中存在匿名可访问接口，属于无鉴权敏感数据暴露。" if anon else
                "本轮命中均来自认证态，需结合数据分级与业务授权判断是否属于超范围返回。"),
            "离线分析 %d 条已抓响应；只记录字段名与特征类型，不留存字段值与原始正文。"
            % len(hits),
            "若被匿名或低权限接口返回，将直接造成凭据泄露或越权读取；认证态返回也需确认是否符合最小化原则。",
            "1. 响应只返回业务必需字段，密码哈希/密钥/私钥绝不下发。\n"
            "2. 身份证、银行卡等按场景脱敏；匿名接口禁止返回个人信息。",
            category="数据保护", target=cfg.base_url,
            confidence="likely", evidence_type="reflection", owasp="API3",
            module="offline_detectors")
        for h in hits:
            f.add_affected(h["method"], h["path"], h["status"],
                           ",".join(h["keys"] + h["value_types"]))
        out.append(f)
    return out
