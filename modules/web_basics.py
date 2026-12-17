# -*- coding: utf-8 -*-
"""Web 基础配置审计：安全响应头、CORS、敏感路径、端口暴露、前端密钥。"""
import glob, os, re, socket
from urllib.parse import urlparse

from .base import BaseModule
from core import normalize as nz
from core.client import code, msg, short
from core.findings import Finding

WATCH_HEADERS = ["X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy",
                 "Strict-Transport-Security", "X-XSS-Protection", "Referrer-Policy",
                 "Permissions-Policy"]
SENSITIVE_PATHS = ["/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump",
                   "/doc.html", "/swagger-ui.html", "/swagger-ui/index.html", "/v3/api-docs",
                   "/v2/api-docs", "/openapi.json", "/swagger.json", "/api-docs",
                   "/swagger/v1/swagger.json", "/druid/index.html", "/.git/config", "/.env"]
DEFAULT_PORTS = [21, 22, 23, 25, 80, 443, 3306, 3389, 5432, 6379, 8080, 8083, 8848, 8888, 9000, 9090, 9200, 27017]
# 金丝雀端口：正常情况下不可能开放。若有代理/沙箱伪造 TCP 握手，这些端口也会"连得上"，
# 此时端口探测结果全部不可信，必须登记为未覆盖，而不是报成"多余端口暴露"。
CANARY_PORTS = (9, 12345, 54321)
KEY_PATTERN = re.compile(r'(accessKey|secretKey|api[_-]?key|appSecret|private[_-]?key|AKIA[0-9A-Z]{16})', re.I)


class WebBasicsModule(BaseModule):
    name = "web_basics"

    def run(self):
        self._headers()
        self._cors()
        self._sensitive_paths()
        self._ports()
        self._frontend_keys()

    # ---------- 安全响应头 ----------
    def _headers(self):
        if "headers" in self.R:
            return
        self.log("安全响应头")
        r = self.c.req("GET", "/", token=None)
        h = r.get("headers") or {}
        missing = [k for k in WATCH_HEADERS if not h.get(k)]
        self.R["headers"] = {k: h.get(k) for k in WATCH_HEADERS if h.get(k)}
        self.R["headers_missing"] = missing
        self.save()
        if missing:
            self.F.add(Finding(
                "SEC-01", "安全响应头缺失", "中危",
                "首页响应缺失以下安全响应头：%s。" % "、".join(missing),
                "请求 `GET /`，检查响应头。\n\n缺失：`%s`" % "` / `".join(missing),
                "缺少 X-Frame-Options / CSP 可能被嵌入 iframe 点击劫持；缺少 X-Content-Type-Options 可能被 MIME 嗅探。",
                "在 nginx 统一添加：\n```nginx\nadd_header X-Content-Type-Options \"nosniff\" always;\n"
                "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
                "add_header Content-Security-Policy \"default-src 'self'\" always;\n"
                "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n```\n"
                "启用 HTTPS 后追加 HSTS。",
                category="配置基线", target=self.c.base + "/"))
        else:
            self.safe("S-01", "安全响应头", "关键响应头齐全")
        self.log("  缺失:", missing)

    # ---------- CORS ----------
    def _cors(self):
        if "cors" in self.R:
            return
        self.log("CORS")
        path = self.cfg.get("target.permission_path") or "/"
        origins = ["http://evil.com", "null", self.c.base]
        rows = []
        for o in origins:
            # 不能用 token="auto"：匿名扫描时拿不到 token 会短路成空响应，
            # 于是"请求没发出去"被当成"没有 CORS 问题"。CORS 是服务端响应头行为，
            # 未登录的 401 响应同样会带 ACAO，用匿名请求测才准。
            r = self.c.req("GET", path, token=None, extra={"Origin": o})
            h = r.get("headers") or {}
            rows.append({"origin": o, "status": r["status"],
                         "acao": h.get("Access-Control-Allow-Origin"),
                         "acac": h.get("Access-Control-Allow-Credentials"),
                         "method": "GET"})
            self.log("  %-28s -> %s / %s" % (short(o, 28), h.get("Access-Control-Allow-Origin"),
                                            h.get("Access-Control-Allow-Credentials")))
        # 预检（OPTIONS）才是浏览器实际走的那一条；只测 GET 会漏掉
        # Spring 侧 allowedOriginPatterns("*") + allowCredentials(true) 的组合。
        pf = self.c.req("OPTIONS", path, token=None, extra={
            "Origin": "http://evil.com",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization,content-type"})
        ph = pf.get("headers") or {}
        rows.append({"origin": "http://evil.com", "status": pf["status"],
                     "acao": ph.get("Access-Control-Allow-Origin"),
                     "acac": ph.get("Access-Control-Allow-Credentials"),
                     "acam": ph.get("Access-Control-Allow-Methods"),
                     "method": "OPTIONS(预检)"})
        self.log("  预检 OPTIONS                 -> %s / %s / %s" % (
            ph.get("Access-Control-Allow-Origin"), ph.get("Access-Control-Allow-Credentials"),
            ph.get("Access-Control-Allow-Methods")))
        self.R["cors"] = rows
        self.save()
        if all(x["status"] in (0, None) for x in rows):
            self.skip_capability("CORS 配置检测", "全部请求未取得响应（链路失败或熔断），本次未验证")
            return
        bad = [x for x in rows if x["acao"] and x["acao"] == x["origin"] and x["acac"] == "true"]
        if bad:
            ev = "| 请求 | Origin | ACAO | ACAC | ACAM |\n|---|---|---|---|---|\n"
            ev += "\n".join("| %s | `%s` | `%s` | `%s` | `%s` |" % (
                x.get("method") or "GET", x["origin"], x["acao"], x["acac"], x.get("acam") or "-")
                for x in rows)
            self.F.add(Finding(
                "SEC-02", "CORS 反射任意 Origin 且允许携带凭证", "中危",
                "服务端把请求头里的 Origin 原样回写到 Access-Control-Allow-Origin，"
                "同时返回 Access-Control-Allow-Credentials: true，且预检允许任意方法。",
                "```http\nOPTIONS %s HTTP/1.1\nOrigin: http://evil.com\n"
                "Access-Control-Request-Method: PUT\n```\n\n%s" % (path, ev),
                "任何站点都能让受害者浏览器跨域调用这些接口并读取响应。"
                "会话若以 Cookie 自动携带则直接构成越权读取；当前前端把 token 放在 localStorage、"
                "以 Authorization 头显式传递，浏览器不会自动附带，所以需要配合 XSS 才可利用——"
                "这决定了本条的实际风险低于字面描述。",
                "1. 配置 CORS 白名单，仅允许业务域名（不要用 allowedOriginPatterns(\"*\")）。\n"
                "2. Access-Control-Allow-Credentials 非必需时设为 false。\n"
                "3. 显式拒绝 `Origin: null`。\n4. 在网关层统一收敛，避免各服务各写一套。",
                category="配置基线", target=path))
        else:
            self.safe("S-02", "CORS 配置", "未发现任意 Origin 反射")

    # ---------- 敏感路径 ----------
    def _sensitive_paths(self):
        if "sensitive_paths" in self.R:
            return
        self.log("敏感路径")
        prefix = (self.cfg.get("target.api_prefix") or "").rstrip("/")
        paths = list(SENSITIVE_PATHS) + [prefix + p for p in (
            "/v3/api-docs", "/v2/api-docs", "/doc.html", "/swagger-resources",
            "/actuator", "/actuator/env", "/infra/swagger")]
        # SPA 全量回退（nginx try_files → index.html）会让任意不存在的路径都返回 200 + 首页 HTML。
        # 早期版本靠「首 120 字符里有 <!doctype」判 SPA，会把 Knife4j/Swagger-UI 这类真页面也误判成回退，
        # 导致文档暴露漏报。改为与首页正文逐字对比，只有与首页完全一致才算回退。
        baseline = (self.c.req("GET", "/", token=None, no_cookie=True).get("text") or "").strip()
        rows = []
        for p in dict.fromkeys(paths):
            # token=None：这里量的是「未登录攻击者能不能直接拿到文档/配置」，
            # 用 token="auto" 会在匿名态直接短路成 status=0，导致文档暴露被整片漏报。
            r = self.c.req("GET", p, token=None, no_cookie=True)
            body = (r.get("text") or "").strip()
            spa = bool(baseline) and body == baseline
            fp = nz.fingerprint(r)
            rows.append({"path": p, "status": r["status"], "len": r["len"],
                         "code": code(r), "spa": spa, "msg": msg(r)[:40],
                         # 匿名访问被引导到登录页，不是"文档暴露"
                         "login": fp.get("login"), "final": fp.get("final")})
        # 「HTTP 200 + code=-4 + 未登录」只是被鉴权拦下，不代表可未授权访问，必须排除
        real = [x for x in rows if not x["spa"] and not x.get("login")
                and x["status"] == 200 and x["code"] != 404
                and not any(k in (x["msg"] or "") for k in ("未登录", "请登录", "NO_LOGIN"))]
        self.R["sensitive_paths"] = rows
        self.save()
        if real:
            ev = "\n".join("- `%s` → HTTP %s, len=%s" % (x["path"], x["status"], x["len"]) for x in real)
            self.F.add(Finding(
                "SEC-03", "敏感管理端点暴露", "高危",
                "检测到可直接访问的敏感路径（Swagger / Actuator / 配置文件等）。",
                ev, "可能泄露接口清单、环境变量、堆内存快照等敏感信息。",
                "在网关层拒绝外部访问 `/actuator/*`、`/v3/api-docs`、`/doc.html`、`/.env` 等路径；"
                "Actuator 仅对监控网段开放。",
                category="暴露面", target=self.c.base))
        else:
            self.safe("S-03", "敏感路径暴露", "Swagger/Actuator 等路径未真实暴露")

    # ---------- 端口 ----------
    def _tcp_trustworthy(self, host):
        """TCP 握手是否可信。连金丝雀端口都能成功，说明中间有代理/沙箱在伪造握手。"""
        for p in CANARY_PORTS:
            s = socket.socket()
            s.settimeout(0.5)
            try:
                s.connect((host, p))
                self.log("  金丝雀端口 %d 也返回连接成功 → 出网链路伪造 TCP，端口探测不可信" % p)
                return False
            except Exception:
                pass
            finally:
                s.close()
        return True

    def _ports(self):
        if "open_ports" in self.R:
            return
        self.log("端口暴露")
        host = self.cfg.host
        if not self._tcp_trustworthy(host):
            self.R["open_ports"] = []
            self.R["open_ports_skipped"] = "链路伪造 TCP 握手"
            self.save()
            self.skip_capability(
                "端口暴露探测",
                "出网链路上存在代理/沙箱，对未开放的随机高位端口也返回连接成功，"
                "TCP 可达性无法判定；本轮不报端口暴露结论（既不算开放也不算关闭），"
                "需要在能直连目标的网络环境中复测")
            return
        op = []
        for p in DEFAULT_PORTS:
            s = socket.socket()
            s.settimeout(0.35)
            try:
                s.connect((host, p))
                op.append(p)
            except Exception:
                pass
            finally:
                s.close()
        self.R["open_ports"] = op
        self.save()
        extra = [p for p in op if p not in (self._main_port(), 80, 443)]
        self.log("  开放:", op)
        if extra:
            self.F.add(Finding(
                "SEC-04", "多余服务端口暴露", "低危",
                "除主应用端口外，目标还开放：%s。" % ", ".join(map(str, extra)),
                "TCP 连接探测：`%s`" % ", ".join(map(str, op)),
                "扩大攻击面，可能成为爆破或未授权访问入口。",
                "下线无用服务；SSH 等操作端口限制来源 IP；80 重定向至 443。",
                category="暴露面", target=host))

    def _main_port(self):
        p = urlparse(self.c.base).port
        return p or (443 if self.c.base.startswith("https") else 80)

    # ---------- 前端密钥 ----------
    def _frontend_keys(self):
        if "frontend_secrets" in self.R:
            return
        d = self.cfg.abspath(self.cfg.get("scan.js_dir"))
        if not d or not os.path.isdir(d):
            self.R["frontend_secrets"] = []
            self.R["frontend_secrets_note"] = "未配置 scan.js_dir，跳过"
            self.save()
            return
        self.log("前端 JS 密钥扫描")
        hits = []
        for fp in glob.glob(os.path.join(d, "*.js"))[:300]:
            try:
                t = open(fp, encoding="utf-8", errors="ignore").read()
            except Exception:
                continue
            m = KEY_PATTERN.search(t)
            if m:
                ctx = t[max(0, m.start() - 50):m.start() + 130]
                if "=" in ctx or ":" in ctx:
                    hits.append({"file": os.path.basename(fp), "kw": m.group(1), "ctx": short(ctx, 170)})
        self.R["frontend_secrets"] = hits[:30]
        self.R["frontend_secrets_count"] = len(hits)
        self.save()
        self.log("  命中:", len(hits))
