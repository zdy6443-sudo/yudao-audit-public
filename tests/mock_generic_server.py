# -*- coding: utf-8 -*-
"""本地 mock「非芋道」平台，用于验证 generic 模式。

特征与芋道刻意不同：
  - 登录：POST /api/auth/login，JSON {username,password} → {"token": "..."}（token 在根节点）
  - 认证：Authorization: Bearer <token>，无 tenant-id 头
  - 响应：无 code 字段，直接 {items:[...]} / {id:..}
  - 文档：OpenAPI 3，servers=[{"url": "/api"}]，在 /openapi.json
  - 前缀：/api（并非 /admin-api）
  - 未登录：401 {"detail": "Not authenticated"}
植入问题：
  1) /api/admin/export 匿名可访问且返回数据（越权）
  2) /api/users 分页接口 sortBy 拼 SQL，非法字段返回 SQL 错误（注入）
仅本地监听 127.0.0.1:18081，不对真实目标发包。
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = "generic-token-abc123"
SESSION = "gen-a7c3f19b24e8"      # 会话 Cookie 值（登录时下发）
_STATE = {"session": SESSION}     # 登出后置空，用来验证"旧 Cookie 失效"
USER = {"username": "demo", "password": "demo123"}
OPEN_PATHS = {"/api/public/health", "/api/admin/export"}
USERS = [{"id": i, "username": "u%d" % i, "email": "u%d@example.com" % i} for i in range(1, 6)]

def _body_schema(props):
    return {"requestBody": {"content": {"application/json": {
        "schema": {"type": "object", "properties": props}}}}}


def _q(name, typ="string", required=False):
    return {"name": name, "in": "query", "required": required, "schema": {"type": typ}}


def _p(name):
    return {"name": name, "in": "path", "required": True, "schema": {"type": "integer"}}


OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Demo Generic API", "version": "1.0"},
    "servers": [{"url": "/api"}],
    "paths": {
        "/auth/login": {
            "post": dict({"summary": "登录"},
                         **_body_schema({"username": {"type": "string"},
                                         "password": {"type": "string"}})),
        },
        "/users": {
            "get": {"summary": "用户列表", "parameters": [
                _q("page", "integer"), _q("size", "integer"), _q("keyword"), _q("sortBy")]},
            "post": {"summary": "创建用户", "requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/User"}}}}},
        },
        "/users/{id}": {
            "get": {"summary": "用户详情", "parameters": [_p("id")]},
            "delete": {"summary": "删除用户", "parameters": [_p("id")]},
        },
        "/orders": {
            "get": {"summary": "订单列表", "parameters": [_q("status"), _q("orderBy")]},
        },
        "/files/fetch": {
            "post": dict({"summary": "远程抓取"},
                         **_body_schema({"url": {"type": "string"}, "name": {"type": "string"}})),
        },
        "/admin/export": {"get": {"summary": "导出全部用户"}},
    },
    "components": {"schemas": {"User": {"type": "object", "properties": {
        "id": {"type": "integer"}, "username": {"type": "string"},
        "email": {"type": "string"}, "password": {"type": "string"}}}}},
}


class H(BaseHTTPRequestHandler):
    def _send(self, status, obj=None, ctype="application/json", raw=None, headers=None):
        body = raw if raw is not None else json.dumps(obj or {}, ensure_ascii=False).encode()
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        # 两种登录态都认：Bearer token（默认）与会话 Cookie（session_mode=cookie 用）。
        # 后者的存在是为了让 generic + Cookie 这条组合能被回归覆盖。
        h = self.headers.get("Authorization") or ""
        if h.strip() == "Bearer " + TOKEN:
            return True
        ck = self.headers.get("Cookie") or ""
        s = _STATE["session"]
        return bool(s) and ("SESSIONID=" + s) in ck

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        from urllib.parse import urlparse, parse_qs
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p in ("/", "/index.html"):
            html = ('<html><body><script src="/static/app.js"></script></body></html>')
            return self._send(200, raw=html, ctype="text/html; charset=utf-8")
        if p == "/static/app.js":
            js = ("fetch('/api/users?page=1');fetch('/api/orders');"
                  "fetch('/api/admin/export');axios.get('/api/users/1');")
            return self._send(200, raw=js, ctype="application/javascript")
        if p == "/openapi.json":
            return self._send(200, OPENAPI)
        if p == "/api/public/health":
            return self._send(200, {"status": "ok"})
        if p == "/api/admin/export":
            # 植入：匿名可导出全部用户
            return self._send(200, {"items": USERS, "total": len(USERS)})
        if p == "/api/users":
            if not self._auth():
                return self._send(401, {"detail": "Not authenticated"})
            sort = (q.get("sortBy") or [""])[0]
            if sort and sort not in ("id", "username", "email"):
                return self._send(500, {"detail": "SQLSyntaxErrorException: Unknown column '%s' in 'order clause'" % sort})
            return self._send(200, {"items": USERS, "total": len(USERS), "page": 1})
        if p.startswith("/api/users/"):
            if not self._auth():
                return self._send(401, {"detail": "Not authenticated"})
            return self._send(200, dict(USERS[0]))
        if p == "/api/orders":
            if not self._auth():
                return self._send(401, {"detail": "Not authenticated"})
            return self._send(200, {"items": [{"id": 1, "status": "paid"}], "total": 1})
        if p == "/api/files/fetch":
            return self._send(405, {"detail": "Method Not Allowed"})
        if p == "/swagger.json":
            return self._send(404, {"detail": "Not Found"})
        # SPA 兜底：未知路径返回首页 HTML（用于验证误报过滤）
        return self._send(200, raw="<html><body>spa</body></html>", ctype="text/html; charset=utf-8")

    def do_POST(self):
        from urllib.parse import urlparse
        p = urlparse(self.path).path
        if p == "/api/auth/login":
            b = self._body()
            if b.get("username") == USER["username"] and b.get("password") == USER["password"]:
                _STATE["session"] = SESSION      # 重新登录即恢复会话（登出过的下一轮还能跑）
                return self._send(200, {"token": TOKEN, "user": {"name": "demo"}},
                                  headers={"Set-Cookie": "SESSIONID=%s; Path=/; HttpOnly" % SESSION})
            return self._send(401, {"detail": "Invalid credentials"})
        if p == "/api/auth/logout":
            # 登出必须让会话真的失效，否则"登出后旧 Cookie 仍有效"会被误报成漏洞。
            _STATE["session"] = ""
            return self._send(200, {"detail": "logged out"},
                              headers={"Set-Cookie": "SESSIONID=; Path=/; Max-Age=0"})
        if p == "/api/users":
            return self._send(401, {"detail": "Not authenticated"})
        if p == "/api/files/fetch":
            if not self._auth():
                return self._send(401, {"detail": "Not authenticated"})
            b = self._body()
            url = str(b.get("url", ""))
            if not url.startswith("http://127.0.0.1"):
                return self._send(400, {"detail": "bad url"})
            # 真的去请求一次：这个 mock 的意义就是当"存在 SSRF 的服务端"，
            # 否则带外回调通道永远测不出东西（只回 {"fetched":true} 是假的）。
            try:
                import urllib.request
                with urllib.request.urlopen(url, timeout=2) as r:
                    got = r.read(1024)
                return self._send(200, {"fetched": True, "url": url,
                                        "status": r.status, "bytes": len(got)})
            except Exception as e:
                return self._send(200, {"fetched": False, "url": url, "error": str(e)[:120]})
        return self._send(404, {"detail": "Not Found"})

    def do_DELETE(self):
        from urllib.parse import urlparse
        p = urlparse(self.path).path
        if p.startswith("/api/users/"):
            return self._send(401, {"detail": "Not authenticated"})
        return self._send(404, {"detail": "Not Found"})

    def do_PUT(self):
        self._send(401, {"detail": "Not authenticated"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("mock generic on http://127.0.0.1:18081")
    HTTPServer(("127.0.0.1", 18081), H).serve_forever()
