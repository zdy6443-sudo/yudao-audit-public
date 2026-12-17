# -*- coding: utf-8 -*-
"""传统 Web 应用 mock：只认 Cookie 会话，不发 token。

用途：验证 target.session_mode=cookie 这条链路，即 generic 模式对接
JSESSIONID / PHPSESSID 这类站点的真实阻塞点。

与 tests/mock_server.py（芋道，token 鉴权）的区别：
  - 登录返回 302 + Set-Cookie，token 在响应体里根本不存在；
  - 受保护接口只认 Cookie: JSESSIONID，不认 Authorization；
  - 会话过期后重定向到登录页（200 HTML + 密码框），而不是返回 401 JSON。

启动：python tests/mock_cookie_server.py    端口 18100
"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, parse_qsl

PORT = 18100
SESSIONS = set()          # 有效会话 id
_lock = threading.Lock()

LOGIN_PAGE = """<!DOCTYPE html><html><head><title>企业管理系统 - 登录</title></head>
<body><h1>请登录</h1>
<form method="post" action="/login">
  <input name="username" type="text" />
  <input name="password" type="password" />
  <button type="submit">登录</button>
</form></body></html>"""

INDEX_PAGE = """<!DOCTYPE html><html><head><title>企业管理系统</title></head>
<body><h1>工作台</h1><script src="/static/app.js"></script></body></html>"""

USERS = {
    "1": {"id": 1, "name": "张三", "mobile": "13800000001", "dept": "研发"},
    "2": {"id": 2, "name": "李四", "mobile": "13800000002", "dept": "财务"},
    "3": {"id": 3, "name": "王五", "mobile": "13800000003", "dept": "安全"},
}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    # ---------- 工具 ----------
    def _send(self, status, body, ctype="application/json;charset=UTF-8", cookies=None, extra=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for c in (cookies or []):
            self.send_header("Set-Cookie", c)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except Exception:
            pass

    def _json(self, status, obj, cookies=None, extra=None):
        self._send(status, json.dumps(obj, ensure_ascii=False), cookies=cookies, extra=extra)

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _sid(self):
        return self._cookies().get("JSESSIONID") or ""

    def _authed(self):
        sid = self._sid()
        with _lock:
            return bool(sid) and sid in SESSIONS

    # ---------- 路由 ----------
    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p in ("/", "/index"):
            return self._send(200, INDEX_PAGE, "text/html;charset=UTF-8")

        if p == "/login":
            return self._send(200, LOGIN_PAGE, "text/html;charset=UTF-8")

        if p == "/api/public/ping":
            return self._json(200, {"code": 0, "data": "pong"})

        # 下面全部要求会话
        if not self._authed():
            # 真实系统多半是重定向到登录页，这里给 302 让客户端练一遍跟随
            return self._send(302, "", extra={"Location": "/login"})

        if p == "/api/me":
            return self._json(200, {"code": 0, "data": {
                "roles": [{"code": "admin"}],
                "permissions": ["system:user:query", "system:config:query"]}})

        if p == "/api/user/list":
            return self._json(200, {"code": 0, "data": {"total": len(USERS),
                                                        "list": list(USERS.values())}})

        if p == "/api/user/detail":
            uid = (q.get("id") or ["1"])[0]
            # 越权点：不校验 id 归属，任意 id 都能读
            return self._json(200, {"code": 0, "data": USERS.get(uid) or {}})

        if p == "/api/admin/config":
            return self._json(200, {"code": 0, "data": {
                "dbHost": "db.example.internal", "dbUser": "root", "dbPassword": "P@ssw0rd",
                "jwtSecret": "change-me-in-prod"}})

        if p == "/actuator/env":
            return self._json(200, {"activeProfiles": ["prod"],
                                    "propertySources": [{"name": "systemEnvironment"}]})

        return self._json(404, {"code": 404, "msg": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        p = u.path
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        ctype = (self.headers.get("Content-Type") or "").lower()
        form = dict(parse_qsl(raw)) if "form-urlencoded" in ctype else {}

        if p == "/login":
            # 只接受表单登录（传统框架默认如此），JSON 登录体直接当失败
            user = form.get("username") or ""
            pwd = form.get("password") or ""
            if user == "admin" and pwd == "admin123":
                sid = "SID%08X" % int(time.time() * 1000 % 0xFFFFFFF)
                with _lock:
                    SESSIONS.add(sid)
                # 关键：会话在 302 的 Set-Cookie 里下发，响应体是空的
                return self._send(302, "", extra={"Location": "/index"},
                                  cookies=["JSESSIONID=%s; Path=/; HttpOnly" % sid])
            return self._send(200, LOGIN_PAGE.replace("请登录", "用户名或密码错误"),
                              "text/html;charset=UTF-8")

        if p == "/logout":
            sid = self._sid()
            with _lock:
                SESSIONS.discard(sid)
            return self._json(200, {"code": 0, "msg": "已登出"},
                              cookies=["JSESSIONID=; Path=/; Max-Age=0"])

        if not self._authed():
            return self._json(401, {"code": 401, "msg": "未登录"})
        return self._json(200, {"code": 0, "msg": "ok"})

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        if not self._authed():
            return self._json(401, {"code": 401, "msg": "未登录"})
        return self._json(200, {"code": 0})

    do_DELETE = do_PUT


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print("cookie mock listening on http://127.0.0.1:%d" % PORT, flush=True)
    srv.serve_forever()
