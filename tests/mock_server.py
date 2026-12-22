# -*- coding: utf-8 -*-
"""本地 mock 芋道平台，仅用于验证审计框架的 10 个模块，不对真实目标发包。

刻意植入了几处漏洞供检测：
  - 首页引用 JS，JS 内含新接口路径（供 api_discovery）
  - /v3/api-docs 返回 OpenAPI paths（供 api_discovery）
  - /system/user/page 的 DELETE/PUT 匿名放行而 GET 拒绝（供 method_auth）
  - /system/user/get?id= 不校验归属（供 idor）
  - JWT 使用 HS256 且载荷含 mobile（供 session_security）
  - logout 后旧 token 仍有效（供 session_security）
  - 参数 keyword 回显 XSS payload、id 触发 SQL 错误（供 param_fuzz）
"""
import base64, hashlib, hmac, json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

PORT = 18099
BUCKET = "demo-bucket"
PEM_KEY = "20260416/apiclient_key_mock.pem"
USERS = {1: "admin", 2: "victim_user", 3: "another_user"}

XML = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>%s</Name><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
<Contents><Key>%s</Key><LastModified>2026-12-07T00:00:00.000Z</LastModified><Size>1704</Size></Contents>
</ListBucketResult>""" % (BUCKET, PEM_KEY)

JS_CODE = """
var api = {
  list: '/admin-api/system/dynamic/newlist',
  export: '/admin-api/infra/dynamic/export',
  stats: '/admin-api/system/statistics/overview'
};
fetch('/admin-api/system/user/page'); request({url:'/app-api/mall/order/list'});
"""


def make_jwt():
    def b(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    h = {"alg": "HS256", "typ": "JWT"}
    p = {"uid": 1, "username": "admin", "mobile": "13800000000", "exp": int(time.time()) + 7200}
    signing = b(h) + "." + b(p)
    # 刻意使用弱密钥 "secret" 签名，供 SESS-06 离线弱密钥检测回归
    sig = base64.urlsafe_b64encode(
        hmac.new(b"secret", signing.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return signing + "." + sig


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", headers=None):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _json(self, obj, headers=None):
        self._send(200, json.dumps(obj, ensure_ascii=False), "application/json", headers)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
        except Exception:
            return {}

    def _token(self):
        a = self.headers.get("Authorization", "")
        return a[7:] if a.startswith("Bearer ") else ""

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)
        if p == "/":
            return self._send(200, '<html><script src="/static/app.js"></script></html>', "text/html")
        if p == "/static/app.js":
            return self._send(200, JS_CODE, "application/javascript")
        if p in ("/v3/api-docs", "/v2/api-docs"):
            # 带完整参数与请求体的 OpenAPI v3 文档，供 swagger_cases 解析
            doc = {
                "openapi": "3.0.1",
                "info": {"title": "mock yudao api", "version": "1.0"},
                "servers": [{"url": "/"}],
                "paths": {
                    "/admin-api/system/docfromswagger/list": {
                        "get": {"summary": "文档接口列表", "tags": ["系统"],
                                "parameters": [
                                    {"name": "pageNo", "in": "query", "schema": {"type": "integer"}, "required": False},
                                    {"name": "pageSize", "in": "query", "schema": {"type": "integer"}},
                                    {"name": "keyword", "in": "query", "schema": {"type": "string"}}]},
                        "post": {"summary": "新增文档接口", "tags": ["系统"],
                                 "requestBody": {"content": {"application/json": {
                                     "schema": {"type": "object", "properties": {
                                         "name": {"type": "string"},
                                         "remark": {"type": "string"},
                                         "sort": {"type": "integer"}}}}}}}
                    },
                    "/admin-api/system/docfromswagger/detail": {
                        "get": {"summary": "接口详情", "tags": ["系统"],
                                "parameters": [
                                    {"name": "id", "in": "path", "schema": {"type": "integer"}, "required": True},
                                    {"name": "mobile", "in": "query", "schema": {"type": "string"}}]},
                        "delete": {"summary": "删除接口", "tags": ["系统"],
                                   "parameters": [
                                       {"name": "id", "in": "query", "schema": {"type": "integer"}, "required": True}]}
                    },
                    "/admin-api/infra/swagger-cases/create": {
                        "post": {"summary": "创建用例", "tags": ["基础设施"],
                                 "requestBody": {"content": {"application/json": {
                                     "schema": {"$ref": "#/components/schemas/CaseReq"}}}}}
                    }
                },
                "components": {"schemas": {
                    "CaseReq": {"type": "object", "properties": {
                        "title": {"type": "string"}, "content": {"type": "string"},
                        "enabled": {"type": "boolean"}}}
                }}
            }
            return self._json(doc)
        if p.endswith("/captcha/get"):
            return self._json({"code": 0, "data": {}})
        if p.endswith("/get-permission-info"):
            o = self.headers.get("Origin", "")
            return self._json({"code": 0, "data": {"roles": [{"code": "super_admin"}],
                                                   "permissions": ["p1", "p2"]}},
                              {"Access-Control-Allow-Origin": o,
                               "Access-Control-Allow-Credentials": "true"})
        if p.endswith("/presigned-url"):
            url = "http://127.0.0.1:%d/%s/test/a.html?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=86400" % (PORT, BUCKET)
            return self._json({"code": 0, "data": {"uploadUrl": url, "configId": 28}})
        if p == "/%s/" % BUCKET:
            return self._send(200, XML, "application/xml")
        if p.endswith(".pem"):
            return self._send(200, "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----",
                              "application/octet-stream")
        if p.endswith("/user/page"):
            uname = (q.get("username") or [""])[0]
            # 参数 Fuzz：keyword 回显 XSS
            kw = (q.get("keyword") or [""])[0]
            if "<script>" in kw or "onerror=alert" in kw:
                return self._send(200, json.dumps({"code": 0, "data": {"list": [], "kw": kw}}, ensure_ascii=False))
            return self._json({"code": 0, "data": {"total": 3 if not uname else 1,
                                                   "list": ([{"id": i, "username": n} for i, n in USERS.items()]
                                                            if not uname else
                                                            [{"id": 900, "username": uname}])}})
        if p.endswith("/user/get.json"):
            # 鉴权绕过场景：.json 后缀命中旧版后缀匹配，绕过 /user/get 的登录校验
            return self._json({"code": 0, "data": {"id": 1, "username": "admin",
                                                   "mobile": "138****0000"}})
        if p.endswith("/user/get") or p.endswith("/role/get") or p.endswith("/dept/get") or p.endswith("/notice/get"):
            uid = int((q.get("id") or ["0"])[0])
            # IDOR：任何登录态都能读他人信息
            if self._token() and uid in USERS:
                # 认证态下回显身份证字段，供 PII-01（信息级，需结合数据分级判断）回归
                return self._json({"code": 0, "data": {"id": uid, "username": USERS[uid],
                                                       "mobile": "138****0000",
                                                       "idCard": "110101199001010015"}})
            return self._json({"code": 401, "msg": "未登录"})
        if p.endswith("/list") or p.endswith("/page") or p.endswith("/query") or p.endswith("/search"):
            # 参数 Fuzz：id 触发 SQL 错误
            v = (q.get("id") or [""])[0]
            if "UNION" in v or "'" in v:
                return self._json({"code": 500, "msg": "nested exception: BadSqlGrammar error in your SQL syntax"})
            return self._json({"code": 0, "data": {"list": []}})
        if p == "/doc.html" or p.endswith("/v3/api-docs") or p.endswith("/actuator/env"):
            return self._send(200, "<html>spa fallback</html>", "text/html")
        return self._json({"code": 404, "msg": "not found"})

    def do_POST(self):
        p = urlparse(self.path).path
        body = self._body()
        if p.endswith("/auth/login"):
            if "wrongpass" in str(body.get("password", "")):
                return self._json({"code": 1002000000, "msg": "登录失败，账号或密码不正确"})
            # 刻意下发缺 HttpOnly/Secure/SameSite 的会话 Cookie，供 SESS-05 回归
            return self._json({"code": 0, "data": {"accessToken": make_jwt()}},
                              {"Set-Cookie": "SESSIONID=mock-session-value; Path=/"})
        if p.endswith("/auth/register"):
            return self._json({"code": 0, "data": {"id": 901}})
        if p.endswith("/auth/logout"):
            # 登出返回成功，但旧 token 仍有效（制造漏洞）
            if not self._token():
                return self._json({"code": 401, "msg": "未登录"})
            return self._json({"code": 0})
        if p.endswith("/user/page") or p.endswith("/role/page"):
            # 方法维度鉴权缺口：写方法匿名放行
            return self._json({"code": 0, "data": {"list": []}})
        return self._json({"code": 404, "msg": "not found"})

    def do_PUT(self):
        p = urlparse(self.path).path
        if p.endswith("/user/page") or p.endswith("/role/page") or p.endswith("/dept/list"):
            return self._json({"code": 0, "data": {"updated": 1}})  # 匿名放行缺口
        return self._send(403, "<Error><Code>AccessDenied</Code></Error>", "application/xml")

    def do_DELETE(self):
        p = urlparse(self.path).path
        if p.endswith("/user/page") or p.endswith("/menu/list"):
            return self._json({"code": 0, "data": {"deleted": 1}})  # 匿名放行缺口
        if "/user/delete" in p:
            return self._json({"code": 0})  # 探针账号清理
        return self._json({"code": 403, "msg": "forbidden"})

    def do_PATCH(self):
        return self._json({"code": 403, "msg": "forbidden"})


if __name__ == "__main__":
    print("mock server on http://127.0.0.1:%d" % PORT, flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
