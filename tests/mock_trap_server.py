# -*- coding: utf-8 -*-
"""陷阱目标 mock：复刻本次实战中让判定失效的四种反常识行为。

用途：验证 api_probe 的基线差分判定在"没有任何针对性关键字配置"时仍能判对。

四个陷阱：
  1. SPA 全量回退：任意未知路径都返回同一份 index.html，HTTP 200；
  2. 鉴权失败不返 401，而是 URL 200 + {"resultCode":"NO_LOGIN","code":-4}；
  3. 只支持 POST 的接口被 GET 打，返回 code=-99999 而不是 405；
  4. 参数类型转换失败回显 Spring 堆栈。

启动：python tests/mock_trap_server.py 8899
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

SPA = ("<!DOCTYPE html><html><head><meta charset=utf-8><title>能源监测平台</title>"
       "</head><body><div id=\"app\"></div><script src=\"/js/index.a1b2c3.js\"></script></body></html>")

DENY = {"resultCode": "NO_LOGIN", "message": "您未登录，请登录！", "code": -4, "success": False}
METHOD = {"code": -99999, "message": "Request method 'GET' not supported", "success": False}
TYPE_ERR = {"code": -1, "message": "Failed to convert value of type 'java.lang.String' to "
                                   "required type 'java.lang.Long'; nested exception is "
                                   "java.lang.NumberFormatException"}
PAYLOAD = {"resultCode": "SUCCESS", "message": None, "code": 0, "success": True,
           "data": {"list": [{"id": 1, "name": "电表-001", "enterpriseId": 15},
                             {"id": 2, "name": "网关-002", "enterpriseId": 15}], "total": 2}}

TOKEN = "trap-token-abc123"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj=None, status=200, raw=None, ctype="application/json;charset=UTF-8"):
        if raw is not None:
            body = raw
        elif isinstance(obj, str):
            body = obj.encode("utf-8")
            ctype = "text/html;charset=UTF-8"
        else:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        return (self.headers.get("token") or "") == TOKEN

    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        if p == "/api/login":
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            if body.get("username"):
                self._send({"code": 0, "data": {"token": TOKEN, "userId": 25}})
            else:
                self._send({"code": -1, "message": "账号不能为空"})
            return
        if p == "/api/postonly/save":
            self._send({"code": 0, "data": {"saved": True}} if self.authed() else DENY)
            return
        self._send(SPA)

    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            self._send(SPA)
            return
        # 陷阱 2：受保护接口，匿名返回 200 + 未登录文案
        if p.startswith("/api/protected"):
            self._send(PAYLOAD if self.authed() else DENY)
            return
        # 对照：真正无鉴权的接口
        if p.startswith("/api/open"):
            self._send(PAYLOAD)
            return
        # 陷阱 3：只允许 POST，GET 返回业务码而不是 405
        if p == "/api/postonly/save":
            self._send(METHOD)
            return
        # 陷阱 4：类型转换异常
        if p.startswith("/api/bad"):
            self._send(TYPE_ERR)
            return
        # 文件流：未鉴权可直接下载
        if p.startswith("/api/file/get"):
            self._send(raw=b"\x89PNG\r\n\x1a\n" + b"\x00" * 64, ctype="image/png")
            return
        # 陷阱 1：其余一律 SPA 回退
        self._send(SPA)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    print("陷阱目标已启动: http://127.0.0.1:%d" % port, flush=True)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
