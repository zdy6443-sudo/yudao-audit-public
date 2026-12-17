# -*- coding: utf-8 -*-
"""最小 HTTP 正向代理，只用来验证"请求确实走了代理"这件事。

只处理 http:// 的绝对 URI 转发（本项目靶场都是 http）；https 需要 CONNECT 隧道，
这里不实现，遇到就返回 501——真要走 https 请用 mitmproxy。

启动：python tests/mock_proxy.py [上游直连端口 18101]
自测：把 config 里 target.proxy 设成 http://127.0.0.1:18101，
      跑完看本进程 stdout 里的 "PROXY <METHOD> <URL>" 行数即为经过代理的请求数。
"""
import sys
import threading
import urllib.error
import urllib.request
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18101
COUNT = [0]
_lock = threading.Lock()


class P(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _relay(self):
        if not self.path.lower().startswith("http://"):
            if self.path.lower().startswith("https://"):
                return self._send(501, b"CONNECT not supported, use mitmproxy")
            return self._send(400, b"absolute URI required (this is a proxy)")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        with _lock:
            COUNT[0] += 1
            idx = COUNT[0]
        print("PROXY %s %s" % (self.command, self.path), flush=True)
        u = urlsplit(self.path)
        conn = HTTPConnection(u.hostname, u.port or 80, timeout=10)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        hdrs = {k: v for k, v in self.headers.items()
                if k.lower() not in ("proxy-connection", "proxy-authorization", "connection")}
        try:
            conn.request(self.command, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() in ("content-length", "transfer-encoding", "connection"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Via-Proxy", "mock-proxy#%d" % idx)
            self.end_headers()
            try:
                self.wfile.write(data)
            except Exception:
                pass
        except Exception as e:
            self._send(502, ("proxy upstream error: %s" % e).encode())
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    do_GET = _relay
    do_POST = _relay
    do_PUT = _relay
    do_DELETE = _relay


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), P)
    print("mock proxy listening on http://127.0.0.1:%d" % PORT, flush=True)
    srv.serve_forever()
