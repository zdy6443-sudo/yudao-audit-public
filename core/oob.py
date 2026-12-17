# -*- coding: utf-8 -*-
"""带外（OOB）回调通道：把"疑似"变成"已确认"。

解决的问题
----------
盲打型漏洞（SSRF、盲 XXE、盲命令执行、反序列化）在响应里什么都不回显。
没有带外通道时只能靠间接信号猜，比如"接口返回 200 就怀疑 SSRF"，误报率高到
报告里只能写"需人工确认"。

做法：给每个探测点生成一个唯一 token，把 `http://<本机IP>:<端口>/oob/<token>`
注入到载荷里。目标服务器如果真的发起了请求，就会打到我们这里，带着那个只可能
由本次探测产生的 token——这条命中就是铁证，不需要再解释。

边界（必须明确，否则会被误当成"能打通外网"）
------------------------------------------
- 只做 **HTTP** 回调。DNS 回调需要自己维护权威 DNS，或者用 interactsh 这类服务，
  本项目不引入外部依赖，所以不实现。出网只放行 DNS 不放行 HTTP 的目标会漏。
- 监听在本机，**要求目标能访问到扫描机**。同网段/同内网可用；目标在公网而扫描机
  在 NAT 后面时收不到回调，此时命中为空不代表没有漏洞，只能说明"未观察到"。
- 端口要挑一个防火墙放行的；绑不上时自动退到随机端口，再不行就整轮关闭并说明。
"""
import json
import os
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TOKEN_RE = re.compile(r"(oob[0-9a-f]{12})", re.I)
HIT_HEADERS = ("user-agent", "referer", "x-forwarded-for", "x-real-ip",
               "content-type", "accept")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = b""
        if n:
            try:
                body = self.rfile.read(min(n, 8192))
            except Exception:
                body = b""
        try:
            self.server.owner.record(self.command, self.path, dict(self.headers),
                                     body, self.client_address)
        except Exception:
            pass
        payload = b"ok"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except Exception:
            pass

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_HEAD = _handle

    # 有些 SSRF 只会发 OPTIONS；LDAP/其他协议打进来时给个 400 也算收到
    def do_OPTIONS(self):
        self._handle()

    def do_CONNECT(self):
        self._handle()


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # 不能开 SO_REUSEADDR：Windows 下它允许两个进程绑同一个端口，连接会被随机
    # 分给其中一个，回调可能被打到另一个实例上——排查起来会非常见鬼。
    # 宁可绑失败退回随机端口，也不要"看起来在监听、其实收不到"。
    allow_reuse_address = False

    def __init__(self, addr, handler, owner):
        self.owner = owner
        ThreadingHTTPServer.__init__(self, addr, handler)


class OOB:
    """带外回调监听器。未启用时所有方法安全退化为空操作。"""

    def __init__(self, cfg, logger=print):
        self.cfg = cfg
        self.log = logger
        self.enabled = bool(cfg.get("oob.enabled", False))
        self.bind = (cfg.get("oob.bind") or "0.0.0.0").strip()
        self.want_port = int(cfg.get("oob.port") or 18110)
        self.wait = float(cfg.get("oob.wait") or 3)
        self.max_records = int(cfg.get("oob.max_records") or 500)
        self._public_host = (cfg.get("oob.public_host") or "").strip()
        self._srv = None
        self._thread = None
        self.port = 0
        self.host = ""
        self.reason = ""
        self._lock = threading.Lock()
        self._hits = []
        self._seen = {}          # token -> hit
        self._purposes = {}      # token -> 用途，报告里用来说明"哪个探测点打回来了"
        self._seq = [0]

    # ---------- 生命周期 ----------
    def start(self):
        if not self.enabled:
            self.reason = "未启用（oob.enabled=false）"
            return False
        for port in (self.want_port, 0):
            try:
                self._srv = _Server((self.bind, port), _Handler, self)
                self.port = self._srv.server_address[1]
                break
            except OSError as e:
                last = e
                self._srv = None
        if self._srv is None:
            self.enabled = False
            self.reason = "监听 %s:%s 失败：%s" % (self.bind, self.want_port, last)
            self.log("  带外回调: %s" % self.reason)
            return False
        self.host = self._guess_host()
        self._thread = threading.Thread(target=self._srv.serve_forever,
                                        kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()
        self.log("  带外回调: http://%s:%d/oob/<token>（等待 %ss）"
                 % (self.host, self.port, self.wait))
        return True

    def stop(self):
        if self._srv is not None:
            try:
                self._srv.shutdown()
                self._srv.server_close()
            except Exception:
                pass
            self._srv = None

    def _guess_host(self):
        """目标服务器该用哪个地址回连我们。

        public_host 优先；否则从"到目标的本地出口 IP"推断——UDP connect 不发包，
        只是让内核选路由，比自己猜网卡可靠。目标是回环地址时直接给 127.0.0.1。
        """
        if self._public_host:
            return self._public_host
        try:
            base = urlsplit(self.cfg.base_url)
            host = base.hostname or ""
            if host in ("127.0.0.1", "localhost", "::1"):
                return "127.0.0.1"
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect((host, base.port or 80))
                return s.getsockname()[0]
            finally:
                s.close()
        except Exception:
            return "127.0.0.1"

    # ---------- 载荷 ----------
    def new_token(self, purpose=""):
        with self._lock:
            self._seq[0] += 1
            n = self._seq[0]
        token = "oob%06x%06x" % (n & 0xFFFFFF, int(time.time() * 1000) & 0xFFFFFF)
        if purpose:
            self._purposes[token] = purpose
        return token

    def url(self, token, path=""):
        return "http://%s:%d/oob/%s%s" % (self.host, self.port, token, path)

    # ---------- 收取 ----------
    def record(self, method, path, headers, body, addr):
        m = TOKEN_RE.search(path or "")
        if not m:
            return
        token = m.group(1).lower()
        want = dict((k.lower(), v) for k, v in (headers or {}).items())
        rec = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "token": token,
            "method": method,
            "path": path,
            "remote": "%s:%s" % (addr[0], addr[1]) if addr else "",
            "headers": dict((k, want[k]) for k in HIT_HEADERS if k in want),
            "body": (body or b"")[:512].decode("utf-8", "replace"),
        }
        with self._lock:
            if len(self._hits) >= self.max_records:
                return
            self._hits.append(rec)
            self._seen.setdefault(token, rec)

    def hits(self, tokens=None):
        with self._lock:
            rows = list(self._hits)
        if tokens is None:
            return rows
        s = set(t.lower() for t in tokens)
        return [r for r in rows if r["token"] in s]

    def wait_for(self, tokens, timeout=None):
        """等这些 token 命中。返回命中的记录列表（可能为空）。"""
        if not tokens:
            return []
        tokens = set(t.lower() for t in tokens)
        deadline = time.time() + (self.wait if timeout is None else timeout)
        while True:
            got = self.hits(tokens)
            if got:
                return got
            if time.time() >= deadline:
                return []
            time.sleep(0.15)

    def summary(self):
        with self._lock:
            return {"enabled": bool(self.enabled), "listen": "http://%s:%d" % (self.host, self.port)
                    if self.port else "", "hits": len(self._hits),
                    "reason": self.reason}

    def flush(self, outdir):
        """命中落到留证目录，和原始报文放一起。"""
        if not self._hits:
            return ""
        try:
            os.makedirs(outdir, exist_ok=True)
            path = os.path.join(outdir, "oob_hits.jsonl")
            with open(path, "a", encoding="utf-8", errors="replace") as f:
                for r in self._hits:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
            return path
        except Exception:
            return ""
