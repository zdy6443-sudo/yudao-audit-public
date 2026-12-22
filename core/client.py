# -*- coding: utf-8 -*-
"""HTTP 客户端：全局节流、熔断、登录态自动续期、Cookie 会话、代理、gzip 解压。纯标准库。"""
import base64, gzip, hashlib, http.cookiejar, json, threading, time, urllib.parse, urllib.request, urllib.error

# login() 在"只拿到会话 Cookie、没有 token"时的返回值，让 `if not client.login()`
# 这类老写法仍然成立；真实 token 请用 client.token()。
COOKIE_SESSION = "<cookie-session>"


class _CfgProxyHandler(urllib.request.ProxyHandler):
    """按配置走代理，bypass 只认配置里的名单。

    不能直接复用父类 proxy_open：它内部还有一步 proxy_bypass(req.host)，
    读的是**操作系统**的代理绕过表。Windows 默认带 <local>，于是 127.0.0.1
    和 localhost 永远直连——配置了 target.proxy 却一个包都没经过代理，
    而扫描器最常打的就是本地靶场，等于代理功能默认不生效。
    这里改成"配置说了算"：只有 proxy_bypass 里列出的 host 才直连。
    """

    def __init__(self, proxies, bypass):
        urllib.request.ProxyHandler.__init__(self, proxies)
        self._bypass = tuple(b.strip().lower() for b in (bypass or []) if b.strip())

    def proxy_open(self, req, proxy, type):
        orig_type = req.type
        host = (req.host or "").lower().split(":")[0]
        for b in self._bypass:
            if host == b or host.endswith("." + b):
                return None          # 返回 None 且不 set_proxy → 直连

        if "://" not in proxy:
            proxy = "http://" + proxy
        u = urllib.parse.urlsplit(proxy)
        scheme = (u.scheme or "http").lower()
        hostport = u.netloc.split("@")[-1]
        if u.username or u.password:
            raw = "%s:%s" % (urllib.parse.unquote(u.username or ""),
                             urllib.parse.unquote(u.password or ""))
            req.add_header("Proxy-authorization",
                           "Basic " + base64.b64encode(raw.encode()).decode("ascii"))
        req.set_proxy(hostport, scheme)
        if orig_type == scheme or orig_type == "https":
            return None              # 交给后续 Handler 发出去（已带代理信息）
        # 目标协议与代理协议不同（如 ftp 经 http 代理），得按代理的协议重开
        return self.parent.open(req, timeout=req.timeout)


class Client:
    def __init__(self, cfg):
        self.cfg = cfg
        self.base = cfg.base_url
        self.profile = cfg.profile
        self.tenant = str(cfg.get("target.tenant_id") or "")
        self.tenant_header = cfg.get("target.tenant_header") or ""
        self.auth_header = cfg.get("target.auth_header") or "Authorization"
        self.auth_scheme = (cfg.get("target.auth_scheme") or "").strip()
        self.token_path = (cfg.get("target.token_path") or "").strip()
        self.static_token = (cfg.get("target.token") or "").strip()
        # 会话通道与出网代理
        self.session_mode = (cfg.get("target.session_mode") or "auto").strip().lower()
        if self.session_mode not in ("token", "cookie", "auto"):
            self.session_mode = "auto"
        self.login_cookie = (cfg.get("target.login_cookie") or "").strip()
        self.proxy = (cfg.get("target.proxy") or "").strip()
        self.proxy_bypass = (cfg.get("target.proxy_bypass") or "")
        # 会话 Cookie 用标准库 CookieJar：它挂在 opener 上，能正确处理
        # "登录返回 302 + Set-Cookie → 自动跟随到首页"这种传统站点的流程。
        # 自己解析响应头是收不到 302 那一跳的 Set-Cookie 的（urllib 会吃掉中间响应）。
        self._jar = None if self.session_mode == "token" else http.cookiejar.CookieJar()
        self._opener = None
        self._opener_anon = None
        self.interval = float(cfg.get("scan.interval"))
        self.timeout = int(cfg.get("scan.timeout"))
        self.break_after = int(cfg.get("scan.break_after"))
        self.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
        self._rate_lock = threading.Lock()
        self._result_lock = threading.Lock()
        self._token_lock = threading.Lock()
        self._last = [0.0]
        self._fails = [0]
        self._open = [False]
        self._token = [self.static_token or None]
        self._logged_in = [bool(self.static_token)]
        self.requests_sent = 0
        self.circuit_events = 0
        # 留证：由 audit.py 注入 Evidence 实例。None 表示不留证（开销为零）。
        self.evidence = None
        # 离线响应检测器：与留证解耦，即使 evidence.enabled=false 也照常观察已抓响应。
        self.observations = None
        self.module_tag = ""     # 当前执行模块名，留证时打标，便于按模块归类复现
        # 防守验证矩阵：只记攻击/探测类模块的请求结果（模块/方法/路径/状态/防守动作）。
        self.defense_log = []
        self._internal = 0       # >0 表示正在执行登录/健康检查等内部请求，不计入矩阵

    def attach_evidence(self, ev):
        self.evidence = ev

    def attach_observations(self, collector):
        self.observations = collector

    @staticmethod
    def _body_text(d):
        if d is None:
            return ""
        if isinstance(d, str):
            return d
        try:
            return d.decode("utf-8", "replace")
        except Exception:
            return ""

    def _capture(self, method, path, url, headers, data, r, authed=None):
        """把一次真实请求交给离线检测器与留证器。任何异常都不能影响主流程。"""
        # 防守验证矩阵：仅攻击/探测类模块、非内部请求，记录可观测的防守动作。
        try:
            from core.defense import DEFENSE_MODULES, outcome_of
            if (self._internal == 0 and self.module_tag in DEFENSE_MODULES
                    and len(self.defense_log) < 20000):
                self.defense_log.append({
                    "module": self.module_tag,
                    "method": str(method or "GET").upper(),
                    "path": str(path or "")[:300],
                    "status": int(r.get("status") or 0),
                    "outcome": outcome_of(r),
                    "authed": bool(authed),
                })
        except Exception:
            pass
        if self.observations is not None:
            try:
                self.observations.observe(method, path, r.get("status"), headers, r)
            except Exception:
                pass
        if self.evidence is None:
            return
        try:
            self.evidence.add(method, path, url, headers, self._body_text(data), r,
                              module=self.module_tag)
        except Exception:
            pass

    # ---------- 状态 ----------
    @property
    def circuit_open(self):
        return self._open[0]

    def token(self):
        return self._token[0]

    def authed(self):
        """是否已持有登录态。

        模块用它决定"要不要跑需要登录的检查"。Cookie 会话下 token() 是 None，
        但仍然算已登录，所以判断登录态必须走这个口径，不能再直接看 token。
        """
        return bool(self._logged_in[0])

    # ---------- Cookie 会话 ----------
    def cookies(self):
        """当前会话 Cookie 快照（name→value）。token 模式下恒为空。"""
        out = {}
        if self._jar is None:
            return out
        try:
            for c in self._jar:
                out[c.name] = c.value
        except Exception:
            pass
        return out

    def cookie_header(self):
        c = self.cookies()
        return "; ".join("%s=%s" % (k, v) for k, v in c.items())

    def _session_cookie_ok(self):
        """cookie 模式下的登录成功判定。"""
        jar = self.cookies()
        if self.login_cookie:
            return any(self.login_cookie.lower() in k.lower() for k in jar)
        return bool(jar)

    def session_info(self):
        """给报告和摘要用的会话快照（不含凭据本体）。"""
        jar = self.cookies()
        return {"mode": self.session_mode,
                "token": bool(self._token[0]),
                "cookies": sorted(jar.keys())[:20],
                "proxy": self.proxy,
                "authed": self.authed()}

    def external_auth_headers(self):
        """给 nuclei 这类外部进程复用的认证头（token 优先，其次 Cookie）。"""
        h = {}
        tok = self._token[0]
        if tok:
            scheme = (self.auth_scheme or "").strip()
            h[self.auth_header] = (scheme + " " + tok).strip() if scheme else tok
            if self.tenant_header and self.tenant:
                h[self.tenant_header] = self.tenant
        elif self.session_mode != "token":
            ck = self.cookie_header()
            if ck:
                h["Cookie"] = ck
                if self.tenant_header and self.tenant:
                    h[self.tenant_header] = self.tenant
        return h

    # ---------- 出网通道 ----------
    def _get_opener(self, anon=False):
        """惰性构建 opener。没有配代理时与 urlopen 等价，行为不变。

        anon=True 返回**不带 Cookie** 的通道：Cookie 会话下，"匿名探测"不能用
        token=None 表达（那只是不发 Authorization），CookieJar 仍会自动带上会话，
        结果所有受保护接口都变成"匿名可访问"。所以匿名态必须走单独的 opener。
        """
        if anon:
            if self._opener_anon is not None:
                return self._opener_anon
        elif self._opener is not None:
            return self._opener
        with self._token_lock:
            if anon:
                if self._opener_anon is None:
                    self._opener_anon = self._build_opener(with_jar=False)
                return self._opener_anon
            if self._opener is None:
                self._opener = self._build_opener(with_jar=True)
            return self._opener

    def _build_opener(self, with_jar=True):
        handlers = []
        if with_jar and self._jar is not None:
            handlers.append(urllib.request.HTTPCookieProcessor(self._jar))
        if self.proxy:
            proxy = self.proxy
            if "://" not in proxy:
                proxy = "http://" + proxy
            bypass = [x for x in (self.proxy_bypass or "").split(",") if x.strip()]
            handlers.append(_CfgProxyHandler({"http": proxy, "https": proxy}, bypass))
        if with_jar and self.proxy:
            print("  出网代理: %s（bypass: %s）"
                  % (self._mask_proxy(proxy), ",".join(bypass) or "无"), flush=True)
        return urllib.request.build_opener(*handlers)

    @staticmethod
    def _mask_proxy(proxy):
        """日志里别打出代理密码。"""
        try:
            p = urllib.parse.urlsplit(proxy)
            if p.username or p.password:
                return "%s://<MASKED>@%s" % (p.scheme, p.netloc.split("@")[-1])
        except Exception:
            pass
        return proxy

    def _note_fail(self):
        self._fails[0] += 1
        if self._fails[0] >= self.break_after:
            self._open[0] = True
            self.circuit_events += 1
            print("    [熔断] 连续失败/5xx 达 %d 次，本批暂停发包" % self.break_after, flush=True)

    def _note_ok(self):
        self._fails[0] = 0

    def cooldown(self):
        """批次/模块之间的冷却恢复，避免一次瞬时故障让整轮扫描静默提前结束。"""
        self._fails[0] = 0
        self._open[0] = False

    def health_check(self):
        path = self.cfg.get("target.health_path") or ""
        if not path:
            err = self._reachable()
            print("    健康检查: 未配置 health_path，仅确认站点可达（%s）" % ("可达" if err else "不可达"),
                  flush=True)
            return err
        self._internal += 1
        try:
            r = self.req("GET", path, token=None, retry_auth=False)
        finally:
            self._internal -= 1
        ok = r["status"] == 200
        detail = (r.get("err") or "").strip().replace("URLError: <urlopen error ", "").rstrip(">")
        print("    健康检查: HTTP %s %s%s"
              % (r["status"], "正常" if ok else "异常",
                 " ｜ %s" % detail if detail and not ok else ""), flush=True)
        # 状态码 0 且配了代理：目标本身可能完全正常，是代理/隧道断了。
        # 这时如果只提示"确认目标可达"，使用者会去查错方向。
        if not ok and r["status"] == 0 and self.proxy:
            print("    出网代理不通或未能转发：%s（临时排除代理可把 target.proxy 置空）"
                  % self._mask_proxy(self.proxy), flush=True)
        return ok

    def _reachable(self):
        """不依赖业务接口的连通性探测：根路径能返回任意 HTTP 状态即视为可达。"""
        self._internal += 1
        try:
            r = self.req("GET", "/", token=None, retry_auth=False)
        finally:
            self._internal -= 1
        return r["status"] not in (0,)

    # ---------- 登录 ----------
    @staticmethod
    def _dig(obj, dotted):
        node = obj
        for part in dotted.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                return None
        return node

    @staticmethod
    def hash_password(pw, mode):
        """按前端口径对密码做预处理。

        不少国内平台登录前会在前端把密码摘要一次再提交（本目标就是 md5 小写），
        直接发明文会一直被拒为「密码错误」，是 generic 模式最常见的接入失败原因。
        """
        mode = (mode or "").strip().lower()
        if not pw or not mode:
            return pw
        if mode == "md5":
            return hashlib.md5(pw.encode("utf-8")).hexdigest()
        if mode in ("md5_upper", "md5upper"):
            return hashlib.md5(pw.encode("utf-8")).hexdigest().upper()
        if mode == "sha256":
            return hashlib.sha256(pw.encode("utf-8")).hexdigest()
        if mode == "base64":
            return base64.b64encode(pw.encode("utf-8")).decode()
        print("    [警告] 未知的 password_hash=%s，按明文提交" % mode, flush=True)
        return pw

    def login_body(self, username, password):
        """按配置生成登录体；login_body 支持 {username}/{password}/{tenant_id} 占位。"""
        tpl = self.cfg.get("target.login_body") or {}
        if not tpl:
            return {"username": username, "password": password, "language": "zh-CN"}
        rep = {"username": username or "",
               "password": self.hash_password(password or "",
                                              self.cfg.get("target.password_hash")),
               "tenant_id": self.tenant}

        def fill(v):
            if isinstance(v, dict):
                return {k: fill(x) for k, x in v.items()}
            if isinstance(v, list):
                return [fill(x) for x in v]
            if isinstance(v, str):
                for k, x in rep.items():
                    v = v.replace("{" + k + "}", str(x))
                return v
            return v

        return fill(tpl)

    def _extract_token(self, j):
        if not isinstance(j, dict):
            return None
        if self.token_path:
            return self._dig(j, self.token_path)
        for p in ("data.accessToken", "accessToken", "data.token", "token",
                  "access_token", "data.access_token", "result.token", "data.jwt",
                  "result.accessToken", "data.data.token"):
            v = self._dig(j, p)
            if isinstance(v, str) and v:
                return v
        return None

    def login(self, force=False):
        # 静态 token 模式：不登录、不续期（适合已有长效 token / Cookie 场景）
        if self.static_token:
            self._token[0] = self.static_token
            self._logged_in[0] = True
            return self.static_token
        if self._logged_in[0] and not force:
            # Cookie 会话下 token 是 None，但确实已登录；返回哨兵，
            # 否则调用方 `if not login()` 会误判成"没登录"，所有需要登录态的
            # 请求会直接短路成 no_token。
            return self._token[0] or COOKIE_SESSION
        with self._token_lock:
            if self._logged_in[0] and not force:
                return self._token[0] or COOKIE_SESSION
            path = self.cfg.get("target.login_path") or ""
            if not path:
                self._logged_in[0] = False
                return None
            body = self.login_body(self.cfg.get("target.username"), self.cfg.get("target.password"))
            method = (self.cfg.get("target.login_method") or "POST").upper()
            fmt = (self.cfg.get("target.login_format") or "json").lower()
            extra = self.cfg.get("target.login_headers") or {}
            if fmt == "form":
                raw = urllib.parse.urlencode(body)
                extra = dict(extra or {})
                extra["Content-Type"] = "application/x-www-form-urlencoded"
            # 登录是内部请求：不计入防守验证矩阵（模块首次请求触发的懒登录也一样）。
            self._internal += 1
            try:
                if fmt == "form":
                    r = self.req(method, path, raw=raw, token=None, retry_auth=False, extra=extra)
                else:
                    r = self.req(method, path, body=body, token=None, retry_auth=False, extra=extra)
            finally:
                self._internal -= 1
            j = r.get("json") or {}
            tok = self._extract_token(j)
            if tok:
                self._token[0] = tok
                self._logged_in[0] = True
            elif self.session_mode != "token" and r.get("status") and 200 <= int(r["status"]) < 300 \
                    and self._session_cookie_ok():
                # Cookie 会话：拿不到 token 但服务端发了会话 Cookie，同样算登录成功。
                # 这是 generic 模式对接传统站（JSESSIONID / PHPSESSID）的关键一步。
                self._token[0] = None
                self._logged_in[0] = True
            else:
                self._token[0] = None
                self._logged_in[0] = False   # 登录失败：下次调用重试，而不是沿用“已登录”状态静默降级为匿名
            return tok or (COOKIE_SESSION if self._logged_in[0] else None)

    def _need_relogin(self, r):
        if r.get("status") == 401:
            return True
        # Cookie 会话过期通常不是 401，而是 302 到登录页 / 返回登录 HTML。
        st = r.get("status") or 0
        if st in (301, 302, 303, 307, 308):
            loc = ""
            for k, v in (r.get("headers") or {}).items():
                if str(k).lower() == "location":
                    loc = str(v).lower()
                    break
            if any(w in loc for w in ("login", "signin", "sign-in", "passport", "sso", "auth/")):
                return True
        j = r.get("json") or {}
        if isinstance(j, dict) and j.get("code") in (401, "401"):
            return True
        m = str((j.get("msg") if isinstance(j, dict) else "") or (j.get("message") if isinstance(j, dict) else "") or "")
        if any(k in m for k in ("未登录", "登录已过期", "token 已过期", "Token已过期",
                                "token expired", "Token expired", "invalid token",
                                "Unauthorized", "unauthorized")):
            return True
        # Cookie 会话过期最常见的样子：urllib 跟随重定向后拿到一个 200 的登录页。
        # 判据取"页面里有密码输入框"，比匹配"登录"两个字可靠得多。
        if self.session_mode != "token" and st == 200:
            txt = (r.get("text") or "")[:4000].lower()
            if 'type="password"' in txt or "type='password'" in txt:
                return True
        return False

    # ---------- 请求 ----------
    def req(self, method, path, token="auto", body=None, raw=None, extra=None,
            base=None, timeout=None, retry_auth=True, no_cookie=False):
        if self._open[0]:
            return self._empty("circuit_open")
        with self._rate_lock:
            gap = self.interval - (time.time() - self._last[0])
            if gap > 0:
                time.sleep(gap)
            self._last[0] = time.time()
        root = base or self.base
        url = root + path if path.startswith("/") else path
        h = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Encoding": "gzip, deflate",
            "User-Agent": self.ua,
            "Origin": root,
            "Referer": root + "/",
            "Connection": "close",
        }
        if self.tenant_header and self.tenant:
            h[self.tenant_header] = self.tenant
        data = None
        if raw is not None:
            data = raw.encode("utf-8") if isinstance(raw, str) else raw
            h["Content-Type"] = "application/json;charset=UTF-8"
        elif body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            h["Content-Type"] = "application/json;charset=UTF-8"
        if token == "auto":
            state = self.login()
            if not state:
                # 需要登录态却拿不到凭据：直接判失败，避免把匿名响应误判成"鉴权缺口"造成误报
                self._note_fail()
                return self._empty("no_token")
            # Cookie 会话拿到的是哨兵，不是真 token——这时不能往 Authorization 里塞东西，
            # 会话是由 CookieJar 自动附加的 Cookie。
            use_token = None if state == COOKIE_SESSION else state
        else:
            use_token = token
        if use_token:
            tok = str(use_token)
            if self.auth_scheme and not tok.lower().startswith(self.auth_scheme.lower() + " "):
                tok = self.auth_scheme + " " + tok
            h[self.auth_header] = tok
        # Cookie 由 opener 上的 CookieJar 自动附加；调用方仍可用 extra={"Cookie": ...}
        # 显式指定（比如回放登出前的旧 Cookie），CookieJar 见到已有 Cookie 头就不再覆盖。
        if extra:
            h.update(extra)
        # 是否携带了凭据（token / Cookie / 自定义鉴权头）：防守矩阵据此区分
        # 「匿名攻击请求」与「登录态探测」，避免把正常登录态放行算成防守失效。
        caller_authed = bool(use_token) or token == "auto" or any(
            str(k).lower() in ("authorization", "cookie", "x-token", "x-auth-token",
                               "proxy-authorization")
            for k in (extra or {}))
        t0 = time.time()
        try:
            rq = urllib.request.Request(url, data=data, headers=h, method=method)
            resp = self._get_opener(anon=no_cookie).open(rq, timeout=timeout or self.timeout)
            try:
                b = resp.read()
                st, hd = resp.status, dict(resp.headers)
                # 多个 Set-Cookie 在 dict(headers) 里会被折叠成一条，
                # 单独用 get_all 保留全部，供 Cookie 属性分析在内存中判定。
                set_cookie = resp.headers.get_all("Set-Cookie") or []
                # 跟随重定向后的真实地址：302→登录页是 Cookie 会话最典型的"拒绝"形态，
                # 只记 status 会把它当成 200 正常响应。
                try:
                    final = resp.geturl()
                except Exception:
                    final = url
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
        except urllib.error.HTTPError as e:
            b, st, hd = e.read(), e.code, dict(e.headers)
            set_cookie = e.headers.get_all("Set-Cookie") or []
            final = url
        except Exception as e:
            self._note_fail()
            er = self._empty(type(e).__name__ + ": " + str(e)[:100], ms=int((time.time() - t0) * 1000))
            self._capture(method, path, url, h, data, er, authed=caller_authed)
            return er
        self.requests_sent += 1
        if 500 <= st < 600:
            self._note_fail()
        else:
            self._note_ok()
        if b[:2] == b"\x1f\x8b":
            try:
                b = gzip.decompress(b)
            except Exception:
                pass
        txt = b.decode("utf-8", "replace")
        try:
            j = json.loads(txt)
        except Exception:
            j = None
        r = {"status": st, "json": j, "text": txt, "len": len(b),
             "ms": int((time.time() - t0) * 1000), "headers": hd, "err": None,
             "url_final": final, "redirected": bool(final and final != url),
             "set_cookie": set_cookie}
        self._capture(method, path, url, h, data, r, authed=caller_authed)
        if retry_auth and token == "auto" and self._need_relogin(r):
            self.login(force=True)
            return self.req(method, path, token="auto", body=body, raw=raw,
                            extra=extra, base=base, timeout=timeout, retry_auth=False,
                            no_cookie=no_cookie)
        return r

    def _empty(self, err, ms=0):
        return {"status": 0, "json": None, "text": "", "len": 0,
                "ms": ms, "headers": {}, "err": err, "set_cookie": []}

    # ---------- 结果持久化 ----------
    def save_result(self, path, data):
        with self._result_lock:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1, default=str)


def code(r):
    j = r.get("json")
    return j.get("code") if isinstance(j, dict) else None


def msg(r):
    j = r.get("json")
    if isinstance(j, dict):
        for k in ("msg", "message", "error", "detail", "errmsg", "error_msg"):
            v = j.get(k)
            if isinstance(v, str) and v:
                return v[:120]
    return (r.get("text") or "")[:120]


def data(r):
    j = r.get("json")
    if not isinstance(j, dict):
        return None
    for k in ("data", "result", "rows", "list", "items", "payload"):
        if k in j:
            return j[k]
    return None


def ok(r):
    """统一“成功”判定，兼容芋道（code=0/成功中文）与通用 REST（HTTP 200 或 code=200）。

    特别注意 Cookie 会话站点：被拒绝时往往 302 到登录页，跟随后拿到 200 HTML。
    这种响应绝不能算"成功"，否则"登出后凭据仍有效""接口可越权访问"全成假阳性。
    """
    if r.get("status") != 200:
        return False
    if _login_page(r):
        return False
    j = r.get("json")
    if not isinstance(j, dict):
        return True
    c = j.get("code")
    if c is not None:
        if c in (0, 200, "0", "200", True):
            return True
        if isinstance(c, int) and 200 <= c < 300:
            return True
        return False
    if j.get("success") is False or j.get("error") or j.get("errors"):
        return False
    return True


def _login_page(r):
    """响应是否是登录页（含被重定向到登录页的情况）。"""
    try:
        from core import normalize as _nz
        fp = _nz.fingerprint(r)
        return bool(fp.get("login"))
    except Exception:
        return False


def denied(r):
    if r.get("status") in (401, 403):
        return True
    m = msg(r)
    return any(k in m for k in ("无权限", "未登录", "没有该操作权限", "拒绝访问", "Forbidden",
                                "Unauthorized", "Authentication required", "not logged in",
                                "permission denied", "access denied"))


def short(s, n=120):
    return (s or "").replace("\n", " ")[:n]
