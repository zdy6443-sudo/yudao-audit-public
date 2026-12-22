# -*- coding: utf-8 -*-
"""会话安全：JWT 载荷/算法、登出后 token 是否失效、并发登录、CSRF。

登出测试会真实调用 logout 使当前 token 失效，因此放在模块执行顺序末尾附近，
并在结束后重新登录恢复 token，避免影响 storage/nuclei 等后续模块。
"""
import base64, json, time

from .base import BaseModule
from core.client import code, msg, data, short, ok
from core.findings import Finding
from core import jwt_check

PERM_PATH = "/admin-api/system/auth/get-permission-info"


def _b64decode(s):
    try:
        s += "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s).decode("utf-8", "replace")
    except Exception:
        return ""


class SessionSecurityModule(BaseModule):
    name = "session_security"

    def run(self):
        if not self.cfg.get("session.enabled", True):
            self.log("已在配置中关闭")
            return
        if "session_security" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        out = {}
        if self.cfg.get("session.check_jwt", True):
            out["jwt"] = self._jwt()
        if self.cfg.get("session.check_concurrent", True):
            out["concurrent"] = self._concurrent()
        if self.cfg.get("session.check_csrf", True):
            out["csrf"] = self._csrf()
        self.R["session_security"] = out
        self.save()
        self._logout_test()   # 放最后，会轮换 token
        self._analyze(out)

    def _jwt(self):
        tok = self.c.token() or ""
        parts = tok.split(".")
        self.log("JWT 检查：%d 段" % len(parts))
        if len(parts) != 3:
            if not tok and self.c.authed():
                return {"is_jwt": False,
                        "note": "Cookie 会话，无 JWT 可分析（这项检查仅对 token 会话有意义）"}
            return {"is_jwt": False, "note": "token 非标准 JWT 三段结构"}
        header = _b64decode(parts[0])
        payload = _b64decode(parts[1])
        try:
            h = json.loads(header)
        except Exception:
            h = {}
        try:
            p = json.loads(payload)
        except Exception:
            p = {}
        sensitive = [k for k in p if k.lower() in ("password", "pwd", "secret", "idcard", "mobile")]
        alg = h.get("alg", "")
        self.log("  alg=%s 敏感字段=%s" % (alg, sensitive))
        return {"is_jwt": True, "alg": alg, "header": h,
                "payload_keys": list(p.keys()), "sensitive_keys": sensitive,
                "has_exp": "exp" in p, "exp": p.get("exp"),
                "exp_issue": jwt_check.check_expiry(p)}

    def _perm(self):
        """受保护接口：优先 target.permission_path；否则从 api_probe 的判定里挑
        一条「匿名被拒、登录态可用」的接口；最后才退回 Swagger 里第一个 GET 接口。

        早先直接取「Swagger 里第一个 GET 接口」：如果它恰好是公开接口（登录页、
        验证码、公告），登出后拿旧凭据请求照样 200，会被误判成
        「登出后凭据仍然有效」。必须是确认过匿名会被拒的接口，结论才成立。
        """
        p = self.cfg.get("target.permission_path") or ""
        if p:
            return p
        from core.verdict import GATED
        for x in self.R.get("api_probe", []):
            if x.get("verdict") != GATED:
                continue
            if x.get("admin_html") or x.get("admin_status") != 200:
                continue
            if x.get("admin_code") not in (0, None):
                continue
            return x.get("req_path") or self.upath(x.get("path"))
        from core.cases import load_cases
        cases, _ = load_cases(self.cfg)
        for c in cases:
            if str(c.get("method", "")).upper() == "GET" and c.get("path"):
                if not any(x.get("in") == "path" for x in (c.get("params") or [])):
                    return c["path"]
        return ""

    @staticmethod
    def _credential_valid(r):
        """旧凭据还能访问受保护接口才算；HTTP 200 的 HTML 是 SPA/错误页兜底，不算。"""
        t = (r.get("text") or "")[:120].lower()
        if "<html" in t or "<!doctype" in t:
            return False
        return ok(r)

    def _concurrent(self):
        """并发登录：两次登录拿到的 token 是否相同 / 旧 token 是否仍有效。"""
        t1 = self.c.token()
        t2 = self.c.login(force=True)
        rows = []
        perm = self._perm()
        if t1 and t2 and perm:
            old = self.c.req("GET", perm, token=t1, retry_auth=False)
            rows.append({"token1_valid_after_login2": self._credential_valid(old),
                         "token_same": t1 == t2, "msg": short(msg(old), 40)})
        self.log("  并发登录：旧token仍有效=%s" % (rows[0]["token1_valid_after_login2"] if rows else "?"))
        return rows

    def _logout_path(self):
        p = self.cfg.get("session.logout_path") or ""
        if not p and self.is_yudao():
            p = "/admin-api/system/auth/logout"
        return p

    def _csrf(self):
        """CSRF：带浏览器 Origin、无 Authorization 的写请求是否被拒。

        探针必须打在一个**本来需要鉴权**的写接口上，"无 token 也能调用"才说明问题。
        登出接口天然匿名，拿它当探针必然得出"无 token 可调用"——那不是漏洞，
        是登出接口的语义。所以要求显式配置 session.csrf_path，没配就如实说明测不了。
        """
        logout = self._logout_path()
        path = (self.cfg.get("session.csrf_path") or "").strip()
        if not path:
            self.log("  跳过 CSRF（未配置 session.csrf_path：登出接口无需鉴权，不能当探针）")
            return {"skipped": True,
                    "reason": "未配置 session.csrf_path（代表性写接口），登出接口不能用于判定 CSRF"}
        cookie_before = self.c.cookie_header()
        r = self.c.req("POST", path, token=None,
                       extra={"Origin": "http://evil.example", "Cookie": "JSESSIONID=fake"})
        # 探这一发有副作用：服务端通常会顺手清 Cookie（Set-Cookie: JSESSIONID=; Max-Age=0），
        # 浏览器行为下我们自己的会话也跟着没了。只在"确实被清掉"时补一次登录，
        # 避免 token 目标上白多一次请求。
        if cookie_before and not self.c.cookie_header():
            self.c.login(force=True)
        h = r.get("headers") or {}
        same_site = h.get("Set-Cookie", "")
        head = (r.get("text") or "")[:120].lower()
        is_html = "<html" in head or "<!doctype" in head
        self.log("  CSRF：无 token 写请求 HTTP %s" % r["status"])
        return {"path": path, "success": ok(r),
                "write_without_token_status": r["status"], "code": code(r),
                "msg": short(msg(r), 40), "is_html": is_html,
                "set_cookie": short(same_site, 100)}

    def _logout_test(self):
        """登出后旧凭据是否仍可访问受保护接口。"""
        if "logout_test" in self.R:
            return
        logout = self._logout_path()
        old = self.c.token()
        old_cookie = self.c.cookie_header()      # Cookie 会话下这就是"旧凭据"
        perm = self._perm()
        if not perm or not logout:
            self.R["logout_test"] = {"testable": False, "reason": "未找到受保护接口或登出接口，无法验证登出后凭据是否失效"}
            self.save()
            self.log("  跳过登出失效测试（未找到受保护接口或未配置登出接口）")
            return
        if not old and not old_cookie:
            self.R["logout_test"] = {"testable": False, "reason": "既无 token 也无会话 Cookie，无从验证"}
            self.save()
            self.log("  跳过登出失效测试（无可用凭据）")
            return
        lr = self.c.req("POST", logout, token="auto", body={})
        # token 与 Cookie 是两条独立通道，登出可能只吊销其中一条。
        # 只测一条的话（早先的实现：有 token 就只测 token），另一条还活着的
        # 会话就漏过去了；回放 Cookie 必须用登出前的值，jar 可能已被服务端清掉，
        # 否则"登出后仍可访问"会被错误地判成安全。
        checks = {}
        if old:
            a = self.c.req("GET", perm, token=old, retry_auth=False)
            checks["token"] = {"still_valid": self._credential_valid(a), "msg": short(msg(a), 40)}
        if old_cookie:
            a = self.c.req("GET", perm, token=None, retry_auth=False,
                           extra={"Cookie": old_cookie})
            checks["cookie"] = {"still_valid": self._credential_valid(a), "msg": short(msg(a), 40)}
        primary = "cookie" if (old_cookie and not old) else "token"
        row = {"logout_code": code(lr), "logout_status": lr["status"],
               "credential": primary,
               "testable": lr["status"] in (200, 201, 204, 302, 401, 403),
               "checks": checks,
               "old_token_still_valid": bool((checks.get("token") or {}).get("still_valid")),
               "old_cookie_still_valid": bool((checks.get("cookie") or {}).get("still_valid")),
               "after_msg": (checks.get(primary) or {}).get("msg", "")}
        self.R["logout_test"] = row
        self.save()
        for name, ck in checks.items():
            self.log("  登出后旧%s: %s" % ("Cookie" if name == "cookie" else "token",
                                          "仍有效" if ck["still_valid"] else "已失效"))
        # 重新登录恢复登录态供后续模块使用
        self.c.login(force=True)

    def _analyze(self, out):
        jwt = out.get("jwt") or {}
        if (jwt.get("alg") or "").upper() == "NONE":
            self.F.add(Finding(
                "SESS-01", "JWT 使用 none 算法", "严重",
                "JWT 头 alg=none，攻击者可伪造任意身份 token。",
                "JWT header: `%s`" % json.dumps(jwt.get("header"), ensure_ascii=False),
                "可完全绕过身份认证。",
                "服务端强制校验签名算法白名单（RS256/HS256），拒绝 none。",
                category="会话", target=self.c.base))
        if jwt.get("sensitive_keys"):
            self.F.add(Finding(
                "SESS-02", "JWT 载荷包含敏感字段", "中危",
                "JWT 载荷中出现敏感字段：%s。JWT 仅 Base64 编码，客户端可解码。" % jwt["sensitive_keys"],
                "payload keys: %s" % jwt.get("payload_keys"),
                "敏感信息泄露；若为密码哈希可离线爆破。",
                "JWT 只放非敏感声明（用户ID、角色、过期时间），敏感数据留在服务端。",
                category="会话", target=self.c.base))

        lt = self.R.get("logout_test") or {}
        _stale = []
        for name, label in (("token", "token"), ("cookie", "Cookie")):
            ck = (lt.get("checks") or {}).get(name) or {}
            if ck.get("still_valid"):
                _stale.append((label, ck.get("msg", "")))
        if _stale and lt.get("testable"):
            detail = "\n".join(
                "- 登出后用旧 %s 请求 `%s` → 仍返回成功，%s" % (lbl, self._perm(), m)
                for lbl, m in _stale)
            self.F.add(Finding(
                "SESS-03", "登出后旧凭据仍然有效", "高危",
                "调用 logout 后，原 %s 仍可访问受保护接口，服务端未做吊销/黑名单。"
                % " 与 ".join(lbl for lbl, _ in _stale),
                "logout code=%s\n%s" % (lt["logout_code"], detail),
                "凭据泄露后即使受害者登出也无法使其失效，会话劫持风险持续存在。",
                "1. 服务端维护 token 黑名单/会话状态，登出即失效。\n"
                "2. token 有效期缩短（如 2 小时）+ 刷新令牌机制。\n"
                "3. 关键操作二次校验。",
                category="会话", target=self.c.base))
        else:
            if lt.get("testable"):
                done = [("Cookie" if k == "cookie" else "token")
                        for k in (lt.get("checks") or {})]
                self.safe("S-16", "登出凭据失效",
                          "登出后旧 %s 均已失效" % " / ".join(done))
            else:
                self.safe("S-16", "登出凭据失效", "未配置登出/受保护接口，本次未验证")

        csrf = out.get("csrf") or {}
        if csrf.get("skipped"):
            self.safe("S-17", "CSRF", csrf.get("reason") or "未配置写接口路径，本次未验证")
        elif csrf.get("success") and not csrf.get("is_html"):
            self.F.add(Finding(
                "SESS-04", "写接口缺少 CSRF 防护且无 token 也可调用", "中危",
                "带浏览器 Origin、无 Authorization 的 POST 写请求返回成功，未校验 CSRF Token。",
                "POST %s（无 token，Origin: evil.example）→ HTTP %s, code=%s" % (
                    csrf.get("path", ""), csrf.get("write_without_token_status"), csrf.get("code")),
                "若系统改用 Cookie 认证，攻击者可诱导浏览器发起跨站写请求。",
                "1. 认证信息放 Authorization 头而非 Cookie；若用 Cookie 必须加 SameSite=Lax/Strict。\n"
                "2. 状态变更接口校验 CSRF Token 或自定义头。\n"
                "3. 校验 Origin/Referer 白名单。",
                category="会话", target=self.c.base))
        elif csrf.get("write_without_token_status", 0) in (0,) or \
                csrf.get("write_without_token_status", 0) >= 500:
            self.safe("S-17", "CSRF", "服务端异常（HTTP %s），本次未验证，不能视为防护有效"
                      % csrf.get("write_without_token_status"))
        else:
            self.safe("S-17", "CSRF", "无 token 写请求被拒绝（HTTP %s）" % csrf.get("write_without_token_status"))
        self._analyze_cookie()
        self._analyze_jwt_enhanced(jwt)

    def _analyze_cookie(self):
        """Cookie 安全属性（离线）：只用已抓响应里的 Set-Cookie 属性名，不增加请求。"""
        obs = getattr(self.ctx, "observations", None)
        cookies = [c for c in ((obs.cookie_obs if obs is not None else []) or [])
                   if not c.get("clearing")]
        if not cookies:
            self.skip_capability("Cookie 安全属性", "本轮响应未观察到有效 Set-Cookie，无法判定")
            return
        # 优先看会话类 Cookie；若只有非会话 Cookie 也一并检查（属性缺失本身就是配置问题）
        import re
        sess = [c for c in cookies
                if re.search(r"session|sid|token|jid|auth", c.get("name") or "", re.I)]
        target = sess or cookies
        https_target = str(self.c.base).lower().startswith("https://")
        bad, seen = [], set()
        for c in target:
            miss = []
            if not c.get("httponly"):
                miss.append("HttpOnly")
            if not c.get("secure") and https_target:
                miss.append("Secure")
            if not c.get("samesite"):
                miss.append("SameSite")
            if miss:
                key = (c.get("name"), c.get("method"), c.get("path"), tuple(miss))
                if key not in seen:
                    seen.add(key)
                    bad.append((c, miss))
        if not bad:
            self.safe("S-18", "Cookie 安全属性",
                      "已观察 %d 个 Set-Cookie，HttpOnly/SameSite（及 HTTPS 下 Secure）均完备" % len(target))
            return
        level = "中危" if any("HttpOnly" in m or ("Secure" in m and https_target)
                             for _, m in bad) else "低危"
        detail = "\n".join("- `%s`（%s %s）缺 %s" % (
            c.get("name"), c.get("method"), c.get("path"), "、".join(m))
            for c, m in bad)
        f = Finding(
            "SESS-05", "Cookie 安全属性缺失", level,
            "已抓响应中的 %d 处 Cookie 缺少关键安全属性，可能加剧 XSS 窃取会话与跨站请求伪造。"
            % len(bad),
            detail + "\n（离线分析已抓响应；只记录 Cookie 名与属性，不留存 Cookie 值）",
            "缺少 HttpOnly 时前端脚本可读取会话 Cookie；缺少 SameSite 易被跨站携带；"
            "HTTPS 下缺少 Secure 可能被降级到明文链路截获。",
            "1. 会话 Cookie 统一设置 HttpOnly; Secure; SameSite=Lax（或 Strict）。\n"
            "2. 敏感操作使用短有效期并配合 CSRF Token/Origin 校验。",
            category="会话", target=self.c.base,
            confidence="confirmed", evidence_type="config", owasp="API8",
            module=self.name)
        for c, miss in bad:
            f.add_affected(c.get("method"), c.get("path"), c.get("status"),
                           "%s 缺 %s" % (c.get("name"), "、".join(miss)))
        self.F.add(f)

    def _analyze_jwt_enhanced(self, jwt):
        """JWT 离线增强：HS256 弱密钥与 exp 有效性，不发包、不回显密钥。"""
        tok = self.c.token() or ""
        alg = (jwt.get("alg") or "").upper()
        if jwt.get("is_jwt") and alg == "HS256" and tok.count(".") == 2:
            res = jwt_check.check_hs256_weak(tok, self.cfg.get("session.jwt_wordlist") or "")
            if res.get("hit_index"):
                src = "配置字典" if res.get("source") == "wordlist" else "内置弱密钥字典"
                f = Finding(
                    "SESS-06", "JWT 使用可离线爆破的 HS256 弱密钥", "严重",
                    "当前 HS256 签名密钥命中%s第 %d 条，攻击者可离线伪造任意用户身份的 token。"
                    % (src, res["hit_index"]),
                    "离线校验 %d 个候选密钥后命中（%s 第 %d 条）；为防凭据扩散，报告不回显密钥值。"
                    % (res["tested"], src, res["hit_index"]),
                    "可伪造管理员/任意用户 JWT，完全绕过身份认证与权限校验。",
                    "1. 立即更换为至少 32 字节的高熵随机密钥，并由环境变量/密钥管理服务注入。\n"
                    "2. 优先改用 RS256 非对称签名，私钥只在认证服务持有。\n"
                    "3. 缩短令牌有效期并支持主动吊销。",
                    category="会话", target=self.c.base,
                    confidence="confirmed", evidence_type="config", owasp="API2",
                    module=self.name)
                f.add_affected("POST", self.cfg.get("target.login_path") or "/auth/login",
                               200, "下发的 HS256 token 签名可离线伪造")
                self.F.add(f)

        issue = jwt.get("exp_issue") or {}
        kind = issue.get("issue")
        if kind:
            if kind == "expired_but_accepted":
                level, title, conf = "高危", "JWT 已过期但服务端仍接受", "confirmed"
            elif kind == "missing":
                level, title, conf = "低危", "JWT 缺少 exp 过期声明", "likely"
            elif kind == "too_long":
                level, title, conf = "中危", "JWT 有效期过长", "likely"
            else:
                level, title, conf = "低危", "JWT exp 声明非法", "likely"
            f = Finding(
                "SESS-07", title, level,
                issue.get("detail") or "JWT 过期时间声明异常。",
                "离线解析当前 JWT 载荷：%s（不回显完整令牌）" % issue.get("detail", ""),
                "令牌长期有效或过期仍被接受，会放大凭据泄露后的利用窗口。",
                "1. 签发必带 exp，访问令牌建议 15 分钟~2 小时，配合刷新令牌。\n"
                "2. 服务端必须严格校验 exp/nbf/iat，拒绝过期令牌。",
                category="会话", target=self.c.base,
                confidence=conf, evidence_type="config", owasp="API2",
                module=self.name)
            f.add_affected("POST", self.cfg.get("target.login_path") or "/auth/login",
                           200, "下发的 JWT 过期策略异常")
            self.F.add(f)
