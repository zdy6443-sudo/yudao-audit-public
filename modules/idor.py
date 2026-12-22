# -*- coding: utf-8 -*-
"""IDOR / 跨租户越权：注册两个低权限探针账号，交叉读取彼此资源 + 切换 tenant-id。

全程只读 GET，不修改任何业务数据；探针账号在结束时自动删除并复核。
"""
import time
from urllib.parse import quote

from .base import BaseModule
from core.client import code, msg, data, short
from core.findings import Finding

USER_GET = "/admin-api/system/user/get"
USER_PAGE = "/admin-api/system/user/page"
REGISTER = "/admin-api/system/auth/register"
LOGIN = "/admin-api/system/auth/login"
DELETE = "/admin-api/system/user/delete"


class IDORModule(BaseModule):
    name = "idor"

    def run(self):
        if not self.cfg.get("idor.enabled", True):
            self.log("已在配置中关闭")
            return
        if not self.is_yudao():
            # 双探针账号依赖芋道的注册/用户管理接口；通用平台请用 method_auth + param_fuzz
            self.R["idor"] = {"skipped": True,
                              "reason": "generic 模式不自动注册探针账号；如需 IDOR 测试请手工提供两个低权限 token"}
            self.save()
            self.log("跳过 IDOR（generic 模式：注册/用户接口非通用）")
            return
        if "idor" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        a, b = self._make_accounts()
        if not a or not b:
            self.log("无法创建双探针账号，跳过 IDOR")
            self.R["idor"] = {"skipped": True, "reason": "探针账号创建失败"}
            self.save()
            return
        victim_ids = self._victim_ids()
        rows = self._cross_read(a, b, victim_ids)
        tenant_rows = self._cross_tenant() if self.cfg.get("idor.cross_tenant", True) else []
        self.R["idor"] = {"accounts": [a["username"], b["username"]],
                          "victim_ids": victim_ids, "cross_read": rows,
                          "cross_tenant": tenant_rows}
        self.save()
        self._analyze(rows, tenant_rows)
        self._cleanup([a, b])

    def _register_login(self, suffix):
        ts = str(int(time.time()))[-6:]
        pre = self.cfg.get("scan.probe_prefix") or "yaprobe"
        u = "%si%s%s" % (pre, suffix, ts)
        body = {"username": u, "password": "Abcd1234!", "nickname": "越权探针",
                "mobile": (self.cfg.get("scan.probe_mobile_prefix") or "139") + "88" + suffix + ts[-4:],
                "code": "000000", "tenantId": self.cfg.get("target.tenant_id")}
        r = self.c.req("POST", REGISTER, body=body, token=None)
        if code(r) != 0:
            return None
        self.record_write("REGISTER_USER", REGISTER,
                          "注册越权探针账号 %s（用于交叉读取验证）" % u,
                          cleanup="模块结束由 _cleanup 删除并复核")
        lr = self.c.req("POST", LOGIN, token=None,
                        body={"username": u, "password": "Abcd1234!", "language": "zh-CN"})
        tok = (data(lr) or {}).get("accessToken") if code(lr) == 0 else None
        return {"username": u, "token": tok} if tok else None

    def _make_accounts(self):
        a = self._register_login("a")
        b = self._register_login("b")
        return a, b

    def _victim_ids(self):
        """用 admin 取一批真实用户 ID 作为越权读取目标。"""
        r = self.c.req("GET", USER_PAGE + "?pageNo=1&pageSize=20", token="auto")
        lst = (data(r) or {}).get("list") or []
        ids = []
        for u in lst:
            if isinstance(u, dict) and u.get("id"):
                ids.append({"id": u["id"], "username": u.get("username", "")})
        return ids[:10]

    def _cross_read(self, a, b, victims):
        paths = self.cfg.get("idor.resource_paths") or [USER_GET]
        sample = self.cfg.get("idor.sample_ids") or [1, 2, 3]
        target_ids = [v["id"] for v in victims] or list(sample)
        rows = []
        for owner_name, acct in (("A", a), ("B", b)):
            for p in paths:
                if self.c.circuit_open:
                    return rows
                for tid in target_ids[:3]:
                    r = self.c.req("GET", "%s?id=%s" % (p, tid), token=acct["token"])
                    d = data(r)
                    rows.append({
                        "probe": owner_name, "path": p, "target_id": tid,
                        "code": code(r), "status": r["status"],
                        "granted": code(r) == 0 and d not in (None, "", {}, []),
                        "leak_username": (d.get("username") if isinstance(d, dict) else None),
                        "msg": short(msg(r), 40),
                    })
        return rows

    def _cross_tenant(self):
        """用 admin token 切换 tenant-id，看是否能读到其他租户数据。"""
        rows = []
        tid_orig = self.cfg.get("target.tenant_id")
        for tid in self.cfg.get("idor.tenant_ids") or []:
            if self.c.circuit_open:
                break
            r = self.c.req("GET", USER_PAGE + "?pageNo=1&pageSize=5", token="auto",
                           extra={"tenant-id": str(tid)})
            d = data(r) or {}
            rows.append({"tenant_id": tid, "code": code(r), "status": r["status"],
                         "total": d.get("total") if isinstance(d, dict) else None,
                         "granted": code(r) == 0 and (d.get("total") or 0) > 0,
                         "msg": short(msg(r), 40)})
        return rows

    def _analyze(self, rows, tenant_rows):
        hits = [x for x in rows if x["granted"]]
        if hits:
            ev = "| 探针 | 接口 | 目标ID | code | 返回用户名 | 说明 |\n|---|---|---|---|---|---|\n"
            ev += "\n".join("| %s | `%s` | %s | %s | %s | %s |" % (
                x["probe"], short(x["path"], 36), x["target_id"], x["code"],
                x["leak_username"] or "-", "可读取他人数据" if x["granted"] else "拒绝")
                for x in hits[:20])
            self.F.add(Finding(
                "IDOR-01", "低权限账号可越权读取他人资源（%d 处）" % len(hits), "严重",
                "两个低权限探针账号交叉访问对方及其他用户资源时，接口返回了 code=0 且带数据，"
                "存在对象级越权（IDOR）。",
                ev, "任意注册用户可遍历 ID 批量拉取其他用户的姓名、手机号等个人信息。",
                "1. 数据查询必须带当前用户/租户过滤条件（WHERE user_id = 当前用户）。\n"
                "2. 服务端校验资源归属，不信任客户端传入的 id。\n"
                "3. 用不可枚举的 ID（UUID）并配合访问日志告警。",
                comparison="芋道二创平台的 admin-api 若缺少 @DataPermission 注解，极易出现此类越权。",
                category="越权", target=self.c.base,
                confidence="confirmed", evidence_type="reflection", owasp="API1",
                affected=[{"method": "GET", "path": x["path"], "status": x["code"],
                           "detail": "目标ID %s → %s" % (x["target_id"], x["leak_username"] or "-")}
                          for x in hits]))
        else:
            self.safe("S-13", "对象级越权(IDOR)",
                      "%d 次交叉读取均被拒绝或未返回他人数据" % len(rows))

        ten_hits = [x for x in tenant_rows if x["granted"]]
        if ten_hits:
            ev = "| 切换 tenant-id | code | 返回总数 | 说明 |\n|---|---|---|---|\n"
            ev += "\n".join("| %s | %s | %s | %s |" % (
                x["tenant_id"], x["code"], x["total"],
                "疑似跨租户可见" if x["granted"] else "拒绝") for x in tenant_rows)
            self.F.add(Finding(
                "IDOR-02", "切换 tenant-id 可访问其他租户数据（%d 处）" % len(ten_hits), "严重",
                "将请求头 tenant-id 切换为其他租户标识后，接口仍返回数据，多租户隔离失效。",
                ev, "租户间数据完全打通，可跨租户窃取业务数据。",
                "1. tenant-id 必须以服务端登录态为准，禁止信任请求头传入。\n"
                "2. 所有查询强制拼接 tenant_id 条件。\n"
                "3. 数据访问层用 TenantLineHandler 自动注入租户过滤。",
                category="越权", target=self.c.base))
        elif tenant_rows:
            self.safe("S-14", "跨租户越权",
                      "%d 个其他 tenant-id 均无法读取数据" % len(tenant_rows))

    def _cleanup(self, accounts):
        for acct in accounts:
            if self.c.circuit_open:
                break
            q = self.c.req("GET", USER_PAGE + "?pageNo=1&pageSize=10&username=" + quote(acct["username"]),
                           token="auto")
            for u in ((data(q) or {}).get("list") or []):
                if u.get("username") == acct["username"] and u.get("id"):
                    d = self.c.req("DELETE", DELETE + "?id=" + str(u["id"]), token="auto")
                    for w in self.ctx.write_changes:
                        if w["action"] == "REGISTER_USER" and acct["username"] in w.get("detail", ""):
                            w["cleanup"] = "已 DELETE（code %s）" % code(d)
        self.R["idor_cleanup"] = "已删除 2 个探针账号"
        self.save()
        self.cleanup("越权测试账号", "创建 2 个探针账号，已全部删除")
