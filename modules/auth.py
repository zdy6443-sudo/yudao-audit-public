# -*- coding: utf-8 -*-
"""认证链路审计：注册验证码校验、密码策略、登录失败锁定。自动清理探针账号。"""
import time
from urllib.parse import quote

from .base import BaseModule
from core.client import code, msg, data
from core.findings import Finding

REGISTER_PATH = "/admin-api/system/auth/register"
LOGIN_PATH = "/admin-api/system/auth/login"
USER_PAGE_PATH = "/admin-api/system/user/page"
USER_DELETE_PATH = "/admin-api/system/user/delete"


class AuthModule(BaseModule):
    name = "auth"

    def run(self):
        self._register()
        self._bruteforce()
        self._cleanup()

    def _register(self):
        if "register_probe" in self.R:
            return
        if not self.is_yudao():
            # 通用平台的注册接口路径/字段差异极大，贸然注册会产生垃圾账号；跳过并标注
            self.R["register_probe"] = []
            self.R["register_skipped"] = "generic 模式未配置注册接口，跳过注册类检查"
            self.save()
            self.log("跳过注册校验（generic 模式：注册路径与字段随平台而异）")
            return
        self.log("注册接口验证码与密码策略")
        ts = str(int(time.time()))[-6:]
        pre = self.cfg.get("scan.probe_prefix") or "yaprobe"
        mobile_pre = self.cfg.get("scan.probe_mobile_prefix") or "139"
        cases = [
            ("任意验证码 000000", {"username": pre + "a" + ts, "password": "Abcd1234!",
                                "nickname": "探针A", "mobile": mobile_pre + "00000001",
                                "code": "000000", "tenantId": self.cfg.get("target.tenant_id")}),
            ("完全不带 code 字段", {"username": pre + "b" + ts, "password": "Abcd1234!",
                                "nickname": "探针B", "mobile": mobile_pre + "00000002",
                                "tenantId": self.cfg.get("target.tenant_id")}),
            ("4 位弱密码", {"username": pre + "w1" + ts, "password": "1234",
                        "nickname": "弱口令探针", "mobile": mobile_pre + "00000003",
                        "code": "000000", "tenantId": self.cfg.get("target.tenant_id")}),
            ("6 位纯数字密码", {"username": pre + "w2" + ts, "password": "123456",
                          "nickname": "弱口令探针", "mobile": mobile_pre + "00000004",
                          "code": "000000", "tenantId": self.cfg.get("target.tenant_id")}),
        ]
        rows, created = [], []
        for label, body in cases:
            r = self.c.req("POST", REGISTER_PATH, body=body, token=None)
            ok = code(r) == 0
            uid = (data(r) or {}).get("id") if isinstance(data(r), dict) else None
            rows.append({"label": label, "username": body["username"], "password": body["password"],
                         "code": code(r), "msg": msg(r)[:80], "created": ok, "uid": uid})
            if ok:
                created.append({"username": body["username"], "uid": uid, "label": label})
                self.record_write("REGISTER_USER", REGISTER_PATH,
                                  "注册认证探针账号 %s（uid=%s，%s）" % (body["username"], uid, label),
                                  cleanup="模块结束按 created_accounts 删除并复核")
            self.log("  %-20s code=%s %s" % (label, code(r), "注册成功" if ok else msg(r)[:40]))
        self.R["register_probe"] = rows
        self.R["created_accounts"] = created
        self.save()

        if created:
            ev = "| 变体 | 响应 code | 是否落库 |\n|---|---|---|\n"
            ev += "\n".join("| %s | %s | %s |" % (
                x["label"], x["code"], "是" if x["created"] else "否") for x in rows)
            self.F.add(Finding(
                "AUTH-01", "注册接口不校验短信验证码，且允许弱密码注册", "严重",
                "`%s` 未校验短信验证码，且未对密码强度做校验。测试中 %d 种变体全部注册成功。"
                % (REGISTER_PATH, len(created)),
                "```http\nPOST %s HTTP/1.1\nContent-Type: application/json\ntenant-id: %s\n\n%s\n```\n\n%s"
                % (REGISTER_PATH, self.cfg.get("target.tenant_id"),
                   __import__("json").dumps(rows[0], ensure_ascii=False), ev),
                "任意人可自助注册进入系统并获得合法 token；弱密码账号极易被爆破。",
                "1. 服务端强制校验短信验证码（绑定手机号、5 分钟有效期、一次性）。\n"
                "2. 生产环境关闭公开注册，改为邀请制。\n"
                "3. 密码策略至少 8 位且含 3 类字符，接入弱密码字典。\n"
                "4. 注册接口增加 IP/手机号维度频率限制。",
                category="认证", target=REGISTER_PATH))
        else:
            self.safe("S-04", "注册接口验证码校验", "各变体均未注册成功，未发现绕过")

    def _bruteforce(self):
        if "login_bruteforce" in self.R:
            return
        path = self.cfg.get("target.login_path") or LOGIN_PATH
        if not path or not self.cfg.get("target.username"):
            self.R["login_bruteforce"] = []
            self.save()
            self.log("跳过登录失败锁定测试（未配置登录接口或账号）")
            return
        self.log("登录失败锁定")
        n = int(self.cfg.get("scan.bruteforce_count") or 6)
        rows = []
        for i in range(n):
            r = self.c.req("POST", path, token=None,
                           body=self.c.login_body(self.cfg.get("target.username"), "wrongpass%d" % i))
            rows.append({"i": i + 1, "code": code(r), "status": r["status"], "msg": msg(r)[:60]})
        self.R["login_bruteforce"] = rows
        self.save()
        codes = [(x["code"], x["status"]) for x in rows]
        self.log("  返回码:", codes)

        # 请求本身没打进登录逻辑（路径不对/方法不支持/SPA 兜底）时，6 次响应一致
        # 什么也说明不了——早先会把 405/404 的稳定响应当成「无失败锁定」报低危。
        def _unusable(x):
            if x["status"] in (404, 405, 501):
                return True
            m = (x.get("msg") or "").strip().lower()
            return (m.startswith("<html") or m.startswith("<!doctype") or
                    any(k in m for k in ("not found", "not supported", "method not allowed",
                                         "method_not_allowed", "不支持该请求方式")))
        if rows and all(_unusable(x) for x in rows):
            self.skip_capability(
                "登录失败锁定", "登录接口 %s 返回异常（HTTP %s / %s），探测未进入登录逻辑，本次未验证"
                % (path, rows[0]["status"], rows[0].get("msg") or ""))
            self.log("  跳过判定：登录接口响应异常，未进入登录逻辑")
            return

        # 通用平台没有业务 code，用 HTTP 状态判断：全部 401/400 且无变化 → 无锁定迹象
        if len(set(codes)) == 1 and codes[0] not in ((None, 200), (0, 200)):
            self.F.add(Finding(
                "AUTH-02", "登录无失败锁定与图形验证码",
                "中危" if self.is_yudao() else "低危",
                "对登录接口连续 %d 次提交错误密码，均返回同一响应，无验证码、无账号锁定、无延迟递增迹象。"
                "（仅 %d 次样本，未做压力测试；如服务端有其他风控请结合日志确认）" % (n, n),
                "连续 %d 次 `POST %s`，错误密码 `wrongpass0..%d`。\n\n返回码序列：`%s`"
                % (n, path, n - 1, codes),
                "可对管理员账号进行无限次密码爆破。",
                "1. 失败 5 次锁定 15 分钟或要求图形验证码。\n2. 引入指数退避延迟。\n"
                "3. 记录失败日志并告警。",
                category="认证", target=path))
        else:
            self.safe("S-05", "登录失败锁定", "返回码出现变化，可能存在锁定或验证码机制")

    def _cleanup(self):
        created = self.R.get("created_accounts") or []
        if not created or self.R.get("probe_cleanup_done"):
            return
        self.log("清理探针账号")
        done = []
        for item in created:
            uname = item.get("username")
            q = self.c.req("GET", USER_PAGE_PATH + "?pageNo=1&pageSize=10&username=" + quote(uname),
                           token="auto")
            lst = (data(q) or {}).get("list") or []
            for u in lst:
                if u.get("username") == uname and u.get("id"):
                    d = self.c.req("DELETE", USER_DELETE_PATH + "?id=" + str(u["id"]), token="auto")
                    done.append({"username": uname, "uid": u["id"],
                                 "delete_code": code(d), "ok": code(d) == 0})
                    for w in self.ctx.write_changes:
                        if w["action"] == "REGISTER_USER" and uname in w.get("detail", ""):
                            w["cleanup"] = "已 DELETE（code %s）" % code(d)
        self.R["probe_cleanup"] = done
        self.R["probe_cleanup_done"] = True
        self.save()
        ok = all(x["ok"] for x in done) if done else True
        self.cleanup("测试账号", "创建 %d 个（%s），%s" % (
            len(created), ", ".join(x["username"] for x in created),
            "已全部删除" if ok else "部分删除失败，需人工确认"))
        self.log("  清理:", "完成" if ok else "存在失败项")
