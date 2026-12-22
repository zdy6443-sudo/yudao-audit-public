# -*- coding: utf-8 -*-
"""HTTP 方法维度鉴权：同一路径用 GET/POST/PUT/DELETE/PATCH 三态探测。

发现「GET 被拒但 POST 放行」「匿名可 DELETE」这类只校验部分方法的鉴权缺口。
所有写方法只用无害探针 body（空对象 / 不存在的 id），不修改真实业务数据。
"""
import json

from .base import BaseModule
from core.client import code, msg, data, short
from core.cases import load_cases, path_methods
from core.findings import Finding


def _harmless_body(method, path):
    """构造不会落库的无害请求体：指向不存在的记录 ID + 空字段。"""
    fake = 999999999
    if method in ("POST", "PUT", "PATCH"):
        body = {"id": fake, "name": "__authprobe__", "remark": "__authprobe__"}
        return body
    return None


def _grant(j, status):
    """是否算「放行」：HTTP 200 且业务码为成功，或返回了非空 data/资源型 JSON。"""
    if status != 200:
        return False
    if isinstance(j, dict):
        # HTTP 200 但 JSON 自己说 404/405，或文案是"方法不支持"：这是网关/框架的
        # 错误外壳，不是接口放行。早先没有 code 字段时 `return bool(... or j)`
        # 会把这种错误壳判成成功，进而报「匿名写方法放行」。
        if j.get("status") in (404, 405, 501):
            return False
        text = " ".join(str(j.get(k) or "") for k in ("msg", "message", "error", "title", "detail")).lower()
        if any(k in text for k in ("method not allowed", "not supported", "method_not_allowed",
                                   "不支持该请求方式")):
            return False
        c = j.get("code")
        d = j.get("data")
        if c in (0, 200, "0", "200", True):
            return True
        if isinstance(c, int) and 200 <= c < 300:
            return True
        if c is not None:
            return False
        if j.get("success") is True:
            return True
        if j.get("error") or j.get("errors"):
            return False
        return bool(d not in (None, "", [], {}) or j)
    return False


class MethodAuthModule(BaseModule):
    name = "method_auth"

    def run(self):
        if not self.cfg.get("method_auth.enabled", True):
            self.log("已在配置中关闭")
            return
        if "method_auth" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        paths = self._pick_paths()
        default_methods = self.cfg.get("method_auth.methods") or ["GET", "POST", "PUT", "DELETE", "PATCH"]
        cases, cfile = load_cases(self.cfg)
        declared = path_methods(cases) if (cases and self.cfg.get("method_auth.use_cases", True)) else {}
        self.log("方法来源：%s" % ("Swagger 用例" if declared else "配置硬编码"))
        self.log("方法维度探测：%d 条路径 × 最多 %d 方法 × 2 态" % (len(paths), len(default_methods)))
        rows = []
        for p in paths:
            if self.c.circuit_open:
                break
            up = self.upath(p)          # 补全 /admin-api 前缀，避免请求打到站点根路径
            # 文档声明的方法 + 常见越权方法都测；无文档时全部测
            methods = list(dict.fromkeys(
                [m for m in (declared.get(up) or declared.get(p) or []) if m in default_methods] +
                [m for m in ("POST", "PUT", "DELETE") if m in default_methods]))
            row = {"path": up, "methods": {}}
            for m in methods:
                if self.c.circuit_open:
                    break
                # 匿名态
                an = self.c.req(m, up, token=None, no_cookie=True,
                                body=_harmless_body(m, up))
                # 登录态（写方法用 admin，避免误判为纯匿名缺口）
                au = self.c.req(m, up, token="auto", body=_harmless_body(m, up))
                row["methods"][m] = {
                    "anon_status": an["status"], "anon_code": code(an),
                    "anon_grant": _grant(an.get("json"), an["status"]),
                    "anon_msg": short(msg(an), 30),
                    "admin_status": au["status"], "admin_code": code(au),
                    "admin_grant": _grant(au.get("json"), au["status"]),
                    "admin_msg": short(msg(au), 30),
                }
            rows.append(row)
            self.R["method_auth"] = rows
            self.save()
        self._analyze(rows)

    def _pick_paths(self):
        configured = self.cfg.get("method_auth.probe_paths") or []
        # 补充：从已探测接口里挑存在且非SPA的
        exist = [x["path"] for x in self.R.get("api_probe", [])
                 if x.get("admin_status") not in (404, 0, None) and x.get("admin_code") != 404]
        sample = int(self.cfg.get("method_auth.sample") or 15)
        candidates = []
        for p in configured + exist:
            u = self.upath(p)
            if u not in candidates:
                candidates.append(u)
        if not candidates:
            # 通用平台：配置里的 probe_paths 往往是芋道路径，命中不了就退化为 discovery 发现的接口，
            # 否则会对着 4 条 404 路径空跑，得出「方法维度鉴权无缺口」的假结论。
            candidates = [self.upath(p) for p in (self.R.get("discovered_paths") or [])][:sample]
        return candidates[:sample]

    def _analyze(self, rows):
        findings = []
        ev_rows = []
        for r in rows:
            for m, d in r["methods"].items():
                # 缺口1：匿名态写方法放行（GET 匿名被拒，但写方法匿名放行）
                anon_get = r["methods"].get("GET", {})
                if m != "GET" and d.get("anon_grant") and not anon_get.get("anon_grant"):
                    findings.append((r["path"], m, "匿名态 %s 放行而 GET 被拒" % m))
                    ev_rows.append((r["path"], m, d["anon_code"], d["anon_msg"], "匿名写方法放行"))
                # 缺口2：写方法匿名与登录返回一致（说明写操作不校验登录）
                elif m != "GET" and d.get("anon_grant") and d.get("admin_grant") \
                        and d["anon_code"] == d["admin_code"]:
                    findings.append((r["path"], m, "匿名与登录态写方法均放行"))
                    ev_rows.append((r["path"], m, d["anon_code"], d["anon_msg"], "匿名/登录写方法均放行"))

        self.R["method_auth_summary"] = {"paths": len(rows), "gaps": len(findings)}
        self.save()
        if findings:
            ev = "| 接口 | 方法 | 匿名 code | 匿名 msg | 缺口 |\n|---|---|---|---|---|\n"
            ev += "\n".join("| `%s` | %s | %s | %s | %s |" % (
                short(p, 45), m, c, short(x, 25), g) for p, m, c, x, g in ev_rows[:20])
            self.F.add(Finding(
                "AUTH-03", "HTTP 方法维度鉴权缺失（%d 处）" % len(findings), "高危",
                "部分接口的写方法（POST/PUT/DELETE/PATCH）未做与 GET 一致的鉴权校验，"
                "匿名状态下写方法被放行。这类缺口常被只测 GET 的扫描漏掉。",
                ev, "攻击者可绕过前端限制，直接调用写接口篡改数据、创建资源。",
                "1. 在网关或拦截器层对所有 HTTP 方法统一鉴权，不区分 GET/POST。\n"
                "2. 写接口额外校验功能权限注解（@RequiresPermissions）。\n"
                "3. 用 Spring Security 的 anyRequest().authenticated() 兜底。",
                comparison="方法维度鉴权是芋道二创平台的高频遗漏点，静态接口扫描无法发现。",
                category="鉴权", target=self.c.base,
                confidence="confirmed", evidence_type="status", owasp="API5",
                affected=[{"method": m, "path": p, "status": None, "detail": g}
                          for p, m, g in findings]))
        else:
            self.safe("S-12", "HTTP 方法维度鉴权",
                      "%d 条路径多方法探测未发现写方法匿名放行" % len(rows))
