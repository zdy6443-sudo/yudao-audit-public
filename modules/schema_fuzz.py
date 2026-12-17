# -*- coding: utf-8 -*-
"""schema_fuzz：用 OpenAPI schema 做属性测试（可选依赖 schemathesis）。

和 param_fuzz 的区别：
  param_fuzz 按参数名猜（id 就试注入、keyword 就试 XSS），不看字段声明的类型；
  本模块读 schema 里的类型/格式/枚举/必填/取值范围，系统地生成"合法值 + 违规值"，
  再校验四项契约：不出现 5xx、状态码符合声明、Content-Type 符合、响应体符合 schema。

为什么它挖得到东西：违规值的构造完全不看参数叫什么名字。实测在通用目标上，
它往 sortBy 塞了一个随机 Unicode 串，直接打出了 SQLSyntaxErrorException，
而这个参数名在 param_fuzz 的猜测表里根本不存在。

安全边界（重要）：
  - 默认 allow_write_methods=false，只测 GET/HEAD/OPTIONS。
    schemathesis 会真的往接口写数据，默认放过等于把测试环境打脏。
  - 时间预算由 max_time 控制，超时自动停，不会无限跑。
  - 它报的是"契约违背 / 健壮性问题"，不等于安全漏洞，需要人工判定是否升级。
"""
import json
import os
import subprocess
import sys

from modules.base import BaseModule
from core.findings import Finding

# ST 码 → 严重程度。schemathesis 自己的 severity 分 critical/high/medium/low，
# 这里按"是不是真问题"重新定级：
#   ST103 只是文档没声明该状态码，几乎每次都会命中，纯噪声，按信息级处理。
CODE_LEVEL = {
    "ST101": "中危",   # 服务端错误：畸形输入打出 5xx
    "ST201": "中危",   # 违反 schema 的请求被接受 → 入参校验缺失
    "ST202": "低危",   # 合法请求被拒 → 契约与实现不一致
    "ST103": "信息级", # 未声明的状态码
}

CODE_DESC = {
    "ST101": ("服务端错误（5xx）",
              "发送不符合 schema 声明的输入后，服务端返回 5xx。说明入参缺少类型/格式校验，"
              "异常未被兜底。同类位置在拼接 SQL、命令、模板时往往就是注入点。",
              "对所有入参做类型与格式校验（Spring 用 @Valid + 全局异常处理），"
              "异常统一转 400 并隐藏堆栈。"),
    "ST201": ("违反 schema 的请求被接受",
              "请求体/参数不满足接口文档声明的类型或约束，服务端仍返回成功。"
              "文档与实现不一致，或缺少必填与类型校验。",
              "按 schema 补全校验注解或手写校验；校验失败返回 400 而不是静默接受。"),
    "ST202": ("合法请求被拒绝",
              "完全符合 schema 的请求被服务端拒绝。契约与实现不一致，"
              "前端按文档调用会失败。",
              "核对接口文档与实际实现，修正其一。"),
    "ST103": ("未声明的状态码",
              "实际返回的状态码未写进接口文档。多为鉴权失败返回 401/403、"
              "校验失败返回 500 等未声明情况。",
              "补全文档中可能的响应状态码。"),
}


class SchemaFuzzModule(BaseModule):
    name = "schema_fuzz"

    def run(self):
        if not self.cfg.get("schema_fuzz.enabled", True):
            self.skip_capability("OpenAPI 属性测试", "配置中关闭（schema_fuzz.enabled=false）")
            return

        # 软依赖：没装 schemathesis 就跳过，不抛异常
        if self.optional("schemathesis") is None:
            return

        schema_url = self._schema_url()
        if not schema_url:
            self.skip_capability("OpenAPI 属性测试", "未找到可用的 OpenAPI/Swagger 文档地址")
            return

        report_dir = self.cfg.abspath(self.cfg.get("schema_fuzz.report_dir")
                                      or os.path.join(self.cfg.get("output.dir") or "reports",
                                                      "schemathesis"))
        os.makedirs(report_dir, exist_ok=True)
        report_json = os.path.join(report_dir, "schema_fuzz_%s.json" % self.cfg.host)
        log_path = os.path.join(report_dir, "schema_fuzz_%s.log" % self.cfg.host)

        cmd = self._build_cmd(schema_url, report_json)
        max_time = int(self.cfg.get("schema_fuzz.max_time") or 120)
        self.log("schema: %s" % schema_url)
        self.log("命令: %s" % " ".join(self._mask(cmd)))
        self.log("时间预算 %ds%s" % (max_time, "（仅 GET/HEAD，未开放写方法）"
                                     if not self.cfg.get("schema_fuzz.allow_write_methods") else "（已开放写方法）"))

        rc, out = self._exec(cmd, max_time + 90)
        try:
            open(log_path, "w", encoding="utf-8", errors="replace").write(out)
        except Exception:
            pass

        if not os.path.exists(report_json):
            self.skip_capability("OpenAPI 属性测试",
                                 "schemathesis 未产出报告（退出码 %s），详见 %s" % (rc, log_path))
            return

        try:
            data = json.load(open(report_json, encoding="utf-8"))
        except Exception as e:
            self.skip_capability("OpenAPI 属性测试", "报告解析失败：%s" % str(e)[:80])
            return

        self._collect(data, schema_url, report_json)

    def _schema_url(self):
        """优先用配置，其次复用 swagger_cases 已定位到的文档地址。"""
        explicit = self.cfg.get("schema_fuzz.schema_path") or ""
        if explicit:
            return explicit if explicit.startswith("http") else None
        src = (self.R.get("swagger_cases") or {}).get("source") or ""
        if src.startswith("http"):
            return src
        for p in (self.cfg.get("swagger_cases.doc_paths") or []):
            return (self.c.base or "").rstrip("/") + str(p)
        return ""

    def _cli(self):
        """定位 schemathesis 可执行文件。venv 里直接用同目录的 exe。"""
        exe_dir = os.path.dirname(sys.executable)
        for cand in ("schemathesis.exe", "schemathesis"):
            p = os.path.join(exe_dir, cand)
            if os.path.exists(p):
                return [p]
        return [sys.executable, "-m", "schemathesis"]

    def _auth_headers(self):
        tok = self.c.token()
        if not tok:
            return []
        header = self.cfg.get("target.auth_header") or "Authorization"
        scheme = self.cfg.get("target.auth_scheme")
        value = ("%s %s" % (scheme, tok)).strip() if scheme else tok
        return ["-H", "%s: %s" % (header, value)]

    def _build_cmd(self, schema_url, report_json):
        cmd = self._cli() + [
            "run", schema_url,
            "--workers", str(int(self.cfg.get("schema_fuzz.workers") or 1)),
            "--max-time", str(int(self.cfg.get("schema_fuzz.max_time") or 120)),
            "--phases", str(self.cfg.get("schema_fuzz.phases") or "fuzzing"),
            "--report", "json",
            "--report-json-path", report_json,
        ]
        checks = self.cfg.get("schema_fuzz.checks")
        if checks:
            cmd += ["--checks", str(checks)]
        # 默认只测安全方法。schemathesis 会真实写入，生产/共享环境务必保持关闭。
        if not self.cfg.get("schema_fuzz.allow_write_methods"):
            for m in ("POST", "PUT", "DELETE", "PATCH"):
                cmd += ["--exclude-method", m]
        cmd += self._auth_headers()
        return cmd

    @staticmethod
    def _mask(cmd):
        """日志里不要把 token 打出来。"""
        out = []
        for i, a in enumerate(cmd):
            if i > 0 and cmd[i - 1] == "-H" and ":" in a:
                out.append(a.split(":", 1)[0] + ": ***")
            else:
                out.append(a)
        return out

    def _exec(self, cmd, timeout):
        env = dict(os.environ)
        env["NO_COLOR"] = "1"
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               env=env, errors="replace")
            # schemathesis 发现失败时退出码为 1，这是正常结果，不是执行错误
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        except subprocess.TimeoutExpired:
            return -1, "执行超时（%ss）" % timeout
        except Exception as e:
            return -2, "执行失败: %s: %s" % (type(e).__name__, str(e)[:200])

    def _collect(self, data, schema_url, report_json):
        tc = data.get("test_cases") or {}
        ops = data.get("operations") or {}
        generated = int(tc.get("generated") or 0)
        tested = int(ops.get("tested") or 0)
        self.log("生成用例 %d 个，测试接口 %d 个，耗时 %ss"
                 % (generated, tested, (data.get("running_time") or 0)))

        self.R["schema_fuzz"] = {
            "schema": schema_url,
            "report": report_json,
            "schemathesis_version": data.get("schemathesis_version"),
            "test_cases": generated,
            "operations_tested": tested,
            "stop_reason": data.get("stop_reason"),
        }

        # 口径说明：schemathesis 是外部进程，它发的请求不计入本工具客户端的
        # 「总请求数」。不写清楚会让报告首页的数字严重低估实际对外请求量。
        if generated:
            self.ctx.result.setdefault("dev_notes", []).append([
                "属性测试的请求口径",
                "本轮 schema_fuzz 由外部 schemathesis 进程发起约 %d 个请求（测试接口 %d 个），"
                "这部分不计入报告首页的「总请求数」——该数字只统计本工具自身的 HTTP 客户端。"
                "评估目标负载或做流量审计时，请把两者相加。" % (generated, tested),
            ])

        failures = data.get("failures") or []
        if not failures:
            self.log("未发现契约违背")
            return

        # 按 ST 码聚合，避免一个码铺出几十条 finding
        grouped = {}
        for f in failures:
            code = f.get("code") or "ST000"
            g = grouped.setdefault(code, {"title": f.get("title") or code,
                                          "ops": [], "count": 0,
                                          "severity": f.get("severity") or ""})
            for op in (f.get("operations") or []):
                if op not in g["ops"]:
                    g["ops"].append(op)
            g["count"] += int(f.get("count") or 0)

        idx = 0
        for code in sorted(grouped, key=lambda c: (list(CODE_LEVEL).index(c)
                                                   if c in CODE_LEVEL else 9)):
            g = grouped[code]
            idx += 1
            title, desc, fix = CODE_DESC.get(
                code, (g["title"], "schemathesis 报告的问题类型 %s。" % code, "按报告复现后修复。"))
            level = CODE_LEVEL.get(code, "低危")
            ev = ["**检查项**：`%s` %s（命中 %d 次）" % (code, g["title"], g["count"]),
                  "",
                  "**涉及接口**：", ""]
            ev += ["- `%s`" % o for o in g["ops"][:20]]
            if len(g["ops"]) > 20:
                ev.append("- 其余 %d 个接口略" % (len(g["ops"]) - 20))
            ev += ["", "**原始报告**：`%s`" % report_json,
                   "", "复现：`schemathesis replay <Test Case ID>`（ID 见报告输出）"]
            self.F.add(Finding(
                fid="SF-%02d" % idx,
                title="%s：%s" % (CODE_DESC.get(code, (code,))[0], g["title"]),
                level=level,
                description=desc,
                evidence="\n".join(ev),
                impact="入参校验缺失或契约与实现不一致。同类位置若存在字符串拼接，"
                       "可能进一步发展为注入；需结合具体接口人工确认。",
                fix=fix,
                category="接口健壮性",
                target=schema_url,
                cwe="CWE-20" if code in ("ST101", "ST201") else None,
            ))

        self.log("契约违背 %d 类，已生成 %d 条发现" % (len(grouped), idx))
