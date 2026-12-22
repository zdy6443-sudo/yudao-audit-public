# -*- coding: utf-8 -*-
"""参数级主动 Fuzz：SQL 注入 / XSS / 命令注入 / 路径遍历 / SSTI。

误报抑制策略：
  1) 每个参数先发 baseline 请求记录长度与内容；
  2) payload 响应必须与 baseline 有语义差异（报错特征 / 回显 / 计算结果）才记为可疑；
  3) 只发 GET，用无害 payload 探测，不做堆叠注入、不写文件。
"""
import json, os, re
from urllib.parse import quote

from .base import BaseModule
from core.client import code, msg, short
from core.cases import load_cases, param_names as cases_param_names
from core.findings import Finding

SQLI_PAT = re.compile(r'(Unknown column|SQLSyntaxError|BadSqlGrammar|error in your SQL|'
                      r'SQLException|ORA-\d{5}|MySQLSyntax|psycopg2\.errors)', re.I)
CMDI_PAT = re.compile(r'(uid=\d+\(|root:x:0:0|/bin/bash|win32_x|Directory of C:\\)', re.I)
TRAV_PAT = re.compile(r'(root:x:0:0:root|\[boot loader\]|<?xml version="1.0" encoding="UTF-8"?>\s*<root>|'
                      r'daemon:x:1:1:)', re.I)

PAYLOADS = {
    "sqli": ["' OR '1'='1", "1' AND '1'='2", "' UNION SELECT NULL--", "1;SELECT 1"],
    "xss": ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>",
            "<svg/onload=alert(1)>", "'\"><svg/onload=alert(1)>"],
    "cmdi": [";cat /etc/passwd", "| id", "$(whoami)", "`id`"],
    "traversal": ["../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
                  "....//....//etc/passwd", "/etc/passwd"],
    "ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}"],
}
SSTI_RESULT = "49"


class ParamFuzzModule(BaseModule):
    name = "param_fuzz"

    def run(self):
        if not self.cfg.get("param_fuzz.enabled", True):
            self.log("已在配置中关闭")
            return
        if "param_fuzz" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        paths = self._pick_paths()
        cats = self.cfg.get("param_fuzz.categories") or list(PAYLOADS)
        # 优先用 Swagger 用例里的真实参数名；无用例时回退到配置硬编码
        cases, cfile = load_cases(self.cfg)
        if cases and self.cfg.get("param_fuzz.use_cases", True):
            names = cases_param_names(cases, limit=int(self.cfg.get("param_fuzz.case_param_limit") or 15))
            self.log("  参数名来源：Swagger 用例（%s），取前 %d 个" % (os.path.basename(cfile), len(names)))
        else:
            names = self.cfg.get("param_fuzz.param_names") or ["id", "name", "keyword"]
            self.log("  参数名来源：配置硬编码（未找到 Swagger 用例）")
        maxp = int(self.cfg.get("param_fuzz.max_per_category") or 4)
        self.log("参数 Fuzz：%d 路径 × %d 参数 × %d 类 payload" % (len(paths), len(names), len(cats)))
        hits = []
        tested = 0
        for p in paths:
            if self.c.circuit_open:
                break
            p = self.upath(p)
            for name in names:
                if self.c.circuit_open:
                    break
                base = self.c.req("GET", "%s?%s=testprobe" % (p, name), token="auto")
                base_txt = base.get("text") or ""
                base_len = base["len"]
                base_code = code(base)
                for cat in cats:
                    for payload in PAYLOADS.get(cat, [])[:maxp]:
                        if self.c.circuit_open:
                            break
                        tested += 1
                        url = "%s?%s=%s" % (p, name, quote(payload, safe=""))
                        r = self.c.req("GET", url, token="auto")
                        txt = r.get("text") or ""
                        result = self._judge(cat, payload, txt, r, base_txt, base_len, base_code)
                        if result:
                            hits.append({"path": p, "param": name, "cat": cat,
                                         "payload": payload, "code": code(r),
                                         "status": r["status"], "reason": result,
                                         "diff": abs(r["len"] - base_len),
                                         "snippet": short(txt[:400], 300)})
            self.R["param_fuzz"] = {"tested": tested, "hits": hits, "paths": len(paths)}
            self.save()
        self.log("  测试 %d 次，可疑 %d 处" % (tested, len(hits)))
        self._analyze(hits, tested)

    def _pick_paths(self):
        # 优先用探测确认存在的接口；优先「查询类」路径（list/page/query/search），
        # 通用平台回退到 Swagger 中声明了 query 参数的 GET 接口。
        from core.cases import load_cases
        cases, _ = load_cases(self.cfg)
        query_paths = set()
        for c in cases:
            if str(c.get("method", "")).upper() != "GET":
                continue
            if any(p.get("in") == "query" for p in (c.get("params") or [])):
                query_paths.add(self.upath(c.get("path") or ""))
        cand = []
        for x in self.R.get("api_probe", []):
            p = x.get("path", "")
            exists = (not x.get("admin_html")) and x.get("admin_status") not in (404, 0, None) \
                and x.get("admin_code") != 404
            if not exists:
                continue
            u = self.upath(p)
            if re.search(r'/(list|page|query|search|get|detail)$', p) or u in query_paths:
                if u not in cand:
                    cand.append(u)
        sample = int(self.cfg.get("param_fuzz.sample") or 12)
        return cand[:sample]

    def _judge(self, cat, payload, txt, r, base_txt, base_len, base_code):
        if cat == "sqli":
            # Spring 的参数类型转换失败（NumberFormatException / MethodArgumentTypeMismatch）
            # 会把原始输入原样带进 "nested exception is ..." 报错，早期靠关键词匹配会把
            # 「startTime=1' AND '1'='2」这类纯类型错误误判成 SQL 注入，必须先排除。
            type_err = any(k in txt for k in ("Failed to convert value of type", "For input string",
                                              "NumberFormatException", "MethodArgumentTypeMismatch",
                                              "HttpMessageNotReadableException"))
            if type_err:
                return None
            if SQLI_PAT.search(msg(r)) or SQLI_PAT.search(txt[:2000]):
                return "响应含数据库错误特征"
            # 布尔盲注：payload 使 code/长度显著变化
            if code(r) != base_code and code(r) == 0:
                return "布尔条件改变响应码"
            return None
        if cat == "xss":
            # 原文回显（未转义）才记
            # Spring 类型转换错误会把原始输入拼进报错文案，这不是 XSS 回显
            type_err = any(k in txt for k in ("Failed to convert", "For input string",
                                              "Invalid boolean value", "Failed to convert from type"))
            if type_err:
                return None
            for marker in ("<script>alert(1)</script>", "<svg/onload=alert(1)>", "onerror=alert(1)"):
                if marker in txt and marker in payload:
                    return "payload 未转义原样回显"
            return None
        if cat == "cmdi":
            if CMDI_PAT.search(txt[:3000]):
                return "响应含命令执行结果特征"
            return None
        if cat == "traversal":
            if TRAV_PAT.search(txt[:3000]):
                return "响应含系统文件内容特征"
            return None
        if cat == "ssti":
            # 模板表达式被计算为 49，且 baseline 中没有
            if SSTI_RESULT in txt and SSTI_RESULT not in base_txt:
                ctx = txt[max(0, txt.find(SSTI_RESULT) - 30):txt.find(SSTI_RESULT) + 30]
                if "7*7" not in ctx and "$(7*7)" not in ctx:
                    return "模板表达式被求值(7*7=49)"
            return None
        return None

    def _analyze(self, hits, tested):
        if not hits:
            self.safe("S-15", "参数级注入",
                      "%d 次 payload 探测未发现明显注入/回显" % tested)
            return
        by_cat = {}
        for h in hits:
            by_cat.setdefault(h["cat"], []).append(h)
        level_map = {"sqli": "严重", "cmdi": "严重", "traversal": "高危", "ssti": "高危", "xss": "中危"}
        fix_map = {
            "sqli": "使用 MyBatis 参数化查询（#{ }），禁止 ${ } 拼接；排序字段走白名单映射。",
            "xss": "输出编码 + 全局 XSS 过滤器；富文本用白名单清洗（如 jsoup）。",
            "cmdi": "禁止用户输入拼接系统命令；使用白名单参数，避免 Runtime.exec 直接传参。",
            "traversal": "文件路径做规范化校验，限制在根目录内；用 FilenameUtils.normalize 后校验前缀。",
            "ssti": "禁止将用户输入作为模板内容渲染；模板来源固定，变量用安全的上下文传值。",
        }
        for idx, (cat, items) in enumerate(sorted(by_cat.items()), 1):
            ev = "| 接口 | 参数 | payload | 命中原因 | 长度差 |\n|---|---|---|---|---|\n"
            ev += "\n".join("| `%s` | %s | `%s` | %s | %s |" % (
                short(x["path"], 38), x["param"], short(x["payload"], 28),
                x["reason"], x["diff"]) for x in items[:15])
            self.F.add(Finding(
                "FUZZ-%02d" % idx, "%s 类注入嫌疑（%d 处）" % (cat.upper(), len(items)),
                level_map.get(cat, "中危"),
                "对接口参数注入 %s 类 payload 后，响应出现特征性差异（%s），疑似存在该类漏洞，需人工复测确认。"
                % (cat, items[0]["reason"]),
                ev, "可能导致数据泄露、命令执行、文件读取或脚本注入。",
                fix_map.get(cat, "对用户输入做严格校验与上下文相关的编码。"),
                comparison="payload 扫描存在误报，必须人工复测；此处仅记录差异明显的候选。",
                category="注入", target=self.c.base,
                confidence="likely",
                evidence_type="reflection" if cat == "xss" else ("error" if cat == "sqli" else "status"),
                owasp="API8",
                affected=[{"method": x.get("method") or "GET", "path": x["path"],
                           "status": x.get("status"),
                           "detail": "%s=%s（%s）" % (x["param"], short(x["payload"], 40), x["reason"])}
                          for x in items]))
