# -*- coding: utf-8 -*-
"""Swagger/OpenAPI 接口用例生成器。

从 API 文档解析出结构化用例（方法 + 路径 + 参数名/位置/类型/必填/示例 + 请求体），
写入 data/api_cases.json 供下游模块消费，并导出一份可读的 Markdown 用例表。

这是「换平台后如何拿到该平台真实接口用例」的答案：
不用手工整理，只要有 Swagger 文档，跑一次本模块即可自动生成。
支持 OpenAPI v3 与 Swagger v2；找不到文档时自动跳过，不影响其他模块。
"""
import json, os, re, time

from .base import BaseModule
from core.findings import Finding

METHODS = ("get", "post", "put", "delete", "patch", "head", "options")


def sample_value(param):
    """根据参数类型给一个安全、可发送的示例值。"""
    typ = str(param.get("type") or "").lower()
    name = str(param.get("name") or "").lower()
    if param.get("example") is not None:
        return param["example"]
    if param.get("default") is not None:
        return param["default"]
    # 常见分页/状态字段给语义化值
    if name in ("pageno", "pageindex"):
        return 1
    if name in ("pagesize", "limit", "size"):
        return 10
    if name in ("id", "userid", "deptid", "roleid", "tenantid"):
        return 1
    if "code" in name or "captcha" in name:
        return "000000"
    if "mobile" in name or "phone" in name:
        return "13900000001"
    if "url" in name or "path" in name or "file" in name:
        return "test"
    if typ in ("integer", "int", "long"):
        return 1
    if typ in ("number", "float", "double"):
        return 1.0
    if typ == "boolean":
        return True
    if typ == "array":
        return []
    if typ == "object":
        return {}
    return "testprobe"


def resolve_schema(schema, doc, depth=0):
    """解析 $ref，返回 (类型, {字段名: 类型})。depth 防止循环引用。"""
    if not isinstance(schema, dict) or depth > 5:
        return "object", {}
    ref = schema.get("$ref")
    if ref:
        node = doc
        try:
            for part in ref.lstrip("#/").split("/"):
                node = node[part]
            return resolve_schema(node, doc, depth + 1)
        except Exception:
            return "object", {}
    typ = schema.get("type")
    props = schema.get("properties") or {}
    fields = {}
    if isinstance(props, dict):
        for k, v in props.items():
            ft = (v.get("type") if isinstance(v, dict) else None) or "string"
            if isinstance(v, dict) and v.get("$ref"):
                ft, _ = resolve_schema(v, doc, depth + 1)
            fields[k] = ft
    if not typ and ("allOf" in schema or "oneOf" in schema):
        sub = schema.get("allOf") or schema.get("oneOf") or []
        for s in sub:
            _, f = resolve_schema(s, doc, depth + 1)
            for k, v in f.items():
                fields.setdefault(k, v)
        typ = "object"
    return typ or "object", fields


class SwaggerCasesModule(BaseModule):
    name = "swagger_cases"

    def run(self):
        if not self.cfg.get("swagger_cases.enabled", True):
            self.log("已在配置中关闭")
            return
        if "swagger_cases" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        doc, source = self._load_doc()
        if not doc:
            self.R["swagger_cases"] = {"skipped": True, "reason": "未获取到 Swagger/OpenAPI 文档"}
            self.save()
            self.log("跳过：未找到 Swagger 文档（换平台后若关闭了文档，可改用 js_dir 本地 JS）")
            return
        cases = self._parse(doc, source)
        self.R["swagger_cases"] = {
            "source": source, "version": self._version(doc),
            "case_count": len(cases), "cases": cases,
        }
        self.save()
        self.log("解析出 %d 条接口用例（来源 %s，%s）" % (len(cases), source, self._version(doc)))

        files = self._write_outputs(cases)
        self.R["swagger_cases"]["files"] = files
        self.save()
        self.log("  用例库: %s" % files.get("json"))
        self.log("  用例表: %s" % files.get("md"))

        if cases:
            meth_count = {}
            for c in cases:
                meth_count[c["method"]] = meth_count.get(c["method"], 0) + 1
            param_total = sum(len(c["params"]) for c in cases)
            ev = ("- 文档来源：`%s`（%s）\n- 接口用例：**%d** 条，方法分布：%s\n"
                  "- 参数总数：**%d** 个，带请求体：**%d** 条\n\n样例：\n%s"
                  % (source, self._version(doc), len(cases),
                     ", ".join("%s %d" % (k, v) for k, v in sorted(meth_count.items())),
                     param_total, sum(1 for c in cases if c["body_fields"]),
                     "\n".join("- `%s %s` 参数: %s" % (
                         c["method"], c["path"], ", ".join(p["name"] for p in c["params"][:5]))
                         for c in cases[:12])))
            self.F.add(Finding(
                "SWG-01", "已从 Swagger 生成 %d 条接口用例" % len(cases), "信息级",
                "从目标 API 文档自动解析出 %d 条结构化用例（含方法、参数、请求体），"
                "已供 method_auth / param_fuzz / api_probe 使用真实接口元数据。" % len(cases),
                ev, "接口面依赖静态清单会漏测；文档驱动的用例能随平台迭代自动更新。",
                "1. 保留本模块在 modules 列表首位附近，每次执行先刷新用例库。\n"
                "2. 生产环境若关闭 Swagger，可导出文档放到本地并用 swagger_file 配置指向它。\n"
                "3. 用例表 review_api_cases.md 可交给研发/测试确认接口覆盖是否完整。",
                comparison="这条是能力说明，不是漏洞；表明接口来源已从硬编码清单升级为文档驱动。",
                category="接口发现", target=self.c.base))

    def _load_doc(self):
        # 优先级：本地文件 > 独立文档服务 > 在线路径 > swagger-config 分组地址
        sf = self.cfg.abspath(self.cfg.get("swagger_cases.swagger_file") or "")
        if sf and os.path.exists(sf):
            try:
                return json.load(open(sf, encoding="utf-8")), "本地文件: " + os.path.basename(sf)
            except Exception as e:
                self.log("  本地文档读取失败:", str(e)[:60])
        doc_base = (self.cfg.get("swagger_cases.base_url") or self.c.base).rstrip("/")
        timeout = int(self.cfg.get("swagger_cases.timeout") or 20)
        if doc_base != self.c.base:
            self.log("  Swagger 独立地址:", doc_base)
        paths = list(self.cfg.get("swagger_cases.doc_paths") or ["/v3/api-docs", "/v2/api-docs"])

        def fetch(path):
            """返回 (doc, source)；匿名优先，拿不到再带 token。"""
            if self.c.circuit_open:
                return None, ""
            st = 0
            spa = False
            for tok in (None, "auto"):
                r = self.c.req("GET", path, token=tok, timeout=timeout, base=doc_base)
                # no_token 会返回 status=0；不能让它覆盖匿名那次真实的 HTTP 状态，
                # 否则日志会显示"HTTP 0"让人误以为链路不通。
                if r["status"]:
                    st = r["status"]
                    head = (r.get("text") or "")[:200].lower()
                    spa = "<html" in head or "<!doctype" in head
                cand = r.get("json")
                if isinstance(cand, dict) and isinstance(cand.get("paths"), dict):
                    self.log("  %s%s → HTTP %s，%d 个 path" % (doc_base, path, st, len(cand["paths"])))
                    return cand, doc_base + path
                if r.get("err"):
                    self.log("  %s → %s" % (path, r["err"][:60]))
            self.log("  %s%s → HTTP %s（%s，跳过）" % (
                doc_base, path, st, "返回 SPA 兜底页，不是文档" if spa else "无 paths"))
            return None, ""

        for p in paths:
            j, src = fetch(p)
            if j:
                return j, src
        # Knife4j / springdoc 分组文档：/v3/api-docs/swagger-config 会列出每组 URL
        if self.cfg.get("swagger_cases.discover_config", True) and not self.c.circuit_open:
            r = self.c.req("GET", "/v3/api-docs/swagger-config", token=None,
                           timeout=timeout, base=doc_base)
            cfgdoc = r.get("json") or {}
            urls = cfgdoc.get("urls") if isinstance(cfgdoc, dict) else None
            if isinstance(urls, list) and urls:
                self.log("  swagger-config 发现 %d 个分组" % len(urls))
                seen = set(paths)
                for item in urls:
                    p = item.get("url") if isinstance(item, dict) else str(item)
                    if not p or p in seen:
                        continue
                    seen.add(p)
                    j, src = fetch(p)
                    if j:
                        return j, src
        return None, ""

    def _version(self, doc):
        return "OpenAPI " + str(doc.get("openapi") or "") if doc.get("openapi") else \
            ("Swagger " + str(doc.get("swagger") or "") if doc.get("swagger") else "未知版本")

    def _parse(self, doc, source):
        cases = []
        base = (doc.get("basePath") or "")
        if not base and isinstance(doc.get("servers"), list) and doc["servers"]:
            base = str(doc["servers"][0].get("url") or "")
        base = re.sub(r"https?://[^/]+", "", base).rstrip("/")
        maxn = int(self.cfg.get("swagger_cases.max_cases") or 0)
        for path, item in (doc.get("paths") or {}).items():
            if not isinstance(item, dict):
                continue
            for method in METHODS:
                op = item.get(method)
                if not isinstance(op, dict):
                    continue
                params = []
                for p in (op.get("parameters") or []):
                    if not isinstance(p, dict) or p.get("in") == "header":
                        continue
                    sch = p.get("schema") or {}
                    typ = p.get("type") or sch.get("type") or "string"
                    params.append({
                        "name": str(p.get("name") or ""),
                        "in": p.get("in") or "query",
                        "type": typ,
                        "required": bool(p.get("required")),
                        "example": sample_value({"type": typ, "name": p.get("name"),
                                                 "example": p.get("example"),
                                                 "default": p.get("default")}),
                    })
                # 请求体（只取字段清单，不落真实数据）
                body_fields = {}
                body_example = {}
                rb = op.get("requestBody") or {}
                content = rb.get("content") or {}
                sch = (content.get("application/json") or {}).get("schema") or \
                      (content.get("application/x-www-form-urlencoded") or {}).get("schema")
                if sch:
                    _, body_fields = resolve_schema(sch, doc)
                else:
                    old = [p for p in (op.get("parameters") or []) if p.get("in") == "body"]
                    if old:
                        _, body_fields = resolve_schema((old[0].get("schema") or {}), doc)
                for f, ft in list(body_fields.items())[:10]:
                    body_example[f] = sample_value({"type": ft, "name": f})
                cases.append({
                    "method": method.upper(),
                    "path": (base + path) if path.startswith("/") else (base + "/" + path),
                    "raw_path": path,
                    "summary": str(op.get("summary") or op.get("operationId") or "")[:80],
                    "tags": [str(x) for x in (op.get("tags") or [])[:3]],
                    "params": params,
                    "body_fields": body_fields,
                    "body_example": body_example if body_fields else None,
                    "deprecated": bool(op.get("deprecated")),
                })
                if maxn and len(cases) >= maxn:
                    return cases
        return cases

    def _write_outputs(self, cases):
        jf = self.cfg.abspath(self.cfg.get("swagger_cases.case_file") or "data/api_cases.json")
        os.makedirs(os.path.dirname(jf), exist_ok=True)
        payload = {
            "meta": {
                "target": self.c.base, "source": self.R["swagger_cases"].get("source"),
                "version": self.R["swagger_cases"].get("version"),
                "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                "count": len(cases),
            },
            "cases": cases,
        }
        with open(jf, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)

        mf = self.cfg.abspath(self.cfg.get("swagger_cases.markdown_file") or "data/review_api_cases.md")
        L = ["# 接口用例清单（由 Swagger 自动生成）", "",
             "**目标**：%s  " % self.c.base,
             "**来源**：%s（%s）  " % (payload["meta"]["source"], payload["meta"]["version"]),
             "**生成时间**：%s  " % payload["meta"]["generated"],
             "**用例数**：%d" % len(cases), "",
             "> 供研发/测试 review 接口覆盖是否完整。示例值仅用于自动化探测，不会写入真实业务数据。", "",
             "| # | 方法 | 路径 | 说明 | 参数 | 请求体字段 |", "|---|---|---|---|---|---|"]
        for i, c in enumerate(cases, 1):
            pn = ", ".join("%s(%s%s)" % (p["name"], p["in"], "*" if p["required"] else "")
                           for p in c["params"][:6])
            L.append("| %d | %s | `%s` | %s | %s | %s |" % (
                i, c["method"], c["path"], c["summary"][:30], pn[:80],
                ", ".join(list(c["body_fields"].keys())[:6])))
        with open(mf, "w", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")
        return {"json": jf, "md": mf}
