# -*- coding: utf-8 -*-
"""接口主动发现：从首页 JS、Swagger/OpenAPI 文档中提取 API 路径，动态扩充接口面。

不再只依赖静态 1111 条清单——换平台后即便接口变了，也能从前端资产里挖出新接口。
抓取遵循全局节流与熔断；结果写入 self.R['discovered_paths']，供 api_probe 合并。
"""
import json, os, re
from urllib.parse import urljoin, urlparse

from .base import BaseModule
from core.findings import Finding

JS_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)
# 芋道/Vue 前端常见："/admin-api/xxx/yyy"；通用平台再加 /api、/v1、/rest 等前缀
SKIP_EXT = re.compile(r'\.(png|jpg|jpeg|gif|svg|css|woff2?|ttf|ico|map)(\?|$)', re.I)


def build_api_re(prefixes):
    pres = [p for p in (prefixes or []) if p]
    if not pres:
        return re.compile(r"^$")
    alt = "|".join(re.escape(p) for p in pres)
    return re.compile(r'["\'`]((?:%s)/[A-Za-z0-9_./{}${}-]+)["\'`]' % alt)


class ApiDiscoveryModule(BaseModule):
    name = "api_discovery"

    def run(self):
        if not self.cfg.get("discovery.enabled", True):
            self.log("已在配置中关闭")
            return
        if "discovered_paths" in self.R:
            self.log("已有发现结果，跳过（断点续跑）")
            return
        prefixes = list(self.cfg.get("discovery.path_prefixes") or [])
        ap = (self.cfg.get("target.api_prefix") or "").rstrip("/")
        if ap and ap not in prefixes:
            prefixes.insert(0, ap)
        self.api_re = build_api_re(prefixes)
        self.gen_re = re.compile(r'["\'`](/[A-Za-z0-9_-]+/[A-Za-z0-9_./{}${}-]{2,})["\'`]')
        found = []
        found += self._from_swagger()
        found += self._from_html_js()
        found += self._from_local_js()
        paths = self._normalize(found)
        self.R["discovered_paths"] = paths
        self.R["discovery_sources"] = self._sources_detail
        self.save()
        self.log("发现接口 %d 条（swagger %d / 前端JS %d）" % (
            len(paths), len(self._swagger_paths), len(self._js_paths)))

        # 合并静态清单 + 动态发现，写入 merged 文件供 api_probe 使用
        if self.cfg.get("discovery.write_merged", True):
            merged = self._merge_with_static(paths)
            mf = self.cfg.abspath(self.cfg.get("discovery.merged_file") or "data/api_discovered.json")
            os.makedirs(os.path.dirname(mf), exist_ok=True)
            with open(mf, "w", encoding="utf-8") as f:
                json.dump(merged, f, ensure_ascii=False, indent=1)
            self.R["discovery_merged_file"] = mf
            self.save()
            self.log("  合并清单 %d 条 → %s" % (len(merged), os.path.basename(mf)))

        if paths:
            self.F.add(Finding(
                "DISC-01", "接口主动发现补充 %d 条路径" % len(paths), "信息级",
                "从前端资产与 API 文档中动态发现 %d 条接口路径，其中部分可能不在静态清单内。" % len(paths),
                "Swagger 提取 %d 条；前端 JS 提取 %d 条；去重后 %d 条。\n\n样例：\n%s" % (
                    len(self._swagger_paths), len(self._js_paths), len(paths),
                    "\n".join("- `%s`" % p for p in paths[:15])),
                "接口面不完整会导致越权、注入等问题漏测。",
                "将动态发现的接口纳入每次回归测试；前后端迭代后重新跑 discovery 模块。",
                comparison="静态清单之外的接口往往是新功能，鉴权最容易遗漏。",
                category="接口发现", target=self.c.base))

    def _fetch(self, path_or_url):
        url = path_or_url if path_or_url.startswith("http") else self.c.base + path_or_url
        return self.c.req("GET", url, token=None, timeout=int(self.cfg.get("discovery.timeout") or 10))

    def _from_swagger(self):
        self._swagger_paths = []
        self._sources_detail = []
        for p in self.cfg.get("discovery.swagger_paths") or []:
            if self.c.circuit_open:
                break
            r = self._fetch(p)
            j = r.get("json")
            n = 0
            if isinstance(j, dict) and isinstance(j.get("paths"), dict):
                for route in j["paths"].keys():
                    self._swagger_paths.append(route)
                    n += 1
            self._sources_detail.append({"source": p, "type": "swagger", "count": n,
                                         "status": r["status"]})
            self.log("  swagger %s → %d 条 (HTTP %s)" % (p, n, r["status"]))
        return self._swagger_paths

    def _from_html_js(self):
        self._js_paths = []
        r = self._fetch("/")
        html = r.get("text") or ""
        js_urls = JS_RE.findall(html)
        js_urls = [urljoin(self.c.base + "/", u) for u in js_urls]
        js_urls = [u for u in js_urls if not SKIP_EXT.search(u)]
        max_js = int(self.cfg.get("discovery.max_pages") or 12)
        self.log("  首页引用 JS %d 个，抓取前 %d 个" % (len(js_urls), max_js))
        for u in js_urls[:max_js]:
            if self.c.circuit_open:
                break
            jr = self.c.req("GET", u, token=None, timeout=int(self.cfg.get("discovery.timeout") or 10))
            txt = jr.get("text") or ""
            hits = self.api_re.findall(txt)
            if not hits and self.cfg.get("discovery.generic_regex", True):
                # 非芋道平台：退化为「/一级/二级」绝对路径，过滤静态资源目录
                cand = self.gen_re.findall(txt)
                hits = [c for c in cand if not re.match(
                    r"^/(assets?|static|css|js|img|images?|fonts?|media|public|dist|build)/", c)]
            before = len(self._js_paths)
            self._js_paths += hits
            self._sources_detail.append({"source": urlparse(u).path[-60:], "type": "js",
                                         "count": len(hits), "status": jr["status"]})
            self.log("    %s → %d 条" % (urlparse(u).path[-50:], len(hits)))
        return self._js_paths

    def _from_local_js(self):
        if not self.cfg.get("discovery.extract_from_js", True):
            return []
        d = self.cfg.abspath(self.cfg.get("discovery.js_dir") or "")
        if not d or not os.path.isdir(d):
            return []
        hits = []
        import glob
        for fp in glob.glob(os.path.join(d, "*.js"))[:200]:
            try:
                hits += self.api_re.findall(open(fp, encoding="utf-8", errors="ignore").read())
            except Exception:
                continue
        self.log("  本地 JS 提取 %d 条" % len(hits))
        return hits

    def _normalize(self, paths):
        out = []
        for p in paths:
            p = p.replace("${", "{")  # 模板变量
            p = re.sub(r"/\d+(?=/|$)", "/{id}", p)  # 数字 ID 归一
            p = p.rstrip("/")
            if len(p) > 3 and p not in out:
                out.append(p)
        return out

    def _merge_with_static(self, discovered):
        # 只读内置清单：源码模式读仓库 data/，onefile 模式读打包资源。
        f = self.cfg.readpath(self.cfg.get("scan.api_list_file") or "")
        static = []
        if f and os.path.exists(f):
            try:
                d = json.load(open(f, encoding="utf-8"))
                static = d if isinstance(d, list) else (d.get("paths") or list(d.keys()))
            except Exception:
                pass
        from modules.api_probe import norm_path
        merged = list(dict.fromkeys([norm_path(x) for x in static] + [norm_path(x) for x in discovered]))
        return merged
