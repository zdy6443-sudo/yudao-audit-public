# -*- coding: utf-8 -*-
"""nuclei 已知漏洞/暴露面扫描模块。

两种模式：
  unauth  —— 无认证基线扫描（默认）， CVE / 暴露面板 / 技术指纹 / 目录泄露
  auth    —— 通过 -H 注入当前 token，扫描需登录才可见的面
限速：-c 2 / -rl 5 / -timeout 5。
带外交互（OAST）：默认 -ni 关闭；nuclei.oast_mode 设为 public/self 后放开，
并可把 templates/_disabled_oast 里那批盲打型模板加进来（需 oast_templates_dir）。
"""
import json, os, subprocess, time

from .base import BaseModule
from core.findings import Finding

SEVERITY_MAP = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息级"}


class NucleiModule(BaseModule):
    name = "nuclei"

    def run(self):
        exe = self.cfg.abspath(self.cfg.get("nuclei.exe_path") or "")
        if not exe or not os.path.exists(exe):
            self.R["nuclei"] = {"skipped": True, "reason": "未找到 nuclei.exe"}
            self.save()
            self.log("跳过：未找到 nuclei.exe")
            return
        raw = self.cfg.get("nuclei.templates_dir") or ""
        dirs = [self.cfg.abspath(x.strip()) for x in raw.split(",") if x.strip()]
        if not dirs or not all(os.path.isdir(d) for d in dirs):
            self.R["nuclei"] = {"skipped": True, "reason": "模板目录不存在",
                                "checked": dirs}
            self.save()
            self.log("跳过：模板目录不存在", dirs)
            return
        templates = ",".join(dirs)

        # 带外交互（OAST）模板：盲打型 CVE 只能靠"目标回连"来确认。
        # 默认 off —— 走公网 interactsh 意味着把目标域名/IP 交给第三方，
        # 授权测试里这通常是不允许的，所以必须显式开启。
        oast = (self.cfg.get("nuclei.oast_mode") or "off").strip().lower()
        if oast not in ("off", "public", "self"):
            oast = "off"
        if oast == "self" and not (self.cfg.get("nuclei.interactsh_server") or "").strip():
            self.skip_capability("nuclei 带外交互模板（OAST）",
                                 "oast_mode=self 但未填 nuclei.interactsh_server")
            oast = "off"
        if oast != "off":
            oast_dir = self.cfg.abspath(self.cfg.get("nuclei.oast_templates_dir") or "")
            if oast_dir and os.path.isdir(oast_dir):
                dirs.append(oast_dir)
                templates = ",".join(dirs)
                extra = len([f for _, _, fs in os.walk(oast_dir) for f in fs
                             if f.endswith((".yaml", ".yml"))])
                self.log("  带外交互模板已加入：%s（%d 个文件）" % (oast_dir, extra))
            elif oast_dir:
                self.log("  警告：oast_templates_dir 不存在，带外交互模板未加入：%s" % oast_dir)
            else:
                self.log("  警告：未配置 oast_templates_dir，_disabled_oast 那批模板不会生效")
            if oast == "public":
                self.log("  警告：OAST 用 nuclei 公网服务器（oast.pro 等），"
                         "目标信息会经第三方；内网/敏感目标请改用 oast_mode=self")
        else:
            oast_dir = self.cfg.abspath(self.cfg.get("nuclei.oast_templates_dir") or "")
            if oast_dir and os.path.isdir(oast_dir):
                # 配了这批模板却没开 OAST，等于"以为测了其实没跑"，必须写进未覆盖能力。
                self.skip_capability("nuclei 带外交互模板（OAST）",
                                     "oast_mode=off：_disabled_oast 模板未执行，"
                                     "盲打型 CVE 无法确认")
        self._oast = oast

        mode = self.cfg.get("nuclei.mode") or "unauth"
        # 跟随 output.dir 而不是写死 reports/nuclei：自定义输出目录时（如自测写到
        # tests/out_xxx），nuclei 的 jsonl 否则会掉进仓库里被误提交。
        outdir = self.cfg.abspath(self.cfg.get("nuclei.output_dir")
                                  or os.path.join(self.cfg.get("output.dir") or "reports", "nuclei"))
        os.makedirs(outdir, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        results = []

        for m in ("unauth", "auth") if mode == "both" else (mode,):
            if m == "auth" and not self.c.authed():
                self.c.login()
            result = self._run_once(exe, templates, outdir, m, stamp)
            results.append(result)

        self.R["nuclei"] = {"results": results, "mode": mode,
                            "oast": getattr(self, "_oast", "off")}
        # 跑到时间上限被 kill 的这轮，模板只跑了一部分。此时"零命中"不能解释成
        # "没有已知漏洞"——那是把没跑完当成没问题。
        cut = [r for r in results if r.get("status") == "timeout"]
        self._truncated = bool(cut)
        if cut:
            self.skip_capability(
                "nuclei 全量模板",
                "nuclei 达到 nuclei.max_seconds=%ss 上限被终止，模板集未跑完"
                "（本轮耗时 %ss），已命中的结果有效，未跑到的模板等于未覆盖；"
                "如需完整结论，请缩小模板范围或提高时间上限后重跑"
                % (self.cfg.get("nuclei.max_seconds"), cut[0].get("seconds")))
        self._parse_findings(outdir, stamp)
        self.save()

    def _run_once(self, exe, templates, outdir, mode, stamp):
        jsonl = os.path.join(outdir, "nuclei_%s_%s.jsonl" % (mode, stamp))
        cmd = [
            exe, "-u", self.c.base, "-t", templates,
            "-jle", jsonl,
            "-c", str(self.cfg.get("nuclei.concurrency") or 2),
            "-rl", str(self.cfg.get("nuclei.rate_limit") or 5),
            "-timeout", str(self.cfg.get("nuclei.timeout") or 5),
            "-retries", "0",
            "-nc", "-silent", "-duc",
            "-s", self.cfg.get("nuclei.severity") or "low,medium,high,critical",
        ]
        # -ni 会剔除所有依赖 interactsh 的模板；只有在 OAST 关闭时才该加。
        oast = getattr(self, "_oast", "off")
        if oast == "off":
            cmd.append("-ni")
        elif oast == "self":
            cmd += ["-iserver", (self.cfg.get("nuclei.interactsh_server") or "").strip()]
            tok = (self.cfg.get("nuclei.interactsh_token") or "").strip()
            if tok:
                cmd += ["-itoken", tok]
        if self.cfg.get("nuclei.exclude_tags"):
            cmd += ["-etags", self.cfg.get("nuclei.exclude_tags")]
        secrets = []
        tok = (self.cfg.get("nuclei.interactsh_token") or "").strip()
        if tok:
            secrets.append(tok)      # 命令回显里别把 interactsh 的 token 打出来
        if mode == "auth":
            # 凭据由 client 统一给出：有 token 用 Authorization，Cookie 会话用 Cookie 头。
            # 否则"已登录扫描"实际上还是匿名扫，那一批模板全白跑。
            for k, v in (self.c.external_auth_headers() or {}).items():
                cmd += ["-H", "%s: %s" % (k, v)]
                secrets.append(str(v))
        self.log("启动 nuclei (%s)：-c %s / -rl %s / -timeout %s" % (
            mode, self.cfg.get("nuclei.concurrency") or 2,
            self.cfg.get("nuclei.rate_limit") or 5, self.cfg.get("nuclei.timeout") or 5))
        t0 = time.time()

        def _mask(x):
            for s in secrets:
                if s and s in x:
                    x = x.replace(s, "<MASKED>")
            return x

        info = {"mode": mode, "cmd_masked": [_mask(x) for x in cmd],
                "jsonl": jsonl, "status": "ok"}
        try:
            cp = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=int(self.cfg.get("nuclei.max_seconds") or 1800),
                                encoding="utf-8", errors="replace")
            info["returncode"] = cp.returncode
            info["stdout_tail"] = (cp.stdout or "")[-600:]
            info["stderr_tail"] = (cp.stderr or "")[-400:]
        except subprocess.TimeoutExpired:
            info["status"] = "timeout"
            info["stderr_tail"] = "nuclei 超时，已终止"
        info["seconds"] = round(time.time() - t0, 1)
        info["findings"] = self._load_jsonl(jsonl)
        self.log("  %s 完成：%d 条，用时 %.1fs" % (mode, len(info["findings"]), info["seconds"]))
        return info

    def _load_jsonl(self, path):
        rows = []
        if not os.path.exists(path):
            return rows
        for line in open(path, encoding="utf-8", errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
        return rows

    def _parse_findings(self, outdir, stamp):
        rows = []
        for mode in ("unauth", "auth"):
            rows += self._load_jsonl(os.path.join(outdir, "nuclei_%s_%s.jsonl" % (mode, stamp)))
        if not rows:
            if getattr(self, "_truncated", False):
                self.safe("S-11", "已知 CVE 与暴露面（nuclei）",
                          "时间上限内零命中，但模板未跑完，不能据此认定无已知漏洞")
            else:
                self.safe("S-11", "已知 CVE 与暴露面（nuclei）", "nuclei 零命中，未命中社区已知漏洞与暴露模式")
            return
        # 去重：同一模板 + 同一 URL 只保留一条
        seen, uniq = set(), []
        for r in rows:
            k = (r.get("template-id"), r.get("matched-at"))
            if k not in seen:
                seen.add(k)
                uniq.append(r)
        grouped = {}
        for r in uniq:
            sev = SEVERITY_MAP.get(str(r.get("info", {}).get("severity", "")).lower(), "信息级")
            grouped.setdefault(sev, []).append(r)
        order = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息级": 4}
        for idx, (sev, items) in enumerate(sorted(grouped.items(), key=lambda x: order.get(x[0], 9)), 1):
            ev = "| 模板 | 严重度 | 匹配地址 | 描述 |\n|---|---|---|---|\n"
            for r in items[:20]:
                i = r.get("info", {})
                ev += "| `%s` | %s | `%s` | %s |\n" % (
                    r.get("template-id", ""), i.get("severity", ""),
                    str(r.get("matched-at", ""))[:90], str(i.get("name", ""))[:60])
            self.F.add(Finding(
                "NUC-%02d" % idx, "nuclei 命中 %d 项 %s 问题" % (len(items), sev), sev,
                "nuclei 使用社区模板在目标上命中 %d 项 %s 问题，需人工复测确认。" % (len(items), sev),
                ev, "命中项可能为已知 CVE、错误配置或暴露面板，部分存在误报，必须人工确认。",
                "按每条命中的模板 ID 查阅修复建议；优先处理 critical/high，确认误报后在报告中标注。",
                comparison="模板类扫描零命中不等于系统无漏洞，业务逻辑漏洞需依靠本工具其他模块。",
                category="已知漏洞", target=self.c.base))
