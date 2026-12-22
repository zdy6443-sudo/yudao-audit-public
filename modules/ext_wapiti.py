# -*- coding: utf-8 -*-
"""外接引擎：Wapiti3（可选外部工具，仅显式加入 scan.modules 时执行）。

定位：内置模块偏 API 与鉴权逻辑；Wapiti 是成熟的 Python 黑盒 Web 扫描器，
补齐页面/表单参数级的 SQLi / XSS / SSRF / XXE / 开放重定向 / CRLF 等攻击面。

接入约定：
  - 在 scan.modules 中加入 "ext_wapiti" 才执行，默认模块清单不含它；
  - 可执行文件查找：ext_wapiti.exe_path → PATH 中的 wapiti / wapiti.exe；
  - 未安装、不可执行或执行失败：登记「本轮未覆盖能力」并跳过，不影响其他模块；
  - 固定 --scope folder，扫描/攻击时长与进程超时都有上限，超时强杀；
  - 输出 JSON 报告到本轮 output.dir/ext_wapiti/ 留档；
  - 发现项只摘录 方法/路径/参数/说明，不转载可能含凭据的 http_request / curl_command。
"""
import json
import os
import re
import time

from .base import BaseModule
from core.findings import Finding
from core import exttools

INSTALL_HINT = ("python -m pip install wapiti3（Python 3.8~3.10 用 3.0.4；"
                "3.12+ 用最新版；3.11 暂无可用版本时请换 3.10/3.12 解释器）")
LEVEL_MAP = {"4": "严重", "3": "高危", "2": "中危", "1": "低危", "0": "信息级",
             4: "严重", 3: "高危", 2: "中危", 1: "低危", 0: "信息级"}
CAT_LABEL = {
    "sql": "SQL 注入", "blindsql": "盲注（时间/布尔）", "xss": "跨站脚本 XSS",
    "permanentxss": "存储型 XSS", "ssrf": "服务端请求伪造 SSRF", "xxe": "XML 外部实体 XXE",
    "exec": "命令注入", "redirect": "开放重定向", "crlf": "CRLF 注入",
    "file": "文件处理异常", "backup": "备份文件暴露", "csrf": "CSRF",
    "cookieflags": "Cookie 安全标志", "csp": "CSP 配置", "http_headers": "安全响应头",
    "methods": "HTTP 方法风险", "shellshock": "Shellshock", "wapp": "技术指纹",
    "nikto": "Nikto 规则", "buster": "目录爆破", "brute_login_form": "登录表单爆破",
    "htaccess": "htaccess 配置",
}


def _short(s, n=120):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def _fid(cat):
    tag = re.sub(r"[^A-Za-z0-9]+", "", str(cat or "")).upper()[:10] or "OTHER"
    return "WAP-" + tag


def parse_report(data, target=""):
    """把 Wapiti JSON 报告解析为 Finding 列表（纯函数，便于单测）。

    报告结构（wapiti 3.x）：
      classifications: {category: {desc, sol, ref}}
      vulnerabilities: {category: [{method, path, parameter, info, level}, ...]}
      anomalies / additionals: 同类结构，默认不生成发现项
    """
    findings = []
    if not isinstance(data, dict):
        return findings
    vulns = data.get("vulnerabilities") or {}
    classes = data.get("classifications") or {}
    if not isinstance(vulns, dict):
        return findings
    for cat in sorted(vulns):
        items = vulns.get(cat) or []
        if not isinstance(items, list) or not items:
            continue
        label = CAT_LABEL.get(cat) or str(cat)
        top = None
        for it in items:
            if not isinstance(it, dict):
                continue
            try:
                v = int(str(it.get("level") or "").strip())
            except Exception:
                continue
            top = v if top is None else max(top, v)
        level = LEVEL_MAP.get(top, "中危") if top is not None else "中危"
        meta = classes.get(cat) if isinstance(classes, dict) else {}
        meta = meta if isinstance(meta, dict) else {}
        affected, seen = [], set()
        for it in items[:40]:
            if not isinstance(it, dict):
                continue
            method = str(it.get("method") or "GET").upper()[:10]
            path = str(it.get("path") or "")[:300]
            param = str(it.get("parameter") or "")[:80]
            info = _short(it.get("info"), 160)
            key = (method, path, param)
            if key in seen:
                continue
            seen.add(key)
            affected.append({
                "method": method, "path": path, "status": None,
                "detail": (("参数 %s：" % param) if param else "") + info,
            })
        if not affected:
            continue
        rows = "\n".join("| %s | `%s` | %s |" % (
            a["method"], _short(a["path"], 70).replace("|", "\\|"),
            _short(a["detail"], 90).replace("|", "\\|")) for a in affected[:15])
        ev = ("| 方法 | 路径 | 参数/说明 |\n|---|---|---|\n" + rows +
              ("\n\n（仅列前 15 条，共 %d 条；完整记录见 Wapiti JSON 报告）" % len(affected)
               if len(affected) > 15 else ""))
        desc = _short(meta.get("desc") or ("外接引擎 Wapiti 报告：%s" % label), 500)
        sol = _short(meta.get("sol") or "按 Wapiti 报告建议修复，并在修复后复测。", 800)
        findings.append(Finding(
            _fid(cat), "%s（外接 wapiti）" % label, level,
            "%s\n\n（来自外接引擎 Wapiti 报告，共 %d 条记录；仅摘录方法/路径/参数/说明，"
            "不转载可能含凭据的原始请求。）" % (desc, len(items)),
            ev,
            "外接引擎检测到该类问题，具体可利用性需按报告中的路径与参数人工复核。",
            sol + "\n\n（修复建议由 Wapiti 报告给出，本工具未对修复结果做验证。）",
            comparison="Wapiti 覆盖页面/表单级攻击面，与内置 API 探测模块互补；"
                       "其命中等级按 Wapiti 原始 level 映射（4 严重 / 3 高危 / 2 中危 / 1 低危）。",
            category="外接引擎", target=target or "", confidence="likely",
            evidence_type="error" if cat in ("sql", "blindsql", "exec", "xss", "permanentxss",
                                             "ssrf", "xxe", "crlf", "redirect") else "config",
            affected=affected, owasp="",
        ))
    return findings


class ExtWapitiModule(BaseModule):
    name = "ext_wapiti"

    def run(self):
        if not self.cfg.get("ext_wapiti.enabled", True):
            self.log("已在配置中关闭")
            return
        if "ext_wapiti" in self.R:
            self.log("已有结果，跳过（断点续跑）")
            return
        exe = exttools.locate(self.cfg.get("ext_wapiti.exe_path") or "",
                              ("wapiti", "wapiti.exe", "wapiti3"))
        if not exe:
            self.R["ext_wapiti"] = {"available": False, "reason": "未找到 wapiti 可执行文件",
                                    "install": INSTALL_HINT}
            self.skip_capability("外接引擎 WAPITI（页面级 DAST）",
                                 "未找到 wapiti 可执行文件；安装：" + INSTALL_HINT)
            self.save()
            return
        outdir = self.cfg.abspath(
            self.cfg.get("ext_wapiti.output_dir")
            or os.path.join(self.cfg.get("output.dir") or "reports", "ext_wapiti"))
        os.makedirs(outdir, exist_ok=True)
        report = os.path.join(outdir, "wapiti_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
        mods = self.cfg.get("ext_wapiti.modules")
        if isinstance(mods, (list, tuple)):
            mods = ",".join(str(x) for x in mods)
        mods = mods or "sql,xss,ssrf,xxe,redirect,crlf"
        req_timeout = int(self.cfg.get("ext_wapiti.request_timeout") or self.cfg.get("scan.timeout") or 6)
        max_scan_time = int(self.cfg.get("ext_wapiti.max_scan_time") or 120)
        max_attack_time = int(self.cfg.get("ext_wapiti.max_attack_time") or 15)
        proc_timeout = int(self.cfg.get("ext_wapiti.timeout") or (max_scan_time + 30))
        cmd = [
            exe, "-u", self.c.base,
            "--scope", str(self.cfg.get("ext_wapiti.scope") or "folder"),
            "-m", mods,
            "-l", str(self.cfg.get("ext_wapiti.level") or 1),
            "-f", "json", "-o", report,
            "--flush-session", "--no-bugreport",
            "-t", str(req_timeout),
            "--max-scan-time", str(max_scan_time),
            "--max-attack-time", str(max_attack_time),
        ]
        if self.cfg.get("ext_wapiti.use_auth", True):
            try:
                tok = self.c.token()
                if tok and tok != "<cookie-session>":
                    sch = (self.cfg.get("target.auth_scheme") or "Bearer").strip()
                    cmd += ["-H", "%s: %s %s" % (self.c.auth_header, sch, tok)]
                elif self.c.session_mode != "token":
                    ck = self.c.cookie_header()
                    if ck:
                        cmd += ["-H", "Cookie: %s" % ck]
            except Exception:
                pass
        for x in (self.cfg.get("ext_wapiti.extra_args") or []):
            cmd.append(str(x))
        self.log("外接引擎 WAPITI：%s（超时 %ss，扫描上限 %ss，模块 %s）"
                 % (os.path.basename(exe), proc_timeout, max_scan_time, mods))
        res = exttools.run(cmd, timeout=proc_timeout, cwd=outdir)
        parsed = {}
        if os.path.isfile(report):
            try:
                with open(report, encoding="utf-8", errors="replace") as f:
                    parsed = json.load(f)
            except Exception as e:
                self.log("  Wapiti 报告解析失败: %s" % str(e)[:120])
        fs = parse_report(parsed, self.c.base)
        for f in fs:
            self.F.add(f)
        vulns = parsed.get("vulnerabilities") if isinstance(parsed, dict) else {}
        total = sum(len(v) for v in (vulns or {}).values() if isinstance(v, list))
        self.R["ext_wapiti"] = {
            "available": True, "exe": exe, "report": report,
            "rc": res.get("rc"), "timed_out": bool(res.get("timed_out")),
            "elapsed": res.get("elapsed"), "vulns": total,
            "categories": sorted(k for k, v in (vulns or {}).items() if v),
            "finding_ids": [f.id for f in fs],
            "stderr_tail": exttools.tail(res.get("stderr") or res.get("stdout"), 300)
                           if (res.get("timed_out") or res.get("rc") not in (0, None)) else "",
        }
        self.save()
        if res.get("timed_out"):
            self.skip_capability("外接引擎 WAPITI（完整扫描）",
                                 "超过 %ss 被终止，仅解析了已落盘的部分报告" % proc_timeout)
        elif res.get("rc") not in (0, None) and not fs:
            self.skip_capability("外接引擎 WAPITI（页面级 DAST）",
                                 "执行失败 rc=%s：%s" % (res.get("rc"),
                                                      exttools.tail(res.get("stderr"), 200)))
        if fs:
            self.log("外接引擎 WAPITI：%d 类 / %d 条记录" % (len(fs), total))
        else:
            self.log("外接引擎 WAPITI：未从报告中发现可归类的问题")
