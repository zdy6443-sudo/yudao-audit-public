# -*- coding: utf-8 -*-
"""
芋道（yudao）二创平台通用安全审计工具
用法：
    python audit.py                      # 使用 config.json
    python audit.py --config other.json  # 指定配置
    python audit.py --check              # 只校验配置，不发包
零第三方依赖，仅用 Python 标准库。
"""
import argparse, json, os, shutil, sys, time, traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import Config, ROOT
from core.client import Client
from core.findings import FindingStore, Finding
from core import defense, trend, html_report
from core.evidence import Evidence
from modules.web_basics import WebBasicsModule
from modules.auth import AuthModule
from modules.api_probe import ApiProbeModule
from modules.storage import StorageModule
from modules.nuclei_scan import NucleiModule
from modules.api_discovery import ApiDiscoveryModule
from modules.swagger_cases import SwaggerCasesModule
from modules.method_auth import MethodAuthModule
from modules.bypass import BypassModule
from modules.idor import IDORModule
from modules.param_fuzz import ParamFuzzModule
from modules.session_security import SessionSecurityModule
from modules.cross_account import CrossAccountModule
from modules.attack_path import AttackPathModule
from modules.schema_fuzz import SchemaFuzzModule
from modules.ext_wapiti import ExtWapitiModule

MODULES = {
    "web_basics": WebBasicsModule,
    "auth": AuthModule,
    "api_probe": ApiProbeModule,
    "api_discovery": ApiDiscoveryModule,
    "swagger_cases": SwaggerCasesModule,
    "method_auth": MethodAuthModule,
    "bypass": BypassModule,
    "idor": IDORModule,
    "cross_account": CrossAccountModule,
    "param_fuzz": ParamFuzzModule,
    "session_security": SessionSecurityModule,
    "storage": StorageModule,
    "nuclei": NucleiModule,
    "attack_path": AttackPathModule,
    "schema_fuzz": SchemaFuzzModule,
    "ext_wapiti": ExtWapitiModule,
}


class Context:
    def __init__(self, cfg, client, result_path):
        self.cfg = cfg
        self.client = client
        self.result_path = result_path
        self.findings = FindingStore()
        self.safe_items = []
        self.cleanup = {}
        self.result = {}
        self.write_changes = []
        self._base_requests = 0

    def record_write(self, module, action, target, detail="", cleanup="待处理"):
        """登记一次真实写入操作，供报告生成「写入验证与环境变更」清单。

        action 建议取值：PUT_FILE / REGISTER_USER / DELETE_USER / SEND_SMS / UPDATE_DATA / OTHER。
        cleanup 填写清理状态，例如「已删除并回查 404」或「未清理，需开发回滚」。
        """
        entry = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "module": module,
            "action": action,
            "target": str(target)[:300],
            "detail": str(detail)[:500],
            "cleanup": cleanup,
        }
        self.write_changes.append(entry)
        return entry

    def load(self):
        self._base_requests = 0
        if os.path.exists(self.result_path):
            try:
                loaded = json.load(open(self.result_path, encoding="utf-8"))
                # 先完整解析所有发现项，再统一提交状态；任何一步失败都不能留下
                # 半读的 _base_requests / findings，否则下一轮请求数会翻倍。
                items = [Finding.from_dict(f) for f in (loaded.get("findings") or [])]
                self.result = loaded
                self._base_requests = int(loaded.get("meta", {}).get("requests") or 0)
                self.findings = FindingStore()
                for f in items:
                    self.findings.add(f)
                self.safe_items = list(loaded.get("safe_items") or [])
                self.cleanup = dict(loaded.get("cleanup") or {})
                self.write_changes = list(loaded.get("write_changes") or [])
                print("  已加载历史结果，中断项将跳过（断点续跑）")
            except Exception as e:
                self.result = {}
                self._base_requests = 0
                self.findings = FindingStore()
                print("  历史结果读取失败，重新开始:", str(e)[:80])
        self.result.setdefault("meta", {})
        m = self.result["meta"]
        m.setdefault("target", self.cfg.base_url)
        m.setdefault("start", time.strftime("%Y-%m-%d %H:%M:%S"))
        m.setdefault("modules", ",".join(self.cfg.get("scan.modules") or []))
        m.setdefault("profile", self.cfg.profile)
        m.setdefault("nature", self.cfg.get("output.nature") or "授权安全测试（测试环境）")
        m.setdefault("write_mode", bool(self.cfg.get("scan.write_mode")))

    def save(self):
        self.result.setdefault("meta", {})
        self.result["meta"]["requests"] = self._base_requests + self.client.requests_sent
        self.result["meta"]["write_mode"] = bool(self.cfg.get("scan.write_mode"))
        self.result["safe_items"] = self.safe_items
        self.result["cleanup"] = self.cleanup
        self.result["write_changes"] = self.write_changes
        self.result["findings"] = [f.to_dict() for f in self.findings.items]
        self.client.save_result(self.result_path, self.result)


def banner():
    print("=" * 62)
    print(" API 安全审计工具  v%s" % VERSION)
    print(" 配置驱动 / 低并发 / 断点续跑 / 16 模块（默认 13 + 1 需双账号 + 2 可选外接） / 核心零第三方依赖")
    print(" profile=yudao 适配芋道二创；profile=generic 适配任意带 Swagger 的平台")
    print("=" * 62)


VERSION = "2.5"


# ── --check 启动前预检 ──────────────────────────────────────────────
# 目标：在发出任何请求之前，就能看清本轮会跑哪些模块、哪些会跳过、为什么。
# 全部基于配置静态推断，不发包、不登录；真实跳过项以最终报告的
# "未覆盖能力"一节为准（那里还会包含运行时的熔断/链路失败等原因）。
MODULE_DESC = {
    "web_basics": "安全响应头 / CORS / 敏感路径",
    "auth": "注册绕过 / 登录失败锁定",
    "api_discovery": "前端 JS / Swagger 接口发现",
    "swagger_cases": "Swagger/OpenAPI 用例生成",
    "api_probe": "接口三态探测 / 注入 / SSRF",
    "method_auth": "同路径多方法越权",
    "bypass": "路径变体鉴权绕过（只读 GET）",
    "idor": "越权读他人资源 / 切租户",
    "cross_account": "双账号交叉越权",
    "param_fuzz": "SQLi/XSS/命令注入 Fuzz",
    "session_security": "JWT / 登出失效 / CSRF",
    "storage": "对象存储 / 预签名越权",
    "nuclei": "nuclei 已知漏洞模板（外挂）",
    "attack_path": "真实攻击路径复现",
    "schema_fuzz": "OpenAPI 属性测试（可选依赖）",
    "ext_wapiti": "外接引擎 Wapiti 页面级 DAST（可选）",
}
# 模块 -> 配置里的 enabled 开关；未列出的模块没有独立开关（由是否在 modules 里决定）
MODULE_ENABLED_KEY = {
    "api_discovery": "discovery.enabled",
    "swagger_cases": "swagger_cases.enabled",
    "method_auth": "method_auth.enabled",
    "bypass": "bypass.enabled",
    "idor": "idor.enabled",
    "cross_account": "cross_account.enabled",
    "param_fuzz": "param_fuzz.enabled",
    "session_security": "session.enabled",
    "storage": "storage.enabled",
    "attack_path": "attack_path.enabled",
    "schema_fuzz": "schema_fuzz.enabled",
    "ext_wapiti": "ext_wapiti.enabled",
}
# 强依赖登录态的模块：匿名态下会自动跳过或空跑（与 README 1.2 口径一致）
AUTH_REQUIRED = ("idor", "cross_account", "param_fuzz", "session_security")


def _identity_hint(cfg):
    """返回 (身份态描述, 是否预期有登录态)。--check 不发包，只做静态判断。"""
    if cfg.get("target.token"):
        return "静态 token（跳过登录接口）", True
    if (cfg.get("target.username") or "").strip() == "__anon_probe__":
        return "匿名黑盒（__anon_probe__，不发登录请求）", False
    if cfg.get("target.username") and cfg.get("target.password"):
        return "认证灰盒（账号 %s；登录能否成功需实际运行验证）" % cfg.get("target.username"), True
    if cfg.get("scan.continue_without_login"):
        return "匿名态（continue_without_login=true）", False
    return "未配置可用凭据", False


def _module_plan(cfg, authed_expected):
    """预测每个模块本轮的执行状态，返回 (状态, 原因) 列表。"""
    mods = cfg.get("scan.modules") or []
    from core.optional import state as optional_state
    sch = optional_state("schemathesis")
    exe = cfg.abspath(cfg.get("nuclei.exe_path") or "")
    nuclei_ok = bool(exe) and os.path.exists(exe)
    tpl_dirs = [cfg.abspath(x.strip()) for x in
                (cfg.get("nuclei.templates_dir") or "").split(",") if x.strip()]
    nuclei_tpl_ok = bool(tpl_dirs) and all(os.path.isdir(d) for d in tpl_dirs)

    plan = []
    for m in mods:
        desc = MODULE_DESC.get(m, m)
        ekey = MODULE_ENABLED_KEY.get(m)
        if ekey and not cfg.get(ekey, True):
            plan.append((m, desc, "跳过", "配置关闭（%s=false）" % ekey))
            continue
        if m == "nuclei":
            if not nuclei_ok:
                plan.append((m, desc, "跳过", "未找到 nuclei.exe（自行下载后配 nuclei.exe_path）"))
            elif not nuclei_tpl_ok:
                plan.append((m, desc, "跳过", "nuclei 模板目录不存在（配 nuclei.templates_dir）"))
            else:
                plan.append((m, desc, "执行", "外挂就绪"))
            continue
        if m == "schema_fuzz":
            if not sch.get("available"):
                plan.append((m, desc, "跳过", "未安装 schemathesis（python -m pip install schemathesis）"))
            else:
                plan.append((m, desc, "执行", "schemathesis %s" % (sch.get("version") or "")))
            continue
        if m == "ext_wapiti":
            from core import exttools
            exe = exttools.locate(cfg.get("ext_wapiti.exe_path") or "",
                                  ("wapiti", "wapiti.exe", "wapiti3"))
            if not exe:
                plan.append((m, desc, "跳过",
                             "未找到 wapiti（安装：python -m pip install wapiti3）"))
            else:
                plan.append((m, desc, "执行", "外接引擎 %s" % os.path.basename(exe)))
            continue
        if m in AUTH_REQUIRED and not authed_expected:
            plan.append((m, desc, "空跑", "需登录态；当前匿名态下会跳过或空跑"))
            continue
        if m == "storage" and not authed_expected:
            plan.append((m, desc, "部分执行", "匿名边界可测；预签名越权需登录态"))
            continue
        plan.append((m, desc, "执行", ""))
    return plan


def compute_uncovered(cfg, extra=None):
    """基于配置开关静态判定本轮未覆盖的能力，供趋势对比识别「未复测」。

    配置关闭的模块与离线检测器不会发出请求，也不会在运行时登记
    skipped_capabilities；若不计入 uncovered_modules，其历史发现会被
    FindingStore._diff() 误判成「已修复」。
    """
    out = set(extra or ())
    for name, ekey in MODULE_ENABLED_KEY.items():
        if not cfg.get(ekey, True):
            out.add(name)
    if not cfg.get("detectors.enabled", True) or \
            not (cfg.get("detectors.error_leak", True) or cfg.get("detectors.pii", True)):
        out.add("offline_detectors")
    if not cfg.get("detectors.cookie", True):
        out.add("session_security")
    return out


def build_check_plan(cfg):
    """--check 与 HTML 报告共用的静态预检数据。不发包，返回可序列化 dict。

    两者必须同源：报告头部的「启动前预检 vs 实际执行」正是拿这里的预测
    去和本轮留证对照，避免文档口径与终端输出各写一套。
    """
    ident, authed = _identity_hint(cfg)
    stat_order = {"跳过": 0, "空跑": 1, "部分执行": 2, "执行": 3}
    from core.optional import lines as optional_lines
    return {
        "identity": ident,
        "modules": [{"module": m, "desc": desc, "status": stat, "reason": why}
                    for m, desc, stat, why in
                    sorted(_module_plan(cfg, authed), key=lambda x: stat_order.get(x[2], 9))],
        "optional_deps": optional_lines(),
    }


def print_check_plan(cfg, plan=None):
    """--check 专用：打印本轮模块预检。不发包。"""
    plan = plan or build_check_plan(cfg)
    print("\n  身份态（静态判断）: %s" % plan["identity"])
    print("\n  ── 本轮模块预检（--check 不发包；以下为基于配置的静态预测）──")
    for row in plan["modules"]:
        line = "    [%s] %-18s %s" % (row["status"], row["module"], row["desc"])
        if row["reason"]:
            line += "\n             └─ %s" % row["reason"]
        print(line)
    print("    ────────────────────────────────────────────────────")
    print("    说明：运行时若遇链路失败/熔断/文档缺失，报告「未覆盖能力」会另列；")
    print("          execute=执行 不代表一定有发现，只代表该模块本轮会真正发包。")


def _collect_rounds(outdir, host, current):
    """汇总 history 归档轮次 + 当前轮，给 HTML 报告画多轮趋势。只读，不写文件。"""
    rounds = []
    hist = os.path.join(outdir or "", "history")
    if os.path.isdir(hist):
        try:
            names = sorted((n for n in os.listdir(hist) if n.endswith(".json")),
                           key=lambda n: os.path.getmtime(os.path.join(hist, n)))
        except Exception:
            names = []
        for n in names:
            if host and host not in n:
                continue
            try:
                data = json.load(open(os.path.join(hist, n), encoding="utf-8"))
            except Exception:
                continue
            m = data.get("meta") or {}
            fs = data.get("findings") or []
            score = sum({"严重": 10, "高危": 7, "中危": 4, "低危": 2}.get(f.get("level"), 0)
                        for f in fs)
            end = str(m.get("end") or "")
            rounds.append({"label": end[5:16].replace(" ", "\n") if end else n[:10],
                           "score": score, "findings": len(fs),
                           "requests": int(m.get("requests") or 0)})
    fs = current.get("findings") or []
    m = current.get("meta") or {}
    score = sum({"严重": 10, "高危": 7, "中危": 4, "低危": 2}.get(f.get("level"), 0)
                for f in fs)
    rounds.append({"label": "本轮", "score": score, "findings": len(fs),
                   "requests": int(m.get("requests") or 0)})
    return rounds


def _load_evidence_records(jsonl):
    """读取已落盘的脱敏留证记录，供可视化报告做接口级聚合。只读。"""
    out = []
    if not jsonl or not os.path.exists(jsonl):
        return out
    try:
        for line in open(jsonl, encoding="utf-8", errors="replace"):
            line = line.strip()
            if line:
                out.append(json.loads(line))
    except Exception:
        return []
    return out


def main():
    ap = argparse.ArgumentParser(
        description="API 安全审计工具 —— 配置驱动 / 默认只读 / 七态判定。仅用于已授权系统。",
        epilog="示例：audit.py init 生成配置 → audit.py 开始扫描；audit.py --check 只校验不发包。")
    ap.add_argument("command", nargs="?", default=None,
                    help="可选子命令：init（交互式生成配置）")
    ap.add_argument("--config", default=None, help="配置文件路径（默认 config.json）")
    ap.add_argument("--check", action="store_true", help="只校验配置，不发包")
    ap.add_argument("--version", action="store_true", help="显示版本号")
    ap.add_argument("--baseline", default=None,
                    help="趋势基线 result/json 文件；默认自动取 history 最新一轮")
    ap.add_argument("--no-baseline", action="store_true",
                    help="本轮不做趋势对比（覆盖 output.baseline_auto）")
    ap.add_argument("--fresh", action="store_true",
                    help="忽略并删除已有结果与留证，强制全量重跑（不读断点续跑）")
    args = ap.parse_args()

    if args.version:
        print("API 安全审计工具 v%s" % VERSION)
        return 0

    if args.command == "init":
        from core.wizard import run as wizard_run
        wizard_run(args.config)
        return 0
    if args.command and args.command not in ("init",):
        ap.error("未知命令: %s（可用: init）" % args.command)

    # 直接运行但没有任何配置时，自动进入向导，避免"报错退出"的糟糕首次体验。
    # 仅在：无子命令 + 未显式 --config + 未 --check + 默认配置文件不存在 时才触发。
    # --check 是脚本化用法（README 主线第 2 步）：无配置时应明确报错退出，
    # 而不是卡在交互式向导里——那会让 CI/批处理/只校验配置的场景挂死。
    cfg_arg = args.config
    if (not cfg_arg and not args.check
            and not os.path.exists(os.path.join(ROOT, "config.json"))):
        print("  未找到 config.json，先进入初始化向导（只需填写一次）。")
        from core.wizard import run as wizard_run
        cfg_arg = wizard_run(None)
        if not cfg_arg:
            print("  已取消，未生成配置。")
            return 1
    if args.check and not cfg_arg and not os.path.exists(os.path.join(ROOT, "config.json")):
        print("[配置错误] 未找到 config.json，--check 无法校验。")
        print("  先复制模板再校验：copy config.minimal.json config.json")
        print("  或运行 python audit.py init 用向导生成配置。")
        return 2

    banner()
    cfg = Config(cfg_arg)
    print("  配置文件:", cfg.path)
    errs = cfg.validate()
    if errs:
        print("\n[配置错误]")
        for e in errs:
            print("  -", e)
        print("\n请修改配置文件后重试。可参考 config.example.json")
        return 2
    print("\n  配置摘要:")
    summary = cfg.summary()
    # 摘要要反映"本轮实际怎么跑"，命令行参数优先于配置，否则屏幕上写的和真正执行的对不上。
    if args.no_baseline:
        summary["趋势基线"] = "关闭（--no-baseline）"
    elif args.baseline:
        summary["趋势基线"] = "命令行 --baseline：%s" % args.baseline
    if args.fresh:
        summary["断点续跑"] = "关闭（--fresh 全量重跑）"
    for k, v in summary.items():
        print("    %-12s %s" % (k, v))

    # 可选依赖：让"哪些增强能力本轮缺席"在开跑前就可见，
    # 而不是等到报告里发现某个模块没结果才去猜。
    from core.optional import lines as optional_lines, probe as optional_probe
    opt_rows = optional_lines()
    if opt_rows:
        print("\n  可选依赖（未安装的能力会自动跳过并在报告中说明）:")
        for row in opt_rows:
            print("    " + row)

    check_plan = build_check_plan(cfg)
    if args.check:
        print_check_plan(cfg, check_plan)
        print("\n[OK] 配置校验通过，未发出任何请求。")
        return 0

    safe_name = (cfg.host or "target").replace(".", "_").replace(":", "_")
    outdir = cfg.abspath(cfg.get("output.dir") or "reports")
    os.makedirs(outdir, exist_ok=True)
    rfile = cfg.get("output.result_file") or os.path.join(outdir, "result_%s.json" % safe_name)
    rfile = cfg.abspath(rfile)

    # ---- 趋势基线 ----
    # 顺序很重要：先把上一轮完整结果归档，再定位基线。否则本轮 result 一覆盖，
    # 历史就永久丢了，趋势对比永远只能对比"配置里手写的那个文件"。
    if cfg.get("output.keep_history", True):
        archived = trend.archive_previous(rfile, outdir, safe_name)
        if archived:
            print("\n  上一轮结果已归档:", archived)
    bfile_cfg = cfg.get("output.baseline_file") or ""
    bpath, bsrc = trend.find_baseline(
        explicit=args.baseline or "",
        configured=cfg.abspath(bfile_cfg) if bfile_cfg else "",
        outdir=outdir, host=safe_name,
        auto=False if args.no_baseline else bool(cfg.get("output.baseline_auto", True)))
    baseline, baseline_src = None, ""
    if bpath:
        if os.path.exists(bpath):
            baseline = trend.load_findings(bpath)
            baseline_src = bsrc
            print("  趋势基线:", bpath)
            print("    来源:", bsrc, "｜基线发现项:", len(baseline))
        else:
            print("  趋势基线文件不存在，本轮不做趋势对比:", bpath)

    # --fresh：只清理本轮直接相关的结果与留证，不动 history 归档与用户其他报告。
    if args.fresh:
        ev_dir = cfg.abspath(cfg.get("evidence.dir") or os.path.join(outdir, "_evidence"))
        removed = []
        for p in (rfile, ev_dir):
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
                removed.append(p)
            elif os.path.isfile(p):
                try:
                    os.remove(p)
                    removed.append(p)
                except OSError:
                    pass
        if removed:
            print("\n  [--fresh] 已清理旧结果与留证，强制全量重跑：")
            for p in removed:
                print("    -", p)

    ctx = Context(cfg, None, rfile)
    ctx.load()
    resumed = ctx._base_requests > 0
    client = Client(cfg)
    ctx.client = client

    # 离线检测器：在留证脱敏前观察已抓响应（零请求增量、不落原始正文）。
    from core import detectors
    collector = detectors.ObservationCollector(
        enabled=bool(cfg.get("detectors.enabled", True)),
        scan_error=bool(cfg.get("detectors.error_leak", True)),
        scan_pii=bool(cfg.get("detectors.pii", True)),
        scan_cookie=bool(cfg.get("detectors.cookie", True)))
    ctx.observations = collector

    # 原始报文留证：报告里的 evidence 是"描述"，这里是可直接核对的原始请求/响应。
    ev = Evidence(
        cfg.abspath(cfg.get("evidence.dir") or os.path.join(outdir, "_evidence")),
        enabled=bool(cfg.get("evidence.enabled", True)),
        max_body=int(cfg.get("evidence.max_body") or 4096),
        max_records=int(cfg.get("evidence.max_records") or 8000),
        reveal_secrets=bool(cfg.get("evidence.reveal_secrets")))
    client.attach_evidence(ev)
    client.attach_observations(collector)
    client.module_tag = "preflight"   # 健康检查/登录阶段发出的请求单独归类

    _ev_state = {"done": False}
    _oob = {"o": None}      # 提前退出的路径也会调 flush_evidence，这里先占位避免未定义

    def flush_evidence():
        """落证并打印。幂等，供提前 return 与正常结束共用。

        提前退出（健康检查失败/登录失败）恰恰是最需要原始报文的场景——
        "HTTP 0 异常"到底是被拒绝、被网关 502 还是证书不对，只能看报文。
        """
        if _ev_state["done"]:
            return {}
        _ev_state["done"] = True
        info = ev.flush()
        if info.get("count"):
            tail = ""
            if info.get("failed"):
                tail += "（其中 %d 条连接异常/未送达）" % info["failed"]
            if info.get("dropped"):
                tail += "，超出上限丢弃 %d 条（可调 evidence.max_records）" % info["dropped"]
            print("\n  原始报文留证: %d 条 -> %s%s" % (info["count"], info["dir"], tail))
        if _oob["o"] is not None:
            p = _oob["o"].flush(info.get("dir") or os.path.join(outdir, "_evidence"))
            if p:
                print("  带外回证: %d 条 -> %s"
                      % (len(_oob["o"].hits()), p))
        return info

    print("\n[1/4] 健康检查")
    if not client.health_check():
        print("  后端 API 不可用，未开始测试。请确认目标可达后重试。")
        flush_evidence()
        return 3

    print("\n[2/4] 登录获取 token")
    # 匿名占位账号（向导在"不提供账号"时写入）：本就不该发登录请求。
    # 直接跳过，避免产生一条误导性的"登录失败"报文，也不用再看 continue_without_login。
    _anon = (cfg.get("target.username") or "").strip() == "__anon_probe__"
    if cfg.get("target.token"):
        print("  使用配置中的静态 token，跳过登录接口")
    elif _anon:
        print("  匿名黑盒模式（__anon_probe__）：不发起登录，后续按未登录态检查。")
    elif not client.login():
        print("  登录失败，请检查账号/密码/租户 ID（或登录路径/格式/token 提取路径）。")
        if cfg.get("target.profile") == "generic":
            print("  提示：generic 模式可用 target.login_body / login_format / token_path 适配；")
            print("        也可直接填 target.token 用已有令牌，或设 scan.continue_without_login=true 只跑匿名检查。")
        if not cfg.get("scan.continue_without_login", False):
            flush_evidence()
            return 4
        print("  已按配置继续：后续仅匿名/配置类检查可用，需要登录态的模块会跳过。")
    if cfg.get("target.permission_path") and client.authed():
        pi = client.req("GET", cfg.get("target.permission_path"), token="auto")
        d = pi.get("json") or {}
        roles, perms = [], []
        for key in ("data", "result"):
            node = d.get(key) if isinstance(d, dict) else None
            if isinstance(node, dict):
                roles = node.get("roles") or []
                perms = node.get("permissions") or []
                if roles or perms:
                    break
        roles = [x.get("code") if isinstance(x, dict) else x for x in roles]
        ctx.result["identity"] = {"roles": roles, "perm_count": len(perms),
                                  "login": "ok" if client.authed() else "anonymous"}
        print("  登录成功；角色:", roles, "权限点:", len(perms))
    else:
        ctx.result["identity"] = {"roles": [], "perm_count": 0,
                                  "login": "static_token" if cfg.get("target.token")
                                  else ("ok" if client.authed() else "anonymous")}
        if client.authed():
            print("  登录成功（未配置 permission_path，跳过权限点统计）")
        else:
            print("  未取得登录态，后续按匿名态检查")
    # 会话与出网通道：报告里要能看出本轮是靠 token 还是 Cookie 登录、
    # 有没有走代理，否则复现时"为什么我这里跑不出来"根本无从下手。
    ctx.result["identity"]["session"] = client.session_info()
    si = client.session_info()
    print("  会话: mode=%s / token=%s / cookies=%s%s"
          % (si["mode"], "有" if si["token"] else "无",
             ",".join(si["cookies"]) if si["cookies"] else "无",
             ("  / 代理 " + si["proxy"]) if si["proxy"] else ""))
    # 把可选依赖的实际可用情况写进结果，报告与复测对比时能看出
    # "某个模块这次没结果"到底是目标没问题，还是依赖没装。
    ctx.result["optional_deps"] = optional_probe()

    # 带外回调通道：默认关闭。放在登录之后启动——目标不可达时没必要先占一个端口。
    # 它把"接口返回 200 所以疑似 SSRF"这类间接判断升级成"目标真的回连了我们"。
    from core.oob import OOB
    oob = OOB(cfg, logger=print)
    ctx.oob = oob
    _oob["o"] = oob
    oob.start()
    ctx.result["oob"] = oob.summary()
    ctx.save()

    print("\n[3/4] 执行测试模块")
    # 本轮未实际执行的模块：趋势对比时其历史发现只能算「未复测」，绝不能算「已修复」。
    uncovered_modules = set()
    for name in cfg.get("scan.modules") or []:
        cls = MODULES.get(name)
        if not cls:
            uncovered_modules.add(name)
            print("  跳过未知模块:", name)
            continue
        ekey = MODULE_ENABLED_KEY.get(name)
        if ekey and not cfg.get(ekey, True):
            uncovered_modules.add(name)
            print("  跳过 %s（%s=false，记为未复测）" % (name, ekey))
            continue
        print("  --- %s ---" % name)
        client.module_tag = name
        before = len(ctx.findings.items)
        try:
            cls(ctx).run()
        except Exception as e:
            uncovered_modules.add(name)
            print("  模块 %s 异常: %s: %s" % (name, type(e).__name__, str(e)[:200]))
            traceback.print_exc()
            ctx.result.setdefault("module_errors", {})[name] = type(e).__name__ + ": " + str(e)[:200]
        # 给本模块新产生的结论打上来源标签，供趋势对比识别"本轮未覆盖"
        for f in ctx.findings.items[before:]:
            if not f.module:
                f.module = name
        ctx.save()
        if client.circuit_open:
            # 旧版本在这里直接 break，导致一次瞬时故障后面的 8 个模块全部静默跳过。
            # 现在只做冷却，让后续模块继续跑；真实宕机会在各自模块里体现为无结果。
            print("  本模块触发熔断，冷却后继续执行后续模块。")
            client.cooldown()
    # 登记了未覆盖能力、且本轮一条请求都没发出的模块，同样视为未复测
    ev_modules = {r.get("module") for r in ev.records if r.get("module")}
    for it in ctx.result.get("skipped_capabilities") or []:
        m = it.get("module")
        if m and m not in ev_modules:
            uncovered_modules.add(m)
    if not cfg.get("detectors.cookie", True):
        ctx.result.setdefault("skipped_capabilities", []).append(
            {"module": "session_security", "name": "Cookie 安全属性",
             "reason": "detectors.cookie=false"})
    uncovered_modules = compute_uncovered(cfg, uncovered_modules)
    ctx.result["meta"]["uncovered_modules"] = sorted(uncovered_modules)
    ctx.result["meta"]["circuit_events"] = client.circuit_events
    client.module_tag = ""
    # 防守验证矩阵（以攻代防）：把攻击/探测类模块的请求结果归为防守动作。
    ctx.result["defense_matrix"] = defense.build(client.defense_log, uncovered_modules)

    # 留证落盘：放在所有模块跑完之后、生成报告之前，
    # 这样报告里才能给出"本轮留证 N 条"以及文件位置。
    ev_info = flush_evidence()
    ctx.result["evidence"] = ev_info
    ctx.result["detector_observations"] = collector.summary()
    # 离线检测器汇总成 Finding：与模块解耦，不影响任何模块的执行顺序与请求数
    for f in detectors.build_findings(collector, ctx, cfg):
        ctx.findings.add(f)
    # 回调计数写进结果，报告里能看出"本轮 OOB 是否真的收到过东西"——
    # 没收到不等于没漏洞，可能只是目标出网受限，这一点必须在报告里讲清。
    ctx.result["oob"] = oob.summary()
    oob.stop()

    print("\n[4/4] 生成报告")
    report = cfg.get("output.report_file") or os.path.join(
        outdir, "安全测试报告_%s_%s.md" % (cfg.host, time.strftime("%Y%m%d")))
    report = cfg.abspath(report)
    meta = dict(ctx.result["meta"])
    meta["modules"] = ", ".join(cfg.get("scan.modules") or [])
    meta["baseline_source"] = baseline_src
    meta["evidence_max_body"] = int(cfg.get("evidence.max_body") or 4096)
    dev_notes = list(cfg.get("output.dev_notes") or []) + list(ctx.result.get("dev_notes") or [])
    md = ctx.findings.render(meta, ctx.safe_items, dev_notes, ctx.cleanup, baseline,
                             write_changes=ctx.write_changes,
                             skipped=ctx.result.get("skipped_capabilities"),
                             evidence=ev_info,
                             oob=ctx.result.get("oob"),
                             uncovered_modules=uncovered_modules,
                             defense=ctx.result.get("defense_matrix"),
                             bypass=ctx.result.get("bypass"))
    with open(report, "w", encoding="utf-8") as f:
        f.write(md)
    ctx.result["meta"]["end"] = time.strftime("%Y-%m-%d %H:%M:%S")
    ctx.save()

    # 单文件离线 HTML 可视化报告：与 Markdown 同源，数字全部来自本轮真实执行结果。
    # 可通过 output.html_report = false 关闭；无留证记录时自动降级为基于 result 的概览。
    html_path = ""
    if cfg.get("output.html_report", True):
        try:
            html_path = os.path.splitext(report)[0] + ".html"
            records = _load_evidence_records(ev_info.get("jsonl"))
            rounds = _collect_rounds(outdir, safe_name, ctx.result)
            hp = html_report.render(
                ctx.result, records, rounds,
                module_desc=MODULE_DESC, cfg_summary=cfg.summary(),
                version=VERSION, report_path=html_path,
                check_plan=check_plan, resumed=resumed)
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(hp)
        except Exception as e:
            print("  HTML 可视化报告生成失败（不影响 Markdown 报告）: %s: %s"
                  % (type(e).__name__, str(e)[:160]))
            html_path = ""

    c = ctx.findings.counts()
    print("\n完成。共 %d 项发现：%s" % (len(ctx.findings.items), c or "无"))
    print("结果数据:", rfile)
    print("报告文件:", report)
    if html_path:
        print("可视化报告:", html_path)
    if ev_info.get("count"):
        print("原始报文:", ev_info.get("jsonl") or ev_info.get("dir"))
    print("总请求数:", client.requests_sent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
