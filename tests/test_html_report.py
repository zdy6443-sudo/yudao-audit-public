# -*- coding: utf-8 -*-
"""HTML 可视化报告的预检对比栏单元测试（零第三方依赖）。"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import html_report  # noqa: E402
from core.config import Config  # noqa: E402


def _plan():
    return {
        "identity": "匿名黑盒（__anon_probe__，不发登录请求）",
        "modules": [
            {"module": "web_basics", "desc": "配置基线", "status": "执行", "reason": ""},
            {"module": "idor", "desc": "越权", "status": "空跑", "reason": "需登录态"},
            {"module": "nuclei", "desc": "CVE", "status": "跳过", "reason": "未找到 nuclei.exe"},
        ],
        "optional_deps": ["未安装 schemathesis"],
    }


def main():
    passed = total = 0

    def case(name, cond):
        nonlocal passed, total
        total += 1
        if cond:
            passed += 1
            print("  [OK] %s" % name)
        else:
            print("  [FAIL] %s" % name)

    plan = _plan()
    # 全部符合预期：执行模块有留证、空跑/跳过未发包
    rows = html_report._build_check_compare(
        plan, {}, {"web_basics": 12}, {"web_basics": [10, 20]}, False)
    case("符合预期数=3、偏差=0",
         [r["verdict"] for r in rows] == ["符合预期"] * 3)
    case("执行模块实际发包与耗时实算",
         rows[0]["requests"] == 12 and abs(rows[0]["sec"] - 0.03) < 1e-6)

    # 预检执行但实际未发包 → 偏差；续跑时属预期
    diff = html_report._build_check_compare(plan, {}, {}, {}, False)
    case("非续跑未发包标为与预检不符", diff[0]["verdict"] == "与预检不符")
    resumed = html_report._build_check_compare(plan, {}, {}, {}, True)
    case("续跑未发包标为续跑跳过", resumed[0]["verdict"] == "续跑跳过")
    case("续跑不计为偏差",
         sum(1 for r in resumed if r["vclass"] == "warn") == 0)

    # 模块运行时异常优先标出
    err = html_report._build_check_compare(
        plan, {"module_errors": {"web_basics": "ValueError: boom"}},
        {"web_basics": 1}, {}, False)
    case("模块异常优先标注", err[0]["verdict"] == "模块异常")

    # 预检跳过/空跑却发包 → 偏差
    unexpected = html_report._build_check_compare(
        plan, {}, {"nuclei": 3, "idor": 1}, {}, False)
    case("跳过却发包标为偏差", unexpected[2]["verdict"] == "与预检不符")
    case("空跑却发包标为偏差", unexpected[1]["verdict"] == "与预检不符")

    # collect_data 透传与 render 断言
    result = {"meta": {"target": "http://127.0.0.1:18099", "start": "2026-12-22 10:00:00",
                       "end": "2026-12-22 10:00:10", "requests": 12},
              "identity": {"login": "anonymous"}, "findings": []}
    records = [{"method": "GET", "path": "/api/a", "status": 200, "ms": 10, "module": "web_basics"}]
    d = html_report.collect_data(result, records, [], check_plan=plan, resumed=False)
    case("collect_data 汇总一致性", d["cmp_ok"] == 3 and d["cmp_diff"] == 0)
    h = html_report.render(result, records, [], check_plan=plan, resumed=False)
    for kw in ("启动前预检 vs 实际执行", "预检身份态", "实际身份态",
               "预检执行/部分执行", "符合预期", "偏差", "启动前可选依赖提示"):
        case("HTML 含「%s」" % kw, kw in h)
    ext = re.findall(r'<(?:script|link)[^>]+(?:src|href)=["\']https?://[^"\']+', h, re.I)
    case("HTML 完全离线（无外链 CDN）", not ext)

    # 防守验证矩阵与绕过对抗矩阵
    result2 = dict(result)
    result2["defense_matrix"] = {
        "totals": {"attempts": 10, "anon_attempts": 6, "authed_attempts": 4,
                   "blocked": 4, "anon_blocked": 4, "anon_blocked_rate": 66.7,
                   "passed": 6, "anon_passed": 2, "not_found": 0, "rejected": 0,
                   "server_error": 0, "no_response": 0, "counts": {}, "anon_counts": {}},
        "modules": [{"module": "param_fuzz", "attempts": 10, "anon_attempts": 6,
                     "authed_attempts": 4, "blocked": 4, "anon_blocked": 4,
                     "anon_blocked_rate": 66.7, "anon_passed": 2,
                     "counts": {"server_error": 0, "no_response": 0},
                     "anon_counts": {"unauth": 3, "forbidden": 1, "rate": 0,
                                     "login_redirect": 0},
                     "server_error_paths": []}],
        "note": "口径说明"}
    result2["bypass"] = {
        "protected_paths": 2, "variants_tested": 6,
        "bypasses": [{"path": "/x", "variant": "dot_json"}],
        "variant_stats": {"dot_json": {"label": "追加 .json 后缀", "desc": "后缀匹配",
                                       "tested": 2, "rejected": 1, "hit": 1}},
        "note": "口径"}
    d2 = html_report.collect_data(result2, records, [], check_plan=plan)
    case("collect_data 透传防守矩阵与绕过矩阵",
         d2["defense"].get("totals", {}).get("attempts") == 10
         and d2["bypass"].get("variants_tested") == 6)
    h2 = html_report.render(result2, records, [], check_plan=plan)
    for kw in ("防守验证矩阵", "匿名拦截率", "66.7%", "绕过对抗矩阵", "追加 .json 后缀",
               "命中绕过"):
        case("HTML 含「%s」" % kw, kw in h2)

    # 与 --check 共用 build_check_plan
    import audit
    cfg = Config("config.minimal.json")
    built = audit.build_check_plan(cfg)
    case("build_check_plan 返回结构化预检",
         bool(built.get("identity"))
         and len(built.get("modules") or []) == len(cfg.get("scan.modules") or []))
    case("最小配置下 schema_fuzz/nuclei 预检为跳过",
         all(r["status"] == "跳过" for r in built["modules"]
             if r["module"] in ("schema_fuzz", "nuclei")))

    print("\n%s  %d/%d 通过" % ("全部通过" if passed == total else "存在失败", passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
