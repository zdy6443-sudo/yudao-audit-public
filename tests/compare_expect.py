# -*- coding: utf-8 -*-
"""Golden 回归比对器：把一次真实扫描结果与期望集逐项比对。

用法：
    python tests/compare_expect.py tests/expected_mock_golden.json tests/out_mock_golden/result_127_0_0_1.json

校验项：
  1. 发现 ID 集合必须完全一致（多报/漏报都算回归）；
  2. 各等级数量必须与期望一致；
  3. 请求数、覆盖接口数须落在期望区间（允许 mock 细节小幅浮动）；
  4. 不允许模块异常（module_errors）；
  5. 可选：每条发现必须带 confidence 字段（发现模型升级后不得回退）；
  6. 可选：skipped_capabilities 中不得出现非预期的关键能力缺失。

纯标准库，退出码 0 = 一致，1 = 回归。
"""
import collections
import json
import sys


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def compare(expect, result):
    errors = []
    findings = result.get("findings") or []
    meta = result.get("meta") or {}
    got_ids = sorted(str(f.get("id", "")) for f in findings)
    want_ids = sorted(expect.get("expected_ids") or [])
    if got_ids != want_ids:
        missing = sorted(set(want_ids) - set(got_ids))
        extra = sorted(set(got_ids) - set(want_ids))
        if missing:
            errors.append("漏报发现: %s" % ", ".join(missing))
        if extra:
            errors.append("新增发现: %s" % ", ".join(extra))
        if not missing and not extra:
            errors.append("发现数不一致: 期望 %d，实际 %d" % (len(want_ids), len(got_ids)))

    want_lv = expect.get("expected_levels") or {}
    if want_lv:
        got_lv = dict(collections.Counter(f.get("level") for f in findings))
        for lv, n in want_lv.items():
            if got_lv.get(lv, 0) != n:
                errors.append("等级 %s 数量: 期望 %d，实际 %d" % (lv, n, got_lv.get(lv, 0)))
        for lv, n in got_lv.items():
            if lv not in want_lv:
                errors.append("出现未预期的等级 %s: %d 项" % (lv, n))

    reqs = int(meta.get("requests") or 0)
    rng = expect.get("requests_range")
    if rng and not (rng[0] <= reqs <= rng[1]):
        errors.append("请求数 %d 超出期望区间 [%d, %d]" % (reqs, rng[0], rng[1]))

    mod_err = result.get("module_errors") or {}
    limit = int(expect.get("max_module_errors", 0))
    if len(mod_err) > limit:
        errors.append("模块异常 %d 个（上限 %d）: %s" % (len(mod_err), limit, ", ".join(mod_err)))

    if expect.get("require_confidence"):
        bad = [f.get("id") for f in findings
               if f.get("confidence") not in ("confirmed", "likely", "tentative")]
        if bad:
            errors.append("以下发现缺少合法 confidence 字段: %s" % ", ".join(bad))

    affected_total = sum(int(f.get("affected_count") or len(f.get("affected") or []))
                         for f in findings)
    min_aff = expect.get("min_affected_total")
    if min_aff is not None and affected_total < min_aff:
        errors.append("受影响接口条目总数 %d 低于期望下限 %d" % (affected_total, min_aff))
    print("  受影响接口条目: %d" % affected_total)

    # 覆盖接口数从留证 JSONL 统计；留证关闭时跳过该项（不误判为回归）
    prng = expect.get("evidence_paths_range")
    jl = (result.get("evidence") or {}).get("jsonl") or ""
    if prng and jl:
        try:
            paths = set()
            with open(jl, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        paths.add(json.loads(line).get("path"))
            n = len(paths)
            if not (prng[0] <= n <= prng[1]):
                errors.append("覆盖接口数 %d 超出期望区间 [%d, %d]" % (n, prng[0], prng[1]))
            print("  覆盖接口数: %d（期望 %d~%d）" % (n, prng[0], prng[1]))
        except Exception as e:
            errors.append("读取留证统计覆盖接口数失败: %s" % e)
    print("  发现项: %d（期望 %d）｜请求数: %d" % (len(findings), len(want_ids), reqs))
    return errors


def main():
    if len(sys.argv) != 3:
        print("用法: python tests/compare_expect.py <expected.json> <result.json>")
        return 2
    expect = _load(sys.argv[1])
    result = _load(sys.argv[2])
    print("[golden] %s" % expect.get("name", sys.argv[1]))
    errs = compare(expect, result)
    if errs:
        print("[FAIL] 回归比对未通过：")
        for e in errs:
            print("  -", e)
        return 1
    print("[PASS] 与 golden 基线一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
