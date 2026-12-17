# -*- coding: utf-8 -*-
"""趋势基线：把上一轮结果归档，并定位本轮要对比的历史报告。

背景：findings.py 早就实现了 compare()（新增/已修复/仍存在），报告里也有
「风险趋势对比」章节，但 output.baseline_file 默认空、也没有命令行参数，
所以这个功能实际上从来没跑起来过——每轮都在打印"趋势基线 未配置"。

这里补上三件事：
  1) 归档：本轮覆盖 result json 之前，先把上一轮完整结果复制到 history/，
     否则同名文件被覆盖，历史就永久丢了；
  2) 定位：命令行 --baseline > 配置 baseline_file > history 里最新一份；
  3) 判稳：未跑完的轮次（没有 meta.end）不归档，避免断点续跑把半成品
     当成"上一轮基线"，比出一堆假的"新增"。
"""
import json
import os
import shutil
import time


def _compact_stamp(meta):
    """把 meta.end 里的数字抠出来做文件名后缀。"""
    s = str((meta or {}).get("end") or "")
    digits = "".join(ch for ch in s if ch.isdigit())
    return digits or time.strftime("%Y%m%d%H%M%S")


def archive_previous(result_path, outdir, host):
    """把上一轮结果归档到 <outdir>/history/。返回归档路径，未归档返回空串。"""
    if not result_path or not os.path.exists(result_path):
        return ""
    try:
        data = json.load(open(result_path, encoding="utf-8"))
    except Exception:
        return ""
    meta = data.get("meta") or {}
    if not meta.get("end"):
        # 没有结束时间 = 上一轮没跑完（正在断点续跑）。这时归档等于把半成品
        # 当基线，下一轮会报出一堆并不存在的"新增问题"。
        return ""
    hist = os.path.join(outdir, "history")
    try:
        os.makedirs(hist, exist_ok=True)
        dst = os.path.join(hist, "result_%s_%s.json" % (host or "target", _compact_stamp(meta)))
        if not os.path.exists(dst):
            shutil.copy2(result_path, dst)
        return dst
    except Exception:
        return ""


def find_baseline(explicit="", configured="", outdir="", host="", auto=True):
    """定位趋势基线文件。返回 (路径, 来源说明)。"""
    if explicit:
        return explicit, "命令行 --baseline"
    if configured:
        return configured, "配置 output.baseline_file"
    if not auto:
        return "", ""
    hist = os.path.join(outdir, "history")
    if not os.path.isdir(hist):
        return "", ""
    try:
        names = [f for f in os.listdir(hist) if f.lower().endswith(".json")]
    except Exception:
        return "", ""
    if host:
        only = [f for f in names if host in f]
        if only:
            names = only
    if not names:
        return "", ""
    paths = [os.path.join(hist, n) for n in names]
    paths.sort(key=lambda p: os.path.getmtime(p))
    return paths[-1], "自动（history 最新一轮）"


def load_findings(path):
    """读取基线里的 findings 列表。兼容老格式（直接是 findings 数组）。"""
    if not path or not os.path.exists(path):
        return []
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:
        return []
    if isinstance(data, dict):
        return data.get("findings") or []
    if isinstance(data, list):
        return data
    return []
