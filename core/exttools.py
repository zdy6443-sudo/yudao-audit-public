# -*- coding: utf-8 -*-
"""外接引擎适配层（可选外部工具）。

核心内置模块保持纯标准库、可自审；但成熟的外部 DAST 引擎（如 Wapiti）
在页面/表单级攻击面上覆盖更广，装了就多一层检测，没装就诚实跳过。

本层统一处理：
  - 可执行文件定位（显式路径 → PATH）；
  - 带超时的子进程执行（超时强杀，返回可序列化的摘要）；
  - 输出目录隔离（由调用模块放进本轮 output.dir 下）；
  - 安装提示与失败原因摘录（写进「未覆盖能力」而不是静默跳过）。

约定：外部引擎的原始报告文件可以留档供人工复核，但发现项只摘录
方法/路径/参数/说明，不转载可能含凭据的原始请求或 curl 命令。
"""
import os
import shutil
import subprocess
import time


def locate(exe_path="", names=()):
    """定位外部可执行文件；未找到返回空字符串。"""
    raw = str(exe_path or "").strip()
    if raw:
        p = os.path.expanduser(os.path.expandvars(raw))
        if os.path.isfile(p):
            return os.path.abspath(p)
        found = shutil.which(p)
        return os.path.abspath(found) if found else ""
    for n in names or ():
        found = shutil.which(n)
        if found:
            return os.path.abspath(found)
    return ""


def _decode(b):
    if not b:
        return ""
    for enc in ("utf-8", "gbk"):
        try:
            return b.decode(enc)
        except Exception:
            continue
    return b.decode("utf-8", "replace")


def run(cmd, timeout=120, cwd=None, env=None):
    """执行外部命令，带超时强杀。返回 dict（不抛异常）。"""
    t0 = time.time()
    try:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception as e:
        return {"rc": None, "timed_out": False, "error": "%s: %s" % (type(e).__name__, str(e)[:200]),
                "stdout": "", "stderr": "", "elapsed": round(time.time() - t0, 2)}
    timed_out = False
    try:
        out, err = p.communicate(timeout=max(1, float(timeout)))
        rc = p.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            p.kill()
        except Exception:
            pass
        try:
            out, err = p.communicate(timeout=5)
        except Exception:
            out, err = b"", b""
        rc = -9
    except Exception as e:
        try:
            p.kill()
        except Exception:
            pass
        return {"rc": None, "timed_out": False, "error": "%s: %s" % (type(e).__name__, str(e)[:200]),
                "stdout": "", "stderr": "", "elapsed": round(time.time() - t0, 2)}
    return {"rc": rc, "timed_out": timed_out, "error": "",
            "stdout": _decode(out), "stderr": _decode(err),
            "elapsed": round(time.time() - t0, 2)}


def tail(text, n=300):
    """取输出末尾 n 个字符，用于失败原因摘要。"""
    s = " ".join(str(text or "").split())
    return s[-n:] if len(s) > n else s
