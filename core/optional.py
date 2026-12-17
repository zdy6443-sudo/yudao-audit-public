# -*- coding: utf-8 -*-
"""可选依赖的注册与探测。

核心工具坚持零第三方依赖：整个仓库拷到任何装了 Python 3.8+ 的机器就能跑。
但有些能力确实需要成熟库才做得动（例如 OpenAPI 属性测试要用 schemathesis）。
折中方案是把这类能力做成"软依赖"——装了就用，没装就跳过并说明原因，
绝不让缺包导致整轮扫描崩掉。

三条约定：
  1) 第三方库只在真正执行对应模块时才导入，不在 audit.py 顶部导入；
  2) 未安装时由模块调用 skip_capability() 登记，报告单列一节，
     避免出现"以为测过了，其实压根没跑"这种情况；
  3) --check 阶段就打印可用情况，运行前能看出本轮哪些能力会缺席。

实现上刻意分成两层：
  - state() 只用 importlib.util.find_spec + metadata，很轻，用于探测与展示；
  - get()    才真正 import_module，且导入后缓存，避免重复付导入开销。
schemathesis 这种库导入要一两秒，放在 --check 里全程导入是不可接受的。
"""
import importlib
import importlib.util

OPTIONAL = {
    "schemathesis": {
        "module": "schemathesis",
        "dist": "schemathesis",
        "capability": "OpenAPI 属性测试（schema_fuzz 模块）",
        # 关键：必须装到运行 audit.py 的同一个 Python 环境。exe 版 sys.executable
        # 指向 exe 自身，-m schemathesis 调不起来，所以 exe 用不了此项。
        "install": "python -m pip install schemathesis（装到运行 audit.py 的同一个 Python）",
    },
}

_STATE = {}
_MODULES = {}


def _spec_exists(modname):
    try:
        return importlib.util.find_spec(modname) is not None
    except Exception:
        # 父包不存在、路径损坏等情况 find_spec 也会抛异常，一律视为不可用
        return False


def _dist_version(dist):
    if not dist:
        return ""
    try:
        from importlib.metadata import version
        return version(dist)
    except Exception:
        return ""


def state(name):
    """探测单个可选依赖的状态（不导入模块本体，开销很小）。"""
    if name in _STATE:
        return _STATE[name]
    meta = OPTIONAL.get(name)
    if not meta:
        st = {"name": name, "available": False, "version": "", "module": meta,
              "error": "未在 OPTIONAL 中注册", "capability": name, "install": ""}
        _STATE[name] = st
        return st
    modname = meta.get("module") or name
    st = {
        "name": name,
        "available": False,
        "version": "",
        "error": "",
        "capability": meta.get("capability", ""),
        "install": meta.get("install", ""),
    }
    if _spec_exists(modname):
        st["available"] = True
        st["version"] = _dist_version(meta.get("dist") or modname)
    else:
        st["error"] = "找不到模块 %s，可能未安装" % modname
    _STATE[name] = st
    return st


def get(name):
    """真正导入并返回可选依赖模块；不可用返回 None（不抛异常）。"""
    if name in _MODULES:
        return _MODULES[name]
    st = state(name)
    if not st.get("available"):
        return None
    try:
        mod = importlib.import_module(OPTIONAL[name]["module"])
    except Exception as e:
        # find_spec 通过但导入失败（缺子依赖、ABI 不匹配等），此时状态要修正
        st["available"] = False
        st["error"] = "%s: %s" % (type(e).__name__, str(e)[:120])
        return None
    _MODULES[name] = mod
    return mod


def available(name):
    return bool(state(name).get("available"))


def probe():
    """全部可选依赖状态，可直接写进 result JSON（不含模块对象）。"""
    out = {}
    for n in OPTIONAL:
        st = state(n)
        out[n] = {
            "available": st.get("available", False),
            "version": st.get("version", ""),
            "error": st.get("error", ""),
            "capability": st.get("capability", ""),
            "install": st.get("install", ""),
        }
    return out


def lines():
    """给 --check 与启动日志用的可读行。"""
    rows = []
    for n, info in probe().items():
        if info["available"]:
            rows.append("已启用  %-14s %-8s %s" % (n, info["version"] or "", info["capability"]))
        else:
            rows.append("未安装  %-14s %s" % (n, info["capability"]))
    return rows
