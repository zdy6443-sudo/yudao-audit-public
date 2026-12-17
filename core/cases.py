# -*- coding: utf-8 -*-
"""读取 swagger_cases 生成的用例库，供下游模块消费。无用例时返回空，模块自行回退。"""
import json, os


def load_cases(cfg):
    """返回 (cases, path)。文件不存在、格式错误或目标不匹配时返回 ([], "")。

    目标校验很关键：用例库是落盘复用的，如果上次跑的是另一个平台，
    残留的用例会让下游模块用错误的参数名/路径去 fuzz 新目标，产生误导性结果。
    """
    f = cfg.abspath(cfg.get("swagger_cases.case_file") or "data/api_cases.json")
    if not f or not os.path.exists(f):
        return [], ""
    try:
        d = json.load(open(f, encoding="utf-8"))
    except Exception:
        return [], ""
    if isinstance(d, dict):
        meta = d.get("meta") or {}
        old = str(meta.get("target") or "").rstrip("/")
        cur = (cfg.base_url or "").rstrip("/")
        if old and cur and old != cur:
            print("  [用例库] %s 属于其他目标（%s），已忽略，请先重跑 swagger_cases"
                  % (os.path.basename(f), old), flush=True)
            return [], ""
        cases = d.get("cases") or []
    else:
        cases = d
    return (cases if isinstance(cases, list) else []), f


def path_methods(cases):
    """{path: [METHOD,...]}"""
    out = {}
    for c in cases:
        p = c.get("path") or c.get("raw_path") or ""
        m = str(c.get("method") or "GET").upper()
        if p:
            out.setdefault(p, [])
            if m not in out[p]:
                out[p].append(m)
    return out


def param_names(cases, limit=30):
    """从用例库统计高频参数名（按出现次数降序）。"""
    from collections import Counter
    cnt = Counter()
    for c in cases:
        for p in c.get("params") or []:
            n = p.get("name")
            if n and len(str(n)) <= 40:
                cnt[str(n)] += 1
        bf = c.get("body_fields") or {}
        fields = bf.keys() if isinstance(bf, dict) else bf
        for f in fields:
            if f and len(str(f)) <= 40:
                cnt[str(f)] += 1
    return [n for n, _ in cnt.most_common(limit)]


def sample_for(cases, path, method="GET"):
    """取某接口某方法的示例参数，返回 (query_dict, body_dict)。"""
    for c in cases:
        m = str(c.get("method") or "").upper()
        p = c.get("path") or c.get("raw_path")
        if m == method.upper() and p == path:
            q = {x["name"]: x.get("example") for x in (c.get("params") or []) if x.get("in") == "query"}
            return q, (c.get("body_example") or {})
    return {}, {}
