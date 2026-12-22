# -*- coding: utf-8 -*-
"""断点续跑与发现项序列化往返测试（零第三方依赖、不发任何请求）。"""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import audit
from core.findings import Finding, FindingStore


class _Cfg:
    base_url = "http://127.0.0.1:18099"
    profile = "yudao"

    def get(self, key, default=None):
        return {
            "output.nature": "授权安全测试（测试环境）",
            "scan.write_mode": False,
            "scan.modules": ["web_basics"],
        }.get(key, default)


class _Client:
    def __init__(self, sent=0):
        self.requests_sent = sent

    def save_result(self, path, data):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)


def _ctx(path, sent=0):
    return audit.Context(_Cfg(), _Client(sent), path)


def test_finding_dict_roundtrip():
    """to_dict() 产出的派生字段 affected_count 不得让 from_dict() 崩溃。"""
    f = Finding("X-01", "示例", "高危", "desc", confidence="confirmed",
                evidence_type="reflection", module="idor", owasp="API1",
                affected=[{"method": "GET", "path": "/api/a", "status": 200}])
    d = f.to_dict()
    assert d["affected_count"] == 1
    g = Finding.from_dict(d)
    assert g.id == f.id and g.level == f.level and g.confidence == "confirmed"
    assert g.evidence_type == "reflection" and g.module == "idor" and g.owasp == "API1"
    assert g.affected_count == 1 and g.affected == f.affected
    # 未知/派生字段一律忽略，不会污染 __init__
    d["affected_count"] = 999
    d["future_field"] = "ignored"
    assert Finding.from_dict(d).affected_count == 1


def test_resume_no_double_count():
    """加载历史结果后再 save()，请求数必须是历史 + 本轮，而不是历史翻倍。"""
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "result.json")
        # 模拟第一轮：20 条新格式发现 + 227 次请求
        first = _ctx(path, sent=227)
        for i in range(20):
            f = Finding("R-%02d" % i, "项%d" % i, "中危", "desc", module="idor")
            f.add_affected("GET", "/api/%d" % i, 200)
            first.findings.add(f)
        first.save()
        assert json.load(open(path, encoding="utf-8"))["meta"]["requests"] == 227

        # 第二轮：加载历史后本轮又发出 30 次请求
        second = _ctx(path, sent=30)
        second.load()
        assert second._base_requests == 227
        assert len(second.findings.items) == 20
        assert second.findings.items[0].affected_count == 1
        second.save()
        saved = json.load(open(path, encoding="utf-8"))
        assert saved["meta"]["requests"] == 257, saved["meta"]["requests"]

        # 第三轮：本轮零请求（全跳过），总数仍为 257
        third = _ctx(path, sent=0)
        third.load()
        assert third._base_requests == 257
        assert len(third.findings.items) == 20
        third.save()
        assert json.load(open(path, encoding="utf-8"))["meta"]["requests"] == 257


def test_load_corrupt_result_resets_base():
    """历史结果损坏时必须彻底归零，不能留下半读的计数或发现项。"""
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "result.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"meta": {"requests": 227},
                       "findings": [{"id": "OK-1", "title": "ok", "level": "低危",
                                     "description": "d", "module": "idor"},
                                    {"id": "BAD-1"}]}, f)
        ctx = _ctx(path, sent=10)
        ctx.load()
        assert ctx._base_requests == 0
        assert ctx.findings.items == []
        assert ctx.result.get("meta", {}).get("requests") is None
        ctx.save()
        assert json.load(open(path, encoding="utf-8"))["meta"]["requests"] == 10


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
        print("[PASS]", t.__name__)
    print("All %d resume tests passed." % len(tests))
