# -*- coding: utf-8 -*-
"""未覆盖口径与检测器开关解耦测试（零第三方依赖、不发请求）。"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import audit
from core.detectors import ObservationCollector
from core.findings import FindingStore


class _Cfg:
    def __init__(self, values=None):
        self.values = values or {}

    def get(self, key, default=None):
        return self.values.get(key, default)


def _resp(text, headers=None, status=200):
    return {"status": status, "text": text, "headers": headers or {}, "ms": 1, "len": len(text)}


def test_compute_uncovered_config_toggles():
    assert audit.compute_uncovered(_Cfg()) == set()
    c = _Cfg({"idor.enabled": False, "detectors.enabled": False, "detectors.cookie": False})
    u = audit.compute_uncovered(c, {"unknown_mod"})
    assert u == {"idor", "unknown_mod", "offline_detectors", "session_security"}, u
    # 只关一项错误泄露，PII 仍开：不把整个离线分析判为未覆盖
    assert audit.compute_uncovered(_Cfg({"detectors.error_leak": False})) == set()
    assert audit.compute_uncovered(_Cfg({"detectors.error_leak": False,
                                         "detectors.pii": False})) == {"offline_detectors"}


def test_disabled_module_not_counted_as_fixed():
    base = [{"id": "IDOR-01", "title": "越权", "level": "严重", "module": "idor"},
            {"id": "ERR-01", "title": "报错", "level": "低危", "module": "offline_detectors"},
            {"id": "SEC-01", "title": "响应头", "level": "低危", "module": "web_basics"}]
    cur = [{"id": "SEC-01", "title": "响应头", "level": "低危", "module": "web_basics"}]
    uncovered = audit.compute_uncovered(_Cfg({"idor.enabled": False,
                                              "detectors.enabled": False}), {"web_basics"})
    added, fixed, still, unverified = FindingStore._diff(
        base, cur, uncovered_modules=uncovered, with_unverified=True)
    assert not added and not fixed
    assert [x[0] for x in unverified] == ["IDOR-01", "ERR-01"]
    assert [x[0] for x in still] == ["SEC-01"]


def test_cookie_observation_independent_of_content_detectors():
    r = _resp('{"msg":"org.springframework.dao.BadSqlGrammar"}',
              {"Content-Type": "application/json",
               "Set-Cookie": "SESSIONID=abc; HttpOnly; SameSite=Lax"})
    # 关闭离线内容分析，Cookie 观察仍独立工作
    c = ObservationCollector(enabled=False, scan_cookie=True)
    c.observe("POST", "/auth/login", 200, {}, r)
    assert not c.error_hits and not c.pii_hits
    assert len(c.cookie_obs) == 1 and c.cookie_obs[0]["httponly"]
    assert "abc" not in str(c.cookie_obs)

    # 显式关闭 Cookie 观察
    c2 = ObservationCollector(enabled=True, scan_cookie=False)
    c2.observe("POST", "/auth/login", 200, {}, r)
    assert not c2.cookie_obs and len(c2.error_hits) == 1


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
        print("[PASS]", t.__name__)
    print("All %d uncovered tests passed." % len(tests))
