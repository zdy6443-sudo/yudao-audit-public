# -*- coding: utf-8 -*-
"""离线检测器、发现模型升级与趋势对比口径回归测试（零第三方依赖）。"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.detectors import ObservationCollector, build_findings, _parse_set_cookie
from core.findings import Finding, FindingStore
from core import jwt_check


class _Cfg:
    base_url = "http://127.0.0.1:18099"


def _mk_jwt(secret, payload):
    def b(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    h = {"alg": "HS256", "typ": "JWT"}
    signing = b(h) + "." + b(payload)
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return signing + "." + sig


def _resp(text, headers=None, status=200):
    return {"status": status, "text": text, "headers": headers or {}, "ms": 1, "len": len(text)}


def test_error_leak_detector():
    c = ObservationCollector()
    c.observe("GET", "/api/list", 500, {}, _resp(
        '{"msg":"org.springframework.dao.BadSqlGrammar error in your SQL syntax',
        {"Content-Type": "application/json"}, 500))
    c.observe("GET", "/api/ok", 200, {}, _resp('{"code":0,"data":{}}'))
    assert len(c.error_hits) == 1
    assert "sql_error" in c.error_hits[0]["types"]
    assert "java_stack" in c.error_hits[0]["types"]
    # 绝不保存原始正文
    assert "BadSqlGrammar" not in json.dumps(c.error_hits, ensure_ascii=False)
    f = build_findings(c, None, _Cfg())[0]
    assert f.id == "ERR-01" and f.level == "高危"
    assert f.affected_count == 1 and f.confidence == "likely"
    assert f.evidence_type == "error"

    c2 = ObservationCollector()
    c2.observe("GET", "/api/x", 500, {}, _resp("10.0.0.1 unreachable"))
    f2 = build_findings(c2, None, _Cfg())[0]
    assert f2.level == "低危"


def test_pii_detector():
    c = ObservationCollector()
    # 身份证（合法校验位）+ 银行卡（Luhn 合法）+ AWS AK + 密钥字段
    body = json.dumps({"idCard": "110101199001010015",
                       "card": "4111111111111111",
                       "ak": "AKIAIOSFODNN7EXAMPLE",
                       "secretKey": "placeholder"})
    c.observe("GET", "/api/anon", 200, {}, _resp(body, {"Content-Type": "application/json"}))
    assert len(c.pii_hits) == 1
    vals = c.pii_hits[0]["value_types"]
    assert "id_card" in vals and "bank_card" in vals and "aws_ak" in vals, vals
    # 身份证不应被重复算成银行卡，唯一的那条银行卡是 4111111111111111
    assert any("secretkey" in k.lower() for k in c.pii_hits[0]["keys"])
    assert "110101199001010015" not in json.dumps(c.pii_hits, ensure_ascii=False)
    f = build_findings(c, None, _Cfg())[0]
    assert f.id == "PII-01" and f.level == "高危"  # 匿名命中 → 高危

    c2 = ObservationCollector()
    c2.observe("GET", "/api/auth", 200, {"Authorization": "Bearer <MASKED>"},
               _resp(body, {"Content-Type": "application/json"}))
    f2 = build_findings(c2, None, _Cfg())[0]
    assert f2.level == "信息级"  # 认证态 → 信息级，不妄断越权
    assert "需结合数据分级" in f2.description


def test_cookie_parse():
    obs = _parse_set_cookie("SESSIONID=abc123; Path=/; HttpOnly; Secure; SameSite=Lax")
    assert len(obs) == 1
    assert obs[0]["name"] == "SESSIONID" and obs[0]["httponly"] and obs[0]["secure"]
    assert obs[0]["samesite"] == "Lax" and not obs[0]["clearing"]
    assert "abc123" not in json.dumps(obs)
    clr = _parse_set_cookie("SESSIONID=; Path=/; Max-Age=0")
    assert clr[0]["clearing"] is True


def test_jwt_weak_and_expiry():
    tok = _mk_jwt("secret", {"uid": 1, "exp": int(time.time()) + 3600})
    r = jwt_check.check_hs256_weak(tok)
    assert r.get("hit_index") == 1 and r["source"] == "builtin"
    assert "secret" not in json.dumps(r)  # 不回显密钥
    strong = _mk_jwt("a-very-long-random-key-with-high-entropy-918273645", {"uid": 1})
    assert "hit_index" not in jwt_check.check_hs256_weak(strong)

    assert jwt_check.check_expiry({})["issue"] == "missing"
    assert jwt_check.check_expiry({"exp": int(time.time()) - 60})["issue"] == "expired_but_accepted"
    assert jwt_check.check_expiry({"exp": int(time.time()) + 90 * 86400})["issue"] == "too_long"
    assert jwt_check.check_expiry({"exp": int(time.time()) + 3600}) is None


def test_finding_merge_and_compat():
    store = FindingStore()
    f1 = Finding("X-01", "示例", "高危", "desc", confidence="tentative", module="m1")
    f1.add_affected("GET", "/a", 200)
    store.add(f1)
    f2 = Finding("X-01", "示例", "高危", "desc", confidence="confirmed",
                 affected=[{"method": "GET", "path": "/a", "status": 200},
                           {"method": "POST", "path": "/b", "status": 403}])
    store.add(f2)
    assert len(store.items) == 1
    assert store.items[0].affected_count == 2
    assert store.items[0].confidence == "confirmed"

    old = {"id": "OLD-1", "title": "旧结果", "level": "低危",
           "description": "兼容旧结果", "module": "idor"}
    loaded = Finding.from_dict(old)
    assert loaded.confidence == "likely" and loaded.affected_count == 0


def test_diff_uncovered_not_fixed():
    base = [{"id": "SEC-01", "title": "A", "level": "中危", "module": "web_basics"},
            {"id": "IDOR-01", "title": "B", "level": "严重", "module": "idor"}]
    cur = [{"id": "SEC-01", "title": "A", "level": "中危", "module": "web_basics"}]
    added, fixed, still, unverified = FindingStore._diff(
        base, cur, uncovered_modules={"idor"}, with_unverified=True)
    assert not added and not fixed
    assert [x[0] for x in still] == ["SEC-01"]
    assert [x[0] for x in unverified] == ["IDOR-01"]
    # 旧签名保持向后兼容
    assert len(FindingStore._diff(base, cur)) == 3


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
        print("[PASS]", t.__name__)
    print("All %d detector/model tests passed." % len(tests))
