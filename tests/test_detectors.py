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


def test_multiple_set_cookie_observed():
    """Client 保留全部 Set-Cookie，检测器逐条观察且不落 Cookie 值。"""
    import email.message
    from core.client import Client
    from core.config import Config

    class _FakeResp:
        def __init__(self, headers, body=b'{"code":0}'):
            self.status = 200
            self.headers = headers
            self._body = body

        def read(self):
            return self._body

        def geturl(self):
            return "http://127.0.0.1:18099/auth/login"

        def close(self):
            pass

    class _FakeOpener:
        def __init__(self, resp):
            self.resp = resp

        def open(self, rq, timeout=None):
            return self.resp

    hd = email.message.Message()
    hd["Content-Type"] = "application/json"
    hd["Set-Cookie"] = "SESSIONID=mock-session-value; Path=/; HttpOnly; SameSite=Lax"
    hd["Set-Cookie"] = "XSRF-TOKEN=mock-xsrf-value; Path=/"
    hd["Set-Cookie"] = "OLD=; Path=/; Max-Age=0"

    cfg = Config(os.path.join(ROOT, "config.minimal.json"))
    cfg.data["target"]["base_url"] = "http://127.0.0.1:18099"
    client = Client(cfg)
    client._get_opener = lambda anon=False: _FakeOpener(_FakeResp(hd))
    r = client.req("GET", "/auth/login", token="")
    assert len(r["set_cookie"]) == 3
    assert "mock-session-value" in r["set_cookie"][0]

    c = ObservationCollector()
    c.observe("GET", "/auth/login", 200, {}, r)
    names = [x["name"] for x in c.cookie_obs]
    assert names == ["SESSIONID", "XSRF-TOKEN", "OLD"], names
    assert c.cookie_obs[0]["httponly"] and not c.cookie_obs[1]["httponly"]
    assert c.cookie_obs[2]["clearing"] is True
    # 只留属性，绝不落原始 Cookie 值
    dump = json.dumps(c.cookie_obs, ensure_ascii=False)
    assert "mock-session-value" not in dump and "mock-xsrf-value" not in dump


def test_content_type_gating_false_positives():
    """前端 JS/HTML、空值参数不再触发 ERR-01 / PII-01 假报。"""
    # HTML 200 含密钥字样与路径 → 不报
    c = ObservationCollector()
    c.observe("GET", "/help", 200, {}, _resp(
        "<html><body>SECRET_KEY = 'x'; /home/app; 10.0.0.1</body></html>",
        {"Content-Type": "text/html"}))
    assert not c.error_hits and not build_findings(c, None, _Cfg())

    # JS 200 含调试配置 → 不报（前端密钥由 web_basics 的 js_dir 负责）
    c = ObservationCollector()
    c.observe("GET", "/static/app.js", 200, {}, _resp(
        'var SECRET_KEY = "x"; var p = "/home/app";',
        {"Content-Type": "application/javascript"}))
    assert not c.error_hits and not build_findings(c, None, _Cfg())

    # JSON 空值字段 → 不报 PII-01
    c = ObservationCollector()
    c.observe("GET", "/api/cfg", 200, {}, _resp(
        '{"password": "", "idCard": "", "secretKey": "   "}',
        {"Content-Type": "application/json"}))
    assert not c.pii_hits and not build_findings(c, None, _Cfg())

    # JSON 500 含 Java 堆栈 → 报 ERR-01，且 debug_config 单独命中不升高危
    c = ObservationCollector()
    c.observe("GET", "/api/err", 500, {}, _resp(
        '{"msg":"java.lang.NullPointerException at com.example.X"}',
        {"Content-Type": "application/json"}, 500))
    f = build_findings(c, None, _Cfg())[0]
    assert f.id == "ERR-01" and f.level == "低危"

    c = ObservationCollector()
    c.observe("GET", "/api/cfg", 200, {}, _resp(
        '{"hint":"spring.datasource pool stats"}',
        {"Content-Type": "application/json"}))
    assert build_findings(c, None, _Cfg())[0].level == "低危"

    # 匿名 JSON 返回真实身份证 → 仍报 PII-01 高危
    c = ObservationCollector()
    c.observe("GET", "/api/anon", 200, {}, _resp(
        '{"idCard": "110101199001010015"}', {"Content-Type": "application/json"}))
    f = build_findings(c, None, _Cfg())[0]
    assert f.id == "PII-01" and f.level == "高危"


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
        print("[PASS]", t.__name__)
    print("All %d detector/model tests passed." % len(tests))
