# -*- coding: utf-8 -*-
"""防守验证矩阵与绕过对抗矩阵的单元测试（纯标准库）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import defense
from modules.bypass import _is_reject, _looks_like_data, _variant_path


def _r(status, j=None, text="", headers=None, final="", redirected=False):
    return {"status": status, "json": j, "text": text, "headers": headers or {},
            "url_final": final, "redirected": redirected}


def test_outcome_http_codes():
    assert defense.outcome_of(_r(401)) == "unauth"
    assert defense.outcome_of(_r(403)) == "forbidden"
    assert defense.outcome_of(_r(429)) == "rate"
    assert defense.outcome_of(_r(404)) == "not_found"
    assert defense.outcome_of(_r(400)) == "rejected"
    assert defense.outcome_of(_r(405)) == "rejected"
    assert defense.outcome_of(_r(500)) == "server_error"
    assert defense.outcome_of(_r(502)) == "server_error"
    assert defense.outcome_of(_r(200, {"code": 0, "data": {}})) == "passed"


def test_outcome_business_code_wrapped_in_200():
    # 国内平台常把 401/403 包在 HTTP 200 里，不能算成"放行"
    assert defense.outcome_of(_r(200, {"code": 401, "msg": "未登录"})) == "unauth"
    assert defense.outcome_of(_r(200, {"code": 403, "msg": "无权限"})) == "forbidden"
    assert defense.outcome_of(_r(200, {"code": "429"})) == "rate"
    # 普通业务错误码（非 401/403/429）仍是已送达业务的响应
    assert defense.outcome_of(_r(200, {"code": 1002000000, "msg": "x"})) == "passed"


def test_outcome_redirect_and_login_page():
    assert defense.outcome_of(_r(302, headers={"Location": "/login"})) == "login_redirect"
    assert defense.outcome_of(_r(302, headers={"Location": "/home"})) == "redirect"
    assert defense.outcome_of(_r(200, text='<form><input type="password"></form>')) == "login_redirect"
    assert defense.outcome_of(_r(200, text="ok", final="http://x/login", redirected=True)) == "login_redirect"


def test_outcome_no_response_is_not_blocked():
    assert defense.outcome_of(_r(0, text="", headers={})) == "no_response"


def test_build_matrix_and_blocked_rate():
    log = [
        {"module": "param_fuzz", "method": "GET", "path": "/a", "status": 401, "outcome": "unauth", "authed": False},
        {"module": "param_fuzz", "method": "GET", "path": "/b", "status": 403, "outcome": "forbidden", "authed": False},
        {"module": "param_fuzz", "method": "GET", "path": "/c", "status": 200, "outcome": "passed", "authed": True},
        {"module": "param_fuzz", "method": "GET", "path": "/d", "status": 0, "outcome": "no_response", "authed": False},
        {"module": "method_auth", "method": "POST", "path": "/e", "status": 429, "outcome": "rate", "authed": False},
        {"module": "method_auth", "method": "POST", "path": "/f", "status": 500, "outcome": "server_error", "authed": True},
        # 非攻击模块不纳入统计
        {"module": "web_basics", "method": "GET", "path": "/", "status": 200, "outcome": "passed", "authed": False},
    ]
    m = defense.build(log, uncovered_modules={"storage", "web_basics"})
    t = m["totals"]
    assert t["attempts"] == 6
    assert t["anon_attempts"] == 4 and t["authed_attempts"] == 2
    assert t["blocked"] == 3          # 401 + 403 + 429
    assert t["anon_blocked"] == 3
    assert t["passed"] == 1 and t["anon_passed"] == 0
    assert t["server_error"] == 1
    assert t["no_response"] == 1
    assert abs(t["blocked_rate"] - 50.0) < 0.01
    assert abs(t["anon_blocked_rate"] - 75.0) < 0.01
    rows = {r["module"]: r for r in m["modules"]}
    assert list(rows) == ["method_auth", "param_fuzz"]
    pf = rows["param_fuzz"]
    assert pf["attempts"] == 4 and pf["anon_attempts"] == 3 and pf["authed_attempts"] == 1
    assert pf["anon_blocked"] == 2 and pf["anon_blocked_rate"] == 66.7
    assert pf["passed_paths"] == ["/c"]
    assert pf["anon_passed"] == 0
    assert rows["method_auth"]["server_error_paths"] == ["/f"]
    assert m["uncovered"] == ["storage"]


def test_build_empty_matrix():
    m = defense.build([], None)
    assert m["totals"]["attempts"] == 0
    assert m["totals"]["blocked_rate"] == 0.0
    assert m["modules"] == []


def test_bypass_variant_paths():
    base = "/admin-api/system/user/get"
    assert _variant_path("trailing_slash", base) == base + "/"
    assert _variant_path("dot_json", base) == base + ".json"
    assert _variant_path("semicolon", base) == base + ";.json"
    assert _variant_path("double_slash", base) == "//admin-api/system/user/get"
    assert _variant_path("dot_segment", base) == "/./admin-api/system/user/get"
    assert _variant_path("case", base) == "/ADMIN-API/system/user/get"


def test_bypass_reject_detection():
    assert _is_reject(_r(401)) is True
    assert _is_reject(_r(403)) is True
    assert _is_reject(_r(200, {"code": 401, "msg": "未登录"})) is True
    assert _is_reject(_r(200, {"code": 403})) is True
    assert _is_reject(_r(200, {"code": 0, "data": {"id": 1}})) is False
    assert _is_reject(_r(404, {"code": 404})) is False


def test_bypass_data_detection():
    assert _looks_like_data(_r(200, {"code": 0, "data": {"id": 1}})) is True
    assert _looks_like_data(_r(200, {"code": 0, "data": {"list": [1]}})) is True
    assert _looks_like_data(_r(200, {"id": 1, "name": "x"})) is True      # 无包装 REST
    assert _looks_like_data(_r(200, [{"id": 1}])) is True
    # 负例：SPA 回退 HTML、错误壳、空 data、登录页
    assert _looks_like_data(_r(200, text="<html><body>spa</body></html>")) is False
    assert _looks_like_data(_r(200, text="<!doctype html><html></html>")) is False
    assert _looks_like_data(_r(200, {"code": 401, "msg": "未登录"})) is False
    assert _looks_like_data(_r(200, {"code": 404, "msg": "not found"})) is False
    assert _looks_like_data(_r(200, {"code": 0, "data": {}})) is False
    assert _looks_like_data(_r(200, {"code": 0, "data": []})) is False
    assert _looks_like_data(_r(200, {"success": False, "error": "x", "data": 1})) is False
    assert _looks_like_data(_r(404, {"code": 0, "data": {"id": 1}})) is False
    assert _looks_like_data(_r(200, text='<input type="password">')) is False


def test_outcome_custom_error_shell_denial():
    # 实战目标：HTTP 200 + code=-4 / resultCode=NO_LOGIN / 未登录，不是 401/403
    no_login = _r(200, {"code": -4, "resultCode": "NO_LOGIN", "message": "未登录", "success": False})
    assert defense.outcome_of(no_login) == "unauth"
    assert _is_reject(no_login) is True
    assert _looks_like_data(no_login) is False
    assert defense.outcome_of(_r(200, {"code": -4, "msg": "无权限"})) == "forbidden"
    assert _is_reject(_r(200, {"resultCode": "NO_LOGIN"})) is True
    # 成功响应里即使出现"未登录"字样也不得误判为拦截
    ok = _r(200, {"code": 0, "data": {"list": [{"tip": "未登录用户可见"}]}})
    assert defense.outcome_of(ok) == "passed"
    assert _is_reject(ok) is False


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in tests:
        try:
            fn()
            print("  PASS", fn.__name__)
        except Exception as e:
            failed += 1
            print("  FAIL", fn.__name__, "-", type(e).__name__, e)
    print("\n%d/%d passed" % (len(tests) - failed, len(tests)))
    sys.exit(1 if failed else 0)
