# -*- coding: utf-8 -*-
"""外接引擎适配层与 Wapiti 报告解析的单元测试（纯标准库，不需要安装 wapiti）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import exttools
from modules.ext_wapiti import _fid, parse_report

SAMPLE = {
    "classifications": {
        "sql": {"desc": "SQL injection", "sol": "Use prepared statements", "ref": []},
        "xss": {"desc": "Cross site scripting", "sol": "Escape output", "ref": []},
        "cookieflags": {"desc": "Missing cookie flags", "sol": "Set HttpOnly", "ref": []},
    },
    "vulnerabilities": {
        "sql": [
            {"method": "GET", "path": "/api/users", "parameter": "id", "level": "3",
             "info": "SQL injection found with id=1'", "http_request": "GET /api/users?id=1' Authorization: Bearer SECRET",
             "curl_command": "curl -H 'Authorization: Bearer SECRET' ..."},
            {"method": "GET", "path": "/api/users", "parameter": "id", "level": "3",
             "info": "duplicate row", "http_request": "x", "curl_command": "y"},
            {"method": "POST", "path": "/api/orders", "parameter": "name", "level": "4",
             "info": "boolean blind", "http_request": "x", "curl_command": "y"},
        ],
        "xss": [
            {"method": "GET", "path": "/search", "parameter": "q", "level": "2",
             "info": "reflected XSS", "http_request": "x", "curl_command": "y"},
        ],
        "cookieflags": [],
    },
    "anomalies": {"404": [{"method": "GET", "path": "/x", "info": "timeout", "level": "1"}]},
    "additionals": {},
    "infos": {},
}


def test_wapiti_parse_categories_and_levels():
    fs = parse_report(SAMPLE, "http://127.0.0.1:18099")
    assert [f.id for f in fs] == ["WAP-SQL", "WAP-XSS"]
    by = {f.id: f for f in fs}
    # 同类多条取最高等级：sql 同时有 level 3 与 4 → 严重
    assert by["WAP-SQL"].level == "严重"
    assert by["WAP-XSS"].level == "中危"
    assert "SQL 注入" in by["WAP-SQL"].title
    assert by["WAP-SQL"].target == "http://127.0.0.1:18099"
    assert by["WAP-SQL"].confidence == "likely"
    # 去重：同 (method,path,parameter) 只保留一条 → 共 2 条
    assert by["WAP-SQL"].affected_count == 2
    paths = {(a["method"], a["path"]) for a in by["WAP-SQL"].affected}
    assert ("GET", "/api/users") in paths and ("POST", "/api/orders") in paths
    # 空类别不产出发现项
    assert all(f.id != "WAP-COOKIEFLAGS" for f in fs)


def test_wapiti_parse_does_not_copy_raw_requests():
    fs = parse_report(SAMPLE)
    blob = repr([f.to_dict() for f in fs])
    assert "SECRET" not in blob
    assert "curl -H" not in blob
    assert "http_request" not in blob


def test_wapiti_parse_tolerates_bad_shapes():
    assert parse_report(None) == []
    assert parse_report({}) == []
    assert parse_report({"vulnerabilities": None}) == []
    assert parse_report({"vulnerabilities": {"sql": "oops"}}) == []
    assert parse_report({"vulnerabilities": {"sql": [{"method": "GET", "path": "/a"}]}})[0].level == "中危"


def test_fid_is_stable_and_safe():
    assert _fid("sql") == "WAP-SQL"
    assert _fid("brute_login_form") == "WAP-BRUTELOGIN"
    assert _fid("") == "WAP-OTHER"
    assert _fid("xss") == _fid("XSS")


def test_exttools_locate_and_run():
    # 显式路径可定位解释器本身（只验证存在性，不执行外部工具）
    assert exttools.locate(sys.executable) == os.path.abspath(sys.executable)
    assert exttools.locate("/definitely/not/exist/wapiti-xyz") == ""
    res = exttools.run([sys.executable, "-c", "print('hello-wapiti')"], timeout=10)
    assert res["rc"] == 0 and not res["timed_out"]
    assert "hello-wapiti" in res["stdout"]


def test_exttools_timeout_kills_process():
    res = exttools.run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=1)
    assert res["timed_out"] is True
    assert res["elapsed"] < 8
    assert exttools.tail("a" * 500 + "END", 10) == "aaaaaaEND" or exttools.tail("x" * 50 + "END", 5) == "xxEND"


def test_ext_wapiti_registered_as_optin_module():
    import audit
    from core.config import DEFAULTS
    assert "ext_wapiti" in audit.MODULES
    assert "ext_wapiti" not in DEFAULTS["scan"]["modules"]      # 默认不启用
    assert isinstance(DEFAULTS["ext_wapiti"], dict)
    # 未安装时不报错、不抛异常：--check 预检可正常枚举全部模块
    from core.config import Config
    plan = audit.build_check_plan(Config("config.minimal.json"))
    assert all("module" in r for r in plan["modules"])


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
