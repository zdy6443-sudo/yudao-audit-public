# -*- coding: utf-8 -*-
"""判定引擎单测：不联网，直接喂构造响应。

重点验证一件事：把 gate_patterns / method_patterns / gate_codes 全部清空后，
引擎仅靠"从目标自身学习到的基线"仍能判对。这是"换个平台不改代码"的核心前提。

运行：python tests/test_judge.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import normalize as nz
from core import verdict as vd
from core.baseline import Baseline


class Cfg:
    """最小配置桩：支持点号路径取值。"""

    def __init__(self, d=None):
        self.d = d or {}

    def get(self, key, default=None):
        if key in self.d:
            return self.d[key]
        node = self.d
        for part in key.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return default
        return node

    def abspath(self, p):
        return p


def resp(status=200, body=None, text=None, err=None):
    """构造一个 client.req 形态的响应。"""
    import json
    t = text
    j = body
    if t is None and j is not None:
        t = json.dumps(j, ensure_ascii=False)
    return {"status": status, "json": j, "text": t or "", "len": len(t or ""),
            "ms": 10, "headers": {}, "err": err}


# 本次真实目标的表现，逐条复刻
SPA_HTML = "<!DOCTYPE html><html><head><title>能源平台</title></head><body><div id=app></div></body></html>"
GATE_JSON = {"resultCode": "NO_LOGIN", "message": "您未登录，请登录！", "code": -4, "success": False}
METHOD_JSON = {"code": -99999, "message": "Request method 'GET' not supported", "success": False}
DATA_JSON = {"resultCode": "SUCCESS", "message": None, "code": 0, "success": True,
             "data": {"list": [{"id": 1, "name": "电表"}], "total": 1}}


def build_baseline(empty_patterns=True):
    """模拟一轮探测：绝大多数接口匿名被拒，少数例外。"""
    b = Baseline("trap")
    b.spa = nz.fingerprint(resp(200, text=SPA_HTML))
    b.notfound = nz.fingerprint(resp(404, body={"code": 404, "message": "Not Found"}))
    rows = []
    # 40 条受保护接口：匿名返回 GATE_JSON，登录后返回 DATA_JSON
    for i in range(40):
        rows.append({"anon_fp": nz.fingerprint(resp(200, body=GATE_JSON)),
                     "admin_fp": nz.fingerprint(resp(200, body=DATA_JSON))})
    cfg = Cfg({"baseline.min_cluster": 3, "baseline.min_ratio": 0.05})
    if empty_patterns:
        cfg.d["baseline.gate_patterns"] = []
        cfg.d["baseline.method_patterns"] = []
        cfg.d["baseline.gate_codes"] = []
        cfg.d["baseline.success_codes"] = ["0", "200"]
    b.learn_gate(rows, cfg, has_login=True)
    return b, cfg


def case(name, got, want):
    ok = got == want
    print(("  PASS  " if ok else "  FAIL  ") + "%-40s got=%-16s want=%s" % (name, got, want))
    return ok


def main():
    passed = 0
    total = 0

    print("\n[1] 完整配置（默认文案规则可用）")
    b, cfg = build_baseline(empty_patterns=False)
    j = vd.Judge(cfg, b)

    checks = [
        ("SPA 回退 → fallback", (resp(200, text=SPA_HTML), None), vd.FALLBACK),
        ("应用层 404 → missing", (resp(404, body={"code": 404, "message": "Not Found"}), None), vd.MISSING),
        ("200+未登录 → gated", (resp(200, body=GATE_JSON), None), vd.GATED),
        ("方法不支持 → method", (resp(200, body=METHOD_JSON), None), vd.METHOD),
        ("匿名拿数据 → open", (resp(200, body=DATA_JSON), None), vd.OPEN),
        ("连接失败 → error", (resp(0, err="timeout"), None), vd.ERROR),
    ]
    for name, (anon, admin), want in checks:
        total += 1
        got, _ = j.judge(nz.fingerprint(anon), nz.fingerprint(admin) if admin else None, False)
        passed += case(name, got, want)

    print("\n[2] 清空全部文案/业务码规则 —— 只靠基线，模拟换平台不改代码")
    b2, cfg2 = build_baseline(empty_patterns=True)
    j2 = vd.Judge(cfg2, b2)
    print("  推导结果: gate=%s source=%s" % (nz.describe(b2.gate, 40), b2.source))
    total += 1
    passed += case("拒绝基线已从数据推出", bool(b2.gate), True)

    total += 1
    got, why = j2.judge(nz.fingerprint(resp(200, body=GATE_JSON)), None, True)
    passed += case("零规则下 匿名被拒 → gated", got, vd.GATED)
    print("       理由:", why)

    total += 1
    got, why = j2.judge(nz.fingerprint(resp(200, body=DATA_JSON)), None, False)
    passed += case("零规则下 匿名拿数据 → open", got, vd.OPEN)

    print("\n[3] 鉴权未参与判定（最强证据，不看任何文案）")
    # 匿名与登录态返回完全一致，且含业务数据
    fp_same = nz.fingerprint(resp(200, body=DATA_JSON))
    total += 1
    got, why = j2.judge(fp_same, fp_same, True)
    passed += case("匿名==登录态且含数据 → open", got, vd.OPEN)
    print("       理由:", why)

    # 匿名与登录都返回空结果：只能进 review，不能报成漏洞
    empty = {"resultCode": "SUCCESS", "code": 0, "data": None}
    fp_e = nz.fingerprint(resp(200, body=empty))
    total += 1
    got, why = j2.judge(fp_e, fp_e, True)
    passed += case("匿名==登录态但空结果 → review", got, vd.REVIEW)
    print("       理由:", why)

    print("\n[4] 易变内容不能影响判定（时间戳/UUID/token）")
    a = resp(200, body={"code": 0, "data": {"list": [{"id": 1, "createTime": "2026-12-15 10:20:31",
                                                     "traceId": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"}]}})
    b_ = resp(200, body={"code": 0, "data": {"list": [{"id": 1, "createTime": "2026-12-16 08:01:02",
                                                      "traceId": "11112222333344445555666677778888"}]}})
    total += 1
    passed += case("时间戳与 traceId 被规范化 → 判为相同", nz.same(nz.fingerprint(a), nz.fingerprint(b_)), True)

    print("\n[5] 无法判定时不猜")
    weird = resp(200, body={"foo": "bar"})
    total += 1
    got, why = j2.judge(nz.fingerprint(weird), None, False)
    passed += case("奇怪响应 → review", got, vd.REVIEW)

    print("\n[6] SSRF 探测：方法/路径不匹配的响应不算\"测过\"")
    from types import SimpleNamespace
    from modules.api_probe import ApiProbeModule
    inv = ApiProbeModule._probe_invalid
    total += 1
    passed += case("405 Not Allowed → 无效探测",
                   inv({"status": 405, "text": "<html>405 Not Allowed</html>"}), True)
    total += 1
    passed += case("404 不存在 → 无效探测", inv({"status": 404, "text": "Not Found"}), True)
    total += 1
    passed += case("业务文案 not supported → 无效探测",
                   inv({"status": 200, "json": {"msg": "Request method 'PUT' not supported"}}), True)
    total += 1
    passed += case("正常 200 响应 → 有效探测",
                   inv({"status": 200, "json": {"code": 0, "msg": "ok"}}), False)
    total += 1
    passed += case("HTTP 200 的 SPA HTML → 无效探测",
                   inv({"status": 200, "text": "<!DOCTYPE html><html><body>index</body></html>",
                        "json": None}), True)
    total += 1
    passed += case("请求未发出（status=0，无可用登录态）→ 无效探测",
                   inv({"status": 0, "text": "", "json": None}), True)
    total += 1
    passed += case("被鉴权拦下 code=401 → 无效探测",
                   inv({"status": 200, "json": {"code": 401, "msg": "账号未登录"}}), True)
    total += 1
    passed += case("被鉴权拦下 HTTP 401 → 无效探测",
                   inv({"status": 401, "json": {"code": 401, "msg": "Unauthorized"}}), True)
    fake = SimpleNamespace(R={"swagger_cases": {"cases": [
        {"path": "/web/admin/thirdParty/info/update", "method": "PUT"},
        {"path": "/web/admin/thirdParty/info/add", "method": "POST"}]}})
    m = ApiProbeModule._declared_methods(fake)
    total += 1
    passed += case("声明方法按路径取到（update=PUT）",
                   m.get("/web/admin/thirdParty/info/update"), "PUT")

    print("\n[7] 假成功不能算成功（方法不匹配错误壳 / SPA 兜底）")
    from modules.method_auth import _grant
    from modules.session_security import SessionSecurityModule
    total += 1
    passed += case("HTTP 200 的 method-not-allowed 错误壳 → 不算放行",
                   _grant({"status": 405, "title": "Method Not Allowed"}, 200), False)
    total += 1
    passed += case("正常 code=0 → 算放行", _grant({"code": 0, "data": {"id": 1}}, 200), True)
    total += 1
    passed += case("HTTP 200 的 SPA HTML → 旧凭据不算有效",
                   SessionSecurityModule._credential_valid(
                       {"status": 200, "text": "<!DOCTYPE html><html>SPA</html>", "json": None}),
                   False)
    fake = SimpleNamespace(
        cfg=Cfg({}),
        R={"api_probe": [
            {"path": "/api/public/notice", "verdict": "open", "admin_status": 200, "admin_code": 0},
            {"path": "/api/users", "verdict": "gated", "admin_status": 200, "admin_code": 0,
             "admin_html": False, "req_path": "/api/users"},
        ]},
        upath=lambda p: p)
    total += 1
    passed += case("受保护接口优先取匿名被拒（gated）的那条",
                   SessionSecurityModule._perm(fake), "/api/users")

    print("\n%s  %d/%d 通过" % ("全部通过" if passed == total else "存在失败", passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
