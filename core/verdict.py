# -*- coding: utf-8 -*-
"""判定引擎：用基线差分给出结论，规则全部来自配置。

一次判定只回答两个问题：
  1) 这个路径到底存不存在（还是被 SPA 回退 / 应用层 404 吃掉）；
  2) 匿名访问到底有没有被拦。

七种结论：

  error            请求本身失败（连不上/熔断/token 缺失），不下任何结论
  fallback         命中 SPA 回退，路径实际不存在
  missing          命中"必然不存在"锚点，应用层 404
  method_mismatch  方法不支持（GET 打了 POST-only 接口），匿名没进业务逻辑，不算放行
  gated            命中拒绝基线，鉴权生效
  open             匿名即可拿到业务数据 / 返回成功
  review           无法自动判定，需人工看一眼（报告里单列，不并入结论）

和旧实现的区别：旧代码把"未登录""not supported""-99999"这些字面量写进判断逻辑，
换一个平台就要改代码。现在这些全部是配置项，默认值只是常见集合，按目标改配置即可。
"""
from core import normalize as nz

GATED = "gated"
OPEN = "open"
FALLBACK = "fallback"
MISSING = "missing"
METHOD = "method_mismatch"
ERROR = "error"
REVIEW = "review"

ALL = (ERROR, FALLBACK, MISSING, METHOD, GATED, OPEN, REVIEW)

# 报告用的人读标签
LABEL = {
    ERROR: "请求失败",
    FALLBACK: "SPA 回退（路径不存在）",
    MISSING: "应用层 404",
    METHOD: "方法不支持",
    GATED: "已鉴权拦截",
    OPEN: "匿名可访问",
    REVIEW: "待人工确认",
}

DEFAULTS = {
    # 方法不支持类文案（Spring / Express / Django / FastAPI 常见）
    "method_patterns": ["not supported", "method not allowed", "不支持", "请求方法",
                        "http method", "405"],
    # 未登录/未授权类文案。默认值刻意保守，宁可漏判进 review 也不误报成 open。
    "gate_patterns": ["未登录", "请登录", "登录已过期", "登录失效", "请先登录",
                      "no_login", "not login", "unauthorized", "unauthenticated",
                      "未授权", "无权限", "没有该操作权限", "permission denied",
                      "access denied", "authentication required", "invalid token",
                      "token expired", "forbidden"],
    # 业务码层面的拒绝（各平台自己定，默认留空由基线负责，需要时按目标填）
    "gate_codes": [],
    # 成功码
    "success_codes": ["0", "200", "true", "success=true"],
}


def _cfg_patterns(cfg, key):
    v = cfg.get("baseline." + key) if cfg else None
    if v is None:
        v = DEFAULTS.get(key)
    return [str(x).lower() for x in (v or []) if str(x).strip()]


class Judge:
    def __init__(self, cfg, baseline=None):
        self.cfg = cfg
        self.baseline = baseline
        self.method_pats = _cfg_patterns(cfg, "method_patterns")
        self.gate_pats = _cfg_patterns(cfg, "gate_patterns")
        self.gate_codes = set(str(x) for x in (_cfg_patterns(cfg, "gate_codes")))
        self.success_codes = set(_cfg_patterns(cfg, "success_codes"))

    def _pats_hit(self, pats, fp):
        m = (fp.get("msg") or "").lower()
        return [p for p in pats if p and p in m]

    def judge(self, anon_fp, admin_fp=None, has_login=False):
        """返回 (verdict, reason)。reason 直接写进证据，便于复核。"""
        if not nz_ok(anon_fp):
            return ERROR, "匿名请求失败（%s）" % ((anon_fp or {}).get("msg") or "无响应")

        b = self.baseline

        # 1) SPA 回退：正文与首页逐字相同
        if b and b.spa and nz.same(anon_fp, b.spa):
            return FALLBACK, "响应与首页正文一致，nginx try_files 回退"

        # 2) 应用层 404：与"必然不存在"锚点一致
        if b and b.notfound and nz.same(anon_fp, b.notfound):
            return MISSING, "响应与随机不存在路径一致"

        # 3) 方法不支持：GET 打了只允许其他方法的接口，根本没进业务逻辑
        hit = self._pats_hit(self.method_pats, anon_fp)
        if hit:
            return METHOD, "命中方法不支持特征「%s」" % hit[0]

        # 3.5) 被重定向到登录页 / 响应体就是登录页：这就是拒绝本身。
        #      Cookie 会话站点几乎不用 401，这个判据比任何文案匹配都稳。
        if anon_fp.get("login"):
            return GATED, "匿名请求被引导到登录页（%s）" % (anon_fp.get("final") or "登录页")

        # 4) 明确的未登录/未授权文案
        hit = self._pats_hit(self.gate_pats, anon_fp)
        if hit:
            return GATED, "命中拒绝文案「%s」" % hit[0]

        # 5) 配置指定的拒绝业务码
        if str(anon_fp.get("code")) in self.gate_codes:
            return GATED, "业务码 %s 在拒绝码清单内" % anon_fp.get("code")

        # 6) 与推导出的拒绝基线一致
        if b and b.gate and nz.same(anon_fp, b.gate):
            return GATED, "响应与拒绝基线一致（%s）" % (b.source or "推导")

        # 7) 登录态与匿名态响应完全一致 —— 鉴权没参与判定（最强证据，不看文案）
        if has_login and nz_ok(admin_fp) and nz.same(anon_fp, admin_fp):
            if anon_fp.get("payload"):
                return OPEN, "匿名与登录态响应逐字相同且含业务数据，鉴权未参与判定"
            return REVIEW, "匿名与登录态响应相同但不含业务数据，需确认是否空结果"

        # 8) 匿名就拿到了业务载荷
        if anon_fp.get("payload"):
            return OPEN, "匿名响应含业务数据"

        # 9) 返回成功码
        if str(anon_fp.get("code")) in self.success_codes:
            return OPEN, "匿名声明的业务码 %s 表示成功" % anon_fp.get("code")

        # 10) 兜底：不猜
        return REVIEW, "响应既非拒绝也非成功码（%s）" % nz.describe(anon_fp, 50)

    # ---------- 辅助 ----------
    def exists(self, verdict):
        """路径是否真实存在（用于接口面统计）。"""
        return verdict not in (ERROR, FALLBACK, MISSING, None)

    def summary(self):
        return {"gate": nz.describe(getattr(self.baseline, "gate", None)),
                "spa": nz.describe(getattr(self.baseline, "spa", None), 40),
                "pattern_source": "config",
                "gate_patterns": len(self.gate_pats),
                "method_patterns": len(self.method_pats)}


def nz_ok(fp):
    return bool(fp) and fp.get("st") not in (0, None) and fp.get("kind") != "error"


def tally(rows, key="verdict"):
    """统计结论分布，供报告与一致性校验使用。"""
    from collections import Counter
    c = Counter((r.get(key) or REVIEW) for r in rows)
    return {k: c.get(k, 0) for k in ALL if c.get(k, 0)} 
