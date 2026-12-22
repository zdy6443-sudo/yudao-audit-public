# -*- coding: utf-8 -*-
"""发现项模型、CVSS 评分与 Markdown 报告生成（含趋势对比、研发建议）。"""
import time

LEVEL_ORDER = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息级": 4, "对照项": 5}
LEVEL_WEIGHT = {"严重": 10, "高危": 7, "中危": 4, "低危": 2, "信息级": 0, "对照项": 0}


CONFIDENCE_ORDER = {"tentative": 0, "likely": 1, "confirmed": 2}
CONFIDENCE_LABEL = {"confirmed": "已确认", "likely": "较可能", "tentative": "待复核"}
EVIDENCE_TYPES = ("oob", "reflection", "timing", "status", "error", "config")


class Finding:
    def __init__(self, fid, title, level, description, evidence="", impact="",
                 fix="", comparison="", category="", target="", cvss=None, cwe=None,
                 confidence=None, evidence_type=None, affected=None, module="", owasp=""):
        self.id = fid
        self.title = title
        self.level = level
        self.description = description
        self.evidence = evidence
        self.impact = impact
        self.fix = fix
        self.comparison = comparison
        self.category = category
        self.target = target
        self.cvss = cvss          # 可选：CVSS v3.1 向量串，如 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        self.cwe = cwe            # 可选：CWE 编号，如 CWE-306
        # 结论可解释性：一句话结论之外，还要能回答"影响哪些接口、有多确定、靠什么证据"
        self.confidence = confidence or "likely"
        self.evidence_type = evidence_type or "status"
        self.affected = [dict(x) for x in (affected or []) if isinstance(x, dict)]
        self.module = module
        self.owasp = owasp

    @property
    def affected_count(self):
        return len(self.affected)

    def add_affected(self, method="", path="", status=None, detail=""):
        """合并一条受影响接口；同 method+path+status 不重复登记。"""
        key = (str(method or "").upper(), str(path or ""), status)
        for x in self.affected:
            if (str(x.get("method") or "").upper(), str(x.get("path") or ""),
                    x.get("status")) == key:
                if detail and not x.get("detail"):
                    x["detail"] = str(detail)[:300]
                return False
        self.affected.append({"method": str(method or "").upper(),
                              "path": str(path or ""), "status": status,
                              "detail": str(detail)[:300]})
        return True

    def to_dict(self):
        return dict(id=self.id, title=self.title, level=self.level,
                    description=self.description, evidence=self.evidence,
                    impact=self.impact, fix=self.fix, comparison=self.comparison,
                    category=self.category, target=self.target,
                    cvss=self.cvss, cwe=self.cwe,
                    confidence=self.confidence, evidence_type=self.evidence_type,
                    affected=self.affected, affected_count=self.affected_count,
                    module=self.module, owasp=self.owasp)

    # __init__ 支持的参数白名单；to_dict() 里的 affected_count 是 @property 派生字段，
    # 不能直接回传给 __init__，否则断点续跑加载历史结果会抛 TypeError。
    _INIT_FIELDS = ("fid", "title", "level", "description", "evidence", "impact",
                    "fix", "comparison", "category", "target", "cvss", "cwe",
                    "confidence", "evidence_type", "affected", "module", "owasp")

    @classmethod
    def from_dict(cls, d):
        d = dict(d)
        d["fid"] = d.pop("id", d.get("fid"))
        d = {k: v for k, v in d.items() if k in cls._INIT_FIELDS}
        # 兼容旧结果：补齐新增字段默认值
        for k in ("cvss", "cwe"):
            d.setdefault(k, None)
        d.setdefault("confidence", "likely")
        d.setdefault("evidence_type", "status")
        d.setdefault("affected", [])
        d.setdefault("module", "")
        d.setdefault("owasp", "")
        return cls(**d)


class FindingStore:
    def __init__(self):
        self.items = []

    def add(self, finding):
        """同 id 不再直接丢弃，而是合并影响接口与置信度。

        旧行为：同一规则在多个接口命中时只留第一条，报告无法回答"影响哪些接口"。
        现在按 method+path+status 聚合 affected[]，并保留更高置信度。
        """
        for x in self.items:
            if x.id != finding.id:
                continue
            for a in (finding.affected or []):
                x.add_affected(a.get("method"), a.get("path"),
                               a.get("status"), a.get("detail"))
            if CONFIDENCE_ORDER.get(finding.confidence, 0) > CONFIDENCE_ORDER.get(x.confidence, 0):
                x.confidence = finding.confidence
            if not x.module and finding.module:
                x.module = finding.module
            if not x.owasp and finding.owasp:
                x.owasp = finding.owasp
            return
        self.items.append(finding)

    def counts(self):
        c = {}
        for f in self.items:
            c[f.level] = c.get(f.level, 0) + 1
        return c

    def risk_score(self):
        """加权风险分：严重 10 / 高危 7 / 中危 4 / 低危 2。仅作趋势参考，非 CVSS 综合分。"""
        return sum(LEVEL_WEIGHT.get(f.level, 0) for f in self.items)

    def sorted_items(self):
        return sorted(self.items, key=lambda x: (LEVEL_ORDER.get(x.level, 9), x.id))

    @staticmethod
    def _diff(baseline_items, current_items, uncovered_modules=None, with_unverified=False):
        """趋势对比：两组均为 dict 列表（Finding.to_dict 格式）。

        uncovered_modules 为本轮未实际执行的模块名集合：这些模块在基线里的历史发现
        只能算「本轮未复测」，**绝不能算「已修复」**——否则关掉一个模块重跑，
        报告就会Fake出一片"全部修复"的假象。
        """
        base = {x.get("id"): x for x in (baseline_items or [])}
        cur = {x.get("id"): x for x in (current_items or [])}
        uncovered = set(uncovered_modules or ())
        fixed, unverified = [], []
        for i, b in base.items():
            if i in cur:
                continue
            row = (i, b.get("title", ""), b.get("level", ""))
            if b.get("module") and b.get("module") in uncovered:
                unverified.append(row)
            else:
                fixed.append(row)
        added = [(x["id"], x.get("title", ""), x.get("level", "")) for x in current_items if x["id"] not in base]
        still = [(x["id"], x.get("title", ""), x.get("level", "")) for x in current_items if x["id"] in base]
        order = LEVEL_ORDER
        added.sort(key=lambda x: order.get(x[2], 9))
        fixed.sort(key=lambda x: order.get(x[2], 9))
        still.sort(key=lambda x: order.get(x[2], 9))
        unverified.sort(key=lambda x: order.get(x[2], 9))
        if with_unverified:
            return added, fixed, still, unverified
        return added, fixed, still

    def render(self, meta, safe_items=None, dev_notes=None, cleanup=None, baseline=None,
               write_changes=None, skipped=None, evidence=None, oob=None,
               uncovered_modules=None, defense=None, bypass=None):
        """生成完整 Markdown 报告。baseline 为上次报告的 findings 列表（可选）。"""
        L = []
        add = L.append
        # 动态章节编号：可选章节不出现时后续章节号自动前移
        _cn = ["一", "二", "三", "四", "五", "六", "七", "八", "九", "十"]
        _sec = [0]

        def sec(name):
            _sec[0] += 1
            return "## %s、%s" % (_cn[_sec[0] - 1] if _sec[0] <= len(_cn) else str(_sec[0]), name)

        add("# 安全测试报告")
        add("")
        add("**目标**：%s" % meta.get("target", ""))
        add("**测试时间**：%s" % meta.get("start", ""))
        add("**测试性质**：%s" % meta.get("nature", "授权安全测试（测试环境）"))
        add("**测试工具**：API 安全审计工具（配置驱动，低并发模式，profile=%s）" % meta.get("profile", "yudao"))
        add("**报告生成时间**：%s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        add("")
        add("---")
        add("")
        add(sec("执行摘要"))
        add("")
        cnt = self.counts()
        add("本次测试启用模块：%s；累计发出 %s 次请求（含断点续跑前的请求）。" % (
            meta.get("modules", ""), meta.get("requests", "-")))
        add("")
        add("| 等级 | 数量 |")
        add("|---|---|")
        for lv in ("严重", "高危", "中危", "低危", "信息级"):
            if cnt.get(lv):
                add("| %s | %d |" % (lv, cnt[lv]))
        if not cnt:
            add("| 未发现问题 | 0 |")
        add("")
        add("**风险加权分**：%d（严重×10 / 高危×7 / 中危×4 / 低危×2，仅用于版本间趋势参考）。" % self.risk_score())
        add("")
        if baseline is not None:
            added, fixed, still, unverified = self._diff(
                baseline, [f.to_dict() for f in self.items],
                uncovered_modules=uncovered_modules, with_unverified=True)
            add("**与基线对比**：新增 %d 项、修复 %d 项、仍存在 %d 项%s。" % (
                len(added), len(fixed), len(still),
                ("、本轮未复测 %d 项（属未覆盖能力，不计入修复）" % len(unverified))
                if unverified else ""))
            add("")
        add("---")
        add("")
        add(sec("漏洞详情"))
        add("")
        if not self.items:
            add("本次测试未发现明确漏洞。")
        for f in self.sorted_items():
            add("### %s　%s" % (f.id, f.title))
            add("")
            meta_line = "**等级**：%s" % f.level
            if f.confidence:
                meta_line += "　|　**置信度**：%s（%s）" % (
                    f.confidence, CONFIDENCE_LABEL.get(f.confidence, f.confidence))
            if f.evidence_type:
                meta_line += "　|　**证据类型**：%s" % f.evidence_type
            if f.affected_count:
                meta_line += "　|　**影响接口**：%d" % f.affected_count
            if f.owasp:
                meta_line += "　|　**OWASP**：%s" % f.owasp
            if f.cvss:
                meta_line += "　|　**CVSS v3.1**：`%s`" % f.cvss
            if f.cwe:
                meta_line += "　|　**CWE**：%s" % f.cwe
            add(meta_line)
            add("")
            add("**描述**")
            add("")
            add(f.description or "—")
            add("")
            if f.affected:
                add("**受影响接口**")
                add("")
                add("| 方法 | 路径 | 状态码 | 说明 |")
                add("|---|---|---|---|")
                for a in f.affected[:30]:
                    cell = lambda k: str(a.get(k) or "—").replace("|", "\\|").replace("\n", " ")
                    add("| %s | `%s` | %s | %s |" % (
                        cell("method"), cell("path"), cell("status"), cell("detail")))
                if len(f.affected) > 30:
                    add("| … | 其余 %d 条见结果 JSON 的 `affected` 字段 | | |" % (len(f.affected) - 30))
                add("")
            if f.evidence:
                add("**验证过程与证据**")
                add("")
                add(f.evidence)
                add("")
            if f.impact:
                add("**危害**")
                add("")
                add(f.impact)
                add("")
            if f.comparison:
                add("**对比说明**：%s" % f.comparison)
                add("")
            if f.fix:
                add("**修复方案**")
                add("")
                add(f.fix)
                add("")
            add("---")
            add("")

        # 断点续跑可能跨轮累积同一个正向结论编号，按编号去重后再渲染
        seen_safe, uniq_safe = set(), []
        for item in safe_items or []:
            sid = item[0] if isinstance(item, (list, tuple)) and item else str(item)
            if sid in seen_safe:
                continue
            seen_safe.add(sid)
            uniq_safe.append(item)
        if uniq_safe:
            add(sec("已验证安全项（正向结论）"))
            add("")
            add("| # | 项目 | 结论 |")
            add("|---|---|---|")
            for sid, title, concl in uniq_safe:
                add("| %s | %s | %s |" % (sid, title, concl))
            add("")
            add("---")
            add("")

        if defense is not None:
            add(sec("防守验证矩阵（以攻代防）"))
            add("")
            add("本节把攻击/探测类模块发出的每次请求，按目标返回的**防守动作**归类，"
                "回答一个与漏洞列表互补的问题：防线对攻击请求有没有反应、反应得对不对。")
            add("")
            tt = defense.get("totals") or {}
            cc = tt.get("counts") or {}
            if tt.get("attempts"):
                add("- 本轮攻击/探测请求 **%d** 次（匿名 **%d** / 登录态 **%d**）：明确拦截 **%d** 次"
                    "（整体拦截率 %.1f%%；其中匿名请求被拦截 %d 次，匿名拦截率 **%.1f%%**）；"
                    "放行 2xx %d 次（其中匿名放行 %d 次）；404 未暴露 %d 次；参数/方法被拒 %d 次；"
                    "服务端异常 5xx **%d** 次；未送达 **%d** 次。"
                    % (tt.get("attempts", 0), tt.get("anon_attempts", 0),
                       tt.get("authed_attempts", 0), tt.get("blocked", 0),
                       tt.get("blocked_rate", 0.0), tt.get("anon_blocked", 0),
                       tt.get("anon_blocked_rate", 0.0),
                       tt.get("passed", 0), tt.get("anon_passed", 0),
                       tt.get("not_found", 0), tt.get("rejected", 0),
                       tt.get("server_error", 0), tt.get("no_response", 0)))
                add("")
                add("| 模块 | 探测次数 | 匿名 / 登录态 | 明确拦截 | 匿名拦截 | 匿名拦截率 | 匿名放行 2xx | 5xx | 未送达 |")
                add("|---|---|---|---|---|---|---|---|---|")
                for row in defense.get("modules") or []:
                    ac = row.get("anon_counts") or {}
                    add("| %s | %d | %d / %d | %d | %d（401×%d 403×%d 429×%d 登录跳转×%d） | %.1f%% | %d | %d | %d |" % (
                        row.get("module", ""), row.get("attempts", 0),
                        row.get("anon_attempts", 0), row.get("authed_attempts", 0),
                        row.get("blocked", 0), row.get("anon_blocked", 0),
                        ac.get("unauth", 0), ac.get("forbidden", 0),
                        ac.get("rate", 0), ac.get("login_redirect", 0),
                        row.get("anon_blocked_rate", 0.0),
                        row.get("anon_passed", 0),
                        (row.get("counts") or {}).get("server_error", 0),
                        (row.get("counts") or {}).get("no_response", 0)))
                add("")
                err_samples = []
                for row in defense.get("modules") or []:
                    for p in (row.get("server_error_paths") or []):
                        err_samples.append("%s → `%s`" % (row.get("module", ""), p))
                if err_samples:
                    add("**5xx 样本（需人工复核防守侧是否异常）**：%s" % "；".join(err_samples[:8]))
                    add("")
                add("> 口径：%s" % defense.get("note", ""))
            else:
                add("本轮没有攻击/探测类请求进入统计（相关模块可能全部被跳过或被拦截在预检阶段），"
                    "本节无法给出防守验证结论；请先看「本轮未覆盖的能力」。")
            add("")
            add("---")
            add("")

        if bypass is not None:
            add(sec("绕过对抗矩阵（解析差异）"))
            add("")
            add("对匿名访问被拒绝（401/403 或业务码拒绝）的受保护接口，使用只读 GET 路径变体，"
                "探测「鉴权/网关按规范路径判定、后端路由按变体路径处理」这类解析不一致。"
                "只发 GET、不带请求体与 Cookie，不跟随跨域重定向。")
            add("")
            add("- 受保护接口 **%d** 个，变体探测 **%d** 次，命中绕过 **%d** 处。"
                % (bypass.get("protected_paths", 0), bypass.get("variants_tested", 0),
                   len(bypass.get("bypasses") or [])))
            add("")
            stats = bypass.get("variant_stats") or {}
            if stats:
                add("| 变体 | 说明 | 测试次数 | 被拒/无效 | 命中绕过 |")
                add("|---|---|---|---|---|")
                for vname, st in stats.items():
                    add("| %s | %s | %d | %d | %d |" % (
                        st.get("label", vname), st.get("desc", vname),
                        st.get("tested", 0), st.get("rejected", 0), st.get("hit", 0)))
                add("")
            if bypass.get("note"):
                add("> 口径：%s" % bypass["note"])
                add("")
            add("---")
            add("")

        if skipped:
            add(sec("本轮未覆盖的能力"))
            add("")
            add("下列能力本轮**未实际执行**。相关结论只代表「这次没测」，不代表目标安全。")
            add("缺账号、缺依赖、配置关闭、被熔断，都会落在这里——不写清楚，报告的覆盖率就是虚的。")
            add("")
            add("| 模块 | 能力 | 原因 |")
            add("|---|---|---|")
            _seen = set()
            for it in skipped:
                _k = (it.get("module"), it.get("capability"), it.get("reason"))
                if _k in _seen:
                    continue
                _seen.add(_k)
                add("| %s | %s | %s |" % (it.get("module", ""), it.get("capability", ""),
                                          it.get("reason", "")))
            add("")
            add("---")
            add("")

        if evidence and evidence.get("count"):
            add(sec("证据留存与复现（原始报文）"))
            add("")
            add("本文档正文里给的证据都是**归纳后的描述**；若需要自己核对原始报文，"
                "本轮每一次请求尝试（含连接失败）与拿到的响应都已留档：")
            add("")
            add("| 文件 | 内容 |")
            add("|---|---|")
            if evidence.get("jsonl"):
                add("| `%s` | 逐条请求/响应报文，含状态码、耗时、响应体 |" % evidence["jsonl"])
            if evidence.get("curl"):
                add("| `%s` | 按路径去重的复现命令，可直接粘贴执行 |" % evidence["curl"])
            add("")
            add("- 请求头/请求体中的凭据（`Authorization` / `Cookie` / `X-Token`）、"
                "以及响应体里的 `token` / `password` 类字段值均已替换为 `<MASKED>`，"
                "执行前请换成你自己的有效 token（字段名保留，可确认接口确实返回了该字段）；")
            add("- 响应体单条截断到 %s 字节，超出部分在记录里标注 `truncated`；"
                % meta.get("evidence_max_body", 4096))
            add("- **留证目录默认不放进对外交付包**，因为响应体可能含真实业务数据。")
            add("")
            _hint = ""
            if evidence.get("failed"):
                _hint += "（其中 %d 条连接异常）" % evidence["failed"]
            if evidence.get("dropped"):
                _hint += "（另有 %d 条超出上限未记录，可调 `evidence.max_records`）" % evidence["dropped"]
            add("本轮留证 %d 条%s。注意：`status: 0` 的记录代表连接失败/超时（未送达），"
                "这类记录进留证但不计入报告头部的「总请求数」。"
                % (evidence["count"], _hint))
            add("")
            add("---")
            add("")

        # 带外回调的状态必须写清楚：没收到回调不等于没漏洞，
        # 读报告的人要知道本轮到底有没有这个通道、有没有真的收到东西。
        if oob is not None:
            add(sec("带外回调通道（OOB）"))
            add("")
            if not oob.get("enabled"):
                add("本轮未启用。盲打型漏洞（SSRF / 盲 XXE / 盲命令执行）只能凭响应差异判断，"
                    "结论按「嫌疑」给出，需人工复核。启用方式：`oob.enabled = true`。")
            else:
                add("监听 `%s`，本轮共收到 **%d** 次回连。"
                    % (oob.get("listen") or "-", oob.get("hits") or 0))
                add("")
                add("- 回连是目标服务器主动发出的请求，比任何响应差异都硬；命中记录见 "
                    "`_evidence/oob_hits.jsonl`（含来源 IP、UA、路径）。")
                add("- **没收到回连不能反证没有漏洞**：目标出网被防火墙拦住、扫描机在 NAT 后面"
                    "导致目标回不来、或只放行 DNS 不放行 HTTP，都会让命中为空。"
                    "这类情况下结论只写「未观察到回连」。")
                add("- 只做 HTTP 回调，不含 DNS 回调（后者需要权威 DNS 或外部平台）。")
            add("")
            add("---")
            add("")

        if dev_notes:
            add(sec("对研发有帮助的信息"))
            add("")
            for item in dev_notes:
                # 兼容两种来源：元组/列表 (标题, 正文)，以及历史遗留的纯字符串
                if isinstance(item, str):
                    title, body = "补充说明", item
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    title, body = item[0], item[1]
                else:
                    title, body = "补充说明", str(item)
                add("### %s" % title)
                add("")
                add(body)
                add("")
            add("---")
            add("")

        if baseline is not None:
            added, fixed, still, unverified = self._diff(
                baseline, [f.to_dict() for f in self.items],
                uncovered_modules=uncovered_modules, with_unverified=True)
            add(sec("风险趋势对比"))
            add("")
            add("> 基线来源：%s。对比按发现项 ID 匹配；本轮未覆盖模块的历史发现单列「未复测」，"
                "不计入「已修复」。" % (meta.get("baseline_source") or "配置 `output.baseline_file`"))
            add("")
            add("| # | 发现项 | 等级 | 状态 |")
            add("|---|---|---|---|")
            for fid, title, lv in added:
                add("| %s | %s | %s | 新增 |" % (fid, title, lv))
            for fid, title, lv in still:
                add("| %s | %s | %s | 仍存在 |" % (fid, title, lv))
            for fid, title, lv in fixed:
                add("| %s | %s | %s | 已修复 |" % (fid, title, lv))
            for fid, title, lv in unverified:
                add("| %s | %s | %s | 未复测（本轮未覆盖） |" % (fid, title, lv))
            add("")
            add("---")
            add("")

        add(sec("写入验证与环境变更"))
        add("")
        add("**写入验证模式**：%s" % (
            "开启（write_mode=true）——已执行真实写入验证，下列变更仅供开发重建环境使用。"
            if meta.get("write_mode") else
            "关闭（默认）——仅执行可自动清理的探针，未进行真实数据篡改。"))
        add("")
        if write_changes:
            add("| 时间 | 模块 | 动作 | 目标 | 说明 | 清理状态 |")
            add("|---|---|---|---|---|---|")
            for w in write_changes:
                cell = lambda k: str(w.get(k) or "—").replace("|", "\\|").replace("\n", " ")
                add("| %s | %s | %s | `%s` | %s | %s |" % (
                    cell("time"), cell("module"), cell("action"), cell("target"),
                    cell("detail"), cell("cleanup")))
        else:
            add("本次未产生需要记录的环境变更。")
        add("")
        add(sec("测试环境恢复说明"))
        add("")
        add("| 项目 | 状态 |")
        add("|---|---|")
        for k, v in (cleanup or {"说明": "本次未执行数据写操作"}).items():
            add("| %s | %s |" % (k, v))
        add("")
        if write_changes:
            add("> **给开发**：上表逐条列出本轮真实写入的对象与清理状态。完整字段见结果 JSON 的 `write_changes`；"
                "重建测试环境后请按此清单核对，再复测已修复项。")
            add("")
        add("> 本报告由自动化工具生成，所有告警需人工复测确认后才会纳入正式漏洞管理流程。")
        add("")
        return "\n".join(L)
