# -*- coding: utf-8 -*-
"""接口全量探测：基线差分判定、匿名取证、排序注入、SSRF。分批断点续跑。

判定改造要点（2026-12）：
  旧实现把"未登录""not supported""-99999"等字面量写进判断逻辑，换一个平台就要改代码。
  现在拆成三层：响应规范化（core/normalize）→ 基线推导（core/baseline）→ 判定（core/verdict）。
  本模块只负责发包、落盘与调用判定，不再持有任何平台的文案假设。
"""
import json, os, re, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

from .base import BaseModule
from core import normalize as nz
from core import verdict as vd
from core.baseline import Baseline
from core.client import code, msg, data, short, ok, denied
from core.cases import load_cases
from core.findings import Finding
from core.plan import Plan
from core.verdict import Judge

SSRF_DEFAULT = ["/admin-api/aivideo/myspace-asset/save-uploaded", "/admin-api/infra/file/create",
                "/admin-api/aivideo/image-work/create", "/admin-api/aivideo/project/create"]
SQL_ERR = re.compile(r'(Unknown column|SQLSyntax|BadSqlGrammar|error in your SQL|SQLException|nested exception)', re.I)
# 服务端"去请求了我们给的地址但没请求成功"的典型错误回显。命中它说明请求真的发出去了，
# 只是回不来——只看"接口是否返回成功"会漏掉这一类 SSRF。
NET_ERR_HINTS = ("urlopen error", "connection refused", "timed out", "timeout",
                 "failed to connect", "econnrefused", "dial tcp", "no route to host",
                 "getaddrinfo failed", "name or service not known",
                 "无法连接", "连接超时", "网络不可达", "主机不可达")


def norm_path(p):
    p = re.sub(r"\{[^}]+\}", "1", p)
    p = re.sub(r":[a-zA-Z_]+", "1", p)
    return p if p.startswith("/") else "/" + p


class ApiProbeModule(BaseModule):
    name = "api_probe"

    def run(self):
        plan = self._build_plan()
        if not len(plan):
            self.log("接口清单为空，跳过")
            return
        self._probe(plan)
        self._judge_all(plan)
        self._anon_evidence()
        self._sort_injection([x["path"] for x in plan.planned])
        self._ssrf()

    # ---------- 计划 ----------
    def _build_plan(self):
        """构建统一计划：路径声明、风险跳过、用例数全部收敛到 Plan。"""
        plan = Plan("api_probe")
        merged = self.R.get("discovery_merged_file")
        # merged 是运行时生成在工作目录的，用 abspath；静态清单是只读内置资产，
        # 源码模式读仓库 data/、onefile 模式读打包资源，用 readpath。
        f = self.cfg.abspath(merged) if merged and os.path.exists(
            self.cfg.abspath(merged)) else self.cfg.readpath(self.cfg.get("scan.api_list_file"))
        paths = []
        if not f or not os.path.exists(f):
            self.log("未配置静态接口清单，改用 Swagger/JS 发现的接口")
        elif f.lower().endswith(".json"):
            paths = json.load(open(f, encoding="utf-8"))
            if isinstance(paths, dict):
                paths = paths.get("paths") or paths.get("api") or list(paths.keys())
        else:
            paths = [x.strip() for x in open(f, encoding="utf-8") if x.strip() and not x.startswith("#")]
        src = "static"
        cases, _cfile = load_cases(self.cfg)
        if cases and self.cfg.get("api_probe.use_cases", True):
            case_paths = [c.get("path") or c.get("raw_path") for c in cases]
            case_paths = [p for p in case_paths if p]
            before = len(paths)
            paths = list(dict.fromkeys(paths + case_paths))
            self.log("  合并 Swagger 用例 path: +%d 条" % (len(paths) - before))
            src = "swagger"
            # 用例数是"路径 × 方法"的展开数，与路径数不同量纲，单独记
            plan.add_cases(len(cases), "swagger_cases")
        limit = int(self.cfg.get("scan.api_limit") or 0)
        if limit > 0:
            paths = paths[:limit]
        for p in paths:
            plan.add(p, src, self._urlp(p))
        # 风险路径只登记不探测（GET 也可能触发删除/退款/重启）
        for p in list(plan.paths):
            if self.is_destructive(p):
                plan.skip(p, "有副作用的写语义路径")
        if plan.skipped_list():
            self.R["probe_skipped_destructive"] = [x["path"] for x in plan.skipped_list(300)]
            self.log("  安全跳过 %d 条有副作用路径（delete/refund/bind 等），仅登记不探测"
                     % len(plan.skipped_list()))
        self.R["plan"] = plan.to_dict()
        self.save()
        self.log("接口清单: %d 条（计划探测 %d）" % (len(plan), len(plan.planned)))
        return plan

    def _urlp(self, p):
        return self.upath(p)

    # ---------- 探测 ----------
    def _probe(self, plan):
        self.log("双态探测（登录 / 匿名），记录响应指纹")
        done = {}
        for x in self.R.get("api_probe", []):
            # 只把"带指纹"的记录视为已完成：旧版本落盘的结果没有 anon_fp，
            # 直接复用会被判成"请求失败"，必须重新探测一次。
            if x.get("path") and x.get("anon_fp"):
                done[self._urlp(x["path"])] = x
        todo = [x for x in plan.planned if x["req_path"] not in done]
        self.log("  已完成 %d，待跑 %d" % (len(done), len(todo)))
        batch_size = int(self.cfg.get("scan.batch_size") or 80)
        pause = float(self.cfg.get("scan.batch_pause") or 1.0)
        workers = int(self.cfg.get("scan.max_workers") or 2)

        def one(item):
            if self.c.circuit_open:
                return None
            u = item["req_path"]
            a = self.c.req("GET", u, token="auto")
            # no_cookie：Cookie 会话下，"匿名"必须真的不带 Cookie，
            # 否则会拿登录态响应去比登录态响应，全部误判成"匿名可访问"。
            n = self.c.req("GET", u, token=None, no_cookie=True)
            fa, fn = nz.fingerprint(a), nz.fingerprint(n)
            ahead = (a.get("text") or "")[:120].lower()
            head = (n.get("text") or "")[:120].lower()
            return {"path": item["path"], "req_path": u,
                    "admin_code": code(a), "admin_status": a["status"],
                    "admin_msg": msg(a)[:40], "admin_err": a.get("err") or "",
                    "anon_code": code(n), "anon_status": n["status"],
                    "anon_msg": msg(n)[:40], "anon_err": n.get("err") or "",
                    "admin_html": ("<html" in ahead or "<!doctype" in ahead),
                    "anon_html": ("<html" in head or "<!doctype" in head),
                    "admin_denied": denied(a), "anon_denied": denied(n),
                    "admin_fp": fa, "anon_fp": fn}

        for i in range(0, len(todo), batch_size):
            if self.c.circuit_open:
                self.c.cooldown()
            batch = todo[i:i + batch_size]
            before = len(done)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                for r in ex.map(one, batch):
                    if r:
                        done[r["req_path"]] = r
            self.R["api_probe"] = list(done.values())
            self.save()
            self.log("  进度 %d/%d（本批新增 %d / 计划 %d）" % (
                len(done), len(plan.planned), len(done) - before, len(batch)))
            time.sleep(pause)
            if self.c.circuit_open:
                self.c.cooldown()
                self.log("  熔断冷却完毕，继续下一批")

    # ---------- 基线 + 判定 ----------
    def _judge_all(self, plan):
        """推导基线并给每条记录下结论。不发包，可反复重跑。"""
        rows = self.R.get("api_probe", [])
        if not rows:
            return
        has_login = self.c.authed()   # Cookie 会话下 token() 为空但仍是登录态
        base = Baseline.load(self.cfg.abspath(self.cfg.get("baseline.file") or "data/baseline.json"))
        if not base or not base.spa:
            base = base or Baseline(self.cfg.host)
            base.learn_anchors(self.c, self.cfg, self.log)
        if bool(self.cfg.get("baseline.enabled", True)):
            base.learn_gate(rows, self.cfg, has_login=has_login, log=self.log)
        else:
            base.source = "disabled"
        base.built_at = time.strftime("%Y-%m-%d %H:%M:%S")
        base.save(base.save_path(self.cfg))

        judge = Judge(self.cfg, base)
        tally = {}
        for r in rows:
            v, why = judge.judge(r.get("anon_fp"), r.get("admin_fp"), has_login)
            r["verdict"], r["reason"] = v, why
            r["exist"] = judge.exists(v)
            tally[v] = tally.get(v, 0) + 1
        self.R["api_probe"] = rows
        self.R["baseline"] = base.summary()
        self.R["judge_rules"] = judge.summary()
        self.R["verdict_tally"] = tally
        # 兼容既有报告字段
        exist = [r for r in rows if r.get("exist")]
        anon = [r for r in rows if r.get("verdict") == vd.OPEN]
        self.R["api_probe_summary"] = {"total": len(plan.planned), "done": len(rows),
                                       "exist": len(exist), "anon_ok": len(anon)}
        self.R["plan_stats"] = plan.stats(rows, tally)
        self.save()

        dist = "  ".join("%s=%d" % (vd.LABEL.get(k, k), n) for k, n in
                         sorted(tally.items(), key=lambda x: -x[1]))
        self.log("  判定分布: %s" % (dist or "无"))
        self.log("  存在 %d，匿名可访问 %d，待人工确认 %d"
                 % (len(exist), len(anon), tally.get(vd.REVIEW, 0)))

        if not anon:
            self.safe("S-06", "接口匿名越权",
                      "%d 条接口匿名态均被拒绝或需人工确认（拒绝基线：%s）"
                      % (len(rows), (self.R.get("baseline") or {}).get("gate") or "未推导出"))
        else:
            self.F.add(Finding(
                "API-01", "%d 条接口匿名可访问" % len(anon), "高危",
                "基线差分判定发现 %d 条接口在匿名态未被拦截，且返回内容与登录态一致或含业务数据。"
                "判定依据为响应指纹比对（拒绝基线：%s），非关键字匹配。"
                % (len(anon), (self.R.get("baseline") or {}).get("gate") or "未推导出"),
                "匿名请求示例：\n" + "\n".join("- `%s` → %s（%s）" % (
                    r.get("req_path") or r["path"], nz.describe(r.get("anon_fp"), 40),
                    r.get("reason") or "") for r in anon[:15]),
                "若返回业务数据则构成未授权访问。",
                "为每个写/读接口补充 `@RequiresPermissions` 或 `@RequiresLogin` 注解，并在网关层做默认拒绝。",
                category="鉴权", target=self.c.base,
                confidence="likely", evidence_type="status", owasp="API5",
                affected=[{"method": r.get("method") or "GET",
                           "path": r.get("req_path") or r["path"],
                           "status": (r.get("anon_fp") or {}).get("status"),
                           "detail": r.get("reason") or ""}
                          for r in anon]))
        if tally.get(vd.REVIEW):
            self.dev_note("有 %d 条接口无法自动判定（结论=待人工确认），已在结果 JSON 的 verdict 字段标记，"
                          "复核时按 reason 逐条看；这类不计入漏洞数，也不计入安全项。"
                          % tally[vd.REVIEW])

    def dev_note(self, text, title="自动判定说明"):
        """写一条给研发的说明。findings.render 要求 (标题, 正文) 元组。"""
        notes = self.R.setdefault("dev_notes", [])
        item = [title, text]
        if item not in notes:
            notes.append(item)

    # ---------- 取证 ----------
    def _anon_evidence(self):
        if self.R.get("anon_access_detail") is not None:
            return
        anon = [x for x in self.R.get("api_probe", []) if x.get("verdict") == vd.OPEN]
        det = []
        for x in anon[:30]:
            r = self.c.req("GET", self._urlp(x["path"]), token=None, no_cookie=True)
            d = data(r)
            if r["status"] == 200:
                preview = short(json.dumps(d, ensure_ascii=False) if d is not None else r["text"], 260)
            else:
                preview = "首次判定: %s（%s）；复测 HTTP %s（%s）" % (
                    x.get("verdict"), x.get("reason") or "", r["status"],
                    short(r.get("err") or msg(r), 60))
            det.append({"path": x["path"], "status": r["status"], "code": code(r), "len": r["len"],
                        "preview": preview, "first_status": 200,
                        "first_code": x.get("anon_code"), "verdict": x.get("verdict"),
                        "reason": x.get("reason")})
        self.R["anon_access_detail"] = det
        self.save()

    # ---------- 排序注入 ----------
    def _sort_injection(self, paths):
        if "sort_injection" in self.R:
            return
        self.log("排序字段注入探测")
        n = int(self.cfg.get("scan.sort_injection_sample") or 30)
        declared = self._declared_methods()
        cands = [p for p in paths if re.search(r'/(page|list|my-page|record-page|file-page)$', norm_path(p))][:n]
        if not cands:
            cases, _ = load_cases(self.cfg)
            cands = [c.get("path") for c in cases
                     if any(str(p.get("name", "")).lower() in
                            ("sort", "sortby", "orderby", "order", "sort_field", "sortfield")
                            for p in (c.get("params") or []))][:n]
        # 排序参数是拼在 query 上的，只有声明为 GET 的接口才适合这么打；
        # 其他方法用 GET 打过去是 405，不能当成"排序字段无注入"。
        cands = [p for p in cands
                 if (declared.get(norm_path(p)) or declared.get(p) or "GET") == "GET"]
        rows, soft = [], []
        tested, dead = 0, 0
        tok = "auto" if self.c.authed() else None
        for p in cands:
            if self.c.circuit_open:
                break
            r = self.c.req("GET", self._urlp(p) + "?pageNo=1&pageSize=5&sortBy=zzqq_not_exist_col&sortOrder=desc",
                           token=tok)
            if self._probe_invalid(r):
                dead += 1
                continue
            tested += 1
            if SQL_ERR.search(msg(r)):
                rows.append({"path": p, "code": code(r), "msg": msg(r)[:150]})
            elif code(r) == 500 or r["status"] == 500:
                # 只有 500 没有数据库错误特征：可能是参数校验/空指针/未捕获异常，
                # 不足以断言 SQL 注入。单独记为待确认，不并入高危结论。
                soft.append({"path": p, "code": code(r), "msg": msg(r)[:150]})
        self.R["sort_injection"] = rows
        self.R["sort_injection_unconfirmed"] = soft
        self.R["sort_injection_tested"] = tested
        self.save()
        self.log("  有 SQL 错误特征:", len(rows), "| 仅服务端 500:", len(soft),
                 "| 未生效:", dead)
        if tested == 0 and cands:
            # 一条都没打进业务逻辑（无凭据/全被鉴权拦下），写"未发现注入"就是假安全。
            self.skip_capability(
                "排序字段注入探测",
                "%d 条分页接口的排序参数探测全部未进入业务逻辑（请求未发出或被鉴权拦截），"
                "本次不给出结论" % len(cands))
            return
        if rows:
            self.F.add(Finding(
                "API-02", "排序字段存在 SQL 注入嫌疑", "高危",
                "部分分页接口的 sortBy 字段拼接进 SQL，返回数据库错误信息。",
                "\n".join("- `%s` → code=%s, %s" % (x["path"], x["code"], x["msg"]) for x in rows[:10]),
                "攻击者可读取或篡改数据库内容。",
                "sortBy 走字段白名单映射，禁止将用户输入直接拼接进 ORDER BY。",
                category="注入", target=self.c.base))
        elif soft:
            self.F.add(Finding(
                "API-04", "排序参数触发服务端 500（未取到 SQL 错误特征，待人工确认）", "中危",
                "分页接口收到不存在的 sortBy 字段后返回 500，但响应中未见数据库错误特征。"
                "更像是异常未被捕获或参数校验缺失，不能直接定性为 SQL 注入，需开发结合日志确认。",
                "\n".join("- `%s` → code=%s, %s" % (x["path"], x["code"], x["msg"]) for x in soft[:10]),
                "若底层将 sortBy 拼入 ORDER BY，可能构成 SQL 注入；若只是异常处理缺失，则为可用性问题。",
                "sortBy 走字段白名单映射；异常统一包装，不回显堆栈。",
                category="注入", target=self.c.base))
        else:
            self.safe("S-07", "排序字段注入", "%d 条分页接口未发现 SQL 错误外泄" % tested)

    # ---------- SSRF ----------
    def _declared_methods(self):
        """path → 文档声明的方法。取不到就返回空，调用方回落到 POST。"""
        m = {}
        sc = self.R.get("swagger_cases") or {}
        for c in (sc.get("cases") or []):
            p, meth = c.get("path"), (c.get("method") or "").upper()
            if not p or not meth:
                continue
            m.setdefault(norm_path(p), meth)
            m.setdefault(p, meth)
        return m

    @staticmethod
    def _probe_invalid(r):
        """请求根本没打到接口，不能算"探测过且无漏洞"。

        三类无效：
          1) 请求压根没发出去（无可用凭据 → status=0、熔断、连接失败）；
          2) 方法/路径不匹配（404/405/501、Method Not Allowed 文案）；
          3) 被鉴权拦在业务逻辑之外（401 / code=401 / "未登录"）。
        第 3 类最容易骗人：SSRF 探测打到一个受保护接口，拿回 401，
        旧逻辑会把它算成"接口未返回成功"，于是写下"未发现 SSRF"——实际一个字节都没进业务代码。
        """
        st = r.get("status")
        if st in (0, None):
            return True
        if st in (404, 405, 501):
            return True
        t = (msg(r) or "").lower()
        if any(k in t for k in ("method not allowed", "not supported",
                                "method_not_allowed", "不支持该请求方式")):
            return True
        if str(code(r)) == "401" or "未登录" in t or "unauthorized" in t:
            return True
        # HTTP 200 的整页 HTML：SPA 的 try_files 兜底。接口若真被调用，
        # 按 JSON 发包的响应不该是一整页前端页面。
        head = (r.get("text") or "")[:200].lower()
        return r["status"] == 200 and ("<html" in head or "<!doctype" in head)

    def _ssrf(self):
        if "ssrf" in self.R:
            return
        self.log("SSRF 探测")
        paths = self.cfg.get("scan.ssrf_paths") or []
        if not paths:
            if self.cfg.profile == "generic":
                cases, _ = load_cases(self.cfg)
                keys = ("url", "fileurl", "imageurl", "callbackurl", "linkurl",
                        "redirecturl", "sourceurl", "webhook")
                paths = [c.get("path") for c in cases
                         if any(str(k).lower() in keys for k in (c.get("body_fields") or {}))][:10]
                self.log("  从 Swagger 用例挑选 URL 类接口 %d 条" % len(paths))
            else:
                paths = SSRF_DEFAULT
        if not paths:
            self.log("  无 URL 类接口，跳过")
            self.R["ssrf"] = []
            self.save()
            return
        target = (self.cfg.get("scan.ssrf_probe_url") or "http://127.0.0.1:18080").rstrip("/")
        # 拿不到登录态就用匿名请求打：至少能测到"本来就对外开放"的那批接口；
        # 若全部被 401 拦下，那就是未覆盖，由下面的 skip_capability 说明，而不是写成"安全"。
        tok = "auto" if self.c.authed() else None
        methods = self._declared_methods()
        # 带外通道：给每个探测点一个唯一 token。"接口返回 200"只能说明参数没被拒，
        # 真正确认 SSRF 需要目标主动回连我们——那条回连里带着只有本次探测才有的 token。
        oob = getattr(self.ctx, "oob", None)
        use_oob = bool(oob and oob.enabled)
        tokens = {}
        rows = []
        for p in paths:
            if self.c.circuit_open:
                break
            probe_url = target + "/ssrf-probe"
            token = ""
            if use_oob:
                token = oob.new_token(purpose="SSRF %s" % p)
                tokens[token] = p
                probe_url = oob.url(token, "/ssrf-probe")
            # 方法必须跟随接口声明：文档里是 PUT 的接口用 POST 打，nginx 直接 405，
            # 探测等于没做，却会被后面的判定当成"未发现 SSRF"。
            meth = methods.get(norm_path(p)) or methods.get(p) or "POST"
            body = {k: probe_url for k in (
                "url", "fileUrl", "imageUrl", "videoUrl", "audioUrl", "coverUrl",
                "sourceUrl", "callbackUrl", "linkUrl", "redirectUrl", "path")}
            body.update({"spaceId": 999999, "name": "ssrf-probe", "fileName": "s.png",
                         "fileSize": 1, "fileType": "image", "prompt": "x",
                         "referenceImages": [probe_url]})
            if meth in ("GET", "HEAD", "DELETE"):
                q = urlencode({k: probe_url for k in
                               ("url", "fileUrl", "imageUrl", "sourceUrl", "path")})
                r = self.c.req(meth, self._urlp(p) + "?" + q, token=tok)
            else:
                r = self.c.req(meth, p, token=tok, body=body)
            rows.append({"path": p, "method": meth, "code": code(r), "msg": msg(r)[:80],
                         "status": r["status"], "ms": r["ms"], "success": ok(r),
                         "invalid": self._probe_invalid(r),
                         "probe_url": probe_url, "oob_token": token})
        self.R["ssrf"] = rows
        self.save()

        hits = oob.wait_for(tokens) if use_oob else []
        if hits:
            by_token = {}
            for h in hits:
                by_token.setdefault(h["token"], h)
            detail = []
            for t, p in tokens.items():
                h = by_token.get(t)
                if not h:
                    continue
                detail.append("- `%s` → 收到回连 `%s %s`，来源 %s，UA `%s`"
                              % (p, h["method"], h["path"], h["remote"],
                                 (h.get("headers") or {}).get("user-agent", "")[:60]))
            self.F.add(Finding(
                "API-03", "URL 类参数可带外回连（SSRF 已确认）", "严重",
                "把唯一带外地址注入 URL 类参数后，目标服务器真实发起了请求并回连到扫描机。"
                "这不是基于响应差异的推测，而是目标侧主动出网的直接证据。",
                "\n".join(detail),
                "可探测内网服务、读取云主机元数据（169.254.169.254）、穿透边界访问内网。",
                "对 URL 参数做协议与域名白名单，禁止私网/回环/链路本地地址，"
                "跟随跳转后重新校验，并限制响应体大小与超时。",
                category="SSRF", target=self.c.base))
            self.log("  SSRF 已确认：%d 个探测点收到带外回调" % len(by_token))
            return

        hit = [x for x in rows if x.get("success") and not x.get("invalid")]
        # 服务端尝试出网失败时，响应体常带这类错误：它证明"目标真的去请求了我们的地址"，
        # 只是回不来（内网不通/端口没开）。只看"接口是否返回成功"会把它漏掉。
        net_err = [x for x in rows
                   if not x.get("invalid") and x.get("status") == 200
                   and not x.get("success")
                   and any(k in (x.get("msg") or "").lower() for k in NET_ERR_HINTS)]
        if hit or net_err:
            note = ("已注入带外地址但未收到回调：可能是目标出网被限制，"
                    "或接口只做了地址校验未真实请求。") if use_oob else \
                   "未启用带外回调，仅能凭响应判断。"
            ev = []
            for x in hit:
                ev.append("- `%s` → 接口返回成功（code=%s, %s）" % (x["path"], x["code"], x["msg"]))
            for x in net_err:
                ev.append("- `%s` → 响应体回显出网错误：`%s`（耗时 %sms）"
                          % (x["path"], x["msg"], x.get("ms")))
            severity = "高危" if hit else "中危"
            desc = ("向 URL 类参数传入内网地址后，接口返回成功，疑似真实发起请求。"
                    if hit else
                    "向 URL 类参数传入内网地址后，响应体回显服务端出网失败（连接被拒/超时），"
                    "说明接口确实拿着该地址去发起了请求，只是目标不可达。")
            self.F.add(Finding(
                "API-03", "URL 类参数存在 SSRF 嫌疑", severity,
                desc + note,
                "\n".join(ev),
                "可探测内网服务、读取云主机元数据。",
                "对 URL 参数做协议与域名白名单，禁止访问私网地址段与回环地址，跟随跳转时重新校验。",
                category="SSRF", target=self.c.base))
        else:
            valid = [x for x in rows if not x.get("invalid")]
            bad = [x for x in rows if x.get("invalid")]
            if rows and not valid:
                # 全部无效：请求根本没打到接口，或全被鉴权拦在业务逻辑之外。
                # 这时候写"未发现 SSRF"就是把没测到当成没漏洞。
                # 宁可登记成未覆盖，也不能出假的安全结论。
                def why(x):
                    if x.get("status") in (0, None):
                        return "请求未发出（无可用登录态/熔断）"
                    if str(x.get("code")) == "401" or "未登录" in (x.get("msg") or ""):
                        return "被鉴权拦截（%s）" % (x.get("msg") or "code=401")
                    return "%s→%s" % (x.get("method", "POST"), x.get("status"))

                detail = "、".join("`%s` %s" % (x["path"], why(x)) for x in bad[:4])
                self.skip_capability(
                    "SSRF 探测",
                    "%d 条 URL 类接口的探测全部未进入业务逻辑：%s。"
                    "本次不给出 SSRF 结论（既不算发现，也不算安全）"
                    % (len(rows), detail))
                self.R["ssrf_note"] = "全部无效探测"
                self.save()
                return
            tail = "%d 条 URL 类接口未返回成功" % len(valid)
            if bad:
                tail += "；另 %d 条探测未生效（请求未发出或未进入业务逻辑），不计入结论" % len(bad)
            self.safe("S-08", "SSRF", tail + ("（带外回调无命中）" if use_oob else ""))
