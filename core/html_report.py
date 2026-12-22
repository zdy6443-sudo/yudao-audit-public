# -*- coding: utf-8 -*-
"""单文件离线 HTML 可视化安全测试报告（纯标准库，零外部依赖）。

定位：给管理者/评审方看的"一页总览 + 可下钻明细"。所有数字都从真实运行
数据计算，不渲染任何推测值；计数口径在页面上显式声明，避免把路径数、
用例数、请求数混为一谈。

输入：
  result       audit.py 的 ctx.result（meta / findings / plan_stats / skipped_capabilities ...）
  records      _evidence/requests.jsonl 逐条留证记录（可为空）
  rounds       历史轮次摘要列表（按时间升序，含当前轮）
  module_desc  {模块名: 能力描述}
  cfg_summary  配置摘要 dict
  check_plan   audit.build_check_plan(cfg) 的静态预检结果（与 --check 同源）
  resumed      是否断点续跑（续跑时已完成的模块不重复发包，不计为偏差）

输出：完整 HTML 字符串（CSS/JS/SVG 全内联，断网双击即可打开）。
"""
import html
import json
import time
from collections import Counter, defaultdict

LEVELS = ("严重", "高危", "中危", "低危", "信息级", "对照项")
LEVEL_COLOR = {
    "严重": "#dc2626", "高危": "#ea580c", "中危": "#d97706",
    "低危": "#0284c7", "信息级": "#64748b", "对照项": "#94a3b8",
}
STATUS_COLOR = {
    "2xx": "#16a34a", "3xx": "#0ea5e9", "4xx": "#f59e0b",
    "5xx": "#dc2626", "0": "#94a3b8",
}
VERDICT_LABEL = {
    "error": "执行异常", "fallback": "降级兜底", "missing": "资源不存在",
    "method_mismatch": "方法不匹配", "gated": "被鉴权拦截",
    "open": "匿名可访问", "review": "需人工复核",
}
VERDICT_COLOR = {
    "error": "#dc2626", "fallback": "#a855f7", "missing": "#94a3b8",
    "method_mismatch": "#0ea5e9", "gated": "#2563eb",
    "open": "#ea580c", "review": "#d97706",
}
METHOD_COLOR = {
    "GET": "#2563eb", "POST": "#7c3aed", "PUT": "#d97706",
    "DELETE": "#dc2626", "PATCH": "#0891b2", "OPTIONS": "#64748b", "HEAD": "#94a3b8",
}
_PST_CLASS = {"执行": "pst-run", "部分执行": "pst-part",
              "空跑": "pst-idle", "跳过": "pst-skip"}

CSS = """
:root{
  --bg:#f1f5f9; --card:#ffffff; --ink:#0f172a; --sub:#475569; --mute:#94a3b8;
  --line:#e2e8f0; --blue:#2563eb; --blue-d:#1e40af; --amber:#d97706;
  --red:#dc2626; --green:#16a34a; --shadow:0 1px 2px rgba(15,23,42,.04),0 8px 28px rgba(15,23,42,.06);
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  background:var(--bg);color:var(--ink);line-height:1.6;-webkit-font-smoothing:antialiased}
.wrap{max-width:1360px;margin:0 auto;padding:0 24px 64px}
.hero{background:linear-gradient(125deg,#0b1220 0%,#13294b 48%,#1d4ed8 100%);color:#fff;
  padding:38px 0 118px;position:relative;overflow:hidden}
.hero:before{content:"";position:absolute;right:-120px;top:-120px;width:520px;height:520px;
  border-radius:50%;background:radial-gradient(circle,rgba(96,165,250,.22),transparent 68%)}
.hero:after{content:"";position:absolute;left:-80px;bottom:-160px;width:380px;height:380px;
  border-radius:50%;background:radial-gradient(circle,rgba(56,189,248,.14),transparent 70%)}
.hero .wrap{position:relative;z-index:1}
.brand{display:flex;align-items:center;gap:10px;font-size:13px;letter-spacing:.08em;
  color:#93c5fd;font-weight:600;text-transform:uppercase}
.brand .dot{width:9px;height:9px;border-radius:50%;background:#38bdf8;box-shadow:0 0 0 4px rgba(56,189,248,.2)}
.hero h1{font-size:33px;font-weight:750;letter-spacing:-.02em;margin:12px 0 8px}
.hero .sub{color:#cbd5e1;font-size:14px;max-width:900px}
.hero-meta{display:flex;flex-wrap:wrap;gap:10px;margin-top:20px}
.pill{background:rgba(255,255,255,.11);border:1px solid rgba(255,255,255,.18);
  border-radius:999px;padding:5px 13px;font-size:12.5px;color:#e2e8f0;backdrop-filter:blur(4px)}
.pill b{color:#fff;font-weight:650}
.verdict-badge{position:absolute;right:24px;top:38px;z-index:2;padding:10px 20px;border-radius:14px;
  font-size:13px;font-weight:700;background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.26);
  color:#fff;backdrop-filter:blur(6px)}
.verdict-badge small{display:block;font-size:11px;font-weight:500;color:#cbd5e1;margin-top:2px}
.main{margin-top:-88px;position:relative;z-index:2}
.bar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;flex-wrap:wrap}
.bar .title{color:#e2e8f0;font-size:13px;font-weight:600}
.btn{background:rgba(255,255,255,.16);color:#fff;border:1px solid rgba(255,255,255,.28);
  border-radius:9px;padding:7px 14px;font-size:12.5px;cursor:pointer;font-weight:600}
.btn:hover{background:rgba(255,255,255,.26)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:14px;margin-bottom:20px}
.kpi{background:var(--card);border-radius:14px;padding:18px 18px 16px;box-shadow:var(--shadow);
  border:1px solid var(--line);position:relative;overflow:hidden}
.kpi:before{content:"";position:absolute;left:0;top:0;width:100%;height:3px;background:var(--k,var(--blue))}
.kpi .lb{font-size:12px;color:var(--sub);font-weight:600;display:flex;align-items:center;gap:6px}
.kpi .val{font-size:29px;font-weight:780;letter-spacing:-.03em;margin:5px 0 2px;color:var(--ink);line-height:1.2}
.kpi .ft{font-size:11.5px;color:var(--mute)}
.grid{display:grid;gap:18px;margin-bottom:18px}
.g2{grid-template-columns:repeat(2,minmax(0,1fr))}
.g3{grid-template-columns:repeat(3,minmax(0,1fr))}
.g-2-1{grid-template-columns:1.55fr 1fr}
.card{background:var(--card);border-radius:14px;padding:20px 22px;box-shadow:var(--shadow);border:1px solid var(--line)}
.card h2{font-size:15.5px;font-weight:720;display:flex;align-items:center;gap:9px;margin-bottom:4px}
.card h2 .tag{font-size:11px;font-weight:650;color:var(--blue);background:#eff6ff;
  border:1px solid #dbeafe;border-radius:6px;padding:1px 7px;letter-spacing:.02em}
.card .hint{font-size:12px;color:var(--mute);margin-bottom:16px}
.donut-row{display:flex;align-items:center;gap:22px;flex-wrap:wrap}
.legend{display:flex;flex-direction:column;gap:9px;flex:1;min-width:150px}
.legend-item{display:flex;align-items:center;justify-content:space-between;font-size:13px;gap:10px}
.legend-item .l{display:flex;align-items:center;gap:8px;color:var(--sub)}
.legend-item .sw{width:10px;height:10px;border-radius:3px;flex:none}
.legend-item .v{font-weight:700;font-variant-numeric:tabular-nums}
.bars{display:flex;flex-direction:column;gap:10px}
.bar-row{display:grid;grid-template-columns:minmax(90px,150px) 1fr auto;align-items:center;gap:10px;font-size:12.5px}
.bar-row .nm{color:var(--sub);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.bar-row .track{height:9px;background:#f1f5f9;border-radius:99px;overflow:hidden}
.bar-row .fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#3b82f6,#6366f1);min-width:2px}
.bar-row .num{font-weight:700;color:var(--ink);font-variant-numeric:tabular-nums;min-width:36px;text-align:right}
.stat-strip{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.stat-chip{background:#f8fafc;border:1px solid var(--line);border-radius:9px;padding:7px 12px;font-size:12px;color:var(--sub)}
.stat-chip b{color:var(--ink);font-size:14px;margin-left:4px;font-variant-numeric:tabular-nums}
.svgbox{width:100%;overflow:hidden}
.svgbox svg{display:block;width:100%;height:auto}
.methods{display:flex;gap:8px;flex-wrap:wrap;margin-top:6px}
.method-chip{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:8px;
  font-size:12px;font-weight:700;color:#fff;font-variant-numeric:tabular-nums}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.input,.select{border:1px solid var(--line);border-radius:9px;padding:8px 12px;font-size:13px;
  background:#f8fafc;color:var(--ink);outline:none;font-family:inherit}
.input:focus,.select:focus{border-color:var(--blue);background:#fff;box-shadow:0 0 0 3px rgba(37,99,235,.1)}
.input{min-width:240px;flex:1;max-width:380px}
.tblwrap{overflow:auto;max-height:560px;border:1px solid var(--line);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
thead th{position:sticky;top:0;background:#f8fafc;color:var(--sub);font-weight:700;text-align:left;
  padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap;z-index:1}
tbody td{padding:9px 12px;border-bottom:1px solid #f1f5f9;vertical-align:middle}
tbody tr:hover{background:#f8fafc}
tbody tr:last-child td{border-bottom:none}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
.path{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;
  color:#0f172a;word-break:break-all}
.mtag{display:inline-block;padding:2px 7px;border-radius:5px;font-size:10.5px;font-weight:750;color:#fff}
.lv{display:inline-block;padding:3px 9px;border-radius:6px;font-size:11.5px;font-weight:700;color:#fff;white-space:nowrap}
.st{font-weight:700;font-variant-numeric:tabular-nums}
.cnt{font-variant-numeric:tabular-nums;color:var(--sub)}
.findings{display:flex;flex-direction:column;gap:14px}
.fcard{border:1px solid var(--line);border-left:4px solid var(--lv,#dc2626);border-radius:11px;
  padding:16px 18px;background:#fff}
.fhead{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.fhead .fid{font-family:ui-monospace,Consolas,monospace;font-size:12px;font-weight:700;color:var(--sub)}
.fhead .ftitle{font-size:15px;font-weight:720;flex:1;min-width:200px}
.fmeta{font-size:11.5px;color:var(--sub)}
.fbody{font-size:13px;color:var(--sub);display:grid;gap:8px}
.fbody b{color:var(--ink)}
.fbody pre{background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:10px 12px;
  font-size:11.5px;white-space:pre-wrap;word-break:break-all;max-height:220px;overflow:auto;color:#334155}
details summary{cursor:pointer;font-size:12.5px;font-weight:650;color:var(--blue);list-style:none;user-select:none}
details summary::-webkit-details-marker{display:none}
details summary:before{content:"▸ ";display:inline-block;transition:transform .15s}
details[open] summary:before{transform:rotate(90deg)}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px 22px;font-size:12.5px}
.kv .row{display:flex;justify-content:space-between;gap:12px;padding:7px 0;border-bottom:1px dashed var(--line)}
.kv .row span{color:var(--sub)}
.kv .row b{color:var(--ink);font-weight:650;text-align:right;word-break:break-all}
.pst{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;white-space:nowrap}
.pst-run{background:#dcfce7;color:#15803d}
.pst-part{background:#dbeafe;color:#1d4ed8}
.pst-idle{background:#fef3c7;color:#b45309}
.pst-skip{background:#f1f5f9;color:#64748b}
.cmp-ok{color:#15803d;font-weight:700}
.cmp-warn{color:#b45309;font-weight:700}
.cmp-mute{color:#64748b;font-weight:650}
.note{background:#fffbeb;border:1px solid #fde68a;border-left:4px solid #f59e0b;
  border-radius:10px;padding:13px 16px;font-size:12.5px;color:#78350f;margin-top:12px}
.note b{color:#92400e}
.okbox{background:#f0fdf4;border:1px solid #bbf7d0;border-left:4px solid #16a34a;
  border-radius:10px;padding:13px 16px;font-size:12.5px;color:#14532d}
.empty{text-align:center;color:var(--mute);font-size:13px;padding:26px 10px}
.foot{text-align:center;color:var(--mute);font-size:12px;margin-top:30px;line-height:1.9}
@media(max-width:960px){.g2,.g3,.g-2-1{grid-template-columns:1fr}.verdict-badge{position:static;display:inline-block;margin-top:14px}}
@media print{
  body{background:#fff}.hero{padding:20px 0 46px}.main{margin-top:-30px}
  .btn,.toolbar{display:none}.card,.kpi{box-shadow:none;break-inside:avoid}
  .tblwrap{max-height:none}tbody tr:hover{background:none}
}
"""

JS = """
(function(){
  var q=document.getElementById('q'), fm=document.getElementById('fm'), fs=document.getElementById('fs');
  var tb=document.getElementById('tbody'), rows=tb?Array.prototype.slice.call(tb.querySelectorAll('tr')):[];
  var cnt=document.getElementById('rowcnt');
  function apply(){
    var kw=(q.value||'').trim().toLowerCase(), m=fm.value, s=fs.value, n=0;
    rows.forEach(function(tr){
      var ok=true;
      if(kw && tr.getAttribute('data-s').toLowerCase().indexOf(kw)<0) ok=false;
      if(m && tr.getAttribute('data-m')!==m) ok=false;
      if(s && tr.getAttribute('data-st')!==s) ok=false;
      tr.style.display=ok?'':'none'; if(ok)n++;
    });
    if(cnt)cnt.textContent='显示 '+n+' / '+rows.length+' 个接口';
  }
  if(q)q.addEventListener('input',apply);
  if(fm)fm.addEventListener('change',apply);
  if(fs)fs.addEventListener('change',apply);
  var p=document.getElementById('btnprint'); if(p)p.onclick=function(){window.print()};
  var t=document.getElementById('btntop'); if(t)t.onclick=function(){window.scrollTo({top:0,behavior:'smooth'})};
})();
"""


def esc(x):
    return html.escape(str(x if x is not None else ""), quote=True)


def fmt_duration(sec):
    try:
        sec = float(sec)
    except Exception:
        return "—"
    if sec < 60:
        return "%.1f 秒" % sec
    m, s = divmod(int(sec), 60)
    if m < 60:
        return "%d 分 %d 秒" % (m, s)
    h, m = divmod(m, 60)
    return "%d 时 %d 分" % (h, m)


def _status_bucket(st):
    try:
        st = int(st)
    except Exception:
        return "0"
    if st <= 0:
        return "0"
    if st < 300:
        return "2xx"
    if st < 400:
        return "3xx"
    if st < 500:
        return "4xx"
    return "5xx"


def _sec_bucket(ms):
    try:
        ms = int(ms or 0)
    except Exception:
        return "未知"
    if ms <= 0:
        return "未知"
    if ms < 100:
        return "<100ms"
    if ms < 300:
        return "100-300ms"
    if ms < 1000:
        return "300ms-1s"
    return "≥1s"


def _donut(items, size=172, stroke=25):
    """items: [(label, value, color)] → 内联 SVG 环形图。"""
    total = sum(v for _, v, _ in items)
    parts = ['<svg viewBox="0 0 %d %d" width="%d" height="%d" role="img">'
             % (size, size, size, size)]
    cx = cy = size / 2.0
    r = (size - stroke) / 2.0
    c = 2 * 3.141592653589793 * r
    parts.append('<circle cx="%.1f" cy="%.1f" r="%.1f" fill="none" stroke="#eef2f7" stroke-width="%d"/>'
                 % (cx, cy, r, stroke))
    off = 0.0
    for _, v, color in items:
        if v <= 0 or total <= 0:
            continue
        seg = c * v / total
        parts.append('<circle cx="%.1f" cy="%.1f" r="%.1f" fill="none" stroke="%s" stroke-width="%d" '
                     'stroke-dasharray="%.2f %.2f" stroke-dashoffset="%.2f" '
                     'transform="rotate(-90 %.1f %.1f)"/>'
                     % (cx, cy, r, color, stroke, seg, c - seg, -off, cx, cy))
        off += seg
    parts.append('<text x="%.1f" y="%.1f" text-anchor="middle" font-size="27" font-weight="780" fill="#0f172a">%d</text>'
                 % (cx, cy + 3, total))
    parts.append('<text x="%.1f" y="%.1f" text-anchor="middle" font-size="11" fill="#94a3b8">发现总数</text>'
                 % (cx, cy + 22))
    parts.append('</svg>')
    return "".join(parts)


def _bars(items, color=None, limit=12):
    """items: [(label, value)] → CSS 水平条形图。"""
    items = [x for x in items if x[0] and x[1] is not None][:limit]
    if not items:
        return '<div class="empty">本轮无数据</div>'
    mx = max(float(v or 0) for _, v in items) or 1.0
    out = ['<div class="bars">']
    for label, v in items:
        v = float(v or 0)
        pct = max(2.0, v / mx * 100)
        c = color or "linear-gradient(90deg,#3b82f6,#6366f1)"
        out.append('<div class="bar-row"><div class="nm" title="%s">%s</div>'
                   '<div class="track"><div class="fill" style="width:%.1f%%;background:%s"></div></div>'
                   '<div class="num">%s</div></div>'
                   % (esc(label), esc(label), pct, c, esc(int(v) if v == int(v) else "%.1f" % v)))
    out.append('</div>')
    return "".join(out)


def _trend_svg(rounds):
    """历史轮次风险分折线。rounds: [{label, score, findings, requests}]"""
    if not rounds:
        return '<div class="empty">暂无历史轮次</div>'
    if len(rounds) == 1:
        r = rounds[0]
        return ('<div class="empty">本轮为第 1 次测试，风险加权分 <b style="color:#0f172a">%s</b>；'
                '完成第 2 轮后此处将显示趋势曲线。</div>' % esc(r.get("score", 0)))
    W, H, pad = 600, 180, 34
    vals = [float(r.get("score") or 0) for r in rounds]
    mx = max(vals) or 10.0
    mx = max(mx, 10)
    n = len(rounds)
    xs = [pad + (W - 2 * pad) * (i / float(n - 1)) for i in range(n)]
    ys = [H - pad - (H - 2 * pad) * (v / mx) for v in vals]
    out = ['<div class="svgbox"><svg viewBox="0 0 %d %d">' % (W, H)]
    for k in range(4):
        y = pad + (H - 2 * pad) * k / 3.0
        out.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#e2e8f0" stroke-dasharray="3 4"/>'
                   % (pad, y, W - pad, y))
        out.append('<text x="4" y="%.1f" font-size="10" fill="#94a3b8">%d</text>'
                   % (y + 3, int(mx * (3 - k) / 3.0)))
    pts = " ".join("%.1f,%.1f" % (x, y) for x, y in zip(xs, ys))
    area = "M %.1f,%.1f L " % (xs[0], H - pad) + " L ".join("%.1f,%.1f" % (x, y) for x, y in zip(xs, ys)) \
           + " L %.1f,%.1f Z" % (xs[-1], H - pad)
    out.append('<path d="%s" fill="rgba(37,99,235,.10)"/>' % area)
    out.append('<polyline points="%s" fill="none" stroke="#2563eb" stroke-width="2.6" '
               'stroke-linejoin="round" stroke-linecap="round"/>' % pts)
    for i, (x, y) in enumerate(zip(xs, ys)):
        out.append('<circle cx="%.1f" cy="%.1f" r="4.5" fill="#fff" stroke="#2563eb" stroke-width="2.4"/>'
                   % (x, y))
        out.append('<text x="%.1f" y="%.1f" text-anchor="middle" font-size="10.5" font-weight="700" '
                   'fill="#1e40af">%d</text>' % (x, y - 10, int(vals[i])))
        out.append('<text x="%.1f" y="%d" text-anchor="middle" font-size="10" fill="#64748b">%s</text>'
                   % (x, H - 8, esc(rounds[i].get("label", "第%d轮" % (i + 1)))))
    out.append('</svg></div>')
    return "".join(out)


def _build_check_compare(check_plan, result, mod_req, mod_ms, resumed=False):
    """把启动前静态预检与本轮真实留证逐模块对照。"""
    if not check_plan:
        return []
    errors = result.get("module_errors") or {}
    rows = []
    for row in check_plan.get("modules") or []:
        m = row["module"]
        pred = row["status"]
        n = mod_req.get(m, 0)
        ms = sum(mod_ms.get(m) or []) / 1000.0
        err = errors.get(m)
        if err:
            verdict, vclass, note = "模块异常", "warn", "运行时异常：%s" % str(err)[:120]
        elif pred == "跳过":
            verdict, vclass, note = (("符合预期", "ok", "") if n == 0 else
                                     ("与预检不符", "warn", "预检跳过但实际发包，请核对留证"))
        elif pred == "空跑":
            verdict, vclass, note = (("符合预期", "ok", "匿名态下未发包，符合空跑预测") if n == 0 else
                                     ("与预检不符", "warn", "预检空跑但实际发包，请核对身份态"))
        else:  # 执行 / 部分执行
            if n > 0:
                verdict, vclass, note = "符合预期", "ok", ""
            elif resumed:
                verdict, vclass, note = "续跑跳过", "mute", "断点续跑：已完成模块不重复发包"
            else:
                verdict, vclass, note = ("与预检不符", "warn",
                                         "运行时未发包（熔断/链路失败/文档缺失），见「未覆盖能力」")
        rows.append({
            "module": m, "desc": row.get("desc", ""), "status": pred,
            "reason": row.get("reason", ""), "requests": n, "sec": ms,
            "verdict": verdict, "vclass": vclass, "note": note,
        })
    return rows


def collect_data(result, records, rounds=None, check_plan=None, resumed=False):
    """把零散数据汇总成页面渲染所需的指标字典（供测试直接校验）。"""
    result = result or {}
    meta = result.get("meta") or {}
    records = records or []
    plan = result.get("plan_stats") or {}
    findings = result.get("findings") or []
    levels = Counter(f.get("level") for f in findings)
    weights = {"严重": 10, "高危": 7, "中危": 4, "低危": 2}
    score = sum(weights.get(f.get("level"), 0) for f in findings)

    # 接口聚合：按 (method, path) 归并，统计次数、状态码、耗时、涉及模块
    apis = defaultdict(lambda: {"n": 0, "ms": [], "status": Counter(), "mods": Counter(),
                                "err": 0})
    mod_req = Counter()
    mod_ms = defaultdict(list)
    status_b = Counter()
    method_b = Counter()
    ms_b = Counter()
    for r in records:
        me = str(r.get("method") or "GET").upper()
        path = str(r.get("path") or "/")
        st = r.get("status")
        ms = int(r.get("ms") or 0)
        mod = str(r.get("module") or "preflight")
        b = _status_bucket(st)
        status_b[b] += 1
        method_b[me] += 1
        ms_b[_sec_bucket(ms)] += 1
        mod_req[mod] += 1
        if ms > 0:
            mod_ms[mod].append(ms)
        k = (me, path)
        a = apis[k]
        a["n"] += 1
        a["status"][b] += 1
        a["mods"][mod] += 1
        if ms > 0:
            a["ms"].append(ms)
        if not b.isdigit() or st == 0:
            a["err"] += 1

    api_rows = []
    for (me, path), a in sorted(apis.items(), key=lambda kv: (-kv[1]["n"], kv[0][1])):
        ms = a["ms"]
        api_rows.append({
            "method": me, "path": path, "n": a["n"],
            "status": a["status"].most_common(1)[0][0] if a["status"] else "0",
            "status_dist": dict(a["status"]),
            "avg_ms": int(sum(ms) / len(ms)) if ms else 0,
            "max_ms": max(ms) if ms else 0,
            "modules": [m for m, _ in a["mods"].most_common(3)],
        })

    all_ms = sorted(x for r in records for x in [int(r.get("ms") or 0)] if x > 0)
    p50 = all_ms[len(all_ms) // 2] if all_ms else 0
    p95 = all_ms[min(len(all_ms) - 1, int(len(all_ms) * 0.95))] if all_ms else 0
    avg = int(sum(all_ms) / len(all_ms)) if all_ms else 0

    t0 = str(meta.get("start") or "")
    t1 = str(meta.get("end") or "")
    elapsed = None
    try:
        from datetime import datetime
        if t0 and t1:
            elapsed = (datetime.strptime(t1, "%Y-%m-%d %H:%M:%S")
                       - datetime.strptime(t0, "%Y-%m-%d %H:%M:%S")).total_seconds()
    except Exception:
        elapsed = None
    if elapsed is None:
        elapsed = sum(all_ms) / 1000.0 if all_ms else 0

    cmp_rows = _build_check_compare(check_plan, result, mod_req, mod_ms, resumed)
    return {
        "meta": meta, "findings": findings, "levels": levels, "score": score,
        "plan": plan, "api_rows": api_rows, "mod_req": mod_req, "mod_ms": mod_ms,
        "status_b": status_b, "method_b": method_b, "ms_b": ms_b,
        "p50": p50, "p95": p95, "avg_ms": avg, "elapsed": elapsed,
        "rounds": rounds or [],
        "requests": int(meta.get("requests") or 0),
        "evidence_count": len(records),
        "check_plan": check_plan or {}, "check_rows": cmp_rows,
        "cmp_ok": sum(1 for r in cmp_rows if r["vclass"] == "ok"),
        "cmp_diff": sum(1 for r in cmp_rows if r["vclass"] == "warn"),
        "resumed": resumed,
        "defense": result.get("defense_matrix") or {},
        "bypass": result.get("bypass") or {},
    }


def render(result, records=None, rounds=None, module_desc=None, cfg_summary=None,
           version="2.5", report_path="", check_plan=None, resumed=False):
    """生成完整单文件 HTML 报告。"""
    d = collect_data(result, records, rounds, check_plan=check_plan, resumed=resumed)
    meta = d["meta"]
    levels, plan = d["levels"], d["plan"]
    module_desc = module_desc or {}
    cfg_summary = cfg_summary or {}
    t0 = meta.get("start") or "—"
    t1 = meta.get("end") or time.strftime("%Y-%m-%d %H:%M:%S")

    # 风险结论徽章
    if levels.get("严重"):
        badge, bcol = "存在严重风险", "需立即处置"
    elif levels.get("高危"):
        badge, bcol = "存在高危风险", "建议尽快修复"
    elif levels.get("中危"):
        badge, bcol = "存在中危风险", "建议排期修复"
    elif levels.get("低危") or levels.get("信息级"):
        badge, bcol = "发现低危/信息项", "建议复核确认"
    else:
        badge, bcol = "未发现明确漏洞", "仍需核对未覆盖能力"

    L = []
    a = L.append
    a('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
    a('<meta name="viewport" content="width=device-width,initial-scale=1">')
    a('<title>安全测试可视化报告 · %s</title>' % esc(meta.get("target", "")))
    a('<style>%s</style></head><body>' % CSS)

    # ── Hero ──
    a('<div class="hero"><div class="wrap">')
    a('<div class="brand"><span class="dot"></span>API SECURITY AUDIT · VISUAL REPORT</div>')
    a('<h1>安全测试可视化报告</h1>')
    a('<div class="sub">配置驱动 · 七态判定 · 原始报文留证 · 离线单文件。'
      '所有指标均来自本轮真实执行数据，附接口级明细与未覆盖能力说明，可逐项复核。</div>')
    a('<div class="hero-meta">')
    a('<span class="pill">目标 <b>%s</b></span>' % esc(meta.get("target", "—")))
    a('<span class="pill">测试性质 <b>%s</b></span>' % esc(meta.get("nature", "授权安全测试")))
    a('<span class="pill">适配模式 <b>%s</b></span>' % esc(meta.get("profile", "yudao")))
    a('<span class="pill">开始 <b>%s</b></span>' % esc(t0))
    a('<span class="pill">结束 <b>%s</b></span>' % esc(t1))
    a('<span class="pill">工具版本 <b>v%s</b></span>' % esc(version))
    a('</div></div>')
    a('<div class="verdict-badge">%s<small>%s</small></div>' % (esc(badge), esc(bcol)))
    a('</div>')

    # ── 主体 ──
    a('<div class="wrap main">')
    a('<div class="bar"><div class="title">测试总览 · OVERVIEW</div><div>'
      '<button class="btn" id="btnprint">打印 / 导出 PDF</button> '
      '<button class="btn" id="btntop">回到顶部</button></div></div>')

    # KPI 卡片
    cases_total = plan.get("cases_total") or 0
    rounds_n = len(d["rounds"]) or 1
    exec_mods = len([m for m in str(meta.get("modules") or "").split(",") if m.strip()])
    kpis = [
        ("测试耗时", fmt_duration(d["elapsed"]), "起止时间实算（续跑含首轮）", "#2563eb"),
        ("累计请求", d["requests"], "含断点续跑前请求", "#0891b2"),
        ("覆盖接口", len(d["api_rows"]), "按 方法+路径 去重", "#7c3aed"),
        ("执行用例", cases_total if cases_total else d["evidence_count"],
         "路径×方法展开数" if cases_total else "留证逻辑请求数", "#4f46e5"),
        ("发现问题", len(d["findings"]), "需人工复测确认", "#ea580c" if d["findings"] else "#16a34a"),
        ("风险加权分", d["score"], "严重10/高危7/中危4/低危2", "#dc2626" if d["score"] else "#16a34a"),
        ("测试轮次", rounds_n, "含 history 归档轮次", "#0ea5e9"),
        ("参与模块", exec_mods, "配置启用的模块数", "#64748b"),
    ]
    a('<div class="kpis">')
    for lb, val, ft, color in kpis:
        a('<div class="kpi" style="--k:%s"><div class="lb">%s</div>'
          '<div class="val">%s</div><div class="ft">%s</div></div>'
          % (color, esc(lb), esc(val), esc(ft)))
    a('</div>')

    # ── 启动前预检 vs 实际执行（与 --check 同源）──
    if d["check_rows"]:
        a('<div class="card" style="margin-bottom:18px"><h2>启动前预检 vs 实际执行 '
          '<span class="tag">PRECHECK</span></h2>')
        a('<div class="hint">预检栏与 <span class="mono">python audit.py --check</span> 同源'
          '（不发包，仅基于配置静态预测），实际栏来自本轮原始报文留证。'
          '「执行」只代表该模块会发包，不代表一定有发现。</div>')
        ident_map = {"ok": "认证灰盒（登录成功）", "static_token": "静态 token",
                     "anonymous": "匿名黑盒 / 未登录"}
        actual_ident = ident_map.get((result.get("identity") or {}).get("login"), "匿名/未登录")
        pred_run = sum(1 for r in d["check_rows"] if r["status"] in ("执行", "部分执行"))
        a('<div class="stat-strip">'
          '<span class="stat-chip">预检身份态<b>%s</b></span>'
          '<span class="stat-chip">实际身份态<b>%s</b></span>'
          '<span class="stat-chip">预检执行/部分执行<b>%d / %d</b></span>'
          '<span class="stat-chip">符合预期<b>%d</b></span>'
          '<span class="stat-chip">偏差<b>%d</b></span></div>'
          % (esc(d["check_plan"].get("identity", "—")), esc(actual_ident),
             pred_run, len(d["check_rows"]), d["cmp_ok"], d["cmp_diff"]))
        a('<div class="tblwrap"><table><thead><tr><th>模块</th><th>能力说明</th>'
          '<th>预检状态</th><th>预检依据</th><th>实际发包</th><th>实际耗时</th>'
          '<th>一致性</th></tr></thead><tbody>')
        for r in d["check_rows"]:
            pcls = _PST_CLASS.get(r["status"], "pst-skip")
            vcls = "cmp-" + r["vclass"]
            a('<tr><td class="mono">%s</td><td class="cnt">%s</td>'
              '<td><span class="pst %s">%s</span></td><td class="cnt">%s</td>'
              '<td class="cnt">%d 次</td><td class="cnt">%.2f s</td>'
              '<td class="%s">%s%s</td></tr>'
              % (esc(r["module"]), esc(r["desc"]), pcls, esc(r["status"]),
                 esc(r["reason"] or "—"), r["requests"], r["sec"],
                 vcls, esc(r["verdict"]),
                 ("<br><small>%s</small>" % esc(r["note"])) if r["note"] else ""))
        a('</tbody></table></div>')
        if d["resumed"]:
            a('<div class="note"><b>断点续跑：</b>本轮加载了历史结果，已完成模块不再重复发包，'
              '故「预检执行 / 实际 0 次」属于预期，不是漏测；历史请求已计入累计请求。</div>')
        if d["cmp_diff"]:
            a('<div class="note"><b>存在与预检不符的模块：</b>请结合「本轮未覆盖的能力」与'
              '「模块执行明细」核对——运行时链路失败、熔断、文档缺失或登录态变化都会造成偏差，'
              '不应把「未发包」理解为「已测且安全」。</div>')
        deps = d["check_plan"].get("optional_deps") or []
        if deps:
            a('<details style="margin-top:12px"><summary>启动前可选依赖提示</summary>'
              '<div style="font-size:12.5px;color:var(--sub);margin-top:8px;line-height:1.9">%s</div>'
              '</details>' % "<br>".join(esc(x) for x in deps))
        a('</div>')

    # 第一行图表：风险分布 + 模块请求分布
    a('<div class="grid g-2-1">')
    a('<div class="card"><h2>风险等级分布 <span class="tag">FINDINGS</span></h2>'
      '<div class="hint">按发现项等级统计；加权分仅用于版本间趋势参考，非 CVSS 综合分。</div>')
    a('<div class="donut-row">%s<div class="legend">' % _donut(
        [(lv, levels.get(lv, 0), LEVEL_COLOR[lv]) for lv in LEVELS]))
    for lv in LEVELS:
        v = levels.get(lv, 0)
        a('<div class="legend-item"><span class="l"><span class="sw" style="background:%s"></span>%s</span>'
          '<span class="v">%d</span></div>' % (LEVEL_COLOR[lv], lv, v))
    a('</div></div></div>')

    a('<div class="card"><h2>模块请求分布 <span class="tag">MODULES</span></h2>'
      '<div class="hint">各模块实际发出的留证请求数，反映测试投入分布。</div>')
    a(_bars(d["mod_req"].most_common(10)))
    a('</div></div>')

    # 第二行图表：状态分布 + 七态判定 + 耗时
    a('<div class="grid g3">')
    a('<div class="card"><h2>HTTP 状态码分布 <span class="tag">RESPONSE</span></h2>'
      '<div class="hint">status=0 表示连接失败/超时，未送达，绝不计为"安全"。</div>')
    a('<div class="donut-row">%s<div class="legend">' % _donut(
        [(k, d["status_b"].get(k, 0), STATUS_COLOR[k])
         for k in ("2xx", "3xx", "4xx", "5xx", "0")]))
    for k in ("2xx", "3xx", "4xx", "5xx", "0"):
        a('<div class="legend-item"><span class="l"><span class="sw" style="background:%s"></span>%s</span>'
          '<span class="v">%d</span></div>'
          % (STATUS_COLOR[k], "0（未送达）" if k == "0" else k, d["status_b"].get(k, 0)))
    a('</div></div></div>')

    a('<div class="card"><h2>接口判定分布 <span class="tag">VERDICT</span></h2>'
      '<div class="hint">七态判定中，error/fallback/missing/method_mismatch/gated 本质都是"没测到"。</div>')
    verdicts = (plan.get("verdicts") or (result.get("api_probe_summary") or {}).get("verdicts") or {})
    if verdicts:
        a(_bars([(VERDICT_LABEL.get(k, k), v) for k, v in
                 sorted(verdicts.items(), key=lambda kv: -kv[1])], limit=8))
    else:
        a('<div class="empty">本轮未产生接口级判定分布（如匿名模式下 api_probe 未展开）</div>')
    a('</div>')

    a('<div class="card"><h2>响应耗时分布 <span class="tag">LATENCY</span></h2>'
      '<div class="hint">基于留证记录中实际发出的请求耗时。</div>')
    a('<div class="stat-strip">'
      '<span class="stat-chip">平均<b>%d ms</b></span>'
      '<span class="stat-chip">P50<b>%d ms</b></span>'
      '<span class="stat-chip">P95<b>%d ms</b></span></div>' % (d["avg_ms"], d["p50"], d["p95"]))
    a(_bars([(k, d["ms_b"].get(k, 0)) for k in ("<100ms", "100-300ms", "300ms-1s", "≥1s", "未知")],
            color="linear-gradient(90deg,#06b6d4,#3b82f6)", limit=5))
    a('<div class="methods">')
    for me, n in d["method_b"].most_common(8):
        a('<span class="method-chip" style="background:%s">%s %d</span>'
          % (METHOD_COLOR.get(me, "#64748b"), esc(me), n))
    a('</div></div></div>')

    # 第三行：趋势 + 测试方法与口径
    a('<div class="grid g-2-1">')
    a('<div class="card"><h2>多轮测试风险趋势 <span class="tag">HISTORY</span></h2>'
      '<div class="hint">每完成一轮并归档后，自动累计轮次与风险加权分，便于版本间回归对比。</div>')
    a(_trend_svg(d["rounds"]))
    a('</div>')

    a('<div class="card"><h2>测试方法与口径 <span class="tag">METHODOLOGY</span></h2>'
      '<div class="hint">让评审者看清"怎么测的、哪些数字不能相减"。</div><div class="kv">')
    ident = result.get("identity") or {}
    sess = ident.get("session") or {}
    kv = [
        ("身份态", {"ok": "认证灰盒（登录成功）", "static_token": "静态 token",
                    "anonymous": "匿名黑盒"}.get(ident.get("login"), "匿名/未登录")),
        ("会话通道", "%s / %s" % (sess.get("mode", "auto"), "Token" if sess.get("token")
                                else ("Cookie" if sess.get("cookies") else "无"))),
        ("并发与节流", "%s 并发 / %ss 间隔" % (
            cfg_summary.get("并发", "—"), str(cfg_summary.get("请求间隔", "—")).lstrip("="))),
        ("写入验证", cfg_summary.get("写入验证", "关闭（默认只读）")),
        ("带外回调 OOB", cfg_summary.get("带外回调", "关闭")),
        ("原始报文留证", "%d 条（已脱敏）" % d["evidence_count"] if d["evidence_count"] else "未启用"),
        ("可选依赖", ", ".join("%s:%s" % (k, "可用" if v.get("available") else "未装")
                            for k, v in (result.get("optional_deps") or {}).items()) or "全部内置"),
        ("熔断事件", meta.get("circuit_events", 0)),
    ]
    for k, v in kv:
        a('<div class="row"><span>%s</span><b>%s</b></div>' % (esc(k), esc(v)))
    a('</div><div class="note"><b>计数口径：</b>'
      '「覆盖接口」按 方法+路径 去重；「执行用例」为路径×方法展开数（或留证逻辑请求数），'
      '与路径数<b>不同量纲，不可相减</b>；「累计请求」含断点续跑前发出的请求，'
      '而 status=0 的连接失败会计入留证但不计入累计请求。</div></div></div>')

    # ── 接口清单表 ──
    a('<div class="card" style="margin-bottom:18px"><h2>测试接口清单 <span class="tag">ENDPOINTS</span></h2>'
      '<div class="hint">逐条来自原始报文留证，可按路径、模块、状态码筛选；点击路径可查看该接口的全部留证明细。</div>')
    mods = sorted({m for row in d["api_rows"] for m in row["modules"]})
    a('<div class="toolbar"><input class="input" id="q" placeholder="搜索接口路径 / 方法…">'
      '<select class="select" id="fm"><option value="">全部模块</option>')
    for m in mods:
        a('<option value="%s">%s</option>' % (esc(m), esc(m)))
    a('</select><select class="select" id="fs"><option value="">全部状态码</option>')
    for k in ("2xx", "3xx", "4xx", "5xx", "0"):
        a('<option value="%s">%s</option>' % (k, "0（未送达）" if k == "0" else k))
    a('</select><span class="cnt" id="rowcnt">显示 %d / %d 个接口</span></div>'
      % (len(d["api_rows"]), len(d["api_rows"])))
    if d["api_rows"]:
        a('<div class="tblwrap"><table><thead><tr><th>#</th><th>方法</th><th>接口路径</th>'
          '<th>所属模块</th><th>请求次数</th><th>主状态码</th><th>平均耗时</th><th>最大耗时</th></tr></thead><tbody id="tbody">')
        for i, row in enumerate(d["api_rows"], 1):
            s = row["status"]
            col = STATUS_COLOR.get(s, "#64748b")
            s_txt = "0 未送达" if s == "0" else s
            a('<tr data-s="%s %s" data-m="%s" data-st="%s">'
              '<td class="cnt">%d</td>'
              '<td><span class="mtag" style="background:%s">%s</span></td>'
              '<td class="path" title="%s">%s</td>'
              '<td class="cnt">%s</td><td class="cnt">%d</td>'
              '<td class="st" style="color:%s">%s</td>'
              '<td class="cnt">%d ms</td><td class="cnt">%d ms</td></tr>'
              % (esc(row["method"]), esc(row["path"]),
                 esc(",".join(row["modules"])), esc(s), i,
                 METHOD_COLOR.get(row["method"], "#64748b"), esc(row["method"]),
                 esc(row["path"]), esc(row["path"]), esc(", ".join(row["modules"])),
                 row["n"], col, esc(s_txt), row["avg_ms"], row["max_ms"]))
        a('</tbody></table></div>')
    else:
        a('<div class="empty">本轮无留证请求；若关闭了 evidence.enabled，接口清单不可用。</div>')
    a('</div>')

    # ── 发现项详情 ──
    a('<div class="card" style="margin-bottom:18px"><h2>漏洞与风险发现 <span class="tag">FINDINGS</span></h2>'
      '<div class="hint">按等级排序。所有告警需人工复测确认后才会纳入正式漏洞管理流程。</div>')
    if d["findings"]:
        a('<div class="findings">')
        order = {lv: i for i, lv in enumerate(LEVELS)}
        for f in sorted(d["findings"], key=lambda x: (order.get(x.get("level"), 9), x.get("id", ""))):
            lv = f.get("level") or "信息级"
            col = LEVEL_COLOR.get(lv, "#64748b")
            conf = f.get("confidence") or ""
            conf_label = {"confirmed": "已确认", "likely": "较可能", "tentative": "待复核"}.get(conf, "")
            aff = f.get("affected") or []
            meta_bits = []
            if conf_label:
                meta_bits.append("置信度:%s" % conf_label)
            if aff:
                meta_bits.append("影响 %d 个接口" % len(aff))
            if f.get("evidence_type"):
                meta_bits.append("证据:%s" % f["evidence_type"])
            if f.get("cvss"):
                meta_bits.append("CVSS:%s" % f["cvss"])
            if f.get("cwe"):
                meta_bits.append("CWE:%s" % f["cwe"])
            a('<div class="fcard" style="--lv:%s"><div class="fhead">'
              '<span class="lv" style="background:%s">%s</span>'
              '<span class="fid">%s</span><span class="ftitle">%s</span>'
              '<span class="fmeta">%s</span></div><div class="fbody">'
              % (col, col, esc(lv), esc(f.get("id", "")), esc(f.get("title", "")),
                 esc(" · ".join(meta_bits))))
            if f.get("description"):
                a('<div><b>描述：</b>%s</div>' % esc(f["description"]))
            if aff:
                a('<details><summary>受影响接口（%d 个）</summary>'
                  '<div class="tblwrap"><table><thead><tr>'
                  '<th>方法</th><th>路径</th><th>状态</th><th>说明</th>'
                  '</tr></thead><tbody>' % len(aff))
                for it in aff[:30]:
                    a('<tr><td class="mono">%s</td><td class="mono">%s</td>'
                      '<td class="mono">%s</td><td class="cnt">%s</td></tr>'
                      % (esc(it.get("method") or "—"), esc(it.get("path") or "—"),
                         esc(it.get("status") if it.get("status") is not None else "—"),
                         esc(it.get("detail") or "—")))
                a('</tbody></table></div>%s</details>'
                  % ("<div class=\"hint\">其余 %d 条见结果 JSON 的 affected 字段</div>"
                     % (len(aff) - 30) if len(aff) > 30 else ""))
            if f.get("evidence"):
                a('<details><summary>验证过程与证据</summary><pre>%s</pre></details>' % esc(f["evidence"]))
            if f.get("impact"):
                a('<div><b>危害：</b>%s</div>' % esc(f["impact"]))
            if f.get("fix"):
                a('<details><summary>修复方案</summary><div>%s</div></details>' % esc(f["fix"]))
            if f.get("comparison"):
                a('<div><b>对比说明：</b>%s</div>' % esc(f["comparison"]))
            a('</div></div>')
        a('</div>')
    else:
        a('<div class="okbox">本轮未发现明确漏洞。请注意核对下方「未覆盖能力」——'
          '没有发现不等于全部测过。</div>')
    a('</div>')

    # ── 已验证安全项 + 未覆盖能力 ──
    # ── 防守验证矩阵（以攻代防）──
    df = d.get("defense") or {}
    dt = df.get("totals") or {}
    if df and dt.get("attempts"):
        a('<div class="card" style="margin-bottom:18px"><h2>防守验证矩阵 '
          '<span class="tag">DEFENSE</span></h2>'
          '<div class="hint">把攻击/探测类模块发出的请求按目标返回的「防守动作」归类：'
          '回答防线对攻击有没有反应、反应得对不对。与漏洞列表互补，仅基于状态码与响应形态判定。</div>')
        a('<div class="stat-strip">'
          '<span class="stat-chip">攻击/探测请求<b>%d</b></span>'
          '<span class="stat-chip">匿名 / 登录态<b>%d / %d</b></span>'
          '<span class="stat-chip">匿名拦截率<b>%.1f%%</b></span>'
          '<span class="stat-chip">匿名放行 2xx<b>%d</b></span>'
          '<span class="stat-chip">5xx 异常<b>%d</b></span>'
          '<span class="stat-chip">未送达<b>%d</b></span></div>'
          % (dt.get("attempts", 0), dt.get("anon_attempts", 0), dt.get("authed_attempts", 0),
             dt.get("anon_blocked_rate", 0.0), dt.get("anon_passed", 0),
             dt.get("server_error", 0), dt.get("no_response", 0)))
        a('<div class="tblwrap"><table><thead><tr><th>模块</th><th>探测次数</th>'
          '<th>匿名 / 登录态</th><th>明确拦截</th><th>匿名拦截明细</th><th>匿名拦截率</th>'
          '<th>匿名放行 2xx</th><th>5xx</th><th>未送达</th></tr></thead><tbody>')
        for row in df.get("modules") or []:
            ac = row.get("anon_counts") or {}
            rc = row.get("counts") or {}
            rate = row.get("anon_blocked_rate", 0.0)
            rcol = "#16a34a" if rate >= 60 else ("#d97706" if rate >= 20 else "#dc2626")
            a('<tr><td class="mono">%s</td><td class="cnt">%d</td><td class="cnt">%d / %d</td>'
              '<td class="cnt">%d</td><td class="cnt">401×%d · 403×%d · 429×%d · 跳转×%d</td>'
              '<td class="cnt" style="color:%s;font-weight:700">%.1f%%</td>'
              '<td class="cnt">%d</td><td class="cnt">%d</td><td class="cnt">%d</td></tr>'
              % (esc(row.get("module", "")), row.get("attempts", 0),
                 row.get("anon_attempts", 0), row.get("authed_attempts", 0),
                 row.get("blocked", 0), ac.get("unauth", 0), ac.get("forbidden", 0),
                 ac.get("rate", 0), ac.get("login_redirect", 0), rcol, rate,
                 row.get("anon_passed", 0), rc.get("server_error", 0), rc.get("no_response", 0)))
        a('</tbody></table></div>')
        err_samples = ["%s → %s" % (r.get("module", ""), p)
                       for r in (df.get("modules") or []) for p in (r.get("server_error_paths") or [])]
        if err_samples:
            a('<div class="note"><b>5xx 样本（需人工复核）：</b>%s</div>'
              % esc("；".join(err_samples[:8])))
        a('<div class="note"><b>口径：</b>%s</div>' % esc(df.get("note", "")))
        a('</div>')

    # ── 绕过对抗矩阵（解析差异）──
    bp = d.get("bypass") or {}
    if bp and (bp.get("protected_paths") is not None):
        a('<div class="card" style="margin-bottom:18px"><h2>绕过对抗矩阵（解析差异） '
          '<span class="tag">BYPASS</span></h2>'
          '<div class="hint">对匿名被拒（401/403 或业务码拒绝）的受保护接口，使用只读 GET 路径变体'
          '探测鉴权与路由解析不一致；只发 GET、不带 body 与 Cookie。</div>')
        n_hit = len(bp.get("bypasses") or [])
        a('<div class="stat-strip">'
          '<span class="stat-chip">受保护接口<b>%d</b></span>'
          '<span class="stat-chip">变体探测<b>%d</b></span>'
          '<span class="stat-chip" style="border-color:%s">命中绕过<b style="color:%s">%d</b></span>'
          '</div>' % (bp.get("protected_paths", 0), bp.get("variants_tested", 0),
                      "#fca5a5" if n_hit else "var(--line)",
                      "#dc2626" if n_hit else "var(--ink)", n_hit))
        stats = bp.get("variant_stats") or {}
        if stats:
            a('<div class="tblwrap"><table><thead><tr><th>路径变体</th><th>说明</th>'
              '<th>测试次数</th><th>被拒/无效</th><th>命中绕过</th></tr></thead><tbody>')
            for vname, st in stats.items():
                hit = int(st.get("hit") or 0)
                a('<tr><td class="mono">%s</td><td class="cnt">%s</td><td class="cnt">%d</td>'
                  '<td class="cnt">%d</td><td class="cnt"%s>%d</td></tr>'
                  % (esc(st.get("label", vname)), esc(st.get("desc", vname)),
                     st.get("tested", 0), st.get("rejected", 0),
                     (' style="color:#dc2626;font-weight:700"' if hit else ""), hit))
            a('</tbody></table></div>')
        if bp.get("note"):
            a('<div class="note"><b>口径：</b>%s</div>' % esc(bp["note"]))
        a('</div>')

    a('<div class="grid g2">')
    safe, seen = [], set()
    for it in (result.get("safe_items") or []):
        sid = it[0] if isinstance(it, (list, tuple)) and it else str(it)
        if sid in seen:
            continue
        seen.add(sid)
        safe.append(it)
    a('<div class="card"><h2>已验证安全项 <span class="tag">POSITIVE</span></h2>'
      '<div class="hint">有明确正向结论的检查项。</div>')
    if safe:
        a('<div class="tblwrap"><table><thead><tr><th>#</th><th>项目</th><th>结论</th></tr></thead><tbody>')
        for sid, title, concl in safe:
            a('<tr><td class="mono">%s</td><td>%s</td><td class="cnt">%s</td></tr>'
              % (esc(sid), esc(title), esc(concl)))
        a('</tbody></table></div>')
    else:
        a('<div class="empty">本轮无正向结论条目</div>')
    a('</div>')

    skipped = result.get("skipped_capabilities") or []
    a('<div class="card"><h2>本轮未覆盖的能力 <span class="tag">COVERAGE GAP</span></h2>'
      '<div class="hint">诚实列出未实际执行的检查；相关结论只代表"这次没测"，不代表目标安全。</div>')
    if skipped:
        a('<div class="tblwrap"><table><thead><tr><th>模块</th><th>能力</th><th>原因</th></tr></thead><tbody>')
        _s = set()
        for it in skipped:
            k = (it.get("module"), it.get("capability"), it.get("reason"))
            if k in _s:
                continue
            _s.add(k)
            a('<tr><td class="mono">%s</td><td>%s</td><td class="cnt">%s</td></tr>'
              % (esc(it.get("module", "")), esc(it.get("capability", "")), esc(it.get("reason", ""))))
        a('</tbody></table></div>')
    else:
        a('<div class="okbox">本轮登记的跳过项为空；仍建议结合接口清单核对实际覆盖范围。</div>')
    a('</div></div>')

    # ── 模块执行明细 + 证据与环境 ──
    a('<div class="grid g2">')
    a('<div class="card"><h2>模块执行明细 <span class="tag">EXECUTION</span></h2>'
      '<div class="hint">按配置顺序，展示每个模块实际发包量与耗时。</div>')
    declared = [m.strip() for m in str(meta.get("modules") or "").split(",") if m.strip()]
    if declared:
        a('<div class="tblwrap"><table><thead><tr><th>模块</th><th>能力说明</th><th>请求数</th>'
          '<th>累计耗时</th></tr></thead><tbody>')
        for m in declared:
            ms = d["mod_ms"].get(m) or []
            a('<tr><td class="mono">%s</td><td class="cnt">%s</td>'
              '<td class="cnt">%d</td><td class="cnt">%.2f s</td></tr>'
              % (esc(m), esc(module_desc.get(m, "—")), d["mod_req"].get(m, 0), sum(ms) / 1000.0))
        if d["mod_req"].get("preflight"):
            a('<tr><td class="mono">preflight</td><td class="cnt">健康检查 / 登录阶段</td>'
              '<td class="cnt">%d</td><td class="cnt">%.2f s</td></tr>'
              % (d["mod_req"]["preflight"], sum(d["mod_ms"].get("preflight") or []) / 1000.0))
        a('</tbody></table></div>')
    else:
        a('<div class="empty">无模块记录</div>')
    a('</div>')

    a('<div class="card"><h2>证据留存与环境恢复 <span class="tag">AUDIT TRAIL</span></h2>'
      '<div class="hint">每一次请求尝试（含连接失败）与响应均已脱敏留档，可独立复核。</div><div class="kv">')
    ev = result.get("evidence") or {}
    for k, v in [
        ("留证条数", ev.get("count", 0)),
        ("连接异常", ev.get("failed", 0)),
        ("超上限丢弃", ev.get("dropped", 0)),
        ("写入验证模式", "开启" if meta.get("write_mode") else "关闭（默认只读）"),
        ("环境变更记录", len(result.get("write_changes") or [])),
        ("基线来源", meta.get("baseline_source") or "未启用"),
        ("OOB 回连", (result.get("oob") or {}).get("hits", 0)),
        ("报告生成时间", time.strftime("%Y-%m-%d %H:%M:%S")),
    ]:
        a('<div class="row"><span>%s</span><b>%s</b></div>' % (esc(k), esc(v)))
    a('</div>')
    if ev.get("jsonl"):
        a('<div class="note"><b>留证文件：</b><span class="mono">%s</span><br>'
          '请求头/体与响应体中的凭据已替换为 &lt;MASKED&gt;；'
          '留证目录默认不放进对外交付包，因为响应体可能含真实业务数据。</div>' % esc(ev["jsonl"]))
    a('</div></div>')

    a('<div class="foot">本报告由 API 安全审计工具 v%s 自动生成 · %s<br>'
      '所有告警需人工复测确认后才会纳入正式漏洞管理流程 · '
      '「没测到」不等于「没问题」，请结合「未覆盖能力」章节阅读</div>'
      % (esc(version), esc(t1)))
    a('</div><script>%s</script></body></html>' % JS)
    return "\n".join(L)
