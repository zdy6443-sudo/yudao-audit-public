# 更新日志

## 2.5（2026-12-22）

本轮主线：**以攻代防**——把攻击/探测结果升级成「防守验证矩阵 + 绕过对抗矩阵」，并加入可选外接引擎适配（Wapiti）。

### 新增
- **防守验证矩阵**（`core/defense.py`）：零请求增量，把攻击/探测类模块经客户端发出的请求按目标防守动作归类（401/403/429/跳转登录/404/参数被拒/放行 2xx/5xx/未送达），区分**匿名请求**与**登录态探测**并给出匿名拦截率；明确口径：放行 ≠ 漏洞、5xx 与未送达绝不算防守生效。`Client` 记录 `defense_log`，登录/健康检查等内部请求不计入；结果写入 `result.defense_matrix`。
- **绕过对抗矩阵**（`modules/bypass.py`，默认启用）：对匿名态被拒（HTTP 401/403 或业务码拒绝）的受保护接口，使用只读 GET 路径变体（末尾 `/`、`.json` 后缀、`;.json`、`//`、`/./`、大小写）做差分；仅当变体返回 2xx 且为非空 JSON 业务数据才判定绕过，产出 `BYP-01`（`confirmed`）。只发 GET、不带 body/Cookie，自动跳危险路径与登录/验证码接口。
- **外接引擎适配层**（`core/exttools.py` + `modules/ext_wapiti.py`）：可选外部工具统一探测/超时强杀/输出隔离；Wapiti3 适配补齐页面/表单级 SQLi/XSS/SSRF/XXE/重定向/CRLF 攻击面。**非默认模块**，未安装或执行失败只登记「未覆盖能力」；发现项按类别产出 `WAP-*`，只摘录方法/路径/参数/说明，不转载含凭据的原始请求。
- **报告**：Markdown 与 HTML 新增「防守验证矩阵」「绕过对抗矩阵」章节/卡片；HTML 增加匿名拦截率、5xx 样本、变体命中表等可视化块。

### 改动
- 默认 `scan.modules` 增加 `bypass`：默认启用 13 个模块；含按需开启的 `cross_account`、`schema_fuzz`、`ext_wapiti` 共 16 个。
- 新增配置段 `bypass.*` 与 `ext_wapiti.*`；示例配置与 `tests/config.mock_full.json` 同步加入 `bypass`。
- `tests/mock_server.py` 植入 `.json` 后缀绕过场景（`/admin-api/system/user/get.json` 匿名返回数据），供 bypass 模块回归。
- Golden 期望集升级：mock `21` 项（新增 `BYP-01` 高危）/ `239` 请求 / `148` 覆盖接口；generic 仍 `11` 项（不变）/ `194` 请求 / `108` 覆盖接口（新增 bypass 受保护接口探测但 SPA 回退不误报）。
- **实战修正（2026-12-23 匿名复测）**：`core/defense.py` 新增 `denial_kind()`，识别 `HTTP 200 + code=-4 / resultCode=NO_LOGIN / 未登录` 这类自定义业务错误壳；`modules/bypass.py` 复用同一判定。此前目标若不用 401/403 表达未登录，防守矩阵会把拦截误算放行、绕过模块因找不到受保护接口而整段跳过。成功响应不误判；补单测 1 项，双 golden 回归不变。

### 测试
- 新增 `tests/test_defense.py`（9 项：防守动作归类、业务码包装、匿名/登录态拆分、变体路径、绕过判定正反例）与 `tests/test_exttools.py`（7 项：Wapiti 报告解析/去重/等级映射/不转载凭据、子进程调用超时、模块注册与预检）。
- 全量单测 83 项（判定 26、HTML 26、检测器 8、续跑 3、未覆盖 3、防守/绕过 10、外接引擎 7）；CI 增加对应步骤；双 golden 比对通过。

## 2.4（2026-12-22）

本轮主线：先建 golden 安全网，再补零请求离线检测与结论可解释性，随后针对 P0 清单修复正确性。

### 新增
- **CI golden 回归**：`tests/run_golden.py` 统一入口（本地与 CI 共用，自动清理产物、启动 mock 靶场、以 `--fresh --no-baseline` 全量执行并比对期望集）；`tests/expected_mock_golden.json`（20 项）与 `tests/expected_generic_golden.json`（11 项）；`audit.py --fresh` 强制忽略并清理旧结果与留证。
- **离线响应检测器**（`core/detectors.py`，零请求增量、不落原始正文）：`ERR-01` 错误泄露、`PII-01` 敏感字段回显、`Set-Cookie` 属性观察；按 Content-Type 与状态码分级门控，前端 JS/HTML 与空值字段不再误报。
- **JWT 离线增强**（`core/jwt_check.py`）：`SESS-05` Cookie 安全属性、`SESS-06` HS256 弱密钥（内置 127 条字典 + 可选 `session.jwt_wordlist`，证据只写字典序号）、`SESS-07` exp 过期校验。
- **结论可解释性**：发现项新增 `confidence`、`evidence_type`、`affected[]`、`affected_count`、`owasp`；同 ID 合并影响面与置信度；Markdown 与 HTML 报告展示置信度与受影响接口表。

### 修复
- `Finding.from_dict()` 用白名单过滤 `affected_count` 派生字段，修复断点续跑加载历史结果抛 `TypeError`；`Context.load()` 全部解析成功后再提交状态，异常时 `_base_requests` 归零，避免请求数翻倍。
- 多个 `Set-Cookie` 不再被 `dict(headers)` 折叠：`Client` 用 `get_all` 单独保留 `set_cookie`（仅内存判定，不写入留证）。
- 配置关闭的模块与离线检测器计入 `uncovered_modules`，趋势对比显示「本轮未复测」而非假的「已修复」；`detectors.cookie` 与内容分析开关解耦。
- `FindingStore._diff()` 把本轮未覆盖模块的历史发现单列「未复测」，不再误判为「已修复」。

### 测试
- 单测共 59 项：`test_judge.py` 26、`test_html_report.py` 19、`test_detectors.py` 8、`test_uncovered.py` 3、`test_resume.py` 3；CI 增加 golden job 与全部单测，零 pip install。
