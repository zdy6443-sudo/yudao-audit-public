# 更新日志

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
