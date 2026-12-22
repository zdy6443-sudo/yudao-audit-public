# 5 分钟上手

面向第一次使用本工具的人。只要会改一行配置、会敲 `python`，就能跑完一次基础安全扫描。

> **合法使用**：本工具仅限你已获书面授权的系统。未经授权的扫描可能违法。默认只读，不内置任何目标。

---

## 前置条件

- Python 3.8 及以上（命令行敲 `python --version` 确认）
- **不需要 pip install**：核心只用 Python 标准库

## 三步跑完

```bash
# 1) 复制最小配置，用记事本打开 config.json，只改 base_url 为你的目标地址
copy config.minimal.json config.json

# 2) 启动前预检：看清本轮会跑什么、跳过什么——这一步不发任何请求
python audit.py --check

# 3) 开始扫描
python audit.py
```

macOS / Linux 把第 1 步的 `copy` 换成 `cp`，Python 命令换成 `python3`。

`config.json` 里只需要确认这一行（默认已是匿名黑盒模板）：

```json
"base_url": "http://你的目标:端口"
```

扫描完成后终端会打印一行 `完成。共 N 项发现`。

## 结果在哪

`reports/` 目录下三个文件：

| 文件 | 看什么 |
|---|---|
| `安全测试报告_<目标>_<日期>.html` | **给领导看这个**：单文件可视化仪表盘，断网双击即开，可打印为 PDF；头部含「启动前预检 vs 实际执行」对照表 |
| `安全测试报告_<目标>_<日期>.md` | **给自己看这个**：发现项、风险等级、复现步骤、修复建议 |
| `result_<目标>.json` | 机器可读的完整结果，供趋势对比 |
| `_evidence/requests.jsonl` | 每条请求的原始报文，凭据已脱敏，用于核对"到底发了什么" |

报告里有一节「本轮未覆盖的能力」，列出因缺账号、缺依赖、配置关闭或链路失败而**没测到**的项。**这一节有内容不代表目标没问题，而是本轮覆盖盲区**——这正是本工具"检查干净"的体现：没测的绝不写成"安全"。

## 有测试账号？切认证灰盒

匿名只能查外部可见面；越权、注入、会话安全需要登录态。在 `config.json` 里：

1. `target.username` / `target.password` 填真实测试账号；
2. 删掉或改掉 `scan.continue_without_login`（设为 `false`）；
3. 把需要的模块加回 `scan.modules`，例如 `"idor"`, `"param_fuzz"`, `"session_security"`。

再跑一次 `--check`，预检里这些模块应从"空跑"变成"执行"。

## 常见坑

| 现象 | 原因 / 处理 |
|---|---|
| `--check` 提示"未找到 config.json" | 先执行第 1 步复制模板；本工具不会在 `--check` 时弹交互向导 |
| `WinError 10061` / 目标不可达 | 检查 `base_url` 的地址端口、目标是否开机、是否要走代理（`target.proxy`） |
| 登录失败就退出 | 匿名模式别填真实账号；或设 `scan.continue_without_login=true` |
| 报告里很多模块"空跑" | 匿名态下需要登录的模块会跳过，属正常；要覆盖就得走认证灰盒 |
| 想测 OpenAPI 属性测试（schema_fuzz） | 需 Python 环境 `python -m pip install schemathesis`，装完 `--check` 会显示"已启用"；不装会自动跳过 |
| 想测外接引擎 WAPITI（ext_wapiti） | 需 Python 3.10~3.11 环境 `python -m pip install wapiti3`，并显式加入 `scan.modules`；未安装只登记未覆盖能力，不影响其他模块 |

## 更多

字段含义、16 个模块（默认启用 13 个）分别测什么、换平台适配、安全边界与自测方法，见 [README.md](README.md)。
