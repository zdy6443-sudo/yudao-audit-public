# API 安全审计工具

[English](README_EN.md) | 中文

把针对单个目标的临时 Python 脚本，改造成**配置驱动、可重复使用**的安全测试框架。既适用于基于芋道（yudao / ruoyi-vue-pro）二创开发的各类管理平台（`profile=yudao`），也适用于**任何有 Swagger/OpenAPI 文档的普通系统**（`profile=generic`：Spring 自研、FastAPI、NestJS、Django 等）。

**核心零第三方依赖**：内置模块只用 Python 标准库即可运行，无需 `pip install`，Python 3.8+ 即可。可选外接引擎（`schemathesis` / `Wapiti` / `nuclei`）按需自行安装，未安装会自动跳过并登记到「本轮未覆盖的能力」。当前版本 **v2.5**（见 [CHANGELOG.md](CHANGELOG.md)）。

> **合法使用声明**：本工具**仅限对你拥有或有明确书面授权的系统**使用。未经授权的扫描可能违反《网络安全法》《刑法》第 285/286 条等法律法规。工具默认只读（`write_mode=false`），不内置任何默认目标。使用者须自行确保测试行为已获授权，作者与贡献者不对滥用行为承担责任。

> **License**：[Apache-2.0](LICENSE)（允许商用与修改，需保留版权声明）。

---

## 工具定位（先看这个）

**它是什么**：授权测试环境下的**灰盒 API 安全审计 / 回归检查工具**。你给出目标地址、凭据和运行模式，它沿着真实接口面做低并发深度检查，输出面向研发的漏洞证据、CVSS/CWE 与修复方案。

**它不是什么**：

- **不是通用漏洞扫描器**——不像 nuclei / AWVS 给个 URL 就能扫，必须先配置目标、登录方式、接口前缀；
- **不是完整渗透平台**——没有交互式改包、流量劫持和状态化利用链；带外通道（OOB）仅支持 HTTP 回调，不含 DNS/交互式中继；
- **不猜业务规则**——支付金额篡改、审批流绕过这类依赖业务语义的问题，只能人工验证。

**三种使用视角**（代码全部支持，用法见第 1 节）：

| 视角 | 需要的输入 | 能覆盖什么 | 适用场景 |
|---|---|---|---|
| **认证灰盒** | 管理员账号密码或 token | 默认 13 个模块，含越权、注入、会话安全、路径变体绕过；另可开启 `cross_account`、`schema_fuzz`、`ext_wapiti`，共 16 个 | 常规上线前审计、版本间回归 |
| **匿名黑盒** | 只要 IP 和端口 | 弱口令、RPC 匿名暴露、路径穿越、短信轰炸、用户名枚举、配置基线、nuclei 未授权面 | 模拟真实外部攻击者；手上没有账号时 |
| **写入验证** | 账号 + 测试前基线快照 | 在认证灰盒之上真实上传/写入，把「疑似」变成「确凿」 | 需要危害闭环、研发愿意配合重建环境 |

**一个重要提醒**：真实攻击者手上没有 admin 账号。用管理员账号跑，反而可能看不出匿名态暴露了什么。建议**认证灰盒和匿名黑盒各跑一轮**，而不是只跑高权限那一轮。

---

## 1. 快速开始

> **第一次用？先看 [QUICKSTART.md](QUICKSTART.md)** —— 5 分钟版，只讲最短路径。本节是完整说明。

### 1.0 三步跑起来（源码版，推荐）

源码版是主路径：**零第三方依赖**，只需 Python 3.8+，判定逻辑全部可见可改。三步：

```bash
# 1) 复制最小配置，只改 target.base_url（其余字段都有默认值）
copy config.minimal.json config.json

# 2) 启动前先看预检：确认本轮会跑/会跳过哪些模块，不发包
python audit.py --check

# 3) 开始扫描（结果和报告写入 reports/）
python audit.py
```

不想手改配置也可以让向导问：`python audit.py init`（按提示填目标地址、平台类型、是否带账号，生成 `config.json` 后紧接着开跑）。

`--check` 是本工具"检查干净"的入口：它会打印配置摘要、身份态（匿名/灰盒）、可选依赖状态，以及**每个模块本轮是执行、跳过还是空跑、为什么**。没有任何一个请求会在这一步发出。真正跑完后，报告还会单列「未覆盖能力」一节，把运行时因链路失败、熔断、文档缺失而没测到的项也写清楚——避免"以为测过了其实没跑"。

> 直接用 `run.bat` 双击也行：它优先调用 Python 走源码，只有本机没装 Python 时才回退到打包 exe。

### 1.1 认证灰盒（最常见）

有管理员测试账号时，用认证灰盒覆盖全部模块（含越权、注入、会话安全）。

**第 1 步：改配置**

在 `config.minimal.json`（或 `config.json`）基础上，把账号换成真实的测试账号，并把需要登录的模块加回来：

```json
"target": {
  "base_url": "http://目标IP:端口",
  "tenant_id": "1",
  "username": "admin",
  "password": "你的密码"
},
"scan": {
  "continue_without_login": false,
  "modules": ["web_basics", "auth", "api_discovery", "swagger_cases", "api_probe",
              "method_auth", "idor", "param_fuzz", "session_security", "storage", "attack_path"]
}
```

其他参数都有合理默认值，说明见第 3 节。想看每个字段的含义用完整的 `config.example.json`。

**第 2 步：先校验配置（不发包）**

```bash
python audit.py --check
```

确认输出的配置摘要无误，重点看「模式 / 账号 / 写入验证 / 模块」四项；再看模块预检里没有意外的「跳过 / 空跑」。

**第 3 步：运行**

```bash
run.bat                 # Windows 双击即可
```

或命令行：

```bash
python audit.py                          # 用 config.json
python audit.py --config other.json      # 指定其他配置
python audit.py --check                  # 只校验不发包
python audit.py --baseline x.json        # 指定趋势基线（默认自动取 history 最新一轮）
python audit.py --no-baseline            # 本轮不做趋势对比
```

结果和报告自动生成在 `reports/` 目录。

每次运行前，上一轮**已跑完**的 `result_*.json` 会自动复制到 `<输出目录>/history/`，并作为本轮
「风险趋势对比」的基线——所以复测不用手工填 `baseline_file`。没跑完的轮次（无 `meta.end`）不归档，
避免断点续跑的半成品被当成基线，比出一堆并不存在的「新增问题」。

同时会把本轮实际发出的每条请求连同响应写成 `<输出目录>/_evidence/requests.jsonl`（逐条报文）
和 `curl.txt`（按路径去重的复现命令），报告里多出「证据留存与复现」一节。凭据与
`token`/`password` 类字段值一律替换为 `<MASKED>`（字段名保留，仍可确认接口确实返回了该字段）；
`"code": 0` 这类数字状态码不会被掩。该目录含真实响应正文，已在 `.gitignore` 中排除，**不要随交付包外发**。

### 1.2 匿名黑盒（只有 IP 端口，没有账号）

`config.minimal.json` 本身就是匿名黑盒模板（占位账号 + 关掉有副作用的项），复制为 `config.json` 后改 `target.base_url` 即可。关键点：

```json
"target": {
  "base_url": "http://your-domain.example.com:8991",
  "username": "__anon_probe__",       // 占位账号，工具据此走匿名态、不发登录请求
  "password": ""                      // 占位账号密码留空即可（见 config.minimal.json）
},
"scan": {
  "continue_without_login": true,     // 登录失败后不退出，继续匿名检查
  "break_after": 30,                  // 提高熔断阈值，避免匿名 401 触发冷却
  "write_mode": false,                // 无快照绝不写入
  "max_workers": 1, "interval": 0.6   // 低并发
}
```

然后同样执行 `--check` 和 `python audit.py`。

**注意**：匿名模式下依赖登录态的模块（IDOR、注入 Fuzz、会话安全、预签名上传越权）会自动跳过或空跑，这不是平台没问题，而是本轮覆盖盲区。要覆盖这些，得走认证灰盒或补 token。

### 1.3 写入验证（write_mode）

默认 `false`，只做可自动清理的探针。设为 `true` 时执行真实写入验证，所有写入逐条记入报告。

**开启前必须满足三项前置条件**（测试负责人提出、开发/运维执行）：

1. 本轮为**独占测试环境**，测试期间会有真实写入与数据污染；
2. 测试前由开发/运维打一份**基线快照**（数据库 + 对象存储桶）；
3. 测试后按报告的变更清单**重建环境**，再做修复验证。

短信一旦发出无法撤回，清单会标注需核查短信成本。详见第 4 节末「写入验证模式」。

### 1.4 可选：exe 版（没装 Python 的机器）

源码版才是主路径——判定逻辑可见可改，可选依赖（schemathesis）也只有 Python 环境能用。exe 只是给**没装 Python 的机器**的降级方案，扫描判定逻辑与源码完全一致：

1. 下载 `audit-tool-v*-win64.zip`（或 GitHub Release 附件）解压；双击 `audit-tool.exe`（或 `run.bat`），首次运行自动进向导，答完生成 `config.json` 并紧接着开跑；
2. 以后再双击沿用这份配置；要重配就删 `config.json` 再双击，或 `audit-tool.exe init`。
3. 如果机器上有 Python，`run.bat` 会**优先走源码**而不是 exe，不用手动区分。

注意：Windows Defender 可能报毒（PyInstaller 单文件通病），加信任即可；nuclei 和 schemathesis 不在 exe 里，需要时按第 3 节自行配置（schemathesis 需 Python 环境）。

---

## 2. 目录结构

```
D:\yudao-audit\
├── audit.py                    启动入口（16 个模块注册 / 熔断冷却 / 断点续跑）
├── config.json                 你的配置（含账号密码，勿外传）
├── config.minimal.json         ★ 最小配置：复制改 base_url 即可跑（推荐起点）
├── config.example.json         带全部字段说明的芋道配置模板
├── config.generic.example.json 非芋道平台模板
├── config.anonymous.example.json 只有 IP 端口时的匿名模板（更完整）
├── run.bat                     Windows 双击启动（优先 Python 源码）
├── README.md
├── core\
│   ├── config.py               配置加载、合并与校验
│   ├── client.py               HTTP 客户端（节流/熔断/登录/token 识别/防守矩阵采集）
│   ├── cases.py                Swagger 用例库读取（下游模块共用）
│   ├── defense.py              ★ 防守验证矩阵（以攻代防：请求结果→防守动作归类）
│   ├── exttools.py             外接引擎适配层（定位/超时/调用，可选外部工具）
│   ├── findings.py             发现项 / CVSS / 报告生成 / 趋势对比
├── modules\
│   ├── base.py                 模块基类（路径归一 / 变更登记）
│   ├── web_basics.py           响应头 / CORS / 敏感路径 / 端口 / 前端密钥
│   ├── auth.py                 注册验证码 / 密码策略 / 登录锁定
│   ├── api_discovery.py        ★ 接口主动发现（前端 JS + 文档路径）
│   ├── swagger_cases.py        ★ Swagger 文档 → 结构化接口用例
│   ├── api_probe.py            接口三态探测 / 匿名取证 / 排序注入 / SSRF
│   ├── method_auth.py          ★ HTTP 方法维度鉴权
│   ├── bypass.py               ★ 绕过对抗矩阵：路径变体（只读 GET）探测鉴权绕过
│   ├── idor.py                 ★ IDOR / 跨租户越权
│   ├── param_fuzz.py           ★ 参数级 Fuzz（注入/XSS/遍历/SSTI）
│   ├── session_security.py     ★ 会话安全（JWT/登出/并发/CSRF）
│   ├── storage.py              MinIO 匿名桶 / 预签名上传 / 写入验证
│   ├── nuclei_scan.py          nuclei 已知 CVE / 暴露面扫描
│   ├── ext_wapiti.py           外接引擎 Wapiti 适配（可选，非默认模块）
│   └── attack_path.py          ★ 真实攻击路径复现（5 项）
├── data\
│   ├── api_paths.default.json  1111 条芋道通用接口清单（兜底，非某环境专属）
│   ├── api_discovered.json     动态发现的合并路径清单（自动生成）
│   ├── api_cases.json          ★ Swagger 生成的接口用例库（自动生成，下游消费）
│   └── review_api_cases.md     ★ 用例表（自动生成，给研发 review 接口覆盖）
├── tests\
│   ├── mock_server.py          本地 mock 芋道平台（含可复现漏洞，仅自测）
│   ├── config.mock.json        基础自测配置
│   ├── config.mock_full.json   ★ 默认 13 模块自测配置
│   ├── run_golden.py           ★ CI/本地共用的 golden 回归统一入口
│   ├── expected_mock_golden.json / expected_generic_golden.json   golden 期望集
│   ├── mock_generic_server.py  本地 mock 非芋道平台
│   ├── config.generic.json     非芋道自测配置
│   └── nuclei_templates/       自测用 nuclei 命中模板
└── reports\                    结果 JSON、报告 MD 与 HTML 可视化报告（自动创建）
```

---

## 3. 配置项说明

配置采用**默认值 + 用户覆盖**的合并方式：只需在 `config.json` 里写要改的字段，其余用内置默认值。所有 `_` 开头的字段都是注释，程序自动忽略。

### target（必改）

| 字段 | 说明 | 默认值 |
|---|---|---|
| `profile` | `yudao`（芋道二创）/ `generic`（任意带 Swagger 的平台） | `yudao` |
| `base_url` | 目标地址，不带尾斜杠 | 无，必填 |
| `tenant_id` | 芋道租户 ID；无多租户时须将 `tenant_header` 置空 | `1` |
| `tenant_header` | 多租户头名，非芋道置空则不发送 | `tenant-id` |
| `username` / `password` | 测试账号；填了 `token` 可都不填 | 无 |
| `token` | 静态 token，填了就**跳过登录接口**（适合 SSO / 特殊签名） | 空 |
| `session_mode` | 会话通道：`auto`（自动）/ `token`（只用 Authorization 头）/ `cookie`（用 CookieJar 维持会话） | `auto` |
| `login_cookie` | Cookie 会话下要认定的会话 Cookie 名，如 `JSESSIONID`；用于判断登录是否真的生效 | 空 |
| `proxy` | 出网代理，如 `http://127.0.0.1:8080`；**填了就一定走代理**，不看系统绕过表 | 空 |
| `proxy_bypass` | 不走代理的 host，逗号分隔，仅按 host 匹配（不支持端口/通配符） | `127.0.0.1,localhost` |
| `login_path` / `login_method` | 登录接口路径与方法 | `/admin-api/system/auth/login` / `POST` |
| `login_format` | 登录体编码：`json` 或 `form` | `json` |
| `login_body` | 登录体模板，支持 `{username}` / `{password}` / `{tenant_id}` 占位符 | 芋道默认体 |
| `login_headers` | 登录接口额外头（如 `X-Client-Id`） | 空 |
| `token_path` | 响应里 token 的点路径，如 `data.accessToken`；留空自动识别常见字段 | 空 |
| `auth_header` / `auth_scheme` | 认证头名与方案；如 `X-Token` + 空 scheme | `Authorization` / `Bearer` |
| `permission_path` | 权限信息接口（统计角色/权限点，兼作 CORS 探测） | `/admin-api/system/auth/get-permission-info` |
| `health_path` | 健康检查接口；留空则只探可达性 | `/admin-api/system/captcha/get` |
| `api_prefix` | 业务接口统一前缀；留空不补前缀 | `/admin-api` |
| `extra_prefixes` | 已带这些前缀的路径不再补 `api_prefix` | `/admin-api`, `/app-api` |

### scan（按需调）

| 字段 | 说明 | 默认值 |
|---|---|---|
| `max_workers` | 并发线程数，校验限制 1–4；实测 10 线程会打挂芋道后端 | `2` |
| `interval` | 全局最小请求间隔（秒），不得低于 0.1 | `0.35` |
| `timeout` | 单请求超时（秒） | `6` |
| `break_after` | 连续失败/5xx 多少次触发熔断（冷却后续跑，不终止整轮） | `5` |
| `continue_without_login` | 登录失败是否继续（**匿名模式必开**；只跑匿名可用模块） | `false` |
| `write_mode` | **写入验证模式**：`false` 只做可自动清理的探针；`true` 解锁真实写入，逐条记入报告 | `false` |
| `batch_size` / `batch_pause` | 接口探测每批条数与批间歇 | `80` / `1.0` |
| `api_list_file` | 接口清单路径；留空则只用 Swagger / JS 发现的接口 | 内置 1111 条 |
| `api_limit` | 限制探测条数，`0` 为全量 | `0` |
| `js_dir` | 前端 JS 目录，用于硬编码密钥扫描；留空跳过 | 空 |
| `probe_prefix` / `probe_mobile_prefix` | 探针账号前缀 / 手机号前缀 | `yaprobe` / `139` |
| `modules` | 要执行的模块列表（见第 4 节，共 16 个） | 默认 13 个（`cross_account` / `schema_fuzz` / `ext_wapiti` 需按需开启） |
| `bruteforce_count` | 登录失败测试次数 | `6` |
| `sort_injection_sample` | 排序注入抽样条数 | `30` |
| `ssrf_paths` | SSRF 探测接口；留空用内置芋道清单 | 空 |
| `ssrf_probe_url` | SSRF 回连地址；默认本机回环，可改为目标网段可达的自建监听地址 | `http://127.0.0.1:18080` |

### 各模块配置段

每段都有 `enabled` 开关，不需要就设 `false`。

| 配置段 | 关键字段 | 说明 |
|---|---|---|
| `discovery` | `swagger_paths` / `max_pages` / `path_prefixes` / `extract_from_js` / `merged_file` | 从 Swagger 与前端 JS 提取接口路径；`timeout` 控制慢服务请求超时；合并结果供 `api_probe` 使用 |
| `swagger_cases` | `doc_paths` / `base_url` / `timeout` / `discover_config` / `swagger_file` / `case_file` / `max_cases` | 读文档生成用例；文档在独立服务时填 `base_url`；拿不到在线文档时用 `swagger_file` 指向本地 JSON；大文档把 `timeout` 调到 20~30 |
| `method_auth` | `sample` / `methods` / `use_cases` / `probe_paths` | 多方法三态探测；`use_cases=true` 时用文档声明的方法集，`probe_paths` 留空则自动挑选 |
| `bypass` | `sample` / `paths` / `variants` | 路径变体绕过（只读 GET）；默认对 `api_probe` 判为受保护（gated）的接口做差分 |
| `idor` | `resource_paths` / `cross_tenant` / `tenant_ids` / `sample_ids` | 双探针账号交叉读取 + 切换租户 ID；`cross_tenant=false` 只测用户维度越权 |
| `param_fuzz` | `sample` / `categories` / `use_cases` / `param_names` / `case_param_limit` | 五类 payload；`use_cases=true` 时用文档真实参数名，`categories` 可只保留关心类别 |
| `session` | `check_jwt` / `check_concurrent` / `check_csrf` / `logout_path` / `csrf_path` | 会话安全开关；登出测试后自动重新登录恢复 token。`csrf_path` 留空=不做 CSRF 判定（见下） |
| `storage` | `enabled` / `minio_url` / `bucket` / `presign_path` / `presign_names` | 对象存储专项；URL 与桶留空时从预签名接口自动识别 |
| `attack_path` | 见下表 | 真实攻击路径复现，5 项可逐项开关 |
| `ext_wapiti` | `exe_path` / `modules` / `level` / `max_scan_time` / `use_auth` | 可选外接引擎（需显式加入 `scan.modules`）；未安装自动跳过并登记未覆盖能力 |

**`attack_path` 配置项**（来源：第三方渗透报告 + pet-server 入侵事件）：

| 字段 | 说明 | 默认值 |
|---|---|---|
| `check_traversal` / `traversal_paths` / `traversal_limit` | 文件接口路径穿越；路径留空用内置模式 | `true` / 空 / `8` |
| `check_weak_password` / `weak_passwords` / `weak_password_limit` | 同族弱口令登录；字典留空用内置；**仅芋道模式执行** | `true` / 空 / `10` |
| `check_rpc` / `rpc_prefixes` / `rpc_limit` | `/rpc-api/` 内部接口匿名暴露探测 | `true` / `/rpc-api/` / `20` |
| `check_sms_bomb` / `sms_paths` / `sms_count` | 短信轰炸；**会真实发短信**，匿名测试建议关闭 | `true` / 空 / `5` |
| `check_user_enum` / `enum_path` / `enum_names` | 用户名枚举；留空自动选合法用户名与 12 位密码 | `true` / 空 / 空 |

**关于 `use_cases`**：`method_auth` 和 `param_fuzz` 默认开启，优先消费 `swagger_cases` 生成的用例库（换平台自动适配真实方法与参数名）；找不到用例库时自动回退到配置里的硬编码值，测试照常完成。

### output（趋势对比与研发建议）

| 字段 | 说明 |
|---|---|
| `dir` / `result_file` / `report_file` | 输出目录与文件名，留空自动生成到 `reports/` |
| `baseline_file` | 填上次 `result_*.json` 路径，报告新增「风险趋势对比」章节；留空跳过 |
| `dev_notes` | 自定义研发建议，格式 `[["标题","正文"],...]` |
| `keep_result` | 是否保留结果 JSON（断点续跑依赖它） |
| `keep_history` | 覆盖结果前先把上一轮归档到 `history/`，供多轮趋势对比，默认 `true` |
| `html_report` | 是否同时生成单文件 HTML 可视化报告，默认 `true`；设为 `false` 关闭 |

### nuclei（可选）

| 字段 | 说明 | 默认值 |
|---|---|---|
| `exe_path` | nuclei.exe 完整路径；找不到则自动跳过 | `D:\nuclei\nuclei.exe` |
| `templates_dir` | 模板目录，多个用英文逗号分隔 | CVE / 暴露面 / 错误配置 / 面板四类 |
| `mode` | `unauth`（无认证基线）/ `auth`（带 token）/ `both` | `unauth` |
| `severity` | 运行的严重度 | `low,medium,high,critical` |
| `concurrency` / `rate_limit` | 模板并发 / 每秒请求数 | `2` / `5` |
| `timeout` / `max_seconds` | 单请求超时 / 整轮扫描上限 | `5` / `1800` |
| `exclude_tags` / `output_dir` | 排除的标签（如 `dos`）/ 输出目录 | 空 / `reports/nuclei` |
| `oast_mode` | 带外交互模板：`off`（默认，加 `-ni`）/ `public`（nuclei 公网服务器）/ `self`（自建） | `off` |
| `interactsh_server` / `interactsh_token` | `self` 模式下的自建 interactsh 地址与鉴权 token | 空 |
| `oast_templates_dir` | 需回连的模板目录（nuclei 官方放在 `templates/_disabled_oast`） | 空 |

**带外交互模板（OAST）**：nuclei 官方把 410 条"必须靠目标回连才能确认"的盲打型模板（CVE 2017–2024、fastjson 等）单独放在 `templates/_disabled_oast`，默认既不在扫描目录里，也会被 `-ni` 剔除。要启用：

```json
"nuclei": {
  "oast_mode": "self",
  "interactsh_server": "https://oast.你的域名",
  "interactsh_token": "",
  "oast_templates_dir": "D:\\nuclei\\templates\\_disabled_oast",
  "max_seconds": 5400
}
```

三点必须知道：① `public` 模式会把目标域名/IP 交给 oast.pro 这类第三方，内网或敏感目标不要用；② 这 410 条每条都要等回调窗口，按默认 `-rl 5` 全量要十几分钟以上，建议先按子目录/`severity` 缩小范围；③ `oast_mode=off` 但配了 `oast_templates_dir` 时，报告会把它登记进「未覆盖能力」——因为"以为测了其实没跑"比没测更危险。

**限速说明**：nuclei 默认 25 并发 / 150 请求每秒，会直接把测试环境打挂。模块强制降到 2/5、加 `-duc` 关闭更新检查，默认还用 `-ni` 禁用 Interactsh 外联。要全量模板扫描，把 `templates_dir` 改成 `D:\nuclei\templates`，耗时相应增加。

**两种模式的区别**：`unauth` 扫匿名可见面（CVE、暴露面板、目录泄露）；`auth` 用当前 token 注入全局 header，覆盖需登录才可见的模板。建议先跑 `unauth` 摸底，需要时再切 `auth`。

### schema_fuzz（可选依赖，仅源码版）

| 字段 | 说明 | 默认值 |
|---|---|---|
| `enabled` | 是否启用 | `true`（但未装依赖会自动跳过） |
| `schema_path` | OpenAPI 文档地址；留空自动复用 `swagger_cases` 找到的地址 | 空 |
| `max_time` / `workers` / `phases` | 时间预算 / 并发 / 阶段 | `120` / `1` / `fuzzing` |
| `checks` | 检查集，留空用默认 | 空 |
| `allow_write_methods` | 是否测 POST/PUT/DELETE/PATCH；**默认只测 GET/HEAD/OPTIONS** | `false` |

这是内置模块中**需要装第三方库的模块**（schemathesis，OpenAPI 属性测试：按 schema 生成合法/违规值，专打 `param_fuzz` 按参数名猜不到的位置）。注意两点：

- **只在源码 + Python 下可用**：exe 版 `sys.executable` 指向 exe 自身，`-m schemathesis` 调不起来。装的时候必须装到**运行 `audit.py` 的同一个 Python 环境**：
  ```bash
  python -m pip install schemathesis
  python audit.py --check     # 那行应变成「已启用 schemathesis x.x.x」
  ```
  没装也不会出错：模块自动跳过并在报告「未覆盖能力」写明原因，其余模块照常跑。
- **安全边界**：schemathesis 会真实发请求，默认 `allow_write_methods=false` 只测安全方法；共享/接近生产的环境务必保持关闭。

> `swagger_cases` 那个读 OpenAPI 文档、自动生成用例的模块**不是**可选依赖——它是纯标准库实现，下载项目即用，别和这里的 `schema_fuzz` 搞混。

### bypass（路径变体绕过，默认启用）

对匿名访问被拒（HTTP 401/403、业务码 401/403，或 `code=-4 / resultCode=NO_LOGIN / 未登录` 等自定义业务错误壳）的受保护接口，用**只读 GET** 构造解析差异变体，识别「鉴权按规范路径匹配、后端路由按变体路径放行」的绕过：

| 字段 | 说明 | 默认值 |
|---|---|---|
| `enabled` | 是否启用 | `true` |
| `paths` | 指定受保护接口路径；留空自动取 `api_probe` 判定为 gated 的接口 → `idor.resource_paths` → `method_auth.probe_paths` → 已发现接口 | 空 |
| `sample` | 最多取几条候选路径做变体测试；`0` 不限 | `6` |
| `variants` | 变体集合：`trailing_slash`（末尾 `/`）、`dot_json`（`.json` 后缀）、`semicolon`（`;.json`）、`double_slash`（`//`）、`dot_segment`（`/./`）、`case`（大小写） | 全部 |

命中条件严格：变体必须返回 2xx **且**是非空 JSON 业务数据（HTML/SPA 回退页、错误壳、业务码 401/403 都不算），产出 `BYP-01`（高危）。自动跳过 `scan.skip_path_regex` 的危险路径与登录/验证码接口；只发 GET，不带请求体与 Cookie。

### ext_wapiti（外接引擎，可选，不默认启用）

成熟 Python 黑盒扫描器 **Wapiti3** 的适配，补齐内置模块偏 API 的页面/表单级攻击面（SQLi / XSS / SSRF / XXE / 开放重定向 / CRLF 等）。**必须在 `scan.modules` 中显式加入 `"ext_wapiti"` 才执行**。

| 字段 | 说明 | 默认值 |
|---|---|---|
| `enabled` | 是否启用 | `true` |
| `exe_path` | wapiti 可执行文件路径；留空从 `PATH` 查找 `wapiti` / `wapiti.exe` | 空 |
| `scope` | 扫描范围（`folder` 只扫目标同目录） | `folder` |
| `level` | Wapiti 攻击级别：`1` 保守 / `2` 更激进 | `1` |
| `modules` | Wapiti 攻击模块子集（逗号分隔），可加 `blindsql,exec,file` 等 | `sql,xss,ssrf,xxe,redirect,crlf` |
| `request_timeout` / `max_scan_time` / `max_attack_time` / `timeout` | 单请求超时 / 扫描上限 / 单模块上限 / 进程硬超时（秒）；0 表示跟随或自动 | `0` / `120` / `15` / `0` |
| `use_auth` | 带上当前登录态（Authorization 头或 Cookie）扫描；凭据只经进程参数传递，不落盘 | `true` |
| `extra_args` | 透传给 wapiti 的额外参数数组 | `[]` |

```bash
# 示例：Python 3.8~3.10 建议装 3.0.4；3.12+ 装最新版（3.11 暂无可用版本时可换用 3.10/3.12）
python -m pip install "wapiti3==3.0.4"
# 然后把 "ext_wapiti" 加进 scan.modules，并将 scan.timeout 等保持合理值
```

行为约定：未安装或执行失败不会让整轮失败，只登记到「本轮未覆盖的能力」；输出 JSON 报告留档到 `<output.dir>/ext_wapiti/`；发现项按类别产出 `WAP-SQL` / `WAP-XSS` 等（等级取该类最高 `level`：4 严重 / 3 高危 / 2 中危 / 1 低危），**只摘录方法/路径/参数/说明**，不转载可能含凭据的 `http_request` / `curl_command`。

---

## 4. 十六个模块分别测什么

共 16 个模块：默认配置启用 13 个，`cross_account`（需两个不同企业账号）、`schema_fuzz`（需装 schemathesis）与 `ext_wapiti`（需装 wapiti3，且要显式加入 `scan.modules`）按需开启。

| 模块 | 测试内容 | 产出发现 |
|---|---|---|
| `web_basics` | 安全响应头、CORS 任意 Origin 反射、Swagger/Actuator 敏感路径、端口暴露、前端密钥 | SEC-01 ～ SEC-04 |
| `auth` | 注册验证码绕过、弱密码注册、登录失败锁定 | AUTH-01 / AUTH-02 |
| `api_discovery` | ★ 从前端 JS 主动提取接口路径，动态扩充接口面 | DISC-01 |
| `swagger_cases` | ★ 读 Swagger/OpenAPI 生成结构化用例：方法、路径、参数、请求体 | SWG-01 |
| `api_probe` | 接口 admin/匿名三态探测、匿名取证、排序字段 SQL 注入、SSRF | API-01 ～ API-04 |
| `method_auth` | ★ 同路径 GET/POST/PUT/DELETE/PATCH 多方法探测，找「GET 拦截但写方法放行」 | AUTH-03 |
| `bypass` | ★ **绕过对抗矩阵**：对匿名被拒的受保护接口做只读 GET 路径变体（`/`、`.json`、`;.json`、`//`、`/./`、大小写）差分，找鉴权与路由解析不一致 | BYP-01 |
| `idor` | ★ 双探针账号交叉读他人资源 + 切换 tenant-id 越权，自动清理账号 | IDOR-01 / IDOR-02 |
| `cross_account` | ★ 两个不同企业账号交叉访问，验证跨企业越权（需配账号 B） | IDOR-01 |
| `param_fuzz` | ★ SQL 注入 / XSS / 命令注入 / 路径遍历 / SSTI，带 baseline 误报抑制 | FUZZ-01 ～ |
| `session_security` | ★ JWT 载荷与算法、HS256 弱密钥离线爆破、exp 校验、Cookie 安全属性、登出后 token/Cookie 失效、并发登录、CSRF（需配 `session.csrf_path`） | SESS-01 ～ SESS-07 |
| `storage` | 桶匿名列举/下载/写入边界、预签名三态越权、扩展名放行、有效期 | STOR-01 ～ STOR-03 |
| `nuclei` | 已知 CVE、暴露面板、技术指纹、错误配置（社区模板） | NUC-01 ～ |
| `attack_path` | ★ 真实攻击路径复现：文件接口路径穿越、同族弱口令登录、RPC 内部接口匿名暴露、短信轰炸、用户名枚举 | AP-01 ～ AP-05 |
| `schema_fuzz` | ★ **可选依赖**：用 schemathesis 按 OpenAPI schema 生成合法/违规值，检查契约违背（5xx、状态码、Content-Type、响应 schema）。违规值不看参数名，能打到 `param_fuzz` 猜不到的位置 | SF-01 ～ |
| `ext_wapiti` | ★ **可选外接引擎**：调用 Wapiti3 补齐页面/表单参数级 SQLi / XSS / SSRF / XXE / 重定向 / CRLF 等攻击面；需显式加入 `scan.modules`，未安装自动跳过 | WAP-SQL / WAP-XSS 等 |

`attack_path` 的检测项来自两份真实材料：第三方渗透测试报告（汉中市物联网消防）和 pet-server 入侵事件排查报告。其中**文件接口路径穿越读 `/etc/passwd`** 和**同族弱口令登录**是攻击者真实打穿的入口，原 11 个模块的 `param_fuzz` 只打 query 参数、`auth` 只测失败锁定，都覆盖不到——这个模块补的就是这两个盲点。配置段 `attack_path.*` 可逐项开关；匿名测试建议关闭 `check_sms_bomb`（会真实发短信）和 `check_weak_password` / `check_user_enum`（需要交互或易触发计数）。

**离线检测器（不占模块位、零请求增量）**：`core/detectors.py` 在原始响应脱敏前做观察，只回传命中的模式名/字段名，绝不把原始正文写盘。产出 `ERR-01`（堆栈/SQL/内网 IP/绝对路径/连接串泄露，含连接串或组合命中升为高危）与 `PII-01`（敏感字段名、身份证/银行卡 Luhn/AWS AKIA；匿名命中为高危，认证态只记信息级并注明需结合数据分级判断），并为 `session_security` 提供 Set-Cookie 属性观察（`SESS-05`）。开关见 `detectors.enabled` / `detectors.error_leak` / `detectors.pii`；`session.jwt_wordlist` 可追加自定义 HS256 弱密钥字典文件（每行一条，只输出字典序号不回显密钥）。关闭证据留证也不影响离线检测。

不想跑某项，从 `modules` 数组里删掉即可。例如只做基础配置和接口探测：

```json
"modules": ["web_basics", "api_probe"]
```

**推荐执行顺序**：`api_discovery`（前端 JS 挖路径）和 `swagger_cases`（文档生成用例）要放在 `api_probe` / `method_auth` / `bypass` / `param_fuzz` 之前——后四者会消费前两者的产出；`bypass` 优先使用 `api_probe` 判定为 gated 的接口；`ext_wapiti` 是独立外接进程，不依赖模块顺序；`session_security` 的登出测试在模块末尾会自动重新登录，因此放在 `storage` / `nuclei` 之前也安全。默认配置已经排好序。

**防守验证矩阵（以攻代防）**：`core/defense.py` 在扫描过程中只做"归类"不发包：把攻击/探测类模块（`auth` / `api_probe` / `method_auth` / `bypass` / `idor` / `cross_account` / `param_fuzz` / `session_security` / `storage` / `attack_path`）经客户端发出的每次请求，按目标返回的防守动作归为 401/403/429/跳转登录/404/参数被拒/放行 2xx/5xx/未送达，并区分**匿名请求**与**登录态探测**；HTTP 200 内以自定义业务错误壳表达未登录/无权限的（如 `code=-4 / resultCode=NO_LOGIN / 未登录`）同样识别为明确拦截，不会误算成放行。它回答的不是"有没有漏洞"，而是"防线有没有反应、反应得对不对"：匿名拦截率才是无凭据攻击者面对的真实强度；「放行」只代表请求到达业务，不等于漏洞；5xx 与未送达（status=0）绝不算防守生效。结果写入 `result.defense_matrix`，并在 Markdown 与 HTML 报告的「防守验证矩阵」章节展示。

**CSRF 为什么默认不判**：判定逻辑是"带 `Origin`、不带 token 的写请求若成功，说明缺 CSRF 防护"。这要求探针打在一个**本来需要鉴权**的写接口上。早期的实现拿 `logout_path` 当探针，而登出接口天然匿名——于是必然得出"无 token 也能调用"，这是个必然误报（芋道基线里的 SESS-04 就是这么来的，已修）。现在要求显式配置 `session.csrf_path`（例如 `/admin-api/system/user/create`），没配就在报告「安全项」里写明未验证。

顺带修掉同一处判据的另一个错：之前只看 HTTP 200 就当成功，而芋道 `POST logout` 返回 `HTTP 200 + {"code":401,"msg":"未登录"}` —— 业务码明明是拒绝。现在统一走 `ok()`（有 `code` 按 `code` 判）。

**方法不对的响应不能当漏洞证据**：GET 打 POST-only 接口、Swagger 写 PUT 的接口按 POST 打，网关会回 405；SPA 站点还会把未知路径兜底成 200 整页 HTML。早期有几处判定只看"响应成功/响应一致"就下结论，已逐处收紧：

| 位置 | 早期误判 | 现在 |
|---|---|---|
| `auth` 登录失败锁定 | POST 登录接口路径/方法不对，稳定返回 404/405 → 报「无失败锁定」低危 | 全部无效响应时记入「本轮未覆盖的能力」并写明状态码 |
| `attack_path` 用户名枚举 | 同上，无效响应的长度差异被当成账号存在差异 → AP-05 | 排除 404/405/方法不支持/HTML 后再比对 |
| `attack_path` RPC 暴露 | 200 整页 HTML（SPA 兜底）只要 body 非空 → AP-03 | HTML 不算返回数据 |
| `api_probe` 排序注入 | 硬编码 GET；业务码/HTTP 500 一律定性 SQL 注入（高危） | 只打声明为 GET 的接口；有 SQL 错误特征才报高危，仅 500 记为 API-04「待人工确认」中危 |
| `api_probe` SSRF | 200 HTML 也算「接口返回成功」 | HTML 视为无效探测 |
| `session_security` 登出 | 「受保护接口」取 Swagger 第一个 GET，若恰是公开接口 → 误报 SESS-03 | 优先取 `api_probe` 中匿名被拒（gated）的接口；`ok()` 之外再排除 HTML |
| `method_auth` 放行判据 | `{"status":405,"title":"Method Not Allowed"}` 这类无 `code` 的错误壳被算成功 → AUTH-03 | 显式排除 404/405 壳与方法不支持文案 |

仍为 GET-only 的探测（属覆盖盲区，不是误报）：`param_fuzz`、`cross_account`、`idor` 与 `attack_path` 路径穿越都只打 GET query 参数；`api_probe` 双态探测只用 GET，POST-only 接口归入「方法不支持」，写接口鉴权由 `method_auth` 抽样补测。遇到只开放 POST/PUT 的平台，这些项会偏漏，需结合文档手工确认。

**请求没发出去、或被鉴权拦在业务逻辑之外，同样不能算「测过」**。一次对公网系统做纯匿名扫描（无账号）时暴露了一批同源问题：`token="auto"` 拿不到登录态会让请求短路成 `status=0`，而下游判定把这当成"响应不成功 → 没漏洞"。已修：

| 位置 | 早期行为 | 现在 |
|---|---|---|
| `api_probe._probe_invalid` | 只认 404/405/501 与 SPA HTML | 再增加 `status=0`（请求未发出）、`code=401`、`未登录` 文案：受保护接口拿回 401 说明一个字节都没进业务代码 |
| `api_probe` SSRF / 排序注入 | 无登录态仍用 `token="auto"`，全部短路后写「未发现 SSRF」「未发现注入」 | 无登录态改用匿名请求；整批都没打进业务逻辑时登记「本轮未覆盖」 |
| `web_basics` CORS | 用 `token="auto"` 打受保护接口，拿不到响应 → 「未发现任意 Origin 反射」 | 改匿名请求（401 响应同样带 CORS 头），并补 `OPTIONS` 预检；全部无响应时登记未覆盖 |
| `web_basics` 端口 | 只看 `connect()` 是否成功 | 先探金丝雀端口（9/12345/54321）；连它都"连得上"说明链路伪造了 TCP 握手（代理/沙箱），直接登记不可判定，不报端口暴露 |
| `attack_path` 路径穿越 | 全部 401 → 报「未发现系统文件特征回显」 | 记录无效探测数，全部无效时登记未覆盖 |
| `attack_path` 被关闭的检查 | `check_weak_password=false` 也照样写「0 个口令未登录成功」 | 只有真正跑了的检查才给结论；关闭的登记为未覆盖 |
| `nuclei` 达到 `max_seconds` | 被 kill 后零命中写成「未命中已知漏洞」 | 登记「模板未跑完」，零命中改为「时间上限内零命中」 |
| `swagger_cases` 日志 | `no_token` 的 `status=0` 覆盖真实状态，日志显示 `HTTP 0` | 保留匿名那次的状态码，并区分「返回 SPA 兜底页，不是文档」 |
| `core/evidence.py` 留证 | 每轮以 `w` 覆盖，断点续跑把上一轮几千条报文抹掉 | 改为「保留已有 + 追加新增」，按 方法+路径+请求体 去重 |
| `output.nature` | 报告头部固定写「授权安全测试（测试环境）」 | 可按目标声明，生产环境不再误标 |

对应新增单测在 `tests/test_judge.py` 的 `[6]`（现 26/26 通过）。

**能力边界**：这 16 个模块（默认启用 13 个，另含外接引擎适配）覆盖了「配置基线 + 认证 + 接口面 + 鉴权 + 路径解析绕过 + 越权 + 注入 + 会话 + 对象存储 + 已知漏洞 + 真实攻击路径复现」，并增加了「防守验证矩阵」用于验证防线拦截是否生效。它仍不替代完整的人工渗透——业务逻辑漏洞（支付金额篡改、审批流绕过）、完整利用链（盲注逐字符提取、二阶注入）、需要 DNS 回调或目标出网可达的盲打场景（OOB 目前只支持 HTTP 回调，且要求目标能回连扫描机，见 9.7）、多步骤有状态流程（加购物车→下单→支付）都不在自动覆盖范围内。

### 写入验证模式（scan.write_mode）

**默认 `false`**：只做可自动清理的探针（注册账号即删、匿名 PUT 探针即删、只签发 URL 不上传文件），不篡改既有业务数据。

**设为 `true` 时**解锁真实写入验证，目前包括：

- `storage` 对已放行的危险扩展名（`.html/.jsp/.php/.svg/.js` 等）**真实上传无害标记文件并回读**，验证「能签发 → 能上传 → 公开可访问」的 getshell 链是否成立；
- 所有真实写入（上传文件、注册账号、发送短信）统一登记到**写入变更清单**，写入结果 JSON 的 `write_changes` 与报告的「写入验证与环境变更」章节，含时间、动作、目标、说明、清理状态。清理状态按 PUT 实际返回标注，不虚报「已落地」。

变更清单是「测试只负责发现问题、环境恢复由开发负责」这条分工的交接凭据——你不承担恢复动作，但要把恢复所需的信息完整交出去。开启前的前置条件见第 1.3 节。

---

## 5. 接口从哪来？换平台怎么办？（重要）

这是最容易误解的一点，单独说明。

### 接口来源分三层，全自动

1. **Swagger 用例库**（`swagger_cases` 模块）——最精准。从目标 `/v3/api-docs` 解析出每条接口的**方法、路径、参数名/类型/必填/示例、请求体字段**，写入 `data/api_cases.json`。`method_auth`（用真实方法集）、`param_fuzz`（用真实参数名）、`api_probe`（补充 path）都会自动读取它。
2. **前端 JS 发现**（`api_discovery` 模块）——抓首页引用的 JS，正则提取接口路径，补充文档里没有的接口。
3. **静态兜底清单**（`data/api_paths.default.json`）——1111 条芋道通用接口。**这不是某个环境专属**，里面没有任何 IP/租户痕迹；仅在文档和前端都拿不到接口时兜底。

**所以：换平台不需要手工重新整理接口清单。** 改完 `config.json` 的 `target` 后正常跑一次，前两个模块会自动从新平台抓取接口并用文档里的真实参数名去测。

### 三种情况怎么处理

| 情况 | 做法 |
|---|---|
| 新平台开着 Swagger（芋道默认 `/v3/api-docs`） | 什么都不用改，`swagger_cases` 自动抓取并生成用例 |
| 新平台路径不同 | 改 `swagger_cases.doc_paths` 指向实际文档路径 |
| 文档在另一个服务/端口 | 填 `swagger_cases.base_url`；Knife4j 的 `/doc.html` 只是 UI，数据接口是 `/v3/api-docs` |
| 生产环境关闭了 Swagger | 浏览器访问文档页 → 另存为 JSON → 填到 `swagger_cases.swagger_file`；或靠 `api_discovery` 从前端 JS 挖接口 |

### 产出的用例库长什么样

`data/api_cases.json` 中每条用例形如：

```json
{
  "method": "GET",
  "path": "/admin-api/system/user/page",
  "summary": "用户分页",
  "params": [
    {"name": "pageNo", "in": "query", "type": "integer", "required": false, "example": 1},
    {"name": "keyword", "in": "query", "type": "string", "required": false, "example": "testprobe"}
  ],
  "body_fields": {"name": "string", "remark": "string", "sort": "integer"},
  "body_example": {"name": "testprobe", "remark": "testprobe", "sort": 1}
}
```

示例值按类型自动生成（分页给 1、手机号给 139 开头、必填项标记 `required`），仅用于探测，不会写入真实业务数据。

同时生成 `data/review_api_cases.md`——一张可读的接口用例表（方法/路径/说明/参数/请求体字段），可以直接交给研发或测试 review 接口覆盖是否完整。

### 两个已知的文档层误报

- **文档有但平台不用**：Swagger 里的接口可能已废弃或未挂载，`api_probe` 会把无效路径单独标注，路径穿越/RPC 这类依赖文档筛接口的模块因此可能空跑。判定依据是业务码与 HTTP 状态双轨，405 表示路由存在。
- **无文档时的降级**：拿不到 Swagger 时 `swagger_cases` 跳过并提示，下游模块回退到配置里的硬编码参数/方法（报告注明来源），测试照常完成，只是精准度下降。

---

## 6. 输出文件与报告结构

| 文件 | 内容 |
|---|---|
| `reports/result_<host>.json` | 全部原始探测数据，支持断点续跑；也可作为下次的 `baseline_file` |
| `reports/安全测试报告_<host>_<日期>.md` | 最终 Markdown 报告，章节见下 |
| `reports/安全测试报告_<host>_<日期>.html` | **单文件离线 HTML 可视化报告**（与 MD 同源，给评审/汇报用） |
| `data/api_cases.json` / `data/review_api_cases.md` | Swagger 生成的用例库与可读用例表 |
| `data/api_discovered.json` | 静态清单 + 动态发现的合并接口路径 |
| `reports/nuclei/` | nuclei 原始输出 |

报告章节（**可选章节不出现时编号自动前移**）：

1. **执行摘要**——等级计数、风险加权分（严重×10 / 高危×7 / 中危×4 / 低危×2）、与基线的新增/修复/仍存在/未复测概览
2. **漏洞详情**——每条含 CVSS v3.1 向量、CWE 编号、OWASP API Top 10 编号、**置信度**（confirmed / likely / tentative）、**证据类型**（oob / reflection / timing / status / error / config）、**受影响接口表**（方法/路径/状态码/说明）、描述、验证过程与证据、危害、修复方案；同规则多接口命中会合并为一条结论并汇总影响面，不再丢掉后续命中
3. **已验证安全项（正向结论）**——通过了的检查项，按编号去重
4. **防守验证矩阵（以攻代防）**——攻击/探测类请求按防守动作归类：明确拦截（401/403/429/跳转登录）、放行 2xx、5xx、未送达；区分匿名与登录态，给出匿名拦截率与逐模块明细；口径写明「放行 ≠ 漏洞、未送达 ≠ 防守生效」
5. **绕过对抗矩阵（解析差异）**——受保护接口 × 路径变体的差分表：哪些变体仍被拒、哪些命中绕过（`BYP-01` 详情同时进入漏洞详情）
6. **对研发有帮助的信息**——来自 `output.dev_notes`；另有「本轮未覆盖的能力」「证据留存与复现」「带外回调通道（OOB）」等章节按条件出现
7. **风险趋势对比**——配置了 `baseline_file` 才出现；本轮未实际执行的模块，其历史发现单列「未复测」，**不会误判为已修复**
8. **写入验证与环境变更**——模式状态 + 逐条变更表（时间/模块/动作/目标/说明/清理状态）
9. **测试环境恢复说明**——探针清理情况 + 给开发的重建提示

### HTML 可视化报告（汇报/评审用）

每轮扫描在生成 Markdown 报告的同时，自动产出**同名 `.html`**。CSS、JS、SVG 图表全部内联，**断网双击即可打开**，也支持浏览器「打印 / 导出 PDF」，无需任何外部服务或 CDN。内容包含：

- **总览 KPI**：测试耗时、累计请求、覆盖接口数、执行用例数、发现数、风险加权分、测试轮次、参与模块；
- **启动前预检 vs 实际执行**：与 `python audit.py --check` 同源的静态预检表格，逐模块对照「预检状态/依据」与「实际发包数/耗时」，标出符合预期与偏差（偏差常见于运行时熔断、链路失败或文档缺失；断点续跑时已完成模块不重复发包，不计为偏差）；
- **可视化图表**：风险等级环形图、模块请求分布、HTTP 状态码分布、七态判定分布、响应耗时（平均/P50/P95）与 HTTP 方法构成、多轮风险趋势折线（基于 `history/` 归档自动累计）；
- **可筛选接口清单**：按 方法+路径 去重，展示所属模块、请求次数、主状态码、平均/最大耗时，支持关键词搜索与模块/状态码筛选；
- **防线视角**：「防守验证矩阵」卡片展示攻击/探测请求的防守动作分布、匿名拦截率与逐模块明细；「绕过对抗矩阵」卡片展示受保护接口 × 路径变体的测试次数与命中绕过数；
- **下钻明细**：发现项卡片（含 CVSS/CWE、置信度、证据类型、受影响接口表可折叠查看、证据、修复方案）、已验证安全项、未覆盖能力、模块执行明细、证据留存与环境恢复。

所有数字均从本轮真实结果与脱敏留证实算，页面上显式标注计数口径（**路径数、用例数、请求数不同量纲，不可相减**；`status=0` 未送达不计为安全）。「本轮未覆盖的能力」在 HTML 中同样醒目呈现，不因视觉美化而隐藏覆盖盲区。不需要时可设 `output.html_report = false` 关闭。

**断点续跑**：重跑时自动加载已有 `result_*.json`，已完成的模块与接口跳过。想从头跑，删掉该文件即可。

---

## 7. 安全边界（重要）

工具默认遵循以下红线：

- **默认低并发**：2 线程 + 0.35s 全局间隔 + 6s 超时 + 连续失败熔断，校验强制 `max_workers` 在 1–4、`interval` 不低于 0.1s。实测 10 并发会把芋道后端打到 502。
- **熔断不终止整轮**：触发后只冷却当前模块，后续模块继续执行，事件记入 `meta.circuit_events`。
- **默认不改既有数据**：只做读取与探测，不删除、不修改业务数据（开 `write_mode=true` 后此条失效，须按第 1.3 节准备快照）。
- **探针账号自动清理**：注册测试账号在模块结束时删除并复核；对象存储专项默认**只签发 URL，不实际上传文件**（`write_mode=true` 时例外）。
- **启动前健康检查**：后端不可用直接退出，不继续加压。

使用前仍需确认：

1. 目标是**你被授权测试的环境**（测试/预发），不要在未授权系统上运行；
2. 测试期间避开业务高峰，必要时先跟运维打招呼；
3. `config.json` 含明文密码，**不要外传或提交到公开仓库**；
4. 自动化发现只是线索，**每条告警都要人工复测确认**——尤其 CORS、匿名接口、SSRF 与 Fuzz 回显。

---

## 8. 适配其他芋道二创平台

不同平台的差异主要在三处，按需调整：

1. **接口路径改过**：修改 `target` 段的 `login_path` / `permission_path` / `health_path` / `api_prefix`，以及登录体/token 字段。
2. **接口面不同**：把手头该平台的接口清单做成 JSON 数组或每行一条的 txt，改 `scan.api_list_file` 指过去。没有清单时先用内置的 1111 条跑一遍摸底，或直接靠 Swagger/JS 自动发现。
3. **对象存储不是 MinIO**：把 `storage.enabled` 设为 `false`，或按实际修改 `presign_path`、`minio_url`、`bucket`。

如果平台前端 JS 已下载到本地，设置 `scan.js_dir` 为其目录，会额外做硬编码密钥扫描。

如果目标根本不是芋道（自研 Spring / FastAPI / NestJS 等），不要按本节硬改，直接用 `profile=generic`，见第 9 节。

---

## 9. 非芋道平台（generic 模式）：只要有 Swagger 就能查

项目原本的登录体、token 字段、`/admin-api` 前缀、静态接口清单都是芋道形态，直接拿去打非芋道系统会失败（登录不成功、路径全 404）。v2.1 起增加 `profile=generic`，把这些全部改为配置驱动。

### 9.1 可以正常检查什么

只要目标能访问到 Swagger/OpenAPI JSON，以下能力与芋道模式一致：

| 能力 | 说明 |
|---|---|
| 接口用例自动生成 | 解析 OpenAPI v3 / Swagger v2，含 `$ref`、`allOf`、路径参数、请求体字段与类型 |
| 接口三态探测 | 登录态 / 匿名态对比，找未授权访问；自动排除 SPA 兜底 HTML 误判 |
| 方法维度鉴权 | 用文档声明的真实方法测 GET/POST/PUT/DELETE，找「GET 拦、写方法放」 |
| 参数 Fuzz | 用文档里的真实参数名测 SQLi / XSS / 命令注入 / 遍历 / SSTI |
| 排序注入 | 从文档挑 `sortBy/orderBy` 参数，看是否拼 SQL |
| SSRF | 从文档挑请求体含 `url/path/callback` 的接口 |
| 会话安全 | JWT 载荷、登出失效、并发登录、CSRF（受保护接口自动从文档选） |
| 配置基线 | 安全响应头、CORS、Swagger/Actuator 暴露、端口 |
| 真实攻击路径 | 路径穿越、RPC 暴露、短信轰炸、用户名枚举可用；弱口令仅芋道模式 |
| nuclei | 与 profile 无关，照常可用 |

### 9.2 不能自动做、需要人工补的

| 项 | 原因 |
|---|---|
| IDOR / 跨租户 | 依赖芋道注册与用户管理接口；generic 默认跳过。需要时手工提供两个低权限 token 再扩展 |
| 注册验证码 / 弱密码 | 注册路径与字段各平台差异太大，贸然注册会产生垃圾账号；默认跳过 |
| 对象存储专项 | 预签名接口路径不通用；配置 `storage.minio_url` 后才启用 |
| 验证码 / 短信 / 支付等业务逻辑 | 与具体业务相关，框架不猜规则 |

### 9.3 四种登录适配方式（按推荐顺序）

1. **改登录参数**（最常用）：`login_path` + `login_format`（json/form）+ `login_body`（支持 `{username}`/`{password}` 占位）+ `token_path`（token 在响应里的点路径）。
2. **Cookie 会话**（传统站点 / 老系统）：`session_mode: "cookie"` + `login_cookie: "JSESSIONID"`。登录通常返回 `302 + Set-Cookie`、响应体里**没有** token，这种站点用 `token` 是接不上的。配好之后由标准库 `CookieJar` 自动维持会话，程序会额外判断会话 Cookie 是否真的下发、是否在登出后失效。
3. **直接给 token**：`target.token` 填已有令牌（浏览器里复制），程序完全跳过登录接口。适合短信验证码登录、SSO、特殊签名。
4. **自定义认证头**：`auth_header` / `auth_scheme`，例如 `X-Token` + 空 scheme。

token 字段不确定时，`token_path` 留空即可，程序会依次尝试 `data.accessToken`、`accessToken`、`data.token`、`token`、`access_token`、`result.token` 等常见位置。

Cookie 模式有两个容易踩的点，框架已经处理：

- **匿名探测必须不带 Cookie**：`token=None` 只能表达"不发 Authorization"，CookieJar 仍会自动附上会话，结果是所有受保护接口都被判成"匿名可访问"。这里走独立的无 Cookie 通道。
- **被 302 到登录页不算成功**：Cookie 站点的"拒绝"形态是跳到登录页并返回 200 HTML，只看状态码会当成通过。判定里增加了登录页特征（密码输入框）识别。

### 9.4 已实测验证

项目自带一个**非芋道** mock（FastAPI 风格、`/openapi.json`、token 在根节点、无 tenant 头、前缀 `/api`）：

```bash
python tests/mock_generic_server.py                                   # 终端 1
python audit.py --config tests/config.generic.json                    # 终端 2
```

实测结果：169 次请求，命中全部植入问题——匿名导出接口（越权）、`sortBy` SQL 错误回显、`url` 参数 SSRF，且未把 SPA 兜底 HTML 误报为接口。报告：`reports/报告_generic_mock.md`。

同一份 mock 也支持 Cookie 会话（登录时下发 `SESSIONID`，`/api/auth/logout` 会真的让它失效），用于覆盖 generic + Cookie 这条组合：

```bash
python audit.py --config tests/config.generic.session_cookie.json
```

实测两边一致：`已鉴权拦截=4 / 方法不支持=1 / 匿名可访问=1`，登出后 `旧Cookie: 已失效`、`旧token: 仍有效`（该 mock 的 token 是无状态字符串，登出只清会话 Cookie，属预期行为）。

### 9.5 已知限制

- 文档必须能拿到（在线或本地导出 JSON）；完全没有文档时只能靠前端 JS 挖路径，参数名准确度下降。
- 响应语义做了双兼容：有 `code` 字段按 `code` 判，无 `code` 按 HTTP 状态判；纯文本/二进制接口的判定精度低于 JSON 接口。
- 需要证书绑定的站点（如双向 TLS）还接不了，`proxy` 只做普通正向代理，不代理解 TLS。

### 9.6 出网代理

内网扫内网、外网经代理出境这类需求，在 `target` 里配：

```json
"proxy": "http://127.0.0.1:8080",
"proxy_bypass": "192.0.2.0,127.0.0.1"
```

两个必须知道的行为：

1. **填了 `proxy` 就一定走代理**，不看操作系统的代理绕过表。标准库 `urllib` 会读系统绕过设置，而 Windows 默认带 `<local>`，导致 `127.0.0.1` / `localhost` 永远直连——扫描器最常打的就是本地靶场，等于代理默认不生效。这里改成"只认配置里的 `proxy_bypass`"。
2. **`proxy_bypass` 只按 host 精确/后缀匹配**，写 `192.0.2.` 或 `192.0.2.1:8080` 都不生效，写 `example.com` 会同时匹配 `a.example.com`。

自测用自带的 20 行正向代理即可（只支持 http，https 需要 mitmproxy）：

```bash
python tests/mock_proxy.py                                           # 终端 1，默认听 18101，打印每一次转发
python audit.py --config tests/config.proxy.json                     # 终端 2（bypass 为空，全部走代理）
python audit.py --config tests/config.proxy_bypass.json              # 对照：目标在 bypass 里，应一次都不转发
```

验证标准：代理进程 stdout 里 `PROXY <METHOD> <URL>` 的行数应与请求数同量级；把目标 host 写进 `proxy_bypass` 后该行数不再增长，且报告里的发现项、判定分布完全不变（代理对结果透明）。

### 9.7 带外回调（OOB）

盲打型漏洞（SSRF、盲 XXE、盲命令执行、反序列化）在响应里什么都不回显。没有带外通道时，只能凭"接口返回 200 就怀疑 SSRF"这类间接信号下结论，报告里只能写"需人工确认"。

开了 OOB 之后，每个探测点注入一个**唯一地址**（`http://<扫描机>:<端口>/oob/<token>`）。目标如果真的发起了请求，就会打到我们的监听器上，带着一个只可能由本次探测产生的 token——这条命中就是目标侧主动出网的直接证据，不用再解释。

```json
"oob": {
  "enabled": true,
  "port": 18110,
  "public_host": "",     // 留空按"到目标的出口 IP"自动推断
  "wait": 3
}
```

效果差别很直接（generic mock 实测）：

| | 未启用 OOB | 启用 OOB |
|---|---|---|
| SSRF 结论 | 高危「存在 SSRF 嫌疑」 | **严重「可带外回连（SSRF 已确认）」** |
| 证据 | 接口返回 200 | 回连时间、来源 IP、UA、请求路径 |

没开 OOB 时也补了一条判据：响应体回显 `urlopen error` / `connection refused` / `timed out` / `dial tcp` 这类出网错误，说明服务端**确实拿着我们给的地址去发起了请求**，只是回不来。早先只看"接口是否返回成功"（`ok()`），而这类响应带 `error` 字段会被判成失败，真正的 SSRF 反而漏掉——现在会按「中危・嫌疑」报出，证据里带错误原文与耗时。

还有两处会让 SSRF 探测**静默失效**，已一并修掉：

- **方法跟随文档声明**：探测原先一律用 POST，Swagger 里声明 PUT 的接口（例如实测的 `thirdParty/info/update`）会被网关直接 405——探测等于没做，却会被后面的判定当成"未发现 SSRF"。现在按 `swagger_cases` 里声明的方法发包，GET/HEAD/DELETE 类走 query。
- **404/405 不再当安全**：这两类状态码说明请求根本没打到接口。所有探测点都无效时，不再写「S-08 SSRF 安全」，而是登记进报告「本轮未覆盖的能力」并写明原因与状态码。实测中曾有 8 条 URL 接口全部返回 405，交付报告已相应补上「SSRF 维度未覆盖」的说明。

六个必须知道的边界：

1. **只做 HTTP 回调，不做 DNS**。DNS 回调需要自己维护权威 DNS 或接 interactsh 这类外部服务，本项目不引外部依赖。只放行 DNS 不放行 HTTP 的目标会漏。
2. **要求目标能访问到扫描机**。同网段/同内网可用；目标在公网、扫描机在 NAT 后面时收不到回调。这时脚本会正常结束，命中为空——**空命中不代表没有漏洞**，只代表"未观察到"。报告里也是这么写的。
3. 端口被占会自动退到随机端口（Windows 下不启用 `SO_REUSEADDR`，否则两个进程绑同一端口会让回调随机分给其中一个，极难排查）；再绑不上就整轮关闭并在摘要里说明。
4. 默认关闭。扫描器不该在没人要求时自己监听端口，需要显式 `oob.enabled = true`。
5. `wait` 是每个探测点等待的秒数。太短会漏慢网命中，太长会拖慢整轮；SSRF 探测里是"一轮探测共等一次"，不是每条接口等一次。
6. 回连记录落在 `_evidence/oob_hits.jsonl`，和原始报文放一起，便于交叉核对。

自测（generic mock 的 `/api/files/fetch` 会真的去请求传入的 URL，就是当"有 SSRF 的服务端"用）：

```bash
python tests/mock_generic_server.py 18081        # 终端 1
python audit.py --config tests/config.oob.json   # 终端 2，输出目录 tests/out_oob4
```

预期：控制台出现 `SSRF 已确认：1 个探测点收到带外回调`，`_evidence/oob_hits.jsonl` 里有一条带 token 的回连记录，报告里该项等级为「严重」。

---

## 10. 框架自测（可选）

项目自带一个本地 mock 芋道平台，刻意植入了多处漏洞，用于验证默认 13 个模块能否正确检测，不碰任何真实目标：

```bash
# 终端 1：启动 mock 服务
python tests/mock_server.py

# 终端 2：全模块自测
python audit.py --config tests/config.mock_full.json
```

预期结果：约 239 次请求，生成 21 项发现（含离线检测器与会话检测新增的 4 项，以及路径变体绕过 BYP-01），覆盖默认 13 个内置模块：

- `api_discovery` 从前端 JS 发现 8 条路径
- `swagger_cases` 从 OpenAPI v3 文档解析出 5 条用例（含方法/参数/请求体 `$ref`）
- `method_auth` 用文档声明的方法集，检出 5 处写方法匿名放行
- `bypass` 对匿名被拒的 `/admin-api/system/user/get` 做 6 种路径变体差分，检出 `.json` 后缀绕过鉴权（BYP-01，高危）；其余变体仍被拒
- `param_fuzz` 用文档真实参数名，检出 SQL 注入特征回显
- `idor` 检出低权限账号可越权读他人资源
- `session_security` 检出 JWT 敏感字段（SESS-02）、登出后旧凭据仍有效（SESS-03）、Cookie 属性缺失（SESS-05）、JWT HS256 弱密钥（SESS-06）；CSRF 需配置 `session.csrf_path` 才会判定
- 离线检测器零请求增量检出详细 SQL 报错（ERR-01）与认证态身份证字段回显（PII-01，信息级）
- `storage` 检出匿名桶与危险扩展名放行
- `attack_path` 检出植入的弱口令、短信轰炸等路径
- `nuclei` 该 mock 上零命中，记为安全项 S-11

> 请求数会随 `data/api_cases.json` 用例库归属、mock 端是否有 Cookie 等细节小幅浮动（±几次）；发现项 ID 集合才是稳定基线。

**CI golden 回归**：`.github/workflows/ci.yml` 的 `golden` job 与本地复用同一个统一入口 `tests/run_golden.py`——它自动清理 golden 产物、启动 mock 芋道与 generic 靶场、以 `--fresh --no-baseline` 全量执行，再用 `tests/compare_expect.py` 比对 `tests/expected_mock_golden.json` / `tests/expected_generic_golden.json`（发现 ID 集合、等级分布、请求数区间、覆盖接口数、置信度字段、受影响接口条目数必须全部一致）。本地复现（可连续执行多次，每次都是真实全量执行，不会读旧结果）：

```bash
python tests/run_golden.py --profile all
# 只跑单分支：--profile mock 或 --profile generic
```

需要单独手工验证断点续跑时，对同一输出目录连续执行两次 `python audit.py --config tests/config.mock_golden.json --no-baseline`；加 `--fresh` 可随时强制清掉旧结果与留证、全量重跑。

同时会生成 `data/api_cases.json`（用例库）和 `data/review_api_cases.md`（用例表）。报告输出到 `reports/mock_full/`。

还可以验证「无文档降级」：把 `swagger_cases.doc_paths` 改成不存在的路径再跑，会看到 `param_fuzz` / `method_auth` 自动回退到配置硬编码参数，测试照常完成。

也可只跑基础 5 模块：`python audit.py --config tests/config.mock.json`（报告输出到 `reports/mock_test/`）。

自测用的 nuclei 命中模板放在 `tests/nuclei_templates/`，只匹配 mock 首页特征，不会扫真实目标。

---

## 11. 常见问题

**Q：这个工具和 nuclei / AWVS 有什么区别？**
定位不同。nuclei 是已知 CVE 与暴露面的通用扫描器，给个 URL 就能跑；AWVS 是商业 Web 扫描器。本工具是**授权环境下的灰盒 API 审计 / 回归测试套件**，需要先配置目标与登录，重点在越权、注入、会话这类需要登录态和接口语义才能发现的问题。两者互补：实测中 nuclei 零命中，但其他模块查出多项问题。

**Q：登录失败，提示账号或密码不正确？**
确认 `tenant_id` 是否正确（芋道多租户下选错租户会登录失败），以及账号是否需要图形验证码。本工具不处理图形验证码。若只有 IP 端口，改用第 1.2 节的匿名模式。

**Q：只有 IP 和端口，没有账号密码，能测出东西吗？**
能，但覆盖有限。匿名可用：弱口令、RPC 内部接口匿名暴露、路径穿越、短信轰炸、用户名枚举、安全响应头/CORS、端口暴露、nuclei 未授权基线、前端 JS 挖接口。失效的是：跨账号/跨租户越权、受保护接口的注入 Fuzz、JWT/登出/CSRF 会话检查、预签名上传越权。用法见第 1.2 节。

**Q：跑到一半后端 502 了？**
工具会熔断暂停当前批次，冷却后继续后续模块；断点结果保留，重跑时已完成接口跳过。下次把 `max_workers` 降到 1、`interval` 提到 0.6。排查看结果 JSON 里每条探测的 `admin_err` / `anon_err` 与 `meta.circuit_events`。

**Q：浏览器能打开 `/doc.html`，但报告说"未获取到 Swagger 文档"？**
三个常见原因：① 浏览器里的文档和 `target.base_url` **不是同一台服务**，工具只扫配置里那个地址；② Knife4j 的 UI 在 `/doc.html`，真正的数据接口是 `/v3/api-docs`（或 `/v3/api-docs/swagger-config` 里列的分组地址），把 UI 路径写进 `doc_paths` 没用；③ 大文档首次生成超过默认超时。解决：把文档地址填到 `swagger_cases.base_url`，`doc_paths` 写真实数据接口，`swagger_cases.timeout` 调到 20~30。大文档场景可调大 `swagger_cases.timeout`；若文档会关闭，把在线返回的 JSON 存本地并填 `swagger_cases.swagger_file`。

**Q：Swagger 里有这个接口，但平台实际没在用，会不会误报？**
有可能。这类接口在 `api_probe` 里会单独标注为无效路径，通常不产生发现；405 表示路由存在但方法不允许，不等于漏洞。依赖文档筛接口的模块（路径穿越、RPC）在无文档或文档失实时会空跑——这是覆盖盲区，不代表平台没问题。

**Q：报告里的漏洞准确吗？**
自动化检测会有误报，尤其 CORS、匿名接口、SSRF 和 Fuzz 回显。报告末尾已注明需人工复测确认后才纳入漏洞管理流程。实测中曾把「租户列表敏感字段全为 null」判为高危，复核后降级——这类判断以人工复核为准。

**Q：nuclei 扫描很久没输出 / 零命中说明安全吗？**
模块已加 `-duc` 禁用自动更新，正常数分钟内完成；全量模板耗时会增加，可调大 `max_seconds`。零命中**不说明安全**——nuclei 只覆盖社区已知 CVE、暴露面板和配置错误，测不到越权、验证码、业务逻辑这类问题。

**Q：能在 Linux / macOS 上跑吗？**
可以，把 `run.bat` 换成 `python3 audit.py`。nuclei 需换对应平台二进制并修改 `nuclei.exe_path`。

**Q：IDOR 模块会真实创建账号吗？会污染数据吗？**
会临时注册 2 个低权限探针账号用于交叉越权验证，全程只读、不修改业务数据，结束时删除并写入报告的「环境恢复说明」。目标关闭公开注册时自动跳过。

**Q：method_auth 和 param_fuzz 会不会把数据改坏？**
不会。`method_auth` 的写方法只发指向不存在 ID（999999999）的空探针 body，看鉴权是否放行；`param_fuzz` 只发 GET，payload 是探测特征，不做堆叠注入、不写文件。

**Q：session_security 把 token 登出了，后面的模块怎么办？**
模块在登出测试结束后自动重新登录并刷新 token，`storage`、`nuclei` 等后续模块不受影响。

**Q：Fuzz 报的注入可信吗？**
报告明确标注「payload 扫描存在误报，必须人工复测」。模块用 baseline 对比抑制误报，但 SQL 错误回显、XSS 原样回显这类仍需手工确认。

**Q：想比较两次测试结果（修复了哪些）怎么办？**
把上次 `result_<host>.json` 路径填到 `output.baseline_file`，本次报告新增「风险趋势对比」章节，按发现项 ID 标注新增/已修复/仍存在，并给出加权风险分变化。

**Q：换了个平台，接口清单要不要重新弄？**
不用手工弄。改完 `target` 后正常跑，`api_discovery` 从前端 JS 挖路径、`swagger_cases` 从文档生成用例，两者自动合并；`method_auth` / `param_fuzz` 自动用新平台文档里的真实方法和参数名。详见第 5 节。

**Q：平台不是芋道，但有 Swagger，能查吗？**
能，用 `profile=generic`（模板 `config.generic.example.json`，见第 9 节）。可自动查：文档用例、三态越权、方法鉴权、参数注入、排序注入、SSRF、会话安全、配置基线、nuclei。不能自动查：IDOR（需两个低权限账号）、注册验证码、对象存储（需知道地址）。

**Q：generic 模式和芋道模式有什么本质区别？**
三点：① 认证（登录体/token 字段/认证头）全部可配；② 路径前缀可为空，不再强行补 `/admin-api`；③ 响应判定双兼容（有 `code` 按 code，无 `code` 按 HTTP 状态），并排除 SPA 兜底 HTML，避免「任何路径都返回 200 首页」误判。

**Q：想放开并发或真实写入，工具能做到哪一步？**
高并发只解锁竞态类（TOCTOU：库存超卖、优惠券复用等），不会让已有漏洞变多，且风险是把测试环境打挂——建议只对竞态专项开短时脉冲。写入解锁危害闭环验证（真改他人资料、真上传 jsp、真篡改金额），但工具性质从「审计回归」变成「攻击验证」，必须走第 1.3 节的快照与清单流程。即便都放开，业务逻辑漏洞和状态化利用链仍做不到。

**Q：`api_discovery.py` 里是不是写死了某个环境的接口？**
没有。路径模式与文档路径都来自配置 `discovery.path_prefixes` / `discovery.swagger_paths`；generic 模式退化到「/一级/二级」的通用提取并过滤静态资源目录。真正存接口数据的是 `data/api_paths.default.json`（1111 条芋道通用兜底清单，无 IP/租户痕迹），generic 模式建议把 `scan.api_list_file` 置空，完全依赖 Swagger/JS 发现。
