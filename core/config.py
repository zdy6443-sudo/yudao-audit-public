# -*- coding: utf-8 -*-
"""配置加载、合并与校验。零第三方依赖。"""
import json, os, sys

# ── 路径双模式（源码 / PyInstaller onefile）────────────────────────────
# 源码模式：__file__ 在仓库里，ROOT = 仓库根。
# onefile 模式：__file__ 在临时解压目录 _MEIPASS，退出即删——配置、报告、
#   留证若写到这里会全部丢失。所以冻结时 ROOT 取 exe 所在目录（用户可写、
#   看得见），内置只读数据（data/*.json）则打包进 _MEIPASS 用 resource_path 读。
def _is_frozen():
    return bool(getattr(sys, "frozen", False))


def _detect_root():
    if _is_frozen():
        # exe 所在目录：用户放置 config.json、查看 reports/ 的地方
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


ROOT = _detect_root()          # 用户工作目录（可写）：config/reports/data 写入
BUNDLE = getattr(sys, "_MEIPASS", ROOT)  # 内置只读资源目录（onefile 解压根）


def resource_path(rel):
    """取内置只读资源（打包进去的 data 清单）。源码模式等同 os.path.join(ROOT, rel)。"""
    p = os.path.join(BUNDLE, rel)
    if os.path.exists(p):
        return p
    return os.path.join(ROOT, rel)

DEFAULTS = {
    "target": {
        # profile=yudao：芋道二创平台（默认，保持原有行为）
        # profile=generic：任意有 Swagger/OpenAPI 的平台（Spring 非芋道 / FastAPI / NestJS / Django 等）
        "profile": "yudao",
        "base_url": "",
        "tenant_id": "1",
        "tenant_header": "tenant-id",      # 留空则不发送租户头（非多租户系统）
        "username": "",
        "password": "",
        # 静态 token：填了就不走登录接口（适合 Cookie/特殊签名/已有 token 的场景）
        "token": "",
        "login_path": "/admin-api/system/auth/login",
        "login_method": "POST",
        "login_format": "json",            # json | form
        "login_body": {},                  # 留空用芋道默认体；可用 {username}/{password}/{tenant_id}
        "login_headers": {},               # 登录接口额外头（如 X-Client-Id）
        # 登录前对密码做的摘要（前端先摘要再提交时必填）：md5 / md5_upper / sha256 / base64
        "password_hash": "",
        "token_path": "",                  # 留空自动尝试常见路径；可写 data.accessToken / access_token
        "auth_header": "Authorization",
        "auth_scheme": "Bearer",           # 留空则直接放 token 原值（如 X-Token: xxx）
        # 会话通道：token=只发 Authorization 头（老行为）；cookie=只维护 Cookie；
        # auto=两者都维护（服务端下发 Set-Cookie 就带上，最接近浏览器）。默认 auto。
        "session_mode": "auto",
        # cookie 会话下判定"登录成功"用的 Cookie 名（如 JSESSIONID / SESSION）。
        # 留空则自动：登录接口 2xx 且 Cookie jar 非空即视为登录成功。
        "login_cookie": "",
        # 出网代理：http://127.0.0.1:8080，支持 http://user:pass@host:port。
        # urllib 只支持 http/https 代理，socks 需要第三方库，这里明确不支持。
        "proxy": "",
        "proxy_bypass": "127.0.0.1,localhost",   # 逗号分隔，不走代理的 host
        "permission_path": "/admin-api/system/auth/get-permission-info",
        "health_path": "/admin-api/system/captcha/get",   # 留空则跳过健康检查
        "api_prefix": "/admin-api",        # 留空表示不给路径加前缀
        "extra_prefixes": ["/admin-api", "/app-api"],     # 已带这些前缀就不再补
    },
    "scan": {
        "max_workers": 2,
        "interval": 0.35,
        "timeout": 6,
        "break_after": 5,
        # 写入验证模式：默认 false（只做可控探针 + 完整变更清单）；
        # true 时解锁真实写入验证（预签名危险扩展名真实上传并回读等），所有写入仍逐条记录。
        "write_mode": False,
        "batch_size": 80,
        "batch_pause": 1.0,
        "continue_without_login": False,   # 登录失败时是否继续（仅匿名检查有效）
        "api_list_file": "data/api_paths.default.json",   # 留空则只用 Swagger/JS 发现的接口
        "api_limit": 0,
        "js_dir": "",
        "probe_prefix": "yaprobe",
        "probe_mobile_prefix": "139",
        "modules": ["web_basics", "auth", "api_discovery", "swagger_cases", "api_probe",
                    "method_auth", "bypass", "idor", "param_fuzz", "session_security", "storage",
                    "nuclei", "attack_path"],
        "bruteforce_count": 6,
        "sort_injection_sample": 30,
        "ssrf_paths": [],
        "ssrf_probe_url": "http://127.0.0.1:18080",
        # 全量探测前先排除"看一眼就可能产生副作用"的路径（GET 也可能触发删除/退款/重启）。
        # 置空则不过滤；芋道路径命名规范下默认值基本不会误伤读接口。
        "skip_path_regex": r"/(delete|del|remove|drop|clear|reset|logout|refund|pay|"
                           r"reboot|restart|shutdown|kill|bind|unbind|upgrade)(/|$|\?)",
    },
    # 基线差分判定：判定逻辑不再硬编码平台文案，而是从目标自身学习"拒绝长什么样"
    "baseline": {
        "enabled": True,
        "file": "data/baseline.json",   # 推导出的基线落盘位置，复测可复用
        # gate 基线推导门槛：至少出现这么多次、且在样本中占比不低于 min_ratio，
        # 才认定它是系统性的拒绝响应而不是偶发业务错误
        "min_cluster": 3,
        "min_ratio": 0.05,
        # 以下四组留空(null)表示用内置常见集合；写成 [] 表示关闭该类规则，
        # 完全交给基线判定（换平台时优先走这条路：不改代码，只改配置）
        "method_patterns": None,   # 方法不支持类文案
        "gate_patterns": None,     # 未登录/未授权类文案
        "gate_codes": None,        # 拒绝业务码（如 -4）——默认空，由基线负责
        "success_codes": None,     # 成功业务码
    },
    "discovery": {
        "enabled": True,
        "timeout": 10,                  # 大文档/慢服务的发现请求超时
        "crawl_depth": 1,
        "max_pages": 12,
        "js_dir": "",
        "path_prefixes": ["/admin-api", "/app-api", "/api", "/v1", "/v2", "/rest"],
        "swagger_paths": ["/v3/api-docs", "/v2/api-docs", "/openapi.json", "/swagger.json",
                          "/api-docs", "/api/openapi.json", "/swagger/v1/swagger.json", "/doc.html"],
        "extract_from_js": True,
        "write_merged": True,
        "merged_file": "data/api_discovered.json",
    },
    "swagger_cases": {
        "enabled": True,
        "doc_paths": ["/v3/api-docs", "/v2/api-docs", "/openapi.json", "/swagger.json",
                      "/api-docs", "/api/openapi.json", "/swagger/v1/swagger.json"],
        # 文档可能部署在与应用不同的服务/端口上；留空则用 target.base_url
        "base_url": "",
        # 大文档（几千个 path）首次生成可能超过 6 秒，单独放宽文档下载超时
        "timeout": 20,
        # 上面的路径都拿不到时，尝试读 /v3/api-docs/swagger-config 里的分组文档地址
        "discover_config": True,
        "swagger_file": "",
        "case_file": "data/api_cases.json",
        "markdown_file": "data/review_api_cases.md",
        "max_cases": 0,
    },
    "method_auth": {
        "enabled": True,
        "sample": 15,
        "methods": ["GET", "POST", "PUT", "DELETE", "PATCH"],
        "use_cases": True,
        "probe_paths": ["/admin-api/system/user/page", "/admin-api/system/role/page",
                        "/admin-api/system/menu/list", "/admin-api/system/dept/list"],
    },
    # 鉴权绕过对抗矩阵：只读 GET 路径变体（末尾 /、.json、;.json、//、/./、大小写）。
    # 仅对匿名态被拒（401/403 或业务码拒绝）的受保护接口做差分，命中才报 BYP-01。
    "bypass": {
        "enabled": True,
        "paths": [],             # 留空则取 method_auth.probe_paths + idor.resource_paths + 已发现接口
        "sample": 6,             # 最多取几条候选路径做变体测试
        "variants": ["trailing_slash", "dot_json", "semicolon", "double_slash",
                     "dot_segment", "case"],
    },
    "idor": {
        "enabled": True,
        "resource_paths": ["/admin-api/system/user/get", "/admin-api/system/role/get",
                           "/admin-api/system/dept/get", "/admin-api/system/notice/get"],
        "cross_tenant": True,
        "tenant_ids": ["0", "2", "999"],
        "sample_ids": [1, 2, 3],
    },
    # 双账号交叉越权：用 target.username/username2 两个真实账号互相读对方资源（generic 平台用这个）
    "cross_account": {
        "enabled": True,
        "whoami_path": "",        # 取当前登录人身份，用于确认两个账号不同企业，如 /api/web/customer/get_current
        "list_sample": 12,        # 采样多少个列表接口去采集对方真实 ID
        "detail_sample": 20,      # 采样多少个详情接口做交叉读取
    },
    "param_fuzz": {
        "enabled": True,
        "sample": 12,
        "categories": ["sqli", "xss", "cmdi", "traversal", "ssti"],
        "param_names": ["id", "name", "keyword", "title", "content", "url", "path", "type", "sortBy"],
        "use_cases": True,
        "case_param_limit": 15,
        "max_per_category": 4,
    },
    "session": {
        "enabled": True,
        "logout_path": "/admin-api/system/auth/logout",
        "refresh_path": "/admin-api/system/auth/refresh-token",
        "check_jwt": True,
        "check_concurrent": True,
        "check_csrf": True,
        # CSRF 探针要打在一个"本来需要鉴权"的写接口上，用它发无 token 请求看是否被拒。
        # 留空 = 不做 CSRF 判定（登出接口天然匿名，拿它当探针会得出错误结论）。
        "csrf_path": "",
        # HS256 弱密钥离线字典追加文件路径（每行一条），与内置字典合并，不发包。
        "jwt_wordlist": "",
    },
    "detectors": {
        # 离线响应检测器：复用已抓响应，零请求增量，不落原始正文。
        "enabled": True,          # 离线内容分析总开关（ERR-01 / PII-01）
        "error_leak": True,       # ERR-01 错误堆栈 / SQL / 内网地址 / 连接串
        "pii": True,              # PII-01 敏感字段回显（认证态默认只记信息级）
        "cookie": True,           # Set-Cookie 属性观察（供 SESS-05；与内容分析开关解耦）
    },
    "storage": {
        "enabled": True,
        "minio_url": "",
        "bucket": "",
        "presign_path": "/admin-api/infra/file/presigned-url",
        "presign_names": ["ok.png", "doc.pdf", "a.svg", "a.html", "a.js", "shell.jsp", "a.exe", "a.sh", "a.php"],
    },
    "attack_path": {
        # 真实攻击路径复现（来源于第三方渗透报告 + pet-server 入侵事件）
        "enabled": True,
        "check_traversal": True,
        "check_weak_password": True,
        "check_rpc": True,
        "check_sms_bomb": True,
        "check_user_enum": True,
        "traversal_paths": [],          # 留空则用模块内置的文件类接口模式
        "traversal_limit": 8,
        "weak_passwords": [],           # 组织专有弱口令放这里（不入代码库），与内置通用字典合并
        "weak_password_limit": 10,
        "rpc_prefixes": ["/rpc-api/"],
        "rpc_limit": 20,
        "sms_paths": [],                # 留空用内置短信接口模式
        "sms_count": 5,
        "enum_path": "",
        "enum_names": [],
    },
    "nuclei": {
        # 可选外挂：nuclei 二进制不随包分发，自行下载后把 exe_path 指过去即可。
        # 未安装时模块自动跳过并在报告登记「未覆盖」，不影响其他模块。
        "exe_path": "nuclei/nuclei.exe",
        "templates_dir": ("nuclei/templates/http/cves,"
                          "nuclei/templates/http/exposures,"
                          "nuclei/templates/http/misconfiguration,"
                          "nuclei/templates/http/exposed-panels"),
        "mode": "unauth",
        "severity": "low,medium,high,critical",
        "concurrency": 2,
        "rate_limit": 5,
        "timeout": 5,
        "max_seconds": 1800,
        "exclude_tags": "",
        "output_dir": "",             # 留空 = <output.dir>/nuclei
        # 带外交互（OAST）模板：命中盲打型 CVE 的唯一手段，但需要与 interactsh 服务器
        # 通信。off=保持 -ni，410 条 _disabled_oast 模板不生效；
        # public=用 nuclei 自带公网服务器（oast.pro 等，目标信息会经第三方）；
        # self=用自建实例（必须同时填 interactsh_server）。
        "oast_mode": "off",
        "interactsh_server": "",      # self 模式必填，如 https://oast.mycorp.com
        "interactsh_token": "",       # 自建实例若开了鉴权
        # 留空则不追加：nuclei 官方库把这批模板放在 templates/_disabled_oast，
        # 不在默认扫描目录里，不显式指过去即使放开 -ni 也不会跑。
        "oast_templates_dir": "",
    },
    "schema_fuzz": {
        # 可选模块：需要 schemathesis（软依赖，未安装则自动跳过并登记原因）。
        # 安装方式见 core/optional.py 的 OPTIONAL 注册表。
        "enabled": True,
        "schema_path": "",            # 留空自动复用 swagger_cases 找到的文档地址
        "max_time": 120,              # 整轮时间预算（秒），到点即停
        "phases": "fuzzing",          # fuzzing | coverage | examples | stateful
        "workers": 1,
        "checks": "",                 # 留空用默认检查集
        # 安全开关：默认只测 GET/HEAD/OPTIONS。
        # schemathesis 会真实写入，共享或接近生产的环境必须保持 false。
        "allow_write_methods": False,
        "report_dir": "",             # 留空写到 output.dir/schemathesis/
    },
    # 外接引擎 Wapiti（可选外部工具，默认不启用）：
    # 在 scan.modules 里显式加入 "ext_wapiti" 才会执行；未安装则登记未覆盖能力并跳过。
    # 补齐页面/表单参数级的 SQLi/XSS/SSRF/XXE/重定向/CRLF 攻击面，与内置 API 模块互补。
    "ext_wapiti": {
        "enabled": True,
        "exe_path": "",               # 留空从 PATH 找 wapiti / wapiti.exe
        "scope": "folder",            # folder：只扫目标同目录范围
        "level": 1,                   # 1 保守（只发低风险 payload）；2 更激进
        "modules": "sql,xss,ssrf,xxe,redirect,crlf",   # 逗号分隔，可加 blindsql/exec/file 等
        "request_timeout": 0,         # 0 表示跟随 scan.timeout
        "max_scan_time": 120,         # 扫描时长上限（秒）
        "max_attack_time": 15,        # 单个攻击模块时长上限（秒）
        "timeout": 0,                 # 进程硬超时（秒）；0 表示 max_scan_time + 30
        "use_auth": True,             # 带上当前登录态（Authorization 头或 Cookie）扫描
        "extra_args": [],             # 透传给 wapiti 的额外参数
    },
    "evidence": {
        # 原始请求/响应留证：报告里的 evidence 是"描述"，这里是"原始报文"。
        # 落盘到 output.dir/_evidence/，默认不放进对外交付包（响应体可能含真实数据）。
        "enabled": True,
        "dir": "",                 # 留空 = <output.dir>/_evidence
        "max_body": 4096,          # 单条正文截断长度
        "max_records": 8000,       # 总条数上限，防止几千条接口探测把磁盘写爆
        # true 时保留原始凭据。只允许本地调试用，留证文件绝不可外发。
        "reveal_secrets": False,
    },
    "oob": {
        # 带外回调：给盲打型漏洞（SSRF/盲 XXE/盲命令执行）一个"目标真的回连了"的证据。
        # 默认关闭——扫描器不该在没人要求时自己监听端口。
        "enabled": False,
        "bind": "0.0.0.0",
        "port": 18110,             # 绑不上自动退到随机端口
        # 目标服务器回连用的地址。留空则按"到目标的出口 IP"推断；
        # 目标在公网、扫描机在 NAT 后面时收不到回调，需自己给出可达地址。
        "public_host": "",
        "wait": 3,                 # 单个探测点等回调的秒数
        "max_records": 500,
    },
    "output": {
        "dir": "reports",
        "result_file": "",
        "report_file": "",
        "keep_result": True,
        "baseline_file": "",        # 显式指定趋势基线；留空走 baseline_auto
        "baseline_auto": True,      # 自动取 <dir>/history/ 里最新一轮做对比
        "keep_history": True,       # 覆盖 result 前先把上一轮归档到 history/
        "html_report": True,        # 同时生成单文件离线 HTML 可视化报告
        "dev_notes": [],
    },
}


def _merge(base, override):
    out = dict(base)
    for k, v in (override or {}).items():
        if k.startswith("_"):
            continue
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Config:
    def __init__(self, path=None):
        self.path = path or os.path.join(ROOT, "config.json")
        data = {}
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        self.data = _merge(DEFAULTS, data)
        self.data["_config_path"] = self.path
        self.data["_root"] = ROOT

    def get(self, dotted, default=None):
        node = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def abspath(self, value):
        """可写路径：一律基于用户工作目录 ROOT（config/reports/data 落盘）。"""
        if not value:
            return ""
        return os.path.normpath(value if os.path.isabs(value) else os.path.join(ROOT, value))

    def readpath(self, value):
        """只读资源路径：工作目录优先（用户可覆盖），否则回退到打包内置资源。"""
        if not value:
            return ""
        if os.path.isabs(value):
            return os.path.normpath(value)
        work = os.path.normpath(os.path.join(ROOT, value))
        if os.path.exists(work):
            return work
        return resource_path(value)

    def validate(self):
        errs = []
        profile = (self.get("target.profile") or "yudao").lower()
        if profile not in ("yudao", "generic"):
            errs.append("target.profile 只能是 yudao 或 generic")
        if self.get("target.login_format") not in ("json", "form"):
            errs.append("target.login_format 只能是 json 或 form")
        base = (self.get("target.base_url") or "").strip().rstrip("/")
        if not base:
            errs.append("target.base_url 不能为空")
        elif not base.startswith(("http://", "https://")):
            errs.append("target.base_url 必须以 http:// 或 https:// 开头")
        # 静态 token 与账号密码二选一；generic 允许只给 token。
        # __anon_probe__ 是向导生成的"纯匿名黑盒"占位账号，此时密码允许为空。
        anon = (self.get("target.username") or "").strip() == "__anon_probe__"
        if not self.get("target.token") and not anon:
            if not self.get("target.username"):
                errs.append("target.username 不能为空（或改为填 target.token 静态令牌）")
            if not self.get("target.password"):
                errs.append("target.password 不能为空（或改为填 target.token 静态令牌）")
        if self.get("target.tenant_header"):
            try:
                int(self.get("target.tenant_id"))
            except Exception:
                errs.append("target.tenant_id 必须是数字（若系统无多租户，请把 tenant_header 置空）")
        iv = float(self.get("scan.interval"))
        if iv < 0.1:
            errs.append("scan.interval 不得低于 0.1 秒（防止把目标打挂）")
        mw = int(self.get("scan.max_workers"))
        if mw < 1 or mw > 4:
            errs.append("scan.max_workers 必须在 1-4 之间（默认 2）")
        if not isinstance(self.get("scan.write_mode"), bool):
            errs.append("scan.write_mode 必须是 true 或 false")
        mods = self.get("scan.modules") or []
        known = ("web_basics", "auth", "api_probe", "api_discovery", "swagger_cases",
                 "method_auth", "bypass", "idor", "cross_account", "param_fuzz",
                 "session_security", "storage", "nuclei", "attack_path", "schema_fuzz",
                 "ext_wapiti")
        unknown = [m for m in mods if m not in known]
        if unknown:
            errs.append("未知模块: " + ", ".join(unknown))
        return errs

    @property
    def profile(self):
        return (self.get("target.profile") or "yudao").lower()

    @property
    def base_url(self):
        return (self.get("target.base_url") or "").strip().rstrip("/")

    @property
    def host(self):
        from urllib.parse import urlparse
        return urlparse(self.base_url).hostname or ""

    def summary(self):
        return {
            "目标": self.base_url,
            "模式": self.profile + ("（芋道）" if self.profile == "yudao" else "（通用 Swagger）"),
            "租户": self.get("target.tenant_id") if self.get("target.tenant_header") else "未启用",
            "账号": self.get("target.username") or ("静态 token" if self.get("target.token") else "未配置"),
            "并发": self.get("scan.max_workers"),
            "请求间隔": "%ss" % self.get("scan.interval"),
            "写入验证": "开启（write_mode=true）" if self.get("scan.write_mode") else "关闭（默认只读）",
            "模块": ", ".join(self.get("scan.modules") or []),
            "对象存储专项": "开启" if self.get("storage.enabled") else "关闭",
            "nuclei 模式": self.get("nuclei.mode") if "nuclei" in (self.get("scan.modules") or []) else "未启用",
            "Swagger用例": self.get("swagger_cases.swagger_file") or "在线文档" if "swagger_cases" in (self.get("scan.modules") or []) else "未启用",
            "请求留证": "开启（_evidence/，已脱敏）" if self.get("evidence.enabled") else "关闭",
            "带外回调": ("开启（端口 %s）" % self.get("oob.port")) if self.get("oob.enabled")
                       else "关闭（盲打型漏洞只能给嫌疑）",
            "趋势基线": self.get("output.baseline_file") or (
                "自动（history 最新一轮）" if self.get("output.baseline_auto") else "未启用"),
        }
