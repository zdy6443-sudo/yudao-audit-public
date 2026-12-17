# -*- coding: utf-8 -*-
"""交互式初始化向导：问最少的问题，生成一份精简、可直接运行的 config.json。

设计原则：
  - 只写用户明确提供的字段，其余交给 core.config.DEFAULTS，配置文件保持简短可读；
  - 全程强调"只读、授权测试"默认口径，写操作与 nuclei 都要显式确认才开启；
  - 目标已有 config.json 时先提示覆盖，绝不静默覆盖用户的配置。
零第三方依赖。
"""
import json
import os
import sys

from core.config import ROOT, DEFAULTS


def _ask(prompt, default=""):
    """读一行输入，回车则返回默认值。"""
    suffix = " [%s]" % default if default else ""
    try:
        line = input("  %s%s: " % (prompt, suffix))
    except EOFError:
        line = ""
    return line.strip() or default


def _ask_yn(prompt, default=False):
    """是/否问题，默认否（安全第一）。"""
    hint = "y/N" if not default else "Y/n"
    v = _ask("%s (%s)" % (prompt, hint), "n" if not default else "y")
    return v.lower() in ("y", "yes", "1", "true")


def _validate_url(url):
    from urllib.parse import urlparse
    u = urlparse(url)
    return u.scheme in ("http", "https") and bool(u.netloc)


def run(config_path=None):
    """运行向导，返回生成配置的文件路径。"""
    target = config_path or os.path.join(ROOT, "config.json")

    print()
    print("=" * 62)
    print(" API 安全审计工具 · 初始化向导")
    print("=" * 62)
    print()
    print(" 本工具仅用于你已获授权的系统。请确认你对目标有书面授权。")
    print(" 默认只读：不尝试登录爆破、不做任何写操作。")
    print()

    if os.path.exists(target):
        print("  检测到已有配置: %s" % target)
        if not _ask_yn("  是否覆盖？", default=False):
            print("  已取消，原配置未改动。")
            return None
        print()

    # 1) 目标地址
    while True:
        base = _ask("目标站点地址（含 http:// 或 https://）")
        if _validate_url(base):
            break
        print("    × 地址格式不对，示例: https://example.com 或 http://127.0.0.1:8080")

    # 2) 平台类型
    print()
    print("  平台类型：")
    print("    1) yudao  —— 芋道 / 若依二创的管理后台（默认）")
    print("    2) generic —— 任意带 Swagger/OpenAPI 的系统")
    pt = _ask("  选择 [1/2]", "1")
    profile = "generic" if pt.strip() == "2" else "yudao"

    # 3) 租户 ID（仅 yudao）
    tenant = "1"
    if profile == "yudao":
        tenant = _ask("租户 ID（tenant-id，一般填 1）", "1")

    # 4) 是否带账号
    print()
    print("  是否提供测试账号？不提供则做纯匿名黑盒（推荐先跑匿名）。")
    with_account = _ask_yn("  提供测试账号", default=False)
    username = password = ""
    if with_account:
        username = _ask("  用户名")
        import getpass
        try:
            password = getpass.getpass("  密码（输入不回显）: ")
        except Exception:
            password = _ask("  密码")

    # 5) 只读模式确认
    print()
    write_mode = _ask_yn("开启写操作模式？（危险，默认关闭）", default=False)

    # 6) nuclei 外挂
    print()
    print("  nuclei 是可选项，默认不打包。需要更强漏洞模板匹配请另行下载。")
    use_nuclei = _ask_yn("已自行安装 nuclei 并想在本次扫描启用？", default=False)
    nuclei_exe = ""
    if use_nuclei:
        nuclei_exe = _ask("  nuclei 可执行文件相对/绝对路径", DEFAULTS["nuclei"]["exe_path"])

    # 组配置：只写用户指定的字段
    cfg = {
        "_说明": "由 init 向导生成。字段含义见 README.md / config.example.json。",
        "_安全提示": "含明文密码，请勿外传或提交到公开仓库。",
        "target": {
            "profile": profile,
            "base_url": base.rstrip("/"),
        },
        "scan": {
            "write_mode": bool(write_mode),
        },
    }
    if profile == "yudao":
        cfg["target"]["tenant_id"] = tenant
    if with_account:
        cfg["target"]["username"] = username
        cfg["target"]["password"] = password
    else:
        # 匿名模式：占位账号让登录必然失败，工具据此走纯匿名探测路径。
        # 关键：必须同时打开 continue_without_login，否则 preflight 在登录失败后
        # 会直接退出（return 4），一个模块都不跑、也不出报告——用户明明选了免登录却
        # 看到"登录失败"就是这个原因。
        cfg["target"]["username"] = "__anon_probe__"
        cfg["target"]["password"] = ""
        cfg["scan"]["continue_without_login"] = True
    if use_nuclei:
        cfg["nuclei"] = {"exe_path": nuclei_exe}
        # 未启用 nuclei 也要把模块列表里的 nuclei 去掉，避免无谓调用
    else:
        mods = list(DEFAULTS["scan"]["modules"])
        mods = [m for m in mods if m != "nuclei"]
        cfg["scan"]["modules"] = mods

    with open(target, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)

    print()
    print("=" * 62)
    print(" 配置已生成: %s" % target)
    print(" 即将开始扫描。以后运行 python audit.py / run.bat 会沿用这份配置。")
    print("=" * 62)
    print()
    return target
