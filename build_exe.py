# -*- coding: utf-8 -*-
"""打包脚本：用 PyInstaller 把 audit.py 打成单文件 exe。

用法：
    python build_exe.py                      # 开发机打包（依赖 venv 里的 pyinstaller）
    python build_exe.py --pyinstaller PATH   # 指定 pyinstaller 可执行文件

产物：
    dist/audit-tool.exe      单文件主程序
    releases/audit-tool-v<ver>-win64.zip   发布包（exe + 配置模板 + README + run.bat）

打包策略（对应阶段 2 设计）：
  - --onefile：单文件，用户双击即用；
  - 内置 data/*.json 作为只读资源（--add-data），运行时用 core.config.resource_path 读取；
  - nuclei / schemathesis 不打包：它们是可选外挂，缺失时模块自动 skip_capability；
  - 不写死任何路径，工作目录在 onefile 模式下取 exe 所在目录（见 core/config.py）。
"""
import argparse
import os
import shutil
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
VERSION = "2.3"
NAME = "audit-tool"
EXE = NAME + ".exe"


def run_build(pyinstaller):
    dist = os.path.join(ROOT, "dist")
    build = os.path.join(ROOT, "build")
    spec = os.path.join(ROOT, NAME + ".spec")
    for p in (dist, build):
        if os.path.exists(p):
            shutil.rmtree(p, ignore_errors=True)
    if os.path.exists(spec):
        os.remove(spec)

    sep = ";" if os.name == "nt" else ":"
    data_dir = os.path.join(ROOT, "data")
    add_data = []
    if os.path.isdir(data_dir):
        # 把整个 data 目录打进包内，目标目录名保持 "data"
        add_data += ["--add-data", "%s%cdata" % (data_dir, sep)]

    cmd = [
        pyinstaller, "--onefile", "--noconfirm", "--clean",
        "--name", NAME,
        "--distpath", dist,
        "--workpath", build,
        "--specpath", ROOT,
    ]
    # 隐藏控制台？不隐藏——安全工具需要看到运行日志，且方便排查。
    for a in add_data:
        cmd.append(a)
    cmd.append(os.path.join(ROOT, "audit.py"))

    print("打包命令：", " ".join(cmd))
    print()
    subprocess.check_call(cmd, cwd=ROOT)
    exe = os.path.join(dist, EXE)
    if not os.path.exists(exe):
        raise RuntimeError("打包完成但未找到 exe: %s" % exe)
    print("\n单文件 exe 已生成:", exe)
    return exe


def make_release(exe):
    rel_dir = os.path.join(ROOT, "releases")
    os.makedirs(rel_dir, exist_ok=True)
    zip_path = os.path.join(rel_dir, "audit-tool-v%s-win64.zip" % VERSION)
    files = [
        (exe, EXE),
        (os.path.join(ROOT, "README.md"), "README.md"),
        (os.path.join(ROOT, "run.bat"), "run.bat"),
        (os.path.join(ROOT, "config.example.json"), "config.example.json"),
        (os.path.join(ROOT, "config.generic.example.json"), "config.generic.example.json"),
        (os.path.join(ROOT, "config.anonymous.example.json"), "config.anonymous.example.json"),
    ]
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for src, arc in files:
            if os.path.exists(src):
                z.write(src, arc)
                print("  打包:", arc)
    size_mb = os.path.getsize(zip_path) / 1024.0 / 1024.0
    print("\n发布包已生成: %s (%.1f MB)" % (zip_path, size_mb))
    return zip_path


def main():
    ap = argparse.ArgumentParser(description="打包 API 安全审计工具为单文件 exe + 发布 zip")
    ap.add_argument("--pyinstaller", default=None,
                    help="pyinstaller 可执行文件路径；默认同目录下的 .venv/Scripts/pyinstaller.exe")
    ap.add_argument("--skip-build", action="store_true",
                    help="跳过打包，直接用已有 dist/audit-tool.exe 生成发布包")
    args = ap.parse_args()

    exe = os.path.join(ROOT, "dist", EXE)
    if not args.skip_build:
        pi = args.pyinstaller or os.path.join(ROOT, ".venv", "Scripts", "pyinstaller.exe")
        if not os.path.exists(pi):
            # 回退到当前 venv（开发机场景）
            pi = os.path.join(os.path.dirname(sys.executable), "pyinstaller.exe")
        if not os.path.exists(pi):
            print("[错误] 找不到 pyinstaller.exe，请安装: pip install pyinstaller")
            return 1
        exe = run_build(pi)
    if not os.path.exists(exe):
        print("[错误] 找不到 exe:", exe)
        return 1
    make_release(exe)
    return 0


if __name__ == "__main__":
    sys.exit(main())
