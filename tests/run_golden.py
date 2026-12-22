# -*- coding: utf-8 -*-
"""golden 回归统一入口：本地与 CI 共用，保证每次都跑真实新代码。

职责：
  1. 删除 golden 专用产物目录（避免读到上一轮结果造成「假通过」）；
  2. 启动对应 mock 靶场并等待端口就绪；
  3. 以 --fresh --no-baseline 全量执行扫描；
  4. 调用 compare_expect.py 严格比对期望集；
  5. 汇总退出码并关闭靶场。

用法：
  python tests/run_golden.py                 # 两套都跑
  python tests/run_golden.py --profile mock  # 只跑 yudao profile
  python tests/run_golden.py --profile generic
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")

PROFILES = {
    "mock": {
        "label": "yudao profile (mock_full)",
        "server": "tests/mock_server.py",
        "port": 18099,
        "config": "tests/config.mock_golden.json",
        "outdir": "tests/out_mock_golden",
        "expected": "tests/expected_mock_golden.json",
    },
    "generic": {
        "label": "generic profile (mock_generic)",
        "server": "tests/mock_generic_server.py",
        "port": 18081,
        "config": "tests/config.generic_golden.json",
        "outdir": "tests/out_generic_golden",
        "expected": "tests/expected_generic_golden.json",
    },
}


def _port_ready(port, timeout=12.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _run(cmd):
    print("\n$", " ".join(cmd))
    return subprocess.call(cmd, cwd=ROOT)


def run_one(key):
    p = PROFILES[key]
    print("\n" + "=" * 62)
    print("[golden] %s" % p["label"])
    print("=" * 62)

    # 只清理 golden 专用产物目录（.gitignore 已排除，不含真实数据）
    out = os.path.join(ROOT, p["outdir"])
    if os.path.isdir(out):
        shutil.rmtree(out, ignore_errors=True)
        print("  已清理旧产物:", p["outdir"])

    proc = subprocess.Popen([sys.executable, p["server"]], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _port_ready(p["port"]):
            print("[FAIL] mock 靶场端口 %d 未就绪" % p["port"])
            return 1
        rc = _run([sys.executable, "audit.py", "--config", p["config"],
                   "--no-baseline", "--fresh"])
        if rc != 0:
            print("[FAIL] 扫描执行失败，退出码", rc)
            return rc
        result = os.path.join(out, "result.json")
        if not os.path.isfile(result):
            print("[FAIL] 未生成结果文件:", p["outdir"] + "/result.json")
            return 1
        return _run([sys.executable, "tests/compare_expect.py",
                     p["expected"], p["outdir"] + "/result.json"])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    ap = argparse.ArgumentParser(description="golden 回归统一入口（CI 与本地共用）")
    ap.add_argument("--profile", choices=("all", "mock", "generic"), default="all")
    args = ap.parse_args()
    keys = ("mock", "generic") if args.profile == "all" else (args.profile,)
    failed = [k for k in keys if run_one(k) != 0]
    print("\n" + "=" * 62)
    if failed:
        print("[FAIL] golden 回归未通过:", ", ".join(failed))
        return 1
    print("[PASS] golden 回归全部通过（%s），每轮均为真实全量执行" % ", ".join(keys))
    return 0


if __name__ == "__main__":
    sys.exit(main())
