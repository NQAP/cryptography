"""
run_attack.py — 一鍵攻擊鏈:竊取私鑰 → 解密攔截檔 → 計時(展示「秒殺破解」)。

用法:
    python run_attack.py --pkg com.example.vuln_agent \
                         --enc ../out/intercepted.enc

對防禦組(secure_agent)執行同一指令時應在「竊取」步驟即失敗 → 證明防禦成立。
"""
import argparse
import os
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):  # Windows cp950 → UTF-8
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

# 路徑一律相對本檔,不依賴呼叫者的工作目錄
HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "..", "out")
PRIV_OUT = os.path.join(OUT_DIR, "stolen_priv.pem")
RECOVERED = os.path.join(OUT_DIR, "recovered.bin")


def run(cmd: list[str]) -> int:
    print(f"\n$ {' '.join(cmd)}")
    return subprocess.run(cmd, cwd=HERE).returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pkg", required=True)
    ap.add_argument("--enc", required=True)
    ap.add_argument("--root", action="store_true")
    args = ap.parse_args()

    os.makedirs(OUT_DIR, exist_ok=True)
    # 子程序以 cwd=HERE 執行,故先把使用者給的 --enc(相對其 cwd)轉為絕對路徑
    enc_abs = os.path.abspath(args.enc)
    t0 = time.perf_counter()

    steal = [sys.executable, os.path.join(HERE, "steal_key.py"),
             "--pkg", args.pkg, "--out", PRIV_OUT]
    if args.root:
        steal.append("--root")
    if run(steal) != 0:
        print("\n[防禦成功] 無法竊取金鑰,攻擊鏈中止。")
        sys.exit(1)

    dec = [sys.executable, os.path.join(HERE, "decrypt_file.py"),
           "--priv", PRIV_OUT, "--enc", enc_abs, "--out", RECOVERED]
    if run(dec) != 0:
        sys.exit(1)

    dt = time.perf_counter() - t0
    print(f"\n[💥 破解成功] 全程耗時 {dt:.2f} 秒。")


if __name__ == "__main__":
    main()
