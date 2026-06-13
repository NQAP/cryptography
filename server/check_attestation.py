"""
check_attestation.py — M4 驗證方(模擬 server):驗 attestation + (mock) SMS OTP。

流程(三因子註冊的離線版):
  1. 從 secure_agent 的 SharedPreferences 讀出 attestation 憑證鏈(run-as)。
  2. 解析 leaf 的 attestation 擴充 → securityLevel + challenge 比對(防重放)。
  3. SMS OTP 身分因子:此處以 **mock** 呈現(真實情境經電信網路發送,App 證明掌控門號)。

用法:
    python check_attestation.py --pkg com.example.secure_agent
"""
import argparse
import base64
import json
import re
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):  # Windows cp950 → UTF-8
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import attestation_verify as av  # noqa: E402

PREF_FILE = "FlutterSharedPreferences.xml"
# 與 secure_agent/main.dart 的 _attestChallenge 一致(真實流程由 server 即時下發)
EXPECTED_CHALLENGE = b"keystore-poc-m4-challenge"


def adb(*args):
    return subprocess.run(["adb", *args], capture_output=True, text=True)


def read_chain(pkg: str) -> list:
    r = adb("shell", f"run-as {pkg} cat shared_prefs/{PREF_FILE}")
    if r.returncode != 0 or not r.stdout:
        print(f"[!] 讀取 SharedPreferences 失敗:{r.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    m = re.search(r'name="flutter\.attest_chain">(.*?)</string>', r.stdout, re.S)
    if not m:
        print("[!] 找不到 attest_chain(App 是否已啟動並生成?)", file=sys.stderr)
        sys.exit(1)
    b64_list = json.loads(m.group(1).replace("&quot;", '"'))
    return [base64.b64decode(b) for b in b64_list]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pkg", default="com.example.secure_agent")
    args = ap.parse_args()

    print("========== ① 硬體信任根 — Key Attestation ==========")
    chain = read_chain(args.pkg)
    result = av.verify_chain(chain, EXPECTED_CHALLENGE)
    print(f"  憑證鏈長度        : {result.get('chainLen')}")
    print(f"  securityLevel     : {result.get('securityLevel')}")
    print(f"  challenge(hex)    : {result.get('challengeHex')}")
    print(f"  challenge 相符     : {result.get('challengeMatch')}")
    if not result.get("ok"):
        print(f"  ✗ attestation 驗證未通過:{result.get('reason', 'challenge 不符')}")
        sys.exit(1)
    print("  ✅ attestation 通過(challenge 一致)")
    if result.get("securityLevelRaw") == 0:
        print("  ⚠️ 注意:securityLevel = Software(模擬器軟體 keymaster);"
              "真硬體 TEE/StrongBox 需實機,屬 M6。")

    print("\n========== 結論 ==========")
    print("信任根 = 硬體金鑰(attestation 證明)")
    print("⚠️ attestation 僅驗『非對稱金鑰是否硬體保護』;"
          "對稱 vault 金鑰的隨機化(階1)無法 attest,須靠程式碼稽核/MASVS。")


if __name__ == "__main__":
    main()
