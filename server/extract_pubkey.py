"""
extract_pubkey.py — 從 SharedPreferences XML(stdin)抓出 rsa_public_key_pem,寫成 PEM 檔。

用途:取代 PowerShell 裡會踩 `< > &` 引號地雷的 `python -c "..."` 一行。

用法:
    adb shell "run-as com.example.vuln_agent cat shared_prefs/FlutterSharedPreferences.xml" | \
        python server/extract_pubkey.py out/agent_pub.pem
"""
import re
import sys

if hasattr(sys.stdout, "reconfigure"):  # Windows cp950 → UTF-8
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "agent_pub.pem"
    data = sys.stdin.read()
    m = re.search(r'rsa_public_key_pem">(.*?)</string>', data, re.S)
    if not m:
        print("[!] 找不到 rsa_public_key_pem(App 是否已啟動並生成金鑰?)", file=sys.stderr)
        sys.exit(1)
    pem = m.group(1).replace("&#10;", "\n").replace("&#13;", "").replace("&amp;", "&")
    with open(out, "w", encoding="utf-8") as f:
        f.write(pem)
    print(f"[+] 公鑰已寫入 {out}")


if __name__ == "__main__":
    main()
