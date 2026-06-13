"""
decrypt_file.py — 用竊取到的私鑰解密被攔截的密文,並比對 SHA-256 驗證還原。

用法:
    python decrypt_file.py --priv ../out/stolen_priv.pem \
                           --enc ../out/intercepted.enc --out ../out/recovered.bin
"""
import argparse
import hashlib
import os
import sys

# Windows cp950 主控台無法輸出 emoji/部分字元 → 強制 UTF-8
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

# 重用 server 的契約(確保 OAEP / GCM 參數一致);路徑相對本檔,不依賴 CWD
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import crypto_contract as cc  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--priv", required=True, help="竊取到的私鑰 PEM")
    ap.add_argument("--enc", required=True, help="被攔截的 intercepted.enc")
    ap.add_argument("--out", default="recovered.bin")
    args = ap.parse_args()

    with open(args.priv, "rb") as f:
        priv = cc.load_private_key_pem(f.read())
    blob = cc.read(args.enc)

    try:
        plaintext = cc.decrypt_file(blob, priv)
    except Exception as e:
        print(f"[!] 解密失敗:{e}", file=sys.stderr)
        sys.exit(1)

    with open(args.out, "wb") as f:
        f.write(plaintext)

    got = hashlib.sha256(plaintext).hexdigest()
    want = blob.get("sha256_plain")
    ok = (got == want) if want else None
    print(f"[+] 🔓 解密成功 → {args.out}")
    print(f"    還原 SHA-256: {got}")
    if ok is True:
        print("[✓] 與原檔雜湊相符,破解完整成立。")
    elif ok is False:
        print("[!] 雜湊不符,還原有誤。", file=sys.stderr)


if __name__ == "__main__":
    main()
