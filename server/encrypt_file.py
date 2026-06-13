"""
encrypt_file.py — 模擬 Server:用 App 公鑰把檔案做混合加密,
產生「被攔截的密文」intercepted.enc(= 攻擊組的目標)。

用法:
    python encrypt_file.py --pubkey ../out/agent_pub.pem \
                           --infile secret.txt --out ../out/intercepted.enc
"""
import argparse
import sys

if hasattr(sys.stdout, "reconfigure"):  # Windows cp950 → UTF-8
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import crypto_contract as cc  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pubkey", required=True, help="App 公鑰 PEM")
    ap.add_argument("--infile", required=True, help="要加密的原始檔")
    ap.add_argument("--out", default="intercepted.enc")
    args = ap.parse_args()

    pub = cc.load_public_key(args.pubkey)
    with open(args.infile, "rb") as f:
        plaintext = f.read()

    blob = cc.encrypt_file(plaintext, pub)
    cc.dump(blob, args.out)
    print(f"[+] 已產生攔截密文: {args.out}")
    print(f"    原檔 SHA-256: {blob['sha256_plain']}")


if __name__ == "__main__":
    main()
