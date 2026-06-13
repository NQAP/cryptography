"""
crypto_contract.py — 攻防三方共用的混合加密契約(單一事實來源)。

格式 (intercepted.enc, JSON):
{
  "v": 1,
  "enc_key": b64(RSA-OAEP-SHA256(aes_key)),
  "nonce":   b64(12-byte),
  "ct":      b64(AES-256-GCM 密文),
  "tag":     b64(16-byte GCM tag)
}

⚠️ 此檔由 server(加密)與 attack(解密)共用,參數必須一致:
   RSA-OAEP: SHA-256 + MGF1-SHA256;AES-256-GCM。
   Vuln-App(Dart/pointycastle)端須對齊相同參數,先跑 round-trip 測試。
"""
import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def encrypt_file(plaintext: bytes, public_key) -> dict:
    """用 App 公鑰做混合加密,回傳 intercepted.enc 的 dict。"""
    aes_key = os.urandom(32)          # AES-256
    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
    ct, tag = ct_with_tag[:-16], ct_with_tag[-16:]
    enc_key = public_key.encrypt(aes_key, OAEP)
    return {
        "v": 1,
        "enc_key": _b64(enc_key),
        "nonce": _b64(nonce),
        "ct": _b64(ct),
        "tag": _b64(tag),
        "sha256_plain": hashlib.sha256(plaintext).hexdigest(),  # 供攻擊端驗證還原
    }


def decrypt_file(blob: dict, private_key) -> bytes:
    """用(竊取到的)私鑰解密 intercepted.enc。"""
    aes_key = private_key.decrypt(_unb64(blob["enc_key"]), OAEP)
    aesgcm = AESGCM(aes_key)
    ct_with_tag = _unb64(blob["ct"]) + _unb64(blob["tag"])
    return aesgcm.decrypt(_unb64(blob["nonce"]), ct_with_tag, None)


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key_pem(pem_bytes: bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)


def dump(blob: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(blob, f, indent=2)


def read(path: str) -> dict:
    with open(path) as f:
        return json.load(f)
