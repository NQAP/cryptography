"""
attestation_verify.py — M4 Level 1:解析 Android Key Attestation 憑證鏈。

Level 1(Demo):解析 leaf 憑證的 attestation 擴充(OID 1.3.6.1.4.1.11129.2.1.17),
    取出 attestationSecurityLevel 與 attestationChallenge,並比對 challenge(防重放)。
Level 2(future work):逐憑證驗簽 + root 比對 Google HW Attestation Root。

⚠️ 重要事實:
  - Key Attestation **只支援非對稱金鑰**(EC/RSA);對稱(AES vault)金鑰**無法** attest。
    → 階 1(決定性加密)的隨機化配置**不能用 attestation 驗證**,須靠程式碼稽核/MASVS。
  - 模擬器的鏈為**軟體 root**(securityLevel = Software);真硬體(TEE/StrongBox)需實機。

解析用「手寫 DER TLV walker」抓取所需欄位,不依賴外部 schema(對 AuthorizationList
的 context tag 較穩健)。
"""
from cryptography import x509

ATTESTATION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")

SECURITY_LEVEL = {
    0: "Software",
    1: "TrustedEnvironment (TEE)",
    2: "StrongBox",
}

# KeyDescription ::= SEQUENCE 的欄位索引
_IDX_SECURITY_LEVEL = 1   # ENUMERATED
_IDX_CHALLENGE = 4        # OCTET STRING


def _read_tlv(data: bytes, off: int):
    """讀一個 DER TLV,回傳 (tag, value_bytes, next_offset)。"""
    tag = data[off]
    off += 1
    length = data[off]
    off += 1
    if length & 0x80:  # 長度為多位元組
        n = length & 0x7F
        length = int.from_bytes(data[off:off + n], "big")
        off += n
    return tag, data[off:off + length], off + length


def _seq_components(seq_value: bytes):
    comps, off = [], 0
    while off < len(seq_value):
        tag, value, off = _read_tlv(seq_value, off)
        comps.append((tag, value))
    return comps


def parse_attestation(leaf_der: bytes, expected_challenge: bytes) -> dict:
    leaf = x509.load_der_x509_certificate(leaf_der)
    ext = leaf.extensions.get_extension_for_oid(ATTESTATION_OID)
    key_description_der = ext.value.value  # extnValue 內容 = KeyDescription SEQUENCE DER
    _, kd_value, _ = _read_tlv(key_description_der, 0)
    comps = _seq_components(kd_value)

    sec_level_raw = comps[_IDX_SECURITY_LEVEL][1][0]  # ENUMERATED → 單一位元組
    challenge = comps[_IDX_CHALLENGE][1]              # OCTET STRING 內容
    return {
        "securityLevel": SECURITY_LEVEL.get(sec_level_raw, f"Unknown({sec_level_raw})"),
        "securityLevelRaw": sec_level_raw,
        "challengeHex": challenge.hex(),
        "challengeMatch": challenge == expected_challenge,
    }


def verify_chain(chain_der: list, expected_challenge: bytes) -> dict:
    """Level 1 驗證:解析 leaf attestation,比對 challenge。"""
    if not chain_der:
        return {"ok": False, "reason": "空憑證鏈"}
    try:
        info = parse_attestation(chain_der[0], expected_challenge)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "reason": f"解析失敗:{e}"}
    info["ok"] = info["challengeMatch"]
    info["chainLen"] = len(chain_der)
    # 注:完整鏈驗證(簽回 Google HW root)列 future work。
    return info
