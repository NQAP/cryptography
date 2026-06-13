"""
app.py — 模擬 Server / Verifier(Flask)。三因子註冊端點(M4)的 HTTP 參考實作。

  POST /enroll/start   -> { challenge }                       下發 attestation challenge
  POST /enroll/attest  { certChain:[b64...] } -> { ok, securityLevel }
  POST /enroll/otp     { otp }                -> { ok, trust_root_token }

註:本檔為「真實部署的 HTTP 伺服器」參考形;離線可驗證的 Demo 用 check_attestation.py。
    OTP 以記憶體暫存(mock),真實情境經簡訊閘道發送。
"""
import base64
import os
import secrets

from flask import Flask, jsonify, request

import attestation_verify as av

app = Flask(__name__)

# 為與離線 Demo 一致,challenge 固定;真實部署應每次隨機並以 session 管理。
_CHALLENGE = b"keystore-poc-m4-challenge"
_STATE = {"otp": None}


@app.post("/enroll/start")
def enroll_start():
    return jsonify(challenge=base64.b64encode(_CHALLENGE).decode())


@app.post("/enroll/attest")
def enroll_attest():
    b64_chain = request.json.get("certChain", [])
    chain = [base64.b64decode(c) for c in b64_chain]
    result = av.verify_chain(chain, _CHALLENGE)
    if not result.get("ok"):
        return jsonify(ok=False, reason=result.get("reason", "challenge 不符")), 400
    _STATE["otp"] = f"{secrets.randbelow(1000000):06d}"
    print(f"[server] (mock 發送) OTP = {_STATE['otp']}")  # 真實情境經簡訊閘道
    return jsonify(ok=True, securityLevel=result["securityLevel"])


@app.post("/enroll/otp")
def enroll_otp():
    if request.json.get("otp") != _STATE["otp"]:
        return jsonify(ok=False, reason="OTP 不符"), 400
    return jsonify(ok=True, trust_root_token=secrets.token_urlsafe(24))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
