# Keystore PoC — 行動端金鑰儲存弱點重現與 TEE 防禦

研究 / 教學用途的概念驗證。重現《KeyDroid》軟體層存私鑰弱點,並以 TEE 防禦對照。

> ⚠️ 攻擊腳本僅得對本專案自行開發之脆弱 App 使用,嚴禁針對任何真實第三方系統。

## 文件
- 規格書:`../專題_規格書.md`
- 序列圖:`../專題_序列圖.md`
- 實作計畫:`../專題_實作計畫.md`

## 目錄
| 路徑 | 用途 |
|------|------|
| `apps/vuln_agent/` | 🔴 脆弱 App(Flutter,私鑰存 SharedPreferences) |
| `apps/secure_agent/` | 🟢 防禦 App(Flutter + Kotlin,金鑰存 Keystore) |
| `server/` | 模擬 Server / Verifier(Flask)+ 混合加密工具 |
| `attack/` | Python 攻擊腳本(竊取 + 解密) |
| `bench/` | 效能量測與分析 |
| `demo/` | 現場 Live 腳本 + 實機預錄清單 |
| `scripts/` | adb / AVD 小工具 |

## 快速開始
```powershell
# 1. 設定環境(adb PATH、AVD 別名)
. .\scripts\env.ps1

# 2. 安裝 Python 相依
pip install -r server/requirements.txt -r attack/requirements.txt

# 3. 產生 Flutter App(尚未建立時)
flutter create apps/vuln_agent
flutter create apps/secure_agent
```

## 里程碑
M0 環境 → M1 脆弱 App → M2 攻擊鏈 → M3 TEE 加解密 → M4 Attestation+SMS → M5 量測 → M6 Demo
(詳見實作計畫)
