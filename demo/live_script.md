# 🔴 現場 Live 腳本(模擬器,可 root)

對應規格書 §10。現場主秀,可重跑。

## 前置
```powershell
. .\scripts\env.ps1
Avd-Start <可root的AVD名稱>     # Google APIs 映像
Avd-Root                        # adb root
# 安裝兩個 App
flutter -C apps/vuln_agent run
flutter -C apps/secure_agent run
```

## 第一幕:脆弱組秒殺破解
1. 啟動 **Vuln-App** → UI 顯示「金鑰位置:軟體層 (SharedPreferences)」。
2. 匯出公鑰 → server 產生攔截密文:
   ```powershell
   python server/encrypt_file.py --pubkey out/agent_pub.pem --infile secret.txt --out out/intercepted.enc
   ```
3. 跑攻擊:
   ```powershell
   python attack/run_attack.py --pkg com.example.vuln_agent --enc out/intercepted.enc --root
   ```
4. → 🔓 數秒內「破解成功」+ 還原內容 + 雜湊相符。

## 第二幕:防禦組擋下同一攻擊
5. 啟動 **Secure-App** → attestation + SMS OTP 綁定 → TEE Session Key 加解密。
6. 跑**同一支**攻擊:
   ```powershell
   python attack/run_attack.py --pkg com.example.secure_agent --enc out/intercepted.enc --root
   ```
7. → ❌ 竊取步驟即失敗(只有 handle,無金鑰材料)→「防禦成功」。

## 第三幕:分析
8. 展示比較矩陣 + 序列圖,說明 TEE 阻斷原理與 SMS 因子 trade-off。
9. (可選)現場跑 benchmark 三後端延遲對照。
