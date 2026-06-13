# 🎥 M6 實機預錄腳本(真硬體鐵證)

> 借一支 **2018 後 Android 實機**(TEE 即可,**不需 root**)。
> **關鍵**:所有指令與模擬器**完全相同**(我們全程用 `run-as`,模擬器本來就是非 root 的 Play 映像)。
> 唯一差別在**結果**:attestation 變 `TrustedEnvironment`、效能變真實數字。

---

## 一、為什麼需要實機(M6 的唯一價值)

| 項目 | 模擬器(已做) | 實機(M6 要補) |
|------|---------------|----------------|
| 攻防對照(階0/階1) | ✅ 成立 | ✅ 同樣成立(同指令) |
| attestation `securityLevel` | 🔴 **Software**(軟體模擬) | ✅ **TrustedEnvironment / StrongBox**(真硬體鐵證) |
| `insideSecureHardware` | false | **true** |
| TEE 效能數字 | ~13ms(軟體 keymaster **高估**) | 預期**低很多**(真硬體加速) |

→ M6 = 把「金鑰真在硬體」從**宣稱**變成**密碼學鐵證**,並修正效能的模擬器偏差。

---

## 二、前置準備
- [ ] 手機開**開發者選項 → USB 偵錯**;`adb devices` 看得到。
- [ ] 兩個 App 以 **debuggable build** 安裝:
  ```powershell
  . .\scripts\env.ps1   # adb 加入 PATH
  flutter -C apps/vuln_agent build apk --debug
  flutter -C apps/secure_agent build apk --debug
  adb install -r apps/vuln_agent/build/app/outputs/flutter-apk/app-debug.apk
  adb install -r apps/secure_agent/build/app/outputs/flutter-apk/app-debug.apk
  ```
- [ ] 啟動兩 App 各一次(生成金鑰 / vault / attestation 憑證鏈)。
- [ ] 字幕素材備妥(run-as 註記)。

---

## 三、錄影腳本(逐段)

### 0. 開場(證明非模擬器)
- [ ] 拍**設定 → 關於手機**:型號 + Android 版本。

### 1. 階 0:軟體存私鑰 → 偷金鑰(vuln_agent)
```powershell
# 取 vuln 公鑰 + 製作攔截密文(server 端)
adb shell "run-as com.example.vuln_agent cat shared_prefs/FlutterSharedPreferences.xml" | `
  python -c "import sys,re;m=re.search(r'rsa_public_key_pem\">(.*?)</string>',sys.stdin.read(),re.S);open('out/agent_pub.pem','w',encoding='utf-8').write(m.group(1).replace('&#10;','\n'))"
echo "TOP SECRET 機密內容" > out/secret.txt
python server/encrypt_file.py --pubkey out/agent_pub.pem --infile out/secret.txt --out out/intercepted.enc

# 攻擊
python attack/run_attack.py --pkg com.example.vuln_agent --enc out/intercepted.enc
```
- [ ] → 🔓 **秒殺破解 + 雜湊相符**入鏡。

### 2. 階 0 防禦對照:同攻擊打 secure_agent
```powershell
python attack/run_attack.py --pkg com.example.secure_agent --enc out/intercepted.enc
```
- [ ] → ❌ **「竊取失敗:找不到 PEM 私鑰 → 攻擊鏈中止」**(金鑰在硬體偷不到)。

### 3. 階 1:決定性加密 → 相等性洩漏(secure_agent vault)
```powershell
python attack/leak_vault.py --pkg com.example.secure_agent
```
- [ ] → 脆弱 vault **偵測 2 組密碼重用 + crib 還原 3 筆**;防禦 vault **0**(隨機化)。
- [ ] 帶過:**github 唯一強密碼未被還原**(硬體殘餘保護)。

### 4. ⭐ M4:Attestation 真硬體鐵證(本段是 M6 重點)
```powershell
python server/check_attestation.py --pkg com.example.secure_agent
```
- [ ] → **`securityLevel: TrustedEnvironment`(或 StrongBox)**完整入鏡 ← **與模擬器 Software 的決定性差別**。
- [ ] → `challenge 相符: True`(防重放)。

### 5. M5:真機效能(修正模擬器偏差)
- [ ] App 啟動時已背景跑 benchmark,拉 CSV:
  ```powershell
  adb shell "run-as com.example.secure_agent cat files/bench_result.csv" > bench/bench_real.csv
  python bench/analyze.py bench/bench_real.csv
  ```
- [ ] → 真機 TEE 數字(預期**遠低於**模擬器的 ~13ms)入鏡,對照「模擬器高估 TEE」之警語。

---

## 四、字幕(誠實註記)
> - 實機以 `run-as`(debuggable build)代表「攻擊者已取得本機特權存取」;root 裝置上同檔亦可經 root 直接讀取。兩者同屬威脅模型 **privileged local access**。
> - `securityLevel = TrustedEnvironment` 證明信任根金鑰**確在硬體**(模擬器為軟體模擬)。
> - attestation 僅驗**非對稱信任根金鑰**;對稱 vault 金鑰(階1)不可 attest,須靠程式碼稽核/MASVS。

---

## 五、雲端真機實測流程(免借實體手機)⭐

> 前提:**本專案所有攻防 + attestation 全靠 `run-as`(debuggable),零 root 需求** → 雲端真機(不給 root)就能跑全套。
> 關鍵只在一件事:**雲端服務要把 adb 開放給你 PC 的命令列**。已查證兩個服務都支援。

### 5.1 選服務(擇一)

| 服務 | adb 開放方式 | 成本 |
|------|------------|------|
| **Samsung Remote Test Lab** | **RDB(Remote Debug Bridge)**:從 PC 建 adb 連線到雲端機 | 免費、1500+ 機 |
| **Firebase Test Lab / Device Streaming** | **ADB over SSL** | 有免費額度 |

> ⚠️ RTL 連線有 **RSA key 接受對話框**(需在裝置畫面點確認);新 Android 版本的 RDB 偶有連線問題,換一台機型再試。

### 5.2 連線與安裝

```powershell
. .\scripts\env.ps1                 # adb 加入 PATH
# (依服務指示啟用 RDB / ADB-over-SSL,讓 `adb devices` 看得到雲端機)
adb devices                         # 確認雲端機出現
# 裝兩個 debuggable APK
flutter -C apps/vuln_agent   build apk --debug
flutter -C apps/secure_agent build apk --debug
adb install -r apps/vuln_agent/build/app/outputs/flutter-apk/app-debug.apk
adb install -r apps/secure_agent/build/app/outputs/flutter-apk/app-debug.apk
```
- [ ] 啟動兩 App 各一次(生成金鑰 / vault / attestation 憑證鏈)。

### 5.3 ⭐ 決定性的一行:先確認 run-as 在這台機可用

```powershell
adb shell run-as com.example.vuln_agent ls shared_prefs/
```
- ✅ **有列出檔案** → 全套攻防 + attestation 都能在雲端真機跑(往下做 5.4)。
- ❌ **被拒** → 這台機 run-as 受限 → 改走 5.5 後備(UI 截圖拿硬體鐵證)。

### 5.4 跑全套(通過 5.3 才做)— 對應第三節

```powershell
# 階0 攻防(產攔截檔 → 打 vuln 成功 / 打 secure 失敗)
echo "TOP SECRET 機密內容" > out/secret.txt
adb shell "run-as com.example.vuln_agent cat shared_prefs/FlutterSharedPreferences.xml" | `
  python -c "import sys,re;m=re.search(r'rsa_public_key_pem\">(.*?)</string>',sys.stdin.read(),re.S);open('out/agent_pub.pem','w',encoding='utf-8').write(m.group(1).replace('&#10;','\n'))"
python server/encrypt_file.py --pubkey out/agent_pub.pem --infile out/secret.txt --out out/intercepted.enc
python attack/run_attack.py --pkg com.example.vuln_agent   --enc out/intercepted.enc   # 🔓 破解
python attack/run_attack.py --pkg com.example.secure_agent --enc out/intercepted.enc   # ❌ 防禦成功

# 階1 相等性洩漏
python attack/leak_vault.py --pkg com.example.secure_agent

# ⭐ M4 硬體鐵證(這台是真 TEE → 應為 TrustedEnvironment)
python server/check_attestation.py --pkg com.example.secure_agent

# M5 真機效能(修正模擬器高估)
adb shell "run-as com.example.secure_agent cat files/bench_result.csv" > bench/bench_real.csv
python bench/analyze.py bench/bench_real.csv
```
- [ ] `securityLevel: TrustedEnvironment`(或 StrongBox)入鏡 ← **與模擬器 Software 的關鍵差別**。
- [ ] 真機效能數字(預期遠低於模擬器 ~13ms)。

### 5.5 後備:run-as 不可用時,只拿硬體鐵證

- 讓 secure_agent **把 `securityLevel` 顯示在 UI**(金鑰狀態卡已顯示)→ **純螢幕截圖**即可,不需 adb。
- 至少補回最關鍵的「金鑰真在硬體」那張圖;效能/攻防仍用模擬器結果 + 誠實警語。

---

## 六、錄完要產出的成果(對應報告)
- [ ] 一段實機影片(階0/階1/attestation/效能)。
- [ ] `securityLevel = TrustedEnvironment` 截圖(對照模擬器 Software)。
- [ ] `bench/bench_real.csv` + analyze 真機數字(對照模擬器,填回比較矩陣 / [專題_效能量測結果.md](../../專題_效能量測結果.md))。
