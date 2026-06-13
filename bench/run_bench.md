# 效能量測操作說明 (M5)

對應規格書 OQ-3。量測三後端在不同 payload 下的加解密延遲。

## 受測矩陣
- backend:`software`(Dart in-process AES)、`tee`(Keystore AES)、`strongbox`(若硬體支援,否則標 N/A)
- payload:1 KB / 64 KB / 1 MB
- 每組:暖身 50 次(丟棄)+ 正式 500 次

## 計時點
於 Native(Kotlin)端以 `System.nanoTime()` 包住單次 `encrypt + decrypt` 的
`cipher.doFinal()`,不含 UI / 檔案 IO。software 後端於 Dart 端同法計時。

## 一致性
三後端**一律 AES-256-GCM**,唯一變因為「金鑰住哪」。

## 流程
1. secure_agent 進 benchmark 模式跑完 → 匯出 `bench_result.csv`(`adb pull`)。
2. `python analyze.py bench_result.csv` → 取得 median / p95 / stdev。
3. 數據填入 [專題_規格書.md](../../專題_規格書.md) 比較矩陣「高頻加密延遲」欄。

## 預期結論
payload 越小、頻率越高,TEE 的固定切換開銷佔比越大 → 量化「以延遲換安全」。
