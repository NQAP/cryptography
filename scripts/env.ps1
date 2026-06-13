# env.ps1 — 開發環境小工具(用法: . .\scripts\env.ps1)

$SdkPlatformTools = "$env:LOCALAPPDATA\Android\Sdk\platform-tools"
if (Test-Path $SdkPlatformTools) {
    if ($env:Path -notlike "*$SdkPlatformTools*") {
        $env:Path = "$SdkPlatformTools;$env:Path"
    }
    Write-Host "[env] adb 已加入 PATH: $SdkPlatformTools" -ForegroundColor Green
} else {
    Write-Warning "[env] 找不到 platform-tools,請確認 Android SDK 路徑"
}

function Avd-List   { & emulator -list-avds }
function Avd-Start  { param([string]$Name) Start-Process emulator -ArgumentList "-avd $Name -writable-system" }
function Avd-Root   { adb root; adb remount }
function Avd-Devices{ adb devices -l }

# 攻擊組:把 App 私有目錄的 shared_prefs 拉出來(需 root 或 run-as)
function Steal-Prefs {
    param([string]$Pkg = "com.example.vuln_agent")
    Write-Host "嘗試以 run-as 讀取 $Pkg 的 shared_prefs..." -ForegroundColor Yellow
    adb shell "run-as $Pkg ls shared_prefs/"
}

Write-Host "[env] 可用指令: Avd-List, Avd-Start <name>, Avd-Root, Avd-Devices, Steal-Prefs <pkg>" -ForegroundColor Cyan
