<#
  顯示入口網站網址與操作員 PIN，給坐在這台主機前面的操作員用。
  install-windows.ps1 會在桌面建立捷徑「AgentLab 操作 PIN」來執行本檔，操作員雙擊即可，不用開 PowerShell 查 .env。
  PIN 只顯示在這台主機的畫面上並複製到剪貼簿，不寫進任何紀錄檔。
#>
param(
  [string]$Distro = "Ubuntu-24.04",
  [string]$LinuxDir = "/root/agent-lab-starter"
)
$ErrorActionPreference = "Continue"
Add-Type -AssemblyName PresentationFramework
$title = "AgentLab 操作 PIN"

# 只讀 PORTAL_PIN 這一行（WSL 沒在執行時，wsl.exe 會把它帶起來）
$pin = (& wsl.exe --distribution $Distro --user root -- bash -c "grep '^PORTAL_PIN=' $LinuxDir/.env 2>/dev/null | cut -d= -f2" 2>$null | Out-String).Trim()
if (-not $pin) {
  [System.Windows.MessageBox]::Show("讀不到操作 PIN。請確認實驗環境已經安裝完成，而且 WSL（$Distro）可以啟動。", $title, "OK", "Warning") | Out-Null
  exit 1
}
if ($pin -eq "off") {
  [System.Windows.MessageBox]::Show("操作 PIN 目前是關閉的，入口網站可以直接操作，不用輸入。", $title, "OK", "Information") | Out-Null
  exit 0
}
try { Set-Clipboard -Value $pin } catch { }

$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
       Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.PrefixOrigin -ne 'WellKnown' } |
       Select-Object -First 1).IPAddress
$text = "操作 PIN：$pin`n已複製到剪貼簿，到入口網站的 PIN 欄位貼上即可。`n`n入口網站：http://localhost:8080"
if ($ip) { $text += "`n區網其他電腦：http://${ip}:8080" }
$text += "`n`nPIN 只給操作員，請不要投影出來或告訴觀眾。"
[System.Windows.MessageBox]::Show($text, $title, "OK", "Information") | Out-Null
