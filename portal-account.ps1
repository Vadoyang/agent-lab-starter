<#
  建立或重設入口網站的管理員帳號 admin，給坐在這台主機前面的人用。
  install-windows.ps1 會在桌面建立捷徑「AgentLab 帳號」來執行本檔。
  暫時密碼只顯示在這台主機的畫面上並複製到剪貼簿，不寫進任何紀錄檔；第一次登入就要換掉。
#>
param(
  [string]$Distro = "Ubuntu-24.04",
  [string]$LinuxDir = "/root/agent-lab-starter"
)
$ErrorActionPreference = "Continue"
Add-Type -AssemblyName PresentationFramework
$title = "AgentLab 帳號"
function Invoke-Lab([string]$Cmd) {
  $prev = [Console]::OutputEncoding
  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
  try { return (& wsl.exe --distribution $Distro --user root -- bash -c "cd $LinuxDir && ./lab.sh user $Cmd" 2>$null | Out-String).Trim() }
  finally { [Console]::OutputEncoding = $prev }
}

$list = Invoke-Lab "list"
if (-not $list) {
  [System.Windows.MessageBox]::Show("讀不到帳號。請確認實驗環境已經啟動，而且 WSL（$Distro）可以執行。", $title, "OK", "Warning") | Out-Null
  exit 1
}
if ($list -match '(?m)^admin\s') {
  $ans = [System.Windows.MessageBox]::Show("目前的帳號：`n$list`n`n要重設 admin 的密碼嗎？重設後 admin 會在所有裝置登出。", $title, "YesNo", "Question", "No")
  if ($ans -ne "Yes") { exit 0 }
}
$pw = Invoke-Lab "first-admin"
if ($pw -notmatch '^[A-Za-z0-9_-]{16}$') {
  [System.Windows.MessageBox]::Show("沒有成功：$pw", $title, "OK", "Warning") | Out-Null
  exit 1
}
try { Set-Clipboard -Value $pw } catch { }
$text = "帳號：admin`n暫時密碼：$pw`n（已複製到剪貼簿，不會再顯示）`n`n到 http://localhost:8080 按右上角「登入」，第一次登入要換成自己的密碼。`n其他人的帳號，登入後在同一個地方新增。"
[System.Windows.MessageBox]::Show($text, $title, "OK", "Information") | Out-Null
