<#
.SYNOPSIS
  更新已經裝好的環境。不需要系統管理員權限，不會跳出 Windows 權限視窗，適合遠端操作。
.DESCRIPTION
  只做兩件事：把這個資料夾的程式碼同步進 WSL，再執行 ./lab.sh update。
  不碰防火牆、Windows 功能與開機自動啟動；要改那些，仍要用 install-windows.ps1（需要系統管理員）。
#>
param([string]$Distro = "Ubuntu-24.04", [string]$LinuxDir = "/root/agent-lab-starter")
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Get-SourceStamp {
  # 本資料夾（Windows 端套件）最新的修改時間（epoch 秒），用來判斷 WSL 內是否落後
  # .claude 與 CLAUDE.local.md 是 Claude Code 在這台主機的本機設定（例如按「不再詢問」就會寫入），不算套件程式碼
  $files = Get-ChildItem -Path $PSScriptRoot -Recurse -File -ErrorAction SilentlyContinue |
           Where-Object { $_.FullName -notmatch '\\(deploy-logs|\.git|\.claude|ai-audit|__pycache__)\\' -and $_.Name -notmatch '^(deploy-report|CLAUDE\.local\.md$)' }
  # Windows PowerShell 5.1 的 Measure-Object -Maximum 不接受日期，改用排序
  $newest = ($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
  if (-not $newest) { return 0 }
  return [int64]([DateTimeOffset]$newest).ToUnixTimeSeconds()
}

if ($LinuxDir -notmatch '^/[A-Za-z0-9._/-]+$') { Write-Host "[失敗] LinuxDir 格式不對"; exit 1 }
$srcLinux = (& wsl.exe --distribution $Distro --user root --exec wslpath -a "$PSScriptRoot")
if ($LASTEXITCODE -ne 0 -or -not $srcLinux) { Write-Host "[失敗] 讀不到 WSL（$Distro）"; exit 1 }
$srcLinux = "$srcLinux".Trim()
$stamp = Get-SourceStamp
& wsl.exe --distribution $Distro --user root --exec bash "$srcLinux/tools/sync_from_windows.sh" "$srcLinux" "$LinuxDir" "$stamp"
if ($LASTEXITCODE -ne 0) { Write-Host "[失敗] 更新沒有完成"; exit 1 }
Write-Host "[完成] 已更新。接著執行 .\verify-windows.ps1 -Stage Post -WithModel"
exit 0
