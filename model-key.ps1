<#
  換模型主機的網址與金鑰，給坐在這台主機前面的人用（模型改走 Open WebUI 時）。
  不用貼上金鑰：在 Open WebUI 複製之後，本檔自己從剪貼簿讀，只顯示讀到幾個字，不顯示內容，也不寫進任何紀錄檔。
  用法：.\model-key.ps1 -Url http://<模型主機的 IP>:12000
#>
param(
  [Parameter(Mandatory = $true)][string]$Url,
  [string]$Distro = "Ubuntu-24.04",
  [string]$LinuxDir = "/root/agent-lab-starter"
)
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if ($Url -notmatch '^https?://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._/-]*)?$') { Write-Host "[失敗] 網址格式不對，要像 http://192.168.1.50:12000"; exit 1 }
$src = & wsl.exe --distribution $Distro --user root --exec wslpath -a "$PSScriptRoot"
if ($LASTEXITCODE -ne 0 -or -not $src) { Write-Host "[失敗] 讀不到 WSL（$Distro）"; exit 1 }
$src = "$src".Trim()

Write-Host ""
Write-Host "請到 Open WebUI（$Url）複製金鑰，照這個順序："
Write-Host "  1. 左下角頭像 → 設定 → 帳號 → API 金鑰 → 按「顯示」"
Write-Host "  2. 按那排黑點右邊的「眼睛」，金鑰會顯示出來（sk- 開頭）"
Write-Host "  3. 在金鑰上連點三下，整串變色後按 Ctrl+C"
Write-Host "不要按它的複製圖示：會打勾，但其實沒有複製到。"
Write-Host ""
Write-Host "複製好不用貼回來，這裡會自己讀到。等待中…（要取消就按 Ctrl+C）"

# 等剪貼簿出現金鑰。內容換成別的東西時說明是什麼情況，但不顯示內容
$last = $null
while ($true) {
  $clip = ""
  try { $clip = "$(Get-Clipboard -Raw)".Trim() } catch { }
  if ($clip -match '^sk-[A-Za-z0-9_-]{16,}$') { break }
  if ($null -ne $last -and $clip -ne $last) {
    if ($clip -match [string][char]0x2022) { Write-Host "  複製到的是一排黑點：還沒按「眼睛」。按了之後，再連點三下、Ctrl+C。" }
    elseif ($clip) { Write-Host "  複製到的不是金鑰（$($clip.Length) 個字）。請在 sk- 開頭那一串上連點三下，再按 Ctrl+C。" }
  }
  $last = $clip
  Start-Sleep -Milliseconds 700
}
Write-Host ""
Write-Host "讀到金鑰了：$($clip.Length) 個字，開頭是 sk-。開始測試…"

$OutputEncoding = New-Object System.Text.ASCIIEncoding
$clip | & wsl.exe --distribution $Distro --user root --exec bash "$src/tools/model_from_windows.sh" "$src" "$LinuxDir" "$Url"
if ($LASTEXITCODE -ne 0) {
  Write-Host "沒有成功，原因在上面。處理好之後，再執行一次同一行指令。"
  exit 1
}
try { Set-Clipboard -Value "（金鑰已經套用，剪貼簿已清空）" } catch { }
exit 0
