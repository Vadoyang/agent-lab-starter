#Requires -Version 5.1
<#
.SYNOPSIS
  AI Agent 治理藍隊實驗環境：Windows 端的佈署前檢查（Pre）與佈署後驗收（Post）

.DESCRIPTION
  給人看，也給自動化佈署代理（例如 Codex）當「完成證據」。每一項檢查都輸出：
  id、說明、是否必要、結果（pass/fail/warn/skip）、證據。結果同時寫成 JSON 檔。

  -Stage Pre   只讀取、不做任何變更：Windows 版本、虛擬化、記憶體、磁碟、WSL 狀態、
               是否待重新開機、是否已裝 Docker Desktop、模型主機連不連得到、下載來源連不連得到。
  -Stage Post  Windows 端（.wslconfig、systemd、防火牆、排程工作、入口網站可連）
               ＋呼叫 WSL 內的 ./lab.sh verify（環境本身的逐項驗收），合併成一份報告。

.PARAMETER Stage
  Pre 或 Post。

.PARAMETER LlmUrl
  模型服務位址（例如 http://192.168.1.50:11434），Pre 會測試連線，Post 不需要。

.PARAMETER Model
  模型名稱（與 .env 的 MODEL 相同，例如 gemma4:31b）。Pre 時與 -LlmUrl 一起給，會確認模型主機已經下載這個模型（W13）。

.PARAMETER WithModel
  Post 時另外跑一次良性冒煙測試（需要模型在線）。

.PARAMETER WslDir
  WSL 虛擬磁碟要放（或已經放）的資料夾，例如 D:\agentlab\wsl；與 install-windows.ps1 -WslDir 相同。
  不給時沿用 install-windows.ps1 記下的 deploy-logs\wsl-dir.txt；兩者都沒有＝系統碟。
  Pre：W04 檢查這個磁碟的剩餘空間，W14 檢查這個位置能不能用；Post：P12 確認發行版真的裝在這裡。

.PARAMETER Report
  報告 JSON 的輸出路徑，預設寫在本資料夾：deploy-report-<stage>.json。

.EXAMPLE
  .\verify-windows.ps1 -Stage Pre -LlmUrl http://192.168.1.50:11434 -Model gemma4:31b
  .\verify-windows.ps1 -Stage Pre -LlmUrl http://192.168.1.50:11434 -Model gemma4:31b -WslDir D:\agentlab\wsl
  .\verify-windows.ps1 -Stage Post -WithModel

.NOTES
  〔待實機驗證〕本檔尚未在實體 Windows 11 主機上執行過。
  Pre 不需要系統管理員權限；Post 的防火牆與排程工作查詢在非管理員下可能讀不到，會標成 warn。
#>
param(
  [ValidateSet("Pre", "Post")][string]$Stage = "Pre",
  [string]$LlmUrl = "",
  [string]$Model = "",
  [switch]$WithModel,
  [string]$Distro = "Ubuntu-24.04",
  [string]$WslDir = "",
  [string]$Report = ""
)

$ErrorActionPreference = "Continue"
$env:WSL_UTF8 = "1"
$LinuxDir = "/root/agent-lab-starter"
$Ports = @(8080, 3000, 8443, 8444)
$checks = New-Object System.Collections.ArrayList
if (-not $Report) { $Report = Join-Path $PSScriptRoot ("deploy-report-" + $Stage.ToLower() + ".json") }
# WSL 虛擬磁碟位置：參數優先，否則沿用 install-windows.ps1 記下的位置
$WslDirMarker = Join-Path $PSScriptRoot "deploy-logs\wsl-dir.txt"
$wslDirSource = "參數 -WslDir"
if (-not $WslDir -and (Test-Path -LiteralPath $WslDirMarker)) {
  $WslDir = (Get-Content -LiteralPath $WslDirMarker -Raw).Trim()
  $wslDirSource = "deploy-logs\wsl-dir.txt"
}

# 每個檢查未通過時對應的修法代碼（repair-windows.ps1 依此自動修；M 開頭＝需要人）
#   WF*＝Windows 端可自動修；WSL＝交給 WSL 內 ./lab.sh repair auto；M*＝需要人
$FixMap = @{
  W01 = "M-WINVER"; W02 = "M-BIOS"; W03 = "M-HW"; W04 = "M-DISK"; W06 = "INSTALL"; W07 = "M-DOCKERDESKTOP"
  W09 = "M19"; W10 = "M13"; W11 = "M-ADMIN"; W12 = "M20"; W13 = "M13"; W14 = "M-WSLDIR"
  P01 = "INSTALL"; P02 = "WF4"; P03 = "WF7"; P04 = "WF2"; P05 = "WF3"; P06 = "WF1"; P07 = "WF1"; P08 = "WF1"
  P09 = "WF6"; P10 = "WF1"; P11 = "WF5"; P12 = "M-WSLDIR"
  B07 = "M16"; C11 = "M13"; C13 = "M13"
  C05 = "M21"; C07 = "M21"; C08 = "M21"; C09 = "M21"; C10 = "M21"; C14 = "M21"; C15 = "M21"; B10 = "M21"; B11 = "M21"
}
function Add-Check($id, $desc, [bool]$required, $result, $evidence) {
  $fix = $null
  if ($result -ne "pass" -and $result -ne "skip") {
    $fix = if ($FixMap.ContainsKey($id)) { $FixMap[$id] } elseif ($id -match '^[BC]\d\d$') { "WSL" } else { $null }
  }
  [void]$checks.Add([ordered]@{ id = $id; desc = $desc; required = $required; result = $result; evidence = $evidence; fix = $fix })
}
function Get-SourceStamp {
  # 與 install-windows.ps1 相同：不算 Claude Code 的本機設定（.claude、CLAUDE.local.md）與一直在寫的操作稽核（ai-audit）
  $files = Get-ChildItem -Path $PSScriptRoot -Recurse -File -ErrorAction SilentlyContinue |
           Where-Object { $_.FullName -notmatch '\\(deploy-logs|\.git|\.claude|ai-audit|__pycache__)\\' -and $_.Name -notmatch '^(deploy-report|CLAUDE\.local\.md$)' }
  $newest = ($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
  if (-not $newest) { return 0 }
  return [int64]([DateTimeOffset]$newest).ToUnixTimeSeconds()
}
function PF([bool]$ok) { if ($ok) { "pass" } else { "fail" } }
function Get-Distros {
  $raw = & wsl.exe --list --quiet 2>$null
  if ($LASTEXITCODE -ne 0 -or -not $raw) { return @() }
  return @($raw | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ })
}
function Test-Tcp($hostName, [int]$port) {
  try {
    $c = New-Object System.Net.Sockets.TcpClient
    $iar = $c.BeginConnect($hostName, $port, $null, $null)
    $ok = $iar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected
    $c.Close(); return $ok
  } catch { return $false }
}
function Get-LanIp {
  $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
         Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.PrefixOrigin -ne 'WellKnown' } |
         Select-Object -First 1).IPAddress
  return $ip
}
function Test-Http($url) {
  try {
    $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 10
    return @{ ok = ($r.StatusCode -lt 400); status = $r.StatusCode }
  } catch { return @{ ok = $false; status = $_.Exception.Message } }
}
function Test-HttpLocalhost($url) {
  # 像瀏覽器一樣同時試 IPv6 與 IPv4。WSL mirrored 模式不支援 ::1，Windows PowerShell 5.1 的 Invoke-WebRequest
  # 會先卡在 ::1 約 21 秒才改試 IPv4 而誤判連不到。網址、10 秒上限、狀態碼 < 400 的條件與 Test-Http 相同。
  $out = (& curl.exe -s -L -o NUL -m 10 -w '%{http_code} exit=%{exitcode}' $url | Out-String).Trim()
  $code = 0; [void][int]::TryParse(($out -split ' ')[0], [ref]$code)
  return @{ ok = ($LASTEXITCODE -eq 0 -and $code -ge 200 -and $code -lt 400); status = $(if ($code) { $code } else { "連不到（curl $out）" }) }
}
# ---- WSL 虛擬磁碟位置：與 install-windows.ps1 相同的判斷 ----
function Get-NormPath([string]$p) {
  $f = [IO.Path]::GetFullPath($p)
  if ($f.Length -gt 3) { $f = $f.TrimEnd('\') }   # 磁碟根目錄保留成 D:\
  return $f
}
function Test-UnderDir([string]$path, [string]$dir) {
  if (-not $path -or -not $dir) { return $false }
  $p = Get-NormPath $path
  $d = Get-NormPath $dir
  return ($p -ieq $d) -or $p.StartsWith($d.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}
function Get-DistroBasePath([string]$name) {
  $root = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss"
  if (-not (Test-Path $root)) { return $null }
  foreach ($k in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
    if ($p -and $p.DistributionName -eq $name -and $p.BasePath) { return ([string]$p.BasePath -replace '^\\\\\?\\', '') }
  }
  return $null
}
function Test-WslDirTarget([string]$dir) {
  # 回傳 $null＝可以用；否則回傳不能用的原因
  if ($dir -notmatch '^[A-Za-z]:[\\/]') { return "要寫完整路徑，例如 D:\agentlab\wsl（目前是：$dir）" }
  $full = Get-NormPath $dir
  $drv = $full.Substring(0, 2).ToUpper()
  $ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drv'" -ErrorAction SilentlyContinue
  if (-not $ld) { return "找不到 $drv 磁碟" }
  if ([int]$ld.DriveType -ne 3) { return "$drv 不是本機固定磁碟（隨身碟、網路磁碟不能放 WSL 虛擬磁碟）" }
  if ($ld.FileSystem -notin @("NTFS", "ReFS")) { return "$drv 的檔案系統是 $($ld.FileSystem)；WSL 虛擬磁碟要放在 NTFS 磁碟" }
  if (Test-UnderDir $full $PSScriptRoot) { return "不能放在套件資料夾（$PSScriptRoot）裡面：安裝時會把整個套件資料夾複製進 WSL" }
  $probe = $full
  while ($probe -and -not (Test-Path -LiteralPath $probe)) { $probe = Split-Path $probe -Parent }
  if ($probe) {
    $attr = (Get-Item -LiteralPath $probe -Force).Attributes
    if ($attr -band ([IO.FileAttributes]::Compressed -bor [IO.FileAttributes]::Encrypted)) {
      return "$probe 是壓縮或加密的資料夾；WSL 虛擬磁碟不能放在壓縮或加密的位置"
    }
  }
  return $null
}

$isAdmin = $false
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

if ($Stage -eq "Pre") {
  # ---------------------------------------------------------------- 佈署前檢查（不做任何變更）
  $os = Get-CimInstance Win32_OperatingSystem
  $build = [int]$os.BuildNumber
  Add-Check "W01" "Windows 11 22H2 以上（組建 ≥ 22621，mirrored 網路需要）" $true (PF ($build -ge 22621)) "$($os.Caption) build $build"
  $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
  $cs = Get-CimInstance Win32_ComputerSystem
  $virt = $cpu.VirtualizationFirmwareEnabled -or $cs.HypervisorPresent
  Add-Check "W02" "BIOS 已開啟虛擬化（或 Hyper-V 已在執行）" $true (PF $virt) "VirtualizationFirmwareEnabled=$($cpu.VirtualizationFirmwareEnabled) HypervisorPresent=$($cs.HypervisorPresent) CPU=$($cpu.Name) cores=$($cpu.NumberOfCores) threads=$($cpu.NumberOfLogicalProcessors)"
  $memGB = [math]::Round($os.TotalVisibleMemorySize / 1MB)
  Add-Check "W03" "記憶體 ≥ 48 GB（WSL 分 40 GB，Windows 留其餘）" $true (PF ($memGB -ge 48)) "約 $memGB GB"
  # WSL 虛擬磁碟（Docker 映像與資料）所在的磁碟：已安裝的位置 → -WslDir → 系統碟
  $base = Get-DistroBasePath $Distro
  if ($base -and $base -match '^[A-Za-z]:') { $diskOf = $base; $basis = "已安裝的 $Distro（$base）" }
  elseif ($WslDir -and $WslDir -match '^[A-Za-z]:') { $diskOf = $WslDir; $basis = "WslDir（$wslDirSource）" }
  else { $diskOf = $env:SystemDrive; $basis = "系統碟（未指定 WslDir）" }
  $dl = $diskOf.Substring(0, 1).ToUpper()
  $drive = Get-PSDrive -Name $dl -ErrorAction SilentlyContinue
  $freeGB = if ($drive) { [math]::Round($drive.Free / 1GB) } else { 0 }
  Add-Check "W04" "WSL 虛擬磁碟所在的磁碟剩餘空間 ≥ 80 GB（Docker 映像與 Wazuh、資料庫的資料）" $true (PF ($freeGB -ge 80)) "$($dl): 剩 $freeGB GB；依據：$basis"
  if ($WslDir) {
    $why = Test-WslDirTarget $WslDir
    if (-not $why -and $base -and -not (Test-UnderDir $base $WslDir)) {
      $why = "$Distro 已經裝在 $base；-WslDir 只對新安裝有效，不會搬動已安裝的發行版"
    }
    Add-Check "W14" "WSL 虛擬磁碟位置可以用（$WslDir：本機 NTFS 磁碟、不在套件資料夾內、沒有壓縮或加密）" $true (PF (-not $why)) $(if ($why) { "$why（來源：$wslDirSource）" } else { "可以用（來源：$wslDirSource）" })
  }
  $pending = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
             (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
  Add-Check "W05" "目前沒有待重新開機的更新" $false $(if ($pending) { "warn" } else { "pass" }) "RebootPending=$pending"
  & wsl.exe --version *> $null
  $wslOk = ($LASTEXITCODE -eq 0)
  $distros = Get-Distros
  Add-Check "W06" "WSL 狀態（未安裝也可以，install-windows.ps1 會裝；首次安裝需重開機）" $false $(if ($wslOk) { "pass" } else { "warn" }) "wsl_installed=$wslOk distros=$($distros -join ',')"
  $dd = Test-Path "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
  Add-Check "W07" "沒有安裝 Docker Desktop（避免與 WSL 內的 Docker Engine 搶 docker 指令）" $true (PF (-not $dd)) "docker_desktop_installed=$dd"
  Add-Check "W08" "本資料夾是完整的套件（有 install-windows.ps1 與 install.sh）" $true `
    (PF ((Test-Path (Join-Path $PSScriptRoot "install.sh")) -and (Test-Path (Join-Path $PSScriptRoot "install-windows.ps1")))) "$PSScriptRoot"
  $net = @{}
  foreach ($h in @("download.docker.com", "registry-1.docker.io", "pypi.org", "github.com")) { $net[$h] = Test-Tcp $h 443 }
  Add-Check "W09" "下載來源連得到（Docker、映像檔、Python 套件）" $true (PF (-not ($net.Values -contains $false))) $net
  if ($LlmUrl) {
    try { $u = [Uri]$LlmUrl; $ok = Test-Tcp $u.Host $u.Port } catch { $ok = $false }
    $models = Test-Http ($LlmUrl.TrimEnd('/') + "/v1/models")
    Add-Check "W10" "模型服務連得到（$LlmUrl）" $true (PF ($ok -and $models.ok)) "tcp=$ok /v1/models=$($models.status)"
    if ($Model -and $models.ok) {
      # 只看 /v1/models 回 200 不夠：模型名稱打錯或模型主機沒 pull 時仍是 200，要到真的呼叫才失敗
      $ids = @()
      try {
        $j = Invoke-RestMethod -Uri ($LlmUrl.TrimEnd('/') + "/v1/models") -UseBasicParsing -TimeoutSec 10
        $ids = @($j.data | ForEach-Object { [string]$_.id })
      } catch { $ids = @() }
      # Ollama 對沒寫標籤的名稱會補 :latest（gemma4 → gemma4:latest）
      $has = ($ids -contains $Model) -or (($Model -notmatch ':') -and ($ids -contains ($Model + ":latest")))
      $seen = if ($ids.Count) { ($ids | Select-Object -First 8) -join ", " } else { "（清單是空的）" }
      Add-Check "W13" "模型主機已下載 $Model（未下載請在模型主機執行 ollama pull $Model）" $true (PF $has) "可用的模型：$seen"
    } elseif ($Model) {
      Add-Check "W13" "模型主機是否已下載 $Model（模型服務連不到，無法檢查，見 W10）" $false "skip" "未測試"
    }
  } else {
    Add-Check "W10" "模型服務連線（未提供 -LlmUrl，略過）" $false "skip" "未測試"
  }
  Add-Check "W11" "以系統管理員身分執行（install-windows.ps1 需要）" $false $(if ($isAdmin) { "pass" } else { "warn" }) "admin=$isAdmin"
  $busy = @($Ports | Where-Object { Test-Tcp "127.0.0.1" $_ })
  $res = if ($busy.Count -eq 0) { "pass" } elseif ($distros -contains $Distro) { "warn" } else { "fail" }
  Add-Check "W12" "8080／3000／8443／8444 尚未被其他程式占用（重跑安裝時若是本環境自己在用則為 warn）" $true $res "in_use=$($busy -join ',')"
}
else {
  # ---------------------------------------------------------------- 佈署後驗收
  $distros = Get-Distros
  Add-Check "P01" "WSL 發行版 $Distro 已安裝" $true (PF ($distros -contains $Distro)) "distros=$($distros -join ',')"
  $base = Get-DistroBasePath $Distro
  $baseText = if ($base) { $base } else { "讀不到（登錄檔沒有這個發行版的位置）" }
  if ($WslDir) {
    # 讀不到位置＝無法確認（warn，不擋整體結果）；讀得到但不在指定位置＝fail
    $res = if (-not $base) { "warn" } elseif (Test-UnderDir $base $WslDir) { "pass" } else { "fail" }
    Add-Check "P12" "WSL 虛擬磁碟在指定的位置（$WslDir）" $true $res "實際位置：$baseText；指定來源：$wslDirSource"
  } else {
    Add-Check "P12" "WSL 虛擬磁碟位置（未指定 WslDir，只記錄）" $false "skip" "實際位置：$baseText"
  }
  $cfgPath = Join-Path $env:USERPROFILE ".wslconfig"
  $cfg = if (Test-Path $cfgPath) { Get-Content $cfgPath -Raw } else { "" }
  # hostAddressLoopback=true 會讓容器經主機的區網 IP 連到 Windows 的服務（2026-12-24 實機：對照組連得到 445），不可開啟
  $loopback = $cfg -match '(?im)^\s*hostAddressLoopback\s*=\s*true'
  Add-Check "P02" ".wslconfig 設定 mirrored 網路、記憶體上限、閒置不關機，且沒有開啟 hostAddressLoopback" $true `
    (PF (($cfg -match 'networkingMode=mirrored') -and ($cfg -match 'memory=') -and ($cfg -match 'vmIdleTimeout=-1') -and -not $loopback)) `
    $(if ($loopback) { "$cfgPath：hostAddressLoopback=true 會讓容器連到主機的服務" } else { "$cfgPath" })
  $pid1 = (& wsl.exe --distribution $Distro --user root -- bash -c "ps -p 1 -o comm=" 2>$null | Out-String).Trim()
  Add-Check "P03" "WSL 內 systemd 已啟用（Docker 服務需要）" $true (PF ($pid1 -eq "systemd")) "pid1=$pid1"
  if (Get-Command Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {
    $rules = @($Ports | ForEach-Object { [bool](Get-NetFirewallHyperVRule -Name "AgentLab-$_" -ErrorAction SilentlyContinue) })
    $res = if (-not ($rules -contains $false)) { "pass" } elseif (-not $isAdmin) { "warn" } else { "fail" }
    Add-Check "P04" "Hyper-V 防火牆已開 8080／3000／8443／8444（區網連入用）" $true $res "rules=$($rules -join ',') admin=$isAdmin"
  } else {
    Add-Check "P04" "Hyper-V 防火牆指令不存在" $true "warn" "區網其他電腦可能連不到"
  }
  $task = Get-ScheduledTask -TaskName "AgentLab-WSL-Autostart" -ErrorAction SilentlyContinue
  Add-Check "P05" "登入後自動啟動的排程工作已建立" $false $(if ($task) { "pass" } else { "warn" }) "task=$([bool]$task)"
  $local = Test-HttpLocalhost "http://localhost:8080/api/config"
  # 同時從 WSL 內部測：內部通、Windows 不通＝網路轉送問題（WF5）；內部也不通＝服務問題（WF1）
  $inner = (& wsl.exe --distribution $Distro --user root -- bash -c "curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/api/config" 2>$null | Out-String).Trim()
  if ($local.ok) {
    Add-Check "P06" "本機瀏覽器連得到入口網站（http://localhost:8080）" $true "pass" "status=$($local.status)"
  } elseif ($inner -eq "200") {
    Add-Check "P11" "入口網站在 WSL 內正常，但 Windows 連不到（網路轉送問題）" $true "fail" "windows=$($local.status) wsl=$inner"
  } else {
    Add-Check "P06" "本機瀏覽器連得到入口網站（http://localhost:8080）" $true "fail" "windows=$($local.status) wsl=$inner"
  }
  # P07：區網連入的前提。mirrored 模式下主機不能用自己的區網 IP 連進 WSL（要開 hostAddressLoopback，
  # 但那會讓容器連到主機的服務，見 P02），所以檢查入口網站的埠是否對所有網路介面開放；
  # 防火牆規則由 P04 檢查。真正的區網測試仍要用另一台電腦開 http://<區網IP>:8080。
  $lan = Get-LanIp
  $bind = (& wsl.exe --distribution $Distro --user root -- bash -lc "cd $LinuxDir && docker compose port portal 8080" 2>$null | Out-String).Trim()
  $openAll = $bind -match '^(0\.0\.0\.0|\[::\]|::):\d+$'
  Add-Check "P07" "入口網站對所有網路介面開放（區網連入的前提；請另用一台電腦開 http://${lan}:8080 確認）" $true (PF $openAll) "bind=$bind lan=$lan"
  $g = Test-HttpLocalhost "http://localhost:3000/api/health"
  Add-Check "P08" "Grafana 可連（http://localhost:3000）" $true (PF $g.ok) "status=$($g.status)"
  # WSL 內的程式碼是否與本資料夾同步（本資料夾較新＝改過但沒同步進去）
  $src = Get-SourceStamp
  $synced = (& wsl.exe --distribution $Distro --user root -- bash -c "cat $LinuxDir/.synced_src_mtime 2>/dev/null" 2>$null | Out-String).Trim()
  $syncedN = 0; [void][int64]::TryParse($synced, [ref]$syncedN)
  Add-Check "P09" "WSL 內的程式碼與本資料夾同步" $true (PF ($src -le $syncedN + 2)) "windows=$src wsl=$synced"

  # WSL 內的逐項驗收
  $arg = if ($WithModel) { "--with-model" } else { "" }
  & wsl.exe --distribution $Distro --user root -- bash -lc "cd $LinuxDir && ./lab.sh verify $arg" | Out-Host
  $json = (& wsl.exe --distribution $Distro --user root -- bash -lc "cat $LinuxDir/results/verify-latest.json" 2>$null | Out-String)
  try {
    $inner = $json | ConvertFrom-Json
    foreach ($c in $inner.checks) { Add-Check $c.id $c.desc ([bool]$c.required) $c.result $c.evidence }
  } catch {
    Add-Check "P10" "WSL 內的驗收報告可讀取（$LinuxDir/results/verify-latest.json）" $true "fail" "讀不到或格式錯誤"
  }
}

$failed = @($checks | Where-Object { $_.required -and $_.result -eq "fail" } | ForEach-Object { $_.id })
$warned = @($checks | Where-Object { $_.result -eq "warn" } | ForEach-Object { $_.id })
$out = [ordered]@{
  stage = $Stage
  generated = (Get-Date).ToString("s")
  computer = $env:COMPUTERNAME
  overall = $(if ($failed.Count -eq 0) { "PASS" } else { "FAIL" })
  failed_required = $failed
  warnings = $warned
  fixes_suggested = @($checks | Where-Object { $_.fix } | ForEach-Object { $_.fix } | Sort-Object -Unique)
  next_step = $(if ($failed.Count -eq 0) { "完成" } else { ".\repair-windows.ps1 -Auto（自動修復可修的項目，M 開頭需要人）" })
  checks = $checks
}
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($Report, ($out | ConvertTo-Json -Depth 6), $utf8NoBom)

foreach ($c in $checks) {
  $mark = $c.result.ToUpper().PadRight(4)
  $req = if ($c.required) { "*" } else { " " }
  $color = switch ($c.result) { "pass" { "Green" } "fail" { "Red" } "warn" { "Yellow" } default { "Gray" } }
  $fx = if ($c.fix) { "  → $($c.fix)" } else { "" }
  Write-Host "[$mark] $($c.id) $req $($c.desc)$fx" -ForegroundColor $color
}
Write-Host ""
Write-Host "整體：$($out.overall)（* 為必要項）  未通過的必要項：$(if ($failed.Count) { $failed -join ', ' } else { '無' })  警告：$(if ($warned.Count) { $warned -join ', ' } else { '無' })"
Write-Host "報告：$Report"
if ($failed.Count -eq 0) { exit 0 } else { exit 1 }
