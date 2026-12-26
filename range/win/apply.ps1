# 靶場裡每次開機都會執行（由 C:\Lab\hook.ps1 呼叫，SYSTEM 身分）。已經套用過而且沒有變的部分會跳過。
# 這張光碟裡不放任何密碼：靶場裡的人讀得到它。
$ErrorActionPreference = 'Stop'
$Src, $Lab, $Did, $Restart = $PSScriptRoot.TrimEnd('\'), 'C:\Lab', @(), $false
$Agent = "${env:ProgramFiles(x86)}\ossec-agent"

function Say($text) {
  Add-Content "$Lab\setup.log" "$(Get-Date -Format s) $text"
  try { $p = New-Object System.IO.Ports.SerialPort 'COM1', 115200; $p.Encoding = [Text.Encoding]::UTF8; $p.Open(); $p.WriteLine("LAB:$text"); Start-Sleep -Milliseconds 300; $p.Close() } catch { }
}
function Run($exe, $arguments) {      # 外部程式的輸出另存：Windows PowerShell 會把錯誤輸出當成例外而中斷
  $p = Start-Process $exe -ArgumentList $arguments -Wait -PassThru -NoNewWindow -RedirectStandardOutput "$Lab\run.out" -RedirectStandardError "$Lab\run.err"
  if ($p.ExitCode -ne 0) { throw "$(Split-Path $exe -Leaf) $($arguments[0]) 結束代碼 $($p.ExitCode)：$((Get-Content "$Lab\run.out", "$Lab\run.err" -ErrorAction SilentlyContinue | Where-Object { $_ } | Select-Object -Last 3) -join ' / ')" }
}

try {
  $h = Get-Content "$Src\host.json" -Raw | ConvertFrom-Json

  # ---------- Sysmon：兩台都用同一個下載版，版本一致，論文才寫得清楚 ----------
  if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path "$Src\Sysmon64.exe")) { throw '光碟裡沒有 Sysmon64.exe，請重跑 ./range.sh win-install 下載' }
    Copy-Item "$Src\Sysmon64.exe" $Lab -Force
    $sig = Get-AuthenticodeSignature "$Lab\Sysmon64.exe"
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "Sysmon64.exe 的數位簽章不對（$($sig.Status)），不安裝" }
    Run "$Lab\Sysmon64.exe" @('-accepteula', '-i', "$Src\sysmon.xml")
    Run 'wevtutil.exe' @('sl', 'Microsoft-Windows-Sysmon/Operational', '/ms:134217728')
    Copy-Item "$Src\sysmon.xml" $Lab -Force
    $Restart = $true; $Did += 'Sysmon 已安裝'          # agent 啟動時還沒有這個事件頻道，要重新啟動才會開始讀
  } elseif (-not (Test-Path "$Lab\sysmon.xml") -or (Get-FileHash "$Lab\sysmon.xml").Hash -ne (Get-FileHash "$Src\sysmon.xml").Hash) {
    Run "$Lab\Sysmon64.exe" @('-c', "$Src\sysmon.xml")
    Copy-Item "$Src\sysmon.xml" $Lab -Force; $Did += 'Sysmon 設定已更新'
  }
  $ver = (Get-Item "$Lab\Sysmon64.exe").VersionInfo.FileVersion

  # ---------- Wazuh agent 設定 ----------
  $want = (Get-Content "$Src\ossec-win.conf" -Raw).Replace('MANAGER', $h.fw).Replace('AGENTNAME', $h.name).Trim()
  if ((Get-Content "$Agent\ossec.conf" -Raw).Trim() -ne $want) {
    Set-Content "$Agent\ossec.conf" $want -Encoding ascii; $Restart = $true; $Did += 'Wazuh agent 設定已更新'
  }
  if ($Restart) {
    for ($i = 0; $i -lt 60 -and (Get-Service WazuhSvc).Status -ne 'Running'; $i++) { Start-Sleep 3 }      # 剛開機時可能還在啟動，那時不能重新啟動
    Restart-Service WazuhSvc -Force
  }

  # ---------- 網域控制站：稽核目錄複寫 ----------
  if ($h.name -eq 'corp-dc') {
    Run 'auditpol.exe' @('/set', '/subcategory:{0CCE923B-69AE-11D9-BED3-505054503030}', '/success:enable')      # 目錄服務存取（4662）
    for ($i = 0; $i -lt 60 -and -not $dn; $i++) { try { $dn = (Get-ADDomain).DistinguishedName } catch { Start-Sleep 5 } }
    if (-not $dn) { throw '網域服務 5 分鐘內沒有就緒，沒有設定目錄複寫的稽核' }
    $everyone = [Security.Principal.SecurityIdentifier]'S-1-1-0'
    $acl = Get-Acl -Audit "AD:\$dn"
    $have = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone } | ForEach-Object { "$($_.ObjectType)" })
    # 三種「複寫目錄變更」權限：任何人用到就記一筆
    $need = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c' | Where-Object { $_ -notin $have })
    foreach ($g in $need) { $acl.AddAuditRule((New-Object System.DirectoryServices.ActiveDirectoryAuditRule $everyone, 'ExtendedRight', 'Success', ([Guid]$g))) }
    if ($need) { Set-Acl "AD:\$dn" $acl; $Did += '已稽核目錄複寫權限' }
  }

  # ---------- 自我測試：剛裝好或剛還原之後只做一次 ----------
  if (-not (Test-Path "$Lab\selftest.done")) {
    Set-Content "$Lab\selftest.done" (Get-Date -Format s)
    Start-Sleep 15                    # 等 agent 連上 Wazuh，再等它開始讀事件
    for ($i = 0; $i -lt 60 -and -not (Select-String "$Agent\wazuh-agent.state" -Pattern "status='connected'" -SimpleMatch -Quiet -ErrorAction SilentlyContinue); $i++) { Start-Sleep 5 }
    Start-Sleep 30
    # 開啟一次 LSASS 的控制代碼就關掉，不讀任何內容；Sysmon 應該記下來，Wazuh 應該告警（規則 105021）
    # 用 get_Handle() 而不是 .Handle：PowerShell 讀屬性出錯時不會報錯，會誤以為成功
    try { $p = Get-Process lsass; [void]$p.get_Handle(); $p.Dispose(); Say 'SELFTEST 已開啟一次 LSASS 的控制代碼' }
    catch { Say "SELFTEST LSASS 受保護，開不了（$($_.Exception.InnerException.Message)）" }
  }
  Say "CONF OK $($h.version) Sysmon $ver $(if ($Did) { $Did -join '；' } else { '沒有變動' })"
} catch { Say "CONF FAIL $_" }
finally { Set-Content "$Lab\applied.txt" (Get-Date -Format s) }      # 員工電腦等這個檔案出現才加入網域並重開機
