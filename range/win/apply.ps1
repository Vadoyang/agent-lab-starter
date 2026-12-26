# 靶場裡每次開機都會執行（由 C:\Lab\hook.ps1 呼叫，SYSTEM 身分）。已經套用過而且沒有變的部分會跳過。
# 這張光碟裡不放任何密碼：靶場裡的人讀得到它。
$ErrorActionPreference = 'Stop'
$Src, $Lab, $Did, $Bad, $Restart = $PSScriptRoot.TrimEnd('\'), 'C:\Lab', @(), @(), $false
$Agent = "${env:ProgramFiles(x86)}\ossec-agent"

function Say($text) {
  Add-Content "$Lab\setup.log" "$(Get-Date -Format s) $text"
  try { $p = New-Object System.IO.Ports.SerialPort 'COM1', 115200; $p.Encoding = [Text.Encoding]::UTF8; $p.Open(); $p.WriteLine("LAB:$text"); Start-Sleep -Milliseconds 300; $p.Close() } catch { }
}
function Run($exe, $arguments) {      # 外部程式的輸出另存：Windows PowerShell 會把錯誤輸出當成例外而中斷
  $p = Start-Process $exe -ArgumentList $arguments -Wait -PassThru -NoNewWindow -RedirectStandardOutput "$Lab\run.out" -RedirectStandardError "$Lab\run.err"
  if ($p.ExitCode -ne 0) { throw "$(Split-Path $exe -Leaf) $($arguments[0]) 結束代碼 $($p.ExitCode)：$((Get-Content "$Lab\run.out", "$Lab\run.err" -ErrorAction SilentlyContinue | Where-Object { $_ } | Select-Object -Last 3) -join ' / ')" }
}

# Sysmon 15.31 在這兩台第一次登記事件頻道會失敗（wevtutil im 回 4201），然後把頻道清掉、結束。重開機後又從頭來，所以還是失敗
# （2026-12-26 ML30 的程序紀錄：三次安裝都是 um、im、um）。別人遇到同樣狀況時，同一次開機內再裝一次就成功：
# https://learn.microsoft.com/answers/questions/5773393 。所以在同一次開機內重試。舊版第二次會成功，是因為第一次失敗後頻道還登記著〔推論〕；
# 第 3、5 次就先用它自己的事件定義檔把頻道登記起來再裝，第 5 次另外先停用頻道，避免「剛清除就重新登記」互相衝突。
function InstallSysmon {
  $ch = 'Microsoft-Windows-Sysmon/Operational'
  $man, $copy, $n, $size = "$env:windir\SystemTemp\sysmon-rs-manifest.man", "$Lab\sysmon.man", 0, 0
  foreach ($wait in 0, 1, 5, 20, 60, 120) {
    $n++; Start-Sleep $wait
    $first = ''
    if ($n -in 3, 5 -and (Test-Path $copy)) {
      try { Run 'wevtutil.exe' @('im', $copy); $first = '（先登記頻道：成功）' } catch { $first = '（先登記頻道：也失敗）' }
      if ($n -eq 5) { try { Run 'wevtutil.exe' @('sl', $ch, '/e:false') } catch { } }
    }
    $p = Start-Process "$Lab\Sysmon64.exe" -ArgumentList '-accepteula', '-i', "$Src\sysmon.xml" -PassThru -NoNewWindow -RedirectStandardOutput "$Lab\run.out" -RedirectStandardError "$Lab\run.err"
    [void]$p.Handle                    # 不先取控制代碼，結束後會讀不到結束代碼
    while (-not $p.WaitForExit(20)) {  # 事件定義檔只存在不到兩秒；大小不再變了才複製一份
      if (Test-Path $copy) { continue }
      $now = (Get-Item $man -ErrorAction SilentlyContinue).Length
      if ($now -and $now -eq $size) { Copy-Item $man $copy -ErrorAction SilentlyContinue }
      $size = $now
    }
    for ($i = 0; $p.ExitCode -eq 0 -and $i -lt 10; $i++) { if ((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -eq 'Running') { return $n }; Start-Sleep 1 }
    $code = [regex]::Match("$(Get-Content "$Lab\run.out", "$Lab\run.err" -ErrorAction SilentlyContinue)", 'exit (\d+)').Groups[1].Value
    Say "SYSMON 第 $n 次安裝失敗${first}：結束代碼 $($p.ExitCode)$(if ($code) { "，wevtutil $code" })"
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { try { Run "$Lab\Sysmon64.exe" @('-u', 'force') } catch { } }      # 裝到一半的先移除
  }
  # 還是不行：留下判斷原因需要的資料
  $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $key = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\$ch" -ErrorAction SilentlyContinue
  $etw = @(logman.exe query -ets)
  $own = try { "$((Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State)" } catch { '沒有這項功能' }
  Say "SYSMON 診斷：Windows $($os.CurrentBuild).$($os.UBR)；頻道$(if ($key) { "已登記 Enabled=$($key.Enabled) Isolation=$($key.Isolation) 發行者 $($key.OwningPublisher)" } else { '沒有登記' })；追蹤工作階段約 $($etw.Count - 5) 個，其中 Sysmon $(@($etw -match 'Sysmon').Count) 個；Windows 內建的 Sysmon：$own；取得事件定義檔：$(Test-Path $copy)"
  throw "試了 $n 次都沒有裝好"
}

# 任何人用到「複寫目錄變更」的權限就記一筆；規則 105005 看的就是這些紀錄。有改才回傳說明
function AuditReplication {
  Run 'auditpol.exe' @('/set', '/subcategory:{0CCE923B-69AE-11D9-BED3-505054503030}', '/success:enable')      # 目錄服務存取（4662）
  for ($i = 0; $i -lt 60 -and -not $dom; $i++) { try { $dom = Get-ADDomain } catch { Start-Sleep 5 } }
  if (-not $dom) { throw '網域服務 5 分鐘內沒有就緒' }
  $dn, $everyone = $dom.DistinguishedName, [Security.Principal.SecurityIdentifier]'S-1-1-0'
  $guids = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c'
  # 剛開機時，AD 模組在網域服務就緒之前載入，就不會自動建立 AD: 磁碟機（2026-12-26 在 ML30 遇過），要自己補。
  # 用 AD: 不行就直接走 LDAP，只寫稽核清單。兩種寫法都要讀回來確認才算數
  foreach ($way in 'AD', 'LDAP') {
    try {
      if ($way -eq 'AD' -and -not (Get-PSDrive AD -ErrorAction SilentlyContinue)) { [void](New-PSDrive -Name AD -PSProvider ActiveDirectory -Root '' -Server $dom.PDCEmulator) }
      foreach ($pass in 1, 2) {
        if ($way -eq 'AD') { $acl = Get-Acl -Audit "AD:\$dn" }
        else { $de = New-Object System.DirectoryServices.DirectoryEntry "LDAP://localhost/$dn"; $de.PsBase.Options.SecurityMasks = 'Sacl'; $acl = $de.PsBase.ObjectSecurity }
        $have = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone } | ForEach-Object { "$($_.ObjectType)" })
        $need = @($guids | Where-Object { $_ -notin $have })
        if (-not $need) { if ($pass -eq 2) { return "已稽核目錄複寫權限（$way）" } else { return } }
        if ($pass -eq 2) { throw '寫入後讀不到剛加的稽核' }
        foreach ($g in $need) { $acl.AddAuditRule((New-Object System.DirectoryServices.ActiveDirectoryAuditRule $everyone, 'ExtendedRight', 'Success', ([Guid]$g))) }
        if ($way -eq 'AD') { Set-Acl "AD:\$dn" $acl } else { $de.PsBase.CommitChanges() }
      }
    } catch { $why += "$way 寫法：$_ " }
  }
  throw $why
}

try {
  $h = Get-Content "$Src\host.json" -Raw | ConvertFrom-Json

  # ---------- Sysmon：兩台都用同一個下載版，版本一致，論文才寫得清楚。裝不好也要繼續做後面的設定 ----------
  try {
    if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
      if (-not (Test-Path "$Src\Sysmon64.exe")) { throw '光碟裡沒有 Sysmon64.exe，請重跑 ./range.sh win-install 下載' }
      Copy-Item "$Src\Sysmon64.exe" $Lab -Force
      $sig = Get-AuthenticodeSignature "$Lab\Sysmon64.exe"
      if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "Sysmon64.exe 的數位簽章不對（$($sig.Status)），不安裝" }
      $n = InstallSysmon
      Copy-Item "$Src\sysmon.xml" $Lab -Force
      $Restart = $true; $Did += "Sysmon 已安裝（第 $n 次成功）"          # agent 啟動時還沒有這個事件頻道，要重新啟動才會開始讀
      try { Run 'wevtutil.exe' @('sl', 'Microsoft-Windows-Sysmon/Operational', '/ms:134217728') } catch { $Did += 'Sysmon 紀錄檔維持預設大小' }
    } elseif (-not (Test-Path "$Lab\sysmon.xml") -or (Get-FileHash "$Lab\sysmon.xml").Hash -ne (Get-FileHash "$Src\sysmon.xml").Hash) {
      Run "$Lab\Sysmon64.exe" @('-c', "$Src\sysmon.xml")
      Copy-Item "$Src\sysmon.xml" $Lab -Force; $Did += 'Sysmon 設定已更新'
    }
    $ver = (Get-Item "$Lab\Sysmon64.exe").VersionInfo.FileVersion
  } catch { $Bad += "Sysmon：$_" }

  # ---------- Wazuh agent 設定 ----------
  try {
    $want = (Get-Content "$Src\ossec-win.conf" -Raw).Replace('MANAGER', $h.fw).Replace('AGENTNAME', $h.name).Trim()
    if ((Get-Content "$Agent\ossec.conf" -Raw).Trim() -ne $want) {
      Set-Content "$Agent\ossec.conf" $want -Encoding ascii; $Restart = $true; $Did += 'Wazuh agent 設定已更新'
    }
    if ($Restart) {
      for ($i = 0; $i -lt 60 -and (Get-Service WazuhSvc).Status -ne 'Running'; $i++) { Start-Sleep 3 }      # 剛開機時可能還在啟動，那時不能重新啟動
      Restart-Service WazuhSvc -Force
    }
  } catch { $Bad += "Wazuh agent：$_" }

  # ---------- 網域控制站：稽核目錄複寫 ----------
  if ($h.name -eq 'corp-dc') { try { $Did += @(AuditReplication) } catch { $Bad += "目錄複寫稽核：$_" } }

  # ---------- 自我測試：剛裝好或剛還原之後只做一次 ----------
  if ((Get-Service Sysmon64 -ErrorAction SilentlyContinue) -and -not (Test-Path "$Lab\selftest.done")) {
    Set-Content "$Lab\selftest.done" (Get-Date -Format s)
    Start-Sleep 15                    # 等 agent 連上 Wazuh，再等它開始讀事件
    for ($i = 0; $i -lt 60 -and -not (Select-String "$Agent\wazuh-agent.state" -Pattern "status='connected'" -SimpleMatch -Quiet -ErrorAction SilentlyContinue); $i++) { Start-Sleep 5 }
    Start-Sleep 30
    # 開啟一次 LSASS 的控制代碼就關掉，不讀任何內容；Sysmon 應該記下來，Wazuh 應該告警（規則 105021）
    # 用 get_Handle() 而不是 .Handle：PowerShell 讀屬性出錯時不會報錯，會誤以為成功
    try { $p = Get-Process lsass; [void]$p.get_Handle(); $p.Dispose(); Say 'SELFTEST 已開啟一次 LSASS 的控制代碼' }
    catch { Say "SELFTEST LSASS 受保護，開不了（$($_.Exception.InnerException.Message)）" }
  }
  Say "CONF $(if ($Bad) { "FAIL $($Bad -join '；')。其他設定：" } else { 'OK' }) $($h.version) Sysmon $ver $(if ($Did) { $Did -join '；' } else { '沒有變動' })"
} catch { Say "CONF FAIL $_" }
finally { Set-Content "$Lab\applied.txt" (Get-Date -Format s) }      # 員工電腦等這個檔案出現才加入網域並重開機
