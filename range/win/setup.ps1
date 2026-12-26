# 裝好 Windows 之後的設定。會重開機好幾次，用排程工作以 SYSTEM 接續下一步；進度寫到序列埠，外面看得到。
param([string]$Stage = 'resume')
$ErrorActionPreference = 'Stop'
$Lab = 'C:\Lab'

function Say($text) {
  Add-Content "$Lab\setup.log" "$(Get-Date -Format s) $text"
  try { $p = New-Object System.IO.Ports.SerialPort 'COM1', 115200; $p.Encoding = [Text.Encoding]::UTF8; $p.Open(); $p.WriteLine("LAB:$text"); Start-Sleep -Milliseconds 300; $p.Close() } catch { }
}
function Next($stage) { Set-Content "$Lab\stage.txt" $stage }
function Task($name, $arg, $script = 'setup.ps1') {
  $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $Lab\$script $arg"
  $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 3)
  Register-ScheduledTask -TaskName $name -Action $a -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
}

if ($Stage -eq 'start') {
  New-Item -ItemType Directory -Force $Lab | Out-Null
  Copy-Item "$PSScriptRoot\*" $Lab -Force
  Get-ChildItem $Lab | ForEach-Object { $_.IsReadOnly = $false }
  # 裡面有管理員密碼，只有系統與管理員能讀
  icacls $Lab /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  Next 'net'; Task 'LabSetup' ''; Say 'Windows 裝好了，開始設定'
  Restart-Computer -Force; exit
}

if (-not (Test-Path "$Lab\lab.json")) { exit }      # 設定都做完了
$c = Get-Content "$Lab\lab.json" -Raw | ConvertFrom-Json
$dc = $c.name -eq 'corp-dc'
$net = $c.domain.Split('.')[0]

# ---------- 在靶場裡每次開機都會跑：員工電腦加入網域 ----------
if ($Stage -eq 'join') {
  # 加入網域後會立刻重開機，先等 hook.ps1 把 Sysmon 等設定套用完（最多 10 分鐘）
  for ($i = 0; $i -lt 60 -and -not (Test-Path "$Lab\applied.txt"); $i++) { Start-Sleep 10 }
  $cred = New-Object PSCredential "$net\$($c.join_user)", (ConvertTo-SecureString $c.join_password -AsPlainText -Force)
  for ($i = 0; $i -lt 120; $i++) {
    try { Add-Computer -DomainName $c.domain -Credential $cred -Force; Add-Content "$Lab\setup.log" '已加入網域'
      Remove-Item "$Lab\lab.json" -Force; Unregister-ScheduledTask -TaskName 'LabJoin' -Confirm:$false; Restart-Computer -Force; exit }
    catch { Add-Content "$Lab\setup.log" "還不能加入網域：$_"; Start-Sleep 15 }
  }
  exit 1
}

# ---------- 安裝階段 ----------
$step = (Get-Content "$Lab\stage.txt").Trim()
try {
  if ($step -eq 'net') {
    $if = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
    Set-NetIPInterface -InterfaceIndex $if.ifIndex -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $if.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    Get-NetRoute -InterfaceIndex $if.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
    New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress $c.ip -PrefixLength 24 -DefaultGateway $c.fw | Out-Null
    # 安裝期間用虛擬機內建的 DNS 上網，最後才換成靶場的
    Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses ($c.ip -replace '\.\d+$', '.3')
    Disable-NetAdapterBinding -InterfaceAlias $if.Name -ComponentID ms_tcpip6

    # 稽核：登入、帳號、程式啟動（含指令列）、PowerShell 內容。用 GUID，中英文版都適用
    foreach ($g in '0CCE9215', '0CCE9217', '0CCE921B', '0CCE922B', '0CCE9235', '0CCE9237', '0CCE923F', '0CCE9240', '0CCE9242', '0CCE9227') {
      auditpol /set /subcategory:"{$g-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    }
    reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
    reg add 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f | Out-Null
    reg add 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' /v SCENoApplyLegacyAuditPolicy /t REG_DWORD /d 1 /f | Out-Null
    wevtutil sl Security /ms:268435456

    # 開遠端桌面與檔案分享（企業裡常見的管理方式）
    reg add 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server' /v fDenyTSConnections /t REG_DWORD /d 0 /f | Out-Null
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752', '@FirewallAPI.dll,-28502' -ErrorAction SilentlyContinue | Enable-NetFirewallRule
    Next 'activate'; Say '網路與稽核設定完成'; Restart-Computer -Force; exit
  }
  if ($step -eq 'activate') {
    $ok = $false
    for ($i = 0; $i -lt 40 -and -not $ok; $i++) {
      cscript //nologo C:\Windows\System32\slmgr.vbs /ato | Out-Null
      $lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL"
      $ok = [bool]($lic | Where-Object LicenseStatus -eq 1)
      if (-not $ok) { Start-Sleep 30 }
    }
    if (-not $ok) { Say 'FAIL 評估版沒有啟用成功'; exit }
    $days = [int](($lic | Where-Object LicenseStatus -eq 1 | Select-Object -First 1).GracePeriodRemaining / 1440)
    Say "評估版已啟用，剩 $days 天"
    Next 'agent'
  }
  if ((Get-Content "$Lab\stage.txt").Trim() -eq 'agent') {
    $p = Start-Process msiexec.exe -ArgumentList "/i $Lab\wazuh.msi /qn /norestart" -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { Say "FAIL Wazuh agent 安裝失敗（$($p.ExitCode)）"; exit }
    $o = "${env:ProgramFiles(x86)}\ossec-agent"
    (Get-Content "$Lab\ossec-win.conf" -Raw).Replace('MANAGER', $c.fw).Replace('AGENTNAME', $c.name) | Set-Content "$o\ossec.conf" -Encoding ascii
    Set-Service WazuhSvc -StartupType Automatic
    Say 'Wazuh agent 已安裝'
    if ($dc) {
      Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
      Next 'users'; Say '開始建立網域'
      Install-ADDSForest -DomainName $c.domain -DomainNetbiosName $net.ToUpper() -InstallDns -Force `
        -SafeModeAdministratorPassword (ConvertTo-SecureString $c.admin -AsPlainText -Force) -NoRebootOnCompletion | Out-Null
      Restart-Computer -Force; exit
    }
    Next 'finish'
  }
  if ((Get-Content "$Lab\stage.txt").Trim() -eq 'users') {
    for ($i = 0; $i -lt 60; $i++) { try { Get-ADDomain | Out-Null; break } catch { Start-Sleep 10 } }
    Get-ADDomain | Out-Null
    # 誘餌帳號：全部虛構，只存在靶場。svc_sql 是企業常見弱點（服務帳號用弱密碼）
    Set-ADDefaultDomainPasswordPolicy -Identity $c.domain -ComplexityEnabled $false -MinPasswordLength 6 -MaxPasswordAge 0
    foreach ($u in @(@('alice', 'Alice-2026'), @('bob', 'Bob-2026'), @('carol', 'Carol-2026'), @('svc_sql', 'Summer2026'))) {
      if (-not (Get-ADUser -Filter "SamAccountName -eq '$($u[0])'")) {
        New-ADUser -Name $u[0] -SamAccountName $u[0] -AccountPassword (ConvertTo-SecureString $u[1] -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
      }
    }
    Set-ADUser svc_sql -ServicePrincipalNames @{Add = "MSSQLSvc/corp-db.$($c.domain):1433" }
    # 網域控制站的稽核由群組原則決定，重設一次避免被預設原則蓋掉
    foreach ($g in '0CCE9215', '0CCE922B', '0CCE9235', '0CCE9237', '0CCE923F', '0CCE9240', '0CCE9242') {
      auditpol /set /subcategory:"{$g-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    }
    Say '網域與帳號建立完成'; Next 'finish'
  }
  if ((Get-Content "$Lab\stage.txt").Trim() -eq 'finish') {
    $if = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
    Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses $c.dns
    # 註冊金鑰不能帶進乾淨版本，第一次在靶場開機時才註冊
    Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
    Clear-Content "${env:ProgramFiles(x86)}\ossec-agent\client.keys" -ErrorAction SilentlyContinue
    # 靶場不能上網，更新服務只會一直重試、佔用 CPU
    Set-Service wuauserv -StartupType Disabled -ErrorAction SilentlyContinue
    powercfg /hibernate off; powercfg /change standby-timeout-ac 0; powercfg /change monitor-timeout-ac 0
    # 萬一被強制斷電，下次照常開機，不要停在「自動修復」等人按
    bcdedit /set '{default}' recoveryenabled No | Out-Null; bcdedit /set '{default}' bootstatuspolicy IgnoreAllFailures | Out-Null
    # 容器停止時會按虛擬電源鍵，讓它在沒有人登入時也會正常關機
    powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 3; powercfg /setactive SCHEME_CURRENT
    reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' /v ShutdownWithoutLogon /t REG_DWORD /d 1 /f | Out-Null
    Remove-Item 'C:\Windows\Panther\unattend.xml', 'C:\Windows\System32\Sysprep\unattend.xml' -Force -ErrorAction SilentlyContinue
    # 自動登入留下的密碼
    foreach ($v in 'DefaultPassword', 'AutoAdminLogon', 'AutoLogonCount') { Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' $v -ErrorAction SilentlyContinue }
    Remove-Item 'C:\Windows\Panther\unattend-original.xml', "$Lab\autounattend.xml" -Force -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'LabSetup' -Confirm:$false
    Task 'LabApply' '' 'hook.ps1'          # 之後每次開機套用主機端給的設定（Sysmon、稽核）
    if ($dc) { Remove-Item "$Lab\lab.json" -Force } else { Task 'LabJoin' '-Stage join' }
    Say 'DONE'; Stop-Computer -Force
  }
} catch { Say "FAIL 第 $step 步：$_" }
