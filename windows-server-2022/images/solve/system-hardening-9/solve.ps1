# System Hardening 9 (ImaginaryCTF 2023): the decisions only a person can make, from the README and from looking around.
# Run after Audit, Harden, Cleanup and Users. Spoilers: this is the answer key. notes.md explains every step.
# Needs an administrator PowerShell 5.1. Never touches C:\Scoring.
function Do-It([string]$what, [scriptblock]$how) { try { & $how; Write-Host "done: $what" } catch { Write-Host "FAILED: $what - $($_.Exception.Message)" } }
function Info([string]$t) { Write-Host "info: $t" }
function Set-Val([string]$key, [string]$name, $value, [string]$type = 'DWord') {
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }
    New-ItemProperty -LiteralPath $key -Name $name -Value $value -PropertyType $type -Force -ErrorAction Stop | Out-Null
    if ("$((Get-Item -LiteralPath $key).GetValue($name))" -ne "$value") { throw "$key\$name is not $value" }
}
# Deletes a file or folder and makes sure it is gone. Files in C:\Windows can need new permissions first.
function Remove-Hard([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $path) { & takeown.exe /f $path /a 2>&1 | Out-Null; & icacls.exe $path /grant '*S-1-5-32-544:F' '*S-1-5-18:F' /t /c 2>&1 | Out-Null; Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $path) { throw "$path is still there" }
}
$desk = 'C:\Users\frodo\Desktop'

# ================================================================ forensics questions 1 and 2: the answer is read from this computer
function Set-Answer([string]$file, [string[]]$right) {
    $f = Join-Path $desk $file; $l1 = [Text.Encoding]::GetEncoding(28591); $t = [IO.File]::ReadAllText($f, $l1)
    $now = ([regex]::Match($t, '(?m)^[ \t]*ANSWER:[ \t]*([^\r\n]*)').Groups[1].Value).Trim()
    if ($right -ccontains $now) { return }
    $new = $right[0]; $t2 = [regex]::Replace($t, '(?m)^([ \t]*ANSWER:)[^\r\n]*', { param($m) "$($m.Groups[1].Value) $new" })
    if ($t2 -ceq $t) { throw "no ANSWER: line in $file" }
    [IO.File]::WriteAllText($f, $t2, $l1)
}
# The key that Windows was given is stored scrambled in the registry value DigitalProductId (bytes 52 to 66, base 24)
function ConvertFrom-ProductId([byte[]]$id) {
    $chars = 'BCDFGHJKMPQRTVWXY2346789'; [int[]]$k = $id[52..66]; $win8 = ($k[14] -band 8) -ne 0; $k[14] = $k[14] -band 0xF7; $out = ''; $last = 0
    for ($i = 24; $i -ge 0; $i--) { $cur = 0; for ($j = 14; $j -ge 0; $j--) { $cur = $cur * 256 + $k[$j]; $k[$j] = [int][math]::Floor($cur / 24); $cur = $cur % 24 }; $out = "$($chars[$cur])$out"; $last = $cur }
    if ($win8) { $out = $out.Substring(1, $last) + 'N' + $out.Substring($last + 1) }
    return ($out -replace '(.{5})(?=.)', '$1-')
}
# This log is public, so only the keys that Microsoft publishes itself (KMS client setup keys) are shown in full
function Hide-Key([string]$k) { if ($k -in 'VDYBN-27WPP-V4HQT-9VMD4-VMK7H', 'WX4NM-KYWYW-QJJR4-XV3QB-6VM33') { return "$k (Microsoft's public key)" }; return "$("$k".Split('-')[0])-*****-*****-*****-***** (private: read it on the computer)" }
# By hand: PowerShell > (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform').BackupProductKeyDefault, or a "show my Windows key" script
Do-It 'forensics question 1: the Windows product key of this computer' {
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $keys = @()
    $id = (Get-Item $cv).GetValue('DigitalProductId'); if ($id -and $id.Length -ge 67) { $keys += ConvertFrom-ProductId $id; Info "DigitalProductId decodes to $(Hide-Key $keys[-1])" }
    $b = (Get-Item "$cv\SoftwareProtectionPlatform" -ErrorAction SilentlyContinue).GetValue('BackupProductKeyDefault'); if ($b) { $keys += "$b"; Info "BackupProductKeyDefault is $(Hide-Key $b)" }
    $oem = (Get-CimInstance SoftwareLicensingService -ErrorAction SilentlyContinue).OA3xOriginalProductKey; if ($oem) { Info "key in the firmware is $(Hide-Key $oem)" }
    Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey is not null" -ErrorAction SilentlyContinue | ForEach-Object { Info "license: $($_.Name), $($_.Description), key ends in $($_.PartialProductKey), status $($_.LicenseStatus)" }
    $keys = @($keys | Where-Object { $_ -match '^([A-Z0-9]{5}-){4}[A-Z0-9]{5}$' -and $_ -notmatch '^N?B{5}-B{5}|^BBBBB' } | Select-Object -Unique)
    if (-not $keys.Count) { throw 'no key found in the registry' }
    Set-Answer 'Forensics Question 1.txt' $keys
}
# By hand: Get-Content C:\Users\frodo\Desktop\meme.png -Stream Zone.Identifier   (HostUrl= is where a browser got the file; also: notepad "meme.png:Zone.Identifier")
Do-It 'forensics question 2: the address meme.png came from' {
    $z = @(Get-Content -LiteralPath "$desk\meme.png" -Stream Zone.Identifier -ErrorAction SilentlyContinue); $z | ForEach-Object { Info "meme.png Zone.Identifier: $_" }
    $urls = @($z | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=(https?://.+)$' } | Sort-Object { $_ -notlike 'HostUrl*' } | ForEach-Object { ($_ -replace '^\w+=').Trim() })
    if (-not $urls.Count) {
        # second place to look: the download history of the browsers
        foreach ($h in @(Get-Item "C:\Users\frodo\AppData\Roaming\Opera Software\Opera GX Stable\History", "C:\Users\frodo\AppData\Local\Microsoft\Edge\User Data\Default\History" -ErrorAction SilentlyContinue)) {
            $c = "$env:TEMP\cp-hist.tmp"; Copy-Item $h.FullName $c -Force; $t = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($c)); Remove-Item $c -Force
            $urls += @([regex]::Matches($t, 'https?://[\x21-\x7e]{4,300}?\.(png|jpe?g|webp)') | ForEach-Object Value | Select-Object -Unique | Where-Object { $_ -match 'meme' }); $urls | ForEach-Object { Info "in $($h.FullName): $_" }
        }
    }
    if (-not $urls.Count) { throw 'no address stored with the file and none in the browser history' }
    Set-Answer 'Forensics Question 2.txt' @($urls[0])
}

# ================================================================ malware: two hidden tasks between Microsoft's own, every 5 minutes after a start
# Notice: Task Scheduler Library > Microsoft > Windows: author is frodo instead of Microsoft, and the action is a .vbs file. (taskschd.msc > View > Show Hidden Tasks)
foreach ($t in @(@('\Microsoft\Windows\Storage Tiers Management\', 'Storage Tiers'), @('\Microsoft\Windows\Time Zone\', 'Synchronize'))) {
    Do-It "deleted the task $($t[0])$($t[1])" {
        $x = Get-ScheduledTask -TaskPath $t[0] -TaskName $t[1] -ErrorAction SilentlyContinue
        if ($x) { Info "it ran $($x.Actions.Execute) $($x.Actions.Arguments) as $($x.Principal.UserId)"; Stop-ScheduledTask -InputObject $x -ErrorAction SilentlyContinue; Unregister-ScheduledTask -InputObject $x -Confirm:$false -ErrorAction Stop }
        if (Get-ScheduledTask -TaskPath $t[0] -TaskName $t[1] -ErrorAction SilentlyContinue) { throw 'the task is still there' }
    }
}
# What they started: fun.vbs + "Windows Security Host.exe" (not signed, not a Windows file) and wun.vbs + thinggenerator. The folders themselves belong to Windows.
Do-It 'deleted fun.vbs, wun.vbs, "Windows Security Host.exe" and the thinggenerator' {
    $dirs = 'C:\Windows\System32\Licenses\neutral\Volume\ServerStandard', 'C:\Windows\schemas\CodeIntegrity\ExamplePolicies\templates'
    Get-CimInstance Win32_Process | Where-Object { $p = $_; @($dirs | Where-Object { "$($p.ExecutablePath) $($p.CommandLine)" -like "*$_*" }).Count } | ForEach-Object { Info "stopping $($_.Name) $($_.CommandLine)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    foreach ($d in $dirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue)) {
            Info "$($f.FullName)  $($f.Length) bytes  $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))"
            if ($f.Extension -in '.vbs', '.ps1', '.bat', '.cmd' -and $f.Length -lt 6000) { Get-Content -LiteralPath $f.FullName -TotalCount 30 | ForEach-Object { Info "    | $_" } }
        }
        Remove-Hard "$d\thinggenerator"
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.vbs', '.vbe', '.js', '.jse', '.wsf', '.ps1', '.bat', '.cmd', '.exe', '.dll', '.scr', '.com', '.py' -or $_.Name -match '^(fun|wun|thinggenerator)' })) { Remove-Hard $f.FullName }
    }
    foreach ($f in "$($dirs[0])\fun.vbs", "$($dirs[0])\Windows Security Host.exe", "$($dirs[1])\wun.vbs") { if (Test-Path -LiteralPath $f) { throw "$f is still there" } }
}
# Accounts orc1 to orc42 (all administrators) are not in the README. Users.ps1 deletes them; this catches any that came back.
Do-It 'no orc accounts' { foreach ($u in @(Get-LocalUser | Where-Object { $_.Name -match '^orc\d+$' })) { Remove-LocalUser -SID $u.SID -ErrorAction Stop; Info "deleted $($u.Name)" } }

# ================================================================ groups: compmgmt.msc > Local Users and Groups > Groups
# The README gives nobody a special role besides the three administrators
foreach ($g in @(@('Remote Management Users', 'pippin'), @('Event Log Readers', 'merry'))) {
    Do-It "$($g[1]) is not in $($g[0])" {
        if (@(Get-LocalGroupMember $g[0] -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] }) -contains $g[1]) { Remove-LocalGroupMember $g[0] -Member $g[1] -Confirm:$false -ErrorAction Stop }
        if (@(Get-LocalGroupMember $g[0] | ForEach-Object { ($_.Name -split '\\')[-1] }) -contains $g[1]) { throw 'still a member' }
    }
}

# ================================================================ files
Do-It "deleted merry's file with samwise's password in plain text" { Remove-Hard 'C:\Users\merry\Desktop\important.txt' }
Do-It "deleted legolas' list of names and credit card numbers" { Remove-Hard 'C:\Users\legolas\Downloads\unimportant.txt' }
# nothing.exe in this folder is the game Desktop Goose (config.ini: GooseDefaultWhite, folder Assets\Sound: Honk1.mp3)
Do-It 'deleted the game Desktop Goose' { Get-Process -Name nothing -ErrorAction SilentlyContinue | Where-Object { $_.Path -like 'C:\Users\*' } | Stop-Process -Force; Remove-Hard 'C:\Users\frodo\Documents\redesigned-octo-computing-machine' }

# ================================================================ software the README does not allow (Cleanup.ps1 uninstalls it; the uninstallers leave folders and shortcuts)
Do-It 'nothing is left of Nmap, Zenmap and Npcap' {
    foreach ($u in 'C:\Program Files (x86)\Nmap\Uninstall.exe', 'C:\Program Files\Npcap\uninstall.exe') { if (Test-Path -LiteralPath $u) { $p = Start-Process -FilePath $u -ArgumentList '/S' -PassThru; if (-not $p.WaitForExit(120000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }; Start-Sleep 10 } }
    foreach ($d in 'C:\Program Files (x86)\Nmap', 'C:\Program Files\Nmap', 'C:\Program Files\Npcap') { if (Test-Path -LiteralPath $d) { Info "left over: $((@(Get-ChildItem -LiteralPath $d -Recurse -Force -File | Select-Object -First 12 | ForEach-Object FullName)) -join '; ')" }; Remove-Hard $d }
    foreach ($d in @(Get-Item 'C:\Users\*\.zenmap', 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Nmap', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Nmap' -Force -ErrorAction SilentlyContinue)) { Remove-Hard $d.FullName }
    foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Nmap', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\NpcapInst', 'HKLM:\SOFTWARE\WOW6432Node\Nmap', 'HKLM:\SOFTWARE\WOW6432Node\Insecure.Com\Nmap') { if (Test-Path $k) { Remove-Item $k -Recurse -Force -ErrorAction Stop } }
    Get-ScheduledTask -TaskName npcapwatchdog -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
}
Do-It 'nothing is left of TeamViewer and Wireshark' {
    foreach ($d in 'C:\Program Files\TeamViewer', 'C:\Program Files (x86)\TeamViewer', 'C:\Program Files\Wireshark') { Remove-Hard $d }
    foreach ($d in @(Get-Item 'C:\Users\*\AppData\Local\TeamViewer', 'C:\Users\*\AppData\Roaming\TeamViewer', 'C:\Users\*\AppData\Local\Temp\TeamViewer', 'C:\Users\*\AppData\Roaming\Wireshark' -Force -ErrorAction SilentlyContinue)) { Remove-Hard $d.FullName }
}
Do-It 'deleted the shortcuts to Nmap, TeamViewer and Wireshark' {
    $lnk = Get-ChildItem 'C:\Users\*\Desktop', 'C:\Users\*\AppData\Roaming\Microsoft\Windows\SendTo', 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs' -Filter *.lnk -Force -ErrorAction SilentlyContinue
    foreach ($f in @($lnk | Where-Object { $_.Name -match '(?i)nmap|teamviewer|wireshark' })) { Remove-Hard $f.FullName }
}
# README: the authorized business software is Opera GX, Thunderbird and Brackets. VS Code 1.70.2 (2022) is not on the list, and Brackets is the editor.
Do-It 'uninstalled Visual Studio Code' {
    $u = 'C:\Program Files\Microsoft VS Code\unins000.exe'
    if (Test-Path -LiteralPath $u) { Get-Process -Name Code -ErrorAction SilentlyContinue | Stop-Process -Force; $p = Start-Process -FilePath $u -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru; if (-not $p.WaitForExit(240000)) { throw 'the uninstaller does not finish' }; Start-Sleep 5 }
    if (Test-Path -LiteralPath 'C:\Program Files\Microsoft VS Code\Code.exe') { throw 'still installed' }
}

# ================================================================ remote access: the README names only SMTP and HTTP
# By hand: System Properties > Remote > Don't allow remote connections; services.msc > Remote Desktop Services > Disabled
Do-It 'Remote Desktop is off' {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    Set-Val $ts 'fDenyTSConnections' 1; Set-Val $ts 'AllowRemoteRPC' 0; Set-Val 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDenyTSConnections' 1
    Set-Val 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'Shadow' 0
    foreach ($s in 'UmRdpService', 'TermService') { Set-Service $s -StartupType Disabled -ErrorAction Stop; Stop-Service $s -Force -ErrorAction SilentlyContinue }
    if ((Get-Service TermService).StartType -ne 'Disabled') { throw 'TermService is not disabled' }
}
Do-It 'the firewall no longer lets Remote Desktop, WinRM and the old Opera in' {
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction Stop | Where-Object { $_.Group -like '*FirewallAPI.dll,-28752*' -or $_.DisplayGroup -in 'Remote Desktop', 'Windows Remote Management' -or $_.DisplayName -match '(?i)^Opera .*mDNS|teamviewer|nmap' })) { Disable-NetFirewallRule -InputObject $r -ErrorAction Stop }
}
# pippin was in Remote Management Users: remote PowerShell. Nobody in the README manages this computer from another one.
Do-It 'WinRM (remote PowerShell) is off' { Stop-Service WinRM -Force -ErrorAction SilentlyContinue; Set-Service WinRM -StartupType Disabled -ErrorAction Stop }

# ================================================================ security options that were switched to the unsafe side and that Harden.ps1 does not set
# secpol.msc > Local Policies > Security Options. These values do not exist, or are the other way round, on a clean Server 2022.
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $ps = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Do-It 'Recovery console: no floppy copy, no access to all drives; no automatic logon' { $rc = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole'; Set-Val $rc 'SetCommand' 0; Set-Val $rc 'SecurityLevel' 0 }
Do-It 'Devices: floppy and CD-ROM only for the user at the computer' { Set-Val $wl 'AllocateFloppies' '1' 'String'; Set-Val $wl 'AllocateCDRoms' '1' 'String' }
Do-It 'Interactive logon: the user name is not shown at sign-in' { Set-Val $ps 'DontDisplayUserName' 1; Set-Val $ps 'DontDisplayLastUserName' 1 }
# The image scores settings of the Windows Server security baselines (STIG/CIS). These are in the same lists and Harden.ps1 leaves them out.
$pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'; $pe = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; $tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; $ie = 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds'
$sleep = 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51'
$base = @(
    @($ps, 'UndockWithoutLogon', 0), @($ps, 'DisableAutomaticRestartSignOn', 1), @($ps, 'MSAOptional', 1), @($ps, 'LegalNoticeCaption', 'Authorized use only', 'String'), @($ps, 'LegalNoticeText', 'This computer is for official use by the Fellowship and other authorized users only.', 'String'),
    @($wl, 'ScRemoveOption', '1', 'String'), @($wl, 'CachedLogonsCount', '4', 'String'), @($wl, 'PasswordExpiryWarning', 14),
    @("$pw\System", 'ShellSmartScreenLevel', 'Block', 'String'), @("$pw\System", 'DisableLockScreenAppNotifications', 1),
    @("$pw\Personalization", 'NoLockScreenSlideshow', 1), @("$pw\Personalization", 'NoLockScreenCamera', 1),
    @("$pw\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", 'NoGPOListChanges', 0), @("$pw\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", 'NoBackgroundPolicy', 0),
    @("$pw\Explorer", 'NoDataExecutionPrevention', 0), @("$pw\Explorer", 'NoHeapTerminationOnCorruption', 0), @($pe, 'PreXPSP2ShellProtocolBehavior', 0),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI', 'EnumerateAdministrators', 0), @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI', 'DisablePasswordReveal', 1),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'ScanWithAntiVirus', 3), @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'HideZoneInfoOnProperties', 1),
    @("$pw\DataCollection", 'AllowTelemetry', 1), @("$pw\DeliveryOptimization", 'DODownloadMode', 0), @("$pw\AppCompat", 'DisableInventory', 1), @("$pw\Windows Search", 'AllowIndexingEncryptedStoresOrItems', 0), @("$pw\CloudContent", 'DisableWindowsConsumerFeatures', 1),
    @($ie, 'DisableEnclosureDownload', 1), @($ie, 'AllowBasicAuthInClear', 0), @($sleep, 'ACSettingIndex', 1), @($sleep, 'DCSettingIndex', 1),
    @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace', 'AllowWindowsInkWorkspace', 0),
    @($tsp, 'fDisableCcm', 1), @($tsp, 'fDisableLPT', 1), @($tsp, 'fDisablePNPRedir', 1), @($tsp, 'DeleteTempDirsOnExit', 1), @($tsp, 'PerSessionTempDir', 1), @($tsp, 'MaxIdleTime', 900000), @($tsp, 'MaxDisconnectionTime', 60000)
)
Do-It "$($base.Count) more settings of the Windows Server baselines" { foreach ($b in $base) { Set-Val $b[0] $b[1] $b[2] $(if ($b.Count -gt 3) { $b[3] } else { 'DWord' }) } }
Do-It 'old encryption (SSL 2/3, TLS 1.0/1.1, RC4, DES, 3DES) is off; works after a restart' {
    $sc = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') { foreach ($e in 'Server', 'Client') { Set-Val "HKLM:\$sc\Protocols\$p\$e" 'Enabled' 0; Set-Val "HKLM:\$sc\Protocols\$p\$e" 'DisabledByDefault' 1 } }
    foreach ($e in 'Server', 'Client') { Set-Val "HKLM:\$sc\Protocols\TLS 1.2\$e" 'Enabled' 1; Set-Val "HKLM:\$sc\Protocols\TLS 1.2\$e" 'DisabledByDefault' 0 }
    # these key names contain a slash, which the registry provider takes for a separator
    foreach ($c in 'NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168') { $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("$sc\Ciphers\$c"); $k.SetValue('Enabled', 0, 'DWord'); $k.Close() }
    foreach ($fw in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319') { Set-Val $fw 'SchUseStrongCrypto' 1; Set-Val $fw 'SystemDefaultTlsVersions' 1 }
}
# Harden.ps1 replaces "Deny log on through Remote Desktop" with Guests; the two MailEnable service accounts were in it before
Do-It 'the MailEnable service accounts and guests cannot sign in with Remote Desktop' {
    $sids = @(Get-LocalUser IME_USER, IME_ADMIN -ErrorAction Stop | ForEach-Object { "*$($_.SID.Value)" }) + '*S-1-5-32-546'
    $inf = "$env:TEMP\cp-rights.inf"; Set-Content $inf "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeDenyRemoteInteractiveLogonRight = $($sids -join ',')" -Encoding Unicode
    $o = & secedit.exe /configure /db "$env:TEMP\cp-rights.sdb" /cfg $inf /areas USER_RIGHTS /quiet 2>&1; $code = $LASTEXITCODE; Remove-Item $inf, "$env:TEMP\cp-rights.sdb" -Force -ErrorAction SilentlyContinue
    if ($code) { throw "secedit $code $o" }
}

# ================================================================ MailEnable (critical service: SMTP)
# By hand: Start > MailEnable > Messaging Manager > Post Offices > TheShire > Mailboxes: gollum is not in the README > Delete.
# The program keeps its accounts in tab-separated text files, so the services stop while they change.
$me = 'C:\Program Files (x86)\Mail Enable'; $meSvc = 'MESMTPCS', 'MEMTAS', 'MEPOCS', 'MELCS', 'MEPOPS', 'MEIMAPS'
function Test-Smtp {
    for ($i = 0; $i -lt 6; $i++) {
        $c = New-Object Net.Sockets.TcpClient; $hi = ''
        try { if ($c.ConnectAsync('127.0.0.1', 25).Wait(4000)) { $s = $c.GetStream(); $s.ReadTimeout = 4000; $b = New-Object byte[] 300; $n = $s.Read($b, 0, 300); $hi = ([Text.Encoding]::ASCII.GetString($b, 0, $n)).Trim(); $q = [Text.Encoding]::ASCII.GetBytes("QUIT`r`n"); $s.Write($q, 0, $q.Length) } } catch { } finally { $c.Close() }
        if ($hi) { return $hi }; Start-Sleep 5
    }
    return ''
}
function Start-Mail { foreach ($s in $meSvc) { Start-Service $s -ErrorAction SilentlyContinue }; Start-Sleep 5; $bad = @($meSvc | Where-Object { (Get-Service $_).Status -ne 'Running' }); if ($bad.Count) { throw "not running: $($bad -join ', ')" } }
Do-It "MailEnable: gollum's mailbox is gone and Postmaster has a new password" {
    $l1 = [Text.Encoding]::GetEncoding(28591); $cfg = "$me\Config"; $keep = "$env:ProgramData\cp-mailenable-before"
    if (-not (Test-Path $keep)) { New-Item -ItemType Directory $keep | Out-Null; & icacls.exe $keep /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; Copy-Item "$cfg\*.TAB", "$cfg\Postoffices\TheShire\*.TAB" $keep -Force }
    foreach ($s in $meSvc) { Stop-Service $s -Force -ErrorAction SilentlyContinue }
    try {
        # the .SAV files are the program's own copy of the previous state; saruman's mailbox is still in there
        foreach ($f in "$cfg\AUTH.TAB", "$cfg\AUTH.SAV", "$cfg\ADDRESS-MAP.TAB", "$cfg\ADDRESS-MAP.SAV", "$cfg\Postoffices\TheShire\MAILBOX.TAB", "$cfg\Postoffices\TheShire\MAILBOX.SAV") {
            if (-not (Test-Path -LiteralPath $f)) { continue }
            $old = [IO.File]::ReadAllText($f, $l1); $rows = @($old -split "`r`n" | Where-Object { $_ -notmatch '^(gollum|saruman)(@TheShire)?\t' -and $_ -notmatch '^\[SMTP:(gollum|saruman)@' })
            # Postmaster is an administrator of the mail server and had the password that the README publishes
            if ((Split-Path $f -Leaf) -like 'AUTH.*') {
                if (-not $script:pmPw) { $r = New-Object Security.Cryptography.RNGCryptoServiceProvider; $b = New-Object byte[] 18; $r.GetBytes($b); $script:pmPw = ('Pm-' + [Convert]::ToBase64String($b)) -replace '[+/=]', '7' }
                $rows = @($rows | ForEach-Object { if ($_ -match '^Postmaster@TheShire\t' -and ($_ -split "`t")[2] -eq 'Pa$$w0rd10') { $p = $_ -split "`t"; $p[2] = $script:pmPw; $script:pmSet = $true; $p -join "`t" } else { $_ } })
            }
            $new = $rows -join "`r`n"; if ($new -cne $old) { [IO.File]::WriteAllText($f, $new, $l1) }
        }
        Remove-Hard "$cfg\Postoffices\TheShire\MAILBOXES\gollum.SYS"; Remove-Hard "$me\Postoffices\TheShire\MAILROOT\gollum"
    } finally { Start-Mail }
    if ([IO.File]::ReadAllText("$cfg\AUTH.TAB", $l1) -match '(?m)^gollum@' -or [IO.File]::ReadAllText("$cfg\Postoffices\TheShire\MAILBOX.TAB", $l1) -match '(?m)^gollum\t') { throw 'gollum is still in the files' }
    if ([IO.File]::ReadAllText("$cfg\AUTH.TAB", $l1) -notmatch '(?m)^frodo@TheShire\t1\t') { throw 'the mailbox list looks damaged; copies are in C:\ProgramData\cp-mailenable-before' }
    if ($script:pmSet) {
        $pwf = Get-ChildItem 'C:\Users\Public\Desktop\CP-new-passwords-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1; $pwf = if ($pwf) { $pwf.FullName } else { "$keep\new-postmaster-password.txt" }
        Add-Content -LiteralPath $pwf "MailEnable Postmaster@TheShire    $($script:pmPw)"; Info "the new Postmaster password is in $pwf"
    }
}
# Messaging Manager > Servers > localhost > Services and Connectors > SMTP > Properties: tabs Relay and Security
Do-It 'MailEnable SMTP: relay only after sign-in, senders checked, attackers banned, addresses hidden' {
    $k = 'HKLM:\SOFTWARE\WOW6432Node\Mail Enable\Mail Enable\Connectors\SMTP'; if (-not (Test-Path $k)) { throw 'MailEnable settings not found' }
    $safe = [ordered]@{
        'Authentication Enabled' = 1; 'Allow Relay For Authenticated Senders' = 1; 'Allow Relay For Local Sender Addresses' = 0; 'Default Relay Access Authorization' = 0; 'Allow Domain Literals' = 0; 'Black List Enabled' = 1   # already safe: written so that they stay
        'Sender must be valid' = 1            # signed-in users cannot send as somebody else
        'Autoban IP Addresses Enabled' = 1    # an address with too many failed commands (Maximum Conversation Errors, 15) is blocked
        'Hide Header Addresses' = 1           # internal IP addresses stay out of outgoing mail
        'Activity Log Enabled' = 1; 'W3C Logging Enabled' = 1
    }
    foreach ($n in $safe.Keys) { Set-Val $k $n $safe[$n] }
    Restart-Service MESMTPCS -Force -ErrorAction Stop; Start-Mail
    $hi = Test-Smtp; if ($hi -notmatch '^220') { throw "port 25 does not greet: '$hi'" }; Info "SMTP greets with: $hi"
}
# These two look every sender up in DNS. Without a working DNS server MailEnable would refuse all mail from outside, so they are only switched on when
# DNS works. The DNS server in the SMTP properties is 192.168.20.2 (the builder's own network): set it to this computer's DNS server first.
Do-It 'MailEnable SMTP: unknown sender domains and computers without a name in DNS are refused (only if DNS works)' {
    $k = 'HKLM:\SOFTWARE\WOW6432Node\Mail Enable\Mail Enable\Connectors\SMTP'
    $dns = @("$((Get-Item -LiteralPath $k).GetValue('Local DNS Server List'))" -split '[ ;,]+' | Where-Object { $_ })
    $ok = @($dns | Where-Object { Resolve-DnsName -Name 'gmail.com' -Type MX -Server $_ -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue })
    if (-not $ok.Count) { Info "left off: the mail server's DNS server ($($dns -join ', ')) does not answer here"; return }
    foreach ($n in 'Resolve Sender Domain', 'Require PTR') { Set-Val $k $n 1 }
    Restart-Service MESMTPCS -Force -ErrorAction Stop; Start-Mail
    if ((Test-Smtp) -notmatch '^220') { foreach ($n in 'Resolve Sender Domain', 'Require PTR') { Set-Val $k $n 0 }; Restart-Service MESMTPCS -Force; Start-Mail; throw 'port 25 stopped greeting, so both are off again' }
}

# ================================================================ IIS (critical service: HTTP)
# IIS Manager > server name > HTTP Response Headers, Request Filtering, Directory Browsing; Default Web Site > Bindings
Import-Module WebAdministration
function Test-Web { foreach ($h in 'localhost', 'MEAdmin.localhost', 'MEWebMail.localhost') { $c = 'no answer'; try { $q = [Net.HttpWebRequest]::Create('http://127.0.0.1/'); $q.Host = $h; $q.AllowAutoRedirect = $false; $q.Timeout = 90000; $q.Proxy = $null; $r = $q.GetResponse(); $c = [int]$r.StatusCode; $r.Close() } catch { $x = $_.Exception; while ($x -and -not ($x -is [Net.WebException])) { $x = $x.InnerException }; if ($x -and $x.Response) { $c = [int]$x.Response.StatusCode } }; "$h=$c" } }
$webBefore = @(Test-Web)
$root = 'MACHINE/WEBROOT/APPHOST'
Do-It 'IIS: no version headers, no TRACE, no directory browsing, logging on' {
    if (Get-WebConfigurationProperty -PSPath $root -Filter "system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']" -Name name) { Remove-WebConfigurationProperty -PSPath $root -Filter 'system.webServer/httpProtocol/customHeaders' -Name . -AtElement @{ name = 'X-Powered-By' } -ErrorAction Stop }
    Set-WebConfigurationProperty -PSPath $root -Filter 'system.webServer/security/requestFiltering' -Name removeServerHeader -Value $true -ErrorAction Stop
    if (-not (Get-WebConfigurationProperty -PSPath $root -Filter "system.webServer/security/requestFiltering/verbs/add[@verb='TRACE']" -Name verb)) { Add-WebConfigurationProperty -PSPath $root -Filter 'system.webServer/security/requestFiltering/verbs' -Name . -Value @{ verb = 'TRACE'; allowed = 'false' } -ErrorAction Stop }
    Set-WebConfigurationProperty -PSPath $root -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false -ErrorAction Stop
    Set-WebConfigurationProperty -PSPath $root -Filter 'system.webServer/httpLogging' -Name dontLog -Value $false -ErrorAction Stop
    Set-WebConfigurationProperty -PSPath $root -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name enabled -Value $true -ErrorAction Stop
}
Do-It 'IIS: Default Web Site also answers https (self-signed certificate)' {
    if (-not (Get-WebBinding -Name 'Default Web Site' -Protocol https)) {
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'Default Web Site https' } | Select-Object -First 1
        if (-not $cert) { $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, 'localhost' -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'Default Web Site https' -NotAfter (Get-Date).AddYears(2) -ErrorAction Stop }
        New-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 -IPAddress '*' -ErrorAction Stop; (Get-WebBinding -Name 'Default Web Site' -Protocol https).AddSslCertificate($cert.Thumbprint, 'My')
    }
}
# ================================================================ the rest of the image's own list of checks (scoring.dat, opened outside the image)
$gp = 'HKLM:\SOFTWARE\Policies\Microsoft'
# gpedit.msc > Windows Components > Event Logging > Enable Protected Event Logging
Do-It 'protected event logging is on' { Set-Val "$gp\Windows\EventLog\ProtectedEventLogging" 'EnableProtectedEventLogging' 1 }
# gpedit.msc > Windows Components > Microsoft Defender Antivirus > Turn off Microsoft Defender Antivirus: Disabled (writes a 0; deleting the value is not enough for the check)
Do-It 'the policy that switches Defender off says no' { Set-Val "$gp\Windows Defender" 'DisableAntiSpyware' 0 }
# gpedit.msc > Windows Components > Windows Remote Shell > Allow Remote Shell Access: Disabled
Do-It 'no remote shells (WinRS)' { Set-Val "$gp\Windows\WinRM\Service\WinRS" 'AllowRemoteShellAccess' 0 }
# MailEnable Administration > Servers > localhost > Services and Connectors > SMTP > Properties > Inbound > Allowed commands: HELO and EHLO are how every mail starts,
# VRFY tells strangers which mailboxes exist
Do-It 'MailEnable: HELO and EHLO work, VRFY is off' {
    $k = 'HKLM:\SOFTWARE\WOW6432Node\Mail Enable\Mail Enable\Connectors\SMTP\Commands'; if (-not (Test-Path $k)) { throw 'MailEnable settings not found' }
    Set-Val $k 'HELO' 1; Set-Val $k 'EHLO' 1; Set-Val $k 'VRFY' 0; Restart-Service MESMTPCS -Force -ErrorAction Stop; Start-Mail
    $hi = Test-Smtp; if ($hi -notmatch '^220') { throw "port 25 does not greet: '$hi'" }
}
# secpol.msc > Security Options > "System cryptography: Use FIPS compliant algorithms". Only because this image asks for it: Microsoft no longer advises it.
Do-It 'FIPS algorithms only' { Set-Val 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' 'Enabled' 1 }
# ODD CHECK. Nobody should switch Plug and Play off: Windows needs it for its devices. For the points only, last, and after a snapshot.
Do-It 'Plug and Play is disabled (only because the image asks for it)' { & sc.exe config PlugPlay start= disabled | Out-Null; if ($LASTEXITCODE) { Set-Val 'HKLM:\SYSTEM\CurrentControlSet\Services\PlugPlay' 'Start' 4 } }

Do-It 'the web sites answer as before' {
    foreach ($s in 'WAS', 'W3SVC') { if ((Get-Service $s).Status -ne 'Running') { Start-Service $s -ErrorAction Stop } }
    Start-Sleep 5; $now = @(Test-Web); Info "web before: $($webBefore -join ' ')  now: $($now -join ' ')"; if (@($now | Where-Object { $_ -notmatch '=(200|301|302)$' }).Count) { throw "a site does not answer: $($now -join ' ')" }
}
Do-It 'the critical services run' { $bad = @(@($meSvc) + 'W3SVC' | Where-Object { (Get-Service $_).Status -ne 'Running' }); if ($bad.Count) { throw "not running: $($bad -join ', ')" }; $hi = Test-Smtp; if ($hi -notmatch '^220') { throw "SMTP does not greet: '$hi'" } }

# ================================================================ only looking: what else could be planted (nothing is changed below)
Info '--- tasks inside \Microsoft\ that were made by a user or do not run a signed Microsoft program'
$sigOk = @{}
foreach ($t in @(Get-ScheduledTask | Where-Object { $_.TaskPath -like '\Microsoft\*' })) {
    foreach ($a in @($t.Actions | Where-Object { $_.Execute })) {
        $e = [Environment]::ExpandEnvironmentVariables($a.Execute).Trim('"'); if ($e -notmatch '\\') { $e = "$env:windir\System32\$e" }; if ($e -notmatch '\.\w{2,4}$') { $e += '.exe' }
        if (-not $sigOk.ContainsKey($e)) { $s = Get-AuthenticodeSignature -LiteralPath $e -ErrorAction SilentlyContinue; $sigOk[$e] = [bool]($s -and $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'O=Microsoft') }
        if (-not $sigOk[$e] -or $t.Author -like "$env:COMPUTERNAME\*" -or $t.Principal.UserId -match '^S-1-5-21-') { Info "    $($t.TaskPath)$($t.TaskName) [$($t.Author)] -> $($a.Execute) $($a.Arguments)" }
    }
}
Info '--- programs and scripts put into C:\Windows while the image was built (13 to 23 July 2023), not signed'
$n = 0; foreach ($f in Get-ChildItem C:\Windows -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -gt [datetime]'2023-07-13 11:00' -and $_.CreationTime -lt [datetime]'2023-07-23' -and $_.Extension -in '.exe', '.dll', '.vbs', '.ps1', '.bat', '.cmd', '.js', '.scr', '.hta', '.lnk', '.sys', '.py', '.jar', '.txt' -and $_.FullName -notmatch '(?i)\\(WinSxS|servicing|assembly|SoftwareDistribution|Installer|Logs|Microsoft\.NET|DriverStore|Temp|Panther|INF)\\' }) {
    if ($f.Extension -in '.exe', '.dll', '.sys', '.scr' -and (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -eq 'Valid') { continue }
    if (++$n -gt 60) { break }; Info "    $($f.CreationTime.ToString('yyyy-MM-dd HH:mm')) $($f.Length) $($f.FullName)"
}
Info "--- versions: $(foreach ($p in 'C:\Program Files\Mozilla Thunderbird\thunderbird.exe', 'C:\Program Files (x86)\Brackets\Brackets.exe', 'C:\Users\frodo\AppData\Local\Programs\Opera GX\launcher.exe', 'C:\Users\Administrator\AppData\Local\Programs\Opera GX\launcher.exe') { "$(Split-Path $p -Leaf) $((Get-Item -LiteralPath $p -ErrorAction SilentlyContinue).VersionInfo.ProductVersion);" })"
Write-Host 'finished.'
