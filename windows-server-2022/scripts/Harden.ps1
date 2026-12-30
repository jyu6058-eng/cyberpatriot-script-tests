<#
.SYNOPSIS
  CyberPatriot WINDOWS SERVER 2022 HARDEN script: account policy, audit policy,
  security options, firewall, Defender, SMB, RDP security, updates, risky
  features, and on a domain controller the domain GPOs, AD account flags and DNS.

.DESCRIPTION
  Built for Windows Server 2022 images (domain controllers and member/standalone
  servers). It stops on Windows 10/11 unless you add -Force.

  Designed around one rule: never break something the README might need.
  So this script does NOT:
    - delete users, change passwords or remove group members (use Users.ps1)
    - turn Remote Desktop on or off (it only secures RDP)
    - block ports or import a firewall rule set (it only turns the firewall on)
    - remove folder exclusions from Defender (practice images may need one for the scorer)
    - touch SMBv2/v3 (disabling the SMB client has been a 5-point penalty)
    - stop or disable services, except a short list no README server needs:
      Remote Registry, SSDP, UPnP host, Simple TCP/IP, and the Print Spooler on a
      domain controller with no shared printers (skip all of them: -KeepServices)

  Before changing anything it saves a backup folder on the Desktop with your
  old security policy, audit policy, firewall and the registry keys it edits.

.USAGE
  Elevated PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Harden.ps1 -DryRun      # show what would change, change nothing
    .\Harden.ps1              # apply
  Optional switches:
    -SkipFeatures   do not disable SMB1 / PowerShell 2.0 / Telnet / TFTP
    -SkipUserFlags  do not touch per-user flags (password expiry, delegation, etc.)
    -KeepServices   do not disable Remote Registry, SSDP, UPnP, Simple TCP/IP or the DC Print Spooler
    -ExploitProtection  also turn on system DEP (OptOut), CFG, SEHOP and ASLR.
                    Test first: very old README apps can crash with these on.
    -MinPasswordLength 10   when the README gives an exact number (default 14)
    -Force          run on a Windows 10/11 workstation anyway (not what it is tuned for)

  Do the Forensics Questions first. Snapshot the VM first when practicing.
  Reboot when it finishes (LSA protection and feature removal need it).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipFeatures,
    [switch]$SkipUserFlags,
    [switch]$KeepServices,
    [switch]$ExploitProtection,
    [ValidateRange(8, 14)][int]$MinPasswordLength = 14,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }

$osInfo      = Get-CimInstance Win32_OperatingSystem
$productType = [int]$osInfo.ProductType   # 1 workstation, 2 DC, 3 server
$isDC        = ($productType -eq 2)
if ($productType -eq 1 -and -not $Force) {
    Write-Host "This Harden.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation." -ForegroundColor Red
    Write-Host 'Use the general Windows version for Windows 10/11, or add -Force to run this one anyway.' -ForegroundColor Red
    exit 1
}
$engineRx    = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|[A-Z]:\\(Program Files( \(x86\))?\\)?Scor(e|ing)([ _-]?(engine|client|server|report))?\\|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'   # scoring engines: never touch
$meSid       = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$meName      = $env:USERNAME
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom: AD user MAGISTRATE)
$stamp       = Get-Date -Format 'yyyyMMdd-HHmmss'
$desktop     = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = Join-Path $env:PUBLIC 'Desktop' }   # e.g. running as SYSTEM
$backup      = Join-Path $desktop "CP-Backup-$stamp"
$log         = New-Object System.Collections.Generic.List[string]

$script:logFile = $null   # set once the backup folder exists; every line is appended at once, so an interrupted run still leaves a log
function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c; $log.Add($t); if ($script:logFile) { try { Add-Content -LiteralPath $script:logFile -Value $t -Encoding UTF8 } catch {} } }
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }

$script:Desired = @{}     # HKLM values Harden wants; Group Policy files that set them differently are fixed too
$script:Undesired = @{}   # HKLM values Harden removes; Group Policy files that set them are fixed too
function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if ($Path -like 'HKLM:\*') { $script:Desired[(($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLower()] = @($Value, $Type, "$Path\$Name") }
    $old = $null
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($k) { $old = $k.GetValue($Name, $null) }
    if ($null -ne $old -and [string]$old -eq [string]$Value) { return }
    $show = { param($x) if ($null -eq $x) { '(not set)' } elseif ($x -is [array]) { if ($x.Count) { '(' + ($x -join ', ') + ')' } else { '(empty)' } } else { $x } }
    $msg = "{0}\{1}: {2} -> {3}" -f $Path, $Name, (& $show $old), (& $show $Value)
    if ($DryRun) { Say "  would set $msg" 'Yellow'; return }
    if (-not $k) { New-Item -Path $Path -Force | Out-Null }   # only when the key is missing (New-Item -Force on an existing key wipes it)
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    Say "  set $msg" 'Green'
}
function Remove-RegValue([string]$Path, [string]$Name) {
    if ($Path -like 'HKLM:\*') { $script:Undesired[(($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLower()] = "$Path\$Name" }
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k -or $null -eq $k.GetValue($Name, $null)) { return }
    if ($DryRun) { Say "  would remove $Path\$Name (currently $($k.GetValue($Name)))" 'Yellow'; return }
    Remove-ItemProperty -LiteralPath $Path -Name $Name -Force
    Say "  removed $Path\$Name" 'Green'
}
# Registry.pol (Administrative Templates; gpedit.msc and every GPO): 'PReg' + version 1, then [key;name;type;size;data] in UTF-16LE
function Read-PolEntries([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return $null }
    $u = [Text.Encoding]::Unicode
    $readStr = { param([ref]$pos) $s0 = $pos.Value; while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }; $t = $u.GetString($b, $s0, $pos.Value - $s0); $pos.Value += 2; $t }
    $p = 8; $out = New-Object System.Collections.Generic.List[object]
    while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B) {
        $p += 2
        $key = & $readStr ([ref]$p); $p += 2
        $name = & $readStr ([ref]$p); $p += 2
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6
        $size = [BitConverter]::ToUInt32($b, $p); $p += 6
        $data = New-Object byte[] $size
        if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }
        $p += $size + 2
        $out.Add([pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data })
    }
    return ,$out
}
function Write-PolEntries([string]$path, $entries) {
    $u = [Text.Encoding]::Unicode
    $ms = New-Object IO.MemoryStream
    $w = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg')); & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $entries) {
        & $w $u.GetBytes('['); & $w $u.GetBytes($e.Key + [char]0); & $w $u.GetBytes(';'); & $w $u.GetBytes($e.Name + [char]0); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Type)); & $w $u.GetBytes(';'); & $w ([BitConverter]::GetBytes([uint32]$e.Data.Length)); & $w $u.GetBytes(';')
        & $w ([byte[]]$e.Data); & $w $u.GetBytes(']')
    }
    [IO.File]::WriteAllBytes($path, $ms.ToArray())
}
# Makes a Registry.pol agree with what Harden set or removed. Returns the changes; rewrites the file unless -DryRun.
function Repair-PolFile([string]$polPath) {
    $entries = Read-PolEntries $polPath
    if ($null -eq $entries) { return @() }
    $u = [Text.Encoding]::Unicode
    $changes = @(); $keep = New-Object System.Collections.Generic.List[object]
    foreach ($e in $entries) {
        $mk = ('machine\' + $e.Key + '\' + $e.Name).ToLower()
        # A policy set to "Disabled" can be stored as **del.<name>: Windows then deletes that value at every refresh (Startup Central: AutoPlay)
        if ("$($e.Name)".StartsWith('**del.')) {
            $mk2 = ('machine\' + $e.Key + '\' + $e.Name.Substring(6)).ToLower()
            if ($script:Desired.ContainsKey($mk2) -and [string]$script:Desired[$mk2][1] -in 'DWord', 'String', 'ExpandString', 'MultiString') { $e = [pscustomobject]@{ Key = $e.Key; Name = $e.Name.Substring(6); Type = 0; Data = [byte[]]@() }; $mk = $mk2 }
        }
        if ($e.Name -and -not $e.Name.StartsWith('**') -and $script:Undesired.ContainsKey($mk)) { $changes += "removed $($e.Key)\$($e.Name)"; continue }
        if ($e.Name -and $script:Desired.ContainsKey($mk)) {
            $want = $script:Desired[$mk]; $wv = $want[0]; $code = $null; $bytes = $null
            switch ([string]$want[1]) {
                'DWord'        { $code = 4; $bytes = [BitConverter]::GetBytes([uint32]$wv) }
                'String'       { $code = 1; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'ExpandString' { $code = 2; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'MultiString'  { $code = 7; $bytes = $u.GetBytes((@($wv | ForEach-Object { [string]$_ + [char]0 }) -join '') + [char]0) }
            }
            if ($null -ne $code -and ($e.Type -ne $code -or [Convert]::ToBase64String($e.Data) -ne [Convert]::ToBase64String($bytes))) {
                $changes += "$($e.Key)\$($e.Name) -> $(if ($wv -is [array]) { '(' + ($wv -join ', ') + ')' } else { $wv })"
                $e = [pscustomobject]@{ Key = $e.Key; Name = $e.Name; Type = $code; Data = $bytes }
            }
        }
        $keep.Add($e)
    }
    if ($changes.Count -and -not $DryRun) {
        Copy-Item -LiteralPath $polPath (Join-Path $backup ('Registry.pol-' + ($polPath -replace '[:\\{}]', '_'))) -Force
        Write-PolEntries $polPath $keep
    }
    return $changes
}
function Run([string]$what, [scriptblock]$action) {
    if ($DryRun) { Say "  would $what" 'Yellow'; return }
    try { & $action; Say "  $what" 'Green' } catch { Say "  FAILED: $what - $($_.Exception.Message)" 'Red' }
}

# What a web address answers right now: the HTTP status number, or 0 with the reason when nothing answers
function Get-WebAnswer([string]$url, [string]$hostName) {
    try {
        $rq = [Net.HttpWebRequest]::Create($url); $rq.Timeout = 10000; $rq.Proxy = $null; $rq.AllowAutoRedirect = $false; $rq.UserAgent = 'local check'; if ($hostName) { $rq.Host = $hostName }
        $rs = $rq.GetResponse(); $code = [int]$rs.StatusCode; $rs.Close(); return @{ Code = $code; Text = "$code" }
    } catch {
        $we = $_.Exception; while ($we -and $we -isnot [Net.WebException]) { $we = $we.InnerException }
        if ($we -and $we.Response) { $code = [int]([Net.HttpWebResponse]$we.Response).StatusCode; $we.Response.Close(); return @{ Code = $code; Text = "$code" } }
        return @{ Code = 0; Text = "no answer ($($_.Exception.GetBaseException().Message))" }
    }
}
function Get-SiteAddresses($site) {   # http bindings look like *:80:  or  10.0.0.5:8080:www.example.com
    foreach ($bd in @($site.Bindings.Collection | Where-Object { $_.protocol -eq 'http' })) {
        if ([string]$bd.bindingInformation -match '^(.*):(\d+):([^:]*)$') { @{ Url = "http://$(if ($Matches[1] -in '*', '', '0.0.0.0') { 'localhost' } else { $Matches[1] }):$($Matches[2])/"; HostName = $Matches[3] } }
    }
}
# Accounts that IIS signs in with: a web site's visitors, an application pool, a shared folder. Name -> what uses it.
function Get-IisAccounts {
    $found = @{}; $cfg = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (-not (Test-Path -LiteralPath $cfg)) { return $found }
    $where = 'IIS'
    foreach ($l in Get-Content -LiteralPath $cfg -ErrorAction SilentlyContinue) {
        if ($l -match '<location\s+path="([^"]*)"') { $where = "the web site $($Matches[1])" } elseif ($l -match '<add\s+name="([^"]+)".*(managedRuntimeVersion|autoStart|managedPipelineMode)') { $where = "the application pool $($Matches[1])" } elseif ($l -match '<site\s+name="([^"]+)"') { $where = "the web site $($Matches[1])" } elseif ($l -match '</location>') { $where = 'IIS' }
        if ($l -match '\buserName="([^"]+)"' -and $Matches[1] -ne 'IUSR') { $found[($Matches[1] -split '\\')[-1]] = $where }
    }
    return $found
}
# Accounts that must keep signing in after Harden: you, the automatic sign-in user, and what services and IIS use
function Get-UsedAccounts {
    $used = @{}
    foreach ($sv in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) { $w = "$($sv.StartName)"; if ($w -and $w -notmatch '^(?i)(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') { $used[($w -split '\\')[-1] -replace '@.*$', ''] = "the service $($sv.Name)" } }
    $ii = Get-IisAccounts; foreach ($n in $ii.Keys) { $used[$n] = $ii[$n] }
    $wk = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wk -and "$($wk.GetValue('DefaultUserName', ''))") { $used["$($wk.GetValue('DefaultUserName', ''))"] = 'the main user' }
    if ($meSid -notmatch '^S-1-5-18$') { $used[$meName] = 'you' }
    return $used
}
function Test-PasswordExpired([string]$n) {   # $null = no such account
    try {
        if ($isDC) { return [bool](Get-ADUser -Identity $n -Properties PasswordExpired -ErrorAction Stop).PasswordExpired }
        $lu = Get-LocalUser -Name $n -ErrorAction Stop; if (-not $lu) { return $null }
        return ([int]([ADSI]"WinNT://$env:COMPUTERNAME/$n,user").PasswordExpired.Value -eq 1)
    } catch { return $null }
}
function Get-AllWebAnswers {
    $all = [ordered]@{}
    if ((Get-Service W3SVC -ErrorAction SilentlyContinue).Status -ne 'Running') { return $all }
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    foreach ($site in Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) { foreach ($ad in Get-SiteAddresses $site) { $all["$($site.Name) $($ad.Url) $($ad.HostName)".Trim()] = Get-WebAnswer $ad.Url $ad.HostName } }
    return $all
}

Say "CyberPatriot Harden.ps1  $(if ($DryRun) {'(DRY RUN - nothing will change)'})" 'Cyan'
Say "Role: $(switch ($productType) { 1 {'Workstation'} 2 {'Domain Controller'} 3 {'Server'} })   OS: $($osInfo.Caption) build $($osInfo.BuildNumber)   User: $meName"
if ($productType -ne 1 -and [int]$osInfo.BuildNumber -ne 20348) { Say '  Tuned for Server 2022 (build 20348); nearly every step also applies to Server 2016/2019/2025.' 'Yellow' }

# ------------------------------------------------------------------ 0. backup
Step 'Backup current settings'
if (-not $DryRun) {
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    $script:logFile = Join-Path $backup 'harden-log.txt'
    $log | ForEach-Object { Add-Content -LiteralPath $script:logFile -Value $_ -Encoding UTF8 }
    secedit /export /cfg "$backup\secpol-before.inf" /quiet | Out-Null
    auditpol /backup /file:"$backup\auditpol-before.csv" | Out-Null
    netsh advfirewall export "$backup\firewall-before.wfw" | Out-Null
    $keys = @{
        'lsa'          = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
        'lanmanserver' = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        'lanmanwks'    = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
        'policies-sys' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
        'policies'     = 'HKLM\SOFTWARE\Policies'
        'terminal'     = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
    }
    foreach ($n in $keys.Keys) { reg export $keys[$n] "$backup\$n.reg" /y | Out-Null }
    Say "  saved to $backup" 'Green'
    Say '  To undo security policy: secedit /configure /db undo.sdb /cfg "<backup>\secpol-before.inf"' 'DarkGray'
    Say '  To undo audit policy:    auditpol /restore /file:"<backup>\auditpol-before.csv"' 'DarkGray'
    Say '  To undo a registry key:  reg import "<backup>\<name>.reg"' 'DarkGray'
} else { Say '  (skipped in dry run)' 'Yellow' }

$webBefore = Get-AllWebAnswers   # compared again at the end: hardening must not take a web site down
$usedAccounts = Get-UsedAccounts
$expiredBefore = @($usedAccounts.Keys | Where-Object { Test-PasswordExpired $_ })

# ------------------------------------------------------------------ 0b. missing core tools
# A "broken" image can delete Windows tools (My Little Pony deleted cmd.exe). sfc restores one file from Windows' own store.
$missingTools = @('System32\cmd.exe', 'System32\conhost.exe', 'regedit.exe', 'System32\taskmgr.exe', 'System32\mmc.exe', 'System32\sc.exe', 'System32\net.exe', 'System32\reg.exe', 'System32\secedit.exe', 'System32\auditpol.exe', 'System32\gpupdate.exe', 'System32\services.msc', 'System32\eventvwr.msc', 'System32\taskschd.msc' |
    ForEach-Object { Join-Path $env:SystemRoot $_ } | Where-Object { -not (Test-Path -LiteralPath $_) })
if ($missingTools.Count) {
    Step 'Restore missing Windows tools'
    $sfc = Join-Path $env:SystemRoot 'System32\sfc.exe'
    foreach ($f in $missingTools) {
        $f2 = $f
        if (Test-Path $sfc) { Run "restore $f2 (sfc /scanfile)" { & $sfc "/scanfile=$f2" | Out-Null; if (-not (Test-Path -LiteralPath $f2)) { throw 'sfc could not restore it; try DISM /Online /Cleanup-Image /RestoreHealth, then sfc again' } } }
        else { Say "  $f2 is missing and so is sfc.exe - run DISM /Online /Cleanup-Image /RestoreHealth" 'Yellow' }
    }
}

# Planted trick (Beyond Journey's End): .cmd files open in Notepad, so scripts and tools seem broken
$assocBad = @('exefile', 'comfile', 'batfile', 'cmdfile' | Where-Object { [string](Get-Item -LiteralPath "HKLM:\SOFTWARE\Classes\$_\shell\open\command" -ErrorAction SilentlyContinue).GetValue('') -ne '"%1" %*' })
if ($assocBad.Count) {
    Step 'File types that must run'
    foreach ($ft in $assocBad) {
        $fk = "HKLM:\SOFTWARE\Classes\$ft\shell\open\command"; $was = [string](Get-Item -LiteralPath $fk -ErrorAction SilentlyContinue).GetValue('')
        Run "$ft opened with '$was': back to the Windows default" { if (-not (Test-Path -LiteralPath $fk)) { New-Item -Path $fk -Force -ErrorAction Stop | Out-Null }; Set-Item -LiteralPath $fk -Value '"%1" %*' -ErrorAction Stop; if ([string](Get-Item -LiteralPath $fk).GetValue('') -ne '"%1" %*') { throw 'the value did not change' } }
    }
}

# ------------------------------------------------------------------ 1. account policy + user rights
# Windows refuses to change the flags of an account with a BLANK password once a minimum password length is set (System
# Hardening 9: 20 of 25 users failed). So local users are done first, and tried again near the end.
function Set-LocalUserFlags([switch]$Last) {
    # The flags come from Win32_UserAccount: Get-LocalUser shows no expiry DATE for a blank password, even when the flag is right
    $flag = @{}; foreach ($w in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE' -ErrorAction SilentlyContinue) { $flag["$($w.SID)"] = $w }
    foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -notmatch $engineUserRx }) {
        if ($u.Name -match '^(?i)(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET)$') { if ($Last) { Say "  user $($u.Name): left alone (a mail or web server's own account)" 'DarkGray' }; continue }
        $w = $flag[$u.SID.Value]
        if (-not $(if ($w) { $w.PasswordExpires } else { $u.PasswordExpires }) -or -not $u.UserMayChangePassword) {
            $what = "user $($u.Name): password expires, user may change password"
            if ($DryRun) { if ($Last) { Say "  would $what" 'Yellow' } }
            else {
                try { Set-LocalUser -SID $u.SID -PasswordNeverExpires $false -UserMayChangePassword $true -ErrorAction Stop; Say "  $what" 'Green' }
                catch { if ($Last) { Say "  FAILED: $what - $("$($_.Exception.Message)".Trim())" 'Red'; $script:blankPw += $u.Name } }
            }
        }
        if ($Last -and -not $u.PasswordRequired) {
            $n = $u.Name
            Run "user ${n}: password required" { net user "$n" /passwordreq:yes 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { $script:blankPw += $n; throw "net user exit $LASTEXITCODE" } }
        }
    }
}
$script:blankPw = @()
if (-not $isDC -and -not $SkipUserFlags -and -not $DryRun) { Step 'Local users: password expires'; Set-LocalUserFlags }

# Domain users, the password policy and the GPOs are changed through Active Directory Web Services (ADWS). On Startup Central it was not running
# after the first start: those steps failed (8 points) until the server was restarted.
$adwsDown = $false
function Test-Adws { try { Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue; $null = Get-ADDomain -ErrorAction Stop; $true } catch { $false } }
if ($isDC -and -not (Test-Adws)) {
    Step 'Active Directory Web Services (ADWS): users, password policy and GPOs of the domain need it'
    $adwsDown = $true
    $s = Get-Service ADWS -ErrorAction SilentlyContinue
    if ($DryRun) { Say "  would start it (it does not answer now: $($s.StartType)/$($s.Status))" 'Yellow' }
    elseif ($s) {
        $was = "$($s.StartType)/$($s.Status)"
        if ($s.StartType -eq 'Disabled') { Run 'ADWS -> Automatic (was Disabled)' { Set-Service ADWS -StartupType Automatic -ErrorAction Stop } }
        if ($s.Status -eq 'Stopped') { try { Start-Service ADWS -ErrorAction Stop } catch { Say "  $("$($_.Exception.Message)".Trim())" 'Yellow' } }
        $until = (Get-Date).AddSeconds(60)
        while ((Get-Service ADWS).Status -ne 'Stopped' -and (Get-Date) -lt $until) { if (Test-Adws) { $adwsDown = $false; break }; Start-Sleep -Seconds 3 }
        if (-not $adwsDown) {
            Say "  started (was $was)" 'Green'
            # The module was loaded while ADWS was down, so its AD: drive is missing
            if (-not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) { try { $null = New-PSDrive -Name AD -PSProvider ActiveDirectory -Root '//RootDSE/' -Scope Script -ErrorAction Stop } catch { Say "  no AD: drive - $($_.Exception.Message)" 'Yellow' } }
        }
    }
    if ($adwsDown -and -not $DryRun) { Say '  It does not start. The domain steps below will fail. RESTART the server, then run Harden.ps1 again.' 'Red' }
}

Step 'Account policy (password + lockout) and dangerous user rights'
if ($isDC) {
    # The domain's password/lockout/Kerberos policy comes from the Default Domain Policy GPO: its GptTmpl.inf in SYSVOL.
    # Edit that file, then raise the GPO version in BOTH GPT.INI and the AD object, or the change is never applied.
    $ddp = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
    $want = [ordered]@{
        'System Access'   = [ordered]@{ MinimumPasswordAge = 1; MaximumPasswordAge = 60; MinimumPasswordLength = $MinPasswordLength; PasswordComplexity = 1; PasswordHistorySize = 24; ClearTextPassword = 0; LockoutBadCount = 10; ResetLockoutCount = 30; LockoutDuration = 30 }
        'Kerberos Policy' = [ordered]@{ MaxTicketAge = 10; MaxRenewAge = 7; MaxServiceAge = 600; MaxClockSkew = 5; TicketValidateClient = 1 }
    }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domObj = Get-ADDomain -ErrorAction Stop
        $gpoDN  = "CN=$ddp,CN=Policies,CN=System,$($domObj.DistinguishedName)"
        $gpoAD  = Get-ADObject -Identity $gpoDN -Properties versionNumber -ErrorAction Stop
        $sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol
        $gpoDir = Join-Path $sysvol "$($domObj.DNSRoot)\Policies\$ddp"
        $tmpl   = Join-Path $gpoDir 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        $gptIni = Join-Path $gpoDir 'GPT.INI'
        if (-not (Test-Path $tmpl)) { throw "not found: $tmpl" }
        $text  = [IO.File]::ReadAllText($tmpl)          # usually UTF-16 with a BOM; ReadAllText detects it
        $lines = New-Object System.Collections.Generic.List[string]
        $text -split "`r?`n" | ForEach-Object { $lines.Add($_) }
        $changed = @()
        foreach ($sec in $want.Keys) {
            $hdr = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim() -ieq "[$sec]") { $hdr = $i; break } }
            if ($hdr -lt 0) { $lines.Add("[$sec]"); $hdr = $lines.Count - 1 }
            $end = $lines.Count; for ($i = $hdr + 1; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim().StartsWith('[')) { $end = $i; break } }
            foreach ($k in $want[$sec].Keys) {
                $v = $want[$sec][$k]; $found = $false
                for ($i = $hdr + 1; $i -lt $end; $i++) {
                    if ($lines[$i] -match "^\s*$k\s*=\s*(.*)$") {
                        $found = $true
                        if ($Matches[1].Trim() -ne "$v") { $changed += "$k $($Matches[1].Trim()) -> $v"; $lines[$i] = "$k = $v" }
                        break
                    }
                }
                if (-not $found) { $lines.Insert($end, "$k = $v"); $end++; $changed += "$k (not set) -> $v" }
            }
        }
        if ($changed.Count -eq 0) { Say '  Default Domain Policy already has the recommended password, lockout and Kerberos values' 'Green' }
        elseif ($DryRun) { foreach ($c in $changed) { Say "  would set Default Domain Policy $c" 'Yellow' } }
        else {
            Copy-Item $tmpl (Join-Path $backup 'DefaultDomainPolicy-GptTmpl.inf') -Force
            Copy-Item $gptIni (Join-Path $backup 'DefaultDomainPolicy-GPT.INI') -Force
            [IO.File]::WriteAllText($tmpl, ($lines -join "`r`n"), [Text.Encoding]::Unicode)
            $ini = [IO.File]::ReadAllText($gptIni)
            $fileVer = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [int]$Matches[1] } else { 0 }
            $newVer = [Math]::Max($fileVer, [int]$gpoAD.versionNumber) + 1      # +1 = computer-side version
            if ($ini -match '(?im)^\s*Version\s*=') { $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer") } else { $ini = $ini.TrimEnd() + "`r`nVersion=$newVer`r`n" }
            [IO.File]::WriteAllText($gptIni, $ini, [Text.Encoding]::ASCII)
            Set-ADObject -Identity $gpoDN -Replace @{ versionNumber = $newVer } -ErrorAction Stop
            foreach ($c in $changed) { Say "  Default Domain Policy: $c" 'Green' }
            Say "  GPO version $fileVer -> $newVer (GPT.INI and AD). gpupdate /force at the end applies it; check with: net accounts" 'Green'
        }
    } catch {
        Say "  FAILED to edit the Default Domain Policy automatically: $($_.Exception.Message)" 'Red'
        Say '  Do it by hand: gpmc.msc > Default Domain Policy > Edit > Computer Configuration > Policies > Windows Settings >' 'Yellow'
        Say '    Security Settings > Account Policies (Password Policy, Account Lockout Policy, Kerberos Policy), then gpupdate /force' 'Yellow'
    }
    Say '  User Rights on a DC live in GPOs (Default Domain Controllers Policy). The "Domain GPOs" step near the end removes Everyone, Users and single users from the dangerous ones.' 'Yellow'
} else {
    $delegation = ''   # workstations and member servers: nobody
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = $MinPasswordLength
PasswordComplexity = 1
PasswordHistorySize = 24
ClearTextPassword = 0
LockoutBadCount = 10
LockoutDuration = 30
ResetLockoutCount = 30
EnableGuestAccount = 0
LSAAnonymousNameLookup = 0
[Privilege Rights]
SeTrustedCredManAccessPrivilege =
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeCreatePermanentPrivilege =
SeLockMemoryPrivilege =
SeRelabelPrivilege =
SeEnableDelegationPrivilege = $delegation
SeDebugPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeLoadDriverPrivilege = *S-1-5-32-544
SeSystemEnvironmentPrivilege = *S-1-5-32-544
SeManageVolumePrivilege = *S-1-5-32-544
SeProfileSingleProcessPrivilege = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
"@
    Say "  Password: min age 1, max age 60, length $MinPasswordLength, history 24, complexity on, reversible off   (README gives another length? -MinPasswordLength)"
    Say '  Lockout:  10 attempts, 30 min duration, 30 min reset   (below 5 has been scored as a PENALTY)'
    Say '  Rights:   Act as OS / Credential Manager / Create token / Delegation = nobody; Debug, Take ownership, Load driver = Administrators; Guests denied logon'
    if (-not $DryRun) {
        $infPath = Join-Path $backup 'cp-hardened.inf'
        $dbPath  = Join-Path $backup 'cp-hardened.sdb'
        $inf | Set-Content -Path $infPath -Encoding Unicode
        $out = secedit /configure /db $dbPath /cfg $infPath /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
        if ($LASTEXITCODE -eq 0) { Say '  secedit applied OK' 'Green' } else { Say "  secedit exit code $LASTEXITCODE (check %windir%\security\logs\scesrv.log): $out" 'Red' }
    } else { Say '  would apply the template above with secedit' 'Yellow' }
}

# ------------------------------------------------------------------ 2. audit policy
Step 'Audit policy'
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'
Run 'enable Success+Failure auditing on every subcategory (auditpol)' {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # fallback: the nine audit categories by GUID (works on any language of Windows)
        $cats = '{69979848-797A-11D9-BED3-505054503030},{69979849-797A-11D9-BED3-505054503030},{6997984A-797A-11D9-BED3-505054503030},{6997984B-797A-11D9-BED3-505054503030},{6997984C-797A-11D9-BED3-505054503030},{6997984D-797A-11D9-BED3-505054503030},{6997984E-797A-11D9-BED3-505054503030},{6997984F-797A-11D9-BED3-505054503030},{69979850-797A-11D9-BED3-505054503030}'
        auditpol /set /category:$cats /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }
    }
}

# ------------------------------------------------------------------ 3. security options
Step 'Security options (Local Policies > Security Options)'
$L  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$LS = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$LW = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$SY = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-Reg $L 'RestrictAnonymousSAM' 1        # Do not allow anonymous enumeration of SAM accounts
Set-Reg $L 'RestrictAnonymous' 1           # ...of SAM accounts and shares
Set-Reg $L 'EveryoneIncludesAnonymous' 0
Set-Reg $L 'NoLMHash' 1
Set-Reg $L 'LmCompatibilityLevel' 5        # NTLMv2 only, refuse LM & NTLM
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes' 2147483640   # Kerberos: AES only, no DES or RC4 (CIS Server 2022)
Set-Reg $L 'LimitBlankPasswordUse' 1
Set-Reg $L 'DisableDomainCreds' 1          # do not store network credentials
Set-Reg "$L\MSV1_0" 'NTLMMinClientSec' 537395200   # require NTLMv2 session security + 128-bit
Set-Reg "$L\MSV1_0" 'NTLMMinServerSec' 537395200
Set-Reg "$L\MSV1_0" 'allownullsessionfallback' 0
Set-Reg $LS 'RequireSecuritySignature' 1
Set-Reg $LS 'EnableSecuritySignature' 1
Set-Reg $LS 'RestrictNullSessAccess' 1
Set-Reg $LS 'EnableForcedLogOff' 1
Set-Reg $LW 'RequireSecuritySignature' 1
Set-Reg $LW 'EnableSecuritySignature' 1
Set-Reg $LW 'EnablePlainTextPassword' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireSignOrSeal' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SealSecureChannel' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SignSecureChannel' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireStrongKey' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0   # SEHOP (CIS MSS)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'ObCaseInsensitive' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1
Set-Reg $LS 'autodisconnect' 15                # SMB server idle session timeout (minutes)
$psShellKey = 'Registry::HKEY_CLASSES_ROOT\Microsoft.PowerShellScript.1\Shell'
if ((Get-Item -LiteralPath $psShellKey -ErrorAction SilentlyContinue).GetValue('') -eq '0') {
    Run '.ps1 double-click opens Notepad again instead of running the script' { Set-ItemProperty -LiteralPath $psShellKey -Name '(default)' -Value 'Open' -ErrorAction Stop }
}
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AllocateCDRoms' '1' 'String'   # CD-ROM access for the local user only
# UAC + logon screen
Set-Reg $SY 'EnableLUA' 1
Set-Reg $SY 'ConsentPromptBehaviorAdmin' 2     # prompt for consent on the secure desktop
Set-Reg $SY 'ConsentPromptBehaviorUser' 0      # standard users: automatically deny elevation
Set-Reg $SY 'PromptOnSecureDesktop' 1
Set-Reg $SY 'FilterAdministratorToken' 1
Set-Reg $SY 'EnableInstallerDetection' 1
Set-Reg $SY 'EnableSecureUIAPaths' 1
Set-Reg $SY 'EnableVirtualization' 1
Set-Reg $SY 'DisableCAD' 0                     # require CTRL+ALT+DEL
Set-Reg $SY 'DontDisplayLastUserName' 1
Set-Reg $SY 'InactivityTimeoutSecs' 900
Set-Reg $SY 'ShutdownWithoutLogon' 0
# Values Windows keeps secure by default; images plant the opposite (from CIS and the CyberPatriot-Toolkit checklists)
$LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-Reg $LSA 'ForceGuest' 0                                   # sharing model: Classic, not Guest only
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'DisablePasswordChange' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares' ([string[]]@()) 'MultiString'
if (-not $isDC) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionPipes' ([string[]]@()) 'MultiString'
    Set-Reg $LSA 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'   # remote SAM calls: Administrators only
}
# PrintNightmare: only admins install printer drivers, and Point and Print always warns and elevates
$PNP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
Set-Reg $PNP 'RestrictDriverInstallationToAdministrators' 1
Set-Reg $PNP 'NoWarningNoElevationOnInstall' 0
Set-Reg $PNP 'UpdatePromptSettings' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0   # LLMNR off (name-poisoning attacks)
# Network stack (MSS settings in the CIS benchmark)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1
# Not set on purpose: NetBT NodeType = 2 (P-node, a CIS item). With no WINS server it also stops the NetBIOS fallback that
# finds the PDC when DNS cannot, and then a DC silently stops applying the Default Domain Policy (both DC practice images).
# CIS Windows Server 2022 Level 1 values that never get in a README's way
$SYSP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
Set-Reg $SYSP 'DontDisplayNetworkSelectionUI' 1
Set-Reg $SYSP 'DontEnumerateConnectedUsers' 1
Set-Reg $SYSP 'BlockDomainPicturePassword' 1
Set-Reg $SYSP 'AllowDomainPINLogon' 0
Set-Reg $SY 'DisableAutomaticRestartSignOn' 1                       # no automatic sign-in after an update restart
Set-Reg "$SY\CredSSP\Parameters" 'AllowEncryptionOracle' 0          # CredSSP: Force Updated Clients
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3   # boot-start drivers: good, unknown, bad-but-critical
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'SafeForScripting' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 1   # Spooler RPC packet privacy
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1
$NC = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections'
Set-Reg $NC 'NC_AllowNetBridge_NLA' 0
Set-Reg $NC 'NC_ShowSharedAccessUI' 0
Set-Reg $NC 'NC_StdDomainUserSetLocation' 1
if (-not $isDC) {
    Set-Reg $SY 'LocalAccountTokenFilterPolicy' 0   # UAC remote restrictions for local accounts (stops pass-the-hash with a local admin)
}
if ($isDC) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2   # require LDAP signing
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2   # LDAPS channel binding: always (CIS DC)
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RefusePasswordChange' 0
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'FullSecureChannelProtection' 1   # Zerologon enforcement
    Set-Reg $L 'SubmitControl' 0                    # Server Operators may not schedule tasks
    if ($null -ne (Get-Item $L).GetValue('DsrmAdminLogonBehavior', $null)) { Set-Reg $L 'DsrmAdminLogonBehavior' 0 }     # planted (Town of Salem): the DSRM administrator logs on only in Directory Services Restore Mode
    Remove-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'VulnerableChannelAllowList'   # re-opens Zerologon for whoever it lists (King Arthur's Castle: Everyone)
}
# Event log sizes (CIS): a small Security log rolls over and loses the evidence
$EL = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog'
Set-Reg "$EL\Security" 'MaxSize' 196608
foreach ($lg in 'Application', 'System', 'Setup') { Set-Reg "$EL\$lg" 'MaxSize' 32768 }

# ------------------------------------------------------------------ 4. credential theft protection
Step 'Credential protection'
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$wlKey = Get-Item -LiteralPath $wl -ErrorAction SilentlyContinue
if ($wlKey -and $wlKey.GetValue('DefaultPassword', $null)) { Say "  Winlogon stored a plain-text password for '$($wlKey.GetValue('DefaultUserName', ''))' (write it down if a forensics question asks)" 'Yellow' }
Remove-RegValue $wl 'DefaultPassword'
if ($wlKey -and [string]$wlKey.GetValue('AutoAdminLogon', '') -eq '1') { Set-Reg $wl 'AutoAdminLogon' '0' 'String' }
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
Set-Reg $L 'RunAsPPL' 1                            # LSA protection, needs reboot
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
Set-Reg 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0

# ------------------------------------------------------------------ 4b. sign-in screen backdoors
# Sticky keys & co. run as SYSTEM from the logon screen. A Debugger value (IFEO) or a copied cmd.exe turns them
# into a SYSTEM shell without a password (Beyond Journey's End: sethc.exe -> cmd.exe). Answer forensics first.
Step 'Sign-in screen backdoors (sticky keys, IFEO debuggers) and netsh helper DLLs'
$accTools = 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe'
# Tools nothing legitimate ever redirects (Process Explorer's "replace Task Manager" uses a Debugger on taskmgr.exe, so that one is checked)
$noDebugger = $accTools + @('cmd.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'regedit.exe', 'mmc.exe', 'msconfig.exe', 'eventvwr.exe', 'explorer.exe',
    'MsMpEng.exe', 'MpCmdRun.exe', 'SecurityHealthService.exe', 'MSASCuiL.exe', 'taskmgr.exe', 'ServerManager.exe', 'sc.exe', 'net.exe', 'net1.exe', 'netsh.exe')
$ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in Get-ChildItem $ifeoRoot -ErrorAction SilentlyContinue) {
    $dbg = $k.GetValue('Debugger', $null)
    if (-not $dbg) { continue }
    $name = $k.PSChildName
    if ($name -ieq 'taskmgr.exe' -and $dbg -match '(?i)procexp(64)?\.exe') { Say "  taskmgr.exe opens Process Explorer ($dbg) - left alone" 'DarkGray'; continue }
    if ($noDebugger -contains $name) { Remove-RegValue "$ifeoRoot\$name" 'Debugger' }
    else { Say "  IFEO debugger on $name -> $dbg (left alone: Notepad++ and debuggers use this too. Remove it if you do not trust it)" 'Yellow' }
}
# Netsh helper DLLs load into netsh.exe, which admins (and Harden) run elevated. Beyond Journey's End (mshcfp.dll) and
# King Arthur's Castle (flshpnt.dll) both registered an unsigned one. Unregister it; the DLL stays for forensics.
foreach ($nk in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
    $k = Get-Item -LiteralPath $nk -ErrorAction SilentlyContinue
    if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) {
        $v = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue($n)).Trim('"')
        $plain = $v -notmatch '\\'
        $f = if ($plain) { Join-Path $env:SystemRoot "System32\$v" } else { $v }
        $inSys = $f -match '^(?i)C:\\Windows\\(System32|SysWOW64)\\[^\\]+$'
        if ($plain -and -not (Test-Path -LiteralPath $f)) { continue }   # a Windows helper this server lacks (wlancfg.dll...)
        if ($inSys -and (Test-Path -LiteralPath $f) -and (Get-AuthenticodeSignature -LiteralPath $f).Status -eq 'Valid') { continue }
        Remove-RegValue $nk $n
        if (-not $DryRun) { Say "    netsh helper '$n' unregistered; its DLL is still at $f (read it for forensics, then delete it)" 'Yellow' }
    }
}
$refHash = @{}
foreach ($r in 'System32\cmd.exe', 'SysWOW64\cmd.exe', 'System32\WindowsPowerShell\v1.0\powershell.exe', 'explorer.exe', 'System32\taskmgr.exe', 'System32\conhost.exe') {
    $rp = Join-Path $env:SystemRoot $r
    if (Test-Path -LiteralPath $rp) { try { $refHash[(Get-FileHash -LiteralPath $rp -ErrorAction Stop).Hash] = $r } catch {} }
}
$sfcExe = Join-Path $env:SystemRoot 'System32\sfc.exe'
foreach ($b in $accTools) {
    $bp = Join-Path $env:SystemRoot "System32\$b"
    if (-not (Test-Path -LiteralPath $bp)) { continue }
    $h = $null; try { $h = (Get-FileHash -LiteralPath $bp -ErrorAction Stop).Hash } catch {}
    $sig = (Get-AuthenticodeSignature -LiteralPath $bp).Status
    if (($h -and $refHash.ContainsKey($h)) -or $sig -ne 'Valid') {
        $why = if ($h -and $refHash.ContainsKey($h)) { "it is a copy of $($refHash[$h])" } else { "signature $sig" }
        $bp2 = $bp; $b2 = $b
        Run "restore $b ($why)" {
            & $sfcExe "/scanfile=$bp2" | Out-Null
            $h2 = $null; try { $h2 = (Get-FileHash -LiteralPath $bp2 -ErrorAction Stop).Hash } catch {}
            if ($h2 -and -not $refHash.ContainsKey($h2) -and (Get-AuthenticodeSignature -LiteralPath $bp2).Status -eq 'Valid') { Say "    sfc restored $b2" 'Green'; return }
            # System32 files are hard links into WinSxS, so "copy cmd.exe sethc.exe" also overwrote the store copy and sfc
            # has nothing clean to restore from. Use a clean signed copy instead: another WinSxS version, else the SysWOW64 one.
            $stem = [IO.Path]::GetFileNameWithoutExtension($b2)
            $cands = @(Get-ChildItem "$env:SystemRoot\WinSxS\amd64_microsoft-windows-*$stem*\$b2" -ErrorAction SilentlyContinue) + @(Get-Item -LiteralPath "$env:SystemRoot\SysWOW64\$b2" -ErrorAction SilentlyContinue)
            $clean = $null
            foreach ($c in $cands) {
                $hc = $null; try { $hc = (Get-FileHash -LiteralPath $c.FullName -ErrorAction Stop).Hash } catch {}
                if ($hc -and -not $refHash.ContainsKey($hc) -and (Get-AuthenticodeSignature -LiteralPath $c.FullName).Status -eq 'Valid') { $clean = $c.FullName; break }
            }
            if (-not $clean) { throw 'sfc could not restore it and no clean copy was found. Run DISM /Online /Cleanup-Image /RestoreHealth (needs internet), then sfc /scanfile again' }
            takeown /f $bp2 | Out-Null
            icacls $bp2 /grant '*S-1-5-32-544:F' | Out-Null
            # Move the backdoor out (keeps it as evidence and breaks the hard link), then put the clean copy in its place
            Move-Item -LiteralPath $bp2 -Destination (Join-Path $backup "$b2.backdoor") -Force -ErrorAction Stop
            Copy-Item -LiteralPath $clean -Destination $bp2 -ErrorAction Stop
            Say "    sfc had no clean copy (the WinSxS copy was overwritten too); used $clean. The backdoor is saved as $backup\$b2.backdoor. For an exact original: DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scanfile=$bp2" 'Yellow'
        }
    }
}

# ------------------------------------------------------------------ 5. firewall
Step 'Windows Firewall (turn on; no ports are blocked)'
# Planted trick (The New York Times): every setting of the firewall service overwritten with nonsense, so Windows says
# "the specified service does not exist". Put all of them back as a clean Server 2022 has them, then reboot.
function Get-Raw([string]$key, [string]$name) { $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue; if ($k) { return $k.GetValue($name, $null, 'DoNotExpandEnvironmentNames') } }
$mpsStock = [ordered]@{
    'ImagePath' = @('ExpandString', '%SystemRoot%\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p'); 'Type' = @('DWord', 32); 'Start' = @('DWord', 2); 'ErrorControl' = @('DWord', 1)
    'ObjectName' = @('String', 'NT Authority\LocalService'); 'ServiceSidType' = @('DWord', 3); 'SvcHostSplitDisable' = @('DWord', 1); 'Group' = @('String', 'NetworkProvider')
    'SvcMemHardLimitInMB' = @('DWord', 27); 'SvcMemMidLimitInMB' = @('DWord', 20); 'SvcMemSoftLimitInMB' = @('DWord', 12)
    'DependOnService' = @('MultiString', [string[]]('mpsdrv', 'bfe', 'nsi'))
    'RequiredPrivileges' = @('MultiString', [string[]]('SeAssignPrimaryTokenPrivilege', 'SeAuditPrivilege', 'SeChangeNotifyPrivilege', 'SeCreateGlobalPrivilege', 'SeImpersonatePrivilege', 'SeIncreaseQuotaPrivilege'))
    'FailureActions' = @('Binary', [byte[]](0x80,0x51,1,0,0,0,0,0,0,0,0,0,3,0,0,0,0x14,0,0,0,2,0,0,0,0x60,0xEA,0,0,2,0,0,0,0x60,0xEA,0,0,2,0,0,0,0x60,0xEA,0,0))
    'DisplayName' = @('String', '@%SystemRoot%\system32\FirewallAPI.dll,-23090'); 'Description' = @('String', '@%SystemRoot%\system32\FirewallAPI.dll,-23091')
}
$mpsRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
function Get-KeySddl([string]$sub) {
    try { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree, [Security.AccessControl.RegistryRights]::ReadPermissions); if (-not $k) { return '' }
          $sd = $k.GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'); $k.Close(); return $sd } catch { return '' }
}
# Runs a command as SYSTEM through a one-time scheduled task: the subkeys below belong to SYSTEM, so an administrator cannot change them
function Invoke-AsSystem([string]$code) {
    if ($meSid -eq 'S-1-5-18') { & ([scriptblock]::Create($code)); return }
    $tn = "CP-Harden-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $act = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code)))"
    try {
        Register-ScheduledTask -TaskName $tn -Action $act -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $tn -ErrorAction Stop
        for ($i = 0; $i -lt 60; $i++) { Start-Sleep -Milliseconds 500; $ti = Get-ScheduledTaskInfo -TaskName $tn -ErrorAction SilentlyContinue; if ($i -gt 2 -and (Get-ScheduledTask -TaskName $tn).State -eq 'Ready' -and $ti.LastTaskResult -ne 267011) { break } }
    } finally { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue }
}
$readRx = '\(A;[^;]*;(KR|KA|GR|GA|0x[0-9a-f]+);;;(AU|LS|WD|BU)\)'
# Planted trick (The New York Times): the firewall service's registry key closed to administrators and to the service itself, which then stops
# with "Access is denied". On a clean Windows these keys take their permissions from the Services key above them.
$svcNames = try { @([Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services').GetSubKeyNames()) } catch { @() }     # also lists a key that nobody may read
foreach ($fk in 'MpsSvc', 'BFE', 'mpsdrv') {
    $sub = "SYSTEM\CurrentControlSet\Services\$fk"
    if ($svcNames -notcontains $fk) { continue }
    if ((Get-KeySddl $sub) -match $readRx) { continue }
    Run "the registry key of the firewall's service $fk was closed: permissions put back as in a clean Windows - REBOOT, then the firewall can start" {
        Invoke-AsSystem "`$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('$sub', 'ReadWriteSubTree', 'ReadPermissions, ChangePermissions'); `$a = New-Object Security.AccessControl.RegistrySecurity; `$a.SetAccessRuleProtection(`$false, `$false); `$k.SetAccessControl(`$a); `$k.Close()"
        if ((Get-KeySddl $sub) -notmatch $readRx) { throw "the permissions did not change. In regedit: right-click the key $fk > Permissions > Advanced > Enable inheritance" }
    }
}
if ([int]$osInfo.BuildNumber -eq 20348 -and (Test-Path -LiteralPath $mpsRoot)) {
    $bad = @()
    if ("$(Get-Raw $mpsRoot 'ImagePath')" -notmatch '^(?i)(%SystemRoot%|%windir%|C:\\Windows)\\system32\\svchost\.exe -k LocalServiceNoNetworkFirewall( -p)?\s*$') { $bad += 'ImagePath' }
    if ((Get-Raw $mpsRoot 'Type') -ne 32) { $bad += 'Type' }
    if ((Get-Raw $mpsRoot 'ErrorControl') -ne 1) { $bad += 'ErrorControl' }
    if (@(Get-Raw $mpsRoot 'RequiredPrivileges') -notcontains 'SeImpersonatePrivilege') { $bad += 'RequiredPrivileges' }
    if ("$(Get-Raw "$mpsRoot\Parameters" 'ServiceDll')" -notmatch '^(?i)(%SystemRoot%|%windir%|C:\\Windows)\\system32\\mpssvc\.dll$') { $bad += 'ServiceDll' }
    if ($bad.Count) {
        Run "firewall service MpsSvc was damaged ($($bad -join ', ')): all its settings put back as in a clean Server 2022 - REBOOT, then run Harden.ps1 again" {
            if (-not (Test-Path "$backup\mpssvc-before.reg")) { reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc' "$backup\mpssvc-before.reg" /y 2>&1 | Out-Null }
            foreach ($v in $mpsStock.Keys) { New-ItemProperty -LiteralPath $mpsRoot -Name $v -PropertyType $mpsStock[$v][0] -Value $mpsStock[$v][1] -Force -ErrorAction Stop | Out-Null }
            if (-not (Test-Path "$mpsRoot\Parameters")) { New-Item "$mpsRoot\Parameters" -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath "$mpsRoot\Parameters" -Name ServiceDll -PropertyType ExpandString -Value '%SystemRoot%\system32\mpssvc.dll' -Force -ErrorAction Stop | Out-Null
            if ((Get-Raw $mpsRoot 'Type') -ne 32 -or "$(Get-Raw $mpsRoot 'ImagePath')" -notmatch 'LocalServiceNoNetworkFirewall') { throw 'the values did not change' }
        }
    }
}
# Planted trick (Beyond Journey's End): MpsSvc made to depend on a service that never starts (Sense), so the
# firewall cannot start. Windows' own dependencies are mpsdrv, bfe and (Server 2022) nsi. sc.exe config is
# denied for this protected service even to admins, so fix the registry value; the change applies after a reboot.
$mpsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
$dep = @((Get-Item $mpsKey -ErrorAction SilentlyContinue).GetValue('DependOnService', $null)) | Where-Object { $_ }
$extra = @($dep | Where-Object { $_ -notin 'mpsdrv', 'bfe', 'nsi' })
if ($extra.Count) {
    $keep = @($dep | Where-Object { $_ -in 'mpsdrv', 'bfe', 'nsi' }); foreach ($need in 'mpsdrv', 'bfe') { if ($keep -notcontains $need) { $keep += $need } }
    Run "MpsSvc dependencies: removed $($extra -join ', ') (planted), kept $($keep -join ', ') - REBOOT, then the firewall can start" {
        Set-ItemProperty -LiteralPath $mpsKey -Name DependOnService -Value ([string[]]$keep) -Type MultiString -ErrorAction Stop
    }
}
# Planted trick (King Arthur's Castle): MpsSvc set to log on as another account. It shares a svchost process with
# LocalService services, so it fails with error 1079 and never starts. Same registry-only fix, then reboot.
foreach ($pair in @(@('MpsSvc', 'NT Authority\LocalService'), @('BFE', 'NT AUTHORITY\LocalService'))) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($pair[0])"
    $on = (Get-Item -LiteralPath $k -ErrorAction SilentlyContinue).GetValue('ObjectName', $null)
    if ($on -and ($on -replace '^(?i)NT AUTHORITY\\', '') -ne ($pair[1] -replace '^(?i)NT AUTHORITY\\', '')) {
        $acct = $pair[1]
        Run "$($pair[0]) logs on as '$on' (planted); set back to $acct - REBOOT, then it can start" { Set-ItemProperty -LiteralPath $k -Name ObjectName -Value $acct -ErrorAction Stop }
    }
}
foreach ($fs in 'BFE','MpsSvc') {
    $svc = Get-Service $fs -ErrorAction SilentlyContinue
    if ($svc -and ($svc.StartType -ne 'Automatic' -or $svc.Status -ne 'Running')) {
        Run "$fs -> Automatic and started (the firewall needs it; was $($svc.StartType)/$($svc.Status))" { Set-Service $fs -StartupType Automatic -ErrorAction Stop; Start-Service $fs -ErrorAction Stop }
    }
}
Run 'enable Domain/Private/Public profiles' {
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384 -ErrorAction Stop
    $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { "$($_.Enabled)" -ne 'True' })
    if ($off.Count) { throw "still off: $($off.Name -join ', ')" }
}
foreach ($pp in 'DomainProfile','PrivateProfile','PublicProfile') {
    $k = Get-Item -LiteralPath "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" -ErrorAction SilentlyContinue
    if ($k -and $null -ne $k.GetValue('EnableFirewall', $null)) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall' 1 }
    if ($k -and $k.GetValue('DefaultInboundAction', $null) -eq 0) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'DefaultInboundAction' 1 }   # policy said allow
}

# ------------------------------------------------------------------ 6. Defender
Step 'Microsoft Defender'
# Community scoring engines look like malware to Defender. While Defender could not see one (real-time protection off, or every .exe or the
# whole drive skipped) nothing happened. The moment this section ends that, Defender deletes the engine and the score never changes again
# (Startup Central: phocus.exe = "Trojan:Win64/Wingo!MTB"). So its folder becomes an exclusion first. Otherwise nothing is added.
function Protect-ScoringEngine([bool]$wasOff) {
    $exe = @(@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { if ("$($_.PathName)" -match '^\s*"?([A-Za-z]:\\.+?\.exe)') { $Matches[1] } }) + 'C:\aeacus\phocus.exe', 'C:\CyberPatriot\CCSClient.exe' |
        Where-Object { $_ -match $engineRx -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
    if (-not $exe.Count) { return }
    $now = Get-MpPreference -ErrorAction SilentlyContinue
    if (-not $now) { $script:engineOpen = $true; return }     # the service is stopped: try again as soon as it runs
    $script:engineOpen = $false
    if (-not ($wasOff -or $now.DisableRealtimeMonitoring -or @($now.ExclusionExtension | Where-Object { $_ -match '^\.?exe$' }).Count -or @($now.ExclusionPath | Where-Object { $_ -match '^[A-Za-z]:\\?$' }).Count)) { return }
    foreach ($x in $exe) {
        $dir = $x -replace '\\[^\\]+$', ''
        if ($dir -match '^(?i)[A-Z]:\\?$|^[A-Z]:\\(Windows|Users|ProgramData)(\\|$)|^[A-Z]:\\Program Files( \(x86\))?$') { $dir = $x }     # never a whole Windows folder: only that one file
        if (@($now.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^[A-Za-z]:\\?$' -and "$dir\".StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
        Run "tell Defender to leave the scoring engine alone: exclusion $dir (Defender takes it for malware and would delete it)" { Add-MpPreference -ExclusionPath $dir -ErrorAction Stop }
    }
}
$script:engineOpen = $false; Protect-ScoringEngine
# On Windows Server, Defender is a removable feature. If it was uninstalled, put it back (needs a reboot).
$wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
if ($wdFeat -and -not $wdFeat.Installed) {
    if ([string]$wdFeat.InstallState -eq 'Removed') { Say '  The Defender feature was removed with its files. Install-WindowsFeature Windows-Defender -Source <Windows media>\sources\sxs, then reboot.' 'Red' }
    else { Run 'reinstall the Microsoft Defender feature (REBOOT, then run Harden.ps1 again for the Defender settings)' { $r = Install-WindowsFeature Windows-Defender -ErrorAction Stop; if (-not $r.Success) { throw "Install-WindowsFeature: $($r.ExitCode)" } } }
}
$dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
Remove-RegValue $dp 'DisableAntiSpyware'
Remove-RegValue $dp 'DisableAntiVirus'
foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableOnAccessProtection','DisableScanOnRealtimeEnable','DisableIOAVProtection','DisableScriptScanning') { Remove-RegValue "$dp\Real-Time Protection" $n }
# Policy that makes Defender ignore (6) or take no action (9) on threats of a given alert level
$tsda = Get-Item -LiteralPath "$dp\Threats\ThreatSeverityDefaultAction" -ErrorAction SilentlyContinue
if ($tsda) { foreach ($lvl in $tsda.GetValueNames()) { if ([string]$tsda.GetValue($lvl) -in '6','9') { Remove-RegValue "$dp\Threats\ThreatSeverityDefaultAction" $lvl } } }
# Settings below need the Defender service running (error 0x800106ba otherwise), so start it first.
$wd = Get-Service WinDefend -ErrorAction SilentlyContinue
if ($wd -and $wd.Status -ne 'Running' -and -not $DryRun) {
    Run 'start the Defender service' { Start-Service WinDefend -ErrorAction Stop }
}
# After a disabled-by-policy Defender is started, it can stay half-off (AMServiceEnabled False) until a reboot,
# and every Set-MpPreference fails with 0x800106ba. Wait a little, then say so plainly instead of failing.
$defReady = $DryRun
for ($i = 0; $i -lt 30 -and -not $defReady; $i++) { $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and $st.AMServiceEnabled) { $defReady = $true } else { Start-Sleep 2 } }
if ($script:engineOpen) { Protect-ScoringEngine $true }
if (-not $defReady) {
    Say '  Defender is not fully running yet (it was disabled). REBOOT, then run Harden.ps1 again to finish the Defender settings (real-time, cloud, PUA, ASR).' 'Red'
}
$mpp = Get-MpPreference -ErrorAction SilentlyContinue
foreach ($lv in 'Severe','High','Moderate','Low') {
    if ($defReady -and $mpp -and $mpp."${lv}ThreatDefaultAction" -in 6, 9) {
        $splat = @{ "${lv}ThreatDefaultAction" = 'Quarantine'; ErrorAction = 'Stop' }
        Run "Defender default action for $lv threats -> Quarantine (was $($mpp."${lv}ThreatDefaultAction"))" { Set-MpPreference @splat }
    }
}
if ($defReady) {
    Run 'turn on real-time, behavior, download and script scanning + PUA blocking' {
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -PUAProtection Enabled -ErrorAction Stop
    }
    Remove-RegValue "$dp\Spynet" 'SpynetReporting'
    Run 'cloud-delivered protection on, send safe samples automatically' { Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop }
    # Attack Surface Reduction rules that do not interfere with normal admin work or the scoring engine.
    # Left out on purpose: PSExec/WMI process creation, prevalence/age check, ransomware heuristic (can block README apps or tools).
    $asr = [ordered]@{
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email client and webmail'
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
        'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript or VBScript from launching downloaded executable content'
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
        '3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office applications from creating executable content'
        '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office applications from injecting code into other processes'
        '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Block Office communication application from creating child processes'
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
        '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Block Adobe Reader from creating child processes'
        'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
        'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
        '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
    }
    Run "enable $($asr.Count) Attack Surface Reduction rules in Block mode" {
        Add-MpPreference -AttackSurfaceReductionRules_Ids @($asr.Keys) -AttackSurfaceReductionRules_Actions @($asr.Keys | ForEach-Object { 'Enabled' }) -ErrorAction Stop
    }
}
$ex = Get-MpPreference -ErrorAction SilentlyContinue
# An extension exclusion for a program or script type makes Defender ignore every such file (KaliPatriot's
# Windows 10 image excluded .exe). No scoring engine needs one, so these go; path exclusions stay for you to judge.
foreach ($e in @($ex.ExclusionExtension) | Where-Object { $_ -and $_.TrimStart('.') -match '^(?i)(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|com|msi|sys|cpl|lnk|jar)$' }) {
    $e2 = $e
    Run "remove Defender exclusion for every '$e2' file" { Remove-MpPreference -ExclusionExtension $e2 -ErrorAction Stop }
}
# An exclusion for ONE program that is not signed is how malware whitelists itself (Beyond Journey's End: rvlkl.exe in
# System32, excluded as a path and as a process). Folder exclusions stay: a scoring engine may need one.
$ex = Get-MpPreference -ErrorAction SilentlyContinue
foreach ($kind in 'ExclusionPath', 'ExclusionProcess') {
    foreach ($x in @($ex.$kind) | Where-Object { $_ -and $_ -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|scr|sys|com|hta)$' -and $_ -notmatch $engineRx }) {
        $xe = [Environment]::ExpandEnvironmentVariables($x)
        $signed = (Test-Path -LiteralPath $xe) -and (Get-AuthenticodeSignature -LiteralPath $xe).Status -eq 'Valid'
        if ($signed) { continue }
        $x2 = $x; $k2 = $kind
        Run "remove Defender $kind for the unsigned program $x2 (malware hides like this; Audit.ps1 shows where it starts from)" { $sp = @{ $k2 = $x2; ErrorAction = 'Stop' }; Remove-MpPreference @sp }
    }
}
foreach ($x in @($ex.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) {
    $x2 = $x
    Run "remove Defender exclusion of the whole $x2 drive (Defender would scan nothing there)" { Remove-MpPreference -ExclusionPath $x2 -ErrorAction Stop }
}
$ex = Get-MpPreference -ErrorAction SilentlyContinue
if ($ex.ExclusionPath -or $ex.ExclusionProcess -or $ex.ExclusionExtension) {
    Say "  Other Defender exclusions NOT removed automatically - review them: $((@($ex.ExclusionPath) + @($ex.ExclusionProcess) + @($ex.ExclusionExtension) | Where-Object { $_ }) -join '; ')" 'Yellow'
    Say '  Remove one with: Remove-MpPreference -ExclusionPath "C:\path"  (or -ExclusionProcess / -ExclusionExtension). Keep the scoring engine''s own folder, such as C:\aeacus' 'Yellow'
}

# ------------------------------------------------------------------ 7. system settings that are almost always scored safe
Step 'AutoPlay, SmartScreen, attachments, Remote Assistance, IE ESC, WinRM, hardened UNC paths'
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
# File Explorer keeps its protections: shell protocol protected mode (scored on System Hardening 9), DEP, and it stops when its memory is damaged. All three are "off switches", so 0 is the safe value.
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'PreXPSP2ShellProtocolBehavior' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoDataExecutionPrevention' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoHeapTerminationOnCorruption' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2   # 2 = keep zone info ("Do not preserve zone information" = Disabled)
Set-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowUnsolicited' 0   # no unsolicited Remote Assistance offers
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp' 0
# IE Enhanced Security Configuration (Server Manager > Local Server). Only Internet Explorer obeys it; Edge does not.
foreach ($escId in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
    $escKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$escId"
    if (Test-Path -LiteralPath $escKey) { Set-Reg $escKey 'IsInstalled' 1 }
}
# WinRM: no Basic auth, no unencrypted traffic (does not turn WinRM on or off)
foreach ($side in 'Service','Client') {
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowBasic' 0
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowUnencryptedTraffic' 0
}
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'DisableRunAs' 1   # WinRM may not store RunAs credentials
$hp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
foreach ($share in '\\*\SYSVOL','\\*\NETLOGON') {
    # reg.exe because the value name contains * (PowerShell would treat it as a wildcard)
    Run "hardened UNC path $share" { reg add $hp /v $share /t REG_SZ /d 'RequireMutualAuthentication=1, RequireIntegrity=1' /f | Out-Null }
}

# ------------------------------------------------------------------ 8. SMB
Step 'SMB (SMBv1 off, signing on; SMBv2/3 left alone)'
Run 'disable SMBv1 on the SMB server, require signing, encrypt SMB traffic' { Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -Force -ErrorAction Stop }
$mrx = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' -ErrorAction SilentlyContinue)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'DisableCompression' 1   # SMBGhost workaround (scored on Mushroom Kingdom)
if ($mrx -and $mrx.GetValue('Start', $null) -eq 4) { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 2; Say '  SMBv2/3 client driver was disabled (a past 5-point penalty) - re-enabled, reboot needed' 'Yellow' }

# ------------------------------------------------------------------ 9. RDP (never turned on or off here; always secured)
Step 'Remote Desktop'
# The secure settings are applied whether RDP is on or off: they change nothing until RDP is used, and images score
# them even with RDP off (PPTH: "RDP SSL security", "Require secure RPC"). Turning RDP on or off is the README's call.
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpOn = ((Get-ItemProperty -LiteralPath $ts -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0)
if ($rdpOn) { Say '  RDP is ON - leaving it on (README decides). Securing it:' }
else        { Say '  RDP is OFF - leaving it off. If the README lists RDP, turn it on in System Properties > Remote. Applying the secure settings anyway:' 'Yellow' }
Set-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1   # Network Level Authentication
Set-Reg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2        # TLS
Set-Reg "$ts\WinStations\RDP-Tcp" 'MinEncryptionLevel' 3   # High
$tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
Set-Reg $tsp 'DisablePasswordSaving' 1   # do not allow passwords to be saved
Set-Reg $tsp 'fPromptForPassword' 1      # always prompt for password on connection
Set-Reg $tsp 'fDisableCdm' 1             # no drive redirection
Set-Reg $tsp 'fEncryptRPCTraffic' 1
Set-Reg $tsp 'MinEncryptionLevel' 3      # High (policy copy, so a planted policy cannot lower it)
Set-Reg $tsp 'UserAuthentication' 1      # NLA (policy copy)
Set-Reg $tsp 'SecurityLayer' 2
# Planted (Town of Salem): "Shadow" 2 or 4 lets an administrator control or watch somebody's session without asking
foreach ($sk in $tsp, "$ts\WinStations\RDP-Tcp") { $sv = Get-Item -LiteralPath $sk -ErrorAction SilentlyContinue; if ($sv -and $sv.GetValue('Shadow', $null) -in 2, 4) { Set-Reg $sk 'Shadow' $(if ($sk -eq $tsp) { 0 } else { 1 }) } }
if ($rdpOn) { Say '  Also decide who may use RDP: Remote Desktop Users group / "Allow log on through Remote Desktop Services".' 'Yellow' }

# ------------------------------------------------------------------ 10. updates
Step 'Windows Update'
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
Set-Reg "$wu\AU" 'NoAutoUpdate' 0
Set-Reg "$wu\AU" 'AUOptions' 4      # auto download and schedule the install
Remove-RegValue $wu 'DisableWindowsUpdateAccess'
Remove-RegValue $wu 'DoNotConnectToWindowsUpdateInternetLocations'
foreach ($svc in 'wuauserv','UsoSvc','BITS') {
    $s = Get-Service $svc -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled') { Run "set $svc to Manual (it was Disabled)" { Set-Service $svc -StartupType Manual -ErrorAction Stop } }
}
$auKey = Get-Item -LiteralPath "$wu\AU" -ErrorAction SilentlyContinue
if ($auKey -and $auKey.GetValue('UseWUServer', 0) -eq 1) {
    Say "  WARNING: updates point to a WSUS server ($((Get-Item -LiteralPath $wu).GetValue('WUServer'))). If that is not legit, delete WUServer/UseWUServer." 'Yellow'
}
Say '  Now open Settings > Windows Update and click Check for updates (start it early; it is slow).' 'Yellow'

# ------------------------------------------------------------------ 11. features
if (-not $SkipFeatures) {
    Step 'Remove risky optional features'
    foreach ($f in 'SMB1Protocol','MicrosoftWindowsPowerShellV2Root','MicrosoftWindowsPowerShellV2','TelnetClient','TFTP') {
        $feat = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
        if ($feat -and $feat.State -eq 'Enabled') {
            Run "disable feature $f" { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart -ErrorAction Stop | Out-Null }
        }
    }
}

# ------------------------------------------------------------------ 12. DNS server (domain controllers and standalone DNS servers)
if (Get-Service DNS -ErrorAction SilentlyContinue) {
    Step 'DNS server: zone transfers, secure updates, cache, query block list, SIGRed, plugin DLL'
    foreach ($z in Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and $_.ZoneType -eq 'Primary' }) {
        if ($z.SecureSecondaries -eq 'TransferAnyServer') {
            Run "zone $($z.ZoneName): zone transfers only to name servers" { Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries TransferToZoneNameServer -ErrorAction Stop }
        }
        if ($z.IsDsIntegrated -and $z.DynamicUpdate -eq 'NonsecureAndSecure') {
            Run "zone $($z.ZoneName): secure dynamic updates only" { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate Secure -ErrorAction Stop }
        }
        elseif ($z.DynamicUpdate -eq 'NonsecureAndSecure') { Say "  zone $($z.ZoneName) is not AD-integrated, so it cannot use secure updates. Set Dynamic updates = None if nothing needs them (dnsmgmt.msc)." 'Yellow' }
    }
    $c = Get-DnsServerCache -ErrorAction SilentlyContinue
    if ($c -and -not $c.EnablePollutionProtection) { Run 'turn on DNS cache pollution protection' { Set-DnsServerCache -PollutionProtection $true -ErrorAction Stop } }
    $gq = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
    if ($gq -and -not $gq.Enable) { Run 'turn on the DNS global query block list (wpad, isatap)' { Set-DnsServerGlobalQueryBlockList -Enable $true -ErrorAction Stop } }
    $dnsPar = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
    Set-Reg $dnsPar 'TcpReceivePacketSize' 65280   # 0xFF00, the CVE-2020-1350 (SIGRed) workaround; takes effect when DNS restarts
    $plugin = (Get-ItemProperty -LiteralPath $dnsPar -ErrorAction SilentlyContinue).ServerLevelPluginDll
    if ($plugin) { Say "  WARNING: the DNS server loads a plugin DLL: $plugin - the DnsAdmins attack (not removed here; it may be forensics evidence). Remove: Remove-ItemProperty '$dnsPar' ServerLevelPluginDll; Restart-Service DNS" 'Yellow' }
}

# ------------------------------------------------------------------ 12a. boot options
# Kernel debugging / test signing / no integrity checks let unsigned or attacker drivers load. Off is the Windows default.
Step 'Boot options'
$bcd = bcdedit /enum '{current}' 2>$null
foreach ($bk in 'debug','bootdebug','testsigning','nointegritychecks') {
    if ($bcd | Select-String -Pattern "^\s*$bk\s+Yes") {
        Run "boot option $bk -> off (reboot needed)" { bcdedit /set '{current}' $bk off | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
    }
}

# ------------------------------------------------------------------ 12b. exploit protection (opt-in)
if ($ExploitProtection) {
    Step 'Exploit protection and DEP'
    Run 'system exploit protection: DEP, CFG, SEHOP, bottom-up and high-entropy ASLR on' { Set-ProcessMitigation -System -Enable DEP,CFG,SEHOP,BottomUp,HighEntropy -ErrorAction Stop }
    $nxLine = bcdedit /enum '{current}' 2>$null | Select-String -Pattern '^\s*nx\s+(\S+)'
    $nx = if ($nxLine) { $nxLine.Matches[0].Groups[1].Value } else { '' }
    if ($nx -in 'OptIn','AlwaysOff') {
        Run "DEP $nx -> OptOut (all programs except listed exceptions; reboot needed)" { bcdedit /set '{current}' nx OptOut | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
    } else { Say "  DEP (nx) already $nx" }
} else {
    Say ''; Say '== Exploit protection skipped (run with -ExploitProtection after testing the README apps)' 'DarkGray'
}

# ------------------------------------------------------------------ 12c. services that must run
Step 'Services that must not be off'
# Planted trick (The New York Times): the Event Log's registry key closed to everyone but SYSTEM, so the service stops with "Access is denied"
$evKey = 'SYSTEM\CurrentControlSet\Services\EventLog'
$evStock = @{ $evKey = 'D:PAI(A;;KR;;;AU)(A;CIIO;GR;;;AU)(A;CIIO;GA;;;SY)(A;;KA;;;SY)(A;;KA;;;BA)(A;CIIO;GA;;;BA)(A;CIIO;GR;;;SO)(A;;KR;;;SO)'
              "$evKey\Security" = 'D:PAI(A;CIIO;GA;;;SY)(A;;KA;;;SY)(A;CIIO;GA;;;BA)(A;;KA;;;BA)(A;;KR;;;S-1-5-80-880578595-1860270145-482643319-2788375705-1540778122)(A;CIIO;GR;;;S-1-5-80-880578595-1860270145-482643319-2788375705-1540778122)' }
if ((Get-KeySddl $evKey) -notmatch $readRx -or (Get-KeySddl "$evKey\System") -notmatch $readRx) {
    Run 'the Event Log registry key was closed to the Event Log service: permissions put back as in a clean Server 2022' {
        Invoke-AsSystem (@($evKey, "$evKey\Security" | ForEach-Object { "`$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('$_', 'ReadWriteSubTree', 'ReadPermissions, ChangePermissions'); `$a = New-Object Security.AccessControl.RegistrySecurity; `$a.SetSecurityDescriptorSddlForm('$($evStock[$_])', 'Access'); `$k.SetAccessControl(`$a); `$k.Close()" }) -join "`r`n")
        if ((Get-KeySddl $evKey) -notmatch $readRx -or (Get-KeySddl "$evKey\System") -notmatch $readRx) { throw 'the permissions did not change. In regedit: right-click the key > Permissions > Advanced > take ownership (tick "Replace owner on subcontainers"), then give Authenticated Users Read' }
    }
}
$must = [ordered]@{ 'EventLog'='Automatic'; 'MpsSvc'='Automatic'; 'BFE'='Automatic'; 'LanmanWorkstation'='Automatic' }
if ($isDC) {
    foreach ($n in 'NTDS','ADWS','Kdc','Netlogon','LanmanServer','W32Time','DFSR','DNS') { if (Get-Service $n -ErrorAction SilentlyContinue) { $must[$n] = 'Automatic' } }
}
foreach ($n in @($must.Keys)) {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if (-not $s -or ($s.StartType -ne 'Disabled' -and $s.Status -eq 'Running')) { continue }
    $mode = $must[$n]
    Run "$n -> $mode and started (was $($s.StartType)/$($s.Status))" {
        try { Set-Service $n -StartupType $mode -ErrorAction Stop }
        catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value 2 -ErrorAction Stop }
        Start-Service $n -ErrorAction Stop
    }
}
foreach ($n in 'W32Time','CryptSvc') {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled' -and -not $must.Contains($n)) { Run "$n -> Manual (was Disabled)" { Set-Service $n -StartupType Manual -ErrorAction Stop } }
}

# ------------------------------------------------------------------ 12c2. services no README server needs
if (-not $KeepServices) {
    Step 'Services that are always a risk on a CyberPatriot server (-KeepServices skips this)'
    # Remote Registry starts automatically on Windows Server (it is disabled on Windows 10/11) and is a classic scored item.
    $offList = [ordered]@{ 'RemoteRegistry' = 'Remote Registry'; 'SSDPSRV' = 'SSDP Discovery'; 'upnphost' = 'UPnP Device Host'; 'simptcp' = 'Simple TCP/IP Services' }
    if ($isDC) {
        # Microsoft and CIS: no Print Spooler on a domain controller (PrintNightmare). Kept when the DC shares a printer.
        $sharedPrinters = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue | Where-Object { ([int]$_.GetValue('Attributes', 0) -band 0x8) -ne 0 })
        if ($sharedPrinters.Count) { Say "  Print Spooler kept: this DC shares $($sharedPrinters.Count) printer(s) ($(($sharedPrinters | ForEach-Object PSChildName) -join ', '))." 'Yellow' }
        else { $offList['Spooler'] = 'Print Spooler (domain controller, no shared printers)' }
    }
    # DFS Namespace hands out \\domain\SYSVOL (Group Policy) and lists Remote Registry as a service it waits for. With Remote Registry
    # disabled it would never start again (seen on Town of Salem and Beyond Journey's End), so it stops waiting for it first.
    $dfsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dfs'; $dfs = Get-Service Dfs -ErrorAction SilentlyContinue
    if ($dfs -and $dfs.StartType -ne 'Disabled') {
        $dfsWas = @((Get-Item -LiteralPath $dfsKey).GetValue('DependOnService') | Where-Object { $_ })
        if ($dfsWas -contains 'RemoteRegistry') {
            Run "DFS Namespace (Dfs) no longer waits for Remote Registry  (undo: sc.exe config Dfs depend= $($dfsWas -join '/'))" {
                sc.exe config Dfs depend= (@($dfsWas | Where-Object { $_ -ne 'RemoteRegistry' }) -join '/') | Out-Null
                if ($LASTEXITCODE -or @((Get-Item -LiteralPath $dfsKey).GetValue('DependOnService')) -contains 'RemoteRegistry') { $offList.Remove('RemoteRegistry'); throw "sc.exe exit $LASTEXITCODE - Remote Registry stays on, because DFS Namespace needs it" }
            }
        }
    }
    foreach ($n in @($offList.Keys)) {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if (-not $s -or ($s.StartType -eq 'Disabled' -and $s.Status -eq 'Stopped')) { continue }
        $n2 = $n
        Run "$($offList[$n]) ($n): $($s.Status)/$($s.StartType) -> Stopped/Disabled  (undo: Set-Service $n -StartupType Automatic; Start-Service $n)" {
            Stop-Service $n2 -Force -ErrorAction SilentlyContinue
            Set-Service $n2 -StartupType Disabled -ErrorAction Stop
        }
    }
    if ($dfs -and $dfs.StartType -ne 'Disabled' -and -not $DryRun -and (Get-Service Dfs).Status -ne 'Running') {
        Run 'DFS Namespace (Dfs) started' {
            try { Start-Service Dfs -ErrorAction Stop }
            catch {      # then it does need Remote Registry here: Group Policy matters more
                sc.exe config Dfs depend= ($dfsWas -join '/') | Out-Null; Set-Service RemoteRegistry -StartupType Automatic -ErrorAction Stop; Start-Service RemoteRegistry, Dfs -ErrorAction Stop
                Say '  Remote Registry is on again: DFS Namespace does not start without it.' 'Yellow'
            }
        }
    }
}

# ------------------------------------------------------------------ 12d. IIS
if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
    Step 'IIS: directory browsing, error pages, logging'
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    foreach ($site in Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) {
        $ps = "IIS:\Sites\$($site.Name)"
        $isWeb = ($site.Bindings.Collection | Where-Object { $_.protocol -like 'http*' })
        if ($isWeb) {
            $db = Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $db -and $db.PSObject.Properties['Value']) { $db = $db.Value }
            if ($db -eq $true) { Run "site $($site.Name): directory browsing off" { Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -Value $false -PSPath $ps -ErrorAction Stop } }
            $em = Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $em -and $em.PSObject.Properties['Value']) { $em = $em.Value }
            # Custom, not DetailedLocalOnly: Mushroom Kingdom's guide scores "Custom error pages"
            if ([string]$em -match '^Detailed') { Run "site $($site.Name): custom error pages (no detailed errors)" { Set-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -Value 'Custom' -PSPath $ps -ErrorAction Stop } }
        }
        if ($isWeb) {
            $de = Get-WebConfigurationProperty -Filter /system.webServer/security/requestFiltering -Name allowDoubleEscaping -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $de -and $de.PSObject.Properties['Value']) { $de = $de.Value }
            if ("$de" -eq 'True') { Run "site $($site.Name): double-escaped addresses refused" { Set-WebConfigurationProperty -Filter /system.webServer/security/requestFiltering -Name allowDoubleEscaping -Value $false -PSPath $ps -ErrorAction Stop } }
        }
        if (-not $site.logFile.enabled) { Run "site $($site.Name): logging on" { Set-ItemProperty $ps -Name logFile.enabled -Value $true -ErrorAction Stop } }
    }
    if (Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) {
        $srv = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter /system.webServer/httpErrors -Name errorMode -ErrorAction SilentlyContinue
        if ($null -ne $srv -and $srv.PSObject.Properties['Value']) { $srv = $srv.Value }
        if ($srv -and [string]$srv -ne 'Custom') { Run 'IIS server level: custom error pages' { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter /system.webServer/httpErrors -Name errorMode -Value 'Custom' -ErrorAction Stop } }
    }
    foreach ($ap in Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue) {
        if ([string]$ap.processModel.identityType -eq 'LocalSystem') { Say "  App pool '$($ap.Name)' runs as LocalSystem. Change it in IIS Manager > Application Pools > Advanced Settings > Identity = ApplicationPoolIdentity, then test the site." 'Yellow' }
    }
    Say '  Still manual: HTTPS binding with a certificate, anonymous auth per README, FTP anonymous login + SSL, webroot permissions, web shells.' 'Yellow'
}

# ------------------------------------------------------------------ 12e. browsers
$chromeExe = @('C:\Program Files\Google\Chrome\Application\chrome.exe','C:\Program Files (x86)\Google\Chrome\Application\chrome.exe') | Where-Object { Test-Path $_ }
if ($chromeExe) {
    Step 'Google Chrome policies (chrome://policy to confirm)'
    $cp = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    Set-Reg $cp 'AdsSettingForIntrusiveAdsSites' 2   # block intrusive ads (scored on a past semifinal)
    Set-Reg $cp 'DefaultPopupsSetting' 2             # block pop-ups
    Set-Reg $cp 'SafeBrowsingProtectionLevel' 1      # standard Safe Browsing
    Set-Reg $cp 'DownloadRestrictions' 1             # block dangerous downloads
    Set-Reg $cp 'BlockThirdPartyCookies' 1
    Set-Reg $cp 'NetworkPredictionOptions' 2         # no network prediction
    Set-Reg $cp 'MetricsReportingEnabled' 0
    Set-Reg $cp 'BackgroundModeEnabled' 0
    Set-Reg $cp 'SSLVersionMin' 'tls1.2' 'String'
    if (Test-Path "$cp\ExtensionInstallForcelist") { Say "  WARNING: Chrome force-installs extensions ($cp\ExtensionInstallForcelist) - check them" 'Yellow' }
    Say '  Left alone (README may need them): incognito, password manager, sync.' 'DarkGray'
}
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenPuaEnabled' 1
# Firefox settings that were switched off (Town of Salem: malware and phishing warnings). Without the line, Firefox uses its safe default again.
$ffBad = [ordered]@{ 'dom.disable_open_during_load' = 'false'; 'browser.safebrowsing.malware.enabled' = 'false'; 'browser.safebrowsing.phishing.enabled' = 'false'; 'browser.safebrowsing.downloads.enabled' = 'false'; 'xpinstall.whitelist.required' = 'false'; 'security.OCSP.enabled' = '0' }
$ffRx = '^\s*user_pref\("(' + (($ffBad.Keys | ForEach-Object { [regex]::Escape($_) + '",\s*' + $ffBad[$_] }) -join '|') + ')\s*\)'
foreach ($pj in @(Get-Item 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue)) {
    $off = @(Get-Content -LiteralPath $pj.FullName -Encoding UTF8 | Where-Object { $_ -match $ffRx }); if (-not $off.Count) { continue }
    if (Get-Process firefox -ErrorAction SilentlyContinue) { Say "  Firefox is open, so its settings cannot be fixed now: close it and run Harden.ps1 again ($($pj.FullName))" 'Yellow'; continue }
    $what = ($off | ForEach-Object { ($_ -split '"')[1] }) -join ', '; $pjf = $pj.FullName
    Run "Firefox: $what back to the safe default in $pjf" {
        Copy-Item -LiteralPath $pjf (Join-Path $backup "firefox-$($pj.Directory.Name)-$($pj.Name)") -Force -ErrorAction Stop
        [IO.File]::WriteAllLines($pjf, [string[]]@(Get-Content -LiteralPath $pjf -Encoding UTF8 | Where-Object { $_ -notmatch $ffRx }), (New-Object Text.UTF8Encoding $false))
    }
}
# Planted (Town of Salem): a policy file that switches off Firefox's updates
foreach ($pf in 'C:\Program Files\Mozilla Firefox\distribution\policies.json', 'C:\Program Files (x86)\Mozilla Firefox\distribution\policies.json') {
    if (-not (Test-Path -LiteralPath $pf)) { continue }
    $pt = [IO.File]::ReadAllText($pf); $pn = [regex]::Replace($pt, '("(?:DisableAppUpdate|DisableSystemAddonUpdate|DisableSafeMode)"\s*:\s*)true', '${1}false', 'IgnoreCase')
    if ($pn -ne $pt) { Run "Firefox updates itself again (they were off in $pf)" { Copy-Item -LiteralPath $pf (Join-Path $backup "firefox-policies-$(if ($pf -match 'x86') { 'x86' } else { 'x64' }).json") -Force -ErrorAction Stop; [IO.File]::WriteAllText($pf, $pn) } }
}
foreach ($fk in 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox') { $fv = Get-Item -LiteralPath $fk -ErrorAction SilentlyContinue; if ($fv -and $fv.GetValue('DisableAppUpdate', $null) -eq 1) { Set-Reg $fk 'DisableAppUpdate' 0 } }
Say '  Firefox: check the other settings inside the browser (Settings > Privacy & Security).' 'DarkGray'

# ------------------------------------------------------------------ 13. accounts
Step 'Built-in accounts and per-user flags'
if (-not $isDC) {
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
    if ($guest -and $guest.Enabled) { Run "disable Guest account '$($guest.Name)'" { Disable-LocalUser -SID $guest.SID -ErrorAction Stop } }
    $admin = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
    if ($admin -and $admin.Enabled) {
        if ($meSid -like '*-500') { Say "  You are logged in as the built-in Administrator - leaving it enabled." 'Yellow' }
        else { Say "  Built-in Administrator '$($admin.Name)' is enabled. Disable it yourself if the README allows: Disable-LocalUser -Name '$($admin.Name)'" 'Yellow' }
    }
    if (-not $SkipUserFlags) {
        Set-LocalUserFlags -Last
        if ($script:blankPw.Count) { Say "  These users probably have a BLANK password: $(($script:blankPw | Sort-Object -Unique) -join ', '). Give them strong ones (Users.ps1 -Apply -ResetPasswords), then run Harden.ps1 again." 'Yellow' }
        Say '  Note: if your own password is now past the 60-day max age, Windows will ask you to change it at next sign-in.' 'DarkGray'
    }
} else {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $g = Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.SID.Value -like '*-501' }
    if ($g -and $g.Enabled) { Run 'disable AD Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        $privDn = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators' | ForEach-Object { (Get-ADGroup $_ -ErrorAction SilentlyContinue).DistinguishedName } | Where-Object { $_ })
        foreach ($u in Get-ADUser -Filter * -Properties PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, PasswordNeverExpires, ServicePrincipalName,
                       TrustedForDelegation, CannotChangePassword, userAccountControl, AccountNotDelegated, MemberOf, PrimaryGroupID, Enabled) {
            if ($u.SamAccountName -eq 'krbtgt' -or $u.SamAccountName -match $engineUserRx) { continue }   # never touch a scoring engine's account
            if ($u.SID.Value -match '-50[12]$') { continue }   # Guest (blank password and PASSWD_NOTREQD are normal while it is disabled), krbtgt
            # Always name the account by its SID. Given $u itself, the cmdlets start from the flags $u had when it was read and write those back:
            # "cannot be delegated" switched "password never expires" on again (Startup Central, 2 points).
            $id = $u.SID.Value
            if ($u.PasswordNotRequired)               { Run "AD $($u.SamAccountName): require a password"           { Set-ADUser $id -PasswordNotRequired $false -ErrorAction Stop
                                                            if ((Get-ADUser $id -Properties PasswordNotRequired).PasswordNotRequired) { throw 'still set after the change - the account probably has a blank password; give it a strong password, then try again' } } }
            if ($u.DoesNotRequirePreAuth)             { Run "AD $($u.SamAccountName): require Kerberos pre-auth"    { Set-ADAccountControl $id -DoesNotRequirePreAuth $false -ErrorAction Stop } }
            if ($u.AllowReversiblePasswordEncryption) { Run "AD $($u.SamAccountName): no reversible encryption"     { Set-ADUser $id -AllowReversiblePasswordEncryption $false -ErrorAction Stop } }
            if ($u.PasswordNeverExpires -and -not $u.ServicePrincipalName) { Run "AD $($u.SamAccountName): password expires" { Set-ADUser $id -PasswordNeverExpires $false -ErrorAction Stop } }
            elseif ($u.PasswordNeverExpires) { Say "  AD $($u.SamAccountName) has an SPN (service account?) - left PasswordNeverExpires alone, decide yourself" 'Yellow' }
            if ($u.TrustedForDelegation)              { Run "AD $($u.SamAccountName): not trusted for (unconstrained) delegation" { Set-ADAccountControl $id -TrustedForDelegation $false -ErrorAction Stop } }
            if ([int]$u.userAccountControl -band 0x200000) { Run "AD $($u.SamAccountName): stop using DES-only Kerberos keys" { Set-ADAccountControl $id -UseDESKeyOnly $false -ErrorAction Stop } }
            if ($u.Enabled -and $u.CannotChangePassword) { Run "AD $($u.SamAccountName): user may change password" { Set-ADUser $id -CannotChangePassword $false -ErrorAction Stop } }
            $isPriv = $privDn.Count -and (@($u.MemberOf | Where-Object { $privDn -contains $_ }).Count -or [int]$u.PrimaryGroupID -in 512, 518, 519)
            if ($u.Enabled -and $isPriv -and -not $u.AccountNotDelegated) { Run "AD admin $($u.SamAccountName): 'Account is sensitive and cannot be delegated'" { Set-ADAccountControl $id -AccountNotDelegated $true -ErrorAction Stop } }
        }
        # Unconstrained delegation on a computer that is not a DC: whoever controls it collects the TGT of everyone who connects.
        foreach ($c in Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation, PrimaryGroupID -ErrorAction SilentlyContinue) {
            if ([int]$c.PrimaryGroupID -in 516, 521) { continue }   # domain controllers (and read-only DCs) need it
            Run "computer $($c.Name): not trusted for unconstrained delegation" { Set-ADAccountControl $c -TrustedForDelegation $false -ErrorAction Stop }
        }
    }
}

if ($isDC) {
    Step 'Active Directory: domain-wide settings'
    # Each part has its own error handler, so one refusal (e.g. Access denied) does not skip the rest.
    $part = { param([string]$name, [scriptblock]$sb) try { & $sb } catch { Say "  FAILED ($name): $($_.Exception.Message)" 'Red' } }
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $domObj = Get-ADDomain -ErrorAction SilentlyContinue
    if ($domObj) {
    & $part 'dsHeuristics' {
        # dsHeuristics character 7 = 2 lets anonymous users run LDAP operations (Beyond Journey's End planted '0000002')
        $dsPath = "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
        $dsh = (Get-ADObject $dsPath -Properties dsHeuristics -ErrorAction Stop).dsHeuristics
        if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2') {
            $newDsh = $dsh.Substring(0, 6) + '0' + $dsh.Substring(7)
            Run "dsHeuristics '$dsh' -> $(if ($newDsh -match '^0+$') {'(cleared)'} else {"'$newDsh'"}): anonymous LDAP operations off" {
                if ($newDsh -match '^0+$') { Set-ADObject $dsPath -Clear dsHeuristics -ErrorAction Stop } else { Set-ADObject $dsPath -Replace @{ dsHeuristics = $newDsh } -ErrorAction Stop }
            }
        }
    }
    & $part 'machine account quota' {
        # Any user can add 10 computers to the domain by default (the first step of the noPac / RBCD attacks)
        $maq = (Get-ADObject $domObj.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
        if ($maq -gt 0) { Run "ms-DS-MachineAccountQuota $maq -> 0 (only admins join computers)" { Set-ADDomain -Identity $domObj -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop } }
    }
    & $part 'Pre-Windows 2000 Compatible Access' {
        # Everyone / Anonymous in Pre-Windows 2000 Compatible Access = anonymous read of every user and group (Server 2022 default: Authenticated Users only)
        $pw2k = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction Stop
        foreach ($m in @($pw2k.member | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' })) {
            $m2 = $m
            Run "remove $(($m2 -split ',')[0] -replace '^CN=') (Everyone/Anonymous) from Pre-Windows 2000 Compatible Access" { Set-ADGroup -Identity $pw2k -Remove @{ member = $m2 } -ErrorAction Stop }
        }
    }
    & $part 'AD Recycle Bin' {
        # AD Recycle Bin: deleted users come back with their groups. It cannot be turned off again, and it hurts nothing.
        $rbin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction SilentlyContinue
        if ($rbin -and -not @($rbin.EnabledScopes).Count) { Run 'turn on the AD Recycle Bin' { Enable-ADOptionalFeature -Identity $rbin -Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -Confirm:$false -ErrorAction Stop } }
    }
    # The domain password/lockout policy only applies if the Default Domain Policy is enabled and linked (and the DC policy likewise)
    Import-Module GroupPolicy -ErrorAction SilentlyContinue
    $dcOu = "OU=Domain Controllers,$($domObj.DistinguishedName)"
    foreach ($pair in @(@('31B2F340-016D-11D2-945F-00C04FB984F9', $domObj.DistinguishedName), @('6AC1786C-016F-11D2-945F-00C04FB984F9', $dcOu))) {
      & $part "default GPO {$($pair[0])} status and link" {
            $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue
            if (-not $gpo) { Say "  GPO {$($pair[0])} is missing - rebuild it with: dcgpofix /target:both (then re-run Harden.ps1)" 'Red'; return }
            if ([string]$gpo.GpoStatus -ne 'AllSettingsEnabled') { $g2 = $gpo; Run "GPO '$($gpo.DisplayName)': status $($gpo.GpoStatus) -> AllSettingsEnabled" { $g2.GpoStatus = 'AllSettingsEnabled' } }
            $tgt = $pair[1]
            $lk = @((Get-GPInheritance -Target $tgt -ErrorAction Stop).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id })
            if (-not $lk.Count) { $g2 = $gpo; Run "link GPO '$($gpo.DisplayName)' to $tgt again" { New-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null } }
            elseif (-not $lk[0].Enabled) { $g2 = $gpo; Run "enable the link of GPO '$($gpo.DisplayName)' on $tgt" { Set-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null } }
      }
      & $part "default GPO {$($pair[0])} filters, path, extensions" {
            # Other ways a default GPO silently stops applying: a WMI filter, its files moved elsewhere, the security
            # extension missing from its extension list, or Apply permission taken away / denied.
            $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue; if (-not $gpo) { return }
            $gDN = "CN={$($pair[0])},CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $gObj = Get-ADObject -Identity $gDN -Properties gPCWQLFilter, gPCFileSysPath, gPCMachineExtensionNames -ErrorAction Stop
            $gn = $gpo.DisplayName
            if ($gObj.gPCWQLFilter) { Run "GPO '$gn': remove WMI filter $($gObj.gPCWQLFilter)" { Set-ADObject -Identity $gDN -Clear gPCWQLFilter -ErrorAction Stop } }
            $stdPath = "\\$($domObj.DNSRoot)\SysVol\$($domObj.DNSRoot)\Policies\{$($pair[0])}"
            if ($gObj.gPCFileSysPath -and $gObj.gPCFileSysPath -ne $stdPath) { Run "GPO '$gn': files point to $($gObj.gPCFileSysPath) -> $stdPath" { Set-ADObject -Identity $gDN -Replace @{ gPCFileSysPath = $stdPath } -ErrorAction Stop } }
            $secCse = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'   # Security Settings extension + its editor
            $ext = [string]$gObj.gPCMachineExtensionNames
            if ($ext -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') {
                $pairs = @([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object { $_.Value }) + $secCse | Sort-Object -Unique
                $newExt = $pairs -join ''
                Run "GPO '$gn': security settings extension missing from gPCMachineExtensionNames - added (without it the GPO's password policy and user rights are skipped)" { Set-ADObject -Identity $gDN -Replace @{ gPCMachineExtensionNames = $newExt } -ErrorAction Stop }
            }
      }
      & $part "default GPO {$($pair[0])} permissions" {
            $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue; if (-not $gpo) { return }
            $gn = $gpo.DisplayName
            $gDN = "CN={$($pair[0])},CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $perm = Get-GPPermission -Guid $gpo.Id -TargetName 'Authenticated Users' -TargetType Group -ErrorAction SilentlyContinue
            if (-not $perm -or [string]$perm.Permission -notmatch 'GpoApply|GpoEdit') { $g2 = $gpo; Run "GPO '$gn': give Authenticated Users Read + Apply again (security filtering removed it)" { Set-GPPermission -Guid $g2.Id -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoApply -ErrorAction Stop | Out-Null } }
            $applyGuid = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
            $gAcl = Get-Acl -Path "AD:$gDN" -ErrorAction Stop
            $denies = @($gAcl.Access | Where-Object { $_.AccessControlType -eq 'Deny' -and ($_.ObjectType.ToString() -eq $applyGuid -or [string]$_.ActiveDirectoryRights -match 'GenericAll|GenericRead|ReadProperty') })
            if ($denies.Count) {
                $who = ($denies | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) -join ', '
                Run "GPO '$gn': remove Deny entries for $who (they stop the GPO from applying)" { foreach ($d in $denies) { [void]$gAcl.RemoveAccessRuleSpecific($d) }; Set-Acl -Path "AD:$gDN" -AclObject $gAcl -ErrorAction Stop }
            }
      }
    }
    }
    & $part 'SYSVOL and NETLOGON share permissions' {
        # SYSVOL and NETLOGON: Windows shares them as Everyone Read (the files' own permissions do the rest)
        foreach ($shn in 'SYSVOL', 'NETLOGON') {
            foreach ($a in @(Get-SmbShareAccess -Name $shn -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -match '^Everyone$' -and "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' })) {
                $sh2 = $shn
                Run "share $sh2 : Everyone $($a.AccessRight) -> Read" { Revoke-SmbShareAccess -Name $sh2 -AccountName Everyone -Force -ErrorAction Stop | Out-Null; Grant-SmbShareAccess -Name $sh2 -AccountName Everyone -AccessRight Read -Force -ErrorAction Stop | Out-Null }
            }
        }
    }

    Say '  Still manual (read Audit.ps1): GPP passwords in SYSVOL, AdminSDHolder/DCSync permissions, SID history, RBCD, certificate templates.' 'Yellow'
}

if ($isDC) {
    # On a DC, a security option that a domain GPO also defines (GptTmpl.inf [Registry Values]) is put back at the
    # next refresh - e.g. Default Domain Controllers Policy sets LDAP server signing to 1. Make those GPOs agree.
    Step 'Domain GPOs that would undo these settings'
    try {
        $domObj = Get-ADDomain -ErrorAction Stop
        $sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol
        $typeCode = @{ DWord = '4'; String = '1'; ExpandString = '2'; MultiString = '7' }
        # User rights on a DC come from GPOs (normally Default Domain Controllers Policy). Mushroom Kingdom planted
        # Everyone in "Enable ... trusted for delegation" and "Allow log on locally" there. Only these rights are edited.
        $rightsNobody = 'SeTcbPrivilege', 'SeCreateTokenPrivilege', 'SeTrustedCredManAccessPrivilege', 'SeCreatePermanentPrivilege', 'SeLockMemoryPrivilege', 'SeRelabelPrivilege'
        $rightsAdmins = 'SeDebugPrivilege', 'SeEnableDelegationPrivilege'
        $rightsClean  = 'SeMachineAccountPrivilege', 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeSecurityPrivilege', 'SeSystemEnvironmentPrivilege', 'SeRemoteShutdownPrivilege', 'SeShutdownPrivilege', 'SeSystemtimePrivilege', 'SeManageVolumePrivilege', 'SeSyncAgentPrivilege'
        $broadRx = '^(S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-32-546|S-1-5-7|S-1-5-4|S-1-5-21-[\d-]+-(513|514|515))$'   # Everyone, Authenticated Users, Users, Guests, Anonymous, Interactive, Domain Users/Guests/Computers
        $userSid = @{}
        $toSid = { param($t) if ($t.StartsWith('*')) { $t.Substring(1) } else { try { ([Security.Principal.NTAccount]$t).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $null } } }
        $isUser = { param($sid)
            if ($sid -notmatch '^S-1-5-21-[\d-]+-(\d+)$' -or [int64]$Matches[1] -lt 1000) { return $false }
            if (-not $userSid.ContainsKey($sid)) { $userSid[$sid] = $false; try { $null = Get-ADUser -Identity $sid -ErrorAction Stop; $userSid[$sid] = $true } catch {} }
            $userSid[$sid] }
        foreach ($gdir in Get-ChildItem (Join-Path $sysvol "$($domObj.DNSRoot)\Policies") -Directory -ErrorAction Stop) {
            $tmpl = Join-Path $gdir.FullName 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            $gpol = Join-Path $gdir.FullName 'Machine\Registry.pol'
            $hasTmpl = Test-Path $tmpl
            if (-not $hasTmpl -and -not (Test-Path $gpol)) { continue }
            $lines = if ($hasTmpl) { @([IO.File]::ReadAllText($tmpl) -split "`r?`n") } else { @() }
            $inReg = $false; $inRights = $false; $fixed = @()
            for ($i = 0; $i -lt $lines.Count; $i++) {
                $l = $lines[$i].Trim()
                if ($l.StartsWith('[')) { $inReg = ($l -ieq '[Registry Values]'); $inRights = ($l -ieq '[Privilege Rights]'); continue }
                if ($inRights -and $l -match '^(Se\w+)\s*=\s*(.*)$') {
                    $right = $Matches[1]; $orig = $Matches[2].Trim()
                    $toks = @($orig -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    if ($rightsNobody -contains $right) { $newToks = @() }
                    elseif ($rightsAdmins -contains $right) { $newToks = @('*S-1-5-32-544') }
                    elseif ($rightsClean -contains $right) {
                        $newToks = @($toks | Where-Object { $sid = & $toSid $_; -not ($sid -and $sid -ne $meSid -and ($sid -match $broadRx -or (& $isUser $sid))) })
                        if ($newToks.Count -eq 0) { $newToks = @('*S-1-5-32-544') }   # never leave a logon right empty
                    } else { continue }
                    $newVal = $newToks -join ','
                    if ($newVal -ne ($toks -join ',')) { $fixed += "user right $($right): '$orig' -> '$(if ($newVal) { $newVal } else { 'nobody' })'"; $lines[$i] = "$right = $newVal".TrimEnd() }
                    continue
                }
                if (-not $inReg -or $l -notmatch '^([^=]+)=(\d+),(.*)$') { continue }
                $key = $Matches[1].Trim().ToLower(); $gType = $Matches[2]; $gData = $Matches[3].Trim('"')
                if ($script:Undesired.ContainsKey($key)) { $fixed += "$($script:Undesired[$key]): GPO had $gData, removed"; $lines[$i] = '<<CP-DELETE>>'; continue }
                if (-not $script:Desired.ContainsKey($key)) { continue }
                $want = $script:Desired[$key]
                $wantData = [string]$want[0]
                if ($gData -eq $wantData) { continue }
                $code = if ($typeCode.ContainsKey($want[1])) { $typeCode[$want[1]] } else { $gType }
                $dataOut = if ($code -eq '1' -or $code -eq '2') { '"' + $wantData + '"' } else { $wantData }
                $fixed += "$($want[2]): GPO had $gData, now $wantData"
                $lines[$i] = "$($Matches[1].Trim())=$code,$dataOut"
            }
            $tmplFixed = $fixed.Count
            if (Test-Path $gpol) { $fixed += @(Repair-PolFile $gpol | ForEach-Object { "Administrative Templates: $_" }) }   # rewritten already unless -DryRun
            if ($fixed.Count -eq 0) { continue }
            $gname = try { (Get-GPO -Guid $gdir.Name.Trim('{}') -ErrorAction Stop).DisplayName } catch { $gdir.Name }
            if ($DryRun) { foreach ($f in $fixed) { Say "  would change GPO '$gname': $f" 'Yellow' }; continue }
            if ($tmplFixed) {
                Copy-Item $tmpl (Join-Path $backup "GptTmpl-$($gdir.Name).inf") -Force
                [IO.File]::WriteAllText($tmpl, (@($lines | Where-Object { $_ -ne '<<CP-DELETE>>' }) -join "`r`n"), [Text.Encoding]::Unicode)
            }
            $gptIni = Join-Path $gdir.FullName 'GPT.INI'
            $gpoDN = "CN=$($gdir.Name),CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $adVer = [int](Get-ADObject -Identity $gpoDN -Properties versionNumber -ErrorAction Stop).versionNumber
            $ini = [IO.File]::ReadAllText($gptIni)
            $fileVer = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [int]$Matches[1] } else { 0 }
            $newVer = [Math]::Max($fileVer, $adVer) + 1
            $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer")
            [IO.File]::WriteAllText($gptIni, $ini, [Text.Encoding]::ASCII)
            Set-ADObject -Identity $gpoDN -Replace @{ versionNumber = $newVer } -ErrorAction Stop
            foreach ($f in $fixed) { Say "  GPO '$gname': $f" 'Green' }
        }
    } catch { Say "  FAILED to check domain GPOs: $($_.Exception.Message) - check Default Domain Controllers Policy > Security Options by hand" 'Red' }
}

# ------------------------------------------------------------------ 14. local Group Policy that would undo these settings
# A setting made in gpedit.msc lives in the local Registry.pol and comes back at every refresh, including the gpupdate
# below (King Arthur's Castle planted "ignore severe/high/moderate threats" for Defender this way). Make that file agree.
$lpol = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
if (Test-Path -LiteralPath $lpol) {
    Step 'Local Group Policy (gpedit.msc) values that would undo these settings'
    $lch = @(Repair-PolFile $lpol)
    foreach ($c in $lch) { Say "  $(if ($DryRun) { 'would fix' } else { 'fixed' }) local policy: $c" $(if ($DryRun) { 'Yellow' } else { 'Green' }) }
    if ($lch.Count -and -not $DryRun) {
        $lgi = Join-Path $env:windir 'System32\GroupPolicy\gpt.ini'
        if (Test-Path -LiteralPath $lgi) {
            $t = [IO.File]::ReadAllText($lgi)
            if ($t -match '(?im)^\s*Version\s*=\s*(\d+)') { $t = [regex]::Replace($t, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$([int64]$Matches[1] + 1)"); [IO.File]::WriteAllText($lgi, $t, [Text.Encoding]::ASCII) }
        }
    }
    if (-not $lch.Count) { Say '  nothing in the local policy contradicts Harden' 'DarkGray' }
}

# ------------------------------------------------------------------ done
Step 'Finish'
if (-not $DryRun) {
    Run 'gpupdate /force' { gpupdate /force | Out-Null }
    if ($isDC) {
        # Check the domain password policy really took effect. If not, say why (gpresult lists filtered-out GPOs with the reason).
        secedit /export /cfg "$backup\secpol-after.inf" /areas SECURITYPOLICY /quiet | Out-Null
        $minLen = (Select-String -Path "$backup\secpol-after.inf" -Pattern '^\s*MinimumPasswordLength\s*=\s*(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1).Matches.Groups[1].Value
        if ($minLen -and [int]$minLen -ne $MinPasswordLength) {
            Say "  WARNING: the domain still has minimum password length $minLen after gpupdate (wanted $MinPasswordLength), so the Default Domain Policy is not being applied." 'Red'
            # The GPO file is right but Windows could not apply it. Write the same values straight into the domain, so they count now.
            Run 'set the same password and lockout policy directly on the domain' {
                Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain -ErrorAction Stop) -MinPasswordLength $MinPasswordLength -MinPasswordAge '1.00:00:00' -MaxPasswordAge '60.00:00:00' -PasswordHistoryCount 24 -ComplexityEnabled $true -ReversibleEncryptionEnabled $false -LockoutThreshold 10 -LockoutDuration '00:30:00' -LockoutObservationWindow '00:30:00' -ErrorAction Stop
                $now = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
                if ($now.MinPasswordLength -ne $MinPasswordLength -or $now.LockoutThreshold -ne 10) { throw "the domain still says minimum length $($now.MinPasswordLength), lockout $($now.LockoutThreshold)" }
            }
            # The usual reason: the DC cannot find its own domain because its network adapter uses another DNS server
            $dnsNow = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)
            $ownIps = @('127.0.0.1') + @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
            if (-not @($dnsNow | Where-Object { $ownIps -contains $_ }).Count) {
                Say "  Likely cause: this DC's network adapter asks $(if ($dnsNow.Count) { $dnsNow -join ', ' } else { 'no DNS server' }), not itself. Put 127.0.0.1 first in the adapter's IPv4 DNS settings (ncpa.cpl), then gpupdate /force." 'Yellow'
            }
            $gpr = @(gpresult /scope:computer /r 2>$null)
            $i = [array]::FindIndex([string[]]$gpr, [Predicate[string]]{ param($x) $x -match 'were not applied because they were filtered out' })
            if ($i -ge 0) { $gpr[$i..([Math]::Min($i + 14, $gpr.Count - 1))] | Where-Object { $_.Trim() } | ForEach-Object { Say "    $($_.Trim())" 'Yellow' } }
            Say '  Look in gpmc.msc at Default Domain Policy: Scope (links, security filtering, WMI filter) and Details (GPO status). Event Viewer > Application, source SceCli, shows security policy errors.' 'Yellow'
        }
    }
    # A maximum password age makes every OLD password expire at once. For ordinary users that is right (Users.ps1 -ResetPasswords gives new
    # ones), but an account that a web site, a service or your own sign-in uses would stop working (The New York Times: HTTP 401, -10 points).
    # Its password stays the same; only its age starts again today.
    foreach ($n in @($usedAccounts.Keys | Sort-Object)) {
        if ($expiredBefore -contains $n -or -not (Test-PasswordExpired $n)) { continue }
        Run "$n ($($usedAccounts[$n])): the password was older than the new 60-day limit, so its 60 days start today and it can still sign in" {
            if ($isDC) { Set-ADUser -Identity $n -Replace @{ pwdLastSet = 0 } -ErrorAction Stop; Set-ADUser -Identity $n -Replace @{ pwdLastSet = -1 } -ErrorAction Stop }
            else { net user "$n" /logonpasswordchg:no 2>&1 | Out-Null }
            if (Test-PasswordExpired $n) {
                if ($isDC) { Set-ADUser -Identity $n -PasswordNeverExpires $true -ErrorAction Stop } else { Set-LocalUser -Name $n -PasswordNeverExpires $true -ErrorAction Stop }
                if (Test-PasswordExpired $n) { throw 'its password is still expired: change it, and also where the site or service has it saved' }
            }
        }
    }
    if ($webBefore.Count) {
        # A running worker process keeps its old sign-in, so start fresh ones: this is what happens after a restart
        foreach ($ap in Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | Where-Object { [string]$_.State -eq 'Started' }) { try { Restart-WebAppPool $ap.Name -ErrorAction Stop } catch { } }
        Start-Sleep -Seconds 3
        $webAfter = Get-AllWebAnswers
        foreach ($w in $webBefore.Keys) {
            $b4 = $webBefore[$w]; $now = $webAfter[$w]
            if (-not $now) { continue }
            if ($b4.Code -ge 200 -and $b4.Code -lt 400 -and ($now.Code -eq 0 -or $now.Code -ge 400)) { Say "  WARNING: the web site $w worked before Harden ($($b4.Text)) and now answers: $($now.Text). $(if ($now.Code -eq 401) { ' 401 = the account the site uses for visitors cannot sign in: Audit.ps1 shows which one.' } else { ' If the README needs it, undo the IIS step first.' })" 'Red' }
            else { Say "  web site ${w}: $($b4.Text) before, $($now.Text) now" 'DarkGray' }
        }
        Say '  Check the web sites once more AFTER the reboot (Audit.ps1 shows what each one answers).' 'Yellow'
    }
    if ($adwsDown) { Say '  NOT DONE: password policy, users and GPOs of the domain, because Active Directory Web Services did not run. Restart the server, look at Get-Service ADWS, then run Harden.ps1 again.' 'Red' }
    Say "Log and backups: $backup" 'Cyan'
}
Say 'Next steps (manual, README-driven): services, users (Users.ps1), unwanted software, prohibited files, app updates, persistence found by Audit.ps1.' 'Cyan'
Say 'Check the score report now. If points went DOWN, compare with the backup and undo the last section.' 'Cyan'
Say 'Reboot when convenient (LSA protection and feature removal finish on reboot).' 'Cyan'
