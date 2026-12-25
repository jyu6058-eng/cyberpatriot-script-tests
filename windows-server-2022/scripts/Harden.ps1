<#
.SYNOPSIS
  CyberPatriot WINDOWS SERVER 2022 HARDEN script: account policy, audit policy,
  security options, firewall, Defender, SMB, RDP security, updates, risky
  features, and on a domain controller the domain GPOs, AD account flags and DNS.

.DESCRIPTION
  Built for Windows Server 2022 images (domain controllers and member/standalone
  servers). It stops on Windows 10/11 unless you add -Force.

  Preview first and resolve README conflicts before applying. Verify a disposable
  lab snapshot, recovery console, required services/applications and sign-in paths.
  This can block unmatched traffic, change SMB/RDP compatibility, remove optional
  features and disable selected services. A backup is NOT a full rollback.
  No passwords are rotated. Review pre-existing expired credentials by hand.

.USAGE
  Elevated 64-bit Windows PowerShell, inside an isolated practice VM:
    .\Harden.ps1 -DryRun
    .\Harden.ps1
  It asks once before it starts, and once more only if the firewall or the maximum password age could lock somebody out.
  For a run without questions, answer them with switches:
    -ReviewedRequirements  yes, start. Harden then asks nothing: what is not allowed below is held back
    -AllowDomainChanges    DC only: also change GPOs, AD accounts and domain settings (without it only this server is changed)
    -ReviewedFirewallRisk  also turn on the firewall profile in use when a listening program has no allow rule
    -ReviewedPasswordAge   also set the maximum password age when accounts still have an old password. People choose a new one at the
                           next sign-in; an account that you, a service, a task or a web site use keeps its password and its age starts today
    -KeepWeb               skip IIS changes, HTTP checks and application pool recycle
    -KeepSMB               leave SMB compatibility, signing and encryption settings
    -KeepAutoLogon         leave Winlogon automatic sign-in settings unchanged
    -KeepUpdates        leave Windows Update policies and services unchanged
  Optional switches:
    -SkipFeatures   do not remove the Windows features SMB1, PowerShell 2.0, Telnet client and TFTP client
    -SkipUserFlags  do not touch per-user flags (password expiry, delegation, etc.)
    -KeepServices   do not disable Remote Registry, SSDP, UPnP, Simple TCP/IP or the DC Print Spooler
    -ExploitProtection  also turn on system DEP (OptOut), CFG, SEHOP and ASLR.
                    Test first: very old README apps can crash with these on.
  When the README gives a number (that number is then used exactly):
    -MinPasswordLength 10   minimum password length, 8-14 (normal value 14)
    -LockoutThreshold 5     wrong passwords before lockout (normal value 10; an existing 5-10 is kept)
    -LockoutDuration 30     minutes locked, 0 = until an admin unlocks (normal value 30; an existing 15-60 is kept)
    -LockoutReset 30        minutes until the counter resets (normal value 30; an existing 15-60 is kept)
    -MinPasswordAge 1       days (normal value 1; an existing 1-7 is kept)
    -MaxPasswordAge 60      days (normal value 60; an existing 30-90 is kept)
    -PasswordHistory 24     passwords remembered (normal value 24)
  Other:
    -Force          run on a Windows 10/11 workstation anyway (not what it is tuned for)

  A safeguard holds back only the one risky step. It prints HELD BACK with the reason, and everything else still runs.
  Exit codes: 0 = everything done, 1 = a step FAILED (the rest ran), 2 = something was HELD BACK (the rest ran),
  3 = stopped before any change (also when you answer no to the first question).

  Do the Forensics Questions first. Snapshot the VM first when practicing.
  Reboot when it finishes (LSA protection and feature removal need it).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipFeatures,
    [switch]$SkipUserFlags,
    [switch]$KeepServices,
    [switch]$ReviewedRequirements,
    [switch]$KeepWeb,
    [switch]$KeepSMB,
    [switch]$KeepAutoLogon,
    [switch]$KeepUpdates,
    [switch]$ReviewedFirewallRisk,
    [switch]$AllowDomainChanges,
    [switch]$ExploitProtection,
    [switch]$ReviewedPasswordAge,
    [ValidateRange(8, 14)][int]$MinPasswordLength = 14,
    [ValidateRange(1, 999)][int]$LockoutThreshold = 10,
    [ValidateRange(0, 99999)][int]$LockoutDuration = 30,
    [ValidateRange(1, 99999)][int]$LockoutReset = 30,
    [ValidateRange(0, 998)][int]$MinPasswordAge = 1,
    [ValidateRange(1, 999)][int]$MaxPasswordAge = 60,
    [ValidateRange(1, 24)][int]$PasswordHistory = 24,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$script:started = $false   # true once the backup folder exists
# Every step handles its own errors (Run). What still gets through costs only the step it happened in: it is shown and counted (exit code 1)
# and the next step runs. The larger blocks have the same line, because a trap goes on AFTER the whole block that it belongs to.
# Before the first change an error stops the script with exit code 3.
trap {
    if (-not $script:started) { Write-Host "STOPPED: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). Nothing was changed." -ForegroundColor Red; exit 3 }
    Step-Error $_
    continue
}
# Asks y or n. With nobody at the keyboard the answer is no. $canAsk is on when Harden runs without -ReviewedRequirements.
$script:canAsk = -not $DryRun -and -not $ReviewedRequirements
function Confirm-Step([string]$q) {
    if (-not $script:canAsk) { return $false }
    try { return ("$(Read-Host "$q [y/N]")" -match '^\s*(y|yes)\s*$') } catch { $script:canAsk = $false; return $false }
}
# The one question before anything changes: 'all', 'server' (a DC without its domain) or '' (stop)
function Confirm-Start([bool]$dc, [bool]$domainAllowed) {
    $q = 'Have you answered the FORENSICS QUESTIONS, read the README and taken a snapshot? Harden changes the security settings of this server now.'
    if ($dc -and -not $domainAllowed) { $q += ' It is a domain controller: y = the server and the whole domain, server = only this server [y/server/N]' } else { $q += ' [y/N]' }
    try { $a = "$(Read-Host $q)".Trim() } catch { Write-Host 'Nobody can answer here. For a run without questions add -ReviewedRequirements (and on a domain controller -AllowDomainChanges).' -ForegroundColor Yellow; return '' }
    if ($a -match '^(y|yes)$') { return 'all' }
    if ($dc -and $a -ieq 'server') { return 'server' }
    return ''
}
if (-not [Environment]::Is64BitProcess) { Write-Host 'Use 64-bit Windows PowerShell.' -ForegroundColor Red; exit 3 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 3 }

$osInfo      = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ([int]$osInfo.ProductType -notin 1,2,3) { throw 'Unknown Windows role. Stopping before changes.' }
$productType = [int]$osInfo.ProductType   # 1 workstation, 2 DC, 3 server
$isDC        = ($productType -eq 2)
if ($productType -eq 1 -and -not $Force) {
    Write-Host "This Harden.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation." -ForegroundColor Red
    Write-Host 'Use the general Windows version for Windows 10/11, or add -Force to run this one anyway.' -ForegroundColor Red
    exit 3
}
if ($script:canAsk) {
    $scope = Confirm-Start $isDC ([bool]$AllowDomainChanges)
    if (-not $scope) { Write-Host 'Stopped. Nothing was changed.' -ForegroundColor Yellow; exit 3 }
    if ($scope -eq 'all') { $AllowDomainChanges = $true }
}
$engineRx    = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|[A-Z]:\\(Program Files( \(x86\))?\\)?Scor(e|ing)([ _-]?(engine|client|server|report))?\\|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'   # scoring engines: never touch
$meSid       = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$meName      = $env:USERNAME
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom: AD user MAGISTRATE)
$stamp       = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$desktop     = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path -LiteralPath $desktop)) { $desktop = [Environment]::GetFolderPath('LocalApplicationData') }
if (-not $desktop) { throw 'No private backup location.' }
$backup      = Join-Path $desktop "CP-Backup-$stamp"
$log         = New-Object System.Collections.Generic.List[string]

$script:failures = 0
$script:logFile = $null   # set once the backup folder exists; every line is appended at once, so an interrupted run still leaves a log
function Say([string]$t, [string]$c = 'Gray') { if ($c -eq 'Red' -and $t -match 'FAILED|exit code') { $script:failures++ }; Write-Host $t -ForegroundColor $c; $log.Add($t); if ($script:logFile) { try { Add-Content -LiteralPath $script:logFile -Value $t -Encoding UTF8 } catch {} } }
$script:held = @()
# A safeguard: says which one step is left out, and why. The run goes on and ends with exit code 2.
function Hold([string]$what, [string]$why) { Say "  HELD BACK: $what. $why" 'Yellow'; $script:held += $what }
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }
function Step-Error($e, [string]$what = 'this step stopped early') { Say "  FAILED: $what (line $($e.InvocationInfo.ScriptLineNumber)): $($e.Exception.Message) The rest still runs." 'Red' }

$script:Desired = @{}     # HKLM values Harden wants; Group Policy files that set them differently are fixed too
$script:Undesired = @{}   # HKLM values Harden removes; Group Policy files that set them are fixed too
$script:before = [ordered]@{}
$script:pending = @{}
function Read-Key([string]$path) {
    if (Test-Path -LiteralPath $path -ErrorAction Stop) { return Get-Item -LiteralPath $path -ErrorAction Stop }
}
function Save-Old($key, [string]$path, [string]$name) {
    $id = "$path|$name"
    $ErrorActionPreference = 'Stop'
    if ($script:before.Contains($id)) { return }
    $entry = [pscustomobject]@{ Path=$path; Name=$name; Kind=''; Value=$null }
    if ($key -and $key.GetValueNames() -contains $name) {
        $entry.Kind = [string]$key.GetValueKind($name)
        $entry.Value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($name -eq 'DefaultPassword') {
            if ($entry.Kind -notin 'String','ExpandString') { throw 'Review unexpected Winlogon value type manually.' }
            if ($entry.Value) { $entry.Value = ConvertTo-SecureString $entry.Value -AsPlainText -Force -ErrorAction Stop }
        }
    }
    # A failed save must never permit a retry to proceed without a backup.
    $all = @($script:before.Values) + @($entry)
    $file = Join-Path $backup 'registry-before.xml'
    $temp = "$file.tmp"
    $all | Export-Clixml -LiteralPath $temp -ErrorAction Stop
    if (@(Import-Clixml -LiteralPath $temp -ErrorAction Stop).Count -ne $all.Count) { throw 'Incomplete registry journal.' }
    if ([IO.File]::Exists($file)) { [IO.File]::Replace($temp,$file,[System.Management.Automation.Language.NullString]::Value) }
    else { [IO.File]::Move($temp,$file) }
    $script:before[$id] = $entry
}
function Get-StricterValue([string]$name, $old, $value) {
    if ("$old" -match '^\d+$') {
        if (($name -eq 'MaxSize' -and [long]$old -gt $value) -or
            ($name -eq 'RunAsPPL' -and $old -eq 2 -and [int]$osInfo.BuildNumber -ge 22621) -or
            ($name -eq 'LDAPClientIntegrity' -and $old -eq 2) -or
            ($name -eq 'ConsentPromptBehaviorAdmin' -and $old -eq 1) -or
            ($name -eq 'InactivityTimeoutSecs' -and [long]$old -ge 300 -and [long]$old -lt $value) -or
            ($name -eq 'MinEncryptionLevel' -and $old -eq 4) -or
            ($name -eq 'SafeBrowsingProtectionLevel' -and $old -eq 2)) { return [int]$old }
    }
    return ,$value
}
function Matches-Registry($key,$item) {
    if (-not $key -or $key.GetValueNames() -notcontains $item.Name) { return $item.Remove }
    if ($item.Remove -or [string]$key.GetValueKind($item.Name) -ne $item.Type) { return $false }
    $old = $key.GetValue($item.Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    return (@($old).Count -eq @($item.Value).Count -and ($old -join [char]0) -ceq ($item.Value -join [char]0))
}
function Write-Registry($key,$item) {
    $ErrorActionPreference = 'Stop'
    $path = $item.Path; $name = $item.Name
    Save-Old $key $path $name
    if ($item.Remove) { Remove-ItemProperty -LiteralPath $path -Name $name -Force -ErrorAction Stop }
    else {
        if (-not $key) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $path -Name $name -Value $item.Value -PropertyType $item.Type -Force -ErrorAction Stop | Out-Null
    }
    if (-not (Matches-Registry (Read-Key $path) $item)) { throw 'registry readback mismatch' }
}
function Request-Registry($Path,$Name,$Value,$Type,[bool]$Remove) {
    $verb = if ($Remove) { 'remove' } else { 'set' }
    try {
        $k = Read-Key $Path
        if (-not $Remove -and $k -and $Type -eq 'DWord') { $Value = Get-StricterValue $Name $k.GetValue($Name,$null) $Value }
        $id = "$Path\$Name"
        $item = @{Path=$Path; Name=$Name; Value=$Value; Type=$Type; Remove=$Remove}
        if ($Path -like 'HKLM:\*') {
            $mk = ($id -replace '^HKLM:\\','MACHINE\').ToLower()
            if ($Remove) { $script:Undesired[$mk] = $id } else { $script:Desired[$mk] = @($Value,$Type,$id) }
        }
        $script:pending[$id] = $item
        if (Matches-Registry $k $item) { return }
        $msg = "$verb $id$(if (-not $Remove) { ' -> ' + ($Value -join ', ') })"
        if ($DryRun) { Say "  would $msg" 'Yellow'; return }
        Write-Registry $k $item
        Say "  $msg" 'Green'
    } catch { Say "  FAILED: $verb $Path\$Name - $($_.Exception.Message)" 'Red' }
}
function Set-Reg([string]$Path,[string]$Name,$Value,[string]$Type='DWord') {
    Request-Registry $Path $Name $Value $Type $false
}
function Remove-RegValue([string]$Path,[string]$Name) {
    Request-Registry $Path $Name $null '' $true
}
function Repair-AfterPolicy {
    foreach ($item in $script:pending.Values) {
        $id = "$($item.Path)\$($item.Name)"
        try {
            $k = Read-Key $item.Path
            if (-not $item.Remove -and $k -and $item.Type -eq 'DWord') {
                $item.Value = Get-StricterValue $item.Name $k.GetValue($item.Name,$null) $item.Value
            }
            if (Matches-Registry $k $item) { continue }
            Say "  [!] Group Policy changed or prevented $id. Check its source in gpedit.msc or gpmc.msc before the next refresh." 'Yellow'
            Write-Registry $k $item
            Say "  Verified temporary repair: $id" 'Green'
        } catch { Say "  FAILED: recheck $id - $($_.Exception.Message)" 'Red' }
    }
}
# Registry.pol (Administrative Templates; gpedit.msc and every GPO): 'PReg' + version 1, then [key;name;type;size;data] in UTF-16LE
function Read-PolEntries([string]$path) {
    $ErrorActionPreference = 'Stop'
    $b = [IO.File]::ReadAllBytes($path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg' -or [BitConverter]::ToUInt32($b,4) -ne 1) { throw 'Invalid policy header.' }
    $u = [Text.Encoding]::Unicode
    $readStr = { param([ref]$pos) $s0 = $pos.Value; while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }; $t = $u.GetString($b, $s0, $pos.Value - $s0); $pos.Value += 2; $t }
    $p = 8; $out = New-Object System.Collections.Generic.List[object]
    while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B) {
        $p += 2
        $key = & $readStr ([ref]$p); $p += 2
        $name = & $readStr ([ref]$p); $p += 2
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6
        $size = [BitConverter]::ToUInt32($b, $p); $p += 6
        if ($size -gt ($b.Length - $p - 2) -or $b[$p+$size] -ne 93 -or $b[$p+$size+1] -ne 0) { throw 'Truncated policy record.' }
        $data = New-Object byte[] $size
        if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }
        $p += $size + 2
        $out.Add([pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data })
    }
    if ($p -ne $b.Length) { throw 'Unparsed policy data. Leave this file for manual review.' }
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
    $temp = "$path.$([guid]::NewGuid()).tmp"
    [IO.File]::WriteAllBytes($temp, $ms.ToArray())
    [IO.File]::Replace($temp,$path,[System.Management.Automation.Language.NullString]::Value)
}
# Makes a Registry.pol agree with what Harden set or removed. Returns the changes; rewrites the file unless -DryRun.
function Repair-PolFile([string]$polPath) {
    $ErrorActionPreference = 'Stop'
    $entries = Read-PolEntries $polPath
    if ($null -eq $entries) { throw 'Unreadable registry policy' }
    $u = [Text.Encoding]::Unicode
    $changes = @(); $keep = New-Object System.Collections.Generic.List[object]
    foreach ($e in $entries) {
        $mk = ('machine\' + $e.Key + '\' + $e.Name).ToLower()
        if ($e.Name -match '^\*\*del\.(.+)$' -and $script:Desired.ContainsKey("machine\$($e.Key)\$($Matches[1])")) {
            $changes += "removed conflicting delete directive in $($e.Key)"
            continue
        }
        if ($e.Name -match '^\*\*(delvals|deletevalues|deletekeys)' -and
            @($script:Desired.Keys | Where-Object { $_.StartsWith("machine\$($e.Key)\".ToLower()) }).Count) {
            Say "  [?] A policy file deletes every value in $($e.Key) at each refresh, also the ones set here. Look at that policy in gpedit.msc or gpmc.msc." 'Yellow'
        }
        if ($e.Name -and -not $e.Name.StartsWith('**') -and $script:Undesired.ContainsKey($mk)) { $changes += "removed $($e.Key)\$($e.Name)"; continue }
        if ($e.Name -and $script:Desired.ContainsKey($mk)) {
            $want = $script:Desired[$mk]; $wv = $want[0]; $code = $null; $bytes = $null
            if ($want[1] -eq 'DWord' -and $e.Type -eq 4 -and $e.Data.Length -eq 4) {
                $wv = Get-StricterValue $e.Name ([BitConverter]::ToInt32($e.Data,0)) $wv
            }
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
        Copy-Item -LiteralPath $polPath (Join-Path $backup ('Registry.pol-' + ($polPath -replace '[:\\{}]', '_'))) -Force -ErrorAction Stop
        Write-PolEntries $polPath $keep
    }
    return $changes
}
function Run([string]$what, [scriptblock]$action) {
    if ($DryRun) { Say "  would $what" 'Yellow'; return }
    try { $ErrorActionPreference = "Stop"; & $action; Say "  $what" 'Green' } catch { Say "  FAILED: $what - $($_.Exception.Message)" 'Red' }
}

# Runs a Windows command and gives its exit code. A line on its error stream is then no PowerShell error, so the code after it still runs.
function Invoke-Native([scriptblock]$command) { $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = 1; $null = & $command 2>&1; return $LASTEXITCODE }

# What a web address answers right now: the HTTP status number, or 0 with the reason when nothing answers
function Get-WebAnswer([string]$url, [string]$hostName) {
    try {
        $dest = [uri]$url
        if (-not $dest.IsLoopback -and $dest.Host -notin @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { $_.IPAddress })) {
            return @{ Code=0; Text='nonlocal binding skipped' }
        }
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
# Keep these identity helpers identical in both standalone scripts.
# One account that cannot be looked up is reported and skipped. It never stops the run, and it never makes another account less protected.
function Add-Unresolved([string]$what) { if (@($script:unresolved) -notcontains $what) { $script:unresolved = @($script:unresolved | Where-Object { $_ }) + $what } }
function New-IdentityIndex($accounts,$authorities) {
    $index = @{}
    foreach ($a in $accounts) {
        $name = if ($isDC) { $a.SamAccountName } else { $a.Name }
        if (-not $name -or -not $a.SID.Value) { Add-Unresolved "account '$name' has no readable name or SID"; continue }
        $keys = @($name,$a.SID.Value)
        if ($a.UserPrincipalName) { $keys += $a.UserPrincipalName }
        foreach ($domain in $authorities) { $keys += "$domain\$name"; $keys += "$name@$domain" }
        foreach ($key in $keys) {
            if ($index[$key] -and $index[$key] -ne $name) {
                Add-Unresolved "'$key' fits both '$($index[$key])' and '$name'"
                $script:sharedNames = @($script:sharedNames | Where-Object { $_ }) + $index[$key] + $name
                continue
            }
            $index[$key] = $name
        }
    }
    return $index
}
function Add-Identity($map, [string]$principal, [string]$reason) {
    $key = $principal.Trim()
    if (-not $key -or $key -match '^(NT AUTHORITY|NT SERVICE|IIS APPPOOL|BUILTIN)\\' -or
        $key -in 'LocalSystem','SYSTEM','LOCAL SERVICE','NETWORK SERVICE','IUSR','S-1-5-18','S-1-5-19','S-1-5-20') { return }
    if ($identityIndex[$key]) { $map[$identityIndex[$key]] = $reason; return }
    if ($key -match '^S-1-5-21-') { Add-Unresolved "$reason uses $key, an account that no longer exists here"; return }
    if ($key -match '@|\\') {
        # An unknown domain or alias. A same-named account here may be the one that is meant, so protect it as well.
        Add-Unresolved "$reason uses '$key', which could not be looked up"
        $short = if ($key -match '\\') { ($key -split '\\')[-1] } else { ($key -split '@')[0] }
        if ($identityIndex[$short]) { $map[$identityIndex[$short]] = "$reason (possibly, as '$key')" }
        return
    }
    if ($key -match '^S-1-') { return }
    if ($key -notmatch '^[\p{L}\p{N}._$ -]+$') { Add-Unresolved "$reason uses '$key', which is not a normal account name"; return }
    $map[$key] = $reason
}
function Get-IisAccounts {
    $found = @{}
    $cfg = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (-not (Test-Path -LiteralPath $cfg -ErrorAction Stop)) {
        if (Get-Service -Name W3SVC,WAS -ErrorAction SilentlyContinue) { throw 'IIS identity configuration is missing.' }
        return $found
    }
    # Load as XML so multiline attributes, quoting, entities and multiple entries all work.
    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    $redirect = Join-Path (Split-Path $cfg) 'redirection.config'
    if (Test-Path -LiteralPath $redirect -ErrorAction Stop) {
        $doc.Load($redirect)
        if ($doc.SelectSingleNode('//configurationRedirection').enabled -in 'true','1') { throw 'Review IIS shared configuration manually.' }
    }
    $doc.Load($cfg)
    if ($doc.SelectNodes('//*[@configSource]').Count) { throw 'Review external IIS configuration manually.' }
    foreach ($a in $doc.SelectNodes('//@userName | //@username')) {
        $location = $a.OwnerElement.SelectSingleNode('ancestor::location[@path]')
        $reason = if ($location) { "the web site $($location.GetAttribute('path'))" } else { 'IIS' }
        Add-Identity $found $a.Value $reason
    }
    return $found
}
function Get-UsedAccounts {
    # unreadable = a source that could not be read. The accounts found in the other sources are still protected.
    # taskOwners = accounts whose tasks have no saved password. A new password does not break those, so they are only mentioned.
    $used = @{}; $script:unresolved = @(); $script:sharedNames = @(); $script:unreadable = @(); $script:taskOwners = @{}
    if ($isDC) {
        $dom = Get-ADDomain -ErrorAction Stop
        $authorities = @('.',$env:COMPUTERNAME,$dom.NetBIOSName,$dom.DNSRoot)
        $accounts = @(Get-ADUser -Filter * -Properties UserPrincipalName,ServicePrincipalName,PasswordLastSet,PasswordExpired,PasswordNeverExpires -ErrorAction Stop)
        foreach ($a in $accounts) { if ($a.ServicePrincipalName) { $used[$a.SamAccountName] = 'an AD service principal' } }
    } else {
        $authorities = @('.',$env:COMPUTERNAME)
        $accounts = @(Get-LocalUser -ErrorAction Stop)
    }
    if (-not $accounts.Count) { throw 'Account inventory unavailable.' }
    $identityIndex = New-IdentityIndex $accounts $authorities
    $script:inventory = $accounts
    foreach ($n in $script:sharedNames) { $used[$n] = 'a name that fits two accounts' }
    foreach ($a in $accounts) {
        $name = if ($isDC) { $a.SamAccountName } else { $a.Name }
        if ($name -match $engineUserRx -or $name -match '^(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET|MSOL_.*|HealthMailbox.*|SM_[0-9a-f]+|SQLServer.*User.*)$' -or ($isDC -and $name.EndsWith('$'))) { $used[$name] = 'an application or managed identity' }
        if ($a.SID.Value -eq $meSid) { $used[$name] = 'you' }
    }
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        if (-not $services.Count) { throw 'the list is empty' }
        foreach ($sv in $services) { Add-Identity $used $sv.StartName "the service $($sv.Name)" }
    } catch { $script:unreadable += "services ($($_.Exception.Message))" }
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        if (-not $tasks.Count) { throw 'the list is empty' }
        foreach ($task in $tasks) {
            $saved = "$($task.Principal.LogonType)" -in 'Password','InteractiveOrPassword','InteractiveTokenOrPassword','1','6'
            if (-not $task.Principal -or ($saved -and -not $task.Principal.UserId)) { Add-Unresolved "the account of scheduled task $($task.TaskName) cannot be read"; continue }
            if ($saved) { Add-Identity $used $task.Principal.UserId "scheduled task $($task.TaskName)" }
            elseif ($task.Principal.UserId -and $identityIndex[[string]$task.Principal.UserId]) { $script:taskOwners[$identityIndex[[string]$task.Principal.UserId]] = "$($task.TaskPath)$($task.TaskName)" }
        }
    } catch { $script:unreadable += "scheduled tasks ($($_.Exception.Message))" }
    try {
        $ii = Get-IisAccounts
        foreach ($n in $ii.Keys) { $used[$n] = $ii[$n] }
    } catch { $script:unreadable += "web sites ($($_.Exception.Message))" }
    $wk = $null
    try { $wk = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop }
    catch { $script:unreadable += "the sign-in settings ($($_.Exception.Message))" }
    if (-not $wk) { if ($identityIndex[$meSid]) { $used[$identityIndex[$meSid]] = 'you' }; return $used }
    $defaultName = $wk.GetValue('DefaultUserName','')
    $defaultDomain = $wk.GetValue('DefaultDomainName','')
    if ($defaultName -and $defaultDomain -and $defaultName -notmatch '@|\\') { $defaultName = "$defaultDomain\$defaultName" }
    if ($defaultName -and $defaultDomain -and $defaultName -match '\\' -and -not $identityIndex[$defaultName]) {
        # Winlogon often caches a domain user on a member server. Never modify
        # that user's same-named local account, even if domain resolution fails.
        $short = ($defaultName -split '\\')[-1]
        if ($identityIndex[$short]) { $used[$identityIndex[$short]] = 'possible cached sign-in' }
        $defaultName = ''
    }
    # Only a sign-in reason: it never hides a service, task or web site that has the password of the same account saved.
    $main = @{}; Add-Identity $main $defaultName 'the main user'
    foreach ($n in $main.Keys) { if (-not $used.ContainsKey($n)) { $used[$n] = $main[$n] } }
    if ($identityIndex[$meSid]) { $used[$identityIndex[$meSid]] = 'you' }
    return $used
}
# Get-LocalUser does not say whether "password never expires" is set (it only shows an empty expiry date). Windows' own account list does.
function Add-NeverExpires($accounts) {
    $flag = @{}; foreach ($w in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE' -ErrorAction SilentlyContinue) { $flag["$($w.SID)"] = $w }
    foreach ($a in $accounts) { $w = $flag["$($a.SID.Value)"]; $a | Add-Member -NotePropertyName PasswordNeverExpires -NotePropertyValue ([bool]($w -and -not $w.PasswordExpires)) -Force }
}
# Accounts whose password would be too old as soon as a maximum age of $days applies.
function Get-AgeRisks($accounts, $protected, [int]$days) {
    foreach ($a in $accounts) {
        $n = if ($isDC) { $a.SamAccountName } else { $a.Name }
        if (-not $a.Enabled) { continue }
        $why = if ($protected.ContainsKey($n)) { $protected[$n] } else { '' }
        if ($why) {
            $expired = Test-PasswordExpired $n
            if ($null -eq $expired) { "$n ($why): could not check whether the password has expired"; continue }
            if ($expired) { continue }   # it cannot sign in now either, so a maximum age changes nothing for it
        }
        # Harden never clears "password never expires" on these, so an age does not reach them
        if ($a.PasswordNeverExpires -and ($why -or $SkipUserFlags -or "$($a.SID.Value)" -match '-500$')) { continue }
        if (-not $a.PasswordLastSet -or $a.PasswordLastSet -le (Get-Date).AddDays(1 - $days)) {
            "$n$(if ($why) { " ($why)" }): password from $(if ($a.PasswordLastSet) { '{0:yyyy-MM-dd}' -f $a.PasswordLastSet } else { 'an unknown date' })"
        }
    }
}
# Only a NEW or shorter maximum age makes old passwords expire. $old is the age in force now (0 or -1 = none).
function Test-AgeHold([int]$old, [int]$new, $risks, [bool]$reviewed) {
    return (@($risks).Count -gt 0 -and -not $reviewed -and ($old -le 0 -or $old -gt $new))
}
# A group policy that already contains an age which is not in force yet: a refresh would bring it in.
function Test-RefreshBringsAge([int]$old, $policyLines) {
    foreach ($l in $policyLines) { if ($l -match '^\s*MaximumPasswordAge\s*=\s*(-?\d{1,9})\s*$') { $v = [int]$Matches[1]; return ($v -gt 0 -and ($old -le 0 -or $v -lt $old)) } }
    return $false
}
function Get-PolicyNumber($lines, [string]$name) {
    foreach ($l in $lines) { if ($l -match "^\s*$name\s*=\s*(-?\d{1,9})\s*$") { return [int]$Matches[1] } }
    return 0
}
# Existing values are kept only inside a sensible range. Planted ones (lockout after 1 try, locked until an admin
# unlocks, a maximum age of 1 day) lock real users out, so the normal value replaces them. What the README asks for wins.
function Get-PolicyTargets($lines, $asked = @{}) {
    $t = @{ MinimumPasswordAge=1; MinimumPasswordLength=14; MaximumPasswordAge=60; PasswordHistorySize=24
            LockoutBadCount=10; LockoutDuration=30; ResetLockoutCount=30 }
    $range = @{ MinimumPasswordAge=@(1,7); MinimumPasswordLength=@(14,20); MaximumPasswordAge=@(30,90); PasswordHistorySize=@(24,24)
                LockoutBadCount=@(5,10); LockoutDuration=@(15,60); ResetLockoutCount=@(15,60) }
    foreach ($l in $lines) {
        if ($l -notmatch '^\s*(\w+)\s*=\s*(-?\d{1,9})\s*$') { continue }
        $k = $Matches[1]; $v = [int]$Matches[2]
        if ($range.ContainsKey($k) -and $v -ge $range[$k][0] -and $v -le $range[$k][1]) { $t[$k] = $v }
    }
    foreach ($k in $asked.Keys) { $t[$k] = $asked[$k] }
    # Windows refuses a lockout shorter than its reset time, and a minimum age that is not below the maximum age
    if ($t.LockoutDuration -ne -1 -and $t.LockoutDuration -lt $t.ResetLockoutCount) {
        if ($asked.ContainsKey('LockoutDuration')) { $t.ResetLockoutCount = $t.LockoutDuration } else { $t.LockoutDuration = $t.ResetLockoutCount }
    }
    if ($t.MinimumPasswordAge -ge $t.MaximumPasswordAge) {
        if ($asked.ContainsKey('MinimumPasswordAge') -and -not $asked.ContainsKey('MaximumPasswordAge') -and $t.MinimumPasswordAge -lt 998) { $t.MaximumPasswordAge = [Math]::Min(999, $t.MinimumPasswordAge + 30) }
        else { $t.MinimumPasswordAge = [Math]::Min(1, $t.MaximumPasswordAge - 1) }
    }
    return $t
}
function Get-RecoveryPolicy($lines, $template) {
    $rights = @($template -split '\r?\n' | Where-Object { $_ -match '^Se\w+\s*=' } | ForEach-Object { ($_ -split '=')[0].Trim() })
    $absent = @($rights | Where-Object { -not ($lines -match "^\s*$_\s*=") })
    if (-not ($lines -match '^\s*\[Privilege Rights\]')) { $lines += '[Privilege Rights]' }
    foreach ($line in $lines) {
        $line
        if ($line -match '^\s*\[Privilege Rights\]') { foreach ($right in $absent) { "$right =" } }
    }
}
function Assert-Backup($path, $code) {
    if ($code -ne 0 -or (Get-Item -LiteralPath $path -ErrorAction Stop).Length -le 0) {
        throw "Required backup failed: $path."
    }
}
# Read the effective policy, not just the local persistent store. We cannot infer
# which listeners the README requires, so an uncertain listener needs review.
function Get-InboundRules {
    foreach ($rule in Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction Stop) {
        $port = $rule | Get-NetFirewallPortFilter -ErrorAction Stop
        $app = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
        $svc = $rule | Get-NetFirewallServiceFilter -ErrorAction Stop
        $addr = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop
        $iface = $rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop
        $type = $rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop
        $sec = $rule | Get-NetFirewallSecurityFilter -ErrorAction Stop
        $scope = @($port.RemotePort,$addr.LocalAddress,$addr.RemoteAddress,$iface.InterfaceAlias,$type.InterfaceType,
                   $app.Package,$sec.LocalUser,$sec.RemoteUser,$sec.RemoteMachine)
        $scoped = @($scope | Where-Object { "$_" -ne 'Any' }).Count -gt 0 -or
            "$($sec.Authentication)" -ne 'NotRequired' -or "$($sec.Encryption)" -ne 'NotRequired' -or
            "$($rule.EnforcementStatus)" -notin 'Full','NotApplicable' -or "$($rule.PrimaryStatus)" -ne 'OK' -or
            "$($port.DynamicTarget)" -notin 'Any','None'
        [pscustomobject]@{ Name=$rule.DisplayName; Profiles=("$($rule.Profile)" -split ',\s*'); Protocol="$($port.Protocol)"
            Ports=@($port.LocalPort); Program=[Environment]::ExpandEnvironmentVariables([string]$app.Program)
            Service=[string]$svc.Service; Action=[string]$rule.Action; Restricted=$scoped; Source=[string]$rule.PolicyStoreSourceType }
    }
}
function Get-InboundListeners {
    $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
    $tcp = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { "$($_.State)" -eq 'Listen' })
    $udp = @(Get-NetUDPEndpoint -ErrorAction Stop)
    foreach ($proto in 'TCP','UDP') {
        $entries = if ($proto -eq 'TCP') { $tcp } else { $udp }
        foreach ($ep in $entries) {
            if ([Net.IPAddress]::IsLoopback([ipaddress]$ep.LocalAddress)) { continue }
            $owner = $ep.OwningProcess
            $path = 'System'
            if ($owner -ne 4) {
                $proc = Get-Process -Id $owner -ErrorAction SilentlyContinue; $path = $proc.Path
                # Windows hides the path of its own protected processes, even from administrators
                if (-not $path -and $proc.ProcessName -in 'lsass','services','wininit') { $path = "$env:windir\System32\$($proc.ProcessName).exe" }
            }
            $names = @($services | Where-Object { $_.ProcessId -eq $owner -and $owner -gt 0 } | ForEach-Object { $_.Name })
            [pscustomobject]@{ Protocol=$proto; Port=$ep.LocalPort; Address=$ep.LocalAddress; ProcessId=$owner; Program=$path; Services=$names }
        }
    }
}
function Get-Coverage($listener, $profile, $rules) {
    $allowed = $false; $reason = 'no matching effective allow'
    $number = if ($listener.Protocol -eq 'TCP') { '6' } else { '17' }
    foreach ($r in $rules) {
        if ($r.Profiles -notcontains 'Any' -and $r.Profiles -notcontains $profile.Name) { continue }
        if ($r.Protocol -notin 'Any','256',$number,$listener.Protocol) { continue }
        $match = $false; $unknown = -not $r.Ports.Count
        foreach ($p in $r.Ports) {
            if ($p -eq 'Any' -or "$p" -eq "$($listener.Port)") { $match = $true }
            elseif ($p -match '^(\d+)-(\d+)$') {
                if ($listener.Port -ge [int]$Matches[1] -and $listener.Port -le [int]$Matches[2]) { $match = $true }
            } elseif ("$p" -notmatch '^\d+$') { $unknown = $true }
        }
        if (-not $match -and -not $unknown) { continue }
        if ($r.Program -and $r.Program -ne 'Any' -and $listener.Program -and $r.Program -ne $listener.Program) { continue }
        if ($r.Service -and $r.Service -ne 'Any' -and $listener.Services.Count -and $listener.Services -notcontains $r.Service) { continue }
        if ($r.Action -ne 'Allow') { return "possible block/override: $($r.Name)" }
        if ("$($profile.AllowInboundRules)" -ne 'True' -or ($r.Source -ne 'GroupPolicy' -and "$($profile.AllowLocalFirewallRules)" -ne 'True')) {
            $reason = "the profile ignores this rule: $($r.Name)"
        } elseif (-not $match -or $r.Restricted -or -not $r.Program -or -not $r.Service -or
            ($r.Program -ne 'Any' -and -not $listener.Program) -or
            ($r.Service -ne 'Any' -and $listener.Services.Count -ne 1)) {
            $reason = "scope or owner uncertain: $($r.Name)"
        } else { $allowed = $true }
    }
    if (-not $allowed) { return $reason }
    return ''
}
function Get-EffectiveProfiles {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if ($profiles.Count -ne 3 -or @('Domain','Private','Public' | Where-Object { $profiles.Name -notcontains $_ }).Count) {
        throw 'incomplete effective profile inventory'
    }
    return $profiles
}
# Ports that Windows opens by itself on every server (RPC, name lookup, file sharing with nothing shared). No README service
# depends on them without a rule, so they must not keep the firewall off. A program of its own, a web site (http.sys), Remote
# Desktop, DNS and file sharing with a real share do count.
function Test-WindowsOwnPort($listener, [string]$issue, [bool]$sharing) {
    $program = [string]$listener.Program
    if ($program -ne 'System' -and $program -notmatch ('^(?i)' + [regex]::Escape("$env:windir\System32\") + '(svchost|lsass|services|wininit|spoolsv|msdtc)\.exe$')) { return $false }
    if ($issue -like 'scope*') { return $true }   # it has an allow rule of its own, only limited to certain networks
    if ($listener.Services -contains 'TermService') { return $false }
    $port = [int]$listener.Port
    if ($listener.Protocol -eq 'UDP') { return ($port -notin 53,67,69,88,389,464,1812,1813,3389,3391) }
    if ($port -in 139,445) { return (-not $sharing) }
    return ($port -in 135,47001 -or ($port -ge 49152 -and $program -ne 'System'))
}
function Get-ActiveProfiles {   # the profiles that are, or can become, the one in use
    $all = 'Domain','Private','Public'
    try {
        $now = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { if ("$($_.NetworkCategory)" -like 'Domain*') { 'Domain' } else { "$($_.NetworkCategory)" } })
        if ((Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain) { $now += 'Domain' }
        $now = @($now | Where-Object { $_ -in $all } | Select-Object -Unique)
        if ($now.Count) { return $now }
    } catch { }
    return $all
}
# Which profiles would cut a listening program off when they are turned on? They end up in $script:riskProfiles.
function Test-FirewallPlan {
    Step 'Firewall preflight: enabling profiles and blocking unmatched inbound traffic'
    $script:riskProfiles = @(); $script:planProblem = ''
    try {
        $profiles = Get-EffectiveProfiles
        $inactive = @(Get-Service -Name MpsSvc,BFE -ErrorAction Stop | Where-Object { "$($_.Status)" -ne 'Running' }).Count -gt 0
        $changing = @($profiles | Where-Object { $inactive -or "$($_.Enabled)" -ne 'True' -or "$($_.DefaultInboundAction)" -ne 'Block' })
        if (-not $changing.Count) { Say '  Effective inbound protection already enabled and blocking on all profiles.'; return $true }
        $active = @(Get-ActiveProfiles)
        $listeners = @(Get-InboundListeners)
        if (-not $listeners.Count) { Say '  No non-loopback TCP/UDP listeners found.'; return $true }
        $rules = @()
        try { $rules = @(Get-InboundRules) } catch { Say "  [?] Effective rules unavailable: $($_.Exception.Message)" 'Yellow' }
        $sharing = $true
        try { $sharing = $isDC -or @(Get-SmbShare -Special $false -ErrorAction Stop).Count -gt 0 } catch { }
        $own = 0
        foreach ($l in $listeners) {
            foreach ($p in @($changing | Where-Object { $active -contains $_.Name })) {
                $issue = Get-Coverage $l $p $rules
                $label = "$($p.Name) $($l.Protocol) $($l.Address) port $($l.Port) PID $($l.ProcessId) program '$($l.Program)' services '$($l.Services -join ',')'"
                if (-not $issue) { Say "  Effective allow found: $label (connectivity untested)" }
                elseif (Test-WindowsOwnPort $l $issue $sharing) { $own++ }
                else { Say "  [?] $label - $issue" 'Yellow'; $script:riskProfiles += $p.Name }
            }
        }
        if ($own) { Say "  $own port(s) that Windows opens by itself have no open rule. That is normal and does not hold anything back." 'DarkGray' }
        $script:riskProfiles = @($script:riskProfiles | Select-Object -Unique)
        return ($script:riskProfiles.Count -eq 0)
    } catch {
        Say "  [?] Incomplete firewall preflight: $($_.Exception.Message)" 'Yellow'
        $script:riskProfiles = @('Domain','Private','Public'); $script:planProblem = $_.Exception.Message
        return $false
    }
}
function Confirm-InboundProtection($skip = @()) {
    foreach ($p in Get-EffectiveProfiles | Where-Object { $skip -notcontains $_.Name }) {
        if ("$($p.Enabled)" -ne 'True' -or "$($p.DefaultInboundAction)" -ne 'Block') { throw "$($p.Name): effective Enabled=$($p.Enabled), Inbound=$($p.DefaultInboundAction)" }
    }
}
function Get-FirewallDecision([bool]$safe, [bool]$reviewed, [bool]$preview) {
    if ($safe) { return 'Proceed' }
    $names = $script:riskProfiles -join ', '
    if ($script:planProblem) {
        if ($preview) { Say '  PREVIEW: the firewall rules cannot be read now. Apply repairs and starts the firewall service first, then checks again.' 'Yellow'; return 'Preview' }
        if (-not $reviewed) { Hold "turning on the firewall for the $names profile" "The rules could not be checked ($script:planProblem)$(if ($script:fwReboot) { '. The firewall service was repaired: reboot, then run this again' } else { '. Look at the firewall in wf.msc, or add -ReviewedFirewallRisk' })."; return 'Defer' }
    }
    if ($preview) { Say "  PREVIEW: the $names profile would stay as it is, because the programs marked [?] above would be cut off. Everything else would still run." 'Yellow'; return 'Preview' }
    if ($reviewed) { Say '  WARNING: -ReviewedFirewallRisk is set, so the firewall goes on although the programs marked [?] above have no clear allow rule.' 'Yellow'; return 'Reviewed' }
    Hold "turning on the firewall for the $names profile" 'The programs marked [?] above have no clear allow rule and would be cut off. For each one the README needs, add an allow rule in wf.msc; stop the others. Then run this again, or add -ReviewedFirewallRisk. No rule was opened for you.'
    return 'Defer'
}
function Test-PasswordExpired([string]$n) {   # $null = no such account
    try {
        if ($isDC) { return (Get-ADUser -Identity $n -Properties PasswordExpired -ErrorAction Stop).PasswordExpired }
        $lu = Get-LocalUser -Name $n -ErrorAction Stop; if (-not $lu) { return $null }
        $expired = ([ADSI]"WinNT://$env:COMPUTERNAME/$n,user").PasswordExpired.Value
        if ($null -eq $expired) { return $null }
        return ([int]$expired -ne 0)
    } catch { return $null }
}
function Set-NeverExpires([string]$n, [bool]$value) {
    if ($isDC) { Set-ADUser -Identity $n -PasswordNeverExpires $value -ErrorAction Stop } else { Set-LocalUser -Name $n -PasswordNeverExpires $value -ErrorAction Stop }
}
function Test-NeverExpires([string]$n) {   # $null = could not be read. An account that is gone counts as no.
    try {
        if ($isDC) { return [bool](Get-ADUser -Filter "SamAccountName -eq '$($n -replace "'", "''")'" -Properties PasswordNeverExpires -ErrorAction Stop).PasswordNeverExpires }
        $all = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE' -ErrorAction Stop); if (-not $all.Count) { return $null }
        $sid = "$((Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -eq $n }).SID.Value)"
        return [bool]($all | Where-Object { "$($_.SID)" -eq $sid -and -not $_.PasswordExpires })
    } catch { return $null }
}
function Test-NewPasswordDate([string]$n) {
    $a = if ($isDC) { Get-ADUser -Identity $n -Properties PasswordLastSet -ErrorAction Stop } else { Get-LocalUser -Name $n -ErrorAction Stop }
    return [bool]($a.PasswordLastSet -and $a.PasswordLastSet -gt (Get-Date).AddDays(-1))
}
# "Must change" = no does nothing by itself. It has to be yes for a moment, and taking that back sets the date to today.
# Call this only while "never expires" is on, so the account can sign in all the time.
function Restart-PasswordAge([string]$n) {
    if ($isDC) { Set-ADUser -Identity $n -Replace @{ pwdLastSet = 0 } -ErrorAction Stop; Set-ADUser -Identity $n -Replace @{ pwdLastSet = -1 } -ErrorAction Stop; return }
    $null = Invoke-Native { net user "$n" /logonpasswordchg:yes }
    foreach ($try in 1..2) { if ((Invoke-Native { net user "$n" /logonpasswordchg:no }) -eq 0) { break } }
}
# Remembers whose "never expires" this script turned on itself, so that the next run turns it off if this one stops in between
function Get-Unfinished { $k = 'HKLM:\SOFTWARE\CP-Harden\PasswordDays'; if (Test-Path -LiteralPath $k) { @((Get-Item -LiteralPath $k).GetValueNames()) } }
function Set-Unfinished([string]$n, [bool]$on) {
    $k = 'HKLM:\SOFTWARE\CP-Harden\PasswordDays'
    try {
        if ($on) {
            if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath $k -Name $n -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        } elseif (@(Get-Unfinished) -contains $n) { Remove-ItemProperty -LiteralPath $k -Name $n -Force -ErrorAction Stop }
    } catch { Say "  [?] ${n}: could not note that its password days are being changed. If this run stops now, check its 'password never expires' by hand." 'Yellow' }
}
# The password may expire again, but not today. "Never expires" goes off last, when the new date was read back, so the account can sign in
# also if the run stops anywhere in between. Without a new date it stays on: that costs less than a dead web site or a locked door.
function Clear-NeverExpires([string]$n) {
    $ErrorActionPreference = 'Stop'
    $script:daysTried = @($script:daysTried) + $n
    $label = "$n ($($usedAccounts[$n])): the password was older than the new $($targets.MaximumPasswordAge)-day limit"
    try {
        Set-Unfinished $n $true
        Set-NeverExpires $n $true
        if (-not (Test-NewPasswordDate $n)) {
            Restart-PasswordAge $n
            if (-not (Test-NewPasswordDate $n)) { throw 'Windows did not start its days again' }
        }
        Set-NeverExpires $n $false
        if ((Test-PasswordExpired $n) -ne $false) { throw 'it would count as expired' }
        Set-Unfinished $n $false
        Say "  ${label}, so its $($targets.MaximumPasswordAge) days start today and it can still sign in" 'Green'
    } catch {
        $why = $_.Exception.Message
        try { Set-NeverExpires $n $true } catch { $why += "; 'password never expires' could not be turned on: $($_.Exception.Message)" }
        if (Test-PasswordExpired $n) { Say "  FAILED: $label and counts as expired ($why). Give it a new password, also where it is saved." 'Red' }
        elseif (-not ($on = Test-NeverExpires $n)) { Say "  FAILED: $label ($why). $(if ($null -eq $on) { "It could not be read whether 'password never expires' is on now" } else { "'Password never expires' is off" }), so it may not be able to sign in soon. Give it a new password, also where it is saved." 'Red' }
        else { Say "  FAILED: $label. It can still sign in, but only because 'password never expires' is on now ($why). Give it a new password, also where it is saved, and turn that off." 'Red' }
    }
}
# Notes from an earlier run that this run did not work on. Without -ReviewedPasswordAge "never expires" stays on, and that must be said.
# If it is off, the earlier run only had no time to remove its note.
function Show-Unfinished {
    foreach ($n in @(Get-Unfinished | Where-Object { $script:daysTried -notcontains $_ })) {
        $on = Test-NeverExpires $n
        if ($on -eq $false) { if (-not $DryRun) { Set-Unfinished $n $false }; continue }
        Say "  [?] ${n}$(if ($usedAccounts[$n]) { " ($($usedAccounts[$n]))" }): an earlier run did not finish with its password. $(if ($on) { "'Password never expires' is still on" } else { "It could not be read whether 'password never expires' is on" }). To finish, run Harden.ps1 with -ReviewedPasswordAge, or turn it off yourself." 'Yellow'
    }
}
function Test-OldPassword($account) { return -not $account.PasswordLastSet -or $account.PasswordLastSet -le (Get-Date).AddDays(1 - $targets.MaximumPasswordAge) }
# Which accounts in use get their days started again, before the new maximum age is set
function Get-OldSignIns {
    $unfinished = @(Get-Unfinished)
    foreach ($a in @($script:inventory | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(501|502|503|504)$' })) {
        $n = if ($isDC) { $a.SamAccountName } else { $a.Name }; $use = $usedAccounts[$n]
        if (-not $use) { continue }
        if ($unfinished -contains $n -and $a.PasswordNeverExpires) { $n; continue }
        if (-not (Test-OldPassword $a)) { continue }
        if ($a.PasswordNeverExpires) {
            # For a service, a task or a web site this stays on. You and the main user get an expiry date.
            if ($SkipUserFlags -or $use -notin 'you','the main user' -or (-not $isDC -and $a.SID.Value -match '-500$')) { continue }
        } elseif ($expiredBefore -contains $n) { continue }
        $n
    }
}
function Get-Raw([string]$key, [string]$name) { $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue; if ($k) { return $k.GetValue($name, $null, 'DoNotExpandEnvironmentNames') } }
# Defender is only half on: may a restart still help? Notes when that was first seen. Once Windows has started after that, the answer is no.
function Test-DefenderWaits {
    $k = 'HKLM:\SOFTWARE\CP-Harden'
    try {
        $seen = Get-Raw $k 'DefenderWaits'
        if ($seen) { return ([datetime]::Parse($seen, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind') -ge $osInfo.LastBootUpTime) }
        if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $k -Name DefenderWaits -Value ((Get-Date).ToString('o')) -PropertyType String -Force -ErrorAction Stop | Out-Null
    } catch { Say "  [?] It could not be noted that Defender waits for a restart ($($_.Exception.Message))." 'Yellow' }
    return $true
}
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
    } finally {
        # The task must never stay behind. Windows answers ObjectNotFound when there is none (any more).
        foreach ($try in 1..5) {
            try { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop; $left = '' } catch { $left = $_.Exception.Message; if ("$($_.CategoryInfo.Category)" -eq 'ObjectNotFound') { $left = '' } }
            if (-not $left -and @(Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue).Count) { $left = 'it is still listed' }
            if (-not $left) { break }; Start-Sleep 1
        }
        if ($left) { Say "  FAILED: the helper task $tn could not be removed ($left). It does not start by itself. Delete it in taskschd.msc." 'Red' }
    }
}
$readRx = '\(A;[^;]*;(KR|KA|GR|GA|0x[0-9a-f]+);;;(AU|LS|WD|BU)\)'
function Get-ServiceKeyNames { try { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services'); $k.GetSubKeyNames(); $k.Close() } catch { } }     # also lists a key that nobody may read
# The firewall service itself: damaged settings, planted dependencies or sign-in, disabled or stopped. This runs before the
# preflight and never needs a firewall export, because a service that cannot run cannot be exported.
$script:fwReboot = $false
function Repair-FirewallService {
    Step 'Windows Firewall service'
    # Planted trick (The New York Times): every setting of the firewall service overwritten with nonsense, so Windows says
    # "the specified service does not exist". Put all of them back as a clean Server 2022 has them, then reboot.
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
    # Planted trick (The New York Times): the firewall service's registry key closed to administrators and to the service itself, which then stops
    # with "Access is denied". On a clean Windows these keys take their permissions from the Services key above them.
    $svcNames = @(Get-ServiceKeyNames)
    foreach ($fk in 'MpsSvc', 'BFE', 'mpsdrv') {
        $sub = "SYSTEM\CurrentControlSet\Services\$fk"
        if ($svcNames -notcontains $fk) { continue }
        if ((Get-KeySddl $sub) -match $readRx) { continue }
        Run "the registry key of the firewall's service $fk was closed: permissions put back as in a clean Windows - REBOOT, then the firewall can start" {
            # Only SYSTEM can read the old permissions. It saves them first; undo-registry.ps1 puts them back.
            $was = "$backup\key-$fk-before.txt"
            Invoke-AsSystem "`$ErrorActionPreference = 'Stop'; `$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('$sub', 'ReadWriteSubTree', 'ReadPermissions, ChangePermissions'); [IO.File]::WriteAllText('$($was -replace "'", "''")', ('$sub' + [Environment]::NewLine + `$k.GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'))); `$a = New-Object Security.AccessControl.RegistrySecurity; `$a.SetAccessRuleProtection(`$false, `$false); `$k.SetAccessControl(`$a); `$k.Close()"
            if ((Get-KeySddl $sub) -notmatch $readRx) { throw "$(if (-not (Test-Path -LiteralPath $was)) { 'the old permissions could not be saved, so they were not changed' } else { 'the permissions did not change' }). In regedit: right-click the key $fk > Permissions > Advanced > Enable inheritance" }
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
            $script:fwReboot = $true
            Run "firewall service MpsSvc was damaged ($($bad -join ', ')): all its settings put back as in a clean Server 2022 - REBOOT, then run Harden.ps1 again" {
                # Old values first. Without them nothing is changed.
                $k0 = Read-Key $mpsRoot; foreach ($v in $mpsStock.Keys) { Save-Old $k0 $mpsRoot $v }
                Save-Old (Read-Key "$mpsRoot\Parameters") "$mpsRoot\Parameters" 'ServiceDll'
                if (-not (Test-Path "$backup\mpssvc-before.reg")) { $null = Invoke-Native { reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc' "$backup\mpssvc-before.reg" /y } }   # a second copy, whole key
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
        $script:fwReboot = $true
        $keep = @($dep | Where-Object { $_ -in 'mpsdrv', 'bfe', 'nsi' }); foreach ($need in 'mpsdrv', 'bfe') { if ($keep -notcontains $need) { $keep += $need } }
        Run "MpsSvc dependencies: removed $($extra -join ', ') (planted), kept $($keep -join ', ') - REBOOT, then the firewall can start" {
            Save-Old (Read-Key $mpsKey) $mpsKey 'DependOnService'
            Set-ItemProperty -LiteralPath $mpsKey -Name DependOnService -Value ([string[]]$keep) -Type MultiString -ErrorAction Stop
        }
    }
    # Planted trick (King Arthur's Castle): MpsSvc set to log on as another account. It shares a svchost process with
    # LocalService services, so it fails with error 1079 and never starts. Same registry-only fix, then reboot.
    foreach ($pair in @(@('MpsSvc', 'NT Authority\LocalService'), @('BFE', 'NT AUTHORITY\LocalService'))) {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($pair[0])"
        $on = (Get-Item -LiteralPath $k -ErrorAction SilentlyContinue).GetValue('ObjectName', $null)
        if ($on -and ($on -replace '^(?i)NT AUTHORITY\\', '') -ne ($pair[1] -replace '^(?i)NT AUTHORITY\\', '')) {
            $acct = $pair[1]; $script:fwReboot = $true
            Run "$($pair[0]) logs on as '$on' (planted); set back to $acct - REBOOT, then it can start" { Save-Old (Read-Key $k) $k 'ObjectName'; Set-ItemProperty -LiteralPath $k -Name ObjectName -Value $acct -ErrorAction Stop }
        }
    }
    if ($script:fwReboot -and (Get-Service MpsSvc -ErrorAction SilentlyContinue).Status -eq 'Running') {
        $script:fwReboot = $false   # only the stored settings were damaged; the running service can still be set up now
        Say '  The firewall service is still running. The repaired settings count from the next start.' 'DarkGray'
    }
    $down = @('BFE','MpsSvc' | Where-Object { $s = Get-Service $_ -ErrorAction SilentlyContinue; $s -and ($s.StartType -ne 'Automatic' -or $s.Status -ne 'Running') })
    if (-not $down.Count) { Say '  running, starts automatically' 'DarkGray'; return }
    if ($script:fwReboot) { Say '  The repaired service can only start after a REBOOT. Reboot, then run Harden.ps1 again to finish the firewall.' 'Yellow'; return }
    # Start it with the profiles off. Nothing is cut off that way, and the preflight can then read the real rules.
    # The profiles are turned on further down, once the preflight has passed.
    $keys = 'DomainProfile','StandardProfile','PublicProfile' | ForEach-Object { "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$_" }
    $stopped = @($down | Where-Object { (Get-Service $_).Status -ne 'Running' }).Count -gt 0
    if ($stopped) {
        $n0 = $script:failures
        Run 'firewall profiles off while the service starts (turned on again below)' {
            foreach ($pk in $keys) { Write-Registry (Read-Key $pk) @{ Path = $pk; Name = 'EnableFirewall'; Value = 0; Type = 'DWord'; Remove = $false } }
        }
        if ($script:failures -gt $n0 -and -not $ReviewedFirewallRisk) { Hold 'starting the firewall service' 'Its profiles could not be set to off first, so starting it could cut off a program before the check. Use -ReviewedFirewallRisk to start it anyway.'; return }
    }
    foreach ($fs in $down) {
        $svc = Get-Service $fs
        Run "$fs -> Automatic and started (the firewall needs it; was $($svc.StartType)/$($svc.Status))" {
            $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$fs"
            Save-Old (Read-Key $sk) $sk 'Start'
            try { Set-Service $fs -StartupType Automatic -ErrorAction Stop }
            catch { Set-ItemProperty -LiteralPath $sk -Name Start -Value 2 -ErrorAction Stop }
            Start-Service $fs -ErrorAction Stop
        }
    }
    if ($stopped -and -not $DryRun -and (Get-Service MpsSvc).Status -ne 'Running') {
        # It did not start, so put the stored profile settings back: they must not stay off for the next start
        foreach ($pk in $keys) {
            $b = $script:before["$pk|EnableFirewall"]
            if ($b -and $b.Kind) { try { Write-Registry (Read-Key $pk) @{ Path = $pk; Name = 'EnableFirewall'; Value = $b.Value; Type = $b.Kind; Remove = $false } } catch { Say "  FAILED: $pk EnableFirewall is still 0 - $($_.Exception.Message)" 'Red' } }
        }
    }
}
# netsh needs the firewall service. When that is down, the same rules are still in the registry. Says how to restore what was saved.
function Save-Firewall {
    $wfw = "$backup\firewall-before.wfw"; $reg = "$backup\firewall-before.reg"
    $code = Invoke-Native { netsh advfirewall export $wfw }
    if ($code -eq 0 -and (Test-Path -LiteralPath $wfw)) { Say "  To undo firewall changes: netsh advfirewall import `"$wfw`"" 'DarkGray'; return $true }
    $code = Invoke-Native { reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy' $reg /y }
    if ($code -eq 0 -and (Test-Path -LiteralPath $reg)) { Say "  The firewall service cannot export its rules now, so they were saved from the registry. To undo: reg import `"$reg`"   then reboot" 'Yellow'; return $true }
    return $false
}
function Compare-WebAnswers($before, $after) {
    foreach ($w in $before.Keys) {
        $old = $before[$w]; $current = $after[$w]
        if (-not $current) { Say "  FAILED: web site $w missing after hardening" 'Red'; continue }
        if ($old.Code -ge 200 -and $old.Code -lt 400 -and ($current.Code -lt 200 -or $current.Code -ge 400)) {
            Say "  FAILED: $w returned $($old.Code) before and $($current.Code) after recycle. Check site identity and recover from snapshot if needed." 'Red'
        } elseif ($old.Code -lt 200 -or $old.Code -ge 400) {
            Say "  [?] $w baseline $($old.Code), now $($current.Code). Validate the expected response manually." 'Yellow'
        } else { Say "  web site $w returned $($old.Code) before, $($current.Code) now" 'DarkGray' }
    }
}
function Get-AllWebAnswers {
    $all = [ordered]@{}
    if ((Get-Service W3SVC -ErrorAction SilentlyContinue).Status -ne 'Running') { return $all }
    Import-Module WebAdministration -ErrorAction Stop
    foreach ($site in Get-ChildItem IIS:\Sites -ErrorAction Stop) { foreach ($ad in Get-SiteAddresses $site) { $all["$($site.Name) $($ad.Url) $($ad.HostName)".Trim()] = Get-WebAnswer $ad.Url $ad.HostName } }
    return $all
}

Say "CyberPatriot Harden.ps1  $(if ($DryRun) {'(DRY RUN - nothing will change)'})" 'Cyan'
Say "Role: $(switch ($productType) { 1 {'Workstation'} 2 {'Domain Controller'} 3 {'Server'} })   OS: $($osInfo.Caption) build $($osInfo.BuildNumber)   User: $meName"
if ($productType -ne 1 -and [int]$osInfo.BuildNumber -ne 20348) { Say '  Tuned for Server 2022 (build 20348); nearly every step also applies to Server 2016/2019/2025.' 'Yellow' }

# ------------------------------------------------------------------ 0. backup
Step 'Backup current settings'
if (-not $DryRun) {
    New-Item -ItemType Directory -Path $backup -ErrorAction Stop | Out-Null
    # Registry backups may contain sensitive data. Do not inherit Public Desktop access.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($id in @($meSid,'S-1-5-18','S-1-5-32-544')) {
        $sid = New-Object Security.Principal.SecurityIdentifier($id)
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
    }
    Set-Acl -LiteralPath $backup -AclObject $acl -ErrorAction Stop
    $script:logFile = Join-Path $backup 'harden-log.txt'
    $log | ForEach-Object { Add-Content -LiteralPath $script:logFile -Value $_ -Encoding UTF8 }
}
$script:started = $true   # from here on an unexpected error costs only its step

# ------------------------------------------------------------------ 0b. missing core tools (first, because the backups below need secedit, auditpol, reg and netsh)
# A "broken" image can delete Windows tools (My Little Pony deleted cmd.exe). sfc restores one file from Windows' own store.
function Restore-WindowsFile([string]$file) { & (Join-Path $env:SystemRoot 'System32\sfc.exe') "/scanfile=$file" | Out-Null }
$missingTools = @('System32\cmd.exe', 'System32\conhost.exe', 'regedit.exe', 'System32\taskmgr.exe', 'System32\mmc.exe', 'System32\sc.exe', 'System32\net.exe', 'System32\reg.exe', 'System32\secedit.exe', 'System32\auditpol.exe', 'System32\gpupdate.exe', 'System32\netsh.exe', 'System32\services.msc', 'System32\eventvwr.msc', 'System32\taskschd.msc' |
    ForEach-Object { Join-Path $env:SystemRoot $_ } | Where-Object { -not (Test-Path -LiteralPath $_) })
if ($missingTools.Count) {
    Step 'Restore missing Windows tools'
    $sfc = Join-Path $env:SystemRoot 'System32\sfc.exe'
    foreach ($f in $missingTools) {
        $f2 = $f
        if (Test-Path -LiteralPath $sfc) { Run "restore $f2 (sfc /scanfile)" { Restore-WindowsFile $f2; if (-not (Test-Path -LiteralPath $f2)) { throw 'sfc could not restore it; try DISM /Online /Cleanup-Image /RestoreHealth, then sfc again' } } }
        else { Say "  $f2 is missing and so is sfc.exe - run DISM /Online /Cleanup-Image /RestoreHealth" 'Yellow' }
    }
}

# Without a copy of the old settings only the step that would overwrite them is held back.
$policySaved = $auditSaved = $true
if (-not $DryRun) {
    try {
        if ((Invoke-Native { secedit /export /cfg "$backup\secpol-before.inf" /quiet }) -or -not (Test-Path -LiteralPath "$backup\secpol-before.inf")) { throw 'secedit could not export the settings.' }
    } catch {
        $policySaved = $false
        if ($isDC) { Say "  [?] The local security policy could not be saved ($($_.Exception.Message)). The domain policy files are copied before they are changed, so those steps go on." 'Yellow' }
        else { Hold 'the account policy and user rights (passwords, lockout)' "The old settings could not be saved: $($_.Exception.Message) If secedit.exe is missing: DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow. Or set them by hand in secpol.msc." }
    }
    try {
        $null = Invoke-Native { auditpol /backup /file:"$backup\auditpol-before.csv" }
        Assert-Backup "$backup\auditpol-before.csv" $LASTEXITCODE
    } catch { $auditSaved = $false; Hold 'the audit policy' "The old settings could not be saved: $($_.Exception.Message) Set it by hand in secpol.msc > Advanced Audit Policy Configuration." }
    # Back up only the values being written. Bulk exports of unrelated keys can
    # capture credentials and cannot undo additions.
    @'
# Puts back values changed via Set-Reg and Remove-RegValue in this run, and the permissions of a key it opened. Run it from an elevated PowerShell.
$xml = Join-Path $PSScriptRoot 'registry-before.xml'
$opened = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'key-*-before.txt')
if (-not (Test-Path -LiteralPath $xml) -and -not $opened.Count) { Write-Host '  This run changed no registry value'; exit }
$ErrorActionPreference = 'Stop'
$failed = 0
foreach ($e in $(if (Test-Path -LiteralPath $xml) { Import-Clixml -LiteralPath $xml })) {
    $root = if ($e.Path -like 'HKCU:*') { [Microsoft.Win32.Registry]::CurrentUser } else { [Microsoft.Win32.Registry]::LocalMachine }
    $sub  = $e.Path -replace '^HK\w+:\\', ''
    try {
        if ($e.Kind) {
            $v = $e.Value
            if ($e.Name -eq 'DefaultPassword' -and $v -is [Security.SecureString]) {
                $v = (New-Object Management.Automation.PSCredential('restore',$v)).GetNetworkCredential().Password
            }
            if ($e.Kind -eq 'MultiString') { $v = [string[]]@($v) }
            if ($e.Kind -eq 'Binary') { $v = [byte[]]@($v) }
            $k = $root.CreateSubKey($sub)
            $k.SetValue($e.Name, $v, [Microsoft.Win32.RegistryValueKind]$e.Kind)
        } else {
            $k = $root.OpenSubKey($sub, $true)
            if ($k) { $k.DeleteValue($e.Name, $false) }
        }
        Write-Host "  restored $($e.Path)\$($e.Name)" -ForegroundColor Green
    } catch { $failed++; Write-Host "  FAILED: $($e.Path)\$($e.Name)" -ForegroundColor Red }
    finally { if ($k) { $k.Close() }; $k = $null }
}
# Last, because nobody can write into a closed key
foreach ($f in $opened) {
    try {
        $sub, $sddl = [IO.File]::ReadAllLines($f.FullName)
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub, 'ReadWriteSubTree', 'ReadPermissions, ChangePermissions')
        $acl = New-Object Security.AccessControl.RegistrySecurity
        $acl.SetSecurityDescriptorSddlForm($sddl, 'Access')
        $k.SetAccessControl($acl)
        Write-Host "  restored the permissions of HKLM:\$sub" -ForegroundColor Green
    } catch { $failed++; Write-Host "  FAILED: the permissions in $($f.Name) - $($_.Exception.Message)" -ForegroundColor Red }
    finally { if ($k) { $k.Close() }; $k = $null }
}
if ($failed) { exit 1 }
'@ | Set-Content -LiteralPath "$backup\undo-registry.ps1" -Encoding ASCII -ErrorAction Stop
    Say "  Backups in $backup. Restore a snapshot for full recovery." 'Green'
    Say '  For local policy restore secpol-undo.inf with secedit /configure using a fresh database. For domain policy use the lab recovery plan.' 'DarkGray'
    Say '  To undo audit policy:    auditpol /restore /file:"<backup>\auditpol-before.csv"' 'DarkGray'
    Say '  To undo tracked registry values and key permissions: run undo-registry.ps1 from this backup as the same user. Snapshot required for a full rollback.' 'DarkGray'
} else { Say '  (skipped in dry run)' 'Yellow' }

# On a DC, GPOs and AD accounts belong to the whole domain. Without -AllowDomainChanges those steps are left out; this server is still hardened.
$domainOk = -not $isDC -or $DryRun -or $AllowDomainChanges
if (-not $domainOk) { Hold 'domain-wide changes (GPOs, AD accounts, AD settings)' 'Check the -DryRun output and take a snapshot of the DC, then add -AllowDomainChanges.' }

$firewallSaved = $DryRun -or (Save-Firewall)
Repair-FirewallService
$fwSafe = Test-FirewallPlan
if ((-not $fwSafe -or -not $firewallSaved) -and -not $ReviewedFirewallRisk -and
    (Confirm-Step "  Turn the firewall on anyway? $(if ($fwSafe) { 'Its old settings could not be saved.' } elseif ($script:planProblem) { "Its rules could not be checked ($script:planProblem)." } else { 'Other computers can then no longer reach the programs marked [?] above.' }) It is the usual choice on a practice image.")) { $ReviewedFirewallRisk = $true }
$fwDecision = Get-FirewallDecision $fwSafe $ReviewedFirewallRisk $DryRun
$deferFirewall = $fwDecision -eq 'Defer'
if (-not $firewallSaved -and -not $deferFirewall) {
    if ($ReviewedFirewallRisk) { Say '  WARNING: the old firewall settings could not be saved. Going on because of -ReviewedFirewallRisk.' 'Yellow' }
    else { $deferFirewall = $true; $script:riskProfiles = @('Domain','Private','Public'); Hold 'turning on the firewall profiles' 'The old firewall settings could not be saved. Take a snapshot, then add -ReviewedFirewallRisk.' }
}

$webBefore = @{}
if (-not $DryRun -and -not $KeepWeb) { try { $webBefore = Get-AllWebAnswers } catch { Say "  [?] Web sites could not be read, so they are not compared at the end: $($_.Exception.Message)" 'Yellow' } }   # compared again at the end: hardening must not take a web site down
$beforePolicy = @()
if (-not $DryRun) { if ($policySaved) { try { $beforePolicy = @(Get-Content -LiteralPath "$backup\secpol-before.inf" -ErrorAction Stop) } catch { Step-Error $_ 'the saved policy could not be read, so the normal values are used' } } }
else {
    # Read-only: the export goes to a temporary file that is removed again
    $tmpPol = Join-Path ([IO.Path]::GetTempPath()) "cp-$([guid]::NewGuid()).inf"
    if ((Invoke-Native { secedit /export /cfg $tmpPol /quiet }) -eq 0 -and (Test-Path -LiteralPath $tmpPol)) { $beforePolicy = @(Get-Content -LiteralPath $tmpPol) }
    Remove-Item -LiteralPath $tmpPol -Force -ErrorAction SilentlyContinue
}
foreach ($required in 'MinimumPasswordAge','MaximumPasswordAge','MinimumPasswordLength','PasswordHistorySize','LockoutBadCount') {
    if (-not ($beforePolicy -match "^\s*$required\s*=\s*-?\d+\s*$")) { Say "  [?] The current $required could not be read. The normal value is used." 'Yellow' }
}
$localAudit = Join-Path $env:windir 'System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv'
if (Test-Path -LiteralPath $localAudit) { Say '  [?] A local policy file (audit.csv) also sets auditing and can change it back at a refresh. Compare it in gpedit.msc > Advanced Audit Policy Configuration.' 'Yellow' }
# Numbers from the README (given as parameters) win over everything else
$asked = @{}
foreach ($pair in @('MinPasswordLength','MinimumPasswordLength'), @('LockoutThreshold','LockoutBadCount'), @('LockoutDuration','LockoutDuration'), @('LockoutReset','ResetLockoutCount'),
                  @('MinPasswordAge','MinimumPasswordAge'), @('MaxPasswordAge','MaximumPasswordAge'), @('PasswordHistory','PasswordHistorySize')) {
    if ($PSBoundParameters.ContainsKey($pair[0])) { $asked[$pair[1]] = [int]$PSBoundParameters[$pair[0]] }
}
if ($asked['LockoutDuration'] -eq 0) { $asked['LockoutDuration'] = -1 }   # Windows writes "until an administrator unlocks" as -1
$targets = Get-PolicyTargets $beforePolicy $asked
foreach ($k in $asked.Keys) { if ($targets[$k] -ne $asked[$k]) { Say "  [?] $k $($asked[$k]) does not fit with the other values you gave, so $($targets[$k]) is used." 'Yellow' } }
if ($targets.LockoutBadCount -lt 5) { Say "  WARNING: lockout after $($targets.LockoutBadCount) wrong passwords, as you asked. Below 5 has been scored as a penalty." 'Yellow' }
$minLength = $targets.MinimumPasswordLength
$oldAge = Get-PolicyNumber $beforePolicy 'MaximumPasswordAge'
$risks = @()
try {
    $usedAccounts = Get-UsedAccounts
    if (-not $isDC) { Add-NeverExpires $script:inventory }
    foreach ($x in $script:unresolved) { Say "  [?] $x. Check it by hand; everything else goes on." 'Yellow' }
    $risks = @(Get-AgeRisks $script:inventory $usedAccounts $targets.MaximumPasswordAge)
    if ($script:unreadable.Count) {
        Hold 'per-user flags' "It could not be read which accounts these use: $($script:unreadable -join '; ')"
        $SkipUserFlags = $true
        $risks += "accounts that something unreadable uses: $($script:unreadable -join '; ')"
    }
} catch {
    Hold 'per-user flags' "The accounts could not be listed: $($_.Exception.Message)"
    $usedAccounts = @{}; $SkipUserFlags = $true
    $risks = @('every account (the list of used accounts is incomplete)')
}
$expiredBefore = @($usedAccounts.Keys | Where-Object { Test-PasswordExpired $_ })
foreach ($n in $expiredBefore) { Say "  [?] $n ($($usedAccounts[$n])): its password has already expired. Give it a new one, also where it is saved." 'Yellow' }
$deferAge = Test-AgeHold $oldAge $targets.MaximumPasswordAge $risks $ReviewedPasswordAge
if ($deferAge) {
    Say "  These accounts have a password older than the maximum age of $($targets.MaximumPasswordAge) days, so they need a new one first:" 'Yellow'
    foreach ($issue in $risks) { Say "      $issue" 'Yellow' }
    if (Confirm-Step '  Set the maximum age now anyway? People must then choose a new password at the next sign-in. Accounts that you, a service, a task or a web site use keep their password, and its age starts today.') {
        $ReviewedPasswordAge = $true; $deferAge = $false
    } else {
        Hold "maximum password age of $($targets.MaximumPasswordAge) days" 'The accounts named above could no longer sign in normally. Everything else in the policy is still set.'
        Say '      New passwords: Users.ps1 -Apply -ResetPasswords for README users; net user NAME * for one account. A service, task or web site has the old one saved: change it there too. Then run this again, or add -ReviewedPasswordAge.' 'Yellow'
    }
}

# Planted trick (Beyond Journey's End): .cmd files open in Notepad, so scripts and tools seem broken
$assocBad = @('exefile', 'comfile', 'batfile', 'cmdfile' | Where-Object { [string](Get-Item -LiteralPath "HKLM:\SOFTWARE\Classes\$_\shell\open\command" -ErrorAction SilentlyContinue).GetValue('') -ne '"%1" %*' })
if ($assocBad.Count) {
    Step 'File types that must run'
    foreach ($ft in $assocBad) {
        $fk = "HKLM:\SOFTWARE\Classes\$ft\shell\open\command"; $was = [string](Get-Item -LiteralPath $fk -ErrorAction SilentlyContinue).GetValue('')
        Run "$ft opening command changed: back to the Windows default" { if (-not (Test-Path -LiteralPath $fk)) { New-Item -Path $fk -Force -ErrorAction Stop | Out-Null }; Set-Item -LiteralPath $fk -Value '"%1" %*' -ErrorAction Stop; if ([string](Get-Item -LiteralPath $fk).GetValue('') -ne '"%1" %*') { throw 'the value did not change' } }
    }
}

# ------------------------------------------------------------------ 1. account policy + user rights
# Windows refuses to change the flags of an account with a BLANK password once a minimum password length is set (System
# Hardening 9: 20 of 25 users failed). So local users are done first, and tried again near the end.
function Set-LocalUserFlags([switch]$Last) {
    # The flags come from Win32_UserAccount: Get-LocalUser shows no expiry DATE for a blank password, even when the flag is right
    $flag = @{}; foreach ($w in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE' -ErrorAction SilentlyContinue) { $flag["$($w.SID)"] = $w }
    foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -notmatch $engineUserRx }) {
        try {
            # An account that a service, task or web site uses keeps its password settings: nobody is there to change an expired password.
            # The main user and you may expire, but not with a password that is already too old: with -ReviewedPasswordAge (or your yes) its days
            # were started again just before this. "Password required" is safe for all of them.
            $use = $usedAccounts[$u.Name]
            $old = Test-OldPassword $u
            $person = $use -in 'you','the main user'
            $keepExpiry = $use -and (-not $person -or $old)
            if ($keepExpiry -and $Last) { Say "  $($u.Name): $use$(if ($use -in 'you','the main user') { ', with an old password' }), so 'password expires' stays as it is" 'Yellow' }
            if ($u.Name -match '^(?i)(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET)$') { if ($Last) { Say "  user $($u.Name): left alone (a mail or web server's own account)" 'DarkGray' }; continue }
            $w = $flag[$u.SID.Value]
            if (-not $keepExpiry -and (-not $(if ($w) { $w.PasswordExpires } else { $u.PasswordExpires }) -or -not $u.UserMayChangePassword)) {
                $what = "user $($u.Name): password expires, user may change password"
                if ($DryRun) { if ($Last) { Say "  would $what" 'Yellow' } }
                else {
                    try { Set-LocalUser -SID $u.SID -PasswordNeverExpires $false -UserMayChangePassword $true -ErrorAction Stop; Say "  $what" 'Green' }
                    catch { if ($Last) { Say "  FAILED: $what - $("$($_.Exception.Message)".Trim())" 'Red'; $script:blankPw += $u.Name } }
                }
            }
            if ($Last -and -not $u.PasswordRequired) {
                $n = $u.Name
                Run "user ${n}: password required" { $code = Invoke-Native { net user "$n" /passwordreq:yes }; if ($code -ne 0) { $script:blankPw += $n; throw "net user exit $code (the account probably has a blank password)" } }
            }
        } catch { Step-Error $_ "user $($u.Name)" }
    }
}
$script:blankPw = @(); $script:daysTried = @()
if ($ReviewedPasswordAge -and (-not $isDC -or $domainOk)) {
    foreach ($n in @(Get-OldSignIns | Sort-Object)) {
        if ($DryRun) { $script:daysTried += $n; Say "  would start the $($targets.MaximumPasswordAge) days of $n ($($usedAccounts[$n])) again today, so it can still sign in" 'Yellow' } else { Clear-NeverExpires $n }
    }
}
if (-not $isDC -and -not $SkipUserFlags -and -not $DryRun) { Step 'Local users: password expires'; Set-LocalUserFlags }

Step 'Account policy (password + lockout) and dangerous user rights'
$ageByRefresh = $false   # DC: a refresh would bring in a maximum age that is held back
if (-not $domainOk) { Say '  Left as it is: on a DC these are domain-wide GPO settings (see HELD BACK above).' 'Yellow' }
elseif ($isDC) {
    trap { Step-Error $_; continue }
    # The domain's password/lockout/Kerberos policy comes from the Default Domain Policy GPO: its GptTmpl.inf in SYSVOL.
    # Edit that file, then raise the GPO version in BOTH GPT.INI and the AD object, or the change is never applied.
    $ddp = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
    $want = [ordered]@{
        'System Access'   = $targets + @{PasswordComplexity=1; ClearTextPassword=0}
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
        # A sensible value that is already in the GPO is kept as well
        $targets = Get-PolicyTargets (@($beforePolicy) + @($lines)) $asked
        $minLength = $targets.MinimumPasswordLength
        $want['System Access'] = $targets + @{PasswordComplexity=1; ClearTextPassword=0}
        if ($deferAge) {
            $want['System Access'].Remove('MaximumPasswordAge')
            $ageByRefresh = Test-RefreshBringsAge $oldAge $lines
        }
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
            Copy-Item $tmpl (Join-Path $backup 'DefaultDomainPolicy-GptTmpl.inf') -Force -ErrorAction Stop
            Copy-Item $gptIni (Join-Path $backup 'DefaultDomainPolicy-GPT.INI') -Force -ErrorAction Stop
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
    trap { Step-Error $_; continue }
    $delegation = ''   # workstations and member servers: nobody
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = $($targets.MinimumPasswordAge)
$(if (-not $deferAge) { "MaximumPasswordAge = $($targets.MaximumPasswordAge)" })
MinimumPasswordLength = $($targets.MinimumPasswordLength)
PasswordComplexity = 1
PasswordHistorySize = $($targets.PasswordHistorySize)
ClearTextPassword = 0
LockoutBadCount = $($targets.LockoutBadCount)
LockoutDuration = $($targets.LockoutDuration)
ResetLockoutCount = $($targets.ResetLockoutCount)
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
    Say "  Password: min age $($targets.MinimumPasswordAge), max age $(if ($deferAge) { 'HELD BACK' } else { $targets.MaximumPasswordAge }), length $minLength, history $($targets.PasswordHistorySize), complexity on, reversible off"
    Say "  Lockout: $($targets.LockoutBadCount) attempts, $($targets.LockoutDuration) min duration, $($targets.ResetLockoutCount) min reset"
    Say '  Rights:   Act as OS / Credential Manager / Create token / Delegation = nobody; Debug, Take ownership, Load driver = Administrators; Guests denied logon'
    if (-not $policySaved) { Say '  Left as it is (see HELD BACK above).' 'Yellow' }
    elseif (-not $DryRun) {
        trap { Step-Error $_; continue }
        $infPath = Join-Path $backup 'cp-hardened.inf'
        $dbPath  = Join-Path $backup 'cp-hardened.sdb'
        Run 'account policy and user rights applied (secedit). Audit.ps1 shows the result' {
            Get-RecoveryPolicy $beforePolicy $inf | Set-Content -LiteralPath "$backup\secpol-undo.inf" -Encoding Unicode -ErrorAction Stop
            $inf | Set-Content -LiteralPath $infPath -Encoding Unicode -ErrorAction Stop
            $code = Invoke-Native { secedit /configure /db $dbPath /cfg $infPath /areas SECURITYPOLICY USER_RIGHTS /quiet }
            if ($code -ne 0) { throw "secedit exit code $code. Read %windir%\security\logs\scesrv.log. The steps below still run." }
        }
    } else { Say '  would apply the template above with secedit' 'Yellow' }
}

# ------------------------------------------------------------------ 2. audit policy
Step 'Audit policy'
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'
$applyAudit = {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # fallback: the nine audit categories by GUID (works on any language of Windows)
        $cats = '{69979848-797A-11D9-BED3-505054503030},{69979849-797A-11D9-BED3-505054503030},{6997984A-797A-11D9-BED3-505054503030},{6997984B-797A-11D9-BED3-505054503030},{6997984C-797A-11D9-BED3-505054503030},{6997984D-797A-11D9-BED3-505054503030},{6997984E-797A-11D9-BED3-505054503030},{6997984F-797A-11D9-BED3-505054503030},{69979850-797A-11D9-BED3-505054503030}'
        auditpol /set /category:$cats /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }
    }
}

if ($auditSaved) { Run 'enable Success+Failure auditing on every subcategory (auditpol)' $applyAudit }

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
if (-not $KeepSMB) {
    trap { Step-Error $_; continue }
Set-Reg $LS 'RequireSecuritySignature' 1
Set-Reg $LS 'EnableSecuritySignature' 1
Set-Reg $LS 'RestrictNullSessAccess' 1
Set-Reg $LS 'EnableForcedLogOff' 1
Set-Reg $LW 'RequireSecuritySignature' 1
Set-Reg $LW 'EnableSecuritySignature' 1
Set-Reg $LW 'EnablePlainTextPassword' 0
}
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
if (-not $KeepSMB) { Set-Reg $LS 'autodisconnect' 15 }                # SMB server idle session timeout (minutes)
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
if (-not $KeepSMB) {
    trap { Step-Error $_; continue }
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares' ([string[]]@()) 'MultiString'
if (-not $isDC) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionPipes' ([string[]]@()) 'MultiString'
}
}
if (-not $isDC) {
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
    trap { Step-Error $_; continue }
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2   # require LDAP signing
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2   # LDAPS channel binding: always (CIS DC)
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RefusePasswordChange' 0
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'FullSecureChannelProtection' 1   # Zerologon enforcement
    Set-Reg $L 'SubmitControl' 0                    # Server Operators may not schedule tasks
    # Planted (Town of Salem): 1 or 2 lets the DSRM administrator sign in on a running domain controller. Not there = safe.
    if ($null -ne (Get-Item -LiteralPath $L).GetValue('DsrmAdminLogonBehavior', $null)) { Set-Reg $L 'DsrmAdminLogonBehavior' 0 }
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
if (-not $KeepAutoLogon) {
if ($wlKey -and $wlKey.GetValue('DefaultPassword', $null)) { Say "  Winlogon stored a plain-text password for '$($wlKey.GetValue('DefaultUserName', ''))' (redacted, resolve forensics before applying)" 'Yellow' }
Remove-RegValue $wl 'DefaultPassword'
if ($wlKey -and [string]$wlKey.GetValue('AutoAdminLogon', '') -eq '1') { Set-Reg $wl 'AutoAdminLogon' '0' 'String' }
}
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
    try {
        $dbg = $k.GetValue('Debugger', $null)
        if (-not $dbg) { continue }
        $name = $k.PSChildName
        if ($name -ieq 'taskmgr.exe' -and $dbg -match '(?i)procexp(64)?\.exe') { Say "  taskmgr.exe opens Process Explorer - left alone" 'DarkGray'; continue }
        if ($noDebugger -contains $name) { Remove-RegValue "$ifeoRoot\$name" 'Debugger' }
        else { Say "  IFEO debugger on $name (command omitted) (left alone: Notepad++ and debuggers use this too. Remove it if you do not trust it)" 'Yellow' }
    } catch { Step-Error $_ }
}
# Netsh helper DLLs load into netsh.exe, which admins (and Harden) run elevated. Beyond Journey's End (mshcfp.dll) and
# King Arthur's Castle (flshpnt.dll) both registered an unsigned one. Unregister it; the DLL stays for forensics.
foreach ($nk in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
    try {
        $k = Get-Item -LiteralPath $nk -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($n in $k.GetValueNames()) {
            try {
                $v = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue($n)).Trim('"')
                $plain = $v -notmatch '\\'
                $f = if ($plain) { Join-Path $env:SystemRoot "System32\$v" } else { $v }
                $inSys = $f -match '^(?i)C:\\Windows\\(System32|SysWOW64)\\[^\\]+$'
                if ($plain -and -not (Test-Path -LiteralPath $f)) { continue }   # a Windows helper this server lacks (wlancfg.dll...)
                if ($inSys -and (Test-Path -LiteralPath $f) -and (Get-AuthenticodeSignature -LiteralPath $f).Status -eq 'Valid') { continue }
                Remove-RegValue $nk $n
                if (-not $DryRun) { Say "    netsh helper '$n' unregistered; its DLL is still at $f (read it for forensics, then delete it)" 'Yellow' }
            } catch { Step-Error $_ }
        }
    } catch { Step-Error $_ }
}
$refHash = @{}
foreach ($r in 'System32\cmd.exe', 'SysWOW64\cmd.exe', 'System32\WindowsPowerShell\v1.0\powershell.exe', 'explorer.exe', 'System32\taskmgr.exe', 'System32\conhost.exe') {
    $rp = Join-Path $env:SystemRoot $r
    if (Test-Path -LiteralPath $rp) { try { $refHash[(Get-FileHash -LiteralPath $rp -ErrorAction Stop).Hash] = $r } catch {} }
}
$sfcExe = Join-Path $env:SystemRoot 'System32\sfc.exe'
foreach ($b in $accTools) {
    try {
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
    } catch { Step-Error $_ }
}

# ------------------------------------------------------------------ 5. firewall
Step 'Windows Firewall (enable profiles and block unmatched inbound connections)'
$fwHeld = @(if ($deferFirewall) { $script:riskProfiles })
$fwOn = @('Domain','Private','Public' | Where-Object { $fwHeld -notcontains $_ })
if ($script:fwReboot) { if (-not $deferFirewall) { Hold 'turning on the firewall profiles' 'The repaired firewall service starts after a reboot. Reboot, then run this again.' } }
elseif ($fwOn.Count) {
    Run "enable the $($fwOn -join '/') profile(s)" {
        Set-NetFirewallProfile -Profile $fwOn -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384 -ErrorAction Stop
        # A conflicting GPO may still be in effect. Verify ActiveStore after refresh.
    }
}
foreach ($pp in 'DomainProfile','PrivateProfile','PublicProfile') {
    if ($fwOn -notcontains ($pp -replace 'Profile$')) { continue }
    $k = Get-Item -LiteralPath "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" -ErrorAction SilentlyContinue
    if ($k -and $null -ne $k.GetValue('EnableFirewall', $null)) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall' 1 }
    if ($k -and $k.GetValue('DefaultInboundAction', $null) -eq 0) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'DefaultInboundAction' 1 }   # policy said allow
}

# ------------------------------------------------------------------ 6. Defender
Step 'Microsoft Defender'
# On Windows Server, Defender is a removable feature. If it was uninstalled, put it back (needs a reboot).
$wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
if ($wdFeat -and -not $wdFeat.Installed) {
    if ([string]$wdFeat.InstallState -eq 'Removed') { Say '  FAILED: the Defender feature was removed with its files. Install-WindowsFeature Windows-Defender -Source <Windows media>\sources\sxs, then reboot.' 'Red' }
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
if (-not $defReady) {
    if (Test-DefenderWaits) { Hold 'the Defender settings (real-time, cloud, PUA, ASR)' 'Defender was disabled and is not fully running yet. That needs a restart. REBOOT, then run Harden.ps1 again.' }
    else { Say '  FAILED: Defender is still not fully running, also after a restart. Look at the service WinDefend and in Event Viewer > Microsoft > Windows > Windows Defender, then run Harden.ps1 again to finish its settings (real-time, cloud, PUA, ASR).' 'Red' }
} elseif (-not $DryRun -and (Get-Raw 'HKLM:\SOFTWARE\CP-Harden' 'DefenderWaits')) { Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\CP-Harden' -Name DefenderWaits -Force -ErrorAction SilentlyContinue }
$mpp = Get-MpPreference -ErrorAction SilentlyContinue
foreach ($lv in 'Severe','High','Moderate','Low') {
    if ($defReady -and $mpp -and $mpp."${lv}ThreatDefaultAction" -in 6, 9) {
        $splat = @{ "${lv}ThreatDefaultAction" = 'Quarantine'; ErrorAction = 'Stop' }
        Run "Defender default action for $lv threats -> Quarantine (was $($mpp."${lv}ThreatDefaultAction"))" { Set-MpPreference @splat }
    }
}
if ($defReady) {
    trap { Step-Error $_; continue }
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
        try {
            $xe = [Environment]::ExpandEnvironmentVariables($x)
            $signed = (Test-Path -LiteralPath $xe) -and (Get-AuthenticodeSignature -LiteralPath $xe).Status -eq 'Valid'
            if ($signed) { continue }
            $x2 = $x; $k2 = $kind
            Run "remove Defender $kind for the unsigned program $x2 (malware hides like this; Audit.ps1 shows where it starts from)" { $sp = @{ $k2 = $x2; ErrorAction = 'Stop' }; Remove-MpPreference @sp }
        } catch { Step-Error $_ }
    }
}
foreach ($x in @($ex.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) {
    $x2 = $x
    Run "remove Defender exclusion of the whole $x2 drive (Defender would scan nothing there)" { Remove-MpPreference -ExclusionPath $x2 -ErrorAction Stop }
}
$ex = Get-MpPreference -ErrorAction SilentlyContinue
if ($ex.ExclusionPath -or $ex.ExclusionProcess -or $ex.ExclusionExtension) {
    Say "  Other Defender exclusions NOT removed automatically - review them: $((@($ex.ExclusionPath) + @($ex.ExclusionProcess) + @($ex.ExclusionExtension) | Where-Object { $_ }) -join '; ')" 'Yellow'
    Say '  Remove one with: Remove-MpPreference -ExclusionPath "C:\path"  (or -ExclusionProcess / -ExclusionExtension)' 'Yellow'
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
    # Journal the literal value name along with the other registry changes.
    Set-Reg ($hp -replace '^HKLM\\','HKLM:\') $share 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String'
}

# ------------------------------------------------------------------ 8. SMB
if (-not $KeepSMB) {
    trap { Step-Error $_; continue }
Step 'SMB (signing and encryption, check legacy client compatibility)'
Run 'disable SMBv1 on the SMB server, require signing, encrypt SMB traffic' { Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -Force -ErrorAction Stop }
$mrx = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' -ErrorAction SilentlyContinue)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'DisableCompression' 1   # SMBGhost workaround (scored on Mushroom Kingdom)
if ($mrx -and $mrx.GetValue('Start', $null) -eq 4) { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 2; Say '  SMBv2/3 client driver was disabled (a past 5-point penalty) - re-enabled, reboot needed' 'Yellow' }

}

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
foreach ($sk in $tsp, "$ts\WinStations\RDP-Tcp") {
    try { $sv = Get-Item -LiteralPath $sk -ErrorAction SilentlyContinue; if ($sv -and $sv.GetValue('Shadow', $null) -in 2, 4) { Set-Reg $sk 'Shadow' $(if ($sk -eq $tsp) { 0 } else { 1 }) } } catch { Step-Error $_ }
}
if ($rdpOn) { Say '  Also decide who may use RDP: Remote Desktop Users group / "Allow log on through Remote Desktop Services".' 'Yellow' }

# ------------------------------------------------------------------ 10. updates
if (-not $KeepUpdates) {
    trap { Step-Error $_; continue }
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
    Say '  WARNING: WSUS configured. Review the update source and restrictions against the README.' 'Yellow'
}
Say '  Now open Settings > Windows Update and click Check for updates (start it early; it is slow).' 'Yellow'
}

# ------------------------------------------------------------------ 11. features
if (-not $SkipFeatures) {
    Step 'Remove risky optional features'
    foreach ($f in 'SMB1Protocol','MicrosoftWindowsPowerShellV2Root','MicrosoftWindowsPowerShellV2','TelnetClient','TFTP') {
        try {
            if ($KeepSMB -and $f -eq 'SMB1Protocol') { continue }
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
            if ($feat -and $feat.State -eq 'Enabled') {
                Run "disable feature $f" { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart -ErrorAction Stop | Out-Null }
            }
        } catch { Step-Error $_ }
    }
}

# ------------------------------------------------------------------ 12. DNS server (domain controllers and standalone DNS servers)
if (Get-Service DNS -ErrorAction SilentlyContinue) {
    trap { Step-Error $_; continue }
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
    trap { Step-Error $_; continue }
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
if ($deferFirewall -or $script:fwReboot) { $must.Remove('BFE'); $must.Remove('MpsSvc') }   # handled above
if ($isDC) {
    foreach ($n in 'NTDS','ADWS','Kdc','Netlogon','LanmanServer','W32Time','DFSR','DNS') { if (Get-Service $n -ErrorAction SilentlyContinue) { $must[$n] = 'Automatic' } }
}
foreach ($n in @($must.Keys)) {
    try {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if (-not $s -or ($s.StartType -ne 'Disabled' -and $s.Status -eq 'Running')) { continue }
        $mode = $must[$n]
        Run "$n -> $mode and started (was $($s.StartType)/$($s.Status))" {
            try { Set-Service $n -StartupType $mode -ErrorAction Stop }
            catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value 2 -ErrorAction Stop }
            Start-Service $n -ErrorAction Stop
        }
    } catch { Step-Error $_ }
}
foreach ($n in 'W32Time','CryptSvc') {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled' -and -not $must.Contains($n)) { Run "$n -> Manual (was Disabled)" { Set-Service $n -StartupType Manual -ErrorAction Stop } }
}

# ------------------------------------------------------------------ 12c2. services no README server needs
if (-not $KeepServices) {
    trap { Step-Error $_; continue }
    Step 'Services that are always a risk on a CyberPatriot server (-KeepServices skips this)'
    # UPnP comes before SSDP, because it depends on it.
    # Remote Registry starts automatically on Windows Server (it is disabled on Windows 10/11) and is a classic scored item.
    $offList = [ordered]@{ 'RemoteRegistry' = 'Remote Registry'; 'upnphost' = 'UPnP Device Host'; 'SSDPSRV' = 'SSDP Discovery'; 'simptcp' = 'Simple TCP/IP Services' }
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
                $rest = @($dfsWas | Where-Object { $_ -ne 'RemoteRegistry' }) -join '/'
                sc.exe config Dfs depend= $(if ($rest) { $rest } else { '/' }) | Out-Null      # / = nothing
                if ($LASTEXITCODE -or @((Get-Item -LiteralPath $dfsKey).GetValue('DependOnService')) -contains 'RemoteRegistry') { $offList.Remove('RemoteRegistry'); throw "sc.exe exit $LASTEXITCODE - Remote Registry stays on, because DFS Namespace needs it" }
            }
        }
    }
    foreach ($n in @($offList.Keys)) {
        try {
            $s = Get-Service $n -ErrorAction SilentlyContinue
            if (-not $s -or ($s.StartType -eq 'Disabled' -and $s.Status -eq 'Stopped')) { continue }
            $n2 = $n
            # Dfs was separated above. Windows can still list it here until it restarts; it is started again below.
            $needs = @($s.DependentServices | Where-Object { $_.Status -eq 'Running' -and $_.Name -ne 'Dfs' -and -not ($DryRun -and $offList.Contains($_.Name)) } | ForEach-Object { $_.Name })
            if ($needs.Count) { Hold "turning off $($offList[$n]) ($n)" "Running services need it: $($needs -join ', '). Stop those first if the README does not need them."; continue }
            Run "$($offList[$n]) ($n): $($s.Status)/$($s.StartType) -> Stopped/Disabled  (undo: Set-Service $n -StartupType Automatic; Start-Service $n)" {
                Stop-Service $n2 -Force:($n2 -eq 'RemoteRegistry' -and [bool]$dfs) -ErrorAction Stop
                Set-Service $n2 -StartupType Disabled -ErrorAction Stop
            }
        } catch { Step-Error $_ }
    }
    if ($dfs -and $dfs.StartType -ne 'Disabled' -and -not $DryRun -and (Get-Service Dfs).Status -ne 'Running') {
        Run 'DFS Namespace (Dfs) started' {
            try { Start-Service Dfs -ErrorAction Stop; return } catch { $first = "$($_.Exception.Message)".Trim() }
            $state = { "Now: DFS Namespace $((Get-Service Dfs).Status), Remote Registry $((Get-Service RemoteRegistry -ErrorAction SilentlyContinue).Status)/$((Get-Service RemoteRegistry -ErrorAction SilentlyContinue).StartType)" }
            if ($dfsWas -notcontains 'RemoteRegistry') { throw "$first DFS Namespace did not wait for Remote Registry before, so Remote Registry was not touched for it. $(& $state)" }
            # Then it may need Remote Registry here: Group Policy matters more. If that does not help either, both go back to how they were a moment ago.
            $rr = Get-Service RemoteRegistry -ErrorAction Stop; $rrType = "$($rr.StartType)"; $rrOn = "$($rr.Status)" -eq 'Running'; $depNow = @((Get-Item -LiteralPath $dfsKey).GetValue('DependOnService') | Where-Object { $_ }) -join '/'
            try {
                sc.exe config Dfs depend= ($dfsWas -join '/') | Out-Null; Set-Service RemoteRegistry -StartupType Automatic -ErrorAction Stop; Start-Service RemoteRegistry, Dfs -ErrorAction Stop
                Say '  Remote Registry is on again: DFS Namespace does not start without it.' 'Yellow'
            } catch {
                $second = "$($_.Exception.Message)".Trim()
                try {
                    sc.exe config Dfs depend= $(if ($depNow) { $depNow } else { '/' }) | Out-Null
                    if (-not $rrOn) { Stop-Service RemoteRegistry -Force -ErrorAction Stop }
                    Set-Service RemoteRegistry -StartupType $rrType -ErrorAction Stop
                } catch { $second += " Remote Registry could not be put back: $("$($_.Exception.Message)".Trim())" }
                throw "$second With Remote Registry on it did not start either. $(& $state). Look in Event Viewer > Windows Logs > System for the reason."
            }
        }
    }
}

# ------------------------------------------------------------------ 12d. IIS
if (-not $KeepWeb -and (Get-Service W3SVC -ErrorAction SilentlyContinue)) {
    trap { Step-Error $_; continue }
    Step 'IIS: directory browsing, error pages, logging'
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    foreach ($site in Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) {
        try {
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
        } catch { Step-Error $_ }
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
    trap { Step-Error $_; continue }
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
    try {
        $off = @(Get-Content -LiteralPath $pj.FullName -Encoding UTF8 | Where-Object { $_ -match $ffRx }); if (-not $off.Count) { continue }
        if (Get-Process firefox -ErrorAction SilentlyContinue) { Say "  Firefox is open, so its settings cannot be fixed now: close it and run Harden.ps1 again ($($pj.FullName))" 'Yellow'; continue }
        $what = ($off | ForEach-Object { ($_ -split '"')[1] }) -join ', '; $pjf = $pj.FullName
        Run "Firefox: $what back to the safe default in $pjf" {
            Copy-Item -LiteralPath $pjf (Join-Path $backup "firefox-$($pj.Directory.Name)-$($pj.Name)") -Force -ErrorAction Stop
            [IO.File]::WriteAllLines($pjf, [string[]]@(Get-Content -LiteralPath $pjf -Encoding UTF8 | Where-Object { $_ -notmatch $ffRx }), (New-Object Text.UTF8Encoding $false))
        }
    } catch { Step-Error $_ }
}
# Planted (Town of Salem): a policy file that switches off Firefox's updates
foreach ($pf in 'C:\Program Files\Mozilla Firefox\distribution\policies.json', 'C:\Program Files (x86)\Mozilla Firefox\distribution\policies.json') {
    try {
        if (-not (Test-Path -LiteralPath $pf)) { continue }
        $pt = [IO.File]::ReadAllText($pf); $pn = [regex]::Replace($pt, '("(?:DisableAppUpdate|DisableSystemAddonUpdate|DisableSafeMode)"\s*:\s*)true', '${1}false', 'IgnoreCase')
        if ($pn -eq $pt) { continue }
        $pc = Join-Path $backup "firefox-policies-$(if ($pf -match 'x86') { 'x86' } else { 'x64' }).json"
        Run "Firefox updates itself again (they were off in $pf; the old file: $pc)" { Copy-Item -LiteralPath $pf $pc -Force -ErrorAction Stop; [IO.File]::WriteAllText($pf, $pn) }
    } catch { Step-Error $_ }
}
$fv = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' -ErrorAction SilentlyContinue
if ($fv -and $fv.GetValue('DisableAppUpdate', $null) -eq 1) { Set-Reg 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' 'DisableAppUpdate' 0 }
Say '  Firefox: check the other settings inside the browser (Settings > Privacy & Security).' 'DarkGray'

# ------------------------------------------------------------------ 13. accounts
Step 'Built-in accounts and per-user flags'
if (-not $isDC) {
    trap { Step-Error $_; continue }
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
        Say '  Verify protected sign-ins from a second console before signing out.' 'DarkGray'
    }
} elseif ($domainOk) {
    trap { Step-Error $_; continue }
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $g = Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.SID.Value -like '*-501' }
    if ($g -and $g.Enabled -and -not $usedAccounts.ContainsKey($g.SamAccountName)) { Run 'disable AD Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        trap { Step-Error $_; continue }
        $privDn = foreach ($groupName in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators') {
            try { (Get-ADGroup -Identity $groupName -ErrorAction Stop).DistinguishedName }
            catch { Say "  [?] $groupName absent or unreadable. Check AD privileges separately." 'Yellow' }
        }
        foreach ($u in Get-ADUser -Filter * -Properties PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, PasswordNeverExpires, PasswordLastSet, ServicePrincipalName,
                       TrustedForDelegation, CannotChangePassword, userAccountControl, AccountNotDelegated, MemberOf, PrimaryGroupID, Enabled) {
            try {
                if ($u.SamAccountName -eq 'krbtgt' -or $u.SamAccountName -match $engineUserRx) { continue }   # never touch a scoring engine's account
                if ($u.SID.Value -match '-50[12]$') { continue }   # Guest (blank password and PASSWD_NOTREQD are normal while it is disabled), krbtgt
                # Accounts in use get the same repairs, because none of them changes a password or stops a sign-in. Two are left out for them:
                # expiry (nobody would renew the password) and, for services, "may change password".
                $use = $usedAccounts[$u.SamAccountName]; $sam = $u.SamAccountName; $service = $use -and $use -notin 'you','the main user'
                $old = Test-OldPassword $u   # with -ReviewedPasswordAge the days of yours were started again before the policy
                if ($u.PasswordNotRequired)               { Run "AD $($u.SamAccountName): require a password"           { Set-ADUser $u -PasswordNotRequired $false -ErrorAction Stop
                                                                if ((Get-ADUser $u -Properties PasswordNotRequired).PasswordNotRequired) { throw 'still set after the change - the account probably has a blank password; give it a strong password, then try again' } } }
                if ($u.DoesNotRequirePreAuth)             { Run "AD $($u.SamAccountName): require Kerberos pre-auth"    { Set-ADAccountControl $u -DoesNotRequirePreAuth $false -ErrorAction Stop } }
                if ($u.AllowReversiblePasswordEncryption) { Run "AD $($u.SamAccountName): no reversible encryption"     { Set-ADUser $u -AllowReversiblePasswordEncryption $false -ErrorAction Stop } }
                if ($u.PasswordNeverExpires -and $use -and ($service -or $old)) { Say "  AD ${sam}: $use$(if (-not $service) { ', with an old password' }), so 'password never expires' stays. Give it a new password and decide yourself." 'Yellow' }
                elseif ($u.PasswordNeverExpires -and -not $u.ServicePrincipalName) { Run "AD $($u.SamAccountName): password expires" { Set-ADUser $u -PasswordNeverExpires $false -ErrorAction Stop } }
                elseif ($u.PasswordNeverExpires) { Say "  AD $($u.SamAccountName) has an SPN (service account?) - left PasswordNeverExpires alone, decide yourself" 'Yellow' }
                if ($u.TrustedForDelegation)              { Run "AD $($u.SamAccountName): not trusted for (unconstrained) delegation$(if ($service) { "  ($use; undo if a README service then fails: Set-ADAccountControl '$sam' -TrustedForDelegation `$true)" })" { Set-ADAccountControl $u -TrustedForDelegation $false -ErrorAction Stop } }
                if ([int]$u.userAccountControl -band 0x200000) { Run "AD $($u.SamAccountName): stop using DES-only Kerberos keys" { Set-ADAccountControl $u -UseDESKeyOnly $false -ErrorAction Stop } }
                if ($u.Enabled -and $u.CannotChangePassword -and -not $service) { Run "AD $($u.SamAccountName): user may change password" { Set-ADUser $u -CannotChangePassword $false -ErrorAction Stop } }
                $isPriv = $privDn.Count -and (@($u.MemberOf | Where-Object { $privDn -contains $_ }).Count -or [int]$u.PrimaryGroupID -in 512, 518, 519)
                if ($u.Enabled -and $isPriv -and -not $u.AccountNotDelegated) { Run "AD admin $($u.SamAccountName): 'Account is sensitive and cannot be delegated'" { Set-ADAccountControl $u -AccountNotDelegated $true -ErrorAction Stop } }
            } catch { Step-Error $_ "AD $($u.SamAccountName): not all settings were checked" }
        }
        # Unconstrained delegation on a computer that is not a DC: whoever controls it collects the TGT of everyone who connects.
        foreach ($c in Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation, PrimaryGroupID -ErrorAction SilentlyContinue) {
            if ([int]$c.PrimaryGroupID -in 516, 521) { continue }   # domain controllers (and read-only DCs) need it
            Run "computer $($c.Name): not trusted for unconstrained delegation" { Set-ADAccountControl $c -TrustedForDelegation $false -ErrorAction Stop }
        }
    }
}

if ($isDC -and $domainOk) {
    trap { Step-Error $_; continue }
    Step 'Active Directory: domain-wide settings'
    # Each part has its own error handler, so one refusal (e.g. Access denied) does not skip the rest.
    function Save-DomainValue([string]$what, $value) {
        $file = Join-Path $backup ("domain-before-$($what -replace '[^\w-]+','_').xml")
        if (-not (Test-Path -LiteralPath $file)) { $value | Export-Clixml -LiteralPath $file -ErrorAction Stop }
        if (-not (Test-Path -LiteralPath $file)) { throw "the old value ($what) could not be saved, so nothing was changed" }
    }
    $part = { param([string]$name, [scriptblock]$sb) try { & $sb } catch { Say "  FAILED ($name): $($_.Exception.Message)" 'Red' } }
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $domObj = Get-ADDomain -ErrorAction SilentlyContinue
    if ($domObj) {
        trap { Step-Error $_; continue }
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
    # Everything below first writes the old value to the backup folder (domain-before-*.xml) and changes only what is clearly wrong for a default GPO.
    foreach ($pair in @(@('31B2F340-016D-11D2-945F-00C04FB984F9', $domObj.DistinguishedName), @('6AC1786C-016F-11D2-945F-00C04FB984F9', $dcOu))) {
        try {
          if ($ageByRefresh -and $pair[0] -like '31B2*') {
              Hold "repairs of the Default Domain Policy's link, status and filters" 'That policy holds a maximum password age that is not in force yet, and the repair would bring it in. Give the accounts listed above a new password first.'
              continue
          }
          & $part "default GPO {$($pair[0])} status and link" {
                $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue
                if (-not $gpo) { Say "  FAILED: GPO {$($pair[0])} is missing - rebuild it with: dcgpofix /target:both (then re-run Harden.ps1)" 'Red'; return }
                if ([string]$gpo.GpoStatus -ne 'AllSettingsEnabled') { $g2 = $gpo; Run "GPO '$($gpo.DisplayName)': status $($gpo.GpoStatus) -> AllSettingsEnabled" { Save-DomainValue "status $($pair[0])" ([string]$g2.GpoStatus); $g2.GpoStatus = 'AllSettingsEnabled' } }
                $tgt = $pair[1]
                $lk = @((Get-GPInheritance -Target $tgt -ErrorAction Stop).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id })
                if (-not $lk.Count) { $g2 = $gpo; Run "link GPO '$($gpo.DisplayName)' to $tgt again" { Save-DomainValue "links $tgt" @((Get-GPInheritance -Target $tgt -ErrorAction Stop).GpoLinks); New-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null } }
                elseif (-not $lk[0].Enabled) { $g2 = $gpo; Run "enable the link of GPO '$($gpo.DisplayName)' on $tgt" { Save-DomainValue "links $tgt" $lk; Set-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null } }
          }
          & $part "default GPO {$($pair[0])} filters, path, extensions" {
                # Other ways a default GPO silently stops applying: a WMI filter, its files moved elsewhere, the security
                # extension missing from its extension list, or Apply permission taken away / denied.
                $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue; if (-not $gpo) { return }
                $gDN = "CN={$($pair[0])},CN=Policies,CN=System,$($domObj.DistinguishedName)"
                $gObj = Get-ADObject -Identity $gDN -Properties gPCWQLFilter, gPCFileSysPath, gPCMachineExtensionNames -ErrorAction Stop
                $gn = $gpo.DisplayName
                if ($gObj.gPCWQLFilter) { Run "GPO '$gn': remove WMI filter $($gObj.gPCWQLFilter)" { Save-DomainValue "filter $($pair[0])" ([string]$gObj.gPCWQLFilter); Set-ADObject -Identity $gDN -Clear gPCWQLFilter -ErrorAction Stop } }
                $stdPath = "\\$($domObj.DNSRoot)\SysVol\$($domObj.DNSRoot)\Policies\{$($pair[0])}"
                if ($gObj.gPCFileSysPath -and $gObj.gPCFileSysPath -ne $stdPath) { Run "GPO '$gn': files point to $($gObj.gPCFileSysPath) -> $stdPath" { Save-DomainValue "path $($pair[0])" ([string]$gObj.gPCFileSysPath); Set-ADObject -Identity $gDN -Replace @{ gPCFileSysPath = $stdPath } -ErrorAction Stop } }
                $secCse = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'   # Security Settings extension + its editor
                $ext = [string]$gObj.gPCMachineExtensionNames
                if ($ext -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') {
                    $pairs = @([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object { $_.Value }) + $secCse | Sort-Object -Unique
                    $newExt = $pairs -join ''
                    Run "GPO '$gn': security settings extension missing from gPCMachineExtensionNames - added (without it the GPO's password policy and user rights are skipped)" { Save-DomainValue "extensions $($pair[0])" $ext; Set-ADObject -Identity $gDN -Replace @{ gPCMachineExtensionNames = $newExt } -ErrorAction Stop }
                }
          }
          & $part "default GPO {$($pair[0])} permissions" {
                $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue; if (-not $gpo) { return }
                $gn = $gpo.DisplayName
                $gDN = "CN={$($pair[0])},CN=Policies,CN=System,$($domObj.DistinguishedName)"
                $perm = Get-GPPermission -Guid $gpo.Id -TargetName 'Authenticated Users' -TargetType Group -ErrorAction SilentlyContinue
                if (-not $perm -or [string]$perm.Permission -notmatch 'GpoApply|GpoEdit') { $g2 = $gpo; Run "GPO '$gn': give Authenticated Users Read + Apply again (security filtering removed it)" { Save-DomainValue "permissions $($pair[0])" (Get-Acl -Path "AD:$gDN" -ErrorAction Stop).Sddl; Set-GPPermission -Guid $g2.Id -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoApply -ErrorAction Stop | Out-Null } }
                $applyGuid = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
                $gAcl = Get-Acl -Path "AD:$gDN" -ErrorAction Stop
                $denies = @($gAcl.Access | Where-Object { $_.AccessControlType -eq 'Deny' -and ($_.ObjectType.ToString() -eq $applyGuid -or [string]$_.ActiveDirectoryRights -match 'GenericAll|GenericRead|ReadProperty') })
                # Only a Deny that hits the domain controller itself stops the policy. A Deny for some user group is left for you to judge.
                $hits = { param($id) $s = try { $id.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$id" }; $s -match '^(S-1-1-0|S-1-5-11|S-1-5-9|S-1-5-21-[\d-]+-(515|516))$' -or "$id" -match "\\$([regex]::Escape($env:COMPUTERNAME))\`$$" }
                foreach ($d in @($denies | Where-Object { -not (& $hits $_.IdentityReference) })) { Say "  [?] GPO '$gn' has a Deny entry for $($d.IdentityReference.Value). It does not stop this DC. Check it in gpmc.msc > Delegation > Advanced." 'Yellow' }
                $denies = @($denies | Where-Object { & $hits $_.IdentityReference })
                if ($denies.Count) {
                    $who = ($denies | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) -join ', '
                    Run "GPO '$gn': remove Deny entries for $who (they stop the GPO from applying)" { Save-DomainValue "permissions $($pair[0])" $gAcl.Sddl; foreach ($d in $denies) { [void]$gAcl.RemoveAccessRuleSpecific($d) }; Set-Acl -Path "AD:$gDN" -AclObject $gAcl -ErrorAction Stop }
                }
          }
        } catch { Step-Error $_ }
    }
    }
    & $part 'SYSVOL and NETLOGON share permissions' {
        # SYSVOL and NETLOGON: Windows shares them as Everyone Read (the files' own permissions do the rest)
        foreach ($shn in 'SYSVOL', 'NETLOGON') {
            foreach ($a in @(Get-SmbShareAccess -Name $shn -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -match '^Everyone$' -and "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' })) {
                $sh2 = $shn
                $was = "$($a.AccessRight)"
                Run "share $sh2 : Everyone $was -> Read" {
                    Save-DomainValue "share $sh2" @(Get-SmbShareAccess -Name $sh2 -ErrorAction Stop | Select-Object Name, AccountName, AccessControlType, AccessRight)
                    Revoke-SmbShareAccess -Name $sh2 -AccountName Everyone -Force -ErrorAction Stop | Out-Null
                    # Without any entry nobody could read the policies, so a failed Read brings the old entry back
                    try { Grant-SmbShareAccess -Name $sh2 -AccountName Everyone -AccessRight Read -Force -ErrorAction Stop | Out-Null }
                    catch { Grant-SmbShareAccess -Name $sh2 -AccountName Everyone -AccessRight $was -Force -ErrorAction Stop | Out-Null; throw }
                }
            }
        }
    }

    Say '  Still manual (read Audit.ps1): GPP passwords in SYSVOL, AdminSDHolder/DCSync permissions, SID history, RBCD, certificate templates.' 'Yellow'
}

if ($isDC -and $domainOk) {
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
        $rightsClean  = 'SeMachineAccountPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeSecurityPrivilege', 'SeSystemEnvironmentPrivilege', 'SeRemoteShutdownPrivilege', 'SeShutdownPrivilege', 'SeSystemtimePrivilege', 'SeManageVolumePrivilege', 'SeSyncAgentPrivilege'
        # Two sign-in rights: only the broad groups go. A single user there may be somebody the README needs, so those are named.
        $rightsLogon  = 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight'
        # Custom GPOs count only when they reach this DC (linked to the domain or to the Domain Controllers OU)
        $defaultGpos = '{31B2F340-016D-11D2-945F-00C04FB984F9}','{6AC1786C-016F-11D2-945F-00C04FB984F9}'
        $applied = $null
        try { Import-Module GroupPolicy -ErrorAction Stop; $applied = @((Get-GPInheritance -Target "OU=Domain Controllers,$($domObj.DistinguishedName)" -ErrorAction Stop).InheritedGpoLinks | Where-Object { $_.Enabled } | ForEach-Object { "{$($_.GpoId)}" }) }
        catch { Say "  [?] The list of GPOs that reach this DC could not be read. Only the two default GPOs are checked: $($_.Exception.Message)" 'Yellow' }
        $broadRx = '^(S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-32-546|S-1-5-7|S-1-5-4|S-1-5-21-[\d-]+-(513|514|515))$'   # Everyone, Authenticated Users, Users, Guests, Anonymous, Interactive, Domain Users/Guests/Computers
        $userSid = @{}
        $toSid = { param($t) if ($t.StartsWith('*')) { $t.Substring(1) } else { try { ([Security.Principal.NTAccount]$t).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $null } } }
        $isUser = { param($sid)
            if ($sid -notmatch '^S-1-5-21-[\d-]+-(\d+)$' -or [int64]$Matches[1] -lt 1000) { return $false }
            if (-not $userSid.ContainsKey($sid)) { $userSid[$sid] = $false; try { $null = Get-ADUser -Identity $sid -ErrorAction Stop; $userSid[$sid] = $true } catch {} }
            $userSid[$sid] }
        foreach ($gdir in Get-ChildItem (Join-Path $sysvol "$($domObj.DNSRoot)\Policies") -Directory -ErrorAction Stop) {
            if ($gdir.Name -notin $defaultGpos -and $gdir.Name -notin $applied) { continue }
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
                    } elseif ($rightsLogon -contains $right) {
                        $newToks = @($toks | Where-Object { $sid = & $toSid $_; -not ($sid -and $sid -match $broadRx) })
                        foreach ($tk in $newToks) { $sid = & $toSid $tk; if ($sid -and $sid -ne $meSid -and (& $isUser $sid)) { Say "  [?] $right names one user ($tk). Remove it in gpmc.msc if the README does not need that." 'Yellow' } }
                        if ($newToks.Count -eq 0) { $newToks = @('*S-1-5-32-544') }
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
                Copy-Item $tmpl (Join-Path $backup "GptTmpl-$($gdir.Name).inf") -Force -ErrorAction Stop
                [IO.File]::WriteAllText($tmpl, (@($lines | Where-Object { $_ -ne '<<CP-DELETE>>' }) -join "`r`n"), [Text.Encoding]::Unicode)
            }
            $gptIni = Join-Path $gdir.FullName 'GPT.INI'
            Copy-Item $gptIni (Join-Path $backup "GPT-$($gdir.Name).INI") -Force -ErrorAction Stop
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
    trap { Step-Error $_; continue }
    Step 'Local Group Policy (gpedit.msc) values that would undo these settings'
    try { $lch = @(Repair-PolFile $lpol) }
    catch { $lch = @(); Say "  FAILED: the local Registry.pol could not be read ($($_.Exception.Message)), so it was left alone. Look at it in gpedit.msc." 'Red' }
    foreach ($c in $lch) { Say "  $(if ($DryRun) { 'would fix' } else { 'fixed' }) local policy: $c" $(if ($DryRun) { 'Yellow' } else { 'Green' }) }
    if ($lch.Count -and -not $DryRun) {
        $lgi = Join-Path $env:windir 'System32\GroupPolicy\gpt.ini'
        if (Test-Path -LiteralPath $lgi) {
            Copy-Item -LiteralPath $lgi -Destination (Join-Path $backup 'local-gpt.ini') -ErrorAction Stop
            $t = [IO.File]::ReadAllText($lgi)
            if ($t -match '(?im)^\s*Version\s*=\s*(\d+)') { $t = [regex]::Replace($t, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$([int64]$Matches[1] + 1)"); [IO.File]::WriteAllText($lgi, $t, [Text.Encoding]::ASCII) }
        }
    }
    if (-not $lch.Count) { Say '  nothing in the local policy contradicts Harden' 'DarkGray' }
}

# ------------------------------------------------------------------ done
Step 'Finish'
if (-not $DryRun) {
    trap { Step-Error $_; continue }
    if ($ageByRefresh) { Hold 'the policy refresh (gpupdate)' 'It would bring in the maximum password age that is held back above. Windows also refreshes by itself within hours, so give those accounts a new password soon.' }
    else {
        Run 'gpupdate /force' { $code = Invoke-Native { 'n','n' | gpupdate /force }; if ($code) { throw "gpupdate exit $code" } }
        Repair-AfterPolicy
        if ($auditSaved) { Run 'restore audit policy after refresh' $applyAudit }
    }
    if ($script:fwReboot) { Say '  The firewall state can be checked after the reboot.' 'Yellow' }
    elseif ($fwOn.Count) { Run "verify effective firewall state ($($fwOn -join ', '))" { Confirm-InboundProtection $fwHeld } }
    if ($isDC -and $domainOk -and -not $ageByRefresh) {
        trap { Step-Error $_; continue }
        # Check the domain password policy really took effect. If not, say why (gpresult lists filtered-out GPOs with the reason).
        $null = Invoke-Native { secedit /export /cfg "$backup\secpol-after.inf" /areas SECURITYPOLICY /quiet }
        $minLen = (Select-String -Path "$backup\secpol-after.inf" -Pattern '^\s*MinimumPasswordLength\s*=\s*(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1).Matches.Groups[1].Value
        if (-not $minLen) { Say '  FAILED: the domain password policy in force could not be read. Check it with: net accounts /domain' 'Red' }
        elseif ([int]$minLen -ne $minLength) {
            trap { Step-Error $_; continue }
            Say "  WARNING: the domain still has minimum password length $minLen after gpupdate (wanted $minLength), so the Default Domain Policy is not being applied." 'Yellow'
            # The GPO file is right but Windows could not apply it. Write the same values straight into the domain, so they count now.
            Run 'set the same password and lockout policy directly on the domain' {
                Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop | Export-Clixml -LiteralPath "$backup\domain-before-password-policy.xml" -ErrorAction Stop
                $dp = @{ Identity = (Get-ADDomain -ErrorAction Stop); MinPasswordLength = $minLength; MinPasswordAge = [timespan]::FromDays($targets.MinimumPasswordAge); PasswordHistoryCount = $targets.PasswordHistorySize
                         ComplexityEnabled = $true; ReversibleEncryptionEnabled = $false; LockoutThreshold = $targets.LockoutBadCount; LockoutObservationWindow = [timespan]::FromMinutes($targets.ResetLockoutCount)
                         LockoutDuration = [timespan]::FromMinutes([Math]::Max(0, $targets.LockoutDuration)); ErrorAction = 'Stop' }
                if (-not $deferAge) { $dp.MaxPasswordAge = [timespan]::FromDays($targets.MaximumPasswordAge) }
                Set-ADDefaultDomainPasswordPolicy @dp
                $now = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
                if ($now.MinPasswordLength -ne $minLength -or $now.LockoutThreshold -ne $targets.LockoutBadCount) { throw "the domain still says minimum length $($now.MinPasswordLength), lockout $($now.LockoutThreshold)" }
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
    # After -ReviewedPasswordAge an old password is too old at once. For people that is right: they choose a new one. An account that a web site,
    # a service or your own sign-in uses would stop working (The New York Times: HTTP 401, -10 points). It keeps its password; only the age starts again.
    if ($ReviewedPasswordAge) { foreach ($n in @($usedAccounts.Keys | Sort-Object)) {
        if ($expiredBefore -contains $n -or -not (Test-PasswordExpired $n)) { continue }
        Clear-NeverExpires $n
    } }
    # An account that something signs in with must not have lost its sign-in through this run
    $expiredNow = @($usedAccounts.Keys | Where-Object { Test-PasswordExpired $_ })
    foreach ($n in $expiredNow) { if ($expiredBefore -notcontains $n) { Say "  FAILED: the password of $n ($($usedAccounts[$n])) counts as expired now. Give it a new one, also where it is saved." 'Red' } }
    if ($webBefore.Count) {
        trap { Step-Error $_; continue }
        # A running worker process keeps its old sign-in, so start fresh ones: this is what happens after a restart
        foreach ($ap in Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | Where-Object { [string]$_.State -eq 'Started' }) {
            $who = ("$($ap.processModel.userName)" -split '\\')[-1]
            if ($who -and $expiredNow -contains $who) { Hold "restarting the web pool $($ap.Name)" "Its account $who has an expired password, so the pool would not come back."; continue }
            try { Restart-WebAppPool $ap.Name -ErrorAction Stop } catch { Say "  FAILED: recycle $($ap.Name) - $($_.Exception.Message)" 'Red' }
        }
        Start-Sleep -Seconds 3
        try { Compare-WebAnswers $webBefore (Get-AllWebAnswers) } catch { Say "  FAILED: the web sites could not be checked again: $($_.Exception.Message)" 'Red' }
        Say '  Check the web sites once more AFTER the reboot (Audit.ps1 shows what each one answers).' 'Yellow'
    }
    Say "Log and backups: $backup" 'Cyan'
}
Show-Unfinished
Say 'Next steps (manual, README-driven): services, users (Users.ps1), unwanted software, prohibited files, app updates, persistence found by Audit.ps1.' 'Cyan'
Say 'Check the score report now. If points went DOWN, compare with the backup and undo the last section.' 'Cyan'
Say 'Reboot when convenient (LSA protection and feature removal finish on reboot).' 'Cyan'
if (-not $DryRun) {
    if ($script:held.Count) { Say "HELD BACK ($($script:held.Count)): everything else ran. Search the lines above for the reasons:" 'Yellow'; foreach ($h in $script:held) { Say "  - $h" 'Yellow' } }
    if ($script:failures) { Say "FAILED: $script:failures step(s). The others ran. Search the log for FAILED." 'Red'; exit 1 }
    if ($script:held.Count) { exit 2 }
}
if ($script:failures) { exit 1 }
exit 0
