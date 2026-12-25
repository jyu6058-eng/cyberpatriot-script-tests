<#
.SYNOPSIS
  Compare the machine's users and admins with the README. Dry run by default.

.DESCRIPTION
  1. Make a text file (for example users.txt) and paste the README lists in it.
     The README's own headers work as-is ("Authorized Administrators:" and
     "Authorized Users:"), or use [admins] / [users]:

        [admins]
        jsmith (you)
        password: Hunter2!      <- lines starting with "password" are ignored
        mlee
        [users]
        akim
        bwong

  2. Run (elevated; START-HERE does this for you):
       powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Users.ps1 -ListFile .\users.txt
     -NoProfile stops a planted PowerShell profile from running in the script.
     It prints: unauthorized users, missing users, people who are admins but
     should not be, authorized admins who are not admins, disabled authorized users.

  3. Run:   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Users.ps1 -ListFile .\users.txt -Apply
     Same report, but it asks y/N before EACH change (delete user, remove from
     admin groups, add to Administrators, create a missing user, enable a user).
     An unauthorized account that runs a service gets a warning first (deleting
     it stops that service: check the README critical services).

  Or let the script read the README itself (instead of -ListFile, not together with it):
       powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Users.ps1 -Readme auto
       powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Users.ps1 -Readme C:\Users\me\Desktop\README.html
     -Readme runs Read-Readme.ps1 (same folder) every time, so an old parsed list is never used. "auto"
     searches the Desktops, C:\aeacus and C:\CyberPatriot; a path reads that file (.html .htm .txt .url
     .lnk). It prints what it read, then everything goes on exactly as with -ListFile. If the README
     cannot be read safely (no admin list, README files that disagree, ...) it stops and changes nothing.
     It also stops before offering any change when a README name is under both lists, a DOMAIN\name is for
     another domain than this computer's, a README domain account has a local account of the same name on
     this member server, or the README names a local account (COMPUTER\name) on a domain controller.
     Add -AllowOnline only if the README is a web page (.url) and you agree to read it from the internet.

  Optional: -ResetPasswords  gives every authorized user except you a new random
  password and saves the list to a file on your Desktop (so nobody is locked out).
  Accounts that run a service are skipped (a new password would stop the service
  at its next start): change those by hand, in services.msc too.

  Optional: -DisableInstead  DISABLE unauthorized accounts instead of deleting
  them (keeps the SID, files and group links so it can be undone). CyberPatriot
  scores REMOVING unauthorized users, so delete stays the default in a round;
  use this on real machines.

  New passwords: 16 characters from the Windows crypto RNG, with upper case,
  lower case, digit and symbol, never containing the account name (meets the
  14-character complexity policy Harden sets). The password file gets its own
  ACL (only Administrators, SYSTEM and you can open it). With no Desktop (for
  example running as SYSTEM) it goes to a new C:\ProgramData\CP-Private-<date>
  folder that only Administrators and SYSTEM can open, never the Public Desktop.
  If the file cannot be made, no password is set.

  Windows Server 2022 version. Works on member/standalone servers (local
  accounts) and on domain controllers (AD accounts; admin = Administrators /
  Domain Admins / Enterprise Admins / Schema Admins, including members hidden
  through their primary group). Never touches you, krbtgt, the built-in
  Administrator, Guest, DefaultAccount or WDAGUtilityAccount. Stops on
  Windows 10/11 unless you add -Force.
#>
[CmdletBinding(DefaultParameterSetName = 'List')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'List')][string]$ListFile,
    [Parameter(Mandatory = $true, ParameterSetName = 'Readme')][string]$Readme,      # a README path, or 'auto'
    [Parameter(ParameterSetName = 'Readme')][switch]$AllowOnline,                     # passed on to Read-Readme.ps1
    [switch]$Apply,
    [switch]$ResetPasswords,
    [switch]$DisableInstead,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
# Hostile images can put a fake net.exe (or a fake LocalAccounts / ActiveDirectory module) in a folder that is
# searched first. For this PowerShell process (its own one when started with -File), search Windows' own folders first.
$sys32 = [Environment]::SystemDirectory
$env:Path = "$sys32;$(Split-Path $sys32 -Parent);$sys32\Wbem;$sys32\WindowsPowerShell\v1.0\;$env:Path"
$env:PSModulePath = "$sys32\WindowsPowerShell\v1.0\Modules;$env:PSModulePath"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell.' -ForegroundColor Red; exit 1 }
if ($PSCmdlet.ParameterSetName -eq 'List' -and -not (Test-Path $ListFile)) { Write-Host "List file not found: $ListFile" -ForegroundColor Red; exit 1 }

$osInfo = Get-CimInstance Win32_OperatingSystem
$isDC  = ([int]$osInfo.ProductType -eq 2)
if ([int]$osInfo.ProductType -eq 1 -and -not $Force) {
    Write-Host "This Users.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation. Use the general version, or add -Force." -ForegroundColor Red
    exit 1
}
$me    = $env:USERNAME
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# ---------------------------------------------------------------- -Readme: read the README now
# Read-Readme.ps1 runs every time (an old parsed file is never reused) and writes into a new private temp folder
# (Administrators, SYSTEM and you). Its list file is then used exactly like -ListFile. Any failure: stop, nothing changed.
$rdDir = $null
$readmeQual = $null   # -Readme: readme-parsed.json "qualifiedNames" (bare name -> DOMAIN\name)
if ($PSCmdlet.ParameterSetName -eq 'Readme') {
    $reader = Join-Path $PSScriptRoot 'Read-Readme.ps1'
    if (-not (Test-Path -LiteralPath $reader -PathType Leaf)) { Write-Host "Read-Readme.ps1 is missing next to Users.ps1 ($reader). Use -ListFile instead. Nothing was changed." -ForegroundColor Red; exit 1 }
    $rdDir = Join-Path ([IO.Path]::GetTempPath()) ('CP-Readme-' + [guid]::NewGuid().ToString('N'))
    try {
        $ds = New-Object Security.AccessControl.DirectorySecurity
        $ds.SetAccessRuleProtection($true, $false)
        foreach ($s in @('S-1-5-32-544', 'S-1-5-18', $meSid) | Select-Object -Unique) { $ds.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $s), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
        [void][IO.Directory]::CreateDirectory($rdDir, $ds)
    } catch { Write-Host "Could not create a temp folder for the README ($($_.Exception.Message)). Nothing was changed." -ForegroundColor Red; exit 1 }
    $rdArgs = @{ OutDir = $rdDir }
    if ($Readme -ine 'auto') { $rdArgs['Path'] = $Readme }
    if ($AllowOnline) { $rdArgs['AllowOnline'] = $true }
    $global:LASTEXITCODE = 0
    & $reader @rdArgs
    $rdCode = $LASTEXITCODE
    $ListFile = Join-Path $rdDir 'readme-parsed-users.txt'
    if ($rdCode -ne 0 -or -not (Test-Path -LiteralPath $ListFile -PathType Leaf)) {
        Remove-Item -LiteralPath $rdDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Read-Readme.ps1 could not read the README safely (exit code $rdCode). Nothing was changed." -ForegroundColor Red
        Write-Host 'Fix what it says above, or paste the README lists into a file and use -ListFile.' -ForegroundColor Red
        exit $(if ($rdCode) { $rdCode } else { 1 })
    }
    try { $readmeQual = ([IO.File]::ReadAllText((Join-Path $rdDir 'readme-parsed.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop).qualifiedNames }
    catch {
        Remove-Item -LiteralPath $rdDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Could not read readme-parsed.json from Read-Readme.ps1 ($($_.Exception.Message)). Nothing was changed." -ForegroundColor Red
        exit 1
    }
    Write-Host ''
}

# ---------------------------------------------------------------- parse README list
$admins = New-Object System.Collections.Generic.List[string]
$users  = New-Object System.Collections.Generic.List[string]
$mode = ''
$listText = Get-Content $ListFile -Raw
foreach ($raw in Get-Content $ListFile) {
    $line = $raw.Trim()
    if (-not $line -or $line.StartsWith('#')) { continue }
    # Headers: [admins] / [users], or the README's own "Authorized Administrators:" / "Authorized Users:" lines.
    # The section title "Authorized Administrators and Users" is not a header.
    if ($line -match '^(?i)(\[(admins?|administrators?)\]|authorized\s+admin(istrator)?s?\s*:?)$') { $mode = 'admins'; continue }
    if ($line -match '^(?i)(\[users?\]|authorized\s+users?\s*:?)$') { $mode = 'users'; continue }
    if ($line -match '^(?i)authorized\s+admin') { continue }
    if ($line -match '^(?i)password') { continue }
    # READMEs put notes in the list: "saturnalorbit (Hey, that's not...", "(I had to change it again - Ian)".
    # Keep the name before any comment; skip lines that cannot be an account name.
    $name = ($line -replace '\(you\)', '').Trim()
    if ($name -match '^[\(\[]') { continue }
    $name = ($name -split '\s*[\(\[]', 2)[0].Trim()
    if (-not $name) { continue }
    if ($name -match '["/\\\[\]:;|=,+*?<>]' -or ($name -split '\s+').Count -gt 3) {
        Write-Host "Line '$line' does not look like an account name - ignored" -ForegroundColor Yellow; continue
    }
    if ($mode -eq 'admins') { $admins.Add($name) } elseif ($mode -eq 'users') { $users.Add($name) }
    else { Write-Host "Line '$line' is above any [admins]/[users] header - ignored" -ForegroundColor Yellow }
}
if ($rdDir) { Remove-Item -LiteralPath $rdDir -Recurse -Force -ErrorAction SilentlyContinue }   # -Readme: the parsed copy is not needed any more
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
if ($admins.Count -eq 0) { Write-Host 'No [admins] section found - stopping so nobody gets demoted by mistake.' -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------- -Readme: domain names in the README
# Before anything is offered: stop if a README name is under both lists, if a DOMAIN\name is for another domain
# (README domain is not this computer's DNS or NetBIOS domain), if a domain account has a LOCAL twin on a member
# server, or if the README names a local account (COMPUTER\name) on a DC. Read-Readme.ps1 itself already stopped
# when two README entries become the same logon name. Read-only checks.
$domainOnly = @()
if ($PSCmdlet.ParameterSetName -eq 'Readme') {
    $cs = Get-CimInstance Win32_ComputerSystem
    $dnsDom = [string]$cs.Domain
    $nbDom = @()
    if ($cs.PartOfDomain) {
        # NetBIOS name of this computer's own domain (not of trusted ones): from AD on a DC, else the Win32_NTDomain entry of its forest.
        if ($isDC) { try { Import-Module ActiveDirectory -ErrorAction Stop; $nbDom += [string](Get-ADDomain -ErrorAction Stop).NetBIOSName } catch { } }
        try {
            $nbDom += @(Get-CimInstance Win32_NTDomain -ErrorAction Stop | Where-Object {
                $f = "$($_.DnsForestName)".TrimEnd('.'); $_.DomainName -and $f -and ($dnsDom -ieq $f -or $dnsDom -like "*.$f") } | ForEach-Object { [string]$_.DomainName })
        } catch { }
        $nbDom = @($nbDom | Where-Object { $_ } | Select-Object -Unique)
    }
    $localNames = @()
    if (-not $isDC) {
        try { $localNames = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { $_.Name }) }
        catch { Write-Host "Could not read the local users ($($_.Exception.Message)). Nothing was changed." -ForegroundColor Red; exit 1 }
    }
    $readerPs1 = Join-Path $PSScriptRoot 'Read-Readme.ps1'
    $idc = & { . $readerPs1; Test-ReadmeIdentity $readmeQual @($admins) @($users) $env:COMPUTERNAME $dnsDom $nbDom ([bool]$cs.PartOfDomain) $isDC $localNames }
    if (@($idc.Stop).Count) {
        foreach ($m in $idc.Stop) { Write-Host $m -ForegroundColor Red }
        Write-Host 'Stopped before offering any change: the README names do not fit this computer. Nothing was changed.' -ForegroundColor Red
        Write-Host 'Check that this is the right README for this computer. If you know the right lists, paste them into a file and use -ListFile.' -ForegroundColor Red
        exit 2
    }
    $domainOnly = @($idc.DomainOnly)
    if ($domainOnly.Count) { Write-Host "README domain accounts (managed on the domain controller, never created here as local accounts): $($domainOnly -join ', ')" -ForegroundColor Yellow }
}

function In-List([string]$n, $list) { return @($list | Where-Object { $_ -ieq $n }).Count -gt 0 }
# Safety net: an account named anywhere in the README text is never offered for deletion, even if parsing missed it.
# A README name that is missing, and an extra account that shares a name part with it (stanley.stevenson vs
# mr.stevenson), may be one person renamed. Report both and let a human decide instead of delete + create.
function Get-LookAlike([string]$acct, [string]$display, $missing) {
    foreach ($n in $missing) {
        foreach ($t in @($n -split '[._\- ]' | Where-Object { $_.Length -ge 4 })) {
            if ($acct -match [regex]::Escape($t) -or $display -match [regex]::Escape($t)) { return $n }
        }
    }
    return $null
}
function In-ReadmeText([string]$n) { return $listText -match ('(?im)(^|[\s,])' + [regex]::Escape($n) + '($|[\s,(\[])') }
function Ask([string]$q) {
    if (-not $Apply) { return $false }
    $a = Read-Host "$q [y/N]"
    return ($a -match '^(y|yes)$')
}
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
function Get-RandomIndex([int]$n) {
    # 0..n-1 from the Windows crypto RNG. Bytes at or above the last whole multiple of n are thrown away (no modulo bias).
    $b = New-Object byte[] 1
    $limit = 256 - (256 % $n)
    do { $rng.GetBytes($b) } while ($b[0] -ge $limit)
    return [int]$b[0] % $n
}
function New-StrongPassword([string]$avoid = '') {
    # 16 characters (Harden sets minimum length 14 + complexity): one of each class, then a Fisher-Yates shuffle.
    # Complexity also rejects a password containing the account name or a 3+ letter part of the full name: retry then.
    $up = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; $lo = 'abcdefghijkmnopqrstuvwxyz'; $di = '23456789'; $sy = '!#%+=?@'
    $all = $up + $lo + $di + $sy
    $parts = @($avoid -split '[\s,.#_-]+' | Where-Object { $_.Length -ge 3 })
    do {
        $chars = [char[]](@($up[(Get-RandomIndex $up.Length)], $lo[(Get-RandomIndex $lo.Length)], $di[(Get-RandomIndex $di.Length)], $sy[(Get-RandomIndex $sy.Length)]) + @(1..12 | ForEach-Object { $all[(Get-RandomIndex $all.Length)] }))
        for ($i = $chars.Length - 1; $i -gt 0; $i--) { $j = Get-RandomIndex ($i + 1); $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t }
        $pw = -join $chars
    } while (@($parts | Where-Object { $pw.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count)
    return $pw
}
$skipRid = '-(500|501|502|503|504)$'   # Administrator, Guest, krbtgt, DefaultAccount, WDAGUtilityAccount
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom has an AD user MAGISTRATE): never touch
$changes = 0
$deleted = New-Object 'System.Collections.Generic.HashSet[string]'   # SIDs deleted in this run
$created = New-Object 'System.Collections.Generic.List[string]'      # names created in this run
$listFailed = $false
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$deskDir = [Environment]::GetFolderPath('Desktop')
# No Desktop (e.g. running as SYSTEM): NOT the Public Desktop (every user can read it) but a new folder that only
# Administrators and SYSTEM can open. Open-PwFile makes it, only when the first password is about to be set.
if (-not $deskDir -or -not (Test-Path -LiteralPath $deskDir)) { $deskDir = Join-Path $env:ProgramData "CP-Private-$stamp" }
$pwFile = Join-Path $deskDir "CP-new-passwords-$stamp.txt"
$pwReady = $false
function Open-PwFile {
    # Creates the password file before the first password is set, with its own ACL by SID (works in any language):
    # only Administrators, SYSTEM and you. Returns $false if that fails; then no password is set.
    if ($script:pwReady) { return $true }
    try {
        $sids = @('S-1-5-32-544', 'S-1-5-18', $meSid) | Select-Object -Unique
        if (-not (Test-Path -LiteralPath $deskDir)) {
            $ds = New-Object Security.AccessControl.DirectorySecurity
            $ds.SetAccessRuleProtection($true, $false)
            foreach ($s in $sids) { $ds.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $s), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
            [void][IO.Directory]::CreateDirectory($deskDir, $ds)
        }
        $fs = New-Object Security.AccessControl.FileSecurity
        $fs.SetAccessRuleProtection($true, $false)
        foreach ($s in $sids) { $fs.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $s), 'FullControl', 'Allow'))) }
        # CreateNew with the ACL in the same call: the file never exists with weaker rights, and a planted file is never reused.
        (New-Object IO.FileStream($pwFile, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::Read, 4096, [IO.FileOptions]::None, $fs)).Dispose()
        $script:pwReady = $true
    } catch { Write-Host "    Could not create the password file $pwFile ($($_.Exception.Message)) - no password set." -ForegroundColor Red }
    return $script:pwReady
}
function Save-Pw([string]$n, [string]$pw) {
    try { "$n`t$pw" | Out-File -LiteralPath $pwFile -Append -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Host "    Could not write $pwFile ($($_.Exception.Message)). WRITE THIS DOWN: $n  $pw" -ForegroundColor Red }
}
# Services that log on as an account stop when it is deleted, or at their next start after a password reset.
$svcAcct = @{}
foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
    $a = (("$($s.StartName)" -split '\\')[-1] -split '@')[0]
    if ($a) { $svcAcct[$a] = (@($svcAcct[$a], $s.Name) | Where-Object { $_ }) -join ', ' }
}

if (-not $isDC) {
    # ============================================================ LOCAL ACCOUNTS
    # If the account list cannot be read, stop: otherwise every README user would look "missing".
    try { $local = @(Get-LocalUser -ErrorAction Stop) }
    catch { Write-Host "Could not read the local users ($($_.Exception.Message)). Nothing was changed." -ForegroundColor Red; exit 1 }
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544'
    $adminMembers = @()
    try { $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop }
    catch {
        # Common on images: an orphaned SID (deleted account) in Administrators breaks Get-LocalGroupMember.
        # Read the members through ADSI instead, so unauthorized admins (and the orphaned SID) are still offered.
        Write-Host 'Get-LocalGroupMember failed (orphaned SID in Administrators?) - reading the group through ADSI instead. An orphaned SID shows as S-1-5-21-...' -ForegroundColor Yellow
        $machineSid = @($local | Where-Object { $_.SID.Value -match '-500$' })[0].SID.AccountDomainSid
        try {
            $adminMembers = @(foreach ($x in @(([ADSI]"WinNT://$([Environment]::MachineName)/$($adminGroup.Name),group").psbase.Invoke('Members'))) {
                $path = [string]$x.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $x, $null)
                $bytes = try { $x.GetType().InvokeMember('objectSid', 'GetProperty', $null, $x, $null) } catch { $null }
                $lp = New-Object Microsoft.PowerShell.Commands.LocalPrincipal((@(($path -replace '^WinNT://', '') -split '/') | Select-Object -Last 2) -join '\')
                $lp.SID = $(if ($bytes) { New-Object Security.Principal.SecurityIdentifier([byte[]]$bytes, 0) } else { New-Object Security.Principal.SecurityIdentifier(($path -split '/')[-1]) })
                $lp.ObjectClass = try { [string]$x.GetType().InvokeMember('Class', 'GetProperty', $null, $x, $null) } catch { '' }
                $lp.PrincipalSource = $(if ($lp.SID.AccountDomainSid -eq $machineSid) { 'Local' } else { 'Unknown' })
                $lp
            })
        } catch { $listFailed = $true; Write-Host "    ADSI failed too ($($_.Exception.Message)). Check with: net localgroup Administrators" -ForegroundColor Yellow }
    }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    $missingNames = @($authorized | Where-Object { $n = $_; -not ($local | Where-Object { $_.Name -ieq $n }) })
    foreach ($u in $local) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid) { continue }
        if ($u.Name -match $engineUserRx) { Write-Host "    $($u.Name): scoring engine account - leave it alone" -ForegroundColor DarkGray; continue }
        if (-not (In-List $u.Name $authorized)) {
            $la = Get-LookAlike $u.Name $u.FullName $missingNames
            if ($la) { Write-Host "[?] $($u.Name) may be README user '$la' under another name - check before deleting or creating anyone" -ForegroundColor Yellow; continue }
            if (In-ReadmeText $u.Name) { Write-Host "[?] $($u.Name) is not in the parsed lists but its name is in the README text - check by hand (not offered for deletion)" -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.Name)  (enabled: $($u.Enabled))" -ForegroundColor Red
            if ($svcAcct[$u.Name]) { Write-Host "    it runs service(s): $($svcAcct[$u.Name]) - deleting or disabling it stops them. Check the README critical services first." -ForegroundColor Yellow }
            if ($DisableInstead -and -not $u.Enabled) { Write-Host '    already disabled (-DisableInstead)' -ForegroundColor DarkGray }
            elseif (Ask "    $(if ($DisableInstead) { 'Disable' } else { 'Delete' }) local user '$($u.Name)'?") {
                try {
                    if ($DisableInstead) { Disable-LocalUser -SID $u.SID -ErrorAction Stop; Write-Host '    disabled' -ForegroundColor Green }
                    else { Remove-LocalUser -SID $u.SID -ErrorAction Stop; [void]$deleted.Add($u.SID.Value); Write-Host '    deleted' -ForegroundColor Green }
                    $changes++
                } catch { Write-Host "    FAILED: $($_.Exception.Message)" -ForegroundColor Red }
            }
        }
    }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($local | Where-Object { $_.Name -ieq $n })) {
            if (In-List $n $domainOnly) { Write-Host "[?] $n is a domain account in the README - not created as a local account here. Check it on the domain controller." -ForegroundColor Yellow; continue }
            $twin = $local | Where-Object { -not (In-List $_.Name $authorized) -and (Get-LookAlike $_.Name $_.FullName @($n)) } | Select-Object -First 1
            if ($twin) { Write-Host "[?] $n does not exist, but '$($twin.Name)' looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
            if ((Ask "    Create '$n' with a random password (saved to $pwFile)?") -and (Open-PwFile)) {
                $pw = New-StrongPassword $n
                try {
                    New-LocalUser -Name $n -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop | Out-Null
                    Save-Pw $n $pw
                    net user "$n" /passwordreq:yes | Out-Null   # New-LocalUser leaves 'password not required' set
                    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $n -ErrorAction SilentlyContinue   # usually already a member
                    $created.Add($n)
                    Write-Host '    created' -ForegroundColor Green; $changes++
                } catch { Write-Host "    FAILED: $($_.Exception.Message)" -ForegroundColor Red }
            }
        }
    }

    Write-Host "`n--- Administrators group" -ForegroundColor Cyan
    foreach ($m in $adminMembers) {
        $short = ($m.Name -split '\\')[-1]
        if ($m.SID.Value -match '-500$' -or $m.SID.Value -eq $meSid -or $deleted.Contains($m.SID.Value)) { continue }
        if ($m.PrincipalSource -ne 'Local' -and $m.ObjectClass -eq 'Group') { Write-Host "    group $($m.Name) is in Administrators (domain group - check it)" -ForegroundColor Yellow; continue }
        if (-not (In-List $short $admins)) {
            Write-Host "[!] $($m.Name) is an administrator but not a README admin" -ForegroundColor Red
            if (Ask "    Remove '$($m.Name)' from Administrators?") {
                try {
                    Remove-LocalGroupMember -Group $adminGroup -Member $m -ErrorAction Stop
                    # -Member $m (a LocalPrincipal): a bare SecurityIdentifier does not convert, so the user was left in no group.
                    if ((In-List $short $users) -and -not (Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object { $_.SID -eq $m.SID })) { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $m }
                    Write-Host '    removed' -ForegroundColor Green; $changes++
                } catch { Write-Host "    FAILED: $($_.Exception.Message)" -ForegroundColor Red }
            }
        }
    }
    if ($listFailed) { Write-Host '    Skipping the "missing admin" check because Administrators could not be read.' -ForegroundColor Yellow }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        $acct = $local | Where-Object { $_.Name -ieq $n }
        if ($acct -and -not ($adminMembers | Where-Object { $_.SID -eq $acct.SID })) {
            Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Administrators?") { Add-LocalGroupMember -Group $adminGroup -Member $acct; Write-Host '    added' -ForegroundColor Green; $changes++ }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if (In-List $u.Name $authorized) {
            Write-Host "[?] $($u.Name) is disabled" -ForegroundColor Yellow
            if (Ask "    Enable '$($u.Name)'?") { Enable-LocalUser -SID $u.SID; Write-Host '    enabled' -ForegroundColor Green; $changes++ }
        }
    }

    Write-Host "`n--- Other groups that grant power (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'S-1-5-32-555','S-1-5-32-551','S-1-5-32-580','S-1-5-32-578','S-1-5-32-556','S-1-5-32-547') {
        $grp = Get-LocalGroup -SID $g -ErrorAction SilentlyContinue
        if (-not $grp) { continue }
        $mem = Get-LocalGroupMember -Group $grp -ErrorAction SilentlyContinue
        if ($mem) { Write-Host ("    {0,-32} {1}" -f $grp.Name, (($mem.Name) -join ', ')) -ForegroundColor Yellow }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if ((Ask "Give every authorized user except '$me' a new random password (saved to $pwFile)?") -and (Open-PwFile)) {
            foreach ($u in Get-LocalUser | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SID.Value -ne $meSid -and (In-List $_.Name $authorized) -and -not (In-List $_.Name $created) }) {
                if ($svcAcct[$u.Name]) { Write-Host "    $($u.Name) NOT changed: it runs service(s) $($svcAcct[$u.Name]), which would fail at their next start. Change it by hand (services.msc too)." -ForegroundColor Yellow; continue }
                $pw = New-StrongPassword "$($u.Name) $($u.FullName)"
                try {
                    Set-LocalUser -SID $u.SID -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop
                    Save-Pw $u.Name $pw
                    Write-Host "    $($u.Name) changed" -ForegroundColor Green; $changes++
                } catch { Write-Host "    $($u.Name) NOT changed: $($_.Exception.Message)" -ForegroundColor Red }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}
else {
    # ============================================================ ACTIVE DIRECTORY
    # If AD cannot be read (module missing, ADWS service stopped), stop: otherwise every README user would look "missing".
    try { Import-Module ActiveDirectory -ErrorAction Stop; $adUsers = @(Get-ADUser -Filter * -Properties Enabled -ErrorAction Stop) }
    catch { Write-Host "Could not read the AD users ($($_.Exception.Message)). Is the 'Active Directory Web Services' (ADWS) service running? Nothing was changed." -ForegroundColor Red; exit 1 }
    $adminGroups = 'Administrators','Domain Admins','Enterprise Admins','Schema Admins'

    Write-Host "`n--- AD users NOT in the README" -ForegroundColor Cyan
    $missingNames = @($authorized | Where-Object { $n = $_; -not ($adUsers | Where-Object { $_.SamAccountName -ieq $n }) })
    foreach ($u in $adUsers) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $u.SamAccountName -ieq $me) { continue }
        if ($u.SamAccountName -match $engineUserRx) { Write-Host "    $($u.SamAccountName): scoring engine account - leave it alone" -ForegroundColor DarkGray; continue }
        if (-not (In-List $u.SamAccountName $authorized)) {
            $la = Get-LookAlike $u.SamAccountName $u.Name $missingNames
            if ($la) { Write-Host "[?] $($u.SamAccountName) ($($u.Name)) may be README user '$la' under another logon name - check before deleting or creating anyone" -ForegroundColor Yellow; continue }
            if (In-ReadmeText $u.SamAccountName) { Write-Host "[?] $($u.SamAccountName) is not in the parsed lists but its name is in the README text - check by hand (not offered for deletion)" -ForegroundColor Yellow; continue }
            if ($u.SamAccountName.EndsWith('$')) { Write-Host "[?] $($u.SamAccountName) ends in `$ - a trust account or a user disguised as one. Check in dsa.msc (Advanced Features) before deleting." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.SamAccountName)  ($($u.Name), enabled: $($u.Enabled))" -ForegroundColor Red
            if ($svcAcct[$u.SamAccountName]) { Write-Host "    it runs service(s) on this DC: $($svcAcct[$u.SamAccountName]) - deleting or disabling it stops them. Check the README critical services first." -ForegroundColor Yellow }
            if ($DisableInstead -and -not $u.Enabled) { Write-Host '    already disabled (-DisableInstead)' -ForegroundColor DarkGray }
            elseif (Ask "    $(if ($DisableInstead) { 'Disable' } else { 'Delete' }) AD user '$($u.SamAccountName)'?") {
                try {
                    if ($DisableInstead) { Disable-ADAccount -Identity $u -ErrorAction Stop; Write-Host '    disabled' -ForegroundColor Green }
                    else { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop; [void]$deleted.Add($u.SID.Value); Write-Host '    deleted' -ForegroundColor Green }
                    $changes++
                } catch { Write-Host "    FAILED: $($_.Exception.Message) (protected from accidental deletion? Check it in dsa.msc)" -ForegroundColor Red }
            }
        }
    }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
            $twin = $adUsers | Where-Object { -not (In-List $_.SamAccountName $authorized) -and (Get-LookAlike $_.SamAccountName $_.Name @($n)) } | Select-Object -First 1
            if ($twin) { Write-Host "[?] $n does not exist in AD, but '$($twin.SamAccountName)' ($($twin.Name)) looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
            if ((Ask "    Create AD user '$n' with a random password (saved to $pwFile)?") -and (Open-PwFile)) {
                $pw = New-StrongPassword $n
                try {
                    New-ADUser -Name $n -SamAccountName $n -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true -ErrorAction Stop
                    Save-Pw $n $pw
                    $created.Add($n)
                    Write-Host '    created' -ForegroundColor Green; $changes++
                } catch { Write-Host "    FAILED: $($_.Exception.Message) (check dsa.msc: the account may exist, disabled)" -ForegroundColor Red }
            }
        }
    }

    Write-Host "`n--- Admin group membership" -ForegroundColor Cyan
    foreach ($gName in $adminGroups) {
        $members = @()
        try { $members = Get-ADGroupMember -Identity $gName -ErrorAction Stop }
        catch { $listFailed = $true; Write-Host "    could not list $gName ($($_.Exception.Message)) - check it in dsa.msc" -ForegroundColor Yellow; continue }
        foreach ($m in $members) {
            if ($m.objectClass -eq 'group') { Write-Host "    $gName contains GROUP '$($m.SamAccountName)' - check who is inside it" -ForegroundColor Yellow; continue }
            if ($m.objectClass -ne 'user') { Write-Host "    $gName contains $($m.objectClass) '$($m.Name)'" -ForegroundColor Yellow; continue }
            if ($m.SID.Value -match '-500$' -or $m.SID.Value -eq $meSid -or $m.SamAccountName -ieq $me -or $deleted.Contains($m.SID.Value)) { continue }
            if (-not (In-List $m.SamAccountName $admins)) {
                Write-Host "[!] $($m.SamAccountName) is in $gName but is not a README admin" -ForegroundColor Red
                $grpObj = Get-ADGroup -Identity $gName
                $pgid = [int](Get-ADUser -Identity $m -Properties PrimaryGroupID).PrimaryGroupID
                $hidden = $pgid -eq [int]($grpObj.SID.Value -split '-')[-1]
                if ($hidden) { Write-Host "    (hidden member: $gName is its PRIMARY group, so it is not in the Members list)" -ForegroundColor Yellow }
                if (Ask "    Remove '$($m.SamAccountName)' from ${gName}?") {
                    if ($hidden) {
                        # A group cannot drop its primary-group members: move the primary group back to Domain Users first.
                        $du = Get-ADGroup -Identity "$((Get-ADDomain).DomainSID.Value)-513"
                        if (@((Get-ADGroup -Identity $du -Properties member).member) -notcontains $m.distinguishedName) { Add-ADGroupMember -Identity $du -Members $m }
                        Set-ADUser -Identity $m -Replace @{ primaryGroupID = 513 }
                    }
                    try { Remove-ADGroupMember -Identity $gName -Members $m -Confirm:$false -ErrorAction Stop; Write-Host '    removed' -ForegroundColor Green; $changes++ }
                    catch { Write-Host "    FAILED: $($_.Exception.Message)" -ForegroundColor Red }
                }
            }
        }
    }
    $da = @(); try { $da = Get-ADGroupMember 'Domain Admins' -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName } catch { $listFailed = $true }
    $ba = @(); try { $ba = Get-ADGroupMember 'Administrators' -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName } catch { $listFailed = $true }
    if ($listFailed) { Write-Host '    Skipping the "missing admin" check because a group could not be read. Check Domain Admins in dsa.msc.' -ForegroundColor Yellow }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        if ($n -ieq $me) { continue }
        if (($adUsers | Where-Object { $_.SamAccountName -ieq $n }) -and -not (In-List $n (@($da) + @($ba)))) {
            Write-Host "[!] README admin '$n' is not in Domain Admins or Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Domain Admins?") { Add-ADGroupMember -Identity 'Domain Admins' -Members $n; $changes++ }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    $disAuth = @($adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid -and (In-List $_.SamAccountName $authorized) })
    if ($authorized.Count -gt 3 -and $disAuth.Count -gt $authorized.Count / 2) {
        Write-Host "    $($disAuth.Count) of $($authorized.Count) README users are disabled. That is usually how the image was built (accounts made without passwords), not a vulnerability. Enable only the ones the README says must work." -ForegroundColor Yellow
    }
    foreach ($u in $adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if (In-List $u.SamAccountName $authorized) {
            Write-Host "[?] $($u.SamAccountName) is disabled" -ForegroundColor Yellow
            if (Ask "    Enable '$($u.SamAccountName)'?") { Enable-ADAccount -Identity $u; Write-Host '    enabled' -ForegroundColor Green; $changes++ }
        }
    }

    Write-Host "`n--- Other powerful AD groups (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners','Remote Desktop Users','Remote Management Users') {
        $mem = $null; try { $mem = Get-ADGroupMember $g -ErrorAction Stop } catch {}
        if ($mem) { Write-Host ("    {0,-30} {1}" -f $g, (($mem.SamAccountName) -join ', ')) -ForegroundColor Yellow }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if ((Ask "Give every authorized AD user except '$me' a new random password (saved to $pwFile)?") -and (Open-PwFile)) {
            foreach ($u in $adUsers | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SamAccountName -ine $me -and (In-List $_.SamAccountName $authorized) -and -not (In-List $_.SamAccountName $created) }) {
                if ($svcAcct[$u.SamAccountName]) { Write-Host "    $($u.SamAccountName) NOT changed: it runs service(s) $($svcAcct[$u.SamAccountName]) on this DC, which would fail at their next start. Change it by hand (services.msc too)." -ForegroundColor Yellow; continue }
                $pw = New-StrongPassword "$($u.SamAccountName) $($u.Name)"
                try {
                    Set-ADAccountPassword -Identity $u -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop
                    Save-Pw $u.SamAccountName $pw
                    Write-Host "    $($u.SamAccountName) changed" -ForegroundColor Green; $changes++
                } catch { Write-Host "    $($u.SamAccountName) NOT changed: $($_.Exception.Message)" -ForegroundColor Red }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}

Write-Host ''
if ($Apply) { Write-Host "$changes change(s) made. Check the score report." -ForegroundColor Cyan }
else { Write-Host 'Dry run: nothing changed. Re-run with -Apply to fix items one by one.' -ForegroundColor Cyan }
if (Test-Path -LiteralPath $pwFile) { Write-Host "New passwords saved in $pwFile (only Administrators, SYSTEM and you can open it; delete it before the round ends if the README treats it as sensitive)." -ForegroundColor Yellow }
