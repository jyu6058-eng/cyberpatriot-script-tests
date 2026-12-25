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
        [group Finance]         <- optional: a local group and who must be in it
        akim

     "name:password" lines work too; only the name is used. If the README really
     allows no standard users, write  none  under [users]. Without any names there,
     unlisted accounts are only reported, never offered for deletion: some READMEs
     authorise people by role (see each account's description), not by name.

  2. Run:   .\Users.ps1 -ListFile .\users.txt
     It prints: unauthorized users, missing users, people who are admins but
     should not be, authorized admins who are not admins, disabled authorized users.

  3. Run:   .\Users.ps1 -ListFile .\users.txt -Apply
     Same report, but it asks y/N before EACH change (delete user, remove from
     admin groups, add to Administrators, create a missing user, enable a user).

  Optional: -ResetPasswords  gives every authorized user except you a new random
  password and saves the list to a file on your Desktop (so nobody is locked out).

  Works on workstations/member servers (local accounts) and on domain
  controllers (AD accounts; admin = Administrators / Domain Admins /
  Enterprise Admins / Schema Admins). Never touches you, krbtgt, the built-in
  Administrator, Guest, DefaultAccount or WDAGUtilityAccount.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ListFile,
    [switch]$Apply,
    [switch]$ResetPasswords
)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell.' -ForegroundColor Red; exit 1 }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Host 'This is the 32-bit "Windows PowerShell (x86)". Close it and use the normal Windows PowerShell.' -ForegroundColor Red; exit 1 }
if (-not (Test-Path $ListFile)) { Write-Host "List file not found: $ListFile" -ForegroundColor Red; exit 1 }

$isDC  = ([int](Get-CimInstance Win32_OperatingSystem).ProductType -eq 2)
$me    = $env:USERNAME
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# ---------------------------------------------------------------- parse README list
$admins = New-Object System.Collections.Generic.List[string]
$users  = New-Object System.Collections.Generic.List[string]
$groups = [ordered]@{}   # [group NAME] sections
$mode = ''; $noUsers = $false
# Notepad saves UTF-8 without a mark, which Get-Content would read wrongly (names with accents)
try { $listText = (New-Object Text.UTF8Encoding($false, $true)).GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ListFile).ProviderPath)).TrimStart([char]0xFEFF) }
catch { $listText = Get-Content -LiteralPath $ListFile -Raw }
foreach ($raw in $listText -split "`r?`n") {
    $line = ($raw.Trim() -replace '^(?:[-*+]|[\u2022\u00B7\u25CF\u25AA])\s+', '').Trim()   # a copied bullet point
    if (-not $line -or $line.StartsWith('#')) { continue }
    if ($line -match '^(?i)\[group\s+(.+)\]$') { $mode = 'group:' + $Matches[1].Trim(); $groups[$mode.Substring(6)] = New-Object System.Collections.Generic.List[string]; continue }
    # Headers: [admins] / [users], or the README's own lines: "Authorized Administrators:", "Authorized Administrators (user:password):",
    # "Domain Admins:", "Authorized Users:". The section title "Authorized Administrators and Users" is not a header.
    if ($line -match '^(?i)(\[(admins?|administrators?)\]|authorized\s+(domain\s+|local\s+)?admin(istrator)?s?\s*(\([^)]*\))?\s*:?|((domain|local|enterprise)\s+)?admin(istrator)?s\s*:)$') { $mode = 'admins'; continue }
    if ($line -match '^(?i)(\[users?\]|authorized\s+(standard\s+|domain\s+|local\s+)?users?\s*(\([^)]*\))?\s*:?|((standard|domain|regular|local)\s+)?users\s*:)$') { $mode = 'users'; continue }
    if ($line -match '^(?i)authorized\s+admin') { $mode = ''; continue }   # says nothing about who of the next names is an admin
    # The next part of the README: everything after it is not a name
    if ($line -match '^(?i)(critical\s+services?|competition\s+(guidelines?|scenario|info(rmation)?)|forensics?\s+questions?|unique\s+identifier)\s*:?$') { $mode = 'end' }
    if ($mode -eq 'end' -or $line -match '^(?i)password') { continue }
    if ($line.EndsWith(':')) { if ($mode) { Write-Host "'$line' ends the list of names" -ForegroundColor Yellow }; $mode = ''; continue }
    if ($mode -eq 'users' -and $line -match '^(?i)\(?none\)?$') { $noUsers = $true; continue }
    # READMEs put notes in the list: "saturnalorbit (Hey, that's not...", "(I had to change it again - Ian)".
    # Keep the name before any comment; skip lines that cannot be an account name.
    $name = ($line -replace '(?i)\(you\)', '').Trim()
    if ($name -match '^[\(\[]') { continue }
    if ($name -match '^([^:]+?)\s*:\s*(\S.*)$') {   # frodo:Pa$$w0rd10   or   Username: frodo
        $left = $Matches[1]; $right = $Matches[2]
        if ($left -match '^(?i)(notes?|important|warning|hint|groups?|roles?|title|e-?mail|department|description|full ?name|https?)$') { continue }
        $name = if ($left -match '^(?i)(user( ?name)?|account( name)?|log(in|on)( name)?|name)$') { $right } else { $left }
    }
    $name = ($name -split '\s*[\(\[]', 2)[0].Trim()
    if (-not $name) { continue }
    if ($name -match '["/\\\[\]:;|=,+*?<>]' -or ($name -split '\s+').Count -gt 3) {
        Write-Host "Line '$line' does not look like an account name - ignored" -ForegroundColor Yellow; continue
    }
    if ($mode -eq 'admins') { if ($admins -inotcontains $name) { $admins.Add($name) } } elseif ($mode -eq 'users') { if ($users -inotcontains $name) { $users.Add($name) } }
    elseif ($mode) { $groups[$mode.Substring(6)].Add($name) }
    else { Write-Host "Line '$line' is not under an [admins]/[users] header - ignored" -ForegroundColor Yellow }
}
$users = @($users | Where-Object { $admins -notcontains $_ })   # in both lists = admin
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
Write-Host "  admins: $($admins -join ', ')`n  users:  $($users -join ', ')`n  Wrong or missing name? Fix the list file before you use -Apply." -ForegroundColor Cyan
if ($admins.Count -eq 0) { Write-Host 'No [admins] section found - stopping so nobody gets demoted by mistake.' -ForegroundColor Red; exit 1 }
$reportOnly = ($users.Count -eq 0 -and -not $noUsers)
if ($reportOnly) {
    Write-Host 'No standard user names in the list. Some READMEs authorise people by ROLE or department instead of by name, so unlisted accounts are shown with their description but NOT offered for deletion.' -ForegroundColor Yellow
    Write-Host 'If the README names its users, add them under [users]. If it really allows no standard users, write  none  under [users].' -ForegroundColor Yellow
}

function In-List([string]$n, $list) { return @($list | Where-Object { $_ -ieq $n }).Count -gt 0 }
# Safety net: an account named anywhere in the list file is never offered for deletion, even if it was not read as a name.
function In-ReadmeText([string]$n) { return $listText -match ('(?im)(^|[\s,])' + [regex]::Escape($n) + '($|[\s,(\[])') }
function Ask([string]$q) {
    if (-not $Apply) { return $false }
    $a = Read-Host "$q [y/N]"
    return ($a -match '^(y|yes)$')
}
function New-StrongPassword {
    $up = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; $lo = 'abcdefghijkmnopqrstuvwxyz'; $di = '23456789'; $sy = '!#%+=?@'
    $all = $up + $lo + $di + $sy
    $chars = @($up[(Get-Random -Maximum $up.Length)], $lo[(Get-Random -Maximum $lo.Length)], $di[(Get-Random -Maximum $di.Length)], $sy[(Get-Random -Maximum $sy.Length)])
    $chars += 1..12 | ForEach-Object { $all[(Get-Random -Maximum $all.Length)] }
    return -join ($chars | Sort-Object { Get-Random })
}
$skipRid = '-(500|501|502|503|504)$'   # Administrator, Guest, krbtgt, DefaultAccount, WDAGUtilityAccount
$appUserRx = '^(?i)(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET|MSOL_.*|HealthMailbox.*|SM_[0-9a-f]+|SQLServer.*User.*)$'   # accounts a program made for itself: IME_* is MailEnable (System Hardening 9), IUSR is IIS, MSOL_ is Entra Connect
$svcUsers = @{}   # account name -> the services that sign in with it
foreach ($sv in Get-CimInstance Win32_Service) { $who = "$($sv.StartName)"; if ($who -and $who -notmatch '^(?i)(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') { $who = ($who -split '\\')[-1] -replace '@.*$', ''; $svcUsers[$who] = "$($svcUsers[$who]) $($sv.Name)".Trim() } }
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
$iisUsers = Get-IisAccounts
function Get-AppUse([string]$acct) { if ($iisUsers.ContainsKey($acct)) { return "signs in for $($iisUsers[$acct])" }; if ($svcUsers.ContainsKey($acct)) { return "runs the service $($svcUsers[$acct])" }; if ($acct -match $appUserRx) { return "belongs to a program" }; return '' }
$changes = 0
$deleted = New-Object 'System.Collections.Generic.HashSet[string]'   # SIDs deleted in this run
$created = New-Object 'System.Collections.Generic.List[string]'      # names created in this run
$listFailed = $false
$desktop = [Environment]::GetFolderPath('Desktop'); if (-not $desktop) { $desktop = $env:USERPROFILE }
$pwFile = Join-Path $desktop ("CP-new-passwords-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
if ($Apply) {
    try { [IO.File]::WriteAllText($pwFile, ''); Remove-Item -LiteralPath $pwFile -Force -ErrorAction Stop }
    catch { Write-Host "Cannot write the password file $pwFile - stopping before anything is changed" -ForegroundColor Red; exit 1 }
}
# Runs one change and says what really happened. The action needs -ErrorAction Stop, or errors stay unseen.
function Try-Change([scriptblock]$action, [string]$ok) {
    try { & $action | Out-Null; Write-Host "    $ok" -ForegroundColor Green; $script:changes++; return $true }
    catch { Write-Host "    FAILED, nothing changed: $($_.Exception.Message)" -ForegroundColor Red; return $false }
}
function Save-Password([string]$name, [string]$pw) {
    try { "$name`t$pw" | Out-File $pwFile -Append -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Host "    could not write $pwFile - WRITE THIS DOWN: $name  $pw" -ForegroundColor Red }
}

if (-not $isDC) {
    # ============================================================ LOCAL ACCOUNTS
    $local = Get-LocalUser
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544'
    $adminMembers = @()
    try { $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop }
    catch {
        # one SID that cannot be resolved breaks the whole cmdlet; ADSI still lists everybody
        try {
            $machine = "$($local[0].SID.AccountDomainSid.Value)-"
            $adminMembers = @(([ADSI]"WinNT://$env:COMPUTERNAME/$($adminGroup.Name),group").Invoke('Members') | ForEach-Object {
                $get = { param($o, $p) $o.GetType().InvokeMember($p, 'GetProperty', $null, $o, $null) }
                $sid = New-Object Security.Principal.SecurityIdentifier([byte[]](& $get $_ 'objectSid'), 0)
                [pscustomobject]@{ Name = (& $get $_ 'Name'); SID = $sid; ObjectClass = (& $get $_ 'Class'); PrincipalSource = $(if ($sid.Value.StartsWith($machine)) { 'Local' } else { 'Other' }) }
            })
            Write-Host 'Administrators contains an account that no longer exists (shown below as S-1-5-21-...)' -ForegroundColor Yellow
        } catch { $listFailed = $true; Write-Host "Could not list the Administrators group ($($_.Exception.Message)) - check it in lusrmgr.msc" -ForegroundColor Red }
    }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    foreach ($u in $local) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid) { continue }
        if (-not (In-List $u.Name $authorized)) {
            if (In-ReadmeText $u.Name) { Write-Host "[?] $($u.Name) was not read as a name, but it is in your list file - check by hand (not offered for deletion)" -ForegroundColor Yellow; continue }
            $use = Get-AppUse $u.Name
            if ($use) { Write-Host "[?] $($u.Name) $use$(if ($u.Description) { " ($($u.Description))" }) - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.Name)  (enabled: $($u.Enabled))$(if ($u.Description) { "  description: $($u.Description)" })" -ForegroundColor Red
            if (-not $reportOnly -and (Ask "    Delete local user '$($u.Name)'?")) { if (Try-Change { Remove-LocalUser -SID $u.SID -ErrorAction Stop } 'deleted') { [void]$deleted.Add($u.SID.Value) } }
        }
    }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($local | Where-Object { $_.Name -ieq $n })) {
            Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
            if (Ask "    Create '$n' with a random password (saved to Desktop)?") {
                $pw = New-StrongPassword
                if (Try-Change { New-LocalUser -Name $n -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop } 'created') {
                    Save-Password $n $pw
                    $created.Add($n)
                    net user "$n" /passwordreq:yes | Out-Null   # New-LocalUser leaves 'password not required' set
                    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $n -ErrorAction SilentlyContinue   # usually already a member
                }
            }
        }
    }
    if ($created.Count) { $local = Get-LocalUser }   # so a created README admin is offered for Administrators below

    Write-Host "`n--- Administrators group" -ForegroundColor Cyan
    foreach ($m in $adminMembers) {
        $short = ($m.Name -split '\\')[-1]
        if ($m.SID.Value -match '-500$' -or $m.SID.Value -eq $meSid -or $deleted.Contains($m.SID.Value)) { continue }
        if ($m.PrincipalSource -ne 'Local' -and $m.ObjectClass -eq 'Group') { Write-Host "    group $($m.Name) is in Administrators (domain group - check it)" -ForegroundColor Yellow; continue }
        if (-not (In-List $short $admins)) {
            Write-Host "[!] $($m.Name) is an administrator but not a README admin" -ForegroundColor Red
            if (Ask "    Remove '$($m.Name)' from Administrators?") {
                # members are given as SID text: the cmdlets do not take a SID object
                $gone = Try-Change { Remove-LocalGroupMember -Group $adminGroup -Member $m.SID.Value -ErrorAction Stop } 'removed'
                if ($gone -and (In-List $short $users)) {   # without any group the user could not sign in
                    try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $m.SID.Value -ErrorAction Stop }
                    catch { if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { Write-Host "    FAILED to put $short in Users: $($_.Exception.Message)" -ForegroundColor Red } }
                }
            }
        }
    }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        $acct = $local | Where-Object { $_.Name -ieq $n }
        if ($acct -and -not ($adminMembers | Where-Object { $_.SID.Value -eq $acct.SID.Value })) {
            Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Administrators?") { [void](Try-Change { Add-LocalGroupMember -Group $adminGroup -Member $acct -ErrorAction Stop } 'added') }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if (In-List $u.Name $authorized) {
            Write-Host "[?] $($u.Name) is disabled" -ForegroundColor Yellow
            if (Ask "    Enable '$($u.Name)'?") { [void](Try-Change { Enable-LocalUser -SID $u.SID -ErrorAction Stop } 'enabled') }
        }
    }

    Write-Host "`n--- Other groups that grant power (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'S-1-5-32-555','S-1-5-32-551','S-1-5-32-580','S-1-5-32-578','S-1-5-32-556','S-1-5-32-547') {
        $grp = Get-LocalGroup -SID $g -ErrorAction SilentlyContinue
        if (-not $grp) { continue }
        $mem = Get-LocalGroupMember -Group $grp -ErrorAction SilentlyContinue
        if ($mem) { Write-Host ("    {0,-32} {1}" -f $grp.Name, (($mem.Name) -join ', ')) -ForegroundColor Yellow }
    }

    foreach ($gn in $groups.Keys) {
        Write-Host "`n--- Group '$gn' from your list" -ForegroundColor Cyan
        $grp = Get-LocalGroup -Name $gn -ErrorAction SilentlyContinue
        if (-not $grp) {
            Write-Host "[!] group '$gn' does not exist" -ForegroundColor Red
            if (-not (Ask "    Create group '$gn'?")) { continue }
            if (-not (Try-Change { New-LocalGroup -Name $gn -ErrorAction Stop } 'created')) { continue }
            $grp = Get-LocalGroup -Name $gn -ErrorAction SilentlyContinue
        }
        try { $mem = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop) } catch { Write-Host "    could not list it ($($_.Exception.Message)) - check it in lusrmgr.msc" -ForegroundColor Yellow; continue }
        foreach ($n in $groups[$gn]) {
            if (In-List $n @($mem | ForEach-Object { ($_.Name -split '\\')[-1] })) { continue }
            Write-Host "[!] $n is not in '$gn'" -ForegroundColor Red
            if (Ask "    Add '$n' to '$gn'?") { [void](Try-Change { Add-LocalGroupMember -Group $grp -Member $n -ErrorAction Stop } 'added') }
        }
        foreach ($m in $mem) {
            if ($m.SID.Value -eq $meSid -or $m.SID.Value -match '-500$' -or (In-List ($m.Name -split '\\')[-1] $groups[$gn])) { continue }   # never you
            Write-Host "[!] $($m.Name) is in '$gn' but not on your list" -ForegroundColor Red
            if (Ask "    Remove '$($m.Name)' from '$gn'?") { [void](Try-Change { Remove-LocalGroupMember -Group $grp -Member $m.SID.Value -ErrorAction Stop } 'removed') }
        }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if (Ask "Give every authorized user except '$me' a new random password (saved to $pwFile)?") {
            foreach ($u in Get-LocalUser | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SID.Value -ne $meSid -and (In-List $_.Name $authorized) -and -not (In-List $_.Name $created) }) {
                $use = Get-AppUse $u.Name; if ($use) { Write-Host "    $($u.Name) NOT changed: it $use, which has the old password saved. Change it in both places by hand." -ForegroundColor Yellow; continue }
                $pw = New-StrongPassword
                if (Try-Change { Set-LocalUser -SID $u.SID -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop } "$($u.Name) changed") { Save-Password $u.Name $pw }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}
else {
    # ============================================================ ACTIVE DIRECTORY
    Import-Module ActiveDirectory
    if ($groups.Count) { Write-Host 'The [group NAME] sections only work for local groups. On a domain controller check them in dsa.msc.' -ForegroundColor Yellow }
    $adUsers = Get-ADUser -Filter * -Properties Enabled, Description
    $adminGroups = 'Administrators','Domain Admins','Enterprise Admins','Schema Admins'

    Write-Host "`n--- AD users NOT in the README" -ForegroundColor Cyan
    foreach ($u in $adUsers) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $u.SamAccountName -ieq $me) { continue }
        if (-not (In-List $u.SamAccountName $authorized)) {
            if (In-ReadmeText $u.SamAccountName) { Write-Host "[?] $($u.SamAccountName) was not read as a name, but it is in your list file - check by hand (not offered for deletion)" -ForegroundColor Yellow; continue }
            $use = Get-AppUse $u.SamAccountName
            if ($use) { Write-Host "[?] $($u.SamAccountName) $use$(if ($u.Description) { " ($($u.Description))" }) - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.SamAccountName)  ($($u.Name), enabled: $($u.Enabled))$(if ($u.Description) { "  description: $($u.Description)" })" -ForegroundColor Red
            if (-not $reportOnly -and (Ask "    Delete AD user '$($u.SamAccountName)'?")) { if (Try-Change { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop } 'deleted') { [void]$deleted.Add($u.SID.Value) } }
        }
    }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
            Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
            if (Ask "    Create AD user '$n' with a random password (saved to Desktop)?") {
                $pw = New-StrongPassword
                if (Try-Change { New-ADUser -Name $n -SamAccountName $n -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true -ErrorAction Stop } 'created') { Save-Password $n $pw; $created.Add($n) }
                elseif (Get-ADUser -Filter 'SamAccountName -eq $n') { Write-Host "    '$n' does exist now, but disabled and without a password: set one in dsa.msc" -ForegroundColor Yellow }
            }
        }
    }
    if ($created.Count) { $adUsers = Get-ADUser -Filter * -Properties Enabled, Description }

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
                if (Ask "    Remove '$($m.SamAccountName)' from ${gName}?") { [void](Try-Change { Remove-ADGroupMember -Identity $gName -Members $m -Confirm:$false -ErrorAction Stop } 'removed') }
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
            if (Ask "    Add '$n' to Domain Admins?") { [void](Try-Change { Add-ADGroupMember -Identity 'Domain Admins' -Members $n -ErrorAction Stop } 'added') }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if (In-List $u.SamAccountName $authorized) {
            Write-Host "[?] $($u.SamAccountName) is disabled" -ForegroundColor Yellow
            if (Ask "    Enable '$($u.SamAccountName)'?") { [void](Try-Change { Enable-ADAccount -Identity $u -ErrorAction Stop } 'enabled') }
        }
    }

    Write-Host "`n--- Other powerful AD groups (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners','Remote Desktop Users','Remote Management Users') {
        $mem = $null; try { $mem = Get-ADGroupMember $g -ErrorAction Stop } catch {}
        if ($mem) { Write-Host ("    {0,-30} {1}" -f $g, (($mem.SamAccountName) -join ', ')) -ForegroundColor Yellow }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if (Ask "Give every authorized AD user except '$me' a new random password (saved to $pwFile)?") {
            foreach ($u in $adUsers | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SamAccountName -ine $me -and (In-List $_.SamAccountName $authorized) -and -not (In-List $_.SamAccountName $created) }) {
                $use = Get-AppUse $u.SamAccountName; if ($use) { Write-Host "    $($u.SamAccountName) NOT changed: it $use, which has the old password saved. Change it in both places by hand." -ForegroundColor Yellow; continue }
                $pw = New-StrongPassword
                if (Try-Change { Set-ADAccountPassword -Identity $u -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop } "$($u.SamAccountName) changed") { Save-Password $u.SamAccountName $pw }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}

Write-Host ''
if ($Apply) { Write-Host "$changes change(s) made. Check the score report." -ForegroundColor Cyan }
else { Write-Host 'Dry run: nothing changed. Re-run with -Apply to fix items one by one.' -ForegroundColor Cyan }
if (Test-Path $pwFile) { Write-Host "New passwords saved in $pwFile (delete this file before the round ends if the README treats it as sensitive)." -ForegroundColor Yellow }
