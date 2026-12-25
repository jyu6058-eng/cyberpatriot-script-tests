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
     The whole list of unlisted accounts is shown first; answer "all" to delete
     every one that is left.

  Optional: -ResetPasswords  gives every authorized user except you a new random
  password and saves the list to a file on your Desktop (so nobody is locked out).

  Windows Server 2022 version. Works on member/standalone servers (local
  accounts) and on domain controllers (AD accounts; admin = Administrators /
  Domain Admins / Enterprise Admins / Schema Admins, including members hidden
  through their primary group). Never touches you, krbtgt, the built-in
  Administrator, Guest, DefaultAccount or WDAGUtilityAccount. Stops on
  Windows 10/11 unless you add -Force.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ListFile,
    [switch]$Apply,
    [switch]$ResetPasswords,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell.' -ForegroundColor Red; exit 1 }
if (-not (Test-Path $ListFile)) { Write-Host "List file not found: $ListFile" -ForegroundColor Red; exit 1 }

$osInfo = Get-CimInstance Win32_OperatingSystem
$isDC  = ([int]$osInfo.ProductType -eq 2)
if ([int]$osInfo.ProductType -eq 1 -and -not $Force) {
    Write-Host "This Users.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation. Use the general version, or add -Force." -ForegroundColor Red
    exit 1
}
$me    = $env:USERNAME
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# ---------------------------------------------------------------- parse README list
$admins = New-Object System.Collections.Generic.List[string]
$users  = New-Object System.Collections.Generic.List[string]
$mode = ''; $noUsers = $false
$listText = Get-Content $ListFile -Raw
foreach ($raw in Get-Content $ListFile) {
    $line = ($raw.Trim() -replace '^[\u2022*\-]\s+', '').Trim()   # a copied bullet point
    if (-not $line -or $line.StartsWith('#')) { continue }
    # Headers: [admins] / [users], or the README's own lines: "Authorized Administrators:", "Authorized Administrators (user:password):",
    # "Domain Admins:", "Authorized Users:". The section title "Authorized Administrators and Users" is not a header.
    if ($line -match '^(?i)(\[(admins?|administrators?)\]|authorized\s+(domain\s+|local\s+)?admin(istrator)?s?\s*(\([^)]*\))?\s*:?|((domain|local|enterprise)\s+)?admin(istrator)?s\s*:)$') { $mode = 'admins'; continue }
    if ($line -match '^(?i)(\[users?\]|authorized\s+(standard\s+|domain\s+|local\s+)?users?\s*(\([^)]*\))?\s*:?|((standard|domain|regular|local)\s+)?users\s*:)$') { $mode = 'users'; continue }
    if ($line -match '^(?i)authorized\s+admin') { continue }
    # The next part of the README: everything after it is not a name
    if ($line -match '^(?i)(critical\s+services?|competition\s+(guidelines?|scenario|info(rmation)?)|forensics?\s+questions?|unique\s+identifier)\s*:?$') { $mode = 'end' }
    if ($mode -eq 'end' -or $line -match '^(?i)password') { continue }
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
    else { Write-Host "Line '$line' is above any [admins]/[users] header - ignored" -ForegroundColor Yellow }
}
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
if ($admins.Count -eq 0) { Write-Host 'No [admins] section found - stopping so nobody gets demoted by mistake.' -ForegroundColor Red; exit 1 }
$reportOnly = ($users.Count -eq 0 -and -not $noUsers)
if ($reportOnly) {
    Write-Host 'No standard user names in the list. Some READMEs authorise people by ROLE or department instead of by name, so unlisted accounts are shown with their description but NOT offered for deletion.' -ForegroundColor Yellow
    Write-Host 'If the README names its users, add them under [users]. If it really allows no standard users, write  none  under [users].' -ForegroundColor Yellow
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
$script:yesToRest = $false
function Ask([string]$q, [switch]$OfferAll) {
    if (-not $Apply) { return $false }
    if ($OfferAll -and $script:yesToRest) { Write-Host "$q yes (all)"; return $true }
    $a = Read-Host "$q $(if ($OfferAll) { '[y/N/all]' } else { '[y/N]' })"
    if ($OfferAll -and $a -match '^\s*all\s*$') { $script:yesToRest = $true; return $true }
    return ($a -match '^\s*(y|yes)\s*$')
}
# Makes a change, then CHECKS it: the green line and the count mean the new state was seen, not just that nothing complained.
function Change([string]$cpOkText, [scriptblock]$cpDo, [scriptblock]$cpCheck) {
    $cpWhy = ''
    try { $cpErr = @(& $cpDo 2>&1 | Where-Object { $_ -is [Management.Automation.ErrorRecord] }) | Select-Object -First 1; if ($cpErr) { $cpWhy = $cpErr.Exception.Message } } catch { $cpWhy = $_.Exception.Message }
    $cpOk = $false
    try { $cpOk = [bool](& $cpCheck) } catch { if (-not $cpWhy) { $cpWhy = $_.Exception.Message } }
    if ($cpOk) { $script:changes++; Write-Host "    $cpOkText" -ForegroundColor Green } else { $script:failed++; Write-Host "    FAILED (not $cpOkText)$(if ($cpWhy) { ": $("$cpWhy".Trim())" })" -ForegroundColor Red }
}
function Show-Unlisted([int]$unlisted, [int]$total) {
    if ($unlisted -ge 5 -and $unlisted -gt $total / 2) { Write-Host "    WARNING: $unlisted of $total accounts are not in your list. Is a part of the README missing from it? Check before you delete anyone." -ForegroundColor Red }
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
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom has an AD user MAGISTRATE): never touch
$script:changes = 0; $script:failed = 0
$deleted = New-Object 'System.Collections.Generic.HashSet[string]'   # SIDs deleted in this run
$created = New-Object 'System.Collections.Generic.List[string]'      # names created in this run
$listFailed = $false
$deskDir = [Environment]::GetFolderPath('Desktop')
if (-not $deskDir -or -not (Test-Path $deskDir)) { $deskDir = Join-Path $env:PUBLIC 'Desktop' }   # e.g. running as SYSTEM
$pwFile = Join-Path $deskDir ("CP-new-passwords-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

if (-not $isDC) {
    # ============================================================ LOCAL ACCOUNTS
    $local = Get-LocalUser
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544'
    $adminMembers = @()
    try { $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop }
    catch { Write-Host 'Get-LocalGroupMember failed (orphaned SID in Administrators?). Check with: net localgroup Administrators' -ForegroundColor Yellow }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    $missingNames = @($authorized | Where-Object { $n = $_; -not ($local | Where-Object { $_.Name -ieq $n }) })
    $people = @($local | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.Name -notmatch $engineUserRx })
    Show-Unlisted @($people | Where-Object { -not (In-List $_.Name $authorized) }).Count $people.Count
    $targets = @()
    foreach ($u in $local) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid) { continue }
        if ($u.Name -match $engineUserRx) { Write-Host "    $($u.Name): scoring engine account - leave it alone" -ForegroundColor DarkGray; continue }
        if (-not (In-List $u.Name $authorized)) {
            $la = Get-LookAlike $u.Name $u.FullName $missingNames
            if ($la) { Write-Host "[?] $($u.Name) may be README user '$la' under another name - check before deleting or creating anyone" -ForegroundColor Yellow; continue }
            if (In-ReadmeText $u.Name) { Write-Host "[?] $($u.Name) is not in the parsed lists but its name is in the README text - check by hand (not offered for deletion)" -ForegroundColor Yellow; continue }
            $use = Get-AppUse $u.Name
            if ($use) { Write-Host "[?] $($u.Name) $use$(if ($u.Description) { " ($($u.Description))" }) - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.Name)  (enabled: $($u.Enabled))$(if ($u.Description) { "  description: $($u.Description)" })" -ForegroundColor Red
            $targets += $u
        }
    }
    if (-not $reportOnly) { foreach ($u in $targets) {
        if (Ask "    Delete local user '$($u.Name)'?" -OfferAll) { Change 'deleted' { Remove-LocalUser -SID $u.SID -ErrorAction Stop; [void]$deleted.Add($u.SID.Value) } { -not (Get-LocalUser | Where-Object { $_.SID.Value -eq $u.SID.Value }) } }
    } }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($local | Where-Object { $_.Name -ieq $n })) {
            $twin = $local | Where-Object { -not (In-List $_.Name $authorized) -and (Get-LookAlike $_.Name $_.FullName @($n)) } | Select-Object -First 1
            if ($twin) { Write-Host "[?] $n does not exist, but '$($twin.Name)' looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
            if (Ask "    Create '$n' with a random password (saved to Desktop)?") {
                $pw = New-StrongPassword
                Change 'created' {
                    New-LocalUser -Name $n -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop | Out-Null
                    "$n`t$pw" | Out-File $pwFile -Append -Encoding UTF8
                    $created.Add($n)
                    net user "$n" /passwordreq:yes 2>&1 | Out-Null   # New-LocalUser leaves 'password not required' set
                    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $n -ErrorAction SilentlyContinue   # usually already a member
                } { Get-LocalUser | Where-Object { $_.Name -ieq $n } }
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
                Change 'removed' { Remove-LocalGroupMember -Group $adminGroup -Member $m -ErrorAction Stop } { -not (Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop | Where-Object { $_.SID -eq $m.SID }) }
                if ((In-List $short $users) -and -not (Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object { $_.SID -eq $m.SID })) { Change 'added to Users, so they can still sign in' { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $m.SID.Value -ErrorAction Stop } { Get-LocalGroupMember -SID 'S-1-5-32-545' -ErrorAction Stop | Where-Object { $_.SID -eq $m.SID } } }
            }
        }
    }
    $builtin = $local | Where-Object { $_.SID.Value -like '*-500' }
    if ($builtin -and $builtin.Enabled -and $builtin.SID.Value -ne $meSid -and -not (In-List $builtin.Name $authorized)) {
        $use = Get-AppUse $builtin.Name
        if ($use) { Write-Host "[?] the built-in Administrator '$($builtin.Name)' is enabled and $use - check it by hand" -ForegroundColor Yellow }
        else {
            Write-Host "[?] the built-in Administrator '$($builtin.Name)' is enabled but not in the README. It is usually turned off (you sign in as '$me')." -ForegroundColor Yellow
            if (Ask "    Disable '$($builtin.Name)'?") { Change 'disabled' { Disable-LocalUser -SID $builtin.SID -ErrorAction Stop } { -not (Get-LocalUser -SID $builtin.SID).Enabled } }
        }
    }
    foreach ($n in $admins) {
        $acct = $local | Where-Object { $_.Name -ieq $n }
        if ($acct -and -not ($adminMembers | Where-Object { $_.SID -eq $acct.SID })) {
            Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Administrators?") { Change 'added' { Add-LocalGroupMember -Group $adminGroup -Member $acct -ErrorAction Stop } { Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop | Where-Object { $_.SID -eq $acct.SID } } }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if (In-List $u.Name $authorized) {
            Write-Host "[?] $($u.Name) is disabled" -ForegroundColor Yellow
            if (Ask "    Enable '$($u.Name)'?") { Change 'enabled' { Enable-LocalUser -SID $u.SID -ErrorAction Stop } { (Get-LocalUser -SID $u.SID).Enabled } }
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
        if (Ask "Give every authorized user except '$me' a new random password (saved to $pwFile)?") {
            foreach ($u in Get-LocalUser | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SID.Value -ne $meSid -and (In-List $_.Name $authorized) -and -not (In-List $_.Name $created) }) {
                $use = Get-AppUse $u.Name; if ($use) { Write-Host "    $($u.Name) NOT changed: it $use, which has the old password saved. Change it in both places by hand." -ForegroundColor Yellow; continue }
                $pw = New-StrongPassword; $t0 = (Get-Date).AddSeconds(-5)
                Change "$($u.Name) changed" { Set-LocalUser -SID $u.SID -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop; "$($u.Name)`t$pw" | Out-File $pwFile -Append -Encoding UTF8 } { (Get-LocalUser -SID $u.SID).PasswordLastSet -ge $t0 }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}
else {
    # ============================================================ ACTIVE DIRECTORY
    Import-Module ActiveDirectory
    $adUsers = Get-ADUser -Filter * -Properties Enabled, Description
    function Get-Sam([string]$sam) { return @(Get-ADUser -Filter "SamAccountName -eq '$($sam.Replace("'", "''"))'" -Properties PasswordLastSet -ErrorAction Stop) }
    $adminGroups = 'Administrators','Domain Admins','Enterprise Admins','Schema Admins'

    Write-Host "`n--- AD users NOT in the README" -ForegroundColor Cyan
    $missingNames = @($authorized | Where-Object { $n = $_; -not ($adUsers | Where-Object { $_.SamAccountName -ieq $n }) })
    $people = @($adUsers | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SamAccountName -notmatch $engineUserRx })
    Show-Unlisted @($people | Where-Object { -not (In-List $_.SamAccountName $authorized) }).Count $people.Count
    $targets = @()
    foreach ($u in $adUsers) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $u.SamAccountName -ieq $me) { continue }
        if ($u.SamAccountName -match $engineUserRx) { Write-Host "    $($u.SamAccountName): scoring engine account - leave it alone" -ForegroundColor DarkGray; continue }
        if (-not (In-List $u.SamAccountName $authorized)) {
            $la = Get-LookAlike $u.SamAccountName $u.Name $missingNames
            if ($la) { Write-Host "[?] $($u.SamAccountName) ($($u.Name)) may be README user '$la' under another logon name - check before deleting or creating anyone" -ForegroundColor Yellow; continue }
            if (In-ReadmeText $u.SamAccountName) { Write-Host "[?] $($u.SamAccountName) is not in the parsed lists but its name is in the README text - check by hand (not offered for deletion)" -ForegroundColor Yellow; continue }
            if ($u.SamAccountName.EndsWith('$')) { Write-Host "[?] $($u.SamAccountName) ends in `$ - a trust account or a user disguised as one. Check in dsa.msc (Advanced Features) before deleting." -ForegroundColor Yellow; continue }
            $use = Get-AppUse $u.SamAccountName
            if ($use) { Write-Host "[?] $($u.SamAccountName) $use$(if ($u.Description) { " ($($u.Description))" }) - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.SamAccountName)  ($($u.Name), enabled: $($u.Enabled))$(if ($u.Description) { "  description: $($u.Description)" })" -ForegroundColor Red
            $targets += $u
        }
    }
    if (-not $reportOnly) { foreach ($u in $targets) {
        # "Access is denied" here usually means the object is protected from accidental deletion (dsa.msc > Advanced Features > Object tab)
        if (Ask "    Delete AD user '$($u.SamAccountName)'?" -OfferAll) { Change 'deleted' { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop; [void]$deleted.Add($u.SID.Value) } { @(Get-Sam $u.SamAccountName).Count -eq 0 } }
    } }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
            $twin = $adUsers | Where-Object { -not (In-List $_.SamAccountName $authorized) -and (Get-LookAlike $_.SamAccountName $_.Name @($n)) } | Select-Object -First 1
            if ($twin) { Write-Host "[?] $n does not exist in AD, but '$($twin.SamAccountName)' ($($twin.Name)) looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
            if (Ask "    Create AD user '$n' with a random password (saved to Desktop)?") {
                $pw = New-StrongPassword
                Change 'created' {
                    New-ADUser -Name $n -SamAccountName $n -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true -ErrorAction Stop
                    "$n`t$pw" | Out-File $pwFile -Append -Encoding UTF8
                    $created.Add($n)
                } { @(Get-Sam $n | Where-Object { $_.Enabled }).Count -eq 1 }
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
                    Change 'removed' {
                        if ($hidden) {
                            # A group cannot drop its primary-group members: move the primary group back to Domain Users first.
                            $du = Get-ADGroup -Identity "$((Get-ADDomain).DomainSID.Value)-513"
                            if (@((Get-ADGroup -Identity $du -Properties member).member) -notcontains $m.distinguishedName) { Add-ADGroupMember -Identity $du -Members $m -ErrorAction Stop }
                            Set-ADUser -Identity $m -Replace @{ primaryGroupID = 513 } -ErrorAction Stop
                        }
                        Remove-ADGroupMember -Identity $gName -Members $m -Confirm:$false -ErrorAction Stop
                    } { -not (Get-ADGroupMember -Identity $gName -ErrorAction Stop | Where-Object { $_.SID -eq $m.SID }) }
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
            if (Ask "    Add '$n' to Domain Admins?") { Change 'added' { Add-ADGroupMember -Identity 'Domain Admins' -Members $n -ErrorAction Stop } { Get-ADGroupMember -Identity 'Domain Admins' -ErrorAction Stop | Where-Object { $_.SamAccountName -ieq $n } } }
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
            if (Ask "    Enable '$($u.SamAccountName)'?") { Change 'enabled' { Enable-ADAccount -Identity $u -ErrorAction Stop } { (Get-ADUser -Identity $u.SID).Enabled } }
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
                $pw = New-StrongPassword; $t0 = (Get-Date).AddSeconds(-5)
                Change "$($u.SamAccountName) changed" { Set-ADAccountPassword -Identity $u -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop; "$($u.SamAccountName)`t$pw" | Out-File $pwFile -Append -Encoding UTF8 } { (Get-ADUser -Identity $u.SID -Properties PasswordLastSet).PasswordLastSet -ge $t0 }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}

Write-Host ''
if ($Apply) { Write-Host "$script:changes change(s) made$(if ($script:failed) { ", $script:failed FAILED" }). Check the score report." -ForegroundColor Cyan }
else { Write-Host 'Dry run: nothing changed. Re-run with -Apply to fix items one by one.' -ForegroundColor Cyan }
if (Test-Path $pwFile) { Write-Host "New passwords saved in $pwFile (delete this file before the round ends if the README treats it as sensitive)." -ForegroundColor Yellow }
