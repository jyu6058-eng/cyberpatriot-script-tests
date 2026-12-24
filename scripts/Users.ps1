<#
.SYNOPSIS
  Compare the machine's users and admins with the README. Dry run by default.

.DESCRIPTION
  1. Make a text file (for example users.txt) and paste the README lists in it.
     The README's own headers work as-is ("Authorized Administrators:" and
     "Authorized Users:"), or use [admins] / [users]:

        [admins]
        jsmith (you)
        password: (ignored)      <- lines starting with "password" are ignored
        mlee
        [users]
        akim
        bwong
        [group Finance]         <- optional: a local group and who must be in it
        akim

     "accountname:password" lines work too. Only the name is used. Use a bare
     account name instead of an ambiguous "Username: ..." label. If the README really
     allows no standard users, write  none  under [users]. Without any names there,
     unlisted accounts are only reported, never offered for deletion: some READMEs
     authorise people by role (see each account's description), not by name.

  2. Run:   .\Users.ps1 -ListFile .\users.txt
     It prints: unauthorized users, missing users, people who are admins but
     should not be, authorized admins who are not admins, disabled authorized users.

  3. Run:   .\Users.ps1 -ListFile .\users.txt -Apply
     Same report, but it asks y/N before EACH change (delete user, remove from
     admin groups, add to Administrators, create a missing user, enable a user).

  Keep AccountSafety.ps1 beside this script. Use exact account names, one per
  line. Check role lists, display names and incomplete sections by hand.

  -ResetPasswords offers to reset eligible authorized users except you.
  Before each create/reset, a pending recovery record is saved under Local
  AppData using Windows DPAPI and an operator-only ACL. The next record with
  the same id gives the outcome. A missing outcome, failed or unverified
  change needs manual review. Never assume a pending password took effect.
  To recover a pending entry as a SecureString on this PC as the same user,
  substitute the printed file path and the matching entry id, then use:

      $rows = Get-Content -LiteralPath $path -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json }
      $row = $rows | Where-Object { $_.id -eq $id -and $_.status -eq 'pending' }
      $password = ConvertTo-SecureString -String $row.protected

  Keep the file private until recovery is complete. Do not print the password.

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

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell.' -ForegroundColor Red; exit 1 }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Host 'This is the 32-bit "Windows PowerShell (x86)". Close it and use the normal Windows PowerShell.' -ForegroundColor Red; exit 1 }
if (-not (Test-Path $ListFile)) { Write-Host "List file not found: $ListFile" -ForegroundColor Red; exit 1 }

$isDC  = ([int](Get-CimInstance Win32_OperatingSystem).ProductType -eq 2)
$me    = $env:USERNAME
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

. "$PSScriptRoot\AccountSafety.ps1"

function Read-AccountList([string]$Text) {
    $admins = New-Object System.Collections.Generic.List[string]
    $users = New-Object System.Collections.Generic.List[string]
    $groups = [ordered]@{}
    $mode = ''; $none = $false; $unclear = $false
    foreach ($raw in $Text -split "`r?`n") {
        $line = ($raw.Trim() -replace '^(?:[-*+]|[\u2022\u00B7\u25CF\u25AA])\s+', '').Trim()
        if (-not $line -or $line.StartsWith('#') -or $line -match '^password\b') { continue }
        if ($line -match '^\[group\s+([^\[\]:]+)\]$') {
            $group = $Matches[1].Trim()
            if (-not $group -or $groups.Contains($group)) { $unclear = $true; $mode = ''; continue }
            $mode = 'group'
            $groups[$group] = New-Object System.Collections.Generic.List[string]
            continue
        }
        if ($line -match '^(\[admin(istrator)?s?\]|authorized\s+(domain\s+|local\s+)?admin(istrator)?s?\s*(\([^)]*\))?\s*:?|((domain|local|enterprise)\s+)?admin(istrator)?s\s*:)$') { $mode = 'admins'; continue }
        if ($line -match '^(\[users?\]|authorized\s+(standard\s+|domain\s+|local\s+)?users?(\s+on\s+this\s+(server|computer|machine))?\s*(\([^)]*\))?\s*:?|((standard|domain|regular|local)\s+)?users\s*:)$') { $mode = 'users'; continue }
        if ($line -match '^(critical\s+services?|competition\s+(guidelines?|scenario|info(rmation)?)|forensics?\s+questions?|unique\s+identifier)\s*:?$') { $mode = 'end'; continue }
        if ($mode -eq 'end') { continue }
        if (-not $mode -and $line -match '^authorized administrators and users:?$') { continue }
        if ($mode -eq 'users' -and $line -match '^\(?none\)?$') { $none = $true; continue }
        if ($mode -and $line.StartsWith('(')) { continue }
        # Never echo a rejected line. It may contain a pasted password.
        $name = ($line -split '\s*[\(\[]', 2)[0].Trim()
        if ($name -match '^([^:]+?)\s*:\s*(\S.*)$') {
            $name = $Matches[1]
            # "username: ..." could be either a label or a password pair.
            # Never use the right-hand side as a name in a prompt or report.
            if ($name -match '^(user( ?name)?|account( name)?|log(in|on)( name)?|name)$') {
                $unclear = $true; $mode = ''; continue
            }
        }
        # A multiword display name, group/role or unknown heading (even
        # without a colon) cannot unambiguously authorize the next account.
        if (-not $mode -or -not $name -or $line.EndsWith(':') -or $name -match '[\s"/\\\[\]:;|=,+*?<>]' -or
            $name -match '^(all|everyone|staff|employees?|departments?|members?|groups?|roles?|admins?|administrators?|users?|authorized|unauthorized|prohibited|software|applications?|services?|notes?|important|warning|hint|title|e-?mail|description|https?|none)$') {
            $unclear = $true; $mode = ''; continue
        }
        if ($mode -eq 'admins') { if ($admins -notcontains $name) { $admins.Add($name) } }
        elseif ($mode -eq 'users') { if ($users -notcontains $name) { $users.Add($name) } }
        else { $groups[$group].Add($name) }
    }
    if ($none -and $users.Count) { $unclear = $true }
    foreach ($group in $groups.Keys) {
        if (-not $groups[$group].Count -or $users -contains $group -or $admins -contains $group) { $unclear = $true }
    }
    [pscustomobject]@{ Admins=$admins.ToArray(); Users=@($users | Where-Object { $admins -notcontains $_ }); Groups=$groups; None=$none; Unclear=$unclear }
}

function Test-ListIncomplete($List, $Names) {
    if ($List.Unclear -or -not ($List.Admins | Where-Object { $Names -contains $_ })) { return $true }
    if ($List.None) { return $false }
    return -not ($List.Users | Where-Object { $Names -contains $_ })
}

function In-List([string]$n, $list) { return $list -contains $n }
function In-ReadmeText([string]$n) {
    return $n -and $listText -match ('(?<![\w.-])' + [regex]::Escape($n) + '(?![\w.-])')
}

function Get-UncertainNames($Accounts) {
    # Keep both sides of a possible rename. Never infer membership from a
    # fuzzy match, even if it is the only candidate.
    $guard = @{}
    $present = if ($isDC) { @($Accounts.SamAccountName) } else { @($Accounts.Name) }
    $missing = @($authorized | Where-Object { $present -notcontains $_ })
    foreach ($acct in $Accounts) {
        $name = if ($isDC) { $acct.SamAccountName } else { $acct.Name }
        $candidates = if ($isDC) { @($name,$acct.DisplayName,$acct.Name) } else { @($name,$acct.FullName) }
        if ($authorized -notcontains $name -and ($candidates | Where-Object { In-ReadmeText $_ })) { $guard[$name] = $true }
        foreach ($n in $missing) {
            foreach ($candidate in $candidates) {
                if (-not $candidate) { continue }
                $a = @($candidate -split '[\s._-]+')
                $b = @($n -split '[\s._-]+')
                if (($a -join '') -eq ($b -join '') -or
                    ($a.Count -gt 1 -and $a[0] -and "$($a[0][0])$($a[-1])" -eq $n) -or
                    ($b.Count -gt 1 -and $b[0] -and "$($b[0][0])$($b[-1])" -eq $candidate) -or
                    ($a | Where-Object { $_.Length -ge 3 -and $b -contains $_ })) {
                    $guard[$name] = $true; $guard[$n] = $true
                }
            }
        }
    }
    return $guard
}

function Get-AppUse([string]$acct) {
    if (Test-ReservedAccount $acct) { return 'is reserved' }
    if ($usedAccounts.ContainsKey($acct)) { return $usedAccounts[$acct] }
    if ($uncertain.Contains($acct)) { return 'may be a renamed or otherwise ambiguous README account' }
    return ''
}

function Ask([string]$q) {
    if (-not $Apply -or $reportOnly) { return $false }
    return (Read-Host "$q [y/N]") -match '^(y|yes)$'
}

function New-StrongPassword {
    # Append characters directly. Never pass a plaintext password to a cmdlet.
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnopqrstuvwxyz','23456789','!#%+=?@'
    $alphabet = $sets -join ''
    $password = [Security.SecureString]::new()
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = [byte[]]::new(24)
        $rng.GetBytes($bytes)
        for ($i=0; $i -lt $bytes.Length; $i++) {
            $pool = if ($i -lt 4) { $sets[$i] } else { $alphabet }
            $password.AppendChar($pool[$bytes[$i] % $pool.Length])
        }
        $password.MakeReadOnly()
        return $password
    } finally { $rng.Dispose() }
}

function Open-RecoveryFile([string]$Path, $Owner) {
    # Set the DACL at creation. Refuse existing paths, inherited rights,
    # redirected shares, and volumes that cannot enforce operator-only access.
    $ErrorActionPreference = 'Stop'
    if ($Path -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($Path.Substring(0,1)).DriveType -ne 'Fixed') { throw 'Local storage required' }
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($Owner)
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($Owner,'FullControl','Allow'))
    $rights = [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $stream = [IO.FileStream]::new($Path,'CreateNew',$rights,'None',4096,'WriteThrough',$acl)
    } else {
        $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path),'CreateNew',$rights,'None',4096,'WriteThrough',$acl)
    }
    try {
        $actual = if ($PSVersionTable.PSEdition -eq 'Desktop') { $stream.GetAccessControl() } else { [IO.FileSystemAclExtensions]::GetAccessControl($stream) }
        Confirm-RecoveryAcl $actual $Owner
        return $stream
    } catch { $stream.Dispose(); throw }
}

function Confirm-RecoveryAcl($actual, $Owner) {
    $sidType = [Security.Principal.SecurityIdentifier]
    $rules = @($actual.GetAccessRules($true,$true,$sidType))
    if (-not $actual.AreAccessRulesProtected -or $actual.GetOwner($sidType).Value -ne $Owner.Value -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $Owner.Value -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl') { throw 'Unsafe ACL' }
}

function Write-RecoveryRecord($Stream, $Record) {
    $line = ($Record | ConvertTo-Json -Compress -ErrorAction Stop) + "`r`n"
    $bytes = [Text.Encoding]::UTF8.GetBytes($line)
    $offset = $Stream.Length
    $Stream.Position = $offset
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush($true)
    $Stream.Position = $offset
    $read = [byte[]]::new($bytes.Length)
    $count = $Stream.Read($read, 0, $read.Length)
    if ($count -ne $bytes.Length -or -not [string]::Equals([Text.Encoding]::UTF8.GetString($read),$line,[StringComparison]::Ordinal)) { throw 'Recovery record not verified' }
}

function Invoke-PasswordChange([string]$Name, $Existing) {
    $ErrorActionPreference = 'Stop'
    $create = $null -eq $Existing
    $operation = if ($create) { 'create' } else { 'reset' }
    $sid = if (-not $create) { $Existing.SID.Value }
    $password = $null
    $entry = [ordered]@{ id=[guid]::NewGuid().ToString('N'); name=$Name; sid=$sid; operation=$operation; status='pending' }
    try {
        try {
            $password = New-StrongPassword
            $entry.protected = ConvertFrom-SecureString -SecureString $password -ErrorAction Stop
            $check = ConvertTo-SecureString -String $entry.protected -ErrorAction Stop
            if (-not $check.Length -or $check.Length -ne $password.Length) { throw 'Cannot recover password' }
            $check.Dispose()
            Write-RecoveryRecord $journal $entry
        } catch { throw "FAILED before $operation for $Name. Could not protect or verify recovery data. No password change attempted for this account." }

        $entry.Remove('protected')
        $entry.status = 'failed'
        try {
            if ($isDC) {
                if ($create) {
                    $createdAccount = New-ADUser -Name $Name -SamAccountName $Name -AccountPassword $password -Enabled $true -PassThru -ErrorAction Stop
                } else { Set-ADAccountPassword -Identity $sid -Reset -NewPassword $password -ErrorAction Stop | Out-Null }
            } elseif ($create) {
                $createdAccount = New-LocalUser -Name $Name -Password $password -ErrorAction Stop
            } else { Set-LocalUser -SID $sid -Password $password -ErrorAction Stop | Out-Null }
            $entry.status = 'unverified'
            # Verify the right account, newly enabled on creation, and a
            # changed password timestamp. Never test by attempting a logon.
            if ($isDC) {
                $after = Get-ADUser -Identity $Name -Properties PasswordLastSet -ErrorAction Stop
                $actual = $after.SamAccountName
            } else {
                $after = Get-LocalUser -Name $Name -ErrorAction Stop
                $actual = $after.Name
            }
            if ($actual -eq $Name -and $after.SID.Value -and $after.Enabled -and $after.PasswordLastSet -and
                (($create -and $createdAccount.SID.Value -eq $after.SID.Value) -or
                 (-not $create -and $after.SID.Value -eq $sid -and $after.PasswordLastSet -gt $Existing.PasswordLastSet))) {
                $entry.status = 'verified'
                $entry.sid = $after.SID.Value
            }
        } catch { } # Never send a provider error containing credentials to a transcript.
        try { Write-RecoveryRecord $journal $entry }
        catch { throw "FAILED to record the outcome for $Name. The password may have changed. Recover the pending entry in $pwFile before continuing." }
        if ($entry.status -ne 'verified') {
            Write-Host "    $($entry.status.ToUpperInvariant()) $operation for $Name. Check for a partial change. Recovery data is in $pwFile." -ForegroundColor Red
            $uncertain[$Name] = $true
            return $false
        }
        $script:changes++
        Write-Host "    $Name $operation verified" -ForegroundColor Green
        return $true
    } finally { if ($password) { $password.Dispose() } }
}

function Ensure-UsersMembership([string]$Sid) {
    # Do not demote if the fallback membership cannot be verified.
    $groupSid = 'S-1-5-32-545'
    try {
        if (-not (Get-LocalGroupMember -SID $groupSid -ErrorAction Stop | Where-Object { $_.SID.Value -eq $Sid })) {
            Add-LocalGroupMember -SID $groupSid -Member $Sid -ErrorAction Stop
            if (-not (Get-LocalGroupMember -SID $groupSid -ErrorAction Stop | Where-Object { $_.SID.Value -eq $Sid })) { throw 'Users membership not verified' }
        }
        return $true
    } catch { Write-Host '    FAILED to verify membership in Users. Check the account by hand.' -ForegroundColor Red; return $false }
}

function Try-Change([scriptblock]$action, [string]$ok) {
    try { & $action | Out-Null; Write-Host "    $ok" -ForegroundColor Green; $script:changes++; return $true }
    catch { Write-Host '    FAILED. Check the account or group before retrying.' -ForegroundColor Red; return $false }
}

# Read strictly, including UTF-8 without a BOM and Unicode files with a BOM.
try {
    $listText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ListFile -ErrorAction Stop).ProviderPath, [Text.UTF8Encoding]::new($false,$true))
    $list = Read-AccountList $listText
} catch { throw 'Cannot read the account list safely. Check its format and save it as UTF-8.' }
$admins = $list.Admins; $users = $list.Users; $groups = $list.Groups
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
$skipRid = '-(500|501|502|503|504)$'
$changes = 0
$deleted = New-Object 'System.Collections.Generic.HashSet[string]'
$created = New-Object 'System.Collections.Generic.List[string]'
$listFailed = $false

try {
    if ($isDC) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adUsers = @(Get-ADUser -Filter * -Properties Enabled,DisplayName,PasswordLastSet,UserPrincipalName,ServicePrincipalName -ErrorAction Stop)
        $accounts = $adUsers; $names = $adUsers.SamAccountName
    } else {
        $local = @(Get-LocalUser -ErrorAction Stop)
        $accounts = $local; $names = $local.Name
    }
    if (-not $accounts.Count) { throw 'Missing account list' }
    $usedAccounts = Get-AccountUse $accounts $isDC $env:COMPUTERNAME $meSid
} catch { throw 'Cannot verify accounts and their dependencies. Check users, services, tasks, IIS and sign-in settings before applying changes.' }
$uncertain = Get-UncertainNames $accounts
$reportOnly = Test-ListIncomplete $list $names
if ($reportOnly) {
    Write-Host 'Report only. Ambiguous or incomplete list. Accounts are NOT offered for deletion and no changes will be made.' -ForegroundColor Yellow
    Write-Host 'Use [admins] and [users] with exact account names. Use none alone under [users] only if the README explicitly allows no standard users.' -ForegroundColor Yellow
}

$journal = $null
if ($Apply -and -not $reportOnly) {
    try {
        $dir = [Environment]::GetFolderPath('LocalApplicationData')
        $pwFile = Join-Path $dir ("CP-account-recovery-{0}.jsonl" -f [guid]::NewGuid().ToString('N'))
        $journal = Open-RecoveryFile $pwFile ([Security.Principal.WindowsIdentity]::GetCurrent().User)
    } catch { throw 'Cannot create operator-only recovery storage. Stopped before any change.' }
    Write-Host "Protected recovery journal: $pwFile. Retain pending entries until every outcome is checked." -ForegroundColor Yellow
}

function Read-AdminMembers($local, $adminGroup) {
    $machine = "$($local[0].SID.AccountDomainSid.Value)-"
    return @(([ADSI]"WinNT://$env:COMPUTERNAME/$($adminGroup.Name),group").Invoke('Members') | ForEach-Object {
        $get = { param($o, $p) $o.GetType().InvokeMember($p, 'GetProperty', $null, $o, $null) }
        $sid = New-Object Security.Principal.SecurityIdentifier([byte[]](& $get $_ 'objectSid'), 0)
        [pscustomobject]@{ Name = (& $get $_ 'Name'); SID = $sid; ObjectClass = (& $get $_ 'Class'); PrincipalSource = $(if ($sid.Value.StartsWith($machine)) { 'Local' } else { 'Other' }) }
    })
}

function Invoke-LocalReview {
    # ============================================================ LOCAL ACCOUNTS
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $adminMembers = @()
    try { $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop }
    catch {
        # one SID that cannot be resolved breaks the whole cmdlet; ADSI still lists everybody
        try {
            $adminMembers = @(Read-AdminMembers $local $adminGroup)
            Write-Host 'Administrators contains an account that no longer exists (shown below as S-1-5-21-...)' -ForegroundColor Yellow
        } catch { $listFailed = $true; Write-Host "Could not list the Administrators group ($($_.Exception.Message)) - check it in lusrmgr.msc" -ForegroundColor Red }
    }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    foreach ($u in $local) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid) { continue }
        if (-not (In-List $u.Name $authorized)) {
            $use = Get-AppUse $u.Name
            if ($use) { Write-Host "[?] $($u.Name) $use - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.Name)  (enabled: $($u.Enabled))" -ForegroundColor Red
            if (-not $reportOnly -and (Ask "    Delete local user '$($u.Name)'?")) { if (Try-Change { Remove-LocalUser -SID $u.SID -ErrorAction Stop } 'deleted') { [void]$deleted.Add($u.SID.Value) } }
        }
    }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($local | Where-Object { $_.Name -ieq $n })) {
            if (Get-AppUse $n) { Write-Host "[?] $n may already have an account or dependency. Check by hand." -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
            if ((Ask "    Create '$n' with a protected random password?") -and (Invoke-PasswordChange $n $null)) {
                $created.Add($n)
                $new = Get-LocalUser -Name $n -ErrorAction Stop
                net user "$n" /passwordreq:yes | Out-Null
                if ($LASTEXITCODE -ne 0) { Write-Host "    FAILED to set password required for $n." -ForegroundColor Red }
                [void](Ensure-UsersMembership $new.SID.Value)
            }
        }
    }
    if ($created.Count) { $local = Get-LocalUser }   # so a created README admin is offered for Administrators below

    Write-Host "`n--- Administrators group" -ForegroundColor Cyan
    foreach ($m in $adminMembers) {
        $sid = $m.SID.Value
        if ($sid -match $skipRid -or $sid -eq $meSid -or $deleted.Contains($sid)) { continue }
        $member = $local | Where-Object { $_.SID.Value -eq $sid }
        if ($member) {
            if ((In-List $member.Name $admins) -or (Get-AppUse $member.Name)) { continue }
        } elseif (-not $sid -or $m.Name -ne $sid -or $sid -notmatch '^S-1-5-21-') {
            Write-Host "    Check non-local or group member $($m.Name) by hand." -ForegroundColor Yellow
            continue
        }
        Write-Host "[!] $($m.Name) is an administrator but not a README admin" -ForegroundColor Red
        if (Ask "    Remove '$($m.Name)' from Administrators?") {
            if ($member -and -not (Ensure-UsersMembership $sid)) { continue }
            [void](Try-Change { Remove-LocalGroupMember -Group $adminGroup -Member $sid -ErrorAction Stop } 'removed')
        }
    }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        if (Get-AppUse $n) { continue }
        $acct = $local | Where-Object { $_.Name -ieq $n -and $_.SID.Value -notmatch $skipRid }
        if ($acct -and -not ($adminMembers | Where-Object { $_.SID.Value -eq $acct.SID.Value })) {
            Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Administrators?") { [void](Try-Change { Add-LocalGroupMember -Group $adminGroup -Member $acct -ErrorAction Stop } 'added') }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if ((In-List $u.Name $authorized) -and -not (Get-AppUse $u.Name)) {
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
        # Built-in groups have special rules, especially Administrators
        # and Users. Do not bypass those rules through a custom section.
        if ($grp.SID.Value -match '^S-1-5-32-') { Write-Host '    Review built-in groups by hand.' -ForegroundColor Yellow; continue }
        try { $mem = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop) } catch { Write-Host '    Group unreadable. Check in lusrmgr.msc.' -ForegroundColor Yellow; continue }
        foreach ($n in $groups[$gn]) {
            $target = $local | Where-Object { $_.Name -eq $n }
            if (-not $target -or $target.SID.Value -match $skipRid -or (Get-AppUse $n) -or $deleted.Contains($target.SID.Value)) { continue }
            if ($mem | Where-Object { $_.SID.Value -eq $target.SID.Value }) { continue }
            Write-Host "[!] $n is not in '$gn'" -ForegroundColor Red
            if (Ask "    Add '$n' to '$gn'?") { [void](Try-Change { Add-LocalGroupMember -Group $grp -Member $target.SID.Value -ErrorAction Stop } 'added') }
        }
        foreach ($m in $mem) {
            $member = $local | Where-Object { $_.SID.Value -eq $m.SID.Value }
            if (-not $member -or $m.SID.Value -match $skipRid -or (Get-AppUse $member.Name) -or (In-List $member.Name $groups[$gn])) { continue }
            Write-Host "[!] $($m.Name) is in '$gn' but not on your list" -ForegroundColor Red
            if (Ask "    Remove '$($m.Name)' from '$gn'?") { [void](Try-Change { Remove-LocalGroupMember -Group $grp -Member $m.SID.Value -ErrorAction Stop } 'removed') }
        }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if (Ask "Give every authorized user except '$me' who is eligible a new protected random password?") {
            foreach ($u in (Get-LocalUser -ErrorAction Stop)) {
                $n = $u.Name
                if (-not $u.Enabled -or $u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $deleted.Contains($u.SID.Value) -or
                    -not (In-List $n $authorized) -or (In-List $n $created)) { continue }
                $use = Get-AppUse $n
                if ($use) { Write-Host "    $n NOT changed: it $use. Check by hand." -ForegroundColor Yellow; continue }
                [void](Invoke-PasswordChange $n $u)
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}
function Invoke-DomainReview {
    # ============================================================ ACTIVE DIRECTORY
    if ($groups.Count) { Write-Host 'The [group NAME] sections only work for local groups. On a domain controller check them in dsa.msc.' -ForegroundColor Yellow }
    $adminGroups = 'Administrators','Domain Admins','Enterprise Admins','Schema Admins'

    Write-Host "`n--- AD users NOT in the README" -ForegroundColor Cyan
    foreach ($u in $adUsers) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $u.SamAccountName -ieq $me) { continue }
        if (-not (In-List $u.SamAccountName $authorized)) {
            $use = Get-AppUse $u.SamAccountName
            if ($use) { Write-Host "[?] $($u.SamAccountName) $use - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.SamAccountName)  (enabled: $($u.Enabled))" -ForegroundColor Red
            if (-not $reportOnly -and (Ask "    Delete AD user '$($u.SamAccountName)'?")) { if (Try-Change { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop } 'deleted') { [void]$deleted.Add($u.SID.Value) } }
        }
    }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
            if (Get-AppUse $n) { Write-Host "[?] $n may already have an account or dependency. Check by hand." -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
            if ((Ask "    Create AD user '$n' with a protected random password?") -and (Invoke-PasswordChange $n $null)) { $created.Add($n) }
        }
    }
    if ($created.Count) { $adUsers = @(Get-ADUser -Filter * -Properties Enabled,DisplayName,PasswordLastSet,UserPrincipalName,ServicePrincipalName -ErrorAction Stop) }

    Write-Host "`n--- Admin group membership" -ForegroundColor Cyan
    foreach ($gName in $adminGroups) {
        $members = @()
        try { $members = Get-ADGroupMember -Identity $gName -ErrorAction Stop }
        catch { $listFailed = $true; Write-Host "    could not list $gName ($($_.Exception.Message)) - check it in dsa.msc" -ForegroundColor Yellow; continue }
        foreach ($m in $members) {
            if ($m.objectClass -eq 'group') { Write-Host "    $gName contains GROUP '$($m.SamAccountName)' - check who is inside it" -ForegroundColor Yellow; continue }
            if ($m.objectClass -ne 'user') { Write-Host "    $gName contains $($m.objectClass) '$($m.Name)'" -ForegroundColor Yellow; continue }
            if ($m.SID.Value -match $skipRid -or $m.SID.Value -eq $meSid -or $m.SamAccountName -ieq $me -or $deleted.Contains($m.SID.Value)) { continue }
            if (-not ($adUsers | Where-Object { $_.SID.Value -eq $m.SID.Value }) -or (Get-AppUse $m.SamAccountName)) { continue }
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
        if ($n -ieq $me -or (Get-AppUse $n)) { continue }
        if (($adUsers | Where-Object { $_.SamAccountName -ieq $n -and $_.SID.Value -notmatch $skipRid }) -and -not (In-List $n (@($da) + @($ba)))) {
            Write-Host "[!] README admin '$n' is not in Domain Admins or Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Domain Admins?") { [void](Try-Change { Add-ADGroupMember -Identity 'Domain Admins' -Members $n -ErrorAction Stop } 'added') }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if ((In-List $u.SamAccountName $authorized) -and -not (Get-AppUse $u.SamAccountName)) {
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
        if (Ask "Give every authorized AD user except '$me' who is eligible a new protected random password?") {
            foreach ($u in $adUsers) {
                $n = $u.SamAccountName
                if (-not $u.Enabled -or $u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $deleted.Contains($u.SID.Value) -or
                    -not (In-List $n $authorized) -or (In-List $n $created)) { continue }
                $use = Get-AppUse $n
                if ($use) { Write-Host "    $n NOT changed: it $use. Check by hand." -ForegroundColor Yellow; continue }
                [void](Invoke-PasswordChange $n $u)
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}

try {
    if ($isDC) { Invoke-DomainReview } else { Invoke-LocalReview }
} finally { if ($journal) { $journal.Dispose() } }

if ($Apply) { Write-Host "$changes change(s) made. Review any failed, unverified or pending entries." -ForegroundColor Cyan }
else { Write-Host 'Dry run: nothing changed. Check your list before using -Apply.' -ForegroundColor Cyan }
