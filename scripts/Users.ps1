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

     "accountname:password" and "Username: accountname" lines work too. Only the
     name is used. If the README really allows no standard users, write  none  under
     [users]. Without any names there, or with a line such as "All employees",
     unlisted accounts are only reported, never offered for deletion: some READMEs
     authorise people by role (see each account's description), not by name.
     Under [group NAME],  none  means that nobody may be in it.
     Lines that are not a name are skipped, and their line numbers are shown.

  2. Run:   .\Users.ps1 -ListFile .\users.txt
     It prints: unauthorized users, missing users, people who are admins but
     should not be, authorized admins who are not admins, disabled authorized users.

  3. Run:   .\Users.ps1 -ListFile .\users.txt -Apply
     Same report, but it asks y/N before EACH change (delete user, remove from
     admin groups, add to Administrators, create a missing user, enable a user).

  Use exact account names, one per line. Accounts that a service or web site
  signs in with are not offered for deletion. Accounts that a service, task or
  web site uses get no new password here. Everything else is offered, with a
  warning when something seems to use the account.

  -ResetPasswords offers to reset eligible authorized users except you.
  Before each create/reset, a pending recovery record is saved under Local
  AppData using Windows DPAPI and an operator-only ACL. The next record with
  the same id gives the outcome. A missing outcome, failed or unverified
  change needs manual review. Never assume a pending password took effect.

  To read the new password of one account, here akim: put its name in the first
  line and paste all of this in PowerShell, on this PC as the same Windows user.
  The last line shows the password.

      $name = 'akim'
      $secret = $null
      $files = "$env:LOCALAPPDATA\CP-account-recovery-*.jsonl"
      $rows = Get-ChildItem $files | Sort-Object LastWriteTime |
          Get-Content -Encoding UTF8 |
          ForEach-Object { $_ | ConvertFrom-Json }
      $done = $rows | Where-Object { $_.name -eq $name -and
          $_.status -eq 'verified' } | Select-Object -Last 1
      $row = $rows | Where-Object { $_.id -eq $done.id -and $_.protected }
      $secret = ConvertTo-SecureString $row.protected
      [Net.NetworkCredential]::new('', $secret).Password

  An error means that no change of this account was confirmed. With 'pending'
  instead of 'verified' you see the password that was tried last.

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

# ---- same in Harden.ps1 and Users.ps1: change both (tests/account-safety.ps1 compares them)
# Only compare identities in the account store this machine can change.
function Test-ReservedAccount([string]$Name) {
    return $Name -match '^(Magistrate|CyberPatriot|CyberPatriotScoringEngine|CCSClient)$'
}

function Get-IisAccounts {
    $path = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return }
    # Handle multiline attributes, XML escapes, single quotes and multiple
    # identities per line. Never report the XML or its password attributes.
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = 'Prohibit'
    $settings.XmlResolver = $null
    Read-IisAccounts ([Xml.XmlReader]::Create($path, $settings))
}

function Read-IisAccounts([Xml.XmlReader]$Reader) {
    try {
        $doc = [Xml.XmlDocument]::new()
        $doc.XmlResolver = $null
        $doc.Load($reader)
        foreach ($attr in $doc.SelectNodes('//@userName')) {
            if (-not $attr.Value -or $attr.Value -eq 'IUSR') { continue }
            $site = $attr.OwnerElement.SelectSingleNode('ancestor-or-self::location/@path | ancestor-or-self::site/@name')
            $reason = if ($site) { "the web site $($site.Value)" } else { 'IIS' }
            if ($attr.Value -match '^\[enc:') { [pscustomobject]@{ Problem="$reason signs in with an account name that is encrypted" }; continue }
            [pscustomobject]@{ Identity=$attr.Value; Reason="signs in for $reason" }
        }
    } finally { $reader.Dispose() }
}

# One thing that cannot be read must not hide the others: it comes back as a
# Problem. Gap = a whole source is missing, so nobody knows whom it needs.
function Get-AccountDependencies {
    $ErrorActionPreference = 'Stop'
    try {
        foreach ($sv in Get-CimInstance Win32_Service -ErrorAction Stop) {
            if ($sv.StartName -and $sv.StartName -notmatch '^(LocalSystem$|NT AUTHORITY\\|NT SERVICE\\)') {
                [pscustomobject]@{ Identity=$sv.StartName; Reason="runs the service $($sv.Name)" }
            }
        }
    } catch { [pscustomobject]@{ Problem='the services could not be read'; Gap='a service' } }
    try {
        foreach ($task in Get-ScheduledTask -ErrorAction Stop) {
            $type = [string]$task.Principal.LogonType
            if ($type -and $type -notmatch '^(Password|Interactive(Token)?OrPassword|1|6)$') { continue }
            if (-not $type -or -not $task.Principal.UserId) { [pscustomobject]@{ Problem="the scheduled task $($task.TaskName) does not say which account it uses" }; continue }
            [pscustomobject]@{ Identity=$task.Principal.UserId; Reason="runs the scheduled task $($task.TaskName)" }
        }
    } catch { [pscustomobject]@{ Problem='the scheduled tasks could not be read (is the Task Scheduler service running?)'; Gap='a scheduled task' } }
    try { Get-IisAccounts } catch { [pscustomobject]@{ Problem='the IIS settings (applicationHost.config) could not be read'; Gap='a web site' } }
    try {
        $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
        $user = [string]$key.GetValue('DefaultUserName','')
        $domain = [string]$key.GetValue('DefaultDomainName','')
        if ($user) {
            if ($domain -and $user -notmatch '[\\@]') { $user = "$domain\$user" }
            [pscustomobject]@{ Identity=$user; Reason='is the default sign-in account' }
        }
    } catch { [pscustomobject]@{ Problem='the default sign-in account could not be read' } }
}

# Returns account name -> why it is needed. Fills $accountWarnings (what could
# not be read or matched) and $accountGaps (kinds of use that are unknown).
function Get-AccountUse($Accounts, [bool]$Domain, [string]$Computer, [string]$OperatorSid) {
    $ErrorActionPreference = 'Stop'
    $script:accountWarnings = New-Object System.Collections.Generic.List[string]
    $script:accountGaps = New-Object System.Collections.Generic.List[string]
    $aliases = @{}
    $used = @{}
    $dnsRoot = ''
    $authorities = @('.', $Computer)
    if ($Domain) {
        # A domain controller has no local accounts: .\name and COMPUTER\name mean the domain account.
        try {
            $ad = Get-ADDomain -ErrorAction Stop
            $authorities += @($ad.NetBIOSName, $ad.DNSRoot) | Where-Object { $_ }
            $dnsRoot = [string]$ad.DNSRoot
        } catch { $authorities += $env:USERDOMAIN; $accountWarnings.Add('the domain name could not be read, so some DOMAIN\name accounts may not be matched') }
    }
    foreach ($acct in $Accounts) {
        $name = if ($Domain) { $acct.SamAccountName } else { $acct.Name }
        $sid = $acct.SID.Value
        if (-not $sid -or -not $name) { $accountWarnings.Add('an account without a name or SID was skipped'); continue }
        $keys = @($sid, $name)
        foreach ($authority in $authorities) { $keys += "$authority\$name" }
        if ($Domain -and $acct.UserPrincipalName) { $keys += $acct.UserPrincipalName }
        foreach ($key in $keys) {
            # the same key can mean two accounts (a UPN that is another account's name): then both are needed
            if (-not $aliases.ContainsKey($key)) { $aliases[$key] = @($name) }
            elseif ($aliases[$key] -notcontains $name) { $aliases[$key] += $name }
        }
        if ($sid -eq $OperatorSid) { $used[$name] = 'is your sign-in account' }
        if ($Domain -and $acct.ServicePrincipalName) { $used[$name] = 'has a service principal name' }
        if (Test-ReservedAccount $name) { $used[$name] = 'is reserved' }
        if ($name -match '^(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET|MSOL_.*|HealthMailbox.*|SM_[0-9a-f]+|SQLServer.*User.*)$') {
            $used[$name] = 'belongs to a program'
        }
    }
    foreach ($item in Get-AccountDependencies) {
        if ($item.Problem) {
            $accountWarnings.Add($item.Problem)
            if ($item.Gap) { $accountGaps.Add($item.Gap) }
            continue
        }
        $id = ([string]$item.Identity).Trim()
        if (-not $id) { continue }
        # An exact UPN can have an entirely different prefix from the SAM
        # name. Never strip the domain from a foreign SID, UPN or DOMAIN\user.
        $found = @()
        if ($aliases.ContainsKey($id)) { $found = @($aliases[$id]) }
        elseif ($id -match '^S-1-') { continue }
        elseif ($id -match '^([^\\]+)\\(.+)$') {
            if ($Matches[1] -notin $authorities) { continue }
            $found = @($Matches[2])
        } elseif ($id -match '@') {
            if ($dnsRoot -and $id.EndsWith("@$dnsRoot", [StringComparison]::OrdinalIgnoreCase)) { $accountWarnings.Add("$id $($item.Reason), but no account has that sign-in name") }
            continue
        } else { $found = @($id) }
        # A name without an account stays in the list: the scripts say so
        # when they offer to create it.
        foreach ($name in $found) {
            if ($used.ContainsKey($name)) { $used[$name] += "; $($item.Reason)" }
            else { $used[$name] = $item.Reason }
        }
    }
    return $used
}
# ---- end of the part that is the same in both

# $Known = accounts that exist here: "staff" is a role, unless an account has that name.
function Read-AccountList([string]$Text, [string[]]$Known = @()) {
    $admins = New-Object System.Collections.Generic.List[string]
    $users = New-Object System.Collections.Generic.List[string]
    $groups = [ordered]@{}
    $emptyGroups = @(); $skipped = @(); $roles = @()
    $body = New-Object System.Collections.Generic.List[string]   # all lines except headings and passwords; never shown
    $mode = ''; $none = $false; $nr = 0
    foreach ($raw in $Text -split "`r?`n") {
        $nr++
        $line = ($raw.Trim() -replace '^(?:[-*+]|[\u2022\u00B7\u25CF\u25AA])\s+', '').Trim()
        if (-not $line -or $line -match '^password\b') { continue }
        if ($line.StartsWith('#')) { $body.Add($line); continue }
        if ($line -match '^\[group\s+([^\[\]]+)\]$') {
            $group = $Matches[1].Trim(); $mode = 'group'
            if (-not $groups.Contains($group)) { $groups[$group] = New-Object System.Collections.Generic.List[string] }
            continue
        }
        if ($line -match '^(\[admin(istrator)?s?\]|authorized\s+(domain\s+|local\s+)?admin(istrator)?s?\s*(\([^)]*\))?\s*:?|((domain|local|enterprise)\s+)?admin(istrator)?s\s*:)$') { $mode = 'admins'; continue }
        if ($line -match '^(\[users?\]|authorized\s+(standard\s+|domain\s+|local\s+)?users?(\s+on\s+this\s+(server|computer|machine))?\s*(\([^)]*\))?\s*:?|((standard|domain|regular|local)\s+)?users\s*:)$') { $mode = 'users'; continue }
        # The next part of the README: everything after it is not a name.
        if ($line -match '^(critical\s+services?|competition\s+(guidelines?|scenario|info(rmation)?)|forensics?\s+questions?|unique\s+identifier)\s*:?$') { $mode = 'end'; continue }
        # An unknown heading ends the list of names, so nobody below it gets rights by mistake.
        if ($line -match '^(authorized\s.*|\[[^\]]*\]|.*:|(\S+\s+)?(software|applications?|programs|services))$' -and $Known -notcontains $line) {
            if ($mode -ne 'end' -and $line -notmatch '^authorized administrators and users:?$') { $skipped += $nr; $mode = '' }
            continue
        }
        $body.Add($line)
        if ($mode -eq 'end') { continue }
        if ($line -match '^\(?none\)?$' -and $mode -in 'users','group') { if ($mode -eq 'users') { $none = $true } else { $emptyGroups += $group }; continue }
        if ($line.StartsWith('(')) { continue }
        $name = $line
        if ($name -match '^([^:]+?)\s*:\s*(\S.*)$') {   # frodo:Pa$$w0rd10   or   Username: frodo
            $left = $Matches[1]; $right = $Matches[2]
            if ($left -match '^(notes?|important|warning|hint|groups?|roles?|title|e-?mail|department|description|full ?name|https?)$') { continue }
            if ($left -match '^(user( ?name)?|account( name)?|log(in|on)( name)?|name)$') { $name = $right } else { $name = $left }
        }
        $name = ($name -split '\s*[\(\[]', 2)[0].Trim()
        # Never show a rejected line itself. It may hold a pasted password.
        if (-not $mode -or -not $name -or $name -match '["/\\\[\]:;|=,+*?<>]' -or ($name -split '\s+').Count -gt 3) { $skipped += $nr; continue }
        # "All employees", "Domain Users", "Staff": the README allows people by role, not by name.
        if ($Known -notcontains $name -and ($name -match '^(all|any|every)\s' -or
            $name -match '^(everyone|staff|personnel|workers|employees|departments|members|groups|roles|teams|users|admins|administrators)$' -or   # "admin" can be a person's account
            $name -match '\s(everyone|staff|personnel|workers|employees?|departments?|members?|groups?|roles?|teams?|users?|admins?|administrators?)$')) {
            $roles += $nr; continue
        }
        if ($mode -eq 'admins') { if ($admins -notcontains $name) { $admins.Add($name) } }
        elseif ($mode -eq 'users') { if ($users -notcontains $name) { $users.Add($name) } }
        elseif ($groups[$group] -notcontains $name) { $groups[$group].Add($name) }
    }
    foreach ($g in $groups.Keys) {   # "Finance" under [users] and [group Finance]: that is the group, not a person
        if ($Known -contains $g) { continue }
        foreach ($l in $admins, $users) { if ($l -contains $g) { [void]$l.RemoveAll([Predicate[string]]{ param($x) $x -eq $g }); $roles += $g } }
    }
    [pscustomobject]@{ Admins=$admins.ToArray(); Users=@($users | Where-Object { $admins -notcontains $_ }); Groups=$groups; EmptyGroups=$emptyGroups
        None=($none -and -not $users.Count); Roles=$roles; Skipped=$skipped; Body=($body -join "`n") }
}

# '' = unlisted accounts may be offered for deletion, otherwise the reason why not
function Get-KeepReason($List, $Names) {
    if ($List.Roles.Count) { return "your list allows people by role or group ($(if ($List.Roles[0] -is [int]) { 'line ' })$($List.Roles -join ', ')), not only by name" }
    if ($List.None) { return '' }
    if (-not $List.Users.Count) { return 'there are no standard user names in the list. If the README really allows none, write  none  under [users]' }
    return ''
}

function In-List([string]$n, $list) { return $list -contains $n }
# Is the name anywhere in the list file (headings and passwords left out)? "Do not remove bob." counts, "bob-old" does not.
function In-ReadmeText([string]$n) {
    return $n -and $list.Body -match ('(?<![\w.-])' + [regex]::Escape($n) + '(?!\w|[.-]\w)')
}

# Accounts that may be a README user under another name -> why. They are kept, and shown for a check by hand.
function Get-UncertainNames($Accounts) {
    $guard = @{}
    $present = if ($isDC) { @($Accounts.SamAccountName) } else { @($Accounts.Name) }
    $missing = @($authorized | Where-Object { $present -notcontains $_ })
    foreach ($acct in $Accounts) {
        $name = if ($isDC) { $acct.SamAccountName } else { $acct.Name }
        if ($authorized -contains $name) { continue }
        $full = @($(if ($isDC) { $acct.DisplayName; $acct.Name } else { $acct.FullName }) | Where-Object { $_ -match '\S\s+\S' })
        if (@($name) + $full | Where-Object { In-ReadmeText $_ }) { $guard[$name] = 'is in your list file, but was not read as a user name'; continue }
        foreach ($n in $missing) {
            foreach ($candidate in @($name) + $full) {
                $a = @($candidate -split '[\s._-]+' | Where-Object { $_ })
                $b = @($n -split '[\s._-]+' | Where-Object { $_ })
                if (-not $a.Count -or -not $b.Count) { continue }
                # same letters, first initial + last name, the same last name, or one part of the other name
                if (($a -join '') -eq ($b -join '') -or
                    ($a.Count -gt 1 -and "$($a[0][0])$($a[-1])" -eq $n) -or
                    ($b.Count -gt 1 -and "$($b[0][0])$($b[-1])" -eq $candidate) -or
                    ($a[-1].Length -ge 3 -and $a[-1] -eq $b[-1]) -or
                    ($a.Count -eq 1 -and $a[0].Length -ge 3 -and $b -contains $a[0]) -or
                    ($b.Count -eq 1 -and $b[0].Length -ge 3 -and $a -contains $b[0])) {
                    $guard[$name] = "looks like the missing README user $n"
                    $guard[$n] = "looks like the existing account $name"
                }
            }
        }
    }
    return $guard
}

$defaultSignIn = 'is the default sign-in account'
# '' or the reason why an account gets no new password here
function Get-AppUse([string]$acct) {
    # Being the default sign-in is a person's account, or the last one that signed in: no reason to keep it as it is.
    if ($usedAccounts.ContainsKey($acct) -and $usedAccounts[$acct] -ne $defaultSignIn) { return $usedAccounts[$acct] }
    if (Test-ReservedAccount $acct) { return 'is reserved' }
    if ($uncertain.ContainsKey($acct)) { return $uncertain[$acct] }
    return ''
}
# '' or the reason why deleting is not even offered: it would break a service or web site, or the list names the account
function Get-DeleteBlock([string]$acct) {
    $use = [string]$usedAccounts[$acct]
    if ($use -match '(^|; )(runs the service|signs in for|belongs to a program|is reserved)') { return $use }
    if (Test-ReservedAccount $acct) { return 'is reserved' }
    if ("$($uncertain[$acct])" -like 'is in your list file*') { return $uncertain[$acct] }
    return ''
}
# Everything else is offered. This says first what it can break.
function Show-Caution([string]$acct) {
    # Every reason, not only the first: the default sign-in account can also look like a missing README user
    $use = @($usedAccounts[$acct], $uncertain[$acct] | Where-Object { $_ }) -join '; '
    if (-not $use) { $use = Get-AppUse $acct }
    if ($use) { Write-Host "    Careful: $acct $use. Check that before you answer." -ForegroundColor Yellow }
}
function Show-ResetCaution {
    foreach ($n in $authorized) {
        if ($n -ne $me -and $usedAccounts[$n] -eq $defaultSignIn) { Write-Host "    Careful: $n $defaultSignIn. With a new password an automatic sign-in stops (Harden.ps1 turns that off anyway). $n then needs the new password from the recovery file." -ForegroundColor Yellow }
    }
}
function Get-Label($u) { return "(enabled: $($u.Enabled))$(if ($u.Description) { "  description: $($u.Description)" })" }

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
            if ($actual -eq $Name -and $after.SID.Value -and ($after.Enabled -or ($Existing -and -not $Existing.Enabled)) -and $after.PasswordLastSet -and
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
            $uncertain[$Name] = 'had a failed password change in this run'
            return $false
        }
        $script:changes++
        Write-Host "    $Name $operation verified" -ForegroundColor Green
        return $true
    } finally { if ($password) { $password.Dispose() } }
}

# A problem with the recovery file only stops creating and resetting. Everything else goes on.
function Set-NewPassword([string]$Name, $Existing) {
    if ($passwordsBlocked) { Write-Host "    $Name NOT changed: there is no safe place to save its new password." -ForegroundColor Red; return $false }
    if (-not $pwFileShown) { $script:pwFileShown = $true; Write-Host "    New passwords are saved, encrypted, in $pwFile. How to read them: Get-Help .\Users.ps1 -Full" -ForegroundColor Yellow }
    try { return (Invoke-PasswordChange $Name $Existing) }
    catch { $script:passwordsBlocked = $true; Write-Host "    $($_.Exception.Message)" -ForegroundColor Red; return $false }
}

# One SID that cannot be resolved breaks Get-LocalGroupMember. ADSI still lists everybody.
function Read-GroupMembers($Group) {
    $machine = "$($accounts[0].SID.AccountDomainSid.Value)-"
    return @(([ADSI]"WinNT://$env:COMPUTERNAME/$($Group.Name),group").Invoke('Members') | ForEach-Object {
        $get = { param($o, $p) $o.GetType().InvokeMember($p, 'GetProperty', $null, $o, $null) }
        $sid = New-Object Security.Principal.SecurityIdentifier([byte[]](& $get $_ 'objectSid'), 0)
        [pscustomobject]@{ Name = (& $get $_ 'Name'); SID = $sid; ObjectClass = (& $get $_ 'Class'); PrincipalSource = $(if ($sid.Value.StartsWith($machine)) { 'Local' } else { 'Other' }) }
    })
}
function Test-InUsers([string]$Sid) {
    $groupSid = 'S-1-5-32-545'
    try { $m = @(Get-LocalGroupMember -SID $groupSid -ErrorAction Stop) }
    catch { $m = @(Read-GroupMembers (Get-LocalGroup -SID $groupSid -ErrorAction Stop)) }
    return [bool]($m | Where-Object { $_.SID.Value -eq $Sid })
}
function Ensure-UsersMembership([string]$Sid) {
    # Do not demote if the fallback membership cannot be verified.
    try {
        if (-not (Test-InUsers $Sid)) {
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $Sid -ErrorAction Stop
            if (-not (Test-InUsers $Sid)) { throw 'Users membership not verified' }
        }
        return $true
    } catch { Write-Host "    FAILED to put it in Users first ($($_.Exception.Message)). Not removed from Administrators: do both in lusrmgr.msc." -ForegroundColor Red; return $false }
}

function Try-Change([scriptblock]$action, [string]$ok) {
    try { & $action | Out-Null; Write-Host "    $ok" -ForegroundColor Green; $script:changes++; return $true }
    catch { Write-Host "    FAILED: $($_.Exception.Message)" -ForegroundColor Red; return $false }
}

function Read-AdUsers { return Get-ADUser -Filter * -Properties Enabled,DisplayName,Description,PasswordLastSet,UserPrincipalName,ServicePrincipalName -ErrorAction Stop }

# UTF-8 (Notepad writes it without a mark) and Unicode with a mark; anything else is read as an old Windows code page.
try { $listText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ListFile -ErrorAction Stop).ProviderPath, [Text.UTF8Encoding]::new($false,$true)) }
catch { $listText = Get-Content -LiteralPath $ListFile -Raw }

try {
    if ($isDC) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adUsers = @(Read-AdUsers)
        $accounts = $adUsers; $names = @($adUsers.SamAccountName)
    } else {
        $local = @(Get-LocalUser -ErrorAction Stop)
        $accounts = $local; $names = @($local.Name)
    }
} catch { Write-Host "The accounts could not be read, nothing was changed: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
$names += $me   # you can be a domain user on a member computer

$list = Read-AccountList $listText $names
$admins = $list.Admins; $users = $list.Users; $groups = $list.Groups
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
Write-Host "  admins: $($admins -join ', ')`n  users:  $($users -join ', ')`n  Wrong or missing name? Fix the list file before you use -Apply." -ForegroundColor Cyan
if ($list.Skipped.Count) { Write-Host "  Not read as a name: line $($list.Skipped -join ', ') of the list file. If a person is on such a line, put the name on a line of its own." -ForegroundColor Yellow }
if ($admins.Count -eq 0) { Write-Host 'No administrators found in the list - stopping so nobody gets demoted by mistake.' -ForegroundColor Red; exit 1 }
$skipRid = '-(500|501|502|503|504)$'
$changes = 0
$deleted = New-Object 'System.Collections.Generic.HashSet[string]'
$created = New-Object 'System.Collections.Generic.List[string]'
$listFailed = $false

$usedAccounts = Get-AccountUse $accounts $isDC $env:COMPUTERNAME $meSid
foreach ($t in $accountWarnings) { Write-Host "  Note: $t" -ForegroundColor Yellow }
$unknownUse = if ($accountGaps.Count) { " (NOT known: does $($accountGaps -join ' or ') use it?)" } else { '' }
$uncertain = Get-UncertainNames $accounts
$reportOnly = -not ($admins | Where-Object { $names -contains $_ })
$keepReason = Get-KeepReason $list $names
if ($reportOnly) { Write-Host 'Report only: none of the administrators in your list exists here. Check the names. Nothing will be changed.' -ForegroundColor Yellow }
elseif ($keepReason) { Write-Host "Unlisted accounts are shown but NOT offered for deletion: $keepReason." -ForegroundColor Yellow }
elseif (-not $list.None -and -not ($users | Where-Object { $names -contains $_ })) { Write-Host '[!] None of the standard users in your list exists here yet. Check the names before you delete an account.' -ForegroundColor Yellow }

$journal = $null; $passwordsBlocked = $false; $pwFileShown = $false
if ($Apply -and -not $reportOnly) {
    try {
        $dir = [Environment]::GetFolderPath('LocalApplicationData')
        $pwFile = Join-Path $dir ("CP-account-recovery-{0}.jsonl" -f [guid]::NewGuid().ToString('N'))
        $journal = Open-RecoveryFile $pwFile ([Security.Principal.WindowsIdentity]::GetCurrent().User)
    } catch {
        $passwordsBlocked = $true
        Write-Host "No file for new passwords could be made ($($_.Exception.Message)). So no user is created and no password is reset. The rest goes on." -ForegroundColor Red
    }
}

function Invoke-LocalReview {
    # ============================================================ LOCAL ACCOUNTS
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $adminMembers = @()
    try { $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop }
    catch {
        # one SID that cannot be resolved breaks the whole cmdlet; ADSI still lists everybody
        try {
            $adminMembers = @(Read-GroupMembers $adminGroup)
            Write-Host 'Administrators contains an account that no longer exists (shown below as S-1-5-21-...)' -ForegroundColor Yellow
        } catch { $listFailed = $true; Write-Host "Could not list the Administrators group ($($_.Exception.Message)) - check it in lusrmgr.msc" -ForegroundColor Red }
    }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    foreach ($u in $local) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid) { continue }
        if (-not (In-List $u.Name $authorized)) {
            $use = Get-DeleteBlock $u.Name
            if ($use) { Write-Host "[?] $($u.Name) $use$(if ($u.Description) { " ($($u.Description))" }) - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.Name)  $(Get-Label $u)" -ForegroundColor Red
            if (-not $keepReason) { Show-Caution $u.Name }
            if (-not $keepReason -and (Ask "    Delete local user '$($u.Name)'$($unknownUse)?")) { if (Try-Change { Remove-LocalUser -SID $u.SID -ErrorAction Stop } 'deleted') { [void]$deleted.Add($u.SID.Value) } }
        }
    }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($local | Where-Object { $_.Name -ieq $n })) {
            Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
            Show-Caution $n
            if ((Ask "    Create '$n' with a protected random password?") -and (Set-NewPassword $n $null)) {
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
        $short = ($m.Name -split '\\')[-1]
        if (-not $sid) { Write-Host "    Check the member $($m.Name) by hand." -ForegroundColor Yellow; continue }
        if ($sid -match '-500$' -or $sid -eq $meSid -or $deleted.Contains($sid)) { continue }
        $member = $local | Where-Object { $_.SID.Value -eq $sid }
        if (-not $member -and $m.ObjectClass -eq 'Group') { Write-Host "    group $($m.Name) is in Administrators (domain or system group - check it)" -ForegroundColor Yellow; continue }
        if ($member) { $short = $member.Name }
        if (In-List $short $admins) { continue }
        Write-Host "[!] $($m.Name) is an administrator but not a README admin" -ForegroundColor Red
        if (Test-ReservedAccount $short) { Write-Host '    It is reserved, so it is not offered. Check it by hand.' -ForegroundColor Yellow; continue }
        if ($member) { Show-Caution $short }
        elseif ($m.Name -eq $sid) { Write-Host '    No name was found for it. If this computer is in a domain that cannot be reached now, it can be a real account.' -ForegroundColor Yellow }
        if (Ask "    Remove '$($m.Name)' from Administrators?") {
            if ($member -and $sid -notmatch $skipRid -and -not (Ensure-UsersMembership $sid)) { continue }
            [void](Try-Change { Remove-LocalGroupMember -Group $adminGroup -Member $sid -ErrorAction Stop } 'removed')
        }
    }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        if (Test-ReservedAccount $n) { continue }
        $acct = $local | Where-Object { $_.Name -ieq $n -and $_.SID.Value -notmatch $skipRid }
        if ($acct -and -not ($adminMembers | Where-Object { $_.SID.Value -eq $acct.SID.Value })) {
            Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Administrators?") { [void](Try-Change { Add-LocalGroupMember -Group $adminGroup -Member $acct -ErrorAction Stop } 'added') }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if ((In-List $u.Name $authorized) -and -not (Test-ReservedAccount $u.Name)) {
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
        # [admins] and [users] decide these two. Do not bypass their rules here.
        if ($grp.SID.Value -in 'S-1-5-32-544','S-1-5-32-545') { Write-Host '    Use [admins] and [users] for this group.' -ForegroundColor Yellow; continue }
        try { $mem = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop) }
        catch { try { $mem = @(Read-GroupMembers $grp) } catch { Write-Host "    could not list it ($($_.Exception.Message)) - check it in lusrmgr.msc" -ForegroundColor Yellow; continue } }
        foreach ($n in $groups[$gn]) {
            if (In-List $n @($mem | ForEach-Object { ($_.Name -split '\\')[-1] })) { continue }
            $target = $local | Where-Object { $_.Name -eq $n }
            Write-Host "[!] $n is not in '$gn'" -ForegroundColor Red
            if (-not $target) { Write-Host "    There is no local account $n." -ForegroundColor Yellow; continue }
            if (Test-ReservedAccount $n) { continue }
            if (Ask "    Add '$n' to '$gn'?") { [void](Try-Change { Add-LocalGroupMember -Group $grp -Member $target.SID.Value -ErrorAction Stop } 'added') }
        }
        if (-not $groups[$gn].Count -and $list.EmptyGroups -notcontains $gn) { Write-Host '    No names under it, so its members are left alone. If nobody may be in it, write  none  there.' -ForegroundColor Yellow; continue }
        foreach ($m in $mem) {
            $short = ($m.Name -split '\\')[-1]
            if ($m.SID.Value -eq $meSid -or $m.SID.Value -match '-500$' -or $deleted.Contains($m.SID.Value) -or (In-List $short $groups[$gn])) { continue }   # never you
            Write-Host "[!] $($m.Name) is in '$gn' but not on your list" -ForegroundColor Red
            if (Test-ReservedAccount $short) { continue }
            Show-Caution $short
            if (Ask "    Remove '$($m.Name)' from '$gn'?") { [void](Try-Change { Remove-LocalGroupMember -Group $grp -Member $m.SID.Value -ErrorAction Stop } 'removed') }
        }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        Show-ResetCaution
        if (Ask "Give every authorized user except '$me' who is eligible a new protected random password$($unknownUse)?") {
            foreach ($u in (Get-LocalUser -ErrorAction Stop)) {
                $n = $u.Name
                if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $deleted.Contains($u.SID.Value) -or
                    -not (In-List $n $authorized) -or (In-List $n $created)) { continue }
                $use = Get-AppUse $n
                if ($use) { Write-Host "    $n NOT changed: it $use. Check by hand." -ForegroundColor Yellow; continue }
                [void](Set-NewPassword $n $u)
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
            $use = Get-DeleteBlock $u.SamAccountName
            if ($use) { Write-Host "[?] $($u.SamAccountName) $use$(if ($u.Description) { " ($($u.Description))" }) - deleting it can break that, so it is not offered. Check it by hand." -ForegroundColor Yellow; continue }
            Write-Host "[!] $($u.SamAccountName)  $(Get-Label $u)" -ForegroundColor Red
            if (-not $keepReason) { Show-Caution $u.SamAccountName }
            if (-not $keepReason -and (Ask "    Delete AD user '$($u.SamAccountName)'$($unknownUse)?")) { if (Try-Change { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop } 'deleted') { [void]$deleted.Add($u.SID.Value) } }
        }
    }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
            Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
            Show-Caution $n
            if ((Ask "    Create AD user '$n' with a protected random password?") -and (Set-NewPassword $n $null)) { $created.Add($n) }
        }
    }
    if ($created.Count) { $adUsers = @(Read-AdUsers) }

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
                if (Test-ReservedAccount $m.SamAccountName) { Write-Host '    It is reserved, so it is not offered. Check it by hand.' -ForegroundColor Yellow; continue }
                Show-Caution $m.SamAccountName
                if (Ask "    Remove '$($m.SamAccountName)' from ${gName}?") { [void](Try-Change { Remove-ADGroupMember -Identity $gName -Members $m -Confirm:$false -ErrorAction Stop } 'removed') }
            }
        }
    }
    $da = @(); try { $da = Get-ADGroupMember 'Domain Admins' -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName } catch { $listFailed = $true }
    $ba = @(); try { $ba = Get-ADGroupMember 'Administrators' -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName } catch { $listFailed = $true }
    if ($listFailed) { Write-Host '    Skipping the "missing admin" check because a group could not be read. Check Domain Admins in dsa.msc.' -ForegroundColor Yellow }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        if ($n -ieq $me -or (Test-ReservedAccount $n)) { continue }
        if (($adUsers | Where-Object { $_.SamAccountName -ieq $n -and $_.SID.Value -notmatch $skipRid }) -and -not (In-List $n (@($da) + @($ba)))) {
            Write-Host "[!] README admin '$n' is not in Domain Admins or Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Domain Admins?") { [void](Try-Change { Add-ADGroupMember -Identity 'Domain Admins' -Members $n -ErrorAction Stop } 'added') }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if ((In-List $u.SamAccountName $authorized) -and -not (Test-ReservedAccount $u.SamAccountName)) {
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
        Show-ResetCaution
        if (Ask "Give every authorized AD user except '$me' who is eligible a new protected random password$($unknownUse)?") {
            try { $adUsers = @(Read-AdUsers) }   # the review above can have enabled people
            catch { Write-Host "    The accounts could not be read again, so the list from the start is used: $($_.Exception.Message)" -ForegroundColor Yellow }
            foreach ($u in $adUsers) {
                $n = $u.SamAccountName
                if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $deleted.Contains($u.SID.Value) -or
                    -not (In-List $n $authorized) -or (In-List $n $created)) { continue }
                $use = Get-AppUse $n
                if ($use) { Write-Host "    $n NOT changed: it $use. Check by hand." -ForegroundColor Yellow; continue }
                [void](Set-NewPassword $n $u)
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}

try {
    if ($isDC) { Invoke-DomainReview } else { Invoke-LocalReview }
} finally {
    if ($journal) {
        $empty = $journal.Length -eq 0
        $journal.Dispose()
        if ($empty) { Remove-Item -LiteralPath $pwFile -Force -ErrorAction SilentlyContinue }
    }
}

if ($Apply) { Write-Host "$changes change(s) made. Review any failed, unverified or pending entries." -ForegroundColor Cyan }
else { Write-Host 'Dry run: nothing changed. Check your list before using -Apply.' -ForegroundColor Cyan }
