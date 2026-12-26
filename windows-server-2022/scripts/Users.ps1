<#
.SYNOPSIS
  Compare the machine's users and admins with the README. Dry run by default.

.DESCRIPTION
  1. Make a text file (for example users.txt) and paste the README lists in it.
     The README's own headers work as-is ("Authorized Administrators:" and
     "Authorized Users:"), or use [admins] / [users]:

        [admins]
        jsmith (you)
        mlee
        [users]
        akim
        bwong

     Copy logon names only. Leave out passwords. If the README really
     allows no standard users, write  none  under [users]. Without any names there,
     unlisted accounts are only reported, never offered for deletion: some READMEs
     authorise people by role (see each account's description), not by name.

  2. Run:   .\Users.ps1 -ListFile .\users.txt
     It prints: unauthorized users, missing users, people who are admins but
     should not be, authorized admins who are not admins, disabled authorized users.

  3. Run:   .\Users.ps1 -ListFile .\users.txt -Apply
     Same report, but it asks y/N before EACH change (delete user, remove from
     admin groups, add to Administrators, create a missing user, enable a user).
     Each question applies only to the named account. Check a working console
     administrator and a restorable snapshot first. Deletion is irreversible.

  -ResetPasswords adds a separate decision for each eligible account. Leave it
  off unless the lab requires resets. Check remote dependencies manually.

  Before each account creation or reset, the script saves a pending record
  encrypted with Windows DPAPI to a new operator-only file in Local AppData.
  An outcome with the same id confirms whether the account state was verified.
  If the outcome is missing, failed or unverified, check that account manually
  before retrying. Do not assume that the pending password took effect.

  To recover a verified entry as a SecureString, use the exact file printed by
  this run under the same Windows profile on this computer. Keep it private.

      $secret = $null
      $secret = & {
          $ErrorActionPreference = 'Stop'
          $path = Read-Host 'Full recovery file path'
          $name = Read-Host 'Account name'
          $rows = @(Get-Content -LiteralPath $path -Encoding UTF8 |
              ForEach-Object { $_ | ConvertFrom-Json } |
              Where-Object { $_.name -eq $name })
          if ($rows.Count -ne 2 -or -not $rows[0].id -or
              $rows[0].id -ne $rows[1].id -or
              $rows[0].status -ne 'pending' -or
              $rows[1].status -ne 'verified') {
              throw 'Review this account and its outcome manually'
          }
          ConvertTo-SecureString -String $rows[0].protected
      }

  Use $secret with a trusted local prompt or cmdlet that accepts SecureString.
  Dispose of it with $secret.Dispose() when finished. Never include the file
  or a password in a transcript, practice report, commit or chat.

  Windows Server 2022 version. Works on member/standalone servers (local
  accounts) and on domain controllers (AD accounts; admin = Administrators /
  Domain Admins / Enterprise Admins / Schema Admins, including members hidden
  through their primary group). Reserved accounts and the signed-in operator
  are excluded. Review the built-in Administrator separately. Stops on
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
if (-not (Test-Path -LiteralPath $ListFile -PathType Leaf -ErrorAction Stop)) { Write-Host "List file not found: $ListFile" -ForegroundColor Red; exit 1 }

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell to inspect all account dependencies.' }
$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ($osInfo.ProductType -notin 1,2,3) { throw 'Could not identify this Windows machine. Nothing changed.' }
$isDC  = ([int]$osInfo.ProductType -eq 2)
if ([int]$osInfo.ProductType -eq 1 -and -not $Force) {
    Write-Host "This Users.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation. Use the general version, or add -Force." -ForegroundColor Red
    exit 1
}
$me    = $env:USERNAME
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# These functions are shared by value with scripts/Users.ps1 so either
# standalone download works. tests/server-account-safety.ps1 checks parity.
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
function Ask([string]$q) {
    if (-not $Apply -or $reportOnly) { return $false }
    return (Read-Host "$q [y/N]") -match '^(y|yes)$'
}

# Makes a change, then CHECKS it: the green line and the count mean the new state was seen, not just that nothing complained.
function Change([string]$cpOkText, [scriptblock]$cpDo, [scriptblock]$cpCheck) {
    $cpWhy = ''
    try { $cpErr = @(& $cpDo 2>&1 | Where-Object { $_ -is [Management.Automation.ErrorRecord] }) | Select-Object -First 1; if ($cpErr) { $cpWhy = $cpErr.Exception.Message } } catch { $cpWhy = $_.Exception.Message }
    $cpOk = $false
    if (-not $cpWhy) {
        try { $cpOk = [bool](& $cpCheck) } catch { $cpWhy = $_.Exception.Message }
    }
    if ($cpOk) { $script:changes++; Write-Host "    $cpOkText" -ForegroundColor Green } else { $script:failed++; Write-Host "    FAILED (not $cpOkText)$(if ($cpWhy) { ": $("$cpWhy".Trim())" })" -ForegroundColor Red }
}
function Show-Unlisted([int]$unlisted, [int]$total) {
    if ($unlisted -ge 5 -and $unlisted -gt $total / 2) { Write-Host "    WARNING: $unlisted of $total accounts are not in your list. Is a part of the README missing from it? Check before you delete anyone." -ForegroundColor Red }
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

function Read-AdUsers { return Get-ADUser -Filter * -Properties Enabled,DisplayName,Description,PasswordLastSet,UserPrincipalName,ServicePrincipalName -ErrorAction Stop }

# Read the list once. Accept UTF-8 or Unicode with a byte order mark.
$listText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ListFile -ErrorAction Stop).ProviderPath, [Text.UTF8Encoding]::new($false,$true))
if ($isDC) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $adUsers = @(Read-AdUsers)
    $accounts = $adUsers
    $names = @($accounts.SamAccountName)
} else {
    $local = @(Get-LocalUser -ErrorAction Stop)
    $accounts = $local
    $names = @($accounts.Name)
}
if (-not $accounts.Count -or ($accounts | Where-Object { -not $_.SID.Value })) { throw 'Incomplete account inventory. No changes made.' }
$list = Read-AccountList $listText $names
$admins = $list.Admins; $users = $list.Users
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
Write-Host "  admins: $($admins -join ', ')`n  users:  $($users -join ', ')" -ForegroundColor Cyan
if ($list.Skipped.Count) { Write-Host "Check line(s) $($list.Skipped -join ', ') in the list file. They were not read as names." -ForegroundColor Yellow }
if (-not $admins.Count) { throw 'No administrators found in the list. No changes made.' }
$reportOnly = -not ($accounts | Where-Object {
    $accountName = if ($isDC) { $_.SamAccountName } else { $_.Name }
    $_.Enabled -and $admins -contains $accountName
})
if ($reportOnly) { Write-Host 'Report only. No enabled account matches the listed administrators. Check the names and machine role.' -ForegroundColor Yellow }
$keepReason = Get-KeepReason $list $names
if ($keepReason) { Write-Host "Unlisted accounts are shown but NOT offered for deletion: $keepReason." -ForegroundColor Yellow }
$usedAccounts = Get-AccountUse $accounts $isDC $env:COMPUTERNAME $meSid
foreach ($problem in $accountWarnings) { Write-Host "  Note: $problem" -ForegroundColor Yellow }
if ($accountGaps.Count) {
    $keepReason = 'incomplete dependency checks'
    Write-Host 'Dependency checks incomplete. Skipping deletion and password resets. Check services, tasks and IIS by hand.' -ForegroundColor Yellow
}
$skipRid = '-(500|501|502|503|504)$'
$engineUserRx = '^(magistrate|aeacus|cyberpatriot|cyberpatriotscoringengine|ccsclient)$'
$script:changes = 0; $script:failed = 0
$deleted = New-Object 'System.Collections.Generic.HashSet[string]'
$created = New-Object 'System.Collections.Generic.List[string]'
$uncertain = @{}
$listFailed = $false

function Get-AppUse([string]$acct) {
    if ($acct -match $engineUserRx) { return 'is reserved' }
    if ($isDC -and $acct.EndsWith('$')) { return 'may be a trust or managed account' }
    if ($usedAccounts.ContainsKey($acct)) { return $usedAccounts[$acct] }
    if ($uncertain.ContainsKey($acct)) { return $uncertain[$acct] }
    return ''
}
function Invoke-ServerResets($Candidates) {
    if (-not $ResetPasswords -or $accountGaps.Count) { return }
    Write-Host "`n--- Review password resets" -ForegroundColor Cyan
    foreach ($u in $Candidates) {
        $name = if ($isDC) { $u.SamAccountName } else { $u.Name }
        if (-not $u.SID.Value -or $u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $name -eq $me -or
            $authorized -notcontains $name -or $created -contains $name) { continue }
        $use = Get-AppUse $name
        if ($use) { Write-Host "    $name NOT changed: it $use. Review manually." -ForegroundColor Yellow; continue }
        Write-Host "    Eligible for a password reset: $name"
        if ((Ask "    Reset the password for '$name'?") -and -not (Set-NewPassword $name $u)) { $script:failed++ }
    }
}

$journal = $null; $passwordsBlocked = $false; $pwFileShown = $false
if ($Apply -and -not $reportOnly) {
    try {
        $dir = [Environment]::GetFolderPath('LocalApplicationData')
        $pwFile = Join-Path $dir ("CP-account-recovery-{0}.jsonl" -f [guid]::NewGuid().ToString('N'))
        $journal = Open-RecoveryFile $pwFile ([Security.Principal.WindowsIdentity]::GetCurrent().User)
    } catch {
        throw 'Unable to open a private recovery file in Local AppData. No changes made.'
    }
}

function Invoke-ServerLocalReview {
    # ============================================================ LOCAL ACCOUNTS
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $adminMembers = @()
    try { $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop }
    catch {
        try { $adminMembers = @(Read-GroupMembers $adminGroup) }
        catch { throw 'Could not read Administrators. Review manually. Nothing changed.' }
    }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    $missingNames = @($authorized | Where-Object { $n = $_; -not ($local | Where-Object { $_.Name -ieq $n }) })
    $people = @($local | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.Name -notmatch $engineUserRx })
    Show-Unlisted @($people | Where-Object { -not (In-List $_.Name $authorized) }).Count $people.Count
    $targets = @()
    foreach ($u in $local) {
        if ($u.SID.Value -match $skipRid -or $u.SID.Value -eq $meSid -or $u.Name -eq $me) { continue }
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
    if (-not $reportOnly -and -not $keepReason) { foreach ($u in $targets) {
        if (Ask "    Delete local user '$($u.Name)'?") { Change 'deleted' { Remove-LocalUser -SID $u.SID -ErrorAction Stop; [void]$deleted.Add($u.SID.Value) } { -not (Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -eq $u.SID.Value }) } }
    } }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if ($n -eq $me -or $n -match $engineUserRx -or ($isDC -and $n.EndsWith('$'))) { continue }
        if (-not ($local | Where-Object { $_.Name -ieq $n })) {
            $twin = $local | Where-Object { -not (In-List $_.Name $authorized) -and (Get-LookAlike $_.Name $_.FullName @($n)) } | Select-Object -First 1
            if ($twin) { Write-Host "[?] $n does not exist, but '$($twin.Name)' looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
            if (Get-AppUse $n) { Write-Host "    $n is referenced by a dependency. Review manually." -ForegroundColor Yellow; continue }
            if (Ask "    Create '$n' with a protected random password?") {
                if (-not (Set-NewPassword $n $null)) { $script:failed++; continue }
                $created.Add($n)
                $new = Get-LocalUser -Name $n -ErrorAction Stop
                net user "$n" /passwordreq:yes | Out-Null
                if ($LASTEXITCODE -ne 0) { $script:failed++; Write-Host "    FAILED to set password required for $n." -ForegroundColor Red }
                if (-not (Ensure-UsersMembership $new.SID.Value)) { $script:failed++ }
            }
        }
    }
    if ($created.Count) { $local = @(Get-LocalUser -ErrorAction Stop) }

    Write-Host "`n--- Administrators group" -ForegroundColor Cyan
    foreach ($m in $adminMembers) {
        $short = ($m.Name -split '\\')[-1]
        if ($m.SID.Value -match $skipRid -or $m.SID.Value -eq $meSid -or $short -eq $me -or $short -match $engineUserRx -or $deleted.Contains($m.SID.Value)) { continue }
        if ($m.PrincipalSource -ne 'Local' -or $m.ObjectClass -ne 'User' -or (Get-AppUse $short)) { Write-Host "    Review $($m.Name) in Administrators manually." -ForegroundColor Yellow; continue }
        if (-not (In-List $short $admins)) {
            Write-Host "[!] $($m.Name) is an administrator but not a README admin" -ForegroundColor Red
            if (Ask "    Remove '$($m.Name)' from Administrators?") {
                if ((In-List $short $users) -and -not (Ensure-UsersMembership $m.SID.Value)) { $script:failed++; continue }
                Change 'removed' { Remove-LocalGroupMember -Group $adminGroup -Member $m -ErrorAction Stop } { -not (Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop | Where-Object { $_.SID -eq $m.SID }) }
            }
        }
    }
    $builtin = $local | Where-Object { $_.SID.Value -like '*-500' }
    if ($builtin.Enabled -and -not (In-List $builtin.Name $authorized)) {
        Write-Host "    Built-in Administrator '$($builtin.Name)' is enabled. Verify alternate console access and review manually." -ForegroundColor Yellow
    }
    foreach ($n in $admins) {
        if ($n -eq $me -or (Get-AppUse $n)) { continue }
        $acct = $local | Where-Object { $_.Name -ieq $n }
        if ($acct -and $acct.SID.Value -notmatch $skipRid -and -not ($adminMembers | Where-Object { $_.SID -eq $acct.SID })) {
            Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
            if (Ask "    Add '$n' to Administrators?") { Change 'added' { Add-LocalGroupMember -Group $adminGroup -Member $acct -ErrorAction Stop } { Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop | Where-Object { $_.SID -eq $acct.SID } } }
        }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        if ((In-List $u.Name $authorized) -and $u.Name -ne $me -and -not (Get-AppUse $u.Name)) {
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

    Invoke-ServerResets $local
}
function Invoke-ServerDomainReview {
    # ============================================================ ACTIVE DIRECTORY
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
    if (-not $reportOnly -and -not $keepReason) { foreach ($u in $targets) {
        # "Access is denied" here usually means the object is protected from accidental deletion (dsa.msc > Advanced Features > Object tab)
        if (Ask "    Delete AD user '$($u.SamAccountName)'?") { Change 'deleted' { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop; [void]$deleted.Add($u.SID.Value) } { @(Get-Sam $u.SamAccountName).Count -eq 0 } }
    } }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        if ($n -eq $me -or $n -match $engineUserRx -or ($isDC -and $n.EndsWith('$'))) { continue }
        if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
            $twin = $adUsers | Where-Object { -not (In-List $_.SamAccountName $authorized) -and (Get-LookAlike $_.SamAccountName $_.Name @($n)) } | Select-Object -First 1
            if ($twin) { Write-Host "[?] $n does not exist in AD, but '$($twin.SamAccountName)' ($($twin.Name)) looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
            Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
            if (Get-AppUse $n) { Write-Host "    $n is referenced by a dependency. Review manually." -ForegroundColor Yellow; continue }
            if (Ask "    Create AD user '$n' with a protected random password?") {
                if (Set-NewPassword $n $null) { $created.Add($n) } else { $script:failed++ }
            }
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
            if ($m.SID.Value -match $skipRid -or $m.SID.Value -eq $meSid -or $m.SamAccountName -ieq $me -or (Get-AppUse $m.SamAccountName) -or $deleted.Contains($m.SID.Value)) { continue }
            if (-not (In-List $m.SamAccountName $admins)) {
                Write-Host "[!] $($m.SamAccountName) is in $gName but is not a README admin" -ForegroundColor Red
                $grpObj = Get-ADGroup -Identity $gName -ErrorAction Stop
                $pgid = [int](Get-ADUser -Identity $m -Properties PrimaryGroupID -ErrorAction Stop).PrimaryGroupID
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
        if ($n -ieq $me -or (Get-AppUse $n)) { continue }
        if (($adUsers | Where-Object { $_.SamAccountName -ieq $n -and $_.SID.Value -notmatch $skipRid }) -and -not (In-List $n (@($da) + @($ba)))) {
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
        if ((In-List $u.SamAccountName $authorized) -and $u.SamAccountName -ne $me -and -not (Get-AppUse $u.SamAccountName)) {
            Write-Host "[?] $($u.SamAccountName) is disabled" -ForegroundColor Yellow
            if (Ask "    Enable '$($u.SamAccountName)'?") { Change 'enabled' { Enable-ADAccount -Identity $u -ErrorAction Stop } { (Get-ADUser -Identity $u.SID).Enabled } }
        }
    }

    Write-Host "`n--- Other powerful AD groups (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners','Remote Desktop Users','Remote Management Users') {
        $mem = $null; try { $mem = Get-ADGroupMember $g -ErrorAction Stop } catch {}
        if ($mem) { Write-Host ("    {0,-30} {1}" -f $g, (($mem.SamAccountName) -join ', ')) -ForegroundColor Yellow }
    }

    Invoke-ServerResets $adUsers
}
try {
    if ($isDC) { Invoke-ServerDomainReview } else { Invoke-ServerLocalReview }
} finally {
    if ($journal) {
        $empty = $journal.Length -eq 0
        $journal.Dispose()
        if ($empty) { Remove-Item -LiteralPath $pwFile -Force -ErrorAction SilentlyContinue }
        else { Write-Host "Keep the encrypted recovery file private: $pwFile" -ForegroundColor Yellow }
    }
}

Write-Host ''
if ($reportOnly) { Write-Host 'Report only. No changes made.' -ForegroundColor Yellow }
elseif ($Apply) { Write-Host "$script:changes change(s) made$(if ($script:failed) { ", $script:failed FAILED" }). Verify access and required services." -ForegroundColor Cyan }
else { Write-Host 'Dry run: nothing changed. Re-run with -Apply to fix items one by one.' -ForegroundColor Cyan }
if ($script:failed) { exit 1 }
