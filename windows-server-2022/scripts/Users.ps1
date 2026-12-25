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
     A line that is not a name is reported with its number. It holds back only what it could
     change: "All staff" under [users] = no unlisted user is disabled or deleted; under [admins]
     also nobody is taken out of the administrators. Everything else goes on.

  2. Run:   .\Users.ps1 -ListFile .\users.txt
     It prints: unauthorized users, missing users, people who are admins but
     should not be, authorized admins who are not admins, disabled authorized users.

  3. Run:   .\Users.ps1 -ListFile .\users.txt -Apply
     Review the parsed names, confirm completeness, then answer one question per change.
     Unlisted user: y = disable (can be undone), delete = remove for good, Enter = leave.
     DELETING CANNOT BE UNDONE: a new account with the same name gets a new SID and none
     of the old rights. Name, SID, groups and description are saved first (CP-Accounts-*).
     Unlisted administrators can be taken out of the admin groups, one question each.
     You, and unlisted accounts that a service, a web site or a task with a saved password uses, are only
     named, never changed. README users among them are still offered to be enabled or made administrator.
     An unlisted account with an ordinary task is offered, and the task is named.
     If the services, tasks or web sites cannot be read, nothing is deleted and no password is changed.
     On a DC the changes count for the whole domain; the first question says so (-AllowDomainChanges leaves that sentence out).

  Exit codes: 0 = done, 1 = a change FAILED (the others ran), 2 = review only, nothing changed
  (no names in the list file, you did not confirm them, or the accounts could not be listed).

  Optional: -ResetPasswords offers individual rotations. Each recovery credential
  is saved and checked BEFORE use under LocalAppData\CP-Recovery-*. Use Import-Clixml
  as the same Windows user on the same machine. A record is a candidate until
  the corresponding change succeeds. Do not share or upload recovery material.

  Windows Server 2022 version. Works on member/standalone servers (local
  accounts) and on domain controllers (AD accounts; admin = Administrators /
  Domain Admins / Enterprise Admins / Schema Admins, including members hidden
  through their primary group). Never deletes or disables you, krbtgt, Guest, DefaultAccount
  or WDAGUtilityAccount; it offers to take the last four out of the admin groups. The built-in
  Administrator is only offered to be turned off. Stops on
  Windows 10/11 unless you add -Force.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ListFile,
    [switch]$Apply,
    [switch]$ResetPasswords,
    [switch]$AllowDomainChanges,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
# An error that stops the script must also set the exit code: a caller in the same window would otherwise see the 0 of an earlier command.
trap { Write-Host "STOPPED: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). Changes shown above were made; nothing after them." -ForegroundColor Red; exit 1 }
$requestedApply = $Apply
if (-not [Environment]::Is64BitProcess) { Write-Host 'Use 64-bit Windows PowerShell.' -ForegroundColor Red; exit 1 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell.' -ForegroundColor Red; exit 1 }
if (-not (Test-Path -LiteralPath $ListFile -PathType Leaf)) { Write-Host "List file not found: $ListFile" -ForegroundColor Red; exit 1 }

$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ([int]$osInfo.ProductType -notin 1,2,3) { throw 'Unknown Windows role. Stopping before changes.' }
$isDC  = ([int]$osInfo.ProductType -eq 2)
if ([int]$osInfo.ProductType -eq 1 -and -not $Force) {
    Write-Host "This Users.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation. Use the general version, or add -Force." -ForegroundColor Red
    exit 1
}
$me    = $env:USERNAME
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# ---------------------------------------------------------------- parse README list
# Who could a line be about? Only the users, unless it stands in the list of administrators or mentions them.
function Test-AboutAdmins([string]$mode, [string]$line) { return ($mode -eq 'admins' -or ($mode -ne 'users' -and $line -match '(?i)admin')) }
# $known: the accounts that exist (Name, Display). It decides whether an unusual line is a person or a sentence.
# An odd line holds back only what it could change, and it is named by its number:
#   Issues       it may allow people who are not named, so unlisted accounts are not disabled or deleted (HoldUnlisted)
#   HoldAdmins   it may allow administrators who are not named, so nobody is taken out of the administrators either
#   Doubt        people whose own line is unclear about administrator rights: only they keep them
#   Notes        one line to check by hand
# A name anywhere in the text is never offered for deletion (In-ReadmeText), also when it is in no list.
function Read-Roster([string]$text, $known = @()) {
    $a = @(); $u = @(); $groups = @{}; $mode = ''; $none = $false; $issues = @(); $heading = ''; $notes = @(); $maybe = @()
    $doubt = @(); $holdAdmins = $false; $no = 0; $skipTo = 0
    $flat = { param($s) "$s" -replace '[._\- ]', '' }
    # Words of a role or an instruction. Such a line may allow people without naming them.
    $roleRx = '(?i)\b(roles?|departments?|staff|employees?|members?|authori[sz]ed|except|including|only|everyone|anyone|all|operators?|engineers?|managers?|analysts?|technicians?|teachers?|students?|contractors?|developers?|administration|finance|marketing|accounting|sales|support|team|faculty|personnel|admins?|administrators?|users?|must|keep|remove|delete|approved)\b|do not'
    $all = @($text -split '\r?\n')
    foreach ($raw in $all) {
        $no++; if ($no -le $skipTo) { continue }
        $line = ($raw.Trim() -replace '^[\u2022\u2013\u2014\u00b7\u25cf\u25aa+*\-]\s+', '').Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line -match '^(?:critical\s+services?|competition\s+(?:guidelines?|scenario|info(?:rmation)?)|forensics?\s+questions?|unique\s+identifier)\b') { break }
        if ($line -match '^authorized administrators and users:?$') { continue }
        if ($line -match '^\[group\s+([^\[\]]+)\]$') {
            $group = $Matches[1].Trim()
            if (-not $groups.ContainsKey($group)) { $groups[$group] = @() }
            $mode = 'group'
            continue
        }
        if ($line -match '^\[(admins?|administrators?|users?)\]$' -or
            $line -match '^(?:authorized\s+)?(?:(?:standard|domain|regular|local|enterprise)\s+)?(admin(?:istrator)?s?|users?)\s*(?:\([^)]*\))?\s*:?$') {
            $mode = if ($Matches[1] -match '^adm') { 'admins' } else { 'users' }
            continue
        }
        if ($line -match '^authorized\s+(?:(?:standard|domain|regular|local|enterprise)\s+)?(admin(?:istrator)?s?|users?)\s*(?:\([^)]*\))?\s*:\s*(\S.*)$') {
            $mode = if ($Matches[1] -match '^adm') { 'admins' } else { 'users' }
            $line = $Matches[2]   # names on the header's own line
        }
        if ($line -match '^password\s*:') { continue }
        if ($line -match '^\(.*\)$' -and $line -notmatch '^\(none\)$') {
            if ($mode -ne 'group' -and $line -match '(?i)\b(everyone|anyone|roles?|members?|except|staff|departments?|employees?)\b') { $issues += "line ${no}: a note that may allow or exclude people: $line"; if (Test-AboutAdmins $mode $line) { $holdAdmins = $true } }
            continue
        }
        if ($line -match '^\(?none\)?$') {
            if ($mode -eq 'users') { $none = $true } else { $notes += "line ${no}: 'none' does not belong to the list of standard users, so it is not used" }
            continue
        }
        if (-not $mode -or $mode -eq 'unknown') {
            $where = if ($mode) { "is under the heading '$heading', which is not a list of users or administrators" } else { 'is above the first list' }
            # A rule for a whole group of people can allow accounts that nobody names. Any other line only counts for the names in it.
            if ($line -match '(?i)\b(everyone|anyone|all|any|staff|departments?|employees?|personnel|except)\b') { $issues += "line $no $where, and may allow people without naming them: $line"; if (Test-AboutAdmins $mode $line) { $holdAdmins = $true } }
            else { $notes += "line $no $where, so it is not used. People named there are left alone: $line" }
            continue
        }
        # a comma list, but not a sentence with commas
        $pieces = if ($line -notmatch '[(:]' -and $line -match ',') { @($line -split '\s*,\s*' | Where-Object { $_ }) } else { @($line) }
        foreach ($piece in $pieces) {
            $comment = if ($piece -match '[\(\[](.*)$') { $Matches[1] } else { '' }
            if ($piece -match '\([^)]*$') {
                # A note can go on over a few lines. Without an end it counts as one line, so that it cannot swallow the rest of the list.
                for ($j = $no; $j -lt [Math]::Min($no + 6, $all.Count); $j++) {
                    if ($all[$j] -match '\)\s*$' -and $all[$j] -notmatch '\(') { $skipTo = $j + 1; break }
                    if ($all[$j] -match '^\s*\[|:\s*$|^\s*$') { break }
                }
                if (-not $skipTo -or $skipTo -le $no) { $notes += "line ${no}: the note with ( is never closed, so it ends with its own line" }
            }
            $name = ($piece -split '\s*[\(\[]',2)[0].Trim()
            if (-not $name) { $heading = $piece; $mode = 'unknown'; $notes += "line ${no}: unknown heading '$piece'. The names under it are in no list and are left alone"; continue }
            if ($name -match '^([^:]+?)\s*:\s*(\S.*)$') {
                $left = $Matches[1]; $right = $Matches[2]
                if ($left -match '^(?:software|instructions?|notes?|important|warning|hint|groups?|roles?|title|e-?mail|department|description|full ?name|https?|rdp|iis|ssh|ftp|services?)$') { $notes += "line ${no}: not an account: $piece"; continue }
                $name = if ($left -match '^(?:user(?: ?name)?|account(?: name)?|log(?:in|on)(?: name)?|name)$') { $right } else { $left }
            }
            if ($name -match ':$') { $heading = $piece; $mode = 'unknown'; $notes += "line ${no}: unknown heading '$piece'. The names under it are in no list and are left alone"; continue }
            $hit = @($known | Where-Object { $_.Name -ieq $name })
            if (-not $hit.Count) {
                # The README may give the full name, a spelling with a space, or more than the 20 characters Windows keeps
                $f = & $flat $name
                $hit = @($known | Where-Object { (& $flat $_.Name) -ieq $f -or ($_.Display -and (& $flat $_.Display) -ieq $f) -or ($name.Length -gt 20 -and $_.Name -ieq $name.Substring(0,20)) })
                if ($hit.Count -eq 1) { $notes += "'$name' is the account '$($hit[0].Name)'"; $name = $hit[0].Name }
            }
            if ($hit.Count -ne 1) {
                $oneWord = $name -match '^[\p{L}\p{N}_][\p{L}\p{N}._$''-]*$' -and $name -notmatch '\.$'
                if ($name -match $roleRx -and ($name -match '\s' -or $name -match "^(?:$roleRx)$")) {
                    if ($mode -eq 'group') { $notes += "line ${no}: a role or instruction instead of a name: $piece" }
                    else { $issues += "line ${no}: a role or instruction instead of a name: $piece"; if (Test-AboutAdmins $mode $piece) { $holdAdmins = $true } }
                    continue
                }
                if (-not $oneWord -or $name.Length -gt 20) { $notes += "line ${no}: no account found for this line, look for it by hand: $piece"; $maybe += $name; continue }
            }
            # 'remove' in a comment is a reason to ask a human; 'do not remove' only repeats what the list already says
            $said = $comment -replace '(?i)\b(do not|don.?t|never)\s+(remove|delete|disable)\b', ''
            if ($said -match '(?i)\b(remove|delete|disable|fired|former|no longer|left the|not (?:authori[sz]ed|allowed))\b') {
                $notes += "line ${no}: the comment contradicts the list, so $name is left alone. Decide by hand: $piece"; $maybe += $name; continue
            }
            if ($mode -eq 'users' -and $said -match '(?i)\badmin(istrator)?s?\b' -and $said -notmatch '(?i)\b(not?|non|never|isn.?t|without)\b') {
                $notes += "line ${no}: $name is in the list of standard users, but the comment speaks of an administrator. Administrator rights of $name stay as they are: $piece"; $doubt += $name
            }
            if ($mode -eq 'admins' -and $a -notcontains $name) { $a += $name }
            if ($mode -eq 'users' -and $u -notcontains $name) { $u += $name }
            if ($mode -eq 'group') { $groups[$group] += $name }
        }
    }
    if (-not $a.Count) { $issues += 'no administrator is named'; $holdAdmins = $true }
    if (-not $u.Count -and -not $none) { $issues += 'no standard users are named (possibly the README allows them by role)' }
    if ($none -and $u.Count) { $notes += "'none' stands next to named users. The named users count" }
    foreach ($n in @($u | Where-Object { $a -contains $_ })) { $notes += "'$n' is in both lists and counts as an administrator" }
    foreach ($g in $groups.Keys) { $notes += "group ${g}: check by hand that $($groups[$g] -join ', ') are its members" }
    $u = @($u | Where-Object { $a -notcontains $_ })
    [pscustomobject]@{ HoldUnlisted=[bool]$issues.Count; HoldAdmins=[bool]$holdAdmins; Doubt=@($doubt); Admins=$a; Users=$u; Groups=$groups; Issues=@($issues | Select-Object -Unique); Notes=@($notes | Select-Object -Unique); Maybe=@($maybe) }
}
$listText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ListFile).ProviderPath, (New-Object Text.UTF8Encoding($false,$true)))
$known = @()
try {
    if ($isDC) { Import-Module ActiveDirectory -ErrorAction Stop; $known = @(Get-ADUser -Filter * -Properties DisplayName -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.SamAccountName; Display = $(if ($_.DisplayName) { $_.DisplayName } else { $_.Name }) } }) }
    else { $known = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Display = $_.FullName } }) }
} catch { Write-Host "[?] The account list could not be read yet, so names are only checked by their spelling: $($_.Exception.Message)" -ForegroundColor Yellow }
$roster = Read-Roster $listText $known
$admins = $roster.Admins; $users = $roster.Users
$authorized = @($admins) + @($users)
Write-Host "README: $($admins.Count) admins, $($users.Count) standard users" -ForegroundColor Cyan
foreach ($x in $roster.Notes) { Write-Host "[?] $x" -ForegroundColor Yellow }
$reportOnly = -not $authorized.Count
if ($reportOnly) { $roster.Issues += 'no names were found in the list file' }
$keepUnlisted = $roster.HoldUnlisted; $keepAdmins = $roster.HoldAdmins
if ($keepUnlisted -and -not $reportOnly) {
    Write-Host "[?] HELD BACK: disabling or deleting unlisted users$(if ($keepAdmins) { ', and taking anybody out of the administrators' }), because the list may not name everybody. Those are NOT offered for deletion: compare them with the README by hand. Everything else goes on. The reason:" -ForegroundColor Yellow
    foreach ($x in $roster.Issues) { Write-Host "      $x" -ForegroundColor Yellow }
}
if (-not $reportOnly) {
    Write-Host "Admins: $($admins -join ', ')  Users: $($users -join ', ')"
    if ($Apply) {
        $q = "Is this every $(if ($keepUnlisted -and -not $keepAdmins) { 'administrator' } else { 'person' }) the README names, also in its sentences$(if ($keepAdmins) { ', apart from the lines above' })?"
        if ($isDC -and -not $AllowDomainChanges) { $q += ' This is a domain controller, so changes count for the whole domain.' }
        if ((Read-Host "$q [y/N]") -notmatch '^\s*(yes|y)\s*$') { $reportOnly = $true; $roster.Issues += 'unconfirmed names' }
    }
}
if ($reportOnly) {
    Write-Host "[?] REVIEW ONLY: $($roster.Issues -join '; '). No account changes. Unlisted accounts are NOT offered for deletion. Correct the list file, then run this again." -ForegroundColor Yellow
    $Apply = $false
}

function In-List([string]$n, $list) { return @($list | Where-Object { $_ -ieq $n }).Count -gt 0 }
# Safety net: an account named anywhere in the README text is never offered for deletion, even if parsing missed it.
# A README name that is missing, and an extra account that shares a name part with it (stanley.stevenson vs
# mr.stevenson), may be one person renamed. Report both and let a human decide instead of delete + create.
function Get-LookAlike([string]$acct, [string]$display, $missing) {
    foreach ($n in $missing) {
        $parts = @($n -split '[._\- ]+' | Where-Object { $_ })
        if ($parts.Count -gt 1) {
            $norm = $parts -join ''
            if (($display -replace '[._\- ]','') -eq $norm -or ($acct -replace '[._\- ]','') -in $norm,($parts[0][0].ToString()+$parts[-1])) { return $n }
        }
        foreach ($t in @($n -split '[._\- ]' | Where-Object { $_.Length -ge 4 })) {
            if ($acct -match [regex]::Escape($t) -or $display -match [regex]::Escape($t)) { return $n }
        }
    }
    return $null
}
function In-ReadmeText([string]$n) { return $listText -match ('(?im)(?<![\p{L}\p{N}_])' + [regex]::Escape($n) + '(?![\p{L}\p{N}_])') }
function Ask([string]$q) {
    if (-not $Apply -or $reportOnly) { return $false }
    return ((Read-Host "$q [y/N]") -match '^\s*(y|yes)\s*$')
}
# One question per unlisted account. Disabling is the first choice, because it can be undone.
function Ask-Unlisted([string]$who, [bool]$enabled) {
    if (-not $Apply -or $reportOnly -or $keepUnlisted) { return '' }
    if ($script:unreadable.Count) {
        # A service, task or web site that could not be read may need this account. Disabling can be undone, deleting cannot.
        if (-not $enabled) { return '' }
        return $(if ((Read-Host "    Unlisted $who - y = disable (can be undone). A service or task that could not be read may use it; deleting is held back [y/N]") -match '^\s*(y|yes)\s*$') { 'disable' })
    }
    $choices = if ($enabled) { 'y = disable (can be undone), delete = remove for good (cannot be undone) [y/delete/N]' } else { 'already disabled, delete = remove for good (cannot be undone) [delete/N]' }
    $a = (Read-Host "    Unlisted $who - $choices").Trim()
    if ($a -ieq 'delete') { return 'delete' }
    if ($enabled -and $a -match '^(y|yes)$') { return 'disable' }
    return ''
}
# Writes down what is needed to understand an account later. A failed save stops the change it belongs to.
function Save-AccountRecord($record) {
    if (-not $script:recordFile) {
        $dir = [Environment]::GetFolderPath('Desktop')
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { $dir = [Environment]::GetFolderPath('LocalApplicationData') }
        if (-not $dir) { throw 'no folder to save the account details in' }
        $script:recordFile = Join-Path $dir "CP-Accounts-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
    }
    $textOut = ($record | Format-List * | Out-String -Width 4000).Trim()
    Add-Content -LiteralPath $script:recordFile -Value "$textOut`r`n" -Encoding UTF8 -ErrorAction Stop
    if (-not ([IO.File]::ReadAllText($script:recordFile).Contains([string]$record.SID))) { throw 'the account details were not saved' }
    Write-Host "    details saved in $script:recordFile" -ForegroundColor DarkGray
}
# Makes a change, then CHECKS it: the green line and the count mean the new state was seen, not just that nothing complained.
function Change([string]$cpOkText, [scriptblock]$cpDo, [scriptblock]$cpCheck) {
    $cpWhy = ''; $ErrorActionPreference = 'Stop'
    try { $cpErr = @(& $cpDo 2>&1 | Where-Object { $_ -is [Management.Automation.ErrorRecord] }) | Select-Object -First 1; if ($cpErr) { $cpWhy = $cpErr.Exception.Message } } catch { $cpWhy = $_.Exception.Message }
    if ($cpWhy) { $cpWhy = "$cpWhy Check the account before you try again" }
    $cpOk = $false
    try { $ErrorActionPreference = 'Stop'; $cpOk = [bool](& $cpCheck) } catch { if (-not $cpWhy) { $cpWhy = 'verification failed' } }
    if ($cpOk -and -not $cpWhy) { $script:changes++; Write-Host "    $cpOkText" -ForegroundColor Green } else { $script:failed++; Write-Host "    FAILED (not $cpOkText)$(if ($cpWhy) { ": $("$cpWhy".Trim())" })" -ForegroundColor Red }
}
function Show-Unlisted([int]$unlisted, [int]$total) {
    if ($unlisted -ge 5 -and $unlisted -gt $total / 2) { Write-Host "    WARNING: $unlisted of $total accounts are not in your list. Is a part of the README missing from it? Check before any changes." -ForegroundColor Red }
}
function New-StrongPassword {
    # Uniform random characters, with rejection of candidates missing a class.
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnopqrstuvwxyz','23456789','!#%+=?@')
    $alphabet = $sets -join ''
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $buf = New-Object byte[] 1
        do {
            $result = New-Object Security.SecureString
            $classes = @{}
            while ($result.Length -lt 24) {
                $rng.GetBytes($buf)
                if ($buf[0] -ge (256 - (256 % $alphabet.Length))) { continue }
                $c = $alphabet[$buf[0] % $alphabet.Length]
                $result.AppendChar($c)
                foreach ($set in $sets) { if ($set.Contains([string]$c)) { $classes[$set] = $true } }
            }
            if ($classes.Count -lt 4) { $result.Dispose() }
        } while ($classes.Count -lt 4)
        $result.MakeReadOnly()
        return $result
    } finally { $rng.Dispose() }
}
function Save-Candidate([string]$account) {
    if (-not $script:pwDir) {
        $base = [Environment]::GetFolderPath('LocalApplicationData')
        if (-not $base) { throw 'No folder for the recovery file.' }
        New-Item -ItemType Directory -Path $base -Force -ErrorAction Stop | Out-Null   # SYSTEM may not have this folder yet
        if ($meSid -eq 'S-1-5-18') { Write-Host '    You run as SYSTEM: only SYSTEM on this computer can open the recovery files.' -ForegroundColor Yellow }
        $folder = Join-Path $base "CP-Recovery-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        $sid = New-Object Security.Principal.SecurityIdentifier($meSid)
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
        Set-Acl -LiteralPath $folder -AclObject $acl -ErrorAction Stop
        $script:pwDir = $folder
    }
    $file = Join-Path $script:pwDir "$([guid]::NewGuid()).xml"
    $credential = New-Object Management.Automation.PSCredential($account,(New-StrongPassword))
    $credential | Export-Clixml -LiteralPath $file -NoClobber -ErrorAction Stop
    $saved = Import-Clixml -LiteralPath $file -ErrorAction Stop
    if ($saved -isnot [Management.Automation.PSCredential] -or $saved.UserName -cne $account -or $saved.Password.Length -ne 24) {
        throw 'Recovery readback failed.'
    }
    Write-Host "    Encrypted recovery candidate for $account saved at $file (valid only if changed)." -ForegroundColor Yellow
    return $saved.Password
}
$skipRid = '-(500|501|502|503|504)$'   # Administrator, Guest, krbtgt, DefaultAccount, WDAGUtilityAccount
$appUserRx = '^(?i)(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET|MSOL_.*|HealthMailbox.*|SM_[0-9a-f]+|SQLServer.*User.*)$'   # accounts a program made for itself: IME_* is MailEnable (System Hardening 9), IUSR is IIS, MSOL_ is Entra Connect
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom has an AD user MAGISTRATE): never touch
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
$script:unreadable = @(); $script:taskOwners = @{}
try { $usedAccounts = Get-UsedAccounts }
catch {
    $usedAccounts = @{}; $reportOnly = $true; $Apply = $false
    Write-Host "[?] REVIEW ONLY: the accounts could not be listed. $($_.Exception.Message)" -ForegroundColor Yellow
}
if ($script:unreadable.Count) { Write-Host "[?] HELD BACK: deleting accounts and changing passwords, because it could not be read which accounts these use: $($script:unreadable -join '; '). Everything else goes on." -ForegroundColor Yellow }
foreach ($x in $script:unresolved) { Write-Host "[?] $x. Check it by hand; everything else goes on." -ForegroundColor Yellow }
function Get-AppUse([string]$acct) {
    if ($usedAccounts.ContainsKey($acct)) { return "is used by $($usedAccounts[$acct])" }
    if ($acct -match $appUserRx -or $acct -match $engineUserRx -or ($isDC -and $acct.EndsWith('$'))) { return 'requires manual review' }
    return ''
}
# A README user that something uses is still created, enabled or made administrator, but you see what depends on the account.
function Show-AppUse([string]$acct) { $use = Get-AppUse $acct; if ($use) { Write-Host "    note: $acct $use. Check that this still works afterwards." -ForegroundColor Yellow } }
function Get-TaskDoubt { if (@($script:unreadable) -match '^scheduled tasks') { ' The scheduled tasks could not be read: one may need this account as an administrator.' } }
function Show-TaskOwner([string]$acct) { if ($script:taskOwners[$acct]) { Write-Host "    note: a scheduled task runs as ${acct}: $($script:taskOwners[$acct]). It stops when the account is disabled or deleted. Look at it first." -ForegroundColor Yellow } }
function Test-Engine([string]$acct) { if ($acct -match $engineUserRx) { Write-Host "    ${acct}: scoring engine account - leave it alone" -ForegroundColor DarkGray; return $true }; return $false }
function Add-Failure([string]$what, $e) { $script:failed++; Write-Host "    FAILED: $what - $($e.Exception.Message) The rest goes on." -ForegroundColor Red }
$script:changes = 0; $script:failed = 0
$created = New-Object 'System.Collections.Generic.List[string]'      # names created in this run
$deleted = @()                                                       # SIDs deleted in this run
$listFailed = $false
$script:pwDir = $null; $script:recordFile = $null

function Get-LocalRecord($account) {
    $in = foreach ($g in Get-LocalGroup) { try { if (Test-Member $g $account) { $g.Name } } catch { "$($g.Name) (could not be read)" } }
    [pscustomobject]@{ Name=$account.Name; SID=$account.SID.Value; FullName=$account.FullName; Description=$account.Description; Enabled=$account.Enabled
        PasswordLastSet=$account.PasswordLastSet; LastLogon=$account.LastLogon; Groups=($in -join ', '); Saved=(Get-Date) }
}

function Get-MembersChecked($group) {
    try { return @(Get-LocalGroupMember -Group $group -ErrorAction Stop) }
    catch {
        # Get-LocalGroupMember fails the entire enumeration on one unresolvable SID.
        $all = Get-AdsiMembers $group.Name
        foreach ($m in $all) {
            $user = $local | Where-Object { $_.SID.Value -eq $m.SID.Value }
            if ($user) { $user } else { $m }
        }
    }
}
function Get-AdsiMembers([string]$name) {
    foreach ($m in ([ADSI]"WinNT://$env:COMPUTERNAME/$name,group").Invoke('Members')) {
        $raw = $m.GetType().InvokeMember('objectSid','GetProperty',$null,$m,$null)
        $sid = New-Object Security.Principal.SecurityIdentifier([byte[]]$raw,0)
        # One deleted member must not turn the others into numbers: ask for each name separately
        $name2 = $sid.Value; try { $name2 = $sid.Translate([Security.Principal.NTAccount]).Value } catch { }
        $class = ''; try { $class = [string]$m.GetType().InvokeMember('Class','GetProperty',$null,$m,$null) } catch { }
        [pscustomobject]@{ SID=$sid; Name=$name2; ObjectClass=$class }
    }
}
function Test-Member($group, $account) {
    return [bool](Get-MembersChecked $group | Where-Object { $_.SID.Value -eq $account.SID.Value })
}
function Remove-AdminSafely($account) {
    # Never remove the last known membership if Users could not be added or verified.
    if (-not (Test-Member $usersGroup $account)) {
        Add-LocalGroupMember -Group $usersGroup -Member $account -ErrorAction Stop
        if (-not (Test-Member $usersGroup $account)) { throw 'Users membership not confirmed, kept administrator membership' }
    }
    Remove-LocalGroupMember -Group $adminGroup -Member $account -ErrorAction Stop
}

if (-not $isDC) {
    # ============================================================ LOCAL ACCOUNTS
    $local = @(Get-LocalUser -ErrorAction Stop)
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545' -ErrorAction Stop
    try { $adminMembers = @(Get-MembersChecked $adminGroup) }
    catch {
        $listFailed = $true
        $adminMembers = @()
        Write-Host '[?] HELD BACK: administrators could not be checked, so nobody is added to or taken out of that group. Look at it with: net localgroup Administrators' -ForegroundColor Yellow
    }

    Write-Host "`n--- Users on this machine that are NOT in the README" -ForegroundColor Cyan
    $missingNames = @(@($authorized) + @($roster.Maybe) | Where-Object { $n = $_; -not ($local | Where-Object { $_.Name -ieq $n }) })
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
            Show-TaskOwner $u.Name
            $targets += $u
        }
    }
    if (-not $reportOnly) { foreach ($u in $targets) {
        $choice = Ask-Unlisted "local user '$($u.Name)'" $u.Enabled
        if ($choice -eq 'disable') {
            Change 'disabled' { Save-AccountRecord (Get-LocalRecord $u); Disable-LocalUser -SID $u.SID -ErrorAction Stop } { -not (Get-LocalUser -SID $u.SID -ErrorAction Stop).Enabled }
        } elseif ($choice -eq 'delete') {
            Change 'deleted (the files in C:\Users stay)' { Save-AccountRecord (Get-LocalRecord $u); Remove-LocalUser -SID $u.SID -ErrorAction Stop } { -not (Get-LocalUser | Where-Object { $_.SID.Value -eq $u.SID.Value }) }
            if (-not (Get-LocalUser | Where-Object { $_.SID.Value -eq $u.SID.Value })) { $deleted += $u.SID.Value }
        }
    } }

    Write-Host "`n--- README users missing from this machine" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        try {
            if (Test-Engine $n) { continue }
            if (-not ($local | Where-Object { $_.Name -ieq $n })) {
                $twin = $local | Where-Object { -not (In-List $_.Name $authorized) -and (Get-LookAlike $_.Name $_.FullName @($n)) } | Select-Object -First 1
                if ($twin) { Write-Host "[?] $n does not exist, but '$($twin.Name)' looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
                Write-Host "[?] $n does not exist (README sometimes asks you to create users)" -ForegroundColor Yellow
                Show-AppUse $n
                if (Ask "    Create '$n' with a random password (encrypted recovery)?") {
                    Change 'created' {
                        $pw = Save-Candidate $n
                        New-LocalUser -Name $n -Password $pw -ErrorAction Stop | Out-Null

                        $created.Add($n)
                        net user "$n" /passwordreq:yes 2>&1 | Out-Null   # New-LocalUser leaves 'password not required' set
                        if ($LASTEXITCODE) { throw 'Could not set password requirement' }
                        $newUser = Get-LocalUser -Name $n -ErrorAction Stop
                        if (-not (Test-Member $usersGroup $newUser)) { Add-LocalGroupMember -Group $usersGroup -Member $newUser -ErrorAction Stop }
                        if (-not (Test-Member $usersGroup $newUser)) { throw 'Users membership not confirmed' }
                    } { Get-LocalUser | Where-Object { $_.Name -ieq $n } }
                }
            }
        } catch { Add-Failure "$n was not checked completely" $_ }
    }

    Write-Host "`n--- Administrators group" -ForegroundColor Cyan
    foreach ($m in $adminMembers) {
        try {
            $short = ($m.Name -split '\\')[-1]
            if ($m.SID.Value -match '-500$' -or $m.SID.Value -eq $meSid -or $deleted -contains $m.SID.Value) { continue }
            $account = $local | Where-Object { $_.SID.Value -eq $m.SID.Value }
            if (-not $account) {
                # A domain user or a leftover SID can go like a local one. A group cannot be judged by one name.
                $gone = "$($m.Name)" -match '^S-1-5-21-'
                if ($gone -and $m.SID.Value -match '-5\d\d$') { Write-Host "[?] $($m.SID.Value) is a built-in group or account of a domain (512 = Domain Admins). Its name cannot be looked up now, so it is not offered." -ForegroundColor Yellow; continue }
                if ("$($m.ObjectClass)" -ne 'User' -and -not $gone) { Write-Host "[?] $($m.Name) ($($m.SID.Value)) is a group or a member that cannot be read. Check it by hand." -ForegroundColor Yellow; continue }
                if (In-List $short $admins) { continue }
                Write-Host "[!] $($m.Name) is an administrator but not a README admin$(if ($gone) { ' (an account that no longer exists, or that cannot be looked up now)' })" -ForegroundColor Red
                $use = Get-AppUse $short
                if ($use) { Write-Host "[?] $($m.Name) $use. Check it by hand." -ForegroundColor Yellow; continue }
                if ($keepAdmins) { continue }
                if (Ask "    Remove '$($m.Name)' from Administrators?$(Get-TaskDoubt)") {
                    Change 'removed from Administrators' { Save-AccountRecord ([pscustomobject]@{ Name=$m.Name; SID=$m.SID.Value; Groups=$adminGroup.Name; Saved=(Get-Date) }); Remove-LocalGroupMember -Group $adminGroup -Member $m.SID.Value -ErrorAction Stop } { -not (Test-Member $adminGroup $m) }
                }
                continue
            }
            $short = $account.Name
            if (-not (In-List $short $admins)) {
                Write-Host "[!] $short is an administrator but not a README admin" -ForegroundColor Red
                $use = Get-AppUse $short
                if ($use) { Write-Host "[?] $short $use, so it is not offered. Check by hand whether it needs administrator rights." -ForegroundColor Yellow; continue }
                if ((In-ReadmeText $short) -and -not (In-List $short $users)) { Write-Host "[?] $short is named in the README text but not in a list. Check by hand." -ForegroundColor Yellow; continue }
                if ($keepAdmins) { continue }
                if (In-List $short $roster.Doubt) { Write-Host "[?] ${short}: the comment in the README list speaks of an administrator. Not offered, decide by hand." -ForegroundColor Yellow; continue }
                if ($m.SID.Value -match $skipRid) {   # Guest, DefaultAccount: they never belong here, and not in Users either
                    if (Ask "    Remove the built-in account '$short' from Administrators?") { Change 'removed from Administrators' { Save-AccountRecord (Get-LocalRecord $account); Remove-LocalGroupMember -Group $adminGroup -Member $account -ErrorAction Stop } { -not (Test-Member $adminGroup $account) } }
                    continue
                }
                Show-TaskOwner $short
                if (Ask "    Remove '$short' from Administrators (it stays a normal user)?$(Get-TaskDoubt)") {
                    Change 'removed from Administrators and verified in Users' { Save-AccountRecord (Get-LocalRecord $account); Remove-AdminSafely $account } {
                        (Test-Member $usersGroup $account) -and -not (Test-Member $adminGroup $account)
                    }
                }
            }
        } catch { Add-Failure "$($m.Name) was not checked completely" $_ }
    }
    if ($created.Count) { $local = @(Get-LocalUser -ErrorAction Stop) }
    $builtin = $local | Where-Object { $_.SID.Value -like '*-500' }
    if ($builtin -and $builtin.Enabled -and $builtin.SID.Value -ne $meSid -and -not (In-List $builtin.Name $authorized)) {
        $use = Get-AppUse $builtin.Name
        if ($use) { Write-Host "[?] the built-in Administrator '$($builtin.Name)' is enabled and $use - check it by hand" -ForegroundColor Yellow }
        else {
            Write-Host "[?] the built-in Administrator '$($builtin.Name)' is enabled but not in the README. It is usually turned off (you sign in as '$me')." -ForegroundColor Yellow
            # Somebody else must still be able to administer this computer: you, or an enabled README admin
            $others = @($local | Where-Object { $_.Enabled -and (In-List $_.Name $admins) -and @($adminMembers | ForEach-Object { $_.SID.Value }) -contains $_.SID.Value })
            if ($meSid -eq 'S-1-5-18' -and -not $others.Count) { Write-Host '    Not offered: no enabled README admin is in Administrators yet.' -ForegroundColor Yellow }
            elseif (Ask "    Disable '$($builtin.Name)'?") { Change 'disabled' { Save-AccountRecord (Get-LocalRecord $builtin); Disable-LocalUser -SID $builtin.SID -ErrorAction Stop } { -not (Get-LocalUser -SID $builtin.SID).Enabled } }
        }
    }
    foreach ($n in $admins) {
        try {
            $acct = $local | Where-Object { $_.Name -ieq $n }
            if (-not $listFailed -and $acct -and $acct.SID.Value -notmatch $skipRid -and $n -notmatch $engineUserRx -and -not (Test-Member $adminGroup $acct)) {
                Write-Host "[!] README admin '$n' is not in Administrators" -ForegroundColor Red
                Show-AppUse $n
                if (Ask "    Add '$n' to Administrators?") { Change 'added' { Add-LocalGroupMember -Group $adminGroup -Member $acct -ErrorAction Stop } { Test-Member $adminGroup $acct } }
            }
        } catch { Add-Failure "$n was not checked completely" $_ }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    foreach ($u in $local | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        try {
            if ((In-List $u.Name $authorized) -and $u.Name -notmatch $engineUserRx) {
                Write-Host "[?] $($u.Name) is disabled" -ForegroundColor Yellow
                Show-AppUse $u.Name
                if (Ask "    Enable '$($u.Name)'?") { Change 'enabled' { Enable-LocalUser -SID $u.SID -ErrorAction Stop } { (Get-LocalUser -SID $u.SID).Enabled } }
            }
        } catch { Add-Failure "$($u.Name) was not checked completely" $_ }
    }

    Write-Host "`n--- Other groups that grant power (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'S-1-5-32-555','S-1-5-32-551','S-1-5-32-580','S-1-5-32-578','S-1-5-32-556','S-1-5-32-547') {
        $grp = Get-LocalGroup -SID $g -ErrorAction SilentlyContinue
        if (-not $grp) { continue }
        try { $mem = Get-MembersChecked $grp } catch { Write-Host "[?] Could not read $($grp.Name)"; continue }
        if ($mem) { Write-Host ("    {0,-32} {1}" -f $grp.Name, (($mem.Name) -join ', ')) -ForegroundColor Yellow }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if ($script:unreadable.Count) { Write-Host '    HELD BACK: it is not known which accounts have their password saved somewhere (see above).' -ForegroundColor Yellow }
        elseif (Ask "Give every authorized user except '$me' a new random password (individual encrypted recovery)?") {
            foreach ($u in Get-LocalUser | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SID.Value -ne $meSid -and (In-List $_.Name $authorized) -and -not (In-List $_.Name $created) }) {
                $use = Get-AppUse $u.Name
                if ($use -eq 'is used by the main user') { Write-Host "    note: Windows may sign in as $($u.Name) automatically with the old password. Harden.ps1 turns that off." -ForegroundColor Yellow }
                elseif ($use) { Write-Host "    $($u.Name) NOT changed: it $use, which has the old password saved. Change it in both places by hand." -ForegroundColor Yellow; continue }
                if (-not (Ask "    Rotate password for '$($u.Name)'?")) { continue }
                $t0 = (Get-LocalUser -SID $u.SID -ErrorAction Stop).PasswordLastSet
                Change "$($u.Name) changed" { $pw = Save-Candidate $u.Name; Set-LocalUser -SID $u.SID -Password $pw -ErrorAction Stop } { (Get-LocalUser -SID $u.SID).PasswordLastSet -gt $t0 }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}
else {
    # ============================================================ ACTIVE DIRECTORY
    Import-Module ActiveDirectory -ErrorAction Stop
    $adUsers = @(Get-ADUser -Filter * -Properties Enabled,Description,ServicePrincipalName,AdminCount,PrimaryGroupID -ErrorAction Stop)
    $adminGroups = 'Administrators','Domain Admins','Enterprise Admins','Schema Admins'
    $membersByGroup = @{}
    foreach ($groupName in $adminGroups) {
        try {
            $group = Get-ADGroup -Identity $groupName -ErrorAction Stop
            $rid = [int]($group.SID.Value -split '-')[-1]
            $combined = @(Get-ADGroupMember -Identity $group -ErrorAction Stop) + @($adUsers | Where-Object { $_.PrimaryGroupID -eq $rid })
            $membersByGroup[$groupName] = @($combined | Sort-Object DistinguishedName -Unique)
        } catch {
            Write-Host "[?] HELD BACK: $groupName could not be read, so its members are not changed. Look at it in dsa.msc: $($_.Exception.Message)" -ForegroundColor Yellow
            $listFailed = $true
        }
    }
    function Get-AdRecord($account) {
        $x = Get-ADUser -Identity $account.SID -Properties Description,DisplayName,MemberOf,PrimaryGroupID,ServicePrincipalName,PasswordLastSet,LastLogonDate,UserPrincipalName -ErrorAction Stop
        [pscustomobject]@{ Name=$x.SamAccountName; SID=$x.SID.Value; DisplayName=$x.DisplayName; Description=$x.Description; Enabled=$x.Enabled; DN=$x.DistinguishedName; UPN=$x.UserPrincipalName
            PasswordLastSet=$x.PasswordLastSet; LastLogon=$x.LastLogonDate; SPN=($x.ServicePrincipalName -join ', '); PrimaryGroupID=$x.PrimaryGroupID; Groups=($x.MemberOf -join '; '); Saved=(Get-Date) }
    }
    function Get-Sam([string]$sam) { return @(Get-ADUser -Filter "SamAccountName -eq '$($sam.Replace("'", "''"))'" -Properties PasswordLastSet -ErrorAction Stop) }
    Write-Host "`n--- AD users NOT in the README" -ForegroundColor Cyan
    $missingNames = @(@($authorized) + @($roster.Maybe) | Where-Object { $n = $_; -not ($adUsers | Where-Object { $_.SamAccountName -ieq $n }) })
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
            Show-TaskOwner $u.SamAccountName
            $targets += $u
        }
    }
    if ($targets.Count) { Write-Host '[?] Services on OTHER computers can use an AD account too, and that is not visible here. Disable first; delete only when you are sure.' -ForegroundColor Yellow }
    if (-not $reportOnly) { foreach ($u in $targets) {
        $choice = Ask-Unlisted "AD user '$($u.SamAccountName)'" $u.Enabled
        if ($choice -eq 'disable') {
            Change 'disabled' { Save-AccountRecord (Get-AdRecord $u); Disable-ADAccount -Identity $u.SID -ErrorAction Stop } { -not (Get-ADUser -Identity $u.SID -ErrorAction Stop).Enabled }
        } elseif ($choice -eq 'delete') {
            # "Access is denied" here usually means the object is protected from accidental deletion (dsa.msc > Advanced Features > Object tab)
            Change 'deleted' { Save-AccountRecord (Get-AdRecord $u); Remove-ADUser -Identity $u.SID -Confirm:$false -ErrorAction Stop } { @(Get-Sam $u.SamAccountName).Count -eq 0 }
            if (-not @(Get-Sam $u.SamAccountName).Count) { $deleted += $u.SID.Value }
        }
    } }

    Write-Host "`n--- README users missing from AD" -ForegroundColor Cyan
    foreach ($n in $authorized) {
        try {
            if (Test-Engine $n) { continue }
            if (-not ($adUsers | Where-Object { $_.SamAccountName -ieq $n })) {
                $twin = $adUsers | Where-Object { -not (In-List $_.SamAccountName $authorized) -and (Get-LookAlike $_.SamAccountName $_.Name @($n)) } | Select-Object -First 1
                if ($twin) { Write-Host "[?] $n does not exist in AD, but '$($twin.SamAccountName)' ($($twin.Name)) looks like the same person - decide by hand" -ForegroundColor Yellow; continue }
                Write-Host "[?] $n does not exist in AD" -ForegroundColor Yellow
                Show-AppUse $n
                if (Ask "    Create AD user '$n' with a random password (encrypted recovery)?") {
                    Change 'created' {
                        $pw = Save-Candidate $n
                        New-ADUser -Name $n -SamAccountName $n -AccountPassword $pw -Enabled $true -ErrorAction Stop

                        $created.Add($n)
                    } { @(Get-Sam $n | Where-Object { $_.Enabled }).Count -eq 1 }
                }
            }
        } catch { Add-Failure "$n was not checked completely" $_ }
    }

    if ($created.Count) { $adUsers = @(Get-ADUser -Filter * -Properties Enabled,Description -ErrorAction Stop) }
    Write-Host "`n--- Admin group membership" -ForegroundColor Cyan
    foreach ($gName in $adminGroups) {
        $members = $membersByGroup[$gName]
        foreach ($m in $members) {
            try {
                if ($m.objectClass -eq 'group') { Write-Host "    $gName contains GROUP '$($m.SamAccountName)' - check who is inside it" -ForegroundColor Yellow; continue }
                if ($m.objectClass -ne 'user') { Write-Host "    $gName contains $($m.objectClass) '$($m.Name)'" -ForegroundColor Yellow; continue }
                if ($m.SID.Value -match '-500$' -or $m.SID.Value -eq $meSid -or $m.SamAccountName -ieq $me -or $deleted -contains $m.SID.Value) { continue }
                if (-not (In-List $m.SamAccountName $admins)) {
                    Write-Host "[!] $($m.SamAccountName) is in $gName but is not a README admin" -ForegroundColor Red
                    $use = Get-AppUse $m.SamAccountName
                    if ($use) { Write-Host "[?] $($m.SamAccountName) $use, so it is not offered. Check by hand whether it needs administrator rights." -ForegroundColor Yellow; continue }
                    if ((In-ReadmeText $m.SamAccountName) -and -not (In-List $m.SamAccountName $users)) { Write-Host "[?] $($m.SamAccountName) is named in the README text but not in a list. Check by hand." -ForegroundColor Yellow; continue }
                    if ($keepAdmins) { continue }
                    if (In-List $m.SamAccountName $roster.Doubt) { Write-Host "[?] $($m.SamAccountName): the comment in the README list speaks of an administrator. Not offered, decide by hand." -ForegroundColor Yellow; continue }
                    Show-TaskOwner $m.SamAccountName
                    $rid = [int]((Get-ADGroup -Identity $gName -ErrorAction Stop).SID.Value -split '-')[-1]
                    $hidden = [int](Get-ADUser -Identity $m.SID -Properties PrimaryGroupID -ErrorAction Stop).PrimaryGroupID -eq $rid
                    if ($hidden) { Write-Host "    (hidden member: $gName is its PRIMARY group, so it is not in the Members list)" -ForegroundColor Yellow }
                    if (Ask "    Remove '$($m.SamAccountName)' from ${gName}?$(Get-TaskDoubt)") {
                        Change "removed from $gName" {
                            Save-AccountRecord (Get-AdRecord $m)
                            if ($hidden) {
                                # A group cannot drop its primary-group members: move the primary group back to Domain Users first.
                                $du = Get-ADGroup -Identity "$((Get-ADDomain).DomainSID.Value)-513" -Properties member -ErrorAction Stop
                                if (@($du.member) -notcontains $m.DistinguishedName) { Add-ADGroupMember -Identity $du.SID -Members $m.SID -ErrorAction Stop }
                                Set-ADUser -Identity $m.SID -Replace @{ primaryGroupID = 513 } -ErrorAction Stop
                            }
                            Remove-ADGroupMember -Identity $gName -Members $m.SID -Confirm:$false -ErrorAction Stop
                        } {
                            [int](Get-ADUser -Identity $m.SID -Properties PrimaryGroupID -ErrorAction Stop).PrimaryGroupID -ne $rid -and
                            -not (Get-ADGroupMember -Identity $gName -ErrorAction Stop | Where-Object { $_.SID.Value -eq $m.SID.Value })
                        }
                    }
                }
            } catch { Add-Failure "$($m.Name) in $gName was not checked completely" $_ }
        }
    }
    $da = @(); try { $da = Get-ADGroupMember 'Domain Admins' -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName } catch { $listFailed = $true }
    $ba = @(); try { $ba = Get-ADGroupMember 'Administrators' -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName } catch { $listFailed = $true }
    if ($listFailed) { Write-Host '    Skipping the "missing admin" check because a group could not be read. Check Domain Admins in dsa.msc.' -ForegroundColor Yellow }
    foreach ($n in $(if ($listFailed) { @() } else { $admins })) {
        try {
            if ($n -ieq $me -or $n -match $engineUserRx) { continue }
            if (($adUsers | Where-Object { $_.SamAccountName -ieq $n }) -and -not (In-List $n (@($da) + @($ba)))) {
                Write-Host "[!] README admin '$n' is not in Domain Admins or Administrators" -ForegroundColor Red
                Show-AppUse $n
                if (Ask "    Add '$n' to Domain Admins?") { Change 'added' { Add-ADGroupMember -Identity 'Domain Admins' -Members $n -ErrorAction Stop } { Get-ADGroupMember -Identity 'Domain Admins' -ErrorAction Stop | Where-Object { $_.SamAccountName -ieq $n } } }
            }
        } catch { Add-Failure "$n was not checked completely" $_ }
    }

    Write-Host "`n--- Authorized users that are disabled" -ForegroundColor Cyan
    $disAuth = @($adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid -and (In-List $_.SamAccountName $authorized) })
    if ($authorized.Count -gt 3 -and $disAuth.Count -gt $authorized.Count / 2) {
        Write-Host "    $($disAuth.Count) of $($authorized.Count) README users are disabled. That is usually how the image was built (accounts made without passwords), not a vulnerability. Enable only the ones the README says must work." -ForegroundColor Yellow
    }
    foreach ($u in $adUsers | Where-Object { -not $_.Enabled -and $_.SID.Value -notmatch $skipRid }) {
        try {
            if ((In-List $u.SamAccountName $authorized) -and $u.SamAccountName -notmatch $engineUserRx) {
                Write-Host "[?] $($u.SamAccountName) is disabled" -ForegroundColor Yellow
                Show-AppUse $u.SamAccountName
                if (Ask "    Enable '$($u.SamAccountName)'?") { Change 'enabled' { Enable-ADAccount -Identity $u -ErrorAction Stop } { (Get-ADUser -Identity $u.SID).Enabled } }
            }
        } catch { Add-Failure "$($u.SamAccountName) was not checked completely" $_ }
    }

    Write-Host "`n--- Other powerful AD groups (review by hand)" -ForegroundColor Cyan
    foreach ($g in 'Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners','Remote Desktop Users','Remote Management Users') {
        $mem = $null; try { $mem = Get-ADGroupMember $g -ErrorAction Stop } catch {}
        if ($mem) { Write-Host ("    {0,-30} {1}" -f $g, (($mem.SamAccountName) -join ', ')) -ForegroundColor Yellow }
    }

    if ($ResetPasswords) {
        Write-Host "`n--- Reset passwords" -ForegroundColor Cyan
        if ($script:unreadable.Count) { Write-Host '    HELD BACK: it is not known which accounts have their password saved somewhere (see above).' -ForegroundColor Yellow }
        elseif (Ask "Give every authorized AD user except '$me' a new random password (individual encrypted recovery)?") {
            foreach ($u in $adUsers | Where-Object { $_.SID.Value -notmatch $skipRid -and $_.SamAccountName -ine $me -and (In-List $_.SamAccountName $authorized) -and -not (In-List $_.SamAccountName $created) }) {
                $use = Get-AppUse $u.SamAccountName
                if ($use -eq 'is used by the main user') { Write-Host "    note: Windows may sign in as $($u.SamAccountName) automatically with the old password. Harden.ps1 turns that off." -ForegroundColor Yellow }
                elseif ($use) { Write-Host "    $($u.SamAccountName) NOT changed: it $use, which has the old password saved. Change it in both places by hand." -ForegroundColor Yellow; continue }
                if (-not (Ask "    Rotate password for '$($u.SamAccountName)'?")) { continue }
                $t0 = (Get-ADUser -Identity $u.SID -Properties PasswordLastSet -ErrorAction Stop).PasswordLastSet
                Change "$($u.SamAccountName) changed" { $pw = Save-Candidate $u.SamAccountName; Set-ADAccountPassword -Identity $u -Reset -NewPassword $pw -ErrorAction Stop } { (Get-ADUser -Identity $u.SID -Properties PasswordLastSet).PasswordLastSet -gt $t0 }
            }
        } elseif (-not $Apply) { Write-Host '    (add -Apply to actually reset)' -ForegroundColor Yellow }
    }
}

Write-Host ''
if ($Apply) { Write-Host "$script:changes change(s) made$(if ($script:failed) { ", $script:failed FAILED" }). Check the score report." -ForegroundColor Cyan }
elseif ($reportOnly) { Write-Host 'REVIEW ONLY: nothing changed.' -ForegroundColor Yellow }
else { Write-Host 'Dry run: nothing changed. Re-run with -Apply to fix items one by one.' -ForegroundColor Cyan }
if ($script:failed) { exit 1 }
if ($requestedApply -and $reportOnly) { exit 2 }
exit 0
