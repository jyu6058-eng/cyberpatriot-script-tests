<#
.SYNOPSIS
  CyberPatriot Windows HARDEN script: account policy, audit policy, security
  options, firewall, Defender, SMB, RDP security, updates, risky features.

.DESCRIPTION
  Designed around one rule: never break something the README might need.
  So this script does NOT:
    - stop or disable any service (that is a README decision - use Audit.ps1)
    - delete users, change passwords or remove group members (use Users.ps1)
    - turn Remote Desktop on or off (it only secures RDP if RDP is already on)
    - block ports or import a firewall rule set (it only turns the firewall on)
    - remove Defender exclusions (practice images may need one for the scorer)
    - touch SMBv2/v3 (disabling the SMB client has been a 5-point penalty)

  Before changing anything it saves a backup folder on the Desktop with your
  old security policy, audit policy, firewall and the registry keys it edits.

.USAGE
  Run elevated PowerShell.
  Accounts that a service, task or web site signs in with, and your own, keep
  working: when the new age limit would expire their password at once, its days
  start again today. The password itself stays the same.
  Run registry undo as the same operator on this computer.
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Harden.ps1 -DryRun      # show what would change, change nothing
    .\Harden.ps1              # apply
  Optional switches:
    -SkipFeatures   do not disable SMB1 / PowerShell 2.0 / Telnet / TFTP
    -SkipUserFlags  do not touch per-user flags (password expiry, etc.). Only the
                    start day of a needed password that would expire still moves.
    -ExploitProtection  also turn on system DEP (OptOut), CFG, SEHOP and ASLR.
                    Test first: very old README apps can crash with these on.

  Do the Forensics Questions first. Snapshot the VM first when practicing.
  Reboot when it finishes (LSA protection and feature removal need it).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipFeatures,
    [switch]$SkipUserFlags,
    [switch]$ExploitProtection
)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Host 'This is the 32-bit "Windows PowerShell (x86)". Close it and use the normal Windows PowerShell.' -ForegroundColor Red; exit 1 }

$productType = [int](Get-CimInstance Win32_OperatingSystem).ProductType   # 1 workstation, 2 DC, 3 server
$isDC        = ($productType -eq 2)
$meSid       = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$meName      = $env:USERNAME
$stamp       = Get-Date -Format 'yyyyMMdd-HHmmss'
$desktop     = [Environment]::GetFolderPath('Desktop')
if (-not $desktop) { $desktop = $env:USERPROFILE }   # '' when the Desktop folder does not exist
$backup      = Join-Path $desktop "CP-Backup-$stamp"
$log         = New-Object System.Collections.Generic.List[string]

function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c; $log.Add($t) }
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }

$undo = New-Object System.Collections.Generic.List[object]   # first old value of every registry value this run changes
$maxAge = 60                                                 # password limit in days; a shorter one that is already set is kept
$want = [ordered]@{}                                         # the values this script wants, compared again after gpupdate
function Save-Old($Key, [string]$Path, [string]$Name) {
    foreach ($e in $undo) { if ($e.Path -eq $Path -and $e.Name -eq $Name) { return } }
    $old = [pscustomobject]@{ Path = $Path; Name = $Name; Kind = ''; Value = $null }   # Kind '' = the value did not exist
    if ($Key -and $Key.GetValueNames() -contains $Name) {
        $old.Kind  = [string]$Key.GetValueKind($Name)
        $old.Value = $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($Name -eq 'DefaultPassword') {
            # Export-Clixml protects SecureString for the current Windows user.
            $secret = [Security.SecureString]::new()
            foreach ($ch in ([string]$old.Value).ToCharArray()) { $secret.AppendChar($ch) }
            $old.Value = $secret
        }
    }
    $undo.Add($old)
    $undo | Export-Clixml -Path (Join-Path $backup 'registry-before.xml') -ErrorAction Stop
}
# -Accept: values that are at least as strict and are left alone
function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord', [string[]]$Accept = @()) {
    $old = $null
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($k) { $old = $k.GetValue($Name, $null) }
    if ($null -ne $old -and $Accept -contains [string]$old) { $Value = $old }
    $want["$Path|$Name"] = @{ Path = $Path; Name = $Name; Value = $Value; Type = $Type; Remove = $false }
    if ($null -ne $old -and [string]$old -eq [string]$Value) { return }
    $msg = "{0}\{1}: {2} -> {3}" -f $Path, $Name, $(if ($null -eq $old) { '(not set)' } else { $old }), $Value
    if ($DryRun) { Say "  would set $msg" 'Yellow'; return }
    try {
        Save-Old $k $Path $Name
        if (-not $k) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }   # only when the key is missing (New-Item -Force on an existing key wipes it)
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        Say "  set $msg" 'Green'
    } catch { $want.Remove("$Path|$Name"); Say "  FAILED: set $msg - $($_.Exception.Message)" 'Red' }
}
function Remove-RegValue([string]$Path, [string]$Name) {
    $want["$Path|$Name"] = @{ Path = $Path; Name = $Name; Remove = $true }
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k -or $null -eq $k.GetValue($Name, $null)) { return }
    if ($DryRun) {
        $display = if ($Name -eq 'DefaultPassword') { '[redacted]' } else { $k.GetValue($Name) }
        Say "  would remove $Path\$Name (currently $display)" 'Yellow'
        return
    }
    try {
        Save-Old $k $Path $Name
        Remove-ItemProperty -LiteralPath $Path -Name $Name -Force -ErrorAction Stop
        Say "  removed $Path\$Name" 'Green'
    } catch {
        $want.Remove("$Path|$Name")
        $reason = if ($Name -eq 'DefaultPassword') { 'check the protected backup and Winlogon' } else { $_.Exception.Message }
        Say "  FAILED: remove $Path\$Name - $reason" 'Red'
    }
}
# Group Policy runs again at the end, so read every wanted value back and put it right once more
function Repair-AfterPolicy {
    $back = 0
    foreach ($w in @($want.Values)) {
        $k = Get-Item -LiteralPath $w.Path -ErrorAction SilentlyContinue
        $now = if ($k) { $k.GetValue($w.Name, $null) } else { $null }
        if ($w.Remove) { if ($null -eq $now) { continue } }
        elseif ($null -ne $now -and [string]$now -eq [string]$w.Value) { continue }
        $back++
        $did = 'fixed again for now'
        try {
            Save-Old $k $w.Path $w.Name
            if ($w.Remove) { Remove-ItemProperty -LiteralPath $w.Path -Name $w.Name -Force -ErrorAction Stop }
            else {
                if (-not $k) { New-Item -Path $w.Path -Force -ErrorAction Stop | Out-Null }
                New-ItemProperty -LiteralPath $w.Path -Name $w.Name -Value $w.Value -PropertyType $w.Type -Force -ErrorAction Stop | Out-Null
            }
        } catch { $did = if ($w.Name -eq 'DefaultPassword') { 'NOT fixed' } else { "NOT fixed: $($_.Exception.Message)" } }
        if ($w.Name -eq 'DefaultPassword') { $now = '[redacted]' }
        Say "  [!] Group Policy changed $($w.Path)\$($w.Name) back to $(if ($null -eq $now) { '(not set)' } else { "'$now'" }) - $did" 'Red'
    }
    if ($back) {
        Say "  $back value(s) are set by a policy and WILL come back. Fix the policy itself: gpedit.msc > Computer Configuration >" 'Red'
        Say '  Administrative Templates > All Settings, sort by State, set the bad ones to Not Configured (domain: gpmc.msc).' 'Red'
    } else { Say '  Group Policy did not change anything back' 'Green' }
}
function Run([string]$what, [scriptblock]$action) {
    if ($DryRun) { Say "  would $what" 'Yellow'; return }
    try { & $action; Say "  $what" 'Green' } catch { Say "  FAILED: $what - $($_.Exception.Message)" 'Red' }
}
function Start-Needed([string]$n, [string]$mode) {
    try { Set-Service $n -StartupType $mode -ErrorAction Stop }
    catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value 2 -ErrorAction Stop }
    Start-Service $n -ErrorAction Stop
}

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

function Get-LocalSignInEntry([string]$Name) {
    return [ADSI]"WinNT://$env:COMPUTERNAME/$Name,user"
}

# Re-read by SID and throw on an unknown status, never call it "not expired".
function Get-SignInState($Account) {
    $ErrorActionPreference = 'Stop'
    $sid = $Account.SID
    if ($isDC) {
        $u = Get-ADUser -Identity $sid.Value -Properties PasswordExpired,AccountExpirationDate -ErrorAction Stop
        $expires = $u.AccountExpirationDate
    } else {
        $u = Get-LocalUser -SID $sid -ErrorAction Stop
        $expires = $u.AccountExpires
    }
    if ($u.SID.Value -ne $sid.Value -or $null -eq $u.Enabled) { throw 'Unknown account state' }
    if (-not $u.Enabled -or ($expires -and $expires -le (Get-Date))) { return 'inactive' }
    if ($isDC) { $expired = $u.PasswordExpired }
    else {
        if ($u.Name -ne $Account.Name) { throw 'Account renamed during check' }
        $entry = Get-LocalSignInEntry $u.Name
        $expired = $entry.PasswordExpired.Value
        $flags = $entry.UserFlags.Value
    }
    if ($null -eq $expired -or [int]$expired -notin 0,1) { throw 'Unknown password state' }
    # "never expires" counts first, also when a run was cut short and the password has no date
    if (-not $isDC) { if ($null -eq $flags) { throw 'Missing account flags' }; if ($flags -band 0x10000) { return 'exempt' } }
    if ([int]$expired -eq 1) { return 'expired' }
    if ($isDC) { return 'active' } # this script never sets the domain maximum
    if ($null -eq $u.PasswordLastSet) { throw 'Unknown last password change' }
    # Include a day of margin for the rest of the run and policy refresh.
    if ($u.PasswordLastSet.AddDays($maxAge) -le (Get-Date).AddDays(1)) { return 'at risk' }
    return 'active'
}

# "never expires" that was on before this run stays on for these
function Test-KeepExempt($Account) { return $SkipUserFlags -or $Account.SID.Value -match '-500$' }

# Before the age limit: accounts that are needed and would expire at once get
# "never expires" for the time of this run, so a run that is cut short locks
# nobody out. Restore-SignIns takes it away again at the end.
function Protect-SignIns($Accounts) {
    $watch = @{}
    foreach ($account in $Accounts) {
        $name = if ($isDC) { $account.SamAccountName } else { $account.Name }
        if (-not $name -or -not $usedAccounts.ContainsKey($name)) { continue }
        $why = $usedAccounts[$name]
        try {
            $state = Get-SignInState $account
            if ($state -in 'inactive','expired') {
                if ($why -ne 'is reserved') { Say "  $name ($why) was already $state. Left alone." 'Yellow' }
                continue
            }
            if (-not $isDC -and $account.SID.Value -match '-501$') { Say "  [!] The Guest account $why. Guest gets turned off now, so give that another account." 'Red'; continue }
            if ($why -eq 'is reserved') {
                if ($state -eq 'at risk') { Say "  $name is reserved and its password is older than $maxAge days. Left alone." 'Yellow' }
                continue
            }
            if ($state -eq 'at risk') {
                Say "  $name ($why): the password is near or over the new $maxAge-day limit. $(if ($DryRun) { 'Its days would start again today' } else { 'Its days start again today' }), so it can still sign in." 'Yellow'
                if (-not $DryRun) {
                    Set-LocalUser -SID $account.SID -PasswordNeverExpires $true -ErrorAction Stop
                    if ((Get-SignInState $account) -ne 'exempt') { throw 'the change was not accepted' }
                }
            }
            if ($DryRun -and $state -eq 'exempt' -and -not (Test-KeepExempt $account)) { Say "  would user $name ($why): password expires, but not today" 'Yellow' }
            $watch[$name] = [pscustomobject]@{ Account=$account; WasExempt=($state -eq 'exempt') }
        } catch {
            Say "  [!] $name ($why): could not check or protect its sign-in now ($($_.Exception.Message)). It is checked again at the end." 'Red'
            if ($why -ne 'is reserved' -and $account.SID.Value -notmatch '-501$') { $watch[$name] = [pscustomobject]@{ Account=$account; WasExempt=$true } }
        }
    }
    return $watch
}

# Windows does not take back an expiry by age: "no" alone does nothing. It has to be
# "must change" for a moment, and taking that back sets the date to today. Call this
# only while "never expires" is on, so the account can sign in all the time.
function Restart-PasswordAge($Account) {
    if ($isDC) {
        Set-ADUser -Identity $Account.SID.Value -Replace @{ pwdLastSet = 0 } -ErrorAction Stop
        Set-ADUser -Identity $Account.SID.Value -Replace @{ pwdLastSet = -1 } -ErrorAction Stop
        return
    }
    net user "$($Account.Name)" /logonpasswordchg:yes | Out-Null
    foreach ($try in 1..2) { net user "$($Account.Name)" /logonpasswordchg:no | Out-Null; if ($LASTEXITCODE -eq 0) { break } }
}

function Set-NeverExpires($Account, [bool]$Value) {
    if ($isDC) { Set-ADUser -Identity $Account.SID.Value -PasswordNeverExpires $Value -ErrorAction Stop }
    else { Set-LocalUser -SID $Account.SID -PasswordNeverExpires $Value -ErrorAction Stop }
}

function Test-NewPasswordDate($Account) {
    $u = if ($isDC) { Get-ADUser -Identity $Account.SID.Value -Properties PasswordLastSet -ErrorAction Stop } else { Get-LocalUser -SID $Account.SID -ErrorAction Stop }
    return $u.PasswordLastSet -and $u.PasswordLastSet -gt (Get-Date).AddDays(-1)
}

# The password may expire again, but not today. "never expires" goes off last, when the
# password date is new, so the account can sign in also if the run stops anywhere here.
# If Windows does not give a new date, the flag stays on: that costs less than a dead web site.
function Clear-NeverExpires($Account, [string]$Text) {
    $ErrorActionPreference = 'Stop'
    try {
        try {
            Set-NeverExpires $Account $true
            if (-not (Test-NewPasswordDate $Account)) {
                Restart-PasswordAge $Account
                if (-not (Test-NewPasswordDate $Account)) { throw 'Windows did not start its password days again' }
            }
            Set-NeverExpires $Account $false
            if ((Get-SignInState $Account) -ne 'active') { throw 'without it the password counts as expired' }
            Say "  ${Text}: the password can expire again, but not now, so it can still sign in" 'Green'
        } catch {
            $reason = $_.Exception.Message
            Set-NeverExpires $Account $true
            if ((Get-SignInState $Account) -notin 'active','exempt') { throw "$reason, and it cannot sign in now" }
            Say "  [!] ${Text}: it can still sign in, but 'password never expires' is on now ($reason). By hand: give it a new password, also where it is saved, and turn that off." 'Yellow'
        }
    } catch { Say "  FAILED: ${Text}: $($_.Exception.Message). Give it a new password, also where it is saved." 'Red' }
}

function Restore-SignIns($Watch) {
    if ($DryRun) { return }
    foreach ($name in @($Watch.Keys | Sort-Object)) {
        $w = $Watch[$name]
        try { $state = Get-SignInState $w.Account } catch { $state = 'unknown' }
        if ($state -eq 'active') { continue }
        if ($state -eq 'exempt' -and $w.WasExempt -and (Test-KeepExempt $w.Account)) { continue }
        if ($state -in 'expired','exempt','at risk') { Clear-NeverExpires $w.Account "$name ($($usedAccounts[$name]))" }
        elseif ($state -eq 'unknown') { Say "  FAILED: $name ($($usedAccounts[$name])) could still not be checked. Check by hand that it can sign in." 'Red' }
        else { Say "  FAILED: $name ($($usedAccounts[$name])) is $state now. Check that it can still sign in." 'Red' }
    }
}

function Set-OrdinaryUserFlags($Accounts) {
    if ($SkipUserFlags) { return }
    foreach ($u in $Accounts) {
        if (-not $u.Enabled -or $u.SID.Value -match '-(500|501|503|504)$' -or (Test-ReservedAccount $u.Name)) { continue }
        # Windows can refuse flag changes for blank passwords after the
        # minimum length is raised. Do these before applying the template.
        if (-not $u.PasswordRequired) {
            Run "user $($u.Name): password required" {
                net user "$($u.Name)" /passwordreq:yes | Out-Null
                if ($LASTEXITCODE -ne 0 -or -not (Get-LocalUser -SID $u.SID -ErrorAction Stop).PasswordRequired) { throw 'Password requirement not verified' }
            }
        }
        if ($usedAccounts.ContainsKey($u.Name)) {   # Restore-SignIns turns "never expires" off for these, after the policy
            if (-not $u.UserMayChangePassword) { Run "user $($u.Name): may change password" { Set-LocalUser -SID $u.SID -UserMayChangePassword $true -ErrorAction Stop } }
        } elseif (-not $u.PasswordExpires -or -not $u.UserMayChangePassword) {
            Run "user $($u.Name): password expires, user may change password" {
                Set-LocalUser -SID $u.SID -PasswordNeverExpires $false -UserMayChangePassword $true -ErrorAction Stop
            }
        }
    }
    Say "  Other users with passwords older than $maxAge days may need a password change before remote sign-in." 'Yellow'
}

Say "CyberPatriot Harden.ps1  $(if ($DryRun) {'(DRY RUN - nothing will change)'})" 'Cyan'
Say "Role: $(switch ($productType) { 1 {'Workstation'} 2 {'Domain Controller'} 3 {'Server'} })   User: $meName"

# Nothing here may stop the run: every other setting is still worth doing.
$accounts = @(); $usedAccounts = @{}
try {
    if ($isDC) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $accounts = @(Get-ADUser -Filter * -Properties UserPrincipalName,ServicePrincipalName -ErrorAction Stop)
    } else { $accounts = @(Get-LocalUser -ErrorAction Stop) }
    $usedAccounts = Get-AccountUse $accounts $isDC $env:COMPUTERNAME $meSid
    foreach ($t in $accountWarnings) { Say "  Note: $t" 'Yellow' }
    if ($accountGaps.Count) {
        # it is not known which accounts are needed, so no enabled account may expire because of this run
        foreach ($a in $accounts) {
            $n = if ($isDC) { $a.SamAccountName } else { $a.Name }
            if ($n -and $a.Enabled -and -not $usedAccounts.ContainsKey($n) -and $a.SID.Value -notmatch '-(500|501|502|503|504)$') { $usedAccounts[$n] = "may be needed by $($accountGaps -join ' or ')" }
        }
    }
} catch {
    $accounts = @()
    Say "  [!] The accounts could not be read ($($_.Exception.Message)). The password age limit and the user flags are left alone, the rest goes on." 'Red'
}

# ------------------------------------------------------------------ 0. backup
Step 'Backup current settings'
if (-not $DryRun) {
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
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
    if (-not (Test-Path -LiteralPath "$backup\secpol-before.inf")) { Say "  The backup could not be made in $backup - stopping, nothing was changed" 'Red'; exit 1 }
    if (Test-Path "$env:windir\System32\GroupPolicy") { Copy-Item "$env:windir\System32\GroupPolicy" "$backup\GroupPolicy" -Recurse -Force -ErrorAction SilentlyContinue }
    # secedit leaves out rights nobody holds; list them as empty so the undo also takes away what this script gives
    $before = @(Get-Content -LiteralPath "$backup\secpol-before.inf")
    $empty  = @('SeDenyNetworkLogonRight','SeDenyInteractiveLogonRight','SeDenyRemoteInteractiveLogonRight','SeDenyBatchLogonRight','SeDenyServiceLogonRight' | Where-Object { -not ($before -match "^$_\s*=") } | ForEach-Object { "$_ =" })
    $before | ForEach-Object { $_; if ($_ -eq '[Privilege Rights]') { $empty } } | Set-Content -LiteralPath "$backup\secpol-before.inf" -Encoding Unicode
    @'
# Puts back every registry value that Harden.ps1 changed in this run. Run it from an elevated PowerShell.
$xml = Join-Path $PSScriptRoot 'registry-before.xml'
if (-not (Test-Path -LiteralPath $xml)) { Write-Host '  This run changed no registry value'; exit }
foreach ($e in Import-Clixml $xml) {
    $root = if ($e.Path -like 'HKCU:*') { [Microsoft.Win32.Registry]::CurrentUser } else { [Microsoft.Win32.Registry]::LocalMachine }
    $sub  = $e.Path -replace '^HK\w+:\\', ''
    try {
        if ($e.Kind) {
            $v = $e.Value
            if ($e.Name -eq 'DefaultPassword') {
                if ($v -isnot [Security.SecureString]) { throw 'Cannot recover the saved sign-in secret as this operator' }
                $v = [Net.NetworkCredential]::new('', $v).Password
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
    } catch { Write-Host "  FAILED: $($e.Path)\$($e.Name) - $($_.Exception.Message)" -ForegroundColor Red }
}
'@ | Set-Content -LiteralPath "$backup\undo-registry.ps1" -Encoding ASCII
    Say "  saved to $backup" 'Green'
    Say '  To undo security policy: secedit /configure /db undo.sdb /cfg "<backup>\secpol-before.inf"' 'DarkGray'
    Say '  To undo audit policy:    auditpol /restore /file:"<backup>\auditpol-before.csv"' 'DarkGray'
    Say '  To undo the registry:    & "<backup>\undo-registry.ps1"   (the .reg files only bring back old values, they do not remove added ones)' 'DarkGray'
} else { Say '  (skipped in dry run)' 'Yellow' }

# ------------------------------------------------------------------ 1. account policy + user rights
Step 'Account policy (password + lockout) and dangerous user rights'
if ($isDC) {
    $watch = Protect-SignIns $accounts
    Say '  DOMAIN CONTROLLER: local secpol does not control the domain password policy.' 'Yellow'
    Say '  Open gpmc.msc > Forest > Domains > <domain> > Default Domain Policy > Edit >' 'Yellow'
    Say '    Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies' 'Yellow'
    Say '    (Password Policy, Account Lockout Policy, Kerberos Policy)' 'Yellow'
    Say '  User Rights on a DC live in Default Domain Controllers Policy > ... > Local Policies > User Rights Assignment.' 'Yellow'
    Say '  Then run: gpupdate /force   (values to use are in the checklist)' 'Yellow'
} else {
    $delegation = ''   # workstations and member servers: nobody
    # keep numbers that are already stricter
    $now = @{}
    $curInf = Join-Path $env:TEMP "cp-harden-$stamp.inf"
    secedit /export /cfg $curInf /areas SECURITYPOLICY /quiet | Out-Null
    foreach ($l in Get-Content $curInf -ErrorAction SilentlyContinue) { if ($l -match '^(\w+)\s*=\s*(-?\d+)\s*$') { $now[$Matches[1]] = [int]$Matches[2] } }
    Remove-Item $curInf -Force -ErrorAction SilentlyContinue
    $maxAge  = if ($now['MaximumPasswordAge'] -ge 2 -and $now['MaximumPasswordAge'] -lt 60) { $now['MaximumPasswordAge'] } else { 60 }
    $minLen  = if ($now['MinimumPasswordLength'] -gt 14) { $now['MinimumPasswordLength'] } else { 14 }
    $lockout = if ($now['LockoutBadCount'] -ge 5 -and $now['LockoutBadCount'] -lt 10) { $now['LockoutBadCount'] } else { 10 }
    $lockMin = if ($now['LockoutDuration'] -gt 30) { $now['LockoutDuration'] } else { 30 }
    $watch = Protect-SignIns $accounts
    Set-OrdinaryUserFlags $accounts
    $ageLine = if ($accounts.Count) { "MaximumPasswordAge = $maxAge" } else { '' }
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = 1
$ageLine
MinimumPasswordLength = $minLen
PasswordComplexity = 1
PasswordHistorySize = 24
ClearTextPassword = 0
LockoutBadCount = $lockout
LockoutDuration = $lockMin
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
    Say "  Password: min age 1, max age $(if ($ageLine) { $maxAge } else { 'not changed' }), length $minLen, history 24, complexity on, reversible off"
    Say "  Lockout:  $lockout attempts, $lockMin min duration, 30 min reset   (below 5 has been scored as a PENALTY)"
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
$auditAll = {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # fallback: the nine audit categories by GUID (works on any language of Windows)
        $cats = '{69979848-797A-11D9-BED3-505054503030},{69979849-797A-11D9-BED3-505054503030},{6997984A-797A-11D9-BED3-505054503030},{6997984B-797A-11D9-BED3-505054503030},{6997984C-797A-11D9-BED3-505054503030},{6997984D-797A-11D9-BED3-505054503030},{6997984E-797A-11D9-BED3-505054503030},{6997984F-797A-11D9-BED3-505054503030},{69979850-797A-11D9-BED3-505054503030}'
        auditpol /set /category:$cats /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }
    }
}
Run 'enable Success+Failure auditing on every subcategory (auditpol)' $auditAll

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
# safe by default, so only touched when somebody made them unsafe: path, name, unsafe value, safe value
foreach ($o in @($L, 'ForceGuest', 1, 0), @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'DisablePasswordChange', 1, 0), @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager', 'ProtectionMode', 0, 1)) {
    $k = Get-Item -LiteralPath $o[0] -ErrorAction SilentlyContinue
    if ($k -and $k.GetValue($o[1], $null) -eq $o[2]) { Set-Reg $o[0] $o[1] $o[3] }
}
$k = Get-Item -LiteralPath $LS -ErrorAction SilentlyContinue
if ($k -and @($k.GetValue('NullSessionShares', $null) | Where-Object { $_ }).Count) { Say "  Shares open to anonymous users: $(@($k.GetValue('NullSessionShares')) -join ', ')" 'Yellow'; Remove-RegValue $LS 'NullSessionShares' }
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1 -Accept 2   # 2 = require signing
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AllocateCDRoms' '1' 'String'   # CD-ROM access for the local user only
# UAC + logon screen
Set-Reg $SY 'EnableLUA' 1
Set-Reg $SY 'ConsentPromptBehaviorAdmin' 2 -Accept 1   # 2 = consent, 1 = credentials, both on the secure desktop
Set-Reg $SY 'ConsentPromptBehaviorUser' 0      # standard users: automatically deny elevation
Set-Reg $SY 'PromptOnSecureDesktop' 1
Set-Reg $SY 'FilterAdministratorToken' 1
Set-Reg $SY 'EnableInstallerDetection' 1
Set-Reg $SY 'EnableSecureUIAPaths' 1
Set-Reg $SY 'EnableVirtualization' 1
Set-Reg $SY 'DisableCAD' 0                     # require CTRL+ALT+DEL
Set-Reg $SY 'DontDisplayLastUserName' 1
Set-Reg $SY 'InactivityTimeoutSecs' 900 -Accept (1..900)
Set-Reg $SY 'ShutdownWithoutLogon' 0
if ($isDC) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2   # require LDAP signing
}

# ------------------------------------------------------------------ 4. credential theft protection
Step 'Credential protection'
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$wlKey = Get-Item -LiteralPath $wl -ErrorAction SilentlyContinue
if ($wlKey -and $wlKey.GetValue('DefaultPassword', $null)) {
    Say "  [!] Winlogon stores a plain-text password for automatic sign-in. $(if ($DryRun) { 'It would be removed' } else { 'It gets removed now' }). A forensics question may ask for it. To see it:" 'Yellow'
    if ($DryRun) { Say "      (Get-ItemProperty '$wl').DefaultPassword" 'Yellow' }
    else { Say "      [Net.NetworkCredential]::new('', (Import-Clixml '$($backup -replace "'", "''")\registry-before.xml' | Where-Object { `$_.Name -eq 'DefaultPassword' }).Value).Password    (same Windows user, this computer)" 'Yellow' }
}
Remove-RegValue $wl 'DefaultPassword'
if ($wlKey -and [string]$wlKey.GetValue('AutoAdminLogon', '') -eq '1') { Set-Reg $wl 'AutoAdminLogon' '0' 'String' }
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
Set-Reg $L 'RunAsPPL' 1 -Accept $(if ([Environment]::OSVersion.Version.Build -ge 22621) { 2 })   # LSA protection, needs reboot (2 = without UEFI lock, only works on Windows 11 22H2 and later)
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
Set-Reg 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0

# ------------------------------------------------------------------ 5. firewall
Step 'Windows Firewall (turn on; no ports are blocked)'
foreach ($n in 'BFE','MpsSvc') {   # the firewall cannot be configured while its services are off
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Running') { Run "$n -> Automatic and started (was $($s.StartType)/$($s.Status))" { Start-Needed $n 'Automatic' } }
}
Run 'enable Domain/Private/Public profiles' { Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogMaxSizeKilobytes 16384 -ErrorAction Stop }
foreach ($pp in 'DomainProfile','PrivateProfile','PublicProfile') {
    $k = Get-Item -LiteralPath "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" -ErrorAction SilentlyContinue
    if ($k -and $null -ne $k.GetValue('EnableFirewall', $null)) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall' 1 }
    if ($k -and $k.GetValue('DefaultInboundAction', $null) -eq 0) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'DefaultInboundAction' 1 }   # 0 = allow everything in
}

# ------------------------------------------------------------------ 6. Defender
Step 'Microsoft Defender'
$engineRx = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|[A-Z]:\\(Program Files( \(x86\))?\\)?Scor(e|ing)([ _-]?(engine|client|server|report))?\\|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'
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
$dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
Remove-RegValue $dp 'DisableAntiSpyware'
Remove-RegValue $dp 'DisableAntiVirus'
foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableOnAccessProtection','DisableScanOnRealtimeEnable','DisableIOAVProtection') { Remove-RegValue "$dp\Real-Time Protection" $n }
# Defender refuses every setting (error 0x800106ba) while its service is stopped, so start it first
Run 'start the Defender service if stopped' {
    if ((Get-Service WinDefend -ErrorAction Stop).Status -ne 'Running') {
        Start-Service WinDefend -ErrorAction Stop
        # it only answers some seconds after it starts
        for ($i = 0; $i -lt 15 -and -not (Get-MpPreference -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 2 }
    }
}
if ($script:engineOpen) { Protect-ScoringEngine $true }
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
$ex = Get-MpPreference -ErrorAction SilentlyContinue
if (-not $ex) { Say '  Defender does not answer, so its exclusions could not be checked: look at the WinDefend service' 'Yellow' }
if ($ex.ExclusionPath -or $ex.ExclusionProcess -or $ex.ExclusionExtension) {
    Say "  Defender exclusions NOT removed automatically - review them: $((@($ex.ExclusionPath) + @($ex.ExclusionProcess) + @($ex.ExclusionExtension) | Where-Object { $_ }) -join '; ')" 'Yellow'
    Say '  Remove one with: Remove-MpPreference -ExclusionPath "C:\path". Keep the scoring engine''s own folder, such as C:\aeacus' 'Yellow'
}

# ------------------------------------------------------------------ 7. system settings that are almost always scored safe
Step 'AutoPlay, SmartScreen, attachments, Remote Assistance, hardened UNC paths'
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2   # 2 = keep zone info ("Do not preserve zone information" = Disabled)
Set-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp' 0
# WinRM: no Basic auth, no unencrypted traffic (does not turn WinRM on or off)
foreach ($side in 'Service','Client') {
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowBasic' 0
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowUnencryptedTraffic' 0
}
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
$hp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
foreach ($share in '\\*\SYSVOL','\\*\NETLOGON') {
    # reg.exe because the value name contains * (PowerShell would treat it as a wildcard)
    Run "hardened UNC path $share" {
        Save-Old (Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths' -ErrorAction SilentlyContinue) 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths' $share
        reg add $hp /v $share /t REG_SZ /d 'RequireMutualAuthentication=1, RequireIntegrity=1' /f | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg add exit $LASTEXITCODE" }
    }
}

# ------------------------------------------------------------------ 8. SMB
Step 'SMB (SMBv1 off, signing on; SMBv2/3 left alone)'
Run 'disable SMBv1 on the SMB server, require signing, encrypt SMB traffic' { Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -Force -ErrorAction Stop }
$mrx = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' -ErrorAction SilentlyContinue)
if ($mrx -and $mrx.GetValue('Start', $null) -eq 4) { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 2; Say '  SMBv2/3 client driver was disabled (a past 5-point penalty) - re-enabled, reboot needed' 'Yellow' }

# ------------------------------------------------------------------ 9. RDP (secure it only if it is on)
Step 'Remote Desktop'
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
if ((Get-ItemProperty -LiteralPath $ts -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0) {
    Say '  RDP is ON - leaving it on (README decides). Securing it:'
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
    Say '  Also decide who may use RDP: Remote Desktop Users group / "Allow log on through Remote Desktop Services".' 'Yellow'
} else {
    Say '  RDP is off - not touching it. If the README says RDP is required, turn it on in System Properties > Remote and run this again.'
    $tspKey = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
    if ($tspKey -and $tspKey.GetValue('UserAuthentication', $null) -eq 0) { Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication' 1 }
}

foreach ($p in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', "$ts\WinStations\RDP-Tcp") {   # 2 and 4 let an administrator watch a session without asking
    $k = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
    if ($k -and $k.GetValue('Shadow', $null) -in 2, 4) { Set-Reg $p 'Shadow' 1 }
}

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

# ------------------------------------------------------------------ 12. DC-only application security
if ($isDC) {
    Step 'Domain controller: DNS'
    foreach ($z in Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and $_.ZoneType -eq 'Primary' }) {
        if ($z.SecureSecondaries -eq 'TransferAnyServer') {
            Run "zone $($z.ZoneName): zone transfers only to name servers" { Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries TransferToZoneNameServer -ErrorAction Stop }
        }
        if ($z.IsDsIntegrated -and $z.DynamicUpdate -eq 'NonsecureAndSecure') {
            Run "zone $($z.ZoneName): secure dynamic updates only" { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate Secure -ErrorAction Stop }
        }
    }
    $c = Get-DnsServerCache -ErrorAction SilentlyContinue
    if ($c -and -not $c.EnablePollutionProtection) { Run 'turn on DNS cache pollution protection' { Set-DnsServerCache -PollutionProtection $true -ErrorAction Stop } }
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
$must = [ordered]@{ 'EventLog'='Automatic'; 'MpsSvc'='Automatic'; 'BFE'='Automatic'; 'LanmanWorkstation'='Automatic' }
if ($isDC) {
    foreach ($n in 'NTDS','ADWS','Kdc','Netlogon','LanmanServer','W32Time','DFSR','DNS') { if (Get-Service $n -ErrorAction SilentlyContinue) { $must[$n] = 'Automatic' } }
}
foreach ($n in @($must.Keys)) {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if (-not $s -or ($s.StartType -ne 'Disabled' -and $s.Status -eq 'Running')) { continue }
    $mode = $must[$n]
    Run "$n -> $mode and started (was $($s.StartType)/$($s.Status))" { Start-Needed $n $mode }
}
foreach ($n in 'W32Time','CryptSvc') {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled' -and -not $must.Contains($n)) { Run "$n -> Manual (was Disabled)" { Set-Service $n -StartupType Manual -ErrorAction Stop } }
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
            if ([string]$em -eq 'Detailed') { Run "site $($site.Name): detailed errors only for local requests" { Set-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -Value 'DetailedLocalOnly' -PSPath $ps -ErrorAction Stop } }
        }
        if (-not $site.logFile.enabled) { Run "site $($site.Name): logging on" { Set-ItemProperty $ps -Name logFile.enabled -Value $true -ErrorAction Stop } }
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
Say '  Firefox: change settings inside the browser (Settings > Privacy & Security). User settings live in prefs.js, which Firefox policies do not rewrite.' 'DarkGray'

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
} else {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $g = Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.SID.Value -like '*-501' }
    if ($g -and $g.Enabled) { Run 'disable AD Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        # Name the account by its SID: given $u itself, the cmdlets write back the flags $u had when it was read, and undo the change before
        foreach ($u in Get-ADUser -Filter * -Properties Enabled,PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, PasswordNeverExpires, ServicePrincipalName) {
            if ($u.SamAccountName -eq 'krbtgt' -or (Test-ReservedAccount $u.SamAccountName)) { continue }
            if ($u.PasswordNotRequired)               { Run "AD $($u.SamAccountName): require a password"           { Set-ADUser $u.SID.Value -PasswordNotRequired $false -ErrorAction Stop } }
            if ($u.DoesNotRequirePreAuth)             { Run "AD $($u.SamAccountName): require Kerberos pre-auth"    { Set-ADAccountControl $u.SID.Value -DoesNotRequirePreAuth $false -ErrorAction Stop } }
            if ($u.AllowReversiblePasswordEncryption) { Run "AD $($u.SamAccountName): no reversible encryption"     { Set-ADUser $u.SID.Value -AllowReversiblePasswordEncryption $false -ErrorAction Stop } }
            if (-not $u.PasswordNeverExpires) { continue }
            if ($u.ServicePrincipalName) { Say "  AD $($u.SamAccountName) has an SPN (service account?) - left PasswordNeverExpires alone, decide yourself" 'Yellow' }
            elseif ($watch.ContainsKey($u.SamAccountName)) {
                $t = "AD $($u.SamAccountName) ($($usedAccounts[$u.SamAccountName]))"
                if ($DryRun) { Say "  would ${t}: password expires, but not today" 'Yellow' } else { Clear-NeverExpires $u $t }
            }
            else { Run "AD $($u.SamAccountName): password expires" { Set-ADUser $u.SID.Value -PasswordNeverExpires $false -ErrorAction Stop } }
        }
    }
}

# ------------------------------------------------------------------ done
Step 'Finish'
if (-not $DryRun) {
    'n','n' | gpupdate /force | Out-Null   # 'n' answers its hidden "OK to log off?" question
    if ($LASTEXITCODE -eq 0) { Say '  gpupdate /force' 'Green' } else { Say "  gpupdate exit code $LASTEXITCODE (a domain that cannot be reached?)" 'Yellow' }
    if (Test-Path "$env:windir\System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv") {
        Say '  Local Group Policy has its own audit policy (gpedit.msc > Security Settings > Advanced Audit Policy Configuration): check it there too' 'Yellow'
        Run 'enable Success+Failure auditing again after gpupdate' $auditAll
    }
    Repair-AfterPolicy
    Restore-SignIns $watch
    $log | Out-File (Join-Path $backup 'harden-log.txt') -Encoding UTF8
    Say "Log and backups: $backup" 'Cyan'
}
Say 'Next steps (manual, README-driven): services, users (Users.ps1), unwanted software, prohibited files, app updates, persistence found by Audit.ps1.' 'Cyan'
Say 'Check the score report now. If points went DOWN, compare with the backup and undo the last section.' 'Cyan'
Say 'Reboot when convenient (LSA protection and feature removal finish on reboot).' 'Cyan'
