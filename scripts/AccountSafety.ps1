# Shared by Users.ps1 and Harden.ps1. Keep this file beside both scripts.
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
        $authorities = @($env:USERDOMAIN)
        try {
            $ad = Get-ADDomain -ErrorAction Stop
            $authorities = @(@($ad.NetBIOSName, $ad.DNSRoot) | Where-Object { $_ })
            $dnsRoot = [string]$ad.DNSRoot
        } catch { $accountWarnings.Add('the domain name could not be read, so some DOMAIN\name accounts may not be matched') }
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
