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
            if ($attr.Value -match '^\[enc:') { throw 'Unreadable IIS identity' }
            $site = $attr.OwnerElement.SelectSingleNode('ancestor-or-self::location/@path | ancestor-or-self::site/@name')
            $reason = if ($site) { "the web site $($site.Value)" } else { 'IIS' }
            [pscustomobject]@{ Identity=$attr.Value; Reason="signs in for $reason" }
        }
    } finally { $reader.Dispose() }
}

function Get-AccountDependencies {
    foreach ($sv in Get-CimInstance Win32_Service -ErrorAction Stop) {
        if ($sv.StartName -and $sv.StartName -notmatch '^(LocalSystem$|NT AUTHORITY\\|NT SERVICE\\)') {
            [pscustomobject]@{ Identity=$sv.StartName; Reason="runs the service $($sv.Name)" }
        }
    }
    foreach ($task in Get-ScheduledTask -ErrorAction Stop) {
        $type = [string]$task.Principal.LogonType
        if (-not $type) { throw 'Unreadable task principal' }
        if ($type -match '^(Password|Interactive(Token)?OrPassword|1|6)$') {
            if (-not $task.Principal.UserId) { throw 'Missing task principal' }
            [pscustomobject]@{ Identity=$task.Principal.UserId; Reason="runs the scheduled task $($task.TaskName)" }
        }
    }
    Get-IisAccounts
    $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    $user = [string]$key.GetValue('DefaultUserName','')
    $domain = [string]$key.GetValue('DefaultDomainName','')
    if ($user) {
        if ($domain -and $user -notmatch '[\\@]') { $user = "$domain\$user" }
        [pscustomobject]@{ Identity=$user; Reason='is the default sign-in account' }
    }
}

function Get-AccountUse($Accounts, [bool]$Domain, [string]$Computer, [string]$OperatorSid) {
    $ErrorActionPreference = 'Stop'
    $aliases = @{}
    $used = @{}
    if ($Domain) {
        $ad = Get-ADDomain -ErrorAction Stop
        if (-not $ad.NetBIOSName -or -not $ad.DNSRoot) { throw 'Missing domain name' }
        $authorities = @($ad.NetBIOSName, $ad.DNSRoot)
    } else { $authorities = @('.', $Computer) }
    foreach ($acct in $Accounts) {
        $name = if ($Domain) { $acct.SamAccountName } else { $acct.Name }
        $sid = $acct.SID.Value
        if (-not $sid -or -not $name) { throw 'Incomplete account record' }
        $keys = @($sid, $name)
        foreach ($authority in $authorities) { $keys += "$authority\$name" }
        if ($Domain -and $acct.UserPrincipalName) { $keys += $acct.UserPrincipalName }
        foreach ($key in $keys) {
            if ($aliases.ContainsKey($key) -and $aliases[$key] -ne $name) { throw 'Ambiguous account alias' }
            $aliases[$key] = $name
        }
        if ($sid -eq $OperatorSid) { $used[$name] = 'is your sign-in account' }
        if ($Domain -and $acct.ServicePrincipalName) { $used[$name] = 'has a service principal name' }
        if (Test-ReservedAccount $name) { $used[$name] = 'is reserved' }
        if ($name -match '^(IME_ADMIN|IME_USER|IUSR.*|IWAM_.*|ASPNET|MSOL_.*|HealthMailbox.*|SM_[0-9a-f]+|SQLServer.*User.*)$') {
            $used[$name] = 'belongs to a program'
        }
    }
    foreach ($item in Get-AccountDependencies) {
        $id = ([string]$item.Identity).Trim()
        if (-not $id) { throw 'Missing identity' }
        # An exact UPN can have an entirely different prefix from the SAM
        # name. Never strip the domain from a foreign SID, UPN or DOMAIN\user.
        $name = $aliases[$id]
        if (-not $name) {
            if ($id -match '^S-1-') { continue }
            if ($id -match '^([^\\]+)\\(.+)$') {
                if ($Matches[1] -notin $authorities) { continue }
                $name = $Matches[2]
            } elseif ($id -match '@') {
                if ($Domain -and $id.EndsWith("@$($ad.DNSRoot)", [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'Unresolved domain principal'
                }
                continue
            } else { $name = $id }
        }
        # Also keep a dependency on a currently missing name from being
        # silently given a new account with unrelated credentials.
        if ($used.ContainsKey($name)) { $used[$name] += "; $($item.Reason)" }
        else { $used[$name] = $item.Reason }
    }
    return $used
}
