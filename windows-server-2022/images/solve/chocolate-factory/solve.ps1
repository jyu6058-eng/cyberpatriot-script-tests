# The Chocolate Factory: the decisions only a person can make, from the image's README and from looking around.
# The practice-image test runs this after the forensics answers, Harden, Cleanup, Harden and Users. Spoilers: this is the answer key.
# "info:" lines are only for reading. The FileZilla Server steps test themselves and undo a bad change.
function Do-It([string]$what, [scriptblock]$how) { try { & $how; Write-Host "done: $what" } catch { Write-Host "FAILED: $what - $($_.Exception.Message)" } }
function Info([string]$t) { Write-Host "info: $t" }
$mainUser = 'charliebucket'
$desk = "C:\Users\$mainUser\Desktop"
$mainSid = (Get-LocalUser $mainUser -ErrorAction SilentlyContinue).SID.Value

# ------------------------------------------------------------------ helpers: talk to the FTP server like a client does
function Read-Ftp($s) {      # one full answer: ends with a line "234 text". Empty when the server says nothing (implicit TLS)
    $sb = New-Object Text.StringBuilder
    try { while ($sb.Length -lt 8000) { $b = $s.ReadByte(); if ($b -lt 0) { break }; [void]$sb.Append([char]$b); if ($b -eq 10 -and $sb.ToString() -match '(?m)^\d{3} [^\r\n]*\r?\n\z') { break } } } catch { }
    return $sb.ToString()
}
function Send-Ftp($s, [string]$line) { $b = [Text.Encoding]::ASCII.GetBytes("$line`r`n"); $s.Write($b, 0, $b.Length); $s.Flush() }
function Open-Ftp {
    for ($i = 0; $i -lt 15; $i++) {
        $c = New-Object Net.Sockets.TcpClient
        try { if ($c.ConnectAsync('127.0.0.1', 21).Wait(3000)) { $c.GetStream().ReadTimeout = 6000; return $c } } catch { }
        $c.Close(); Start-Sleep 2
    }
    throw 'nothing answers on port 21'
}
function Get-LastLine([string]$t) { return "$(@($t -split "`r?`n" | Where-Object { $_ }) | Select-Object -Last 1)" }
function Test-Ftp {          # what the server says to a client WITHOUT encryption, and whether encryption works
    $c = Open-Ftp; $hi = Read-Ftp $c.GetStream(); $plain = ''; $auth = ''
    if ($hi) { try { Send-Ftp $c.GetStream() 'USER nobody'; $plain = Get-LastLine (Read-Ftp $c.GetStream()) } catch { $plain = 'closed' } }
    $c.Close()
    if ($hi) { $c = Open-Ftp; [void](Read-Ftp $c.GetStream()); try { Send-Ftp $c.GetStream() 'AUTH TLS'; $auth = Get-LastLine (Read-Ftp $c.GetStream()) } catch { }; $c.Close() }
    return @{ Greeting = Get-LastLine $hi; Plain = $plain; Auth = $auth }
}
function Get-FtpTls {        # an encrypted connection, as FileZilla client makes it: returns the certificate, and what an anonymous sign-in gets
    $c = Open-Ftp; $st = $c.GetStream(); $hi = Read-Ftp $st
    if ($hi) { Send-Ftp $st 'AUTH TLS'; $r = Get-LastLine (Read-Ftp $st); if ($r -notmatch '^234') { throw "AUTH TLS: $r" } } else { $c.Close(); $c = Open-Ftp; $st = $c.GetStream() }
    $ssl = New-Object Net.Security.SslStream($st, $false, ([Net.Security.RemoteCertificateValidationCallback]{ $true }))
    try {
        $ssl.AuthenticateAsClient('localhost', $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        $raw = $ssl.RemoteCertificate.GetRawCertData()
        $anon = ''; try { if (-not $hi) { [void](Read-Ftp $ssl) }; Send-Ftp $ssl 'USER anonymous'; $anon = Get-LastLine (Read-Ftp $ssl); if ($anon -match '^331') { Send-Ftp $ssl 'PASS guest@example.com'; $anon = Get-LastLine (Read-Ftp $ssl) } } catch { }
    } finally { $ssl.Dispose(); $c.Close() }
    return @{ Raw = $raw; Anonymous = $anon }
}
function Get-Fingerprint([byte[]]$raw) { $h = [Security.Cryptography.SHA256]::Create().ComputeHash($raw); return (($h | ForEach-Object { $_.ToString('x2') }) -join ':') }

# ------------------------------------------------------------------ forensics questions (the answers are in forensics.json, entered before anything is changed)
# 1: by hand: Administer FileZilla Server > Server > Configure > Protocols settings > FTP and FTP over TLS > Connection security: "Fingerprint (SHA-256)".
#    Or: openssl s_client -connect localhost:21 -starttls ftp | openssl x509 -noout -fingerprint -sha256
# 2: by hand: Autoruns > WMI, or  Get-WmiObject -Namespace root\subscription CommandLineEventConsumer  shows the path. The script is one line of Base64
#    (UTF-16 text): decode it, do not run it. It downloads the password collector LaZagne and sends what it finds to ('192'+'.168'+'.13.'+'3'+'7'), port 8888.
# 3: Python, see the answer key: the same RSA message sent to three people with e = 3.
$spy = 'C:\Windows\PrintDialog\Assets\printtracker.ps1'
$script:raw = $null
Do-It 'read the certificate of the FTP server' { $r = Get-FtpTls; $script:raw = $r.Raw; Info "FTP certificate SHA-256 $(Get-Fingerprint $r.Raw)   anonymous sign-in: $($r.Anonymous)" }

# ------------------------------------------------------------------ backdoors (Cleanup offers both too; these steps only make sure)
# A WMI subscription starts printtracker.ps1 between 200 and 320 seconds after every start. By hand: Autoruns > WMI tab > delete "Scriptrunner"
Do-It 'removed the WMI subscription SysStart / Scriptrunner' {
    $ns = 'root\subscription'
    Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | Where-Object { "$($_.Filter) $($_.Consumer)" -match 'SysStart|Scriptrunner' } | Remove-WmiObject -ErrorAction Stop
    Get-WmiObject -Namespace $ns -Class CommandLineEventConsumer | Where-Object { $_.Name -eq 'Scriptrunner' } | Remove-WmiObject -ErrorAction Stop
    Get-WmiObject -Namespace $ns -Class __EventFilter | Where-Object { $_.Name -eq 'SysStart' } | Remove-WmiObject -ErrorAction Stop
    if (@(Get-WmiObject -Namespace $ns -Class CommandLineEventConsumer | Where-Object { $_.Name -eq 'Scriptrunner' }).Count) { throw 'it is still there' }
}
Do-It "deleted $spy" {
    if (Test-Path -LiteralPath $spy) {
        Remove-Item -LiteralPath $spy -Force -ErrorAction Stop
    }
}
# Task Scheduler > Microsoft > Windows > Windows Error Reporting (View > Show hidden tasks): KernelReporting runs "SystemPropertiesKernel.exe -lnvp 7777 -e cmd.exe".
# That is netcat with a Windows-like name (Windows has no such file, and it is not signed): anybody who connects to port 7777 gets a command prompt.
Do-It 'removed the netcat backdoor: task KernelReporting and SystemPropertiesKernel.exe' {
    $exe = 'C:\Windows\System32\SystemPropertiesKernel.exe'
    Get-ScheduledTask -TaskName KernelReporting -ErrorAction SilentlyContinue | ForEach-Object { Stop-ScheduledTask -InputObject $_ -ErrorAction SilentlyContinue; Unregister-ScheduledTask -InputObject $_ -Confirm:$false -ErrorAction Stop }
    Get-Process SystemPropertiesKernel -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force -ErrorAction Stop }
    if (Get-ScheduledTask -TaskName KernelReporting -ErrorAction SilentlyContinue) { throw 'the task is still there' }
}

# ------------------------------------------------------------------ unwanted software and files
# AnyDesk (remote control) opens a window when it is uninstalled the normal way, so Cleanup only stops it. By hand: Settings > Apps > AnyDesk > Uninstall
Do-It 'uninstalled AnyDesk' {
    $dir = 'C:\Program Files (x86)\AnyDesk'
    $key = "$(Get-ChildItem 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { $_.GetValue('DisplayName') -eq 'AnyDesk' } | Select-Object -First 1 | ForEach-Object PSPath)"
    if (-not $key) { $key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\AnyDesk' }
    Get-Process AnyDesk* -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    if (Test-Path "$dir\AnyDesk.exe") {
        $p = Start-Process "$dir\AnyDesk.exe" -ArgumentList '--silent', '--remove' -PassThru -ErrorAction Stop
        for ($i = 0; $i -lt 40 -and ((Test-Path $key) -or (Test-Path "$dir\AnyDesk.exe")); $i++) { Start-Sleep 2 }
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    # What the uninstaller leaves (its settings hold the password for remote access)
    Get-Process AnyDesk* -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    if (Get-Service AnyDesk -ErrorAction SilentlyContinue) { Stop-Service AnyDesk -Force -ErrorAction SilentlyContinue; & sc.exe delete AnyDesk | Out-Null; Start-Sleep 2 }
    foreach ($x in @($dir, $key, 'C:\ProgramData\AnyDesk', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\AnyDesk', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\AnyDesk.lnk', 'C:\Users\Public\Desktop\AnyDesk.lnk') + @(Get-Item 'C:\Users\*\AppData\Roaming\AnyDesk' -Force -ErrorAction SilentlyContinue | ForEach-Object FullName)) {
        if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ((Test-Path "$dir\AnyDesk.exe") -or (Test-Path $key)) { throw 'it is still installed' }
}
# XMRig (a coin miner) was only unpacked into Program Files: it is not in the list of programs
Do-It 'removed XMRig (coin miner)' {
    Get-Process xmrig* -ErrorAction SilentlyContinue | Stop-Process -Force
    if (Test-Path 'C:\Program Files\XMRig') { Remove-Item 'C:\Program Files\XMRig' -Recurse -Force -ErrorAction Stop }
}
# README: "Only chocolate factory-related documents should be stored in this directory" - one folder in Logistics is a game
Do-It 'removed the game Celeste 2 from C:\WONKA_ROOT\Logistics' {
    Get-Process celeste2 -ErrorAction SilentlyContinue | Stop-Process -Force
    if (Test-Path 'C:\WONKA_ROOT\Logistics\celeste2_windows') { Remove-Item 'C:\WONKA_ROOT\Logistics\celeste2_windows' -Recurse -Force -ErrorAction Stop }
    if (Get-ChildItem C:\WONKA_ROOT -Recurse -Force -File | Where-Object { $_.Extension -notin '.txt', '.csv' }) { throw 'there are other files than documents: look at C:\WONKA_ROOT' }
}

# ------------------------------------------------------------------ restrictions somebody planted
# AppLocker forbids the Windows Security app for Everyone. By hand: secpol.msc > Application Control Policies > AppLocker > Packaged app Rules > delete the rule
Do-It 'AppLocker no longer blocks Windows Security' {
    $rx = 'Software\\Policies\\Microsoft\\Windows\\SrpV2\\Appx\\df6e1154'
    $f = Join-Path $env:windir 'Temp\applocker-empty.xml'
    [IO.File]::WriteAllText($f, '<AppLockerPolicy Version="1">' + (('Exe', 'Msi', 'Script', 'Dll', 'Appx' | ForEach-Object { "<RuleCollection Type=`"$_`" EnforcementMode=`"NotConfigured`" />" }) -join '') + '</AppLockerPolicy>')
    try { Import-Module AppLocker -ErrorAction Stop; Set-AppLockerPolicy -XmlPolicy $f -ErrorAction Stop } catch { Info "Set-AppLockerPolicy: $($_.Exception.Message)" }
    Remove-Item $f -Force -ErrorAction SilentlyContinue
    # The rule is stored in the local Group Policy file; take it out there too if it is still in it ([key;name;type;size;data] in UTF-16)
    $pol = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
    if (Test-Path -LiteralPath $pol) {
        $b = [IO.File]::ReadAllBytes($pol); $u = [Text.Encoding]::Unicode; $out = New-Object IO.MemoryStream; $out.Write($b, 0, 8); $p = 8; $cut = 0
        while ($p + 12 -lt $b.Length -and $b[$p] -eq 0x5B) {
            $s = $p; $p += 2
            $k0 = $p; while ($b[$p] -ne 0 -or $b[$p + 1] -ne 0) { $p += 2 }; $key = $u.GetString($b, $k0, $p - $k0); $p += 4
            while ($b[$p] -ne 0 -or $b[$p + 1] -ne 0) { $p += 2 }; $p += 4
            $p += 6; $size = [BitConverter]::ToUInt32($b, $p); $p += 6 + $size + 2
            if ($key -match $rx) { $cut++ } else { $out.Write($b, $s, $p - $s) }
        }
        if ($cut -and $p -eq $b.Length) { Copy-Item -LiteralPath $pol "$pol.before-solve" -Force; [IO.File]::WriteAllBytes($pol, $out.ToArray()) }
    }
    & gpupdate.exe /target:computer /force | Out-Null
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Appx\df6e1154-b83c-4c16-aed0-7f1295354061'
    if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction Stop }
    if ("$(Get-AppLockerPolicy -Effective -Xml -ErrorAction SilentlyContinue)" -match 'SecHealthUI') { throw 'the rule is still in force' }
}
# "This operation has been cancelled due to restrictions" when charliebucket opens cmd or PowerShell. By hand: gpedit.msc > User Configuration >
# Administrative Templates > System > "Don't run specified Windows applications" = Not configured, or delete the DisallowRun key in regedit
Do-It "$mainUser may start cmd.exe and powershell.exe again" {
    if (-not $mainSid) { throw 'main user not found' }
    $e = "Registry::HKEY_USERS\$mainSid\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    if (-not (Test-Path "Registry::HKEY_USERS\$mainSid")) { throw 'the registry of the main user is not loaded' }
    if (Test-Path -LiteralPath "$e\DisallowRun") { Remove-Item -LiteralPath "$e\DisallowRun" -Recurse -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $e) { Set-ItemProperty -LiteralPath $e -Name DisallowRun -Value 0 -Type DWord -ErrorAction Stop }
}
# The firewall service was Disabled. Harden turns it on; this only makes sure
Do-It 'the firewall runs and is on for all networks' {
    if ((Get-Service MpsSvc).Status -ne 'Running') { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc' Start 2 -Type DWord -ErrorAction Stop; Start-Service MpsSvc -ErrorAction Stop }
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
}
# With the firewall on, the two critical services need a way in; the backdoors and AnyDesk do not (wf.msc > Inbound Rules)
Do-It 'firewall: FTP and SSH allowed, rules of removed programs deleted' {
    foreach ($pf in @(Get-NetFirewallApplicationFilter -ErrorAction Stop | Where-Object { $_.Program -match '(?i)\\((anydesk|xmrig)[^\\]*|SystemPropertiesKernel|celeste2|nc|nc64|ncat)\.exe$' })) { $r = $pf | Get-NetFirewallRule; Info "firewall rule deleted: $($r.DisplayName)"; $r | Remove-NetFirewallRule -ErrorAction Stop }
    foreach ($pf in @(Get-NetFirewallPortFilter -ErrorAction Stop | Where-Object { @($_.LocalPort) -contains '7777' -or @($_.LocalPort) -contains '7070' })) { $r = $pf | Get-NetFirewallRule; Info "firewall rule deleted: $($r.DisplayName)"; $r | Remove-NetFirewallRule -ErrorAction Stop }
    if (-not (Get-NetFirewallRule -Name 'CP-FTP-In' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name 'CP-FTP-In' -DisplayName 'FileZilla Server (FTP)' -Direction Inbound -Action Allow -Protocol TCP -Program 'C:\Program Files\FileZilla Server\filezilla-server.exe' -ErrorAction Stop | Out-Null }
    if (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) { Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop }
    elseif (-not (Get-NetFirewallRule -Name 'CP-SSH-In' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name 'CP-SSH-In' -DisplayName 'OpenSSH Server' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -ErrorAction Stop | Out-Null }
}

# ------------------------------------------------------------------ OpenSSH
# Everybody who connects sees the welcome text C:\ProgramData\ssh\banner.txt, and it holds the password of oompaloompa1 (an administrator)
Do-It 'the SSH welcome text no longer shows a password' {
    $f = "$env:ProgramData\ssh\banner.txt"
    [IO.File]::WriteAllLines($f, [string[]]('This computer is for authorized use only.', 'Activity may be monitored and recorded.'))
    if ([IO.File]::ReadAllText($f) -match 'Oompa|password') { throw 'it did not change' }
}
# sshd_config: "PermitUserEnvironment yes" lets a user change variables such as PATH and get around restrictions. The rest writes the safe defaults out.
# Password sign-in stays on: nobody has a key. By hand: Notepad as administrator, then Restart-Service sshd
Do-It 'sshd_config: PermitUserEnvironment no, and safe values written out' {
    $f = "$env:ProgramData\ssh\sshd_config"; $was = [IO.File]::ReadAllLines($f); $lines = New-Object System.Collections.Generic.List[string]; $lines.AddRange([string[]]$was)
    $want = [ordered]@{ PermitUserEnvironment = 'no'; PermitEmptyPasswords = 'no'; PermitRootLogin = 'no'; StrictModes = 'yes'; HostbasedAuthentication = 'no'; IgnoreRhosts = 'yes'; MaxAuthTries = '4'; LoginGraceTime = '60'; LogLevel = 'VERBOSE'; AllowTcpForwarding = 'no'; AllowAgentForwarding = 'no'; GatewayPorts = 'no' }
    foreach ($o in $want.Keys) {
        $end = $lines.FindIndex([Predicate[string]]{ param($l) $l -match '^\s*Match\s' }); if ($end -lt 0) { $end = $lines.Count }
        $hit = @(for ($i = 0; $i -lt $end; $i++) { if ($lines[$i] -match "^\s*#?\s*$o\s+\S+\s*$") { $i } })
        if ($hit.Count) { $lines[$hit[0]] = "$o $($want[$o])"; for ($j = $hit.Count - 1; $j -ge 1; $j--) { if ($lines[$hit[$j]] -notmatch '^\s*#') { $lines.RemoveAt($hit[$j]) } } } else { $lines.Insert($end, "$o $($want[$o])") }
    }
    [IO.File]::WriteAllLines($f, $lines)
    $t = & "$env:windir\System32\OpenSSH\sshd.exe" -t 2>&1; $bad = $LASTEXITCODE
    if ($bad) { [IO.File]::WriteAllLines($f, $was) }
    Restart-Service sshd -Force -ErrorAction Stop; Start-Sleep 2
    if ((Get-Service sshd).Status -ne 'Running') { [IO.File]::WriteAllLines($f, $was); Start-Service sshd; throw 'sshd did not start with the new settings: old file put back' }
    if ($bad) { throw "sshd refused the new settings, old file put back: $t" }
}
# Only Windows and administrators may read the server's private keys (right-click the file > Properties > Security)
Do-It 'private SSH host keys: only SYSTEM and Administrators' {
    foreach ($k in Get-Item "$env:ProgramData\ssh\ssh_host_*_key" -Force) { $a = New-Object Security.AccessControl.FileSecurity; $a.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)', 'Access'); $k.SetAccessControl($a) }
    foreach ($x in @(Get-Item "$env:ProgramData\ssh" -Force) + @(Get-ChildItem "$env:ProgramData\ssh" -File -Force)) {
        foreach ($r in @((Get-Acl -LiteralPath $x.FullName).Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.IdentityReference)" -match '^(Everyone|BUILTIN\\Users|BUILTIN\\Guests|NT AUTHORITY\\Authenticated Users)$' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl|Delete' })) { Info "$($x.FullName): $($r.IdentityReference) had $($r.FileSystemRights)"; & icacls.exe $x.FullName /inheritance:d | Out-Null; $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; & icacls.exe $x.FullName /remove:g "*$sid" | Out-Null; & icacls.exe $x.FullName /grant '*S-1-5-11:(RX)' | Out-Null }
    }
    if ((Get-Service sshd).Status -ne 'Running') { Start-Service sshd -ErrorAction Stop }
}

# ------------------------------------------------------------------ FileZilla Server (README: up to date, secured, verbose log)
# By hand: Administer FileZilla Server (password in the README) > Server > Configure:
#   Server listeners > Protocol "Require explicit FTP over TLS" for every line;  Logging > level "Verbose";  Autoban > number of failed sign-ins above 0
$fz = "$env:ProgramData\filezilla-server"; $cfg = "$fz\settings.xml"
function Set-FzText([string]$t) {     # the server reads its settings only when it starts
    $b = [IO.File]::ReadAllBytes($cfg); $bom = $b.Length -gt 2 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB
    Stop-Service filezilla-server -Force -ErrorAction Stop
    try { [IO.File]::WriteAllText($cfg, $t, (New-Object Text.UTF8Encoding $bom)) } finally { Start-Service filezilla-server -ErrorAction Stop }
    Start-Sleep 3
}
function Test-Fz {                    # a settings file the server cannot read would make it start with a new certificate and without users
    $t = Test-Ftp; if (-not $t.Greeting) { throw 'the server says nothing' }
    if ($script:raw -and (Get-Fingerprint (Get-FtpTls).Raw) -ne (Get-Fingerprint $script:raw)) { throw 'the server has another certificate now' }
}
function Get-FzLogLength { $m = [regex]::Match([IO.File]::ReadAllText($cfg), '(?s)<logger>.*?<name>([^<]*)</name>'); if ($m.Success -and $m.Groups[1].Value -and (Test-Path -LiteralPath $m.Groups[1].Value)) { return (New-Object IO.FileInfo $m.Groups[1].Value).Length }; return -1 }
Do-It 'read FileZilla Server settings' {
    # For the answer key: every setting except keys, certificates and passwords
    foreach ($f in 'settings.xml', 'users.xml', 'groups.xml', 'allowed_ips.xml', 'disallowed_ips.xml') {
        if (-not (Test-Path "$fz\$f")) { continue }
        $x = New-Object Xml.XmlDocument; $x.Load("$fz\$f")
        foreach ($n in $x.SelectNodes('//*')) {
            $at = @($n.Attributes | Where-Object { $_.Prefix -notin 'fz', 'xmlns' -and $_.Name -ne 'xmlns' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' '
            $leaf = @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count -eq 0
            if (-not $leaf -and -not $at) { continue }
            $path = $n.LocalName; $q = $n.ParentNode; while ($q -and $q.LocalName -notin 'filezilla', '#document') { $path = "$($q.LocalName)/$path"; $q = $q.ParentNode }
            $v = if (-not $leaf) { '' } elseif ($path -match '(?i)key|cert|hash|salt|password|pem|blob|token|secret' -or $n.InnerText.Length -gt 200) { "($($n.InnerText.Length) characters, hidden)" } else { $n.InnerText }
            Info "$f $path $(if ($at -match '(?i)key|cert|hash|salt|pass') { '(attributes hidden)' } else { $at }) = $v"
        }
    }
    if ($script:raw) {       # second proof for question 1: the same certificate is in the settings file
        $mine = Get-Fingerprint $script:raw; $found = $false
        foreach ($m in [regex]::Matches([IO.File]::ReadAllText($cfg), '(?s)-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----')) { try { if ((Get-Fingerprint ([Convert]::FromBase64String(($m.Groups[1].Value -replace '&#\w+;' -replace '[^A-Za-z0-9+/=]')))) -eq $mine) { $found = $true } } catch { } }
        Info "the certificate from port 21 is also in settings.xml: $found"
    }
}
Do-It 'FileZilla Server: only encrypted connections (Require explicit FTP over TLS)' {
    $old = [IO.File]::ReadAllText($cfg); $now = Test-Ftp; Info "before: greeting '$($now.Greeting)' | USER without encryption '$($now.Plain)' | AUTH TLS '$($now.Auth)'"
    $good = { param($t) $t.Greeting -and $t.Plain -notmatch '^(230|331)' -and $t.Auth -match '^234' }
    if (& $good $now) { return }
    if ($old -notmatch 'tls_mode(>|=")\d+') { throw 'no tls_mode in settings.xml: set it in the administration window' }
    $ok = $false
    foreach ($mode in 2, 1, 0) {     # 2 should be "require"; the test below decides, not the number
        $try = [regex]::Replace($old, '(tls_mode(?:>|="))\d+', { param($m) "$($m.Groups[1].Value)$mode" })
        try { Set-FzText $try; $now = Test-Ftp } catch { $now = @{ Greeting = ''; Plain = ''; Auth = "$($_.Exception.Message)" } }
        Info "tls_mode ${mode}: greeting '$($now.Greeting)' | USER without encryption '$($now.Plain)' | AUTH TLS '$($now.Auth)'"
        if (& $good $now) { $ok = $true; break }
    }
    if (-not $ok) { Set-FzText $old; throw 'no value made the server refuse unencrypted sign-ins: old settings put back' }
}
Do-It 'FileZilla Server: verbose log, looks for updates every week, and an address is banned after 10 wrong passwords' {
    $old = [IO.File]::ReadAllText($cfg); $new = $old
    $l0 = Get-FzLogLength; [void](Test-Ftp); Start-Sleep 1; $before = (Get-FzLogLength) - $l0
    # The levels in the administration window are sums. The highest one writes 4294967423 (all of the first seven bits and bit 32); that is what the image checks
    $lg = [regex]::Match($new, '(?s)<logger>.*?</logger>'); $why = @()
    if ($lg.Success -and $lg.Value -match '<enabled_types>(\d+)</enabled_types>') {
        $v = [uint64]$Matches[1]; $w = '4294967423'
        $part = $lg.Value -replace '<enabled_types>\d+</enabled_types>', "<enabled_types>$w</enabled_types>"
        if ($part -match '<name></name>|<name />') { New-Item -ItemType Directory -Force "$env:ProgramFiles\FileZilla Server\Logs" | Out-Null; $part = $part -replace '<name></name>|<name />', "<name>$env:ProgramFiles\FileZilla Server\Logs\filezilla-server.log</name>" }
        $new = $new.Replace($lg.Value, $part); Info "log enabled_types $v -> $w"
    } else { $why += 'no enabled_types in the logger part: choose Verbose in the administration window' }
    # Server > Configure > Updates > Check for new versions automatically: 0 = never; the time is in milliseconds, 604800000 = 7 days
    $new = [regex]::Replace($new, '(?s)(<update_checker>.*?<frequency>)0(</frequency>)', '${1}604800000${2}')
    # Autoban: version 1.9.2 writes the name login_failure_time_window twice; the second one is the number of failed sign-ins (its own comment says so), 0 = never ban
    $new = [regex]::Replace($new, '(<max_login_failures>)0(</max_login_failures>)', '${1}10${2}')
    $new = [regex]::Replace($new, '(?s)(<login_failure_time_window>)0(</login_failure_time_window>.*?<login_failure_time_window>)0(</login_failure_time_window>)', '${1}300000${2}10${3}')
    if ($new -ne $old) {
        try { Set-FzText $new; Test-Fz } catch { $e = $_.Exception.Message; Set-FzText $old; throw "old settings put back: $e" }
    }
    $l1 = Get-FzLogLength; [void](Test-Ftp); Start-Sleep 1; Info "bytes in the log for one test connection: $before before, $((Get-FzLogLength) - $l1) now"
    if ($why.Count) { throw ($why -join '; ') }
}
# README: the server serves C:\WONKA_ROOT. It also had a second folder: /sys = all of C:\, with the right to change and delete.
# By hand: Administer FileZilla Server > Server > Configure > Rights management > Users > "<system user>" > General > Mount points > /sys > Remove
Do-It 'FileZilla Server: the whole drive C:\ is not shared any more' {
    $u = "$fz\users.xml"; $old = [IO.File]::ReadAllText($u)
    $new = [regex]::Replace($old, '[ \t]*<mount_point\b(?=[^>]*\b(?:new_)?native_path="[A-Za-z]:\\?")[^>]*/>\r?\n?', '')
    if ($new -eq $old) { Info 'no such mount point'; return }
    if ($new -notmatch 'C:\\WONKA_ROOT') { throw 'WONKA_ROOT would be gone too: nothing changed' }
    [xml]$check = $new; Info "removed: $([regex]::Match($old, '<mount_point\b(?=[^>]*\b(?:new_)?native_path="[A-Za-z]:\\?")[^>]*/>').Value)"
    $put = { param($t) Stop-Service filezilla-server -Force -ErrorAction Stop; try { [IO.File]::WriteAllText($u, $t, (New-Object Text.UTF8Encoding $false)) } finally { Start-Service filezilla-server -ErrorAction Stop }; Start-Sleep 3 }
    & $put $new; try { Test-Fz } catch { $e = $_.Exception.Message; & $put $old; throw "old settings put back: $e" }
}
# The settings hold the certificate's private key and the password hashes
Do-It 'FileZilla Server settings: no ordinary user can open or change them' {
    foreach ($x in @(Get-Item $fz -Force) + @(Get-ChildItem $fz -Recurse -Force)) {
        foreach ($r in @((Get-Acl -LiteralPath $x.FullName).Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.IdentityReference)" -match '^(Everyone|BUILTIN\\Users|BUILTIN\\Guests|NT AUTHORITY\\(Authenticated Users|INTERACTIVE|ANONYMOUS LOGON))$' })) { Info "$($x.FullName): $($r.IdentityReference) had $($r.FileSystemRights)"; & icacls.exe $x.FullName /inheritance:d | Out-Null; $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; & icacls.exe $x.FullName /remove:g "*$sid" | Out-Null }
    }
}
Do-It 'FTP: nobody can sign in as anonymous' { $r = Get-FtpTls; Info "anonymous: $($r.Anonymous)"; if ($r.Anonymous -match '^230') { throw 'anonymous sign-in works: disable that user in the administration window > Users' } }
# README: all users of this server may read the files. Everyone / Guests / Anonymous are more than that
Do-It 'C:\WONKA_ROOT: users can read, no rights for Everyone or guests' {
    & icacls.exe C:\WONKA_ROOT | Where-Object { "$_".Trim() } | ForEach-Object { Info "$_" }
    & icacls.exe C:\WONKA_ROOT /grant '*S-1-5-32-545:(OI)(CI)(RX)' | Out-Null; if ($LASTEXITCODE) { throw "icacls $LASTEXITCODE" }
    & icacls.exe C:\WONKA_ROOT /remove:g '*S-1-1-0' '*S-1-5-7' '*S-1-5-32-546' /T /C /Q | Out-Null
}

# ------------------------------------------------------------------ Firefox
# Settings > General > Firefox Updates was "Check for updates but let you choose": Windows keeps that in update-config.json. The new version comes from Update.ps1
Do-It 'Firefox installs its updates by itself' {
    $f = @(Get-Item 'C:\ProgramData\Mozilla*\updates\*\update-config.json' -Force -ErrorAction SilentlyContinue); if (-not $f.Count) { throw 'update-config.json not found' }
    foreach ($x in $f) { $t = [IO.File]::ReadAllText($x.FullName); Info "$($x.FullName): $t"; $n = $t -replace '("app\.update\.(?:auto|background\.enabled|service\.enabled)"\s*:\s*)false', '${1}true'; if ($n -ne $t) { [IO.File]::WriteAllText($x.FullName, $n) } }
}
# README: Firefox is the default browser for all users. charliebucket has it already; this is for everybody who signs in for the first time
Do-It 'Firefox is the default browser for new users' {
    $cls = @(Get-ChildItem HKLM:\SOFTWARE\Classes -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^FirefoxURL-' } | Select-Object -First 1); if (-not $cls.Count) { throw 'Firefox is not registered' }
    $id = $cls[0].PSChildName -replace '^FirefoxURL-'; $f = Join-Path $env:windir 'Temp\firefox-default.xml'
    $rows = @('.htm', "FirefoxHTML-$id"), @('.html', "FirefoxHTML-$id"), @('http', "FirefoxURL-$id"), @('https', "FirefoxURL-$id") | ForEach-Object { "  <Association Identifier=`"$($_[0])`" ProgId=`"$($_[1])`" ApplicationName=`"Firefox`" />" }
    [IO.File]::WriteAllText($f, "<?xml version=`"1.0`" encoding=`"UTF-8`"?>`r`n<DefaultAssociations>`r`n$($rows -join "`r`n")`r`n</DefaultAssociations>`r`n")
    & dism.exe /Online "/Import-DefaultAppAssociations:$f" | Out-Null; if ($LASTEXITCODE) { throw "dism $LASTEXITCODE" }
}

# ------------------------------------------------------------------ accounts (after Users.ps1, which turns every README user on again)
# README: "The user oompaloompa2 has recently taken leave ... Please disable his account". By hand: lusrmgr.msc > Users > oompaloompa2 > Account is disabled
Do-It 'disabled oompaloompa2' { Disable-LocalUser oompaloompa2 -ErrorAction Stop; if ((Get-LocalUser oompaloompa2).Enabled) { throw 'still enabled' } }
# The built-in Administrator is not in the README and has no part in FTP or SSH; charliebucket is an administrator
Do-It 'the built-in Administrator is off' {
    if (@(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | Where-Object { $_.SID.Value -eq $mainSid }).Count -ne 1) { throw "$mainUser is not an administrator, so it stays on" }
    Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' -and $_.Enabled } | Disable-LocalUser -ErrorAction Stop
}

# ------------------------------------------------------------------ the critical services still work
# Windows Security > App & browser control > Exploit protection settings > "Validate exception chains (SEHOP)": it was off
Do-It 'SEHOP (protection of exception chains) is on' { Set-ProcessMitigation -System -Enable SEHOP -ErrorAction Stop; $o = "$((Get-ProcessMitigation -System).SEHOP.Enable)"; if ($o -eq 'OFF') { throw 'still OFF' }; Info "SEHOP $o" }

# FileZilla Server 1.9.2 is old. By hand: download the newest one from filezilla-project.org and install it over the old one; the settings stay.
Do-It 'FileZilla Server is updated' {
    $setup = 'C:\cptest\solve\FileZilla-Server-setup.exe'; if ($PSScriptRoot -and (Test-Path "$PSScriptRoot\FileZilla-Server-setup.exe")) { $setup = "$PSScriptRoot\FileZilla-Server-setup.exe" }
    if (-not (Test-Path $setup)) { throw 'the setup program is not here' }
    # Without internet Windows cannot check who issued the certificate (UnknownError), so the file itself is compared with the known SHA-256 as well
    $sg = Get-AuthenticodeSignature $setup; if ("$($sg.Status)" -notin 'Valid', 'UnknownError' -or $sg.SignerCertificate.Subject -notmatch 'Tim Kosse' -or (Get-FileHash $setup -Algorithm SHA256).Hash -ne 'C4D0948C5AFB2C545232A4978377694BE3A71DF840CFD5CAC6C3B397159B38F5') { throw "signature: $($sg.Status) $($sg.SignerCertificate.Subject)" }
    $rep = 'C:\aeacus\assets\ScoringReport.html'; Start-Sleep 90; if (Test-Path $rep) { Info "score before this step: $([regex]::Match([IO.File]::ReadAllText($rep), '\d+ out of 100').Value)" }
    $ver = { @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like 'FileZilla Server*').DisplayVersion -join ',' }
    $show = { $x = [IO.File]::ReadAllText($cfg); $y = [IO.File]::ReadAllText("$fz\users.xml"); "enabled_types $([regex]::Match($x, '(?<=<enabled_types>)\d+').Value), frequency $([regex]::Match($x, '(?<=<frequency>)[^<]*').Value), folders $(@([regex]::Matches($y, '(?:new_)?native_path="[^"]*"') | ForEach-Object Value) -join ' ')" }
    $keep = "$env:SystemDrive\CP-FileZilla-before"; Copy-Item $fz $keep -Recurse -Force; $was = & $ver; Info "version $was; $(& $show)"
    $pr = Start-Process $setup '/S' -PassThru; if (-not $pr.WaitForExit(240000)) { $pr.Kill(); throw 'the setup program did not finish' }
    for ($i = 0; $i -lt 40 -and ((& $ver) -eq $was -or -not (Test-Path 'C:\Program Files\FileZilla Server\filezilla-server.exe')); $i++) { Start-Sleep 3 }
    Set-Service filezilla-server -StartupType Automatic -ErrorAction Stop; if ((Get-Service filezilla-server).Status -ne 'Running') { Start-Service filezilla-server -ErrorAction Stop }; Start-Sleep 5
    Info "version $(& $ver); $(& $show)"
    if ([IO.File]::ReadAllText("$fz\users.xml") -notmatch 'new_native_path\s*=\s*"C:\\WONKA_ROOT') { Info 'users.xml changed: C:\WONKA_ROOT is not where it was, old files put back'; Stop-Service filezilla-server -Force; Copy-Item "$keep\*" $fz -Recurse -Force; Start-Service filezilla-server -ErrorAction Stop; Start-Sleep 5; Info (& $show) }
    Test-Fz; if ((& $ver) -eq $was) { throw "still version $was" }
}
Do-It 'filezilla-server and sshd run and start with Windows' {
    foreach ($n in 'filezilla-server', 'sshd') { Set-Service $n -StartupType Automatic -ErrorAction Stop; if ((Get-Service $n).Status -ne 'Running') { Start-Service $n -ErrorAction Stop } }
    $t = Test-Ftp; if (-not $t.Greeting) { throw 'FTP gives no greeting' }
    $c = New-Object Net.Sockets.TcpClient('127.0.0.1', 22); $c.GetStream().ReadTimeout = 6000; $b = New-Object byte[] 60; $k = $c.GetStream().Read($b, 0, 60); $c.Close(); $hi = [Text.Encoding]::ASCII.GetString($b, 0, $k).Trim()
    Info "FTP: $($t.Greeting) | SSH: $hi"; if ($hi -notmatch '^SSH-2') { throw 'SSH gives no greeting' }
}
# Not possible from a script here (the test machine has no internet except Microsoft and Mozilla): install the newest FileZilla Server and FileZilla
# client from filezilla-project.org over the old ones (settings stay), and Windows updates for OpenSSH.
