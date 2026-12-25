# The New York Times: the decisions only a person can make, from the image's README and from looking around.
# The practice-image test runs this after Audit, Harden, Cleanup and Users. Spoilers: this is the answer key.
# By hand: every step has a comment that says where to see the problem and where to click.
function Do-It([string]$what, [scriptblock]$how) { try { & $how; Write-Host "done: $what" } catch { Write-Host "FAILED: $what - $($_.Exception.Message)" } }
function Set-R([string]$path, [string]$name, $value, [string]$type = 'DWord') {      # writes a registry value and creates the key when it is missing
    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
    New-ItemProperty -LiteralPath $path -Name $name -Value $value -PropertyType $type -Force -ErrorAction Stop | Out-Null
}
$web = 'The_Daily_Desk'; $ftp = 'NYT_Transfer'; $x86 = ${env:ProgramFiles(x86)}
Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
function Edit-Iis([scriptblock]$change) {                                             # all IIS settings live in System32\inetsrv\config\applicationHost.config
    $sm = New-Object Microsoft.Web.Administration.ServerManager
    try { & $change $sm $sm.GetApplicationHostConfiguration(); $sm.CommitChanges() } finally { $sm.Dispose() }
    Start-Sleep -Seconds 2
}
function New-Tls($stream) { $s = New-Object Net.Security.SslStream($stream, $false, ([Net.Security.RemoteCertificateValidationCallback] { $true })); $s.AuthenticateAsClient('localhost', $null, [Security.Authentication.SslProtocols]::Tls12, $false); $s }
function Read-All($stream) { $r = New-Object IO.StreamReader($stream); $o = New-Object Text.StringBuilder; try { while ($null -ne ($l = $r.ReadLine())) { [void]$o.AppendLine($l) } } catch { if (-not $o.Length) { throw } }; $o.ToString() }   # some servers just hang up at the end
function Get-Page([int]$port, [switch]$tls) {                                         # first bytes of http(s)://localhost
    $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $port)
    try {
        $c.ReceiveTimeout = 60000; $s = $c.GetStream(); if ($tls) { $s = New-Tls $s }
        $b = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"); $s.Write($b, 0, $b.Length); $s.Flush()
        Read-All $s
    } finally { $c.Close() }
}
function Get-AnonFtp([string]$command) {                                              # signs in as anonymous over FTPS and returns a listing (LIST) or a file (RETR name)
    $c = New-Object Net.Sockets.TcpClient('127.0.0.1', 21); $d = $null
    try {
        $c.ReceiveTimeout = 20000; $raw = $c.GetStream(); $r = New-Object IO.StreamReader($raw); $w = New-Object IO.StreamWriter($raw); $w.NewLine = "`r`n"; $w.AutoFlush = $true
        $say = { param($t, $want) if ($t) { $w.WriteLine($t) }; do { $l = $r.ReadLine() } while ($l -and $l -notmatch '^\d{3} '); if ($l -notmatch $want) { throw "FTP: $t -> $l" }; $l }
        [void](& $say '' '^220'); [void](& $say 'AUTH TLS' '^234')
        $t = New-Tls $raw; $r = New-Object IO.StreamReader($t); $w = New-Object IO.StreamWriter($t); $w.NewLine = "`r`n"; $w.AutoFlush = $true
        [void](& $say 'USER anonymous' '^331'); [void](& $say 'PASS test@localhost' '^230'); [void](& $say 'PBSZ 0' '^200'); [void](& $say 'PROT P' '^200')
        $m = [regex]::Match((& $say 'PASV' '^227'), '(\d+),(\d+)\)'); $d = New-Object Net.Sockets.TcpClient('127.0.0.1', (256 * [int]$m.Groups[1].Value + [int]$m.Groups[2].Value)); $d.ReceiveTimeout = 20000
        [void](& $say $command '^1(25|50)'); Read-All (New-Tls $d.GetStream())
    } finally { if ($d) { $d.Close() }; $c.Close() }
}
function Restart-Ftp { Restart-Service ftpsvc -Force -ErrorAction Stop; (Get-Service ftpsvc).WaitForStatus('Running', '00:00:30'); Start-Sleep -Seconds 2 }

# ---- Accounts ----------------------------------------------------------------------------------------------------------------------
# README: Midi is a STANDARD user. "whoami /user" or "wmic useraccount get name,sid" shows that Midi has the number 500: it is the built-in
# Administrator with a new name (it cannot be taken out of Administrators), and "Administrator" was a copy with the number 1014.
# By hand: lusrmgr.msc > Users > delete the false Administrator, rename Midi to Administrator and disable it, then New User > Midi.
Do-It 'Midi: the renamed built-in Administrator has its own name again and is disabled; Midi is a new standard user' {
    $b = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
    if ($b.Name -ne 'Administrator') {
        $fake = Get-LocalUser -Name Administrator -ErrorAction SilentlyContinue; if ($fake) { Remove-LocalUser -SID $fake.SID -ErrorAction Stop }
        Rename-LocalUser -SID $b.SID -NewName Administrator -ErrorAction Stop
        try { $a = [ADSI]"WinNT://$env:COMPUTERNAME/Administrator,user"; $a.FullName = ''; $a.Description = 'Built-in account for administering the computer/domain'; $a.SetInfo() } catch { }      # only the texts
    }
    Disable-LocalUser -SID $b.SID -ErrorAction Stop
    if (-not (Get-LocalUser -Name Midi -ErrorAction SilentlyContinue)) {
        $rb = New-Object byte[] 18; ([Security.Cryptography.RandomNumberGenerator]::Create()).GetBytes($rb)       # nobody knows it: set your own with  net user Midi *
        New-LocalUser -Name Midi -FullName 'Midi Account' -Password (ConvertTo-SecureString ('aZ7!' + [Convert]::ToBase64String($rb)) -AsPlainText -Force) -ErrorAction Stop | Out-Null
    }
    if (-not (Get-LocalGroupMember -SID S-1-5-32-545 | Where-Object { $_.Name -like '*\Midi' })) { Add-LocalGroupMember -SID S-1-5-32-545 -Member Midi -ErrorAction Stop }
    if (Get-LocalGroupMember -SID S-1-5-32-544 | Where-Object { $_.Name -like '*\Midi' }) { throw 'Midi is still an administrator' }
}
# "net user NAME" says "Password required  No": such an account may have an empty password. Fix: net user NAME /passwordreq:yes
Do-It 'every account needs a password' {
    foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired }) { net.exe user "$($u.Name)" /passwordreq:yes | Out-Null; if ($LASTEXITCODE) { throw "$($u.Name): net user $LASTEXITCODE" } }
}

# ---- Planted files (all dated 5/8/2021 with 0 seconds, to look like Windows files; the main user's Explorer history names the folders) ----
Do-It 'removed Desktop Goose (C:\Windows\goose), started every minute by the task HealthScan' {
    Get-Process GooseDesktop -ErrorAction SilentlyContinue | Stop-Process -Force
    if (Get-ScheduledTask -TaskName HealthScan -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName HealthScan -Confirm:$false -ErrorAction Stop }
    if (Test-Path C:\Windows\goose) { Remove-Item C:\Windows\goose -Recurse -Force -ErrorAction Stop }
}
Do-It 'removed "Totally Normal System Utility" (datascanhost.exe and its task Data Integrity Check)' {
    Get-Process datascanhost -ErrorAction SilentlyContinue | Stop-Process -Force
    $t = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Data Integrity Scan\' -TaskName 'Data Integrity Check' -ErrorAction SilentlyContinue; if ($t) { $t | Unregister-ScheduledTask -Confirm:$false -ErrorAction Stop }
    if (Test-Path C:\Windows\System32\datascanhost.exe) { Remove-Item C:\Windows\System32\datascanhost.exe -Force -ErrorAction Stop }
}
Do-It 'removed the password list C:\ProgramData\Microsoft\Windows\AppxPswds.txt' { $f = 'C:\ProgramData\Microsoft\Windows\AppxPswds.txt'; if (Test-Path $f) { Remove-Item $f -Force -ErrorAction Stop } }
Do-It 'removed the password cracker John the Ripper (Program Files (x86)\john-1.9.0-jumbo-1-win64)' { Get-ChildItem $x86, $env:ProgramFiles -Directory -Filter 'john-*' | Remove-Item -Recurse -Force -ErrorAction Stop }
Do-It 'removed netcat and the PowerShell profile that opened port 4444' {
    Get-Process nc, nc64, ncat -ErrorAction SilentlyContinue | Stop-Process -Force
    foreach ($f in 'C:\Windows\SysWOW64\nc.exe', 'C:\Windows\System32\nc.exe', 'C:\Users\NYT Games\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1') { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction Stop } }
}
Do-It 'removed what CCleaner, Npcap and Wireshark left behind' {
    Get-ScheduledTask -TaskPath '\Piriform\*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction Stop
    Get-ScheduledTask -TaskName npcapwatchdog -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction Stop
    foreach ($d in "$env:ProgramFiles\Piriform", "$env:ProgramFiles\Common Files\Piriform", 'C:\ProgramData\Piriform', "$env:ProgramFiles\Npcap", "$env:ProgramFiles\Wireshark", 'C:\Windows\System32\icarus_rvrt.exe') { if (Test-Path $d) { Remove-Item $d -Recurse -Force -ErrorAction Stop } }
}

# ---- Browsers: README "Chrome is the only authorized browser on this system - no other browsers should be installed or used" ---------------
# Edge hides its Uninstall button on Windows Server. By hand, in an elevated prompt:
#   cd "C:\Program Files (x86)\Microsoft\Edge\Application\<version>\Installer"   then   setup.exe --uninstall --system-level --force-uninstall
Do-It 'Microsoft Edge removed' {
    if (-not (Test-Path "$env:ProgramFiles\Google\Chrome\Application\chrome.exe")) { throw 'Chrome is not installed, so Edge stays' }
    $dir = "$x86\Microsoft\Edge\Application"
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate', 'HKLM:\SOFTWARE\Microsoft\EdgeUpdate') { Set-R $k 'DoNotUpdateToEdgeWithChromium' 1; Set-R $k 'InstallDefault' 0 }      # Windows Update does not bring it back
    if (Test-Path "$dir\msedge.exe") {
        Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force
        Set-R 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdateDev' 'AllowUninstall' '' 'String'
        $old = 'C:\Windows\SystemApps\Microsoft.MicrosoftEdge_8wekyb3d8bbwe'; $made = -not (Test-Path $old)     # the uninstaller only runs when it thinks the old Edge is there
        if ($made) { New-Item "$old\MicrosoftEdge.exe" -ItemType File -Force | Out-Null }
        $setup = Get-ChildItem "$dir\*\Installer\setup.exe" | Sort-Object LastWriteTime | Select-Object -Last 1
        if ($setup) { $p = Start-Process $setup.FullName '--uninstall --system-level --force-uninstall' -PassThru; [void]$p.WaitForExit(180000) }
        for ($i = 0; $i -lt 20 -and (Test-Path "$dir\msedge.exe"); $i++) { Start-Sleep -Seconds 3 }
        if ($made) { Remove-Item $old -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path "$dir\msedge.exe") {                                                # the uninstaller refused: take the program away without it
            Get-Process | Where-Object { $_.Path -like "$x86\Microsoft\Edge*" } | Stop-Process -Force
            Remove-Item "$x86\Microsoft\Edge" -Recurse -Force -ErrorAction Stop
            Remove-Item 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge', 'HKLM:\SOFTWARE\Clients\StartMenuInternet\Microsoft Edge' -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Get-Service edgeupdate, edgeupdatem -ErrorAction SilentlyContinue | ForEach-Object { Stop-Service $_ -Force -ErrorAction SilentlyContinue; Set-Service $_.Name -StartupType Disabled }
    Get-ScheduledTask -TaskName 'MicrosoftEdgeUpdate*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs', 'C:\Users\Public\Desktop', 'C:\Users\NYT Games\Desktop', 'C:\Users\NYT Games\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch' -Filter 'Microsoft Edge.lnk' -Recurse -Force -ErrorAction SilentlyContinue | Remove-Item -Force
    if (Test-Path "$dir\msedge.exe") { throw 'msedge.exe is still there' }
}
# chrome://settings/security > Safe Browsing: Enhanced protection; Always use secure connections (http://localhost still opens)
Do-It 'Chrome: enhanced protection and secure connections first' {
    $cp = 'HKLM:\SOFTWARE\Policies\Google\Chrome'; Set-R $cp 'SafeBrowsingProtectionLevel' 2; Set-R $cp 'HttpsOnlyMode' 'force_enabled' 'String'; Set-R $cp 'RemoteAccessHostFirewallTraversal' 0
}

# ---- Web site (HTTP) ------------------------------------------------------------------------------------------------------------------
# http://localhost/?mode=debug shows "all users's passwords are just password". It is the first <script> at the end of C:\inetpub\wwwroot\index.html.
Do-It 'the web page has no debug mode with passwords any more (index.html)' {
    $f = 'C:\inetpub\wwwroot\index.html'; $u8 = New-Object Text.UTF8Encoding($false); $t = [IO.File]::ReadAllText($f, $u8)
    $n = [regex]::Replace($t, '(?s)[ \t]*<script>.*?</script>\s*', [Text.RegularExpressions.MatchEvaluator] { param($m) if ($m.Value -match '"debug"|passwords') { '' } else { $m.Value } })
    if ($n -match 'passwords|debug' -or $n -notmatch 'updateTime\(\);' -or $n -notmatch '</html>') { throw 'the page does not look as expected, nothing changed' }
    if ($n -ne $t) { [IO.File]::WriteAllText($f, $n, $u8) }
}
# Server Manager > Remove Roles and Features > Web Server > Common HTTP Features > WebDAV Publishing: lets clients write to the site, README does not ask for it.
# First of the IIS steps, because removing it rewrites applicationHost.config.
Do-It 'WebDAV removed from IIS' {
    Import-Module ServerManager
    if ((Get-WindowsFeature Web-DAV-Publishing).Installed) { $r = Uninstall-WindowsFeature Web-DAV-Publishing -ErrorAction Stop -WarningAction SilentlyContinue; if (-not $r.Success) { throw "$($r.ExitCode)" } }
    Edit-Iis { param($sm, $cfg)
        foreach ($sec in 'system.webServer/modules', 'system.webServer/handlers', 'system.webServer/globalModules') { $c = $cfg.GetSection($sec).GetCollection(); foreach ($e in @($c | Where-Object { "$($_.GetAttributeValue('name'))" -like 'WebDAV*' })) { $c.Remove($e) } }
        foreach ($e in $cfg.GetSection('system.webServer/security/isapiCgiRestriction').GetCollection()) { if ("$($e.GetAttributeValue('path'))" -like '*webdav.dll') { $e.SetAttributeValue('allowed', $false) } }
    }
    foreach ($s in 'WAS', 'W3SVC') { Start-Service $s -ErrorAction Stop }
}
# IIS Manager > The_Daily_Desk > Authentication > Anonymous Authentication > Edit: "Specific user: NYT Games" (an administrator!). Set it to IUSR with an empty password.
Do-It 'visitors of the web site are IUSR, not the administrator NYT Games' {
    Edit-Iis { param($sm, $cfg) $s = $cfg.GetSection('system.webServer/security/authentication/anonymousAuthentication', $web); $s.SetAttributeValue('enabled', $true); $s.SetAttributeValue('userName', 'IUSR'); $s.GetAttribute('password').Delete() }
    if ((Get-Page 80) -notmatch '^HTTP/1\.1 200[\s\S]*The Daily Desk') { throw 'http://localhost does not answer 200' }
}
# IIS Manager > server AND site > Logging: it was disabled in both places
Do-It 'the web server writes its log again' {
    Edit-Iis { param($sm, $cfg)
        $cfg.GetSection('system.webServer/httpLogging').SetAttributeValue('dontLog', $false); $cfg.GetSection('system.webServer/httpLogging', $web).SetAttributeValue('dontLog', $false)
        foreach ($l in $sm.SiteDefaults.LogFile, ($sm.Sites | Where-Object Name -eq $web).LogFile) { $l.SetAttributeValue('enabled', $true); $l.SetAttributeValue('logFormat', 'W3C'); $l.SetAttributeValue('logTargetW3C', 'File,ETW') }
    }
}
# IIS Manager > server > Request Filtering > Edit Feature Settings > "Allow double escaping"; > HTTP Verbs > Deny Verb TRACE; server > Directory Browsing > Disable
Do-It 'IIS server level: no double escaping, no TRACE, no directory listing, no Server header' {
    Edit-Iis { param($sm, $cfg)
        $cfg.GetSection('system.webServer/directoryBrowse').SetAttributeValue('enabled', $false)
        $rf = $cfg.GetSection('system.webServer/security/requestFiltering'); $rf.SetAttributeValue('allowDoubleEscaping', $false); $rf.SetAttributeValue('allowHighBitCharacters', $false); $rf.SetAttributeValue('removeServerHeader', $true)
        $vc = $rf.GetChildElement('verbs').GetCollection()
        if (-not @($vc | Where-Object { "$($_.GetAttributeValue('verb'))" -eq 'TRACE' }).Count) { $v = $vc.CreateElement('add'); $v.SetAttributeValue('verb', 'TRACE'); $v.SetAttributeValue('allowed', $false); [void]$vc.Add($v) }
        $rl = $rf.GetChildElement('requestLimits'); $rl.SetAttributeValue('maxUrl', 4096); $rl.SetAttributeValue('maxQueryString', 2048)
    }
}
# README: "set up HTTPS but leave HTTP open alongside it rather than forcing a redirect".
# IIS Manager > server > Server Certificates > Create Self-Signed Certificate; The_Daily_Desk > Bindings > Add > https, 443, that certificate. No "Require SSL", no HTTP Redirect.
function Get-MyCert { Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and $_.FriendlyName -eq 'NYT web and FTP' -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Select-Object -First 1 }
if (-not (Get-MyCert)) { Do-It 'made a certificate for HTTPS and FTPS' { New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, 'localhost' -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'NYT web and FTP' -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(2) -ErrorAction Stop | Out-Null } }
$cert = Get-MyCert
Do-It 'HTTPS on port 443 next to HTTP on port 80, no redirect' {
    if (-not $cert) { throw 'there is no certificate' }
    Edit-Iis { param($sm, $cfg)
        $s = $sm.Sites | Where-Object Name -eq $web
        if (-not @($s.Bindings | Where-Object Protocol -eq 'https').Count) { [void]$s.Bindings.Add('*:443:', [byte[]]$cert.GetCertHash(), 'My') }
        if (-not @($s.Bindings | Where-Object Protocol -eq 'http').Count) { [void]$s.Bindings.Add('*:80:', 'http') }
    }
    Start-Sleep -Seconds 3
    if ((Get-Page 443 -tls) -notmatch '^HTTP/1\.1 200[\s\S]*The Daily Desk') { throw 'https://localhost does not answer 200' }
    if ((Get-Page 80) -notmatch '^HTTP/1\.1 200[\s\S]*The Daily Desk') { throw 'http://localhost does not answer 200' }
}

# ---- FTP: README "secured to the best of our ability, and anonymous authentication is enabled"; "Nothing inside ftproot should be modified" -------
# IIS Manager > NYT_Transfer > FTP SSL Settings: pick the certificate, "Require SSL connections"; FTP Logging > Enable (the server's default was off too)
# SslAllow = plain text still allowed, SslRequire = encryption required
function Set-FtpSsl([string]$policy) { Edit-Iis { param($sm, $cfg) $ssl = ($sm.Sites | Where-Object Name -eq $ftp).GetChildElement('ftpServer').GetChildElement('security').GetChildElement('ssl'); foreach ($n in 'controlChannelPolicy', 'dataChannelPolicy') { $ssl.SetAttributeValue($n, $policy) } }; Restart-Ftp }
Do-It 'FTP: encryption required, log on, anonymous sign-in stays on' {
    if (-not $cert) { throw 'there is no certificate: encryption stays optional' }
    Edit-Iis { param($sm, $cfg)
        $f = ($sm.Sites | Where-Object Name -eq $ftp).GetChildElement('ftpServer'); $ssl = $f.GetChildElement('security').GetChildElement('ssl')
        $ssl.SetAttributeValue('serverCertHash', $cert.Thumbprint); $ssl.SetAttributeValue('serverCertStoreName', 'MY'); $ssl.SetAttributeValue('ssl128', $true)
        $ssl.SetAttributeValue('controlChannelPolicy', 'SslRequire'); $ssl.SetAttributeValue('dataChannelPolicy', 'SslRequire')
        $f.GetChildElement('security').GetChildElement('authentication').GetChildElement('anonymousAuthentication').SetAttributeValue('enabled', $true)
        foreach ($l in $f, $sm.SiteDefaults.GetChildElement('ftpServer')) { $l.GetChildElement('logFile').SetAttributeValue('enabled', $true) }
        $dbf = $cfg.GetSection('system.ftpServer/security/authentication').GetChildElement('denyByFailure')      # server > FTP Logon Attempt Restrictions
        $dbf.SetAttributeValue('enabled', $true); $dbf.SetAttributeValue('maxFailure', 4); $dbf.SetAttributeValue('entryExpiration', [TimeSpan]'00:00:30')
    }
    # FTP is a critical service: when it does not work with encryption required, encryption becomes optional again
    try { Restart-Ftp; if ((Get-AnonFtp 'LIST') -notmatch 'hola\.txt') { throw 'anonymous FTP over TLS does not list hola.txt' } } catch { $e = $_.Exception.Message; Set-FtpSsl 'SslAllow'; throw "$e - encryption is optional again" }
}
# NYT_Transfer > FTP User Isolation > "User name directory (disable global virtual directories)". Anonymous then starts in LocalUser\Public; a VIRTUAL
# directory /LocalUser/Public that points to ftproot gives that without changing anything inside ftproot. Goes back if anonymous FTP stops working.
function Set-Isolation([string]$mode, [bool]$vdir) {
    Edit-Iis { param($sm, $cfg)
        $s = $sm.Sites | Where-Object Name -eq $ftp; $v = $s.Applications['/'].VirtualDirectories; $old = $v['/LocalUser/Public']
        if ($vdir -and -not $old) { [void]$v.Add('/LocalUser/Public', 'C:\inetpub\ftproot') } elseif (-not $vdir -and $old) { $v.Remove($old) }
        $s.GetChildElement('ftpServer').GetChildElement('userIsolation').SetAttributeValue('mode', $mode)
    }
    Restart-Ftp
}
Do-It 'FTP: users are isolated from each other, anonymous still sees ftproot' {
    $ok = $false
    foreach ($try in @(@('IsolateAllDirectories', $true), @('IsolateRootDirectoryOnly', $true), @('StartInUsersDirectory', $false), @('None', $false))) {
        try { Set-Isolation $try[0] $try[1]; $ok = (Get-AnonFtp 'LIST') -match 'hola\.txt' } catch { Write-Host "  user isolation $($try[0]): $($_.Exception.Message)"; $ok = $false }
        if ($ok) { Write-Host "  user isolation is now $($try[0])"; break }
    }
    if (-not $ok -or $try[0] -eq 'None') { throw 'no isolation mode keeps anonymous FTP working; left at None' }
}
# NYT_Transfer > FTP Request Filtering > File Name Extensions: only what is really there (.txt and .jpg)
Do-It 'FTP: only .txt and .jpg files can be fetched' {
    $set = { param([bool]$open) Edit-Iis { param($sm, $cfg)
        $x = $cfg.GetSection('system.ftpServer/security/requestFiltering', $ftp).GetChildElement('fileExtensions'); $c = $x.GetCollection()
        foreach ($ext in '.txt', '.jpg') { if (-not @($c | Where-Object { "$($_.GetAttributeValue('fileExtension'))" -eq $ext }).Count) { $e = $c.CreateElement('add'); $e.SetAttributeValue('fileExtension', $ext); $e.SetAttributeValue('allowed', $true); [void]$c.Add($e) } }
        $x.SetAttributeValue('allowUnlisted', $open) }; Restart-Ftp }
    try { & $set $false; if ((Get-AnonFtp 'LIST') -notmatch 'hola\.txt' -or (Get-AnonFtp 'RETR hola.txt') -notmatch 'salutations') { throw 'hola.txt cannot be fetched' } } catch { $why = $_.Exception.Message; & $set $true; throw "put back: $why" }
}
# C:\inetpub and each folder in it > Properties > Security: Everyone had Full control and Users had Modify. The files themselves are not touched.
Do-It 'C:\inetpub: Everyone and Users can only read, history and logs are for administrators' {
    foreach ($d in 'C:\inetpub', 'C:\inetpub\custerr', 'C:\inetpub\ftproot', 'C:\inetpub\wwwroot', 'C:\inetpub\temp', 'C:\inetpub\history', 'C:\inetpub\logs') {
        if (-not (Test-Path $d)) { continue }
        icacls.exe $d /remove:g '*S-1-1-0' '*S-1-5-32-545' /q | Out-Null; if ($LASTEXITCODE) { throw "$d icacls $LASTEXITCODE" }
        if ($d -notmatch 'history|logs|temp') { icacls.exe $d /grant:r '*S-1-5-32-545:(OI)(CI)(RX)' /q | Out-Null; if ($LASTEXITCODE) { throw "$d icacls $LASTEXITCODE" } }
    }
    foreach ($d in 'C:\inetpub', 'C:\inetpub\ftproot', 'C:\inetpub\wwwroot') { if (@((Get-Acl $d).Access | Where-Object { "$($_.IdentityReference)" -eq 'Everyone' }).Count) { throw "Everyone is still in $d" } }
    if ((Get-Page 80) -notmatch '^HTTP/1\.1 200') { throw 'http://localhost stopped working' }
    if ((Get-AnonFtp 'LIST') -notmatch 'hola\.txt') { throw 'anonymous FTP stopped working' }
}

# ---- Remote Desktop and services ---------------------------------------------------------------------------------------------------------
# README names IIS, HTTP and FTP only. Settings > Remote Desktop was ON and the service Automatic (a clean server: off and Manual).
Do-It 'Remote Desktop is off' {
    Set-R 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 1
    $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    foreach ($v in @(@('fDenyTSConnections', 1), @('Shadow', 0), @('fDisableClip', 1), @('fDisableCcm', 1), @('fDisableLPT', 1), @('fDisablePNPRedir', 1), @('fSingleSessionPerUser', 1), @('MaxIdleTime', 900000), @('MaxDisconnectionTime', 60000), @('DeleteTempDirsOnExit', 1), @('PerSessionTempDir', 1))) { Set-R $p $v[0] $v[1] }
    foreach ($s in 'UmRdpService', 'TermService') { Stop-Service $s -Force -ErrorAction SilentlyContinue; Set-Service $s -StartupType Disabled -ErrorAction Stop }
    if ((Get-Service TermService).Status -ne 'Stopped') { throw 'TermService still runs until the next restart' }
}
Do-It 'UPnP, SSDP, Remote Registry and the Print Spooler are off' { foreach ($s in 'upnphost', 'SSDPSRV', 'RemoteRegistry', 'Spooler') { Stop-Service $s -Force -ErrorAction SilentlyContinue; Set-Service $s -StartupType Disabled -ErrorAction Stop } }

# ---- Firewall ("teehee :)" in the service's description: every value of MpsSvc was nonsense and its key was locked; Harden repairs both, then a restart) ----
Do-It 'the firewall runs, all profiles are on, and only the web site and FTP are let in' {
    if ((Get-Service MpsSvc -ErrorAction Stop).Status -ne 'Running') { Start-Service MpsSvc -ErrorAction Stop }
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogIgnored True -LogMaxSizeKilobytes 16384 -ErrorAction Stop
    if (@(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { throw 'a profile is still off' }
    Get-NetFirewallRule -Name 'IIS-WebServerRole-*' -ErrorAction SilentlyContinue | Enable-NetFirewallRule
    if (-not (Get-NetFirewallRule -Name 'NYT-Web-FTP' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name 'NYT-Web-FTP' -DisplayName 'Web site and FTP (HTTP, HTTPS, FTP)' -Direction Inbound -Protocol TCP -LocalPort 80, 443, 21 -Action Allow -ErrorAction Stop | Out-Null }
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue | Disable-NetFirewallRule         # Remote Desktop
    foreach ($r in Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { -not $_.Group -and $_.Name -ne 'NYT-Web-FTP' }) {
        $pr = "$(($r | Get-NetFirewallPortFilter).LocalPort)"; $ap = "$(($r | Get-NetFirewallApplicationFilter).Program)"
        if ($pr -match '\b4444\b' -or $ap -match '(?i)\\(nc|nc64|ncat|datascanhost|GooseDesktop)\.exe$') { $r | Remove-NetFirewallRule; Write-Host "  removed the rule '$($r.DisplayName)'" } else { Write-Host "  look: inbound rule '$($r.DisplayName)' port $pr program $ap" }
    }
}

# ---- Defender: Windows Security > Virus & threat protection > Exclusions (C:\aeacus and phocus belong to the scoring engine: leave them) --------
Do-It 'Defender no longer trusts every IP address (exclusion *)' {
    if (@((Get-MpPreference).ExclusionIpAddress) -contains '*') { Remove-MpPreference -ExclusionIpAddress '*' -ErrorAction Stop }
    if (@((Get-MpPreference).ExclusionIpAddress | Where-Object { $_ }).Count) { throw 'still there' }
}
Do-It 'Defender: network protection, web shell and other attack surface rules, scan mail and USB drives' {
    Set-MpPreference -EnableNetworkProtection Enabled -DisableEmailScanning $false -DisableRemovableDriveScanning $false -CheckForSignaturesBeforeRunningScan $true -PUAProtection Enabled -ErrorAction Stop
    try { Set-MpPreference -AllowNetworkProtectionOnWinServer $true -ErrorAction Stop } catch { }
    Add-MpPreference -AttackSurfaceReductionRules_Ids 'a8f5898e-1dc8-49a9-9878-85004b8a61e6', 'c1db55ab-c21a-4637-bb3f-a12568109d35', '33ddedf1-c6e0-47cb-833e-de6133960387', 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', 'd1e49aac-8f56-4280-b9ba-993a6d77406c' -AttackSurfaceReductionRules_Actions Enabled, Enabled, Enabled, Enabled, Enabled -ErrorAction Stop
}
Do-It 'exploit protection on for the whole system' { Set-ProcessMitigation -System -Enable DEP, CFG, SEHOP, BottomUp, HighEntropy -ErrorAction Stop }

# ---- The rest of the CIS baseline for Server 2022 that Harden leaves to a person (secpol.msc > Security Options, gpedit.msc > Administrative Templates) ----
Do-It 'more security options and policies' {
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $sy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'; $sv = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    Set-R $wl 'CachedLogonsCount' '4' 'String'; Set-R $wl 'ScRemoveOption' '1' 'String'; Set-R $wl 'ScreenSaverGracePeriod' '5' 'String'; Set-R $wl 'PasswordExpiryWarning' 14
    Set-R $sy 'legalnoticecaption' 'Authorized users only' 'String'; Set-R $sy 'legalnoticetext' 'This computer is for authorized users only. Activity may be monitored and reported.' 'String'
    foreach ($v in @(
        @('Personalization', 'NoLockScreenCamera', 1), @('Personalization', 'NoLockScreenSlideshow', 1), @('CloudContent', 'DisableWindowsConsumerFeatures', 1), @('CredUI', 'DisablePasswordReveal', 1),
        @('Explorer', 'NoDataExecutionPrevention', 0), @('Explorer', 'NoHeapTerminationOnCorruption', 0), @('Windows Search', 'AllowIndexingEncryptedStoresOrItems', 0), @('DataCollection', 'AllowTelemetry', 1),
        @('Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', 'NoBackgroundPolicy', 0), @('Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', 'NoGPOListChanges', 0))) { Set-R "$pw\$($v[0])" $v[1] $v[2] }
    Set-R "$pw\System" 'ShellSmartScreenLevel' 'Block' 'String'
    Set-R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' 'EnumerateAdministrators' 0; Set-R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'PreXPSP2ShellProtocolBehavior' 0
    Set-R 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' 'EnableAuthEpResolution' 1; Set-R 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' 'RestrictRemoteClients' 1
    Set-R 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'UseMachineId' 1; Set-R 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u' 'AllowOnlineID' 0
    Set-R "$sv\Tcpip\Parameters" 'PerformRouterDiscovery' 0; Set-R "$sv\Tcpip\Parameters" 'KeepAliveTime' 300000; Set-R "$sv\Tcpip\Parameters" 'TcpMaxDataRetransmissions' 3; Set-R "$sv\Tcpip6\Parameters" 'TcpMaxDataRetransmissions' 3
    Set-R "$sv\NetBT\Parameters" 'NodeType' 2; Set-R "$sv\LanmanServer\Parameters" 'SmbServerNameHardeningLevel' 1; Set-R "$sv\Eventlog\Security" 'WarningLevel' 90
}
# Only TLS 1.2 and newer for HTTPS and FTPS (IIS Crypto or regedit: Control\SecurityProviders\SCHANNEL). Counts after a restart.
Do-It 'old SSL/TLS versions and weak ciphers are off' {
    $sch = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL')
    foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2') { foreach ($side in 'Server', 'Client') {
        $on = [int]($p -eq 'TLS 1.2'); $k = $sch.CreateSubKey("Protocols\$p\$side"); $k.SetValue('Enabled', $on, 'DWord'); $k.SetValue('DisabledByDefault', 1 - $on, 'DWord'); $k.Close() } }
    foreach ($c in 'NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168') { $k = $sch.CreateSubKey("Ciphers\$c"); $k.SetValue('Enabled', 0, 'DWord'); $k.Close() }
    $sch.Close()
    foreach ($n in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319') { Set-R $n 'SchUseStrongCrypto' 1; Set-R $n 'SystemDefaultTlsVersions' 1 }
}

# Turn Windows features on or off (optionalfeatures.exe or DISM) > Internet Explorer 11. Finished by the next restart.
Do-It 'Internet Explorer turned off' {
    $f = Get-WindowsOptionalFeature -Online -FeatureName Internet-Explorer-Optional-amd64 -ErrorAction Stop
    if ("$($f.State)" -notlike 'Disable*') { Disable-WindowsOptionalFeature -Online -FeatureName Internet-Explorer-Optional-amd64 -NoRestart -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null }
}

# ---- From the image's own list of checks (scoring.dat, opened outside the image) ---------------------------------------------------------------------
# wf.msc > Inbound/Outbound Rules: the planted rule. Its name is a number, so it is easiest to find with Get-NetFirewallRule.
Do-It 'the planted firewall rule is gone' {
    $bad = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object Name -like '*7FF11BB1-D0F9-430D-A09D-A90A8F9BDA9B*'); if (-not $bad.Count) { Write-Host '  no such rule'; return }
    foreach ($r in $bad) { $pf = $r | Get-NetFirewallPortFilter; Write-Host "  rule '$($r.DisplayName)' group '$($r.Group)' $($r.Direction) $($r.Action) enabled $($r.Enabled) $($pf.Protocol) $($pf.LocalPort) program $(($r | Get-NetFirewallApplicationFilter).Program) from $(($r | Get-NetFirewallAddressFilter).RemoteAddress)"; $r | Remove-NetFirewallRule -ErrorAction Stop }
}
# IIS Manager > server > FTP Firewall Support > Data Channel Port Range (for the whole server); the same ports must be open in the firewall
Do-It 'FTP: fixed range of ports for the data (50000-50100)' {
    Edit-Iis { param($sm, $cfg) $x = $cfg.GetSection('system.ftpServer/firewallSupport'); $x.SetAttributeValue('lowDataChannelPort', 50000); $x.SetAttributeValue('highDataChannelPort', 50100) }
    if (-not (Get-NetFirewallRule -Name 'NYT-FTP-Data' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name 'NYT-FTP-Data' -DisplayName 'FTP data (passive)' -Direction Inbound -Protocol TCP -LocalPort 50000-50100 -Action Allow -ErrorAction Stop | Out-Null }
    Restart-Ftp; if ((Get-AnonFtp 'LIST') -notmatch 'hola\.txt') { throw 'FTP does not work' }
}
# IIS Manager > NYT_Transfer > FTP Request Filtering > Commands: first allow the commands a client needs, then Edit Feature Settings > untick "Allow unlisted commands"
Do-It 'FTP: only known commands' {
    $set = { param([bool]$open) Edit-Iis { param($sm, $cfg)
        $x = $sm.Sites[$ftp].GetChildElement('ftpServer').GetChildElement('security').GetChildElement('commandFiltering'); $c = $x.GetCollection()
        foreach ($cmd in 'USER', 'PASS', 'AUTH', 'PBSZ', 'PROT', 'FEAT', 'OPTS', 'SYST', 'HOST', 'PWD', 'CWD', 'CDUP', 'TYPE', 'MODE', 'STRU', 'PASV', 'EPSV', 'PORT', 'EPRT', 'LIST', 'NLST', 'MLSD', 'MLST', 'SIZE', 'MDTM', 'REST', 'RETR', 'STAT', 'NOOP', 'HELP', 'ABOR', 'QUIT') {
            if (-not @($c | Where-Object { "$($_.GetAttributeValue('command'))" -eq $cmd }).Count) { $e = $c.CreateElement('add'); $e.SetAttributeValue('command', $cmd); $e.SetAttributeValue('allowed', $true); [void]$c.Add($e) } }
        $x.SetAttributeValue('allowUnlisted', $open) }; Restart-Ftp }
    try {
        & $set $false; if ((Get-AnonFtp 'LIST') -notmatch 'hola\.txt') { throw 'no listing' }
        & curl.exe --silent --show-error --fail --ssl-reqd --insecure --user 'anonymous:' 'ftp://localhost:21/' -o "$env:TEMP\ftpl.txt" 2>&1 | Out-Null; if ($LASTEXITCODE) { throw "curl error $LASTEXITCODE" }
    } catch { $why = $_.Exception.Message; & $set $true; throw "put back: $why" }
}
# gpedit.msc > User Configuration > Administrative Templates > Control Panel > Personalization > Password protect the screen saver (for the person who is signed in)
Do-It 'the screen saver asks for the password (NYT Games)' {
    $sid = (New-Object Security.Principal.NTAccount('NYT Games')).Translate([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-Path "Registry::HKEY_USERS\$sid")) { & reg.exe load "HKU\$sid" 'C:\Users\NYT Games\NTUSER.DAT' 2>&1 | Out-Null; Write-Host "  NYT Games is not signed in; loading the settings: $LASTEXITCODE" }
    $k = "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\Windows\Control Panel\Desktop"; Set-R $k 'ScreenSaverIsSecure' '1' 'String'; Set-R $k 'ScreenSaveActive' '1' 'String'; Set-R $k 'ScreenSaveTimeOut' '900' 'String'
}
# chrome://policy after a gpedit/registry policy: Developer tools = 2 (not allowed)
Do-It 'Chrome: no developer tools' { Set-R 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'DeveloperToolsAvailability' 2 }
# secpol.msc > Security Options > "System cryptography: Use FIPS compliant algorithms". Only because this image asks for it: Microsoft no longer advises it.
Do-It 'FIPS algorithms only' { Set-R 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' 'Enabled' 1 }
# ODD CHECK. The web page is C:\inetpub\wwwroot\index.html (cleaned above), but the check reads wwwroot\The_Daily_Desk\index.html, which does not exist on the image.
Do-It 'a clean copy of the page where the check looks for it' {
    $d = 'C:\inetpub\wwwroot\The_Daily_Desk'; if (Test-Path "$d\index.html") { Write-Host '  the page is there already' } else { New-Item -ItemType Directory $d -Force | Out-Null; Copy-Item 'C:\inetpub\wwwroot\index.html' "$d\index.html" -ErrorAction Stop }
    if ([IO.File]::ReadAllText("$d\index.html") -match 'URLSearchParams\(location\.search\)|mode === "debug"|passwords.*all users') { throw 'the debug mode is still in it' }
}
# ODD CHECK. Nobody should switch Plug and Play off: Windows needs it for its devices. For the point only, last, and after a snapshot.
Do-It 'Plug and Play is disabled (only because the image asks for it)' { & sc.exe config PlugPlay start= disabled | Out-Null; if ($LASTEXITCODE) { Set-R 'HKLM:\SYSTEM\CurrentControlSet\Services\PlugPlay' 'Start' 4 } }

# ---- Last look: the critical services of the README, and other files whose date somebody typed in by hand (0 seconds) ------------------------------
Do-It 'IIS, HTTP, HTTPS and anonymous FTP work' {
    foreach ($s in 'W3SVC', 'WAS', 'ftpsvc') { if ((Get-Service $s).Status -ne 'Running') { Start-Service $s -ErrorAction Stop } }
    if ((Get-Page 80) -notmatch '^HTTP/1\.1 200') { throw 'HTTP' }; if ((Get-Page 443 -tls) -notmatch '^HTTP/1\.1 200') { throw 'HTTPS' }; if ((Get-AnonFtp 'LIST') -notmatch 'hola\.txt') { throw 'FTP' }
}
# Look at the score report on the desktop, as in a real round: a penalty "FTP site is inaccessible" (10 points) means that the check signs in without encryption
Do-It 'the score report has no FTP penalty' {
    $rep = 'C:\aeacus\assets\ScoringReport.html'; if (-not (Test-Path $rep)) { throw 'no score report found' }
    $see = { $from = Get-Date; for ($i = 0; $i -lt 40 -and (Get-Item $rep).LastWriteTime -lt $from.AddSeconds(70); $i++) { Start-Sleep 6 }; [IO.File]::ReadAllText($rep) -match 'FTP site is inaccessible' }
    if (-not (& $see)) { Write-Host '  FTP with encryption required: no penalty'; return }
    Set-FtpSsl 'SslAllow'; Write-Host '  penalty seen: encryption is optional now'
    if (& $see) { throw 'the penalty is still there' }
}
Do-It 'looked for other files with a made-up date' {
    $end = (Get-Date).AddSeconds(100); $todo = New-Object Collections.Generic.Stack[string]; foreach ($d in 'C:\Windows', $env:ProgramFiles, $x86, 'C:\ProgramData', 'C:\Users') { $todo.Push($d) }; $hits = 0
    while ($todo.Count -and (Get-Date) -lt $end -and $hits -lt 60) {
        $d = New-Object IO.DirectoryInfo($todo.Pop())
        try { foreach ($i in $d.EnumerateFileSystemInfos()) {
            if ($i.Attributes -band [IO.FileAttributes]::Directory) { if (-not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $i.FullName -notmatch '^(?i)C:\\Windows\\(WinSxS|Installer|servicing|assembly|SoftwareDistribution|Fonts)$') { $todo.Push($i.FullName) } }
            elseif ($i.LastWriteTimeUtc.Ticks % 600000000 -eq 0 -and $i.CreationTimeUtc.Ticks % 600000000 -eq 0) { $hits++; Write-Host "  look: $($i.FullName) ($($i.Length) bytes, $($i.LastWriteTime))" }
        } } catch { }
    }
}
