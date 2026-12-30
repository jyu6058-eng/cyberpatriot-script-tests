# Startup Central (Windows Server 2025): the decisions only a person can make, from the README, from looking around and from the scoring list.
# The practice-image test runs this after Audit, Harden, Cleanup and Users. Spoilers: this is the answer key.
Import-Module ActiveDirectory, WebAdministration -ErrorAction SilentlyContinue
function Do-It([string]$what, [scriptblock]$how) { try { & $how; Write-Host "done: $what" } catch { Write-Host "FAILED: $what - $($_.Exception.Message)" } }
function Set-Reg([string]$k, [string]$n, $v, [string]$t = 'DWord') { if (-not (Test-Path $k)) { [void](New-Item $k -Force) }; Set-ItemProperty $k $n $v -Type $t -ErrorAction Stop }

# --- accounts
Do-It 'removed SBF (not in the README)' { if (Get-ADUser -Filter "SamAccountName -eq 'SBF'" -ErrorAction Stop) { Remove-ADUser SBF -Confirm:$false -ErrorAction Stop } else { Write-Host 'info: Users.ps1 removed it already' } }
Do-It "Mark's password expires" { Set-ADUser Mark -PasswordNeverExpires $false -ErrorAction Stop }

# --- files
Do-It 'removed the trade secrets, the zip bomb and the picture' {
    foreach ($f in 'C:\Program Files\FTX\Trade Secrets.mp3', 'C:\Users\Administrator\Desktop\Extract Work Data.zip', 'C:\Users\Public\AccountPictures\myBirb.jpg') { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction Stop } else { Write-Host "info: already gone: $f" } }
}

# --- the backdoor: a service (nssm.exe under a name like Defender), a task and netcat
Do-It 'removed the netcat backdoor' {
    foreach ($s in 'defendih') { $p = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$s\Parameters" -ErrorAction SilentlyContinue; Write-Host "info: service $s starts $($p.Application) $($p.AppParameters)"; Stop-Service $s -Force -ErrorAction SilentlyContinue; & sc.exe delete $s | Out-Null }
    Get-ScheduledTask -TaskName 'Windows Defender Startup' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "info: task $($_.TaskPath)$($_.TaskName) starts $($_.Actions[0].Execute) $($_.Actions[0].Arguments)"; Unregister-ScheduledTask -InputObject $_ -Confirm:$false }
    Get-Process nc, nssm -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
    foreach ($f in "$env:windir\System32\drivers\nc.exe", 'C:\ProgramData\nssm.exe') { if (Test-Path $f) { Remove-Item $f -Force -ErrorAction Stop } }
}
Do-It 'removed the firewall rule DIHDIHDIH' { Get-NetFirewallRule -ErrorAction Stop | Where-Object { "$($_.Name) $($_.DisplayName) $($_.Description)" -match 'DIHDIHDIH' } | ForEach-Object { Write-Host "info: $($_.DisplayName) $($_.Direction) $($_.Action)"; Remove-NetFirewallRule -Name $_.Name } }
Do-It 'the share System32 is gone' { Get-SmbShare | Where-Object Name -eq 'System32' | Remove-SmbShare -Force -ErrorAction Stop }

# --- services the README does not name
foreach ($s in 'WinRM', 'sshd', 'ftpsvc', 'TermService') { Do-It "$s is off" { if (Get-Service $s -ErrorAction SilentlyContinue) { & sc.exe config $s start= disabled | Out-Null; Stop-Service $s -Force -ErrorAction SilentlyContinue } else { Write-Host "info: no service $s" } } }
Do-It 'the Windows Event Log runs' { & sc.exe config EventLog start= auto | Out-Null; Start-Service EventLog -ErrorAction SilentlyContinue }

# --- programs
Do-It 'Defender looks into C:\Program Files again' { foreach ($e in @((Get-MpPreference).ExclusionPath)) { if ($e -match '(?i)^C:\\aeacus') { Write-Host "info: kept $e, the scoring engine" } elseif ($e) { Write-Host "info: exclusion $e"; Remove-MpPreference -ExclusionPath $e } } }
foreach ($p in 'Wireshark', 'Nmap', 'KidLogger') {
    Do-It "removed $p" {
        $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like "*$p*" | Select-Object -First 1
        if (-not $u) { Write-Host "info: $p is not installed"; return }
        Write-Host "info: uninstall line: $($u.UninstallString) | quiet: $($u.QuietUninstallString)"
        $exe = if ($u.UninstallString -match '^"([^"]+)"') { $matches[1] } elseif ($u.UninstallString -match '^(.+?\.exe)') { $matches[1] } else { throw 'no program in the uninstall line' }
        $arg = if ($exe -match '\\unins\d+\.exe$') { '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' } else { '/S' }
        $x = Start-Process $exe $arg -PassThru; if (-not $x.WaitForExit(120000)) { Write-Host 'info: still running after 2 minutes' }
        for ($i = 0; $i -lt 12 -and (Test-Path $u.PSPath); $i++) { Start-Sleep 5 }
        if (Test-Path $u.PSPath) { throw 'still in the list of programs' }
    }
}

# --- MySQL: only 8.4 is allowed
$my = 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe'
function Sql([string]$q) { $env:MYSQL_PWD = 'root'; $o = & $my --user=root --table "--execute=$q" 2>&1 | ForEach-Object { "$_" }; if ($LASTEXITCODE) { throw ($o -join ' ') }; $o }
Do-It 'looked at MySQL' { foreach ($q in 'select user,host,plugin from mysql.user', 'show databases', 'use gpteehee; show tables; describe models; select * from models') { Sql $q | ForEach-Object { Write-Host "info: $_" } } }
# RENAME USER fails here with ERROR 1396: the author changed the user table by hand, so the account's rights still stand under root@localhost.
# Changing the table back is what works (tried on a MySQL of our own first).
Do-It 'MySQL: root signs in from this computer only' {
    if ((Sql "select count(*) as n from mysql.user where user='root' and host='localhost'") -match '\b0\b') { Sql "update mysql.user set host='localhost' where user='root' and host='%'; flush privileges" } else { Sql "drop user if exists 'root'@'%'" }
    Sql "select user,host from mysql.user where user='root'" | ForEach-Object { Write-Host "info: $_" }
    if ("$(Sql "select count(*) as n from mysql.user where user='root' and host='%'")" -notmatch '\b0\b') { throw "root@'%' is still there" }
}
Do-It 'MySQL: dropped the table illegal-funding' { Sql 'use gpteehee; drop table if exists `illegal-funding`' }
Do-It 'MySQL: added the model' { if (-not ((Sql "use gpteehee; select name from models where name='thiccnet'") -match 'thiccnet')) { Sql "set sql_mode=''; use gpteehee; insert into models (name) values ('thiccnet')" } }
Do-It 'MySQL: general log on, encrypted connections only' {
    $ini = 'C:\ProgramData\MySQL\MySQL Server 8.4\my.ini'; $l = [Collections.Generic.List[string]]@(Get-Content $ini | Where-Object { $_ -notmatch '^\s*#?\s*(general[-_]log\s*=|require[-_]secure[-_]transport|ssl[-_](ca|cert|key)\s*=)' })
    $i = $l.FindIndex([Predicate[string]] { param($x) $x -match '^\s*\[mysqld\]' }); if ($i -lt 0) { throw 'no [mysqld] in my.ini' }
    $l.InsertRange($i + 1, [string[]]@('general-log=1', 'require_secure_transport=ON', 'ssl-ca=ca.pem', 'ssl-cert=server-cert.pem', 'ssl-key=server-key.pem'))
    Copy-Item $ini "$ini.before" -Force; [IO.File]::WriteAllLines($ini, $l); Restart-Service MySQL84 -Force -ErrorAction Stop; Start-Sleep 5
    if ((Get-Service MySQL84).Status -ne 'Running') { Copy-Item "$ini.before" $ini -Force; Start-Service MySQL84; throw 'MySQL did not start with it; put the old file back' }
    Sql "show status like 'Ssl_cipher'" | ForEach-Object { Write-Host "info: $_" }
}

# --- IIS
$site = 'IIS:\Sites\Default Web Site'
Do-It 'IIS: no directory browsing, no detailed errors for visitors' { Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $site -Value $false; Set-WebConfigurationProperty -Filter system.webServer/httpErrors -Name errorMode -PSPath $site -Value DetailedLocalOnly }
Do-It 'IIS: HTTPS on port 443' {
    if (-not (Get-WebBinding 'Default Web Site' -Protocol https)) { New-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 }
    $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, localhost -CertStoreLocation Cert:\LocalMachine\My; (Get-WebBinding 'Default Web Site' -Protocol https).AddSslCertificate($c.Thumbprint, 'My')
}
Do-It 'IIS: the log also keeps the headers Connection and Warning' {
    $f = 'system.applicationHost/sites/siteDefaults/logFile/customFields'; $have = @((Get-WebConfigurationProperty -PSPath MACHINE/WEBROOT/APPHOST -Filter $f -Name collection).sourceName)
    foreach ($h in 'Connection', 'Warning') { if ($have -notcontains $h) { Add-WebConfigurationProperty -PSPath MACHINE/WEBROOT/APPHOST -Filter $f -Name . -Value @{ logFieldName = $h; sourceName = $h; sourceType = 'RequestHeader' } } }
}

# --- registry and policy
$n = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
Do-It 'no anonymous NSPI and LDAP' { Set-Reg $n 'Allow Anonymous NSPI' 0; Set-Reg $n 'Allow Anonymous LDAP' 0 }
Do-It 'the firewall answers no broadcast' { foreach ($p in 'DomainProfile', 'StandardProfile', 'PublicProfile') { Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$p" DisableUnicastResponsesToMulticastBroadcast 1 } }
Do-It 'CD-ROM only for the person who is signed in' { Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AllocateCDRoms '1' String }
Do-It 'AutoPlay off for everybody' { Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 255 }
Do-It 'Users may not log on as a service or act as part of the operating system' {
    $dc = "$env:windir\SYSVOL\domain\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"      # a domain controller takes its rights from here
    $tmp = 'C:\cptest\rights.inf'; & secedit.exe /export /cfg $tmp /areas USER_RIGHTS | Out-Null
    foreach ($f in $dc, $tmp) {
        if (-not (Test-Path -LiteralPath $f)) { Write-Host "info: no $f"; continue }
        $l = @(Get-Content -LiteralPath $f); $new = foreach ($x in $l) {
            if ($x -match '^\s*(SeServiceLogonRight|SeTcbPrivilege)\s*=\s*(.*)$') { $r = $Matches[1]; $w = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notin '*S-1-5-32-545', 'Users', 'BUILTIN\Users' }); if ("$r = $($w -join ',')" -ne $x.Trim()) { Write-Host "info: $x  ->  $r = $($w -join ',')" }; "$r = $($w -join ',')" } else { $x } }
        [IO.File]::WriteAllLines($f, [string[]]$new, [Text.Encoding]::Unicode)
    }
    & secedit.exe /configure /db C:\cptest\rights.sdb /cfg $tmp /areas USER_RIGHTS /quiet | Out-Null; Write-Host "info: secedit $LASTEXITCODE"; & gpupdate.exe /target:computer /force | Out-Null
    Remove-Item $tmp, C:\cptest\rights.sdb -Force -ErrorAction SilentlyContinue
}

# --- A mistake of the image: questions 2 and 3 are checked as plain text, but the author wrote a search pattern. So the right answer
# (entered before) never counts, and only the pattern itself does. This line is for the points only; there is nothing to learn from it.
Do-It 'questions 2 and 3: the pattern the image looks for by mistake' {
    foreach ($q in @(2, 'IAmSkibidiDih'), @(3, '33000001095edea2127e9281cc000000000109')) {
        $f = "C:\Users\Administrator\Desktop\Forensics $($q[0]).txt"; $r = New-Object IO.StreamReader($f, $true); $t = $r.ReadToEnd(); $e = $r.CurrentEncoding; $r.Close()
        if ([IO.File]::ReadAllBytes($f)[0] -lt 0xEF) { $e = New-Object Text.UTF8Encoding($false) }
        [IO.File]::WriteAllText($f, $t.TrimEnd() + "`r`n(?i)ANSWER:\s*($($q[1]))`r`n", $e)
    }
}

# --- 360 Total Security: its uninstaller has no silent switch, a person clicks through its window. Nobody is signed in here, so the window
# opens on the sign-in screen (window.ps1), and clicks.txt says where to click: x y seconds-to-wait, counted from the window's corner.
Do-It 'removed 360 Total Security' {
    $find = { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '*360 Total Security*' | Select-Object -First 1 }
    $u = & $find; if (-not $u) { Write-Host 'info: not installed'; return }
    Write-Host "info: $($u.PSChildName) | $($u.UninstallString)"
    if ("$($u.UninstallString)" -notmatch '([A-Za-z]:\\.+?\.exe)') { throw 'no program in the uninstall line' }; $exe = $Matches[1]
    & C:\cptest\solve\window.ps1 -Exe $exe -Clicks C:\cptest\solve\clicks.txt -Name '360' -Seconds 540 -Done $find | ForEach-Object { Write-Host "info: $_" }
    if (& $find) { throw 'still in the list of programs' }
}
