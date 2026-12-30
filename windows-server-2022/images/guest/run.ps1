# Guest side of the practice-image test. Started as SYSTEM at every boot by a
# service that inject.py adds offline (CPTestRunner). It is a step machine:
# C:\cptest\state.txt holds the next step, so the run resumes after the
# planned reboot and after crashes (some images blue-screen on a timer).
# The hook is removed in the last step. Audit will list CPTestRunner while the
# test runs; that one entry is ours.
#
# Progress goes to C:\cptest\out\run.log and to COM1 (the host shows it live).

$ErrorActionPreference = 'Continue'
$base  = 'C:\cptest'
$out   = Join-Path $base 'out'
$state = Join-Path $base 'state.txt'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$logFile = Join-Path $out 'run.log'

$port = $null
try { $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'; $port.Open() } catch { $port = $null }
function Log([string]$m) {
    $l = '[{0:HH:mm:ss}] {1}' -f (Get-Date), $m
    Add-Content -Path $logFile -Value $l
    if ($port) { try { $port.WriteLine($l) } catch {} }
}

$os = Get-CimInstance Win32_OperatingSystem
Log "=== boot at $($os.LastBootUpTime) | $($os.Caption) build $($os.BuildNumber) type $($os.ProductType) | as $([Security.Principal.WindowsIdentity]::GetCurrent().Name) | COM1 $(if ($port) {'ok'} else {'missing'})"
$bugcheck = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting' } -MaxEvents 3 -ErrorAction SilentlyContinue
foreach ($b in $bugcheck) { Log "  earlier BLUE SCREEN: $($b.TimeCreated) $($b.Message -replace '\s+', ' ' | Select-Object -First 1)" }

$sysDesk = [Environment]::GetFolderPath('Desktop')
if (-not $sysDesk -or -not (Test-Path $sysDesk)) { $sysDesk = Join-Path $env:PUBLIC 'Desktop' }   # same fallback the scripts use as SYSTEM
$empty = Join-Path $base 'empty.txt'
if (-not (Test-Path $empty)) { Set-Content -Path $empty -Value '' }

# In a real round the README user is logged in, so their registry hive (HKCU) is loaded and both the
# scoring engine and Audit can see per-user settings. Nobody logs in here, so load that hive by hand.
$script:hiveSid = $null
function Mount-UserHive {
    $u = if (Test-Path "$base\mainuser.txt") { (Get-Content "$base\mainuser.txt" -Raw).Trim() } else { '' }
    if (-not $u) { Log 'main user unknown - per-user registry not loaded'; return }
    $prof = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
        ForEach-Object { [pscustomobject]@{ Sid = $_.PSChildName; Path = [string]$_.GetValue('ProfileImagePath') } } |
        Where-Object { $_.Path -and (Split-Path $_.Path -Leaf) -match ('^' + [regex]::Escape($u) + '(\..*)?$') } | Select-Object -First 1
    if (-not $prof) { Log "no profile folder for '$u' - per-user registry not loaded"; return }
    if (Test-Path "Registry::HKEY_USERS\$($prof.Sid)") { Log "registry hive of $u already loaded"; return }
    $r = & reg.exe load "HKU\$($prof.Sid)" "$($prof.Path)\NTUSER.DAT" 2>&1
    Log "loaded registry hive of $u ($($prof.Sid)) from $($prof.Path): exit $LASTEXITCODE $r"
    if ($LASTEXITCODE -eq 0) { $script:hiveSid = $prof.Sid }
}
# A few things need a person at the desktop (a window to click through). solve\signin.txt holds the account and password from the README:
#   DOMAIN\user password
# Before the last restart Windows is told to sign that person in by itself; if it does not, the host types the password (run-image.sh waits for the line).
$signFlag = "$base\signin.flag"; $wlKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
function Get-SignIn { if ((Test-Path "$base\solve\signin.txt") -and (Get-Content "$base\solve\signin.txt" -Raw) -match '^\s*([^\\\s]+)\\(\S+)\s+(\S+)') { @{ Domain = $Matches[1]; User = $Matches[2]; Pass = $Matches[3] } } }
function Set-SignIn {
    $s = Get-SignIn; if (-not $s) { return }
    # Users.ps1 gave this account a new password too, because it is not the one that ran it here. A person at the keyboard is, and keeps theirs
    $r = & net.exe user $s.User $s.Pass /domain 2>&1; Log "  password of $($s.User) as in the README again: exit $LASTEXITCODE $($r -join ' ')"
    try { Add-Type -AssemblyName System.DirectoryServices.AccountManagement; $c = New-Object DirectoryServices.AccountManagement.PrincipalContext('Domain'); Log "  that password works: $($c.ValidateCredentials($s.User, $s.Pass))" } catch { Log "  password not checked: $($_.Exception.Message)" }
    foreach ($v in @{ AutoAdminLogon = '1'; DefaultUserName = $s.User; DefaultDomainName = $s.Domain; DefaultPassword = $s.Pass }.GetEnumerator()) { Set-ItemProperty $wlKey $v.Key $v.Value }
    Remove-ItemProperty $wlKey AutoLogonCount -ErrorAction SilentlyContinue
    Set-Content $signFlag 'yes'; Log "  Windows signs in $($s.User) after the restart"
}
function Get-Person { $e = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1; if ($e) { "$((Invoke-CimMethod $e GetOwner -ErrorAction SilentlyContinue).User)" } }
function Wait-SignIn {
    $who = $null; for ($i = 0; $i -lt 18 -and -not ($who = Get-Person); $i++) { Start-Sleep 10 }
    if (-not $who) {
        $hidden = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).dontdisplaylastusername
        Log "  nobody is signed in. HOST PLEASE SIGN IN: $(if ($hidden) { 'name and password' } else { 'password only' })"
        for ($i = 0; $i -lt 18 -and -not ($who = Get-Person); $i++) { Start-Sleep 10 }
    }
    Set-ItemProperty $wlKey AutoAdminLogon '0'; Remove-ItemProperty $wlKey DefaultPassword -ErrorAction SilentlyContinue; Remove-Item $signFlag -Force
    if ($who) { Log "signed in at the desktop: $who"; Start-Sleep 45 } else { Log 'nobody signed in'; Mount-UserHive }
}
function Dismount-UserHive {
    if (-not $script:hiveSid) { return }
    [gc]::Collect(); [gc]::WaitForPendingFinalizers(); Start-Sleep 2
    $r = & reg.exe unload "HKU\$script:hiveSid" 2>&1
    Log "unloaded user hive: exit $LASTEXITCODE $r"
}

# QEMU gives the VM a new network adapter, so a static IP the image had (servers and DCs) stays on the old,
# now-missing adapter and services like DNS or a website look "down" to the scoring engine. Copy it over.
function Restore-StaticIP {
    $cur = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
    if (-not $cur) { $cur = Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if (-not $cur) { Log 'network: no adapter'; return }
    $manual = @(Get-NetIPAddress -InterfaceIndex $cur.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -eq 'Manual' })
    if ($manual.Count) { Log "network: $($cur.Name) already has static $($manual[0].IPAddress)"; return }
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction SilentlyContinue) {
        if ($k.PSChildName -ieq $cur.InterfaceGuid) { continue }
        $ip = @($k.GetValue('IPAddress')) | Where-Object { $_ -and $_ -ne '0.0.0.0' } | Select-Object -First 1
        if ($k.GetValue('EnableDHCP') -ne 0 -or -not $ip) { continue }
        $mask = @($k.GetValue('SubnetMask'))[0]
        $prefix = (($mask -split '\.') | ForEach-Object { [Convert]::ToString([int]$_, 2) } | ForEach-Object { ($_ -replace '0', '').Length } | Measure-Object -Sum).Sum
        $gw = @($k.GetValue('DefaultGateway')) | Where-Object { $_ } | Select-Object -First 1
        $dns = @(([string]$k.GetValue('NameServer')) -split '[, ]+' | Where-Object { $_ })
        try {
            Set-NetIPInterface -InterfaceIndex $cur.ifIndex -Dhcp Disabled -ErrorAction Stop
            Get-NetIPAddress -InterfaceIndex $cur.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            Remove-NetRoute -InterfaceIndex $cur.ifIndex -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
            $a = @{ InterfaceIndex = $cur.ifIndex; IPAddress = $ip; PrefixLength = $prefix; ErrorAction = 'Stop' }
            if ($gw) { $a.DefaultGateway = $gw }
            New-NetIPAddress @a | Out-Null
            if ($dns.Count) { Set-DnsClientServerAddress -InterfaceIndex $cur.ifIndex -ServerAddresses $dns -ErrorAction Stop }
            Log "network: copied the image's static IP $ip/$prefix gw $gw dns $($dns -join ',') to $($cur.Name)"
        } catch { Log "network: could not copy static IP $ip ($($_.Exception.Message))" }
        return
    }
    Log "network: image had no static IPv4 address; keeping DHCP on $($cur.Name)"
    # DHCP address but hand-set DNS servers (a domain controller that points at itself): copy those too, or gpupdate cannot find the domain
    $set = @(([string](Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($cur.InterfaceGuid)" -ErrorAction SilentlyContinue).NameServer) -split '[, ]+' | Where-Object { $_ })
    if ($set.Count) { Log "network: DNS already set to $($set -join ',')"; return }
    $dns = @()
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction SilentlyContinue) {
        $d = @(([string]$k.GetValue('NameServer')) -split '[, ]+' | Where-Object { $_ }); if ($d.Count -and -not $dns.Count) { $dns = $d }
    }
    $from = 'copied from the image'
    if (-not $dns.Count -and $os.ProductType -eq 2) { $dns = @('127.0.0.1'); $from = 'domain controller default' }
    if ($dns.Count) { try { Set-DnsClientServerAddress -InterfaceIndex $cur.ifIndex -ServerAddresses $dns -ErrorAction Stop; Log "network: DNS set to $($dns -join ',') ($from)" } catch { Log "network: could not set DNS ($($_.Exception.Message))" } }
}

function Save-ScmErrors([string]$tag) {
    # In a job with a time limit: with the Event Log service broken, reading the log must not stall the run.
    $j = Start-Job -ArgumentList $os.LastBootUpTime -ScriptBlock { param($since) Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Level = 2; StartTime = $since } -ErrorAction SilentlyContinue }
    $ev = @()
    if (Wait-Job $j -Timeout 90) { $ev = @(Receive-Job $j) } else { Log 'reading the System log timed out (Event Log service broken?)' }
    Remove-Job $j -Force -ErrorAction SilentlyContinue
    $ev | ForEach-Object { '{0:HH:mm:ss} {1} {2}' -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' ') } | Set-Content "$out\scm-errors-$tag.txt"
    Log "service start errors since boot: $(@($ev).Count)"
    $ev | Where-Object { $_.Message -match '(?i)firewall|defender|mpssvc|bfe' } | Select-Object -First 3 | ForEach-Object { Log ("  SCM {0}: {1}" -f $_.Id, ($_.Message -replace '\s+', ' ')) }
}

function Wait-Ready {
    $t0 = Get-Date
    if ($os.ProductType -eq 2) {
        $ok = $false
        do {
            try { Import-Module ActiveDirectory -ErrorAction Stop; $null = Get-ADDomain -ErrorAction Stop; $ok = $true }
            catch { Start-Sleep 20 }
        } until ($ok -or ((Get-Date) - $t0).TotalMinutes -gt 15)
        Log "Active Directory ready: $ok after $([int]((Get-Date) - $t0).TotalSeconds)s"
    }
    foreach ($es in Get-Service CSSClient, 'Scoring Engine' -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Running' -and $_.StartType -eq 'Automatic' }) { try { Start-Service $es.Name -ErrorAction Stop; Log "the scoring service $($es.Name) was stopped: started it" } catch { Log "the scoring service $($es.Name) does not start: $($_.Exception.Message)" } }
    if ($lookOnly) { return }
    Log 'waiting 4 min so the scoring engine finishes a pass after boot'
    Start-Sleep 240      # let the scoring engine finish a pass after boot
}

function Get-ScoreCandidates {
    $c = New-Object System.Collections.Generic.List[string]
    if (Test-Path "$base\report-candidates.txt") { Get-Content "$base\report-candidates.txt" | Where-Object { $_ } | ForEach-Object { $c.Add($_) } }
    if (Test-Path 'C:\Scoring') { Get-ChildItem 'C:\Scoring' -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(html?|json)$' } | ForEach-Object { if (-not $c.Contains($_.FullName)) { $c.Add($_.FullName) } } }   # System Hardening 9
    $roots = @('C:\aeacus', 'C:\CyberPatriot', 'C:\Users\Public\Desktop') + @(Get-ChildItem 'C:\Users\*\Desktop' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object FullName)
    foreach ($r in $roots) {
        Get-ChildItem -LiteralPath $r -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match 'scor(e|ing)' -and $_.Extension -match '^\.(html?|txt|json|xml)$' } |
            ForEach-Object { if (-not $c.Contains($_.FullName)) { $c.Add($_.FullName) } }
    }
    return $c
}

function Snap([string]$tag) {
    $dir = Join-Path $out "score-$tag"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $i = 0
    foreach ($f in Get-ScoreCandidates) {
        if (Test-Path -LiteralPath $f -PathType Leaf) {
            $i++
            Copy-Item -LiteralPath $f -Destination (Join-Path $dir ('{0:00}_{1}' -f $i, (Split-Path $f -Leaf))) -Force
            if ($f -match '\.html?$') {
                $t = [regex]::Replace((Get-Content -LiteralPath $f -Raw), '<[^>]+>', "`n")
                $t -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '(?i)points|out of|penalt|issues' } |
                    Select-Object -First 4 | ForEach-Object { Log "  [$tag] $_" }
            }
        }
    }
    Log "score snapshot '$tag': $i file(s)"
    # Startup Central: Defender deleted the engine, and the old report looked like a score for two more hours
    $rep = @(Get-ScoreCandidates | Where-Object { $_ -match '\.html?$' -and (Test-Path -LiteralPath $_) } | ForEach-Object { Get-Item -LiteralPath $_ } | Sort-Object LastWriteTime -Descending)[0]
    if ($rep -and $tag -ne 'boot') { $age = [int]((Get-Date) - $rep.LastWriteTime).TotalMinutes; if ($age -gt 6) { Log "  SCORING STOPPED: the score report is $age minutes old, so this is not a real score" } }
    foreach ($ef in 'C:\aeacus\phocus.exe') { if ((Test-Path 'C:\aeacus') -and -not (Test-Path -LiteralPath $ef)) { Log "  SCORING STOPPED: $ef is gone" } }
    foreach ($es in Get-Service CSSClient, 'Scoring Engine', magistrate -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Running' -and $_.StartType -eq 'Automatic' }) {
        try { Start-Service $es.Name -ErrorAction Stop; Log "  the scoring service $($es.Name) was stopped: started it" } catch { Log "  the scoring service $($es.Name) is stopped and does not start: $($_.Exception.Message)" }
    }
    Get-Process | Where-Object { $_.Name -match '(?i)phocus|aeacus|scor|ccs|minos' } | ForEach-Object { Log "  engine process: $($_.Name) pid $($_.Id)" }
}

# What the critical services really answer, with the reason when they do not (IIS logs have the exact error code)
function Probe([string]$tag) {
    $L = New-Object System.Collections.Generic.List[string]
    $j = Start-Job -ScriptBlock {
        foreach ($u in 'http://localhost:80/', 'http://127.0.0.1:80/', 'http://[::1]:80/') {
            $t0 = Get-Date
            try { $r = [Net.HttpWebRequest]::Create($u); $r.Timeout = 20000; $r.Proxy = $null; $r.AllowAutoRedirect = $false; $a = $r.GetResponse(); "$u -> $([int]$a.StatusCode) $($a.ContentLength) bytes in $([int]((Get-Date) - $t0).TotalMilliseconds) ms"; $a.Close() }
            catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $w = $_.Exception.InnerException; "$u -> FAILED $(if ($w -and $w.Response) { [int]$w.Response.StatusCode }) $($e.Message) in $([int]((Get-Date) - $t0).TotalMilliseconds) ms" }
        }
        try { $x = Invoke-WebRequest -Uri 'http://localhost:80/' -UseBasicParsing -TimeoutSec 5 -MaximumRedirection 0 -ErrorAction Stop; "Invoke-WebRequest -> $($x.StatusCode)" } catch { "Invoke-WebRequest -> $($_.Exception.Message)" }
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue | ForEach-Object { "site $($_.Name) [$($_.State)] pool=$($_.applicationPool) path=$($_.physicalPath)" }
        Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | ForEach-Object { "pool $($_.Name) [$($_.State)]" }
        # A fresh worker process, as after a restart: does the site still answer?
        if (Get-Command Restart-WebAppPool -ErrorAction SilentlyContinue) {
            Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | ForEach-Object { try { Restart-WebAppPool $_.Name -ErrorAction Stop } catch { "recycle $($_.Exception.Message)" } }; Start-Sleep 4
            try { $x = Invoke-WebRequest -Uri 'http://localhost:80/' -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop; "Invoke-WebRequest after recycling -> $($x.StatusCode)" } catch { "Invoke-WebRequest after recycling -> $($_.Exception.Message)" }
            Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | ForEach-Object { "pool $($_.Name) [$($_.State)] after recycling, identity $($_.processModel.identityType) $($_.processModel.userName)" }
        }
        Get-Process w3wp -ErrorAction SilentlyContinue | ForEach-Object { "w3wp pid $($_.Id) started $($_.StartTime)" }
        Get-ChildItem C:\inetpub\wwwroot -Force -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object { "wwwroot $($_.Name) $($_.Length) $($_.LastWriteTime)" }
    }
    if (Wait-Job $j -Timeout 180) { Receive-Job $j -ErrorAction SilentlyContinue | ForEach-Object { $L.Add("$_") } } else { $L.Add('web probe timed out') }
    Remove-Job $j -Force -ErrorAction SilentlyContinue
    # Critical services must still answer from outside the program itself, with their own greeting where they have one
    # SSH can be on its own port (Town of Salem: 223)
    $sshPorts = @(22) + @(Get-Content "$env:ProgramData\ssh\sshd_config" -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*Port\s+(\d+)' } | ForEach-Object { [int]($_ -replace '\D') }) | Select-Object -Unique
    $ans = foreach ($pt in @(21, 25, 53, 80, 88, 110, 143, 389, 443, 445, 3389) + $sshPorts | Sort-Object -Unique) {
        $c = New-Object Net.Sockets.TcpClient
        try {
            if ($c.ConnectAsync('127.0.0.1', $pt).Wait(3000)) {
                $hi = ''
                if ($pt -in @(21, 25, 110, 143) + $sshPorts) { $st = $c.GetStream(); $st.ReadTimeout = 5000; $buf = New-Object byte[] 200; try { $k = $st.Read($buf, 0, 200); $hi = ' (' + ([Text.Encoding]::ASCII.GetString($buf, 0, $k) -split "`r?`n")[0].Trim() + ')' } catch { $hi = ' (open, but says nothing)' } }
                "$pt$hi"
            }
        } catch { } finally { $c.Close() }
    }
    $L.Add("ports that answer: $($ans -join ', ')")
    if (Test-Path "$env:ProgramData\ssh\sshd_config") {
        $ssd = @("$env:windir\System32\OpenSSH\sshd.exe", 'C:\Program Files\OpenSSH\sshd.exe', 'C:\Program Files\OpenSSH-Win64\sshd.exe' | Where-Object { Test-Path $_ }) | Select-Object -First 1
        if ($ssd) { $tst = & $ssd -t 2>&1; $L.Add("ssh settings file: $(if ($LASTEXITCODE -eq 0) { 'valid' } else { "NOT VALID $tst" })") }
        Get-Content "$env:ProgramData\ssh\sshd_config" | Where-Object { $_ -match '^\s*(Permit|Password|Pubkey|Strict|LogLevel|Hostbased|Allow|Deny|Port|Match|AuthorizedKeysFile)' } | ForEach-Object { $L.Add("   sshd_config: $_") }
    }
    foreach ($g in 'C:\inetpub\logs\LogFiles\W3SVC*\*.log', "$env:windir\System32\LogFiles\HTTPERR\*.log") {
        $f = Get-ChildItem $g -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
        if ($f) { $L.Add("-- $($f.FullName)"); try { $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader $fs; $all = $sr.ReadToEnd() -split "`r?`n" | Where-Object { $_ }; $sr.Close(); $all | Select-Object -Last 8 | ForEach-Object { $L.Add("   $_") } } catch { $L.Add("   $($_.Exception.Message)") } }
    }
    foreach ($n in 'MpsSvc', 'EventLog') {
        $L.Add("-- service $n"); foreach ($c in "queryex $n", "qc $n", "sdshow $n", "start $n") { $L.Add("sc $c"); & sc.exe ($c -split ' ') 2>&1 | Where-Object { "$_".Trim() } | ForEach-Object { $L.Add("   $_") } }
        & reg.exe query "HKLM\SYSTEM\CurrentControlSet\Services\$n" /s 2>&1 | Where-Object { "$_".Trim() } | ForEach-Object { $L.Add("   $_") }
    }
    $L.Add('-- event log permissions')
    foreach ($q in 'winevt', 'winevt\Logs', 'winevt\Logs\System.evtx', 'winevt\Logs\Application.evtx', 'winevt\Logs\Security.evtx', 'LogFiles', 'LogFiles\WMI', 'LogFiles\WMI\RtBackup', 'wevtsvc.dll') { & icacls.exe "$env:windir\System32\$q" 2>&1 | Where-Object { "$_".Trim() -and "$_" -notmatch 'Successfully processed' } | ForEach-Object { $L.Add("   $_") } }
    function List-Acl([string]$k, [int]$depth) { $a = Get-Acl "HKLM:\SYSTEM\CurrentControlSet\$k" -ErrorAction SilentlyContinue; $L.Add("   ACL $k $(if ($a) { $a.Sddl } else { 'not readable' })"); if ($depth -gt 0) { Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\$k" -ErrorAction SilentlyContinue | ForEach-Object { List-Acl "$k\$($_.PSChildName)" ($depth - 1) } } }
    List-Acl 'Services\MpsSvc' 2; List-Acl 'Services\SharedAccess' 4; List-Acl 'Services\BFE' 1; List-Acl 'Services\mpsdrv' 1
    foreach ($q in 'Services\EventLog', 'Services\EventLog\System', 'Services\EventLog\Parameters', 'Control\WMI\Autologger\EventLog-System', 'Control\WMI\Autologger\EventLog-Application') { $L.Add("   $q $((Get-Acl "HKLM:\SYSTEM\CurrentControlSet\$q" -ErrorAction SilentlyContinue).Sddl)  Start=$((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\$q" -ErrorAction SilentlyContinue).Start)") }
    $L | Set-Content "$out\probe-$tag.txt" -Encoding UTF8
    $L | Where-Object { $_ -match '^http|^Invoke|^ports that|^ssh settings' } | ForEach-Object { Log "  [$tag] $_" }
}

function Run-Script([string]$tag, [string]$script, [string]$scriptArgs, [int]$minutes, [string]$prelude = '') {
    $code = "$prelude & ([scriptblock]::Create([IO.File]::ReadAllText('$base\$script'))) $scriptArgs"
    $enc  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $t0 = Get-Date
    Log "running $script $scriptArgs (limit $minutes min)"
    # Same executable as this process: cptest-powershell.exe when the image hijacks powershell.exe with an IFEO debugger
    $p = Start-Process -FilePath ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) `
        -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc" `
        -RedirectStandardOutput "$out\$tag.console.txt" -RedirectStandardError "$out\$tag.err.txt" `
        -RedirectStandardInput $empty -NoNewWindow -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($minutes * 60000)) {
        Log "$tag TIMED OUT after $minutes min - killing"
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Log ('{0} finished in {1:n1} min, exit code {2}' -f $tag, ((Get-Date) - $t0).TotalMinutes, $p.ExitCode)
    if ($p.ExitCode -ne 0) {
        # A script that stops with no error text was probably killed. Defender is the usual suspect once Harden turns it on.
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1121; StartTime = $t0 } -MaxEvents 6 -ErrorAction SilentlyContinue |
            ForEach-Object { Log ("  Defender event {0} at {1:T}: {2}" -f $_.Id, $_.TimeCreated, (($_.Message -split "`r?`n" | Where-Object { $_ -match 'Name:|Path:|Process Name:|Action:' }) -join ' ' -replace '\s+', ' ')) }
    }
    # Child PowerShell writes its streams to stderr as CLIXML; keep only the real errors.
    $raw = Get-Content "$out\$tag.err.txt" -Raw -ErrorAction SilentlyContinue
    if ($raw -and $raw.StartsWith('#< CLIXML')) {
        $errs = [regex]::Matches($raw, '<S S="Error">(.*?)</S>') | ForEach-Object { $_.Groups[1].Value -replace '_x000D_', '' -replace '_x000A_', ' ' }
        Set-Content "$out\$tag.err.txt" ($errs -join "`r`n")
    }
    Get-Content "$out\$tag.err.txt" -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' } | Select-Object -First 3 | ForEach-Object { Log "  stderr: $_" }
    Select-String -Path "$out\$tag.console.txt" -Pattern 'DONE:|README:' -ErrorAction SilentlyContinue | Select-Object -Last 2 | ForEach-Object { Log "  $($_.Line.Trim())" }
}

function Save-Audit([string]$name) {
    $r = Get-ChildItem $sysDesk, "$env:PUBLIC\Desktop", "$env:SystemRoot\System32" -Filter 'CP-Audit-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($r) { Move-Item $r.FullName "$out\$name.txt" -Force; Log "saved $name.txt" }
    else { Copy-Item "$out\$name.console.txt" "$out\$name.txt" -ErrorAction SilentlyContinue; Log "report file not found - using the console output as $name.txt" }
}

function Save-Services([string]$tag) {
    Get-Service | Sort-Object Name | Select-Object Name, Status, StartType, DisplayName |
        Format-Table -AutoSize | Out-String -Width 200 | Set-Content "$out\services-$tag.txt"
}

# A simple stand-in for a student: picks every [!] item in Cleanup's lists and nothing marked [?], and confirms.
$flaggedOnly = 'function global:Read-Host { param([string]$Prompt) $a = if ($Prompt -match "which\? Numbers") { "flagged" } elseif ($Prompt -match "\[y/N\]") { "y" } else { "" }; Write-Host "$Prompt -> $a"; $a };'
# Users.ps1 asks before each change; this says yes to everything it proposes from the README list
$yesToAll    = 'function global:Read-Host { param([string]$Prompt) Write-Host "$Prompt -> y"; "y" };'
function Get-KeepArg {
    $words = if (Test-Path "$base\keep.txt") { @((Get-Content "$base\keep.txt" -Raw) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
    $words = @($words) + 'CPTestRunner' + 'C:\cptest\'   # this test's own service and folder
    return '-Keep ' + (($words | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ',')
}

# The update step. The VM is cut off from the internet; the one way out is the host's proxy, which passes requests to
# Microsoft and Mozilla only (images/update-proxy.conf). The proxy setting is there only while Update.ps1 runs.
$updProxy = '10.0.2.100:3128'
$updPrelude = "[Net.WebRequest]::DefaultWebProxy = New-Object Net.WebProxy('http://$updProxy', `$true);"
$httpKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
function Open-UpdateNet {
    $cur = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
    if (-not @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '10.0.2.*' }).Count -and $cur) {
        try { New-NetIPAddress -InterfaceIndex $cur.ifIndex -IPAddress 10.0.2.15 -PrefixLength 24 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; $script:updIp = $true; Log '  extra address 10.0.2.15 until the updates are done' } catch { Log "  no address for the proxy: $($_.Exception.Message)" }
    }
    if (-not (Test-Path "$base\winhttp-before.txt")) { $b = (Get-ItemProperty $httpKey -ErrorAction SilentlyContinue).WinHttpSettings; Set-Content "$base\winhttp-before.txt" $(if ($b) { [Convert]::ToBase64String($b) } else { '' }) }
    $r = & netsh.exe winhttp set proxy "proxy-server=$updProxy" 'bypass-list=<local>' 2>&1; Log "  update proxy on: $(("$r" -replace '\s+', ' ').Trim())"
    # Allowed sites must answer and everything else must not, or no updates
    function Ask([string]$u) { try { $q = [Net.HttpWebRequest]::Create($u); $q.Proxy = New-Object Net.WebProxy("http://$updProxy"); $q.Timeout = 30000; $a = $q.GetResponse(); $c = [int]$a.StatusCode; $a.Close(); return "$c" } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; return "refused ($($e.Message))" } }
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    $moz = Ask 'https://product-details.mozilla.org/1.0/firefox_versions.json'; $ms = Ask 'http://www.msftconnecttest.com/connecttest.txt'; $other = Ask 'https://example.com/'
    $direct = 'closed'; try { $c = New-Object Net.Sockets.TcpClient; if ($c.ConnectAsync('1.1.1.1', 443).Wait(6000)) { $direct = 'OPEN' } } catch { } finally { $c.Close() }
    Log "  reachable: Mozilla $moz | Microsoft $ms | example.com $other | direct internet $direct"
    if ($other -match '^\d' -or $direct -eq 'OPEN') { Log '  WARNING: more than Microsoft and Mozilla is reachable - no updates'; return $false }
    if ($moz -ne '200' -and $ms -ne '200') { Log '  no update site answers - no updates'; return $false }
    return $true
}
function Close-UpdateNet {
    $old = "$(Get-Content "$base\winhttp-before.txt" -ErrorAction SilentlyContinue)".Trim()
    if ($old) { Set-ItemProperty $httpKey -Name WinHttpSettings -Value ([Convert]::FromBase64String($old)) -Type Binary } else { & netsh.exe winhttp reset proxy | Out-Null }
    if ($script:updIp) { Remove-NetIPAddress -IPAddress 10.0.2.15 -Confirm:$false -ErrorAction SilentlyContinue; $script:updIp = $false }
    Log '  update proxy off'
}
function Show-Updates([string]$tag) { Get-Content "$out\$tag.console.txt" -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s+(done|FAILED): |^  \[!\]|up to date|^PREVIEW|^RESTART' } | Select-Object -First 40 | ForEach-Object { Log "  $($_.Trim())" } }

# The answer key (images/solve/<image>): enters each forensics answer, waits for the scoring engine, and tries the next wording if a question
# was not counted. A player sees the same in the scoring report.
function Get-ScoreLines {
    $all = foreach ($f in Get-ScoreCandidates) { if ($f -match '\.html?$' -and (Test-Path -LiteralPath $f -PathType Leaf)) { ([regex]::Replace((Get-Content -LiteralPath $f -Raw), '<[^>]+>', "`n")) -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } } }
    return @($all)
}
function Enter-Answers {
    $list = ConvertFrom-Json (Get-Content "$base\solve\forensics.json" -Raw); $desk = "C:\Users\$((Get-Content "$base\mainuser.txt" -Raw).Trim())\Desktop"
    $open = @($list | ForEach-Object { [pscustomobject]@{ File = $_.file; Answers = @($_.answers); Next = 0; Skip = $_.skip; Rx = $(if ($_.rx) { $_.rx } else { "(?i)(forensics?|question|FQ)\D{0,15}0*$(([regex]'\d+').Match((Split-Path $_.file -Leaf)).Value)(\D|$)" }) } })
    $most = ($open | ForEach-Object { $_.Answers.Count } | Measure-Object -Maximum).Maximum
    for ($round = 1; $round -le $most -and $open.Count; $round++) {
        foreach ($q in $open) {
            if ($q.Next -ge $q.Answers.Count) { continue }
            $f = if ($q.File -match '^[A-Za-z]:') { $q.File } else { Join-Path $desk $q.File }
            if (-not (Test-Path -LiteralPath $f)) { Log "  $($q.File) not found"; $q.Next = 99; continue }
            $sr = New-Object IO.StreamReader($f, $true); $t = $sr.ReadToEnd(); $enc = $sr.CurrentEncoding; $sr.Close()
            if ([IO.File]::ReadAllBytes($f)[0] -lt 0xEF) { $enc = New-Object Text.UTF8Encoding($false) }     # the file had no byte order mark, so it keeps none
            $given = @($q.Answers[$q.Next]); $q.Next++; $script:ai = 0
            # one ANSWER: line per part when the question has several; "skip" = how many such lines belong to the example above the question
            $script:skip = [int]$q.Skip
            $t2 = [regex]::Replace($t, '(?im)^([ \t]*ANSWER:)[^\r\n]*', { param($m) if ($script:skip -gt 0) { $script:skip--; return $m.Value }; $a = if ($script:ai -lt $given.Count) { $given[$script:ai] } else { '' }; $script:ai++; "$($m.Groups[1].Value) $a" })
            [IO.File]::WriteAllText($f, $t2, $enc)
        }
        Start-Sleep 150
        $lines = Get-ScoreLines; $left = @()
        foreach ($q in $open) { if (@($lines | Where-Object { $_ -match $q.Rx }).Count) { Log "  $($q.File): counted with wording $($q.Next)" } elseif ($q.Next -lt $q.Answers.Count) { $left += $q } else { Log "  $($q.File): not counted after $($q.Answers.Count) wording(s)" } }
        $open = $left
    }
}

$steps = @(
    @{ n = 'snap-boot';     a = { Save-Services 'boot'; Snap 'boot'; Probe 'boot' } }
    @{ n = 'audit-before';  a = { Run-Script 'audit-before' 'Audit.ps1' '' 35; Save-Audit 'audit-before' } }
    @{ n = 'users-dryrun';  a = { if (Test-Path "$base\users.txt") { Run-Script 'users-dryrun' 'Users.ps1' "-ListFile '$base\users.txt'" 10 } else { Log 'no README user list - Users.ps1 dry run skipped' } } }
    @{ n = 'snap-audit';    a = { Start-Sleep 90; Snap 'after-audit' } }        # Audit is read-only; score must not move
    @{ n = 'before';        a = { Run-Script 'before' 'solve\before.ps1' '' 16 } }        # read only: where the answers come from
    @{ n = 'forensics';     a = { Enter-Answers; Snap 'after-forensics' } }
    @{ n = 'harden';        a = { Run-Script 'harden' 'Harden.ps1' '' 30; Save-Services 'after-harden' } }
    @{ n = 'snap-harden';   a = { Start-Sleep 300; Snap 'after-harden'; Probe 'after-harden' } }
    @{ n = 'reboot';        a = { Log 'rebooting (Harden asks for a reboot)'; $script:rebooting = $true } }
    @{ n = 'snap-reboot';   a = { Save-Services 'after-reboot'; Snap 'after-reboot'; Probe 'after-reboot' } }
    @{ n = 'audit-after';   a = { Run-Script 'audit-after' 'Audit.ps1' '-Quick' 25; Save-Audit 'audit-after' } }
    @{ n = 'cleanup';       a = { Run-Script 'cleanup' 'Cleanup.ps1' "-Apply -ScanMinutes 12 $(Get-KeepArg)" 50 $flaggedOnly } }
    @{ n = 'snap-cleanup';  a = { Start-Sleep 300; Save-Services 'after-cleanup'; Snap 'after-cleanup' } }
    # A second Harden, because a planted task that ran until Cleanup may have switched settings back
    @{ n = 'harden-again';  a = { Run-Script 'harden-again' 'Harden.ps1' "-SkipFeatures$(if ((Get-Content "$base\readme.txt" -Raw -ErrorAction SilentlyContinue) -match '(?i)minimum password length to exactly (\d+)') { " -MinPasswordLength $($Matches[1])" })" 30 } }
    @{ n = 'snap-harden2';  a = { Start-Sleep 300; Save-Services 'after-harden2'; Snap 'after-harden2'; Probe 'after-harden2' } }
    @{ n = 'users-apply';   a = { if (Test-Path "$base\users.txt") { Run-Script 'users-apply' 'Users.ps1' "-ListFile '$base\users.txt' -Apply -ResetPasswords" 15 $yesToAll } else { Log 'no README user list - Users.ps1 -Apply skipped' } } }
    @{ n = 'snap-users';    a = { Start-Sleep 300; Snap 'after-users' } }
    @{ n = 'solve';         a = { Run-Script 'solve' 'solve\solve.ps1' '' 20; Get-Content "$out\solve.console.txt" | Where-Object { $_ -match '^FAILED' } | ForEach-Object { Log "  $_" }; Start-Sleep 240; Snap 'after-solve' } }
    @{ n = 'audit-final';   a = { Run-Script 'audit-final' 'Audit.ps1' '-Quick' 25; Save-Audit 'audit-final'; Probe 'final' } }
    @{ n = 'updates';       a = { if (Open-UpdateNet) { Run-Script 'updates' 'Update.ps1' $(if (Test-Path "$base\solve") { '-Apply -SkipWindows' } else { '-Apply -Minutes 110' }) 175 "$yesToAll $updPrelude"; Show-Updates 'updates' }; Close-UpdateNet } }
    @{ n = 'snap-updates';  a = { Start-Sleep 240; Snap 'after-updates' } }
    @{ n = 'reboot-updates'; a = { Set-SignIn; Log 'rebooting (Windows finishes its updates)'; $script:rebooting = $true } }
    @{ n = 'desktop';       a = { Run-Script 'desktop' 'solve\desktop.ps1' '' 24; Get-Content "$out\desktop.console.txt" | Where-Object { $_ -match '^(FAILED|done)' } | ForEach-Object { Log "  $_" }; if (-not (Select-String 'gone already' "$out\desktop.console.txt" -Quiet)) { Start-Sleep 240 }; Snap 'after-desktop' } }
    @{ n = 'updates-check'; a = { if (Open-UpdateNet) { Run-Script 'updates-check' 'Update.ps1' '' 30 $updPrelude; Show-Updates 'updates-check' }; Close-UpdateNet; Log "Windows build now $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"; Save-Services 'after-updates'; Probe 'after-updates' } }
    @{ n = 'finish';        a = { Snap 'final'; & sc.exe delete CPTestRunner | Out-Null; Log "boot hook removed: $(-not (Get-Service CPTestRunner -ErrorAction SilentlyContinue))"; $script:finished = $true } }
)

# Control run: the same image, restarted without running any script, to tell our effects from the image's own
if (Test-Path "$base\control.txt") { $steps = @($steps | Where-Object { $_.n -in 'snap-boot', 'reboot', 'snap-reboot', 'finish' }) }

# updates.txt: "yes" adds the update steps, "only" runs nothing else (what are updates worth on their own?)
$updMode = if (Test-Path "$base\updates.txt") { (Get-Content "$base\updates.txt" -Raw).Trim() } else { 'no' }
$updSteps = 'updates', 'snap-updates', 'reboot-updates', 'updates-check'
if ($updMode -eq 'only') { $steps = @($steps | Where-Object { $_.n -in (@('snap-boot', 'finish') + $updSteps) }) }
elseif ($updMode -ne 'yes') { $steps = @($steps | Where-Object { $_.n -notin $updSteps }) }

if (-not (Test-Path "$base\solve\forensics.json")) { $steps = @($steps | Where-Object { $_.n -ne 'forensics' }) }
if (-not (Test-Path "$base\solve\before.ps1")) { $steps = @($steps | Where-Object { $_.n -ne 'before' }) }
# skip.txt: steps that only measure or look, one name per line. A later round of the same image leaves them out to save time.
if (Test-Path "$base\solve\skip.txt") { $skip = @(Get-Content "$base\solve\skip.txt" | ForEach-Object { $_.Trim() } | Where-Object { $_ }); $steps = @($steps | Where-Object { $_.n -notin $skip }) }
if (-not (Test-Path "$base\solve\solve.ps1")) { $steps = @($steps | Where-Object { $_.n -ne 'solve' }) }
if (-not (Test-Path "$base\solve\desktop.ps1")) { $steps = @($steps | Where-Object { $_.n -ne 'desktop' }) }

# Look only: collect what a player reads, change nothing, stop
$lookOnly = Test-Path "$base\evidence.txt"
if ($lookOnly) { $steps = @(@{ n = 'evidence'; a = { Run-Script 'evidence' 'evidence.ps1' '' 45 } }; @($steps | Where-Object { $_.n -eq 'finish' })[0]) }

# state: "<next step index> <attempts at that step>"
$idx = 0; $tries = 0
if (Test-Path $state) { $p = (Get-Content $state -Raw).Trim() -split '\s+'; $idx = [int]$p[0]; $tries = [int]$p[1] }
if ($idx -ge $steps.Count) { Log 'state says finished; removing hook'; & sc.exe delete CPTestRunner | Out-Null; Stop-Computer -Force; exit }
if ($tries -ge 2) { Log "step $($steps[$idx].n) was interrupted twice - skipping it"; $idx++; $tries = 0 }
if ($idx -gt 0 -and $tries -gt 0) { Log "resuming: step $($steps[$idx].n) was interrupted (crash or reboot), retrying" }

if (-not (Test-Path $signFlag)) { Mount-UserHive }      # a real sign-in loads it itself, and fails if it is loaded already
Restore-StaticIP
Wait-Ready
if (Test-Path $signFlag) { Wait-SignIn }
Save-ScmErrors ("boot{0:HHmm}" -f $os.LastBootUpTime)
$script:rebooting = $false; $script:finished = $false
while ($idx -lt $steps.Count) {
    $s = $steps[$idx]
    Set-Content -Path $state -Value "$idx $($tries + 1)"
    Log "--- step $($idx + 1)/$($steps.Count): $($s.n)"
    & $s.a
    $idx++; $tries = 0
    Set-Content -Path $state -Value "$idx 0"
    if ($script:rebooting) { Dismount-UserHive; & shutdown.exe /a 2>$null; Restart-Computer -Force; exit }   # /a: cancel a countdown a planted task started (Among the Reindeer)
}
Dismount-UserHive
Log 'ALL DONE - powering off'
Stop-Computer -Force
