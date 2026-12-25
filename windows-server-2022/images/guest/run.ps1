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

# SYSTEM has no Desktop folder, so the scripts would put their reports and backups in AppData. Make both folders,
# only for the SYSTEM account's own profile, so that everything lands in one place that collect.py reads.
$sysProfile = Join-Path $env:SystemRoot 'System32\config\systemprofile'
foreach ($d in 'Desktop', 'AppData\Local') { New-Item -ItemType Directory -Path (Join-Path $sysProfile $d) -Force | Out-Null }
$sysDesk = [Environment]::GetFolderPath('Desktop')
if (-not $sysDesk -or -not (Test-Path $sysDesk)) { $sysDesk = Join-Path $sysProfile 'AppData\Local' }   # same fallback the scripts use
Log "reports and backups go to $sysDesk"
$results = Join-Path $out 'exitcodes.txt'      # tag|exit code|allowed codes|ok, REFUSED or UNEXPECTED|script (images/check.py reads it)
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

# Compares an exit code with the codes that are normal for this step and writes the result down for the host
function Save-Result([string]$tag, [string]$code, [int[]]$allowed, [string]$script) {
    $refusal = @{ 'Audit.ps1' = 1; 'Harden.ps1' = 3; 'Users.ps1' = 1; 'Cleanup.ps1' = 1 }[$script]
    $verdict = if ($os.ProductType -eq 1 -and $refusal) { if ($code -eq "$refusal") { 'REFUSED' } else { 'UNEXPECTED' } }   # these scripts are for servers and stop on Windows 10/11
               elseif (@($allowed | ForEach-Object { "$_" }) -contains $code) { 'ok' } else { 'UNEXPECTED' }
    Add-Content -Path $results -Value "$tag|$code|$($allowed -join ',')|$verdict|$script" -Encoding ASCII
    if ($verdict -ne 'ok') { Log "  $verdict exit code $code from $tag (normal: $($allowed -join ', '))" }
}

function Run-Script([string]$tag, [string]$script, [string]$scriptArgs, [int]$minutes, [string]$prelude = '', [int[]]$allowed = @(0)) {
    $command = "$prelude & ([scriptblock]::Create([IO.File]::ReadAllText('$base\$script'))) $scriptArgs"
    $enc  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $t0 = Get-Date
    Log "running $script $scriptArgs (limit $minutes min)"
    # Same executable as this process: cptest-powershell.exe when the image hijacks powershell.exe with an IFEO debugger
    $p = Start-Process -FilePath ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) `
        -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc" `
        -RedirectStandardOutput "$out\$tag.console.txt" -RedirectStandardError "$out\$tag.err.txt" `
        -RedirectStandardInput $empty -NoNewWindow -PassThru
    $null = $p.Handle
    $timedOut = -not $p.WaitForExit($minutes * 60000)
    if ($timedOut) {
        Log "$tag TIMED OUT after $minutes min - killing"
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    $code = if ($timedOut) { 'timeout' } else { "$($p.ExitCode)" }
    Log ('{0} finished in {1:n1} min, exit code {2}' -f $tag, ((Get-Date) - $t0).TotalMinutes, $code)
    Save-Result $tag $code $allowed $script
    if ($code -ne '0') {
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
    Select-String -Path "$out\$tag.console.txt" -Pattern 'DONE:|README:|HELD BACK|STOPPED' -ErrorAction SilentlyContinue | Select-Object -Last 12 | ForEach-Object { Log "  $($_.Line.Trim())" }
}

function Save-Audit([string]$name) {
    $r = Get-ChildItem $sysDesk, "$sysProfile\AppData\Local", "$env:PUBLIC\Desktop", "$env:SystemRoot\System32" -Filter 'CP-Audit-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($r) { Move-Item $r.FullName "$out\$name.txt" -Force; Log "saved $name.txt" }
    else { Copy-Item "$out\$name.console.txt" "$out\$name.txt" -ErrorAction SilentlyContinue; Log "report file not found - using the console output as $name.txt" }
}

function Save-Services([string]$tag) {
    Get-Service | Sort-Object Name | Select-Object Name, Status, StartType, DisplayName |
        Format-Table -AutoSize | Out-String -Width 200 | Set-Content "$out\services-$tag.txt"
}

# A simple stand-in for a student: picks every [!] item in Cleanup's lists and nothing marked [?], and confirms.
$flaggedOnly = 'function global:Read-Host { param([string]$Prompt) $a = if ($Prompt -match "which\? Numbers") { "flagged" } elseif ($Prompt -match "\[y/N\]") { "y" } else { "" }; Write-Host "$Prompt -> $a"; $a };'
# Users.ps1 asks before each change; this says yes to everything it proposes from the README list, and deletes the users that are not on it
$yesToAll    = 'function global:Read-Host { param([string]$Prompt) $a = if ($Prompt -match "delete = remove") { "delete" } else { "y" }; Write-Host "$Prompt -> $a"; $a };'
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
# Numbers the README gives for the password and lockout policy, as Harden parameters ("at least 10" is not an exact number and is left out)
function Get-ReadmeNumbers([string]$text) {
    $a = ''
    foreach ($r in @('MinPasswordLength', 'minimum password length', 8, 14), @('MaxPasswordAge', 'maximum password age', 1, 999), @('MinPasswordAge', 'minimum password age', 0, 998), @('PasswordHistory', '(?:enforce )?password history', 1, 24),
                   @('LockoutThreshold', '(?:account )?lockout threshold', 1, 999), @('LockoutDuration', '(?:account )?lockout duration', 0, 99999), @('LockoutReset', 'reset (?:account )?lockout counter(?: after)?', 1, 99999)) {
        $m = [regex]::Match($text, "(?i)\b$($r[1])\s*(?:(?:must|should|needs to)\s+)?(?:be\s+)?(?:set\s+)?(?:to|is|=|:|of)?\s*(?:exactly\s+)?(\d{1,5})\b")
        if ($m.Success -and [int]$m.Groups[1].Value -ge $r[2] -and [int]$m.Groups[1].Value -le $r[3]) { $a += " -$($r[0]) $($m.Groups[1].Value)" }
    }
    return $a
}
# This is a throwaway copy of a practice image and the console is always reachable, so every question Harden would ask is answered yes.
$hardenArgs = '-ReviewedRequirements -ReviewedFirewallRisk -ReviewedPasswordAge -AllowDomainChanges' + (Get-ReadmeNumbers "$(Get-Content "$base\readme.txt" -Raw -ErrorAction SilentlyContinue)")

$steps = @(
    @{ n = 'snap-boot';     a = { Save-Services 'boot'; Snap 'boot'; Probe 'boot' } }
    @{ n = 'audit-before';  a = { Run-Script 'audit-before' 'Audit.ps1' '' 35; Save-Audit 'audit-before' } }
    @{ n = 'users-dryrun';  a = { if (Test-Path "$base\users.txt") { Run-Script 'users-dryrun' 'Users.ps1' "-ListFile '$base\users.txt'" 10 } else { Log 'no README user list - Users.ps1 dry run skipped' } } }
    @{ n = 'snap-audit';    a = { Start-Sleep 90; Snap 'after-audit' } }        # Audit is read-only; score must not move
    @{ n = 'harden';        a = { Run-Script 'harden' 'Harden.ps1' $hardenArgs 30 -allowed 0, 2; Save-Services 'after-harden' } }
    @{ n = 'snap-harden';   a = { Start-Sleep 300; Snap 'after-harden'; Probe 'after-harden' } }
    @{ n = 'reboot';        a = { Log 'rebooting (Harden asks for a reboot)'; $script:rebooting = $true } }
    @{ n = 'snap-reboot';   a = { Save-Services 'after-reboot'; Snap 'after-reboot'; Probe 'after-reboot' } }
    @{ n = 'audit-after';   a = { Run-Script 'audit-after' 'Audit.ps1' '-Quick' 25; Save-Audit 'audit-after' } }
    @{ n = 'cleanup';       a = { Run-Script 'cleanup' 'Cleanup.ps1' "-Apply -ScanMinutes 12 $(Get-KeepArg)" 50 $flaggedOnly } }
    @{ n = 'snap-cleanup';  a = { Start-Sleep 300; Save-Services 'after-cleanup'; Snap 'after-cleanup' } }
    # A second Harden, because a planted task that ran until Cleanup may have switched settings back
    @{ n = 'harden-again';  a = { Run-Script 'harden-again' 'Harden.ps1' "$hardenArgs -SkipFeatures" 30 -allowed 0, 2 } }
    @{ n = 'snap-harden2';  a = { Start-Sleep 300; Save-Services 'after-harden2'; Snap 'after-harden2'; Probe 'after-harden2' } }
    @{ n = 'users-apply';   a = { if (Test-Path "$base\users.txt") { Run-Script 'users-apply' 'Users.ps1' "-ListFile '$base\users.txt' -Apply -ResetPasswords -AllowDomainChanges" 15 $yesToAll -allowed 0, 2 } else { Log 'no README user list - Users.ps1 -Apply skipped' } } }
    @{ n = 'snap-users';    a = { Start-Sleep 300; Snap 'after-users' } }
    @{ n = 'audit-final';   a = { Run-Script 'audit-final' 'Audit.ps1' '-Quick' 25; Save-Audit 'audit-final'; Probe 'final' } }
    @{ n = 'updates';       a = { if (Open-UpdateNet) { Run-Script 'updates' 'Update.ps1' '-Apply -Minutes 110' 175 "$yesToAll $updPrelude"; Show-Updates 'updates' }; Close-UpdateNet } }
    @{ n = 'snap-updates';  a = { Start-Sleep 240; Snap 'after-updates' } }
    @{ n = 'reboot-updates'; a = { Log 'rebooting (Windows finishes its updates)'; $script:rebooting = $true } }
    @{ n = 'updates-check'; a = { if (Open-UpdateNet) { Run-Script 'updates-check' 'Update.ps1' '' 30 $updPrelude; Show-Updates 'updates-check' }; Close-UpdateNet; Log "Windows build now $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"; Save-Services 'after-updates'; Probe 'after-updates' } }
    @{ n = 'finish';        a = { Snap 'final'; & sc.exe delete CPTestRunner | Out-Null; Log "boot hook removed: $(-not (Get-Service CPTestRunner -ErrorAction SilentlyContinue))"; $script:finished = $true; Add-Content -Path $results -Value 'finished|0|0|ok|' -Encoding ASCII } }
)

# Control run: the same image, restarted without running any script, to tell our effects from the image's own
if (Test-Path "$base\control.txt") { $steps = @($steps | Where-Object { $_.n -in 'snap-boot', 'reboot', 'snap-reboot', 'finish' }) }

# updates.txt: "yes" adds the update steps, "only" runs nothing else (what are updates worth on their own?)
$updMode = if (Test-Path "$base\updates.txt") { (Get-Content "$base\updates.txt" -Raw).Trim() } else { 'no' }
$updSteps = 'updates', 'snap-updates', 'reboot-updates', 'updates-check'
if ($updMode -eq 'only') { $steps = @($steps | Where-Object { $_.n -in (@('snap-boot', 'finish') + $updSteps) }) }
elseif ($updMode -ne 'yes') { $steps = @($steps | Where-Object { $_.n -notin $updSteps }) }

# state: "<next step index> <attempts at that step>"
$idx = 0; $tries = 0
if (Test-Path $state) { $p = (Get-Content $state -Raw).Trim() -split '\s+'; $idx = [int]$p[0]; $tries = [int]$p[1] }
if ($idx -ge $steps.Count) { Log 'state says finished; removing hook'; & sc.exe delete CPTestRunner | Out-Null; Stop-Computer -Force; exit }
if ($tries -ge 2) { Log "step $($steps[$idx].n) was interrupted twice - skipping it"; Add-Content -Path $results -Value "$($steps[$idx].n)|interrupted||UNEXPECTED|" -Encoding ASCII; $idx++; $tries = 0 }
if ($idx -gt 0 -and $tries -gt 0) { Log "resuming: step $($steps[$idx].n) was interrupted (crash or reboot), retrying" }

Mount-UserHive
Restore-StaticIP
Wait-Ready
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
