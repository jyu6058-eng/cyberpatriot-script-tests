<#
.SYNOPSIS
  CyberPatriot WINDOWS UPDATE script: finds what is out of date.
  Made for Server 2022, also runs on Windows 11.
  Preview by default: it changes nothing without -Apply.

.DESCRIPTION
  apps      Firefox and Thunderbird: compares them with Mozilla's newest version
            and installs it over the old one. Settings, mail, bookmarks and
            policies.json stay. An ESR copy gets the newest ESR.
  others    names the other programs you should update by hand
  windows   Requests Windows Update directly, without editing WSUS policy.
            Reports hidden updates for manual review. Never a new Windows
            version (Server 2022 to 2025): that is an upgrade, and not undoable.

  With -Apply it asks before each app and once for the Windows updates.
  Every download from Mozilla must carry Mozilla's own valid signature, or it is not run.

.USAGE
  Elevated PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Update.ps1                    # preview, changes nothing
    .\Update.ps1 -Apply -SkipWindows   # only the apps: a few minutes
    .\Update.ps1 -Apply             # apps, then Windows updates: slow, often an hour or more
  -SkipApps     leave the apps alone
  -SkipWindows  leave the Windows updates alone
  -Minutes      Windows Update wait budget from script start (default 120).
                An installation in progress may continue after timeout.
  Exit 1 for failed checks, failed updates or timeout. Declines are not failures.

  READ THE README FIRST: some say which versions to keep, or not to install updates.
  Updates cannot be undone from here, so take a VM snapshot before -Apply.
  It needs the internet. Restart when it says so, then run it again: more can turn up.
  PRACTICE ONLY: written with AI. CyberPatriot 19 rule 3010.4.D does not allow
  AI-made scripts in any competition round.
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$SkipApps,
    [switch]$SkipWindows,
    [ValidateRange(0, 2147483647)][int]$Minutes = 120
)

$ErrorActionPreference = 'Continue'
# An unexpected error costs only the step it happened in. It is shown and counted (exit code 1), and the next step runs.
$script:started = $false
trap {
    if (-not $script:started) { Write-Host "STOPPED: $($_.Exception.Message) Nothing was changed." -ForegroundColor Red; exit 1 }
    Failed-Check "this step stopped early (line $($_.InvocationInfo.ScriptLineNumber)): $($_.Exception.Message)"
    continue
}
$ProgressPreference = 'SilentlyContinue'
if (-not [Environment]::Is64BitProcess) { Write-Host 'Use 64-bit Windows PowerShell.' -ForegroundColor Red; exit 1 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { [Net.ServicePointManager]::SecurityProtocol = 'Tls12' }

$clock = [Diagnostics.Stopwatch]::StartNew()
$script:done = 0; $script:failed = 0; $script:old = 0; $script:restart = $false
$script:unknown = 0; $script:hiddenCount = 0; $script:declined = 0
function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c }
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }
function Done-It([string]$t) { $script:done++; Say "    done: $t" 'Green' }
function Failed-It([string]$t) { $script:failed++; Say "    FAILED: $t" 'Red' }
function Failed-Check([string]$t) { $script:unknown++; Say "  [!] $t (check incomplete)" 'Yellow' }
function Yes([string]$q) { return ((Read-Host "  $q [y/N]") -match '^\s*y') }
$script:started = $true

# ---------------------------------------------------------------- apps
function ConvertTo-Ver([string]$v) { try { $p = @(($v -replace '[^\d.].*$', '') -split '\.' | Where-Object { $_ -ne '' }); while ($p.Count -lt 4) { $p += '0' }; return [version]($p[0..3] -join '.') } catch { return $null } }

# Every installed Firefox and Thunderbird: from the uninstall list, and from the usual folders in case the entry is gone
function Get-MozillaApp {
    $seen = @{}
    $entries = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match '^Mozilla (Firefox|Thunderbird)\b' -and $_.InstallLocation } | ForEach-Object { [pscustomobject]@{ Dir = ([string]$_.InstallLocation).Trim('"').TrimEnd('\'); Label = [string]$_.DisplayName } })
    $entries += @(Get-Item 'C:\Program Files*\Mozilla Firefox*', 'C:\Program Files*\Mozilla Thunderbird*' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Dir = $_.FullName; Label = '' } })
    foreach ($e in $entries) {
        if ($seen[$e.Dir.ToLower()]) { continue }
        $app = @('Firefox', 'Thunderbird' | Where-Object { Test-Path -LiteralPath (Join-Path $e.Dir "$_.exe") }) | Select-Object -First 1
        if (-not $app) { continue }
        $seen[$e.Dir.ToLower()] = $true
        $exe = Join-Path $e.Dir "$app.exe"
        $channel = [string](Get-Content -LiteralPath (Join-Path $e.Dir 'defaults\pref\channel-prefs.js') -Raw -ErrorAction SilentlyContinue)
        $lang = if ($e.Label -match '\((?:x64|x86|ARM64|AArch64) ([A-Za-z]{2,3}(?:-[A-Za-z]+)*)\)') { $Matches[1] } else { 'en-US' }
        $bits = 'win64'
        try { $fs = [IO.File]::Open($exe, 'Open', 'Read', 'ReadWrite'); try { $br = New-Object IO.BinaryReader $fs; $fs.Position = 60; $pe = $br.ReadInt32(); $fs.Position = $pe + 4; $m = $br.ReadUInt16() } finally { $fs.Close() }; $bits = switch ($m) { 0x14c { 'win32' } 0xAA64 { 'win64-aarch64' } default { 'win64' } } } catch { }
        [pscustomobject]@{ App = $app; Dir = $e.Dir; Exe = $exe; Version = Get-MozillaVersion $e.Dir $exe; Esr = ($channel -match '"esr"' -or $e.Label -match '\bESR\b'); Lang = $lang; Bits = $bits }
    }
}
function Get-MozillaVersion([string]$dir, [string]$exe) {
    $line = Get-Content -LiteralPath (Join-Path $dir 'application.ini') -ErrorAction SilentlyContinue | Where-Object { $_ -match '^Version=(\S+)' } | Select-Object -First 1
    if ($line -match '^Version=(\S+)') { return $Matches[1] }
    return [string](Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
}
function Get-Newest([string]$app, [bool]$esr) {
    $f = if ($app -eq 'Firefox') { 'firefox_versions.json' } else { 'thunderbird_versions.json' }
    $j = Invoke-RestMethod "https://product-details.mozilla.org/1.0/$f" -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    $n = if ($app -eq 'Firefox') { if ($esr) { $j.FIREFOX_ESR } else { $j.LATEST_FIREFOX_VERSION } } else { if ($esr) { $j.THUNDERBIRD_ESR } else { $j.LATEST_THUNDERBIRD_VERSION } }
    if ("$n" -notmatch '^\d+(\.\d+)+(esr)?$') { throw "Mozilla's version list has no usable answer ('$n')" }
    return "$n"
}
# Who uses this copy: 'open' (a person), 'hidden' (Windows does not show the folder), 'task' (only Mozilla's own background task) or ''
function Get-MozillaUse($a) {
    try { $running = @(Get-CimInstance Win32_Process -Filter "Name='$($a.App).exe'" -ErrorAction Stop) }
    catch { if (@(Get-Process $a.App -ErrorAction SilentlyContinue).Count) { return 'hidden' }; return '' }
    $use = @(foreach ($q in $running) {
        # GetFullPath also turns a short path like C:\PROGRA~1 into the long one
        try { $same = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($q.ExecutablePath)) -eq [IO.Path]::GetFullPath($a.Dir).TrimEnd('\') } catch { 'hidden'; continue }
        if (-not $same) { continue }
        # Setup and the scheduled task "Firefox Default Browser Agent" start: "...\firefox.exe" --backgroundtask defaultagent do-task ...
        if ($q.CommandLine -match '^\s*("[^"]*"|\S+)\s+--backgroundtask\s+\S') { 'task' } else { 'open' }
    })
    foreach ($u in 'open', 'hidden', 'task') { if ($use -contains $u) { return $u } }
    return ''
}
# Answers '' when this copy is free, or the reason why not. It waits up to a minute for a background task, and never closes anything.
function Wait-Mozilla($a) {
    $end = (Get-Date).AddSeconds(60); $last = ''
    while ($use = Get-MozillaUse $a) {
        # Look twice: a program that is just closing has no path or command line any more
        if ($use -ne 'task' -and $last -and $last -ne 'task') {
            if ($use -eq 'open') { return "$($a.App) is open in $($a.Dir). Close it and run Update.ps1 again" }
            return "$($a.App) is open, but Windows does not show from which folder, so $($a.Dir) was left alone. Close it and run Update.ps1 again"
        }
        if ((Get-Date) -ge $end) { return "$($a.App) is still busy with its own background task in $($a.Dir). Run Update.ps1 again in a few minutes" }
        if ($use -eq 'task' -and $last -ne 'task') { Say "    waiting up to a minute for $($a.App)'s own background task to end" 'DarkGray' }
        $last = $use; Start-Sleep 2
    }
    return ''
}
function Update-MozillaApp($a, [string]$new) {
    $name = $a.App
    if ($why = Wait-Mozilla $a) { Failed-It $why; return }
    $tmp = Join-Path $env:SystemRoot "Temp\CP-Update-$([guid]::NewGuid().ToString('N'))"
    try {
        New-Item -ItemType Directory -Path $tmp -Force -ErrorAction Stop | Out-Null
        $file = Join-Path $tmp "$name-$new.exe"
        $url = "https://download-installer.cdn.mozilla.net/pub/$($name.ToLower())/releases/$new/$($a.Bits)/$($a.Lang)/$name%20Setup%20$new.exe"
        Say "    downloading $url" 'DarkGray'
        Invoke-WebRequest $url -OutFile $file -UseBasicParsing -TimeoutSec 900 -ErrorAction Stop
        $sig = Get-AuthenticodeSignature -LiteralPath $file
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|, )O=(Mozilla Corporation|MZLA Technologies Corporation)(,|$)') { throw "the download is not signed by Mozilla ($($sig.Status)), so it was not run" }
        if ($why = Wait-Mozilla $a) { throw $why }      # it may have been opened during the download
        # Without RemoveDistributionDir=false the installer deletes policies.json
        $p = Start-Process -FilePath $file -ArgumentList "/S /InstallDirectoryPath=`"$($a.Dir)`" /RemoveDistributionDir=false" -PassThru -ErrorAction Stop; $null = $p.Handle
        if (-not $p.WaitForExit(600000)) { throw 'installer timed out after 10 minutes and may still be running. Check its status before retrying' }
        $want = ConvertTo-Ver $new; $now = ''
        foreach ($i in 1..24) { $now = Get-MozillaVersion $a.Dir $a.Exe; if ((ConvertTo-Ver $now) -ge $want) { break }; Start-Sleep 5 }
        if ((ConvertTo-Ver $now) -ge $want) { Done-It "$name $($a.Version) -> $now   ($($a.Dir))" } else { throw "it still says version $now (installer exit code $($p.ExitCode))" }
    } catch { Failed-It "$name in $($a.Dir): $($_.Exception.Message)" }
    finally {
        # Windows sometimes still holds the installer for a few seconds after it ends
        foreach ($i in 1..15) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue; if (-not (Test-Path -LiteralPath $tmp)) { break }; Start-Sleep 2 }
        if (Test-Path -LiteralPath $tmp) { Say "    the download could not be deleted, you can delete it later: $tmp" 'DarkGray' }
    }
}

if (-not $SkipApps) {
    Step 'APPS: Firefox and Thunderbird'
    $apps = @(Get-MozillaApp); if (-not $apps.Count) { Say '    neither is installed' 'Green' }
    foreach ($a in $apps) {
        try {
            if ($a.Version -notmatch '^\d+(\.\d+)+(esr)?$') { Failed-Check "unrecognized $($a.App) version in $($a.Dir). Review manually"; continue }
            $new = ''; try { $new = Get-Newest $a.App $a.Esr } catch { Failed-Check "could not ask Mozilla for the newest $($a.App): $($_.Exception.Message)"; continue }
            $label = "$($a.App)$(if ($a.Esr) { ' ESR' }) $($a.Version)"
            if ((ConvertTo-Ver $a.Version) -ge (ConvertTo-Ver $new)) { Say "    $label is up to date   ($($a.Dir))" 'Green'; continue }
            $script:old++; Say "  [!] $label is old, the newest is $new   ($($a.Dir))" 'Yellow'
            if ($Apply) { if (Yes "Update $($a.App) to ${new}?") { Update-MozillaApp $a $new } else { $script:declined++ } }
        } catch { Failed-Check "$($a.App) in $($a.Dir): $($_.Exception.Message)" }
    }

    Step 'OTHER PROGRAMS: update these by hand (Help > About, or the maker''s own site)'
    $handRx = '(?i)^(Google Chrome|Brave|Opera|Notepad\+\+|7-Zip|WinRAR|VLC|PuTTY|WinSCP|FileZilla|Wireshark|Nmap|Git\b|TortoiseGit|Python 3|Node\.js|Java|OpenJDK|Eclipse|LibreOffice|Apache|XAMPP|MySQL|MariaDB|PostgreSQL|PHP|hMailServer|OpenSSL|OpenVPN|TeamViewer|AnyDesk|RealVNC|TightVNC|UltraVNC|KeePass|Adobe|Foxit|GIMP|Audacity|Paint\.NET|Microsoft SQL Server Management Studio|Microsoft Visual Studio Code|Brackets|Atom|Sublime Text|Discord|Slack|Zoom|Spotify|Vivaldi)'
    # HKEY_USERS too: Opera GX and others install for one user only (System Hardening 9)
    $hand = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match $handRx -and $_.SystemComponent -ne 1 } | ForEach-Object { "$($_.DisplayName)  $($_.DisplayVersion)".Trim() } | Sort-Object -Unique)
    if ($hand.Count) { $hand | ForEach-Object { Say "  [?] $_" 'Yellow' } } else { Say '    none that I know' 'Green' }
}

# ---------------------------------------------------------------- windows
# Microsoft also offers whole new Windows versions here (Server 2025 on a Server 2022, a newer Windows 11). Those are never installed.
function Test-Upgrade($u) {
    foreach ($c in $u.Categories) { if ("$($c.CategoryID)" -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5') { return $true } }     # Microsoft's category "Upgrades"
    # Edition, architecture and build numbers can follow the version.
    $title = [string]$u.Title
    if ($title -match '^\s*(feature update|upgrade) to ') { return $true }
    if ($title -match '\b(cumulative|security|servicing stack|dynamic) update\b') { return $false }
    return ($title -match '^\s*(Microsoft )?Windows (10|11|Server,? (version )?(\d{4}|\d{2}H[12]|vNext))\b')
}

# WUA's Begin* methods require an automation callback. Poll the job instead of
# running PowerShell on a COM callback thread (which has no PowerShell runspace).
function New-WuaCallback {
    if (-not ('CpUpdate.Callback' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;
namespace CpUpdate {
    [ComVisible(true), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    public interface ICallback { [DispId(0)] void Invoke(object job, object args); }
    [ComVisible(true), ClassInterface(ClassInterfaceType.None), ComDefaultInterface(typeof(ICallback))]
    public sealed class Callback : ICallback { public void Invoke(object job, object args) {} }
}
'@
    }
    return [CpUpdate.Callback]::new()
}

function Invoke-WuaOperation($client, [string]$stage, [string]$criteria) {
    if ($clock.Elapsed.TotalMinutes -ge $Minutes) { throw [TimeoutException]::new("time limit reached before $stage") }
    $job = switch ($stage) {
        'search'   { $client.BeginSearch($criteria, $callback, $null) }
        'download' { $client.BeginDownload($callback, $callback, $null) }
        'install'  { $client.BeginInstall($callback, $callback, $null) }
    }
    if ($null -eq $job) { throw "Windows Update did not start the $stage" }
    while (-not $job.IsCompleted) {
        if ($clock.Elapsed.TotalMinutes -ge $Minutes) {
            # Never kill an installer. RequestAbort is asynchronous as well.
            if ($stage -ne 'install') { try { $job.RequestAbort() } catch { } }
            throw [TimeoutException]::new("$stage timed out after the $Minutes minute budget. It may still be running. Check Windows Update before retrying")
        }
        Start-Sleep -Milliseconds 500
    }
    switch ($stage) {
        'search'   { $client.EndSearch($job) }
        'download' { $client.EndDownload($job) }
        'install'  { $client.EndInstall($job) }
    }
}

function Assert-WuaResult($result, [string]$stage) {
    # OperationResultCode 2 is success. Code 3 is partial even if the other
    # result is successful, or the payload was already in the download cache.
    if ($stage -eq 'search') {
        if ($result.ResultCode -ne 2 -or $result.Warnings.Count -or $null -eq $result.Updates) {
            $detail = if ($result.ResultCode -eq 3) { 'succeeded with errors' } else { 'incomplete' }
            throw "search $detail (result $($result.ResultCode), warnings $($result.Warnings.Count))"
        }
        return
    }
    if ($null -eq $result) { throw "$stage returned no result" }
    if ($stage -eq 'install' -and $result.RebootRequired) { $script:restart = $true }
    try { $item = $result.GetUpdateResult(0) } catch { $item = $null }
    if ($stage -eq 'install' -and $item.RebootRequired) { $script:restart = $true }
    if (0x00240005 -in $result.HResult, $item.HResult) { $script:restart = $true }
    # WU_S_UPDATE_ERROR reports errors even though the HRESULT sign bit is clear.
    $partial = (3 -in $result.ResultCode, $item.ResultCode) -or (0x00240003 -in $result.HResult, $item.HResult)
    if ($null -eq $item) {
        $detail = if ($partial) { 'succeeded with errors (partial)' } else { 'incomplete' }
        throw ('{0} {1} (overall {2}, 0x{3:X8}, missing per-update result)' -f $stage, $detail, $result.ResultCode, $result.HResult)
    }
    foreach ($r in $result, $item) {
        if ($partial -or $r.ResultCode -ne 2 -or $null -eq $r.HResult -or ([long]$r.HResult -band 2147483648)) {
            $reason = if ($partial) { 'succeeded with errors (partial)' } else { 'failed or incomplete' }
            throw ('{0} {1} (overall {2}, 0x{3:X8}; update {4}, 0x{5:X8})' -f $stage, $reason, $result.ResultCode, $result.HResult, $item.ResultCode, $item.HResult)
        }
    }
}

function Invoke-WindowsUpdates {
    $ErrorActionPreference = 'Stop'
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    try {
        if ($clock.Elapsed.TotalMinutes -ge $Minutes) { throw 'time limit reached before Windows Update checks' }
        $pol = $au = $null
        try { $pol = Get-ItemProperty -LiteralPath $wu } catch [System.Management.Automation.ItemNotFoundException] { }
        try { $au = Get-ItemProperty -LiteralPath "$wu\AU" } catch [System.Management.Automation.ItemNotFoundException] { }
        if ($pol.WUServer -or $au.UseWUServer -eq 1) {
            # Never echo credentials, query strings or paths from a policy URL.
            $uri = $null
            $server = if ([uri]::TryCreate([string]$pol.WUServer, 'Absolute', [ref]$uri) -and $uri.Scheme -in 'http','https') { $uri.Host } else { 'missing or invalid address' }
            Say "  [?] WSUS ($server). Review WUServer in $wu and UseWUServer in $wu\AU against the README. This script requests Microsoft directly and leaves policy unchanged." 'Yellow'
        }
        # Name everything that blocks the search, not only the first reason
        $blocked = $false
        foreach ($n in 'DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations') {
            if ($pol.$n -eq 1) { Failed-Check "the policy $n blocks Windows Update. Check the README and update policy"; $blocked = $true }
        }
        $services = @('wuauserv', 'BITS', 'UsoSvc' | ForEach-Object { [pscustomobject]@{ Name = $_; Service = Get-Service $_ -ErrorAction SilentlyContinue } })
        foreach ($s in $services) {
            if (-not $s.Service) { Failed-Check "the service $($s.Name) is missing or inaccessible"; $blocked = $true }
            elseif ("$($s.Service.StartType)" -eq 'Disabled' -and ($blocked -or -not $Apply)) { Failed-Check "the service $($s.Name) is Disabled. -Apply sets it to Manual"; $blocked = $true }
        }
        if ($blocked) { return }
        foreach ($s in $services | Where-Object { "$($_.Service.StartType)" -eq 'Disabled' }) {
            Set-Service $s.Name -StartupType Manual -ErrorAction Stop
            Say "    $($s.Name) was Disabled, now Manual"
        }
        if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { $script:restart = $true; Say '  [?] Windows is waiting for a restart. Restart first: until then it may refuse updates.' 'Yellow' }
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'CP-Update'
        $finder = $session.CreateUpdateSearcher()
        $finder.ServerSelection = 2      # ssWindowsUpdate, no fallback to a policy URL
        if ($finder.ServerSelection -ne 2) { throw 'could not select Windows Update directly' }
        $callback = New-WuaCallback
        Say '    asking Microsoft (this can take 10 minutes on an old image)...' 'DarkGray'
        $filter = "IsInstalled=0 and Type='Software' and BrowseOnly=0"
        $found = Invoke-WuaOperation $finder search "($filter and IsHidden=0) or ($filter and IsHidden=1)"
        Assert-WuaResult $found search
        $list = @(foreach ($u in $found.Updates) {
            if (Test-Upgrade $u) { Say "  [?] left out: $($u.Title)   (a new Windows version, not an update)" 'Yellow'; continue }
            if ($null -eq $u.IsHidden) { throw 'could not determine whether an update is hidden' }
            if ($u.IsHidden) {
                $script:hiddenCount++
                Say "  [?] hidden, review manually: $($u.Title)" 'Yellow'
                continue
            }
            [pscustomobject]@{ Update = $u; Title = [string]$u.Title; MB = [math]::Round([double]$u.MaxDownloadSize / 1MB) }
        })
        if (-not $list.Count) {
            if (-not $script:hiddenCount) { Say '    Windows is up to date (non-optional software updates)' 'Green' }
            return
        }
        $list = @($list | Sort-Object MB)
        $script:old += $list.Count
        foreach ($x in $list) { Say "  [!] $($x.Title)   ($(if ($x.MB -gt 2000) { 'big, usually about 1 GB' } else { "up to $($x.MB) MB" }))" 'Yellow' }
        if (-not $Apply) { return }
        if (-not (Yes "Install these $($list.Count) Windows updates now?")) { $script:declined += $list.Count; return }
        $n = 0
        foreach ($x in $list) {
            if ($clock.Elapsed.TotalMinutes -ge $Minutes) { Failed-It "time limit reached. $($list.Count - $n) Windows updates not started"; break }
            $n++; $t0 = Get-Date
            Say "    $n of $($list.Count), started $(Get-Date -Format HH:mm): $($x.Title)" 'DarkGray'
            try {
                if (-not $x.Update.EulaAccepted) { $x.Update.AcceptEula() }
                $one = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$one.Add($x.Update)
                $dl = $session.CreateUpdateDownloader(); $dl.Updates = $one
                Assert-WuaResult (Invoke-WuaOperation $dl download) download
                if (-not $x.Update.IsDownloaded) { throw 'download reported success but files are not ready' }
                $installer = $session.CreateUpdateInstaller(); $installer.Updates = $one
                $installer.AllowSourcePrompts = $false
                Assert-WuaResult (Invoke-WuaOperation $installer install) install
                Done-It "$($x.Title)   ($([math]::Round(((Get-Date) - $t0).TotalMinutes, 1)) min)"
            } catch [TimeoutException] {
                Failed-It "$($x.Title): $($_.Exception.Message). $($list.Count - $n) more not started"
                break
            } catch { Failed-It "$($x.Title): $($_.Exception.Message)" }
        }
    } catch { Failed-Check "Windows Update: $($_.Exception.Message)" }
}

function Show-UpdateSummary {
    $notes = @()
    if ($SkipApps) { $notes += 'app checks skipped' }
    if ($SkipWindows) { $notes += 'Windows checks skipped' }
    if ($script:unknown) { $notes += "could not check $($script:unknown) (status unknown)" }
    if ($script:hiddenCount) { $notes += "$($script:hiddenCount) hidden for manual review" }
    if ($script:declined) { $notes += "$($script:declined) declined" }
    $suffix = if ($notes.Count) { ' ' + ($notes -join '. ') + '.' } else { '' }
    $color = if ($script:unknown -or $script:failed) { 'Yellow' } else { 'Cyan' }
    if (-not $Apply) {
        Say "PREVIEW ONLY: $($script:old) available to update. Nothing was changed.$suffix" $color
    } elseif ($script:unknown) {
        Say "INCOMPLETE: $($script:done) updated, $($script:failed) update failures.$suffix" $color
    } else {
        Say "DONE: $($script:done) updated, $($script:failed) failed, in $([math]::Round($clock.Elapsed.TotalMinutes)) min.$suffix" $color
    }
    if ($script:restart) { Say 'RESTART NEEDED: Windows finishes the updates while it restarts. Then run Update.ps1 again.' 'Yellow' }
    if ($script:failed -or $script:unknown) { return 1 }
    return 0
}

if (-not $SkipWindows) {
    Step 'WINDOWS UPDATES, straight from Microsoft'
    Invoke-WindowsUpdates
}
Say ''
exit (Show-UpdateSummary)
