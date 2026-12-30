<#
.SYNOPSIS
  CyberPatriot WINDOWS UPDATE script: finds what is out of date.
  Made for Server 2022, also runs on Windows 11.
  Preview by default: it changes nothing without -Apply.

.DESCRIPTION
  apps      Firefox and Thunderbird: compares them with Mozilla's newest version
            and installs it over the old one. Settings, mail, bookmarks and
            policies.json stay. An ESR copy gets the newest ESR. A copy that
            is open is left alone. Nothing is closed for you.
  others    names the other programs you should update by hand
  windows   Windows updates straight from Microsoft, even when a planted policy
            points to another update server. Smallest first. Never a new Windows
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
  -Minutes      start no new Windows update after this long (default 120)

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
    [int]$Minutes = 120
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { [Net.ServicePointManager]::SecurityProtocol = 'Tls12' }

$start = Get-Date; $script:done = 0; $script:failed = 0; $script:old = 0; $script:restart = $false
function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c }
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }
function Done-It([string]$t) { $script:done++; Say "    done: $t" 'Green' }
function Failed-It([string]$t) { $script:failed++; Say "    FAILED: $t" 'Red' }
function Yes([string]$q) { return ((Read-Host "  $q [y/N]") -match '^\s*y') }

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
        if (-not $p.WaitForExit(600000)) { throw 'the installer did not finish in 10 minutes' }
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
        $new = ''; try { $new = Get-Newest $a.App $a.Esr } catch { Failed-It "could not ask Mozilla for the newest $($a.App): $($_.Exception.Message)"; continue }
        $label = "$($a.App)$(if ($a.Esr) { ' ESR' }) $($a.Version)"
        if ((ConvertTo-Ver $a.Version) -ge (ConvertTo-Ver $new)) { Say "    $label is up to date   ($($a.Dir))" 'Green'; continue }
        $script:old++; Say "  [!] $label is old, the newest is $new   ($($a.Dir))" 'Yellow'
        if ($Apply -and (Yes "Update $($a.App) to ${new}?")) { Update-MozillaApp $a $new }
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
    return ([string]$u.Title -match '(?i)^(feature update|upgrade) to |^(Microsoft )?Windows (10|11|Server,? (version )?\w+)(,? version \w+)?\s*(\(KB\d+\))?\s*$')
}
function Test-Restart { try { return [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch { return $false } }
# Installs one update. While another installation runs, Windows refuses with 0x80240016 or 0x80240009. Its own automatic updates
# do that, for example right after Defender got a new version. So wait for them, except when only a restart helps.
$script:patience = 600      # seconds that all this waiting may take together
function Install-One($session, $updates) {
    $waited = $false
    while ($true) {
        $r = $null; $why = $null
        try {
            $in = $session.CreateUpdateInstaller(); $in.Updates = $updates; try { $in.AllowSourcePrompts = $false } catch { }
            $r = $in.Install(); if ($r.RebootRequired) { $script:restart = $true }
            if ($r.ResultCode -in 2, 3) { return '' }
            $code = '{0:X8}' -f $r.GetUpdateResult(0).HResult; $why = "the install failed (result $($r.ResultCode), error 0x$code)"
        } catch { $code = '{0:X8}' -f $_.Exception.GetBaseException().HResult; $why = $_.Exception.Message }
        if ($waited -and $code -eq '80240017') { return ', no longer needed: Windows installed it or a newer one itself' }
        if ($code -notin '80240016', '80240009') { throw $why }
        if (Test-Restart) { $script:restart = $true; throw "Windows wants a restart before it installs more (error 0x$code). Restart and run Update.ps1 again" }
        if ($script:patience -le 0) { throw "another installation is still running, probably Windows' own updates (error 0x$code). Wait until Settings, Windows Update shows nothing in progress and run Update.ps1 again" }
        if (-not $waited) { Say "    another installation is running, waiting up to $([math]::Ceiling($script:patience / 60)) minutes for it..." 'DarkGray' }
        $waited = $true; $script:patience -= 15; Start-Sleep -Seconds 15
    }
}
if (-not $SkipWindows) {
    Step 'WINDOWS UPDATES, straight from Microsoft'
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $pol = Get-ItemProperty $wu -ErrorAction SilentlyContinue; $blocked = ''
    foreach ($n in 'DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations') { if ($pol.$n -eq 1) { $blocked = "the policy $n blocks Windows Update. Run Harden.ps1 first, it removes that policy" } }
    if ($pol.WUServer) { Say "  [?] a policy points updates to $($pol.WUServer). Unless the README names it, delete WUServer and UseWUServer in $wu" 'Yellow' }
    foreach ($n in 'wuauserv', 'BITS', 'UsoSvc') {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if (-not $s) { $blocked = "the service $n is missing" }
        elseif ("$($s.StartType)" -eq 'Disabled') {
            if ($Apply) { try { Set-Service $n -StartupType Manual -ErrorAction Stop; Say "    $n was Disabled, now Manual" } catch { $blocked = "$n is Disabled and cannot be changed: $($_.Exception.Message)" } } else { $blocked = "the service $n is Disabled. -Apply or Harden.ps1 sets it to Manual" }
        }
    }
    if ($blocked) { Say "  [!] $blocked" 'Yellow'; if ($Apply) { $script:failed++ } }
    else {
        try {
            if (Test-Restart) { $script:restart = $true; Say '  [?] Windows is waiting for a restart. Restart first: until then it may refuse updates.' 'Yellow' }
            $session = New-Object -ComObject Microsoft.Update.Session; $session.ClientApplicationID = 'CP-Update'
            $finder = $session.CreateUpdateSearcher(); $finder.ServerSelection = 2      # 2 = Microsoft, whatever a policy says
            Say '    asking Microsoft (this can take 10 minutes on an old image)...' 'DarkGray'
            $found = $finder.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0")
            $list = @(foreach ($u in $found.Updates) { [pscustomobject]@{ Update = $u; Title = [string]$u.Title; MB = [math]::Round([double]$u.MaxDownloadSize / 1MB) } }) | Sort-Object MB
            foreach ($x in @($list | Where-Object { Test-Upgrade $_.Update })) { Say "  [?] left out: $($x.Title)   (a new Windows version, not an update)" 'Yellow' }
            $list = @($list | Where-Object { -not (Test-Upgrade $_.Update) })
            if (-not $list.Count) { Say '    Windows is up to date' 'Green' }
            else {
                $script:old += $list.Count
                # For the monthly update Windows reports 26 GB, but about 1 GB is downloaded (System Hardening 9)
                foreach ($x in $list) { Say "  [!] $($x.Title)   ($(if ($x.MB -gt 2000) { 'big, usually about 1 GB' } else { "up to $($x.MB) MB" }))" 'Yellow' }
                if ($Apply -and (Yes "Install these $($list.Count) Windows updates now?")) {
                    $n = 0
                    foreach ($x in $list) {
                        $n++; $t0 = Get-Date
                        if (((Get-Date) - $start).TotalMinutes -ge $Minutes) { Say "    stopped after $Minutes minutes: $($list.Count - $n + 1) not started. Restart and run Update.ps1 again" 'Yellow'; break }
                        Say "    $n of $($list.Count), started $(Get-Date -Format HH:mm): $($x.Title)" 'DarkGray'
                        try {
                            if (-not $x.Update.EulaAccepted) { $x.Update.AcceptEula() }
                            $one = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$one.Add($x.Update)
                            $dl = $session.CreateUpdateDownloader(); $dl.Updates = $one; $r = $dl.Download()
                            if (-not $x.Update.IsDownloaded) { throw ('the download failed (result {0}, error 0x{1:X8})' -f $r.ResultCode, $r.HResult) }
                            $note = Install-One $session $one
                            Done-It "$($x.Title)   ($([math]::Round(((Get-Date) - $t0).TotalMinutes, 1)) min$note)"
                        } catch { Failed-It "$($x.Title): $($_.Exception.Message)" }
                    }
                }
            }
        } catch {
            $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m = $_.Exception.InnerException.Message }
            Failed-It "Windows Update did not answer: $m  Check the internet connection, then Settings > Windows Update"
        }
    }
}

Say ''
if (-not $Apply) { Say "PREVIEW ONLY: $($script:old) thing$(if ($script:old -ne 1) { 's' }) out of date, nothing was changed. Take a snapshot, then run: .\Update.ps1 -Apply" 'Cyan' }
else { Say "DONE: $($script:done) updated, $($script:failed) failed, in $([math]::Round(((Get-Date) - $start).TotalMinutes)) min." 'Cyan' }
if ($script:restart) { Say 'RESTART NEEDED: Windows finishes the updates while it restarts. Then run Update.ps1 again.' 'Yellow' }
