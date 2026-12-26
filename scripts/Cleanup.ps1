<#
.SYNOPSIS
  CyberPatriot WINDOWS SERVER 2022 CLEANUP script: the README-driven part that
  Harden.ps1 leaves alone. Preview by default: it changes nothing without -Apply.

.DESCRIPTION
  Goes through eleven areas and shows ONE numbered list for each:
    software   installed programs and Store apps
    files      hacking tools, media, archives, password lists, copied databases
    startup    Run keys, Startup folders, PowerShell profiles, Winlogon Shell / Userinit, WMI triggers
    tasks      scheduled tasks
    services   services that only the README can justify, and suspicious ones
    shares     shared folders, and shares that everyone can write to
    hosts      names the hosts file blocks or sends somewhere else
    firewall   rules somebody added that let other computers in
    web        IIS web sites: folders everyone can write to, HTTPS
    ssh        OpenSSH keys and unsafe settings
    ftp        IIS FTP sites: anonymous login, write access, SSL, logging

  [!] = probably unwanted.   [?] = check it against the README.
  With -Apply you type the numbers to act on (1,3-5), or "flagged" for every [!],
  or just press Enter for none, and confirm once with y.

  It never offers a scoring engine, the README, forensics questions, or the
  services Windows or a domain controller needs.

  Backups are under %LOCALAPPDATA%\CP-Cleanup-<time>. Keep them private.
  Inspect UNDO.txt before using individual commands, newest first.
  Selected files move to the backup folder. No running program is killed to
  force a file move. A restore refuses to overwrite a replacement file.
  Uninstalled software cannot be undone. A file that cannot be moved (Defender
  blocks it, or it is in use) is reported as FAILED and left where it is: it is
  never deleted. Let Defender deal with it, or review it by hand.

.USAGE
  Elevated 64-bit PowerShell:
    .\Cleanup.ps1                          # preview, changes nothing
    .\Cleanup.ps1 -Apply                   # confirm each selection
    .\Cleanup.ps1 -Apply -Keep iis,ftp,wireshark,'C:\Shares\Training'
    .\Cleanup.ps1 -Apply -Only tasks,startup
  -Keep         what the README says must stay. A word protects services (rdp, iis, ftp, ssh,
                sql, print, dhcp, dns, snmp, winrm ...), programs, tasks and shares whose name
                contains it. A path or file name (with \ or .) also protects files.
                "netcat" or "nc" protects the netcat names looked for in System32 and SysWOW64.
                "anonymous" keeps anonymous FTP login on: some READMEs require it.
  -Only         run only these areas. Leave it out to run them all: an empty -Only is an error
  -ScanMinutes  stop the file search after this long (default 6)
  -Force        run on Windows 10/11 anyway

  Answer the Forensics Questions and take a VM snapshot FIRST.
  PRACTICE ONLY: written with AI. CyberPatriot 19 rule 3010.4.D does not allow
  AI-made scripts in any competition round.
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [string[]]$Keep = @(),
    [string[]]$Only = @(),
    [int]$ScanMinutes = 6,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }
# Windows shows a 32-bit program SysWOW64 when it asks for System32, so the lists would be wrong
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host 'This is a 32-bit PowerShell on 64-bit Windows. Nothing was changed. Open the 64-bit "Windows PowerShell" (not the one marked x86) as administrator and run this again.' -ForegroundColor Red
    exit 1
}
$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ($osInfo.ProductType -notin 1,2,3) { throw 'Could not determine Windows role. Nothing changed.' }
$isDC   = ([int]$osInfo.ProductType -eq 2)
if ([int]$osInfo.ProductType -eq 1 -and -not $Force) {
    Write-Host "This Cleanup.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation. Add -Force to run it anyway." -ForegroundColor Red
    exit 1
}

$areas = 'software', 'files', 'startup', 'tasks', 'services', 'shares', 'hosts', 'firewall', 'web', 'ssh', 'ftp'
$Keep  = @($Keep -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$Only  = @($Only -split '[,;\s]+' | Where-Object { $_ })
# What is wrong with -Only, or ''. Typed but empty (-Only '' or -Only ',') must never mean "run everything".
function Get-OnlyError([bool]$given, [string[]]$list) {
    $list = @($list | Where-Object { $_ })
    if ($given -and $list.Count -eq 0) { return "-Only is empty, so nothing was run. Leave -Only out to run every area, or use: $($areas -join ', ')" }
    $wrong = @($list | Where-Object { $_ -notin $areas })
    if ($wrong.Count) { return "Unknown -Only area: $($wrong -join ', '). Use: $($areas -join ', ')" }
    return ''
}
$onlyError = Get-OnlyError ($PSBoundParameters.ContainsKey('Only')) $Only
if ($onlyError) { Write-Host $onlyError -ForegroundColor Red; exit 1 }
function Want([string]$area) { return ($Only.Count -eq 0 -or $Only -contains $area) }

$stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = $null
$undoFile = $null
$script:logFile = $null
$script:done = 0; $script:failed = 0; $script:found = 0; $script:ranThings = $false

# The CyberPatriot scoring client and community engines look like malware to a scanner. Never touch them. Some practice images have
# their own engine: System Hardening 9 runs C:\Scoring\nssm.exe as the service "Scoring Engine".
$engineRx = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|[A-Z]:\\(Program Files( \(x86\))?\\)?Scor(e|ing)([ _-]?(engine|client|server|report))?\\|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'
$engineSvcRx = '(?i)^(CCS ?Client|CSSClient|aeacus|phocus|magistrate|cyberpatriot.*|scoring[ _-]?(engine|client|service|server)?)$'
# Never offered: the README, forensics questions, scoring files, and what these scripts wrote
$neverRx = [regex]'(?i)\\CP-(Audit|Backup|Cleanup|new-passwords|account-recovery)|^C:\\cp(\.zip$|\\)|\\[^\\]*(readme|forensic|scoring ?report)[^\\]*$'
$shellRx  = '(?i)(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|nc|nc64|ncat)(\.exe)?$'
$badDirRx = '(?i)\\(Temp|PerfLogs)\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.(exe|com|scr)|\\AppData\\(Local|LocalLow|Roaming)\\[^\\]+\.(exe|com|scr)'
$scriptRx = '(?i)\.(bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|scr)("|\s|$)'

# ---------------------------------------------------------------- helpers
function Say([string]$t, [string]$c = 'Gray') {
    Write-Host $t -ForegroundColor $c
    if ($script:logFile) { Add-Content -LiteralPath $script:logFile -Value $t -Encoding UTF8 }
}
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }

# Does -Keep protect this? Returns the word that matched. Words under 3 letters must match a whole word.
$script:keepUsed = @{}
function Get-KeepWord([string[]]$texts, [string[]]$aliases = @()) {
    $first = $null
    foreach ($word in $Keep) {
        $rx = [regex]::Escape($word)
        if ($word.Length -lt 3) { $rx = "(?<![A-Za-z0-9])$rx(?![A-Za-z0-9])" }
        if ($aliases -contains $word -or @($texts | Where-Object { $_ -and $_ -match "(?i)$rx" }).Count) { $script:keepUsed[$word] = $true; if (-not $first) { $first = $word } }
    }
    return $first
}
# The -Keep path or file name (a word with \ or .) that protects this file, or nothing
function Get-KeepPath([string]$path) {
    $first = $null
    foreach ($k in $Keep) { if ($k -match '[\\.]' -and $path.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $script:keepUsed[$k] = $true; if (-not $first) { $first = $k } } }
    if (-not $first -and [IO.Path]::GetFileName($path) -match '^(nc|nc64|ncat|netcat)\.exe$') {
        $first = Get-KeepWord @([IO.Path]::GetFileName($path)) @('nc','netcat')
    }
    return $first
}
# Reject redirected paths even if a parent folder was replaced after preview.
function Test-PlainPath([string]$path) {
    try {
        $item = [IO.Path]::GetFullPath($path)
        while ($item) {
            if ([IO.File]::GetAttributes($item) -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $item = [IO.Path]::GetDirectoryName($item)
        }
        return $true
    } catch { return $false }
}
function Save-ConfigBackup([string]$source, [string]$dest) {
    if (-not (Test-PlainPath $source) -or -not (Test-PlainPath ([IO.Path]::GetDirectoryName($dest)))) { throw "Cannot safely back up $source. Stopping before editing it." }
    [IO.File]::Copy($source, $dest, $false)
    $before = (Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash
    $after = (Get-FileHash -LiteralPath $dest -Algorithm SHA256 -ErrorAction Stop).Hash
    if (-not $before -or $before -ne $after) { throw "Could not verify backup of $source. Stopping before editing it." }
}
function New-Entry([string]$text, [bool]$bad, $data) { return [pscustomobject]@{ Text = $text; Bad = $bad; Data = $data } }

# Prints one numbered list and returns the items the user picked (none in a preview).
function Pick([object[]]$items, [string]$verb) {
    $items = @($items | Where-Object { $_ })
    if ($items.Count -eq 0) { Say '    nothing found' 'Green'; return }
    $items = @($items | Sort-Object -Property @{ Expression = { -not $_.Bad } })   # [!] first
    $script:found += $items.Count
    for ($n = 0; $n -lt $items.Count; $n++) {
        if ($items[$n].Bad) { Say ("{0,4} [!] {1}" -f ($n + 1), $items[$n].Text) 'Red' } else { Say ("{0,4} [?] {1}" -f ($n + 1), $items[$n].Text) 'Yellow' }
    }
    if (-not $Apply) { return }
    while ($true) {
        $answer = "$(Read-Host "  $verb which? Numbers like 1,3-5, or flagged (= every [!]), or Enter for none")".Trim().ToLower()
        if (-not $answer -or $answer -in 'n', 'no', 'none') { return }
        $chosen = New-Object 'System.Collections.Generic.SortedSet[int]'
        $valid = $true
        if ($answer -in 'flagged', '!') { for ($n = 0; $n -lt $items.Count; $n++) { if ($items[$n].Bad) { [void]$chosen.Add($n) } } }
        else {
            foreach ($part in ($answer -split '[,\s]+' | Where-Object { $_ })) {
                if ($part -match '^(\d{1,5})(?:-(\d{1,5}))?$') {
                    $from = [int]$Matches[1]; $to = if ($Matches[2]) { [int]$Matches[2] } else { $from }
                    if ($from -lt 1 -or $to -gt $items.Count -or $from -gt $to) { $valid = $false } else { for ($n = $from; $n -le $to; $n++) { [void]$chosen.Add($n - 1) } }
                } else { $valid = $false }
            }
        }
        if (-not $valid) { Say "  I did not understand '$answer'. Use numbers from 1 to $($items.Count)." 'Yellow'; continue }
        if ($chosen.Count -eq 0) { return }
        Say "  ${verb}:" 'White'
        foreach ($n in $chosen) { Say "      $($items[$n].Text)" 'White' }
        if ("$(Read-Host "  ${verb}: $($chosen.Count) item(s). Sure? [y/N]")" -notmatch '^\s*(y|yes)\s*$') { Say '  Nothing changed. Pick again, or press Enter for none.' 'Yellow'; continue }
        foreach ($n in $chosen) { $items[$n] }
        return
    }
}

# Runs a change, then CHECKS it. "done" is printed only when the check sees the new state, never just because no error appeared.
function Do-It([string]$cpWhat, [scriptblock]$cpAction, [scriptblock]$cpCheck, [string]$cpUndo) {
    $cpError = ''
    try {
        $cpOut = & $cpAction 2>&1
        $cpFirst = $cpOut | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | Select-Object -First 1
        if ($cpFirst) { $cpError = $cpFirst.Exception.Message }
    } catch { $cpError = $_.Exception.Message }
    $cpOk = $false
    try { $cpOk = [bool](& $cpCheck) } catch { if (-not $cpError) { $cpError = $_.Exception.Message } }
    if ($cpOk) {
        $script:done++
        Say "    done: $cpWhat" 'Green'
        if ($cpUndo) {
            # Untrusted display names can contain a newline. Keep the label a comment.
            $label = $cpWhat -replace '[\r\n]+',' '
            try { Add-Content -LiteralPath $undoFile -Value "# $label", $cpUndo, '' -Encoding UTF8 -ErrorAction Stop }
            catch { throw "STOP. The change was made but its undo command could not be written. Check the backup in $backup before continuing. Review this command: $cpUndo" }
        }
    } else {
        $script:failed++
        Say "    FAILED: $cpWhat$(if ($cpError) { " - $cpError" })" 'Red'
    }
}
function Q([string]$t) { return "'" + $t.Replace("'", "''") + "'" }   # quote for a pasted PowerShell command
function Split-Command([string]$cmd) {
    # Splits a command line into program and arguments, with or without quotes around the program
    $cmd = [Environment]::ExpandEnvironmentVariables($cmd).Trim()
    if ($cmd -match '^"([^"]+)"\s*(.*)$') { return @{ Exe = $Matches[1]; Args = $Matches[2] } }
    if ($cmd -match '(?i)^(.+?\.(?:exe|com|bat|cmd|scr|msi))(?:\s+(.*))?$') { return @{ Exe = $Matches[1]; Args = "$($Matches[2])" } }
    $x = $cmd -split '\s+', 2
    return @{ Exe = $x[0]; Args = "$($x[1])" }
}
function Test-Signed([string]$path, [string]$who = 'Microsoft|Google|Mozilla|VMware|Broadcom') {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $false }
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
    return ($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match $who)
}
# The same for Windows' own tasks: many of them share a program, so each file is checked once
$script:known = @{}
function Test-Known([string]$path) { $k = $path.ToLower(); if (-not $script:known.ContainsKey($k)) { $script:known[$k] = Test-Signed $path 'Microsoft' }; return $script:known[$k] }
# The programs and scripts named in a command line that exist on disk, without Microsoft's own files
function Get-CommandFiles([string]$cmd) {
    foreach ($m in [regex]::Matches([Environment]::ExpandEnvironmentVariables($cmd), '(?i)[A-Z]:\\[^"|<>*?]+?\.(exe|com|scr|dll|bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf)(?![\w.])')) {
        $f = $m.Value
        if ($f -match $engineRx -or $neverRx.IsMatch($f) -or -not (Test-Path -LiteralPath $f -PathType Leaf) -or (Test-Signed $f 'Microsoft')) { continue }
        $f
    }
}
# Shows the first lines of a script that a task or startup entry runs, so you can see what it does before you decide
function Show-Script([string]$cmd) {
    foreach ($f in @(Get-CommandFiles $cmd | Where-Object { $_ -match '(?i)\.(bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf)$' } | Select-Object -First 1)) {
        Say "    inside ${f}:" 'DarkGray'
        foreach ($l in @(Get-Content -LiteralPath $f -TotalCount 40 -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -First 8)) { Say "        $(if ($l.Length -gt 160) { $l.Substring(0, 160) + ' ...' } else { $l })" 'DarkGray' }
    }
}
# What a removed task or startup entry was running stays on disk. Collected here and offered after the tasks.
$script:leftover = New-Object System.Collections.Generic.List[string]
function Add-Leftover([string]$cmd) {
    foreach ($f in @(Get-CommandFiles $cmd | Where-Object { $_ -notmatch '(?i)^[A-Z]:\\Program Files' })) { if (-not $script:leftover.Contains($f)) { $script:leftover.Add($f) } }   # a program in Program Files: uninstall it instead
}
function Get-UserHiveSids { return @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { $_.PSChildName }) }
function ConvertTo-RegPath([string]$p) { return ($p -replace '^Registry::', '' -replace '^HKLM:\\', 'HKEY_LOCAL_MACHINE\') }
function Get-RegData([string]$key, [string]$name) { $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue; if ($k) { return $k.GetValue($name, $null) }; return $null }
# Makes a NEW backup folder and returns its path. Any folder that is already there is left alone. Creating UNDO.txt with CreateNew
# works for one run only, so two runs in the same second can never share a folder.
function New-BackupFolder([string]$base) {
    for ($n = 1; $n -le 50; $n++) {
        $to = if ($n -eq 1) { $base } else { "$base-$n" }
        if (Test-Path -LiteralPath $to) { continue }
        $claim = Join-Path $to 'UNDO.txt'
        try {
            New-Item -ItemType Directory -Path $to -ErrorAction Stop | Out-Null
            if (-not (Test-PlainPath $to)) { throw 'Unsafe backup path' }
            ([IO.File]::Open($claim, [IO.FileMode]::CreateNew)).Dispose()
            return $to
        } catch { if (-not (Test-Path -LiteralPath $to) -or -not (Test-Path -LiteralPath $claim)) { throw "Could not make the backup folder $to, so nothing was changed: $($_.Exception.Message)" } }
    }
    throw "Could not find a free name for the backup folder $base, so nothing was changed."
}

Say "CyberPatriot Cleanup.ps1  $(if ($Apply) { '(APPLY: asks before every change)' } else { '(PREVIEW: nothing will change)' })" 'Cyan'
if ($Keep.Count) { Say "Protected by -Keep: $($Keep -join ', ')" } else { Say 'No -Keep list given. Example: -Keep iis,ftp,wireshark   (whatever the README says must stay)' 'Yellow' }
if ($Apply) {
    if ("$(Read-Host 'Have you answered the FORENSICS QUESTIONS and taken a snapshot? This can move the evidence. [y/N]')" -notmatch '^\s*(y|yes)\s*$') { Say 'Stopped. Nothing was changed.' 'Yellow'; exit 0 }
    $dir = [Environment]::GetFolderPath('LocalApplicationData')
    if ($dir -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($dir.Substring(0,1)).DriveType -ne 'Fixed' -or -not (Test-PlainPath $dir)) {
        throw 'Local AppData is unavailable or redirected. No changes made.'
    }
    $backup = New-BackupFolder (Join-Path $dir "CP-Cleanup-$stamp")
    $undoFile = Join-Path $backup 'UNDO.txt'
    $script:logFile = Join-Path $backup 'cleanup-log.txt'
    Set-Content -LiteralPath $undoFile -Value '# Inspect each command before using it. Restore in reverse order.', '' -Encoding UTF8 -ErrorAction Stop
    Say "Private backup location: $backup" 'Cyan'
}

# ---------------------------------------------------------------- software
# A program's whole folder goes to the backup folder, so a wrong pick can be put back
function Move-FolderToBackup([string]$path, [string]$what) {
    if (-not (Test-PlainPath $path) -or (Get-KeepPath $path)) { Say "    SKIPPED protected or redirected folder: $path" 'Yellow'; return }
    $prefix = $path.TrimEnd('\') + '\'
    foreach ($protected in $Keep) {
        if ($protected.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            $script:keepUsed[$protected] = $true
            Say "    SKIPPED folder containing a protected path: $path" 'Yellow'; return
        }
    }
    $folder = Join-Path $backup 'folders'
    [void][IO.Directory]::CreateDirectory($folder)
    if (-not (Test-PlainPath $folder)) { throw 'Unsafe backup folder.' }
    $name = Join-Path $folder "$(Split-Path $path -Leaf) $(Get-Date -Format HHmmss)"
    $to = $name; for ($n = 2; Test-Path -LiteralPath $to; $n++) { $to = "$name-$n" }
    Do-It $what { [IO.Directory]::Move($path,$to) } { [IO.Directory]::Exists($to) -and -not (Test-Path -LiteralPath $path) } "[IO.Directory]::Move($(Q $to), $(Q $path))"
}
function Get-Programs {
    $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    $roots += @(Get-UserHiveSids | ForEach-Object { "Registry::HKEY_USERS\$_\Software\Microsoft\Windows\CurrentVersion\Uninstall" })
    foreach ($r in $roots) { foreach ($k in Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue) {
        $name = [string]$k.GetValue('DisplayName', '')
        if (-not $name) { continue }
        [pscustomobject]@{ Name = $name; Version = [string]$k.GetValue('DisplayVersion', ''); Publisher = [string]$k.GetValue('Publisher', ''); Key = $k.PSPath; Id = $k.PSChildName
                           Quiet = [string]$k.GetValue('QuietUninstallString', ''); Uninstall = [string]$k.GetValue('UninstallString', ''); Folder = [string]$k.GetValue('InstallLocation', ''); Msi = ($k.GetValue('WindowsInstaller', 0) -eq 1); Hidden = ($k.GetValue('SystemComponent', 0) -eq 1) }
    } }
}
function Test-Nsis([string]$exe) {
    # Many uninstallers (CCleaner, Nmap, TeamViewer) are made with NSIS. Its name is inside the file, and /S makes it silent.
    try {
        $fs = [IO.File]::OpenRead($exe)
        try { $buf = New-Object byte[] ([int][Math]::Min($fs.Length, 2MB)); $got = $fs.Read($buf, 0, $buf.Length) } finally { $fs.Dispose() }
        return [Text.Encoding]::ASCII.GetString($buf, 0, $got).Contains('Nullsoft')
    } catch { return $false }
}
function Get-UninstallPlan($prog) {
    # Returns program + arguments, and whether it runs without any window
    $guidRx = '(?i)\{[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\}'
    if ($prog.Quiet) { $c = Split-Command $prog.Quiet; return @{ Exe = $c.Exe; Args = $c.Args; Silent = $true } }
    $guid = ''
    if ($prog.Uninstall -match '(?i)msiexec' -and $prog.Uninstall -match $guidRx) { $guid = $Matches[0] }   # GUID test last: each -match overwrites $Matches
    elseif ($prog.Msi -and $prog.Id -match "^$guidRx$") { $guid = $prog.Id }
    if ($guid) { return @{ Exe = "$env:windir\System32\msiexec.exe"; Args = "/x $guid /qn /norestart"; Silent = $true } }
    if (-not $prog.Uninstall) { return $null }
    $c = Split-Command $prog.Uninstall
    if ((Split-Path $c.Exe -Leaf) -match '(?i)^unins\d+\.exe$') { return @{ Exe = $c.Exe; Args = "$($c.Args) /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim(); Silent = $true } }   # Inno Setup
    if ((Split-Path $c.Exe -Leaf) -ieq 'icarus.exe') { return @{ Exe = $c.Exe; Args = "$($c.Args) /silent".Trim(); Silent = $true; Window = $c.Args } }   # CCleaner 7, Avast, AVG
    if ((Split-Path $c.Exe -Leaf) -ieq 'AnyDesk.exe') { return @{ Exe = $c.Exe; Args = '--silent --remove'; Silent = $true; Window = $c.Args } }
    if (Test-Nsis $c.Exe) { return @{ Exe = $c.Exe; Args = "$($c.Args) /S".Trim(); Silent = $true; Window = $c.Args } }
    return @{ Exe = $c.Exe; Args = $c.Args; Silent = $false }
}
function Uninstall-Program($prog) {
    $plan = Get-UninstallPlan $prog
    if (-not $plan) { throw 'it has no uninstall command. Remove it by hand in Settings > Apps.' }
    $sp = @{ FilePath = $plan.Exe; PassThru = $true; ErrorAction = 'Stop' }
    if ($plan.Args) { $sp['ArgumentList'] = $plan.Args }
    $proc = Start-Process @sp
    if ($plan.Silent) { [void]$proc.WaitForExit(300000) }
    else { [void](Read-Host "    $($prog.Name) opened its own uninstaller. Click through it, then press Enter here") }
    # Many uninstallers copy themselves and exit at once, so wait for the program's entry to disappear
    for ($w = 0; $w -lt 60 -and (Test-Path -LiteralPath $prog.Key); $w++) { Start-Sleep -Seconds 1 }
    if ($plan.ContainsKey('Window') -and (Test-Path -LiteralPath $prog.Key)) {
        $sp.Remove('ArgumentList'); if ($plan.Window) { $sp['ArgumentList'] = $plan.Window }
        [void](Start-Process @sp)
        [void](Read-Host "    The silent uninstall of $($prog.Name) did not finish, so its normal uninstaller is open. Click through it, then press Enter here")
        for ($w = 0; $w -lt 30 -and (Test-Path -LiteralPath $prog.Key); $w++) { Start-Sleep -Seconds 1 }
    }
}
# README words that mean one of these programs: -Keep smtp also protects MailEnable
$progWords = [ordered]@{ 'mailenable|hmailserver' = @('smtp', 'imap', 'pop3', 'mail', 'email'); 'mysql|mariadb|postgresql|sql server' = @('sql', 'database'); 'filezilla server|cerberus ftp' = @('ftp')
                         'openssh|bitvise' = @('ssh', 'sftp'); 'apache http|nginx|xampp|wampserver' = @('web', 'http', 'https') }
$badWords = 'wireshark|nmap|zenmap|\bcain\b|\babel\b|john the|hashcat|mimikatz|netcat|\bncat|cryptcat|metasploit|burp ?suite|hydra|aircrack|angry ?ip|ophcrack|l0pht|sharphound|bloodhound|rubeus|lazagne|keylog|revealer|\brvlkl|spyrix|refog|\bspy|teamviewer|anydesk|ammyy|\w*vnc\b|radmin|logmein|splashtop|rustdesk|supremo|utorrent|bittorrent|qbittorrent|bitcomet|frostwire|limewire|tor browser|\bsteam\b|epic games|minecraft|roblox|\bgames?\b|solitaire|\bpong\b|npcap|winpcap|ccleaner|driver ?booster|advanced ?systemcare|wise care|webadvisor|ask toolbar|babylon|conduit|cheat ?engine|shareaza|vuze|deluge|tixati|\bemule|kazaa|ettercap|kismet|netbus|back ?orifice|darkcomet|njrat|nikto|sqlmap|openvas|nessus'
if (Want 'software') {
    Step 'SOFTWARE: installed programs (Microsoft components are left out)'
    $list = @()
    foreach ($prog in Get-Programs) {
        $bad = $prog.Name -match "(?i)$badWords"
        if (-not $bad -and ($prog.Publisher -match '(?i)^(Microsoft|VMware)' -or $prog.Name -eq 'VMware Tools' -or $prog.Hidden)) { continue }
        $word = Get-KeepWord @($prog.Name) @($progWords.Keys | Where-Object { $prog.Name -match "(?i)$_" } | ForEach-Object { $progWords[$_] })
        if ($word) { Say "    keep: $($prog.Name)  (-Keep $word)" 'DarkGray'; continue }
        $list += New-Entry ("{0} {1}  ({2}){3}" -f $prog.Name, $prog.Version, $(if ($prog.Publisher) { $prog.Publisher } else { 'no publisher' }), $(if ($prog.Hidden) { '  HIDDEN from Settings > Apps' })) $bad $prog
    }
    foreach ($it in @(Pick $list 'Uninstall')) {
        $prog = $it.Data; $before = $script:done
        $home2 = "$($prog.Folder)".Trim('" ').TrimEnd('\'); if (-not $home2 -and $prog.Uninstall -and $prog.Uninstall -notmatch '(?i)msiexec') { try { $home2 = Split-Path (Split-Command $prog.Uninstall).Exe -Parent } catch { } }
        Do-It "uninstalled $($prog.Name)" { Uninstall-Program $prog } { -not (Test-Path -LiteralPath $prog.Key) } ''
        # Uninstallers leave files behind (Nmap on System Hardening 9 only counted as removed when its folder was gone too). Only for [!] programs with a folder of their own.
        if ($script:done -gt $before -and $it.Bad -and $home2 -match '(?i)^[A-Z]:\\Program Files( \(x86\))?\\[^\\]+$' -and $home2 -notmatch '(?i)\\(Common Files|Windows[^\\]*|Microsoft[^\\]*|Internet Explorer|VMware)$') {
            for ($w = 0; $w -lt 15 -and (Test-Path -LiteralPath $home2); $w++) { Start-Sleep -Seconds 1 }
            $shared = @(Get-Programs | Where-Object { "$($_.Folder) $($_.Uninstall)" -like "*$home2\*" })
            if ((Test-Path -LiteralPath $home2) -and -not $shared.Count) {
                Move-FolderToBackup $home2 "moved what the uninstaller left in $home2"
            }
        }
    }

    Step 'SOFTWARE: Store apps that are not part of Windows'
    $list = @()
    foreach ($ax in @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and "$($_.SignatureKind)" -ne 'System' } | Sort-Object PackageFullName -Unique)) {
        $bad = $ax.Name -match "(?i)$badWords|candy|bubble|king\.com|zynga|asphalt|farm|disney|tiktok|torrent"
        if (-not $bad -and $ax.Publisher -match 'Microsoft') { continue }
        $word = Get-KeepWord @($ax.Name)
        if ($word) { Say "    keep: $($ax.Name)  (-Keep $word)" 'DarkGray'; continue }
        $list += New-Entry "$($ax.Name) $($ax.Version)" $bad $ax
    }
    foreach ($it in @(Pick $list 'Remove')) {
        $ax = $it.Data
        Do-It "removed Store app $($ax.Name)" { Remove-AppxPackage -Package $ax.PackageFullName -AllUsers -ErrorAction Stop } { -not (Get-AppxPackage -AllUsers -Name $ax.Name | Where-Object { $_.PackageFullName -eq $ax.PackageFullName }) } ''
    }
}

# ---------------------------------------------------------------- files
$script:moved = 0; $script:fileNo = 0; $script:movedTo = ''
function Move-NoReplace([string]$from, [string]$to) { [IO.File]::Move($from, $to) }   # an error if $to exists: it never overwrites
function Move-ToBackup([string]$path) {
    $script:movedTo = ''   # set only after a real move, so a failed one never gets an undo command
    # Moved, not deleted: a wrong pick can be put back. The new name has no useful extension, so nothing runs by accident.
    if (-not (Test-PlainPath $path) -or (Get-KeepPath $path) -or $path -match $engineRx -or $neverRx.IsMatch($path)) {
        throw "NOT moved. Protected, missing or redirected path: $path"
    }
    $dir = Join-Path $backup 'files'
    [void][IO.Directory]::CreateDirectory($dir)
    if (-not (Test-PlainPath $dir)) { throw 'Unsafe backup folder.' }
    $script:fileNo++
    $dest = Join-Path $dir ('{0:0000}.removed' -f $script:fileNo)
    $info = New-Object IO.FileInfo $path
    $row = [pscustomobject]@{ MovedTo = $dest; OriginalPath = $path; Bytes = $info.Length; Modified = $info.LastWriteTime
                              SHA256 = $(if ($info.Length -lt 500MB) { (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash } else { 'skipped (large file)' }) }
    # Record the original path first so an interruption after Move cannot
    # separate a numbered backup from its name. Only ever create a new file.
    $receipt = "$dest.origin"
    $record = [IO.File]::Open($receipt,'CreateNew','Write','None')
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($path)
        $record.Write($bytes,0,$bytes.Length)
        $record.Flush($true)
    } finally { $record.Dispose() }
    try { Move-NoReplace $path $dest }
    catch {
        # Defender lets nobody move a file it knows as malware (Chocolate Factory: netcat). Never delete it instead: that has no undo.
        $why = $_.Exception.GetBaseException().Message
        if (-not (Test-Path -LiteralPath $dest) -or (Test-Path -LiteralPath $path)) {
            Remove-Item -LiteralPath $receipt -ErrorAction SilentlyContinue
        }
        if ($why -match 'virus|unwanted software') { throw "Defender blocks this file. It was NOT moved and NOT deleted by this script. Look in Windows Security > Protection history, or review it by hand. ($why)" }
        throw "NOT moved and NOT deleted. Review it by hand. ($why)"
    }
    if (-not [IO.File]::Exists($dest)) { throw "Could not verify the move. Check the original and $dest." }
    if (Test-Path -LiteralPath $path) { throw "the original could not be removed and is still there. A copy is in $dest" }
    $script:movedTo = $dest
    $script:moved++
    try { $row | Export-Csv -LiteralPath (Join-Path $backup 'moved-files.csv') -Append -NoTypeInformation -Encoding UTF8 -ErrorAction Stop }
    catch { Say "    Could not update moved-files.csv. The original path is in $receipt." 'Yellow' }
}
# Turns found files into list entries. A folder with more than 25 matches becomes ONE entry, so a music collection is one pick
# and a developer tool with thousands of archives is one line instead of thousands.
function Group-Files([object[]]$hits) {
    $groups = [ordered]@{}
    foreach ($h in @($hits | Where-Object { $_ })) {
        $key = if ($h.Path -match '(?i)^([A-Z]:\\Users\\[^\\]+\\[^\\]+)\\' -or $h.Path -match '(?i)^([A-Z]:\\(?:ProgramData|Program Files|Program Files \(x86\))\\[^\\]+)\\' -or $h.Path -match '^([A-Z]:\\[^\\]+)\\') { $Matches[1] } else { 'root' }
        if (-not $groups.Contains($key)) { $groups[$key] = New-Object System.Collections.Generic.List[object] }
        $groups[$key].Add($h)
    }
    foreach ($key in $groups.Keys) {
        $g = $groups[$key]
        if ($key -eq 'root' -or $g.Count -le 25) { foreach ($h in $g) { New-Entry ("{0,9:N0} KB  {1}{2}" -f ($h.Size / 1KB), $h.Path, $h.Note) $h.Bad $h.Path }; continue }
        # Folders of personal files are flagged. AppData, .cache style folders and other places are usually a program: look first.
        $personal = $key -match '(?i)^[A-Z]:\\Users\\' -and $key -notmatch '(?i)\\(AppData|\.[^\\]+)$' -and @($g | Where-Object { $_.Bad }).Count -gt 0
        $total = ($g | Measure-Object -Property Size -Sum).Sum
        $names = ($g | Select-Object -First 3 | ForEach-Object { [IO.Path]::GetFileName($_.Path) }) -join ', '
        New-Entry ("{0,9:N0} KB  {1}\   ALL {2:N0} matching files in this folder, such as {3}{4}" -f ($total / 1KB), $key, $g.Count, $names, $(if (-not $personal) { '   (probably a program: look before you pick it)' })) $personal @($g | ForEach-Object { $_.Path })
    }
}
# Text files in people's own folders that hold credit card numbers or a written-down password (System Hardening 9 had both, with harmless names).
# Card numbers are checked with the sum that every real card number passes, so phone or order numbers do not count.
$noteRx = [regex]'(?i)^[A-Z]:\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Music|Pictures|Videos)\\.*\.(txt|csv|log|md|rtf)$'
function Test-Card([string]$digits) {
    $sum = 0; $twice = $false
    for ($i = $digits.Length - 1; $i -ge 0; $i--) { $d = [int]$digits[$i] - 48; if ($twice) { $d *= 2; if ($d -gt 9) { $d -= 9 } }; $sum += $d; $twice = -not $twice }
    return ($sum % 10 -eq 0)
}
function Get-NoteProblem([string]$path) {
    if ($path -match '(?i)forensic|read ?me|\\CP-|scoring') { return '' }
    try { $len = (New-Object IO.FileInfo $path).Length; if ($len -lt 6 -or $len -gt 2MB) { return '' }; $txt = [IO.File]::ReadAllText($path) } catch { return '' }
    $cards = @([regex]::Matches($txt, '(?<![\d.-])[3-6]\d{3}(?:[ -]?\d){9,12}(?![\d.-])') | Select-Object -First 200 | ForEach-Object { $_.Value -replace '\D' } | Select-Object -Unique | Where-Object { Test-Card $_ })
    if ($cards.Count -ge 3) { return "$($cards.Count) credit card numbers" }
    if ($txt -match '(?im)\b(pass(word|wd)?|pwd)\b\s*(is|=|:)\s*\S{4,}') { return 'a password in plain text' }
    return ''
}
function Remove-PickedFiles($picked) {
    foreach ($it in @($picked | Where-Object { $_ })) { foreach ($file in @($it.Data)) {   # @($null) would be one empty item
        $next = Join-Path (Join-Path $backup 'files') ('{0:0000}.removed' -f ($script:fileNo + 1))
        # The undo command refuses to overwrite a newer file in the old place
        Do-It "moved $file" { Move-ToBackup $file } { $script:movedTo -eq $next -and -not (Test-Path -LiteralPath $file) -and (Test-Path -LiteralPath $next) } "[IO.File]::Move($(Q $next), $(Q $file))"
    } }
}
# The file search skips C:\Windows, so a netcat copied straight into System32 or SysWOW64 would be missed. This looks for four exact
# names directly in those two folders and nowhere below them. A name proves nothing, so these are always [?], never [!].
function Get-WindowsNetcat([string]$winDir) {
    if (-not $winDir) { return }
    $link = [IO.FileAttributes]::ReparsePoint
    foreach ($sub in 'System32', 'SysWOW64') {
        $dir = Join-Path $winDir $sub
        if (-not [IO.Directory]::Exists($dir)) { continue }   # 32-bit Windows has no SysWOW64
        $isLink = $true
        try { $isLink = ([IO.File]::GetAttributes($winDir) -band $link) -ne 0 -or ([IO.File]::GetAttributes($dir) -band $link) -ne 0 } catch { }
        if ($isLink) { Say "    NOT checked for netcat: $dir is a link or cannot be read" 'Yellow'; continue }
        foreach ($name in 'nc.exe', 'nc64.exe', 'ncat.exe', 'netcat.exe') {
            try {
                foreach ($f in [IO.Directory]::GetFiles($dir, $name)) {
                    if ([IO.Path]::GetFileName($f) -ne $name) { continue }   # a short 8.3 name can match another file
                    if ($f -match $engineRx -or $neverRx.IsMatch($f)) { continue }
                    if (([IO.File]::GetAttributes($f) -band $link) -ne 0) { Say "    left alone: $f is a link" 'DarkGray'; continue }
                    $word = Get-KeepPath $f
                    if ($word) { Say "    keep: $f  (-Keep $word)" 'DarkGray'; continue }
                    if (Test-Signed $f '(^|, )O=Microsoft Corporation(,|$)') { continue }
                    [pscustomobject]@{ Path = $f; Size = (New-Object IO.FileInfo $f).Length; Bad = $false; Note = '   (netcat name in a Windows folder, no valid Microsoft signature: check the README, the forensics questions and what starts it before you pick it)' }
                }
            } catch { Say "    NOT checked: $dir\$name - $($_.Exception.Message)" 'Yellow' }
        }
    }
}
if (Want 'files') {
    Step "FILES: searching (stops after $ScanMinutes minutes)"
    $toolRx  = [regex]'(?i)^(nc|nc64|ncat|nmap|zenmap|wireshark|anydesk|teamviewer.*|john([-_][^\\]*)?|cain|pwdump.*|fgdump.*|xmrig.*)\.exe$|^(netcat|cryptcat|mimikatz|mimidrv|mimilib|lazagne|hashcat|thc-hydra|hydra|sharphound|bloodhound|rubeus|keylog|rvlkl|revealer ?keylogger)[^\\]*\.(exe|dll|sys|ps1|py|bat|zip|7z|rar)$|^john(the)?(ripper)?[-_ .]?(\d|v\d|the|jumbo|bleeding|ripper)[^\\]*\.(exe|zip|7z|rar|gz)$|^(nmap|zenmap|wireshark|npcap|winpcap|aircrack|ophcrack|nikto|sqlmap|metasploit|burpsuite|angryip|ipscan)[-_ .]?(win|setup|community|ng|framework|v?\d)[^\\]*\.(exe|msi|zip|7z|rar|gz)$|^(procdump|psexec)(64)?\.exe$|\.torrent$|(?<!ssh-)keygen[^\\]*\.exe$'
    $credRx  = [regex]'(?i)^(ntds\.dit|ntds\.jfm|sam|system|security)(\.(save|bak|hiv|hive|old|dmp))?$|\.hiv$|^lsass.*\.dmp$|\.kirbi$|\.ccache$'
    $mediaRx = [regex]'(?i)\.(mp3|mp4|wav|flac|m4a|aac|ogg|wma|avi|mkv|mov|wmv|flv|webm|m4v|mpg|mpeg)$'
    $otherRx = [regex]'(?i)\.(zip|7z|rar|tar|gz|iso|kdbx|pcap|pcapng)$|(?<!openpgp-)pass.*\.(txt|csv|xlsx?|docx?)$|(?<!v)cred.*\.(txt|csv|xlsx?)$|secret.*\.(txt|csv|docx?)$|credit.?card'
    $progRx  = [regex]'(?i)^C:\\Program Files( \(x86\))?\\'
    $quietRx = [regex]'(?i)^C:\\(Program Files|Program Files \(x86\)|ProgramData)\\|\\AppData\\(Local|LocalLow|Roaming)\\(Microsoft|Packages|Temp|Programs|Google|Mozilla|Thunderbird|Opera Software|BraveSoftware|discord|Code|npm|pip)\\|\\WindowsApps\\'   # programs keep their own files here
    $songRx  = [regex]'(?i)\.(mp3|mp4|avi|mkv|mov|flac|m4a|wmv)$'
    $skipDirRx = [regex]'(?i)\\SysinternalsSuite$|\\WinSxS$|^C:\\Windows$|\\docker\\windowsfilter$'   # the last one holds copies of Windows itself
    $roots = @('C:\Users') + @("$env:windir\Temp", 'C:\PerfLogs') + @(Get-ChildItem C:\ -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'Windows', 'Users', 'PerfLogs', '$Recycle.Bin', 'System Volume Information', 'Recovery', 'Boot', 'Documents and Settings', '$WinREAgent', 'Config.Msi', 'MSOCache', 'Windows.old', '$Windows.~BT', '$Windows.~WS', '$SysReset' } | ForEach-Object { $_.FullName })
    $tools = @(); $media = @(); $other = @(); $inPrograms = @()
    $clock = [Diagnostics.Stopwatch]::StartNew(); $scanned = 0; $complete = $true
    $stack = New-Object System.Collections.Generic.Stack[string]
    [array]::Reverse($roots)      # a stack pops the last item first, so this searches C:\ itself and C:\Users first
    foreach ($r in $roots) { if ([IO.Directory]::Exists($r)) { $stack.Push($r) } }
    $stack.Push('C:\')
    while ($stack.Count -gt 0) {
        if ($clock.Elapsed.TotalMinutes -gt $ScanMinutes) { $complete = $false; break }
        $dir = $stack.Pop()
        try {
            foreach ($f in [IO.Directory]::EnumerateFiles($dir)) {
                $scanned++
                $name = [IO.Path]::GetFileName($f)
                $kind = if ($toolRx.IsMatch($name)) { 'tool' } elseif ($credRx.IsMatch($name)) { 'cred' } elseif ($mediaRx.IsMatch($name)) { 'media' } elseif ($otherRx.IsMatch($name)) { 'other' } else { '' }
                $problem = ''; if ((-not $kind -or $kind -eq 'other') -and $noteRx.IsMatch($f)) { $problem = Get-NoteProblem $f; if ($problem) { $kind = 'other' } }   # not $found: that is the counter for the last message
                if (-not $kind -or $f -match $engineRx -or $neverRx.IsMatch($f)) { continue }
                $quiet = $quietRx.IsMatch($f)
                if ($kind -eq 'tool' -and $progRx.IsMatch($f)) { $inPrograms += $f; continue }
                if ($quiet -and ($kind -eq 'other' -or ($kind -eq 'media' -and -not $songRx.IsMatch($name)))) { continue }
                $note = if ($quiet) { '   (in a program folder: it may belong to a program)' } else { '' }
                $word = Get-KeepPath $f
                if ($word) { Say "    keep: $f  (-Keep $word)" 'DarkGray'; continue }
                $size = (New-Object IO.FileInfo $f).Length
                if ($name -match '^(?i)(sam|system|security)$' -and $size -lt 16KB) { continue }   # a registry hive is never this small
                switch ($kind) {
                    'tool'  { $ms = $name -match '^(?i)(procdump|psexec)(64)?\.exe$' -and (Test-Signed $f 'Microsoft')   # real Sysinternals tools: some READMEs allow them
                              $tools += [pscustomobject]@{ Path = $f; Size = $size; Bad = (-not $ms); Note = $(if ($ms) { '   (genuine Microsoft Sysinternals tool: does the README allow it?)' } else { '' }) } }
                    'cred'  { $tools += [pscustomobject]@{ Path = $f; Size = $size; Bad = (-not $quiet); Note = "   (copied database, registry hive or login ticket)$note" } }
                    'media' { $media += [pscustomobject]@{ Path = $f; Size = $size; Bad = (-not $quiet -and $name -notmatch '(?i)\.(wav|ogg)$'); Note = $note } }   # programs ship .wav and .ogg sounds
                    'other' { $other += [pscustomobject]@{ Path = $f; Size = $size; Bad = ($problem -like '*card*'); Note = $(if ($problem) { "   ($problem)" } else { '' }) } }
                }
            }
            if ($dir -eq 'C:\') { continue }
            foreach ($d in [IO.Directory]::EnumerateDirectories($dir)) {
                if ($skipDirRx.IsMatch($d) -or ([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $stack.Push($d)
            }
        } catch { }   # access denied or path too long: skip that folder
    }
    $winTools = @(Get-WindowsNetcat ([Environment]::GetFolderPath('Windows')))
    Say ("    searched {0:N0} files in {1:N0} seconds. Inside C:\Windows: only the Temp folder, and four netcat names directly in System32 and SysWOW64" -f $scanned, $clock.Elapsed.TotalSeconds)
    if (-not $complete) { Say "    STOPPED EARLY: not every folder was searched. Run again with -Only files -ScanMinutes 20, or use Everything (voidtools)." 'Yellow' }
    $keptWeb = 0
    foreach ($w in 'C:\inetpub', 'C:\xampp\htdocs', 'C:\wamp64\www', 'C:\nginx\html', 'C:\Apache24\htdocs' | Where-Object { Test-Path $_ }) {
        foreach ($f in Get-ChildItem $w -Recurse -File -Include *.php, *.asp, *.aspx, *.ashx, *.jsp -Force -ErrorAction SilentlyContinue) {
            if ((Get-KeepPath $f.FullName) -or $f.FullName -match $engineRx -or $neverRx.IsMatch($f.FullName) -or -not (Test-PlainPath $f.FullName)) { $keptWeb++; continue }
            $txt = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
            if ($txt -match 'phpinfo\s*\(') { $tools += [pscustomobject]@{ Path = $f.FullName; Size = $f.Length; Bad = $true; Note = '   (phpinfo page)' } }
            elseif ($txt -match '(eval\s*\(|shell_exec|passthru|cmd\.exe|Process\.Start|ProcessStartInfo|WScript\.Shell)') {
                $web = $txt -match '(?i)\bRequest\s*[.(\[]|\$_(GET|POST|REQUEST|COOKIE)\b|runat\s*=\s*.?server'   # runs programs AND takes input from the visitor
                $tools += [pscustomobject]@{ Path = $f.FullName; Size = $f.Length; Bad = $web; Note = $(if ($web) { '   (web shell: a visitor can run commands)' } else { '   (possible web shell: read it first)' }) }
            }
        }
    }
    if ($keptWeb) { Say "    keep: $keptWeb web file(s) not checked, because -Keep protects them" 'DarkGray' }
    Say ''; Say '  Hacking tools, copied databases, web shells'
    Remove-PickedFiles (Pick @(Group-Files $tools) 'Remove')
    Say ''; Say '  Netcat names directly in System32 and SysWOW64 (the name alone proves nothing: check each one)'
    Remove-PickedFiles (Pick @(Group-Files $winTools) 'Remove')
    if ($inPrograms.Count) { Say '    Found in Program Files (uninstall the program instead of deleting its files):' 'Yellow'; foreach ($f in $inPrograms | Select-Object -First 15) { Say "         $f" 'Yellow' } }
    # Copied there by hand, so Settings > Apps does not know them (Chocolate Factory: the coin miner XMRig)
    $owned = @(Get-Programs | ForEach-Object { "$($_.Folder) $($_.Uninstall) $($_.Quiet)" })
    $loose = @($inPrograms | ForEach-Object { if ($_ -match '(?i)^([A-Z]:\\Program Files(?: \(x86\))?\\[^\\]+)\\') { $Matches[1] } } | Select-Object -Unique | Where-Object { $d = $_; -not @($owned | Where-Object { $_ -like "*$d\*" -or $_ -like "*$d *" }).Count -and -not (Get-KeepWord @($d)) })
    if ($loose.Count) {
        Say ''; Say '  Tools in Program Files that no installed program belongs to'
        foreach ($it in @(Pick @($loose | ForEach-Object { New-Entry "$_\   the whole folder ($((@(Get-ChildItem -LiteralPath $_ -Force -ErrorAction SilentlyContinue | Select-Object -First 5 | ForEach-Object Name)) -join ', '))" $true $_ }) 'Remove')) { Move-FolderToBackup $it.Data "moved the folder $($it.Data)" }
    }
    Say ''; Say '  Music and video'
    Remove-PickedFiles (Pick @(Group-Files $media) 'Remove')
    Say ''; Say '  Archives, password lists, card numbers, network captures (open each one before you decide)'
    Remove-PickedFiles (Pick @(Group-Files $other) 'Remove')
}

# ---------------------------------------------------------------- startup
if (Want 'startup') {
    Step 'STARTUP: programs that start by themselves'
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $keys = @("HKLM:\$cv\Run", "HKLM:\$cv\RunOnce", "HKLM:\$cv\Policies\Explorer\Run", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")
    foreach ($sid in Get-UserHiveSids) { $keys += "Registry::HKEY_USERS\$sid\$cv\Run", "Registry::HKEY_USERS\$sid\$cv\RunOnce", "Registry::HKEY_USERS\$sid\$cv\Policies\Explorer\Run" }
    $list = @()
    foreach ($key in $keys) {
        $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($name in $k.GetValueNames()) {
            $data = [string]$k.GetValue($name)
            if (-not $data.Trim() -or $data -match $engineRx) { continue }
            $word = Get-KeepWord @($name, $data)
            if ($word) { Say "    keep: $name = $data  (-Keep $word)" 'DarkGray'; continue }
            $exe = (Split-Command $data).Exe
            $bad = $exe -match $shellRx -or $data -match $badDirRx -or $data -match $scriptRx -or "$name $exe" -match "(?i)$badWords" -or ($exe -match '(?i)^C:\\Windows\\' -and -not (Test-Signed $exe 'Microsoft'))
            if (-not $bad -and (Test-Signed $exe 'Microsoft|VMware|Broadcom')) { Say "    normal: $name = $data" 'DarkGray'; continue }
            $list += New-Entry "$(ConvertTo-RegPath $key)  $name = $data" $bad @{ Kind = 'reg'; Key = $key; Name = $name; Cmd = $data }
        }
    }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $shellNow = [string](Get-RegData $wl 'Shell'); $initNow = [string](Get-RegData $wl 'Userinit')
    if ($shellNow -and $shellNow -notmatch '^(?i)\s*explorer\.exe\s*$') { $list += New-Entry "Winlogon Shell = $shellNow   (will be set back to explorer.exe)" $true @{ Kind = 'winlogon'; Name = 'Shell'; Default = 'explorer.exe'; Old = $shellNow; Cmd = $shellNow } }
    if ($initNow -and $initNow -notmatch '^(?i)\s*C:\\Windows\\system32\\userinit\.exe\s*,?\s*$') { $list += New-Entry "Winlogon Userinit = $initNow   (will be set back to the default)" $true @{ Kind = 'winlogon'; Name = 'Userinit'; Default = 'C:\Windows\system32\userinit.exe,'; Old = $initNow; Cmd = $initNow } }
    $wsh = New-Object -ComObject WScript.Shell
    $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + @(Get-ChildItem C:\Users -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
    foreach ($dir in $dirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $target = $f.FullName; $exe = $f.FullName
            if ($f.Extension -eq '.lnk') { $lnk = $wsh.CreateShortcut($f.FullName); $exe = [string]$lnk.TargetPath; $target = "$exe $($lnk.Arguments)".Trim() }
            if ($target -match $engineRx) { continue }
            $word = Get-KeepWord @($f.Name, $target)
            if ($word) { Say "    keep: $($f.FullName)  (-Keep $word)" 'DarkGray'; continue }
            $odd = $exe -match '(?i)^C:\\Windows\\' -and -not (Test-Signed $exe 'Microsoft')   # Beyond Journey's End: a keylogger in System32, signed by its own maker
            $bad = $odd -or $exe -match $shellRx -or $target -match $badDirRx -or $target -match $scriptRx -or "$($f.Name) $exe" -match "(?i)$badWords"
            $list += New-Entry "$($f.FullName) -> $target" $bad @{ Kind = 'file'; Path = $f.FullName; Cmd = $target }
        }
    }
    # PowerShell profiles run every time somebody opens PowerShell
    foreach ($f in @(Get-Item "$env:windir\System32\WindowsPowerShell\v1.0\*profile.ps1", "$env:windir\SysWOW64\WindowsPowerShell\v1.0\*profile.ps1", 'C:\Users\*\Documents\WindowsPowerShell\*profile.ps1', 'C:\Users\*\Documents\PowerShell\*profile.ps1' -Force -ErrorAction SilentlyContinue)) {
        if ((Get-KeepPath $f.FullName) -or $f.FullName -match $engineRx -or $neverRx.IsMatch($f.FullName) -or -not (Test-PlainPath $f.FullName)) { continue }
        $txt = [string](Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue)
        $bad = $f.FullName -like "$env:windir\*" -or $txt -match '(?i)\b(iex|invoke-expression|start-process|downloadstring|downloadfile|new-localuser|add-localgroupmember|schtasks|register-scheduledtask|set-mppreference|add-mppreference|frombase64string|reg(\.exe)?\s+add|net1?(\.exe)?\s+(user|localgroup))\b|function\s+(global:)?(get|set|new|remove|stop|start)-'
        $list += New-Entry "PowerShell profile (runs whenever PowerShell opens): $($f.FullName)" $bad @{ Kind = 'file'; Path = $f.FullName; Cmd = $f.FullName; Show = $true }
    }
    $r = 0
    foreach ($it in $list) { if ($it.Bad -or $it.Data.Show) { Show-Script $it.Data.Cmd } }
    foreach ($it in @(Pick $list 'Remove')) {
        $e = $it.Data; $before = $script:done
        if ($e.Kind -eq 'file') { Remove-PickedFiles (New-Entry $it.Text $it.Bad $e.Path); if ($script:done -gt $before) { Add-Leftover $e.Cmd }; continue }
        $key = if ($e.Kind -eq 'winlogon') { $wl } else { $e.Key }
        $regKey = ConvertTo-RegPath $key; $r++
        $regFile = Join-Path $backup ("startup-$r.reg")
        reg.exe export $regKey $regFile /y 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $regFile -PathType Leaf) -or -not ([IO.FileInfo]$regFile).Length) { Say "    SKIPPED $($it.Text): could not back up $regKey" 'Red'; $script:failed++; continue }
        if ($e.Kind -eq 'winlogon') {
            Do-It "Winlogon $($e.Name) = $($e.Default)" { Set-ItemProperty -LiteralPath $wl -Name $e.Name -Value $e.Default -Type String -ErrorAction Stop } { (Get-RegData $wl $e.Name) -eq $e.Default } "Set-ItemProperty -LiteralPath $(Q $wl) -Name $($e.Name) -Value $(Q $e.Old) -Type String"
        } else {
            # reg.exe, because PowerShell treats * and [ ] in a value name as wildcards
            Do-It "removed startup entry $($e.Name)" { if ($e.Name) { reg.exe delete $regKey /v $e.Name /f } else { reg.exe delete $regKey /ve /f } } { $null -eq (Get-RegData $key $e.Name) } "reg.exe import $(Q $regFile)"
        }
        if ($script:done -gt $before) { Add-Leftover $e.Cmd }
    }
}

# ---------------------------------------------------------------- tasks
if (Want 'tasks') {
    Step 'TASKS: scheduled tasks that are not part of Windows'
    $coreRx = '(?i)(^|\\)(wininit|csrss|smss|lsass|services|winlogon|svchost)(\.exe)?$'   # never launched by a task; wininit = instant blue screen
    $list = @(); $normal = 0
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $acts = @($t.Actions | Where-Object { $_.Execute })
        $line = ($acts | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | '
        if (-not $line) { $line = '(no program: a COM object)' }
        if ($line -match $engineRx) { continue }
        $inMs = $t.TaskPath -like '\Microsoft\*'
        $why = ''
        foreach ($a in $acts) {
            $exe = [Environment]::ExpandEnvironmentVariables($a.Execute).Trim('"'); $arg = "$($a.Arguments)"
            # Built-in tasks that run a .cmd from System32 through cmd (Software Inventory Logging: silcollector.cmd) are normal
            if ($inMs -and $exe -match '(?i)(^|\\)cmd(\.exe)?$' -and $arg -match '(?i)^(/d\s+)?/c\s+(%systemroot%|%windir%|C:\\Windows)\\system32\\[\w-]+\.cmd(\s+\w+)*\s*$') { continue }
            if ($exe -match $coreRx) { $why = 'starts a core Windows process: blue screen' }
            elseif ("$exe $arg" -match '(?i)(^|\\|\s)(shutdown(\.exe)?\s+.*[/-][srplf]\b|logoff(\.exe)?\b|tsdiscon|Stop-Computer|Restart-Computer)') { $why = 'shuts down or signs off the server' }
            elseif ($exe -match $badDirRx -or $arg -match $badDirRx) { $why = 'runs from a public or temporary folder' }
            elseif ($exe -match '(?i)(^|\\)(powershell|pwsh|cmd|mshta|wscript|bitsadmin|certutil|nc|nc64|ncat)(\.exe)?$' -or $arg -match '(?i)-enc(odedcommand)?\b|frombase64string|downloadstring|downloadfile|\biex\b|invoke-expression') { $why = 'runs a shell or script' }
            elseif ($inMs -and $exe -match '(?i)\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd)$' -and -not (Test-Known $exe)) { $why = 'starts a script directly' }      # System Hardening 9: fun.vbs and wun.vbs
            elseif (-not $inMs -and $exe -match $shellRx) { $why = 'runs a shell or script' }
            # New York Times: Desktop Goose. Chocolate Factory: netcat with a Windows-like name, started by a task hidden inside \Microsoft\Windows\
            elseif ($exe -match '(?i)^C:\\Windows\\' -and -not $(if ($inMs) { (Test-Known $exe) -or -not (Test-Path -LiteralPath $exe) } else { Test-Signed $exe 'Microsoft' })) { $why = 'a program in the Windows folder that is not from Microsoft' }
        }
        if ($inMs -and -not $why) { continue }   # hundreds of built-in tasks
        $word = Get-KeepWord @($t.TaskName)
        if ($word) { Say "    keep: $($t.TaskPath)$($t.TaskName)  (-Keep $word)" 'DarkGray'; continue }
        if (-not $why -and $acts.Count -and @($acts | Where-Object { -not (Test-Signed ([Environment]::ExpandEnvironmentVariables($_.Execute).Trim('"'))) }).Count -eq 0) { $normal++; continue }
        $list += New-Entry "$($t.TaskPath)$($t.TaskName)  [$($t.State)] -> $line$(if ($why) { "   ($why)" })" ([bool]$why) @{ Task = $t; Cmd = $line }
    }
    foreach ($it in $list) { if ($it.Bad) { Show-Script $it.Data.Cmd } }
    if ($normal) { Say "    $normal signed task(s) from Microsoft, Google, Mozilla or VMware not listed" 'DarkGray' }
    $x = 0
    foreach ($it in @(Pick $list 'Delete')) {
        $t = $it.Data.Task; $x++; $before = $script:done
        $tn = $t.TaskName; $tp = $t.TaskPath
        $xml = Join-Path $backup "task-$x.xml"
        try { Export-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction Stop | Set-Content -LiteralPath $xml -Encoding Unicode -ErrorAction Stop; if (-not ([IO.FileInfo]$xml).Length) { throw 'Empty task backup' } } catch { Say "    SKIPPED ${tp}${tn}: could not back it up - $($_.Exception.Message)" 'Red'; $script:failed++; continue }
        Do-It "deleted task $tp$tn" { Stop-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName $tn -TaskPath $tp -Confirm:$false -ErrorAction Stop } `
              { -not (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -eq $tn -and $_.TaskPath -eq $tp }) } "Register-ScheduledTask -TaskName $(Q $tn) -TaskPath $(Q $tp) -Xml (Get-Content -LiteralPath $(Q $xml) -Raw) -Force"
        if ($script:done -gt $before) { $script:ranThings = $true; Add-Leftover $it.Data.Cmd }
    }
}
if (Want 'startup') {
    Step 'WMI: commands Windows runs when something happens (hidden, in no startup list)'
    # Chocolate Factory: a password stealer that started a few minutes after every restart. A clean Windows has none of these.
    $ns = 'root\subscription'; $list = @(); $binds = @(Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue)
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($c in @(Get-WmiObject -Namespace $ns -Class $cls -ErrorAction SilentlyContinue)) {
            $mine = @($binds | Where-Object { "$($_.Consumer)" -like "*$cls.Name=`"$($c.Name)`"*" })
            $what = if ($cls -eq 'CommandLineEventConsumer') { "$($c.CommandLineTemplate)".Trim(); if (-not $c.CommandLineTemplate) { $c.ExecutablePath } } else { "$($c.ScriptingEngine) script $($c.ScriptFileName) $(("$($c.ScriptText)" -replace '\s+', ' ').Trim())" }
            $what = "$what".Trim(); if ("$($c.Name) $what" -match $engineRx) { continue }
            $word = Get-KeepWord @($c.Name, $what); if ($word) { Say "    keep: $($c.Name)  (-Keep $word)" 'DarkGray'; continue }
            $list += New-Entry "$($c.Name) -> $(if ($what.Length -gt 200) { $what.Substring(0, 200) + ' ...' } else { $what })$(if (-not $mine.Count) { '   (not connected to an event)' })" $true @{ Class = $cls; Name = $c.Name; Cmd = $what }
        }
    }
    foreach ($it in $list) { Show-Script $it.Data.Cmd }
    foreach ($it in @(Pick $list 'Delete')) {
        $cn = $it.Data.Name; $cls = $it.Data.Class; $before = $script:done
        $c = Get-WmiObject -Namespace $ns -Class $cls | Where-Object { $_.Name -eq $cn } | Select-Object -First 1
        $mine = @(Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | Where-Object { "$($_.Consumer)" -like "*$cls.Name=`"$cn`"*" })
        $fn = @($mine | ForEach-Object { if ("$($_.Filter)" -match '__EventFilter\.Name="(.+)"$') { $Matches[1] -replace '\\"', '"' } } | Select-Object -Unique)
        # the undo line builds the same objects again (Defender refuses it while its rule "Block persistence through WMI event subscription" is on, which Harden.ps1 sets)
        $props = if ($cls -eq 'CommandLineEventConsumer') { 'CommandLineTemplate', 'ExecutablePath', 'WorkingDirectory' } else { 'ScriptingEngine', 'ScriptText', 'ScriptFileName', 'KillTimeout' }
        $u = "`$c = Set-WmiInstance -Namespace $ns -Class $cls -Arguments @{ Name = $(Q $cn)$(foreach ($p in $props) { $v = $c.$p; if ($null -ne $v -and "$v" -ne '') { "; $p = $(if ($v -is [bool]) { "`$$v" } elseif ($v -is [string]) { Q ($v -replace '[\r\n]+', ' ') } else { $v })" } }) }"
        foreach ($f in $fn) { $fo = Get-WmiObject -Namespace $ns -Class __EventFilter | Where-Object { $_.Name -eq $f } | Select-Object -First 1; if ($fo) { $u += "; `$f = Set-WmiInstance -Namespace $ns -Class __EventFilter -Arguments @{ Name = $(Q $f); EventNamespace = $(Q "$($fo.EventNamespace)"); QueryLanguage = 'WQL'; Query = $(Q ("$($fo.Query)" -replace '[\r\n]+', ' ')) }; Set-WmiInstance -Namespace $ns -Class __FilterToConsumerBinding -Arguments @{ Filter = `$f; Consumer = `$c }" } }
        Do-It "deleted the WMI trigger $cn" {
            $mine | ForEach-Object { $_.Delete() }; $c.Delete()
            $left = @(Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | ForEach-Object { "$($_.Filter)" })
            foreach ($f in $fn) { if (-not @($left | Where-Object { $_ -like "*Name=`"$f`"*" }).Count) { Get-WmiObject -Namespace $ns -Class __EventFilter | Where-Object { $_.Name -eq $f } | ForEach-Object { $_.Delete() } } }
        } { -not (Get-WmiObject -Namespace $ns -Class $cls | Where-Object { $_.Name -eq $cn }) } $u
        if ($script:done -gt $before) { $script:ranThings = $true; Add-Leftover $it.Data.Cmd }
    }
}
if ($script:leftover.Count) {
    Step 'LEFTOVERS: the programs those startup entries and tasks were running'
    Remove-PickedFiles (Pick @($script:leftover | Where-Object { (Test-Path -LiteralPath $_) -and -not (Get-KeepPath $_) -and -not (Get-KeepWord @($_)) } | ForEach-Object { New-Entry ("{0,9:N0} KB  {1}" -f ((New-Object IO.FileInfo $_).Length / 1KB), $_) $true $_ }) 'Remove')
}

# ---------------------------------------------------------------- services
# Never offered, whatever the README says: Windows, updates, scoring or Active Directory stop working without them
$neverStop = @('EventLog', 'MpsSvc', 'BFE', 'WinDefend', 'WdNisSvc', 'MDCoreSvc', 'Sense', 'RpcSs', 'RpcEptMapper', 'DcomLaunch', 'SamSs', 'Dnscache', 'LanmanWorkstation', 'LanmanServer', 'W32Time', 'wuauserv', 'BITS', 'CryptSvc', 'Winmgmt', 'Schedule', 'PlugPlay', 'ProfSvc', 'gpsvc', 'nsi', 'Dhcp')
if ($isDC) { $neverStop += 'NTDS', 'ADWS', 'Kdc', 'Netlogon', 'DFSR', 'Dfs', 'IsmServ', 'DNS', 'NtFrs' }
$coreWords = @{ 'DNS' = @('dns'); 'NTDS' = @('ad', 'ad ds', 'adds', 'active directory', 'ldap', 'domain controller'); 'Kdc' = @('kerberos'); 'LanmanServer' = @('smb', 'file share', 'file shares', 'file sharing'); 'W32Time' = @('ntp') }
# Name = label, -Keep words, $true = risky enough to list even when it is stopped
$catalog = [ordered]@{
    'TlntSvr' = @('Telnet server', @('telnet'), $true); 'RemoteRegistry' = @('Remote Registry', @('remoteregistry'), $true); 'SNMP' = @('SNMP', @('snmp'), $true); 'simptcp' = @('Simple TCP/IP', @('simptcp'), $true)
    'FTPSVC' = @('IIS FTP server', @('ftp', 'iis ftp'), $true); 'MSFTPSVC' = @('old IIS FTP server', @('ftp'), $true); 'FileZilla Server' = @('FileZilla FTP server', @('ftp', 'filezilla'), $true); 'filezilla-server' = @('FileZilla FTP server', @('ftp', 'filezilla'), $true)
    'W3SVC' = @('IIS web server', @('iis', 'web', 'http', 'https', 'www'), $false); 'WMSVC' = @('IIS remote management', @('iis', 'web'), $false); 'SMTPSVC' = @('IIS mail (SMTP)', @('smtp', 'mail', 'email'), $true); 'IISADMIN' = @('IIS 6 admin', @('iis', 'smtp'), $false)
    'Apache2.4' = @('Apache web server', @('apache', 'web', 'http', 'https'), $true); 'nginx' = @('nginx web server', @('web', 'http', 'https'), $true); 'MySQL' = @('MySQL', @('mysql', 'sql', 'database'), $true); 'MySQL80' = @('MySQL 8', @('mysql', 'sql', 'database'), $true)
    'MSSQLSERVER' = @('SQL Server', @('sql', 'mssql', 'database'), $true); 'SQLBrowser' = @('SQL Server Browser', @('sql', 'mssql'), $false)
    'TermService' = @('Remote Desktop', @('rdp', 'remote desktop', 'remotedesktop'), $false); 'sshd' = @('OpenSSH server', @('ssh', 'openssh', 'sftp'), $true); 'WinRM' = @('Windows Remote Management (Server Manager uses it)', @('winrm', 'remoting', 'server manager'), $false)
    'TeamViewer' = @('TeamViewer', @('teamviewer'), $true); 'AnyDesk' = @('AnyDesk', @('anydesk'), $true); 'tvnserver' = @('TightVNC', @('vnc'), $true); 'uvnc_service' = @('UltraVNC', @('vnc'), $true); 'vncserver' = @('RealVNC', @('vnc'), $true)
    'Spooler' = @('Print Spooler (PrintNightmare)', @('print', 'printer', 'printing', 'spooler'), $false); 'DHCPServer' = @('DHCP server', @('dhcp'), $false); 'DNS' = @('DNS server', @('dns'), $false); 'CertSvc' = @('AD Certificate Services', @('ca', 'certificate', 'certificates', 'adcs', 'pki'), $false)
    'WDSServer' = @('Windows Deployment Services', @('wds'), $false); 'NfsService' = @('NFS server', @('nfs'), $false); 'WINS' = @('WINS', @('wins'), $false); 'MSMQ' = @('Message Queuing (CVE-2023-21554)', @('msmq'), $false); 'RemoteAccess' = @('Routing and Remote Access', @('vpn', 'rras', 'routing'), $false)
    'SSDPSRV' = @('SSDP Discovery', @('ssdp', 'upnp'), $false); 'upnphost' = @('UPnP Device Host', @('upnp'), $false); 'SharedAccess' = @('Internet Connection Sharing', @('ics'), $false); 'WebClient' = @('WebDAV client', @('webdav'), $false); 'Fax' = @('Fax', @('fax'), $false)
    'NetTcpPortSharing' = @('Net.Tcp Port Sharing', @(), $false); 'TapiSrv' = @('Telephony', @(), $false); 'lfsvc' = @('Geolocation', @(), $false); 'RasMan' = @('Remote Access Connection Manager', @('vpn'), $false)
}
function Get-SuspiciousReason($svc) {
    $path = [string]$svc.PathName
    if (-not $path) { return '' }
    $exe = ((Split-Command $path).Exe) -replace '^(?i)\\SystemRoot\\', "$env:windir\" -replace '^(?i)system32\\', "$env:windir\System32\"
    if ($exe -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+\\(MsMpEng|NisSrv|MpDefenderCoreService)\.exe$') { return '' }   # Defender updates itself into ProgramData
    if ($exe -match $shellRx) { return 'runs a shell instead of a service program' }
    $dll = Get-RegData "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)\Parameters" 'ServiceDll'
    if ($dll -and $exe -notmatch '(?i)\\(svchost|lsass)\.exe$') { return 'a built-in service whose program was swapped' }
    if ($exe -match '(?i)\\(PSEXESVC|RemComSvc|paexec[^\\]*)\.exe$') { return 'remote-execution service (PsExec style)' }
    if ($exe -match '^(?i)C:\\Windows\\') {
        if ($exe -match '^(?i)C:\\Windows\\(System32|SysWOW64|Microsoft\.NET|servicing|ADWS|WinSxS)\\' -and $exe -notmatch '(?i)\\(Temp|drivers)\\') { return '' }
        if (Test-Signed $exe 'Microsoft') { return '' }
        return 'unsigned program in an unusual Windows folder'
    }
    if ($exe -match '^(?i)[A-Z]:\\Program Files') { return '' }
    if (Test-Signed $exe 'O=Microsoft Corporation') { return '' }   # e.g. the Azure guest agent in C:\WindowsAzure
    return 'runs from an unusual folder'
}
if (Want 'services') {
    Step 'SERVICES: keep only what the README needs'
    $list = @(); $idle = @()
    $inRdp = "$env:SESSIONNAME" -like 'RDP-*'
    $sharesPrinter = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue | Where-Object { ([int]$_.GetValue('Attributes', 0) -band 0x8) -ne 0 }).Count -gt 0
    foreach ($svc in @(Get-CimInstance Win32_Service)) {
        if ($neverStop -contains $svc.Name) {
            if ($coreWords.ContainsKey($svc.Name)) { $word = Get-KeepWord @() $coreWords[$svc.Name]; if ($word) { Say "    keep: $($svc.Name)  (never offered, with or without -Keep $word)" 'DarkGray' } }
            continue
        }
        if ($svc.PathName -match $engineRx -or $svc.Name -match $engineSvcRx -or $svc.DisplayName -match $engineSvcRx) { Say "    leave alone: $($svc.Name) looks like the SCORING ENGINE ($($svc.PathName))" 'DarkGray'; continue }
        if ($svc.StartMode -eq 'Disabled' -and $svc.State -eq 'Stopped') { continue }
        $entry = $null
        foreach ($cn in $catalog.Keys) { if ($cn -eq $svc.Name) { $entry = $catalog[$cn] } }
        if (-not $entry -and $svc.Name -like 'MSSQL$*') { $entry = @('SQL Server instance', @('sql', 'mssql', 'database'), $true) }
        $why = Get-SuspiciousReason $svc
        if (-not $entry -and -not $why) { continue }
        $label = if ($entry) { $entry[0] } else { $svc.DisplayName }
        $aliases = if ($entry) { $entry[1] } else { @() }
        $word = Get-KeepWord @($svc.Name, $svc.DisplayName) $aliases
        if ($word) { Say "    keep: $($svc.Name) ($label)  (-Keep $word)" 'DarkGray'; continue }
        if ($svc.Name -eq 'TermService' -and $inRdp) { Say '    TermService (Remote Desktop) not offered: you are connected through it right now' 'DarkGray'; continue }
        if (-not $why -and -not $entry[2] -and $svc.State -ne 'Running' -and $svc.StartMode -ne 'Auto') { $idle += $svc.Name; continue }
        $deps = @((Get-Service -Name $svc.Name -ErrorAction SilentlyContinue).DependentServices | Where-Object { $_ -and $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
        if ($svc.Name -eq 'RemoteRegistry' -and @((Get-RegData 'HKLM:\SYSTEM\CurrentControlSet\Services\Dfs' 'DependOnService')) -contains 'RemoteRegistry') { Say '    RemoteRegistry not offered: DFS Namespace (Group Policy files) waits for it. Harden.ps1 separates the two and then turns it off.' 'DarkGray'; continue }
        $list += New-Entry ("{0} ({1})  [{2}, {3}]{4}{5}" -f $svc.Name, $label, $svc.State, $svc.StartMode, $(if ($why) { "   ($why): $($svc.PathName)" }), $(if ($deps.Count) { "   also stops: $($deps -join ', ')" })) ([bool]$why -or ($svc.Name -eq 'Spooler' -and -not $sharesPrinter) -or ($entry -and $svc.Name -in 'TlntSvr', 'simptcp', 'RemoteRegistry', 'TeamViewer', 'AnyDesk', 'tvnserver', 'uvnc_service', 'vncserver')) $svc
    }
    if ($idle.Count) { Say "    not running and not automatic, so not listed: $($idle -join ', ')" 'DarkGray' }
    foreach ($it in @(Pick $list 'Stop and disable')) {
        $sn = $it.Data.Name; $before = $script:done
        $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$sn"
        $was = switch ($it.Data.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Disabled' } }
        $undo = "Set-Service -Name $(Q $sn) -StartupType $was"
        if ((Get-RegData $sk 'DelayedAutostart') -eq 1) { $undo += "; sc.exe config $(Q $sn) start= delayed-auto" }
        if ($it.Data.State -eq 'Running') { $undo += "; Start-Service -Name $(Q $sn)" }
        Do-It "stopped and disabled $sn" {
            Stop-Service -Name $sn -Force -ErrorAction SilentlyContinue
            try { Set-Service -Name $sn -StartupType Disabled -ErrorAction Stop }
            catch { Set-ItemProperty -LiteralPath $sk -Name Start -Value 4 -ErrorAction Stop }   # a planted permission can lock the service itself
        } { (Get-RegData $sk 'Start') -eq 4 -and (Get-Service -Name $sn).Status -eq 'Stopped' } $undo
        if ($it.Bad -and $script:done -gt $before) { $script:ranThings = $true }
    }
}

# ---------------------------------------------------------------- shares
if (Want 'shares') {
    Step 'SHARES: folders other computers can open'
    $defaults = '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|SYSVOL|NETLOGON)$'
    $broadRx  = '^(Everyone|BUILTIN\\Users|BUILTIN\\Guests|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\ANONYMOUS LOGON|.*\\Guest|.*\\Domain Users)$'
    function Get-ShareAllow([string]$n) { return @(Get-SmbShareAccess -Name $n -ErrorAction SilentlyContinue | Where-Object { "$($_.AccessControlType)" -eq 'Allow' }) }
    function Get-ShareUndo($share) {
        $cmd = "New-SmbShare -Name $(Q $share.Name) -Path $(Q $share.Path)"
        foreach ($pair in @('Full', 'FullAccess'), @('Change', 'ChangeAccess'), @('Read', 'ReadAccess')) {
            $who = @(Get-ShareAllow $share.Name | Where-Object { "$($_.AccessRight)" -eq $pair[0] } | ForEach-Object { Q $_.AccountName })
            if ($who.Count) { $cmd += " -$($pair[1]) $($who -join ',')" }
        }
        return $cmd
    }
    $list = @()
    foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
        if ($sh.Name -match $defaults -or $sh.Path -match $engineRx) { continue }
        if ($sh.Name -eq 'CertEnroll' -and (Get-Service CertSvc -ErrorAction SilentlyContinue)) { Say '    normal: CertEnroll (AD Certificate Services)' 'DarkGray'; continue }
        $word = Get-KeepWord @($sh.Name, $sh.Path)
        if ($word) { Say "    keep sharing: $($sh.Name)  (-Keep $word)" 'DarkGray'; continue }
        $list += New-Entry "$($sh.Name) -> $($sh.Path)  [$((Get-ShareAllow $sh.Name | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ', ')]" ($sh.Name.EndsWith('$')) $sh
    }
    foreach ($it in @(Pick $list 'Stop sharing (the folder and files stay)')) {
        $shn = $it.Data.Name; $undo = Get-ShareUndo $it.Data
        Do-It "stopped sharing $shn" { Remove-SmbShare -Name $shn -Force -ErrorAction Stop } { -not (Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $shn }) } $undo
    }
    Say ''; Say '  Shares that everyone can write to'
    $list = @()
    foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|[A-Z]\$|print\$)$' })) {
        foreach ($ac in @(Get-ShareAllow $sh.Name | Where-Object { "$($_.AccessRight)" -in 'Full', 'Change' -and $_.AccountName -match $broadRx })) {
            if ($sh.Name -eq 'SYSVOL' -and $ac.AccountName -like '*Authenticated Users') { continue }   # Windows default on a domain controller
            $list += New-Entry "$($sh.Name): $($ac.AccountName) has $($ac.AccessRight)   (will become read-only)" $true @{ Share = $sh; Who = $ac.AccountName; Right = "$($ac.AccessRight)" }
        }
    }
    foreach ($it in @(Pick $list 'Make read-only')) {
        $shn = $it.Data.Share.Name; $who = $it.Data.Who
        # Read access stays, so a share the README needs keeps opening. Everyone becomes Authenticated Users: no guests.
        $reader = if ($who -match '^(Everyone|.*\\ANONYMOUS LOGON|.*\\Guests?)$') { 'NT AUTHORITY\Authenticated Users' } else { $who }
        Do-It "$shn is read-only for $reader" {
            Revoke-SmbShareAccess -Name $shn -AccountName $who -Force -ErrorAction Stop | Out-Null
            if (-not (Get-ShareAllow $shn | Where-Object { $_.AccountName -eq $reader })) { Grant-SmbShareAccess -Name $shn -AccountName $reader -AccessRight Read -Force -ErrorAction Stop | Out-Null }
        } { -not (Get-ShareAllow $shn | Where-Object { $_.AccountName -eq $who -and "$($_.AccessRight)" -ne 'Read' }) -and @(Get-ShareAllow $shn).Count -gt 0 } "Grant-SmbShareAccess -Name $(Q $shn) -AccountName $(Q $who) -AccessRight $($it.Data.Right) -Force"
    }
}

# ---------------------------------------------------------------- hosts file
if (Want 'hosts') {
    Step 'HOSTS FILE: names this computer answers by itself instead of asking DNS'
    $hostsFile = "$env:windir\System32\drivers\etc\hosts"
    $dom = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain
    $ownRx = '(?i)^(localhost|.+\.localhost|' + [regex]::Escape($env:COMPUTERNAME) + '|' + [regex]::Escape($env:COMPUTERNAME) + '\..+)$'
    $insideRx = '(?i)\.(local|lan|internal|corp|home|test|intranet)$' + $(if ($dom -match '\.') { '|\.' + [regex]::Escape($dom) + '$' })
    # Blocking these keeps updates, antivirus or browser warnings from working
    $vendorRx = '(?i)(^|\.)(microsoft|windowsupdate|windows|msftncsi|msftconnecttest|office|live|bing|google|googleapis|gstatic|mozilla|firefox|mozilla\.net|virustotal|malwarebytes|avast|avg|kaspersky|eset|sophos|symantec|norton|mcafee|bitdefender|github|adobe|opera|brave|wireshark|7-zip|notepad-plus-plus|uscyberpatriot)\.'
    $list = @()
    foreach ($line in @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue)) {
        if ($line -notmatch '^\s*([0-9A-Fa-f:.%]+)\s+([^#]+)') { continue }
        $ip = $Matches[1]; $names = @($Matches[2].Trim() -split '\s+' | Where-Object { $_ }); $loop = $ip -match '^(127\.|0\.0\.0\.0$|::1?$)'
        $odd = @($names | Where-Object { $_ -notmatch $ownRx })
        if (-not $odd.Count -and $loop) { continue }   # localhost, and names like mail.localhost that a program added for itself
        $word = Get-KeepWord $names
        if ($word) { Say "    keep: $($line.Trim())  (-Keep $word)" 'DarkGray'; continue }
        $public = @($odd | Where-Object { $_ -match '\.' -and $_ -notmatch $insideRx })
        $bad = [bool](@($names | Where-Object { $_ -match $vendorRx }).Count -or (-not $loop -and $public.Count) -or (-not $loop -and $names -contains 'localhost'))
        $list += New-Entry "$ip  $($names -join ' ')   ($(if ($loop) { 'this computer cannot reach it' } else { "sends you to $ip instead of the real address" }))" $bad @($line)
    }
    if ($list.Count -gt 25) { $rest = @($list | Where-Object { -not $_.Bad }); $list = @($list | Where-Object { $_.Bad }); if ($rest.Count) { $list += New-Entry "ALL $($rest.Count) other entries, such as $($rest[0].Text)   (a long list is often a blocklist against ads, which is fine)" $false @($rest | ForEach-Object { $_.Data }) } }
    $picked = @(Pick $list 'Remove')
    if ($picked.Count) { Save-ConfigBackup $hostsFile (Join-Path $backup 'hosts') }
    foreach ($it in $picked) {
        $drop = @($it.Data); $short = ($it.Text -split '   ')[0]
        Do-It "removed from the hosts file: $short" {
            $fi = New-Object IO.FileInfo $hostsFile; $was = $fi.Attributes; $fi.Attributes = 'Normal'   # a planted read-only or hidden flag would block the change
            try { [IO.File]::WriteAllLines($hostsFile, [string[]]@(Get-Content -LiteralPath $hostsFile | Where-Object { $drop -notcontains $_ })) } finally { $fi.Attributes = $was }
            Clear-DnsClientCache -ErrorAction SilentlyContinue
        } { @(Get-Content -LiteralPath $hostsFile | Where-Object { $drop -contains $_ }).Count -eq 0 } "Add-Content -Force -LiteralPath $(Q $hostsFile) -Value $(($drop | ForEach-Object { Q $_ }) -join ',')"
    }
}

# ---------------------------------------------------------------- firewall rules
if (Want 'firewall') {
    Step 'FIREWALL: rules somebody added that let other computers in'
    if ("$((Get-Service MpsSvc -ErrorAction SilentlyContinue).Status)" -ne 'Running') { Say '    the firewall is not running: run Harden.ps1, restart, then come back with -Only firewall' 'Yellow' }
    else {
        $portWords = @{ '3389' = @('rdp', 'remote desktop'); '22' = @('ssh', 'sftp'); '21' = @('ftp'); '80' = @('web', 'http', 'iis'); '443' = @('web', 'https', 'iis'); '53' = @('dns'); '25' = @('smtp', 'mail'); '445' = @('smb', 'file sharing'); '3306' = @('mysql', 'sql'); '1433' = @('sql', 'mssql'); '5900' = @('vnc'); '389' = @('ldap', 'ad', 'active directory') }
        $list = @(); $normal = 0
        foreach ($fr in @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue | Where-Object { -not $_.Group -or $_.Group -notlike '@*' })) {
            $path = [Environment]::ExpandEnvironmentVariables([string]($fr | Get-NetFirewallApplicationFilter).Program); $noProg = $path -in '', 'Any', 'System'
            $pf = $fr | Get-NetFirewallPortFilter; $ports = @($pf.LocalPort | ForEach-Object { "$_" }); $anyPort = -not $ports.Count -or $ports -contains 'Any'
            $sv = [string]($fr | Get-NetFirewallServiceFilter).Service; $from = @(($fr | Get-NetFirewallAddressFilter).RemoteAddress) -join ','
            if ($path -match $engineRx) { continue }
            $why = ''; $note = ''
            if ($noProg -and $sv -in '', 'Any' -and $anyPort -and "$($pf.Protocol)" -in 'Any', 'TCP', 'UDP') { if ($from -in '', 'Any') { $why = 'opens EVERY port to everyone' } else { $note = "opens every port to $from" } }
            elseif (@($ports | Where-Object { $_ -in '23', '1337', '4444', '4445', '5555', '6666', '6667', '12345', '31337' }).Count) { $why = 'a port that Telnet or backdoors use' }
            elseif (-not $noProg -and ($path -match $shellRx -or $path -match $badDirRx)) { $why = 'for a shell, or a program in a public or temporary folder' }
            elseif (-not $noProg -and -not (Test-Path -LiteralPath $path)) { $note = 'the program does not exist any more' }
            elseif (-not $noProg -and (Test-Signed $path)) { $normal++; continue }
            $words = @($ports | Where-Object { $portWords.ContainsKey($_) } | ForEach-Object { $portWords[$_] })
            $word = if ($why) { if ($Keep -contains $fr.DisplayName) { $script:keepUsed[$fr.DisplayName] = $true; $fr.DisplayName } } else { Get-KeepWord @($fr.DisplayName, $path) $words }   # a rule called "DNS helper" that opens everything is not DNS
            if ($word) { Say "    keep: $($fr.DisplayName)  (-Keep $word)" 'DarkGray'; continue }
            $list += New-Entry "$($fr.DisplayName)  [$($pf.Protocol) port $($ports -join ','), profile $($fr.Profile)]$(if (-not $noProg) { " $path" })$(if ($why -or $note) { "   ($why$note)" })" ([bool]$why) $fr
        }
        if ($normal) { Say "    $normal rule(s) for signed Microsoft, Google, Mozilla or VMware programs not listed" 'DarkGray' }
        foreach ($it in @(Pick $list 'Turn off')) {
            $rn = $it.Data.Name
            Do-It "firewall rule off: $($it.Data.DisplayName)" { Disable-NetFirewallRule -Name $rn -ErrorAction Stop } { "$((Get-NetFirewallRule -Name $rn).Enabled)" -eq 'False' } "Enable-NetFirewallRule -Name $(Q $rn)"
        }
    }
}

# ---------------------------------------------------------------- web sites
# What a web address answers right now: the HTTP status number, or 0 with the reason when nothing answers
function Get-WebAnswer([string]$url, [string]$hostName) {
    try {
        $rq = [Net.HttpWebRequest]::Create($url); $rq.Timeout = 10000; $rq.Proxy = $null; $rq.AllowAutoRedirect = $false; $rq.UserAgent = 'local check'; if ($hostName) { $rq.Host = $hostName }
        $rs = $rq.GetResponse(); $code = [int]$rs.StatusCode; $rs.Close(); return @{ Code = $code; Text = "$code" }
    } catch {
        $we = $_.Exception; while ($we -and $we -isnot [Net.WebException]) { $we = $we.InnerException }
        if ($we -and $we.Response) { $code = [int]([Net.HttpWebResponse]$we.Response).StatusCode; $we.Response.Close(); return @{ Code = $code; Text = "$code" } }
        return @{ Code = 0; Text = "no answer ($($_.Exception.GetBaseException().Message))" }
    }
}
function Get-SiteAddresses($site) {   # http bindings look like *:80:  or  10.0.0.5:8080:www.example.com
    foreach ($bd in @($site.Bindings.Collection | Where-Object { $_.protocol -eq 'http' })) {
        if ([string]$bd.bindingInformation -match '^(.*):(\d+):([^:]*)$') { @{ Url = "http://$(if ($Matches[1] -in '*', '', '0.0.0.0') { 'localhost' } else { $Matches[1] }):$($Matches[2])/"; HostName = $Matches[3] } }
    }
}
function Get-BroadWrite([string]$p) {   # rules set on this folder itself that let ordinary users or guests change files
    $broad = 'S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-32-546', 'S-1-5-7', 'S-1-5-4', 'S-1-5-17'
    return @((Get-Item -LiteralPath $p -Force).GetAccessControl('Access').GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
        "$($_.AccessControlType)" -eq 'Allow' -and $broad -contains $_.IdentityReference.Value -and ((([int64]$_.FileSystemRights) -band 0x116) -eq 0x116 -or (([int64]$_.FileSystemRights) -band 0x50000000) -ne 0) })   # Write, or generic write / all
}
function Get-SitesUp { $up = @(); foreach ($s in @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue)) { foreach ($ad in Get-SiteAddresses $s) { $an = Get-WebAnswer $ad.Url $ad.HostName; if ($an.Code -ge 200 -and $an.Code -lt 400) { $up += "$($s.Name) $($ad.Url) $($ad.HostName)".Trim() } } }; return $up }
function Test-Tls([int]$port) {
    try { $tc = New-Object Net.Sockets.TcpClient 'localhost', $port
          try { $ss = New-Object Net.Security.SslStream $tc.GetStream(), $false, ([Net.Security.RemoteCertificateValidationCallback] { $true }); $ss.AuthenticateAsClient('localhost'); return $ss.IsAuthenticated } finally { $tc.Close() } } catch { return $false }
}
$certName = "CP-Cleanup $stamp"
function New-OwnCert { $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, 'localhost' -CertStoreLocation Cert:\LocalMachine\My -ErrorAction Stop; $c.FriendlyName = $certName; return $c }
if (Want 'web') {
    Step 'WEB SITES: who can change the files, and HTTPS'
    if ("$((Get-Service W3SVC -ErrorAction SilentlyContinue).Status)" -ne 'Running') { Say '    IIS is not running here' 'Green' }
    else {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        $sites = @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue); $list = @(); $folders = [ordered]@{}
        if (Test-Path C:\inetpub) { $folders['C:\inetpub'] = $true }
        foreach ($s in $sites) {
            $root = [Environment]::ExpandEnvironmentVariables([string]$s.PhysicalPath).TrimEnd('\'); $http = [bool]@($s.Bindings.Collection | Where-Object { $_.protocol -like 'http*' }).Count
            if ($root -and (Test-Path -LiteralPath $root) -and $root -notmatch '^[A-Za-z]:$') { $folders[$root] = [bool]($folders[$root]) -or $http }
        }
        foreach ($p in $folders.Keys) {
            $rules = @(Get-BroadWrite $p); if (-not $rules.Count) { continue }
            $word = Get-KeepWord @($p); if ($word) { Say "    keep: $p  (-Keep $word)" 'DarkGray'; continue }
            $who = @($rules | ForEach-Object { try { $_.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $_.IdentityReference.Value } } | Select-Object -Unique) -join ', '
            $list += New-Entry "${p}: $who may change the files   (they can only read afterwards$(if (-not $folders[$p]) { '; FTP uploads stop' }))" $folders[$p] @{ Fix = 'acl'; Path = $p }
        }
        $busy443 = [bool]@($sites | ForEach-Object { $_.Bindings.Collection } | Where-Object { $_.protocol -eq 'https' }).Count -or [bool]@(Get-NetTCPConnection -LocalPort 443 -State Listen -ErrorAction SilentlyContinue).Count
        # Port 443 can go to one site only, so the main site (the one on port 80) comes first.
        $mainFirst = @($sites | Sort-Object @{ Expression = { if (@($_.Bindings.Collection | Where-Object { $_.protocol -eq 'http' -and [string]$_.bindingInformation -match ':80:$' }).Count) { 0 } else { 1 } } }, @{ Expression = { [int]$_.Id } }); $to443 = ''
        foreach ($s in $mainFirst) {
            $hb = @($s.Bindings.Collection | Where-Object { $_.protocol -eq 'http' })
            if (-not $hb.Count -or [string]$s.State -ne 'Started' -or @($s.Bindings.Collection | Where-Object { $_.protocol -eq 'https' }).Count) { continue }
            if ($busy443 -or @($hb | Where-Object { [string]$_.bindingInformation -match ':$' }).Count -eq 0) { Say "    $($s.Name): no HTTPS. Add it by hand: IIS Manager > the site > Bindings ($(if ($to443) { "port 443 goes to $to443" } else { 'port 443 is taken, or the site needs its own host name' }))" 'Yellow'; continue }
            $list += New-Entry "$($s.Name): no HTTPS   (adds port 443 with a self-signed certificate; http keeps working)" $false @{ Fix = 'https'; Site = $s.Name }; $busy443 = $true; $to443 = $s.Name
        }
        $picked = @(Pick $list 'Fix'); $up = @(if ($picked.Count) { Get-SitesUp })
        foreach ($it in $picked) {
            if ($it.Data.Fix -eq 'acl') {
                $p = $it.Data.Path; $old = (Get-Item -LiteralPath $p -Force).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access')
                Do-It "$p can no longer be changed by everyone" {
                    $item = Get-Item -LiteralPath $p -Force; $acl = $item.GetAccessControl('Access')
                    foreach ($r in Get-BroadWrite $p) { $acl.RemoveAccessRuleSpecific($r); $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($r.IdentityReference, [Security.AccessControl.FileSystemRights]'ReadAndExecute, Synchronize', $r.InheritanceFlags, $r.PropagationFlags, 'Allow'))) }
                    $item.SetAccessControl($acl)
                    $down = @($up | Where-Object { (Get-SitesUp) -notcontains $_ })
                    if ($down.Count) { $a0 = New-Object Security.AccessControl.DirectorySecurity; $a0.SetSecurityDescriptorSddlForm($old, 'Access'); $item.SetAccessControl($a0); throw "the web site $($down[0]) stopped answering, so the old permissions were put back" }
                } { @(Get-BroadWrite $p).Count -eq 0 } "`$a = New-Object Security.AccessControl.DirectorySecurity; `$a.SetSecurityDescriptorSddlForm($(Q $old), 'Access'); (Get-Item -LiteralPath $(Q $p) -Force).SetAccessControl(`$a)"
            } else {
                $sn = $it.Data.Site
                Do-It "${sn}: HTTPS on port 443" { $c = New-OwnCert; New-WebBinding -Name $sn -Protocol https -Port 443 -ErrorAction Stop; (Get-WebBinding -Name $sn -Protocol https -Port 443).AddSslCertificate($c.Thumbprint, 'My'); Start-Sleep -Seconds 2 } { Test-Tls 443 } `
                      "Import-Module WebAdministration; Remove-WebBinding -Name $(Q $sn) -Protocol https -Port 443; Get-ChildItem Cert:\LocalMachine\My | Where-Object { `$_.FriendlyName -eq $(Q $certName) } | Remove-Item"
            }
        }
    }
}

# ---------------------------------------------------------------- ssh
if (Want 'ssh') {
    Step 'SSH: keys that sign in without a password, and unsafe settings'
    $sshCfg = "$env:ProgramData\ssh\sshd_config"; $list = @()
    foreach ($kf in @(Get-Item "$env:ProgramData\ssh\administrators_authorized_keys", 'C:\Users\*\.ssh\authorized_keys' -Force -ErrorAction SilentlyContinue)) {
        $whoKey = if ($kf.FullName -match '(?i)^C:\\Users\\([^\\]+)\\') { "the user $($Matches[1])" } else { 'ANY administrator' }
        foreach ($line in @(Get-Content -LiteralPath $kf.FullName -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' })) {
            $label = if ($line -match '(ssh-\S+|ecdsa-\S+|sk-\S+)\s+\S+\s+(.+)$') { $Matches[2].Trim() } else { 'a key without a name' }
            $list += New-Entry "key '$label' signs in as $whoKey   ($($kf.FullName))" $false @{ Fix = 'key'; File = $kf.FullName; Line = $line; Label = $label }
        }
    }
    if (Test-Path -LiteralPath $sshCfg) {
        foreach ($rule in @('PermitRootLogin', 'yes', 'no'), @('PermitEmptyPasswords', 'yes', 'no'), @('StrictModes', 'no', 'yes'), @('LogLevel', 'QUIET', 'INFO'), @('HostbasedAuthentication', 'yes', 'no'), @('PermitUserEnvironment', '(?!no\s*$)\S+', 'no'), @('PermitTunnel', 'yes', 'no'), @('GatewayPorts', 'yes', 'no')) {
            foreach ($line in @(Get-Content -LiteralPath $sshCfg | Where-Object { $_ -match "^\s*$($rule[0])\s+$($rule[1])\s*$" } | Select-Object -Unique)) { $list += New-Entry "$($line.Trim())   (will be: $($rule[0]) $($rule[2]))" $true @{ Fix = 'cfg'; File = $sshCfg; Line = $line; New = "$($rule[0]) $($rule[2])" } }
        }
        # The welcome text everybody sees before signing in (Chocolate Factory: it held an administrator's password)
        $bl = @(Get-Content -LiteralPath $sshCfg | Where-Object { $_ -match '^\s*Banner\s+\S' } | Select-Object -First 1)
        if ($bl.Count) {
            $bf = ($bl[0] -replace '^\s*Banner\s+', '').Trim().Trim('"') -replace '__PROGRAMDATA__', $env:ProgramData -replace '/', '\'
            if ($bf -notmatch '^none$' -and (Test-Path -LiteralPath $bf) -and "$(Get-Content -LiteralPath $bf -Raw)" -match '(?i)\b(pass(word|wd|phrase)?|pwd)\b|\b(login|user(name)?|credentials?)\s*[:=]') { $list += New-Entry "the welcome text $bf shows sign-in data   (will be a neutral text)" $true @{ Fix = 'banner'; File = $bf } }
        }
        # Who may write to sshd_config controls who can sign in
        $wide = @((Get-Acl -LiteralPath $sshCfg).Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.IdentityReference)" -match '^(Everyone|BUILTIN\\(Users|Guests)|NT AUTHORITY\\(Authenticated Users|INTERACTIVE|ANONYMOUS LOGON))$' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership' })
        if ($wide.Count) { $list += New-Entry "$(@($wide | ForEach-Object { "$($_.IdentityReference)" } | Select-Object -Unique) -join ', ') may change $sshCfg   (will be: only administrators)" $true @{ Fix = 'acl'; File = $sshCfg } }
    } elseif (-not $list.Count) { Say '    no OpenSSH server settings here' 'Green' }
    $picked = @(Pick $list 'Fix')
    foreach ($it in $picked) {
        $f = $it.Data.File; $old = $it.Data.Line
        if ($it.Data.Fix -eq 'key') {
            Do-It "removed the SSH key '$($it.Data.Label)'" { [IO.File]::WriteAllLines($f, [string[]]@(Get-Content -LiteralPath $f | Where-Object { $_ -ne $old })) } { @(Get-Content -LiteralPath $f | Where-Object { $_ -eq $old }).Count -eq 0 } "Add-Content -LiteralPath $(Q $f) -Value $(Q $old)"
        } elseif ($it.Data.Fix -eq 'banner') {
            $keepB = Join-Path $backup 'ssh-banner-before.txt'; Save-ConfigBackup $f $keepB
            Do-It "SSH welcome text: neutral text in $f" { [IO.File]::WriteAllLines($f, [string[]]('This computer is for authorized use only.', 'Activity may be monitored and recorded.')) } { "$(Get-Content -LiteralPath $f -Raw)" -like 'This computer is for authorized use only*' } "Copy-Item -LiteralPath $(Q $keepB) -Destination $(Q $f) -Force"
        } elseif ($it.Data.Fix -eq 'acl') {
            $was = (Get-Item -LiteralPath $f).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'); $safe = 'D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)'
            Do-It "sshd_config: only administrators can change it" { $a = New-Object Security.AccessControl.FileSecurity; $a.SetSecurityDescriptorSddlForm($safe, 'Access'); (Get-Item -LiteralPath $f).SetAccessControl($a) } { (Get-Item -LiteralPath $f).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access') -notmatch ';;;(WD|BU|AN|BG|IU)\)' } "`$a = New-Object Security.AccessControl.FileSecurity; `$a.SetSecurityDescriptorSddlForm($(Q $was), 'Access'); (Get-Item -LiteralPath $(Q $f)).SetAccessControl(`$a)"
        } else {
            $nw = $it.Data.New
            Do-It "sshd_config: $nw" { [IO.File]::WriteAllLines($f, [string[]]@(Get-Content -LiteralPath $f | ForEach-Object { if ($_ -eq $old) { $nw } else { $_ } })) } { $t = @(Get-Content -LiteralPath $f); $t -contains $nw -and $t -notcontains $old } "[IO.File]::WriteAllLines($(Q $f), [string[]]@(Get-Content -LiteralPath $(Q $f) | ForEach-Object { if (`$_ -ceq $(Q $nw)) { $(Q $old) } else { `$_ } }))"
        }
    }
    if (@($picked | Where-Object { $_.Data.Fix -eq 'cfg' }).Count -and "$((Get-Service sshd -ErrorAction SilentlyContinue).Status)" -eq 'Running') { Do-It 'restarted the SSH server with the new settings' { Restart-Service sshd -ErrorAction Stop } { "$((Get-Service sshd).Status)" -eq 'Running' } 'Restart-Service sshd' }
}

# ---------------------------------------------------------------- ftp
if (Want 'ftp') {
    Step 'FTP: IIS FTP sites'
    $ftp = Get-Service FTPSVC -ErrorAction SilentlyContinue
    if (-not $ftp) { Say '    IIS FTP is not installed' 'Green' }
    elseif ($ftp.StartType -eq 'Disabled') { Say '    IIS FTP is disabled, nothing to secure' 'Green' }
    else {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        function Get-IisValue([string]$sitePath, [string]$prop) { $v = Get-ItemProperty $sitePath -Name $prop -ErrorAction SilentlyContinue; if ($null -ne $v -and $v.PSObject.Properties['Value']) { return $v.Value }; return $v }
        function Get-FtpWriteRules([string]$siteName) { return @(Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.ftpServer/security/authorization/add' -ErrorAction SilentlyContinue | Where-Object { "$($_.accessType)" -eq 'Allow' -and "$($_.permissions)" -match 'Write' -and "$($_.users)" -in '*', '?' }) }
        $auth = 'ftpServer.security.authentication.anonymousAuthentication.enabled'; $ssl = 'ftpServer.security.ssl.controlChannelPolicy'; $sslData = 'ftpServer.security.ssl.dataChannelPolicy'
        $list = @()
        foreach ($site in @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue)) {
            if (-not @($site.Bindings.Collection | Where-Object { $_.protocol -eq 'ftp' }).Count) { continue }
            $sp = "IIS:\Sites\$($site.Name)"
            if ((Get-IisValue $sp $auth) -and (Get-KeepWord @() @('anonymous', 'anonymous ftp', 'ftp anonymous'))) { Say "    keep: $($site.Name) anonymous login  (-Keep anonymous)" 'DarkGray' }
            elseif (Get-IisValue $sp $auth) { $list += New-Entry "$($site.Name): anonymous login is ON   (will be turned off)" $true @{ Fix = 'anon'; Site = $site.Name } }
            foreach ($rule in Get-FtpWriteRules $site.Name) { $list += New-Entry "$($site.Name): '$($rule.users)' may WRITE   (will become read-only)" $true @{ Fix = 'write'; Site = $site.Name; User = "$($rule.users)"; Old = "$($rule.permissions)" } }
            if ("$(Get-IisValue $sp $ssl)" -notin 'SslRequire', '1') {
                if (Get-IisValue $sp 'ftpServer.security.ssl.serverCertHash') { $list += New-Entry "$($site.Name): encryption is optional   (will be required; old FTP clients stop working)" $false @{ Fix = 'ssl'; Site = $site.Name } }
                else { Say "    $($site.Name): encryption is not required, and the site has no certificate yet. Add one first: IIS Manager > the site > FTP SSL Settings" 'Yellow' }
            }
            if ("$(Get-IisValue $sp 'ftpServer.logFile.enabled')" -eq 'False') { $list += New-Entry "$($site.Name): logging is OFF   (will be turned on)" $true @{ Fix = 'log'; Site = $site.Name } }
        }
        $picked = @(Pick $list 'Fix')
        $config = "$env:windir\System32\inetsrv\config\applicationHost.config"
        if ($picked.Count) { Save-ConfigBackup $config (Join-Path $backup 'applicationHost.config') }
        # Each undo reverses only its own setting. The copy of applicationHost.config is a last resort: it would also undo later IIS fixes.
        $load = 'Import-Module WebAdministration; '
        $sslNumber = @{ 'SslAllow' = 0; 'SslRequire' = 1; 'SslRequireCredentialsOnly' = 2; 'SslDeny' = 2 }
        foreach ($it in $picked) {
            $sn = $it.Data.Site; $sp = "IIS:\Sites\$sn"
            switch ($it.Data.Fix) {
                'anon'  { Do-It "${sn}: anonymous login off" { Set-ItemProperty $sp -Name $auth -Value $false -ErrorAction Stop } { -not (Get-IisValue $sp $auth) } "${load}Set-ItemProperty $(Q $sp) -Name $auth -Value `$true" }
                'ssl'   { $c0 = "$(Get-IisValue $sp $ssl)"; $d0 = "$(Get-IisValue $sp $sslData)"; if ($sslNumber.ContainsKey($c0)) { $c0 = $sslNumber[$c0] }; if ($sslNumber.ContainsKey($d0)) { $d0 = $sslNumber[$d0] }
                          Do-It "${sn}: encryption required" { Set-ItemProperty $sp -Name $ssl -Value 1 -ErrorAction Stop; Set-ItemProperty $sp -Name $sslData -Value 1 -ErrorAction Stop } { "$(Get-IisValue $sp $ssl)" -in 'SslRequire', '1' } "${load}Set-ItemProperty $(Q $sp) -Name $ssl -Value $c0; Set-ItemProperty $(Q $sp) -Name $sslData -Value $d0" }
                'log'   { Do-It "${sn}: logging on" { Set-ItemProperty $sp -Name ftpServer.logFile.enabled -Value $true -ErrorAction Stop } { "$(Get-IisValue $sp 'ftpServer.logFile.enabled')" -eq 'True' } "${load}Set-ItemProperty $(Q $sp) -Name ftpServer.logFile.enabled -Value `$false" }
                'write' { $fu = $it.Data.User; $ff = "system.ftpServer/security/authorization/add[@users='$fu']"
                          Do-It "${sn}: '$fu' is read-only" { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $sn -Filter $ff -Name permissions -Value 'Read' -ErrorAction Stop } { @(Get-FtpWriteRules $sn | Where-Object { "$($_.users)" -eq $fu }).Count -eq 0 } "${load}Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(Q $sn) -Filter $(Q $ff) -Name permissions -Value $(Q $it.Data.Old)" }
            }
        }
    }
}

if (Want 'ftp') {
    $fzDir = @("$env:ProgramData\filezilla-server", "$env:windir\System32\config\systemprofile\AppData\Local\filezilla-server") | Where-Object { Test-Path "$_\users.xml" } | Select-Object -First 1
    if ($fzDir) {
        Step 'FTP: FileZilla Server'
        $list = @(); $mountRx = '[ \t]*<mount_point\b(?=[^>]*\b(?:new_)?native_path="[A-Za-z]:(\\|/)?")[^>]*/>\r?\n?'      # a folder that is a whole drive
        foreach ($n in 'users.xml', 'groups.xml') {
            $x = "$fzDir\$n"; if (-not (Test-Path -LiteralPath $x)) { continue }
            foreach ($m in [regex]::Matches([IO.File]::ReadAllText($x), $mountRx)) { $list += New-Entry "a whole drive is shared: $([regex]::Match($m.Value, 'native_path="([A-Za-z]:[^"]*)"').Groups[1].Value) as $([regex]::Match($m.Value, 'tvfs_path="([^"]*)"').Groups[1].Value)   (will not be shared any more)" $true @{ File = $x; Old = $m.Value; New = ''; What = 'a whole drive is no longer shared' } }
        }
        if (Test-Path "$fzDir\settings.xml") {
            $t = [IO.File]::ReadAllText("$fzDir\settings.xml")
            foreach ($m in [regex]::Matches($t, '(?s)<listener>.*?</listener>')) { if ($m.Value -match '<tls_mode>0</tls_mode>') { $list += New-Entry "port $([regex]::Match($m.Value, '<port>(\d+)').Groups[1].Value) also accepts sign-ins without encryption   (will need encryption; old FTP clients stop working)" $false @{ File = "$fzDir\settings.xml"; Old = $m.Value; New = $m.Value.Replace('<tls_mode>0</tls_mode>', '<tls_mode>2</tls_mode>'); What = 'encryption required' } } }
            if ($t -match '<enabled_types>(\d+)</enabled_types>') { Say "    log level: $(switch ([int64]$Matches[1]) { 0 { 'off' } 15 { 'normal' } 31 { 'warning' } 63 { 'info' } 127 { 'debug' } 255 { 'verbose' } default { $_ } })   (Administer FileZilla Server > Server > Configure > Logging, if the README wants another one)" 'DarkGray' }
        }
        $fzSvc = Get-Service filezilla-server -ErrorAction SilentlyContinue
        # Changes one file while the server is stopped; the old file comes back when the server does not run afterwards
        $setFz = { param($file, $text) $on = $fzSvc -and "$((Get-Service filezilla-server).Status)" -eq 'Running'; if ($on) { Stop-Service filezilla-server -Force -ErrorAction Stop }
                   try { [IO.File]::WriteAllText($file, $text, (New-Object Text.UTF8Encoding $false)) } finally { if ($on) { Start-Service filezilla-server -ErrorAction Stop; Start-Sleep -Seconds 3 } }
                   if ($on -and "$((Get-Service filezilla-server).Status)" -ne 'Running') { throw 'FileZilla Server does not run any more' } }
        foreach ($it in @(Pick $list 'Fix')) {
            $f = $it.Data.File; $old = $it.Data.Old; $nw = $it.Data.New; $keepF = Join-Path $backup "filezilla-$([guid]::NewGuid().ToString('N'))-$(Split-Path $f -Leaf)"; Save-ConfigBackup $f $keepF
            Do-It "FileZilla Server: $($it.Data.What)" {
                $t = [IO.File]::ReadAllText($f); $t2 = $t.Replace($old, $nw); [void][xml]$t2
                try { & $setFz $f $t2 } catch { $e = $_.Exception.Message; & $setFz $f $t; throw "old settings put back: $e" }
            } { -not [IO.File]::ReadAllText($f).Contains($old) } "Stop-Service filezilla-server -Force -ErrorAction SilentlyContinue; Copy-Item -LiteralPath $(Q $keepF) -Destination $(Q $f) -Force; Start-Service filezilla-server -ErrorAction SilentlyContinue"
        }
    }
}

# ---------------------------------------------------------------- done
Step 'Finish'
if ($Apply) {
    Say "  $script:done change(s) made, $script:failed failed." 'Cyan'
    Say "  Log, backups and UNDO.txt: $backup" 'Cyan'
    if ($script:moved) { Say "  $script:moved file(s) moved to $backup\files. Keep each .origin file with the matching .removed file until recovery is no longer needed." 'Yellow' }
    if ($script:ranThings) { Say '  You removed a task or service that ran by itself. It may have switched settings back (firewall, Defender), so run Harden.ps1 once more.' 'Yellow' }
    Say '  Check the score report now. If points went DOWN, open UNDO.txt and undo the last changes.' 'Cyan'
} else {
    Say "  Preview only: $script:found item(s) listed, nothing changed. Run again with -Apply to choose what to fix." 'Cyan'
}
$unused = @($Keep | Where-Object { -not $script:keepUsed[$_] -and -not ($_ -match '\\' -and (Test-Path -LiteralPath $_)) })   # a real folder with nothing to protect in it is not a typo
if ($unused.Count -and $Only.Count -eq 0) { Say "  These -Keep words matched nothing here. Check the spelling: $($unused -join ', ')" 'Yellow' }
Say '  Still by hand: the rest of the Audit.ps1 report. For Firefox, Thunderbird and Windows updates run Update.ps1.' 'Cyan'
