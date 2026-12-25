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
    ssh        OpenSSH keys, unsafe settings, welcome text, who may change sshd_config
    ftp        IIS FTP sites: anonymous login, write access, SSL, logging;
               FileZilla Server: whole drives shared, sign-ins without encryption

  [!] = probably unwanted.   [?] = check it against the README.
  With -Apply you type the numbers to act on (1,3-5), or "flagged" for every [!],
  or just press Enter for none, and confirm once with y.

  It never offers a scoring engine, the README, forensics questions, or the
  services Windows or a domain controller needs.

  UNDO: review UNDO.txt in the CP-Cleanup-<time> folder on the Desktop.
  Commands are saved before changes. Review partial failures and undo in reverse
  order. File removal moves files to this folder.
  Two things cannot be undone: uninstalled software, and picked files that
  Defender blocks as malware (they are deleted, because nobody can move them).
  A task with a saved password is turned off instead of deleted, because its password
  cannot be saved. StrictModes in sshd_config is flagged only when no key file has loose permissions.
  Exit codes: 0 = done, 1 = something FAILED (the rest ran).

.USAGE
  Elevated PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Cleanup.ps1                          # preview, changes nothing
    .\Cleanup.ps1 -Apply                   # asks before each change
    .\Cleanup.ps1 -Apply -Keep iis,ftp,wireshark,'C:\Shares\Training'
    .\Cleanup.ps1 -Apply -Only tasks,startup
  -Keep         what the README says must stay. A word protects services (rdp, iis, ftp, ssh,
                sql, print, dhcp, dns, snmp, winrm ...), programs, tasks and shares by name or role.
                Tool names, file names and paths also protect matching files.
                Check exact names for suspicious tasks, services and startup items.
                "anonymous" keeps anonymous FTP login on: some READMEs require it.
  -Only         run only these areas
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
# Every item and every area handles its own errors. What still gets through ends only the area it happened in: it is shown and counted
# (exit code 1), and the next area runs. Before the work starts (no backup folder, unknown Windows) it stops the script.
$script:started = $false
trap {
    if (-not $script:started) { Write-Host "STOPPED: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). Nothing was changed." -ForegroundColor Red; exit 1 }
    Add-Failure "this area stopped early (line $($_.InvocationInfo.ScriptLineNumber))" $_
    continue
}
if (-not [Environment]::Is64BitProcess) { Write-Host 'Use 64-bit Windows PowerShell.' -ForegroundColor Red; exit 1 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }
$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ([int]$osInfo.ProductType -notin 1,2,3) { throw 'Unknown Windows role. Stopping before changes.' }
$isDC   = ([int]$osInfo.ProductType -eq 2)
if ([int]$osInfo.ProductType -eq 1 -and -not $Force) {
    Write-Host "This Cleanup.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation. Add -Force to run it anyway." -ForegroundColor Red
    exit 1
}

$areas = 'software', 'files', 'startup', 'tasks', 'services', 'shares', 'hosts', 'firewall', 'web', 'ssh', 'ftp'
$Keep  = @($Keep -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$Only  = @($Only -split '[,;\s]+' | Where-Object { $_ })
$wrong = @($Only | Where-Object { $_ -notin $areas })
if ($wrong.Count) { Write-Host "Unknown -Only area: $($wrong -join ', '). Use: $($areas -join ', ')" -ForegroundColor Red; exit 1 }
function Want([string]$area) { return ($Only.Count -eq 0 -or $Only -contains $area) }

$stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$desktop = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path -LiteralPath $desktop)) {
    # No Desktop (SYSTEM, or a planted profile): use this account's private data folder
    $desktop = [Environment]::GetFolderPath('LocalApplicationData')
    if ($desktop) { New-Item -ItemType Directory -Path $desktop -Force | Out-Null } elseif ($Apply) { throw 'No private folder for the recovery files.' } else { $desktop = $env:USERPROFILE }
}
$backup   = Join-Path $desktop "CP-Cleanup-$stamp"
$undoFile = Join-Path $backup 'UNDO.txt'
$script:logFile = $null
$script:done = 0; $script:failed = 0; $script:found = 0; $script:ranThings = $false; $script:restart = $false

# The CyberPatriot scoring client and community engines look like malware to a scanner. Never touch them. Some practice images have
# their own engine: System Hardening 9 runs C:\Scoring\nssm.exe as the service "Scoring Engine".
$engineRx = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|[A-Z]:\\(Program Files( \(x86\))?\\)?Scor(e|ing)([ _-]?(engine|client|server|report))?\\|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'
$engineSvcRx = '(?i)^(CCS ?Client|CSSClient|aeacus|phocus|magistrate|cyberpatriot.*|scoring[ _-]?(engine|client|service|server)?)$'
# Never offered: the README, forensics questions, scoring files, and what these scripts wrote
$neverRx = [regex]'(?i)\\CP-(Accounts|Audit|Backup|Cleanup|Recovery|new-passwords)|^C:\\cp(\.zip$|\\)|\\[^\\]*(readme|forensic|scoring ?report)[^\\]*$'
$shellRx  = '(?i)(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|nc|nc64|ncat)(\.exe)?$'
$badDirRx = '(?i)\\(Temp|PerfLogs)\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.(exe|com|scr)|\\AppData\\(Local|LocalLow|Roaming)\\[^\\]+\.(exe|com|scr)'
$scriptRx = '(?i)\.(bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|scr)("|\s|$)'

# ---------------------------------------------------------------- helpers
function Say([string]$t, [string]$c = 'Gray') {
    $t = $t -replace '(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|token|credential)\b\s*[:=]|(?:^|\s)[-/](?:password|credential)\s+|://[^/\s]+:).*','$1 [redacted]'
    Write-Host $t -ForegroundColor $c
    if ($script:logFile) { Add-Content -LiteralPath $script:logFile -Value $t -Encoding UTF8 }
}
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }
function Add-Failure([string]$what, $e) { $script:failed++; Say "    FAILED: $what - $($e.Exception.Message) The rest goes on." 'Red' }

# Only trusted role aliases are matched inside a README phrase. Incidental text
# in an untrusted command line must not hide a suspicious entry.
$script:keepUsed = @{}
function Get-KeepWord([string[]]$texts, [string[]]$aliases = @(), [switch]$Exact, [switch]$IncludeChildren) {
    $first = $null
    foreach ($word in $Keep) {
        $match = $texts -contains $word -or $aliases -contains $word
        if (-not $match -and $word -notmatch '[\\/]') {
            foreach ($alias in $aliases) {
                if ($alias -and $word -match "(?<![a-z0-9])$([regex]::Escape($alias))(?![a-z0-9])") { $match = $true; break }
            }
        }
        if (-not $match -and -not $Exact) {
            $rx = [regex]::Escape($word)
            if ($word.Length -lt 3) { $rx = "(?<![a-z0-9])$rx(?![a-z0-9])" }
            foreach ($t in $texts) {
                if ($t -and $t -match $rx) { $match = $true; break }
                if ($IncludeChildren -and $t -and $word.StartsWith(($t.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) { $match = $true; break }
            }
        }
        if ($match) { $script:keepUsed[$word] = $true; if (-not $first) { $first = $word } }
    }
    return $first
}
function Get-ToolAliases([string]$name) {
    if ($name -match '^(wireshark|tshark|dumpcap|npcap|winpcap)') { 'wireshark' }
    if ($name -match '^(nmap|zenmap|ncat|npcap|winpcap)') { 'nmap'; 'zenmap' }
}
function Get-KeptFile([string]$path) {
    $leaf = [IO.Path]::GetFileName($path)
    Get-KeepWord @($path, $leaf) @(Get-ToolAliases $leaf)
}
function Get-KeptShare($share) {
    Get-KeepWord @($share.Name, $share.Path) @('smb','file server','file sharing','file shares') -IncludeChildren
}
function Get-KeptSite($site) {
    $roles = @()
    foreach ($binding in $site.Bindings.Collection) {
        if ($binding.protocol -eq 'ftp') { $roles += 'ftp','ftps','anonymous','ftpsvc' }
        if ($binding.protocol -like 'http*') { $roles += 'web','http','https','www','w3svc' }
    }
    $root = [Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)
    Get-KeepWord @($site.Name, $root) ($roles + 'iis') -IncludeChildren
}
# -Keep iis or -Keep ftp keeps the service, not an unsafe permission. A site, share or folder that -Keep NAMES keeps its permissions too.
function Get-NamedKeep([string]$name, [string]$path) {
    $base = "$path".TrimEnd('\') + '\'
    foreach ($word in $Keep) {
        $w = $word.TrimEnd('\') + '\'
        if (($name -and $word -ieq $name) -or ($path -and $word -match '\\' -and ($base.StartsWith($w, [StringComparison]::OrdinalIgnoreCase) -or $w.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)))) { $script:keepUsed[$word] = $true; return $word }
    }
}
# Is the folder one of the protected ones, or inside one? (An empty root cannot be compared, so it counts as yes.)
function Test-ProtectedFolder([string]$folder, [string[]]$roots) {
    if (Get-KeepWord @($folder)) { return $true }
    $base = $folder.TrimEnd('\') + '\'
    foreach ($root in $roots) { if (-not $root -or $base.StartsWith(($root.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}
# A site or share makes its folder a protected one when -Keep names it, or a folder above it. A folder that only CONTAINS a kept folder
# (C$ contains every -Keep path) is not protected as a whole: the kept folder inside it is.
function Test-KeptRoot([string]$name, [string]$path) {
    $base = "$path".TrimEnd('\') + '\'
    return [bool]@($Keep | Where-Object { ($name -and $_ -ieq $name) -or ($path -and $_ -match '\\' -and $base.StartsWith(($_.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) }).Count
}
# Protected folders below this one. They get their own copy of today's permissions before the folder above them changes.
function Get-ProtectedChildren([string]$folder, [string[]]$roots) {
    $base = $folder.TrimEnd('\') + '\'
    return @($roots | Where-Object { $_ -and ($_.TrimEnd('\') + '\').StartsWith($base, [StringComparison]::OrdinalIgnoreCase) -and $_.TrimEnd('\') -ine $folder.TrimEnd('\') } | Select-Object -Unique)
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

# Journal before mutation. A failed check can mean a partial change.
function Do-It([string]$cpWhat, [scriptblock]$cpAction, [scriptblock]$cpCheck, [string]$cpUndo, [scriptblock]$cpRollback) {
    $labelText = $cpWhat -replace '[\r\n]', ' '
    if ($cpUndo) {
        try {
            if ($cpUndo -match '[\r\n]') { throw 'the undo command has more than one line.' }
            Add-Content -LiteralPath $undoFile -Value "# STARTED $labelText", $cpUndo -Encoding UTF8 -ErrorAction Stop
        } catch { Add-Failure "$cpWhat was not changed, because its undo line could not be written" $_; return }
    }
    try {
        $cpOut = & $cpAction 2>&1
        $cpFirst = $cpOut | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | Select-Object -First 1
        if ($cpFirst) { throw $cpFirst }
        $cpResult = @(& $cpCheck)
        if ($cpResult.Count -ne 1 -or -not $cpResult[0]) { throw 'verification failed' }
        $cpStatus = 'DONE'
        $script:done++
        Say "    done: $cpWhat" 'Green'
    } catch {
        $cpStatus = 'FAILED'
        $cpError = $_.Exception.Message
        if ($cpRollback) {
            try { & $cpRollback | Out-Null; $cpStatus = 'ROLLED BACK' }
            catch { $cpError += " - rollback failed: $($_.Exception.Message). Check UNDO.txt." }
        }
        $script:failed++
        Say "    FAILED: $cpWhat - $cpError ($cpStatus)" 'Red'
    }
    if ($cpUndo) {
        try { Add-Content -LiteralPath $undoFile -Value "# $cpStatus $labelText", '' -Encoding UTF8 -ErrorAction Stop }
        catch { Add-Failure "UNDO.txt does not say how this ended ($cpStatus)" $_ }
    }
}
function Q([string]$t) {
    # PowerShell reads curly single quotes as quotes too, so each of them is doubled as well. A line break cannot stand in a one-line undo command.
    if ($t -match '[\r\n]') { throw 'Its name has a line break, so no undo line can be written. Change it by hand.' }
    return "'" + ($t -replace "(['\u2018-\u201b])", '$1$1') + "'"
}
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
# Hides the password itself and nothing else: commands, arguments, paths, addresses and ports stay readable (forensics questions ask for them)
function Get-SafeLine([string]$text) {
    $quoted = '(?:(?:"[^"]*")+|(?:''[^'']*'')+)'      # "a""b" is one text in VBScript
    $value = "(?:$quoted|[^\s`"',;&|]+)"
    $h = '[hidden]'
    $path = '["'']?(?:[a-z]\w*:\\|\\\\[\w.-]+\\|%\w+%\\)'        # $passwordFile = 'C:\x.txt' says where to look
    $setting = '(?:-?\d{1,3}|(?<=\s)-?\d+|["'']?(?:true|false)["'']?)(?=[\s,;&|)]|$)'   # MinimumPasswordLength = 7, PasswordRequired=FALSE
    # script variables: strPassword = "x", $pw = 'x', $cred = 'x', set pw=x
    $text = $text -replace "(?i)((?<![\w-])[`$]?\w*(?:password|passwd|passphrase|pwd)(?!\w*(?:file|path|folder|dir)\d*\s*=)\w*\s*=\s*)(?!$path|$setting|[=`$(\[])$value", "`$1$h"
    $text = $text -replace "(?i)((?<![\w-])(?:[`$]\w*(?:pw|pass|creds?|credentials?|secret|token)|\w*_?(?:pw|creds?|credentials?|secret|token))\d*\s*=\s*)(?!$path)$quoted", "`$1$h"
    $text = $text -replace "(?i)(\bset\s+`"?\w*(?:pw|pass|cred|secret|token)\d*=)(?!$path|\[)[^`"&|\r\n]+", "`$1$h"
    $text = $text -replace "(?i)(\b(?:password|passwd|passphrase|pass|pwd|secret|api[_-]?key|token|credential|cpassword)\b[`"']?\s*[:=]\s*)(?!$path|\[hidden\])$value", "`$1$h"
    $text = $text -replace "(?i)((?:^|\s)(?:--?|/)(?:password|passwd|passphrase|pass|pwd|pw|rp|token|secret)\s+)(?![-/\[])$value", "`$1$h"
    $text = $text -replace "(?i)(\bp[sa]exec\S*\s.*?\s[-/]p\s+)(?!\[)$value", "`$1$h"
    $text = $text -replace "(?i)((?:^|\s)[-/]p\s+)(?!\d{1,5}(?:\s|`$))(?![-/\[])$value", "`$1$h"          # -p 4444 is a port
    $text = $text -replace "(?i)(\bConvertTo-SecureString\s+(?:-(?:AsPlainText|Force)\s+)*(?:-String\s+)?)(?![-`$(\[])$value", "`$1$h"
    $text = $text -replace "(?i)(\bnet1?(?:\.exe)?`"?\s+user\s+(?:`"[^`"]*`"|[^\s/]\S*)\s+)(?![/*\[])$value", "`$1$h"      # net user NAME PASSWORD
    $text = $text -replace "(?i)(\bnet1?(?:\.exe)?`"?\s+use\s+(?:\S:\s+|\*\s+)?\\\\\S+\s+)(?![/*\[])$value", "`$1$h"    # net use \\SERVER\SHARE PASSWORD
    $text = $text -replace "(?i)(\s/u(?:ser)?:$value\s+)(?![-/*\[&|>])$value", "`$1$h"
    return ($text -replace '(://[^/\s:@]+:)[^/\s@]+(@)', "`$1$h`$2")                                         # https://user:PASSWORD@host
}
# The first lines of a script. A password in them is hidden; it can be read in the file itself.
function Show-Script([string]$cmd) {
    foreach ($f in @(Get-CommandFiles $cmd | Where-Object { $_ -match '(?i)\.(bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf)$' } | Select-Object -First 1)) {
        Say "    inside ${f}:" 'DarkGray'
        foreach ($l in @(Get-Content -LiteralPath $f -TotalCount 40 -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -First 8)) { $l = Get-SafeLine $l; Say "        $(if ($l.Length -gt 160) { $l.Substring(0, 160) + ' ...' } else { $l })" 'DarkGray' }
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

# Name = label, -Keep words, $true = risky enough to list even when it is stopped
$catalog = [ordered]@{
    'TlntSvr' = @('Telnet server', @('telnet'), $true); 'RemoteRegistry' = @('Remote Registry', @('remoteregistry','remote registry'), $true); 'SNMP' = @('SNMP', @('snmp'), $true); 'simptcp' = @('Simple TCP/IP', @('simptcp'), $true)
    'FTPSVC' = @('IIS FTP server', @('ftp', 'iis ftp', 'ftps', 'anonymous'), $true); 'MSFTPSVC' = @('old IIS FTP server', @('ftp'), $true); 'FileZilla Server' = @('FileZilla FTP server', @('ftp', 'filezilla'), $true); 'filezilla-server' = @('FileZilla FTP server', @('ftp', 'filezilla'), $true)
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
function Get-UnverifiedKeep([string[]]$words, $roles) {
    $aliases = @('smb','file server','file sharing','file shares','anonymous','ftp anonymous','anonymous ftp','ftps','wireshark','nmap','zenmap')
    foreach ($role in $roles.Keys) { $aliases += $role; $aliases += $roles[$role][1] }
    foreach ($word in $words) {
        $known = $aliases -contains $word
        if (-not $known -and $word -notmatch '[\\/]') {
            foreach ($alias in $aliases) {
                if ($alias -and $word -match "(?<![a-z0-9])$([regex]::Escape($alias))(?![a-z0-9])") { $known = $true; break }
            }
        }
        if (-not $known) { $word }
    }
}

Say "CyberPatriot Cleanup.ps1  $(if ($Apply) { '(APPLY: asks before every change)' } else { '(PREVIEW: nothing will change)' })" 'Cyan'
if ($Keep.Count) { Say "Requested -Keep list: $($Keep -join ', ')" } else { Say 'No -Keep list given. Example: -Keep iis,ftp,wireshark   (whatever the README says must stay)' 'Yellow' }
$customKeep = @(Get-UnverifiedKeep $Keep $catalog)
if ($customKeep.Count) { Say "Check these custom names or paths before applying changes. They do not match a built-in role and may be misspelled: $($customKeep -join ', ')" 'Yellow' }
if ($Apply) {
    if ("$(Read-Host 'Have you answered the FORENSICS QUESTIONS and taken a snapshot? This can move the evidence. [y/N]')" -notmatch '^\s*(y|yes)\s*$') { Say 'Stopped. Nothing was changed.' 'Yellow'; exit 0 }
    if (-not $Keep.Count -and "$(Read-Host 'No -Keep protections supplied. Continue with manual review? [y/N]')" -notmatch '^\s*(y|yes)\s*$') { Say 'Stopped before changes.' 'Yellow'; exit 0 }
    New-Item -ItemType Directory -Path $backup -ErrorAction Stop | Out-Null
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in ([Security.Principal.WindowsIdentity]::GetCurrent().User),([Security.Principal.SecurityIdentifier]'S-1-5-18')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
    }
    Set-Acl -LiteralPath $backup -AclObject $acl -ErrorAction Stop
    $script:logFile = Join-Path $backup 'cleanup-log.txt'
    Set-Content -LiteralPath $undoFile -Value '# Undo in reverse order. Check STARTED or FAILED changes for partial effects first. Skip ROLLED BACK changes.', '' -Encoding UTF8 -ErrorAction Stop
}
$script:started = $true

# ---------------------------------------------------------------- software
# A program's whole folder goes to the backup folder, so a wrong pick can be put back
$script:folderNo = 0
$sharedDirRx = '(?i)\\(Common Files|Windows[^\\]*|ModifiableWindowsApps|Microsoft[^\\]*|Internet Explorer|VMware|dotnet|PowerShell|Reference Assemblies|MSBuild)$'   # folders of many programs or of Windows: never moved as a whole
function Test-InFolder([string]$path, [string]$folder) { return "$path".Trim('" ').StartsWith(($folder.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase) }
function Move-FolderToBackup([string]$path, [string]$what) {
    $dir = Join-Path $backup 'folders'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
    $script:folderNo++
    $to = Join-Path $dir ('{0:00} {1}' -f $script:folderNo, (Split-Path $path -Leaf))
    Do-It $what {
        foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { Test-InFolder $_.Path $path })) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500 }
        Move-Item -LiteralPath $path -Destination $to -Force -ErrorAction Stop
    } { -not (Test-Path -LiteralPath $path) -and (Test-Path -LiteralPath $to) } "Move-Item -LiteralPath $(Q $to) -Destination $(Q $path)"
}
# The services that run a program from this folder
function Get-FolderServices([string]$folder) { return @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName -and (Test-InFolder (Split-Command $_.PathName).Exe $folder) } | ForEach-Object { $_.Name }) }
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
        try {
            $bad = $prog.Name -match "(?i)$badWords"
            if (-not $bad -and ($prog.Publisher -match '(?i)^(Microsoft|VMware)' -or $prog.Name -eq 'VMware Tools' -or $prog.Hidden)) { continue }
            $word = Get-KeepWord @($prog.Name) (@(Get-ToolAliases $prog.Name) + @($progWords.Keys | Where-Object { $prog.Name -match "(?i)$_" } | ForEach-Object { $progWords[$_] }))
            if ($word) { Say "    keep: $($prog.Name)  (-Keep $word)" 'DarkGray'; continue }
            $list += New-Entry ("{0} {1}  ({2}){3}" -f $prog.Name, $prog.Version, $(if ($prog.Publisher) { $prog.Publisher } else { 'no publisher' }), $(if ($prog.Hidden) { '  HIDDEN from Settings > Apps' })) $bad $prog
        } catch { Add-Failure "could not look at $($prog.Name)" $_ }
    }
    foreach ($it in @(Pick $list 'Uninstall')) {
        try {
            $prog = $it.Data; $before = $script:done
            $own = "$($prog.Folder)".Trim('" ').TrimEnd('\'); if (-not $own -and $prog.Uninstall -and $prog.Uninstall -notmatch '(?i)msiexec') { try { $own = Split-Path (Split-Command $prog.Uninstall).Exe -Parent } catch { } }
            Do-It "uninstalled $($prog.Name)" { Uninstall-Program $prog } { -not (Test-Path -LiteralPath $prog.Key) } ''
            # Uninstallers leave files behind (Nmap on System Hardening 9 only counted as removed when its folder was gone too). Only for [!] programs with a folder of their own.
            if ($script:done -gt $before -and $it.Bad -and $own -match '(?i)^[A-Z]:\\Program Files( \(x86\))?\\[^\\]+$' -and $own -notmatch $sharedDirRx) {
                for ($w = 0; $w -lt 15 -and (Test-Path -LiteralPath $own); $w++) { Start-Sleep -Seconds 1 }
                if (Test-Path -LiteralPath $own) {
                    $usedBy = @(Get-Programs | Where-Object { (Test-InFolder "$($_.Folder)\" $own) -or (Test-InFolder (Split-Command $_.Uninstall).Exe $own) } | ForEach-Object { $_.Name }) + @(Get-FolderServices $own)
                    $word = Get-KeepWord @($own) -IncludeChildren
                    if ($word) { Say "    keep: $own  (-Keep $word)" 'DarkGray' }
                    elseif ($usedBy.Count) { Say "    left alone: $own is still used by $($usedBy -join ', ')" 'Yellow' }
                    else { Move-FolderToBackup $own "moved what the uninstaller left in $own" }
                }
            }
        } catch { Add-Failure "$($it.Text)" $_ }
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
$script:moved = 0; $script:fileNo = 0
function Move-ToBackup([string]$path) {
    # Moved, not deleted: a wrong pick can be put back. The new name has no useful extension, so nothing runs by accident.
    foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $path })) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500 }
    $dir = Join-Path $backup 'files'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $script:fileNo++
    $dest = Join-Path $dir ('{0:0000}.removed' -f $script:fileNo)
    $info = New-Object IO.FileInfo $path
    $row = [pscustomobject]@{ MovedTo = $dest; OriginalPath = $path; Bytes = $info.Length; Modified = $info.LastWriteTime
                              SHA256 = $(if ($info.Length -lt 500MB) { (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash } else { 'skipped (large file)' }) }
    try { Move-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop }
    catch {
        # Defender lets nobody copy or move a file it knows as malware, but the file can be deleted (Chocolate Factory: netcat). 225 and 226 are Windows' error numbers for that.
        if ($_.Exception.Message -notmatch 'virus|unwanted software' -and ($_.Exception.HResult -band 0xFFFF) -notin 225, 226) { throw }
        Remove-Item -LiteralPath $path -Force -ErrorAction Stop
        Set-Content -LiteralPath $dest -Value "Deleted, because Windows Defender blocks it as malware: $path" -Encoding UTF8 -ErrorAction Stop; $row.SHA256 = 'deleted: Defender knows it as malware'
        Add-Content -LiteralPath $undoFile -Value '# Defender blocks this file as malware, so it was deleted, not moved. The line above only puts a note in its place: skip it.' -Encoding UTF8 -ErrorAction SilentlyContinue
        Say "    Defender blocks $path as malware, so it is deleted instead of moved" 'Yellow'
        $script:moved--
    }
    $script:moved++
    $row | Export-Csv -LiteralPath (Join-Path $backup 'moved-files.csv') -Append -NoTypeInformation -Encoding UTF8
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
        try {
            if (Get-KeptFile $file) { Say "    keep: $file" 'DarkGray'; continue }
            $next = Join-Path (Join-Path $backup 'files') ('{0:0000}.removed' -f ($script:fileNo + 1))
            Do-It "moved $file" { Move-ToBackup $file } { -not (Test-Path -LiteralPath $file) -and (Test-Path -LiteralPath $next) } "Move-Item -LiteralPath $(Q $next) -Destination $(Q $file) -Force"
        } catch { Add-Failure "$file was not moved" $_ }
    } }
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
                $found = ''; if ((-not $kind -or $kind -eq 'other') -and $noteRx.IsMatch($f)) { $found = Get-NoteProblem $f; if ($found) { $kind = 'other' } }
                if (-not $kind -or $f -match $engineRx -or $neverRx.IsMatch($f)) { continue }
                $quiet = $quietRx.IsMatch($f)
                if ($kind -eq 'tool' -and $progRx.IsMatch($f)) { $inPrograms += $f; continue }
                if ($quiet -and ($kind -eq 'other' -or ($kind -eq 'media' -and -not $songRx.IsMatch($name)))) { continue }
                $note = if ($quiet) { '   (in a program folder: it may belong to a program)' } else { '' }
                $word = Get-KeptFile $f
                if ($word) { Say "    keep: $f  (-Keep $word)" 'DarkGray'; continue }
                $size = (New-Object IO.FileInfo $f).Length
                if ($name -match '^(?i)(sam|system|security)$' -and $size -lt 16KB) { continue }   # a registry hive is never this small
                switch ($kind) {
                    'tool'  { $ms = $name -match '^(?i)(procdump|psexec)(64)?\.exe$' -and (Test-Signed $f 'Microsoft')   # real Sysinternals tools: some READMEs allow them
                              $tools += [pscustomobject]@{ Path = $f; Size = $size; Bad = (-not $ms); Note = $(if ($ms) { '   (genuine Microsoft Sysinternals tool: does the README allow it?)' } else { '' }) } }
                    'cred'  { $tools += [pscustomobject]@{ Path = $f; Size = $size; Bad = (-not $quiet); Note = "   (copied database, registry hive or login ticket)$note" } }
                    'media' { $media += [pscustomobject]@{ Path = $f; Size = $size; Bad = (-not $quiet -and $name -notmatch '(?i)\.(wav|ogg)$'); Note = $note } }   # programs ship .wav and .ogg sounds
                    'other' { $other += [pscustomobject]@{ Path = $f; Size = $size; Bad = ($found -like '*card*'); Note = $(if ($found) { "   ($found)" } else { '' }) } }
                }
            }
            if ($dir -eq 'C:\') { continue }
            foreach ($d in [IO.Directory]::EnumerateDirectories($dir)) {
                if ($skipDirRx.IsMatch($d) -or ([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $stack.Push($d)
            }
        } catch { }   # access denied or path too long: skip that folder
    }
    Say ("    checked {0:N0} files in {1:N0} seconds (inside C:\Windows only the Temp folder)" -f $scanned, $clock.Elapsed.TotalSeconds)
    if (-not $complete) { Say "    STOPPED EARLY: not every folder was searched. Run again with -Only files -ScanMinutes 20, or use Everything (voidtools)." 'Yellow' }
    foreach ($w in 'C:\inetpub', 'C:\xampp\htdocs', 'C:\wamp64\www', 'C:\nginx\html', 'C:\Apache24\htdocs' | Where-Object { Test-Path $_ }) {
        foreach ($f in Get-ChildItem $w -Recurse -File -Include *.php, *.asp, *.aspx, *.ashx, *.jsp -Force -ErrorAction SilentlyContinue) {
            if ($f.FullName -match $engineRx -or $neverRx.IsMatch($f.FullName) -or (Get-KeptFile $f.FullName)) { continue }
            $txt = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
            if ($txt -match 'phpinfo\s*\(') { $tools += [pscustomobject]@{ Path = $f.FullName; Size = $f.Length; Bad = $true; Note = '   (phpinfo page)' } }
            elseif ($txt -match '(eval\s*\(|shell_exec|passthru|cmd\.exe|Process\.Start|ProcessStartInfo|WScript\.Shell)') {
                $web = $txt -match '(?i)\bRequest\s*[.(\[]|\$_(GET|POST|REQUEST|COOKIE)\b|runat\s*=\s*.?server'   # runs programs AND takes input from the visitor
                $tools += [pscustomobject]@{ Path = $f.FullName; Size = $f.Length; Bad = $web; Note = $(if ($web) { '   (web shell: a visitor can run commands)' } else { '   (possible web shell: read it first)' }) }
            }
        }
    }
    Say ''; Say '  Hacking tools, copied databases, web shells'
    Remove-PickedFiles (Pick @(Group-Files $tools) 'Remove')
    if ($inPrograms.Count) { Say '    Found in Program Files (uninstall the program instead of deleting its files):' 'Yellow'; foreach ($f in $inPrograms | Select-Object -First 15) { Say "         $f" 'Yellow' }; if ($inPrograms.Count -gt 15) { Say "         ... and $($inPrograms.Count - 15) more" 'Yellow' } }
    # Copied there by hand, so Settings > Apps does not know them (Chocolate Factory: the coin miner XMRig)
    if ($inPrograms.Count) {
        $progs = @(Get-Programs); $loose = @()
        foreach ($d in @($inPrograms | ForEach-Object { if ($_ -match '(?i)^([A-Z]:\\Program Files(?: \(x86\))?\\[^\\]+)\\') { $Matches[1] } } | Select-Object -Unique)) {
            try {
                if ($d -match $sharedDirRx) { continue }
                $leaf = Split-Path $d -Leaf; $dRx = "(?i)$([regex]::Escape($d))(\\|[`"\s]|$)"
                if (@($progs | Where-Object { "$($_.Folder) $($_.Uninstall) $($_.Quiet)" -match $dRx -or $_.Name -match "(?i)(^|\W)$([regex]::Escape($leaf))(\W|$)" }).Count) { continue }     # an installed program: uninstall it instead
                $word = Get-KeepWord @($d) @(Get-ToolAliases $leaf) -IncludeChildren
                if ($word) { Say "    keep: $d  (-Keep $word)" 'DarkGray'; continue }
                $svcs = @(Get-FolderServices $d); $here = @($inPrograms | Where-Object { Test-InFolder $_ $d }); $foreign = @($here | Where-Object { -not (Test-Signed $_ 'Microsoft') })
                $names = @($here | ForEach-Object { $_.Substring($d.Length + 1) }) -join ', '
                # Programs that are not known tools may be what the README wants. In a folder named after a tool (john-1.9.0-win64) they belong to that tool.
                $others = @(if (-not $toolRx.IsMatch("$leaf.exe") -and $leaf -notmatch "(?i)$badWords") { Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(exe|com|jar)$' -and $here -notcontains $_.FullName } | ForEach-Object { $_.Name } })
                $note = "$(if ($svcs.Count) { "   a service runs from it: $($svcs -join ', '). Does the README need it?" })$(if ($others.Count) { "   other programs in it: $(@($others | Select-Object -First 5) -join ', ')$(if ($others.Count -gt 5) { " and $($others.Count - 5) more" }). Does the README need them?" })$(if (-not $foreign.Count) { '   (genuine Microsoft tool: does the README allow it?)' })"
                if ($others.Count) { foreach ($file in $here) { $loose += New-Entry "$file   (only this file)" ($foreign -contains $file) @{ Path = $file } } }
                $loose += New-Entry "$d\   the whole folder, because of $names$note" (-not $svcs.Count -and -not $others.Count -and [bool]$foreign.Count) @{ Path = $d; Folder = $true }
            } catch { Add-Failure "could not look at $d" $_ }
        }
        if ($loose.Count) {
            Say ''; Say '  Tools in Program Files that no installed program belongs to'
            foreach ($it in @(Pick $loose 'Remove')) {
                try { if ($it.Data.Folder) { Move-FolderToBackup $it.Data.Path "moved the folder $($it.Data.Path)" } else { Remove-PickedFiles (New-Entry $it.Text $it.Bad $it.Data.Path) } } catch { Add-Failure "$($it.Data.Path) was not moved" $_ }
            }
        }
    }
    Say ''; Say '  Music and video'
    Remove-PickedFiles (Pick @(Group-Files $media) 'Remove')
    Say ''; Say '  Archives, password lists, card numbers, network captures (open each one before you decide)'
    Remove-PickedFiles (Pick @(Group-Files $other) 'Remove')
}

# Startup recovery must restore only the selected value, including unexpanded variables.
function Get-StartupUndo([string]$key, [string]$name) {
    $item = Get-Item -LiteralPath $key -ErrorAction Stop
    $type = $item.GetValueKind($name)
    $raw = $item.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
    if ("$type" -notin 'String','ExpandString' -or $null -eq $raw -or $raw -match '[\r\n]') { throw 'Review this registry value manually.' }
    return "`$rk = (Get-Item -LiteralPath $(Q $key) -ErrorAction Stop).OpenSubKey('', `$true); try { `$rk.SetValue($(Q $name), $(Q $raw), $(Q $type)) } finally { `$rk.Close() }"
}
# ---------------------------------------------------------------- startup
if (Want 'startup') {
    Step 'STARTUP: programs that start by themselves'
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $keys = @("HKLM:\$cv\Run", "HKLM:\$cv\RunOnce", "HKLM:\$cv\Policies\Explorer\Run", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")
    foreach ($sid in Get-UserHiveSids) { $keys += "Registry::HKEY_USERS\$sid\$cv\Run", "Registry::HKEY_USERS\$sid\$cv\RunOnce", "Registry::HKEY_USERS\$sid\$cv\Policies\Explorer\Run" }
    $list = @()
    foreach ($key in $keys) {
        try {
            $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
            if (-not $k) { continue }
            foreach ($name in $k.GetValueNames()) {
                $data = [string]$k.GetValue($name)
                if (-not $data.Trim() -or $data -match $engineRx) { continue }
                $exe = (Split-Command $data).Exe
                $bad = $exe -match $shellRx -or $data -match $badDirRx -or $data -match $scriptRx -or "$name $exe" -match "(?i)$badWords" -or ($exe -match '(?i)^C:\\Windows\\' -and -not (Test-Signed $exe 'Microsoft'))
                $word = Get-KeepWord @($name, $exe, $data) -Exact:$bad
                if ($word) { Say "    keep: $name  (-Keep $word)$(if ($bad) { ' [!] review this startup command' })" 'Yellow'; continue }
                if (-not $bad -and (Test-Signed $exe 'Microsoft|VMware|Broadcom')) { Say "    normal: $name = $exe" 'DarkGray'; continue }
                $list += New-Entry "$(ConvertTo-RegPath $key)  $name = $(Get-SafeLine $data)" $bad @{ Kind = 'reg'; Key = $key; Name = $name; Cmd = $data }
            }
        } catch { Add-Failure "could not read all of $key" $_ }
    }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $shellNow = [string](Get-RegData $wl 'Shell'); $initNow = [string](Get-RegData $wl 'Userinit')
    if ($shellNow -and $shellNow -notmatch '^(?i)\s*explorer\.exe\s*$') { $list += New-Entry "Winlogon Shell = $(Get-SafeLine $shellNow)   (will be set back to explorer.exe)" $true @{ Kind = 'winlogon'; Name = 'Shell'; Default = 'explorer.exe'; Old = $shellNow; Cmd = $shellNow } }
    if ($initNow -and $initNow -notmatch '^(?i)\s*C:\\Windows\\system32\\userinit\.exe\s*,?\s*$') { $list += New-Entry "Winlogon Userinit = $(Get-SafeLine $initNow)   (will be set back to the default)" $true @{ Kind = 'winlogon'; Name = 'Userinit'; Default = 'C:\Windows\system32\userinit.exe,'; Old = $initNow; Cmd = $initNow } }
    $wsh = New-Object -ComObject WScript.Shell
    $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + @(Get-ChildItem C:\Users -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
    foreach ($dir in $dirs) {
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
                $target = $f.FullName; $exe = $f.FullName
                if ($f.Extension -eq '.lnk') { $lnk = $wsh.CreateShortcut($f.FullName); $exe = [string]$lnk.TargetPath; $target = "$exe $($lnk.Arguments)".Trim() }
                if ($target -match $engineRx) { continue }
                $odd = $exe -match '(?i)^C:\\Windows\\' -and -not (Test-Signed $exe 'Microsoft')   # Beyond Journey's End: a keylogger in System32, signed by its own maker
                $bad = $odd -or $exe -match $shellRx -or $target -match $badDirRx -or $target -match $scriptRx -or "$($f.Name) $exe" -match "(?i)$badWords"
                $word = Get-KeepWord @($f.Name, $f.FullName, $target) -Exact:$bad
                if ($word) { Say "    keep: $($f.FullName)  (-Keep $word)$(if ($bad) { ' [!] review this startup item' })" 'Yellow'; continue }
                $list += New-Entry "$($f.FullName) -> $(Get-SafeLine $target)" $bad @{ Kind = 'file'; Path = $f.FullName; Cmd = $target }
            }
        } catch { Add-Failure "could not read all of $dir" $_ }
    }
    # PowerShell profiles run every time somebody opens PowerShell
    foreach ($f in @(Get-Item "$env:windir\System32\WindowsPowerShell\v1.0\*profile.ps1", "$env:windir\SysWOW64\WindowsPowerShell\v1.0\*profile.ps1", 'C:\Users\*\Documents\WindowsPowerShell\*profile.ps1', 'C:\Users\*\Documents\PowerShell\*profile.ps1' -Force -ErrorAction SilentlyContinue)) {
        $txt = [string](Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue)
        $bad = $f.FullName -like "$env:windir\*" -or $txt -match '(?i)\b(iex|invoke-expression|start-process|downloadstring|downloadfile|new-localuser|add-localgroupmember|schtasks|register-scheduledtask|set-mppreference|add-mppreference|frombase64string|reg(\.exe)?\s+add|net1?(\.exe)?\s+(user|localgroup))\b|function\s+(global:)?(get|set|new|remove|stop|start)-'
        $list += New-Entry "PowerShell profile (runs whenever PowerShell opens): $($f.FullName)" $bad @{ Kind = 'file'; Path = $f.FullName; Cmd = $f.FullName; Show = $true }
    }
    foreach ($it in $list) { if ($it.Bad -or $it.Data.Show) { Show-Script $it.Data.Cmd } }
    foreach ($it in @(Pick $list 'Remove')) {
        try {
            $e = $it.Data; $before = $script:done
            if ($e.Kind -eq 'file') { Remove-PickedFiles (New-Entry $it.Text $it.Bad $e.Path); if ($script:done -gt $before) { Add-Leftover $e.Cmd }; continue }
            $key = if ($e.Kind -eq 'winlogon') { $wl } else { $e.Key }
            try { $undo = Get-StartupUndo $key $e.Name }
            catch { Say "    SKIPPED $($e.Name): could not save the registry value. $($_.Exception.Message)" 'Red'; $script:failed++; continue }
            if ($e.Kind -eq 'winlogon') {
                Do-It "Winlogon $($e.Name) = $($e.Default)" { Set-ItemProperty -LiteralPath $wl -Name $e.Name -Value $e.Default -Type String -ErrorAction Stop } { (Get-RegData $wl $e.Name) -eq $e.Default } $undo
            } else {
                Do-It "removed startup entry $($e.Name)" { $rk = (Get-Item -LiteralPath $key -ErrorAction Stop).OpenSubKey('', $true); try { $rk.DeleteValue($e.Name) } finally { $rk.Close() } } { $null -eq (Get-Item -LiteralPath $key -ErrorAction Stop).GetValue($e.Name, $null) } $undo
            }
            if ($script:done -gt $before) { Add-Leftover $e.Cmd }
        } catch { Add-Failure "startup entry $($it.Data.Name)" $_ }
    }
}

# ---------------------------------------------------------------- tasks
function Test-TaskNeedsPassword($task) {
    return "$($task.Principal.LogonType)" -in 'Password','InteractiveOrPassword','InteractiveTokenOrPassword','1','6'
}
if (Want 'tasks') {
    Step 'TASKS: scheduled tasks that are not part of Windows'
    $coreRx = '(?i)(^|\\)(wininit|csrss|smss|lsass|services|winlogon|svchost)(\.exe)?$'   # never launched by a task; wininit = instant blue screen
    $list = @(); $normal = 0
    # svchost.exe is always signed by Microsoft. If Windows says no, it cannot read signatures now, and "not signed" means nothing.
    $canSign = $false; try { $canSign = Test-Known "$env:windir\System32\svchost.exe" } catch { }
    if (-not $canSign) { Say '    Windows cannot check signatures now (not even the one of svchost.exe). Tasks listed only for a missing signature are therefore [?]: most of them belong to Windows.' 'Yellow' }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        try {
            $acts = @($t.Actions | Where-Object { $_.Execute })
            $line = ($acts | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | '
            if (-not $line) { $line = '(no program: a COM object)' }
            if ($line -match $engineRx) { continue }
            $inMs = $t.TaskPath -like '\Microsoft\*'
            $why = ''; $sure = ''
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
                elseif ($inMs -and $exe -match '^[a-z]:\\' -and $exe -notmatch '(?i)^[a-z]:\\Windows\\(System32|SysWOW64|WinSxS)\\' -and -not (Test-Known $exe)) { $why = 'review non-Microsoft program in a Microsoft task folder' }
                # New York Times: Desktop Goose. Chocolate Factory: netcat with a Windows-like name, started by a task hidden inside \Microsoft\Windows\
                elseif ($exe -match '(?i)^C:\\Windows\\' -and -not (Test-Known $exe) -and -not ($inMs -and -not (Test-Path -LiteralPath $exe))) { $why = 'a program in the Windows folder that is not from Microsoft' }
                if ($why -and ($canSign -or $why -notin 'starts a script directly', 'review non-Microsoft program in a Microsoft task folder', 'a program in the Windows folder that is not from Microsoft')) { $sure = $why }
            }
            if ($sure) { $why = $sure }
            if ($inMs -and -not $why) { continue }   # hundreds of built-in tasks
            $word = Get-KeepWord @($t.TaskName, "$($t.TaskPath)$($t.TaskName)") -Exact:([bool]$why)
            if ($word) { Say "    keep: $($t.TaskPath)$($t.TaskName)  (-Keep $word)$(if ($why) { " $(if ($sure) { '[!]' } else { '[?]' }) $why" })" 'Yellow'; continue }
            $offOnly = Test-TaskNeedsPassword $t   # a backup cannot hold its saved password, so it is turned off, which can be undone
            if ($offOnly -and "$($t.State)" -eq 'Disabled') { Say "    already off: $($t.TaskPath)$($t.TaskName) (has a saved password)" 'DarkGray'; continue }
            if (-not $why -and $acts.Count -and @($acts | Where-Object { -not (Test-Signed ([Environment]::ExpandEnvironmentVariables($_.Execute).Trim('"'))) }).Count -eq 0) { $normal++; continue }
            $list += New-Entry "$($t.TaskPath)$($t.TaskName)  [$($t.State)] -> $(Get-SafeLine $line)$(if ($why) { "   ($why)" })$(if ($offOnly) { '   (has a saved password: will be turned off, not deleted)' })" ([bool]$sure) @{ Task = $t; Cmd = $line; OffOnly = $offOnly }
        } catch { Add-Failure "could not look at task $($t.TaskPath)$($t.TaskName)" $_ }
    }
    foreach ($it in $list) { if ($it.Bad) { Show-Script $it.Data.Cmd } }
    if ($normal) { Say "    $normal signed task(s) from Microsoft, Google, Mozilla or VMware not listed" 'DarkGray' }
    $x = 0
    foreach ($it in @(Pick $list 'Delete')) {
        try {
            $t = $it.Data.Task; $x++; $before = $script:done
            $tn = $t.TaskName; $tp = $t.TaskPath
            if ($it.Data.OffOnly) {
                Do-It "turned off task $tp$tn" { Stop-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction SilentlyContinue; Disable-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction Stop | Out-Null } `
                      { "$((Get-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction Stop).State)" -eq 'Disabled' } "Enable-ScheduledTask -TaskName $(Q $tn) -TaskPath $(Q $tp)"
                if ($script:done -gt $before) { $script:ranThings = $true }
                continue
            }
            $xml = Join-Path $backup "task-$x.xml"
            try { Export-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction Stop | Set-Content -LiteralPath $xml -Encoding Unicode -ErrorAction Stop } catch { Say "    SKIPPED ${tp}${tn}: could not back it up - $($_.Exception.Message)" 'Red'; $script:failed++; continue }
            Do-It "deleted task $tp$tn" { Stop-ScheduledTask -TaskName $tn -TaskPath $tp -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName $tn -TaskPath $tp -Confirm:$false -ErrorAction Stop } `
                  { -not (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -eq $tn -and $_.TaskPath -eq $tp }) } "Register-ScheduledTask -TaskName $(Q $tn) -TaskPath $(Q $tp) -Xml (Get-Content -LiteralPath $(Q $xml) -Raw) -Force"
            if ($script:done -gt $before) { $script:ranThings = $true; Add-Leftover $it.Data.Cmd }
        } catch { Add-Failure "task $($it.Data.Task.TaskPath)$($it.Data.Task.TaskName)" $_ }
    }
}
if (Want 'startup') {
    Step 'WMI: commands Windows runs when something happens (hidden, in no startup list)'
    # Chocolate Factory: a password stealer that started a few minutes after every restart. A clean Windows has none of these.
    $ns = 'root\subscription'; $list = @()
    # A binding names its two ends like this: CommandLineEventConsumer.Name="My \"name\""
    function Get-WmiEnd([string]$ref, [string]$class) { if ($ref -match "(?:^|:)$class\.Name=`"(.*)`"$") { return ($Matches[1] -replace '\\(.)', '$1') } }
    function Get-WmiBindings([string]$class, [string]$name) { return @(Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding -ErrorAction Stop | Where-Object { (Get-WmiEnd "$($_.Consumer)" $class) -eq $name }) }
    # A value for the undo line. A script keeps its lines.
    function Get-WmiText($v) {
        if ($v -is [bool]) { return "`$$v" }
        if ($v -isnot [string]) { return "$v" }
        $parts = @([regex]::Split($v, '\r\n|\r|\n') | ForEach-Object { Q $_ })
        if ($parts.Count -eq 1) { return $parts[0] }
        return "(@($($parts -join ', ')) -join [Environment]::NewLine)"
    }
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        $found = @(); try { $found = @(Get-WmiObject -Namespace $ns -Class $cls -ErrorAction Stop) } catch { Add-Failure "could not read the WMI triggers ($cls)" $_ }
        foreach ($c in $found) {
            try {
                $what = if ($cls -eq 'CommandLineEventConsumer') { if ("$($c.CommandLineTemplate)".Trim()) { "$($c.CommandLineTemplate)" } else { "$($c.ExecutablePath)" } } else { "$($c.ScriptingEngine) script $($c.ScriptFileName) $("$($c.ScriptText)" -replace '\s+', ' ')" }
                $what = $what.Trim(); if ("$($c.Name) $what" -match $engineRx) { continue }
                $word = Get-KeepWord @($c.Name, $what) -Exact
                if ($word) { Say "    keep: $($c.Name)  (-Keep $word) [!] review this WMI trigger" 'Yellow'; continue }
                $show = Get-SafeLine $what; if ($show.Length -gt 200) { $show = $show.Substring(0, 200) + ' ...' }
                $list += New-Entry "$($c.Name) -> $show$(if (-not @(Get-WmiBindings $cls $c.Name).Count) { '   (not connected to an event)' })" $true @{ Class = $cls; Name = $c.Name; Cmd = $what }
            } catch { Add-Failure "could not look at the WMI trigger $($c.Name)" $_ }
        }
    }
    foreach ($it in $list) { Show-Script $it.Data.Cmd }
    foreach ($it in @(Pick $list 'Delete')) {
        try {
            $cn = $it.Data.Name; $cls = $it.Data.Class; $before = $script:done
            $c = Get-WmiObject -Namespace $ns -Class $cls -ErrorAction Stop | Where-Object { $_.Name -eq $cn } | Select-Object -First 1
            if (-not $c) { throw 'it is not there any more' }
            $mine = @(Get-WmiBindings $cls $cn)
            $fn = @($mine | ForEach-Object { Get-WmiEnd "$($_.Filter)" '__EventFilter' } | Where-Object { $_ } | Select-Object -Unique)
            # the undo line builds the same objects again (Defender refuses it while its rule "Block persistence through WMI event subscription" is on, which Harden.ps1 sets)
            $props = if ($cls -eq 'CommandLineEventConsumer') { 'CommandLineTemplate', 'ExecutablePath', 'WorkingDirectory' } else { 'ScriptingEngine', 'ScriptText', 'ScriptFileName', 'KillTimeout' }
            $u = "`$c = Set-WmiInstance -Namespace $ns -Class $cls -Arguments @{ Name = $(Q $cn)$(foreach ($p in $props) { $v = $c.$p; if ($null -ne $v -and "$v" -ne '') { "; $p = $(Get-WmiText $v)" } }) }"
            foreach ($f in $fn) {
                $fo = Get-WmiObject -Namespace $ns -Class __EventFilter -ErrorAction Stop | Where-Object { $_.Name -eq $f } | Select-Object -First 1
                if ($fo) { $u += "; `$f = Set-WmiInstance -Namespace $ns -Class __EventFilter -Arguments @{ Name = $(Q $f)$(if ("$($fo.EventNamespace)") { "; EventNamespace = $(Q "$($fo.EventNamespace)")" }); QueryLanguage = 'WQL'; Query = $(Get-WmiText "$($fo.Query)") }; `$null = Set-WmiInstance -Namespace $ns -Class __FilterToConsumerBinding -Arguments @{ Filter = `$f; Consumer = `$c }" }
            }
            Do-It "deleted the WMI trigger $cn" {
                foreach ($b in $mine) { $b.Delete() }
                $c.Delete()
                # an event that nothing else listens to goes too
                $left = @(Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding -ErrorAction Stop | ForEach-Object { Get-WmiEnd "$($_.Filter)" '__EventFilter' })
                foreach ($f in $fn) { if ($left -notcontains $f) { foreach ($fo in @(Get-WmiObject -Namespace $ns -Class __EventFilter -ErrorAction Stop | Where-Object { $_.Name -eq $f })) { $fo.Delete() } } }
            } { -not (Get-WmiObject -Namespace $ns -Class $cls -ErrorAction Stop | Where-Object { $_.Name -eq $cn }) } $u
            if ($script:done -gt $before) { $script:ranThings = $true; Add-Leftover $it.Data.Cmd }
        } catch { Add-Failure "the WMI trigger $($it.Data.Name) was not deleted" $_ }
    }
}
if ($script:leftover.Count) {
    Step 'LEFTOVERS: the programs those startup entries and tasks were running'
    Remove-PickedFiles (Pick @($script:leftover | Where-Object { (Test-Path -LiteralPath $_) -and -not (Get-KeptFile $_) } | ForEach-Object { New-Entry ("{0,9:N0} KB  {1}" -f ((New-Object IO.FileInfo $_).Length / 1KB), $_) $true $_ }) 'Remove')
}

# ---------------------------------------------------------------- services
# Never offered, whatever the README says: Windows, updates, scoring or Active Directory stop working without them
$neverStop = @('EventLog', 'MpsSvc', 'BFE', 'WinDefend', 'WdNisSvc', 'MDCoreSvc', 'Sense', 'RpcSs', 'RpcEptMapper', 'DcomLaunch', 'SamSs', 'Dnscache', 'LanmanWorkstation', 'LanmanServer', 'W32Time', 'wuauserv', 'BITS', 'CryptSvc', 'Winmgmt', 'Schedule', 'PlugPlay', 'ProfSvc', 'gpsvc', 'nsi', 'Dhcp')
if ($isDC) { $neverStop += 'NTDS', 'ADWS', 'Kdc', 'Netlogon', 'DFSR', 'Dfs', 'IsmServ', 'DNS', 'NtFrs' }
$coreWords = @{ 'DNS' = @('dns'); 'NTDS' = @('ad', 'ad ds', 'adds', 'active directory', 'ldap', 'domain controller'); 'Kdc' = @('kerberos'); 'LanmanServer' = @('smb', 'file share', 'file shares', 'file sharing'); 'W32Time' = @('ntp') }
function Get-SuspiciousReason($svc) {
    $path = [string]$svc.PathName
    if (-not $path) { return '' }
    $exe = ((Split-Command $path).Exe) -replace '^(?i)\\SystemRoot\\', "$env:windir\" -replace '^(?i)system32\\', "$env:windir\System32\"
    if ($exe -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+\\(MsMpEng|NisSrv|MpDefenderCoreService)\.exe$') { return '' }   # Defender updates itself into ProgramData
    if ($exe -match $shellRx) { return 'runs a shell instead of a service program' }
    $dll = Get-RegData "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)\Parameters" 'ServiceDll'
    if ($dll -and $exe -match '(?i)\\svchost\.exe$' -and [Environment]::ExpandEnvironmentVariables($dll) -notmatch '(?i)^(?:[a-z]:\\Windows|\\SystemRoot)\\(?:System32|SysWOW64|WinSxS)\\') { return 'review service library outside the Windows system folders' }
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
function Get-ServiceBlockReason($svc) {
    if ($svc.Name -eq 'TermService') {
        # Never cut the connection somebody is working through
        $rdpPort = [int](Get-RegData 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'); if (-not $rdpPort) { $rdpPort = 3389 }
        if ("$env:SESSIONNAME" -like 'RDP-*' -or @(Get-NetTCPConnection -LocalPort $rdpPort -State Established -ErrorAction SilentlyContinue).Count) { return 'somebody is connected through Remote Desktop now' }
    }
    if ($svc.Name -match '[*?\[\]]' -or $svc.State -notin 'Running','Stopped' -or $svc.StartMode -notin 'Auto','Manual','Disabled') { return 'cannot safely restore this service state' }
    if ($svc.State -eq 'Running' -and $svc.StartMode -eq 'Disabled') { return 'already disabled but still running' }
    try {
        $live = Get-Service -Name $svc.Name -ErrorAction Stop
        if (-not $live -or "$($live.Status)" -ne $svc.State) { return 'service state changed' }
        if ($null -eq $live.DependentServices) { return 'cannot verify dependent services' }
        # A stopped dependent loses nothing. A running one stops too, so none of them may be protected.
        foreach ($d in @($live.DependentServices | Where-Object { $_ -and "$($_.Status)" -eq 'Running' })) {
            $dw = Get-KeepWord @($d.Name, $d.DisplayName) $(foreach ($cn in $catalog.Keys) { if ($cn -eq $d.Name) { $catalog[$cn][1] } })
            if ($neverStop -contains $d.Name -or $d.Name -match $engineSvcRx -or $dw) { return "$($d.Name) needs it" }
        }
    } catch { return 'cannot verify dependent services' }
}
function Get-RunningDependents([string]$name) { return @((Get-Service -Name $name -ErrorAction Stop).DependentServices | Where-Object { $_ -and "$($_.Status)" -eq 'Running' } | ForEach-Object { $_.Name }) }
function Stop-SelectedService($selected, $progress) {
    $reason = Get-ServiceBlockReason $selected
    if ($reason) { throw $reason }
    if ($progress) { $progress.Started = $true }
    # A service that will not stop is still disabled: then it is gone after a restart.
    if ($selected.State -eq 'Running') {
        try { Stop-Service -Name $selected.Name -Force:([bool]@(Get-RunningDependents $selected.Name).Count) -ErrorAction Stop }
        catch { if (-not $progress) { throw }; $progress.WillNotStop = $_.Exception.Message }
    }
    try { Set-Service -Name $selected.Name -StartupType Disabled -ErrorAction Stop }
    catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($selected.Name)" -Name Start -Value 4 -ErrorAction Stop }   # a planted permission can lock the service itself
}
if (Want 'services') {
    Step 'SERVICES: keep only what the README needs'
    $list = @(); $idle = @()
    $sharesPrinter = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue | Where-Object { ([int]$_.GetValue('Attributes', 0) -band 0x8) -ne 0 }).Count -gt 0
    foreach ($svc in @(Get-CimInstance Win32_Service)) {
        try {
            if ($neverStop -contains $svc.Name) {
                if ($coreWords.ContainsKey($svc.Name)) { $word = Get-KeepWord @() $coreWords[$svc.Name]; if ($word) { Say "    keep: $($svc.Name)  (never offered, with or without -Keep $word)" 'DarkGray' } }
                continue
            }
            if ($svc.PathName -match $engineRx -or $svc.Name -match $engineSvcRx -or $svc.DisplayName -match $engineSvcRx) { Say "    leave alone: $($svc.Name) looks like the SCORING ENGINE" 'DarkGray'; continue }
            if ($svc.StartMode -eq 'Disabled' -and $svc.State -eq 'Stopped') { continue }
            $entry = $null
            foreach ($cn in $catalog.Keys) { if ($cn -eq $svc.Name) { $entry = $catalog[$cn] } }
            if (-not $entry -and $svc.Name -like 'MSSQL$*') { $entry = @('SQL Server instance', @('sql', 'mssql', 'database'), $true) }
            $why = Get-SuspiciousReason $svc
            if (-not $entry -and -not $why) { continue }
            $label = if ($entry) { $entry[0] } else { $svc.DisplayName }
            $aliases = if ($entry) { $entry[1] } else { @() }
            $word = Get-KeepWord @($svc.Name, $svc.DisplayName, $label) $aliases -Exact:([bool]$why)
            if ($word) { Say "    keep: $($svc.Name) ($label)  (-Keep $word)$(if ($why) { " [!] $why" })" 'Yellow'; continue }
            if ($svc.Name -eq 'RemoteRegistry' -and @((Get-RegData 'HKLM:\SYSTEM\CurrentControlSet\Services\Dfs' 'DependOnService')) -contains 'RemoteRegistry') { Say '    RemoteRegistry not offered: DFS Namespace (Group Policy files) waits for it. Harden.ps1 separates the two and then turns it off.' 'DarkGray'; continue }
            $blocked = Get-ServiceBlockReason $svc
            if ($blocked) { Say "    $(if ($why) { '[!]' } else { '[?]' }) $($svc.Name) ($label) is not offered: $blocked. $why" 'Yellow'; continue }
            if (-not $why -and -not $entry[2] -and $svc.State -ne 'Running' -and $svc.StartMode -ne 'Auto') { $idle += $svc.Name; continue }
            $also = @(Get-RunningDependents $svc.Name)
            $list += New-Entry ("{0} ({1})  [{2}, {3}]{5}{4}" -f $svc.Name, $label, $svc.State, $svc.StartMode, $(if ($why) { "   ($why): $((Split-Command $svc.PathName).Exe)" }), $(if ($also.Count) { "   also stops: $($also -join ', ')" })) ([bool]$why -or ($svc.Name -eq 'Spooler' -and -not $sharesPrinter) -or ($entry -and $svc.Name -in 'TlntSvr', 'simptcp', 'RemoteRegistry', 'TeamViewer', 'AnyDesk', 'tvnserver', 'uvnc_service', 'vncserver')) $svc
        } catch { Add-Failure "could not look at the service $($svc.Name)" $_ }
    }
    if ($idle.Count) { Say "    not running and not automatic, so not listed: $($idle -join ', ')" 'DarkGray' }
    foreach ($it in @(Pick $list 'Stop and disable')) {
        try {
            $sn = $it.Data.Name; $before = $script:done
            $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$sn"
            $was = switch ($it.Data.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Disabled' } }
            $undo = "Set-Service -Name $(Q $sn) -StartupType $was"
            if ((Get-RegData $sk 'DelayedAutostart') -eq 1) { $undo += "; sc.exe config $(Q $sn) start= delayed-auto" }
            $also = @(Get-RunningDependents $sn)
            if ($it.Data.State -eq 'Running') { $undo += "; Start-Service -Name $((@($sn) + $also | ForEach-Object { Q $_ }) -join ',')" }
            $selected = $it.Data
            $changeState = @{ Started = $false; WillNotStop = '' }
            Do-It "disabled $sn" { Stop-SelectedService $selected $changeState } {
                if ((Get-RegData $sk 'Start') -ne 4) { return $false }
                if ((Get-Service -Name $sn -ErrorAction Stop).Status -eq 'Stopped') { $changeState.WillNotStop = '' } elseif (-not $changeState.WillNotStop) { $changeState.WillNotStop = 'it is still running' }
                $true
            } $undo {
                if (-not $changeState.Started) { return }
                Set-Service -Name $sn -StartupType $was -ErrorAction Stop
                if ($undo -like '*delayed-auto*') {
                    sc.exe config $sn start= delayed-auto | Out-Null
                    if ($LASTEXITCODE) { throw 'could not restore delayed start' }
                }
                if ($selected.State -eq 'Running') { Start-Service -Name (@($sn) + $also) -ErrorAction Stop }
            }
            if ($script:done -gt $before) {
                if ($changeState.WillNotStop) { Say "    $sn does not stop now ($($changeState.WillNotStop)). It is disabled, so it is gone after a restart." 'Yellow'; $script:restart = $true }
                else { Say "    $sn is stopped" 'Green' }
                if ($it.Bad) { $script:ranThings = $true }
            }
        } catch { Add-Failure "the service $($it.Data.Name)" $_ }
    }
}

# ---------------------------------------------------------------- shares
function Get-ShareDescriptor($share) {
    if ($share.Name -match '[*?\[\]]' -or $share.ScopeName -notin $null,'','*' -or $share.Special -or $share.Temporary -or $share.ContinuouslyAvailable) { throw 'special or scoped share' }
    $value = [string]$share.SecurityDescriptor
    if (-not $value) { throw 'no share security descriptor' }
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor($value)
    if (-not $sd.DiscretionaryAcl -or $sd.DiscretionaryAcl.Count -eq 0) { throw 'missing or empty share ACL' }
    return $sd
}
function Get-ShareUndo($share) {
    $null = Get-ShareDescriptor $share
    $cmd = "New-SmbShare -Name $(Q $share.Name) -Path $(Q $share.Path) -SecurityDescriptor $(Q $share.SecurityDescriptor)"
    foreach ($property in 'Description','FolderEnumerationMode','CachingMode','ConcurrentUserLimit') {
        if ($null -ne $share.$property) { $cmd += " -$property $(Q $share.$property)" }
    }
    if ($share.EncryptData) { $cmd += ' -EncryptData $true' }
    return $cmd
}
function Get-ReadOnlyDescriptor($share, [string]$sid) {
    # Reduce one existing allow ACE in place. Never add readers or remove deny ACEs.
    $sd = Get-ShareDescriptor $share
    $allow = @($sd.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier.Value -eq $sid -and "$($_.AceType)" -eq 'AccessAllowed' })
    $read = 0x1200a9
    if ($allow.Count -ne 1 -or $allow[0].AccessMask -notin 0x1301bf,0x1f01ff) { throw 'ambiguous or custom permissions' }
    $allow[0].AccessMask = $read
    return $sd.GetSddlForm('All')
}
function Get-CurrentShare([string]$name) {
    $shares = @(Get-SmbShare -Name $name -ErrorAction Stop)
    if ($shares.Count -ne 1) { throw 'ambiguous share name' }
    $null = Get-ShareDescriptor $shares[0]
    return $shares[0]
}
if (Want 'shares') {
    Step 'SHARES: folders other computers can open'
    $defaults = '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|SYSVOL|NETLOGON|CertEnroll)$'
    $broadRx  = '^(Everyone|BUILTIN\\Users|BUILTIN\\Guests|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\ANONYMOUS LOGON|.*\\Guest|.*\\Domain Users)$'
    function Get-ShareAllow([string]$n) { return @(Get-SmbShareAccess -Name $n -ErrorAction Stop | Where-Object { "$($_.AccessControlType)" -eq 'Allow' }) }
    $list = @()
    # Without the Server service there is no share list: nothing is shared now, but say so instead of passing over it.
    function Get-ShareList { try { return @(Get-SmbShare -ErrorAction Stop) } catch { Add-Failure 'the list of shares could not be read. Start the Server service (LanmanServer), then run this with -Only shares' $_ } }
    $shareList = @(Get-ShareList | Where-Object { $_ })
    foreach ($sh in $shareList) {
        try {
            if ($sh.Name -match $defaults -or $sh.Path -match $engineRx) { continue }
            $word = Get-KeptShare $sh
            if ($word) { Say "    keep sharing: $($sh.Name)  (-Keep $word)" 'DarkGray'; continue }
            try { $null = Get-ShareDescriptor $sh }
            catch { Say "    Review $($sh.Name) manually. $_" 'Yellow'; continue }
            $list += New-Entry "$($sh.Name) -> $($sh.Path)  [$((Get-ShareAllow $sh.Name | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ', ')]" ($sh.Name.EndsWith('$')) $sh
        } catch { Add-Failure "could not look at the share $($sh.Name)" $_ }
    }
    foreach ($it in @(Pick $list 'Stop sharing (the folder and files stay)')) {
        try {
            $shn = $it.Data.Name
            $live = Get-CurrentShare $shn
            if ((Get-KeptShare $live) -or $live.Path -ne $it.Data.Path -or $live.SecurityDescriptor -cne $it.Data.SecurityDescriptor) { Say "    Skipped changed or protected share $shn" 'Yellow'; continue }
            $undo = Get-ShareUndo $live
            Do-It "stopped sharing $shn" { Remove-SmbShare -Name $shn -Force -ErrorAction Stop } { -not (Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -eq $shn }) } $undo
        } catch { Add-Failure "the share $($it.Data.Name) was not changed" $_ }
    }
    Say ''; Say '  Shares that everyone can write to'
    $list = @()
    $canSetAcl = (Get-Command Set-SmbShare -ErrorAction SilentlyContinue).Parameters
    foreach ($sh in @(if ($shareList.Count) { Get-ShareList | Where-Object { $_ } })) {
        try {
            if ($sh.Name -match '^(ADMIN\$|IPC\$|[A-Z]\$|print\$)$' -or $sh.Path -match $engineRx -or (Get-NamedKeep $sh.Name $sh.Path)) { continue }
            foreach ($ac in @(Get-ShareAllow $sh.Name | Where-Object { "$($_.AccessRight)" -in 'Full', 'Change' -and $_.AccountName -match $broadRx })) {
                if ($sh.Name -eq 'SYSVOL' -and $ac.AccountName -like '*Authenticated Users') { continue }   # Windows default on a domain controller
                try {
                    if (-not $canSetAcl -or -not $canSetAcl.ContainsKey('SecurityDescriptor')) { throw 'no atomic ACL update available' }
                    $account = New-Object Security.Principal.NTAccount($ac.AccountName)
                    $sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value
                    $null = Get-ReadOnlyDescriptor $sh $sid
                } catch { Say "    Review write access to $($sh.Name) manually. $_" 'Yellow'; continue }
                $list += New-Entry "$($sh.Name): $($ac.AccountName) has $($ac.AccessRight)   (will become read-only)" $true @{ Share = $sh; Who = $ac.AccountName; Sid = $sid }
            }
        } catch { Add-Failure "could not look at the share $($sh.Name)" $_ }
    }
    foreach ($it in @(Pick $list 'Make read-only')) {
        try {
            $shn = $it.Data.Share.Name; $who = $it.Data.Who
            $live = Get-CurrentShare $shn
            if ((Get-NamedKeep $live.Name $live.Path) -or $live.Path -ne $it.Data.Share.Path) { Say "    Skipped changed or protected share $shn" 'Yellow'; continue }
            $original = $live.SecurityDescriptor
            $newAcl = Get-ReadOnlyDescriptor $live $it.Data.Sid
            Do-It "$shn is read-only for $who" {
                Set-SmbShare -Name $shn -SecurityDescriptor $newAcl -Force -ErrorAction Stop
            } {
                (Get-ShareDescriptor (Get-CurrentShare $shn)).GetSddlForm('Access') -ceq (New-Object Security.AccessControl.RawSecurityDescriptor($newAcl)).GetSddlForm('Access')
            } "Set-SmbShare -Name $(Q $shn) -SecurityDescriptor $(Q $original) -Force" {
                Set-SmbShare -Name $shn -SecurityDescriptor $original -Force -ErrorAction Stop
            }
        } catch { Add-Failure "the share $($it.Data.Share.Name) was not changed" $_ }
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
    if ($picked.Count) { Copy-Item -LiteralPath $hostsFile -Destination (Join-Path $backup 'hosts') -Force }
    foreach ($it in $picked) {
        try {
            $drop = @($it.Data); $short = ($it.Text -split '   ')[0]
            Do-It "removed from the hosts file: $short" {
                $fi = New-Object IO.FileInfo $hostsFile; $was = $fi.Attributes; $fi.Attributes = 'Normal'   # a planted read-only or hidden flag would block the change
                try { [IO.File]::WriteAllLines($hostsFile, [string[]]@(Get-Content -LiteralPath $hostsFile | Where-Object { $drop -notcontains $_ })) } finally { $fi.Attributes = $was }
                Clear-DnsClientCache -ErrorAction SilentlyContinue
            } { @(Get-Content -LiteralPath $hostsFile | Where-Object { $drop -contains $_ }).Count -eq 0 } "Add-Content -Force -LiteralPath $(Q $hostsFile) -Value $(($drop | ForEach-Object { Q $_ }) -join ',')"
        } catch { Add-Failure "$($it.Text) was not removed from the hosts file" $_ }
    }
}

# ---------------------------------------------------------------- firewall rules
function Get-ProtectedRule($rule, $ports, $program, $service) {
    $aliases = @()
    foreach ($port in $ports) {
        if ($portWords.ContainsKey("$port")) { $aliases += $portWords["$port"] }
        if ($port -match '^(\d+)-(\d+)$') {
            $lo = [int]$Matches[1]; $hi = [int]$Matches[2]
            foreach ($key in $portWords.Keys) {
                if ([int]$key -ge $lo -and [int]$key -le $hi) { $aliases += $portWords[$key] }
            }
        }
    }
    if ($service -eq 'sshd' -or $program -match '\\sshd\.exe$') { $aliases += 'ssh','sshd','sftp','openssh' }
    if ($service -eq 'TermService') { $aliases += 'rdp','remote desktop' }
    if ($service -in 'W3SVC','WAS') { $aliases += 'iis','web','http','https' }
    return Get-KeepWord @($rule.Name,$rule.DisplayName,$program,$service) $aliases -Exact
}
function Get-RuleReviewReason($rule, $ports, $program, $service) {
    if ("$($rule.PolicyStoreSourceType)" -ne 'Local') { return 'effective policy is not local' }
    if (-not $rule.Name -or $rule.Name -match '[\[\]*?]') { return 'cannot safely address a single rule' }
    if ($rule.Group -like '@*') { return 'group label is not proof of origin, verify in wf.msc' }
    if (-not $ports.Count -or -not $program -or -not $service) { return 'incomplete filters' }
    if (@($ports | Where-Object { $_ -notmatch '^\d+$' }).Count) { return 'broad, dynamic or ranged ports may cover a required service' }
    if ($ports -contains '3389' -or $ports -contains '22' -or $ports -contains '5985' -or $ports -contains '5986' -or
        $service -in 'TermService','sshd','WinRM' -or $program -match '\\sshd\.exe$') { return 'possible management connection' }
    return ''
}
function Test-RuleState([string]$name, [string]$state) {
    $items = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction Stop)
    return ($items.Count -eq 1 -and $items[0].Name -eq $name -and "$($items[0].Enabled)" -eq $state)
}
# A rule that opens every port is always offered. Turning it off must not close a port that has no other rule: those are named first.
function Get-OnlyOpened($rule, $others, $needed) {
    foreach ($port in $needed) {
        $else = @($others | Where-Object { $_.Name -ne $rule.Name -and -not $_.Every -and @($_.Ports | Where-Object { "$_" -eq "$port" -or ("$_" -match '^(\d+)-(\d+)$' -and [int]$port -ge [int]$Matches[1] -and [int]$port -le [int]$Matches[2]) }).Count })
        if (-not $else.Count) { $port }
    }
}
function Get-NeededPorts {
    # Remote Desktop and SSH can be on a port of their own (Town of Salem: SSH on 223)
    if ((Get-RegData 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0) { $rp = [int](Get-RegData 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'); if ($rp) { "$rp" } else { '3389' } }
    if ("$((Get-Service sshd -ErrorAction SilentlyContinue).Status)" -eq 'Running') {
        $ids = @(Get-Process -Name sshd -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
        $sp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess } | ForEach-Object { "$($_.LocalPort)" } | Select-Object -Unique)
        if ($sp.Count) { $sp } else { '22' }
    }
    foreach ($port in $portWords.Keys) { if ($port -notin '3389','22' -and (Get-KeepWord @() $portWords[$port]) -and @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue).Count) { $port } }
}
function Add-PortRule([string]$port, $from) {
    foreach ($proto in $(if ($port -in '53', '88', '389') { 'TCP', 'UDP' } else { 'TCP' })) {
        $id = "CP-Cleanup-port-$port-$proto"
        if (@(Get-NetFirewallRule -PolicyStore PersistentStore -Name $id -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' }).Count) { continue }
        Do-It "firewall rule for $proto port $port only (until now open through '$($from.DisplayName)')" {
            New-NetFirewallRule -Name $id -DisplayName "$proto port $port (made by Cleanup.ps1)" -Direction Inbound -Action Allow -Protocol $proto -LocalPort $port -Profile "$($from.Profile)" -ErrorAction Stop | Out-Null
        } { Test-RuleState $id 'True' } "Remove-NetFirewallRule -Name $(Q $id)"
    }
}
# Turning off a rule for every program also closes the ways in that its ports cover
function Get-WaysIn($ports, [string]$program) {
    if ($program -notin '','Any','System' -and $program -notmatch '\\svchost\.exe$') { return }
    foreach ($way in @('3389','Remote Desktop'), @('22','SSH'), @('5985','WinRM')) {
        if (@($ports | Where-Object { "$_" -eq $way[0] -or ("$_" -match '^(\d+)-(\d+)$' -and [int]$way[0] -ge [int]$Matches[1] -and [int]$way[0] -le [int]$Matches[2]) }).Count) { "$($way[1]) ($($way[0]))" }
    }
}
# $why says that the rule itself is bad. Then a broad port list is no reason to leave it on. $badProgram: a rule for a shell, or for a program
# in a temporary, public or user folder, lets in only that program, so no port, group label or missing filter protects it.
function Get-RuleBlock([string]$review, [string]$why, [bool]$badProgram, [string]$service) {
    if ($badProgram -and $service -notin 'TermService','sshd','WinRM' -and $review -match '^(broad|possible management|group label|incomplete)') { return '' }
    if ($why -and $review -like 'broad*') { return '' }
    return $review
}
if (Want 'firewall') {
    Step 'FIREWALL: effective inbound allow rules. Use Audit for blocks and outbound rules.'
    if ("$((Get-Service MpsSvc -ErrorAction SilentlyContinue).Status)" -ne 'Running') { Say '    the firewall is not running: run Harden.ps1, restart, then come back with -Only firewall' 'Yellow' }
    else {
        $portWords = @{ '3389' = @('rdp', 'remote desktop'); '22' = @('ssh', 'sftp', 'openssh', 'sshd'); '21' = @('ftp'); '80' = @('web', 'http', 'iis'); '443' = @('web', 'https', 'iis'); '53' = @('dns'); '25' = @('smtp', 'mail'); '445' = @('smb', 'file sharing'); '3306' = @('mysql', 'sql'); '1433' = @('sql', 'mssql'); '5900' = @('vnc'); '389' = @('ldap', 'ad', 'active directory'); '636' = @('ldap','ad','active directory'); '990' = @('ftp'); '88' = @('kerberos','ad','active directory'); '4433' = @('web'); '8080' = @('web','iis','http'); '8443' = @('web','iis','https') }
        $list = @(); $normal = 0
        $active = @(); $seen = @(); $everyRule = @()
        try { $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop) }
        catch { $script:failed++; Say '    FAILED: cannot enumerate effective inbound rules. No rule changes.' 'Red' }
        foreach ($fr in $active) {
            try {
                $path = [Environment]::ExpandEnvironmentVariables([string]($fr | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program)
                $noProg = $path -in '', 'Any', 'System'
                $pf = $fr | Get-NetFirewallPortFilter -ErrorAction Stop
                $ports = @($pf.LocalPort | ForEach-Object { "$_" })
                $anyPort = -not $ports.Count -or $ports -contains 'Any'
                $sv = [string]($fr | Get-NetFirewallServiceFilter -ErrorAction Stop).Service
                $from = @(($fr | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress) -join ','
            } catch {
                $script:failed++
                Say "    FAILED: unreadable filters for $($fr.DisplayName). Rule left alone." 'Red'
                continue
            }
            $every = $noProg -and $sv -in '', 'Any' -and $anyPort -and "$($pf.Protocol)" -in 'Any', 'TCP', 'UDP'
            if ("$($pf.Protocol)" -ne 'UDP') { $seen += @{ Name = $fr.Name; Ports = $ports; Every = $anyPort } }
            if ($path -match $engineRx) { continue }
            $badProgram = -not $noProg -and ($path -match $shellRx -or $path -match $badDirRx -or ($path -match '(?i)^[A-Z]:\\Users\\' -and -not (Test-Signed $path)))
            $why = ''; $note = ''
            $backdoorPort = @($ports | Where-Object { $_ -in '23', '1337', '4444', '4445', '5555', '6666', '6667', '12345', '31337' }).Count -gt 0
            # A server program can live in a user folder, so there part of its name is enough for -Keep. Shells, temporary and public folders need the full name.
            $userFolder = $badProgram -and -not $backdoorPort -and $path -notmatch $shellRx -and $path -notmatch $badDirRx
            if ($every) { if ($from -in '', 'Any') { $why = 'opens EVERY port to everyone' } else { $note = "opens every port to $from" } }
            elseif ($badProgram) { $why = 'for a shell, or a program in a public, temporary or user folder' }
            elseif ($backdoorPort) { $why = 'a port that Telnet or backdoors use' }
            elseif (-not $noProg -and -not (Test-Path -LiteralPath $path)) { $note = 'the program does not exist any more' }
            $word = Get-ProtectedRule $fr $ports $path $sv
            $review = Get-RuleBlock (Get-RuleReviewReason $fr $ports $path $sv) $why $badProgram $sv
            if ($word) { Say "    keep: $($fr.DisplayName)  (-Keep $word)$(if ($why -or $note) { "  [?] $why$note" })" $(if ($why) { 'Yellow' } else { 'DarkGray' }); continue }
            if ($review -or (-not $from -and -not $badProgram)) {
                Say "    [?] $($fr.DisplayName) [$($fr.Name), $($pf.Protocol) $($ports -join ',')] $why$note. Not offered: $(if ($review) { $review } else { 'incomplete filters' })" 'Yellow'
                continue
            }
            if (-not $why -and -not $noProg -and (Test-Signed $path)) { $normal++; continue }
            if (-not $why -or $userFolder) { $word = Get-KeepWord @($fr.DisplayName,$path,$sv) }
            if ($word) { Say "    keep: $($fr.DisplayName)  (-Keep $word)$(if ($why) { "  [?] $why" })" $(if ($why) { 'Yellow' } else { 'DarkGray' }); continue }
            $ways = @(Get-WaysIn $ports $path)
            if ($ways.Count) { $note += "$(if ($why -or $note) { '. ' })It also lets in $($ways -join ', '): check that another rule does, or you may lose that way in" }
            if ($every) { $everyRule += @{ Rule = $fr; Text = "$($fr.DisplayName)  [$($pf.Protocol) every port, profile $($fr.Profile)]   ($why$note)"; Bad = [bool]$why }; continue }
            $list += New-Entry "$($fr.DisplayName)  [$($pf.Protocol) port $($ports -join ','), profile $($fr.Profile)]$(if (-not $noProg) { " $path" })$(if ($why -or $note) { "   ($why$note)" })" ([bool]$why) $fr
        }
        if ($everyRule.Count) {
            $needed = @(Get-NeededPorts)
            foreach ($e in $everyRule) {
                $only = @(Get-OnlyOpened $e.Rule $seen $needed)
                $list += New-Entry "$($e.Text)$(if ($only.Count) { "   No other rule opens port $($only -join ', '), so a rule for just $(if ($only.Count -eq 1) { 'that port' } else { 'those ports' }) is made first" })" $e.Bad $e.Rule
                $e.Rule | Add-Member -NotePropertyName CpOnly -NotePropertyValue $only -Force
            }
        }
        if ($normal) { Say "    $normal rule(s) for signed Microsoft, Google, Mozilla or VMware programs not listed" 'DarkGray' }
        foreach ($it in @(Pick $list 'Turn off')) {
            try {
                $rn = $it.Data.Name
                if (-not (Test-RuleState $rn 'True')) { Say "    [?] Rule changed: $rn, skipped" 'Yellow'; continue }
                # A port that only this rule opens gets a rule of its own first. If that fails, the wide rule stays on.
                $before = $script:failed
                foreach ($port in @($it.Data.CpOnly | Where-Object { $_ })) { Add-PortRule $port $it.Data }
                if ($script:failed -gt $before) { Say "    $($it.Data.DisplayName) stays on, because port $($it.Data.CpOnly -join ', ') would be closed" 'Yellow'; continue }
                Do-It "firewall rule off: $($it.Data.DisplayName)" {
                    Disable-NetFirewallRule -PolicyStore PersistentStore -Name $rn -ErrorAction Stop
                } {
                    if (-not (Test-RuleState $rn 'False')) { return $false }
                    $stillOn = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $rn -ErrorAction Stop | Where-Object { "$($_.Enabled)" -eq 'True' })
                    return $stillOn.Count -eq 0
                } "Enable-NetFirewallRule -PolicyStore PersistentStore -Name $(Q $rn)" {
                    Enable-NetFirewallRule -PolicyStore PersistentStore -Name $rn -ErrorAction Stop
                    if (-not (Test-RuleState $rn 'True')) { throw 'Firewall rule restore not confirmed' }
                }
            } catch { Add-Failure "firewall rule $($it.Data.DisplayName)" $_ }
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
$certName = "CP-Cleanup $stamp $([guid]::NewGuid())"
function New-OwnCert { $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, 'localhost' -CertStoreLocation Cert:\LocalMachine\My -ErrorAction Stop; $c.FriendlyName = $certName; return $c }
if (Want 'web') {
    Step 'WEB SITES: who can change the files, and HTTPS'
    if ("$((Get-Service W3SVC -ErrorAction SilentlyContinue).Status)" -ne 'Running') { Say '    IIS is not running here' 'Green' }
    else {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        $sites = @(); $list = @(); $folders = [ordered]@{}
        try { $sites = @(Get-ChildItem IIS:\Sites -ErrorAction Stop) }
        catch { Add-Failure 'the web sites could not be read. Install the IIS management scripts (Install-WindowsFeature Web-Scripting-Tools), then run this with -Only web' $_ }
        $protectedRoots = @()
        foreach ($site in $sites) {
            $siteRoot = [Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)
            if (Test-KeptRoot $site.Name $siteRoot) { $protectedRoots += $siteRoot }
        }
        if ($Keep.Count -and (Get-Command Get-SmbShare -ErrorAction SilentlyContinue)) {
            foreach ($share in @(Get-SmbShare -ErrorAction SilentlyContinue)) { if ($share.Path -and (Test-KeptRoot $share.Name $share.Path)) { $protectedRoots += $share.Path } }
        }
        $protectedRoots += @($Keep | Where-Object { $_ -match '^[A-Za-z]:\\.' -and (Test-Path -LiteralPath $_ -PathType Container) })
        if ($sites.Count -and (Test-Path C:\inetpub)) { $folders['C:\inetpub'] = $true }
        foreach ($s in $sites) {
            $root = [Environment]::ExpandEnvironmentVariables([string]$s.PhysicalPath).TrimEnd('\'); $http = [bool]@($s.Bindings.Collection | Where-Object { $_.protocol -like 'http*' }).Count
            if ($root -and (Test-Path -LiteralPath $root) -and $root -notmatch '^[A-Za-z]:$') { $folders[$root] = [bool]($folders[$root]) -or $http }
        }
        foreach ($p in $folders.Keys) {
            try {
                $rules = @(Get-BroadWrite $p); if (-not $rules.Count) { continue }
                if (Test-ProtectedFolder $p $protectedRoots) { Say "    keep: $p  (-Keep names it, or a folder above it)" 'DarkGray'; continue }
                $who = @($rules | ForEach-Object { try { $_.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $_.IdentityReference.Value } } | Select-Object -Unique) -join ', '
                $list += New-Entry "${p}: $who may change files (they can only read afterwards; uploads into this folder stop, add its path to -Keep if the README needs them)" $folders[$p] @{ Fix = 'acl'; Path = $p; Children = @(Get-ProtectedChildren $p $protectedRoots | Where-Object { Test-Path -LiteralPath $_ }) }
            } catch { Add-Failure "could not read who may change $p" $_ }
        }
        $busy443 = [bool]@($sites | ForEach-Object { $_.Bindings.Collection } | Where-Object { $_.protocol -eq 'https' }).Count -or [bool]@(Get-NetTCPConnection -LocalPort 443 -State Listen -ErrorAction SilentlyContinue).Count
        # Port 443 can go to one site only, so the main site (the one on port 80) comes first.
        $mainFirst = @($sites | Sort-Object @{ Expression = { if (@($_.Bindings.Collection | Where-Object { $_.protocol -eq 'http' -and [string]$_.bindingInformation -match ':80:$' }).Count) { 0 } else { 1 } } }, @{ Expression = { [int]$_.Id } }); $to443 = ''
        foreach ($s in $mainFirst) {
            if (Get-NamedKeep $s.Name '') { continue }
            $hb = @($s.Bindings.Collection | Where-Object { $_.protocol -eq 'http' })
            if (-not $hb.Count -or [string]$s.State -ne 'Started' -or @($s.Bindings.Collection | Where-Object { $_.protocol -eq 'https' }).Count) { continue }
            if ($busy443 -or @($hb | Where-Object { [string]$_.bindingInformation -match ':$' }).Count -eq 0) { Say "    $($s.Name): no HTTPS. Add it by hand: IIS Manager > the site > Bindings ($(if ($to443) { "port 443 goes to $to443" } else { 'port 443 is taken, or the site needs its own host name' }))" 'Yellow'; continue }
            $list += New-Entry "$($s.Name): no HTTPS   (adds port 443 with a self-signed certificate; http keeps working)" $false @{ Fix = 'https'; Site = $s.Name }; $busy443 = $true; $to443 = $s.Name
        }
        $picked = @(Pick $list 'Fix'); $up = @(if ($picked.Count) { Get-SitesUp })
        foreach ($it in $picked) {
            try {
                if ($it.Data.Fix -eq 'acl') {
                    $p = $it.Data.Path; $old = (Get-Item -LiteralPath $p -Force).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access')
                    $kids = @(foreach ($c in $it.Data.Children) { @{ Path = $c; Old = (Get-Item -LiteralPath $c -Force).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access') } })
                    $undoAcl = (@(@{ Path = $p; Old = $old }) + $kids | ForEach-Object { "`$a = New-Object Security.AccessControl.DirectorySecurity; `$a.SetSecurityDescriptorSddlForm($(Q $_.Old), 'Access'); (Get-Item -LiteralPath $(Q $_.Path) -Force).SetAccessControl(`$a)" }) -join '; '
                    Do-It "$p can no longer be changed by everyone$(if ($kids.Count) { " (not changed: $(@($kids | ForEach-Object { $_.Path }) -join ', '))" })" {
                        foreach ($k in $kids) { $ki = Get-Item -LiteralPath $k.Path -Force; $ka = $ki.GetAccessControl('Access'); $ka.SetAccessRuleProtection($true, $true); $ki.SetAccessControl($ka) }
                        $item = Get-Item -LiteralPath $p -Force; $acl = $item.GetAccessControl('Access')
                        foreach ($r in Get-BroadWrite $p) { $acl.RemoveAccessRuleSpecific($r); $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($r.IdentityReference, [Security.AccessControl.FileSystemRights]'ReadAndExecute, Synchronize', $r.InheritanceFlags, $r.PropagationFlags, 'Allow'))) }
                        $item.SetAccessControl($acl)
                        $down = @($up | Where-Object { (Get-SitesUp) -notcontains $_ })
                        if ($down.Count) { throw "the web site $($down[0]) stopped answering" }
                    } { @(Get-BroadWrite $p).Count -eq 0 } $undoAcl {
                        foreach ($x in @(@{ Path = $p; Old = $old }) + $kids) {
                            $a0 = New-Object Security.AccessControl.DirectorySecurity
                            $a0.SetSecurityDescriptorSddlForm($x.Old, 'Access')
                            (Get-Item -LiteralPath $x.Path -Force -ErrorAction Stop).SetAccessControl($a0)
                        }
                    }
                } else {
                    $sn = $it.Data.Site
                    $created = @{ Binding = $false; Cert = $null }
                    $undo = "Import-Module WebAdministration; Remove-WebBinding -Name $(Q $sn) -Protocol https -Port 443 -IPAddress '*' -HostHeader ''; Get-ChildItem Cert:\LocalMachine\My | Where-Object { `$_.FriendlyName -eq $(Q $certName) } | Remove-Item"
                    Do-It "${sn}: HTTPS on port 443" {
                        $created.Cert = New-OwnCert
                        New-WebBinding -Name $sn -Protocol https -Port 443 -ErrorAction Stop
                        $created.Binding = $true
                        (Get-WebBinding -Name $sn -Protocol https -Port 443 -ErrorAction Stop).AddSslCertificate($created.Cert.Thumbprint, 'My')
                        Start-Sleep -Seconds 2
                    } { Test-Tls 443 } $undo {
                        if ($created.Binding) { Remove-WebBinding -Name $sn -Protocol https -Port 443 -IPAddress '*' -HostHeader '' -ErrorAction Stop }
                        if ($created.Cert) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($created.Cert.Thumbprint)" -ErrorAction Stop }
                    }
                }
            } catch { Add-Failure "$($it.Text)" $_ }
        }
    }
}

# ---------------------------------------------------------------- ssh
# With StrictModes on, sshd ignores a key file that somebody else may change. These files would stop working: fix their permissions first.
function Get-LooseKeyFiles {
    foreach ($kf in @(Get-Item "$env:ProgramData\ssh\administrators_authorized_keys", 'C:\Users\*\.ssh\authorized_keys' -Force -ErrorAction SilentlyContinue)) {
        try {
            $acl = $kf.GetAccessControl('Access, Owner'); $ok = @('S-1-5-18', 'S-1-5-32-544')
            $who = if ($kf.FullName -match '(?i)^C:\\Users\\([^\\]+)\\') { try { (New-Object Security.Principal.NTAccount $Matches[1]).Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' } } else { '' }
            if ($who) { $ok += $who }
            $loose = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and $ok -notcontains $_.IdentityReference.Value -and (([int64]$_.FileSystemRights) -band 0x500D0156) -ne 0 })
            if ($loose.Count -or $ok -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { $kf.FullName }
        } catch { $kf.FullName }
    }
}
function Get-SshChanges([string]$text, [string]$file, [bool]$config, [string]$ownerLabel) {
    $settings = @{
        PermitRootLogin = @('yes','no'); PermitEmptyPasswords = @('yes','no')
        LogLevel = @('QUIET','INFO'); HostbasedAuthentication = @('yes','no'); StrictModes = @('no','yes')
        PermitTunnel = @('yes','no'); PermitUserEnvironment = @('yes','no'); GatewayPorts = @('yes','no')
    }
    $lines = [regex]::Split($text, '(?<=\n)'); $after = ''
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i].Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        $data = @{ File = $file; Index = $i; Original = $lines[$i]; New = ''; Config = $config }
        if (-not $config) {
            $label = if ($line -match '(?:ssh-|ecdsa-|sk-)\S+\s+\S+\s+(.+)$') { $Matches[1].Trim() } else { 'unlabelled' }
            New-Entry "key '$label' signs in as $ownerLabel   ($file, line $($i+1))" $false $data
            continue
        }
        if ($line -match '^(?:Match|Include)(?:\s|=)') { $after = "line $($i+1), '$line'"; continue }   # Never edit what follows: it may hold only for some people. It is named below.
        if ($line -notmatch '^(\w+)\s+(\S+)$') { continue }
        $key = $Matches[1]; $value = $Matches[2].Trim('"')
        if ($key -eq 'PermitUserEnvironment' -and $value -ne 'no') { $value = 'yes' }     # a list of names is as unsafe as yes
        if ($settings.ContainsKey($key) -and $value -eq $settings[$key][0]) {
            $new = "$key $($settings[$key][1])"
            if ($after) { Say "    [?] ${file}, line $($i+1): $line   (after $after, so it is not changed here. By hand: open the file in Notepad as administrator, write '$new' or delete the line, then Restart-Service sshd)" 'Yellow'; continue }
            $data.New = $new + ($lines[$i] -replace '^[^\r\n]*','')
            $loose = @(if ($key -eq 'StrictModes') { Get-LooseKeyFiles })
            New-Entry "$line   (will be: $new, restarts a running SSH service)$(if ($loose.Count) { "   FIRST fix the permissions of $($loose -join ', '), or those keys stop working" })" (-not $loose.Count) $data   # also with -Keep ssh: keeping the service does not mean keeping an unsafe setting
        }
    }
}
# The welcome text everybody sees before signing in (Chocolate Factory: it held an administrator's password). Gives the file when it shows sign-in data.
function Get-LeakyBanner([string]$text) {
    if ($text -notmatch '(?im)^[ \t]*Banner[ \t]+(\S.*?)\s*$') { return }
    $bf = $Matches[1].Trim('"') -replace '__PROGRAMDATA__', $env:ProgramData -replace '/', '\'
    if ($bf -notmatch '^[A-Za-z]:\\' -or $neverRx.IsMatch($bf) -or -not (Test-Path -LiteralPath $bf -PathType Leaf)) { return }
    if ("$(Get-Content -LiteralPath $bf -Raw -ErrorAction Stop)" -match '(?i)\b(pass(word|wd|phrase)?|pwd)\b|\b(login|user(name)?|credentials?)\s*[:=]') { return $bf }
}
# Everyone, Users, Guests, Authenticated Users, INTERACTIVE or anonymous users who may change the file
function Get-WideWriters([string]$file) {
    $wide = 'S-1-1-0', 'S-1-5-32-545', 'S-1-5-32-546', 'S-1-5-11', 'S-1-5-4', 'S-1-5-7'
    foreach ($r in (Get-Item -LiteralPath $file -Force -ErrorAction Stop).GetAccessControl('Access').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ("$($r.AccessControlType)" -eq 'Allow' -and $wide -contains $r.IdentityReference.Value -and (([int64]$r.FileSystemRights) -band 0x500D0156) -ne 0) { try { $r.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $r.IdentityReference.Value } }
    }
}
function Get-SshReplacement([string]$text, $changes) {
    $lines = [regex]::Split($text, '(?<=\n)')
    foreach ($change in $changes) {
        $d = $change.Data
        if ($d.Index -ge $lines.Count -or $lines[$d.Index] -cne $d.Original) { throw 'SSH file changed during review' }
        $lines[$d.Index] = $d.New
    }
    return ($lines -join '')
}
function Assert-SshConfig([string]$binary, [string]$path) {
    & $binary -t -f $path 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sshd -t rejected the configuration' }
}
# Keep disk and service operations separate so the transaction can run under mocks.
function Read-SshFile([string]$path) { return [IO.File]::ReadAllText($path, (New-Object Text.UTF8Encoding($false, $true))) }
function Write-SshFile([string]$path, [string]$content) { [IO.File]::WriteAllText($path, $content, (New-Object Text.UTF8Encoding($false, $true))) }
function Save-SshFile([string]$path, [string]$dest) { [IO.File]::Copy($path, $dest) }
function Restore-SshFile([string]$path, [string]$src) { [IO.File]::WriteAllBytes($path, [IO.File]::ReadAllBytes($src)) }
function Set-SshSelection([string]$file, [string]$snapshot, $changes, [string]$saved) {
    $cfg = $changes[0].Data.Config
    $restart = $false
    if ((Read-SshFile $file) -cne $snapshot) { throw 'SSH file changed during review' }
    $nextText = Get-SshReplacement $snapshot $changes
    if ($cfg) {
        # The program is the one the service runs (Windows' own, or Microsoft's OpenSSH in Program Files). Without a service there is nothing to check or restart.
        $server = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction Stop
        $binary = if ($server) { (Split-Command $server.PathName).Exe } else { '' }
        if ($server -and ($binary -notmatch '(?i)\\sshd\.exe$' -or $server.State -notin 'Running','Stopped' -or -not (Test-Signed $binary 'Microsoft'))) { throw 'verify this SSH installation manually' }
        $restart = $server -and $server.State -eq 'Running'
        if ($binary) {
            Assert-SshConfig $binary $file
            $candidate = "$saved.candidate"
            Write-SshFile $candidate $nextText
            Assert-SshConfig $binary $candidate
        }
    }
    Save-SshFile $file $saved
    if ((Read-SshFile $saved) -cne $snapshot) { throw 'SSH file changed before backup' }
    $undo = "[IO.File]::WriteAllBytes($(Q $file), [IO.File]::ReadAllBytes($(Q $saved)))"
    if ($restart) { $undo += '; Restart-Service -Name sshd -ErrorAction Stop' }
    Do-It "updated $file" {
        Write-SshFile $file $nextText
        if ($cfg -and $binary) { Assert-SshConfig $binary $file }
        if ($restart) { Restart-Service -Name sshd -ErrorAction Stop }
    } {
        (Read-SshFile $file) -ceq $nextText -and (-not $restart -or (Get-Service sshd -ErrorAction Stop).Status -eq 'Running')
    } $undo {
        Restore-SshFile $file $saved
        if ($restart) {
            Assert-SshConfig $binary $file
            Restart-Service -Name sshd -ErrorAction Stop
            if ((Get-Service sshd -ErrorAction Stop).Status -ne 'Running') { throw 'SSH service did not recover' }
        }
    }
}
if (Want 'ssh') {
    Step 'SSH: review key sign-in and global settings. Keep a local console session open.'
    $sshCfg = "$env:ProgramData\ssh\sshd_config"; $list = @(); $snapshots = @{}; $cfgFree = $false
    foreach ($kf in @(Get-Item "$env:ProgramData\ssh\administrators_authorized_keys", 'C:\Users\*\.ssh\authorized_keys', $sshCfg -Force -ErrorAction SilentlyContinue)) {
        $file = $kf.FullName
        $keptParent = @($Keep | Where-Object { $_ -match '\\' -and $file.StartsWith(($_.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase) })
        if ($keptParent.Count -or ($kf.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-KeepWord @($file, $kf.Name) -Exact)) { Say "    Skipping protected file or link $file" 'Yellow'; continue }
        $ownerLabel = if ($file -match '(?i)^C:\\Users\\([^\\]+)\\') { "the user $($Matches[1])" } else { 'ANY administrator' }
        if ($file -eq $sshCfg) { $cfgFree = $true }
        try { $snapshots[$file] = Read-SshFile $file }
        catch { Say "    Cannot read $file as UTF-8. Review manually." 'Yellow'; continue }
        try { $list += @(Get-SshChanges $snapshots[$file] $file ($file -eq $sshCfg) $ownerLabel) } catch { Add-Failure "could not check $file" $_ }
    }
    if ($cfgFree) {
        try {
            $bf = if ($snapshots.ContainsKey($sshCfg)) { Get-LeakyBanner $snapshots[$sshCfg] }
            if ($bf) {
                $word = Get-KeepWord @($bf, (Split-Path $bf -Leaf)) -Exact; if (-not $word) { $word = @($Keep | Where-Object { $_ -match '\\' -and (Test-InFolder $bf $_) })[0] }
                if ($word) { Say "    keep: $bf  (-Keep $word) [!] this welcome text shows sign-in data" 'Yellow' }
                else { $list += New-Entry "the welcome text $bf shows sign-in data   (will be a neutral text)" $true @{ Fix = 'banner'; File = $bf } }
            }
        } catch { Add-Failure 'could not check the SSH welcome text' $_ }
        # Who may write to sshd_config controls who can sign in
        try {
            $wide = @(Get-WideWriters $sshCfg | Select-Object -Unique)
            if ($wide.Count) { $list += New-Entry "$($wide -join ', ') may change $sshCfg   (will be: only administrators)" $true @{ Fix = 'acl'; File = $sshCfg } }
        } catch { Add-Failure "could not check who may change $sshCfg" $_ }
    }
    $picked = @(Pick $list 'Fix')
    foreach ($it in @($picked | Where-Object { $_.Data.Fix })) {
        try {
            $sf = $it.Data.File
            if ($it.Data.Fix -eq 'banner') {
                $keepB = Join-Path $backup 'ssh-banner-before.txt'; Copy-Item -LiteralPath $sf -Destination $keepB -Force -ErrorAction Stop
                Do-It "SSH welcome text: neutral text in $sf" { [IO.File]::WriteAllLines($sf, [string[]]('This computer is for authorized use only.', 'Activity may be monitored and recorded.')) } `
                      { "$(Get-Content -LiteralPath $sf -Raw)" -like 'This computer is for authorized use only*' } "Copy-Item -LiteralPath $(Q $keepB) -Destination $(Q $sf) -Force"
            } else {
                $was = (Get-Item -LiteralPath $sf -Force -ErrorAction Stop).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'); $safe = 'D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)'
                Do-It 'sshd_config: only administrators can change it' { $a = New-Object Security.AccessControl.FileSecurity; $a.SetSecurityDescriptorSddlForm($safe, 'Access'); (Get-Item -LiteralPath $sf -Force -ErrorAction Stop).SetAccessControl($a) } `
                      { @(Get-WideWriters $sf).Count -eq 0 } "`$a = New-Object Security.AccessControl.FileSecurity; `$a.SetSecurityDescriptorSddlForm($(Q $was), 'Access'); (Get-Item -LiteralPath $(Q $sf) -Force).SetAccessControl(`$a)"
            }
        } catch { Add-Failure "$($it.Text)" $_ }
    }
    $picked = @($picked | Where-Object { -not $_.Data.Fix })
    $index = 0
    foreach ($file in @($picked | ForEach-Object { $_.Data.File } | Select-Object -Unique)) {
        $index++
        $changes = @($picked | Where-Object { $_.Data.File -eq $file })
        try { Set-SshSelection $file $snapshots[$file] $changes (Join-Path $backup "ssh-$index.original") }
        catch { Say "    FAILED: $file - $($_.Exception.Message)" 'Red'; $script:failed++ }
    }
}

# ---------------------------------------------------------------- ftp
if (Want 'ftp') {
    Step 'FTP: IIS FTP sites'
    $ftp = Get-Service FTPSVC -ErrorAction SilentlyContinue
    if (-not $ftp) { Say '    IIS FTP is not installed' 'Green' }
    elseif ($ftp.StartType -eq 'Disabled') { Say '    IIS FTP is disabled, nothing to secure' 'Green' }
    else {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        function Get-IisValue([string]$sitePath, [string]$prop) { $v = Get-ItemProperty -LiteralPath $sitePath -Name $prop -ErrorAction Stop; if ($null -ne $v -and $v.PSObject.Properties['Value']) { return $v.Value }; return $v }
        function Get-FtpWriteRules([string]$siteName) { return @(Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.ftpServer/security/authorization/add' -ErrorAction Stop | Where-Object { "$($_.accessType)" -eq 'Allow' -and "$($_.permissions)" -match 'Write' -and "$($_.users)" -in '*', '?' }) }
        $auth = 'ftpServer.security.authentication.anonymousAuthentication.enabled'; $ssl = 'ftpServer.security.ssl.controlChannelPolicy'; $sslData = 'ftpServer.security.ssl.dataChannelPolicy'
        $list = @()
        $ftpSites = @(); try { $ftpSites = @(Get-ChildItem IIS:\Sites -ErrorAction Stop) } catch { Add-Failure 'the FTP sites could not be read. Install the IIS management scripts (Install-WindowsFeature Web-Scripting-Tools), then run this with -Only ftp' $_ }
        foreach ($site in $ftpSites) {
            try {
                if (-not @($site.Bindings.Collection | Where-Object { $_.protocol -eq 'ftp' }).Count) { continue }
                $sp = "IIS:\Sites\$($site.Name)"
                # -Keep ftp keeps the FTP service, not its unsafe settings
                $kept = Get-KeptSite $site
                if ("$(Get-IisValue $sp $auth)" -eq 'True') {
                    if (Get-KeepWord @() @('anonymous', 'anonymous ftp', 'ftp anonymous')) { Say "    keep: $($site.Name) anonymous login  (-Keep anonymous)" 'DarkGray' }
                    else { $list += New-Entry "$($site.Name): anonymous login is ON   (will be turned off$(if ($kept) { '; add anonymous to -Keep if the README wants it' }))" $true @{ Fix = 'anon'; Site = $site.Name } }
                }
                $uploads = Get-KeepWord @() @('uploads', 'upload', 'ftp upload', 'ftp uploads')
                if ($uploads) { Say "    keep: $($site.Name) uploads  (-Keep $uploads)" 'DarkGray' }
                else { foreach ($rule in Get-FtpWriteRules $site.Name) { $list += New-Entry "$($site.Name): '$($rule.users)' may WRITE   (will become read-only)$(if ($kept) { '; add uploads to -Keep if the README needs them' })" $true @{ Fix = 'write'; Site = $site.Name; User = "$($rule.users)"; Old = "$($rule.permissions)" } } }
                if ("$(Get-IisValue $sp $ssl)" -notin 'SslRequire', '1' -or "$(Get-IisValue $sp $sslData)" -notin 'SslRequire', '1') {
                    if (Get-IisValue $sp 'ftpServer.security.ssl.serverCertHash') { $list += New-Entry "$($site.Name): encryption is optional   (will be required; old FTP clients stop working)" $false @{ Fix = 'ssl'; Site = $site.Name; Old = @("$(Get-IisValue $sp $ssl)", "$(Get-IisValue $sp $sslData)") } }
                    else { Say "    $($site.Name): encryption is not required, and the site has no certificate yet. Add one first: IIS Manager > the site > FTP SSL Settings" 'Yellow' }
                }
                if ("$(Get-IisValue $sp 'ftpServer.logFile.enabled')" -eq 'False') { $list += New-Entry "$($site.Name): logging is OFF   (will be turned on)" $true @{ Fix = 'log'; Site = $site.Name } }
            } catch { Add-Failure "could not read all settings of the FTP site $($site.Name)" $_ }
        }
        $picked = @(Pick $list 'Fix')
        $config = "$env:windir\System32\inetsrv\config\applicationHost.config"
        if ($picked.Count) { try { Copy-Item -LiteralPath $config -Destination (Join-Path $backup 'applicationHost.config') -ErrorAction Stop } catch { Add-Failure 'no copy of applicationHost.config. UNDO.txt still has a line for each change' $_ } }
        # Each undo reverses only its own setting. The copy of applicationHost.config is a last resort: it would also undo later IIS fixes.
        $load = 'Import-Module WebAdministration; '
        foreach ($it in $picked) {
            try {
                $sn = $it.Data.Site; $sp = "IIS:\Sites\$sn"
                switch ($it.Data.Fix) {
                    'anon'  { Do-It "${sn}: anonymous login off" { Set-ItemProperty -LiteralPath $sp -Name $auth -Value $false -ErrorAction Stop } { "$(Get-IisValue $sp $auth)" -eq 'False' } "${load}Set-ItemProperty -LiteralPath $(Q $sp) -Name $auth -Value `$true" }
                    'write' { $fu = $it.Data.User; $oldPerm = $it.Data.Old; $ff = "system.ftpServer/security/authorization/add[@users='$fu' and @accessType='Allow']"
                              Do-It "${sn}: '$fu' is read-only" { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $sn -Filter $ff -Name permissions -Value 'Read' -ErrorAction Stop } { @(Get-FtpWriteRules $sn | Where-Object { "$($_.users)" -eq $fu }).Count -eq 0 } "${load}Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(Q $sn) -Filter $(Q $ff) -Name permissions -Value $(Q $oldPerm)" }
                    'ssl'   { $o = $it.Data.Old
                              Do-It "${sn}: encryption required" { foreach ($pn in $ssl, $sslData) { Set-ItemProperty -LiteralPath $sp -Name $pn -Value 'SslRequire' -ErrorAction Stop } } { "$(Get-IisValue $sp $ssl)" -in 'SslRequire', '1' -and "$(Get-IisValue $sp $sslData)" -in 'SslRequire', '1' } "${load}Set-ItemProperty -LiteralPath $(Q $sp) -Name $ssl -Value $(Q $o[0]); Set-ItemProperty -LiteralPath $(Q $sp) -Name $sslData -Value $(Q $o[1])" }
                    'log'   { Do-It "${sn}: logging on" { Set-ItemProperty -LiteralPath $sp -Name ftpServer.logFile.enabled -Value $true -ErrorAction Stop } { "$(Get-IisValue $sp 'ftpServer.logFile.enabled')" -eq 'True' } "${load}Set-ItemProperty -LiteralPath $(Q $sp) -Name ftpServer.logFile.enabled -Value `$false" }
                }
            } catch { Add-Failure "$($it.Text)" $_ }
        }
    }
}

if (Want 'ftp') {
    $fzDir = @("$env:ProgramData\filezilla-server", "$env:windir\System32\config\systemprofile\AppData\Local\filezilla-server") | Where-Object { (Test-Path -LiteralPath "$_\users.xml") -or (Test-Path -LiteralPath "$_\settings.xml") } | Select-Object -First 1
    if ($fzDir) {
        Step 'FTP: FileZilla Server'
        # -Keep ftp or filezilla keeps the server, not an unsafe setting
        $list = @(); $mountRx = '[ \t]*<mount_point\b(?=[^>]*\b(?:new_)?native_path="[A-Za-z]:(\\|/)?")[^>]*/>\r?\n?'      # a folder that is a whole drive
        foreach ($n in 'users.xml', 'groups.xml') {
            $x = "$fzDir\$n"
            try {
                if (-not (Test-Path -LiteralPath $x)) { continue }
                foreach ($m in @([regex]::Matches([IO.File]::ReadAllText($x), $mountRx) | ForEach-Object { $_.Value } | Select-Object -Unique)) {
                    $drive = [regex]::Match($m, 'native_path="([A-Za-z]:[^"]*)"').Groups[1].Value
                    $word = @($Keep | Where-Object { $_.TrimEnd('\', '/') -ieq $drive.TrimEnd('\', '/') })[0]
                    if ($word) { $script:keepUsed[$word] = $true; Say "    keep: $drive stays shared  (-Keep $word)" 'Yellow'; continue }
                    $list += New-Entry "a whole drive is shared: $drive as $([regex]::Match($m, 'tvfs_path="([^"]*)"').Groups[1].Value)   (will not be shared any more)" $true @{ File = $x; Old = $m; New = ''; What = "the whole drive $drive is no longer shared" }
                }
            } catch { Add-Failure "could not check $x" $_ }
        }
        $x = "$fzDir\settings.xml"
        try {
            if (Test-Path -LiteralPath $x) {
                $t = [IO.File]::ReadAllText($x)
                foreach ($m in @([regex]::Matches($t, '(?s)<listener>.*?</listener>') | ForEach-Object { $_.Value } | Select-Object -Unique)) {
                    if ($m -match '<tls_mode>0</tls_mode>') { $list += New-Entry "port $([regex]::Match($m, '<port>(\d+)').Groups[1].Value) also accepts sign-ins without encryption   (will need encryption; old FTP clients stop working)" $false @{ File = $x; Old = $m; New = $m.Replace('<tls_mode>0</tls_mode>', '<tls_mode>2</tls_mode>'); What = 'encryption required' } }
                }
                if ($t -match '<enabled_types>(\d+)</enabled_types>') { Say "    log level: $(switch ([int64]$Matches[1]) { 0 { 'off' } 15 { 'normal' } 31 { 'warning' } 63 { 'info' } 127 { 'debug' } 255 { 'verbose' } default { $_ } })   (Administer FileZilla Server > Server > Configure > Logging, if the README wants another one)" 'DarkGray' }
            }
        } catch { Add-Failure "could not check $x" $_ }
        # Changes one file while the server is stopped, so the server cannot write its old settings over it
        $setFz = {
            param([string]$file, [scriptblock]$change, [bool]$run)
            if ($run -and "$((Get-Service filezilla-server -ErrorAction Stop).Status)" -ne 'Stopped') { Stop-Service filezilla-server -Force -ErrorAction Stop }
            & $change
            if ($run) { Start-Service filezilla-server -ErrorAction Stop; Start-Sleep -Seconds 3; if ("$((Get-Service filezilla-server -ErrorAction Stop).Status)" -ne 'Running') { throw 'FileZilla Server does not run any more' } }
        }
        $fzNo = 0
        foreach ($it in @(Pick $list 'Fix')) {
            try {
                $ff = $it.Data.File; $old = $it.Data.Old; $nw = $it.Data.New; $fzNo++
                $keepF = Join-Path $backup "filezilla-$fzNo-$(Split-Path $ff -Leaf)"; Copy-Item -LiteralPath $ff -Destination $keepF -Force -ErrorAction Stop
                $t = [IO.File]::ReadAllText($ff); if (-not $t.Contains($old)) { throw 'the file changed during the review' }
                $t2 = $t.Replace($old, $nw); [void][xml]$t2
                $on = "$((Get-Service filezilla-server -ErrorAction SilentlyContinue).Status)" -eq 'Running'
                $undo = "Copy-Item -LiteralPath $(Q $keepF) -Destination $(Q $ff) -Force"; if ($on) { $undo = "Stop-Service filezilla-server -Force -ErrorAction SilentlyContinue; $undo; Start-Service filezilla-server" }
                Do-It "FileZilla Server: $($it.Data.What)" { & $setFz $ff { [IO.File]::WriteAllText($ff, $t2, (New-Object Text.UTF8Encoding $false)) } $on } { -not [IO.File]::ReadAllText($ff).Contains($old) } $undo `
                      { if ([IO.File]::ReadAllText($ff) -cne $t) { & $setFz $ff { Copy-Item -LiteralPath $keepF -Destination $ff -Force -ErrorAction Stop } $on } elseif ($on) { Start-Service filezilla-server -ErrorAction Stop } }
            } catch { Add-Failure "FileZilla Server: $($it.Data.What)" $_ }
        }
    }
}

# ---------------------------------------------------------------- done
Step 'Finish'
if ($Apply) {
    Say "  $script:done change(s) made, $script:failed failed." 'Cyan'
    Say "  Log, backups and UNDO.txt: $backup" 'Cyan'
    if ($script:moved) { Say "  $script:moved file(s) were moved to $backup\files, not deleted. When the score looks right, delete that folder." 'Yellow' }
    if ($script:folderNo) { Say "  Whole program folders were moved to $backup\folders." 'Yellow' }
    if ($script:restart) { Say '  Restart this computer: a disabled service is still running until then.' 'Yellow' }
    if ($script:ranThings) { Say '  You removed a task or service that ran by itself. It may have switched settings back (firewall, Defender), so run Harden.ps1 once more.' 'Yellow' }
    Say '  Check the score report now. If points went DOWN, open UNDO.txt and undo the last changes.' 'Cyan'
} else {
    Say "  Preview only: $script:found item(s) listed, nothing changed. Run again with -Apply to choose what to fix." 'Cyan'
}
$unused = @($Keep | Where-Object { -not $script:keepUsed[$_] -and -not ($_ -match '\\' -and (Test-Path -LiteralPath $_)) })   # a real folder with nothing to protect in it is not a typo
if ($unused.Count -and $Only.Count -eq 0) { Say "  These -Keep words matched nothing here. Check the spelling: $($unused -join ', ')" 'Yellow' }
Say '  Still by hand: the rest of the Audit.ps1 report. For Firefox, Thunderbird and Windows updates run Update.ps1.' 'Cyan'
if ($script:failed) { exit 1 }
exit 0
