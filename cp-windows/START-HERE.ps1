<#
.SYNOPSIS
  Menu for the CyberPatriot Windows scripts (Audit / Users / Harden).

.DESCRIPTION
  Normally started by START-HERE.cmd (right-click > Run as administrator).
  Needs only what Windows already has: Windows PowerShell 5.1 and an administrator
  account. Nothing is installed. Nothing is downloaded, except the README web page
  when you choose R and answer y to "Allow reading it from the internet?".

  It picks the scripts that match this computer:
    Windows 10 / 11 (workstation)          -> windows-10-11\
    Windows Server / domain controller     -> windows-server\
  and runs each one in this window, so you can read the output and answer its questions.

  Windows Server: R reads the README for you (windows-server\Read-Readme.ps1). After you
  check what it read, Users (2, 3) reads the README again with -Readme instead of the
  Notepad list, and Harden (4, 5) gets the critical services you confirmed (-CriticalService).
  On a domain controller, Harden apply asks whether to fix the domain GPOs (n adds -SkipDomainGpo).

  Manual alternative (elevated PowerShell, in the extracted folder):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-10-11\Audit.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$Here = $PSScriptRoot
$PS   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Notepad  = Join-Path $env:SystemRoot 'System32\notepad.exe'
$Explorer = Join-Path $env:SystemRoot 'explorer.exe'

function Write-Title([string]$t) { Write-Host ''; Write-Host ('=' * 72) -ForegroundColor DarkCyan; Write-Host "  $t" -ForegroundColor Cyan; Write-Host ('=' * 72) -ForegroundColor DarkCyan }
function Wait-Enter { Read-Host 'Press Enter to go back to the menu' | Out-Null }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'This needs administrator rights. Right-click START-HERE.cmd and choose Run as administrator.' -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}

# Files extracted from a ZIP downloaded with a browser carry the "downloaded from the internet" mark.
# Remove it from this package's own files only (nothing outside this folder is touched).
Get-ChildItem -LiteralPath $Here -Recurse -File -Force -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

# ------------------------------------------------------------------ which scripts fit this computer
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$productType = [int]$os.ProductType          # 1 workstation, 2 domain controller, 3 server
$role = switch ($productType) { 1 { 'workstation' } 2 { 'domain controller' } 3 { 'server' } default { 'unknown' } }
$folderName = if ($productType -eq 1) { 'windows-10-11' } else { 'windows-server' }
$Scripts = Join-Path $Here $folderName
if (-not (Test-Path -LiteralPath (Join-Path $Scripts 'Audit.ps1'))) {
    Write-Host "The folder $Scripts is missing. Extract the whole ZIP (right-click > Extract All) and run START-HERE.cmd from the extracted folder." -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}

$desktop = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path -LiteralPath $desktop)) { $desktop = $Here }   # never fall back to the Public desktop (every user can read it)

# README reader (windows-server only). After R: $script:Rd = @{ Source = README path or 'auto'; Online = y/n; Info = parsed JSON }
# and $script:CritSvc = the critical services the student confirmed. A new R clears both first.
$Reader    = Join-Path $Scripts 'Read-Readme.ps1'
$hasReader = Test-Path -LiteralPath $Reader
$script:Rd = $null
$script:CritSvc = @()

function Read-YesNo([string]$Question, [bool]$Default) {
    $a = "$(Read-Host $Question)".Trim()
    if (-not $a) { return $Default }
    return ($a -match '^(?i)(y|yes)$')
}

# Switches each script accepts, read from its own param() block. Only on/off switches are offered: the menu sets
# -DryRun, -Apply and -AllowOnline itself, and value parameters (-ListFile, -Readme, -CriticalService) too.
function Get-ScriptSwitches([string]$path) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if (-not $ast.ParamBlock) { return @() }
    return @($ast.ParamBlock.Parameters | Where-Object { $_.StaticType -eq [switch] } | ForEach-Object { $_.Name.VariablePath.UserPath } | Where-Object { $_ -notin 'DryRun', 'Apply', 'AllowOnline' })
}

# One parameter of a script's param() block (or $null), to see whether this version of the script has it.
function Get-ScriptParam([string]$path, [string]$name) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if (-not $ast.ParamBlock) { return $null }
    return @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq $name })[0]
}

function Invoke-TeamScript([string]$Name, [string[]]$Fixed, [string]$Note) {
    $path = Join-Path $Scripts $Name
    $set = @($Fixed | Where-Object { $_ -like '-*' } | ForEach-Object { $_.TrimStart('-') })
    $allowed = @(Get-ScriptSwitches $path | Where-Object { $set -notcontains $_ })   # a switch the menu already set is not offered again
    Write-Title "$Name  ($folderName)"
    if ($Note) { Write-Host $Note -ForegroundColor Yellow }
    $extra = @()
    if ($allowed.Count) {
        Write-Host ('Optional switches: ' + (($allowed | ForEach-Object { "-$_" }) -join '  ')) -ForegroundColor Gray
        Write-Host '(see the README for what each one does)' -ForegroundColor DarkGray
        while ($true) {
            $answer = Read-Host 'Type switches separated by spaces, or just press Enter for none'
            $extra = @($answer -split '\s+' | Where-Object { $_ })
            $bad = @($extra | Where-Object { $_.TrimStart('-') -notin $allowed -or $_ -notmatch '^-' })
            if (-not $bad.Count) { break }
            Write-Host ("Not a switch of ${Name}: " + ($bad -join ' ')) -ForegroundColor Red
        }
        if ($extra -contains '-Force') { Write-Host '-Force runs a script on a computer it was not written for. Only do this if you know why.' -ForegroundColor Yellow }
    }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $path) + $Fixed + $extra
    if ($Fixed -contains '-CriticalService') {
        # powershell.exe -File would hand "RDP,DNS" to the script as ONE string; with -Command PowerShell reads it as a list.
        # The command holds only the script path (in single quotes) and menu values (switch names, service names of letters only).
        $cmd = "& '" + $path.Replace("'", "''") + "' " + ((@($Fixed) + @($extra)) -join ' ') + '; exit $LASTEXITCODE'
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd)
    }
    Write-Host ''
    Write-Host ('Running: powershell.exe ' + (($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')) -ForegroundColor DarkGray
    Write-Host ''
    & $PS @argList
    $code = $LASTEXITCODE
    Write-Host ''
    Write-Host "$Name finished (exit code $code). Reports and backups are on the Desktop: $desktop" -ForegroundColor Cyan
    Wait-Enter
}

function Get-UsersListFile {
    $file = Join-Path $desktop 'README-users.txt'
    if (-not (Test-Path -LiteralPath $file)) {
        $template = @(
            '# Paste the README lists under the headers below, then save (Ctrl+S) and close Notepad.',
            '# The README''s own headers ("Authorized Administrators:" / "Authorized Users:") also work as-is.',
            '# Lines starting with # or with "password" are ignored. "(you)" after a name is fine.',
            '',
            '[admins]',
            '',
            '[users]',
            ''
        )
        Set-Content -LiteralPath $file -Value $template -Encoding UTF8
    }
    Write-Host "Notepad opens $file." -ForegroundColor Yellow
    Write-Host 'Paste the Authorized Administrators and Authorized Users lists from the README, save, and close Notepad.' -ForegroundColor Yellow
    Start-Process -FilePath $Notepad -ArgumentList ('"' + $file + '"') -Wait
    Read-Host 'When the list is saved, press Enter' | Out-Null   # newer Notepad can return before you close it
    $names = @(Get-Content -LiteralPath $file | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') -and $_ -notmatch '^(?i)(\[(admins?|users?)\]|authorized\b.*)$' })
    if (-not $names.Count) { Write-Host 'The list is still empty. Nothing was run.' -ForegroundColor Red; return $null }
    return $file
}

# ------------------------------------------------------------------ R: read the README (windows-server only)
function Find-WebReadmeShortcut {
    # README .url files that point to a web page, found by Read-Readme.ps1's own search. It is dot-sourced inside this
    # function, so only its functions are defined (nothing runs) and they are gone when this function returns.
    . $Reader
    foreach ($f in @(Find-ReadmeFiles | Where-Object { $_ -match '(?i)\.url$' })) {
        $u = ''; try { $u = Get-ShortcutUrl $f } catch { }
        if ($u -match '^(?i)https?://') { [pscustomobject]@{ File = $f; Url = $u } }
    }
}

function Invoke-Reader([string]$ReadmePath, [bool]$Online) {
    # Read-Readme.ps1 in its own powershell.exe; results go to the Desktop. The exit code is left in $script:ReaderExit.
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Reader, '-OutDir', $desktop)
    if ($ReadmePath) { $argList += @('-Path', $ReadmePath) }
    if ($Online) { $argList += '-AllowOnline' }
    Write-Host ''
    Write-Host ('Running: powershell.exe ' + (($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')) -ForegroundColor DarkGray
    Write-Host ''
    & $PS @argList
    $script:ReaderExit = $LASTEXITCODE
}

function Get-HardenServiceNames {
    # The names Harden.ps1 -CriticalService accepts: its ValidateSet if it has one, else the list agreed with the other bots.
    $p = Get-ScriptParam (Join-Path $Scripts 'Harden.ps1') 'CriticalService'
    $set = @()
    if ($p) { $set = @($p.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' } | ForEach-Object { $_.PositionalArguments } | ForEach-Object { "$($_.Value)" } | Where-Object { $_ }) }
    if ($set.Count) { return $set }
    return @('RDP', 'SMB', 'IIS', 'FTP', 'DNS', 'DHCP', 'AD', 'Print', 'SSH', 'SQL', 'WinRM', 'SNMP', 'SMTP')
}

function Select-CriticalService($info) {
    # The student confirms the critical services. Listed ones default to yes, ones only mentioned in the text to no.
    # Only names Harden knows are passed on; the rest must be protected by hand.
    $known = @(Get-HardenServiceNames)
    $norm = { param($n) @($known | Where-Object { $_ -ieq $n })[0] }
    $keep = New-Object System.Collections.Generic.List[string]
    $svc = @($info.criticalServices)
    Write-Host ''
    if (-not $svc.Count) { Write-Host 'No critical services were found in the README. Read it yourself; Harden runs with its normal settings.' -ForegroundColor Yellow; return @() }
    $listed = @($svc | Where-Object { $_.how -eq 'listed' -and (& $norm $_.name) } | ForEach-Object { & $norm $_.name })
    $other = @($svc | Where-Object { -not (& $norm $_.name) } | ForEach-Object { $_.name })
    if ($listed.Count -and (Read-YesNo "The README LISTS these critical services: $($listed -join ', '). Keep them working in Harden? [Y/n]" $true)) { foreach ($s in $listed) { $keep.Add($s) } }
    # Required AND said to be not needed in the same README: kept unless the student says no (breaking it costs points).
    foreach ($c in @($svc | Where-Object { $_.how -eq 'conflict' -and (& $norm $_.name) })) {
        $n = & $norm $c.name
        if (Read-YesNo "The README both REQUIRES $n and says it is NOT needed (see the warnings above). Keep $n working in Harden? [Y/n]" $true) { $keep.Add($n) }
    }
    foreach ($m in @($svc | Where-Object { $_.how -eq 'mentioned' -and (& $norm $_.name) })) {
        $n = & $norm $m.name
        if (Read-YesNo "The README only MENTIONS $n (see the warnings above). Is $n a critical service to keep working? [y/N]" $false) { $keep.Add($n) }
    }
    if ($other.Count) { Write-Host "Harden has no setting for these, so protect them by hand (do not stop, disable or remove them): $($other -join ', ')" -ForegroundColor Yellow }
    return @($keep | Where-Object { $_ -match '^[A-Za-z]+$' } | Select-Object -Unique)
}

function Get-ReadmeUsersArgs {
    $a = @('-Readme', $script:Rd.Source)
    if ($script:Rd.Online) { $a += '-AllowOnline' }
    return $a
}

function Invoke-ReadmeReader {
    Write-Title 'R  Read the README  (Read-Readme.ps1, read-only)'
    Write-Host 'It finds the README and reads the admin and user lists and the critical services.' -ForegroundColor Yellow
    Write-Host "Results: readme-parsed-users.txt and readme-parsed.json in $desktop" -ForegroundColor Yellow
    $script:Rd = $null; $script:CritSvc = @()   # a failed new read never leaves an old one in use
    $online = $false
    $web = @(Find-WebReadmeShortcut)
    if ($web.Count) {
        Write-Host ''
        foreach ($w in $web) { Write-Host "  README shortcut $($w.File)"; Write-Host "    -> $($w.Url)" -ForegroundColor Gray }
        $online = Read-YesNo 'The README is a web page. Allow reading it from the internet? [y/N]' $false
    }
    $src = 'auto'
    Invoke-Reader '' $online
    if ($script:ReaderExit -ne 0) {
        Write-Host ''
        if ($script:ReaderExit -eq 3) { Write-Host 'No README was read. If the README is a web page: open it in a browser, press Ctrl+S and save it as .html (for example on the Desktop).' -ForegroundColor Yellow }
        else { Write-Host 'The README was not used, to be safe (see the red lines above).' -ForegroundColor Yellow }
        $p = "$(Read-Host 'Type the full path of the README file (.html .htm .txt .url .lnk), or press Enter to go back')".Trim().Trim('"')
        if (-not $p) { Write-Host 'Nothing was read. Menu 2 and 3 still work with the Notepad list.'; Wait-Enter; return }
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Write-Host "File not found: $p" -ForegroundColor Red; Wait-Enter; return }
        $p = (Resolve-Path -LiteralPath $p).ProviderPath
        if (-not $online -and $p -match '(?i)\.url$' -and "$(Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue)" -match '(?im)^\s*URL\s*=\s*https?://') {
            $online = Read-YesNo 'The README is a web page. Allow reading it from the internet? [y/N]' $false
        }
        $src = $p
        Invoke-Reader $p $online
        if ($script:ReaderExit -ne 0) { Write-Host "The README could not be read (exit code $($script:ReaderExit)). Use menu 2 and 3 with the Notepad list instead." -ForegroundColor Red; Wait-Enter; return }
    }
    $info = $null
    try { $info = Get-Content -LiteralPath (Join-Path $desktop 'readme-parsed.json') -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
    if (-not $info) { Write-Host 'Could not read readme-parsed.json. Use menu 2 and 3 with the Notepad list instead.' -ForegroundColor Red; Wait-Enter; return }
    Write-Host ''
    if (-not (Read-YesNo 'Did you check the lists above against the README, and are they right? [y/N]' $false)) {
        Write-Host 'Not used. Menu 2 and 3 use the Notepad list (paste the lists by hand).' -ForegroundColor Yellow
        Wait-Enter; return
    }
    $script:Rd = @{ Source = $src; Online = $online; Info = $info }
    $script:CritSvc = @(Select-CriticalService $info)
    Write-Host ''
    Write-Host "Users (menu 2 and 3) will read this README again itself: Users.ps1 -Readme $src" -ForegroundColor Cyan
    Write-Host ('Harden (menu 4 and 5) will keep these critical services working: ' + $(if ($script:CritSvc.Count) { $script:CritSvc -join ', ' } else { '(none)' })) -ForegroundColor Cyan
    if (Read-YesNo 'Run the Users dry run (menu 2) with this README now? [Y/n]' $true) {
        Invoke-TeamScript 'Users.ps1' @(Get-ReadmeUsersArgs) 'Dry run: it only reports.'
    } else { Wait-Enter }
}

function Get-UsersArgs {
    # After R (checked by the student): Users.ps1 reads the README again itself with -Readme. Otherwise the Notepad list.
    if ($script:Rd) {
        $what = $(if ($script:Rd.Source -eq 'auto') { 'the README found on this computer' } else { $script:Rd.Source })
        if (Read-YesNo "Use the README read with R ($what)? Users.ps1 reads it again now. [Y/n]" $true) { return @(Get-ReadmeUsersArgs) }
    }
    $f = Get-UsersListFile
    if ($f) { return @('-ListFile', $f) }
    return $null
}

function Get-HardenArgs([bool]$Apply) {
    # Harden switches from the README (critical services) and, for apply on a domain controller, the SYSVOL question.
    # Returns @{ Args = ... }, or $null when Harden should not run.
    $hp = Join-Path $Scripts 'Harden.ps1'
    $a = @()
    if ($script:CritSvc.Count) {
        if (Get-ScriptParam $hp 'CriticalService') {
            $a += @('-CriticalService', ($script:CritSvc -join ','))
            Write-Host "README critical services Harden keeps working: $($script:CritSvc -join ', ')" -ForegroundColor Cyan
        } else {
            Write-Host "This Harden.ps1 has no -CriticalService, so it cannot keep $($script:CritSvc -join ', ') safe by itself. Read its dry run; -KeepServices keeps all services." -ForegroundColor Yellow
            if (-not (Read-YesNo 'Run it anyway? [y/N]' $false)) { return $null }
        }
    }
    if ($Apply -and $productType -eq 2) {
        # -SkipDomainGpo leaves the GPO files in SYSVOL AND the default GPOs' status, links, WMI filter and permissions alone.
        Write-Host 'Domain GPO fixes are scored. Say n only if the README says not to change Group Policy.' -ForegroundColor Yellow
        if (-not (Read-YesNo 'Also fix the domain Group Policy objects (GPO files in SYSVOL, default GPO links/status)? [Y/n]' $true)) {
            if (Get-ScriptParam $hp 'SkipDomainGpo') { $a += '-SkipDomainGpo' }
            else { Write-Host 'This Harden.ps1 has no -SkipDomainGpo, so it would edit SYSVOL. Not applied.' -ForegroundColor Red; return $null }
        }
    }
    return @{ Args = $a }
}

function Show-Help {
    Write-Title 'How to use this on a practice image'
    Write-Host '  PRACTICE ONLY, never in a competition round: these scripts were made with AI' -ForegroundColor Yellow
    Write-Host '  assistance, and the CyberPatriot 19 Rules Book (3010.4.D) does not allow that.' -ForegroundColor Yellow
    Write-Host ''
    @(
        '  1. Read the README. Answer the Forensics Questions FIRST (changes can destroy the evidence).',
        '     Take a VM snapshot first.',
        '  2. Read README (R, Windows Server): reads the user lists and critical services for you.',
        '     Check what it read against the README. If it cannot read it (web page, odd layout),',
        '     save the page as .html and type its path, or paste the lists by hand in step 4.',
        '  3. Audit (1): read-only. It lists problems as [!] and saves a report on the Desktop.',
        '  4. Users (2, then 3): uses the README read with R, or the lists you paste in Notepad.',
        '     The dry run only reports; apply asks y/N before every change (delete, demote, promote, create, enable).',
        '  5. Harden dry run (4): shows every change it would make, changes nothing.',
        '  6. Harden (5): applies the settings. It saves a backup folder on the Desktop first.',
        '     It never deletes users, never turns Remote Desktop on/off and never blocks ports.',
        '     It keeps the critical services you confirmed in R working.',
        '  7. Reboot, run Audit again, and fix the remaining [!] lines by hand using the checklist (6).',
        '',
        "  This computer is a $role, so the menu uses the $folderName scripts.",
        '  Every script also runs on its own:',
        "    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\$folderName\Audit.ps1",
        '  Full details: README.md in this folder.'
    ) | ForEach-Object { Write-Host $_ }
    Wait-Enter
}

# ------------------------------------------------------------------ menu
while ($true) {
    Clear-Host
    Write-Title 'CyberPatriot Windows scripts'
    Write-Host ("  Computer : {0}  ({1}, build {2})" -f $env:COMPUTERNAME, $os.Caption, $os.BuildNumber)
    Write-Host ("  Role     : {0}{1}" -f $role, $(if ($cs.PartOfDomain) { ", domain $($cs.Domain)" } else { ', not in a domain' }))
    Write-Host ("  Scripts  : {0}" -f $Scripts)
    if ($productType -ne 1 -and [int]$os.BuildNumber -lt 20348) { Write-Host '  Note     : the server scripts are tuned for Server 2022; on this older server try the dry runs first.' -ForegroundColor Yellow }
    if ($hasReader) {
        if ($script:Rd) { Write-Host ("  README   : read with R ({0} admins, {1} users); critical services kept: {2}" -f @($script:Rd.Info.admins).Count, @($script:Rd.Info.users).Count, $(if ($script:CritSvc.Count) { $script:CritSvc -join ', ' } else { 'none' })) }
        else { Write-Host '  README   : not read yet (R)' -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host '  Practice images only, never in a competition round (H explains why).' -ForegroundColor Yellow
    Write-Host '  Answer the Forensics Questions before running anything that changes the system.' -ForegroundColor Yellow
    Write-Host ''
    if ($hasReader) { Write-Host '   R  Read README      read the user lists and critical services (read-only)' }
    Write-Host '   1  Audit            read-only report of problems'
    Write-Host '   2  Users dry run    compare accounts with the README (changes nothing)'
    Write-Host '   3  Users apply      same, asks y/N before each change'
    Write-Host '   4  Harden dry run   show what Harden would change (changes nothing)'
    Write-Host '   5  Harden apply     apply the security settings (backup first)'
    Write-Host '   6  Checklist        open the one-page checklist'
    Write-Host '   7  Desktop          open the folder with the reports and backups'
    Write-Host '   H  Help             the order to do things in'
    Write-Host '   Q  Quit'
    Write-Host ''
    $choice = (Read-Host 'Choose').Trim().ToUpperInvariant()
    switch ($choice) {
        'R' { if ($hasReader) { Invoke-ReadmeReader } }
        '1' { Invoke-TeamScript 'Audit.ps1' @() 'Read-only: it changes nothing.' }
        '2' { $u = Get-UsersArgs; if ($u) { Invoke-TeamScript 'Users.ps1' @($u) 'Dry run: it only reports.' } else { Wait-Enter } }
        '3' {
            $u = Get-UsersArgs
            if ($u) { Invoke-TeamScript 'Users.ps1' (@($u) + '-Apply') 'It asks y/N before EVERY change. Answer n when unsure; check the README first.' } else { Wait-Enter }
        }
        '4' { $h = Get-HardenArgs $false; if ($h) { Invoke-TeamScript 'Harden.ps1' (@('-DryRun') + @($h.Args)) 'Dry run: it changes nothing.' } else { Wait-Enter } }
        '5' {
            Write-Host ''
            Write-Host 'Harden changes security settings on this computer.' -ForegroundColor Yellow
            Write-Host 'Forensics Questions answered? Snapshot taken (when practicing)? Dry run read?' -ForegroundColor Yellow
            if ((Read-Host 'Type YES to apply') -ceq 'YES') {
                $h = Get-HardenArgs $true
                if ($h) { Invoke-TeamScript 'Harden.ps1' @($h.Args) 'Applying. Reboot when it finishes.' } else { Wait-Enter }
            }
            else { Write-Host 'Not applied.'; Wait-Enter }
        }
        '6' { Start-Process -FilePath (Join-Path $Here 'playbook\print\checklist.html') }
        '7' { Start-Process -FilePath $Explorer -ArgumentList ('"' + $desktop + '"') }
        'H' { Show-Help }
        'Q' { exit 0 }
        default { }
    }
}
