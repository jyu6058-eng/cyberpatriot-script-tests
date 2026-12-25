<#
.SYNOPSIS
  Find the CyberPatriot README and read its lists: authorized administrators, authorized users,
  the operator marked "(you)" and the critical services. Read-only: it changes nothing on this computer.

.DESCRIPTION
  Windows Server 2022 version (Windows PowerShell 5.1, nothing to install).
  Shared interface, agreed with the other team bots (keep these names and fields):
    Read-Readme.ps1 [-Path <file.html|.htm|.txt|.url|.lnk>] [-OutDir <dir>] [-AllowOnline]

  Where it looks when there is no -Path: files whose name contains "readme" or "read me" on every
  user's Desktop (OneDrive Desktops too) and on the Public Desktop, then under C:\aeacus and
  C:\CyberPatriot (the same search as images\inject.py). It reads
    .html / .htm  as the text a browser shows (scripts, styles and comments dropped)
    .txt
    .url          the URL= line: a file:/// link is read from this disk; a web link, see below
    .lnk          the target, found with WScript.Shell; only a file on this computer
  Files over 5 MB are ignored. A file whose text has no "authorized" in it is skipped. Our own
  results (readme-parsed-users.txt) and START-HERE's pasted list (README-users.txt) are never read.
  If two README files give DIFFERENT lists, it stops (exit 2) and lists them: pass the right one with -Path.

  Web README: real competition images put a .url to a web page on the Desktop. That page is read
  ONLY with -AllowOnline (START-HERE asks you first), ONLY over HTTPS, without credentials, waiting
  at most 20 seconds and reading at most 2 MB. Nothing on the page is run and the page is not saved.
  If the server answers with a redirect, it stops (exit 2). Without -AllowOnline, or when offline:
  open the README in a browser, press Ctrl+S, save it as .html and pass that file with -Path.

  What it takes from the README:
    - The "Authorized Administrators:" and "Authorized Users:" lists (or [admins] / [users]), with the
      same rules as Users.ps1: lines starting with "password" (or #) are dropped, "(you)" marks you, text in
      parentheses after a name is a note, lines starting with ( or [ are notes, a note opened with "("
      may go on over the next lines until ")", and lines that cannot be account names are ignored.
      "Authorized Administrators and Users" is a section title, not a header. A list ends at a heading,
      or at a blank line that is not followed by another name. An admin listed again under users stays
      an admin (warning). DOMAIN\name and name@domain become name (warning): Users.ps1 compares logon names.
      The full name is kept in "qualifiedNames" (name -> DOMAIN\name; name@corp.example.com -> corp.example.com\name).
      Stops (exit 2) when a name is under both lists, or two entries give the same logon name (NEBULA\bob, OTHER\bob).
    - Passwords: a line with "password" (or pwd, pw, secret) anywhere in it is never a name or a service and is
      never shown (in scenario prose, where HTML makes a paragraph one line: that sentence). "Password:" alone on a line: the next line (the password) is dropped too, unless it is a
      heading (then a warning says the record is incomplete). "name - password: X" keeps only the name.
    - Critical services: the lines under a "Critical Services" heading (or after "Critical Services:"),
      saved as "listed", plus well-known service words anywhere else in the text (Remote Desktop, file
      sharing, IIS, FTP, DNS, DHCP, Active Directory, printing, SSH, SQL, WinRM, mail, SNMP), saved as
      "mentioned": a human must confirm those. Names Harden knows: RDP SMB IIS FTP DNS DHCP AD Print SSH
      SQL WinRM SNMP SMTP (mail). Anything else listed is kept as the README wrote it. A line that says a service
      is NOT needed ("DNS is not required", "no longer used") adds nothing (a warning says so); that is never a
      reason to disable it. A line that protects it ("do not disable DNS") is a normal listing. A service the
      README both requires and negates ("must keep FTP running" + "FTP is not required") stays a critical
      service with how "conflict" and a warning: Harden keeps protecting it, a human decides.

  Results, in -OutDir (default: your Desktop; if there is none, this script's folder; never C:\Users\Public):
    readme-parsed-users.txt  the lists in Users.ps1's -ListFile format ("(you)" kept, never a password)
    readme-parsed.json       UTF-8: { "schema": 1, "source", "sourceKind": "html|txt|url-file|url-web|lnk",
                             "you", "admins", "users", "qualifiedNames": { "name": "DOMAIN\\name" },
                             "criticalServices": [ { "name", "how": "listed|mentioned|conflict" } ],
                             "warnings" }
  Old copies of both are deleted first and new ones are written only when the README was read, so a
  failed run never leaves an old list behind.

  Exit codes: 0 read. 2 stopped to be safe: no "Authorized Administrators" header, no admins, no "Authorized
  Users" header, a name under both lists, two README entries for the same logon name (NEBULA\bob and
  OTHER\bob), README files that disagree, or a web redirect. 3 no README found, or the web README was not read.

  Other scripts can dot-source this file to use its functions; then nothing runs. Do it inside a function
  or script block (its parameters $Path, $OutDir and $AllowOnline would replace variables with those names):
    & { . .\Read-Readme.ps1; Find-ReadmeFiles }

.USAGE
  Elevated PowerShell (START-HERE.cmd menu R does this for you):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Read-Readme.ps1
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Read-Readme.ps1 -Path "C:\Users\me\Desktop\README.html"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Read-Readme.ps1 -AllowOnline
  -NoProfile stops a planted PowerShell profile from running in the script.
  Check the summary against the README, then (Users.ps1 reads the README again itself):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Users.ps1 -Readme auto
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Harden.ps1 -DryRun -CriticalService RDP,DNS
#>
[CmdletBinding()]
param(
    [string]$Path,
    [string]$OutDir,
    [switch]$AllowOnline
)

# ================================================================ settings (also used by the functions)
$MaxFileBytes = 5MB      # README files larger than this are ignored
$MaxWebBytes  = 2MB      # a README web page larger than this is not used
$OutNames     = @('readme-parsed-users.txt', 'readme-parsed.json')
$NotReadme    = @('readme-parsed-users.txt', 'README-users.txt')   # our results and START-HERE's pasted list: not the README
$HeadMark     = [string][char]1   # marks a line that was an HTML heading (h1-h6, title) in the converted text
# The headers Users.ps1 accepts. "Authorized Administrators and Users" is a section title, not a header.
$AdminHdrRx   = '^(?i)(\[(admins?|administrators?)\]|authorized\s+admin(istrator)?s?\s*:?)$'
$UserHdrRx    = '^(?i)(\[users?\]|authorized\s+users?\s*:?)$'
$TitleRx      = '^(?i)authorized\s+admin'
$BadNameRx    = '["/\\\[\]:;|=,+*?<>]'   # Users.ps1: a line with these characters cannot be an account name
$PwWordRx     = '(?i)\bpass(word|wd)|\b(pwd|pw|secret)\b'   # a "name" with one of these words may hold a password ("jdoe Password1!"): never written
# A line with "password" ANYWHERE in it is never a name or a service and is never shown (only "name - password: X" keeps its name).
$PwLineRx     = '(?i)pass\s*(word|wd|phrase)|\b(pwd|pw|secret)\b'
# "Password:" alone on a line: the password is on the next line, which is dropped too (unless it is a heading).
$PwAloneRx    = '^(?i)\W*(password|passwd|passphrase|pwd|pw)\s*[:=]?\s*$'
# "name - password: X" / "name, pwd = X" / "name | password X": the name before the separator is kept, the rest dropped.
# \p{Pd} is any dash (hyphen, en dash, em dash).
$PwAfterRx    = '^(?<name>[^\s:=,;|]+)\s*[\p{Pd}|,;:=]+\s*(pass\s*(word|wd|phrase)|pwd|pw)\b'
# A service line that says it is NOT needed ("DNS is not required", "no longer used", "do not install FTP") adds no service.
# But a line that protects it ("do not disable DNS", "must not be stopped") is a normal listing.
$NegativeRx   = '(?i)\bnot\b|n''t\b|\bno\s+longer\b|\bnever\b|\bunnecessary\b|\bunneeded\b|\bno\s+need\b'
$ProtectRx    = '(?i)\b(not|never|n''t)\s+(be\s+|get\s+|ever\s+)?(stop|disabl|remov|uninstall|turn(ed)?\s+off|shut|break|broken|interrupt|touch|modif|chang|block|clos)'
# Other README section titles: a list ends at them even in a .txt file, where there are no HTML headings.
$HeadingRx    = '^(?i)(competition\s+(scenario|guidelines|rules)|forensics?\s+questions?|unique\s+identifier|critical\s+services?\b.*|scoring(\s+report)?|answer\s+key)\s*:?$'
$CritHdrRx    = '^(?i)\W*critical\s+services?\s*(:\s*(.*))?$'
$SaveHint     = @(
    'If the README is a web page: open it in a browser, press Ctrl+S, save it as .html (for example on your Desktop),',
    'then run Read-Readme.ps1 -Path <that file>  (START-HERE menu R asks for the path).')
# Service words -> the names Harden.ps1 -CriticalService takes. Order = order in the output.
$ServiceRules = [ordered]@{
    RDP   = '(?i)\bRDP\b|\bremote\s+desktop\b|\bterminal\s+serv(er|ers|ices?)\b'
    SMB   = '(?i)\bSMB\b|\bSamba\b|\bCIFS\b|\bfile\s+shar\w*|\bshared\s+folders?\b|\bfile\s+servers?\b|\bnetwork\s+shares?\b'
    IIS   = '(?i)\bIIS\b|\bweb\s*servers?\b|\bInternet\s+Information\s+Services\b|\bW3SVC\b'
    FTP   = '(?i)\bFTPS?\b|\bfile\s+transfer\s+protocol\b|\bFileZilla\b'
    DNS   = '(?i)\bDNS\b'
    DHCP  = '(?i)\bDHCP\b'
    AD    = '(?i)\bActive\s+Directory\b|\bAD\s*DS\b|\bdomain\s+controllers?\b|\bdomain\s+services\b'
    Print = '(?i)\bprinters?\b|\bprinting\b|\bprint\s+(server|spooler|services?)\b|\bspooler\b'
    SSH   = '(?i)\bOpenSSH\b|\bSSH\b|\bsshd\b|\bSFTP\b'
    SQL   = '(?i)\b\w*SQL\b|\bMariaDB\b|\bdatabase\s+servers?\b'
    WinRM = '(?i)\bWinRM\b|\bWindows\s+Remote\s+Management\b|\bPowerShell\s+remoting\b|\bWS-Management\b'
    SMTP  = '(?i)\bSMTP\b|\bPOP3\b|\bIMAP\b|\bhMailServer\b|\b(e-?)?mail\s+serv(er|ers|ices?)\b|\bExchange\s+Server\b'   # Harden's name for mail
    SNMP  = '(?i)\bSNMP\b'
}

# ================================================================ reading files
function ConvertFrom-ReadmeBytes([byte[]]$Bytes) {
    # Browsers and editors save as UTF-8 (with or without BOM), UTF-16 (LE/BE) or Windows-1252.
    $b = $Bytes
    if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($b, 3, $b.Length - 3) }
    if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
    if ($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($b, 2, $b.Length - 2) }
    if ($b.Length -ge 4 -and $b[0] -ne 0 -and $b[1] -eq 0 -and $b[2] -ne 0 -and $b[3] -eq 0) { return [Text.Encoding]::Unicode.GetString($b) }   # UTF-16 LE, no BOM
    try { return (New-Object Text.UTF8Encoding($false, $true)).GetString($b) }
    catch { return [Text.Encoding]::GetEncoding(1252).GetString($b) }
}

function Read-ReadmeFile([string]$File) {
    # The file's text. Throws when it is missing, a folder, or larger than 5 MB.
    $fi = Get-Item -LiteralPath $File -Force -ErrorAction Stop
    if ($fi.PSIsContainer) { throw "$File is a folder" }
    if ($fi.Length -gt $MaxFileBytes) { throw "$File is larger than 5 MB - ignored" }
    return ConvertFrom-ReadmeBytes ([IO.File]::ReadAllBytes($fi.FullName))
}

function Format-ReadmeText([string]$Text) {
    # One trimmed line per line (NBSP counts as a space), at most one blank line in a row.
    $sb = New-Object System.Text.StringBuilder
    $blank = $true
    foreach ($l in (($Text -replace "`r`n?", "`n").Replace([string][char]0xA0, ' ') -split "`n")) {
        $t = $l.Trim()
        $isHead = $t.StartsWith($HeadMark, [StringComparison]::Ordinal)
        $t = $t.Replace($HeadMark, '').Trim()
        if (-not $t) { if (-not $blank) { [void]$sb.Append("`n") }; $blank = $true; continue }
        if ($isHead) { $t = $HeadMark + $t }
        [void]$sb.Append($t).Append("`n"); $blank = $false
    }
    return $sb.ToString().TrimEnd("`n")
}

function ConvertFrom-ReadmeHtml([string]$Html) {
    # The text a browser shows. Comments, <script> and <style> are dropped (never run); <br>, <p>, <li>, <tr>
    # and block ends become new lines; other tags are removed; entities (&amp; &nbsp; &#233;) are decoded.
    # Spaces and new lines in the HTML source only count inside <pre>, as in a browser.
    $o = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline'
    $s = [regex]::Replace($Html, '<!--.*?(-->|$)', ' ', $o)
    $s = [regex]::Replace($s, '<(script|style)\b.*?(</\1\s*>|$)', ' ', $o)
    $sb = New-Object System.Text.StringBuilder
    foreach ($part in [regex]::Split($s, '(<pre\b[^>]*>.*?</pre\s*>)', $o)) {
        if ($part -match '^(?is)<pre\b') { [void]$sb.Append($part) } else { [void]$sb.Append([regex]::Replace($part, '\s+', ' ')) }
    }
    $s = $sb.ToString()
    $s = [regex]::Replace($s, '<br\b[^>]*>', "`n", $o)
    $s = [regex]::Replace($s, '<(h[1-6]|title)\b[^>]*>', "`n`n" + $HeadMark, $o)
    $s = [regex]::Replace($s, '</(h[1-6]|title)\s*>', "`n`n", $o)
    $s = [regex]::Replace($s, '<(li|tr|dt|dd)\b[^>]*>', "`n", $o)
    $s = [regex]::Replace($s, '<(td|th)\b[^>]*>', ' ', $o)
    $s = [regex]::Replace($s, '</?(p|div|pre|ul|ol|dl|table|thead|tbody|tfoot|blockquote|section|article|header|footer|main|nav|aside|form|fieldset|address|center|hr|body|head|html)\b[^>]*>', "`n`n", $o)
    $s = [regex]::Replace($s, '<[^>]*>', '')
    return Format-ReadmeText ([Net.WebUtility]::HtmlDecode($s))
}

function Get-ShortcutUrl([string]$File) {
    # The URL= line of an Internet shortcut (.url files are small INI files).
    # A user:password@ part is replaced by <hidden>: never printed, and Get-WebReadme refuses such a link.
    $m = [regex]::Match([string](Read-ReadmeFile $File), '(?im)^\s*URL\s*=\s*(\S[^\r\n]*?)\s*$')
    if ($m.Success) { return ($m.Groups[1].Value -replace '^(?i)([a-z][a-z0-9+.-]*://)[^/?#@\s]*@', '${1}<hidden>@') }
    return ''
}

function Resolve-FileUrl([string]$Url) {
    # file:///C:/aeacus/ReadMe.html -> C:\aeacus\ReadMe.html. Only a path on this computer, never \\server\share.
    $p = $null
    try { $u = New-Object Uri($Url); if ($u.IsFile -and -not $u.IsUnc) { $p = $u.LocalPath } } catch { }
    if (-not $p) {
        $t = [Uri]::UnescapeDataString(($Url -replace '^(?i)file:/*', ''))
        if ($t -match '^[A-Za-z]:[\\/]') { $p = $t.Replace('/', '\') }
    }
    if ($p -and $p -match '^[A-Za-z]:\\') { return $p }
    return $null
}

function Resolve-LnkTarget([string]$File) {
    # Reads the shortcut's target with WScript.Shell (nothing is started).
    $sh = New-Object -ComObject WScript.Shell
    try { return [string]$sh.CreateShortcut($File).TargetPath }
    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) }
}

function Read-TargetText([string]$Target) {
    # A shortcut's local target: only .html/.htm/.txt files (never a program, never another shortcut).
    $e = [IO.Path]::GetExtension($Target).ToLowerInvariant()
    if ($e -eq '.html' -or $e -eq '.htm') { return ConvertFrom-ReadmeHtml (Read-ReadmeFile $Target) }
    if ($e -eq '.txt') { return Format-ReadmeText (Read-ReadmeFile $Target) }
    throw "it points to $Target, which is not an .html, .htm or .txt file"
}

function Get-WebReadme([string]$Url) {
    # Only called with -AllowOnline. HTTPS only, no redirects, no credentials, 20 s, at most 2 MB.
    # The page is only turned into text: nothing on it is run, and it is not saved.
    $r = [pscustomobject]@{ Status = 'offline'; Text = $null; Message = ''; Target = '' }
    if ($Url -notmatch '^(?i)https://') { $r.Status = 'web-refused'; $r.Message = 'not HTTPS - not read'; return $r }
    # No credentials: a link with user:password@ in it is not used (and its text is never printed).
    $uo = $null; try { $uo = New-Object Uri($Url) } catch { }
    if (-not $uo -or $uo.UserInfo) { $r.Status = 'web-refused'; $r.Message = 'not a plain https:// address (a user name or password in it?) - not read'; return $r }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $resp = $null; $iwrErr = @()
    try { $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 20 -ErrorAction SilentlyContinue -ErrorVariable iwrErr }
    catch { $iwrErr = @($_) }
    $code = 0
    if ($resp) {
        $code = [int]$resp.StatusCode
        try { $r.Target = [string]$resp.Headers['Location'] } catch { }
    } else {
        foreach ($e in @($iwrErr)) {
            $wr = $null; try { $wr = $e.Exception.Response } catch { }
            if ($wr) { try { $code = [int]$wr.StatusCode; $r.Target = [string]$wr.Headers['Location'] } catch { } }
        }
    }
    if (($code -ge 300 -and $code -lt 400) -or (-not $resp -and "$iwrErr" -match '(?i)redirect')) {
        $r.Status = 'redirect'
        $r.Message = 'redirect to ' + $(if ($r.Target) { $r.Target } else { '(target not given)' })
        return $r
    }
    if (-not $resp) { $r.Message = 'could not read it: ' + $(if (@($iwrErr).Count) { @($iwrErr)[0].Exception.Message } else { 'no answer' }); return $r }
    if ($code -ne 200) { $r.Message = "the server answered $code"; return $r }
    $ctype = ''; try { $ctype = [string]$resp.Headers['Content-Type'] } catch { }
    $content = $resp.Content
    if ($content -isnot [string] -or ($ctype -and $ctype -notmatch '(?i)text/(html|plain)|xhtml')) { $r.Status = 'error'; $r.Message = "not a web page ($ctype)"; return $r }
    if ([int64]$resp.RawContentLength -gt $MaxWebBytes -or $content.Length -gt $MaxWebBytes) { $r.Status = 'error'; $r.Message = 'larger than 2 MB - not used'; return $r }
    $r.Status = 'ok'
    if ($ctype -match '(?i)text/plain') { $r.Text = Format-ReadmeText $content } else { $r.Text = ConvertFrom-ReadmeHtml $content }
    return $r
}

function Read-ReadmeCandidate([string]$File, [bool]$Online) {
    # One README file -> Status ok (Text set), web-declined, web-refused, redirect, offline or error (Message says why).
    $c = [pscustomobject]@{ File = $File; Kind = ''; Source = $File; Status = 'error'; Text = $null; Message = ''; Url = '' }
    try {
        $ext = [IO.Path]::GetExtension($File).ToLowerInvariant()
        if ($ext -eq '.html' -or $ext -eq '.htm') { $c.Kind = 'html'; $c.Text = ConvertFrom-ReadmeHtml (Read-ReadmeFile $File); $c.Status = 'ok' }
        elseif ($ext -eq '.txt') { $c.Kind = 'txt'; $c.Text = Format-ReadmeText (Read-ReadmeFile $File); $c.Status = 'ok' }
        elseif ($ext -eq '.url') {
            $c.Url = Get-ShortcutUrl $File
            if ($c.Url -match '^(?i)file:') {
                $c.Kind = 'url-file'
                $t = Resolve-FileUrl $c.Url
                if (-not $t) { throw "it points to $($c.Url), which is not a file on this computer" }
                $c.Source = $t; $c.Text = Read-TargetText $t; $c.Status = 'ok'
            } elseif ($c.Url -match '^(?i)https?://') {
                $c.Kind = 'url-web'; $c.Source = $c.Url
                if (-not $Online) { $c.Status = 'web-declined'; $c.Message = 'a web page: not read without -AllowOnline' }
                else {
                    Write-Host "Reading the README web page $($c.Url) ..." -ForegroundColor Gray
                    $w = Get-WebReadme $c.Url
                    $c.Status = $w.Status; $c.Text = $w.Text; $c.Message = $w.Message
                }
            } elseif ($c.Url) { throw "it points to $($c.Url), which is neither a file nor a web page" }
            else { throw 'the shortcut has no URL= line' }
        }
        elseif ($ext -eq '.lnk') {
            $c.Kind = 'lnk'
            $t = Resolve-LnkTarget $File
            if (-not $t -or $t -notmatch '^[A-Za-z]:\\') { throw "its target '$t' is not a file on this computer (only local targets are read)" }
            $c.Source = $t; $c.Text = Read-TargetText $t; $c.Status = 'ok'
        }
        else { throw 'not a type this script reads (.html .htm .txt .url .lnk)' }
    } catch { $c.Status = 'error'; $c.Message = $_.Exception.Message }
    return $c
}

# ================================================================ finding README files
function Get-ReadmeFolders {
    # Every user's Desktop (also OneDrive\Desktop), the Public Desktop and yours (even if redirected).
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $dirs = New-Object System.Collections.Generic.List[string]
    $cand = New-Object System.Collections.Generic.List[string]
    $cand.Add([Environment]::GetFolderPath('Desktop')); $cand.Add([Environment]::GetFolderPath('CommonDesktopDirectory'))
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        $p = (Get-ItemProperty -LiteralPath $k.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($p) { $roots.Add([string]$p) }
    }
    $usersDir = (Split-Path ([Environment]::SystemDirectory) -Qualifier) + '\Users'
    foreach ($d in @(Get-ChildItem -LiteralPath $usersDir -Directory -Force -ErrorAction SilentlyContinue)) { $roots.Add($d.FullName) }
    foreach ($r in $roots) {
        $cand.Add((Join-Path $r 'Desktop'))
        foreach ($od in @(Get-ChildItem -LiteralPath $r -Directory -Filter 'OneDrive*' -Force -ErrorAction SilentlyContinue)) { $cand.Add((Join-Path $od.FullName 'Desktop')) }
    }
    foreach ($d in $cand) {
        if (-not $d) { continue }
        $d = $d.TrimEnd('\')
        if ($seen.Add($d) -and (Test-Path -LiteralPath $d -PathType Container)) { $dirs.Add($d) }
    }
    return $dirs.ToArray()
}

function Get-FilesUnder([string]$Root, [int]$MaxDepth = 6) {
    # All files under a folder, without following junctions/symbolic links (a planted loop cannot hang this).
    $out = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return $out.ToArray() }
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@($Root, 0))
    $count = 0
    while ($queue.Count -gt 0 -and $count -lt 20000) {
        $item = $queue.Dequeue()
        foreach ($e in @(Get-ChildItem -LiteralPath $item[0] -Force -ErrorAction SilentlyContinue)) {
            $count++
            if ($e.PSIsContainer) {
                if ($item[1] -lt $MaxDepth -and -not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $queue.Enqueue(@($e.FullName, ($item[1] + 1))) }
            } else { $out.Add($e.FullName) }
        }
    }
    return $out.ToArray()
}

function Find-ReadmeFiles {
    # README candidates: name matches "read ?me", type .html .htm .txt .url .lnk (as images\inject.py).
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($d in @(Get-ReadmeFolders)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue)) { $all.Add($f.FullName) }
    }
    $root = (Split-Path ([Environment]::SystemDirectory) -Qualifier) + '\'
    foreach ($n in 'aeacus', 'CyberPatriot') { foreach ($f in @(Get-FilesUnder (Join-Path $root $n))) { $all.Add($f) } }
    $ok = @('.html', '.htm', '.txt', '.url', '.lnk')
    $res = New-Object System.Collections.Generic.List[string]
    foreach ($f in $all) {
        $name = [IO.Path]::GetFileName($f)
        if ($name -notmatch '(?i)read ?me' -or $ok -notcontains [IO.Path]::GetExtension($f).ToLowerInvariant()) { continue }
        if ($NotReadme -contains $name) { continue }
        if ($seen.Add($f)) { $res.Add($f) }
    }
    return $res.ToArray()
}

# ================================================================ parsing the README text
function Test-OpenNote([string]$s) {
    # True when the line opens a "(" note that does not close on the same line.
    return (($s.Split('(').Count - 1) -gt ($s.Split(')').Count - 1))
}

function ConvertTo-AccountName([string]$Name) {
    # DOMAIN\name and name@domain -> name (Users.ps1 compares logon names; a backslash would make the line unusable).
    if ($Name -match '^[^\\/\s]+\\([^\\/\s]+)$') { return $matches[1] }
    if ($Name -match '^([^@\s]+)@[A-Za-z0-9][A-Za-z0-9.-]*$') { return $matches[1] }
    return $Name
}

function Get-QualifiedName([string]$Name) {
    # DOMAIN\name -> DOMAIN\name, name@corp.example.com -> corp.example.com\name; a bare name -> $null.
    if ($Name -match '^([^\\/\s]+)\\([^\\/\s]+)$') { return "$($matches[1])\$($matches[2])" }
    if ($Name -match '^([^@\s]+)@([A-Za-z0-9][A-Za-z0-9.-]*)$') { return "$($matches[2])\$($matches[1])" }
    return $null
}

function Test-NegativeService([string]$Text) {
    # True when the text says a service is NOT needed ("DNS is not required"), but not when it protects it ("do not disable DNS").
    return ($Text -match $NegativeRx -and $Text -notmatch $ProtectRx)
}

function Test-ReadmeIdentity($Qualified, [string[]]$Admins, [string[]]$Users, [string]$ComputerName, [string]$DnsDomain, [string[]]$NetbiosDomain, [bool]$PartOfDomain, [bool]$IsDC, [string[]]$LocalNames) {
    # Users.ps1 -Readme calls this before it offers any change. $Qualified: bare name -> DOMAIN\name (readme-parsed.json
    # "qualifiedNames"). Returns Stop (reasons to change nothing) and DomainOnly (README domain accounts that Users.ps1
    # must not create as local accounts on a member server).
    $stop = New-Object System.Collections.Generic.List[string]
    $domOnly = New-Object System.Collections.Generic.List[string]
    $doms = @()
    if ($PartOfDomain) {
        if ($DnsDomain) { $doms += $DnsDomain; $doms += ($DnsDomain -split '\.')[0] }
        $doms += @($NetbiosDomain | Where-Object { $_ })
    }
    foreach ($u in @($Users)) { if ($u -and (@($Admins) -contains $u)) { $stop.Add("$u is under both Authorized Administrators and Authorized Users.") } }
    $pairs = @()
    if ($Qualified -is [System.Collections.IDictionary]) { $pairs = @(foreach ($k in @($Qualified.Keys)) { ,@([string]$k, [string]$Qualified[$k]) }) }
    elseif ($Qualified) { $pairs = @(foreach ($pp in @($Qualified.PSObject.Properties)) { ,@([string]$pp.Name, [string]$pp.Value) }) }
    foreach ($p in $pairs) {
        $bare = $p[0]; $q = $p[1]
        $dom = ($q -split '\\', 2)[0]
        $isMachine = ($ComputerName -and $dom -ieq $ComputerName)
        if ($isMachine -and $IsDC) { $stop.Add("The README names $q, a local account of this computer, but a domain controller has no local accounts (the same name would be the domain account $bare)."); continue }
        if ($isMachine) { continue }
        if (-not @($doms | Where-Object { $_ -ieq $dom }).Count) {
            $nb = @($NetbiosDomain | Where-Object { $_ })
            $here = $(if ($PartOfDomain) { "this computer is in the domain $DnsDomain$(if ($nb.Count) { ' (' + ($nb -join ', ') + ')' })" } else { "this computer ($ComputerName) is not in a domain" })
            $stop.Add("The README names $q, but $here. Wrong README, or wrong computer?")
            continue
        }
        if (-not $IsDC) {
            if (@($LocalNames | Where-Object { $_ -ieq $bare }).Count) { $stop.Add("The README names the domain account $q, but this member server also has a LOCAL account $bare. Users.ps1 manages local accounts here and would treat local $bare as the README account.") }
            else { $domOnly.Add($bare) }
        }
    }
    return [pscustomobject]@{ Stop = [string[]]$stop.ToArray(); DomainOnly = [string[]]$domOnly.ToArray() }
}

function Test-NameLike([string]$Line) {
    # After a blank line a list goes on only if the next line is a password/note line or a one-word account name.
    if ($Line -match '^(?i)password' -or $Line -match '^[\(\[#]') { return $true }
    $n = ($Line -replace '(?i)\(\s*you\s*\)', '').Trim()
    $n = ConvertTo-AccountName (($n -split '\s*[\(\[]', 2)[0].Trim())
    return [bool]($n -and $n -notmatch '\s' -and $n -notmatch $BadNameRx -and $n -notmatch $PwWordRx)
}

function Get-SafeLine([string]$Line, [switch]$Strict) {
    # A README line for a warning - but never one that might hold a password.
    if ($Line -match '(?i)pass|pwd|\bpw\b|secret' -or ($Strict -and $Line -match '[:=]')) { return '(line not shown: it may contain a password)' }
    if ($Line.Length -gt 100) { return $Line.Substring(0, 100) + '...' }
    return $Line
}

function Get-ServiceTokens([string]$Text) {
    # The Harden service names whose words appear in the text.
    $out = @()
    foreach ($k in $ServiceRules.Keys) { if ($Text -match $ServiceRules[$k]) { $out += $k } }
    return $out
}

function Add-ReadmeService($List, [string]$Name, [string]$How) {
    # Adds { name, how } once; "listed" wins over "mentioned".
    foreach ($s in $List) {
        if ($s.name -ieq $Name) { if ($How -eq 'listed') { $s.how = 'listed' }; return }
    }
    $List.Add([pscustomobject]@{ name = $Name; how = $How })
}

function ConvertFrom-ReadmeText([string]$Text) {
    # README text (from ConvertFrom-ReadmeHtml or Format-ReadmeText) -> HasAdminHeader, Admins, Users, You, Services, Warnings.
    $lines = @($Text -split "`n")
    $n = $lines.Count
    $txt = New-Object 'string[]' $n
    $head = New-Object 'bool[]' $n
    for ($i = 0; $i -lt $n; $i++) {
        $l = $lines[$i]
        if ($l.StartsWith($HeadMark, [StringComparison]::Ordinal)) { $head[$i] = $true; $l = $l.Substring(1) }
        $txt[$i] = $l.Trim()
    }
    $warn   = New-Object System.Collections.Generic.List[string]
    $admins = New-Object System.Collections.Generic.List[string]
    $users  = New-Object System.Collections.Generic.List[string]
    $used   = New-Object 'System.Collections.Generic.HashSet[int]'   # lines of the lists: not scanned for service words
    $late   = New-Object System.Collections.Generic.List[string]
    $domain = New-Object System.Collections.Generic.List[string]
    $secret = New-Object 'System.Collections.Generic.HashSet[int]'   # lines that may hold a password: never a name or a service, never shown
    $pwValue = New-Object 'System.Collections.Generic.HashSet[int]'  # the line after "Password:" (the password itself): never read at all
    $block  = New-Object System.Collections.Generic.List[string]     # reasons to stop (exit 2): the lists cannot be trusted
    $qual   = [ordered]@{}                                          # bare name -> DOMAIN\name
    $ident  = @{}                                                   # bare name (lower case) -> the README spellings it came from
    $you = $null; $hasAdminHdr = $false; $hasUserHdr = $false
    $mode = ''; $count = 0; $inNote = $false; $noteLines = 0; $afterBlank = $false; $pwPending = $false

    # ---- 1. the lists (Users.ps1's rules, plus where a list ends)
    for ($i = 0; $i -lt $n; $i++) {
        $t = $txt[$i]
        if ($t -and $pwPending) {
            # The line after "Password:" holds the password: drop it. But never swallow a heading - then the record is incomplete.
            $pwPending = $false
            if ($head[$i] -or $t -match $AdminHdrRx -or $t -match $UserHdrRx -or $t -match $TitleRx -or $t -match $HeadingRx -or $t -match $CritHdrRx) {
                $warn.Add("A 'Password:' line is followed by a heading instead of a password: that README record is incomplete - check it in the README.")
            } else { [void]$secret.Add($i); [void]$pwValue.Add($i); [void]$used.Add($i); continue }
        }
        if ($t -match $PwLineRx) { [void]$secret.Add($i) }
        if ($t -match $PwAloneRx) { $pwPending = $true; [void]$used.Add($i); continue }
        if ($t.StartsWith('#')) { continue }
        if ($t -match $AdminHdrRx) { $hasAdminHdr = $true; $mode = 'admins'; $count = 0; $inNote = $false; $afterBlank = $false; [void]$used.Add($i); continue }
        if ($t -match $UserHdrRx)  { $hasUserHdr = $true;  $mode = 'users';  $count = 0; $inNote = $false; $afterBlank = $false; [void]$used.Add($i); continue }
        if ($head[$i] -or $t -match $TitleRx -or $t -match $HeadingRx) { $mode = ''; $inNote = $false; continue }
        if (-not $t) {
            $inNote = $false
            if ($mode -and $count) {
                # A blank line ends the list unless the next line is another name (or a password/note line).
                $j = $i + 1
                while ($j -lt $n -and -not $txt[$j]) { $j++ }
                if ($j -ge $n) { $mode = '' }
                elseif (-not $head[$j] -and $txt[$j] -notmatch $AdminHdrRx -and $txt[$j] -notmatch $UserHdrRx -and $txt[$j] -notmatch $TitleRx -and $txt[$j] -notmatch $HeadingRx) {
                    if (Test-NameLike $txt[$j]) { $afterBlank = $true } else { $mode = '' }
                }
            }
            continue
        }
        if (-not $mode) { continue }
        [void]$used.Add($i)
        $listName = $(if ($mode -eq 'admins') { 'Administrators' } else { 'Users' })
        if ($inNote) {
            # A note opened with "(" on an earlier line: skip until ")". Give up after 3 lines so a missing ")" cannot hide names.
            if ($t.Contains(')')) { $inNote = $false; continue }
            $noteLines++
            if ($noteLines -le 3) { continue }
            $inNote = $false
            $warn.Add("A note in parentheses in the Authorized $listName list was not closed within 3 lines; the lines after it were read as names again - check them.")
        }
        if ($t -match '^(?i)password') { continue }
        $isYou = $t -match '(?i)\(\s*you\s*\)'
        $rest = ($t -replace '(?i)\(\s*you\s*\)', '').Trim()
        if ($secret.Contains($i)) {
            # "name - password: X": keep the name, drop the rest. Any other line with a password word: dropped, not shown.
            $pre = ($rest -split '\s*[\(\[]', 2)[0].Trim()
            if ($rest -match $PwAfterRx) { $rest = $matches['name'] }
            elseif ($pre -and $pre -notmatch $PwLineRx -and $pre -ne $rest) { $rest = $pre }   # "name (password: X)"
            else {
                $warn.Add("Ignored a line in the Authorized $listName list: (line not shown: it may contain a password)")
                if ($isYou) { $warn.Add('The line marked (you) was not read as a name.') }
                continue
            }
            $warn.Add("A password written next to a name in the Authorized $listName list was dropped (not shown); the name was kept.")
        }
        if (Test-OpenNote $rest) { $inNote = $true; $noteLines = 0 }
        if ($rest -match '^[\(\[]') { continue }
        $name = ($rest -split '\s*[\(\[]', 2)[0].Trim()
        if (-not $name) { continue }
        $qn = Get-QualifiedName $name
        $acct = ConvertTo-AccountName $name
        if ($acct -ne $name) { $domain.Add("$name -> $acct"); $name = $acct }
        # Also never a name with a password word in it ("jdoe password Summer1" passes Users.ps1's rules as 3 words).
        if ($name -match $BadNameRx -or ($name -split '\s+').Count -gt 3 -or $name -match $PwWordRx) {
            $warn.Add("Ignored a line in the Authorized $listName list that does not look like an account name: $(Get-SafeLine $t -Strict)")
            if ($isYou) { $warn.Add('The line marked (you) was not read as a name.') }
            continue
        }
        if ($mode -eq 'admins') { $list = $admins } else { $list = $users }
        if ($list -notcontains $name) { $list.Add($name) }
        # Every README spelling of this logon name: two different ones (NEBULA\bob and OTHER\bob, or bob and NEBULA\bob) are a stop.
        $key = $name.ToLowerInvariant()
        $idv = $(if ($qn) { $qn } else { $name })
        if (-not $ident.ContainsKey($key)) { $ident[$key] = New-Object System.Collections.Generic.List[string] }
        if (-not @($ident[$key] | Where-Object { $_ -ieq $idv }).Count) { $ident[$key].Add($idv) }
        if ($qn -and -not $qual.Contains($name)) { $qual[$name] = $qn }
        $count++
        if ($afterBlank) { $late.Add($name) }
        if ($isYou) {
            if (-not $you) { $you = $name; if ($mode -eq 'users') { $warn.Add("You ($name) are listed as a standard user, not as an administrator.") } }
            elseif ($you -ine $name) { $warn.Add("More than one name is marked (you): $you and $name. '$you' is used as you - check it.") }
        }
    }
    if ($pwPending) { $warn.Add("The README ends with a 'Password:' line and no password: that record is incomplete - check it in the README.") }
    foreach ($u in @($users)) {
        if ($admins -contains $u) { $block.Add("$u is listed under both Authorized Administrators and Authorized Users. Which one is right is a human decision.") }
    }
    foreach ($k in @($ident.Keys)) {
        if ($ident[$k].Count -gt 1) { $block.Add("Two README entries become the same logon name: $($ident[$k] -join ' and '). Users.ps1 compares logon names, so it cannot tell them apart.") }
    }
    if ($domain.Count) { $warn.Add('Domain part removed from names (Users.ps1 compares logon names; the full names are kept in qualifiedNames): ' + ($domain -join ', ')) }
    if ($late.Count) { $warn.Add('Names read after a blank line in a list (check that they belong to it): ' + ($late -join ', ')) }
    if ($hasAdminHdr -and -not $hasUserHdr) { $block.Add('No "Authorized Users" header found. With an empty users list, Users.ps1 would offer to remove every other account.') }
    if ($hasAdminHdr -and -not $you) { $warn.Add('No name is marked (you) in the README.') }

    # ---- 2. critical services listed under a "Critical Services" heading or after "Critical Services:"
    $svc = New-Object System.Collections.Generic.List[object]
    $negSvc = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)   # services the README also says are NOT needed
    $saidNone = $false
    for ($i = 0; $i -lt $n; $i++) {
        $t = $txt[$i]; $inline = $null
        if ($head[$i] -and $t -match '(?i)critical\s+services?') { if ($t -match '(?i)critical\s+services?\s*:\s*(\S.*)$') { $inline = $matches[1] } }
        elseif ($t -match $CritHdrRx) { $inline = $matches[2] }
        else { continue }
        [void]$used.Add($i)
        $items = New-Object System.Collections.Generic.List[string]
        if ($inline) { $items.Add($inline) }
        else {
            $j = $i + 1
            while ($j -lt $n -and -not $txt[$j] -and $j -le $i + 2) { $j++ }
            while ($j -lt $n -and $txt[$j] -and -not $head[$j] -and $items.Count -lt 20 -and $txt[$j] -notmatch $AdminHdrRx -and $txt[$j] -notmatch $UserHdrRx -and $txt[$j] -notmatch $TitleRx -and $txt[$j] -notmatch $HeadingRx) {
                if ($secret.Contains($j)) { $items.Add([string][char]0) } else { $items.Add($txt[$j]) }   # a password line: never a service, never shown
                [void]$used.Add($j); $j++
            }
        }
        if ($inline -and ($secret.Contains($i) -or $inline -match $PwLineRx)) { $items.Clear(); $items.Add([string][char]0) }
        foreach ($it in $items) {
            if ($it -eq [string][char]0) { $warn.Add('Critical services: skipped a line that may contain a password (not shown) - read it in the README.'); continue }
            $it = $it -replace '^([-*+o]|\d+[.)]|\u2022|\u00B7)\s+', ''
            foreach ($part in ($it -split '\s*[,;]\s*')) {
                $p = $part.Trim().TrimEnd('.').Trim()
                if (-not $p) { continue }
                if ($p -match '^(?i)\(?\s*(none|n/?a|no\s+critical\s+services?)\s*\)?$') { $saidNone = $true; continue }
                $tok = @(Get-ServiceTokens $p)
                if (Test-NegativeService $p) {
                    # "DNS is not required": not a critical service. That alone is no permission to disable it.
                    $what = $(if ($tok.Count) { $tok -join ', ' } else { 'it' })
                    $warn.Add("Critical services: the README says `"$(Get-SafeLine $p)`" - $what NOT added as a critical service. That alone does not mean it may be disabled: check the README before turning anything off.")
                    foreach ($k in $tok) { [void]$negSvc.Add($k) }
                    continue
                }
                if ($tok.Count) { foreach ($k in $tok) { Add-ReadmeService $svc $k 'listed' } }
                elseif ($p.EndsWith(':') -or ($p -split '\s+').Count -gt 6) { $warn.Add("Critical services: could not use the line '$(Get-SafeLine $p)' - read it in the README.") }
                else { Add-ReadmeService $svc $p 'listed'; $warn.Add("Critical service '$(Get-SafeLine $p)' is not a name Harden knows (RDP SMB IIS FTP DNS DHCP AD Print SSH SQL WinRM SNMP SMTP): protect it by hand.") }
            }
        }
    }
    # ---- 3. service words anywhere else in the text (scenario prose): "mentioned", a human must confirm
    for ($i = 0; $i -lt $n; $i++) {
        if ($used.Contains($i) -or $pwValue.Contains($i) -or -not $txt[$i]) { continue }
        # Prose: HTML makes a whole paragraph one line, so here a sentence with a password word is dropped (never
        # read, never shown) and the other sentences are still read.
        $sents = @($txt[$i] -split '(?<=[.!?;])\s+' | Where-Object { $_ -and $_ -notmatch $PwLineRx })
        if (-not $sents.Count) { continue }
        $lineText = $sents -join ' '
        foreach ($k in $ServiceRules.Keys) {
            if ($lineText -notmatch $ServiceRules[$k]) { continue }
            # Only clauses that do not say the service is unneeded ("FTP is no longer used, but IIS must stay": IIS only).
            $clauses = @($sents | ForEach-Object { $_ -split ',\s*(?=but\b|while\b|whereas\b|however\b)|\s+(?=but\b|whereas\b|however\b)' } | Where-Object { $_ -match $ServiceRules[$k] })
            $pos = @($clauses | Where-Object { -not (Test-NegativeService $_) })
            if ($pos.Count -lt $clauses.Count) { [void]$negSvc.Add($k) }   # a negative clause: remembered for the conflict check below
            if (@($svc | Where-Object { $_.name -ieq $k }).Count) { continue }
            if (-not $pos.Count) { continue }
            Add-ReadmeService $svc $k 'mentioned'
            $warn.Add("Critical service $k is only MENTIONED in the README text, not listed: `"$(Get-SafeLine $pos[0])`". A human must confirm it.")
        }
    }
    # ---- 4. required AND negated ("must keep FTP running" + "FTP is not required"): how = conflict. It stays a critical
    # service (Harden keeps protecting it: breaking a required service costs points), and a human decides. The user lists
    # are not affected.
    foreach ($s in $svc) {
        if ($negSvc.Contains([string]$s.name)) {
            $was = $s.how; $s.how = 'conflict'
            $warn.Add("Critical service $($s.name): the README both requires it ($was) and says it is NOT needed. Kept as a critical service (how = conflict) so Harden still protects it: a human must decide, read the README.")
        }
    }
    if ($saidNone) { $warn.Add('The README says there are no critical services ("none").') }
    if (-not $svc.Count) { $warn.Add('Critical services: none found in the README. Read the README yourself before running Harden.') }

    return [pscustomobject]@{
        HasAdminHeader = $hasAdminHdr
        Admins   = [string[]]$admins.ToArray()
        Users    = [string[]]$users.ToArray()
        You      = $you
        Qualified = $qual
        Services = [object[]]$svc.ToArray()
        Warnings = [string[]]$warn.ToArray()
        Blockers = [string[]]$block.ToArray()
    }
}

function Get-ReadmeListKey($Parsed) {
    # Admin and user lists as one comparable string (case does not matter, order does not matter).
    $a = @($Parsed.Admins | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object)
    $u = @($Parsed.Users | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object)
    $q = @($Parsed.Qualified.Keys | ForEach-Object { "$_=$($Parsed.Qualified[$_])".ToLowerInvariant() } | Sort-Object)
    return ($a -join ',') + '|' + ($u -join ',') + '|' + ($q -join ',')
}

function Select-ReadmeCandidate($Cands, [bool]$Explicit) {
    # Picks the README from Read-ReadmeCandidate results ($Explicit: the file was given with -Path).
    # Returns Code 0 with Pick (C = candidate, P = parsed lists) and Warnings, or Code 2 / 3 with Message lines.
    $res = [pscustomobject]@{ Code = 0; Message = @(); Pick = $null; Warnings = @() }
    $redir = @($Cands | Where-Object { $_.Status -eq 'redirect' })
    if ($redir.Count) {
        $res.Code = 2
        $res.Message = @($redir | ForEach-Object { "The README web page $($_.Url) answered with a $($_.Message). A redirect can lead anywhere, so it was not followed." }) + $SaveHint
        return $res
    }
    $ok = @($Cands | Where-Object { $_.Status -eq 'ok' })
    $noAuth = @()
    if (-not $Explicit) {
        # As images\inject.py: only files that say "authorized" are README candidates.
        $noAuth = @($ok | Where-Object { $_.Text -notmatch '(?i)authorized' })
        $ok = @($ok | Where-Object { $_.Text -match '(?i)authorized' })
    }
    $webMissed = @($Cands | Where-Object { $_.Kind -eq 'url-web' -and $_.Status -ne 'ok' })
    if (-not $ok.Count) {
        if ($webMissed.Count) { $res.Code = 3; $res.Message = @($webMissed | ForEach-Object { "README web page not read: $($_.Url) ($($_.Message))." }) + $SaveHint }
        elseif ($noAuth.Count) { $res.Code = 2; $res.Message = @('README file(s) found, but none has an "Authorized Administrators" list:') + @($noAuth | ForEach-Object { "  $($_.Source)" }) + 'Open the README and pass the right file with -Path.' }
        else { $res.Code = 3; $res.Message = @('No README could be read:') + @($Cands | ForEach-Object { "  $($_.File): $($_.Message)" }) + $SaveHint }
        return $res
    }
    # Parse; stop if there is no admin list, or if README files disagree.
    $parsed = @(foreach ($c in $ok) { [pscustomobject]@{ C = $c; P = (ConvertFrom-ReadmeText $c.Text) } })
    # Lists that cannot be trusted (no users header, a name under both lists, two entries for one logon name): stop,
    # even when another README file looks fine - fail closed.
    $blocked = @($parsed | Where-Object { $_.P.HasAdminHeader -and @($_.P.Blockers).Count })
    if ($blocked.Count) {
        $res.Code = 2
        $res.Message = @(foreach ($x in $blocked) { foreach ($b in $x.P.Blockers) { "$($x.C.Source): $b" } }) +
            'Stopped so nobody is removed or demoted by mistake. Check the README; if you know the right lists, paste them into a file and use Users.ps1 -ListFile.'
        return $res
    }
    $good = @($parsed | Where-Object { $_.P.HasAdminHeader -and $_.P.Admins.Count })
    if (-not $good.Count) {
        $res.Code = 2
        $res.Message = @(foreach ($x in $parsed) {
            if (-not $x.P.HasAdminHeader) { "$($x.C.Source): no 'Authorized Administrators:' header found." }
            else { "$($x.C.Source): the Authorized Administrators list is empty." }
        }) + 'Stopped so nobody is demoted by mistake. Check the README; if its lists look different, paste them into a file and use Users.ps1 -ListFile.'
        return $res
    }
    $keys = @($good | ForEach-Object { Get-ReadmeListKey $_.P } | Select-Object -Unique)
    if ($keys.Count -gt 1) {
        $msg = @('README files give DIFFERENT lists, so none was used:')
        foreach ($x in $good) {
            $msg += "  $($x.C.File)$(if ($x.C.Source -ne $x.C.File) { ' -> ' + $x.C.Source })"
            $msg += "      admins: $($x.P.Admins -join ', ')"
            $msg += "      users : $($x.P.Users -join ', ')"
        }
        $res.Code = 2
        $res.Message = $msg + 'Open the real README and pass it with -Path (START-HERE menu R asks for the path).'
        return $res
    }
    $pick = @($good | Sort-Object { $_.C.Text.Length } -Descending)[0]   # same lists everywhere: the longest text
    $warnings = New-Object System.Collections.Generic.List[string]
    if ($pick.C.Source -ne $pick.C.File) { $warnings.Add("Read through the shortcut $($pick.C.File).") }
    foreach ($w in $pick.P.Warnings) { $warnings.Add($w) }
    foreach ($x in $good) {
        if ([object]::ReferenceEquals($x, $pick) -or $x.C.Source -eq $pick.C.Source) { continue }   # also: a shortcut to the file that was used
        $warnings.Add("The same lists are also in $($x.C.Source).")
        $a = (@($x.P.Services | ForEach-Object { "$($_.name)/$($_.how)" }) | Sort-Object) -join ','
        $b = (@($pick.P.Services | ForEach-Object { "$($_.name)/$($_.how)" }) | Sort-Object) -join ','
        if ($a -ne $b) { $warnings.Add("$($x.C.Source) gives other critical services: $a - check them.") }
    }
    foreach ($x in $parsed) { if (-not ($good -contains $x)) { $warnings.Add("$($x.C.Source) mentions 'authorized' but has no usable lists - ignored.") } }
    foreach ($c in $webMissed) { $warnings.Add("The README shortcut $($c.File) points to the web page $($c.Url), which was not read ($($c.Message)). Check that it gives the same lists.") }
    $res.Pick = $pick
    $res.Warnings = [string[]]$warnings.ToArray()
    return $res
}

function Test-UnderPublic([string]$Dir) {
    # True for C:\Users\Public and anything in it (every user can read it).
    $roots = @($env:PUBLIC, ((Split-Path ([Environment]::SystemDirectory) -Qualifier) + '\Users\Public'))
    $cd = [Environment]::GetFolderPath('CommonDesktopDirectory')
    if ($cd) { $roots += (Split-Path $cd -Parent) }
    $d = $Dir.TrimEnd('\') + '\'
    foreach ($r in $roots) { if ($r -and $d.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

# ================================================================ main
# Dot-sourced: only the settings and functions above are defined; nothing runs.
if ($MyInvocation.InvocationName -eq '.') { return }

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'   # no progress bar from Invoke-WebRequest
# Same as Users.ps1: Windows' own folders first for this process, so a planted tool or module in an earlier folder is not used.
$sys32 = [Environment]::SystemDirectory
$env:Path = "$sys32;$(Split-Path $sys32 -Parent);$sys32\Wbem;$sys32\WindowsPowerShell\v1.0\;$env:Path"
$env:PSModulePath = "$sys32\WindowsPowerShell\v1.0\Modules;$env:PSModulePath"

function Stop-Reader([int]$Code, [string[]]$Message) {
    foreach ($m in $Message) { Write-Host $m -ForegroundColor Red }
    Write-Host "Nothing was saved (exit code $Code)." -ForegroundColor Red
    exit $Code
}
trap { Stop-Reader 2 "Unexpected error: $($_.Exception.Message)" }

Write-Host 'Read-Readme: reading the README (read-only: nothing on this computer is changed)' -ForegroundColor Cyan

# ---- output folder; old results are deleted first, so a failed run never leaves an old list behind
if ($OutDir) { $out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir) }
else {
    $out = [Environment]::GetFolderPath('Desktop')
    if (-not $out -or -not (Test-Path -LiteralPath $out -PathType Container) -or (Test-UnderPublic $out)) { $out = $PSScriptRoot }
}
if (Test-UnderPublic $out) { Stop-Reader 2 "The output folder $out is under C:\Users\Public, which every user can read. Use -OutDir with another folder." }
try { [void][IO.Directory]::CreateDirectory($out) } catch { Stop-Reader 2 "Could not create the output folder $out ($($_.Exception.Message))." }
$txtPath  = Join-Path $out $OutNames[0]
$jsonPath = Join-Path $out $OutNames[1]
foreach ($p in $txtPath, $jsonPath) {
    if (Test-Path -LiteralPath $p) {
        if (Test-Path -LiteralPath $p -PathType Container) { Stop-Reader 2 "$p is a folder, not an old result file. Move it away, then run this again." }
        try { Remove-Item -LiteralPath $p -Force -ErrorAction Stop; Write-Host "Deleted the old $p" -ForegroundColor DarkGray }
        catch { Stop-Reader 2 "Could not delete the old $p ($($_.Exception.Message)). Delete it by hand, then run this again." }
    }
}

# ---- README candidates
if ($Path) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { Stop-Reader 3 "README file not found: $full" }
    $files = @($full)
} else {
    Write-Host 'Looking for README files on every Desktop and under C:\aeacus and C:\CyberPatriot ...' -ForegroundColor Gray
    $files = @(Find-ReadmeFiles)
    if (-not $files.Count) { Stop-Reader 3 (@('No README found (a file named like "readme" or "read me" on a Desktop, or under C:\aeacus or C:\CyberPatriot).') + $SaveHint) }
}
$cands = @(foreach ($f in $files) { Read-ReadmeCandidate $f ([bool]$AllowOnline) })
foreach ($c in $cands) {
    $via = $(if ($c.Source -ne $c.File) { " -> $($c.Source)" } else { '' })
    $why = $(if ($c.Message) { "  ($($c.Message))" } else { '' })
    Write-Host ("  [{0}] {1}{2}{3}" -f $c.Status, $c.File, $via, $why) -ForegroundColor $(if ($c.Status -eq 'ok') { 'Gray' } else { 'Yellow' })
}

# ---- which README (stops on a redirect, no admin list, or README files that disagree)
$sel = Select-ReadmeCandidate $cands ([bool]$Path)
if ($sel.Code -ne 0) { Stop-Reader $sel.Code $sel.Message }
$pick = $sel.Pick
$warnings = @($sel.Warnings)

# ---- save (only now, after everything worked)
$you = $pick.P.You
if ($you -and $env:USERNAME -and $you -ine $env:USERNAME) { $warnings += "The README marks '$you' as you, but this runs as '$env:USERNAME'. Check that this is the right README and the right account." }
$mark ={ param($nm) if ($you -and $nm -ieq $you) { "$nm (you)" } else { $nm } }
$listLines = @('# Made by Read-Readme.ps1 from the README. Check it against the README before using it.', "# Source: $($pick.C.Source)", '[admins]') +
    @($pick.P.Admins | ForEach-Object { & $mark $_ }) + @('[users]') + @($pick.P.Users | ForEach-Object { & $mark $_ })
$result = [ordered]@{
    schema           = 1
    source           = [string]$pick.C.Source
    sourceKind       = [string]$pick.C.Kind
    you              = $you
    admins           = [string[]]@($pick.P.Admins)
    users            = [string[]]@($pick.P.Users)
    qualifiedNames   = $pick.P.Qualified
    criticalServices = [object[]]@($pick.P.Services | ForEach-Object { [ordered]@{ name = [string]$_.name; how = [string]$_.how } })
    warnings         = [string[]]$warnings
}
try {
    [IO.File]::WriteAllText($txtPath, (($listLines -join "`r`n") + "`r`n"), (New-Object Text.UTF8Encoding($true)))   # BOM: Users.ps1 (PS 5.1) reads non-ASCII names right
    [IO.File]::WriteAllText($jsonPath, (ConvertTo-Json -InputObject $result -Depth 5), (New-Object Text.UTF8Encoding($false)))
} catch {
    Remove-Item -LiteralPath $txtPath, $jsonPath -Force -ErrorAction SilentlyContinue
    Stop-Reader 2 "Could not save the results in $out ($($_.Exception.Message))."
}

# ---- summary
$listed = @($pick.P.Services | Where-Object { $_.how -eq 'listed' } | ForEach-Object { $_.name })
$mentioned = @($pick.P.Services | Where-Object { $_.how -eq 'mentioned' } | ForEach-Object { $_.name })
Write-Host ''
Write-Host '---------------------------------------------------------------- README' -ForegroundColor Cyan
Write-Host "  Source      : $($pick.C.Source)  ($($pick.C.Kind))"
Write-Host "  You         : $(if ($you) { $you } else { '(no name is marked (you))' })"
Write-Host "  Admins ($($pick.P.Admins.Count))  : $($pick.P.Admins -join ', ')"
Write-Host "  Users ($($pick.P.Users.Count))   : $($pick.P.Users -join ', ')"
if ($pick.P.Qualified.Count) { Write-Host "  Domain names: $(@($pick.P.Qualified.Keys | ForEach-Object { $pick.P.Qualified[$_] }) -join ', ')   (Users.ps1 stops if that domain is not this computer's)" }
Write-Host "  Critical services listed    : $(if ($listed.Count) { $listed -join ', ' } else { '(none)' })"
Write-Host "  Critical services mentioned : $(if ($mentioned.Count) { ($mentioned -join ', ') + '   (only in the text: a human must confirm)' } else { '(none)' })"
$conflict = @($pick.P.Services | Where-Object { $_.how -eq 'conflict' } | ForEach-Object { $_.name })
if ($conflict.Count) { Write-Host "  Critical services CONFLICT  : $($conflict -join ', ')   (required AND said to be not needed: kept, a human must decide)" -ForegroundColor Yellow }
if ($warnings.Count) {
    Write-Host '  Warnings:' -ForegroundColor Yellow
    foreach ($w in $warnings) { Write-Host "    - $w" -ForegroundColor Yellow }
}
Write-Host "  Saved       : $txtPath"
Write-Host "                $jsonPath"
Write-Host 'Check this against the README before using it.' -ForegroundColor Yellow
exit 0
