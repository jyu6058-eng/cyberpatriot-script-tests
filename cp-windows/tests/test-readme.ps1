<#
.SYNOPSIS
  Offline tests for windows-server\Read-Readme.ps1, using the sample READMEs in tests\readme-samples.

.DESCRIPTION
  For each sample it runs, in a new powershell.exe (as START-HERE does):
    Read-Readme.ps1 -Path <sample> -OutDir <work folder>\<case>\out
  and checks the exit code, readme-parsed.json (schema, sourceKind, you, admins, users, critical services
  listed / mentioned, warnings) and readme-parsed-users.txt. It also checks that no password written in a
  sample shows up in any output (console, JSON, list), and that a failed run leaves no readme-parsed-*
  file behind (old ones are planted in the output folder before every run).
  Then it dot-sources Read-Readme.ps1 to test the parser directly: README files that disagree, a note
  that never closes, where a list ends, "none" critical services, non-ASCII names, hidden passwords, and the
  web README rules (HTTPS only, no redirect, 2 MB, no credentials) with Invoke-WebRequest replaced by a fake.
  codex's shared fixtures are in tests\readme-samples\codex (names unchanged): "Password:" with the password on
  the next line, "name - password: X", a password under Critical Services, "DNS is not required", no Authorized
  Users header, a name under both lists, NEBULA\ names, and .url shortcuts. For every sample with synthetic
  CANARY_ markers it checks stdout, stderr, both output files and (in-process) all six PowerShell streams.
  It also tests Test-ReadmeIdentity, the check Users.ps1 -Readme runs before it offers any change.

  It never searches the Desktops, never uses -AllowOnline and never touches the network, so it is safe
  on any computer. It only writes in the work folder. Prints PASS/FAIL lines; exit code 1 if any failed.

.USAGE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\test-readme.ps1 [-OutDir <work folder>]
  Default work folder: a new folder in %TEMP%, deleted at the end when everything passed.
#>
param([string]$OutDir)

$ErrorActionPreference = 'Continue'
$here    = $PSScriptRoot
$reader  = Join-Path $here '..\windows-server\Read-Readme.ps1'
$samples = Join-Path $here 'readme-samples'
$PS      = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$keep    = [bool]$OutDir
if (-not $OutDir) { $OutDir = Join-Path ([IO.Path]::GetTempPath()) ('cp-test-readme-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
[void][IO.Directory]::CreateDirectory($work)
$reader  = (Resolve-Path -LiteralPath $reader).ProviderPath
$samples = (Resolve-Path -LiteralPath $samples).ProviderPath

$script:pass = 0; $script:fail = 0
function Check([string]$case, [string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Write-Host "PASS  $case : $what" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL  $case : $what$(if ($detail) { "  ($detail)" })" -ForegroundColor Red }
}
function Same($a, $b) { return ((@($a) | ForEach-Object { "$_" }) -join '|') -ceq ((@($b) | ForEach-Object { "$_" }) -join '|') }
function Get-Passwords([string]$file) {
    # Every "password: X" value written in a sample (raw and with HTML entities decoded).
    if (-not (Test-Path -LiteralPath $file)) { return @() }
    $raw = [IO.File]::ReadAllText($file)   # detects UTF-8 / UTF-16 BOMs
    $out = @()
    foreach ($t in @($raw, [Net.WebUtility]::HtmlDecode($raw))) {
        foreach ($m in [regex]::Matches($t, '(?im)password\s*:\s*(\S+?)\s*(<|$)')) { $out += $m.Groups[1].Value }
    }
    return @($out | Select-Object -Unique)
}

# ---------------------------------------------------------------- expected results per sample
$b = @{ You = 'tcobalt'; Admins = @('tcobalt', 'jindigo'); Users = @('mcopper', 'sjade', 'lsilver'); Listed = @(); Mentioned = @('SMB', 'FTP') }
$a = @{ You = 'nlarkspur'; Admins = @('nlarkspur', 'qfenwick', 'vbramble'); Users = @('okestrel', 'pwillowby', 'hthistle', 'rmarsh'); Listed = @('RDP', 'DNS'); Mentioned = @('IIS')
        NotNames = @('scriptghost', 'commentghost', 'ends', 'ends Friday)', 'ends Friday') }
$cxCcs = 'codex\ccs\Desktop\Scenario README.html'
$cx = @{ You = 'lantern.ops'; Admins = @('lantern.ops'); Users = @('orbit.reader'); Listed = @('Print', 'DNS'); Mentioned = @('FTP'); Warn = 'password written next to a name'; Canaries = 2
         NotNames = @('CANARY_ORCHID_SYNTHETIC', 'Password:', 'orbit.reader - password: CANARY_PRISM_SYNTHETIC') }
function Get-Canaries([string]$file) {
    # The synthetic CANARY_ markers (passwords) in a sample: none may show up anywhere.
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return @() }
    return @([regex]::Matches([IO.File]::ReadAllText($file), 'CANARY_[A-Za-z0-9_]+') | ForEach-Object { $_.Value } | Select-Object -Unique)
}
$cases = @(
    @{ Name = 'a official CCS README (html)';    File = 'a-ccs-official.html';        Exit = 0; Kind = 'html' } + $a
    @{ Name = 'b aeacus ReadMe.html (p/br)';     File = 'b-aeacus-local.html';        Exit = 0; Kind = 'html' } + $b
    @{ Name = 'c same, UTF-16 LE + CRLF';        File = 'c-aeacus-utf16le-crlf.html'; Exit = 0; Kind = 'html'; Utf16 = $true } + $b
    @{ Name = 'd plain [admins]/[users] txt';    File = 'd-plain-list.txt';           Exit = 0; Kind = 'txt'; You = 'gquartz'; Admins = @('gquartz', 'bslate'); Users = @('kamber', 'wonyx', 'dpearl'); Listed = @(); Mentioned = @(); Warn = 'none found' }
    @{ Name = 'e CI trap list';                  File = 'e-ci-trap-list.txt';         Exit = 0; Kind = 'txt'; You = 'cpoperator'; Admins = @('cpoperator', 'mlee'); Users = @('akim', 'bwong', 'carol', 'stanley.stevenson'); Listed = @(); Mentioned = @()
       NotNames = @('Also', "Also, didn't you already get an image? - Ian)", 'Authorized Administrators and Users') }
    @{ Name = 'f no Authorized Administrators header'; File = 'f-no-admin-header.html'; Exit = 2 }
    @{ Name = 'g .url to file:/// (rewritten)';  File = 'g-file-shortcut.url';        Exit = 0; Kind = 'url-file'; Rewrite = $true; Source = (Join-Path $samples 'b-aeacus-local.html') } + $b
    @{ Name = 'g .url placeholder not a local file'; File = 'g-file-shortcut.url';    Exit = 3 }
    @{ Name = 'h admin listed again as user: stop'; File = 'h-admin-also-user.htm';   Exit = 2; ConsoleHas = 'xmaple is listed under both' }
    @{ Name = 'i DC README, domain accounts';    File = 'i-dc-domain.html';           Exit = 0; Kind = 'html'; You = 'ehawthorn'; Admins = @('ehawthorn', 'fjuniper', 'gsorrel'); Users = @('b.okafor', 'c.reyes', 'd.nakamura'); Listed = @('AD', 'DNS', 'DHCP'); Mentioned = @(); Warn = 'Domain part removed'
       Qual = [ordered]@{ ehawthorn = 'CORP\ehawthorn'; gsorrel = 'corp.example.com\gsorrel' } }
    @{ Name = 'j web .url without -AllowOnline'; File = 'j-web-shortcut.url';         Exit = 3 }
    @{ Name = 'k .lnk to the official README';   File = 'a-ccs-official.html';        Exit = 0; Kind = 'lnk'; Lnk = $true; Source = (Join-Path $samples 'a-ccs-official.html') } + $a
    @{ Name = 'l .url to a \\server share';      File = '';                           Exit = 3; Unc = $true }
    @{ Name = 'm file that does not exist';      File = 'no-such-readme.html';        Exit = 3 }
    # Carbon's case: "must keep FTP running" and "FTP is not required" in one README. FTP stays (conflict), the lists are used.
    @{ Name = 'k FTP required and negated: conflict'; File = 'k-service-conflict.txt'; Exit = 0; Kind = 'txt'; You = 'lantern.lead'; Admins = @('lantern.lead'); Users = @('orbit.viewer'); Listed = @('DNS'); Mentioned = @(); Conflict = @('FTP'); Warn = 'a human must decide' }
    # codex's shared fixtures (jyu6058-eng/windows-server-2022 tests/readme/fixtures at 4bdccbb), copied unchanged.
    @{ Name = 'codex ccs: Password: + value line, name - password: X'; File = $cxCcs; Exit = 0; Kind = 'html' } + $cx
    @{ Name = 'codex Local scenario.url (file:/// to the ccs README)'; File = 'codex\shortcuts\Local scenario.url.in'; Exit = 0; Kind = 'url-file'; Template = 'Local scenario.url'; Source = (Join-Path $samples $cxCcs) } + $cx
    @{ Name = 'codex Remote scenario.url without -AllowOnline'; File = 'codex\shortcuts\Remote scenario.url'; Exit = 3 }
    @{ Name = 'codex lists: "DNS is not required" adds no service'; File = 'codex\lists\Documents\README.txt'; Exit = 0; Kind = 'txt'; You = 'lantern.lead'; Admins = @('lantern.lead'); Users = @('orbit.viewer'); Listed = @('SSH'); Mentioned = @(); Warn = 'DNS NOT added as a critical service' }
    @{ Name = 'codex qualified: NEBULA\ names'; File = 'codex\qualified\README.txt'; Exit = 0; Kind = 'txt'; You = $null; Admins = @('lantern.lead'); Users = @("$([char]0xE9)toile.reader"); Listed = @('DNS'); Mentioned = @()
       Qual = [ordered]@{ 'lantern.lead' = 'NEBULA\lantern.lead'; "$([char]0xE9)toile.reader" = "NEBULA\$([char]0xE9)toile.reader" } }
    @{ Name = 'codex redaction: password line under Critical Services'; File = 'codex\redaction\README.txt'; Exit = 0; Kind = 'txt'; You = $null; Admins = @('lantern.lead'); Users = @('orbit.viewer'); Listed = @(); Mentioned = @(); Warn = 'may contain a password' }
    @{ Name = 'codex incomplete: no Authorized Users header'; File = 'codex\incomplete\README.txt'; Exit = 2; ConsoleHas = 'No "Authorized Users" header' }
    @{ Name = 'codex ambiguous: same name under admins and users'; File = 'codex\ambiguous\README.txt'; Exit = 2; ConsoleHas = 'orbit.viewer is listed under both' }
)

$i = 0
foreach ($c in $cases) {
    $i++
    $case = $c.Name
    $dir = Join-Path $work ('case{0:D2}' -f $i)
    $in = Join-Path $dir 'in'; $out = Join-Path $dir 'out'
    [void][IO.Directory]::CreateDirectory($in); [void][IO.Directory]::CreateDirectory($out)
    $path = Join-Path $samples $c.File
    if ($c.Rewrite) {
        # The sample holds a placeholder; point it at the real sample folder for this run.
        $path = Join-Path $in $c.File
        $t = [IO.File]::ReadAllText((Join-Path $samples $c.File)).Replace('file:///{FIXTURES}/', ([Uri]($samples.TrimEnd('\') + '\')).AbsoluteUri)
        [IO.File]::WriteAllText($path, $t)
    }
    if ($c.Template) {
        # codex's .url.in holds __LOCAL_FILE_URI__; point it at the ccs README in the sample folder.
        $path = Join-Path $in $c.Template
        $t = [IO.File]::ReadAllText((Join-Path $samples $c.File)).Replace('__LOCAL_FILE_URI__', ([Uri](Join-Path $samples $cxCcs)).AbsoluteUri)
        [IO.File]::WriteAllText($path, $t)
    }
    if ($c.Lnk) {
        $path = Join-Path $in 'ReadMe.lnk'
        $sh = New-Object -ComObject WScript.Shell
        $lnk = $sh.CreateShortcut($path); $lnk.TargetPath = (Join-Path $samples $c.File); $lnk.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh)
    }
    if ($c.Unc) {
        $path = Join-Path $in 'ReadMe.url'
        [IO.File]::WriteAllText($path, "[InternetShortcut]`r`nURL=file://cp-test-host.invalid/share/ReadMe.html`r`n")
    }
    if ($c.Utf16) {
        $bytes = [IO.File]::ReadAllBytes($path)
        Check $case 'sample is UTF-16 LE with BOM and CRLF' ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE -and [Text.Encoding]::Unicode.GetString($bytes).Contains("`r`n"))
    }
    # Old results from an earlier run: every run must delete them first.
    [IO.File]::WriteAllText((Join-Path $out 'readme-parsed-users.txt'), "[admins]`r`nstale-admin`r`n")
    [IO.File]::WriteAllText((Join-Path $out 'readme-parsed.json'), '{"schema":1,"admins":["stale-admin"]}')

    # stdout and stderr of the new powershell.exe, kept apart so both are checked.
    $errFile = Join-Path $dir 'stderr.txt'
    $console = & $PS -NoProfile -ExecutionPolicy Bypass -File $reader -Path $path -OutDir $out 2>$errFile | Out-String
    $code = $LASTEXITCODE
    $stderr = $(if (Test-Path -LiteralPath $errFile) { [IO.File]::ReadAllText($errFile) } else { '' })
    $console = $console + $stderr
    Check $case "exit code $($c.Exit)" ($code -eq $c.Exit) "got $code"
    if ($c.ConsoleHas) { Check $case "console says '$($c.ConsoleHas)'" ($console.Contains($c.ConsoleHas)) }
    $txtFile = Join-Path $out 'readme-parsed-users.txt'; $jsonFile = Join-Path $out 'readme-parsed.json'
    $txt = ''; $jsonText = ''
    if ($c.Exit -ne 0) {
        Check $case 'failed run leaves no readme-parsed-* file' (-not (Test-Path -LiteralPath $txtFile) -and -not (Test-Path -LiteralPath $jsonFile))
    } else {
        $okFiles = (Test-Path -LiteralPath $txtFile) -and (Test-Path -LiteralPath $jsonFile)
        Check $case 'both output files written' $okFiles
        if ($okFiles) {
            $txt = [IO.File]::ReadAllText($txtFile)
            $jb = [IO.File]::ReadAllBytes($jsonFile)
            Check $case 'JSON is UTF-8 without BOM' (-not ($jb.Length -ge 3 -and $jb[0] -eq 0xEF -and $jb[1] -eq 0xBB -and $jb[2] -eq 0xBF))
            $jsonText = [Text.Encoding]::UTF8.GetString($jb)
            $j = $null; try { $j = $jsonText | ConvertFrom-Json } catch { }
            Check $case 'JSON parses' ($null -ne $j)
            if ($j) {
                Check $case 'schema 1, fields present' ($j.schema -eq 1 -and @('source', 'sourceKind', 'you', 'admins', 'users', 'criticalServices', 'warnings' | Where-Object { -not $j.PSObject.Properties[$_] }).Count -eq 0)
                Check $case "sourceKind $($c.Kind)" ($j.sourceKind -eq $c.Kind) "got $($j.sourceKind)"
                if ($c.Source) { Check $case 'source is the shortcut target' ($j.source -eq $c.Source) "got $($j.source)" }
                Check $case "you = $($c.You)" ($j.you -ceq $c.You) "got $($j.you)"
                Check $case "admins = $($c.Admins -join ', ')" (Same $j.admins $c.Admins) "got $(@($j.admins) -join ', ')"
                Check $case "users = $($c.Users -join ', ')" (Same $j.users $c.Users) "got $(@($j.users) -join ', ')"
                $listed = @($j.criticalServices | Where-Object { $_.how -eq 'listed' } | ForEach-Object { $_.name })
                $mentioned = @($j.criticalServices | Where-Object { $_.how -eq 'mentioned' } | ForEach-Object { $_.name })
                Check $case "critical services listed = $(if ($c.Listed.Count) { $c.Listed -join ', ' } else { '(none)' })" (Same $listed $c.Listed) "got $($listed -join ', ')"
                Check $case "critical services mentioned = $(if ($c.Mentioned.Count) { $c.Mentioned -join ', ' } else { '(none)' })" (Same $mentioned $c.Mentioned) "got $($mentioned -join ', ')"
                $conflict = @($j.criticalServices | Where-Object { $_.how -eq 'conflict' } | ForEach-Object { $_.name })
                $wantConf = @($c.Conflict | Where-Object { $_ })
                Check $case "critical services conflict = $(if ($wantConf.Count) { $wantConf -join ', ' } else { '(none)' })" (Same $conflict $wantConf) "got $($conflict -join ', ')"
                if ($c.Warn) { Check $case "warning mentions '$($c.Warn)'" (@($j.warnings | Where-Object { $_ -like "*$($c.Warn)*" }).Count -gt 0) }
                # qualifiedNames: bare name -> DOMAIN\name, only for names the README wrote with a domain
                $gotQ = @(); if ($j.PSObject.Properties['qualifiedNames'] -and $j.qualifiedNames) { $gotQ = @($j.qualifiedNames.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) }
                $wantQ = @(); if ($c.Qual) { $wantQ = @($c.Qual.Keys | ForEach-Object { "$_=$($c.Qual[$_])" }) }
                Check $case "qualifiedNames = $(if ($wantQ.Count) { $wantQ -join ', ' } else { '(none)' })" ($j.PSObject.Properties['qualifiedNames'] -and (Same $gotQ $wantQ)) "got $($gotQ -join ', ')"
                foreach ($bad in @($c.NotNames)) { if ($bad) { Check $case "'$bad' is not read as a name" (-not (@($j.admins) + @($j.users) | Where-Object { $_ -ieq $bad })) } }
            }
            # readme-parsed-users.txt in Users.ps1's format: [admins] / [users], "(you)" kept, old content gone
            $lines = @($txt -split "`r`n" | Where-Object { $_ -and -not $_.StartsWith('#') })
            $expect = @('[admins]') + @($c.Admins | ForEach-Object { if ($_ -ceq $c.You) { "$_ (you)" } else { $_ } }) + @('[users]') + @($c.Users | ForEach-Object { if ($_ -ceq $c.You) { "$_ (you)" } else { $_ } })
            Check $case 'readme-parsed-users.txt has the lists in Users.ps1 format' (Same $lines $expect) "got $($lines -join ' / ')"
            Check $case 'old results were replaced' ($txt -notmatch 'stale-admin' -and $jsonText -notmatch 'stale-admin')
        }
    }
    if ($c.File) {
        $pws = @(Get-Passwords (Join-Path $samples $c.File))
        if ($c.File -match '^[a-i]-' -and $c.File -notmatch '\.url$') { Check $case "sample has passwords to look for ($($pws.Count))" ($pws.Count -gt 0) }
        $leaks = @($pws | Where-Object { $_ -and ($console.Contains($_) -or $txt.Contains($_) -or $jsonText.Contains($_)) })
        if ($pws.Count) { Check $case 'no password from the sample in any output' ($leaks.Count -eq 0) "leaked: $($leaks -join ' ')" }
        $can = @(Get-Canaries (Join-Path $samples $c.File))
        if ($c.Template) { $can = @(Get-Canaries (Join-Path $samples $cxCcs)) }
        if ($c.Canaries) { Check $case "sample has CANARY_ markers to look for ($($can.Count))" ($can.Count -ge $c.Canaries) }
        if ($can.Count) {
            $leakC = @($can | Where-Object { $console.Contains($_) -or $txt.Contains($_) -or $jsonText.Contains($_) })
            Check $case 'no CANARY_ marker in stdout, stderr or either output file' ($leakC.Count -eq 0) "leaked: $($leakC -join ' ')"
            # The same run inside this PowerShell, with every stream (output, error, warning, verbose, debug, information) captured.
            $out2 = Join-Path $dir 'out-streams'
            [void][IO.Directory]::CreateDirectory($out2)
            $all = & {
                $VerbosePreference = 'Continue'; $DebugPreference = 'Continue'; $InformationPreference = 'Continue'; $WarningPreference = 'Continue'
                & $reader -Path $path -OutDir $out2 *>&1 | Out-String
            }
            $code2 = $LASTEXITCODE
            $files2 = @(Get-ChildItem -LiteralPath $out2 -File -ErrorAction SilentlyContinue | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
            $leak2 = @($can | Where-Object { "$all".Contains($_) -or $files2.Contains($_) })
            Check $case 'in-process run: same exit code, no CANARY_ marker in any of the six streams or files' ($code2 -eq $c.Exit -and $leak2.Count -eq 0) "exit $code2, leaked: $($leak2 -join ' ')"
        }
    }
}

# ---------------------------------------------------------------- parser functions (dot-sourced: nothing runs)
$u = & {
    . $reader
    $r = @{}
    $pa = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml (Read-ReadmeFile (Join-Path $samples 'a-ccs-official.html')))
    $pb = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml (Read-ReadmeFile (Join-Path $samples 'b-aeacus-local.html')))
    $pc = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml (Read-ReadmeFile (Join-Path $samples 'c-aeacus-utf16le-crlf.html')))
    $r.Differ = (Get-ReadmeListKey $pa) -ne (Get-ReadmeListKey $pb)
    $r.Same = (Get-ReadmeListKey $pb) -eq (Get-ReadmeListKey $pc)
    $r.Note = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann (a note that never closes`nx one`nx two`nx three`nzed"
    $r.Prose = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`n`nThanks for reading this file."
    $r.Gap = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`n`nsecond`n`nAuthorized Users:`nann"
    $r.Head = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`nCompetition Guidelines`nfoo"
    $r.None = ConvertFrom-ReadmeText "Critical Services: (none)`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann"
    $r.Utf = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml "<pre><b>Authorized Administrators:</b>`njos&#233; (you)`n<b>Authorized Users:</b>`nann</pre>")
    $r.Mask = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nsecret: Hunt3r-Two = yes`nAuthorized Users:`nann"
    $r.Script = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml "<script>var a='<pre>Authorized Administrators:\nevil</pre>';</script><p>Authorized Administrators:<br>boss (you)</p>")
    # Choosing between README files, as after a Desktop search (local samples only; the web .url is never fetched here).
    $cand = @{}
    foreach ($k in 'a-ccs-official.html', 'b-aeacus-local.html', 'c-aeacus-utf16le-crlf.html', 'd-plain-list.txt', 'f-no-admin-header.html', 'j-web-shortcut.url') { $cand[$k] = Read-ReadmeCandidate (Join-Path $samples $k) $false }
    $r.SelConflict = Select-ReadmeCandidate @($cand['a-ccs-official.html'], $cand['b-aeacus-local.html']) $false
    $r.SelSame     = Select-ReadmeCandidate @($cand['b-aeacus-local.html'], $cand['c-aeacus-utf16le-crlf.html']) $false
    $r.SelWebPlus  = Select-ReadmeCandidate @($cand['j-web-shortcut.url'], $cand['b-aeacus-local.html']) $false
    $r.SelWebOnly  = Select-ReadmeCandidate @($cand['j-web-shortcut.url']) $false
    $r.SelNoAuth   = Select-ReadmeCandidate @($cand['d-plain-list.txt']) $false
    $r.SelNoAuthP  = Select-ReadmeCandidate @($cand['d-plain-list.txt']) $true
    $r.SelNoLists  = Select-ReadmeCandidate @($cand['f-no-admin-header.html'], $cand['a-ccs-official.html']) $false
    $r.SelRedirect = Select-ReadmeCandidate @([pscustomobject]@{ File = 'x.url'; Kind = 'url-web'; Source = 'https://x.invalid/'; Status = 'redirect'; Text = $null; Message = 'redirect to https://y.invalid/'; Url = 'https://x.invalid/' }, $cand['a-ccs-official.html']) $false
    $r.WebStatus   = $cand['j-web-shortcut.url'].Status
    # A "name" with a password word is never written; mail words map to Harden's name SMTP.
    $r.PwName = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`njdoe password Summer1`nlree Password1!`nAuthorized Users:`nann`npassmore"
    $r.Smtp   = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`n`nThe company mail server (hMailServer) must keep running."
    # "Password:" alone: the next line is dropped, but a heading is never swallowed (record incomplete, warning).
    $r.PwHead = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nPassword:`nAuthorized Users:`nann`nzed"
    $r.PwEnd  = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`nPassword:"
    $r.PwBlank = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`npwd =`n`nCANARY_BLANK_SYNTHETIC`nkim`nAuthorized Users:`nann"
    # "name - password: X" and its variants keep the name; a password word anywhere else drops the line.
    $r.PwAfter = ConvertFrom-ReadmeText ("Authorized Administrators:`nboss (you)`nann - password: CANARY_A1`nbob, pwd = CANARY_B2`ncarl | Password CANARY_C3`ndora $([char]0x2013) password: CANARY_D4`nmypassword=CANARY_E5`nAuthorized Users:`neve (password: CANARY_F6)`nfrank`n")
    # Services: a password line is never a service; negative statements add nothing; protecting ones do.
    $r.SvcPw  = ConvertFrom-ReadmeText "Critical Services:`nSQL Server password: CANARY_SQL1`nDNS`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann"
    $r.SvcPwInline = ConvertFrom-ReadmeText "Critical Services: RDP (password CANARY_RDP1)`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann"
    $r.SvcNeg = ConvertFrom-ReadmeText "Critical Services:`nDo not disable the DNS server`nFTP is no longer used`nIIS`nSMB is not needed`nPrint spooler must not be stopped`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann"
    $r.ConfList = ConvertFrom-ReadmeText "Critical Services:`nFTP`nFTP is not required`nIIS`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann"
    $r.ConfMention = ConvertFrom-ReadmeText "Critical Services:`nSMB is not needed`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann`n`nStaff must keep using the file shares."
    $r.MentionNeg =ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`n`nFTP is no longer used, but the web server must stay. DNS is not required on this host. Do not install SNMP."
    $r.PwSvcProse = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`n`nThe SQL password is CANARY_PROSE1."
    # Domain names: kept as qualifiedNames; two spellings of one logon name stop (exit 2).
    $r.Qual    = ConvertFrom-ReadmeText "Authorized Administrators:`nNEBULA\boss (you)`nkim@nebula.example`nAuthorized Users:`nann"
    $r.Collide = ConvertFrom-ReadmeText "Authorized Administrators:`nNEBULA\bob`nOTHER\bob`nAuthorized Users:`nann"
    $r.Collide2 = ConvertFrom-ReadmeText "Authorized Administrators:`nbob`nAuthorized Users:`nNEBULA\bob"
    $r.Collide3 = ConvertFrom-ReadmeText "Authorized Administrators:`nbob`nNEBULA\bob`nAuthorized Users:`nann"
    $r.SameTwice = ConvertFrom-ReadmeText "Authorized Administrators:`nNEBULA\bob`nNEBULA\bob`nAuthorized Users:`nann"
    $r.SelBoth = Select-ReadmeCandidate @($cand['b-aeacus-local.html'], (Read-ReadmeCandidate (Join-Path $samples 'h-admin-also-user.htm') $false)) $false
    # Users.ps1 -Readme's identity check (Test-ReadmeIdentity), with made-up computers.
    $q = [ordered]@{ 'lantern.lead' = 'NEBULA\lantern.lead' }
    $r.IdWorkgroup = Test-ReadmeIdentity $q @('lantern.lead') @('orbit') 'WS1' 'WORKGROUP' @() $false $false @('lantern.lead', 'orbit')
    $r.IdOther     = Test-ReadmeIdentity $q @('lantern.lead') @('orbit') 'SRV1' 'corp.example.com' @('CORP') $true $false @()
    $r.IdLocal     = Test-ReadmeIdentity $q @('lantern.lead') @('orbit') 'SRV1' 'nebula.local' @('NEBULA') $true $false @('Lantern.Lead', 'orbit')
    $r.IdMember    = Test-ReadmeIdentity $q @('lantern.lead') @('orbit') 'SRV1' 'nebula.local' @() $true $false @('orbit')
    $r.IdDC        = Test-ReadmeIdentity $q @('lantern.lead') @('orbit') 'DC1' 'nebula.local' @('NEBULA') $true $true @()
    $r.IdDCLocal   = Test-ReadmeIdentity ([ordered]@{ bob = 'DC1\bob' }) @('bob') @() 'DC1' 'nebula.local' @('NEBULA') $true $true @()
    $r.IdDCUpn     = Test-ReadmeIdentity ('{"gsorrel":"corp.example.com\\gsorrel"}' | ConvertFrom-Json) @('gsorrel') @() 'DC1' 'corp.example.com' @('CORP') $true $true @()
    $r.IdMachine   = Test-ReadmeIdentity ([ordered]@{ bob = 'SRV1\bob' }) @('bob') @() 'SRV1' '' @() $false $false @('bob')
    $r.IdBoth      = Test-ReadmeIdentity ([ordered]@{}) @('bob') @('bob') 'SRV1' '' @() $false $false @('bob')
    $r.IdNone      = Test-ReadmeIdentity $null @('bob') @('ann') 'SRV1' '' @() $false $false @('bob')
    # The web README logic, with Invoke-WebRequest replaced by a fake (a function is found before the cmdlet), so nothing
    # goes on the network. Mode picks what the fake "server" answers; Calls counts how often it was asked.
    $iwr = @{ Mode = ''; Calls = 0; Args = $null }
    function Invoke-WebRequest {
        [CmdletBinding()] param([string]$Uri, [switch]$UseBasicParsing, [int]$MaximumRedirection = -1, [int]$TimeoutSec = -1, [string]$OutFile, $Credential, [switch]$UseDefaultCredentials)
        $iwr.Calls += 1
        $iwr.Args = @{ Uri = $Uri; Basic = [bool]$UseBasicParsing; MaxRedir = $MaximumRedirection; Timeout = $TimeoutSec; OutFile = $OutFile; Cred = ($null -ne $Credential -or $UseDefaultCredentials) }
        switch ($iwr.Mode) {
            'redirect51'    { Write-Error 'The maximum redirection count has been exceeded.'; return [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = 'https://elsewhere.invalid/x' }; Content = ''; RawContentLength = 0 } }
            'redirectThrow' { throw 'The maximum redirection count has been exceeded. To increase the number of redirections allowed, supply a higher value to the -MaximumRedirection parameter.' }
            'offline'       { throw "The remote name could not be resolved: 'readme.example.invalid'" }
            'html'          { $h = [IO.File]::ReadAllText((Join-Path $samples 'a-ccs-official.html')); return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'text/html; charset=utf-8' }; Content = $h; RawContentLength = $h.Length } }
            'big'           { $h = 'x' * (2MB + 1); return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'text/html' }; Content = $h; RawContentLength = $h.Length } }
            'binary'        { return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'application/octet-stream' }; Content = [byte[]](1, 2, 3); RawContentLength = 3 } }
        }
    }
    $wu = 'https://readme.example.invalid/windows-server-2022.html'
    $iwr.Mode = 'html';          $r.WebOk     = Get-WebReadme $wu; $r.WebArgs = $iwr.Args
    $r.Tls12 = (([int][Net.ServicePointManager]::SecurityProtocol) -band ([int][Net.SecurityProtocolType]::Tls12)) -ne 0
    $iwr.Mode = 'redirect51';    $r.WebRedir1 = Get-WebReadme $wu
    $iwr.Mode = 'redirectThrow'; $r.WebRedir2 = Get-WebReadme $wu
    $iwr.Mode = 'offline';       $r.WebOff    = Get-WebReadme $wu
    $iwr.Mode = 'big';           $r.WebBig    = Get-WebReadme $wu
    $iwr.Mode = 'binary';        $r.WebBin    = Get-WebReadme $wu
    $iwr.Calls = 0; $iwr.Mode = 'html'
    $r.WebHttp = Get-WebReadme 'http://readme.example.invalid/windows-server-2022.html'
    $r.WebCred = Get-WebReadme 'https://student:Hunt3r-Two@readme.example.invalid/windows-server-2022.html'
    $credUrl = Join-Path $work 'cred-ReadMe.url'
    [IO.File]::WriteAllText($credUrl, "[InternetShortcut]`r`nURL=https://student:Hunt3r-Two@readme.example.invalid/r.html`r`n")
    $r.CredShortcut = Read-ReadmeCandidate $credUrl $true
    $r.WebRefusedCalls = $iwr.Calls
    # A web .url read with -AllowOnline, through the whole choice
    $r.SelWebOk = Select-ReadmeCandidate @(Read-ReadmeCandidate (Join-Path $samples 'j-web-shortcut.url') $true) $false
    $iwr.Mode = 'redirect51'
    $r.SelWebRedir = Select-ReadmeCandidate @((Read-ReadmeCandidate (Join-Path $samples 'j-web-shortcut.url') $true), $cand['a-ccs-official.html']) $false
    # codex's Remote scenario.url: no request at all without -AllowOnline; with it exactly one request, also on a redirect.
    $remote = Join-Path $samples 'codex\shortcuts\Remote scenario.url'
    $iwr.Calls = 0; $iwr.Mode = 'html'
    $r.RemoteOff = Read-ReadmeCandidate $remote $false; $r.RemoteOffCalls = $iwr.Calls
    $iwr.Calls = 0; $iwr.Mode = 'html'
    $r.RemoteOn = Read-ReadmeCandidate $remote $true; $r.RemoteOnCalls = $iwr.Calls; $r.RemoteArgs = $iwr.Args
    $iwr.Calls = 0; $iwr.Mode = 'redirect51'
    $r.RemoteRedir = Select-ReadmeCandidate @(Read-ReadmeCandidate $remote $true) $false; $r.RemoteRedirCalls = $iwr.Calls
    $r
}
Check 'parser' 'README files with different lists are told apart (a vs b)' ([bool]$u.Differ)
Check 'parser' 'the same README as UTF-8 and UTF-16 gives the same lists (b vs c)' ([bool]$u.Same)
Check 'parser' 'a "(" note that never closes stops after 3 lines (names after it are read again)' ((Same $u.Note.Users @('ann', 'zed')) -and @($u.Note.Warnings | Where-Object { $_ -like '*not closed*' }).Count -gt 0) "got $($u.Note.Users -join ', ')"
Check 'parser' 'a blank line followed by prose ends the list' (Same $u.Prose.Admins @('boss')) "got $($u.Prose.Admins -join ', ')"
Check 'parser' 'a blank line followed by a name does not end the list (with a warning)' ((Same $u.Gap.Admins @('boss', 'second')) -and @($u.Gap.Warnings | Where-Object { $_ -like '*after a blank line*' }).Count -gt 0) "got $($u.Gap.Admins -join ', ')"
Check 'parser' 'a README section title ends the list in a .txt' (Same $u.Head.Users @('ann')) "got $($u.Head.Users -join ', ')"
Check 'parser' '"Critical Services: (none)" gives no services and a warning' ($u.None.Services.Count -eq 0 -and @($u.None.Warnings | Where-Object { $_ -like '*no critical services*' }).Count -gt 0)
Check 'parser' 'HTML entity names decode (jos&#233;)' ((Same $u.Utf.Admins @("jos$([char]0xE9)")) -and $u.Utf.You -ceq "jos$([char]0xE9)")
Check 'parser' 'an ignored line that may hold a password is not shown' (@($u.Mask.Warnings | Where-Object { $_ -like '*Hunt3r*' }).Count -eq 0 -and @($u.Mask.Warnings | Where-Object { $_ -like '*not shown*' }).Count -gt 0 -and (Same $u.Mask.Admins @('boss')))
Check 'parser' 'a <script> block is never read as a list' ((Same $u.Script.Admins @('boss')) -and -not (@($u.Script.Admins) -contains 'evil'))
Check 'choose' 'two README files with DIFFERENT lists: exit 2, both listed' ($u.SelConflict.Code -eq 2 -and ($u.SelConflict.Message -join "`n") -match 'DIFFERENT' -and ($u.SelConflict.Message -join "`n") -match 'a-ccs-official' -and ($u.SelConflict.Message -join "`n") -match 'b-aeacus-local') "code $($u.SelConflict.Code)"
Check 'choose' 'two README files with the same lists: used, with a note' ($u.SelSame.Code -eq 0 -and (Same $u.SelSame.Pick.P.Admins @('tcobalt', 'jindigo')) -and @($u.SelSame.Warnings | Where-Object { $_ -like '*same lists are also in*' }).Count -eq 1)
Check 'choose' 'web .url not read + a local README: local one used, with a warning' ($u.WebStatus -eq 'web-declined' -and $u.SelWebPlus.Code -eq 0 -and @($u.SelWebPlus.Warnings | Where-Object { $_ -like '*points to the web page*' }).Count -eq 1)
Check 'choose' 'only a web .url, not allowed online: exit 3 with the save-as-.html hint' ($u.SelWebOnly.Code -eq 3 -and ($u.SelWebOnly.Message -join ' ') -match 'Ctrl\+S')
Check 'choose' 'search: a file without "authorized" is not a README (exit 2)' ($u.SelNoAuth.Code -eq 2)
Check 'choose' '-Path: the same file is read (no "authorized" needed)' ($u.SelNoAuthP.Code -eq 0 -and (Same $u.SelNoAuthP.Pick.P.Admins @('gquartz', 'bslate')))
Check 'choose' 'a README with no lists next to a good one: good one used, the other noted' ($u.SelNoLists.Code -eq 0 -and $u.SelNoLists.Pick.C.File -like '*a-ccs-official.html' -and @($u.SelNoLists.Warnings | Where-Object { $_ -like '*no usable lists*' }).Count -eq 1)
Check 'choose' 'a web redirect stops everything (exit 2), even with a good local README' ($u.SelRedirect.Code -eq 2 -and ($u.SelRedirect.Message -join ' ') -match 'redirect to https://y\.invalid/')
$pwWarn = @($u.PwName.Warnings) -join ' '
Check 'parser' 'a line with a password word is never read as a name, and not shown (passmore still is a name)' ((Same $u.PwName.Admins @('boss')) -and (Same $u.PwName.Users @('ann', 'passmore')) -and -not $pwWarn.Contains('Summer1') -and -not $pwWarn.Contains('Password1')) "got $($u.PwName.Admins -join ', ') / $($u.PwName.Users -join ', ')"
Check 'parser' 'mail server words give SMTP (the Harden name), mentioned' (@($u.Smtp.Services | Where-Object { $_.name -ceq 'SMTP' -and $_.how -eq 'mentioned' }).Count -eq 1) "got $(@($u.Smtp.Services | ForEach-Object { "$($_.name)/$($_.how)" }) -join ', ')"
function All-Text($p) { return ((@($p.Admins) + @($p.Users) + @($p.Warnings) + @($p.Blockers) + @($p.Services | ForEach-Object { $_.name }) + @($p.You)) -join "`n") }
function Svc($p, [string]$how) { return @($p.Services | Where-Object { $_.how -eq $how } | ForEach-Object { $_.name }) }
Check 'password' '"Password:" then a heading: the heading is not swallowed, record flagged incomplete' ((Same $u.PwHead.Admins @('boss')) -and (Same $u.PwHead.Users @('ann', 'zed')) -and @($u.PwHead.Warnings | Where-Object { $_ -like '*incomplete*' }).Count -eq 1) "got $($u.PwHead.Admins -join ', ') / $($u.PwHead.Users -join ', ')"
Check 'password' '"Password:" as the last line: flagged incomplete' ((Same $u.PwEnd.Users @('ann')) -and @($u.PwEnd.Warnings | Where-Object { $_ -like '*incomplete*' }).Count -eq 1)
Check 'password' '"pwd =" then a blank line: the value line after it is still dropped' ((Same $u.PwBlank.Admins @('boss', 'kim')) -and -not (All-Text $u.PwBlank).Contains('CANARY_')) "got $($u.PwBlank.Admins -join ', ')"
Check 'password' '"name - password: X" (and , | en-dash, "(password: X)") keeps the name; "mypassword=X" is dropped' ((Same $u.PwAfter.Admins @('boss', 'ann', 'bob', 'carl', 'dora')) -and (Same $u.PwAfter.Users @('eve', 'frank'))) "got $($u.PwAfter.Admins -join ', ') / $($u.PwAfter.Users -join ', ')"
Check 'password' 'no CANARY_ value in any name, warning or service' (-not ((All-Text $u.PwAfter) + (All-Text $u.SvcPw) + (All-Text $u.SvcPwInline) + (All-Text $u.PwSvcProse)).Contains('CANARY_'))
Check 'password' 'a password line under Critical Services is never a service (SQL not added, DNS still is)' ((Same (Svc $u.SvcPw 'listed') @('DNS')) -and @($u.SvcPw.Warnings | Where-Object { $_ -like '*may contain a password*' }).Count -eq 1) "got $((Svc $u.SvcPw 'listed') -join ', ')"
Check 'password' '"Critical Services: RDP (password X)" on one line: nothing added' (@($u.SvcPwInline.Services).Count -eq 0) "got $(@($u.SvcPwInline.Services | ForEach-Object { $_.name }) -join ', ')"
Check 'password' 'a password line in the scenario text is never a mentioned service' (@($u.PwSvcProse.Services).Count -eq 0)
Check 'services' 'negative lines add nothing (FTP no longer used, SMB not needed); protecting lines do (do not disable DNS, spooler must not be stopped)' ((Same (Svc $u.SvcNeg 'listed') @('DNS', 'IIS', 'Print')) -and @($u.SvcNeg.Warnings | Where-Object { $_ -like '*NOT added as a critical service*' }).Count -eq 2) "got $((Svc $u.SvcNeg 'listed') -join ', ')"
Check 'services' 'listed AND negated under Critical Services: conflict, still a critical service, lists not blocked' ((Same (Svc $u.ConfList 'conflict') @('FTP')) -and (Same (Svc $u.ConfList 'listed') @('IIS')) -and @($u.ConfList.Blockers).Count -eq 0 -and (Same $u.ConfList.Users @('ann')) -and @($u.ConfList.Warnings | Where-Object { $_ -like '*FTP*human must decide*' }).Count -eq 1) "got $(@($u.ConfList.Services | ForEach-Object { "$($_.name)/$($_.how)" }) -join ', ')"
Check 'services' 'negated under Critical Services, required in the text (file shares): conflict' ((Same (Svc $u.ConfMention 'conflict') @('SMB')) -and @($u.ConfMention.Services).Count -eq 1) "got $(@($u.ConfMention.Services | ForEach-Object { "$($_.name)/$($_.how)" }) -join ', ')"
Check 'services' 'negative wording in the text: only the positive clause is mentioned (IIS, not FTP/DNS/SNMP)' ((Same (Svc $u.MentionNeg 'mentioned') @('IIS')) -and @($u.MentionNeg.Services).Count -eq 1) "got $(@($u.MentionNeg.Services | ForEach-Object { "$($_.name)/$($_.how)" }) -join ', ')"
Check 'domain' 'DOMAIN\name and name@domain: bare names in the lists, qualified ones in Qualified' ((Same $u.Qual.Admins @('boss', 'kim')) -and $u.Qual.Qualified['boss'] -ceq 'NEBULA\boss' -and $u.Qual.Qualified['kim'] -ceq 'nebula.example\kim' -and $u.Qual.You -ceq 'boss' -and @($u.Qual.Blockers).Count -eq 0)
Check 'domain' 'NEBULA\bob and OTHER\bob: stop (same logon name)' (@($u.Collide.Blockers | Where-Object { $_ -like '*same logon name*' }).Count -eq 1)
Check 'domain' 'bob (admin) and NEBULA\bob (user): stop' (@($u.Collide2.Blockers).Count -ge 1)
Check 'domain' 'bob and NEBULA\bob in one list: stop' (@($u.Collide3.Blockers | Where-Object { $_ -like '*same logon name*' }).Count -eq 1)
Check 'domain' 'NEBULA\bob twice: the same entry, no stop' (@($u.SameTwice.Blockers).Count -eq 0 -and (Same $u.SameTwice.Admins @('bob')))
Check 'choose' 'a name under both lists stops (exit 2) even next to a good README' ($u.SelBoth.Code -eq 2 -and ($u.SelBoth.Message -join ' ') -match 'xmaple is listed under both') "code $($u.SelBoth.Code)"
Check 'identity' 'workgroup computer, README names NEBULA\x: stop' (@($u.IdWorkgroup.Stop | Where-Object { $_ -like '*not in a domain*' }).Count -eq 1)
Check 'identity' 'member of another domain (CORP): stop' (@($u.IdOther.Stop | Where-Object { $_ -like '*Wrong README*' }).Count -eq 1)
Check 'identity' 'member of NEBULA with a LOCAL account of the same name: stop' (@($u.IdLocal.Stop | Where-Object { $_ -like '*LOCAL account*' }).Count -eq 1)
Check 'identity' 'member of nebula.local (first label NEBULA), no local twin: no stop, not created locally' (@($u.IdMember.Stop).Count -eq 0 -and (Same $u.IdMember.DomainOnly @('lantern.lead')))
Check 'identity' 'DC of NEBULA: no stop' (@($u.IdDC.Stop).Count -eq 0 -and @($u.IdDC.DomainOnly).Count -eq 0)
Check 'identity' 'DC1\bob on the DC DC1 (a local account on a DC): stop' (@($u.IdDCLocal.Stop | Where-Object { $_ -like '*no local accounts*' }).Count -eq 1)
Check 'identity' 'corp.example.com\gsorrel from JSON on a DC of corp.example.com: no stop' (@($u.IdDCUpn.Stop).Count -eq 0)
Check 'identity' 'SRV1\bob on SRV1: a local account, no stop' (@($u.IdMachine.Stop).Count -eq 0)
Check 'identity' 'a name under both lists: stop' (@($u.IdBoth.Stop).Count -eq 1)
Check 'identity' 'no qualified names: no stop' (@($u.IdNone.Stop).Count -eq 0)
$wa = $u.WebArgs
Check 'web' 'a text/html page is read, with -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 20, no -OutFile, no credentials' ($u.WebOk.Status -eq 'ok' -and $u.WebOk.Text -match 'nlarkspur' -and $wa.Basic -and $wa.MaxRedir -eq 0 -and $wa.Timeout -eq 20 -and -not $wa.OutFile -and -not $wa.Cred) "status $($u.WebOk.Status), args $(($wa.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' ')"
Check 'web' 'TLS 1.2 is enabled for Windows PowerShell 5.1' ([bool]$u.Tls12)
Check 'web' 'a redirect answer (PS 5.1: 302 response + error) is reported with its target' ($u.WebRedir1.Status -eq 'redirect' -and $u.WebRedir1.Message -match 'elsewhere\.invalid') "status $($u.WebRedir1.Status): $($u.WebRedir1.Message)"
Check 'web' 'a redirect thrown as an error is a redirect too' ($u.WebRedir2.Status -eq 'redirect') "status $($u.WebRedir2.Status)"
Check 'web' 'no answer: offline' ($u.WebOff.Status -eq 'offline') "status $($u.WebOff.Status)"
Check 'web' 'a page over 2 MB is not used' ($u.WebBig.Status -eq 'error' -and -not $u.WebBig.Text) "status $($u.WebBig.Status)"
Check 'web' 'a non-text answer is not used' ($u.WebBin.Status -eq 'error' -and -not $u.WebBin.Text) "status $($u.WebBin.Status)"
Check 'web' 'http:// and user:password@ links are refused before any request' ($u.WebHttp.Status -eq 'web-refused' -and $u.WebCred.Status -eq 'web-refused' -and $u.WebRefusedCalls -eq 0 -and $u.WebCred.Message -notmatch 'Hunt3r') "calls $($u.WebRefusedCalls), $($u.WebHttp.Status)/$($u.WebCred.Status)"
$cs = $u.CredShortcut
Check 'web' 'a README shortcut with user:password@ is refused and the password is never shown' ($cs.Status -eq 'web-refused' -and "$($cs.Url) $($cs.Source) $($cs.Message)" -notmatch 'Hunt3r' -and $cs.Url -match '<hidden>@') "status $($cs.Status), url $($cs.Url)"
Check 'web' 'a web .url read with -AllowOnline is used: sourceKind url-web, source = the URL' ($u.SelWebOk.Code -eq 0 -and $u.SelWebOk.Pick.C.Kind -eq 'url-web' -and $u.SelWebOk.Pick.C.Source -eq 'https://readme.example.invalid/windows-server-2022.html' -and (Same $u.SelWebOk.Pick.P.Admins $a.Admins)) "code $($u.SelWebOk.Code)"
Check 'web' 'a web .url that redirects stops everything (exit 2), even with a good local README' ($u.SelWebRedir.Code -eq 2 -and ($u.SelWebRedir.Message -join ' ') -match 'elsewhere\.invalid' -and ($u.SelWebRedir.Message -join ' ') -match 'Ctrl\+S') "code $($u.SelWebRedir.Code)"

Check 'web' 'codex Remote scenario.url without -AllowOnline: no request at all' ($u.RemoteOff.Status -eq 'web-declined' -and $u.RemoteOffCalls -eq 0) "status $($u.RemoteOff.Status), calls $($u.RemoteOffCalls)"
$ra = $u.RemoteArgs
Check 'web' 'codex Remote scenario.url with -AllowOnline: exactly one request, no redirects, no credentials, nothing saved' ($u.RemoteOn.Status -eq 'ok' -and $u.RemoteOnCalls -eq 1 -and $ra.MaxRedir -eq 0 -and -not $ra.Cred -and -not $ra.OutFile -and $ra.Uri -eq 'https://scenario.invalid/README.html') "status $($u.RemoteOn.Status), calls $($u.RemoteOnCalls)"
Check 'web' 'codex Remote scenario.url that redirects: exit 2, the redirect is not followed (one request)' ($u.RemoteRedir.Code -eq 2 -and $u.RemoteRedirCalls -eq 1) "code $($u.RemoteRedir.Code), calls $($u.RemoteRedirCalls)"

# A folder where an output file should be: stop (exit 2) instead of asking to delete it, and write nothing.
$dOut = Join-Path $work 'case-folder\out'
[void][IO.Directory]::CreateDirectory((Join-Path $dOut 'readme-parsed.json'))
[IO.File]::WriteAllText((Join-Path $dOut 'readme-parsed-users.txt'), "[admins]`r`nstale-admin`r`n")
$null = & $PS -NoProfile -ExecutionPolicy Bypass -File $reader -Path (Join-Path $samples 'd-plain-list.txt') -OutDir $dOut 2>&1 | Out-String
$dCode = $LASTEXITCODE
Check 'n folder named readme-parsed.json' 'exit code 2, stale list gone, folder left alone' ($dCode -eq 2 -and -not (Test-Path -LiteralPath (Join-Path $dOut 'readme-parsed-users.txt')) -and (Test-Path -LiteralPath (Join-Path $dOut 'readme-parsed.json') -PathType Container)) "got $dCode"

Write-Host ''
Write-Host "test-readme: $script:pass passed, $script:fail failed  (work folder: $work)" -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
if (-not $script:fail -and -not $keep) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
if ($script:fail) { exit 1 }
exit 0
