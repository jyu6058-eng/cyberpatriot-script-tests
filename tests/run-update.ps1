# Tests scripts/Update.ps1: installs OLD Mozilla programs, then checks the preview, -Apply and a second run.
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
New-Item -ItemType Directory -Force out | Out-Null
$script:bad = 0; $rows = New-Object System.Collections.Generic.List[string]
function Rec([string]$what, [bool]$ok, [string]$note = '') { if (-not $ok) { $script:bad++ }; $l = "{0,-4}  {1}  {2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $what, $note; $rows.Add($l); Write-Host $l }
function Has($text, [string]$rx) { return [bool]@($text | Where-Object { $_ -match $rx }).Count }
function Ver([string]$dir) { return (Get-Content (Join-Path $dir 'application.ini') | Where-Object { $_ -match '^Version=' } | Select-Object -First 1) -replace '^Version=' }
# Who runs Firefox or Thunderbird: path, command line, parent and start time. Printed whenever Update.ps1 says one is open.
function Show-Mozilla {
    foreach ($q in @(Get-CimInstance Win32_Process -Filter "Name='firefox.exe' OR Name='thunderbird.exe'" -ErrorAction SilentlyContinue)) {
        $up = Get-CimInstance Win32_Process -Filter "ProcessId=$($q.ParentProcessId)" -ErrorAction SilentlyContinue
        Write-Host "OPEN  $($q.Name) $($q.ProcessId) since $('{0:HH:mm:ss}' -f $q.CreationDate), now $('{0:HH:mm:ss}' -f (Get-Date))`n      path     $($q.ExecutablePath)`n      command  $($q.CommandLine)`n      parent   $($q.ParentProcessId) $($up.Name)  $($up.CommandLine)"
    }
}
function Update([string]$name, [hashtable]$a, [string]$answer = 'y') {
    $global:cpAnswer = $answer      # global: a $script: variable would be looked up in Update.ps1
    function global:Read-Host { param([string]$Prompt) Write-Host "$Prompt -> $global:cpAnswer"; $global:cpAnswer }
    & .\scripts\Update.ps1 @a 6>&1 2>&1 | ForEach-Object { if ("$_" -match ' is open') { Show-Mozilla }; $_ } | Tee-Object -FilePath "out\$name.txt" | Out-Host
    Remove-Item function:global:Read-Host -ErrorAction SilentlyContinue
    return @(Get-Content "out\$name.txt")
}

# Notes every Firefox and Thunderbird process of the whole test, also one that is gone after a second
$watch = Start-Job -ArgumentList "$PWD\out\mozilla-processes.txt" -ScriptBlock { param($log)
    $seen = @{}
    while ($true) {
        $now = @{}
        foreach ($q in @(Get-CimInstance Win32_Process -Filter "Name='firefox.exe' OR Name='thunderbird.exe'" -ErrorAction SilentlyContinue)) {
            $id = "$($q.ProcessId) $($q.CreationDate.Ticks)"; $now[$id] = $true
            if ($seen[$id]) { continue }; $seen[$id] = $true
            $up = Get-CimInstance Win32_Process -Filter "ProcessId=$($q.ParentProcessId)" -ErrorAction SilentlyContinue
            "{0:HH:mm:ss}  start {1}  {2}  | parent {3} {4}  {5}" -f $q.CreationDate, $q.ProcessId, $q.CommandLine, $q.ParentProcessId, $up.Name, $up.CommandLine | Add-Content $log
        }
        foreach ($id in @($seen.Keys)) { if ($seen[$id] -and -not $now[$id]) { "{0:HH:mm:ss}  end   {1}" -f (Get-Date), ($id -split ' ')[0] | Add-Content $log; $seen.Remove($id) } }
        Start-Sleep -Milliseconds 500
    }
}

# An old ESR (Town of Salem has 115.0), an old 32-bit German Firefox, and the Thunderbird of System Hardening 9
$pub = 'https://download-installer.cdn.mozilla.net/pub'
$old = @(
    @{ Dir = 'C:\Program Files\Mozilla Firefox ESR'; Url = "$pub/firefox/releases/115.0esr/win64/en-US/Firefox%20Setup%20115.0esr.exe"; Exe = 'firefox.exe' }
    @{ Dir = 'C:\Program Files (x86)\Mozilla Firefox DE'; Url = "$pub/firefox/releases/118.0/win32/de/Firefox%20Setup%20118.0.exe"; Exe = 'firefox.exe' }
    @{ Dir = 'C:\Program Files\Mozilla Thunderbird'; Url = "$pub/thunderbird/releases/102.0.1/win64/en-US/Thunderbird%20Setup%20102.0.1.exe"; Exe = 'thunderbird.exe' }
)
foreach ($o in $old) {
    $f = Join-Path $env:TEMP "$([guid]::NewGuid()).exe"; Invoke-WebRequest $o.Url -OutFile $f -UseBasicParsing
    Start-Process $f -ArgumentList "/S /InstallDirectoryPath=`"$($o.Dir)`"" -Wait
    "$($o.Dir): $(Ver $o.Dir)"
}
$esr, $de, $tb = $old | ForEach-Object { $_.Dir }
New-Item -ItemType Directory -Force "$esr\distribution" | Out-Null; '{"policies":{"DisableTelemetry":true}}' | Set-Content "$esr\distribution\policies.json"
# A planted policy that sends Windows Update to a server that does not exist
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; New-Item "$wu\AU" -Force | Out-Null
Set-ItemProperty $wu WUServer 'http://10.9.9.9:8530'; Set-ItemProperty $wu WUStatusServer 'http://10.9.9.9:8530'; Set-ItemProperty "$wu\AU" UseWUServer 1 -Type DWord

# A program installed for one user only
$hk = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CP Fake Opera'; New-Item $hk -Force | Out-Null; Set-ItemProperty $hk DisplayName 'Opera GX Stable 100.0.4815.44'

$p = Update 'update-preview' @{}
Rec 'Preview finds the old ESR and compares it with the newest ESR' (Has $p '\[!\] Firefox ESR 115\.0 is old, the newest is \d+\.\d+(\.\d+)?esr')
Rec 'Preview finds the old 32-bit German Firefox' (Has $p '\[!\] Firefox 118\.0 is old.*Mozilla Firefox DE')
Rec 'Preview finds the old Thunderbird' (Has $p '\[!\] Thunderbird 102\.0\.1 is old')
Rec 'Preview changes nothing' ((Ver $esr) -eq '115.0' -and (Ver $de) -eq '118.0' -and (Ver $tb) -eq '102.0.1' -and (Has $p '^PREVIEW ONLY'))
Rec 'Preview names programs to update by hand, also those of one user' ((Has $p '\[\?\] .*(Chrome|Git|7-Zip)') -and (Has $p '\[\?\] Opera GX Stable'))
# GitHub's VM has Windows Update switched off, like a planted image: the preview must say so and leave it
$off = "$((Get-Service wuauserv).StartType)" -eq 'Disabled'
Rec 'Preview reports a disabled Windows Update service and leaves it' (-not $off -or (Has $p 'the service (wuauserv|UsoSvc|BITS) is Disabled')) "wuauserv $((Get-Service wuauserv).StartType)"
foreach ($s in 'wuauserv', 'UsoSvc', 'BITS') { Set-Service $s -StartupType Manual }
Set-ItemProperty $wu DoNotConnectToWindowsUpdateInternetLocations 1 -Type DWord
$p = Update 'update-policy' @{ SkipApps = $true }
Rec 'Preview reports the policy that blocks Windows Update' (Has $p '\[!\] the policy DoNotConnectToWindowsUpdateInternetLocations blocks')
foreach ($v in 'DoNotConnectToWindowsUpdateInternetLocations', 'DisableWindowsUpdateAccess') { Remove-ItemProperty $wu $v -ErrorAction SilentlyContinue }      # as Harden.ps1 does
$p = Update 'update-preview2' @{ SkipApps = $true }
# Long update names wrap onto a second line in this output, so look at all lines together
$count = @($p -match '\((up to \d+ MB|big, usually)').Count
Rec 'Windows Update answers although a policy points to another server' ((Has $p '10\.9\.9\.9') -and ((Has $p 'Windows is up to date') -or ("$($p -join ' ')" -match '\[!\] [^\[]*\((up to \d+ MB|big, usually)')) -and -not (Has $p 'did not answer')) ("$count updates listed")

# Really install, but only when nothing except Defender's own small updates is offered: they need no restart
$offered = @([regex]::Matches(($p -join ' '), '\[!\] ([^\[]*?)\((?:up to \d+ MB|big, usually)') | ForEach-Object { $_.Groups[1].Value })
if ($offered.Count -and -not @($offered | Where-Object { $_ -notmatch 'KB2267602|KB4052623' }).Count) {
    $w = Update 'update-windows' @{ Apply = $true; SkipApps = $true }
    Rec 'Windows updates are really installed' (@($offered | Where-Object { $_ -match 'KB\d+' -and -not (Has $w "done: .*$($Matches[0])") }).Count -eq 0 -and (Has $w "DONE: $($offered.Count) updated, 0 failed")) "$($offered.Count) offered: $((Get-MpComputerStatus -ErrorAction SilentlyContinue).AntivirusSignatureVersion)"
    $w2 = Update 'update-windows2' @{ SkipApps = $true }
    # Microsoft may now offer another update than the ones just installed. Compare number and version, over wrapped lines.
    $left = "$($w2 -join ' ')" -replace '\s+', ' '
    $twice = @($offered | ForEach-Object { $_ -replace '\s+', ' ' } | Where-Object { $left.Contains([regex]::Match($_, 'KB\d+( \(Version [\d.]+\))?').Value) })
    Rec 'They are not offered a second time' (-not $twice.Count -and $left -match 'Windows is up to date|\[!\] .*KB\d+' -and $left -notmatch 'did not answer') "$twice"
} else { Write-Host "INFO  installing not tested here: $($offered.Count) updates offered" }

$n = Update 'update-no' @{ Apply = $true; SkipWindows = $true } 'n'
Rec 'The question names the new version' (Has $n 'Update Firefox to \d+\.\d+[\d.]*(esr)?\? \[y/N\]')
Rec 'Answering no changes nothing' ((Ver $esr) -eq '115.0' -and (Ver $tb) -eq '102.0.1' -and (Has $n '-> n$') -and (Has $n 'DONE: 0 updated, 0 failed'))

# One person has Thunderbird open, and the German Firefox: that must not hold back the other Firefox copies
$null = Start-Process "$tb\thunderbird.exe" -ArgumentList '-headless'
$prof = Join-Path $env:TEMP "cp-$([guid]::NewGuid())"; New-Item -ItemType Directory $prof | Out-Null
$open = Start-Process "$de\firefox.exe" -ArgumentList "-headless -no-remote -profile `"$prof`"" -PassThru; Start-Sleep 6
$a = Update 'update-apply' @{ Apply = $true; SkipWindows = $true }
Rec 'An open program is left alone, with the reason' ((Has $a 'FAILED: Thunderbird is open in ') -and (Ver $tb) -eq '102.0.1')
Rec 'An open Firefox is left alone, with the reason and its folder' ((Has ("$($a -join ' ')") 'FAILED: Firefox is open in\s+C:\\Program\s+Files\s+\(x86\)\\Mozilla\s+Firefox\s+DE\.') -and (Ver $de) -eq '118.0')
Rec 'Only these two are held back, and nobody closed them' ((Has $a 'DONE: \d+ updated, 2 failed') -and @(Get-CimInstance Win32_Process -Filter "Name='firefox.exe'" | Where-Object { $_.ExecutablePath -eq "$de\firefox.exe" }).Count -and @(Get-Process thunderbird -ErrorAction SilentlyContinue).Count)
Get-Process thunderbird -ErrorAction SilentlyContinue | Stop-Process -Force
taskkill.exe /PID $open.Id /T /F 2>&1 | Out-Null; Start-Sleep 3      # only the Firefox that this test opened itself
Rec 'Old ESR updated to a new ESR' ([version](Ver $esr) -gt [version]'140.0' -and (Get-Content "$esr\defaults\pref\channel-prefs.js" -Raw) -match '"esr"') (Ver $esr)
Rec 'policies.json is still there' ((Get-Content "$esr\distribution\policies.json" -Raw -ErrorAction SilentlyContinue) -match 'DisableTelemetry')

$b = Update 'update-again' @{ Apply = $true; SkipWindows = $true }
Rec 'Second run updates Thunderbird once it is closed' ([version](Ver $tb) -gt [version]'150.0') (Ver $tb)
Rec 'German 32-bit Firefox updated once it is closed, and still 32-bit' ([version](Ver $de) -gt [version]'150.0' -and (Has $b '/win32/de/Firefox')) (Ver $de)
Rec 'Second run leaves the up-to-date Firefox alone' ((Has $b 'Firefox ESR .* is up to date') -and (Has $b 'DONE: 2 updated, 0 failed'))
Rec 'One entry each in the installed programs list' (@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -match '^Mozilla Thunderbird' }).Count -eq 1)
Rec 'No downloads left behind' (@(Get-Item "$env:SystemRoot\Temp\CP-Update-*" -ErrorAction SilentlyContinue).Count -eq 0) "$(@(Get-ChildItem "$env:SystemRoot\Temp\CP-Update-*" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', ')"

# A download that Mozilla did not sign must not run: same function, with Notepad in the installer's place
$src = Get-Content .\scripts\Update.ps1 -Raw; $fn = -join ('Get-MozillaUse', 'Wait-Mozilla', 'Update-MozillaApp' | ForEach-Object { [regex]::Match($src, "(?s)function $_\b.*?\r?\n\}\r?\n").Value })
$fake = & { function Failed-It([string]$t) { "FAILED: $t" }; function Done-It([string]$t) { "done: $t" }; function Say { }; function Get-MozillaVersion { '1.0' }; function ConvertTo-Ver { [version]'1.0' }
    function Invoke-WebRequest { param($Uri, $OutFile, [switch]$UseBasicParsing, $TimeoutSec, $ErrorAction) Copy-Item "$env:SystemRoot\System32\notepad.exe" $OutFile }
    . ([scriptblock]::Create($fn)); Update-MozillaApp ([pscustomobject]@{ App = 'Firefox'; Dir = 'C:\none'; Exe = 'C:\none\firefox.exe'; Version = '1.0'; Bits = 'win64'; Lang = 'en-US' }) '2.0' }
Rec 'A download not signed by Mozilla is never run' ("$fake" -match 'not signed by Mozilla.*was not run' -and -not (Get-Process notepad -ErrorAction SilentlyContinue)) "$fake"

# Real processes: a small stand-in named firefox.exe that only sleeps. It stands for a background task, then for an open Firefox.
$box = 'C:\CP stand-in\Mozilla Firefox'; New-Item -ItemType Directory -Force $box | Out-Null
Add-Type -OutputAssembly "$box\firefox.exe" -OutputType ConsoleApplication -TypeDefinition 'class P { static void Main(string[] a) { System.Threading.Thread.Sleep(1000 * int.Parse(a[a.Length - 1])); } }'
$copy = [pscustomobject]@{ App = 'Firefox'; Dir = $box }
$say = @(& { function Say([string]$t) { "SAY $t" | Out-File out\wait.txt -Append }; . ([scriptblock]::Create($fn))
    $null = Start-Process "$box\firefox.exe" '--backgroundtask defaultagent do-task 12'; Start-Sleep 2; $t = Get-Date; "task:$(Wait-Mozilla $copy)"; "seconds:$([int]((Get-Date) - $t).TotalSeconds)"
    $p = Start-Process "$box\firefox.exe" '40' -PassThru; Start-Sleep 2; "open:$(Wait-Mozilla $copy)"; "other:$(Wait-Mozilla ([pscustomobject]@{ App = 'Firefox'; Dir = "$box ESR" }))"; "alive:$(-not $p.HasExited)" })
Rec 'A real background task is waited for, then the update goes on' ($say[0] -eq 'task:' -and [int]($say[1] -replace '\D') -in 5..30 -and (Has (Get-Content out\wait.txt) 'waiting up to a minute')) "$($say[0..1])"
Rec 'A real open copy holds back its own folder only, and stays open' ($say[2] -eq "open:Firefox is open in $box. Close it and run Update.ps1 again" -and $say[3] -eq 'other:' -and $say[4] -eq 'alive:True') "$($say[2..4])"

# A new Windows version must never count as an update
. ([scriptblock]::Create([regex]::Match($src, '(?s)function Test-Upgrade.*?\r?\n\}\r?\n').Value))
function U([string]$t, [string]$cat = '0fa1201d-4330-4fa8-8ae9-b877473b6441') { [pscustomobject]@{ Title = $t; Categories = @([pscustomobject]@{ CategoryID = $cat }) } }
$up = @((U 'Feature update to Windows 11, version 25H2'), (U 'Windows 11, version 25H2'), (U 'Windows Server 2025'), (U 'Windows Server 2025 (KB5044284)'), (U 'Upgrade to Windows 11'), (U 'Some new name' '3689BDC8-B205-4AF4-8D4A-A63924C5E9D5'))
$ok = @((U '2026-12 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5071547)'), (U '2026-12 Cumulative Update for Windows 11, version 25H2 for x64-based Systems (KB5072033)'), (U '2026-12 Security Update (KB5072033) (26200.7462)'),
    (U 'Windows Malicious Software Removal Tool x64 - v5.138 (KB890830)'), (U '2026-12 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Windows Server 2022 for x64 (KB5072000)'), (U 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.443.1.0)'), (U 'Update for Windows Server 2022 for x64-based Systems (KB5012170)'))
Rec 'A new Windows version is left out, every normal update is kept' (@($up | Where-Object { Test-Upgrade $_ }).Count -eq $up.Count -and @($ok | Where-Object { Test-Upgrade $_ }).Count -eq 0) "$($up.Count) upgrades, $($ok.Count) updates"

$watch | Stop-Job; $watch | Remove-Job -Force
"Firefox and Thunderbird processes during this test:"; Get-Content out\mozilla-processes.txt -ErrorAction SilentlyContinue
"Scheduled tasks from Mozilla:"; Get-ScheduledTask -TaskPath '\Mozilla\*' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TaskName)  $($_.Actions.Execute) $($_.Actions.Arguments)" }
$rows | Set-Content out\update-verify.txt
"### Update.ps1 on $((Get-CimInstance Win32_OperatingSystem).Caption)`n`n``````text`n$($rows -join "`n")`n``````" | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
"$($rows.Count - $script:bad) passed, $script:bad failed"
exit $script:bad
