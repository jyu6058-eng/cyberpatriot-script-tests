# Offline checks of scripts/Update.ps1: who holds back a Firefox update, and what happens when Windows refuses an update because
# another installation runs. Processes, clock, download, installer and Windows Update are pretended.
$ErrorActionPreference = 'Stop'; $script:bad = 0; $script:n = 0
function Check([bool]$ok, [string]$what) { $script:n++; if (-not $ok) { $script:bad++ }; Write-Host "$(if ($ok) { 'PASS' } else { 'FAIL' })  $what" }
$src = Get-Content (Join-Path $PSScriptRoot '..\scripts\Update.ps1') -Raw
$fn = -join ('Get-MozillaUse', 'Wait-Mozilla', 'Update-MozillaApp' | ForEach-Object { $m = [regex]::Match($src, "(?s)function $_\b.*?\r?\n\}\r?\n"); if (-not $m.Success) { throw "$_ not found" }; $m.Value })

$script:clock = [datetime]'2026-01-01'; $script:procs = { }; $script:log = @()
function Get-Date { $script:clock }
function Start-Sleep { param([int]$Seconds) $script:clock = $script:clock.AddSeconds($Seconds) }
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) if ($script:noCim) { throw 'WMI is broken' }; & $script:procs | Where-Object { $Filter -eq "Name='$($_.Name)'" } }
function Get-Process { param($Name, $ErrorAction) if ($script:noCim) { & $script:procs } }
function Say([string]$t) { $script:log += "say $t" }
function Failed-It([string]$t) { $script:log += "FAILED $t" }
function Done-It([string]$t) { $script:log += "done $t" }
function Get-MozillaVersion { '2.0' }
function ConvertTo-Ver([string]$v) { [version]$v }
function New-Item { }
function Remove-Item { }
function Test-Path { $false }
function Invoke-WebRequest { $script:log += 'download'; if ($script:during) { $script:procs = $script:during } }
function Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Mozilla Corporation, O=Mozilla Corporation, C=US' } } }
function Start-Process { $script:log += 'installer'; $p = [pscustomobject]@{ Handle = 1; ExitCode = 0 }; $p | Add-Member ScriptMethod WaitForExit { $true }; $p }
. ([scriptblock]::Create($fn))

$dir = 'C:\Program Files\Mozilla Firefox ESR'
function P([string]$path, [string]$rest, [string]$name = 'firefox.exe') { [pscustomobject]@{ Name = $name; ExecutablePath = $path; CommandLine = "`"$path`" $rest" } }
function Passed { ($script:clock - [datetime]'2026-01-01').TotalSeconds }
function Try-Update([scriptblock]$procs, [scriptblock]$during, [switch]$NoCim) {
    $script:clock = [datetime]'2026-01-01'; $script:procs = $procs; $script:during = $during; $script:noCim = [bool]$NoCim; $script:log = @()
    Update-MozillaApp ([pscustomobject]@{ App = 'Firefox'; Dir = $dir; Exe = "$dir\firefox.exe"; Version = '1.0'; Bits = 'win64'; Lang = 'en-US' }) '2.0'
    return ($script:log -join ' | ')
}
$task = '--backgroundtask defaultagent do-task 308046B0AF4A39CB'

$r = Try-Update { }
Check ($r -match 'installer \| done' -and (Passed) -eq 0) 'nothing is running: updated at once'
$r = Try-Update { P 'C:\Program Files\Mozilla Firefox\firefox.exe' ''; P 'C:\Program Files\Mozilla Firefox ESR 2\firefox.exe' ''; P "$dir\old\firefox.exe" ''; P "$dir\thunderbird.exe" '' 'thunderbird.exe' }
Check ($r -match 'installer \| done' -and (Passed) -eq 0) 'copies in other folders and another program do not hold it back'
$r = Try-Update { P "$dir\firefox.exe" 'https://example.com/' }
Check ($r -eq "FAILED Firefox is open in $dir. Close it and run Update.ps1 again" -and (Passed) -le 4) 'a Firefox that a person has open: left alone, with the reason and the folder'
$r = Try-Update { P 'c:\PROGRAM FILES\mozilla firefox esr\FIREFOX.EXE' '' }
Check ($r -match '^FAILED Firefox is open in') 'capital letters in the path make no difference'
$r = Try-Update { P "$dir\firefox.exe" 'https://example.com/?q= --backgroundtask x' }
Check ($r -match '^FAILED Firefox is open in') 'the words --backgroundtask in a web address do not make it a background task'
$r = Try-Update { [pscustomobject]@{ Name = 'firefox.exe'; ExecutablePath = "$dir\firefox.exe"; CommandLine = $null } }
Check ($r -match '^FAILED Firefox is open in') 'no readable command line: treated as open'
$r = Try-Update { [pscustomobject]@{ Name = 'firefox.exe'; ExecutablePath = $null; CommandLine = $null } }
Check ($r -match '^FAILED Firefox is open, but Windows does not show from which folder' -and $r.Contains($dir) -and $r -notmatch 'download') 'no readable path: treated as open'
$r = Try-Update { P 'x' '' } -NoCim
Check ($r -match '^FAILED Firefox is open, but Windows does not show') 'Windows cannot list the processes: treated as open'
$r = Try-Update { if ((Passed) -lt 1) { [pscustomobject]@{ Name = 'firefox.exe'; ExecutablePath = $null; CommandLine = $null } } }
Check ($r -match 'installer \| done') 'a program that is just closing does not hold it back'
$r = Try-Update { if ((Passed) -lt 20) { P "$dir\firefox.exe" $task; P "$dir\firefox.exe" $task } }
Check ($r -match '^say +waiting up to a minute.*installer \| done' -and (Passed) -eq 20 -and @($script:log -match 'waiting').Count -eq 1) 'a background task is waited for, then the update goes on'
$r = Try-Update { P "$dir\firefox.exe" $task }
Check ($r -match "FAILED Firefox is still busy with its own background task" -and $r.Contains($dir) -and $r -notmatch 'download|installer' -and (Passed) -eq 60) 'a background task that does not end: left alone after one minute'
$r = Try-Update { P "$dir\firefox.exe" $task; P "$dir\firefox.exe" '' }
Check ($r -match '^FAILED Firefox is open in' -and (Passed) -le 4) 'a background task and an open Firefox: left alone without the long wait'
$r = Try-Update { P "$dir\firefox.exe" $task; if ((Passed) -ge 10) { P "$dir\firefox.exe" '' } }
Check ($r -match 'FAILED Firefox is open in' -and $r -notmatch '\| installer') 'opened by a person during the wait: left alone'
$r = Try-Update { } { P "$dir\firefox.exe" '' }
Check ($r -match 'download \| FAILED .*Firefox is open in' -and $r -notmatch '\| installer') 'opened by a person during the download: the installer is not started'
Check ($fn -notmatch '(?i)Stop-Process|taskkill|\.Kill\(|CloseMainWindow|\bkill\b|Terminate') 'nothing in these functions closes a program'

# Windows Update: $script:answers are the results of one Install() after the other, as "result code" or as an exception
$m = [regex]::Match($src, "(?s)function Install-One\b.*?\r?\n\}\r?\n"); if (-not $m.Success) { throw 'Install-One not found' }
. ([scriptblock]::Create($m.Value))
function Test-Restart { return $script:pending }
$installer = [pscustomobject]@{ Updates = $null; AllowSourcePrompts = $true }
$installer | Add-Member ScriptMethod Install {
    $a = $script:answers[[math]::Min($script:calls, $script:answers.Count - 1)]; $script:calls++
    if ($a -is [exception]) { throw $a }
    $result, $code, $restart = $a -split ' '; $res = [pscustomobject]@{ ResultCode = [int]$result; RebootRequired = ($restart -eq 'restart'); Code = $(if ($code) { [Convert]::ToInt32($code, 16) } else { 0 }) }
    $res | Add-Member ScriptMethod GetUpdateResult { param($i) [pscustomobject]@{ HResult = $this.Code } }; $res
}
$session = [pscustomobject]@{}; $session | Add-Member ScriptMethod CreateUpdateInstaller { $installer }
function Try-Install([object[]]$answers, [bool]$pending = $false, [int]$patience = 600) {
    $script:clock = [datetime]'2026-01-01'; $script:log = @(); $script:calls = 0; $script:answers = $answers; $script:pending = $pending; $script:patience = $patience; $script:restart = $false
    try { return 'ok' + (Install-One $session 'the updates') } catch { return "failed: $($_.Exception.Message)" }
}
$busy = '4 80240016'
$r = Try-Install '2'
Check ($r -eq 'ok' -and $script:calls -eq 1 -and (Passed) -eq 0 -and -not $script:restart) 'a Windows update that works is installed once, without waiting'
$r = Try-Install '2 0 restart'
Check ($r -eq 'ok' -and $script:restart) 'an update that needs a restart afterwards is noted'
$r = Try-Install $busy, $busy, '2'
Check ($r -eq 'ok' -and $script:calls -eq 3 -and (Passed) -eq 30 -and @($script:log -match 'another installation is running').Count -eq 1) 'another installation runs: waited for, said once, then installed'
$r = Try-Install (New-Object System.Runtime.InteropServices.COMException 'busy', ([Convert]::ToInt32('80240009', 16))), '2'
Check ($r -eq 'ok' -and $script:calls -eq 2) 'the same when Windows answers with an exception'
$r = Try-Install $busy, '4 80240017'
Check ($r -match '^ok, no longer needed: Windows installed it') 'installed by Windows itself during the wait: not called a failure'
$r = Try-Install '4 80240017'
Check ($r -match '^failed: .*0x80240017' -and $script:calls -eq 1) 'without a wait that error stays an error'
$r = Try-Install $busy
Check ($r -match '^failed: another installation is still running.*0x80240016.*run Update.ps1 again' -and (Passed) -eq 600) 'it never ends: given up after 10 minutes, with the reason'
$r = Try-Install $busy $false $script:patience
Check ($r -match '^failed: another installation' -and (Passed) -eq 0) 'the next update does not wait 10 minutes again'
$r = Try-Install $busy $true
Check ($r -match '^failed: Windows wants a restart' -and (Passed) -eq 0 -and $script:restart) 'only a restart helps: said at once, no waiting'
$r = Try-Install '4 80070643'
Check ($r -match '^failed: the install failed \(result 4, error 0x80070643\)' -and $script:calls -eq 1) 'any other error is shown as before, without waiting'

"$($script:n - $script:bad) passed, $script:bad failed"
exit $script:bad
