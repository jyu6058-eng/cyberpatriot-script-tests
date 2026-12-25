# scripts/Cleanup.ps1 on Server 2022 and on Windows 11: the preview changes nothing, -Apply fixes what is picked, UNDO.txt puts it back.
# The full test with every area is windows-server-2022/tests/run-cleanup.ps1.
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force out | Out-Null
$script:bad = 0; $rows = New-Object System.Collections.Generic.List[string]
function Rec([string]$what, [bool]$ok, [string]$note = '') { if (-not $ok) { $script:bad++ }; $l = '{0,-4}  {1}  {2}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $what, $note; $rows.Add($l); Write-Host $l }
function Has($text, [string]$rx) { return [bool]@($text | Where-Object { $_ -match $rx }).Count }
$os = Get-CimInstance Win32_OperatingSystem; $ws = [int]$os.ProductType -eq 1
$desk = [Environment]::GetFolderPath('Desktop'); if (-not $desk -or -not (Test-Path $desk)) { $desk = "$env:PUBLIC\Desktop" }
$hosts = "$env:windir\System32\drivers\etc\hosts"; $run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
function State { @(Get-Content $hosts) + @("rule $((Get-NetFirewallRule -DisplayName 'CP Test Everything').Enabled)", "run $((Get-ItemProperty $run -ErrorAction SilentlyContinue).CPFakeRun)") }

if ($ws) {
    $r = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Cleanup.ps1 2>&1; $code = $LASTEXITCODE
    Rec 'Stops on a workstation without -Force' ($code -eq 1 -and (Has $r 'a workstation'))
}

Set-Content C:\Users\Public\cpfake.bat 'rem test'
Add-Content $hosts "`r`n127.0.0.1  download.mozilla.org"
New-NetFirewallRule -DisplayName 'CP Test Everything' -Direction Inbound -Action Allow -Protocol Any | Out-Null
Set-ItemProperty $run CPFakeRun 'C:\Users\Public\cpfake.bat'
$s0 = @(State); .\tests\snapshot.ps1 -Out out\cleanup-snap0.txt

$force = @{}; if ($ws) { $force.Force = $true }
$Error.Clear()
& .\scripts\Cleanup.ps1 @force -ScanMinutes 1 6>&1 | Tee-Object -FilePath out\cleanup-basic-preview.txt | Out-Null
$errs = @($Error | ForEach-Object { "$_" } | Where-Object { $_ -match 'is not recognized|null-valued|Cannot (convert|index|bind)' } | Select-Object -Unique)
$p = @(Get-Content out\cleanup-basic-preview.txt); .\tests\snapshot.ps1 -Out out\cleanup-snap1.txt
Rec 'Preview goes through all areas to the end' ((Has $p 'Preview only: \d+ item') -and @($p -match '^== ').Count -ge 11) "$(@($p -match '^== ').Count) areas"
Rec 'Preview has no script errors' ($errs.Count -eq 0) ($errs -join ' | ')
Rec 'Preview changes nothing' (-not (Compare-Object $s0 @(State)) -and -not (Compare-Object (Get-Content out\cleanup-snap0.txt) (Get-Content out\cleanup-snap1.txt)) -and -not (Test-Path "$desk\CP-Cleanup-*"))
Rec 'Preview flags the three planted things' ((Has $p '\[!\] 127\.0\.0\.1\s+download\.mozilla\.org') -and (Has $p '\[!\] CP Test Everything') -and (Has $p '\[[!?]\] .*cpfake\.bat'))

function global:Read-Host { param([string]$Prompt)
    $a = if ($Prompt -match 'which\? Numbers') { (0..($items.Count - 1) | Where-Object { $items[$_].Text -match 'download\.mozilla\.org|CP Test Everything|cpfake\.bat|CPFakeRun' } | ForEach-Object { $_ + 1 }) -join ',' } elseif ($Prompt -match '\[y/N\]' -or $Prompt -like 'Have you answered*') { 'y' } else { '' }
    Write-Host "$Prompt -> $a"; $a }
& .\scripts\Cleanup.ps1 @force -Apply -Only startup, hosts, firewall 6>&1 | Tee-Object -FilePath out\cleanup-basic-apply.txt | Out-Host
Remove-Item function:global:Read-Host -ErrorAction SilentlyContinue
$s2 = @(State)
Rec 'Apply fixes the three planted things' (-not (Has $s2 'download\.mozilla') -and ($s2 -contains 'rule False') -and ($s2 -contains 'run '))
$undo = Get-ChildItem $desk -Filter 'CP-Cleanup-*' -Directory | Sort-Object Name | Select-Object -Last 1 | ForEach-Object { Join-Path $_.FullName 'UNDO.txt' }
$cmds = @(Get-Content -LiteralPath $undo -Encoding UTF8 | Where-Object { $_.Trim() -and $_ -notmatch '^#' }); [array]::Reverse($cmds)
foreach ($c in $cmds) { try { & ([scriptblock]::Create($c)) 2>&1 | Out-Null } catch { "UNDO ERROR: $($_.Exception.Message)" } }
$s3 = @(State); Rec 'UNDO.txt puts them back' ((Has $s3 'download\.mozilla') -and ($s3 -contains 'rule True') -and (Has $s3 '^run .*cpfake')) "$($cmds.Count) commands"

Rec 'Cleanup.ps1 is the same file as in windows-server-2022' ((Get-FileHash scripts\Cleanup.ps1).Hash -eq (Get-FileHash windows-server-2022\scripts\Cleanup.ps1).Hash)
"### Cleanup.ps1 on $($os.Caption)`n`n``````text`n$($rows -join "`n")`n``````" | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
"$($rows.Count - $script:bad) passed, $script:bad failed"
exit $script:bad
