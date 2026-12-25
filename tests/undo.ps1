# Undoes both Harden.ps1 runs (newest first) with the undo-registry.ps1 that Harden wrote, then checks that
# every registry value is what it was before. Runs last, because it makes the VM weak again. Exits 1 on any FAIL.
$ErrorActionPreference = 'Continue'
$bad = 0
function Rec([string]$check, $ok, [string]$detail = '') { if (-not $ok) { $script:bad++ }; Write-Host "$(if ($ok) { 'PASS' } else { 'FAIL' }) $check  $detail" }
$dirs = @(Get-ChildItem ([Environment]::GetFolderPath('Desktop')) -Directory -Filter 'CP-Backup-*' | Sort-Object Name)
Rec 'Two backups exist' ($dirs.Count -eq 2) "$($dirs.Name -join ', ')"
foreach ($d in $dirs[-1..0]) { & "$($d.FullName)\undo-registry.ps1" 6>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'FAILED' -and $_ -notmatch '\\Edge\\' } | ForEach-Object { Rec 'Undo step' $false $_ } }
$wrong = @(); $n = 0
foreach ($e in Import-Clixml "$($dirs[0].FullName)\registry-before.xml") {
    $n++
    $k = Get-Item -LiteralPath $e.Path -ErrorAction SilentlyContinue
    $there = $k -and $k.GetValueNames() -contains $e.Name
    if ($e.Name -eq 'DefaultPassword' -and $e.Kind) {
        Rec 'Winlogon backup is a protected string' ($e.Value -is [Security.SecureString])
        if ($e.Value -is [Security.SecureString]) { $e.Value = [Net.NetworkCredential]::new('', $e.Value).Password }
    }
    if (-not $e.Kind) { if ($there) { $wrong += "$($e.Name) still there" }; continue }
    if (-not $there -or [string]$k.GetValueKind($e.Name) -ne $e.Kind -or (@($k.GetValue($e.Name, $null, 'DoNotExpandEnvironmentNames')) -join '|') -ne (@($e.Value) -join '|')) { $wrong += "$($e.Name) differs" }
}
Rec 'Every registry value is back' ($n -gt 50 -and $wrong.Count -eq 0) "$n values; $($wrong -join ', ')"
# the same for values this test planted itself, so the check does not only trust Harden's own list
function V([string]$p, [string]$name) { $k = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue; if ($k) { $k.GetValue($name, $null) } }
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Rec 'Planted LmCompatibilityLevel = 2 is back' ((V $lsa 'LmCompatibilityLevel') -eq 2)
Rec 'Planted plain-text password is back' ((V $wl 'DefaultPassword') -eq 'Plain!Text1')
Rec 'Planted anonymous share list is back' ((@(V 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares') -join ',') -eq 'Data')
Rec 'Added value RunAsPPL is gone' ($null -eq (V $lsa 'RunAsPPL')) "is $(V $lsa 'RunAsPPL')"
secedit /configure /db "$env:TEMP\undo.sdb" /cfg "$($dirs[0].FullName)\secpol-before.inf" /quiet | Out-Null
secedit /export /cfg "$env:TEMP\undone.inf" /quiet | Out-Null
$sec = Get-Content "$env:TEMP\undone.inf"
Rec 'Password length is 0 again' ([bool]($sec -match '^MinimumPasswordLength\s*=\s*0\s*$'))
Rec 'Guests lost the added deny rights' (-not ($sec -match '^SeDeny\w+\s*=.*S-1-5-32-546')) "$($sec -match '^SeDeny')"
Write-Host "$bad failed"
if ($bad) { exit 1 } else { exit 0 }
