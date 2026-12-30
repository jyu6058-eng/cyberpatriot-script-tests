# Test of Harden.ps1 on a real domain controller. run.sh makes one from Microsoft's evaluation disk; guest.ps1 starts this.
# It plants two domain users with every bad flag, breaks Active Directory Web Services, runs Harden and looks at what is really set.
$base = 'C:\cptest'; $out = "$base\out"; $exe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$script:bad = 0
function Check([bool]$ok, [string]$what) { if ($ok) { Write-Host "PASS: $what" } else { $script:bad++; Write-Host "FAILED: $what" } }
function Invoke-Harden([string]$tag, [string]$options, [string]$script = 'Harden.ps1') {
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("& ([scriptblock]::Create([IO.File]::ReadAllText('$base\$script'))) $options"))
    $t = Get-Date
    & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc 2>"$out\dc-$tag.err.txt" | Out-File "$out\dc-$tag.txt" -Encoding UTF8
    Write-Host "info: $script $options took $([int]((Get-Date) - $t).TotalSeconds) s"
    Get-Content "$out\dc-$tag.txt" -Raw
}
$props = 'PasswordNeverExpires', 'PasswordNotRequired', 'DoesNotRequirePreAuth', 'AllowReversiblePasswordEncryption', 'TrustedForDelegation', 'UseDESKeyOnly', 'AccountNotDelegated', 'ServicePrincipalName', 'userAccountControl', 'Enabled'
function Wait-AD { foreach ($i in 1..40) { try { $null = Get-ADDomain -ErrorAction Stop; return $true } catch { Start-Sleep 5 } }; $false }

Import-Module ActiveDirectory
Check (Wait-AD) 'Active Directory answers before the test'
Write-Host "info: $((Get-CimInstance Win32_OperatingSystem).Caption), domain $((Get-ADDomain).DNSRoot)"

# --- plant
$pw = ConvertTo-SecureString ('Cp9!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
foreach ($n in 'cptest-admin', 'cptest-user', 'cptest-old', 'cptest-new') {
    New-ADUser -Name $n -SamAccountName $n -AccountPassword $pw -Enabled $true -ErrorAction Stop
    Set-ADUser $n -PasswordNeverExpires $true
}
foreach ($n in 'cptest-admin', 'cptest-user') {
    Set-ADUser $n -PasswordNotRequired $true -AllowReversiblePasswordEncryption $true
    Set-ADAccountControl $n -DoesNotRequirePreAuth $true -TrustedForDelegation $true -UseDESKeyOnly $true
}
Add-ADGroupMember 'Domain Admins' cptest-admin

# --- the reason: the same two changes, once with the user object read before and once with its SID
$u = Get-ADUser cptest-old -Properties $props
Set-ADUser $u -PasswordNeverExpires $false; Set-ADAccountControl $u -AccountNotDelegated $true
Write-Host "info: with the object read before, 'never expires' is on again: $((Get-ADUser cptest-old -Properties $props).PasswordNeverExpires)"
$u = Get-ADUser cptest-new -Properties $props
Set-ADUser $u.SID.Value -PasswordNeverExpires $false; Set-ADAccountControl $u.SID.Value -AccountNotDelegated $true
$n = Get-ADUser cptest-new -Properties $props
Check (-not $n.PasswordNeverExpires -and $n.AccountNotDelegated) 'with the SID both changes stay'

# --- 1. ADWS switched off, as a planted fault: Harden has to start it and do everything in one run
$before = @(Get-ADUser -Filter * -Properties $props | Where-Object { $_.Enabled -and $_.PasswordNeverExpires -and -not $_.ServicePrincipalName -and $_.SID.Value -notmatch '-50[12]$' } | ForEach-Object { $_.SamAccountName })
Write-Host "info: password never expires: $($before -join ', ')"
Stop-Service ADWS -Force; Set-Service ADWS -StartupType Disabled
$t = Invoke-Harden 'dry' '-DryRun -SkipFeatures'
Check ($t -match 'would start it \(it does not answer now: Disabled/Stopped\)') 'dry run says that ADWS does not answer'
Check ((Get-Service ADWS).Status -eq 'Stopped' -and (Get-Service ADWS).StartType -eq 'Disabled') 'dry run leaves ADWS alone'
$t = Invoke-Harden 'run1' '-SkipFeatures'
Check ($t -match 'started \(was Disabled/Stopped\)') 'Harden starts ADWS'
Check ((Get-Service ADWS).Status -eq 'Running' -and (Get-Service ADWS).StartType -eq 'Automatic') 'ADWS runs and starts by itself'
Check ($t -notmatch 'FAILED to edit the Default Domain Policy|FAILED to check domain GPOs|Unable to find a default server|name ''AD'' does not exist|NOT DONE') 'no domain step failed'
$t -split "`r?`n" | Where-Object { $_ -match 'FAILED|WARNING' } | ForEach-Object { Write-Host "info: Harden said $($_.Trim())" }
Check (Wait-AD) 'Active Directory answers after Harden'
foreach ($n in 'cptest-admin', 'cptest-user') {
    $u = Get-ADUser $n -Properties $props
    $left = @('PasswordNeverExpires', 'PasswordNotRequired', 'DoesNotRequirePreAuth', 'AllowReversiblePasswordEncryption', 'TrustedForDelegation', 'UseDESKeyOnly' | Where-Object { $u.$_ })
    Check (-not $left.Count) "$n has no bad flag after one run ($($left -join ', '); userAccountControl $($u.userAccountControl))"
}
Check (Get-ADUser cptest-admin -Properties $props).AccountNotDelegated 'the admin cannot be delegated'
$still = @($before | Where-Object { $_ -notmatch '^cptest' } | Where-Object { (Get-ADUser $_ -Properties $props).PasswordNeverExpires })
Check (-not $still.Count) "all other users lose 'never expires' in the same run ($($still -join ', '))"
$pol = Get-ADDefaultDomainPasswordPolicy
Check ($pol.MinPasswordLength -ge 8 -and $pol.LockoutThreshold -gt 0) "domain policy: length $($pol.MinPasswordLength), lockout $($pol.LockoutThreshold)"

# --- 2. again: nothing left to do for the users
$t = Invoke-Harden 'run2' '-SkipFeatures'
$again = @($t -split "`r?`n" | Where-Object { $_ -match '^\s+AD (admin )?\S+: ' })
Check (-not $again.Count) "the second run has nothing to change on users ($($again -join ' / '))"
Check ($t -notmatch 'Active Directory Web Services \(ADWS\)') 'and says nothing about ADWS while it runs'

# --- 3. ADWS cannot start at all: Harden must say so, twice, and still finish
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\ADWS'; $path = (Get-Item $key).GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
Stop-Service ADWS -Force; Set-ItemProperty $key ImagePath 'C:\cptest\nothing-here.exe' -Type ExpandString
$t = Invoke-Harden 'broken' '-SkipFeatures'
Check ($t -match 'It does not start\. The domain steps below will fail\. RESTART' -and $t -match 'NOT DONE: password policy') 'ADWS broken: Harden says it at the start and at the end'
Check ($t -match 'Reboot when convenient') 'ADWS broken: Harden still finishes'
Set-ItemProperty $key ImagePath $path -Type ExpandString; Start-Service ADWS
Check (Wait-AD) 'Active Directory answers again'

# --- 4. the general scripts\Harden.ps1 on the same domain controller
$own = 'PasswordNeverExpires', 'PasswordNotRequired', 'DoesNotRequirePreAuth', 'AllowReversiblePasswordEncryption'
foreach ($n in 'cptest-admin', 'cptest-user') { Set-ADUser $n -PasswordNeverExpires $true -PasswordNotRequired $true -AllowReversiblePasswordEncryption $true; Set-ADAccountControl $n -DoesNotRequirePreAuth $true }
$t = Invoke-Harden 'general' '-SkipFeatures' 'Harden-general.ps1'
$t -split "`r?`n" | Where-Object { $_ -match 'FAILED' } | ForEach-Object { Write-Host "info: the general Harden said $($_.Trim())" }
foreach ($n in 'cptest-admin', 'cptest-user') { $u = Get-ADUser $n -Properties $props; $left = @($own | Where-Object { $u.$_ }); Check (-not $left.Count) "general Harden: $n has no bad flag after one run ($($left -join ', '))" }

'cptest-admin', 'cptest-user', 'cptest-old', 'cptest-new' | ForEach-Object { Remove-ADUser $_ -Confirm:$false }
Write-Host "done: domain controller test, $script:bad failed"
exit $script:bad
