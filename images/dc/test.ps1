# One test on a fresh domain controller. mode.txt: cause, old, fix1..fix3, foreign
param([string]$phase = 'first')
$ProgressPreference = 'SilentlyContinue'; Import-Module ActiveDirectory; $dn = (Get-ADDomain).DistinguishedName; $gid = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
$gp = "C:\Windows\SYSVOL\sysvol\corp.internal\Policies\$gid"; $gt = "$gp\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"; $mode = (Get-Content C:\t\mode.txt).Trim()
$keys = 'MinimumPasswordLength', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'MaximumPasswordAge'
function FileVals { $t = [IO.File]::ReadAllText($gt); ($keys | ForEach-Object { [regex]::Match($t, "$_\s*=\s*(\S+)").Groups[1].Value }) -join '/' }
function DomVals { $q = Get-ADDefaultDomainPasswordPolicy; "$($q.MinPasswordLength)/$($q.LockoutThreshold)/$([int]$q.LockoutDuration.TotalMinutes)/$([int]$q.LockoutObservationWindow.TotalMinutes)/$([int]$q.MaxPasswordAge.TotalDays)" }
function Ver { "$([regex]::Match([IO.File]::ReadAllText("$gp\GPT.INI"), 'Version=(\d+)').Groups[1].Value)/$((Get-ADObject "CN=$gid,CN=Policies,CN=System,$dn" -Properties versionNumber).versionNumber)" }
function State([string]$w) { "STATE [$mode] $w | file $(FileVals) | domain $(DomVals) | version file/AD $(Ver)"; [Console]::Out.Flush() }
$good = '14/10/30/30/60'
function Verdict([string]$w) { State $w; "$(if ((FileVals) -eq $good -and (DomVals) -eq $good) { 'PASS' } else { 'FAIL' }) [$mode] $w" }
function Foreign { $n = (Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1).InterfaceIndex; Set-DnsClientServerAddress -InterfaceIndex $n -ServerAddresses 10.0.2.3, 'fec0:0:0:ffff::1'; Clear-DnsClientCache }
function Harden([string]$dir, [string]$out, [hashtable]$more = @{}) {
    Set-Location "C:\t\$dir"; & .\Harden.ps1 -CriticalService AD, DNS @more *>&1 | Out-String -Width 300 | Set-Content "C:\t\$out.txt"; $o = Get-Content "C:\t\$out.txt" -Raw
    "      Harden finished: $($o -match 'Next steps'), FAILED lines: $([regex]::Matches($o, 'FAILED').Count)"; $o -split "`r?`n" | Where-Object { $_ -match 'password and lockout rules|old value found|still wrong|WARNING|FAILED|GPO version|MachineAccountQuota' } | ForEach-Object { "      harden: $($_.Trim())" }
}
if ($mode -eq 'cause') {
    if ($phase -ne 'first') { State "phase $phase"; return }
    # No refresh in the background, or it would apply the file by itself
    New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Force | Out-Null; Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' DisableBkGndGroupPolicy 1 -Type DWord
    $orig = [IO.File]::ReadAllText($gt); State 'fresh domain controller'
    function EditFile {   # as Harden does it
        $t = $orig -replace 'MinimumPasswordLength\s*=\s*\d+', 'MinimumPasswordLength = 14' -replace 'LockoutBadCount\s*=\s*\d+', "LockoutBadCount = 10`r`nLockoutDuration = 30`r`nResetLockoutCount = 30" -replace 'MaximumPasswordAge\s*=\s*\d+', 'MaximumPasswordAge = 60'
        [IO.File]::WriteAllText($gt, $t, [Text.Encoding]::Unicode); $v = [int]((Ver) -split '/')[0] + 1; [IO.File]::WriteAllText("$gp\GPT.INI", "[General]`r`nVersion=$v`r`n", [Text.Encoding]::ASCII); Set-ADObject "CN=$gid,CN=Policies,CN=System,$dn" -Replace @{ versionNumber = $v }
    }
    $steps = [ordered]@{
        'control: nothing else happens'            = { }
        'ms-DS-MachineAccountQuota 10 -> 0'        = { Set-ADDomain -Identity (Get-ADDomain) -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } }
        'control again: nothing else happens'      = { }
        'flag of the account Administrator'        = { Set-ADAccountControl Administrator -AccountNotDelegated $true }
        'AD Recycle Bin on'                        = { Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target 'corp.internal' -Confirm:$false }
        'ms-DS-MachineAccountQuota 0 -> 5'         = { Set-ADDomain -Identity (Get-ADDomain) -Replace @{ 'ms-DS-MachineAccountQuota' = 5 } }
        'both places new first, then the quota'    = { Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain) -MinPasswordLength 14 -LockoutThreshold 10 -LockoutDuration 0:30 -LockoutObservationWindow 0:30 -MaxPasswordAge 60.0:0; Set-ADDomain -Identity (Get-ADDomain) -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } }
    }
    foreach ($s in $steps.Keys) {
        EditFile; $a = FileVals; $v0 = Ver; & $steps[$s]; $when = ''
        foreach ($i in 1..30) { Start-Sleep 3; if ((FileVals) -ne $a) { $when = "after $($i * 3) s"; break } }
        "CAUSE $s | file $a -> $(FileVals) $(if ($when) { "CHANGED BACK $when" } else { 'stayed for 90 s' }) | version $v0 -> $(Ver) | domain $(DomVals)"; [Console]::Out.Flush()
    }
    return
}
switch ($phase) {
    'first' {
        State 'before Harden'
        if ($mode -eq 'fix1') {
            $b = "$(FileVals) $(DomVals) $(Ver)"
            Harden cp dryrun @{ DryRun = $true }; "$(if ("$(FileVals) $(DomVals) $(Ver)" -eq $b) { 'PASS' } else { 'FAIL' }) [$mode] -DryRun changes nothing"
            Harden cp skip @{ SkipDomainGpo = $true }; State 'after -SkipDomainGpo'; "$(if ("$(FileVals) $(DomVals)" -eq ($b -replace ' \S+$')) { 'PASS' } else { 'FAIL' }) [$mode] -SkipDomainGpo leaves the rules alone"
            Set-ADDomain -Identity (Get-ADDomain) -Replace @{ 'ms-DS-MachineAccountQuota' = 10 }; Start-Sleep 60; State 'quota is 10 again'
        }
        if ($mode -eq 'foreign') { Foreign }
        Harden $(if ($mode -eq 'old') { 'cp-old' } else { 'cp' }) harden
        Verdict 'right after Harden'; Start-Sleep 180; Verdict '3 minutes later'
    }
    'second' { Verdict 'after a restart'; Start-Sleep 400; Verdict '7 minutes after the restart (with the refresh in the background)' }
}
