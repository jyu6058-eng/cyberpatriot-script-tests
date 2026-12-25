# Does a domain controller still apply domain policies after Harden.ps1? Changes the password length in the Default Domain Policy at every step
param([string]$phase = 'first')
$ProgressPreference = 'SilentlyContinue'; Import-Module ActiveDirectory; $dn = (Get-ADDomain).DistinguishedName; $g = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
$p = "C:\Windows\SYSVOL\sysvol\corp.internal\Policies\$g"; $inf = "$p\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' ExtensionDebugLevel 2 -Type DWord
function Bump([int]$n) {
    $t = [IO.File]::ReadAllText($inf) -replace 'MinimumPasswordLength\s*=\s*\d+', "MinimumPasswordLength = $n"; [IO.File]::WriteAllText($inf, $t, [Text.Encoding]::Unicode)
    $v = [int]([regex]::Match([IO.File]::ReadAllText("$p\GPT.INI"), 'Version=(\d+)').Groups[1].Value) + 1; [IO.File]::WriteAllText("$p\GPT.INI", "[General]`r`nVersion=$v`r`n", [Text.Encoding]::ASCII)
    Set-ADObject "CN=$g,CN=Policies,CN=System,$dn" -Replace @{versionNumber = $v }
}
function Try-Policy([string]$w, [int]$n) {
    Bump $n; $from = Get-Date; $o = (gpupdate.exe /force /target:computer | Out-String).Trim() -replace '\s+', ' '; Start-Sleep 8
    $l = (Get-ADDefaultDomainPasswordPolicy).MinPasswordLength; $eff = [regex]::Match((net.exe accounts | Out-String), 'length:\s+(\d+)').Groups[1].Value
    "GPO $(if ($l -eq $n) { 'APPLIED ' } else { 'NOT APPLIED' }) $w : wanted $n, domain says $l, net accounts $eff | gpupdate: $o"
    if ($l -ne $n) {
        Get-WinEvent -FilterHashtable @{LogName = 'System'; ProviderName = 'Microsoft-Windows-GroupPolicy'; StartTime = $from } -MaxEvents 6 -ErrorAction SilentlyContinue | ForEach-Object { "      system $($_.Id): $(($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(330, ($_.Message -replace '\s+', ' ').Length)))" }
        Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'SceCli'; StartTime = $from } -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { "      scecli $($_.Id): $($_.Message -replace '\s+', ' ')" }
        Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-GroupPolicy/Operational'; StartTime = $from } -ErrorAction SilentlyContinue | Where-Object { $_.Level -le 3 -or $_.Id -in 4016, 5016, 5312, 5313, 7016 } | Select-Object -First 9 | ForEach-Object { "      operational $($_.Id): $(($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(260, ($_.Message -replace '\s+', ' ').Length)))" }
        $wl = "$env:windir\security\logs\winlogon.log"; if (Test-Path $wl) { Get-Content $wl -Tail 14 | Where-Object { $_.Trim() } | ForEach-Object { "      winlogon.log: $($_.Trim())" } }
    }
    [Console]::Out.Flush()
}
$me = Split-Path -Parent $PSCommandPath; Set-Location "$me\cp"; $if = (Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1).InterfaceIndex
function Foreign { Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 10.0.2.3, 'fec0:0:0:ffff::1'; Clear-DnsClientCache }
function Repair { Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 127.0.0.1,::1; Clear-DnsClientCache; ipconfig.exe /registerdns | Out-Null; nltest.exe /dsregdns | Out-Null }
function Len { (Get-ADDefaultDomainPasswordPolicy).MinPasswordLength }
# What is really in the policy file, and which version numbers? Harden's values can only arrive if they are there
function Files([string]$w) {
    $t = [IO.File]::ReadAllText($inf); $q = Get-ADDefaultDomainPasswordPolicy
    $v = foreach ($k in 'MinimumPasswordLength', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'PasswordHistorySize', 'MaximumPasswordAge') { "$k=$([regex]::Match($t, "$k\s*=\s*(\S+)").Groups[1].Value)" }
    "STATE $w | file: $($v -join ' ') | GPT.INI $([regex]::Match([IO.File]::ReadAllText("$p\GPT.INI"), 'Version=(\d+)').Groups[1].Value), AD $((Get-ADObject "CN=$g,CN=Policies,CN=System,$dn" -Properties versionNumber).versionNumber) | domain: length $($q.MinPasswordLength), lockout $($q.LockoutThreshold), history $($q.PasswordHistoryCount)"
}
function Refresh([string]$w) { $u = (gpupdate.exe /force /target:computer | Out-String).Trim() -replace '\s+', ' '; Start-Sleep 8; Files "$w, gpupdate says: $($u.Substring(0, [Math]::Min(150, $u.Length)))"
    $wl = "$env:windir\security\logs\winlogon.log"; if (Test-Path $wl) { Get-Content $wl | Where-Object { $_ -match 'rror|fail|denied|1332|GPO|Configure S|System Access' } | Select-Object -Last 8 | ForEach-Object { "      winlogon.log: $($_.Trim())" } } }
switch ($phase) {
    'first' {
        Files 'before Harden'
        & .\Harden.ps1 -CriticalService AD, DNS *>&1 | Out-String -Width 300 | Set-Content C:\t\harden-gpo.txt
        $o = Get-Content C:\t\harden-gpo.txt -Raw; "      Harden finished: $($o -match 'Next steps'), FAILED lines: $(([regex]::Matches($o, 'FAILED')).Count), warning: $($o -match 'is not being applied')"
        Files 'right after Harden'
        foreach ($k in 1..3) { Refresh "attempt $k after Harden"; Start-Sleep 15 }
        Try-Policy 'my own change after Harden' 15; Files 'after my own change'
        Foreign; Files 'foreign name server set, the restart comes now'
    }
    'second' {
        Files 'after the restart with a foreign name server'; Try-Policy 'foreign name server since the start' 16
        Repair; Try-Policy 'repaired, at once' 17
        if ((Len) -ne 17) { Start-Sleep 60; Try-Policy 'repaired, after 1 minute' 18 }
        if ((Len) -lt 17) { Restart-Service LanmanWorkstation -Force; Start-Service Netlogon; Start-Sleep 5; Try-Policy 'repaired, Workstation service restarted' 19 }
        if ((Len) -lt 17) { Start-Sleep 240; Try-Policy 'repaired, after 5 minutes' 20 }
        Foreign; Repair; Bump 21; Files 'repaired, the second restart comes now'
    }
    'third' { Files 'after the second restart, nothing done'; Refresh 'after the second restart' }
}
