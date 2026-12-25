# after the last restart: does the domain controller still work?
$ProgressPreference = 'SilentlyContinue'; $o = "$((Get-Volume | Where-Object FileSystemLabel -eq 'RESULT').DriveLetter):\"; Disable-ScheduledTask stage4 | Out-Null
foreach ($i in 1..40) { try { Get-ADDomain -ErrorAction Stop | Out-Null; if (Test-Path \\localhost\SYSVOL\corp.internal) { break } } catch { }; Start-Sleep 10 }
Start-Sleep 150
$l = @("RESTART dcdiag [$((dcdiag.exe /q | Out-String).Trim() -replace '\s+', ' ')]", "RESTART nltest $(if (nltest.exe /dsgetdc:corp.internal | Select-String 'successfully') { 'ok' } else { 'FAILED' })")
$l += "RESTART services: $((Get-Service NTDS, ADWS, DNS, Kdc, Netlogon, DFSR | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ' ')"
Add-Type -MemberDefinition '[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LogonUser(string u, string d, string p, int t, int v, out IntPtr h);' -Name W -Namespace L
$h = [IntPtr]::Zero; $l += "RESTART sign-in of bob: $([L.W]::LogonUser('bob', 'CORP', 'Plant!Pass2026x', 3, 0, [ref]$h)), with a wrong password: $([L.W]::LogonUser('bob', 'CORP', 'wrong', 3, 0, [ref]$h))"
$q = Get-ADDefaultDomainPasswordPolicy; $l += "RESTART password rules: length $($q.MinPasswordLength), lockout $($q.LockoutThreshold)"
$l += "RESTART names: inside $([bool](Resolve-DnsName dc1.corp.internal -Server 127.0.0.1 -ErrorAction SilentlyContinue)) outside $([bool](Resolve-DnsName example.com -Server 127.0.0.1 -ErrorAction SilentlyContinue))"
if (-not (Test-Path C:\t\gpo2.txt)) {
    $l | Set-Content C:\t\after1.txt
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\gpo.ps1 second | Tee-Object C:\t\gpo2.txt | Out-Null; Copy-Item C:\t\*.txt $o -Force
    Enable-ScheduledTask stage4 | Out-Null; Start-Sleep 3; Restart-Computer -Force; exit
}
$l | Set-Content C:\t\after2.txt
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\gpo.ps1 third | Tee-Object C:\t\gpo3.txt | Out-Null; Copy-Item C:\t\*.txt $o -Force; Start-Sleep 3; Stop-Computer -Force
