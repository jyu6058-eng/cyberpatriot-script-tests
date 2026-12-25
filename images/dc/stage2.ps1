$ProgressPreference = 'SilentlyContinue'; Start-Transcript C:\t\stage2.txt -Append
$r = (Get-Volume | Where-Object FileSystemLabel -eq 'RESULT').DriveLetter; $o = "${r}:\"
foreach ($i in 1..60) { try { $d = Get-ADDomain -ErrorAction Stop; if (Test-Path "\\localhost\SYSVOL\corp.internal") { break } } catch { }; Start-Sleep 10 }
"domain: $($d.DNSRoot) after $i tries"
if (-not $d) { Stop-Transcript; Copy-Item C:\t\*.txt $o -Force; Start-Sleep 3; Stop-Computer -Force; exit }; Disable-ScheduledTask stage2 | Out-Null
# everything else as the administrator of the domain
Register-ScheduledTask stage3 -User 'CORP\Administrator' -Password 'Throw!Away2026' -RunLevel Highest -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\t\stage3.ps1 $o") -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2)) | Out-Null
Start-ScheduledTask stage3; Start-Sleep 20; $s = Get-Date
while ((Get-ScheduledTask stage3).State -eq 'Running' -and ((Get-Date) - $s).TotalMinutes -lt 40) { Start-Sleep 10 }
Stop-Transcript; Copy-Item C:\t\*.txt $o -Force
Register-ScheduledTask stage4 -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\t\stage4.ps1') | Out-Null
Restart-Computer -Force
