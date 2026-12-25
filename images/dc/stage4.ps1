# after the last restart: does the domain controller still work?
$ProgressPreference = 'SilentlyContinue'; $o = "$((Get-Volume | Where-Object FileSystemLabel -eq 'RESULT').DriveLetter):\"; Disable-ScheduledTask stage4 | Out-Null
foreach ($i in 1..40) { try { Get-ADDomain -ErrorAction Stop | Out-Null; if (Test-Path \\localhost\SYSVOL\corp.internal) { break } } catch { }; Start-Sleep 10 }
Start-Sleep 60
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\test.ps1 second | Tee-Object C:\t\result2.txt | Out-Null
"dcdiag [$((dcdiag.exe /q | Out-String).Trim() -replace '\s+', ' ')]", "services: $((Get-Service NTDS, ADWS, DNS, Kdc, Netlogon, DFSR | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ' ')" | Add-Content C:\t\result2.txt
Copy-Item C:\t\*.txt $o -Force; Start-Sleep 3; Stop-Computer -Force
