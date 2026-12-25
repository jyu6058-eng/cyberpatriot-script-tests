param([string]$o)
$ProgressPreference = 'SilentlyContinue'; Start-Transcript C:\t\stage3.txt
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\test.ps1 | Tee-Object C:\t\result1.txt
Stop-Transcript
