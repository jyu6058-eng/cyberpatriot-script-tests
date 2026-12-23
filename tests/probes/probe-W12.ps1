# W12: WinRM Basic auth set without policy (winrm set / WSMan:) is invisible to Audit.ps1, which reads only the policy key. Restores the old value.
$p='WSMan:\localhost\Service\Auth\Basic'; $q='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
if ((Get-Service WinRM).Status -ne 'Running') { 'W12: WinRM not running, cannot test'; return }
$pol=(Get-ItemProperty $q -ErrorAction SilentlyContinue).AllowBasic; $old=(Get-Item $p).Value
try { Set-Item $p $true -Force -ErrorAction Stop } catch { "W12: cannot set (policy AllowBasic=[$pol]): $($_.Exception.Message)"; return }
$now=(Get-Item $p).Value; Set-Item $p $old -Force
"W12: WSMan Basic was $old, set to $now, policy AllowBasic=[$pol] -> $(if ("$now" -eq 'true' -and $pol -ne 1) {'CONFIRMED: Audit would stay silent'} else {'not reproduced'})"
