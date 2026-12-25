# Throwaway test machine: becomes a domain controller of its own small domain
$ProgressPreference = 'SilentlyContinue'; New-Item C:\t -ItemType Directory -Force | Out-Null; Start-Transcript C:\t\stage1.txt
Copy-Item "$PSScriptRoot\*" C:\t -Recurse -Force
Set-NetFirewallProfile -All -Enabled True
Install-WindowsFeature AD-Domain-Services, DNS, DHCP, GPMC, Web-Server, Web-Scripting-Tools, Web-Ftp-Server -IncludeManagementTools | Format-List Success, RestartNeeded
Register-ScheduledTask stage2 -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\t\stage2.ps1') | Out-Null
$pw = ConvertTo-SecureString 'Throw!Away2026' -AsPlainText -Force
Install-ADDSForest -DomainName corp.internal -DomainNetbiosName CORP -InstallDns -SafeModeAdministratorPassword $pw -Force -NoRebootOnCompletion | Format-List
Stop-Transcript; Restart-Computer -Force
