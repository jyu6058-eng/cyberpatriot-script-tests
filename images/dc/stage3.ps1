param([string]$o)
$ProgressPreference = 'SilentlyContinue'; Start-Transcript C:\t\stage3.txt
Import-Module ActiveDirectory, GroupPolicy
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools | Out-Null
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -Force -ErrorAction Continue | Out-String
Start-Service DHCPServer; Add-DhcpServerInDC -ErrorAction Continue; Add-DhcpServerv4Scope -Name t -StartRange 10.9.9.10 -EndRange 10.9.9.20 -SubnetMask 255.255.255.0
$pw = ConvertTo-SecureString 'Plant!Pass2026x' -AsPlainText -Force
foreach ($n in 'agenttest', 'planted', 'helper') { New-ADUser $n -AccountPassword $pw -Enabled $true }
New-Item C:\testshare -ItemType Directory -Force | Out-Null; New-SmbShare testshare -Path C:\testshare -FullAccess Everyone | Out-Null
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\gpo.ps1 | Tee-Object C:\t\gpo1.txt
Stop-Transcript
