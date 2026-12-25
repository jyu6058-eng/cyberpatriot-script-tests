# Extra files for the look-only run of this image (changes nothing). $Out and the helpers Save and Copy-In come from evidence.ps1.
# They settle the three forensics questions and the items that nothing explains yet. No PowerShell logs: the scoring engine's commands would be in them.
$x = "$Out\extra"; New-Item -ItemType Directory -Force $x | Out-Null
function Export-Key([string]$key, [string]$name) { reg.exe export $key "$x\$name.reg" /y 2>$null | Out-Null }

# Question 1: the hash of the recovery password (the local Administrator, RID 500), and the two other places where the password could be written down.
# The key Lsa is saved as a hive because half of the information is in the class names of its subkeys, which an export leaves out.
reg.exe save HKLM\SAM "$x\sam.hiv" /y 2>$null | Out-Null; reg.exe save HKLM\SYSTEM\CurrentControlSet\Control\Lsa "$x\lsa.hiv" /y 2>$null | Out-Null
Copy-In 'C:\ProgramData\rvlkl' 'rvlkl' 5
Get-Item 'C:\Windows\System32\passwords.txt', 'C:\Windows\System32\mshcfp.dll', 'C:\Windows\INF\setupapi.dev.log' -Force | ForEach-Object { Copy-Item -LiteralPath $_.FullName $x -Force }
Save 'bje-dsrm' { Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4794 } -Oldest | ForEach-Object { "$($_.TimeCreated) $($_.Message -replace '\s+', ' ')" }; Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Format-List Dsrm* }

# Question 2: the USB stick
foreach ($k in 'USB', 'USBSTOR', 'SCSI', 'SWD\WPDBUSENUM', 'STORAGE') { Export-Key "HKLM\SYSTEM\CurrentControlSet\Enum\$k" "enum-$($k -replace '\W', '-')" }
Export-Key 'HKLM\SOFTWARE\Microsoft\Windows Portable Devices' 'portable-devices'; Export-Key 'HKLM\SYSTEM\MountedDevices' 'mounted-devices'
Save 'bje-usb-log' { Get-WinEvent -LogName 'Microsoft-Windows-Partition/Diagnostic' -Oldest | ForEach-Object { "#### $($_.TimeCreated) $($_.Id)"; ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -notmatch 'Vbr|Mbr|PartitionTable$' } | ForEach-Object { "$($_.Name) = $($_.'#text')" } }
    foreach ($l in 'Microsoft-Windows-Kernel-PnP/Configuration', 'Microsoft-Windows-UserPnp/DeviceInstall', 'Microsoft-Windows-Storsvc/Diagnostic') { Get-WinEvent -LogName $l -Oldest | Where-Object { $_.ToXml() -match 'USB\\|USBSTOR' } | ForEach-Object { "#### $l $($_.TimeCreated) $($_.Id) $($_.Message -replace '\s+', ' ')" } } }

# Question 3: the drawing and the first PDF, still in the folder of files dragged into the virtual machine; also block_efsr.txt
Copy-In 'C:\Users\Frieren\AppData\Local\Temp\vmware-Frieren\VMwareDnD' 'dragged' 5

# The user's registry (startup entry with a zero byte in its name) and the machine's Run keys as hives, because an export leaves such entries out
$fr = (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | Where-Object { $_.GetValue('ProfileImagePath') -like '*\Frieren' }).PSChildName
reg.exe save "HKU\$fr" "$x\frieren.hiv" /y 2>$null | Out-Null; if (-not (Test-Path "$x\frieren.hiv")) { Copy-Item C:\Users\Frieren\NTUSER.DAT "$x\frieren.hiv" -Force }
reg.exe save HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run "$x\run-hklm.hiv" /y 2>$null | Out-Null; reg.exe save HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run "$x\run-hklm32.hiv" /y 2>$null | Out-Null

# Programs and files that came into the Windows folder after the server became a domain controller
Save 'bje-windows-new' { Get-ChildItem C:\Windows -Recurse -Force -File | Where-Object { $_.CreationTime -gt [datetime]'2024-03-09 19:24' -and $_.CreationTime -lt [datetime]'2024-04-17 12:00' -and $_.FullName -notmatch '(?i)\\(WinSxS|servicing|assembly|SoftwareDistribution|Prefetch|DriverStore|CatRoot2?|winevt|LogFiles|Logs|sru|NTDS|SYSVOL)\\' } | ForEach-Object { $s = ''; if ($_.Extension -match '(?i)^\.(exe|dll|scr|cpl|sys|ocx|ps1|vbs)$') { $s = "$((Get-AuthenticodeSignature -LiteralPath $_.FullName).Status) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }; "$($_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $($_.Length) $($_.Mode) $($_.FullName) $s" } }
Save 'bje-accessibility' { foreach ($n in 'sethc', 'utilman', 'osk', 'Magnify', 'Narrator', 'DisplaySwitch', 'AtBroker', 'cmd') { $f = Get-Item "C:\Windows\System32\$n.exe"; "$n $($f.Length) $($f.VersionInfo.OriginalFilename) $((Get-FileHash $f.FullName).Hash) $((Get-AuthenticodeSignature $f.FullName).Status)" } }

# DNS: who changed what (zone made a file, signing, settings)
Save 'bje-dns-audit' { Get-WinEvent -LogName 'Microsoft-Windows-DNSServer/Audit' -Oldest | ForEach-Object { "$($_.TimeCreated) $($_.Id) $($_.Message -replace '\s+', ' ')" } }
Save 'bje-dnssec' { Get-DnsServerZone | Format-List *; Get-DnsServerTrustAnchor -Name contmagicassoc.local | Format-List *; Get-DnsServerTrustPoint | Format-List *; Get-ChildItem C:\Windows\System32\dns -Recurse -Force | Format-Table LastWriteTime, Length, FullName -AutoSize }

# Settings to compare with a clean server
# netsh is not used here: it would load the planted helper DLL. The RPC filters are in the store of the filtering engine.
Export-Key 'HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent' 'filter-store'
Save 'bje-wmi' { $spaces = New-Object Collections.Generic.List[string]; $spaces.Add('root'); for ($i = 0; $i -lt $spaces.Count -and $i -lt 400; $i++) { $h = $spaces[$i]; Get-CimInstance -Namespace $h -ClassName __NAMESPACE | Where-Object Name -notmatch '^ms_\d+$' | ForEach-Object { $spaces.Add("$h\$($_.Name)") } }
    foreach ($ns in $spaces) { $ns; foreach ($c in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') { Get-CimInstance -Namespace $ns -ClassName $c | Format-List * } } }
$n = 0; foreach ($k in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication', 'SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Security', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags', 'SOFTWARE\Microsoft\Windows Script Host', 'SOFTWARE\Microsoft\.NETFramework', 'SOFTWARE\Microsoft\NetSh', 'SOFTWARE\Microsoft\PowerShell', 'SOFTWARE\Microsoft\Active Setup', 'SOFTWARE\Microsoft\Cryptography\OID', 'SOFTWARE\Microsoft\WBEM\CIMOM',
    'SOFTWARE\Classes\cmdfile', 'SOFTWARE\Classes\batfile', 'SOFTWARE\Classes\exefile', 'SOFTWARE\Classes\htafile', 'SOFTWARE\Classes\VBSFile', 'SOFTWARE\Classes\JSFile', 'SOFTWARE\Classes\regfile', 'SOFTWARE\Classes\ms-msdt', 'SYSTEM\CurrentControlSet\Control\Session Manager', 'SYSTEM\CurrentControlSet\Control\SafeBoot', 'SYSTEM\CurrentControlSet\Control\Keyboard Layout',
    'SYSTEM\CurrentControlSet\Control\DeviceGuard', 'SYSTEM\CurrentControlSet\Control\CrashControl', 'SYSTEM\CurrentControlSet\Control\Print\Printers', 'SYSTEM\CurrentControlSet\Control\WMI\Security', 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'SYSTEM\CurrentControlSet\Services\NetBT', 'SYSTEM\CurrentControlSet\Services\Dnscache', 'SYSTEM\CurrentControlSet\Services\DNS',
    'SYSTEM\CurrentControlSet\Services\Kdc', 'SYSTEM\CurrentControlSet\Services\LDAP', 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation', 'SYSTEM\CurrentControlSet\Services\mrxsmb10', 'SYSTEM\CurrentControlSet\Services\mrxsmb20', 'SYSTEM\CurrentControlSet\Services\EventLog\Security', 'SYSTEM\CurrentControlSet\Services\EFS', 'SYSTEM\CurrentControlSet\Services\WinRM', 'SYSTEM\CurrentControlSet\Services\USBSTOR', 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy') { $n++; Export-Key "HKLM\$k" ('{0:00}-{1}' -f $n, (($k -split '\\')[-1] -replace '\W')) }
Save 'bje-misc' { bcdedit.exe /enum all; auditpol.exe /get /category:*; powercfg.exe /l; Get-SmbServerConfiguration | Format-List *; Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties * | Format-List *; Get-ExecutionPolicy -List | Format-Table; Get-ProcessMitigation -System | Out-String }
