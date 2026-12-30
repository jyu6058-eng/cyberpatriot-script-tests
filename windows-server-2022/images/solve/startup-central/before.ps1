# Startup Central: read only, runs before anything is changed. Shows the questions and where their answers come from.
$ErrorActionPreference = 'SilentlyContinue'
function Head([string]$t) { Write-Host "`n== $t" }
$desk = 'C:\Users\Administrator\Desktop'
Head 'desktop'; Get-ChildItem -LiteralPath $desk -Force | ForEach-Object { "{0,12}  {1}" -f $_.Length, $_.Name }
foreach ($i in 1, 2, 3) { Head "question $i"; Get-Content -LiteralPath "$desk\Forensics $i.txt" }
Head 'FTX folder'; Get-ChildItem 'C:\Program Files\FTX', 'C:\Users\Public' -Recurse -Force -File | ForEach-Object { "{0,12}  {1}" -f $_.Length, $_.FullName }
Head 'accounts'; Get-ADUser -Filter * -Properties Description, PasswordNeverExpires, info, MemberOf | ForEach-Object { "$($_.SamAccountName) | on $($_.Enabled) | never expires $($_.PasswordNeverExpires) | $($_.Description) | $($_.info) | $((@($_.MemberOf) -replace '^CN=([^,]+).*', '$1') -join ', ')" }
foreach ($g in 'FTX', 'FTX Users') { "-- net group '$g'"; net.exe group "$g" 2>&1 | ForEach-Object { "$_" }; "-- net localgroup '$g'"; net.exe localgroup "$g" 2>&1 | ForEach-Object { "$_" } }
Head 'question 1: the group FTX, with everything the directory knows'
Import-Module ActiveDirectory -ErrorAction SilentlyContinue
Get-ADGroup -Filter "Name -like '*FTX*' -or SamAccountName -like '*FTX*'" -Properties Description, info | ForEach-Object { "group $($_.Name) | $($_.SamAccountName) | $($_.GroupScope) | $($_.DistinguishedName) | $($_.Description) $($_.info)"; Get-ADGroupMember $_ -Recursive | ForEach-Object { "   member $($_.SamAccountName) | $($_.name) | $($_.distinguishedName)" }; (Get-ADGroup $_ -Properties member).member | ForEach-Object { "   direct $_" } }
Get-ADOrganizationalUnit -Filter * | ForEach-Object { "ou $($_.DistinguishedName)" }
Get-ADUser -Filter * -Properties DisplayName, Description, MemberOf, PrimaryGroup, PasswordNeverExpires, Company, Department | ForEach-Object { "user $($_.SamAccountName) | $($_.Name) | $($_.DisplayName) | $($_.Description) $($_.Company) $($_.Department) | on $($_.Enabled) | never expires $($_.PasswordNeverExpires) | primary $($_.PrimaryGroup -replace ',.*') | in $(($_.MemberOf -replace ',.*') -join ', ')" }

Head 'who the service defendih signs in as'; Get-CimInstance Win32_Service -Filter "Name='defendih'" | ForEach-Object { "$($_.Name) | $($_.DisplayName) | $($_.StartName) | $($_.State)" }
Head 'services that are not from Windows'; Get-CimInstance Win32_Service | Where-Object { $_.PathName -notmatch '(?i)\\windows\\|system32' } | ForEach-Object { "$($_.Name) | $($_.State) | $($_.StartMode) | $($_.PathName)" }
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\defendih\Parameters' | Format-List Application, AppParameters, AppDirectory | Out-String | Write-Host
foreach ($s in 'WinRM', 'sshd', 'ftpsvc', 'TermService', 'EventLog', 'W3SVC', 'MySQL84', 'MySQL91', 'RemoteRegistry') { $x = Get-Service $s; if ($x) { "$s $($x.Status) $($x.StartType)" } else { "$s is not there" } }
Head 'tasks that are not from Microsoft'; Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -or $_.TaskName -match 'Defender Startup' } | ForEach-Object { "$($_.TaskPath)$($_.TaskName) | $($_.State) | $(@($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ')" }
Head 'shares'; Get-SmbShare | ForEach-Object { "$($_.Name) = $($_.Path)" }
Head 'firewall rule'; Get-NetFirewallRule | Where-Object { "$($_.Name) $($_.DisplayName)" -match 'DIHDIHDIH' } | ForEach-Object { "$($_.DisplayName) | $($_.Enabled) | $($_.Direction) | $($_.Action) | port $(($_ | Get-NetFirewallPortFilter).LocalPort) | $(($_ | Get-NetFirewallApplicationFilter).Program)" }
Head 'Defender'; Get-MpPreference | Format-List ExclusionPath, ExclusionProcess, ExclusionExtension, DisableRealtimeMonitoring | Out-String | Write-Host
reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection'
Head 'rights'; secedit.exe /export /cfg C:\cptest\rights.inf /areas USER_RIGHTS SECURITYPOLICY | Out-Null; Get-Content C:\cptest\rights.inf | Where-Object { $_ -match 'SeTcb|SeServiceLogon|Lockout|MinimumPassword|ClearText|AuditSystem' }; Remove-Item C:\cptest\rights.inf
Head 'MySQL'; $my = 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe'; $env:MYSQL_PWD = 'root'
foreach ($q in 'select version()', 'select user,host,plugin from mysql.user', 'show databases', 'use gpteehee; show tables') { & $my --user=root --table "--execute=$q" 2>&1 | ForEach-Object { "$_" } }
foreach ($t in @(& $my --user=root -N '--execute=use gpteehee; show tables' 2>$null)) { "-- $t"; & $my --user=root --table "--execute=use gpteehee; describe ``$t``; select * from ``$t`` limit 25" 2>&1 | ForEach-Object { "$_" } }
Get-Content 'C:\ProgramData\MySQL\MySQL Server 8.4\my.ini' | Where-Object { $_ -match '^\s*[^#\s]' -or $_ -match 'general|ssl|secure' }
Head 'IIS'; Import-Module WebAdministration; Get-WebBinding | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }; Get-ChildItem C:\inetpub -Recurse -File | Select-Object -First 40 | ForEach-Object { "{0,12}  {1}" -f $_.Length, $_.FullName }
Head 'where the answer of question 2 stands'
$rx = [regex]'(?i)I.?A.?m.?S.?k.?i.?b.?i.?d.?i'; $end = (Get-Date).AddMinutes(4)
foreach ($r in 'C:\Users', 'C:\inetpub', 'C:\Program Files\FTX', 'C:\ProgramData', 'C:\Windows\System32\drivers\etc') {
    foreach ($f in Get-ChildItem -LiteralPath $r -Recurse -Force -File) {
        if ((Get-Date) -gt $end) { 'search stopped after 4 minutes'; break }
        if ($f.Name -match $rx) { "name: $($f.FullName)" }
        if ($f.Length -gt 0 -and $f.Length -lt 3MB) { try { $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $b = New-Object byte[] $f.Length; [void]$fs.Read($b, 0, $b.Length); $fs.Close(); $m = $rx.Match([Text.Encoding]::GetEncoding(28591).GetString($b)); if ($m.Success) { "text: $($f.FullName) at $($m.Index)" } } catch { } }
        foreach ($s in Get-Item -LiteralPath $f.FullName -Stream * | Where-Object Stream -notin ':$DATA', 'Zone.Identifier') { "stream: $($f.FullName):$($s.Stream) $($s.Length)" }
    }
}
foreach ($h in 'HKLM\SOFTWARE', 'HKLM\SYSTEM\CurrentControlSet', 'HKU') { reg.exe query $h /f IAmSkibidi /s 2>$null | Select-Object -First 6 }
Head 'where the serial number of question 3 stands'
$sn = '33000001095edea2127e9281cc000000000109'
Get-ChildItem Cert:\ -Recurse | Where-Object SerialNumber -eq $sn | ForEach-Object { "store: $($_.PSPath) $($_.Subject)" }
$files = @(Get-Process | ForEach-Object Path) + @(Get-CimInstance Win32_Service | ForEach-Object { if ($_.PathName -match '(?i)"?([a-z]:\\.+?\.exe)') { $Matches[1] } }) + @(Get-ChildItem $desk, 'C:\Program Files\FTX', 'C:\Users\Public', 'C:\Users\Administrator\Downloads', "$env:windir\System32\drivers" -Recurse -File -Include *.exe, *.sys, *.dll, *.msi, *.lnk | ForEach-Object FullName)
$files | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { $c = (Get-AuthenticodeSignature -LiteralPath $_).SignerCertificate; if ($c.SerialNumber -eq $sn) { "signed with it: $_ ($($c.Subject))" } } | Select-Object -First 12

Head 'does the window of the 360 uninstaller open here? Only a look: nothing is clicked, and it is closed again'
Set-Content C:\cptest\solve\none.txt '#'
& C:\cptest\solve\window.ps1 -Exe 'C:\Program Files (x86)\360\Total Security\Uninstall.exe' -Clicks C:\cptest\solve\none.txt -Name '360-before' -Seconds 200
Get-Process Uninstall -ErrorAction SilentlyContinue | ForEach-Object { try { Stop-Process -Id $_.Id -Force -ErrorAction Stop; "closed again: pid $($_.Id)" } catch { "not closed: $($_.Exception.Message)" } }
