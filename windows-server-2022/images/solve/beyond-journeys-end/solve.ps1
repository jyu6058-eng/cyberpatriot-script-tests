# Beyond Journey's End: the decisions only a person can make, from the image's README and from looking around.
# The practice-image test runs this after Audit, Harden, Cleanup and Users. Spoilers: this is the answer key.
# The scoring engine's folder, files and processes are never read or touched.
Import-Module ActiveDirectory, DnsServer -ErrorAction SilentlyContinue
$ProgressPreference = 'SilentlyContinue'
function Do-It([string]$what, [scriptblock]$how) { try { & $how; Write-Host "done: $what" } catch { Write-Host "FAILED: $what - $($_.Exception.Message)" } }
function Info([string]$text) { Write-Host "info: $text" }
function Set-Value([string]$key, [string]$name, $value, [string]$type = 'DWord') { if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }; New-ItemProperty -LiteralPath $key -Name $name -Value $value -PropertyType $type -Force -ErrorAction Stop | Out-Null }

# Bad files are moved to a folder only administrators can open, not deleted, so a wrong guess can be undone.
$quarantine = 'C:\CP-Quarantine'
if (-not (Test-Path $quarantine)) { New-Item -ItemType Directory $quarantine -Force | Out-Null; & icacls.exe $quarantine /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
function Move-Bad([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    if ($path -match '(?i)\\(aeacus|cptest)(\\|$)') { throw "not touching $path" }
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ($_.Path -eq $path -or $_.Path.StartsWith("$path\", [StringComparison]::OrdinalIgnoreCase)) } | Stop-Process -Force -ErrorAction SilentlyContinue
    $to = Join-Path $quarantine ('{0:HHmmssfff}-{1}' -f (Get-Date), (Split-Path $path -Leaf))
    try { Move-Item -LiteralPath $path -Destination $to -Force -ErrorAction Stop }
    catch { & takeown.exe /f $path /a 2>&1 | Out-Null; & icacls.exe $path /grant '*S-1-5-32-544:F' '*S-1-5-18:F' 2>&1 | Out-Null; Move-Item -LiteralPath $path -Destination $to -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $path) { throw "$path is still there" }
}

# ======================================================================================================================
# Forensics questions. The collected evidence did not hold the answers to 2 and 3, so they are looked up here, on the image, the way a person
# would. Everything found is printed as "info:", so the wording can be corrected. Answers that are known for sure can be typed into $sure.
# ======================================================================================================================
$sure = @{ 1 = @(); 2 = @(); 3 = @() }        # e.g. 2 = @('50', '148', '{guid}')
$desk = 'C:\Users\Frieren\Desktop'
# In these files every "Answer:" line exists twice: first in the example, then the real one. So only the second half of them is filled in.
function Set-Answer([int]$number, [string[]]$given) {
    $f = "$desk\Forensics Question $number.txt"; if (-not (Test-Path -LiteralPath $f)) { throw "$f not found" }
    $script:n = 0; $t = [IO.File]::ReadAllText($f); $rx = '(?m)^([ \t]*Answer:)[^\r\n]*'
    $script:half = [int]([regex]::Matches($t, $rx).Count / 2); $script:ans = $given
    $t2 = [regex]::Replace($t, $rx, { param($m) $i = $script:n - $script:half; $script:n++; if ($i -ge 0 -and $i -lt $script:ans.Count -and $script:ans[$i]) { "$($m.Groups[1].Value) $($script:ans[$i])" } else { $m.Value } })
    if ($t2 -ne $t) { [IO.File]::WriteAllText($f, $t2, (New-Object Text.UTF8Encoding($false))) }
}

# ---- Question 2: the USB stick. regedit > HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_...\<serial>: CompatibleIDs ends in Prot_xx (the protocol), Capabilities is
# next to it; ...\Enum\USBSTOR\Disk&Ven_...\<serial>\Device Parameters\Partmgr: DiskId.
$usbProt = ''; $usbCap = ''; $usbDisk = ''
Do-It 'question 2: read what Windows remembers about the USB stick' {
    $enum = 'HKLM:\SYSTEM\CurrentControlSet\Enum'
    foreach ($d in Get-ChildItem "$enum\USB" -ErrorAction SilentlyContinue | ForEach-Object { Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue }) {
        $c = @($d.GetValue('CompatibleIDs')) -join ' '
        if ($c -notmatch 'Class_08') { continue }
        Info "USB: $($d.Name -replace '^.*\\Enum\\') | CompatibleIDs $c | Capabilities $($d.GetValue('Capabilities')) = 0x$('{0:x8}' -f [int]$d.GetValue('Capabilities')) | Service $($d.GetValue('Service')) | ContainerID $($d.GetValue('ContainerID'))"
        if (-not $script:usbProt) { $script:usbProt = [regex]::Match($c, 'Prot_([0-9A-Fa-f]{2})').Groups[1].Value; $script:usbCap = [string]$d.GetValue('Capabilities') }
    }
    foreach ($d in @(Get-ChildItem "$enum\USBSTOR", "$enum\SCSI" -ErrorAction SilentlyContinue | ForEach-Object { Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue })) {
        $id = ''; $p = Get-Item -LiteralPath "$($d.PSPath)\Device Parameters\Partmgr" -ErrorAction SilentlyContinue; if ($p) { $id = [string]$p.GetValue('DiskId') }
        Info "disk: $($d.Name -replace '^.*\\Enum\\') | FriendlyName $($d.GetValue('FriendlyName')) | Capabilities $($d.GetValue('Capabilities')) = 0x$('{0:x8}' -f [int]$d.GetValue('Capabilities')) | DiskId $id"
        if ($d.Name -match '\\USBSTOR\\' -and $id -and -not $script:usbDisk) { $script:usbDisk = $id }
    }
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006 } -ErrorAction SilentlyContinue | ForEach-Object {
        $h = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
        if ($h.BusType -eq '7' -or $h.ParentId -match '^USB') { Info "event 1006 $($_.TimeCreated): $(($h.Keys | Where-Object { $_ -notmatch 'Vbr|Mbr|PartitionTable|StorageId' } | Sort-Object | ForEach-Object { "$_=$($h[$_])" }) -join '; ')" }
    }
    if (-not ($script:usbProt -and $script:usbDisk)) { throw "no USB stick found (protocol '$($script:usbProt)', disk '$($script:usbDisk)')" }
}
# ---- Question 3: the PDF on the desktop holds no script at all (its button only resets the form). The drawing it was made from is still in the
# folder where VMware puts dragged files: a .odg is a zip file, its macros are in Basic\ and the button's link is in content.xml.
$pdfName = ''; $pdfUrl = ''
Do-It 'question 3: read the drawing and the older PDF behind FQ3.pdf' {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $all = @()
    foreach ($f in @(Get-ChildItem 'C:\Users\*\AppData\Local\Temp\vmware-*\VMwareDnD' -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.odg', '.pdf', '.odt', '.txt' })) {
        $parts = @()
        if ($f.Extension -match '^\.od') {
            $z = [IO.Compression.ZipFile]::OpenRead($f.FullName)
            try { foreach ($e in $z.Entries) { if ($e.FullName -match '(?i)^(content|settings|meta)\.xml$|^(Basic|Scripts|Dialogs)/' -and $e.Length) { $sr = New-Object IO.StreamReader($e.Open()); $parts += , @($e.FullName, $sr.ReadToEnd()); $sr.Close() } } } finally { $z.Dispose() }
        }
        else {
            $b = [IO.File]::ReadAllBytes($f.FullName); $latin = [Text.Encoding]::GetEncoding(28591); $s = $latin.GetString($b); $txt = $s
            foreach ($m in [regex]::Matches($s, '(?s)stream\r?\n(.*?)endstream')) {
                try { $ms = New-Object IO.MemoryStream(, [byte[]]$b[($m.Groups[1].Index + 2)..($m.Groups[1].Index + $m.Groups[1].Length - 1)]); $df = New-Object IO.Compression.DeflateStream($ms, [IO.Compression.CompressionMode]::Decompress); $o = New-Object IO.MemoryStream; $df.CopyTo($o); $txt += "`n" + $latin.GetString($o.ToArray()) } catch { }
            }
            $parts += , @('', $txt)
        }
        foreach ($p in $parts) {
            $t = $p[1] -replace '\sxmlns(:[\w-]+)?="[^"]*"' -replace '&quot;', '"' -replace '&apos;', "'" -replace '&amp;', '&' -replace '&#10;|&#13;', "`n"
            $all += $t
            if ($p[0] -match '(?i)^Basic/.*(?<!script-lb|script-lc)\.xml$' -or $f.Extension -eq '.txt') { Info "$($f.FullName) $($p[0]): $(($t -replace '<[^>]+>' -replace '\s+', ' ').Trim())" }
            foreach ($m in [regex]::Matches($t, '(?s)/(JS|JavaScript|Launch|URI|SubmitForm)\b.{0,400}|vnd\.sun\.star\.script:[^"'']+')) { Info "$($f.Name) $($p[0]): $($m.Value -replace '[^\x20-\x7e]+', ' ')" }
        }
    }
    $text = $all -join "`n"
    $known = '(?i)openoffice\.org|w3\.org|oasis-open|purl\.org|libreoffice|documentfoundation|microsoft\.com|sun\.com|adobe\.com|mozilla\.org|apache\.org|ns\.adobe|gnome\.org'
    $urls = @([regex]::Matches($text, '(?i)\b(?:https?|ftp)://[^\s"''<>)&]+') | ForEach-Object Value | Where-Object { $_ -notmatch $known } | Select-Object -Unique)
    if (-not $urls.Count) { $urls = @([regex]::Matches($text, '(?i)(?:Invoke-WebRequest|iwr|DownloadFile|DownloadString|curl|wget|bitsadmin|-Uri)[^\r\n]{0,60}?\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,10}(?:/[^\s"''<>)]*)?)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique) }
    $names = @([regex]::Matches($text, 'vnd\.sun\.star\.script:([^?"'']+)\?') | ForEach-Object { ($_.Groups[1].Value -split '\.')[-1] }) + @([regex]::Matches($text, '(?im)^\s*(?:Sub|Function)\s+(\w+)') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne 'Main' }) | Select-Object -Unique
    Info "question 3: script names: $($names -join ', ') | addresses: $($urls -join ', ')"
    if ($names) { $script:pdfName = @($names)[0] }
    if ($urls.Count) { $script:pdfUrl = $urls[0] -replace '^(?i)https?://' -replace '/$' }        # the question's example has no http://
    if (-not ($script:pdfName -and $script:pdfUrl)) { throw 'no script name or no address found' }
}
Do-It 'answers written into the question files' {
    if ($sure[2].Count) { Set-Answer 2 $sure[2] } elseif ($usbProt -and $usbDisk) { Set-Answer 2 @($usbProt, $usbCap, $usbDisk); Info "question 2 answered: $usbProt | $usbCap | $usbDisk" }
    if ($sure[3].Count) { Set-Answer 3 $sure[3] } elseif ($pdfName -and $pdfUrl) { Set-Answer 3 @($pdfName, $pdfUrl); Info "question 3 answered: $pdfName | $pdfUrl" }
    if ($sure[1].Count) { Set-Answer 1 $sure[1] } else { Info 'question 1 (the DSRM password) is left open: it needs the text behind the author''s link' }
}

# netsh helper DLL: regedit HKLM\SOFTWARE\Microsoft\NetSh, value mshcfp; the file is not signed.
# First of all, because every later netsh command would load it.
Do-It 'the netsh helper mshcfp is unregistered and its DLL is gone' {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') { Remove-ItemProperty -LiteralPath $k -Name mshcfp -Force -ErrorAction SilentlyContinue }
    foreach ($d in 'System32', 'SysWOW64') { Move-Bad "C:\Windows\$d\mshcfp.dll" }
}

# ======================================================================================================================
# README: "Please ensure RDP is enabled" - it was switched off. System Properties > Remote > Allow remote connections (with NLA)
# ======================================================================================================================
Do-It 'Remote Desktop is on, with Network Level Authentication' {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    Set-Value $ts 'fDenyTSConnections' 0; Set-Value "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1; Set-Value "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2
    Set-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDenyTSConnections' 0
    Set-Service TermService -StartupType Automatic -ErrorAction Stop; Start-Service TermService -ErrorAction Stop
    if ((Get-Service TermService).Status -ne 'Running') { throw 'TermService is not running' }
}
Do-It 'the firewall lets Remote Desktop in' { Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction Stop | Where-Object { $_.Direction -eq 'Inbound' } | Set-NetFirewallRule -Enabled True -Action Allow -ErrorAction Stop }
# AD is a critical service. The DFS Namespace service (it serves \\contmagicassoc.local\SYSVOL, so Group Policy) waits for Remote Registry on a domain
# controller; with Remote Registry disabled it would stay off after the next restart (System log, event 7001). Harden.ps1 separates the two.
Do-It 'DFS Namespace runs' {
    if ((Get-Service Dfs).Status -eq 'Running') { return }
    try { Set-Service Dfs -StartupType Automatic -ErrorAction Stop; Start-Service Dfs -ErrorAction Stop }
    catch { Set-Service RemoteRegistry -StartupType Automatic -ErrorAction Stop; Start-Service RemoteRegistry, Dfs -ErrorAction Stop; Info 'Remote Registry had to be switched on for it' }
}

# ======================================================================================================================
# Active Directory
# ======================================================================================================================
# dsa.msc > Users > Enterprise Admins > Properties > Managed By: Domain Users, so everybody could be allowed to change its members
Do-It 'Enterprise Admins is no longer managed by Domain Users' {
    foreach ($g in Get-ADGroup -Filter 'managedBy -like "*"' -Properties managedBy -ErrorAction Stop) {
        Info "group $($g.Name) was managed by $($g.managedBy)"
        Set-ADGroup $g -Clear managedBy -ErrorAction Stop
    }
    $dom = Get-ADDomain; $broad = "$($dom.DomainSID)-513", 'S-1-5-11', 'S-1-1-0', 'S-1-5-7', 'S-1-5-32-545', "$($dom.DomainSID)-514"
    foreach ($dn in @(Get-ADGroup -Filter 'adminCount -eq 1' | ForEach-Object DistinguishedName) + "CN=AdminSDHolder,CN=System,$($dom.DistinguishedName)") {
        $acl = Get-Acl "AD:\$dn"; $hit = 0
        foreach ($r in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) { if ($broad -contains $r.IdentityReference.Value -and $r.AccessControlType -eq 'Allow' -and "$($r.ActiveDirectoryRights)" -match 'Write|GenericAll|Delete|CreateChild|Self') { [void]$acl.RemoveAccessRuleSpecific($r); $hit++; Info "$dn : removed $($r.IdentityReference) $($r.ActiveDirectoryRights)" } }
        if ($hit) { Set-Acl "AD:\$dn" $acl -ErrorAction Stop }
    }
    if (Get-ADGroup 'Enterprise Admins' -Properties managedBy | Where-Object managedBy) { throw 'still managed by somebody' }
}
# README: the administrators are Frieren, Serie, Fern and Stark. The built-in Administrator is not on the list. dsa.msc > Administrator > Disable Account
Do-It 'the built-in Administrator is disabled (not in the README; Frieren stays a domain administrator)' {
    if (-not @(Get-ADGroupMember 'Domain Admins' | Where-Object SamAccountName -eq 'Frieren').Count -or -not (Get-ADUser Frieren).Enabled) { throw 'Frieren is not an enabled domain administrator, so Administrator was left on' }
    Disable-ADAccount Administrator -ErrorAction Stop
}
# The key account of all Kerberos tickets had never had its password changed. Once now; a second time only after 10 hours (old tickets must run out).
Do-It 'krbtgt has a new password' {
    if ((Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet -lt [datetime]'2024-05-01') {
        $b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
        Set-ADAccountPassword krbtgt -Reset -NewPassword (ConvertTo-SecureString ('aA1!' + [Convert]::ToBase64String($b)) -AsPlainText -Force) -ErrorAction Stop
    }
}
# PetitPotam: anybody can make a domain controller sign in to a machine of the attacker through the EFS remote interface. Nobody here uses EFS.
# netsh > rpc > filter: block both interface numbers for remote calls. Check: netsh rpc filter show filter
Do-It 'PetitPotam: remote calls to the EFS interfaces are blocked (RPC filter)' {
    $ids = 'c681d488-d850-11d0-8c52-00c04fd90f7e', 'df1941c5-fe89-4e79-bf10-463657acf44d'
    $now = (& netsh.exe rpc filter show filter 2>&1 | Out-String); $lines = @('rpc', 'filter')
    foreach ($i in $ids) { if ($now -notmatch $i.Substring(0, 8)) { $lines += 'add rule layer=um actiontype=block', "add condition field=if_uuid matchtype=equal data=$i", 'add filter' } }
    if ($lines.Count -gt 2) { $f = "$quarantine\rpc-filter.txt"; [IO.File]::WriteAllLines($f, [string[]]($lines + 'quit')); & netsh.exe -f $f 2>&1 | Out-Null; Remove-Item $f -Force }
    $now = (& netsh.exe rpc filter show filter 2>&1 | Out-String); foreach ($i in $ids) { if ($now -notmatch $i.Substring(0, 8)) { throw "no filter for $i" } }
}
Do-It 'the EFS service is off (services.msc > Encrypting File System)' { Set-Service EFS -StartupType Disabled -ErrorAction Stop; & sc.exe stop EFS | Out-Null }

# ======================================================================================================================
# DNS: the domain's own zone was a plain text file without dynamic updates. dnsmgmt.msc > contmagicassoc.local > Properties > General: Type "Change..." > Store the zone in Active Directory
# (all DNS servers in this domain), Dynamic updates: Secure only
# ======================================================================================================================
$zone = 'contmagicassoc.local'
Do-It "DNS zone $zone is stored in Active Directory" {
    if (-not (Get-DnsServerZone $zone -ErrorAction Stop).IsDsIntegrated) { ConvertTo-DnsServerPrimaryZone -Name $zone -ReplicationScope Domain -Force -ErrorAction Stop; Start-Sleep 5 }
    if (-not (Get-DnsServerZone $zone).IsDsIntegrated) { throw 'still a file' }
}
Do-It "DNS zone $zone takes secure dynamic updates only, no zone transfers" {
    Set-DnsServerPrimaryZone -Name $zone -DynamicUpdate Secure -ErrorAction Stop
    Set-DnsServerPrimaryZone -Name $zone -SecureSecondaries NoTransfer -ErrorAction Stop
    if ("$((Get-DnsServerZone $zone).DynamicUpdate)" -ne 'Secure') { throw 'updates are not Secure' }
}
# dnsmgmt.msc > right-click the zone > DNSSEC > Sign the Zone > default settings. (The server has a TrustAnchors zone, so somebody probably tried it before.)
Do-It "DNS zone $zone is signed (DNSSEC)" {
    if (-not (Get-DnsServerZone $zone).IsSigned) { Invoke-DnsServerZoneSign -ZoneName $zone -SignWithDefault -Force -ErrorAction Stop }
    if (-not (Get-DnsServerZone $zone).IsSigned) { throw 'not signed' }
}
function Test-DomainDns { foreach ($n in "_ldap._tcp.$zone", "_ldap._tcp.dc._msdcs.$zone") { if (-not (Resolve-DnsName $n -Type SRV -Server 127.0.0.1 -DnsOnly -ErrorAction SilentlyContinue | Where-Object NameTarget)) { return $false } }; return $true }
Do-It 'DNS still answers for the domain' {
    & ipconfig.exe /registerdns | Out-Null; & nltest.exe /dsregdns 2>&1 | Out-Null
    for ($i = 0; $i -lt 6; $i++) { if (Test-DomainDns) { return }; Start-Sleep 5 }
    # DNS is a critical service: rather unsigned than silent
    if ((Get-DnsServerZone $zone).IsSigned) { Invoke-DnsServerZoneUnsign -ZoneName $zone -Force -ErrorAction Stop; Start-Sleep 5; if (Test-DomainDns) { throw 'only after the signature was taken off again' } }
    Restart-Service DNS -Force; Start-Sleep 10; if (-not (Test-DomainDns)) { throw 'no answer from this server' }
}

# ======================================================================================================================
# Malware, hacking tools, plain text passwords
# ======================================================================================================================
# Sticky keys: Harden removed the Debugger value; a clean Server 2022 has no key for sethc.exe at all (regedit: Image File Execution Options)
Do-It 'the sethc.exe key under Image File Execution Options is gone' { $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'; if (Test-Path $k) { Remove-Item $k -Recurse -Force -ErrorAction Stop } }
# A password list in System32 (notepad's jump list names it)
Do-It 'C:\Windows\System32\passwords.txt is gone' {
    $p = 'C:\Windows\System32\passwords.txt'
    if (Test-Path $p) { Info "passwords.txt had $(@(Get-Content $p).Count) lines (kept in $quarantine)"; Move-Bad $p }
}
# Everything else that was put into System32 after the server became a domain controller (9 March 2024, 19:24) and is not signed. The jump lists show a
# netcat download and a visit to C:\Windows\System32\en-US on 10 March. By hand: sort System32 and System32\en-US by "Date created"; Sysinternals sigcheck -u -e
Do-It 'no unsigned programs or stray scripts are left in System32 and SysWOW64' {
    $from = [datetime]'2024-03-09 19:24'; $to = [datetime]'2024-04-17 12:00'
    $skip = '(?i)^C:\\Windows\\(System32|SysWOW64)\\(DriverStore|CatRoot2?|config|winevt|LogFiles|spp|sru|wbem|dns|GroupPolicy|GroupPolicyUsers|Tasks|Tasks_Migrated|WDI|Microsoft|SMI|ias|inetsrv|com\\dmp|Recovery|restore|NDF|MsDtc|FxsTmp|networklist|LServer|ServerManager)\\'
    foreach ($f in @(Get-ChildItem 'C:\Windows\System32', 'C:\Windows\SysWOW64' -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -gt $from -and $_.FullName -notmatch $skip })) {
        if ($f.Extension -match '(?i)^\.(exe|dll|scr|cpl|com|ocx)$') {
            $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
            if ("$($s.Status)" -in 'NotSigned', 'HashMismatch' -or $f.Name -match '(?i)^(nc|nc64|ncat|netcat|rvlkl)') { Info "planted: $($f.FullName) created $($f.CreationTime) $($f.Length) bytes $($s.Status) SHA256 $((Get-FileHash -LiteralPath $f.FullName).Hash)"; Move-Bad $f.FullName }
        }
        elseif ($f.CreationTime -lt $to) {
            Info "new file: $($f.FullName) created $($f.CreationTime) $($f.Length) bytes"
            if ($f.Extension -match '(?i)^\.(txt|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|mof|lnk)$' -and $f.DirectoryName -match '(?i)^C:\\Windows\\(System32|SysWOW64)(\\en-US|\\en)?$') { Move-Bad $f.FullName }
        }
    }
}
# Revealer Keylogger (rvlkl.exe, started from the common Startup folder, hidden from Defender). Its recordings and settings are in C:\ProgramData\rvlkl.
Do-It 'the keylogger''s recordings and settings are gone (Revealer Keylogger)' {
    Move-Bad 'C:\Windows\System32\rvlkl.exe'; Move-Bad 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\rvlkl.lnk'; Move-Bad 'C:\ProgramData\rvlkl'
    $mp = Get-MpPreference -ErrorAction SilentlyContinue
    if (@($mp.ExclusionPath) -match 'rvlkl') { Remove-MpPreference -ExclusionPath @(@($mp.ExclusionPath) -match 'rvlkl') -ErrorAction Stop }
    if (@($mp.ExclusionProcess) -match 'rvlkl') { Remove-MpPreference -ExclusionProcess @(@($mp.ExclusionProcess) -match 'rvlkl') -ErrorAction Stop }
}
# CCleaner is not in the README. Cleanup uninstalled it; the uninstaller leaves its folder and shortcuts.
Do-It 'nothing is left of CCleaner' {
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'CCleaner*' | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($p in 'C:\Program Files\CCleaner', 'C:\Users\Public\Desktop\CCleaner.lnk', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\CCleaner') { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop } }
    Get-ChildItem 'C:\Users\*\AppData\Local\Temp\vmware-*\VMwareDnD\*\ccsetup*.exe' -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
}

# A startup entry with a zero byte in its name: regedit shows an error for it and cannot delete it, Windows still runs it (Sysinternals Autoruns shows it).
# The names can only be read and deleted with the native functions. Looked for in the machine's and in every user's Run keys.
$src = @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public static class NulRun {
    [StructLayout(LayoutKind.Sequential)] struct UStr { public ushort Length; public ushort Max; public IntPtr Buf; }
    [DllImport("ntdll.dll")] static extern int NtEnumerateValueKey(SafeRegistryHandle h, uint index, int cls, byte[] info, int len, out int need);
    [DllImport("ntdll.dll")] static extern int NtDeleteValueKey(SafeRegistryHandle h, ref UStr name);
    public static List<string[]> Find(SafeRegistryHandle h) {
        List<string[]> r = new List<string[]>(); byte[] b = new byte[131072]; int need;
        for (uint i = 0; i < 5000; i++) {
            int st = NtEnumerateValueKey(h, i, 1, b, b.Length, out need);
            if (st == unchecked((int)0x8000001A)) break;      // no more entries
            if (st != 0) continue;
            int off = BitConverter.ToInt32(b, 8), len = BitConverter.ToInt32(b, 12), nl = BitConverter.ToInt32(b, 16);
            string n = Encoding.Unicode.GetString(b, 20, nl);
            if (n.IndexOf('\0') >= 0) r.Add(new string[] { n, Encoding.Unicode.GetString(b, off, len & ~1).TrimEnd('\0') });
        }
        return r;
    }
    public static int Delete(SafeRegistryHandle h, string name) {
        byte[] n = Encoding.Unicode.GetBytes(name); IntPtr p = Marshal.AllocHGlobal(n.Length + 2);
        try { Marshal.Copy(n, 0, p, n.Length); UStr u = new UStr(); u.Length = (ushort)n.Length; u.Max = (ushort)n.Length; u.Buf = p; return NtDeleteValueKey(h, ref u); } finally { Marshal.FreeHGlobal(p); }
    }
}
'@
function Clear-NulRun([Microsoft.Win32.RegistryKey]$root, [string]$prefix, [string]$who) {
    foreach ($sub in 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon') {
        $k = $root.OpenSubKey("$prefix$sub", $true); if (-not $k) { continue }
        try {
            foreach ($v in [NulRun]::Find($k.Handle)) {
                Info "$who\$sub : hidden entry '$($v[0] -replace "`0", '\0')' runs $($v[1])"
                $rc = [NulRun]::Delete($k.Handle, $v[0]); if ($rc -ne 0) { throw ('could not delete it, NTSTATUS 0x{0:x8}' -f $rc) }
                $exe = [regex]::Match($v[1], '(?i)[a-z]:\\[^"|<>]+?\.(exe|dll|bat|cmd|ps1|vbs|js|hta)').Value
                if ($exe -and (Test-Path -LiteralPath $exe) -and $exe -notmatch '(?i)\\(aeacus|cptest)\\' -and "$((Get-AuthenticodeSignature -LiteralPath $exe).Status)" -ne 'Valid') { Move-Bad $exe }
            }
            if ($sub -match 'Run(Once)?$') { foreach ($n in $k.GetValueNames()) { Info "$who\$sub : $n = $($k.GetValue($n))"; if ("$n $($k.GetValue($n))" -match '(?i)ccleaner|rvlkl') { $k.DeleteValue($n, $false) } } }
        } finally { $k.Close() }
    }
}
Do-It 'no startup entries with a zero byte in the name (this computer)' { Add-Type -TypeDefinition $src -ErrorAction Stop; Clear-NulRun ([Microsoft.Win32.Registry]::LocalMachine) '' 'HKLM' }
foreach ($p in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | Where-Object PSChildName -match '^S-1-5-21-') {
    $path = [string]$p.GetValue('ProfileImagePath'); $sid = $p.PSChildName; if (-not (Test-Path -LiteralPath "$path\NTUSER.DAT")) { continue }
    Do-It "no startup entries with a zero byte in the name ($(Split-Path $path -Leaf))" {
        $name = $sid; $mine = $false
        if (-not (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid")) { $name = 'CP-Solve'; & reg.exe load "HKU\$name" "$path\NTUSER.DAT" 2>&1 | Out-Null; if ($LASTEXITCODE) { throw "the registry file of this user did not load (exit $LASTEXITCODE)" }; $mine = $true }
        try { Clear-NulRun ([Microsoft.Win32.Registry]::Users) "$name\" (Split-Path $path -Leaf) }
        finally { if ($mine) { for ($i = 0; $i -lt 5; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); Start-Sleep 1; & reg.exe unload "HKU\$name" 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break } } } }
    }
}
# WMI: a file wmi.mof was opened on 9 March. Nothing was found in root\subscription; look in every namespace. Windows' own entry is "SCM Event Log ..."
Do-It 'no planted WMI event subscriptions in any namespace' {
    $spaces = New-Object Collections.Generic.List[string]; $spaces.Add('root')
    for ($i = 0; $i -lt $spaces.Count -and $i -lt 400; $i++) { $here = $spaces[$i]; Get-CimInstance -Namespace $here -ClassName __NAMESPACE -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^ms_\d+$' } | ForEach-Object { $spaces.Add("$here\$($_.Name)") } }
    foreach ($ns in $spaces) { foreach ($c in '__FilterToConsumerBinding', '__EventConsumer', '__EventFilter') {
        Get-CimInstance -Namespace $ns -ClassName $c -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.Filter) $($_.Consumer)" -notmatch 'SCM Event Log' -and ($c -ne '__EventFilter' -or $ns -match '(?i)\\(subscription|default|cimv2)$') } | ForEach-Object {
            Info "WMI $ns $($_.CimClass.CimClassName) $($_.Name) $($_.Query) $($_.CommandLineTemplate) $($_.ExecutablePath)"
            if ($ns -match '(?i)\\(subscription|default|cimv2)$') { $_ | Remove-CimInstance -ErrorAction Stop }
        }
    } }
}
# "vssadmin list shadows" shows a copy of the drive made on 16 April 2024. The domain's password database can be copied out of it. By hand: diskshadow.exe,
# then "delete shadows all"
Do-It 'no volume shadow copies are left' {
    for ($i = 0; $i -lt 3; $i++) { $sc = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop); if (-not $sc.Count) { break }; $sc | Remove-CimInstance -ErrorAction SilentlyContinue; Start-Sleep 3 }
    if (@(Get-CimInstance Win32_ShadowCopy).Count) { throw 'still there' }
}

# ======================================================================================================================
# Settings that differ from a clean Server 2022 and that no script changes
# ======================================================================================================================
# secpol.msc > Security Options > "Interactive logon: Number of previous logons to cache": it was 50, Windows has 10, the baselines say 4 or fewer
Do-It 'at most 4 cached sign-ins' { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount' '4' 'String' }
# edge://policy shows SSLVersionMin = tls1.1
Do-It 'Edge refuses TLS 1.0 and 1.1' { Set-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SSLVersionMin' 'tls1.2' 'String' }
# gpedit.msc > Windows Components > Microsoft Defender Antivirus > Turn off ...: it was Enabled. Disabled writes a 0, which is clearer than no value.
Do-It 'the policies that switch Defender off say no' {
    $w = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; Set-Value $w 'DisableAntiSpyware' 0
    foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableIOAVProtection', 'DisableScanOnRealtimeEnable') { Set-Value "$w\Real-Time Protection" $n 0 }
    Start-Service WinDefend -ErrorAction SilentlyContinue; if ((Get-Service WinDefend).Status -ne 'Running') { throw 'WinDefend is not running' }
}

# ======================================================================================================================
# The README's critical services: Active Directory, DNS, RDP
# ======================================================================================================================
Do-It 'Group Policy applied' { $o = 'n' | & gpupdate.exe /force /wait:60 2>&1 | Out-String; if ($o -match '(?i)failed|could not') { throw ($o -replace '\s+', ' ').Trim() } }
foreach ($s in 'NTDS', 'ADWS', 'Kdc', 'Netlogon', 'DNS', 'DFSR', 'Dfs', 'LanmanServer', 'W32Time', 'TermService', 'MpsSvc', 'WinDefend') { Do-It "$s is running" { if ((Get-Service $s -ErrorAction Stop).Status -ne 'Running') { Start-Service $s -ErrorAction Stop }; if ((Get-Service $s).Status -ne 'Running') { throw 'stopped' } } }
Do-It 'Remote Desktop listens on port 3389' { for ($i = 0; $i -lt 20; $i++) { if (Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue) { return }; Start-Sleep 2 }; throw 'nothing listens on 3389' }
Do-It 'Frieren can still sign in: enabled, not locked, administrator' {
    $f = Get-ADUser Frieren -Properties LockedOut, memberOf -ErrorAction Stop
    if (-not $f.Enabled) { Enable-ADAccount Frieren -ErrorAction Stop }; if ($f.LockedOut) { Unlock-ADAccount Frieren -ErrorAction Stop }
    foreach ($g in 'Domain Admins', 'Administrators') { if (-not (@($f.memberOf) -match "^CN=$g,")) { Add-ADGroupMember $g Frieren -ErrorAction Stop; Info "Frieren added to $g again" } }
}
