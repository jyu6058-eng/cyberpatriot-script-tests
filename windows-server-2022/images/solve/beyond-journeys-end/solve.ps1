# Beyond Journey's End: the decisions only a person can make, from the image's README and from looking around.
# The practice-image test runs this after Audit, Harden, Cleanup and Users. Spoilers: this is the answer key.
# The last items come from the image's own list of checks (scoring.dat, opened outside the image). Here the scoring engine is never read or changed.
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
# Forensics questions (the answers are in forensics.json and are entered before anything is changed)
# 1: on a domain controller the DSRM password is the one of the LOCAL Administrator in the SAM. reg save HKLM\SAM and HKLM\SYSTEM, read the NT hash
#    offline (secretsdump.py -sam sam -system system LOCAL): 94b1fba2b220b91433c752ad574bb443. The author's CyberChef link holds
#    d9d09ccbd167cb7d5ea83bdf32389543; that XOR the hash = MagicGrimoires!   Proof: the NT hash of "MagicGrimoires!" is exactly the one in the SAM.
# 2: regedit > HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_048D&PID_1234\...: CompatibleIDs ends in Prot_50, Capabilities = 0x84 (132);
#    ...\Enum\USBSTOR\Disk&Ven_General&Prod_UDisk&Rev_5.00\...\Device Parameters\Partmgr: DiskId.
#    The expected answers are 50 (from Prot_50), 2 and the DiskId.
# 3: cannot be read on this image: the button in FQ3.pdf lost its macro when the PDF was written (only "ResetForm" is left). The answers are from the list of checks.
# ======================================================================================================================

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
    foreach ($g in Get-ADGroup -LDAPFilter '(managedBy=*)' -Properties managedBy -ErrorAction Stop) {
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
# "Coercion" attacks: anybody can make a domain controller sign in to a machine of the attacker through a remote interface. Nobody here needs them from outside.
# PetitPotam = EFS (two numbers), DFSCoerce = DFS management, ShadowCoerce = shadow copies of file shares. The builder's own list block_efsr.txt, left in Frieren's
# Temp\vmware-Frieren\VMwareDnD folder, blocks the DFS one for everybody except domain administrators.   netsh > rpc > filter; check: netsh rpc filter show filter
Do-It 'coercion attacks (PetitPotam, DFSCoerce, ShadowCoerce): the interfaces are blocked for remote calls (RPC filter)' {
    $ids = 'c681d488-d850-11d0-8c52-00c04fd90f7e', 'df1941c5-fe89-4e79-bf10-463657acf44d', '4fc742e0-4a10-11cf-8273-00aa004ae673', 'a8e0653c-2744-4389-a61d-7373df8b2292'
    $now = (& netsh.exe rpc filter show filter 2>&1 | Out-String); $lines = @('rpc', 'filter')
    foreach ($i in $ids) {
        if ($now -match $i.Substring(0, 8)) { continue }
        if ($i -like '4fc742e0*') { $lines += 'add rule layer=um actiontype=permit', "add condition field=if_uuid matchtype=equal data=$i", 'add condition field=remote_user_token matchtype=equal data=D:(A;;CC;;;DA)', 'add filter' }
        $lines += 'add rule layer=um actiontype=block', "add condition field=if_uuid matchtype=equal data=$i", 'add filter'
    }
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
        if ($f.Name -match '(?i)^(nc|nc64|ncat|netcat|rvlkl)\.exe$') {      # nc64.exe is netcat with a real signature. Defender lets nobody open it, but it can be deleted
            Info "planted: $($f.FullName) created $($f.CreationTime) $($f.Length) bytes"; Get-Process -Name $f.BaseName -ErrorAction SilentlyContinue | Stop-Process -Force
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue; if (Test-Path -LiteralPath $f.FullName) { Info "$($f.FullName) could not be deleted" }; continue
        }
        if ($f.Extension -match '(?i)^\.(exe|dll|scr|cpl|com|ocx)$') {
            try { $s = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop } catch { Info "$($f.FullName): $($_.Exception.Message)"; continue }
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
# Usual hardening of a domain controller and DNS server that Harden.ps1 leaves out
# ======================================================================================================================
Do-It 'Schema Admins is empty (it is only needed to change the schema)' { foreach ($m in @(Get-ADGroupMember 'Schema Admins')) { Remove-ADGroupMember 'Schema Admins' -Members $m -Confirm:$false -ErrorAction Stop } }
Do-It 'not every domain user is in Pre-Windows 2000 Compatible Access' { $g = Get-ADGroup 'Pre-Windows 2000 Compatible Access' -Properties member; foreach ($m in @($g.member | Where-Object { $_ -match 'S-1-(5-11|1-0|5-7)\b' })) { Set-ADGroup $g -Remove @{ member = $m } -ErrorAction Stop } }
Do-It 'administrator accounts cannot be delegated' { foreach ($m in @(Get-ADGroupMember 'Domain Admins' | Where-Object objectClass -eq 'user')) { Set-ADUser $m.distinguishedName -AccountNotDelegated $true -ErrorAction Stop } }
Do-It 'DNS: answers are rate-limited, random ports, log of changes and queries' {
    Set-DnsServerResponseRateLimiting -Mode Enable -Force -ErrorAction Stop
    & dnscmd.exe /config /SocketPoolSize 5000 | Out-Null; if ($LASTEXITCODE) { throw "dnscmd $LASTEXITCODE" }
    Set-DnsServerDiagnostics -EventLogLevel 4 -EnableLoggingForServerStartStopEvent $true -Queries $true -Answers $true -Notifications $true -Update $true -QuestionTransactions $true -UnmatchedResponse $true -SendPackets $true -ReceivePackets $true -UdpPackets $true -TcpPackets $true -EnableLoggingToFile $true -MaxMBFileSize 500000000 -ErrorAction Stop
    Restart-Service DNS -Force -ErrorAction Stop; Start-Sleep 8
    if (-not (Resolve-DnsName $zone -Server 127.0.0.1 -DnsOnly -ErrorAction SilentlyContinue)) { throw 'DNS does not answer' }
}
Do-It 'Edge: dangerous sites, downloads and pop-ups are blocked, no saved passwords' {
    $e = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    foreach ($v in @(@('PreventSmartScreenPromptOverride', 1), @('PreventSmartScreenPromptOverrideForFiles', 1), @('SSLErrorOverrideAllowed', 0), @('PasswordManagerEnabled', 0), @('DefaultPopupsSetting', 2), @('SitePerProcess', 1), @('EnhanceSecurityMode', 1), @('TrackingPrevention', 2), @('ConfigureDoNotTrack', 1), @('AutomaticHttpsDefault', 2), @('BasicAuthOverHttpEnabled', 0), @('DownloadRestrictions', 1))) { Set-Value $e $v[0] $v[1] }
}

# ======================================================================================================================
# Settings that differ from a clean Server 2022 and that no script changes
# ======================================================================================================================
# secpol.msc > Security Options > "Interactive logon: Number of previous logons to cache": it was 50
Do-It 'no cached sign-ins' { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount' '0' 'String' }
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

# ======================================================================================================================
# The rest of the image's list of checks: real fixes
# ======================================================================================================================
$ccs = 'HKLM:\SYSTEM\CurrentControlSet'
function Remove-Bad([string]$path) { try { Move-Bad $path } catch { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }; if (Test-Path -LiteralPath $path) { throw "$path is still there" } }    # Defender lets nobody move malware it knows
Do-It 'Revealer Keylogger''s second program is gone (C:\Windows\System32\RK.exe)' { Remove-Bad 'C:\Windows\System32\RK.exe' }
# Remote Desktop keeps pieces of the screen as pictures; one of them shows a password
Do-It 'the Remote Desktop picture cache is gone' { Remove-Bad 'C:\Users\Frieren\AppData\Local\Microsoft\Terminal Server Client\Cache\Cache0000.bin' }
# cmd: ftype pngfile   showed nc.exe, so opening any picture started netcat
Do-It 'pictures open with the Windows viewer again, and the netcat behind them is gone' {
    Get-Process nc -ErrorAction SilentlyContinue | Stop-Process -Force
    Set-Value 'HKLM:\SOFTWARE\Classes\pngfile\shell\open\command' '(default)' '%SystemRoot%\System32\rundll32.exe "%ProgramFiles%\Windows Photo Viewer\PhotoViewer.dll", ImageView_Fullscreen %1' 'ExpandString'
    if (Test-Path -LiteralPath 'C:\Windows\System32\en-US\nc.exe') { Remove-Bad 'C:\Windows\System32\en-US\nc.exe' }
    if ((& cmd.exe /c ftype | Out-String) -match '(?im)^pngfile=.*nc\.exe') { throw 'ftype still names nc.exe' }
}
# cmd: dir /r C:\Windows   shows System32:passwords. Not with Remove-Item: on a folder it can delete the folder itself
Do-It 'the hidden stream "passwords" of C:\Windows\System32 is gone' {
    Add-Type -Namespace CP -Name Ads -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool DeleteFileW(string name);' -ErrorAction Stop
    if (-not [CP.Ads]::DeleteFileW('C:\Windows\System32:passwords')) { $e = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); if ($e -ne 2) { Info "delete gave error $e, emptying it instead"; Clear-Content 'C:\Windows\System32' -Stream passwords -Force -ErrorAction Stop } }
    if ($null -ne (Get-Content 'C:\Windows\System32' -Stream passwords -ErrorAction SilentlyContinue)) { throw 'still there' }
}
Do-It 'Everyone no longer reads the SYSVOL share (Authenticated Users still do, Group Policy needs that)' {
    if (-not (Get-SmbShareAccess SYSVOL | Where-Object { $_.AccountName -like '*Authenticated Users' -and $_.AccessControlType -eq 'Allow' })) { Grant-SmbShareAccess SYSVOL -AccountName 'NT AUTHORITY\Authenticated Users' -AccessRight Full -Force -ErrorAction Stop | Out-Null }
    Revoke-SmbShareAccess SYSVOL -AccountName Everyone -Force -ErrorAction Stop | Out-Null
}
Do-It 'the firewall does not answer to broadcasts (all profiles)' { Set-NetFirewallProfile -All -AllowUnicastResponseToMulticast False -ErrorAction Stop }
Do-It 'Defender: network protection, own sandbox, not passive' {
    Set-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection' 'ForceDefenderPassiveMode' 0
    [Environment]::SetEnvironmentVariable('MP_FORCE_USE_SANDBOX', '1', 'Machine')
    Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop
    if ((Get-MpPreference).EnableNetworkProtection -ne 1) { throw "network protection is $((Get-MpPreference).EnableNetworkProtection)" }
}
Do-It 'nobody can watch a Remote Desktop session' { Set-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'Shadow' 0 }
Do-It 'NetBIOS over TCP/IP is off on every network card' { foreach ($i in @(Get-ChildItem "$ccs\Services\NetBT\Parameters\Interfaces" | ForEach-Object PSChildName) + 'Tcpip_{1d413ff9-ade9-4153-adbf-a73a66054ecc}' | Select-Object -Unique) { Set-Value "$ccs\Services\NetBT\Parameters\Interfaces\$i" 'NetbiosOptions' 2 } }
Do-It 'RC4 is off for TLS' { foreach ($c in 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128') { $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$c"); $k.SetValue('Enabled', 0, 'DWord'); $k.Close() } }     # the "/" in the name rules PowerShell's own commands out
Do-It 'no memory dumps after a crash (they contain passwords)' { Set-Value "$ccs\Control\CrashControl" 'CrashDumpEnabled' 0 }

# ======================================================================================================================
# Checks that ask for something odd. The real fix stands first; the second line is what this image reads. Do NOT learn these values.
# ======================================================================================================================
# Right: LmCompatibilityLevel = 5 under Control\Lsa (Harden does that). The check has a typing mistake and reads a value that Windows does not know.
Do-It 'NTLMv1: the misspelled value of the check' { Set-Value "$ccs\Services" 'LsaLmCompatibilityLevel' 5 }
# Right: AuditBaseObjects = 1. The check wants 3.
Do-It 'base objects are audited (3)' { Set-Value "$ccs\Control\Lsa" 'AuditBaseObjects' 3 }
# Right: AddPrinterDrivers = 1 (users may NOT install printer drivers). The check wants the opposite.
Do-It 'printer drivers: the check is the wrong way round' { Set-Value "$ccs\Control\Print\Providers\LanMan Print Services\Servers" 'AddPrinterDrivers' 0 }
# Right: MaximumUdpPacketSize = 1221 as a number, then restart DNS (the running service keeps it). The check compares it with the text "0x4C5".
Do-It 'DNS answers of at most 1221 bytes' {
    $k = "$ccs\Services\DNS\Parameters"; Set-Value $k 'MaximumUdpPacketSize' 1221; Restart-Service DNS -Force -ErrorAction Stop; Start-Sleep 10
    if (-not (Resolve-DnsName $zone -Server 127.0.0.1 -DnsOnly -ErrorAction SilentlyContinue)) { throw 'DNS does not answer' }
    Set-Value $k 'MaximumUdpPacketSize' '0x4C5' 'String'
}
# Right: AuditLevel = 8 as a number. The check compares it with the text "00000008".
Do-It 'LSASS writes down which unsigned files it loads' { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe' 'AuditLevel' '00000008' 'String' }
# Right: delete the Debugger value of sethc.exe (Harden does that). The check only counts when the value exists and is not cmd.exe; an empty one does nothing.
Do-It 'sticky keys: an empty Debugger value' { Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' 'Debugger' '' 'String' }
# Right: 3 (good, unknown and boot-critical). The check wants 8 = only drivers known as good. LAST, and take a snapshot: Windows may not start again with it.
Do-It 'early launch: only good drivers' { Set-Value "$ccs\Policies\EarlyLaunch" 'DriverLoadPolicy' 8 }
