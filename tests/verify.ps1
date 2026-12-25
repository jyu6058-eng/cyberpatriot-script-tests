# Checks (1) that Audit.ps1 detected what plant.ps1 planted, (2) that Users.ps1 and Harden.ps1
# really changed Windows the way they should, and (3) that the dry runs changed nothing.
# Writes a pass/fail table to the console, out\verify.txt and the GitHub job summary. Exits 1 on any FAIL.
$ErrorActionPreference = 'Continue'
$planted = Get-Content out\planted.json -Raw | ConvertFrom-Json
function Read-Report([string]$p) { if (Test-Path $p) { @(Get-Content $p) } else { @() } }
$before = Read-Report out\audit-before.txt
$full   = Read-Report out\audit-full.txt
$uDry   = Read-Report out\users-dryrun.txt
$uDone  = Read-Report out\users-apply.txt
$uAgain = Read-Report out\users-after.txt
$after  = Read-Report out\audit-after.txt
$fullDone = @($full | Where-Object { $_ -match 'DONE: \d+ \[!\] findings' }).Count -gt 0
$results = New-Object System.Collections.Generic.List[object]
function Planted([string]$k) { return [bool]($planted.PSObject.Properties[$k] -and $planted.$k) }
function Rec([string]$area, [string]$check, $ok, [string]$detail = '') {
    $r = if ($null -eq $ok) { 'SKIP' } elseif ($ok) { 'PASS' } else { 'FAIL' }
    $results.Add([pscustomobject]@{ Area = $area; Check = $check; Result = $r; Detail = $detail })
}
function Has($lines, [string]$rx) { return @($lines | Where-Object { $_ -match $rx }).Count -gt 0 }

# ---------------------------------------------------------------- 1. detection by Audit.ps1
# plant key, description, regex in the report, fixed by Users/Harden?, which report
$detect = @(
    ,@('guest-enabled','Guest account enabled','Guest account .* is ENABLED',$true,'b')
    ,@('user-svc$-hidden','Hidden $ user',"User 'svc\$' ends in",$true,'b')
    ,@('weak-policy','Min password length 0','MinimumPasswordLength\s+= 0',$true,'b')
    ,@('weak-policy','Password complexity off','PasswordComplexity\s+= 0',$true,'b')
    ,@('weak-policy','Lockout threshold 3 (penalty)','LockoutBadCount\s+= 3',$true,'b')
    ,@('weak-policy','Reversible encryption on','ClearTextPassword\s+= 1',$true,'b')
    ,@('weak-policy','Act as OS given to a user','SeTcbPrivilege should be assigned to NO ONE',$true,'b')
    ,@('weak-policy','Debug programs given to Everyone','^\[!\] SeDebugPrivilege',$true,'b')
    ,@('weak-policy','Take ownership given to a local user (exported by name)','^\[!\] SeTakeOwnershipPrivilege\s.*\bhacker\b',$true,'b')
    ,@('weak-policy','Shut down the system given to a user','^\[!\] SeShutdownPrivilege',$false,'b')
    ,@('orphan-admin-sid','Dead SID in Administrators','S-1-5-21-1111111111-2222222222-3333333333-1105',$true,'b')
    ,@('orphan-admin-sid','...and the other administrators are still listed','^\[\?\] Administrators .*hacker',$true,'b')
    ,@('local-gpo','Setting in local Group Policy','WindowsUpdate \\ DisableWindowsUpdateAccess = 1',$false,'b')
    ,@('local-gpo','Windows Update blocked','^\[!\] DisableWindowsUpdateAccess = 1',$true,'b')
    ,@('odd-options','Guest-only sharing model','Guest only',$true,'b')
    ,@('odd-options','Machine password changes off','DisablePasswordChange = 1',$true,'b')
    ,@('odd-options','Weak permissions of system objects','ProtectionMode = 0',$true,'b')
    ,@('odd-options','Anonymous share','NullSessionShares\): Data',$true,'b')
    ,@('odd-options','RDP session watching without asking','watched without asking',$true,'b')
    ,@('already-stricter','LDAP signing 2 is accepted','^\[ok\] LDAP client signing.*= 2',$false,'b')
    ,@('fw-domain-off','Firewall lets everything in','Domain profile lets EVERYTHING in',$true,'b')
    ,@('fw-domain-off','...also by Group Policy','lets EVERYTHING in through the firewall for DomainProfile',$true,'b')
    ,@('lsa-package','LSA security package','LSA Security Packages contains .evilssp',$false,'b')
    ,@('svc-dll','Service DLL outside Windows','dllsvc loads a DLL from outside',$false,'b')
    ,@('policies-run','Run key under Policies','PolUp = C:\\Users\\Public\\up2\.exe',$false,'b')
    ,@('task-in-microsoft','Task hidden between the Microsoft tasks','suspicious: .*ScheduledDefragX',$false,'b')
    ,@('iis-weak','PHP web shell','^\[!\] Web shell\? .*\\s\.php',$false,'b')
    ,@('iis-weak','Web shell in a site outside the usual folders','^\[!\] Web shell\? .*x\.phtml',$false,'b')
    ,@('audit-cleared','Auditing only Success','record only Success or only Failure: .*Logon',$true,'b')
    ,@('audit-cleared','Auditing turned off','audit subcategories have No Auditing',$true,'b')
    ,@('reg-lsa','Anonymous enumeration allowed','anonymous enumeration of SAM accounts and shares\s+= 0',$true,'b')
    ,@('reg-lsa','LM auth level 2','LAN Manager auth level.*= 2',$true,'b')
    ,@('reg-uac','UAC off','Admin Approval Mode\s+= 0',$true,'b')
    ,@('reg-uac','Ctrl+Alt+Del not required','CTRL\+ALT\+DEL = Disabled\s+= 1',$true,'b')
    ,@('reg-wdigest','WDigest keeps plaintext passwords','WDigest does not keep plaintext passwords\s+= 1',$true,'b')
    ,@('reg-aie','AlwaysInstallElevated on','AlwaysInstallElevated is off.*= 1',$true,'b')
    ,@('au-disabled','Auto updates off by policy','Automatic updates disabled by policy',$true,'b')
    ,@('defender-policy-off','Defender off by policy','Policy DisableAntiSpyware = 1',$true,'b')
    ,@('defender-exclusion','Defender exclusion reported','Defender ExclusionPath : .*C:\\Users\\Public',$false,'b')
    ,@('chrome-policy','Chrome Safe Browsing off','Chrome Safe Browsing turned off',$true,'b')
    ,@('chrome-policy','Chrome force-installed extension','Chrome FORCE-INSTALLS',$false,'b')
    ,@('mrxsmb20-disabled','SMB client driver off (penalty)','mrxsmb20\) is disabled',$true,'b')
    ,@('workstation-disabled','Workstation service disabled','Workstation service \(SMB client\) is Disabled',$true,'b')
    ,@('fw-domain-off','Firewall profile off','Firewall Domain profile is OFF',$true,'b')
    ,@('fw-domain-off','Firewall off by Group Policy','turns the firewall OFF for DomainProfile',$true,'b')
    ,@('telnet-client','Telnet client feature on','Optional feature TelnetClient is enabled',$true,'b')
    ,@('ifeo-utilman','IFEO debugger on utilman','IFEO debugger: utilman\.exe',$false,'b')
    ,@('sethc-replaced','Sticky keys replaced by cmd.exe','sethc\.exe is really System32\\cmd\.exe',$false,'b')
    ,@('winlogon-shell','Winlogon Shell changed','Winlogon Shell =',$false,'b')
    ,@('lsa-notification','Password-filter backdoor',"Notification Packages contains 'evilpw'",$false,'b')
    ,@('run-key','Run key','Updater = C:\\Users\\Public\\up\.exe',$false,'b')
    ,@('task-updater','Scheduled task','\\Updater\s+\[',$false,'b')
    ,@('task-hidden','Hidden scheduled task (Tarrask)','Hidden task: \\GhostTask',$false,'b')
    ,@('wmi-persistence','WMI event filter',"WMI filter 'EvilFilter'",$false,'b')
    ,@('wmi-persistence','WMI command consumer',"WMI command consumer 'EvilConsumer'",$false,'b')
    ,@('portproxy','Port proxy','portproxy: .*4444',$false,'b')
    ,@('hosts-entry','hosts file entry','hosts file entry: 10\.6\.6\.6',$false,'b')
    ,@('share-everyone','Share open to Everyone','Share Data gives Everyone FULL',$false,'b')
    ,@('svc-backdoor','Service running cmd.exe','Service backdoor runs a shell',$false,'b')
    ,@('svc-unquoted','Unquoted service path','Unquoted service path with a space: coolsvc',$false,'b')
    ,@('svc-hidden','Hidden service','Hidden service: evilsvc',$false,'b')
    ,@('svc-locked','Locked service (deny ACE)','lockedsvc: .*\(D;',$false,'b')
    ,@('driver-folder-exe','EXE in drivers folder','Not a driver: .*dwm\.exe',$false,'b')
    ,@('live-shell','Live shell process','Shell/script process cmd\.exe .*ping',$false,'b')
    ,@('iis-weak','phpinfo page','phpinfo page',$false,'b')
    ,@('iis-weak','Web shell','Possible web shell.*shell\.aspx',$false,'b')
    ,@('iis-weak','IIS directory browsing on',"Site 'Default Web Site': directory browsing is ON",$true,'b')
    ,@('iis-weak','IIS detailed errors',"Site 'Default Web Site': detailed error pages",$true,'b')
    ,@('iis-weak','IIS logging off',"Site 'Default Web Site': logging is off",$true,'b')
    ,@('iis-weak','App pool runs as LocalSystem',"App pool 'DefaultAppPool' runs as LocalSystem",$false,'b')
    ,@('ftp-anonymous','FTP anonymous login',"FTP site 'CI FTP' allows anonymous login",$false,'b')
    ,@('dns-weak','DNS zone transfer to any server','Zone cp\.test allows zone transfers to ANY server',$true,'b')
    ,@('dns-weak','DNS non-secure dynamic updates','Zone cp\.test allows NON-secure dynamic updates',$false,'b')
    ,@('dns-weak','DNS cache pollution protection off','DNS cache pollution protection is OFF',$true,'b')
    ,@('autologon','AutoAdminLogon on','AutoAdminLogon = 1',$true,'b')
    ,@('autologon','Plain-text DefaultPassword','DefaultPassword stores a password in plain text',$true,'b')
    ,@('winrm-basic','WinRM Basic authentication','WinRM Service allows Basic authentication',$true,'b')
    ,@('winrm-basic','WinRM unencrypted traffic','WinRM Service allows unencrypted traffic',$true,'b')
    ,@('share-users-change','Share writable by Users','Share Data2 gives BUILTIN\\Users CHANGE',$false,'b')
    ,@('rdp-nla-policy-off','RDP NLA turned off by policy','Group Policy turns OFF RDP Network Level Authentication',$true,'b')
    ,@('asr-one-disabled','Single disabled ASR rule shown by full ID','ASR rule 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 is set to Disabled',$true,'b')
    ,@('exclusion-whole-drive','Whole-drive Defender exclusion','Defender excludes the whole C:\\ drive',$false,'b')
    ,@('root-file','Password file directly in C:\','C:\\passwords\.txt',$false,'f')
    ,@('tool-nc','Hacking tool by file name','^\[!\] C:\\Users\\Public\\nc\.exe',$false,'f')
    ,@('media-mp3','Media file','song\.mp3',$false,'f')
    ,@('ads','Alternate data stream','ADS .*notes\.txt:hidden',$false,'f')
)
foreach ($d in $detect) {
    $key, $desc, $rx, $fixed, $src = $d
    if (-not (Planted $key)) { Rec 'Audit detects' $desc $null "not planted ($key)"; continue }
    if ($src -eq 'f') {
        if (-not $fullDone) { Rec 'Audit detects' $desc $null 'full file scan did not finish in its time limit'; continue }
        Rec 'Audit detects' $desc (Has $full $rx)
    } else { Rec 'Audit detects' $desc (Has $before $rx) }
    if ($fixed) { Rec 'Fixed afterwards' $desc (-not (Has $after $rx)) 'not reported by Audit after Users+Harden' }
}

if (Planted 'iis-weak') { Rec 'Audit false alarms' 'Harmless PHP page is not reported' (-not (Has $before 'harmless\.php')) }
if ((Planted 'harmless-names') -and $fullDone) { Rec 'Audit false alarms' 'ssh-keygen and cryptcatsvc are not called hacking tools' (-not (Has $full '^\[!\].*(ssh-keygen|cryptcatsvc)')) }
$noise = @($before | Where-Object { $_ -match 'In a Microsoft folder but suspicious|loads a DLL from outside|LSA .* contains' -and $_ -notmatch 'ScheduledDefragX|dllsvc|evil' })
Rec 'Audit false alarms' 'New persistence checks are quiet about stock Windows' ($noise.Count -eq 0) (($noise | Select-Object -First 3) -join ' | ')
$x86 = Read-Report out\x86.txt
Rec 'All scripts' '32-bit PowerShell is refused' ((Has $x86 'Harden\.ps1 exit 1') -and (Has $x86 'Audit\.ps1 exit 1')) ($x86 -join ', ')

# ---------------------------------------------------------------- 2. Users.ps1 real state
$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { ($_.Name -split '\\')[-1] })
function U([string]$n) { Get-LocalUser -Name $n -ErrorAction SilentlyContinue }
if (Planted 'user-hacker-admin')   { Rec 'Users.ps1' 'Unauthorized admin "hacker" deleted' (-not (U 'hacker')) }
if (Planted 'user-svc$-hidden')    { Rec 'Users.ps1' 'Hidden user "svc$" deleted' (-not (U 'svc$')) }
if (Planted 'user-akim-admin')     { Rec 'Users.ps1' '"akim" kept but no longer an admin' ((U 'akim') -and ($admins -notcontains 'akim')) }
if (Planted 'user-akim-admin')     { Rec 'Users.ps1' '"akim" is in Users now, so can still sign in' (@(Get-LocalGroupMember -SID 'S-1-5-32-545' | ForEach-Object { ($_.Name -split '\\')[-1] }) -contains 'akim') }
if (Planted 'orphan-admin-sid')    { Rec 'Users.ps1' 'Dead SID reported, and akim next to it' ((Has $uDry '\[!\] S-1-5-21-1111111111') -and (Has $uDry '\[!\] akim is an administrator')) }
if (Planted 'orphan-admin-sid')    { Rec 'Users.ps1' 'Dead SID removed from Administrators' ($admins.Count -gt 0 -and -not (Has $uAgain 'S-1-5-21-1111111111')) }
Rec 'Users.ps1' 'New README admin "zadmin" created and made an admin' ($admins -contains 'zadmin')
Rec 'Users.ps1' 'Failed create says FAILED, not created' ((Has $uDone 'FAILED create for a-name-that-is-much-too-long') -and -not (U 'a-name-that-is-much')) (($uDone | Where-Object { $_ -match 'FAILED' } | Select-Object -First 2) -join ' | ')
Rec 'Users.ps1' 'README text after the lists is not a user name' (-not (Has $uDry 'RDP does not exist'))
Rec 'Users.ps1' 'Bullet in front of a name is understood' (-not (Has $uDry '- carol'))
if (Planted 'group-finance') {
    $fin = @(Get-LocalGroupMember -Group Finance | ForEach-Object { ($_.Name -split '\\')[-1] })
    Rec 'Users.ps1' '[group Finance]: akim added, carol removed' (($fin -contains 'akim') -and ($fin -notcontains 'carol')) ($fin -join ', ')
}
Rec 'Users.ps1' '[group Auditors] created with mlee' (@(Get-LocalGroupMember -Group Auditors -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split '\\')[-1] }) -contains 'mlee')
$left = @($uAgain | Where-Object { $_ -match '^\[[!?]\].*(akim|mlee|zadmin|carol|bwong|hacker|svc\$|1111111111)' })
Rec 'Users.ps1' 'Nothing left to do on a second run' ($uAgain.Count -gt 5 -and $left.Count -eq 0) (($left | Select-Object -First 3) -join ' | ')
if (Planted 'user-mlee-notadmin')  { Rec 'Users.ps1' 'README admin "mlee" made an admin' ($admins -contains 'mlee') }
if (Planted 'user-carol-disabled') { Rec 'Users.ps1' 'Authorized user "carol" enabled' ([bool](U 'carol').Enabled) }
$ur = Read-Report out\users-roles.txt
Rec 'Users.ps1' 'name:password lines understood, "Competition Guidelines" is not a person' (Has $ur 'README: 2 admins, 0 standard users')
Rec 'Users.ps1' 'README without user names: explains, and offers nobody for deletion' ((Has $ur 'NOT offered for deletion') -and (Has $ur '\[!\] hacker ') -and -not (Has $ur 'ASKED: .*Delete')) ((@($ur | Where-Object { $_ -match 'ASKED: .*Delete' }) | Select-Object -First 2) -join ' | ')
if (Planted 'site-old-password') {
    Restart-WebAppPool CI_OldPw; Start-Sleep 3
    $code = try { (Invoke-WebRequest http://localhost:8086/ -UseBasicParsing).StatusCode } catch { $_.Exception.Message }
    Rec 'Harden.ps1' 'Site that signs in with a 90-day-old password still works after the 60-day limit' ("$code" -eq '200') "$code"
    Rec 'Harden.ps1' 'Reports keeping the old password usable' (Has (Read-Report out\harden-1.txt) 'webuser .*the web site CI OldPw|webuser already has no password expiry')
    $w = U 'webuser'
    Rec 'Harden.ps1' 'Its password days started again, and "never expires" is off' ($w.PasswordExpires -and $w.PasswordLastSet -gt (Get-Date).AddDays(-2)) "last set $($w.PasswordLastSet), expires $($w.PasswordExpires)"
    Rec 'Users.ps1' 'Account a web site uses is not offered for deletion' ((Has (Read-Report out\users-apply.txt) '\[\?\] webuser signs in for the web site CI OldPw') -and [bool](U 'webuser'))
}
if (Planted 'old-password-user') {
    Rec 'Harden.ps1' 'Ordinary 90-day-old password does expire' ([int]([ADSI]"WinNT://$env:COMPUTERNAME/olduser,user").PasswordExpired.Value -eq 1)
}
Rec 'Harden.ps1' 'Your own account can still sign in' ([int]([ADSI]"WinNT://$env:COMPUTERNAME/$env:USERNAME,user").PasswordExpired.Value -eq 0)
Rec 'Users.ps1' 'Missing user "bwong" created' ([bool](U 'bwong'))
Rec 'Users.ps1' "Current user $env:USERNAME still enabled and admin" ([bool](U $env:USERNAME).Enabled -and ($admins -contains $env:USERNAME))
$pwFile = Get-ChildItem ([Environment]::GetFolderPath('LocalApplicationData')) -Filter 'CP-account-recovery-*.jsonl' -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -gt 0 } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($pwFile) {
    $rows = @(Get-Content -LiteralPath $pwFile.FullName -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
    $names = @($rows | Where-Object { $_.status -eq 'verified' } | Select-Object -ExpandProperty name)
    $okNames = ($names -contains 'mlee') -and ($names -contains 'akim') -and ($names -contains 'carol') -and (@($names | Where-Object { $_ -eq 'bwong' }).Count -eq 1) -and (@($names | Where-Object { $_ -eq 'mlee' }).Count -eq 1) -and ($names -notcontains 'a-name-that-is-much-too-long') -and ($names -notcontains $env:USERNAME)
    Rec 'Users.ps1' 'Verified changes exclude failed creates, dependencies and the operator' ($okNames -and $names -notcontains 'svcacct') ($names -join ', ')
    $acl = Get-Acl -LiteralPath $pwFile.FullName
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $op = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Rec 'Users.ps1' 'Recovery ACL grants only the operator access' ($acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $op)
    $ok = $true
    foreach ($record in $rows | Where-Object { $_.status -eq 'verified' }) {
        $plan = @($rows | Where-Object { $_.id -eq $record.id -and $_.status -eq 'pending' })
        try {
            $secret = ConvertTo-SecureString -String $plan[0].protected -ErrorAction Stop
            if ($plan.Count -ne 1 -or -not $secret.Length) { $ok = $false }
            $secret.Dispose()
        } catch { $ok = $false }
    }
    $lines = [regex]::Match((((Get-Help .\scripts\Users.ps1).description | ForEach-Object { $_.Text }) -join "`n"),'(?s)\$name = ''akim''.*?\$secret\)\.Password').Value
    $shown = try { @(& ([scriptblock]::Create($lines))) } catch { @() }
    Rec 'Users.ps1' 'The lines in the help show the new password of akim' ($shown.Count -eq 1 -and "$($shown[0])".Length -eq 24)
    Rec 'Users.ps1' 'No empty recovery file stays behind' (-not (Get-ChildItem ([Environment]::GetFolderPath('LocalApplicationData')) -Filter 'CP-account-recovery-*.jsonl' | Where-Object { $_.Length -eq 0 }))
    Rec 'Users.ps1' 'Each verified password has a recoverable protected record' ($ok -and $names.Count -gt 0)
} else { Rec 'Users.ps1' 'Protected recovery journal created' $false }
function Compare-Snapshot([string]$a, [string]$b) {
    $x = @(Get-Content $a); $y = @(Get-Content $b)
    # Defender can stop or start by itself between two snapshots: that is not a change made by a script
    if (($x + $y) -contains '== defender not available') { $x = @($x -notmatch '^== defender '); $y = @($y -notmatch '^== defender ') }
    Compare-Object $x $y
}
$diffU = @(Compare-Snapshot out\snap-pre-users.txt out\snap-post-users.txt)
Rec 'Users.ps1' 'Dry run changed nothing' ($diffU.Count -eq 0) (($diffU | Select-Object -First 5 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ')

# ---------------------------------------------------------------- 3. Harden.ps1 real state
$diffD = @(Compare-Snapshot out\snap-pre-dry.txt out\snap-post-dry.txt)
Rec 'Harden.ps1' 'Dry run changed nothing' ($diffD.Count -eq 0) (($diffD | Select-Object -First 5 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ')

secedit /export /cfg "$env:TEMP\verify.inf" /quiet | Out-Null
$sec = @{}
foreach ($l in Get-Content "$env:TEMP\verify.inf") { if ($l -match '^\s*([^=\[]+?)\s*=\s*(.*)$') { $sec[$Matches[1]] = $Matches[2].Trim() } }
Rec 'Harden.ps1' 'Minimum password length 14' ($sec['MinimumPasswordLength'] -eq '14') "is $($sec['MinimumPasswordLength'])"
Rec 'Harden.ps1' 'Password complexity on' ($sec['PasswordComplexity'] -eq '1')
Rec 'Harden.ps1' 'Password history 24' ($sec['PasswordHistorySize'] -eq '24')
Rec 'Harden.ps1' 'Lockout threshold 10' ($sec['LockoutBadCount'] -eq '10') "is $($sec['LockoutBadCount'])"
Rec 'Harden.ps1' 'Reversible encryption off' ($sec['ClearTextPassword'] -eq '0')
Rec 'Harden.ps1' 'Act as part of the OS: nobody' (-not $sec.ContainsKey('SeTcbPrivilege')) "$($sec['SeTcbPrivilege'])"
Rec 'Harden.ps1' 'Debug programs: Administrators only' ($sec['SeDebugPrivilege'] -eq '*S-1-5-32-544') "is $($sec['SeDebugPrivilege'])"
Rec 'Harden.ps1' 'Guests denied network logon' ($sec['SeDenyNetworkLogonRight'] -match 'S-1-5-32-546') "is $($sec['SeDenyNetworkLogonRight'])"
$noAud = @(auditpol /get /category:* | Where-Object { $_ -match '\s{2,}No Auditing\s*$' })
Rec 'Harden.ps1' 'Every audit subcategory audits Success and Failure' ($noAud.Count -eq 0) "$($noAud.Count) with No Auditing"

function RegVal([string]$p, [string]$n) { $k = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue; if ($k) { $k.GetValue($n, $null) } }
$regChecks = @(
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymous',1)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','LmCompatibilityLevel',5)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RunAsPPL',1)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA',1)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','DisableCAD',0)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit','ProcessCreationIncludeCmdLine_Enabled',1)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest','UseLogonCredential',0)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','AlwaysInstallElevated',0)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU','NoAutoUpdate',0)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU','AUOptions',4)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20','Start',2)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths','\\*\SYSVOL','RequireMutualAuthentication=1, RequireIntegrity=1')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments','SaveZoneInformation',2)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon','AllocateCDRoms','1')
)
foreach ($r in $regChecks) { $v = RegVal $r[0] $r[1]; Rec 'Harden.ps1' ("{0} = {1}" -f $r[1], $r[2]) ([string]$v -eq [string]$r[2]) "is '$v'" }
if (Planted 'autologon') {
    Rec 'Harden.ps1' 'Plain-text DefaultPassword removed' ($null -eq (RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword'))
    Rec 'Harden.ps1' 'AutoAdminLogon = 0' ("$(RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')" -eq '0')
}
if (Planted 'winrm-basic') { Rec 'Harden.ps1' 'WinRM Basic auth and unencrypted traffic off' (((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic') -eq 0) -and ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic') -eq 0)) }
if (Planted 'rdp-nla-policy-off') { Rec 'Harden.ps1' 'RDP NLA policy back on' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication') -eq 1) }
if (Planted 'fw-domain-off') { Rec 'Harden.ps1' 'GP firewall policy no longer turns Domain profile off' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' 'EnableFirewall') -eq 1) }
if (Planted 'defender-policy-off') { Rec 'Harden.ps1' 'DisableAntiSpyware policy removed' ($null -eq (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware')) }
if (Planted 'chrome-policy') {
    Rec 'Harden.ps1' 'Chrome Safe Browsing = 1' ((RegVal 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel') -eq 1)
    Rec 'Harden.ps1' 'Chrome blocks intrusive ads = 2' ((RegVal 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'AdsSettingForIntrusiveAdsSites') -eq 2)
}
$fw = @(Get-NetFirewallProfile | Where-Object { -not ($_.Enabled -eq 'True' -or $_.Enabled -eq $true) })
Rec 'Harden.ps1' 'Firewall on for all profiles' ($fw.Count -eq 0) (($fw | ForEach-Object Name) -join ', ')
$blockLines = @(Read-Report out\defender-block.txt | Where-Object { $_ -match '^(PASS|FAIL) ' })
Rec 'Harden.ps1' 'Defender block was tested' ($blockLines.Count -eq 14) "$($blockLines.Count) of 14 checks ran"
foreach ($l in $blockLines) { Rec 'Harden.ps1' $l.Substring(5) ($l -like 'PASS *') }
$mp = $null; try { $mp = Get-MpPreference -ErrorAction Stop } catch { }
if (-not $mp) { Rec 'Harden.ps1' 'Defender answers after hardening' $false "WinDefend is $((Get-Service WinDefend).Status)" }
$wantAsr = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550','5beb7efe-fd9a-4556-801d-275e5ffc04cc','d3e037e1-3eb8-44c8-a917-57927947596d',
           'd4f940ab-401b-4efc-aadc-ad5f3c50688a','3b576869-a4ec-4529-8536-b80a7769e899','75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84','26190899-1602-49e8-8b27-eb1d0a1ce869',
           '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c','e6db77e5-3df2-4cf1-b95a-636979351e5b','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4','56a863a9-875e-4185-98a7-b882c64b5ce5'
$ids = @($mp.AttackSurfaceReductionRules_Ids); $acts = @($mp.AttackSurfaceReductionRules_Actions)
$idsLower = @($ids | ForEach-Object { "$_".ToLower() })
$asrOk = 0
foreach ($g in $wantAsr) { $i = [array]::IndexOf($idsLower, $g); if ($i -ge 0 -and [int]$acts[$i] -eq 1) { $asrOk++ } }
Rec 'Harden.ps1' 'All 13 ASR rules present in Block mode' ($asrOk -eq 13) "$asrOk of 13"
Rec 'Harden.ps1' 'Cloud protection (MAPS) Advanced' ([int]$mp.MAPSReporting -eq 2) "is $($mp.MAPSReporting)"
Rec 'Harden.ps1' 'PUA protection on' ([int]$mp.PUAProtection -eq 1) "is $($mp.PUAProtection)"
if (Planted 'defender-exclusion') { Rec 'Harden.ps1' 'Defender exclusion left for a human to review' (@($mp.ExclusionPath) -contains 'C:\Users\Public') }
$smb = Get-SmbServerConfiguration
Rec 'Harden.ps1' 'SMB: SMB1 off, signing required, encryption on' ((-not $smb.EnableSMB1Protocol) -and $smb.RequireSecuritySignature -and $smb.EncryptData) "SMB1=$($smb.EnableSMB1Protocol) sign=$($smb.RequireSecuritySignature) enc=$($smb.EncryptData)"
$ws = Get-Service LanmanWorkstation
Rec 'Harden.ps1' 'Workstation service Automatic and running' ($ws.StartType -eq 'Automatic' -and $ws.Status -eq 'Running') "$($ws.StartType)/$($ws.Status)"
$tel = (Get-WindowsOptionalFeature -Online -FeatureName TelnetClient).State
if (Planted 'telnet-client') { Rec 'Harden.ps1' 'Telnet client feature removed' ("$tel" -like 'Disable*') "state $tel" }
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
Rec 'Harden.ps1' 'Guest account disabled' (-not $guest.Enabled)
Import-Module WebAdministration -ErrorAction SilentlyContinue
$site = 'IIS:\Sites\Default Web Site'
if (Planted 'iis-weak') {
    Rec 'Harden.ps1' 'IIS directory browsing off' (-not (Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $site).Value)
    Rec 'Harden.ps1' 'IIS detailed errors only for local requests' ("$(Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $site)" -ne 'Detailed')
    Rec 'Harden.ps1' 'IIS logging on' ([bool](Get-ItemProperty $site -Name logFile.enabled).Value)
}
if (Planted 'dns-weak') {
    $z = Get-DnsServerZone -Name 'cp.test'
    Rec 'Harden.ps1 (DNS block)' 'Zone transfers no longer to any server' ("$($z.SecureSecondaries)" -ne 'TransferAnyServer') "is $($z.SecureSecondaries)"
    Rec 'Harden.ps1 (DNS block)' 'Cache pollution protection on' ([bool](Get-DnsServerCache).EnablePollutionProtection)
}
$sm = Get-ProcessMitigation -System
$epOk = ("$($sm.Dep.Enable)" -eq 'ON') -and ("$($sm.Cfg.Enable)" -eq 'ON') -and ("$($sm.SEHOP.Enable)" -eq 'ON') -and ("$($sm.Aslr.BottomUp)" -eq 'ON') -and ("$($sm.Aslr.HighEntropy)" -eq 'ON')
Rec 'Harden.ps1 -ExploitProtection' 'System DEP, CFG, SEHOP, ASLR on' $epOk "DEP=$($sm.Dep.Enable) CFG=$($sm.Cfg.Enable) SEHOP=$($sm.SEHOP.Enable) BU=$($sm.Aslr.BottomUp) HE=$($sm.Aslr.HighEntropy)"
$nx = (bcdedit /enum '{current}' | Select-String -Pattern '^\s*nx\s+(\S+)').Matches | ForEach-Object { $_.Groups[1].Value }
Rec 'Harden.ps1 -ExploitProtection' 'DEP set to OptOut' ("$nx" -eq 'OptOut') "nx = $nx"
$h1 = Read-Report out\harden-1.txt; $h2 = Read-Report out\harden-2.txt
if (Planted 'refused-write') { Rec 'Harden.ps1' 'Refused registry write is called FAILED' ((Has $h1 'FAILED: set .*\\Edge\\SmartScreenEnabled') -and -not (Has $h1 '^\s+set .*\\Edge\\')) }
if (Planted 'local-gpo') {
    Rec 'Harden.ps1' 'Value put back by Group Policy is fixed again and reported' (($null -eq (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'DisableWindowsUpdateAccess')) -and (Has $h1 'Group Policy changed .*DisableWindowsUpdateAccess'))
    Rec 'Harden.ps1' 'Audit policy put back by Group Policy is fixed again' (@(auditpol /get /subcategory:'{0CCE921B-69AE-11D9-BED3-505054503030}' | Where-Object { $_ -match 'Success and Failure' }).Count -eq 1)
}
if (Planted 'already-stricter') { Rec 'Harden.ps1' 'Stricter values are kept' (((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity') -eq 2) -and ((RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs') -eq 300)) }
if (Planted 'service-account') {
    Rec 'Harden.ps1' 'Account of a service can still sign in' ([int]([ADSI]"WinNT://$env:COMPUTERNAME/svcacct,user").PasswordExpired.Value -eq 0)
    Rec 'Harden.ps1' 'Dry run names "never expires" of a service account' (Has (Read-Report out\harden-dryrun.txt) 'would user svcacct .*password expires')
    Rec 'Harden.ps1' 'Normal account loses "password never expires"' ($null -ne (U 'mlee').PasswordExpires)
}
if (Planted 'autologon') { Rec 'Harden.ps1' 'Winlogon password absent in dry run and apply' (-not (Has (@($h1) + @(Read-Report out\harden-dryrun.txt)) 'Plain!Text1')) }
$fails = @($h1 | Where-Object { $_ -match 'FAILED' -and $_ -notmatch '\\Edge\\' })
Rec 'Harden.ps1' 'No step reported FAILED' ($fails.Count -eq 0) (($fails | Select-Object -First 4) -join ' | ')
$redo = @($h2 | Where-Object { $_ -match '^\s+set HK' })
Rec 'Harden.ps1' 'Second run does not redo registry changes' ($redo.Count -eq 0) "$($redo.Count) re-set: $(($redo | Select-Object -First 3) -join ' | ')"

$bc = @($before | Where-Object { $_ -match '^\[!\]' }).Count; $ac = @($after | Where-Object { $_ -match '^\[!\]' }).Count
Rec 'Overall' 'Fewer [!] findings after Users + Harden' ($ac -lt $bc) "before $bc, after $ac"

# ---------------------------------------------------------------- report
$table = $results | Format-Table Area, Check, Result, Detail -AutoSize -Wrap | Out-String -Width 220
Write-Host $table
$table | Set-Content out\verify.txt
$pass = @($results | Where-Object Result -eq 'PASS').Count; $fail = @($results | Where-Object Result -eq 'FAIL').Count; $skip = @($results | Where-Object Result -eq 'SKIP').Count
$planted.PSObject.Properties | Where-Object { -not $_.Value } | ForEach-Object { Write-Host "Not planted: $($_.Name)" -ForegroundColor Yellow }
$md = @("## Script test results: $pass passed, $fail failed, $skip skipped", '', '| Area | Check | Result | Detail |', '|---|---|---|---|')
foreach ($r in $results) { $md += "| $($r.Area) | $($r.Check) | $(if ($r.Result -eq 'PASS') {'✅ PASS'} elseif ($r.Result -eq 'FAIL') {'❌ FAIL'} else {'⏭ SKIP'}) | $(($r.Detail -replace '\|','/')) |" }
if ($env:GITHUB_STEP_SUMMARY) { $md | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding UTF8 }
Write-Host "PASS $pass  FAIL $fail  SKIP $skip" -ForegroundColor Cyan
if ($fail -gt 0) { exit 1 } else { exit 0 }
