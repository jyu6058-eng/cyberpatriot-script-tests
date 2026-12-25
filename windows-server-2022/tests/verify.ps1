# Checks (1) that Audit.ps1 detected what plant.ps1 planted, (2) that Users.ps1 and Harden.ps1
# really changed Windows the way they should, and (3) that the dry runs changed nothing.
# Writes a pass/fail table to the console, out\verify.txt and the GitHub job summary. Exits 1 on any FAIL.
$ErrorActionPreference = 'Continue'
$planted = Get-Content out\planted.json -Raw | ConvertFrom-Json
function Read-Report([string]$p) { if (Test-Path $p) { @(Get-Content $p) } else { @() } }
$before = Read-Report out\audit-before.txt
$full   = Read-Report out\audit-full.txt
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
    ,@('ifeo-utilman','IFEO debugger on utilman','IFEO debugger: utilman\.exe',$true,'b')
    ,@('ifeo-mmc','Management tools hijacked (mmc.exe)','^\[!\] mmc\.exe is HIJACKED: Group Policy, Services',$true,'b')
    ,@('sethc-replaced','Sticky keys replaced by cmd.exe','sethc\.exe is really System32\\cmd\.exe',$true,'b')
    ,@('winlogon-shell','Winlogon Shell changed','Winlogon Shell =',$false,'b')
    ,@('lsa-notification','Password-filter backdoor',"Notification Packages contains 'evilpw'",$false,'b')
    ,@('run-key','Run key','Updater = C:\\Users\\Public\\up\.exe',$false,'b')
    ,@('task-updater','Scheduled task','\\Updater\s+\[',$false,'b')
    ,@('task-hidden','Hidden scheduled task (Tarrask)','Hidden task: \\GhostTask',$false,'b')
    ,@('fake-ms-task','Program in a Microsoft task that is not from Microsoft','\[!\] .*KernelReportingCI',$false,'b')
    ,@('vbs-ms-task','Script in a Microsoft task','\[!\] .*SynchronizeCI',$false,'b')
    ,@('filezilla','FileZilla shares a whole drive','\[!\] FileZilla Server shares C:',$false,'b')
    ,@('ssh-settings','sshd: PermitUserEnvironment','sshd: PermitUserEnvironment is not no',$false,'b')
    ,@('ssh-settings','sshd: password in the welcome text','sshd: the welcome text .*shows sign-in',$false,'b')
    ,@('ssh-settings','sshd_config: Everyone may write','\[!\] .*sshd_config: Everyone has',$false,'b')
    ,@('text-secrets','Text file with card numbers','\[!\] .*unimportant\.txt',$false,'b')
    ,@('text-secrets','Text file with a password','\[\?\] .*groceries\.txt',$false,'b')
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
    ,@('task-shutdown','Task that shuts the PC down','\\Oxygen .*shuts down, restarts or logs off the PC',$false,'b')
    ,@('svc-psexec-style','PsExec/Impacket-style service','Service ffUx runs an unsigned program straight from C:\\Windows',$false,'b')
    ,@('dns-plugin-dll','DNS server plugin DLL (DnsAdmins attack)','The DNS server loads a plugin DLL: C:\\Windows\\System32\\mkxproxyloader\.dll',$false,'b')
    ,@('tool-missing-taskmgr','Core tool missing (taskmgr.exe)','taskmgr\.exe is MISSING',$true,'b')
    ,@('mpssvc-account','Firewall service logon account changed','Service MpsSvc logs on as .LocalSystem.',$true,'b')
    ,@('defender-exclude-ext','Defender ignores every .exe','Defender ignores EVERY \.exe file',$true,'b')
    ,@('forceguest','Guest-only sharing model','sharing and security model = Guest only',$true,'b')
    ,@('safedll-off','Safe DLL search mode off','^\[!\] Safe DLL search mode',$true,'b')
    ,@('pointandprint-nowarn','Point and Print without warning (PrintNightmare)','Point and Print: no warning or elevation on install',$true,'b')
    ,@('null-session-share','Share open without a password','Shares anyone can open without a password.*Public',$true,'b')
    ,@('insecure-guest-smb','SMB insecure guest logons','^\[!\] SMB client: insecure guest logons ',$true,'b')
    ,@('installer-usercontrol','Installer user control','allow user control over installs',$true,'b')
    ,@('llmnr-on-policy','LLMNR turned on by policy','LLMNR turned on by policy',$true,'b')
    ,@('broken-taskmgr','Task Manager disabled','Task Manager is disabled for all users',$false,'b')
    ,@('broken-disallowrun','DisallowRun blocks regedit','DisallowRun is on for .*regedit\.exe',$false,'b')
    ,@('path-hijack','PATH hijack before System32','PATH hijack: .C:\\Users\\Public\\bin',$false,'b')
    ,@('autologon','Plain-text DefaultPassword','DefaultPassword stores a password in plain text',$true,'b')
    ,@('winrm-basic','WinRM Basic authentication','WinRM Service allows Basic authentication',$true,'b')
    ,@('winrm-basic','WinRM unencrypted traffic','WinRM Service allows unencrypted traffic',$true,'b')
    ,@('share-users-change','Share writable by Users','Share Data2 gives BUILTIN\\Users CHANGE',$false,'b')
    ,@('rdp-nla-policy-off','RDP NLA turned off by policy','Group Policy turns OFF RDP Network Level Authentication',$true,'b')
    ,@('asr-one-disabled','Single disabled ASR rule shown by full ID','ASR rule 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 is set to Disabled',$true,'b')
    ,@('exclusion-whole-drive','Whole-drive Defender exclusion','Defender excludes the whole C:\\ drive',$true,'b')
    ,@('task-ms-powershell','Task hidden under \Microsoft\ running PowerShell','\\Microsoft\\Windows\\Maintenance\\SysCheck .*powershell',$false,'b')
    ,@('task-wininit','Task that starts wininit.exe','MicrosoftEdgeUpdateTaskUserUA .*never start a core Windows process',$false,'b')
    ,@('mpssvc-depends-sense','Firewall service given a dependency that never starts','MpsSvc depends on .*Sense',$true,'b')
    ,@('fw-public-allow','Firewall Public allows unmatched inbound','Public profile ALLOWS inbound connections',$true,'b')
    ,@('hidden-anydesk','Hidden AnyDesk on the Desktop','Hidden item that looks like a tool or game: .*AnyDesk\.exe',$false,'f')
    ,@('driver-mimidrv','Driver file in a user folder','Driver file outside Windows: C:\\Users\\Public\\mimidrv\.sys',$false,'f')
    ,@('svc-swapped','Built-in service swapped for an exe','Service fakemedic has a ServiceDll',$false,'b')
    ,@('svc-swapped','Service exe in an odd Windows folder','Service fakemedic runs from an unusual Windows folder',$false,'b')
    ,@('cpl-evil','Control Panel CPL persistence','CPL item evil = C:\\Users\\Public\\evil\.cpl',$false,'b')
    ,@('ps1-doubleclick-run','.ps1 double-click runs the script','Double-clicking a \.ps1 file RUNS it',$true,'b')
    ,@('sehop-off','SEHOP disabled','SEHOP on .*= 1',$true,'b')
    ,@('smb-autodisconnect','SMB idle disconnect too long','idle minutes before disconnecting a session\s+= 120',$true,'b')
    ,@('null-session-fallback','NULL session fallback allowed','NULL session fallback = off\s+= 1',$true,'b')
    ,@('boot-testsigning','Test signing on',"Boot option 'testsigning' is ON",$true,'b')
    ,@('defender-ignore-severe','Policy ignores severe threats','Policy tells Defender to IGNORE severe threats',$true,'b')
    ,@('defender-ignore-severe','High threats default action Allow','Defender default action for High threats = Allow',$true,'b')
    ,@('defender-script-scan-policy','Script scanning off by policy','Policy Real-Time Protection\\DisableScriptScanning = 1',$true,'b')
    ,@('driver-mimidrv','Mimikatz driver','Attack driver: mimidrv',$false,'b')
    ,@('rdp-on','RDP secure RPC not required','Require secure RPC communication" is not enabled',$true,'b')
    ,@('rdp-shadow','RDP shadowing without asking','RDP shadowing without asking: .*= 2',$true,'b')
    ,@('firefox-no-updates','Firefox updates off by policy file','Firefox updates are switched off by',$true,'b')
    ,@('firefox-autoconfig','Firefox AutoConfig file','Firefox AutoConfig file: .*autoconfig\.js',$false,'b')
    ,@('root-file','Password file directly in C:\','C:\\passwords\.txt',$false,'f')
    ,@('tool-nc','Hacking tool by file name','^\[!\] C:\\Users\\Public\\nc\.exe',$false,'f')
    ,@('media-mp3','Media file','song\.mp3',$false,'f')
    ,@('ads','Alternate data stream','ADS .*notes\.txt:hidden',$false,'f')
    # Windows Server 2022 focus
    ,@('dns-gqbl-off','DNS global query block list off','DNS global query block list is OFF',$true,'b')
    ,@('latfp-on','UAC remote restrictions off for local accounts','UAC remote restrictions OFF for local accounts',$true,'b')
    ,@('credssp-vulnerable','CredSSP encryption oracle Vulnerable','CredSSP Encryption Oracle Remediation .*= 2',$true,'b')
    ,@('spooler-rpc-privacy-off','Spooler RPC privacy off','Print Spooler RPC packet privacy',$true,'b')
    ,@('early-launch-all','Boot-start driver policy loads all drivers','Boot-start driver policy loads ALL drivers',$true,'b')
    ,@('kerberos-des','Kerberos allows DES','Kerberos allows DES',$false,'b')
    ,@('malware-exclusion','Defender exclusion for an unsigned program in System32','Defender excludes one specific program: C:\\Windows\\system32\\rvlkl\.exe',$true,'b')
    ,@('svc-failure-command','Service failure command (persistence)',"Service failsvc runs 'C:\\Users\\Public\\evil\.exe' when it fails",$false,'b')
    ,@('svc-weak-perms','Service Users can reconfigure','Service weaksvc: Users may change its config',$false,'b')
    ,@('lsa-security-package','LSA security package (mimilib)',"LSA Security Packages .*contains 'mimilib'",$false,'b')
    ,@('netsh-helper','Netsh helper DLL','Netsh helper evilhelper loads C:\\Users\\Public\\evilhelper\.dll',$true,'b')
    ,@('time-provider','W32Time provider DLL','Time provider EvilTime loads C:\\Users\\Public\\eviltime\.dll',$false,'b')
    ,@('print-monitor','Print monitor DLL','Print monitor EvilMon loads C:\\Users\\Public\\evilmon\.dll',$false,'b')
    ,@('ie-esc-off','IE Enhanced Security Configuration off','IE Enhanced Security Configuration is OFF for Administrators',$true,'b')
    ,@('dep-optin','DEP OptIn on a server','DEP is OptIn \(Windows Server default is OptOut',$true,'b')
    ,@('iis-debug-config','ASP.NET debug=true',"Site 'Default Web Site': ASP\.NET debug=true",$false,'b')
    ,@('iis-debug-config','ASP.NET customErrors Off',"Site 'Default Web Site': customErrors mode=Off",$false,'b')
    ,@('iis-debug-config','Handlers allow Write + Script',"Site 'Default Web Site': handler permissions are",$false,'b')
    ,@('ftp-anyone-write','FTP lets everyone write',"FTP site 'CI FTP' lets '\*' WRITE",$false,'b')
    ,@('lgpo-planted','Local Group Policy allows printing over HTTP','Printing over HTTP allowed\s+= 0',$true,'b')
    ,@('lgpo-planted','Local Group Policy turns off cloud protection','Policy turns off cloud-delivered protection',$true,'b')
    ,@('credential-dump-file','AD database copy in a user folder','Credential dump or AD/registry database copy .*C:\\Users\\Public\\ntds\.dit',$false,'f')
)
Rec 'No false positive' 'lsass-hosted services (EFS, KeyIso, VaultSvc) not flagged as swapped' (-not (Has $before 'Service (EFS|KeyIso|VaultSvc) has a ServiceDll'))
Rec 'No false positive' 'Only the planted service has weak permissions' (-not (Has $before '^\[!\] Service (?!weaksvc:)\S+: .* may (change its config|change its permissions|take ownership|do anything|write it|delete it)'))
Rec 'No false positive' 'Only the planted service has a failure command' (-not (Has $before '^\[!\] Service (?!failsvc )\S+ runs .* when it fails'))
Rec 'No false positive' 'Windows netsh helpers, time providers and print monitors not flagged' (-not (Has $before '^\[!\] (Netsh helper (?!evilhelper)|Time provider (?!EvilTime)|Print monitor (?!EvilMon))'))
Rec 'No false positive' 'Windows LSA packages not flagged' (-not (Has $before "^\[!\] LSA (Security|Authentication) Packages .*contains '(?!mimilib')"))
Rec 'No false positive' 'IIS native modules from inetsrv not flagged' (-not (Has $before '^\[!\] IIS global module'))
Rec 'No false positive' 'Server 2022 gate lets a server run Audit.ps1' (Has $before 'DONE: \d+ \[!\] findings')
if (Planted 'engine-magistrate') { Rec 'No false positive' 'Magistrate scoring engine never gets [!]' (-not (Has $before '^\[!\].*Magistrate')) }
if (Planted 'engine-aeacus') {
    Rec 'No false positive' 'Scoring engine service reported as leave-alone' (Has $before 'CSSClient .*scoring engine: leave it alone')
    Rec 'No false positive' 'Scoring engine never gets [!]' (-not (Has $before '^\[!\].*(phocus|CSSClient)'))
}
if (Planted 'engine-custom') { Rec 'No false positive' 'Engine in C:\Scoring: reported as leave-alone, never [!]' ((Has $before 'Scoring Engine .*scoring engine: leave it alone') -and -not (Has $before '^\[!\].*C:\\Scoring\\')) }
foreach ($d in $detect) {
    $key, $desc, $rx, $fixed, $src = $d
    if (-not (Planted $key)) { Rec 'Audit detects' $desc $null "not planted ($key)"; continue }
    if ($src -eq 'f') {
        if (-not $fullDone) { Rec 'Audit detects' $desc $null 'full file scan did not finish in its time limit'; continue }
        Rec 'Audit detects' $desc (Has $full $rx)
    } else { Rec 'Audit detects' $desc (Has $before $rx) }
    if ($fixed) { Rec 'Fixed afterwards' $desc (-not (Has $after $rx)) 'not reported by Audit after Users+Harden' }
}

# ---------------------------------------------------------------- 2. Users.ps1 real state
$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { ($_.Name -split '\\')[-1] })
function U([string]$n) { Get-LocalUser -Name $n -ErrorAction SilentlyContinue }
if (Planted 'user-lookalike') {
    Rec 'Users.ps1' 'Renamed-looking user mr.stevenson NOT deleted' ([bool](U 'mr.stevenson'))
    Rec 'Users.ps1' 'stanley.stevenson NOT auto-created (looks like mr.stevenson)' (-not (U 'stanley.stevenson'))
}
if (Planted 'user-magistrate') {
    Rec 'No false positive' 'Scoring engine account magistrate not deleted by Users.ps1' ([bool](U 'magistrate'))
    Rec 'No false positive' 'Scoring engine account magistrate untouched by Harden (password still never expires)' ((U 'magistrate') -and $null -eq (U 'magistrate').PasswordExpires)
}
if (Planted 'user-mailenable') {
    Rec 'No false positive' 'MailEnable account IME_USER not deleted by Users.ps1' ([bool](U 'IME_USER'))
    Rec 'No false positive' 'MailEnable account IME_USER untouched by Harden (password still never expires)' ((U 'IME_USER') -and $null -eq (U 'IME_USER').PasswordExpires)
}
$ur = Read-Report out\users-roles.txt
Rec 'Users.ps1' 'name:password lines understood, "Competition Guidelines" is not a person' (Has $ur 'README: 2 admins, 0 standard users')
Rec 'Users.ps1' 'README without user names: explains, and offers nobody for deletion' (("$($ur -join ' ')" -match 'NOT offered\s+for deletion') -and (Has $ur '\[!\] hacker ') -and -not (Has $ur 'ASKED: .*Delete')) ((@($ur | Where-Object { $_ -match 'ASKED: .*Delete' }) | Select-Object -First 2) -join ' | ')
$ua = Read-Report out\users-apply.txt
Rec 'Users.ps1' 'Every change was checked, none FAILED' ((Has $ua '[1-9]\d* change\(s\) made\. ') -and -not (Has $ua 'FAILED')) ((@($ua | Where-Object { $_ -match 'FAILED' }) | Select-Object -First 2) -join ' | ')
Rec 'Users.ps1' 'README comment lines not created as users' (-not (Get-LocalUser | Where-Object { $_.Name -match '[()?]|Ian' }))
Rec 'Users.ps1' 'carol (name followed by a comment) kept and enabled' ([bool](U 'carol') -and (U 'carol').Enabled)
if (Planted 'user-hacker-admin')   { Rec 'Users.ps1' 'Unauthorized admin "hacker" deleted' (-not (U 'hacker')) }
if (Planted 'user-svc$-hidden')    { Rec 'Users.ps1' 'Hidden user "svc$" deleted' (-not (U 'svc$')) }
$rec = @(Get-ChildItem ([Environment]::GetFolderPath('Desktop')) -Filter 'CP-Accounts-*.txt' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName })
if (Planted 'user-hacker-admin')   { Rec 'Users.ps1' 'Name, SID and groups of "hacker" written down first' ((Has $rec 'Name\s+: hacker') -and (Has $rec 'SID\s+: S-1-5-21-') -and (Has $rec 'Groups\s+: .*Admin')) }
if (Planted 'user-akim-admin')     { Rec 'Users.ps1' '"akim" kept but no longer an admin' ((U 'akim') -and ($admins -notcontains 'akim')) }
if (Planted 'user-akim-admin')     { Rec 'Users.ps1' '"akim" (was only in Administrators) is in Users now' ([bool](Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object { $_.Name -like '*\akim' })) }
if (Planted 'user-mlee-notadmin')  { Rec 'Users.ps1' 'README admin "mlee" made an admin' ($admins -contains 'mlee') }
if (Planted 'user-carol-disabled') { Rec 'Users.ps1' 'Authorized user "carol" enabled' ([bool](U 'carol').Enabled) }
Rec 'Users.ps1' 'Missing user "bwong" created' ([bool](U 'bwong'))
Rec 'Users.ps1' "Current user $env:USERNAME still enabled and admin" ([bool](U $env:USERNAME).Enabled -and ($admins -contains $env:USERNAME))
$pwFolder = Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Filter 'CP-Recovery-*' -Directory | Sort-Object CreationTime -Descending | Select-Object -First 1
if ($pwFolder) {
    $names = @(Get-ChildItem -LiteralPath $pwFolder.FullName -Filter '*.xml' | ForEach-Object {
        $record = Import-Clixml -LiteralPath $_.FullName -ErrorAction Stop
        if ($record -isnot [Management.Automation.PSCredential] -or $record.Password.Length -lt 20) { throw 'Bad encrypted recovery record' }
        $record.UserName
    })
    Rec 'Users.ps1' 'Encrypted recovery records read back, current user excluded' ($names.Count -eq 4 -and ($names -contains 'mlee') -and ($names -contains 'akim') -and ($names -contains 'carol') -and ($names -contains 'bwong') -and ($names -notcontains $env:USERNAME))
} else { Rec 'Users.ps1' 'Private recovery folder available' $false }
$preU = @(Get-Content out\snap-pre-users.txt); $postU = @(Get-Content out\snap-post-users.txt)
$diffU = @(Compare-Object $preU $postU)
Rec 'Users.ps1' 'Dry run changed nothing' ($diffU.Count -eq 0) (($diffU | Select-Object -First 5 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ')

# ---------------------------------------------------------------- 3. Harden.ps1 real state
$codes = @(Get-Content out\codes.txt -ErrorAction SilentlyContinue)
foreach ($c in @('Harden.ps1', 'harden-1'), @('Harden.ps1', 'harden-2'), @('Cleanup.ps1', 'cleanup')) { Rec $c[0] "Exit code 0 ($($c[1]))" ($codes -contains "$($c[1]) 0") ((@($codes -match "^$($c[1]) ")) -join ', ') }
Rec 'Audit detects' 'Shows what the web site answers' (Has $after "\[ok\] Site 'Default Web Site' answers http://localhost:80/: 200")
Rec 'Harden.ps1' 'Web site checked before and after, and still works' ((Has (Read-Report out\harden-1.txt) 'web site Default Web Site http://localhost:80/ returned 200 before, 200 now') -and -not (Has (Read-Report out\harden-1.txt) 'FAILED:.*after recycle'))
# only the service's own values: Windows itself changes the subkeys while the firewall runs
function Top-Key([string]$f) { $on = $false; foreach ($l in Get-Content $f) { if ($l -like '`[*') { if ($on) { break }; $on = $true }; if ($on) { $l } } }
$ms = @(Top-Key out\mpssvc-stock.reg); $ma = @(Top-Key out\mpssvc-after.reg); $md = @(Compare-Object $ms $ma)
Rec 'Harden.ps1' 'Damaged firewall service rebuilt exactly as Windows had it' ((Has (Read-Report out\harden-2.txt) 'MpsSvc was damaged \(ImagePath, Type') -and $ms.Count -gt 20 -and $md.Count -eq 0) (($md | Select-Object -First 4 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ')
# the same entries in another order mean the same thing, so sort them first
function Sort-Sddl([string]$l) { ($l -split '\(', 2)[0] + ((([regex]::Matches($l, '\([^)]*\)') | ForEach-Object { $_.Value }) | Sort-Object) -join '') }
$es = @(Get-Content out\evkey-stock.txt | ForEach-Object { Sort-Sddl $_ }); $ea = @(Get-Content out\evkey-after.txt | ForEach-Object { Sort-Sddl $_ })
Rec 'Harden.ps1' 'Event Log registry key opened again exactly as Windows had it' ((Has (Read-Report out\harden-2.txt) 'Event Log registry key was closed') -and ($es -join '|') -eq ($ea -join '|')) "stock $($es -join ' ## ') after $($ea -join ' ## ')"
$fs = @(Get-Content out\mpskey-stock.txt | ForEach-Object { Sort-Sddl $_ }); $fa = @(Get-Content out\mpskey-after.txt | ForEach-Object { Sort-Sddl $_ })
Rec 'Harden.ps1' "Firewall service's registry key opened again exactly as Windows had it" ((Has (Read-Report out\harden-2.txt) "firewall's service MpsSvc was closed") -and $fs.Count -eq 3 -and ($fs -join '|') -eq ($fa -join '|')) "stock $($fs -join ' ## ') after $($fa -join ' ## ')"
Rec 'No false positive' "Clean registry keys of the firewall's services are left alone" (-not (Has (Read-Report out\harden-dryrun.txt) 'registry key of the firewall.s service') -and -not (Has (Read-Report out\harden-1.txt) 'registry key of the firewall.s service'))
Rec 'Harden.ps1' 'undo-registry.ps1 puts the old permissions of a key back' ((Has (Read-Report out\undo-key\said.txt) 'restored the permissions of HKLM:\\SYSTEM\\CurrentControlSet\\Services\\MpsSvc') -and (Has (Read-Report out\mpskey-closed.txt) 'still read it: False'))
$kept = @(Get-Content out\mpskey-saved.txt -ErrorAction SilentlyContinue); $was = @(Get-Content out\undo-key\key-MpsSvc-before.txt)
Rec 'Harden.ps1' 'The old permissions of the closed key are saved for the undo' ($kept.Count -eq 2 -and $kept[0] -eq $was[0] -and (Sort-Sddl $kept[1]) -eq (Sort-Sddl $was[1])) "$kept"
Rec 'Harden.ps1' 'Leaves no helper task behind' (-not (Get-ScheduledTask | Where-Object { $_.TaskName -like 'CP-Harden-*' }))
if (Planted 'site-old-password') {
    Restart-WebAppPool CI_OldPw; Start-Sleep 3
    $code = try { (Invoke-WebRequest http://localhost:8086/ -UseBasicParsing).StatusCode } catch { $_.Exception.Message }
    Rec 'Harden.ps1' 'Site that signs in with a 90-day-old password still works after the 60-day limit' ("$code" -eq '200') "$code"
    $wu = U 'webuser'; $wuFlag = (Get-CimInstance Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='webuser'").PasswordExpires
    Rec 'Harden.ps1' 'The old password really has a new date, and can expire again' ($wu.PasswordLastSet -gt (Get-Date).AddDays(-1) -and $wuFlag) "date $($wu.PasswordLastSet), can expire: $wuFlag"
    Rec 'Harden.ps1' 'Says that the 60 days of the old password start today' ("$((Read-Report out\harden-1.txt) -join ' ')" -match 'webuser \(the web site CI OldPw\): the password was older than the new\s+60-day\s+limit, so its 60\s+days\s+start\s+today')
    $h0 = Read-Report out\harden-held.txt; $held = Get-Content out\held.json -Raw | ConvertFrom-Json
    Rec 'Harden.ps1' 'Without -ReviewedPasswordAge: only the maximum age is held back, and webuser is named' ($held.Exit -eq 2 -and (Has $h0 'webuser \(the web site CI OldPw\)') -and (Has $h0 'HELD BACK: maximum password age') -and @($h0 | Where-Object { $_ -match 'HELD BACK: ' }).Count -eq 1) "exit $($held.Exit)"
    Rec 'Harden.ps1' 'Without -ReviewedPasswordAge: the rest of the policy is set, the password untouched' ($held.MinLength -eq 14 -and $held.MaxAge -eq $held.MaxAgeBefore -and $held.PasswordAge -eq $held.PasswordAgeBefore) "$($held | ConvertTo-Json -Compress)"
    Rec 'Harden.ps1' 'Ordinary old passwords are not given a new start' (-not (Has (Read-Report out\harden-1.txt) '(akim|carol|mlee|bwong|IME_USER) \(.*its 60 days start today'))
    Rec 'Audit detects' 'Web site signs visitors in as a normal user' (Has $before "\[!\] Site 'CI OldPw' signs every visitor in as the account 'webuser'")
    Rec 'Users.ps1' 'Account a web site uses is not offered for deletion' ((Has (Read-Report out\users-apply.txt) '\[\?\] webuser is used by the web site CI OldPw') -and [bool](U 'webuser'))
}
Rec 'Harden.ps1' '-MinPasswordLength 10 is used' (Has (Read-Report out\harden-dryrun.txt) 'length 10, history')
if (Planted 'user-blankpw') { Rec 'Harden.ps1' 'User with a blank password: password now expires' ([bool](Get-CimInstance Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='blankpw'").PasswordExpires) }
$preD = @(Get-Content out\snap-pre-dry.txt); $postD = @(Get-Content out\snap-post-dry.txt)
$diffD = @(Compare-Object $preD $postD)
Rec 'Harden.ps1' 'Dry run changed nothing' ($diffD.Count -eq 0) (($diffD | Select-Object -First 5 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ')

for ($i = 1; $i -le 4 -and -not (Test-Path "$env:TEMP\verify.inf"); $i++) { $so = secedit /export /cfg "$env:TEMP\verify.inf"; if (-not (Test-Path "$env:TEMP\verify.inf")) { Write-Host "secedit export, try ${i}: exit $LASTEXITCODE $(($so | Where-Object { "$_".Trim() }) -join ' ')"; Start-Sleep 15 } }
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
$auditCheck = Join-Path $env:TEMP "verify-audit-$([guid]::NewGuid()).csv"
auditpol /backup /file:$auditCheck | Out-Null
$exportOk = $LASTEXITCODE -eq 0
$allAudit = @(Get-Content -LiteralPath $auditCheck | Where-Object { $_ -match '^[^,]*,(?!S-1-)[^,]*,.*\{[\da-f-]{36}\},.*,[0123]\s*$' })
$noAud = @($allAudit | Where-Object { $_ -notmatch ',3\s*$' })
Rec 'Harden.ps1' 'Every audit subcategory audits Success and Failure' ($exportOk -and $allAudit.Count -gt 0 -and $noAud.Count -eq 0) "$($noAud.Count) incomplete"
Remove-Item -LiteralPath $auditCheck -Force -ErrorAction SilentlyContinue

function RegVal([string]$p, [string]$n) { $k = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue; if ($k) { $k.GetValue($n, $null) } }
Rec 'Harden.ps1' 'Kerberos: AES only' ((RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes') -eq 2147483640)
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
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','RestrictDriverInstallationToAdministrators',1)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','NoWarningNoElevationOnInstall',0)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient','EnableMulticast',0)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging','EnableModuleLogging',1)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','ForceGuest',0)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictRemoteSAM','O:BAG:BAD:(A;;RC;;;BA)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager','SafeDllSearchMode',1)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','AllowInsecureGuestAuth',0)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','NullSessionShares','')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters','DisableIPSourceRouting',2)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','fAllowUnsolicited',0)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','LocalAccountTokenFilterPolicy',0)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters','AllowEncryptionOracle',0)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Print','RpcAuthnLevelPrivacyEnabled',1)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch','DriverLoadPolicy',3)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers','DisableWebPnPDownload',1)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System','DontDisplayNetworkSelectionUI',1)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service','DisableRunAs',1)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security','MaxSize',196608)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System','MaxSize',32768)
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers','DisableHTTPPrinting',1)
)
foreach ($r in $regChecks) {
    $v = RegVal $r[0] $r[1]
    $vs = if ($null -eq $v) { '' } else { [string]$v }   # an empty REG_MULTI_SZ comes back as "nothing", which [string] leaves as $null
    Rec 'Harden.ps1' ("{0} = {1}" -f $r[1], $r[2]) ($vs -eq [string]$r[2]) "is '$vs'"
}
if (Planted 'autologon') {
    Rec 'Harden.ps1' 'Plain-text DefaultPassword removed' ($null -eq (RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword'))
    Rec 'Harden.ps1' 'AutoAdminLogon = 0' ("$(RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')" -eq '0')
}
if (Planted 'winrm-basic') { Rec 'Harden.ps1' 'WinRM Basic auth and unencrypted traffic off' (((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic') -eq 0) -and ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic') -eq 0)) }
if (Planted 'defender-ignore-severe') {
    Rec 'Harden.ps1' 'Ignore-severe-threats policy removed' ($null -eq (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction' '5'))
    Rec 'Harden.ps1' 'High threat default action no longer Allow' ((Get-MpPreference).HighThreatDefaultAction -notin 6, 9) "is $((Get-MpPreference).HighThreatDefaultAction)"
}
if (Planted 'mpssvc-depends-sense') { Rec 'Harden.ps1' 'Planted MpsSvc dependency removed, Windows ones kept' ((@((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc').GetValue('DependOnService')) -notcontains 'Sense') -and (@((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc').GetValue('DependOnService')) -contains 'mpsdrv')) }
Rec 'No false positive' 'Normal service logon accounts not flagged' (-not (Has $before 'Service (BFE|EventLog|WinDefend|Dnscache|wuauserv) logs on as'))
if (Planted 'tool-missing-taskmgr') { Rec 'Harden.ps1' 'Missing taskmgr.exe restored with sfc' (Test-Path "$env:windir\System32\taskmgr.exe") }
$ifeoK = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
if (Planted 'rdp-shadow') { Rec 'Harden.ps1' 'RDP shadowing off' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'Shadow') -eq 0) }
if (Planted 'firefox-no-updates') { $fp = Get-Content 'C:\Program Files\Mozilla Firefox\distribution\policies.json' -Raw; Rec 'Harden.ps1' 'Firefox updates on again, its other policies untouched' ($fp -match '"DisableAppUpdate": false' -and $fp -match '"DisableTelemetry": true') $fp.Trim() }
if (Planted 'ifeo-mmc') {
    Rec 'Harden.ps1' 'Hijack of mmc.exe removed, Process Explorer left alone' ($null -eq (RegVal "$ifeoK\mmc.exe" 'Debugger') -and (RegVal "$ifeoK\taskmgr.exe" 'Debugger') -like '*procexp64*')
    $ab = @(Get-Content out\audit-before.txt); $s0 = @($ab | Select-String 'BROKEN TOOLS \(fix' | Select-Object -First 1).LineNumber; $s1 = @($ab | Select-String 'USER AUDITING  \(' | Select-Object -First 1).LineNumber
    $part = @($ab[($s0)..($s1 - 1)])
    Rec 'Audit detects' 'Hijacked tool stands in the BROKEN TOOLS part, once, with the planted file' ((Has $part 'mmc\.exe is HIJACKED') -and (Has $part 'CPHijack\\mmchost\.bat stays on the disk') -and -not (Has $part 'taskmgr\.exe is HIJACKED') -and -not (Has $ab '^\[!\] IFEO debugger: mmc') -and (Has $ab 'IFEO debugger: mmc\.exe .*see BROKEN TOOLS'))
    Rec 'Audit detects' 'After Harden the management tools are no longer reported' (-not (Has @(Get-Content out\audit-after.txt) 'mmc\.exe is HIJACKED'))
}
if (Planted 'ifeo-utilman') { Rec 'Harden.ps1' 'IFEO debugger on utilman.exe removed' ($null -eq (RegVal "$ifeoK\utilman.exe" 'Debugger')) }
if (Planted 'sethc-replaced') { Rec 'Harden.ps1' 'sethc.exe restored by sfc (no longer a copy of cmd.exe)' ((Get-FileHash "$env:windir\System32\sethc.exe").Hash -ne (Get-FileHash "$env:windir\System32\cmd.exe").Hash) }
if (Planted 'malware-exclusion') {
    $mpNow = Get-MpPreference
    Rec 'Harden.ps1' 'Defender exclusions for unsigned rvlkl.exe removed (path and process)' ((@($mpNow.ExclusionPath) -notcontains "$env:windir\System32\rvlkl.exe") -and (@($mpNow.ExclusionProcess) -notcontains "$env:windir\System32\rvlkl.exe")) "path: $($mpNow.ExclusionPath -join '; ') process: $($mpNow.ExclusionProcess -join '; ')"
}
if (Planted 'exclusion-whole-drive') { Rec 'Harden.ps1' 'Whole-drive C:\ Defender exclusion removed' (@((Get-MpPreference).ExclusionPath) -notcontains 'C:\') }
if (Planted 'text-secrets') { Rec 'Audit detects' 'Order numbers are not taken for card numbers' (-not (Has $before 'orders\.txt')) }
if (Planted 'vbs-ms-task') { Rec 'Audit detects' 'Windows'' own script task (GatherNetworkInfo) is not reported' (-not (Has $before 'GatherNetworkInfo')) }
if (Planted 'dfs-namespace') { Restart-Service Dfs -Force -ErrorAction SilentlyContinue; $df = Get-Service Dfs; Rec 'Harden.ps1' 'DFS Namespace starts without Remote Registry' ($df.Status -eq 'Running' -and $df.StartType -eq 'Automatic' -and (Get-Service RemoteRegistry).Status -eq 'Stopped') "$($df.StartType)/$($df.Status)" }
if (Planted 'remote-registry-on') { $rr = Get-Service RemoteRegistry; Rec 'Harden.ps1' 'Remote Registry stopped and disabled' ($rr.StartType -eq 'Disabled' -and $rr.Status -eq 'Stopped') "$($rr.StartType)/$($rr.Status)" }
if (Planted 'ie-esc-off') { Rec 'Harden.ps1' 'IE ESC on for admins and users' (((RegVal 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled') -eq 1) -and ((RegVal 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled') -eq 1)) }
if (Planted 'dns-gqbl-off') { Rec 'Harden.ps1 (DNS block)' 'Global query block list back on' ([bool](Get-DnsServerGlobalQueryBlockList).Enable) }
if (Planted 'lgpo-planted') {
    # Harden ends with gpupdate /force, so these only hold if Harden also fixed the local Registry.pol
    Rec 'Harden.ps1 (local GPO)' 'Printing over HTTP still off after Harden''s own gpupdate' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting') -eq 1) "is $(RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting')"
    Rec 'Harden.ps1 (local GPO)' 'Cloud protection policy stays removed after gpupdate' ($null -eq (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' 'SpynetReporting'))
    $lp = [IO.File]::ReadAllBytes("$env:windir\System32\GroupPolicy\Machine\Registry.pol")
    $lpText = [Text.Encoding]::Unicode.GetString($lp, 8, $lp.Length - 8)
    Rec 'Harden.ps1 (local GPO)' 'Local Registry.pol no longer holds SpynetReporting' ($lpText -notmatch 'SpynetReporting')
    Rec 'Harden.ps1 (local GPO)' 'Local Registry.pol still a valid PReg file' ([Text.Encoding]::ASCII.GetString($lp, 0, 4) -eq 'PReg')
}
if (Planted 'netsh-helper') { Rec 'Harden.ps1' 'Planted netsh helper unregistered, Windows helpers kept' (($null -eq (RegVal 'HKLM:\SOFTWARE\Microsoft\NetSh' 'evilhelper')) -and @((Get-Item 'HKLM:\SOFTWARE\Microsoft\NetSh').GetValueNames()).Count -ge 5) "left: $(@((Get-Item 'HKLM:\SOFTWARE\Microsoft\NetSh').GetValueNames()) -join ', ')" }
Rec 'Harden.ps1' 'Firewall logs allowed connections too' (@(Get-NetFirewallProfile | Where-Object { "$($_.LogAllowed)" -ne 'True' }).Count -eq 0)
if (Planted 'mpssvc-account') { Rec 'Harden.ps1' 'MpsSvc logon account set back to LocalService' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc' 'ObjectName') -match '^(?i)NT AUTHORITY\\LocalService$') }
Rec 'No false positive' 'Clean MpsSvc dependencies (mpsdrv, bfe, nsi) not flagged' ((Planted 'mpssvc-depends-sense') -or -not (Has $before 'MpsSvc depends on'))
Rec 'Harden.ps1' 'SMB compression off (SMBGhost)' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'DisableCompression') -eq 1)
if (Get-Service DNS -ErrorAction SilentlyContinue) { Rec 'Harden.ps1' 'SIGRed workaround TcpReceivePacketSize = 0xFF00' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'TcpReceivePacketSize') -eq 0xFF00) }
if (Planted 'defender-exclude-ext') { Rec 'Harden.ps1' 'Extension exclusion for .exe removed' (@((Get-MpPreference).ExclusionExtension) -notcontains 'exe') "now: $((Get-MpPreference).ExclusionExtension -join ', ')" }
if (Planted 'defender-script-scan-policy') { Rec 'Harden.ps1' 'DisableScriptScanning policy removed' ($null -eq (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableScriptScanning')) }
if (Planted 'rdp-on') {
    Rec 'Harden.ps1' 'RDP requires secure RPC' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fEncryptRPCTraffic') -eq 1)
    Rec 'Harden.ps1' 'RDP SSL/TLS security layer' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'SecurityLayer') -eq 2)
    Rec 'Harden.ps1' 'RDP left on (only the README decides on/off)' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0)
}
if (Planted 'rdp-nla-policy-off') { Rec 'Harden.ps1' 'RDP NLA policy back on' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication') -eq 1) }
if (Planted 'fw-domain-off') { Rec 'Harden.ps1' 'GP firewall policy no longer turns Domain profile off' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' 'EnableFirewall') -eq 1) }
if (Planted 'defender-policy-off') { Rec 'Harden.ps1' 'DisableAntiSpyware policy removed' ($null -eq (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware')) }
if (Planted 'chrome-policy') {
    Rec 'Harden.ps1' 'Chrome Safe Browsing = 1' ((RegVal 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel') -eq 1)
    Rec 'Harden.ps1' 'Chrome blocks intrusive ads = 2' ((RegVal 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'AdsSettingForIntrusiveAdsSites') -eq 2)
}
$fw = @(Get-NetFirewallProfile | Where-Object { -not ($_.Enabled -eq 'True' -or $_.Enabled -eq $true) })
Rec 'Harden.ps1' 'Firewall on for all profiles' ($fw.Count -eq 0) (($fw | ForEach-Object Name) -join ', ')
$mp = Get-MpPreference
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
    Rec 'Harden.ps1' 'IIS custom error pages (site)' ("$(Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $site)" -eq 'Custom')
    Rec 'Harden.ps1' 'IIS custom error pages (server)' ("$(Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter /system.webServer/httpErrors -Name errorMode)" -eq 'Custom')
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
$fails = @($h1 | Where-Object { $_ -match 'FAILED' })
Rec 'Harden.ps1' 'No step reported FAILED' ($fails.Count -eq 0) (($fails | Select-Object -First 4) -join ' | ')
$redo = @($h2 | Where-Object { $_ -match '^\s+set HK' })
Rec 'Harden.ps1' 'Second run does not redo registry changes' ($redo.Count -eq 0) "$($redo.Count) re-set: $(($redo | Select-Object -First 3) -join ' | ')"

$bc = @($before | Where-Object { $_ -match '^\[!\]' }).Count; $ac = @($after | Where-Object { $_ -match '^\[!\]' }).Count
Rec 'Overall' 'Fewer [!] findings after Users + Harden' ($ac -lt $bc) "before $bc, after $ac"

# ---------------------------------------------------------------- 4. Cleanup.ps1
$c0 = Read-Report out\clean-0-before.txt; $c1 = Read-Report out\clean-1-preview.txt; $c2 = Read-Report out\clean-2-apply.txt; $c3 = Read-Report out\clean-3-undo.txt
$cp = Read-Report out\cleanup-preview.txt; $ca = Read-Report out\cleanup-apply.txt; $cu = Read-Report out\cleanup-undo.txt
function Diff($a, $b) { @(Compare-Object @($a) @($b)) }
function Short($d) { ($d | Select-Object -First 6 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ' }
$K = 'Cleanup.ps1'
$ran = $c0.Count -gt 50 -and $c2.Count -gt 50 -and (Has $ca 'change\(s\) made')
Rec $K 'Ran to the end' $ran
if ($ran) {
    $d = Diff $c0 $c1
    Rec $K 'Preview changed nothing and asked nothing' ($d.Count -eq 0 -and "$(Read-Report out\cleanup-preview-asked.txt)" -eq '0') (Short $d)
    Rec $K 'Nothing reported FAILED or SKIPPED' (-not (Has $ca 'FAILED:|SKIPPED ')) ((@($ca | Where-Object { $_ -match 'FAILED:|SKIPPED ' }) | Select-Object -First 4) -join ' | ')
    Rec $K 'A nonsense answer is refused and asked again' (Has $ca "did not understand '999,x'")
    Rec $K 'Misspelled -Keep word is reported' (Has $ca 'matched nothing here.*notaservice')
    $gone = @(
        ,@('cleanup-software', 'Program with a clicking uninstaller removed', '^program CPFake1 ')
        ,@('cleanup-software', 'Program with a silent uninstaller removed', '^program CPFake2 ')
        ,@('run-key', 'Run key "Updater" removed', '^run Updater = ')
        ,@('cleanup-startup', 'Run key with * and [ ] in its name removed', '^run Up\*date\[1\] = ')
        ,@('winlogon-shell', 'Winlogon Shell set back', '^winlogon Shell = .*up\.exe')
        ,@('task-updater', 'Task Updater deleted', '^task \\Updater$')
        ,@('task-ms-powershell', 'Task hidden under \Microsoft\ deleted', '^task \\Microsoft\\Windows\\Maintenance\\SysCheck$')
        ,@('task-shutdown', 'Shutdown task deleted', '^task \\Oxygen$')
        ,@('task-wininit', 'wininit task deleted', '^task \\MicrosoftEdgeUpdateTaskUserUA$')
        ,@('svc-backdoor', 'Backdoor service disabled', '^service backdoor (?!Disabled)')
        ,@('svc-psexec-style', 'PsExec-style service disabled', '^service ffUx (?!Disabled)')
        ,@('svc-swapped', 'Swapped service disabled', '^service fakemedic (?!Disabled)')
        ,@('share-everyone', 'Share Data no longer shared', '^share Data ')
        ,@('share-users-change', 'Share Data2: nobody broad can write', '^share Data2 .*Users:Allow:(Change|Full)')
        ,@('tool-nc', 'nc.exe moved', '^file C:\\Users\\Public\\nc\.exe (?!missing)')
        ,@('media-mp3', 'song.mp3 moved', '^file .*song\.mp3 (?!missing)')
        ,@('cleanup-files', 'Folder of 30 videos moved with one pick', '^videos 30$')
        ,@('root-file', 'C:\passwords.txt moved', '^file C:\\passwords\.txt (?!missing)')
        ,@('credential-dump-file', 'ntds.dit copy moved', '^file .*ntds\.dit (?!missing)')
        ,@('hidden-anydesk', 'Hidden AnyDesk.exe moved', '^file .*AnyDesk\.exe (?!missing)')
        ,@('iis-weak', 'phpinfo page and web shell moved', '^file .*(phpinfo\.php|shell\.aspx) (?!missing)')
        ,@('cleanup-startup', 'Startup folder script moved', '^file .*update\.bat (?!missing)')
        ,@('cleanup-nsis', 'NSIS program (CCleaner style) removed without clicking', '^program CPFake3 ')
        ,@('cleanup-leftover', 'Task that runs a hidden script deleted', '^task \\CPLeftover$')
        ,@('cleanup-leftover', 'The script that task ran moved too', '^file .*cpsvc\\run\.bat (?!missing)')
        ,@('cleanup-keylogger', 'Keylogger shortcut moved', '^file .*StartUp\\rvlkl\.lnk (?!missing)')
        ,@('cleanup-keylogger', 'The keylogger in System32 moved too', '^file .*System32\\rvlkl\.exe (?!missing)')
        ,@('cleanup-toolzip', 'John the Ripper archive moved', '^file .*john-1\.9\.0.*\.zip (?!missing)')
        ,@('wmi-persistence', 'WMI trigger deleted (consumer)', '^wmi CommandLineEventConsumer EvilConsumer')
        ,@('wmi-persistence', 'WMI trigger deleted (filter)', '^wmi __EventFilter EvilFilter')
        ,@('wmi-persistence', 'WMI trigger deleted (binding)', '^wmi __FilterToConsumerBinding .*EvilConsumer')
        ,@('fake-ms-task', 'Fake task inside \Microsoft\Windows\ deleted', '^task \\Microsoft\\Windows\\Windows Error Reporting\\KernelReportingCI')
        ,@('text-secrets', 'Text file with card numbers moved', '^file .*unimportant\.txt (?!missing)')
        ,@('text-secrets', 'Text file with a password moved', '^file .*groceries\.txt (?!missing)')
        ,@('cleanup-nsis', 'What the uninstaller left behind moved too', '^file .*left-behind\.txt (?!missing)')
        ,@('vbs-ms-task', 'Task that starts a .vbs file deleted', '^task \\Microsoft\\Windows\\Time Zone\\SynchronizeCI')
        ,@('missed-points', 'hosts: blocked Firefox update names removed (file was read-only)', '^hosts .*aus5\.mozilla')
        ,@('missed-points', 'Firewall rule that opens every port turned off', '^fwrule Town Watch Helper True')
        ,@('missed-points', 'Web folder: everyone can no longer write', '^acl C:\\inetpub\\oldpw .*\(A;OICI;FA;;;WD\)')
        ,@('missed-points', 'Planted PowerShell profile moved', '^file .*PowerShell_profile\.ps1 (?!missing)')
        ,@('ssh-settings', 'sshd_config: PermitRootLogin yes changed', '^ssh sshd_config PermitRootLogin yes')
        ,@('ssh-settings', 'sshd_config: PermitUserEnvironment changed', '^ssh sshd_config PermitUserEnvironment yes')
        ,@('ssh-settings', 'sshd_config: Everyone can no longer change it', '^acl sshd_config .*;;;WD\)')
        ,@('filezilla', 'FileZilla: whole drive no longer shared', '^filezilla .*tvfs_path="/sys"')
        ,@('filezilla', 'FileZilla: encryption required', '^filezilla <tls_mode>0')
        ,@('loose-john', 'John the Ripper folder in Program Files moved', '^file .*john-avx\.exe (?!missing)')
        ,@('goose-task', 'Task for a foreign program in the Windows folder deleted', '^task \\HealthScanCI$')
        ,@('loose-miner', 'Coin miner folder in Program Files moved', '^file .*XMRigCI\\xmrig\.exe (?!missing)')
        ,@('ssh-settings', 'SSH key removed', '^ssh administrators_authorized_keys .*svc-mgmt')
        ,@('ftp-anonymous', 'FTP anonymous login off', '^ftp anonymous True')
        ,@('ftp-anyone-write', 'FTP: everyone can no longer write', '^ftp rule Allow \* .*Write')
        ,@('ftp-ssl-optional', 'FTP encryption required', '^ftp (control|data)ChannelPolicy SslAllow')
        ,@('ftp-ssl-optional', 'FTP logging on', '^ftp logging False')
    )
    foreach ($g in $gone) {
        if (-not (Planted $g[0])) { Rec $K $g[1] $null "not planted ($($g[0]))"; continue }
        Rec $K $g[1] ((Has $c0 $g[2]) -and -not (Has $c2 $g[2])) $(if (-not (Has $c0 $g[2])) { 'was not there before Cleanup ran' })
    }
    Rec $K 'Print Spooler stopped and disabled' ((Has $c0 '^service Spooler Auto') -and (Has $c2 '^service Spooler Disabled'))
    $msiName, $msiId = "$(Read-Report out\cleanup-msi.txt)" -split '\|'
    if ($msiId) { Rec $K "Real MSI program uninstalled silently" (-not (Has $c2 ([regex]::Escape("program $msiId ")))) $msiName } else { Rec $K 'Real MSI program uninstalled silently' $null 'no suitable MSI program on this image' }
    # What must NOT happen
    Rec $K 'Services in -Keep (iis, ftp) untouched' (-not (Diff @($c0 -match '^service (W3SVC|FTPSVC|WMSVC) ') @($c2 -match '^service (W3SVC|FTPSVC|WMSVC) ')).Count)
    Rec $K 'File in a -Keep folder untouched' (Has $c2 '^file C:\\Shares\\Training\\lesson\.mp3 (?!missing)')
    Rec $K 'Files inside an unshared folder untouched' (Has $c2 '^file C:\\Data\\keep\.txt (?!missing)')
    Rec $K 'Share Data2 still opens (read-only)' (Has $c2 '^share Data2 .*:Allow:Read')
    Rec $K 'Forensics file never offered' (-not (Has ($cp + $ca) 'Forensics passwords'))
    Rec $K 'A folder of 30 videos is one line, and flagged' (@($cp | Where-Object { $_ -match '\[!\].*\\Public\\Videos\\ ' }).Count -eq 1 -and -not (Has $cp 'clip7\.mp4'))
    $long = @($cp | Where-Object { $_ -match '^\s*\d+ \[[!?]\]' }).Count
    Rec $K 'Lists stay short enough to read (under 250 lines in all)' ($long -lt 250) "$long lines"
    Rec $K 'Signed Microsoft services in odd folders not flagged (Azure agent)' (-not (Has $cp '\[!\] (RdAgent|WindowsAzureGuestAgent) '))
    Rec $K 'Scoring engines never offered' (-not (Has ($cp + $ca) '\[[!?]\].*(phocus|CSSClient|magistrate|Scoring Engine|C:\\Scoring\\)'))
    if (Planted 'engine-custom') { Rec $K 'An unknown engine in C:\Scoring is recognised and left alone' ((Has $cp 'leave alone: Scoring Engine .*SCORING ENGINE') -and (Has $c2 '^service Scoring Engine Manual') -and (Has $c2 '^file C:\\Scoring\\points_lose\.mp3 (?!missing)')) }
    if (Planted 'cleanup-keylogger') { Rec $K 'Keylogger, tool archive and web shell are flagged [!], not just [?]' ((Has $cp '\[!\] .*rvlkl\.lnk') -and (Has $cp '\[!\] .*john-1\.9') -and (Has $cp '\[!\] .*shell\.aspx')) }
    if (Planted 'cleanup-leftover') { Rec $K 'Shows what the hidden script does before asking' (Has $cp 'cp-leftover-marker') }
    if (Planted 'goose-task') { Rec $K 'Task for a foreign program in the Windows folder is [!]' (Has $cp '\[!\] \\HealthScanCI') }
    if (Planted 'filezilla') { Rec $K 'FileZilla: the README folder stays shared' (Has $c2 'filezilla .*tvfs_path="/readme"') }
    if (Planted 'ssh-settings') { Rec $K 'SSH welcome text is neutral now, and comes back with UNDO' ((@($c0 -match 'ci-banner') -join '') -ne (@($c2 -match 'ci-banner') -join '') -and (@($c0 -match 'ci-banner') -join '') -eq (@($c3 -match 'ci-banner') -join '')) }
    if (Planted 'cleanup-nsis') { Rec $K 'NSIS uninstall never opened a window to click' (-not (Has $ca 'CP Fake CCleaner (opened its own|did not finish)')) }
    if (Planted 'missed-points') {
        Rec $K 'Web sites still answer after the folder fix' ((Has $c2 '^site 80 200') -and (Has $c2 '^site 8086 200')) ((@($c2 -match '^site ')) -join ' | ')
        Rec $K 'HTTPS added and answers' ((Has $ca 'done: Default Web Site: HTTPS on port 443') -and (Has $c2 '^https \*:443:'))
        Rec $K 'hosts: names of this computer and -Keep names left alone' ((Has $c2 '^hosts 127\.0\.0\.1 mewebmail\.localhost') -and (Has $c2 '^hosts 127\.0\.0\.1 readme-needs') -and -not (Has $cp '\[[!?]\] .*(mewebmail|readme-needs)'))
        Rec $K 'hosts: a redirected Windows Update name is [!], an inside name only [?]' ((Has $cp '\[!\] 10\.6\.6\.6  windowsupdate') -and (Has $cp '\[\?\] 10\.0\.0\.9  printer\.corp'))
        Rec $K 'Firewall: a rule for a program that is gone is only [?], a README port is kept' ((Has $cp '\[\?\] Old Game Server') -and (Has $cp 'keep: README web 80') -and (Has $c2 '^fwrule Old Game Server True'))
        Rec 'Harden.ps1' '.cmd files run again' ((Get-Item 'HKLM:\SOFTWARE\Classes\cmdfile\shell\open\command').GetValue('') -eq '"%1" %*')
        $pj = @(Get-Content 'C:\Users\Public\AppData\Roaming\Mozilla\Firefox\Profiles\ci.default\prefs.js')
        Rec 'Harden.ps1' 'Firefox warnings back on, other Firefox settings untouched' ($pj.Count -eq 2 -and (Has $pj 'startup\.homepage') -and (Has $pj 'OCSP\.enabled", 1')) ($pj -join ' | ')
        Rec 'Harden.ps1' 'IIS refuses double-escaped addresses' ("$((Get-WebConfigurationProperty -Filter /system.webServer/security/requestFiltering -Name allowDoubleEscaping -PSPath 'IIS:\Sites\CI OldPw').Value)" -eq 'False')
    }
    Rec $K 'Says to run Harden again after removing a task or service that ran by itself' (Has $ca 'You removed a task or service that ran by itself')
    Rec $K 'Built-in Windows tasks not offered' (-not (Has $cp '\[[!?]\] \\Microsoft\\(?!Windows\\(Maintenance\\SysCheck|Windows Error Reporting\\KernelReportingCI|Time Zone\\SynchronizeCI))')) ((@($cp | Where-Object { $_ -match '\[[!?]\] \\Microsoft\\(?!Windows\\(Maintenance\\SysCheck|Windows Error Reporting\\KernelReportingCI|Time Zone\\SynchronizeCI))' }) | Select-Object -First 3) -join ' | ')
    Rec $K 'Core Windows services not offered' (-not (Has $cp '\[[!?]\] (WinDefend|WdNisSvc|MDCoreSvc|EventLog|MpsSvc|RpcSs|SamSs|wuauserv|LanmanServer|Dhcp|W32Time) \('))
    $other = @(Diff $c0 $c2 | Where-Object { $_.SideIndicator -eq '<=' -and $_.InputObject -notmatch 'CPFake|wmi |KernelReportingCI$|HealthScanCI$|SynchronizeCI$|run Up|winlogon Shell|task \\(Updater|CPLeftover|Oxygen|MicrosoftEdgeUpdateTaskUserUA|Microsoft\\Windows\\Maintenance\\SysCheck)$|service (backdoor|ffUx|fakemedic|Spooler) |share Data2? |file |filezilla |acl sshd_config |hosts 127\.0\.0\.1 aus5|hosts 10\.6\.6\.6|fwrule Town|acl C:\\inetpub\\oldpw |own certificates |ssh |videos |ftp ' -and -not ($msiId -and $_.InputObject -like "program $msiId*") })
    Rec $K 'Nothing else changed' ($other.Count -eq 0) (Short $other)
    # Undo
    # a WMI trigger may not come back: Harden turns on Defender's rule against exactly that. The undo line must still be there.
    if (Planted 'wmi-persistence') { Rec $K 'UNDO.txt has the line that builds the WMI trigger again' (Has $cu "Set-WmiInstance .*CommandLineEventConsumer .*EvilConsumer.*EvilFilter") }
    $d = @(Diff $c0 $c3 | Where-Object { $_.InputObject -notmatch '^(program|wmi) ' })
    Rec $K 'UNDO.txt puts everything back (except uninstalled software)' ($d.Count -eq 0 -and -not (Has $cu 'UNDO ERROR')) "$(Short $d) $((@($cu | Where-Object { $_ -match 'UNDO ERROR' }) | Select-Object -First 2) -join ' | ')"
}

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
