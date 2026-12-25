<#
.SYNOPSIS
  CyberPatriot WINDOWS SERVER 2022 AUDIT script. READ-ONLY: it changes nothing.

.DESCRIPTION
  Built for Windows Server 2022 images: domain controllers (Active Directory,
  DNS, Group Policy, AD Certificate Services) and member/standalone servers
  (local accounts, IIS, FTP, DHCP, file shares). It stops on Windows 10/11.

  Walks the same categories the scoring engine uses (User Auditing, Account/Local
  Policy, Defensive Countermeasures, Service Auditing, Malware/persistence,
  Prohibited Files, Unwanted Software, Updates, Application Security) and prints
  anything that looks wrong as a [!] line. Everything is also saved to a report
  on the Desktop so you can work through it.

  [!]  = probably a vulnerability, look at it
  [?]  = needs a human decision (check against the README)
  Plain lines are information.

.USAGE
  Right-click PowerShell > Run as administrator, then:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Audit.ps1            # normal run (about 1-3 minutes)
    .\Audit.ps1 -Deep      # also checks signatures of System32 executables (slow)
    .\Audit.ps1 -Quick     # skip the slow disk-wide file searches (good for re-checks)
    .\Audit.ps1 -Force     # run on a Windows 10/11 workstation anyway (not what it is tuned for)

  Answer the Forensics Questions BEFORE running anything that changes the system.
  This script is read-only, so it is safe to run first.
#>
[CmdletBinding()]
param(
    [switch]$Deep,
    [switch]$Quick,
    [switch]$Force
)

$ErrorActionPreference = 'SilentlyContinue'
$script:Report = New-Object System.Collections.Generic.List[string]
$script:FlagCount = 0
$script:Skipped = 0
function Skip-Check([string]$what) {
    $script:Skipped++
    Check "Skipped: $what. Verify manually."
}
function Get-ReviewedGroup([string]$name) {
    try { return Get-ADGroup -Identity $name -Properties member -ErrorAction Stop }
    catch { Skip-Check "AD group $name unavailable" }
}
function Get-ReviewedAcl([string]$dn) {
    try { return (Get-Acl -Path "AD:$dn" -ErrorAction Stop).Access }
    catch { Skip-Check "AD permissions on $dn" }
}
function Test-ReplicationGrant($ace) {
    if ($ace.AccessControlType -ne 'Allow' -or $ace.PropagationFlags -match 'InheritOnly') { return $false }
    $rights = [string]$ace.ActiveDirectoryRights
    if ($rights -match '\bGenericAll\b') { return $true }
    return ($rights -match '\bExtendedRight\b' -and [string]$ace.ObjectType -in
        '00000000-0000-0000-0000-000000000000','1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')
}
# Windows gives these rights itself: domain controllers, SYSTEM, Administrators, Domain Admins of this domain and
# Enterprise Admins of the forest root. Compared by SID, so an account with a similar name is still reported.
function Test-ExpectedReplicationIdentity([string]$sid,[string]$domainSid,[string]$forestSid = $domainSid) {
    if (-not $sid) { return $false }
    return $sid -in 'S-1-5-9','S-1-5-18','S-1-5-32-544',"$domainSid-512","$domainSid-516","$domainSid-521","$forestSid-498","$forestSid-519"
}
# Hides the password itself and nothing else: commands, arguments, paths, addresses and ports stay readable (forensics questions ask for them)
function Get-SafeLine([string]$text) {
    $quoted = '(?:(?:"[^"]*")+|(?:''[^'']*'')+)'      # "a""b" is one text in VBScript
    $value = "(?:$quoted|[^\s`"',;&|]+)"
    $h = '[hidden]'
    $path = '["'']?(?:[a-z]\w*:\\|\\\\[\w.-]+\\|%\w+%\\)'        # $passwordFile = 'C:\x.txt' says where to look
    $setting = '(?:-?\d{1,3}|(?<=\s)-?\d+|["'']?(?:true|false)["'']?)(?=[\s,;&|)]|$)'   # MinimumPasswordLength = 7, PasswordRequired=FALSE
    # script variables: strPassword = "x", $pw = 'x', $cred = 'x', set pw=x
    $text = $text -replace "(?i)((?<![\w-])[`$]?\w*(?:password|passwd|passphrase|pwd)(?!\w*(?:file|path|folder|dir)\d*\s*=)\w*\s*=\s*)(?!$path|$setting|[=`$(\[])$value", "`$1$h"
    $text = $text -replace "(?i)((?<![\w-])(?:[`$]\w*(?:pw|pass|creds?|credentials?|secret|token)|\w*_?(?:pw|creds?|credentials?|secret|token))\d*\s*=\s*)(?!$path)$quoted", "`$1$h"
    $text = $text -replace "(?i)(\bset\s+`"?\w*(?:pw|pass|cred|secret|token)\d*=)(?!$path|\[)[^`"&|\r\n]+", "`$1$h"
    $text = $text -replace "(?i)(\b(?:password|passwd|passphrase|pass|pwd|secret|api[_-]?key|token|credential|cpassword)\b[`"']?\s*[:=]\s*)(?!$path|\[hidden\])$value", "`$1$h"
    $text = $text -replace "(?i)((?:^|\s)(?:--?|/)(?:password|passwd|passphrase|pass|pwd|pw|rp|token|secret)\s+)(?![-/\[])$value", "`$1$h"
    $text = $text -replace "(?i)(\bp[sa]exec\S*\s.*?\s[-/]p\s+)(?!\[)$value", "`$1$h"
    $text = $text -replace "(?i)((?:^|\s)[-/]p\s+)(?!\d{1,5}(?:\s|`$))(?![-/\[])$value", "`$1$h"          # -p 4444 is a port
    $text = $text -replace "(?i)(\bConvertTo-SecureString\s+(?:-(?:AsPlainText|Force)\s+)*(?:-String\s+)?)(?![-`$(\[])$value", "`$1$h"
    $text = $text -replace "(?i)(\bnet1?(?:\.exe)?`"?\s+user\s+(?:`"[^`"]*`"|[^\s/]\S*)\s+)(?![/*\[])$value", "`$1$h"      # net user NAME PASSWORD
    $text = $text -replace "(?i)(\bnet1?(?:\.exe)?`"?\s+use\s+(?:\S:\s+|\*\s+)?\\\\\S+\s+)(?![/*\[])$value", "`$1$h"    # net use \\SERVER\SHARE PASSWORD
    $text = $text -replace "(?i)(\s/u(?:ser)?:$value\s+)(?![-/*\[&|>])$value", "`$1$h"
    return ($text -replace '(://[^/\s:@]+:)[^/\s@]+(@)', "`$1$h`$2")                                         # https://user:PASSWORD@host
}
# Says where the hidden part can be read, only when something in the line is hidden
function Add-Source([string]$text, [string]$where) {
    if ((Get-SafeLine $text) -cne $text) { return "$text   (hidden part, read it here: $where)" }
    return $text
}


function Out-Line([string]$text, [string]$color = 'Gray') {
    $text = Get-SafeLine $text
    Write-Host $text -ForegroundColor $color
    $script:Report.Add($text)
}
function Section([string]$title) {
    Out-Line ''
    Out-Line ('=' * 78) 'DarkCyan'
    Out-Line "  $title" 'Cyan'
    Out-Line ('=' * 78) 'DarkCyan'
}
# A finding about one scoring engine file or service is turned into "leave it alone" (a line with ; is a list, so it stays)
function Test-EngineText([string]$text) { return ($engineRx -and $text -match $engineRx -and $text -notmatch ';') }
function Flag([string]$text)  { if (Test-EngineText $text) { Info "$text   <- scoring engine: leave it alone"; return }; $script:FlagCount++; Out-Line "[!] $text" 'Red' }
function Check([string]$text) { if (Test-EngineText $text) { Info "$text   <- scoring engine: leave it alone"; return }; Out-Line "[?] $text" 'Yellow' }
function Info([string]$text)  { Out-Line "    $text" 'Gray' }
function Good([string]$text)  { Out-Line "[ok] $text" 'Green' }
function Out-Table($obj) {
    if ($null -eq $obj) { return }
    $s = ($obj | Format-Table -AutoSize -Wrap | Out-String -Width 220).TrimEnd()
    foreach ($l in ($s -split "`r?`n")) { Out-Line $l 'Gray' }
}
function Get-RegValue([string]$path, [string]$name) {
    $k = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if ($k) { return $k.GetValue($name, $null) }
    return $null
}

# The CyberPatriot scoring client and community engines (aeacus) look like malware to a scanner. Never touch them.
$mimiRx = '(?i)mimikatz|mimidrv|mimilib|gentilkiwi|benjamin delpy'   # survives renaming: it is in the file's version info
$engineRx = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|[A-Z]:\\(Program Files( \(x86\))?\\)?Scor(e|ing)([ _-]?(engine|client|server|report))?\\|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'   # aeacus, the official client, Magistrate, and engines in C:\Scoring (System Hardening 9)
function Is-Engine([string]$p) { return ($p -match $engineRx) }
# One failing check must not cost the whole report (a broken image can make almost any command throw).
trap {
    if (-not $script:started) { throw }
    Skip-Check "check at line $($_.InvocationInfo.ScriptLineNumber)"
    continue
}
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom: AD user MAGISTRATE)

# What a web address answers right now: the HTTP status number, or 0 with the reason when nothing answers
function Get-WebAnswer([string]$url, [string]$hostName) {
    try {
        $dest = [uri]$url
        if (-not $dest.IsLoopback -and $dest.Host -notin @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { $_.IPAddress })) {
            return @{ Code=0; Text='nonlocal binding skipped' }
        }
        $rq = [Net.HttpWebRequest]::Create($url); $rq.Timeout = 10000; $rq.Proxy = $null; $rq.AllowAutoRedirect = $false; $rq.UserAgent = 'local check'; if ($hostName) { $rq.Host = $hostName }
        $rs = $rq.GetResponse(); $code = [int]$rs.StatusCode; $rs.Close(); return @{ Code = $code; Text = "$code" }
    } catch {
        $we = $_.Exception; while ($we -and $we -isnot [Net.WebException]) { $we = $we.InnerException }
        if ($we -and $we.Response) { $code = [int]([Net.HttpWebResponse]$we.Response).StatusCode; $we.Response.Close(); return @{ Code = $code; Text = "$code" } }
        return @{ Code = 0; Text = "no answer ($($_.Exception.GetBaseException().Message))" }
    }
}
function Get-SiteAddresses($site) {   # http bindings look like *:80:  or  10.0.0.5:8080:www.example.com
    foreach ($bd in @($site.Bindings.Collection | Where-Object { $_.protocol -eq 'http' })) {
        if ([string]$bd.bindingInformation -match '^(.*):(\d+):([^:]*)$') { @{ Url = "http://$(if ($Matches[1] -in '*', '', '0.0.0.0') { 'localhost' } else { $Matches[1] }):$($Matches[2])/"; HostName = $Matches[3] } }
    }
}

# Passes the first $Max objects on and says how many were left out
function Limit-Output([int]$Max) {
    begin   { $seen = 0 }
    process { $seen++; if ($seen -le $Max) { $_ } }
    end     { if ($seen -gt $Max) { Check "... and $($seen - $Max) more like this, not shown" } }
}

# ---------------------------------------------------------------- preflight
if (-not [Environment]::Is64BitProcess) { Write-Host 'Use 64-bit Windows PowerShell.' -ForegroundColor Red; exit 1 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }

$os          = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ([int]$os.ProductType -notin 1,2,3) { throw 'Unknown Windows role. Stopping before changes.' }
$productType = [int]$os.ProductType          # 1 = workstation, 2 = domain controller, 3 = member/standalone server
$isDC        = ($productType -eq 2)
$build       = [int]$os.BuildNumber          # Server 2022 = 20348 (2016 = 14393, 2019 = 17763, 2025 = 26100)
if ($productType -eq 1 -and -not $Force) {
    Write-Host "This Audit.ps1 is the Windows Server 2022 version. This computer is $($os.Caption), a workstation." -ForegroundColor Red
    Write-Host 'Use the general Windows version for Windows 10/11, or add -Force to run this one anyway.' -ForegroundColor Red
    exit 1
}
$me          = [Security.Principal.WindowsIdentity]::GetCurrent()
$stamp       = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$desktop     = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = [Environment]::GetFolderPath('LocalApplicationData') }   # e.g. running as SYSTEM
$reportPath  = Join-Path $desktop "CP-Audit-$stamp.txt"

$script:started = $true
Section 'SYSTEM'
Info "OS:            $($os.Caption)  build $($os.BuildNumber).$(Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR')"
Info "Role:          $(switch ($productType) { 1 {'Workstation'} 2 {'DOMAIN CONTROLLER'} 3 {'Server'} })"
Info "Computer:      $env:COMPUTERNAME   Domain: $((Get-CimInstance Win32_ComputerSystem).Domain)"
Info "Running as:    $($me.Name)  ($($me.User.Value))"
$instType = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'InstallationType'
Info "Install type:  $instType$(if ($instType -eq 'Server Core') { '  (no desktop: use sconfig, PowerShell and the RSAT tools from another machine)' })"
if ($productType -ne 1 -and $build -ne 20348) { Check "This is build $build, not Server 2022 (20348). The checks are tuned for Server 2022; nearly all of them apply to Server 2016/2019/2025 too." }
if ($productType -eq 1) { Check 'Running on a WORKSTATION with -Force: server-only checks will be skipped or say "not installed".' }
$roles = @(Get-WindowsFeature -ErrorAction SilentlyContinue | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' })
if ($roles.Count) { Info "Server roles:  $(($roles | ForEach-Object { $_.DisplayName }) -join '; ')" }
Info 'Match the roles to the README critical services (AD DS, DNS, Web Server/IIS, FTP, DHCP, File Server, Print...). A role the README never mentions is a candidate to remove, but ask first.'
Info "Remember: the README decides what is 'required'. Nothing here is a reason to remove a critical service."

# ---------------------------------------------------------------- BROKEN TOOLS
# State-round images often break the tools you need (PowerShell, cmd, regedit, Task Manager, PATH).
Section 'BROKEN TOOLS (fix these first: they stop you, or the scripts, from working)'
$broken = 0
$hives = @('HKLM:') + @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($h in $hives) {
    $who = 'all users (HKLM)'
    if ($h -ne 'HKLM:') { $sid = $h -replace '^.*\\', ''; $who = $sid; try { $who = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value } catch {} }
    $shown = $h -replace '^Registry::HKEY_USERS', 'HKU' -replace '^HKLM:', 'HKLM'
    $exp = "$h\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    foreach ($kind in 'DisallowRun', 'RestrictRun') {
        if ((Get-RegValue $exp $kind) -eq 1) {
            $lk = Get-Item -LiteralPath "$exp\$kind" -ErrorAction SilentlyContinue
            $names = if ($lk) { ($lk.GetValueNames() | ForEach-Object { $lk.GetValue($_) }) -join ', ' } else { '' }
            Flag "$kind is on for ${who}: Explorer refuses to start $(if ($kind -eq 'DisallowRun') { 'these programs' } else { 'everything except these programs' }): $names. Fix: delete the $kind value and key under $shown\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
            $broken++
        }
    }
    $psys = "$h\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    if ((Get-RegValue $psys 'DisableTaskMgr') -eq 1) { Flag "Task Manager is disabled for $who ($shown\...\Policies\System\DisableTaskMgr = 1)"; $broken++ }
    if ((Get-RegValue $psys 'DisableRegistryTools') -ge 1) { Flag "Registry Editor is disabled for $who ($shown\...\Policies\System\DisableRegistryTools). reg.exe and PowerShell still work: Remove-ItemProperty that value"; $broken++ }
    if ((Get-RegValue "$h\SOFTWARE\Policies\Microsoft\Windows\System" 'DisableCMD') -ge 1) { Flag "Command Prompt is disabled for $who ($shown\SOFTWARE\Policies\Microsoft\Windows\System\DisableCMD)"; $broken++ }
    $psp = "$h\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
    $es = Get-RegValue $psp 'EnableScripts'; $ep = Get-RegValue $psp 'ExecutionPolicy'
    if ($es -eq 0 -or $ep -match '^(Restricted|AllSigned)$') {
        Flag "Group Policy forces the PowerShell execution policy for $who (EnableScripts=$es ExecutionPolicy=$ep). Set-ExecutionPolicy -Scope Process cannot override it. Fix: gpedit.msc > Administrative Templates > Windows Components > Windows PowerShell > Turn on Script Execution = Not Configured (or delete those values), then gpupdate /force"
        $broken++
    } elseif ($ep -eq 'RemoteSigned') { Check "Group Policy sets the PowerShell execution policy to RemoteSigned for ${who}: downloaded scripts only run after Unblock-File .\*.ps1" }
}
$saferKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
if (Test-Path $saferKey) {
    $lvl = Get-RegValue $saferKey 'DefaultLevel'
    if ($lvl -eq 0) { Flag 'Software Restriction Policies: default level is Disallowed (only allowed paths can run). secpol.msc > Software Restriction Policies'; $broken++ }
    foreach ($r in Get-ChildItem "$saferKey\0\Paths", "$saferKey\0\Hashes" -ErrorAction SilentlyContinue) {
        $item = $r.GetValue('ItemData', ''); if (-not $item) { $item = $r.GetValue('FriendlyName', '') }
        if ($item -match '(?i)powershell|pwsh|cmd\.exe|regedit|taskmgr|mmc|secpol|gpedit|services|\\Windows\\|system32') { Flag "Software Restriction Policy BLOCKS: $item (secpol.msc > Software Restriction Policies > Additional Rules)"; $broken++ }
        else { Check "Software Restriction Policy blocks: $item" }
    }
}
try {
    $alp = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
    $rules = @($alp.SelectNodes('//*[@Action]'))
    if ($rules.Count) {
        $deny = @($rules | Where-Object { $_.Action -eq 'Deny' })
        Check "AppLocker has $($rules.Count) rule(s), $($deny.Count) deny: $((@($deny | ForEach-Object { $_.Name }) | Select-Object -First 6) -join '; ') (secpol.msc > Application Control Policies; enforced only while the AppIDSvc service runs)"
    }
} catch {}
$envKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$sysRoot = $env:SystemRoot.TrimEnd('\')
$machinePath = @(([string](Get-RegValue $envKey 'Path')) -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
$s32 = -1
for ($i = 0; $i -lt $machinePath.Count; $i++) { if ($machinePath[$i] -ieq "$sysRoot\system32") { $s32 = $i; break } }
if ($s32 -lt 0) { Flag "The machine PATH no longer contains $sysRoot\system32: commands like cmd, net, sc stop working by name. Fix it in sysdm.cpl > Advanced > Environment Variables"; $broken++ }
else {
    for ($i = 0; $i -lt $s32; $i++) {
        $pe = $machinePath[$i]
        if ($pe -match '(?i)\\Users\\|\\Temp(\\|$)|\\Public(\\|$)|\\ProgramData\\(?!Oracle\\Java\\javapath)') { Flag "PATH hijack: '$pe' (a folder normal users can write to) comes BEFORE System32 in the machine PATH, so a program there named like a Windows command runs instead"; $broken++ }
        elseif ($pe -notmatch "^(?i)$([regex]::Escape($sysRoot))") { Check "'$pe' comes before System32 in the machine PATH (some installers do this; make sure it holds no fake Windows commands)" }
    }
}
if (-not ($machinePath | Where-Object { $_ -ieq "$sysRoot\System32\WindowsPowerShell\v1.0" })) { Check "The machine PATH has no $sysRoot\System32\WindowsPowerShell\v1.0 (typing powershell may fail; use the full path)" }
$pathext = [string](Get-RegValue $envKey 'PATHEXT')
$missingExt = @('.COM', '.EXE', '.BAT', '.CMD' | Where-Object { ($pathext -split ';') -notcontains $_ })
if ($missingExt.Count) { Flag "PATHEXT is missing $($missingExt -join ', ') (now: $pathext). Programs stop running by name. Normal: .COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"; $broken++ }
$odd = @(($pathext -split ';') | Where-Object { $_ -and $_ -notin '.COM','.EXE','.BAT','.CMD','.VBS','.VBE','.JS','.JSE','.WSF','.WSH','.MSC','.CPL','.PY','.PYW' })
if ($odd.Count) { Check "PATHEXT has unusual extensions: $($odd -join ', ')" }
$comspec = [Environment]::ExpandEnvironmentVariables([string](Get-RegValue $envKey 'ComSpec'))
if ($comspec -and $comspec -ine "$sysRoot\system32\cmd.exe") { Flag "ComSpec = $comspec (normal: $sysRoot\system32\cmd.exe). Batch files and many tools start this instead of cmd.exe"; $broken++ }
$psmp = @(([string](Get-RegValue $envKey 'PSModulePath')) -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
$okRoots = (@($sysRoot, [string]$env:ProgramFiles, [string]${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_.TrimEnd('\')) }) -join '|'
foreach ($m in $psmp) { if ($m -notmatch "^(?i)($okRoots)") { Check "PSModulePath includes '$m': a module there can replace a built-in PowerShell command" } }
foreach ($assoc in @(@('exefile', '"%1" %*'), @('batfile', '"%1" %*'), @('cmdfile', '"%1" %*'))) {
    $cmdv = Get-RegValue "Registry::HKEY_CLASSES_ROOT\$($assoc[0])\shell\open\command" ''
    if ($null -ne $cmdv -and $cmdv -ne $assoc[1]) { Flag "File association hijack: $($assoc[0]) opens with '$cmdv' (normal: $($assoc[1]))"; $broken++ }
}
$dotExe = Get-RegValue 'Registry::HKEY_CLASSES_ROOT\.exe' ''
if ($dotExe -and $dotExe -ne 'exefile') { Flag ".exe files are associated with '$dotExe' instead of exefile"; $broken++ }
# Core tools a "broken" image may delete (My Little Pony deleted cmd.exe)
$coreTools = 'System32\cmd.exe', 'System32\conhost.exe', 'regedit.exe', 'System32\taskmgr.exe', 'System32\mmc.exe', 'System32\sc.exe', 'System32\net.exe', 'System32\reg.exe', 'System32\secedit.exe', 'System32\auditpol.exe', 'System32\gpupdate.exe', 'System32\sfc.exe', 'System32\services.msc', 'System32\eventvwr.msc', 'System32\taskschd.msc'
foreach ($t in $coreTools) {
    $f = Join-Path $env:SystemRoot $t
    if (-not (Test-Path -LiteralPath $f)) { Flag "$f is MISSING (My Little Pony deleted cmd.exe). Restore it: sfc /scanfile=$f   (Harden.ps1 tries this)$(if ($t -like '*cmd.exe') { '. Meanwhile a 32-bit cmd.exe is in C:\Windows\SysWOW64' })"; $broken++ }
}
# A "debugger" on a tool makes Windows start another program instead of it. Town of Salem had one on mmc.exe, so no management console opened.
# The same tools Harden.ps1 repairs ("Sign-in screen backdoors"); the sign-in screen programs (sethc, utilman) stay under MALWARE.
$ifeoTools = [ordered]@{
    'mmc.exe' = 'Group Policy, Services, Event Viewer, Computer Management, Task Scheduler and the Active Directory tools do not open'; 'ServerManager.exe' = 'Server Manager does not open'
    'powershell.exe' = 'PowerShell does not open'; 'powershell_ise.exe' = 'PowerShell ISE does not open'; 'pwsh.exe' = 'PowerShell 7 does not open'; 'cmd.exe' = 'Command Prompt and batch files do not run'
    'regedit.exe' = 'Registry Editor does not open'; 'taskmgr.exe' = 'Task Manager does not open'; 'msconfig.exe' = 'System Configuration does not open'; 'eventvwr.exe' = 'Event Viewer does not open'
    'explorer.exe' = 'the desktop and File Explorer do not open'; 'sc.exe' = 'the sc command does not run'; 'net.exe' = 'the net command does not run'; 'net1.exe' = 'the net command does not run'; 'netsh.exe' = 'the netsh command does not run'
    'MsMpEng.exe' = 'Defender does not start'; 'MpCmdRun.exe' = 'Defender scans and updates do not run'; 'SecurityHealthService.exe' = 'Windows Security does not work'; 'MSASCuiL.exe' = 'the Defender icon does not start'
}
$hijacked = @()
foreach ($t in $ifeoTools.Keys) {
    $dbg = [string](Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$t" 'Debugger')
    if (-not $dbg -or ($t -eq 'taskmgr.exe' -and $dbg -match '(?i)procexp(64)?\.exe')) { continue }     # Process Explorer may replace Task Manager
    $hijacked += $t; $broken++
    Flag "$t is HIJACKED: $($ifeoTools[$t]). Windows starts this instead: $dbg   Fix: run Harden.ps1"
    $bad = if ($dbg -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($dbg -match '(?i)^\s*(.+?\.(exe|com|bat|cmd|ps1|vbs|js|scr))(\s|$)') { $Matches[1] } else { $dbg.Trim() }
    if ((Test-Path -LiteralPath $bad) -and $bad -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\[^\\]+\.exe$') { Info "    $bad stays on the disk after the fix: read it (forensics questions), then delete it" }
}
if ($broken -eq 0) { Good 'No blocked or hijacked tools, forced script policy, PATH/PATHEXT/ComSpec tampering or .exe association hijack found' }

# ---------------------------------------------------------------- USER AUDITING
Section 'USER AUDITING  (compare every name below with the README)'
if (-not $isDC) {
    $users = Get-LocalUser
    Out-Table ($users | Select-Object Name, Enabled,
        @{n='RID';e={$_.SID.Value.Split('-')[-1]}},
        PasswordRequired, UserMayChangePassword,
        @{n='PwdExpires';e={ if ($_.PasswordExpires) { $_.PasswordExpires.ToString('yyyy-MM-dd') } else { 'NEVER' } }},
        @{n='LastLogon';e={ if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd') } else { '' } }},
        Description)
    $flag = @{}; foreach ($w in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE') { $flag["$($w.SID)"] = $w }
    foreach ($u in $users) {
        $rid = $u.SID.Value.Split('-')[-1]
        if ($u.Name -match $engineUserRx) { Info "User '$($u.Name)': scoring engine account - leave it alone"; continue }
        if ($u.Name.EndsWith('$'))                 { Flag "User '$($u.Name)' ends in `$ - 'net user' hides these. Is it in the README?" }
        if ($rid -eq '501' -and $u.Enabled)        { Flag "Guest account (renamed or not: '$($u.Name)') is ENABLED" }
        if ($rid -eq '500' -and $u.Enabled -and $me.User.Value -notlike '*-500') { Check "Built-in Administrator '$($u.Name)' is enabled (disable it unless README says otherwise)" }
        if ($u.Enabled -and -not $u.PasswordRequired) { Flag "User '$($u.Name)' does not require a password" }
        $w = $flag[$u.SID.Value]   # Get-LocalUser shows no expiry date for a blank password, so ask Windows for the flag itself
        if ($u.Enabled -and -not $(if ($w) { $w.PasswordExpires } else { $u.PasswordExpires }) -and $rid -notin '500','501','503','504') { Check "User '$($u.Name)' password never expires" }
        if ($u.Enabled -and -not $u.UserMayChangePassword -and $rid -notin '501','503','504') { Check "User '$($u.Name)' cannot change their password" }
    }

    Out-Line ''
    Info 'Local group membership (only non-empty groups shown):'
    foreach ($g in Get-LocalGroup) {
        $members = $null
        try { $members = Get-LocalGroupMember -Group $g.Name -ErrorAction Stop | Select-Object -ExpandProperty Name }
        catch {
            # Get-LocalGroupMember breaks on orphaned SIDs; ADSI still lists everybody (net.exe hides the orphan)
            try { $members = @(([ADSI]"WinNT://$env:COMPUTERNAME/$($g.Name),group").Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) }
            catch { Skip-Check "membership of $($g.Name)"; continue }
        }
        if ($members) {
            $line = "{0,-35} {1}" -f $g.Name, ($members -join ', ')
            if ($g.Name -in 'Administrators','Remote Desktop Users','Backup Operators','Remote Management Users','Hyper-V Administrators','Network Configuration Operators','Event Log Readers','Power Users') { Check $line } else { Info $line }
        }
    }
}
else {
    Import-Module ActiveDirectory
    $adUsers = Get-ADUser -Filter * -Properties Enabled, PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, TrustedForDelegation,
        TrustedToAuthForDelegation, 'msDS-AllowedToDelegateTo', AccountNotDelegated, CannotChangePassword, userAccountControl, PrimaryGroupID, SIDHistory, adminCount,
        ServicePrincipalName, Description, LastLogonDate, PasswordLastSet, MemberOf
    Out-Table ($adUsers | Select-Object SamAccountName, Enabled, PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, @{n='SPN';e={($_.ServicePrincipalName -join ';')}}, Description)
    # Members of the admin groups, including members through primaryGroupID (they never show in the member attribute or in dsa.msc's Members tab).
    $privRid = @{ 512 = 'Domain Admins'; 518 = 'Schema Admins'; 519 = 'Enterprise Admins'; 544 = 'Administrators' }
    $privDn = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators' | ForEach-Object { (Get-ReviewedGroup $_).DistinguishedName } | Where-Object { $_ })
    foreach ($u in $adUsers) {
        $sam = $u.SamAccountName; $rid = [int]($u.SID.Value -split '-')[-1]
        if ($sam -eq 'krbtgt') {
            if ($u.PasswordLastSet -and $u.PasswordLastSet -lt (Get-Date).AddDays(-180)) { Check "krbtgt password last set $($u.PasswordLastSet.ToString('yyyy-MM-dd')) (a stolen krbtgt hash = golden tickets until it is reset twice)" }
            continue
        }
        if ($sam -match $engineUserRx) { Info "AD user '$sam': scoring engine account - leave it alone"; continue }
        $uac = [int]$u.userAccountControl
        $isPriv = ($u.adminCount -eq 1) -or $privRid.ContainsKey([int]$u.PrimaryGroupID) -or @($u.MemberOf | Where-Object { $privDn -contains $_ }).Count
        if ($u.DoesNotRequirePreAuth)            { Flag "AD user '$sam' has Kerberos pre-auth DISABLED (AS-REP roastable)" }
        if ($u.PasswordNotRequired) {
            # The built-in Guest has PASSWD_NOTREQD by default; it only matters if Guest is enabled.
            if ($rid -eq 501 -and -not $u.Enabled) { Info "AD Guest '$sam' has PasswordNotRequired (Windows default for the disabled Guest)" } else { Flag "AD user '$sam' has PasswordNotRequired" }
        }
        if ($u.AllowReversiblePasswordEncryption){ Flag "AD user '$sam' stores password with reversible encryption" }
        if ($uac -band 0x200000)                 { Flag "AD user '$sam' has 'Use only Kerberos DES encryption types' (USE_DES_KEY_ONLY; DES is broken)" }
        if ($u.TrustedForDelegation)             { Flag "AD user '$sam' is trusted for unconstrained delegation" }
        if ($u.TrustedToAuthForDelegation)       { Flag "AD user '$sam' is trusted to authenticate for delegation (protocol transition: it can impersonate anyone to $(@($u.'msDS-AllowedToDelegateTo') -join ', '))" }
        elseif (@($u.'msDS-AllowedToDelegateTo').Count) { Check "AD user '$sam' has constrained delegation to: $(@($u.'msDS-AllowedToDelegateTo') -join ', ')" }
        if ($u.PrimaryGroupID -and [int]$u.PrimaryGroupID -ne 513 -and $rid -ne 501) {
            $pg = if ($privRid.ContainsKey([int]$u.PrimaryGroupID)) { $privRid[[int]$u.PrimaryGroupID] } else { "RID $($u.PrimaryGroupID)" }
            Flag "AD user '$sam' has primary group $pg instead of Domain Users: a HIDDEN membership (not in the group's Members list). Users.ps1 can fix it; by hand: Set-ADUser $sam -Replace @{primaryGroupID=513} after adding $sam to Domain Users"
        }
        if (@($u.SIDHistory).Count)              { Flag "AD user '$sam' has SID history $(@($u.SIDHistory) -join ', ') (gives it the rights of another account: Set-ADUser $sam -Remove @{sidHistory='...'})" }
        if ($isPriv -and @($u.ServicePrincipalName).Count) { Flag "Admin account '$sam' has an SPN ($(@($u.ServicePrincipalName) -join ', ')): anyone can request a ticket and crack its password offline (Kerberoasting)" }
        if (-not $isPriv -and $sam -ne 'krbtgt' -and @($u.ServicePrincipalName).Count) { Check "AD user '$sam' has a service name (SPN $(@($u.ServicePrincipalName) -join ', ')): any domain user can request a ticket and guess its password offline (Kerberoasting). If no service runs as $sam, remove it: Set-ADUser $sam -ServicePrincipalNames @{Remove='...'}" }
        if ($u.Enabled -and $u.PasswordNeverExpires) { Check "AD user '$sam' password never expires" }
        if ($u.Enabled -and $u.CannotChangePassword) { Check "AD user '$sam' cannot change their password" }
        if ($rid -eq 501 -and $u.Enabled) { Flag "AD Guest account ('$sam') is enabled" }
        if ($u.adminCount -eq 1 -and -not $isPriv -and $rid -ne 500) { Check "AD user '$sam' has adminCount=1 but is in no admin group now (left over from a removed admin, or a member of another protected group: Account/Backup/Server/Print Operators)" }
        if ($u.Enabled -and $isPriv -and -not $u.AccountNotDelegated) { Info "    admin '$sam' is not marked 'Account is sensitive and cannot be delegated' (Harden.ps1 sets it)" }
    }
    $rbcd = @(Get-ADComputer -Filter * -Properties 'msDS-AllowedToActOnBehalfOfOtherIdentity' -ErrorAction SilentlyContinue | Where-Object { $_.'msDS-AllowedToActOnBehalfOfOtherIdentity' })
    foreach ($c in $rbcd) {
        $who = @($c.'msDS-AllowedToActOnBehalfOfOtherIdentity'.Access | ForEach-Object { $_.IdentityReference.Value }) -join ', '
        Flag "Computer $($c.Name) lets $who impersonate any user to it (resource-based constrained delegation): Set-ADComputer $($c.Name) -Clear msDS-AllowedToActOnBehalfOfOtherIdentity"
    }
    try { foreach ($grp in Get-ADGroup -Filter * -Properties SIDHistory -ErrorAction Stop | Where-Object { @($_.SIDHistory).Count }) { Flag "AD group '$($grp.Name)' has SID history $(@($grp.SIDHistory) -join ', ')" } } catch { Skip-Check 'AD group SID history' }
    $dom0 = Get-ADDomain; $for0 = Get-ADForest
    Info "Domain $($dom0.DNSRoot) (NetBIOS $($dom0.NetBIOSName))  domain level $($dom0.DomainMode)  forest level $($for0.ForestMode)"
    $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction SilentlyContinue
    if ($rb -and -not @($rb.EnabledScopes).Count) { Check 'AD Recycle Bin is OFF (deleted users cannot be restored with their groups; Harden.ps1 -AllowDomainChanges turns it on)' } elseif ($rb) { Info 'AD Recycle Bin is on (deleted objects: Get-ADObject -Filter * -IncludeDeletedObjects)' }
    foreach ($t in Get-ADTrust -Filter * -ErrorAction SilentlyContinue) {
        $line = "Trust with $($t.Target): direction $($t.Direction), type $($t.TrustType), SID filtering $(if ($t.SIDFilteringQuarantined) {'on'} else {'OFF'})"
        if (-not $t.SIDFilteringQuarantined -and -not $t.IntraForest -and -not $t.ForestTransitive) { Flag $line } else { Check $line }
    }

    Out-Line ''
    Info 'Privileged AD groups (direct members, read from the member attribute so nothing is skipped):'
    $priv = 'Administrators','Domain Admins','Enterprise Admins','Schema Admins','Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners',
            'Key Admins','Enterprise Key Admins','Cert Publishers','Remote Desktop Users','Pre-Windows 2000 Compatible Access','Remote Management Users','Protected Users'
    foreach ($g in $priv) {
        $grp = Get-ReviewedGroup $g
        if (-not $grp) { continue }
        $names = @($grp.member | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' })
        $gRid = [int]($grp.SID.Value -split '-')[-1]
        $names += @($adUsers | Where-Object { [int]$_.PrimaryGroupID -eq $gRid -and $gRid -ne 513 } | ForEach-Object { "$($_.SamAccountName) (hidden: primary group)" })
        if ($names) { if ($g -eq 'Protected Users') { Info ("{0,-35} {1}" -f $g, ($names -join ', ')) } else { Check ("{0,-35} {1}" -f $g, ($names -join ', ')) } }
        if ($g -eq 'Remote Desktop Users' -and ($names -contains 'Domain Users' -or $names -contains 'S-1-1-0' -or $names -contains 'S-1-5-11')) { Flag 'EVERY domain user may sign in to this domain controller with Remote Desktop (Domain Users in Remote Desktop Users). Keep only the people the README names' }
        if ($g -eq 'Pre-Windows 2000 Compatible Access' -and ($names -contains 'S-1-1-0' -or $names -contains 'S-1-5-7')) {
            Flag 'Everyone/Anonymous is in Pre-Windows 2000 Compatible Access'
        }
    }

    Out-Line ''
    Info 'Who can DCSync (Replicating Directory Changes / Changes All on the domain root):'
    try {
        $directory = Get-ADDomain -ErrorAction Stop
        $domainDN = $directory.DistinguishedName
        $forestSid = $directory.DomainSID.Value
        try { $forestSid = (Get-ADDomain -Identity (Get-ADForest -ErrorAction Stop).RootDomain -ErrorAction Stop).DomainSID.Value } catch { Skip-Check 'forest root domain SID' }
        foreach ($ace in Get-ReviewedAcl $domainDN) {
            if (-not (Test-ReplicationGrant $ace)) { continue }
            $who = $ace.IdentityReference.Value
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $sid = '' }
            if (Test-ExpectedReplicationIdentity $sid $directory.DomainSID.Value $forestSid) { Info "    $who" }
            else { Flag "$who has possible replication (DCSync) rights on the domain. Check effective permissions." }
        }
    } catch { Skip-Check 'domain replication rights' }

    Out-Line ''
    Info 'Computer objects with a ManagedBy owner or delegation:'
    Get-ADComputer -Filter * -Properties ManagedBy, TrustedForDelegation, 'msDS-AllowedToDelegateTo', PrimaryGroupID | ForEach-Object {
        if ($_.ManagedBy) { Flag "Computer $($_.Name) is managed by $(($_.ManagedBy -split ',')[0] -replace '^CN=')" }
        if ($_.TrustedForDelegation -and $_.PrimaryGroupID -ne 516) { Flag "Computer $($_.Name) (not a DC) has unconstrained delegation" }
    }

    $dsh = (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties dsHeuristics).dsHeuristics
    if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2') { Flag "dsHeuristics = '$dsh' (7th character 2 = anonymous LDAP operations allowed)" } else { Info "dsHeuristics: '$dsh'" }

    Out-Line ''
    Info 'Group Policy startup/logon scripts in SYSVOL (malicious GP scripts are a known scored item):'
    $sysvolRoot = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol'
    if (-not $sysvolRoot -or -not (Test-Path $sysvolRoot)) { $sysvolRoot = "$env:SystemRoot\SYSVOL\sysvol" }
    $gpScripts = Get-ChildItem "$sysvolRoot\*\Policies\*\*\Scripts" -Recurse -File -ErrorAction SilentlyContinue
    if ($gpScripts) { foreach ($f in $gpScripts) { Check $f.FullName } } else { Info '    none' }
    $pwWords = '(?i)password|passwd|\bpwd\b|/user:|-Credential|ConvertTo-SecureString|net use .*\s/u'
    # no -Include here: together with a * in the path it finds nothing in PowerShell 5.1
    foreach ($f in Get-ChildItem "$sysvolRoot\*\scripts", "$sysvolRoot\*\Policies\*\*\Scripts" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(bat|cmd|ps1|vbs|js|txt|ini|kix)$' }) {
        foreach ($hit in Select-String -LiteralPath $f.FullName -Pattern $pwWords -ErrorAction SilentlyContinue) {
            $line = $hit.Line.Trim(); $safe = Get-SafeLine $line
            if ($safe -ceq $line) { $safe = 'text not shown, because it names a password' }
            Flag "Possible credential in a SYSVOL/NETLOGON script (every domain user can read it): $($f.FullName) line $($hit.LineNumber): $safe   (read that line in the file)"
        }
    }
    Info 'Group Policy Preferences (Groups, Services, ScheduledTasks, Drives, DataSources, Files, Registry):'
    # MS14-025: Microsoft published the key for "cpassword", so anyone who can read SYSVOL can decrypt it. The value is not printed.
    $gppFound = $false
    foreach ($x in Get-ChildItem "$sysvolRoot\*\Policies\*\*\Preferences" -Recurse -File -Filter *.xml -ErrorAction SilentlyContinue) {
        $gppFound = $true
        try {
            $xt = [IO.File]::ReadAllText($x.FullName)
            $gp = if ($x.FullName -match '\{([0-9A-Fa-f-]{36})\}') { (Get-GPO -Guid $Matches[1] -ErrorAction SilentlyContinue).DisplayName } else { '' }
            $acct = @([regex]::Matches($xt, '(?:userName|runAs|accountName)="([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique) -join ', '
            if ($xt -match 'cpassword\s*=\s*["''][^"'']+') {
                Flag "Group Policy Preference stores a password anyone can decrypt (cpassword, MS14-025) in GPO '$gp': $($x.FullName)  account '$acct'. The encrypted value is the cpassword text in that file; a forensics question may ask for the password. Then delete that preference item in gpmc.msc and change that password."
            } else { Check "GPO '$gp' preference file: $($x.FullName)$(if ($acct) { "  account '$acct'" })  (what does it add? a local admin, a service, a scheduled task, a drive...)" }
        } catch { Skip-Check "preference file $($x.FullName)" }
    }
    if (-not $gppFound) { Info '    none' }
    Import-Module GroupPolicy -ErrorAction SilentlyContinue
    # A disabled or unlinked Default Domain Policy means the domain password/lockout policy you set there never applies.
    $ddpLinks = @((Get-GPInheritance -Target (Get-ADDomain).DistinguishedName -ErrorAction SilentlyContinue).GpoLinks)
    $dcOu = "OU=Domain Controllers,$((Get-ADDomain).DistinguishedName)"
    $ddcpLinks = @((Get-GPInheritance -Target $dcOu -ErrorAction SilentlyContinue).GpoLinks)
    foreach ($pair in @(@('31B2F340-016D-11D2-945F-00C04FB984F9', 'Default Domain Policy', $ddpLinks, 'the domain'), @('6AC1786C-016F-11D2-945F-00C04FB984F9', 'Default Domain Controllers Policy', $ddcpLinks, 'the Domain Controllers OU'))) {
        $g = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue
        if (-not $g) { Flag "$($pair[1]) is MISSING (dcgpofix /target:both rebuilds it)"; continue }
        if ([string]$g.GpoStatus -ne 'AllSettingsEnabled') { Flag "$($pair[1]) status is $($g.GpoStatus): its settings are not applied (gpmc.msc > the GPO > Details > GPO Status = Enabled; Harden.ps1 -AllowDomainChanges fixes it)" }
        $lk = @($pair[2] | Where-Object { $_.GpoId -eq $g.Id })
        if (-not $lk.Count) { Flag "$($pair[1]) is not linked to $($pair[3]) (Harden.ps1 -AllowDomainChanges re-links it)" }
        elseif (-not $lk[0].Enabled) { Flag "$($pair[1]) link on $($pair[3]) is DISABLED (Harden.ps1 -AllowDomainChanges enables it)" }
        $gObj = Get-ADObject "CN={$($pair[0])},CN=Policies,CN=System,$((Get-ADDomain).DistinguishedName)" -Properties gPCWQLFilter, gPCFileSysPath, gPCMachineExtensionNames
        if ($gObj.gPCWQLFilter) { Flag "$($pair[1]) has a WMI filter ($($gObj.gPCWQLFilter)): if it is false, the GPO never applies (Harden.ps1 -AllowDomainChanges removes it)" }
        $std = "\\$((Get-ADDomain).DNSRoot)\SysVol\$((Get-ADDomain).DNSRoot)\Policies\{$($pair[0])}"
        if ($gObj.gPCFileSysPath -and $gObj.gPCFileSysPath -ne $std) { Flag "$($pair[1]) reads its files from $($gObj.gPCFileSysPath), not $std (Harden.ps1 -AllowDomainChanges puts it back)" }
        if ([string]$gObj.gPCMachineExtensionNames -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') { Flag "$($pair[1]) does not list the Security Settings extension, so its password policy and user rights are skipped (Harden.ps1 -AllowDomainChanges adds it)" }
    }
    # gpresult names every GPO that did not apply to this DC and why (security filtering, WMI filter, disabled, empty)
    $gpr = @(gpresult /scope:computer /r 2>$null)
    $fi = [array]::FindIndex([string[]]$gpr, [Predicate[string]]{ param($x) $x -match 'were not applied because they were filtered out' })
    if ($fi -ge 0) {
        $cur = $null
        foreach ($l in $gpr[($fi + 1)..($gpr.Count - 1)]) {
            if ($l -match 'is a part of the following security groups') { break }
            if ($l -match '^\s*-{4,}\s*$' -or -not $l.Trim()) { continue }
            if ($l -match 'Filtering:\s*(.+)$') {
                if ($cur -and $cur -ne 'Local Group Policy') { $why = $Matches[1].Trim(); $msg = "GPO '$cur' does NOT apply to this DC: $why"; if ($cur -match '^Default Domain (Controllers )?Policy$' -or $why -match 'Security|WMI') { Flag $msg } else { Check $msg } }
                $cur = $null
            } else { $cur = $l.Trim() }
        }
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SceCli'; Level = 2, 3 } -MaxEvents 3 -ErrorAction SilentlyContinue)) {
        Check ("Security policy could not be applied ({0:g}, SceCli {1}): {2}" -f $e.TimeCreated, $e.Id, (($e.Message -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -First 2) -join ' ')
    }
    if ((Get-GPInheritance -Target $dcOu -ErrorAction SilentlyContinue).GpoInheritanceBlocked) { Check 'The Domain Controllers OU blocks Group Policy inheritance' }
    foreach ($l in @($ddpLinks) + @($ddcpLinks) | Where-Object { $_.Enforced }) { Info "    GPO '$($l.DisplayName)' is linked Enforced on $($l.Target)" }

    Out-Line ''
    Info 'Dangerous permissions on privileged AD objects (dsa.msc > View > Advanced Features > Security tab):'
    $domain = Get-ADDomain
    $targets = @($domain.DistinguishedName, "CN=AdminSDHolder,CN=System,$($domain.DistinguishedName)") +
               @('Domain Admins','Enterprise Admins','Schema Admins','Administrators' | ForEach-Object { (Get-ReviewedGroup $_).DistinguishedName })
    $adOk = '\\(Domain Admins|Enterprise Admins|Administrators|Key Admins|Enterprise Key Admins|Domain Controllers|Enterprise Domain Controllers|Enterprise Read-only Domain Controllers|Cert Publishers|Terminal Server License Servers|Windows Authorization Access Group|Pre-Windows 2000 Compatible Access|SYSTEM|SELF|ENTERPRISE DOMAIN CONTROLLERS)$|^CREATOR OWNER$'
    $memberGuid = 'bf9679c0-0de6-11d0-a285-00aa003049e2'
    $zeroGuid = '00000000-0000-0000-0000-000000000000'
    $resetPwGuid = '00299570-246d-11d0-a768-00aa006e0529'   # User-Force-Change-Password (reset without knowing the old one)
    foreach ($dn in $targets | Where-Object { $_ }) {
        foreach ($ace in Get-ReviewedAcl $dn) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $id = $ace.IdentityReference.Value
            if ($id -match $adOk) { continue }
            $r  = [string]$ace.ActiveDirectoryRights
            $og = $ace.ObjectType.ToString()
            $danger = ($r -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite') -or ($r -match 'WriteProperty|Self' -and ($og -eq $zeroGuid -or $og -eq $memberGuid)) -or
                      ($r -match 'ExtendedRight' -and ($og -eq $zeroGuid -or $og -eq $resetPwGuid) -and $dn -ne $domain.DistinguishedName)
            if ($danger) { Flag "$id has $r$(if ($og -ne $zeroGuid) { " ($og)" }) on $(($dn -split ',')[0])" }
        }
    }
    foreach ($ou in @("OU=Domain Controllers,$($domain.DistinguishedName)")) {
        foreach ($ace in Get-ReviewedAcl $ou) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notmatch $adOk -and [string]$ace.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite') {
                Flag "$($ace.IdentityReference.Value) has $($ace.ActiveDirectoryRights) on the Domain Controllers OU"
            }
        }
    }
    $sdh = (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties dsHeuristics).dsHeuristics
    if ($sdh -and $sdh.Length -ge 16 -and $sdh[15] -ne '0') { Flag "dsHeuristics character 16 = '$($sdh[15])': some operator groups are excluded from AdminSDHolder protection (dwAdminSDExMask)" }

    Out-Line ''
    Info 'Fine-grained password policies (a weak one silently overrides the Default Domain Policy for its members):'
    foreach ($pso in Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue) {
        $to = ($pso.AppliesTo | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', '
        $line = "PSO '{0}' (precedence {1}) min length {2}, complexity {3}, reversible {4}, lockout {5}, applies to: {6}" -f $pso.Name, $pso.Precedence, $pso.MinPasswordLength, $pso.ComplexityEnabled, $pso.ReversibleEncryptionEnabled, $pso.LockoutThreshold, $to
        if ($pso.MinPasswordLength -lt 12 -or -not $pso.ComplexityEnabled -or $pso.ReversibleEncryptionEnabled -or $pso.LockoutThreshold -lt 5) { Flag $line } else { Check $line }
    }
    $maq = (Get-ADObject (Get-ADDomain).DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
    if ($maq -gt 0) { Check "ms-DS-MachineAccountQuota = $maq (any user can join $maq computers to the domain; CIS recommends 0)" }
    $nlp = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    if (Get-RegValue $nlp 'VulnerableChannelAllowList') { Flag "Netlogon VulnerableChannelAllowList is set (re-opens Zerologon for: $(Get-RegValue $nlp 'VulnerableChannelAllowList'))" }
    if ((Get-RegValue $nlp 'FullSecureChannelProtection') -eq 0) { Flag 'Netlogon FullSecureChannelProtection = 0 (Zerologon enforcement off)' }
    $cb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding'
    if ($cb -ne 2) { Check "LDAP channel binding (LdapEnforceChannelBinding) = $(if ($null -eq $cb) {'not set'} else {$cb}) (2 = always)" }
    # A DC must find its own domain in DNS (SRV records). If its DNS client points elsewhere, lookups fall back to NetBIOS or fail,
    # and the Default Domain Policy, replication and logons can quietly break.
    $myIps = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
    $dnsSrv = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
    if ($dnsSrv.Count -and -not @($dnsSrv | Where-Object { $_ -match '^(127\.|::1$)' -or $myIps -contains $_ }).Count) { Check "This DC's DNS client uses $($dnsSrv -join ', '), not itself (127.0.0.1 or its own address): AD lookups may fail. Unless the README says otherwise, put its own address first." }
    if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType') -eq 2) { Check 'NetBIOS P-node (NetBT NodeType = 2): with no WINS server, a DC that cannot find itself in DNS cannot find itself at all' }
    $dsrm = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'DsrmAdminLogonBehavior'
    if ($dsrm -in 1, 2) { Flag "DsrmAdminLogonBehavior = ${dsrm}: the DSRM (directory restore) administrator can log on $(if ($dsrm -eq 2) {'over the network at any time'} else {'while AD is stopped'}) - a known DC backdoor. Set it to 0 (Harden.ps1 does)" }
    if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SubmitControl') -eq 1) { Flag 'Domain controller: Allow server operators to schedule tasks = Enabled (Lsa\SubmitControl = 1; want 0)' }

    Out-Line ''
    Info 'AD Certificate Services (templates and CA settings that let any user get a certificate for an admin):'
    $pks = "CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
    $cas = @(Get-ADObject -SearchBase "CN=Enrollment Services,$pks" -Filter "objectClass -eq 'pKIEnrollmentService'" -Properties certificateTemplates, dNSHostName -ErrorAction SilentlyContinue)
    if (-not $cas.Count) { Info '    no enterprise CA in this forest' }
    else {
        foreach ($ca in $cas) { Info "    CA '$($ca.Name)' on $($ca.dNSHostName): $(@($ca.certificateTemplates).Count) published templates" }
        $published = @($cas | ForEach-Object { $_.certificateTemplates } | Sort-Object -Unique)
        $authEku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0'   # client auth, PKINIT, smart card logon, any purpose
        $enrollGuids = '0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2', '00000000-0000-0000-0000-000000000000'
        $lowPriv = '(?i)\\(Domain Users|Domain Computers|Users)$|^NT AUTHORITY\\Authenticated Users$|^Everyone$|^BUILTIN\\Users$'
        foreach ($t in Get-ADObject -SearchBase "CN=Certificate Templates,$pks" -Filter "objectClass -eq 'pKICertificateTemplate'" -Properties 'msPKI-Certificate-Name-Flag', 'pKIExtendedKeyUsage', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', nTSecurityDescriptor -ErrorAction SilentlyContinue) {
            if ($published -notcontains $t.Name) { continue }
            $aces = @($t.nTSecurityDescriptor.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -match $lowPriv })
            $canEnroll = @($aces | Where-Object { ([string]$_.ActiveDirectoryRights -match 'ExtendedRight' -and $enrollGuids -contains $_.ObjectType.ToString()) -or [string]$_.ActiveDirectoryRights -match 'GenericAll' }).Count -gt 0
            $canEdit = @($aces | Where-Object { [string]$_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty' }) | Select-Object -First 1
            $ekus = @($t.pKIExtendedKeyUsage | Where-Object { $_ })
            $auth = ($ekus.Count -eq 0) -or (@($ekus | Where-Object { $authEku -contains $_ }).Count -gt 0)
            $supplies = ([int]$t.'msPKI-Certificate-Name-Flag' -band 1) -ne 0        # CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
            $approval = ([int]$t.'msPKI-Enrollment-Flag' -band 2) -ne 0             # CT_FLAG_PEND_ALL_REQUESTS (manager approval)
            if ($canEnroll -and $supplies -and $auth -and -not $approval -and [int]$t.'msPKI-RA-Signature' -eq 0) {
                Flag "Certificate template '$($t.Name)' (ESC1): any domain user can enroll, choose the subject name, and log on with it as anyone. In certtmpl.msc: Subject Name = Build from AD, or require manager approval, or remove Enroll for Domain Users/Authenticated Users"
            }
            if ($canEdit) { Flag "Certificate template '$($t.Name)' (ESC4): $($canEdit.IdentityReference.Value) has $($canEdit.ActiveDirectoryRights) on it" }
        }
    }
    foreach ($cfgKey in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -ErrorAction SilentlyContinue) {
        $ef = Get-RegValue "$($cfgKey.PSPath)\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" 'EditFlags'
        if ($null -ne $ef -and ([int64]$ef -band 0x40000)) { Flag "CA '$($cfgKey.PSChildName)' has EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6: any request can name any user). Fix: certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2; Restart-Service CertSvc" }
    }

    Out-Line ''
    Info 'Group Policy Objects and who can edit them (gpmc.msc > GPO > Delegation):'
    Import-Module GroupPolicy -ErrorAction SilentlyContinue
    foreach ($gpo in Get-GPO -All -ErrorAction SilentlyContinue) {
        Info ("GPO '{0}'  status {1}  modified {2}" -f $gpo.DisplayName, $gpo.GpoStatus, $gpo.ModificationTime)
        foreach ($perm in Get-GPPermission -Guid $gpo.Id -All -ErrorAction SilentlyContinue) {
            if ([string]$perm.Permission -in 'GpoEdit','GpoEditDeleteModifySecurity' -and $perm.Trustee.Name -notin 'Domain Admins','Enterprise Admins','SYSTEM') {
                Flag "GPO '$($gpo.DisplayName)' can be edited by $($perm.Trustee.Name) ($($perm.Permission))"
            }
        }
    }
}

# ---------------------------------------------------------------- ACCOUNT + LOCAL POLICY
Section 'ACCOUNT POLICY + LOCAL POLICY (secedit export)'
$tmpInf = Join-Path $env:TEMP "cp-audit-$([guid]::NewGuid()).inf"
secedit /export /cfg $tmpInf /quiet | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $tmpInf)) { Skip-Check 'security policy export' }
$sec = @{}
$section = ''
foreach ($line in (Get-Content $tmpInf)) {
    if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
    if ($line -match '^\s*([^=]+?)\s*=\s*(.*)$') { $sec["$section|$($Matches[1])"] = $Matches[2].Trim() }
}
if ($isDC) { Check 'Domain controller: account policy shown here is the effective DOMAIN policy. Fix it in gpmc.msc > Default Domain Policy, not secpol.msc.' }

$acct = @(
    @{k='MinimumPasswordAge';   want='>=1';  test={ param($v) [int]$v -ge 1 }}
    @{k='MaximumPasswordAge';   want='1-90'; test={ param($v) [int]$v -ge 1 -and [int]$v -le 90 }}
    @{k='MinimumPasswordLength';want='>=12'; test={ param($v) [int]$v -ge 12 }}
    @{k='PasswordComplexity';   want='1';    test={ param($v) $v -eq '1' }}
    @{k='PasswordHistorySize';  want='>=5';  test={ param($v) [int]$v -ge 5 }}
    @{k='ClearTextPassword';    want='0';    test={ param($v) $v -eq '0' }}
    @{k='LockoutBadCount';      want='5-10 (below 5 has been a PENALTY)'; test={ param($v) [int]$v -ge 5 -and [int]$v -le 10 }}
    @{k='LockoutDuration';      want='>=15'; test={ param($v) [int]$v -ge 15 }}
    @{k='ResetLockoutCount';    want='>=15'; test={ param($v) [int]$v -ge 15 }}
    @{k='LSAAnonymousNameLookup'; want='0';  test={ param($v) $v -eq '0' }}
)
foreach ($a in $acct) {
    $v = $sec["System Access|$($a.k)"]
    if ($null -eq $v) { Check ("{0,-24} not set   (want {1})" -f $a.k, $a.want); continue }
    if (& $a.test $v) { Good ("{0,-24} = {1}" -f $a.k, $v) } else { Flag ("{0,-24} = {1}   (want {2})" -f $a.k, $v, $a.want) }
}
foreach ($k in 'MaxTicketAge','MaxRenewAge','MaxServiceAge','MaxClockSkew') {
    $v = $sec["Kerberos Policy|$k"]
    if ($v) { Info ("Kerberos {0,-15} = {1}  (defaults: 10h, 7d, 600min, 5min)" -f $k, $v) }
}

Out-Line ''
Info 'User Rights Assignment - risky principals in sensitive rights:'
function Resolve-Sid([string]$entry) {
    $e = $entry.Trim()
    if ($e.StartsWith('*')) {
        try { return (New-Object Security.Principal.SecurityIdentifier($e.TrimStart('*'))).Translate([Security.Principal.NTAccount]).Value } catch { return $e }
    }
    return $e
}
$sensitive = 'SeTcbPrivilege','SeDebugPrivilege','SeTakeOwnershipPrivilege','SeBackupPrivilege','SeRestorePrivilege','SeLoadDriverPrivilege',
             'SeCreateTokenPrivilege','SeTrustedCredManAccessPrivilege','SeEnableDelegationPrivilege','SeImpersonatePrivilege',
             'SeAssignPrimaryTokenPrivilege','SeSecurityPrivilege','SeSystemEnvironmentPrivilege','SeManageVolumePrivilege',
             'SeRemoteShutdownPrivilege','SeRemoteInteractiveLogonRight','SeLockMemoryPrivilege','SeCreatePermanentPrivilege',
             'SeRelabelPrivilege','SeSystemtimePrivilege','SeCreateSymbolicLinkPrivilege','SeBatchLogonRight','SeServiceLogonRight','SeNetworkLogonRight','SeInteractiveLogonRight',
             'SeMachineAccountPrivilege','SeSyncAgentPrivilege','SeShutdownPrivilege','SeCreateGlobalPrivilege','SeIncreaseBasePriorityPrivilege',
             'SeAuditPrivilege','SeProfileSingleProcessPrivilege','SeSystemProfilePrivilege','SeIncreaseQuotaPrivilege','SeCreatePagefilePrivilege','SeDelegateSessionUserImpersonatePrivilege'
# Broad groups Windows Server itself puts in these rights (CIS still removes most of them): shown as [?], not [!]
$normal = @{ 'SeNetworkLogonRight'='Everyone|Users|Authenticated Users'; 'SeInteractiveLogonRight'='^Users$'; 'SeMachineAccountPrivilege'='^Authenticated Users$' }
$broad = @{ '*S-1-1-0'='Everyone'; '*S-1-5-32-546'='Guests'; '*S-1-5-7'='ANONYMOUS LOGON'; '*S-1-5-11'='Authenticated Users'; '*S-1-5-32-545'='Users' }
foreach ($key in ($sec.Keys | Where-Object { $_ -like 'Privilege Rights|*' } | Sort-Object)) {
    $right = $key.Split('|')[1]
    $entries = $sec[$key] -split ','
    $names = ($entries | ForEach-Object { Resolve-Sid $_ }) -join ', '
    $bad = @()
    foreach ($e in $entries) {
        $e = $e.Trim()
        if ($broad.ContainsKey($e)) { $bad += $broad[$e] }
        elseif ($e -and -not $e.StartsWith('*')) { if ($e -notmatch $engineUserRx) { $bad += $e } }   # secedit writes LOCAL accounts as plain names, not *SIDs (SeDebugPrivilege = *S-1-5-32-544,bob)
        elseif ($e -match '-501$') { $bad += 'Guest' }
        elseif ($e -match '-513$') { $bad += 'Domain Users' }
        elseif ($e -match '^\*S-1-5-21-.*-(\d{4,})$') { $bad += (Resolve-Sid $e) }   # RID >= 1000 = an account/group someone created
    }
    if ($right -like 'SeDeny*') {
        if ($entries -contains '*S-1-5-32-544') { Flag "$right includes Administrators - this can lock you out" }
        elseif ($entries | Where-Object { $_.Trim() -in '*S-1-1-0','*S-1-5-11','*S-1-5-32-545' }) { Flag "$right includes everybody ($names) - normal users cannot sign in this way" }
        else { Info ("{0,-38} {1}" -f $right, $names) }
        continue
    }
    if ($right -in $sensitive -and $bad.Count -gt 0) {
        if ($normal.ContainsKey($right) -and ($bad | Where-Object { $_ -notmatch $normal[$right] }).Count -eq 0) { Check ("{0,-38} {1}   (Windows default; CIS Server 2022 removes the broad groups)" -f $right, $names) }
        else { Flag ("{0,-38} {1}" -f $right, $names) }
    }
}
foreach ($r in 'SeTcbPrivilege','SeTrustedCredManAccessPrivilege','SeCreateTokenPrivilege') {
    if ($sec["Privilege Rights|$r"]) { Flag "$r should be assigned to NO ONE (has: $((($sec["Privilege Rights|$r"] -split ',') | ForEach-Object { Resolve-Sid $_ }) -join ', '))" }
}

Out-Line ''
$localAudit = Join-Path $env:windir 'System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv'
if (Test-Path -LiteralPath $localAudit) { Check "Local audit.csv can override effective auditing at refresh: $localAudit" }
Info 'Audit policy (auditpol) - subcategories that audit nothing or only half:'
$tmpAud = Join-Path $env:TEMP "cp-audit-$([guid]::NewGuid()).csv"
auditpol /backup /file:$tmpAud | Out-Null
# computer,target,name,{GUID},setting,exclusion,value   value: 0 nothing, 1 success, 2 failure, 3 both (a number, so it works in every language)
$aud = @(Get-Content $tmpAud | Where-Object { $_ -match '^[^,]*,(?!S-1-)[^,]*,([^,]+),\{[0-9A-Fa-f-]{36}\},.*,([0-3])\s*$' } | ForEach-Object { [pscustomobject]@{ Name = $Matches[1]; Value = [int]$Matches[2] } })
Remove-Item $tmpAud -Force
if ($aud.Count -eq 0) { Skip-Check 'audit policy export' }
$none = @($aud | Where-Object { $_.Value -eq 0 }); $half = @($aud | Where-Object { $_.Value -in 1, 2 })
if ($none.Count -gt 0) { Flag "$($none.Count) audit subcategories have No Auditing: $($none.Name -join ', ')" }
if ($half.Count -gt 0) { Check "$($half.Count) audit subcategories record only Success or only Failure: $($half.Name -join ', ')" }
if ($aud.Count -gt 0 -and $none.Count + $half.Count -eq 0) { Good 'Every audit subcategory records Success and Failure' }

Out-Line ''
Info 'Security Options (registry) - compared with hardened values:'
$opts = @(
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymousSAM',1,'Do not allow anonymous enumeration of SAM accounts')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymous',1,'Do not allow anonymous enumeration of SAM accounts and shares')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','EveryoneIncludesAnonymous',0,'Let Everyone permissions apply to anonymous users = Disabled')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','NoLMHash',1,'Do not store LAN Manager hash')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','LmCompatibilityLevel',5,'LAN Manager auth level = NTLMv2 only, refuse LM & NTLM')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','LimitBlankPasswordUse',1,'Limit blank passwords to console logon only')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','SCENoApplyLegacyAuditPolicy',1,'Force audit policy subcategory settings')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RunAsPPL',1,'LSA protection (RunAsPPL)',$(if ([int]$os.BuildNumber -ge 22621) { 2 }))
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RequireSecuritySignature',1,'SMB server: digitally sign communications (always)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RestrictNullSessAccess',1,'Restrict anonymous access to Named Pipes and Shares')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','RequireSecuritySignature',1,'SMB client: digitally sign communications (always)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','EnablePlainTextPassword',0,'Send unencrypted password to third-party SMB servers = Disabled')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA',1,'UAC: Run all administrators in Admin Approval Mode')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ConsentPromptBehaviorAdmin',2,'UAC: prompt for consent on the secure desktop',1)
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','PromptOnSecureDesktop',1,'UAC: switch to the secure desktop')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','FilterAdministratorToken',1,'UAC: Admin Approval Mode for built-in Administrator')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','DisableCAD',0,'Interactive logon: Do not require CTRL+ALT+DEL = Disabled')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','DontDisplayLastUserName',1,"Interactive logon: Don't display last signed-in")
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ShutdownWithoutLogon',0,'Shutdown: allow without logon = Disabled')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit','ProcessCreationIncludeCmdLine_Enabled',1,'Include command line in process creation events')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest','UseLogonCredential',0,'WDigest does not keep plaintext passwords')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','AlwaysInstallElevated',0,'AlwaysInstallElevated is off (classic privilege escalation)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance','fAllowToGetHelp',0,'Remote Assistance is off')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoDriveTypeAutoRun',255,'AutoPlay off for all drives')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System','EnableSmartScreen',1,'SmartScreen on')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon','AllocateCDRoms','1','Restrict CD-ROM access to locally logged-on user')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers','AddPrinterDrivers',1,'Prevent users from installing printer drivers')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','DisableDomainCreds',1,'Do not allow storage of passwords for network authentication')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0','NTLMMinClientSec',537395200,'NTLM clients: require NTLMv2 session security + 128-bit')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0','NTLMMinServerSec',537395200,'NTLM servers: require NTLMv2 session security + 128-bit')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','EnableForcedLogOff',1,'Disconnect clients when logon hours expire')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ConsentPromptBehaviorUser',0,'UAC: automatically deny elevation for standard users')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableInstallerDetection',1,'UAC: detect application installations')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableSecureUIAPaths',1,'UAC: only elevate UIAccess apps in secure locations')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableVirtualization',1,'UAC: virtualize file and registry write failures')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','RequireSignOrSeal',1,'Domain member: encrypt or sign secure channel (always)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','RequireStrongKey',1,'Domain member: require strong session key')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LDAP','LDAPClientIntegrity',1,'LDAP client signing = Negotiate signing',2)
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','SealSecureChannel',1,'Domain member: encrypt secure channel when possible')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','SignSecureChannel',1,'Domain member: sign secure channel when possible')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoAutorun',1,'Turn off Autorun')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0','allownullsessionfallback',0,'Network security: allow LocalSystem NULL session fallback = off')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel','DisableExceptionChainValidation',0,'SEHOP on (MSS: DisableExceptionChainValidation = 0)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel','ObCaseInsensitive',1,'System objects: require case insensitivity')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager','ProtectionMode',1,'System objects: strengthen default permissions')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments','SaveZoneInformation',2,'Do not preserve zone information = Disabled (keep Mark of the Web)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','DisableCompression',1,'SMB server compression off (SMBGhost workaround; scored on Mushroom Kingdom)')
)
foreach ($o in $opts) {
    $v = Get-RegValue $o[0] $o[1]
    if ($null -eq $v) { Check ("{0,-62} not set (want {1})" -f $o[3], $o[2]) }
    elseif ([string]$v -eq [string]$o[2] -or ($null -ne $o[4] -and [string]$v -eq [string]$o[4])) { Good ("{0,-62} = {1}" -f $o[3], $v) }
    else { Flag ("{0,-62} = {1}  (want {2})" -f $o[3], $v, $o[2]) }
}
$ad = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'autodisconnect'
if ($null -ne $ad -and ($ad -gt 15 -or $ad -lt 0)) { Flag ("{0,-62} = {1}  (want 1-15)" -f 'SMB server: idle minutes before disconnecting a session', $ad) }
$psShell = Get-RegValue 'Registry::HKEY_CLASSES_ROOT\Microsoft.PowerShellScript.1\Shell' ''
if ($psShell -eq '0') { Flag 'Double-clicking a .ps1 file RUNS it (HKCR\Microsoft.PowerShellScript.1\Shell default = 0; normal is Open = Notepad)' }
$psl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' '__PSLockdownPolicy'
if ($null -ne $psl) { Check "__PSLockdownPolicy = $psl (4 = PowerShell constrained language for everyone; scored on one practice image, but it breaks most scripts, so set it last)" }
$vbs = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVirtualizationBasedSecurity'
if ($vbs -ne 1) { Check 'Virtualization-based security not enabled (DeviceGuard\EnableVirtualizationBasedSecurity; scored on a practice image)' }
$idle = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
if ($null -eq $idle) { Check ("{0,-62} not set (want 1-900)" -f 'Interactive logon: machine inactivity limit (seconds)') }
elseif ($idle -ge 1 -and $idle -le 900) { Good ("{0,-62} = {1}" -f 'Interactive logon: machine inactivity limit (seconds)', $idle) }
else { Flag ("{0,-62} = {1}  (want 1-900)" -f 'Interactive logon: machine inactivity limit (seconds)', $idle) }
$hku = Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
if ($hku -eq 1) { Flag 'HKCU AlwaysInstallElevated = 1' }

# Settings Windows leaves secure when they are absent: only a planted value is a problem.
$plantedOpts = @(
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','ForceGuest',0,'Network access: sharing and security model = Guest only (want Classic)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','DisablePasswordChange',0,'Domain member: disable machine account password changes')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','RefusePasswordChange',0,'Domain controller: refuse machine account password changes')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager','SafeDllSearchMode',1,'Safe DLL search mode')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','EnableUserControl',0,'Windows Installer: allow user control over installs')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','AllowInsecureGuestAuth',0,'SMB client: insecure guest logons')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation','AllowInsecureGuestAuth',0,'SMB client: insecure guest logons (policy)')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','NoWarningNoElevationOnInstall',0,'Point and Print: no warning or elevation on install (PrintNightmare)')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','UpdatePromptSettings',0,'Point and Print: no warning or elevation on driver update (PrintNightmare)')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','RestrictDriverInstallationToAdministrators',1,'Point and Print: printer drivers only by administrators (PrintNightmare)')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient','EnableMulticast',0,'LLMNR turned on by policy (want off: attackers answer it to steal hashes)')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','LocalAccountTokenFilterPolicy',0,'UAC remote restrictions OFF for local accounts (pass-the-hash with any local admin)')
    ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters','AllowEncryptionOracle',0,'CredSSP Encryption Oracle Remediation (2 = Vulnerable)')
    ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Print','RpcAuthnLevelPrivacyEnabled',1,'Print Spooler RPC packet privacy (PrintNightmare-era fix) turned off')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers','DisableWebPnPDownload',1,'Printer drivers downloaded over HTTP')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers','DisableHTTPPrinting',1,'Printing over HTTP allowed')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','SafeForScripting',0,'Windows Installer: IE security prompt for installer scripts turned off')
    ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service','DisableRunAs',1,'WinRM may store RunAs credentials')
)
foreach ($o in $plantedOpts) {
    $v = Get-RegValue $o[0] $o[1]
    if ($null -ne $v -and [string]$v -ne [string]$o[2]) { Flag ("{0,-62} = {1}  (want {2})" -f $o[3], $v, $o[2]) }
}
$nss = @(Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares') | Where-Object { $_ }
if ($nss.Count) { Flag "Shares anyone can open without a password (NullSessionShares): $($nss -join ', ')" }
$nsp = @(Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionPipes') | Where-Object { $_ }
$okPipes = if ($isDC) { @('netlogon', 'samr', 'lsarpc', 'browser') } else { @() }
$badPipes = @($nsp | Where-Object { $_ -notin $okPipes })
if ($badPipes.Count) { Flag "Named pipes anyone can open without a password (NullSessionPipes): $($badPipes -join ', ')$(if (-not $isDC) { ' (normally empty on a non-DC)' })" }
$rrs = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictRemoteSAM'
if ($rrs -and $rrs -match '\((A;[^)]*;;;(WD|AU|BU|AN|IU|NU))\)') { Flag "Restrict clients allowed to make remote calls to SAM lets $($Matches[2]) in: $rrs (want O:BAG:BAD:(A;;RC;;;BA))" }
$ket = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes'
if ($null -eq $ket) { Check 'Network security: Configure encryption types allowed for Kerberos = not set (CIS Server 2022: AES128 + AES256 + Future = 2147483640; leaves RC4 on until set)' }
elseif ($ket -band 3) { Flag "Kerberos allows DES (SupportedEncryptionTypes = $ket; want 2147483640 = AES only)" }
elseif ($ket -band 4) { Check "Kerberos still allows RC4 (SupportedEncryptionTypes = $ket; CIS wants 2147483640 = AES only)" }
if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy') -eq 7) { Flag 'Boot-start driver policy loads ALL drivers, even ones Windows knows are bad (EarlyLaunch\DriverLoadPolicy = 7; want 3)' }
$secLog = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
if ($secLog -and $secLog.MaximumSizeInBytes -lt 196608KB) { Check "Security event log max size is $([int]($secLog.MaximumSizeInBytes / 1KB)) KB (CIS: at least 196608 KB; Harden.ps1 sets it)" }
Info 'Security log clear history (latest 3 only):'
foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 } -MaxEvents 3 -ErrorAction SilentlyContinue)) { Check "The Security log was CLEARED at $($e.TimeCreated) by $($e.Properties[1].Value) (an attacker hiding tracks? also a forensics answer)" }

# ---------------------------------------------------------------- GROUP POLICY (Administrative Templates)
Section 'GROUP POLICY: every configured Administrative Template setting (Registry.pol)'
Info 'Same list as gpedit.msc > Administrative Templates > All Settings, sorted by State. Compare each with a baseline:'
Info 'many are legitimate, but planted ones (firewall off, Defender off, updates off, RDP without NLA...) hide here.'
function Read-PolString([byte[]]$b, [ref]$pos) {
    $start = $pos.Value
    while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }
    $s = [Text.Encoding]::Unicode.GetString($b, $start, $pos.Value - $start)
    $pos.Value += 2
    return $s
}
function Read-PolFile([string]$path) {
    # Registry.pol format: 'PReg' + version, then entries [key;value;type;size;data] in UTF-16
    $b = [IO.File]::ReadAllBytes($path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return @() }
    $p = 8
    $out = @()
    while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B) {
        $p += 2
        $key  = Read-PolString $b ([ref]$p); $p += 2
        $name = Read-PolString $b ([ref]$p); $p += 2
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6
        $size = [BitConverter]::ToUInt32($b, $p); $p += 6
        $data = [byte[]]@()
        if ($size -gt 0) { $data = [byte[]]$b[$p..($p + $size - 1)] }
        $p += $size + 2
        $val = switch ($type) {
            1       { [Text.Encoding]::Unicode.GetString($data).TrimEnd([char]0) }
            2       { [Text.Encoding]::Unicode.GetString($data).TrimEnd([char]0) }
            7       { ([Text.Encoding]::Unicode.GetString($data).TrimEnd([char]0)) -replace "`0", ' | ' }
            4       { if ($size -ge 4) { [BitConverter]::ToUInt32($data, 0) } }
            11      { if ($size -ge 8) { [BitConverter]::ToUInt64($data, 0) } }
            default { ($data | ForEach-Object { $_.ToString('X2') }) -join '' }
        }
        $out += [pscustomobject]@{ Key = $key; Name = $name; Value = $val }
    }
    return $out
}
$polFiles = @(Get-ChildItem "$env:windir\System32\GroupPolicy\Machine\Registry.pol","$env:windir\System32\GroupPolicy\User\Registry.pol","$env:windir\System32\GroupPolicyUsers\*\User\Registry.pol" -Force -ErrorAction SilentlyContinue)
if ($isDC) { $polFiles += @(Get-ChildItem "$env:SystemRoot\SYSVOL\sysvol\*\Policies\*\*\Registry.pol" -Force -ErrorAction SilentlyContinue) }
if ($polFiles.Count -eq 0) { Good 'No Registry.pol files: no Administrative Template settings are configured locally' }
foreach ($pf in $polFiles) {
    $label = $pf.FullName
    if ($isDC -and $pf.FullName -match '\{([0-9A-Fa-f-]{36})\}') { $g = Get-GPO -Guid $Matches[1] -ErrorAction SilentlyContinue; if ($g) { $label = "GPO '$($g.DisplayName)'  $($pf.FullName)" } }
    Out-Line ''
    Info $label
    foreach ($e in Read-PolFile $pf.FullName) { Check ("{0} \ {1} = {2}" -f $e.Key, $e.Name, $e.Value) }
}
Info 'Local Group Policy scripts (startup/shutdown/logon/logoff):'
$lgpScripts = Get-ChildItem "$env:windir\System32\GroupPolicy\*\Scripts" -Recurse -File -Force -ErrorAction SilentlyContinue
if ($lgpScripts) { foreach ($f in $lgpScripts) { Flag "$($f.FullName)"; if ($f.Extension -eq '.ini') { Get-Content -LiteralPath $f.FullName | Where-Object { $_.Trim() } | ForEach-Object { Info (Add-Source "        $_" 'that file') } } } } else { Info '    none' }

# ---------------------------------------------------------------- DEFENSIVE COUNTERMEASURES
Section 'DEFENSIVE COUNTERMEASURES (firewall, Defender, SMB, RDP)'
$mps = Get-Service MpsSvc
if (-not $mps) { Flag "The firewall service (MpsSvc) cannot be found: its settings under HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc are missing or damaged, so there is no firewall. Harden.ps1 puts them back (then reboot)" }
if ($mps -and $mps.Status -ne 'Running') { Flag "The firewall service (MpsSvc) is $($mps.Status) / $($mps.StartType) - the firewall is not filtering anything, whatever the profiles say" }
# Each of these shares a svchost process with services of the same account; a changed account means error 1079 (King Arthur's Castle).
foreach ($pair in @(@('MpsSvc', 'LocalService'), @('BFE', 'LocalService'), @('EventLog', 'LocalService'), @('WinDefend', 'LocalSystem'), @('Dnscache', 'NetworkService'), @('wuauserv', 'LocalSystem'))) {
    $on = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$($pair[0])" 'ObjectName'
    if ($on -and ($on -replace '^(?i)NT AUTHORITY\\', '') -ne $pair[1]) { Flag "Service $($pair[0]) logs on as '$on' (Windows: $($pair[1])), so it cannot start (error 1079). Fix ObjectName under HKLM\SYSTEM\CurrentControlSet\Services\$($pair[0]) in regedit, then reboot" }
}
$mpsDep = @((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc').GetValue('DependOnService', $null)) | Where-Object { $_ }
if (@($mpsDep | Where-Object { $_ -notin 'mpsdrv', 'bfe', 'nsi' }).Count) { Flag "MpsSvc depends on $($mpsDep -join ', ') (Windows uses mpsdrv, bfe, nsi). A planted dependency that never starts keeps the firewall off. Fix HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc\DependOnService in regedit (sc.exe config is denied for this service), then reboot." }
$fwProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
if ($fwProfiles.Count -ne 3) { Skip-Check 'complete effective firewall profile inventory' }
if (-not $fwProfiles.Count) {
    # The cmdlets need the firewall service; with it stopped, read the stored profile settings instead.
    Info '    (firewall cmdlets unavailable while MpsSvc is stopped - reading the stored profile settings from the registry)'
    $fwp = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
    $fwProfiles = foreach ($pn in @(@('Domain','DomainProfile'), @('Private','StandardProfile'), @('Public','PublicProfile'))) {
        $en = Get-RegValue "$fwp\$($pn[1])" 'EnableFirewall'; $ib = Get-RegValue "$fwp\$($pn[1])" 'DefaultInboundAction'
        [pscustomobject]@{ Name = $pn[0]; StoredOnly = $true; Enabled = $en; DefaultInboundAction = $(if ($null -eq $ib) { 'unknown' } elseif ($ib -eq 0) { 'Allow' } else { 'Block' }) }
    }
}
foreach ($p in $fwProfiles) {
    if ($p.StoredOnly) { Check "Stored firewall profile $($p.Name): Enabled=$($p.Enabled) Inbound=$($p.DefaultInboundAction) (effective state unknown)"; continue }
    if ($p.Enabled -eq 'True' -or $p.Enabled -eq $true) { Good "Firewall $($p.Name) profile enabled (inbound default: $($p.DefaultInboundAction))" } else { Flag "Firewall $($p.Name) profile is OFF" }
    if ([string]$p.DefaultInboundAction -eq 'Allow') { Flag "Firewall $($p.Name) profile ALLOWS inbound connections that match no rule (should be Block)" }
    if ([string]$p.DefaultOutboundAction -eq 'Block') { Check "Firewall $($p.Name) profile BLOCKS outbound connections: this can stop updates and the score report from reaching the server unless the README asks for it" }
}
foreach ($pp in 'DomainProfile','PrivateProfile','PublicProfile') {
    if ((Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'DefaultInboundAction') -eq 0) { Flag "Group Policy makes the $pp firewall ALLOW unmatched inbound connections (WindowsFirewall\$pp DefaultInboundAction=0)" }
}
foreach ($pp in 'DomainProfile','PrivateProfile','PublicProfile') {
    $v = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall'
    if ($v -eq 0) { Flag "Group Policy turns the firewall OFF for $pp (HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp EnableFirewall=0)" }
}
Info 'Effective enabled firewall rules (including named groups, inbound blocks and outbound rules):'
try {
    foreach ($fr in Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -ErrorAction Stop) {
        $label = "$($fr.Direction) $($fr.Action) $($fr.DisplayName) [$($fr.Name)] $($fr.Profile) $($fr.PolicyStoreSourceType)"
        try {
            $pf = $fr | Get-NetFirewallPortFilter -ErrorAction Stop
            $app = $fr | Get-NetFirewallApplicationFilter -ErrorAction Stop
            $sv = $fr | Get-NetFirewallServiceFilter -ErrorAction Stop
            $af = $fr | Get-NetFirewallAddressFilter -ErrorAction Stop
            $detail = "$label $($pf.Protocol) port $($pf.LocalPort -join ',') remote $($af.RemoteAddress -join ',') program $($app.Program) service $($sv.Service)"
            if ($fr.Action -eq 'Block' -or -not $fr.Group) { Check $detail } else { Info $detail }
        } catch { Skip-Check "filters for $label" }
    }
} catch { Skip-Check 'effective firewall rules' }

$mp = $null
try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
if ($mp) {
    if ($mp.AntivirusEnabled)          { Good 'Defender antivirus enabled' } else { Flag 'Defender antivirus is DISABLED' }
    if ($mp.RealTimeProtectionEnabled) { Good 'Defender real-time protection on' } else { Flag 'Defender real-time protection is OFF' }
    Info "Tamper protection: $($mp.IsTamperProtected)   Signatures: $($mp.AntivirusSignatureLastUpdated)"
} else { Flag 'Could not query Defender (service stopped or removed?)' }
# What Defender already caught (and whether it was allowed to act): a detection names the malware file for you.
$det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Limit-Output 10)
if ($det.Count) {
    $names = @{}; foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = $t.ThreatName }
    foreach ($d in $det) { Check ("Defender detected {0} at {1:g}: {2} (action: {3})" -f $names[[string]$d.ThreatID], $d.InitialDetectionTime, (@($d.Resources) -join '; '), $d.ThreatStatusID) }
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1121, 1122 } -MaxEvents 5 -ErrorAction SilentlyContinue)) {
    Info ("    ASR {0} at {1:g}: {2}" -f $(if ($e.Id -eq 1121) { 'blocked' } else { 'audited' }), $e.TimeCreated, (($e.Message -split "`r?`n" | Where-Object { $_ -match 'Path:|Process Name:' }) -join ' ').Trim())
}
# On Windows Server, Defender is a feature that can be uninstalled outright (then WinDefend and every Mp* cmdlet are gone).
$wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
if ($wdFeat -and -not $wdFeat.Installed) { Flag "The Microsoft Defender FEATURE is uninstalled (state: $($wdFeat.InstallState)). Fix: Install-WindowsFeature Windows-Defender, then reboot (Harden.ps1 does this)" }
$pref = Get-MpPreference -ErrorAction SilentlyContinue
foreach ($n in 'ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress') {
    if ($pref.$n) { Check "Defender $n : $($pref.$n -join '; ')   (remove unless it is the scoring engine, e.g. C:\aeacus on some practice images)" }
}
foreach ($x in @($pref.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) { Flag "Defender excludes the whole $x drive" }
foreach ($x in @(@($pref.ExclusionPath) + @($pref.ExclusionProcess)) | Where-Object { $_ -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|scr|sys)$' -and $_ -notmatch '(?i)\\aeacus\\' } | Select-Object -Unique) {
    Flag "Defender excludes one specific program: $x  (malware often whitelists itself - look at that file)"
}
$riskyExt = '^(?i)(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|com|msi|sys|cpl|lnk|jar)$'
foreach ($x in @($pref.ExclusionExtension) | Where-Object { $_ -and $_.TrimStart('.') -match $riskyExt } | ForEach-Object { $_.TrimStart('.').ToLower() } | Select-Object -Unique) {
    Flag "Defender ignores EVERY .$x file (extension exclusion). No scoring engine needs this. Fix: Remove-MpPreference -ExclusionExtension $x (also '.$x' if listed)"
}
$defPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
foreach ($n in 'DisableAntiSpyware','DisableAntiVirus') { if ((Get-RegValue $defPol $n) -eq 1) { Flag "Policy $n = 1 (Defender disabled by policy)" } }
foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableOnAccessProtection','DisableScanOnRealtimeEnable','DisableIOAVProtection','DisableScriptScanning') {
    if ((Get-RegValue "$defPol\Real-Time Protection" $n) -eq 1) { Flag "Policy Real-Time Protection\$n = 1" }
}
# 'Specify threat alert levels at which default action should not be taken': value name = level (4 high, 5 severe), data 6 = ignore/allow
$tsda = Get-Item -LiteralPath "$defPol\Threats\ThreatSeverityDefaultAction" -ErrorAction SilentlyContinue
if ($tsda) {
    foreach ($lvl in $tsda.GetValueNames()) {
        $lvlName = switch ($lvl) { '1' {'low'} '2' {'moderate'} '4' {'high'} '5' {'severe'} default { $lvl } }
        if ([string]$tsda.GetValue($lvl) -in '6','9') { Flag "Policy tells Defender to IGNORE $lvlName threats (Threats\ThreatSeverityDefaultAction\$lvl = $($tsda.GetValue($lvl)))" }
    }
}
if ((Get-RegValue "$defPol\Spynet" 'SpynetReporting') -eq 0) { Flag 'Policy turns off cloud-delivered protection (Spynet\SpynetReporting = 0)' }
if ($pref) {
    if ($pref.DisableArchiveScanning) { Check 'Defender does not look inside archives (Set-MpPreference -DisableArchiveScanning $false)' }
    $tid = @(@($pref.ThreatIDDefaultAction_Ids) | Where-Object { $_ }); $tac = @($pref.ThreatIDDefaultAction_Actions)
    for ($i = 0; $i -lt $tid.Count; $i++) { if ([int]$tac[$i] -in 6, 9) { Flag "Defender always ALLOWS threat ID $($tid[$i]) (see it: Get-MpThreatCatalog -ThreatID $($tid[$i]))" } }
    if ($pref.MAPSReporting -eq 0) { Check 'Cloud-delivered protection (MAPS) is off' }
    if ($pref.PUAProtection -ne 1) { Check 'Potentially unwanted app (PUA) blocking is off' }
    foreach ($n in 'DisableScriptScanning','DisableBehaviorMonitoring','DisableIOAVProtection','DisableRealtimeMonitoring','DisableBlockAtFirstSeen') {
        if ($pref.$n -eq $true) { Flag "Defender setting $n = True" }
    }
    foreach ($lv in 'Severe','High','Moderate','Low') {
        $a = $pref."${lv}ThreatDefaultAction"
        if ($a -in 6, 9) { $txt = "Defender default action for $lv threats = $(if ($a -eq 6) {'Allow'} else {'NoAction'})"; if ($lv -in 'Severe','High') { Flag $txt } else { Check $txt } }
    }
    if ($pref.EnableControlledFolderAccess -ne 1) { Check 'Controlled folder access is off (test before enabling: it can stop README apps from saving to Documents)' }
    $asrIds = @(@($pref.AttackSurfaceReductionRules_Ids) | Where-Object { $_ })   # @() keeps a single rule as a list
    $asrAct = @($pref.AttackSurfaceReductionRules_Actions)
    if ($asrIds.Count -eq 0) { Check 'No Attack Surface Reduction (ASR) rules configured' }
    for ($i = 0; $i -lt $asrIds.Count; $i++) {
        $act = switch ([int]$asrAct[$i]) { 0 {'Disabled'} 1 {'Block'} 2 {'Audit'} 6 {'Warn'} default { $asrAct[$i] } }
        if ($act -eq 'Disabled') { Check "ASR rule $($asrIds[$i]) is set to Disabled" } else { Info "ASR rule $($asrIds[$i]) = $act" }
    }
    if ($pref.AttackSurfaceReductionOnlyExclusions) { Check "ASR exclusions: $($pref.AttackSurfaceReductionOnlyExclusions -join '; ')" }
}

$bl = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
if ($bl) { if ($bl.ProtectionStatus -ne 'On') { Check "BitLocker on C: is $($bl.VolumeStatus) / protection $($bl.ProtectionStatus) (some images score turning it on - only if the README allows)" } else { Good 'BitLocker protects C:' } }
else {
    $mb = (manage-bde -status C: 2>$null) -join ' '
    if ($mb -match 'Protection Status:\s+Protection (On|Off)') { if ($Matches[1] -ne 'On') { Check 'BitLocker protection on C: is OFF (some images score turning it on - only if the README allows)' } }
    else { Info 'BitLocker: not available on this system (feature not installed)' }
}

Info 'Exploit protection (Windows Security > App & browser control > Exploit protection):'
$sysMit = Get-ProcessMitigation -System
if ($sysMit) {
    $pairs = @(@('DEP', $sysMit.Dep.Enable), @('CFG', $sysMit.Cfg.Enable), @('SEHOP', $sysMit.SEHOP.Enable),
               @('Bottom-up ASLR', $sysMit.Aslr.BottomUp), @('High-entropy ASLR', $sysMit.Aslr.HighEntropy), @('Mandatory ASLR', $sysMit.Aslr.ForceRelocateImages))
    foreach ($pr in $pairs) { if ([string]$pr[1] -eq 'OFF') { Flag "System exploit protection: $($pr[0]) is OFF" } else { Info ("    {0,-18} {1}" -f $pr[0], $pr[1]) } }
}
foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue) {
    if ($null -eq $k.GetValue('MitigationOptions', $null)) { continue }
    $m = Get-ProcessMitigation -Name $k.PSChildName
    if (-not $m) { continue }
    $off = @()
    if ([string]$m.Dep.Enable -eq 'OFF') { $off += 'DEP' }
    if ([string]$m.Cfg.Enable -eq 'OFF') { $off += 'CFG' }
    if ([string]$m.Aslr.BottomUp -eq 'OFF') { $off += 'BottomUp ASLR' }
    if ([string]$m.Aslr.HighEntropy -eq 'OFF') { $off += 'HighEntropy ASLR' }
    if ([string]$m.SEHOP.Enable -eq 'OFF') { $off += 'SEHOP' }
    if ($off) { Check "Exploit protection override for $($k.PSChildName): $($off -join ', ') OFF" }
}
$bcd = bcdedit /enum '{current}' 2>$null
foreach ($bk in 'debug','bootdebug','testsigning','nointegritychecks') {
    if ($bcd | Select-String -Pattern "^\s*$bk\s+Yes") { Flag "Boot option '$bk' is ON (bcdedit /set {current} $bk off)" }
}
$nxLine = $bcd | Select-String -Pattern '^\s*nx\s+(\S+)'
if ($nxLine) {
    $nx = $nxLine.Matches[0].Groups[1].Value
    if ($nx -eq 'AlwaysOff') { Flag 'DEP is AlwaysOff (bcdedit nx)' } elseif ($nx -eq 'OptIn') { Flag 'DEP is OptIn (Windows Server default is OptOut, so this was changed): sysdm.cpl > Advanced > Performance > Data Execution Prevention > Turn on DEP for all programs, or Harden.ps1 -ExploitProtection' } else { Info "    DEP (bcdedit nx): $nx" }
}
foreach ($lp in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers','HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers') {
    $lk = Get-Item -LiteralPath $lp -ErrorAction SilentlyContinue
    if ($lk) { foreach ($n in $lk.GetValueNames()) { if ([string]$lk.GetValue($n) -match 'DisableNX') { Flag "DEP exception for $n" } } }
}
$hvci = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
Info "    Memory integrity (HVCI) registry value: $(if ($null -eq $hvci) {'not set'} else {$hvci})  (may not be supported inside a VM)"

Info 'Firewall rules pushed by Group Policy (these override local rules):'
$gpRules = @(Get-NetFirewallRule -PolicyStore RSOP -ErrorAction SilentlyContinue)
if ($gpRules.Count -gt 0) { foreach ($r in $gpRules) { Check ("GP firewall rule: {0}  {1} {2} enabled={3}" -f $r.DisplayName, $r.Direction, $r.Action, $r.Enabled) } } else { Info '    none' }

$smb = Get-SmbServerConfiguration
if ($smb) {
    if ($smb.EnableSMB1Protocol) { Flag 'SMBv1 is enabled on the SMB server' } else { Good 'SMBv1 server disabled' }
    if (-not $smb.RequireSecuritySignature) { Check 'SMB server does not require signing' }
    if (-not $smb.EnableSMB2Protocol) { Flag 'SMBv2/3 server is DISABLED (this has been a penalty when SMB is needed)' }
    if (-not $smb.EncryptData) { Check 'SMB encryption (EncryptData) is off' }
    Info ("    SMB server: SMB1={0} SMB2={1} RequireSigning={2} EncryptData={3} RejectUnencrypted={4}" -f $smb.EnableSMB1Protocol, $smb.EnableSMB2Protocol, $smb.RequireSecuritySignature, $smb.EncryptData, $smb.RejectUnencryptedAccess)
}
if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start') -eq 4) { Flag 'SMBv2/3 CLIENT driver (mrxsmb20) is disabled - this was a 5-point penalty' }
$lw = Get-Service LanmanWorkstation
if ($lw -and $lw.StartType -eq 'Disabled') { Flag 'Workstation service (SMB client) is Disabled' }
$rdpOff = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ($rdpOff -eq 0) {
    Check 'Remote Desktop is ON. Keep it only if the README needs it.'
    $nla = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    if ($nla -ne 1) { Flag 'RDP does not require Network Level Authentication' }
    $lvl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'SecurityLayer'
    if ($lvl -ne 2) { Check "RDP SecurityLayer = $lvl (2 = TLS)" }
    $tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    if ((Get-RegValue $tsp 'fEncryptRPCTraffic') -ne 1) { Check 'RDP: "Require secure RPC communication" is not enabled (Terminal Services\fEncryptRPCTraffic)' }
    $localLevel = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel'
    if ($null -ne $localLevel -and $localLevel -lt 3) { Check 'RDP: local MinEncryptionLevel below High' }
    if ((Get-RegValue $tsp 'MinEncryptionLevel') -lt 3) { Check 'RDP: client connection encryption level is not High (Terminal Services\MinEncryptionLevel = 3)' }
} else { Check 'Remote Desktop is OFF. If the README lists RDP as a critical service, turn it on (System Properties > Remote). Harden.ps1 applies the secure RDP settings either way.' }
$tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
foreach ($sk in $tsPol, 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp') { $sh = Get-RegValue $sk 'Shadow'; if ($sh -in 2, 4) { Flag "RDP shadowing without asking: $sk\Shadow = $sh lets an administrator $(if ($sh -eq 2) { 'control' } else { 'watch' }) a session and the user is not asked (Harden.ps1 fixes it)" } }
if ((Get-RegValue $tsPol 'UserAuthentication') -eq 0) { Flag 'Group Policy turns OFF RDP Network Level Authentication (Terminal Services\UserAuthentication = 0)' }
if ((Get-RegValue $tsPol 'fDenyTSConnections') -eq 0) { Check 'Group Policy forces Remote Desktop ON (Terminal Services\fDenyTSConnections = 0)' }
foreach ($p in $tsPol, 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp') {
    $sh = Get-RegValue $p 'Shadow'
    if ($sh -in 2, 4) { Flag "RDP sessions can be watched without asking the user ($p Shadow = $sh)" }
}
$wrm = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'
foreach ($side in 'Service','Client') {
    if ((Get-RegValue "$wrm\$side" 'AllowBasic') -eq 1) { Flag "WinRM $side allows Basic authentication" }
    if ((Get-RegValue "$wrm\$side" 'AllowUnencryptedTraffic') -eq 1) { Flag "WinRM $side allows unencrypted traffic" }
}

if ((Get-Service WinRM).Status -eq 'Running') {   # the local settings (winrm set ...); a policy value of 0 wins over them
    if ((Get-RegValue "$wrm\Service" 'AllowBasic') -ne 0 -and (Get-Item WSMan:\localhost\Service\Auth\Basic).Value -eq 'true') { Flag 'WinRM Service allows Basic authentication (local setting)' }
    if ((Get-RegValue "$wrm\Service" 'AllowUnencryptedTraffic') -ne 0 -and (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value -eq 'true') { Flag 'WinRM Service allows unencrypted traffic (local setting)' }
}
$esc = 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components'
foreach ($pair in @(@('{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', 'Administrators'), @('{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}', 'Users'))) {
    $iv = Get-RegValue "$esc\$($pair[0])" 'IsInstalled'
    if ($null -ne $iv -and $iv -eq 0) { Check "IE Enhanced Security Configuration is OFF for $($pair[1]) (Server Manager > Local Server; Harden.ps1 turns it on)" }
}

Info 'Windows features that are usually unwanted (Server Manager > Remove Roles and Features):'
foreach ($f in 'SMB1Protocol','MicrosoftWindowsPowerShellV2Root','MicrosoftWindowsPowerShellV2','TelnetClient','TFTP','IIS-FTPServer','SimpleTCP','Printing-Foundation-LPDPrintService') {
    $feat = Get-WindowsOptionalFeature -Online -FeatureName $f
    if ($feat -and $feat.State -eq 'Enabled') { if ($f -like 'IIS-*') { Check "$f is enabled (fine only if README needs FTP)" } else { Flag "Optional feature $f is enabled" } }
}
# Roles and features that are a README decision (SMB1, PowerShell 2.0, Telnet, TFTP and Simple TCP/IP are flagged just above by their DISM names).
$featAsk = [ordered]@{ 'Web-DAV-Publishing' = 'WebDAV publishing (lets clients write to the web site)'; 'SNMP-Service' = 'SNMP'; 'WINS' = 'WINS'; 'Web-Mgmt-Service' = 'IIS remote management';
              'RSAT-SNMP' = 'SNMP tools'; 'Remote-Access' = 'Remote Access / VPN'; 'DHCP' = 'DHCP server'; 'Print-Services' = 'Print server'; 'ADCS-Cert-Authority' = 'Certificate Authority'; 'ADCS-Web-Enrollment' = 'CA web enrollment (ESC8 relay target over HTTP)';
              'NFS-Server' = 'NFS server (exports without SMB permissions)'; 'Hyper-V' = 'Hyper-V'; 'Windows-Server-Backup' = 'Windows Server Backup'; 'WDS' = 'Windows Deployment Services'; 'Web-Basic-Auth' = 'IIS Basic authentication (passwords in clear text without HTTPS)' }
$allFeat = @(Get-WindowsFeature -ErrorAction SilentlyContinue | Where-Object Installed)
foreach ($ft in $allFeat) {
    if ($featAsk.Contains($ft.Name)) { Check "Server feature installed: $($ft.Name) - $($featAsk[$ft.Name]). Keep only if the README needs it." }
}
if ($allFeat.Count) {
    Info 'Installed server roles:'
    $allFeat | Where-Object { $_.FeatureType -eq 'Role' } | ForEach-Object { Info "    $($_.Name)  ($($_.DisplayName))" }
}

# ---------------------------------------------------------------- SERVICES
Section 'SERVICE AUDITING'
$svcs = Get-CimInstance Win32_Service
$review = @{ 'TlntSvr'='Telnet server'; 'RemoteRegistry'='Remote Registry'; 'SNMP'='SNMP'; 'SNMPTRAP'='SNMP Trap'; 'SSDPSRV'='SSDP Discovery'; 'upnphost'='UPnP Device Host';
             'ftpsvc'='IIS FTP'; 'W3SVC'='IIS web'; 'TermService'='Remote Desktop'; 'Spooler'='Print Spooler'; 'simptcp'='Simple TCP/IP'; 'iprip'='RIP Listener';
             'WebClient'='WebDAV client'; 'RemoteAccess'='Routing and Remote Access'; 'SharedAccess'='Internet Connection Sharing'; 'Fax'='Fax';
             'sshd'='OpenSSH server'; 'FileZilla Server'='FileZilla FTP'; 'MSSQLSERVER'='SQL Server'; 'MySQL'='MySQL'; 'CertSvc'='AD Certificate Services';
             'WinRM'='Windows Remote Management (on by default on Server 2022; Server Manager uses it)'; 'lfsvc'='Geolocation'; 'NetTcpPortSharing'='Net.Tcp Port Sharing'; 'TapiSrv'='Telephony';
             'Browser'='Computer Browser'; 'p2psvc'='Peer Networking'; 'WMSVC'='IIS Web Management'; 'MSFTPSVC'='old IIS FTP';
             'DHCPServer'='DHCP Server'; 'WDSServer'='Windows Deployment Services'; 'SMTPSVC'='IIS SMTP'; 'MSMQ'='Message Queuing (QueueJumper CVE-2023-21554)';
             'NfsService'='NFS server'; 'WINS'='WINS'; 'TermServLicensing'='RD Licensing'; 'ServerManagementGateway'='Windows Admin Center'; 'IISADMIN'='IIS 6 metabase';
             'Wecsvc'='Event Collector'; 'RasMan'='Remote Access Connection Manager' }
Info 'Services worth a README decision (state / start mode):'
foreach ($s in $svcs) {
    if ($review.ContainsKey($s.Name)) { Check ("{0,-22} {1,-28} {2,-8} {3}" -f $s.Name, $review[$s.Name], $s.State, $s.StartMode) }
}
Out-Line ''
Info 'Services whose binary is NOT under C:\Windows or Program Files (look closely at each):'
foreach ($s in $svcs) {
    $p = [string]$s.PathName
    if (-not $p) { continue }
    $exe = if ($p -match '^"?([^"]+?\.(exe|com|bat|cmd))') { $Matches[1] } elseif ($p.StartsWith('"')) { $p.Split('"')[1] } else { $p.Split(' ')[0] }
    if ($exe -notmatch '^(?i)(C:\\Windows\\|C:\\Program Files|C:\\ProgramData\\Microsoft\\Windows Defender)' -and $exe -notmatch '^(?i)\\SystemRoot\\|^system32\\') {
        if (Is-Engine $p) { Info ("    {0,-22} {1,-8} {2}   <- scoring engine: leave it alone" -f $s.Name, $s.State, $p) }
        else { Flag (Add-Source ("{0,-22} {1,-8} {2}" -f $s.Name, $s.State, $p) "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name), value ImagePath") }
    }
    if (-not $p.StartsWith('"') -and $p -match '^[A-Za-z]:\\[^"]* [^"]*\.exe' -and $p -notmatch '^(?i)C:\\Windows\\') {
        Check (Add-Source "Unquoted service path with a space: $($s.Name) -> $p" "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name), value ImagePath")
    }
}
# Malware swapped into a built-in service: the service still has a ServiceDll (it belongs in svchost) but runs some other exe,
# or its exe sits in an unusual folder under C:\Windows (e.g. C:\Windows\Globalization\Sorting\...).
foreach ($s in $svcs) {
    $p = [string]$s.PathName
    if (-not $p) { continue }
    $sdll = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters" 'ServiceDll'
    foreach ($dll in $sdll, (Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)" 'ServiceDll')) {
        if ($dll -and $dll -notmatch '^(?i)("?C:\\Windows\\|%SystemRoot%\\|%windir%\\|\\SystemRoot\\)') { Flag "Service $($s.Name) loads a DLL from outside Windows: $dll" }
    }
    if ($sdll -and $p -notmatch '(?i)\\(svchost|lsass)\.exe') { Flag "Service $($s.Name) has a ServiceDll (normally runs in svchost) but runs: $p" }   # EFS, KeyIso, Netlogon, VaultSvc run in lsass
    $exe = if ($p -match '^"?([^"]+?\.(exe|com|bat|cmd))') { $Matches[1] } else { $p.Split(' ')[0] }
    if ($exe -match '^[a-z]:\\' -and -not (Is-Engine $exe) -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
            if ($sig.Status -ne 'Valid') { Check "Service $($s.Name) signature $($sig.Status): $exe" }
        } catch { Skip-Check "service signature for $($s.Name)" }
    }
    if ($exe -match '^(?i)C:\\Windows\\' -and $exe -notmatch '^(?i)C:\\Windows\\(System32|SysWOW64|Microsoft\.NET|servicing|ADWS|WinSxS|PSSDNSvc|vss|CCM|ccmsetup|SystemApps|ImmersiveControlPanel|explorer\.exe)') {
        # PsExec and Impacket's psexec copy a program straight into C:\Windows and run it as a service with a random name
        $inRoot = $exe -match '^(?i)C:\\Windows\\[^\\]+$'
        $knownRoot = $exe -match '^(?i)C:\\Windows\\(regedit|HelpPane|notepad|bfsvc|hh|splwow64|winhlp32|write)\.exe$'
        if ($exe -match '(?i)\\(PSEXESVC|RemComSvc|paexec[^\\]*)\.exe$') { Flag "Service $($s.Name) is a remote-execution service (PsExec/RemCom/PAExec): $p" }
        elseif ($inRoot -and -not $knownRoot -and (Get-AuthenticodeSignature -FilePath $exe -ErrorAction SilentlyContinue).Status -ne 'Valid') { Flag "Service $($s.Name) runs an unsigned program straight from C:\Windows: $p  (how PsExec/Impacket leave a backdoor service: random service name, random .exe)" }
        else { Check "Service $($s.Name) runs from an unusual Windows folder: $p" }
    }
}
foreach ($s in $svcs | Where-Object { $_.PathName -match '(?i)\\(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|nc|ncat)\.exe' -and $_.Name -notmatch '^(?i)(WinDefend|Sense)$' }) {
    Flag (Add-Source "Service $($s.Name) runs a shell/LOLBin: $($s.PathName)" "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name), value ImagePath")
}

Out-Line ''
Info 'Services that should be running (a stopped one may be the vulnerability, or will break things):'
$mustRun = 'EventLog','MpsSvc','BFE','WinDefend','RpcSs','Dnscache','SamSs'
if ($isDC) { $mustRun += 'NTDS','ADWS','Kdc','Netlogon','LanmanServer','LanmanWorkstation','W32Time','DFSR','Dfs'; if (Get-Service DNS) { $mustRun += 'DNS' } }
foreach ($n in $mustRun) {
    $s = Get-Service $n
    if (-not $s) { if ($n -ne 'WinDefend') { Flag "Service $n is missing" } else { Check 'Defender service (WinDefend) not present' }; continue }
    if ($s.StartType -eq 'Disabled' -or $s.Status -ne 'Running') {
        Flag ("{0,-18} {1} / {2}  <- should be running{3}" -f $n, $s.Status, $s.StartType, $(if ($isDC -and $n -in 'NTDS','ADWS','Kdc','Netlogon','DNS','DFSR','Dfs') {' (Active Directory needs it)'} else {''}))
        # The Service Control Manager logs why a start failed (7000/7001/7023/7024); show the latest one for this service.
        $why = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7000, 7001, 7003, 7023, 7024 } -MaxEvents 300 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match [regex]::Escape($s.DisplayName) } | Select-Object -First 1
        if ($why) { Info ("        last start error ({0:g}): {1}" -f $why.TimeCreated, ($why.Message -replace '\s+', ' ')) }
        foreach ($dep in @($s.ServicesDependedOn)) { if ($dep.Status -ne 'Running') { Info "        depends on $($dep.Name), which is $($dep.Status) / $($dep.StartType)" } }
        $img = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$n" 'ImagePath'
        Info "        ImagePath: $img"
    }
}
if ($isDC) { $sp = Get-Service Spooler; if ($sp -and $sp.Status -eq 'Running') { Flag 'Print Spooler is running on a domain controller (PrintNightmare). Disable it unless the README needs printing.' } }
foreach ($n in 'wuauserv','W32Time','BITS','CryptSvc','LanmanWorkstation') { $s = Get-Service $n; if ($s -and $s.StartType -eq 'Disabled') { Flag "$n is Disabled (should not be)" } }

Info 'Hidden services (in the registry but invisible to services.msc / Get-Service):'
$scm = @{}
foreach ($s in Get-Service) { $scm[$s.Name.ToLower()] = $true }
$hiddenFound = $false
foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services') {
    $t = $k.GetValue('Type', $null); $img = $k.GetValue('ImagePath', $null)
    if ($null -eq $t -or -not $img) { continue }
    if (($t -band 0x30) -and -not ($t -band 0xC0) -and -not $scm.ContainsKey($k.PSChildName.ToLower())) { Flag "Hidden service: $($k.PSChildName) -> $img"; $hiddenFound = $true }
}
if (-not $hiddenFound) { Info '    none' }

Info 'Kernel drivers outside the Windows driver folders, or known attack drivers (mimikatz mimidrv, vulnerable-driver kits):'
$drvFound = $false
foreach ($drv in Get-CimInstance Win32_SystemDriver) {
    $drvPath = [string]$drv.PathName
    $drvBad = ($drv.Name -match '(?i)^(mimidrv|mimikatz|kprocesshacker|rtcore64|gdrv|dbutil_2_3|winring0|capcom|iqvw64e|asrdrv)') -or ($drvPath -match '(?i)mimidrv|mimikatz')
    $drvFile = $drvPath -replace '^\\\?\?\\', '' -replace '^(?i)\\SystemRoot\\', "$env:SystemRoot\"
    if (-not $drvBad -and $drvFile -and [IO.File]::Exists($drvFile)) {
        $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($drvFile)
        if ("$($vi.CompanyName) $($vi.ProductName) $($vi.OriginalFilename) $($vi.InternalName)" -match $mimiRx) { $drvBad = $true }
    }
    $drvOdd = $drvPath -and $drvPath -notmatch '(?i)^(\\\?\?\\)?(C:\\Windows\\(System32|SysWOW64)\\(drivers|DriverStore)\\|C:\\Windows\\System32\\[^\\]+\.sys$|C:\\ProgramData\\Microsoft\\Windows Defender\\)'
    if ($drvBad) { Flag "Attack driver: $($drv.Name) ($($drv.State), $($drv.StartMode)) -> $drvPath"; $drvFound = $true }
    elseif ($drvOdd -and $drv.StartMode -ne 'Disabled') { Check ("Driver {0,-20} {1,-8} {2,-7} {3}" -f $drv.Name, $drv.State, $drv.StartMode, $drvPath); $drvFound = $true }
}
if (-not $drvFound) { Info '    none' }

Info 'Service permissions (sc sdshow): DENY entries (locked services) and non-admins who can reconfigure a service (privilege escalation):'
$svcBroad = @{ 'WD' = 'Everyone'; 'AU' = 'Authenticated Users'; 'BU' = 'Users'; 'IU' = 'Interactive'; 'DU' = 'Domain Users'; 'AN' = 'Anonymous'; 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users' }
foreach ($s in Get-Service) {
    $sd = (sc.exe sdshow $s.Name 2>$null) -join ''
    if ($sd -match '\(D;') { Check "$($s.Name): $sd" }
    foreach ($m in [regex]::Matches($sd, '\(A;[^;]*;([A-Z]+);;;([A-Z]{2}|S-1-[\d-]+)\)')) {
        $who = $m.Groups[2].Value
        $created = $who -match '^S-1-5-21-[\d-]+-(\d+)$' -and [int64]$Matches[1] -ge 1000   # an account or group someone created
        if (-not $svcBroad.ContainsKey($who) -and -not $created) { continue }
        $rights = @([regex]::Matches($m.Groups[1].Value, '..') | ForEach-Object { $_.Value })   # two-letter codes; never search the joined string
        $bad = @($rights | Where-Object { $_ -in 'DC', 'WD', 'WO', 'GA', 'GW', 'SD' })
        if (-not $bad.Count) { continue }
        $whoName = if ($svcBroad.ContainsKey($who)) { $svcBroad[$who] } else { try { ([Security.Principal.SecurityIdentifier]$who).Translate([Security.Principal.NTAccount]).Value } catch { $who } }
        $what = ($bad | ForEach-Object { @{DC='change its config (binary path)';WD='change its permissions';WO='take ownership';GA='do anything';GW='write it';SD='delete it'}[$_] } | Select-Object -Unique) -join ', '
        # A created GROUP is often an app's own admin group (Service Fabric's ServiceFabricAdministrators); a single USER or a broad group is the plant.
        $isUser = $svcBroad.ContainsKey($who)
        if (-not $isUser) { if (Get-LocalUser -SID $who -ErrorAction SilentlyContinue) { $isUser = $true } elseif ($isDC -and (Get-ADUser -Filter "objectSid -eq '$who'" -ErrorAction SilentlyContinue)) { $isUser = $true } }
        $line = "Service $($s.Name): $whoName may $what. Fix: sc.exe sdset $($s.Name) with the default SDDL (sc.exe sdshow on a clean machine)"
        if ($isUser) { Flag $line } else { Check "$line   (a group: is it that program's own admin group?)" }
    }
}
Info 'Services that run a command when they fail (sc qfailure; a quiet persistence trick):'
$failFound = $false
foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $fc = $k.GetValue('FailureCommand', $null)
    if (-not $fc -or (Is-Engine $fc)) { continue }
    # The command only runs if a failure action is "Run a program" (SC_ACTION_RUN_COMMAND = 3). Windows itself ships
    # placeholder commands with no such action (KPSSVC and WEPHOSTSVC: 'not used'; MSiSCSI: 'customScript.cmd').
    $fa = $k.GetValue('FailureActions', $null); $runs = $false
    if ($fa -is [byte[]] -and $fa.Length -ge 20) {
        $cnt = [BitConverter]::ToInt32($fa, 12); $off = [BitConverter]::ToInt32($fa, 16); if ($off -lt 20 -or $off -ge $fa.Length) { $off = 20 }
        for ($i = 0; $i -lt $cnt -and $off + 8 * $i + 4 -le $fa.Length; $i++) { if ([BitConverter]::ToInt32($fa, $off + 8 * $i) -eq 3) { $runs = $true } }
    }
    if ($runs) { Flag "Service $($k.PSChildName) runs '$fc' when it fails (sc.exe failure $($k.PSChildName) actions= restart/60000 command= `"`" removes it)"; $failFound = $true }
}
if (-not $failFound) { Info '    none' }

# ---------------------------------------------------------------- PERSISTENCE / MALWARE
Section 'MALWARE + PERSISTENCE'
Info 'Accessibility-binary backdoors (sticky keys etc.):'
$ref = @{}
# Test-Path first: in Windows PowerShell 5.1 Get-FileHash throws a terminating error for a missing file, and a
# "broken" image can delete these (My Little Pony deletes cmd.exe; SysWOW64 still has a 32-bit copy).
foreach ($r in 'System32\cmd.exe','SysWOW64\cmd.exe','System32\WindowsPowerShell\v1.0\powershell.exe','explorer.exe','System32\taskmgr.exe') {
    $rp = "$env:windir\$r"
    if (-not (Test-Path -LiteralPath $rp)) { continue }
    try { $h = (Get-FileHash -LiteralPath $rp -ErrorAction Stop).Hash; if ($h) { $ref[$h] = $r } } catch {}
}
foreach ($b in 'sethc.exe','utilman.exe','osk.exe','Magnify.exe','Narrator.exe','DisplaySwitch.exe','AtBroker.exe','EaseOfAccessDialog.exe') {
    $path = "$env:windir\System32\$b"
    if (-not (Test-Path $path)) { continue }
    $h = $null; try { $h = (Get-FileHash -LiteralPath $path -ErrorAction Stop).Hash } catch {}
    if ($h -and $ref.ContainsKey($h)) { Flag "$b is really $($ref[$h]) - BACKDOOR" }
    $sig = Get-AuthenticodeSignature $path
    if ($sig.Status -ne 'Valid') { Flag "$b signature status: $($sig.Status)" }
}
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in Get-ChildItem $ifeo) {
    $dbg = $k.GetValue('Debugger', $null)
    if ($dbg -and $hijacked -contains $k.PSChildName) { Info "IFEO debugger: $($k.PSChildName) -> $dbg   (see BROKEN TOOLS at the top)" }
    elseif ($dbg) { Flag (Add-Source "IFEO debugger: $($k.PSChildName) -> $dbg" "$($k.Name), value Debugger") }
    $gf = $k.GetValue('GlobalFlag', $null)
    if ($gf -eq 512) { Flag "IFEO GlobalFlag 0x200 (SilentProcessExit hook) on $($k.PSChildName)" }
}
foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit') {
    Flag "SilentProcessExit monitor: $($k.PSChildName) -> $($k.GetValue('MonitorProcess',''))"
}

$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$shell = Get-RegValue $wl 'Shell'; $uinit = Get-RegValue $wl 'Userinit'
if ($shell -and $shell -notmatch '^(?i)explorer\.exe$') { Flag (Add-Source "Winlogon Shell = '$shell' (should be explorer.exe)" "$wl, value Shell") }
if ($uinit -and $uinit -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Flag (Add-Source "Winlogon Userinit = '$uinit' (should be C:\Windows\system32\userinit.exe,)" "$wl, value Userinit") }
if ((Get-RegValue $wl 'AutoAdminLogon') -eq '1') { Flag "AutoAdminLogon = 1: Windows signs in automatically as '$(Get-RegValue $wl 'DefaultUserName')'" }
$dpw = Get-RegValue $wl 'DefaultPassword'
if ($dpw) { Flag "Winlogon DefaultPassword stores a password in plain text (not printed here; could be a forensics answer). Read it with: (Get-ItemProperty '$wl').DefaultPassword" }
$appinit = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
if ($appinit) { Flag "AppInit_DLLs = '$appinit'" }
$notif = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'Notification Packages'
$odd = $notif | Where-Object { $_ -and $_ -notin 'scecli','rassfm' }
if ($odd) { Flag "LSA Notification Packages contains '$($odd -join ', ')' (password-filter backdoor?)" }
# Mimikatz's mimilib / memssp are installed as an LSA security package; a fake authentication package works the same way.
$sspOk = 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp', '""', ''
foreach ($pair in @(@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'Security Packages'), @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig', 'Security Packages'), @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'Authentication Packages'), @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig', 'Authentication Packages'))) {
    $vals = @(Get-RegValue $pair[0] $pair[1]) | Where-Object { $_ -and $_.Trim('"') -notin $sspOk }
    if ($vals) { Flag "LSA $($pair[1]) ($($pair[0] -replace '^HKLM:\\', 'HKLM\')) contains '$($vals -join ', ')' - every password typed on this machine can be captured (mimilib/memssp). Remove it from the list, reboot." }
}
$acd = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue
if ($acd) { foreach ($n in $acd.GetValueNames()) { Flag "AppCertDlls $n = $($acd.GetValue($n)) (loaded into every process that starts another process)" } }
function Get-DllVerdict([string]$dll) {
    # ok = a validly signed file in System32; missing = a plain name Windows registers but this server lacks (wlancfg.dll...); bad = anything else
    $leaf = [Environment]::ExpandEnvironmentVariables($dll).Trim('"')
    $plain = $leaf -notmatch '\\'
    if ($plain) { $leaf = Join-Path "$env:windir\System32" $leaf }
    elseif ($leaf -notmatch '^(?i)C:\\Windows\\(System32|SysWOW64)\\[^\\]+$') { return 'bad' }
    if (-not (Test-Path -LiteralPath $leaf)) { if ($plain) { return 'missing' } else { return 'bad' } }
    if ((Get-AuthenticodeSignature -LiteralPath $leaf).Status -eq 'Valid') { return 'ok' } else { return 'bad' }
}
Info 'Netsh helper DLLs, W32Time providers and print monitors (each loads a DLL into a trusted process):'
$dllFound = $false
$dllItems = @()
foreach ($nk in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
    $k = Get-Item -LiteralPath $nk -ErrorAction SilentlyContinue
    if ($k) { foreach ($n in $k.GetValueNames()) { $dllItems += ,@("Netsh helper $n", [string]$k.GetValue($n), 'netsh.exe') } }
}
foreach ($tp in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' -ErrorAction SilentlyContinue) { $v = [string]$tp.GetValue('DllName', ''); if ($v) { $dllItems += ,@("Time provider $($tp.PSChildName)", $v, 'the Windows Time service') } }
foreach ($pm in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue) { $v = [string]$pm.GetValue('Driver', ''); if ($v) { $dllItems += ,@("Print monitor $($pm.PSChildName)", $v, 'the Print Spooler (SYSTEM)') } }
foreach ($it in $dllItems) {
    switch (Get-DllVerdict $it[1]) {
        'bad'     { Flag "$($it[0]) loads $($it[1]) into $($it[2]) - not a signed Windows DLL in System32"; $dllFound = $true }
        'missing' { Info "    $($it[0]) = $($it[1]) (file not on this server; normal for some Windows helpers)" }
    }
}
if (-not $dllFound) { Info '    none' }
$shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
foreach ($sc in $shadows) { Check "Volume shadow copy $($sc.ID) of $($sc.VolumeName) made $($sc.InstallDate) - an attacker copies ntds.dit / SAM out of these (vssadmin list shadows; delete: vssadmin delete shadows /shadow=$($sc.ID))" }

Out-Line ''
Info 'Run / RunOnce keys (every program here starts at logon):'
$runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
foreach ($sid in (Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }).PSChildName) {
    $runKeys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    $runKeys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
    $runKeys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
}
$runKeys += 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
foreach ($rk in $runKeys) {
    $k = Get-Item -LiteralPath $rk -ErrorAction SilentlyContinue
    if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) { Check (Add-Source ("{0}`n        {1} = {2}" -f $rk, $n, $k.GetValue($n)) "$rk, value $n") }
}
Info 'Control Panel items registered as CPL files (a .cpl is a DLL that runs when Control Panel opens):'
$cplKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\Cpls', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Control Panel\Cpls') +
           @((Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }).PSChildName | ForEach-Object { "Registry::HKEY_USERS\$_\Software\Microsoft\Windows\CurrentVersion\Control Panel\Cpls" })
$cplFound = $false
foreach ($ck in $cplKeys) {
    $k = Get-Item -LiteralPath $ck -ErrorAction SilentlyContinue
    if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) { $v = [string]$k.GetValue($n); $cplFound = $true; if ($v -match '(?i)^(%SystemRoot%|C:\\Windows)\\System32\\') { Info "    $n = $v" } else { Flag "CPL item $n = $v  ($ck)" } }
}
if (-not $cplFound) { Info '    none' }
Info 'Startup folders:'
$startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + (Get-ChildItem 'C:\Users' -Directory | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
$wsh = New-Object -ComObject WScript.Shell
foreach ($sf in $startup) {
    Get-ChildItem $sf -File -Force | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
        if ($_.Extension -eq '.lnk') {
            $lnk = $wsh.CreateShortcut($_.FullName)
            $tgt = "$($lnk.TargetPath) $($lnk.Arguments)".Trim()
            $tp = [string]$lnk.TargetPath
            $excluded = @(@($pref.ExclusionPath) + @($pref.ExclusionProcess) | Where-Object { $_ -and $tp -and $tp -ieq $_ }).Count -gt 0
            $unsignedWin = $tp -match '(?i)^C:\\Windows\\' -and ((-not (Test-Path -LiteralPath $tp)) -or (Get-AuthenticodeSignature -LiteralPath $tp).Status -ne 'Valid')
            if ($excluded -or $unsignedWin -or $tp -match '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)\.exe$') {
                Flag (Add-Source "$($_.FullName) -> $tgt" 'the properties of that shortcut')
            } else { Check (Add-Source "$($_.FullName) -> $tgt" 'the properties of that shortcut') }
        } else { Check $_.FullName }
    }
}

Out-Line ''
Info 'Scheduled tasks outside \Microsoft\ (with what they run):'
$allTasks = @(Get-ScheduledTask)
$coreRx  = '(?i)(^|\\)(wininit|csrss|smss|lsass|services|winlogon|svchost)(\.exe)?$'   # never launched by a task; wininit = instant blue screen
$shellRx = '(?i)(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)(\.exe)?$'
foreach ($t in $allTasks | Where-Object { $_.TaskPath -notlike '\Microsoft\*' }) {
    $acts = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | '
    $line = "{0}{1}  [{2}]  -> {3}" -f $t.TaskPath, $t.TaskName, $t.State, $acts
    $line = Add-Source $line "taskschd.msc > $($t.TaskPath)$($t.TaskName) > Actions"
    if (Is-Engine $acts) { Info "    $line   <- scoring engine" }
    elseif (@($t.Actions | Where-Object { $_.Execute -and [Environment]::ExpandEnvironmentVariables($_.Execute).Trim('"') -match $coreRx }).Count) { Flag "$line   (a task should never start a core Windows process; wininit.exe here means a blue screen)" }
    elseif ($t.TaskName -match '^(?i)Microsoft|OneDrive|Google|Adobe' -and @($t.Actions | Where-Object { $_.Execute -match $shellRx }).Count) { Flag "$line   (vendor-looking name, but it runs a shell)" }
    elseif ($acts -match '(?i)(^|\\|\s)(shutdown(\.exe)?\s+.*[/-][srplf]\b|logoff(\.exe)?\b|tsdiscon|Stop-Computer|Restart-Computer)') { Flag "$line   (shuts down, restarts or logs off the PC: a planted trap - Among the Reindeer had one. Run shutdown /a to cancel a countdown)" }
    elseif ($acts -match '(?i)\.(bat|cmd|ps1|vbs|vbe|js|hta)(["\s]|$)' -and $acts -notmatch '(?i)[A-Z]:\\Program Files') { Flag "$line   (runs a script outside Program Files: read that script. Town of Salem had one that ran every 10 minutes)" }
    else { Check $line }
}
Info 'Tasks inside \Microsoft\ that run a shell, a script or a program from somebody else (Microsoft''s own tasks almost never do - malware hides here):'
$msFound = $false; $msSigned = @{}
function Test-FromMicrosoft([string]$path) {      # many tasks share a program, so each file is checked once
    if (-not $msSigned.ContainsKey($path)) { $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue; $msSigned[$path] = [bool]($s -and $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'O=Microsoft') }
    return $msSigned[$path]
}
foreach ($t in $allTasks | Where-Object { $_.TaskPath -like '\Microsoft\*' }) {
    foreach ($a in @($t.Actions | Where-Object { $_.Execute })) {
        $exe = [Environment]::ExpandEnvironmentVariables($a.Execute).Trim('"')
        # rundll32/cscript are left out on purpose: several built-in tasks use them (Autochk Proxy, SystemRestore SR, CleanupOldPerfLogs).
        # Built-in tasks that run a .cmd from System32 through cmd (Software Inventory Logging: silcollector.cmd) are normal too.
        if ($exe -match '(?i)(^|\\)cmd(\.exe)?$' -and $a.Arguments -match '(?i)^(/d\s+)?/c\s+(%systemroot%|%windir%|C:\\Windows)\\system32\\[\w-]+\.cmd(\s+\w+)*\s*$') { continue }
        if ($exe -match '(?i)\\(Users\\Public|Temp|PerfLogs)\\' -or $exe -match '(?i)(^|\\)(powershell|pwsh|cmd|mshta|wscript|bitsadmin|certutil)(\.exe)?$' -or $exe -match $coreRx -or
            $a.Arguments -match '(?i)\.ps1\b|-enc(odedcommand)?\b|\s-e\s|frombase64string|downloadstring|downloadfile|\biex\b|invoke-expression|invoke-webrequest') {
            Flag (Add-Source ("{0}{1}  [{2}]  -> {3} {4}" -f $t.TaskPath, $t.TaskName, $t.State, $a.Execute, $a.Arguments) "taskschd.msc > $($t.TaskPath)$($t.TaskName) > Actions"); $msFound = $true
        } elseif ($exe -match '(?i)\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd)$' -and -not (Test-FromMicrosoft $exe)) {      # Windows has one of its own: gatherNetworkInfo.vbs, which is signed
            Flag (Add-Source ("{0}{1}  [{2}]  -> {3} {4}   (starts a script directly: read that script. System Hardening 9 had two)" -f $t.TaskPath, $t.TaskName, $t.State, $a.Execute, $a.Arguments) "taskschd.msc > $($t.TaskPath)$($t.TaskName) > Actions"); $msFound = $true
        } elseif ($exe -match '^[A-Za-z]:\\' -and $exe -notmatch '(?i)\\Windows Defender\\' -and (Test-Path -LiteralPath $exe -PathType Leaf) -and -not (Test-FromMicrosoft $exe)) {
            Flag (Add-Source ("{0}{1}  [{2}]  -> {3} {4}   (this program is not signed by Microsoft. Chocolate Factory hid netcat this way)" -f $t.TaskPath, $t.TaskName, $t.State, $a.Execute, $a.Arguments) "taskschd.msc > $($t.TaskPath)$($t.TaskName) > Actions"); $msFound = $true
        } elseif ($exe -and [Environment]::ExpandEnvironmentVariables($exe.Trim('"')) -match '^(?![A-Za-z]:\\Windows\\)[A-Za-z]:\\') {
            Check (Add-Source "Review task outside Windows: $($t.TaskPath)$($t.TaskName) -> $exe $($a.Arguments)" "taskschd.msc > $($t.TaskPath)$($t.TaskName) > Actions")
            $msFound = $true
        }
    }
}
if (-not $msFound) { Info '    none' }
Info 'Hidden scheduled tasks (registry entry with no security descriptor):'
foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse) {
    if ($k.GetValue('Id', $null) -and -not $k.GetValue('SD', $null)) { Flag "Hidden task: $($k.Name -replace '^.*\\Tree','')" }
}

Out-Line ''
Info 'WMI event subscriptions (fileless persistence):'
$wmiF = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
$wmiC = Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer
$wmiS = Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer
foreach ($f in $wmiF | Where-Object { $_.Name -ne 'SCM Event Log Filter' }) { Flag "WMI filter '$($f.Name)': $($f.Query)" }
foreach ($c in $wmiC) { Flag (Add-Source "WMI command consumer '$($c.Name)': $($c.CommandLineTemplate)" 'Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer | Format-List') }
foreach ($c in $wmiS) { Flag "WMI script consumer '$($c.Name)'" }

Info 'BITS jobs:'
Get-BitsTransfer -AllUsers | ForEach-Object { Check "BITS job '$($_.DisplayName)' owner $($_.OwnerAccount) state $($_.JobState)" }
Info 'Port proxies (netsh interface portproxy):'
$pp = netsh interface portproxy show all
$ppRules = @($pp | Where-Object { $_ -match '^\s*(\d+\.\d+\.\d+\.\d+|\*|[0-9a-f:]+)\s+\d+\s+' })
if ($ppRules.Count -gt 0) { foreach ($l in $ppRules) { Flag "portproxy: $($l.Trim())" } } else { Info '    none' }
Info 'PowerShell profile scripts (run every time PowerShell starts):'
foreach ($pf in "$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1","$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1") { if (Test-Path $pf) { Flag "Profile exists: $pf" } }
Get-ChildItem 'C:\Users\*\Documents\WindowsPowerShell\*profile.ps1' -Force | ForEach-Object { Check "User profile script: $($_.FullName)" }

Out-Line ''
Info 'Listening ports and the program behind each:'
Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess
    Info ("TCP {0,-6} pid {1,-6} {2,-22} {3}" -f $_.LocalPort, $_.OwningProcess, $proc.ProcessName, $proc.Path)
}
Get-NetUDPEndpoint | Where-Object { $_.LocalAddress -in '0.0.0.0','::' } | Sort-Object LocalPort -Unique | Limit-Output 25 | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess
    Info ("UDP {0,-6} pid {1,-6} {2}" -f $_.LocalPort, $_.OwningProcess, $proc.ProcessName)
}
foreach ($c in Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)' }) {
    Check ("Outbound to {0}:{1} from {2}" -f $c.RemoteAddress, $c.RemotePort, (Get-Process -Id $c.OwningProcess).Path)
}

$hosts = Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' }
if ($hosts) { foreach ($h in $hosts) { if ($h -match '^\s*(127\.[\d.]+|::1)(\s+(localhost|\S+\.localhost))+\s*(#.*)?$') { Info "hosts file entry: $h   (normal: a program's own name for this computer)" } else { Flag "hosts file entry: $h   (Cleanup.ps1 -Only hosts removes it)" } } } else { Good 'hosts file has no active entries' }

Info 'Shares:'
foreach ($sh in Get-SmbShare) {
    $default = $sh.Name -match '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|SYSVOL|NETLOGON)$'
    $acc = Get-SmbShareAccess -Name $sh.Name | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }
    $line = "{0,-12} {1,-30} {2}" -f $sh.Name, $sh.Path, ($acc -join ', ')
    if ($default) { Info $line } else { Check $line }
    $broadRx = if ($default) { '^(Everyone|BUILTIN\\Guests|.*\\Guest|.*\\Domain Users)$' } else { '^(Everyone|BUILTIN\\Users|BUILTIN\\Guests|NT AUTHORITY\\Authenticated Users|.*\\Guest|.*\\Domain Users)$' }
    foreach ($a in Get-SmbShareAccess -Name $sh.Name | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full','Change' -and $_.AccountName -match $broadRx }) {
        Flag ("Share {0} gives {1} {2} access" -f $sh.Name, $a.AccountName, "$($a.AccessRight)".ToUpper())
    }
}

Info 'Executables in places they should not be:'
Get-ChildItem "$env:windir\System32\drivers\*" -File -Include *.exe,*.ps1,*.bat,*.vbs,*.cmd -Force | Where-Object { $_.Directory.Name -eq 'drivers' -and $_.Directory.Parent.Name -eq 'System32' } | ForEach-Object { Flag "Not a driver: $($_.FullName)" }
foreach ($dir in "$env:windir\Temp","C:\Users\Public","C:\PerfLogs","$env:ProgramData") {
    Get-ChildItem "$dir\*" -File -Include *.exe,*.ps1,*.bat,*.vbs,*.js,*.hta,*.scr -Force | ForEach-Object { Check $_.FullName }
}
Get-ChildItem 'C:\Users\*\AppData\Local\Temp\*','C:\Users\*\AppData\Roaming\*' -File -Include *.exe,*.ps1,*.bat,*.vbs,*.hta,*.scr -Force | Limit-Output 40 | ForEach-Object { Check $_.FullName }

Out-Line ''
Info 'Running processes (what Process Explorer would show you):'
$procs = @(Get-CimInstance Win32_Process)
$byId = @{}
foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }
$mine = @{}; $cur = [int]$PID
while ($cur -and $byId.ContainsKey($cur) -and -not $mine.ContainsKey($cur)) { $mine[$cur] = $true; $cur = [int]$byId[$cur].ParentProcessId }
foreach ($p in $procs) {
    if ($mine.ContainsKey([int]$p.ProcessId)) { continue }
    $parent = $byId[[int]$p.ParentProcessId]
    $pn = if ($parent) { $parent.Name } else { '(exited)' }
    if ($parent -and "$($parent.Name) $($parent.ExecutablePath)" -match '(?i)phocus|CCSClient|CSSClient|magistrate|\\aeacus\\|\\CyberPatriot\\|\\Scor(e|ing)') { continue }     # the scoring engine's own checks are not findings, and reading them would be cheating
    if ($p.Name -match '^(?i)(cmd|powershell|pwsh|nc|nc64|ncat|cryptcat|python|pythonw|wscript|cscript|mshta)\.exe$') {
        Check (Add-Source ("Shell/script process {0} (pid {1}, parent {2}): {3}" -f $p.Name, $p.ProcessId, $pn, $p.CommandLine) "(Get-CimInstance Win32_Process -Filter 'ProcessId=$($p.ProcessId)').CommandLine")
    }
    if ($p.ExecutablePath -match '(?i)\\(Temp|AppData|Users\\Public|PerfLogs)\\' -and $p.ExecutablePath -notmatch '(?i)\\AppData\\Local\\Microsoft\\|\\WindowsApps\\') { Check "Process running from a user/temp folder: $($p.ExecutablePath)" }
}
$procPaths = $procs | Where-Object { $_.ExecutablePath } | Select-Object -ExpandProperty ExecutablePath -Unique
foreach ($x in $procPaths) {
    if (Is-Engine $x) { continue }
    try { $sig = Get-AuthenticodeSignature -LiteralPath $x -ErrorAction Stop }
    catch { Skip-Check "signature of $x"; continue }
    if ($sig.Status -ne 'Valid') {
        if ($x -match '^(?i)C:\\Windows\\') { Flag "Running from Windows folder but not validly signed ($($sig.Status)): $x" } else { Check "Running, not validly signed ($($sig.Status)): $x" }
    }
}

if ($Deep) {
    Info 'Unsigned executables in System32 / SysWOW64 (slow):'
    foreach ($dir in "$env:windir\System32","$env:windir\SysWOW64") {
        Get-ChildItem $dir -File -Filter *.exe | ForEach-Object {
            $s = Get-AuthenticodeSignature $_.FullName
            if ($s.Status -eq 'NotSigned' -or $s.Status -eq 'HashMismatch') { Flag "$($s.Status): $($_.FullName)" }
        }
    }
}

# ---------------------------------------------------------------- SOFTWARE + FILES
Section 'UNWANTED SOFTWARE + PROHIBITED FILES'
$uninstall = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach ($sid in (Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }).PSChildName) { $uninstall += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" }
$apps = Get-ItemProperty $uninstall | Where-Object { $_.DisplayName } | Sort-Object DisplayName -Unique
$badWords = 'wireshark|nmap|zenmap|\bcain\b|\babel\b|john the|hashcat|mimikatz|netcat|ncat|cryptcat(?!svc)|metasploit|burp|hydra|aircrack|angry ?ip|ophcrack|l0pht|sharphound|bloodhound|rubeus|lazagne|keylog|spy|teamviewer|anydesk|ammyy|vnc|radmin|utorrent|bittorrent|bitcomet|frostwire|limewire|tor browser|steam|epic games|minecraft|roblox|game|solitaire|pong|npcap|winpcap|ccleaner|driver ?booster|advanced ?systemcare|wise care|mcafee webadvisor|ask toolbar|babylon|conduit|cheat ?engine|shareaza|vuze|deluge|tixati|emule|kazaa|ettercap|kismet|netbus|back ?orifice|darkcomet|njrat|nikto|sqlmap|openvas'
Info 'Installed programs (name / version / publisher):'
foreach ($a in $apps) {
    $line = "{0,-55} {1,-18} {2}" -f $a.DisplayName, $a.DisplayVersion, $a.Publisher
    if ($a.DisplayName -match "(?i)$badWords") { Flag $line } else { Info $line }
}
Out-Line ''
Info 'Store apps (these never appear in Control Panel; remove with Get-AppxPackage <name> -AllUsers | Remove-AppxPackage -AllUsers):'
foreach ($ax in Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and "$($_.SignatureKind)" -ne 'System' } | Sort-Object Name -Unique) {
    $line = "{0,-50} {1,-16} {2}" -f $ax.Name, $ax.Version, (($ax.Publisher -split ',')[0] -replace '^CN=')
    $junk = $ax.Name -match "(?i)$badWords|candy|bubble|king\.com|zynga|roblox|minecraft|asphalt|farm|disney|tiktok|torrent"
    if ($ax.Publisher -notmatch 'Microsoft') { if ($junk) { Flag "Store app: $line" } else { Check "Store app (not Microsoft): $line" } }
    elseif ($junk) { Check "Store app from Microsoft (game?): $line" }
}
Out-Line ''
if (-not $Quick) {
    Info 'Hacking tools, media, archives and password-looking files (one fast pass, stops after 6 minutes):'
    $toolRx    = [regex]'(?i)^(nc|nc64|ncat|nmap|zenmap|wireshark)\.exe$|^(netcat|cryptcat(?!svc)|mimikatz|lazagne|hashcat|hydra|sharphound|rubeus|keylog)|^(procdump|psexec|john).*\.exe$|\.torrent$|crack|(?<!ssh-)(?<!ntp-)keygen'   # ssh-keygen (Git, OpenSSH) is not a crack tool
    $mediaRx   = [regex]'(?i)\.(mp3|mp4|wav|flac|m4a|aac|ogg|wma|avi|mkv|mov|wmv|flv|webm|m4v|mpg|mpeg)$|\.(zip|7z|rar|tar|gz|iso|kdbx|pcap|pcapng)$|pass.*\.txt$|password|cred.*\.txt$|secret'
    $noMediaRx = [regex]'(?i)^C:\\(Program Files|Program Files \(x86\)|ProgramData)\\|\\AppData\\Local\\(Microsoft|Packages|Temp)\\|\\WindowsApps\\|\\CP-Audit'
    $skipDirRx = [regex]'(?i)\\SysinternalsSuite$|\\WinSxS$'
    # Stolen credentials: an AD database or registry hive copied out (ntdsutil IFM, reg save, shadow copies), LSASS dumps, Kerberos tickets
    $credRx    = [regex]'(?i)^(ntds\.dit|ntds\.jfm|sam|system|security)(\.(save|bak|hiv|hive|old|dmp))?$|\.hiv$|^lsass.*\.dmp$|\.kirbi$|\.ccache$'
    $roots = @('C:\Users','C:\Program Files','C:\Program Files (x86)','C:\ProgramData') + @(Get-ChildItem C:\ -Directory -Force | Where-Object { $_.Name -notin 'Windows','Users','Program Files','Program Files (x86)','ProgramData','$Recycle.Bin','System Volume Information','Recovery','Boot','PerfLogs','Documents and Settings','$WinREAgent','Config.Msi','MSOCache','Windows.old','$Windows.~BT','$Windows.~WS','$SysReset' } | ForEach-Object { $_.FullName })
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $limit = [TimeSpan]::FromMinutes(6)
    $stack = New-Object System.Collections.Generic.Stack[string]
    [array]::Reverse($roots)   # a stack pops the last item first, so this searches C:\Users first
    foreach ($r in $roots) { if ([IO.Directory]::Exists($r)) { $stack.Push($r) } }
    $stack.Push('C:\')         # files sitting directly in C:\ (its folders are already in the list)
    $tools = 0; $mediaHits = 0; $scanned = 0
    while ($stack.Count -gt 0) {
        if ($clock.Elapsed -gt $limit) { Check ("File scan stopped after {0} minutes ({1:N0} files checked). Search the rest with Everything (voidtools)." -f [int]$limit.TotalMinutes, $scanned); break }
        $dir = $stack.Pop()
        try {
            foreach ($f in [IO.Directory]::EnumerateFiles($dir)) {
                $scanned++
                $name = [IO.Path]::GetFileName($f)
                $ext = [IO.Path]::GetExtension($name)
                if ($ext -in '.sys', '.exe', '.dll' -and ($ext -eq '.sys' -or -not $noMediaRx.IsMatch($f))) {
                    $vi = $null; try { $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($f) } catch { }
                    if ($vi -and "$($vi.CompanyName) $($vi.ProductName) $($vi.OriginalFilename) $($vi.InternalName)" -match $mimiRx) { $tools++; Flag "mimikatz file (found by its version info, whatever it is named): $f"; continue }
                    if ($ext -eq '.sys' -and -not $noMediaRx.IsMatch($f)) { Check "Driver file outside Windows: $f" }
                }
                if ($credRx.IsMatch($name) -and -not $noMediaRx.IsMatch($f)) { $tools++; Flag ("Credential dump or AD/registry database copy ({0:N0} KB): {1}  (read it for forensics first, then delete it)" -f ((New-Object IO.FileInfo $f).Length / 1KB), $f); continue }
                if ($toolRx.IsMatch($name)) {
                    if (++$tools -le 40) { Flag $f } else { $script:FlagCount++; $script:Report.Add("[!] $f") }
                }
                elseif ($mediaRx.IsMatch($name) -and -not $noMediaRx.IsMatch($f)) {
                    $mediaHits++
                    if ($mediaHits -gt 80) { $script:Report.Add("[?] $f"); continue }
                    Check ("{0,8:N0} KB  {1}" -f ((New-Object IO.FileInfo $f).Length / 1KB), $f)
                }
            }
            if ($dir -eq 'C:\') { continue }
            foreach ($d in [IO.Directory]::EnumerateDirectories($dir)) {
                if ($skipDirRx.IsMatch($d)) { continue }
                if (([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $stack.Push($d)
            }
        } catch { }   # access denied or path too long: skip that folder
    }
    if ($tools -gt 40 -or $mediaHits -gt 80) { Check "$([Math]::Max(0, $tools - 40)) more tool files and $([Math]::Max(0, $mediaHits - 80)) more media/password files are only in the report file on your Desktop" }
    Info ("    checked {0:N0} files in {1:N0} seconds" -f $scanned, $clock.Elapsed.TotalSeconds)
} else { Info 'Skipped the tool-name and media file searches (-Quick)' }

# Text files in people's own folders that hold credit card numbers or a written-down password (System Hardening 9 had both, with harmless names).
# Card numbers are checked with the sum that every real card number passes, so phone or order numbers do not count.
$noteRx = [regex]'(?i)^[A-Z]:\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Music|Pictures|Videos)\\.*\.(txt|csv|log|md|rtf)$'
function Test-Card([string]$digits) {
    $sum = 0; $twice = $false
    for ($i = $digits.Length - 1; $i -ge 0; $i--) { $d = [int]$digits[$i] - 48; if ($twice) { $d *= 2; if ($d -gt 9) { $d -= 9 } }; $sum += $d; $twice = -not $twice }
    return ($sum % 10 -eq 0)
}
function Get-NoteProblem([string]$path) {
    if ($path -match '(?i)forensic|read ?me|\\CP-|scoring') { return '' }
    try { $len = (New-Object IO.FileInfo $path).Length; if ($len -lt 6 -or $len -gt 2MB) { return '' }; $txt = [IO.File]::ReadAllText($path) } catch { return '' }
    $cards = @([regex]::Matches($txt, '(?<![\d.-])[3-6]\d{3}(?:[ -]?\d){9,12}(?![\d.-])') | Select-Object -First 200 | ForEach-Object { $_.Value -replace '\D' } | Select-Object -Unique | Where-Object { Test-Card $_ })
    if ($cards.Count -ge 3) { return "$($cards.Count) credit card numbers" }
    if ($txt -match '(?im)\b(pass(word|wd)?|pwd)\b\s*(is|=|:)\s*\S{4,}') { return 'a password in plain text' }
    return ''
}
Info 'Text files with card numbers or passwords in people''s own folders:'
$noteHits = 0; $noteSeen = 0
# (a * in the path together with -Include finds nothing in PowerShell 5.1, so the folders are listed first)
$noteDirs = @(Get-ChildItem 'C:\Users' -Directory -Force | ForEach-Object { foreach ($n in 'Desktop', 'Documents', 'Downloads', 'Music', 'Pictures', 'Videos') { Join-Path $_.FullName $n } } | Where-Object { Test-Path -LiteralPath $_ })
foreach ($f in $noteDirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Force } | Where-Object { $noteRx.IsMatch($_.FullName) }) {
    if ($noteHits -ge 40 -or ++$noteSeen -gt 1500) { Check "Stopped after $noteHits finds in $($noteSeen - 1) text files: there are more text files, look through them by hand"; break }
    $np = Get-NoteProblem $f.FullName; if (-not $np) { continue }
    $noteHits++; if ($np -like '*card*') { Flag "$($f.FullName)   ($np)" } else { Check "$($f.FullName)   ($np)" }
}
if (-not $noteHits) { Info '    none' }

$webRoots = @('C:\inetpub','C:\xampp\htdocs','C:\wamp64\www','C:\nginx\html','C:\Apache24\htdocs')
if (Get-Service W3SVC) {
    Import-Module WebAdministration
    $webRoots += @(Get-ChildItem IIS:\Sites | ForEach-Object { [Environment]::ExpandEnvironmentVariables([string]$_.PhysicalPath) })
}
$webRoots += @($svcs | Where-Object { $_.PathName -match '^"?(.+?)\\bin\\(httpd|apache)[^\\]*\.exe' } | ForEach-Object { if ($_.PathName -match '^"?(.+?)\\bin\\(httpd|apache)[^\\]*\.exe') { "$($Matches[1])\htdocs" } })
$webRoots = @($webRoots | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
foreach ($w in $webRoots | Where-Object { $_ -match '^[A-Za-z]:$' }) { Flag "A web site serves the whole drive $w" }
$webRoots = @($webRoots | Where-Object { $r = $_; $r -notmatch '^[A-Za-z]:$' -and -not ($webRoots | Where-Object { $_ -notmatch '^[A-Za-z]:$' -and $r -like "$_\*" }) })   # no folder twice
# strong: what a visitor sends is run as a command. weak: also used by normal web software.
$shellRx = '\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\([^;\r\n]{0,80}\$_(GET|POST|REQUEST|COOKIE|SERVER)\b|(=|\becho|\bprint|;|\{|<\?php)\s*`[^`\r\n]*\$_(GET|POST|REQUEST|COOKIE)\b|\$_(GET|POST|REQUEST|COOKIE)\s*(\[[^\]\r\n]+\]|\{[^}\r\n]+\})\s*\(|\b(eval|execute|executeglobal)\s*\(?\s*request\s*[(.]'
foreach ($w in $webRoots | Where-Object { Test-Path $_ }) {
    Info "Web root $w :"
    $weak = 0
    Get-ChildItem $w -Recurse -File -Include *.php,*.php3,*.php5,*.php7,*.phtml,*.phar,*.asp,*.asa,*.aspx,*.ashx,*.asmx,*.jsp,*.jspx,*.cfm -Force | ForEach-Object {
        $txt = Get-Content -LiteralPath $_.FullName -Raw
        if ($txt -match 'phpinfo\s*\(') { Flag "phpinfo page (prohibited file): $($_.FullName)" }
        if ($txt -match $shellRx) { Flag "Web shell? It runs what a visitor sends: $($_.FullName)" }
        elseif ($txt -match '(eval\s*\(|base64_decode|shell_exec|passthru|cmd\.exe|Process\.Start|WScript\.Shell)') { if (++$weak -le 25) { Check "Possible web shell, read it: $($_.FullName)" } }
    }
    if ($weak -gt 25) { Check "... and $($weak - 25) more possible web shells in $w, not shown" }
}

Out-Line ''
Info 'Per-user installs (AppData\Local\Programs) - these do not always show in Control Panel:'
Get-ChildItem 'C:\Users\*\AppData\Local\Programs' -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'Common' } | ForEach-Object { Check $_.FullName }
Info 'Hidden folders in Program Files / ProgramData and hidden files in user folders:'
foreach ($pf in 'C:\Program Files','C:\Program Files (x86)','C:\ProgramData') {
    Get-ChildItem $pf -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Name -notin 'WindowsApps','Uninstall Information','ModifiableWindowsApps','Packages' } |
        ForEach-Object { Check "Hidden folder: $($_.FullName)" }
}
if (-not $Quick) {
    Get-ChildItem 'C:\Users\*\Desktop','C:\Users\*\Documents','C:\Users\*\Downloads','C:\Users\*\Music','C:\Users\*\Pictures','C:\Users\*\Videos' -Recurse -Force -ErrorAction SilentlyContinue |
        Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -and $_.Name -ne 'desktop.ini' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        Limit-Output 40 | ForEach-Object { if ($_.Name -match $badWords) { Flag "Hidden item that looks like a tool or game: $($_.FullName)" } else { Check "Hidden item: $($_.FullName)" } }

    Info 'Alternate data streams (data hidden inside another file; Zone.Identifier is normal):'
    $adsRoots = @('C:\Users') + @($webRoots | Where-Object { Test-Path $_ })
    $adsFound = 0
    foreach ($r in $adsRoots) {
        $adsSeen = 0
        Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\AppData\\' } | Select-Object -First 8000 | ForEach-Object {
            $adsSeen++
            Get-Item -LiteralPath $_.FullName -Stream * -ErrorAction SilentlyContinue |
                Where-Object { $_.Stream -notin ':$DATA','Zone.Identifier','SmartScreen','{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}' } |
                ForEach-Object { $adsFound++; Flag ("ADS {0}:{1}  ({2} bytes)  read: Get-Content -LiteralPath '{0}' -Stream '{1}'" -f $_.FileName, $_.Stream, $_.Length) }
        }
        if ($adsSeen -eq 8000) { Check "Hidden stream scan limited to first 8000 files in $r" }
    }
    if ($adsFound -eq 0) { Info '    none found in C:\Users or web roots (use streams.exe -s for other folders)' }
} else { Info 'Skipped hidden-file and alternate-data-stream searches (-Quick)' }

# ---------------------------------------------------------------- PERMISSIONS
Section 'PERMISSIONS (who can write where they should not)'
$okId    = '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators|NT SERVICE\\TrustedInstaller|CREATOR OWNER|APPLICATION PACKAGE AUTHORITY\\.*|.*\\Domain Admins|.*\\Enterprise Admins)$'
$writeRx = 'FullControl|Modify|Write|ChangePermissions|TakeOwnership|^268435456$|^1073741824$'
function Show-WriteAces([string]$path, [string]$skipRx) {
    if (Is-Engine $path) { return }
    $acl = Get-Acl -LiteralPath $path -ErrorAction SilentlyContinue
    if (-not $acl) { return }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $id = $ace.IdentityReference.Value
        if ($id -match $okId) { continue }
        if ($skipRx -and $id -match $skipRx) { continue }
        if ([string]$ace.FileSystemRights -match $writeRx) { Flag ("{0}: {1} has {2}" -f $path, $id, $ace.FileSystemRights) }
    }
}
Show-WriteAces 'C:\' '^(BUILTIN\\Users|NT AUTHORITY\\Authenticated Users)$'
foreach ($p in 'C:\Program Files','C:\Program Files (x86)','C:\Windows','C:\Windows\System32','C:\Windows\SysWOW64') { Show-WriteAces $p '' }
foreach ($w in $webRoots + @('C:\inetpub\wwwroot','C:\inetpub\ftproot') | Select-Object -Unique) { if (Test-Path $w) { Show-WriteAces $w '' } }
if ($isDC -and $sysvolRoot -and (Test-Path $sysvolRoot)) {
    # Write access to SYSVOL = editing every GPO's files or logon scripts, which run on every domain computer.
    Show-WriteAces $sysvolRoot ''
    foreach ($d in Get-ChildItem "$sysvolRoot\*\Policies", "$sysvolRoot\*\scripts" -Directory -ErrorAction SilentlyContinue) { Show-WriteAces $d.FullName '\\Group Policy Creator Owners$' }
}
Info 'Service programs outside C:\Windows that non-admins can overwrite (privilege escalation):'
foreach ($s in $svcs) {
    $p = [string]$s.PathName
    if (-not $p) { continue }
    $exe = if ($p -match '^"?([^"]+?\.(exe|com|bat|cmd))') { $Matches[1] } elseif ($p.StartsWith('"')) { $p.Split('"')[1] } else { $p.Split(' ')[0] }
    if ($exe -match '^(?i)C:\\Windows\\' -or -not (Test-Path -LiteralPath $exe)) { continue }
    Show-WriteAces $exe ''
}
Info 'User profile folders other people can open:'
foreach ($d in Get-ChildItem 'C:\Users' -Directory -Force | Where-Object { $_.Name -notin 'Public','Default','Default User','All Users' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) {
    $acl = Get-Acl -LiteralPath $d.FullName -ErrorAction SilentlyContinue
    if (-not $acl) { continue }
    $ownerName = $d.Name.Split('.')[0]
    foreach ($ace in $acl.Access) {
        $id = $ace.IdentityReference.Value
        if ($ace.AccessControlType -ne 'Allow' -or $id -match $okId -or ($id -split '\\')[-1] -ieq $ownerName) { continue }
        Check ("{0}: {1} has {2}" -f $d.FullName, $id, $ace.FileSystemRights)
    }
}

# ---------------------------------------------------------------- APPLICATION SECURITY
Section 'APPLICATION SECURITY: OpenSSH, IIS, browsers'
$sshd = "$env:ProgramData\ssh\sshd_config"
if (Test-Path $sshd) {
    Info "sshd_config ($sshd) active lines:"
    $cfg = @(Get-Content $sshd | Where-Object { $_ -match '^\s*[^#\s]' })
    foreach ($l in $cfg) { Info "    $l" }
    if ($cfg -match '^\s*PermitEmptyPasswords\s+yes') { Flag 'sshd: PermitEmptyPasswords yes' }
    if ($cfg -match '^\s*StrictModes\s+no') { Flag 'sshd: StrictModes no' }
    if ($cfg -match '^\s*PermitUserEnvironment\s+(?!no\s*$)\S') { Flag 'sshd: PermitUserEnvironment is not no (a user can change how the server runs programs)' }
    $bl = @($cfg | Where-Object { $_ -match '^\s*Banner\s+\S' } | Select-Object -First 1)
    if ($bl.Count) {
        $bf = ($bl[0] -replace '^\s*Banner\s+', '').Trim().Trim('"') -replace '__PROGRAMDATA__', $env:ProgramData -replace '/', '\'
        if ($bf -ne 'none' -and (Test-Path -LiteralPath $bf)) {
            $bt = "$(Get-Content -LiteralPath $bf -Raw)"
            if ($bt -match '(?i)\b(pass(word|wd|phrase)?|pwd)\b|\b(login|user(name)?|credentials?)\s*[:=]') { Flag "sshd: the welcome text $bf shows sign-in data to everybody who connects. The text is not repeated here: read the file, then Cleanup.ps1 -Only ssh replaces it" }
            else { Info "    welcome text ${bf}: $(Get-SafeLine ($bt -replace '\s+', ' ').Trim())" }
        }
    }
    Show-WriteAces $sshd ''
    if (-not ($cfg -match '^\s*(AllowUsers|AllowGroups)\s')) { Check 'sshd: no AllowUsers/AllowGroups line, so every account can try to log in' }
    if ($cfg -match '^\s*PasswordAuthentication\s+yes') { Check 'sshd: password logins allowed (fine unless the README wants keys only)' }
    if ($cfg -match '^\s*(AllowTcpForwarding|GatewayPorts|PermitTunnel)\s+yes') { Check 'sshd: forwarding/tunnelling allowed' }
    Info '    (Server settings live in sshd_config. ssh_config is the client file.)'
} else { Info 'OpenSSH server not configured' }
$keyFiles = @("$env:ProgramData\ssh\administrators_authorized_keys") + @(Get-ChildItem 'C:\Users\*\.ssh\authorized_keys' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
foreach ($kf in $keyFiles) {
    if (-not (Test-Path -LiteralPath $kf)) { continue }
    $keys = @(Get-Content -LiteralPath $kf | Where-Object { $_ -notmatch '^\s*#' -and $_ -match '(?:^|\s)(?:ssh-|ecdsa-|sk-)\S+\s+\S+' })
    Check ("SSH keys that can log in: {0} ({1} key(s): {2})" -f $kf, $keys.Count, (($keys | ForEach-Object { if ($_ -match '(?:^|\s)(ssh-\S+|ecdsa-\S+|sk-\S+)\s+\S+\s*(.*)$') { if ($Matches[2]) { $Matches[2] } else { "$($Matches[1]) without a name" } } }) -join ', '))
}

foreach ($x in 'users.xml', 'groups.xml') {
    foreach ($fd in "$env:ProgramData\filezilla-server", "$env:windir\System32\config\systemprofile\AppData\Local\filezilla-server") {
        if (-not (Test-Path -LiteralPath "$fd\$x")) { continue }
        $xt = try { [IO.File]::ReadAllText("$fd\$x") } catch { Skip-Check "FileZilla Server settings in $fd\$x"; '' }
        foreach ($m in [regex]::Matches($xt, '<mount_point\b[^>]*>')) {
            $mp = [regex]::Match($m.Value, 'native_path="([^"]+)"').Groups[1].Value; $ml = "FileZilla Server shares $mp as $([regex]::Match($m.Value, 'tvfs_path="([^"]*)"').Groups[1].Value)"
            if ($mp -match '^[A-Za-z]:[\\/]?$') { Flag "$ml   (a whole drive! Chocolate Factory had this)" } else { Check "$ml   (does the README want this folder?)" }
        }
    }
}

if (Get-Service W3SVC) {
    Out-Line ''
    Info 'IIS sites and app pools:'
    Import-Module WebAdministration
    function Get-IISVal($v) { if ($null -ne $v -and $v.PSObject.Properties['Value']) { return $v.Value } else { return $v } }
    foreach ($ap in Get-ChildItem IIS:\AppPools) {
        $idt = [string]$ap.processModel.identityType
        if ($idt -eq 'LocalSystem') { Flag "App pool '$($ap.Name)' runs as LocalSystem (a web shell would run as SYSTEM)" } else { Info "    App pool '$($ap.Name)': $idt" }
    }
    foreach ($site in Get-ChildItem IIS:\Sites) {
        try {
        $n = $site.Name; $ps = "IIS:\Sites\$n"
        $bind = ($site.Bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join '; '
        Info "    Site '$n' -> $($site.PhysicalPath)  [$bind]"
        if ([string]$site.State -eq 'Stopped') { Flag "Site '$n' is STOPPED. If the README needs it, start it: Start-WebSite '$n'" }
        elseif ((Get-Service W3SVC -ErrorAction SilentlyContinue).Status -eq 'Running') {
            foreach ($ad in Get-SiteAddresses $site) {
                $an = Get-WebAnswer $ad.Url $ad.HostName; $line = "Site '$n' answers $($ad.Url)$(if ($ad.HostName) { " ($($ad.HostName))" }): $($an.Text)"
                if ($an.Code -ge 200 -and $an.Code -lt 400) { Good $line } elseif ($an.Code -in 401, 403, 404) { Check "$line   (is this what visitors should get?)" } else { Flag "$line   The site is DOWN: a critical service that does not answer costs points" }
            }
        }
        if ($bind -match 'http') {
            if (Get-IISVal (Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $ps)) { Flag "Site '$n': directory browsing is ON" }
            if ([string](Get-IISVal (Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $ps)) -eq 'Detailed') { Flag "Site '$n': detailed error pages are shown to everyone" }
            if ($bind -notmatch 'https') { Check "Site '$n' has no HTTPS binding" }
        }
        if (-not (Get-IISVal (Get-ItemProperty $ps -Name logFile.enabled))) { Flag "Site '$n': logging is off" }
        if ($bind -match 'http') {
            $ah = 'MACHINE/WEBROOT/APPHOST'
            $anon = 'system.webServer/security/authentication/anonymousAuthentication'; $au = [string](Get-IISVal (Get-WebConfigurationProperty -PSPath $ah -Location $n -Filter $anon -Name userName))
            if ($au -and $au -ne 'IUSR' -and (Get-IISVal (Get-WebConfigurationProperty -PSPath $ah -Location $n -Filter $anon -Name enabled))) {
                Flag "Site '$n' signs every visitor in as the account '$au' (normal: IUSR). A hole in the site then has that user's rights, and the site stops (401) when that password changes or expires. Fix: IIS Manager > the site > Authentication > Anonymous > Edit > Specific user IUSR with an empty password, then open the site to check it"
            }
            if ((Get-IISVal (Get-WebConfigurationProperty -PSPath $ah -Location $n -Filter system.webServer/security/authentication/basicAuthentication -Name enabled)) -and $bind -notmatch 'https') { Flag "Site '$n': Basic authentication over plain HTTP (passwords cross the network readable)" }
            if (Get-IISVal (Get-WebConfigurationProperty -PSPath $ah -Location $n -Filter system.webServer/webdav/authoring -Name enabled)) { Flag "Site '$n': WebDAV authoring is ON (clients can upload files to the site)" }
            $apol = [string](Get-IISVal (Get-WebConfigurationProperty -PSPath $ps -Filter system.webServer/handlers -Name accessPolicy))
            if ($apol -match 'Write' -and $apol -match 'Script|Execute') { Flag "Site '$n': handler permissions are '$apol' (Write + Script/Execute = upload a web shell and run it)" }
            if ([string](Get-IISVal (Get-WebConfigurationProperty -PSPath $ps -Filter system.webServer/security/requestFiltering -Name allowDoubleEscaping)) -eq 'True') { Check "Site '$n': request filtering allows double escaping" }
            $wc = Join-Path ([Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)) 'web.config'
            if (Test-Path -LiteralPath $wc) {
                $wt = [IO.File]::ReadAllText($wc)
                if ($wt -match '<compilation[^>]*debug\s*=\s*"true"') { Flag "Site '$n': ASP.NET debug=true in $wc (leaks source and slows the site)" }
                if ($wt -match '<customErrors[^>]*mode\s*=\s*"Off"') { Flag "Site '$n': customErrors mode=Off in $wc (stack traces shown to everyone)" }
                if ($wt -match '<trace[^>]*enabled\s*=\s*"true"') { Flag "Site '$n': ASP.NET tracing on in $wc (trace.axd shows requests, cookies, sessions)" }
                if ($wt -match '(?i)(password|pwd)\s*=\s*[^;"]{3,}') { Check "Site '$n': $wc has a password in it (a connection string?) - encrypt it or move it" }
            }
        }
        if ($bind -match 'ftp') {
            if (Get-IISVal (Get-ItemProperty $ps -Name ftpServer.security.authentication.anonymousAuthentication.enabled)) { Flag "FTP site '$n' allows anonymous login" }
            if (Get-IISVal (Get-ItemProperty $ps -Name ftpServer.security.authentication.basicAuthentication.enabled)) { Info "    FTP site '$n' allows Basic (user name + password) login" }
            $ssl = [string](Get-IISVal (Get-ItemProperty $ps -Name ftpServer.security.ssl.controlChannelPolicy))
            if ($ssl -ne 'SslRequire') { Check "FTP site '$n' SSL policy = $ssl (SslRequire is strongest)" }
            $dssl = [string](Get-IISVal (Get-ItemProperty $ps -Name ftpServer.security.ssl.dataChannelPolicy))
            if ($dssl -ne 'SslRequire') { Check "FTP site '$n' data channel SSL policy = $dssl" }
            $iso = [string](Get-IISVal (Get-ItemProperty $ps -Name ftpServer.userIsolation.mode))
            if ($iso -eq 'None') { Check "FTP site '$n': no user isolation (every user sees every folder)" }
            foreach ($rule in @(Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $n -Filter 'system.ftpServer/security/authorization/add')) {
                if ([string]$rule.accessType -eq 'Allow' -and [string]$rule.permissions -match 'Write' -and ([string]$rule.users -match '^\*$|\?' -or [string]$rule.roles -match '(?i)^(Users|Everyone|Guests)$')) {
                    Flag "FTP site '$n' lets '$($rule.users)$($rule.roles)' WRITE ($($rule.permissions))"
                }
            }
        }
        } catch { Skip-Check "IIS site $($site.Name)" }
    }
    Info 'IIS native modules (an IIS backdoor is a DLL module that sees every request):'
    foreach ($gm in Get-WebGlobalModule) {
        $img = [Environment]::ExpandEnvironmentVariables([string]$gm.Image)
        if ($img -notmatch '^(?i)C:\\Windows\\(System32|SysWOW64)\\inetsrv\\' -and $img -notmatch '(?i)\\Microsoft\.NET\\Framework(64)?\\|\\IIS\\|\\Microsoft Web Platform|\\IIS Express\\') { Flag "IIS global module '$($gm.Name)' loads $img" }
        elseif ((Test-Path -LiteralPath $img) -and (Get-AuthenticodeSignature -LiteralPath $img).Status -ne 'Valid') { Flag "IIS global module '$($gm.Name)' is not validly signed: $img" }
    }
}

Out-Line ''
Info 'Browsers:'
$cpol = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Google\Chrome' -ErrorAction SilentlyContinue
if ($cpol) {
    foreach ($n in $cpol.GetValueNames()) { Info "    Chrome policy $n = $($cpol.GetValue($n))" }
    foreach ($sub in Get-ChildItem $cpol.PSPath) {
        $vals = ($sub.GetValueNames() | ForEach-Object { $sub.GetValue($_) }) -join '; '
        if ($sub.PSChildName -eq 'ExtensionInstallForcelist') { Flag "Chrome FORCE-INSTALLS extensions: $vals" } else { Info "    Chrome policy list $($sub.PSChildName): $vals" }
    }
    if ($cpol.GetValue('SafeBrowsingProtectionLevel', $null) -eq 0) { Flag 'Chrome Safe Browsing turned off by policy' }
}
$edge = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$ef = Get-Item -LiteralPath "$edge\ExtensionInstallForcelist" -ErrorAction SilentlyContinue
if ($ef -and $ef.ValueCount -gt 0) { Flag "Edge FORCE-INSTALLS extensions: $(($ef.GetValueNames() | ForEach-Object { $ef.GetValue($_) }) -join '; ')" }
if ((Get-RegValue $edge 'SmartScreenEnabled') -eq 0) { Flag 'Edge SmartScreen turned off by policy' }
if ((Test-Path 'C:\Program Files\Google\Chrome\Application\chrome.exe') -or (Test-Path 'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe')) {
    if (-not $cpol -or $cpol.GetValue('AdsSettingForIntrusiveAdsSites', $null) -ne 2) { Check 'Chrome does not block intrusive ads by policy (AdsSettingForIntrusiveAdsSites=2 was scored)' }
}
foreach ($pj in 'C:\Program Files\Mozilla Firefox\distribution\policies.json','C:\Program Files (x86)\Mozilla Firefox\distribution\policies.json') { if (Test-Path $pj) { Check "Firefox policies.json present - read it: $pj"; if ((Get-Content -LiteralPath $pj -Raw) -match '"DisableAppUpdate"\s*:\s*true') { Flag "Firefox updates are switched off by $pj (Harden.ps1 fixes it)" } } }
foreach ($ffDir in 'C:\Program Files\Mozilla Firefox','C:\Program Files (x86)\Mozilla Firefox') {
    if (-not (Test-Path "$ffDir\firefox.exe")) { continue }
    # AutoConfig can lock bad prefs or crash Firefox on start (mozilla.cfg + a defaults\pref\*.js that points at it)
    foreach ($ac in Get-ChildItem "$ffDir\defaults\pref\*.js", "$ffDir\*.cfg" -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'channel-prefs.js' }) { Flag "Firefox AutoConfig file: $($ac.FullName) - read it (locked prefs, startup crash)" }
    $ffPol = Get-Item 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' -ErrorAction SilentlyContinue
    if ($ffPol) { foreach ($n in $ffPol.GetValueNames()) { Info "    Firefox policy $n = $($ffPol.GetValue($n))" } }
    if (-not $ffPol -or $ffPol.GetValue('DisableFirefoxAccounts', $null) -ne 1) { Check 'Firefox: no policy disabling Firefox Accounts (DisableFirefoxAccounts was scored on a practice image)' }
}
$ffBad = [ordered]@{
    'dom.disable_open_during_load", false'          = 'pop-up blocker OFF'
    'browser.safebrowsing.malware.enabled", false'  = 'malware protection OFF'
    'browser.safebrowsing.phishing.enabled", false' = 'phishing protection OFF'
    'browser.safebrowsing.downloads.enabled", false'= 'dangerous download blocking OFF'
    'xpinstall.whitelist.required", false'          = 'no warning when sites install add-ons'
    'security.OCSP.enabled", 0'                     = 'OCSP certificate checking OFF'
}
foreach ($pjs in Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js','C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue) {
    if ($pjs.Name -eq 'user.js') { Check "Firefox user.js overrides prefs: $($pjs.FullName)" }
    $txt = Get-Content -LiteralPath $pjs.FullName -Raw
    foreach ($k in $ffBad.Keys) { if ($txt -match [regex]::Escape($k)) { Flag "Firefox $($ffBad[$k]) in $($pjs.FullName)" } }
}

# ---------------------------------------------------------------- UPDATES
Section 'OPERATING SYSTEM + APPLICATION UPDATES'
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
if ((Get-RegValue "$wu\AU" 'NoAutoUpdate') -eq 1) { Flag 'Automatic updates disabled by policy (AU\NoAutoUpdate=1)' }
$auo = Get-RegValue "$wu\AU" 'AUOptions'; if ($auo) { Info "AUOptions = $auo (4 = auto download and schedule install)" }
if ((Get-RegValue $wu 'DisableWindowsUpdateAccess') -eq 1) { Flag 'DisableWindowsUpdateAccess = 1' }
if ((Get-RegValue $wu 'DoNotConnectToWindowsUpdateInternetLocations') -eq 1) { Flag 'DoNotConnectToWindowsUpdateInternetLocations = 1' }
if ((Get-RegValue "$wu\AU" 'UseWUServer') -eq 1) { Check "Updates come from WSUS server '$(Get-RegValue $wu 'WUServer')' - is that legitimate?" }
foreach ($n in 'wuauserv','UsoSvc','BITS') { $s = Get-Service $n; if ($s.StartType -eq 'Disabled') { Flag "$n service is Disabled" } }
Info 'Last installed hotfixes:'
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 | ForEach-Object { Info "    $($_.HotFixID)  $($_.InstalledOn)" }
Info 'Application versions to update are in the Installed programs list above (Firefox, Chrome, Notepad++, 7-Zip, Thunderbird, etc.).'

if ($isDC -or (Get-Service DNS)) {
    Section 'APPLICATION SECURITY: DNS'
    foreach ($z in Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' }) {
        if ($z.SecureSecondaries -eq 'TransferAnyServer') { Flag "Zone $($z.ZoneName) allows zone transfers to ANY server" }
        if ($z.DynamicUpdate -eq 'NonsecureAndSecure') { Flag "Zone $($z.ZoneName) allows NON-secure dynamic updates" }
        # A name in the domain's own zone that points outside (Town of Salem: salem-updates -> 45.13.66.66)
        foreach ($rr in Get-DnsServerResourceRecord -ZoneName $z.ZoneName -RRType A -ErrorAction SilentlyContinue) { $ip = "$($rr.RecordData.IPv4Address)"; if ($ip -and $ip -notmatch '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.)') { Check "DNS name '$($rr.HostName)' in $($z.ZoneName) points outside your network: $ip. If the README does not explain it: Remove-DnsServerResourceRecord -ZoneName $($z.ZoneName) -Name $($rr.HostName) -RRType A" } }
        Info ("{0,-30} type {1,-10} AD {2,-5} updates {3,-18} transfers {4}" -f $z.ZoneName, $z.ZoneType, $z.IsDsIntegrated, $z.DynamicUpdate, $z.SecureSecondaries)
    }
    $cache = Get-DnsServerCache
    if ($cache -and -not $cache.EnablePollutionProtection) { Flag 'DNS cache pollution protection is OFF' }
    $gqbl = Get-DnsServerGlobalQueryBlockList
    if ($gqbl -and -not $gqbl.Enable) { Flag 'DNS global query block list is OFF (anyone who can register "wpad" or "isatap" becomes everyone''s proxy; Harden.ps1 turns it on)' }
    elseif ($gqbl -and @($gqbl.List) -notcontains 'wpad') { Check "DNS global query block list does not block wpad (list: $(@($gqbl.List) -join ', '))" }
    $fwd = Get-DnsServerForwarder; if ($fwd -and @($fwd.IPAddress).Count) { Info "    forwarders: $(@($fwd.IPAddress) -join ', ')  (an odd forwarder sends every lookup to an attacker)" }
    $rec = Get-DnsServerRecursion; if ($rec) { Info "    recursion enabled: $($rec.Enable)" }
    $dnsPar = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
    $plugin = Get-RegValue $dnsPar 'ServerLevelPluginDll'
    if ($plugin) { Flag "The DNS server loads a plugin DLL: $plugin (ServerLevelPluginDll). This is how the DnsAdmins attack runs Mimikatz as SYSTEM (Mushroom Kingdom). Read it for a forensics question, then: Remove-ItemProperty '$dnsPar' ServerLevelPluginDll; Restart-Service DNS; delete the DLL" }
    if ((Get-Service DNS) -and (Get-RegValue $dnsPar 'TcpReceivePacketSize') -ne 0xFF00) { Check 'SIGRed workaround not set: DNS\Parameters\TcpReceivePacketSize = 0xFF00 (scored on Mushroom Kingdom; restart DNS after setting it). Harden.ps1 sets it.' }
    $ldapSign = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity'
    if ($isDC -and $ldapSign -ne 2) { Flag "LDAP server signing = $ldapSign (2 = require signing)" }
}

if (Get-Service DHCPServer) {
    Section 'APPLICATION SECURITY: DHCP'
    $al = Get-DhcpServerAuditLog
    if ($al -and -not $al.Enable) { Check 'DHCP audit logging is off (Set-DhcpServerAuditLog -Enable $true)' }
    $dds = Get-DhcpServerv4DnsSetting
    if ($dds -and -not $dds.NameProtection) { Check 'DHCP name protection is off (stops a client from taking over another computer''s DNS name)' }
    foreach ($sc in Get-DhcpServerv4Scope) { Info "    scope $($sc.ScopeId)  $($sc.StartRange) - $($sc.EndRange)  $($sc.State)" }
    foreach ($ov in Get-DhcpServerv4OptionValue -All) { if ($ov.OptionId -in 3, 6, 15, 252) { Check "DHCP server option $($ov.OptionId) ($($ov.Name)) = $(@($ov.Value) -join ', ')  (a rogue router/DNS/WPAD value sends clients to an attacker)" } }
    $dhcpAdm = Get-LocalGroupMember -Group 'DHCP Administrators'
    if ($dhcpAdm) { Check "DHCP Administrators: $(($dhcpAdm.Name) -join ', ')" }
}

# ---------------------------------------------------------------- done
Section "DONE: $script:FlagCount [!] findings, $script:Skipped known skipped checks (see [?])"
Info 'Next: fix what matches the README, re-check the score report after each change, and write down what you changed.'
$script:started = $false
try {
    $script:Report | Out-File -LiteralPath $reportPath -NoClobber -Encoding UTF8 -ErrorAction Stop
    Write-Host "Full report saved to: $reportPath"
} finally { if ($tmpInf) { Remove-Item -LiteralPath $tmpInf -Force -ErrorAction SilentlyContinue } }
exit 0
