# Offline tests of the places in the scripts that USE the safeguards. No elevation. Never invoke a production script.
#   .\mock-callsites.ps1                     the scripts of this checkout
#   .\mock-callsites.ps1 -Scripts <folder>   other versions, for example of 7a3b198 (the cases marked H1..H7 fail there)
[CmdletBinding()]
param([string]$Scripts, [string]$Images, [string]$Only = '')
if (-not $Scripts) { $Scripts = Join-Path $PSScriptRoot '..\scripts' }
if (-not $Images) { $Images = Join-Path $PSScriptRoot '..\images' }
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lab.ps1')
$script:labDir = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) "cp-lab-$([guid]::NewGuid())")).FullName
function Run-Lab([string]$name, [scriptblock]$body) { if (-not $Only -or $name -match $Only) { Test-Case $name $body } }
function Get-Script([string]$n) { Get-LabTree (Join-Path $Scripts "$n.ps1") }
function In-Lab([string]$p) { return $p -and $p.StartsWith($script:labDir, [StringComparison]::OrdinalIgnoreCase) }

# ------------------------------------------------------------------ stand-ins for Harden
# $world is the pretend computer. $events is everything that was changed, in order.
function New-World {
    $script:events = New-Object System.Collections.Generic.List[string]
    $script:out = New-Object System.Collections.Generic.List[string]
    $script:asked = New-Object System.Collections.Generic.List[string]; $script:reply = $null
    $global:LASTEXITCODE = 0
    $script:world = @{
        reg = @{}; saveFails = $false; exportFails = $false; regExportFails = $false; isDC = $false
        policy = @('[System Access]','MinimumPasswordAge = 0','MaximumPasswordAge = 42','MinimumPasswordLength = 0','PasswordHistorySize = 0','LockoutBadCount = 0','ResetLockoutCount = 30','LockoutDuration = 30')
        users = @(); services = @(@{ Name='Spooler'; StartName='LocalSystem' }); tasks = @(@{ TaskName='t'; Principal=@{ LogonType='S4U'; UserId='SYSTEM' } }); iis = @{}; expired = @()
        closed = @(); openFails = $false; boot = (Get-Date).AddHours(-2); defender = $false; neverFails = $false; profiles = @('Domain','Private','Public' | ForEach-Object { [pscustomobject]@{ Name=$_; Enabled='False'; DefaultInboundAction='Allow'; AllowInboundRules='True'; AllowLocalFirewallRules='True' } })
        active = @('Public'); listeners = @(); rules = @(); svc = @{ MpsSvc='Running'; BFE='Running' }; start = @{}; deps = @{}; missing = @(); sfcWorks = $false
        maxAge = 0; steps = 0; stopAfter = -1; netWorks = $true; watch = @(); lockedOut = @()
    }
}
function New-User([string]$name, [int]$rid, [int]$age = 4) {
    [pscustomobject]@{ Name=$name; SamAccountName=$name; FullName=''; Description=''; SID=[pscustomobject]@{ Value="S-1-5-21-1-2-3-$rid" }; Enabled=$true; PasswordRequired=$true; UserMayChangePassword=$true; PasswordExpires=(Get-Date).AddDays(30)
        PasswordLastSet=(Get-Date).AddDays(-$age); PasswordNeverExpires=$false; LastLogon=$null }
}
# Passwords as Windows treats them: "never expires" wins, no date means "must change", and "must change = no" gives today's date only
# when "yes" was set before. Every change is one step. After $stopAfter steps nothing works any more, as if the PC had lost its power.
function Test-Expired($u) { return -not $u.PasswordNeverExpires -and (-not $u.PasswordLastSet -or ($script:world.maxAge -and $u.PasswordLastSet -lt (Get-Date).AddDays(-$script:world.maxAge))) }
function Set-Mock($u, [scriptblock]$do) {
    if ($script:world.stopAfter -ge 0 -and $script:world.steps -ge $script:world.stopAfter) { return }
    $script:world.steps++; . $do
    foreach ($w in $script:world.users | Where-Object { $script:world.watch -contains $_.Name -and (Test-Expired $_) }) { $script:world.lockedOut += "$($w.Name) after step $($script:world.steps)" }
}
$hardenStandIns = {
    function Write-Host { $script:out.Add("$args") }
    function Read-Host { param($p) $script:asked.Add("$p"); if ($null -eq $script:reply) { throw 'mock: nobody is there' }; $script:reply }
    function Get-Item { param($LiteralPath, $ErrorAction)
        if ($script:world.breakItem -and "$LiteralPath" -like "*$($script:world.breakItem)") { throw 'mock: odd error' }
        if (-not $script:world.reg.ContainsKey("$LiteralPath")) { return [pscustomobject]@{ Length = 10 } | Add-Member ScriptMethod GetValue { $(if ($args.Count -gt 1) { $args[1] }) } -PassThru }
        $k = [pscustomobject]@{ P = "$LiteralPath" }
        $k | Add-Member ScriptMethod GetValue { $v = $script:world.reg[$this.P]; if ($v.ContainsKey($args[0])) { $v[$args[0]] } elseif ($args.Count -gt 1) { $args[1] } }
        $k | Add-Member ScriptMethod GetValueNames { @($script:world.reg[$this.P].Keys) }
        $k | Add-Member ScriptMethod GetValueKind { 'DWord' }
        $k
    }
    function Read-Key { param($path) if ($script:world.reg.ContainsKey($path)) { Get-Item -LiteralPath $path } }
    function Save-Old { param($key, $path, $name) if ($script:world.saveFails) { throw 'mock: cannot save' }; $script:events.Add("save $path|$name") }
    function New-ItemProperty { param($LiteralPath, $Name, $Value, $PropertyType, [switch]$Force, $ErrorAction)
        if (-not $script:world.reg.ContainsKey($LiteralPath)) { $script:world.reg[$LiteralPath] = @{} }
        $script:events.Add("write $LiteralPath|$Name=$($Value -join ',')"); if ($LiteralPath -like '*\PasswordDays') { Set-Mock $null { $script:world.reg[$LiteralPath][$Name] = $Value } } else { $script:world.reg[$LiteralPath][$Name] = $Value } }
    function Set-ItemProperty { param($LiteralPath, $Name, $Value, $Type, $ErrorAction) New-ItemProperty $LiteralPath $Name $Value }
    function Remove-ItemProperty { param($LiteralPath, $Name, [switch]$Force, $ErrorAction) $script:events.Add("remove $LiteralPath|$Name"); if ($LiteralPath -like '*\PasswordDays') { Set-Mock $null { $script:world.reg[$LiteralPath].Remove($Name) } } else { $script:world.reg[$LiteralPath].Remove($Name) } }
    function New-Item { param($Path, $ItemType, [switch]$Force, $ErrorAction) if ("$Path" -like 'HK*') { $script:world.reg["$Path"] = @{} } }
    function Test-Path { param($LiteralPath, $ErrorAction)
        if ("$LiteralPath" -like 'HK*') { return $script:world.reg.ContainsKey("$LiteralPath") -and -not @($script:world.closed | Where-Object { "$LiteralPath" -like "HKLM:\SYSTEM\CurrentControlSet\Services\$_*" }).Count }
        if ("$LiteralPath" -like '*\bk\key-*') { return [IO.File]::Exists($LiteralPath) }
        if ("$LiteralPath" -like "$env:SystemRoot\*.*" -and "$LiteralPath" -notlike '*audit.csv') { return (Split-Path $LiteralPath -Leaf) -notin $script:world.missing }
        if ("$LiteralPath" -like '*secpol-before.inf') { return $script:world.missing -notcontains 'secedit.exe' }
        if ("$LiteralPath" -like '*firewall-before.wfw') { return -not $script:world.exportFails }
        if ("$LiteralPath" -like '*firewall-before.reg') { return -not $script:world.regExportFails }
        if ("$LiteralPath" -like '*audit.csv' -or "$LiteralPath" -like '*mpssvc-before.reg') { return $false }
        if ("$LiteralPath" -like "$script:labDir\bk\*" -and "$LiteralPath" -notlike '*domain-before*') { return $true }
        if (In-Lab $LiteralPath) { return [IO.File]::Exists($LiteralPath) -or [IO.Directory]::Exists($LiteralPath) }
        return $false }
    function Import-Module { }
    function Get-ADDomain { param($Identity, $ErrorAction) [pscustomobject]@{ NetBIOSName='LAB'; DNSRoot='lab.example'; DistinguishedName='DC=lab,DC=example'; DomainSID=[pscustomobject]@{ Value='S-1-5-21-1-2-3' } } }
    function Get-ADForest { [pscustomobject]@{ Name='lab.example'; RootDomain='lab.example' } }
    function Get-ADRootDSE { [pscustomobject]@{ configurationNamingContext='CN=Configuration,DC=lab,DC=example' } }
    function Get-ADUser { param($Filter, $Identity, $Properties, $ErrorAction)
        if ($Identity) { $id = if ($Identity.SID) { $Identity.SID.Value } elseif ($Identity.Value) { $Identity.Value } else { "$Identity" }; $u = @($script:world.users | Where-Object { $_.SID.Value -eq $id -or $_.SamAccountName -eq $id }); if (-not $u.Count) { throw "mock: no user $id" }; return $u[0] }
        if ("$Filter" -match "SamAccountName -eq '(.*)'") { $n = $Matches[1]; return $script:world.users | Where-Object { $_.SamAccountName -eq $n } }
        $script:world.users }
    function Get-ADObject { param($Identity, $Properties, $Filter, $ErrorAction) if ($script:world.adobj["$Identity"]) { $script:world.adobj["$Identity"] } else { [pscustomobject]@{ versionNumber=3; 'ms-DS-MachineAccountQuota'=0; dsHeuristics='' } } }
    function Set-ADObject { param($Identity, $Replace, $Clear, $ErrorAction) $script:events.Add("set-adobject $Identity $(if ($Clear) { "clear $Clear" })$(if ($Replace) { @($Replace.Keys | ForEach-Object { "$_=$($Replace[$_])" }) -join ' ' })") }
    function Set-ADDomain { $script:events.Add('set-addomain') }
    function Get-ADOptionalFeature { [pscustomobject]@{ Name='Recycle Bin Feature'; EnabledScopes=@($script:world.recycle) | Where-Object { $_ } } }
    function Enable-ADOptionalFeature { $script:events.Add('recycle bin on') }
    function Get-ADGroup { param($Identity, $Properties, $Filter, $ErrorAction) $script:world.adgroups["$Identity"] }
    function Set-ADGroup { $script:events.Add('set-adgroup') }
    function Get-GPO { param($Guid, $ErrorAction) if (-not $script:world.gpo["$Guid"]) { throw 'mock: no such GPO' }; $script:world.gpo["$Guid"] }
    function Get-GPInheritance { param($Target, $ErrorAction) [pscustomobject]@{ GpoLinks=$script:world.links["$Target"]; InheritedGpoLinks=$script:world.inherited } }
    function New-GPLink { param($Guid, $Target, $LinkEnabled, $ErrorAction) $script:events.Add("new link $Guid $Target") }
    function Set-GPLink { param($Guid, $Target, $LinkEnabled, $ErrorAction) $script:events.Add("enable link $Guid $Target") }
    function Get-GPPermission { param($Guid, $TargetName, $TargetType, $ErrorAction) $script:world.gpperm["$Guid"] }
    function Set-GPPermission { param($Guid, $TargetName, $TargetType, $PermissionLevel, $Replace, $ErrorAction) $script:events.Add("permission $Guid $TargetName $PermissionLevel") }
    function Get-Acl { param($Path, $LiteralPath, $ErrorAction) $script:world.acl["$Path"] }
    function Export-Clixml { param($LiteralPath, [Parameter(ValueFromPipeline)]$Value) end { if ($script:world.saveFails) { throw 'mock: cannot save' }; [IO.File]::WriteAllText($LiteralPath, 'saved'); $script:events.Add("saved $(Split-Path $LiteralPath -Leaf)") } }
    function Get-SmbShareAccess { param($Name, $ErrorAction) $script:world.share[$Name] }
    function Revoke-SmbShareAccess { param($Name, $AccountName, [switch]$Force, $ErrorAction) $script:events.Add("revoke $Name $AccountName") }
    function Grant-SmbShareAccess { param($Name, $AccountName, $AccessRight, [switch]$Force, $ErrorAction) $script:events.Add("grant $Name $AccountName $AccessRight") }
    function Get-ItemProperty { param($LiteralPath, $ErrorAction) [pscustomobject]@{ SysVol = $script:world.sysvol } }
    function Get-ChildItem { param($Path, [switch]$Directory, $ErrorAction) if (In-Lab $Path) { (New-Object IO.DirectoryInfo $Path).GetDirectories() } }
    function Copy-Item { param($Path, $Destination, [switch]$Force, $ErrorAction) if (-not (In-Lab $Path) -or -not (In-Lab $Destination)) { throw 'BENCH: copy outside the bench' }; [IO.File]::Copy($Path, $Destination, $true); $script:events.Add("copied $(Split-Path $Path -Leaf)") }
    function Repair-PolFile { }
    function Remove-Item { param($LiteralPath, [switch]$Force, $ErrorAction) }
    function Set-Acl { param($LiteralPath, $Path, $AclObject, $ErrorAction) $script:events.Add("acl $LiteralPath$Path") }
    function Add-Content { }
    function Set-Content { param($LiteralPath, $Encoding, [Parameter(ValueFromPipeline)]$Value) begin { $a = @() } process { $a += $Value } end { $script:world["file:$(Split-Path $LiteralPath -Leaf)"] = $a -join "`n" } }
    function Get-Content { param($LiteralPath, $ErrorAction) if ("$LiteralPath" -like '*secpol-before.inf') { $script:world.policy } }
    function Restore-WindowsFile { param($file) $n = Split-Path $file -Leaf; $script:events.Add("sfc $n"); if ($script:world.sfcWorks) { $script:world.missing = @($script:world.missing | Where-Object { $_ -ne $n }) } }
    function secedit { if ($script:world.missing -contains 'secedit.exe') { throw "mock: The term 'secedit' is not recognized" }; $script:events.Add("secedit $args"); $global:LASTEXITCODE = 0; if ($args -contains '/configure' -and $script:world['file:cp-hardened.inf'] -match 'MaximumPasswordAge = (\d+)') { $age = [int]$Matches[1]; Set-Mock $null { $script:world.maxAge = $age } } }
    function auditpol { if ($script:world.missing -contains 'auditpol.exe') { throw "mock: The term 'auditpol' is not recognized" }; if ($script:world.missing -contains 'audit backup' -and $args -contains '/backup') { throw 'mock: no copy of the audit policy' }; $script:events.Add("auditpol $args"); $global:LASTEXITCODE = 0 }
    function gpupdate { $script:events.Add('gpupdate'); $global:LASTEXITCODE = 0 }
    function netsh { $global:LASTEXITCODE = [int]$script:world.exportFails; $script:events.Add("netsh $args") }
    function reg.exe { $global:LASTEXITCODE = [int]$script:world.regExportFails; $script:events.Add("reg $args") }
    function net { $script:events.Add("net $args"); $global:LASTEXITCODE = 0; $n = $args[1]; $u = $script:world.users | Where-Object { $_.Name -eq $n }
        if ($args[2] -like '/logonpasswordchg:*') { if (-not $script:world.netWorks) { $global:LASTEXITCODE = 2; return }; if ($args[2] -like '*:yes') { Set-Mock $u { $u.PasswordLastSet = $null } } else { Set-Mock $u { if (-not $u.PasswordLastSet) { $u.PasswordLastSet = Get-Date } } } } }
    function Set-ADUser { param($Identity, $PasswordNeverExpires, $Replace, $ErrorAction) $u = Get-ADUser -Identity $Identity
        if ($Replace -and $Replace.ContainsKey('pwdLastSet')) { if (-not $script:world.netWorks) { throw 'mock: refused' }; $script:events.Add("set-aduser $($u.Name) pwdLastSet=$($Replace.pwdLastSet)"); if ($Replace.pwdLastSet -eq 0) { Set-Mock $u { $u.PasswordLastSet = $null } } else { Set-Mock $u { if (-not $u.PasswordLastSet) { $u.PasswordLastSet = Get-Date } } } }
        elseif ($null -ne $PasswordNeverExpires) { $script:events.Add("set-aduser $($u.Name) never=$PasswordNeverExpires"); if ($PasswordNeverExpires -and $script:world.neverFails) { throw 'mock: refused' }; Set-Mock $u { $u.PasswordNeverExpires = $PasswordNeverExpires } }
        else { throw 'mock: unexpected' } }
    function Get-LocalUser { param($Name, $SID, $ErrorAction) $script:world.users | Where-Object { (-not $Name -or $_.Name -eq $Name) -and (-not $SID -or $_.SID.Value -eq $SID.Value) } }
    function Set-LocalUser { param($SID, $Name, $PasswordNeverExpires, $UserMayChangePassword, $ErrorAction) $u = $script:world.users | Where-Object { ($Name -and $_.Name -eq $Name) -or ($SID -and $_.SID.Value -eq $SID.Value) }; $script:events.Add("set-localuser $($u.SID.Value) never=$PasswordNeverExpires"); if ($PasswordNeverExpires -and $script:world.neverFails) { throw 'mock: refused' }; if ($null -ne $PasswordNeverExpires) { Set-Mock $u { $u.PasswordNeverExpires = $PasswordNeverExpires } } }
    function Get-CimInstance { param($ClassName, $Filter, $ErrorAction)
        if ($ClassName -eq 'Win32_Service') { if ($script:world.services -eq 'fail') { throw 'mock: services cannot be read' }; $script:world.services }
        elseif ($ClassName -eq 'Win32_UserAccount') { if ($script:world.noAccounts) { throw 'mock: no answer' }; $script:world.users | ForEach-Object { [pscustomobject]@{ SID=$_.SID.Value; PasswordExpires=(-not $_.PasswordNeverExpires) } } } }
    function Get-ScheduledTask { param($ErrorAction) $script:world.tasks }
    function Get-ServiceKeyNames { 'MpsSvc', 'BFE', 'mpsdrv' }
    function Get-KeySddl { param($sub) $script:events.Add("look at $sub"); if ($script:world.closed -contains (Split-Path $sub -Leaf)) { '' } else { 'D:AI(A;ID;KR;;;BU)' } }
    function Invoke-AsSystem { param($code) $script:events.Add("as SYSTEM: $code"); if ($script:world.saveFails -or $script:world.openFails) { return }
        $m = [regex]::Match($code, "WriteAllText\('((?:''|[^'])+)', \('([^']+)'"); [IO.File]::WriteAllText($m.Groups[1].Value.Replace("''", "'"), "$($m.Groups[2].Value)`r`nD:PAI(A;CI;KA;;;SY)"); $n = Split-Path $m.Groups[2].Value -Leaf; $script:world.closed = @($script:world.closed | Where-Object { $_ -ne $n }) }
    function Get-WindowsFeature { [pscustomobject]@{ Installed = $true } }
    function Install-WindowsFeature { throw 'mock: not expected' }
    function Get-MpComputerStatus { [pscustomobject]@{ AMServiceEnabled = $script:world.defender } }
    function Remove-RegValue { }
    function Start-Sleep { }
    function Get-IisAccounts { $f = @{}; foreach ($k in $script:world.iis.Keys) { Add-Identity $f $k $script:world.iis[$k] }; $f }
    function Test-PasswordExpired { param($n) $u = $script:world.users | Where-Object { $_.Name -eq $n }; [bool]($script:world.expired -contains $n -or ($u -and (Test-Expired $u))) }
    function Get-AllWebAnswers { @{} }
    function Get-SmbShare { }
    function Get-EffectiveProfiles { $script:world.profiles }
    function Get-ActiveProfiles { $script:world.active }
    function Get-InboundListeners { $script:world.listeners }
    function Get-InboundRules { $script:world.rules }
    function Get-Service { param($Name, $ErrorAction) foreach ($n in $Name) { if ($script:world.svc[$n]) { [pscustomobject]@{ Name=$n; Status=$script:world.svc[$n]; StartType=$(if ($script:world.start[$n]) { $script:world.start[$n] } else { 'Automatic' }); DependentServices=@($script:world.deps[$n] | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Name=$_; Status=$script:world.svc[$_] } }) } } } }
    function Stop-Service { param($Name, [switch]$Force, $ErrorAction)
        if ($script:world.wontStop -contains $Name) { throw "mock: $Name cannot be stopped" }
        foreach ($d in @($script:world.deps[$Name] | Where-Object { $_ -and $script:world.svc[$_] -eq 'Running' })) { if (-not $Force) { throw "mock: $d depends on $Name" }; $script:events.Add("stop $d"); $script:world.svc[$d] = 'Stopped' }
        $script:events.Add("stop $Name"); $script:world.svc[$Name] = 'Stopped' }
    function sc.exe { $script:events.Add("sc $args"); $global:LASTEXITCODE = [int]$script:world.scFails; if (-not $script:world.scFails -and $args[2] -eq 'depend=') { $script:world.reg["HKLM:\SYSTEM\CurrentControlSet\Services\$($args[1])"].DependOnService = @($args[3] -split '/' | Where-Object { $_ }) } }
    function Set-Service { param($Name, $StartupType, $ErrorAction) $script:events.Add("set-service $Name $StartupType"); $script:world.start[$Name] = $StartupType }
    function Start-Service { param($Name, $ErrorAction) foreach ($n in $Name) { $script:events.Add("start $n"); if ($script:world.svcBroken -or ($n -eq 'Dfs' -and $script:world.dfsNeedsIt -and $script:world.svc['RemoteRegistry'] -ne 'Running') -or ($n -eq 'Dfs' -and $script:world.dfsBroken)) { throw 'mock: does not start' }; $script:world.svc[$n] = 'Running' } }
    function Set-NetFirewallProfile { param($Profile, $Enabled, $DefaultInboundAction, $DefaultOutboundAction, $LogBlocked, $LogAllowed, $LogMaxSizeKilobytes, $ErrorAction) $script:events.Add("firewall on: $($Profile -join ',')"); foreach ($p in $script:world.profiles) { if ($Profile -contains $p.Name) { $p.Enabled = 'True'; $p.DefaultInboundAction = 'Block' } } }
    function Set-Reg { param($Path, $Name, $Value, $Type) $script:events.Add("set-reg $Path|$Name=$Value") }
    function Write-Registry { param($key, $item) $script:events.Add("write $($item.Path)|$($item.Name)=$($item.Value)") }
}
$hardenNames = @([regex]::Matches("$hardenStandIns", '(?m)^    function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
# Runs sections of Harden.ps1 on the pretend computer. $given holds parameters, as on the command line.
function Invoke-Harden([hashtable]$given = @{}, $sections, [string[]]$types = @()) {
    $tree = Get-Script Harden
    $text = @($sections | ForEach-Object { Get-LabSection $tree $_[0] $_[1] }) -join "`n"
    . ([scriptblock]::Create((Get-LabFunctions $tree $hardenNames)))
    . $hardenStandIns
    $script:labStandIns = $hardenNames
    . ([scriptblock]::Create((Get-LabSection $tree '^\$readRx = ' '^\$readRx = ')))
    $labBound = $given; $script:world.breakItem = $given['BreakItem']
    foreach ($s in 'DryRun','SkipFeatures','SkipUserFlags','KeepServices','KeepWeb','KeepSMB','KeepAutoLogon','KeepUpdates','ReviewedFirewallRisk','AllowDomainChanges','ExploitProtection','ReviewedPasswordAge') { Set-Variable $s ([bool]$given[$s]) }
    $ReviewedRequirements = -not $given['Attended']; $script:canAsk = [bool]$given['Attended']
    foreach ($d in @('MinPasswordLength',14),@('LockoutThreshold',10),@('LockoutDuration',30),@('LockoutReset',30),@('MinPasswordAge',1),@('MaxPasswordAge',60),@('PasswordHistory',24)) { Set-Variable $d $(if ($given.ContainsKey($d[0])) { $given[$d[0]] } else { $d[1] }) }
    $isDC = $script:world.isDC; $productType = if ($isDC) { 2 } else { 3 }; $osInfo = @{ BuildNumber = '20348'; Caption = 'mock'; LastBootUpTime = $script:world.boot }
    $meSid = 'S-1-5-21-1-2-3-1000'; $meName = 'console'; $engineUserRx = '^reserved$'; $engineRx = '^never$'
    $backup = [IO.Directory]::CreateDirectory((Join-Path $script:labDir 'bk')).FullName; foreach ($x in [IO.Directory]::GetFiles($backup)) { [IO.File]::Delete($x) }
    $log = New-Object System.Collections.Generic.List[string]
    $script:failures = 0; $script:logFile = $null; $script:held = @(); $script:started = $false; $script:fwReboot = $false; $script:before = @{}; $script:pending = @{}; $script:blankPw = @(); $script:daysTried = @(); $script:Desired = @{}; $script:Undesired = @{}
    $script:riskProfiles = @(); $script:planProblem = ''; $domainOk = $true; $ageByRefresh = $false; $deferAge = $false
    $applyAudit = { }
    # The same section with the same stand-ins needs only one check
    if (-not $script:checked) { $script:checked = @{} }
    if (-not $script:checked[$text]) { Test-Closed $text $types; $script:checked[$text] = $true }
    $ErrorActionPreference = 'Continue'
    $script:exit = ''; $usedAccounts = @{}
    try { . ([scriptblock]::Create($text)) } catch { if ("$($_.Exception.Message)" -match '^EXIT (\d+)$') { $script:exit = $Matches[1] } else { throw } }
    $script:used = $usedAccounts
}
$startPart  = @('^\$fwDecision = |^Step ''Backup current', '^if \(\$deferAge\)')
$policyPart = @('^function Set-LocalUserFlags', '^if \((-not \$domainOk|\$isDC)\) \{[\s\S]*GptTmpl')
$fwPart     = @('^Step ''Windows Firewall \(enable', '^foreach \(\$pp in|^if \(-not \$deferFirewall\)')
$endPart    = @('^Say ''Next steps \(manual', '^throw .EXIT')
$age        = { $script:events | Where-Object { $_ -like 'secedit /configure*' } }

# ------------------------------------------------------------------ H1, H5, H6: account policy
Run-Lab 'H1 old password: only the maximum age is held back' {
    New-World
    $script:world.users = @((New-User console 1000), (New-User olga 1001 400), (New-User mail 1002 500)); $script:world.services += @{ Name='SMTP'; StartName='.\mail' }
    $script:world.policy = $script:world.policy -replace 'MaximumPasswordAge = 42','MaximumPasswordAge = -1'
    Invoke-Harden @{} @($startPart, $policyPart)
    Assert-Lab (-not $script:exit) "Harden stopped with exit code $($script:exit) and hardened nothing"
    $inf = $script:world['file:cp-hardened.inf']
    Assert-Lab ($inf -match 'LockoutBadCount = 10' -and $inf -match 'MinimumPasswordLength = 14' -and $inf -match 'SeDebugPrivilege') 'the other policy values are missing'
    Assert-Lab ($inf -notmatch 'MaximumPasswordAge') 'the maximum age was applied although passwords are old'
    Assert-Lab (& $age) 'the policy was never applied'
    $txt = $script:out -join "`n"
    Assert-Lab ($txt -match 'HELD BACK: maximum password age' -and $txt -match 'olga: password from' -and $txt -match 'mail \(the service SMTP\)') 'the accounts that need a new password are not named'
}
Run-Lab 'H1 the age is applied when nobody would be shut out, or when it was reviewed' {
    New-World; $script:world.users = @((New-User console 1000), (New-User olga 1001 3)); $script:world.policy = $script:world.policy -replace 'Age = 42','Age = -1'
    Invoke-Harden @{} @($startPart, $policyPart)
    Assert-Lab ($script:world['file:cp-hardened.inf'] -match 'MaximumPasswordAge = 60' -and -not @($script:held).Count) 'the age is missing without a reason'
    New-World; $script:world.users = @((New-User console 1000), (New-User olga 1001 400)); $script:world.policy = $script:world.policy -replace 'Age = 42','Age = -1'
    Invoke-Harden @{ ReviewedPasswordAge = $true } @($startPart, $policyPart)
    Assert-Lab ($script:world['file:cp-hardened.inf'] -match 'MaximumPasswordAge = 60') '-ReviewedPasswordAge has no effect'
}
Run-Lab 'plain Harden.ps1 asks about a held step and does what the person says' {
    foreach ($say in 'y', '', $null) {
        New-World; $script:reply = $say; $script:world.users = @((New-User console 1000), (New-User olga 1001 400)); $script:world.policy = $script:world.policy -replace 'Age = 42','Age = -1'
        $script:world.reg['HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'] = @{ ImagePath='%SystemRoot%\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p'; Type=32; Start=2; ErrorControl=1; ObjectName='NT Authority\LocalService'; RequiredPrivileges=@('SeImpersonatePrivilege'); DependOnService=@('mpsdrv','bfe','nsi') }
        $script:world.reg['HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc\Parameters'] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
        $script:world.listeners = @(@{ Protocol='TCP'; Port=8443; Program='X:\lab\web.exe'; Services=@('Site'); Address='0.0.0.0'; ProcessId=42 })
        Invoke-Harden @{ Attended = $true } @($startPart, $policyPart, $fwPart)
        $age60 = $script:world['file:cp-hardened.inf'] -match 'MaximumPasswordAge = 60'; $public = [bool]($script:events -match '^firewall on.*Public')
        Assert-Lab ([bool]$age60 -eq ($say -eq 'y') -and $public -eq ($say -eq 'y')) "answer '$say': maximum age $age60, public firewall $public"
        Assert-Lab ($script:asked[0] -match 'firewall on anyway') "not asked: $($script:asked -join ' / ')"
        if ($null -ne $say) { Assert-Lab ($script:asked.Count -eq 2 -and $script:asked[1] -match 'maximum age now anyway') 'the age was not asked about once' }
        Assert-Lab (& $age) 'the rest of the policy did not run'
    }
}
Run-Lab 'plain Harden.ps1 asks once before it starts, and No or nobody stops it before any change' {
    $tree = Get-Script Harden; $gate = Get-LabSection $tree '^if \(\$script:canAsk\)' '^if \(\$script:canAsk\)'
    . ([scriptblock]::Create((Get-LabFunctions $tree $hardenNames)))
    . $hardenStandIns
    foreach ($c in @($false,$false,'y','','y/N',$true), @($false,$false,'','3','y/N',$false), @($false,$false,$null,'3','y/N',$false), @($true,$false,'y','','y/server/N',$true), @($true,$false,'server','','y/server/N',$false), @($true,$false,'n','3','y/server/N',$false), @($true,$true,'y','','y/N',$true)) {
        New-World; $isDC = $c[0]; $AllowDomainChanges = $c[1]; $script:reply = $c[2]; $script:canAsk = $true; $exit = ''
        try { . ([scriptblock]::Create($gate)) } catch { if ("$($_.Exception.Message)" -match '^EXIT (\d+)$') { $exit = $Matches[1] } else { throw } }
        Assert-Lab ($exit -eq $c[3] -and $script:asked.Count -eq 1 -and $script:asked[0] -match "\[$($c[4])\]") "DC $($c[0]), answer '$($c[2])': exit '$exit', asked $($script:asked -join ' / ')"
        if (-not $exit) { Assert-Lab ([bool]$AllowDomainChanges -eq $c[5]) "DC $($c[0]), answer '$($c[2])': domain changes $AllowDomainChanges" }
    }
    $set = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^\$script:canAsk\s*= ' })[0].Extent.Text
    foreach ($c in @($false,$false,$true), @($true,$false,$false), @($false,$true,$false)) { $DryRun = $c[0]; $ReviewedRequirements = $c[1]; . ([scriptblock]::Create($set)); Assert-Lab ($script:canAsk -eq $c[2]) "DryRun $DryRun, ReviewedRequirements $ReviewedRequirements" }
}
Run-Lab 'after the new maximum age, accounts that something signs in with keep working' {
    $tree = Get-Script Harden
    $node = @($tree.FindAll({ param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$ReviewedPasswordAge' -and $n.Extent.Text -match 'usedAccounts' }, $true))
    Assert-Lab ($node.Count -eq 1) 'the step is missing'
    . ([scriptblock]::Create((Get-LabFunctions $tree $hardenNames)))
    foreach ($reviewed in $true, $false) { foreach ($works in $true, $false) {
        New-World; . $hardenStandIns; $isDC = $false; $DryRun = $false; $ReviewedPasswordAge = $reviewed; $script:failures = 0; $script:logFile = $null; $log = New-Object System.Collections.Generic.List[string]
        $w = $script:world; $w.maxAge = 60; $w.netWorks = $works; $w.users = @((New-User mail 1002 500), (New-User fresh 1003 1), (New-User dead 1004 500))
        $usedAccounts = @{ mail='the service SMTP'; fresh='you'; dead='a task' }; $targets = @{ MaximumPasswordAge = 60 }; $expiredBefore = @('dead')
        . ([scriptblock]::Create($node[0].Extent.Text))
        $m = $w.users[0]; $said = ($script:out -join ' ') -match 'mail.*its 60 days start today'
        Assert-Lab ((Test-Expired $m) -ne $reviewed) "reviewed ${reviewed}, net works ${works}: mail can sign in: $(-not (Test-Expired $m))"
        Assert-Lab ([bool]$said -eq ($reviewed -and $works) -and [bool]$script:failures -eq ($reviewed -and -not $works)) "reviewed ${reviewed}, net works ${works}: $($script:out -join ' / ')"
        Assert-Lab (-not ($script:events -match '-1003|-1004|fresh|dead')) "others were changed: $($script:events -join ';')"
    } }
}
Run-Lab 'H5 planted policy values are replaced' {
    New-World; $script:world.users = @((New-User console 1000))
    $script:world.policy = '[System Access]','MinimumPasswordAge = 998','MaximumPasswordAge = 999','MinimumPasswordLength = 14','PasswordHistorySize = 24','LockoutBadCount = 1','ResetLockoutCount = 99999','LockoutDuration = -1'
    Invoke-Harden @{} @($startPart, $policyPart)
    Assert-Lab (-not $script:exit) "stopped with exit code $($script:exit)"
    $inf = $script:world['file:cp-hardened.inf']
    foreach ($w in 'MinimumPasswordAge = 1','MaximumPasswordAge = 60','LockoutBadCount = 10','LockoutDuration = 30','ResetLockoutCount = 30') { Assert-Lab ($inf -match "(?m)^$w\s*$") "expected $w in:`n$(($inf -split "`n" | Select-Object -Skip 6 -First 10) -join "`n")" }
}
Run-Lab 'H5 the README numbers reach the policy' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.policy = $script:world.policy -replace 'BadCount = 0','BadCount = 5'
    Invoke-Harden @{ LockoutThreshold = 3; LockoutDuration = 0; MaxPasswordAge = 120; MinPasswordLength = 8; PasswordHistory = 5; MinPasswordAge = 2; LockoutReset = 20 } @($startPart, $policyPart)
    $inf = $script:world['file:cp-hardened.inf']
    foreach ($w in 'MinimumPasswordAge = 2','MaximumPasswordAge = 120','LockoutBadCount = 3','LockoutDuration = -1','ResetLockoutCount = 20','MinimumPasswordLength = 8','PasswordHistorySize = 5') { Assert-Lab ($inf -match "(?m)^$w\s*$") "expected $w" }
}
Run-Lab 'H6 Harden: an account that cannot be looked up is one line, not a stop' {
    New-World; $script:world.users = @((New-User console 1000), (New-User mail 1002 5), (New-User night 1003 5))
    $script:world.services += @{ Name='Old'; StartName='GONE\backup' }, @{ Name='Post'; StartName='GONE\mail' }
    $script:world.tasks += @{ TaskName='left'; Principal=@{ LogonType='Password'; UserId='S-1-5-21-9-9-9-1111' } }, @{ TaskName='job'; Principal=@{ LogonType='Password'; UserId='night' } }
    Invoke-Harden @{} @($startPart, $policyPart)
    Assert-Lab (-not $script:exit) "stopped with exit code $($script:exit)"
    Assert-Lab (& $age) 'the policy was not applied'
    $txt = $script:out -join "`n"
    Assert-Lab ($txt -match 'GONE\\backup' -and $txt -match 'S-1-5-21-9-9-9-1111') 'the unknown accounts are not reported'
    Assert-Lab ($script:used.ContainsKey('night') -and $script:used.ContainsKey('mail')) 'other accounts lost their protection'
    Assert-Lab (-not ($script:events -match 'set-localuser .*-(1002|1003) ')) 'a protected account was changed'
}
Run-Lab 'an unreadable account list holds back the account steps only' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.services = 'fail'; $script:world.policy = $script:world.policy -replace 'Age = 42','Age = -1'
    Invoke-Harden @{} @($startPart, $policyPart)
    Assert-Lab (-not $script:exit -and (& $age)) 'the policy was not applied'
    Assert-Lab ($script:world['file:cp-hardened.inf'] -notmatch 'MaximumPasswordAge' -and -not ($script:events -match 'set-localuser')) 'an unchecked account step ran'
}

# ------------------------------------------------------------------ H3: firewall
$mps = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
$stockMps = { @{ ImagePath='%SystemRoot%\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p'; Type=32; Start=2; ErrorControl=1; ObjectName='NT Authority\LocalService'; RequiredPrivileges=@('SeImpersonatePrivilege'); DependOnService=@('mpsdrv','bfe','nsi') } }
Run-Lab 'H3 a broken firewall service is repaired although nothing can be exported' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.exportFails = $true; $script:world.svc.MpsSvc = 'Stopped'
    $script:world.reg[$mps] = & $stockMps; $script:world.reg[$mps].ImagePath = 'i forgot'; $script:world.reg[$mps].Type = 5; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = 'X:\evil.dll' }
    Invoke-Harden @{} @($startPart, $policyPart, $fwPart)
    Assert-Lab (-not $script:exit) "stopped with exit code $($script:exit)"
    Assert-Lab ($script:world.reg[$mps].ImagePath -match 'LocalServiceNoNetworkFirewall' -and $script:world.reg["$mps\Parameters"].ServiceDll -match 'mpssvc') 'the service was not repaired'
    $ev = @($script:events); $first = [array]::FindIndex([string[]]$ev, [Predicate[string]]{ param($x) $x -like "write $mps*" })
    foreach ($v in "$mps|ImagePath","$mps|Type","$mps\Parameters|ServiceDll") { $i = $ev.IndexOf("save $v"); Assert-Lab ($i -ge 0 -and $i -lt $first) "the old value of $v was not saved first" }
    Assert-Lab (& $age) 'the rest did not run'
    Assert-Lab (($script:out -join "`n") -match 'reg import ".*\\bk\\firewall-before\.reg"') 'no command to restore the rules'
    Assert-Lab (-not ($ev -match '^firewall on')) 'profiles were set although the service needs a reboot'
}
Run-Lab 'H3 no old value saved means no change to the firewall service' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.saveFails = $true
    $script:world.reg[$mps] = & $stockMps; $script:world.reg[$mps].ImagePath = 'i forgot'; $script:world.reg[$mps].DependOnService = @('Sense'); $script:world.reg[$mps].ObjectName = 'ME'
    Invoke-Harden @{} @(,$startPart)
    Assert-Lab ($script:world.reg[$mps].ImagePath -eq 'i forgot' -and -not ($script:events -match "^write $([regex]::Escape($mps))")) 'changed without a saved value'
}
Run-Lab 'a closed registry key of the firewall service is opened first, then its settings are repaired' {
    foreach ($dry in $false, $true) {
        New-World; $script:world.users = @((New-User console 1000)); $script:world.closed = @('MpsSvc', 'mpsdrv'); $script:world.svc.MpsSvc = 'Stopped'
        $script:world.reg[$mps] = & $stockMps; $script:world.reg[$mps].ImagePath = 'i forgot'; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
        Invoke-Harden @{ DryRun = $dry } @($startPart, $policyPart)
        $ev = [string[]]@($script:events); $txt = $script:out -join "`n"
        $sys = @($ev -match '^as SYSTEM'); $files = @([IO.Directory]::GetFiles("$script:labDir\bk", 'key-*') | ForEach-Object { Split-Path $_ -Leaf })
        if ($dry) {
            Assert-Lab (-not $sys.Count -and -not $files.Count -and $script:world.closed.Count -eq 2 -and -not ($ev -match '^(write|save) ')) "a dry run changed something: $($ev -join ' ## ')"
            Assert-Lab ($txt -match "would the registry key of the firewall's service MpsSvc was closed" -and $txt -match 'would the registry key .* mpsdrv was closed') 'the dry run does not name the step'
            continue
        }
        Assert-Lab ($sys.Count -eq 2 -and -not $script:world.closed.Count) 'not opened, or a key that is open was changed too'
        $open = [array]::FindIndex($ev, [Predicate[string]]{ param($x) $x -like 'as SYSTEM*' }); $write = [array]::FindIndex($ev, [Predicate[string]]{ param($x) $x -like "write $mps*" })
        Assert-Lab ($write -gt $open -and $script:world.reg[$mps].ImagePath -match 'LocalServiceNoNetworkFirewall') 'the settings were not repaired after the key was opened'
        Assert-Lab (($files -join ',') -eq 'key-mpsdrv-before.txt,key-MpsSvc-before.txt') "the old permissions were not saved: $files"
        foreach ($s in $sys) {
            $err = $null; $null = [Management.Automation.Language.Parser]::ParseInput($s.Substring(11), [ref]$null, [ref]$err)
            Assert-Lab (-not $err -and $s -match "^as SYSTEM: \`$ErrorActionPreference = 'Stop'; .*WriteAllText.*GetAccessControl.*SetAccessControl") 'the old permissions are not saved before the change'
        }
        Assert-Lab ($txt -match "MpsSvc was closed: permissions put back" -and $txt -notmatch 'FAILED' -and (& $age)) 'not reported, or the rest did not run'
    }
}
Run-Lab 'a closed key whose permissions cannot be saved or changed costs only that step' {
    foreach ($c in @('saveFails','could not be saved, so they were not changed'), @('openFails','.*Enable inheritance')) {
        New-World; $script:world.users = @((New-User console 1000)); $script:world.closed = @('MpsSvc'); $script:world[$c[0]] = $true
        $script:world.reg[$mps] = & $stockMps; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
        Invoke-Harden @{} @($startPart, $policyPart)
        Assert-Lab (($script:out -join "`n") -match "FAILED: the registry key of the firewall's service MpsSvc.* - .*$($c[1])" -and $script:failures -ge 1) "$($c[0]): no reason given"
        Assert-Lab (& $age) "$($c[0]): the rest did not run"
    }
}
Run-Lab 'undo-registry.ps1 puts the permissions of an opened key back, after the values' {
    New-World; $script:world.users = @((New-User console 1000)); Invoke-Harden @{} @(,$startPart)
    $box = [IO.Directory]::CreateDirectory("$script:labDir\undo").FullName; $global:cpDid = @()
    $global:cpRoot = [pscustomobject]@{} | Add-Member ScriptMethod OpenSubKey { if ("$($args[0])" -like '*gone*') { return $null }; $k = [pscustomobject]@{ P = $args[0] }; $k | Add-Member ScriptMethod DeleteValue { $global:cpDid += "value $($this.P)" }; $k | Add-Member ScriptMethod SetAccessControl { $global:cpDid += "$($this.P) $($args[0].GetSecurityDescriptorSddlForm('Access'))" }; $k | Add-Member ScriptMethod Close { }; $k } -PassThru
    $text = $script:world['file:undo-registry.ps1'] -replace '\[Microsoft\.Win32\.Registry\]::(LocalMachine|CurrentUser)', '$global:cpRoot'
    Assert-Lab ($text -notmatch '::(LocalMachine|CurrentUser)') 'BENCH: it would reach the real registry'
    [IO.File]::WriteAllText("$box\undo-registry.ps1", $text)
    function Say-Undo { $global:LASTEXITCODE = 0; & "$box\undo-registry.ps1" 6>&1 | ForEach-Object { "$_" } }
    Assert-Lab ((Say-Undo) -match 'changed no registry value') 'nothing saved, and it does not say so'
    [IO.File]::WriteAllText("$box\key-MpsSvc-before.txt", "SYSTEM\CurrentControlSet\Services\MpsSvc`r`nD:PAI(A;CI;KA;;;SY)")
    $said = Say-Undo
    Assert-Lab (($global:cpDid -join ';') -eq 'SYSTEM\CurrentControlSet\Services\MpsSvc D:PAI(A;CI;KA;;;SY)' -and "$said" -match 'restored the permissions of HKLM:\\SYSTEM') "only permissions saved: $($global:cpDid) $said"
    $global:cpDid = @(); Microsoft.PowerShell.Utility\Export-Clixml -LiteralPath "$box\registry-before.xml" -InputObject @([pscustomobject]@{ Path='HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'; Name='Start'; Kind=''; Value=$null })
    $said = Say-Undo
    Assert-Lab ($global:cpDid.Count -eq 2 -and $global:cpDid[0] -like 'value *' -and $global:cpDid[1] -like '*D:PAI*' -and $global:LASTEXITCODE -eq 0) "wrong order, or something is missing: $($global:cpDid -join ';')"
    [IO.File]::WriteAllText("$box\key-MpsSvc-before.txt", "SYSTEM\gone`r`nD:PAI(A;CI;KA;;;SY)")
    $said = Say-Undo
    Assert-Lab ("$said" -match 'FAILED: the permissions in key-MpsSvc' -and $global:LASTEXITCODE -eq 1) 'a failed undo is not reported'
    Remove-Variable cpDid, cpRoot -Scope Global
}
Run-Lab 'the helper task of Harden is always removed, or named when that fails' {
    function New-ScheduledTaskAction { 'action' }
    function Start-Sleep { }
    function Register-ScheduledTask { param($TaskName, $Action, $User, $RunLevel, [switch]$Force, $ErrorAction) if ($script:t.fail -eq 'register') { throw 'mock: refused' }; $script:t.name = $TaskName; $script:t.there = $true }
    function Start-ScheduledTask { param($TaskName, $ErrorAction) if ($script:t.fail -eq 'start') { throw 'mock: does not start' }; $script:t.ran = $true }
    function Get-ScheduledTaskInfo { [pscustomobject]@{ LastTaskResult = 0 } }
    function Get-ScheduledTask { param($TaskName, $ErrorAction) if ($script:t.fail -eq 'look' -and $script:t.ran -and -not $script:t.tries) { throw 'mock: no answer' }; if ($script:t.there) { [pscustomobject]@{ TaskName = $TaskName; State = 'Ready' } } }
    function Unregister-ScheduledTask { [CmdletBinding()] param($TaskName, [switch]$Confirm)
        $script:t.tries++
        if (-not $script:t.there) { $PSCmdlet.ThrowTerminatingError((New-Object Management.Automation.ErrorRecord (New-Object Exception 'mock: no such task'), 'x', 'ObjectNotFound', $null)) }
        if ($script:t.tries -le $script:t.stuck) { throw 'mock: access denied' }
        $script:t.there = $false }
    function Say([string]$text, [string]$c) { $script:t.said += "$text`n" }
    $tree = Get-Script Harden; $f = @($tree.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-AsSystem' }, $true))[0].Extent.Text
    . ([scriptblock]::Create($f)); $meSid = 'S-1-5-21-1-2-3-1000'
    #          what goes wrong, how often the removal is refused, must the caller hear of it, may a task be left
    foreach ($c in @('',0,$false,$false), @('register',0,$true,$false), @('start',0,$true,$false), @('look',0,$true,$false), @('',2,$false,$false), @('start',99,$true,$true)) {
        $script:t = @{ fail = $c[0]; stuck = $c[1]; tries = 0; there = $false; said = ''; name = '' }; $threw = $false
        $ErrorActionPreference = 'Stop'; try { Invoke-AsSystem '1' } catch { $threw = $true }
        $label = "case '$($c[0])' refused $($c[1]) times"
        Assert-Lab ($threw -eq $c[2] -and $script:t.there -eq $c[3]) "${label}: threw=$threw, task left=$($script:t.there)"
        if ($c[3]) { Assert-Lab ($script:t.said -match "FAILED: the helper task $($script:t.name) could not be removed .*taskschd") "${label}: not reported" } else { Assert-Lab (-not $script:t.said) "${label}: $($script:t.said)" }
    }
}
Run-Lab 'H3 the restore command is printed' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.reg[$mps] = & $stockMps; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
    Invoke-Harden @{} @($startPart, $fwPart)
    Assert-Lab (($script:out -join "`n") -match 'netsh advfirewall import ".*\\bk\\firewall-before\.wfw"') 'no import command'
    Assert-Lab ($script:events -contains 'firewall on: Domain,Private,Public') 'the profiles were not turned on'
}
Run-Lab 'the firewall decision is acted on: only the profile at risk stays as it is' {
    foreach ($reviewed in $false, $true) {
        New-World; $script:world.users = @((New-User console 1000)); $script:world.reg[$mps] = & $stockMps; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
        $script:world.listeners = @(@{ Protocol='TCP'; Port=8443; Program='X:\lab\web.exe'; Services=@('Site'); Address='0.0.0.0'; ProcessId=42 })
        Invoke-Harden @{ ReviewedFirewallRisk = $reviewed } @($startPart, $policyPart, $fwPart)
        $on = @($script:events -match '^firewall on') -join ';'
        if ($reviewed) { Assert-Lab ($on -match 'Public') 'the reviewed risk has no effect' }
        else {
            Assert-Lab ($on -notmatch 'Public') 'the profile in use was turned on although a program would be cut off'
            Assert-Lab ($on -match 'Domain,Private') 'the profiles without a risk were left out too'
            Assert-Lab (($script:out -join "`n") -match 'HELD BACK: turning on the firewall for the Public profile' -and (& $age)) 'not reported, or the rest did not run'
        }
    }
}
Run-Lab 'the firewall stays as it is when its rules could not be saved' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.exportFails = $true; $script:world.regExportFails = $true
    $script:world.reg[$mps] = & $stockMps; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
    Invoke-Harden @{} @($startPart, $policyPart, $fwPart)
    Assert-Lab (-not ($script:events -match '^firewall on') -and (& $age)) 'the backup check is not used, or it stopped everything'
}
Run-Lab 'Harden ends with 0, 1 or 2 as documented' {
    foreach ($c in @(0,@(),'0'),@(0,@('x'),'2'),@(3,@(),'1'),@(3,@('x'),'1')) {
        New-World
        $tree = Get-Script Harden; $text = Get-LabSection $tree $endPart[0] $endPart[1]
        $got = & {
            function Say { }
            $DryRun = $false; $script:failures = $c[0]; $script:held = $c[1]; $deferFirewall = [bool]$c[1].Count; $deferAge = $false; $policyReview = $false
            try { . ([scriptblock]::Create($text)) } catch { "$($_.Exception.Message)" }
        }
        Assert-Lab ($got -eq "EXIT $($c[2])") "failures $($c[0]), held $($c[1].Count): got '$got', expected exit $($c[2])"
    }
}

# ------------------------------------------------------------------ H7: repairs on a domain controller
function New-Ace([string]$sid, [string]$name, [string]$type, [string]$rights, [string]$object) {
    $id = [pscustomobject]@{ Value=$name; Sid=$sid } | Add-Member ScriptMethod Translate { [pscustomobject]@{ Value=$this.Sid } } -PassThru | Add-Member ScriptMethod ToString { $this.Value } -PassThru -Force
    [pscustomobject]@{ IdentityReference=$id; AccessControlType=$type; ActiveDirectoryRights=$rights; ObjectType=[guid]$object }
}
$ddp = '31B2F340-016D-11D2-945F-00C04FB984F9'; $ddc = '6AC1786C-016F-11D2-945F-00C04FB984F9'; $own = '11111111-2222-3333-4444-555555555555'
function New-DcWorld {
    New-World; $w = $script:world; $w.isDC = $true
    $w.users = @((New-User console 1000), (New-User guest7 1107))
    $w.adgroups = @{ 'S-1-5-32-554' = [pscustomobject]@{ member=@() } }; $w.adobj = @{}; $w.acl = @{}; $w.gpo = @{}; $w.gpperm = @{}; $w.links = @{}
    $ext = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
    foreach ($g in $ddp, $ddc) {
        $w.gpo[$g] = [pscustomobject]@{ Id=$g; DisplayName="GPO $($g.Substring(0,4))"; GpoStatus='AllSettingsEnabled' }
        $w.gpperm[$g] = [pscustomobject]@{ Permission='GpoApply' }
        $dn = "CN={$g},CN=Policies,CN=System,DC=lab,DC=example"
        $w.adobj[$dn] = [pscustomobject]@{ gPCWQLFilter=''; gPCFileSysPath="\\lab.example\SysVol\lab.example\Policies\{$g}"; gPCMachineExtensionNames=$ext; versionNumber=3 }
        $w.acl["AD:$dn"] = [pscustomobject]@{ Access=@(); Sddl='O:old' } | Add-Member ScriptMethod RemoveAccessRuleSpecific { $script:events.Add("deny removed: $($args[0].IdentityReference)") } -PassThru
    }
    $w.links['DC=lab,DC=example'] = @([pscustomobject]@{ GpoId=$ddp; Enabled=$true }); $w.links['OU=Domain Controllers,DC=lab,DC=example'] = @([pscustomobject]@{ GpoId=$ddc; Enabled=$true })
    $w.recycle = 'on'; $w.share = @{}; $w.inherited = @([pscustomobject]@{ GpoId=$ddp; Enabled=$true }, [pscustomobject]@{ GpoId=$ddc; Enabled=$true }, [pscustomobject]@{ GpoId=$own; Enabled=$true })
    $w.sysvol = Join-Path $script:labDir 'sysvol'
    foreach ($g in $ddp, $ddc, $own, '99999999-2222-3333-4444-555555555555') {
        $d = [IO.Directory]::CreateDirectory((Join-Path $w.sysvol "lab.example\Policies\{$g}\MACHINE\Microsoft\Windows NT\SecEdit")).FullName
        [IO.File]::WriteAllText("$d\GptTmpl.inf", "[Privilege Rights]`r`nSeInteractiveLogonRight = *S-1-1-0,*S-1-5-32-544,*S-1-5-21-1-2-3-1107`r`nSeDebugPrivilege = *S-1-1-0,*S-1-5-32-544`r`n", [Text.Encoding]::Unicode)
        [IO.File]::WriteAllText((Join-Path $w.sysvol "lab.example\Policies\{$g}\GPT.INI"), "[General]`r`nVersion=3`r`n")
    }
}
$dcPart = @('^if \(\$isDC[^{]*\{\s+(trap [^\n]+\n\s+)?Step ''Active Directory: domain-wide', '^if \(\$isDC[\s\S]*Step ''Domain GPOs')
Run-Lab 'H7 DC: damaged default GPOs, shares and the recycle bin are repaired, old value first' {
    New-DcWorld; $w = $script:world
    $dn = "CN={$ddp},CN=Policies,CN=System,DC=lab,DC=example"
    $w.gpo[$ddp].GpoStatus = 'ComputerSettingsDisabled'; $w.links['DC=lab,DC=example'][0].Enabled = $false; $w.links['OU=Domain Controllers,DC=lab,DC=example'] = @()
    $w.adobj[$dn].gPCWQLFilter = '[lab;{1};0]'; $w.adobj[$dn].gPCFileSysPath = '\\evil\x'; $w.adobj[$dn].gPCMachineExtensionNames = ''
    $w.gpperm[$ddp] = $null; $w.recycle = $null
    $w.acl["AD:$dn"].Access = @((New-Ace 'S-1-5-9' 'LAB\Enterprise Domain Controllers' Deny GenericRead '00000000-0000-0000-0000-000000000000'), (New-Ace 'S-1-5-21-1-2-3-1200' 'LAB\Interns' Deny GenericRead '00000000-0000-0000-0000-000000000000'))
    foreach ($s in 'SYSVOL','NETLOGON') { $w.share[$s] = @([pscustomobject]@{ Name=$s; AccountName='Everyone'; AccessControlType='Allow'; AccessRight='Full' }) }
    Invoke-Harden @{ AllowDomainChanges = $true } @(,$dcPart)
    $ev = @($script:events)
    Assert-Lab ($w.gpo[$ddp].GpoStatus -eq 'AllSettingsEnabled') 'GPO status not repaired'
    foreach ($want in "enable link $ddp*", "new link $ddc*", "*clear gPCWQLFilter", "*gPCFileSysPath=\\lab.example*", "*gPCMachineExtensionNames=*827D319E*", "permission $ddp Authenticated Users*", 'deny removed: LAB\Enterprise*', 'grant SYSVOL Everyone Read', 'grant NETLOGON Everyone Read', 'recycle bin on') {
        Assert-Lab (@($ev | Where-Object { $_ -like $want }).Count) "missing repair: $want"
    }
    Assert-Lab (-not @($ev | Where-Object { $_ -like '*Interns*' }).Count) 'a Deny for an ordinary group was removed'
    foreach ($pair in @('domain-before-status*',"enable link*"), @('domain-before-filter*','*clear gPCWQLFilter'), @('domain-before-path*','*gPCFileSysPath=*'), @('domain-before-share_SYSVOL*','revoke SYSVOL*'), @('domain-before-links_DC*','enable link*'), @('domain-before-permissions*','permission*')) {
        $a = [array]::FindIndex([string[]]$ev, [Predicate[string]]{ param($x) $x -like "saved $($pair[0])" }); $b = [array]::FindIndex([string[]]$ev, [Predicate[string]]{ param($x) $x -like $pair[1] })
        Assert-Lab ($a -ge 0 -and $a -lt $b) "old value not saved before: $($pair[1])"
    }
}
Run-Lab 'H7 DC: broad logon rights go, single users stay, only GPOs that reach this DC' {
    New-DcWorld
    Invoke-Harden @{ AllowDomainChanges = $true } @(,$dcPart)
    foreach ($g in $ddc, $own) {
        $t = [IO.File]::ReadAllText((Join-Path $script:world.sysvol "lab.example\Policies\{$g}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"))
        Assert-Lab ($t -match 'SeInteractiveLogonRight = \*S-1-5-32-544,\*S-1-5-21-1-2-3-1107' -and $t -match 'SeDebugPrivilege = \*S-1-5-32-544\s') "rights in $g not as expected: $t"
    }
    $t = [IO.File]::ReadAllText((Join-Path $script:world.sysvol 'lab.example\Policies\{99999999-2222-3333-4444-555555555555}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'))
    Assert-Lab ($t -match 'SeDebugPrivilege = \*S-1-1-0') 'a GPO that does not reach this DC was edited'
    Assert-Lab (($script:out -join "`n") -match 'names one user \(\*S-1-5-21-1-2-3-1107\)') 'the single user is not named'
    Assert-Lab (@($script:events | Where-Object { $_ -like 'copied GptTmpl.inf' }).Count -ge 2) 'no copy of the old file'
}
Run-Lab 'H7 DC: healthy GPOs are not touched, and nothing changes when the old value cannot be saved' {
    New-DcWorld
    foreach ($d in [IO.Directory]::GetFiles($script:world.sysvol, 'GptTmpl.inf', 'AllDirectories')) { [IO.File]::WriteAllText($d, "[Privilege Rights]`r`nSeDebugPrivilege = *S-1-5-32-544`r`n") }
    Invoke-Harden @{ AllowDomainChanges = $true } @(,$dcPart)
    Assert-Lab (-not $script:events.Count) "changed without a reason: $($script:events -join '; ')"
    New-DcWorld; $script:world.saveFails = $true; $script:world.gpo[$ddp].GpoStatus = 'AllSettingsDisabled'; $script:world.links['DC=lab,DC=example'][0].Enabled = $false
    Invoke-Harden @{ AllowDomainChanges = $true } @(,$dcPart)
    Assert-Lab ($script:world.gpo[$ddp].GpoStatus -eq 'AllSettingsDisabled' -and -not ($script:events -match '^enable link')) 'changed without a saved value'
}
Run-Lab 'H7 Audit only promises repairs that Harden has' {
    $au = (Get-Script Audit).Extent.Text; $ha = (Get-Script Harden).Extent.Text
    foreach ($p in @('Harden\.ps1[^)]*(turns it on|enables)[^)]*\)\'' \} elseif \(\$rb', 'Enable-ADOptionalFeature'), @('Harden\.ps1[^)]*re-links it', 'New-GPLink'), @('Harden\.ps1[^)]*puts it back', 'gPCFileSysPath =')) {
        if ($au -match $p[0]) { Assert-Lab ($ha -match $p[1]) "Audit says Harden does it, but Harden has no $($p[1])" }
    }
}

# ------------------------------------------------------------------ H2, H6: Users.ps1
$usersStandIns = {
    function Write-Host { $script:out.Add("$args") }
    function Read-Host { param($p) $script:prompts.Add($p); if ($p -match '^Is this every') { return $(if ($script:world.confirm) { $script:world.confirm } else { 'y' }) }; return "$(& $script:answer $p)" }
    function Save-AccountRecord { param($record) if ($script:world.saveFails) { throw 'mock: disk full' }; $script:events.Add("record $($record.Name) $($record.SID) [$($record.Groups)]") }
    function Save-Candidate { param($n) if (-not $script:resetting -and -not $script:world.creating) { throw 'mock: unexpected password' }; if ($script:world.saveFails) { throw 'mock: disk full' }; $script:events.Add("saved password $n"); "new-$n" }
    function net { if ("$args" -notlike '*passwordreq:yes') { throw 'mock: unexpected net' }; $global:LASTEXITCODE = 0 }
    function Get-CimInstance { if ($script:world.services -eq 'fail') { throw 'mock: services cannot be read' }; $script:world.services }
    function Get-ScheduledTask { if ($script:world.tasks -eq 'fail') { throw 'mock: Task Scheduler is off' }; $script:world.tasks }
    function Get-IisAccounts { $f = @{}; foreach ($k in $script:world.iis.Keys) { Add-Identity $f $k $script:world.iis[$k] }; $f }
    function Get-Item { [pscustomobject]@{} | Add-Member ScriptMethod GetValue { if ($args[0] -eq 'DefaultUserName') { $script:world.mainUser } else { '' } } -PassThru }
    function Import-Module { }
    function Get-LocalUser { param($SID, $Name, $ErrorAction) $script:world.users | Where-Object { (-not $Name -or $_.Name -eq $Name) -and (-not $SID -or $_.SID.Value -eq $SID.Value) } }
    function Get-LocalGroup { param($SID, $ErrorAction) foreach ($s in $script:world.groups.Keys) { if (-not $SID -or $SID -eq $s) { [pscustomobject]@{ Name=$s } } } }
    function Get-MembersChecked { param($group) if ($script:world.groupFails -and $group.Name -like '*544') { throw 'mock: group cannot be read' }; $script:world.users | Where-Object { $_.Name -in $script:world.groups[$group.Name] } }
    function Get-LocalGroupMember { throw 'mock: use the checked reader' }
    function Get-AdsiMembers { throw 'mock: use the checked reader' }
    function Disable-LocalUser { param($SID, $ErrorAction) $script:events.Add("disable $((Get-LocalUser -SID $SID).Name)"); (Get-LocalUser -SID $SID).Enabled = $false }
    function Enable-LocalUser { param($SID, $ErrorAction) $u = Get-LocalUser -SID $SID; $script:events.Add("enable $($u.Name)"); $u.Enabled = $true }
    function Remove-LocalUser { param($SID, $ErrorAction) $script:events.Add("delete $((Get-LocalUser -SID $SID).Name)"); $script:world.users = @($script:world.users | Where-Object { $_.SID.Value -ne $SID.Value }) }
    function New-LocalUser { param($Name, $Password, $ErrorAction) $script:events.Add("create $Name"); $script:world.users += New-User $Name 1900 0 }
    function Set-LocalUser { param($SID, $Password, $ErrorAction) if (-not $script:resetting) { throw 'mock: unexpected change' }; $u = Get-LocalUser -SID $SID; $script:events.Add("set $($u.Name) $Password"); $u.PasswordLastSet = Get-Date }
    function Add-LocalGroupMember { param($Group, $Member, $ErrorAction) $script:events.Add("add $($Member.Name) $($Group.Name)"); $script:world.groups[$Group.Name] += $Member.Name }
    function Remove-LocalGroupMember { param($Group, $Member, $ErrorAction) $script:events.Add("demote $($Member.Name)"); $script:world.groups[$Group.Name] = @($script:world.groups[$Group.Name] | Where-Object { $_ -ne $Member.Name }) }
    function Get-ADDomain { [pscustomobject]@{ NetBIOSName='LAB'; DNSRoot='lab.example'; DomainSID=[pscustomobject]@{ Value='S-1-5-21-1-2-3' } } }
    function Get-ADUser { param($Filter, $Identity, $Properties, $ErrorAction)
        if ($Identity) { $id = if ($Identity.Value) { $Identity.Value } else { "$Identity" }; $u = @($script:world.users | Where-Object { $_.SID.Value -eq $id }); if (-not $u.Count) { throw 'mock: no such user' }; return $u[0] }
        if ("$Filter" -match "SamAccountName -eq '(.*)'") { $n = $Matches[1]; return $script:world.users | Where-Object { $_.SamAccountName -eq $n } }
        $script:world.users }
    function Get-ADGroup { param($Identity, $Properties, $ErrorAction) $r = switch ("$Identity") { 'Domain Admins' { 512 } 'Enterprise Admins' { 519 } 'Schema Admins' { 518 } 'Administrators' { 544 } default { 513 } }; [pscustomobject]@{ Name="$Identity"; SID=[pscustomobject]@{ Value="S-1-5-21-1-2-3-$r" }; member=@() } }
    function Get-ADGroupMember { param($Identity, [switch]$Recursive, $ErrorAction) $g = if ($Identity.Name) { $Identity.Name } else { "$Identity" }; $script:world.users | Where-Object { $_.SamAccountName -in $script:world.groups[$g] } }
    function Disable-ADAccount { param($Identity, $ErrorAction) $script:events.Add("disable $((Get-ADUser -Identity $Identity).Name)"); (Get-ADUser -Identity $Identity).Enabled = $false }
    function Remove-ADUser { param($Identity, $Confirm, $ErrorAction) $script:events.Add("delete $((Get-ADUser -Identity $Identity).Name)"); $script:world.users = @($script:world.users | Where-Object { $_.SID.Value -ne $Identity.Value }) }
    function Remove-ADGroupMember { param($Identity, $Members, $Confirm, $ErrorAction) $n = (Get-ADUser -Identity $Members).Name; $script:events.Add("demote $n $Identity"); $script:world.groups["$Identity"] = @($script:world.groups["$Identity"] | Where-Object { $_ -ne $n }) }
    function Add-ADGroupMember { param($Identity, $Members, $ErrorAction) $script:events.Add("add $Members $Identity"); $script:world.groups["$Identity"] += "$Members" }
    function Set-ADUser { $script:events.Add("set-aduser $args") }
    function New-ADUser { param($Name, $SamAccountName, $AccountPassword, $Enabled, $ErrorAction) $script:events.Add("create $Name"); $script:world.users += New-User $Name 1900 0 }
    function Enable-ADAccount { param($Identity, $ErrorAction) $script:events.Add("enable $($Identity.Name)"); $Identity.Enabled = $true }
    function Set-ADAccountPassword { param($Identity, [switch]$Reset, $NewPassword, $ErrorAction) if (-not $script:resetting) { throw 'mock: unexpected password' }; $script:events.Add("set $($Identity.Name) $NewPassword"); $Identity.PasswordLastSet = Get-Date }
}
$usersNames = @([regex]::Matches("$usersStandIns", '(?m)^    function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
$usersList = "[admins]`nconsole`nanna`n[users]`nli`nfay"
function New-UsersWorld([bool]$dc) {
    New-World; $w = $script:world; $w.isDC = $dc; $script:prompts = New-Object System.Collections.Generic.List[string]
    $i = 1000; $w.users = @(foreach ($n in 'console','anna','li','fay','extra','boss','job','pool') { $u = New-User $n $i; $i++; $u | Add-Member objectClass user; $u | Add-Member ObjectClass2 User; $u | Add-Member PrimaryGroupID 513; $u | Add-Member DistinguishedName "CN=$n"; $u | Add-Member MemberOf @('CN=x'); $u })
    $w.tasks += @{ TaskName='Night'; Principal=@{ LogonType='Password'; UserId='job' } }; $w.iis = @{ pool = 'IIS' }
    $w.groups = if ($dc) { @{ 'Administrators'=@('console'); 'Domain Admins'=@('console','anna','li','boss','job'); 'Enterprise Admins'=@(); 'Schema Admins'=@() } } else { @{ 'S-1-5-32-544'=@('console','anna','li','boss','job'); 'S-1-5-32-545'=@('fay') } }
}
function Invoke-Users([string]$listText, [bool]$Apply = $true, [scriptblock]$answer = { '' }, [bool]$reset = $false) {
    $script:resetting = $reset
    $script:answer = $answer
    $tree = Get-Script Users
    $text = Get-LabSection $tree '^\$roster = Read-Roster' '^if \(-not \$isDC\)'
    . ([scriptblock]::Create((Get-LabFunctions $tree $usersNames)))
    . $usersStandIns
    $script:labStandIns = $usersNames
    $isDC = $script:world.isDC; $AllowDomainChanges = $true; $ResetPasswords = $reset; $me = 'console'; $meName = 'console'; $meSid = 'S-1-5-21-1-2-3-1000'; $requestedApply = $Apply
    $known = @($script:world.users | ForEach-Object { [pscustomobject]@{ Name=$_.Name; Display='' } })
    Test-Closed $text
    $ErrorActionPreference = 'Stop'
    . ([scriptblock]::Create($text))
    $script:reviewOnly = $requestedApply -and $reportOnly
    if ($script:failed -and -not $script:world.saveFails) { throw "a change failed: $(@($script:out -match 'FAILED') -join '; ')" }
}
foreach ($dc in $false, $true) {
    $where = if ($dc) { 'domain controller' } else { 'local' }
    Run-Lab "H2 Users ($where): unlisted accounts are offered one by one, protected ones never" {
        New-UsersWorld $dc
        Invoke-Users $usersList $true { param($p) if ($p -match "'extra'") { 'delete' } elseif ($p -match "'(boss|li)'") { 'y' } else { 'n' } }
        $ev = @($script:events); $all = $script:prompts -join "`n"
        foreach ($want in 'disable boss','delete extra','demote boss*','demote li*') { Assert-Lab (@($ev | Where-Object { $_ -like $want }).Count) "not done: $want  (done: $($ev -join '; '))" }
        Assert-Lab ($all -notmatch "'(console|job|pool|anna|fay)'") "asked about a protected or listed account: $all"
        $unl = @($script:prompts | Where-Object { $_ -match 'Unlisted' })
        Assert-Lab ($unl.Count -eq 2 -and -not @($unl | Where-Object { $_ -notmatch 'y = disable.*delete.*cannot be undone' }).Count) 'the warning or the order (disable first) is missing'
        $r = [array]::FindIndex([string[]]$ev, [Predicate[string]]{ param($x) $x -like 'record extra S-1-5-21*' })
        Assert-Lab ($r -ge 0 -and $r -lt $ev.IndexOf('delete extra')) 'nothing was written down before deleting'
        Assert-Lab (($script:out -join "`n") -match '\[\?\] job is used by.*Night' -and ($script:out -join "`n") -match '\[\?\] pool is used by') 'the used accounts are not named'
    }
    Run-Lab "H2 Users ($where): no record means no deletion, no answer means no change" {
        New-UsersWorld $dc; $script:world.saveFails = $true
        Invoke-Users $usersList $true { param($p) if ($p -match "'(extra|boss)'") { 'delete' } else { 'n' } }
        Assert-Lab (-not ($script:events -match '^(delete|disable|demote)')) 'deleted without a record'
        New-UsersWorld $dc
        Invoke-Users $usersList $true { '' }
        Assert-Lab (-not $script:events.Count) 'Enter changed something'
        Invoke-Users $usersList $false { 'y' }
        Assert-Lab (-not $script:events.Count -and $script:prompts.Count -lt 20) 'the preview changed something'
    }
    Run-Lab "Users ($where): a new password is saved before it is set, and accounts in use keep theirs" {
        New-UsersWorld $dc
        Invoke-Users ($usersList + "`njob") $true { param($p) if ($p -match 'random password|Rotate') { 'y' } else { 'n' } } $true
        Assert-Lab ((@($script:events | Sort-Object) -join ';') -eq 'saved password anna;saved password fay;saved password li;set anna new-anna;set fay new-fay;set li new-li') "done: $($script:events -join ';')"
        foreach ($n in 'anna','li','fay') { Assert-Lab ($script:events.IndexOf("saved password $n") -lt $script:events.IndexOf("set $n new-$n")) "$n : set before it was saved" }
        New-UsersWorld $dc; $script:world.saveFails = $true
        Invoke-Users $usersList $true { param($p) if ($p -match 'random password|Rotate') { 'y' } else { 'n' } } $true
        Assert-Lab (-not ($script:events -match '^set ')) 'a password was set although it could not be saved'
    }
    Run-Lab "Users ($where): review only really changes nothing" {
        foreach ($case in 'nothing','unconfirmed') {
            New-UsersWorld $dc; $script:world.confirm = if ($case -eq 'unconfirmed') { 'n' } else { 'y' }
            Invoke-Users $(if ($case -eq 'nothing') { 'Read this page first' } else { $usersList }) $true { 'y' }
            Assert-Lab (-not $script:events.Count) "changed in review-only mode ($case): $($script:events -join '; ')"
            Assert-Lab (@($script:prompts | Where-Object { $_ -notmatch '^Is this every' }).Count -eq 0) "asked in review-only mode ($case)"
            Assert-Lab ($script:reviewOnly) "exit code 2 is missing ($case)"
        }
    }
}
foreach ($dc in $false, $true) {
    Run-Lab "Users ($(if ($dc) { 'domain controller' } else { 'local' })): a README that names only a role for the users holds back only their accounts" {
        New-UsersWorld $dc
        Invoke-Users "[admins]`nconsole`nanna`n[users]`nAll help desk staff" $true { 'y' }
        Assert-Lab (@($script:events -match '^demote (li|boss)').Count -eq 2) "administrators were not handled: $($script:events -join '; ')"
        Assert-Lab (-not ($script:events -match '^(disable|delete)')) "an unlisted user was changed: $($script:events -join '; ')"
        Assert-Lab (($script:out -join "`n") -match 'HELD BACK: disabling or deleting' -and ($script:out -join "`n") -match 'NOT offered for deletion') 'it does not say what is held back'
    }
}
Run-Lab 'H6 Users: an account that cannot be looked up is one line, not a stop' {
    New-UsersWorld $false; $script:world.services += @{ Name='Old'; StartName='GONE\ghost' }, @{ Name='Post'; StartName='GONE\boss' }
    $script:world.tasks += @{ TaskName='left'; Principal=@{ LogonType='Password'; UserId='S-1-5-21-9-9-9-1111' } }
    Invoke-Users $usersList $true { 'y' }
    Assert-Lab ($script:events -contains 'disable extra') 'the other accounts were not handled'
    Assert-Lab (-not ($script:events -match '(disable|delete|demote) (boss|job|pool)')) 'an account that may be in use was changed'
    Assert-Lab (($script:out -join "`n") -match 'GONE\\ghost' -and ($script:out -join "`n") -match 'S-1-5-21-9-9-9-1111') 'not reported'
}
Run-Lab 'an unreadable Administrators group holds back only that part' {
    New-UsersWorld $false; $script:world.groupFails = $true
    Invoke-Users $usersList $true { 'y' }
    Assert-Lab ($script:events -contains 'disable extra' -and -not ($script:events -match '^(demote|add)')) "done: $($script:events -join '; ')"
}
Run-Lab 'account details are really written before a deletion' {
    $tree = Get-Script Users
    . ([scriptblock]::Create((Get-LabFunctions $tree)))
    function Write-Host { }
    $script:recordFile = Join-Path $script:labDir 'CP-Accounts.txt'
    Save-AccountRecord ([pscustomobject]@{ Name='extra'; SID='S-1-5-21-1-2-3-1004'; Description='temp'; Groups='Administrators' })
    Assert-Lab ([IO.File]::ReadAllText($script:recordFile) -match 'temp' -and [IO.File]::ReadAllText($script:recordFile) -match '1004') 'the file misses the details'
}

# ------------------------------------------------------------------ Cleanup: what is offered, and what -Keep protects
$cleanStandIns = {
    function Say { param($t, $c) $script:out.Add("$t") }
    function Step { }
    function Pick { param($items, $verb) foreach ($i in @($items | Where-Object { $_ })) { $script:offered.Add([pscustomobject]@{ Verb=$verb; Text=$i.Text; Bad=$i.Bad }) } }
    function Do-It { throw 'mock: nothing was picked' }
    function Show-Script { }
    function Test-Signed { param($path, $who) if ('throw' -eq $script:world.noSigs -and "$path" -like '*svchost.exe') { throw 'mock: the check is broken' }; -not $script:world.noSigs -and "$path" -like 'C:\Windows\System32\*' -and "$path" -notin @($script:world.foreign) + $script:world.missing }
    function Get-RegData { param($key, $name) if ($script:world.reg["$key"]) { $script:world.reg["$key"][$name] } }
    function Get-Item { param($LiteralPath, $Path, [switch]$Force, $ErrorAction) if ($LiteralPath -and $script:world.reg["$LiteralPath"]) { [pscustomobject]@{ V=$script:world.reg["$LiteralPath"] } | Add-Member ScriptMethod GetValueNames { @($this.V.Keys) } -PassThru | Add-Member ScriptMethod GetValue { $this.V[$args[0]] } -PassThru } }
    function Get-ChildItem { }
    function Get-Content { }
    function Get-ScheduledTask { $script:world.tasks }
    function Get-CimInstance { $script:world.services }
    function Get-Service { param($Name, $ErrorAction) $s = $script:world.services | Where-Object { $_.Name -eq $Name }; if ($s) { [pscustomobject]@{ Name=$Name; Status=$s.State; DependentServices=@() } } }
    function Get-NetTCPConnection { }
    function Get-SmbShare { $script:world.shares }
    function Get-SmbShareAccess { param($Name, $ErrorAction) $script:world.access[$Name] }
    function Set-SmbShare { param($Name, $SecurityDescriptor, [switch]$Force) throw 'mock: nothing was picked' }
    function Get-Command { param($Name) @{ Parameters = @{ SecurityDescriptor = 1 } } }
    function Remove-PickedFiles { }
    function Get-UserHiveSids { }
    function Test-Path { param($LiteralPath, $PathType) $script:world.missing -notcontains "$LiteralPath" }
}
$cleanNames = @([regex]::Matches("$cleanStandIns", '(?m)^    function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
# $pick (a pattern) carries out the matching items, with the stand-ins of $actStandIns for the last command.
function Invoke-Cleanup([string[]]$Keep, [string]$area, [string]$pick = '') {
    $script:journal = New-Object System.Collections.Generic.List[string]; $undoFile = 'mock'; $script:restart = $false; $script:ranThings = $false; $certName = 'mock'; $ScanMinutes = 1
    $script:offered = New-Object System.Collections.Generic.List[object]; $script:keepUsed = @{}; $script:known = @{}; $script:done = 0; $script:failed = 0
    $tree = Get-Script Cleanup
    . ([scriptblock]::Create((Get-LabFunctions $tree $cleanNames)))
    # The constants the section uses, and the section without the part that carries out picked items
    foreach ($v in 'engineRx','engineSvcRx','neverRx','shellRx','badDirRx','scriptRx','catalog','neverStop','coreWords','badWords') {
        $s = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^\`$$v\s*= " })
        if ($s.Count) { . ([scriptblock]::Create($s[0].Extent.Text)) } elseif ($v -ne 'neverRx') { throw "constant $v not found in Cleanup.ps1" }
    }
    $section = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^if \(Want '$area'\)" })
    if (-not $section.Count) { throw "section $area not found" }     # the first one: the WMI and FileZilla areas are in mock-found.ps1
    $text = $section[0].Extent.Text; if (-not $pick) { $text = $text -replace '(?s)\n    foreach \(\$it in @\(Pick (\$list ''[^'']+'')\)\) \{.*?\n    \}', "`n    `$null = @(Pick `$1)" }
    . $cleanStandIns
    $script:labStandIns = $cleanNames
    if ($pick) { . ([scriptblock]::Create((Get-LabFunctions $tree ($actNames + @($cleanNames | Where-Object { $_ -ne 'Do-It' }))))); . $actStandIns; $script:labStandIns = @($cleanNames | Where-Object { $_ -ne 'Do-It' }) + $actNames }
    $Apply = $true; $Only = @(); $isDC = $false; $backup = $script:labDir; $wsh = $null
    $text = $text -replace 'New-Object -ComObject WScript\.Shell', '$null'
    Test-Closed $text
    . $cleanStandIns
    if ($pick) { . $actStandIns; . ([scriptblock]::Create(@($tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Do-It' })[0].Extent.Text)) }
    . ([scriptblock]::Create($text))
}
Run-Lab 'Cleanup: -Keep also protects write access to a share' {
    foreach ($keep in @(), @('Upload')) {
        New-World
        $script:world.shares = @([pscustomobject]@{ Name='Upload'; Path='X:\up'; SecurityDescriptor='D:(A;;0x1301bf;;;WD)(A;;FA;;;BA)' }, [pscustomobject]@{ Name='Other'; Path='X:\other'; SecurityDescriptor='D:(A;;0x1301bf;;;WD)(A;;FA;;;BA)' })
        $everyone = (New-Object Security.Principal.SecurityIdentifier 'S-1-1-0').Translate([Security.Principal.NTAccount]).Value
        $script:world.access = @{}; foreach ($n in 'Upload','Other') { $script:world.access[$n] = @([pscustomobject]@{ AccountName=$everyone; AccessControlType='Allow'; AccessRight='Change' }) }
        Invoke-Cleanup $keep 'shares'
        $w = @($script:offered | Where-Object { $_.Verb -like 'Make read-only*' })
        Assert-Lab (@($w | Where-Object { $_.Text -like 'Other:*' -and $_.Bad }).Count -eq 1) 'write access for everyone is not marked [!]'
        Assert-Lab ([bool]@($w | Where-Object { $_.Text -like 'Upload:*' }).Count -eq (-not $keep.Count)) "Upload with -Keep '$keep' is wrong"
        Assert-Lab ([bool]@($script:offered | Where-Object { $_.Verb -like 'Stop sharing*' -and $_.Text -like 'Upload*' }).Count -eq (-not $keep.Count)) 'the share itself is wrong'
    }
}
Run-Lab 'Cleanup: a part of a -Keep word does not hide something suspicious' {
    New-World; $pub = 'C:\Users\Public\iisweb.exe'
    $script:world.services = @([pscustomobject]@{ Name='WebHelperSvc'; DisplayName='Web Helper'; State='Running'; StartMode='Auto'; PathName=$pub })
    $script:world.tasks = @([pscustomobject]@{ TaskName='web updater'; TaskPath='\'; State='Ready'; Actions=@(@{ Execute='powershell.exe'; Arguments='-w hidden -p 4444' }); Principal=@{ LogonType='S4U' } })
    $script:world.reg['HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'] = @{ 'web start' = "$pub /quiet" }
    foreach ($a in 'services','tasks','startup') {
        Invoke-Cleanup @('web','iis') $a
        Assert-Lab (@($script:offered | Where-Object { $_.Bad }).Count -eq 1) "$a : hidden by -Keep web"
    }
    Invoke-Cleanup @('WebHelperSvc') 'services'; Assert-Lab (-not $script:offered.Count) 'the exact name does not keep a service'
    Invoke-Cleanup @() 'tasks'; Assert-Lab ($script:offered[0].Text -match '-w hidden -p 4444') 'the command of the task is not shown'
}
Run-Lab 'Cleanup and Audit: a foreign ServiceDll and a foreign program in a Microsoft task folder' {
    New-World
    $script:world.services = @([pscustomobject]@{ Name='GoodSvc'; DisplayName='g'; State='Running'; StartMode='Auto'; PathName='C:\Windows\System32\svchost.exe -k netsvcs' }, [pscustomobject]@{ Name='EvilSvc'; DisplayName='e'; State='Running'; StartMode='Auto'; PathName='C:\Windows\System32\svchost.exe -k netsvcs' })
    $script:world.reg['HKLM:\SYSTEM\CurrentControlSet\Services\GoodSvc\Parameters'] = @{ ServiceDll='%SystemRoot%\System32\good.dll' }; $script:world.reg['HKLM:\SYSTEM\CurrentControlSet\Services\EvilSvc\Parameters'] = @{ ServiceDll='C:\ProgramData\e.dll' }
    Invoke-Cleanup @() 'services'
    Assert-Lab ($script:offered.Count -eq 1 -and $script:offered[0].Text -like 'EvilSvc*' -and $script:offered[0].Bad) "the foreign ServiceDll is not offered: $($script:offered | Out-String) $($script:out -join '; ')"
    $script:world.tasks = @([pscustomobject]@{ TaskName='Good'; TaskPath='\Microsoft\Windows\A\'; State='Ready'; Actions=@(@{ Execute='C:\Windows\System32\good.exe' }); Principal=@{ LogonType='S4U' } }, [pscustomobject]@{ TaskName='Bad'; TaskPath='\Microsoft\Windows\A\'; State='Ready'; Actions=@(@{ Execute='C:\Program Files\Own\sync.exe' }); Principal=@{ LogonType='S4U' } })
    Invoke-Cleanup @() 'tasks'
    Assert-Lab ($script:offered.Count -eq 1 -and $script:offered[0].Text -like '\Microsoft\Windows\A\Bad*' -and $script:offered[0].Bad) 'the program in the Microsoft folder is not offered'
}

Run-Lab 'Cleanup firewall: a rule for every port is replaced by exact rules only where something needs one' {
    $tree = Get-Script Cleanup
    . ([scriptblock]::Create((Get-LabFunctions $tree)))
    function Say { }
    function Get-NetFirewallRule { param($PolicyStore, $Name, $ErrorAction) $script:events.Add("look $Name"); if ($Name -like '*-22-TCP') { [pscustomobject]@{ Enabled='True' } } }
    function New-NetFirewallRule { param($Name, $DisplayName, $Direction, $Action, $Protocol, $LocalPort, $Profile, $ErrorAction) $script:events.Add("new $Name $Direction $Action $Protocol $LocalPort $Profile") }
    function Do-It { param($what, $do, $check, $undo) $script:events.Add("undo $undo"); & $do }
    New-World
    foreach ($p in '3389','22','53') { Add-PortRule $p ([pscustomobject]@{ DisplayName='All ports'; Profile='Any' }) }
    $new = @($script:events -match '^new ')
    Assert-Lab (($new -join '|') -eq 'new CP-Cleanup-port-3389-TCP Inbound Allow TCP 3389 Any|new CP-Cleanup-port-53-TCP Inbound Allow TCP 53 Any|new CP-Cleanup-port-53-UDP Inbound Allow UDP 53 Any') "made: $($new -join '|')"
    Assert-Lab (@($script:events -match '^undo Remove-NetFirewallRule').Count -eq 3) 'no undo command'
}

# ------------------------------------------------------------------ one odd thing costs only its own step
Run-Lab 'Users: an odd line is named by number and holds back only what it could change' {
    foreach ($dc in $false, $true) {
        # Lines that name people or nothing at all: every normal step still runs
        foreach ($c in @("Accounts of this server`n$usersList",'line 1 '), @("$usersList`nOther people:`nboss",'line 7:'), @("$usersList (not an admin)",''), @("$usersList (see the note",'line 6:')) {
            New-UsersWorld $dc
            Invoke-Users $c[0] $true { param($p) if ($p -match "Unlisted|Remove '") { 'y' } else { 'n' } }
            $txt = $script:out -join "`n"
            Assert-Lab ($script:events -contains 'disable extra' -and $script:events -match '^demote li') "'$($c[0])' held back too much: $($script:events -join '; ')"
            Assert-Lab (-not $c[1] -or $txt -match $c[1]) "'$($c[1])' is not named: $txt"
            if ($c[0] -match 'Other people') { Assert-Lab (-not ($script:events -match 'boss')) 'a person under an unknown heading was changed' }
        }
        # A role under [admins] may allow administrators that nobody names: nobody loses rights, the named people are still handled
        New-UsersWorld $dc; $script:world.users[3].Enabled = $false
        Invoke-Users "[admins]`nconsole`nfay`nAll help desk staff`n[users]`nli`nanna" $true { 'y' }
        Assert-Lab (-not ($script:events -match '^(disable|delete|demote)')) "changed although the list is not complete: $($script:events -join '; ')"
        Assert-Lab ($script:events -match '^add fay' -and $script:events -contains 'enable fay' -and -not $script:reviewOnly) "the named people were not handled: $($script:events -join '; ')"
        Assert-Lab (($script:out -join "`n") -match 'line 4: a role or instruction') 'the line is not named'
    }
}
Run-Lab 'Users: a source that cannot be read holds back deleting and new passwords, the rest goes on' {
    foreach ($dc in $false, $true) { foreach ($what in 'tasks','services') {
        New-UsersWorld $dc; $script:world[$what] = 'fail'; $script:world.users[3].Enabled = $false
        Invoke-Users $usersList $true { param($p) if ($p -match 'delete = remove') { 'delete' } else { 'y' } } $true
        $ev = $script:events -join '; '
        Assert-Lab ($ev -notmatch 'delete |set |saved password') "deleted or changed a password without knowing who uses it: $ev"
        Assert-Lab ($ev -match 'disable extra' -and $ev -match 'demote li' -and $ev -match 'enable fay') "the rest did not run ($what): $ev"
        Assert-Lab (($script:out -join "`n") -match 'HELD BACK: deleting accounts and changing passwords.*mock: (Task Scheduler|services)') 'it does not say what could not be read'
        $q = @($script:prompts -match "Remove 'li' from"); Assert-Lab ($q.Count -eq 1 -and [bool]($q[0] -match 'one may need this account') -eq ($what -eq 'tasks')) "the question about the administrators: $($q -join ' / ')"
    } }
}
Run-Lab 'Users: Guest and DefaultAccount in an administrators group are offered, the built-in Administrator is not' {
    foreach ($dc in $false, $true) {
        New-UsersWorld $dc; $g = if ($dc) { 'Domain Admins' } else { 'S-1-5-32-544' }
        foreach ($b in @('Guest',501), @('DefaultAccount',503), @('Administrator',500)) { $u = New-User $b[0] $b[1]; $u.Enabled = $b[0] -eq 'Administrator'; $u | Add-Member objectClass user; $u | Add-Member PrimaryGroupID 513; $u | Add-Member DistinguishedName "CN=$($b[0])"; $u | Add-Member MemberOf @('CN=x'); $script:world.users += $u; $script:world.groups[$g] += $b[0] }
        Invoke-Users $usersList $true { param($p) if ($p -match 'Remove ') { 'y' } else { 'n' } }
        Assert-Lab (@($script:events -match '^demote (Guest|DefaultAccount)').Count -eq 2) "still administrators: $($script:events -join '; ')"
        Assert-Lab (-not ($script:events -match 'demote Administrator|add Guest|add Default')) "wrong change: $($script:events -join '; ')"
    }
}
Run-Lab 'Users: a task protects its owner only when a password is saved in it' {
    foreach ($dc in $false, $true) {
        New-UsersWorld $dc; $script:world.tasks += @{ TaskName='Mine'; TaskPath='\'; Principal=@{ LogonType='Interactive'; UserId='extra' } }, @{ TaskName='S4'; TaskPath='\'; Principal=@{ LogonType='S4U'; UserId='boss' } }
        Invoke-Users $usersList $true { param($p) if ($p -match "Unlisted|Remove '") { 'y' } else { 'n' } }
        Assert-Lab ($script:events -contains 'disable extra' -and $script:events -contains 'disable boss' -and $script:events -match '^demote boss') "not offered: $($script:events -join '; ')"
        Assert-Lab (-not ($script:events -match 'job')) 'the task with a saved password no longer protects its account'
        Assert-Lab (($script:out -join "`n") -match 'a scheduled task runs as extra: \\Mine') 'the task is not named'
    }
}
Run-Lab 'Users: README users that a service or task uses are created, enabled and made administrator like the others' {
    foreach ($dc in $false, $true) {
        New-UsersWorld $dc; $w = $script:world; $w.creating = $true
        $w.services += @{ Name='Shop'; StartName='.\shop' }                      # README user, does not exist
        ($w.users | Where-Object { $_.Name -eq 'job' }).Enabled = $false         # README admin, disabled, not in the group
        $g = if ($dc) { 'Domain Admins' } else { 'S-1-5-32-544' }; $w.groups[$g] = @($w.groups[$g] | Where-Object { $_ -ne 'job' })
        Invoke-Users "[admins]`nconsole`nanna`njob`n[users]`nli`nfay`nshop" $true { param($p) if ($p -match "'(job|shop)'") { 'y' } else { 'n' } }
        foreach ($want in 'create shop','enable job','add job*') { Assert-Lab (@($script:events | Where-Object { $_ -like $want }).Count) "not offered: $want  (done: $($script:events -join '; '))" }
        Assert-Lab (($script:out -join "`n") -match 'note: job is used by scheduled task Night') 'the use is not named'
    }
}
Run-Lab 'Users: the password of the main user can be changed, that of a service account not' {
    foreach ($dc in $false, $true) {
        New-UsersWorld $dc; $script:world.mainUser = 'li'
        Invoke-Users ($usersList + "`njob") $true { param($p) if ($p -match 'random password|Rotate') { 'y' } else { 'n' } } $true
        Assert-Lab ($script:events -contains 'set li new-li' -and -not ($script:events -match 'job')) "done: $($script:events -join '; ')"
    }
}

Run-Lab 'Harden: a missing secedit.exe is restored first, and without it only the policy step is held back' {
    foreach ($works in $true, $false) {
        New-World; $script:world.users = @((New-User console 1000)); $script:world.missing = @('secedit.exe'); $script:world.sfcWorks = $works
        $script:world.reg[$mps] = & $stockMps; $script:world.reg["$mps\Parameters"] = @{ ServiceDll = '%SystemRoot%\system32\mpssvc.dll' }
        Invoke-Harden @{} @($startPart, $policyPart, $fwPart)
        Assert-Lab (-not $script:exit) "Harden stopped with exit code $($script:exit)"
        Assert-Lab ($script:events -contains 'sfc secedit.exe') 'nobody tried to bring the tool back'
        Assert-Lab ([bool](& $age) -eq $works) "policy applied: $([bool](& $age)), tool restored: $works"
        Assert-Lab ($script:events -match '^firewall on') 'the other steps did not run'
        if (-not $works) { Assert-Lab ($script:held -match 'account policy' -and $script:failures) 'not reported' }
    }
}
Run-Lab 'Harden: without a copy of the audit policy only that policy stays as it is' {
    New-World; $script:world.users = @((New-User console 1000)); $script:world.missing = @('audit backup')
    Invoke-Harden @{} @($startPart, $policyPart, @('^Step ''Audit policy''', 'auditing on every subcategory'))
    Assert-Lab (-not $script:exit -and (& $age) -and $script:held -match 'audit policy' -and -not ($script:events -match '^auditpol /set')) "exit $($script:exit), held $($script:held -join '; ')"
}
# you, the main user, a service and a web site account, all with an old password. The last one had an expiry date before.
function New-OldWorld([bool]$dc) {
    New-World; $w = $script:world; $w.isDC = $dc; $w.policy = $w.policy -replace 'Age = 42','Age = -1'
    $w.users = @((New-User console 1000 400), (New-User kiosk 1001 300), (New-User mail 1002 500), (New-User web 1003 90), (New-User olga 1004 400))
    foreach ($u in $w.users[0..2]) { $u.PasswordNeverExpires = $true }; foreach ($u in $w.users) { $u | Add-Member NoteProperty userAccountControl 512; $u | Add-Member NoteProperty PrimaryGroupID 513 }
    $w.services += @{ Name='SMTP'; StartName='.\mail' }; $w.iis = @{ web = 'the web site Shop' }; $w.watch = 'console','kiosk','mail','web'
    $w.reg['HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'] = @{ DefaultUserName = 'kiosk' }
}
# The start, the account flags and the policy. On a domain controller also its account loop, and then the new age comes.
function Invoke-AgeRun([bool]$dc, [hashtable]$given) {
    if (-not $dc) { Invoke-Harden $given @($startPart, $policyPart); return }
    . Invoke-Harden ($given + @{ AllowDomainChanges = $true }) @(,$startPart)
    $tree = Get-Script Harden; . ([scriptblock]::Create((Get-LabFunctions $tree $hardenNames))); . $hardenStandIns
    $isDC = $true; $domainOk = $true; $DryRun = [bool]$given.DryRun; $ReviewedPasswordAge = [bool]$given.ReviewedPasswordAge; $SkipUserFlags = $false; $engineUserRx = '^reserved$'; $usedAccounts = $script:used; $targets = @{ MaximumPasswordAge = 60 }; $privDn = @(); $expiredBefore = @(); $log = New-Object System.Collections.Generic.List[string]
    $step = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^if \(\$ReviewedPasswordAge -and' }); if ($step.Count) { . ([scriptblock]::Create($step[0].Extent.Text)) }
    if ($ReviewedPasswordAge) { Set-Mock $null { $script:world.maxAge = 60 } }
    $loop = @($tree.FindAll({ param($n) $n -is [Management.Automation.Language.ForEachStatementAst] -and $n.Condition.Extent.Text -match 'DoesNotRequirePreAuth' }, $true))
    . ([scriptblock]::Create($loop[0].Extent.Text))
}
Run-Lab 'Harden: after -ReviewedPasswordAge the days of old passwords in use really start again, and nobody is locked out on the way' {
    foreach ($dc in $false, $true) {
        New-OldWorld $dc; $w = $script:world
        Invoke-AgeRun $dc @{ ReviewedPasswordAge = $true }
        Assert-Lab (-not $w.lockedOut.Count) "DC ${dc}: could not sign in: $($w.lockedOut -join '; ')"
        foreach ($i in 0,1,3) { $u = $w.users[$i]; Assert-Lab (-not $u.PasswordNeverExpires -and $u.PasswordLastSet -gt (Get-Date).AddMinutes(-9)) "DC ${dc}: $($u.Name) never expires: $($u.PasswordNeverExpires), date $($u.PasswordLastSet)"; Assert-Lab (@($script:out -match "$($u.Name) \(.*its 60 days start today").Count -eq 1) "DC ${dc}: $($u.Name) is not named once" }
        Assert-Lab ($w.users[2].PasswordNeverExpires -and $w.users[2].PasswordLastSet -lt (Get-Date).AddDays(-400)) 'the service account was changed'
        Assert-Lab ($w.users[4].PasswordLastSet -lt (Get-Date).AddDays(-300) -and -not $script:failures) "an ordinary user got new days, or something failed: $($script:out -join ' / ')"
        # nothing happens without the switch, or in a dry run
        foreach ($g in @{}, @{ ReviewedPasswordAge = $true; DryRun = $true }) {
            New-OldWorld $dc; $given = $g; if ($dc -and $g.DryRun) { continue }
            Invoke-AgeRun $dc $given
            Assert-Lab (-not ($script:events -match 'logonpasswordchg|pwdLastSet|(console|kiosk|mail|web|100[0-3]) never=')) "changed although not allowed: $($script:events -join '; ')"
            Assert-Lab (-not ($script:out -match 'days start today')) 'a text says the days started'
        }
    }
}
Run-Lab 'Harden: when Windows gives an old password no new date, the account can still sign in and the text says so' {
    foreach ($dc in $false, $true) {
        New-OldWorld $dc; $w = $script:world; $w.netWorks = $false
        Invoke-AgeRun $dc @{ ReviewedPasswordAge = $true }
        Assert-Lab (-not $w.lockedOut.Count) "DC ${dc}: could not sign in: $($w.lockedOut -join '; ')"
        foreach ($i in 0,1,3) { Assert-Lab ($w.users[$i].PasswordNeverExpires) "$($w.users[$i].Name) lost 'never expires' with an old password" }
        Assert-Lab (-not ($script:out -match 'days start today') -and @($script:out -match "FAILED: (console|kiosk|web) .*never expires' is on now").Count -eq 3) "DC ${dc}: $($script:out -join ' / ')"
    }
}
Run-Lab 'Harden: a run that stops anywhere locks nobody out, and the next run finishes the work' {
    foreach ($dc in $false, $true) {
        New-OldWorld $dc; $script:world.users = $script:world.users[1..3]; Invoke-AgeRun $dc @{ ReviewedPasswordAge = $true }; $all = $script:world.steps
        Assert-Lab ($all -ge 13) "only $all steps"
        foreach ($k in 0..$all) {
            New-OldWorld $dc; $w = $script:world; $w.users = $w.users[1..3]; $w.stopAfter = $k
            Invoke-AgeRun $dc @{ ReviewedPasswordAge = $true }
            Assert-Lab (-not $w.lockedOut.Count) "DC ${dc}, stopped after step ${k}: $($w.lockedOut -join '; ')"
            $w.stopAfter = -1; $script:out.Clear(); Invoke-AgeRun $dc @{ ReviewedPasswordAge = $true }
            Assert-Lab (-not $w.lockedOut.Count) "DC ${dc}, second run after step ${k}: $($w.lockedOut -join '; ')"
            foreach ($i in 0,2) { Assert-Lab (-not $w.users[$i].PasswordNeverExpires -and $w.users[$i].PasswordLastSet -gt (Get-Date).AddDays(-1)) "DC ${dc}, stopped after step ${k}: $($w.users[$i].Name) is not finished" }
            Assert-Lab ($w.users[1].PasswordNeverExpires -and $w.users[1].PasswordLastSet -lt (Get-Date).AddDays(-400)) 'the service account was changed'
        }
    }
}
$notes = 'HKLM:\SOFTWARE\CP-Harden\PasswordDays'
$showPart = @('^Show-Unfinished', '^Show-Unfinished')
Run-Lab 'Harden: an unfinished account is named by a later run without the switch, and a note without work is removed' {
    foreach ($dc in $false, $true) { foreach ($case in 'still on','already off','gone','unreadable') {
        New-OldWorld $dc; $w = $script:world; $w.reg[$notes] = @{ web = 1 }; $w.users[3].PasswordNeverExpires = $case -ne 'already off'
        if ($case -eq 'gone') { $w.users = $w.users[0..2] }
        if ($case -eq 'unreadable') { if ($dc) { continue }; $w.noAccounts = $true }
        Invoke-Harden @{ DryRun = $true } @(,$showPart); Assert-Lab ($w.reg[$notes].web -eq 1 -and -not ($script:events -match '^remove')) 'a dry run removed the note'
        $script:out.Clear(); Invoke-Harden @{} @(,$showPart); $txt = $script:out -join "`n"; $label = "DC ${dc}, $case"
        if ($case -eq 'still on') { Assert-Lab ($txt -match "\[\?\] web: .*did not finish.*never expires' is still on.*-ReviewedPasswordAge" -and $w.reg[$notes].web -eq 1) "${label}: $txt" }
        elseif ($case -eq 'unreadable') { Assert-Lab ($txt -match 'web: .*could not be read' -and $w.reg[$notes].web -eq 1) "${label}: $txt" }
        else { Assert-Lab (-not $txt -and -not $w.reg[$notes].Count) "${label}: the note stays, or a text without reason: $txt" }
    } }
    # an account this run worked on, or would work on, is not named a second time
    foreach ($dry in $true, $false) {
        New-OldWorld $false; $script:world.reg[$notes] = @{ web = 1 }; $script:world.users[3].PasswordNeverExpires = $true; $script:world.netWorks = $false
        Invoke-Harden @{ ReviewedPasswordAge = $true; DryRun = $dry } @($startPart, $policyPart, $showPart)
        Assert-Lab (@($script:out -match '(would start|FAILED).* web \(').Count -eq 1 -and -not ($script:out -match 'did not finish')) "dry ${dry}: $($script:out -join ' / ')"
    }
}
Run-Lab 'Harden: a dry run promises new days only where the real run gives them' {
    New-OldWorld $false; $script:world.expired = @('web'); Invoke-Harden @{ ReviewedPasswordAge = $true; DryRun = $true } @($startPart, $policyPart)
    $would = @($script:out | Where-Object { $_ -match 'would start the .* days of (\w+)' } | ForEach-Object { [regex]::Match($_, 'days of (\w+)').Groups[1].Value })
    Assert-Lab ($script:out -match 'web \(.*already expired') 'the dry run does not name the expired password'
    New-OldWorld $false; $script:world.expired = @('web'); Invoke-Harden @{ ReviewedPasswordAge = $true } @($startPart, $policyPart)
    $did = @($script:out | Where-Object { $_ -match 'days start today' } | ForEach-Object { [regex]::Match($_, '^\s*(\w+)').Groups[1].Value })
    Assert-Lab (($would -join ',') -eq 'console,kiosk' -and ($did -join ',') -eq 'console,kiosk') "dry run: $($would -join ',')  real run: $($did -join ',')"
}
Run-Lab 'Harden: when Windows refuses never expires too, the text does not say it is on' {
    foreach ($dc in $false, $true) {
        New-OldWorld $dc; $script:world.neverFails = $true; Invoke-AgeRun $dc @{ ReviewedPasswordAge = $true }
        $line = @($script:out -match 'FAILED: web '); Assert-Lab ($line.Count -eq 1 -and $line[0] -match "'Password never expires' is off" -and $line[0] -notmatch 'is on now') "DC ${dc}: $($line -join ' / ')"
        $line = @($script:out -match 'FAILED: kiosk '); Assert-Lab ($line.Count -eq 1 -and $line[0] -match "never expires' is on now") "DC ${dc}, was on before: $($line -join ' / ')"
    }
}
Run-Lab 'Harden: a Defender that needs a restart is held back, and failed only when the restart did not help' {
    $defPart = @('^Step ''Microsoft Defender''', '^if \(-not \$defReady\)'); $k = 'HKLM:\SOFTWARE\CP-Harden'
    $run = { param($dry) $script:out.Clear(); . Invoke-Harden @{ DryRun = $dry } @(,$defPart); "$(@($script:held).Count) $($script:failures)" }
    New-World; $w = $script:world; $w.svc.WinDefend = 'Stopped'; $w.reg['HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction'] = @{}
    Assert-Lab ((& $run $true) -eq '0 0' -and -not $w.reg.ContainsKey($k)) 'the dry run changed or reported something'
    Assert-Lab ((& $run) -eq '1 0' -and $script:held[0] -match 'Defender' -and ($script:out -match 'HELD BACK.*REBOOT')) "first run: $($script:out -join ' / ')"
    Assert-Lab ((& $run) -eq '1 0') 'a second run before the restart'
    $w.boot = (Get-Date).AddMinutes(5)
    Assert-Lab ((& $run) -eq '0 1' -and ($script:out -match 'FAILED: Defender is still not fully running')) "after a restart: $($script:out -join ' / ')"
    $w.defender = $true
    Assert-Lab ((& $run) -eq '0 0' -and -not $w.reg[$k].ContainsKey('DefenderWaits')) 'Defender runs, but the note stays'
}
Run-Lab 'Harden: an odd AD account costs only itself' {
    New-OldWorld $true; $script:world.users[4].PasswordNeverExpires = $true; $script:world.users[0].userAccountControl = 'no number'
    Invoke-AgeRun $true @{ ReviewedPasswordAge = $true }
    Assert-Lab ($script:events -contains 'set-aduser olga never=False' -and $script:failures -eq 1) "failed $($script:failures): $($script:events -join '; ')"
}
Run-Lab 'Users and Harden: the automatic sign-in does not hide that a service, task or web site has the password' {
    foreach ($dc in $false, $true) { foreach ($by in 'service','task','site') {
        New-UsersWorld $dc; $w = $script:world; $w.mainUser = 'li'
        if ($by -eq 'service') { $w.services += @{ Name='ShopSvc'; StartName='.\li' } } elseif ($by -eq 'task') { $w.tasks += @{ TaskName='Backup'; TaskPath='\'; Principal=@{ LogonType='Password'; UserId='li' } } } else { $w.iis = @{ li = 'the web site Shop' } }
        Invoke-Users $usersList $true { param($p) if ($p -match 'random password|Rotate') { 'y' } else { 'n' } } $true
        Assert-Lab (-not ($script:events -match '^set li')) "DC ${dc}, ${by}: got a new password: $($script:events -join '; ')"
        Assert-Lab (($script:out -join ' ') -match 'li NOT changed: it is used by .*(ShopSvc|Backup|Shop)') 'the use is not named'
    } }
    New-OldWorld $false; $w = $script:world; $w.services += @{ Name='ShopSvc'; StartName='.\kiosk' }
    Invoke-AgeRun $false @{ ReviewedPasswordAge = $true }
    Assert-Lab ($w.users[1].PasswordNeverExpires -and $script:used.kiosk -match 'ShopSvc') "kiosk is treated as a person: $($script:used.kiosk)"
}
$svcPart = @('^if \(-not \$KeepServices\)', '^if \(-not \$KeepServices\)')
Run-Lab 'Harden: Remote Registry goes off on a domain controller, and DFS Namespace keeps running' {
    $dk = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dfs'
    foreach ($case in 'normal','sc fails','needs it') {
        New-World; $w = $script:world; $w.isDC = $true; $w.svc.RemoteRegistry = 'Running'; $w.svc.Dfs = 'Running'; $w.svc.SSDPSRV = 'Running'; $w.deps.RemoteRegistry = @('Dfs'); $w.reg[$dk] = @{ DependOnService = @('LanmanServer','RemoteRegistry') }
        $w.scFails = $case -eq 'sc fails'; $w.dfsNeedsIt = $case -eq 'needs it'
        Invoke-Harden @{} @(,$svcPart)
        $ev = $script:events -join '; '
        Assert-Lab ($w.svc.Dfs -eq 'Running') "${case}: Group Policy files are gone, DFS Namespace is stopped: $ev"
        Assert-Lab (($w.start.RemoteRegistry -eq 'Disabled' -and $w.svc.RemoteRegistry -eq 'Stopped') -eq ($case -eq 'normal')) "${case}: Remote Registry is $($w.svc.RemoteRegistry)/$($w.start.RemoteRegistry): $ev"
        Assert-Lab (($w.reg[$dk].DependOnService -contains 'RemoteRegistry') -eq ($case -ne 'normal')) "${case}: Dfs waits for $($w.reg[$dk].DependOnService -join ',')"
        Assert-Lab ($w.start.SSDPSRV -eq 'Disabled') "${case}: the next service was not handled"
        Assert-Lab (-not @($script:held).Count) "held back: $($script:held -join '; ')"
    }
    Assert-Lab ((Get-Script Audit).Extent.Text -match "mustRun \+= [^\r\n]*'Dfs'") 'Audit does not watch DFS Namespace'
}
Run-Lab 'Harden: a dependency list with only Remote Registry in it is emptied, and Remote Registry stays when DFS Namespace is off' {
    $dk = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dfs'
    New-World; $w = $script:world; $w.svc.RemoteRegistry = 'Running'; $w.svc.Dfs = 'Running'; $w.deps.RemoteRegistry = @('Dfs'); $w.reg[$dk] = @{ DependOnService = @('RemoteRegistry') }
    Invoke-Harden @{} @(,$svcPart); Assert-Lab ($script:events -contains 'sc config Dfs depend= /' -and $w.start.RemoteRegistry -eq 'Disabled' -and $w.svc.Dfs -eq 'Running') "on a normal server: $($script:events -join '; ')"
    New-World; $w = $script:world; $w.svc.RemoteRegistry = 'Running'; $w.svc.Dfs = 'Running'; $w.deps.RemoteRegistry = @('Dfs'); $w.reg[$dk] = @{ DependOnService = @('RemoteRegistry') }
    Invoke-Harden @{ DryRun = $true } @(,$svcPart); Assert-Lab (-not @($script:events -match '^(sc|stop|start|set-service) ').Count -and ($script:out -join ' ') -match 'would DFS Namespace.*would Remote Registry') "dry run: $($script:events -join '; ') $($script:out -join ' / ')"
}
Run-Lab 'Harden: DFS Namespace that never starts gets Remote Registry only when it waited for it, and Remote Registry goes back' {
    $dk = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dfs'
    foreach ($waited in $true, $false) {
        New-World; $w = $script:world; $w.svc.RemoteRegistry = 'Running'; $w.svc.Dfs = $(if ($waited) { 'Running' } else { 'Stopped' }); $w.deps.RemoteRegistry = @(if ($waited) { 'Dfs' }); $w.dfsBroken = $true
        $w.reg[$dk] = @{ DependOnService = @(if ($waited) { 'LanmanServer', 'RemoteRegistry' } else { 'LanmanServer' }) }
        Invoke-Harden @{} @(,$svcPart); $ev = $script:events -join '; '; $txt = $script:out -join "`n"
        Assert-Lab ($w.start.RemoteRegistry -eq 'Disabled' -and $w.svc.RemoteRegistry -eq 'Stopped') "waited ${waited}: Remote Registry is $($w.svc.RemoteRegistry)/$($w.start.RemoteRegistry): $ev"
        Assert-Lab (($w.reg[$dk].DependOnService -join ',') -eq 'LanmanServer') "waited ${waited}: Dfs waits for $($w.reg[$dk].DependOnService -join ',')"
        Assert-Lab (($script:events -contains 'start RemoteRegistry') -eq $waited) "waited ${waited}: $ev"
        Assert-Lab ($txt -match 'FAILED: DFS Namespace.*Now: DFS Namespace Stopped, Remote Registry Stopped/Disabled') "waited ${waited}: the state is not named: $txt"
    }
}
Run-Lab 'Harden: planted Explorer, DSRM, Shadow and Firefox update values get the safe value, missing ones are not invented' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $ff = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
    $tree = Get-Script Harden
    $pick = @('PreXPSP2ShellProtocolBehavior|NoDataExecutionPrevention|NoHeapTerminationOnCorruption', "^foreach \(\`$sk in ", "^\`$fv = |^if \(\`$fv ")
    $text = @($tree.EndBlock.Statements | Where-Object { $x = $_.Extent.Text; @($pick | Where-Object { $x -match $_ }).Count } | ForEach-Object { $_.Extent.Text })
    $text += $tree.Find({ param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -match "^if \(\`$null -ne \(Get-Item[^\r\n]*DsrmAdminLogonBehavior" }, $true).Extent.Text
    Assert-Lab ($text.Count -eq 7) "found $($text.Count) statements"
    foreach ($planted in $true, $false) {
        New-World; . $hardenStandIns; function Step-Error { param($e) throw $e }; $L = $lsa; $script:labStandIns = $hardenNames + 'Step-Error'
        if ($planted) { $script:world.reg = @{ $lsa = @{ DsrmAdminLogonBehavior = 2 }; $tsp = @{ Shadow = 4 }; "$ts\WinStations\RDP-Tcp" = @{ Shadow = 2 }; $ff = @{ DisableAppUpdate = 1 } } } else { $script:world.reg = @{ $lsa = @{}; $tsp = @{ Shadow = 1 }; "$ts\WinStations\RDP-Tcp" = @{}; $ff = @{} } }
        Test-Closed ($text -join "`n"); foreach ($s in $text) { . ([scriptblock]::Create($s)) }
        $ev = $script:events -join '; '
        foreach ($n in 'PreXPSP2ShellProtocolBehavior','NoDataExecutionPrevention','NoHeapTerminationOnCorruption') { Assert-Lab ($ev -match "\|$n=0") "$n is missing: $ev" }
        $rest = @('Lsa|DsrmAdminLogonBehavior=0', 'Terminal Services|Shadow=0', 'RDP-Tcp|Shadow=1', 'Firefox|DisableAppUpdate=0' | Where-Object { $ev -like "*\$_*" })
        Assert-Lab ($rest.Count -eq $(if ($planted) { 4 } else { 0 })) "planted ${planted}: $ev"
    }
}
Run-Lab 'an unexpected error costs only its step, is counted, and gives exit code 1' {
    foreach ($n in 'Harden','Cleanup','Update') {
        $tree = Get-Script $n; $trap = $tree.EndBlock.Traps[0].Extent.Text
        foreach ($bad in "throw 'odd'", "`$null.Oops()", "Get-Item -LiteralPath 'X:\no\such' -ErrorAction Stop", "[int]'x'") {
            New-World
            $r = & {
                . ([scriptblock]::Create((Get-LabFunctions $tree)))
                function Write-Host { $script:out.Add("$args") }
                $log = New-Object System.Collections.Generic.List[string]; $script:logFile = $null
                $script:failures = $script:failed = $script:unknown = 0; $script:started = $true; $reached = ''
                . ([scriptblock]::Create("$trap`nif (`$true) { $bad }`n`$reached += 'a'`n$bad`n`$reached += 'b'"))
                "$reached $($script:failures + $script:failed + $script:unknown)"
            }
            Assert-Lab ("$r" -eq 'ab 2') "$n, ${bad}: reached and counted '$r'"
        }
        $script:started = $false; $code = ''
        try { & { . ([scriptblock]::Create((Get-LabFunctions $tree))); function Write-Host { }; . ([scriptblock]::Create("$trap`nthrow 'odd'")) } } catch { $code = "$($_.Exception.Message)" }
        Assert-Lab ($code -eq "EXIT $(if ($n -eq 'Harden') { 3 } else { 1 })") "$n before the start: $code"
    }
    # inside a large block the next step of that block still runs
    New-World; $w = $script:world; $w.svc.Dfs = 'Running'; $w.svc.SSDPSRV = 'Running'
    Invoke-Harden @{ BreakItem = 'Services\Dfs' } @(,$svcPart)
    Assert-Lab ($w.start.SSDPSRV -eq 'Disabled' -and $script:failures -eq 1) "failures $($script:failures), $($script:events -join '; ')"
}
# Cleanup with picked items: Do-It and the loops are the real ones, only the last command is a stand-in
$actStandIns = {
    function Pick { param($items, $verb) foreach ($i in @($items | Where-Object { $_ })) { $script:offered.Add([pscustomobject]@{ Verb=$verb; Text=$i.Text; Bad=$i.Bad }); if ($i.Text -match $pick) { $i } } }
    function Add-Content { param($LiteralPath, $Value, $Encoding, $ErrorAction) foreach ($l in $Value) { $script:journal.Add("$l") } }
    function Set-Content { param($LiteralPath, $Encoding, [Parameter(ValueFromPipeline)]$Value) process { } }
    function Get-ItemProperty { }
    function Add-Leftover { }
    function Get-RegData { param($key, $name) if ($name -eq 'Start') { if ($script:world.start[(Split-Path $key -Leaf)] -eq 'Disabled') { 4 } else { 2 } } elseif ($script:world.reg["$key"]) { $script:world.reg["$key"][$name] } }
    function Export-ScheduledTask { param($TaskName, $TaskPath, $ErrorAction) '<Task/>' }
    function Stop-ScheduledTask { }
    function Unregister-ScheduledTask { param($TaskName, $TaskPath, $Confirm, $ErrorAction) $script:events.Add("task gone $TaskName"); $script:world.tasks = @($script:world.tasks | Where-Object { $_.TaskName -ne $TaskName }) }
    function Disable-ScheduledTask { }
    function Stop-Service { param($Name, [switch]$Force, $ErrorAction) if ($script:world.wontStop -contains $Name) { throw "mock: $Name cannot be stopped" }; ($script:world.services | Where-Object { $_.Name -eq $Name }).State = 'Stopped' }
    function Set-Service { param($Name, $StartupType, $ErrorAction) $script:events.Add("set-service $Name $StartupType"); $script:world.start[$Name] = $StartupType }
    function Start-Service { param($Name, $ErrorAction) $script:events.Add("start $Name") }
    function Set-ItemProperty { throw 'mock: unexpected registry write' }
    function sc.exe { throw 'mock: unexpected sc' }
    function Get-SmbShare { param($Name, $ErrorAction) if ($script:world.shares -eq 'fail') { throw 'mock: the Server service is stopped' }; $script:world.shares | Where-Object { -not $Name -or $_.Name -eq $Name } }
    function Remove-SmbShare { param($Name, [switch]$Force, $ErrorAction) $script:events.Add("share gone $Name"); $script:world.shares = @($script:world.shares | Where-Object { $_.Name -ne $Name }) }
    function Set-SmbShare { }
    function Get-NetFirewallRule { param($PolicyStore, $Direction, $Enabled, $Action, $Name, $ErrorAction) $script:world.fw | Where-Object { -not $Name -or $_.Name -eq $Name } }
    function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{ Program=$_.Program } } }
    function Get-NetFirewallPortFilter { process { [pscustomobject]@{ Protocol=$_.Protocol; LocalPort=$_.LocalPort } } }
    function Get-NetFirewallServiceFilter { process { [pscustomobject]@{ Service=$_.Service } } }
    function Get-NetFirewallAddressFilter { process { [pscustomobject]@{ RemoteAddress='Any' } } }
    function Disable-NetFirewallRule { param($PolicyStore, $Name, $ErrorAction) $script:events.Add("rule off $Name"); ($script:world.fw | Where-Object { $_.Name -eq $Name }).Enabled = 'False' }
    function Enable-NetFirewallRule { }
    function New-NetFirewallRule { throw 'mock: unexpected rule' }
    function Test-Path { param($LiteralPath, $PathType) $true }
    function Get-Process { }
    function Import-Module { }
    function Get-ChildItem { param($Path, $LiteralPath) if ("$Path" -like 'IIS:*') { if ($script:world.sites -eq 'fail') { throw 'mock: there is no drive IIS' }; $script:world.sites } }
    function Get-WebConfiguration { } function Get-WebConfigurationProperty { } function Set-WebConfigurationProperty { } function Copy-Item { } function Get-BroadWrite { param($p) if ($script:world.broad -contains $p) { [pscustomobject]@{ IdentityReference=(New-Object Security.Principal.SecurityIdentifier 'S-1-1-0') } } }
    function Get-SitesUp { }
    function New-OwnCert { throw 'mock: unexpected certificate' }
    function New-WebBinding { } function Get-WebBinding { } function Remove-WebBinding { } function Remove-Item { } function Test-Tls { $true } function Start-Sleep { }
}
$script:actNames = @([regex]::Matches("$actStandIns", '(?:(?m)^    |\} )function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
# Reads an undo value back the way PowerShell itself reads it when the line is pasted
function Read-Quoted([string]$q) { return [scriptblock]::Create($q).Ast.EndBlock.Statements[0].PipelineElements[0].Expression.Value }
Run-Lab 'Cleanup: a name with a curly quote is undoable, and a name that cannot be quoted costs only that item' {
    $odd = @("Don$([char]0x2019)t Stop", "a$([char]0x2018)b$([char]0x201a)c$([char]0x201b)d'e", "$([char]0x2019)$([char]0x2019)x''")
    . ([scriptblock]::Create((Get-LabFunctions (Get-Script Cleanup))))
    foreach ($o in $odd) { Assert-Lab ((Read-Quoted (Q $o)) -ceq $o) "the undo line would use another name than $o" }
    # files
    New-World; $script:journal = New-Object System.Collections.Generic.List[string]; $script:done = 0; $script:failed = 0; $script:fileNo = 0; $undoFile = 'mock'; $backup = 'C:\cp-mock\bk'; $Keep = @(); $script:gone = @()
    function Say { param($t, $c) $script:out.Add("$t") }
    function Add-Content { param($LiteralPath, $Value, $Encoding, $ErrorAction) foreach ($l in $Value) { $script:journal.Add("$l") } }
    function Move-ToBackup { param($path) $script:gone += $path; $script:fileNo++ }
    function Test-Path { param($LiteralPath) "$LiteralPath" -like 'C:\cp-mock\bk\*' -or $script:gone -notcontains $LiteralPath }
    function Get-KeptFile { }
    $files = @('X:\one.mp3', "X:\$($odd[0]).mp3", "X:\line`nbreak.mp3", 'X:\two.mp3')
    Remove-PickedFiles @($files | ForEach-Object { New-Entry $_ $true $_ })
    Assert-Lab (($script:gone -join '|') -eq (@($files[0], $files[1], $files[3]) -join '|') -and $script:done -eq 3 -and $script:failed -eq 1) "moved: $($script:gone -join '|'), failed $($script:failed)"
    # tasks, services and shares
    foreach ($a in 'tasks','services','shares') {
        New-World; $names = @("line`nbreak", $odd[0], 'plain')
        $script:world.tasks = @($names | ForEach-Object { [pscustomobject]@{ TaskName=$_; TaskPath='\'; State='Ready'; Actions=@(@{ Execute='powershell.exe'; Arguments='-w hidden' }); Principal=@{ LogonType='S4U' } } })
        $script:world.services = @($names | ForEach-Object { [pscustomobject]@{ Name=$_; DisplayName='x'; State='Running'; StartMode='Auto'; PathName='C:\Users\Public\x.exe' } })
        $script:world.shares = @($names | ForEach-Object { [pscustomobject]@{ Name=$_; Path='X:\up'; SecurityDescriptor='D:(A;;FA;;;BA)' } }); $script:world.access = @{}
        Invoke-Cleanup @() $a '.'
        $did = @($script:events | Where-Object { $_ -match '^(task gone|share gone|set-service)' })
        Assert-Lab ($script:done -eq 2 -and $script:failed -eq 1 -and $did.Count -eq 2 -and ($did -join ';') -match 'plain') "${a}: done $($script:done), failed $($script:failed): $($did -join '; ') $($script:out -join ' / ')"
    }
}
Run-Lab 'Cleanup: a service that does not stop is still disabled' {
    New-World; $script:world.wontStop = @('Stuck')
    $script:world.services = @('Stuck','Easy' | ForEach-Object { [pscustomobject]@{ Name=$_; DisplayName='x'; State='Running'; StartMode='Auto'; PathName='C:\Users\Public\x.exe' } })
    Invoke-Cleanup @() 'services' '.'
    Assert-Lab ($script:world.start.Stuck -eq 'Disabled' -and $script:world.start.Easy -eq 'Disabled') "not disabled: $($script:events -join '; ')"
    Assert-Lab ($script:done -eq 2 -and $script:failed -eq 0 -and ($script:out -join "`n") -match 'Stuck does not stop now.*after a restart' -and ($script:out -join "`n") -match 'Easy is stopped') "report: $($script:out -join ' / ')"
}
Run-Lab 'Cleanup: Remote Registry is not offered while DFS Namespace waits for it' {
    foreach ($waits in $true, $false) {
        New-World; $script:world.services = @([pscustomobject]@{ Name='RemoteRegistry'; DisplayName='r'; State='Running'; StartMode='Auto'; PathName='C:\Windows\System32\svchost.exe' })
        $script:world.reg['HKLM:\SYSTEM\CurrentControlSet\Services\Dfs'] = @{ DependOnService = @($(if ($waits) { 'RemoteRegistry' } else { 'RpcSs' })) }
        Invoke-Cleanup @() 'services'
        Assert-Lab ([bool]$script:offered.Count -ne $waits) "waits ${waits}: offered $($script:offered.Count)"
    }
}
Run-Lab 'Cleanup: missing IIS tools or a stopped Server service cost only their own area, and are counted' {
    foreach ($a in 'web','ftp','shares') {
        New-World; $script:world.sites = 'fail'; $script:world.shares = 'fail'; $script:world.services = @([pscustomobject]@{ Name='W3SVC'; State='Running' }, [pscustomobject]@{ Name='FTPSVC'; State='Running' })
        Invoke-Cleanup @() $a '.'
        Assert-Lab ($script:failed -eq 1 -and ($script:out -join "`n") -match 'FAILED: .*could not be read.*-Only') "${a}: failed $($script:failed): $($script:out -join ' / ')"
    }
}
Run-Lab 'Cleanup: a kept folder does not protect every web folder through the C$ share' {
    New-World; $script:world.services = @([pscustomobject]@{ Name='W3SVC'; State='Running' }); $script:world.broad = @('X:\sites\old','X:\sites\kept')
    $script:world.sites = @('old','kept' | ForEach-Object { [pscustomobject]@{ Name=$_; Id=1; State='Started'; PhysicalPath="X:\sites\$_"; Bindings=@{ Collection=@([pscustomobject]@{ protocol='http'; bindingInformation='*:80:www.example' }) } } })
    $script:world.shares = @([pscustomobject]@{ Name='C$'; Path='X:\' })
    Invoke-Cleanup @('web','X:\sites\kept') 'web' 'nothing is picked'
    $t = @($script:offered | Where-Object { $_.Text -match 'may change files' } | ForEach-Object { $_.Text }) -join '; '
    Assert-Lab ($t -match 'X:\\sites\\old' -and $t -notmatch 'X:\\sites\\kept') "offered: $t"
}
Run-Lab 'Cleanup firewall: a rule for a program in a temp, public or user folder, or for a shell, is offered with any ports' {
    New-World; $script:world.services = @([pscustomobject]@{ Name="MpsSvc"; State="Running" })
    $rule = { param($program, $port, $group, $service, $source) $script:i++; [pscustomobject]@{ Name="r$($script:i)"; DisplayName="rule $($script:i)"; Group=$group; Enabled='True'; Profile='Any'; PolicyStoreSourceType=$(if ($source) { $source } else { 'Local' }); Program=$program; Protocol='TCP'; LocalPort=$port; Service=$(if ($service) { $service } else { 'Any' }) } }
    $script:i = 0
    $script:world.fw = @(
        (& $rule 'C:\Users\Public\evil.exe' 'Any'), (& $rule 'C:\Windows\Temp\e.exe' '4000-5000'), (& $rule 'C:\Users\bob\Downloads\e.exe' 'Any'), (& $rule 'C:\Windows\System32\cmd.exe' 'Any'), (& $rule 'C:\Users\Public\e.exe' '3389'), (& $rule 'C:\Users\Public\e.exe' 'Any' '@fake.dll,-1'), (& $rule 'C:\Users\Public\e.exe' '4444'),
        (& $rule 'C:\Apps\web.exe' 'Any'), (& $rule 'C:\Windows\System32\svchost.exe' '3389' '' 'TermService'), (& $rule 'C:\Users\Public\e.exe' 'Any' '' '' 'GroupPolicy'), (& $rule 'C:\Apps\own.exe' '9000'))
    Invoke-Cleanup @() 'firewall' '.'
    $off = ($script:events -match '^rule off' | ForEach-Object { ($_ -split ' ')[-1] }) -join ','
    Assert-Lab ($off -eq 'r1,r2,r3,r4,r5,r6,r7,r11') "turned off: $off  $($script:out -join ' / ')"
    Assert-Lab (@($script:offered | Where-Object { $_.Bad }).Count -eq 7) 'not marked [!]'
}

Run-Lab 'Cleanup firewall: part of a name keeps a program in a user folder, but not a shell or a program in a temp or public folder' {
    $n = 0; $rule = { param($name, $program, $port) [pscustomobject]@{ Name=$name; DisplayName=$name; Group=''; Enabled='True'; Profile='Any'; PolicyStoreSourceType='Local'; Program=$program; Protocol='TCP'; LocalPort=$port; Service='Any' } }
    foreach ($keep in @('mumble'), @()) {
        New-World; $script:world.services = @([pscustomobject]@{ Name='MpsSvc'; State='Running' })
        $script:world.fw = @((& $rule 'Mumble server' 'C:\Users\bob\Mumble Server\murmur.exe' 'Any'), (& $rule 'Voice' 'C:\Users\bob\Mumble Server\voice.exe' '64738'), (& $rule 'mumble temp' 'C:\Users\bob\AppData\Local\Temp\m.exe' 'Any'), (& $rule 'mumble public' 'C:\Users\Public\m.exe' '64738'), (& $rule 'mumble shell' 'C:\Windows\System32\cmd.exe' 'Any'), (& $rule 'mumble port' 'C:\Users\bob\Mumble Server\x.exe' '4444'))
        Invoke-Cleanup $keep 'firewall' '.'
        $off = ($script:events -match '^rule off' | ForEach-Object { $_ -replace '^rule off ' }) -join ','
        Assert-Lab ($off -eq $(if ($keep.Count) { 'mumble temp,mumble public,mumble shell,mumble port' } else { 'Mumble server,Voice,mumble temp,mumble public,mumble shell,mumble port' })) "-Keep '$keep' turned off: $off"
        if ($keep.Count) { Assert-Lab (@($script:out -match 'keep: (Mumble server|Voice)  \(-Keep mumble\)  \[\?\]').Count -eq 2) "it does not say that they were kept: $($script:out -join ' / ')" }
    }
}
Run-Lab 'Cleanup firewall: the question says when a rule also covers Remote Desktop' {
    New-World; $script:world.services = @([pscustomobject]@{ Name='MpsSvc'; State='Running' })
    $rule = { param($name, $program, $port) [pscustomobject]@{ Name=$name; DisplayName=$name; Group=''; Enabled='True'; Profile='Any'; PolicyStoreSourceType='Local'; Program=$program; Protocol='TCP'; LocalPort=$port; Service='Any' } }
    $script:world.fw = @((& $rule 'wide' 'Any' @('4444','3000-4000')), (& $rule 'narrow' 'Any' '4444'), (& $rule 'one program' 'C:\Users\Public\e.exe' '3000-4000'))
    Invoke-Cleanup @() 'firewall' 'nothing is picked'
    $t = @{}; foreach ($o in $script:offered) { $t[($o.Text -split '  ')[0]] = $o.Text }
    Assert-Lab ($t['wide'] -match 'a port that Telnet or backdoors use\. It also lets in Remote Desktop \(3389\)') "wide: $($t['wide'])"
    Assert-Lab ($t['narrow'] -and $t['one program'] -and "$($t['narrow'])$($t['one program'])" -notmatch 'Remote Desktop') "others: $($t.Values -join ' / ')"
}
Run-Lab 'Cleanup: write access to SYSVOL and NETLOGON is offered, except what Windows gives signed-in users on SYSVOL' {
    New-World
    $sddl = 'D:(A;;0x1301bf;;;AU)(A;;FA;;;WD)(A;;FA;;;BA)'
    $name = { param($sid) (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value }
    $script:world.shares = @('SYSVOL','NETLOGON','C$' | ForEach-Object { [pscustomobject]@{ Name=$_; Path="X:\$_"; SecurityDescriptor=$sddl } })
    foreach ($n in 'SYSVOL','NETLOGON','C$') { if (-not $script:world.access) { $script:world.access = @{} }; $script:world.access[$n] = @('S-1-5-11','S-1-1-0' | ForEach-Object { [pscustomobject]@{ AccountName=(& $name $_); AccessControlType='Allow'; AccessRight='Full' } }) }
    Invoke-Cleanup @() 'shares'
    $w = @($script:offered | Where-Object { $_.Verb -like 'Make read-only*' } | ForEach-Object { $_.Text -replace ' has .*' }) -join '|'
    Assert-Lab ($w -eq "SYSVOL: $(& $name 'S-1-1-0')|NETLOGON: $(& $name 'S-1-5-11')|NETLOGON: $(& $name 'S-1-1-0')") "offered: $w"
    Assert-Lab (-not @($script:offered | Where-Object { $_.Verb -like 'Stop sharing*' }).Count) 'a share of the domain controller itself is offered to be removed'
}

# ------------------------------------------------------------------ Audit
$auditStandIns = {
    function Write-Host { $script:out.Add("$args") }
    function Get-Item { param($LiteralPath, $ErrorAction) if ($script:world.reg["$LiteralPath"]) { [pscustomobject]@{ V=$script:world.reg["$LiteralPath"] } | Add-Member ScriptMethod GetValueNames { @($this.V.Keys) } -PassThru | Add-Member ScriptMethod GetValue { $this.V[$args[0]] } -PassThru } }
    function Get-NetFirewallRule { $script:world.fw }
    function Get-NetFirewallPortFilter { [pscustomobject]@{ Protocol='TCP'; LocalPort='4444' } }
    function Get-NetFirewallApplicationFilter { [pscustomobject]@{ Program='C:\x.exe' } }
    function Get-NetFirewallServiceFilter { [pscustomobject]@{ Service='Any' } }
    function Get-NetFirewallAddressFilter { [pscustomobject]@{ RemoteAddress='Any' } }
    function Get-NetUDPEndpoint { 1..30 | ForEach-Object { [pscustomobject]@{ LocalAddress='0.0.0.0'; LocalPort=(5000 + $_); OwningProcess=1 } } }
    function Get-Process { [pscustomobject]@{ ProcessName='p'; Path='C:\p.exe' } }
    function Test-Path { param($Path, $LiteralPath, $PathType) $script:world.missing -notcontains "$LiteralPath" }
    function Get-AuthenticodeSignature { param($LiteralPath, $ErrorAction) [pscustomobject]@{ Status=$(if ($script:world.foreign -contains "$LiteralPath") { 'NotSigned' } else { 'Valid' }); SignerCertificate=[pscustomobject]@{ Subject='CN=Microsoft Windows, O=Microsoft Corporation' } } }
    function Get-Service { }
}
$auditNames = @([regex]::Matches("$auditStandIns", '(?m)^    function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
function Invoke-Audit([string]$pattern, [hashtable]$vars = @{}) {
    $tree = Get-Script Audit
    . ([scriptblock]::Create((Get-LabFunctions $tree $auditNames)))
    foreach ($v in 'engineRx','coreRx','shellRx') { $s = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^\`$$v\s+= " }); if ($s.Count) { . ([scriptblock]::Create($s[0].Extent.Text)) } }
    . $auditStandIns
    $script:labStandIns = $auditNames
    $script:Report = New-Object System.Collections.Generic.List[string]; $script:FlagCount = 0; $script:Skipped = 0; $script:started = $true
    foreach ($k in $vars.Keys) { Set-Variable $k $vars[$k] }
    $found = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match $pattern })
    if (-not $found.Count) { throw "not found in Audit: $pattern" }
    $ErrorActionPreference = 'SilentlyContinue'
    foreach ($s in $found) { Test-Closed $s.Extent.Text; . ([scriptblock]::Create($s.Extent.Text)) }
    return ($script:Report -join "`n")
}
Run-Lab 'Audit: rules in a named group (@...) are listed too' {
    New-World; $script:world.fw = @([pscustomobject]@{ Name='a'; DisplayName='Hidden one'; Group='@fake.dll,-1'; Direction='Inbound'; Action='Allow'; Profile='Any'; PolicyStoreSourceType='Local' }, [pscustomobject]@{ Name='b'; DisplayName='Plain one'; Group=''; Direction='Inbound'; Action='Allow'; Profile='Any'; PolicyStoreSourceType='Local' })
    $r = Invoke-Audit '^try \{\s+foreach \(\$fr in Get-NetFirewallRule'
    Assert-Lab ($r -match 'Hidden one' -and $r -match 'Plain one') "missing: $r"
}
Run-Lab 'Audit: a shortened list says how much is left out' {
    New-World
    $r = Invoke-Audit '^Get-NetUDPEndpoint'
    Assert-Lab (@($r -split "`n" | Where-Object { $_ -match '50\d\d' }).Count -eq 25 -and $r -match '5 more like this') "no count: $r"
    foreach ($l in (Get-Script Audit).Extent.Text -split "`r?`n") { if ($l -match 'Select-Object -First (\d\d+)\b' -and $l -notmatch 'First 8000|-First 12\)|-First 200 \| ForEach-Object \{ \$_\.Value') { throw "silent limit: $($l.Trim())" } }
}
Run-Lab 'Cleanup and Audit: what a task inside \Microsoft\ may start' {
    $s = 'C:\Windows\System32'; $task = { param($n, $exe, $arg) [pscustomobject]@{ TaskName=$n; TaskPath='\Microsoft\Windows\A\'; State='Ready'; Actions=@([pscustomobject]@{ Execute=$exe; Arguments=$arg }); Principal=@{ LogonType='S4U' } } }
    New-World; $script:world.foreign = @("$s\SystemProps.exe", 'C:\Windows\schemas\w.vbs', "$s\own.vbs", 'C:\Program Files\Own\sync.exe'); $script:world.missing = @("$s\notthere.exe")
    $script:world.tasks = @((& $task 'stock' "$s\good.exe"), (& $task 'stock script' "$s\gatherNetworkInfo.vbs"), (& $task 'stock cmd' "$s\cmd.exe" '/d /c %systemroot%\system32\silcollector.cmd publish'), (& $task 'absent' "$s\notthere.exe"),
        (& $task 'netcat' "`"$s\SystemProps.exe`"" '-e x'), (& $task 'vbs' 'C:\Windows\schemas\w.vbs'), (& $task 'vbs2' "$s\own.vbs"), (& $task 'program' 'C:\Program Files\Own\sync.exe'))
    Invoke-Cleanup @() 'tasks'
    $t = @($script:offered | Where-Object { $_.Bad } | ForEach-Object { ($_.Text -split '\\A\\|  ')[1] } | Sort-Object) -join ','
    Assert-Lab ($t -eq 'netcat,program,vbs,vbs2' -and $script:offered.Count -eq 4) "Cleanup offers: $t"
    Invoke-Cleanup @('netcat') 'tasks'; Assert-Lab ($script:offered.Count -eq 3 -and ($script:out -join ' ') -match 'keep: \S*netcat.*\[!\]') 'the exact name does not keep it, or it does not say so'
    $r = Invoke-Audit '^foreach \(\$t in \$allTasks \| Where-Object \{ \$_\.TaskPath -like' @{ allTasks = $script:world.tasks; msSigned = @{} }
    foreach ($n in 'netcat','vbs','vbs2','program') { Assert-Lab ($r -match "(?m)^\[!\].*\\$n  ") "Audit misses ${n}: $r" }
    Assert-Lab ($r -notmatch 'stock|absent') "Audit reports a task of Windows: $r"
}
Run-Lab 'Cleanup: when Windows cannot read signatures, its own tasks are only [?], and it says so once' {
    $s = 'C:\Windows\System32'; $task = { param($n, $exe, $arg) [pscustomobject]@{ TaskName=$n; TaskPath='\Microsoft\Windows\A\'; State='Ready'; Actions=@([pscustomobject]@{ Execute=$exe; Arguments=$arg }, [pscustomobject]@{ Execute="$s\last.exe" }); Principal=@{ LogonType='S4U' } } }
    New-World; $script:world.noSigs = $true
    $script:world.tasks = @((& $task 'a' "$s\good.exe"), (& $task 'b' "$s\gatherNetworkInfo.vbs"), (& $task 'c' 'C:\Program Files\Windows Defender\MpCmdRun.exe'), (& $task 'shell' 'powershell.exe' '-enc QQBB'), (& $task 'temp' 'C:\Users\Public\x.exe'))
    Invoke-Cleanup @() 'tasks'
    $bad = @($script:offered | Where-Object { $_.Bad } | ForEach-Object { ($_.Text -split '\\A\\|  ')[1] } | Sort-Object) -join ','
    Assert-Lab ($bad -eq 'shell,temp' -and $script:offered.Count -eq 5) "[!]: $bad, offered $($script:offered.Count)"
    Assert-Lab (@($script:out -match 'cannot check signatures').Count -eq 1) 'not said once'
    New-World; $script:world.tasks = @((& $task 'a' "$s\good.exe")); Invoke-Cleanup @() 'tasks'; Assert-Lab (-not ($script:out -match 'cannot check signatures')) 'said on a normal server'
    New-World; $script:world.noSigs = 'throw'; $script:world.tasks = @((& $task 'shell' 'powershell.exe' '-enc QQBB'), (& $task 'temp' 'C:\Users\Public\x.exe')); Invoke-Cleanup @() 'tasks'
    Assert-Lab (@($script:offered | Where-Object { $_.Bad }).Count -eq 2 -and @($script:out -match 'cannot check signatures').Count -eq 1) "an error in the check of svchost.exe: offered $($script:offered.Count)"
}
Run-Lab 'Audit: every line of the policy tables is shown in full' {
    foreach ($n in 0, 1, 7, 4294967295) {
        $sec = @{}; foreach ($k in 'MinimumPasswordAge','MaximumPasswordAge','MinimumPasswordLength','PasswordComplexity','PasswordHistorySize','ClearTextPassword','LockoutBadCount','LockoutDuration','ResetLockoutCount','LSAAnonymousNameLookup') { $sec["System Access|$k"] = $(if ($n -gt 999) { '-1' } else { "$n" }) }
        New-World; $r = Invoke-Audit '^(\$acct = |foreach \(\$a in \$acct\))' @{ sec = $sec }
        Assert-Lab (@($r -split "`n").Count -eq $sec.Count -and $r -notmatch 'hidden') "with ${n}: $r"
        foreach ($k in $sec.Keys) { Assert-Lab ($r -match "\] $($k.Split('|')[1])\s+= $($sec[$k])(\s|$)") "$k with ${n}: $r" }
        New-World; foreach ($m in [regex]::Matches((Get-Script Audit).Extent.Text, "(?m)^\s+,@\('(HK[^']+)','([^']+)',")) { $key = $m.Groups[1].Value; if (-not $script:world.reg[$key]) { $script:world.reg[$key] = @{} }; $script:world.reg[$key][$m.Groups[2].Value] = $n }
        $r = Invoke-Audit '^(\$opts = |\$plantedOpts = |foreach \(\$o in \$(opts|plantedOpts)\))'
        $lines = @($r -split "`n"); $wrong = @($lines -notmatch (" = $n" + '(  \(want|$)')); Assert-Lab ($lines.Count -gt 50 -and -not $wrong.Count) "with ${n}: $($lines.Count) lines, wrong: $($wrong -join ' / ')"
        Assert-Lab ($r -match 'plaintext passwords' -and ($n -eq 0 -or $r -match 'machine account password changes')) 'a password setting is missing'
    }
}
Run-Lab 'Audit: commands of tasks and Run keys are shown, the password in them is not' {
    New-World
    $task = [pscustomobject]@{ TaskName='Night'; TaskPath='\'; State='Ready'; Actions=@([pscustomobject]@{ Execute='C:\tools\nc.exe'; Arguments='-l -p 4444 -e cmd.exe' }, [pscustomobject]@{ Execute='net.exe'; Arguments='user bob SECRET1 /add' }, [pscustomobject]@{ Execute='powershell.exe'; Arguments="-c `$pw = 'SECRET1'; `$passwordFile = 'C:\in\x.txt'" }) }
    $r = Invoke-Audit '^foreach \(\$t in \$allTasks \| Where-Object \{ \$_\.TaskPath -notlike' @{ allTasks = @($task) }
    Assert-Lab ($r -match 'nc\.exe -l -p 4444 -e cmd\.exe' -and $r -match 'user bob \[hidden\] /add' -and $r -notmatch 'SECRET1' -and $r -match 'C:\\in\\x\.txt' -and $r -match 'taskschd\.msc') "got: $r"
    $script:world.tasks = @($task); Invoke-Cleanup @() 'tasks'; $c = $script:offered.Text -join ' '; Assert-Lab ($c -match 'nc\.exe -l' -and $c -match 'C:\\in\\x\.txt' -and $c -notmatch 'SECRET1') "Cleanup: $c"
    $script:world.reg['HKLM:\Run'] = @{ Upd = 'C:\up\u.exe --server 10.1.2.3:8080 --password SECRET1' }
    $r = Invoke-Audit '^foreach \(\$rk in \$runKeys\)' @{ runKeys = @('HKLM:\Run') }
    Assert-Lab ($r -match '10\.1\.2\.3:8080' -and $r -notmatch 'SECRET1' -and $r -match 'HKLM:\\Run, value Upd') "got: $r"
}

# ------------------------------------------------------------------ H4: the practice-image test
Run-Lab 'H4 image test: Harden and Users really act, and an unexpected exit code is recorded' {
    $tree = Get-LabTree (Join-Path $Images 'guest\run.ps1')
    . ([scriptblock]::Create((Get-LabFunctions $tree @('Log','Snap','Probe','Save-Services','Save-Audit','Run-Script'))))
    $script:runs = @{}
    function Run-Script { param($tag, $script, $scriptArgs, $minutes, $prelude, $allowed) $script:runs[$tag] = @{ Script=$script; Args="$scriptArgs"; Prelude="$prelude"; Allowed=$allowed } }
    function Log { } function Snap { } function Probe { } function Save-Services { } function Save-Audit { } function Start-Sleep { }
    function Test-Path { $true }
    function Get-Content { param($Path, [switch]$Raw, $ErrorAction) if ("$Path" -like '*readme.txt') { 'Set the minimum password length to exactly 10. The account lockout threshold must be 5. Use a maximum password age of at least 30 days.' } else { 'iis,ftp' } }
    $base = 'C:\cptest'
    foreach ($s in $tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^\$(flaggedOnly|yesToAll|hardenArgs|steps)\s*= ' }) { . ([scriptblock]::Create($s.Extent.Text)) }
    foreach ($s in $steps | Where-Object { $_.n -match '^(harden|users|cleanup|audit)' }) { . $s.a }
    foreach ($t in 'harden','harden-again') {
        $a = $script:runs[$t].Args
        Assert-Lab ($a -match '-ReviewedRequirements' -and $a -match '-AllowDomainChanges' -and $a -match '-ReviewedFirewallRisk') "$t would change nothing or too little: Harden.ps1 $a"
        Assert-Lab ($a -match '-MinPasswordLength 10\b' -and $a -match '-LockoutThreshold 5\b' -and $a -notmatch '-MaxPasswordAge' -and $a -match '-ReviewedPasswordAge') "$t has the wrong README numbers: $a"
        # every switch must exist in the script
        $names = @((Get-Script Harden).ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($m in [regex]::Matches($a, '-([A-Za-z]+)')) { Assert-Lab ($names -contains $m.Groups[1].Value) "Harden has no -$($m.Groups[1].Value)" }
    }
    Assert-Lab ($script:runs['users-apply'].Args -match '-Apply' -and $script:runs['users-apply'].Args -match '-AllowDomainChanges') 'Users would only review a domain controller'
    Assert-Lab ((@($script:runs['users-apply'].Allowed) -join ',') -eq '0,2') 'a Users run that only reported would count as a broken script'
    $os = [pscustomobject]@{ ProductType = 3 }; $script:rec = @(); $results = 'x'
    function Add-Content { param($Path, $Value, $Encoding) $script:rec += $Value }
    Save-Result 'harden' '3' @(0,2) 'Harden.ps1'; Save-Result 'harden' '2' @(0,2) 'Harden.ps1'; Save-Result 'cleanup' 'timeout' @(0) 'Cleanup.ps1'
    Assert-Lab ($script:rec[0] -match 'UNEXPECTED' -and $script:rec[1] -match '\|ok\|' -and $script:rec[2] -match 'UNEXPECTED') "wrong verdicts: $($script:rec -join ' ')"
}

# ------------------------------------------------------------------ result
Remove-Item -LiteralPath $script:labDir -Recurse -Force
if ($script:labFailed) { "FAILED: $script:labFailed case(s), $($script:labResults.Count) passed"; exit 1 }
"PASS mock-callsites: $($script:labResults.Count) cases"
