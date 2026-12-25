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
        profiles = @('Domain','Private','Public' | ForEach-Object { [pscustomobject]@{ Name=$_; Enabled='False'; DefaultInboundAction='Allow'; AllowInboundRules='True'; AllowLocalFirewallRules='True' } })
        active = @('Public'); listeners = @(); rules = @(); svc = @{ MpsSvc='Running'; BFE='Running' }
    }
}
function New-User([string]$name, [int]$rid, [int]$age = 4) {
    [pscustomobject]@{ Name=$name; SamAccountName=$name; FullName=''; Description=''; SID=[pscustomobject]@{ Value="S-1-5-21-1-2-3-$rid" }; Enabled=$true; PasswordRequired=$true; UserMayChangePassword=$true; PasswordExpires=(Get-Date).AddDays(30)
        PasswordLastSet=(Get-Date).AddDays(-$age); PasswordNeverExpires=$false; LastLogon=$null }
}
$hardenStandIns = {
    function Write-Host { $script:out.Add("$args") }
    function Read-Host { param($p) $script:asked.Add("$p"); if ($null -eq $script:reply) { throw 'mock: nobody is there' }; $script:reply }
    function Get-Item { param($LiteralPath, $ErrorAction)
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
        $script:events.Add("write $LiteralPath|$Name=$($Value -join ',')"); $script:world.reg[$LiteralPath][$Name] = $Value }
    function Set-ItemProperty { param($LiteralPath, $Name, $Value, $Type, $ErrorAction) New-ItemProperty $LiteralPath $Name $Value }
    function Remove-ItemProperty { param($LiteralPath, $Name, [switch]$Force, $ErrorAction) $script:events.Add("remove $LiteralPath|$Name"); $script:world.reg[$LiteralPath].Remove($Name) }
    function New-Item { param($Path, $ItemType, [switch]$Force, $ErrorAction) if ("$Path" -like 'HK*') { $script:world.reg["$Path"] = @{} } }
    function Test-Path { param($LiteralPath, $ErrorAction)
        if ("$LiteralPath" -like 'HK*') { return $script:world.reg.ContainsKey("$LiteralPath") }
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
    function secedit { $script:events.Add("secedit $args"); $global:LASTEXITCODE = 0 }
    function auditpol { $global:LASTEXITCODE = 0 }
    function gpupdate { $script:events.Add('gpupdate'); $global:LASTEXITCODE = 0 }
    function netsh { $global:LASTEXITCODE = [int]$script:world.exportFails; $script:events.Add("netsh $args") }
    function reg.exe { $global:LASTEXITCODE = [int]$script:world.regExportFails; $script:events.Add("reg $args") }
    function net { $script:events.Add("net $args"); $global:LASTEXITCODE = 0 }
    function Get-LocalUser { param($Name, $SID, $ErrorAction) $script:world.users | Where-Object { (-not $Name -or $_.Name -eq $Name) -and (-not $SID -or $_.SID.Value -eq $SID.Value) } }
    function Set-LocalUser { param($SID, $PasswordNeverExpires, $UserMayChangePassword, $ErrorAction) $script:events.Add("set-localuser $($SID.Value)") }
    function Get-CimInstance { param($ClassName, $Filter, $ErrorAction)
        if ($ClassName -eq 'Win32_Service') { if ($script:world.services -eq 'fail') { throw 'mock: services cannot be read' }; $script:world.services }
        elseif ($ClassName -eq 'Win32_UserAccount') { $script:world.users | ForEach-Object { [pscustomobject]@{ SID=$_.SID.Value; PasswordExpires=(-not $_.PasswordNeverExpires) } } } }
    function Get-ScheduledTask { param($ErrorAction) $script:world.tasks }
    function Get-IisAccounts { $f = @{}; foreach ($k in $script:world.iis.Keys) { Add-Identity $f $k $script:world.iis[$k] }; $f }
    function Test-PasswordExpired { param($n) $script:world.expired -contains $n }
    function Get-AllWebAnswers { @{} }
    function Get-SmbShare { }
    function Get-EffectiveProfiles { $script:world.profiles }
    function Get-ActiveProfiles { $script:world.active }
    function Get-InboundListeners { $script:world.listeners }
    function Get-InboundRules { $script:world.rules }
    function Get-Service { param($Name, $ErrorAction) foreach ($n in $Name) { if ($script:world.svc[$n]) { [pscustomobject]@{ Name=$n; Status=$script:world.svc[$n]; StartType='Automatic' } } } }
    function Set-Service { param($Name, $StartupType, $ErrorAction) $script:events.Add("set-service $Name") }
    function Start-Service { param($Name, $ErrorAction) $script:events.Add("start $Name"); if ($script:world.svcBroken) { throw 'mock: does not start' }; $script:world.svc[$Name] = 'Running' }
    function Set-NetFirewallProfile { param($Profile, $Enabled, $DefaultInboundAction, $LogBlocked, $LogAllowed, $LogMaxSizeKilobytes, $ErrorAction) $script:events.Add("firewall on: $($Profile -join ',')"); foreach ($p in $script:world.profiles) { if ($Profile -contains $p.Name) { $p.Enabled = 'True'; $p.DefaultInboundAction = 'Block' } } }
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
    $labBound = $given
    foreach ($s in 'DryRun','SkipFeatures','SkipUserFlags','KeepServices','KeepWeb','KeepSMB','KeepAutoLogon','KeepUpdates','ReviewedFirewallRisk','AllowDomainChanges','ExploitProtection','ReviewedPasswordAge') { Set-Variable $s ([bool]$given[$s]) }
    $ReviewedRequirements = -not $given['Attended']; $script:canAsk = [bool]$given['Attended']
    foreach ($d in @('MinPasswordLength',14),@('LockoutThreshold',10),@('LockoutDuration',30),@('LockoutReset',30),@('MinPasswordAge',1),@('MaxPasswordAge',60),@('PasswordHistory',24)) { Set-Variable $d $(if ($given.ContainsKey($d[0])) { $given[$d[0]] } else { $d[1] }) }
    $isDC = $script:world.isDC; $productType = if ($isDC) { 2 } else { 3 }; $osInfo = @{ BuildNumber = '20348'; Caption = 'mock' }
    $meSid = 'S-1-5-21-1-2-3-1000'; $meName = 'console'; $engineUserRx = '^reserved$'; $engineRx = '^never$'
    $backup = [IO.Directory]::CreateDirectory((Join-Path $script:labDir 'bk')).FullName; foreach ($x in [IO.Directory]::GetFiles($backup)) { [IO.File]::Delete($x) }
    $log = New-Object System.Collections.Generic.List[string]
    $script:failures = 0; $script:logFile = $null; $script:held = @(); $script:started = $false; $script:fwReboot = $false; $script:before = @{}; $script:pending = @{}; $script:blankPw = @(); $script:Desired = @{}; $script:Undesired = @{}
    $script:riskProfiles = @(); $script:planProblem = ''; $domainOk = $true; $ageByRefresh = $false; $deferAge = $false
    $applyAudit = { }
    Test-Closed $text $types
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
    foreach ($reviewed in $true, $false) {
        New-World; . $hardenStandIns; $isDC = $false; $DryRun = $false; $ReviewedPasswordAge = $reviewed; $script:failures = 0; $script:logFile = $null; $log = New-Object System.Collections.Generic.List[string]
        $usedAccounts = @{ mail='the service SMTP'; fresh='you'; dead='a task' }; $targets = @{ MaximumPasswordAge = 60 }; $expiredBefore = @('dead'); $script:world.expired = @('mail','dead')
        function net { $script:events.Add("net $args"); $global:LASTEXITCODE = 0; $who = $args[1]; $script:world.expired = @($script:world.expired | Where-Object { $_ -ne $who }) }
        . ([scriptblock]::Create($node[0].Extent.Text))
        Assert-Lab ((@($script:events) -join ';') -eq $(if ($reviewed) { 'net user mail /logonpasswordchg:no' } else { '' })) "reviewed $($reviewed): $($script:events -join ';')"
    }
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
    Assert-Lab (-not ($script:events -match 'set-localuser .*-(1002|1003)$')) 'a protected account was changed'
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
$dcPart = @('^if \(\$isDC[^{]*\{\s+Step ''Active Directory: domain-wide', '^if \(\$isDC[\s\S]*Step ''Domain GPOs')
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
    function Read-Host { param($p) $script:prompts.Add($p); if ($p -match '^Is this every') { return 'y' }; return "$(& $script:answer $p)" }
    function Save-AccountRecord { param($record) if ($script:world.saveFails) { throw 'mock: disk full' }; $script:events.Add("record $($record.Name) $($record.SID) [$($record.Groups)]") }
    function Save-Candidate { param($n) if (-not $script:resetting) { throw 'mock: unexpected password' }; if ($script:world.saveFails) { throw 'mock: disk full' }; $script:events.Add("saved password $n"); "new-$n" }
    function net { throw 'mock: unexpected net' }
    function Get-CimInstance { if ($script:world.services -eq 'fail') { throw 'mock: services cannot be read' }; $script:world.services }
    function Get-ScheduledTask { $script:world.tasks }
    function Get-IisAccounts { $f = @{}; foreach ($k in $script:world.iis.Keys) { Add-Identity $f $k $script:world.iis[$k] }; $f }
    function Get-Item { [pscustomobject]@{} | Add-Member ScriptMethod GetValue { '' } -PassThru }
    function Import-Module { }
    function Get-LocalUser { param($SID, $Name, $ErrorAction) $script:world.users | Where-Object { (-not $Name -or $_.Name -eq $Name) -and (-not $SID -or $_.SID.Value -eq $SID.Value) } }
    function Get-LocalGroup { param($SID, $ErrorAction) foreach ($s in $script:world.groups.Keys) { if (-not $SID -or $SID -eq $s) { [pscustomobject]@{ Name=$s } } } }
    function Get-MembersChecked { param($group) if ($script:world.groupFails -and $group.Name -like '*544') { throw 'mock: group cannot be read' }; $script:world.users | Where-Object { $_.Name -in $script:world.groups[$group.Name] } }
    function Get-LocalGroupMember { throw 'mock: use the checked reader' }
    function Get-AdsiMembers { throw 'mock: use the checked reader' }
    function Disable-LocalUser { param($SID, $ErrorAction) $script:events.Add("disable $((Get-LocalUser -SID $SID).Name)"); (Get-LocalUser -SID $SID).Enabled = $false }
    function Enable-LocalUser { param($SID, $ErrorAction) $script:events.Add('enable') }
    function Remove-LocalUser { param($SID, $ErrorAction) $script:events.Add("delete $((Get-LocalUser -SID $SID).Name)"); $script:world.users = @($script:world.users | Where-Object { $_.SID.Value -ne $SID.Value }) }
    function New-LocalUser { throw 'mock: unexpected new user' }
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
    function Add-ADGroupMember { $script:events.Add("add $args") }
    function Set-ADUser { $script:events.Add("set-aduser $args") }
    function New-ADUser { throw 'mock: unexpected new user' }
    function Enable-ADAccount { throw 'mock: unexpected enable' }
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
        foreach ($case in 'admins','used') {
            New-UsersWorld $dc
            if ($case -eq 'used') { $script:world.services = 'fail' }
            Invoke-Users $(if ($case -eq 'admins') { "[admins]`nAll help desk staff`n[users]`nli`nfay" } else { $usersList }) $true { 'y' }
            Assert-Lab (-not $script:events.Count) "changed in review-only mode ($case): $($script:events -join '; ')"
            Assert-Lab (@($script:prompts | Where-Object { $_ -notmatch '^Is this every' }).Count -eq 0) "asked in review-only mode ($case)"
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
    function Test-Signed { param($path, $who) "$path" -like 'C:\Windows\System32\*' }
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
}
$cleanNames = @([regex]::Matches("$cleanStandIns", '(?m)^    function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
function Invoke-Cleanup([string[]]$Keep, [string]$area) {
    $script:offered = New-Object System.Collections.Generic.List[object]; $script:keepUsed = @{}; $script:done = 0; $script:failed = 0
    $tree = Get-Script Cleanup
    . ([scriptblock]::Create((Get-LabFunctions $tree $cleanNames)))
    # The constants the section uses, and the section without the part that carries out picked items
    foreach ($v in 'engineRx','engineSvcRx','neverRx','shellRx','badDirRx','scriptRx','catalog','neverStop','coreWords','badWords') {
        $s = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^\`$$v\s*= " })
        if ($s.Count) { . ([scriptblock]::Create($s[0].Extent.Text)) } elseif ($v -ne 'neverRx') { throw "constant $v not found in Cleanup.ps1" }
    }
    $section = @($tree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^if \(Want '$area'\)" })
    if ($section.Count -ne 1) { throw "section $area not found" }
    $text = $section[0].Extent.Text -replace '(?s)\n    foreach \(\$it in @\(Pick (\$list ''[^'']+'')\)\) \{.*?\n    \}', "`n    `$null = @(Pick `$1)"
    . $cleanStandIns
    $script:labStandIns = $cleanNames
    $Apply = $true; $Only = @(); $isDC = $false; $backup = $script:labDir; $wsh = $null
    $text = $text -replace 'New-Object -ComObject WScript\.Shell', '$null'
    Remove-Item function:Get-Command; $gc = $true
    Test-Closed ($text -replace 'Get-Command Set-SmbShare', 'Get-SmbShare')
    . $cleanStandIns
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
    function Test-Path { $true }
    function Get-AuthenticodeSignature { [pscustomobject]@{ Status='Valid' } }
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
    foreach ($l in (Get-Script Audit).Extent.Text -split "`r?`n") { if ($l -match 'Select-Object -First (\d\d+)\b' -and $l -notmatch 'First 8000|-First 12\)') { throw "silent limit: $($l.Trim())" } }
}
Run-Lab 'Audit: commands of tasks and Run keys are shown, the password in them is not' {
    New-World
    $task = [pscustomobject]@{ TaskName='Night'; TaskPath='\'; State='Ready'; Actions=@([pscustomobject]@{ Execute='C:\tools\nc.exe'; Arguments='-l -p 4444 -e cmd.exe' }, [pscustomobject]@{ Execute='net.exe'; Arguments='user bob SECRET1 /add' }) }
    $r = Invoke-Audit '^foreach \(\$t in \$allTasks \| Where-Object \{ \$_\.TaskPath -notlike' @{ allTasks = @($task) }
    Assert-Lab ($r -match 'nc\.exe -l -p 4444 -e cmd\.exe' -and $r -match 'user bob \[hidden\] /add' -and $r -notmatch 'SECRET1' -and $r -match 'taskschd\.msc') "got: $r"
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
    $os = [pscustomobject]@{ ProductType = 3 }; $script:rec = @(); $results = 'x'
    function Add-Content { param($Path, $Value, $Encoding) $script:rec += $Value }
    Save-Result 'harden' '3' @(0,2) 'Harden.ps1'; Save-Result 'harden' '2' @(0,2) 'Harden.ps1'; Save-Result 'cleanup' 'timeout' @(0) 'Cleanup.ps1'
    Assert-Lab ($script:rec[0] -match 'UNEXPECTED' -and $script:rec[1] -match '\|ok\|' -and $script:rec[2] -match 'UNEXPECTED') "wrong verdicts: $($script:rec -join ' ')"
}

# ------------------------------------------------------------------ result
Remove-Item -LiteralPath $script:labDir -Recurse -Force
if ($script:labFailed) { "FAILED: $script:labFailed case(s), $($script:labResults.Count) passed"; exit 1 }
"PASS mock-callsites: $($script:labResults.Count) cases"
