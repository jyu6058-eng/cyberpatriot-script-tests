# Offline synthetic regression harness. No elevation or Pester. Never invoke a production script.
[CmdletBinding()]
param([switch]$CompareBaseline)
$ErrorActionPreference = 'Stop'
$script:passes = 0
function Assert-Case($ok, [string]$case) {
    if (-not $ok) { throw "FAIL: $case" }
    $script:passes++
}
function Get-TestAst([string]$name, [switch]$Baseline) {
    $source = Join-Path $PSScriptRoot "..\scripts\$name.ps1"
    if ($Baseline) {
        $text = (git -C $PSScriptRoot show "784bff53750a9fcc4606e1fa02a86a181831921e:scripts/$name.ps1") -join "`n"
        if ($LASTEXITCODE) { throw 'The baseline commit must exist locally.' }
    } else { $text = [IO.File]::ReadAllText($source) }
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseInput($text,[ref]$null,[ref]$errors)
    if ($errors.Count) { throw "$name parse failed: $errors" }
    return $tree
}
function Select-Helper($tree, $names) {
    foreach ($n in $names) {
        $found = @($tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $n })
        if ($found.Count -ne 1) { throw "Missing or duplicate helper $n" }
        $found[0].Extent.Text
    }
}
$users = Get-TestAst Users
$hard = Get-TestAst Harden
$audit = Get-TestAst Audit
$clean = Get-TestAst Cleanup
$update = Get-TestAst Update
$identityHelpers = 'Add-Unresolved','New-IdentityIndex','Add-Identity','Get-IisAccounts','Get-UsedAccounts'
Assert-Case (((Select-Helper $users $identityHelpers) -join '') -ceq ((Select-Helper $hard $identityHelpers) -join '')) 'identity implementations diverged'

function New-LabUser($name, $rid, $age = 4) {
    [pscustomobject]@{ Name=$name; SamAccountName=$name; SID=@{Value="S-1-5-21-1-2-3-$rid"}; Enabled=$true; PasswordLastSet=(Get-Date).AddDays(-$age); PasswordNeverExpires=$false }
}
$kori = New-LabUser 'kori' 1001
$service = New-LabUser 'mail' 1002
$taskUser = New-LabUser 'night' 1003 90
$webUser = New-LabUser 'web' 1004
$autoUser = New-LabUser 'kiosk' 1005
$identitySet = @($kori,$service,$taskUser,$webUser,$autoUser)
$meSid = $kori.SID.Value; $meName = 'kori'; $isDC = $false
$engineUserRx = '^reserved$'
function Get-CimInstance { @{Name='SMTP'; StartName='.\mail'} }
function Get-LocalUser { $identitySet }
function Get-ScheduledTask {
    if ($script:taskFault) { throw 'mock task inventory failure' }
    @{TaskName='Night job'; Principal=@{ LogonType='Password'; UserId=$taskUser.SID.Value }}
}
function Get-Item {
    $key = [pscustomobject]@{}
    $key | Add-Member ScriptMethod GetValue { if ($args[0] -eq 'DefaultUserName') { 'kiosk' } else { '' } }
    $key
}
function Get-IisAccounts { @{web='IIS'} }
function Say($message) { $script:log += $message }
function Test-PasswordExpired { $script:expired }
function Write-Host { $script:output += "$args" }
$script:output = @(); $script:log = @()
if ($CompareBaseline) {
    & {
        $oldUsers = Get-TestAst Users -Baseline
        $oldHard = Get-TestAst Harden -Baseline
        foreach ($def in Select-Helper $oldUsers @('Change','Get-LookAlike')) { . ([scriptblock]::Create($def)) }
        foreach ($def in Select-Helper $oldHard @('Get-UsedAccounts')) { . ([scriptblock]::Create($def)) }
        $script:changes = 0; $script:failed = 0
        Change 'simulated success' { throw 'mock recovery refused' } { $true }
        Assert-Case ($changes -eq 1 -and $failed -eq 0) 'baseline should falsely report success'
        Assert-Case (-not (Get-UsedAccounts).ContainsKey('night')) 'baseline should miss task-only identity'
        Assert-Case (-not (Get-LookAlike ilee 'Ida Lee' @('Ida Lee'))) 'baseline should miss short display name'
    }
    'BASELINE 784bff5: reproduced false success, missed task principal and missed short name (synthetic)'
}
foreach ($def in Select-Helper $users @('Read-Roster','Test-AboutAdmins','Get-LookAlike','Get-AppUse','Ask','Change','Test-Member','Remove-AdminSafely','Get-MembersChecked','Save-Candidate','New-StrongPassword','Add-Unresolved','New-IdentityIndex','Add-Identity','Get-UsedAccounts')) { . ([scriptblock]::Create($def)) }
foreach ($def in Select-Helper $hard @('Hold','Get-AgeRisks','Test-AgeHold','Test-RefreshBringsAge','Get-PolicyNumber','Get-PolicyTargets','Test-WindowsOwnPort','Get-ActiveProfiles','Get-RecoveryPolicy','Get-StricterValue','Get-Coverage','Get-FirewallDecision','Get-EffectiveProfiles','Confirm-InboundProtection','Test-FirewallPlan','Request-Registry','Set-Reg','Remove-RegValue','Matches-Registry','Write-Registry','Repair-AfterPolicy','Run','Assert-Backup')) { . ([scriptblock]::Create($def)) }
foreach ($def in Select-Helper $audit @('Test-ReplicationGrant','Test-ExpectedReplicationIdentity','Get-ReviewedGroup','Skip-Check','Get-SafeLine','Add-Source','Limit-Output')) { . ([scriptblock]::Create($def)) }
foreach ($def in Select-Helper $clean @('Get-ProtectedRule','Get-RuleReviewReason','Test-RuleState','Get-KeepWord')) { . ([scriptblock]::Create($def)) }

# The inputs are synthetic examples. The expectations below never go to the scripts.
$intro = "[admins]`nkori`n[users]`n"
$manual = @('', 'Only approved personnel', "[users]`nari", "[admins]`nkori", ($intro+'Staff'), ($intro+'Technicians'), ($intro+'Ida Lee'),
    ($intro+"ari`nEveryone in accounting"), ($intro+'ari (no longer works here)'), "Everyone in IT may sign in`n$($intro)ari")
$i = 0
foreach ($inputText in $manual) {
    $roster = Read-Roster $inputText; $i++
    Assert-Case ($roster.HoldUnlisted -and $roster.Issues.Count) "the list may not name everybody $i"
}
# One odd line in a list that names people: it is reported with its number and holds back nothing else
$i = 0
foreach ($c in @(("The accounts of this server`n$($intro)ari"),'line 1'), @(($intro+"none`nari"),'none'), @(($intro+"ari`nProhibited Software:`nGames"),'line 5'), @(($intro+'ari (not an admin)'),''), @(($intro+"ari (see the note`nli"),'line 4'),
                 @(($intro+"ari`nOther people on this server:`njo"),'line 5'), @(($intro+"ari (fired? he`nis back since May)`nli"),'line 4'), @(($intro+"ari`nzed (former)"),'line 5')) {
    $r = Read-Roster $c[0]; $i++
    Assert-Case (-not $r.HoldUnlisted -and -not $r.HoldAdmins -and -not $r.Issues.Count) "odd line $i holds back the whole run: $($r.Issues -join '; ')"
    Assert-Case (-not $c[1] -or ("$($r.Notes)" -match $c[1])) "odd line $i is not named by number: $($r.Notes -join '; ')"
    Assert-Case (($r.Admins -join ',') -ceq 'kori') "odd line $i changed the administrators"
}
Assert-Case (((Read-Roster ($intro+"ari (see the note`nli")).Users -join ',') -ceq 'ari,li') 'a note that is never closed swallows the list'
$r = Read-Roster ($intro+"ari`nzed (former)`nmo (admin)")
Assert-Case (($r.Users -join ',') -ceq 'ari,mo' -and $r.Maybe -contains 'zed' -and $r.Doubt -contains 'mo') 'an unclear comment holds back only that person'
# These lists name everybody. One odd line is reported and the rest is used, as in 784bff5.
$people = @([pscustomobject]@{Name='ilee';Display='Ida Lee'}, [pscustomobject]@{Name='maximilian.longsurna';Display=''}, [pscustomobject]@{Name='ari';Display=''})
$r = Read-Roster ($intro+"ari (do not remove)`nIda Lee`nmaximilian.longsurname`n[users]`ntom, uma`n[group Finance]`nclaire`n[admins]`nzed") $people
Assert-Case (-not $r.Issues.Count -and ($r.Admins -join ',') -ceq 'kori,zed' -and ($r.Users -join ',') -ceq 'ari,ilee,maximilian.longsurna,tom,uma') 'full name, long name, comma list, second list and a group'
Assert-Case ($r.Groups['Finance'] -contains 'claire' -and ($r.Notes -match 'Finance') -and ($r.Notes -match 'Ida Lee')) 'interpreted lines are shown'
$r = Read-Roster ($intro+"kori`nari`nJo Unknown") $people
Assert-Case (-not $r.Issues.Count -and ($r.Users -join ',') -ceq 'ari' -and $r.Maybe -contains 'Jo Unknown') 'a name in both lists is an administrator, an unknown person is a note'
$r = Read-Roster "[admins]`nkori`n[users]`nAll staff" $people
Assert-Case ($r.HoldUnlisted -and -not $r.HoldAdmins -and $r.Admins -contains 'kori' -and $r.Issues[0] -match 'line 4') 'a role in the list of standard users leaves the administrators usable'
foreach ($bad in "[admins]`nAll staff`n[users]`nari", "[users]`nari", '') { $r = Read-Roster $bad $people; Assert-Case ($r.HoldUnlisted -and $r.HoldAdmins) 'trouble with the administrators is not a trouble of the users only' }
$r = Read-Roster "Authorized Administrators (user:password):`nkori:sample`nAuthorized Users:`n$([char]0x2022) Jos$([char]233)`n+ li`nCompetition Guidelines`nignore"
Assert-Case (!$r.Issues.Count -and $r.Admins[0] -ceq 'kori' -and ($r.Users -join ',') -ceq "Jos$([char]233),li") 'UTF8 bullets, credential column and footer'
Assert-Case (-not (Read-Roster ($intro+'none')).Issues.Count) 'explicit empty standard list'
Assert-Case ((Get-LookAlike ilee 'Ida Lee' @('Ida Lee')) -eq 'Ida Lee') 'short display name'
Assert-Case ((Get-LookAlike ilee '' @('Ida Lee')) -eq 'Ida Lee') 'initial and surname'
$Apply = $true; $reportOnly = $true
function Read-Host { throw 'unsafe prompt' }
Assert-Case (-not (Ask 'should not ask')) 'review-only guard'
$script:changes = 0; $script:failed = 0
Change 'simulated success' { throw 'mock recovery refused' } { $true }
Assert-Case ($failed -eq 1 -and $changes -eq 0) 'failed action cannot be green'
$script:pwDir = 'TestDrive'
& {
    function Join-Path { 'mock.xml' }
    function Export-Clixml { throw 'mock disk full' }
    function Import-Clixml { throw 'unexpected readback' }
    $script:operations = 0
    Change 'reset' { $candidate = Save-Candidate 'fictional'; $script:operations++ } { $true }
    Assert-Case ($script:operations -eq 0 -and $failed -eq 2) 'failed save before reset'
}
& {
    function Join-Path { 'mock.xml' }
    function Export-Clixml { process { $script:mockCredential = $_ } }
    function Import-Clixml { $script:mockCredential }
    $saved = Save-Candidate 'fictional'
    Assert-Case ($saved -is [Security.SecureString] -and $saved.Length -eq 24) 'synthetic encrypted credential readback path'
}
$adminGroup = @{Name='Privileged'}; $usersGroup = @{Name='Staff'}
function Get-LocalGroupMember { throw 'mock orphan' }
function Get-AdsiMembers($name) {
    if ($name -eq 'Privileged') { @{SID=$kori.SID}; @{SID=@{Value='orphan'}} }
    elseif ($script:joined) { @{SID=$kori.SID} }
}
$local = $identitySet
Assert-Case ((Get-MembersChecked $adminGroup).Count -eq 2 -and (Test-Member $adminGroup $kori)) 'orphan does not hide real member'
$script:events = @()
function Add-LocalGroupMember { $script:events += 'join' }
function Remove-LocalGroupMember { $script:events += 'remove' }
try { Remove-AdminSafely $kori } catch { Assert-Case ("$_" -match 'not confirmed') 'expected verification failure' }
Assert-Case (($events -join ',') -eq 'join') 'never demote before membership verified'
$script:joined = $true; Remove-AdminSafely $kori
Assert-Case (($events -join ',') -eq 'join,remove') 'demote after verification only'

$used = Get-UsedAccounts
foreach ($key in 'kori','mail','night','kiosk','web') { Assert-Case ($used.ContainsKey($key)) "protect $key" }
Assert-Case ($used.night -like '*scheduled task*') 'saved task SID'
$script:taskFault = $true
$part = Get-UsedAccounts
Assert-Case ("$($script:unreadable)" -match 'scheduled tasks .*inventory failure' -and $part.ContainsKey('mail') -and $part.ContainsKey('web') -and $part.ContainsKey('kori') -and -not $part.ContainsKey('night')) 'an unreadable task list is reported and the other sources still protect their accounts'
$script:taskFault = $false
$identityIndex = New-IdentityIndex $identitySet @('.','LAB')
$map = @{}; Add-Identity $map 'LAB\mail' 'service'
Assert-Case ($map.mail -eq 'service') 'qualified local alias'
$script:unresolved = @()
Add-Identity $map 'FOREIGN\night' 'other'
Assert-Case (@($script:unresolved).Count -eq 1 -and $script:unresolved[0] -match 'FOREIGN' -and $map.night -like 'other*') 'an unknown domain is reported and the same-named account is protected too'
Add-Identity $map 'S-1-5-21-9-9-9-1234' 'the service Old'
Assert-Case (@($script:unresolved).Count -eq 2 -and $map.Count -eq 2) 'a leftover SID is reported once and protects nobody by guess'
$clone = New-LabUser other 1003
$script:unresolved = @(); $script:sharedNames = @()
$null = New-IdentityIndex ($identitySet+@($clone)) @('LAB')
Assert-Case (@($script:unresolved).Count -eq 1 -and $script:sharedNames -contains 'other' -and $script:sharedNames -contains 'night') 'both accounts of an ambiguous identity are protected'
$script:expired = $false
$risks = @(Get-AgeRisks $identitySet $used 60)
Assert-Case ($risks.Count -eq 1 -and $risks[0] -match 'night') 'old task password before age reduction'
$taskUser.PasswordLastSet = Get-Date
Assert-Case (-not @(Get-AgeRisks $identitySet $used 60).Count) 'rotation resolved, no false positive'
$script:expired = $null
Assert-Case (@(Get-AgeRisks $identitySet $used 60).Count -eq 5) 'unknown age checks fail closed'
$script:expired = $true
Assert-Case (-not @(Get-AgeRisks $identitySet $used 60).Count) 'an account that has expired already loses nothing'
Assert-Case ((Test-AgeHold 0 60 @('a') $false) -and (Test-AgeHold 90 60 @('a') $false)) 'a new or shorter age with old passwords is held'
Assert-Case (-not (Test-AgeHold 42 60 @('a') $false) -and -not (Test-AgeHold 0 60 @() $false) -and -not (Test-AgeHold 0 60 @('a') $true)) 'no hold for a longer age, no old password or a reviewed one'
Assert-Case ((Test-RefreshBringsAge 0 @('MaximumPasswordAge = 60')) -and -not (Test-RefreshBringsAge 60 @('MaximumPasswordAge = 60')) -and -not (Test-RefreshBringsAge 0 @('MaximumPasswordAge = -1'))) 'refresh only held when it would bring the age'
$script:expired = $false
$isDC = $true
$identityIndex = New-IdentityIndex $identitySet @('LAB','lab.example')
$map = @{}; Add-Identity $map 'web@lab.example' 'site'
Assert-Case ($map.web -eq 'site') 'domain UPN'
$isDC = $false
function Get-Policy([string[]]$lines, $asked = @{}) { Get-PolicyTargets $lines $asked }
$policy = Get-Policy @('MinimumPasswordLength = 18','MaximumPasswordAge = 45','MinimumPasswordAge = 3','LockoutBadCount = 5','LockoutDuration = 60','ResetLockoutCount = 45')
Assert-Case ($policy.MinimumPasswordLength -eq 18 -and $policy.MaximumPasswordAge -eq 45 -and $policy.MinimumPasswordAge -eq 3 -and $policy.LockoutBadCount -eq 5 -and $policy.LockoutDuration -eq 60 -and $policy.ResetLockoutCount -eq 45) 'sensible existing values kept'
foreach ($bad in @('LockoutBadCount',1,10),@('LockoutBadCount',4,10),@('LockoutBadCount',11,10),@('LockoutBadCount',0,10),@('LockoutDuration',-1,30),@('LockoutDuration',14,30),@('LockoutDuration',61,30),@('LockoutDuration',99999,30),
                 @('ResetLockoutCount',14,30),@('ResetLockoutCount',61,30),@('MinimumPasswordAge',0,1),@('MinimumPasswordAge',8,1),@('MinimumPasswordAge',998,1),@('MaximumPasswordAge',1,60),@('MaximumPasswordAge',29,60),@('MaximumPasswordAge',91,60),@('MaximumPasswordAge',-1,60),
                 @('LockoutBadCount','99999999999999',10),@('MaximumPasswordAge','x',60)) {
    Assert-Case ((Get-Policy @("$($bad[0]) = $($bad[1])"))[$bad[0]] -eq $bad[2]) "planted $($bad[0]) $($bad[1]) replaced"
}
foreach ($edge in @('LockoutBadCount',5),@('LockoutBadCount',10),@('LockoutDuration',60),@('ResetLockoutCount',15),@('MinimumPasswordAge',7),@('MaximumPasswordAge',30),@('MaximumPasswordAge',90)) {
    Assert-Case ((Get-Policy @("$($edge[0]) = $($edge[1])"))[$edge[0]] -eq $edge[1]) "limit $($edge[0]) $($edge[1]) kept"
}
$policy = Get-Policy @('LockoutBadCount = 5','MaximumPasswordAge = 45') @{LockoutBadCount=3;MaximumPasswordAge=180;LockoutDuration=5;MinimumPasswordLength=8}
Assert-Case ($policy.LockoutBadCount -eq 3 -and $policy.MaximumPasswordAge -eq 180 -and $policy.LockoutDuration -eq 5 -and $policy.ResetLockoutCount -eq 5 -and $policy.MinimumPasswordLength -eq 8) 'README values win over the ranges'
foreach ($case in @('LDAPClientIntegrity',2,1),@('ConsentPromptBehaviorAdmin',1,2),@('MaxSize',524288,196608),@('InactivityTimeoutSecs',300,900),@('MinEncryptionLevel',4,3),@('SafeBrowsingProtectionLevel',2,1)) {
    Assert-Case ((Get-StricterValue $case[0] $case[1] $case[2]) -eq $case[1]) "retain $($case[0])"
}
$undo = @(Get-RecoveryPolicy @('[Privilege Rights]','SeDebugPrivilege = original') "SeDebugPrivilege = admin`nSeDenyBatchLogonRight = guest")
Assert-Case ($undo -contains 'SeDenyBatchLogonRight =' -and $undo -contains 'SeDebugPrivilege = original') 'restore previously absent rights'
try { Assert-Backup 'mock' 1; throw 'fail-open' } catch { Assert-Case ("$_" -match 'Required backup') 'backup native failures stop before writes' }



# Assert effects in a synthetic registry independently of the script's messages.
$script:reg = @{}; $script:journal = @{}; $script:writes = 0; $script:pending = @{}
$script:Desired = @{}; $script:Undesired = @{}
function Read-Key {
    $k = [pscustomobject]@{}
    $k | Add-Member ScriptMethod GetValueNames { @($script:reg.Keys) }
    $k | Add-Member ScriptMethod GetValue { $script:reg[$args[0]] }
    $k | Add-Member ScriptMethod GetValueKind { 'DWord' }
    $k
}
function Save-Old($key,$path,$name) {
    if ($script:noSave) { throw 'journal denied' }
    if (-not $script:journal.ContainsKey($name)) { $script:journal[$name] = $script:reg[$name] }
}
function New-Item { throw 'unexpected key creation' }
function New-ItemProperty($LiteralPath,$Name,$Value,$PropertyType,[switch]$Force) {
    $script:writes++
    if (-not $script:refused) { $script:reg[$Name] = $Value }
}
function Remove-ItemProperty($LiteralPath,$Name,[switch]$Force) { $script:writes++; $script:reg.Remove($Name) }
$DryRun = $true
$script:reg['MaxSize'] = 300000
$script:reg['Old'] = 7
Set-Reg 'HKLM:\Test' 'Enabled' 1
Remove-RegValue 'HKLM:\Test' 'Old'
Assert-Case ($writes -eq 0 -and $journal.Count -eq 0 -and $reg.Old -eq 7) 'registry dry run has no writes or backup'
$DryRun = $false; $script:noSave = $true
Set-Reg 'HKLM:\Test' 'Enabled' 1
Assert-Case ($writes -eq 0 -and $log[-1] -match 'FAILED') 'no backup means no registry write'
$script:noSave = $false; $script:refused = $true
Set-Reg 'HKLM:\Test' 'Enabled' 1
Assert-Case ($log[-1] -match 'FAILED' -and !$reg.Enabled) 'refused registry write is not success'
$script:refused = $false
foreach ($pass in 1,2) {
    Set-Reg 'HKLM:\Test' 'Enabled' 1
    Set-Reg 'HKLM:\Test' 'MaxSize' 16384
    Remove-RegValue 'HKLM:\Test' 'Old'
    Assert-Case ($reg.Enabled -eq 1 -and $reg.MaxSize -eq 300000 -and !$reg.ContainsKey('Old') -and $writes -eq 3) "state and no redundant writes on pass $pass"
}
Assert-Case ($journal.ContainsKey('Enabled') -and $null -eq $journal.Enabled -and $journal.Old -eq 7) 'preserve absent and existing registry values'
$script:reg.Enabled = 0
Repair-AfterPolicy
Assert-Case ($reg.Enabled -eq 1 -and $writes -eq 4 -and $null -eq $journal.Enabled) 'verify after simulated policy refresh'
Run 'mock native failure' { throw 'mock command failed' }
Assert-Case ($log[-1] -match 'FAILED') 'failed native step visible'
$DryRun = $true
Run 'forbidden during preview' { throw 'unsafe' }
Assert-Case ($log[-1] -match 'would') 'no action in preview'

# Listener reachability is a model, never a connection. Test policy and scope independently.
$l = @{Protocol='TCP';Port=8443;Program='X:\lab\web.exe';Services=@('Site');Address='192.0.2.10';ProcessId=42}
$profile = @{Name='Domain';AllowInboundRules='True';AllowLocalFirewallRules='True'}
$rule = @{Name='site';Profiles=@('Domain');Protocol='TCP';Ports=@('8440-8445');Program='Any';Service='Site';Action='Allow';Restricted=$false;Source='Local'}
Assert-Case (-not (Get-Coverage $l $profile @($rule))) 'effective matching allow'
foreach ($pair in @('Protocol','UDP'),@('Program','wrong.exe'),@('Service','Other'),@('Restricted',$true),@('Profiles','Public'),@('Ports','8080')) {
    $other = $rule.Clone(); $other[$pair[0]] = $pair[1]
    Assert-Case (Get-Coverage $l $profile @($other)) "no false allow by $($pair[0])"
}
$blocker = $rule.Clone(); $blocker.Action = 'Block'
Assert-Case (Get-Coverage $l $profile @($rule,$blocker)) 'block overrides matching allow'
$profile.AllowLocalFirewallRules = 'False'
Assert-Case (Get-Coverage $l $profile @($rule)) 'local rules ignored by effective profile'
$profile.AllowLocalFirewallRules = 'True'
function Step { }
function Get-NetConnectionProfile { throw 'mock: no network' }
function Get-SmbShare { }
function Get-Service { @{Status='Running'} }
function Get-NetFirewallProfile($PolicyStore) {
    if ($PolicyStore -ne 'ActiveStore') { throw 'queried wrong policy store' }
    foreach ($n in 'Public','Private','Domain') {
        [pscustomobject]@{ Name=$n; DefaultInboundAction='Block'; Enabled=($n -ne 'Domain' -or $script:fixed); AllowInboundRules='True';AllowLocalFirewallRules='True' }
    }
}
function Get-InboundListeners { $l }
function Get-InboundRules { if ($script:filterError) { throw 'missing filters' }; $rule }
$script:filterError = $true
Assert-Case (-not (Test-FirewallPlan)) 'unreadable filters defer'
$script:filterError = $false
Assert-Case (Test-FirewallPlan) 'covered listener can proceed'
Assert-Case ((Get-FirewallDecision $false $false $false) -eq 'Defer') 'default defer'
$l.Program = "$env:windir\System32\svchost.exe"; $l.Port = 135; $script:filterError = $true
Assert-Case (Test-FirewallPlan) 'ports that Windows opens itself do not hold the firewall back'
$l.Program = 'X:\lab\web.exe'; $l.Port = 8443; $script:filterError = $false
Assert-Case ((Get-FirewallDecision $false $true $false) -eq 'Reviewed') 'explicit override'
Assert-Case ((Get-FirewallDecision $false $true $true) -eq 'Preview') 'preview still warns'
try { Confirm-InboundProtection; throw 'fail-open' } catch { Assert-Case ("$_" -match 'Domain') 'partial profile write fails verification' }
$script:fixed = $true
Confirm-InboundProtection
Assert-Case (Test-FirewallPlan) 'already protected second pass'
$script:keepUsed = @{}; $Keep = @('IIS Web Server','OpenSSH')
$portWords = @{'443'=@('web','iis');'22'=@('ssh')}
$fr = @{Name='Site';DisplayName='Test';PolicyStoreSourceType='Local'}
Assert-Case (Get-ProtectedRule $fr @('440-449') 'Any' 'Any') 'kept HTTPS inside range'
Assert-Case (Get-ProtectedRule $fr @('2222') 'X:\lab\sshd.exe' 'Any') 'SSH on custom port'
Assert-Case (-not (Get-ProtectedRule $fr @('9876') 'Any' 'Any')) 'ordinary local negative control'
Assert-Case (-not (Get-RuleReviewReason $fr @('9876') 'Any' 'Any')) 'explicit local rule eligible'
$fr.Group = '@synthetic'
Assert-Case (Get-RuleReviewReason $fr @('9876') 'Any' 'Any') 'group text visible for manual review'
$fr.Group = ''; $fr.PolicyStoreSourceType = 'GroupPolicy'
Assert-Case (Get-RuleReviewReason $fr @('9876') 'Any' 'Any') 'GPO rules never offered for local edit'
$fr.PolicyStoreSourceType = 'Local'
foreach ($value in 'Any','RPC','3389','22','5985','5986') { Assert-Case (Get-RuleReviewReason $fr @($value) 'Any' 'Any') "preserve management or broad $value" }
function Get-NetFirewallRule { [pscustomobject]@{Name='Synthetic';Enabled=$true}; [pscustomobject]@{Name='Synthetic';Enabled=$false} }
Assert-Case (-not (Test-RuleState 'Synthetic' 'True')) 'ambiguous local rule readback'

# Audit continues after an unavailable child-domain group. A look-alike name is not authority.
function Check($line) { $script:log += $line }
function Get-ADGroup($Identity) { if ($Identity -eq 'Missing') { throw 'mock unavailable' }; @{Name=$Identity} }
$script:Skipped = 0
$found = @('Missing','Present' | ForEach-Object { Get-ReviewedGroup $_ })
Assert-Case ($found.Count -eq 1 -and $found[0].Name -eq 'Present' -and $Skipped -eq 1) 'continue after missing AD group'
$ace = @{ActiveDirectoryRights='ExtendedRight';AccessControlType='Allow';ObjectType=[guid]::Empty}
Assert-Case (Test-ReplicationGrant $ace) 'all extended rights on domain root'
$ace.ActiveDirectoryRights = 'GenericAll'
Assert-Case (Test-ReplicationGrant $ace) 'full control'
$ace.AccessControlType = 'Deny'
Assert-Case (-not (Test-ReplicationGrant $ace)) 'deny is not a grant'
Assert-Case (-not (Test-ExpectedReplicationIdentity 'LAB\Backup Domain Controllers Admins' 'S-1-5-21-1-2-3')) 'name cannot confer trust'
Assert-Case (Test-ExpectedReplicationIdentity 'S-1-5-21-1-2-3-516' 'S-1-5-21-1-2-3') 'trusted SID'
foreach ($n in '512','519') { Assert-Case (Test-ExpectedReplicationIdentity "S-1-5-21-1-2-3-$n" 'S-1-5-21-1-2-3') "default holder $n" }
Assert-Case (Test-ExpectedReplicationIdentity 'S-1-5-21-7-7-7-519' 'S-1-5-21-1-2-3' 'S-1-5-21-7-7-7') 'Enterprise Admins live in the forest root'
Assert-Case (-not (Test-ExpectedReplicationIdentity 'S-1-5-21-7-7-7-512' 'S-1-5-21-1-2-3' 'S-1-5-21-7-7-7') -and -not (Test-ExpectedReplicationIdentity 'S-1-5-21-1-2-3-1512' 'S-1-5-21-1-2-3') -and -not (Test-ExpectedReplicationIdentity '' 'S-1-5-21-1-2-3')) 'other groups stay suspicious'
foreach ($line in 'pwd=SECRET1 next','x "password": "SECRET1"','net user bob SECRET1 /add','net use Z: \\srv\s /user:bob SECRET1','psexec \\a -u b -p SECRET1 cmd.exe','schtasks /ru bob /rp SECRET1 /tr calc.exe','https://bob:SECRET1@host:8443/x',"ConvertTo-SecureString 'SECRET1' -AsPlainText",
    'strPassword = "SECRET1"','sPassword="a""SECRET1"',"`$pw = 'SECRET1'","`$cred = 'SECRET1'",'$adminPass="SECRET1"',"`$pw2='SECRET1'",'const dbPwd = "SECRET1" : x','set pw=SECRET1','set "userpass=SECRET1 b"','DB_PASSWORD=SECRET1','set pw=SECRET1 C:\x.txt','password = SECRET1') {
    Assert-Case ((Get-SafeLine $line) -notmatch 'SECRET1' -and (Get-SafeLine $line) -match '\[hidden\]') "hidden password in: $line"
    Assert-Case ((Add-Source $line 'HKLM\There') -match 'HKLM.There') 'the place to read it is named'
}
Assert-Case ((Get-SafeLine 'psexec \\a -u bob -p SECRET1 cmd.exe /c dir') -match 'bob.*cmd\.exe /c dir') 'the rest of the command stays'
foreach ($line in 'C:\x\nc.exe -l -p 4444 -e cmd.exe','powershell -enc SQBFAFgA -w hidden','http://10.0.0.5:8080/a.exe','cmd /c net user guest /active:yes','$pw = Read-Host','$cred = Get-Credential','$bypass = 3; $x = "yes"','x.exe --mode=full /path="C:\a b"','if ($password -eq $null) { exit }',
    'wmic useraccount where name="bob" set PasswordRequired=FALSE','wmic useraccount set PasswordExpires="TRUE"',"`$passwordFile = 'C:\Users\Public\x.txt'","`$passwordFile = 'x.txt'",'strPwdPath = "\\srv\share\x.txt"',"`$cred = 'C:\a b\c.xml'",'set pw=%TEMP%\x.txt','password=C:\x.txt',
    'MinimumPasswordLength    = 7   (want >=12)','WDigest does not keep plaintext passwords = 4294967295  (want 0)') { Assert-Case ((Add-Source $line 'x') -ceq $line) "shown in full: $line" }
Assert-Case ("$(Select-Helper $audit 'Get-SafeLine')" -ceq "$(Select-Helper $clean 'Get-SafeLine')") 'Audit and Cleanup hide passwords with the same function'
foreach ($line in 'DB_PASSWORD=12345678','set dbpassword=1234','$password = "123"') { Assert-Case ((Get-SafeLine $line) -notmatch '123') "a password of digits only: $line" }
$shown = @(1..12 | Limit-Output 10)
Assert-Case ($shown.Count -eq 10 -and $log[-1] -match '2 more') 'visible truncation count'
Assert-Case ($audit.Extent.Text -notmatch '\$gppKey|password .\$plain|plain text: .\$dpw') 'no stored secret output'
Assert-Case ($audit.Extent.Text -notmatch '(command|arguments|address|content) omitted') 'commands, arguments and paths are shown'
Assert-Case ($users.Extent.Text -notmatch 'AsPlainText|CP-new-passwords|OfferAll') 'no bulk account operation or plaintext export'
Assert-Case ($hard.Extent.Text.IndexOf('$risks = @(Get-AgeRisks') -lt $hard.Extent.Text.IndexOf('secedit /configure /db $dbPath')) 'age check must precede policy'
Assert-Case ($hard.Extent.Text -match 'Set-NetFirewallProfile[^\r\n]+-DefaultOutboundAction Allow') 'a planted block of outgoing traffic goes, as in main'
foreach ($def in Select-Helper $hard @('Compare-WebAnswers')) { . ([scriptblock]::Create($def)) }
$baselineSites = @{shop=@{Code=200}; info=@{Code=301}; restricted=@{Code=403}}
foreach ($status in 0,401,500) {
    $script:log = @()
    Compare-WebAnswers $baselineSites @{shop=@{Code=$status};restricted=@{Code=403}}
    Assert-Case (@($log -match 'FAILED:').Count -eq 2 -and @($log -match 'baseline 403').Count -eq 1) "missing site and HTTP $status after simulated recycle"
}
$script:log = @()
Compare-WebAnswers $baselineSites $baselineSites
Assert-Case (-not ($log -match 'FAILED:')) 'unchanged pre-existing restriction is not a regression'
"PASS mock-server: $script:passes checks"
