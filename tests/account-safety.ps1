# Synthetic, non-elevated tests. Parse production functions only. Never run
# either script's entry point or any Windows account, policy or storage API.
$ErrorActionPreference = 'Stop'
$checks = 0
function Check($ok, [string]$label) {
    if (-not $ok) { throw "FAIL $label" }
    $script:checks++
    Write-Output "PASS $label"
}
function Throws([scriptblock]$action) {
    try { & $action *> $null } catch { return $true }
    return $false
}
$include = @{
    'Harden' = 'Test-ReservedAccount','Read-IisAccounts','Get-AccountDependencies','Get-AccountUse','Get-SignInState','Test-KeepExempt','Test-NewPasswordDate','Protect-SignIns','Restart-PasswordAge','Set-NeverExpires','Clear-NeverExpires','Restore-SignIns','Set-OrdinaryUserFlags','Run','Remove-RegValue','Save-Old','Repair-AfterPolicy'
    'Users' = 'Read-AccountList','Get-KeepReason','In-List','In-ReadmeText','Get-UncertainNames','Get-AppUse','Get-DeleteBlock','Read-AdUsers','New-StrongPassword','Open-RecoveryFile','Show-Caution','Show-ResetCaution','Get-Label','Ask',
              'Confirm-RecoveryAcl','Write-RecoveryRecord','Invoke-PasswordChange','Set-NewPassword','Test-InUsers','Ensure-UsersMembership','Try-Change',
              'Invoke-LocalReview','Invoke-DomainReview'
}
foreach ($file in $include.Keys) {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\..\scripts\$file.ps1",[ref]$null,[ref]$errors)
    if ($errors) { throw "Parse failure in $file" }
    $functions = $tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }
    foreach ($fn in $include[$file]) {
        $def = $functions | Where-Object { $_.Name -eq $fn }
        if (-not $def) { throw "Missing function $fn" }
        . ([scriptblock]::Create($def.Extent.Text))
    }
    if ($file -eq 'Harden') { $harden = $tree.Extent.Text }
    if ($file -eq 'Users') { $usersCode = $tree.Extent.Text -replace "`r",'' }
}
# Each script works as a single file, so both hold the same account functions.
$same = '(?s)# ---- same in Harden\.ps1 and Users\.ps1.*?# ---- end of the part that is the same in both'
$copyH = [regex]::Match($harden,$same).Value -replace "`r",''
$copyU = [regex]::Match($usersCode,$same).Value -replace "`r",''
$shared = 'Test-ReservedAccount','Get-IisAccounts','Read-IisAccounts','Get-AccountDependencies','Get-AccountUse'
Check ($copyH -and $copyH -ceq $copyU -and -not ($shared | Where-Object { $copyH -notmatch "(?m)^function $_\b" })) 'the account functions are identical in Harden.ps1 and Users.ps1'
Check (-not ($shared | Where-Object { $fn=$_; $harden,$usersCode | Where-Object { [regex]::Matches($_,"(?m)^\s*function $fn\b").Count -ne 1 } })) 'neither script has a second version of them'
Check ($harden -notmatch '(?m)^\s*\. "\$PSScriptRoot' -and $usersCode -notmatch '(?m)^\s*\. "\$PSScriptRoot') 'each script works as a single file'

function Account([string]$Name,[int]$rid) {
    [pscustomobject]@{
        Name=$Name; SamAccountName=$Name; ObjectClass='user'; SID=[pscustomobject]@{ Value="S-1-5-21-1-2-3-$rid" }
        FullName=''; DisplayName=''; Enabled=$true; PasswordLastSet=(Get-Date).AddDays(-90); PasswordRequired=$true
        PasswordExpires=$null; UserMayChangePassword=$true; UserPrincipalName=''; ServicePrincipalName=$null
        PasswordExpired=0; UserFlags=0; AccountExpires=$null
    }
}
function Task([string]$id, $kind='Password') { [pscustomobject]@{ TaskName='nightly'; Principal=@{UserId=$id;LogonType=$kind} } }
function Get-CimInstance { $services }
function Get-ScheduledTask { if ($taskError) { throw 'unavailable' }; $tasks }
function Get-ADDomain { [pscustomobject]@{ NetBIOSName='CORP'; DNSRoot='corp.invalid' } }
function Get-IisAccounts { Read-IisAccounts ([Xml.XmlReader]::Create([IO.StringReader]::new($fakeXml))) }
function Get-Item { $registry }
$registry = [pscustomobject]@{ DefaultUserName='auto'; DefaultDomainName='LAB'; DefaultPassword='synthetic-marker' }
$registry | Add-Member ScriptMethod GetValue { param($name) $this.$name }
$registry | Add-Member ScriptMethod GetValueNames { @('DefaultPassword') }
$registry | Add-Member ScriptMethod GetValueKind { 'String' }
$op = Account 'operator' 700
$job = Account 'job' 701
$web = Account 'web' 702
$svc = Account 'svc' 703
$ordinary = Account 'other' 704
$reserved = Account 'Magistrate' 705
$auto = Account 'auto' 706
$old = Account 'old' 707
$off = Account 'off' 708
$foreign = Account 'foreign' 709
$meSid=$op.SID.Value; $me=$op.Name
$accounts=@($op,$job,$web,$svc,$ordinary,$reserved,$auto,$old,$off,$foreign)
$web.UserPrincipalName='web.alias@partner.invalid'
$services=@(@{Name='export';StartName='.\svc'},@{Name='unrelated';StartName='FOREST\other'})
$tasks=@((Task $job.SID.Value),(Task 'LAB\old' 1),(Task '.\off' 'InteractiveOrPassword'),
    (Task 'FOREST\other'),(Task 'foreign@corp.invalid'),(Task 'S-1-5-21-9-9-9-704'),(Task 'other' 'S4U'))
$fakeXml="<configuration><location path='Example'><identity`n userName='LAB\web' password='synthetic-marker' /><other userName='CORP\other'/></location></configuration>"
$usedAccounts = Get-AccountUse $accounts $false 'LAB' $meSid
$uncertain=@{}; $defaultSignIn='is the default sign-in account'
Check ((Get-AppUse job) -match 'scheduled task nightly' -and (Get-AppUse old) -and (Get-AppUse off)) 'task SID, qualified name, numeric and interactive password logons'
Check ((Get-AppUse web) -match 'web site Example' -and (Get-AppUse svc) -match 'service export' -and $usedAccounts.auto) 'multiline IIS XML, service and qualified default user'
Check ((Get-AppUse operator) -and (Get-AppUse Magistrate) -and -not (Get-AppUse other) -and -not (Get-AppUse foreign)) 'operator by SID, reserved name, no foreign short-name or S4U collision'
$services=@(@{Name='export';StartName='CORP\svc'})
$tasks=@((Task 'job' 6),(Task 'CORP\old'),(Task 'corp.invalid\off'),(Task 'OUTSIDE\foreign'),(Task 'web.alias@partner.invalid'))
$fakeXml="<configuration><identity userName='web.alias@partner.invalid'/><identity userName='OUTSIDE\foreign'/></configuration>"
$domainUse=Get-AccountUse $accounts $true 'LAB' $meSid
Check ($domainUse.web -match 'scheduled task' -and $domainUse.web -match 'IIS' -and $domainUse.job -and $domainUse.old -and $domainUse.off -and $domainUse.svc) 'bare name, AD NetBIOS, DNS and exact alternate UPN resolve to SAM account'
Check (-not $domainUse.foreign) 'domain review excludes accounts of another domain'
$services=@(@{Name='a';StartName='.\svc'},@{Name='b';StartName='LAB\job'}); $tasks=@(); $fakeXml='<configuration/>'
$u=Get-AccountUse $accounts $true 'LAB' $meSid
Check ($u.svc -match 'service a' -and $u.job -match 'service b' -and $u.auto) 'domain controller: .\name and COMPUTER\name mean the domain account'
& {
    function Get-ADDomain { throw 'unavailable' }
    $env:USERDOMAIN='CORP'; $script:services=@(@{Name='a';StartName='.\svc'},@{Name='b';StartName='CORP\job'})
    $u=Get-AccountUse $accounts $true 'LAB' $meSid
    Check ($u.svc -and $u.job -and $accountWarnings.Count -eq 1) 'domain controller: also when the domain name cannot be read'
}
# One unreadable thing is reported and hides nothing else.
$services=@(@{Name='export';StartName='.\svc'}); $fakeXml="<configuration><identity userName='[enc:x]'/><identity userName='LAB\web'/></configuration>"
$tasks=@((Task ''),(Task 'job'))
$u=Get-AccountUse $accounts $false 'LAB' $meSid
Check ($u.svc -and $u.web -and $u.job -and $accountWarnings.Count -eq 2 -and -not $accountGaps.Count) 'encrypted IIS name and task without an account are reported, the rest is still found'
$taskError=$true
$u=Get-AccountUse $accounts $false 'LAB' $meSid
Check ($u.svc -and $u.web -and -not $u.job -and ($accountGaps -join ',') -eq 'a scheduled task') 'Task Scheduler off: services and web sites are still found, the gap is named'
$taskError=$false; $tasks=@((Task 'job')); $fakeXml='<invalid'
$u=Get-AccountUse $accounts $false 'LAB' $meSid
Check ($u.svc -and $u.job -and ($accountGaps -join ',') -eq 'a web site') 'unreadable IIS settings: services and tasks are still found, the gap is named'
$fakeXml='<configuration/>'; $tasks=@((Task 'missing@corp.invalid'))
$u=Get-AccountUse $accounts $true 'LAB' $meSid
Check ($accountWarnings -match 'missing@corp.invalid' -and $u.operator) 'unknown sign-in name in this domain is reported, not fatal'
$tasks=@((Task 'job@x.invalid')); $svc.UserPrincipalName='job@x.invalid'; $job.UserPrincipalName='job@x.invalid'
$u=Get-AccountUse $accounts $true 'LAB' $meSid
Check ($u.job -and $u.svc) 'a sign-in name that fits two accounts protects both'
$svc.UserPrincipalName=''; $job.UserPrincipalName=''

# Exercise the actual expiry classifier, flags and pre/post checks on a model.
function Say([string]$text) { $log.Add($text) }
$log = [Collections.Generic.List[string]]::new()
$events = [Collections.Generic.List[string]]::new()
function Get-LocalUser($SID,$Name) {
    if ($SID) { return $accounts | Where-Object { $_.SID.Value -eq $SID.Value } }
    if ($Name) { return $accounts | Where-Object { $_.Name -eq $Name } }
    return $accounts
}
function Get-LocalSignInEntry($Name) {
    $a = Get-LocalUser -Name $Name
    return @{ PasswordExpired=@{Value=$a.PasswordExpired}; UserFlags=@{Value=$a.UserFlags} }
}
function Set-LocalUser($SID,$PasswordNeverExpires,$UserMayChangePassword) {
    $a = Get-LocalUser -SID $SID
    if ($null -eq $PasswordNeverExpires) { $events.Add("change $($a.Name)"); return }
    $events.Add("flag $($a.Name) $PasswordNeverExpires")
    if ($ignoreWrite -or (Stopped)) { return }
    $a.UserFlags=if ($PasswordNeverExpires) { 65536 } else { 0 }
    Expire $a
}
# What Windows does with the age limit once the policy is on
function Expire($a) {
    if ($a.UserFlags -and -not $a.PasswordLastSet) { $a.PasswordExpired=[int]$oddReport; return }   # both answers of Windows are tried
    $a.PasswordExpired=[int]($a.UserFlags -eq 0 -and -not $a.PasswordLastSet -or $policyOn -and $a.UserFlags -eq 0 -and $a.PasswordLastSet.AddDays($maxAge) -le (Get-Date))
}
# A run that is cut short: after $left more changes nothing is written any more
function Stopped { if ($null -eq $left) { return $false }; $script:left--; return $left -lt 0 }
$left=$null; $oddReport=$false
function net {
    $a=Get-LocalUser -Name $args[1]
    $script:LASTEXITCODE=0
    if (Stopped) { return }
    # like Windows: only taking back "must change" sets the date, an expiry by age stays
    if ($args[2] -eq '/logonpasswordchg:yes') { $events.Add("restart $($a.Name) $($a.UserFlags)"); if (-not $noRestart) { $a.PasswordLastSet=$null }; Expire $a; return }
    if ($args[2] -eq '/logonpasswordchg:no') { if (-not $a.PasswordLastSet) { $a.PasswordLastSet=Get-Date }; Expire $a; return }
    $events.Add("required $($a.Name)")
    $a.PasswordRequired=$true
}
function Apply-Policy { $script:policyOn=$true; $events.Add('apply'); foreach ($a in $accounts) { if ($a.Enabled -and -not $a.PasswordExpired) { Expire $a } } }
$usedAccounts=@{ operator='is your sign-in account'; job='runs the scheduled task nightly'; web='signs in for the web site Example'
    svc='runs the service export'; auto='is the default sign-in account'; old='runs the service old'; off='runs the service off'; Magistrate='is reserved' }
$old.PasswordExpired=1; $off.Enabled=$false; $auto.UserFlags=65536; $auto.PasswordRequired=$false
$ordinary.PasswordRequired=$false; $ordinary.UserFlags=65536
$op.PasswordLastSet=Get-Date
$isDC=$false; $maxAge=60; $DryRun=$true; $SkipUserFlags=$false; $policyOn=$false
$watch=Protect-SignIns $accounts
Set-OrdinaryUserFlags $accounts
Restore-SignIns $watch
Check ($events.Count -eq 0) 'dry run makes no password or flag writes'
$DryRun=$false; $job.PasswordExpired=$null; $log.Clear()
$watch=Protect-SignIns $accounts
Check ($watch.job -and $watch.web -and $watch.svc -and ($log -match '\[!\] job') -and $web.UserFlags -and $svc.UserFlags) 'one account with an unknown state is reported, the others are still protected'
$job.PasswordExpired=0; $web.UserFlags=0; $ignoreWrite=$true; $log.Clear()
$watch=Protect-SignIns $accounts
Check ($watch.web -and ($log -match '\[!\] web')) 'a refused protection is reported and does not stop the run'
$ignoreWrite=$false; $svc.UserFlags=0; $events.Clear()
$watch=Protect-SignIns $accounts
Set-OrdinaryUserFlags $accounts
Apply-Policy
Check (-not $job.PasswordExpired -and -not $web.PasswordExpired -and -not $svc.PasswordExpired -and $ordinary.PasswordExpired) 'a run that is cut short leaves needed accounts usable, an ordinary account expires'
Check ($events.IndexOf('required other') -ge 0 -and $events.IndexOf('required other') -lt $events.IndexOf('apply') -and $auto.PasswordRequired -and
    $harden -match '(?s)Protect-SignIns \$accounts\s+Set-OrdinaryUserFlags \$accounts.*?secedit /configure /db \$dbPath.*?gpupdate /force.*?Repair-AfterPolicy\s+Restore-SignIns \$watch') 'flags and protection come before the policy, the clean-up after the last refresh'
Check ($harden -notmatch '\bthrow ''(Guest|Required account|Cannot (safely|verify))') 'no account state stops Harden halfway'
Restore-SignIns $watch
Check (-not (@($job,$web,$svc,$auto) | Where-Object { $_.PasswordExpired -or $_.UserFlags -or $_.PasswordLastSet -lt (Get-Date).AddDays(-1) }) -and -not ($events -match '^restart .* 0$')) 'afterwards needed accounts can sign in and "never expires" is off, also for the default sign-in account'
Check ($old.PasswordExpired -eq 1 -and -not $off.Enabled -and -not ($events -match ' (old|off|Magistrate)\b')) 'expired, disabled and reserved accounts are not touched'
$events.Clear()
$watch=Protect-SignIns $accounts; Set-OrdinaryUserFlags $accounts; Restore-SignIns $watch
Check (-not ($events -match 'restart|flag (job|web|svc|auto)')) 'a second run has nothing left to do for needed accounts'
$web.PasswordLastSet=(Get-Date).AddDays(-90); $noRestart=$true; $log.Clear()
$watch=Protect-SignIns $accounts; Restore-SignIns $watch
Check ($web.UserFlags -and -not $web.PasswordExpired -and ($log -match '\[!\] web .*By hand') -and -not ($log -match 'FAILED')) 'when the days cannot start again the account keeps "never expires" and it is a point to check by hand'
$noRestart=$false; $web.UserFlags=0; $SkipUserFlags=$true; $auto.UserFlags=65536; $policyOn=$false; $web.PasswordExpired=0; $events.Clear()
$watch=Protect-SignIns $accounts; Set-OrdinaryUserFlags $accounts; Apply-Policy; Restore-SignIns $watch
Check (-not $web.PasswordExpired -and -not $web.UserFlags -and $auto.UserFlags -and -not ($events -match 'required')) '-SkipUserFlags still saves a needed account, and leaves its own flags as they were'
$SkipUserFlags=$false; $auto.UserFlags=0
$guest=Account 'visitor' 501
$accounts+=$guest; $usedAccounts.visitor='runs the scheduled task x'; $log.Clear()
$watch=Protect-SignIns $accounts
Check ($log -match '\[!\] The Guest account' -and -not $watch.ContainsKey('visitor') -and $watch.job) 'a used Guest is reported and does not stop the run'

# Stop after every single change, then run again
foreach ($oddReport in $false,$true) { foreach ($wasOn in 0,65536) { foreach ($early in $true,$false) {
    $bad=@(); $n=0
    do {
        $policyOn=-not $early; $web.PasswordLastSet=(Get-Date).AddDays(-90); $web.UserFlags=$wasOn; $web.PasswordExpired=0
        $left=$null; $watch=Protect-SignIns @($web); $left=$n; $policyOn=$true; Expire $web
        Restore-SignIns $watch
        $finished=$left -ge 0; $left=$null
        if ($web.UserFlags -eq 0 -and $web.PasswordExpired) { $bad+="locked after $n" }
        $watch=Protect-SignIns @($web); Restore-SignIns $watch
        if ($web.UserFlags -or $web.PasswordExpired -or -not $web.PasswordLastSet) { $bad+="not repaired after $n" }
        $n++
    } until ($finished -or $n -gt 20)
    Check (-not $bad.Count -and $n -ge 4 -and $n -le 20) "stopped after each of $($n-1) changes: web can sign in, and a second run repairs it (flag before $wasOn, policy later $early, odd report $oddReport) $($bad -join ', ')"
} } }
$oddReport=$false
# The first look fails, the last one works, or fails too
$web.PasswordLastSet=(Get-Date).AddDays(-90); $web.UserFlags=0; $web.PasswordExpired=$null; $log.Clear()
$watch=Protect-SignIns @($web); Expire $web
Check ($web.PasswordExpired -eq 1) 'model: an account that could not be read expires with the policy'
Restore-SignIns $watch
Check (-not $web.PasswordExpired -and -not $web.UserFlags -and ($log -match 'web .*can still sign in')) 'an account that could not be read at the start is repaired at the end'
$web.PasswordExpired=$null; $log.Clear(); $watch=Protect-SignIns @($web); Restore-SignIns $watch
Check ($log -match 'FAILED: web .*could still not be checked') 'an account that still cannot be read is named at the end'
$web.PasswordExpired=0
# Dry run: "never expires" of a needed account is named
$DryRun=$true; $web.UserFlags=65536; $log.Clear(); $events.Clear()
$watch=Protect-SignIns @($web); Set-OrdinaryUserFlags @($web)
Check (($log -match 'would user web .*password expires, but not today') -and -not $events.Count) 'dry run names the "never expires" that the run would turn off'
$SkipUserFlags=$true; $log.Clear(); $watch=Protect-SignIns @($web)
Check (-not ($log -match 'would')) 'dry run with -SkipUserFlags does not'
$SkipUserFlags=$false; $DryRun=$false; $web.UserFlags=0

# Domain controller: the same end result through the AD cmdlets
& {
    $isDC=$true
    function Get-ADUser($Identity) { $a=$accounts | Where-Object { $_.SID.Value -eq $Identity }; $a | Add-Member AccountExpirationDate $null -Force; $a }
    function Set-ADUser($Identity,$Replace,$PasswordNeverExpires) {
        $a=Get-ADUser -Identity $Identity
        if (Stopped) { return }
        if ($Replace) { if ($Replace.pwdLastSet -eq 0) { $a.PasswordLastSet=$null }; if ($Replace.pwdLastSet -eq -1) { $a.PasswordLastSet=Get-Date; $events.Add("restart $($a.Name)") } } else { $a.UserFlags=if ($PasswordNeverExpires) { 65536 } else { 0 } }
        Expire $a
    }
    $svc.PasswordLastSet=(Get-Date).AddDays(-90); $svc.PasswordExpired=0; $svc.UserFlags=65536; $script:policyOn=$true
    $watch=Protect-SignIns $accounts
    Clear-NeverExpires $svc 'svc'
    Check (-not $svc.UserFlags -and -not $svc.PasswordExpired) 'domain: a needed account loses "never expires" without expiring'
    $svc.PasswordLastSet=(Get-Date).AddDays(-90); $svc.PasswordExpired=1
    Restore-SignIns $watch
    Check (-not $svc.PasswordExpired) 'domain: a needed account that expired during the run can sign in again'
    $bad=@()
    foreach ($n in 0..5) {
        $svc.PasswordLastSet=(Get-Date).AddDays(-90); $svc.PasswordExpired=0; $svc.UserFlags=65536
        $script:left=$n; Clear-NeverExpires $svc 'svc'; $script:left=$null
        if ($svc.PasswordExpired) { $bad+=$n }
        Clear-NeverExpires $svc 'svc'
        if ($svc.PasswordExpired -or $svc.UserFlags) { $bad+=$n }
    }
    Check (-not $bad.Count) "domain: stopped after each change, the account can sign in and a second run repairs it $bad"
}
Check ($harden -match '(?s)if \(\$u\.SamAccountName -eq ''krbtgt'' -or \(Test-ReservedAccount \$u\.SamAccountName\)\) \{ continue \}\s+if \(\$u\.PasswordNotRequired\).*DoesNotRequirePreAuth.*AllowReversiblePasswordEncryption') 'domain: needed and disabled accounts still lose the weak flags'

# README parsing and both review loops. Even an automatic "yes" may not
# bypass a protection. Decline only deletion of the control to test F19.
$people=@('operator','member01','other')
function Keep($body) { $l=Read-AccountList "[admins]`noperator`n[users]`n$body" $people; [pscustomobject]@{ List=$l; Reason=(Get-KeepReason $l $people) } }
foreach ($body in 'All employees','Domain Users','Staff','',"member01`nAll employees",'# member01') {
    $k=Keep $body
    Check ($k.Reason -and $k.List.Admins -contains 'operator') ("no deletions, administrators still compared for [{0}]" -f ($body -replace '\n',' / '))
}
foreach ($body in "member01`nDo not remove any of these accounts please",'member01`nProhibited Software`nexample',"member01`nUnrecognized:`nexample","member01`n[unexpected]`nexample","member01`nNote: ask Bob","member01`nx,y","member01`nnone","none") {
    $body=$body -replace '`n',"`n"; $k=Keep $body
    Check (-not $k.Reason -and $k.List.Users -notcontains 'example' -and @($k.List.Users | Where-Object { $_ -ne 'member01' }).Count -eq 0) ("one odd line does not hold up the rest [{0}]" -f ($body -replace '\n',' / '))
}
$list=Read-AccountList "[admins]`noperator`n[users]`nUsername: member01`nIda Lee`nother:synthetic-marker`n`"synthetic-marker`"" $people
Check (($list.Users -join ',') -eq 'member01,Ida Lee,other' -and ($list.Skipped -join ',') -eq '7') 'labels, names with a space and name:password lines are read, a rejected line is only a number'
$list=Read-AccountList "[admins]`noperator`nadministrator`n[users]`nstaff" @('operator','administrator','staff')
Check ($list.Admins -contains 'administrator' -and $list.Users -contains 'staff' -and -not $list.Roles.Count) 'an account that exists is a name, also when it looks like a role'
Check (-not (Keep 'newperson').Reason) 'a listed user that still has to be created does not hold back deletions'
$list=Read-AccountList "[admins]`noperator`nadmin`n[users]`nmember01" $people
Check ($list.Admins -contains 'admin' -and -not (Get-KeepReason $list $people)) 'an administrator called admin that does not exist is a name'
$list=Read-AccountList "[admins]`noperator`n[users]`nmember01`nFinance`n[group Finance]`nmember01" $people
Check ((Get-KeepReason $list $people) -and $list.Users -notcontains 'Finance') 'a group between the names is not a person'
$list=Read-AccountList "[admins]`noperator`nAuthorized Users on this server`nmember01" $people
Check ($list.Users -contains 'member01' -and $list.Admins -notcontains 'member01' -and -not (Get-KeepReason $list $people)) 'unpunctuated standard user heading cannot confer admin rights'
$list=Read-AccountList "Authorized Administrators (user:password):`noperator:synthetic-marker (you)`nAuthorized Users:`n$([char]0x2022) member01`nCritical Services:`nRDP`n[group Finance]`nmember01`n[group Remote Desktop Users]`nnone" $people
Check ($list.Admins -contains 'operator' -and $list.Users.Count -eq 1 -and $list.Groups.Finance -contains 'member01' -and $list.EmptyGroups -contains 'Remote Desktop Users' -and -not (Get-KeepReason $list $people)) 'password pairs, copied bullets, end of list and optional groups'
$list=Read-AccountList "[admins]`noperator`n[users]`nmember01`n# Do not remove bob.`n# keep jo-ann" $people
Check ((In-ReadmeText 'bob') -and (In-ReadmeText 'jo-ann') -and -not (In-ReadmeText 'jo') -and -not (In-ReadmeText 'users') -and -not (In-ReadmeText 'admins')) 'a name before a full stop is found, part of a name or a heading is not'
$renamed=Account 'mr.stevenson' 710
$short=Account 'ilee' 711
$short.FullName='Ida Lee'; $short.DisplayName='Ida Lee'
$initial=Account 'jsmith' 712
$member=Account 'member01' 713
$local=@($op,$job,$web,$svc,$ordinary,$reserved,$renamed,$short,$initial,$member)
$text="[admins]`noperator`nstanley.stevenson`njohn.smith`n[users]`nmember01`njob`nMagistrate`n# Ida Lee"
$list=Read-AccountList $text $local.Name
$authorized=@($list.Admins)+@($list.Users); $admins=$list.Admins; $groups=$list.Groups
$doe=Account 'john.doe' 714
$uncertain=Get-UncertainNames (@($local)+$doe)
Check ($uncertain['mr.stevenson'] -and $uncertain['stanley.stevenson'] -and $uncertain.ilee -and $uncertain.jsmith -and $uncertain['john.smith'] -and -not $uncertain['john.doe']) 'renames, short full name in text and first initial protect both sides'
$skipRid='-(500|501|502|503|504)$'; $Apply=$true; $ResetPasswords=$false
$deleted=[Collections.Generic.HashSet[string]]::new()
$created=[Collections.Generic.List[string]]::new()
$questions=[Collections.Generic.List[string]]::new()
function Read-Host($prompt) {
    $questions.Add($prompt)
    if ($prompt -like "*Delete*'other'*") { return 'n' }
    return 'y'
}
function Get-LocalGroup($SID,$Name) {
    if ($SID -eq 'S-1-5-32-544') { return @{ Name='Administrators'; SID=@{ Value=$SID } } }
    if ($Name -eq 'Example') { return @{ Name=$Name; SID=@{ Value='S-1-5-21-1-2-3-999' } } }
}
function Get-LocalGroupMember($Group,$SID) {
    if ($SID -eq 'S-1-5-32-545') { return $local | Where-Object { $inUsers -contains $_.SID.Value } }
    if ($Group.Name -eq 'Example') { return @($job,$svc,$reserved,$script:member) }
    return $local | Where-Object { $_.Name -ne 'member01' }
}
function Read-GroupMembers { throw 'mock group unavailable' }
function Add-LocalGroupMember($SID,$Member) {
    $events.Add("add $SID $Member")
    if (-not $dropAdd) { $script:inUsers+=$Member }
}
function Remove-LocalGroupMember($Member) { $events.Add("demote $Member") }
function Remove-LocalUser { $events.Add('unexpected deletion') }
function Enable-LocalUser { $events.Add('unexpected enable') }
function New-LocalGroup { $events.Add('unexpected group') }
function Get-ADGroupMember($Identity) { if ($Identity -eq 'Domain Admins') { $local | Where-Object { $_.Name -ne 'member01' } } }
function Remove-ADGroupMember($Members) { $events.Add("demote $($Members.SamAccountName)") }
function Add-ADGroupMember { $events.Add('unexpected promotion') }
function Get-ADUser { $local }
function Remove-ADUser { $events.Add('unexpected deletion') }
function Enable-ADAccount { $events.Add('unexpected enable') }
function New-LocalUser { $events.Add('unexpected create') }
function New-ADUser { $events.Add('unexpected create') }
# Yes to everything except deletions, and except the changes the caller names.
$usedAccounts=@{ operator='is your sign-in account'; job='runs a task'; web='signs in for IIS'; svc='runs the service export'; Magistrate='is reserved' }
$unknownUse=''; $keepReason=''; $passwordsBlocked=$false; $journal='none'
$realChange=${function:Invoke-PasswordChange}   # put back before it is tested itself
function Invoke-PasswordChange($Name,$Existing) { $events.Add("$(if ($Existing) { 'reset' } else { 'create' }) $Name"); return $false }
function Said([scriptblock]$review) { return @(& $review 6>&1 | ForEach-Object { "$_" }) }
$reportOnly=$true; $events.Clear()
Invoke-LocalReview *> $null
Check (-not $questions.Count -and -not $events.Count) 'report-only mode asks no mutation questions'
$reportOnly=$false; $dropAdd=$true; $inUsers=@()
Invoke-LocalReview *> $null
Check (-not ($events -match '^demote') -and ($events -match '^add S-1-5-32-545')) 'unverified Users membership blocks demotion'
$dropAdd=$false; $events.Clear(); $questions.Clear(); $inUsers=@()
$out=Said { Invoke-LocalReview }
Check (-not ($questions -match "Delete.*'(Magistrate|svc|web|ilee|operator)'") -and ($questions -match "Delete.*'other'")) 'accounts of a service or web site, reserved, named in the list and own accounts are not offered for deletion'
Check (($questions -match "Delete.*'jsmith'") -and ($out -match 'Careful: jsmith looks like the missing README user john.smith')) 'an account that may be a renamed user is offered with a warning'
Check (-not ($questions -match 'Magistrate|operator') -and ($questions -match "Remove 'svc' from Administrators") -and ($out -match 'Careful: svc runs the service export')) 'an unlisted administrator that a service uses is offered, with a warning first'
Check (($out -match 'Magistrate is an administrator') -and ($out -match 'It is reserved')) 'a reserved administrator is named and not offered'
Check ($events.IndexOf("add S-1-5-32-545 $($ordinary.SID.Value)") -ge 0 -and $events.IndexOf("demote $($ordinary.SID.Value)") -gt $events.IndexOf("add S-1-5-32-545 $($ordinary.SID.Value)")) 'even unlisted retained user joins Users before demotion'
$keepReason='role list'; $questions.Clear()
Invoke-LocalReview *> $null
Check (-not ($questions -match 'Delete') -and ($questions -match "Remove 'other' from Administrators")) 'a role list holds back deletions only, administrators are still offered'
$keepReason=''; $unknownUse=' (NOT known: does a scheduled task use it?)'; $questions.Clear()
Invoke-LocalReview *> $null
Check ($questions -match "Delete.*'other' \(NOT known") 'an unreadable source is said in the question'
$unknownUse=''
# Guest and a domain user in Administrators, a needed README user, [group] sections
& {
    $guest=Account 'visitor' 501; $far=Account 'LAB\stranger' 901; $far.SID=@{ Value='S-1-5-21-9-9-9-901' }
    $dg=Account 'LAB\Domain Admins' 512; $dg.SID=@{ Value='S-1-5-21-9-9-9-512' }; $dg.ObjectClass='Group'
    $svc.Enabled=$false
    $local=@($op,$svc,$member,$guest)
    function Get-LocalGroupMember($Group,$SID) { if ($Group.Name -eq 'Administrators') { return @($op,$guest,$far,$dg) }; if ($Group.Name -eq 'Example') { return @($op,$svc,$script:member) }; return @($op,$svc,$script:member) }
    $list=Read-AccountList "[admins]`noperator`nsvc`n[users]`nmember01`n[group Example]`nmember01" $local.Name
    $admins=$list.Admins; $authorized=@($list.Admins)+@($list.Users); $groups=$list.Groups; $uncertain=@{}
    $questions.Clear(); $events.Clear(); $out=Said { Invoke-LocalReview }
    Check (($questions -match "Remove 'visitor' from Administrators") -and -not ($events -match "add S-1-5-32-545 $($guest.SID.Value)")) 'Guest in Administrators is offered, and not put into Users'
    Check (($questions -match "Remove 'LAB\\stranger' from Administrators") -and -not ($questions -match "Domain Admins")) 'a domain user is offered, a domain group is named only'
    Check (($questions -match "Add 'svc' to Administrators") -and ($events -match 'unexpected enable')) 'a README admin that a service uses is still enabled and made administrator'
    Check (($questions -match "Remove 'svc' from 'Example'") -and -not ($questions -match "operator' from 'Example'")) '[group] offers extra members with a warning, never you'
    $groups=[ordered]@{ Example=@() }; $list.EmptyGroups=@(); $questions.Clear(); Invoke-LocalReview *> $null
    Check (-not ($questions -match "from 'Example'")) 'an empty [group] section removes nobody'
    $list.EmptyGroups=@('Example'); $questions.Clear(); Invoke-LocalReview *> $null
    Check ($questions -match "Remove 'member01' from 'Example'") '[group] with none offers every member'
    $svc.Enabled=$true
    # an orphan in Users breaks the cmdlet, the ADSI list is used instead
    function Get-LocalGroupMember { throw 'cannot resolve' }
    function Get-LocalGroup { @{ Name='Users' } }
    function Read-GroupMembers { $ordinary }
    Check (Ensure-UsersMembership $ordinary.SID.Value) 'an account that no longer exists in Users does not block a demotion'
}
# A recovery file that fails stops only the passwords
& {
    function Invoke-PasswordChange($Name) { $events.Add("try $Name"); throw 'FAILED before create' }
    $events.Clear(); $out=Said { [void](Set-NewPassword 'a' $null); [void](Set-NewPassword 'b' $null) }
    Check (($events -join ',') -eq 'try a' -and ($out -match 'FAILED before create') -and ($out -match 'b NOT changed')) 'after a storage problem no more passwords are changed, and the review goes on'
}
$passwordsBlocked=$false
$adUsers=$local; $isDC=$true; $events.Clear(); $questions.Clear(); $groups=@{}
$uncertain=Get-UncertainNames $adUsers
$out=Said { Invoke-DomainReview }
Check (-not ($questions -match "Delete.*'(Magistrate|svc|web|ilee|operator)'") -and -not ($questions -match 'Magistrate|operator') -and
    ($events -contains 'demote other') -and ($events -contains 'demote svc') -and ($out -match 'Careful: svc')) 'domain: same rules for deletion and demotion'
foreach ($isDC in $true,$false) {
    foreach ($why in 'has a service principal name','runs the scheduled task Updater','is the default sign-in account') {
        $usedAccounts.other=$why; $questions.Clear(); $out=Said { if ($isDC) { Invoke-DomainReview } else { Invoke-LocalReview } }
        Check (($questions -match "Delete.*'other'") -and ($out -match "Careful: other $why")) "unlisted account that $why is offered with a warning (domain $isDC)"
    }
    $usedAccounts.other=$defaultSignIn; $uncertain.other='looks like the missing README user othr'; $questions.Clear(); $out=Said { if ($isDC) { Invoke-DomainReview } else { Invoke-LocalReview } }
    Check (($questions -match "Delete.*'other'") -and ($out -match "Careful: other is the default sign-in account; looks like the missing README user othr\.")) "both reasons are named before the deletion question (domain $isDC)"
    $uncertain.Remove('other')
    $usedAccounts.other='has a service principal name; runs the service x'; $questions.Clear(); if ($isDC) { Invoke-DomainReview *> $null } else { Invoke-LocalReview *> $null }
    Check (-not ($questions -match "Delete.*'other'")) "with a service behind it, it is not offered (domain $isDC)"
    $usedAccounts.Remove('other')
}
# Listed people who are disabled, or get enabled in this run, get a new password too
& {
    $ResetPasswords=$true; $groups=@{}; $ann=Account 'ann' 720; $ann.Enabled=$false; $local=@($op,$ann); $adUsers=$local
    $authorized=@('operator','ann'); $admins=@('operator'); $uncertain=@{}
    function Get-ADUser { $x=Account 'ann' 720; @($op,$x) }
    function Get-LocalUser { $local }
    function Invoke-PasswordChange($Name,$Existing) { $events.Add("reset $Name $($Existing.Enabled)"); return $true }
    foreach ($isDC in $true,$false) {
        $events.Clear(); if ($isDC) { Invoke-DomainReview *> $null } else { Invoke-LocalReview *> $null }
        Check (($events -match '^reset') -join ',' -eq "reset ann $isDC") "a listed person who was disabled gets a new password, from the current list (domain $isDC)"
    }
}
& {
    $ResetPasswords=$true
    $authorized=@($script:authorized)+@('web','svc','ilee')
    $accounts=$local
    foreach ($isDC in $true,$false) {
        $events.Clear()
        if ($isDC) { Invoke-DomainReview *> $null } else { Invoke-LocalReview *> $null }
        $usedAccounts.member01=$defaultSignIn; $events.Clear()
        $out=Said { if ($isDC) { Invoke-DomainReview } else { Invoke-LocalReview } }
        Check (($events -contains 'reset member01') -and ($out -match 'Careful: member01 is the default sign-in account. With')) "the default sign-in account gets a new password, with a warning (domain $isDC)"
        $usedAccounts.Remove('member01')
        $events=[Collections.Generic.List[string]]@($events | Where-Object { $_ -like 'reset *' })
        Check (($events -join ',') -eq 'reset member01') "bulk reset protects dependencies, operator, reserved and ambiguous accounts (domain $isDC)"
    }
}
$isDC=$false

# Dry-run, backup and policy refresh paths must not leak Winlogon values.
function Export-Clixml { }
function Remove-ItemProperty { }
$backup='.'; $want=[ordered]@{}; $undo=[Collections.Generic.List[object]]::new()
$log.Clear(); $DryRun=$true
Remove-RegValue 'mock' 'DefaultPassword'
$DryRun=$false
Remove-RegValue 'mock' 'DefaultPassword'
Repair-AfterPolicy
Check ($undo[0].Value -is [Security.SecureString] -and -not ($log -match 'synthetic-marker') -and
    $harden -notmatch 'Say .*\$\(\$wlKey.GetValue\(''DefaultPassword''') 'no Winlogon secret in dry run, policy refresh log or serialized plaintext'

${function:Invoke-PasswordChange}=$realChange

# The lines in the help, exactly as printed, with a real encrypted file in a temporary folder.
function Get-HelpLines { return [regex]::Match((((Get-Help "$PSScriptRoot\..\scripts\Users.ps1").description | ForEach-Object { $_.Text }) -join "`n"),'(?s)\$name = ''akim''.*?\$secret\)\.Password').Value }
& {
    $dir=Join-Path ([IO.Path]::GetTempPath()) "cp-help-$([guid]::NewGuid().ToString('N'))"; $was=$env:LOCALAPPDATA
    $null=[IO.Directory]::CreateDirectory($dir)
    try {
        $made=@{}; $isDC=$false; $uncertain=@{}; $changes=0
        function New-LocalUser($Name,$Password) { $a=Account $Name 730; $a.PasswordLastSet=Get-Date; $made[$Name]=@{ Account=$a; Text=[Net.NetworkCredential]::new('',$Password).Password }; return $a }
        function Set-LocalUser($SID,$Password) { $made.akim.Text=[Net.NetworkCredential]::new('',$Password).Password; if ($refuse) { throw 'no' }; $made.akim.Account=Account 'akim' 730; $made.akim.Account.PasswordLastSet=(Get-Date).AddMinutes(1); $made.akim.Account.Enabled=$false }
        function Get-LocalUser($Name) { $made[$Name].Account }
        $pwFile=Join-Path $dir 'CP-account-recovery-1.jsonl'
        $journal=Open-RecoveryFile $pwFile ([Security.Principal.WindowsIdentity]::GetCurrent().User)
        try {
            $null=Invoke-PasswordChange 'akim' $null 6>&1; $null=Invoke-PasswordChange 'bwong' $null 6>&1
            $before=Account 'akim' 730; $before.Enabled=$false
            $said=Invoke-PasswordChange 'akim' $before 6>&1; $good=$made.akim.Text
            $refuse=$true; $null=Invoke-PasswordChange 'akim' $before 6>&1
        } finally { $journal.Dispose() }
        $env:LOCALAPPDATA=$dir
        $lines=Get-HelpLines
        $printed=@((Get-Help "$PSScriptRoot\..\scripts\Users.ps1" -Full | Out-String -Width 80) -split '\r?\n' | ForEach-Object { $_.Trim() })
        $cut=@($lines -split '\r?\n' | Where-Object { $_.Trim() -notin $printed -or $_.TrimEnd().Length -gt 75 })
        Check (-not $cut.Count) "no line to paste wraps in a window 80 wide $cut"
        $shown=@(& ([scriptblock]::Create($lines)))
        Check ("$said" -cmatch '\bverified\b') 'a new password for a disabled account is verified'
        Check ($shown.Count -eq 1 -and $shown[0] -is [string] -and $shown[0] -ceq $good) 'the lines in the help show the last confirmed password of one account'
        $shown=& ([scriptblock]::Create(($lines -replace 'akim','bwong')))
        Check ($shown -ceq $made.bwong.Text) 'the same lines with another name show that password'
        # Pasted lines run one by one: after an error the next one still runs, with the variables from before
        $shown=@(& { foreach ($text in $lines,($lines -replace 'akim','nobody')) { foreach ($one in [scriptblock]::Create($text).Ast.EndBlock.Statements) { try { . ([scriptblock]::Create($one.Extent.Text)) } catch { } } } })
        Check ($shown[0] -ceq $good -and -not "$($shown[1..9])") 'pasted again for a name without a confirmed change they do not show the password from before'
        $shown=& ([scriptblock]::Create(($lines -replace "'verified'","'pending'")))
        Check ($shown -ceq $made.akim.Text -and $shown -cne $good) 'with pending they show the password that was tried last'
    } finally { $env:LOCALAPPDATA=$was; [IO.Directory]::Delete($dir,$true) }
}
# The last part of Users.ps1: an unused recovery file goes away, a used one stays
& {
    $end=$usersCode.Substring($usersCode.LastIndexOf("try {`n    if (`$isDC) { Invoke-DomainReview")) -split "`nif \(\`$Apply\)" | Select-Object -First 1
    function Invoke-LocalReview { }
    function Remove-Item($LiteralPath) { $events.Add("removed $LiteralPath") }
    $isDC=$false; $pwFile='file'
    foreach ($size in 0,10) {
        $events.Clear(); $journal=[pscustomobject]@{ Length=$size }; $journal | Add-Member ScriptMethod Dispose { $this.Length=99; $events.Add('closed') }
        & ([scriptblock]::Create($end))
        Check (($events -join ',') -eq $(if ($size) { 'closed' } else { 'closed,removed file' })) "recovery file of $size bytes: $(if ($size) { 'kept' } else { 'removed' })"
    }
}

# In-memory ACL only. Do not create files or look up real principals.
$ownerSid=[Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1234')
$acl=[Security.AccessControl.FileSecurity]::new()
$acl.SetOwner($ownerSid); $acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ownerSid,'FullControl','Allow'))
Check (-not (Throws { Confirm-RecoveryAcl $acl $ownerSid })) 'explicit owner-only ACL accepted'
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'))
Check ((Throws { Confirm-RecoveryAcl $acl $ownerSid }) -and $usersCode -match '(?s)CreateNew.*WriteThrough.*Confirm-RecoveryAcl \$actual \$Owner.*Open-RecoveryFile \$pwFile.*try \{\s+if \(\$isDC\) \{ Invoke-DomainReview') 'extra reader rejected, exclusive storage checked before review'
function MemoryJournal([int]$FailAt=0,[switch]$BadRead) {
    $j=[pscustomobject]@{ Position=0; Length=0; Writes=0; FailAt=$FailAt; BadRead=$BadRead; Bytes=[byte[]]@(); Flushed=$false }
    $j | Add-Member ScriptMethod Write {
        param($bytes,$start,$length)
        $this.Writes++
        if ($this.Writes -eq $this.FailAt) { throw 'synthetic-marker' }
        if ($this.Position -ne $this.Length) { throw 'overwriting pending record' }
        $this.Bytes += $bytes
        $this.Length += $length
        $this.Flushed = $false
    }
    $j | Add-Member ScriptMethod Flush { param($toDisk) $this.Flushed=$toDisk }
    $j | Add-Member ScriptMethod Read {
        param($bytes,$start,$length)
        if (-not $this.Flushed) { throw 'missing durable flush' }
        [Array]::Copy($this.Bytes,$this.Position,$bytes,$start,$length)
        if ($this.BadRead) { $bytes[0]=0 }
        $events.Add('read back')
        return $length
    }
    return $j
}
function Rows {
    [Text.Encoding]::UTF8.GetString($journal.Bytes) -split "`r`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json }
}
function New-StrongPassword {
    $pw=[Security.SecureString]::new()
    foreach ($ch in 'synthetic-marker'.ToCharArray()) { $pw.AppendChar($ch) }
    return $pw
}
function ConvertFrom-SecureString($SecureString) {
    if ($failProtect) { throw 'synthetic-marker' }
    return 'protected-placeholder'
}
function ConvertTo-SecureString($String) { if ($String -ne 'protected-placeholder') { throw 'bad ciphertext' }; New-StrongPassword }
function MockMutation($Password,$Kind) {
    if ($Password -isnot [Security.SecureString]) { throw 'expected secure input' }
    $events.Add($Kind)
    if ($refuse) { throw 'synthetic-marker' }
    return $readback
}
function Set-LocalUser($Password) { MockMutation $Password 'local-reset' }
function New-LocalUser($Password) { MockMutation $Password 'local-create' }
function Set-ADAccountPassword($NewPassword) { MockMutation $NewPassword 'domain-reset' }
function New-ADUser($AccountPassword) { MockMutation $AccountPassword 'domain-create' }
function Get-LocalUser { $readback }
function Get-ADUser { $readback }
function Capture-Change($before) {
    $output = & {
        try { [void](Invoke-PasswordChange 'example' $before) }
        catch { Write-Output $_.Exception.Message }
    } *>&1
    $all=$output -join ' '
    if ($all -match 'synthetic-marker|protected-placeholder' -or [Text.Encoding]::UTF8.GetString($journal.Bytes) -match 'synthetic-marker') {
        throw 'secret escaped into output or journal'
    }
    return $all
}
$pwFile='memory'; $original=Account 'example' 790; $readback=Account 'example' 790
$readback.PasswordLastSet=Get-Date
foreach ($isDC in $false,$true) {
    foreach ($create in $true,$false) {
        $kind = if ($isDC) { 'domain' } else { 'local' }
        if ($create) { $existing=$null; $kind+='-create' } else { $existing=$original; $kind+='-reset' }
        $changes=0; $events.Clear(); $uncertain=@{}
        $journal=MemoryJournal 1
        $out=Capture-Change $existing
        Check ($out -match 'FAILED before' -and -not $events.Count -and -not $changes) "$kind first write failure blocks mutation"
        $journal=MemoryJournal 2
        $out=Capture-Change $existing
        $rows=@(Rows)
        Check ($out -match 'FAILED.*pending' -and $changes -eq 0 -and $rows.Count -eq 1 -and $rows[0].status -eq 'pending' -and
            $rows[0].protected -eq 'protected-placeholder' -and ($events -join ',') -eq "read back,$kind") "$kind final write failure leaves pending recovery and no success"
        $journal=MemoryJournal; $events.Clear(); $refuse=$true
        $out=Capture-Change $existing
        $rows=@(Rows); $refuse=$false
        Check ($out -match 'FAILED' -and -not $changes -and $rows[1].status -eq 'failed' -and $uncertain.example) "$kind provider failure redacted and quarantined"
        $journal=MemoryJournal; $events.Clear(); $uncertain=@{}
        $out=Capture-Change $existing
        $rows=@(Rows)
        Check ($out -match 'verified' -and $changes -eq 1 -and $rows[0].status -eq 'pending' -and $rows[1].status -eq 'verified' -and
            $rows[0].id -eq $rows[1].id -and ($events -join ',') -eq "read back,$kind,read back") "$kind verified and counted only after both writes"
    }
}
$isDC=$false; $changes=0; $events.Clear(); $journal=MemoryJournal -BadRead
$out=Capture-Change $original
Check ($out -match 'FAILED before' -and ($events -join ',') -eq 'read back') 'damaged readback blocks reset'
$events.Clear(); $journal=MemoryJournal; $failProtect=$true
$out=Capture-Change $original
Check ($out -match 'FAILED before' -and -not $events.Count -and -not $journal.Length) 'protection failure redacted before storage or mutation'
$failProtect=$false; $readback=$original
$out=Capture-Change $original
Check ($out -match 'unverified' -and -not $changes -and @(Rows)[1].status -eq 'unverified') 'timestamp did not advance, no false reset success'
$journal=MemoryJournal 3; $readback=Account 'example' 790; $readback.PasswordLastSet=Get-Date
$events.Clear()
$null=Capture-Change $original
$out=Capture-Change $original
Check ($changes -eq 1 -and $out -match 'FAILED before' -and @(Rows).Count -eq 2 -and ($events -join ',') -eq 'read back,local-reset,read back') 'later failure leaves previous recovery intact and skips next mutation'
Write-Output "Passed $checks account safety checks"
