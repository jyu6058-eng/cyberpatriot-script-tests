# Run in a fresh Windows PowerShell process. Only load specific functions by
# name. Never invoke a script entry point. Account providers below are fakes.
# A random test secret goes through real Windows DPAPI in a temporary file.
$ErrorActionPreference = 'Stop'
$checks = 0
function Check($ok, $message) {
    if (-not $ok) { throw "FAIL $message" }
    $script:checks++
    Write-Output "PASS $message"
}
function Read-Functions($file) {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($file,[ref]$null,[ref]$errors)
    if ($errors) { throw "Could not parse $file" }
    $map = @{}
    foreach ($fn in $tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }) {
        if ($map.ContainsKey($fn.Name)) { throw "Duplicate function $($fn.Name)" }
        $map[$fn.Name] = $fn.Extent.Text.Replace("`r",'')
    }
    return $map
}
$file = "$PSScriptRoot\..\windows-server-2022\scripts\Users.ps1"
$general = Read-Functions "$PSScriptRoot\..\scripts\Users.ps1"
$server = Read-Functions $file
foreach ($name in 'Test-ReservedAccount','Read-IisAccounts','Get-IisAccounts','Get-AccountDependencies','Get-AccountUse',
    'Read-AccountList','Get-KeepReason','In-List','In-ReadmeText','Read-AdUsers','Ask','New-StrongPassword',
    'Open-RecoveryFile','Confirm-RecoveryAcl','Write-RecoveryRecord','Invoke-PasswordChange','Set-NewPassword',
    'Read-GroupMembers','Test-InUsers','Ensure-UsersMembership') {
    Check ($server[$name] -and $server[$name] -ceq $general[$name]) "shares tested $name"
}
$source = [IO.File]::ReadAllText($file)
Check ($source -notmatch 'CP-new-passwords|AsPlainText|Out-File|Get-Random|OfferAll|yesToRest') 'no plaintext output or bulk approval'
Check ($source -match '(?s)if \(\$Apply -and -not \$reportOnly\).*Open-RecoveryFile.*finally \{\s*if \(\$journal\).*Dispose\(\)') 'journal opened for apply only and closed on exit'
Check ($source -match 'if \(\$created.Count\) \{ \$local = @\(Get-LocalUser' -and $source -match 'if \(\$created.Count\) \{ \$adUsers = @\(Read-AdUsers') 'refresh memberships after creation'
Check ($source -match '(?s)Ensure-UsersMembership \$m.SID.Value\)\) \{ \$script:failed\+\+; continue \}.*?Remove-LocalGroupMember') 'membership first, then demotion'
foreach ($name in 'Get-AppUse','Ask','Read-AccountList','Get-KeepReason','Invoke-ServerResets','New-StrongPassword',
    'Open-RecoveryFile','Confirm-RecoveryAcl','Write-RecoveryRecord','Invoke-PasswordChange','Set-NewPassword') {
    . ([scriptblock]::Create($server[$name]))
}
function FakeAccount($name,$rid) {
    [pscustomobject]@{ Name=$name; SamAccountName=$name; SID=@{Value="S-1-5-21-1-2-3-$rid"}
        Enabled=$true; PasswordLastSet=[datetime]'2020-01-01' }
}
function Read-Host($Prompt) { $script:asked += $Prompt; return $reply }
function Record-Call($kind,$sid,$secret) {
    if ($secret -isnot [Security.SecureString] -or -not $secret.IsReadOnly()) { throw 'Expected a protected password' }
    $script:actions += "$kind $sid"
    $script:after = FakeAccount 'allowed' 901
    $script:after.PasswordLastSet = [datetime]'2021-01-01'
}
function Set-LocalUser($SID,$Password) { Record-Call local $SID $Password }
function Set-ADAccountPassword($Identity,[switch]$Reset,$NewPassword) {
    if (-not $Reset) { throw 'Missing reset flag' }
    Record-Call domain $Identity $NewPassword
}
function Get-LocalUser($Name) { if ($Name -eq 'allowed') { $after } }
function Get-ADUser($Identity,$Properties) { if ($Identity -eq 'allowed') { $after } }
function New-LocalUser { throw 'Unexpected local creation' }
function New-ADUser { throw 'Unexpected AD creation' }
$reply='all'; $asked=@(); $Apply=$true; $reportOnly=$false
Check (-not (Ask 'delete one?')) 'all is never consent'
$reply='yes'; $reportOnly=$true
Check (-not (Ask 'create one?')) 'report-only cannot create accounts'
$list = Read-AccountList "[admins]`noperator`n[users]`nAll employees`nallowed" @('operator','allowed')
Check ([bool](Get-KeepReason $list @('operator','allowed'))) 'role list prevents deletion'
$list = Read-AccountList "[admins]`noperator`n[users]`nnone"
Check (-not (Get-KeepReason $list @('operator'))) 'explicit none distinguished from a missing list'
$blank = [IO.File]::ReadAllText("$PSScriptRoot\..\cp-practice-playbook\examples\users.example.txt")
$list = Read-AccountList $blank
Check (-not $list.Admins.Count -and -not $list.Users.Count -and -not $list.None) 'unfilled template cannot authorize changes'
$helpText = ((Get-Help $file).description | ForEach-Object { $_.Text }) -join "`n"
$snippet = [regex]::Match($helpText,'(?s)\$secret = \$null.*?ConvertTo-SecureString -String \$rows\[0\]\.protected\s*\}').Value
$printed = @((Get-Help $file -Full | Out-String -Width 80) -split '\r?\n' | ForEach-Object { $_.Trim() })
$broken = @($snippet -split '\r?\n' | Where-Object { $_.Trim() -notin $printed })
Check ($snippet -and -not $broken.Count) 'recovery steps fit an 80-column PowerShell help window'
function Read-TestRecovery([string]$which) {
    function Read-Host($Prompt) {
        if ($Prompt -eq 'Account name') { return $which }
        if ($Prompt -eq 'Full recovery file path') { return $pwFile }
        throw 'Unexpected help prompt'
    }
    . ([scriptblock]::Create($snippet))
    return $secret
}
$reportOnly=$false
$skipRid='-(500|501|502|503|504)$'; $engineUserRx='^(magistrate|aeacus|cyberpatriot|ccsclient)$'
$me='operator'; $meSid='S-1-5-21-1-2-3-911'
$usedAccounts=@{task='runs a scheduled task'; svc='runs a service'; web='serves a site'; app='has a service principal name'}
$uncertain=@{unclear='had an uncertain outcome'}
$created=@('newlymade')
$candidates=@(FakeAccount allowed 901; FakeAccount operator 902; FakeAccount renamed 911; FakeAccount guest 501
    FakeAccount svc 903; FakeAccount task 904; FakeAccount web 905; FakeAccount app 906
    FakeAccount unclear 907; FakeAccount newlymade 908; FakeAccount magistrate 909; FakeAccount outsider 910)
$authorized=@($candidates.Name | Where-Object { $_ -ne 'outsider' })
$actions=@(); $changes=0; $failed=0; $passwordsBlocked=$false; $pwFileShown=$false
$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
foreach ($isDC in $false,$true) {
    $kind=if ($isDC) { 'domain' } else { 'local' }
    $sample=$candidates
    if ($isDC) { $sample+=FakeAccount 'trust$' 951; $authorized+='trust$' }
    $asked=@(); $actions=@(); $accountGaps=@(); $Apply=$false; $ResetPasswords=$true
    $null=Invoke-ServerResets $sample 6>&1
    Check (-not $asked.Count -and -not $actions.Count) "$kind dry run has no prompt or reset"
    $Apply=$true; $ResetPasswords=$false
    $null=Invoke-ServerResets $sample 6>&1
    Check (-not $asked.Count -and -not $actions.Count) "$kind apply alone cannot reset"
    $ResetPasswords=$true; $accountGaps=@('a scheduled task')
    $null=Invoke-ServerResets $sample 6>&1
    Check (-not $asked.Count -and -not $actions.Count) "$kind dependency gap blocks resets"
    $accountGaps=@(); $reply='n'
    $null=Invoke-ServerResets $sample 6>&1
    Check ($asked.Count -eq 1 -and $asked[0] -match "'allowed'" -and -not $actions.Count) "$kind only one eligible name, decline respected"
    $asked=@(); $reply='yes'
    $pwFile=Join-Path ([IO.Path]::GetTempPath()) ("cp-server-test-{0}.jsonl" -f [guid]::NewGuid().ToString('N'))
    $journal=Open-RecoveryFile $pwFile $owner
    try {
        try {
            $out=Invoke-ServerResets $sample 6>&1 | Out-String
        } finally { $journal.Dispose() }
        Check ($actions.Count -eq 1 -and $actions[0] -eq "$kind S-1-5-21-1-2-3-901" -and $asked.Count -eq 1) "$kind reset targets the approved SID"
        $rows=@(Get-Content -LiteralPath $pwFile -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
        Check ($rows.Count -eq 2 -and $rows[0].status -eq 'pending' -and $rows[1].status -eq 'verified' -and
            $rows[0].id -ceq $rows[1].id -and $rows[0].protected -and -not $rows[1].protected -and
            -not $out.Contains($rows[0].protected)) "$kind journal pairs a private entry with the verified result"
        $recovered=ConvertTo-SecureString -String $rows[0].protected
        try { Check ($recovered.Length -eq 24) "$kind same-profile protected recovery" } finally { $recovered.Dispose() }
        $blocked=$false
        try { $other=Open-RecoveryFile $pwFile $owner; $other.Dispose() } catch { $blocked=$true }
        Check ($blocked -and (Get-Item -LiteralPath $pwFile).Length) "$kind existing recovery file cannot be overwritten"
        $test = Read-TestRecovery allowed
        try { Check ($test -is [Security.SecureString] -and $test.Length -eq 24) "$kind help returns only a protected value" }
        finally { $test.Dispose() }
        $blocked=$false
        try { $null=Read-TestRecovery wrong } catch { $blocked=$true }
        Check $blocked "$kind recovery rejects an unknown account"
        $pending = $rows[0] | ConvertTo-Json -Compress
        [IO.File]::WriteAllText($pwFile,$pending)
        $blocked=$false
        try { $null=Read-TestRecovery allowed } catch { $blocked=$true }
        Check $blocked "$kind recovery rejects an interrupted operation"
    } finally { Remove-Item -LiteralPath $pwFile -Force }
}
Check ($failed -eq 0 -and $changes -eq 2) 'verified counts only'
$actions=@(); $asked=@(); $passwordsBlocked=$true
$null=Invoke-ServerResets $sample 6>&1
Check (-not $actions.Count -and $failed -eq 1) 'blocked journal prevents provider call and counts failure'

# Exercise both complete review functions in a child scope. Stub every
# provider in those functions. A new command must be reviewed before testing.
& {
    $names = 'Invoke-ServerLocalReview','Invoke-ServerDomainReview','Change','Show-Unlisted','Get-LookAlike','In-List','In-ReadmeText'
    $providers = 'Add-LocalGroupMember','Enable-LocalUser','Ensure-UsersMembership','Get-LocalGroup','Get-LocalGroupMember',
        'Get-LocalUser','net','Read-GroupMembers','Remove-LocalGroupMember','Remove-LocalUser','Set-NewPassword',
        'Add-ADGroupMember','Enable-ADAccount','Get-ADDomain','Get-ADGroup','Get-ADGroupMember','Get-ADUser',
        'Read-AdUsers','Remove-ADGroupMember','Remove-ADUser','Set-ADUser'
    $allowed = $names + $providers + @('Ask','Get-AppUse','Get-Sam','Invoke-ServerResets','Out-Null','Select-Object','Where-Object','Write-Host')
    foreach ($name in $names) {
        $body = [scriptblock]::Create($server[$name])
        if ($name -like 'Invoke-Server*Review') {
            $cmds = $body.Ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true)
            foreach ($cmd in $cmds) {
                if ($cmd.GetCommandName() -notin $allowed) { throw "Review unexpected command in $name" }
            }
        }
        . $body
    }
    $script:unexpected = 0
    foreach ($provider in $providers) {
        Set-Item -LiteralPath "Function:\$provider" -Value { $script:unexpected++; throw 'Unexpected provider call' }
    }
    function Get-LocalGroup($SID) { if ($SID -eq 'S-1-5-32-544') { 'Admins' } }
    function Get-LocalGroupMember { $operator }
    function Get-ADGroupMember($Identity) { if ($Identity -eq 'Domain Admins') { $operator } }
    $operator = FakeAccount operator 911
    $operator | Add-Member NoteProperty ObjectClass 'User'
    $local = @($operator; FakeAccount allowed 901; FakeAccount unlisted 981; FakeAccount svc 982; FakeAccount web 983
        FakeAccount task 984; FakeAccount magistrate 985; FakeAccount guest 501)
    $adUsers = $local + @(FakeAccount 'trust$' 986)
    $list = Read-AccountList "[admins]`noperator`n[users]`nallowed" @('operator','allowed')
    $admins = $list.Admins; $users = $list.Users; $authorized = @($admins) + @($users)
    $scope = [scriptblock]::Create([regex]::Match($source,'(?s)\$reportOnly = -not \(\$accounts.*?\r?\n\}\)').Value)
    $deleted = New-Object 'System.Collections.Generic.HashSet[string]'
    $created = @(); $listFailed=$false; $ResetPasswords=$false; $reply='n'
    foreach ($isDC in $false,$true) {
        $kind=if ($isDC) { 'domain' } else { 'local' }
        $accounts=if ($isDC) { $adUsers } else { $local }
        $review=if ($isDC) { 'Invoke-ServerDomainReview' } else { 'Invoke-ServerLocalReview' }
        $Apply=$true; $keepReason=''; $operator.Enabled=$false
        . $scope
        $script:asked=@(); $null=& $review 6>&1
        Check ($reportOnly -and -not $asked.Count) "$kind disabled administrator alone cannot authorize edits"
        $operator.Enabled=$true
        . $scope
        $Apply=$false
        $script:asked=@(); $out=& $review 6>&1 | Out-String
        Check (-not $reportOnly -and -not $asked.Count -and $out.Contains('unlisted')) "$kind preview lists findings without prompting"
        $Apply=$true; $keepReason='roles'
        $script:asked=@(); $null=& $review 6>&1
        Check (-not $asked.Count) "$kind role-based list suppresses deletion"
        $keepReason=''
        $script:asked=@(); $null=& $review 6>&1
        Check ($asked.Count -eq 1 -and $asked[0] -like " *Delete *'unlisted'*") "$kind only an eligible unlisted user is proposed"
    }
    Check ($unexpected -eq 0) 'no underlying mutation is attempted after a declined or blocked review'
    $script:changes=0; $script:failed=0
    $null=Change 'example' { throw 'synthetic provider error' } { $true } 6>&1
    Check ($failed -eq 1 -and $changes -eq 0) 'provider failure cannot be reported as a success'
}
Write-Output "$checks passed"
