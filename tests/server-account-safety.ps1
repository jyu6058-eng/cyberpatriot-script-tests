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
    } finally { Remove-Item -LiteralPath $pwFile -Force }
}
Check ($failed -eq 0 -and $changes -eq 2) 'verified counts only'
$actions=@(); $asked=@(); $passwordsBlocked=$true
$null=Invoke-ServerResets $sample 6>&1
Check (-not $actions.Count -and $failed -eq 1) 'blocked journal prevents provider call and counts failure'
Write-Output "$checks passed"
