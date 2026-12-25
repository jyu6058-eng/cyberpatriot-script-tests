# Run inside this checkout. Only selected statements from the pinned baseline
# run, with synthetic input. No account, registry or task APIs are called.
$ErrorActionPreference = 'Stop'
$rev = 'b6a8a9786622d0e24af42a4bbe93361bef16625e'
$h = @(git -C $PSScriptRoot show "${rev}:scripts/Harden.ps1")
$u = @(git -C $PSScriptRoot show "${rev}:scripts/Users.ps1")
if ($h.Count -ne 678 -or $u.Count -ne 370) { throw 'Expected baseline not available' }
function Check($ok, $label) { if (-not $ok) { throw $label }; Write-Output "Reproduced: $label" }
function Get-Item { }
function Get-IisAccounts { @{} }
function Get-CimInstance { }
function Get-ScheduledTask {
    foreach ($id in 'job','S-1-5-21-1-2-3-700','alias@example.invalid','OTHER\sam') {
        [pscustomobject]@{ TaskName='Synthetic'; Principal=@{ UserId=$id; LogonType='Password' } }
    }
}
$meName='operator'; $meSid='S-1-5-21-1-2-3-600'
. ([scriptblock]::Create(($h[146..155] -join "`n")))
$usedAccounts = Get-UsedAccounts
Check ($usedAccounts.ContainsKey('job') -and $usedAccounts.ContainsKey('sam') -and
    -not $usedAccounts.ContainsKey('S-1-5-21-1-2-3-700') -and $usedAccounts.ContainsKey('alias@example.invalid')) 'Harden misses SID, keeps raw UPN and drops foreign qualifier'
$svcUsers=@{}; $iisUsers=@{}; $appUserRx='^program$'
. ([scriptblock]::Create($u[139]))
Check (-not (Get-AppUse 'job')) 'Users misses password-backed job'
$expired = @{ job=$false; operator=$true }
function Test-PasswordExpired($name) { $expired[$name] }
$usedAccounts = @{ job='task'; operator='pre-expired' }
function Run { $script:repairs++ }
$script:repairs=0
. ([scriptblock]::Create($h[165]))
$expired.job=$true # age enforcement, then interruption before the final loop
. ([scriptblock]::Create($h[165]))
. ([scriptblock]::Create(($h[661..671] -join "`n")))
Check ($expiredBefore -contains 'job' -and $script:repairs -eq 0) 'interruption and retry miss newly expired dependency'
function Out-File { throw 'synthetic storage failure' }
. ([scriptblock]::Create(($u[151..158] -join "`n")))
$marker='synthetic-marker'
$changes=0
$captured = & { if (Try-Change { $script:mutated=$true } 'changed') { Save-Password 'job' $marker } } *>&1
Check ($script:mutated -and $changes -eq 1 -and "$captured" -match 'changed' -and "$captured" -match $marker) 'post-change write failure leaks marker and still counts success'
function Test-List($listText) {
    . ([scriptblock]::Create((($u[58..61] + $u[65..102]) -join "`n"))) 6>$null
    return @{ Admins=$admins; ReportOnly=$reportOnly }
}
$role = Test-List "[admins]`nlead`n[users]`nAll employees"
$heading = Test-List "[admins]`nlead`nAuthorized Users on this server`nmember"
Check (-not $role.ReportOnly -and $heading.Admins -contains 'member') 'role-only authorization enables deletion and ambiguous heading promotes standard users'

# Decline deletion and simulate successful demotion. Run never executes a
# provider command, it records which flags would have been changed.
$local=@()
foreach ($n in 'Magistrate','mr.stevenson','job','retained') {
    $local+=[pscustomobject]@{Name=$n;SID=@{Value="S-1-5-21-1-2-3-80$($local.Count)"};Enabled=$true;PrincipalSource='Local';ObjectClass='User'}
}
$adminMembers=$local; $admins=@('operator','stanley.stevenson'); $users=@('regular')
$listText=($admins+$users) -join "`n"; $authorized=$admins+$users
$reportOnly=$false; $deleted=[Collections.Generic.HashSet[string]]::new()
$skipRid='-(500|501|502|503|504)$'
$questions=[Collections.Generic.List[string]]::new()
$commands=[Collections.Generic.List[string]]::new()
function Ask($q) { $questions.Add($q); return ($q -like '*Remove*') }
function Remove-LocalUser { throw 'unexpected deletion' }
function Remove-LocalGroupMember { $commands.Add('remove') }
function Add-LocalGroupMember { $commands.Add('add') }
function Get-LocalUser { $local }
function Run($what) { $commands.Add($what) }
. ([scriptblock]::Create(($u[108..110] -join "`n")))
& ([scriptblock]::Create(($u[180..189] -join "`n"))) 6>$null
& ([scriptblock]::Create(($u[209..224] -join "`n"))) 6>$null
Check (($questions -match 'Delete.*Magistrate') -and ($questions -match 'Delete.*mr.stevenson') -and ($questions -match 'Remove.*job')) 'reserved, renamed and task accounts have unsafe offers'
Check ($commands.Count -eq 4 -and $commands -notcontains 'add') 'unlisted retained admins demoted without fallback membership'
. ([scriptblock]::Create(($h[622..629] -join "`n")))
Check (($commands -match 'Magistrate') -and $h[288] -match 'secedit /configure' -and $h[627] -match 'passwordreq:yes') 'reserved flag writes and blank-password flag ordering after policy (provider refusal not tested)'
