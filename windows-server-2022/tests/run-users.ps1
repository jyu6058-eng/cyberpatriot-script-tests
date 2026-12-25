# Runs Users.ps1 non-interactively. Answers "y" (or "delete" for a user who is not in the README) only for the accounts this test planted (and "magistrate", to prove
# Users.ps1 never even asks about a scoring engine account),
# and "n" for anything else, so stock accounts on the CI image are reported but left alone.
param([switch]$Apply, [switch]$Roles)
if ($Roles) {
    # A README like Town of Salem's: it authorises people by role and names only the admins (as name:password). Nobody may be offered for deletion.
    "Authorized Administrators (user:password):`r`n`r`n${env:USERNAME}:Secret1 (YOU)`r`n`r`nmlee:Pa`$`$w0rd10`r`n`r`nCompetition Guidelines`r`n`r`nDo not remove any authorized users or their accounts." | Set-Content "$PSScriptRoot\users-roles.txt"
    function global:Read-Host { param([string]$Prompt) Write-Host "ASKED: $Prompt"; if ($Prompt -like 'Is this every*') { 'y' } elseif ($Prompt -match 'delete') { 'delete' } else { 'n' } }
    & "$PSScriptRoot\..\scripts\Users.ps1" -ListFile "$PSScriptRoot\users-roles.txt" -Apply
    if ($LASTEXITCODE -ne 0) { throw "A README with roles: exit code $LASTEXITCODE" }
    return
}
function global:Read-Host {
    param([string]$Prompt)
    $yes = ($Prompt -like 'Is this every*') -or ($Prompt -match "'(?:[^'\\]*\\)?(hacker|svc\$|akim|mlee|bwong|carol|magistrate|IME_USER|webuser)'") -or ($Prompt -like 'Give every authorized*')
    $say = if ($yes -and $Prompt -match 'delete = remove') { 'delete' } else { 'y' }
    Write-Host ("{0} -> {1}" -f $Prompt, $(if ($yes) { $say } else { 'n  (not a planted account, left alone)' })) -ForegroundColor DarkGray
    if ($yes) { $say } else { 'n' }
}
if ($Apply) { & "$PSScriptRoot\..\scripts\Users.ps1" -ListFile "$PSScriptRoot\users.txt" -Apply -ResetPasswords }
else        { & "$PSScriptRoot\..\scripts\Users.ps1" -ListFile "$PSScriptRoot\users.txt" }
if ($LASTEXITCODE -ne 0) { throw "Users failed or deferred, exit $LASTEXITCODE" }
