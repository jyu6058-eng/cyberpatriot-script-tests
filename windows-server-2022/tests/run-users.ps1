# Runs Users.ps1 non-interactively. Answers "y" only for the accounts this test planted (and "magistrate", to prove
# Users.ps1 never even asks about a scoring engine account),
# and "n" for anything else, so stock accounts on the CI image are reported but left alone.
param([switch]$Apply, [switch]$Roles)
if ($Roles) {
    # A README like Town of Salem's: it authorises people by role and names only the admins (as name:password). Nobody may be offered for deletion.
    "Authorized Administrators (user:password):`r`n`r`n${env:USERNAME}:Secret1 (YOU)`r`n`r`nmlee:Pa`$`$w0rd10`r`n`r`nCompetition Guidelines`r`n`r`nDo not remove any authorized users or their accounts." | Set-Content "$PSScriptRoot\users-roles.txt"
    function global:Read-Host { param([string]$Prompt) Write-Host "ASKED: $Prompt"; if ($Prompt -match 'Delete') { 'y' } else { 'n' } }
    & "$PSScriptRoot\..\scripts\Users.ps1" -ListFile "$PSScriptRoot\users-roles.txt" -Apply
    return
}
function global:Read-Host {
    param([string]$Prompt)
    $yes = ($Prompt -match "'(?:[^'\\]*\\)?(hacker|svc\$|akim|mlee|bwong|carol|magistrate|IME_USER|webuser)'") -or ($Prompt -like 'Give every authorized*')
    Write-Host ("{0} -> {1}" -f $Prompt, $(if ($yes) { 'y' } else { 'n  (not a planted account, left alone)' })) -ForegroundColor DarkGray
    if ($yes) { 'y' } else { 'n' }
}
if ($Apply) { & "$PSScriptRoot\..\scripts\Users.ps1" -ListFile "$PSScriptRoot\users.txt" -Apply -ResetPasswords }
else        { & "$PSScriptRoot\..\scripts\Users.ps1" -ListFile "$PSScriptRoot\users.txt" }
