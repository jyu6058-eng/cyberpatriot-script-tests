# Offline contract tests: how the tests, the workflows and the README call the scripts. Nothing is run.
$ErrorActionPreference = 'Stop'
$script:passed = 0
function Assert-Result($ok, $label) {
    if (-not $ok) { throw "FAIL: $label" }
    $script:passed++
}
function Get-Tree([string]$relative) {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $relative),[ref]$null,[ref]$errors)
    if ($errors) { throw "$relative parse failed" }
    return $tree
}
function Select-Definitions($tree,$names) {
    foreach ($name in $names) {
        $def = @($tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name })
        if ($def.Count -ne 1) { throw "Missing helper $name" }
        $def[0].Extent.Text
    }
}
$caller = Get-Tree 'run-update.ps1'
foreach ($def in Select-Definitions $caller @('Has','Test-UpdateCall')) { . ([scriptblock]::Create($def)) }
Assert-Result (Test-UpdateCall update-preview 0 @('PREVIEW ONLY: 1 available')) 'healthy preview'
Assert-Result (Test-UpdateCall update-policy 1 @('PREVIEW ONLY: could not check 1')) 'deliberately blocked preview'
Assert-Result (Test-UpdateCall update-preview 1 @('the service BITS is Disabled','PREVIEW ONLY: could not check 1')) 'disabled service fixture'
Assert-Result (Test-UpdateCall update-preview 1 @('  [!] the policy DisableWindowsUpdateAccess blocks Windows Update','PREVIEW ONLY: could not check 1')) 'blocking policy fixture'
Assert-Result (-not (Test-UpdateCall update-preview 1 @('PREVIEW ONLY: could not check 1'))) 'a failed check without a reason is not expected'
Assert-Result (-not (Test-UpdateCall update-policy 0 @('PREVIEW ONLY: 0 available'))) 'blocked fixture must fail closed'
Assert-Result (Test-UpdateCall update-no 0 @('DONE: 0 updated, 0 failed. 1 declined')) 'declined'
Assert-Result (Test-UpdateCall update-again 0 @('DONE: 0 updated, 0 failed. Windows checks skipped')) 'explicit skip'
foreach ($label in 'partial','timeout','incomplete','installation failed') {
    Assert-Result (-not (Test-UpdateCall update-apply 1 @("DONE: $label"))) "reject $label"
}
Assert-Result (-not (Test-UpdateCall update-apply 0 @())) 'missing summary'
Assert-Result (Test-UpdateCall update-apply 1 @('DONE: 2 updated, 1 failed')) 'the program that is open must show in the exit code'
Assert-Result (-not (Test-UpdateCall update-apply 0 @('DONE: 2 updated, 1 failed'))) 'a failed update must not end with 0'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$wf = [IO.File]::ReadAllText("$root\.github\workflows\windows-server-2022-test.yml")
$steps = [regex]::Matches(($wf -replace "`r",'') + "`n", '(?m)^        run: \|\n((?:^          .*\n|^\n)+)')
Assert-Result ($steps.Count -ge 10) 'workflow steps found'
foreach ($step in $steps) {
    $err = $null
    [void][Management.Automation.Language.Parser]::ParseInput(($step.Groups[1].Value -replace '(?m)^          ',''),[ref]$null,[ref]$err)
    if ($err) { throw "Invalid workflow PowerShell: $err" }
}
Assert-Result ($wf -match 'harden-held\.txt' -and $wf -match 'held\.json' -and $wf -match 'codes\.txt') 'the workflow records the held run and the exit codes'
foreach ($f in Get-ChildItem $PSScriptRoot -Filter 'mock-*.ps1') { Assert-Result ($wf -match 'mock-\*\.ps1') "$($f.Name) runs on GitHub" }

# Every documented or automated call uses parameters that exist, and a call without a person never waits for one
$callers = @("$root\windows-server-2022\README.md", "$root\.github\workflows\windows-server-2022-test.yml") + @(Get-ChildItem $PSScriptRoot -Filter 'run-*.ps1' | ForEach-Object { $_.FullName })
$callCount = 0
foreach ($name in 'Harden','Users','Cleanup','Audit','Update') {
    $known = @((Get-Tree "..\scripts\$name.ps1").ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    foreach ($file in $callers) {
        foreach ($line in [IO.File]::ReadAllLines($file)) {
            if ($line -match 'Get-Content') { continue }
            foreach ($m in [regex]::Matches($line, "\\$name\.ps1`"?((?: +-[A-Za-z]\w*(?: +(?![-|&>])(?:'[^']*'|`"[^`"]*`"|[\w.:\\$,]+))?)*)")) {
                $callCount++
                foreach ($p in [regex]::Matches(($m.Groups[1].Value -replace "'[^']*'|`"[^`"]*`"", 'x'), '(?<= )-([A-Za-z]\w*)')) { Assert-Result ($known -contains $p.Groups[1].Value) "$([IO.Path]::GetFileName($file)): $name.ps1 has no -$($p.Groups[1].Value)" }
                if ($name -eq 'Harden' -and $file -notlike '*.md') { Assert-Result ($m.Groups[1].Value -match '-DryRun|-ReviewedRequirements') "a run without a person must not wait for an answer: $($line.Trim())" }
            }
        }
    }
}
Assert-Result ($callCount -ge 15) "calls found: $callCount"
"PASS mock-contract: $script:passed checks"
