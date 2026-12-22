# Runs Harden.ps1's Defender block against a pretend Defender whose service is stopped, because
# the CI VM's own Defender only stops sometimes. Like the real one, the pretend Defender refuses
# every setting (error 0x800106ba) until its service runs, and needs a moment after it starts.
# Prints PASS/FAIL lines and exits 1 on any FAIL.
param([string]$Path = (Join-Path $PSScriptRoot '..\scripts\Harden.ps1'))
$ErrorActionPreference = 'Continue'
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Path), [ref]$null, [ref]$null)
$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Say','Step','Run' }, $true)
foreach ($f in $fns) { . ([scriptblock]::Create($f.Extent.Text)) }
# The block: every statement from "Step 'Microsoft Defender'" up to the next Step
$in = $false
$block = foreach ($s in $ast.EndBlock.Statements) {
    if ($s.Extent.Text -like 'Step *') { $in = $s.Extent.Text -like '*Microsoft Defender*' }
    if ($in) { $s.Extent.Text }
}
if (-not $block) { throw 'Defender block not found in Harden.ps1' }
$block = [scriptblock]::Create($block -join "`n")

# ---- pretend Defender (functions win over cmdlets of the same name)
function Remove-RegValue { }
function Set-Reg { }
function Start-Sleep { }
function Get-Service { [pscustomobject]@{ Name = 'WinDefend'; Status = $(if ($script:running) { 'Running' } else { 'Stopped' }) } }
function Start-Service { $script:running = $true; $script:busy = 3 }
function Test-Ready([string]$Name, $EA) {
    if ($script:running -and $script:busy -le 0) { return $true }
    if ($script:running) { $script:busy-- }
    # The real cmdlets ignore the script's own preference and only obey -ErrorAction
    if ($EA -notin 'SilentlyContinue','Ignore') { throw "$Name : Operation failed with the following error: 0x800106ba" }
    return $false
}
function Get-MpPreference { [CmdletBinding()] param() if (Test-Ready 'Get-MpPreference' $PSBoundParameters['ErrorAction']) { [pscustomobject]@{ ExclusionPath = 'C:\Users\Public'; ExclusionProcess = $null; ExclusionExtension = $null } } }
function Set-MpPreference {
    [CmdletBinding()] param($DisableRealtimeMonitoring, $DisableBehaviorMonitoring, $DisableIOAVProtection, $DisableScriptScanning, $PUAProtection, $MAPSReporting, $SubmitSamplesConsent)
    if (Test-Ready 'Set-MpPreference' $PSBoundParameters['ErrorAction']) { foreach ($k in $PSBoundParameters.Keys) { $script:set[$k] = $PSBoundParameters[$k] } }
}
function Add-MpPreference {
    [CmdletBinding()] param($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions)
    if (Test-Ready 'Add-MpPreference' $PSBoundParameters['ErrorAction']) { $script:set['ASR'] = @($AttackSurfaceReductionRules_Ids).Count }
}

$script:bad = 0
function Check([string]$what, $ok) { if ($ok) { "PASS $what" } else { "FAIL $what"; $script:bad = 1 } }
function Invoke-Block([bool]$Dry, [bool]$Running) {
    $script:DryRun = $Dry; $script:running = $Running; $script:busy = 0; $script:set = @{}; $script:crash = $null
    $script:log = New-Object System.Collections.Generic.List[string]
    try { . $block 6>$null } catch { $script:crash = "$_" }
}

foreach ($r in $false, $true) {
    $w = if ($r) { 'running' } else { 'stopped' }
    Invoke-Block $false $r
    Check "Defender $w at first: block does not crash" (-not $crash)
    Check "Defender $w at first: no step FAILED" (-not ($log -match 'FAILED'))
    Check "Defender $w at first: real-time protection turned on" ($set['DisableRealtimeMonitoring'] -eq $false)
    Check "Defender $w at first: cloud protection and 13 ASR rules set" ($set['MAPSReporting'] -eq 'Advanced' -and $set['ASR'] -eq 13)
    Check "Defender $w at first: exclusions are listed for review" ([bool]($log -match 'C:\\Users\\Public'))
    Invoke-Block $true $r
    Check "Defender $w, dry run: does not crash" (-not $crash)
    Check "Defender $w, dry run: changes nothing" ($set.Count -eq 0 -and $running -eq $r)
}
exit $script:bad
