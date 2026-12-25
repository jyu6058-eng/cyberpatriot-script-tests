# Only synthetic files beneath a new tests folder. Never invoke a production script,
# a registry provider, a network client or a system configuration cmdlet.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\scripts\Harden.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
if ($errors) { throw ($errors -join ' ') }
foreach ($name in 'Save-Old','Read-PolEntries','Write-PolEntries','Repair-PolFile','Get-StricterValue','New-IdentityIndex','Add-Identity','Get-IisAccounts') {
    $def = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name })
    if ($def.Count -ne 1) { throw "Cannot load $name" }
    . ([scriptblock]::Create($def[0].Extent.Text))
}
$script:count = 0
function Assert-Case($ok,$why) { if (-not $ok) { throw $why }; $script:count++ }
function Say { }
function Get-Service { throw 'Unexpected service lookup' }
$folder = Join-Path $PSScriptRoot ("synthetic-" + [guid]::NewGuid())
$backup = [IO.Directory]::CreateDirectory($folder).FullName
$script:before = [ordered]@{}
$policy = Join-Path $folder 'synthetic.pol'
try {
    # A second write takes File.Replace's backup argument. Windows PowerShell
    # coerces a plain $null to an invalid empty path on this overload.
    Save-Old $null 'synthetic' 'new'
    $fake = [pscustomobject]@{}
    $fake | Add-Member ScriptMethod GetValueNames { @('original','DefaultPassword') }
    $fake | Add-Member ScriptMethod GetValueKind { 'String' }
    $fake | Add-Member ScriptMethod GetValue { if ($args[0] -eq 'DefaultPassword') { 'fictional-marker-only' } else { 'prior' } }
    Save-Old $fake 'synthetic' 'original'
    Save-Old $null 'synthetic' 'original'
    Save-Old $fake 'synthetic' 'DefaultPassword'
    $journal = Join-Path $folder 'registry-before.xml'
    $entries = @(Import-Clixml -LiteralPath $journal)
    Assert-Case ($entries.Count -eq 3) 'Latest journal did not preserve earlier entries'
    Assert-Case (-not $entries[0].Kind -and $entries[1].Value -ceq 'prior') 'Missing or overwritten original state'
    Assert-Case ($entries[2].Value -is [Security.SecureString] -and $entries[2].Value.Length -gt 0) 'Secure entry did not round-trip'
    Assert-Case (-not ([IO.File]::ReadAllText($journal).Contains('fictional-marker-only'))) 'Journal exposed marker'
    $script:Desired = @{'machine\lab\strict' = @(1,'DWord'); 'machine\lab\LDAPClientIntegrity' = @(1,'DWord')}
    $script:Undesired = @{'machine\lab\old'='old'}
    $records = foreach ($n in 'strict','old','**del.strict','unrelated','LDAPClientIntegrity') {
        [pscustomobject]@{Key='lab';Name=$n;Type=4;Data=[BitConverter]::GetBytes([int]$(if ($n -eq 'LDAPClientIntegrity') { 2 } else { 0 }))}
    }
    [IO.File]::WriteAllText($policy,'placeholder')
    Write-PolEntries $policy $records
    $initial = [Convert]::ToBase64String([IO.File]::ReadAllBytes($policy))
    $DryRun = $true
    $plan = @(Repair-PolFile $policy)
    Assert-Case ($plan.Count -eq 3 -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($policy)) -ceq $initial) 'Preview wrote the policy or missed a conflict'
    $DryRun = $false
    $result = @(Repair-PolFile $policy)
    $now = Read-PolEntries $policy
    Assert-Case ($result.Count -eq 3 -and $now.Count -eq 3) 'Expected only two removals and one edit'
    Assert-Case ($now[0].Name -eq 'strict' -and [BitConverter]::ToUInt32($now[0].Data,0) -eq 1) 'Required policy not repaired'
    Assert-Case ($now[1].Name -eq 'unrelated' -and [BitConverter]::ToUInt32($now[2].Data,0) -eq 2) 'Unrelated or stronger policy changed'
    Assert-Case (-not @(Repair-PolFile $policy).Count) 'Second pass changed already compliant policy'
    [IO.File]::WriteAllText($policy,'malformed')
    try { Repair-PolFile $policy; throw 'accepted' } catch { Assert-Case ("$_" -match 'Invalid policy') 'A malformed file was accepted' }
    Assert-Case ([IO.File]::ReadAllText($policy) -ceq 'malformed') 'A malformed file was overwritten'

    # In this test only, redirect the XML reader's literal path in its function AST.
    # Never modify environment variables, IIS or real applicationHost.config.
    $xmlPath = Join-Path $folder 'synthetic.xml'
    $xmlDef = ($ast.EndBlock.Statements | Where-Object { $_.Name -eq 'Get-IisAccounts' }).Extent.Text
    $redirected = $xmlDef.Replace('"$env:windir\System32\inetsrv\config\applicationHost.config"','$xmlPath')
    if ($redirected -eq $xmlDef -or $redirected -match 'env:windir') { throw 'XML isolation guard failed.' }
    . ([scriptblock]::Create($redirected))
    $identityIndex = @{'SITE\visitor'='visitor'; 'pool@site.example'='pool'}
    [IO.File]::WriteAllText($xmlPath, "<configuration><location path='Shop'><anonymousAuthentication`n userName='SITE\visitor'/></location><processModel userName='pool@site.example'/></configuration>")
    $found = Get-IisAccounts
    Assert-Case ($found.Count -eq 2 -and $found.visitor -match 'Shop' -and $found.pool -eq 'IIS') 'Multiline site or pool principal missing'
    [IO.File]::WriteAllText($xmlPath, "<configuration><sites configSource='external.xml'/></configuration>")
    try { Get-IisAccounts; throw 'accepted' } catch { Assert-Case ("$_" -match 'external IIS') 'External identity source silently ignored' }
    "PASS mock-storage: $script:count checks"
} finally {
    # Remove only the new flat test files, never traverse an unexpected directory.
    foreach ($entry in [IO.Directory]::GetFiles($folder)) { [IO.File]::Delete($entry) }
    [IO.Directory]::Delete($folder,$false)
}
