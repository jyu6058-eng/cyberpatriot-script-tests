# Test bench for the offline call-site tests (dot-source it). It runs real SECTIONS of the scripts, not only their functions,
# with stand-ins for every command. Before a section runs, Test-Closed follows every command it can reach. If one of
# them is neither harmless nor a stand-in, the test stops, so nothing on this computer can be read or changed by accident.
$script:labSafe = 'Where-Object','ForEach-Object','Select-Object','Sort-Object','Measure-Object','Out-Null','Out-String','Format-List','Format-Table','Get-Date','Join-Path','Split-Path','New-Object','Add-Member','Write-Output'
# Script blocks that a section calls through a variable. Their text is part of the section, so it is checked as well.
$script:labBlocks = 'part','sb','action','command','cpDo','cpCheck','cpAction','cpRollback','flat','hits','toSid','isUser','applyAudit','state'
$script:labTypes = '^(Microsoft\.Win32\.Registry\w*|Diagnostics\.Process|System\.Diagnostics\.Process|Net\.\w+|ADSI|wmi\w*|ServiceProcess\..*|Reflection\..*|Runtime\..*|AppDomain|PowerShell)$'
$script:labTrees = @{}

# exit would end the test, so it becomes an error that the test can look at. The parameters given come from $labBound.
function Get-LabTree([string]$file) {
    if ($script:labTrees[$file]) { return $script:labTrees[$file] }
    $err = $null
    $src = [IO.File]::ReadAllText($file)
    $tree = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$err)
    if ($err) { throw "$file does not parse: $err" }
    $exits = @($tree.FindAll({ param($n) $n -is [Management.Automation.Language.ExitStatementAst] }, $true) | Sort-Object { $_.Extent.StartOffset } -Descending)
    foreach ($e in $exits) {
        $code = if ($e.Pipeline) { $e.Pipeline.Extent.Text } else { '0' }
        $src = $src.Remove($e.Extent.StartOffset, $e.Extent.EndOffset - $e.Extent.StartOffset).Insert($e.Extent.StartOffset, "throw `"EXIT `$($code)`"")
    }
    $src = $src.Replace('$PSBoundParameters', '$labBound')
    $tree = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$err)
    if ($err) { throw "$file does not parse after the exit change: $err" }
    $script:labTrees[$file] = $tree
    return $tree
}
# The top-level statements from the first one that matches $from up to the next one that matches $to
function Get-LabSection($tree, [string]$from, [string]$to) {
    $st = @($tree.EndBlock.Statements); $a = -1; $b = -1
    for ($i = 0; $i -lt $st.Count; $i++) {
        $t = $st[$i].Extent.Text
        if ($a -lt 0 -and $t -match $from) { $a = $i }
        if ($a -ge 0 -and $t -match $to) { $b = $i; break }
    }
    if ($a -lt 0 -or $b -lt 0) { throw "section not found: $from ... $to" }
    # Functions are loaded separately, so that a test can replace them
    return (@($st[$a..$b] | Where-Object { $_ -isnot [Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Extent.Text }) -join "`n")
}
# The text of the script's own functions, except the ones a test replaces
function Get-LabFunctions($tree, [string[]]$except = @()) {
    return (@($tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -notin $except } | ForEach-Object { $_.Extent.Text }) -join "`n")
}
# Call it from the scope that holds the stand-ins
function Test-Closed([string]$text, [string[]]$allowTypes = @()) {
    $todo = New-Object 'System.Collections.Generic.Queue[object]'
    $err = $null
    $todo.Enqueue([Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$err))
    if ($err) { throw "section does not parse: $err" }
    $seen = @{}
    while ($todo.Count) {
        $ast = $todo.Dequeue()
        $inner = @{}
        foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $inner[$f.Name] = $true }
        foreach ($ty in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.TypeExpressionAst] -or $n -is [Management.Automation.Language.ConvertExpressionAst] }, $true)) {
            $tn = if ($ty -is [Management.Automation.Language.ConvertExpressionAst]) { $ty.Type.TypeName.FullName } else { $ty.TypeName.FullName }
            if ($tn -match $script:labTypes -and $tn -notin $allowTypes) { throw "BENCH: the section reaches the real [$tn]" }
        }
        foreach ($c in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
            $name = $c.GetCommandName()
            if (-not $name) {
                $v = $c.CommandElements[0]; if ($v.Extent.Text -eq '$a.test') { continue }   # the tests in Audit's own policy table, which is part of the section
                if ($v -is [Management.Automation.Language.VariableExpressionAst] -and $v.VariablePath.UserPath -in $script:labBlocks) { continue }
                if ($v -is [Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
                throw "BENCH: a command that cannot be checked: $($c.Extent.Text)"
            }
            if ($name -in $script:labSafe -or $inner[$name] -or $seen[$name]) { continue }
            $seen[$name] = $true
            $cmd = Microsoft.PowerShell.Core\Get-Command -Name $name -CommandType Function, Alias -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd -and $cmd.CommandType -eq 'Alias' -and $cmd.Definition -in $script:labSafe) { continue }
            if (-not $cmd -or $cmd.CommandType -ne 'Function' -or $cmd.Module) { throw "BENCH: the section reaches the real command '$name'. Add a stand-in." }
            if ($script:labStandIns -contains $name) { continue }   # a stand-in may use real commands on the bench's own folder
            $todo.Enqueue($cmd.ScriptBlock.Ast)
        }
    }
}
$script:labResults = @(); $script:labFailed = 0
function Test-Case([string]$name, [scriptblock]$body) {
    $script:labCase = $name
    try { & $body; $script:labResults += "ok    $name"; Write-Output "ok    $name" }
    catch { $script:labFailed++; Write-Output "FAIL  $name`n        $($_.Exception.Message)$(if ($env:LAB_TRACE) { "`n$($_.ScriptStackTrace)" })" }
}
function Assert-Lab($ok, [string]$why) { if (-not $ok) { throw $why } }
