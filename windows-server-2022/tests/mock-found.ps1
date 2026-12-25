# Offline checks of the steps that came from the runs on practice images (WMI triggers, uninstaller leftovers, copied tools, Defender,
# SSH welcome text and permissions, FileZilla, Firefox policies, card numbers). The real sections of the scripts run in a folder of their
# own: every file command refuses a path outside it, and services, WMI, processes and the registry are pretended.
$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot 'lab.ps1')
$lab = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) "lab-found-$([guid]::NewGuid().ToString('N').Substring(0, 8))")).FullName
$labRx = [regex]::Escape($lab)
$cleanTree = Get-LabTree (Join-Path $PSScriptRoot '..\scripts\Cleanup.ps1'); $hardenTree = Get-LabTree (Join-Path $PSScriptRoot '..\scripts\Harden.ps1'); $auditTree = Get-LabTree (Join-Path $PSScriptRoot '..\scripts\Audit.ps1')
$script:out = New-Object System.Collections.Generic.List[string]; $script:ev = New-Object System.Collections.Generic.List[string]; $script:offered = @(); $script:w = @{}

# ------------------------------------------------------------------ stand-ins
function Test-InLab([string]$p) { return $p.StartsWith("$lab\", [StringComparison]::OrdinalIgnoreCase) -and $p -notmatch '\.\.' }
$fileCmds = 'Get-Item', 'Get-ChildItem', 'Test-Path', 'Copy-Item', 'Move-Item', 'Remove-Item', 'New-Item', 'Get-Content', 'Set-Content', 'Add-Content'
foreach ($n in $fileCmds) {
    $body = [Management.Automation.ProxyCommand]::Create((New-Object Management.Automation.CommandMetadata (Get-Command $n -CommandType Cmdlet)))
    $guard = "begin`r`n{`r`n    foreach (`$labP in @(`$PSBoundParameters['Path']) + @(`$PSBoundParameters['LiteralPath']) + @(`$PSBoundParameters['Destination'])) { if (`$labP -and -not (Test-InLab `$labP)) { throw `"BENCH: $n outside the test folder: `$labP`" } }`r`n    if (`$script:w.fail -and `$script:w.fail['$n'] -and `"`$(`$PSBoundParameters['LiteralPath'])`" -like `$script:w.fail['$n']) { throw `$script:w.failText }"
    Set-Item "function:$n" ([scriptblock]::Create(([regex]'begin\s*\{').Replace($body, $guard.Replace('$', '$$'), 1)))
}
$standIns = {
    function Say { param($t, $c) $script:out.Add("$t") }
    function Step { }
    function Pick { param($items, $verb) foreach ($i in @($items | Where-Object { $_ })) { $script:offered += [pscustomobject]@{ Text = $i.Text; Bad = $i.Bad }; if ($script:w.pick -and $i.Text -match $script:w.pick) { $i } } }
    function Show-Script { }
    function Get-FileHash { [pscustomobject]@{ Hash = '0' } }
    function Export-Csv { }
    function Add-Leftover { param($cmd) $script:ev.Add("leftover $cmd") }
    function Test-Signed { param($path, $who) "$path" -match 'genuine' }
    function Start-Sleep { }
    function Get-Process { $script:w.procs }
    function Stop-Process { param($Id, [switch]$Force, $ErrorAction) $script:ev.Add("stop process $Id") }
    function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) if ($script:w.services -eq 'fail') { throw 'mock: no answer' }; $script:w.services }
    function Get-Programs { $script:w.programs | Where-Object { -not $_.Key -or [IO.Directory]::Exists($_.Key) } }
    function Uninstall-Program { param($prog) if ($prog.Broken) { throw 'mock: the uninstaller failed' }; $script:w.uninstalled += $prog.Key; [IO.Directory]::Delete($prog.Key) }
    function Get-AppxPackage { } function Remove-AppxPackage { }
    function Get-Service { param($Name, $ErrorAction) if ($script:w.fz) { [pscustomobject]@{ Name = $Name; Status = $script:w.fz } } }
    function Stop-Service { param($Name, [switch]$Force, $ErrorAction) $script:ev.Add("stop $Name"); $script:w.fz = 'Stopped' }
    function Start-Service { param($Name, $ErrorAction) $script:ev.Add("start $Name"); if ($script:w.fzBroken -and [IO.File]::ReadAllText("$lab\ProgramData\filezilla-server\users.xml") -notmatch '/sys') { throw 'mock: the server does not start with this file' }; $script:w.fz = 'Running' }
    function Assert-SshConfig { throw 'mock: there is no sshd here' }
    function Get-LooseKeyFiles { }
    function Restart-Service { throw 'mock: there is no sshd service here' }
    function Get-WmiObject { param($Namespace, $Class, $ErrorAction)
        if ($script:w.wmi -eq 'fail') { throw 'mock: WMI is broken' }
        foreach ($o in @($script:w.wmi | Where-Object { $_.Class -eq $Class })) { $o | Add-Member ScriptMethod Delete { if ($this.Stuck) { throw 'mock: access denied' }; $me = $this; $script:ev.Add("gone $($this.Class) $($this.Name)"); $script:w.wmi = @($script:w.wmi | Where-Object { -not [object]::ReferenceEquals($_, $me) }) } -Force -PassThru } }
    function Set-WmiInstance { param($Namespace, $Class, $Arguments)
        $o = [pscustomobject](@{ Class = $Class } + $Arguments)
        if ($Class -eq '__FilterToConsumerBinding') { $o = New-Binding $Arguments.Consumer.Class $Arguments.Consumer.Name $Arguments.Filter.Name }
        $script:w.wmi = @($script:w.wmi) + $o; $o }
}
$standNames = @([regex]::Matches("$standIns", '(?:(?m)^    |\} )function ([\w.-]+)') | ForEach-Object { $_.Groups[1].Value })
function New-Binding([string]$class, [string]$consumer, [string]$filter) {
    $esc = { param($t) $t.Replace('\', '\\').Replace('"', '\"') }
    [pscustomobject]@{ Class = '__FilterToConsumerBinding'; Name = "$filter>$consumer"; Consumer = "\\PC\ROOT\subscription:$class.Name=`"$(& $esc $consumer)`""; Filter = "__EventFilter.Name=`"$(& $esc $filter)`"" }
}
function Use-LabPaths([string]$text) {
    # the same code, but its fixed folders lie in the test folder
    $t = $text.Replace('[A-Z]:\\Program Files', "$labRx\\Program Files").Replace("'C:\Users\", "'$lab\Users\").Replace("'C:\Program Files", "'$lab\Program Files")
    if ($t.Replace($lab, '') -match "'C:\\(Program|Users)") { throw 'BENCH: a fixed path is left' }
    return $t
}
function New-Lab([string]$pick = '.') {
    foreach ($d in [IO.Directory]::GetDirectories($lab)) { [IO.Directory]::Delete($d, $true) }
    foreach ($d in 'bk', 'ProgramData', 'Program Files', 'Users', 'keys') { [void][IO.Directory]::CreateDirectory("$lab\$d") }
    $script:out.Clear(); $script:ev.Clear(); $script:offered = @()
    $script:w = @{ pick = $pick; procs = @(); services = @(); programs = @(); uninstalled = @(); wmi = @(); fz = ''; fail = $null; failText = '' }
}
function Write-Lab([string]$rel, [string]$text = 'x') { [void][IO.Directory]::CreateDirectory((Split-Path "$lab\$rel" -Parent)); [IO.File]::WriteAllText("$lab\$rel", $text) }
function Read-Lab([string]$rel) { return [IO.File]::ReadAllText("$lab\$rel") }
# Runs one area of Cleanup.ps1. $part is a pattern for one statement inside it, $nr the place among areas with the same name.
function Invoke-Clean([string]$area, [int]$nr = 0, [string[]]$Keep = @(), [string]$part = '', [hashtable]$vars = @{}) {
    . ([scriptblock]::Create((Get-LabFunctions $cleanTree ($standNames + $fileCmds))))
    foreach ($v in 'engineRx', 'neverRx', 'badWords', 'sharedDirRx', 'progWords', 'noteRx') { . ([scriptblock]::Create(@($cleanTree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^\`$$v\s*= " })[0].Extent.Text)) }
    $script:keepUsed = @{}; $script:done = $script:failed = $script:folderNo = $script:fileNo = $script:moved = 0; $script:ranThings = $false; $script:logFile = $null
    $backup = "$lab\bk"; $undoFile = "$lab\bk\UNDO.txt"; $env:ProgramData = "$lab\ProgramData"; $Apply = $true
    if ($part -eq 'functions only') { $text = '' }
    else {
        $s = @($cleanTree.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^if \(Want '$area'\)" })[$nr]; if (-not $s) { throw "area $area $nr not found" }
        if ($part) { $s = $s.Find({ param($n) $n -is [Management.Automation.Language.StatementAst] -and $n.Extent.Text -match $part }, $true); if (-not $s) { throw "part $part not found" } }
        $text = Use-LabPaths $s.Extent.Text
        if ($area -eq 'ssh') { $text = $text.Replace("'D:PAI(A;;FA;;;SY)", "'D:PAI(A;;FA;;;$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value))(A;;FA;;;SY)") }      # this test has no administrator rights
        if ($area -eq 'software') { $text = $text -replace "(?s)\r?\n    Step 'SOFTWARE: Store apps.*$", "`n}" }
    }
    . $standIns
    $script:labStandIns = $standNames + $fileCmds; $script:labBlocks += 'setFz', 'change', 'cpWhat'
    foreach ($k in $vars.Keys) { Set-Variable $k $vars[$k] }
    if ($text) { Test-Closed $text; . ([scriptblock]::Create($text)) }
}
# Runs the undo file from the last line to the first, as a person is told to do
function Invoke-Undo {
    . $standIns
    $lines = @([IO.File]::ReadAllLines("$lab\bk\UNDO.txt") | Where-Object { $_ -and $_ -notlike '#*' }); [array]::Reverse($lines)
    foreach ($l in $lines) { & { $ErrorActionPreference = 'Stop'; . ([scriptblock]::Create($l)) } | Out-Null }
    return $lines.Count
}
$oldData = $env:ProgramData
try {

# ------------------------------------------------------------------ WMI triggers
$script1 = "strPassword = `"SECRET1`"`r`nSet s = CreateObject(`"WScript.Shell`")`r`ns.Run `"it's`"  ' two  spaces`r`n"
function Add-Triggers {
    $script:w.wmi = @(
        [pscustomobject]@{ Class = 'CommandLineEventConsumer'; Name = 'Evil "one"'; CommandLineTemplate = 'C:\Users\Public\e.exe --password SECRET1 -p 4444'; ExecutablePath = $null; WorkingDirectory = $null; Stuck = $false },
        [pscustomobject]@{ Class = 'ActiveScriptEventConsumer'; Name = 'Script'; ScriptingEngine = 'VBScript'; ScriptText = $script1; ScriptFileName = $null; KillTimeout = 0; Stuck = $false },
        [pscustomobject]@{ Class = 'CommandLineEventConsumer'; Name = 'Loose'; CommandLineTemplate = 'cmd.exe /c x'; ExecutablePath = $null; WorkingDirectory = $null; Stuck = $false },
        [pscustomobject]@{ Class = 'CommandLineEventConsumer'; Name = 'Engine'; CommandLineTemplate = 'C:\CyberPatriot\CCSClient.exe'; ExecutablePath = $null; WorkingDirectory = $null; Stuck = $false },
        [pscustomobject]@{ Class = '__EventFilter'; Name = 'F1'; EventNamespace = 'root\cimv2'; Query = "SELECT * FROM X WHERE a = 'b'" }, [pscustomobject]@{ Class = '__EventFilter'; Name = 'Shared'; EventNamespace = 'root\cimv2'; Query = 'SELECT 2' },
        (New-Binding 'CommandLineEventConsumer' 'Evil "one"' 'F1'), (New-Binding 'ActiveScriptEventConsumer' 'Script' 'Shared'), (New-Binding 'NTEventLogEventConsumer' 'SCM Event Log Consumer' 'Shared'))
}
function Get-Triggers { return (@($script:w.wmi | ForEach-Object { "$($_.Class)|$($_.Name)|$($_.CommandLineTemplate)|$($_.ScriptText)|$($_.Query)|$($_.Consumer)" } | Sort-Object) -join "`n") }
Test-Case 'WMI triggers: listed, deleted with their event, and the undo line builds the same again' {
    New-Lab 'Evil|Script|Loose'; Add-Triggers; $before = Get-Triggers
    Invoke-Clean 'startup' 1
    Assert-Lab ($script:offered.Count -eq 3 -and -not @($script:offered | Where-Object { -not $_.Bad }).Count) "offered: $($script:offered.Text -join ' / ')"
    Assert-Lab (($script:offered.Text -join ' ') -match '-p 4444' -and ($script:offered.Text -join ' ') -notmatch 'SECRET1') 'the command is not shown, or its password is'
    Assert-Lab (($script:offered | Where-Object { $_.Text -like 'Loose*' }).Text -match 'not connected' -and ($script:offered | Where-Object { $_.Text -like 'Evil*' }).Text -notmatch 'not connected') 'the connection is wrong'
    Assert-Lab ($script:done -eq 3 -and $script:failed -eq 0) "done $($script:done) failed $($script:failed): $($script:out -join ' / ')"
    Assert-Lab ((@($script:w.wmi | ForEach-Object { $_.Name }) -join ',') -eq 'Engine,Shared,Shared>SCM Event Log Consumer') "left: $(@($script:w.wmi | ForEach-Object { $_.Name }) -join ',')"
    Assert-Lab ($script:ranThings -and $script:ev -match '^leftover C:\\Users\\Public\\e\.exe') 'the program it started is not offered later'
    $script:w.wmi = @($script:w.wmi | Where-Object { $_.Name -ne 'Shared' }); Assert-Lab ((Invoke-Undo) -eq 3) 'undo lines'
    $after = Get-Triggers; Assert-Lab ($after.Replace('\\PC\ROOT\subscription:', '') -ceq $before.Replace('\\PC\ROOT\subscription:', '')) "undo gives:`n$after`ninstead of`n$before"
}
Test-Case 'The first lines of a script are shown, the password in them is not' {
    New-Lab; Write-Lab 'Users\a.vbs' "strUser = `"bob`"`r`nstrPassword = `"SECRET1`"`r`nstrPasswordFile = `"C:\in\x.txt`"`r`n"
    . ([scriptblock]::Create((@($cleanTree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in 'Show-Script', 'Get-SafeLine' } | ForEach-Object { $_.Extent.Text }) -join "`n")))
    function Get-CommandFiles { "$lab\Users\a.vbs" }
    function Say { param($t, $c) $script:out.Add("$t") }
    Show-Script 'x'; $r = $script:out -join "`n"
    Assert-Lab ($r -match 'strUser = "bob"' -and $r -match 'strPassword = \[hidden\]' -and $r -match 'C:\\in\\x\.txt' -and $r -notmatch 'SECRET1') "shown: $r"
}
Test-Case 'WMI triggers: -Keep needs the exact name, and an error costs only one trigger' {
    New-Lab '.'; Add-Triggers; Invoke-Clean 'startup' 1 @('Script', 'cmd', 'evil')
    Assert-Lab (($script:w.wmi | Where-Object { $_.Name -eq 'Script' }) -and -not ($script:w.wmi | Where-Object { $_.Name -in 'Loose', 'Evil "one"' })) "left: $(@($script:w.wmi | ForEach-Object { $_.Name }) -join ',')"
    Assert-Lab (($script:out -join "`n") -match 'keep: Script .*\[!\] review') 'it does not say that it was kept'
    New-Lab '.'; Add-Triggers; $script:w.wmi[0].Stuck = $true; Invoke-Clean 'startup' 1
    Assert-Lab ($script:failed -eq 1 -and $script:done -eq 2 -and -not ($script:w.wmi | Where-Object { $_.Name -in 'Loose', 'Script' })) "failed $($script:failed) done $($script:done)"
    New-Lab '.'; $script:w.wmi = 'fail'; Invoke-Clean 'startup' 1; Assert-Lab ($script:failed -eq 2) 'an unreadable WMI is not counted'
}

# ------------------------------------------------------------------ program folders
function New-Program([string]$name, [string]$folder, [switch]$Broken) { [void][IO.Directory]::CreateDirectory("$lab\keys\$name"); [pscustomobject]@{ Name = $name; Version = '1'; Publisher = ''; Key = "$lab\keys\$name"; Id = $name; Quiet = ''; Uninstall = $(if ($folder) { "`"$lab\$folder\uninst.exe`"" } else { 'msiexec /x {1}' }); Folder = ''; Msi = $false; Hidden = $false; Broken = [bool]$Broken } }
Test-Case 'What an uninstaller leaves behind is moved, and comes back with the undo line' {
    function Get-LeftNow { @([IO.Directory]::GetDirectories("$lab\Program Files") | ForEach-Object { Split-Path $_ -Leaf }) -join ',' }
    New-Lab; Write-Lab 'Program Files\Nmap\left.txt' 'hello'; $script:w.procs = @([pscustomobject]@{ Id = 7; Path = "$lab\Program Files\Nmap\n.exe" }, [pscustomobject]@{ Id = 8; Path = "$lab\Program Files\Nmap 2\n.exe" })
    $script:w.programs = @(New-Program 'Nmap 7' 'Program Files\Nmap')
    Invoke-Clean 'software'
    Assert-Lab ($script:done -eq 2 -and (Get-LeftNow) -eq '' -and ($script:ev -join ',') -eq 'stop process 7') "done $($script:done), left '$(Get-LeftNow)', $($script:ev -join ',') $($script:out -join ' / ')"
    Assert-Lab ((Invoke-Undo) -eq 1 -and (Read-Lab 'Program Files\Nmap\left.txt') -eq 'hello') 'the undo line does not bring it back'
}
Test-Case 'What stays: folders of others, of a service, of -Keep, of a [?] program, after a failed uninstall' {
    foreach ($c in 'service', 'other program', 'keep word', 'keep path inside', 'question mark', 'failed', 'common files') {
        New-Lab; $name = if ($c -eq 'question mark') { 'Paint Tool' } else { 'Nmap 7' }; $dir = if ($c -eq 'common files') { 'Program Files\Common Files' } else { 'Program Files\Nmap' }; $keep = @()
        Write-Lab "$dir\sub\left.txt"; $script:w.programs = @(New-Program $name $dir -Broken:($c -eq 'failed'))
        if ($c -eq 'service') { $script:w.services = @([pscustomobject]@{ Name = 'Probe'; PathName = "`"$lab\$dir\svc.exe`" -k" }) }
        if ($c -eq 'other program') { $script:w.programs += New-Program 'Needed app' 'Program Files\Nmap'; $script:w.pick = '^Nmap 7' }
        if ($c -eq 'keep path inside') { $keep = @("$lab\$dir\sub") }; if ($c -eq 'keep word') { $keep = @("$lab\$dir") }
        Invoke-Clean 'software' 0 $keep
        Assert-Lab ([IO.File]::Exists("$lab\$dir\sub\left.txt")) "$c : the folder was moved: $($script:out -join ' / ')"
        Assert-Lab ($script:failed -eq [int]($c -eq 'failed')) "$c : failed $($script:failed): $($script:out -join ' / ')"
    }
}
$toolRx = . ([scriptblock]::Create($cleanTree.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$toolRx' }, $true).Right.Extent.Text))
$loosePart = '^if \(\$inPrograms\.Count\) \{\s+\$progs'
Test-Case 'Tools copied into Program Files: only folders that belong to nothing are offered, and [!] only when nothing runs from them' {
    New-Lab '^NOTHING'
    foreach ($f in 'XMRig\xmrig.exe', 'John\run\john.exe', 'Nmap\nmap.exe', 'Wire\wireshark.exe', 'Kept\nc.exe', 'Common Files\nc.exe', 'Svc\nc.exe', 'Tools\genuine-psexec.exe', 'App\nc.exe', 'App 2\nc.exe') { Write-Lab "Program Files\$f" }
    $script:w.programs = @((New-Program 'App' 'Program Files\App'), (New-Program 'Nmap 7.9' ''), [pscustomobject]@{ Name = 'W'; Folder = "$lab\Program Files\Wire\"; Uninstall = ''; Quiet = '' })
    $script:w.services = @([pscustomobject]@{ Name = 'Needed'; PathName = "$lab\Program Files\Svc\srv.exe" })
    $in = @([IO.Directory]::GetFiles("$lab\Program Files", '*.exe', 'AllDirectories'))
    Invoke-Clean 'files' 0 @("$lab\Program Files\Kept") $loosePart @{ inPrograms = $in; toolRx = $toolRx }
    $t = @($script:offered | ForEach-Object { "$(($_.Text -split '\\   ')[0] | Split-Path -Leaf)$(if ($_.Bad) { '!' } else { '?' })" } | Sort-Object) -join ','
    Assert-Lab ($t -eq 'App 2!,John!,Svc?,Tools?,XMRig!') "offered: $t"
    Assert-Lab (($script:offered.Text -join "`n") -match 'a service runs from it: Needed') 'the service is not named'
}
Test-Case 'Tools copied into Program Files: the whole folder is moved and comes back, an error costs one folder' {
    New-Lab '.'; Write-Lab 'Program Files\A\nc.exe'; Write-Lab 'Program Files\B\nc.exe'; Write-Lab 'Program Files\B\c.json' '{}'
    $in = @("$lab\Program Files\A\nc.exe", "$lab\Program Files\B\nc.exe"); $script:w.fail = @{ 'Move-Item' = '*\A' }; $script:w.failText = 'mock: in use'
    Invoke-Clean 'files' 0 @() $loosePart @{ inPrograms = $in; toolRx = $toolRx }
    Assert-Lab ($script:failed -eq 1 -and $script:done -eq 1 -and [IO.File]::Exists("$lab\Program Files\A\nc.exe") -and -not [IO.Directory]::Exists("$lab\Program Files\B")) "failed $($script:failed) done $($script:done): $($script:out -join ' / ')"
    $u = @([IO.File]::ReadAllLines("$lab\bk\UNDO.txt") | Where-Object { $_ -match '^Move-Item.*\\B''$' }); $script:w.fail = $null; . ([scriptblock]::Create($u[0]))
    Assert-Lab ((Read-Lab 'Program Files\B\c.json') -eq '{}') 'the undo line does not bring it back'
}

Test-Case 'Tools copied into Program Files: next to other programs only the tool file is [!], and it is named' {
    New-Lab '^NOTHING'; foreach ($f in 'PHP\php.exe', 'PHP\php.ini', 'PHP\ext\nc.exe', 'john-1.9-win64\run\john.exe', 'john-1.9-win64\run\unshadow.exe', 'XMRigCI\xmrig.exe', 'XMRigCI\config.json') { Write-Lab "Program Files\$f" }
    $in = @("$lab\Program Files\PHP\ext\nc.exe", "$lab\Program Files\john-1.9-win64\run\john.exe", "$lab\Program Files\XMRigCI\xmrig.exe")
    Invoke-Clean 'files' 0 @() $loosePart @{ inPrograms = $in; toolRx = $toolRx }
    $t = @($script:offered | ForEach-Object { "$(if ($_.Bad) { '!' } else { '?' })$(($_.Text -split '   ')[0].Replace("$lab\Program Files\", ''))" } | Sort-Object) -join ','
    Assert-Lab ($t -eq '!john-1.9-win64\,!PHP\ext\nc.exe,!XMRigCI\,?PHP\') "offered: $t"
    $php = @($script:offered | Where-Object { -not $_.Bad })[0].Text
    Assert-Lab ($php -match 'because of ext\\nc\.exe' -and $php -match 'other programs in it: php\.exe' -and ($script:offered.Text -join "`n") -match 'because of xmrig\.exe') "not named: $($script:offered.Text -join ' / ')"
    $script:w.pick = 'only this file'; $script:offered = @(); Invoke-Clean 'files' 0 @() $loosePart @{ inPrograms = $in; toolRx = $toolRx }
    Assert-Lab ($script:done -eq 1 -and -not [IO.File]::Exists($in[0]) -and [IO.File]::Exists("$lab\Program Files\PHP\php.exe")) 'the wrong thing was moved'
    $null = Invoke-Undo; Assert-Lab ([IO.File]::Exists($in[0])) 'the undo line does not bring the file back'
}

# ------------------------------------------------------------------ files
Test-Case 'A file that Defender blocks is deleted and named, any other error leaves the file alone' {
    foreach ($c in @('Operation did not complete successfully because the file contains a virus or potentially unwanted software.', $false), @('mock: access denied', $true)) {
        New-Lab; Write-Lab 'Users\nc.exe'; Write-Lab 'Users\ok.mp3'; $script:w.fail = @{ 'Move-Item' = '*nc.exe' }; $script:w.failText = $c[0]
        Invoke-Clean '' 0 @() 'functions only'
        . ([scriptblock]::Create((Get-LabFunctions $cleanTree ($standNames + $fileCmds)))); . $standIns; $backup = "$lab\bk"; $undoFile = "$lab\bk\UNDO.txt"; $Keep = @()
        Remove-PickedFiles @((New-Entry 'n' $true "$lab\Users\nc.exe"), (New-Entry 'o' $true "$lab\Users\ok.mp3"))
        $u = [IO.File]::ReadAllText($undoFile)
        Assert-Lab ([IO.File]::Exists("$lab\Users\nc.exe") -eq $c[1] -and -not [IO.File]::Exists("$lab\Users\ok.mp3")) "$($c[0]): wrong files left"
        Assert-Lab ($script:failed -eq [int]$c[1] -and $script:moved -eq 1) "failed $($script:failed), moved $($script:moved): $($script:out -join ' / ')"
        Assert-Lab (($u -match 'deleted, not moved') -ne $c[1] -and (($script:out -join ' ') -match 'deleted instead of moved') -ne $c[1]) "undo file: $u"
        Assert-Lab ([bool]@([IO.Directory]::GetFiles("$lab\bk\files") | Where-Object { [IO.File]::ReadAllText($_) -match 'Deleted, because' }).Count -ne $c[1]) 'no note about the deleted file'
    }
}
Test-Case 'Card numbers and written-down passwords are found, order and phone numbers are not (Audit and Cleanup)' {
    New-Lab
    Write-Lab 'Users\a.txt' "Ann 4111 1111 1111 1111`nBob 5555555555554444`nCid 378282246310005`nDee 4012-8888-8888-1881"
    Write-Lab 'Users\b.txt' "milk`nmy password is Sommer2023"; Write-Lab 'Users\c.txt' "order 4111111111111112`norder 5555555555554443`norder 4012888888881882`ncall 0800 123 456 7890"
    Write-Lab 'Users\d.txt' "4111 1111 1111 1111`nthe password must be long"; Write-Lab 'Users\Forensics 1.txt' 'password: abcdef'
    foreach ($tree in $cleanTree, $auditTree) {
        . ([scriptblock]::Create((@($tree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in 'Test-Card', 'Get-NoteProblem' } | ForEach-Object { $_.Extent.Text }) -join "`n")))
        $r = @('a', 'b', 'c', 'd', 'Forensics 1' | ForEach-Object { "$(Get-NoteProblem "$lab\Users\$_.txt")" }) -join '|'
        Assert-Lab ($r -eq '4 credit card numbers|a password in plain text|||') "found: $r"
    }
}

# ------------------------------------------------------------------ SSH
$cfg = "Port 223`r`nPermitUserEnvironment LANG,LC_*`r`nPermitTunnel yes`r`nGatewayPorts yes`r`nPermitRootLogin yes`r`nBanner __PROGRAMDATA__/ssh/b.txt`r`nMatch User x`r`n    PermitTunnel yes`r`n"
function New-SshLab([string]$banner = 'Sign in as guide, password: Wonka-1') {
    New-Lab; Write-Lab 'ProgramData\ssh\sshd_config' $cfg; Write-Lab 'ProgramData\ssh\b.txt' $banner
    $a = New-Object Security.AccessControl.FileSecurity; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $a.SetSecurityDescriptorSddlForm("D:PAI(A;;FA;;;$me)(A;;FA;;;SY)(A;;FA;;;WD)", 'Access'); ([IO.FileInfo]"$lab\ProgramData\ssh\sshd_config").SetAccessControl($a)
}
function Get-Sddl { return ([IO.FileInfo]"$lab\ProgramData\ssh\sshd_config").GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access') }
Test-Case 'SSH: new unsafe settings, the welcome text and the permissions are fixed, and UNDO.txt brings all of it back' {
    New-SshLab; $acl = Get-Sddl; Invoke-Clean 'ssh'
    Assert-Lab ($script:offered.Count -eq 6 -and -not @($script:offered | Where-Object { -not $_.Bad }).Count) "offered: $($script:offered.Text -join ' / ')"
    Assert-Lab ($script:failed -eq 0 -and $script:done -eq 3) "done $($script:done) failed $($script:failed): $($script:out -join ' / ')"
    $now = Read-Lab 'ProgramData\ssh\sshd_config'
    Assert-Lab ($now -ceq "Port 223`r`nPermitUserEnvironment no`r`nPermitTunnel no`r`nGatewayPorts no`r`nPermitRootLogin no`r`nBanner __PROGRAMDATA__/ssh/b.txt`r`nMatch User x`r`n    PermitTunnel yes`r`n") "now: $now"
    Assert-Lab ((Read-Lab 'ProgramData\ssh\b.txt') -match '^This computer is for authorized use only' -and (Get-Sddl) -notmatch ';;;WD\)') "text or permissions: $(Get-Sddl)"
    Assert-Lab (($script:out -join "`n") + ($script:offered.Text -join "`n") -notmatch 'Wonka') 'the password of the welcome text is shown'
    $null = Invoke-Undo
    Assert-Lab ((Read-Lab 'ProgramData\ssh\sshd_config') -ceq $cfg -and (Read-Lab 'ProgramData\ssh\b.txt') -match 'Wonka' -and (Get-Sddl) -eq $acl) "undo: $(Get-Sddl) instead of $acl"
}
Test-Case 'SSH: unsafe lines after Match or Include are named with their line number and stay as they are' {
    foreach ($word in 'Match Group administrators', 'Include other.conf') {
        New-SshLab 'Hello'; $text = "Port 22`r`n$word`r`n    PermitRootLogin yes`r`n#PermitTunnel yes`r`n    PermitEmptyPasswords yes`r`nPermitTunnel no`r`nPermitUserEnvironment A,B`r`n"; Write-Lab 'ProgramData\ssh\sshd_config' $text
        Invoke-Clean 'ssh'; $named = @($script:out -match '^    \[\?\] .*sshd_config, line \d+: ')
        Assert-Lab ($named.Count -eq 3 -and $named[0] -match 'line 3: PermitRootLogin yes ' -and $named[1] -match "line 5: .*write 'PermitEmptyPasswords no'" -and $named[2] -match 'line 7: ') "$word : $($named -join ' / ')"
        Assert-Lab ($named[0] -match ([regex]::Escape($word)) -and (Read-Lab 'ProgramData\ssh\sshd_config') -ceq $text -and $script:offered.Count -eq 1) "$word : changed or offered: $($script:offered.Text -join ' / ')"
    }
}
Test-Case 'SSH: every right that lets somebody change sshd_config counts, reading does not' {
    foreach ($c in @('0x1200a9', $false), @('0x2', $true), @('0x4', $true), @('SD', $true), @('WD', $true), @('WO', $true), @('GW', $true)) {
        foreach ($who in 'WD', 'BU', 'AU', 'IU', 'BG', 'AN') {
            New-SshLab 'Hello'; Write-Lab 'ProgramData\ssh\sshd_config' 'Port 22'; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $a = New-Object Security.AccessControl.FileSecurity; $a.SetSecurityDescriptorSddlForm("D:PAI(A;;FA;;;$me)(A;;FA;;;SY)(A;;$($c[0]);;;$who)", 'Access'); ([IO.FileInfo]"$lab\ProgramData\ssh\sshd_config").SetAccessControl($a)
            Invoke-Clean 'ssh'
            Assert-Lab ($script:offered.Count -eq [int]$c[1] -and $script:done -eq [int]$c[1] -and $script:failed -eq 0) "$($c[0]) for $who : offered $($script:offered.Count), done $($script:done)"
            Assert-Lab (-not $c[1] -or (Get-Sddl) -notmatch "$($c[0]);;;$who\)") "$($c[0]) for $who stays: $(Get-Sddl)"
        }
    }
}
Test-Case 'SSH: a harmless welcome text and a kept file stay, -Keep ssh keeps no unsafe setting' {
    New-SshLab 'Welcome to the server'; Invoke-Clean 'ssh'; Assert-Lab ((Read-Lab 'ProgramData\ssh\b.txt') -eq 'Welcome to the server') 'a harmless text was changed'
    New-SshLab; Invoke-Clean 'ssh' 0 @("$lab\ProgramData\ssh\b.txt"); Assert-Lab ((Read-Lab 'ProgramData\ssh\b.txt') -match 'Wonka' -and ($script:out -join ' ') -match 'keep: .*b\.txt') 'a kept text was changed'
    New-SshLab; Invoke-Clean 'ssh' 0 @("$lab\ProgramData\ssh"); Assert-Lab (-not $script:offered.Count -and (Read-Lab 'ProgramData\ssh\sshd_config') -ceq $cfg) 'a kept folder was changed'
    New-SshLab; Invoke-Clean 'ssh' 0 @('ssh'); Assert-Lab ($script:offered.Count -eq 6) '-Keep ssh hides unsafe settings'
}

# ------------------------------------------------------------------ FileZilla Server
$mount = { param($as, $path) "`t`t<mount_point tvfs_path=`"$as`" access=`"1`" native_path=`"`" new_native_path=`"$path`" recursive=`"2`" flags=`"0`" />`r`n" }
$users = "<?xml version=`"1.0`"?>`r`n<filezilla>`r`n`t<user name=`"a`">`r`n$(& $mount '/readme' 'C:\Shares\Training')$(& $mount '/sys' 'C:\')`t</user>`r`n</filezilla>`r`n"
$settings = "<filezilla><logger><enabled_types>15</enabled_types></logger><listener>`n<port>21</port>`n<tls_mode>0</tls_mode>`n</listener><listener>`n<port>990</port>`n<tls_mode>1</tls_mode>`n</listener></filezilla>"
function New-FzLab([string]$state) { New-Lab; Write-Lab 'ProgramData\filezilla-server\users.xml' $users; Write-Lab 'ProgramData\filezilla-server\settings.xml' $settings; $script:w.fz = $state }
Test-Case 'FileZilla: a shared drive and sign-ins without encryption are fixed while the server is stopped, and can be undone' {
    foreach ($state in 'Running', 'Stopped', '') {
        New-FzLab $state; Invoke-Clean 'ftp' 1
        Assert-Lab ($script:offered.Count -eq 2 -and $script:offered[0].Bad -and -not $script:offered[1].Bad -and $script:done -eq 2 -and $script:failed -eq 0) "$state : $($script:offered.Text -join ' / ') $($script:out -join ' / ')"
        $u = Read-Lab 'ProgramData\filezilla-server\users.xml'; $s = Read-Lab 'ProgramData\filezilla-server\settings.xml'
        Assert-Lab ($u -ceq $users.Replace((& $mount '/sys' 'C:\'), '') -and $s -ceq $settings.Replace('<tls_mode>0', '<tls_mode>2')) "$state : wrong text: $u $s"
        Assert-Lab (($script:ev -join ',') -eq $(if ($state -eq 'Running') { 'stop filezilla-server,start filezilla-server,stop filezilla-server,start filezilla-server' } else { '' })) "$state : $($script:ev -join ',')"
        $null = Invoke-Undo
        Assert-Lab ((Read-Lab 'ProgramData\filezilla-server\users.xml') -ceq $users -and (Read-Lab 'ProgramData\filezilla-server\settings.xml') -ceq $settings -and $script:w.fz -eq $state) "$state : undo"
    }
}
Test-Case 'FileZilla: a server that does not start gets its old file back, and -Keep C:\ keeps the drive' {
    New-FzLab 'Running'; $script:w.fzBroken = $true; $script:w.pick = 'drive'; Invoke-Clean 'ftp' 1
    Assert-Lab ($script:failed -eq 1 -and (Read-Lab 'ProgramData\filezilla-server\users.xml') -ceq $users -and $script:w.fz -eq 'Running' -and ($script:out -join ' ') -match 'ROLLED BACK') "$($script:w.fz): $($script:out -join ' / ')"
    New-FzLab 'Running'; Invoke-Clean 'ftp' 1 @('ftp', 'C:\Shares\Training'); Assert-Lab ($script:offered.Count -eq 2) '-Keep ftp or a folder hides the shared drive'
    New-FzLab 'Running'; Invoke-Clean 'ftp' 1 @('C:\'); Assert-Lab ($script:offered.Count -eq 1 -and ($script:out -join ' ') -match 'keep: C:') 'a kept drive is offered'
    New-FzLab 'Running'; [IO.File]::Delete("$lab\ProgramData\filezilla-server\settings.xml"); Invoke-Clean 'ftp' 1; Assert-Lab ($script:failed -eq 0 -and $script:done -eq 1) 'a missing settings file is an error'
}

# ------------------------------------------------------------------ Harden: Firefox policies
$json = '{ "policies": { "DisableTelemetry": true, "DisableAppUpdate" : true, "DisableSafeMode":true } }'
$safe = '{ "policies": { "DisableTelemetry": true, "DisableAppUpdate" : false, "DisableSafeMode":false } }'
Test-Case 'Harden: Firefox updates come back, the old policy file is saved, a dry run changes nothing' {
    $part = @($hardenTree.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^foreach \(\$pf in ' }); Assert-Lab ($part.Count -eq 1) 'step not found'
    . ([scriptblock]::Create((@($hardenTree.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Run' })[0].Extent.Text)))
    function Say { param($t, $c) $script:out.Add("$t") } function Step-Error { param($e) $script:out.Add("ERROR $e") }
    $text = Use-LabPaths $part[0].Extent.Text; $script:labStandIns = $fileCmds + 'Say', 'Step-Error'; Test-Closed $text
    foreach ($c in 'dry run', 'normal', 'no copy possible') {
        New-Lab; $DryRun = $c -eq 'dry run'; $backup = "$lab\bk"; foreach ($x in '', ' (x86)') { Write-Lab "Program Files$x\Mozilla Firefox\distribution\policies.json" $json }
        if ($c -eq 'no copy possible') { $script:w.fail = @{ 'Copy-Item' = '*x86*' }; $script:w.failText = 'mock: disk full' }
        . ([scriptblock]::Create($text))
        $a = Read-Lab 'Program Files\Mozilla Firefox\distribution\policies.json'; $b = Read-Lab 'Program Files (x86)\Mozilla Firefox\distribution\policies.json'
        Assert-Lab ($a -ceq $(if ($DryRun) { $json } else { $safe }) -and $b -ceq $(if ($c -eq 'normal') { $safe } else { $json })) "$c : $a $b $($script:out -join ' / ')"
        Assert-Lab ([IO.File]::Exists("$lab\bk\firefox-policies-x64.json") -ne $DryRun -and (($script:out -join ' ') -match 'FAILED') -eq ($c -eq 'no copy possible') -and (($script:out -join ' ') -match 'would Firefox') -eq $DryRun) "$c : $($script:out -join ' / ')"
        if ($c -eq 'normal') { Assert-Lab ((Read-Lab 'bk\firefox-policies-x86.json') -ceq $json) 'the copy is not the old file' }
        [IO.Directory]::Delete("$lab\Program Files (x86)", $true)
    }
}
} finally { $env:ProgramData = $oldData; foreach ($n in $fileCmds) { Microsoft.PowerShell.Management\Remove-Item "function:$n" }; [IO.Directory]::Delete($lab, $true) }
if ($script:labFailed) { Write-Output "FAILED: $($script:labFailed) case(s), $($script:labResults.Count) passed"; exit 1 }
Write-Output "PASS mock-found: $($script:labResults.Count) cases"
