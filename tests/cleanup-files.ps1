# Offline, non-elevated tests for the file safety parts of Cleanup.ps1 (Windows PowerShell 5.1).
# Parses the script and loads single functions. Never runs its entry point and never looks in a real
# Windows folder. Every file here is a text dummy in one private temp folder, removed at the end.
$ErrorActionPreference = 'Stop'
$checks = 0; $code = 0
function Check($ok, [string]$label) {
    if (-not $ok) { throw "FAIL $label" }
    $script:checks++
    Write-Output "PASS $label"
}
function Throws([scriptblock]$action) {
    try { & $action *> $null } catch { return $true }
    return $false
}
function New-Dummy([string]$path, [string]$text = 'inert test file') {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    [IO.File]::WriteAllText($path, $text)
}
function Get-State([string]$dir) {
    # NTFS can finish updating a directory's timestamp after its children were created.
    # Track the directory names, and verify the actual contents and times of every file.
    $state = Get-ChildItem -LiteralPath $dir -Recurse -Force | Sort-Object FullName | ForEach-Object {
        if ($_.PSIsContainer) { "dir|$($_.FullName)" }
        else { "$($_.FullName)|$($_.LastWriteTimeUtc.Ticks)|$((Get-FileHash -LiteralPath $_.FullName).Hash)" }
    }
    return ($state -join "`n")
}

# The quote in the name also tests the quoting of the undo commands
$temp  = [IO.Path]::GetTempPath()
$root  = Join-Path $temp "cleanup-test's-$([guid]::NewGuid().ToString('N'))"
$links = New-Object System.Collections.Generic.List[string]
$lock  = $null
try {
    # ------------------------------------------------ load production code
    $source = Join-Path $PSScriptRoot '..\scripts\Cleanup.ps1'
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$errors)
    if ($errors) { throw "Parse failure in Cleanup.ps1: $($errors[0].Message)" }
    $top = $tree.EndBlock.Statements
    foreach ($fn in 'Get-OnlyError', 'Get-KeepWord', 'Get-KeepPath', 'Test-PlainPath', 'Save-ConfigBackup', 'New-Entry', 'Pick', 'Do-It', 'Q', 'Test-Signed', 'New-BackupFolder', 'Move-FolderToBackup', 'Move-NoReplace', 'Move-ToBackup', 'Group-Files', 'Remove-PickedFiles', 'Get-WindowsNetcat') {
        $def = $top | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $fn }
        if (-not $def) { throw "Missing function $fn" }
        . ([scriptblock]::Create($def.Extent.Text))
    }
    $assign = @{}
    foreach ($s in $top) { if ($s -is [Management.Automation.Language.AssignmentStatementAst]) { $assign[$s.Left.Extent.Text] = $s.Extent.Text } }
    foreach ($v in '$areas', '$engineRx', '$neverRx') { if (-not $assign[$v]) { throw "Missing $v" }; . ([scriptblock]::Create($assign[$v])) }
    $main = $tree.Extent.Text
    Check ($main -ceq [IO.File]::ReadAllText("$PSScriptRoot\..\windows-server-2022\scripts\Cleanup.ps1")) 'both standalone Cleanup files match'
    Check ($main -notmatch '\$env:PUBLIC|Stop-Process' -and $main.Contains("GetFolderPath('LocalApplicationData')")) 'no public backup or forced process stop'

    # ------------------------------------------------ mocks
    $said = New-Object System.Collections.Generic.List[string]
    $answers = New-Object System.Collections.Generic.Queue[string]
    $signer = @{}      # file -> @(status, subject)
    $asked = 0; $deleted = 0; $stopped = 0
    $done = 0; $failed = 0; $found = 0; $moved = 0; $fileNo = 0; $movedTo = ''; $keepUsed = @{}
    $Apply = $false; $Keep = @()
    function Say([string]$t, [string]$c = 'Gray') { $script:said.Add($t) }
    function Read-Host([string]$prompt) { $script:asked++; if ($script:answers.Count -eq 0) { throw 'unexpected prompt' }; return $script:answers.Dequeue() }
    function Get-Process { [CmdletBinding()] param() }
    function Stop-Process { $script:stopped++ }
    function Remove-Item([string]$LiteralPath) {
        if ($LiteralPath.StartsWith("$root\") -and $LiteralPath -match '\\files\\\d+\.removed\.origin$') { [IO.File]::Delete($LiteralPath) }
        else { $script:deleted++ }
    }
    function Get-AuthenticodeSignature {
        [CmdletBinding()] param([string]$LiteralPath)
        $s = $script:signer[$LiteralPath]
        if (-not $s) { return [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
        return [pscustomobject]@{ Status = $s[0]; SignerCertificate = [pscustomobject]@{ Subject = $s[1] } }
    }

    # ------------------------------------------------ -Only
    function Get-OnlyResult([bool]$given, $value) { $Only = $value; . ([scriptblock]::Create($assign['$Only'])); return (Get-OnlyError $given $Only) }
    foreach ($bad in '', ' ', ',', ' ,; , ') { Check (Get-OnlyResult $true $bad) "-Only '$bad' is refused" }
    Check (Get-OnlyResult $true @()) '-Only with an empty array is refused'
    Check (Get-OnlyResult $true $null) '-Only with null is refused'
    Check ((Get-OnlyResult $false @()) -eq '') 'no -Only still means every area'
    Check ((Get-OnlyResult $true 'files, tasks') -eq '') 'valid areas are accepted'
    Check ((Get-OnlyResult $true 'files,bogus') -match 'Unknown.*bogus') 'an unknown area is refused'
    Check ($main.Contains("Get-OnlyError (`$PSBoundParameters.ContainsKey('Only')) `$Only")) 'the script knows whether -Only was typed'

    # ------------------------------------------------ netcat names in System32 and SysWOW64
    $win = Join-Path $root 'win'
    foreach ($f in 'System32\nc.exe', 'System32\nc64.exe', 'SysWOW64\nc.exe', 'SysWOW64\ncat.exe', 'SysWOW64\netcat.exe',
                   'System32\xnc.exe', 'System32\nc.exe.bak', 'System32\nc.txt', 'System32\nc2.exe', 'SysWOW64\old-nc.exe', 'SysWOW64\ncat.exe.txt',
                   'System32\sub\nc.exe', 'SysWOW64\sub\netcat.exe', 'nc.exe', 'Other\nc.exe') { New-Dummy (Join-Path $win $f) }
    function Get-Hits([string[]]$words = @(), [string]$dir = $win) { $Keep = $words; return (@(Get-WindowsNetcat $dir | ForEach-Object { $_.Path.Substring($dir.Length + 1) }) -join ' ') }
    $all = 'System32\nc.exe System32\nc64.exe SysWOW64\nc.exe SysWOW64\ncat.exe SysWOW64\netcat.exe'
    $before = Get-State $root
    Check ((Get-Hits) -eq $all) 'exact names only, both folders, not recursive'
    foreach ($w in 'netcat', 'nc', 'NC') { Check ((Get-Hits $w) -eq '') "-Keep $w protects all four names" }
    Check ((Get-Hits 'nc.exe') -eq 'System32\nc64.exe SysWOW64\ncat.exe SysWOW64\netcat.exe') '-Keep with a file name'
    Check ((Get-Hits "$win\SysWOW64") -eq 'System32\nc.exe System32\nc64.exe') '-Keep with a folder'
    Check ((Get-Hits "$win\System32\nc.exe") -eq 'System32\nc64.exe SysWOW64\nc.exe SysWOW64\ncat.exe SysWOW64\netcat.exe') '-Keep with a full path'
    Check ((Get-Hits 'system', 'iis') -eq $all) 'an unrelated -Keep word hides nothing'

    $nc = "$win\System32\nc.exe"
    $signer[$nc] = @('Valid', 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US')
    Check ((Get-Hits) -eq $all.Replace('System32\nc.exe ', '')) 'a Microsoft-signed file is not listed'
    $signer[$nc] = @('HashMismatch', 'CN=Microsoft Windows, O=Microsoft Corporation, C=US')
    Check ((Get-Hits) -eq $all) 'a broken Microsoft signature is listed'
    $signer[$nc] = @('Valid', 'CN=Microsoft Helper, O=Example, C=US')
    Check ((Get-Hits) -eq $all) 'a look-alike signer is listed'
    $signer.Clear()

    # ------------------------------------------------ preview and selection
    $hits = @(Get-WindowsNetcat $win)
    Check (@($hits | Where-Object { $_.Bad }).Count -eq 0 -and $hits[0].Note -match 'README') 'review entries only, with a note'
    $said.Clear()
    $picked = @(Pick @(Group-Files $hits) 'Remove')
    Check ($picked.Count -eq 0 -and $asked -eq 0) 'preview asks nothing and picks nothing'
    Check (@($said | Where-Object { $_ -match '\[\?\]' }).Count -eq 5 -and @($said | Where-Object { $_ -match '\[!\]' }).Count -eq 0) 'all shown as [?]'
    Check ((Get-State $root) -eq $before) 'search and preview change no files'
    $Apply = $true
    foreach ($a in 'flagged', '!', '') { $answers.Enqueue($a); Check (@(Pick @(Group-Files $hits) 'Remove').Count -eq 0) "answer '$a' picks none of them" }

    # ------------------------------------------------ protected paths and links
    New-Dummy "$root\CCS\System32\nc.exe"
    Check ((Get-Hits @() "$root\CCS") -eq '') 'a scoring path is never listed'
    [void][IO.Directory]::CreateDirectory("$root\linked")
    New-Item -ItemType Junction -Path "$root\linked\SysWOW64" -Value "$win\SysWOW64" | Out-Null; $links.Add("$root\linked\SysWOW64")
    New-Item -ItemType Junction -Path "$root\winlink" -Value $win | Out-Null; $links.Add("$root\winlink")
    Check ((Get-Hits @() "$root\linked") -eq '') 'a junction in place of SysWOW64 is not followed'
    Check ((Get-Hits @() "$root\winlink") -eq '') 'a junction in place of the Windows folder is not followed'
    Check (-not (Test-PlainPath "$root\winlink\System32\nc.exe")) 'rejects a linked ancestor at move time'
    [void][IO.Directory]::CreateDirectory("$root\filelink\System32")
    $canLink = $true
    try { New-Item -ItemType SymbolicLink -Path "$root\filelink\System32\nc.exe" -Value $nc | Out-Null } catch { $canLink = $false }
    if ($canLink) { Check ((Get-Hits @() "$root\filelink") -eq '') 'a file link is left alone' }
    else { Write-Output 'SKIP file link: creating one needs an elevated PowerShell or developer mode' }

    # ------------------------------------------------ backup folder
    $backup = New-BackupFolder "$root\backup"
    New-Dummy "$backup\files\0001.removed" 'from the first run'
    $second = New-BackupFolder "$root\backup"
    Check ($backup -eq "$root\backup" -and $second -eq "$root\backup-2") 'a second run in the same second gets its own folder'
    Check ([IO.File]::ReadAllText("$backup\files\0001.removed") -eq 'from the first run') 'the first backup is untouched'
    New-Dummy "$root\old\mine.txt"
    Check ((New-BackupFolder "$root\old") -eq "$root\old-2" -and -not (Test-Path -LiteralPath "$root\old\UNDO.txt")) 'an existing folder is never reused'
    $backup = $second; $undoFile = "$backup\UNDO.txt"
    New-Dummy "$root\settings.ini" 'version one'
    Save-ConfigBackup "$root\settings.ini" "$backup\settings.ini"
    New-Dummy "$root\settings.ini" 'version two'
    Check ((Throws { Save-ConfigBackup "$root\settings.ini" "$backup\settings.ini" }) -and [IO.File]::ReadAllText("$backup\settings.ini") -eq 'version one') 'config backup verified and never overwritten'
    Check ((Throws { Save-ConfigBackup "$root\winlink\System32\nc.exe" "$backup\linked.txt" }) -and -not (Test-Path -LiteralPath "$backup\linked.txt")) 'redirected source is rejected'

    # ------------------------------------------------ move and undo
    function Get-UndoLines { return @(Get-Content -LiteralPath $undoFile | Where-Object { $_ -and $_ -notmatch '^#' }) }
    function Invoke-LastUndo {
        $line = @(Get-UndoLines)[-1]
        if ($line -notlike '`[IO.File`]::Move(*' -or [regex]::Matches($line, [regex]::Escape($root.Replace("'", "''"))).Count -ne 2) { throw "Unexpected undo command: $line" }
        & ([scriptblock]::Create($line))
    }
    New-Dummy $nc 'original one'
    $answers.Enqueue('1'); $answers.Enqueue('y')
    $picked = @(Pick @(Group-Files @($hits | Where-Object { $_.Path -eq $nc })) 'Remove')
    Remove-PickedFiles $picked
    $kept = "$backup\files\0001.removed"
    Check (-not (Test-Path -LiteralPath $nc) -and [IO.File]::ReadAllText($kept) -eq 'original one' -and $done -eq 1 -and $moved -eq 1) 'a picked file is moved to the backup'
    Check (@(Import-Csv -LiteralPath "$backup\moved-files.csv")[0].OriginalPath -eq $nc) 'the move is written down'
    Check ([IO.File]::ReadAllText("$kept.origin") -ceq $nc) 'interrupted run can map a numbered backup to its original path'
    New-Dummy $nc 'newer file'
    Check ((Throws { Invoke-LastUndo }) -and [IO.File]::ReadAllText($nc) -eq 'newer file' -and (Test-Path -LiteralPath $kept)) 'undo does not overwrite a newer file'
    [IO.File]::Delete($nc)
    Invoke-LastUndo
    Check ([IO.File]::ReadAllText($nc) -eq 'original one' -and -not (Test-Path -LiteralPath $kept)) 'undo puts the original back'

    # ------------------------------------------------ failed moves
    function Test-FailedMove([string]$label, [string]$expect) {
        $undoBefore = [IO.File]::ReadAllText($undoFile); $csvBefore = [IO.File]::ReadAllText("$backup\moved-files.csv"); $filesBefore = Get-State "$backup\files"
        $failBefore = $script:failed; $doneBefore = $script:done; $movedBefore = $script:moved; $script:said.Clear()
        Remove-PickedFiles (New-Entry 'test' $false $nc)
        Check ((Test-Path -LiteralPath $nc) -and $script:deleted -eq 0) "${label}: the original stays"
        Check ($script:failed -eq $failBefore + 1 -and $script:done -eq $doneBefore -and $script:moved -eq $movedBefore -and ($script:said -join ' ') -match $expect) "${label}: reported as failed"
        Check ([IO.File]::ReadAllText($undoFile) -eq $undoBefore -and [IO.File]::ReadAllText("$backup\moved-files.csv") -eq $csvBefore -and (Get-State "$backup\files") -eq $filesBefore) "${label}: no undo, no record, no marker file"
    }
    $realMove = ${function:Move-NoReplace}
    function Move-NoReplace([string]$from, [string]$to) { throw 'Operation did not complete successfully because the file contains a virus or potentially unwanted software.' }
    Test-FailedMove 'antivirus block' 'FAILED.*Defender.*NOT deleted'
    ${function:Move-NoReplace} = $realMove
    $lock = [IO.File]::Open($nc, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    Test-FailedMove 'file in use' 'FAILED.*NOT deleted'
    $lock.Dispose(); $lock = $null
    $taken = Join-Path "$backup\files" ('{0:0000}.removed' -f ($fileNo + 1))
    New-Dummy $taken 'already here'
    Test-FailedMove 'backup name taken' 'FAILED.*NOT deleted'
    $Keep=@('netcat')
    Test-FailedMove 'protected alias at move time' 'FAILED.*protected'
    $Keep=@()
    Check ([IO.File]::ReadAllText($taken) -eq 'already here' -and [IO.File]::ReadAllText($nc) -eq 'original one') 'neither file is overwritten'
    Remove-PickedFiles (New-Entry 'test' $false $nc)
    Check (-not (Test-Path -LiteralPath $nc) -and [IO.File]::ReadAllText($movedTo) -eq 'original one') 'the next try uses a new name'
    Check ($stopped -eq 0 -and $deleted -eq 0) 'no process stopped, nothing deleted'

    # ------------------------------------------------ folders with the same name
    function Get-Date([string]$Format) { return '101112' }
    New-Dummy "$root\a\Tool\x.txt" 'a'; New-Dummy "$root\b\Tool\x.txt" 'b'
    Move-FolderToBackup "$root\a\Tool" 'moved a'; Move-FolderToBackup "$root\b\Tool" 'moved b'
    Check ([IO.File]::ReadAllText("$backup\folders\Tool 101112\x.txt") -eq 'a' -and [IO.File]::ReadAllText("$backup\folders\Tool 101112-2\x.txt") -eq 'b') 'two folders with one name stay apart'
    New-Dummy "$root\c\Tool\keep.txt"
    $Keep=@("$root\c\Tool\keep.txt")
    Move-FolderToBackup "$root\c\Tool" 'protected folder'
    Check (Test-Path -LiteralPath "$root\c\Tool\keep.txt") 'protected descendant blocks moving its parent'

    # ------------------------------------------------ -Keep and web files; how the script uses the parts
    $Keep = @('C:\inetpub\training', 'iis')
    Check ((Get-KeepPath 'C:\inetpub\Training\a.php') -eq 'C:\inetpub\training' -and -not (Get-KeepPath 'C:\inetpub\iis\a.php')) 'a -Keep path protects, a plain word does not'
    Check ($main -match '(?s)foreach \(\$f in Get-ChildItem \$w [^\r\n]+\r?\n\s*if \(\(Get-KeepPath \$f\.FullName\)[^\r\n]+continue \}\r?\n\s*\$txt = Get-Content') 'the web search checks -Keep before it reads a file'
    Check ($main -match '(?s)# PowerShell profiles run.*?if \(\(Get-KeepPath \$f\.FullName\).*?continue \}\r?\n\s*\$txt = ') 'profiles checked before reading'
    Check ($main.Contains('Pick @(Group-Files $winTools)') -and $main.Contains("Get-WindowsNetcat ([Environment]::GetFolderPath('Windows'))")) 'System32 and SysWOW64 have their own list'
    Check ($main -notmatch '(?m)(^|[;{]) *\$found *=') 'the file search does not reset the counter of the last message'
    Check ($main -match 'Is64BitOperatingSystem\s+-and\s+-not\s+\[Environment\]::Is64BitProcess') 'a 32-bit PowerShell on 64-bit Windows is stopped'
    Check (@([IO.File]::ReadAllBytes($source) | Where-Object { $_ -gt 127 }).Count -eq 0) 'Cleanup.ps1 is ASCII'
} catch {
    $code = 1
    Write-Output "$($_.Exception.Message)  (line $($_.InvocationInfo.ScriptLineNumber))"
    Write-Output $_.ScriptStackTrace
} finally {
    if ($lock) { $lock.Dispose() }
    try {
        foreach ($l in $links) { if ([IO.Directory]::Exists($l)) { [IO.Directory]::Delete($l) } }   # the link only, not what it points to
        if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
    } catch { $code = 1; Write-Output "FAIL could not remove $root - $($_.Exception.Message)" }
}
if ($code) { Write-Output "FAILED after $checks passed check(s)" } else { Write-Output "All $checks checks passed" }
exit $code
