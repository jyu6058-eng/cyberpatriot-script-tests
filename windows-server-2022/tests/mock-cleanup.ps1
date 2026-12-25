# Windows PowerShell 5.1. Load only named functions, never the script body.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\scripts\Cleanup.ps1'
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw ($parseErrors -join ' ') }
$functions = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($name in @(
    'Get-KeepWord','Get-ToolAliases','Get-KeptFile','Get-KeptShare','Get-KeptSite','Test-ProtectedFolder',
    'Get-ShareDescriptor','Get-ReadOnlyDescriptor','Get-ShareUndo','Q','Get-StartupUndo','Test-TaskNeedsPassword',
    'Get-ServiceBlockReason','Stop-SelectedService','New-Entry','Get-SshChanges','Get-SshReplacement','Do-It','Set-SshSelection','Get-UnverifiedKeep',
    'Get-NamedKeep','Get-ProtectedChildren','Get-LooseKeyFiles','Get-RegData','Get-RunningDependents','Split-Command','Add-Failure'
)) {
    $def = @($functions | Where-Object { $_.Name -eq $name })
    if ($def.Count -ne 1) { throw "Missing or duplicate function $name" }
    . ([scriptblock]::Create($def[0].Extent.Text))
}
function Check($ok, $why) { if (-not $ok) { throw $why } }
function Say { }
$script:keepUsed = @{}
foreach ($pair in @('IIS Web Server','iis'), @('Web Server (IIS)','web'), @('FTP Server','ftp'),
    @('Remote Desktop (RDP)','rdp'), @('Print Server','print'), @('Microsoft SQL Server','sql')) {
    $Keep = @($pair[0])
    Check ((Get-KeepWord @() @($pair[1])) -eq $pair[0]) "Missed role $($pair[0])"
}
$Keep = 'iis','web','Wireshark'
Check (-not (Get-KeepWord @('IISCacheSvc','WebHelper') -Exact)) 'A substring hid a suspicious item'
Check (Get-KeptFile 'X:\lab\wireshark.exe') 'Missed portable tool'
Check (Get-KeptFile 'X:\lab\npcap-1.exe') 'Missed tool dependency'
$share = [pscustomobject]@{ Name = 'Upload'; Path = 'X:\lab'; SecurityDescriptor = 'D:(D;;FA;;;BG)(A;;0x1301bf;;;WD)(A;;FA;;;BA)' }
$Keep = @('Upload')
Check (Get-KeptShare $share) 'Share name was ignored'
$site = [pscustomobject]@{ Name = 'Test'; PhysicalPath = 'X:\sites\drop'; Bindings = @{ Collection = @(@{ protocol = 'ftp' }) } }
$Keep = @('FTP Server')
Check (Get-KeptSite $site) 'FTP role was ignored'
Check (-not (Test-ProtectedFolder 'X:\sites' @($site.PhysicalPath))) 'The parent of a kept folder was hidden'
Check (((Get-ProtectedChildren 'X:\sites' @($site.PhysicalPath, 'X:\sites', 'X:\sitesold')) -join ',') -eq $site.PhysicalPath) 'The kept child of a folder was missed'
Check (Test-ProtectedFolder 'X:\sites\drop\in' @($site.PhysicalPath)) 'A folder inside a kept folder was offered'
Check (-not (Test-ProtectedFolder 'X:\site' @($site.PhysicalPath))) 'Folder boundary ignored'
$Keep = @('X:\sites\drop\incoming')
Check (Get-KeptSite $site) 'FTP child was ignored'
Check (Test-ProtectedFolder 'X:\sites\drop\incoming\a' @()) 'A folder inside a -Keep path was offered'
$Keep = @('Upload','iis','X:\lab\a')
Check ((Get-NamedKeep 'upload' 'X:\other') -and (Get-NamedKeep 'x' 'X:\lab') -and (Get-NamedKeep 'x' 'X:\lab\a\b')) 'A kept name or path was not protected'
Check (-not (Get-NamedKeep 'iis site' 'X:\labs')) 'A role word protected the write access of a folder'
$Keep = @('X:\lab')
Check (Get-KeptShare $share) 'Share path was ignored'
Check ((Get-ShareUndo $share).Contains($share.SecurityDescriptor)) 'Share undo dropped an ACE'
$edited = Get-ReadOnlyDescriptor $share 'S-1-1-0'
$acl = (New-Object Security.AccessControl.RawSecurityDescriptor($edited)).DiscretionaryAcl
Check ($acl.Count -eq 3 -and $acl[0].AceType -eq 'AccessDenied' -and $acl[1].AccessMask -eq 0x1200a9 -and $acl[2].AccessMask -eq 0x1f01ff) 'Unrelated ACE changed'
$share.SecurityDescriptor = 'D:(D;;FA;;;BG)'
Check ((Get-ShareUndo $share).Contains($share.SecurityDescriptor)) 'Deny-only share lost its descriptor'

function Get-Item { $script:fakeValue }
$script:fakeValue = New-Object PSObject
$fakeValue | Add-Member ScriptMethod GetValueKind { 'ExpandString' }
$fakeValue | Add-Member ScriptMethod GetValue { '%LAB%\app.exe' }
$restore = Get-StartupUndo 'mock' "app's entry"
Check ($restore.Contains("'app''s entry'") -and $restore.Contains('%LAB%\app.exe') -and $restore.Contains('ExpandString') -and $restore -notmatch 'reg.exe import') 'Startup undo lost the value or type'
Check (Test-TaskNeedsPassword @{ Principal = @{ LogonType = 'Password' } }) 'Saved password task was offered'

$script:calls = @()
$catalog = @{ 'KeptSvc' = @('Kept', @('mail'), $true) }; $neverStop = @('Core'); $engineSvcRx = '^engine$'
function Get-NetTCPConnection { $script:connected }
function Set-ItemProperty { throw 'mock: unexpected registry write' }
function Get-Item { }
function Get-Service { [pscustomobject]@{ Status = 'Running'; DependentServices = $script:deps } }
function Stop-Service { param($Name,[switch]$Force) $script:calls += "stop $Force" }
function Set-Service { $script:calls += 'disable' }
$svc = @{ Name = 'TermService'; State = 'Running'; StartMode = 'Auto' }
$script:deps = @(); $script:connected = @(1); Check (Get-ServiceBlockReason $svc) 'RDP was offered while somebody uses it'
$script:connected = @(); $session = $env:SESSIONNAME; $env:SESSIONNAME = 'Console'; Check (-not (Get-ServiceBlockReason $svc)) 'Unused RDP was not offered'; $env:SESSIONNAME = $session
$svc.Name = 'Sample'
$Keep = @('mail')
foreach ($n in 'Core','engine','KeptSvc') {
    $script:deps = @(@{ Name = $n; DisplayName = $n; Status = 'Running' }); $stopped = $true
    try { Stop-SelectedService $svc } catch { $stopped = $false; Check ("$_" -match "$n needs it") 'Missing dependency reason' }
    Check (-not $stopped -and -not $script:calls.Count) "The service that $n needs was stopped"
}
$script:deps = @(@{ Name = 'Core'; Status = 'Stopped' }, @{ Name = 'Plain'; DisplayName = 'Plain'; Status = 'Running' })
Stop-SelectedService $svc
Check (($script:calls -join ',') -eq 'stop True,disable') 'A service with an ordinary dependent was not stopped'
$script:calls = @()
$script:deps = @()
Stop-SelectedService $svc
Check (($script:calls -join ',') -eq 'stop False,disable') 'Unexpected service operations'

$config = "StrictModes no`r`nPermitRootLogin yes`r`nMatch User test`r`nPermitRootLogin no`r`nPermitRootLogin yes"
$changes = @(Get-SshChanges $config 'sample' $true '')
Check ($changes.Count -eq 2 -and $changes[0].Bad -and $changes[0].Data.New -match 'StrictModes yes') 'StrictModes was not offered, or a Match block was'
function Get-LooseKeyFiles { 'X:\keys' }
$changes = @(Get-SshChanges $config 'sample' $true '')
Check (-not $changes[0].Bad -and $changes[0].Text -match 'FIRST fix the permissions of X:.keys' -and $changes[1].Bad) 'StrictModes would lock out a key with loose permissions'
$changes = @($changes[1])
Check ((Get-SshReplacement $config $changes) -ceq $config.Replace("yes`r`nMatch","no`r`nMatch")) 'SSH change affected another line'
$keys = "sample-one`nsample-two`nsample-one"
$choices = @(Get-SshChanges $keys 'sample' $false 'test')
Check ((Get-SshReplacement $keys @($choices[0])) -ceq "sample-two`nsample-one") 'Removed the wrong line'
Check (-not $choices[0].Bad) 'Key removal included in flagged'

$script:done = 0; $script:failed = 0; $script:journal = @(); $undoFile = 'mock'
function Add-Content { param($LiteralPath, $Value) if ($script:deny) { throw 'mock disk error' }; $script:journal += $Value }
Do-It 'partial' { $script:journal += 'action'; throw 'mock failure' } { $true } 'undo' { $script:journal += 'rollback' }
Check (($journal -join '|') -eq '# STARTED partial|undo|action|rollback|# ROLLED BACK partial|') 'Journal order or rollback'
Do-It 'unverified' { } { $false } 'recover'
Check ($failed -eq 2 -and $done -eq 0 -and $journal -contains 'recover') 'Failed check lost its recovery command'
$script:deny = $true
Do-It 'blocked' { $script:journal += 'unsafe' } { $true } 'undo'
Check ($failed -eq 3 -and $done -eq 0) 'A failed journal write must cost only its own item and be counted'
Check ($journal -notcontains 'unsafe') 'Changed state after a failed journal write'
$unknown = @(Get-UnverifiedKeep @('Print Server','prnit') @{ Spooler = @('Spooler',@('print'),$false) })
Check ($unknown.Count -eq 1 -and $unknown[0] -eq 'prnit') 'Early role warning'

# Exercise validation and recovery entirely in memory. No file or service calls.
function Get-CimInstance { @{ PathName = "$env:windir\System32\OpenSSH\sshd.exe"; State = 'Running' } }
function Test-Signed { $true }
function Read-SshFile($path) { $script:memory[$path] }
function Write-SshFile($path,$content) { $script:memory[$path] = $content }
function Save-SshFile($path,$dest) { $script:memory[$dest] = $script:memory[$path] }
function Restore-SshFile($path,$src) { $script:memory[$path] = $script:memory[$src] }
function Assert-SshConfig($binary,$path) { if ($script:reject -and $path -eq 'copy.candidate') { throw 'mock validation' } }
function Restart-Service { $script:restarts++; if ($script:restarts -eq 1) { throw 'mock restart' } }
$script:deny = $false; $script:reject = $true; $script:restarts = 0; $script:memory = @{ sample = $config }
try { Set-SshSelection 'sample' $config $changes 'copy' } catch { Check ("$_" -match 'mock validation') 'Unexpected validation error' }
Check ($memory.sample -ceq $config -and $restarts -eq 0) 'Rejected candidate reached service'
$script:reject = $false
Set-SshSelection 'sample' $config $changes 'copy'
Check ($memory.sample -ceq $config -and $restarts -eq 2 -and $journal -contains '# ROLLED BACK updated sample') 'Restart failure did not restore original file and service'
'Cleanup mock tests passed'
