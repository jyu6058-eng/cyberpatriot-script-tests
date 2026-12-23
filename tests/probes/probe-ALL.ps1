# Facts for check-2's fixes. Windows PowerShell 5.1, elevated, throwaway VM. Cleans up after itself.
$ErrorActionPreference='Continue'
# X1 / W7: which form of -Member do the group cmdlets accept? (Users.ps1:131 passes a SID object)
$g='CPProbeGrp'; $n='cpprobeusr'
try {
  New-LocalGroup $g -ErrorAction Stop | Out-Null; $u=New-LocalUser $n -Password (ConvertTo-SecureString 'Pr0be!Pr0be!77' -AsPlainText -Force) -ErrorAction Stop
  try { Add-LocalGroupMember -Group $g -Member $u.SID -ErrorAction Stop; 'X1: -Member <SID object>: accepted' } catch { "X1: -Member <SID object>: REFUSED: $($_.Exception.Message)" }
  try { Add-LocalGroupMember -Group $g -Member $u.SID.Value -ErrorAction Stop; 'X1: -Member <SID text> (add): accepted' } catch { "X1: -Member <SID text> (add): $($_.Exception.Message)" }
  try { Add-LocalGroupMember -Group $g -Member $u.SID.Value -ErrorAction Stop; 'X1: adding twice: no error' } catch { "X1: adding twice: id=$($_.FullyQualifiedErrorId)" }
  try { Remove-LocalGroupMember -Group $g -Member $u.SID.Value -ErrorAction Stop; "X1: remove by SID text: ok, members left $(@(Get-LocalGroupMember $g).Count)" } catch { "X1: remove by SID text: $($_.Exception.Message)" }
  # orphan: add the user, delete the account, remove what is left
  Add-LocalGroupMember -Group $g -Member $n; Remove-LocalUser $n
  $a=[ADSI]"WinNT://$env:COMPUTERNAME/$g,group"
  "W7: orphan after deleting a member: ADSI lists $(@($a.Invoke('Members')).Count)"
  $o='S-1-5-21-1111111111-2222222222-3333333333-1105'; try { $a.Add("WinNT://$o") } catch { "W7: cannot add orphan: $($_.Exception.Message)" }
  $cls=@($a.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Class','GetProperty',$null,$_,$null) }); "W7: orphan Class=[$($cls -join ',')]"
  try { Remove-LocalGroupMember -Group $g -Member $o -ErrorAction Stop; "W7: Remove-LocalGroupMember on the orphan SID text: ok, ADSI lists $(@($a.Invoke('Members')).Count)" } catch { "W7: Remove-LocalGroupMember on the orphan SID text: $($_.Exception.Message)" }
} catch { "X1: setup failed: $($_.Exception.Message)" } finally { Remove-LocalUser $n -ErrorAction SilentlyContinue; Remove-LocalGroup $g -ErrorAction SilentlyContinue }
# W2: refused registry write on a key with a deny entry
$k='HKLM:\SOFTWARE\CPProbeDeny'; New-Item $k -Force | Out-Null
$acl=Get-Acl $k; $rule=New-Object Security.AccessControl.RegistryAccessRule('Everyone','SetValue','Deny'); $acl.AddAccessRule($rule); Set-Acl $k $acl
$r='no exception (old code prints set)'; try { New-ItemProperty -LiteralPath $k -Name A -Value 1 -PropertyType DWord -Force 2>$null | Out-Null } catch { $r='exception' }; "W2: without Stop: $r"
$r='no exception'; try { New-ItemProperty -LiteralPath $k -Name A -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null } catch { $r="exception: $($_.Exception.Message)" }; "W2: with Stop: $r; value there=$($null -ne (Get-Item $k).GetValue('A',$null))"
$acl.RemoveAccessRule($rule) | Out-Null; Set-Acl $k $acl; Remove-Item $k -Recurse -Force
# W5: record + undo round trip on every value type, with the code of the fix
$ast=[System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\new\Harden.ps1",[ref]$null,[ref]$null)
if ($ast) {
  $ast.FindAll({param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -in 'Say','Save-Old','Set-Reg','Remove-RegValue','Repair-AfterPolicy'},$true) | ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }
  $backup="$env:TEMP\cpprobe"; New-Item $backup -ItemType Directory -Force | Out-Null; $DryRun=$false; $log=New-Object System.Collections.Generic.List[string]; $undo=New-Object System.Collections.Generic.List[object]; $want=[ordered]@{}
  $k='HKLM:\SOFTWARE\CPProbeUndo'; New-Item $k -Force | Out-Null
  $orig=[ordered]@{ D=@('DWord',7); Big=@('DWord',-1); Q=@('QWord',[long]5000000000); S=@('String','it''s "x" $a `b'); E=@('ExpandString','%windir%\y'); M=@('MultiString',[string[]]('a "1"','b')); M0=@('MultiString',[string[]]@()); B=@('Binary',[byte[]](0,1,255)); '\\*\SHARE'=@('String','star') }
  foreach ($x in $orig.Keys) { [Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\CPProbeUndo',$x,$orig[$x][1],[Microsoft.Win32.RegistryValueKind]$orig[$x][0]) }
  reg export HKLM\SOFTWARE\CPProbeUndo "$backup\a.reg" /y | Out-Null
  foreach ($x in 'D','Big','Q') { Set-Reg $k $x 1 6>$null }; foreach ($x in 'S','E') { Set-Reg $k $x 'new' 'String' 6>$null }; foreach ($x in 'M','M0','B') { Remove-RegValue $k $x 6>$null }; Set-Reg $k 'Added' 1 6>$null
  Save-Old (Get-Item -LiteralPath $k) $k '\\*\SHARE'; reg add HKLM\SOFTWARE\CPProbeUndo /v '\\*\SHARE' /t REG_SZ /d changed /f | Out-Null
  $t=[regex]::Match([IO.File]::ReadAllText("$PSScriptRoot\new\Harden.ps1"),"(?s)@'\r?\n(# Puts back every.*?)\r?\n'@").Groups[1].Value; Set-Content "$backup\undo-registry.ps1" $t -Encoding ASCII
  & "$backup\undo-registry.ps1" 6>&1 | Where-Object { "$_" -match 'FAILED' }
  reg export HKLM\SOFTWARE\CPProbeUndo "$backup\b.reg" /y | Out-Null
  "W5: registry identical after undo-registry.ps1: $((Get-FileHash "$backup\a.reg").Hash -eq (Get-FileHash "$backup\b.reg").Hash)"
  Remove-Item $k -Recurse -Force; Remove-Item $backup -Recurse -Force
} else { 'W5: new\Harden.ps1 not next to this probe' }
# W5(d): does secedit take a right away when the .inf lists it empty?
"[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeDenyBatchLogonRight = *S-1-5-32-546" | Set-Content "$env:TEMP\p1.inf" -Encoding Unicode
secedit /export /cfg "$env:TEMP\p0.inf" /areas USER_RIGHTS /quiet | Out-Null; $before=[string](Get-Content "$env:TEMP\p0.inf" | Where-Object { $_ -match '^SeDenyBatch' })
secedit /configure /db "$env:TEMP\p1.sdb" /cfg "$env:TEMP\p1.inf" /areas USER_RIGHTS /quiet | Out-Null
secedit /export /cfg "$env:TEMP\p2.inf" /areas USER_RIGHTS /quiet | Out-Null; $mid=[string](Get-Content "$env:TEMP\p2.inf" | Where-Object { $_ -match '^SeDenyBatch' })
(Get-Content "$env:TEMP\p1.inf") -replace '^SeDenyBatchLogonRight.*',$(if ($before) { $before } else { 'SeDenyBatchLogonRight =' }) | Set-Content "$env:TEMP\p3.inf" -Encoding Unicode
secedit /configure /db "$env:TEMP\p3.sdb" /cfg "$env:TEMP\p3.inf" /areas USER_RIGHTS /quiet | Out-Null
secedit /export /cfg "$env:TEMP\p4.inf" /areas USER_RIGHTS /quiet | Out-Null; "W5d: before=[$before] given=[$mid] after undo=[$(Get-Content "$env:TEMP\p4.inf" | Where-Object { $_ -match '^SeDenyBatch' })]"
Remove-Item "$env:TEMP\p?.inf","$env:TEMP\p?.sdb","$env:TEMP\p?.jfm" -Force -ErrorAction SilentlyContinue
# X3/W1: exit code of gpupdate with piped answers, and audit.csv in local Group Policy
$sw=[Diagnostics.Stopwatch]::StartNew(); 'n','n' | gpupdate /force | Out-Null; "W1: gpupdate exit $LASTEXITCODE in $([int]$sw.Elapsed.TotalSeconds) s"
$gp="$env:windir\System32\GroupPolicy"; $sv="$env:TEMP\gp-save"; $had=Test-Path $gp; if ($had) { Copy-Item $gp $sv -Recurse -Force }
auditpol /backup /file:"$env:TEMP\aud.csv" | Out-Null
try {
  New-Item "$gp\Machine\Microsoft\Windows NT\Audit" -ItemType Directory -Force | Out-Null
  "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value`r`n,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},No Auditing,,0" | Set-Content "$gp\Machine\Microsoft\Windows NT\Audit\audit.csv" -Encoding ASCII
  "[General]`r`ngPCMachineExtensionNames=[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]`r`nVersion=1" | Set-Content "$gp\gpt.ini" -Encoding ASCII
  auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null
  gpupdate /target:computer /force | Out-Null
  "W1: planted audit.csv, Logon after gpupdate: $((auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' | Where-Object { $_ -match '\S' } | Select-Object -Last 1).Trim())   (No Auditing = it came back)"
} finally {
  Remove-Item $gp -Recurse -Force -ErrorAction SilentlyContinue; if ($had) { Copy-Item $sv $gp -Recurse -Force }; gpupdate /target:computer /force | Out-Null
  auditpol /restore /file:"$env:TEMP\aud.csv" | Out-Null; Remove-Item $sv,"$env:TEMP\aud.csv" -Recurse -Force -ErrorAction SilentlyContinue
}
# W12: does the policy value win over the local setting?
$p='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; $hadP=$null -ne (Get-Item $p -ErrorAction SilentlyContinue)
$oldP=if ($hadP) { (Get-Item $p).GetValue('AllowBasic',$null) } else { New-Item $p -Force | Out-Null }
"W12: local Basic=$((Get-Item WSMan:\localhost\Service\Auth\Basic).Value)"
New-ItemProperty $p -Name AllowBasic -Value 0 -PropertyType DWord -Force | Out-Null; Start-Sleep 3; "W12: with policy AllowBasic=0 the effective value is $((Get-Item WSMan:\localhost\Service\Auth\Basic).Value)"
if ($null -ne $oldP) { Set-ItemProperty $p -Name AllowBasic -Value $oldP } else { Remove-ItemProperty $p -Name AllowBasic }; if (-not $hadP) { Remove-Item $p -Force }
# W4: a logon with a password that must be changed (what NLA sees)
"FACT SESSIONNAME=[$env:SESSIONNAME] desktop=[$([Environment]::GetFolderPath('Desktop'))]"
# N1, N3, N4, N6, W10: what do the new checks say on this stock VM? (count + lines = false alarms)
if (Test-Path "$PSScriptRoot\new\Audit.ps1") {
  & "$PSScriptRoot\new\Audit.ps1" -Quick 6>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'Microsoft folder but suspicious|loads a DLL from outside|LSA .* contains|NullSession|ForceGuest|Shadow|Defender setting|Defender always|archives|local setting|MinEncryption|Edge |record only|includes everybody|EVERYTHING|web shell|^\[!\] Se|whole drive' }
}
