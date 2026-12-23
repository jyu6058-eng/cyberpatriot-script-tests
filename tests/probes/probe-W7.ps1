# W7: does one unresolvable SID in Administrators break Get-LocalGroupMember, and does ADSI still list everybody?
$g=(Get-LocalGroup -SID S-1-5-32-544).Name; $sid='S-1-5-21-1111111111-2222222222-3333333333-1105'
$a=[ADSI]"WinNT://$env:COMPUTERNAME/$g,group"
try { $a.Add("WinNT://$sid") ; "W7: orphan SID added" } catch { "W7: adding orphan failed: $($_.Exception.Message)" }
try { $m=@(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop); "W7: Get-LocalGroupMember OK, $($m.Count) members: $($m.Name -join ', ')" } catch { "W7: Get-LocalGroupMember FAILED: $($_.Exception.Message)" }
$l=@($a.Invoke('Members') | ForEach-Object { $b=$_.GetType().InvokeMember('objectSid','GetProperty',$null,$_,$null); $n=$_.GetType().InvokeMember('Name','GetProperty',$null,$_,$null); "$n=" + (New-Object Security.Principal.SecurityIdentifier($b,0)).Value })
"W7: ADSI lists $($l.Count): $($l -join '; ')"
"W7: net localgroup:"; net localgroup $g
try { $a.Remove("WinNT://$sid") } catch { "W7: remove failed: $($_.Exception.Message)" }
# extra facts for the fixes
"FACT build $([Environment]::OSVersion.Version) ; 64-bit $([Environment]::Is64BitProcess)"
"FACT winrm: $(try { (Get-Item WSMan:\localhost\Service\Auth\Basic -ErrorAction Stop).Value } catch { $_.Exception.Message }) / $(try { (Get-Item WSMan:\localhost\Service\AllowUnencrypted -ErrorAction Stop).Value } catch { $_.Exception.Message })"
try { New-LocalUser -Name ('x'*25) -Password (ConvertTo-SecureString 'Aa1!Aa1!Aa1!Aa1!' -AsPlainText -Force) -ErrorAction Stop } catch { "FACT 25-character name: $($_.Exception.Message)" }
$r='continues'; try { New-LocalUser -Name ('y'*25) -Password (ConvertTo-SecureString 'Aa1!Aa1!Aa1!Aa1!' -AsPlainText -Force) 2>$null } catch { $r='exception' }; "FACT New-LocalUser with a bad name without -ErrorAction Stop: $r"
& "$env:windir\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "'FACT 32-bit PowerShell: LocalAccounts found=' + [bool](Get-Command Get-LocalUser -ErrorAction SilentlyContinue) + ', secedit=' + [bool](Get-Command secedit -ErrorAction SilentlyContinue)"
