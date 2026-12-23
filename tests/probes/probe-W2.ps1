# W2: does a denied registry write / failed firewall cmdlet reach 'catch'? Enum key is read-only for administrators. Changes nothing if denied.
$ErrorActionPreference='Continue'
$p='HKLM:\SYSTEM\CurrentControlSet\Enum\ROOT'; $r='no exception, script would print "set"'; $f='no exception, script would print success'
try { New-ItemProperty -LiteralPath $p -Name CPProbe -Value 1 -PropertyType DWord -Force 2>$null | Out-Null } catch { $r='exception' }
$there=$null -ne (Get-Item -LiteralPath $p).GetValue('CPProbe',$null); if ($there) { Remove-ItemProperty -LiteralPath $p -Name CPProbe -Force }
try { Set-NetFirewallProfile -Name 'NoSuchProfile' -Enabled True 2>$null } catch { $f='exception' }
"W2: registry write really happened=$there, outcome=[$r]; firewall cmdlet on a bad profile: [$f]"
