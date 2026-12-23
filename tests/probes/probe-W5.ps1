# W5: 'reg import' of a backup does not remove values added later. Own HKCU key, removed at the end.
$k='HKCU:\Software\CPProbe5'; $f="$env:TEMP\cpprobe5.reg"
New-Item $k -Force | Out-Null; New-ItemProperty $k -Name Old -Value 1 -PropertyType DWord -Force | Out-Null
cmd /c "reg export HKCU\Software\CPProbe5 `"$f`" /y >nul 2>&1"
Set-ItemProperty $k Old 9; New-ItemProperty $k -Name Added -Value 1 -PropertyType DWord -Force | Out-Null
cmd /c "reg import `"$f`" >nul 2>&1"
$x=Get-ItemProperty $k; "W5: after reg import Old=$($x.Old) (want 1), Added=$($x.Added) -> $(if ($x.Added -eq 1) {'BUG CONFIRMED: added value survives the undo'} else {'not reproduced'})"
Remove-Item $k -Recurse -Force; Remove-Item $f -Force
