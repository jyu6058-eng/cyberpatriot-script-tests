# W1: does 'gpupdate /force' put a Registry.pol value back over a direct registry edit? Uses a harmless key; restores everything.
$k='HKLM:\SOFTWARE\Policies\CPProbe'; $gp="$env:windir\System32\GroupPolicy"; $sv="$env:TEMP\gp-probe-save"
Remove-Item $sv -Recurse -Force -ErrorAction SilentlyContinue
$had=Test-Path $gp; if ($had) { Copy-Item $gp $sv -Recurse -Force }
try {
  New-Item "$gp\Machine" -ItemType Directory -Force | Out-Null
  $u=[Text.Encoding]::Unicode
  $b=[Text.Encoding]::ASCII.GetBytes('PReg')+[BitConverter]::GetBytes([uint32]1)+$u.GetBytes("[Software\Policies\CPProbe`0;Bad`0;")+[BitConverter]::GetBytes([uint32]4)+$u.GetBytes(';')+[BitConverter]::GetBytes([uint32]4)+$u.GetBytes(';')+[BitConverter]::GetBytes([uint32]1)+$u.GetBytes(']')
  [IO.File]::WriteAllBytes("$gp\Machine\Registry.pol",[byte[]]$b)
  "[General]`r`ngPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]`r`nVersion=1" | Set-Content "$gp\gpt.ini" -Encoding ASCII
  gpupdate /target:computer /force | Out-Null
  $p1=(Get-ItemProperty $k -ErrorAction SilentlyContinue).Bad
  New-Item $k -Force | Out-Null; New-ItemProperty $k -Name Bad -Value 0 -PropertyType DWord -Force | Out-Null   # what Set-Reg does
  gpupdate /target:computer /force | Out-Null
  $p2=(Get-ItemProperty $k -ErrorAction SilentlyContinue).Bad
  "W1: policy applied=$p1; hardened to 0; after gpupdate /force=$p2  -> $(if ($p1 -eq 1 -and $p2 -eq 1) {'BUG CONFIRMED (planted value came back)'} elseif ($p1 -ne 1) {'probe setup failed'} else {'not reproduced'})"
} finally {
  Remove-Item $gp -Recurse -Force -ErrorAction SilentlyContinue
  if ($had) { Copy-Item $sv $gp -Recurse -Force }
  Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item $sv -Recurse -Force -ErrorAction SilentlyContinue
  gpupdate /target:computer /force | Out-Null
}
