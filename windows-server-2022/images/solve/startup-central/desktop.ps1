# Startup Central: what needs a person at the desktop. Runs after the last restart, when Administrator (the README's own account) is signed in.
# 360 Total Security: its uninstaller has no silent switch, a person clicks through its window. clicks.txt says where.
$find = { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '*360 Total Security*' | Select-Object -First 1 }
$u = & $find; if (-not $u) { Write-Host 'done: 360 Total Security is gone already'; return }
if ("$($u.UninstallString)" -notmatch '([A-Za-z]:\\.+?\.exe)') { Write-Host "FAILED: no program in the uninstall line $($u.UninstallString)"; return }; $exe = $Matches[1]
$me = (Get-CimInstance Win32_ComputerSystem).UserName; Write-Host "info: signed in at the desktop: $me"
foreach ($try in 1, 2, 3) {      # first as the person who is signed in, then as SYSTEM
    $who = @{}; if ($try -ne 2 -and $me) { $who.As = $me }
    & C:\cptest\solve\window.ps1 -Exe $exe -Clicks C:\cptest\solve\clicks.txt -Name "360-desktop-$try" -Seconds 330 -Done $find @who | ForEach-Object { Write-Host "info: $_" }
    if (-not (& $find)) { Write-Host "done: removed 360 Total Security at try $try"; return }
    Get-Process Uninstall -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Write-Host 'FAILED: 360 Total Security is still in the list of programs'
