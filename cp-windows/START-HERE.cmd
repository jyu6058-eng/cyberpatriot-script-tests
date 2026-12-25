@echo off
setlocal DisableDelayedExpansion
rem ===========================================================================
rem  CyberPatriot Windows scripts - launcher
rem  Right-click this file > Run as administrator (or double-click; it asks).
rem  Needs nothing but Windows: it starts the built-in Windows PowerShell 5.1.
rem ===========================================================================
rem A 32-bit parent (for example a 32-bit file manager) starts this in 32-bit cmd.exe, where System32 is
rem redirected to SysWOW64: the scripts would run in 32-bit PowerShell and write the 32-bit registry view.
rem Sysnative reaches the real 64-bit System32 from a 32-bit process.
set "CP_SYS=%SystemRoot%\System32"
if defined PROCESSOR_ARCHITEW6432 set "CP_SYS=%SystemRoot%\Sysnative"
set "CP_PS=%CP_SYS%\WindowsPowerShell\v1.0\powershell.exe"
set "CP_HERE=%~dp0"
set "CP_DRIVE=%~d0"

if not exist "%CP_HERE%START-HERE.ps1" (
    echo.
    echo  START-HERE.ps1 is missing next to this file.
    echo  If you opened the ZIP without extracting it: close this window,
    echo  right-click the ZIP ^> Extract All, then run START-HERE.cmd from the extracted folder.
    echo.
    pause
    exit /b 1
)

rem fltmc only works for administrators: use it to test for elevation.
"%CP_SYS%\fltmc.exe" >nul 2>&1
if errorlevel 1 goto checkdrive

"%CP_PS%" -NoProfile -ExecutionPolicy Bypass -File "%CP_HERE%START-HERE.ps1"
exit /b %errorlevel%

:checkdrive
rem A mapped network drive or a VMware shared folder (Z:) belongs to the normal session: after the UAC prompt
rem the administrator session does not have that drive letter, so the relaunch would fail. A \server\share
rem path is fine (nothing here uses cd or pushd), so only drive letters are checked.
if "%CP_HERE:~0,2%"=="\\" goto elevate
"%CP_PS%" -NoProfile -ExecutionPolicy Bypass -Command "try { if ((New-Object IO.DriveInfo($env:CP_DRIVE)).DriveType -eq 'Network') { exit 3 } } catch { }; exit 0"
if not errorlevel 3 goto elevate
echo.
echo  This folder is on a network drive or a shared folder (%CP_DRIVE%).
echo  That drive letter does not exist after the administrator (UAC) prompt, so the scripts cannot start from here.
echo  Copy the whole folder to this computer's C: drive (for example your Desktop), then run START-HERE.cmd there.
echo.
pause
exit /b 1

:elevate
echo Asking for administrator rights...
rem The folder path is passed through environment variables, so spaces, parentheses, ^& or ! in it are safe.
rem Started from the 64-bit PowerShell above, so its own System32 is the 64-bit one (Sysnative would not exist there).
"%CP_PS%" -NoProfile -ExecutionPolicy Bypass -Command "$q = [char]34; $ps = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\powershell.exe'; try { Start-Process -FilePath $ps -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + $q + $env:CP_HERE + 'START-HERE.ps1' + $q) -Verb RunAs -ErrorAction Stop } catch { Write-Host 'Administrator rights are needed. Right-click START-HERE.cmd and choose Run as administrator.' -ForegroundColor Red; Read-Host 'Press Enter to close' | Out-Null; exit 1 }"
exit /b %errorlevel%
