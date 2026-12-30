# Opens a program with a window although nobody is signed in: as SYSTEM on the sign-in screen of the console (or on the desktop, if somebody is). Lists its windows, takes pictures
# (out\<Name>-1.png ...) and clicks at the places in the clicks file. Only for the practice-image test; a person simply uses the mouse.
param([string]$Exe, [string]$Clicks, [string]$Name = 'window', [int]$Seconds = 240, [scriptblock]$Done, [string]$Desk = '', [string]$As = '', [switch]$Inside)
$out = 'C:\cptest\out'
if (-not $Inside -and $As) {      # as the person who is signed in, with administrator rights, like a click on Yes in the UAC question
    $t = "cpwindow-$Name"
    Register-ScheduledTask -TaskName $t -Force -Action (New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Inside -Exe `"$Exe`" -Clicks `"$Clicks`" -Name $Name") -Principal (New-ScheduledTaskPrincipal -UserId $As -LogonType Interactive -RunLevel Highest) -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries) | Out-Null
    Start-ScheduledTask -TaskName $t; "helper started as $As"; $end = (Get-Date).AddSeconds($Seconds); Start-Sleep 5
    while ((Get-Date) -lt $end -and (Get-ScheduledTask -TaskName $t).State -eq 'Running') { Start-Sleep 3 }
    "helper: $((Get-ScheduledTask -TaskName $t).State), result $((Get-ScheduledTaskInfo -TaskName $t).LastTaskResult)"
    Unregister-ScheduledTask -TaskName $t -Confirm:$false
    for ($i = 0; $i -lt 20 -and $Done -and (& $Done); $i++) { Start-Sleep 3 }
    Get-Content "$out\$Name.txt" -ErrorAction SilentlyContinue
    return
}
if (-not $Inside) {
    Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices;
public static class ConsoleStart {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SI { public int cb; public string r1, desktop, title; public int x, y, xs, ys, xc, yc, fill, flags; public short show, r2; public IntPtr r3, i, o, e; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr t, uint a, IntPtr sa, int lvl, int type, out IntPtr n);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int c, ref uint v, int len);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr t, string app, string cmd, IntPtr a, IntPtr b, bool inh, uint fl, IntPtr env, string dir, ref SI si, out PI pi);
  static void Must(bool ok, string what) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), what + ": error " + Marshal.GetLastWin32Error()); }
  public static int Start(string cmd, string desktop) {
    IntPtr t, n; Must(OpenProcessToken(GetCurrentProcess(), 0x000F01FF, out t), "token"); Must(DuplicateTokenEx(t, 0x02000000, IntPtr.Zero, 2, 1, out n), "copy of the token");
    uint s = WTSGetActiveConsoleSessionId(); Must(SetTokenInformation(n, 12, ref s, 4), "session " + s);
    SI si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.desktop = "winsta0\\" + desktop; PI pi;
    Must(CreateProcessAsUserW(n, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, null, ref si, out pi), "start"); return pi.pid;
  }
}
'@
    if (-not $Desk) { $Desk = if ((Get-CimInstance Win32_ComputerSystem).UserName) { 'default' } else { 'winlogon' } }      # somebody is signed in, or the sign-in screen shows
    $id = [ConsoleStart]::Start("`"$PSHOME\powershell.exe`" -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Inside -Exe `"$Exe`" -Clicks `"$Clicks`" -Name $Name", $Desk)
    "helper started on the screen ${Desk}: pid $id"
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end -and (Get-Process -Id $id -ErrorAction SilentlyContinue)) { Start-Sleep 3 }
    for ($i = 0; $i -lt 20 -and $Done -and (& $Done); $i++) { Start-Sleep 3 }
    Get-Content "$out\$Name.txt" -ErrorAction SilentlyContinue
    return
}
Start-Transcript "$out\$Name-helper.txt" | Out-Null
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public class Win { public IntPtr H; public int Pid, L, T, R, B, Id; public string Class, Text; public bool Seen, Child; }
public static class Wins {
  delegate bool Cb(IntPtr h, IntPtr l); [StructLayout(LayoutKind.Sequential)] struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] static extern bool EnumWindows(Cb c, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, Cb c, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out int pid);
  [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint f);
  [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
  [DllImport("kernel32.dll")] static extern uint SetThreadExecutionState(uint f);
  public static void Wake() { SetThreadExecutionState(0x80000003); for (int i = 0; i < 6; i++) { mouse_event(1, (i % 2 == 0) ? 40 : -40, 25, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(250); } }      // a dark screen shows nothing in the pictures
  [DllImport("user32.dll")] static extern void mouse_event(uint f, int x, int y, uint d, UIntPtr e);
  static Win One(IntPtr h, bool child) { var w = new Win(); w.H = h; w.Child = child; var a = new StringBuilder(300); GetWindowTextW(h, a, 300); w.Text = a.ToString(); var b = new StringBuilder(200); GetClassNameW(h, b, 200); w.Class = b.ToString(); RECT r; GetWindowRect(h, out r); w.L = r.L; w.T = r.T; w.R = r.R; w.B = r.B; w.Seen = IsWindowVisible(h); w.Id = child ? GetDlgCtrlID(h) : 0; GetWindowThreadProcessId(h, out w.Pid); return w; }
  public static List<Win> All() { var l = new List<Win>(); EnumWindows((h, x) => { l.Add(One(h, false)); return true; }, IntPtr.Zero); return l; }
  public static List<Win> Children(IntPtr p) { var l = new List<Win>(); EnumChildWindows(p, (h, x) => { l.Add(One(h, true)); return true; }, IntPtr.Zero); return l; }
  public static void Top(IntPtr h) { SetWindowPos(h, (IntPtr)(-1), 0, 0, 0, 0, 0x43); SetForegroundWindow(h); }
  [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
  public static void Press(IntPtr button) { PostMessageW(button, 0x00F5, IntPtr.Zero, IntPtr.Zero); }
  public static void Click(int x, int y) { SetCursorPos(x, y); System.Threading.Thread.Sleep(300); mouse_event(2, 0, 0, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(120); mouse_event(4, 0, 0, 0, UIntPtr.Zero); }
}
'@
$list = "$out\$Name.txt"; $script:n = 0; $own = [IO.Path]::GetFileNameWithoutExtension($Exe); $home0 = Split-Path $Exe
function Mine {      # the program's own windows: from its folder, or a copy of it in a temp folder
    foreach ($w in [Wins]::All()) { if (-not $w.Seen -or ($w.R - $w.L) -lt 60) { continue }; $pr = Get-Process -Id $w.Pid -ErrorAction SilentlyContinue; if ($pr -and "$($w.Class) $($w.Text)" -notlike '*Shadow*' -and ($pr.ProcessName -eq $own -or "$($pr.Path)" -like "$home0\*" -or "$($pr.Path)" -match '\\Temp\\')) { $w } }
}
# Of several places, the one with the shortest blue link: the uninstaller shuffles its cards, but "Next >" is always the shortest
function Shortest($w, [string[]]$places) {
    $best = $null; $short = 999
    foreach ($pl in $places) {
        $cx, $cy = $pl -split ',' | ForEach-Object { [int]$_ }; $b = New-Object Drawing.Bitmap 240, 22; $g = [Drawing.Graphics]::FromImage($b); $g.CopyFromScreen($w.L + $cx - 120, $w.T + $cy - 10, 0, 0, $b.Size)
        $lo = 999; $hi = -1; for ($i = 0; $i -lt 240; $i++) { for ($j = 0; $j -lt 22; $j++) { $px = $b.GetPixel($i, $j); if ([int]$px.B - [int]$px.R -gt 90) { if ($i -lt $lo) { $lo = $i }; if ($i -gt $hi) { $hi = $i }; break } } }
        $len = $hi - $lo + 1; Add-Content $list "  link at ${pl}: $len wide"; if ($hi -ge 0 -and $len -gt 15 -and $len -lt $short) { $short = $len; $best = @($cx, $cy) }
    }
    return $best
}
function Look([string]$what) {
    $script:n++; $ws = @(Mine); foreach ($w in $ws) { [Wins]::Top($w.H) }; Start-Sleep 2
    $s = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $b = New-Object Drawing.Bitmap $s.Width, $s.Height; $g = [Drawing.Graphics]::FromImage($b)
    try { $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$out\$Name-$($script:n).png") } catch { Add-Content $list "no picture: $($_.Exception.Message)" }
    Add-Content $list "picture $($script:n), $what, screen $($s.Width)x$($s.Height)"
    foreach ($w in $ws) {
        Add-Content $list "  window $($w.H) [$($w.Class)] '$($w.Text)' at $($w.L),$($w.T) size $($w.R - $w.L)x$($w.B - $w.T) $((Get-Process -Id $w.Pid -ErrorAction SilentlyContinue).Path)"
        foreach ($c in [Wins]::Children($w.H)) { if ($c.Seen) { Add-Content $list "    part $($c.Id) [$($c.Class)] '$($c.Text)' at $($c.L - $w.L),$($c.T - $w.T) size $($c.R - $c.L)x$($c.B - $c.T)" } }
    }
}
# What else is there, when the program shows no window
function Around {
    Add-Content $list "  the program: $(if ($prog.HasExited) { "ended by itself, exit code $($prog.ExitCode)" } else { "runs, pid $($prog.Id), session $($prog.SessionId)" })"
    foreach ($w in [Wins]::All()) { if (($w.R - $w.L) -ge 60 -or $w.Pid -eq $prog.Id) { Add-Content $list "  other window [$($w.Class)] '$($w.Text)' seen $($w.Seen) at $($w.L),$($w.T) size $($w.R - $w.L)x$($w.B - $w.T) $((Get-Process -Id $w.Pid -ErrorAction SilentlyContinue).ProcessName) $($w.Pid)" } }
    Get-CimInstance Win32_Process | Where-Object { "$($_.ExecutablePath) $($_.Name)" -match '360|QH|Uninst|WerFault|DesktopPlus' } | ForEach-Object { Add-Content $list "  process $($_.Name) $($_.ProcessId) of $($_.ParentProcessId) session $($_.SessionId) $($_.CommandLine)" }
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = (Get-Date).AddMinutes(-4) } -MaxEvents 8 -ErrorAction SilentlyContinue | ForEach-Object { Add-Content $list "  event $($_.Id) $($_.ProviderName): $(($_.Message -replace '\s+', ' ') -replace '^(.{300}).*', '$1')" }
}
[Wins]::Wake(); Look 'before the start'; $prog = Start-Process -FilePath $Exe -PassThru; $null = $prog.Handle
for ($i = 0; $i -lt 6 -and -not @(Mine).Count; $i++) { Start-Sleep 10 }      # up to a minute until its window is there
Start-Sleep 8; [Wins]::Wake(); Look 'after the start'; if (-not @(Mine).Count) { Around }
$todo = @(if (Test-Path $Clicks) { Get-Content $Clicks | Where-Object { $_ -match '^\s*(\d+\s+\d+\s+\d+|shortest\s+\d+\s+\d+,\d+|yes\s+\d+)' } })
foreach ($c in $todo) {
    if ($c -match '^\s*yes\s+(\d+)') {      # a question box: "Do you want to remove ... permanently?" Its Yes button, wherever it stands
        $wait = [int]$Matches[1]; $hit = $null
        for ($i = 0; $i -lt 12 -and -not $hit; $i++) {
            foreach ($q in @(Mine)) { $ch = @([Wins]::Children($q.H)); if ("$($ch | ForEach-Object { $_.Text })" -match '(?i)remove|uninstall') { $hit = $ch | Where-Object { $_.Seen -and ($_.Text -replace '&') -eq 'Yes' } | Select-Object -First 1; if ($hit) { [Wins]::Top($q.H); break } } }
            if (-not $hit) { Start-Sleep 5 }
        }
        if (-not $hit) { Add-Content $list 'no question with a Yes button came'; continue }
        Start-Sleep 1; [Wins]::Click([int](($hit.L + $hit.R) / 2), [int](($hit.T + $hit.B) / 2)); Start-Sleep 8
        if (@(Mine | ForEach-Object { [Wins]::Children($_.H) } | Where-Object { $_.H -eq $hit.H -and $_.Seen }).Count) { Add-Content $list 'the question is still there: pressing Yes without the mouse'; [Wins]::Press($hit.H) }
        Start-Sleep $wait; Look 'after the click on Yes'; continue
    }
    $w = @(Mine | Sort-Object { ($_.R - $_.L) * ($_.B - $_.T) } -Descending)[0]
    if (-not $w) { Add-Content $list 'no window left'; Around; break }
    [Wins]::Top($w.H); Start-Sleep 1; $f = $c.Trim() -split '\s+'
    if ($f[0] -eq 'shortest') { $wait = [int]$f[1]; $x, $y = Shortest $w $f[2..($f.Count - 1)]; if (-not $x) { Add-Content $list 'no blue link found'; break } } else { $x, $y, $wait = $f[0..2] | ForEach-Object { [int]$_ } }
    [Wins]::Click($w.L + $x, $w.T + $y); Start-Sleep $wait; Look "after the click at $x,$y"
}
if (-not $todo.Count) { Start-Sleep 20; Look 'later, nothing clicked' }
Stop-Transcript | Out-Null
