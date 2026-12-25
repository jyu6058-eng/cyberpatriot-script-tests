<#
.SYNOPSIS
  CyberPatriot WINDOWS SERVER 2022 HARDEN script: account policy, audit policy,
  security options, firewall, Defender, SMB, RDP security, updates, risky
  features, and on a domain controller the domain GPOs, AD account flags and DNS.

.DESCRIPTION
  Built for Windows Server 2022 images (domain controllers and member/standalone
  servers). It stops on Windows 10/11 unless you add -Force.

  Designed around one rule: never break something the README might need.
  So this script does NOT:
    - delete users, change passwords or remove group members (use Users.ps1)
    - turn Remote Desktop on or off (it only secures RDP)
    - block ports or import a firewall rule set (it only turns the firewall on)
    - remove folder exclusions from Defender (practice images may need one for the scorer), or
      exclusions by bare program name or wildcard (sqlservr.exe, C:\App\*.exe): it lists them for you
    - put the PSExec/WMI and prevalence ASR rules in Block mode (they are added in Audit mode: log only)
    - touch SMBv2/v3 (disabling the SMB client has been a 5-point penalty)
    - stop or disable services, except a short list no README server needs:
      Remote Registry, SSDP, UPnP host, Simple TCP/IP, WebClient (WebDAV), and the
      Print Spooler on a domain controller with no shared printers (skip all of them: -KeepServices)
    - turn off "password never expires" for an account a service or scheduled task runs as
      (an image built months ago would have that password expire at once); it says so instead
    - on a domain controller, remove Users / Domain Users / single users from "Allow log on locally",
      "Allow log on through Remote Desktop" or "Shut down" in a GPO that is not linked to the
      Domain Controllers OU (member computers need them); it says so instead
  Runs Windows' own tools (secedit, auditpol, netsh, reg, net, bcdedit, gpupdate...) from System32
  first, so a fake one planted in an earlier PATH folder is not used.

  Before changing anything it saves a backup folder on the Desktop with your old security
  policy, audit policy, firewall, Defender and SMB settings and the registry keys it edits.
  Only Administrators, SYSTEM and you can open it. With no Desktop (e.g. run as SYSTEM) it goes
  to C:\ProgramData instead. On a domain controller, before it first changes a domain GPO it copies
  that GPO's files (GptTmpl.inf, Registry.pol, GPT.INI) to <backup>\domain-GPOs\<GPO id> and says where.

  README critical services (-CriticalService): Harden never stops or disables their services (or
  the services they depend on) and skips the settings below, printing
  "kept for README critical service X: <what was skipped>" for each one. Everything else still applies.
    RDP    on/off, port and who may connect stay as they are (NLA, TLS and encryption are still set);
           on a DC, "Allow log on through Remote Desktop Services" in domain GPOs is left alone
    SMB    SMB encryption is not forced (clients that cannot encrypt keep working); signing and SMBv1 off still apply
    Print  the Print Spooler is never disabled
    WinRM  the WinRM service policies AllowBasic / AllowUnencryptedTraffic / DisableRunAs and, on a member
           server, FilterAdministratorToken / LocalAccountTokenFilterPolicy (remote admin with local accounts)
    SQL    "Lock pages in memory" and "Perform volume maintenance tasks" (SQL Server may use them)
    IIS, FTP, DNS, DHCP, AD, SSH, SNMP, SMTP: nothing else in Harden stops or reconfigures them
           (IIS directory browsing is still turned off: it is scored; check the site afterwards)
  For each one, if the firewall is being turned on, its built-in Windows inbound rules are enabled
  first (only rules Windows already has; nothing new is opened), and its service state is shown at
  the start and at the end.

  Not done (could break a README service or the school network; do by hand if wanted):
  WPAD off, TLS 1.0/1.1 off (SCHANNEL), .NET SchUseStrongCrypto, Defender network protection
  and sandbox, Office macro policies (per user), Restricted Admin mode for RDP (disputed).

.USAGE
  Elevated PowerShell (-NoProfile: a planted profile.ps1 cannot run first; START-HERE.cmd does this):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Harden.ps1 -DryRun   # show what would change, change nothing
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Harden.ps1           # apply
  Optional switches:
    -SkipFeatures   do not disable SMB1 / PowerShell 2.0 / Telnet / TFTP
    -SkipUserFlags  do not touch per-user flags (password expiry, delegation, etc.)
    -KeepServices   do not disable Remote Registry, SSDP, UPnP, Simple TCP/IP, WebClient or the DC Print Spooler
    -ExploitProtection  also turn on system DEP (OptOut), CFG, SEHOP and ASLR.
                    Test first: very old README apps can crash with these on.
    -Production     for a REAL server, not a competition image (some of these are scored, so never in a round):
                    leaves FilterAdministratorToken / LocalAccountTokenFilterPolicy alone (remote admin
                    with local accounts keeps working), lets SMB clients that cannot encrypt still connect,
                    leaves "Lock pages in memory" / "Perform volume maintenance tasks" alone (SQL Server),
                    no Filtering Platform auditing (floods the Security log), firewall logs blocked
                    connections only, no pagefile clearing at shutdown, updates download and notify
                    (AUOptions 3, no automatic 3 AM restart)
    -CriticalService RDP,SMB   the README's critical services, comma-separated: RDP, SMB, IIS, FTP, DNS, DHCP, AD,
                    Print, SSH, SQL, WinRM, SNMP, SMTP (full names such as "Remote Desktop" or "file sharing"
                    work too). See above for what each one keeps. An unknown name stops Harden before it changes anything.
    -SkipDomainGpo  on a domain controller, do not edit domain GPOs: their files in SYSVOL (GptTmpl.inf, Registry.pol,
                    GPT.INI) and the default GPOs' status, links, WMI filter and permissions. What Harden would have
                    changed is listed instead. Without it (the default: those fixes are scored) Harden edits them
                    after backing up each GPO's files.
    -Force          run on a Windows 10/11 workstation anyway (not what it is tuned for)

  Do the Forensics Questions first. Snapshot the VM first when practicing.
  Reboot when it finishes (LSA protection and feature removal need it).
#>
[CmdletBinding(PositionalBinding = $false)]   # a stray word on the command line is an error, never a critical service
param(
    [switch]$DryRun,
    [switch]$SkipFeatures,
    [switch]$SkipUserFlags,
    [switch]$KeepServices,
    [switch]$ExploitProtection,
    [switch]$Production,
    [string[]]$CriticalService = @(),
    [switch]$SkipDomainGpo,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
# Hostile images can plant a fake secedit.exe / auditpol.exe / net.exe in an earlier PATH folder, or a fake module in an
# earlier PSModulePath folder. Windows' own folders go first for this run (the machine PATH itself is not changed).
if ($env:SystemRoot) {
    $sysPath = "$env:SystemRoot\System32", $env:SystemRoot, "$env:SystemRoot\System32\Wbem", "$env:SystemRoot\System32\WindowsPowerShell\v1.0"
    $env:Path = (@($sysPath) + @($env:Path -split ';' | Where-Object { $_ -and $sysPath -notcontains $_.TrimEnd('\') })) -join ';'
    $sysMod = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
    if ($PSVersionTable.PSEdition -ne 'Core') { $env:PSModulePath = (@($sysMod) + @($env:PSModulePath -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $sysMod })) -join ';' }   # Windows PowerShell 5.1 only
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }

$osInfo      = Get-CimInstance Win32_OperatingSystem
$productType = [int]$osInfo.ProductType   # 1 workstation, 2 DC, 3 server
$isDC        = ($productType -eq 2)
if ($productType -eq 1 -and -not $Force) {
    Write-Host "This Harden.ps1 is the Windows Server 2022 version. This computer is $($osInfo.Caption), a workstation." -ForegroundColor Red
    Write-Host 'Use the general Windows version for Windows 10/11, or add -Force to run this one anyway.' -ForegroundColor Red
    exit 1
}
$engineRx    = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'   # scoring engines: never touch
$meSid       = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$meName      = $env:USERNAME
$engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'   # accounts a scoring engine runs as (Mushroom Kingdom: AD user MAGISTRATE)
$stamp       = Get-Date -Format 'yyyyMMdd-HHmmss'
$desktop     = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = $env:ProgramData }   # e.g. running as SYSTEM (never the Public Desktop: every user can read it)
$backup      = Join-Path $desktop "CP-Backup-$stamp"
if (Test-Path -LiteralPath $backup) { $backup += '-' + [guid]::NewGuid().ToString('N').Substring(0, 6) }   # never reuse a folder someone made already
$log         = New-Object System.Collections.Generic.List[string]
# The backup holds the old security policy, registry exports and any backdoor moved out of System32: Administrators,
# SYSTEM and you only (by SID, so on any language of Windows), nothing inherited from a folder other users can open.
function New-PrivateFolder([string]$path) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-18', $meSid) | Select-Object -Unique) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
    }
    [void][IO.Directory]::CreateDirectory($path, $acl)
    [IO.Directory]::SetAccessControl($path, $acl)
}

$script:logFile = $null   # set once the backup folder exists; every line is appended at once, so an interrupted run still leaves a log
function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c; $log.Add($t); if ($script:logFile) { try { Add-Content -LiteralPath $script:logFile -Value $t -Encoding UTF8 } catch {} } }
function Step([string]$t) { Say ''; Say "== $t" 'Cyan' }

$script:Desired = @{}     # HKLM values Harden wants; Group Policy files that set them differently are fixed too
$script:Undesired = @{}   # HKLM values Harden removes; Group Policy files that set them are fixed too
function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if ($Path -like 'HKLM:\*') { $script:Desired[(($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLower()] = @($Value, $Type, "$Path\$Name") }
    $old = $null
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($k) { $old = $k.GetValue($Name, $null) }
    $oldKind = if ($null -ne $old) { [string]$k.GetValueKind($Name) } else { '' }
    if ($null -ne $old -and [string]$old -eq [string]$Value -and $oldKind -eq $Type) { return }   # same data AND type: a planted REG_SZ "1" is not a DWORD 1
    $show = { param($x) if ($null -eq $x) { '(not set)' } elseif ($x -is [array]) { if ($x.Count) { '(' + ($x -join ', ') + ')' } else { '(empty)' } } else { $x } }
    $msg = "{0}\{1}: {2} -> {3}" -f $Path, $Name, (& $show $old), (& $show $Value)
    if ($null -ne $old -and $oldKind -ne $Type) { $msg += " (type $oldKind -> $Type)" }
    if ($DryRun) { Say "  would set $msg" 'Yellow'; return }
    if (-not $k) { New-Item -Path $Path -Force | Out-Null }   # only when the key is missing (New-Item -Force on an existing key wipes it)
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    Say "  set $msg" 'Green'
}
function Remove-RegValue([string]$Path, [string]$Name) {
    if ($Path -like 'HKLM:\*') { $script:Undesired[(($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLower()] = "$Path\$Name" }
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k -or $null -eq $k.GetValue($Name, $null)) { return }
    if ($DryRun) { Say "  would remove $Path\$Name (currently $($k.GetValue($Name)))" 'Yellow'; return }
    Remove-ItemProperty -LiteralPath $Path -Name $Name -Force
    Say "  removed $Path\$Name" 'Green'
}
# Registry.pol (Administrative Templates; gpedit.msc and every GPO): 'PReg' + version 1, then [key;name;type;size;data] in UTF-16LE
function Read-PolEntries([string]$path) {
    try { $b = [IO.File]::ReadAllBytes($path) } catch { return $null }
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return $null }
    $u = [Text.Encoding]::Unicode
    $readStr = { param([ref]$pos) $s0 = $pos.Value; while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }; if ($pos.Value + 1 -ge $b.Length) { throw 'unterminated string' }; $t = $u.GetString($b, $s0, $pos.Value - $s0); $pos.Value += 2; $t }
    $p = 8; $out = New-Object System.Collections.Generic.List[object]
    try {
        while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B) {
            $p += 2
            $key = & $readStr ([ref]$p); $p += 2
            $name = & $readStr ([ref]$p); $p += 2
            if ($p + 14 -gt $b.Length) { throw 'truncated entry' }
            $type = [BitConverter]::ToUInt32($b, $p); $p += 6
            $size = [BitConverter]::ToUInt32($b, $p); $p += 6
            if ($size -gt $b.Length - $p - 2) { throw 'data size past the end of the file' }
            $data = New-Object byte[] $size
            if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }
            $p += $size
            if ($b[$p] -ne 0x5D -or $b[$p + 1] -ne 0) { throw 'entry does not end with ]' }
            $p += 2
            $out.Add([pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data })
        }
    } catch { return $null }
    if ($p -ne $b.Length) { return $null }   # damaged or not understood: rewriting it would drop the rest, so leave it alone
    return ,$out
}
function Write-PolEntries([string]$path, $entries) {
    $u = [Text.Encoding]::Unicode
    $ms = New-Object IO.MemoryStream
    $w = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg')); & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $entries) {
        & $w $u.GetBytes('['); & $w $u.GetBytes($e.Key + [char]0); & $w $u.GetBytes(';'); & $w $u.GetBytes($e.Name + [char]0); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Type)); & $w $u.GetBytes(';'); & $w ([BitConverter]::GetBytes([uint32]$e.Data.Length)); & $w $u.GetBytes(';')
        & $w ([byte[]]$e.Data); & $w $u.GetBytes(']')
    }
    [IO.File]::WriteAllBytes($path, $ms.ToArray())
}
# Makes a Registry.pol agree with what Harden set or removed. Returns the changes; rewrites the file unless -DryRun or
# -Preview, and only after its original is in the backup folder (as $BackupName, default Registry.pol-<path>).
function Repair-PolFile([string]$polPath, [switch]$Preview, [string]$BackupName = '') {
    $entries = Read-PolEntries $polPath
    if ($null -eq $entries) {
        if ((Get-Item -LiteralPath $polPath -ErrorAction SilentlyContinue).Length -gt 8) { Say "  could not read $polPath (damaged, or not a Registry.pol this script understands) - left alone; check it in gpedit.msc / gpmc.msc" 'Yellow' }
        return @()
    }
    $u = [Text.Encoding]::Unicode
    $changes = @(); $keep = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $entries.Count; $i++) {
        $e = $entries[$i]
        $mk = ('machine\' + $e.Key + '\' + $e.Name).ToLower()
        $kp = ('machine\' + $e.Key + '\').ToLower()
        # Delete directives run at every refresh: **del.<name> deletes one value, **delvals. every value of the key,
        # **DeleteValues a list. Drop the ones that would delete a value Harden sets.
        if ($e.Name -and $e.Name.StartsWith('**del.', [StringComparison]::OrdinalIgnoreCase) -and $script:Desired.ContainsKey($kp + $e.Name.Substring(6).ToLower())) {
            $changes += "removed $($e.Key)\$($e.Name) (it deletes $($e.Name.Substring(6)) at every policy refresh)"; continue
        }
        if ($e.Name -ieq '**delvals.') {
            $later = @($entries | Select-Object -Skip ($i + 1) | ForEach-Object { ('machine\' + $_.Key + '\' + $_.Name).ToLower() })
            $lost = @($script:Desired.Keys | Where-Object { $_.StartsWith($kp) -and $_.IndexOf('\', $kp.Length) -lt 0 -and $later -notcontains $_ })
            if ($lost.Count) { $changes += "removed $($e.Key)\**delvals. (it deletes every value of that key at every policy refresh)"; continue }
        }
        if ($e.Name -ieq '**DeleteValues') {
            $dn = @(($u.GetString($e.Data) -replace "`0", '') -split ';' | Where-Object { $_ })
            $dLeft = @($dn | Where-Object { -not $script:Desired.ContainsKey($kp + $_.ToLower()) })
            if ($dLeft.Count -ne $dn.Count) {
                $changes += "$($e.Key)\**DeleteValues no longer deletes $(@($dn | Where-Object { $dLeft -notcontains $_ }) -join ', ')"
                if (-not $dLeft.Count) { continue }
                $e = [pscustomobject]@{ Key = $e.Key; Name = $e.Name; Type = $e.Type; Data = $u.GetBytes(($dLeft -join ';') + [char]0) }
            }
        }
        if ($e.Name -and -not $e.Name.StartsWith('**') -and $script:Undesired.ContainsKey($mk)) { $changes += "removed $($e.Key)\$($e.Name)"; continue }
        if ($e.Name -and $script:Desired.ContainsKey($mk)) {
            $want = $script:Desired[$mk]; $wv = $want[0]; $code = $null; $bytes = $null
            switch ([string]$want[1]) {
                'DWord'        { $code = 4; $bytes = [BitConverter]::GetBytes([uint32]$wv) }
                'String'       { $code = 1; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'ExpandString' { $code = 2; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'MultiString'  { $code = 7; $bytes = $u.GetBytes((@($wv | ForEach-Object { [string]$_ + [char]0 }) -join '') + [char]0) }
            }
            if ($null -ne $code -and ($e.Type -ne $code -or [Convert]::ToBase64String($e.Data) -ne [Convert]::ToBase64String($bytes))) {
                $changes += "$($e.Key)\$($e.Name) -> $(if ($wv -is [array]) { '(' + ($wv -join ', ') + ')' } else { $wv })"
                $e = [pscustomobject]@{ Key = $e.Key; Name = $e.Name; Type = $code; Data = $bytes }
            }
        }
        $keep.Add($e)
    }
    if ($changes.Count -and -not $DryRun -and -not $Preview) {
        $bn = if ($BackupName) { $BackupName } else { 'Registry.pol-' + ($polPath -replace '[:\\{}]', '_') }
        try { $saved = Save-Original $polPath $bn } catch { Say "  FAILED to back up $polPath ($($_.Exception.Message)) - left unchanged" 'Red'; return @() }
        Write-PolEntries $polPath $keep
        if (-not $BackupName) { Say "  original $polPath saved as $saved" 'DarkGray' }
    }
    return $changes
}
function Run([string]$what, [scriptblock]$action) {
    if ($DryRun) { Say "  would $what" 'Yellow'; return }
    try { & $action; Say "  $what" 'Green' } catch { Say "  FAILED: $what - $($_.Exception.Message)" 'Red' }
}
# Copies a file into the backup folder before Harden first changes it. The first copy is the original, so a later change
# in the same run never replaces it. Throws when no copy could be made: the caller must then leave the file alone.
function Save-Original([string]$path, [string]$relName) {
    $dest = Join-Path $backup $relName
    if (-not (Test-Path -LiteralPath $dest)) {
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dest))   # inherits the backup folder's private permissions
        Copy-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop
    }
    if (-not (Test-Path -LiteralPath $dest)) { throw "no copy at $dest" }
    return $dest
}
# Domain GPO files apply to every computer in the domain. Before the first change to a GPO, all of its files Harden may
# edit go to <backup>\domain-GPOs\<GPO id>\ (same layout as in SYSVOL). Throws if a copy fails: then edit nothing.
$script:gpoBackedUp = @{}
function Backup-GpoFiles([string]$gpoDir) {
    $id = Split-Path -Leaf $gpoDir
    foreach ($rel in 'GPT.INI', 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf', 'Machine\Registry.pol') {
        $src = Join-Path $gpoDir $rel
        if (Test-Path -LiteralPath $src) { [void](Save-Original $src "domain-GPOs\$id\$rel") }
    }
    if (-not $script:gpoBackedUp.ContainsKey($id.ToLower())) {
        $script:gpoBackedUp[$id.ToLower()] = $true
        Say "  domain GPO $id backed up first to $backup\domain-GPOs\$id" 'DarkGray'
        Say "    (to undo: copy GptTmpl.inf / Registry.pol back into $gpoDir, then make any small edit to that GPO in gpmc.msc so computers apply it again)" 'DarkGray'
    }
}
# A domain keeps its password and lockout rules twice: in the file of the Default Domain Policy (GptTmpl.inf) and in the
# domain object. When something changes the domain object (ms-DS-MachineAccountQuota, for example), Windows saves the
# domain's rules back into that file. So new rules must be in both places first, or the old ones return and stay.
$script:domPol = $null   # @{ Want; Dir; Tmpl; GptIni; DN }: set when Harden is allowed to edit the Default Domain Policy
function Edit-DomainPolicyFile([switch]$Preview) {
    # Writes the wanted values into GptTmpl.inf and raises the version. Returns the changes ("name old -> new").
    $d = $script:domPol
    $lines = New-Object System.Collections.Generic.List[string]
    [IO.File]::ReadAllText($d.Tmpl) -split "`r?`n" | ForEach-Object { $lines.Add($_) }   # usually UTF-16 with a BOM; ReadAllText detects it
    $changed = @()
    foreach ($sec in $d.Want.Keys) {
        $hdr = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim() -ieq "[$sec]") { $hdr = $i; break } }
        if ($hdr -lt 0) { $lines.Add("[$sec]"); $hdr = $lines.Count - 1 }
        $end = $lines.Count; for ($i = $hdr + 1; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim().StartsWith('[')) { $end = $i; break } }
        foreach ($k in $d.Want[$sec].Keys) {
            $v = $d.Want[$sec][$k]; $found = $false
            for ($i = $hdr + 1; $i -lt $end; $i++) {
                if ($lines[$i] -match "^\s*$k\s*=\s*(.*)$") {
                    $found = $true
                    if ($Matches[1].Trim() -ne "$v") { $changed += "$k $($Matches[1].Trim()) -> $v"; $lines[$i] = "$k = $v" }
                    break
                }
            }
            if (-not $found) { $lines.Insert($end, "$k = $v"); $end++; $changed += "$k (not set) -> $v" }
        }
    }
    if ($changed.Count -and -not $Preview) {
        Backup-GpoFiles $d.Dir   # GptTmpl.inf and GPT.INI; throws if a copy fails, and then nothing below is edited
        [IO.File]::WriteAllText($d.Tmpl, ($lines -join "`r`n"), [Text.Encoding]::Unicode)
        $ini = if (Test-Path -LiteralPath $d.GptIni) { [IO.File]::ReadAllText($d.GptIni) } else { "[General]`r`n" }
        $fileVer = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [int]$Matches[1] } else { 0 }
        $newVer = [Math]::Max($fileVer, [int](Get-ADObject -Identity $d.DN -Properties versionNumber -ErrorAction Stop).versionNumber) + 1      # +1 = computer-side version
        if ($ini -match '(?im)^\s*Version\s*=') { $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer") } else { $ini = $ini.TrimEnd() + "`r`nVersion=$newVer`r`n" }
        [IO.File]::WriteAllText($d.GptIni, $ini, [Text.Encoding]::ASCII)
        Set-ADObject -Identity $d.DN -Replace @{ versionNumber = $newVer } -ErrorAction Stop
        $script:domPol.Version = "$fileVer -> $newVer"
    }
    $changed
}
function Set-DomainPolicyNow {
    # The same rules in the domain object: they count at once, also when Group Policy cannot be applied
    $w = $script:domPol.Want['System Access']
    Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain -ErrorAction Stop) -ErrorAction Stop `
        -MinPasswordLength $w.MinimumPasswordLength -PasswordHistoryCount $w.PasswordHistorySize -ComplexityEnabled ([bool]$w.PasswordComplexity) `
        -ReversibleEncryptionEnabled ([bool]$w.ClearTextPassword) -MinPasswordAge (New-TimeSpan -Days $w.MinimumPasswordAge) -MaxPasswordAge (New-TimeSpan -Days $w.MaximumPasswordAge) `
        -LockoutThreshold $w.LockoutBadCount -LockoutObservationWindow (New-TimeSpan -Minutes $w.ResetLockoutCount) -LockoutDuration (New-TimeSpan -Minutes $w.LockoutDuration)
}
function Get-DomainPolicyGaps {
    # What is not as wanted, in the domain and in the file
    $w = $script:domPol.Want['System Access']; $q = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
    $is = @{ MinimumPasswordAge = [int]$q.MinPasswordAge.TotalDays; MaximumPasswordAge = [int]$q.MaxPasswordAge.TotalDays; MinimumPasswordLength = $q.MinPasswordLength
             PasswordComplexity = [int]$q.ComplexityEnabled; PasswordHistorySize = $q.PasswordHistoryCount; ClearTextPassword = [int]$q.ReversibleEncryptionEnabled
             LockoutBadCount = $q.LockoutThreshold; ResetLockoutCount = [int]$q.LockoutObservationWindow.TotalMinutes; LockoutDuration = [int]$q.LockoutDuration.TotalMinutes }
    foreach ($k in $w.Keys) { if ("$($is[$k])" -ne "$($w[$k])") { "in the domain: $k is $($is[$k]), not $($w[$k])" } }
    foreach ($c in @(Edit-DomainPolicyFile -Preview)) { "in the Default Domain Policy: $c is missing" }
}
# Domain GPO objects in AD (status, links, filters, permissions): with -SkipDomainGpo only say what would change.
function RunGpo([string]$what, [scriptblock]$action) {
    if ($SkipDomainGpo) { Say "  left alone (-SkipDomainGpo): $what" 'Yellow'; return }
    Run $what $action
}

Say "CyberPatriot Harden.ps1  $(if ($DryRun) {'(DRY RUN - nothing will change)'})" 'Cyan'
Say "Role: $(switch ($productType) { 1 {'Workstation'} 2 {'Domain Controller'} 3 {'Server'} })   OS: $($osInfo.Caption) build $($osInfo.BuildNumber)   User: $meName"
if ($productType -ne 1 -and [int]$osInfo.BuildNumber -ne 20348) { Say '  Tuned for Server 2022 (build 20348); nearly every step also applies to Server 2016/2019/2025.' 'Yellow' }

# ------------------------------------------------------------------ README critical services (-CriticalService)
# Rx: the names a README (or Read-Readme.ps1) may use. Svc: its main services (state shown at start and end). Extra: more
# services it uses. Svc + Extra + every service they depend on are never stopped or disabled. Fw: its built-in inbound
# firewall rules (by rule Name, the same in every language), enabled only if Harden is about to turn the firewall on.
$critDef = [ordered]@{
    RDP   = @{ Rx = '\bRDP\b|\bRDS\b|remote\s*desktop|terminal\s*serv|\bTermService\b'; Svc = @('TermService'); Extra = @('UmRdpService', 'SessionEnv'); Fw = @('RemoteDesktop-UserMode-In-*') }
    SMB   = @{ Rx = '\bSMB\d?\b|\bCIFS\b|file\s*(and\s*printer\s*)?shar|shared\s*folder|file\s*server|\bLanmanServer\b'; Svc = @('LanmanServer'); Extra = @('LanmanWorkstation'); Fw = @('FPS-SMB-In-TCP') }
    IIS   = @{ Rx = '\bIIS\b|\bW3SVC\b|web\s*(server|site|publishing)|world\s*wide\s*web|\bHTTPS?\b'; Svc = @('W3SVC'); Extra = @('WAS', 'IISADMIN'); Fw = @('IIS-WebServerRole-HTTP-In-TCP', 'IIS-WebServerRole-HTTPS-In-TCP') }
    FTP   = @{ Rx = '\bFTPS?\b|\bFTPSVC\b|filezilla'; Svc = @('FTPSVC', 'FileZilla Server', 'filezilla-server'); Extra = @(); Fw = @('IIS-WebServerRole-FTP*') }
    DNS   = @{ Rx = '\bDNS\b'; Svc = @('DNS'); Extra = @(); Fw = @('DNSSrv-*') }
    DHCP  = @{ Rx = '\bDHCP'; Svc = @('DHCPServer'); Extra = @(); Fw = @() }
    AD    = @{ Rx = '^\s*AD\s*$|\bAD\s*DS\b|\bADDS\b|active\s*directory|domain\s*(controller|services)|\bNTDS\b|\bLDAPS?\b|\bKerberos\b'; Svc = @('NTDS', 'Kdc', 'Netlogon', 'ADWS'); Extra = @('DFSR', 'W32Time', 'IsmServ'); Fw = @() }
    Print = @{ Rx = 'print|spool'; Svc = @('Spooler'); Extra = @(); Fw = @('FPS-SMB-In-TCP', 'FPS-SpoolSvc-In-TCP', 'FPS-RPCSS-In-TCP') }
    SSH   = @{ Rx = '\bSSHD?\b|open\s*ssh|\bSFTP\b'; Svc = @('sshd'); Extra = @(); Fw = @('OpenSSH-Server-In-TCP') }
    SQL   = @{ Rx = 'SQL|MariaDB|Postgres'; Svc = @('MSSQLSERVER', 'MSSQL$*', 'MySQL*', 'MariaDB*', 'postgresql*'); Extra = @('SQLSERVERAGENT', 'SQLAgent$*', 'SQLBrowser', 'SQLWriter'); Fw = @() }
    WinRM = @{ Rx = '\bWinRM\b|\bWS-?Man\b|remote\s*management|PowerShell\s*remoting|PSRemoting'; Svc = @('WinRM'); Extra = @(); Fw = @('WINRM-HTTP-In-TCP*') }
    SNMP  = @{ Rx = '\bSNMP'; Svc = @('SNMP'); Extra = @('SNMPTRAP'); Fw = @('SNMP-In-UDP*') }
    SMTP  = @{ Rx = '\bSMTP|\bmail\b|e-?mail|\bPOP3?\b|\bIMAP\b|\bExchange\b|hMail'; Svc = @('SMTPSVC', 'hMailServer', 'MSExchangeTransport'); Extra = @(); Fw = @() }
}
# powershell.exe -File passes "RDP,SMB" as one string, so split on commas and semicolons too. One name may match several.
$critHit = @{}; $critUnknown = @()
foreach ($t in @($CriticalService | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { $_.Trim(" `t`"'") } | Where-Object { $_ })) {
    $hit = @($critDef.Keys | Where-Object { $t -match ('(?i)' + $critDef[$_].Rx) })
    if ($hit.Count) { foreach ($h in $hit) { $critHit[$h] = $true } } else { $critUnknown += $t }
}
if ($critUnknown.Count) {
    Say "Unknown -CriticalService value(s): $($critUnknown -join ', ')" 'Red'
    Say "Harden knows: $($critDef.Keys -join ', ')  (full names such as 'Remote Desktop' or 'file sharing' work too)" 'Red'
    Say 'Nothing was changed. If that README service is none of these, Harden has no special handling for it: run again without it,' 'Red'
    Say 'and after Harden check that the service still works (Harden turns the firewall on).' 'Red'
    exit 1
}
$critList = @($critDef.Keys | Where-Object { $critHit.ContainsKey($_) })
function Test-Crit([string]$name) { return ($critList -contains $name) }
function Say-Kept([string]$name, [string]$what) { Say "  kept for README critical service ${name}: $what" 'Magenta' }
function Get-CritServices([string]$name, [switch]$WithExtra) {
    $pats = @($critDef[$name].Svc); if ($WithExtra) { $pats += @($critDef[$name].Extra) }
    return @(foreach ($pat in $pats) { Get-Service -Name $pat -ErrorAction SilentlyContinue }) | Sort-Object Name -Unique
}
function Show-CritStatus {
    $down = 0
    foreach ($ck in $critList) {
        if ($ck -eq 'AD' -and -not $isDC) { Say '  AD: this server is not a domain controller; Active Directory runs on the DC (check it there). Harden changes nothing a domain member needs to reach it.' 'DarkGray'; continue }
        $svcs = @(Get-CritServices $ck)
        if (-not $svcs.Count) { Say "  ${ck}: not installed here (none of: $(@($critDef[$ck].Svc) -join ', ')). Check the README's wording." 'Yellow'; continue }
        $off = @($svcs | Where-Object { [string]$_.Status -ne 'Running' })
        $down += $off.Count
        Say "  ${ck}: $(($svcs | ForEach-Object { "$($_.Name) $($_.Status)/$($_.StartType)" }) -join ', ')" $(if ($off.Count) { 'Yellow' } else { 'Green' })
        foreach ($o in $off) {
            if ($ck -eq 'RDP') { Say "    $($o.Name) is not running. If the README needs Remote Desktop: turn it on in System Properties > Remote (that starts it)." 'Yellow' }
            else { Say "    $($o.Name) is not running. If the README needs it: Set-Service $($o.Name) -StartupType Automatic; Start-Service $($o.Name)" 'Yellow' }
        }
    }
    return $down
}
# Services of the critical services, and everything they depend on: name (lower case) -> critical service, plus why
$critSvcKey = @{}; $critSvcWhy = @{}
foreach ($ck in $critList) {
    $queue = New-Object System.Collections.Queue
    foreach ($s in @(Get-CritServices $ck -WithExtra)) {
        if (-not $critSvcKey.ContainsKey($s.Name.ToLower())) { $critSvcKey[$s.Name.ToLower()] = $ck; $critSvcWhy[$s.Name.ToLower()] = '' }
        $queue.Enqueue($s)
    }
    while ($queue.Count) {
        $q = $queue.Dequeue()
        foreach ($d in @(try { $q.ServicesDependedOn } catch { })) {
            if (-not $d -or $critSvcKey.ContainsKey($d.Name.ToLower())) { continue }
            $critSvcKey[$d.Name.ToLower()] = $ck; $critSvcWhy[$d.Name.ToLower()] = " ($($q.Name) needs it)"; $queue.Enqueue($d)
        }
    }
}
if ($critList.Count) {
    Step "README critical services: $($critList -join ', ')"
    Say "  Harden keeps these working: their services are never stopped or disabled, and every setting skipped for them says 'kept for README critical service'." 'Magenta'
    [void](Show-CritStatus)
} else {
    Say '  README critical services: none given. If the README lists some, run with -CriticalService (e.g. -CriticalService RDP,SMB).' 'DarkGray'
}
if ($SkipDomainGpo -and -not $isDC) { Say '  -SkipDomainGpo only matters on a domain controller; this is not one.' 'DarkGray' }

# ------------------------------------------------------------------ 0. backup
Step 'Backup current settings'
if (-not $DryRun) {
    New-PrivateFolder $backup
    $script:logFile = Join-Path $backup 'harden-log.txt'
    $log | ForEach-Object { Add-Content -LiteralPath $script:logFile -Value $_ -Encoding UTF8 }
    secedit /export /cfg "$backup\secpol-before.inf" /quiet | Out-Null
    auditpol /backup /file:"$backup\auditpol-before.csv" | Out-Null
    netsh advfirewall export "$backup\firewall-before.wfw" | Out-Null
    # Not Winlogon: it can hold a plain-text DefaultPassword, which Harden removes
    $keys = @{
        'lsa'          = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
        'lanmanserver' = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        'lanmanwks'    = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
        'policies-sys' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
        'policies'     = 'HKLM\SOFTWARE\Policies'
        'terminal'     = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
        'session-mgr'  = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
        'netlogon'     = 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        'tcpip'        = 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
        'tcpip6'       = 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
        'netbt'        = 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
        'dnscache'     = 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
        'ldap'         = 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'
        'ntds'         = 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        'dns'          = 'HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
        'print'        = 'HKLM\SYSTEM\CurrentControlSet\Control\Print'
        'wdigest'      = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
        'earlylaunch'  = 'HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch'
        'remote-assist'= 'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance'
        'mpssvc'       = 'HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc'
        'mrxsmb20'     = 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb20'
        'ifeo'         = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        'netsh'        = 'HKLM\SOFTWARE\Microsoft\NetSh'
        'netsh-wow'    = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\NetSh'
        'hkcu-policies'     = 'HKCU\SOFTWARE\Policies'
        'hkcu-policies-sys' = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
    }
    foreach ($n in $keys.Keys) { if (Test-Path -LiteralPath "Registry::$($keys[$n])") { reg export $keys[$n] "$backup\$n.reg" /y 2>$null | Out-Null } }
    try { Get-MpPreference -ErrorAction Stop | Format-List | Out-File -LiteralPath "$backup\defender-before.txt" -Encoding UTF8 } catch {}
    try { Get-SmbServerConfiguration -ErrorAction Stop | Format-List | Out-File -LiteralPath "$backup\smb-before.txt" -Encoding UTF8 } catch {}
    Say "  saved to $backup (only Administrators, SYSTEM and you can open it)" 'Green'
    Say '  To undo security policy: secedit /configure /db undo.sdb /cfg "<backup>\secpol-before.inf"' 'DarkGray'
    Say '  To undo audit policy:    auditpol /restore /file:"<backup>\auditpol-before.csv"' 'DarkGray'
    Say '  To undo a registry key:  reg import "<backup>\<name>.reg"' 'DarkGray'
} else { Say '  (skipped in dry run)' 'Yellow' }

# ------------------------------------------------------------------ 0b. missing core tools
# A "broken" image can delete Windows tools (My Little Pony deleted cmd.exe). sfc restores one file from Windows' own store.
$missingTools = @('System32\cmd.exe', 'System32\conhost.exe', 'regedit.exe', 'System32\taskmgr.exe', 'System32\mmc.exe', 'System32\sc.exe', 'System32\net.exe', 'System32\reg.exe', 'System32\secedit.exe', 'System32\auditpol.exe', 'System32\gpupdate.exe', 'System32\services.msc', 'System32\eventvwr.msc', 'System32\taskschd.msc' |
    ForEach-Object { Join-Path $env:SystemRoot $_ } | Where-Object { -not (Test-Path -LiteralPath $_) })
if ($missingTools.Count) {
    Step 'Restore missing Windows tools'
    $sfc = Join-Path $env:SystemRoot 'System32\sfc.exe'
    foreach ($f in $missingTools) {
        $f2 = $f
        if (Test-Path $sfc) { Run "restore $f2 (sfc /scanfile)" { & $sfc "/scanfile=$f2" | Out-Null; if (-not (Test-Path -LiteralPath $f2)) { throw 'sfc could not restore it; try DISM /Online /Cleanup-Image /RestoreHealth, then sfc again' } } }
        else { Say "  $f2 is missing and so is sfc.exe - run DISM /Online /Cleanup-Image /RestoreHealth" 'Yellow' }
    }
}

# ------------------------------------------------------------------ 1. account policy + user rights
Step 'Account policy (password + lockout) and dangerous user rights'
if ($isDC) {
    # The domain's password/lockout/Kerberos policy comes from the Default Domain Policy GPO: its GptTmpl.inf in SYSVOL.
    # Edit that file, then raise the GPO version in BOTH GPT.INI and the AD object, or the change is never applied.
    $ddp = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
    $want = [ordered]@{
        'System Access'   = [ordered]@{ MinimumPasswordAge = 1; MaximumPasswordAge = 60; MinimumPasswordLength = 14; PasswordComplexity = 1; PasswordHistorySize = 24; ClearTextPassword = 0; LockoutBadCount = 10; ResetLockoutCount = 30; LockoutDuration = 30 }
        'Kerberos Policy' = [ordered]@{ MaxTicketAge = 10; MaxRenewAge = 7; MaxServiceAge = 600; MaxClockSkew = 5; TicketValidateClient = 1 }
    }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domObj = Get-ADDomain -ErrorAction Stop
        if ($domObj.PDCEmulator -and ($domObj.PDCEmulator -split '\.')[0] -ne [Net.Dns]::GetHostName()) {
            Say "  This DC is not the PDC emulator ($($domObj.PDCEmulator)). The GPO edits below are made here and replicate from here; do not edit the same GPOs on another DC meanwhile." 'Yellow'
        }
        $gpoDN  = "CN=$ddp,CN=Policies,CN=System,$($domObj.DistinguishedName)"
        [void](Get-ADObject -Identity $gpoDN -ErrorAction Stop)
        $sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol
        $gpoDir = Join-Path $sysvol "$($domObj.DNSRoot)\Policies\$ddp"
        $tmpl   = Join-Path $gpoDir 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        $gptIni = Join-Path $gpoDir 'GPT.INI'
        if (-not (Test-Path $tmpl)) { throw "not found: $tmpl" }
        $script:domPol = @{ Want = $want; Dir = $gpoDir; Tmpl = $tmpl; GptIni = $gptIni; DN = $gpoDN; Version = '' }
        $changed = @(Edit-DomainPolicyFile -Preview)
        if ($changed.Count -eq 0) { Say '  Default Domain Policy already has the recommended password, lockout and Kerberos values' 'Green' }
        elseif ($SkipDomainGpo) {
            foreach ($c in $changed) { Say "  left alone (-SkipDomainGpo): Default Domain Policy $c" 'Yellow' }
            Say '  Set these by hand if the README allows: gpmc.msc > Default Domain Policy > Edit > Computer Configuration > Policies >' 'Yellow'
            Say '    Windows Settings > Security Settings > Account Policies, then gpupdate /force' 'Yellow'
        }
        elseif ($DryRun) { foreach ($c in $changed) { Say "  would set Default Domain Policy $c" 'Yellow' }; Say "  (it would first copy this GPO's files to $backup\domain-GPOs\$ddp)" 'Yellow' }
        else {
            $changed = @(Edit-DomainPolicyFile)
            foreach ($c in $changed) { Say "  Default Domain Policy: $c" 'Green' }
            Say "  GPO version $($script:domPol.Version) (GPT.INI and AD)" 'Green'
        }
        if ($SkipDomainGpo -or $DryRun) { $script:domPol = $null }
        else { Run 'the same password and lockout rules in the domain itself, so they count now (check with: net accounts)' { Set-DomainPolicyNow } }
    } catch {
        Say "  FAILED to edit the Default Domain Policy automatically: $($_.Exception.Message)" 'Red'
        Say '  Do it by hand: gpmc.msc > Default Domain Policy > Edit > Computer Configuration > Policies > Windows Settings >' 'Yellow'
        Say '    Security Settings > Account Policies (Password Policy, Account Lockout Policy, Kerberos Policy), then gpupdate /force' 'Yellow'
    }
    if ($SkipDomainGpo) { Say '  User Rights on a DC live in GPOs (Default Domain Controllers Policy). -SkipDomainGpo: the "Domain GPOs" step near the end only lists what it would change.' 'Yellow' }
    else { Say '  User Rights on a DC live in GPOs (Default Domain Controllers Policy). The "Domain GPOs" step near the end removes Everyone, Users and single users from the dangerous ones.' 'Yellow' }
} else {
    $delegation = ''   # workstations and member servers: nobody
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = 14
PasswordComplexity = 1
PasswordHistorySize = 24
ClearTextPassword = 0
LockoutBadCount = 10
LockoutDuration = 30
ResetLockoutCount = 30
EnableGuestAccount = 0
LSAAnonymousNameLookup = 0
[Privilege Rights]
SeTrustedCredManAccessPrivilege =
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeCreatePermanentPrivilege =
SeLockMemoryPrivilege =
SeRelabelPrivilege =
SeEnableDelegationPrivilege = $delegation
SeDebugPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeLoadDriverPrivilege = *S-1-5-32-544
SeSystemEnvironmentPrivilege = *S-1-5-32-544
SeManageVolumePrivilege = *S-1-5-32-544
SeProfileSingleProcessPrivilege = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
"@
    if ($Production -or (Test-Crit 'SQL')) {   # SQL Server / JVM service accounts may use these (large pages, instant file initialization)
        $inf = $inf -replace '(?m)^(SeLockMemoryPrivilege|SeManageVolumePrivilege) =[^\r\n]*\r?\n', ''
        if (Test-Crit 'SQL') { Say-Kept 'SQL' '"Lock pages in memory" and "Perform volume maintenance tasks" left as they are (SQL Server may use them)' }
        else { Say '  -Production: "Lock pages in memory" and "Perform volume maintenance tasks" left as they are' 'DarkGray' }
    }
    Say '  Password: min age 1, max age 60, length 14, history 24, complexity on, reversible off'
    Say '  Lockout:  10 attempts, 30 min duration, 30 min reset   (below 5 has been scored as a PENALTY)'
    Say '  Rights:   Act as OS / Credential Manager / Create token / Delegation = nobody; Debug, Take ownership, Load driver = Administrators; Guests denied logon'
    if (-not $DryRun) {
        $infPath = Join-Path $backup 'cp-hardened.inf'
        $dbPath  = Join-Path $backup 'cp-hardened.sdb'
        $inf | Set-Content -Path $infPath -Encoding Unicode
        $out = secedit /configure /db $dbPath /cfg $infPath /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
        if ($LASTEXITCODE -eq 0) { Say '  secedit applied OK' 'Green' } else { Say "  secedit exit code $LASTEXITCODE (check %windir%\security\logs\scesrv.log): $out" 'Red' }
    } else { Say '  would apply the template above with secedit' 'Yellow' }
}

# ------------------------------------------------------------------ 2. audit policy
Step 'Audit policy'
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'
Run 'enable Success+Failure auditing on every subcategory (auditpol)' {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # fallback: the nine audit categories by GUID (works on any language of Windows)
        $cats = '{69979848-797A-11D9-BED3-505054503030},{69979849-797A-11D9-BED3-505054503030},{6997984A-797A-11D9-BED3-505054503030},{6997984B-797A-11D9-BED3-505054503030},{6997984C-797A-11D9-BED3-505054503030},{6997984D-797A-11D9-BED3-505054503030},{6997984E-797A-11D9-BED3-505054503030},{6997984F-797A-11D9-BED3-505054503030},{69979850-797A-11D9-BED3-505054503030}'
        auditpol /set /category:$cats /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }
    }
}
if ($Production) {
    # Filtering Platform Packet Drop / Connection (events 5152/5156/5157): one event per connection, which fills the
    # Security log on a busy server within minutes. CIS does not ask for them. By GUID, so any language of Windows.
    Run 'turn off Filtering Platform Packet Drop and Connection auditing (-Production: they flood the Security log)' {
        foreach ($g in '{0CCE9225-69AE-11D9-BED3-505054503030}', '{0CCE9226-69AE-11D9-BED3-505054503030}') {
            auditpol /set "/subcategory:$g" /success:disable /failure:disable | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }
        }
    }
}

# ------------------------------------------------------------------ 3. security options
Step 'Security options (Local Policies > Security Options)'
$L  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$LS = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$LW = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$SY = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-Reg $L 'RestrictAnonymousSAM' 1        # Do not allow anonymous enumeration of SAM accounts
Set-Reg $L 'RestrictAnonymous' 1           # ...of SAM accounts and shares
Set-Reg $L 'EveryoneIncludesAnonymous' 0
Set-Reg $L 'NoLMHash' 1
Set-Reg $L 'LmCompatibilityLevel' 5        # NTLMv2 only, refuse LM & NTLM
Set-Reg $L 'LimitBlankPasswordUse' 1
Set-Reg $L 'DisableDomainCreds' 1          # do not store network credentials
Set-Reg "$L\MSV1_0" 'NTLMMinClientSec' 537395200   # require NTLMv2 session security + 128-bit
Set-Reg "$L\MSV1_0" 'NTLMMinServerSec' 537395200
Set-Reg "$L\MSV1_0" 'allownullsessionfallback' 0
Set-Reg $LS 'RequireSecuritySignature' 1
Set-Reg $LS 'EnableSecuritySignature' 1
Set-Reg $LS 'RestrictNullSessAccess' 1
Set-Reg $LS 'EnableForcedLogOff' 1
Set-Reg $LW 'RequireSecuritySignature' 1
Set-Reg $LW 'EnableSecuritySignature' 1
Set-Reg $LW 'EnablePlainTextPassword' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireSignOrSeal' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SealSecureChannel' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SignSecureChannel' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireStrongKey' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
if (-not $Production) { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' 1 }   # slow shutdowns with a lot of RAM
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0   # SEHOP (CIS MSS)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'ObCaseInsensitive' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1
Set-Reg $LS 'autodisconnect' 15                # SMB server idle session timeout (minutes)
$psShellKey = 'Registry::HKEY_CLASSES_ROOT\Microsoft.PowerShellScript.1\Shell'
if ((Get-Item -LiteralPath $psShellKey -ErrorAction SilentlyContinue).GetValue('') -eq '0') {
    Run '.ps1 double-click opens Notepad again instead of running the script' { Set-ItemProperty -LiteralPath $psShellKey -Name '(default)' -Value 'Open' -ErrorAction Stop }
}
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AllocateCDRoms' '1' 'String'   # CD-ROM access for the local user only
# UAC + logon screen
Set-Reg $SY 'EnableLUA' 1
Set-Reg $SY 'ConsentPromptBehaviorAdmin' 2     # prompt for consent on the secure desktop
Set-Reg $SY 'ConsentPromptBehaviorUser' 0      # standard users: automatically deny elevation
Set-Reg $SY 'PromptOnSecureDesktop' 1
# With LocalAccountTokenFilterPolicy 0 (below): no remote admin with ANY local account. That includes WinRM, so on a member
# server where WinRM is a README critical service both stay as they are (domain accounts are not filtered: a DC keeps them).
if (-not $Production) {
    if ((Test-Crit 'WinRM') -and -not $isDC) { Say-Kept 'WinRM' 'FilterAdministratorToken left as it is (with it, remote management as the built-in Administrator gets a filtered token and fails)' }
    else { Set-Reg $SY 'FilterAdministratorToken' 1 }
}
Set-Reg $SY 'EnableInstallerDetection' 1
Set-Reg $SY 'EnableSecureUIAPaths' 1
Set-Reg $SY 'EnableVirtualization' 1
Set-Reg $SY 'DisableCAD' 0                     # require CTRL+ALT+DEL
Set-Reg $SY 'DontDisplayLastUserName' 1
Set-Reg $SY 'InactivityTimeoutSecs' 900
Set-Reg $SY 'ShutdownWithoutLogon' 0
# Values Windows keeps secure by default; images plant the opposite (from CIS and the CyberPatriot-Toolkit checklists)
$LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-Reg $LSA 'ForceGuest' 0                                   # sharing model: Classic, not Guest only
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'CWDIllegalInDllSearch' 2   # no DLLs from a WebDAV/UNC current directory (KB2264107)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'DisablePasswordChange' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares' ([string[]]@()) 'MultiString'
if (-not $isDC) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionPipes' ([string[]]@()) 'MultiString'
    Set-Reg $LSA 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'   # remote SAM calls: Administrators only
}
# PrintNightmare: only admins install printer drivers, and Point and Print always warns and elevates
$PNP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
Set-Reg $PNP 'RestrictDriverInstallationToAdministrators' 1
Set-Reg $PNP 'NoWarningNoElevationOnInstall' 0
Set-Reg $PNP 'UpdatePromptSettings' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0   # LLMNR off (name-poisoning attacks)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0   # mDNS off (same poisoning attacks)
# Network stack (MSS settings in the CIS benchmark)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1
# Not set on purpose: NetBT NodeType = 2 (P-node, a CIS item). With no WINS server it also stops the NetBIOS fallback that
# finds the PDC when DNS cannot, and then a DC silently stops applying the Default Domain Policy (both DC practice images).
# CIS Windows Server 2022 Level 1 values that never get in a README's way
$SYSP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
Set-Reg $SYSP 'DontDisplayNetworkSelectionUI' 1
Set-Reg $SYSP 'DontEnumerateConnectedUsers' 1
Set-Reg $SYSP 'BlockDomainPicturePassword' 1
Set-Reg $SYSP 'AllowDomainPINLogon' 0
Set-Reg $SY 'DisableAutomaticRestartSignOn' 1                       # no automatic sign-in after an update restart
Set-Reg "$SY\CredSSP\Parameters" 'AllowEncryptionOracle' 0          # CredSSP: Force Updated Clients
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3   # boot-start drivers: good, unknown, bad-but-critical
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'SafeForScripting' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 1   # Spooler RPC packet privacy
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1
$NC = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections'
Set-Reg $NC 'NC_AllowNetBridge_NLA' 0
Set-Reg $NC 'NC_ShowSharedAccessUI' 0
Set-Reg $NC 'NC_StdDomainUserSetLocation' 1
if (-not $isDC -and -not $Production) {
    if (Test-Crit 'WinRM') { Say-Kept 'WinRM' 'LocalAccountTokenFilterPolicy left as it is (remote management with a local admin account keeps working)' }
    else { Set-Reg $SY 'LocalAccountTokenFilterPolicy' 0 }   # UAC remote restrictions for local accounts (stops pass-the-hash with a local admin)
}
if ($Production) { Say '  -Production: FilterAdministratorToken and LocalAccountTokenFilterPolicy left as they are (remote admin with local accounts keeps working)' 'DarkGray' }
if ($isDC) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2   # require LDAP signing
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2   # LDAPS channel binding: always (CIS DC)
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RefusePasswordChange' 0
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'FullSecureChannelProtection' 1   # Zerologon enforcement
    Set-Reg $L 'SubmitControl' 0                    # Server Operators may not schedule tasks
    Remove-RegValue $L 'DsrmAdminLogonBehavior'     # the DSRM administrator logs on only in Directory Services Restore Mode
    Remove-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'VulnerableChannelAllowList'   # re-opens Zerologon for whoever it lists (King Arthur's Castle: Everyone)
}
# Event log sizes (CIS): a small Security log rolls over and loses the evidence
$EL = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog'
Set-Reg "$EL\Security" 'MaxSize' 196608
foreach ($lg in 'Application', 'System', 'Setup') { Set-Reg "$EL\$lg" 'MaxSize' 32768 }

# ------------------------------------------------------------------ 4. credential theft protection
Step 'Credential protection'
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$wlKey = Get-Item -LiteralPath $wl -ErrorAction SilentlyContinue
if ($wlKey -and $wlKey.GetValue('DefaultPassword', $null)) { Say "  Winlogon stored a plain-text password for '$($wlKey.GetValue('DefaultUserName', ''))' (write it down if a forensics question asks)" 'Yellow' }
Remove-RegValue $wl 'DefaultPassword'
if ($wlKey -and [string]$wlKey.GetValue('AutoAdminLogon', '') -eq '1') { Set-Reg $wl 'AutoAdminLogon' '0' 'String' }
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
Set-Reg $L 'RunAsPPL' 1                            # LSA protection, needs reboot
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
Set-Reg 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0

# ------------------------------------------------------------------ 4b. sign-in screen backdoors
# Sticky keys & co. run as SYSTEM from the logon screen. A Debugger value (IFEO) or a copied cmd.exe turns them
# into a SYSTEM shell without a password (Beyond Journey's End: sethc.exe -> cmd.exe). Answer forensics first.
Step 'Sign-in screen backdoors (sticky keys, IFEO debuggers) and netsh helper DLLs'
$accTools = 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe'
# Tools nothing legitimate ever redirects (Process Explorer's "replace Task Manager" uses a Debugger on taskmgr.exe, so that one is checked)
$noDebugger = $accTools + @('cmd.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'regedit.exe', 'mmc.exe', 'msconfig.exe', 'eventvwr.exe', 'explorer.exe',
    'MsMpEng.exe', 'MpCmdRun.exe', 'SecurityHealthService.exe', 'MSASCuiL.exe', 'taskmgr.exe', 'ServerManager.exe', 'sc.exe', 'net.exe', 'net1.exe', 'netsh.exe')
$ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in Get-ChildItem $ifeoRoot -ErrorAction SilentlyContinue) {
    $dbg = $k.GetValue('Debugger', $null)
    if (-not $dbg) { continue }
    $name = $k.PSChildName
    if ($name -ieq 'taskmgr.exe' -and $dbg -match '(?i)procexp(64)?\.exe') { Say "  taskmgr.exe opens Process Explorer ($dbg) - left alone" 'DarkGray'; continue }
    if ($noDebugger -contains $name) { Remove-RegValue "$ifeoRoot\$name" 'Debugger' }
    else { Say "  IFEO debugger on $name -> $dbg (left alone: Notepad++ and debuggers use this too. Remove it if you do not trust it)" 'Yellow' }
}
# Netsh helper DLLs load into netsh.exe, which admins (and Harden) run elevated. Beyond Journey's End (mshcfp.dll) and
# King Arthur's Castle (flshpnt.dll) both registered an unsigned one. Unregister it; the DLL stays for forensics.
foreach ($nk in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
    $k = Get-Item -LiteralPath $nk -ErrorAction SilentlyContinue
    if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) {
        $v = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue($n)).Trim('"')
        $plain = $v -notmatch '\\'
        $f = if ($plain) { Join-Path $env:SystemRoot "System32\$v" } else { $v }
        $inSys = $f -match ('^(?i)' + [regex]::Escape($env:SystemRoot.TrimEnd('\')) + '\\(System32|SysWOW64)\\[^\\]+$')   # Windows may not be on C:
        if ($plain -and -not (Test-Path -LiteralPath $f)) { continue }   # a Windows helper this server lacks (wlancfg.dll...)
        if ($inSys -and (Test-Path -LiteralPath $f) -and (Get-AuthenticodeSignature -LiteralPath $f).Status -eq 'Valid') { continue }
        Remove-RegValue $nk $n
        if (-not $DryRun) { Say "    netsh helper '$n' unregistered; its DLL is still at $f (read it for forensics, then delete it)" 'Yellow' }
    }
}
$refHash = @{}
foreach ($r in 'System32\cmd.exe', 'SysWOW64\cmd.exe', 'System32\WindowsPowerShell\v1.0\powershell.exe', 'explorer.exe', 'System32\taskmgr.exe', 'System32\conhost.exe') {
    $rp = Join-Path $env:SystemRoot $r
    if (Test-Path -LiteralPath $rp) { try { $refHash[(Get-FileHash -LiteralPath $rp -ErrorAction Stop).Hash] = $r } catch {} }
}
$sfcExe = Join-Path $env:SystemRoot 'System32\sfc.exe'
foreach ($b in $accTools) {
    $bp = Join-Path $env:SystemRoot "System32\$b"
    if (-not (Test-Path -LiteralPath $bp)) { continue }
    $h = $null; try { $h = (Get-FileHash -LiteralPath $bp -ErrorAction Stop).Hash } catch {}
    $sig = (Get-AuthenticodeSignature -LiteralPath $bp).Status
    if (($h -and $refHash.ContainsKey($h)) -or $sig -ne 'Valid') {
        $why = if ($h -and $refHash.ContainsKey($h)) { "it is a copy of $($refHash[$h])" } else { "signature $sig" }
        $bp2 = $bp; $b2 = $b
        Run "restore $b ($why)" {
            & $sfcExe "/scanfile=$bp2" | Out-Null
            $h2 = $null; try { $h2 = (Get-FileHash -LiteralPath $bp2 -ErrorAction Stop).Hash } catch {}
            if ($h2 -and -not $refHash.ContainsKey($h2) -and (Get-AuthenticodeSignature -LiteralPath $bp2).Status -eq 'Valid') { Say "    sfc restored $b2" 'Green'; return }
            # System32 files are hard links into WinSxS, so "copy cmd.exe sethc.exe" also overwrote the store copy and sfc
            # has nothing clean to restore from. Use a clean signed copy instead: another WinSxS version, else the SysWOW64 one.
            $stem = [IO.Path]::GetFileNameWithoutExtension($b2)
            $cands = @(Get-ChildItem "$env:SystemRoot\WinSxS\amd64_microsoft-windows-*$stem*\$b2" -ErrorAction SilentlyContinue) + @(Get-Item -LiteralPath "$env:SystemRoot\SysWOW64\$b2" -ErrorAction SilentlyContinue)
            $clean = $null
            foreach ($c in $cands) {
                $hc = $null; try { $hc = (Get-FileHash -LiteralPath $c.FullName -ErrorAction Stop).Hash } catch {}
                if ($hc -and -not $refHash.ContainsKey($hc) -and (Get-AuthenticodeSignature -LiteralPath $c.FullName).Status -eq 'Valid') { $clean = $c.FullName; break }
            }
            if (-not $clean) { throw 'sfc could not restore it and no clean copy was found. Run DISM /Online /Cleanup-Image /RestoreHealth (needs internet), then sfc /scanfile again' }
            takeown /f $bp2 | Out-Null
            icacls $bp2 /grant '*S-1-5-32-544:F' | Out-Null
            # Move the backdoor out (keeps it as evidence and breaks the hard link), then put the clean copy in its place
            Move-Item -LiteralPath $bp2 -Destination (Join-Path $backup "$b2.backdoor") -Force -ErrorAction Stop
            Copy-Item -LiteralPath $clean -Destination $bp2 -ErrorAction Stop
            Say "    sfc had no clean copy (the WinSxS copy was overwritten too); used $clean. The backdoor is saved as $backup\$b2.backdoor. For an exact original: DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scanfile=$bp2" 'Yellow'
        }
    }
}

# ------------------------------------------------------------------ 5. firewall
Step 'Windows Firewall (turn on; no ports are blocked)'
# Planted trick (Beyond Journey's End): MpsSvc made to depend on a service that never starts (Sense), so the
# firewall cannot start. Windows' own dependencies are mpsdrv, bfe and (Server 2022) nsi. sc.exe config is
# denied for this protected service even to admins, so fix the registry value; the change applies after a reboot.
$mpsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
$dep = @((Get-Item $mpsKey -ErrorAction SilentlyContinue).GetValue('DependOnService', $null)) | Where-Object { $_ }
$extra = @($dep | Where-Object { $_ -notin 'mpsdrv', 'bfe', 'nsi' })
if ($extra.Count) {
    $keep = @($dep | Where-Object { $_ -in 'mpsdrv', 'bfe', 'nsi' }); foreach ($need in 'mpsdrv', 'bfe') { if ($keep -notcontains $need) { $keep += $need } }
    Run "MpsSvc dependencies: removed $($extra -join ', ') (planted), kept $($keep -join ', ') - REBOOT, then the firewall can start" {
        Set-ItemProperty -LiteralPath $mpsKey -Name DependOnService -Value ([string[]]$keep) -Type MultiString -ErrorAction Stop
    }
}
# Planted trick (King Arthur's Castle): MpsSvc set to log on as another account. It shares a svchost process with
# LocalService services, so it fails with error 1079 and never starts. Same registry-only fix, then reboot.
foreach ($pair in @(@('MpsSvc', 'NT Authority\LocalService'), @('BFE', 'NT AUTHORITY\LocalService'))) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($pair[0])"
    $on = (Get-Item -LiteralPath $k -ErrorAction SilentlyContinue).GetValue('ObjectName', $null)
    if ($on -and ($on -replace '^(?i)NT AUTHORITY\\', '') -ne ($pair[1] -replace '^(?i)NT AUTHORITY\\', '')) {
        $acct = $pair[1]
        Run "$($pair[0]) logs on as '$on' (planted); set back to $acct - REBOOT, then it can start" { Set-ItemProperty -LiteralPath $k -Name ObjectName -Value $acct -ErrorAction Stop }
    }
}
foreach ($fs in 'BFE','MpsSvc') {
    $svc = Get-Service $fs -ErrorAction SilentlyContinue
    if ($svc -and ($svc.StartType -ne 'Automatic' -or $svc.Status -ne 'Running')) {
        Run "$fs -> Automatic and started (the firewall needs it; was $($svc.StartType)/$($svc.Status))" { Set-Service $fs -StartupType Automatic -ErrorAction Stop; Start-Service $fs -ErrorAction Stop }
    }
}
# README critical services: turning the firewall on (inbound default Block) must not cut them off. Only if a profile is off
# or allows all inbound now: enable each one's own built-in Windows inbound rule that exists and is off. Nothing new is created.
if ($critList.Count) {
    $fwOpen = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { [string]$_.Enabled -ne 'True' -or [string]$_.DefaultInboundAction -eq 'Allow' })
    $rdpAllowed = ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0)
    foreach ($ck in $critList) {
        if (-not $fwOpen.Count) { break }
        if (-not @(Get-CritServices $ck).Count) { continue }   # not installed: nothing to keep reachable
        if ($ck -eq 'RDP' -and -not $rdpAllowed) { continue }   # Remote Desktop is off: Harden never turns it on
        $fwRules = @(foreach ($pat in @($critDef[$ck].Fw)) { Get-NetFirewallRule -Name $pat -ErrorAction SilentlyContinue }) |
            Where-Object { [string]$_.Direction -eq 'Inbound' -and [string]$_.Action -eq 'Allow' } | Sort-Object Name -Unique
        $fwOff = @($fwRules | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { $_.Name })
        if ($fwOff.Count) {
            Run "enable the built-in firewall rule(s) $($fwOff -join ', ') before the firewall is turned on, so README critical service $ck stays reachable" { Enable-NetFirewallRule -Name $fwOff -ErrorAction Stop }
        } elseif (-not @($fwRules).Count) {
            Say "  README critical service ${ck}: Windows has no built-in firewall rule for it here. After this step, check it still answers from another computer; if not, allow its port in wf.msc > Inbound Rules." 'Yellow'
        }
    }
}
$logAllowed = if ($Production) { 'False' } else { 'True' }   # -Production: logging every allowed connection thrashes a busy server's disk
Run "enable Domain/Private/Public profiles (log blocked$(if (-not $Production) { ' and allowed' }) connections)" { Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed $logAllowed -LogMaxSizeKilobytes 16384 }
foreach ($pp in 'DomainProfile','PrivateProfile','PublicProfile') {
    $k = Get-Item -LiteralPath "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" -ErrorAction SilentlyContinue
    if ($k -and $null -ne $k.GetValue('EnableFirewall', $null)) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall' 1 }
    if ($k -and $k.GetValue('DefaultInboundAction', $null) -eq 0) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'DefaultInboundAction' 1 }   # policy said allow
}

# ------------------------------------------------------------------ 6. Defender
Step 'Microsoft Defender'
# On Windows Server, Defender is a removable feature. If it was uninstalled, put it back (needs a reboot).
$wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
if ($wdFeat -and -not $wdFeat.Installed) {
    if ([string]$wdFeat.InstallState -eq 'Removed') { Say '  The Defender feature was removed with its files. Install-WindowsFeature Windows-Defender -Source <Windows media>\sources\sxs, then reboot.' 'Red' }
    else { Run 'reinstall the Microsoft Defender feature (REBOOT, then run Harden.ps1 again for the Defender settings)' { $r = Install-WindowsFeature Windows-Defender -ErrorAction Stop; if (-not $r.Success) { throw "Install-WindowsFeature: $($r.ExitCode)" } } }
}
$dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
Remove-RegValue $dp 'DisableAntiSpyware'
Remove-RegValue $dp 'DisableAntiVirus'
foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableOnAccessProtection','DisableScanOnRealtimeEnable','DisableIOAVProtection','DisableScriptScanning') { Remove-RegValue "$dp\Real-Time Protection" $n }
# Policy that makes Defender ignore (6) or take no action (9) on threats of a given alert level
$tsda = Get-Item -LiteralPath "$dp\Threats\ThreatSeverityDefaultAction" -ErrorAction SilentlyContinue
if ($tsda) { foreach ($lvl in $tsda.GetValueNames()) { if ([string]$tsda.GetValue($lvl) -in '6','9') { Remove-RegValue "$dp\Threats\ThreatSeverityDefaultAction" $lvl } } }
# Settings below need the Defender service running (error 0x800106ba otherwise), so start it first.
$wd = Get-Service WinDefend -ErrorAction SilentlyContinue
if ($wd -and $wd.Status -ne 'Running' -and -not $DryRun) {
    Run 'start the Defender service' { Start-Service WinDefend -ErrorAction Stop }
}
# After a disabled-by-policy Defender is started, it can stay half-off (AMServiceEnabled False) until a reboot,
# and every Set-MpPreference fails with 0x800106ba. Wait a little, then say so plainly instead of failing.
$defReady = $DryRun
for ($i = 0; $i -lt 30 -and -not $defReady; $i++) { $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and $st.AMServiceEnabled) { $defReady = $true } else { Start-Sleep 2 } }
if (-not $defReady) {
    Say '  Defender is not fully running yet (it was disabled). REBOOT, then run Harden.ps1 again to finish the Defender settings (real-time, cloud, PUA, ASR).' 'Red'
}
$mpp = Get-MpPreference -ErrorAction SilentlyContinue
foreach ($lv in 'Severe','High','Moderate','Low') {
    if ($defReady -and $mpp -and $mpp."${lv}ThreatDefaultAction" -in 6, 9) {
        $splat = @{ "${lv}ThreatDefaultAction" = 'Quarantine'; ErrorAction = 'Stop' }
        Run "Defender default action for $lv threats -> Quarantine (was $($mpp."${lv}ThreatDefaultAction"))" { Set-MpPreference @splat }
    }
}
if ($defReady) {
    Run 'turn on real-time, behavior, download and script scanning + PUA blocking' {
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -PUAProtection Enabled -ErrorAction Stop
    }
    Remove-RegValue "$dp\Spynet" 'SpynetReporting'
    Remove-RegValue "$dp\Spynet" 'DisableBlockAtFirstSeen'
    Run 'cloud-delivered protection on, send safe samples automatically' { Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop }
    # Its own step, only when it is off, so a problem with it can never cost the cloud protection setting above
    if ($mpp -and $mpp.DisableBlockAtFirstSeen) { Run 'block at first sight on' { Set-MpPreference -DisableBlockAtFirstSeen $false -ErrorAction Stop } }
    # Attack Surface Reduction rules that do not interfere with normal admin work or the scoring engine.
    # Not in Block mode on purpose: PSExec/WMI process creation, prevalence/age check (Audit mode below), ransomware heuristic (can block README apps or tools).
    $asr = [ordered]@{
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email client and webmail'
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
        'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript or VBScript from launching downloaded executable content'
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
        '3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office applications from creating executable content'
        '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office applications from injecting code into other processes'
        '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Block Office communication application from creating child processes'
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
        '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Block Adobe Reader from creating child processes'
        'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
        'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
        '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
    }
    Run "enable $($asr.Count) Attack Surface Reduction rules in Block mode" {
        Add-MpPreference -AttackSurfaceReductionRules_Ids @($asr.Keys) -AttackSurfaceReductionRules_Actions @($asr.Keys | ForEach-Object { 'Enabled' }) -ErrorAction Stop
    }
    # These two can block admin tools (PsExec, WMI, SCCM) or a new README program, so Audit mode: they only log (event 1122).
    # Only when not set yet, so a rule someone put in Block mode stays in Block mode.
    $asrAudit = [ordered]@{ 'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'PSExec/WMI process creation'; '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'executables failing the prevalence/age check' }
    $mpA = Get-MpPreference -ErrorAction SilentlyContinue
    $aIds = @(@($mpA.AttackSurfaceReductionRules_Ids) | ForEach-Object { "$_".ToLower() }); $aActs = @($mpA.AttackSurfaceReductionRules_Actions)
    $toAudit = @($asrAudit.Keys | Where-Object { $j = [array]::IndexOf($aIds, $_); $j -lt 0 -or [int]$aActs[$j] -eq 0 })
    if ($toAudit.Count) {
        Run "add ASR rules in Audit mode (log only, never block): $(($toAudit | ForEach-Object { $asrAudit[$_] }) -join '; ')" {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $toAudit -AttackSurfaceReductionRules_Actions @($toAudit | ForEach-Object { 'AuditMode' }) -ErrorAction Stop
        }
    }
}
$ex = Get-MpPreference -ErrorAction SilentlyContinue   # Defender half-off (0x800106ba): nothing to review, do not stop
# An extension exclusion for a program or script type makes Defender ignore every such file (KaliPatriot's
# Windows 10 image excluded .exe). No scoring engine needs one, so these go; path exclusions stay for you to judge.
foreach ($e in @($ex.ExclusionExtension) | Where-Object { $_ -and $_.TrimStart('.') -match '^(?i)(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|com|msi|sys|cpl|lnk|jar)$' }) {
    $e2 = $e
    Run "remove Defender exclusion for every '$e2' file" { Remove-MpPreference -ExclusionExtension $e2 -ErrorAction Stop }
}
# An exclusion for ONE program that is not signed is how malware whitelists itself (Beyond Journey's End: rvlkl.exe in
# System32, excluded as a path and as a process). Folder exclusions stay: a scoring engine may need one.
$ex = Get-MpPreference -ErrorAction SilentlyContinue   # Defender half-off (0x800106ba): nothing to review, do not stop
foreach ($kind in 'ExclusionPath', 'ExclusionProcess') {
    foreach ($x in @($ex.$kind) | Where-Object { $_ -and $_ -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|scr|sys|com|hta)$' -and $_ -notmatch $engineRx }) {
        $xe = [Environment]::ExpandEnvironmentVariables($x)
        # A bare name (sqlservr.exe) or a wildcard (C:\App\*.exe) is not one file whose signature can be checked: left for review below
        if ($xe -match '[*?]' -or $xe -notmatch '^([A-Za-z]:\\|\\\\)') { continue }
        $signed = (Test-Path -LiteralPath $xe) -and (Get-AuthenticodeSignature -LiteralPath $xe).Status -eq 'Valid'
        if ($signed) { continue }
        $x2 = $x; $k2 = $kind
        Run "remove Defender $kind for the unsigned program $x2 (malware hides like this; Audit.ps1 shows where it starts from)" { $sp = @{ $k2 = $x2; ErrorAction = 'Stop' }; Remove-MpPreference @sp }
    }
}
foreach ($x in @($ex.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) {
    $x2 = $x
    Run "remove Defender exclusion of the whole $x2 drive (Defender would scan nothing there)" { Remove-MpPreference -ExclusionPath $x2 -ErrorAction Stop }
}
$ex = Get-MpPreference -ErrorAction SilentlyContinue   # Defender half-off (0x800106ba): nothing to review, do not stop
if ($ex.ExclusionPath -or $ex.ExclusionProcess -or $ex.ExclusionExtension) {
    Say "  Other Defender exclusions NOT removed automatically - review them: $((@($ex.ExclusionPath) + @($ex.ExclusionProcess) + @($ex.ExclusionExtension) | Where-Object { $_ }) -join '; ')" 'Yellow'
    Say '  Remove one with: Remove-MpPreference -ExclusionPath "C:\path"  (or -ExclusionProcess / -ExclusionExtension)' 'Yellow'
}

# ------------------------------------------------------------------ 7. system settings that are almost always scored safe
Step 'AutoPlay, SmartScreen, attachments, Remote Assistance, IE ESC, WinRM, hardened UNC paths'
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2   # 2 = keep zone info ("Do not preserve zone information" = Disabled)
Set-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
# HKCU is only the account running this. Fix the same two planted values (and AlwaysInstallElevated from step 4) in every
# other LOADED user hive (signed-in users, running services). Hives of users who are not signed in are not loaded or changed.
foreach ($uh in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' -and $_.PSChildName -ne $meSid })) {
    foreach ($uv in @(@('SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0), @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', 2))) {
        $uk = Get-Item -LiteralPath "Registry::HKEY_USERS\$($uh.PSChildName)\$($uv[0])" -ErrorAction SilentlyContinue
        if ($uk -and $null -ne $uk.GetValue($uv[1], $null)) { Set-Reg "Registry::HKEY_USERS\$($uh.PSChildName)\$($uv[0])" $uv[1] $uv[2] }   # only where planted: no new keys in other users' hives
    }
}
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowUnsolicited' 0   # no unsolicited Remote Assistance offers
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp' 0
# IE Enhanced Security Configuration (Server Manager > Local Server). Only Internet Explorer obeys it; Edge does not.
foreach ($escId in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
    $escKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$escId"
    if (Test-Path -LiteralPath $escKey) { Set-Reg $escKey 'IsInstalled' 1 }
}
# WinRM: no Basic auth, no unencrypted traffic (does not turn WinRM on or off)
foreach ($side in 'Service','Client') {
    if ($side -eq 'Service' -and (Test-Crit 'WinRM')) { continue }   # a README client may sign in to this server that way
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowBasic' 0
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowUnencryptedTraffic' 0
}
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
$wrs = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
if (Test-Crit 'WinRM') {
    Say-Kept 'WinRM' 'WinRM service policies AllowBasic, AllowUnencryptedTraffic and DisableRunAs not changed (a README client may sign in that way); this computer as a WinRM client is still secured'
    $wrk = Get-Item -LiteralPath $wrs -ErrorAction SilentlyContinue
    if ($wrk -and ($wrk.GetValue('AllowBasic', 0) -eq 1 -or $wrk.GetValue('AllowUnencryptedTraffic', 0) -eq 1)) {
        Say "    The WinRM service accepts Basic and/or unencrypted logins now. If no README client needs that: Set-ItemProperty '$wrs' AllowBasic 0; Set-ItemProperty '$wrs' AllowUnencryptedTraffic 0" 'Yellow'
    }
} else { Set-Reg $wrs 'DisableRunAs' 1 }   # WinRM may not store RunAs credentials
$hp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
foreach ($share in '\\*\SYSVOL','\\*\NETLOGON') {
    # reg.exe because the value name contains * (PowerShell would treat it as a wildcard)
    Run "hardened UNC path $share" { reg add $hp /v $share /t REG_SZ /d 'RequireMutualAuthentication=1, RequireIntegrity=1' /f | Out-Null }
}

# ------------------------------------------------------------------ 8. SMB
Step 'SMB (SMBv1 off, signing on; SMBv2/3 left alone)'
# EncryptData rejects clients that cannot encrypt (SMB 2.x: Windows 7/2008 R2, old Samba, scanners). Fine on an image;
# -Production lets them connect unencrypted (still signed) instead. Client signing is the LanmanWorkstation values in step 3.
$smbSet = @{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true; EnableSecuritySignature = $true; EncryptData = $true; Force = $true; ErrorAction = 'Stop' }
if ($Production) { $smbSet.RejectUnencryptedAccess = $false }
$smbWhat = "disable SMBv1 on the SMB server, require signing, encrypt SMB traffic$(if ($Production) { ' (clients that cannot encrypt still allowed)' })"
if (Test-Crit 'SMB') {
    $smbSet.Remove('EncryptData'); $smbSet.Remove('RejectUnencryptedAccess')
    $smbWhat = 'disable SMBv1 on the SMB server, require signing'
    Say-Kept 'SMB' 'SMB encryption not forced and RejectUnencryptedAccess not changed (clients that cannot encrypt keep working); SMBv1 off and signing still apply'
}
Run $smbWhat { Set-SmbServerConfiguration @smbSet }
$mrx = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' -ErrorAction SilentlyContinue)
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'DisableCompression' 1   # SMBGhost workaround (scored on Mushroom Kingdom)
if ($mrx -and $mrx.GetValue('Start', $null) -eq 4) { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 2; Say '  SMBv2/3 client driver was disabled (a past 5-point penalty) - re-enabled, reboot needed' 'Yellow' }

# ------------------------------------------------------------------ 9. RDP (never turned on or off here; always secured)
Step 'Remote Desktop'
# The secure settings are applied whether RDP is on or off: they change nothing until RDP is used, and images score
# them even with RDP off (PPTH: "RDP SSL security", "Require secure RPC"). Turning RDP on or off is the README's call.
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpOn = ((Get-ItemProperty -LiteralPath $ts -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0)
if ($rdpOn) { Say '  RDP is ON - leaving it on (README decides). Securing it:' }
else        { Say '  RDP is OFF - leaving it off. If the README lists RDP, turn it on in System Properties > Remote. Applying the secure settings anyway:' 'Yellow' }
if (Test-Crit 'RDP') {
    Say-Kept 'RDP' 'Remote Desktop on/off, its port and who may connect are not changed; only NLA, TLS and encryption are set below'
    if (-not $rdpOn) { Say '  RDP is a README critical service but it is OFF: turn it on in System Properties > Remote (Harden never does).' 'Red' }
}
Set-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1   # Network Level Authentication
Set-Reg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2        # TLS
Set-Reg "$ts\WinStations\RDP-Tcp" 'MinEncryptionLevel' 3   # High
$tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
Set-Reg $tsp 'DisablePasswordSaving' 1   # do not allow passwords to be saved
Set-Reg $tsp 'fPromptForPassword' 1      # always prompt for password on connection
Set-Reg $tsp 'fDisableCdm' 1             # no drive redirection
Set-Reg $tsp 'fEncryptRPCTraffic' 1
Set-Reg $tsp 'MinEncryptionLevel' 3      # High (policy copy, so a planted policy cannot lower it)
Set-Reg $tsp 'UserAuthentication' 1      # NLA (policy copy)
Set-Reg $tsp 'SecurityLayer' 2
if ($rdpOn) { Say '  Also decide who may use RDP: Remote Desktop Users group / "Allow log on through Remote Desktop Services".' 'Yellow' }

# ------------------------------------------------------------------ 10. updates
Step 'Windows Update'
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
Set-Reg "$wu\AU" 'NoAutoUpdate' 0
if ($Production) { Set-Reg "$wu\AU" 'AUOptions' 3 }   # download and notify: a real server is not restarted at 3 AM by itself
else { Set-Reg "$wu\AU" 'AUOptions' 4 }               # auto download and schedule the install (the scored value)
Remove-RegValue $wu 'DisableWindowsUpdateAccess'
Remove-RegValue $wu 'DoNotConnectToWindowsUpdateInternetLocations'
foreach ($svc in 'wuauserv','UsoSvc','BITS') {
    $s = Get-Service $svc -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled') { Run "set $svc to Manual (it was Disabled)" { Set-Service $svc -StartupType Manual -ErrorAction Stop } }
}
$auKey = Get-Item -LiteralPath "$wu\AU" -ErrorAction SilentlyContinue
if ($auKey -and $auKey.GetValue('UseWUServer', 0) -eq 1) {
    Say "  WARNING: updates point to a WSUS server ($((Get-Item -LiteralPath $wu).GetValue('WUServer'))). If that is not legit, delete WUServer/UseWUServer." 'Yellow'
}
Say '  Now open Settings > Windows Update and click Check for updates (start it early; it is slow).' 'Yellow'

# ------------------------------------------------------------------ 11. features
if (-not $SkipFeatures) {
    Step 'Remove risky optional features'
    foreach ($f in 'SMB1Protocol','MicrosoftWindowsPowerShellV2Root','MicrosoftWindowsPowerShellV2','TelnetClient','TFTP') {
        $feat = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
        if ($feat -and $feat.State -eq 'Enabled') {
            Run "disable feature $f" { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart -ErrorAction Stop | Out-Null }
        }
    }
}

# ------------------------------------------------------------------ 12. DNS server (domain controllers and standalone DNS servers)
if (Get-Service DNS -ErrorAction SilentlyContinue) {
    Step 'DNS server: zone transfers, secure updates, cache, query block list, SIGRed, plugin DLL'
    foreach ($z in Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and $_.ZoneType -eq 'Primary' }) {
        if ($z.SecureSecondaries -eq 'TransferAnyServer') {
            Run "zone $($z.ZoneName): zone transfers only to name servers" { Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries TransferToZoneNameServer -ErrorAction Stop }
        }
        if ($z.IsDsIntegrated -and $z.DynamicUpdate -eq 'NonsecureAndSecure') {
            Run "zone $($z.ZoneName): secure dynamic updates only" { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate Secure -ErrorAction Stop }
        }
        elseif ($z.DynamicUpdate -eq 'NonsecureAndSecure') { Say "  zone $($z.ZoneName) is not AD-integrated, so it cannot use secure updates. Set Dynamic updates = None if nothing needs them (dnsmgmt.msc)." 'Yellow' }
    }
    $c = Get-DnsServerCache -ErrorAction SilentlyContinue
    if ($c -and -not $c.EnablePollutionProtection) { Run 'turn on DNS cache pollution protection' { Set-DnsServerCache -PollutionProtection $true -ErrorAction Stop } }
    $gq = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
    if ($gq -and -not $gq.Enable) { Run 'turn on the DNS global query block list (wpad, isatap)' { Set-DnsServerGlobalQueryBlockList -Enable $true -ErrorAction Stop } }
    $dnsPar = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
    Set-Reg $dnsPar 'TcpReceivePacketSize' 65280   # 0xFF00, the CVE-2020-1350 (SIGRed) workaround; takes effect when DNS restarts
    $plugin = (Get-ItemProperty -LiteralPath $dnsPar -ErrorAction SilentlyContinue).ServerLevelPluginDll
    if ($plugin) { Say "  WARNING: the DNS server loads a plugin DLL: $plugin - the DnsAdmins attack (not removed here; it may be forensics evidence). Remove: Remove-ItemProperty '$dnsPar' ServerLevelPluginDll; Restart-Service DNS" 'Yellow' }
}

# ------------------------------------------------------------------ 12a. boot options
# Kernel debugging / test signing / no integrity checks let unsigned or attacker drivers load. Off is the Windows default.
Step 'Boot options'
$bcd = bcdedit /enum '{current}' 2>$null
foreach ($bk in 'debug','bootdebug','testsigning','nointegritychecks') {
    if ($bcd | Select-String -Pattern "^\s*$bk\s+Yes") {
        Run "boot option $bk -> off (reboot needed)" { bcdedit /set '{current}' $bk off | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
    }
}

# ------------------------------------------------------------------ 12b. exploit protection (opt-in)
if ($ExploitProtection) {
    Step 'Exploit protection and DEP'
    Run 'system exploit protection: DEP, CFG, SEHOP, bottom-up and high-entropy ASLR on' { Set-ProcessMitigation -System -Enable DEP,CFG,SEHOP,BottomUp,HighEntropy -ErrorAction Stop }
    $nxLine = bcdedit /enum '{current}' 2>$null | Select-String -Pattern '^\s*nx\s+(\S+)'
    $nx = if ($nxLine) { $nxLine.Matches[0].Groups[1].Value } else { '' }
    if ($nx -in 'OptIn','AlwaysOff') {
        Run "DEP $nx -> OptOut (all programs except listed exceptions; reboot needed)" { bcdedit /set '{current}' nx OptOut | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
    } else { Say "  DEP (nx) already $nx" }
} else {
    Say ''; Say '== Exploit protection skipped (run with -ExploitProtection after testing the README apps)' 'DarkGray'
}

# ------------------------------------------------------------------ 12c. services that must run
Step 'Services that must not be off'
$must = [ordered]@{ 'EventLog'='Automatic'; 'MpsSvc'='Automatic'; 'BFE'='Automatic'; 'LanmanWorkstation'='Automatic' }
if ($isDC) {
    foreach ($n in 'NTDS','ADWS','Kdc','Netlogon','LanmanServer','W32Time','DFSR','DNS') { if (Get-Service $n -ErrorAction SilentlyContinue) { $must[$n] = 'Automatic' } }
}
foreach ($n in @($must.Keys)) {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if (-not $s -or ($s.StartType -ne 'Disabled' -and $s.Status -eq 'Running')) { continue }
    $mode = $must[$n]
    Run "$n -> $mode and started (was $($s.StartType)/$($s.Status))" {
        try { Set-Service $n -StartupType $mode -ErrorAction Stop }
        catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value 2 -ErrorAction Stop }
        Start-Service $n -ErrorAction Stop
    }
}
foreach ($n in 'W32Time','CryptSvc') {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled' -and -not $must.Contains($n)) { Run "$n -> Manual (was Disabled)" { Set-Service $n -StartupType Manual -ErrorAction Stop } }
}

# ------------------------------------------------------------------ 12c2. services no README server needs
if (-not $KeepServices) {
    Step 'Services that are always a risk on a CyberPatriot server (-KeepServices skips this)'
    # Remote Registry starts automatically on Windows Server (it is disabled on Windows 10/11) and is a classic scored item.
    # WebClient (only there with the WebDAV Redirector feature) lets an attacker coerce NTLM over HTTP and relay it
    $offList = [ordered]@{ 'RemoteRegistry' = 'Remote Registry'; 'SSDPSRV' = 'SSDP Discovery'; 'upnphost' = 'UPnP Device Host'; 'simptcp' = 'Simple TCP/IP Services'; 'WebClient' = 'WebClient (WebDAV)' }
    if ($isDC) {
        # Microsoft and CIS: no Print Spooler on a domain controller (PrintNightmare). Kept when the DC shares a printer.
        $sharedPrinters = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue | Where-Object { ([int]$_.GetValue('Attributes', 0) -band 0x8) -ne 0 })
        if ($sharedPrinters.Count) { Say "  Print Spooler kept: this DC shares $($sharedPrinters.Count) printer(s) ($(($sharedPrinters | ForEach-Object PSChildName) -join ', '))." 'Yellow' }
        else { $offList['Spooler'] = 'Print Spooler (domain controller, no shared printers)' }
    }
    foreach ($n in @($offList.Keys)) {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if (-not $s -or ($s.StartType -eq 'Disabled' -and $s.Status -eq 'Stopped')) { continue }
        if ($critSvcKey.ContainsKey($n.ToLower())) { Say-Kept $critSvcKey[$n.ToLower()] "$($offList[$n]) ($n) not stopped or disabled$($critSvcWhy[$n.ToLower()])"; continue }
        $n2 = $n
        Run "$($offList[$n]) ($n): $($s.Status)/$($s.StartType) -> Stopped/Disabled  (undo: Set-Service $n -StartupType Automatic; Start-Service $n)" {
            Stop-Service $n2 -Force -ErrorAction SilentlyContinue
            Set-Service $n2 -StartupType Disabled -ErrorAction Stop
        }
    }
}

# ------------------------------------------------------------------ 12d. IIS
if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
    Step 'IIS: directory browsing, error pages, logging'
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    foreach ($site in Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) {
        $ps = "IIS:\Sites\$($site.Name)"
        $isWeb = ($site.Bindings.Collection | Where-Object { $_.protocol -like 'http*' })
        if ($isWeb) {
            $db = Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $db -and $db.PSObject.Properties['Value']) { $db = $db.Value }
            if ($db -eq $true) {
                Run "site $($site.Name): directory browsing off" { Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -Value $false -PSPath $ps -ErrorAction Stop }
                if (Test-Crit 'IIS') { Say "    IIS is a README critical service: open site '$($site.Name)' in a browser now. If a folder only listed files and now gives 403, turn directory browsing back on for that folder only." 'Yellow' }
            }
            $em = Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $em -and $em.PSObject.Properties['Value']) { $em = $em.Value }
            # Custom, not DetailedLocalOnly: Mushroom Kingdom's guide scores "Custom error pages"
            if ([string]$em -match '^Detailed') { Run "site $($site.Name): custom error pages (no detailed errors)" { Set-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -Value 'Custom' -PSPath $ps -ErrorAction Stop } }
        }
        if (-not $site.logFile.enabled) { Run "site $($site.Name): logging on" { Set-ItemProperty $ps -Name logFile.enabled -Value $true -ErrorAction Stop } }
    }
    if (Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) {
        $srv = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter /system.webServer/httpErrors -Name errorMode -ErrorAction SilentlyContinue
        if ($null -ne $srv -and $srv.PSObject.Properties['Value']) { $srv = $srv.Value }
        if ($srv -and [string]$srv -ne 'Custom') { Run 'IIS server level: custom error pages' { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter /system.webServer/httpErrors -Name errorMode -Value 'Custom' -ErrorAction Stop } }
    }
    foreach ($ap in Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue) {
        if ([string]$ap.processModel.identityType -eq 'LocalSystem') { Say "  App pool '$($ap.Name)' runs as LocalSystem. Change it in IIS Manager > Application Pools > Advanced Settings > Identity = ApplicationPoolIdentity, then test the site." 'Yellow' }
    }
    Say '  Still manual: HTTPS binding with a certificate, anonymous auth per README, FTP anonymous login + SSL, webroot permissions, web shells.' 'Yellow'
}

# ------------------------------------------------------------------ 12e. browsers
$chromeExe = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path -LiteralPath $_ }
if ($chromeExe) {
    Step 'Google Chrome policies (chrome://policy to confirm)'
    $cp = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    Set-Reg $cp 'AdsSettingForIntrusiveAdsSites' 2   # block intrusive ads (scored on a past semifinal)
    Set-Reg $cp 'DefaultPopupsSetting' 2             # block pop-ups
    Set-Reg $cp 'SafeBrowsingProtectionLevel' 1      # standard Safe Browsing
    Set-Reg $cp 'DownloadRestrictions' 1             # block dangerous downloads
    Set-Reg $cp 'BlockThirdPartyCookies' 1
    Set-Reg $cp 'NetworkPredictionOptions' 2         # no network prediction
    Set-Reg $cp 'MetricsReportingEnabled' 0
    Set-Reg $cp 'BackgroundModeEnabled' 0
    Set-Reg $cp 'SSLVersionMin' 'tls1.2' 'String'
    if (Test-Path "$cp\ExtensionInstallForcelist") { Say "  WARNING: Chrome force-installs extensions ($cp\ExtensionInstallForcelist) - check them" 'Yellow' }
    Say '  Left alone (README may need them): incognito, password manager, sync.' 'DarkGray'
}
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenPuaEnabled' 1
Say '  Firefox: change settings inside the browser (Settings > Privacy & Security). User settings live in prefs.js, which Firefox policies do not rewrite.' 'DarkGray'

# ------------------------------------------------------------------ 13. accounts
Step 'Built-in accounts and per-user flags'
# Accounts a service or a scheduled task (stored password / S4U) runs as. Images are built months before the round, so with
# a 60-day maximum age "password expires" can mean "expired now", and that service or task stops at its next start.
$runsAs = @{}
if (-not $SkipUserFlags) {
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $sn = [string]$s.StartName
        if ($sn -and $sn -notmatch '^(?i)(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') { $runsAs[(($sn -split '\\')[-1] -split '@')[0].ToLower()] = "service $($s.Name)" }
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $tu = [string]$t.Principal.UserId
        if ($tu -and "$($t.Principal.LogonType)" -in 'Password', 'S4U', 'InteractiveOrPassword' -and $tu -notmatch '^(?i)(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|S-1-5-(18|19|20))$') {
            $runsAs[(($tu -split '\\')[-1] -split '@')[0].ToLower()] = "scheduled task $($t.TaskPath)$($t.TaskName)"
        }
    }
}
if (-not $isDC) {
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
    if ($guest -and $guest.Enabled) { Run "disable Guest account '$($guest.Name)'" { Disable-LocalUser -SID $guest.SID -ErrorAction Stop } }
    $admin = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
    if ($admin -and $admin.Enabled) {
        if ($meSid -like '*-500') { Say "  You are logged in as the built-in Administrator - leaving it enabled." 'Yellow' }
        else { Say "  Built-in Administrator '$($admin.Name)' is enabled. Disable it yourself if the README allows: Disable-LocalUser -Name '$($admin.Name)'" 'Yellow' }
    }
    if (-not $SkipUserFlags) {
        foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -notmatch $engineUserRx }) {
            $svcBy = $runsAs[$u.Name.ToLower()]; if (-not $svcBy) { $svcBy = $runsAs[$u.SID.Value.ToLower()] }
            $setExp = -not $u.PasswordExpires
            if ($setExp -and $svcBy) { Say "  user $($u.Name): password never expires - LEFT ALONE, $svcBy runs as this account (an expired password would stop it). Decide yourself." 'Yellow'; $setExp = $false }
            if ($setExp -or -not $u.UserMayChangePassword) {
                $lu = @{ UserMayChangePassword = $true; ErrorAction = 'Stop' }; if ($setExp) { $lu.PasswordNeverExpires = $false }
                Run "user $($u.Name): $(if ($setExp) { 'password expires, ' })user may change password" { Set-LocalUser -SID $u.SID @lu }
            }
            if (-not $u.PasswordRequired) {
                Run "user $($u.Name): password required" { net user "$($u.Name)" /passwordreq:yes | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net user exit $LASTEXITCODE" } }
            }
        }
        Say '  Note: if your own password is now past the 60-day max age, Windows will ask you to change it at next sign-in.' 'DarkGray'
    }
} else {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $g = Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.SID.Value -like '*-501' }
    if ($g -and $g.Enabled) { Run 'disable AD Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        $privDn = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators' | ForEach-Object { (Get-ADGroup $_ -ErrorAction SilentlyContinue).DistinguishedName } | Where-Object { $_ })
        foreach ($u in Get-ADUser -Filter * -Properties PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, PasswordNeverExpires, ServicePrincipalName,
                       TrustedForDelegation, CannotChangePassword, userAccountControl, AccountNotDelegated, MemberOf, PrimaryGroupID, Enabled) {
            if ($u.SamAccountName -eq 'krbtgt' -or $u.SamAccountName -match $engineUserRx) { continue }   # never touch a scoring engine's account
            if ($u.SID.Value -match '-50[12]$') { continue }   # Guest (blank password and PASSWD_NOTREQD are normal while it is disabled), krbtgt
            if ($u.PasswordNotRequired)               { Run "AD $($u.SamAccountName): require a password"           { Set-ADUser $u -PasswordNotRequired $false -ErrorAction Stop
                                                            if ((Get-ADUser $u -Properties PasswordNotRequired).PasswordNotRequired) { throw 'still set after the change - the account probably has a blank password; give it a strong password, then try again' } } }
            if ($u.DoesNotRequirePreAuth)             { Run "AD $($u.SamAccountName): require Kerberos pre-auth"    { Set-ADAccountControl $u -DoesNotRequirePreAuth $false -ErrorAction Stop } }
            if ($u.AllowReversiblePasswordEncryption) { Run "AD $($u.SamAccountName): no reversible encryption"     { Set-ADUser $u -AllowReversiblePasswordEncryption $false -ErrorAction Stop } }
            $svcBy = $runsAs[$u.SamAccountName.ToLower()]
            if ($u.PasswordNeverExpires -and -not $u.ServicePrincipalName -and -not $svcBy) { Run "AD $($u.SamAccountName): password expires" { Set-ADUser $u -PasswordNeverExpires $false -ErrorAction Stop } }
            elseif ($u.PasswordNeverExpires) { Say "  AD $($u.SamAccountName) $(if ($svcBy) { "is the account $svcBy runs as" } else { 'has an SPN (service account?)' }) - left PasswordNeverExpires alone, decide yourself" 'Yellow' }
            if ($u.TrustedForDelegation)              { Run "AD $($u.SamAccountName): not trusted for (unconstrained) delegation" { Set-ADAccountControl $u -TrustedForDelegation $false -ErrorAction Stop } }
            if ([int]$u.userAccountControl -band 0x200000) { Run "AD $($u.SamAccountName): stop using DES-only Kerberos keys" { Set-ADAccountControl $u -UseDESKeyOnly $false -ErrorAction Stop } }
            if ($u.Enabled -and $u.CannotChangePassword) { Run "AD $($u.SamAccountName): user may change password" { Set-ADUser $u -CannotChangePassword $false -ErrorAction Stop } }
            $isPriv = $privDn.Count -and (@($u.MemberOf | Where-Object { $privDn -contains $_ }).Count -or [int]$u.PrimaryGroupID -in 512, 518, 519)
            if ($u.Enabled -and $isPriv -and -not $u.AccountNotDelegated) { Run "AD admin $($u.SamAccountName): 'Account is sensitive and cannot be delegated'" { Set-ADAccountControl $u -AccountNotDelegated $true -ErrorAction Stop } }
        }
        # Unconstrained delegation on a computer that is not a DC: whoever controls it collects the TGT of everyone who connects.
        foreach ($c in Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation, PrimaryGroupID -ErrorAction SilentlyContinue) {
            if ([int]$c.PrimaryGroupID -in 516, 521) { continue }   # domain controllers (and read-only DCs) need it
            Run "computer $($c.Name): not trusted for unconstrained delegation" { Set-ADAccountControl $c -TrustedForDelegation $false -ErrorAction Stop }
        }
    }
}

if ($isDC) {
    Step 'Active Directory: domain-wide settings'
    # Each part has its own error handler, so one refusal (e.g. Access denied) does not skip the rest.
    $part = { param([string]$name, [scriptblock]$sb) try { & $sb } catch { Say "  FAILED ($name): $($_.Exception.Message)" 'Red' } }
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $domObj = Get-ADDomain -ErrorAction SilentlyContinue
    if ($domObj) {
    & $part 'dsHeuristics' {
        # dsHeuristics character 7 = 2 lets anonymous users run LDAP operations (Beyond Journey's End planted '0000002')
        $dsPath = "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
        $dsh = (Get-ADObject $dsPath -Properties dsHeuristics -ErrorAction Stop).dsHeuristics
        if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2') {
            $newDsh = $dsh.Substring(0, 6) + '0' + $dsh.Substring(7)
            Run "dsHeuristics '$dsh' -> $(if ($newDsh -match '^0+$') {'(cleared)'} else {"'$newDsh'"}): anonymous LDAP operations off" {
                if ($newDsh -match '^0+$') { Set-ADObject $dsPath -Clear dsHeuristics -ErrorAction Stop } else { Set-ADObject $dsPath -Replace @{ dsHeuristics = $newDsh } -ErrorAction Stop }
            }
        }
    }
    & $part 'machine account quota' {
        # Any user can add 10 computers to the domain by default (the first step of the noPac / RBCD attacks)
        $maq = (Get-ADObject $domObj.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
        if ($maq -gt 0) { Run "ms-DS-MachineAccountQuota $maq -> 0 (only admins join computers)" { Set-ADDomain -Identity $domObj -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop } }
    }
    & $part 'Pre-Windows 2000 Compatible Access' {
        # Everyone / Anonymous in Pre-Windows 2000 Compatible Access = anonymous read of every user and group (Server 2022 default: Authenticated Users only)
        $pw2k = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction Stop
        foreach ($m in @($pw2k.member | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' })) {
            $m2 = $m
            Run "remove $(($m2 -split ',')[0] -replace '^CN=') (Everyone/Anonymous) from Pre-Windows 2000 Compatible Access" { Set-ADGroup -Identity $pw2k -Remove @{ member = $m2 } -ErrorAction Stop }
        }
    }
    & $part 'AD Recycle Bin' {
        # AD Recycle Bin: deleted users come back with their groups. It cannot be turned off again, and it hurts nothing.
        $rbin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction SilentlyContinue
        if ($rbin -and -not @($rbin.EnabledScopes).Count) { Run 'turn on the AD Recycle Bin' { Enable-ADOptionalFeature -Identity $rbin -Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -Confirm:$false -ErrorAction Stop } }
    }
    # The domain password/lockout policy only applies if the Default Domain Policy is enabled and linked (and the DC policy likewise)
    Import-Module GroupPolicy -ErrorAction SilentlyContinue
    $dcOu = "OU=Domain Controllers,$($domObj.DistinguishedName)"
    foreach ($pair in @(@('31B2F340-016D-11D2-945F-00C04FB984F9', $domObj.DistinguishedName), @('6AC1786C-016F-11D2-945F-00C04FB984F9', $dcOu))) {
      & $part "default GPO {$($pair[0])} status and link" {
            $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue
            if (-not $gpo) { Say "  GPO {$($pair[0])} is missing - rebuild it with: dcgpofix /target:both (then re-run Harden.ps1)" 'Red'; return }
            if ([string]$gpo.GpoStatus -ne 'AllSettingsEnabled') { $g2 = $gpo; RunGpo "GPO '$($gpo.DisplayName)': status $($gpo.GpoStatus) -> AllSettingsEnabled" { $g2.GpoStatus = 'AllSettingsEnabled' } }
            $tgt = $pair[1]
            $lk = @((Get-GPInheritance -Target $tgt -ErrorAction Stop).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id })
            if (-not $lk.Count) { $g2 = $gpo; RunGpo "link GPO '$($gpo.DisplayName)' to $tgt again" { New-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null } }
            elseif (-not $lk[0].Enabled) { $g2 = $gpo; RunGpo "enable the link of GPO '$($gpo.DisplayName)' on $tgt" { Set-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null } }
      }
      & $part "default GPO {$($pair[0])} filters, path, extensions" {
            # Other ways a default GPO silently stops applying: a WMI filter, its files moved elsewhere, the security
            # extension missing from its extension list, or Apply permission taken away / denied.
            $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue; if (-not $gpo) { return }
            $gDN = "CN={$($pair[0])},CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $gObj = Get-ADObject -Identity $gDN -Properties gPCWQLFilter, gPCFileSysPath, gPCMachineExtensionNames -ErrorAction Stop
            $gn = $gpo.DisplayName
            if ($gObj.gPCWQLFilter) { RunGpo "GPO '$gn': remove WMI filter $($gObj.gPCWQLFilter)" { Set-ADObject -Identity $gDN -Clear gPCWQLFilter -ErrorAction Stop } }
            $stdPath = "\\$($domObj.DNSRoot)\SysVol\$($domObj.DNSRoot)\Policies\{$($pair[0])}"
            if ($gObj.gPCFileSysPath -and $gObj.gPCFileSysPath -ne $stdPath) { RunGpo "GPO '$gn': files point to $($gObj.gPCFileSysPath) -> $stdPath" { Set-ADObject -Identity $gDN -Replace @{ gPCFileSysPath = $stdPath } -ErrorAction Stop } }
            $secCse = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'   # Security Settings extension + its editor
            $ext = [string]$gObj.gPCMachineExtensionNames
            if ($ext -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') {
                $pairs = @([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object { $_.Value }) + $secCse | Sort-Object -Unique
                $newExt = $pairs -join ''
                RunGpo "GPO '$gn': security settings extension missing from gPCMachineExtensionNames - added (without it the GPO's password policy and user rights are skipped)" { Set-ADObject -Identity $gDN -Replace @{ gPCMachineExtensionNames = $newExt } -ErrorAction Stop }
            }
      }
      & $part "default GPO {$($pair[0])} permissions" {
            $gpo = Get-GPO -Guid $pair[0] -ErrorAction SilentlyContinue; if (-not $gpo) { return }
            $gn = $gpo.DisplayName
            $gDN = "CN={$($pair[0])},CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $perm = Get-GPPermission -Guid $gpo.Id -TargetName 'Authenticated Users' -TargetType Group -ErrorAction SilentlyContinue
            if (-not $perm -or [string]$perm.Permission -notmatch 'GpoApply|GpoEdit') { $g2 = $gpo; RunGpo "GPO '$gn': give Authenticated Users Read + Apply again (security filtering removed it)" { Set-GPPermission -Guid $g2.Id -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoApply -ErrorAction Stop | Out-Null } }
            $applyGuid = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
            $gAcl = Get-Acl -Path "AD:$gDN" -ErrorAction Stop
            $denies = @($gAcl.Access | Where-Object { $_.AccessControlType -eq 'Deny' -and ($_.ObjectType.ToString() -eq $applyGuid -or [string]$_.ActiveDirectoryRights -match 'GenericAll|GenericRead|ReadProperty') })
            if ($denies.Count) {
                $who = ($denies | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) -join ', '
                RunGpo "GPO '$gn': remove Deny entries for $who (they stop the GPO from applying)" { foreach ($d in $denies) { [void]$gAcl.RemoveAccessRuleSpecific($d) }; Set-Acl -Path "AD:$gDN" -AclObject $gAcl -ErrorAction Stop }
            }
      }
    }
    }
    & $part 'SYSVOL and NETLOGON share permissions' {
        # SYSVOL and NETLOGON: Windows shares them as Everyone Read (the files' own permissions do the rest)
        foreach ($shn in 'SYSVOL', 'NETLOGON') {
            foreach ($a in @(Get-SmbShareAccess -Name $shn -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -match '^Everyone$' -and "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' })) {
                $sh2 = $shn
                Run "share $sh2 : Everyone $($a.AccessRight) -> Read" { Revoke-SmbShareAccess -Name $sh2 -AccountName Everyone -Force -ErrorAction Stop | Out-Null; Grant-SmbShareAccess -Name $sh2 -AccountName Everyone -AccessRight Read -Force -ErrorAction Stop | Out-Null }
            }
        }
    }

    Say '  Still manual (read Audit.ps1): GPP passwords in SYSVOL, AdminSDHolder/DCSync permissions, SID history, RBCD, certificate templates.' 'Yellow'
}

if ($isDC) {
    # On a DC, a security option that a domain GPO also defines (GptTmpl.inf [Registry Values]) is put back at the
    # next refresh - e.g. Default Domain Controllers Policy sets LDAP server signing to 1. Make those GPOs agree.
    Step "Domain GPOs that would undo these settings$(if ($SkipDomainGpo) { ' (-SkipDomainGpo: only listed, nothing edited)' })"
    try {
        $domObj = Get-ADDomain -ErrorAction Stop
        $sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol
        $typeCode = @{ DWord = '4'; String = '1'; ExpandString = '2'; MultiString = '7' }
        # User rights on a DC come from GPOs (normally Default Domain Controllers Policy). Mushroom Kingdom planted
        # Everyone in "Enable ... trusted for delegation" and "Allow log on locally" there. Only these rights are edited.
        $rightsNobody = 'SeTcbPrivilege', 'SeCreateTokenPrivilege', 'SeTrustedCredManAccessPrivilege', 'SeCreatePermanentPrivilege', 'SeLockMemoryPrivilege', 'SeRelabelPrivilege'
        $rightsAdmins = 'SeDebugPrivilege', 'SeEnableDelegationPrivilege'
        $rightsClean  = 'SeMachineAccountPrivilege', 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeSecurityPrivilege', 'SeSystemEnvironmentPrivilege', 'SeRemoteShutdownPrivilege', 'SeShutdownPrivilege', 'SeSystemtimePrivilege', 'SeManageVolumePrivilege', 'SeSyncAgentPrivilege'
        if ($Production -or (Test-Crit 'SQL')) { $rightsNobody = @($rightsNobody | Where-Object { $_ -ne 'SeLockMemoryPrivilege' }); $rightsClean = @($rightsClean | Where-Object { $_ -ne 'SeManageVolumePrivilege' }) }   # SQL Server
        if (Test-Crit 'SQL') { Say-Kept 'SQL' '"Lock pages in memory" and "Perform volume maintenance tasks" in domain GPOs left as they are' }
        if (Test-Crit 'RDP') {
            $rightsClean = @($rightsClean | Where-Object { $_ -ne 'SeRemoteInteractiveLogonRight' })
            Say-Kept 'RDP' '"Allow log on through Remote Desktop Services" in domain GPOs left as it is (the README may let these users connect)'
        }
        # Member computers need Users / Domain Users / single users in these, so they are only cleaned in Default Domain
        # Controllers Policy and GPOs linked to the Domain Controllers OU; in any other GPO the change is only reported.
        $dcOnly = 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight', 'SeShutdownPrivilege'
        $dcGpos = @('{6AC1786C-016F-11D2-945F-00C04FB984F9}')
        try { Import-Module GroupPolicy -ErrorAction Stop; $dcGpos += @((Get-GPInheritance -Target "OU=Domain Controllers,$($domObj.DistinguishedName)" -ErrorAction Stop).GpoLinks | ForEach-Object { "{$($_.GpoId)}" }) } catch {}
        $broadRx = '^(S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-32-546|S-1-5-7|S-1-5-4|S-1-5-21-[\d-]+-(513|514|515))$'   # Everyone, Authenticated Users, Users, Guests, Anonymous, Interactive, Domain Users/Guests/Computers
        $userSid = @{}
        $toSid = { param($t) if ($t.StartsWith('*')) { $t.Substring(1) } else { try { ([Security.Principal.NTAccount]$t).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $null } } }
        $isUser = { param($sid)   # a single user, but never a scoring engine's account (Mushroom Kingdom: AD user MAGISTRATE)
            if ($sid -notmatch '^S-1-5-21-[\d-]+-(\d+)$' -or [int64]$Matches[1] -lt 1000) { return $false }
            if (-not $userSid.ContainsKey($sid)) { $userSid[$sid] = $false; try { $au = Get-ADUser -Identity $sid -ErrorAction Stop; $userSid[$sid] = ($au.SamAccountName -notmatch $engineUserRx) } catch {} }
            $userSid[$sid] }
        $gpoLeft = $false
        foreach ($gdir in Get-ChildItem (Join-Path $sysvol "$($domObj.DNSRoot)\Policies") -Directory -ErrorAction Stop) {
            $tmpl = Join-Path $gdir.FullName 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            $gpol = Join-Path $gdir.FullName 'Machine\Registry.pol'
            $hasTmpl = Test-Path $tmpl
            if (-not $hasTmpl -and -not (Test-Path $gpol)) { continue }
            $lines = if ($hasTmpl) { @([IO.File]::ReadAllText($tmpl) -split "`r?`n") } else { @() }
            $onDc = $dcGpos -contains $gdir.Name
            $inReg = $false; $inRights = $false; $fixed = @(); $notes = @()
            for ($i = 0; $i -lt $lines.Count; $i++) {
                $l = $lines[$i].Trim()
                if ($l.StartsWith('[')) { $inReg = ($l -ieq '[Registry Values]'); $inRights = ($l -ieq '[Privilege Rights]'); continue }
                if ($inRights -and $l -match '^(Se\w+)\s*=\s*(.*)$') {
                    $right = $Matches[1]; $orig = $Matches[2].Trim()
                    $toks = @($orig -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    if ($rightsNobody -contains $right) { $newToks = @() }
                    elseif ($rightsAdmins -contains $right) { $newToks = @('*S-1-5-32-544') }
                    elseif ($rightsClean -contains $right) {
                        $newToks = @($toks | Where-Object { $sid = & $toSid $_; -not ($sid -and $sid -ne $meSid -and ($sid -match $broadRx -or (& $isUser $sid))) })
                        if ($newToks.Count -eq 0) { $newToks = @('*S-1-5-32-544') }   # never leave a logon right empty
                    } else { continue }
                    $newVal = $newToks -join ','
                    if ($newVal -ne ($toks -join ',')) {
                        if ($dcOnly -contains $right -and -not $onDc) { $notes += "user right $right = '$orig' left alone: this GPO is not linked to the Domain Controllers OU and member computers need these. Check who it should grant (gpmc.msc)."; continue }
                        $fixed += "user right $($right): '$orig' -> '$(if ($newVal) { $newVal } else { 'nobody' })'"; $lines[$i] = "$right = $newVal".TrimEnd()
                    }
                    continue
                }
                if (-not $inReg -or $l -notmatch '^([^=]+)=(\d+),(.*)$') { continue }
                $key = $Matches[1].Trim().ToLower(); $gType = $Matches[2]; $gData = $Matches[3].Trim('"')
                if ($script:Undesired.ContainsKey($key)) { $fixed += "$($script:Undesired[$key]): GPO had $gData, removed"; $lines[$i] = '<<CP-DELETE>>'; continue }
                if (-not $script:Desired.ContainsKey($key)) { continue }
                $want = $script:Desired[$key]
                $wantData = [string]$want[0]
                $code = if ($typeCode.ContainsKey($want[1])) { $typeCode[$want[1]] } else { $gType }
                if ($gData -eq $wantData -and $gType -eq $code) { continue }   # the type too: "1" as a string is not DWORD 1
                $dataOut = if ($code -eq '1' -or $code -eq '2') { '"' + $wantData + '"' } else { $wantData }
                $fixed += "$($want[2]): GPO had $gData$(if ($gType -ne $code) { " (type $gType)" }), now $wantData"
                $lines[$i] = "$($Matches[1].Trim())=$code,$dataOut"
            }
            $tmplFixed = $fixed.Count
            $polFixed = 0
            if (Test-Path $gpol) {   # -Preview: nothing is written until this GPO's files are in the backup folder
                $polCh = @(Repair-PolFile $gpol -Preview)
                $polFixed = $polCh.Count
                $fixed += @($polCh | ForEach-Object { "Administrative Templates: $_" })
            }
            if ($fixed.Count -eq 0 -and $notes.Count -eq 0) { continue }
            $gname = try { (Get-GPO -Guid $gdir.Name.Trim('{}') -ErrorAction Stop).DisplayName } catch { $gdir.Name }
            foreach ($nt in $notes) { Say "  GPO '$gname': $nt" 'Yellow' }
            if ($fixed.Count -eq 0) { continue }
            if ($SkipDomainGpo) { foreach ($f in $fixed) { Say "  left alone (-SkipDomainGpo): GPO '$gname': $f" 'Yellow' }; $gpoLeft = $true; continue }
            if ($DryRun) { foreach ($f in $fixed) { Say "  would change GPO '$gname': $f" 'Yellow' }; Say "  (it would first copy this GPO's files to $backup\domain-GPOs\$($gdir.Name))" 'Yellow'; continue }
            try { Backup-GpoFiles $gdir.FullName }
            catch { Say "  FAILED to back up GPO '$gname' to $backup\domain-GPOs ($($_.Exception.Message)) - this GPO was left unchanged" 'Red'; continue }
            if ($tmplFixed) {
                [IO.File]::WriteAllText($tmpl, (@($lines | Where-Object { $_ -ne '<<CP-DELETE>>' }) -join "`r`n"), [Text.Encoding]::Unicode)
            }
            if ($polFixed) { [void](Repair-PolFile $gpol -BackupName "domain-GPOs\$($gdir.Name)\Machine\Registry.pol") }
            $gptIni = Join-Path $gdir.FullName 'GPT.INI'
            $gpoDN = "CN=$($gdir.Name),CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $adVer = [int](Get-ADObject -Identity $gpoDN -Properties versionNumber -ErrorAction Stop).versionNumber
            $ini = if (Test-Path -LiteralPath $gptIni) { [IO.File]::ReadAllText($gptIni) } else { "[General]`r`n" }
            $fileVer = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [int]$Matches[1] } else { 0 }
            $newVer = [Math]::Max($fileVer, $adVer) + 1
            if ($ini -match '(?im)^\s*Version\s*=') { $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer") } else { $ini = $ini.TrimEnd() + "`r`nVersion=$newVer`r`n" }   # no Version= line: add one
            [IO.File]::WriteAllText($gptIni, $ini, [Text.Encoding]::ASCII)
            Set-ADObject -Identity $gpoDN -Replace @{ versionNumber = $newVer } -ErrorAction Stop
            foreach ($f in $fixed) { Say "  GPO '$gname': $f" 'Green' }
        }
        if ($gpoLeft) { Say '  These GPOs can put the old values back at the next policy refresh (the gpupdate at the end, then every few minutes on a DC). Fix them in gpmc.msc if the README allows.' 'Yellow' }
    } catch { Say "  FAILED to check domain GPOs: $($_.Exception.Message) - check Default Domain Controllers Policy > Security Options by hand" 'Red' }
}

# ------------------------------------------------------------------ 14. local Group Policy that would undo these settings
# A setting made in gpedit.msc lives in the local Registry.pol and comes back at every refresh, including the gpupdate
# below (King Arthur's Castle planted "ignore severe/high/moderate threats" for Defender this way). Make that file agree.
$lpol = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
if (Test-Path -LiteralPath $lpol) {
    Step 'Local Group Policy (gpedit.msc) values that would undo these settings'
    $lch = @(Repair-PolFile $lpol)
    foreach ($c in $lch) { Say "  $(if ($DryRun) { 'would fix' } else { 'fixed' }) local policy: $c" $(if ($DryRun) { 'Yellow' } else { 'Green' }) }
    if ($lch.Count -and -not $DryRun) {
        $lgi = Join-Path $env:windir 'System32\GroupPolicy\gpt.ini'
        if (Test-Path -LiteralPath $lgi) {
            $t = [IO.File]::ReadAllText($lgi)
            if ($t -match '(?im)^\s*Version\s*=\s*(\d+)') { $t = [regex]::Replace($t, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$([int64]$Matches[1] + 1)") } else { $t = $t.TrimEnd() + "`r`nVersion=1`r`n" }   # no Version= line: add one
            [IO.File]::WriteAllText($lgi, $t, [Text.Encoding]::ASCII)
        }
    }
    if (-not $lch.Count) { Say '  nothing in the local policy contradicts Harden' 'DarkGray' }
}

# ------------------------------------------------------------------ done
Step 'Finish'
if (-not $DryRun) {
    # Its output is hidden, so answer N if it asks "OK to log off / restart? (Y/N)" (user-side folder redirection or software
    # installation in a GPO); unanswered, that invisible question would hang the script here.
    Run 'gpupdate /force' { 'N', 'N' | gpupdate /force | Out-Null }
    if ($isDC -and $script:domPol) {
        # Do both places hold the new rules? A later step, or another program, can have brought the old ones back.
        try {
            foreach ($try in 1..4) {
                $gaps = @(Get-DomainPolicyGaps)
                if (-not $gaps.Count) { break }
                if ($try -eq 4) { break }
                foreach ($g in $gaps) { Say "  old value found $g - setting it again" 'Yellow' }
                [void](Edit-DomainPolicyFile); Set-DomainPolicyNow; Start-Sleep -Seconds 10
            }
            if ($gaps.Count) { foreach ($g in $gaps) { Say "  WARNING, still wrong $g" 'Red' }; Say '  Set it by hand: gpmc.msc > Default Domain Policy > Edit > Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies' 'Yellow' }
            else { Say '  checked: the domain and the Default Domain Policy both hold the new password and lockout rules' 'Green' }
        } catch { Say "  FAILED to check the domain's password rules: $($_.Exception.Message). Look at: net accounts" 'Red' }
    }
    if ($isDC) {
        # Check the domain password policy really took effect. If not, say why (gpresult lists filtered-out GPOs with the reason).
        secedit /export /cfg "$backup\secpol-after.inf" /areas SECURITYPOLICY /quiet | Out-Null
        $minLen = (Select-String -Path "$backup\secpol-after.inf" -Pattern '^\s*MinimumPasswordLength\s*=\s*(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1).Matches.Groups[1].Value
        if ($minLen -and [int]$minLen -lt 14 -and $SkipDomainGpo) {
            Say "  The domain minimum password length is $minLen. -SkipDomainGpo: the Default Domain Policy was not edited; set it in gpmc.msc if the README allows." 'Yellow'
        } elseif ($minLen -and [int]$minLen -lt 14) {
            Say "  WARNING: the domain still has minimum password length $minLen after gpupdate, so the Default Domain Policy is not being applied." 'Red'
            $gpr = @(gpresult /scope:computer /r 2>$null)
            $i = [array]::FindIndex([string[]]$gpr, [Predicate[string]]{ param($x) $x -match 'were not applied because they were filtered out' })
            if ($i -ge 0) { $gpr[$i..([Math]::Min($i + 14, $gpr.Count - 1))] | Where-Object { $_.Trim() } | ForEach-Object { Say "    $($_.Trim())" 'Yellow' } }
            Say '  Look in gpmc.msc at Default Domain Policy: Scope (links, security filtering, WMI filter) and Details (GPO status). Event Viewer > Application, source SceCli, shows security policy errors.' 'Yellow'
        }
    }
    Say "Log and backups: $backup" 'Cyan'
}
if ($critList.Count) {
    Say "README critical services after Harden ($($critList -join ', ')):" 'Cyan'
    if ((Show-CritStatus) -gt 0) { Say '  A README critical service is not running: check it NOW (the score report shows a penalty if Harden broke it; the log above says what changed).' 'Red' }
}
Say 'Next steps (manual, README-driven): services, users (Users.ps1), unwanted software, prohibited files, app updates, persistence found by Audit.ps1.' 'Cyan'
Say 'Check the score report now. If points went DOWN, compare with the backup and undo the last section.' 'Cyan'
Say 'Reboot when convenient (LSA protection and feature removal finish on reboot).' 'Cyan'
