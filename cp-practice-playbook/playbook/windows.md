# Windows: what the scripts leave open (Windows 10/11, Server 2019/2022)

Open PowerShell **as administrator**, 64-bit. First `Set-ExecutionPolicy -Scope Process Bypass -Force`.
Order: `Audit.ps1`, `Users.ps1 -ListFile users.txt`, then `-Apply`, `Harden.ps1 -DryRun`, `Harden.ps1`, restart, `Audit.ps1` again.
On practice images with a scoring engine the scripts alone earned about 17 to 46 points, so most of the work is below.

`Users.ps1 -Apply` asks before each change. From a shell without a keyboard, answer only for names you checked:

```powershell
function global:Read-Host([string]$Prompt) { $a = if ($Prompt -match "'(mallory|oldadmin)'") { 'y' } else { 'n' }; Write-Host "$Prompt -> $a"; $a }
```

## User auditing
- `Get-LocalUser | Format-Table Name,Enabled,PasswordRequired,PasswordExpires,Description`, on a domain controller `Get-ADUser -Filter * -Properties *`.
- Every local group with members, not only Administrators: Remote Desktop Users, Backup Operators, Remote Management Users, Hyper-V Administrators,
  Event Log Readers, and groups of the README. Create requested accounts and groups.
- Per person: password set and not weak, may change it, expires, not disabled if authorized, right description or full name if the README asks for it.
- Guest and Administrator: disabled or renamed as the README says. Names ending in `$`, and accounts hidden from the sign-in screen
  (`HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`).

## Local policy and account policy
- `secedit /export /cfg C:\agent-backup\sec.inf` shows password, lockout, rights and options together. `Harden.ps1` sets the usual ones.
- User rights: read **every** line, not only the known ones. Who may back up, debug, load drivers, take ownership, act as the system, sign in as a service,
  sign in over the network or by Remote Desktop, shut down, change the time? Deny rights that hit the wrong people count too.
- Security options that differ from the default: compare names such as LAN Manager level, anonymous access, blank passwords, UAC, sign-in messages, cached logons.
- Audit policy: `auditpol /get /category:*`. If a local Group Policy sets it, change it there.
- Group Policy: `gpresult /h C:\agent-backup\gp.html`, and `gpedit.msc` settings in `C:\Windows\System32\GroupPolicy`. A value that comes back after
  `gpupdate /force` has its source there.

## Application security, services, malware
- Critical services: `services.md`. Unneeded ones: stop and disable, for example Telnet, FTP, SNMP, Remote Registry, Print Spooler without printers,
  UPnP, Xbox services. Check the README first. Never disable what Windows itself needs.
- Services with a strange program path, unquoted path, weak rights, or a DLL outside `C:\Windows`. `sfc /scannow` repairs replaced system files.
- Starts by itself: Run keys, Startup folders, scheduled tasks (also below `\Microsoft\`), services, WMI subscriptions, Winlogon `Shell`/`Userinit`, IFEO debuggers,
  AppInit DLLs, LSA packages, `netsh` helpers, PowerShell profiles, browser extensions, Office add-ins, logon scripts of users and Group Policy.
- Connections: `Get-NetTCPConnection` with the program behind each. `C:\Windows\System32\drivers\etc\hosts`.
- Remove all parts: process, start entry, file, account, firewall rule, Defender exclusion.

## Defender and firewall
- Defender: on, cloud and sample settings, **no exclusions** except the scoring software, scheduled scan, signatures. Turned off by policy? Remove the policy.
- Firewall: all three profiles on, incoming blocked. Rules that allow everything, or programs in user folders: disable. Rules a critical service needs: keep.

## Software, files, updates
- Installed programs: Settings > Apps, both Uninstall keys, per-user installs in `AppData`, Store apps (`Get-AppxPackage -AllUsers`), portable programs in Downloads,
  Desktop, `C:\Tools`, Program Files folders without an uninstall entry.
- Media, archives, password lists: homes, `C:\Users\Public`, Recycle Bin, hidden folders, alternate data streams.
- Shares: `Get-SmbShare`; remove the ones the README does not name, tighten the rest.
- Updates: automatic updates on and not blocked or sent to a strange server, `Update.ps1` for Firefox and Thunderbird, other programs by hand.

## Other settings
- Screen lock with password after a short time, AutoPlay off, SmartScreen on, Remote Assistance off, BitLocker if asked, file endings shown, PowerShell 2 and SMB1 removed,
  secure screen saver of the **main user** (settings below `HKCU` count for that user only: sign in as that user or load the right hive).
