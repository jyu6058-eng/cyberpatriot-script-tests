# Why not to run the Atlant `Windows-10-Hardening-script.cmd` as-is

The team found Atlant Security's *Windows 10 Security Hardening Script* in the Troy High School repo
(`Dudcom/Windows-Script-and-Resources-TroyHS`, folder "random scripts plz read through"). It is written for office PCs,
not for CyberPatriot images, and its license only allows personal use, so it is **not** included here.

Do not run it on a competition image. Every line below was checked against the file. Line numbers refer to the copy in that repo.

## It breaks things the README or the scoring engine may need

| Lines | What it does | Why that is a problem |
|---|---|---|
| 49-91 | `assoc ...=txtfile` for 24 extensions, among them .bat, .cmd, .ps1, .js, .vbs, .hta, .wsf, .reg, .url, .iso | Batch and script files open in Notepad instead of running, including the team's own tools and anything a README app or scorer uses. |
| 507-559 | 54 `netsh advfirewall ... dir=out action=block` rules for msiexec, rundll32, regsvr32, wmic, cscript, wscript, certutil, mshta, and others | Breaks software installs and updates, which are scored. The rules are added again on every run, so reruns create duplicates. |
| 457-462 | `net stop WinRM` / `net start WinRM` | Drops remote sessions, and leaves WinRM **running** even if it was off. |
| 342 | `LmCompatibilityLevel=5` | Can break logons in a domain with older clients. |
| 783+ | 41 active `Get-AppxPackage ... -AllUsers \| Remove-AppxPackage` lines | Cannot be undone, and may remove an app the README needs or a file a Forensics Question asks about. |
| 46 | `EnableDCOM=N` | Breaks DCOM, which WMI management and many server roles use. |
| 431 | `tcpip6 DisabledComponents=0xFF` | Turns IPv6 off entirely. Microsoft does not support this, and it can break a domain controller. |
| 466 | `DisableRemoteScmEndpoints=1` | Blocks remote service management. |
| 185 | Controlled Folder Access on with no allow list | Can block README apps from writing their own files. |
| 232-234 | Downloads `ProcessMitigation.xml` from the internet and applies it without checking it | Untrusted input, and it needs internet access. |

## It makes some things *weaker*

| Lines | What it does |
|---|---|
| 633, 660-666 | Sets `Enabled=0xffffffff` (on) for the MD5 hash and for TLS 1.0 / TLS 1.1 client and server |
| 673 | Puts `TLS_RSA_WITH_NULL_SHA256`, `TLS_RSA_WITH_NULL_SHA`, `TLS_PSK_WITH_NULL_*` (no encryption) in the cipher-suite order |
| 950 | Chrome `SSLVersionMin = tls1.1` |
| 487 | `DisableRestrictedAdmin = 0` |
| 718 | `PublishUserActivities = 1` (turns activity publishing on) |
| 601 | `fsutil behavior set disablelastaccess 0` (turns last-access timestamps on, the opposite of the comment) |
| 742-746 | `wevtutil sl ... /ms:1024000`: `/ms` is in bytes, so the Security, System, Application and PowerShell logs shrink to about 1 MB |

## Lines that do nothing or are wrong

| Lines | Problem |
|---|---|
| 130, 139 | Defender `PassiveMode` and `EarlyLaunch\DriverLoadPolicy` written to **HKCU**. These are machine settings, so they have no effect there. |
| 143 | ASR rule GUID `D1E49AAC-8F56-4280-B9BA-993A6D` is cut short, and `Set-MpPreference` replaces any ASR rules already set |
| 382 | Value name `"LDAPClientIntegrity "` has a trailing space, so it is not the real setting |
| 894 | Edge `SSLVersionMin` is written as the literal text `tls1.2^@` |
| 926, 959 | Chrome DWORDs are byte-swapped: `DefaultPopupsSetting=33554432`, `AutoUpdateCheckPeriodMinutes=1613168640` |

The raw GitHub download also has LF-only line endings. `cmd.exe` expects CRLF, and that mismatch can misparse labels and blocks.

## What to use instead

The team's `Harden.ps1` already does the useful parts safely: firewall on, SMB1 off, SMB signing, LSA protection, WDigest off, NetBIOS/LLMNR,
Defender settings, AutoRun, and audit policy. Every change goes through `-DryRun` and a backup first.
