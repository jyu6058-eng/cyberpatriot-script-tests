# Windows 10 and 11

For Windows Server 2022 use [the bundled server kit](../../windows-server-2022/README.md). For other server releases, stop after identification and consult your lab owner.

## Quick start

**1. Check the guest.** Follow [setup](../START.md). In the lab console open 64-bit **Windows PowerShell** as administrator with `powershell.exe -NoProfile`. This skips profile scripts in the guest. Keep the lab's execution policy. If a script is blocked, verify its source and ask which approved method to use.

```powershell
Get-CimInstance Win32_OperatingSystem | Format-List Caption,BuildNumber
Get-CimInstance Win32_ComputerSystem | Format-List Model,DomainRole
[Environment]::Is64BitProcess
Set-Location -LiteralPath C:\cp -ErrorAction Stop
Get-ChildItem -File | Select-Object Name
```

Stop if the edition, architecture or folder is wrong. Confirm the VM in the hypervisor and open a second, working console session. Use the [run sheet](../RUN-SHEET.md) to record the snapshot, required services, and a real test of each. Resolve [forensics questions](forensics.md) before cleanup.

**2. Prepare a local user list.** Copy [users.example.txt](../examples/users.example.txt) to `users.txt` only if the latter does not already exist. Save as UTF-8. Replace the example names below with actual **logon names**. Omit passwords. Put `(you)` beside the account you are working as.

```text
[admins]
student (you)
alice
[users]
bob
carol
```

A blank standard-user list keeps unlisted accounts under review. Write `none` alone in that section only when the README explicitly allows no standard users. If the README authorizes people by role, confirm role membership manually.

**3. Preview each script separately.** These commands can create reports. Keep the reports in the VM. The update preview may contact the network, so skip it in an offline lab.

```powershell
.\Audit.ps1
.\Users.ps1 -ListFile .\users.txt
.\Harden.ps1 -DryRun
```

Compare parsed administrators, standard users, group memberships and exceptions against the image README. A missing administrator, skipped name or unreadable dependency needs review. Fix the list and preview again. Keep the current operator and service accounts working.

**4. Approve one change at a time.**

| Goal | Decision | Verify before continuing |
|---|---|---|
| Accounts | `.\Users.ps1 -ListFile .\users.txt -Apply` asks about changes. Leave optional resets off. | Run the same preview again. Confirm the intended group by SID and test a new authorized sign-in. |
| Policy | `.\Harden.ps1` applies a batch. Use it only after reviewing the entire dry run. | Compare `auditpol /get /category:*` and `net accounts` with the requirements, then retest services. |
| Applications | Preview `.\Update.ps1` before `.\Update.ps1 -Apply -SkipWindows`. The full apply can include Windows updates. | Check versions and reopen the required application. Obtain permission before a restart. |

```powershell
Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name,ObjectClass
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction
.\Audit.ps1 -Quick
```

Retest each required workflow after a restart. `Cleanup.ps1` is server-oriented and normally stops on workstations. Leave that guard in place.

**Recovery.** If a service fails, stop and reverse the last approved change. Harden saves partial backups under `CP-Backup-*` on the Desktop. Users records generated passwords in an encrypted `CP-account-recovery-*.jsonl` under `%LOCALAPPDATA%`. Keep that file private and use the same Windows profile. An unverified entry needs manual review. Recreating a deleted account gives it a new SID. Use the lab snapshot for a complete reset.

## User auditing
- `Get-LocalUser | Format-Table Name,Enabled,PasswordRequired,PasswordExpires,Description` lists local accounts.
- Every local group with members, not only Administrators: Remote Desktop Users, Backup Operators, Remote Management Users, Hyper-V Administrators,
  Event Log Readers, and groups of the README. Create requested accounts and groups.
- Per person: password set and not weak, may change it, expires, not disabled if authorized, right description or full name if the README asks for it.
- Guest and Administrator: disabled or renamed as the README says. Names ending in `$`, and accounts hidden from the sign-in screen
  (`HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`).

## Local policy and account policy
- If you need a policy export, use `secedit /export /cfg FILE` with a new path in a private folder. `Harden.ps1` sets the usual ones.
- User rights: read **every** line, not only the known ones. Who may back up, debug, load drivers, take ownership, act as the system, sign in as a service,
  sign in over the network or by Remote Desktop, shut down, change the time? Deny rights that hit the wrong people count too.
- Security options that differ from the default: compare names such as LAN Manager level, anonymous access, blank passwords, UAC, sign-in messages, cached logons.
- Audit policy: `auditpol /get /category:*`. If a local Group Policy sets it, change it there.
- Group Policy: Compare `gpresult /r` with the effective policy. On a member machine, a domain policy can override a local change.

## Application security, services, malware
- Compare [required services](services.md) with their dependencies. Record startup type, confirm the owner, and review any proposed stop before disabling a service.
- Services with a strange program path, unquoted path, weak rights, or a DLL outside `C:\Windows`. `sfc /verifyonly` checks protected files. Repair is a separate decision.
- Starts by itself: Run keys, Startup folders, scheduled tasks (also below `\Microsoft\`), services, WMI subscriptions, Winlogon `Shell`/`Userinit`, IFEO debuggers,
  AppInit DLLs, LSA packages, `netsh` helpers, PowerShell profiles, browser extensions, Office add-ins, logon scripts of users and Group Policy.
- Connections: `Get-NetTCPConnection` with the program behind each. `C:\Windows\System32\drivers\etc\hosts`.
- Preserve evidence. Review the related process, startup entry, file, account, firewall rule and any Defender exclusion together.

## Defender and firewall
- Review Defender status, approved exclusions, update health and scans. Investigate policy ownership and other managed antivirus before proposing changes.
- Check all firewall profiles, inbound defaults, broad allow rules and the specific exceptions required by the lab. Confirm access from an authorized client.

## Software, files, updates
- Installed programs: Settings > Apps, both Uninstall keys, per-user installs in `AppData`, Store apps (`Get-AppxPackage -AllUsers`), portable programs in Downloads,
  Desktop, `C:\Tools`, Program Files folders without an uninstall entry.
- Media, archives, password lists: homes, `C:\Users\Public`, Recycle Bin, hidden folders, alternate data streams.
- Review `Get-SmbShare` with share and file permissions. Identify administrative shares and dependencies before proposing removal.
- Updates: automatic updates on and not blocked or sent to a strange server, `Update.ps1` for Firefox and Thunderbird, other programs by hand.

## Other settings
- Screen lock with password after a short time, AutoPlay off, SmartScreen on, Remote Assistance off, BitLocker if asked, file endings shown, PowerShell 2 and SMB1 removed,
  secure screen saver of the **main user** (settings below `HKCU` count for that user only: sign in as that user or load the right hive).
