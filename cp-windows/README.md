# CyberPatriot Windows scripts (Windows Server 2022)

[![cp-windows test](https://github.com/jyu6058-eng/cyberpatriot-script-tests/actions/workflows/cp-windows-test.yml/badge.svg)](https://github.com/jyu6058-eng/cyberpatriot-script-tests/actions/workflows/cp-windows-test.yml)

Scripts for **Windows Server 2022** CyberPatriot **practice images**: member or standalone servers and domain
controllers. Server 2022 is the only system we tune and test now, so everything below is about the
`windows-server\` folder unless it says otherwise.

> **Practice only, never in a competition round.** These scripts were made with AI assistance. The CyberPatriot 19 Rules Book
> does not allow such scripts in any round (3010.4.D).

| Script (`windows-server\`) | What it does |
|---|---|
| **Read-Readme.ps1** | Read-only. Finds the README and reads the authorized admins and users, the name marked "(you)" and the critical services. START-HERE menu **R** runs it. |
| **Audit.ps1** | Read-only. Lists everything that looks wrong as `[!]` lines and saves a report on the Desktop. |
| **Users.ps1** | Compares the computer's users and admins (local accounts, or AD accounts on a domain controller) with the README lists. Dry run by default; with `-Apply` it asks y/N before every change. |
| **Harden.ps1** | Applies security settings: account and audit policy, security options, firewall, Defender, SMB, RDP security, updates, risky features, and on a domain controller the domain GPOs, AD account flags and DNS. `-DryRun` shows the changes first. It keeps the README critical services you confirm working. |

**Nothing to install.** Everything uses only Windows PowerShell 5.1, which is built into Windows Server 2022.
You need an administrator account. Nothing is downloaded, with one exception that you must agree to: when the
README is a web page, menu R asks before it reads that page (see [Reading the README automatically](#reading-the-readme-automatically-menu-r)).

**Windows 10/11:** the `windows-10-11\` folder is kept and START-HERE still uses it on a workstation, but it is
no longer the focus. See [Windows 10/11](#windows-1011-kept-not-the-focus).

## Quick start on a new computer

1. Open **https://github.com/jyu6058-eng/cyberpatriot-script-tests** and choose **Code > Download ZIP**.
2. Right-click the ZIP > **Extract All** > Extract. Do not run anything from inside the ZIP.
3. In the extracted folder, open the folder `cp-windows` and right-click **START-HERE.cmd** > **Run as administrator**.
   - If Windows shows "Windows protected your PC": click **More info** > **Run anyway**.
   - If it asks "Do you want to allow this app to make changes": click **Yes**.
4. Pick from the menu (R is shown on a server):

```
 R  Read README      read the user lists and critical services (read-only)
 1  Audit            read-only report of problems
 2  Users dry run    compare accounts with the README (changes nothing)
 3  Users apply      same, asks y/N before each change
 4  Harden dry run   show what Harden would change (changes nothing)
 5  Harden apply     apply the security settings (backup first)
 6  Checklist        open the one-page checklist
 7  Desktop          open the folder with the reports and backups
 H  Help             the order to do things in
 Q  Quit
```

Use **R** first (after the Forensics Questions): then Users (2, 3) and Harden (4, 5) use what R read.
If you skip R, or R could not read the README, Users opens Notepad with a `README-users.txt` file on the
Desktop. Paste the README's **Authorized Administrators** and **Authorized Users** lists into it, save, and
close Notepad.

## Order on a practice image

1. Read the README. **Answer the Forensics Questions first.** Changes can destroy the evidence they ask about.
2. Take a VM snapshot.
3. **R** (read the README). Compare every name it shows with the README, then confirm the critical services.
4. **Audit** (read-only). If it shows a plain-text password that a Forensics Question needs, write it down
   before you press Enter: the menu clears the screen, and the saved report hides passwords.
5. **Users** dry run, then apply. Answer `n` whenever you are not sure, and check the README.
6. **Harden** dry run, read it, then **Harden** apply. On a domain controller it asks whether to fix the domain GPOs.
7. Reboot (LSA protection and feature removal need it), run **Audit** again, and fix the remaining `[!]` lines
   by hand with the checklist.

## Reading the README automatically (menu R)

Menu **R** runs `windows-server\Read-Readme.ps1`. It only reads: it changes nothing on the computer.

**Where it looks.** Files whose name contains "readme" or "read me" on every user's Desktop (OneDrive Desktops
too) and on the Public Desktop, then under `C:\aeacus` and `C:\CyberPatriot`. If it finds nothing, or the README
cannot be used, R asks you to type the file's path.

**What it reads.**
- `.html` / `.htm` as the text a browser shows (scripts, styles and comments are dropped), `.txt`, `.url`
  (a `file:///` link is read from this disk; for a web link see below) and `.lnk` (only a target on this
  computer). Files over 5 MB are ignored.
- The **Authorized Administrators** and **Authorized Users** lists (or `[admins]` / `[users]`), with the same
  rules as Users.ps1: "(you)" marks you, lines starting with "password" are dropped, notes in parentheses are
  skipped, and "Authorized Administrators and Users" is a section title, not a header. `DOMAIN\name` and
  `name@domain` become `name`, with a warning; the full name is kept in `qualifiedNames` in the JSON, and
  `Users.ps1 -Readme` stops if that domain is not this computer's.
- The **critical services**. Lines under a "Critical Services" heading are *listed*. Service words anywhere else
  in the text (Remote Desktop, file sharing, IIS, FTP, DNS, DHCP, Active Directory, printing, SSH, SQL, WinRM,
  mail, SNMP) are only *mentioned*. Both are turned into the names Harden knows: RDP, SMB, IIS, FTP, DNS, DHCP,
  AD, Print, SSH, SQL, WinRM, SNMP, SMTP. A line that says a service is *not* needed (`DNS is not required`,
  `no longer used`) adds nothing, with a warning. That is never a reason to disable it: read the README.
- It never writes or shows a password. A line with "password" anywhere in it is never a name or a service.
  After `Password:` alone on a line, the next line (the password) is dropped too, unless it is a heading (then a
  warning says that record is incomplete). `jdoe - password: X` keeps `jdoe`.

**Results** (on the Desktop): `readme-parsed-users.txt` (the lists in Users.ps1's `-ListFile` format) and
`readme-parsed.json` (for the scripts and the other team tools, see [docs/REVIEW.md](docs/REVIEW.md)). Old copies
are deleted first, and new ones are written only when the README was read, so a failed run never leaves an old
list behind.

**Online only with a yes.** The Desktop README of an image is often a `.url` shortcut to a web
page. R shows the address and asks `Allow reading it from the internet? [y/N]`. The default is no. With yes it
reads only that page: HTTPS only, no user name or password, no redirects, at most 20 seconds and 2 MB. Nothing on
the page is run and the page is not saved. With no (or when offline): open the README in a browser, press
**Ctrl+S**, save it as `.html`, and type that path when R asks.

**Fail closed.** It stops and saves nothing (exit code 2) when there is no "Authorized Administrators" header,
no admin names, no "Authorized Users" header, a name under both lists, two README entries that become the same
logon name (`NEBULA\bob` and `OTHER\bob`), two README files that give different lists (type the right path), or a
web page that redirects.
It stops with exit code 3 when no README is found or the web page was not read. Menu 2 and 3 then use the Notepad
list as before. A new R always forgets the previous README and critical services first. `Users.ps1 -Readme`
reads the README again every time it runs, and stops with "Nothing was changed" if that fails.

**Always check the parsed lists against the README.** R prints what it read and asks
`Did you check the lists above against the README, and are they right? [y/N]`. Only a yes makes menu 2-5 use it.
Compare every name, in both directions. Known cases it still gets wrong:
- A password on the name's line with no word "password" (`jdoe<Tab>Summer1!`) becomes a 2-word name.
- `jdoe password Summer1` (no `-`, `:` or `,` between name and password) drops `jdoe` (with a warning), so
  Users.ps1 may offer to remove that account: answer N.
- A web README built by JavaScript, or one that forwards with a meta refresh, fails with "no Authorized
  Administrators header". Save it with Ctrl+S and type the path.

Next R asks about the critical services. A service the README both requires and says is not needed is a
**conflict**: it defaults to yes (keep it working) and a warning asks you to decide. Services the README **lists** default to yes; services it only
**mentions** default to no. Only names Harden knows are passed to it; for anything else R tells you to protect it
by hand (do not stop, disable or remove it).

**After R**, Users (menu 2 and 3) asks `Use the README read with R?` and runs `Users.ps1 -Readme` with the same
README, so Users reads it again itself. Harden (menu 4 and 5) gets `-CriticalService` with the services you
confirmed.

Without the menu (elevated PowerShell, in the extracted folder):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Read-Readme.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Read-Readme.ps1 -Path "$HOME\Desktop\README.html"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Users.ps1 -Readme auto
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Harden.ps1 -DryRun -CriticalService RDP,DNS
```

Add `-AllowOnline` to Read-Readme.ps1 or to `Users.ps1 -Readme` only if the README is a web page and you agree
to read it from the internet.

## What the scripts never do on their own

- Audit and Read-Readme never change anything.
- Harden never deletes users, changes passwords or removes group members. That is Users.ps1, and it asks first.
- Harden never turns Remote Desktop on or off (it only secures it), never blocks ports and never creates firewall
  rules. It turns the firewall on; just before that, it turns on a confirmed critical service's own built-in
  Windows inbound rules if they are off.
- Harden never touches SMBv2/v3 and never removes Defender *folder* exclusions (a practice-image scorer may need
  one). Exclusions by bare program name or wildcard are listed for you to review. It does remove exclusions that
  blind Defender: whole program file types (`.exe`, `.ps1`, ...), a whole drive, or one unsigned program by full path.
- Harden stops or disables only Remote Registry, SSDP, UPnP host, Simple TCP/IP, WebClient (WebDAV), and the
  Print Spooler on a domain controller with no shared printers (`-KeepServices` skips all of these). It never
  stops or disables a confirmed critical service or a service that one depends on.
- Users never touches you, the built-in Administrator, Guest, DefaultAccount, WDAGUtilityAccount, krbtgt or a
  scoring engine account (magistrate, aeacus, cyberpatriot, ccsclient).
- Nothing outside Windows is installed, and nothing is downloaded except the README web page after your yes.
- The server scripts stop on a Windows 10/11 computer unless you add `-Force`.

## Switches

The menu asks for optional on/off switches and only accepts ones the script really has. It sets `-DryRun`,
`-Apply`, `-Readme`, `-AllowOnline` and `-CriticalService` itself (the last three from menu R).

| Script | Switch | Meaning |
|---|---|---|
| Audit | `-Quick` | skip the slow disk-wide file searches (good for re-checks) |
| Audit | `-Deep` | also check signatures of System32 executables (slow) |
| Audit | `-ShowPasswordsInReport` | also save the plain-text passwords it finds (Winlogon DefaultPassword, Group Policy Preference cpassword, a password in a SYSVOL script) in the saved report. By default they are shown **on screen only** and the report says `<hidden: shown on screen only>`. If you use it, delete the report when you are done. |
| Users | `-Readme <file or auto>` | read the README itself (with Read-Readme.ps1) instead of `-ListFile`; you cannot use both. `auto` searches like menu R. If the README cannot be read safely it stops and changes nothing. |
| Users | `-AllowOnline` | only together with `-Readme`: allow reading a web README (`.url` to an `https://` page) from the internet |
| Users | `-ResetPasswords` | give every authorized user except you a new random password. The list is saved in a `CP-new-passwords-*.txt` file on your Desktop that only Administrators, SYSTEM and you can open: **delete that file when you are done**. Accounts that run a service are skipped (change those by hand, in services.msc too). |
| Users | `-DisableInstead` | disable unauthorized accounts instead of deleting them (can be undone). CyberPatriot scores *removing* them, so delete stays the default on practice images; use this on real machines. |
| Harden | `-CriticalService RDP,SMB` | the README's critical services: RDP, SMB, IIS, FTP, DNS, DHCP, AD, Print, SSH, SQL, WinRM, SNMP, SMTP (names like "Remote Desktop" or "file sharing" work too). Their services are never stopped or disabled, and the few settings that would break them are skipped, each with a `kept for README critical service` line. Scored settings such as RDP NLA, SMB signing and DNS hardening still apply. An unknown name stops Harden before it changes anything. Menu R fills this in. |
| Harden | `-SkipDomainGpo` | domain controller only: do not edit the domain GPOs (their files in SYSVOL, and the default GPOs' status, links, WMI filter and permissions). Harden lists what it would have changed instead. Those fixes are scored, so use it only when the README says not to change Group Policy. START-HERE asks before Harden apply on a domain controller. |
| Harden | `-Production` | for a REAL server, not for a practice image (some of these settings are scored). Leaves FilterAdministratorToken and LocalAccountTokenFilterPolicy alone, lets SMB clients that cannot encrypt still connect, leaves "Lock pages in memory" and "Perform volume maintenance tasks" alone, turns off Filtering Platform auditing, logs only blocked firewall connections, skips clearing the page file at shutdown, and sets updates to download and notify. |
| Harden | `-SkipFeatures` | do not remove SMB1 / PowerShell 2.0 / Telnet / TFTP |
| Harden | `-SkipUserFlags` | do not touch per-user flags (password expiry, delegation, ...) |
| Harden | `-ExploitProtection` | also turn on system DEP, CFG, SEHOP and ASLR. Test first: very old README apps can crash. |
| Harden | `-KeepServices` | do not disable Remote Registry, SSDP, UPnP, Simple TCP/IP, WebClient or the DC Print Spooler |
| all three | `-Force` | run a server script on a Windows 10/11 computer anyway (not recommended) |

## Running a script without the menu

In an elevated PowerShell window, in the extracted folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Audit.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Users.ps1 -ListFile "$HOME\Desktop\README-users.txt"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-server\Harden.ps1 -DryRun
```

`-NoProfile` matters on practice images: it stops a planted PowerShell profile from running inside the
script's window. For the README commands see [Reading the README automatically](#reading-the-readme-automatically-menu-r).

## Reports, backups and undo

- Audit saves `CP-Audit-<date>.txt` on the Desktop. Only Administrators, SYSTEM and you can open it. Passwords
  are hidden in it unless you use `-ShowPasswordsInReport`.
- Read-Readme saves `readme-parsed-users.txt` and `readme-parsed.json` on the Desktop.
- Users `-ResetPasswords` saves `CP-new-passwords-<date>.txt` on the Desktop (Administrators, SYSTEM and you only).
- Harden saves a `CP-Backup-<date>` folder on the Desktop **before** it changes anything: the old security
  policy, audit policy, firewall, Defender and SMB settings and the registry keys it edits. Only Administrators,
  SYSTEM and you can open it. On a domain controller it also copies each domain GPO's files to
  `domain-GPOs\<GPO id>` inside that folder before it first changes that GPO. Use it to put a setting back by hand.
- With no Desktop folder (for example when run as SYSTEM) the Users and Harden files go to a protected folder in
  `C:\ProgramData` and the Audit report to the script folder (or TEMP), never to the Public Desktop.
- A VM snapshot is the fastest undo.

## Windows 10/11 (kept, not the focus)

The `windows-10-11\` folder still has Audit, Users and Harden for Windows 10 and Windows 11 workstations, and
START-HERE picks it on a workstation. It is no longer the focus: it has no README reader (no menu R, no `-Readme`,
no `-CriticalService`), it did not get this round's review, and the automatic test only checks that its dry runs
change nothing and that Harden runs to the end. Its switches differ from the server scripts: START-HERE lists the
ones each script really has, and each script's header explains them. The Windows 10/11 Harden never stops or
disables services.

## Folders

| Path | What |
|---|---|
| `START-HERE.cmd`, `START-HERE.ps1` | the launcher and menu |
| `windows-server\` | the Windows Server 2022 scripts (Read-Readme, Audit, Users, Harden) |
| `windows-10-11\` | the Windows 10/11 scripts (kept, not the focus) |
| `playbook\` | the one-page checklist (PDF, and `print\checklist.html`) |
| `docs\` | review notes: `REVIEW.md` (this round's decisions, the shared README interface for the other team bots, what still needs testing) and why the third-party Atlant `.cmd` should not be run as-is |
| `tests\`, `..\.github\workflows\cp-windows-test.yml` | the automatic test: on every change, GitHub plants CyberPatriot-style vulnerabilities on a fresh Windows Server 2022 machine, runs Audit / Users / Harden, and checks the results. `tests\test-readme.ps1` checks Read-Readme.ps1 offline against the sample READMEs in `tests\readme-samples\`. |

## Safety

These scripts change security settings. Practice on a VM snapshot first, and only run them on computers you own
or are allowed to administer, such as your own practice VMs. Never run them on an image of a competition round.
