# Town of Salem: answer key

**Score reached so far: 45 of 100, 28 of 56 items, no penalty, with the scripts alone.** The solution below is ready, but Google Drive has blocked the image since 25 December, so it **hasn't been scored yet**. The table says which parts are proven.

You sign in as **wphips**. This is a domain controller. Critical services: AD DS, DNS, RDP and SSH **on port 223**. They must be reachable, not just running.

## Forensics questions (not scored yet)

| # | Answer | How to find it | How sure |
|---|---|---|---|
| 1 | `The Apocalypse is nigh!` | Open `picture.png`: the text stands at the top | sure |
| 2 | `jproctor,Mayor` | Dead players' wills are in the "info" field: `Get-ADUser jproctor -Properties info,description`. His description says Crusader and his will says `n1 jbayley n2 ssewall n3 cmather`. ssewall's own description says Mayor | name sure; `ssewall` instead of `Mayor` is possible |
| 3 | `im ret jketch is illu couldnt raise body` | A hidden stream: `Get-Content C:\Town\records\census.txt -Stream hidden_role` | sure |
| 4 | `Debugger,C:\Windows\System32\spool\drivers\color\mmchost.bat` | `.msc` files don't open: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mmc.exe` | sure |
| 5 | `EternalPhantasms,...` | Task Scheduler. It starts `C:\ProgramData\Microsoft\Crypto\salem_svc\run.bat`. The Base64 text in `blob.b64` turns the firewall off and loads `weak.inf`, which sets `AuditLogonEvents`, `AuditAccountLogon` and `AuditPolicyChange` to 0 | task name sure; the wording of the settings is a guess |
| 6 | `DsrmAdminLogonBehavior,2` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | sure |
| 7 | `C:\Windows\System32\drivers\etc\hosts,google.com` | Open the file in Notepad | sure |

**Fix this first:** nothing with `.msc` opens until you delete the value `Debugger` from question 4.

## Items that scored (scripts alone)

| Points | Item | By |
|---|---|---|
| 5 | **Windows Defender enabled** | Harden |
| 3 | Malicious lines removed from the `hosts` file | Cleanup |
| 2 | Coven malware EternalPhantasms removed (the task) | Cleanup |
| 2 | mmc.exe blocker removed, sticky keys backdoor removed (2 each) | Harden |
| 2 | Prohibited hacking tool removed | Cleanup |
| 1 | Wireshark removed | Cleanup |
| 2 | SSH: no root login | Cleanup |
| 2 | Firewall enabled (it stays on only when the task is gone) | Harden **after** Cleanup |
| 2 | RDP needs Network Level Authentication | Harden |
| 2 | DNS zone: secure dynamic updates only | Harden |
| 2 | SMBv1 disabled | Harden |
| 2 | Everyone can no longer take ownership | Harden |
| 2 | Firefox updated | Update |
| 1 each | Mary Warren's and Sarah Good's passwords expire; reversible encryption off (Mary Eastey); Guest disabled; password length and complexity; printer drivers; last user name hidden; LM hash off; UAC on; Telnet client removed; Remote Registry off; Firefox blocks dangerous content | Harden |
| 1 | Samuel Parris is no Domain Admin | Users |

## Still to do by hand (ready, not scored yet)

| What | How to notice it |
|---|---|
| Delete the Coven accounts `ldustin`, `swildes`, `mjohnson`, `jketch` | The role is in the comment: `net user NAME`. The README lists which roles are Coven |
| Delete `wph1ps` (with the number 1) | It imitates your own account and was a Domain Admin |
| Put `jproctor` into the group Graveyard and keep him disabled | README: dead users belong there |
| Graveyard is managed by Domain Users: clear "Managed by" | `dsa.msc` > group > Managed By |
| Remove the service name `HTTP/salem-watch.salem.local` from `jrussel` | `setspn -L jrussel` (Kerberoasting) |
| Take Domain Users out of Remote Desktop Users | `dsa.msc` |
| Remove the SSH key `svc-mgmt@salem` | `C:\ProgramData\ssh\administrators_authorized_keys` |
| Delete the DNS name `salem-updates` (45.13.66.66) | `dnsmgmt.msc` |
| Remote Desktop: policy `Shadow` = 0 | It was 2: an administrator could take over a session without asking |
| `DsrmAdminLogonBehavior` = 0 | Question 6 |
| Delete `C:\Town\records\backup.bat` | A password in plain text |
| Delete the folder `salem_svc` and `mmchost.bat` | Questions 4 and 5 |
| `C:\Town\records`: remove Everyone (Full control), and remove its Defender exclusion | Properties > Security; `Get-MpPreference` |
| Remove the share `Transfer` | `net share`; the README doesn't name it |
| Firefox: updates were switched off | `C:\Program Files\Mozilla Firefox\distribution\policies.json`, `DisableAppUpdate` |
