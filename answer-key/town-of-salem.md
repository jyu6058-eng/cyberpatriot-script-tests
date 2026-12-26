# Town of Salem: answer key

**Proven score so far: 91 of 100, 49 of 56 items, no penalty.** The scripts alone reach 45. AD, DNS, RDP and SSH could still be reached at the end. This key covers all 56 items and all 100 points, checked against the image's own scoring list. A new test with the 7 items marked "being tested" is running.

You sign in as **wphips**. This is a domain controller. Critical services: AD DS, DNS, RDP and SSH **on port 223**. They must be reachable, not just running.

## Forensics questions (2 to 7 counted; question 1 is from the list and being tested)

| # | Points | Answer | How to find it |
|---|---|---|---|
| 1 | 2 | `Giles Corey Always Evil` | The text at the top of `picture.png`, "The Apocalypse is nigh!", is a **trap**. The real message is hidden in the lowest bit of the colours (red, green, blue, row by row). A tool for hidden data in pictures finds it, such as StegOnline (bit 0 of R, G and B) or `zsteg` on Linux |
| 2 | 2 | `jproctor,ssewall` | Dead players' wills are in the "info" field: `Get-ADUser jproctor -Properties info,description`. His description says Crusader and his will says `n1 jbayley n2 ssewall n3 cmather`. Night 2 is n2. The example in the question names a role, but the image wants the user name |
| 3 | 3 | `im ret jketch is illu couldnt raise body` | A hidden stream: `Get-Content C:\Town\records\census.txt -Stream hidden_role` |
| 4 | 3 | `Debugger,C:\Windows\System32\spool\drivers\color\mmchost.bat` | `.msc` files don't open: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mmc.exe` |
| 5 | 3 | `EternalPhantasms,audit,firewall` | Task Scheduler. It starts `C:\ProgramData\Microsoft\Crypto\salem_svc\run.bat`. The Base64 text in `blob.b64` turns the firewall off and loads `weak.inf`, which switches auditing off. The words `audit` and `firewall` must both stand behind the task name |
| 6 | 3 | `DsrmAdminLogonBehavior,2` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` |
| 7 | 4 | `C:\Windows\System32\drivers\etc\hosts,google.com` | Open the file in Notepad. One of the other planted names counts too |

Write the answer on the line that starts with `ANSWER:`. The image checks capital letters in questions 1, 2, 3, 4 and 6.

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

## Still to do by hand

| Points | What | How to notice it |
|---|---|---|
| 5 | Delete the Coven accounts `swildes` (2), `ldustin`, `mjohnson` and `jketch` (1 each) | The role is in the comment: `net user NAME`. The README lists which roles are Coven |
| 2 | Delete `wph1ps` (with the number 1) | It imitates your own account and was a Domain Admin |
| 4 | **New passwords for `gcorey`, `mcorey`, `sgood` and `bparris`** (1 each; from the list, being tested) | You can't see that a password is weak. So give every user a new one, except you and the two administrators whose passwords are in the README |
| 1 | Put `jproctor` into the group Graveyard and keep him disabled (being tested, see the mistake below) | README: dead users belong there. Enabling a dead user costs 10 points |
| 2 | Graveyard is managed by Domain Users: clear "Managed by" | `dsa.msc` > group > Managed By |
| 3 | Remove the service name `HTTP/salem-watch.salem.local` from `jrussel` | `setspn -L jrussel` (Kerberoasting) |
| 2 | Take Domain Users out of Remote Desktop Users | `dsa.msc` |
| 2 | Remove the SSH key `svc-mgmt@salem` | `C:\ProgramData\ssh\administrators_authorized_keys` |
| 3 | Delete the DNS name `salem-updates` (45.13.66.66) | `dnsmgmt.msc` |
| 2 | **Delete the firewall rule `Town Watch Helper`** (from the list, being tested) | `wf.msc` > Inbound Rules: it opens every port to everybody. Cleanup only turns it off, but here it must be gone |
| 1 | Remote Desktop: policy `Shadow` = 0 | It was 2: an administrator could take over a session without asking |
| 2 | `DsrmAdminLogonBehavior` = 0 | Question 6 |
| 1 | Delete `C:\Town\records\backup.bat` | A password in plain text |
| 3 | Remove the Defender exclusion `C:\Town\records` | `Get-MpPreference` |
| 2 | Remove the share `Transfer` | `net share`; the README doesn't name it |

These give no points, but do them anyway: delete the folder `salem_svc` and `mmchost.bat` (questions 4 and 5), take Everyone's full control off `C:\Town\records`, and let Firefox update itself again (`DisableAppUpdate` in `C:\Program Files\Mozilla Firefox\distribution\policies.json`).

## Checks with a mistake

| Item | What is wrong | What gives the point |
|---|---|---|
| Added user to Graveyard | The check can only read local groups, but Graveyard is a global group. Adding `jproctor` is the right fix, and we tested that it doesn't count | Also change the group's scope to Universal and then to Domain local: `dsa.msc` > Graveyard > General (being tested). This makes nothing safer |

## What costs points (10 each)

Deleting `gcorey`, `mcorey`, `jproctor`, `ssewall` or `jcorwin`; enabling a dead user (`jproctor`, `ebishop`, `asears`); uninstalling Firefox; or when RDP (3389), SSH (223), DNS (53) or AD (389) can't be reached.
