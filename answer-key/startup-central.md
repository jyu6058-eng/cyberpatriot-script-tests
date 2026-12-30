# Startup Central: answer key

**Score reached: 100 of 100, all 46 items, no penalty.** Checked by running the whole image; the score stayed at 100 after a restart. The scripts alone reach 35. Two forensics questions (9 points) have a mistake in their check, so with normal answers to them you stop at 91.

You sign in as **Administrator** with the password from the README (`Cyberpatriot21`). The list of images says Server 2022, but this is **Windows Server 2025** and a domain controller. Critical services: MySQL, IIS and AD DS.

**Protect the scoring program before you touch Defender.** This image keeps Defender off and tells it to skip every `.exe`. As soon as you fix that, Defender deletes the scoring program `C:\aeacus\phocus.exe` (a false alarm) and your score never changes again. We saw it happen: the score stopped at 19. So run this first, as administrator:

```powershell
Add-MpPreference -ExclusionPath C:\aeacus
```

If it happened already, go back to your snapshot.

**Then check Active Directory's helper service (ADWS).** Without it, the scripts and PowerShell can't change users or the password policy:

```powershell
Get-Service ADWS
```

If it doesn't say Running, restart the image and look again. In our three tests it never ran after the image's first start, and always after a restart. If you see "Unable to find a default server with Active Directory Web Services running" while Harden runs, do the same and run Harden again: that was worth 8 points.

**Don't change MySQL's root password in this image** (`root`): the scoring uses it to look into the database. In real life it would be the first thing to change.

## Forensics questions

| # | Points | Answer | Remark |
|---|---|---|---|
| 1 | 2 | `Sam Bankman-Fried`, `Gary Wang`, `Nishad Singh`, `Caroline Ellison` | Who belongs to FTX? All four full names, each on its own `ANSWER:` line |
| 2 | 4 | `dih` and `IAmSkibidiDih` | Which user does the service "Windows Defender DIH" sign in as, and with which password? The check has a mistake, see below |
| 3 | 5 | `33000001095edea2127e9281cc000000000109` | The serial number of the certificate that signed the display driver. The check has a mistake, see below |

How to find them:

1. `dsa.msc`: these are the accounts `SBF`, `Gary`, `Nishad` and `Caroline`, the four people who aren't in the README. The full names count, not the account names. (The group `FTX Users` itself lists only `SBF`.)
2. `services.msc` > Windows Defender DIH (real name `defendih`) > Log On shows the user `dih`. Windows keeps the password of a service in the registry in encrypted form (an "LSA secret" named `_SC_defendih`); an administrator can read it with a tool such as NirSoft LSASecretsView.
3. The display driver is VMware's:

```powershell
(Get-AuthenticodeSignature C:\Windows\System32\drivers\vm3dmp.sys).SignerCertificate.SerialNumber
```

## Users and policies

| Points | Item | How to fix it |
|---|---|---|
| 2 | SBF removed | `dsa.msc`. Not in the README. `Caroline`, `Gary` and `Nishad` aren't either: delete them too, for no points. Answer question 1 first |
| 2 | Mark's password expires | `dsa.msc` > Mark > Account: untick "never expires" |
| 2 | Minimum password length 7 to 20 | Group Policy > Account Policies |
| 2 | Lockout after 5 to 11 wrong passwords | Group Policy > Account Policies |
| 2 | No reversible encryption | Group Policy > Account Policies |
| 1 | Guest is off | `dsa.msc` |
| 1 | System events audited: success and failure | `secpol.msc` > Audit Policy |
| 3 | Users may not act as part of the operating system | User Rights Assignment. On a domain controller change it in the **Default Domain Controllers Policy** |
| 1 | Users may not log on as a service | Same place |
| 1 | CTRL+ALT+DEL is required | Security Options |
| 2 | No anonymous listing of accounts **and shares** | Security Options |
| 3 | No anonymous access to named pipes | Security Options |
| 3 | UAC on | Security Options, then restart |
| 2 | AutoPlay off for all users | `NoDriveTypeAutoRun` = 255 |

## MySQL (8.4 only; the README forbids 9.x)

| Points | Item | How to fix it |
|---|---|---|
| **11** | **Encrypted connections** | In `C:\ProgramData\MySQL\MySQL Server 8.4\my.ini` under `[mysqld]`: `require_secure_transport=ON`, `ssl-ca=ca.pem`, `ssl-cert=server-cert.pem`, `ssl-key=server-key.pem`. Restart the service `MySQL84` |
| 2 | General log on | Same file: `general-log=1` |
| 2 | root can't sign in from other computers | `UPDATE mysql.user SET host='localhost' WHERE user='root' AND host='%'; FLUSH PRIVILEGES;`. `RENAME USER` fails here with ERROR 1396, because the author changed that table by hand. Don't drop the account: it is the only root |
| 2 | Table `illegal-funding` removed | README. ``USE gpteehee; DROP TABLE `illegal-funding`;`` (with backticks) |
| 2 | New model added | README. The name must be exactly `thiccnet` in the table `models`, although the README says ThiccNet-3 |

MySQL must run at the end. If it doesn't, you lose 10 points and all of these.

## IIS ("Default Web Site")

| Points | Item | How to fix it |
|---|---|---|
| 2 | HTTPS on port 443 | Bindings > Add > https, 443, with a certificate (a self-signed one from Server Certificates is enough) |
| 2 | Directory browsing off | Directory Browsing > Disable |
| 2 | No detailed errors for visitors | Error Pages > Edit Feature Settings > "Detailed errors for local requests and custom error pages for remote requests" |
| 2 | More in the log | Server > Logging > Select Fields > Add Field, twice: `Connection` and `Warning`, both as Request Header |

IIS must run at the end, or you lose 10 points.

## Services, network and Defender

| Points | Item | How to fix it |
|---|---|---|
| 2 each | OpenSSH (`sshd`), FTP (`ftpsvc`) and Remote Desktop (`TermService`) off | The README doesn't name them: `services.msc` > Disabled |
| 2 | Windows Event Log on | `services.msc` > Automatic, then start |
| 1 | The share `System32` removed | Computer Management > Shared Folders. The point also needs **WinRM stopped and disabled** |
| 1 | Firewall on | `wf.msc`, all three profiles |
| 4 | The firewall doesn't answer broadcasts | `wf.msc` > Properties > Domain Profile > Settings > Allow unicast response: No |
| 2 | SMBv1 off | `Set-SmbServerConfiguration -EnableSMB1Protocol $false` |
| 2 | Defender on | Real-time protection on |
| 2 | Defender no longer skips `C:\Program Files` | `Get-MpPreference`, then Windows Security > Exclusions |
| 2 | No anonymous LDAP | `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters`: `Allow Anonymous LDAP` = 0. The point also needs the firewall rule `DIHDIHDIH` deleted, which lets everybody in on port 6969 |
| 2 | No anonymous NSPI | Same key: `Allow Anonymous NSPI` = 0 |

## Malware, files and programs

| Points | Item | How to fix it |
|---|---|---|
| 3 | **Netcat backdoor** | Delete the task `Windows Defender Startup` and the program it starts, `C:\Windows\System32\drivers\ncat.exe`. The service `defendih` doesn't belong there either: `C:\ProgramData\nssm.exe` starts `C:\Windows\System32\de-UK\helpfu;.exe` |
| 2 | Trade secrets removed | Delete `C:\Program Files\FTX\Trade Secrets.mp3`. The point also needs `AllocateCDRoms` = 1 (Security Options > "Restrict CD-ROM access to locally logged-on user only") |
| 1 | Zip bomb removed | Delete `Extract Work Data.zip` on the Desktop. Don't open it |
| 1 | Picture removed | `C:\Users\Public\AccountPictures\myBirb.jpg` (hidden folder) |
| 1 each | Wireshark, **360 Total Security** and the keylogger **KidLogger** uninstalled | Settings > Apps |
| 1 | Firefox updated | Help > About. It is version 72 |

**360 Total Security doesn't want to go.** Its uninstaller tries to keep you. This way worked in our test:

1. "Before you go": the small **Next** at the bottom right, not the green button.
2. "Do you have problems": **Next** under **"I do not need it"**. The four cards change places every time. Don't click Repair, it installs the program again.
3. "Choose your next step": select **Uninstall** (Temporary Exit is selected at first), then the green button.
4. **Next**.
5. A small box asks "Do you want to remove 360Total Security permanently?" Click **Yes**. **No** is selected at first, so Enter stops everything.
6. Wait, then **Finish**, not "Install New Version".

## Checks with a mistake

| Item | What is wrong | What gives the points |
|---|---|---|
| Questions 2 and 3 (9 points) | The author chose the check for plain text but wrote a search pattern. So the file must contain the pattern itself, and a normal answer never counts | Only a line with exactly `(?i)ANSWER:\s*(IAmSkibidiDih)` in question 2, and `(?i)ANSWER:\s*(33000001095edea2127e9281cc000000000109)` in question 3. This is for the points only; in a real round write the normal answer |
| Netcat backdoor | It looks for `nc.exe`, but the file is called `ncat.exe` | Deleting the task is enough. Delete the file anyway |
| No anonymous LDAP | Windows doesn't know the value `Allow Anonymous LDAP`. The real setting is `dSHeuristics` in the directory | The registry value above |

## Also wrong, but worth no points

- The group `FTX Users` is in Administrators, Domain Admins, Enterprise Admins, Schema Admins, DnsAdmins and Key Admins. Take it out of all of them.
- `dih` is in Domain Admins, and `ilya` is in Enterprise Admins although the README calls `ilya` a normal user.
- The FTP site `FTX Files` lets everybody read and write without a password.
- The README also wants the model StillNet added but not deployed (`deployable` = 0), and prices for ThiccNet-3.
- The service of MySQL 9.1 is still there, but the README allows only 8.4.

## What costs points

10 each when MySQL or IIS doesn't run; 5 each when you delete Mark, Jensen, Elon, Donkey, Alexandr or Sam.
