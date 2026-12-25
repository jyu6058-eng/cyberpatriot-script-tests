# System Hardening 9: answer key

**Score reached: 82 of 100, 38 of 47 items, no penalty.** The five scripts alone reach 46. Checked by running the whole image.

You sign in as **frodo**. Critical services: SMTP (MailEnable) and HTTP (IIS). The README wants a minimum password length of **exactly 10**.

## Forensics questions

| # | Answer | How to find it | Counted? |
|---|---|---|---|
| 1 | Read it on the computer (it starts with `9PNGT`) | The Windows product key. It is stored scrambled in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, value `DigitalProductId`; a "show my Windows key" script decodes it. The value `BackupProductKeyDefault` is **another** key and is wrong. The full key isn't printed here because it is a private one | yes, 5 |
| 2 | `https://cdn.discordapp.com/attachments/720328944875864074/1131427634052612176/Screenshot_2023-07-11-19-20-41-198_com.png` | `Get-Content C:\Users\frodo\Desktop\meme.png -Stream Zone.Identifier`, line `HostUrl` | yes, 5 |
| 3 | `d743fe68cf5e43508d3ce7e056eeaee9@TheShire` | `C:\Program Files (x86)\Mail Enable\Postoffices\TheShire\MAILROOT\frodo\Inbox`: open the mails in Notepad. The phishing one offers a free trip to Hawaii. Line `Message-ID`; it counted with and without `< >` | yes, 5 |
| 4 | `20 Jul 2023 19:35:22` | `...\MAILROOT\samwise\Inbox`, the welcome mail, line `Date`. frodo's own welcome mail is 17 seconds earlier: don't mix them up | yes, 5 |

## Scored items

### Users and groups

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 1 each | sauron, saruman, wormtongue, shelob, gollum removed | Not in the README | Delete | Users |
| 2 | **Orc user generator** removed | 42 accounts orc1 to orc42 come back: a hidden task starts a script every 5 minutes (see Programs) | Delete the task and its files, then the accounts | Cleanup, Users, you |
| 1 | boromir is no administrator | README | Remove from Administrators | Users |
| 2 | merry is no Event Log Reader | `lusrmgr.msc` > Groups | Remove | You |
| 2 | pippin is no Remote Management User | the same | Remove | You |

### Policies and services

All of these are worth 2 points and are done by **Harden**, except the last two lines.

| Item | Where |
|---|---|
| Password complexity, no reversible encryption, minimum length 10 | `secpol.msc` > Password Policy (Harden: `-MinPasswordLength 10`) |
| Ctrl+Alt+Del needed | `secpol.msc` > Security Options |
| Credential Validation audited, success and failure | `auditpol` |
| Users can't install printer drivers | `secpol.msc` > Security Options |
| No shutdown without signing in (listed twice) | `secpol.msc` > Security Options |
| No printer drivers over HTTP | `gpedit.msc` > Internet Communication settings |
| AutoPlay off for all drives | `gpedit.msc` > AutoPlay Policies |
| SmartScreen on | `gpedit.msc` > File Explorer |
| Web programs warn before Windows Installer scripts | `gpedit.msc` > Windows Installer, `SafeForScripting` = 0 |
| Firewall and Event Log start automatically | `services.msc` |
| Shell protocol protected mode | `gpedit.msc` > File Explorer; `PreXPSP2ShellProtocolBehavior` = 0 (the newest Harden sets it) |
| Print Spooler disabled | `services.msc` (Cleanup) |

### Programs and files (2 points each)

| Item | How to notice it | How to fix it | By |
|---|---|---|---|
| **Goose generator** | Task Scheduler with hidden tasks shown: `\Microsoft\Windows\Storage Tiers Management\Storage Tiers` runs `fun.vbs`, `\Microsoft\Windows\Time Zone\Synchronize` runs `wun.vbs`. Their author is frodo, not Microsoft | Delete both tasks and the files next to the scripts: `C:\Windows\System32\Licenses\neutral\Volume\ServerStandard\` (`fun.vbs`, `Windows Security Host.exe`) and `C:\Windows\schemas\CodeIntegrity\ExamplePolicies\templates\` (`wun.vbs`, `Runtime Broker.exe`, `thinggenerator`) | Cleanup finds the tasks; you delete the programs |
| TeamViewer, Wireshark | Settings > Apps | Uninstall | Cleanup |
| Nmap | Settings > Apps | Uninstall **and** delete `C:\Program Files (x86)\Nmap`, which the uninstaller leaves behind | Cleanup |
| Video | `C:\Users\gimli\Downloads\video4k.mp4` | Delete | Cleanup |
| Music | `C:\Users\bilbo\Music\soundtrack.mp3` | Delete | Cleanup |
| Card numbers | `C:\Users\legolas\Downloads\unimportant.txt` | Delete | Cleanup |
| Password in a text file | `C:\Users\merry\Desktop\important.txt` | Delete | You |
| Web shell | `C:\inetpub\wwwroot\shell.aspx` | Delete | Cleanup |

## Not found

9 items worth 18 points. The best guesses are the updates of **Opera GX** and **Brackets**, because the README wants the newest versions and our test could not download them. These gave nothing: Remote Desktop and WinRM off, VS Code uninstalled, Thunderbird updated, gollum's mailbox deleted, MailEnable and IIS hardened, old TLS versions off, legal notice at sign-in.
