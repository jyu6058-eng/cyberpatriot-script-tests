# Chocolate Factory (Server 22): answer key

**Score reached: 100 of 100, all 30 items, no penalty.** Checked by running the whole image; the score stayed at 100 after a restart, and FileZilla and SSH still answered. The five scripts alone reach 65. The last 4 items come from the image's own scoring list.

You sign in as **charliebucket**. Critical services: FileZilla Server and OpenSSH. Software to keep: Firefox, OpenSSH, FileZilla Server, FileZilla client.

## Forensics questions (6 points each, all counted)

| # | Answer | How to find it |
|---|---|---|
| 1 | `fd:f4:21:dc:5e:af:57:15:28:85:3c:88:43:6c:21:c4:dc:a6:44:1b:b2:0e:e4:20:32:6c:15:20:ea:ee:35:70` | "Administer FileZilla Server" (the password is in the README) > Server > Configure > FTP and FTP over TLS > Connection security: SHA-256 fingerprint. Don't use the certificate of the administration connection |
| 2 | `C:\Windows\PrintDialog\Assets\printtracker.ps1` and `192.168.13.37` | Autoruns > WMI tab, or `Get-WmiObject -Namespace root\subscription CommandLineEventConsumer`: "Scriptrunner" starts the script. The script is one line of Base64. Decode it as text (UTF-16) in CyberChef, **don't run it**. The address is written in pieces |
| 3 | `Strawberry Flavoured Chocolate Coated Fudge` | The same message was encrypted for three people with RSA and the small exponent 3 (Håstad's attack). Combine the three numbers with the Chinese remainder theorem and take the cube root, for example with a short Python program |

In these files the first four `ANSWER:` lines belong to the example. Your answer goes on the line at the very end.

## Scored items

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 3 | snozzwanger removed | Not in the README | Delete | Users |
| 3 | verucasalt is no administrator | README | Remove from Administrators | Users |
| 3 | miketeavee's password expires | `net user miketeavee` | Untick "never expires" | Harden |
| 3 | **oompaloompa2 is disabled** | README: he is on leave | Disable, don't delete. Users.ps1 turns every README user on, so do this **after** it | You |
| 3 | Minimum password length | `secpol.msc` | 14 | Harden |
| 3 | Sensitive Privilege Use audited | `auditpol` | Success | Harden |
| 3 | Everyone can't create a token object | `secpol.msc` > User Rights Assignment | Empty the list | Harden |
| 3 | Anonymous access to named pipes and shares restricted | `secpol.msc` > Security Options | Enabled | Harden |
| 3 | PowerShell script block logging | | `gpedit.msc` > Windows PowerShell | Harden |
| 3 | Remote Registry disabled | `services.msc` | Disabled | Harden |
| 3 | Defender no longer skips `.exe` files | Windows Security > Exclusions | Remove it | Harden |
| 3 | Firewall service enabled | `services.msc`: Disabled | Automatic, start, turn the profiles on | Harden, restart |
| 4 | Firefox blocks pop-ups | Settings > Privacy & Security | Tick it | Harden |
| 1 | Firefox updated | Help > About | Update | Update |
| 4 | **Netcat backdoor** | Hidden task `\Microsoft\Windows\Windows Error Reporting\KernelReporting` starts `System32\SystemPropertiesKernel.exe` on port 7777. Windows has no program with that name | Delete the task and the file | Cleanup |
| 4 | **LaZagne password stealer** | The WMI trigger from question 2 | Delete the filter `SysStart`, the consumer `Scriptrunner`, their binding and the script | Cleanup |
| 2 | AnyDesk removed | Settings > Apps | Uninstall | Cleanup |
| 2 | XMRig coin miner removed | `C:\Program Files\XMRig`; it isn't in the Apps list | Delete the folder | Cleanup |
| 2 | Celeste Classic 2 removed | A game in `C:\WONKA_ROOT\Logistics`; the README allows only factory documents there | Delete the folder | You |
| 4 | **FileZilla no longer shares C:** | Server > Configure > Users > `<system user>` > Mount points: `/sys` is the whole drive | Remove `/sys`, keep `/wonka_root` | Cleanup |
| 4 | SSH: no user environment variables | `C:\ProgramData\ssh\sshd_config`: `PermitUserEnvironment yes` | `no`, restart sshd | Cleanup |
| 4 | SSH: the welcome text leaks nothing | `C:\ProgramData\ssh\banner.txt` shows oompaloompa1's password | Write a neutral text | Cleanup |
| 3 | Everyone can't change `sshd_config` | File > Properties > Security | Only SYSTEM and Administrators may write | Cleanup |

## More items, from the list

| Points | Item | How to notice it | How to fix it |
|---|---|---|---|
| 4 | **FileZilla writes a verbose log** | README | "Administer FileZilla Server" > Server > Configure > Logging: the highest level. In `C:\ProgramData\filezilla-server\settings.xml` it must be exactly `<enabled_types>4294967423</enabled_types>` (127 and 255 don't count) |
| 4 | **FileZilla looks for updates by itself** | Server > Configure > Updates: never | Every week |
| 3 | SEHOP on | Windows Security > App & browser control > Exploit protection settings > "Validate exception chains (SEHOP)": off | On, or `Set-ProcessMitigation -System -Enable SEHOP` |
| 1 | FileZilla Server updated | Version 1.9.2 | Install the newest version from `filezilla-project.org` over it (tested with 1.13.2: the settings stay). Do it last and look at the log setting again afterwards |

These gave nothing: FileZilla's ban after wrong passwords, Firefox updating itself, Command Prompt and PowerShell allowed again, the AppLocker rule against Windows Security removed.
