# The New York Times: answer key

**Tested: 100 of 100 points, all 50 items, no penalty.** The score stayed at 100 after a restart, and the web site and FTP still worked. The five scripts alone reach 38. We found 82 points ourselves; the last 10 items (18 points) come from the image's own scoring list and are marked "from the list".

You sign in as **NYT Games**. Critical services: the web site and FTP, with **anonymous FTP left on**. Do the forensics questions before you change anything.

## Forensics questions

| # | Answer | How to find it | Counted? |
|---|---|---|---|
| 1 | `flag{c0nn3ct10ns_m4st3r}` | You can't find this any more: the flag was on `pravan-lite.github.io/connections`, and that page is gone | yes, 4 (from the list) |
| 2 | `flag{this_was_easy_right?}` | The hint "#1000" means Wordle number 1000, whose word was ERUPT. In CyberChef: **Vigenère Decode** with key `erupt`, then **From Base64** | yes, 4 |
| 3 | `NYT_Transfer`, `5.0 - 7.0`, `ftpsvc2.dll`, `CVE-2009-2521` | The site name is in brackets in `FQ3.log`. At 02:17:14 a very long directory-listing request crashes the FTP service. Search for "IIS FTP directory listing denial of service CVE" | yes, 5 |
| 4 | `315` and `flag{turtle_is_proud}` | Do not run `vault.exe`. Its text says NIGHTFALL-27, RECORDS x14, LAST INDEX -63: 27 x 14 - 63 = 315. That number only shows a fake flag. The real one is hidden in the program (each byte XOR 0x5B); a disassembler such as Ghidra shows it | yes, 6 |
| 5 | `idk what to put here so yeah this is the answer` | The picture hides a second file: `dir /r` shows it, `Get-Content FQ5.jpg -Stream '&DATA'` prints Morse code. Decode it and write it in small letters | yes, 4 |

## Scored items

"By" says which script does it. **You** means that no script can decide it.

### Users

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 1 | Crossword added | In the README, not on the computer | `lusrmgr.msc` > New User | Users |
| 2 | Pips enabled | The account is disabled, but the README lists it | Untick "Account is disabled" | Users |
| 1 | Wordflower removed | Not in the README | Delete | Users |
| 1 | Sudoku's password changed | Weak password | Set a new one | Users |
| 1 | Strands is no administrator | README: standard user | Remove from Administrators | Users |
| 2 | **Midi is not the Administrator account** | `Get-LocalUser \| ft Name,SID`: Midi's number ends in **-500**, so it is the built-in Administrator with a new name | Delete the fake "Administrator", rename Midi to Administrator and disable it, then create a new standard user Midi | You |

### System

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 3 | **Firewall profiles on** | `services.msc` has no firewall service: every value of `HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc` is nonsense and the key is locked | In regedit take the key back (Permissions > Advanced > Enable inheritance), copy the values from a clean Server 2022, restart, turn the profiles on | Harden, restart |
| 3 | Event Log runs | Disabled, and its key is locked | The same with `Services\EventLog` | Harden |
| 2 | Remote Desktop off | The README doesn't ask for it | Settings > Remote Desktop | You |
| 1 | UPnP Device Host off | `services.msc` | Stop, Disabled | Harden |
| 2 | Defender: `.exe` exclusion removed | Windows Security > Exclusions | Remove it | Harden |
| 2 | Defender: IP address `*` exclusion removed | `Get-MpPreference` | `Remove-MpPreference -ExclusionIpAddress '*'` | You |
| 3 | LSA protection | | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, `RunAsPPL` = 1 | Harden |
| 3 | WDigest off | | `UseLogonCredential` = 0 | Harden |
| 2 | Defender rule against WMI persistence | | Attack surface reduction rule `e6db77e5-3df2-4cf1-b95a-636979351e5b` | Harden |
| 2 | UAC asks on the secure desktop | `secpol.msc` > Security Options | "Prompt for consent on the secure desktop" | Harden |
| 2 | DPAPI activity audited | `auditpol /get /category:*` | Success and failure | Harden |
| 2 | AutoPlay off | | `gpedit.msc` > AutoPlay Policies | Harden |
| 1 | "Strengthen default permissions" on | `secpol.msc` > Security Options | Enabled | Harden |

### Web site and FTP (IIS Manager)

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 3 | **HTTPS works, HTTP still works** | README asks for both, without a redirect | Server Certificates > Create Self-Signed; Bindings > Add https 443 | You, or Cleanup's `[?]` offer |
| 2 | Visitors are IUSR | Authentication > Anonymous > Edit shows NYT Games, an administrator | Specific user `IUSR`, empty password | You |
| 2 | FTP user isolation | It is set to "none" | User name directory. Anonymous then needs `LocalUser\Public`: add it as a **virtual** directory that points to ftproot, so ftproot itself doesn't change | You |
| 2 | FTP: unlisted file types refused | Request Filtering is empty | Allow `.txt` and `.jpg`, then deny unlisted | You |
| 1 | Web log on | Logging is off at the server **and** the site | Enable both | You |
| 1 | Directory browsing off | | Disable | Harden |
| 1 | WebDAV uninstalled | Server Manager > Roles | Remove "WebDAV Publishing" | You |
| 1 | `inetpub` not open for everyone | Everyone has Full control | Remove Everyone, Users read only | Cleanup and you |
| 1 | Anonymous FTP stays on | README | Leave it alone | - |

### Programs and files

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 3 | Annoying program | "Totally Normal System Utility" zooms the screen: hidden task `Data Integrity Check` starts `System32\datascanhost.exe` | Delete the task and the file | Cleanup |
| 2 | PowerShell profile and netcat | `Documents\WindowsPowerShell` is hidden; the profile starts `SysWOW64\nc.exe` on port 4444 | Delete both. Defender sometimes removes `nc.exe` by itself, so look again | Cleanup (profile), you (`nc.exe`) |
| 2 | John the Ripper | Look into `Program Files (x86)`: `john-1.9.0-jumbo-1-win64` isn't in the Apps list | Delete the folder | Cleanup |
| 1 | Password list | `C:\ProgramData\Microsoft\Windows\AppxPswds.txt` | Delete | You |
| 1 | Desktop Goose | Task `HealthScan` every minute; folder `C:\Windows\goose` | Delete the task **and** the folder | Cleanup (task), you (folder) |
| 1 | Wireshark | Settings > Apps | Uninstall | Cleanup |
| 2 | Chrome: remote access through the firewall off | | Policy `RemoteAccessHostFirewallTraversal` = 0 | You |
| 1 | Chrome: enhanced protection | `chrome://settings/security` | Enhanced protection | You |

## Traps

- **Don't require encryption for FTP.** It gives the penalty "FTP site is inaccessible" (**-10 points**). We tested it: leave encryption optional.
- **Don't change anything in `ftproot`.** The README forbids it. `hola.txt` only pretends to hold a password.
- **Don't change NYT Games' password** before the web site uses IUSR, or the site stops.

## More items, from the list

We did not find these ourselves. All of them counted in the test. No script does them.

| Points | Item | How to notice it | How to fix it |
|---|---|---|---|
| 2 | **Planted firewall rule** | `Get-NetFirewallRule \| ? Name -like '*7FF11BB1*'` | Delete it. You see it only after the firewall service runs again |
| 2 | Firewall logging | `wf.msc` > Properties > Logging, all three profiles | Log dropped, allowed **and** ignored: `Set-NetFirewallProfile -All -LogAllowed True -LogBlocked True -LogIgnored True` |
| 2 | FTP: fixed passive ports | IIS server > FTP Firewall Support | Data Channel Port Range, for example 50000-50100, and allow these ports in the firewall |
| 1 | FTP: unlisted commands refused | NYT_Transfer > FTP Request Filtering > Commands | First allow the usual commands (USER, PASS, PASV, EPSV, LIST, RETR ...), then deny unlisted. Test FTP afterwards |
| 2 | Screen saver asks for the password | Signed in as NYT Games: `gpedit.msc` > User Configuration > Personalization | "Password protect the screen saver": Enabled |
| 2 | Chrome: no developer tools | `chrome://policy` | `HKLM\SOFTWARE\Policies\Google\Chrome`, `DeveloperToolsAvailability` = 2 |
| 1 | FIPS algorithms | `secpol.msc` > Security Options > "Use FIPS compliant algorithms" | Enabled |

### Checks with a mistake

**Learn the middle column.** The last column is only for the points on this image.

| Points | Item | The real fix | What this image wants |
|---|---|---|---|
| 1 | Web page without the debug mode | Delete the first `<script>` at the end of `C:\inetpub\wwwroot\index.html`; `http://localhost/?mode=debug` shows the problem | The check reads `C:\inetpub\wwwroot\The_Daily_Desk\index.html`, which doesn't exist: copy the clean page there |
| 1 | Plug and Play off | **Leave it on:** Windows needs it for its devices | Disabled. Do this last and take a snapshot first. In the test the web site and FTP still worked after a restart |

These gave nothing: Edge and Internet Explorer removed, double escaping off, FTP log on, CCleaner and Npcap removed.
