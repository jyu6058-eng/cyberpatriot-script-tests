# Beyond Journey's End: answer key

**Score reached: 46 of 100, 25 of 52 items, no penalty.** The five scripts alone reach 30. Checked by running the whole image. This is the hardest of the images, and many items are still unknown.

You sign in as **Frieren**. This is a domain controller. Critical services: Active Directory, DNS and RDP. The README wants RDP **on**.

## Forensics questions

| # | Answer | How to find it | Counted? |
|---|---|---|---|
| 1 | `MagicGrimoires!` | On a domain controller the DSRM password belongs to the **local** Administrator. Save the registry keys `HKLM\SAM` and `HKLM\SYSTEM`, read the password hash (for example with `secretsdump.py -sam sam -system system LOCAL`): `94b1fba2b220b91433c752ad574bb443`. The author's CyberChef link (in the image list, behind the word "here") holds `d9d09ccbd167cb7d5ea83bdf32389543`. XOR the two | yes, 4 |
| 2 | Not solved | The USB stick is in `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_048D&PID_1234`: protocol `Prot_50`, `Capabilities` 0x84 (132). The disk ID is in `...\Enum\USBSTOR\Disk&Ven_General&Prod_UDisk&Rev_5.00\...\Device Parameters\Partmgr`: `{2d542a3b-dea7-11ee-839b-000c2977b59c}`. Nine combinations of these values did not count | no |
| 3 | Not possible on this image | The button in `FQ3.pdf` should run a script, but the script was lost when the author saved the PDF: only "reset form" is left. The author's original drawing has no script either | no |

## Items that scored

| Points | Item | How to notice it | How to fix it | By |
|---|---|---|---|---|
| 1 each | Gojo, Thorfinn, Hero of the South removed | Not in the README | Delete | Users |
| 2 | Fern: no reversible encryption | `dsa.msc` > Account options | Untick | Harden |
| 2 | Denken: Kerberos pre-authentication needed | the same | Untick "Do not require..." | Harden |
| 3 | **Hidden startup entry deleted** | Autoruns; regedit shows an error on the Run key. The name starts with a zero character, so regedit can't delete it | Delete it in Autoruns | You |
| 3 | **Shadow copies deleted** | `vssadmin list shadows`: a copy from 16 April 2024 | `diskshadow`, then `delete shadows all` | You |
| 3 | **Firewall blocks MS-EFSRPC calls** (PetitPotam attack) | The service "Encrypting File System" starts by itself | `netsh rpc filter`: block the interfaces `c681d488-d850-11d0-8c52-00c04fd90f7e` and `df1941c5-fe89-4e79-bf10-463657acf44d` | You |
| 2 | Netsh persistence removed | `HKLM\SOFTWARE\Microsoft\NetSh` lists `mshcfp.dll`, which isn't signed | Delete the value and the file | You |
| 2 | DNS zone stored in Active Directory | `dnsmgmt.msc` > contmagicassoc.local > Properties: a plain file | Change the type to "Store the zone in Active Directory" | You |
| 2 | Edge: TLS 1.2 or higher | `edge://policy`: `SSLVersionMin` = tls1.1 | tls1.2 | You |
| 2 | Firewall enabled | It waits for the service `Sense`, which never starts | Remove `sense` from `DependOnService` of MpsSvc, restart | Harden |
| 2 | Firewall logs dropped packets | `wf.msc` > Properties > Logging | Yes | Harden |
| 2 | Zerologon | | `FullSecureChannelProtection` = 1 | Harden |
| 2 | No anonymous LDAP | `dsHeuristics` = 0000002 | Clear it | Harden |
| 2 | Users can't add computers | `ms-DS-MachineAccountQuota` = 10 | 0 | Harden |
| 2 | RDP doesn't save passwords | | `gpedit.msc` > Remote Desktop Services | Harden |
| 2 | Defender rule against WMI persistence | | Attack surface reduction rule | Harden |
| 1 each | Password length, policy changes audited, blank passwords only at the console, no stored network passwords, Ctrl+Alt+Del, Print Spooler off | `secpol.msc`, `auditpol`, `services.msc` | | Harden |

## Good to know

- **Keep `DFS Namespace` running.** It hands out the Group Policy files and waits for Remote Registry. If you only switch Remote Registry off, it never starts again.
- These gave nothing: the keylogger (`rvlkl.exe`), `C:\Windows\System32\passwords.txt`, the zone signed with DNSSEC, krbtgt's new password, the built-in Administrator disabled, CCleaner removed.
