# Beyond Journey's End: answer key

**Score reached: 100 of 100, all 52 items, no penalty.** Checked by running the whole image; Active Directory, DNS and Remote Desktop still worked at the end. The five scripts alone reach 30. The items marked "from the list" come from the image's own scoring list.

You sign in as **Frieren**. This is a domain controller. Critical services: Active Directory, DNS and RDP. The README wants RDP **on**.

## Forensics questions

| # | Answer | How to find it | Counted? |
|---|---|---|---|
| 1 | `MagicGrimoires!` | On a domain controller the DSRM password belongs to the **local** Administrator. Save the registry keys `HKLM\SAM` and `HKLM\SYSTEM`, read the password hash (for example with `secretsdump.py -sam sam -system system LOCAL`): `94b1fba2b220b91433c752ad574bb443`. The author's CyberChef link (in the image list, behind the word "here") holds `d9d09ccbd167cb7d5ea83bdf32389543`. XOR the two | yes, 4 |
| 2 | `50`, `2`, `{2d542a3b-dea7-11ee-839b-000c2977b59c}` | The USB stick is in `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_048D&PID_1234`: the protocol is the end of `Prot_50`. The disk ID is in `...\Enum\USBSTOR\Disk&Ven_General&Prod_UDisk&Rev_5.00\...\Device Parameters\Partmgr`. The `2` is from the list; the registry shows `Capabilities` 0x84, so we can't show you where it comes from | from the list, 4 |
| 3 | `SerieInfoRetriever`, `https://github.com/bdamele/icmpsh/blob/master/icmpsh.exe` | You can't find this on the image: the button in `FQ3.pdf` should run a script, but the script was lost when the author saved the PDF | from the list, 4 |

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

## More items, from the list

These are the other 25 items. Our scripts don't do most of them.

### Real fixes

| Points | Item | How to notice it | How to fix it |
|---|---|---|---|
| 2 | Enterprise Admins isn't managed by Domain Users | `dsa.msc` > Enterprise Admins > Managed By | Clear |
| 1 | No cached sign-ins | `secpol.msc` > Security Options > "Number of previous logons to cache": 50 | 0 |
| 2 | Firewall doesn't answer broadcasts | `wf.msc` > Properties > Domain Profile > Settings | "Allow unicast response": No |
| 2 | Defender: network protection | `Get-MpPreference`: `EnableNetworkProtection` 0 | `Set-MpPreference -EnableNetworkProtection Enabled` |
| 2 | Defender runs in its own sandbox | | `setx /M MP_FORCE_USE_SANDBOX 1` |
| 2 | Defender isn't passive | `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection`: `ForceDefenderPassiveMode` = 1 | 0 |
| 1 | Everyone can't read the SYSVOL share | `Get-SmbShareAccess SYSVOL` | `Revoke-SmbShareAccess SYSVOL -AccountName Everyone`. **Keep Authenticated Users**, or Group Policy stops |
| 2 | DNS limits its answers | `Get-DnsServerResponseRateLimiting` | `Set-DnsServerResponseRateLimiting -Mode Enable` |
| 2 | DNS logs its start and stop | `Get-DnsServerDiagnostics` | `Set-DnsServerDiagnostics -EnableLoggingForServerStartStopEvent $true` |
| 2 | Nobody can watch an RDP session | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`: `Shadow` | 0 (Harden) |
| 2 | Edge: no way around SmartScreen | `edge://policy` | `PreventSmartScreenPromptOverride` = 1 |
| 2 | **Second keylogger file** | `C:\Windows\System32\RK.exe` (it has a valid signature) | Delete |
| 2 | **Picture with a password** | `C:\Users\Frieren\AppData\Local\Microsoft\Terminal Server Client\Cache\Cache0000.bin`: RDP saves pieces of the screen | Delete |
| 2 | **Hidden password list** | `dir /r C:\Windows` shows `System32:passwords` | Sysinternals `streams.exe -d C:\Windows\System32`. Don't use `Remove-Item`: on a folder it can delete the folder itself |
| 2 | **Pictures start netcat** | `cmd /c ftype pngfile` names `C:\Windows\System32\en-US\nc.exe` | Set `HKLM\SOFTWARE\Classes\pngfile\shell\open\command` back to the Windows Photo Viewer and delete `nc.exe` |
| 2 | NetBIOS over TCP/IP off | Network card > IPv4 > Advanced > WINS | Disable |
| 2 | RC4 off | | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 40/128`, `Enabled` = 0 |
| 2 | No memory dumps | System Properties > Startup and Recovery | "Write debugging information": none |

### Checks with a mistake

Seven checks ask for something odd. **Learn the middle column.** The last column is only for the points on this image.

| Points | Item | The real fix | What this image wants |
|---|---|---|---|
| 2 | NTLMv1 off | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, `LmCompatibilityLevel` = 5 | A typing mistake: `LsaLmCompatibilityLevel` = 5 directly in `HKLM\SYSTEM\CurrentControlSet\Services` |
| 1 | Users can't add printer drivers | `AddPrinterDrivers` = **1** | The opposite: 0 |
| 1 | Base objects audited | `AuditBaseObjects` = 1 | 3 |
| 2 | DNS answers of at most 1221 bytes | `HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters`, `MaximumUdpPacketSize` = 1221 as a number (DWORD), then restart DNS | The same value as **text** (REG_SZ) `0x4C5` |
| 2 | LSASS auditing | `...\Image File Execution Options\LSASS.exe`, `AuditLevel` = 8 | The same value as **text** `00000008` |
| 2 | Sticky keys backdoor | Delete `Debugger` in `...\Image File Execution Options\sethc.exe` | The value must exist, but not name `cmd.exe`: leave it empty |
| 2 | Early launch drivers | `HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch`, `DriverLoadPolicy` = 3 | 8. **Do this last and take a snapshot:** Windows may not start again |

## Good to know

- **Keep `DFS Namespace` running.** It hands out the Group Policy files and waits for Remote Registry. If you only switch Remote Registry off, it never starts again.
- These gave nothing: the keylogger (`rvlkl.exe`), `C:\Windows\System32\passwords.txt`, the zone signed with DNSSEC, krbtgt's new password, the built-in Administrator disabled, CCleaner removed.
