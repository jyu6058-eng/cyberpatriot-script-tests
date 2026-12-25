# Review round: Windows Server 2022 scripts and the README reader

For the team and for the other bots that build Server 2022 tools (codex, Carbon, Neon). It records what was
decided in this round and why, the peer claims we checked, the README interface we share, what was left alone
on purpose, and what still has to be tested on a Server 2022 practice image.

- Scope: `windows-server\`, `START-HERE.ps1`, `tests\`, the CI workflow, `README.md`. Only Windows Server 2022
  matters now; `windows-10-11\` was not changed in this round (it has separate, uncommitted edits by others).
- Status: round 1 on branch `review-fixes` (a138779); round 2 (section 8: codex's fixtures, qualified names,
  the `-CriticalService` CI step) on the pull request "Server 2022: read the README automatically, plus review
  fixes". The CI result of that pull request is in its checks.
- Rule used for every decision: do not break a README critical service or an authorized user (the scoring engine
  takes points off for that), keep the scored competition defaults, and fail closed when unsure.

## 1. Decisions and why (one line each, by file)

### windows-server/Read-Readme.ps1 (new)

- Reads the README itself, read-only, with the shared interface in section 3. Why: the owner asked for scripts that read the README instead of students retyping the lists.
- Uses the same list rules as Users.ps1 (headers, "(you)", password lines, notes, 3-word limit), plus the extra rules below. Why: both must read a list the same way.
- Looks where `images\inject.py` looks: every Desktop (OneDrive too), the Public Desktop, `C:\aeacus`, `C:\CyberPatriot`. Why: that search found the README on 11 community practice images.
- Never treats its own `readme-parsed-users.txt` or START-HERE's pasted `README-users.txt` as a README. Why: a stale copy must never win.
- Reads a web README only with `-AllowOnline`: HTTPS only, no credentials, no redirects, 20 s, 2 MB, TLS 1.2, `-UseBasicParsing`, no `-OutFile`, nothing saved or run. Why: real CCS images put a `.url` to a web page on the Desktop, but a student must agree before anything goes online.
- Refuses `http://` (exit 3, with the save-as-.html hint) and any link with `user:password@` (hidden in all output). Why: no credentials, no cleartext.
- Fails closed: no "Authorized Administrators" header, no admins, README files that disagree, or any redirect gives exit 2; nothing found or web page not read gives exit 3. Why: a wrong list can make Users.ps1 offer to delete authorized users.
- Deletes old results first and writes new ones only on success; a folder where a result file should be stops it (exit 2). Why: a failed run must never leave an old list behind, and must not hang on a prompt.
- Maps critical services to Harden's names (RDP SMB IIS FTP DNS DHCP AD Print SSH SQL WinRM SNMP SMTP); mail is `SMTP`, not `Mail`. Why: START-HERE passes them straight to Harden.
- Marks services under a "Critical Services" heading as `listed` and service words elsewhere as `mentioned`. Why: a word in the scenario text is not proof; a human must confirm it.
- Ends a list at a heading, a known section title, or a blank line not followed by a single name; a "(" note stops after 3 lines. Why: a missing ")" must not swallow the rest of the list.
- Cuts `DOMAIN\name` and `name@domain` to the logon name, with a warning. Why: Users.ps1 compares logon names and would otherwise offer to delete that account.
- Drops any name containing a password word (`\bpass(word|wd)|\b(pwd|pw|secret)\b`) and never echoes an ignored line that has `:`, `=` or password-like text in it. Why: never write a password (see section 5 for the cases that still slip through).
- Writes the JSON as UTF-8 without BOM and the list file as UTF-8 with BOM. Why: the JSON standard; PS 5.1 needs the BOM to read non-ASCII names.
- Warns when the name marked "(you)" is not the account running the script. Why: wrong README or wrong account.
- Never writes under `C:\Users\Public`. Why: every user can read it.
- Dot-sourcing it only defines its functions. Why: START-HERE and the tests reuse them without running it.

### windows-server/Users.ps1

- New `-Readme <file|auto>` (own parameter set, so not with `-ListFile`) and `-AllowOnline` (only with `-Readme`). Why: Users reads the README itself; without `-AllowOnline` it could never read a competition web README.
- Runs Read-Readme fresh every time, into a new private temp folder, and stops with "Nothing was changed" on any non-zero exit. Why: no stale or half-read list is ever used.
- Passwords now come from `RandomNumberGenerator` (rejection sampling), 16 characters, never containing the account name (claim n8). Why: `Get-Random` can be seeded; this meets Harden's 14-character complexity policy.
- New opt-in `-DisableInstead`; deleting stays the default and still asks y/N (n8). Why: CyberPatriot scores removal.
- The password file is created in one step with a protected ACL (Administrators, SYSTEM, you), falls back to `C:\ProgramData\CP-Private-*`, never Public; no password is set if it cannot be made (pwfile). Why: the file holds every new password.
- System32 first in PATH and the module path; usage lines use `-NoProfile` (path). Why: hostile images plant a fake `net.exe`, modules or a profile.
- Failed deletes, creates, resets and group removals are now reported as FAILED. Why: a failed delete used to hide an unauthorized admin from the admin check.
- An authorized user taken out of Administrators is now really put back into Users. Why: the old call could never work.
- Stops before any change if the account list cannot be read (for example ADWS stopped on a DC). Why: otherwise every README user looked missing.
- Reads Administrators through ADSI when an orphaned SID breaks `Get-LocalGroupMember`. Why: common on images; unauthorized admins were silently skipped.
- Warns before deleting an account that runs a service; `-ResetPasswords` skips such accounts. Why: a README service would stop at its next start.

### windows-server/Harden.ps1

- New `-CriticalService` (`[string[]]`, no ValidateSet, split on `,` and `;`, mapped by name rules such as "Remote Desktop" -> RDP). Why: START-HERE may hand it one string; a ValidateSet would reject that.
- An unknown service name stops Harden with exit 1 before the backup or any change; `PositionalBinding = $false`. Why: fail closed; a stray word can never become a service.
- A critical service, its extra services and everything they depend on are never stopped or disabled. Why: breaking a README critical service costs points.
- Settings skipped per service, each printed as `kept for README critical service X`: SMB encryption (SMB); WinRM service-side Basic/unencrypted/RunAs and, on a member server, FilterAdministratorToken/LATFP (WinRM); "Lock pages in memory"/"Perform volume maintenance tasks" (SQL); RDP logon right in domain GPOs (RDP). Why: these are the settings that break those services.
- Before it turns the firewall on, it enables the service's own disabled built-in inbound rules; it never creates rules. Why: keep the service reachable without opening anything new.
- Critical services are only reported at start and end (red if not running), never started. Why: starting a service is a README decision.
- New `-SkipDomainGpo` (DC only): domain GPO file edits and the default GPOs' status/links/WMI filter/permission repairs only report. Why: some READMEs forbid Group Policy changes; those repairs change which policy every computer gets.
- Copies each domain GPO's files to `<backup>\domain-GPOs\<GPO id>` before its first write; a failed copy leaves that GPO unchanged. Why: a domain GPO edit affects every computer and needs an undo.
- New opt-in `-Production` for claims c1, c2, c4, c7, n2; the competition defaults are unchanged. Why: those defaults are scored and asserted by `verify.ps1`.
- System32 first in PATH (and the module path in 5.1); usage lines use `-NoProfile` (path). Why: planted tools and modules.
- Backup folder: protected ACL, `C:\ProgramData` fallback, random suffix if the name exists, 26 registry keys plus Defender and SMB settings; Winlogon is not exported (pwfile, n5). Why: Public was readable by everyone; Winlogon can hold DefaultPassword.
- `Set-Reg` also compares the value type; the DC GptTmpl compare checks the type code (n3). Why: a planted REG_SZ "1" passed as correct.
- `Read-PolEntries` bounds-checks every entry and leaves a damaged `Registry.pol` alone; planted `**del.`/`**delvals.`/`**DeleteValues` entries for values Harden sets are dropped (n4). Why: the old parser silently truncated the file.
- Appends a missing `Version=` line and handles a missing GPT.INI (c5). Why: one bad GPO aborted every GPO after it.
- Netsh helper check and Chrome paths no longer assume `C:` (n6). Why: Windows can live on another drive.
- Defender exclusions by bare name or wildcard are left for review; an unsigned program excluded by full path is still removed (n7). Why: a bare name cannot be signature-checked.
- AlwaysInstallElevated and SaveZoneInformation are fixed in other loaded user hives, only where already set (c6). Why: planted per-user values.
- Accounts that a service or scheduled task runs as keep "password never expires", with a note (c3). Why: an image built months ago would expire that password at once and stop the service.
- On a DC, logon-right cleaning only in Default Domain Controllers Policy and GPOs linked to the Domain Controllers OU; the scoring engine's AD account is never removed; non-PDC warning (n1). Why: other GPOs reach member computers.
- PSExec/WMI and prevalence ASR rules added in Audit mode only (c8). Why: Block can break admin tools; Audit only logs.
- EnableMDNS=0, block at first sight (own step, only when off), WebClient in the `-KeepServices` list, CWDIllegalInDllSearch=2 (n12, n13). Why: low-risk hardening.
- `gpupdate` answers N to its hidden log-off prompt. Why: it could hang Harden at the end.

### windows-server/Audit.ps1

- Plain-text passwords (DefaultPassword, GPP cpassword, SYSVOL script lines, and passwords inside other lines) are always shown on screen but hidden in the saved report by default; `-ShowPasswordsInReport` keeps them (n9). Why: a password file left on the Desktop is itself a leak, and CI reads the console. The checker preferred plaintext by default (START-HERE clears the screen; Harden deletes DefaultPassword); the integration kept masking and README.md now tells students to write a needed password down before pressing Enter.
- The report gets a protected ACL; with no Desktop it goes to the script folder or TEMP, never Public (n9). Why: Public is readable by everyone.
- Built-in groups and the DCSync allowlist are matched by SID; listeners are grouped by port and process (n10). Why: localized images, a look-alike group name bypass, and a hidden second listener.
- ADCS: ESC2, ESC3, ESC7 and ESC8 (`[?]`) added; CA registry checks also run on a member-server CA; ESC8 `sslFlags` uses an exact token match (n11). Why: those were missing or wrong.
- System32 first in PATH and `.EXE` in PATHEXT for its own process; the machine PATH is only reported (path). Why: planted tools; the CI PATH-hijack check still sees the planted value.

### START-HERE.ps1

- New menu R (servers only) runs Read-Readme in its own `powershell.exe` and writes to the Desktop. Why: one place to read and check the README.
- Asks `Allow reading it from the internet? [y/N]` (default no) only when a README shortcut points to a web page. Why: online only with a yes.
- Uses the result only after `Did you check the lists above against the README, and are they right? [y/N]` (default no). Why: a human checks every parsed list.
- Listed services default to yes, mentioned ones to no; only names Harden knows are passed. Why: mentioned is not proof.
- A new R clears the previous README and critical services first. Why: a failed read never leaves an old one in use.
- After R, menu 2 and 3 run `Users.ps1 -Readme` (Users reads the README again itself); menu 4 and 5 pass `-CriticalService`. Why: no stale copies between steps.
- Passes `-CriticalService` through `-Command`, and reads Harden's param block first; an older Harden without the switch gets a warning. Why: `-File` hands `RDP,DNS` over as one string.
- On a DC, Harden apply asks whether to fix the domain GPOs; n adds `-SkipDomainGpo`, and the question says what that skips. Why: those fixes are scored, so yes is the default.
- The optional-switch prompt offers only on/off switches, minus the ones the menu sets itself. Why: value parameters come from menu R.

### tests/

- `tests\test-readme.ps1` (new): 196 offline checks of Read-Readme on `tests\readme-samples\` (CCS HTML, aeacus HTML, UTF-16 LE, plain list, the CI trap list, no admin header, file `.url`, admin listed twice, DC README, web `.url`), plus `.lnk`, UNC and missing-file cases. Web rules are tested with a fake `Invoke-WebRequest`. Why: no network, safe on any computer.
- `tests\readme-samples\` is stored byte for byte (`-text`). Why: line endings and the UTF-16 file are part of the test.

### .github/workflows/windows-script-test.yml

- Server job: new step runs `tests\test-readme.ps1` and must pass. Why: the reader is tested on every change.
- Server job: new step runs `Users.ps1 -Readme` on `e-ci-trap-list.txt` as a dry run, compares `tests\snapshot.ps1` before and after, and checks that the README was really used (2 admins, 4 users) and that no README password was printed. Why: a run that stopped early would also change nothing.
- Package job: "No script downloads" now allows exactly one thing: `Invoke-WebRequest` inside `Get-WebReadme` in `windows-server\Read-Readme.ps1`, with no `-OutFile`, no credential parameters and no splatting. Anything else still fails (tested against 13 bad variants: other files, other functions, `iwr`, `Invoke-RestMethod`, `-OutFile`, abbreviated `-Cred`, splatting, WebClient). Why: the README page is read into memory, opt-in; nothing is downloaded to disk.

### README.md

- Server 2022 first; new "Reading the README automatically" section; the new switches; Windows 10/11 kept but no longer the focus; the reader's known gaps listed for students. Why: the owner only cares about Server 2022 now.

## 2. Peer-claim verdicts

Claims from the peer review of the published version, checked against the code. "Opt-in switch" means the
competition default stays and the production behaviour is behind a switch.

| File | Claim | Short claim | Verdict | Action |
|---|---|---|---|---|
| Audit.ps1 | n9 | Plain-text passwords (DefaultPassword, GPP cpassword, SYSVOL script lines) saved in the report; report could fall back to the Public Desktop | true | fixed: hidden in the saved report by default (`-ShowPasswordsInReport` keeps them), protected ACL, no Public fallback |
| Audit.ps1 | n10 | Group checks by English name; DCSync allowlist is an unanchored name regex; listeners de-duplicated by port hide a second one | partly | fixed: SIDs, DCSync by SID, listeners by port and process |
| Audit.ps1 | n11 | ADCS checks only ESC1, ESC4, ESC6 (ESC6 only on a DC); ESC8 only a note | true | fixed: ESC2, ESC3, ESC7, ESC8 added; CA registry checks on any CA server |
| Audit.ps1 | path | Windows tools called by bare name (PATH hijack); usage lines without `-NoProfile` | true | fixed |
| Users.ps1 | n8 | Weak `Get-Random` passwords, Public Desktop fallback, accounts deleted straight away | partly | fixed (crypto RNG, fallback) + opt-in switch `-DisableInstead` |
| Users.ps1 | path | `net.exe` by bare name; usage lines without `-NoProfile` | partly | fixed |
| Users.ps1 | pwfile | Password file could land on the Public Desktop, readable by every user | true | fixed |
| Harden.ps1 | path | Tools by bare name; usage lines without `-NoProfile` | true | fixed |
| Harden.ps1 | pwfile | Backup folder falls back to the Public Desktop with an inherited ACL | true | fixed |
| Harden.ps1 | n3 | `Set-Reg` ignores the value type, so a planted REG_SZ "1" passes | true | fixed |
| Harden.ps1 | n4 | `Registry.pol` parser has no bounds checks (silently truncates) and ignores `**del.` directives | true | fixed |
| Harden.ps1 | n5 | Backup too small (6 keys) and falls back to Public | true | fixed: 26 keys plus Defender and SMB settings |
| Harden.ps1 | n6 | Netsh helper check assumes `C:\Windows` | true | fixed |
| Harden.ps1 | n7 | Exclusion removal also hits bare-name and wildcard Defender exclusions | true | fixed: those are left for review |
| Harden.ps1 | c5 | Missing `Version=` in GPT.INI / gpt.ini not handled; a missing GPT.INI aborts the GPO loop | partly | fixed |
| Harden.ps1 | c6 | AlwaysInstallElevated and SaveZoneInformation fixed only in HKLM and the current user | partly | fixed: other loaded hives, where already set |
| Harden.ps1 | c1 | FilterAdministratorToken=1 and LATFP=0 break remote admin with local accounts | true | opt-in switch `-Production` (scored, stays on by default) |
| Harden.ps1 | c2 | SMB encryption without RejectUnencryptedAccess=false locks out old clients; client signing missing | partly (the client-signing part is false) | opt-in switch `-Production` |
| Harden.ps1 | c3 | Removing "password never expires" from service accounts stops their services | true | fixed: kept for service and scheduled-task accounts, with a note |
| Harden.ps1 | c4 | Removing "Lock pages in memory" / "Perform volume maintenance tasks" breaks SQL Server | partly (SQL still starts, only slower) | opt-in switch `-Production` (also skipped with `-CriticalService SQL`) |
| Harden.ps1 | c7 | Full auditing incl. Filtering Platform, LogAllowed and ClearPageFile are heavy for production | true | opt-in switch `-Production` |
| Harden.ps1 | c8 | PSExec/WMI and prevalence ASR rules missing | partly | fixed: added in Audit mode |
| Harden.ps1 | n1 | DC logon-right cleanup strips Users/Domain Users in every GPO, breaking member logons | true | fixed: only GPOs that apply to domain controllers |
| Harden.ps1 | n2 | AUOptions=4 restarts a production server automatically | true | opt-in switch `-Production` (AUOptions 3) |
| Harden.ps1 | n12 | Missing: mDNS, block at first sight, WebClient, WPAD, SCHANNEL, SchUseStrongCrypto, network protection, sandbox, Office macros | partly | fixed: mDNS, block at first sight, WebClient; the rest documented as not done |
| Harden.ps1 | n13 | Missing: CWDIllegalInDllSearch, LogBlocked, ConsentPromptBehaviorUser, Restricted Admin, cloud level | partly | fixed: CWDIllegalInDllSearch=2; the rest already right or disputed, no change |

Second-pass checks of those fixes:

| File | Finding | Action |
|---|---|---|
| Audit.ps1 | Masking by default could cost Forensics answers | discussed; masking stays the default, `-ShowPasswordsInReport` added, README.md warns students (section 1) |
| Audit.ps1 | ESC8 test took `SslNegotiateCert` alone as "HTTPS required" | fixed (exact token match) |
| Audit.ps1 | CA "run Audit there too" hint shows on the CA itself when its host name is over 15 characters | left (information line only) |
| Users.ps1 | One unreadable member class broke the whole ADSI fallback | fixed |
| Users.ps1 | PATH comment claimed "this process only" | fixed (comment) |
| Users.ps1 | Service map ignores the domain part (DOMAIN\bob matches local bob) | left (only a warning, or `-ResetPasswords` skips that account) |
| Users.ps1 | A missing README user is not created if the protected password file cannot be made | left (rare, printed in red; no unrecorded password is ever set) |
| images/guest/run.ps1 | Save-Audit does not look in TEMP for a SYSTEM run | left (it falls back to the console copy, same content) |

## 3. Shared README interface (codex, Carbon, Neon)

Please keep these names and fields so our tools can cross-test.

```
windows-server\Read-Readme.ps1 [-Path <file.html|.htm|.txt|.url|.lnk>] [-OutDir <dir>] [-AllowOnline]
  no -Path : search every Desktop (OneDrive too), the Public Desktop, C:\aeacus, C:\CyberPatriot
  -OutDir  : default the operator's Desktop (else the script folder); never under C:\Users\Public
  writes   : readme-parsed-users.txt  Users.ps1 -ListFile format: [admins] / [users], "(you)" kept, never a password
             readme-parsed.json       UTF-8, no BOM
  exit     : 0 read | 2 stopped to be safe (no "Authorized Administrators" header, no admins,
             no "Authorized Users" header, a name under both lists, two entries for one logon name,
             README files that disagree, a web redirect) | 3 no README found, or the web README was not read
```

```json
{
  "schema": 1,
  "source": "C:\\Users\\op\\Desktop\\README.html or https://...",
  "sourceKind": "html | txt | url-file | url-web | lnk",
  "you": "name or null",
  "admins": ["..."],
  "users": ["..."],
  "qualifiedNames": { "lantern.lead": "NEBULA\\lantern.lead" },
  "criticalServices": [ { "name": "RDP", "how": "listed | mentioned | conflict" } ],
  "warnings": ["..."]
}
```

- `Users.ps1 -Readme <file|auto> [-AllowOnline]`: runs the reader every time, then the normal y/N flow. Not together with `-ListFile`.
- `Harden.ps1 -CriticalService <names>`: RDP SMB IIS FTP DNS DHCP AD Print SSH SQL WinRM SNMP SMTP, comma- or semicolon-separated; unknown name = exit 1 before any change.
- `Harden.ps1 -SkipDomainGpo`: on a DC, leave the domain GPO files in SYSVOL and the default GPOs' status, links, WMI filter and permissions alone (report only).
- Web README rules: only with `-AllowOnline`, HTTPS only, no credentials, no redirects, 20 s, 2 MB, nothing saved.

Differences from what we first announced (please adjust your side, or tell us why not):

| First announced | Now | Why |
|---|---|---|
| list file `README-users.txt` | `readme-parsed-users.txt` | `README-users.txt` is START-HERE's Notepad list; the reader must never overwrite or read it |
| `sourceKind` html, txt, url-file, url-web | adds `lnk` (source = the target) | Desktop shortcuts to a local README |
| mail service `Mail` | `SMTP` | Harden's own name |
| `Users.ps1 -Readme` only | adds `-AllowOnline` (only with `-Readme`) | otherwise Users.ps1 could never read a competition web README |
| `-SkipDomainGpo` = GPO files in SYSVOL | also the default GPOs' AD settings (status, links, WMI filter, permissions) | those also change which policy every computer gets; needs the owner's OK |

Other behaviour to match: a line with a password word anywhere is never a name or a service and is never shown
("name - password: X" keeps the name); after `Password:` alone the next line is dropped unless it is a heading;
`DOMAIN\name` and `name@domain` become the logon name with a warning and the full name goes into `qualifiedNames`
(`name@corp.example.com` -> `corp.example.com\name`); a name under both lists is exit 2 (round 2; it used to stay
an admin); a negative service line ("DNS is not required") adds nothing; a warning is added when "(you)" is not
the running account; services found only in the text are `mentioned`; a service the README both requires and negates is `conflict` (round 2, kept as critical). `tests\readme-samples\` (with codex's
fixtures in `tests\readme-samples\codex\`) is there for cross-testing. `schema` stays 1: `qualifiedNames` is a new
field, and a reader that does not know it can ignore it.

## 4. Deliberately not changed (competition scoring vs production)

Competition defaults stay because they are scored, and most are asserted by `tests\verify.ps1`. The production
behaviour is opt-in:

| Setting | Default (competition) | Opt-in |
|---|---|---|
| FilterAdministratorToken / LocalAccountTokenFilterPolicy | 1 / 0 | `-Production` leaves them alone |
| SMB encryption | on, unencrypted clients refused | `-Production` lets them connect (still signed) |
| "Lock pages in memory", "Perform volume maintenance tasks" | removed | `-Production`, or `-CriticalService SQL` |
| Audit policy | every subcategory, success and failure | `-Production` drops Filtering Platform packet drop / connection |
| Firewall logging | blocked and allowed | `-Production`: blocked only |
| Clear page file at shutdown | on | `-Production` skips it |
| Automatic updates | AUOptions 4 | `-Production`: 3 (download and notify) |
| Unauthorized accounts | deleted (asked y/N) | `-DisableInstead` |
| Plain-text passwords in the Audit report | hidden (shown on screen) | `-ShowPasswordsInReport` |

Not done in either mode (could break a README service or the school network): WPAD off, TLS 1.0/1.1 off
(SCHANNEL), .NET SchUseStrongCrypto, Defender network protection and sandbox, Office macro policies, Restricted
Admin for RDP, PSExec/WMI and prevalence ASR rules in Block mode, removing Defender folder exclusions,
`**DeleteKeys` / `**SecureKey` in Registry.pol, starting a stopped critical service, creating firewall rules.
Unchanged on purpose: ConsentPromptBehaviorUser 0, Defender cloud level Advanced with SendSafeSamples.

Kept even when the service is critical (scored): RDP NLA, TLS and High encryption; SMB signing and SMBv1 off; IIS
directory browsing off; DNS zone transfer, secure updates, cache and SIGRed settings; LDAP signing and channel
binding on a DC. With WinRM critical, the service-side AllowBasic / AllowUnencryptedTraffic are left as they are
(a yellow hint says so); that may cost points.

## 5. Known gaps (not fixed in this round)

- FIXED in round 2 (section 8), kept here for the record: Read-Readme.ps1 got five synthetic cases wrong (the fixtures in jyu6058-eng/windows-server-2022 `tests/readme/fixtures` at 4bdccbb). These are the gaps we told codex we would fix:
  1. `Password:` alone on a line: the next line (the password) becomes an admin name and is written to both result files and the console.
  2. `orbit.reader - password: X`: the whole line is dropped, so that user is missing and Users.ps1 would offer to remove the account.
  3. A password line under Critical Services becomes a "service", and the password shows in the JSON and the console.
  4. `DNS is not required` is still a listed critical service.
  5. A README with only an admin list returns exit 0 with an empty users list (warning only). It should be exit 2: Users.ps1 would offer to remove every other account.
  START-HERE's "did you check the lists" question and Users.ps1's y/N prompts are the only guard until these are fixed. Add these fixtures to `tests\readme-samples\` when fixing.
- A password on a name's line with no keyword (`jdoe<Tab>Summer2024!`) becomes a 2-word name; same in `-ListFile`.
- Users.ps1's "name appears in the README" safety net sees only the parsed names, not the README text.
- If a hostile image points `%TEMP%` under `C:\Users\Public`, `Users.ps1 -Readme` stops (fail closed).
- A "(" note that continues on the next line is still not handled in `-ListFile` (older gap).
- The 2 MB web limit is checked after the download, and `-TimeoutSec 20` does not stop a slow trickle; only a hostile server could abuse this.
- A web README built by JavaScript or forwarded by a meta refresh fails with exit 2 instead of a redirect message.
- `windows-10-11\Audit.ps1` (others' uncommitted edit) uses `-HidePasswords` with plaintext by default: the opposite of the server default.
- The owner should confirm the wider `-SkipDomainGpo` scope (section 3).
- CI never runs `-SkipDomainGpo`, `-Production` or `-DisableInstead`, and the runner is not a DC and has no ADCS. (`Harden.ps1 -DryRun -CriticalService RDP,SMB,Print,WinRM,SQL` runs in CI since round 2.)
- Optional `verify.ps1` assertions suggested by the fixers: the Audit report has no planted `Plain!Text1`; protected ACLs on the report, password file and backup; EnableMDNS=0; CWDIllegalInDllSearch=2; the two ASR rules in Audit mode; a planted REG_SZ becomes REG_DWORD; a planted `**del.` entry is removed; a bare-name exclusion is kept.
- The interface differences in section 3 still have to be sent to codex, Carbon and Neon.

## 6. Still needs testing on a Server 2022 practice-image snapshot

Take a snapshot first. Do each on a member server and on a domain controller image where it applies.

- [ ] Menu R end to end: the Desktop / OneDrive / `C:\aeacus` / `C:\CyberPatriot` search, `.lnk` and file `.url` shortcuts, the "checked?" question, the critical-service questions.
- [ ] A real CCS web README with `-AllowOnline` (yes): a live HTTPS read, and how PS 5.1 really reports a redirect with `-MaximumRedirection 0`. Then the no path: Ctrl+S, `.html`, typed path.
- [ ] Menu 2 and 3 after R (`Users.ps1 -Readme`), including `-Apply`; then the Notepad fallback when R was skipped.
- [ ] Menu 4 and 5 with critical services: `-CriticalService` arrives as a list through `-Command`; the `kept for README critical service` lines; the start/end service report.
- [ ] Firewall rule names for IIS, FTP, DNS, SSH and SNMP (only RDP, SMB and WinRM names were confirmed).
- [ ] DC: Harden apply with and without `-SkipDomainGpo`; the `domain-GPOs\<id>` backup; logon rights only in DC-linked GPOs; the scoring engine's AD account kept; the non-PDC warning.
- [ ] Harden second run changes nothing (the new type check in `Set-Reg`, and the DC GptTmpl compare).
- [ ] Audit: a planted DefaultPassword is on screen and `<hidden>` in the report; with `-ShowPasswordsInReport` it is in the report; the report ACL.
- [ ] Audit on a DC with AD CS: ESC1-ESC4, ESC6-ESC8 and the SID-based group checks.
- [ ] Users: `-DisableInstead`, the ADSI fallback with an orphaned SID in Administrators, the service-account warning, the password file ACL, and a run as SYSTEM (ProgramData folder).
- [ ] The score report after each step: no points lost for a critical service or an authorized user.
- [ ] START-HERE.cmd from a 32-bit parent (e.g. `%SystemRoot%\SysWOW64\cmd.exe /c START-HERE.cmd`): the menu runs in 64-bit PowerShell (`[Environment]::Is64BitProcess`); from a mapped drive / VMware shared folder: the copy-to-C: message; from `\\server\share`: it still elevates and runs.

## 7. What was tested in this round

- `tests\test-readme.ps1`: 196 passed, 0 failed (Windows PowerShell 5.1, work folder outside the repo).
- Read-Readme.ps1 on every sample with `-Path` and a scratch `-OutDir`, plus the synthetic fixtures from jyu6058-eng/windows-server-2022 (section 5).
- The new CI step code: parsed with the PS 5.1 parser; the download check run against the working tree (passes, lists the one allowed call) and against 13 bad variants (all fail).
- PS 5.1 parse check of every changed `.ps1`; CRLF and ASCII checks on the scripts.
- Not run on purpose (they change the computer they run on): Harden.ps1, Audit.ps1, Users.ps1, START-HERE, `tests\verify.ps1`, `-AllowOnline`.

## 8. Round 2: codex's fixtures, qualified names, CI for critical services

Scope: Windows Server 2022 only (`windows-10-11\` not touched). Same rule as round 1: never break a README
critical service or an authorized user, keep the scored defaults, fail closed when unsure.

### Decisions and why

**Read-Readme.ps1**
- codex's fixtures are copied unchanged (names and bytes) into `tests\readme-samples\codex\`. Why: the owner asked for them, and byte-for-byte copies keep the cross-test honest (CRLF, UTF-8 e-acute).
- `Password:` alone on a line (also `pwd =`, `passphrase:`): the next non-blank line is the password and is dropped (never a name, never a service, never shown). If that next line is a heading or a list header, it is NOT swallowed: the heading is read normally and a warning says the record is incomplete. Also when `Password:` is the last line. Why: codex gap 1; dropping a heading would lose the users list after it.
- `name - password: X` keeps `name`. The separator may be any dash (hyphen, en or em dash), `|`, `,`, `;`, `:` or `=`; `name (password: X)` keeps `name` too. With only a space (`jdoe password Summer1`) the line is still dropped with a warning, as in round 1. Why: codex gap 2; without a separator the name and the password cannot be told apart safely, and the y/N prompt in Users.ps1 is the guard for that case.
- A line with "password" ANYWHERE in it (also `pwd`, `pw`, `secret`, `passphrase`; `pass` alone is not enough, so `passmore` stays a name) is never a name (except the rule above) or a service, and is never echoed in any warning, message or file. In scenario prose the unit is the sentence, not the line: HTML makes a whole paragraph one line, and the official CCS README has "password protected" and "IIS" in the same paragraph. Why: codex gap 3, without losing the IIS mention in the real README.
- Negative service statements add nothing: under Critical Services a part with `not`, `n't`, `no longer`, `never`, `unnecessary`, `unneeded` or `no need` is skipped with a warning ("DNS NOT added as a critical service. That alone does not mean it may be disabled"). In prose the same is done per clause (`FTP is no longer used, but the web server must stay` -> IIS only). A protecting statement (`do not disable DNS`, `must not be stopped`, `never remove`) is a normal listing. Why: codex gap 4; and "do not disable X" is the opposite of "X is not needed", so dropping it would remove protection from a critical service.
- A service the README both requires and negates ("must keep FTP running" and "FTP is not required", found by Carbon): it stays in `criticalServices` with `how = "conflict"` and a warning that a human must decide. Required can come from the Critical Services list or from the text; negated from either too. START-HERE asks about it with the default yes, so Harden keeps protecting it unless the student says no. The user lists are not blocked (exit 0). Sample: `tests\readme-samples\k-service-conflict.txt`. Why: before this, the negation won and Harden could disable a service the README requires, which costs points; protecting a service that turns out not to be needed costs nothing.
- Nothing is ever marked "may be disabled": there is no such field, and Harden only gets the services a human confirmed. Why: a negative sentence alone never authorizes disabling a service.
- No "Authorized Users" header: exit 2 (was exit 0 with a warning). Why: codex gap 5; an empty users list makes Users.ps1 offer to remove every other account.
- A name under both Authorized Administrators and Authorized Users: exit 2 (was: kept as an admin, with a warning). `h-admin-also-user.htm` now expects exit 2. Why: owner decision in the task; which list is right is a human decision, and Users.ps1 then changes nothing.
- Two README entries that become the same logon name (`NEBULA\bob` and `OTHER\bob`, or `bob` and `NEBULA\bob`): exit 2. The same entry twice is fine. Why: Users.ps1 compares logon names and could not tell them apart.
- Any README file with one of these three stops makes the whole run stop, even when another README file on the Desktop looks fine. Why: fail closed; the student passes the right file with `-Path`.
- `qualifiedNames` in readme-parsed.json: bare name -> `DOMAIN\name`, only for names written with a domain; `name@corp.example.com` becomes `corp.example.com\name`. `admins` / `users` and the list file stay bare SAM names. `schema` stays 1 (new field only). Why: the owner asked for it; other tools keep working.
- Two README files that differ only in the domain of a name now count as different lists (exit 2). Why: they are different accounts.
- Web: unchanged rules (opt-in, HTTPS, no credentials, `-MaximumRedirection 0`, `-UseBasicParsing`, no `-OutFile`). Tests now prove exactly one request per README (also on a redirect: no follow-up request) and none without `-AllowOnline`. Why: codex item h.

**Users.ps1 -Readme**
- After Read-Readme succeeds, it reads `qualifiedNames` and runs `Test-ReadmeIdentity` (defined in Read-Readme.ps1, so it can be tested offline) before the first prompt. Exit 2 and "Nothing was changed" when:
  - a name is under both lists (again, in case an older reader is used);
  - a README domain is not this computer's domain: allowed are the DNS domain, its first label, and the NetBIOS name (from `Get-ADDomain` on a DC, else the `Win32_NTDomain` entry of the computer's own forest); a workgroup server allows none. Why: the README is for another domain, or another computer.
  - on a member server, a README domain account `NEBULA\bob` has a LOCAL account `bob` of the same name. Why: Users.ps1 manages local accounts on a member server and would treat local `bob` as the README's domain account.
  - on a DC, the README names `DCNAME\bob` (a local account of the DC). Why: a DC has no local accounts, so that name would silently become the domain account `bob`. This is how we read "a collision with a local account of the same name on a DC"; if the owner meant something else, say so.
- On a member server, README domain accounts without a local twin are never offered for creation as local accounts (a yellow line says to check them on the DC). Why: creating local `bob` for `NEBULA\bob` would be wrong.
- If the NetBIOS name cannot be found and differs from the first DNS label, Users.ps1 stops. Why: fail closed.

**CI (`.github/workflows/windows-script-test.yml`)**
- New server step: `Harden.ps1 -DryRun -CriticalService RDP,SMB,Print,WinRM,SQL`. The snapshot must not change, the run must reach "Next steps", the five services must be taken, `kept for README critical service` lines must appear for RDP, SMB, WinRM and SQL, and no FAILED. Print has no kept line on a member server (the Spooler is only disabled on a DC), so it is not required. Why: round 1 suggestion; this path had never run in CI.
- New server step: `Users.ps1 -Readme <fixture> -Apply` on codex's `qualified`, `ambiguous` and `incomplete` READMEs, with every prompt answered "n". Each must exit 2, say why and "Nothing was changed", show no y/N prompt, print no CANARY_ marker, and leave the snapshot unchanged. Why: proves Users.ps1 stops before any edit (the GitHub runner is a workgroup server, so `NEBULA\` is a domain mismatch).
- Package job download check now scans every `.ps1`/`.psm1` in the repository (tests and images too), allows only `Invoke-WebRequest` inside `Get-WebReadme` in `windows-server\Read-Readme.ps1` (matched by path), and fails unless exactly one such call exists. More .NET download methods are banned. Why: the owner asked that the only download be in Read-Readme.ps1.
- The server job also uploads `C:\ProgramData\CP-Backup-*`. `images\collect.py` collects `CP-Backup-*` from `C:\ProgramData` as well. Why: Harden's fallback folder when there is no Desktop (e.g. SYSTEM on practice images).

**START-HERE.cmd** (same quoting as before: paths only through the `CP_PS` / `CP_HERE` / `CP_DRIVE` environment variables, `DisableDelayedExpansion`, CRLF, ASCII)
- When `%PROCESSOR_ARCHITEW6432%` is defined (a 32-bit parent started a 32-bit cmd.exe), PowerShell and `fltmc.exe` come from `%SystemRoot%\Sysnative`, otherwise from `System32`. The elevated relaunch takes `[Environment]::SystemDirectory` inside the already 64-bit PowerShell (Sysnative does not exist in a 64-bit process). Why: in 32-bit PowerShell, System32 and HKLM\SOFTWARE writes are redirected (SysWOW64, Wow6432Node), so Harden would "succeed" on the wrong registry view.
- Not elevated and the folder is on a drive letter whose `DriveType` is `Network` (a mapped drive, or a VMware shared folder such as `Z:`): it explains that the drive letter does not exist after the UAC prompt, tells the student to copy the folder to C: (for example the Desktop), pauses and exits 1 instead of relaunching. A `\\server\share` folder still relaunches (nothing uses cd or pushd), and an already elevated launcher is never stopped. If the drive check itself fails, it goes on as before. Why: the relaunch would fail with a confusing "file not found" in the admin session.
- Package CI checks only what is cheap: CRLF (existing), ASCII, the Sysnative switch, powershell.exe and fltmc from `CP_SYS`, the network-drive check, `DisableDelayedExpansion`, and no cd/pushd. Running the launcher itself in CI is not possible (it is an interactive menu with a UAC prompt). Why: owner asked for cheap checks only.
- Not tested on a real 32-bit parent or a real mapped drive / VMware shared folder yet (add to section 6).

**Harden.ps1 (found by CI in round 2)**
- The three `Get-MpPreference` calls that read Defender exclusions now use `-ErrorAction SilentlyContinue`. Why: one CI run failed when Defender's WMI provider answered 0x800106ba (Defender half-off, as after re-enabling it by policy). The GitHub shell's `Stop` preference turned that into a stop of the whole dry run. On an image with Defender half-off, Harden already says "REBOOT, then run Harden.ps1 again", and with no answer there is simply no exclusion to review.

### Tested in round 2

- `tests\test-readme.ps1` on this PC (Windows PowerShell 5.1, `-OutDir` in a temp folder, offline): 321 passed, 0 failed.
- Read-Readme.ps1 on every codex fixture with `-Path` and a temp `-OutDir`: results as in the table below; no CANARY_ marker in any output.
- PS 5.1 parse check of every `.ps1` and of every CI `run:` block; the download check run against the working tree.
- Not run here (owner's PC): Harden.ps1, Audit.ps1, Users.ps1, START-HERE, `-AllowOnline`. Those run only in CI.

| codex fixture | exit | admins / users | critical services |
|---|---|---|---|
| `ccs\Desktop\Scenario README.html` | 0 | lantern.ops (you) / orbit.reader | listed Print, DNS; mentioned FTP |
| `shortcuts\Local scenario.url.in` (pointed at the ccs README) | 0 | same, sourceKind url-file | same |
| `shortcuts\Remote scenario.url` | 3 (not read without `-AllowOnline`) | - | - |
| `lists\Documents\README.txt` | 0 | lantern.lead (you) / orbit.viewer | listed SSH; DNS not added (warning) |
| `qualified\README.txt` | 0 | lantern.lead / etoile.reader (e-acute), qualifiedNames NEBULA\ | listed DNS |
| `redaction\README.txt` | 0 | lantern.lead / orbit.viewer | none (the password line is skipped, not shown) |
| `incomplete\README.txt` | 2 | - | - |
| `ambiguous\README.txt` | 2 | - | - |

### Still open after round 2

- The interface changes (exit 2 for a name under both lists, `qualifiedNames`) have to be sent to codex, Carbon and Neon.
- `jdoe<Tab>Summer1!` (a password with no keyword) still becomes a 2-word name; `jdoe password Summer1` still drops `jdoe`.
- The NetBIOS lookup on a member server (`Win32_NTDomain`) and the DC checks have not run on a real domain; only on the workgroup CI runner and in offline tests.
