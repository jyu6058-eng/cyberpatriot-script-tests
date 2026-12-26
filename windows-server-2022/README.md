# Windows Server 2022 · Codex version

Use this guide with **only** the five scripts in [this folder](scripts). The [separate server playbook](https://github.com/jyu6058-eng/more-scripts/blob/codex-version/START-SERVER-2022.md) also describes a `cp-windows` kit. Its `-Readme auto` and `-CriticalService` options belong to that kit. On Windows 10 or 11, follow the [workstation instructions](../cp-practice-playbook/playbook/windows.md).

Use a disposable, authorized training VM. AI-assisted scripts are excluded from competition rounds. Check the [CyberPatriot 19 Rules Book](https://www.uscyberpatriot.org/app/uploads/2026/09/CP19_RulesBook_Final-_-2-Sep-2026.pdf#page=31) for the training and distribution restrictions.

## Before making changes

1. Transfer the reviewed scripts to a new `C:\cp` directory in the guest. Include a private working copy of [users.example.txt](../cp-practice-playbook/examples/users.example.txt) named `users.txt`. Put actual logon names under `[admins]` and `[users]` and leave out passwords.
2. Confirm the lab's recovery plan, a working second console login and the starting state of required services on a [run sheet](../cp-practice-playbook/RUN-SHEET.md). Preserve evidence and complete the practice forensics questions first.
3. Open 64-bit Windows PowerShell as administrator with `powershell.exe -NoProfile`. Keep the lab's approved execution policy. If a file is blocked, check its source and consult the lab administrator.

```powershell
Get-CimInstance Win32_OperatingSystem | Format-List Caption,BuildNumber
Get-CimInstance Win32_ComputerSystem | Format-List Model,DomainRole
Set-Location -LiteralPath C:\cp -ErrorAction Stop
Get-ChildItem -File | Select-Object Name
```

Check for Server 2022, build 20348. DomainRole 2 or 3 uses local accounts. Roles 4 and 5 use Active Directory. Stop before modifying a domain controller unless the entire lab domain is isolated, backed up and in scope.

## Preview first

Run these individually. Reports may contain sensitive data. Keep them inside the lab.

```powershell
.\Audit.ps1
.\Users.ps1 -ListFile .\users.txt
.\Harden.ps1 -DryRun
.\Cleanup.ps1 -Only files,startup -Keep rdp,ssh
```

Replace `rdp,ssh` with the services the image actually requires. Check each parsed name and dependency. A blank standard-user list or role-based authorization suppresses deletion proposals. An administrator list with no enabled local or domain account match leaves the review in report-only mode. Keep optional resets off unless specifically required.

| Task | After reviewing and approving the preview | Confirm the result |
|---|---|---|
| Accounts | `.\Users.ps1 -ListFile .\users.txt -Apply` asks for individual decisions. | Rerun the preview, verify group membership and a fresh authorized sign-in. |
| Security policy | `.\Harden.ps1` applies a batch. If a required service could be affected, review `-KeepServices` in a new dry run first. | Check effective policy, service access and warnings. |
| File or startup cleanup | `.\Cleanup.ps1 -Only files,startup -Keep rdp,ssh -Apply` with the same reviewed options. | Inspect each selection. A matching filename alone proves nothing. Recheck dependent jobs and services. |
| Updates | If the lab permits network access, preview `.\Update.ps1`. Use `-Apply -SkipWindows` for app updates or `-Apply` for all updates. | Check installed versions, approve any restart and repeat service tests. |

Test the actual [required client workflows](https://github.com/jyu6058-eng/more-scripts/blob/codex-version/playbook/server-2022.md#4-critical-services-test-before-after-every-step-after-the-restart) after **each** change. If any fail, stop and recover. Repeat the audit after an approved restart.

## Recovery and failure handling

- **Users.** For account creation or an optional `-ResetPasswords` operation, the script writes an encrypted pending record before the change, then a result with the same ID. It uses [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring?view=powershell-5.1) and an operator-only file under `%LOCALAPPDATA%\CP-account-recovery-*.jsonl`. Use the exact file and the same Windows profile on this machine. See `Get-Help .\Users.ps1 -Full` for protected recovery. A missing or unverified outcome needs manual review. The file cannot restore previous passwords or deleted accounts.
- **Cleanup.** The script prints a new `%LOCALAPPDATA%\CP-Cleanup-...` folder for each apply. Review `UNDO.txt` and restore one action at a time, newest first. A `.removed.origin` file records the original path of its matching `.removed` file. A failed move leaves the original alone. Undo refuses to overwrite a replacement. Keep backups private.
- **Harden and updates.** Use the printed backup location for supported changes. Uninstalls, updates, deleted accounts and domain-wide effects may require recovery from the approved lab baseline.

The scores below are historical. They predate these changes.

## Scores on practice images

Without forensics questions, and with a stand-in for a student who picks only the `[!]` items:

| Image | Before | After |
|---|---|---|
| Chocolate Factory | 0 | 65 (21 of 30 items) |
| System Hardening 9 | 0 | 52 (29 of 47 items) |
| Town of Salem | 0 | 45 (28 of 56 items) |
| Beyond Journey's End | 3 | 30 (19 of 52 items) |
| The New York Times | 1 | 38 (21 of 50 items) |

## Tests

`.github/workflows/windows-server-2022-test.yml` runs on a throwaway GitHub Actions Windows Server 2022 VM (Windows
PowerShell 5.1) with IIS, FTP, DNS and the Telnet client installed so those code paths run.

1. `tests/plant.ps1` plants CyberPatriot-style vulnerabilities. It blocks inbound test ports first, so nothing planted
   is reachable from the internet.
2. Audit runs before; Harden `-DryRun` and the Users.ps1 dry run are checked to change nothing; then Users `-Apply` and
   Harden run; then Harden runs again with `-ExploitProtection`. Then `tests/run-cleanup.ps1` runs Cleanup as a preview
   (must change nothing), runs it with `-Apply` picking only planted items, and runs every command in its `UNDO.txt`
   (must put everything back).
3. `tests/verify.ps1` checks what Audit detected, that it raised no false positives on stock Windows items, and the real
   Windows state afterwards. It writes a pass/fail table to the job summary.
4. `tests/run-ssh.ps1` runs a real OpenSSH server with unsafe settings and an unknown key. After Harden and Cleanup the
   right people must still be able to sign in with their keys, and the unknown key must be gone.

`Update.ps1` is the same file as `../scripts/Update.ps1` (the test checks that) and is tested by `../tests/run-update.ps1`.

## Practice image test (`images/`)

Start `.github/workflows/practice-images.yml` by hand and name the images in `only`. It boots community practice images
(VMware) under QEMU/KVM on a Linux runner, runs Audit, Users (dry run), Harden, a restart, Audit, Cleanup (only its `[!]`
items, with the README's critical services in `-Keep`), Harden once more, Users `-Apply` and Update `-Apply` inside each
one, and saves the image's own scoring report at every stage. If Windows freezes while starting, the VM is reset, and
then restarted with one CPU. Google Drive blocks an image for a while after many downloads.

**Internet:** the VM has none of its own, because the images carry planted malware. Only for the update step it gets one
way out: a proxy on the runner that passes requests to Microsoft and Mozilla and refuses everything else
(`images/update-proxy.conf`). The step checks this first and installs nothing if any other site answers. The `updates`
input turns the step off (`no`) or runs nothing else (`only`).
