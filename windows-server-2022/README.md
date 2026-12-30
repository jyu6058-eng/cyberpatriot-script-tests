# Windows Server 2022 scripts

Made for Windows Server 2022, also as a domain controller. Audit, Cleanup, Harden and Users stop on Windows 10/11
unless run with `-Force`; use the general versions in [`../scripts`](../scripts) there.

**Practice only:** written with AI assistance. The CyberPatriot 19 Rules Book (3010.4.D) does not allow such scripts in
competition rounds.

## How to use them

Read the README on the image, answer the forensics questions and take a snapshot first. Then, in PowerShell opened with
"Run as administrator", in the folder with the scripts:

    Set-ExecutionPolicy -Scope Process Bypass -Force

| Step | Command | What it does |
|---|---|---|
| 1 | `.\Audit.ps1` | Lists problems, changes nothing. `[!]` is probably bad, `[?]` means check the README. |
| 2 | `.\Harden.ps1 -DryRun`, then `.\Harden.ps1` | Security settings. The first one only shows the changes. If the README names a password length, add for example `-MinPasswordLength 10`. |
| 3 | restart | Harden asks for it. |
| 4 | `.\Cleanup.ps1 -Apply -Keep rdp,ssh` | Programs, files, startup items, tasks, WMI triggers, services, shares, hosts file, firewall, web sites, SSH, FTP, FileZilla. Asks before each change. Put the README's critical services after `-Keep`. |
| 5 | `.\Update.ps1 -Apply -SkipWindows` | Newest Firefox and Thunderbird. |
| 6 | `.\Harden.ps1 -SkipFeatures` | Again, because something Cleanup removed may have switched settings back. |
| 7 | `.\Users.ps1 -ListFile users.txt`, then add `-Apply -ResetPasswords` | Users and administrators. Paste the README's lists into `users.txt` first. The first run only reports; `-ResetPasswords` gives everybody else a new password. |
| 8 | `.\Update.ps1 -Apply` | Windows updates. Slow, and it earned no points on the two images tried, so do it last. |

Look at the scoring report after each step. The top of each script explains all its options, and how to undo changes.

## Scores on practice images

Without forensics questions, and with a stand-in for a student who picks only the `[!]` items:

| Image | Before | After |
|---|---|---|
| Chocolate Factory | 0 | 65 (21 of 30 items) |
| System Hardening 9 | 0 | 52 (29 of 47 items) |
| Town of Salem | 0 | 45 (28 of 56 items) |
| Beyond Journey's End | 3 | 30 (19 of 52 items) |
| The New York Times | 1 | 38 (21 of 50 items) |
| Startup Central (Server 2025) | 0 | 35 (19 of 46 items) |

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

`.github/workflows/dc-test.yml` tests Harden on a **domain controller**: `tests/dc/run.sh` takes Microsoft's free Server 2022
evaluation disk, makes it a new domain controller in a throwaway VM, plants domain users with every bad flag, switches Active
Directory Web Services off and looks at what is really set after Harden. It takes about 12 minutes.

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
