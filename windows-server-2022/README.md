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
| 2 | `.\Harden.ps1 -DryRun`, then `.\Harden.ps1` | Security settings. The first one only shows the changes. The second one asks once whether you are ready (on a domain controller: `y` = with the domain, `server` = only this server), then goes on. It asks again only if a step could lock somebody out. If the README names a number, add it, see below. |
| 3 | restart | Harden asks for it. |
| 4 | `.\Cleanup.ps1 -Apply -Keep rdp,ssh` | Programs, files, startup items, tasks, WMI triggers, services, shares, hosts file, firewall, web sites, SSH, FTP, FileZilla. Asks before each change. Put the README's critical services after `-Keep`, and also the names of shares or folders that people must write to. Add `uploads` if the README wants FTP uploads. |
| 5 | `.\Update.ps1 -Apply -SkipWindows` | Newest Firefox and Thunderbird. |
| 6 | `.\Harden.ps1 -SkipFeatures` | Again, because something Cleanup removed may have switched settings back. |
| 7 | `.\Users.ps1 -ListFile users.txt`, then add `-Apply -ResetPasswords` | Users and administrators. Paste the README's lists into `users.txt` first. The first run only reports. With `-Apply` it asks about each person: for somebody who is not on the list, `y` turns the account off and `delete` removes it, which cannot be undone. `-ResetPasswords` offers everybody else a new password. |
| 8 | `.\Update.ps1 -Apply` | Windows updates. Slow, and it earned no points on the two images tried, so do it last. |

Look at the scoring report after each step. The top of each script explains all its options, and how to undo changes.

### Numbers from the README

Harden sets normal values by itself and replaces planted ones such as a lockout after 1 wrong password. If the README
asks for something else, give the number and it wins:

`-MinPasswordLength 14` `-PasswordHistory 24` `-MinPasswordAge 1` `-MaxPasswordAge 60` `-LockoutThreshold 10`
`-LockoutDuration 30` `-LockoutReset 30`

The numbers shown are the normal values. Ages are in days, the other times in minutes.

### Steps that are held back

If one step could do harm, the script leaves out only that step, prints `HELD BACK` with the reason, and does the rest.

| Script | Held back | What to do |
|---|---|---|
| Harden | The maximum password age, if somebody's password is already older | Give the accounts it names a new password and run Harden again, or answer `y`. |
| Harden | The firewall for a network that is in use, if a running program has no rule for it | Add a rule, or answer `y`. `y` is the usual answer on a practice image. |
| Harden | Domain settings on a domain controller, if you answered `server` | Run it again and answer `y`. |
| Harden | The password policy or the audit policy, if its old settings could not be saved | Read the reason, then run Harden again. |
| Users | Turning off or deleting unlisted people, if the README names only a role ("all help desk staff") | Compare the accounts by hand. |
| Users | What an unclear line in `users.txt` could change. The message gives the line number. | Correct the line and run it again. |
| Users | Deleting people and giving new passwords, if Windows does not say which accounts its services, tasks or web sites use. Turning an account off is still offered. | Read the reason, then run it again. |
| Cleanup | A firewall rule that a needed service may use. A rule for a program in a temporary, public or user folder, or for a shell, is always offered. | Look at the rule by hand. |

If something unexpected goes wrong, only that step, account or item is skipped. It is counted, and the exit code is then 1.

Accounts that a service, a web site or a scheduled task with a saved password signs in with are named, and Users never
offers to turn them off, delete them or change their password. If the README lists such a person, Users still offers to
turn the account on or to make it an administrator, and says what uses it. The account Windows signs in with by itself
can get a new password, because Harden turns that sign-in off.

### Runs without a person

Nobody can answer the questions there, so give the answers as switches:

    .\Harden.ps1 -ReviewedRequirements -ReviewedFirewallRisk -ReviewedPasswordAge -AllowDomainChanges

`-ReviewedRequirements` skips the question at the start. The other three allow the steps in the table above; leave one
out and that step is held back. `Users.ps1` always needs somebody to answer.

| Exit code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Something failed. The output says what, with `FAILED` or `STOPPED`. Users, Cleanup and Update also use 1 if they cannot start. |
| 2 | Harden: a step was held back, the rest is done. Users: it only reported, because the lists were not clear or not confirmed. |
| 3 | Harden did not start (no administrator, a workstation, or no yes to the first question). Nothing was changed. |

### Where the old values are

Harden makes a folder `CP-Backup-<time>` and Cleanup a folder `CP-Cleanup-<time>` on the desktop. Users writes the
groups, SID and description of an account down before it changes it, and saves new passwords encrypted for you. Each
script prints the place.

## Scores on practice images

These were measured with the version before the held-back steps and the questions above were added, and not again since.
Without forensics questions, and with a stand-in for a student who picks only the `[!]` items:

| Image | Before | After |
|---|---|---|
| Chocolate Factory | 0 | 65 (21 of 30 items) |
| System Hardening 9 | 0 | 52 (29 of 47 items) |
| Town of Salem | 0 | 45 (28 of 56 items) |
| Beyond Journey's End | 3 | 30 (19 of 52 items) |
| The New York Times | 1 | 35 (20 of 50 items) |

## Tests

**Offline:** `tests/mock-*.ps1` run parts of the scripts against stand-ins, including the parts for a domain controller.
They change nothing, so they also run on a normal PC:

    Get-ChildItem .\tests\mock-*.ps1 | ForEach-Object { powershell -NoProfile -ExecutionPolicy Bypass -File $_.FullName }
    python .\tests\test_images.py

Do not start the other files in `tests` on your own PC: they plant problems and change settings.

**On a real server:** `.github/workflows/windows-server-2022-test.yml` runs the offline tests, and also the
scripts themselves on a throwaway GitHub Actions Windows Server 2022 VM (Windows PowerShell 5.1) with IIS, FTP, DNS and
the Telnet client installed so those code paths run.

1. `tests/plant.ps1` plants CyberPatriot-style vulnerabilities. It blocks inbound test ports first, so nothing planted
   is reachable from the internet.
2. Audit runs before; Harden `-DryRun` and the Users.ps1 dry run are checked to change nothing; then Users `-Apply` runs.
   Harden runs once while a web site account has an old password: only the maximum password age may be missing after
   that. Then it runs with all switches, and again with `-ExploitProtection`. Then `tests/run-cleanup.ps1` runs Cleanup
   as a preview (must change nothing), runs it with `-Apply` picking only planted items, and runs every command in its `UNDO.txt`
   (must put everything back).
3. `tests/verify.ps1` checks what Audit detected, that it raised no false positives on stock Windows items, and the real
   Windows state afterwards. It writes a pass/fail table to the job summary.
4. `tests/run-ssh.ps1` runs a real OpenSSH server with unsafe settings and an unknown key. After Harden and Cleanup the
   right people must still be able to sign in with their keys, and the unknown key must be gone.

`Cleanup.ps1` and `Update.ps1` here are not the same files as in `../scripts`. This `Cleanup.ps1` finds the same things, and also
continues after an error in one item, writes each undo line before the change, checks SSH settings with `sshd -t` and ends with
an exit code. This `Update.ps1` also ends with an exit code. It is tested by
`tests/run-update.ps1` in a job of its own, and by `tests/mock-open.ps1` (when does an open Firefox hold back its update?).

## Practice image test (`images/`)

A run fails if a script ends with an exit code that is not expected, or if no image was tested at all.

Start `.github/workflows/practice-images.yml` by hand and name the images in `only`. It boots community practice images
(VMware) under QEMU/KVM on a Linux runner, runs Audit, Users (dry run), Harden, a restart, Audit, Cleanup (only its `[!]`
items, with the README's critical services in `-Keep`), Harden once more, Users `-Apply` and Update `-Apply` inside each
one, and saves the image's own scoring report at every stage. If Windows freezes while starting, the VM is reset, and
then restarted with one CPU. Google Drive blocks an image for a while after many downloads.

**Internet:** the VM has none of its own, because the images carry planted malware. Only for the update step it gets one
way out: a proxy on the runner that passes requests to Microsoft and Mozilla and refuses everything else
(`images/update-proxy.conf`). The step checks this first and installs nothing if any other site answers. The `updates`
input turns the step off (`no`) or runs nothing else (`only`).
