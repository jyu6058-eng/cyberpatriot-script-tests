# CyberPatriot script tests · Codex version

Use an authorized, disposable training VM. **Practice only.** These scripts include AI-assisted work. Review the [CyberPatriot 19 Rules Book, sections 3009–3010.4](https://www.uscyberpatriot.org/app/uploads/2026/09/CP19_RulesBook_Final-_-2-Sep-2026.pdf#page=31) with your coach before using or sharing materials. Keep competition systems, credentials and private practice reports out of this repository.

## Start with the guest operating system

| Guest | Instructions | First safe step |
|---|---|---|
| Windows 10 or 11 | [Workstation](cp-practice-playbook/playbook/windows.md) | Run `.\Audit.ps1` from the reviewed `scripts` folder. |
| Windows Server 2022 | [Bundled server kit](windows-server-2022/README.md) | Check the role and preview `.\Users.ps1 -ListFile .\users.txt` in the server kit. |
| Ubuntu, Mint or Debian | [Linux](cp-practice-playbook/playbook/linux.md) | Use `bash scripts/ccp-script.sh --check-config practice.conf` as an ordinary user. |
| FreeBSD 14 or 15 | [FreeBSD](cp-practice-playbook/playbook/freebsd.md) | Use `sh scripts/ccp-freebsd.sh --check-config practice.conf` as an ordinary user. |
| Other Unix or Linux families | [Manual review](cp-practice-playbook/playbook/unix.md) | Identify the guest with `uname -s`. Leave both shell scripts off these systems. |

Start from a clean snapshot and a second console login. Copy the [blank user list](cp-practice-playbook/examples/users.example.txt) or [configuration template](cp-practice-playbook/examples/practice.conf.example) to a private working file. Record required accounts, services, evidence and recovery steps on the [run sheet](cp-practice-playbook/RUN-SHEET.md). Use the [full playbook](https://github.com/jyu6058-eng/more-scripts/tree/codex-version) for the detailed checklists.

**What changed in this version**

- Windows Server 2022 protects generated passwords before attempting a change. Each deletion and reset needs an individual decision.
- Cleanup preserves the original on failed moves, keeps separate recovery folders, and treats matching filenames in Windows system folders as manual review items.
- Linux and FreeBSD check configuration without root, reject conflicting options, and signal incomplete file recovery with a nonzero exit. Undo applies to the entire run.
- [Offline regression checks](tests/OFFLINE.md) exercise the safeguards without applying system settings. Historical image scores measure earlier revisions.

## What is in here

| Folder | What it is |
|---|---|
| [`scripts/`](scripts) | The scripts for Windows 10/11, Linux and FreeBSD |
| [`windows-server-2022/`](windows-server-2022) | The Windows scripts for Server 2022, and [how to use them step by step](windows-server-2022/README.md) |
| [`cp-practice-playbook/`](cp-practice-playbook) | Offline setup, operator checklists and sample inputs |
| [`answer-key/`](answer-key) | **Spoilers:** answers and scored items of six Windows Server practice images |
| [`checklist/`](checklist) | One page to print: what to check by hand on a Windows image |
| `tests/`, `.github/` | Offline checks and separate disposable-VM test suites |

**Windows scripts.** On Server 2022 use the ones in `windows-server-2022/scripts/`: there Audit, Harden and Users find and
fix more. On Windows 10/11 use the ones in `scripts/`. Cleanup and Update are the same in both.

| Script | What it does | Changes something? |
|---|---|---|
| `Audit.ps1` | Lists problems | Writes a report |
| `Harden.ps1` | Security settings: passwords, firewall, Defender and more | Yes. `-DryRun` only shows the changes |
| `Cleanup.ps1` | Bad programs, files, startup items, services, shares, firewall rules | Only with `-Apply`, and asks first |
| `Users.ps1` | Compares users and administrators with the README's list | Only with `-Apply`, and asks first |
| `Update.ps1` | Firefox, Thunderbird and Windows updates | Only with `-Apply`, and asks first |

`Cleanup.ps1` is designed for Server 2022. Keep its workstation guard enabled and use the manual checklist on Windows 10 or 11.

**Linux and FreeBSD scripts**

| Script | What it does | Changes something? |
|---|---|---|
| `ccp-script.sh` | Checks and fixes Mint, Ubuntu and Debian | Only with `--apply`, and asks about risky changes |
| `ccp-evidence.py` | Optional Linux evidence collection | Can write a private report |
| `ccp-freebsd.sh` | Checks and fixes FreeBSD 14 and 15 | Only with `--apply`, and asks first |

## How the general Windows scripts are tested

Runs `scripts/Audit.ps1`, `scripts/Harden.ps1` and `scripts/Users.ps1` on a throwaway
GitHub Actions Windows Server 2022 VM (Windows PowerShell 5.1).

1. `tests/plant.ps1` plants about 60 CyberPatriot-style vulnerabilities. It blocks inbound
   test ports first, so nothing planted is reachable from the internet.
2. Audit runs before; Harden `-DryRun` and the Users.ps1 dry run are checked to change nothing;
   then Users `-Apply` and Harden run; then Harden runs again with `-ExploitProtection`.
3. `tests/verify.ps1` checks what Audit detected and the real Windows state afterwards,
   and writes a pass/fail table to the job summary. Reports are uploaded as the `test-reports` artifact.
4. `tests/undo.ps1` runs the `undo-registry.ps1` that Harden puts in its backup folder and checks that every
   registry value is what it was before.

`tests/account-safety.ps1` checks the rules of `Users.ps1` and `Harden.ps1` about accounts with stand-ins for the Windows
commands. Apart from a temporary file it changes nothing, so you can also run it on your own PC.

The list file for `Users.ps1` can also hold `[group NAME]` sections: a local group and who must be in it.

Not covered: the domain-controller paths (the VM cannot be promoted and rebooted). Harden's DNS
block is extracted and run on a standalone DNS server instead. Its Defender block is also run against a
pretend Defender whose service is stopped (`tests/defender-block.ps1`).

`scripts/Update.ps1` updates old Firefox and Thunderbird copies and installs Windows updates (never a new Windows
version). It shows what is old and changes nothing without `-Apply`:

    .\Update.ps1                       # preview, start here
    .\Update.ps1 -Apply -SkipWindows   # only the apps, asks before each one
    .\Update.ps1 -Apply                # Windows updates too: slow, take a snapshot first

`scripts/Cleanup.ps1` and its server copy are identical. On Server 2022, preview the same section and protected paths you plan to apply. Replace the names with the services your README actually requires.

    .\Cleanup.ps1 -Only files -Keep rdp,ssh

Only after checking the evidence and selection, add `-Apply`. The script puts backups in a separate `%LOCALAPPDATA%\CP-Cleanup-...` folder. Read `UNDO.txt` before restoring individual changes in reverse order. Keep each numbered file and its `.origin` record together. Uninstalled software may require the VM snapshot.

`tests/run-update.ps1` tests `Update.ps1` on Server 2022 and Windows 11 with old Firefox and Thunderbird versions. Of the
Windows updates it installs only Defender's own, because the others need a restart. `tests/update-open.ps1` checks offline
when an open Firefox holds back an update: only the copy in its own folder, and Mozilla's background tasks are waited for.

## Linux: `scripts/ccp-script.sh`

A bug-fixed copy of [property-of-the-ccp](https://github.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp)
(commit 30c06dc, MIT, see `scripts/ccp-script.LICENSE`) for Linux Mint 21, Debian 12 and Ubuntu 22.04/24.04.

**Practice only.** The fixes were written with AI assistance and the original is by someone else.
The CyberPatriot 19 Rules Book (3010.4.D, 3011.4) does not allow such scripts in competition rounds.

Prepare `practice.conf` and `README.txt` using the [Linux quick start](cp-practice-playbook/playbook/linux.md). Run the first two commands without elevation.

    bash scripts/ccp-script.sh --list
    bash scripts/ccp-script.sh --check-config practice.conf
    sudo bash scripts/ccp-script.sh --config practice.conf --readme README.txt --audit --only logging

Review the output. Replace `--audit` with `--apply` only after approving this section. Run the same audit again and repeat the service tests. Record the apply ID. `sudo bash scripts/ccp-script.sh --undo RUN_ID` attempts to reverse the whole run.

Linux and FreeBSD accept one mode at a time. A missing option value, unknown section or empty entry inside `--only` stops the run. Repeated `--only` lists are combined without duplicates. A single trailing comma is allowed. Use `--undo` and `--check-config` on their own. These checks verify syntax and common fields, while the operator verifies each requirement.

**Upgrading a configuration file** — Both `--audit` and `--apply` now use the same checks as `--check-config`. Replace repeated definitions with one setting per key. Correct unknown keys, broken quotes and invalid port lists before running. A report may be created before a run stops. Always check its exit status.

Linux checks the operating system and distribution family before running its system sections. Use [manual review](cp-practice-playbook/playbook/unix.md) for other distributions. The check cannot verify that this is an authorized VM.

Without explicit inputs the script looks for a local README. With `--config FILE`, the file supplies the lists and `--readme` takes a local document with the additional instructions. Supply the document itself. An explicit URL with `--config`, an empty file or a failed conversion stops the run. Check the displayed lists against the original before deciding which accounts, services and programs to protect.

    AUTHORIZED_ADMINS="alice dave"
    AUTHORIZED_USERS="bob carol"
    CRITICAL_SERVICES="ssh apache2 samba"
    REQUIRED_SOFTWARE="nmap"          # must stay, although it looks forbidden
    EXTRA_PORTS="8080/tcp"            # must stay open in the firewall

Treat blank lists as unknown. Write `none` alone only if the README explicitly confirms no standard users or no critical services. Linux would interpret `none` in the administrator list as a login, so the checker rejects it. Review every service and port with the README before proceeding. Verify a fresh authorized sign-in before closing the initial session.

### Safeguards and limits

- **Fake programs.** A practice image can replace a command like `chattr` with a program that never ends, or start one whenever
  an account is deleted. The script checks the programs it uses before the first step and offers to put the originals back.
- **Full disk.** It asks `apt` how much room the updates need. With too little room it installs them in small steps, important
  ones first, keeps at least 1.5 GB free, and names what it left out.
- **Critical services.** At the end it checks that critical services and containers that ran before still run, and starts them again.
- **Containers.** It changes the settings files that a container uses, never anything inside. If the container does not come up
  with the change, the file is put back.
- **Mistakes in the script itself.** If one section fails, it is named, and the run goes on with the next one.

`tests/linux/run.sh [mint21|debian12|ubuntu22|ubuntu24] [script]` plants each vulnerability in throwaway
Docker containers and checks the result. `tests/linux/run.sh live [mint21|debian12] [script]` does the same with
systemd and running services (SSH, Apache, Nginx, Samba, MariaDB, PostgreSQL, vsftpd, NFS, UFW). Not covered there: a real
desktop session and a real `dist-upgrade`.

Scores of the script alone on community practice images, with the questions answered from the README, and no forensics questions
or work by hand. "After a restart" is what counts:

| Image | Right after the script | After a restart | Penalties |
|---|---|---|---|
| BotForge (Mint 22) | 132 of 256 | 135 of 256 | 0 |
| Eth007's Arena, Debian 11 | 62 of 100 | 62 of 100 | 0 |
| Eth007's Arena, Ubuntu 22 | 53 of 100 | 53 of 100 | 0 |
| Gemstones (Ubuntu 24.04) | 22 of 100 | 22 of 100 | 0 |

The rest needs a person: forensics questions, files to judge, and settings that differ on each image.

## Linux evidence collection

For authorized practice questions, preserve relevant evidence before cleanup. If the reviewed optional tool is available, limit it to the specific files and questions you need.

    sudo python3 scripts/ccp-evidence.py --only questions,files

Review results locally. Keep sensitive data and answers out of logs, chats and commits. Do not execute unfamiliar files.

## FreeBSD 14 and 15

Use the [FreeBSD quick start](cp-practice-playbook/playbook/freebsd.md) to stage the files. The first two commands need no root access.

    sh scripts/ccp-freebsd.sh --list
    sh scripts/ccp-freebsd.sh --check-config practice.conf

From the protected kit folder as the lab administrator, preview one section.

    sh ccp-freebsd.sh --config practice.conf --readme README.txt --audit --only logging

For an approved change, repeat that exact command with `--apply` in place of `--audit`. Check the report and service workflows. `sh ccp-freebsd.sh --undo RUN_ID` attempts to recover the entire run. Verify access again after recovery.

It does not take the lists from the README by itself: type them when asked, or use `--config FILE` with the same lines
as above. Here too an empty list means "not known" and `none` means nobody. `CRITICAL_SERVICES` may also name the server's
own programs (the name of their start script): their files, account and ports are then left alone.

If you add `--readme FILE` (plain text or HTML; without it the script looks in the home folders), the script shows what the README
says next to the question, for example about a file it wants to delete. It does not understand the sentence, you decide.
Before the firewall question it lists what listens now and would be closed: compare that with your README.

It has no desktop or browser section. Settings of MySQL, PostgreSQL, Redis and NFS are only reported, not changed.
Jails: programs in them are compared with FreeBSD's own ones, so only changed ones are reported. If FreeBSD 15 was installed as
packages, `pkg upgrade` also updates the system itself: answer no if your README forbids that.

`tests/freebsd/run.sh 14.5` (or `15.1`) starts official FreeBSD machines and runs `cases.sh` in them, each group in a fresh copy
(needs Linux with KVM). It has not been scored on a practice image yet.

## License

MIT, see [LICENSE](LICENSE). `scripts/ccp-script.sh` is based on someone else's MIT-licensed work and
keeps the original author's copyright notice in [scripts/ccp-script.LICENSE](scripts/ccp-script.LICENSE).
