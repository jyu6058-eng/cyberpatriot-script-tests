# CyberPatriot script tests

Practice scripts for Windows, Linux and FreeBSD, and the tests that check them. **Practice only:** they were written
with AI assistance, and the CyberPatriot 19 Rules Book (3010.4.D) does not allow such scripts in competition rounds.

## What is in here

| Folder | What it is |
|---|---|
| [`scripts/`](scripts) | The scripts for Windows 10/11, Linux and FreeBSD |
| [`windows-server-2022/`](windows-server-2022) | The Windows scripts for Server 2022, and [how to use them step by step](windows-server-2022/README.md) |
| [`cp-practice-playbook/`](cp-practice-playbook) | A guide for an AI agent that finishes a practice image after the scripts |
| [`answer-key/`](answer-key) | **Spoilers:** answers and scored items of six Windows Server practice images |
| [`checklist/`](checklist) | One page to print: what to check by hand on a Windows image |
| `tests/`, `.github/` | Only for GitHub: they check the scripts after every change |

**Windows scripts.** On Server 2022 use the ones in `windows-server-2022/scripts/`: there Audit, Harden and Users find and
fix more. On Windows 10/11 use the ones in `scripts/`. Cleanup and Update are the same in both.

| Script | What it does | Changes something? |
|---|---|---|
| `Audit.ps1` | Lists problems | Never |
| `Harden.ps1` | Security settings: passwords, firewall, Defender and more | Yes. `-DryRun` only shows the changes |
| `Cleanup.ps1` | Bad programs, files, startup items, services, shares, firewall rules | Only with `-Apply`, and asks first |
| `Users.ps1` | Compares users and administrators with the README's list | Only with `-Apply`, and asks first |
| `Update.ps1` | Firefox, Thunderbird and Windows updates | Only with `-Apply`, and asks first |

On Windows 10/11, `Cleanup.ps1` needs `-Force`, because it is made for Server 2022.

**Linux and FreeBSD scripts**

| Script | What it does | Changes something? |
|---|---|---|
| `ccp-script.sh` | Checks and fixes Mint, Ubuntu and Debian | Only with `--apply`, and asks about risky changes |
| `ccp-evidence.py` | Finds clues for forensics questions on Linux | Never |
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

`scripts/Cleanup.ps1` handles programs, files, startup items, tasks, services, shares, the hosts file, firewall rules, web
sites, SSH and FTP. It shows a preview without `-Apply`, asks before each change, and writes an `UNDO.txt`. Put the
README's critical services after `-Keep`:

    .\Cleanup.ps1                      # preview, start here
    .\Cleanup.ps1 -Apply -Keep rdp,ssh

It is the same file as in `windows-server-2022/`. `tests/run-cleanup-basic.ps1` tests it here on Server 2022 and Windows 11.

`tests/run-update.ps1` tests `Update.ps1` on Server 2022 and Windows 11 with old Firefox and Thunderbird versions. Of the
Windows updates it installs only Defender's own, because the others need a restart. `tests/update-open.ps1` checks offline
when an open Firefox holds back an update: only the copy in its own folder, and Mozilla's background tasks are waited for.

## Linux: `scripts/ccp-script.sh`

A bug-fixed copy of [property-of-the-ccp](https://github.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp)
(commit 30c06dc, MIT, see `scripts/ccp-script.LICENSE`) for Linux Mint 21, Debian 12 and Ubuntu 22.04/24.04.

**Practice only.** The fixes were written with AI assistance and the original is by someone else.
The CyberPatriot 19 Rules Book (3010.4.D, 3011.4) does not allow such scripts in competition rounds.

    sudo bash scripts/ccp-script.sh --audit     # changes nothing, start here
    sudo bash scripts/ccp-script.sh --apply     # asks before each change
    sudo bash scripts/ccp-script.sh --undo RUN_ID

It reads the README on the Desktop. Check the lists it prints before you answer the first question: they decide which
accounts, services and programs are protected. If it misreads something, write the lists yourself and add `--config FILE`:

    AUTHORIZED_ADMINS="alice dave"
    AUTHORIZED_USERS="bob carol"
    CRITICAL_SERVICES="ssh apache2 samba"
    REQUIRED_SOFTWARE="nmap"          # must stay, although it looks forbidden
    EXTRA_PORTS="8080/tcp"            # must stay open in the firewall

An empty list means "not known": then no account is offered for deletion and no service for stopping. Write `none` if the
README really names none. Next to a question you see what the README says about it. "Kept, the README says ...": the sentence is
clear, nothing is asked. "The README mentions it: ...": you decide, the script does not understand every sentence. Before
the firewall question it lists the programs that could not be reached any more: compare these ports with the README. Sign in from a second terminal before you close the first one.

What protects you while it runs:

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

## Linux: `scripts/ccp-evidence.py`

Collects evidence for forensics questions and "secure this system" challenges, such as Boeing-themed practice
images. It fixes nothing and does not claim to know the answers: it prints what it finds, and you decide.
Needs only Python 3.8 or newer. **Practice only**, for the same reason as above.

    sudo python3 scripts/ccp-evidence.py                          # everything
    sudo python3 scripts/ccp-evidence.py --only questions,files   # sections: questions files programs system hashes
    sudo python3 scripts/ccp-evidence.py --wordlist rockyou.txt   # words to try on the hashes it finds
    sudo python3 scripts/ccp-evidence.py --out report.txt         # also save the report

Run it **before** `ccp-script.sh --apply`, which can remove evidence. It opens files for reading only, starts no
other program (so it never runs anything it finds) and skips the folders of scoring software. The report can contain
passwords and typed commands from the image, so treat it as private.

It cannot tell you what a program *does*: a predictable code, a missing permission check or a MITRE ATT&CK number
still needs a person to try the program and think. Settings that are merely weak are the job of `ccp-script.sh --audit`.

`python3 tests/linux/evidence.py` plants a fake disk in a temporary folder and checks the report. It needs no root
rights or Docker. Not covered: a complete desktop installation, where more harmless files will be listed.

## FreeBSD 14 and 15: `scripts/ccp-freebsd.sh`

The same idea for FreeBSD, written from scratch in plain `sh` for FreeBSD's own tools (pw, pf, sysrc,
login.conf, pkg). The Linux script does not run there. **Practice only**, for the same reason.

    sh scripts/ccp-freebsd.sh --audit           # as root; changes nothing, start here
    sh scripts/ccp-freebsd.sh --apply           # asks before each change
    sh scripts/ccp-freebsd.sh --undo RUN_ID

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
