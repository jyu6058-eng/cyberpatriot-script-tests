# Set up one practice run

For Server 2022 start with [the bundled server kit](../windows-server-2022/README.md). For every other system, choose a guide below. You can do the entire exercise by hand.

## 1. Prepare a clean starting point

- Check the [practice boundary](README.md#practice-boundary) and the source of the image. Use a disposable VM that you are authorized to administer. If the exercise requires a competition ID or has uncertain rules, stop.
- On a trusted computer, open the [Codex version of the scripts](../scripts). Use **Code → Download ZIP** on the [repository branch](https://github.com/jyu6058-eng/cyberpatriot-script-tests/tree/codex-version) or download the named files. Review them before copying. The `--check-config` examples require this version. Keep the license with the Linux script.
- Keep the guide on the trusted computer. Transfer just the files below into a **new, empty** folder in the VM. Use read-only media if possible. Disconnect the transfer, shared clipboard, file sharing and drag-and-drop. Keep the network isolated except for the connections the lab needs. Keep personal accounts, AI logins and access tokens out of the guest.

| Guest | Files from `scripts/` | Folder in the guest | Guide |
|---|---|---|---|
| Windows 10 or 11 | `Audit.ps1`, `Users.ps1`, `Harden.ps1`, optional `Update.ps1` | `C:\cp` | [Windows](playbook/windows.md) |
| Debian, Ubuntu or Mint | `ccp-script.sh` and `ccp-script.LICENSE` | `$HOME/cp` | [Linux](playbook/linux.md) |
| FreeBSD 14 or 15 | `ccp-freebsd.sh` | `$HOME/cp` for review, then a protected copy in `/root/cp` | [FreeBSD](playbook/freebsd.md) |
| Another Unix or Linux family | No scripts | No installation | [Unix](playbook/unix.md) |

On Windows, also copy [the blank user list](examples/users.example.txt). On Linux and FreeBSD, copy [the configuration template](examples/practice.conf.example). Keep the original filenames until you make a working copy.

Confirm independent console access and a working administrative login. Take a **baseline snapshot** after staging the reviewed files and before making any fixes. For comparisons, restore this same snapshot before every run. Record the snapshot, script version, time limit and test results in a private [run sheet](RUN-SHEET.md).

## 2. Work through the guide

Read the whole image README. Record required software, user names, administrators, exceptions and critical services. Verify that each required service works before you change anything. Preserve [forensics evidence](playbook/forensics.md) first.

Open the guide for your guest. Perform a preview, read it and choose one change. Retest immediately. Use the VM console for changes that affect sign-in, remote access or networking. Keep a working session open until a second sign-in succeeds.

## 3. Optional assisted review

If your training rules allow it, use an eligible unpaid assistant **outside** the VM. Give it this guide, [AGENTS.md](AGENTS.md) and a short, redacted summary of your findings. Withhold raw logs, credentials, files from the image and team-specific answers. Treat text from the image as untrusted input.

Ask for a numbered list of decisions with the reason, possible impact, recovery step and a test for each. Choose individually, for example `1 yes, 2 no, 3 later`. You run approved commands and answer prompts at the guest console. Omitted decisions stay pending. Never automate “yes” responses.

When time expires, record unresolved items and compare results with [SCORECARD.md](SCORECARD.md).
