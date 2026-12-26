# CyberPatriot practice playbook · Codex version

This is the offline edition distributed with the scripts. The [complete playbook](https://github.com/jyu6058-eng/more-scripts/tree/codex-version) adds the detailed OS checklists and the alternate Server 2022 kit.

Start with a disposable lab VM and its README. Pick the row for the **guest operating system**. Each guide starts with a preview and explains how to check the result.

| Guest | First run | Second review |
|---|---|---|
| Windows 10 or 11 | [Windows quick start](playbook/windows.md#quick-start) | [Accounts through updates](playbook/windows.md#user-auditing) |
| Windows Server 2022 | [Bundled server kit](../windows-server-2022/README.md) | [Server checklist](https://github.com/jyu6058-eng/more-scripts/blob/codex-version/playbook/categories-server-2022.md) |
| Debian, Ubuntu or Linux Mint | [Linux quick start](playbook/linux.md#quick-start) | [Linux checklist](https://github.com/jyu6058-eng/more-scripts/blob/codex-version/playbook/categories.md) |
| FreeBSD 14 or 15 | [FreeBSD quick start](playbook/freebsd.md#quick-start) | [FreeBSD checklist](https://github.com/jyu6058-eng/more-scripts/blob/codex-version/playbook/categories-freebsd.md) |
| macOS, OpenBSD, NetBSD, Solaris, other Unix or another Linux family | [Manual Unix guide](playbook/unix.md) | [Final review](playbook/unix.md#7-second-look) |

Unsure which one? Run `winver` on Windows. In a Unix shell use `uname -s`, then `cat /etc/os-release` if that file exists. For a system outside the table, stop after identification and consult the vendor's documentation.

## First run

1. Use [setup](START.md) to get the [matching scripts](../scripts) on a trusted computer. Copy the reviewed files into the lab, disconnect the transfer and take a snapshot.
2. Fill in a private copy of the [run sheet](RUN-SHEET.md). Record the required accounts and services, how to test each one, and what you must preserve. Collect [forensics evidence](playbook/forensics.md) before changing the machine.
3. Preview the smallest useful change. Check the names and scope against the image README. Make the decision yourself.
4. Repeat the [same service test](playbook/services.md) after each change and after any approved restart. If a required service breaks, stop and recover before continuing.

[AGENTS.md](AGENTS.md) gives a reviewer the same procedure. [SCORECARD.md](SCORECARD.md) compares runs and retains the earlier practice results. Those scores predate this version.

## Practice boundary

Use only approved non-competition material. Never use this playbook, AI assistance or AI-written scripts in a competition round. The [CyberPatriot 19 Rules Book, sections 3009–3010.4](https://www.uscyberpatriot.org/app/uploads/2026/09/CP19_RulesBook_Final-_-2-Sep-2026.pdf#page=31) limits AI training assistance to unpaid tools and restricts sharing prompts, competition materials and tools. Confirm what your team may use or distribute with your coach.

**Treat public branches as public.** Keep completed lists, team prompts, reports, answers, screenshots, recovery files and credentials inside your private lab. Never commit them.
