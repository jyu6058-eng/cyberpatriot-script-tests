# FreeBSD 14 and 15

For OpenBSD, NetBSD or other Unix guests, use the [manual Unix guide](unix.md). Confirm the [practice setup](../START.md) before starting.

## Quick start

**1. Identify the guest as an ordinary user.**

```sh
uname -s
freebsd-version -kru
sysctl -n kern.vm_guest
cd "$HOME/cp" && pwd
```

Expect FreeBSD 14 or 15. Check the VM manager if the guest value is `none` or unknown. Stop if this is a jail, your host, the wrong directory or an unsupported release. Save the printed absolute directory for step 3.

**2. Check the inputs before becoming root.** Save an accurate, plain-text copy of the lab README as `README.txt`. Check any lists or tables that wrapped during conversion. Start with [the blank template](../examples/practice.conf.example). Run these commands under `sh`. If your interactive shell is `csh` or `tcsh`, enter `sh` first.

Use the document itself for `--readme`. An empty document, a PDF, a shortcut or a file yielding no text stops the run. Save readable plain text or HTML and compare it to the original. The script takes account and service lists from the configuration or your answers.

```sh
umask 077
( set -C; cat practice.conf.example > practice.conf )
```

The copy refuses to overwrite an existing file. Edit `practice.conf` using your own lab's names. A blank list means **unknown**. Use `none` alone only when the README explicitly authorizes nobody or no critical service. Include required software and nonstandard ports. Leave `NEW_PASSWORD=""`.

```sh
sh ccp-freebsd.sh --list
sh ccp-freebsd.sh --check-config practice.conf
```

Correct every format error. Compare the displayed administrators, users, services, packages and ports to the README. The check does not validate the requirements themselves.

Audit and apply repeat the check when reading `--config`. A duplicate setting, unknown key, incomplete quote or invalid port stops the run. When adapting an old file, **replace** each existing setting once. Never append a second definition. Use `8080/tcp` for a single custom port or `6000-6010/udp` for a range.

**3. Make an operator-controlled copy.** Confirm the VM snapshot, a working second console login and baseline service checks on your [run sheet](../RUN-SHEET.md). Finish [forensics](forensics.md#freebsd). Use the lab's authorized console to open a root session, then enter `sh`. Replace the example path with the absolute path from step 1. Review the source files before copying them.

```sh
id -u
src='/usr/home/student/cp'
mkdir -m 700 /root/cp &&
  install -m 600 "$src/ccp-freebsd.sh" "$src/practice.conf" "$src/README.txt" /root/cp/
```

The ID must be `0`. If any command fails or `/root/cp` already exists, stop and inspect the directory. Avoid reusing stale files. After a successful copy, check it again and audit.

```sh
cd /root/cp &&
  sh ccp-freebsd.sh --check-config practice.conf &&
  sh ccp-freebsd.sh --config practice.conf --readme README.txt --audit
```

The report is under `/root/ccp-freebsd/`. Compare every list to the README and verify which jobs, ports and software the required services need. Resolve unknowns before making changes.

**4. Make one approved change.** Use the same scope for preview and apply. For example, first review the `logging` section.

```sh
sh ccp-freebsd.sh --config practice.conf --readme README.txt --audit --only logging
```

If you approve that scope, answer questions at the console.

```sh
sh ccp-freebsd.sh --config practice.conf --readme README.txt --apply --only logging
```

Repeat the scoped audit. Review `service syslogd status` and fresh entries in `/var/log/messages` when syslog is required. Test the same client workflows as before. Keep the independent console open until a new authorized session works.

**Recovery.** Record the apply ID. Use `sh ccp-freebsd.sh --undo RUN_ID` with the real ID for the entire run. Check its exit status, read any incomplete-restore messages and repeat the baseline tests. Undo cannot restore every package, file flag or update. Use the snapshot for a complete reset.

**Release differences.** The older checklist targets FreeBSD 14. FreeBSD 15 may use [packaged base components](https://docs.freebsd.org/en/books/handbook/bsdinstall/). Check the installation method and release documentation before choosing an update path. Keep the `updates` section out of scope when unsure.

## What the script leaves open

Use `--list` for the 14 section names. Keep separate console access for SSH, pf, sudo and PAM changes.

Before the first run, fill in the config file: an empty list means "not known", then nobody is deleted and no service is stopped. Write `none` if the README names nobody.
`CRITICAL_SERVICES` also takes the names of the server's own programs, `REQUIRED_SOFTWARE` the packages that must stay. With `--readme FILE` (plain text or HTML) the script shows
what the README says next to a question. It does not understand the sentence: **you decide**. Before the firewall question, read the list of ports that would be closed.
Use the [FreeBSD checklist](https://github.com/jyu6058-eng/more-scripts/blob/codex-version/playbook/categories-freebsd.md) for the second review.

- **Users:** `pw usershow -a`, `pw groupshow -a`. Members of `wheel` and `operator` against the README, new accounts and groups it asks for (`pw useradd NAME -m -G GROUP`),
  login classes, `toor`, shells of system accounts, `~/.ssh/authorized_keys` of every home, `/usr/local/etc/sudoers.d`, `doas.conf`.
- **Policy:** the default class in `/etc/login.conf` (then `cap_mkdb /etc/login.conf`), `/etc/pam.d` (`pam_passwdqc`), other login classes that people use.
- **Services:** `service -e` lists what starts. Settings come from `/etc/rc.conf`, `/etc/rc.conf.local`, `/etc/rc.conf.d`, `/usr/local/etc/rc.conf.d`: `sysrc -a`.
  For services see `services.md`; configuration is in `/usr/local/etc`. **MySQL, PostgreSQL, Redis and NFS are only reported by the script: do them by hand.**
- **Firewall:** `pfctl -s rules`, `pfctl -s info`, or `ipfw list`. One firewall, on, blocking by default, open only for critical services.
- **Persistence:** `/etc/crontab`, `/etc/cron.d`, `/var/cron/tabs`, `/etc/periodic` and `/usr/local/etc/periodic`, `/etc/rc.local`, `/etc/devd.conf`, `/boot/loader.conf`, `kldstat`,
  `/etc/libmap.conf`, `/etc/ttys`, `/etc/mail/aliases`, `at -l`.
- **Changed system files.** Compare packages with `pkg check -sa` if `pkg` is already configured. On a traditional supported installation, `freebsd-update IDS` needs network access. Check the baseline under `/var/db/etcupdate/current` if present.
- **Software.** With an existing package database, inspect `pkg prime-list`, `pkg lock -l` and `pkg audit`. A database refresh contacts the network.
- **Files:** media in every home (also outside `/home`), flags that block changes (inspect with `ls -lo`), shares in `/etc/exports`.
- **Kernel:** `/etc/sysctl.conf` and `/etc/sysctl.conf.local` (the second wins), `sysrc kern_securelevel_enable`, forwarding.
- **Updates:** `freebsd-version -kru`, `/etc/freebsd-update.conf`, `/etc/pkg` and `/usr/local/etc/pkg/repos` (only FreeBSD's own server unless the README says otherwise).
