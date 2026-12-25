# FreeBSD 14: what the script leaves open

`ccp-freebsd.sh` covers 14 sections and asks before each change. Work as root. Keep a second session open for SSH, pf and PAM.

- **Users:** `pw usershow -a`, `pw groupshow -a`. Members of `wheel` and `operator` against the README, new accounts and groups it asks for (`pw useradd NAME -m -G GROUP`),
  login classes, `toor`, shells of system accounts, `~/.ssh/authorized_keys` of every home, `/usr/local/etc/sudoers.d`, `doas.conf`.
- **Policy:** the default class in `/etc/login.conf` (then `cap_mkdb /etc/login.conf`), `/etc/pam.d` (`pam_passwdqc`), other login classes that people use.
- **Services:** `service -e` lists what starts. Settings come from `/etc/rc.conf`, `/etc/rc.conf.local`, `/etc/rc.conf.d`, `/usr/local/etc/rc.conf.d`: `sysrc -a`.
  For services see `services.md`; configuration is in `/usr/local/etc`. **MySQL, PostgreSQL, Redis and NFS are only reported by the script: do them by hand.**
- **Firewall:** `pfctl -s rules`, `pfctl -s info`, or `ipfw list`. One firewall, on, blocking by default, open only for critical services.
- **Persistence:** `/etc/crontab`, `/etc/cron.d`, `/var/cron/tabs`, `/etc/periodic` and `/usr/local/etc/periodic`, `/etc/rc.local`, `/etc/devd.conf`, `/boot/loader.conf`, `kldstat`,
  `/etc/libmap.conf`, `/etc/ttys`, `/etc/mail/aliases`, `at -l`.
- **Changed system files:** `freebsd-update IDS` compares the base system (needs the internet), `pkg check -sa` the packages. `/var/db/etcupdate/current` holds the original `/etc`.
- **Software:** `pkg prime-list` shows what was installed on purpose, `pkg audit -F` known security problems, `pkg lock -l` locked packages.
- **Files:** media in every home (also outside `/home`), flags that block changes (`ls -lo`, `chflags noschg`), shares in `/etc/exports`.
- **Kernel:** `/etc/sysctl.conf` and `/etc/sysctl.conf.local` (the second wins), `sysrc kern_securelevel_enable`, forwarding.
- **Updates:** `freebsd-version -kru`, `/etc/freebsd-update.conf`, `/etc/pkg` and `/usr/local/etc/pkg/repos` (only FreeBSD's own server unless the README says otherwise).
