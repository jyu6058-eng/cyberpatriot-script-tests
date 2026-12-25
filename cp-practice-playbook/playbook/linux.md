# Linux: what the scripts leave open (Mint, Ubuntu, Debian)

`ccp-script.sh` does the standard settings. Below: what needs a person's judgement, in order of points.

**Start with this list. It finds more than any other single step:** which settings files are not as their package delivered them?

    dpkg -V 2>/dev/null | grep ' c /'          # changed settings files: read every one, compare with the README
    find /etc /usr/local /opt -xdev -type f -newer /etc/hostname     # recently changed, also without a package

For files that a package generates instead of delivering, compare with its template, for example `/etc/ufw/*.rules` with
`/usr/share/ufw/iptables/`. A drop-in folder (`*.d`) can hold the one line that switches everything off: read all files in it, not only the known names.

Commands that only look are safe to run as they are. "Check" is how you prove that a fix works.

## Prove it by its effect

"Already set" and "done" were wrong several times in tests. These settings look right in one file while another one wins:

| Claim | Proof |
|---|---|
| Accounts lock after N wrong passwords | Try it with an account that is not yours: N wrong ones, then the right one must fail (`su - bob` from another normal user, or `pamtester login bob authenticate`), then `faillock --user bob --reset`. If it does not lock, look at the **order** of the lines in `common-auth`: nothing that ends the check may stand before `authfail`. |
| Short passwords are refused | As that user: `passwd` with a short one. `minlen=` on the PAM line beats `pwquality.conf`. |
| No routing after a restart | `grep -rn ip_forward /etc/sysctl.conf /etc/sysctl.d /usr/lib/sysctl.d /usr/local/lib/sysctl.d /etc/ufw/sysctl.conf`: the firewall sets its own file at every start. |
| Security updates arrive | `apt-cache policy` lists every source with its priority: the security archive must be there, and not below 500. `unattended-upgrade --dry-run -v` shows the allowed sources. |
| Only these people can sign in | Sign in as one allowed and one refused person. |

## User auditing (most points)

Compare each line of the README table with the machine:

- Extra people: `awk -F: '$3>=1000 || $3==0 {print $1,$3,$7}' /etc/passwd`. Also accounts below 1000 with a real shell:
  `awk -F: '$3<1000 && $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print}' /etc/passwd`.
- Missing people, and new accounts that the text asks for: create them, give them a password.
- Role: every admin in `sudo` (`getent group sudo`), nobody else there. Look at other powerful groups too:
  `for g in sudo admin adm wheel root shadow disk docker lxd libvirt lpadmin; do getent group $g; done`.
- Groups the README asks for: do they exist, with exactly the right members?
- Each person: password set and not weak or equal to the name, not locked or expired if authorized (`passwd -S NAME`),
  sensible ageing (`chage -l NAME`), a normal shell and home, home folder owned by them.
- Ways in without a password: `~/.ssh/authorized_keys` of **every** account including system accounts, `NOPASSWD` and
  extra lines in `/etc/sudoers.d`, polkit rules that answer yes (`/etc/polkit-1/rules.d`,
  `/etc/polkit-1/localauthority`, `/var/lib/polkit-1`), autologin.

## Account and local policy

- `/etc/login.defs`: `PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE`, `ENCRYPT_METHOD`, `UMASK`. The README's numbers win.
  They only apply to new accounts: use `chage` for existing people.
- `/etc/pam.d/common-password`: length, history (`remember=`), a strong hash, no `nullok`. `common-auth`: lockout.
  Check with a second session before you log out: `su - NAME`.
- `/etc/security/`: `limits.conf`, `access.conf`, `faillock.conf`, `pwquality.conf` **and** `pwquality.conf.d`.
- Kernel: `sysctl --system` reads `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/lib/sysctl.d` and `/etc/sysctl.conf`; the last file wins.
  Look for insecure lines anywhere: `grep -rn '^[^#]' /etc/sysctl.conf /etc/sysctl.d/`.
- Audit: `auditd` installed, enabled, with rules, if it is available.
- `/etc/securetty`, `/etc/hosts.allow`, `/etc/hosts.deny`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`: any line
  that does not belong there?

## Unwanted software

- `apt-mark showmanual | sort` shows what somebody installed on purpose. For each unknown name: `apt-cache show NAME`,
  `apt-get -s remove NAME` (what would go with it?).
- Outside packages: `snap list`, `flatpak list`, `ls /opt /usr/local/bin /usr/local/sbin /usr/games ~/.local/bin`,
  `*.AppImage`, `pip list`, browser extensions.
- Think in groups: games, password crackers, sniffers and scanners, remote control, torrent and chat programs, servers
  nobody asked for (also database, mail, FTP, DNS, SNMP, VNC), "cleaners" and toolbars.
- The README's software list is a demand too: is each required program installed, working, and the default if asked?

## Prohibited files

- The script finds media by ending. Names lie: look at the content, everywhere people or a disguise could put it, small files too:
  `find /home /srv /opt /var /usr/local /usr/share -xdev -type f ! -path '/var/lib/dpkg/*' -exec file {} + 2>/dev/null | grep -iE ': .*(audio|video|media|matroska|mpeg|archive data)'`.
  Also everything that a suspicious person owns: `find / -xdev -user NAME 2>/dev/null`.
- Lists with personal data, passwords or card numbers, also below `/var` and `/opt`:
  `grep -rIlE --exclude-dir={dpkg,apt,cache,mysql,postgresql} '\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b|\b([0-9]{4}[ -]?){3}[0-9]{4}\b' /home /srv /var /opt /usr/local 2>/dev/null`,
  and the word `password` in `/home`, `/srv`, `/var/www`.
- Archives and hidden folders in homes; web folders with backup copies (`*.bak`, `*.old`, `.git`, `phpinfo`).
- A file that a forensics question mentions: answer first, then remove.

## Malware and persistence

Ask of each place: does a package own it (`dpkg -S FILE`), and does somebody need it?

- Units: `systemctl list-unit-files --state=enabled`, `find /etc/systemd /usr/lib/systemd /lib/systemd -newer /etc/hostname -type f`,
  `systemctl cat NAME` also shows drop-ins; timers; `~/.config/systemd/user`; generators in `/etc/systemd/system-generators`.
- Jobs: `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/crontabs/*`, `/etc/anacrontab`, `atq`.
- Login and boot: `/etc/profile.d`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.profile`, `/etc/rc.local`, `/etc/update-motd.d`,
  `/etc/xdg/autostart`, `~/.config/autostart`, `/etc/X11/Xsession.d`, `/etc/NetworkManager/dispatcher.d`, `/etc/udev/rules.d`.
- Hooks: `/etc/ld.so.preload`, `/etc/ld.so.conf.d`, PAM modules without a package, `~/.ssh/rc`, git hooks, aliases. **Installing or updating can start
  something:** read each line of `apt-config dump | grep -iE 'invoke|hook'` and `/etc/dpkg/dpkg.cfg.d`, open the program behind it, and check who owns it.
  Do this before you run `apt` or `dpkg`.
- Changed programs: `dpkg -V 2>/dev/null | grep -v ' c /'`. SUID and capabilities: `find / -xdev -perm /6000 -type f`, `getcap -r / 2>/dev/null`.
- Listening ports: explain **every** line of `ss -tulpn` with the README or a package that needs it, then `ls -l /proc/PID/exe`. A real package can be the
  problem too (a proxy, a file service). "It probably belongs to the machine" is not an explanation.
- Remove all of it: the process, what starts it, the file, and the account or key it used.

## Services, firewall, updates

- Every enabled service: critical, needed by the system, or off. Services that **should** run count too (firewall,
  logging, updates, AppArmor, the critical ones).
- Firewall: `ufw status verbose`: on, incoming denied, open only for critical services, no odd allow rules. It does not show everything: read
  `/etc/ufw/before.rules`, `after.rules`, `user.rules`, and what really applies: `iptables -S`, `nft list ruleset`.
- Updates are settings as much as packages: sources complete, with the security archive and without strangers
  (`/etc/apt/sources.list`, `/etc/apt/sources.list.d`: also `Enabled: no` and lines behind `#`, keys in `/etc/apt/trusted.gpg.d`), nothing held or pinned
  (`apt-mark showhold`; a `Pin-Priority` below 1 in any file of `/etc/apt/preferences.d`, also in one that belongs to a package; `apt-cache policy NAME` for the
  critical services shows the result), nothing excluded (`apt-config dump | grep -i blacklist`), automatic checks on (`apt-config dump | grep Periodic`) and their timers
  not blocked (`systemctl cat apt-daily.timer apt-daily-upgrade.service` shows drop-ins and conditions),
  `/etc/update-manager/release-upgrades`, Mint's Update Manager (`/etc/mintupdate.blacklist`, its automation), `snap refresh --hold`.
- Applications: update settings inside the program (Firefox and Thunderbird `policies.json`, `prefs.js`, `user.js`), and an
  outdated copy in `/opt` or a home folder.

## Other system settings

- Screen lock and automatic login of the desktop in use (`gsettings`, `/etc/dconf`, `/etc/lightdm`, `/etc/gdm3`), guest session, user list.
- Remote access: VNC, xrdp, `vino`, TeamViewer and the like, SSH for people who do not need it.
- Boot: `grub` password if asked, mode of `/boot/grub/grub.cfg`, Ctrl+Alt+Del.
- Mounts and permissions: `/etc/fstab` (`noexec`, `nosuid` removed?), `/tmp`, `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`, home folders,
  `/etc/cron*`, log files, NFS and Samba shares.
- Browser: pop-up blocker, safe browsing, HTTPS-only, saved passwords, home page, extensions.
