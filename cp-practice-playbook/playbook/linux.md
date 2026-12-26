# Linux · Debian, Ubuntu and Linux Mint

For a different Linux family, follow the [manual Unix guide](unix.md). The automated route is intended for Debian 12, Ubuntu 22.04 or 24.04 and Mint 21 practice guests. Review other releases manually until their compatibility is established.

## Quick start

**1. Identify the guest.** Follow [setup](../START.md), confirm a restorable snapshot and check the console in your VM manager. Run these as an ordinary user.

```sh
grep -E '^(ID|VERSION_ID|PRETTY_NAME)=' /etc/os-release
systemd-detect-virt
cd "$HOME/cp" && pwd
```

Stop if you see the wrong folder, distribution or release. A [virtualization hint](https://manpages.ubuntu.com/manpages/noble/man1/systemd-detect-virt.1.html) alone cannot prove this is the disposable VM. Do not run hardening on a host, WSL or a shared container. If the utility is missing or returns `none`, confirm the lab in the VM manager before continuing.

The script checks for Linux and a distribution ID of `debian`, `ubuntu` or `linuxmint` before running its system sections. This check cannot confirm the release or that you are in a disposable VM. If it stops, verify the guest and consult the [manual guide](unix.md). Leave the guest’s release metadata intact.

**2. Write the requirements.** Save the lab's README as plain UTF-8 text named `README.txt` in the reviewed folder. Check its contents, especially tables, headings and wrapped names. Renaming an HTML or PDF file does not convert it. Copy the [blank template](../examples/practice.conf.example) once. The copy command below refuses to overwrite an existing file.

With `--config`, use the **local document** for `--readme`. A URL, shortcut, empty file or failed PDF conversion stops the run. The configuration provides the account and service lists. The document supplies instructions about what to preserve. If the script extracts no instructions, check every requirement manually before considering a change.

```sh
umask 077
( set -C; cat practice.conf.example > practice.conf )
```

Edit `practice.conf` in a text editor. Use actual logon names. Include accounts to create and the services, required software and extra ports the README names. Keep `NEW_PASSWORD=""`. Blank user and service lists mean **unknown**. Use `none` alone only when the README explicitly authorizes no standard users or no critical services. On Linux, `none` in the admin list would be a literal login.

```sh
bash ccp-script.sh --list
bash ccp-script.sh --check-config practice.conf
```

Both commands run without root. Check for exit status zero and compare every printed list with the README. The checker validates the file format and common list fields. It cannot decide whether a name or a port belongs in your scenario.

Audit and apply repeat the check when reading `--config`. A duplicate setting, unknown key, incomplete quote or invalid port stops the run. When adapting an old file, **replace** each existing setting once. Never append a second definition. Use `8080/tcp` for a single custom port or `6000:6010/udp` for a range. Fix every error and check the file again.

**3. Audit.** Confirm the files came from the matching branch, are controlled by the operator and have not changed since review. Record working console access and a real test for every required service on the [run sheet](../RUN-SHEET.md). Complete [evidence collection](forensics.md) before changes.

```sh
sudo bash ccp-script.sh --no-color --config practice.conf --readme README.txt --audit
```

The audit writes a report under `/root/cp-super/`. Check the administrator, user and critical-service lists again, including your own account. Review unresolved README sentences. A missing dependency or unknown service is a reason to pause.

**4. Choose one section.** Here `logging` is an example. Use the exact name from `--list`. Preview just that scope first.

```sh
sudo bash ccp-script.sh --no-color --config practice.conf --readme README.txt --audit --only logging
```

Only after reviewing the proposed changes and confirming a recovery path, run the matching apply command. Stay at the console and answer each prompt yourself.

```sh
sudo bash ccp-script.sh --no-color --config practice.conf --readme README.txt --apply --only logging
```

Repeat the scoped audit and check fresh records with `journalctl -b -n 10 --no-pager` if the system uses the journal. Retest the required services. Before any account, SSH, sudoers, PAM or firewall work, establish an independent administrator session at the VM console. Verify a fresh authorized sign-in before closing it.

**Recovery.** Record the apply run ID. If a change breaks a requirement, stop. Use `sudo bash ccp-script.sh --undo RUN_ID` with the actual ID to attempt recovery of that **whole run**. Review the output and exit status, then repeat the same checks. A missing copy or partial restoration needs manual review. Undo does not cover all package, account or application changes. Restore the snapshot when needed.

## How to read the script's questions

**What the script says next to a question.** It looks every program, file, name and port up in the README:

- "Kept, the README says: ..." The sentence is clear, nothing is asked. Read it anyway: if the script understood it wrongly, remove the thing by hand.
- "The README mentions it: ..." **You decide.** Answer `n` if the sentence means that somebody or something needs it, even if it also forbids other things ("all other hacking tools must be removed").
- "The README says that it has to go: ..." Answer `y` if the sentence really means this thing and no forensics question still needs it.
- No sentence at all: the README does not know the name. That proves nothing: look what runs, who uses it and which job starts it before you answer `y`.

"These programs listen now and could not be reached any more: ..." stands before the firewall question. Compare every port with the README first.

`ccp-script.sh` does the standard settings. Below: what needs a person's judgement, in order of points.

**Start with this list. It finds more than any other single step:** which settings files are not as their package delivered them?

    dpkg -V 2>/dev/null | grep ' c /'          # changed settings files: read every one, compare with the README
    find /etc /usr/local /opt -xdev -type f -cnewer /etc/hostname     # changed after the installation; -cnewer also finds files with a false date

For files that a package generates instead of delivering, compare with its template, for example `/etc/ufw/*.rules` with
`/usr/share/ufw/iptables/`. A drop-in folder (`*.d`) can hold the one line that switches everything off: read all files in it, not only the known names.

The following commands are investigation examples. Read the manual and separate checks from repairs before running them.

## Prove it by its effect

"Already set" and "done" were wrong several times in tests. These settings look right in one file while another one wins:

| Claim | Proof |
|---|---|
| Accounts lock after N wrong passwords | Read it, do not guess passwords. `grep -n '^auth' /etc/pam.d/common-auth` shows the **order** of the lines: nothing that ends the check may stand before `authfail`. `grep -v '^#' /etc/security/faillock.conf` shows the numbers. Then check that a normal sign-in still works, and note in the report that the lock itself was not tried. |
| Password quality policy is active | Inspect the active PAM stack and module arguments, then compare `pwquality.conf` and its drop-ins. Record this as a policy review unless you verified enforcement in a dedicated test environment. |
| No routing after a restart | `grep -rn ip_forward /etc/sysctl.conf /etc/sysctl.d /usr/lib/sysctl.d /usr/local/lib/sysctl.d /etc/ufw/sysctl.conf`: the firewall sets its own file at every start. |
| Security updates arrive | `apt-cache policy` lists every source with its priority (not one whose lists were never loaded: read the source files too): the security archive must be there, and not below 500. `unattended-upgrade --dry-run -v` shows the allowed sources. |
| Access matches the README | Verify authorized access with a fresh session. Review restrictions on other accounts without trying their passwords. |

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
- Check a live kernel setting with `sysctl net.ipv4.ip_forward`. Compare the effective value with `/etc/sysctl.conf` and the files in the system and local `sysctl.d` directories. `sysctl --system` applies settings, so leave it out of a preview.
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
  `/etc/update-manager/release-upgrades`, Mint's Update Manager (`/etc/mintupdate.blacklist`, its automation), [held snaps](https://snapcraft.io/docs/how-to-guides/manage-snaps/manage-updates/) (`snap refresh --time` and the notes in `snap list` only look).
  `snap refresh --hold` is not a status command. It **stops** updates.
- Applications: update settings inside the program (Firefox and Thunderbird `policies.json`, `prefs.js`, `user.js`), and an
  outdated copy in `/opt` or a home folder.

## Other system settings

- Screen lock and automatic login of the desktop in use (`gsettings`, `/etc/dconf`, `/etc/lightdm`, `/etc/gdm3`), guest session, user list.
- Remote access: VNC, xrdp, `vino`, TeamViewer and the like, SSH for people who do not need it.
- Boot: `grub` password if asked, mode of `/boot/grub/grub.cfg`, Ctrl+Alt+Del.
- Mounts and permissions: `/etc/fstab` (`noexec`, `nosuid` removed?), `/tmp`, `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`, home folders,
  `/etc/cron*`, log files, NFS and Samba shares.
- Browser: pop-up blocker, safe browsing, HTTPS-only, saved passwords, home page, extensions.
