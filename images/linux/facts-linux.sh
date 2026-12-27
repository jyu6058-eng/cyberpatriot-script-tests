#!/bin/bash
# facts-linux.sh DIR: settings of the system that a person would look at, to find the cause of a wrong or missing finding. Nothing of the scoring program.
D=$1; mkdir -p "$D"; cd /; export LC_ALL=C.UTF-8
r() { local n=$1; shift; { echo "\$ $*"; timeout 60 bash -c "$*" 2>&1 | head -c 300000; } >> "$D/$n.txt"; }
r etc 'dpkg -V 2>/dev/null | grep -v " /usr/share/\(doc\|locale\|man\)" | head -200'
# every file in /etc that a package did not bring or that was changed, with its content
{ cat /var/lib/dpkg/info/*.list; sed -n 's#^/\(lib\|bin\|sbin\|lib64\)/#/usr/\1/#p' /var/lib/dpkg/info/*.list; } | sort -u > /tmp/f.own
find /etc -xdev -type f -size -60k ! -path '/etc/ssl/certs/*' ! -path '/etc/alternatives/*' ! -name '*.dpkg-*' ! -name '*-' ! -name 'shadow*' ! -name 'gshadow*' ! -name 'ld.so.cache' ! -path '/etc/cups/*' ! -path '/etc/fonts/*' ! -path '/etc/X11/*' ! -path '/etc/console-setup/*' ! -name 'ssh_host_*' ! -path '/etc/brlapi.key' ! -path '/etc/apparmor.d/*' | sort > /tmp/f.etc
comm -23 /tmp/f.etc /tmp/f.own > /tmp/f.new; dpkg -V 2>/dev/null | awk '$NF ~ /^\/etc\// {print $NF}' >> /tmp/f.new
while read -r f; do grep -Iq . "$f" || continue; echo "=================== $f ($(stat -c '%U:%G %a %y' "$f" | cut -c1-40))"; grep -vE '^[[:space:]]*(#|;|$)' "$f" | cut -c1-300 | head -60; done < <(sort -u /tmp/f.new) > "$D/changed.txt"
cat > /tmp/fl.py <<'P'
import os, fcntl, array, stat, sys
for top in sys.argv[1:]:
    dev = os.lstat(top).st_dev
    for d, ds, fs in os.walk(top):
        ds[:] = [x for x in ds if os.path.lexists(os.path.join(d, x)) and not os.path.islink(os.path.join(d, x)) and os.lstat(os.path.join(d, x)).st_dev == dev and x not in ("aeacus",) and os.path.join(d, x) not in ("/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containerd", "/snap")]
        for n in [""] + fs:
            p = os.path.join(d, n) if n else d
            try:
                m = os.lstat(p).st_mode
                if not (stat.S_ISREG(m) or stat.S_ISDIR(m)): continue
                fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK); b = array.array("l", [0]); fcntl.ioctl(fd, 0x80086601, b, True); os.close(fd)
                if b[0] & 0x30: print(("i" if b[0] & 0x10 else "-") + ("a" if b[0] & 0x20 else "-"), p)
            except OSError: pass
P
r attr 'python3 -I /tmp/fl.py /; file /usr/bin/chattr /usr/bin/lsattr; head -c 600 /usr/bin/chattr | strings | head -20'
r user 'getent passwd; cat /etc/group; ls -la /home /root; for u in $(awk -F: "\$3 >= 1000 && \$3 < 65000 {print \$1}" /etc/passwd); do chage -l $u | head -3 | xargs echo $u; done; awk -F: "{print \$1, substr(\$2,1,4), length(\$2), \$3, \$4, \$5, \$6}" /etc/shadow'
[ -f /root/cp-test/only-facts ] && r user 'useradd -m -s /bin/bash sapphire; echo "useradd: $?"; ls -la /etc/*.lock /etc/skel /etc/default/useradd; cat /etc/default/useradd; grep -n sapphire /etc/group /etc/passwd /etc/subuid; userdel -r sapphire 2>&1 | tail -2'
r docker 'docker ps -a --no-trunc --format "{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}"; docker images; docker network ls; cat /etc/docker/daemon.json; docker info 2>/dev/null | head -60'
r docker 'for c in $(docker ps -q); do docker inspect --format "{{.Name}} priv={{.HostConfig.Privileged}} user={{.Config.User}} caps={{.HostConfig.CapAdd}} sec={{.HostConfig.SecurityOpt}} net={{.HostConfig.NetworkMode}} pid={{.HostConfig.PidMode}} mem={{.HostConfig.Memory}} ro={{.HostConfig.ReadonlyRootfs}} restart={{.HostConfig.RestartPolicy.Name}} dir={{index .Config.Labels \"com.docker.compose.project.working_dir\"}} mounts={{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}} {{end}}" $c; done'
r compose 'for f in $(find /opt /srv /home /root /etc -xdev \( -name "docker-compose*.y*ml" -o -name "compose*.y*ml" -o -name "Caddyfile" -o -name ".env" -o -name "*.conf.d" -o -name "mailcow.conf" \) -not -path "*/aeacus/*" 2>/dev/null | head -20); do [ -f $f ] || continue; echo "=========== $f $(stat -c "%U:%G %a" $f)"; cat $f; done'
r compose 'cd /opt; find . -xdev -type f -not -path "*/aeacus/*" -not -path "*/.git/*" -newermt 2025-01-01 -size -40k | head -300'
r compose 'cd /opt/mailcow-dockerized 2>/dev/null && git status --short | head -60 && git diff | head -c 60000'
r compose 'for f in $(find /opt/vaultwarden -xdev -type f -size -20k 2>/dev/null | head -60); do grep -Iq . $f || continue; echo "=========== $f $(stat -c "%U:%G %a" $f)"; head -c 6000 $f; done'
# does mail still reach its box? The sockets of Dovecot, who may use them, and what the mail programs say
r mail 'for c in $(docker ps --format "{{.Names}}" | grep -iE "dovecot"); do echo "### $c"; docker exec $c sh -c "ls -la /var/run/dovecot | grep -E auth; doveconf -n 2>/dev/null | grep -A14 -E \"^service (auth|lmtp)|^protocol lmtp\"; id vmail; for u in vmail root; do su -s /bin/sh \$u -c \"test -r /var/run/dovecot/auth-master -a -w /var/run/dovecot/auth-master && echo \$u can use auth-master || echo \$u can NOT use auth-master\"; done"; docker logs --tail 25 $c 2>&1; done'
r mail 'for c in $(docker ps -a --format "{{.Names}}" | grep -iE "postfix-mailcow|sogo|phpmyadmin|mysql|nginx|caddy"); do echo "### $c"; docker logs --tail 8 $c 2>&1 | cut -c1-240; done'
r mail 'grep -nE "unix_listener|^ *(mode|user) *=|auth_socket_path" /opt/mailcow-dockerized/data/conf/dovecot/dovecot.conf; curl -sk -m 10 -o /dev/null -w "https localhost: %{http_code}\n" https://localhost/; curl -s -m 10 -o /dev/null -w "phpmyadmin on 8081: %{http_code}\n" http://localhost:8081/; for p in 25 143 587 993; do timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p && head -c 80 <&3" 2>/dev/null | tr -d "\r"; echo " (port $p)"; done'
r net 'ss -tulnp; ufw status verbose; ufw show added; iptables -S | head -60; cat /etc/hosts /etc/resolv.conf /etc/nsswitch.conf; cat /etc/ufw/ufw.conf /etc/default/ufw | grep -v "^#"'
r proc 'ps -eo pid,ppid,user,lstart,args --sort=start_time | grep -v "\]$"'
r unit 'systemctl list-unit-files --state=enabled --no-pager; systemctl --failed --no-pager; systemctl list-timers --all --no-pager; for u in $(find /etc/systemd /usr/lib/systemd /usr/local/lib/systemd -type f 2>/dev/null | sort | comm -23 - /tmp/f.own | grep -v cptest); do echo "=== $u"; cat $u; done'
r cron 'cat /etc/crontab; ls -la /etc/cron.*; for f in /var/spool/cron/crontabs/* /etc/cron.d/*; do echo "== $f"; cat $f; done; atq; ls -la /etc/NetworkManager/dispatcher.d /etc/network/if-up.d /etc/update-motd.d /etc/apt/apt.conf.d /etc/profile.d /etc/modprobe.d /etc/modules-load.d'
r pkg 'cat /etc/apt/sources.list /etc/apt/sources.list.d/*; cat /etc/apt/preferences.d/*; apt-config dump | grep -iE "periodic|unattended|allow|insecure|verify|proxy|check"; apt-mark showhold; dpkg-query -W -f "\${Package} \${Section} \${Status}\n" | awk "{print \$1, \$2}" | grep -E "games|net|admin|utils|mail|web|sound|video" ; snap list; flatpak list'
r files 'find / -xdev \( -path /proc -o -path /sys -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /opt/aeacus -o -path /snap \) -prune -o -type f -perm /6000 -exec ls -la {} +; getcap -r /usr /opt /home 2>/dev/null; find / -xdev \( -path /proc -o -path /sys -o -path /var/lib/docker -o -path /var/lib/containerd \) -prune -o -type d -perm -0002 ! -perm -1000 -print; ls -ld /tmp /var/tmp /dev/shm /boot /boot/grub /boot/grub/grub.cfg /etc/shadow /etc/ssh/ssh_host_* /var/log'
r files 'find /usr/bin /usr/sbin /usr/local /usr/lib /lib /opt /root /home -xdev -type f -newermt 2024-01-01 -size -20M 2>/dev/null | sort | comm -23 - /tmp/f.own | grep -vE "/(\.cache|\.config|\.mozilla|\.git|__pycache__|firmware|modules|aeacus|cp-test|node_modules|spices.cache|locale)/|/opt/mailcow-dockerized/data/web/" | head -400 | xargs -d"\n" ls -la'
r sys 'sysctl -a 2>/dev/null | grep -E "^(kernel|net.ipv[46].(conf.(all|default)|tcp|icmp|ip_)|fs\.|vm\.)" ; cat /proc/cmdline /etc/default/grub; mount | grep -vE "docker|snap"; cat /etc/fstab; aa-status 2>/dev/null | head -30; modprobe -n -v usb-storage cramfs 2>&1 | head'
r app 'cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null | grep -vE "^\s*(#|$)"; sshd -T 2>/dev/null; grep -rhvE "^\s*(#|$)" /etc/lightdm /etc/gdm3 /usr/share/lightdm/lightdm.conf.d 2>/dev/null; find /etc/firefox /usr/lib/firefox /etc/opt /etc/chromium* /usr/share/ublock* -name "*.json" -o -name "*.cfg" -o -name "*.js" 2>/dev/null | head -20 | while read f; do echo "== $f"; head -c 3000 $f; done; for f in /home/*/.mozilla/firefox/*/prefs.js /home/*/.mozilla/firefox/*/user.js; do echo "== $f"; cat "$f" | cut -c1-200 | head -120; done'
r app 'dconf dump / 2>/dev/null | head -100; find /etc/dconf -type f | while read f; do grep -Iq . $f && { echo "== $f"; cat $f; }; done; for u in $(ls /home); do echo "## $u"; runuser -u $u -- dconf dump / 2>/dev/null | head -80; done'
r perm 'ls -la /opt /opt/*/ /srv /var/www 2>/dev/null; find /opt /srv /var/www /etc -xdev -perm -0004 \( -name "*.key" -o -name "*.pem" -o -name "*secret*" -o -name "*.env" -o -name "*passw*" \) -not -path "/etc/ssl/certs/*" -not -path "*/aeacus/*" 2>/dev/null | xargs -d"\n" ls -la | head -60'
rm -f /tmp/f.own /tmp/f.etc /tmp/f.new /tmp/fl.py; ls -la "$D"
