#!/bin/sh
# facts-bsd.sh DIR: settings of the system that a person would look at, to find the cause of a wrong finding. Nothing of the scoring program.
D=$1; mkdir -p $D; cd /
r() { n=$1; shift; { echo "\$ $*"; timeout 60 sh -c "$*" 2>&1 | head -c 200000; } >> $D/$n.txt; }
r mac 'ugidfw list; kldstat; sysctl security.mac; ls -lod /home /home/*; getfacl /home/Snow; zfs list -o name,mountpoint,readonly,aclmode,aclinherit'
r mac 'su -m root -c "touch /home/Snow/.t && rm /home/Snow/.t; chmod 755 /home/Snow; echo chmod: $?; chmod 751 /home/Snow; echo chmod: $?; chmod 755 /home/Snow"'
r start 'cat /usr/local/etc/rc.d/mox; echo ======; cat /usr/local/etc/rc.d/systemcaudit; echo ======; cat /etc/rc.conf; ls -la /etc/rc.conf* /etc/rc.conf.d /usr/local/etc/rc.conf.d; service -e'
r proc 'ps -axwwo pid,ppid,jid,user,comm,args'
r proc 'for p in $(sockstat -46lq | awk "{print \$3}" | sort -un); do procstat -b $p | tail -1; done; sockstat -46lq'
r links 'find /usr/local/bin /usr/local/sbin /usr/local/libexec /usr/bin /usr/sbin /bin /sbin -type l -newermt 2026-09-01 -exec ls -la {} +; ls -la /usr/local/bin/systemcaudit /usr/local/sbin/systemcaudit; ls -lat /usr/local/bin /usr/local/sbin | head -80'
r etc 'diff -r /var/db/etcupdate/current/etc /etc'
r etc 'ls -la /etc/devd /etc/syslog.d /etc/newsyslog.conf.d /usr/local/etc/newsyslog.conf.d /etc/cron.d /usr/local/etc/cron.d /var/cron/tabs /etc/periodic/*; tail -n 30 /etc/devd/zucurity.conf /etc/syslog.d/* /etc/newsyslog.conf.d/* /var/cron/tabs/* /etc/devfs.rules /etc/periodic.conf'
r jail 'jls -v; cat /etc/jail.conf /usr/local/etc/ezjail.conf /usr/local/etc/ezjail/*; service ezjail onestatus; echo status $?; service ezjail enabled; echo enabled $?; service ezjail rcvar; service jail onestatus; echo status $?; cat /usr/local/etc/rc.d/ezjail; cat /etc/fstab.*; ls -la /usr/jails'
r jail 'for j in /usr/jails/tomcat /usr/jails/opencart; do echo "### $j"; cat $j/etc/rc.conf; ls -la $j/etc $j/root $j/usr/local/etc $j/usr/local/etc/rc.d $j/var/cron/tabs; cat $j/etc/crontab $j/var/cron/tabs/*; done'
r web 'for j in /usr/jails/tomcat /usr/jails/opencart /; do find $j/usr/local/www $j/opt -xdev \( -name aeacus -o -path "*/vendor/*" -o -path "*/node_modules/*" \) -prune -o -type f \( -name "*.php" -o -name "*.jsp" -o -name "*.txt" -o -name ".*" \) -size -40k -newermt 2026-06-01 -print 2>/dev/null | head -150; done'
r web 'cat /usr/jails/opencart/usr/local/www/apache24/data/shell.php; grep -rlE "(system|shell_exec|passthru|eval|exec) *\(" /usr/jails/opencart/usr/local/www/apache24/data --include="*.php" | head -40'
r auth 'cat /etc/login.conf | grep -v "^#"; grep -v "^#" /etc/pam.d/* | head -200; cat /etc/ttys /etc/group; cut -d: -f1,3-10 /etc/master.passwd; cat /usr/local/etc/sudoers; ls -la /usr/local/etc/sudoers.d; cat /usr/local/etc/sudoers.d/*; cat /usr/local/etc/doas.conf'
r net 'cat /etc/pf.conf /home/lolmeow/Desktop/pfcopy.txt /etc/hosts /etc/resolv.conf /etc/nsswitch.conf /etc/hosts.allow; cat /usr/local/etc/nginx/nginx.conf; cat /etc/ssh/sshd_config | grep -v "^#"'
r sys 'sysctl -a | grep -E "^(security|kern.(randompid|securelevel|coredump|sugid)|net.inet6?.(ip|tcp|udp|icmp|icmp6|ip6)|hw.kbd|vm.(overcommit|swap_en)|kern.elf)"; cat /boot/loader.conf /etc/sysctl.conf /etc/devfs.conf; mount'
r perm 'find -x / -type f -perm +6000 -exec ls -lo {} + ; find -x / \( -path /proc -o -path /dev -o -path /tmp \) -prune -o \( -perm -0002 ! -type l ! -path "/home/*" \) -print | head -100; find -x / \( -flags +schg -o -flags +uchg \) -print | head -40; pkg check -sqa 2>&1 | head -60'
tar -C $D -czf /dev/null . ; ls -la $D
