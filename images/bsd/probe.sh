# facts about this machine, for reading the results
echo "--- original files"; ls -d /var/db/etcupdate/current/etc 2>&1; ls /var/db/etcupdate/current/etc/pam.d 2>&1 | head -3 | tr '\n' ' '; pkg which /etc/pam.d/su /usr/bin/su /etc/rc.d/sshd 2>&1; pkg query -a %n | grep -c '^FreeBSD-'
echo "--- package made by the test"; pkg query '%n %Fs %Fp' ccptest; pkg which -q /usr/local/etc/pam.d/autotest.sample; sha256 -q /usr/local/etc/pam.d/autotest.sample; pkg -v; pkg query '%Fs %Fp' sudo | head -2
echo "--- programs"; ls -la /usr/libexec/ftpd /usr/libexec/telnetd /sbin/ipfw /usr/sbin/freebsd-update 2>&1; service -l | grep -E 'ftpd|ipfw|inetd' | tr '\n' ' '
echo "--- repositories"; pkg -vv | grep -E '^  [A-Za-z].*: \{|enabled' | tr '\n' ' '; ls /etc/pkg /usr/local/etc/pkg/repos 2>/dev/null
