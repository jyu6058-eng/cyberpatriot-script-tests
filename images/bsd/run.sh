#!/usr/bin/env bash
# run.sh RELEASE [GROUP...]: tests/freebsd/cases.sh on an official FreeBSD machine, every group in a fresh copy (needs KVM)
set -uo pipefail
REL=${1:?}; shift; REPO=$(cd "$(dirname "$0")/../.." && pwd); W=${W:-$HOME/bsd}; mkdir -p "$W/out"; cd "$W" || exit 1
GROUPS_=("$@"); [ ${#GROUPS_[@]} -gt 0 ] || GROUPS_=(users auth permissions firewall ssh services kernel backdoors files packages safety review review2 review3 apps needs yesall lists corners proof walls jails)
f=FreeBSD-$REL-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz; u=https://download.freebsd.org/releases/VM-IMAGES/$REL-RELEASE/amd64/Latest
curl -sSf --retry 3 -o d.xz "$u/$f" && [ "$(curl -sSf "$u/CHECKSUM.SHA256" | grep -F "($f)" | awk '{print $NF}')" = "$(sha256sum d.xz | cut -d' ' -f1)" ] || { echo "download or checksum failed"; exit 1; }
xz -d < d.xz > disk.qcow2; rm d.xz; qemu-img resize -q disk.qcow2 24G
[ -f key ] || ssh-keygen -q -t ed25519 -N '' -C test -f key
mkdir -p seed; printf 'instance-id: t1\nlocal-hostname: bsdtest\n' > seed/meta-data
cat > seed/user-data <<U
#!/bin/sh
mkdir -p /root/.ssh; echo '$(cat key.pub)' > /root/.ssh/authorized_keys; chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys
sysrc sshd_enable=YES; echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config; service sshd restart
U
genisoimage -quiet -J -r -V cidata -o seed.iso seed
S() { local p=$1; shift; ssh -q -p "$p" -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 -o ServerAliveInterval=15 root@127.0.0.1 "$@"; }
boot() {   # boot DISK PORT NAME
  qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2560 -display none -serial "file:out/$3.serial" -drive "file=$1,if=virtio,cache=unsafe" -cdrom seed.iso -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$2-:22" -pidfile "$3.pid" -daemonize || return 1
  for _ in $(seq 60); do S "$2" true 2>/dev/null && return 0; sleep 4; done; echo "no SSH to $3"; tail -c 600 "out/$3.serial"; return 1
}
boot disk.qcow2 2200 prep || exit 1
S 2200 'freebsd-version; export ASSUME_ALWAYS_YES=yes; pkg bootstrap -fq > /dev/null 2>&1; pkg update -q
  first() { for p in "$@"; do pkg rquery %n "$p" 2>/dev/null | grep -qx "$p" && { echo "$p"; return; }; done; }
  pkg install -y -q sudo doas nmap gnuchess bash $(first vsftpd vsftpd-ssl) apache24 nginx $(first samba422 samba423 samba420 samba419) $(first mariadb1011-server mariadb114-server mariadb118-server) $(first postgresql16-server postgresql17-server postgresql18-server) python3 curl > /root/pkg.log 2>&1; echo "packages: exit $?, $(pkg info -q | wc -l)"; tail -2 /root/pkg.log; rm -f /var/cache/pkg/*; sync; shutdown -p now' | tee out/prep.txt
for _ in $(seq 40); do kill -0 "$(cat prep.pid 2>/dev/null)" 2>/dev/null || break; sleep 2; done
group() {
  local g=$1 p=$2; qemu-img create -q -f qcow2 -b disk.qcow2 -F qcow2 "$g.qcow2"
  if boot "$g.qcow2" "$p" "$g"; then
    tar -C "$REPO" -cf - "${SCRIPT_REL:-scripts/ccp-freebsd.sh}" tests/freebsd/cases.sh | S "$p" 'mkdir -p /root/w && tar -C /root/w -xf -'
    timeout 1500 ssh -q -p "$p" -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=15 root@127.0.0.1 "cd /root/w && CCP_TEST_VM=1 SCRIPT=/root/w/${SCRIPT_REL:-scripts/ccp-freebsd.sh} sh tests/freebsd/cases.sh $g" > "out/$g.txt" 2>&1 || echo "GROUP $g FAILED" >> "out/$g.txt"
    S "$p" 'cat /root/t.out' > "out/$g.last" 2>/dev/null
    [ "$g" != jails ] || S "$p" 'sh -s' < "$REPO/images/bsd/probe.sh" > out/probe.txt 2>&1
  else echo "GROUP $g did not start" > "out/$g.txt"; fi
  kill "$(cat "$g.pid")" 2>/dev/null; sleep 1; rm -f "$g.qcow2"
}
i=0
for g in "${GROUPS_[@]}"; do while [ "$(jobs -rp | wc -l)" -ge 4 ]; do sleep 1; done; i=$((i + 1)); group "$g" $((2200 + i)) & done; wait
for g in "${GROUPS_[@]}"; do echo "== $g: $(grep -c '^PASS' "out/$g.txt") passed $(grep -E '^SKIP' "out/$g.txt" | head -2 | xargs)"; grep -E '^(FAIL|GROUP|  (clean|ipfw):)' "out/$g.txt"; done
bad=$(cat out/*.txt | grep -cE '^(FAIL|GROUP)')
echo "FreeBSD $REL: $(cat out/*.txt | grep -c '^PASS') passed, $bad failed"
[ "$bad" = 0 ]   # not "! cat | grep -q": with pipefail that says yes although there are failures
