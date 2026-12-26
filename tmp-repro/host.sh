#!/usr/bin/env bash
# run.sh RELEASE [GROUP...]: cases.sh on an official FreeBSD machine (14.5 or 15.1), every group in a fresh copy.
# Needs KVM, qemu-system-x86_64, qemu-img, genisoimage and the internet. Everything lies in $W (default: ~/bsd).
set -uo pipefail
REL=${1:?}; shift; REPO=$(cd "$(dirname "$0")/.." && pwd); W=${W:-$HOME/bsd}; mkdir -p "$W/out"; cd "$W" || exit 1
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
sed -i 's/date +%S/date +%S/' "$REPO/tmp-repro/vm.sh"; tar -C "$REPO/tmp-repro" -cf - . | S 2200 'mkdir -p /root/r && tar -C /root/r -xf -'; S 2200 'freebsd-version; sh /root/r/vm.sh'; kill "$(cat prep.pid)"
