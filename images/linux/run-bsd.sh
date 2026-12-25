#!/usr/bin/env bash
# The same as run-image.sh for a FreeBSD image. Linux cannot write to its disk, so an official FreeBSD machine puts guest-bsd.sh into it.
set -uo pipefail
KEY=${KEY:?}; URL=${URL:?}; HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd); W=${W:-/mnt/img}; OUT=$REPO/out/$KEY; MIN=${VM_MINUTES:-95}; REL=${REL:-15.1}
only=$(grep -v '^#' "$HERE/only.txt" 2>/dev/null | tr -s ' \n' ' '); if [[ -n "${only// /}" && " $only " != *" $KEY "* ]]; then echo "skipped (only: $only)"; exit 0; fi
sudo mkdir -p "$W"; sudo chown "$USER" "$W"; mkdir -p "$W/res/shots" "$OUT"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$W/res/host.log"; }
pack() { sudo chown -R "$USER" "$W/res"; tar -C "$W/res" -czf "$W/res.tgz" . && openssl rand -hex 32 > "$W/k" && openssl enc -aes-256-cbc -pbkdf2 -salt -in "$W/res.tgz" -out "$OUT/res.enc" -pass "file:$W/k" && openssl pkeyutl -encrypt -pubin -inkey "$HERE/pubkey.pem" -pkeyopt rsa_padding_mode:oaep -in "$W/k" -out "$OUT/key.enc"; rm -f "$W/k"; log "result packed"; }
die() { log "FATAL: $*"; pack; exit 1; }
sudo apt-get update -qq >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils ovmf 7zip aria2 socat genisoimage mtools dosfstools parted >/dev/null 2>&1 || die apt; sudo chmod 666 /dev/kvm
cd "$W" || exit 1
f=FreeBSD-$REL-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz; base=https://download.freebsd.org/releases/VM-IMAGES/$REL-RELEASE/amd64/Latest
curl -sSfo h.xz "$base/$f" && [ "$(curl -sSf $base/CHECKSUM.SHA256 | grep -F "($f)" | awk '{print $NF}')" = "$(sha256sum h.xz | cut -d' ' -f1)" ] || die "helper system"; xz -d < h.xz > helper.qcow2; rm h.xz; log "helper system: checksum fits"
aria2c -q -x 8 -s 8 -k 64M --file-allocation=none --max-tries=8 --retry-wait=10 -o archive "https://drive.usercontent.google.com/download?id=$URL&export=download&confirm=t"; size=$(stat -c %s archive 2>/dev/null || echo 0); log "downloaded $size bytes"; [ "$size" -gt 100000000 ] || die "no image came (Google's limit for this file?)"
7z x -y -bd -p- -oex archive > res/unpack.log 2>&1 || die unpack; rm -f archive; find ex -type f -printf '%12s %P\n' > res/files.txt
VMX=$(find ex -name '*.vmx' | head -1); [ -n "$VMX" ] || die "no .vmx"; tr -d '\r' < "$VMX" > res/vm.vmx; FW=$(sed -nE 's/^firmware *= *"(.*)"/\1/p' res/vm.vmx); MEM=$(sed -nE 's/^memsize *= *"(.*)"/\1/p' res/vm.vmx)
d=$(grep -iE '^(scsi|sata|nvme|ide)[0-9]+:[0-9]+\.fileName *= *".*\.vmdk"' res/vm.vmx | head -1 | sed -E 's/^[^=]*= *"(.*)".*/\1/'); d="$(dirname "$VMX")/$(basename "$d")"; [ -f "$d" ] || die "no disk"
qemu-img create -q -f qcow2 -b "$(realpath "$d")" -F vmdk disk.qcow2; log "disk $(basename "$d"), firmware ${FW:-bios}"
mkdir -p cfg/cp; cp "$REPO/scripts/ccp-freebsd.sh" cfg/cp/; cp "$HERE/guest-bsd.sh" cfg/cp/; cat "$HERE/answers/$KEY.rules" "$HERE/default-bsd.rules" 2>/dev/null > cfg/cp/rules.txt; cp "$HERE/answers/$KEY.conf" cfg/cp/lists.conf 2>/dev/null; cp "$HERE/answers/$KEY.readme" cfg/cp/readme.txt 2>/dev/null; echo "${MAIN_USER:-}" > cfg/cp/user; grep -qx "$KEY" "$HERE/only-look.txt" 2>/dev/null && touch cfg/cp/only-look
printf 'instance-id: h1\nlocal-hostname: helper\n' > cfg/meta-data
cat > cfg/user-data <<'U'
#!/bin/sh
exec > /dev/ttyu0 2>&1
echo "helper: disks $(sysctl -n kern.disks)"; mkdir -p /cd /p; mount_cd9660 /dev/iso9660/cidata /cd
kldload zfs 2>/dev/null; pool=$(zpool import 2>/dev/null | awk '$1 == "pool:" {print $2; exit}')
if [ -n "$pool" ]; then zpool import -f -N -R /p "$pool"; b=$(zpool get -H -o value bootfs "$pool"); zfs mount "$b"; zfs mount -a; echo "helper: ZFS pool $pool, system $b"
else for x in $(gpart show -p 2>/dev/null | awk '$4 ~ /freebsd-ufs/ {print $3}'); do case $x in vtbd0*) continue ;; esac; fsck_ffs -y /dev/$x; mount -o rw /dev/$x /p && [ -f /p/etc/rc.conf ] && break; umount /p 2>/dev/null; done; fi
[ -f /p/etc/rc.conf ] || { echo "helper: FATAL no FreeBSD system found"; gpart show -p; shutdown -p now; exit; }
mkdir -p /p/root/cp-test /p/usr/local/etc/rc.d; cp /cd/cp/* /p/root/cp-test/
printf '#!/bin/sh\n# PROVIDE: cptest\n# REQUIRE: LOGIN\ncase $1 in start|faststart|onestart|quietstart) /usr/sbin/daemon -f /bin/sh /root/cp-test/guest-bsd.sh ;; esac\n' > /p/usr/local/etc/rc.d/cptest; chmod 755 /p/usr/local/etc/rc.d/cptest
echo "helper: $(cat /p/bin/freebsd-version | sed -nE 's/^USERLAND_VERSION="(.*)"/\1/p'); $(grep -c . /p/etc/rc.conf) lines rc.conf; $(ls -d /p/home/* | xargs)"; grep -v '^#' /p/etc/fstab | grep . | sed 's/^/helper: fstab /'; grep -E 'ifconfig|_enable' /p/etc/rc.conf | sed 's/^/helper: /'
sync; cd /; [ -n "$pool" ] && zpool export "$pool" || umount /p; echo "helper: DONE"; shutdown -p now
U
genisoimage -quiet -J -r -V cidata -o cfg.iso cfg
timeout 600 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 -display none -serial file:res/helper.log -drive file=helper.qcow2,if=virtio -drive file=disk.qcow2,if=virtio,format=qcow2 -cdrom cfg.iso -nic none; grep -a '^helper' res/helper.log | tr -d '\r' | grep -v '_enable\|ifconfig'; grep -aq 'helper: DONE' res/helper.log || die "the helper could not prepare the disk"
truncate -s 256M res.img; parted -s res.img mklabel msdos mkpart primary fat32 1MiB 100%; mformat -i res.img@@1M -v RESULT -F ::
M=$(( ${MEM:-4096} < 4096 ? 4096 : (${MEM:-4096} > 10000 ? 10000 : ${MEM:-4096}) )); id imgvm >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin imgvm; sudo chmod -R a+rwX "$W"; sudo usermod -aG kvm imgvm
Q=(-machine "pc,accel=kvm,vmport=off" -cpu host -smp 4 -m "$M" -rtc base=utc -vga std -display none -monitor "unix:$W/mon,server,nowait" -serial "file:$W/res/serial.log" -netdev "user,id=n0,ipv6=off" -device "e1000,netdev=n0,mac=00:0c:29:4a:10:01" -device "ahci,id=ah" -drive "file=disk.qcow2,if=none,id=d0,format=qcow2,cache=unsafe" -drive "file=res.img,if=none,id=d1,format=raw" -device "ide-hd,drive=d1,bus=ah.5")
# FreeBSD calls a disk by its controller (da0, ada0, nda0), and /etc/fstab can name it: use the kind that VMware used
line=$(grep -iE '^(scsi|sata|nvme|ide)[0-9]+:[0-9]+\.fileName *= *".*\.vmdk"' res/vm.vmx | head -1); ctl=$(sed -nE "s/^$(cut -d: -f1 <<< "$line")\.virtualDev *= *\"(.*)\"/\1/p" res/vm.vmx)
case "$line" in
  scsi*) if [ "$ctl" = pvscsi ]; then Q+=(-device "pvscsi,id=sc"); else Q+=(-device "mptsas1068,id=sc"); fi; Q+=(-device "scsi-hd,drive=d0,bus=sc.0,bootindex=1") ;;
  nvme*) Q+=(-device "nvme,drive=d0,serial=VMWare1,bootindex=1") ;;
  *) Q+=(-device "ide-hd,drive=d0,bus=ah.0,bootindex=1") ;;
esac; log "controller: ${line%%:*} ${ctl:-}"
if [ "${FW,,}" = efi ]; then cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd; chmod a+rw vars.fd; Q+=(-drive "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd" -drive "if=pflash,format=raw,file=vars.fd"); fi
python3 "$HERE/mirror.py" > res/network.txt 2>&1 & MP=$!
for r in "80 3128" "443 3129"; do set -- $r; sudo iptables -t nat -A OUTPUT -m owner --uid-owner imgvm -p tcp --dport "$1" -j REDIRECT --to-ports "$2"; done
sudo iptables -A OUTPUT -m owner --uid-owner imgvm -d 127.0.0.0/8 -p tcp -m multiport --dports 3128,3129,53 -j ACCEPT; sudo iptables -A OUTPUT -m owner --uid-owner imgvm -d 127.0.0.0/8 -p udp --dport 53 -j ACCEPT; sudo iptables -A OUTPUT -m owner --uid-owner imgvm -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; sudo iptables -A OUTPUT -m owner --uid-owner imgvm -j REJECT
sudo -u imgvm curl -s -m 8 -o /dev/null http://example.com/ && die "the network filter does not work"
log "booting ($M MB), at most $MIN minutes"; sudo -u imgvm bash -c 'umask 000; exec qemu-system-x86_64 "$@"' _ "${Q[@]}" >> res/qemu.log 2>&1 & P=$!; s=$SECONDS; seen=0; n=0
while kill -0 $P 2>/dev/null; do sleep 20; n=$((n + 1)); c=$(grep -ac '^cptest' res/serial.log 2>/dev/null); [ "${c:-0}" -gt "$seen" ] && { grep -a '^cptest' res/serial.log | tail -n +$((seen + 1)) | tr -d '\r'; seen=$c; }
  [ $((n % 6)) = 0 ] && echo "screendump $W/res/shots/$(printf %03d $(((SECONDS - s) / 60))).png -f png" | socat - "UNIX-CONNECT:$W/mon" >/dev/null 2>&1
  [ $((SECONDS - s)) -gt $((MIN * 60)) ] && { log "TIME OVER"; echo quit | socat - "UNIX-CONNECT:$W/mon" >/dev/null 2>&1; sleep 5; sudo pkill -u imgvm; break; }; done
grep -a '^cptest' res/serial.log 2>/dev/null | tail -n +$((seen + 1)); kill $MP; log "machine off after $(((SECONDS - s) / 60)) min"; mkdir -p res/guest; mcopy -n -i res.img@@1M ::out.tgz res/out.tgz && tar -xzf res/out.tgz -C res/guest --strip-components=1; grep -h '|' res/guest/run.log 2>/dev/null | cut -c1-160; pack
