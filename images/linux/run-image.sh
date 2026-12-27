#!/usr/bin/env bash
# Boots one community practice image (VMware, Linux) under QEMU/KVM on a GitHub runner and tests scripts/ccp-script.sh in it.
#   download -> unpack -> overlay disk -> put guest.sh, the script and the answers into it -> boot -> collect
# Only scores go to the public log. README, reports and logs are encrypted with pubkey.pem, so that nobody's practice is spoiled.
set -uo pipefail
KEY=${KEY:?}; URL=${URL:?}; HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
W=${W:-/mnt/img}; OUT=$REPO/out/$KEY; MIN=${VM_MINUTES:-95}
only=$(grep -v '^#' "$HERE/only.txt" 2>/dev/null | tr -s ' \n' ' ')
if [[ -n "${only// /}" && " $only " != *" $KEY "* ]]; then echo "skipped (only: $only)"; exit 0; fi
sudo mkdir -p "$W" /mnt/root; sudo chown "$USER" "$W"; mkdir -p "$W/res/shots" "$OUT"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$W/res/host.log"; }
pack() {
  sudo chown -R "$USER" "$W/res"; tar -C "$W/res" -czf "$W/res.tgz" . && openssl rand -hex 32 > "$W/k" &&
  openssl enc -aes-256-cbc -pbkdf2 -salt -in "$W/res.tgz" -out "$OUT/res.enc" -pass "file:$W/k" && openssl pkeyutl -encrypt -pubin -inkey "$HERE/pubkey.pem" -pkeyopt rsa_padding_mode:oaep -in "$W/k" -out "$OUT/key.enc"
  rm -f "$W/k"; log "result packed: $(stat -c %s "$OUT/res.enc") bytes"
}
die() { log "FATAL: $*"; pack; exit 1; }

log "room and tools"; (sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache /usr/local/share/boost /usr/share/swift 2>/dev/null) &
sudo apt-get update -qq >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils ovmf 7zip aria2 socat lvm2 >/dev/null 2>&1 || die "apt"
wait; sudo chmod 666 /dev/kvm; df -h / "$W" | tee -a "$W/res/host.log"

cd "$W" || exit 1; t0=$SECONDS
case "$URL" in http*) u=$URL ;; *) u="https://drive.usercontent.google.com/download?id=$URL&export=download&confirm=t" ;; esac
for try in 1 2 3; do aria2c -q -x 8 -s 8 -k 64M --file-allocation=none --max-tries=8 --retry-wait=10 --allow-overwrite=true --auto-file-renaming=false -o archive "$u" && break; log "download attempt $try failed"; sleep 20; done
size=$(stat -c %s archive 2>/dev/null || echo 0); log "downloaded $size bytes in $((SECONDS - t0)) s"; [ "$size" -gt 100000000 ] || die "no image came (Google's limit for this file?): $(head -c 300 archive 2>/dev/null | tr -d '\0' | sed 's/<[^>]*>/ /g')"
t0=$SECONDS; 7z x -y -bd "-p${ARCHIVE_PW:--}" -oex archive > res/unpack.log 2>&1 || { tail -5 res/unpack.log; die "unpack"; }
rm -f archive; find ex -name '*.ova' -exec sh -c 'tar -xf "$1" -C "$(dirname "$1")" && rm -f "$1"' _ {} \;
log "unpacked in $((SECONDS - t0)) s: $(du -sh ex | cut -f1)"; find ex -type f -printf '%12s %P\n' > res/files.txt; df -h "$W" | tail -1

VMX=$(find ex -name '*.vmx' -not -name '*.vmxf' | head -1); DISKS=(); FW=bios; MEM=4096
if [ -n "$VMX" ]; then
  tr -d '\r' < "$VMX" > res/vm.vmx; vget() { grep -iE "^$1 *=" res/vm.vmx | head -1 | sed -E 's/^[^=]*= *"(.*)".*/\1/'; }
  grep -qiE '^encryption\.' res/vm.vmx && die "the VM is encrypted"
  FW=$(vget firmware); MEM=$(vget memsize)
  while IFS= read -r l; do f=$(sed -E 's/^[^=]*= *"(.*)".*/\1/' <<< "$l"); f="$(dirname "$VMX")/$(basename "${f//\\//}")"; [ -f "$f" ] && DISKS+=("$f"); done < <(grep -iE '^(scsi|sata|nvme|ide)[0-9]+:[0-9]+\.fileName *= *".*\.vmdk"' res/vm.vmx)
else grep -qi 'firmware.*efi' $(find ex -name '*.ovf') /dev/null && FW=efi; while IFS= read -r f; do DISKS+=("$f"); done < <(find ex -name '*.vmdk' | sort); fi
[ ${#DISKS[@]} -gt 0 ] || die "no disk found"
for i in "${!DISKS[@]}"; do qemu-img info "${DISKS[$i]}" > "res/disk$i.txt" 2>&1; qemu-img create -q -f qcow2 -b "$(realpath "${DISKS[$i]}")" -F vmdk "disk$i.qcow2" || die "overlay"; done
log "${#DISKS[@]} disk(s), firmware ${FW:-bios}, memory ${MEM:-?}"

sudo modprobe nbd max_part=16 || die "nbd"
down() { sudo umount /mnt/root 2>/dev/null || log "umount failed"; sudo vgchange -an >/dev/null 2>&1; for i in "${!DISKS[@]}"; do sudo qemu-nbd -d "/dev/nbd$i" >/dev/null 2>&1; done; sleep 1; }
up() {   # mounts the root file system of the image at /mnt/root
  local i p; for i in "${!DISKS[@]}"; do sudo qemu-nbd ${2:-} -c "/dev/nbd$i" -f qcow2 "disk$i.qcow2" || return 1; done; sleep 3; for i in "${!DISKS[@]}"; do sudo partprobe "/dev/nbd$i" 2>/dev/null; done; sudo vgchange -ay >/dev/null 2>&1; sleep 1
  for p in /dev/nbd?p* $(sudo lvs --noheadings -o lv_path 2>/dev/null); do sudo mount -o "$1" "$p" /mnt/root 2>/dev/null || continue
    [ -e /mnt/root/etc/os-release ] && [ -d /mnt/root/root ] && { ROOTDEV=$p; return 0; }; sudo umount /mnt/root; done; return 1
}
up rw || { lsblk -f /dev/nbd0 | tee -a res/host.log; down; die "no Linux system found on the disks"; }
R=/mnt/root; log "system on $ROOTDEV: $(sudo grep -h PRETTY_NAME $R/etc/os-release)"
sudo mkdir -p $R/root/cp-test && sudo cp "$REPO/scripts/ccp-script.sh" "$HERE/answer.py" "$HERE/guest.sh" "$HERE/facts-linux.sh" $R/root/cp-test/; [ -f "$HERE/only-facts" ] && sudo touch $R/root/cp-test/only-facts
cat "$HERE/answers/$KEY.rules" "$HERE/default.rules" 2>/dev/null | sudo tee $R/root/cp-test/rules.txt >/dev/null
[ -n "${MAIN_USER:-}" ] && echo "$MAIN_USER" | sudo tee $R/root/cp-test/user >/dev/null
[ -f "$HERE/only-look.txt" ] && grep -qx "$KEY" "$HERE/only-look.txt" && sudo touch $R/root/cp-test/only-look
printf '[Unit]\nDescription=cptest\nAfter=network.target\n[Service]\nType=simple\nExecStart=/bin/bash /root/cp-test/guest.sh\nKillMode=process\n[Install]\nWantedBy=multi-user.target\n' | sudo tee $R/etc/systemd/system/cptest.service >/dev/null
sudo mkdir -p $R/etc/systemd/system/multi-user.target.wants $R/etc/systemd/network; sudo ln -sf /etc/systemd/system/cptest.service $R/etc/systemd/system/multi-user.target.wants/cptest.service
nic=$(sudo grep -rhoE '\bens[0-9]+\b' $R/etc/netplan $R/etc/network/interfaces $R/etc/NetworkManager/system-connections 2>/dev/null | sort | uniq -c | sort -rn | awk 'NR==1 {print $2}'); [ -n "$nic" ] || nic=ens33
printf '[Match]\nMACAddress=00:0c:29:4a:10:01\n[Link]\nName=%s\n' "$nic" | sudo tee $R/etc/systemd/network/10-cptest.link >/dev/null
{ sudo ls -la $R/opt $R/home $R/root; ls -la $R/etc/systemd/system/default.target $R/etc/systemd/system/multi-user.target.wants; sudo cat $R/etc/fstab; file $R/bin/bash $R/sbin/init; } > res/before.txt 2>&1; sync; down

M=$(( ${MEM:-4096} < 6144 ? 6144 : (${MEM:-4096} > 11000 ? 11000 : ${MEM:-4096}) ))
Q=(-machine q35,accel=kvm,vmport=off -cpu host -smp 4 -m "$M" -rtc base=utc -vga std -display none -usb -device usb-tablet -monitor "unix:$W/mon,server,nowait" -serial "file:$W/res/serial.log"
   -netdev user,id=n0,ipv6=off -device e1000,netdev=n0,mac=00:0c:29:4a:10:01)
if [ "${FW,,}" = efi ]; then cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd; Q+=(-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive "if=pflash,format=raw,file=vars.fd"); fi
for i in "${!DISKS[@]}"; do Q+=(-drive "file=disk$i.qcow2,if=none,id=d$i,format=qcow2,cache=unsafe,discard=unmap" -device "ide-hd,drive=d$i,bus=ide.$i"); done
# The machine runs as its own user, whose network traffic ends in mirror.py (package servers only). Names are answered, nothing else gets out
id imgvm >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin imgvm; sudo chmod -R a+rwX "$W"; sudo usermod -aG kvm imgvm
python3 "$HERE/mirror.py" > res/network.txt 2>&1 & MP=$!
for r in "80 3128" "443 3129"; do set -- $r; sudo iptables -t nat -A OUTPUT -m owner --uid-owner imgvm -p tcp --dport "$1" -j REDIRECT --to-ports "$2"; done
sudo iptables -A OUTPUT -m owner --uid-owner imgvm -d 127.0.0.0/8 -p tcp -m multiport --dports 3128,3129,53 -j ACCEPT; sudo iptables -A OUTPUT -m owner --uid-owner imgvm -d 127.0.0.0/8 -p udp --dport 53 -j ACCEPT
sudo iptables -A OUTPUT -m owner --uid-owner imgvm -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; sudo iptables -A OUTPUT -m owner --uid-owner imgvm -j REJECT; sudo ip6tables -A OUTPUT -m owner --uid-owner imgvm -j REJECT
sudo -u imgvm curl -s -m 8 -o /dev/null -w 'package server %{http_code}\n' http://deb.debian.org/debian/ | tee -a res/host.log; sudo -u imgvm curl -s -m 8 -o /dev/null http://example.com/ && die "the network filter does not work"; sudo -u imgvm timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/8080' 2>/dev/null && die "the network filter does not work"
log "booting ($nic, $M MB), at most $MIN minutes"; sudo -u imgvm bash -c 'umask 000; exec qemu-system-x86_64 "$@"' _ "${Q[@]}" >> res/qemu.log 2>&1 & P=$!; s=$SECONDS; seen=0; n=0
while kill -0 $P 2>/dev/null; do
  sleep 20; n=$((n + 1)); if [ -f res/serial.log ]; then c=$(grep -ac '^cptest' res/serial.log); [ "$c" -gt "$seen" ] && { grep -a '^cptest' res/serial.log | tail -n +$((seen + 1)) | tr -d '\r'; seen=$c; }; fi
  [ $((n % 6)) = 0 ] && { echo "screendump $W/res/shots/$(printf %03d $(((SECONDS - s) / 60))).png -f png" | socat - "UNIX-CONNECT:$W/mon" >/dev/null 2>&1; }
  [ $((SECONDS - s)) -gt $((MIN * 60)) ] && { log "TIME OVER"; echo quit | socat - "UNIX-CONNECT:$W/mon" >/dev/null 2>&1; sleep 5; sudo pkill -u imgvm; break; }
done
grep -a '^cptest' res/serial.log 2>/dev/null | tail -n +$((seen + 1)); kill $MP 2>/dev/null; log "machine off after $(((SECONDS - s) / 60)) min"
up ro -r || { down; up ro,noload -r; } || { down; up rw; } || log "cannot read the disk"; sudo cp -r /mnt/root/root/cp-test/out res/guest 2>/dev/null; down
grep -h '|' res/guest/run.log 2>/dev/null | cut -c1-160; pack
