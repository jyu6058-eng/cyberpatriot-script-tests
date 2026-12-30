#!/usr/bin/env bash
# Tests Harden.ps1 on a real Windows Server 2022 domain controller. Runs on a GitHub ubuntu runner: takes Microsoft's free evaluation
# disk, lets it set itself up without questions, makes it a domain controller (guest.ps1) and runs test.ps1 in it.
# GitHub's own Windows machines can't do this, because a new domain controller has to restart.
set -uo pipefail
cd "$(dirname "$0")/../.."; HERE=$PWD/tests/dc; OUT=$PWD/out/dc; W=/var/tmp/dc; mkdir -p "$OUT"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/host.log"; }
die() { log "FATAL: $*"; exit 1; }
VHD='https://go.microsoft.com/fwlink/p/?linkid=2195166&clcid=0x409&culture=en-us&country=us'
SMP=4; grep -q 'EPYC 9V74' /proc/cpuinfo && SMP=1      # Windows often freezes while starting on this processor with more than one CPU
log "host CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2), VM gets $SMP"
( sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL ) &
sudo apt-get update -qq >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils ovmf ntfs-3g aria2 socat >/dev/null 2>&1 || die 'apt'
wait; sudo mkdir -p "$W" /mnt/w; sudo chown "$USER" "$W"; sudo chmod 666 /dev/kvm; sudo modprobe nbd max_part=16

real=$(curl -sIL -o /dev/null -w '%{url_effective}' "$VHD"); case "$real" in https://*.microsoft.com/*.vhd) ;; *) die "unexpected address: $real";; esac
log "downloading ${real##*/}"
aria2c -q -x 8 -s 8 -k 64M --file-allocation=none --max-tries=8 --retry-wait=10 -d "$W" -o base.vhd "$real" || die 'download'
qemu-img info -f vpc "$W/base.vhd" | tee -a "$OUT/host.log"
qemu-img create -q -f qcow2 -b "$W/base.vhd" -F vpc "$W/disk.qcow2" || die 'overlay'

mount_windows() {      # $1 = rw or ro
    local o=(); [ "$1" = ro ] && o=(-r); sudo qemu-nbd "${o[@]}" -f qcow2 -c /dev/nbd0 "$W/disk.qcow2" || return 1
    sleep 3; sudo partprobe /dev/nbd0 2>/dev/null; sleep 2
    for p in /dev/nbd0p*; do
        [ "$(sudo blkid -o value -s TYPE "$p")" = ntfs ] || continue
        sudo mount -t ntfs-3g -o "$1" "$p" /mnt/w 2>>"$OUT/host.log" || continue
        [ -d /mnt/w/Windows/System32 ] && return 0; sudo umount /mnt/w
    done; return 1
}
unmount() { sudo umount /mnt/w 2>/dev/null; sync; sudo qemu-nbd -d /dev/nbd0 >/dev/null 2>&1; sleep 2; }

mount_windows rw || { sudo fdisk -l /dev/nbd0; die 'no Windows partition'; }
FW=bios; sudo fdisk -l /dev/nbd0 | tee -a "$OUT/host.log" | grep -q 'EFI System' && FW=efi
sudo mkdir -p /mnt/w/cptest /mnt/w/Windows/Setup/Scripts /mnt/w/Windows/Panther
sudo cp scripts/Harden.ps1 "$HERE/guest.ps1" "$HERE/test.ps1" /mnt/w/cptest/
sudo cp ../scripts/Harden.ps1 /mnt/w/cptest/Harden-general.ps1
pw="Cp9-$(openssl rand -hex 12)"; echo "::add-mask::$pw"      # only for this machine, which is thrown away
sed "s/@@PASSWORD@@/$pw/" "$HERE/unattend.xml" | sudo tee /mnt/w/Windows/Panther/unattend.xml >/dev/null
printf '%s\r\n' '@echo off' 'schtasks /create /f /tn cpdc /sc onstart /ru SYSTEM /rl highest /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\cptest\guest.ps1"' 'schtasks /run /tn cpdc' \
    | sudo tee /mnt/w/Windows/Setup/Scripts/SetupComplete.cmd >/dev/null
unmount

Q=(-machine q35,accel=kvm,vmport=off -cpu host,-vmx,-svm,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time -smp "$SMP" -m 8192 -rtc base=utc
   -vga std -display none -usb -device usb-tablet -monitor "unix:$W/mon,server,nowait" -serial "file:$OUT/serial.log"
   -netdev user,id=n0,restrict=on -device e1000e,netdev=n0      # no way out of the VM
   -drive "file=$W/disk.qcow2,if=none,id=d0,format=qcow2,cache=unsafe" -device ide-hd,drive=d0,bus=ide.0)
if [ "$FW" = efi ]; then cp /usr/share/OVMF/OVMF_VARS_4M.fd "$W/vars.fd"; Q+=(-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive "if=pflash,format=raw,file=$W/vars.fd"); fi
mon() { echo "$1" | socat - "UNIX-CONNECT:$W/mon" >/dev/null 2>&1; }
log "starting the VM ($FW)"; qemu-system-x86_64 "${Q[@]}" 2>&1 | tee -a "$OUT/host.log" & start=$(date +%s); seen=0; n=0; mkdir -p "$OUT/shots"; last=$start
while sleep 20; pgrep -x qemu-system-x86 >/dev/null; do
    now=$(date +%s); n=$((n+1)); (( n % 6 )) || mon "screendump $OUT/shots/$(printf %03d $(( (now-start)/60 ))).png -f png"
    total=$(wc -l < "$OUT/serial.log" 2>/dev/null || echo 0); (( total > seen )) && { sed -n "$((seen+1)),${total}p" "$OUT/serial.log" | tr -d '\r'; seen=$total; last=$now; }
    if (( now - last > 1800 )); then log 'nothing from the VM for 30 min: reset'; mon system_reset; last=$now; fi
    if (( now - start > 5400 )); then log 'time limit'; mon quit; sleep 5; fi
done
log "VM off after $(( ($(date +%s)-start)/60 )) min"
mount_windows ro && sudo cp -r /mnt/w/cptest/out "$OUT/guest"; sudo cp /mnt/w/Windows/Panther/UnattendGC/setupact.log "$OUT/" 2>/dev/null; unmount
sudo chown -R "$USER" "$OUT"; L=$OUT/guest/guest.log
{ echo '### Harden.ps1 on a domain controller'; echo; echo '```'; grep -E 'PASS|FAILED|info:|done:|STOPPED|DONE' "$L" 2>/dev/null || echo 'no result'; echo '```'; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
grep -q 'ALL DONE, 0 failed' "$L" 2>/dev/null
