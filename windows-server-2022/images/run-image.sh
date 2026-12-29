#!/usr/bin/env bash
# Host side of the practice-image test. Runs on an ubuntu-latest GitHub runner.
#   download -> extract -> read .vmx -> qcow2 overlay -> offline inject
#   -> boot under QEMU/KVM (guest runs images/guest/run.ps1) -> collect results
set -uo pipefail

KEY=${KEY:?}; DRIVE_ID=${DRIVE_ID:?}; TITLE=${TITLE:-$KEY}
REPO=$(cd "$(dirname "$0")/.." && pwd); cd "$REPO"
OUT=$REPO/out/$KEY
W=/var/tmp/cpimg
VM_MINUTES=${VM_MINUTES:-150}
EVIDENCE=""; [ "${UPDATES:-}" = evidence ] && { EVIDENCE=1; UPDATES=no; }      # look only: images/guest/evidence.ps1
UPDATES=${UPDATES:-no}; [ -n "${CONTROL:-}" ] && UPDATES=no      # yes: update step after the scripts; only: nothing but updates
[ "$UPDATES" != no ] && VM_MINUTES=$((VM_MINUTES + 115))
mkdir -p "$OUT/shots"
: > "$OUT/host.log"

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/host.log"; }
die() { log "FATAL: $*"; summary "FAILED: $*"; exit 1; }
summary() { { echo "### $TITLE"; echo; echo "$*"; echo; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
url() { echo "https://drive.usercontent.google.com/download?id=$1&export=download&confirm=t"; }

[ -z "${ONLY:-}" ] && [ -f "$REPO/images/only.txt" ] && ONLY=$(tr -d ' \n' < "$REPO/images/only.txt")
if [ -n "${ONLY:-}" ] && [[ ",${ONLY// /}," != *",$KEY,"* ]]; then log "skipped (only=$ONLY)"; exit 0; fi

# Windows often freezes while it starts on this runner processor (8 of 12 runs, against 0 of 22 on all others, December 2026), and
# such a run wastes a Google Drive download. When one image is run alone, stop before the download; start the run again for another machine.
AGAIN=""; [ -f "$W/ready" ] && [ "${ONLY:-}" = "$KEY" ] && AGAIN=1      # a later round of the same job: the unpacked image is still here
if [ "${ONLY:-}" = "$KEY" ] && [ "${ANY_CPU:-}" != yes ] && grep -q 'EPYC 9V74' /proc/cpuinfo; then
    echo "WRONG MACHINE: EPYC 9V74, nothing downloaded. Start this run again."; rm -rf "$OUT"; exit 75
fi

# Another Google Drive copy of the same file, for when the first one is over its download limit. A Drive address shows whose account it is,
# and logs and results of a public repository are public: so it comes from the event file, never from env, and is hidden in the log.
if [ "${ONLY:-}" = "$KEY" ] && [ -f "${GITHUB_EVENT_PATH:-}" ]; then
    own=$(python3 -I -c 'import json,sys; print((json.load(open(sys.argv[1])).get("inputs") or {}).get("other_copy") or "")' "$GITHUB_EVENT_PATH")
    if [[ "$own" =~ ^[A-Za-z0-9_-]{20,60}$ ]]; then echo "::add-mask::$own"; DRIVE_ID=$own; log "using the other Google Drive copy"; elif [ -n "$own" ]; then die "other_copy is not a Google Drive file id"; fi
fi

# fail fast on PowerShell syntax errors
if command -v pwsh >/dev/null; then
    pwsh -NoProfile -Command '$bad=0; foreach ($f in Get-ChildItem images/guest/*.ps1, scripts/*.ps1) { $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e); if ($e) { $bad++; $e | % { "$($f.Name): $_" } } }; exit $bad' \
        || die "PowerShell parse errors"
    log "PowerShell parse OK"
fi

# ------------------------------------------------------------ tools + disk
if [ -n "$AGAIN" ]; then log "another round with the image unpacked before"; rm -f "$OUT"/pull.*; sudo umount /mnt/w /mnt/bl 2>/dev/null; for d in 0 1 2 3; do sudo qemu-nbd --disconnect /dev/nbd$d >/dev/null 2>&1; done; pkill -x qemu-system-x86 2>/dev/null; sudo rm -rf "$W"/disk*.qcow2 "$W/mon.sock" "$W/BCD" "$W/vars.fd" "$W/pull" "$W/pull.tgz"; fi
log "freeing disk and installing tools"
( sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup \
    /opt/hostedtoolcache/CodeQL /usr/local/share/boost /usr/share/swift 2>/dev/null ) &
sudo apt-get update -qq >/dev/null 2>&1
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils ovmf \
    python3-hivex python3-venv ntfs-3g 7zip aria2 socat dislocker $([ "$UPDATES" != no ] && echo squid) >/dev/null 2>&1 || die "apt install failed"
python3 -m venv --system-site-packages /var/tmp/venv && /var/tmp/venv/bin/pip -q install regipy >/dev/null 2>&1 \
    || log "regipy not installed (only needed if a hive is dirty)"
PY=/var/tmp/venv/bin/python3; [ -x "$PY" ] || PY=python3
wait
sudo mkdir -p "$W" /mnt/w && sudo chown "$USER" "$W"
sudo chmod 666 /dev/kvm
df -h / | tail -1 | tee -a "$OUT/host.log"

# ------------------------------------------------------------ download
cd "$W"
if [ -z "$AGAIN" ]; then
log "downloading $TITLE ($EXPECT_SIZE bytes)"
t0=$(date +%s)
# When Drive's quota is used up it answers with a ~2 KB HTML page instead of the file; aria2c then
# "succeeds" once and the size check below stops the run. (Ranged requests can still return 206 while
# plain ones are refused, so a ranged probe is not a valid availability check.)
ok=0; KEPT=/var/tmp/cpcache
if [ -f "$KEPT/complete" ] && [ "$(stat -c %s "$KEPT/archive" 2>/dev/null)" = "$EXPECT_SIZE" ]; then log "using the copy kept from an earlier run"; ln "$KEPT/archive" archive 2>/dev/null || cp "$KEPT/archive" archive; ok=2; fi
[ $ok = 2 ] || for try in 1 2 3; do
    aria2c -q -x 8 -s 8 -k 64M --file-allocation=none --max-tries=8 --retry-wait=10 \
        --auto-file-renaming=false --allow-overwrite=true -d "$W" -o archive "$(url "$DRIVE_ID")" && { ok=1; break; }
    log "aria2c attempt $try failed"
done
if [ $ok = 0 ]; then
    rm -f archive archive.aria2
    curl -sSL --retry 10 --retry-delay 10 -o archive "$(url "$DRIVE_ID")" || die "download failed"
fi
got=$(stat -c %s archive)
log "downloaded $got bytes in $(( $(date +%s) - t0 ))s"
if [ -n "${EXPECT_SIZE:-}" ] && [ "$got" != "$EXPECT_SIZE" ]; then
    if [ "$got" -lt 1000000 ] && grep -qiE 'quota|too many users|<html' archive 2>/dev/null; then
        die "Google Drive refused the download (too many downloads of this file recently). Try again in a few hours."
    fi
    die "size mismatch: got $got, expected $EXPECT_SIZE"
fi

if [ $ok != 2 ] && [ -d "$KEPT" ] && [ -w "$KEPT" ] && [ -n "${EXPECT_SIZE:-}" ] && [ "$EXPECT_SIZE" -lt 10000000000 ]; then ln archive "$KEPT/archive" 2>/dev/null || cp archive "$KEPT/archive"; date > "$KEPT/complete"; log "keeping a copy for the next run"; fi

if [ -n "${EXTRA_SCORING_ID:-}" ]; then
    curl -sSL --retry 5 -o "$W/scoring.dat" "$(url "$EXTRA_SCORING_ID")" && log "extra scoring.dat: $(stat -c %s "$W/scoring.dat") bytes"
fi

# ------------------------------------------------------------ extract
log "extracting"
t0=$(date +%s)
pwarg="-p-"; [ -n "${ARCHIVE_PW:-}" ] && pwarg="-p$ARCHIVE_PW"   # some images publish an extraction password
7z x -y -bd "$pwarg" -o"$W/ex" archive > "$OUT/extract.log" 2>&1 || { tail -20 "$OUT/extract.log"; die "extract failed"; }
rm -f archive
log "extracted in $(( $(date +%s) - t0 ))s: $(du -sh "$W/ex" | cut -f1)"
touch "$W/ready"
fi
find "$W/ex" -type f -not -path '*/caches/*' -printf '%12s  %P\n' | sort -k2 > "$OUT/files.txt"
df -h / | tail -1 | tee -a "$OUT/host.log"

# ------------------------------------------------------------ read the .vmx
VMX=$(find "$W/ex" -name '*.vmx' | head -1)
[ -n "$VMX" ] || die "no .vmx in archive"
VMDIR=$(dirname "$VMX")
tr -d '\r' < "$VMX" > "$OUT/vm.vmx"
vget() { grep -iE "^$1 *=" "$OUT/vm.vmx" | head -1 | sed -E 's/^[^=]*= *"(.*)".*/\1/'; }
grep -qiE '^(encryption\.|.*keySafe)' "$OUT/vm.vmx" && die "VM is encrypted"
FW=$(vget firmware); MEM=$(vget memsize); NICDEV=$(vget 'ethernet0\.virtualDev'); GOS=$(vget guestOS)
SB=$(vget 'uefi\.secureBoot\.enabled')
DISKS=()
while IFS= read -r line; do
    dev=${line%%.fileName*}; dev=${dev,,}
    f=$(sed -E 's/^[^=]*= *"(.*)".*/\1/' <<<"$line")
    pres=$(vget "${dev}\.present"); dt=$(vget "${dev}\.deviceType")
    [ "${pres,,}" = "false" ] && continue
    [[ "${dt,,}" == cdrom* ]] && continue
    f=${f//\\//}; f=$VMDIR/$(basename "$f")
    [ -f "$f" ] || { log "disk listed in vmx but missing: $f"; continue; }
    DISKS+=("$f"); log "disk: $dev -> $(basename "$f")  [$(vget "${dev%%:*}\.virtualDev")]"
done < <(grep -iE '^(scsi|sata|nvme|ide)[0-9]+:[0-9]+\.fileName *= *".*\.vmdk"' "$OUT/vm.vmx")
[ ${#DISKS[@]} -gt 0 ] || die "no disks found in vmx"
log "vmx: guestOS=$GOS firmware=${FW:-bios} secureBoot=${SB:-no} memsize=$MEM nic=$NICDEV disks=${#DISKS[@]}"
ls "$VMDIR"/*.vmss "$VMDIR"/*.vmem >/dev/null 2>&1 && log "note: VM was saved SUSPENDED; booting cold from disk"

i=0
for f in "${DISKS[@]}"; do
    qemu-img info --backing-chain "$f" > "$OUT/disk$i-info.txt" 2>&1 || { cat "$OUT/disk$i-info.txt"; die "qemu-img cannot read $(basename "$f")"; }
    qemu-img create -q -f qcow2 -b "$(realpath "$f")" -F vmdk "$W/disk$i.qcow2" || die "overlay failed"
    i=$((i+1))
done
NDISK=$i

# ------------------------------------------------------------ offline inject
sudo modprobe nbd max_part=16 || die "no nbd module"
nbd_up()   { sudo qemu-nbd ${3:-} --connect="/dev/nbd$1" -f qcow2 "$2" && sleep 2 && sudo partprobe "/dev/nbd$1" 2>/dev/null; sleep 1; }
nbd_down() { for j in $(seq 0 $((NDISK-1))); do sudo qemu-nbd --disconnect "/dev/nbd$j" >/dev/null 2>&1; done; }

# Mount a partition at /mnt/w. BitLocker volumes are opened with dislocker's clear key (protection suspended);
# a volume locked with a TPM or password cannot be opened outside VMware.
mount_win() {   # $1 partition, $2 ro|rw
    local p=$1 mode=$2 src=$1
    if [ "$(sudo blkid -o value -s TYPE "$p" 2>/dev/null)" = BitLocker ]; then
        sudo mkdir -p /mnt/bl
        local ro=""; [ "$mode" = ro ] && ro="-r"
        if ! sudo dislocker -v -v -v -l "$OUT/dislocker.log" -V "$p" --clearkey $ro -- /mnt/bl >>"$OUT/host.log" 2>&1; then
            log "dislocker could not open BitLocker on $p ($mode). First bytes of the partition and dislocker's reasons:"
            sudo dd if="$p" bs=16 count=1 status=none | od -c | head -2 | tee -a "$OUT/host.log"
            grep -E '\[(CRITICAL|ERROR|WARNING)\]' "$OUT/dislocker.log" 2>/dev/null | tail -8 | tee -a "$OUT/host.log"
            log "Key protectors on the volume (a clear key is needed):"
            sudo dislocker-metadata -V "$p" 2>&1 | grep -iE 'datum value type|protect|entry type' | sort | uniq -c | head -20 | tee -a "$OUT/host.log"
            return 1
        fi
        src=/mnt/bl/dislocker-file; BITLOCKER=1
    fi
    if [ "$mode" = ro ]; then sudo mount -t ntfs-3g -o ro "$src" /mnt/w 2>/dev/null; return $?; fi
    sudo mount -t ntfs-3g -o rw,remove_hiberfile "$src" /mnt/w 2>>"$OUT/host.log" && return 0
    log "NTFS not clean; running ntfsfix -d on the overlay copy"
    sudo ntfsfix -d "$src" >> "$OUT/host.log" 2>&1
    sudo mount -t ntfs-3g -o rw,remove_hiberfile "$src" /mnt/w
}
# The dislocker FUSE mount belongs to root, so check and unmount it as root (a plain `mountpoint` cannot see it).
# Wait for the FUSE daemons (ntfs-3g, dislocker) to exit too, so the next open starts from a clean state.
umount_win() {
    sudo umount /mnt/w 2>/dev/null
    for _ in $(seq 20); do pgrep -x '(mount\.)?ntfs-3g' >/dev/null || break; sleep 1; done
    sudo umount /mnt/bl 2>/dev/null
    for _ in $(seq 20); do pgrep -x 'dislocker(-fuse)?' >/dev/null || break; sleep 1; done
    if sudo mountpoint -q /mnt/bl || pgrep -x 'dislocker(-fuse)?' >/dev/null; then log "warning: dislocker still running after unmount: $(pgrep -a dislocker | head -2 | tr "\n" " ")"; fi
    true
}
BITLOCKER=0; KEEP_RW=0
WINPART=""; WINDISK=""
for j in $(seq 0 $((NDISK-1))); do
    nbd_up "$j" "$W/disk$j.qcow2"
    lsblk -o NAME,SIZE,FSTYPE,LABEL "/dev/nbd$j" | tee -a "$OUT/host.log"
    for p in /dev/nbd${j}p*; do
        ptype=$(sudo blkid -o value -s TYPE "$p" 2>/dev/null)
        case "$ptype" in ntfs|BitLocker) ;; *) continue;; esac
        # dislocker failed twice to reopen Troy's BitLocker volume right after a read-only pass
        # ("Cannot parse volume header"), while the first open always worked. So a BitLocker volume is
        # opened once, read-write, and kept mounted for the injection below.
        if [ "$ptype" = BitLocker ]; then mount_win "$p" rw || continue; else mount_win "$p" ro || continue; fi
        if [ -n "$(sudo find /mnt/w -maxdepth 4 -ipath '/mnt/w/windows/system32/config/system' -print -quit 2>/dev/null)" ]; then
            WINPART=$p; WINDISK=$j
            [ "$ptype" = BitLocker ] && { KEEP_RW=1; break; }
        fi
        umount_win
        [ -n "$WINPART" ] && break
    done
    [ -n "$WINPART" ] && break
done
[ -n "$WINPART" ] || { nbd_down; die "no Windows partition found"; }
WINPNUM=${WINPART##*p}
log "Windows is on disk$WINDISK partition $WINPNUM$( [ $BITLOCKER = 1 ] && echo ' (BitLocker, clear key)')"

# PULL mode: copy top-level folders (e.g. the scoring engine's) off the disk instead of booting.
# The bundle is encrypted to images/evidence-key.pem, so an artifact of this public repo shows nothing.
if [ -n "${PULL_PATHS:-}" ]; then
    [ "${KEEP_RW:-0}" = 1 ] || mount_win "$WINPART" ro || { nbd_down; die "cannot mount Windows read-only"; }
    mkdir -p "$W/pull"
    # a top-level folder (aeacus), or one file or folder deeper down (Program Files/Some Program/x.exe)
    IFS=, read -ra rels <<< "$PULL_PATHS"
    for rel in "${rels[@]}"; do
        src=/mnt/w; IFS=/ read -ra parts <<< "$rel"
        for part in "${parts[@]}"; do src=$(sudo find "$src" -mindepth 1 -maxdepth 1 -iname "$part" -print -quit 2>/dev/null); [ -n "$src" ] || break; done
        if [ -n "$src" ]; then sudo cp -r "$src" "$W/pull/" && log "pulled $rel ($(sudo du -sh "$src" | cut -f1))"; else log "not found: $rel"; fi
    done
    [ -f "$W/scoring.dat" ] && cp "$W/scoring.dat" "$W/pull/extra-scoring.dat"      # the newer scoring file some images need
    GO_ON=""; if [ -n "$EVIDENCE" ] || [ "${SOLVE:-}" = yes ]; then GO_ON=1; fi      # one download, both jobs: copy the folder, then start the image too
    if [ -z "$GO_ON" ]; then umount_win; nbd_down; elif [ "${KEEP_RW:-0}" != 1 ]; then umount_win; fi
    sudo tar -C "$W/pull" -czf "$W/pull.tgz" . || die "tar failed"
    openssl rand -hex 32 > "$W/k.txt"
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$W/pull.tgz" -out "$OUT/pull.tgz.enc" -pass file:"$W/k.txt" || die "encrypt failed"
    openssl pkeyutl -encrypt -pubin -inkey "$REPO/images/evidence-key.pem" -pkeyopt rsa_padding_mode:oaep -in "$W/k.txt" -out "$OUT/pull.key.enc" || die "key wrap failed"
    shred -u "$W/k.txt" 2>/dev/null || rm -f "$W/k.txt"
    log "pull bundle: $(stat -c %s "$OUT/pull.tgz.enc") bytes (encrypted)"
    summary "Pulled ${PULL_PATHS} (encrypted bundle$([ -z "$GO_ON" ] && echo ', no boot'))"
    [ -z "$GO_ON" ] && exit 0
    sudo rm -rf "$W/pull" "$W/pull.tgz"
fi

if [ "${KEEP_RW:-0}" != 1 ]; then mount_win "$WINPART" rw || { nbd_down; die "cannot mount Windows read-write"; }; fi
extra=(--keep "${KEEP:-}"); [ -s "$W/scoring.dat" ] && extra+=(--scoring-dat "$W/scoring.dat")
# Files a solution needs from the internet (the VM has no way out): solve/<image>/fetch.txt = address, SHA-256, name inside the zip, new name
if [ "${SOLVE:-}" = yes ] && [ -f "$REPO/images/solve/$KEY/fetch.txt" ]; then
    while read -r u h member to; do
        case "$u" in https://*) ;; *) continue;; esac
        curl -sSL --retry 5 --max-time 300 -o "$W/fetch.zip" "$u" && python3 -I -c 'import sys,zipfile; open(sys.argv[3],"wb").write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))' "$W/fetch.zip" "$member" "$W/$to" \
            && echo "$h  $W/$to" | sha256sum -c --quiet - && mv "$W/$to" "$REPO/images/solve/$KEY/$to" && log "fetched $to for the solution" || log "could not fetch $to"
        rm -f "$W/fetch.zip"
    done < "$REPO/images/solve/$KEY/fetch.txt"
fi
sudo USER_LIST="${USER_LIST:-}" UPDATES="$UPDATES" EVIDENCE="$EVIDENCE" SOLVE="${SOLVE:-}" KEY="$KEY" CONTROL="${CONTROL:-}" "$PY" "$REPO/images/inject.py" /mnt/w "$OUT" "$REPO" "${extra[@]}" 2>&1 | tee -a "$OUT/host.log"
rc=${PIPESTATUS[0]}
umount_win
# Boot settings (BCD), to explain an image that stops before Windows starts
for p in /dev/nbd${WINDISK}p*; do
    [ "$(sudo blkid -o value -s TYPE "$p" 2>/dev/null)" = vfat ] || continue
    sudo mkdir -p /mnt/efi && sudo mount -o ro "$p" /mnt/efi 2>/dev/null || continue
    b=$(sudo find /mnt/efi -maxdepth 4 -ipath '*/microsoft/boot/bcd' -print -quit); [ -n "$b" ] && sudo cp "$b" "$W/BCD" && sudo chown "$USER" "$W/BCD"
    sudo umount /mnt/efi
done
[ -s "$W/BCD" ] && "$PY" "$REPO/images/bcd.py" "$W/BCD" 2>&1 | tee -a "$OUT/host.log"
nbd_down
[ "$rc" = 0 ] || die "inject failed"

# ------------------------------------------------------------ boot
# The VM never gets internet of its own (restrict=on): the images carry planted malware. For the update step its one way
# out is a proxy that passes requests to Microsoft and Mozilla only. Check that here, before an hour of booting.
NETWAY=""
if [ "$UPDATES" != no ]; then
    sudo cp "$REPO/images/update-proxy.conf" /etc/squid/squid.conf && sudo systemctl restart squid || die "the update proxy did not start"
    ask() { curl -s -m 20 -x http://127.0.0.1:3128 -o /dev/null -w '%{http_code}/%{http_connect}' "$1"; }
    for _ in $(seq 10); do good=$(ask https://product-details.mozilla.org/1.0/firefox_versions.json); [ "$good" = 200/200 ] && break; sleep 2; done
    ms=$(ask http://www.msftconnecttest.com/connecttest.txt); bad=$(ask https://example.com/)
    log "update proxy: Mozilla $good, Microsoft $ms, example.com $bad"
    [ "$good" = 200/200 ] && [ "${bad#*/}" = 403 ] || die "the update proxy does not filter as it should"
    NETWAY=",guestfwd=tcp:10.0.2.100:3128-cmd:socat -t 60 - TCP:127.0.0.1:3128"
fi
case "${NICDEV,,}" in vmxnet3) NIC=vmxnet3;; e1000) NIC=e1000;; *) NIC=e1000e;; esac
MEMQ=$(( ${MEM:-8192} < 6144 ? 6144 : ( ${MEM:-8192} > 10240 ? 10240 : ${MEM:-8192} ) ))
QARGS=(-name cp -machine q35,accel=kvm,vmport=off
       -cpu host,-vmx,-svm,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time
       -smp 4,sockets=1,cores=4 -m "$MEMQ" -rtc base=localtime,clock=host
       -vga std -display none -usb -device usb-tablet
       -monitor "unix:$W/mon.sock,server,nowait" -serial "file:$OUT/serial.log"
       -netdev "user,id=n0,restrict=on$NETWAY" -device "$NIC,netdev=n0")
if [ "${FW,,}" = efi ]; then
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "$W/vars.fd"
    QARGS+=(-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd
            -drive "if=pflash,format=raw,file=$W/vars.fd")
fi
# Windows disk first, all on the q35 AHCI controller (storahci was set to boot-start).
order=("$WINDISK"); for j in $(seq 0 $((NDISK-1))); do [ "$j" != "$WINDISK" ] && order+=("$j"); done
bus=0
for j in "${order[@]}"; do
    QARGS+=(-drive "file=$W/disk$j.qcow2,if=none,id=d$j,format=qcow2,cache=unsafe" -device "ide-hd,drive=d$j,bus=ide.$bus")
    bus=$((bus+1))
done
MAXRESETS=8; nudged=0; onecpu=0; dead=0; switch=0   # Windows sometimes hangs very early on these nested VMs; one CPU avoids the race
log "host CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)"
echo "qemu-system-x86_64 ${QARGS[*]}" >> "$OUT/host.log"
log "booting (nic=$NIC mem=${MEMQ}M firmware=${FW:-bios}); limit ${VM_MINUTES} min"
start=$(date +%s); n=0; seen=0; done_at=0
last_shot_hash=""; same_since=0; resets=0; boots=0; last_wr=-1; wr_since=0
mon() { echo "$1" | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1; }
typed=0
type_text() {      # letters, digits and the backslash, on a US keyboard
    local i c; for ((i = 0; i < ${#1}; i++)); do c=${1:i:1}; case "$c" in [[:upper:]]) c="shift-${c,,}";; "\\") c=backslash;; esac; mon "sendkey $c"; sleep 0.2; done
}
# Sum of write operations on all of the VM's disks; a running Windows writes something every few minutes.
disk_writes() { echo 'info blockstats' | socat -t 2 - "UNIX-CONNECT:$W/mon.sock" 2>/dev/null | grep -oE 'wr_operations=[0-9]+' | awk -F= '{s+=$2} END {print s+0}'; }
# Did the guest finish (run.ps1 logs ALL DONE before powering off)? Read it from the disk, since COM1 is missing on some images.
guest_finished() {
    local ok=1
    nbd_up "$WINDISK" "$W/disk$WINDISK.qcow2" -r
    if mount_win "/dev/nbd${WINDISK}p$WINPNUM" ro; then
        f=$(sudo find /mnt/w -maxdepth 3 -ipath '/mnt/w/cptest/out/run.log' -print -quit 2>/dev/null)
        [ -n "$f" ] && sudo grep -q 'ALL DONE' "$f" && ok=0
    fi
    umount_win; nbd_down
    return $ok
}
while :; do
    boots=$((boots+1)); stopped_by_us=0; last_wr=-1; wr_since=$(( $(date +%s) - start ))
    rm -f "$W/mon.sock"
    qemu-system-x86_64 "${QARGS[@]}" >> "$OUT/qemu.log" 2>&1 &
    QPID=$!
    while kill -0 "$QPID" 2>/dev/null; do
    sleep 30; n=$((n+1))
    el=$(( $(date +%s) - start ))
    if (( n % 2 == 0 )); then
        shot="$OUT/shots/$(printf '%03d' $((el/60))).png"
        mon "screendump $shot -f png"; sleep 2
        # Freeze watchdog: the lock screen's clock changes every minute, so a non-blank screen that stays
        # identical for 15 minutes means Windows hung (seen once on Beyond Journey's End before any script ran).
        # A blank display (screen turned off: a ~3 KB PNG) is normal and never counts; a frozen firmware screen is ~15 KB.
        if [ -s "$shot" ]; then
            h=$(md5sum < "$shot" | cut -c1-32); sz=$(stat -c %s "$shot")
            if [ "$h" != "$last_shot_hash" ] || (( sz < 8000 )); then
                last_shot_hash=$h; same_since=$el; nudged=0
            else
                # A mostly empty screen (under 40 KB) that never changes: Windows hung while starting, or the recovery menu waits for Enter
                idle=$(( el - same_since )); small=0; lim=900; (( sz < 40000 )) && { small=1; lim=480; }
                # Windows installs updates while it restarts, and a reset then breaks it: wait much longer once updates started
                if [ "$UPDATES" != no ] && { grep -q 'running Update.ps1' "$OUT/serial.log" 2>/dev/null || { [ ! -s "$OUT/serial.log" ] && (( el > 2400 )); }; }; then lim=2400; small=0; fi
                if (( small && idle >= 240 && nudged == 0 )); then nudged=1; mon 'sendkey ret'; log "same screen for 4 min: pressed Enter (the recovery menu waits for it)"
                elif (( idle >= lim && resets < MAXRESETS )); then
                    resets=$((resets+1)); nudged=0; same_since=$el; last_shot_hash=""
                    if (( small && resets >= 2 && onecpu == 0 )); then log "same screen for $((idle / 60)) min again: restarting the VM with one CPU"; onecpu=1; switch=1; mon quit; break; fi
                    log "same screen for $((idle / 60)) min: guest looks frozen; resetting the VM (the guest steps resume after a reboot)"; mon system_reset
                fi
            fi
        fi
    fi
    # Second freeze watchdog for a blank screen (Cincinnati Zoo showed nothing all run): no disk writes for 20 minutes.
    if (( n % 2 == 0 && done_at == 0 )); then
        wr=$(disk_writes)
        if [ "$wr" != "$last_wr" ]; then last_wr=$wr; wr_since=$el; dead=0
        elif (( el - wr_since >= 1200 && resets < MAXRESETS && dead )); then
            # Not even the firmware came up after the reset (The New York Times, 25 December): the virtual machine itself hangs, not Windows
            log "the reset changed nothing: stopping the virtual machine program and starting it again"
            resets=$((resets+1)); dead=0; switch=2; mon quit; sleep 10; kill -9 "$QPID" 2>/dev/null; break
        elif (( el - wr_since >= 1200 && resets < MAXRESETS )); then
            dead=1
            log "no disk writes for $(( (el - wr_since) / 60 )) min: guest looks frozen; resetting the VM (the guest steps resume after a reboot)"
            mon system_reset; resets=$((resets+1)); wr_since=$el; same_since=$el; last_shot_hash=""
        fi
    fi
    if [ -f "$OUT/serial.log" ]; then
        total=$(wc -l < "$OUT/serial.log")
        if (( total > seen )); then sed -n "$((seen+1)),${total}p" "$OUT/serial.log" | tr -d '\r' | sed 's/^/  guest: /'; seen=$total; fi
        if (( done_at == 0 )) && grep -q 'ALL DONE' "$OUT/serial.log"; then done_at=$el; fi
        # The guest asks for a person at the keyboard (guest/run.ps1, Wait-SignIn): Ctrl+Alt+Del, then the README's name and password
        if (( typed == 0 )) && grep -q 'HOST PLEASE SIGN IN' "$OUT/serial.log" && [ -s "$REPO/images/solve/$KEY/signin.txt" ]; then
            typed=1; read -r who pw < "$REPO/images/solve/$KEY/signin.txt"; pw=${pw%$'\r'}
            log "typing the sign-in at the keyboard"; mon 'sendkey shift'; sleep 2; mon "screendump $OUT/shots/sign-1.png -f png"; mon 'sendkey ctrl-alt-delete'; sleep 6
            if grep 'HOST PLEASE SIGN IN' "$OUT/serial.log" | grep -q 'name and'; then type_text "$who"; mon 'sendkey tab'; sleep 1; fi
            type_text "$pw"; mon "screendump $OUT/shots/sign-2.png -f png"; mon 'sendkey ret'; sleep 10; mon "screendump $OUT/shots/sign-3.png -f png"
        fi
    fi
    if (( done_at > 0 && el - done_at > 300 )); then log "guest said ALL DONE but did not power off; stopping VM"; stopped_by_us=1; mon quit; break; fi
    if (( el > VM_MINUTES * 60 )); then log "time limit reached; stopping VM"; stopped_by_us=1; mon "screendump $OUT/shots/final.png -f png"; sleep 3; mon quit; break; fi
    # The resets did not help: stop instead of idling until the time limit (it costs runner minutes).
    if (( resets >= MAXRESETS && (el - same_since >= 1200 || el - wr_since >= 1200) )); then log "still frozen 20 min after the last reset; giving up"; stopped_by_us=1; mon "screendump $OUT/shots/final.png -f png"; sleep 3; mon quit; break; fi
    done
    wait "$QPID" 2>/dev/null
    if (( switch )); then
        if (( switch == 2 )); then switch=0; same_since=$(( $(date +%s) - start )); last_shot_hash=""; continue; fi
        switch=0; same_since=$(( $(date +%s) - start )); last_shot_hash=""; n1=()
        for a in "${QARGS[@]}"; do [ "$a" = 4,sockets=1,cores=4 ] && a=1; n1+=("$a"); done; QARGS=("${n1[@]}")
        echo "qemu-system-x86_64 ${QARGS[*]}" >> "$OUT/host.log"; continue
    fi
    (( stopped_by_us )) && break
    (( done_at > 0 )) && break
    # The guest powered itself off. Normal at the end, but a planted task can shut the PC down early
    # (Among the Reindeer: shutdown.exe /s /t 1600). Then boot it again: run.ps1 resumes from its saved step.
    if guest_finished; then break; fi
    el=$(( $(date +%s) - start ))
    if (( boots >= 3 || el > VM_MINUTES * 60 )); then log "guest powered off before finishing, and no boots or time are left"; break; fi
    log "guest powered off before finishing (a planted shutdown?); booting it again to resume (boot $((boots+1)))"
done
log "VM stopped after $(( ($(date +%s) - start) / 60 )) min ($boots boot(s))"
cat "$OUT/qemu.log" >> "$OUT/host.log"
if [ "$UPDATES" != no ]; then
    sudo cat /var/log/squid/access.log > "$OUT/updates-net.log" 2>/dev/null
    log "what the VM asked the update proxy for (times, answer, site):"
    awk '{u=$6; sub(/^https?:\/\//,"",u); sub(/[:\/].*/,"",u); mb[$7" "u]+=$4; n[$7" "u]++} END {for (k in n) printf "%6d  %s  %.0f MB\n", n[k], k, mb[k]/1048576}' "$OUT/updates-net.log" | sort -rn | head -40 | tee -a "$OUT/host.log"
fi

# ------------------------------------------------------------ collect
nbd_up "$WINDISK" "$W/disk$WINDISK.qcow2" -r
if ! mount_win "/dev/nbd${WINDISK}p$WINPNUM" ro; then
    log "first mount for collecting failed; reconnecting the disk and trying once more"
    umount_win; nbd_down; sleep 3; nbd_up "$WINDISK" "$W/disk$WINDISK.qcow2" -r
    mount_win "/dev/nbd${WINDISK}p$WINPNUM" ro || log "could not mount Windows to collect results"
fi
if mountpoint -q /mnt/w; then
    sudo "$PY" "$REPO/images/collect.py" /mnt/w "$OUT" 2>&1 | tee -a "$OUT/host.log"
fi
umount_win
nbd_down
sudo chown -R "$USER" "$OUT"
# What the look-only mode collected holds the questions and the image's own files, and artifacts of a public repository are public: encrypt it
if [ -d "$OUT/guest/evidence" ]; then
    openssl rand -hex 32 > "$W/k.txt"
    tar -C "$OUT/guest" -czf - evidence | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -out "$OUT/evidence.tgz.enc" -pass file:"$W/k.txt" \
        && openssl pkeyutl -encrypt -pubin -inkey "$REPO/images/evidence-key.pem" -pkeyopt rsa_padding_mode:oaep -in "$W/k.txt" -out "$OUT/evidence.key.enc" || log "encrypting the evidence failed"
    rm -rf "$OUT/guest/evidence"; shred -u "$W/k.txt"; log "evidence: $(stat -c %s "$OUT/evidence.tgz.enc") bytes, encrypted"
fi
# Results are public: hide Windows product keys (System Hardening 9 asks for one, and a correct answer stands in the score report)
grep -rlaE '\b([A-Z0-9]{5}-){4}[A-Z0-9]{5}\b' "$OUT" --include='*.txt' --include='*.log' --include='*.html' --include='*.md' 2>/dev/null | while read -r f; do sed -i -E 's/\b([B-DF-HJKMNP-RTV-Y2346-9]{5}-)([B-DF-HJKMNP-RTV-Y2346-9]{5}-){3}[B-DF-HJKMNP-RTV-Y2346-9]{5}\b/\1(hidden)/g' "$f"; done
"$PY" "$REPO/images/summarize.py" "$OUT" "$TITLE" | tee "$OUT/summary.md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
cat "$OUT/summary.md"
log "done"
