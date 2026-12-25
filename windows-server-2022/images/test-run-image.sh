#!/usr/bin/env bash
# Offline test of the freeze watchdogs in run-image.sh: the real boot loop, with a pretended QEMU, monitor, disk and clock.
# Nothing is started or mounted. usage: [ONLY=pattern] bash test-run-image.sh [path to another run-image.sh]
SRC=${1:-$(dirname "$0")/run-image.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
sed -n '/^QARGS=(-name/,/^log "VM stopped after/p' "$SRC" | tr -d '\r' > "$T/loop.sh"
[ "$(wc -l < "$T/loop.sh")" -gt 100 ] || { echo "FAIL  boot loop not found in $SRC"; exit 1; }

# A scenario is a function `state <QEMU start> <resets in this start> <seconds since that start or reset> <cpus>` that prints one word:
#   ok        Windows runs and writes to the disk          black     blank screen and nothing happens; the firmware wrote its line
#   dead      like black, but without the firmware's line   paused    dead, and QEMU says so
#   reading   blank, only reads the disk                    logo      a firmware picture that never changes
#   off       the guest powers off before it is finished    done      it is finished and powers off
#   stuck     dead, and QEMU does not react to quit
run() {   # name, FW, UPDATES, VM_MINUTES, serial (yes = the firmware or guest writes to it)
    (
    D=$T/$1; mkdir -p "$D/out/shots" "$D/w"; exec 9>&2 > "$D/console" 2>&1
    OUT=$D/out W=$D/w KEY=t FW=$2 UPDATES=$3 VM_MINUTES=$4 COM=$5 NETWAY="" NIC=e1000e MEMQ=6144 NDISK=1 WINDISK=0 WINPNUM=3
    : > "$OUT/host.log"; NOW=1000; echo 0 > "$D/starts"
    log() { echo "[$((NOW - 1000))] $*" >> "$OUT/host.log"; }
    date() { case "$*" in *%s*) echo $NOW;; *) echo x;; esac; }
    sleep() { NOW=$((NOW + ${1%%.*})); [ $((NOW - 1000)) -lt 40000 ] || { log "TEST: endless"; kill -9 "$(cat "$D/pid")"; exit 9; }; }
    cp() { :; }; nbd_up() { :; }; nbd_down() { :; }; umount_win() { :; }; mount_win() { return 0; }; qemu-img() { echo "checked"; }
    sudo() { case "$1" in find) echo "$D/finished";; grep) [ -e "$D/finished" ];; esac; }
    qemu-system-x86_64() {
        echo $(( $(cat "$D/starts") + 1 )) > "$D/starts"; echo 0 > "$D/resets"; echo "$NOW" > "$D/since"; echo 0 > "$D/rd"; echo 0 > "$D/wr"; rm -f "$D/quit"
        case " $* " in *" -smp 4,"*) echo 4 > "$D/cpus";; *) echo 1 > "$D/cpus";; esac
        case " $* " in *append=on*) ;; *) : > "$OUT/serial.log";; esac
        fw; touch "$W/mon.sock"; for _ in $(seq 3000); do [ -e "$D/quit" ] && break; command sleep 0.02; done   # at most about a minute, so that the test ends
    }
    now() { state "$(cat "$D/starts")" "$(cat "$D/resets")" $((NOW - $(cat "$D/since"))) "$(cat "$D/cpus")"; }
    fw() { case "$(now)" in dead|paused|stuck) ;; *) [ "$COM" = yes ] && echo "BdsDxe: starting Boot" >> "$OUT/serial.log";; esac; }
    end() { [ "$(cat "$D/pid")" ] && touch "$D/quit" && command sleep 0.1; }
    socat() {   # the monitor
        local cmd s; read -r cmd; [ -e "$W/mon.sock" ] || return 1; s=$(now)
        case "$cmd" in
            screendump*) set -- $cmd; case "$s" in ok) head -c 50000 /dev/zero | tr '\0' x > "$2"; echo "$NOW" >> "$2";; logo) head -c 15000 /dev/zero > "$2";; *) head -c 3057 /dev/zero > "$2";; esac;;
            'info blockstats')
                case "$s" in off) end;; done) touch "$D/finished"; end;; esac
                case "$s" in ok) echo $(( $(cat "$D/wr") + 1 )) > "$D/wr";; reading) echo $(( $(cat "$D/rd") + 1 )) > "$D/rd";; esac
                printf 'd0: rd_operations=%s wr_operations=%s\r\n' "$(cat "$D/rd")" "$(cat "$D/wr")";;
            'info status') if [ "$s" = paused ]; then printf 'VM status: paused (internal-error)\r\n'; else printf 'VM status: running\r\n'; fi;;
            'info registers -a') printf 'RIP=fffff80000000000 HLT=1\r\n';;
            system_reset) echo $(( $(cat "$D/resets") + 1 )) > "$D/resets"; echo "$NOW" > "$D/since"; fw;;
            quit) [ "$s" = stuck ] || end;;
        esac
    }
    kill() { if [ "$1" = -0 ]; then builtin kill "$@"; else log "TEST: kill $1"; builtin kill -9 "${!#}"; command sleep 0.1; fi; }
    . "$D/state.sh"
    # the pid is only known after the start, so the pretended monitor reads it from here
    sed 's/^    QPID=\$!$/    QPID=$!; echo $QPID > "$D\/pid"; while [ ! -e "$W\/mon.sock" ]; do command sleep 0.02; done/' "$T/loop.sh" > "$D/loop.sh"; echo 1 > "$D/pid"
    . "$D/loop.sh"
    )
}
bad=0
expect() {   # name, pattern that must be in host.log (or !pattern that must not)
    local n=$1 h=$T/$1/out/host.log p; shift; want "$n" || return
    for p in "$@"; do
        case "$p" in
            !*) if grep -qE -- "${p#!}" "$h"; then echo "FAIL  $n: found '${p#!}'"; bad=1; sed 's/^/        /' "$h" | cut -c1-200; return; fi;;
            *) if ! grep -qE -- "$p" "$h"; then echo "FAIL  $n: missing '$p'"; bad=1; sed 's/^/        /' "$h" | cut -c1-200; return; fi;;
        esac
    done
    echo "ok    $n"
}
want() { [[ $1 =~ ${ONLY:-.} ]]; }
scenario() { want "$1" || return; mkdir -p "$T/$1"; cat > "$T/$1/state.sh"; run "$1" "$2" "$3" "$4" "$5" & }

AGAIN='starting QEMU again with the same disks'
scenario hung-qemu efi no 150 yes <<'S'
state() { if [ $1 = 1 ]; then [ $2 = 0 ] && [ $3 -lt 1700 ] && echo ok || echo dead; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario one-cpu efi no 150 yes <<'S'
state() { if [ $1 = 1 ] && [ $2 = 0 ] && [ $3 -lt 600 ]; then echo ok; elif [ $4 = 4 ]; then echo dead; elif [ $3 -lt 1500 ]; then echo ok; else echo done; fi; }
S
scenario never-comes-back efi no 265 yes <<'S'
state() { [ $1 = 1 ] && [ $2 = 0 ] && [ $3 -lt 600 ] && echo ok || echo dead; }
S
scenario time-limit efi no 60 yes <<'S'
state() { [ $1 = 1 ] && [ $2 = 0 ] && [ $3 -lt 600 ] && echo ok || echo dead; }
S
scenario paused efi no 150 yes <<'S'
state() { if [ $1 = 1 ]; then [ $2 = 0 ] && [ $3 -lt 600 ] && echo ok || echo paused; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario stuck-qemu efi no 150 yes <<'S'
state() { if [ $1 = 1 ]; then [ $2 = 0 ] && [ $3 -lt 600 ] && echo ok || echo stuck; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario reset-helps efi no 150 yes <<'S'
state() { if [ $2 = 0 ]; then [ $3 -lt 600 ] && echo ok || echo black; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario bios-no-serial bios no 150 no <<'S'
state() { if [ $2 = 0 ]; then [ $3 -lt 600 ] && echo ok || echo black; elif [ $3 -lt 900 ]; then echo reading; else [ $3 -lt 2500 ] && echo ok || echo done; fi; }
S
scenario bios-dead bios no 150 no <<'S'
state() { if [ $1 = 1 ]; then [ $2 = 0 ] && [ $3 -lt 600 ] && echo ok || echo dead; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario efi-reads-only efi no 150 yes <<'S'
state() { if [ $1 = 1 ]; then if [ $2 = 0 ]; then [ $3 -lt 600 ] && echo ok || echo dead; else [ $3 -lt 3 ] && echo dead || echo reading; fi; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario slow-start-in-updates bios yes 265 no <<'S'
state() { if [ $2 = 0 ]; then [ $3 -lt 3000 ] && echo ok || echo black; elif [ $3 -lt 500 ]; then echo dead; else [ $3 -lt 2500 ] && echo ok || echo done; fi; }
S
scenario healthy efi no 150 yes <<'S'
state() { [ $3 -lt 5000 ] && echo ok || echo done; }
S
scenario early-hang efi no 150 yes <<'S'
state() { if [ $4 = 4 ]; then echo logo; else [ $3 -lt 1500 ] && echo ok || echo done; fi; }
S
scenario freeze-then-two-shutdowns efi no 265 yes <<'S'
state() { case $1 in 1) [ $2 = 0 ] && [ $3 -lt 600 ] && echo ok || echo dead;; 2|3) [ $3 -lt 900 ] && echo ok || echo off;; *) [ $3 -lt 1500 ] && echo ok || echo done;; esac; }
S
wait
expect hung-qemu "no sign of life 1[5-9][0-9] s after the last reset: $AGAIN \(" 'QEMU says: running; CPUs: RIP=fffff' '1 boot\(s\), 2 reset' '!one CPU' '!giving up'
expect one-cpu "after the last reset: $AGAIN \(" "after the last restart: $AGAIN, now with one CPU" '^qemu-system.* -smp 1 ' '3 reset' '!giving up'
expect never-comes-back 'restart 8 of 8' 'giving up' '!9 of 8' '!TEST: endless'
expect time-limit 'time limit reached' '!TEST: endless'
expect paused "QEMU is not running but 'paused \(internal-error\)': $AGAIN \(" '1 boot\(s\), 2 reset' '!no sign of life'
expect stuck-qemu 'does not react to quit' 'TEST: kill' '1 boot\(s\), 2 reset' '!TEST: endless'
expect reset-helps 'resetting the VM' "!$AGAIN" '1 boot\(s\), 1 reset'
expect bios-no-serial 'resetting the VM' "!$AGAIN" '1 reset'
expect bios-dead "after the last reset: $AGAIN \(" '2 reset'
expect efi-reads-only "after the last reset: $AGAIN \(" '2 reset'
expect slow-start-in-updates 'resetting the VM' "!$AGAIN" '1 reset'
expect healthy '!resetting' "!$AGAIN" '1 boot\(s\), 0 reset'
expect early-hang 'pressed Enter' 'same screen for [0-9]+ min: guest looks frozen; resetting' 'again: restarting the VM with one CPU' '^qemu-system.* -smp 1 ' '2 reset'
expect freeze-then-two-shutdowns 'booting it again to resume \(boot 3\)' '3 boot\(s\), 2 reset' '!no boots or time are left'
want hung-qemu && { grep -c 'BdsDxe' "$T/hung-qemu/out/serial.log" | grep -qx 2 && echo "ok    serial.log keeps the lines of the first start" || { echo "FAIL  serial.log was emptied by the restart"; bad=1; }; }
[ $bad = 0 ] && echo "PASS test-run-image"; exit $bad
