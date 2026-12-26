#!/usr/bin/env bash
# Test the two file backup engines without elevation or a practice image.
# Uses temporary files and stubs. Never starts either script's main function.
set -uo pipefail
[[ $(id -u) != 0 ]] || { echo 'Run this test as a normal user.' >&2; exit 1; }
unset CCP_CONTINUE
root=$(cd "$(dirname "$0")/.." && pwd) || exit 1
tmp=$(mktemp -d /tmp/cp-recovery.XXXXXXXX) || exit 1
trap '[[ $tmp == /tmp/cp-recovery.???????? ]] && rm -rf -- "$tmp"' EXIT
cd "$tmp" || exit 1
passed=0
check() {
  local note=$1; shift
  if "$@"; then printf 'PASS %s\n' "$note"; passed=$((passed+1))
  else printf 'FAIL %s\n' "$note" >&2; cat "$tmp/output" >&2; exit 1; fi
}
# A shared sh fragment with all data under an isolated directory. Linux runs
# with Bash. The FreeBSD file path runs with /bin/sh on the Ubuntu test host.
cat > fixture.sh <<'FIXTURE'
set -u
CCP_LIB=1
. "$1" || exit 81
os=$2; scenario=$3; space=$4
RUN_ID=20260101-000000
WORK=$space/recovery; WORK_DIR=$WORK
BK=$WORK/backups/$RUN_ID; BACKUP_DIR=$BK
MANIFEST=$BK/manifest
if [ "$os" = linux ]; then MANIFEST=$MANIFEST.tsv; NO_COLOR=1; setup_colors; fi
REPORT=$space/report; REPORT_FILE=$REPORT; LOG_FILE=$space/log
HAS_SYSTEMD=0
mkdir -p "$BK" || exit 82
: > "$MANIFEST"
# No host service calls or updates of host databases.
cap_mkdb() { :; }
systemctl() { exit 83; }
sysctl() { exit 83; }
pfctl() { exit 83; }
pwd_mkdb() { exit 83; }
ufw() { exit 83; }
dconf() { exit 83; }

save_one() { if [ "$os" = linux ]; then backup_file "$1"; else backup "$1"; fi; }
record_new() { if [ "$os" = linux ]; then record_created_file "$1"; else created "$1"; fi; }
one="$space/one file"; two="$space/second"; other="$space/neighbour"
printf 'first' > "$one"; printf 'second' > "$two"; printf 'keep' > "$other"
case $scenario in
  bad-record) MANIFEST=$space; record_new "$space/new"; exit 84 ;;
  bad-copy) cp() { return 1; }; save_one "$one"; exit 84 ;;
  bad-index) MANIFEST=$space; save_one "$one"; exit 84 ;;
  companion-*)
    # Only test ordering. No system account files are accessed.
    try_backup() { printf '%s\n' "$1" >> "$space/order"; [ "$1" != "/etc/${scenario#companion-}" ]; }
    case $scenario in *gshadow) backup_file /etc/group ;; *) backup_file /etc/passwd ;; esac
    exit 84 ;;
esac
save_one "$one" || exit 85
printf 'edit' > "$one"
save_one "$one" || exit 85
save_one "$two" || exit 85
printf 'edited' > "$two"
record_new "$space/new"
printf 'new' > "$space/new"
case $scenario in
  missing) mv "$BK$two" "$space/missing" || exit 86 ;;
  redirected) mv "$two" "$space/saved"; ln -s "$other" "$two" || exit 87 ;;
  wrong-type) mv "$two" "$space/saved"; mkdir "$two" || exit 88 ;;
  unknown) printf 'INVALID\t%s\t-\t-\t-\n' "$other" >> "$MANIFEST" ;;
  normal) : ;;
  *) exit 89 ;;
esac
if [ "$os" = linux ]; then run_undo "$RUN_ID"; else undo "$RUN_ID"; fi
FIXTURE
for os in linux bsd; do
  if [[ $os == linux ]]; then engine='bash'; path=$root/scripts/ccp-script.sh
  else engine='sh'; path=$root/scripts/ccp-freebsd.sh; fi
  cases=(normal missing redirected wrong-type unknown bad-record bad-copy bad-index)
  if [[ $os == linux ]]; then cases+=(companion-gshadow companion-subuid companion-subgid); fi
  for scenario in "${cases[@]}"; do
    dir=$tmp/$os-$scenario; mkdir "$dir" || exit 1
    "$engine" fixture.sh "$path" "$os" "$scenario" "$dir" > "$tmp/output" 2>&1
    rc=$?
    if [[ $scenario == normal ]]; then
      check "$os restore returns success" test "$rc" = 0
      check "$os restores second copy" grep -qx second "$dir/second"
    else
      check "$os $scenario returns failure" test "$rc" = 1
      case $scenario in
        bad-*|companion-*) check "$os $scenario reports the stop" grep -Eq 'Stopping|Cannot write' "$tmp/output" ;;
        *) check "$os $scenario reports partial recovery" grep -Fq 'Undo incomplete' "$tmp/output" ;;
      esac
    fi
    case $scenario in
      companion-*) check "$os $scenario stops before the primary database" test "$(tail -n1 "$dir/order")" = "/etc/${scenario#companion-}" ;;
      bad-*) : ;;
      *) check "$os $scenario removes only run-created file" test ! -e "$dir/new" ;;
    esac
    check "$os $scenario preserves first version" grep -qx first "$dir/one file"
    check "$os $scenario preserves the other file" grep -qx keep "$dir/neighbour"
  done
done
echo "$passed passed"
