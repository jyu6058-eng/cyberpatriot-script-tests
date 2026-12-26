#!/usr/bin/env bash
# Runs every group of cases.sh in its own throwaway Docker container.
# Usage: tests/linux/run.sh [ubuntu24|ubuntu22|debian12|mint21] [script to test]
#        tests/linux/run.sh live [system] [script to test]   the groups of live.sh, with systemd and running services
# Containers have no systemd and no desktop session. The Mint image is Ubuntu 22.04 plus
# Mint's own package repository and base files.
set -uo pipefail
LIVE=0; [[ "${1:-}" == live ]] && { LIVE=1; shift; }
V="${1:-ubuntu24}"; REPO="$(cd "$(dirname "$0")/../.." && pwd)"; SCRIPT="$(realpath "${2:-$REPO/scripts/ccp-script.sh}")"
TESTS=(packages backdoors-mawk backdoors-gawk sudoers permissions users passwords web audit updates files truth hooks lockout undo purge firewall distro accounts configs hidden needed rights places exam second corners proof crash fakes traps noweb webshells boxes gaps room readme-find readme unit)
PKGS="python3 sudo procps iproute2 cron libpam-pwquality cracklib-runtime pamtester openssh-server apache2 nginx samba dovecot-core ufw file gawk vim lightdm lightdm-gtk-greeter hydra netcat-openbsd git"
SETUP=""
case "$V" in
  ubuntu24) BASE=ubuntu:24.04; PKGS+=" gdm3 ubuntu-minimal ubuntu-standard" ;;
  ubuntu22) BASE=ubuntu:22.04; PKGS+=" gdm3 ubuntu-minimal ubuntu-standard" ;;
  debian12) BASE=debian:12; PKGS+=" gdm3" ;;
  mint21)
    BASE=ubuntu:22.04; PKGS+=" ubuntu-minimal base-files mintsystem mintupdate"
    M=http://packages.linuxmint.com A=http://archive.ubuntu.com/ubuntu
    SETUP="RUN apt-get update -q && apt-get install -y -q curl && curl -sSo /tmp/k.deb $M/pool/main/l/linuxmint-keyring/linuxmint-keyring_2022.06.21_all.deb && apt-get install -y -q /tmp/k.deb && printf 'deb $M virginia main upstream import backport\n\ndeb $A jammy main restricted universe multiverse\ndeb $A jammy-updates main restricted universe multiverse\n\ndeb http://security.ubuntu.com/ubuntu/ jammy-security main restricted universe multiverse\n' > /etc/apt/sources.list.d/official-package-repositories.list && : > /etc/apt/sources.list && printf 'Package: *\nPin: release o=linuxmint\nPin-Priority: 1001\n' > /etc/apt/preferences.d/mint.pref" ;;
  *) echo "Unknown system: $V" >&2; exit 2 ;;
esac
docker build --network host -q -t "ccp-test:$V" - >/dev/null <<D || exit 1
FROM $BASE
ENV DEBIAN_FRONTEND=noninteractive
$SETUP
RUN apt-get update -q && apt-get install -y -q --allow-downgrades --no-install-recommends $PKGS
D
OUT="$(mktemp -d)"
if (( LIVE == 1 )); then
  TESTS=(units undo nfs web database firewall services login effect boot lost planted early loop)
  docker build --network host -q -t "ccp-live:$V" - >/dev/null <<D || exit 1
FROM ccp-test:$V
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus dbus-user-session libpam-systemd rsyslog curl smbclient mariadb-server postgresql vsftpd nfs-kernel-server unattended-upgrades netcat-openbsd openssh-client
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
D
  # No network, and no --privileged: systemd gets its own cgroup, nothing of this computer
  live_group() {
    local n="ccp-live-$$-$1"
    docker run -d --rm --name "$n" --network none --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE --security-opt seccomp=unconfined --security-opt writable-cgroups=true \
      --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec -v "$REPO:/repo:ro" -v "$SCRIPT:/s.sh:ro" -e SCRIPT=/s.sh "ccp-live:$V" >/dev/null || return 1
    for _ in $(seq 40); do [[ "$(docker exec "$n" systemctl is-system-running 2>/dev/null)" =~ running|degraded ]] && break; sleep 1; done
    timeout 280 docker exec "$n" bash /repo/tests/linux/live.sh "$1"
    local rc=$?
    docker rm -f "$n" >/dev/null 2>&1
    return "$rc"
  }
  for g in "${TESTS[@]}"; do
    while (( $(jobs -rp | wc -l) >= 3 )); do sleep 1; done
    { live_group "$g" || echo "GROUP $g FAILED"; } > "$OUT/$g" 2>&1 &
  done
  wait
else
# The firewall group may change firewall rules, so it never gets the network of this computer
printf '%s\n' "${TESTS[@]}" | xargs -P 4 -I{} sh -c 'net="--network host"; [ {} = firewall ] && net="--network none --cap-add NET_ADMIN"; [ {} = lockout ] && net="--network none"; [ {} = boxes ] && net="$net --cap-add LINUX_IMMUTABLE"; [ {} = permissions ] && net="$net --cap-add SYS_ADMIN --security-opt apparmor=unconfined"; timeout 150 docker run --rm $net -v "$1:/repo:ro" -v "$2:/s.sh:ro" -e SCRIPT=/s.sh "$3" bash /repo/tests/linux/cases.sh {} > "$4/{}" 2>&1 || echo "GROUP {} FAILED" >> "$4/{}"' _ "$REPO" "$SCRIPT" "ccp-test:$V" "$OUT"
fi
for g in "${TESTS[@]}"; do echo "== $g"; grep -E '^(PASS|FAIL|GROUP)' "$OUT/$g"; done
P="$(cat "$OUT"/* | grep -c '^PASS')"; F="$(cat "$OUT"/* | grep -cE '^(FAIL|GROUP)')"
echo "$V: $P passed, $(cat "$OUT"/* | grep -c '^FAIL') failed. Full output: $OUT"
[[ $F -eq 0 ]]
