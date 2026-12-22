#!/usr/bin/env bash
# Runs every group of cases.sh in its own throwaway Docker container.
# Usage: tests/linux/run.sh [ubuntu24|ubuntu22|debian12|mint21] [script to test]
# Containers have no systemd and no desktop session. The Mint image is Ubuntu 22.04 plus
# Mint's own package repository and base files.
set -uo pipefail
V="${1:-ubuntu24}"; REPO="$(cd "$(dirname "$0")/../.." && pwd)"; SCRIPT="$(realpath "${2:-$REPO/scripts/ccp-script.sh}")"
TESTS=(packages backdoors-mawk backdoors-gawk sudoers permissions users passwords web audit updates files truth hooks lockout undo purge firewall distro unit)
PKGS="python3 sudo procps iproute2 cron libpam-pwquality cracklib-runtime pamtester openssh-server apache2 nginx samba dovecot-core ufw file gawk vim lightdm lightdm-gtk-greeter hydra netcat-openbsd"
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
# The firewall group may change firewall rules, so it never gets the network of this computer
printf '%s\n' "${TESTS[@]}" | xargs -P 4 -I{} sh -c 'net="--network host"; [ {} = firewall ] && net="--network none --cap-add NET_ADMIN"; timeout 150 docker run --rm $net -v "$1:/repo:ro" -v "$2:/s.sh:ro" -e SCRIPT=/s.sh "$3" bash /repo/tests/linux/cases.sh {} > "$4/{}" 2>&1 || echo "GROUP {} FAILED" >> "$4/{}"' _ "$REPO" "$SCRIPT" "ccp-test:$V" "$OUT"
for g in "${TESTS[@]}"; do echo "== $g"; grep -E '^(PASS|FAIL|GROUP)' "$OUT/$g"; done
P="$(cat "$OUT"/* | grep -c '^PASS')"; F="$(cat "$OUT"/* | grep -cE '^(FAIL|GROUP)')"
echo "$V: $P passed, $(cat "$OUT"/* | grep -c '^FAIL') failed. Full output: $OUT"
[[ $F -eq 0 ]]
