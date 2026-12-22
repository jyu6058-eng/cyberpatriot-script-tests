#!/usr/bin/env bash
# Runs every group of cases.sh in its own throwaway Docker container.
# Usage: tests/linux/run.sh [ubuntu version, default 24.04] [script to test]
# Mint 21 is based on Ubuntu 22.04. Containers have no systemd and no desktop session.
set -uo pipefail
V="${1:-24.04}"; REPO="$(cd "$(dirname "$0")/../.." && pwd)"; SCRIPT="$(realpath "${2:-$REPO/scripts/ccp-script.sh}")"
GROUPS_=(packages backdoors-mawk backdoors-gawk sudoers permissions users passwords web audit updates files unit)
docker build --network host -q -t "ccp-test:$V" - >/dev/null <<D || exit 1
FROM ubuntu:$V
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q --no-install-recommends python3 sudo procps iproute2 cron libpam-pwquality cracklib-runtime pamtester openssh-server apache2 nginx samba dovecot-core ufw file gawk vim lightdm lightdm-gtk-greeter gdm3 hydra ubuntu-minimal ubuntu-standard
D
OUT="$(mktemp -d)"
printf '%s\n' "${GROUPS_[@]}" | xargs -P 4 -I{} sh -c 'timeout 150 docker run --rm --network host -v "$1:/repo:ro" -v "$2:/s.sh:ro" -e SCRIPT=/s.sh "$3" bash /repo/tests/linux/cases.sh {} > "$4/{}" 2>&1 || echo "GROUP {} FAILED" >> "$4/{}"' _ "$REPO" "$SCRIPT" "ccp-test:$V" "$OUT"
for g in "${GROUPS_[@]}"; do echo "== $g"; grep -E '^(PASS|FAIL|GROUP)' "$OUT/$g"; done
P="$(cat "$OUT"/* | grep -c '^PASS')"; F="$(cat "$OUT"/* | grep -cE '^(FAIL|GROUP)')"
echo "Ubuntu $V: $P passed, $(cat "$OUT"/* | grep -c '^FAIL') failed. Full output: $OUT"
[[ $F -eq 0 ]]
