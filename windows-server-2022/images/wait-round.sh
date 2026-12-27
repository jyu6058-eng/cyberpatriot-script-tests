#!/usr/bin/env bash
# Between two rounds of one job (practice-images.yml, rounds = 3): wait until images/next-round.txt in the branch says this round's number,
# then take the newest files of the branch. "stop", or nothing for an hour, ends the job.
set -uo pipefail
r=${1:?}; b=${GITHUB_REF_NAME:?}; f=windows-server-2022/images/next-round.txt
[ -f "${READY:-/var/tmp/cpimg/ready}" ] || { echo "no unpacked image on this machine (wrong machine or refused download): stopping"; exit 0; }
for i in $(seq 120); do
    if git fetch -q --depth=1 origin "$b"; then
        want=$(git show "FETCH_HEAD:$f" 2>/dev/null | head -1 | tr -d ' \r\n')
        if [ "$want" = "$r" ]; then
            git checkout -q --force FETCH_HEAD && rm -rf windows-server-2022/out && echo "round $r with $(git log -1 --format='%h %s')" && echo "go=yes" >> "${GITHUB_OUTPUT:-/dev/null}"; exit 0
        fi
        [ "$want" = stop ] && { echo "told to stop"; exit 0; }
    fi
    sleep "${WAIT_STEP:-30}"
done
echo "nothing to do for an hour: stopping"
