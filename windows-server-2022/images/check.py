#!/usr/bin/env python3
"""Says whether one image run counts as a passed test. usage: check.py <outdir>
Reads guest/exitcodes.txt (written by images/guest/run.ps1): tag|exit code|normal codes|ok, REFUSED or UNEXPECTED|script
Prints one line that starts with tested, refused, control or failed. Exit code 1 when the run must not count as passed."""
import os, sys

NEEDED = ('audit-before', 'harden', 'audit-after', 'cleanup', 'harden-again')
if os.environ.get('UPDATES') == 'only':      # nothing but the update step
    NEEDED = ('updates', 'updates-check')


def judge(out):
    path = os.path.join(out, 'guest', 'exitcodes.txt')
    if not os.path.isfile(path):
        return 1, 'failed: no exit codes came back, so no script is known to have run'
    rows = [l.strip().split('|') for l in open(path, encoding='ascii', errors='replace') if l.count('|') == 4]
    bad = [f'{r[0]} ended with {r[1]} (normal: {r[2] or "none"})' for r in rows if r[3] not in ('ok', 'REFUSED')]
    if bad:
        return 1, 'failed: ' + '; '.join(bad)
    tags = {r[0] for r in rows}
    if 'finished' not in tags:
        return 1, 'failed: the guest did not reach its last step'
    if tags == {'finished'}:
        if os.environ.get('CONTROL') == '1':
            return 0, 'control run, no script was started'
        return 1, 'failed: no script was started'
    missing = [t for t in NEEDED if t not in tags]
    if missing:
        return 1, 'failed: no result for ' + ', '.join(missing)
    if any(r[3] == 'REFUSED' for r in rows):
        return 0, 'refused: this is a workstation, the scripts are for servers and changed nothing'
    return 0, 'tested: ' + ', '.join(f'{r[0]}={r[1]}' for r in rows if r[0] != 'finished')


if __name__ == '__main__':
    rc, line = judge(sys.argv[1])
    print(line)
    sys.exit(rc)
