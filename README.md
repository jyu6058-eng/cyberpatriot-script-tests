# CyberPatriot script tests

Tests the **Windows Server 2022** versions of `scripts/Audit.ps1`, `scripts/Harden.ps1`,
`scripts/Users.ps1`, `scripts/Cleanup.ps1` and `scripts/Update.ps1`. The first four stop on Windows 10/11 unless run with `-Force`; the earlier
general Windows versions are in this repo's history at commit `68899c8`.

## Windows script test (every push to `scripts/` or `tests/`)

Runs on a throwaway GitHub Actions Windows Server 2022 VM (Windows PowerShell 5.1) with IIS,
FTP, DNS and the Telnet client installed so those code paths run.

1. `tests/plant.ps1` plants CyberPatriot-style vulnerabilities (the count is printed at the end
   of the step). It blocks inbound test ports first, so nothing planted is reachable from the internet.
2. Audit runs before; Harden `-DryRun` and the Users.ps1 dry run are checked to change nothing;
   then Users `-Apply` and Harden run; then Harden runs again with `-ExploitProtection`.
   Then `tests/run-cleanup.ps1` runs Cleanup as a preview (must change nothing), runs it with `-Apply`
   picking only planted items, and runs every command in its `UNDO.txt` (must put everything back).
3. `tests/verify.ps1` checks what Audit detected, that it raised no false positives on stock
   Windows items, and the real Windows state afterwards. It writes a pass/fail table to the job
   summary. Reports are uploaded as the `test-reports` artifact.

A second job runs `tests/run-update.ps1`: it installs old Firefox and Thunderbird versions and checks what
`Update.ps1` finds, installs, keeps and refuses. It installs no Windows updates there; the practice images do.

Not covered here: the domain-controller paths, because the VM cannot be promoted and rebooted.
Those run on real practice-image domain controllers instead (below).

## Practice image test (`images/`)

Boots community practice images (VMware) under QEMU/KVM on a Linux runner, runs
Audit, Users (dry run), Harden, a reboot, Audit again, Cleanup (picking only its `[!]` items, with the
README's critical services in `-Keep`), Harden once more, Users `-Apply` and Update `-Apply` inside each one,
and saves the image's own scoring report at every stage. `images/only.txt` (or the `only` input) picks the images.
If Windows freezes while starting, the VM is reset, and then restarted with one CPU.

**Internet:** the VM has none of its own, because the images carry planted malware. Only for the update step it gets
one way out: a proxy on the runner that passes requests to Microsoft and Mozilla and refuses everything else
(`images/update-proxy.conf`). The step checks this first and installs nothing if any other site answers.
The `updates` input turns the step off (`no`) or runs nothing else (`only`). It can add two hours.
