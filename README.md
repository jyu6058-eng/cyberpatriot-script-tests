# CyberPatriot script tests

Runs `scripts/Audit.ps1`, `scripts/Harden.ps1` and `scripts/Users.ps1` on a throwaway
GitHub Actions Windows Server 2022 VM (Windows PowerShell 5.1).

1. `tests/plant.ps1` plants about 40 CyberPatriot-style vulnerabilities. It blocks inbound
   test ports first, so nothing planted is reachable from the internet.
2. Audit runs before; Harden `-DryRun` and the Users.ps1 dry run are checked to change nothing;
   then Users `-Apply` and Harden run; then Harden runs again with `-ExploitProtection`.
3. `tests/verify.ps1` checks what Audit detected and the real Windows state afterwards,
   and writes a pass/fail table to the job summary. Reports are uploaded as the `test-reports` artifact.

Not covered: the domain-controller paths (the VM cannot be promoted and rebooted). Harden's DNS
block is extracted and run on a standalone DNS server instead. Its Defender block is also run against a
pretend Defender whose service is stopped (`tests/defender-block.ps1`).

## Linux: `scripts/ccp-script.sh`

A bug-fixed copy of [property-of-the-ccp](https://github.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp)
(commit 30c06dc, MIT, see `scripts/ccp-script.LICENSE`), for Ubuntu 22.04/24.04 and Mint 21.

**Practice only.** The fixes were written with AI assistance and the original is by someone else.
The CyberPatriot 19 Rules Book (3010.4.D, 3011.4) does not allow such scripts in competition rounds.

    sudo bash scripts/ccp-script.sh --audit     # changes nothing, start here
    sudo bash scripts/ccp-script.sh --apply     # asks before each change
    sudo bash scripts/ccp-script.sh --undo RUN_ID

`tests/linux/run.sh [22.04|24.04] [script]` plants each vulnerability in throwaway Docker containers and
checks the result. Not covered: running services (containers have no systemd), a real desktop session,
Mint itself and `dist-upgrade`.

## License

MIT, see [LICENSE](LICENSE). `scripts/ccp-script.sh` is based on someone else's MIT-licensed work and
keeps the original author's copyright notice in [scripts/ccp-script.LICENSE](scripts/ccp-script.LICENSE).
