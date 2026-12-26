# Offline regression checks

Run these from the repository root on a test workstation as a regular user. They require no practice image, scoring client, Internet access or live account changes. Read the selected test files first. Run **only the named tests**. Other files in `tests/` include scripts intended to alter a disposable VM.

## Windows PowerShell 5.1 or PowerShell 7 on Windows

Use a 64-bit Windows session and a local temporary folder that supports Windows ACLs and DPAPI. Use a fresh process per test because the tests define mock commands. This example uses Windows PowerShell. Substitute `pwsh.exe` for a separate PowerShell 7 run.

```powershell
$checks = 'account-safety', 'server-account-safety', 'cleanup-files', 'update-open'
foreach ($check in $checks) {
    & powershell.exe -NoProfile -NonInteractive -File ".\tests\$check.ps1"
    if ($LASTEXITCODE -ne 0) { throw "Failed $check" }
}
```

| Test | What it exercises |
|---|---|
| `account-safety.ps1` | Parsing, dependency checks, safe order of operations, account provider failures and private recovery storage |
| `server-account-safety.ps1` | Shared function parity, independent account decisions, local and domain provider stand-ins, the real DPAPI journal and the help example |
| `cleanup-files.ps1` | Exact file names, protected paths, repeated backup names, failed moves and restores that preserve newer files |
| `update-open.ps1` | Open application handling using simulated processes |

The file-link case reports `SKIP` when Windows denies symbolic link creation. Keep that result separate from passes. The junction checks are independent. Do not elevate or weaken a security setting to force a pass.

## Ubuntu or another Linux test environment with Bash, sh and GNU tools

```sh
bash -n scripts/ccp-script.sh &&
  sh -n scripts/ccp-freebsd.sh &&
  bash tests/cli-options.sh &&
  bash tests/recovery.sh
```

`cli-options.sh` uses synthetic configuration files. It exercises the command-line parsers, configuration loaders in both modes, guest identification, README conversion failures, instruction extraction and literal filename matching. The URL cases use stubs. Installations with Python 3 exercise both Linux parsers. It stops before system sections can run.

`recovery.sh` works in a unique temporary directory and uses simulated service commands. It checks successful restore, changed destination types, missing copies and a failed undo record. A nonzero test exit requires investigation.

Two additional smoke tests use the actual entry points. The blank template must display unknown account and service lists and no password, then exit successfully without starting an audit.

```sh
bash scripts/ccp-script.sh --check-config cp-practice-playbook/examples/practice.conf.example
sh scripts/ccp-freebsd.sh --check-config cp-practice-playbook/examples/practice.conf.example
```

## Limits

The shell tests exercise the FreeBSD script under a Linux `sh`. They do not exercise FreeBSD services, packages or firewall behavior. Windows account calls use stand-ins. Real Active Directory, VM reboots, protected system files, updates, network access and end-to-end scores need separate authorized lab testing. Use the [run sheet](../cp-practice-playbook/RUN-SHEET.md) for those results.
