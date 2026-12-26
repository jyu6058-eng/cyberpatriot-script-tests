# Unix and other Linux systems · Manual review

Use this guide for guests without a supported script. It covers OpenBSD, NetBSD, macOS, Solaris, illumos, AIX and other Linux families. Keep both `ccp-*.sh` scripts off these guests. Commands and permitted changes depend on the installed release. Check the local manual before using an unfamiliar option.

## 1. Identify the system

Start at the console of an authorized, isolated practice VM. Confirm a restorable snapshot, a working login and an independent way back in. Read the image README and preserve any required evidence. If the purpose or environment is uncertain, stop after identification.

Run these commands as an ordinary user in `sh`.

```sh
uname -s
uname -r
id
if [ -r /etc/os-release ]; then
    grep -E '^(ID|VERSION_ID|PRETTY_NAME)=' /etc/os-release
fi
```

| Result | Next step |
|---|---|
| `Linux` | Check the distribution and version against [Linux](linux.md). Stay here for Fedora, RHEL, Arch, Alpine or another unsupported release. |
| `FreeBSD` | Use [FreeBSD](freebsd.md) for 14 or 15. Otherwise review by hand. |
| `OpenBSD` or `NetBSD` | Use the matching BSD row below. Their service and firewall tools differ. |
| `Darwin` | Check `sw_vers` for the macOS version. |
| `SunOS` | Read `/etc/release` to distinguish Oracle Solaris and illumos. |
| `AIX` | Check `oslevel -s`. Confirm the authorized lab partition with its owner. |
| Anything else | Record the result. Use that vendor's administration guide before continuing. |

## 2. Save a private baseline

Use a copy of the [run sheet](../RUN-SHEET.md). For each required service, record a real action and its expected result. For example, open the required page from the approved lab client and check its title and links. A local process check alone cannot establish client access.

The following optional block creates a **new** folder under your own private home in the guest. It runs in a subshell and changes no service settings. Use it only if `HOME` is trusted and local, `mktemp -d` is available and your `ps` supports these columns. Otherwise record the same facts manually. It omits command arguments, which may contain secrets.

```sh
(
    set -eu
    umask 077
    dest=$(mktemp -d "$HOME/cp-review.XXXXXXXX")
    printf 'Private baseline directory: %s\n' "$dest"
    uname -sr > "$dest/system.txt"
    id > "$dest/operator.txt"
    ps -e -o pid,ppid,user,comm > "$dest/processes.txt"
    if [ -r /etc/passwd ]; then
        awk -F: 'NF >= 7 {print $1, $3, $4, $7}' /etc/passwd > "$dest/local-users.txt"
    fi
)
```

Check the exit status and inspect each file locally. A failed command may leave partial output. [OpenBSD’s mktemp manual](https://man.openbsd.org/mktemp) explains the unique directory pattern. Keep each baseline separate, including after a restart.

## 3. Accounts and privileges

1. Compare the README's logon names with local accounts. For a specific name use `id NAME`, replacing `NAME` with that login. Confirm the source of directory or network accounts. The local password file may omit them, especially on macOS or a managed host.
2. Identify UID 0 accounts, administrative groups, approved automation accounts and service owners. Investigate unfamiliar names. An unusual name, UID or shell alone does not justify removal.
3. Review the mechanism actually in use, such as `sudo`, `doas`, macOS Users & Groups, Solaris roles or AIX authorizations. Where sudo is installed, use [visudo](https://manpages.ubuntu.com/manpages/noble/man8/visudo.8.html) for approved edits and `visudo -c` to check the policy. Sudo reads its policy at use time.
4. Keep the operator's session working. Confirm dependencies and an alternate administrator before any identity change. Have the authorized person perform any required password change locally.

## 4. File access

Inspect the specific files, directories and shares named in the README. For example, `ls -ld /etc /etc/passwd` shows the owner, group and basic permissions of two local paths. Check each relevant parent directory, link target, ACL and file flag with native tools. Determine which user actually reads or writes the data. Avoid recursive permission changes and blanket mode recommendations.

## 5. Services, logs and firewall

Use only the relevant row. These are inspection steps. Some require additional privileges. If a command is absent, blocked or unsupported, record the gap and use the installed manual. Do not install a replacement just to complete the checklist.

| Platform | Running or enabled services | Logs and filtering |
|---|---|---|
| Linux with systemd | `systemctl list-units --type=service --state=running` and `systemctl list-unit-files --type=service --state=enabled` | `journalctl -b -p warning`. Inspect the active firewall manager, for example `firewall-cmd --list-all` if installed. |
| Linux with OpenRC | `rc-status -a` and `rc-update show` | Check the configured syslog destination and the active firewall manager. |
| OpenBSD | [`rcctl ls started` and `rcctl ls on`](https://man.openbsd.org/rcctl.8) | Review `/var/log/messages` and `/var/log/authlog`. Inspect PF with `pfctl -s info` and `pfctl -s rules`. |
| NetBSD | [`service -e`](https://man.netbsd.org/service.8) lists enabled services. Compare to `/etc/rc.conf`. | Check syslog and [`npfctl show`](https://man.netbsd.org/npfctl.8) where NPF is configured. |
| macOS | Review [Login Items & Extensions](https://support.apple.com/guide/mac-help/mtusr003/mac), `/Library/LaunchDaemons` and `/Library/LaunchAgents`. | In Console, filter by the required application. Review Firewall in System Settings. |
| Solaris or illumos | `svcs -a` and `svcs -xv` for SMF service state and faults | Check `/var/adm/messages`. On [Solaris 11.4](https://docs.oracle.com/cd/E37838_01/html/E60993/pftask-mon.html), `svcs -x firewall:default` checks the firewall service. Verify which filter the installed release uses. |
| AIX | [`lssrc -a`](https://www.ibm.com/docs/en/aix/7.2.0?topic=l-lssrc-command) reports subsystems under SRC. | Review [`errpt`](https://www.ibm.com/docs/en/aix/7.3.0?topic=e-errpt-command) and the configured network policy with the lab owner. |

Compare current operation with startup settings. Review the current user's `crontab -l` and the platform's system job configuration. Check whether expected logs are receiving new events. Confirm what permits the existing management connection before considering a firewall change.

## 6. Make and verify one change

For example, if the lab requires a change to OpenSSH, first confirm which file the running service loads and keep a second authorized console session open.

1. Obtain approval for the exact setting, effect and recovery plan. Use a fresh protected backup location. Preserve ownership, modes, ACLs and relevant metadata using the platform's supported method.
2. Review included files and conditional `Match` blocks. Change one setting only. Compare the proposed file with the baseline.
3. Where [OpenSSH supports it](https://man.openbsd.org/sshd.8), `sshd -t` tests the configuration and keys. Use `sshd -T` to review effective settings, with the relevant connection context for conditional rules. Use the same configuration path as the service. Resolve any errors before reloading.
4. Use the documented service manager for that release. Test a **new** allowed connection from the approved client while keeping the first session open. Repeat the test of every required service.
5. On failure, stop. Restore the approved backup from the console, validate it, reload only if the checks pass, then repeat the client test. Restore the lab baseline if recovery is uncertain.

## 7. Second look

- [ ] Every required user, group, service and exception has a recorded result.
- [ ] Each change has a reason, approval, recovery step and independent check.
- [ ] Required clients still work. Any restart was approved and followed by another test.
- [ ] Missing tools, incomplete evidence, permission failures and untested behavior remain **open** on the run sheet.

These are manual procedures. Hardware, vendor defaults and service managers vary. No automated hardening support is implied for the platforms on this page.
