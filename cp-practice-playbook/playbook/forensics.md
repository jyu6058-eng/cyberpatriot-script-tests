# Forensics questions

Answer them **before** you change anything. Each is usually worth more than one normal problem.

## Method

1. Read the question twice. Note exactly what is asked (name, path, number, hash, user, time) and how many `ANSWER:`
   lines there are. Several answers go on several lines. Copy the format of the example: full path or only the name,
   capital letters, time zone, with or without a domain.
2. Preserve the source and record its location and time zone. On Linux, if the optional `ccp-evidence.py` is already reviewed and available, limit collection to `sudo python3 ccp-evidence.py --only questions,files`. On Windows, `.\Audit.ps1` writes a report. Keep sensitive output private.
3. Find the source, then confirm the answer a second way.
4. Write the answer right after `ANSWER:` and save the file as plain text, in place, under the same name.
5. No source found? Leave it open, say so, and come back to it after step 5. Never guess: some questions punish it.

## Where answers come from: Linux

- **a file by name, type, size, owner, date**: `find / -xdev -iname '*word*' 2>/dev/null`, `-user NAME`, `-newermt 2024-01-01`, `-size +5M`, `-perm -4000`
- **text inside files**: `grep -rIl 'word' /home /etc /opt /srv /var/www /var/log 2>/dev/null`
- **File integrity.** Use the specific algorithm requested for the file, for example `sha256sum FILE`. A digest length alone cannot identify the algorithm.
- **who did it, when**: `last -F`, `lastlog`, `journalctl --since`, `/var/log/auth.log*` (also `.gz`: `zgrep`), `stat FILE`, `.bash_history` of every user
- **an account**: `getent passwd NAME`, `id NAME`, `chage -l NAME`, `/etc/shadow`, `/etc/gshadow`
- **a program that runs or listens**: `ss -tulpn`, `ps auxf`, `ls -l /proc/PID/exe /proc/PID/cwd`, `tr '\0' ' ' < /proc/PID/cmdline`
- **how something starts**: `systemctl cat UNIT`, `systemctl list-timers --all`, `/etc/cron*`, `/var/spool/cron/crontabs`, `/etc/rc.local`, `~/.config/systemd/user`, `~/.config/autostart`
- **a backdoor's address, port or key**: the unit, script or job itself: `strings -n 6 FILE`, decode what is encoded
- **a package or version**: `dpkg -l NAME`, `apt-cache policy NAME`, `/var/log/apt/history.log`, `/var/log/dpkg.log`
- **a changed system file**: `dpkg -V 2>/dev/null` (a `5` means other content), `debsums -c` if it is installed
- **a web site or service**: access logs (`/var/log/apache2`, `/var/log/nginx`), its configuration, its database: `mysql -e 'show databases'`, `su postgres -c 'psql -l'`
- **a browser**: `~/.mozilla/firefox/*/places.sqlite`, `logins.json`, `downloads`: copy `places.sqlite*` (all of them: the newest entries are in `-wal`), then `sqlite3 COPY 'select url from moz_places'` or `python3 -c` with `sqlite3`
- **hidden data**: `ls -la`, `getfattr -d -m - FILE`, `file FILE`, `strings`, `exiftool`/`steghide info` if installed, a second file after the end of a picture (`binwalk`, `xxd FILE | tail`)

## Where answers come from: Windows (PowerShell as administrator)

- **a file**: `Get-ChildItem C:\ -Recurse -Force -ErrorAction SilentlyContinue -Filter '*word*'`, `Get-Item FILE | Format-List *`
- **text inside files**: `Get-ChildItem C:\Users,C:\inetpub -Recurse -File -ErrorAction SilentlyContinue | Select-String -List 'word'`
- **a hash**: `Get-FileHash FILE -Algorithm MD5` (or SHA1, SHA256)
- **who and when**: `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720}`: 4720 account created, 4726 deleted, 4732 added to a group, 4624/4625 sign-in ok/failed, 1102 log cleared, System 7045 service installed
- **an account or its SID**: `Get-LocalUser NAME | Format-List *`, on a domain `Get-ADUser NAME -Properties *`
- **a program that runs or listens**: `Get-NetTCPConnection -State Listen`, `Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CommandLine`
- **how something starts**: `Get-ScheduledTask`, `Get-CimInstance Win32_Service`, Run keys, the Startup folder, WMI subscriptions (all in `Audit.ps1`)
- **hidden data**: `Get-Item FILE -Stream *`, then `Get-Content FILE -Stream NAME`; hidden attribute: `-Force`
- **a share**: `Get-SmbShare`, `Get-SmbShareAccess NAME`

## FreeBSD

- **who owns, when, which number**: `stat -x FILE`, `ls -lo FILE` (also flags), `find / -user NAME`, `find / -inum NUMBER`
- **a hash**: `md5 FILE`, `sha256 FILE`, `sha1 FILE`
- **which package a file is from**: `pkg which FILE`; what a package installed: `pkg info -l NAME`; when: `pkg query '%t %n' | sort -n | tail` (then `date -r NUMBER`)
- **an account**: `pw usershow NAME`; what was done with accounts and when: `cat /var/log/userlog`
- **who signed in**: `last`, `lastlogin`, `grep -E 'Accepted|Failed' /var/log/auth.log`; older logs: `bzcat /var/log/auth.log.*.bz2`
- **what `auditd` recorded**: `praudit -l /var/audit/* | grep NAME`
- **a program that runs or listens**: `sockstat -46l`, `procstat -b PID` (its file), `procstat -e PID` (its environment), `procstat -f PID` or `fstat -p PID` (open files), `ps -o ppid,lstart,command -p PID`
- **how something starts**: `/etc/crontab`, `/var/cron/tabs`, `/usr/local/etc/rc.d`, `service -e`, `/etc/rc.conf`, `at -l`
- **hidden data**: `lsextattr user FILE`, then `getextattr user NAME FILE`; access lists: `getfacl FILE`
- **a deleted or changed file**: `zfs list -t snapshot`, then look in `/DATASET/.zfs/snapshot`; the original `/etc` is in `/var/db/etcupdate/current/etc`
- **a jail**: `jls`, `jexec NAME COMMAND`
- **other tools**: Base64 `b64decode -r` or `openssl base64 -d`, hex `hexdump -C FILE`, readable text `strings FILE`

## Decoding

- **letters, digits, `+/`, often `=` at the end**: Base64: `echo 'TEXT' | base64 -d` (sometimes twice); PowerShell `-enc` text is Base64 of UTF-16: add `| iconv -f UTF-16LE`
- **only 0-9 a-f**: hex: `echo 'TEXT' | xxd -r -p`
- **readable word lengths, wrong letters**: ROT13 `tr 'A-Za-z' 'N-ZA-Mn-za-m'`, otherwise the other 24 Caesar shifts
- **groups of 0 and 1, dots and dashes, `%41`, `&#65;`**: binary, Morse, URL and HTML codes
- **Credential material.** Keep it private. Record the location and permissions if relevant. Do not guess passwords, test credentials or export secrets.

## A tool is missing on the image?

Do not install software just to answer a question. These work with what Linux already has:

| Instead of | Use |
|---|---|
| `strings FILE` | `grep -aoE '[[:print:]]{6,}' FILE` |
| `xxd FILE` | `od -A x -t x1z FILE` |
| `xxd -r -p` | `python3 -c 'import sys;print(bytes.fromhex(sys.argv[1]))' 6869` |
| `getfattr -d -m - FILE` | `python3 -c 'import os,sys;[print(a,os.getxattr(sys.argv[1],a)) for a in os.listxattr(sys.argv[1])]' FILE` |
| SQLite database | Preserve the original and associated journal files. Examine a working copy in an approved read-only viewer. |
| `atq` | `ls -l /var/spool/cron/atjobs` |
| `dig @localhost NAME` | `host NAME localhost`, `nslookup NAME localhost`, or `getent hosts NAME` |
| `debsums -c` | `dpkg -V` |
