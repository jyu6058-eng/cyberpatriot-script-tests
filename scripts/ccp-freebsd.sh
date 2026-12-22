#!/bin/sh
# =============================================================================
#  ccp-freebsd.sh: audit and harden a FreeBSD 14 practice machine
#
#  The FreeBSD counterpart of ccp-script.sh (Linux), written from scratch for
#  FreeBSD's own tools: pw, pf, sysrc, login.conf, pkg, freebsd-update.
#  Needs only /bin/sh and the base system. License: MIT (see LICENSE)
#
#  For disposable practice VMs only. Written with AI assistance: the
#  CyberPatriot 19 Rules Book (3010.4.D) prohibits it in competition rounds.
#
#  Usage (as root):
#    sh ccp-freebsd.sh --audit             Report only, changes nothing
#    sh ccp-freebsd.sh --apply             Ask before each change
#    sh ccp-freebsd.sh --apply --yes       Only ask about risky changes
#    sh ccp-freebsd.sh --config FILE       Read the user and service lists
#    sh ccp-freebsd.sh --only users,ssh    Run some sections only
#    sh ccp-freebsd.sh --list              List the sections
#    sh ccp-freebsd.sh --undo RUN_ID       Put back the files a run changed
#
#  Config file (same format as the Linux script):
#    AUTHORIZED_ADMINS="alice"
#    AUTHORIZED_USERS="bob carol"
#    CRITICAL_SERVICES="ssh apache"
#    NEW_PASSWORD=""          (optional: set for every user but you)
#    EXTRA_PORTS="8080/tcp"   (optional)
#
#  Reports and backups: /root/ccp-freebsd/
# =============================================================================

# shellcheck disable=SC3043,SC3045  # FreeBSD's sh has "local"
set -u
# Loops over lists read from descriptor 3: FreeBSD's "service" reads standard input and would swallow the list
export LC_ALL=C PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
umask 077

WORK=/root/ccp-freebsd
RUN_ID=$(date +%Y%m%d-%H%M%S)
BK=$WORK/backups/$RUN_ID
MANIFEST=$BK/manifest
REPORT=$WORK/findings-$RUN_ID.txt
TMP=""
MODE=""
YES=0
ONLY=""
CONFIG=""
UNDO_ID=""
TAB=$(printf '\t')
NL='
'
EDIT_ERR=0          # 1 = a change failed since the last question; the next FIXED becomes a WARN
REBOOT=0
IN_SSH=0            # 1 = this script runs through an SSH connection (also under sudo, doas or su)

AUTHORIZED_ADMINS=""
AUTHORIZED_USERS=""
CRITICAL_SERVICES=""
NEW_PASSWORD=""
EXTRA_PORTS=""

SECTIONS="users auth sudo permissions firewall ssh services kernel software files backdoors updates logging"

# Never touch the scoring engine of a practice image
SCORING='CyberPatriot|cyberpatriot|ccsclient|CCSClient|ScoreReport|aeacus|ScoringEngine'

# Commands that have no business in cron, rc scripts or shell start files
SUSP='(^|[^[:alnum:]_.-])(nc|ncat|netcat|socat)[[:space:]]|/dev/tcp/|bash -i|sh -i|pty\.spawn|(python|perl|ruby|php)[0-9.]* -[cer] |(curl|wget|fetch)[^|]*\|[[:space:]]*[a-z/]*sh|(b64decode|base64 -(d|D))|chmod[[:space:]]+(\+s|u\+s|[0-7]*[4-7][0-7][0-7][0-7]([[:space:]]|$))|mkfifo|xmrig|minerd|/tmp/\.[[:alnum:]]|pw[[:space:]]+user(add|mod)|LD_PRELOAD'

# The nightly update job, as the whole line
FBCRON='^[0-9*/,@a-z-]+([[:space:]]+[0-9*/,-]+){0,4}[[:space:]]+root[[:space:]]+(/usr/sbin/)?freebsd-update[[:space:]]+cron[[:space:]]*$'

# "names in the README|rc script|ports"
CATALOG='ssh sshd openssh|sshd|22/tcp
apache apache24 httpd web http https|apache24|80/tcp 443/tcp
nginx web http https|nginx|80/tcp 443/tcp
lighttpd web http https|lighttpd|80/tcp 443/tcp
ftp ftpd|ftpd|21/tcp
vsftpd ftp|vsftpd|21/tcp
proftpd ftp|proftpd|21/tcp
pureftpd pure-ftpd ftp|pure-ftpd|21/tcp
samba smb smbd fileshare|samba_server|137/udp 138/udp 139/tcp 445/tcp
nfs nfsd|nfsd|2049/tcp 111/tcp 111/udp
mountd nfs|mountd|
rpcbind portmap nfs|rpcbind|111/tcp 111/udp
mysql mariadb sql database|mysql-server|3306/tcp
postgresql postgres sql database|postgresql|5432/tcp
redis|redis|6379/tcp
memcached|memcached|11211/tcp
bind named dns|named|53/tcp 53/udp
unbound dns|unbound|53/tcp 53/udp
local_unbound dns|local_unbound|
dnsmasq dns dhcp|dnsmasq|53/tcp 53/udp 67/udp
dhcpd dhcp|isc-dhcpd|67/udp
postfix smtp mail|postfix|25/tcp
sendmail smtp mail|sendmail|25/tcp
exim smtp mail|exim|25/tcp
dovecot imap pop3 mail|dovecot|110/tcp 143/tcp 993/tcp 995/tcp
snmp bsnmpd|bsnmpd|161/udp
snmp snmpd|snmpd|161/udp
lpd print printer|lpd|515/tcp
cups print printer|cupsd|631/tcp
inetd|inetd|
telnet telnetd|telnetd|23/tcp
rwho rwhod|rwhod|
rarpd|rarpd|
bootparams bootparamd|bootparams|
nis ypserv|ypserv|
nis ypbind|ypbind|
routed rip|routed|
tftp tftpd|tftpd|69/udp
squid proxy|squid|3128/tcp
ldap slapd openldap|slapd|389/tcp 636/tcp
xrdp rdp|xrdp|3389/tcp
vnc x11vnc|x11vnc|5900/tcp
webmin|webmin|10000/tcp
tor|tor|
jail jails|jail|
minecraft|minecraft|25565/tcp'

HACK='^(hydra|john|john-the-ripper|nmap|zenmap|masscan|zmap|wireshark|wireshark-lite|tshark|ophcrack|aircrack-ng|nikto|sqlmap|metasploit|medusa|hashcat|ncrack|crunch|fcrackzip|pdfcrack|bettercap|responder|yersinia|hping|hping3|enum4linux|smbmap|nbtscan|gobuster|dirb|ffuf|beef|theharvester|weevely|chntpw|ettercap|ettercap-pkg|dsniff|kismet|reaver|cowpatty|patator|dnsenum|dnsrecon|fierce|wpscan|burpsuite|zaproxy|proxychains|proxychains-ng|mitmproxy|sslstrip|netcat|gnu-netcat|ncat|cryptcat|cewl|macchanger|arpspoof|ngrep|p0f|amap|iodine|ptunnel|ptunnel-ng|httptunnel|chisel|slowhttptest|slowloris|thc-ssl-dos|xprobe|scapy|socat|rsh|telnetd|bind-shell)$'
REMOTE='^(x11vnc|tigervnc-server|tightvnc|xrdp|anydesk|teamviewer|rustdesk|nomachine)$'

# SUID/SGID programs of the FreeBSD 14 base system
BASE_SUID=' /sbin/mksnap_ffs /sbin/ping /sbin/ping6 /sbin/poweroff /sbin/shutdown /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch /usr/bin/btsockstat /usr/bin/chfn /usr/bin/chpass /usr/bin/chsh /usr/bin/crontab /usr/bin/lock /usr/bin/login /usr/bin/lpq /usr/bin/lpr /usr/bin/lprm /usr/bin/netstat /usr/bin/passwd /usr/bin/quota /usr/bin/su /usr/bin/wall /usr/bin/write /usr/bin/ypchfn /usr/bin/ypchpass /usr/bin/ypchsh /usr/bin/yppasswd /usr/libexec/dma /usr/libexec/dma-mbox-create /usr/libexec/sendmail/sendmail /usr/libexec/sm.bin/sendmail /usr/libexec/ssh-keysign /usr/libexec/ulog-helper /usr/libexec/pt_chown /usr/sbin/authpf /usr/sbin/authpf-noip /usr/sbin/lpc /usr/sbin/ppp /usr/sbin/pstat /usr/sbin/traceroute /usr/sbin/traceroute6 /usr/tests/sys/capsicum/mini-me.setuid /libexec/ld-elf.so.1 '
PKG_SUID='/(sudo|doas|dbus-daemon-launch-helper|pkexec|polkit-agent-helper-1|Xorg|Xorg\.wrap|fping|fping6|mtr-packet|postdrop|postqueue|exim|vmware-user-suid-wrapper|chrome-sandbox|ksu|slock|xlock|screen|cdrecord|suexec|newgrp|cups-pdf|lp|lpr|mount\.cifs|ntfs-3g|pinentry-tty)$'

# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
finding() {
  # finding LEVEL text...
  local c level msg
  level=$1; shift
  msg=$(printf '%s' "$*" | tr '\n\r' '??')      # a file name cannot fake a second line
  if [ "$level" = FIXED ] && [ "$EDIT_ERR" -ne 0 ]; then
    level=WARN
    msg="NOT (fully) fixed, a change failed (check permissions and 'ls -lo' flags): $msg"
    EDIT_ERR=0
  fi
  case $level in
    CRITICAL|HIGH) c=31 ;; WARN) c=33 ;; FIXED) c=32 ;; *) c=36 ;;
  esac
  if [ -t 1 ]; then
    printf '\033[%sm[%s]\033[0m %s\n' "$c" "$level" "$msg"
  else
    printf '[%s] %s\n' "$level" "$msg"
  fi
  printf '[%s] %s\n' "$level" "$msg" >> "$REPORT"
}

show() { sed 's/^/    /' | tee -a "$REPORT"; }

banner() {
  printf '\n=== %s ===\n' "$*"
  printf '\n=== %s ===\n' "$*" >> "$REPORT"
}

ask() {
  # ask "question" [risky]. Audit mode always answers no; --yes skips only non-risky questions.
  local answer
  EDIT_ERR=0
  [ "$MODE" = apply ] || return 1
  if [ "$YES" -eq 1 ] && [ "${2:-}" != risky ]; then return 0; fi
  printf '? %s [y/N]: ' "$1"
  answer=""
  { read -r answer < /dev/tty; } 2>/dev/null || { echo; return 1; }
  case $answer in [Yy]|[Yy][Ee][Ss]) return 0 ;; esac
  return 1
}

try() { "$@" > /dev/null 2>&1 || { EDIT_ERR=1; return 1; }; }

in_list() {
  # in_list WORD "a b c"
  local item
  for item in $2; do [ "$item" = "$1" ] && return 0; done
  return 1
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

stop_run() {
  finding CRITICAL "$1 Stopping here; nothing else was changed."
  echo "Undo what was done so far with: sh $0 --undo $RUN_ID" >&2
  exit 1
}

backup() {
  # Without a copy nothing may be changed, so a failed backup stops the run
  copy_file "$1" || stop_run "Could not back up $1 (disk full?)."
}

note_mode() {
  # Remember mode, owner and flags before a chmod or chown (no copy of the content)
  grep -qF "MODE$TAB$1$TAB" "$MANIFEST" && return 0
  printf 'MODE\t%s\t%s\n' "$1" "$(stat -f '%Mp%03Lp %u:%g' "$1")" >> "$MANIFEST" || stop_run "Could not write $MANIFEST."
}

copy_file() {
  # Keep the first version of a file in this run
  local real
  [ -e "$1" ] || return 0
  real=$1
  [ -L "$1" ] && real=$(readlink -f "$1")
  [ -e "$BK$real" ] && return 0
  mkdir -p "$BK$(dirname "$real")" 2>/dev/null || return 1
  if ! cp -p "$real" "$BK$real" 2>/dev/null; then rm -f "${BK:?}$real"; return 1; fi
  printf 'FILE\t%s\n' "$real" >> "$MANIFEST"
}

created() {
  # Note a file this run is about to create, so that --undo removes it
  if [ -e "$1" ]; then backup "$1"; else printf 'NEW\t%s\n' "$1" >> "$MANIFEST"; fi
}

unlock_file() {
  # FreeBSD's "immutable" flags stop even root from editing a file
  [ -e "$1" ] || return 0
  case $(stat -f %Sf "$1") in
    *schg*|*sappnd*|*uchg*|*uappnd*)
      finding CRITICAL "$1 has an immutable or append-only flag: $(stat -f %Sf "$1")"
      if ask "Clear the flags on $1 (chflags noschg,nosappnd,nouchg,nouappnd)?" risky; then
        try chflags noschg,nosappnd,nouchg,nouappnd "$1"
        finding FIXED "Cleared the flags on $1."
      fi ;;
  esac
}

put() {
  # put TEMPFILE TARGET: replace the content, keep owner, mode and links
  backup "$2"
  { cat "$1" > "$2"; } 2>/dev/null
  cmp -s "$1" "$2" && return 0
  # Half written (disk full?): put the old content back
  [ -e "$BK$2" ] && { cat "$BK$2" > "$2"; } 2>/dev/null
  EDIT_ERR=1
}

add_line() {
  # add_line FILE TEXT: also when the last line of the file has no line break
  { cat "$1"; [ -z "$(tail -c 1 "$1")" ] || echo; printf '%s\n' "$2"; } > "$TMP/add" && put "$TMP/add" "$1"
}

in_ssh() {
  # sudo, doas and su drop SSH_CONNECTION, so look at the parent processes and open connections
  local p
  [ -n "${SSH_CONNECTION:-}" ] && return 0
  p=$$
  while [ "${p:-0}" -gt 1 ]; do
    case $(ps -o comm= -p "$p") in sshd*) return 0 ;; esac
    p=$(ps -o ppid= -p "$p" | tr -d ' ')
  done
  sockstat -46cq 2>/dev/null | awk '$2 ~ /^sshd/ {f = 1} END {exit !f}'
}

rcvar_of() { service "$1" rcvar 2>/dev/null | sed -n 's/^\([A-Za-z0-9_]*\)=.*/\1/p' | head -n 1; }

set_kv() {
  # set_kv FILE KEY SEPARATOR VALUE [STOP_REGEX]
  # Changes the first active line, comments out later duplicates, or adds the line
  # (before the first line that matches STOP_REGEX, e.g. an sshd Match block).
  [ -e "$1" ] || { created "$1"; : > "$1"; }
  K=$(lower "$2" | sed 's/[.[\*^$+?(){}|]/\\&/g') LINE="$2$3$4" STOP=${5:-} awk '
    BEGIN { re = "^[ \t]*" ENVIRON["K"] "([ \t]+|[ \t]*=)"; stop = ENVIRON["STOP"] }
    { l[NR] = $0 }
    END {
      lim = NR; at = 0
      if (stop != "") for (i = 1; i <= NR; i++) if (tolower(l[i]) ~ stop) { lim = i - 1; at = i; break }
      hit = 0
      for (i = 1; i <= lim; i++) if (tolower(l[i]) ~ re) { hit = i; break }
      for (i = 1; i <= NR; i++) {
        if (!hit && i == at) print ENVIRON["LINE"]
        if (i == hit) { print ENVIRON["LINE"]; continue }
        if (hit && i > hit && i <= lim && tolower(l[i]) ~ re) { print "# DISABLED-BY-CCP (duplicate): " l[i]; continue }
        print l[i]
      }
      if (!hit && !at) print ENVIRON["LINE"]
    }' "$1" > "$TMP/kv" && put "$TMP/kv" "$1"
}

comment_hits() {
  # comment_hits FILE HITS, where HITS is the output of "grep -n": comments out those lines
  local num nums
  nums=" $(printf '%s\n' "$2" | sed -n 's/^\([0-9][0-9]*\):.*/\1/p' | tr '\n' ' ')"
  [ -n "$(printf '%s' "$nums" | tr -d ' ')" ] || { EDIT_ERR=1; return 1; }
  NUMS=$nums awk 'index(ENVIRON["NUMS"], " " NR " ") { print "# DISABLED-BY-CCP: " $0; next } { print }' "$1" > "$TMP/ch" && put "$TMP/ch" "$1"
  for num in $nums; do
    case $(sed -n "${num}p" "$1") in '# DISABLED-BY-CCP: '*) ;; *) EDIT_ERR=1; return 1 ;; esac
  done
}

active_hits() { grep -nE "$1" "$2" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#'; }

is_stock() {
  # True if a config file is identical to the one FreeBSD installed
  [ -f "/var/db/etcupdate/current$1" ] && cmp -s "/var/db/etcupdate/current$1" "$1"
}

pkg_ready() { pkg -N > /dev/null 2>&1; }
pkg_owner() { pkg_ready && pkg which -q "$1" 2>/dev/null; }

is_human() {
  # is_human UID SHELL: a person's account (service accounts of ports are below 1000)
  [ "$1" -ge 1000 ] 2>/dev/null && [ "$1" -ne 65534 ] || return 1
  if [ "$1" -gt 32000 ]; then case $2 in */nologin|*/false) return 1 ;; esac; fi
  return 0
}

critical() {
  # critical RCSCRIPT: is this service in the README list?
  local names rc want
  echo "$CATALOG" > "$TMP/cat"
  while IFS='|' read -r names rc _ <&3; do
    [ "$rc" = "$1" ] || continue
    for want in $CRITICAL_SERVICES; do
      want=$(lower "$want")
      if [ "$want" = "$rc" ] || in_list "$want" "$names"; then return 0; fi
    done
  done 3< "$TMP/cat"
  return 1
}

svc_on() {
  # sendmail has several switches; only NONE turns all of them off
  if [ "$1" = sendmail ]; then case $(sysrc -n sendmail_enable 2>/dev/null) in NONE|none) return 1 ;; esac; fi
  service "$1" enabled > /dev/null 2>&1
}
svc_running() {
  case $1 in
    jail) [ -n "$(jls jid 2>/dev/null)" ] ;;                  # its status command always succeeds
    sendmail) pgrep -x sendmail > /dev/null 2>&1 ;;
    *) service "$1" onestatus > /dev/null 2>&1 ;;
  esac
}
svc_exists() { [ -x "/etc/rc.d/$1" ] || [ -x "/usr/local/etc/rc.d/$1" ]; }

rc_set() {
  local rcf
  # rc_set NAME VALUE in /etc/rc.conf, then check it
  # sysrc edits the file that sets the value, which can be any of these
  for rcf in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /usr/local/etc/rc.conf.d/*; do [ -f "$rcf" ] && backup "$rcf"; done
  try sysrc "$1=$2"
  [ "$(sysrc -n "$1" 2>/dev/null)" = "$2" ] || EDIT_ERR=1
}

svc_off() {
  local var
  try service "$1" onestop
  svc_running "$1" || EDIT_ERR=0      # stopping a stopped service is not an error
  var=$(rcvar_of "$1")
  if [ "$1" = sendmail ]; then rc_set sendmail_enable NONE
  elif [ -n "$var" ]; then rc_set "$var" NO; fi
  if svc_on "$1" || svc_running "$1"; then EDIT_ERR=1; fi
}

suspicious_lines() {
  # Report lines that start shells, downloads or listeners, and offer to disable them
  local hits
  hits=$(active_hits "$SUSP" "$1")
  [ -n "$hits" ] || return 0
  finding CRITICAL "Suspicious line(s) in $1:"
  printf '%s\n' "$hits" | show
  if ask "Comment out these line(s) in $1?" risky; then
    comment_hits "$1" "$hits"
    finding FIXED "Commented out suspicious line(s) in $1."
  fi
}

quarantine() {
  # quarantine FILE "what it is": back up, then delete
  if ask "Delete $1 ($2; a copy is kept)?" risky; then
    chflags noschg,nouchg "$1" 2>/dev/null
    if copy_file "$1"; then try rm -f "$1"; else finding WARN "No copy could be made (disk full?), so it is kept: $1"; return 0; fi
    [ -e "$1" ] && EDIT_ERR=1
    finding FIXED "Deleted $1."
  fi
}

# -----------------------------------------------------------------------------
# 1. Users
# -----------------------------------------------------------------------------
delete_user() {
  # pw removes the crontab, at jobs and mailbox too, so keep and show them first
  local f uid
  for f in "/var/cron/tabs/$1" "/var/mail/$1"; do [ -f "$f" ] && backup "$f"; done
  if [ -s "/var/cron/tabs/$1" ]; then
    finding HIGH "$1 has a crontab (a copy is kept in $BK):"
    grep -vE '^[[:space:]]*(#|$)' "/var/cron/tabs/$1" | show
  fi
  find /var/at/jobs -type f -user "$1" 2>/dev/null > "$TMP/atj"
  while IFS= read -r f <&3; do backup "$f"; finding HIGH "$1 has an at job (a copy is kept in $BK): $f"; done 3< "$TMP/atj"
  uid=$(id -u "$1" 2>/dev/null)
  if [ "$(awk -F: -v u="$uid" '$3 == u' /etc/passwd | wc -l)" -gt 1 ]; then
    [ "$uid" = 0 ] || finding WARN "$1 shares UID $uid with another account: its processes were not killed."
  else
    pkill -KILL -u "$uid" 2>/dev/null
    sleep 1
  fi
  try pw userdel -n "$1"
  pw usershow "$1" > /dev/null 2>&1 && EDIT_ERR=1
}

sec_users() {
  local everyone g gid hash home line pgid sh u uid
  banner "Users and groups"
  unlock_file /etc/master.passwd
  unlock_file /etc/passwd
  unlock_file /etc/group
  cp /etc/master.passwd "$TMP/mp"

  # root and toor are both stock, but toor has no password
  while IFS=: read -r u hash uid _ <&3; do
    case $u in ''|\#*) continue ;; esac
    if [ "$uid" = 0 ] && [ "$u" != root ] && [ "$u" != toor ]; then
      finding CRITICAL "Extra account with UID 0 (full root): $u"
      if [ "$u" = "$ME" ]; then
        finding INFO "$u is you, so it is not deleted. Use an ordinary account in wheel instead."
      elif ask "Delete $u (its home directory is kept)?" risky; then
        backup /etc/master.passwd; backup /etc/group
        delete_user "$u"
        finding FIXED "Deleted $u."
      fi
    fi
    if [ "$u" = toor ] && [ "$hash" != '*' ] && [ "${hash#\*LOCKED\*}" = "$hash" ]; then
      finding HIGH "toor (second root account) has a password; FreeBSD ships it without one."
      if ask "Remove the password of toor?" risky; then
        backup /etc/master.passwd
        try pw usermod toor -h -
        finding FIXED "toor has no password login any more."
      fi
    fi
    if [ -z "$hash" ]; then
      finding CRITICAL "$u can log in WITHOUT a password."
      if [ "$u" = root ] || [ "$u" = "$ME" ]; then
        finding WARN "Set a password for $u now, in another window: passwd $u"
      elif ask "Disable password login for $u until a password is set?"; then
        backup /etc/master.passwd
        try pw usermod "$u" -h -
        finding FIXED "$u can no longer log in with an empty password."
      fi
    fi
  done 3< "$TMP/mp"

  awk -F: '$1 !~ /^#/ && $3 != 0 {n[$3]++; w[$3] = w[$3] " " $1} END {for (i in n) if (n[i] > 1) print "UID " i ":" w[i]}' /etc/passwd > "$TMP/dup"
  while read -r line <&3; do finding CRITICAL "Accounts share the same UID: $line"; done 3< "$TMP/dup"

  while IFS=: read -r u _ uid _ _ _ _ _ _ sh <&3; do
    case $u in ''|\#*|root|toor|uucp) continue ;; esac
    if [ "$u" = "$ME" ] || in_list "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then continue; fi
    if [ "$uid" -gt 0 ] && [ "$uid" -lt 1000 ]; then
      case $sh in
        */nologin|*/false) ;;
        *)
          finding HIGH "System account $u (UID $uid) has a login shell: ${sh:-/bin/sh}"
          if ask "Set its shell to /usr/sbin/nologin (no if a service like git or postgres needs it)?" risky; then
            backup /etc/master.passwd
            try pw usermod "$u" -s /usr/sbin/nologin
            finding FIXED "$u can no longer log in."
          fi ;;
      esac
    fi
  done 3< "$TMP/mp"

  if [ -z "$AUTHORIZED_ADMINS" ]; then
    finding INFO "No list of authorized admins, so accounts are only listed:"
    while IFS=: read -r u _ uid _ _ _ _ _ _ sh <&3; do
      is_human "$uid" "$sh" && echo "$u (UID $uid, $sh, groups: $(id -Gn "$u" 2>/dev/null))"
    done 3< "$TMP/mp" | show
    return 0
  fi
  everyone="$AUTHORIZED_ADMINS $AUTHORIZED_USERS"

  while IFS=: read -r u _ uid _ _ _ _ _ home sh <&3; do
    case $u in ''|\#*) continue ;; esac
    printf '%s' "$u" | grep -qE "$SCORING" && continue
    is_human "$uid" "$sh" || continue
    in_list "$u" "$everyone" && continue
    finding HIGH "Unauthorized user: $u (UID $uid, shell $sh)"
    if [ "$u" = "$ME" ]; then
      finding INFO "$u is you, so it is not deleted."
    elif ask "Delete $u ($home is kept for forensics)?" risky; then
      backup /etc/master.passwd; backup /etc/group
      delete_user "$u"
      finding FIXED "Deleted $u; its files are still in $home."
    fi
  done 3< "$TMP/mp"

  for u in $everyone; do
    pw usershow "$u" > /dev/null 2>&1 && continue
    finding WARN "Authorized user $u does not exist."
    if ask "Create $u (no password until you set one)? Check the spelling first!" risky; then
      backup /etc/master.passwd; backup /etc/group
      try pw useradd "$u" -m -s /bin/sh -h -
      finding FIXED "Created $u."
    fi
  done

  # wheel can become root; operator can read raw disks and shut down
  for g in wheel operator; do
    gid=$(pw groupshow "$g" 2>/dev/null | cut -d: -f3)
    [ -n "$gid" ] || continue
    for u in $(pw groupshow "$g" | cut -d: -f4 | tr ',' ' '); do
      [ "$u" = root ] && continue
      in_list "$u" "$AUTHORIZED_ADMINS" && continue
      finding HIGH "$u is in the group $g but is not an authorized admin."
      if [ "$u" = "$ME" ]; then
        finding INFO "$u is you, so nothing is changed."
      elif ask "Remove $u from $g?" risky; then
        backup /etc/group
        try pw groupmod "$g" -d "$u"
        finding FIXED "Removed $u from $g."
      fi
    done
    while IFS=: read -r u _ uid pgid _ _ _ _ _ sh <&3; do
      case $u in ''|\#*|root|toor) continue ;; esac
      [ "$pgid" = "$gid" ] && is_human "$uid" "$sh" || continue
      in_list "$u" "$AUTHORIZED_ADMINS" && continue
      pw usershow "$u" > /dev/null 2>&1 || continue
      finding CRITICAL "$u has $g as PRIMARY group (the member list of $g does not show it)."
      if [ "$u" != "$ME" ] && ask "Give $u its own primary group?" risky; then
        backup /etc/master.passwd; backup /etc/group
        pw groupshow "$u" > /dev/null 2>&1 || try pw groupadd "$u"
        try pw usermod "$u" -g "$u"
        finding FIXED "Primary group of $u is now $u."
      fi
    done 3< "$TMP/mp"
  done
  for u in $AUTHORIZED_ADMINS; do
    pw usershow "$u" > /dev/null 2>&1 || continue
    id -Gn "$u" | tr ' ' '\n' | grep -qx wheel && continue
    finding WARN "Authorized admin $u is not in wheel."
    if ask "Add $u to wheel?"; then
      backup /etc/group
      try pw groupmod wheel -m "$u"
      finding FIXED "Added $u to wheel."
    fi
  done

  if [ -n "$NEW_PASSWORD" ]; then
    if ! strong "$NEW_PASSWORD"; then
      finding WARN "NEW_PASSWORD is too weak (12+ characters with upper, lower, digit and symbol): no password was changed."
    elif ask "Set the new password for every authorized user but you?"; then
      backup /etc/master.passwd
      for u in $everyone; do
        [ "$u" = "$ME" ] && continue
        pw usershow "$u" > /dev/null 2>&1 || continue
        EDIT_ERR=0
        printf '%s\n' "$NEW_PASSWORD" | pw usermod "$u" -h 0 > /dev/null 2>&1 || EDIT_ERR=1
        finding FIXED "New password set for $u."
      done
    fi
  fi
}

without_password() {
  # Names of the people who need to get in but have no password: you and the authorized admins
  local p
  for p in "$ME" $AUTHORIZED_ADMINS; do
    pw usershow "$p" > /dev/null 2>&1 || continue
    has_password "$p" || echo "$p"
  done | sort -u | grep . | tr '\n' ' '
}

has_password() {
  case $(pw usershow "$1" 2>/dev/null | cut -d: -f2) in \$*) return 0 ;; esac
  return 1
}

strong() {
  local class
  [ "${#1}" -ge 12 ] || return 1
  for class in '[A-Z]' '[a-z]' '[0-9]' '[^A-Za-z0-9]'; do
    printf '%s' "$1" | grep -q "$class" || return 1
  done
}

# -----------------------------------------------------------------------------
# 2. Password policy and PAM
# -----------------------------------------------------------------------------
pam_plain() { sed -E -e 's/[[:space:]]+nullok//' -e '/pam_passwdqc/d' -e 's/[[:space:]]+/ /g' -e '/^ ?(#|$)/d' "$1"; }

pam_backdoors() {
  local f hits stock
  for f in /etc/pam.d/* /usr/local/etc/pam.d/*; do
    [ -f "$f" ] || continue
    is_stock "$f" && continue
    # "session required pam_permit" is normal; letting logins through is not
    hits=$(grep -nE '^[[:space:]]*(auth|account)[[:space:]].*pam_permit\.so|^[[:space:]]*[a-z]+[[:space:]]+sufficient[[:space:]]+pam_permit\.so|pam_exec\.so' "$f" | grep -vE '^[0-9]+:[[:space:]]*#')
    case $f in
      # These must ask for a password somewhere
      /etc/pam.d/system|/etc/pam.d/login|/etc/pam.d/su|/etc/pam.d/sshd)
        # ("sufficient" is not enough: a wrong password would be ignored)
        if ! grep -qE '^[[:space:]]*auth[[:space:]]+((required|requisite|binding)[[:space:]]+pam_unix\.so|include[[:space:]]+system)' "$f"; then
          hits=$(printf '%s\n0:(no active line insists on a correct password)' "$hits")
        fi ;;
    esac
    if [ -z "$hits" ]; then
      # Changed in another way: show it, but leave out what this script changes itself
      if [ -f "/var/db/etcupdate/current$f" ]; then
        pam_plain "/var/db/etcupdate/current$f" > "$TMP/pam1"; pam_plain "$f" > "$TMP/pam2"
        if ! cmp -s "$TMP/pam1" "$TMP/pam2"; then
          finding HIGH "$f differs from FreeBSD's original (< original, > now):"
          diff "$TMP/pam1" "$TMP/pam2" | grep '^[<>]' | show
        fi
      fi
      continue
    fi
    if [ -n "$(pkg_owner "$f")" ]; then
      finding WARN "Unusual PAM line(s) in $f (it belongs to a package, so check first):"
      printf '%s\n' "$hits" | show
      continue
    fi
    finding CRITICAL "Possible PAM backdoor in $f:"
    printf '%s\n' "$hits" | show
    stock=/var/db/etcupdate/current$f
    if [ -f "$stock" ]; then
      # A changed line may have replaced the real one, so put the whole original back
      if ask "Put FreeBSD's original $f back? Test a login in a second window before you log out!" risky; then
        put "$stock" "$f"
        finding FIXED "$f is FreeBSD's original again."
      fi
    elif ask "Comment out these line(s)? Test a login in a second window before you log out!" risky; then
      comment_hits "$f" "$hits"
      finding FIXED "Commented out the PAM line(s) in $f."
    fi
  done
}

login_default() { awk -v k="$1" '/^default:/ {d = 1} d && index($0, ":" k "=") {sub(".*:" k "=", ""); sub(/:.*/, ""); print; exit} d && !/\\$/ {exit}' /etc/login.conf; }

sec_auth() {
  local chg f hash hits noexp sh u uid weak
  banner "Password policy and PAM"
  unlock_file /etc/login.conf

  noexp=""
  pam_backdoors       # first: this can restore files that are hardened below
  while IFS=: read -r u hash uid _ _ chg _ _ _ sh <&3; do
    case $u in ''|\#*) continue ;; esac
    case ${hash#\*LOCKED\*} in
      '*'|''|\$6\$*|\$2*) ;;
      \$1\$*|_*) finding HIGH "$u has a weak password hash (MD5 or DES): set a new password with 'passwd $u'." ;;
      \$5\$*) finding INFO "$u has a SHA-256 password hash; new passwords use SHA-512." ;;
      *) finding HIGH "$u has a password hash in an old format: set a new password with 'passwd $u'." ;;
    esac
    is_human "$uid" "$sh" && [ "$chg" = 0 ] && noexp="$noexp$u "
  done 3< /etc/master.passwd

  weak=""
  [ "$(login_default passwd_format)" = sha512 ] || weak="$weak passwd_format=$(login_default passwd_format)"
  case $(login_default umask) in 027|077) ;; *) weak="$weak umask=$(login_default umask)" ;; esac
  [ -n "$(login_default passwordtime)" ] || weak="$weak no-expiry"
  if [ -n "$weak" ]; then
    finding WARN "/etc/login.conf (default class):$weak"
    if ask "Set SHA-512 hashes, umask 027 and a 90-day password limit in /etc/login.conf?"; then
      awk '
        /^default:/ { d = 1; print; print "\t:passwd_format=sha512:\\"; print "\t:passwordtime=90d:\\"; print "\t:umask=027:\\"; next }
        d {
          more = ($0 ~ /\\$/)
          # keep other settings on the same line
          gsub(/:(passwd_format|passwordtime|umask)=[^:]*/, "")
          if ($0 ~ /^[ \t]*:?\\?$/) { if (more) next; $0 = "\t:priority=0:" }
          if (!more) d = 0
        }
        { print }' /etc/login.conf > "$TMP/lc"
      if cap_mkdb -f "$TMP/lc" "$TMP/lc" > /dev/null 2>&1; then
        put "$TMP/lc" /etc/login.conf
        try cap_mkdb /etc/login.conf
        [ "$(login_default umask)" = 027 ] || EDIT_ERR=1
        finding FIXED "Hardened the default class in /etc/login.conf."
      else
        finding WARN "The edited login.conf was not valid, so nothing was changed."
      fi
    fi
  fi
  if [ -n "$noexp" ]; then
    finding WARN "Passwords that never expire: $noexp"
    if ask "Let them expire in 90 days?"; then
      backup /etc/master.passwd
      for u in $noexp; do try pw usermod "$u" -p +90d; done
      finding FIXED "Password expiry set for: $noexp"
    fi
  fi

  if ! grep -qE '^password[[:space:]]+requisite[[:space:]]+pam_passwdqc' /etc/pam.d/passwd; then
    finding HIGH "No password quality check (pam_passwdqc is off in /etc/pam.d/passwd)."
    if ask "Require 12+ characters from 3 or more classes?"; then
      awk '
        !done && /^#?password[ \t]+requisite[ \t]+pam_passwdqc/ { next }
        !done && /^password/ { print "password\trequisite\tpam_passwdqc.so\t\tmin=disabled,disabled,disabled,12,12 similar=deny retry=3 enforce=everyone"; done = 1 }
        { print }' /etc/pam.d/passwd > "$TMP/pp" && put "$TMP/pp" /etc/pam.d/passwd
      grep -q '^password.*pam_passwdqc' /etc/pam.d/passwd || EDIT_ERR=1
      finding FIXED "Password quality check is on."
    fi
  fi

  hits=$(grep -nE '^auth[[:space:]].*pam_unix.*nullok' /etc/pam.d/system)
  if [ -n "$hits" ]; then
    finding WARN "/etc/pam.d/system lets accounts with an empty password log in (nullok, FreeBSD's default)."
    if [ -n "$(without_password)" ] || ! has_password root; then
      finding WARN "Not changed: these accounts could not log in any more: $(without_password)$(has_password root || echo root). Set passwords first."
    elif ask "Remove nullok from the auth line?"; then
      sed -E '/^auth[[:space:]].*pam_unix/ s/[[:space:]]+nullok//' /etc/pam.d/system > "$TMP/ps" && put "$TMP/ps" /etc/pam.d/system
      grep -qE '^auth[[:space:]].*nullok' /etc/pam.d/system && EDIT_ERR=1
      finding FIXED "Removed nullok from /etc/pam.d/system."
    fi
  fi
}

# -----------------------------------------------------------------------------
# 3. sudo and doas
# -----------------------------------------------------------------------------
rule_members() {
  # rule_members WHO FILE: the people behind "%group" or a User_Alias
  local gid
  case $1 in
    %*) pw groupshow "${1#%}" 2>/dev/null | cut -d: -f4 | tr ',' ' '
        gid=$(pw groupshow "${1#%}" 2>/dev/null | cut -d: -f3)
        [ -n "$gid" ] && awk -F: -v g="$gid" '$4 == g {print $1}' /etc/passwd ;;
    *) cat /usr/local/etc/sudoers "$2" /usr/local/etc/sudoers.d/* 2>/dev/null |
         sed -nE "s/^[[:space:]]*User_Alias[[:space:]]+$1[[:space:]]*=//p" | tr ',' ' ' ;;
  esac
}

sec_sudo() {
  local bad d f good hits line m members nopw notcomment who
  banner "sudo and doas"
  if command -v visudo > /dev/null 2>&1; then
    # "#1001 ALL=" is a rule for UID 1001, not a comment
    notcomment='^[0-9]+:[[:space:]]*#([^0-9-]|-[^0-9]|$)'
    # visudo names a file with the wrong mode or owner differently, but sudo still obeys it
    visudo -c > "$TMP/visudo" 2>&1 || finding HIGH "visudo -c complains: $(grep -v 'parsed OK' "$TMP/visudo" | head -n 1)"
    {
      echo /usr/local/etc/sudoers
      sed -nE 's/^(\/[^:]*): (parsed OK|bad permissions.*|wrong owner.*)$/\1/p' "$TMP/visudo"
      for f in /usr/local/etc/sudoers.d/*; do case ${f##*/} in *.*|*~) ;; *) [ -f "$f" ] && echo "$f" ;; esac; done
    } | sort -u > "$TMP/sf"
    while read -r f <&3; do
      case $f in
        /usr/local/etc/sudoers|/usr/local/etc/sudoers.d/*) ;;
        *) finding HIGH "sudoers includes a file from an unusual place: $f" ;;
      esac
      perm "$f" 440
      hits=$(grep -nE 'NOPASSWD[[:space:]]*:|!authenticate|!env_reset|env_keep.*LD_|timestamp_timeout[[:space:]]*=[[:space:]]*-' "$f" | grep -vE "$notcomment")
      if [ -n "$hits" ]; then
        finding HIGH "Risky sudo rule(s) in $f:"
        printf '%s\n' "$hits" | show
        nopw=$(without_password)
        if [ -n "$nopw" ]; then
          finding WARN "Not changed: without a password sudo would stop working for: $nopw(set one with 'passwd NAME')"
        elif ask "Remove NOPASSWD and disable the risky Defaults in $f?"; then
          sed -E -e '/^[[:space:]]*#([^0-9-]|$)/! s/NOPASSWD[[:space:]]*:[[:space:]]*//g' \
                 -e '/^[[:space:]]*Defaults.*(!authenticate|!env_reset|env_keep.*LD_|timestamp_timeout[[:space:]]*=[[:space:]]*-)/ s/^/# DISABLED-BY-CCP: /' "$f" > "$TMP/su"
          sudo_put "$TMP/su" "$f" "Removed risky sudo settings from $f."
        fi
      fi
      [ -n "$AUTHORIZED_ADMINS" ] || continue
      cp "$f" "$TMP/sbody"
      while IFS= read -r line <&3; do
        printf '1:%s\n' "$line" | grep -qE "$notcomment" && continue
        line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//')     # rules may be indented
        case $line in
          ''|@*|Defaults*|User_Alias*|Runas_Alias*|Host_Alias*|Cmnd_Alias*|Cmd_Alias*) continue ;;
        esac
        who=${line%%[[:space:]]*}
        case $who in
          root|%wheel) continue ;;       # members of wheel are checked in the users section
          \#[0-9]*) who=$(id -un "${who#\#}" 2>/dev/null || echo "$who") ;;
        esac
        in_list "$who" "$AUTHORIZED_ADMINS" && continue
        # A group or alias can contain authorized admins, who would lose sudo with it
        members=$(rule_members "$who" "$f")
        bad=""; good=""
        for m in $members; do
          if [ "$m" = root ] || in_list "$m" "$AUTHORIZED_ADMINS"; then good="$good $m"; else bad="$bad $m"; fi
        done
        if [ -n "$good" ]; then
          [ -n "$bad" ] && finding HIGH "'$who' in $f gives sudo to$bad, not authorized. It also covers$good, so take them out by hand: $line"
          continue
        fi
        finding HIGH "sudo rule for '$who', who is not an authorized admin, in $f: $line"
        if ask "Disable this rule?" risky; then
          LINE=$line awk '{ x = $0; sub(/^[ \t]+/, "", x) } x == ENVIRON["LINE"] { print "# DISABLED-BY-CCP: " $0; next } { print }' "$f" > "$TMP/su"
          sudo_put "$TMP/su" "$f" "Disabled the sudo rule for '$who'."
        fi
      done 3< "$TMP/sbody"
    done 3< "$TMP/sf"
  else
    finding INFO "sudo is not installed (FreeBSD's own way is 'su' for members of wheel)."
  fi

  d=/usr/local/etc/doas.conf
  if [ -f "$d" ]; then
    hits=$(active_hits '^[[:space:]]*permit.*nopass' "$d")
    if [ -n "$hits" ]; then
      finding HIGH "doas works without a password:"
      printf '%s\n' "$hits" | show
      nopw=$(without_password)
      if [ -n "$nopw" ]; then
        finding WARN "Not changed: without a password doas would stop working for: $nopw(set one with 'passwd NAME')"
      elif ask "Remove nopass from $d?"; then
        sed -E '/^[[:space:]]*permit/ s/[[:space:]]nopass([[:space:]]|$)/\1/' "$d" > "$TMP/doas"
        if ! command -v doas > /dev/null || doas -C "$TMP/doas" > /dev/null 2>&1; then
          put "$TMP/doas" "$d"
          active_hits '^[[:space:]]*permit.*nopass' "$d" > /dev/null && EDIT_ERR=1
          finding FIXED "doas asks for a password."
        else
          finding WARN "The edited doas.conf was not valid, so nothing was changed."
        fi
      fi
    fi
    if [ -n "$AUTHORIZED_ADMINS" ]; then
      for who in $(awk '$1 == "permit" {for (i = 2; i <= NF; i++) if ($i !~ /^(nopass|nolog|persist|keepenv|setenv)$/) {print $i; break}}' "$d"); do
        case $who in root|:wheel|\{*) continue ;; esac
        in_list "$who" "$AUTHORIZED_ADMINS" || finding HIGH "doas.conf gives rights to '$who', who is not an authorized admin: edit $d."
      done
    fi
  fi
}

sudo_put() {
  # sudo_put TEMP TARGET MESSAGE: only installs a file that sudo accepts
  if cmp -s "$1" "$2"; then
    finding WARN "Nothing could be changed automatically in $2: edit it with 'visudo -f $2'."
  elif visudo -cf "$1" > /dev/null 2>&1; then
    put "$1" "$2"
    try chmod 440 "$2"
    finding FIXED "$3"
  else
    finding WARN "sudo would reject the edited $2, so nothing was changed."
  fi
}

# -----------------------------------------------------------------------------
# 4. Permissions
# -----------------------------------------------------------------------------
perm() {
  # perm FILE MAXMODE: report if FILE is more open than MAXMODE or not owned by root
  local extra mode owner sev
  [ -e "$1" ] || return 0
  mode=$(stat -f %OLp "$1"); owner=$(stat -f %Su "$1")
  extra=$(( 0$mode & ~0$2 & 0777 ))
  [ "$extra" -eq 0 ] && [ "$owner" = root ] && return 0
  sev=WARN
  if [ "$owner" != root ] || [ $(( extra & 022 )) -ne 0 ]; then sev=HIGH; fi
  case $1 in */master.passwd|*/spwd.db|*_key) sev=CRITICAL ;; esac
  finding $sev "$1 is $mode, owner $owner (should be at most $2, owner root)"
  if ask "Fix $1?"; then
    note_mode "$1"
    try chown root:wheel "$1"
    try chmod "$2" "$1"
    finding FIXED "$1 is now $(stat -f '%OLp %Su' "$1")."
  fi
}

sec_permissions() {
  local d f home kind own sh u uid
  banner "File permissions"
  perm /etc/master.passwd 600
  perm /etc/spwd.db 600
  for f in /etc/passwd /etc/pwd.db /etc/group /etc/login.conf /etc/rc.conf /etc/rc.conf.local /etc/sysctl.conf /etc/hosts /etc/crontab /etc/pf.conf /etc/ssh/sshd_config /boot/loader.conf /etc/fstab /etc/ttys; do perm "$f" 644; done
  for f in /etc/ssh/ssh_host_*_key; do perm "$f" 600; done
  for f in /etc /etc/pam.d /etc/rc.d /etc/cron.d /usr/local/etc /usr/local/etc/rc.d /usr/local/bin /usr/local/sbin /boot; do perm "$f" 755; done
  perm /root 750
  perm /var/cron/tabs 700
  perm /usr/local/etc/sudoers 440
  for d in /tmp /var/tmp; do
    [ -d "$d" ] && [ "$(stat -f %Mp%Lp "$d")" != 1777 ] || continue
    finding HIGH "$d is $(stat -f %Mp%Lp "$d") (should be 1777)"
    if ask "Fix $d?"; then note_mode "$d"; try chmod 1777 "$d"; finding FIXED "$d is now 1777."; fi
  done

  while IFS=: read -r u _ uid _ _ home sh <&3; do
    is_human "$uid" "$sh" && [ -d "$home" ] || continue
    [ "$(stat -f %Su "$home")" = "$u" ] || finding HIGH "$home belongs to $(stat -f %Su "$home"), not to $u."
    case $home in
      /|/tmp|/var|/var/*|/usr|/usr/bin*|/usr/sbin*|/usr/local*|/etc*|/bin*|/sbin*|/lib*|/boot*|/root|/dev*|/opt|/srv|/home|/usr/home)
        finding HIGH "$u has the system directory $home as home directory."
        continue ;;
    esac
    [ "$(stat -f %Su "$home")" = "$u" ] || continue
    if [ $(( 0$(stat -f %OLp "$home") & 07 )) -ne 0 ]; then
      finding WARN "$home can be read by everyone ($(stat -f %OLp "$home"))."
      if ask "Close $home to other users?"; then note_mode "$home"; try chmod o-rwx "$home"; finding FIXED "$home is closed to others."; fi
    fi
  done 3< /etc/passwd

  # One walk over every local disk or ZFS dataset for all file checks
  : > "$TMP/walk"
  mount -p | awk '$3 == "ufs" || $3 == "zfs" {print $2}' > "$TMP/mnt"
  while read -r d <&3; do
  find -x "$d" \( -path /proc -o -path /dev -o -path /tmp -o -path /var/tmp -o -path "$WORK" -o -name "*[$NL$TAB]*" \) -prune -o \
    \( -type f \( -perm -4000 -o -perm -2000 \) -exec printf 'S\t%s\n' {} \; \) -o \
    \( -type f -perm -0002 -exec printf 'W\t%s\n' {} \; \) -o \
    \( -type d -perm -0002 ! -perm -1000 -exec printf 'D\t%s\n' {} \; \) 2>/dev/null >> "$TMP/walk"
  done 3< "$TMP/mnt"
  # SUID files are not wanted in temporary directories either
  find -x /tmp /var/tmp -type f \( -perm -4000 -o -perm -2000 \) -exec printf 'S\t%s\n' {} \; 2>/dev/null >> "$TMP/walk"
  while IFS="$TAB" read -r kind f <&3; do
    case $kind in
      S)
        case $BASE_SUID in *" $f "*) continue ;; esac
        printf '%s' "$f" | grep -qE "$SCORING" && continue
        own=$(pkg_owner "$f")
        if [ -n "$own" ] && printf '%s' "$f" | grep -qE "$PKG_SUID"; then continue; fi
        if [ -n "$own" ]; then
          finding WARN "Unusual SUID/SGID program from package $own (review): $f"
        else
          finding CRITICAL "SUID/SGID program that is not part of FreeBSD or a package: $f"
          if ask "Remove its SUID/SGID bits?" risky; then
            note_mode "$f"
            chflags noschg "$f" 2>/dev/null
            try chmod u-s,g-s "$f"
            finding FIXED "$f is no longer SUID/SGID."
          fi
        fi ;;
      W)
        finding HIGH "Everyone can change this file: $f"
        if ask "Remove write access for others?"; then note_mode "$f"; try chmod o-w "$f"; finding FIXED "$f is no longer world-writable."; fi ;;
      D)
        finding HIGH "Everyone can write in this directory: $f"
        if ask "Remove write access for others?" risky; then note_mode "$f"; try chmod o-w "$f"; finding FIXED "$f is no longer world-writable."; fi ;;
    esac
  done 3< "$TMP/walk"
}

# -----------------------------------------------------------------------------
# 5. Firewall (pf)
# -----------------------------------------------------------------------------
ssh_ports() {
  # Where sshd really listens can differ from its configuration file
  {
    [ -n "${SSH_CONNECTION:-}" ] && echo "${SSH_CONNECTION##* }"
    sockstat -46lq 2>/dev/null | awk '$2 ~ /^sshd/ {sub(/.*:/, "", $6); print $6}'
    sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'
  } | grep -E '^[0-9]+$' | sort -u > "$TMP/sshp"
  if [ -s "$TMP/sshp" ]; then sed 's/$/\/tcp/' "$TMP/sshp"; else echo 22/tcp; fi
}

wanted_ports() {
  local p ports rc
  echo "$CATALOG" > "$TMP/cat2"
  while IFS='|' read -r _ rc ports <&3; do
    svc_exists "$rc" && critical "$rc" || continue
    if [ "$rc" = sshd ]; then
      ssh_ports
    else
      for p in $ports; do echo "$p"; done
    fi
  done 3< "$TMP/cat2"
  for p in $EXTRA_PORTS; do echo "$p"; done
  # Never cut off the SSH session this script runs in
  if [ $IN_SSH -eq 1 ]; then ssh_ports; fi
  # Critical services that inetd starts have no start script of their own
  for p in $(inetd_needed); do
    awk -F'|' -v s="$p" '{n = split($1 " " $2, a, " "); for (i = 1; i <= n; i++) if (a[i] == s) {print $3; next}}' "$TMP/cat2" | tr ' ' '\n'
  done
}

sec_firewall() {
  local hits p pf_block pf_on ports
  banner "Firewall (pf)"
  if [ "$(sysrc -n firewall_enable 2>/dev/null)" = YES ] && sysctl -n net.inet.ip.fw.enable > /dev/null 2>&1; then
    finding INFO "ipfw is in use instead of pf. Rules (check them by hand):"
    ipfw list 2>/dev/null | show
    if ipfw list 2>/dev/null | grep -qE '^00[0-9]+ allow ip from any to any$|^65535 allow'; then
      finding HIGH "ipfw lets everything in."
    fi
    return 0
  fi
  ports=$(wanted_ports | grep -E '^[0-9:]+/(tcp|udp)$' | sort -u | tr '\n' ' ')
  pf_on=0
  pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' && pf_on=1
  pf_block=0
  pfctl -s rules 2>/dev/null | grep -qE '^block (drop|return) (in |log )*(all|in all|log all)' && pf_block=1
  # In pf the last matching rule wins, unless a rule says "quick"
  hits=$(pfctl -s rules 2>/dev/null | awk '
    / on lo[0-9]*/ || / out / { next }
    /^block / && / all( |$)/ && !/ (proto|port|on) / { if (/ quick /) exit; open = ""; next }
    /^pass / && !/ port / && !/ icmp/ && !/ipv6-icmp/ && (/ all( |$)/ || / from any to any( |$)/) { open = open $0 "\n"; if (/ quick /) exit }
    END { printf "%s", open }')
  if [ -n "$hits" ]; then
    finding HIGH "pf has a rule that lets everything in:"
    printf '%s\n' "$hits" | show
    pf_block=0
  fi
  if [ $pf_on -eq 1 ] && [ $pf_block -eq 1 ] && [ "$(sysrc -n pf_enable 2>/dev/null)" = YES ]; then
    finding INFO "pf is on and blocks by default. Rules that let traffic in:"
    pfctl -s rules 2>/dev/null | grep -E '^pass in|^pass all|^pass quick' | show
    return 0
  fi
  [ $pf_on -eq 1 ] || finding HIGH "No firewall is running."
  [ $pf_on -eq 1 ] && [ $pf_block -eq 0 ] && finding HIGH "pf is on but does not block incoming traffic by default."
  if [ $IN_SSH -eq 0 ] && ! critical sshd && svc_running sshd; then
    finding WARN "sshd is running but is not in your critical services: the firewall would close it."
  fi
  if [ -s /etc/pf.conf ]; then finding WARN "/etc/pf.conf already exists. It would be replaced (a copy is kept)."; fi
  if ask "Turn on pf: block incoming, allow outgoing, and open these ports: ${ports:-none}?" risky; then
    {
      echo '# Written by ccp-freebsd.sh'
      echo 'set skip on lo0'
      echo 'set block-policy drop'
      echo 'scrub in all'
      echo 'block in log all'
      echo 'pass out all keep state'
      echo 'pass in inet proto icmp all icmp-type { echoreq, unreach }'
      echo 'pass in inet6 proto icmp6 all'
      echo 'pass in proto udp from any port 67 to any port 68'
      for p in $ports; do
        # "flags any" keeps connections alive that were open before pf started
        if [ "${p#*/}" = tcp ]; then echo "pass in proto tcp to port ${p%/*} flags any keep state"; else echo "pass in proto udp to port ${p%/*} keep state"; fi
      done
    } > "$TMP/pf"
    kldstat -q -m pf || kldload pf 2>/dev/null
    if ! pfctl -nf "$TMP/pf" > /dev/null 2>&1; then
      finding WARN "pf rejected the rules, so nothing was changed: $(pfctl -nf "$TMP/pf" 2>&1 | head -n 1)"
      return 0
    fi
    if [ $pf_on -eq 1 ]; then printf 'PF\ton\n' >> "$MANIFEST"; else printf 'PF\toff\n' >> "$MANIFEST"; fi
    created /etc/pf.conf
    put "$TMP/pf" /etc/pf.conf
    chmod 644 /etc/pf.conf
    rc_set pf_enable YES
    rc_set pflog_enable YES
    if [ $pf_on -eq 1 ]; then try pfctl -f /etc/pf.conf; else try pfctl -ef /etc/pf.conf; fi
    service pflog status > /dev/null 2>&1 || service pflog start > /dev/null 2>&1
    pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || EDIT_ERR=1
    finding FIXED "pf is on. Open ports: ${ports:-none}"
  fi
}

# -----------------------------------------------------------------------------
# 6. SSH
# -----------------------------------------------------------------------------
sec_ssh() {
  local conf cur k m other v want
  banner "SSH server"
  conf=/etc/ssh/sshd_config
  [ -f $conf ] || return 0
  unlock_file $conf
  if ! critical sshd && { svc_on sshd || svc_running sshd; }; then
    finding WARN "sshd is on but is not in your list of critical services."
    if [ $IN_SSH -eq 1 ]; then
      finding INFO "You are connected through SSH, so it is left on."
    elif ask "Stop and disable sshd?" risky; then
      svc_off sshd
      finding FIXED "sshd is off."
      return 0
    fi
  fi

  want='PermitRootLogin no
PermitEmptyPasswords no
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
StrictModes yes
UsePAM yes
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE'
  echo "$want" > "$TMP/want"
  sshd -T > "$TMP/sshT" 2>/dev/null || finding CRITICAL "sshd does not accept its own configuration: run 'sshd -t'."
  other=""
  while read -r k v <&3; do
    cur=$(awk -v k="$(lower "$k")" '$1 == k {print $2; exit}' "$TMP/sshT")
    [ -n "$cur" ] || continue
    [ "$(lower "$cur")" = "$(lower "$v")" ] && continue
    case $k:$cur in
      PermitRootLogin:yes) finding HIGH "SSH lets root log in with a password." ;;
      PermitEmptyPasswords:*|HostbasedAuthentication:*|PermitUserEnvironment:*|StrictModes:*|IgnoreRhosts:*) finding HIGH "Insecure SSH setting: $k $cur (should be $v)" ;;
      *) other="$other $k=$cur" ;;
    esac
  done 3< "$TMP/want"
  [ -n "$other" ] && finding WARN "SSH settings that could be stricter:$other"
  m=$(awk -F'[ \t=]+' '{sub(/^[ \t]+/, "")} tolower($1) == "match" {b = 1; next} b && tolower($1) ~ /^(permitrootlogin|permitemptypasswords)$/ && tolower($2) == "yes" {print $1 " " $2}' $conf | tr '\n' ';')
  [ -n "$m" ] && finding HIGH "A Match block overrides the safe settings (edit $conf by hand): $m"

  if [ "$ME" = root ] && [ $IN_SSH -eq 1 ]; then
    finding WARN "You are logged in as root through SSH. After this change only other users can log in: make sure an admin account works first."
  fi
  if ask "Harden $conf? Keep this session open and test a new login afterwards!" risky; then
    backup $conf
    cp $conf "$TMP/sshd_config"
    cp $conf "$TMP/sshd_orig"
    while read -r k v <&3; do
      # work on the copy: awk directly, so that nothing is written to the real file yet
      K=$(lower "$k") LINE="$k $v" awk '
        BEGIN { re = "^[ \t]*" ENVIRON["K"] "[ \t=]" }
        { l[NR] = $0 }
        END {
          lim = NR; at = 0
          for (i = 1; i <= NR; i++) if (tolower(l[i]) ~ /^[ \t]*match[ \t]/) { lim = i - 1; at = i; break }
          print_done = 0
          for (i = 1; i <= NR; i++) {
            if (i == at && !print_done) { print ENVIRON["LINE"]; print_done = 1 }
            if (i <= lim && tolower(l[i]) ~ re) { if (!print_done) { print ENVIRON["LINE"]; print_done = 1 } else print "# DISABLED-BY-CCP (duplicate): " l[i]; continue }
            print l[i]
          }
          if (!print_done) print ENVIRON["LINE"]
        }' "$TMP/sshd_config" > "$TMP/sshd_new" && mv "$TMP/sshd_new" "$TMP/sshd_config"
    done 3< "$TMP/want"
    if sshd -t -f "$TMP/sshd_config" > /dev/null 2>&1; then
      put "$TMP/sshd_config" $conf
      sshd -T > "$TMP/sshT" 2>/dev/null
      other=""
      while read -r k v <&3; do
        cur=$(awk -v k="$(lower "$k")" '$1 == k {print $2; exit}' "$TMP/sshT")
        [ -z "$cur" ] || [ "$(lower "$cur")" = "$(lower "$v")" ] || other="$other $k=$cur"
      done 3< "$TMP/want"
      if [ -n "$other" ]; then
        finding HIGH "Another file sets these before $conf does (look at its Include lines):$other"
        EDIT_ERR=1
      fi
      if svc_running sshd; then try service sshd reload; fi
      finding FIXED "Hardened $conf (checked with sshd -t)."
    else
      finding WARN "sshd rejected the new settings, so nothing was changed."
    fi
  fi
}

# -----------------------------------------------------------------------------
# 7. Services
# -----------------------------------------------------------------------------
inetd_needed() {
  # Names of inetd services (first column) that match a critical service
  local names rc s want
  [ -f /etc/inetd.conf ] || return 0
  for s in $(awk '!/^[ \t]*(#|$)/ {print $1}' /etc/inetd.conf | sort -u); do
    echo "$CATALOG" > "$TMP/cat4"
    while IFS='|' read -r names rc _ <&3; do
      in_list "$s" "$names $rc" || continue
      for want in $CRITICAL_SERVICES; do in_list "$(lower "$want")" "$names $rc" && echo "$s"; done
    done 3< "$TMP/cat4"
  done | sort -u | tr '\n' ' '
}

sec_services() {
  local hits names need rc var
  banner "Services"
  need=$(inetd_needed)
  finding INFO "Programs that listen on the network:"
  sockstat -46l 2>/dev/null | show
  echo "$CATALOG" > "$TMP/cat3"
  while IFS='|' read -r names rc _ <&3; do
    svc_exists "$rc" || continue
    if critical "$rc"; then
      if svc_running "$rc" && svc_on "$rc"; then
        finding INFO "Critical service $rc is on."
      else
        # Several programs can match one word ("web"): only start one that was set up
        svc_on "$rc" || [ "$rc" = sshd ] || { finding INFO "$rc matches your critical services but is not enabled (start it with: sysrc $(rcvar_of "$rc")=YES; service $rc start)."; continue; }
        finding WARN "Critical service $rc is not running or does not start at boot."
        if ask "Enable and start $rc?"; then
          var=$(rcvar_of "$rc")
          [ -n "$var" ] && rc_set "$var" YES
          try service "$rc" start
          svc_running "$rc" || EDIT_ERR=1
          finding FIXED "$rc is on."
        fi
      fi
      continue
    fi
    [ "$rc" = sshd ] && continue        # handled in the ssh section
    if [ "$rc" = inetd ] && [ -n "$need" ]; then finding INFO "inetd stays on: it starts $need"; continue; fi
    if svc_on "$rc" || svc_running "$rc"; then
      finding HIGH "$rc is on but is not in your list of critical services (known as: $names)."
      if ask "Stop and disable $rc?" risky; then
        svc_off "$rc"
        finding FIXED "$rc is off."
      fi
    fi
  done 3< "$TMP/cat3"

  if [ -f /etc/inetd.conf ]; then
    hits=$(active_hits '[^[:space:]]' /etc/inetd.conf)
    for rc in $need; do hits=$(printf '%s\n' "$hits" | grep -vE "^[0-9]+:[[:space:]]*${rc}[[:space:]]"); done
    if [ -n "$hits" ]; then
      finding HIGH "inetd.conf starts these services:"
      printf '%s\n' "$hits" | show
      if ask "Comment them out?" risky; then
        comment_hits /etc/inetd.conf "$hits"
        svc_running inetd && try service inetd onereload
        finding FIXED "inetd starts nothing else${need:+ than $need}."
      fi
    fi
  fi
  if sockstat -46l 2>/dev/null | grep -qE 'syslogd.*:514' && ! critical syslogd; then
    finding WARN "syslogd accepts log messages from the network (port 514, FreeBSD's default)."
    if ask "Close it (syslogd_flags=-ss)?"; then
      rc_set syslogd_flags -ss
      try service syslogd restart
      sockstat -46l | grep -qE 'syslogd.*:514' && EDIT_ERR=1
      finding FIXED "syslogd only logs for this machine."
    fi
  fi
}

# -----------------------------------------------------------------------------
# 8. Kernel
# -----------------------------------------------------------------------------
sec_kernel() {
  local cur diff file k n v wrong
  banner "Kernel settings"
  unlock_file /etc/sysctl.conf
  cat > "$TMP/sysctl" <<'EOF'
security.bsd.see_other_uids 0
security.bsd.see_other_gids 0
security.bsd.see_jail_proc 0
security.bsd.unprivileged_read_msgbuf 0
security.bsd.unprivileged_proc_debug 0
security.bsd.hardlink_check_uid 1
security.bsd.hardlink_check_gid 1
security.bsd.stack_guard_page 1
kern.randompid 1
kern.sugid_coredump 0
kern.coredump 0
kern.elf64.aslr.enable 1
kern.elf64.aslr.pie_enable 1
hw.kbd.keymap_restrict_change 4
net.inet.tcp.syncookies 1
net.inet.tcp.drop_synfin 1
net.inet.tcp.blackhole 2
net.inet.udp.blackhole 1
net.inet.ip.random_id 1
net.inet.ip.redirect 0
net.inet.ip.sourceroute 0
net.inet.ip.accept_sourceroute 0
net.inet.icmp.drop_redirect 1
net.inet.icmp.bmcastecho 0
net.inet6.ip6.redirect 0
net.inet6.icmp6.rediraccept 0
EOF
  if ! in_list router "$CRITICAL_SERVICES" && ! in_list vpn "$CRITICAL_SERVICES" && ! critical jail; then
    printf 'net.inet.ip.forwarding 0\nnet.inet6.ip6.forwarding 0\n' >> "$TMP/sysctl"
  fi
  diff=""; n=0
  while read -r k v <&3; do
    cur=$(sysctl -n "$k" 2>/dev/null) || continue
    file=$(awk -F= -v k="$k" '{gsub(/[ \t]/, "", $1)} $1 == k {gsub(/[ \t"]/, "", $2); print $2}' /etc/sysctl.conf 2>/dev/null | tail -n 1)
    # kern.randompid shows a random number once it is on
    [ "$k" = kern.randompid ] && [ "$cur" -gt 1 ] && cur=1
    if [ "$cur" != "$v" ] || { [ -n "$file" ] && [ "$file" != "$v" ]; }; then n=$((n + 1)); diff="$diff $k=$cur"; fi
    case $k:$cur in net.inet.ip.forwarding:1) finding HIGH "This machine forwards packets like a router ($k=1)." ;; esac
  done 3< "$TMP/sysctl"
  [ "$n" -eq 0 ] && { finding INFO "All kernel settings are already hardened."; return 0; }
  finding WARN "$n kernel setting(s) could be stricter:$diff"
  if ask "Set them now and in /etc/sysctl.conf?"; then
    wrong=""
    while read -r k v <&3; do
      sysctl -n "$k" > /dev/null 2>&1 || continue
      set_kv /etc/sysctl.conf "$k" = "$v"
      printf 'SYSCTL\t%s\t%s\n' "$k" "$(sysctl -n "$k")" >> "$MANIFEST"
      sysctl "$k=$v" > /dev/null 2>&1
      cur=$(sysctl -n "$k")
      [ "$k" = kern.randompid ] && [ "$cur" -gt 1 ] && cur=1
      [ "$cur" = "$v" ] || wrong="$wrong $k=$cur"
    done 3< "$TMP/sysctl"
    if [ -n "$wrong" ]; then
      finding WARN "Saved in /etc/sysctl.conf, but not active yet:$wrong"
    else
      finding FIXED "Kernel settings are active and saved in /etc/sysctl.conf."
    fi
  fi
}

# -----------------------------------------------------------------------------
# 9. Software
# -----------------------------------------------------------------------------
sec_software() {
  local also bad kind name origin vuln
  banner "Installed software"
  if ! pkg_ready; then finding INFO "No packages are installed."; return 0; fi
  pkg query '%n|%o' > "$TMP/pkgs"
  bad=""
  while IFS='|' read -r name origin <&3; do
    printf '%s' "$name" | grep -qE "$SCORING" && continue
    in_list "$name" "$(lower "$CRITICAL_SERVICES")" && continue
    if printf '%s' "$name" | sed -E 's/^(py|rubygem|p5|php|lua)[0-9]*-//' | grep -qE "$HACK"; then kind="hacking tool"
    elif printf '%s' "$name" | grep -qE "$REMOTE"; then kind="remote access"
    else
      case $origin in
        games/*) kind="game" ;;
        net-p2p/*) kind="file sharing" ;;
        *) continue ;;
      esac
    fi
    finding HIGH "Possibly prohibited software ($kind): $name"
    bad="$bad $name"
  done 3< "$TMP/pkgs"
  for name in $bad; do
    pkg info -e "$name" || continue       # already gone with another package
    # lines like "<tab>name: version" list everything that would be removed
    also=$(pkg delete -n "$name" 2>/dev/null | sed -n 's/^[[:space:]]\{1,\}\([^:[:space:]]*\): .*/\1/p' | grep -vx "$name" | tr '\n' ' ')
    if ask "Remove $name${also:+ (this also removes: $also)}?" risky; then
      try pkg delete -y "$name"
      pkg info -e "$name" && EDIT_ERR=1
      finding FIXED "Removed $name."
    fi
  done
  [ -n "$bad" ] || finding INFO "No known hacking tools, games or file-sharing programs."

  if [ ! -f /var/db/pkg/vuln.xml ] && ask "Download the list of known security holes (needs internet)?"; then pkg audit -Fq > /dev/null 2>&1; fi
  if [ ! -f /var/db/pkg/vuln.xml ]; then
    finding INFO "Packages were not checked for known security holes: run 'pkg audit -F'."
    return 0
  fi
  vuln=$(pkg audit -q 2>/dev/null)
  if [ -n "$vuln" ]; then
    finding HIGH "Packages with known security holes (update them): $(echo "$vuln" | tr '\n' ' ')"
  else
    finding INFO "No known holes in the packages. Refresh the list with 'pkg audit -F'."
  fi
}

# -----------------------------------------------------------------------------
# 10. Files
# -----------------------------------------------------------------------------
sec_files() {
  local d dirs f
  banner "Media and sensitive files"
  finding INFO "Answer the forensics questions before you delete anything."
  dirs=""
  for d in /home /usr/home /root /tmp /var/tmp /usr/local/www /srv /opt; do
    [ -d "$d" ] && [ ! -L "$d" ] && dirs="$dirs $d"
  done
  # shellcheck disable=SC2086
  find $dirs \( -name .cache -o -name .mozilla -o -path "$WORK" -o -name "*[$NL$TAB]*" \) -prune -o -type f \( \
    -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4a' -o -iname '*.m4v' -o -iname '*.wav' -o -iname '*.flac' -o -iname '*.ogg' -o \
    -iname '*.avi' -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.wmv' -o -iname '*.wma' -o -iname '*.flv' -o -iname '*.mpg' -o \
    -iname '*.mpeg' -o -iname '*.webm' -o -iname '*.torrent' \) -print 2>/dev/null > "$TMP/media"
  while IFS= read -r f <&3; do
    finding HIGH "Media file: $f"
    quarantine "$f" "media"
  done 3< "$TMP/media"
  # shellcheck disable=SC2086
  find $dirs \( -name .cache -o -name .mozilla -o -path "$WORK" -o -name "*[$NL$TAB]*" \) -prune -o -type f \( \
    -iname '*password*' -o -iname '*passwd*' -o -iname '*credit*card*' -o -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.kdbx' -o \
    -iname 'rockyou*' -o -iname '*wordlist*' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' \) -print 2>/dev/null > "$TMP/sens"
  while IFS= read -r f <&3; do finding WARN "Check this file (nothing was changed): $f"; done 3< "$TMP/sens"
  # shellcheck disable=SC2086
  if [ -n "$(find $dirs -name "*[$NL$TAB]*" -print 2>/dev/null | head -n 1)" ]; then
    finding WARN "Some names contain a line break or tab (often used to hide things). They were skipped: find them with  find / -name '*[[:cntrl:]]*'"
  fi
}

# -----------------------------------------------------------------------------
# 11. Backdoors
# -----------------------------------------------------------------------------
sec_backdoors() {
  local addr args base cmd f hits line me mes pid u
  banner "Backdoors and persistence"

  # Listeners started by scripting languages or netcat
  sockstat -46lq 2>/dev/null | awk '$2 ~ /^(nc|ncat|netcat|socat|perl|python|ruby|php|sh|bash|lua|node)[0-9.]*$/ {print $3 "\t" $2 "\t" $6}' | sort -u > "$TMP/lst"
  while IFS="$TAB" read -r pid cmd addr <&3; do
    args=$(ps -o command= -p "$pid" 2>/dev/null)
    printf '%s' "$args" | grep -qE "$SCORING" && continue
    finding CRITICAL "Suspicious program listens on $addr: $args (PID $pid, $cmd)"
    if ask "Kill process $pid?" risky; then
      try kill -9 "$pid"
      finding FIXED "Killed $pid."
    fi
    for f in $args; do
      case $f in /*) [ -f "$f" ] || continue ;; *) continue ;; esac
      case $f in /bin/*|/usr/bin/*|/sbin/*|/usr/sbin/*) continue ;; esac
      [ -n "$(pkg_owner "$f")" ] && continue
      finding CRITICAL "It runs this file, which belongs to no package: $f"
      quarantine "$f" "started by a suspicious listener"
    done
  done 3< "$TMP/lst"

  # Anything that runs by itself: cron, periodic, rc, login, devices
  for f in /etc/crontab /etc/cron.d/* /usr/local/etc/cron.d/* /var/cron/tabs/* /var/at/jobs/* \
           /etc/periodic/*/* /usr/local/etc/periodic/*/* /etc/rc.local /etc/rc.shutdown.local /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* \
           /etc/rc.d/* /usr/local/etc/rc.d/* /etc/devd/*.conf /usr/local/etc/devd/*.conf /etc/devd.conf /etc/syslog.conf /etc/newsyslog.conf /etc/newsyslog.conf.d/* \
           /etc/profile /etc/profile.d/* /etc/csh.cshrc /etc/csh.login /etc/csh.logout /etc/login.conf /usr/local/etc/profile.d/* \
           /root/.profile /root/.shrc /root/.cshrc /root/.login /root/.bashrc /root/.bash_profile \
           /home/*/.profile /home/*/.shrc /home/*/.cshrc /home/*/.login /home/*/.bashrc /home/*/.bash_profile /home/*/.login_conf; do
    [ -f "$f" ] || continue
    is_stock "$f" && continue
    printf '%s' "$f" | grep -qE "$SCORING" && continue
    case $f in
      /var/cron/tabs/*)
        u=${f##*/}
        [ "$u" = root ] || { [ -n "$AUTHORIZED_ADMINS" ] && ! in_list "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS" && finding HIGH "Crontab of a user who is not authorized: $f"; }
        finding WARN "Crontab of $u (check every line):"
        grep -vE '^[[:space:]]*(#|$)' "$f" | show ;;
      /usr/local/etc/rc.d/*|/usr/local/etc/periodic/*|/usr/local/etc/cron.d/*|/usr/local/etc/devd/*)
        [ -n "$(pkg_owner "$f")" ] || finding HIGH "Runs by itself but belongs to no package: $f" ;;
      /etc/rc.d/*|/etc/periodic/*|/etc/cron.d/*)
        [ -d /var/db/etcupdate/current ] && finding HIGH "Changed or added system file: $f" ;;
      /etc/crontab)
        hits=$(diff "/var/db/etcupdate/current$f" "$f" 2>/dev/null | sed -n 's/^> //p' | grep -vE "^[[:space:]]*(#|\$)|$FBCRON")
        [ -n "$hits" ] && { finding WARN "Jobs in /etc/crontab that FreeBSD does not ship (check every line):"; printf '%s\n' "$hits" | show; } ;;
      /etc/rc.local) finding WARN "/etc/rc.local runs at every boot (check it)." ;;
      /etc/rc.conf*)
        hits=$(active_hits '\$\(|`|;' "$f")
        [ -n "$hits" ] && { finding HIGH "$f runs commands (it should only set values):"; printf '%s\n' "$hits" | show; } ;;
    esac
    suspicious_lines "$f"
  done

  # Library redirection: FreeBSD's version of the LD_PRELOAD trick
  hits=$(active_hits '[^[:space:]]' /etc/libmap.conf | grep -v 'includedir /usr/local/etc/libmap.d')
  if [ -n "$hits" ]; then
    finding CRITICAL "/etc/libmap.conf replaces system libraries:"
    printf '%s\n' "$hits" | show
    if ask "Comment out these line(s)?" risky; then comment_hits /etc/libmap.conf "$hits"; finding FIXED "Cleaned /etc/libmap.conf."; fi
  fi

  # Kernel modules from outside the system
  kldstat -v 2>/dev/null | sed -n 's/.*(\(\/.*\.ko\))$/\1/p' > "$TMP/kld"
  while read -r f <&3; do
    case $f in /boot/kernel/*) continue ;; esac
    [ -n "$(pkg_owner "$f")" ] && continue
    finding CRITICAL "Loaded kernel module that belongs to no package: $f"
  done 3< "$TMP/kld"
  hits=$(active_hits '_load="?YES|init_path|init_script|init_shell|module_path' /boot/loader.conf)
  [ -n "$hits" ] && { finding WARN "The boot loader loads these (check them):"; printf '%s\n' "$hits" | show; }

  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys2; do
    [ -s "$f" ] || continue
    finding WARN "SSH keys that can log in ($(grep -cvE '^[[:space:]]*(#|$)' "$f")): $f"
    if [ $IN_SSH -eq 1 ]; then
      finding INFO "You are connected through SSH, so check this file by hand."
    else
      quarantine "$f" "SSH keys"
    fi
  done

  # Old trust files, mail aliases that start programs, and terminals that log in by themselves
  for f in /etc/hosts.equiv /root/.rhosts /home/*/.rhosts; do
    [ -f "$f" ] && [ -n "$(active_hits '[^[:space:]]' "$f")" ] && { finding CRITICAL "$f lets other computers in without a password."; quarantine "$f" "trust file"; }
  done
  hits=$(active_hits '\|' /etc/mail/aliases)
  [ -n "$hits" ] && { finding HIGH "Mail aliases that start a program:"; printf '%s\n' "$hits" | show; }
  for f in /etc/ttys /etc/gettytab /etc/inittab; do
    [ -f "/var/db/etcupdate/current$f" ] && ! is_stock "$f" || continue
    finding HIGH "$f was changed (a terminal could log in by itself). New lines:"
    diff "/var/db/etcupdate/current$f" "$f" | sed -n 's/^> //p' | show
  done
  hits=$(active_hits '[^[:space:]]' /etc/exports)
  [ -n "$hits" ] && { finding WARN "Directories shared over NFS:"; printf '%s\n' "$hits" | show; }

  me=$(hostname); mes=$(hostname -s)
  hits=$(awk -v h="$me" -v s="$mes" '!/^[ \t]*(#|$)/ {for (i = 2; i <= NF; i++) {if ($i ~ /^#/) break; if ($i !~ /^localhost(\..*)?$/ && $i != h && $i != h "." && $i != s) {print NR ":" $0; next}}}' /etc/hosts)
  if [ -n "$hits" ]; then
    finding HIGH "Unusual line(s) in /etc/hosts (they can redirect web sites):"
    printf '%s\n' "$hits" | show
    if ask "Comment them out?" risky; then comment_hits /etc/hosts "$hits"; finding FIXED "Cleaned /etc/hosts."; fi
  fi

  # Programs in /usr/local that no package installed
  if pkg_ready; then
    find /usr/local/bin /usr/local/sbin /usr/local/libexec -type f 2>/dev/null > "$TMP/ul"
    pkg query -a '%Fp' | sort > "$TMP/owned"
    sort "$TMP/ul" | comm -23 - "$TMP/owned" > "$TMP/unowned"
    while IFS= read -r f <&3; do
      printf '%s' "$f" | grep -qE "$SCORING" && continue
      base=${f##*/}
      if [ -e "/bin/$base" ] || [ -e "/usr/bin/$base" ] || [ -e "/sbin/$base" ] || [ -e "/usr/sbin/$base" ]; then
        finding CRITICAL "$f imitates the system program '$base' and belongs to no package."
      else
        finding HIGH "Program that belongs to no package: $f"
      fi
      quarantine "$f" "belongs to no package"
    done 3< "$TMP/unowned"
    # Files that no longer match what the package installed
    pkg check -sqa > "$TMP/chk" 2>&1
    grep -i 'checksum mismatch' "$TMP/chk" > "$TMP/mis"
    while IFS= read -r line <&3; do finding HIGH "Changed after installation: $line"; done 3< "$TMP/mis"
  fi
  finding INFO "To compare FreeBSD's own programs with the originals, run 'freebsd-update IDS' (needs internet, takes minutes)."
}

# -----------------------------------------------------------------------------
# 12. Updates
# -----------------------------------------------------------------------------
sec_updates() {
  local f
  banner "Updates"
  finding INFO "FreeBSD version: $(freebsd-version 2>/dev/null)"
  for f in /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf; do
    [ -f "$f" ] || continue
    is_stock "$f" && continue
    if grep -vE '^[[:space:]]*#' "$f" | grep -qiE 'signature_type:[[:space:]]*"?none'; then finding HIGH "$f accepts packages without a signature."; fi
    if grep -vE '^[[:space:]]*#' "$f" | grep -iE 'url:' | grep -qviE 'freebsd\.org'; then finding WARN "$f uses a package server that is not FreeBSD's: check it."; fi
  done
  if ! grep -qE "$FBCRON" /etc/crontab; then
    finding WARN "Security updates are not downloaded automatically."
    if ask "Check for them every day (freebsd-update cron)?"; then
      add_line /etc/crontab "$(printf '# Added by ccp-freebsd.sh\n0\t3\t*\t*\t*\troot\tfreebsd-update cron')"
      finding FIXED "freebsd-update runs every night and mails root when updates are ready."
    fi
  fi
  if ask "Install FreeBSD security updates now (needs internet, can take long)?" risky; then
    if env PAGER=cat freebsd-update --not-running-from-cron fetch install; then
      REBOOT=1
      finding FIXED "Installed the FreeBSD updates."
    else
      # exit code 2 of "install" means that nothing was waiting
      finding WARN "freebsd-update installed nothing: see the messages above."
    fi
  fi
  if pkg_ready && ask "Update all packages now (pkg upgrade)?" risky; then
    if pkg update -q && pkg upgrade -y; then finding FIXED "Packages are up to date."; else finding WARN "pkg upgrade failed: see the messages above."; fi
  fi
}

# -----------------------------------------------------------------------------
# 13. Logging
# -----------------------------------------------------------------------------
sec_logging() {
  local f
  banner "Logging"
  if ! svc_running syslogd || ! svc_on syslogd; then
    finding HIGH "syslogd is off, so nothing is logged."
    if ask "Turn it on?"; then
      rc_set syslogd_enable YES
      try service syslogd start
      finding FIXED "syslogd is on."
    fi
  fi
  if ! svc_on auditd; then
    finding WARN "The audit service (auditd) is off."
    if ask "Turn it on (records logins and use of admin rights)?"; then
      rc_set auditd_enable YES
      try service auditd start
      svc_running auditd || EDIT_ERR=1
      finding FIXED "auditd is on (log: /var/audit)."
    fi
  fi
  if [ "$(sysrc -n clear_tmp_enable 2>/dev/null)" != YES ]; then
    finding WARN "/tmp is not emptied at boot."
    if ask "Empty /tmp at every boot?" risky; then rc_set clear_tmp_enable YES; finding FIXED "/tmp is emptied at boot."; fi
  fi
  for f in /var/log/auth.log /var/log/security /var/log/messages /var/log/cron /var/log/userlog; do perm "$f" 644; done
}

# -----------------------------------------------------------------------------
# Undo, configuration, main
# -----------------------------------------------------------------------------
undo() {
  local accounts dir f kind what
  case $1 in ''|*/*|*..*) echo "Not a valid run ID: '$1'" >&2; exit 1 ;; esac
  dir=$WORK/backups/$1
  if [ ! -f "$dir/manifest" ]; then
    echo "No such run: $1. Runs that can be undone:" >&2
    ls "$WORK/backups" 2>/dev/null >&2
    exit 1
  fi
  accounts=0
  # Modes last: restoring a file also sets its mode
  { grep -v '^MODE' "$dir/manifest"; grep '^MODE' "$dir/manifest"; } > "$dir/undo"
  while IFS="$TAB" read -r kind f what <&3; do
    if [ "$kind" = PF ]; then
      continue                       # after all files are back, see below
    elif [ "$kind" = SYSCTL ]; then
      sysctl "$f=$what" > /dev/null 2>&1 || echo "  NOT restored until a reboot: $f"
    elif [ "$kind" = MODE ]; then
      if [ -e "$f" ] && chown "${what#* }" "$f" && chmod "${what% *}" "$f"; then echo "  restored mode: $f"; else echo "  NOT restored (mode ${what% *}): $f"; fi
    elif [ "$kind" = NEW ]; then
      rm -f "$f" && echo "  removed: $f"
    elif [ ! -e "$dir$f" ]; then
      echo "  NOT restored (the copy is missing): $f"
    else
      [ -d "$(dirname "$f")" ] || mkdir -p "$(dirname "$f")"
      cp -p "$dir$f" "$f" && echo "  restored: $f"
    fi
    case $kind:$f in FILE:/etc/master.passwd|FILE:/etc/passwd) accounts=1 ;; esac
  done 3< "$dir/undo"
  rm -f "$dir/undo"
  [ $accounts -eq 1 ] && pwd_mkdb -p /etc/master.passwd     # rebuild the databases behind it
  cap_mkdb /etc/login.conf 2>/dev/null
  if grep -q "^PF${TAB}off" "$dir/manifest"; then
    pfctl -d 2>/dev/null; echo "  pf is off again"
  elif grep -q "^PF${TAB}on" "$dir/manifest"; then
    pfctl -f /etc/pf.conf 2>/dev/null && echo "  pf uses the old rules again"
  fi
  echo "Undo finished. Reboot, so that services start and stop as before."
  echo "Not undone: removed packages, installed updates, cleared file flags and at jobs."
}

load_config() {
  local key line val
  [ -r "$1" ] || { echo "Cannot read $1" >&2; exit 1; }
  # Read as data, never run as code
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    case $line in ''|\#*) continue ;; esac
    key=$(printf '%s' "${line%%=*}" | tr -d '[:space:]')
    # The value ends at the closing quote, or at a comment
    val=$(printf '%s' "${line#*=}" | sed -e 's/^[[:space:]]*//' -e '/^"/!s/[[:space:]]#.*$//' -e 's/^"\([^"]*\)".*/\1/' -e 's/^"//' -e 's/[[:space:]]*$//')
    # A password can contain quotes and # signs: it ends at the last quote
    [ "$key" = NEW_PASSWORD ] && val=$(printf '%s' "${line#*=}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"[^"]*$/\1/')
    case $key in
      AUTHORIZED_ADMINS) AUTHORIZED_ADMINS=$(echo "$val" | tr ',' ' ') ;;
      AUTHORIZED_USERS) AUTHORIZED_USERS=$(echo "$val" | tr ',' ' ') ;;
      CRITICAL_SERVICES) CRITICAL_SERVICES=$(echo "$val" | tr ',' ' ') ;;
      EXTRA_PORTS) EXTRA_PORTS=$(echo "$val" | tr ',' ' ') ;;
      NEW_PASSWORD) NEW_PASSWORD=$val ;;
    esac
  done 3< "$1"
}

check_names() {
  # A typing mistake here would turn a real admin into an "unauthorized user"
  local u
  set -f
  for u in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
    printf '%s' "$u" | grep -qE '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$' && continue
    echo "This is not a user name: '$u'. Correct the lists and start again." >&2
    exit 1
  done
  set +f
}

ask_lists() {
  local answer s
  printf '\n  Authorized admins:  %s\n  Authorized users:   %s\n  Critical services:  %s\n  You (never removed): %s\n' \
    "${AUTHORIZED_ADMINS:-(none)}" "${AUTHORIZED_USERS:-(none)}" "${CRITICAL_SERVICES:-(none)}" "$ME"
  for s in $CRITICAL_SERVICES; do
    s=$(lower "$s")
    echo "$CATALOG" | awk -F'|' -v s="$s" '{n = split($1, a, " "); for (i = 1; i <= n; i++) if (a[i] == s) f = 1; if ($2 == s) f = 1} END {exit !f}' ||
      case $s in router|vpn) ;; *) finding WARN "Critical service '$s' is not known to this script, so it cannot protect it." ;; esac
  done
  [ "$MODE" = apply ] || { check_names; return 0; }
  if [ -n "$CONFIG" ]; then
    check_names
    [ "$YES" -eq 1 ] && return 0
    printf 'Is this correct? [Y/n]: '
    { read -r answer < /dev/tty; } 2>/dev/null || answer=n
    case $answer in [Nn]*) echo "Edit $CONFIG and start again."; exit 1 ;; esac
    return 0
  fi
  echo "Type the lists from your README, separated by spaces (Enter = none):"
  printf '  Authorized admins: '; read -r AUTHORIZED_ADMINS < /dev/tty
  printf '  Authorized users: '; read -r AUTHORIZED_USERS < /dev/tty
  printf '  Critical services: '; read -r CRITICAL_SERVICES < /dev/tty
  AUTHORIZED_ADMINS=$(echo "$AUTHORIZED_ADMINS" | tr ',' ' ')
  AUTHORIZED_USERS=$(echo "$AUTHORIZED_USERS" | tr ',' ' ')
  CRITICAL_SERVICES=$(echo "$CRITICAL_SERVICES" | tr ',' ' ')
  check_names
}

main() {
  while [ $# -gt 0 ]; do
    case $1 in --config|--only|--undo) [ $# -ge 2 ] || { echo "$1 needs a value (try --help)" >&2; exit 1; } ;; esac
    case $1 in
      --audit) MODE=audit ;;
      --apply) MODE=apply ;;
      --yes|-y) YES=1 ;;
      --config) CONFIG=$2; shift ;;
      --only) ONLY=$(echo "$2" | tr ',' ' '); shift ;;
      --undo) MODE=undo; UNDO_ID=$2; shift ;;
      --list) echo "$SECTIONS" | tr ' ' '\n'; exit 0 ;;
      --help|-h) sed -n '2,28p' "$0" | sed 's/^# \{0,2\}//'; exit 0 ;;
      *) echo "Unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
    shift
  done
  [ "$(uname -s)" = FreeBSD ] || { echo "This script is for FreeBSD. For Linux use ccp-script.sh." >&2; exit 1; }
  [ "$(id -u)" -eq 0 ] || { echo "Run this as root (su -, sudo or doas)." >&2; exit 1; }
  if [ "$MODE" = undo ]; then undo "$UNDO_ID"; exit 0; fi
  if [ -z "$MODE" ]; then
    printf 'Choose: 1) audit (changes nothing)  2) apply (asks before each change): '
    read -r choice < /dev/tty || exit 1
    case $choice in 1) MODE=audit ;; 2) MODE=apply ;; *) exit 0 ;; esac
  fi
  for s in $ONLY; do in_list "$s" "$SECTIONS" || { echo "Unknown section: $s (see --list)" >&2; exit 1; }; done

  mkdir -p "$BK" || exit 1
  if [ "$(df -m "$WORK" | awk 'NR == 2 {print $4}')" -lt 100 ]; then
    echo "Less than 100 MB free in $WORK: too little for backups. Free some space first." >&2
    exit 1
  fi
  : > "$MANIFEST"; : > "$REPORT"
  TMP=$(mktemp -d /tmp/ccp.XXXXXX) || exit 1
  trap 'rm -rf "$TMP"' EXIT
  trap 'echo; echo "Stopped. To undo what was done: sh $0 --undo $RUN_ID"; exit 130' INT TERM
  ME=${SUDO_USER:-${DOAS_USER:-$(logname 2>/dev/null || echo root)}}

  in_ssh && IN_SSH=1

  [ -n "$CONFIG" ] && load_config "$CONFIG"
  ask_lists
  # You are never removed or demoted, whatever the list says
  if [ -n "$AUTHORIZED_ADMINS" ] && [ "$ME" != root ] && ! in_list "$ME" "$AUTHORIZED_ADMINS"; then AUTHORIZED_ADMINS="$AUTHORIZED_ADMINS $ME"; fi

  for s in ${ONLY:-$SECTIONS}; do "sec_$s"; done

  banner "Summary"
  for l in CRITICAL HIGH WARN FIXED; do printf '  %s: %s' "$l" "$(grep -c "^\[$l\]" "$REPORT")"; done
  printf '\n  Report: %s\n' "$REPORT"
  if [ -s "$MANIFEST" ]; then echo "  Undo:   sh $0 --undo $RUN_ID"; else rm -rf "$BK"; fi
  [ $REBOOT -eq 1 ] && echo "  Reboot to finish the updates."
  return 0
}

# CCP_LIB=1 loads the functions without running anything (used by the tests)
[ -n "${CCP_LIB:-}" ] || main "$@"
