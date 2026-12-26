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
#    sh ccp-freebsd.sh --readme FILE       Show what the README says next to each question
#    sh ccp-freebsd.sh --only users,ssh    Run some sections only
#    sh ccp-freebsd.sh --list              List the sections
#    sh ccp-freebsd.sh --undo RUN_ID       Put back the files a run changed
#
#  Config file (same format as the Linux script):
#    AUTHORIZED_ADMINS="alice"
#    AUTHORIZED_USERS="bob carol"
#    CRITICAL_SERVICES="ssh apache"      (also the names of the image's own programs)
#    REQUIRED_SOFTWARE="nmap"            (packages that must stay)
#    NEW_PASSWORD=""          (optional: set for every user but you)
#    EXTRA_PORTS="8080 6000-6010/udp"   (optional; without /udp it means tcp)
#  An empty list means "not known": nothing is removed because of it. Write "none" if the README names nobody.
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
REQUIRED_SOFTWARE=""
README=""
USERS_KNOWN=0; ADMINS_KNOWN=0; SERVICES_KNOWN=0      # 1 = the list is filled in, or says "none"
NEED=""             # set by needed_file: why the file is needed

SECTIONS="users auth sudo permissions firewall ssh services apps kernel software files backdoors updates logging"

# Never touch the scoring engine of a practice image
SCORING='CyberPatriot|cyberpatriot|ccsclient|CCSClient|ScoreReport|aeacus|ScoringEngine'

# Commands that have no business in cron, rc scripts or shell start files
SUSP='(^|[^[:alnum:]_.-])(nc|ncat|netcat|socat)[[:space:]]|/dev/tcp/|bash -i|sh -i|pty\.spawn|(python|perl|ruby|php)[0-9.]*([[:space:]]+-[A-Za-z][^[:space:]]*)*[[:space:]]+-[A-Za-z]*[cer][[:space:]]|TCPServer|TCPSocket|Socket::INET|fsockopen|[[:space:]]-(l[nvpkeu]+|[nvpkeu]+l[nvpkeu]*)[[:space:]]+(-p[[:space:]]*)?[0-9]{2,5}([^0-9.]|$)|(curl|wget|fetch)[^|]*\|[[:space:]]*[a-z/]*sh|(b64decode|base64 -(d|D))|chmod[[:space:]]+(\+s|u\+s|[0-7]*[4-7][0-7][0-7][0-7]([[:space:]]|$))|mkfifo|xmrig|minerd|/tmp/\.[[:alnum:]]|pw[[:space:]]+user(add|mod)|LD_PRELOAD'

# The nightly update job, as the whole line
FBCRON='^[0-9*/,@a-z-]+([[:space:]]+[0-9*/,-]+){0,4}[[:space:]]+root[[:space:]]+(/usr/sbin/)?freebsd-update[[:space:]]+cron[[:space:]]*$'

# "names in the README|rc script|ports"
CATALOG='ssh sshd openssh|sshd|22/tcp
syslog syslogd logserver loghost|syslogd|514/udp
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

HACK='^((nmap|wireshark|yersinia)(-.*)?|hydra|john|john-the-ripper|zenmap|masscan|rustscan|zmap|tshark|ophcrack|aircrack-ng|nikto|sqlmap|metasploit|medusa|hashcat|ncrack|crunch|fcrackzip|pdfcrack|bettercap|responder|hping|hping3|enum4linux|smbmap|nbtscan|gobuster|dirb|ffuf|beef|theharvester|weevely|chntpw|ettercap|ettercap-pkg|dsniff|kismet|reaver|cowpatty|patator|dnsenum|dnsrecon|fierce|wpscan|burpsuite|zaproxy|proxychains|proxychains-ng|mitmproxy|sslstrip|netcat|gnu-netcat|ncat|cryptcat|cewl|macchanger|arpspoof|ngrep|p0f|amap|iodine|ptunnel|ptunnel-ng|httptunnel|chisel|slowhttptest|slowloris|thc-ssl-dos|xprobe|xprobe2|scapy|socat|rsh|telnetd|freebsd-telnetd|bind-shell|dirbuster|impacket|pwntools|wfuzz|nuclei|feroxbuster|sqlninja|sniffit|openvas|rcracki_mt|pkcrack|crackpkcs12|gnetcat|fragrouter|pwnat|tor)$'
REMOTE='^(x11vnc|tigervnc-server|tightvnc|xrdp|anydesk|teamviewer|rustdesk|nomachine)$'

# SUID/SGID programs of the FreeBSD 14 base system
BASE_SUID=' /sbin/mksnap_ffs /sbin/ping /sbin/ping6 /sbin/poweroff /sbin/shutdown /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch /usr/bin/btsockstat /usr/bin/chfn /usr/bin/chpass /usr/bin/chsh /usr/bin/crontab /usr/bin/lock /usr/bin/login /usr/bin/lpq /usr/bin/lpr /usr/bin/lprm /usr/bin/netstat /usr/bin/passwd /usr/bin/quota /usr/bin/su /usr/bin/wall /usr/bin/write /usr/bin/ypchfn /usr/bin/ypchpass /usr/bin/ypchsh /usr/bin/yppasswd /usr/libexec/dma /usr/libexec/dma-mbox-create /usr/libexec/sendmail/sendmail /usr/libexec/sm.bin/sendmail /usr/libexec/ssh-keysign /usr/libexec/ulog-helper /usr/libexec/pt_chown /usr/sbin/authpf /usr/sbin/authpf-noip /usr/sbin/lpc /usr/sbin/ppp /usr/sbin/pstat /usr/sbin/traceroute /usr/sbin/traceroute6 /usr/tests/sys/capsicum/mini-me.setuid /libexec/ld-elf.so.1 '
PKG_SUID='/(sudo|doas|dbus-daemon-launch-helper|pkexec|polkit-agent-helper-1|Xorg|Xorg\.wrap|fping|fping6|mtr-packet|postdrop|postqueue|exim|vmware-user-suid-wrapper|chrome-sandbox|ksu|slock|xlock|screen|cdrecord|suexec|newgrp|cups-pdf|lp|lpr|mount\.cifs|ntfs-3g|pinentry-tty)$'

# Start scripts that are on in every FreeBSD
BASE_ON='hostid growfs growfs_fstab hostid_save kldxref var_run devmatch nuageinit cleanvar rctl mixer ip6addrctl netif devd resolv gptboot newsyslog virecover motd dmesg os-release syslogd nuageinit_post_net firstboot_freebsd_update savecore utx nuageinit_user_data_script cron sshd bgfsck auditd pf pflog ntpd ntpdate dumpon cleartmp moused powerd zfs zpool zpoolupgrade zpoolreguid zfsbe zfskeys zvol dhclient routing hostname ldconfig local localpkg linux accounting sysctl sysctl_lastload securelevel tmp var swap swaplate statd lockd nfscbd nfsclient nfsuserd ipfw jail'

# With the SUID bit each of these gives everybody a root shell
SHELLS='/(sh|ksh|ksh93|mksh|csh|tcsh|bash|zsh|fish|dash|busybox|python[0-9.]*|perl[0-9.]*|ruby[0-9]*|lua[0-9]*|php|node|tclsh[0-9.]*|expect|vim?|nvi|nano|ee|emacs[0-9.-]*|less|more|find|gfind|awk|gawk|sed|gsed|cp|gcp|mv|dd|tee|env|genv|tar|gtar|rsync|gdb|git|make|gmake|nmap|socat|ncat|wget|curl)$'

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
  # ask "question" [risky] [WORD...]. Audit mode always answers no; --yes skips only non-risky questions.
  # If the README has a sentence about one of the words, it is shown, and a person decides.
  local answer question risky says
  EDIT_ERR=0
  question=$1; risky=${2:-}
  if [ $# -gt 2 ]; then
    shift 2
    says=$(readme_says "$@")
    if [ -n "$says" ]; then risky=risky; finding INFO "Your README says about this:"; printf '%s\n' "$says" | show; fi
  fi
  [ "$MODE" = apply ] || return 1
  if [ "$YES" -eq 1 ] && [ "$risky" != risky ]; then return 0; fi
  printf '? %s [y/N]: ' "$question"
  answer=""
  { read -r answer < /dev/tty; } 2>/dev/null || { echo; return 1; }
  case $answer in [Yy]|[Yy][Ee][Ss]) return 0 ;; esac
  return 1
}

ask_path() {
  # ask_path "question" risky FILE [WORD]: with the sentences of the README about the file, its folder or its name
  local IFS question risky word
  question=$1; risky=$2; word=${4:-}
  IFS=$NL; set -f
  # shellcheck disable=SC2046
  set -- $(path_words "$3"; printf '%s\n' "$word")
  set +f; IFS=" $TAB$NL"
  ask "$question" "$risky" "$@"
}

path_words() {
  # A file, the folders above it that are not found on every machine, and their names
  local d
  printf '%s\n%s\n' "$1" "${1##*/}"
  case $1 in /*) ;; *) return 0 ;; esac        # only a name, like "nc"
  d=$(dirname "$1")
  while :; do
    case $d in
      /|/home|/usr/home|/home/*|/usr/home/*)
        # below a home folder only whole paths say something ("Music" is in every home)
        case $d in /home/*/*|/usr/home/*/*) printf '%s\n' "$d"; d=$(dirname "$d"); continue ;; esac
        return 0 ;;
      /root|/etc|/usr|/usr/local|/usr/local/bin|/usr/local/sbin|/usr/local/etc|/usr/local/etc/rc.d|/usr/local/libexec|/usr/local/lib|/usr/local/share|/usr/local/www|/var|/var/db|/var/log|/var/www|/srv|/opt|/tmp|/var/tmp|/bin|/sbin|/boot) return 0 ;;
    esac
    printf '%s\n%s\n' "$d" "${d##*/}"
    d=$(dirname "$d")
  done
}

load_readme() {
  # One sentence per line, from plain text or HTML
  awk '{ sub(/\r$/, ""); if ($0 ~ /^[ \t]*$/ || $0 ~ /^[ \t]*([-*#]|[0-9]+[.)])[ \t]/) printf "\n"; printf "%s ", $0 } END { print "" }' "$1" |
    awk '{
      gsub(/<[\/]?([Bb][Rr]|[Pp]|[Ll][Ii]|[Uu][Ll]|[Oo][Ll]|[Hh][1-6]|[Tt][RrDdHh]|[Dd][Ii][Vv])([ \t\/][^>]*)?>/, "\n"); gsub(/<[^>]*>/, " ")
      gsub(/&nbsp;/, " "); gsub(/&quot;/, "\""); gsub(/&lt;/, "<"); gsub(/&gt;/, ">"); gsub(/&amp;/, "\\&")
      gsub(/[.!?][ \t]+/, "&\n"); print }' |
    sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/[[:space:]]+/ /g; /^$/d' > "$TMP/readme"
}

readme_says() {
  # readme_says WORD...: up to three sentences of the README with one of these words
  local re w
  [ -s "$TMP/readme" ] || return 0
  re=""
  for w in "$@"; do
    [ ${#w} -ge 2 ] || continue
    re="$re${re:+|}$(printf '%s' "$w" | sed 's/[][\.*^$+?(){}|]/\\&/g')"
  done
  [ -n "$re" ] || return 0
  grep -iE "(^|[^[:alnum:]_])($re)([^[:alnum:]_]|\$)" "$TMP/readme" | cut -c1-300 | head -n 3
}

# The script's own files are private (umask 077), but what it starts must get the usual umask:
# a web server that inherits 077 writes files nobody else can read
service() { ( umask 022; command service "$@" ); }
pkg() { ( umask 022; command pkg "$@" ); }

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
  if cmp -s "$1" "$2"; then
    # cron only looks at the time of the folder: without this the old jobs go on running
    case $2 in */cron/tabs/*|*/cron.d/*) touch "$(dirname "$2")" ;; esac
    return 0
  fi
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
  [ -e "$1" ] || { created "$1"; ( umask 022; : > "$1" ); }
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

owned_files() {
  # Every file that a package installed, sorted (made once per run). Not the ones of FreeBSD itself: /etc/crontab is the machine's own list of jobs
  [ -f "$TMP/owned" ] || pkg query -a '%n %Fp' 2>/dev/null | sed -e '/^FreeBSD-/d' -e 's/^[^ ]* //' | sort > "$TMP/owned"
}

local_disks() {
  # Every local file system (each home folder can be a ZFS dataset of its own, and "find -x" stays on one)
  mount -p | awk '$3 ~ /^(ufs|zfs|tmpfs|ext2fs|unionfs)$/ {print $2}'
}

foreign_base() {
  # Programs in FreeBSD's own folders that are none of FreeBSD's, one per line (made once per run)
  if [ ! -f "$TMP/fbase" ]; then
    find /bin /sbin /usr/bin /usr/sbin /libexec /usr/libexec -maxdepth 1 -type f 2>/dev/null | sort > "$TMP/fb0"
    : > "$TMP/fbase"
    if base_is_pkg; then
      pkg query -a '%Fp' 2>/dev/null | sort > "$TMP/fb1"; comm -23 "$TMP/fb0" "$TMP/fb1" > "$TMP/fbase"
    elif [ -e /usr/share/man/man1/nc.1.gz ] && [ -e /usr/share/man/man8/mount.8.gz ]; then
      # Every program of FreeBSD 13 to 15 has a manual page, except for these
      # (some lie in a folder for one kind of processor: man8/i386/apm.8.gz)
      find /usr/share/man/man1 /usr/share/man/man5 /usr/share/man/man6 /usr/share/man/man7 /usr/share/man/man8 ! -type d 2>/dev/null | sed -E 's:.*/::; s/\.[1-8](\.gz)?$//' | sort -u > "$TMP/fb1"
      if pkg_ready; then owned_files; cp "$TMP/owned" "$TMP/fb2"; else : > "$TMP/fb2"; fi
      awk 'NR == FNR {m[$0] = 1; next} {b = $0; sub(/.*\//, "", b); if (!(b in m) && b !~ /^(asn1_compile|atf_pytest_wrapper|bhyve-slirp-helper|bl(ack|ock)listd-helper|callbootd|clang-scan-deps|digest-service|dma-mbox-create|(dnctl|ipfw)[0-9]+|flua|gss-(client|server)|hooks\.sh|hxtool|ipropd-(master|slave)|kcc|ksu|ld-elf.*\.so\.1|less-osc8-open|lesspipe\.sh|llvm-.*|local-unbound-setup|locate\..*|(bz|lz|xz|zstd)less|lzdec|make-roken|make_index|ntalkd|nuageinit|openssl|pmc|rpc\.ypupdated|safe_eval\.sh|save-entropy|sim_server|slc|sshd-(auth|session)|ulog-helper|yppwupdate|zhack)$/) print}' \
        "$TMP/fb1" "$TMP/fb0" | comm -23 - "$TMP/fb2" > "$TMP/fbase"
    fi
  fi
  cat "$TMP/fbase"
}

same_as() {
  # same_as FILE: which well-known program is this a copy of?
  local x
  for x in /usr/bin/nc /bin/sh /bin/csh /usr/bin/su /usr/bin/login /usr/bin/env /usr/bin/find /usr/bin/awk /usr/bin/vi /usr/bin/ssh /usr/sbin/tcpdump /usr/sbin/inetd /usr/sbin/sshd /usr/sbin/daemon /usr/local/bin/bash /usr/local/bin/socat /usr/local/bin/ncat; do
    [ "$x" != "$1" ] && cmp -s "$x" "$1" && { printf ', a copy of %s' "$x"; return; }
  done
}

homes() {
  # Home directories of all accounts, also outside /home
  { awk -F: '$1 !~ /^[#+-]/ {print $6}' /etc/passwd; ls -d /home/* /usr/home/* 2>/dev/null; } | sort -u | while IFS= read -r h; do
    case $h in ''|/|/nonexistent|/var/empty|*[[:space:]]*) continue ;; esac
    [ -d "$h" ] && realpath "$h"
  done | sort -u
}

pkg_ready() { pkg -N > /dev/null 2>&1; }
base_is_pkg() { pkg_ready && [ -n "$(pkg query -e '%n = FreeBSD-runtime' %n 2>/dev/null)" ]; }   # FreeBSD itself consists of packages
pkg_owner() {
  # The package that brought a file. Since FreeBSD 15 the system itself can consist of packages (FreeBSD-ssh ...): those do not count,
  # or every changed file of the system would look like a program that somebody installed on purpose
  local o
  pkg_ready && o=$(pkg which -q "$1" 2>/dev/null) && [ -n "$o" ] || return 1
  case $o in FreeBSD-*) return 1 ;; esac
  printf '%s\n' "$o"
}

pkg_unchanged() {
  # pkg_unchanged FILE: it belongs to a package and is still as the package brought it (pkg knows its checksums, of several kinds)
  local own c
  own=$(pkg_owner "$1"); [ -n "$own" ] || return 1
  c="$TMP/sum.$own"
  [ -f "$c" ] || { pkg check -sq "$own" > "$c" 2>&1 || [ -s "$c" ] || echo "failed" > "$c"; }
  [ -f "$1" ] && ! grep -qxF failed "$c" && ! grep -qF -- "$1" "$c"
}

jail_roots() {
  # The folders of jails, and of the base system that they share. In there lies another complete FreeBSD
  local d
  [ -f "$TMP/jroots" ] || {
    jls path 2>/dev/null
    sed -n 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*"\{0,1\}\([^";$]*\)"\{0,1\};.*/\1/p' /etc/jail.conf /etc/jail.conf.d/*.conf 2>/dev/null
    ls -d /usr/jails/* /usr/jail/* /jails/* /jail/* /usr/local/jails/* /usr/local/jails/containers/* /usr/local/bastille/jails/*/root /usr/local/bastille/releases/* /var/jail/* /var/jails/* 2>/dev/null
  } | while IFS= read -r d; do
    [ -d "$d" ] && { [ -d "$d/usr/bin" ] || [ -L "$d/usr/bin" ]; } && d=$(realpath "$d") && [ "$d" != / ] && printf '%s\n' "$d"
  done | sort -u > "$TMP/jroots.new"
  [ -f "$TMP/jroots" ] || mv "$TMP/jroots.new" "$TMP/jroots"
  cat "$TMP/jroots"
}

jail_of() {
  # jail_of FILE: the folder of the jail that holds it
  jail_roots | awk -v f="$1" 'index(f, $0 "/") == 1 && length($0) > length(b) {b = $0} END {if (b != "") print b; exit b == ""}'
}

jail_suid() {
  # jail_suid JAIL FILE: is this SUID program a normal one? 0 = yes, 1 = no, 2 = cannot be compared, 3 = from a package of the jail
  local rel=${2#"$1"} own s
  for s in /bin/sh /bin/csh /usr/local/bin/bash /usr/local/bin/zsh "$1/bin/sh" "$1/bin/csh" "$1/usr/local/bin/bash"; do [ -f "$s" ] && cmp -s "$s" "$2" && return 1; done
  case $BASE_SUID in
    *" $rel "*)
      cmp -s "$2" "$rel" && return 0
      # The jail can have another version of FreeBSD
      [ -f "$1/bin/freebsd-version" ] && [ "$(sed -n 's/^USERLAND_VERSION=//p' "$1/bin/freebsd-version")" != "$(sed -n 's/^USERLAND_VERSION=//p' /bin/freebsd-version)" ] && return 2
      return 1 ;;
  esac
  [ -f "$1/var/db/pkg/local.sqlite" ] || return 1
  own=$(pkg -r "$1" which -q "$rel" 2>/dev/null)
  [ -n "$own" ] || return 1
  printf '%s' "$rel" | grep -qE "$PKG_SUID" && return 0
  return 3
}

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

in_catalog() { echo "$CATALOG" | awk -F'|' -v s="$(lower "$1")" '{n = split($1, a, " "); for (i = 1; i <= n; i++) if (a[i] == s) f = 1; if ($2 == s) f = 1} END {exit !f}'; }

own_services() {
  # Critical services that are not in the catalog but have a start script: programs of the image itself
  local s
  for s in $CRITICAL_SERVICES; do
    case $s in */*|.*) continue ;; esac
    in_catalog "$s" && continue
    if svc_exists "$s"; then echo "$s"; elif svc_exists "$(lower "$s")"; then lower "$s"; echo; fi
  done | sort -u
}

own_running() {
  # Not every start file of an own program can say whether it runs: then look for a process with one of its files
  local f
  svc_running "$1" && return 0
  [ -f "/usr/local/etc/rc.d/$1" ] || return 1
  ps -axww -o jid= -o command= 2>/dev/null | awk '$1 == 0 {print $2; print $3}' | sort -u > "$TMP/runs"
  for f in $(paths_in "/usr/local/etc/rc.d/$1"); do
    # (an interpreter runs other programs too)
    case $f in */sh|*/bash|*/ruby*|*/perl*|*/php*|*/python*|/usr/local/etc/rc.d/*) continue ;; esac
    grep -qxF -- "$f" "$TMP/runs" && return 0
  done
  return 1
}

paths_in() {
  # Files that a script or a job names with their whole path (without the programs of FreeBSD)
  local f
  tr -s ' \t"=;,()|&<>`\047' '\n' < "$1" 2>/dev/null | grep '^/[^*?$]*$' | sort -u | while IFS= read -r f; do
    case $f in /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/lib*|/libexec/*|/dev/*|/etc/rc.subr|/etc/defaults/*) continue ;; esac
    [ -f "$f" ] && echo "$f"
  done
}

critical_files() {
  # The files of the image's own critical programs: start script, what it names, and what that names
  local f s
  if [ ! -f "$TMP/cfiles" ]; then
    for s in $(own_services); do
      f=/usr/local/etc/rc.d/$s
      [ -f "$f" ] && { echo "$f"; paths_in "$f"; }
    done | sort -u > "$TMP/cf0"
    { cat "$TMP/cf0"
      while IFS= read -r f <&3; do
        [ "$(stat -f %z "$f")" -lt 1000000 ] && grep -Iq . "$f" && paths_in "$f"
      done 3< "$TMP/cf0"
    } | sort -u > "$TMP/cf1"
    : > "$TMP/cf2"
    # An interpreter from a package runs good and bad programs
    if [ -s "$TMP/cf1" ] && pkg_ready; then owned_files; cp "$TMP/owned" "$TMP/cf2"; fi
    comm -23 "$TMP/cf1" "$TMP/cf2" > "$TMP/cfiles"
  fi
  cat "$TMP/cfiles"
}

needed_file() {
  # needed_file FILE: does it belong to a critical program of the image itself? $NEED says to which
  local rest s
  NEED=""
  critical_files > /dev/null
  if grep -qxF -- "$1" "$TMP/cfiles"; then NEED="your critical services"; return 0; fi
  for s in $CRITICAL_SERVICES; do
    in_catalog "$s" && continue
    [ ${#s} -ge 3 ] || continue
    s=$(lower "$s"); rest=$(lower "$1")
    case $rest in /home/*|/usr/home/*|/tmp/*|/var/tmp/*) continue ;; esac
    case $rest/ in */"$s"/*) NEED="the critical service $s"; return 0 ;; esac
  done
  return 1
}

job_files() {
  # Everything that starts a program on this machine and does not come from FreeBSD or a package
  local f
  if [ ! -f "$TMP/jobs" ]; then
    : > "$TMP/jo"
    if pkg_ready; then owned_files; cp "$TMP/owned" "$TMP/jo"; fi
    { for f in /etc/crontab /etc/cron.d/* /usr/local/etc/cron.d/* /var/cron/tabs/* /etc/rc.local /etc/jail.conf /etc/jail.conf.d/* /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* /usr/local/etc/doas.conf /usr/local/etc/rc.d/*; do [ -f "$f" ] && echo "$f"; done
      critical_files; } | sort -u | comm -23 - "$TMP/jo" > "$TMP/jobs"
  fi
  cat "$TMP/jobs"
}

used_by() {
  # used_by PATH: jobs, start scripts and rules that name this file or folder
  local f
  job_files > /dev/null
  while IFS= read -r f <&4; do [ "$f" != "$1" ] && grep -vE '^[[:space:]]*#' "$f" 2>/dev/null | grep -qF -- "$1" && printf '%s ' "$f"; done 4< "$TMP/jobs"
}

no_login() { case $(pw usershow "$1" 2>/dev/null | cut -d: -f10) in */nologin|*/false) return 0 ;; esac; return 1; }

account_uses() {
  # What runs as this account: processes, jobs, start scripts and sudo rules
  local f n
  n=$(ps -ax -o user= -o comm= 2>/dev/null | awk -v u="$1" '$1 == u {print $2}' | sort -u | tr '\n' ' ')
  [ -n "$n" ] && printf 'running: %s; ' "${n% }"
  [ -s "/var/cron/tabs/$1" ] && printf 'its crontab; '
  awk -v u="$1" '!/^[ \t]*#/ && $6 == u {f = 1} END {exit !f}' /etc/crontab 2>/dev/null && printf '/etc/crontab; '
  job_files > /dev/null
  while IFS= read -r f <&4; do case $f in /var/cron/*|/etc/crontab) ;; *) grep -vE '^[[:space:]]*#' "$f" 2>/dev/null | grep -qwF -- "$1" && printf '%s; ' "$f" ;; esac; done 4< "$TMP/jobs"
}

account_needed() {
  # Is this the account of one of the image's own critical programs?
  local f
  no_login "$1" || return 1
  critical_files > /dev/null
  while IFS= read -r f <&4; do grep -Iq . "$f" 2>/dev/null && grep -vE '^[[:space:]]*#' "$f" | grep -qwF -- "$1" && return 0; done 4< "$TMP/cfiles"
  return 1
}

is_router() {
  # Does the README want this machine to pass packets on?
  local s
  for s in $(lower "$CRITICAL_SERVICES"); do case $s in router|routing|gateway|nat|vpn|wireguard|openvpn) return 0 ;; esac; done
  critical jail
}

rc_val() {
  # rc_val SCRIPT NAME: the value that the start script really gets, also from rc.conf.d (sysrc does not look there)
  # shellcheck disable=SC2016
  sh -c '. /etc/rc.subr; load_rc_config "$1"; eval "printf %s \"\${$2:-}\""' sh "$1" "$2" 2>/dev/null
}

apache_files() {
  # The main file and every file that Apache really includes
  { echo /usr/local/etc/apache24/httpd.conf; apachectl -t -D DUMP_INCLUDES 2>/dev/null | sed -n 's/^[[:space:]]*([0-9*]*) \(\/.*\)$/\1/p'; } | awk '!seen[$0]++'
}

nginx_files() { nginx -T 2>/dev/null | sed -n 's/^# configuration file \(\/.*\):$/\1/p'; }

web_folders() {
  # Folders of web pages
  { svc_exists apache24 && apache_files | while IFS= read -r f; do awk 'tolower($1) == "documentroot" {print $2}' "$f" 2>/dev/null; done
    svc_exists nginx && nginx -T 2>/dev/null | awk '$1 == "root" {print $2}'
  } | tr -d '"\047;' | sed 's:/*$::' | grep '^/.*/' | sort -u
}

web_shells() {
  local ws_f
  [ $# -gt 0 ] || return 0        # without a folder "find" would search the one this script was started from
  # web_shells FOLDER...: pages that hand the input of a visitor to the system (PHP and JSP), one per line
  # PHP: such a line, the name of a known web shell, a small page (under 3 kB) that takes input and runs commands,
  # or a bigger one that knows at least four ways to run a command
  { find "$@" -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.inc' \) -size -4000k -exec grep -lE '\$_(GET|POST|REQUEST|COOKIE)|base64_decode|gzinflate|str_rot13|p0wny|c99shell|r57shell|b374k|FilesMan|weevely' {} +
    find "$@" -type f \( -iname '*.jsp' -o -iname '*.jspx' \) -exec grep -lE 'getRuntime|ProcessBuilder' {} +; } 2>/dev/null | sort -u | while IFS= read -r ws_f; do
    LC_ALL=C awk '
      { bytes += length($0) + 1; s = $0 }
      s ~ /p0wny|c99shell|r57shell|b374k|FilesMan|WSO_VERSION|weevely|indoxploit/ { hit = 1 }
      s ~ /\$_(GET|POST|REQUEST|COOKIE)/ {
        input = 1
        if (s ~ /(^|[^A-Za-z0-9_>:$])(eval|assert)[ \t]*\([ \t]*@?\$_/) hit = 1
        if (s ~ /(^|[^A-Za-z0-9_>:$.\\])(shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)[ \t]*\([^;]*\$_(GET|POST|REQUEST|COOKIE)/) hit = 1
        if (s ~ /([=(;{]|echo|print|return|<\?php)[ \t]*@?`[^`]*\$_(GET|POST|REQUEST|COOKIE)/) hit = 1
        if (s ~ /\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\][ \t]*\(/) hit = 1
        if (s ~ /(^|[^A-Za-z0-9_>:$])\$[A-Za-z_]+[ \t]*\([ \t]*@?\$_(GET|POST|REQUEST|COOKIE)\[[^]]*\][ \t]*\)[ \t]*;/) hit = 1
      }
      s ~ /(^|[^A-Za-z0-9_>:$])(eval|assert)[ \t]*\([ \t]*@?(base64_decode|gzinflate|gzuncompress|str_rot13)/ { hit = 1 }
      { while (match(s, /(^|[^A-Za-z0-9_>:$.\\])(shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)[ \t]*\(/)) {
          w = substr(s, RSTART, RLENGTH); gsub(/[^a-z_]/, "", w); if (!(w in seen)) { seen[w] = 1; ways++ }; s = substr(s, RSTART + RLENGTH) } }
      /getRuntime\(\)[ \t]*\.[ \t]*exec|ProcessBuilder/ { java = 1 }
      /getParameter|getHeader|getInputStream/ { ask = 1 }
      # PHP stops here. What follows is the content of a packed program (.phar), not a page
      /__HALT_COMPILER[ \t]*\(\)[ \t]*;/ && !/^[ \t]*(\/\/|#|\*|\/\*)/ { exit }
      END { exit !(hit || (input && ways && bytes < 3000) || (input && ways >= 4) || (java && ask)) }' "$ws_f" && printf '%s\n' "$ws_f"
  done
}

web_places() {
  # Folders of web pages, also the ones of jails
  local j
  { web_folders; ls -d /usr/local/www /var/www /usr/local/*tomcat*/webapps /srv/www 2>/dev/null
    jail_roots | while IFS= read -r j; do ls -d "$j"/usr/local/www "$j"/var/www "$j"/usr/local/*tomcat*/webapps "$j"/opt "$j"/srv 2>/dev/null; done
  } | while IFS= read -r j; do [ -d "$j" ] && realpath "$j"; done | sort -u | awk 'NR == 1 || index($0, last "/") != 1 {print; last = $0}'
}

served_folders() {
  # Folders whose content a service hands out or uses
  if [ ! -f "$TMP/served" ]; then
    { if svc_exists apache24; then
        apache_files | while IFS= read -r f; do awk 'tolower($1) ~ /^(documentroot|<directory)$/ {print $2} tolower($1) ~ /^(alias|scriptalias|wsgiscriptalias)$/ {print $3}' "$f" 2>/dev/null; done
      fi
      svc_exists nginx && nginx -T 2>/dev/null | awk '$1 ~ /^(root|alias)$/ {print $2}'
      svc_exists samba_server && testparm -s /usr/local/etc/smb4.conf 2>/dev/null | sed -n 's/^[[:space:]]*path = //p'
      awk -F= '$1 ~ /_root$/ {print $2}' /usr/local/etc/vsftpd.conf 2>/dev/null
      sed -n 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*//p' /etc/jail.conf /etc/jail.conf.d/* 2>/dev/null
      awk '!/^[ \t]*#/ {print $1}' /etc/exports 2>/dev/null
      job_files | while IFS= read -r f; do grep -vE '^[[:space:]]*#' "$f" 2>/dev/null | grep -oE '/[A-Za-z0-9._/-]+'; done
    } | tr -d '"\047;>' | grep '^/.' | sort -u > "$TMP/served"
  fi
  cat "$TMP/served"
}

svc_on() {
  # sendmail has several switches; only NONE turns all of them off
  if [ "$1" = sendmail ]; then case $(sysrc -n sendmail_enable 2>/dev/null) in NONE|none) return 1 ;; esac; fi
  service "$1" enabled > /dev/null 2>&1
}
svc_running() {
  case $1 in
    jail|ezjail) [ -n "$(jls jid 2>/dev/null)" ] ;;           # one says always yes, the other always no
    sendmail) pgrep -x sendmail > /dev/null 2>&1 ;;
    samba_server) pgrep -x smbd > /dev/null 2>&1 ;;           # its status fails when only winbindd is off
    *) service "$1" onestatus > /dev/null 2>&1 ;;
  esac
}
svc_exists() { [ -x "/etc/rc.d/$1" ] || [ -x "/usr/local/etc/rc.d/$1" ]; }

rc_yes() { case $({ sysrc -n "$1" 2>/dev/null; cat /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* 2>/dev/null | sed -nE "s/^[[:space:]]*$1=[\"']?([A-Za-z0-9]*).*/\1/p"; } | tail -n 1) in [Yy][Ee][Ss]|[Tt][Rr][Uu][Ee]|[Oo][Nn]|1) return 0 ;; esac; return 1; }

rc_set() {
  local rcd rcf
  # rc_set NAME VALUE in /etc/rc.conf, then check it
  # sysrc edits the file that sets the value, which can be any of these
  rcd=$(find /etc/rc.conf.d /usr/local/etc/rc.conf.d -type f 2>/dev/null)
  for rcf in /etc/rc.conf /etc/rc.conf.local $rcd; do [ -f "$rcf" ] && backup "$rcf"; done
  try sysrc "$1=$2"
  # A file in rc.conf.d wins over rc.conf
  for rcf in $rcd; do grep -qE "^[[:space:]]*$1=" "$rcf" && try sysrc -f "$rcf" "$1=$2"; done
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

new_config() {
  # new_config SERVICE FILE ACTION: restart or reload after an edit. The old file must be in $TMP/prev:
  # it comes back if the service does not run afterwards.
  svc_running "$1" || return 0
  service "$1" "$3" > /dev/null 2>&1
  sleep 1
  svc_running "$1" && return 0
  put "$TMP/prev" "$2"
  service "$1" restart > /dev/null 2>&1
  EDIT_ERR=1
  finding CRITICAL "$1 did not start with the new settings, so the old $2 is back."
}

suspicious_lines() {
  # Report lines that start shells, downloads or listeners, and offer to disable them
  local hits
  hits=$(active_hits "$SUSP" "$1")
  [ -n "$hits" ] || return 0
  finding CRITICAL "Suspicious line(s) in $1:"
  printf '%s\n' "$hits" | show
  if ask_path "Comment out these line(s) in $1?" risky "$1"; then
    comment_hits "$1" "$hits"
    finding FIXED "Commented out suspicious line(s) in $1."
  fi
}

quarantine() {
  # quarantine FILE "what it is" [WORD]: back up, then delete
  if needed_file "$1"; then finding INFO "Kept, because it belongs to $NEED: $1"; return 0; fi
  take_away "$@"
}

take_away() {
  # The same for a file that is bad wherever it lies, also in the folder of a critical service
  local by
  by=$(used_by "$1")
  if ask_path "Delete $1 ($2${by:+; named in ${by% }}; a copy is kept)?" risky "$1" "${3:-}"; then
    chflags noschg,nosappnd,nouchg,nouappnd "$1" 2>/dev/null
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
  [ -f "/var/cron/tabs/$1" ] && { rm -f "/var/cron/tabs/$1"; touch /var/cron/tabs; }     # else pw starts "crontab -r", which waits for an answer
  try pw userdel -n "$1" < /dev/null
  pw usershow "$1" > /dev/null 2>&1 && EDIT_ERR=1
}

set_password() {
  # set_password USER PASSWORD: with a strong hash, also when login.conf (still) asks for MD5 or DES
  local hash
  printf '%s\n' "$2" | pw usermod "$1" -h 0 > /dev/null 2>&1 || { EDIT_ERR=1; return 1; }
  hash=$(pw usershow "$1" | cut -d: -f2)
  case ${hash#\*LOCKED\*} in \$6\$*|\$2*) return 0 ;; esac
  hash=$(printf '%s\n' "$2" | openssl passwd -6 -stdin 2>/dev/null)
  case $hash in \$6\$*) printf '%s\n' "$hash" | pw usermod "$1" -H 0 > /dev/null 2>&1 || EDIT_ERR=1 ;; esac
}

give_password() {
  # NEW_PASSWORD if there is a strong one, otherwise a random one that root can read in a file
  local new
  new=$NEW_PASSWORD
  if ! strong "$new"; then
    new=$(tr -dc 'A-HJ-NP-Za-km-z2-9' < /dev/urandom | head -c 14)-Kq7
    printf '%s %s\n' "$1" "$new" >> "$WORK/new-passwords-$RUN_ID.txt" || { finding WARN "The password of $1 was not changed (disk full?)."; return 1; }
  fi
  backup /etc/master.passwd
  set_password "$1" "$new"
  if [ "$new" = "$NEW_PASSWORD" ]; then finding FIXED "$1 has the new password."; else finding FIXED "$1 has a new password: see $WORK/new-passwords-$RUN_ID.txt (tell the user, then delete the file)."; fi
}

ordinary_uid() {
  # An authorized person who is a second root gets an ordinary UID and keeps the rest
  local f home new
  backup /etc/master.passwd; backup /etc/group
  new=$(pw usernext 2>/dev/null | cut -d: -f1)
  [ "${new:-0}" -ge 1000 ] || { EDIT_ERR=1; return 1; }
  home=$(pw usershow "$1" | cut -d: -f9)
  case $home in /home/?*|/usr/home/?*) ;; *) home=/home/$1 ;; esac
  pw usermod "$1" -u "$new" -d "$home" > /dev/null 2>&1
  if [ "$(id -u "$1" 2>/dev/null)" != "$new" ]; then
    U=$1 N=$new H=$home awk -F: -v OFS=: '$1 == ENVIRON["U"] {$3 = ENVIRON["N"]; $9 = ENVIRON["H"]} {print}' /etc/master.passwd > "$TMP/mpn" && put "$TMP/mpn" /etc/master.passwd && try pwd_mkdb -p /etc/master.passwd
  fi
  [ -d "$home" ] || try install -d -m 750 "$home"
  find -x "$home" -user 0 2>/dev/null > "$TMP/hown"
  while IFS= read -r f <&4; do [ -L "$f" ] || note_mode "$f"; try chown -h "$new" "$f"; done 4< "$TMP/hown"
  # wheel was the group of the second root. Admins stay in it as members
  pw groupshow "$1" > /dev/null 2>&1 || try pw groupadd "$1"
  try pw usermod "$1" -g "$1"
  if in_list "$1" "$AUTHORIZED_ADMINS"; then try pw groupmod wheel -m "$1"; fi
  [ "$(id -u "$1" 2>/dev/null)" = "$new" ] && [ "$(id -g "$1")" != 0 ] || EDIT_ERR=1
}

sec_users() {
  local everyone expire g gid hash hits home line o pgid sh stock u uid uses
  banner "Users and groups"
  unlock_file /etc/master.passwd
  unlock_file /etc/passwd
  unlock_file /etc/group
  if grep -q '^[+-]' /etc/master.passwd; then
    finding HIGH "/etc/master.passwd has NIS lines (accounts from another computer can log in). Remove them with 'vipw' unless you need NIS:"
    grep '^[+-]' /etc/master.passwd | cut -d: -f1 | show
  fi
  grep -v '^[+-]' /etc/master.passwd > "$TMP/mp"

  # root and toor are both stock, but toor has no password
  while IFS=: read -r u hash uid _ <&3; do
    case $u in ''|\#*) continue ;; esac
    if [ "$uid" = 0 ] && [ "$u" != root ] && [ "$u" != toor ]; then
      finding CRITICAL "Extra account with UID 0 (full root): $u"
      if [ "$u" = "$ME" ]; then
        finding INFO "$u is you, so it is not deleted. Use an ordinary account in wheel instead."
      elif in_list "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then
        finding HIGH "$u is in your lists, so the account must stay, but not as a second root."
        if ask "Give $u an ordinary user ID?" risky; then
          ordinary_uid "$u"
          finding FIXED "$u has the UID $(id -u "$u") now."
        fi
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
      elif in_list "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then
        # Without a password login the person could not work any more
        if ask "Give $u a new password?" risky "$u"; then give_password "$u"; fi
      elif ask "Disable password login for $u until a password is set?" "$([ $USERS_KNOWN -eq 1 ] || echo risky)" "$u"; then
        backup /etc/master.passwd
        try pw usermod "$u" -h -
        finding FIXED "$u can no longer log in with an empty password."
      fi
    fi
  done 3< "$TMP/mp"

  awk -F: '$1 !~ /^#/ && $3 != 0 {n[$3]++; w[$3] = w[$3] " " $1} END {for (i in n) if (n[i] > 1) print "UID " i ":" w[i]}' /etc/passwd > "$TMP/dup"
  while read -r line <&3; do finding CRITICAL "Accounts share the same UID: $line"; done 3< "$TMP/dup"
  awk -F: '$1 !~ /^[#+-]/ && $3 != "" {n[$3]++; w[$3] = w[$3] " " $1} END {for (i in n) if (n[i] > 1 && i != 0 && i != 5) print "GID " i ":" w[i]}' /etc/group > "$TMP/dup"
  while read -r line <&3; do finding HIGH "Groups share the same GID, so their members have the same rights: $line"; done 3< "$TMP/dup"

  # Accounts that FreeBSD or a package brings along
  stock=" cyrus $({ cut -d: -f1 /var/db/etcupdate/current/etc/master.passwd 2>/dev/null; pkg_ready && pkg query -a '%U'; } | sort -u | tr '\n' ' ')"
  while IFS=: read -r u _ uid _ _ _ _ _ _ sh <&3; do
    case $u in ''|\#*|root|toor|uucp) continue ;; esac
    if [ "$u" = "$ME" ] || in_list "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then continue; fi
    if [ "$uid" -gt 0 ] && [ "$uid" -lt 1000 ]; then
      if [ -s /var/db/etcupdate/current/etc/master.passwd ] && ! in_list "$u" "$stock" && ! printf '%s' "$u" | grep -qE "$SCORING"; then
        uses=$(account_uses "$u")
        finding HIGH "System account that neither FreeBSD nor a package brings along: $u (UID $uid, groups: $(id -Gn "$u" 2>/dev/null))${uses:+; used by ${uses%; }}"
        if account_needed "$u"; then finding INFO "Kept: $u runs your critical service."; continue; fi
        if ask "Delete $u (no if one of the server's programs runs as $u; its files are kept)?" risky "$u"; then
          backup /etc/master.passwd; backup /etc/group
          delete_user "$u"
          finding FIXED "Deleted $u."
          continue
        fi
      fi
      [ -z "$sh" ] || [ -x "$sh" ] || continue      # a shell that does not exist lets nobody in
      case $sh in
        */nologin|*/false) ;;
        *)
          # PostgreSQL starts through this shell
          if [ "$u" = postgres ] && svc_exists postgresql && { critical postgresql || svc_on postgresql || svc_running postgresql; }; then continue; fi
          finding HIGH "System account $u (UID $uid) has a login shell: ${sh:-/bin/sh}"
          uses=$(account_uses "$u")
          if ask "Set its shell to /usr/sbin/nologin (no if a service like git or a database needs it${uses:+; it is in use: ${uses%; }})?" risky "$u"; then
            backup /etc/master.passwd
            try pw usermod "$u" -s /usr/sbin/nologin
            finding FIXED "$u can no longer log in."
          fi ;;
      esac
    fi
  done 3< "$TMP/mp"

  if [ $ADMINS_KNOWN -eq 0 ]; then
    finding INFO "No list of authorized admins (AUTHORIZED_ADMINS), so accounts are only listed:"
    while IFS=: read -r u _ uid _ _ _ _ _ _ sh <&3; do
      is_human "$uid" "$sh" && echo "$u (UID $uid, $sh, groups: $(id -Gn "$u" 2>/dev/null))"
    done 3< "$TMP/mp" | show
    return 0
  fi
  everyone="$AUTHORIZED_ADMINS $AUTHORIZED_USERS"
  [ $USERS_KNOWN -eq 1 ] || finding WARN "AUTHORIZED_USERS is empty, so nobody is offered for deletion. Fill it in, or write none if the README names no ordinary users."

  while IFS=: read -r u _ uid _ _ _ _ _ home sh <&3; do
    case $u in ''|\#*) continue ;; esac
    printf '%s' "$u" | grep -qE "$SCORING" && continue
    is_human "$uid" "$sh" || continue
    in_list "$u" "$everyone" && continue
    finding HIGH "Unauthorized user: $u (UID $uid, shell $sh)"
    uses=""
    if no_login "$u"; then
      uses=$(account_uses "$u")
      [ -n "$uses" ] && finding WARN "$u could be the account of a program on this server, look first. Used by ${uses%; }"
    fi
    if [ "$u" = "$ME" ]; then
      finding INFO "$u is you, so it is not deleted."
    elif account_needed "$u"; then
      finding INFO "Kept: $u runs your critical service."
    elif [ $USERS_KNOWN -eq 0 ]; then
      :
    elif ask "Delete $u ($home is kept for forensics${uses:+; no if a program needs it})?" risky "$u"; then
      backup /etc/master.passwd; backup /etc/group
      delete_user "$u"
      finding FIXED "Deleted $u; its files are still in $home."
    fi
  done 3< "$TMP/mp"

  for u in $everyone; do
    if pw usershow "$u" > /dev/null 2>&1; then
      expire=$(pw usershow "$u" | cut -d: -f7)
      case $(pw usershow "$u" | cut -d: -f2) in
        \*LOCKED\**)
          finding WARN "Authorized user $u is locked and cannot log in."
          if ask "Unlock $u?" risky; then
            backup /etc/master.passwd
            try pw unlock "$u"
            finding FIXED "Unlocked $u."
          fi ;;
      esac
      if [ "${expire:-0}" -gt 0 ] && [ "$expire" -lt "$(date +%s)" ]; then
        finding WARN "The account of authorized user $u has expired."
        if ask "Let $u in again?" risky "$u"; then backup /etc/master.passwd; try pw usermod "$u" -e 0; finding FIXED "The account of $u does not expire."; fi
      fi
      sh=$(pw usershow "$u" | cut -d: -f10)
      if no_login "$u" || { [ -n "$sh" ] && [ ! -x "$sh" ]; }; then
        finding WARN "Authorized user $u cannot sign in: the shell is $sh"
        if ask "Give $u the shell /bin/sh (no if $u only has mail or files here)?" risky "$u"; then
          backup /etc/master.passwd
          try pw usermod "$u" -s /bin/sh
          finding FIXED "$u can sign in."
        fi
      fi
      if [ "$u" != "$ME" ] && [ "$(pw usershow "$u" | cut -d: -f2)" = '*' ] && [ -z "$NEW_PASSWORD" ]; then
        finding WARN "Authorized user $u has no password, so only an SSH key lets $u in."
        if ask "Give $u a password?" risky "$u"; then give_password "$u"; fi
      fi
      continue
    fi
    finding WARN "Authorized user $u does not exist."
    if ask "Create $u? Check the spelling first!" risky "$u"; then
      backup /etc/master.passwd; backup /etc/group
      try pw useradd "$u" -m -s /bin/sh -h -
      finding FIXED "Created $u."
      give_password "$u"
    fi
  done
  hits=$(active_hits '^[[:space:]]*-' /etc/login.access)
  if [ -n "$hits" ]; then
    finding WARN "/etc/login.access keeps people out:"
    printf '%s\n' "$hits" | show
    if ask "Comment these line(s) out?" risky $AUTHORIZED_ADMINS $AUTHORIZED_USERS; then comment_hits /etc/login.access "$hits"; finding FIXED "/etc/login.access keeps nobody out."; fi
  fi

  # wheel can become root; operator can read raw disks and shut down
  for g in wheel operator; do
    gid=$(pw groupshow "$g" 2>/dev/null | cut -d: -f3)
    [ -n "$gid" ] || continue
    # The system looks at the number: a second group with GID 0 is as good as wheel
    [ "$(grep -c "^$g:" /etc/group)" -gt 1 ] && finding CRITICAL "/etc/group has more than one line for $g: remove the extra one by hand."
    for o in $(awk -F: -v g="$gid" -v n="$g" '$1 !~ /^#/ && $3 == g && $1 != n {print $1}' /etc/group); do
      line=$(awk -F: -v o="$o" '$1 == o {print $4; exit}' /etc/group | tr ',' ' ')
      finding CRITICAL "Group $o has the GID of $g ($gid), so its members have all rights of $g: ${line:-(no members)}"
      if [ "$ME" != root ] && in_list "$ME" "$line" && ! in_list "$ME" "$(pw groupshow "$g" | cut -d: -f4 | tr ',' ' ')"; then
        finding INFO "You are in $o yourself, so nothing is changed. Join $g first."
      elif ask "Delete the group $o (its members lose the rights of $g; files are not touched)?" risky; then
        backup /etc/group
        # (pw refuses to delete a group with GID 0)
        awk -F: -v o="$o" '$1 != o' /etc/group > "$TMP/gr" && put "$TMP/gr" /etc/group
        grep -q "^$o:" /etc/group && EDIT_ERR=1
        finding FIXED "Deleted the group $o."
      fi
    done
    for u in $(pw groupshow "$g" | cut -d: -f4 | tr ',' ' '); do
      [ "$u" = root ] && continue
      in_list "$u" "$AUTHORIZED_ADMINS" && continue
      finding HIGH "$u is in the group $g but is not an authorized admin."
      if [ "$u" = "$ME" ]; then
        finding INFO "$u is you, so nothing is changed."
      elif ask "Remove $u from $g?" risky "$g" "${g}s"; then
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
        set_password "$u" "$NEW_PASSWORD"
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
pam_plain() { sed -E -e '/pam_passwdqc/d' -e 's/[[:space:]]+/ /g' -e 's/ $//' -e '/^ ?(#|$)/d' "$1"; }

pam_same() {
  # Is the present file (2) the original (1)? What this script changes itself does not count:
  # the quality check, and "nullok" that is gone (one more "nullok" does count)
  pam_plain "$1" > "$TMP/pam1"; pam_plain "$2" > "$TMP/pam2"
  cmp -s "$TMP/pam1" "$TMP/pam2" && return 0
  [ "$(grep -c nullok "$TMP/pam2")" -le "$(grep -c nullok "$TMP/pam1")" ] || return 1
  sed 's/ nullok//' "$TMP/pam1" > "$TMP/pam3"; sed 's/ nullok//' "$TMP/pam2" | cmp -s "$TMP/pam3" -
}

weak_passwdqc() {
  # Prints the active line of the quality check if it lets short passwords through
  awk '/^password[ \t]/ && /pam_passwdqc/ {
    bad = ($0 ~ /enforce=none/)
    if (match($0, /min=[^ \t]+/)) { n = split(substr($0, RSTART + 4, RLENGTH - 4), m, ","); for (i = 1; i <= n; i++) if (m[i] != "disabled" && m[i] + 0 < 7) bad = 1 }
    if (bad) print }' /etc/pam.d/passwd
}

to_days() {
  # login.conf times: 90d, 10y, 12w, 1y6w, or seconds
  printf '%s\n' "$1" | awk '{ s = tolower($0); t = 0
    while (match(s, /^[0-9]+[ywdhms]?/)) { p = substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); u = substr(p, RLENGTH, 1)
      t += (p + 0) * (u == "y" ? 365 : u == "w" ? 7 : u == "d" ? 1 : u == "h" ? 1 / 24 : u == "m" ? 1 / 1440 : 1 / 86400) }
    d = int(t); print d + (t > d) }'
}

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
        if ! pam_same "/var/db/etcupdate/current$f" "$f"; then
          finding HIGH "$f differs from FreeBSD's original (< original, > now):"
          diff "$TMP/pam1" "$TMP/pam2" | grep '^[<>]' | show
          if ask "Put FreeBSD's original $f back (no if the README wants another way to sign in)? Test a login in a second window before you log out!" risky; then
            put "/var/db/etcupdate/current$f" "$f"
            finding FIXED "$f is FreeBSD's original again."
          fi
        fi
      fi
      continue
    fi
    # Exactly what a package brings along (gdm-autologin lets the chosen user in without a password, that is its purpose)
    case $f in *.sample) pkg_unchanged "$f" && continue ;; esac
    [ -f "$f.sample" ] && cmp -s "$f" "$f.sample" && pkg_unchanged "$f.sample" && continue
    pkg_unchanged "$f" && continue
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
  local chg d days f hash hits noexp ptime sh u um uid weak
  banner "Password policy and PAM"
  unlock_file /etc/login.conf

  noexp=""
  pam_backdoors       # first: this can restore files that are hardened below
  while IFS=: read -r u hash uid _ _ chg _ _ _ sh <&3; do
    case $u in ''|\#*|[+-]*) continue ;; esac
    case ${hash#\*LOCKED\*} in
      '*'|''|\$6\$*|\$2*) ;;
      \$1\$*|_*) finding HIGH "$u has a weak password hash (MD5 or DES): set a new password with 'passwd $u'." ;;
      \$5\$*) finding INFO "$u has a SHA-256 password hash; new passwords use SHA-512." ;;
      *) finding HIGH "$u has a password hash in an old format: set a new password with 'passwd $u'." ;;
    esac
    # (an account without a password has nothing that expires, but its cron jobs would stop)
    case $hash in \$*) is_human "$uid" "$sh" && [ "$chg" = 0 ] && noexp="$noexp$u " ;; esac
  done 3< /etc/master.passwd

  weak=""
  [ "$(login_default passwd_format)" = sha512 ] || weak="$weak passwd_format=$(login_default passwd_format)"
  um=$(login_default umask)
  case $um in 027|077) ;; *) weak="$weak umask=$um"; um=027 ;; esac
  ptime=$(login_default passwordtime)
  days=$(to_days "$ptime")
  if [ -z "$ptime" ] || [ "${days:-0}" -eq 0 ] || [ "$days" -gt 365 ]; then weak="$weak ${ptime:-no-expiry}"; ptime=90d; fi
  if [ -n "$weak" ]; then
    finding WARN "/etc/login.conf (default class):$weak"
    if ask "Set SHA-512 hashes, umask $um and a password limit of $ptime in /etc/login.conf?"; then
      UM=$um PT=$ptime awk '
        /^default:/ { d = 1; print; print "\t:passwd_format=sha512:\\"; print "\t:passwordtime=" ENVIRON["PT"] ":\\"; print "\t:umask=" ENVIRON["UM"] ":\\"; next }
        d {
          more = ($0 ~ /\\$/)
          # keep other settings on the same line
          gsub(/:(passwd_format|passwordtime|umask)=[^:]*/, "")
          if ($0 ~ /^[ \t]*:?\\?$/) { if (more) next; $0 = "\t:priority=0:" }
          if (!more) d = 0
        }
        # cron runs the jobs of /etc/crontab in this class: a page they write must stay readable for the web server
        /^daemon:\\$/ { print; print "\t:umask=022:\\"; b = 1; next }
        b && /^[ \t]*:umask=[^:]*:\\$/ { next }
        b && !/\\$/ { b = 0 }
        { print }' /etc/login.conf > "$TMP/lc"
      if cap_mkdb -f "$TMP/lc" "$TMP/lc" > /dev/null 2>&1; then
        put "$TMP/lc" /etc/login.conf
        try cap_mkdb /etc/login.conf
        [ "$(login_default umask)" = "$um" ] || EDIT_ERR=1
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

  # A class of its own in /etc/login.conf gives an account other limits and login times
  for u in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
    d=$(pw usershow "$u" 2>/dev/null | cut -d: -f5)
    case $d in ''|default) continue ;; esac
    finding WARN "$u has the login class '$d' instead of the ordinary one: $(awk -v c="$d" 'index($0, c ":") == 1 || index($0, c "|") == 1 {p = 1; next} p {sub(/^[ \t]+/, ""); sub(/\\$/, ""); printf "%s ", $0} p && !/\\$/ && !/:$/ {exit} /^[^ \t#]/ {p = 0}' /etc/login.conf | cut -c1-160)"
    if ask "Give $u the default class (no if the README wants another one)?" risky "login class" "login classes" "$d"; then
      backup /etc/master.passwd
      try pw usermod "$u" -L default
      finding FIXED "$u has the default login class."
    fi
  done

  weak=$(weak_passwdqc)
  if [ -n "$weak" ] || ! grep -qE '^password[[:space:]]+(requisite|required)[[:space:]]+pam_passwdqc' /etc/pam.d/passwd; then
    if [ -n "$weak" ]; then finding HIGH "The password quality check lets weak passwords through: $weak"
    else finding HIGH "No password quality check (pam_passwdqc is off in /etc/pam.d/passwd)."; fi
    if ask "Require 12+ characters from 3 or more classes?"; then
      awk '
        /^#?password[ \t]+(requisite|required|sufficient|optional)[ \t]+pam_passwdqc/ { next }
        !done && /^password/ { print "password\trequisite\tpam_passwdqc.so\t\tmin=disabled,disabled,disabled,12,12 similar=deny retry=3 enforce=everyone"; done = 1 }
        { print }' /etc/pam.d/passwd > "$TMP/pp" && put "$TMP/pp" /etc/pam.d/passwd
      grep -q '^password.*pam_passwdqc' /etc/pam.d/passwd && [ -z "$(weak_passwdqc)" ] || EDIT_ERR=1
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
  # rule_members WHO FILE: the people behind "%group", a User_Alias or a list like "alice,bob"
  local gid list w
  case $1 in
    *,*)
        for w in $(printf '%s' "$1" | tr ',' ' '); do
          case $w in
            !*) ;;
            %*|[A-Z]*) list=$(rule_members "$w" "$2"); printf '%s\n' "${list:-$w}" ;;
            *) echo "$w" ;;
          esac
        done ;;
    %*) pw groupshow "${1#%}" 2>/dev/null | cut -d: -f4 | tr ',' ' '
        gid=$(pw groupshow "${1#%}" 2>/dev/null | cut -d: -f3)
        [ -n "$gid" ] && awk -F: -v g="$gid" '$4 == g {print $1}' /etc/passwd ;;
    *) cat /usr/local/etc/sudoers "$2" /usr/local/etc/sudoers.d/* 2>/dev/null |
         sed -nE "s/^[[:space:]]*User_Alias[[:space:]]+$1[[:space:]]*=//p" | tr ',' ' ' ;;
  esac
}

no_password_says() {
  # no_password_says "NAMES" "RULES": the sentence of the README that lets these people or programs work without a password
  local re
  [ -s "$TMP/readme" ] || return 0
  re=$({ printf '%s\n' "$1" | tr ' ' '\n' | sed 's/^%//'; printf '%s\n' "$2" | grep -oE '/[^[:space:],]+' | sed 's/.*\///'; } | grep -E '^[A-Za-z0-9_.-]{2,}$' | grep -vxE 'ALL|root|wheel|sudo|service|sh' | sed 's/\./\\./g' | sort -u | paste -s -d '|' -)
  [ -n "$re" ] || return 0
  grep -iE "without( [a-z]+)* password|no password|password-?less|by itself|(starts?|runs?|started|makes?|calls?) .*(doas|sudo)|(doas|sudo).* (backup|job|script|by itself)" "$TMP/readme" | grep -iE "(^|[^[:alnum:]_])($re)([^[:alnum:]_]|\$)" | grep -viE '(^|[^a-z])(nobody|no one|not|never)([^a-z]|$)' | head -n 2
}

sudo_fix() {
  # sudo_fix FILE HITS MESSAGE: these lines ask for a password again, and unsafe Defaults are off
  NUMS=" $(printf '%s\n' "$2" | sed -n 's/^\([0-9]*\):.*/\1/p' | tr '\n' ' ')" awk '
    index(ENVIRON["NUMS"], " " NR " ") { if ($0 ~ /^[ \t]*Defaults/) { print "# DISABLED-BY-CCP: " $0; next } gsub(/NOPASSWD[ \t]*:[ \t]*/, "") }
    { print }' "$1" > "$TMP/su"
  sudo_put "$TMP/su" "$1" "$3"
}

sec_sudo() {
  local bad d f few good hits k line m members most nopw notcomment who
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
      grep -nE 'NOPASSWD[[:space:]]*:|!authenticate|!env_reset|!syslog|env_keep.*LD_|exempt_group|targetpw|rootpw|runaspw|timestamp_type[[:space:]]*=[[:space:]]*"?(global|kernel)|timestamp_timeout[[:space:]]*=[[:space:]]*-' "$f" | grep -vE "$notcomment" > "$TMP/shits"
      few=""; most=""
      while IFS= read -r line <&4; do
        case $line in *NOPASSWD*)
          who=$(printf '%s' "${line#*:}" | sed 's/^[[:space:]]*//; s/[[:space:]].*//')
          # One program without a password, or the account of a program: often a job of this server
          if no_login "$who" || [ -s "/var/cron/tabs/$who" ] || [ -n "$(no_password_says "$who" "$line")" ] || ! printf '%s' "$line" | grep -qE 'NOPASSWD[[:space:]]*:[[:space:]]*ALL([[:space:],]|$)'; then few="$few$line$NL"; continue; fi ;;
        esac
        most="$most$line$NL"
      done 4< "$TMP/shits"
      nopw=$(without_password)
      if [ -n "$most" ]; then
        finding HIGH "Risky sudo rule(s) in $f:"
        printf '%s' "$most" | show
        # Rules of people who have no password stay, or sudo would stop working for them
        if [ -n "$nopw" ]; then
          printf '%s' "$most" > "$TMP/shits"; most=""; line=""
          while IFS= read -r line <&4; do
            who=$(printf '%s' "${line#*:}" | sed 's/^[[:space:]]*//; s/[[:space:]].*//')
            m=" $who $(rule_members "$who" "$f" | tr '\n' ' ') "
            case ${line#*:} in *Defaults*) m=" $nopw" ;; esac
            for d in $nopw; do case $m in *" $d "*) finding WARN "Not changed: without a password sudo would stop working for $d (set one with 'passwd $d'): ${line#*:}"; line=""; break ;; esac; done
            [ -z "$line" ] || most="$most$line$NL"
          done 4< "$TMP/shits"
        fi
        if [ -z "$most" ]; then :
        elif ask "Remove NOPASSWD and disable the risky Defaults in $f?"; then
          sudo_fix "$f" "$most" "Removed risky sudo settings from $f."
        fi
      fi
      if [ -n "$few" ]; then
        finding WARN "Somebody can run these programs as root without a password. A job of this server may need that ($f):"
        printf '%s' "$few" | show
        # shellcheck disable=SC2046
        no_password_says "$(printf '%s' "$few" | sed 's/^[0-9]*:[[:space:]]*//; s/[[:space:]].*//' | tr '\n' ' ')" "$few" | show
        # shellcheck disable=SC2046
        if ask "Ask for a password here too (no if a job or program uses it, or if the README allows it)?" risky $(printf '%s' "$few" | sed 's/^[0-9]*:[[:space:]]*//; s/^\([^[:space:]]*\)[[:space:]].*NOPASSWD[[:space:]]*:/\1 /' | tr ' ,' '\n\n' | sed 's/.*\///' | grep -vE '^(ALL|%?wheel)?$'); then
          sudo_fix "$f" "$few" "These sudo rules ask for a password."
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
        # "alice, bob ALL=": the names end at the first space that does not follow a comma
        who=$(printf '%s' "$line" | sed -E 's/[[:space:]]*,[[:space:]]*/,/g; s/[[:space:]].*//')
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
        # (a list with only root and admins in it is fine)
        [ -z "$bad" ] || who=$(printf '%s' "$who" | tr ',' ' ')
        finding HIGH "sudo rule for '$who', who is not an authorized admin, in $f: $line"
        if [ "$ME" != root ] && in_list "$ME" "$who $bad"; then finding INFO "That is you, so nothing is changed."; continue; fi
        if no_login "$who" && [ -n "$(account_uses "$who")" ]; then finding WARN "$who is an account without a login, so this may be a job of the server. Used by $(account_uses "$who")"; fi
        if account_needed "$who"; then finding INFO "Kept: $who runs your critical service."; continue; fi
        if ask "Disable this rule?" risky "$who"; then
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
    few=$(active_hits '^[[:space:]]*permit.*nopass.*[[:space:]]cmd[[:space:]]' "$d")
    if [ -n "$few" ]; then
      finding WARN "doas runs these programs without a password. A job of this server may need that (edit $d if not):"
      printf '%s\n' "$few" | show
    fi
    active_hits '^[[:space:]]*permit.*nopass' "$d" | grep -vE '[[:space:]]cmd[[:space:]]' > "$TMP/dhits"
    hits=""; few=""
    while IFS= read -r line <&4; do
      who=$(printf '%s' "${line#*:}" | awk '{for (i = 2; i <= NF; i++) if ($i !~ /^(nopass|nolog|persist|keepenv)$/) {print $i; exit}}')
      if no_login "$who" || [ -s "/var/cron/tabs/$who" ] || [ -n "$(no_password_says "$who" "")" ]; then few="$few$line$NL"; else hits="$hits$line$NL"; fi
    done 4< "$TMP/dhits"
    if [ -n "$few" ]; then
      finding WARN "doas works without a password for an account that a job or the README may need. Look, and edit $d if not:"
      printf '%s' "$few" | show
      no_password_says "$(printf '%s' "$few" | awk '{for (i = 2; i <= NF; i++) if ($i !~ /^(nopass|nolog|persist|keepenv)$/) {print $i; break}}' | tr '\n' ' ')" "" | show
    fi
    if [ -n "$hits" ]; then
      finding HIGH "doas works without a password:"
      printf '%s\n' "$hits" | show
      nopw=$(without_password)
      if [ -n "$nopw" ]; then
        finding WARN "Not changed: without a password doas would stop working for: $nopw(set one with 'passwd NAME')"
      elif ask "Remove nopass from $d?"; then
        NUMS=" $(printf '%s' "$hits" | sed -n 's/^\([0-9]*\):.*/\1/p' | tr '\n' ' ')" awk 'index(ENVIRON["NUMS"], " " NR " ") {sub(/[ \t]nopass([ \t]|$)/, " ")} {print}' "$d" > "$TMP/doas"
        if ! command -v doas > /dev/null || doas -C "$TMP/doas" > /dev/null 2>&1; then
          put "$TMP/doas" "$d"
          for k in $(printf '%s' "$hits" | sed -n 's/^\([0-9]*\):.*/\1/p'); do sed -n "${k}p" "$d" | grep -q nopass && EDIT_ERR=1; done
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

close_to_others() {
  # Take the right to write from everybody. In a web folder the web server keeps it, or a guest book or an upload stops working
  note_mode "$1"
  if { [ -d "$1" ] || [ ! -x "$1" ]; } && web_folders | awk -v f="$1" 'index(f, $0 "/") == 1 {y = 1} END {exit !y}'; then
    try chgrp www "$1"
    try chmod g+w,o-w "$1"
  else
    try chmod o-w "$1"
  fi
}

group_open_files() {
  # When a whole folder is open to everybody, one question is enough. $TMP/walk keeps the rest for single questions
  local d f kind n nd nf used top
  grep "^[WD]$TAB" "$TMP/walk" | grep -vE "$SCORING" | tr '/' '\001' | sort -u -t "$TAB" -k2 | tr '\001' '/' > "$TMP/open"
  # "TOP<tab>KIND<tab>PATH": TOP is the highest open folder, or a folder with five or more open files
  awk -F '\t' '
    { line[NR] = $0; kind[NR] = $1; path[NR] = $2; dir = $2; sub(/\/[^\/]*$/, "", dir); parent[NR] = dir; if ($1 == "W") count[dir]++ }
    END { for (i = 1; i <= NR; i++) {
      if (top != "" && index(path[i], top "/") == 1) t = top
      else if (kind[i] == "D") { top = path[i]; t = top }
      else t = (count[parent[i]] >= 5 && parent[i] != "") ? parent[i] : ""
      if (t != "") print t "\t" line[i] } }' "$TMP/open" > "$TMP/groups"
  job_files > /dev/null
  while IFS= read -r f <&4; do grep -vE '^[[:space:]]*#' "$f" 2>/dev/null; done 4< "$TMP/jobs" > "$TMP/jobtext"
  cut -f1 "$TMP/groups" | uniq -c | awk '$1 >= 3 {sub(/^ *[0-9]+ /, ""); print}' > "$TMP/tops"
  while IFS= read -r top <&3; do
    awk -F '\t' -v t="$top" '$1 == t {print $2 "\t" $3}' "$TMP/groups" > "$TMP/members"
    # A file that a job or a service names gets its own question
    used=0; : > "$TMP/members2"
    while IFS="$TAB" read -r kind f <&4; do
      if [ "$f" != "$top" ] && grep -qF -- "$f" "$TMP/jobtext"; then used=$((used + 1)); else printf '%s\t%s\n' "$kind" "$f" >> "$TMP/members2"; fi
    done 4< "$TMP/members"
    nf=$(grep -c '^W' "$TMP/members2"); nd=$(grep -c '^D' "$TMP/members2")
    [ $((nf + nd)) -ge 3 ] || continue
    finding HIGH "Everyone can change $nf file(s) and write in $nd folder(s) in $top, for example:"
    cut -f2 "$TMP/members2" | grep -vxF -- "$top" | head -n 6 | show
    cut -f2 "$TMP/members2" | sort > "$TMP/m3"
    # these are done, whatever the answer is
    awk -F '\t' 'NR == FNR {done[$0] = 1; next} !($1 != "S" && ($2 in done))' "$TMP/m3" "$TMP/walk" > "$TMP/walk2" && mv "$TMP/walk2" "$TMP/walk"
    if ask_path "Remove write access for others from all of them (no if a program without root rights writes there)?" risky "$top"; then
      while IFS= read -r f <&4; do [ -e "$f" ] && close_to_others "$f"; done 4< "$TMP/m3"
      finding FIXED "$((nf + nd)) files and folders in $top are no longer world-writable."
    fi
  done 3< "$TMP/tops"
}

sec_permissions() {
  local d f home jskip kind own rootrun sh sev u uid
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
      d=$(served_folders | awk -v h="$(realpath "$home")" -v g="$home" 'index($0 "/", h "/") == 1 || index($0 "/", g "/") == 1 {print; exit}')
      if [ -n "$d" ]; then finding WARN "$home can be read by everyone, and it stays open, because a service or job uses $d. Close the other folders in it by hand."; continue; fi
      finding WARN "$home can be read by everyone ($(stat -f %OLp "$home"))."
      unlock_file "$home"
      if ask "Close $home to other users?"; then note_mode "$home"; try chmod o-rwx "$home"; finding FIXED "$home is closed to others."; fi
    fi
  done 3< /etc/passwd

  # Programs and settings that root runs or reads, but that somebody else can change
  rootrun=""
  for d in /bin /sbin /usr/bin /usr/sbin /usr/lib /usr/libexec /lib /libexec /boot /etc /usr/local/bin /usr/local/sbin /usr/local/lib /usr/local/libexec /usr/local/etc/rc.d /usr/local/etc/periodic; do
    [ -d "$d" ] && rootrun="$rootrun $d"
  done
  # shellcheck disable=SC2086
  find -x $rootrun ! -type l ! -perm -0002 ! -path /etc/dumpdates \( ! -user root -o \( -perm -0020 ! -group wheel \) \) -exec stat -f '%u %Su:%Sg %OLp %N' {} + 2>/dev/null > "$TMP/own"
  while read -r uid own d f <&3; do
    case $f in
      # these were checked above
      /etc|/boot|/etc/passwd|/etc/pwd.db|/etc/spwd.db|/etc/master.passwd|/etc/group|/etc/login.conf|/etc/rc.conf|/etc/rc.conf.local|/etc/sysctl.conf|/etc/hosts|/etc/crontab|/etc/pf.conf|/etc/ssh/sshd_config|/etc/ssh/ssh_host_*_key|/boot/loader.conf|/etc/fstab|/etc/ttys|/etc/pam.d|/etc/rc.d|/etc/cron.d|/usr/local/etc/rc.d|/usr/local/bin|/usr/local/sbin) continue ;;
      # packages give some files to their own service account
      /usr/local/*) [ "$uid" -gt 0 ] && [ "$uid" -lt 1000 ] && [ $(( 0$d & 020 )) -eq 0 ] && continue ;;
    esac
    sev=HIGH; [ "$uid" -ge 1000 ] && sev=CRITICAL
    finding $sev "Root uses this, but somebody else can change it (owner $own, mode $d): $f"
    if ask_path "Give it to root and take away write access for others?" risky "$f"; then
      note_mode "$f"
      try chown root "$f"
      try chmod go-w "$f"
      finding FIXED "$f is now $(stat -f '%OLp %Su' "$f")."
    fi
  done 3< "$TMP/own"

  # One walk over every local disk or ZFS dataset for all file checks
  : > "$TMP/walk"
  # (nullfs shows the files of another folder of this machine a second time: the base system of jails)
  local_disks > "$TMP/mnt"
  while read -r d <&3; do
  find -x "$d" \( -path /proc -o -path /dev -o -path /tmp -o -path /var/tmp -o -path "$WORK" -o -name "*[$NL$TAB]*" \) -prune -o \
    \( -type f \( -perm -4000 -o -perm -2000 \) -exec printf 'S\t%s\n' {} \; \) -o \
    \( -type f -perm -0002 -exec printf 'W\t%s\n' {} \; \) -o \
    \( -type d -perm -0002 ! -perm -1000 -exec printf 'D\t%s\n' {} \; \) 2>/dev/null >> "$TMP/walk"
  done 3< "$TMP/mnt"
  # SUID files are not wanted in temporary directories either
  find -x /tmp /var/tmp -type f \( -perm -4000 -o -perm -2000 \) -exec printf 'S\t%s\n' {} \; 2>/dev/null >> "$TMP/walk"
  group_open_files
  jskip=""
  while IFS="$TAB" read -r kind f <&3; do
    case $kind in
      S)
        case $BASE_SUID in *" $f "*) continue ;; esac
        printf '%s' "$f" | grep -qE "$SCORING" && continue
        d=$(jail_of "$f")
        if [ -n "$d" ]; then
          jail_suid "$d" "$f"
          case $? in
            0) continue ;;
            2) case " $jskip " in *" $d "*) ;; *) jskip="$jskip $d"; finding INFO "The jail $d has another version of FreeBSD, so its SUID programs were not compared with the ones of this machine." ;; esac; continue ;;
            3) finding WARN "Unusual SUID/SGID program from a package of the jail $d (review): $f"; continue ;;
          esac
        fi
        own=$(pkg_owner "$f")
        if [ -n "$own" ] && printf '%s' "$f" | grep -qE "$PKG_SUID"; then continue; fi
        if [ -n "$own" ] && printf '%s' "$f" | grep -qE "$SHELLS"; then
          finding CRITICAL "SUID/SGID bit on a program that can start a shell (package $own never sets it): $f"
        elif [ -n "$own" ]; then
          finding WARN "Unusual SUID/SGID program from package $own (review): $f"
          continue
        else
          finding CRITICAL "SUID/SGID program that is not part of FreeBSD or a package: $f"
        fi
        if ask_path "Remove its SUID/SGID bits?" risky "$f"; then
          note_mode "$f"
          chflags noschg "$f" 2>/dev/null
          try chmod u-s,g-s "$f"
          finding FIXED "$f is no longer SUID/SGID."
        fi ;;
      W)
        finding HIGH "Everyone can change this file: $f"
        d=""
        if [ ! -x "$f" ]; then
          # A program without root rights may write its data there
          d=$(used_by "$f")
          case $(dirname "$f") in /|/home/*|/usr/home/*|/root|/srv|/opt|/var|/var/db|/var/log|/etc|/usr/local/etc) ;; *) [ -n "$d" ] || d=$(used_by "$(dirname "$f")") ;; esac
        fi
        [ -n "$d" ] && finding WARN "A program of this server uses it (${d% }). If it writes there, give the file to its account first: chown ACCOUNT $f"
        if ask_path "Remove write access for others?" "${d:+risky}" "$f"; then close_to_others "$f"; finding FIXED "$f is no longer world-writable."; fi ;;
      D)
        finding HIGH "Everyone can write in this directory: $f"
        if ask_path "Remove write access for others (no if a program without root rights writes there)?" risky "$f"; then close_to_others "$f"; finding FIXED "$f is no longer world-writable."; fi ;;
    esac
  done 3< "$TMP/walk"
}

# -----------------------------------------------------------------------------
# 5. Firewall (pf)
# -----------------------------------------------------------------------------
sshd_opts() {
  # sshd_flags from rc.conf, with every option as one word: -oKey=value
  rc_val sshd sshd_flags | sed -E "s/-o[[:space:]]*[\"']?([A-Za-z0-9]+)([[:space:]]*=[[:space:]]*|[[:space:]]+)([^\"'[:space:]]+)[\"']?/-o\1=\3/g"
}

norm_port() {
  # "8080" -> 8080/tcp, "5000-5010/udp" -> 5000:5010/udp; prints nothing if it is not a port
  printf '%s\n' "$1" | sed -E 's/^([0-9]+)-([0-9]+)/\1:\2/; s/^[0-9:]+$/&\/tcp/' | grep -E '^[0-9]{1,5}(:[0-9]{1,5})?/(tcp|udp)$' |
    awk -F'[:/]' '{for (i = 1; i < NF; i++) if ($i < 1 || $i > 65535) exit; if (NF == 3 && $1 + 0 > $2 + 0) exit; print}'
}

procs_of() {
  # Process names of an rc script, for the ports it really listens on
  case $1 in
    apache24) echo httpd ;; samba_server) echo smbd ;; mysql-server) echo mysqld mariadbd ;; postgresql) echo postgres ;;
    redis) echo redis-server ;; isc-dhcpd|mountd|rpcbind|ypserv|ypbind|jail|inetd|local_unbound) ;; postfix) echo master ;;
    webmin) echo perl ;; xrdp) echo xrdp ;; *) echo "$1" ;;
  esac
}

listen_ports() {
  # TCP ports that a service has open to the network
  sockstat -46lq 2>/dev/null | awk -v n=" $(procs_of "$1") " 'index(n, " " $2 " ") && $5 ~ /^tcp/ && $6 !~ /^(127\.|::1:)/ {sub(/.*:/, "", $6); print $6 "/tcp"}' | grep '^[0-9]' | sort -u
}

side_ports() {
  # side_ports SERVICE: ports next to the well-known one. FTP sends its data over them, NFS asks mountd first.
  # Prints the range that is configured, or with "set" as second word configures one if there is none.
  local conf flags have
  have=""; conf=""
  case $1 in
    ftpd)
      # the base system's ftpd takes these from the kernel
      case " $(sysrc -n ftpd_flags 2>/dev/null) " in *' -U '*) flags=first; have=last ;; *) flags=hifirst; have=hilast ;; esac
      echo "$(sysctl -n "net.inet.ip.portrange.$flags"):$(sysctl -n "net.inet.ip.portrange.$have")/tcp"; return 0 ;;
    vsftpd)
      conf=/usr/local/etc/vsftpd.conf
      grep -qiE '^pasv_enable=NO' $conf 2>/dev/null && return 0
      have=$(awk -F= '$1 == "pasv_min_port" {a = $2} $1 == "pasv_max_port" {b = $2} END {if (a > 0 && b > 0) print a + 0 ":" b + 0}' $conf 2>/dev/null) ;;
    proftpd) conf=/usr/local/etc/proftpd.conf; have=$(awk 'tolower($1) == "passiveports" {print $2 ":" $3; exit}' $conf 2>/dev/null) ;;
    pure-ftpd) conf=/usr/local/etc/pure-ftpd.conf; have=$(awk 'tolower($1) == "passiveportrange" {print $2 ":" $3; exit}' $conf 2>/dev/null) ;;
    mountd)
      flags=$(rc_val mountd mountd_flags)
      have=$(printf '%s' "$flags" | sed -nE 's/.*-p *([0-9]+).*/\1/p')
      if [ "${2:-}" = set ] && [ -z "$have" ]; then
        rc_set mountd_flags "${flags:+$flags }-p 4046"
        try service mountd restart
        svc_running mountd || EDIT_ERR=1
      fi
      echo "${have:-4046}/tcp ${have:-4046}/udp"; return 0 ;;
    *) return 0 ;;
  esac
  [ -f "$conf" ] || return 0
  if [ "${2:-}" = set ] && [ -z "$have" ]; then
    cp "$conf" "$TMP/prev"
    case $1 in
      vsftpd) set_kv $conf pasv_min_port = 49152; set_kv $conf pasv_max_port = 49252 ;;
      proftpd) set_kv $conf PassivePorts ' ' '49152 49252' ;;
      pure-ftpd) set_kv $conf PassivePortRange ' ' '49152 49252' ;;
    esac
    new_config "$1" "$conf" restart
  fi
  echo "${have:-49152:49252}/tcp"
}

ssh_ports() {
  # Where sshd really listens can differ from its configuration file
  {
    [ -n "${SSH_CONNECTION:-}" ] && echo "${SSH_CONNECTION##* }"
    sockstat -46lq 2>/dev/null | awk '$2 ~ /^sshd/ {sub(/.*:/, "", $6); print $6}'
    # shellcheck disable=SC2046
    sshd -T $(sshd_opts) 2>/dev/null | awk '$1 == "port" {print $2}'
  } | grep -E '^[0-9]+$' | sort -u > "$TMP/sshp"
  if [ -s "$TMP/sshp" ]; then sed 's/$/\/tcp/' "$TMP/sshp"; else echo 22/tcp; fi
}

own_ports() {
  # TCP and UDP ports that the image's own critical programs listen on, from the running processes
  local cmd f pid port proto
  critical_files > /dev/null
  [ -s "$TMP/cfiles" ] || return 0
  sockstat -46lq 2>/dev/null | awk '$6 !~ /^(127\.|::1:|\[::1\])/ {p = $6; sub(/.*:/, "", p); if (p ~ /^[0-9]+$/) print $3, substr($5, 1, 3), p}' | sort -u > "$TMP/lis"
  while read -r pid proto port <&4; do
    cmd="$(ps -ww -o command= -p "$pid" 2>/dev/null) $(procstat -b "$pid" 2>/dev/null | awk 'NR > 1 {print $4}') "
    while IFS= read -r f <&5; do case $cmd in *"$f "*) echo "$port/$proto" ;; esac; done 5< "$TMP/cfiles"
  done 4< "$TMP/lis" | sort -u
}

jail_ports() {
  # Ports on which programs in jails listen
  sockstat -46lq 2>/dev/null | awk '$6 !~ /^(127\.|::1:|\[::1\])/ {p = $6; sub(/.*:/, "", p); if (p ~ /^[0-9]+$/) print $3, p "/" substr($5, 1, 3)}' | sort -u | while read -r pid port; do
    case $(ps -o jid= -p "$pid" 2>/dev/null | tr -d ' ') in ''|0) ;; *) echo "$port" ;; esac
  done | sort -u
}

closed_ports() {
  # closed_ports "22/tcp 80/tcp": what listens on the network now and would not be reachable any more
  sockstat -46lq 2>/dev/null | awk '$6 !~ /^(127\.|::1:|\[::1\])/ {p = $6; sub(/.*:/, "", p); if (p ~ /^[0-9]+$/) print p "/" substr($5, 1, 3), $2}' | sort -u | while read -r port name; do
    printf '%s\n' "$1" | tr ' ' '\n' | awk -F'[:/]' -v p="$port" '{split(p, a, "/"); if ($NF == a[2] && a[1] + 0 >= $1 + 0 && a[1] + 0 <= (NF == 3 ? $2 : $1) + 0) f = 1} END {exit !f}' || printf '%s (%s) ' "$port" "$name"
  done
}

pf_misses() {
  # pf_misses "22/tcp ..." [FILE]: ports that the rules in force (or those of FILE) do not let in
  local p
  if [ -n "${2:-}" ]; then pfctl -P -nvf "$2" 2>/dev/null
  else pfctl -P -s rules 2>/dev/null || pfctl -s rules 2>/dev/null; fi > "$TMP/pfr"
  for p in $1; do
    awk -v p="${p%/*}" -v pr="${p#*/}" '
      BEGIN { n = split(p, a, ":"); lo = a[1] + 0; hi = (n > 1 ? a[2] : a[1]) + 0; ok = 0 }
      / on lo[0-9]*/ || / out / { next }
      !/^(pass|block)/ { next }
      / proto / && $0 !~ (" proto " pr " ") { next }
      / from / && !/ from any / { next }                      # only for some computers
      { m = 1
        if (match($0, /port = [0-9]+/)) { q = substr($0, RSTART + 7, RLENGTH - 7) + 0; m = (lo == q && hi == q) }
        else if (match($0, /port [0-9]+:[0-9]+/)) { split(substr($0, RSTART + 5, RLENGTH - 5), b, ":"); m = (lo >= b[1] + 0 && hi <= b[2] + 0) }
        else if (/ port /) m = 0
        else if (/ icmp/) m = 0
        if (!m) next
        ok = ($1 == "pass"); if (/ quick /) exit }
      END { exit !ok }' "$TMP/pfr" || printf ' %s' "$p"
  done
}

wanted_ports() {
  # $TMP/pnote: the ports among them that need an explanation. $TMP/pside: services for side_ports
  local p ports rc
  echo "$CATALOG" > "$TMP/cat2"
  : > "$TMP/pnote"; : > "$TMP/pside"
  while IFS='|' read -r _ rc ports <&3; do
    svc_exists "$rc" && critical "$rc" || continue
    if [ "$rc" = sshd ]; then
      ssh_ports
    else
      for p in $ports; do echo "$p"; done
      for p in $(listen_ports "$rc"); do
        in_list "$p" "$ports" || { echo "$p"; echo "$p: $rc listens there" >> "$TMP/pnote"; }
      done
      case $rc in ftpd|vsftpd|proftpd|pure-ftpd|mountd) if svc_on "$rc" || svc_running "$rc"; then echo "$rc" >> "$TMP/pside"; fi ;; esac
    fi
  done 3< "$TMP/cat2"
  for p in $EXTRA_PORTS; do norm_port "$p"; done
  for p in $(own_ports); do echo "$p"; echo "$p: one of your own critical programs" >> "$TMP/pnote"; done
  if critical jail; then
    for p in $(jail_ports); do echo "$p"; echo "$p: a program in a jail" >> "$TMP/pnote"; done
  fi
  # Never cut off the SSH session this script runs in
  if [ $IN_SSH -eq 1 ]; then ssh_ports; fi
  # Critical services that inetd starts have no start script of their own
  for p in $(inetd_needed); do
    awk -F'|' -v s="$p" '{n = split($1 " " $2, a, " "); for (i = 1; i <= n; i++) if (a[i] == s) {print $3; next}}' "$TMP/cat2" | tr ' ' '\n'
    case $p in ftp|ftpd) echo ftpd >> "$TMP/pside" ;; esac
  done
  for rc in $(sort -u "$TMP/pside"); do
    for p in $(side_ports "$rc"); do echo "$p"; echo "$p: $(case $rc in mountd) echo "NFS mounts" ;; *) echo "file transfers of $rc" ;; esac)" >> "$TMP/pnote"; done
  done
}

sec_firewall() {
  local closed hits keep miss note p pf_block pf_on pff ports
  banner "Firewall (pf)"
  ports=$(wanted_ports | grep -E '^[0-9:]+/(tcp|udp)$' | sort -u | tr '\n' ' ')
  note=$(sort -u "$TMP/pnote" | paste -s -d ';' - | sed 's/;/; /g')
  for p in $EXTRA_PORTS; do
    [ -n "$(norm_port "$p")" ] || finding WARN "EXTRA_PORTS: '$p' is not a port (examples: 8080  5353/udp  6000-6010/tcp). It is left out."
  done
  closed=$(closed_ports "$ports")
  if rc_yes firewall_enable && sysctl -n net.inet.ip.fw.enable > /dev/null 2>&1; then
    finding INFO "ipfw is in use instead of pf. Rules (check them by hand):"
    ipfw list 2>/dev/null | show
    # The first rule that matches wins
    if ipfw list 2>/dev/null | awk '/ deny (ip|all) from any to any$/ {exit} / allow (ip|all) from any to any$/ {f = 1; exit} END {exit !f}'; then
      finding HIGH "ipfw lets everything in."
      if is_router || [ -n "$(rc_val ipfw firewall_script | grep -vx /etc/rc.firewall)" ] || [ -f "$(rc_val ipfw firewall_type)" ]; then
        finding WARN "Its rules are special here (a router, or a rule file of its own), so nothing is offered. Edit them by hand."
        return 0
      fi
      [ -n "$closed" ] && finding WARN "These programs listen now and could not be reached any more: $closed(add needed ones to EXTRA_PORTS)"
      if ask "Use FreeBSD's ruleset 'workstation' for ipfw, and open these ports: ${ports:-none}${note:+ ($note)}?" risky; then
        rc_set firewall_type workstation
        rc_set firewall_myservices "$(printf '%s' "${ports% }" | tr ':' '-')"
        rc_set firewall_allowservices any
        try service ipfw restart
        ipfw list 2>/dev/null | awk '/ deny (ip|all) from any to any/ {exit} / allow (ip|all) from any to any$/ {f = 1; exit} END {exit !f}' && EDIT_ERR=1
        for p in $ports; do case $p in *:*) ;; *) ipfw list 2>/dev/null | grep -qE "allow ${p#*/} from any to me .*${p%/*}( |\$)" || EDIT_ERR=1 ;; esac; done
        finding FIXED "ipfw blocks incoming traffic. Open ports: ${ports:-none}"
      fi
    fi
    return 0
  fi
  pff=$(rc_val pf pf_rules); pff=${pff:-/etc/pf.conf}
  [ "$pff" = /etc/pf.conf ] || finding WARN "pf reads its rules from $pff (pf_rules in rc.conf)."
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
  if [ $pf_on -eq 1 ] && [ $pf_block -eq 1 ] && rc_yes pf_enable; then
    finding INFO "pf is on and blocks by default. Rules that let traffic in:"
    pfctl -s rules 2>/dev/null | grep -E '^pass in|^pass all|^pass quick' | show
    miss=$(pf_misses "$ports")
    [ -z "$miss" ] || finding HIGH "pf does not open ports that your critical services or EXTRA_PORTS need:$miss"
    # After a reboot the file counts
    if ! pfctl -nf "$pff" > /dev/null 2>&1; then
      finding HIGH "pf cannot read $pff, so there is no firewall after a reboot: $(pfctl -nf "$pff" 2>&1 | head -n 1)"
      miss='file'
    elif [ -z "$miss" ]; then
      miss=$(pf_misses "$ports" "$pff")
      [ -z "$miss" ] || finding HIGH "After a reboot pf does not open ports that your critical services or EXTRA_PORTS need ($pff):$miss"
      if ! pfctl -P -nvf "$pff" 2>/dev/null | grep -qE '^block (drop |return )?(in |log )*(all|in all|log all)'; then
        finding HIGH "After a reboot pf does not block incoming traffic any more: $pff has other rules than those in force."
        miss='file'
      fi
    fi
    [ -n "$miss" ] || return 0
  fi
  [ $pf_on -eq 1 ] || finding HIGH "No firewall is running."
  [ $pf_on -eq 1 ] && [ $pf_block -eq 0 ] && finding HIGH "pf is on but does not block incoming traffic by default."
  if [ $IN_SSH -eq 0 ] && ! critical sshd && svc_running sshd; then
    finding WARN "sshd is running but is not in your critical services: the firewall would close it."
  fi
  if is_router && ! critical jail; then
    finding WARN "This machine is a router (your critical services say so): simple rules would cut off the networks behind it. Write $pff by hand: block in all, pass from the inner network, pass in the ports $ports"
    return 0
  fi
  keep=""
  if [ -s "$pff" ]; then
    # Redirections, address translation and tables of jails and other programs go on working
    awk '{ while (sub(/\\[ \t]*$/, "") && (getline x) > 0) $0 = $0 x; print }' "$pff" |
      grep -E '^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*[[:space:]]*=|table[[:space:]]|(no[[:space:]]+)?(nat|rdr|binat)([[:space:]]|-anchor)|anchor[[:space:]]|load[[:space:]]+anchor)' > "$TMP/pfold"
    keep=$(grep -cE '^[[:space:]]*(table|(no[[:space:]]+)?(nat|rdr|binat)|anchor|load)' "$TMP/pfold")
    [ "$keep" -gt 0 ] || { keep=""; : > "$TMP/pfold"; }
    finding WARN "$pff already exists. It would be replaced (a copy is kept)${keep:+; its $keep redirections, translations, tables and anchors stay}."
  else
    : > "$TMP/pfold"
  fi
  [ -n "$closed" ] && finding WARN "These programs listen now and could not be reached any more: $closed(add needed ones to EXTRA_PORTS)"
  # shellcheck disable=SC2046
  if ask "Turn on pf: block incoming, allow outgoing, and open these ports: ${ports:-none}${note:+ ($note)}?" risky firewall $(for p in $closed; do case $p in */*) echo "${p%/*}"; getent services "$p" | awk '{$2 = ""; print}' ;; *) p=${p#(}; p=${p%)}; echo "$p"; echo "${p%d}" ;; esac; done | tr ' ' '\n' | grep -E '..' | sort -u); then
    {
      echo '# Written by ccp-freebsd.sh'
      grep -E '^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*[[:space:]]*=|table[[:space:]])' "$TMP/pfold"
      if [ -n "$(ifconfig -g lo 2>/dev/null | grep -v '^lo0$')" ]; then echo 'set skip on lo'; else echo 'set skip on lo0'; fi
      echo 'set block-policy drop'
      echo 'scrub in all'
      grep -E '^[[:space:]]*(no[[:space:]]+)?(nat|rdr|binat)' "$TMP/pfold"
      echo 'block in log all'
      echo 'pass out all keep state'
      echo 'pass in inet proto icmp all icmp-type { echoreq, unreach }'
      echo 'pass in inet6 proto icmp6 all'
      echo 'pass in proto udp from any port 67 to any port 68'
      # What a redirection sends to a jail
      grep -E '^[[:space:]]*rdr[[:space:]]' "$TMP/pfold" | grep -vE '^[[:space:]]*rdr[[:space:]]+pass' |
        sed -nE 's/.*proto[[:space:]]+(tcp|udp)[[:space:]].*->[[:space:]]*([^[:space:]]+)([[:space:]]+port[[:space:]]+([^[:space:]]+))?.*/pass in proto \1 to \2 port \4 keep state/p' | sed 's/ port  keep/ keep/'
      grep -E '^[[:space:]]*(anchor|load)[[:space:]]' "$TMP/pfold"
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
    for p in $(sort -u "$TMP/pside"); do side_ports "$p" set > "$TMP/side"; grep 'CRITICAL' "$TMP/side"; done
    if [ $pf_on -eq 1 ]; then printf 'PF\ton\n' >> "$MANIFEST"; else printf 'PF\toff\n' >> "$MANIFEST"; fi
    created "$pff"
    put "$TMP/pf" "$pff"
    chmod 644 "$pff"
    rc_set pf_enable YES
    rc_set pflog_enable YES
    if [ $pf_on -eq 1 ]; then try pfctl -f "$pff"; else try pfctl -ef "$pff"; fi
    service pflog status > /dev/null 2>&1 || service pflog start > /dev/null 2>&1
    pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || EDIT_ERR=1
    pfctl -s rules 2>/dev/null | grep -q '^block drop in log all' || EDIT_ERR=1
    finding FIXED "pf is on. Open ports: ${ports:-none}"
  fi
}

# -----------------------------------------------------------------------------
# 6. SSH
# -----------------------------------------------------------------------------
ssh_ok() {
  # ssh_ok KEY VALUE WANTED: for these four a smaller number is stricter (0 = no limit)
  [ "$(lower "$2")" = "$(lower "$3")" ] && return 0
  case $1 in
    MaxAuthTries|LoginGraceTime|ClientAliveInterval|ClientAliveCountMax) [ "$2" -gt 0 ] 2>/dev/null && [ "$2" -le "$3" ] ;;
    *) return 1 ;;
  esac
}

ssh_denied() {
  # ssh_denied USER: do AllowUsers, AllowGroups or DenyUsers in $TMP/sshT keep this user out?
  local g ok p
  set -f
  for p in $(awk '$1 == "denyusers" {print $2}' "$TMP/sshT"); do
    # shellcheck disable=SC2254
    case $1 in $p) set +f; return 0 ;; esac
  done
  ok=1
  if grep -q '^allowusers ' "$TMP/sshT"; then
    ok=0
    for p in $(awk '$1 == "allowusers" {print $2}' "$TMP/sshT"); do
      # shellcheck disable=SC2254
      case $1 in ${p%%@*}) ok=1 ;; esac
    done
  fi
  if [ $ok -eq 1 ] && grep -q '^allowgroups ' "$TMP/sshT"; then
    ok=0
    for p in $(awk '$1 == "allowgroups" {print $2}' "$TMP/sshT"); do
      # shellcheck disable=SC2254
      for g in $(id -Gn "$1" 2>/dev/null); do case $g in $p) ok=1 ;; esac; done
    done
  fi
  set +f
  [ $ok -eq 0 ]
}

sec_ssh() {
  local cmd conf cur flags k keep m other out u v want
  banner "SSH server"
  conf=/etc/ssh/sshd_config
  # rc.conf can add options, and they win over the file
  flags=$(sshd_opts)
  m=$(printf '%s' "$flags" | sed -nE 's/(^|.*[[:space:]])-f[[:space:]]*([^[:space:]]+).*/\2/p')
  if [ -n "$m" ] && [ -f "$m" ]; then conf=$m; finding WARN "sshd reads $conf instead of /etc/ssh/sshd_config (sshd_flags in rc.conf)."; fi
  [ -f "$conf" ] || return 0
  unlock_file "$conf"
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
PermitTunnel no
GatewayPorts no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE'
  echo "$want" > "$TMP/want"
  # Somebody works through a tunnel, or shows windows of this machine on another one
  for m in 'AllowTcpForwarding:tunnel:tunnels:tunneling:port forwarding:jump host:jump server' 'X11Forwarding:x11:graphical programs over ssh' 'AllowAgentForwarding:agent forwarding'; do
    IFS=:
    # shellcheck disable=SC2086
    set -- $m
    IFS=" $TAB$NL"; k=$1; shift
    cur=$(readme_says "$@")
    [ -n "$cur" ] || continue
    finding WARN "$k is not switched off, because the README says:"
    printf '%s\n' "$cur" | show
    sed -i '' "/^$k /d" "$TMP/want"
  done
  # shellcheck disable=SC2086
  sshd -T $flags > "$TMP/sshT" 2> "$TMP/sshE" || finding CRITICAL "sshd does not accept its own configuration: $(head -n 1 "$TMP/sshE")"

  out=""; keep=""
  for m in $flags; do
    case $m in
      -o*) k=${m#-o}; v=$(awk -v k="$(lower "${k%%=*}")" 'tolower($1) == k {print $1; exit}' "$TMP/want")
           if [ -n "$v" ] && ! ssh_ok "$v" "${k#*=}" "$(awk -v k="$v" '$1 == k {print $2}' "$TMP/want")"; then out="$out $m"; continue; fi ;;
    esac
    keep="$keep $m"
  done
  if [ -n "$out" ]; then
    finding HIGH "sshd_flags in rc.conf overrides $conf with unsafe settings:$out"
    if ask "Remove only these from sshd_flags and restart sshd (open sessions stay)?" risky; then
      rc_set sshd_flags "${keep# }"
      flags=$(sshd_opts)
      # shellcheck disable=SC2086
      if sshd -t $flags > /dev/null 2>&1; then
        if svc_running sshd; then try service sshd restart; sleep 1; svc_running sshd || EDIT_ERR=1; fi
      else EDIT_ERR=1; fi
      finding FIXED "sshd_flags is now '${keep# }'."
      # shellcheck disable=SC2086
      sshd -T $flags > "$TMP/sshT" 2>/dev/null
    fi
  fi
  cmd=$(awk '$1 == "authorizedkeyscommand" && $2 != "none" {$1 = ""; print}' "$TMP/sshT")
  [ -n "$cmd" ] && finding HIGH "A program decides which SSH keys may log in (AuthorizedKeysCommand):$cmd"
  m=$(awk '$1 == "authorizedkeysfile" {for (i = 2; i <= NF; i++) if ($i !~ /^(%h\/)?\.ssh\/authorized_keys2?$/) print $i}' "$TMP/sshT" | tr '\n' ' ')
  [ -n "$m" ] && finding HIGH "SSH also reads keys from an unusual place (AuthorizedKeysFile): $m"
  m=""; k=1            # 0 = there are authorized admins, but SSH lets none of them in
  for u in $AUTHORIZED_ADMINS; do if pw usershow "$u" > /dev/null 2>&1 && ssh_denied "$u"; then k=0; fi; done
  for u in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
    pw usershow "$u" > /dev/null 2>&1 || continue
    if ssh_denied "$u"; then m="$m $u"; elif in_list "$u" "$AUTHORIZED_ADMINS"; then k=1; fi
  done
  [ -n "$m" ] && finding WARN "AllowUsers, AllowGroups or DenyUsers keeps these authorized people out of SSH:$m"
  if [ $k -eq 0 ]; then
    finding HIGH "No authorized admin can log in over SSH, so PermitRootLogin is left as it is (root may be the only way in)."
    sed -i '' '/^PermitRootLogin /d' "$TMP/want"
  fi
  other=""
  while read -r k v <&3; do
    cur=$(awk -v k="$(lower "$k")" '$1 == k {print $2; exit}' "$TMP/sshT")
    [ -n "$cur" ] || continue
    ssh_ok "$k" "$cur" "$v" && continue
    case $k:$cur in
      PermitRootLogin:yes) finding HIGH "SSH lets root log in with a password." ;;
      PermitEmptyPasswords:*|HostbasedAuthentication:*|PermitUserEnvironment:*|StrictModes:*|IgnoreRhosts:*) finding HIGH "Insecure SSH setting: $k $cur (should be $v)" ;;
      *) other="$other $k=$cur" ;;
    esac
  done 3< "$TMP/want"
  [ -n "$other" ] && finding WARN "SSH settings that could be stricter:$other"
  m=$(awk -F'[ \t=]+' '{sub(/^[ \t]+/, "")} tolower($1) == "match" {b = 1; next} b && tolower($1) ~ /^(permitrootlogin|permitemptypasswords)$/ && tolower($2) == "yes" {print $1 " " $2}' "$conf" | tr '\n' ';')
  [ -n "$m" ] && finding HIGH "A Match block overrides the safe settings (edit $conf by hand): $m"

  if [ "$ME" = root ] && [ $IN_SSH -eq 1 ]; then
    finding WARN "You are logged in as root through SSH. After this change only other users can log in: make sure an admin account works first."
  fi
  if ask "Harden $conf? Keep this session open and test a new login afterwards!" risky; then
    backup "$conf"
    cp "$conf" "$TMP/sshd_config"
    cp "$conf" "$TMP/sshd_orig"
    while read -r k v <&3; do
      # a value that is already stricter stays
      cur=$(awk -v k="$(lower "$k")" '$1 == k {print $2; exit}' "$TMP/sshT")
      [ -n "$cur" ] && ssh_ok "$k" "$cur" "$v" && v=$cur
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
    if sshd -t -f "$TMP/sshd_config" > "$TMP/sshE" 2>&1; then
      put "$TMP/sshd_config" "$conf"
      # shellcheck disable=SC2086
      sshd -T $flags > "$TMP/sshT" 2>/dev/null
      other=""
      while read -r k v <&3; do
        cur=$(awk -v k="$(lower "$k")" '$1 == k {print $2; exit}' "$TMP/sshT")
        [ -z "$cur" ] || ssh_ok "$k" "$cur" "$v" || other="$other $k=$cur"
      done 3< "$TMP/want"
      if [ -n "$other" ]; then
        finding HIGH "Something else sets these before $conf does (look at its Include lines and at sshd_flags in rc.conf):$other"
        EDIT_ERR=1
      fi
      if svc_running sshd; then try service sshd reload; fi
      finding FIXED "Hardened $conf (checked with sshd -t)."
    else
      finding WARN "sshd rejected the new settings, so nothing was changed: $(head -n 1 "$TMP/sshE")"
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
  local f hits names need opts rc var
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
        if [ "$rc" = jail ] && svc_exists ezjail && svc_on ezjail; then finding INFO "The jails are started by ezjail."; continue; fi
        svc_on "$rc" || [ "$rc" = sshd ] || { finding INFO "$rc matches your critical services but is not enabled (start it with: sysrc $(rcvar_of "$rc")=YES; service $rc start)."; continue; }
        finding WARN "Critical service $rc is not running or does not start at boot."
        if ask "Enable and start $rc?"; then
          var=$(rcvar_of "$rc")
          [ -n "$var" ] && rc_set "$var" YES
          try service "$rc" start
          sleep 1                           # some programs start and stop again at once
          svc_running "$rc" || EDIT_ERR=1
          finding FIXED "$rc is on."
        fi
      fi
      continue
    fi
    case $rc in sshd|syslogd) continue ;; esac        # handled in the ssh section and below
    if [ "$rc" = inetd ] && [ -n "$need" ]; then finding INFO "inetd stays on: it starts $need"; continue; fi
    if svc_on "$rc" || svc_running "$rc"; then
      finding HIGH "$rc is on but is not in your list of critical services (known as: $names)."
      if [ $SERVICES_KNOWN -eq 0 ]; then continue; fi
      # shellcheck disable=SC2086
      if ask "Stop and disable $rc?" risky $rc $names; then
        svc_off "$rc"
        finding FIXED "$rc is off."
      fi
    fi
  done 3< "$TMP/cat3"

  [ $SERVICES_KNOWN -eq 1 ] || finding WARN "CRITICAL_SERVICES is empty, so no service is offered to be stopped. Fill it in, or write none if the README names no service."
  for rc in $(own_services); do
    if own_running "$rc" && svc_on "$rc"; then finding INFO "Critical service $rc is on."; continue; fi
    finding WARN "Critical service $rc is not running or does not start at boot (or its start script cannot say so)."
    if ask "Enable and start $rc?" risky "$rc"; then
      var=$(rcvar_of "$rc")
      [ -n "$var" ] && rc_set "$var" YES
      own_running "$rc" || try service "$rc" start
      sleep 1
      own_running "$rc" || EDIT_ERR=1
      finding FIXED "$rc is on."
    fi
  done
  # Other programs that start with the machine: a person has to compare them with the README
  hits=""
  for f in $(service -e 2>/dev/null); do
    rc=${f##*/}
    in_catalog "$rc" && continue
    in_list "$rc" "$(own_services)" && continue
    case $f in /etc/rc.d/*) case " $BASE_ON " in *" $rc "*) continue ;; esac ;; esac
    hits="$hits $rc"
  done
  [ -n "$hits" ] && finding WARN "These also start with the machine. Compare them with your README (off: service NAME onestop; sysrc NAME_enable=NO):$hits"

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
  # (jails have their own syslogd: "-j 0" is this machine itself)
  if sockstat -46l -j 0 2>/dev/null | grep -qE 'syslogd.*:514'; then
    if critical syslogd; then finding INFO "syslogd accepts log messages from the network, because syslog is a critical service."
    else
      finding WARN "syslogd accepts log messages from the network (port 514, FreeBSD's default)."
      # Somebody who allowed certain senders (-a) wanted a log server. The other settings stay
      opts=$(rc_val syslogd syslogd_flags)
      if ask "Close it (syslogd only logs for this machine)?" "$(case " $opts" in *' -a'*) echo risky ;; esac)" syslog "log server" "log host" 514; then
        rc_set syslogd_flags "-ss$(printf ' %s ' "$opts" | sed -E 's/ -a *[^ ]+//g; s/ -s+ / /g; s/ -b *[^ ]+//g; s/ +$//')"
        try service syslogd restart
        sleep 1
        sockstat -46l -j 0 | grep -qE 'syslogd.*:514' && EDIT_ERR=1
        svc_running syslogd || EDIT_ERR=1
        finding FIXED "syslogd only logs for this machine."
      fi
    fi
  fi
}

# -----------------------------------------------------------------------------
# 8. Settings of the services themselves
# -----------------------------------------------------------------------------
app_on() { svc_exists "$1" && { svc_on "$1" || svc_running "$1"; }; }

sec_apps() {
  local bad d f hits k rx v
  banner "Settings of web, file and database servers"

  f=/usr/local/etc/vsftpd.conf
  if [ -f $f ] && app_on vsftpd; then
    bad=""
    for k in anonymous_enable anon_upload_enable anon_mkdir_write_enable anon_other_write_enable; do
      v=$(awk -F= -v k=$k '$1 == k {v = toupper($2)} END {print v}' $f)
      [ -z "$v" ] && [ $k = anonymous_enable ] && v=YES         # vsftpd's own default
      case $v in YES*|TRUE*|1*) bad="$bad $k" ;; esac
    done
    v=""
    for k in $bad; do [ "$k" = anonymous_enable ] || v="$v $k"; done
    if [ -n "$v" ]; then
      finding HIGH "Everybody can put files on the FTP server without a password:$v"
      if ask "Stop uploads without a password in $f (downloads stay as they are)?" risky upload uploads; then
        cp $f "$TMP/prev"
        for k in $v; do set_kv $f "$k" = NO; done
        new_config vsftpd $f restart
        finding FIXED "Nobody can upload without a password."
      fi
    fi
    case " $bad " in *' anonymous_enable '*) bad=" anonymous_enable" ;; *) bad="" ;; esac
    if [ -n "$bad" ]; then
      finding HIGH "vsftpd lets people in without a password:$bad"
      if ask "Turn that off in $f (no if the README wants anonymous FTP)?" risky anonymous ftp; then
        cp $f "$TMP/prev"
        for k in $bad; do set_kv $f "$k" = NO; done
        new_config vsftpd $f restart
        finding FIXED "vsftpd asks everybody for a password."
      fi
    fi
  fi
  if { app_on ftpd || in_list ftp "$(inetd_needed)"; } && id ftp > /dev/null 2>&1; then
    finding WARN "The FTP server of FreeBSD allows anonymous logins because the account 'ftp' exists (pw userdel ftp, unless the README wants it)."
  fi

  f=/usr/local/etc/smb4.conf
  if [ -f $f ] && app_on samba_server; then
    # testparm shows what is really in force, also from included files
    rx='^[[:space:]]*((guest ok|guest only|public|null passwords|lanman auth)[[:space:]]*=[[:space:]]*(yes|true|1)|map to guest[[:space:]]*=[[:space:]]*bad|((server|client) )?min protocol[[:space:]]*=[[:space:]]*(nt1|lanman|core)|(guest account|force user)[[:space:]]*=[[:space:]]*root)'
    hits=$(testparm -s $f 2>/dev/null | grep -iE "$rx")
    if [ -n "$hits" ]; then
      finding HIGH "Unsafe Samba settings (guests without a password, old protocols or root rights):"
      printf '%s\n' "$hits" | show
      if ask "Comment these out in $f (no if the README wants guest access)?" risky guest guests anonymous public samba; then
        cp $f "$TMP/prev"
        comment_hits $f "$(grep -inE "$rx" $f)"
        if testparm -s $f > /dev/null 2>&1; then new_config samba_server $f reload; else put "$TMP/prev" $f; EDIT_ERR=1; fi
        testparm -s $f 2>/dev/null | grep -qiE "$rx" && EDIT_ERR=1
        finding FIXED "Samba uses its safe defaults for these settings."
      fi
    fi
  fi

  d=/usr/local/etc/apache24; f=$d/httpd.conf
  if [ -f $f ] && app_on apache24; then
    apache_files > "$TMP/apf"
    rx='^[[:space:]]*[Oo]ptions[[:space:]](.*[[:space:]])?[+]?([Ii]ndexes|[Aa][Ll][Ll])([[:space:]]|$)'
    while IFS= read -r k <&3; do
      hits=$(active_hits "$rx" "$k")
      [ -n "$hits" ] || continue
      finding HIGH "Apache shows the content of folders to visitors ($k):"
      printf '%s\n' "$hits" | show
      if ask "Take 'Indexes' out of these lines (no if the README wants file listings)?" risky listing listings "directory index" indexes; then
        cp "$k" "$TMP/prev"
        # "All" is these four together
        sed -E -e '/^[[:space:]]*[Oo]ptions[[:space:]]/ { s/[[:space:]][+]?[Aa][Ll][Ll]([[:space:]]|$)/ Includes ExecCGI FollowSymLinks\1/; s/[+][Ii]ndexes/-Indexes/g; s/[[:space:]][Ii]ndexes([[:space:]]|$)/\1/g; s/^([[:space:]]*[Oo]ptions)[[:space:]]*$/\1 None/; }' "$k" > "$TMP/ap"
        put "$TMP/ap" "$k"
        apache_test "$k"
        [ -z "$(active_hits "$rx" "$k")" ] || EDIT_ERR=1
        finding FIXED "Apache no longer lists folders ($k)."
      fi
    done 3< "$TMP/apf"
    bad=$(apache_talks)
    if [ -n "$bad" ]; then
      finding WARN "Apache tells visitors its version or answers TRACE requests:$bad"
      if ask "Set ServerTokens Prod, ServerSignature Off and TraceEnable Off in Apache's files?"; then
        # A later file wins, so every line there is counts; what is set nowhere goes into the main file
        while IFS= read -r k <&3; do
          cp "$k" "$TMP/prev"
          for v in 'ServerTokens Prod' 'ServerSignature Off' 'TraceEnable Off'; do
            if [ "$k" = "$f" ] || [ -n "$(active_hits "^[[:space:]]*${v% *}[[:space:]]" "$k")" ]; then
              V=${v% *} L=$v awk 'BEGIN {k = tolower(ENVIRON["V"])} tolower($1) == k {match($0, /^[ \t]*/); print substr($0, 1, RLENGTH) ENVIRON["L"]; next} {print}' "$k" > "$TMP/ap" && put "$TMP/ap" "$k"
              [ "$k" = "$f" ] && [ -z "$(active_hits "^[[:space:]]*${v% *}[[:space:]]" "$k")" ] && add_line "$k" "$v"
            fi
          done
          cmp -s "$TMP/prev" "$k" || apache_test "$k"
        done 3< "$TMP/apf"
        [ -z "$(apache_talks)" ] || EDIT_ERR=1
        finding FIXED "Apache hides its version and ignores TRACE."
      fi
    fi
    # shellcheck disable=SC2046
    hits=$(grep -nEi '^[[:space:]]*SetHandler[[:space:]]+"?server-(status|info)' $(cat "$TMP/apf") 2>/dev/null)
    [ -n "$hits" ] && { finding WARN "Apache has pages about itself. Only this machine should see them ('Require local'):"; printf '%s\n' "$hits" | show; }
  fi

  d=/usr/local/etc/nginx
  if [ -d $d ] && app_on nginx; then
    # shellcheck disable=SC2046
    grep -lE '^[^#]*autoindex[[:space:]]+on[[:space:]]*;' /dev/null $(nginx_files) 2>/dev/null > "$TMP/ngx"
    while IFS= read -r k <&3; do
      finding HIGH "nginx shows the content of folders to visitors (autoindex on): $k"
      if ask "Turn autoindex off there (no if the README wants file listings)?" risky listing listings autoindex "directory index"; then
        cp "$k" "$TMP/prev"
        sed -E '/^[[:space:]]*#/! s/autoindex[[:space:]]+on[[:space:]]*;/autoindex off;/g' "$k" > "$TMP/ng" && put "$TMP/ng" "$k"
        if nginx -t > /dev/null 2>&1; then new_config nginx "$k" reload; else put "$TMP/prev" "$k"; EDIT_ERR=1; fi
        finding FIXED "nginx no longer lists folders ($k)."
      fi
    done 3< "$TMP/ngx"
    hits=$(active_hits '^[[:space:]]*user[[:space:]]+root' $d/nginx.conf)
    [ -n "$hits" ] && finding HIGH "nginx runs as root (use 'user www;' in $d/nginx.conf)."
    if ! nginx -T 2>/dev/null | grep -qE '^[^#]*server_tokens[[:space:]]+off'; then
      finding WARN "nginx tells visitors its version."
      if ask "Set server_tokens off in $d/nginx.conf?"; then
        cp $d/nginx.conf "$TMP/prev"
        sed -E '/^[[:space:]]*#/! s/server_tokens[[:space:]]+(on|build)[[:space:]]*;/server_tokens off;/' $d/nginx.conf > "$TMP/ng"
        grep -qE '^[^#]*server_tokens' "$TMP/ng" || awk '{print} !d && /^[ \t]*http[ \t]*\{[ \t]*$/ {print "    server_tokens off;"; d = 1}' $d/nginx.conf > "$TMP/ng"
        put "$TMP/ng" $d/nginx.conf
        if nginx -t > /dev/null 2>&1; then new_config nginx $d/nginx.conf reload; else put "$TMP/prev" $d/nginx.conf; EDIT_ERR=1; fi
        nginx -T 2>/dev/null | grep -qE '^[^#]*server_tokens[[:space:]]+off' || EDIT_ERR=1
        finding FIXED "nginx hides its version."
      fi
    fi
  fi

  f=/usr/local/etc/php.ini
  if [ -f $f ]; then
    bad=""
    for k in expose_php display_errors allow_url_include; do
      v=$(awk -F= -v k=$k '{n = $1; gsub(/[ \t]/, "", n)} n == k {v = tolower($2); gsub(/[ \t"]|;.*/, "", v)} END {print v}' $f)
      [ -z "$v" ] && [ $k != allow_url_include ] && v=on        # PHP's own defaults
      case $v in on|1|yes|true|stdout) bad="$bad $k" ;; esac
    done
    if [ -n "$bad" ]; then
      finding WARN "PHP shows too much or runs code from other servers ($f):$bad"
      if ask "Set these to Off? (PHP reads them when the web server or php_fpm restarts)"; then
        for k in $bad; do set_kv $f "$k" ' = ' Off; done
        finding FIXED "Set to Off in $f:$bad"
      fi
    fi
  fi

  # Databases: only reported, because a wrong change locks the applications out
  for f in /usr/local/etc/mysql/my.cnf /usr/local/etc/mysql/conf.d/*.cnf /usr/local/etc/my.cnf /var/db/mysql/my.cnf /etc/my.cnf; do
    [ -f "$f" ] || continue
    [ -n "$(active_hits '^[[:space:]]*skip[-_]grant[-_]tables' "$f")" ] && finding CRITICAL "MySQL lets everybody in without a password: remove skip-grant-tables from $f, restart, then check the password of root."
    hits=$(active_hits '^[[:space:]]*bind[-_]address[[:space:]]*=[[:space:]]*(0\.0\.0\.0|\*|::)' "$f")
    [ -n "$hits" ] && app_on mysql-server && finding WARN "MySQL listens on every address ($f): bind-address = 127.0.0.1 is enough unless other computers use it."
  done
  for f in /var/db/postgres/data*/pg_hba.conf; do
    [ -f "$f" ] && app_on postgresql || continue
    hits=$(active_hits '[[:space:]]trust[[:space:]]*$' "$f")
    [ -n "$hits" ] && { finding HIGH "PostgreSQL lets people in without a password ($f). Give every role a password first, then write scram-sha-256 instead of trust (peer on 'local' lines):"; printf '%s\n' "$hits" | show; }
  done
  f=/usr/local/etc/redis.conf
  if [ -f $f ] && app_on redis && ! grep -qE '^[[:space:]]*requirepass[[:space:]]+[^[:space:]]' $f && grep -qE '^[[:space:]]*protected-mode[[:space:]]+no' $f; then
    finding HIGH "Redis answers everybody without a password: set requirepass and 'protected-mode yes' in $f."
  fi
  hits=$(active_hits '[-]maproot=(root|0)([^0-9]|$)' /etc/exports)
  [ -n "$hits" ] && { finding HIGH "NFS clients keep their root rights here (-maproot=root in /etc/exports):"; printf '%s\n' "$hits" | show; }
  hits=$(zfs get -H -s local -o name,value sharenfs 2>/dev/null | grep -vE '[[:space:]]off$')
  [ -n "$hits" ] && { finding WARN "ZFS shares these over NFS (off: zfs set sharenfs=off NAME). A share with -maproot=root gives clients root rights:"; printf '%s\n' "$hits" | show; }
}

apache_talks() {
  # What the running Apache tells visitors (or its files, if it does not run)
  local bad port v
  bad=""
  port=$(listen_ports apache24 | head -n 1); port=${port%/tcp}
  if [ -n "$port" ]; then
    v=$(printf 'HEAD / HTTP/1.0\r\n\r\n' | nc -w 3 "$(web_host "$port")" "$port" 2>/dev/null | tr -d '\r' | sed -n 's/^Server: *//p')
    case $v in */*|*'('*) bad="$bad Server=$v" ;; esac
    printf 'TRACE / HTTP/1.0\r\nX-Test: ccp\r\n\r\n' | nc -w 3 "$(web_host "$port")" "$port" 2>/dev/null | grep -q '^X-Test: ccp' && bad="$bad TRACE"
  fi
  if [ -z "$port" ] || [ -z "$v" ]; then
    # shellcheck disable=SC2046
    v=$(awk 'tolower($1) == "servertokens" {v = tolower($2)} END {print v}' $(apache_files) 2>/dev/null)
    case $v in prod*) ;; *) bad="$bad ServerTokens=${v:-full}" ;; esac
    # shellcheck disable=SC2046
    v=$(awk 'tolower($1) == "traceenable" {v = tolower($2)} END {print v}' $(apache_files) 2>/dev/null)
    [ "$v" = off ] || bad="$bad TraceEnable=${v:-on}"
  fi
  printf '%s' "$bad"
}

web_host() {
  # The address on which something listens on this port
  sockstat -4lq 2>/dev/null | awk -v p=":$1" 'substr($6, length($6) - length(p) + 1) == p {sub(/:[0-9]+$/, "", $6); print ($6 == "*" ? "127.0.0.1" : $6); f = 1; exit} END {if (!f) print "127.0.0.1"}'
}

apache_test() {
  # apache_test FILE: use the edited FILE, or put $TMP/prev back if Apache does not accept it
  if apachectl -t > /dev/null 2>&1; then new_config apache24 "$1" graceful; else put "$TMP/prev" "$1"; EDIT_ERR=1; fi
}

# -----------------------------------------------------------------------------
# 9. Kernel
# -----------------------------------------------------------------------------
sec_kernel() {
  local cur diff f file gw hits k n v wrong
  banner "Kernel settings"
  unlock_file /etc/sysctl.conf
  gw=""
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
vfs.usermount 0
kern.elf64.nxstack 1
kern.elf32.nxstack 1
EOF
  if ! is_router; then
    # rc.conf turns it on again whenever the network restarts
    for k in gateway_enable ipv6_gateway_enable; do rc_yes $k && gw="$gw $k"; done
    if [ -n "$gw" ] || [ "$(sysctl -n net.inet.ip.forwarding)" != 0 ] || [ "$(sysctl -n net.inet6.ip6.forwarding 2>/dev/null || echo 0)" != 0 ]; then
      finding HIGH "This machine passes packets on like a router${gw:+ ($(printf '%s' "${gw# }" | tr ' ' ',') in rc.conf)}."
      if ask "Turn that off (no if jails, a VPN or another network need it)?" risky router routing gateway forward forwards forwarding nat vpn jail jails; then
        for k in $gw; do rc_set "$k" NO; done
        for k in net.inet.ip.forwarding net.inet6.ip6.forwarding; do
          sysctl -n $k > /dev/null 2>&1 || continue
          set_kv /etc/sysctl.conf $k = 0
          printf 'SYSCTL\t%s\t%s\n' $k "$(sysctl -n $k)" >> "$MANIFEST"
          sysctl $k=0 > /dev/null 2>&1
          [ "$(sysctl -n $k)" = 0 ] || EDIT_ERR=1
        done
        finding FIXED "This machine passes nothing on any more."
      fi
    else
      printf 'net.inet.ip.forwarding 0\nnet.inet6.ip6.forwarding 0\n' >> "$TMP/sysctl"
    fi
  fi
  diff=""; n=0
  : > "$TMP/sysskip"
  while read -r k v <&3; do
    cur=$(sysctl -n "$k" 2>/dev/null) || continue
    file=$(awk -F= -v k="$k" '{gsub(/[ \t]/, "", $1)} $1 == k {gsub(/[ \t"]/, "", $2); print $2}' /etc/sysctl.conf /etc/sysctl.conf.local 2>/dev/null | tail -n 1)
    # here a higher number is stricter
    case $k in net.inet.tcp.blackhole|net.inet.udp.blackhole|security.bsd.stack_guard_page)
      [ "$cur" -gt "$v" ] 2>/dev/null && { [ -z "$file" ] || [ "$file" = "$cur" ]; } && { echo "$k" >> "$TMP/sysskip"; continue; } ;;
    esac
    # kern.randompid shows a random number once it is on
    [ "$k" = kern.randompid ] && [ "$cur" -gt 1 ] && cur=1
    if [ "$cur" != "$v" ] || { [ -n "$file" ] && [ "$file" != "$v" ]; }; then n=$((n + 1)); diff="$diff $k=$cur"; fi
  done 3< "$TMP/sysctl"
  # Two settings of FreeBSD's own hardening menu are not in sysctl.conf
  f=/boot/loader.conf
  if ! grep -qE '^[[:space:]]*security\.bsd\.allow_destructive_dtrace="?0' $f 2>/dev/null; then
    finding WARN "DTrace may change other programs (allow_destructive_dtrace is not 0)."
    if ask "Switch that off in $f (works after a reboot)?"; then set_kv $f security.bsd.allow_destructive_dtrace = '"0"'; finding FIXED "DTrace can only look, after the next reboot."; fi
  fi
  if grep -qE '^console[[:space:]].*[[:space:]]secure' /etc/ttys; then
    finding WARN "Whoever starts the machine in single-user mode is root without a password (console is 'secure' in /etc/ttys)."
    if ! has_password root; then finding INFO "Not offered: root has no password yet, so nobody could use single-user mode any more."
    elif ask "Ask for root's password there?" risky; then
      sed -E '/^console[[:space:]]/ s/([[:space:]])secure/\1insecure/' /etc/ttys > "$TMP/tty" && put "$TMP/tty" /etc/ttys
      grep -qE '^console[[:space:]].*[[:space:]]secure' /etc/ttys && EDIT_ERR=1
      finding FIXED "Single-user mode asks for root's password."
    fi
  fi
  hits=$(grep -hE '^[[:space:]]*security\.mac\.do|^[[:space:]]*mac_do_load|^[[:space:]]*kld_list=.*mac_do' /etc/sysctl.conf /etc/sysctl.conf.local /boot/loader.conf /etc/rc.conf 2>/dev/null)
  if [ -n "$hits" ] || [ -n "$(sysctl -n security.mac.do.rules 2>/dev/null)" ]; then
    finding CRITICAL "The kernel module mac_do lets people become root without a password (command mdo). Remove these settings, then reboot: $(printf '%s' "$hits" | tr '\n' ';') now in force: $(sysctl -n security.mac.do.rules 2>/dev/null)"
  fi
  [ "$n" -eq 0 ] && { finding INFO "All kernel settings are already hardened."; return 0; }
  finding WARN "$n kernel setting(s) could be stricter:$diff"
  if ask "Set them now and in /etc/sysctl.conf?"; then
    wrong=""
    while read -r k v <&3; do
      sysctl -n "$k" > /dev/null 2>&1 || continue
      grep -qxF "$k" "$TMP/sysskip" && continue
      # FreeBSD reads sysctl.conf.local after sysctl.conf, so a line there would win
      hits=$(active_hits "^[[:space:]]*$(printf '%s' "$k" | sed 's/\./[.]/g')[[:space:]]*=" /etc/sysctl.conf.local)
      [ -n "$hits" ] && comment_hits /etc/sysctl.conf.local "$hits"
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
# 10. Software
# -----------------------------------------------------------------------------
needed_exact() { case $(lower "$2") in "$(lower "$1")"|"$(lower "$1")"[0-9]*|"$(lower "$1")"-*|py[0-9]*-"$(lower "$1")") return 0 ;; esac; return 1; }

needed_package() {
  # Is this package in REQUIRED_SOFTWARE? "python" also means python311, "apache" also apache24
  local w
  for w in $REQUIRED_SOFTWARE; do needed_exact "$w" "$1" && return 0; done
  return 1
}

sec_software() {
  local also bad crit kind name need needs origin rc vuln
  banner "Installed software"
  if ! pkg_ready; then finding INFO "No packages are installed."; [ -z "$REQUIRED_SOFTWARE" ] || finding WARN "Required software is not installed: $REQUIRED_SOFTWARE"; return 0; fi
  pkg query '%n|%o' > "$TMP/pkgs"
  bad=""
  # The packages of the critical services, by the start script they own
  crit=""
  echo "$CATALOG" > "$TMP/cat5"
  while IFS='|' read -r _ rc _ <&3; do
    [ -e "/usr/local/etc/rc.d/$rc" ] && critical "$rc" || continue
    name=$(pkg_owner "/usr/local/etc/rc.d/$rc")
    [ -n "$name" ] && crit="$crit $(pkg query '%n' "$name")"
  done 3< "$TMP/cat5"
  while IFS='|' read -r name origin <&3; do
    in_list "$name" "$crit" && continue
    printf '%s' "$name" | grep -qE "$SCORING" && continue
    in_list "$name" "$(lower "$CRITICAL_SERVICES")" && continue
    if needed_package "$name"; then finding INFO "Kept: $name is in your REQUIRED_SOFTWARE."; continue; fi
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
    need=""
    for rc in $also; do in_list "$rc" "$crit" && need="$need $rc"; done
    if [ -n "$need" ]; then finding WARN "$name is not removed: your critical service needs it ($need )."; continue; fi
    for rc in $also; do needed_package "$rc" && need="$need $rc"; done
    if [ -n "$need" ]; then finding WARN "$name is not removed: your REQUIRED_SOFTWARE needs it ($need )."; continue; fi
    if ask "Remove $name${also:+ (this also removes: $also)}?" risky "$name" "${name%%-*}"; then
      try pkg delete -y "$name"
      pkg info -e "$name" && EDIT_ERR=1
      finding FIXED "Removed $name."
    fi
  done
  [ -n "$bad" ] || finding INFO "No known hacking tools, games or file-sharing programs."
  for name in $REQUIRED_SOFTWARE; do
    needs=0
    while IFS='|' read -r rc origin <&3; do needed_exact "$name" "$rc" && { needs=1; break; }; done 3< "$TMP/pkgs"
    [ $needs -eq 1 ] || command -v "$name" > /dev/null 2>&1 || finding WARN "Required software is not installed: $name (look for it with 'pkg search $name')."
  done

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
# 11. Files
# -----------------------------------------------------------------------------
sec_files() {
  local d dirs f home sh u uid
  banner "Media and sensitive files"
  finding INFO "Answer the forensics questions before you delete anything."
  dirs=""
  for d in /home /usr/home /root /tmp /var/tmp /usr/local/www /srv /opt; do
    [ -d "$d" ] && [ ! -L "$d" ] && dirs="$dirs $d"
  done
  # People can also live elsewhere
  while IFS=: read -r u _ uid _ _ home sh <&3; do
    is_human "$uid" "$sh" && [ -d "$home" ] || continue
    d=$(realpath "$home")
    case $d in /|/etc*|/usr|/usr/local|/var|/bin*|/sbin*|/boot*|/dev*|/lib*|*[[:space:]]*) continue ;; esac
    for f in $dirs; do case $d/ in "$f"/*) d=""; break ;; esac; done
    [ -n "$d" ] && dirs="$dirs $d"
  done 3< /etc/passwd
  # shellcheck disable=SC2086
  find $dirs \( -name .cache -o -name .mozilla -o -path "$WORK" -o -path '*/.config/*/Extensions' -o -path '*/go/pkg/mod' -o -name node_modules -o -name "*[$NL$TAB]*" \) -prune -o -type f \( \
    -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4a' -o -iname '*.m4v' -o -iname '*.wav' -o -iname '*.flac' -o -iname '*.ogg' -o \
    -iname '*.avi' -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.wmv' -o -iname '*.wma' -o -iname '*.flv' -o -iname '*.mpg' -o \
    -iname '*.mpeg' -o -iname '*.webm' -o -iname '*.torrent' \) -print 2>/dev/null | sort > "$TMP/media0"
  # shellcheck disable=SC2086
  find $dirs \( -name .cache -o -name .mozilla -o -path "$WORK" -o -path '*/.config/*/Extensions' -o -path '*/.config/*/ZxcvbnData' -o -path '*/go/pkg/mod' -o -name node_modules -o -name "*[$NL$TAB]*" \) -prune -o -type f \( \
    -iname '*password*' -o -iname '*passwd*' -o -iname '*credit*card*' -o -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.kdbx' -o \
    -iname 'rockyou*' -o -iname '*wordlist*' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' \) -print 2>/dev/null | sort > "$TMP/sens0"
  # Leave out what a package brought along (the icons of a web server)
  : > "$TMP/owned0"
  if grep -q '^/usr/local/' "$TMP/media0" "$TMP/sens0" && pkg_ready; then owned_files; cp "$TMP/owned" "$TMP/owned0"; fi
  # The sounds and pictures of the scoring program must stay
  comm -23 "$TMP/media0" "$TMP/owned0" | grep -vE "/[^/]*($SCORING)[^/]*/" > "$TMP/media"
  comm -23 "$TMP/sens0" "$TMP/owned0" | grep -vE "/[^/]*($SCORING)[^/]*/" > "$TMP/sens"
  while IFS= read -r f <&3; do
    finding HIGH "Media file: $f"
    quarantine "$f" "media"
  done 3< "$TMP/media"
  while IFS= read -r f <&3; do finding WARN "Check this file (nothing was changed): $f"; done 3< "$TMP/sens"
  # shellcheck disable=SC2086
  if [ -n "$(find $dirs -name "*[$NL$TAB]*" -print 2>/dev/null | head -n 1)" ]; then
    finding WARN "Some names contain a line break or tab (often used to hide things). They were skipped: find them with  find / -name '*[[:cntrl:]]*'"
  fi
}

# -----------------------------------------------------------------------------
# 12. Backdoors
# -----------------------------------------------------------------------------
rc_commands() {
  # Lines of an rc.conf that do more than set a value (values may run over several lines)
  awk '
    more { l = $0; if (gsub(/"/, "", l) % 2) more = 0; next }
    /^[ \t]*(#|$)/ { next }
    !/^[ \t]*[A-Za-z_][A-Za-z0-9_]*=/ { print NR ":" $0; next }
    { v = $0; sub(/^[^=]*=/, "", v); l = v
      if (v ~ /\$\(|`|;/) { print NR ":" $0; next }
      if (gsub(/"/, "", l) % 2) { more = 1; next }
      while (v ~ /^("[^"]*"|\047[^\047]*\047|[^ \t"\047&|])/) sub(/^("[^"]*"|\047[^\047]*\047|[^ \t"\047&|])/, "", v)
      if (v !~ /^[ \t]*(#.*)?$/) print NR ":" $0 }' "$1"
}

harmless_script() {
  # A readable script without the commands of malware, and without files in temporary or hidden places
  grep -Iq . "$1" 2>/dev/null && [ -z "$(active_hits "$SUSP|/\\.[A-Za-z0-9]|/tmp/|/dev/shm|eval |base64|openssl enc|(user|group)(add|mod|del)|pw(d_mkdb| user| group)|chpass|vipw|master\\.passwd|spwd\\.db|/etc/(passwd|group|sudoers|doas|pam\\.d|ssh/)|sudoers|authorized_keys|chmod[^;]*(\\+s|[2467][0-7]{3})|chflags|(pfctl|ipfw) |sysctl |kldload|sysrc |(service|onestop|onedisable) .*(stop|disable)|killall|pkill|shutdown|(^|[^a-z])(mail|sendmail|scp|sftp|ssh|ftp|curl|wget|fetch|tftp) " "$1")" ]
}

needed_process() {
  # needed_process PID "COMMAND LINE": prints the file of a critical own program that this process runs
  local f
  critical_files > /dev/null
  while IFS= read -r f <&4; do case " $2 " in *" $f "*) echo "$f"; return 0 ;; esac; done 4< "$TMP/cfiles"
  return 0
}

only_new() {
  # Files that were added below /etc and are not found on a normal machine
  diff -rq /var/db/etcupdate/current/etc /etc 2>/dev/null | sed -n 's/^Only in \(\/etc[^:]*\): /\1\//p' | while IFS= read -r f; do
    case $f in
      /etc/X11|/etc/authpf|/etc/dumpdates|/etc/fstab|/etc/hostid|/etc/jail.conf*|/etc/login.conf.db|/etc/machine-id|/etc/motd|/etc/ntp|/etc/passwd|/etc/profile.d|/etc/pwd.db|/etc/rc.conf*|/etc/rc.d/*|/etc/resolv.conf*|/etc/spwd.db|/etc/ssh/ssh_host_*|/etc/ssl/*|/etc/sysctl.kld.d|/etc/zfs|/etc/pf.conf|/etc/exports|/etc/localtime|/etc/wall_cmos_clock|/etc/hosts.equiv|/etc/crontab|/etc/cron.d/*|/etc/periodic/*|/etc/daily.local|/etc/weekly.local|/etc/monthly.local|/etc/security.local|/etc/periodic.conf*|/etc/rc.local|/etc/rc.shutdown.local|/etc/dhclient-*|/etc/ssh/sshrc|/etc/sysctl.conf.local|/etc/wpa_supplicant.conf|/etc/opiekeys|/etc/aliases*|/etc/mail/*.db|/etc/mail/*.cf|/etc/mail/*.mc|/etc/pam.d/*) continue ;;
    esac
    if [ -d "$f" ]; then find "$f" -type f; else echo "$f"; fi
  done
}

sec_backdoors() {
  local addr args base cmd d f h hits line me mes pid seen u
  banner "Backdoors and persistence"

  # Listeners started by scripting languages or netcat
  sockstat -46lq 2>/dev/null | awk '$2 ~ /^(nc|ncat|netcat|socat|perl|python|ruby|php|sh|bash|lua|node)[0-9.]*$/ {print $3 "\t" $2 "\t" $6}' | sort -u > "$TMP/lst"
  while IFS="$TAB" read -r pid cmd addr <&3; do
    args=$(ps -o command= -p "$pid" 2>/dev/null)
    printf '%s' "$args" | grep -qE "$SCORING" && continue
    # Programs in jails look after themselves; the image's own critical programs stay
    if [ "$(ps -o jid= -p "$pid" 2>/dev/null | tr -d ' ')" != 0 ]; then finding WARN "In the jail $(jls -j "$(ps -o jid= -p "$pid" | tr -d ' ')" name 2>/dev/null) this program listens on $addr: $args"; continue; fi
    f=$(needed_process "$pid" "$args")
    if [ -n "$f" ]; then finding INFO "Kept, because it belongs to your critical services: $args ($addr)"; continue; fi
    finding CRITICAL "Suspicious program listens on $addr: $args (PID $pid, $cmd)"
    set -f
    # shellcheck disable=SC2086
    set -- $args
    set +f
    f=""
    for args in "$@"; do case $args in /*) f=$args ;; esac; done
    args=$(ps -o command= -p "$pid" 2>/dev/null)
    if ask_path "Kill process $pid (no if the README names it)?" risky "${f:-$cmd}"; then
      try kill -9 "$pid"
      finding FIXED "Killed $pid."
    fi
    for f in $args; do
      case $f in /*) [ -f "$f" ] || continue ;; *) continue ;; esac
      case $f in /bin/*|/usr/bin/*|/sbin/*|/usr/sbin/*) continue ;; esac
      [ -n "$(pkg_owner "$f")" ] && continue
      needed_file "$f" && continue
      finding CRITICAL "It runs this file, which belongs to no package: $f"
      quarantine "$f" "started by a suspicious listener"
    done
  done 3< "$TMP/lst"

  # Other programs that listen, but belong neither to FreeBSD nor to a package (jails look after themselves)
  sockstat -46lq 2>/dev/null | awk '{print $3 "\t" $2 "\t" $6}' | sort -u -k1,1 | grep -vE "$TAB(nc|ncat|netcat|socat|perl|python|ruby|php|sh|bash|lua|node)[0-9.]*$TAB" > "$TMP/lst"
  seen=""
  while IFS="$TAB" read -r pid cmd addr <&3; do
    [ "$(ps -o jid= -p "$pid" 2>/dev/null | tr -d ' ')" = 0 ] || continue
    f=$(procstat -b "$pid" 2>/dev/null | awk 'NR > 1 {$1 = $2 = $3 = ""; sub(/^ +/, ""); print}')
    case $f in /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/libexec/*|/usr/libexec/*) foreign_base | grep -qxF -- "$f" || continue ;; esac
    printf '%s' "$f $(ps -o command= -p "$pid")" | grep -qE "$SCORING" && continue
    in_list "$f" "$seen" && continue
    if [ -n "$(needed_process "$pid" "$f")" ] || needed_file "$f"; then finding INFO "Kept, because it belongs to your critical services: $f ($addr)"; seen="$seen $f"; continue; fi
    if [ -n "$f" ] && [ -e "$f" ]; then
      [ -n "$(pkg_owner "$f")" ] && { seen="$seen $f"; continue; }
      finding CRITICAL "A program that belongs to no package listens on $addr: $f (PID $pid, $cmd$(same_as "$f"))"
    else
      finding HIGH "The file of this program was deleted or replaced (normal after an update, then restart the service), but it listens on $addr: $(ps -o command= -p "$pid") (PID $pid, $cmd)"
    fi
    if ask_path "Kill process $pid (no if you know the program)?" risky "${f:-$cmd}"; then
      try kill -9 "$pid"
      finding FIXED "Killed $pid."
    fi
    [ -n "$f" ] && [ -e "$f" ] && quarantine "$f" "it listened on $addr"
  done 3< "$TMP/lst"

  # Programs that somebody put between the ones of FreeBSD
  foreign_base > "$TMP/fbl"
  while IFS= read -r f <&3; do
    [ -e "$f" ] || continue
    printf '%s' "$f" | grep -qE "$SCORING" && continue
    finding CRITICAL "This program lies in a folder of FreeBSD, but is not one of FreeBSD's$(same_as "$f"): $f"
    quarantine "$f" "not a part of FreeBSD"
  done 3< "$TMP/fbl"

  # Web shells, also in the web folders of jails
  web_places > "$TMP/wpl"
  while IFS= read -r d <&3; do web_shells "$d"; done 3< "$TMP/wpl" > "$TMP/wsl"
  while IFS= read -r f <&3; do
    finding CRITICAL "This web page looks like a web shell (it runs commands of visitors): $f"
    active_hits 'p0wny|c99shell|r57shell|b374k|weevely|(exec|system|passthru|popen|proc_open|eval|assert|ProcessBuilder)[[:space:]]*\(' "$f" | cut -c1-160 | head -n 3 | show
    take_away "$f" "web shell"
  done 3< "$TMP/wsl"

  # Start files of every account, wherever its home is
  for h in $(homes); do
    for f in .profile .shrc .cshrc .tcshrc .login .logout .login_conf .bashrc .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .xinitrc .xsession .ssh/rc; do
      [ -f "$h/$f" ] && echo "$h/$f"
    done
  done > "$TMP/dots"

  # Anything that runs by itself: cron, periodic, rc, login, devices
  for f in /etc/crontab /etc/cron.d/* /usr/local/etc/cron.d/* /var/cron/tabs/* /var/at/jobs/* \
           /etc/periodic/*/* /usr/local/etc/periodic/*/* /etc/rc.local /etc/rc.shutdown.local /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* \
           /etc/daily.local /etc/weekly.local /etc/monthly.local /etc/security.local /etc/periodic.conf /etc/periodic.conf.local \
           /etc/dhclient-enter-hooks /etc/dhclient-exit-hooks /etc/ssh/sshrc \
           /etc/rc.d/* /usr/local/etc/rc.d/* /etc/devd/*.conf /usr/local/etc/devd/*.conf /etc/devd.conf /etc/syslog.conf /etc/newsyslog.conf /etc/newsyslog.conf.d/* \
           /etc/profile /etc/profile.d/* /etc/csh.cshrc /etc/csh.login /etc/csh.logout /etc/login.conf /usr/local/etc/profile.d/* \
           $(cat "$TMP/dots"); do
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
        if [ -z "$(pkg_owner "$f")" ] && ! needed_file "$f"; then
          finding HIGH "Runs by itself but belongs to no package: $f"
          active_hits '[^[:space:]]' "$f" | head -n 8 | show
          if harmless_script "$f"; then finding WARN "Nothing in it looks like malware. Read it, and remove it by hand if your README does not explain it."
          else
            case $f in */rc.d/*) base=${f##*/}; if svc_on "$base" || svc_running "$base"; then finding WARN "It is on. Switch it off first if you do not know it: service $base onestop; sysrc $(rcvar_of "$base")=NO"; fi ;; esac
            quarantine "$f" "runs by itself, belongs to no package"
            [ -f "$f" ] || continue
          fi
        fi ;;
      /etc/rc.d/*|/etc/periodic/*|/etc/cron.d/*)
        [ -d /var/db/etcupdate/current ] && finding HIGH "Changed or added system file: $f" ;;
      /etc/crontab)
        hits=$(diff "/var/db/etcupdate/current$f" "$f" 2>/dev/null | sed -n 's/^> //p' | grep -vE "^[[:space:]]*(#|\$)|$FBCRON")
        [ -n "$hits" ] && { finding WARN "Jobs in /etc/crontab that FreeBSD does not ship (check every line):"; printf '%s\n' "$hits" | show; } ;;
      /etc/newsyslog.conf|/etc/newsyslog.conf.d/*)
        hits=""
        awk '!/^[ \t]*(#|<|$)/ {i = ($2 ~ /:/) ? 1 : 0; if ($(6 + i) ~ /R/ && $(7 + i) ~ /^\//) print NR "\t" $(7 + i)}' "$f" > "$TMP/nsl"
        while IFS="$TAB" read -r line base <&4; do
          case $base in /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/libexec/*|/usr/libexec/*) foreign_base | grep -qxF -- "$base" || continue ;; esac
          [ -n "$(pkg_owner "$base")" ] || needed_file "$base" || hits="$hits${hits:+$NL}$line:$(sed -n "${line}p" "$f")"
        done 4< "$TMP/nsl"
        if [ -n "$hits" ]; then
          finding CRITICAL "The rotation of log files starts a program that belongs to no package, as root ($f):"
          printf '%s\n' "$hits" | show
          if ask "Comment out these line(s)?" risky newsyslog; then comment_hits "$f" "$hits"; finding FIXED "$f starts it no more."; fi
        fi ;;
      /etc/rc.local) finding WARN "/etc/rc.local runs at every boot (check it)." ;;
      /etc/daily.local|/etc/weekly.local|/etc/monthly.local|/etc/security.local|/etc/periodic.conf*|/etc/dhclient-*|/etc/ssh/sshrc|*/.ssh/rc)
        finding WARN "$f runs by itself, and FreeBSD does not ship it (check it):"
        active_hits '[^[:space:]]' "$f" | show
        case $f in /etc/periodic.conf*)
          hits=$(active_hits '^[[:space:]]*(daily_status_security|weekly_status_security|monthly_status_security|security_status)_[a-z0-9_]*enable=.?[Nn][Oo]' "$f")
          if [ -n "$hits" ]; then
            finding HIGH "Security checks of every day are switched off in $f."
            if ask "Comment out these line(s): $(printf '%s\n' "$hits" | sed 's/^[0-9]*://' | tr '\n' ' ')?" risky periodic; then comment_hits "$f" "$hits"; finding FIXED "The security checks run again."; fi
          fi ;;
        esac ;;
      /var/at/jobs/*)
        finding WARN "at job of $(stat -f %Su "$f"), runs once (its last lines): $f"
        tail -n 3 "$f" | show ;;
      /etc/rc.conf*|/usr/local/etc/rc.conf.d/*)
        hits=$(rc_commands "$f")
        [ -n "$hits" ] && { finding HIGH "$f runs commands (it should only set values):"; printf '%s\n' "$hits" | show; } ;;
    esac
    suspicious_lines "$f"
  done

  # Other files in /etc that are not FreeBSD's original any more. Left out: files that every
  # machine changes or that another check looks at
  if [ -d /var/db/etcupdate/current/etc ]; then
    diff -rq /var/db/etcupdate/current/etc /etc 2>/dev/null | sed -n 's/^Files .* and \(\/etc\/.*\) differ$/\1/p' > "$TMP/chg"
    while IFS= read -r f <&3; do
      case $f in
        /etc/master.passwd|/etc/group|/etc/shells|/etc/ssh/sshd_config|/etc/crontab|/etc/hosts|/etc/ttys|/etc/gettytab|/etc/sysctl.conf|/etc/login.conf|/etc/pam.d/*|/etc/rc.d/*|/etc/periodic/*|/etc/cron.d/*|/etc/inetd.conf|/etc/mail/aliases|/etc/mail/*.cf|/etc/mail/*.mc|/etc/libmap.conf|/etc/motd*|/etc/pkg/*) continue ;;
        /etc/rc*|/etc/defaults/*|/etc/netstart) finding HIGH "$f was changed (it runs at every boot; your settings belong in rc.conf). New lines:" ;;
        *) finding WARN "$f is not FreeBSD's original any more (< original, > now):" ;;
      esac
      diff "/var/db/etcupdate/current$f" "$f" | grep '^[<>]' | grep -vE '^[<>][[:space:]]*(#.*)?$' | head -n 12 | show
      # The same settings with other values: somebody edited the file, it is not from another version of FreeBSD
      case $f in /etc/defaults/*)
        if [ "$(sed -nE 's/^[[:space:]]*([A-Za-z0-9_]+)=.*/\1/p' "/var/db/etcupdate/current$f")" = "$(sed -nE 's/^[[:space:]]*([A-Za-z0-9_]+)=.*/\1/p' "$f")" ]; then
          if ask "Put FreeBSD's original $f back?" risky "${f##*/}"; then put "/var/db/etcupdate/current$f" "$f"; finding FIXED "$f is FreeBSD's original again."; fi
        fi ;;
      esac
    done 3< "$TMP/chg"
    # Mail goes through this file, so a program in it runs as root at every mail
    if [ -f /etc/mail/mailer.conf ] && ! is_stock /etc/mail/mailer.conf; then
      hits=$(active_hits '[^[:space:]]' /etc/mail/mailer.conf | awk '{print $2}' | sort -u | while IFS= read -r f; do case $f in /usr/libexec/*|/usr/sbin/*|/usr/bin/*) ;; *) [ -n "$(pkg_owner "$f")" ] || printf '%s ' "$f" ;; esac; done)
      if [ -n "$hits" ]; then
        finding CRITICAL "Every mail starts a program that belongs to no package (/etc/mail/mailer.conf): $hits"
        if ask "Put FreeBSD's original /etc/mail/mailer.conf back (no if the README wants another mail server)?" risky mail; then
          put /var/db/etcupdate/current/etc/mail/mailer.conf /etc/mail/mailer.conf
          finding FIXED "/etc/mail/mailer.conf is FreeBSD's original again."
        fi
      fi
    fi
    only_new > "$TMP/onew"
    while IFS= read -r f <&3; do
      printf '%s' "$f" | grep -qE "$SCORING" && continue
      # ezjail makes one for each jail: it shows the shared base system in there, read-only
      case $f in /etc/fstab.*) [ -n "$(jail_roots)" ] && [ -z "$(active_hits '[^[:space:]]' "$f" | sed 's/^[0-9]*://' | grep -vE '^/[^[:space:]]*/basejail[[:space:]]+/[^[:space:]]*/basejail[[:space:]]+nullfs[[:space:]]+ro([[:space:]]|$)')" ] && continue ;; esac
      finding WARN "FreeBSD does not ship this file (check it): $f"
      grep -Iq . "$f" && active_hits '[^[:space:]]' "$f" | head -n 5 | show
      if [ "$f" = /etc/devfs.rules ]; then
        hits=$(active_hits "path[[:space:]]+[\"']?(mem|kmem|io|pci|[*]|(ada|da|nda|nvd|nvme|vtbd|cd|md|pass|geom)[^\"'[:space:]]*)[\"']?[[:space:]].*unhide" "$f")
        if [ -n "$hits" ]; then
          finding HIGH "Whoever uses this rule set (a jail) can read the disks or the memory of the whole machine:"
          printf '%s\n' "$hits" | show
          if ask "Comment out these line(s) in $f (works when the jail starts again)?" risky devfs "$(sed -nE 's/^\[([a-z0-9_]+)=.*/\1/p' "$f" | head -n 1)"; then comment_hits "$f" "$hits"; finding FIXED "Disks and memory are hidden again."; fi
        fi
      fi
      suspicious_lines "$f"
    done 3< "$TMP/onew"
  fi

  # Settings in rc.conf that name a program: the service then starts something else
  hits=$(cat /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* 2>/dev/null | grep -E '^[[:space:]]*([A-Za-z0-9_]+_(program|prepend|setup|env_file|offcmd|precmd|postcmd)|local_startup|ldconfig_paths|firewall_script|rc_conf_files)=')
  if [ -n "$hits" ]; then
    finding HIGH "rc.conf makes a service start another program (check these):"
    printf '%s\n' "$hits" | show
    for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/*; do
      [ -f "$f" ] || continue
      active_hits '^[[:space:]]*([A-Za-z0-9_]+_(program|prepend|setup|env_file|offcmd|precmd|postcmd)|local_startup|ldconfig_paths|firewall_script|rc_conf_files)=' "$f" > "$TMP/rchits"
      while IFS= read -r line <&3; do
        # Only lines that name a file without a package
        for cmd in $(printf '%s\n' "${line#*=}" | tr -s ' "\047;' '\n' | grep '^/'); do
          case $cmd in /etc/rc.*|/usr/local/etc/rc.d|/usr/lib*|/usr/local/lib*|/lib|/bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*) continue ;; esac
          [ -n "$(pkg_owner "$cmd")" ] && continue
          if ask_path "Comment out '${line#*:}' in $f?" risky "$cmd"; then comment_hits "$f" "$line"; finding FIXED "Commented out in $f: ${line#*:}"; fi
          break
        done
      done 3< "$TMP/rchits"
    done
  fi
  if pkg_ready; then
    owned_files
    # These run by themselves whenever pkg or Apache is used
    for f in /usr/local/share/pkg/triggers/* /usr/local/etc/apache24/envvars.d/*; do [ -f "$f" ] && echo "$f"; done | sort | comm -23 - "$TMP/owned" > "$TMP/trig"
    while IFS= read -r f <&3; do
      finding HIGH "It runs by itself (as root) and belongs to no package: $f"
      active_hits '[^[:space:]]' "$f" | head -n 8 | show
      quarantine "$f" "belongs to no package"
    done 3< "$TMP/trig"
  fi
  # Shell settings of root and of every new account
  for f in /root/.cshrc /root/.profile /root/.shrc /root/.login; do
    [ -f "$f" ] && [ -f "/var/db/etcupdate/current$f" ] && ! is_stock "$f" || continue
    hits=$(diff "/var/db/etcupdate/current$f" "$f" | sed -n 's/^> //p' | grep -E '^[[:space:]]*(alias|setenv|set path|export|PATH=|ENV=|source|\.|eval|/)' \
      | grep -vE '^[[:space:]]*(setenv[[:space:]]+(CLICOLOR|LSCOLORS)([[:space:]]+[A-Za-z0-9]+)?|export[[:space:]]+(ENV=\$HOME/\.shrc|(CLICOLOR|LSCOLORS)=[A-Za-z0-9]*))[[:space:]]*$' | head -n 8)
    [ -n "$hits" ] && { finding WARN "Lines that FreeBSD does not have in $f (an alias can replace su or passwd):"; printf '%s\n' "$hits" | show; }
  done
  # Protected files: nobody can repair them until the flag is gone
  hits=$(local_disks | while IFS= read -r d; do find -x "$d" \( -flags +schg -o -flags +uchg -o -flags +sappnd -o -flags +uappnd \) 2>/dev/null; done | grep -vE "^(/lib/lib(c|crypt|rt|sys|thr)\.so\.[0-9]+|/usr/lib32/lib(c|crypt|rt|sys|thr)\.so\.[0-9]+|/libexec/ld-elf(32)?\.so\.1|/sbin/init|/usr/bin/(chpass|crontab|login|passwd|su|chfn|chsh|yp.*|opie.*)|/var/empty|/boot/kernel/.*|$WORK/.*)\$")
  # (/var/empty and some libraries have this flag in every FreeBSD, also in the ones of jails)
  hits=$(printf '%s\n' "$hits" | while IFS= read -r f; do
    [ -n "$f" ] || continue
    d=$(jail_of "$f") && { [ "${f#"$d"}" = /var/empty ] || { [ -n "$(find "${f#"$d"}" -maxdepth 0 -flags +schg 2>/dev/null)" ] && cmp -s "$f" "${f#"$d"}"; }; } && continue
    printf '%s' "$f" | grep -qE "$SCORING" && continue
    printf '%s\n' "$f"
  done | head -n 20)
  if [ -n "$hits" ]; then
    finding HIGH "Files or folders with an immutable or append-only flag, which stops even root (see them: ls -lod FILE):"
    printf '%s\n' "$hits" | show
    if ask "Clear these flags (no if you or the README set them on purpose)?" risky immutable schg; then
      printf '%s\n' "$hits" > "$TMP/flg"
      while IFS= read -r f <&3; do try chflags noschg,nosappnd,nouchg,nouappnd "$f"; done 3< "$TMP/flg"
      finding FIXED "Cleared the flags. Run this script once more: what they protected can be repaired now."
    fi
  fi
  hits=$({ find -x /etc /root /usr/local/etc /var/cron /home -acl; local_disks | grep -E '^(/usr)?/home/' | while IFS= read -r d; do find -x "$d" -acl; done; } 2>/dev/null | grep -vF "$WORK/" | sort -u | head -n 20)
  [ -n "$hits" ] && { finding WARN "Files with an access list, which 'ls -l' only shows as a plus sign (look: getfacl FILE, remove: setfacl -b FILE):"; printf '%s\n' "$hits" | show; }

  # Library redirection: FreeBSD's version of the LD_PRELOAD trick
  for f in /usr/local/etc/libmap.d/*.conf; do
    [ -f "$f" ] && [ -z "$(pkg_owner "$f")" ] || continue
    hits=$(active_hits '[^[:space:]]' "$f")
    [ -n "$hits" ] || continue
    finding CRITICAL "$f replaces system libraries and belongs to no package:"
    printf '%s\n' "$hits" | show
    quarantine "$f" "replaces libraries"
  done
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
  for f in $(rc_val kld kld_list); do
    base=${f##*/}; base=${base%.ko}
    [ -e "/boot/kernel/$base.ko" ] && case $f in */*) [ "$f" = "/boot/kernel/$base.ko" ] ;; esac && continue
    # some modules live in a file with another name (if_tap in if_tuntap.ko)
    case $f in */*) ;; *) grep -aqF "$base" /boot/kernel/linker.hints 2>/dev/null && continue ;; esac
    [ -e "/boot/modules/$base.ko" ] && [ -n "$(pkg_owner "/boot/modules/$base.ko")" ] && continue
    if [ -e "$f" ] || [ -e "/boot/modules/$base.ko" ]; then finding HIGH "rc.conf loads a kernel module that FreeBSD does not ship (kld_list): $f"
    else finding WARN "rc.conf wants to load the kernel module $f, but there is no such module here (kld_list)."; fi
  done
  for f in /boot/loader.conf /boot/loader.conf.local /boot/loader.conf.d/*.conf; do
    hits=$(active_hits '_load="?YES|init_path|init_script|init_shell|module_path' "$f")
    [ -n "$hits" ] && { finding WARN "The boot loader loads these from $f (check them):"; printf '%s\n' "$hits" | show; }
  done

  for f in $(for h in $(homes); do echo "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; done); do
    [ -s "$f" ] || continue
    u=$(stat -f %Su "$f")
    finding WARN "SSH keys that can log in ($(grep -cvE '^[[:space:]]*(#|$)' "$f")): $f$(in_list "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS" && echo " ($u is authorized, so compare every key with your README)")"
    grep -vE '^[[:space:]]*(#|$)' "$f" | sed -E 's/(ssh-[a-z0-9]+|ecdsa-[a-z0-9-]+|sk-[a-z0-9@.-]+)[[:space:]]+([^[:space:]]{8})[^[:space:]]*([^[:space:]]{8})/\1 \2...\3/' | show
    if [ $IN_SSH -eq 1 ]; then
      finding INFO "You are connected through SSH, so check this file by hand."
    else
      # (every README names root somewhere)
      if [ "$u" = root ]; then u="SSH key"; fi
      quarantine "$f" "all SSH keys in it" "$u"
    fi
  done

  # Old trust files, mail aliases that start programs, and terminals that log in by themselves
  for f in $(for h in $(homes); do echo "$h/.forward"; done); do
    hits=$(active_hits '\|' "$f")
    [ -n "$hits" ] && { finding HIGH "Mail to this account starts a program ($f):"; printf '%s\n' "$hits" | show; }
  done
  for f in /etc/hosts.equiv $(for h in $(homes); do echo "$h/.rhosts"; done); do
    [ -f "$f" ] && [ -n "$(active_hits '[^[:space:]]' "$f")" ] && { finding CRITICAL "$f lets other computers in without a password."; quarantine "$f" "trust file"; }
  done
  hits=$(active_hits '\|' /etc/mail/aliases)
  [ -n "$hits" ] && { finding HIGH "Mail aliases that start a program:"; printf '%s\n' "$hits" | show; }
  for f in /etc/ttys /etc/gettytab /etc/inittab; do
    [ -f "/var/db/etcupdate/current$f" ] && ! is_stock "$f" || continue
    # (a console that asks for the password is what this script sets itself)
    hits=$(diff "/var/db/etcupdate/current$f" "$f" | sed -n 's/^> //p' | grep -vE '^console[[:space:]].*insecure')
    [ -n "$hits" ] || continue
    finding HIGH "$f was changed (a terminal could log in by itself). New lines:"
    printf '%s\n' "$hits" | show
  done
  hits=$(active_hits '[^[:space:]]' /etc/exports)
  [ -n "$hits" ] && { finding WARN "Directories shared over NFS:"; printf '%s\n' "$hits" | show; }

  me=$(hostname); mes=$(hostname -s)
  hits=$(awk -v h="$me" -v s="$mes" '!/^[ \t]*(#|$)/ {for (i = 2; i <= NF; i++) {if ($i ~ /^#/) break; if ($i !~ /^localhost(\..*)?$/ && $i != h && $i != h "." && $i != s) {print NR ":" $0; next}}}' /etc/hosts)
  # Names of an own network (.local, .lan ...) for this machine itself redirect nothing
  hits=$(printf '%s\n' "$hits" | awk 'NF { l = $0; sub(/^[0-9]+:/, "", l); sub(/#.*/, "", l); n = split(l, a, /[ \t]+/); ok = (a[1] ~ /^127\./ || a[1] == "::1")
    for (i = 2; i <= n; i++) if (a[i] != "" && a[i] !~ /\.(local|lan|internal|home|corp|test|localdomain|localhost)$/ && a[i] !~ /^localhost$/) ok = 0
    if (!ok) print }')
  if [ -n "$hits" ]; then
    finding HIGH "Unusual line(s) in /etc/hosts (they can redirect web sites):"
    printf '%s\n' "$hits" | show
    printf '%s\n' "$hits" > "$TMP/hhits"
    while IFS= read -r line <&3; do
      # shellcheck disable=SC2046
      if ask "Comment out '${line#*:}' (no if a program of this server needs the name)?" risky $(printf '%s\n' "${line#*:}" | sed 's/#.*//' | tr -s ' \t' '\n\n' | awk '{print} /^[A-Za-z][^.]*\./ {sub(/\..*/, ""); print}'); then
        comment_hits /etc/hosts "$line"
        finding FIXED "Commented out: ${line#*:}"
      fi
    done 3< "$TMP/hhits"
  fi

  # Programs in /usr/local that no package installed
  if pkg_ready; then
    find /usr/local/bin /usr/local/sbin /usr/local/libexec -type f 2>/dev/null > "$TMP/ul"
    owned_files
    sort "$TMP/ul" | comm -23 - "$TMP/owned" > "$TMP/unowned"
    while IFS= read -r f <&3; do
      printf '%s' "$f" | grep -qE "$SCORING" && continue
      base=${f##*/}
      if [ -e "/bin/$base" ] || [ -e "/usr/bin/$base" ] || [ -e "/sbin/$base" ] || [ -e "/usr/sbin/$base" ]; then
        finding CRITICAL "$f imitates the system program '$base' and belongs to no package."
      else
        if needed_file "$f"; then finding INFO "Kept, because it belongs to $NEED: $f"; continue; fi
        u=$(used_by "$f")
        if [ -n "$u" ] && harmless_script "$f"; then
          finding WARN "A job of this server runs this program (${u% }). Nothing in it looks like malware, so it stays. Read it, and remove it by hand if your README does not explain it: $f"
          active_hits '[^[:space:]]' "$f" | head -n 6 | show
          continue
        fi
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
# 13. Updates
# -----------------------------------------------------------------------------
sec_updates() {
  local f locked
  banner "Updates"
  finding INFO "FreeBSD version: $(freebsd-version 2>/dev/null)"
  for f in /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf; do
    [ -f "$f" ] || continue
    is_stock "$f" && continue
    if grep -vE '^[[:space:]]*#' "$f" | grep -qiE 'signature_type:[[:space:]]*"?none'; then finding HIGH "$f accepts packages without a signature."; fi
    if grep -vE '^[[:space:]]*#' "$f" | tr '\n' ' ' | grep -qiE 'FreeBSD(-ports)?(-kmods)?:[[:space:]]*\{[^}]*enabled[[:space:]]*[:=][[:space:]]*"?(no|false|off)'; then
      finding HIGH "$f switches FreeBSD's package server off, so packages get no updates."
      if ask "Take the 'enabled: no' out of $f (no if the README wants another server)?" risky "package server" repository mirror; then
        sed -E '/^[[:space:]]*#/! s/enabled[[:space:]]*[:=][[:space:]]*"?(no|false|off)"?/enabled: yes/' "$f" > "$TMP/repo" && put "$TMP/repo" "$f"
        pkg -vv > /dev/null 2>&1 || EDIT_ERR=1
        finding FIXED "FreeBSD's package server is on."
      fi
    fi
    if grep -vE '^[[:space:]]*#' "$f" | grep -iE 'url:' | grep -qviE 'freebsd\.org'; then finding WARN "$f uses a package server that is not FreeBSD's: check it."; fi
  done
  # (freebsd-update does not work when FreeBSD itself consists of packages)
  if base_is_pkg; then finding INFO "This FreeBSD consists of packages: 'pkg upgrade' updates the system too."
  elif ! grep -qE "$FBCRON" /etc/crontab; then
    finding WARN "Security updates are not downloaded automatically."
    if ask "Check for them every day (freebsd-update cron)?"; then
      add_line /etc/crontab "$(printf '# Added by ccp-freebsd.sh\n0\t3\t*\t*\t*\troot\tfreebsd-update cron')"
      finding FIXED "freebsd-update runs every night and mails root when updates are ready."
    fi
  fi
  if ! base_is_pkg && ask "Install FreeBSD security updates now (needs internet, can take long)?" risky; then
    if ( umask 022; env PAGER=cat freebsd-update --not-running-from-cron fetch install ); then
      REBOOT=1
      finding FIXED "Installed the FreeBSD updates."
    else
      # exit code 2 of "install" means that nothing was waiting
      finding WARN "freebsd-update installed nothing: see the messages above."
    fi
  fi
  locked=""
  pkg_ready && locked=$(pkg lock -lq 2>/dev/null | tr '\n' ' ')
  if [ -n "$locked" ]; then
    finding HIGH "Locked packages get no updates: $locked"
    if ask "Unlock them?" risky; then
      for f in $locked; do try pkg unlock -y "$f"; done
      [ -z "$(pkg lock -lq 2>/dev/null)" ] || EDIT_ERR=1
      finding FIXED "The packages are unlocked."
      locked=$(pkg lock -lq 2>/dev/null | tr '\n' ' ')
    fi
  fi
  if pkg_ready && ask "Update all packages now (pkg upgrade)$(base_is_pkg && echo ', which also updates FreeBSD itself (no if the README forbids that)')?" risky upgrade "operating system"; then
    if pkg update -q && pkg upgrade -y; then finding FIXED "Packages are up to date${locked:+, except the locked ones: $locked}."; else finding WARN "pkg upgrade failed: see the messages above."; fi
  fi
}

# -----------------------------------------------------------------------------
# 14. Logging
# -----------------------------------------------------------------------------
sec_logging() {
  local f
  banner "Logging"
  if ! svc_running syslogd || ! svc_on syslogd; then
    finding HIGH "syslogd is off, so nothing is logged."
    if ask "Turn it on?"; then
      rc_set syslogd_enable YES
      try service syslogd start
      sleep 1
      svc_running syslogd || EDIT_ERR=1
      finding FIXED "syslogd is on."
    fi
  fi
  if ! svc_on auditd || ! svc_running auditd; then
    finding WARN "The audit service (auditd) is off."
    if ask "Turn it on (records logins and use of admin rights)?"; then
      rc_set auditd_enable YES
      try service auditd start
      svc_running auditd || EDIT_ERR=1
      finding FIXED "auditd is on (log: /var/audit)."
    fi
  fi
  if ! svc_on ntpd && ! svc_on chronyd && ! svc_on openntpd && ! pgrep -xq vmtoolsd; then
    finding WARN "Nothing keeps the clock right (ntpd is off). Without the right time logs are worth little."
    if ask "Turn ntpd on?"; then
      rc_set ntpd_enable YES; rc_set ntpd_sync_on_start YES
      try service ntpd start
      svc_running ntpd || EDIT_ERR=1
      finding FIXED "ntpd is on."
    fi
  fi
  if ! rc_yes clear_tmp_enable; then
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
      case $f in */cron/tabs/*|*/cron.d/*) touch "$(dirname "$f")" ;; esac      # or cron would not notice
    fi
    case $kind:$f in FILE:/etc/master.passwd|FILE:/etc/passwd) accounts=1 ;; esac
  done 3< "$dir/undo"
  rm -f "$dir/undo"
  [ $accounts -eq 1 ] && pwd_mkdb -p /etc/master.passwd     # rebuild the databases behind it
  cap_mkdb /etc/login.conf 2>/dev/null
  if grep -q "^PF${TAB}off" "$dir/manifest"; then
    pfctl -d 2>/dev/null; echo "  pf is off again"
  elif grep -q "^PF${TAB}on" "$dir/manifest"; then
    pfctl -f "$(f=$(rc_val pf pf_rules); echo "${f:-/etc/pf.conf}")" 2>/dev/null && echo "  pf uses the old rules again"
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
      REQUIRED_SOFTWARE) REQUIRED_SOFTWARE=$(echo "$val" | tr ',' ' ') ;;
      EXTRA_PORTS) EXTRA_PORTS=$(echo "$val" | tr ',' ' ') ;;
      NEW_PASSWORD) NEW_PASSWORD=$val ;;
      README) [ -n "$README" ] || README=$val ;;
      CUSTOM_GROUPS|CUSTOM_GROUP_ADDS|PROHIBITED_SOFTWARE|FTP_MODE|FTP_ANON_ROOT) finding WARN "$key in $1 is only for the Linux script." ;;
      *) finding WARN "Unknown line in $1, it has no effect: $key" ;;
    esac
  done 3< "$1"
}

none_known() {
  # "none" is not a name: it says that the README names nobody. An empty list says that nobody has looked yet
  local all v
  for v in ADMINS USERS SERVICES; do
    case $v in ADMINS) all=$AUTHORIZED_ADMINS ;; USERS) all=$AUTHORIZED_USERS ;; SERVICES) all=$CRITICAL_SERVICES ;; esac
    [ -n "$(printf '%s' "$all" | tr -d ' ')" ] || continue
    case $(lower "$all" | tr -s ' ' | sed 's/^ //; s/ $//') in none|nobody|nothing|no|-|n/a) all="" ;; esac
    case $v in
      ADMINS) AUTHORIZED_ADMINS=$all; ADMINS_KNOWN=1 ;;
      USERS) AUTHORIZED_USERS=$all; USERS_KNOWN=1 ;;
      SERVICES) CRITICAL_SERVICES=$all; SERVICES_KNOWN=1 ;;
    esac
  done
  case $(lower "$REQUIRED_SOFTWARE") in none|nothing|no|-|n/a) REQUIRED_SOFTWARE="" ;; esac
  case $(lower "$EXTRA_PORTS") in none|nothing|no|-|n/a) EXTRA_PORTS="" ;; esac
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
    "${AUTHORIZED_ADMINS:-$([ $ADMINS_KNOWN -eq 1 ] && echo '(none)' || echo '(not known)')}" "${AUTHORIZED_USERS:-$([ $USERS_KNOWN -eq 1 ] && echo '(none)' || echo '(not known)')}" \
    "${CRITICAL_SERVICES:-$([ $SERVICES_KNOWN -eq 1 ] && echo '(none)' || echo '(not known)')}" "$ME"
  [ -z "$REQUIRED_SOFTWARE" ] || printf '  Required software:  %s\n' "$REQUIRED_SOFTWARE"
  for s in $CRITICAL_SERVICES; do
    in_catalog "$s" && continue
    case $(lower "$s") in router|routing|gateway|nat|vpn|wireguard|openvpn) continue ;; esac
    if in_list "$s" "$(own_services)" || in_list "$(lower "$s")" "$(own_services)"; then
      finding INFO "'$s' is one of the server's own services. These files are protected: $(critical_files | tr '\n' ' ')"
    else
      finding WARN "Critical service '$s' is not known and has no start script of that name. Only files and folders with this name are protected: add its ports to EXTRA_PORTS, and say no to questions about it."
    fi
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
  echo "Type the lists from your README, separated by spaces (none = the README names nobody, Enter = not known):"
  printf '  Authorized admins: '; read -r AUTHORIZED_ADMINS < /dev/tty
  printf '  Authorized users: '; read -r AUTHORIZED_USERS < /dev/tty
  printf '  Critical services: '; read -r CRITICAL_SERVICES < /dev/tty
  AUTHORIZED_ADMINS=$(echo "$AUTHORIZED_ADMINS" | tr ',' ' ')
  AUTHORIZED_USERS=$(echo "$AUTHORIZED_USERS" | tr ',' ' ')
  CRITICAL_SERVICES=$(echo "$CRITICAL_SERVICES" | tr ',' ' ')
  printf '  Required software: '; read -r REQUIRED_SOFTWARE < /dev/tty
  REQUIRED_SOFTWARE=$(echo "$REQUIRED_SOFTWARE" | tr ',' ' ')
  none_known
  rm -f "$TMP/cfiles" "$TMP/jobs" "$TMP/served"
  check_names
}

find_readme() {
  local f
  if [ -n "$README" ] && [ "$README" != none ]; then
    [ -r "$README" ] && [ -f "$README" ] || { echo "Cannot read the README: $README" >&2; exit 1; }
  elif [ -z "$README" ]; then
    for f in /root/README* /root/Desktop/README* /home/*/README* /home/*/Desktop/README* /usr/home/*/README* /opt/*/README*; do
      case $f in *.txt|*.md|*.html|*.htm|*/README) [ -f "$f" ] && [ -s "$f" ] && { README=$f; break; } ;; esac
    done
  fi
  if [ -n "$README" ] && [ "$README" != none ]; then
    load_readme "$README"
    finding INFO "Sentences of this README are shown next to the questions: $README ($(grep -c '' "$TMP/readme") sentences; another one: --readme FILE, off: --readme none)"
  else
    finding INFO "No README found, so nothing can be compared with it. Give it with --readme FILE."
  fi
}

main() {
  local n
  while [ $# -gt 0 ]; do
    case $1 in --config|--only|--undo|--readme) [ $# -ge 2 ] || { echo "$1 needs a value (try --help)" >&2; exit 1; } ;; esac
    case $1 in
      --audit) MODE=audit ;;
      --apply) MODE=apply ;;
      --yes|-y) YES=1 ;;
      --config) CONFIG=$2; shift ;;
      --readme) README=$2; shift ;;
      --only) ONLY=$(echo "$2" | tr ',' ' '); shift ;;
      --undo) MODE=undo; UNDO_ID=$2; shift ;;
      --list) echo "$SECTIONS" | tr ' ' '\n'; exit 0 ;;
      --help|-h) sed -n '2,31p' "$0" | sed 's/^# \{0,2\}//'; exit 0 ;;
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

  # Two runs can start in the same second: the second one must not take over the folder of the first, or nothing could be undone
  mkdir -p "$WORK/backups" || exit 1
  n=1
  until mkdir "$BK" 2>/dev/null; do
    [ -d "$BK" ] || { echo "Cannot create $BK." >&2; exit 1; }
    n=$((n + 1)); BK=$WORK/backups/$RUN_ID-$n
  done
  RUN_ID=${BK##*/}; MANIFEST=$BK/manifest; REPORT=$WORK/findings-$RUN_ID.txt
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
  none_known
  find_readme
  ask_lists
  # You are never removed or demoted, whatever the list says: every check that could do it looks at $ME.
  # If the lists do not call you an admin, it is reported, and you are not made one either.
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
