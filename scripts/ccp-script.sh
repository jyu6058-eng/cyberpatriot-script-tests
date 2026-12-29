#!/usr/bin/env bash
# =============================================================================
#  cp-super-harden.sh — All-in-One CyberPatriot Linux Auditor & Hardener
#  Targets: Debian 11/12, Ubuntu 20.04/22.04/24.04, Linux Mint 20/21/22
#  For disposable practice VMs only (do NOT use in official competition rounds).
#  License: MIT (see ccp-script.LICENSE)
#
#  MODIFIED COPY of property-of-the-ccp/ccp-script.sh (upstream commit 30c06dc).
#  Bug fixes were written with AI assistance. The CyberPatriot 19 Rules Book
#  (3010.4.D, 3011.4) prohibits AI-assisted scripts, and scripts made by other
#  teams, in every competition round. Use it for practice and study only.
#
#  Usage:
#    sudo bash cp-super-harden.sh                    Interactive menu
#    sudo bash cp-super-harden.sh --audit            Read-only scan (no edits)
#    sudo bash cp-super-harden.sh --apply            Apply fixes (confirms risky)
#    sudo bash cp-super-harden.sh --apply --yes      Apply with fewer prompts
#    sudo bash cp-super-harden.sh --readme PATH|URL  Use local README or URL
#    sudo bash cp-super-harden.sh --config FILE      Load scenario config file
#    sudo bash cp-super-harden.sh --only users,ssh   Run selected sections only
#    sudo bash cp-super-harden.sh --list             List all 17 sections
#    sudo bash cp-super-harden.sh --undo RUN_ID      Restore backups from a run
#    sudo bash cp-super-harden.sh --no-color         Disable colored output
#    sudo bash cp-super-harden.sh --help             Show this help
#
#  Reports & backups: /root/cp-super/
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then
  echo "Please run this script with bash:  sudo bash $0" >&2
  exit 1
fi

set -uo pipefail
# The system's own programs first: a planted /usr/local/sbin/userdel or a PATH with /tmp in it must not decide what this script runs
export PATH="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/snap/bin"
umask 022   # a planted "umask 000" (or a strict one) must not decide the mode of the files written here

SCRIPT_VERSION="2.12.0-fixed1"
RUN_ID="$(date +%Y%m%d-%H%M%S)"
WORK_DIR="/root/cp-super"
BACKUP_DIR="$WORK_DIR/backups/$RUN_ID"
MANIFEST="$BACKUP_DIR/manifest.tsv"
LOG_FILE="$WORK_DIR/run-$RUN_ID.log"
REPORT_FILE="$WORK_DIR/findings-$RUN_ID.txt"

MODE=""              # audit | apply | undo | "" (menu)
ASSUME_YES=0
NO_COLOR=0
README_ARG=""
CONFIG_FILE=""
ONLY_SECTIONS=""
UNDO_ID=""
APT_UPDATED=0
APT_UPDATE_FAILED=0
_STAGE_QUIET=0
OWNED_DB=""
CONFFILES_DB=""
REBOOT_NEEDED=0
UP_LEFT=""           # updates that did not fit on the disk
EDIT_ERR=0           # 1 = a change failed since the last question; the next FIXED becomes a WARN
HAS_SYSTEMD=0
[[ -d /run/systemd/system ]] && HAS_SYSTEMD=1

# Scenario state
AUTHORIZED_ADMINS=""
AUTHORIZED_USERS=""
CRITICAL_SERVICES=""
CRIT_NAMED=""         # without those that were added for a web application
PROHIBITED_SOFTWARE=""
CUSTOM_GROUPS=""
CUSTOM_GROUP_ADDS=""
FTP_MODE=""
FTP_ANON_ROOT=""
NEW_PASSWORD=""
EXTRA_PORTS=""
README_LOADED=0
README_FILE=""        # the README that was read
README_TEXT=""        # its sentences, each with its heading, without the lists of names and passwords
README_TODO=""        # sentences that ask for something with accounts or groups
README_UNCLEAR=""     # headings of lists of people that this script did not understand
README_MAYBE=""       # the names below them
README_USERS_NONE=0   # 1 = there are no authorized standard users
REQUIRED_SOFTWARE=""
README_NEW_USERS=""   # accounts the README text seems to ask for; only used after a yes
README_NEW_ADMINS=""
README_ODD=""         # README lines about accounts that were not understood
README_SVC_ODD=""     # README lines that name a service, but not clearly as a critical one
README_SVC_NONE=0     # 1 = README, config file or user say that there are no critical services

# OS detection state (Mint 20-22, Debian 11-12, Ubuntu 20.04-24.04)
OS_ID="unknown"
OS_PRETTY="Unknown Linux"
# shellcheck disable=SC2034
OS_CODENAME=""
# shellcheck disable=SC2034
UBUNTU_CODENAME=""
IS_MINT=0
# shellcheck disable=SC2034
IS_DEBIAN=0
# shellcheck disable=SC2034
IS_UBUNTU=0
DESKTOP="none"
DISPLAY_MANAGER="none"

detect_os() {
  if [[ -f /etc/os-release ]]; then
    OS_ID="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release 2>/dev/null | head -n1 || echo unknown)"
    OS_PRETTY="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null | head -n1 || echo "Unknown Linux")"
# shellcheck disable=SC2034
    OS_CODENAME="$(awk -F= '/^VERSION_CODENAME=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release 2>/dev/null | head -n1 || true)"
    # shellcheck disable=SC2034
    UBUNTU_CODENAME="$(awk -F= '/^UBUNTU_CODENAME=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release 2>/dev/null | head -n1 || true)"
  fi
  # shellcheck disable=SC2034
  case "$OS_ID" in
    linuxmint) IS_MINT=1 ;;
    debian)    IS_DEBIAN=1 ;;
    ubuntu)    IS_UBUNTU=1 ;;
  esac
  if [[ -n "${XDG_CURRENT_DESKTOP:-}" ]]; then
    DESKTOP="$XDG_CURRENT_DESKTOP"
  elif command -v cinnamon-session >/dev/null 2>&1; then
    DESKTOP="Cinnamon"
  elif command -v mate-session >/dev/null 2>&1; then
    DESKTOP="MATE"
  elif command -v xfce4-session >/dev/null 2>&1; then
    DESKTOP="Xfce"
  elif command -v gnome-shell >/dev/null 2>&1; then
    DESKTOP="GNOME"
  fi
  if [[ -f /etc/X11/default-display-manager ]]; then
    DISPLAY_MANAGER="$(basename "$(cat /etc/X11/default-display-manager 2>/dev/null || echo none)")"
  elif [[ -d /etc/lightdm ]]; then
    DISPLAY_MANAGER="lightdm"
  elif [[ -d /etc/gdm3 ]]; then
    DISPLAY_MANAGER="gdm3"
  fi
}

# Current invoking admin (never lock out!)
CURRENT_ADMIN="${SUDO_USER:-$(logname 2>/dev/null || echo "")}"
HOST_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo localhost)"
HOST_FQDN="$(hostname -f 2>/dev/null || echo "$HOST_NAME")"

# Counters
CNT_CRIT=0
CNT_HIGH=0
CNT_WARN=0
CNT_INFO=0
CNT_FIXED=0

export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C

# CyberPatriot scoring engine protection patterns (never kill/disable/delete)
SCORING_REGEX='(CyberPatriot|cyberpatriot|ccs|ccsclient|CCSClient|ScoreReport|aeacus|scoring|ScoringEngine)'
# Matched against the WHOLE package name, so python3-impacket or aptitude are not mistaken for python3 or apt.
PROTECTED_PKG_RE='^(cinnamon(-common|-session|-core)?|gnome-shell|gnome-session.*|xorg|xserver-xorg.*|linux-image.*|linux-generic.*|systemd(-sysv)?|sudo|apt|dpkg|network-manager|openssh-server|gdm3|lightdm|coreutils|bash|libc6|python3(\.[0-9]+)?(-minimal)?|dbus|udev|login|passwd)$'
# Empty "metapackages": losing one breaks nothing, but it is never removed without asking.
META_PKG_RE='^(ubuntu-(desktop|minimal|standard).*|mint-meta-.*|task-.*|gnome|gnome-core|gnome-games|(cinnamon|mate|kde-plasma|lxqt|budgie)-desktop(-environment)?.*|xfce4|xfce4-goodies|lxde|lxqt|kde-(full|standard)|games-.*|education-.*)$'

# Built-in prohibited software database (auto-scanned in startup preview & Section 10)
RE_PROHIB_HACKING='^(hydra|hydra-gtk|thc-hydra|john|john-data|nmap|zenmap|wireshark|wireshark-qt|wireshark-gtk|wireshark-common|tshark|ophcrack|ophcrack-cli|aircrack-ng|airgeddon|nikto|sqlmap|metasploit-framework|armitage|medusa|hashcat|ncrack|crunch|fcrackzip|pdfcrack|rarcrack|reaver|bully|wifite|bettercap|responder|yersinia|netsniff-ng|masscan|zmap|hping3|crackmapexec|enum4linux|smbmap|nbtscan|gobuster|dirb|dirbuster|wfuzz|ffuf|beef-xss|set|social-engineer-toolkit|maltego|recon-ng|theharvester|weevely|chntpw|samdump2|bloodhound|python3-impacket|impacket-scripts|netcat|netcat-traditional|ncat|cryptcat|cewl|macchanger|proxychains|proxychains4|mitmproxy|sslstrip|driftnet|thc-ipv6|burpsuite|zaproxy|kismet|kismet-plugins|ettercap-common|ettercap-graphical|ettercap-text-only|dsniff|pixiewps|mdk3|mdk4|cowpatty|asleap|fern-wifi-cracker|sipcrack|patator|brutespray|dnsenum|dnsrecon|fierce|wpscan|joomscan|commix|routersploit|exploitdb|veil|shellter|backdoor-factory|nishang|powersploit|mimikatz|lazagne|slowhttptest|siege|t50|yara|rsh-client|rsh-server|telnetd|talk|talkd|doona|bed|spike|zzuf|radamsa|boofuzz|sfuzz|xprobe|xprobe2|p0f|amap|dmitry|netdiscover|onesixtyone|braa|ike-scan|sipvicious|sipsak|nbtscan-unixwiz|unicornscan|pnscan|hping2|nping|knocker|firewalk|lbd|wafw00f|whatweb|skipfish|wapiti|uniscan|cadaver|davtest|dotdotpwn|padbuster|sqlninja|bbqsql|jsql|nosqlmap|xsser|dalfox|nuclei|naabu|amass|sublist3r|subfinder|assetfinder|feroxbuster|rustscan|nemesis|packit|fragrouter|sing|tcpreplay|tcpflow|ngrep|chaosreader|ssldump|httpry|darkstat|arpspoof|arpoison|iodine|ptunnel|ptunnel-ng|httptunnel|hans|icmptx|miredo|dbd|sbd|cymothoa|chisel|pwncat|pyrdp|evil-winrm|netexec|l0phtcrack|rainbowcrack|pyrit|bkhive|ophcrack-tables|hashcat-data|crowbar|sucrack|thc-pptp-bruter|wordlists|seclists|eaphammer|hostapd-wpe|btscanner|bluelog|blueranger|redfang|spooftooph|voiphopper|inviteflood|iaxflood|rtpflood|slowloris|goldeneye|torshammer|thc-ssl-dos|hulk|logkeys|sslsplit|hashid|hcxtools|hcxdumptool|scanmem|gameconqueror|arp-scan)$'
RE_PROHIB_GAMES='^(aisleriot|sol|gnome-mahjongg|gnome-mines|gnome-sudoku|gnome-chess|gnome-robots|gnome-tetravex|gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|gnome-2048|four-in-a-row|five-or-more|hitori|iagno|lightsoff|quadrapassel|swell-foop|tali|sgt-puzzles|freeciv|freeciv-server|freeciv-client-gtk3|freeciv-client-gtk4|minetest|minetest-server|luanti|supertux|supertuxkart|0ad|wesnoth|wesnoth-core|openttd|frozen-bubble|pingus|neverball|neverputt|extremetuxracer|xonotic|armagetronad|chromium-bsu|freedoom|prboom-plus|openarena|nethack-console|nethack-x11|bsdgames|pacman4console|ninvaders|moon-buggy|steam|steam-installer|steam-launcher|lutris|playonlinux|mahjongg|kpat|ksudoku|kmines|kmahjongg|knights|kdegames|pychess|gnuchess|xboard|tuxpaint|tuxmath|tuxtype|warzone2100|alien-arena|assaultcube|teeworlds|hedgewars|scummvm|dosbox|mame|retroarch|snes9x-gtk|fceux|mupen64plus-ui-console|dolphin-emu|pcsx2|openra|redeclipse|sauerbraten|gbrainy|kobodeluxe|xmoto|mines|solitaire|kapman|katomic|kblackbox|kblocks|kbounce|kbreakout|kdiamond|kfourinline|kgoldrunner|kigo|killbots|kiriki|kjumpingcube|klickety|klines|knetwalk|kolf|kollision|konquest|kreversi|kshisen|ksirk|ksnakeduel|kspaceduel|ksquares|ktuberling|kubrick|lskat|palapeli|picmi|granatier|bovo|bomber)$'
RE_PROHIB_P2P='^(transmission|transmission-gtk|transmission-qt|transmission-cli|transmission-common|transmission-daemon|deluge|deluged|deluge-gtk|deluge-web|qbittorrent|qbittorrent-nox|vuze|azureus|ktorrent|frostwire|rtorrent|amule|amule-daemon|nicotine|eiskaltdcpp|eiskaltdcpp-gtk|eiskaltdcpp-qt|gtk-gnutella|bittornado|tixati|fragments|biglybt|i2p|i2pd|mldonkey-server)$'
RE_PROHIB_REMOTE='^(teamviewer|anydesk|rustdesk|x11vnc|tightvncserver|tigervnc-standalone-server|tigervnc-scraping-server|vino|xrdp|realvnc-vnc-server|nomachine|remmina-plugin-vnc|krfb|x2goserver|x2goserver-xsession|tmate|tigervnc-xorg-extension|sshuttle|ngrok|dwagent|meshagent|hoptodesk)$'
RE_PROHIB_REVIEW='^(tcpdump|netcat-openbsd|socat|telnet|ftp|tnftp|tor|torbrowser-launcher|aria2|hexchat|irssi|weechat|pidgin|remmina|nfs-common|smbclient|rdesktop|freerdp2-x11|ophcrack-data|warpinator|bleachbit|wine|steghide|stegsnow|httrack|syncthing|dsniff-common)$'
RE_SEC_GAMES='(^|/)games$'
RE_GAME_SKIP='^(lib|fonts-)'

detect_prohibited_apt_preview() {
  local hits="" st sec pkg
  while IFS='|' read -r st sec pkg; do
    [[ "$st" == *" ok installed" && -n "$pkg" ]] || continue
    [[ "$pkg" =~ $SCORING_REGEX ]] && continue
    if in_list "$pkg" "$PROHIBITED_SOFTWARE" \
       || [[ "$pkg" =~ $RE_PROHIB_HACKING ]] \
       || [[ "$pkg" =~ $RE_PROHIB_GAMES ]] \
       || { [[ "$sec" =~ $RE_SEC_GAMES ]] && [[ ! "$pkg" =~ $RE_GAME_SKIP ]]; } \
       || [[ "$pkg" =~ $RE_PROHIB_P2P ]] \
       || [[ "$pkg" =~ $RE_PROHIB_REMOTE ]]; then
      # Slowest test last: it only runs for packages that already look prohibited
      is_critical_service "$pkg" || hits+=" $pkg"
    fi
  done < <(dpkg-query -W -f='${Status}|${Section}|${Package}\n' 2>/dev/null || true)
  printf '%s' "$hits" | xargs 2>/dev/null || true
}

# Unified service catalog: "keywords|packages|units_incl_sockets|ufw_ports|tier"
# tiers: bad (legacy insecure) | careful (e.g. ssh) | situational | desktop
SERVICE_CATALOG=(
  "ssh sshd openssh|openssh-server|ssh.service sshd.service ssh.socket|22/tcp|careful"
  "apache apache2 httpd web http https|apache2|apache2.service httpd.service|80/tcp 443/tcp|situational"
  "nginx web http https|nginx nginx-core nginx-full nginx-light|nginx.service|80/tcp 443/tcp|situational"
  "lighttpd web http https|lighttpd|lighttpd.service|80/tcp 443/tcp|situational"
  "vsftpd ftp|vsftpd|vsftpd.service|21/tcp|situational"
  "proftpd ftp|proftpd-core proftpd-basic proftpd|proftpd.service|21/tcp|situational"
  "pure-ftpd pureftpd ftp|pure-ftpd pure-ftpd-common|pure-ftpd.service|21/tcp|situational"
  "samba smb smbd fileshare|samba|smbd.service nmbd.service samba-ad-dc.service|137/udp 138/udp 139/tcp 445/tcp|situational"
  "mysql mariadb sql db database|mysql-server mariadb-server|mysql.service mariadb.service|3306/tcp|situational"
  "postgres postgresql sql db database|postgresql|postgresql.service|5432/tcp|situational"
  "nfs|nfs-kernel-server|nfs-server.service nfs-kernel-server.service|2049/tcp|situational"
  "rpcbind portmap|rpcbind|rpcbind.service rpcbind.socket|111/tcp 111/udp|situational"
  "bind bind9 named dns|bind9|bind9.service named.service|53/tcp 53/udp|situational"
  "dnsmasq dns dhcp|dnsmasq|dnsmasq.service|53/tcp 53/udp 67/udp|situational"
  "dhcp isc-dhcp-server|isc-dhcp-server|isc-dhcp-server.service|67/udp|situational"
  "postfix smtp mail|postfix|postfix.service|25/tcp|situational"
  "exim exim4 smtp mail|exim4 exim4-daemon-light exim4-daemon-heavy|exim4.service|25/tcp|situational"
  "sendmail smtp mail|sendmail|sendmail.service|25/tcp|situational"
  "dovecot imap pop3 mail|dovecot-core dovecot-imapd dovecot-pop3d|dovecot.service|110/tcp 143/tcp 993/tcp 995/tcp|situational"
  "snmp snmpd snmptrapd|snmpd snmp snmptrapd|snmpd.service snmptrapd.service|161/udp|situational"
  "nagios nrpe|nagios-nrpe-server|nagios-nrpe-server.service|5666/tcp|situational"
  "zabbix|zabbix-agent zabbix-agent2|zabbix-agent.service zabbix-agent2.service|10050/tcp|situational"
  "puppet|puppet puppet-agent|puppet.service||situational"
  "salt|salt-minion|salt-minion.service||situational"
  "cockpit|cockpit cockpit-ws|cockpit.socket cockpit.service|9090/tcp|situational"
  "webmin|webmin|webmin.service|10000/tcp|situational"
  "cups print printer|cups cups-daemon|cups.service cups.socket cups.path cups-browsed.service|631/tcp|desktop"
  "avahi mdns|avahi-daemon|avahi-daemon.service avahi-daemon.socket||desktop"
  "telnet telnetd|telnetd inetutils-telnetd telnetd-ssl|telnet.socket inetutils-telnetd.service|23/tcp|bad"
  "inetd xinetd|openbsd-inetd inetutils-inetd xinetd|inetd.service openbsd-inetd.service xinetd.service||bad"
  "rsh rlogin rexec|rsh-server rsh-redone-server|rsh.socket rlogin.socket rexec.socket||bad"
  "talk talkd|talkd inetutils-talkd|talk.service talk.socket||bad"
  "nis ypbind ypserv|nis|ypbind.service ypserv.service||bad"
  "tftp tftpd|tftpd-hpa atftpd tftpd|tftpd-hpa.service atftpd.service|69/udp|bad"
  "vnc x11vnc vino|x11vnc vino tigervnc-standalone-server tightvncserver|x11vnc.service vino-server.service|5900/tcp|situational"
  "rdp xrdp|xrdp|xrdp.service xrdp-sesman.service|3389/tcp|situational"
  "squid proxy|squid|squid.service|3128/tcp|situational"
  "ldap slapd|slapd|slapd.service|389/tcp 636/tcp|situational"
  "minecraft narniacraft mc||minecraft.service|25565/tcp|situational"
  "elasticsearch elastic es|elasticsearch|elasticsearch.service|9200/tcp|situational"
  "kibana|kibana|kibana.service|5601/tcp|situational"
  "logstash|logstash|logstash.service|5044/tcp|situational"
  "filebeat|filebeat|filebeat.service||situational"
  "rsync rsyncd||rsync.service|873/tcp|situational"
  "memcached|memcached|memcached.service|11211/tcp|situational"
  "redis|redis-server|redis-server.service redis.service|6379/tcp|situational"
  "mosquitto mqtt|mosquitto|mosquitto.service|1883/tcp|situational"
  "tomcat tomcat9 tomcat10|tomcat9 tomcat10|tomcat9.service tomcat10.service tomcat.service|8080/tcp|situational"
  "dropbear|dropbear dropbear-bin|dropbear.service|22/tcp|situational"
  "mongodb mongod|mongodb-org-server mongodb-server|mongod.service mongodb.service|27017/tcp|situational"
  "couchdb|couchdb|couchdb.service|5984/tcp|situational"
  "influxdb|influxdb|influxdb.service|8086/tcp|situational"
  "rabbitmq|rabbitmq-server|rabbitmq-server.service|5672/tcp|situational"
  "jenkins|jenkins|jenkins.service|8080/tcp|situational"
  "grafana|grafana grafana-server|grafana-server.service|3000/tcp|situational"
  "haproxy|haproxy|haproxy.service|80/tcp 443/tcp|situational"
  "varnish|varnish|varnish.service|6081/tcp|situational"
  "tinyproxy|tinyproxy tinyproxy-bin|tinyproxy.service|8888/tcp|situational"
  "privoxy|privoxy|privoxy.service|8118/tcp|situational"
  "danted|dante-server|danted.service|1080/tcp|situational"
  "torproxy|tor|tor.service|9050/tcp|situational"
  "stunnel|stunnel4|stunnel4.service||situational"
  "openvpn|openvpn|openvpn.service|1194/udp|situational"
  "asterisk|asterisk|asterisk.service|5060/udp|situational"
  "minidlna|minidlna|minidlna.service|8200/tcp 1900/udp|situational"
  "icecast icecast2|icecast2|icecast2.service|8000/tcp|situational"
  "netatalk|netatalk|netatalk.service|548/tcp|situational"
  "syncthing|syncthing||22000/tcp|situational"
  "fingerd finger|fingerd cfingerd efingerd|||bad"
  "rwhod rusersd rstatd|rwhod rusersd rstatd|rwhod.service rusersd.service rstatd.service||bad"
  "journal-gatewayd journal-remote|systemd-journal-remote|systemd-journal-gatewayd.socket systemd-journal-gatewayd.service systemd-journal-remote.socket systemd-journal-remote.service|19531/tcp 19532/tcp|bad"
  "irc ircd|inspircd ngircd ircd-hybrid|inspircd.service ngircd.service ircd-hybrid.service|6667/tcp|situational"
)

SECTIONS=(
  "users|Users, groups, hidden accounts & password sync|sec_users"
  "passwords|Password policy, PAM backdoors & lockout|sec_passwords"
  "sudoers|Sudoers audit & remediation|sec_sudoers"
  "permissions|File, home, SUID/SGID, cap & sticky perms|sec_permissions"
  "firewall|UFW firewall & critical port protection|sec_firewall"
  "ssh|OpenSSH direct hardening & drop-in cleanup|sec_ssh"
  "services|System services, sockets & listening ports|sec_services"
  "apps|Critical service hardening (Web/PHP/FTP/SMB/DB/Mail/DNS/Docker)|sec_apps"
  "kernel|Kernel sysctl (34 keys) & core dump hardening|sec_kernel"
  "software|Prohibited APT, Snap, Flatpak & loose tools|sec_software"
  "files|Prohibited media (25 exts) & sensitive data|sec_files"
  "backdoors|Deep persistence, webshells & backdoor hunter|sec_backdoors"
  "updates|APT trust, daily updates, dist-upgrade & snap|sec_updates"
  "apparmor|AppArmor kernel param & profile enforcement|sec_apparmor"
  "logging|Logging, rsyslog, auditd rules & /var/log perms|sec_logging"
  "desktop|LightDM, GDM3, SDDM, Ctrl+Alt+Del & dconf|sec_desktop"
  "browser|Firefox prefs.js/user.js & locked policies|sec_browser"
)

# -----------------------------------------------------------------------------
# Output & Logging Helpers
# -----------------------------------------------------------------------------
setup_colors() {
  if [[ -t 1 && $NO_COLOR -eq 0 ]]; then
    # shellcheck disable=SC2034
    C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YLW=$'\e[33m'
    # shellcheck disable=SC2034
    C_BLU=$'\e[34m'; C_MAG=$'\e[35m'; C_CYN=$'\e[36m'
    C_BLD=$'\e[1m';  C_DIM=$'\e[2m';  C_RST=$'\e[0m'
  else
    C_RED=""; C_GRN=""; C_YLW=""; C_BLU=""; C_CYN=""
    # shellcheck disable=SC2034
    C_MAG=""
    C_BLD=""; C_DIM=""; C_RST=""
  fi
}

init_workdir() {
  # Two runs can start in the same second: the second one must not take over the folder of the first, or nothing could be undone
  local n=1 id="$RUN_ID"
  mkdir -p "$WORK_DIR/backups"
  until mkdir "$BACKUP_DIR" 2>/dev/null; do
    [[ -d "$BACKUP_DIR" ]] || { echo "Cannot create $BACKUP_DIR." >&2; exit 1; }
    n=$((n + 1)); RUN_ID="$id-$n"; BACKUP_DIR="$WORK_DIR/backups/$RUN_ID"
  done
  MANIFEST="$BACKUP_DIR/manifest.tsv"; LOG_FILE="$WORK_DIR/run-$RUN_ID.log"; REPORT_FILE="$WORK_DIR/findings-$RUN_ID.txt"
  chmod 700 "$WORK_DIR" "$BACKUP_DIR"
  : > "$LOG_FILE"
  : > "$REPORT_FILE"
  : > "$MANIFEST"
  chmod 600 "$LOG_FILE" "$REPORT_FILE" "$MANIFEST"
}

_log() {
  printf '%s %s\n' "$(date '+%H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null || true
}

banner() {
  printf '\n%s%s=== %s ===%s\n' "$C_BLD" "$C_CYN" "$*" "$C_RST"
  _log "=== $* ==="
  printf '\n=== %s ===\n' "$*" >> "$REPORT_FILE" 2>/dev/null || true
}

finding() {
  local level="$1"; shift
  local msg="${*//$'\n'/?}"   # a file name must not be able to fake a second line
  if [[ "$level" == "FIXED" && "${EDIT_ERR:-0}" -ne 0 ]]; then
    level="WARN"
    msg="NOT (fully) fixed, a change failed (check permissions and lsattr): $msg"
  fi
  [[ "$level" == "FIXED" || "$msg" == "NOT (fully) fixed"* ]] && EDIT_ERR=0
  case "$level" in
    CRITICAL) CNT_CRIT=$((CNT_CRIT + 1)); printf '%s[CRITICAL]%s %s\n' "$C_RED$C_BLD" "$C_RST" "$msg" ;;
    HIGH)     CNT_HIGH=$((CNT_HIGH + 1)); printf '%s[HIGH]%s     %s\n' "$C_RED" "$C_RST" "$msg" ;;
    WARN)     CNT_WARN=$((CNT_WARN + 1)); printf '%s[WARN]%s     %s\n' "$C_YLW" "$C_RST" "$msg" ;;
    INFO)     CNT_INFO=$((CNT_INFO + 1)); printf '%s[INFO]%s     %s\n' "$C_BLU" "$C_RST" "$msg" ;;
    FIXED)    CNT_FIXED=$((CNT_FIXED + 1)); printf '%s[FIXED]%s    %s\n' "$C_GRN" "$C_RST" "$msg" ;;
    SKIP)     printf '%s[SKIP]%s     %s\n' "$C_DIM" "$C_RST" "$msg" ;;
  esac
  printf '[%s] %s\n' "$level" "$msg" >> "$REPORT_FILE" 2>/dev/null || true
  _log "[$level] $msg"
}

ask_yes_no() {
  EDIT_ERR=0
  local prompt="$1"
  local destructive="${2:-no}"
  if [[ "$MODE" == "audit" ]]; then
    return 1
  fi
  if [[ "$prompt" =~ ^(Remove|Delete|Purge|Kill|Stop|Disable|Comment|Back\ up\ and\ delete|Safely|Put\ the\ real|Give|Move|Restore) && "$prompt" == */*/* ]]; then
    if readme_knows_path "$prompt"; then
      if [[ "$README_SAYS" != "${README_SHOWN:-}" ]]; then finding WARN "Kept, the README says: $README_SAYS (not asked: $prompt)"; fi
      return 1
    elif [[ $README_ASK -eq 1 ]]; then
      [[ "$README_SAYS" == "${README_SHOWN:-}" ]] || finding WARN "The README mentions it: $README_SAYS"
      destructive=destructive
    fi
  fi
  if [[ $ASSUME_YES -eq 1 && "$destructive" != "destructive" ]]; then
    return 0
  fi
  local ans=""
  if [[ -t 0 ]]; then
    read -r -p "${C_YLW}? ${prompt} [y/N]: ${C_RST}" ans || return 1
  elif { : </dev/tty; } 2>/dev/null; then
    read -r -p "${C_YLW}? ${prompt} [y/N]: ${C_RST}" ans </dev/tty || return 1
  else
    read -r ans || return 1
  fi
  [[ "$ans" =~ ^[Yy]([Ee][Ss])?$ ]]
}

# -----------------------------------------------------------------------------
# Backup & Undo Engine
# -----------------------------------------------------------------------------
backup_file() {
  # Without a copy nothing may be changed, so a failed backup stops the run
  case "$1" in   # files that change together
    /etc/group) try_backup /etc/gshadow ;;
    /etc/passwd) try_backup /etc/subuid; try_backup /etc/subgid ;;
  esac
  try_backup "$1" && return 0
  finding CRITICAL "Could not back up $1 (disk full?). Stopping here; nothing else was changed."
  echo "  Undo what was done so far with: sudo bash $0 --undo $RUN_ID" >&2
  ON_PURPOSE=1
  exit 1
}

end_line() {
  # Before adding to a file: make sure its last line is finished
  [[ -s "$1" && -n "$(tail -c1 "$1")" ]] && echo >> "$1"
  return 0
}

make_dirs() {
  # mkdir -p that --undo can take back (it removes these directories if they are empty again)
  local d parent new
  for d in "$@"; do
    new=()
    parent="$d"
    while [[ ! -d "$parent" && "$parent" == /*/* ]]; do new=("$parent" "${new[@]}"); parent="$(dirname "$parent")"; done
    mkdir -p "$d" || { EDIT_ERR=1; continue; }
    for parent in "${new[@]}"; do printf 'DIR\t%s\t-\t-\t-\n' "$parent" >> "$MANIFEST"; done
  done
}

record_unit() {
  # Remember whether a unit was enabled and running, before it is stopped or masked
  [[ $HAS_SYSTEMD -eq 1 ]] || return 0
  grep -qF "UNIT"$'\t'"$1"$'\t' "$MANIFEST" 2>/dev/null && return 0
  local en act
  en="$(systemctl is-enabled "$1" 2>/dev/null)"
  act="$(systemctl is-active "$1" 2>/dev/null)"
  printf 'UNIT\t%s\t%s\t%s\t-\n' "$1" "${en:-none}" "${act:-none}" >> "$MANIFEST"
  # "disable" also deletes the link of a unit that lies somewhere else
  if [[ -L "/etc/systemd/system/$1" ]]; then record_link "/etc/systemd/system/$1"; fi
}

record_link() {
  # Remember a symlink, or that there is none yet, before it is removed or made
  if [[ -L "$1" ]]; then
    printf 'LINK\t%s\t%s\t-\t-\n' "$1" "$(readlink "$1")" >> "$MANIFEST"
  elif [[ ! -e "$1" ]]; then
    printf 'CREATED\t%s\t-\t-\t-\n' "$1" >> "$MANIFEST"
  fi
}

readme_root_key() {
  # Does something sign in as root with a key? "Root must not log in over SSH" is an order, "backup01 signs in as root with a key" is a need
  local line
  README_SAYS=""
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    README_SAYS="$line"
    # "not with a password, only with a key" is no prohibition
    line="$(sed -E 's/[^.,;:]*password[^.,;:]*//Ig' <<< "$line")"
    grep -qiE "\\b(no|not|never|nobody|no one|cannot|disabled?|off|denied|deny|blocked?|prohibited|forbidden|against|instead|risk|without|sudo)\\b|n't\\b" <<< "$line" && continue
    grep -qiE '\bkeys?\b|\b(log|sign)(s|ged|ging|ed|ing)? ?(in|on)\b|\bconnects?\b|\bcop(y|ies)\b|\bfetch' <<< "$line" && return 0
  done < <(readme_lines 'ssh|log(s|ged|ging)? ?in|logins?|sign(s|ed|ing)? ?in|connects?|key' | grep -iw root)
  return 1
}

close_to_others() {
  # Take the right to write from everybody. In a web folder the web server keeps it, or a guest book or an upload stops working
  local g="" w
  if [[ -z "${WEB_DIRS_KNOWN:-}" ]]; then WEB_DIRS_KNOWN=1; mapfile -t WEB_DIRS < <(web_roots); fi
  for w in "${WEB_DIRS[@]}"; do [[ "$1" == "$w"/* ]] && g=www-data; done
  record_mode "$1"
  if [[ -n "$g" && ( -d "$1" || ! -x "$1" ) ]] && getent group "$g" >/dev/null; then
    try chgrp "$g" "$1"
    try chmod g+w,o-w "$1"
  elif [[ -f "$1" && "$(stat -c %G "$1")" == root ]]; then
    try chmod go-w "$1"
  else
    try chmod o-w "$1"
  fi
}

record_mode() {
  # Remember mode and owner before a chmod or chown (no copy of the content)
  local m
  [[ -e "$1" && "$1" != *[$'\t\n']* ]] || return 0
  grep -qF "MODE"$'\t'"$1"$'\t' "$MANIFEST" 2>/dev/null && return 0
  m="$(stat -Lc '%a	%u:%g' "$1")" || return 0
  printf 'MODE\t%s\t-\t%s\n' "$1" "$m" >> "$MANIFEST"
}

try_backup() {
  [[ "${_STAGE_QUIET:-0}" -eq 1 ]] && return 0
  local src="$1"
  [[ -e "$src" ]] || return 0
  # Follow symlinks (e.g. sites-enabled/*): copying only the link saves no content
  [[ -L "$src" ]] && src="$(readlink -f "$src")"
  local rel="${src#/}"
  local dst="$BACKUP_DIR/$rel"
  if [[ -e "$dst" ]]; then
    return 0
  fi
  mkdir -p "$(dirname "$dst")" 2>/dev/null || return 1
  if ! cp -a "$src" "$dst" 2>/dev/null; then
    rm -rf -- "$dst"
    return 1
  fi
  local mode owner
  mode="$(stat -c '%a' "$src" 2>/dev/null || echo '644')"
  owner="$(stat -c '%u:%g' "$src" 2>/dev/null || echo '0:0')"
  if [[ "$src" == *[$'\t\n']* ]]; then   # such names would break the manifest lines
    printf 'FILE64\t%s\t%s\t%s\t%s\n' "$(printf '%s' "$src" | base64 -w0)" "$(printf '%s' "$dst" | base64 -w0)" "$mode" "$owner" >> "$MANIFEST" || return 1
  else
    printf 'FILE\t%s\t%s\t%s\t%s\n' "$src" "$dst" "$mode" "$owner" >> "$MANIFEST" || return 1
  fi
}

restore_backup() {
  local src="$1"
  [[ -L "$src" ]] && src="$(readlink -f "$src")"
  local rel="${src#/}"
  local dst="$BACKUP_DIR/$rel"
  if [[ -e "$dst" ]]; then
    cp -a "$dst" "$src"
    return 0
  fi
  return 1
}

record_created_file() {
  [[ "${_STAGE_QUIET:-0}" -eq 1 ]] && return 0
  local path="$1"
  # Already there (e.g. second run): back it up, or --undo would delete it
  if [[ -e "$path" ]]; then
    backup_file "$path"
    return 0
  fi
  printf 'CREATED\t%s\t-\t-\t-\n' "$path" >> "$MANIFEST"
}

run_undo() {
  local target_id="$1"
  if [[ ! "$target_id" =~ ^[0-9]{8}-[0-9]{6}(-[0-9]+)?$ ]]; then
    echo "Not a valid run ID: '$target_id'. Available runs:" >&2
    ls -1 "$WORK_DIR/backups" 2>/dev/null >&2
    exit 1
  fi
  local bdir="$WORK_DIR/backups/$target_id"
  local man="$bdir/manifest.tsv"
  if [[ ! -f "$man" ]]; then
    echo "Undo manifest not found: $man" >&2
    echo "Available runs:" >&2
    ls -1 "$WORK_DIR/backups" 2>/dev/null || echo "  (none)" >&2
    exit 1
  fi
  echo "Restoring changes from run $target_id..."
  local lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done < "$man"

  local i kind src dst mode owner units=() smbd_was=0
  # smbd keeps its password database open: do not write it underneath a running server
  if grep -q $'^FILE\t[^\t]*/passdb\.tdb\t' "$man" && unit_active smbd; then
    smbd_was=1
    systemctl stop smbd >/dev/null 2>&1
  fi
  for (( i=${#lines[@]}-1; i>=0; i-- )); do
    IFS=$'\t' read -r kind src dst mode owner <<< "${lines[$i]}"
    if [[ "$kind" == "FILE64" ]]; then
      kind="FILE"
      src="$(printf '%s' "$src" | base64 -d; printf x)"; src="${src%x}"
      dst="$(printf '%s' "$dst" | base64 -d; printf x)"; dst="${dst%x}"
    fi
    if [[ "$kind" == "MODE" ]]; then
      if [[ -e "$src" ]] && chown "$owner" "$src" && chmod "$mode" "$src"; then
        echo "  Restored mode: $src ($mode)"
      else
        echo "  NOT restored (mode $mode): $src"
      fi
      continue
    elif [[ "$kind" == "HOLD" ]]; then
      apt-mark hold "$src" >/dev/null 2>&1 && echo "  Held again: $src"
      continue
    elif [[ "$kind" == "DIR" ]]; then
      rmdir "$src" 2>/dev/null && echo "  Removed empty directory: $src"
      continue
    elif [[ "$kind" == "LINK" ]]; then
      mkdir -p "$(dirname "$src")" 2>/dev/null
      ln -sfn "$dst" "$src" && echo "  Restored link: $src"
      continue
    elif [[ "$kind" == "UNIT" ]]; then
      units+=("${lines[$i]}")   # after the files: the unit file itself may have to come back first
      continue
    elif [[ "$kind" == "FILE" && ! -e "$dst" ]]; then
      echo "  NOT restored (copy is missing): $src"
      continue
    fi
    if [[ "$kind" == "FILE" ]]; then
      mkdir -p "$(dirname "$src")" 2>/dev/null
      if [[ -d "$dst" ]]; then
        # Also when the directory still exists, e.g. because it held a file of your own
        mkdir -p "$src" 2>/dev/null
        cp -a "$dst/." "$src/" 2>/dev/null
      else
        cp -a "$dst" "$src" 2>/dev/null
      fi || { echo "  NOT restored (could not write): $src"; continue; }
      chown "$owner" "$src" 2>/dev/null
      chmod "$mode" "$src" 2>/dev/null
      echo "  Restored: $src (mode $mode)"
    elif [[ "$kind" == "CREATED" ]] && [[ -e "$src" || -L "$src" ]]; then
      rm -f "$src"
      echo "  Removed created file: $src"
    fi
  done
  grep -q '/etc/dconf/' "$man" && [[ -d /etc/dconf/db/local.d ]] && command -v dconf >/dev/null 2>&1 && dconf update 2>/dev/null
  if grep -q $'^FILE\t/etc/ufw/' "$man" && command -v ufw >/dev/null 2>&1; then
    if grep -q '^ENABLED=yes' /etc/ufw/ufw.conf; then ufw reload >/dev/null 2>&1; else ufw --force disable >/dev/null 2>&1; fi
    echo "  Firewall (UFW) is back to its earlier state."
  fi
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    systemctl daemon-reload >/dev/null 2>&1
    (( smbd_was == 1 )) && systemctl start smbd >/dev/null 2>&1
    # Only gives back what the run took away; nothing is stopped here
    local u was_en was_act
    for i in "${units[@]}"; do
      IFS=$'\t' read -r _ u was_en was_act _ <<< "$i"
      if [[ "$was_en" != masked* && "$(systemctl is-enabled "$u" 2>/dev/null)" == masked* ]]; then
        systemctl unmask "$u" >/dev/null 2>&1 && echo "  Unmasked again: $u"
      fi
      if [[ "$was_en" == disabled ]] && [[ "$(systemctl is-enabled "$u" 2>/dev/null)" == enabled ]]; then
        systemctl disable "$u" >/dev/null 2>&1 && echo "  Does not start at boot again, as before: $u"
      fi
      [[ "$was_en" == enabled* || "$was_act" == active ]] || continue
      if ! unit_exists "$u"; then
        echo "  NOT restored (the service is gone, probably its package was removed): $u"
        continue
      fi
      [[ "$was_en" == enabled* ]] && systemctl enable "$u" >/dev/null 2>&1
      [[ "$was_act" == active ]] && systemctl start "$u" >/dev/null 2>&1
      if [[ "$was_act" == active ]] && ! unit_active "$u"; then
        echo "  NOT running again: $u (see 'journalctl -u $u')"
      elif [[ "$was_en" == enabled* ]] && ! unit_enabled "$u"; then
        echo "  NOT back: $u does not start at boot any more (its package was probably removed: install it again)"
      else
        echo "  Service is back as it was: $u ($was_en, $was_act)"
      fi
    done
  fi
  echo "Undo complete for $target_id. Reboot, or reload affected services (e.g., ssh, ufw, sysctl)."
  echo "Not undone: removed packages, changed group membership of deleted users, file capabilities and ACLs,"
  echo "  killed programs, services the run started, changes inside databases (MySQL), removed snaps and flatpaks."
  exit 0
}

# -----------------------------------------------------------------------------
# Shared System & File Helpers
# -----------------------------------------------------------------------------
normalize_list() {
  # No xargs here: one stray apostrophe in a README would make it drop the list
  local items=()
  IFS=$' \t\n' read -r -d '' -a items < <(printf '%s\0' "${1//[,$'\r'$'\n']/ }") || true
  printf '%s\n' "${items[*]:-}"
}

sed_i() {
  # sed -E in place, keeps symlinks, remembers a failure for the next FIXED message
  sed -i --follow-symlinks -E "$@" 2>/dev/null || { EDIT_ERR=1; return 1; }
}

try() { "$@" >/dev/null 2>&1 || { EDIT_ERR=1; return 1; }; }

template_starters() {
  # The sockets, timers and path units that start NAME@.service
  local f
  { unit_exists "$1.socket" && [[ "$(systemctl show -p Accept --value "$1.socket" 2>/dev/null)" == yes ]] && echo "$1.socket"
    for f in /etc/systemd/system/*.{socket,timer,path} /usr/lib/systemd/system/*.{socket,timer,path} /usr/local/lib/systemd/system/*.{socket,timer,path}; do
      [[ -f "$f" ]] && grep -qE "^[[:space:]]*(Service|Unit)=$1@" "$f" && echo "${f##*/}"
    done; } | sort -u
}

stop_units() {
  # Stop and disable units, then check that they really are
  local u t found=0 base
  [[ $HAS_SYSTEMD -eq 1 ]] || { EDIT_ERR=1; return 1; }
  for u in "$@"; do
    unit_exists "$u" || continue
    found=1
    if [[ "$u" == *@.service ]]; then
      # A template: a socket or timer starts one copy of it for each connection, and systemd does not name it under TriggeredBy
      base="${u%@.service}"
      for t in $(template_starters "$base"); do
        [[ " $* " == *" $t "* ]] && continue
        record_unit "$t"
        systemctl disable --now "$t" >/dev/null 2>&1 || true
        if unit_active "$t" || unit_enabled "$t"; then EDIT_ERR=1; fi
        finding INFO "Also stopped $t, which starts $u."
      done
      for t in $(systemctl list-units --all --plain --no-legend --no-pager "$base@*.service" 2>/dev/null | awk '{print $1}'); do
        systemctl disable --now "$t" >/dev/null 2>&1; systemctl stop "$t" >/dev/null 2>&1
        unit_active "$t" && EDIT_ERR=1
      done
      continue
    fi
    # A timer, socket or path unit would start it again
    for t in $(systemctl show -p TriggeredBy --value "$u" 2>/dev/null); do
      [[ " $* " == *" $t "* ]] && continue
      record_unit "$t"
      systemctl disable --now "$t" >/dev/null 2>&1 || true
      if unit_active "$t" || unit_enabled "$t"; then EDIT_ERR=1; fi
      finding INFO "Also stopped $t, which starts $u."
    done
    record_unit "$u"
    systemctl disable --now "$u" >/dev/null 2>&1 || true
    if unit_active "$u" || unit_enabled "$u"; then EDIT_ERR=1; fi
  done
  (( found == 1 )) || EDIT_ERR=1
  (( EDIT_ERR == 0 ))
}

stop_user_unit() {
  # A unit in ~/.config/systemd/user belongs to the systemd of that user, not to the system
  local file="$1" base="${1##*/}" dir="${1%/*}" owner uid l t
  owner="$(stat -c %U "${dir%/.config/systemd/user}" 2>/dev/null)"
  if ! uid="$(id -u "$owner" 2>/dev/null)"; then
    # The account is gone, so nothing of it runs any more: only the files are left
    find "$dir" -type l -name "$base" -delete 2>/dev/null
    backup_file "$file"; rm -f -- "$file" || EDIT_ERR=1
    (( EDIT_ERR == 0 )); return
  fi
  uctl() { timeout 20 runuser -u "$owner" -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user "$@" 2>/dev/null; }
  for t in $(uctl show -p TriggeredBy --value "$base") "$base"; do
    while IFS= read -r l; do record_link "$l"; done < <(find "$dir" -type l -name "$t" 2>/dev/null)
    uctl disable --now "$t" >/dev/null
    find "$dir" -type l -name "$t" -delete 2>/dev/null   # also when no session of that user is running
    [[ "$(uctl is-active "$t")" == active ]] && EDIT_ERR=1
  done
  backup_file "$file"
  rm -f -- "$file" || EDIT_ERR=1
  uctl daemon-reload >/dev/null
  (( EDIT_ERR == 0 ))
}

start_later() {
  # It failed at boot and works now, without any change: it was too early, for example before the network was there
  local d="/etc/systemd/system/$1.d" f
  f="$d/ccp-later.conf"
  [[ -f "$f" ]] && return 0
  finding WARN "$1 failed at the last start of this computer, but it starts now. It would probably fail again after the next restart."
  if ask_yes_no "Let $1 wait for the network at boot, and try again if it fails (a small file for systemd, the settings of the program stay as they are)?"; then
    mkdir -p "$d"; record_created_file "$f"
    printf '# Written by ccp-script.sh: this service failed at boot and worked later\n[Unit]\nWants=network-online.target\nAfter=network-online.target nss-lookup.target\nStartLimitIntervalSec=0\n[Service]\nRestart=on-failure\nRestartSec=5\n' > "$f" || EDIT_ERR=1
    systemctl daemon-reload >/dev/null 2>&1; unit_active "$1" || EDIT_ERR=1
    finding FIXED "$1 waits for the network at boot and tries again."
  fi
}

log_loop() {
  # Filebeat reads the system log and sends it to Logstash. What Logstash writes itself (for example an error with the whole message in it,
  # for each message that Elasticsearch refuses) lands in the system log, and is sent again: gigabytes in minutes, until the disk is full
  local f=/etc/rsyslog.d/00-ccp-logstash.conf
  [[ -f /etc/filebeat/modules.d/system.yml || -n "$(grep -lsE '^[^#]*/var/log/(syslog|messages|\*)' /etc/filebeat/filebeat.yml /etc/filebeat/inputs.d/*.yml)" ]] || return 0
  grep -qsE '^[[:space:]]*(output\.logstash|output:[[:space:]]*$)' /etc/filebeat/filebeat.yml && [[ -d /etc/logstash ]] || return 0
  [[ ! -f "$f" ]] || return 0
  finding HIGH "Filebeat sends the system log to Logstash, and Logstash writes its own messages into the system log: they go around in a circle, and the disk gets full."
  if ask_yes_no "Leave the messages of Logstash and Filebeat out of /var/log/syslog ($f)? They stay in the journal and in /var/log/logstash"; then
    record_created_file "$f"
    printf '# Written by ccp-script.sh: Filebeat sends this log to Logstash, so their own messages must not come back into it\n:programname, isequal, "logstash" stop\n:programname, isequal, "filebeat" stop\n' > "$f" || EDIT_ERR=1
    if ! command -v rsyslogd >/dev/null 2>&1 || rsyslogd -N1 >/dev/null 2>&1; then
      unit_active rsyslog && restart_or_rollback rsyslog "$f"
      finding FIXED "The messages of Logstash and Filebeat do not come back into the system log."
    else
      rm -f "$f"; finding WARN "rsyslog did not accept the rule, so it is gone again. Switch the module off if the disk gets full: filebeat modules disable system"
    fi
  fi
}

started_ok() {
  # "systemctl enable --now" also succeeds for a service that dies right after its start
  sleep 1
  unit_active "$1" && return 0
  finding WARN "'$1' does not stay running: $(journalctl -u "$1" -n 4 -o cat --no-pager 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
  return 1
}

free_mb() { df -Pm /usr /var /var/cache/apt 2>/dev/null | awk 'NR > 1 && (m == "" || $4 < m) {m = $4} END {print m + 0}'; }

apt_mb() {
  # apt_mb "TEXT OF APT" "Need to get" -> whole megabytes ("Need to get 12.3 MB/2,151 MB of archives" -> 13)
  LC_ALL=C awk -v key="$2" 'index($0, key) == 1 && ($0 !~ /^After/ || /additional/) {
    s = substr($0, length(key) + 1); gsub(/,/, "", s); split(s, a, /[ \/]+/); n = a[2] + 0; u = a[3]
    if (u == "GB") n *= 1000; else if (u == "kB") n /= 1000; else if (u == "B") n = 0
    print int(n) + 1; found = 1; exit } END {if (!found) print 0}' <<< "$1"
}

apt_need() {
  # Megabytes that this apt command needs: download and growth. A small package can pull in a whole new kernel.
  local plan; plan="$(LC_ALL=C apt-get "$@" --assume-no 2>/dev/null)"
  echo $(( $(apt_mb "$plan" "Need to get") + $(apt_mb "$plan" "After this operation,") ))
}

disk_reserve() {
  # Megabytes that must stay free. A full disk stops services: Elasticsearch blocks writing when a small rest is left
  local size reserve=1500
  size="$(df -Pm /usr 2>/dev/null | awk 'NR == 2 {print $2}')"
  if pkg_installed elasticsearch || pkg_installed opensearch; then (( ${size:-0} / 10 > reserve )) && reserve=$(( size / 10 )); fi
  echo "$reserve"
}

upgrade_packages() {
  # All updates at once if the disk has room for them, otherwise in small steps, important programs first.
  # Result: 0 = all, 1 = apt failed, 2 = some are left (UP_LEFT)
  local opt=(-y -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
  local need free reserve rc=0 names=() queue=() step half first='^(openssl|libssl[0-9.t]*|openssh-|sudo|firefox|chromium|bash|libc6|systemd|polkit|policykit)'
  UP_LEFT=""
  need="$(apt_need dist-upgrade)"; free="$(free_mb)"; reserve="$(disk_reserve)"
  if (( free - need >= reserve )); then
    apt-get dist-upgrade "${opt[@]}" || rc=1
  else
    finding WARN "The updates need about $need MB, and $free MB are free. They are installed in small steps, and $reserve MB stay free, because services stop when the disk is full."
    # important ones first, the kernel last, and small ones before big ones
    mapfile -t names < <(LC_ALL=C apt-get dist-upgrade --print-uris -qq -y 2>/dev/null | awk '$3 ~ /^[0-9]+$/ {n = $2; sub(/_.*/, "", n); print n, $3}' \
      | awk -v f="$first" '{print ($1 ~ f ? 0 : ($1 ~ /^linux-/ ? 2 : 1)), $2, $1}' | sort -k1,1n -k2,2n | awk '{print $3}')
    while (( ${#names[@]} > 0 )); do queue+=("${names[*]:0:60}"); names=("${names[@]:60}"); done
    while (( ${#queue[@]} > 0 )); do
      step="${queue[0]}"; queue=("${queue[@]:1}")
      read -r -a names <<< "$step"
      (( ${#names[@]} > 0 )) || continue
      if (( $(free_mb) - $(apt_need install --only-upgrade "${names[@]}") >= reserve )); then
        apt-get install --only-upgrade "${opt[@]}" "${names[@]}" || rc=1
        apt-get clean >/dev/null 2>&1
      elif (( ${#names[@]} == 1 )); then UP_LEFT+=" ${names[0]}"
      else half=$(( ${#names[@]} / 2 )); queue=("${names[*]:0:half}" "${names[*]:half}" "${queue[@]}"); fi
    done
    names=()
    # An update that came along with another one is not left over
    for step in $UP_LEFT; do grep -q "^Inst $step " < <(apt-get -s -o Debug::NoLocking=1 install --only-upgrade "$step" 2>/dev/null) && names+=("$step"); done
    UP_LEFT="${names[*]}"
  fi
  if (( rc != 0 )); then
    # Do not leave packages half installed
    apt-get clean >/dev/null 2>&1
    dpkg --configure -a --force-confdef --force-confold >/dev/null 2>&1
    apt-get -f install "${opt[@]}" >/dev/null 2>&1
  fi
  (( rc == 0 )) && [[ -n "$UP_LEFT" ]] && rc=2
  return "$rc"
}

install_updates() {
  # All updates of packages and snaps, and what they must not leave behind
  local _up_rc=0 _avail_mb=0 _nullok=0
  grep -qE '^[[:space:]]*auth[[:space:]].*pam_unix\.so.*nullok' /etc/pam.d/common-auth 2>/dev/null && _nullok=1
  apt-get clean >/dev/null 2>&1 || true
  _avail_mb="$(df -Pm / 2>/dev/null | awk 'NR==2{print $4}' || echo 0)"
  if [[ "$_avail_mb" =~ ^[0-9]+$ ]] && (( _avail_mb < 2500 )) && command -v snap >/dev/null 2>&1; then
    finding INFO "Low disk space (${_avail_mb}MB free on /) — removing disabled snap revisions before upgrade."
    drop_old_snaps
  fi
  local _ran; _ran="$(running_services)"
  upgrade_packages || _up_rc=$?
  invalidate_owned_db
  start_lost_services "$_ran"
  apt-get clean >/dev/null 2>&1 || true
  { [[ -n "$UP_LEFT" ]] || (( $(free_mb) < $(disk_reserve) + 1000 )); } && keep_room
  if command -v snap >/dev/null 2>&1; then
    refresh_snaps
  fi
  # Re-strip nullok if dist-upgrade triggered pam-auth-update
  if (( _nullok == 0 )) && grep -qE '^[[:space:]]*auth[[:space:]].*pam_unix\.so.*nullok' /etc/pam.d/common-auth 2>/dev/null; then
    backup_file /etc/pam.d/common-auth
    sed_i '/^[[:space:]]*auth[[:space:]].*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth
    finding INFO "Re-stripped nullok from /etc/pam.d/common-auth after dist-upgrade."
  fi
  if (( _up_rc == 0 && APT_UPDATE_FAILED == 1 )); then
    finding WARN "dist-upgrade ran, but the package lists are old (apt-get update failed), so updates can be missing: repair the sources or the network and run it again."
  elif (( _up_rc == 0 )); then
    finding FIXED "Completed dist-upgrade (and snap refresh if available)."
  elif (( _up_rc == 2 )); then
    finding WARN "Installed the updates that fit on the disk ($(free_mb) MB are free). Not updated: $(tr ' ' '\n' <<< "$UP_LEFT" | grep . | xargs | cut -c1-400). Make room and run: apt-get dist-upgrade"
  else
    finding WARN "Some updates failed: see the messages of apt above, and 'dpkg --audit'."
  fi
}

drop_old_snaps() {
  # snapd keeps the previous version of each snap, which takes as much room as the new one
  local name rev
  while read -r name rev; do [[ -n "$rev" ]] && snap remove "$name" --revision="$rev" >/dev/null 2>&1; done < <(snap list --all 2>/dev/null | awk '/disabled/ {print $1, $3}')
}

refresh_snaps() {
  local reserve name size left="" dropped=0
  reserve="$(disk_reserve)"
  while read -r name size; do
    [[ -n "$name" ]] || continue
    # Too little room: first take away the old versions that snapd keeps
    (( dropped == 0 && $(free_mb) - size < reserve )) && { drop_old_snaps; dropped=1; }
    if (( $(free_mb) - size >= reserve )); then timeout 600 snap refresh "$name" >/dev/null 2>&1 </dev/null
    else left+=" $name"; fi
  done < <(LC_ALL=C snap refresh --list 2>/dev/null | awk 'NR > 1 {s = $4; m = s + 0; if (s ~ /GB$/) m *= 1000; else if (s ~ /kB$/) m = 1; print ($1 == "firefox" || $1 == "chromium" ? 0 : 1), int(m) + 1, $1}' | sort -k1,1n -k2,2n | awk '{print $3, $2}')
  [[ -z "$left" ]] || finding WARN "Not refreshed, because the disk has too little room: snap(s)$left"
}

keep_room() {
  # The daily job would download the updates that were left out, and fill the disk after the next restart
  local f=/etc/apt/apt.conf.d/99ccp-room
  record_created_file "$f"
  printf '// Written by ccp-script.sh, because this disk is almost full\nAPT::Periodic::Download-Upgradeable-Packages "0";\n' > "$f" && finding INFO "The daily updates do not download everything in advance ($f), because the disk has little room."
  # The journal may take a tenth of the disk
  f=/etc/systemd/journald.conf.d/ccp-room.conf; mkdir -p "${f%/*}"; record_created_file "$f"
  printf '# Written by ccp-script.sh, because this disk is almost full\n[Journal]\nSystemMaxUse=300M\n' > "$f" && systemctl kill --kill-who=main --signal=SIGUSR2 systemd-journald >/dev/null 2>&1; systemctl restart systemd-journald >/dev/null 2>&1
}

running_services() {
  [[ $HAS_SYSTEMD -eq 1 ]] && systemctl list-units --type=service --state=running --plain --no-legend --no-pager 2>/dev/null | awk '{print $1}' | grep -vE '^(user|session|getty|serial-getty|autovt)@|^(user-runtime-dir|systemd-|packagekit|fwupd)'
}

running_containers() {
  # (without the ones that crash and start again all the time: docker ps lists them too)
  command -v docker >/dev/null 2>&1 && timeout 15 docker ps --filter status=running --format '{{.Names}}' 2>/dev/null | sort
}

start_lost_containers() {
  local c now
  [[ -n "$1" ]] || return 0
  now="$(running_containers)"
  for c in $1; do
    grep -qxF -- "$c" <<< "$now" && continue
    timeout 60 docker start "$c" >/dev/null 2>&1 </dev/null; sleep 2
    if container_ok "$c"; then finding FIXED "Started the container '$c' again: it ran before, and had stopped during this run."
    else finding CRITICAL "The container '$c' ran before and does not run now: see 'docker logs $c'. Repair this first, it can cost points."; fi
  done
}

start_lost_services() {
  # start_lost_services "LIST" [critical]: an update can stop a service without starting it again (openssh-server changes to ssh.socket)
  local u
  for u in $1; do
    unit_active "$u" && continue
    [[ -z "${2:-}" ]] || is_critical_service "$u" || continue
    # A timer starts these from time to time, they end by themselves (anacron)
    [[ "$(systemctl show -p TriggeredBy --value "$u" 2>/dev/null)" == *.timer* || "$(systemctl show -p Type --value "$u" 2>/dev/null)" == oneshot ]] && continue
    [[ "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" == loaded ]] || continue
    unit_enabled "$u" || is_critical_service "$u" || continue
    systemctl reset-failed "$u" >/dev/null 2>&1
    if systemctl start "$u" >/dev/null 2>&1 && started_ok "$u"; then finding FIXED "Started $u again: it ran before, and had stopped during this run."
    else finding CRITICAL "$u ran before and does not run now: see 'journalctl -u $u'. Repair this first, it can cost points."; fi
  done
}

comment_hits() {
  # Usage: comment_hits FILE "N:text lines from grep -n"
  # Comments out exactly the line numbers grep reported. Matching again with awk
  # is unsafe: awk reads \b as a backspace, so the line would stay active.
  local file="$1" nums tmp n old good=0
  nums="$(printf '%s\n' "$2" | sed -nE 's/^([0-9]+):.*/\1/p' | tr '\n' ' ')"
  [[ -n "${nums// /}" ]] || return 1
  backup_file "$file"
  old="$(mktemp)"; cat "$file" > "$old"
  shell_file "$file" && bash -n "$file" 2>/dev/null && good=1
  tmp="$(mktemp)"
  NUMS=" $nums" awk 'index(ENVIRON["NUMS"], " " NR " ") { print "# DISABLED-BY-CCP: " $0; next } { print }' "$file" > "$tmp" && cat "$tmp" > "$file" || EDIT_ERR=1
  rm -f "$tmp"
  for n in $nums; do
    [[ "$(sed -n "${n}p" "$file")" == "# DISABLED-BY-CCP: "* ]] || return 1
  done
  # A line out of the middle of "if ... fi" would stop everybody from signing in
  if [[ $good -eq 1 ]] && ! bash -n "$file" 2>/dev/null; then
    cat "$old" > "$file"; rm -f "$old"
    finding WARN "$file was not changed, because the rest of it would not work without these lines. Edit it by hand."
    return 1
  fi
  rm -f "$old"
}

comment_exact() {
  # Usage: comment_exact FILE "exact line" (backslashes in the line are safe)
  local hits
  hits="$(grep -nxF -- "$2" "$1" 2>/dev/null || true)"
  [[ -n "$hits" ]] && comment_hits "$1" "$hits"
}

admin_has_password() {
  # False if you, or an authorized admin, could not answer a sudo password prompt (names in NOPW).
  # "admin_has_password me" only looks at you.
  local a others="$AUTHORIZED_ADMINS"
  [[ "${1:-}" == "me" ]] && others=""
  NOPW=""
  for a in "$CURRENT_ADMIN" $others; do
    [[ -n "$a" && "$a" != "root" ]] && id "$a" >/dev/null 2>&1 || continue
    [[ "$(passwd -S "$a" 2>/dev/null | awk '{print $2}')" == P* ]] || in_list "$a" "$NOPW" || NOPW+=" $a"
  done
  [[ -z "$NOPW" ]]
}

runs_service() {
  # Does a systemd service run as this account?
  grep -qlsE "^User=[\"']?${1}[\"']?[[:space:]]*\$" /etc/systemd/system/*.service /usr/lib/systemd/system/*.service /usr/local/lib/systemd/system/*.service
}

is_human_account() {
  # Usage: is_human_account UID SHELL UID_MIN. Above UID_MAX only accounts that can
  # log in count (snap_daemon, libvirt-qemu and similar service accounts live there).
  local uid="$1" shell="$2" min="${3:-1000}"
  [[ "$uid" =~ ^[0-9]+$ ]] || return 1
  (( uid >= min && uid != 65534 )) || return 1
  if (( uid > 60000 )) && [[ "$shell" =~ (nologin|false)$ ]]; then
    return 1
  fi
}

is_stock_conffile() {
  # True if FILE is byte-identical to what its package shipped
  local file="$1" want
  [[ -n "$CONFFILES_DB" ]] || CONFFILES_DB="$(dpkg-query -W -f='${Conffiles}\n' 2>/dev/null || true)"
  want="$(awk -v f="$file" '$1 == f {print $2; exit}' <<< "$CONFFILES_DB")"
  [[ -n "$want" && "$(md5sum "$file" 2>/dev/null | cut -d' ' -f1)" == "$want" ]]
}

check_search_paths() {
  # A folder like /tmp in the search path: whoever puts a program "ls" there has it run by others, also by root
  local f hits n new
  for f in "$@"; do
    [[ -f "$f" ]] || continue
    hits="$(awk '
      !/^[ \t]*#/ && match($0, /(^|[ \t"])PATH=/) {
        head = substr($0, 1, RSTART + RLENGTH - 1); v = substr($0, RSTART + RLENGTH); q = ""; tail = ""
        if (v ~ /^["\047]/) { q = substr(v, 1, 1); v = substr(v, 2); i = index(v, q); if (i) { tail = substr(v, i); v = substr(v, 1, i - 1) } }
        else if (match(v, /[ \t#].*/)) { tail = substr(v, RSTART); v = substr(v, 1, RSTART - 1) }
        m = split(v, a, ":"); out = ""; bad = 0
        for (i = 1; i <= m; i++) {
          if (a[i] !~ /^[\/$~]/ || a[i] ~ /^\/(tmp|var\/tmp|dev\/shm|home)(\/|$)/) { bad = 1; continue }
          out = out (out == "" ? "" : ":") a[i]
        }
        if (bad && out != "") print NR "\t" head q out tail
      }' "$f")"
    [[ -n "$hits" ]] || continue
    finding CRITICAL "The search path in $f has a folder that others can fill: $(while IFS=$'\t' read -r n new; do sed -n "${n}p" "$f"; done <<< "$hits" | xargs -d'\n' | cut -c1-300)"
    if ask_yes_no "Take it out (new: $(cut -f2- <<< "$hits" | head -n 1 | tr '\t' ' ' | cut -c1-200))?"; then
      backup_file "$f"
      while IFS=$'\t' read -r n new; do N="$n" L="$new" awk 'NR == ENVIRON["N"] {print ENVIRON["L"]; next} {print}' "$f" > "$WORK_DIR/.sp" && cat "$WORK_DIR/.sp" > "$f" || EDIT_ERR=1; done <<< "$hits"
      rm -f "$WORK_DIR/.sp"; finding FIXED "The search path in $f is clean (after the next login)."
    fi
  done
}

is_stock_file() {
  # The same for every packaged file
  is_stock_conffile "$1" && return 0
  local want
  want="$(cat /var/lib/dpkg/info/*.md5sums 2>/dev/null | F="${1#/}" awk 'index($0, "  " ENVIRON["F"]) == 33 && length($0) == 34 + length(ENVIRON["F"]) {print $1; exit}')"
  [[ -n "$want" && "$(md5sum "$1" 2>/dev/null | cut -d' ' -f1)" == "$want" ]]
}

in_list() {
  local needle="$1"; shift
  local haystack="$*"
  local item
  for item in $haystack; do
    if [[ "${item,,}" == "${needle,,}" ]]; then
      return 0
    fi
  done
  return 1
}

in_users() {
  # Like in_list, but exact: on Linux MAY and may are two accounts
  local item
  for item in $2; do [[ "$item" == "$1" ]] && return 0; done
  return 1
}

pkg_installed() {
  grep -qE '^[a-z]+ ok installed$' < <(dpkg-query -W -f='${Status}\n' "$1" 2>/dev/null)
}

apt_update_once() {
  if [[ $APT_UPDATED -eq 0 ]]; then
    check_install_hooks
    APT_UPDATE_FAILED=0
    if ! apt-get update -q -o APT::Update::Error-Mode=any >/dev/null 2>&1; then
      APT_UPDATE_FAILED=1
      finding WARN "apt-get update failed: installs and upgrades may not work (check network, APT sources and locks)."
    fi
    APT_UPDATED=1
  fi
}

ensure_pkg() {
  local pkg="$1" rc=0
  pkg_installed "$pkg" && return 0
  [[ "$MODE" == "apply" ]] || return 1
  check_install_hooks
  apt_update_once
  apt-get install -y -q -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$pkg" >/dev/null 2>&1 || rc=$?
  invalidate_owned_db
  (( rc == 0 )) || finding WARN "Could not install package '$pkg' (apt exit code $rc)."
  return "$rc"
}

unit_exists() {
  [[ $HAS_SYSTEMD -eq 1 ]] && systemctl cat "$1" >/dev/null 2>&1
}

unit_active() {
  [[ $HAS_SYSTEMD -eq 1 ]] && systemctl is-active --quiet "$1" 2>/dev/null
}

unit_enabled() {
  # by name: is-enabled also succeeds for "static" and "alias" units, which cannot be disabled
  [[ $HAS_SYSTEMD -eq 1 && "$(systemctl is-enabled "$1" 2>/dev/null)" == enabled* ]]
}

set_kv_file() {
  # Usage: set_kv_file FILE KEY SEP VAL [STOP_RE]
  # Duplicate-key & Match-block safe: replaces first active match before STOP_RE,
  # comments out later active duplicates, or uncomments first matching directive
  # (skipping prose comments). Inserts before STOP_RE (or appends) if absent.
  local file="$1" key="$2" sep="$3" val="$4" stop_re="${5:-}"
  local esc_key cmt="#" tmp rc=0
  [[ "$file" == *.ini ]] && cmt=";"
  esc_key="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]' | sed -E 's/[.[\*^$()+?{|\\]/\\&/g')"
  if [[ -f "$file" ]]; then
    backup_file "$file"
  else
    make_dirs "$(dirname "$file")"
    record_created_file "$file"
    : > "$file"
  fi
  tmp="$(mktemp)"
  KEY_RE="$esc_key" NEWLINE="${key}${sep}${val}" STOP_RE="$stop_re" CMT="$cmt" awk '
    BEGIN {
      keyre = ENVIRON["KEY_RE"]
      nl = ENVIRON["NEWLINE"]
      stopre = tolower(ENVIRON["STOP_RE"])
      cmt = ENVIRON["CMT"]
      if (cmt == "") cmt = "#"
    }
    { lines[NR] = $0 }
    END {
      limit = NR
      stopline = 0
      if (stopre != "") {
        for (i = 1; i <= NR; i++) {
          if (tolower(lines[i]) ~ stopre) { limit = i - 1; stopline = i; break }
        }
      }
      target = 0; mode = ""
      active_re = "^[ \t]*" keyre "([ \t]+|[ \t]*=[ \t]*)"
      comment_re = "^[ \t]*[#;]+[ \t]*" keyre "([ \t]+|[ \t]*=[ \t]*)(yes|no|on|off|true|false|[-0-9]+|\"[^\"]*\"|\x27[^\x27]*\x27|/[^ \t]+)[ \t]*$"
      for (i = 1; i <= limit; i++) {
        if (tolower(lines[i]) ~ active_re) { target = i; mode = "active"; break }
      }
      if (!target) {
        for (i = 1; i <= limit; i++) {
          if (tolower(lines[i]) ~ comment_re) { target = i; mode = "comment"; break }
        }
      }
      for (i = 1; i <= NR; i++) {
        if (!target && stopline && i == stopline) print nl
        if (i == target) { print nl; continue }
        if (mode == "active" && i > target && i <= limit && tolower(lines[i]) ~ active_re) {
          print cmt " DISABLED-BY-CCP (duplicate): " lines[i]
          continue
        }
        print lines[i]
      }
      if (!target && !stopline) print nl
    }
  ' "$file" > "$tmp" && cat "$tmp" > "$file" || rc=$?
  rm -f "$tmp"
  (( rc == 0 )) || EDIT_ERR=1
  return "$rc"
}

set_ini_key() {
  # Usage: set_ini_key FILE SECTION KEY VAL
  local file="$1" section="$2" key="$3" val="$4"
  if [[ -f "$file" ]]; then
    backup_file "$file"
  else
    make_dirs "$(dirname "$file")"
    record_created_file "$file"
    printf '[%s]\n%s=%s\n' "$section" "$key" "$val" > "$file"
    return 0
  fi
  local tmp
  tmp="$(mktemp)"
  awk -v sec="[$section]" -v k="$key" -v v="$val" '
    BEGIN { in_sec=0; found_sec=0; found_key=0 }
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      if (in_sec && !found_key) { print k "=" v; found_key=1 }
      s=$0; sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
      if (s == sec) { in_sec=1; found_sec=1 } else { in_sec=0 }
      print; next
    }
    in_sec && ($0 ~ "^[[:space:]]*#?[[:space:]]*" k "[[:space:]]*=") {
      if (!found_key) { print k "=" v; found_key=1 }
      next
    }
    { print }
    END {
      if (!found_sec) { print ""; print sec; print k "=" v }
      else if (in_sec && !found_key) { print k "=" v }
    }
  ' "$file" > "$tmp" && cat "$tmp" > "$file" || EDIT_ERR=1
  rm -f "$tmp"
}

find_pam_module() {
  local mod="$1" d
  for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security \
           /lib/aarch64-linux-gnu/security /usr/lib/aarch64-linux-gnu/security \
           /lib/i386-linux-gnu/security /usr/lib/i386-linux-gnu/security \
           /lib/security /usr/lib/security; do
    [[ -e "$d/$mod" ]] && return 0
  done
  return 1
}

password_is_strong() {
  local p="$1"
  local re_up='[A-Z]' re_lo='[a-z]' re_num='[0-9]' re_sym='[^A-Za-z0-9]'
  [[ ${#p} -ge 12 && "$p" =~ $re_up && "$p" =~ $re_lo && "$p" =~ $re_num && "$p" =~ $re_sym ]]
}

check_files_immutable() {
  command -v lsattr >/dev/null 2>&1 || return 0
  local label="${1:-System}"
  shift || true
  local af attrs
  for af in "$@"; do
    [[ -f "$af" ]] || continue
    attrs="$(lsattr -d "$af" 2>/dev/null | awk '{print $1}' || true)"
    if [[ "$attrs" == *i* || "$attrs" == *a* ]]; then
      finding CRITICAL "${label} file $af has immutable/append-only attribute ($attrs)!"
      if ask_yes_no "Clear immutable/append-only flag on $af (chattr -ia $af)?" destructive; then
        chattr -ia "$af" 2>/dev/null && finding FIXED "Cleared immutable/append-only flag on $af." || finding WARN "Failed to clear immutable flag on $af."
      fi
    fi
  done
}

check_auth_file_immutable() {
  check_files_immutable "Auth" /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/login.defs
}

GONE_USERS=""   # accounts that were deleted in this run
# Linux can start other programs when an account changes (USERDEL_CMD). A planted one that never ends must not stop this script:
# timeout ends the whole group of processes
for _cmd in userdel useradd usermod groupadd groupdel groupmod gpasswd chage pkill killall loginctl; do
  eval "$_cmd() { command timeout -k 5 60 $_cmd \"\$@\"; }"
done
unset _cmd

delete_user_keep_home() {
  GONE_USERS+=" $1"
  local u="$1" uid=""
  [[ -z "$u" || "$u" == "root" ]] && return 1
  uid="$(id -u "$u" 2>/dev/null || echo "")"
  if [[ "$uid" == "0" ]]; then
    # NEVER run pkill -u on a UID-0 alias: it kills every root process on the host!
    local f tmp groups
    groups="$(id -nG "$u" 2>/dev/null || true)"   # read before the account is gone
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
      [[ -f "$f" ]] || continue
      if command -v chattr >/dev/null 2>&1; then
        chattr -ia "$f" 2>/dev/null || true
      fi
      backup_file "$f"
      tmp="$(mktemp)"
      U="$u" awk -F: '$1 != ENVIRON["U"]' "$f" > "$tmp" && [[ -s "$tmp" ]] && cat "$tmp" > "$f"
      rm -f "$tmp"
    done
    local g
    for g in $groups; do
      [[ "$g" == "root" || "$g" == "$u" ]] && continue
      gpasswd -d "$u" "$g" >/dev/null 2>&1 || true
    done
    ! U="$u" awk -F: '$1 == ENVIRON["U"] {found=1} END {exit !found}' /etc/passwd
    return $?
  fi
  # pkill -u works by UID, so a duplicate UID would also kill the other account's session
  if [[ -n "$uid" && "$(awk -F: -v id="$uid" '$3 == id' /etc/passwd | wc -l)" -gt 1 ]]; then
    finding WARN "'$u' shares UID $uid with another account: its processes were not killed."
  else
    pkill -KILL -u "$u" 2>/dev/null || true
    sleep 1
  fi
  local hook; hook="$(awk '$1 == "USERDEL_CMD" {print $2; exit}' /etc/login.defs 2>/dev/null)"
  if [[ "$hook" == /* ]]; then
    # Linux starts this program first. It gets 20 seconds, and can ignore the end of userdel and go on
    command timeout -k 5 20 userdel "$u" >/dev/null 2>&1 </dev/null
    pkill -KILL -f -- "(^| )${hook//./\\.}( |\$)" >/dev/null 2>&1
    if id "$u" >/dev/null 2>&1; then
      finding WARN "$hook did not end (USERDEL_CMD in /etc/login.defs starts it whenever an account is deleted). '$u' is deleted without it."
      cp -p /etc/login.defs "$WORK_DIR/.login.defs"
      sed_i 's/^([[:space:]]*USERDEL_CMD)/#\1/' /etc/login.defs
      userdel "$u" >/dev/null 2>&1 </dev/null || userdel -f "$u" >/dev/null 2>&1 </dev/null
      cat "$WORK_DIR/.login.defs" > /etc/login.defs; rm -f "$WORK_DIR/.login.defs"
    fi
  else
    userdel "$u" >/dev/null 2>&1 </dev/null || { id "$u" >/dev/null 2>&1 && userdel -f "$u" >/dev/null 2>&1 </dev/null; }
  fi
  ! id "$u" >/dev/null 2>&1
}

critical_pkg_re() {
  # Packages of the critical services, also with a version: postgresql-15, mysql-server-8.0
  local entry kw pkgs p re=""
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pkgs _ <<< "$entry"
    is_critical_service "${kw%% *}" || continue
    for p in $pkgs; do re+="|$p"; done
  done
  for p in ${CRITICAL_SERVICES,,}; do
    [[ "$p" =~ ^[a-z0-9][a-z0-9.+-]+$ ]] && re+="|$p"
  done
  re="${re//./\\.}"
  re="${re//+/\\+}"
  printf '^(%s)(-[0-9.]+)?$' "${re#|}"
}

APT_PATIENCE=120      # seconds that the waiting for other programs may still take. Short, because most work goes on without
                      # the package system; the updates get more, and what is left is done at the end
LATE_PURGE=""         # packages that could not be removed at once
LATE_REINSTALL=""     # packages with a replaced program that could not be put back at once
LATE_UPGRADE=""       # 1 = the updates could not run because another program used the package system
apt_free() {
  # Automatic updates or the software centre can use the package system for many minutes. True if it is free (now)
  local l pid name="" told=""
  while :; do
    pid=""
    for l in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock; do
      [[ -e "$l" ]] && pid="$(awk -v i="$(stat -c %i "$l")" '$2 != "->" {n = split($6, a, ":"); if (a[n] == i) {print $5; exit}}' /proc/locks 2>/dev/null)"
      [[ -n "$pid" ]] && break
    done
    [[ -n "$pid" ]] || return 0
    name="$(cat "/proc/$pid/comm" 2>/dev/null)"
    # It only looks for updates, and starts again by itself
    if [[ "$name" == packagekitd && "$told" != stopped ]]; then timeout 30 systemctl stop packagekit >/dev/null 2>&1; told=stopped; sleep 1; continue; fi
    if (( APT_PATIENCE <= 0 )); then finding WARN "The program '${name:-unknown}' (PID $pid) still uses the package system."; return 1; fi
    [[ -n "$told" ]] || { finding INFO "The program '${name:-unknown}' (PID $pid) uses the package system (automatic updates?). Waiting for it, at most $APT_PATIENCE seconds ..."; told=1; }
    sleep 5; APT_PATIENCE=$((APT_PATIENCE - 5))
  done
}

late_work() {
  # At the end of a run: what another program or missing package sources prevented
  local p left=() gone=()
  for p in $LATE_PURGE; do pkg_installed "$p" && left+=("$p"); done
  if (( ${#left[@]} > 0 )); then
    APT_PATIENCE=$((APT_PATIENCE + 180))
    apt_free && apt-get purge -y -q -o DPkg::Lock::Timeout=60 "${left[@]}" >/dev/null 2>&1
    invalidate_owned_db
    for p in "${left[@]}"; do pkg_installed "$p" || gone+=("$p"); done
    (( ${#gone[@]} == 0 )) || finding FIXED "Purged packages at the second try: ${gone[*]}"
    (( ${#gone[@]} == ${#left[@]} )) || finding WARN "Still installed: $(printf '%s\n' "${left[@]}" | grep -vxF -f <(printf '%s\n' "${gone[@]}" x) | xargs). See why with: apt-get purge PACKAGE"
  fi
  if [[ -n "$LATE_UPGRADE" ]]; then
    LATE_UPGRADE=""; APT_PATIENCE=$((APT_PATIENCE + 300))
    if apt_free; then install_updates
    else finding HIGH "The updates are NOT installed: another program used the package system all the time. Run later: apt-get update; apt-get dist-upgrade"; fi
  fi
  for p in $LATE_REINSTALL; do
    if reinstall_original "$p"; then finding FIXED "The programs of the package $p are the original ones again."
    else finding CRITICAL "A program of the package $p is still not the original ($REINSTALL_WHY). As soon as the internet works: apt-get update; apt-get install --reinstall $p; dpkg -V $p"; fi
  done
}

replaced_programs() {
  # replaced_programs PACKAGE: its programs and libraries that are not the packaged ones
  timeout 60 dpkg -V "$1" 2>/dev/null | awk '($1 ~ /^..5/ || $1 == "missing") && NF == 2 && $2 ~ /\/(s?bin|lib|lib64|libexec)\// {print $2}'
}

REINSTALL_WHY=""
reinstall_original() {
  # reinstall_original PACKAGE: true only if its programs are the packaged ones afterwards. APT ends without an error
  # also when it could not reinstall anything ("not possible, it cannot be downloaded")
  local pkg="$1" p="$WORK_DIR/.reinstall" try v f bad start
  start="$(date +%s)"; sleep 1; start=$((start + 1))
  REINSTALL_WHY=""
  for try in 1 2 3; do
    apt_free || { REINSTALL_WHY="another program uses the package system"; return 1; }
    [[ "$try" != 2 ]] || apt_update_once
    case "$try" in
      1) timeout 300 apt-get install --reinstall -y -o DPkg::Lock::Timeout=60 "$pkg" ;;
      2) timeout 300 apt-get install --reinstall -y -o DPkg::Lock::Timeout=60 "$pkg" ;;
      # The installed version can be gone from the server: then the newest one that is there
      3) v="$(apt-cache madison "$pkg" 2>/dev/null | awk -F'|' 'NR == 1 {gsub(/ /, "", $2); print $2}')"
         [[ -n "$v" ]] || break
         # (never if other packages would go with it)
         grep -q '^Remv ' < <(apt-get -s install --allow-downgrades "$pkg=$v" 2>/dev/null) && break
         timeout 300 apt-get install --reinstall --allow-downgrades -y -o DPkg::Lock::Timeout=60 "$pkg=$v" ;;
    esac >"$p" 2>&1 </dev/null
    # (some packages change a file of their own after every installation, as firefox does on Mint: it is newer than this try)
    bad=""
    while IFS= read -r f; do [[ -z "$f" ]] || { [[ -e "$f" ]] && (( $(stat -c %Z "$f") >= start )); } || bad=1; done <<< "$(replaced_programs "$pkg")"
    if [[ -z "$bad" ]]; then
      for f in chattr lsattr; do [[ "$pkg" == e2fsprogs ]] && unset -f "$f" 2>/dev/null; done
      return 0
    fi
  done
  REINSTALL_WHY="$(grep -E '^(E|W):|not possible|Err:' "$p" 2>/dev/null | head -n 2 | xargs -d'\n' | cut -c1-240)"
  return 1
}

remove_packages() {
  local safe=() gone=() left=() also=() p sim blocked meta crit_re
  crit_re="$(critical_pkg_re)"
  for p in "$@"; do
    pkg_installed "$p" || continue
    sim="$(apt-get -s purge "$p" 2>/dev/null || true)"
    # A simulated purge prints "Purg", a simulated remove prints "Remv"
    sim="$(printf '%s\n' "$sim" | awk '$1 == "Remv" || $1 == "Purg" {sub(/:.*/, "", $2); print $2}' | sort -u)"
    blocked="$(printf '%s\n' "$sim" | grep -E "$PROTECTED_PKG_RE" | head -n 5 | tr '\n' ' ' || true)"
    if [[ -n "$blocked" ]]; then
      finding SKIP "Blocking auto-purge of '$p' (would remove protected package(s): $blocked)."
      continue
    fi
    # Something the README needs can depend on it (nfs-kernel-server needs rpcbind)
    blocked="$(printf '%s\n' "$sim" | grep -vxF -- "$p" | grep . | grep -E "$crit_re" | tr '\n' ' ' || true)"
    if [[ -n "$blocked" ]]; then
      finding SKIP "Kept '$p': removing it would also remove $blocked(critical service)."
      continue
    fi
    while IFS= read -r meta; do
      [[ -n "$meta" && "$meta" != "$p" ]] || continue
      readme_about "$meta" "$(pkg_stem "$meta")" && { blocked="$meta"; break; }
    done <<< "$sim"
    if [[ -n "$blocked" ]]; then
      finding SKIP "Kept '$p': removing it would also remove $blocked, and the README says: $README_SAYS"
      continue
    fi
    meta="$(printf '%s\n' "$sim" | grep -E "$META_PKG_RE" | tr '\n' ' ' || true)"
    if [[ -n "$meta" ]] && ! ask_yes_no "Purging '$p' also removes metapackage(s) $meta(an empty list of packages; the desktop keeps working). Continue?" destructive; then
      finding SKIP "Kept '$p' (its removal also removes metapackage(s): $meta)."
      continue
    fi
    safe+=("$p")
    while IFS= read -r meta; do [[ -n "$meta" && "$meta" != "$p" ]] && also+=("$meta"); done <<< "$sim"
  done
  if (( ${#safe[@]} > 0 )); then
    check_install_hooks
    local conf_f top
    mapfile -t also < <(printf '%s\n' "${also[@]}" | grep . | grep -vxF -f <(printf '%s\n' "${safe[@]}") | sort -u)
    for p in "${safe[@]}" "${also[@]}"; do   # apt deletes the settings of the dependent packages too
      # Some packages create their configuration while installing (e.g. dovecot): go by name too
      for top in "$p" "${p%%-*}" "${p%%[0-9]*}"; do
        case "$top" in mariadb) top=mysql ;; slapd) top=ldap ;; snmpd) top=snmp ;; isc) top=dhcp ;; nfs) top=exports ;; esac
        [[ -n "$top" && "$top" != "ssh" ]] || continue
        for conf_f in "/etc/$top" "/etc/$top.conf"; do
          [[ -e "$conf_f" && "$conf_f" != /etc/ ]] && backup_file "$conf_f"
        done
      done
      while read -r conf_f; do
        [[ "$conf_f" == /etc/* && -e "$conf_f" ]] || continue
        top="/etc/$(cut -d/ -f3 <<< "$conf_f")"
        # the service's own directory (e.g. /etc/apache2) also holds files no package knows
        if [[ -d "$top" && "$p" == "${top##*/}"* ]]; then backup_file "$top"; else backup_file "$conf_f"; fi
      done < <(dpkg-query -W -f='${Conffiles}\n' "$p" 2>/dev/null | awk 'NF {print $1}')
    done
    apt_free && apt-get purge -y -q -o DPkg::Lock::Timeout=60 "${safe[@]}" >/dev/null 2>&1 || true
    invalidate_owned_db
    for p in "${safe[@]}"; do
      if pkg_installed "$p"; then left+=("$p"); else gone+=("$p"); fi
    done
    (( ${#gone[@]} > 0 )) && finding FIXED "Purged packages: ${gone[*]}${also[*]:+ (and what depends on them: ${also[*]})}"
    if (( ${#left[@]} > 0 )); then
      LATE_PURGE+=" ${left[*]}"
      finding WARN "Still installed, purge failed: ${left[*]}. It is tried again at the end of this run."
    fi
  fi
  return 0
}

invalidate_owned_db() {
  [[ -n "${OWNED_DB:-}" ]] && rm -f "$OWNED_DB"
  OWNED_DB=""
}

build_owned_db() {
  if [[ -n "$OWNED_DB" && -f "$OWNED_DB" ]]; then
    return 0
  fi
  OWNED_DB="$WORK_DIR/owned-files-$RUN_ID.txt"
  cat /var/lib/dpkg/info/*.list 2>/dev/null | awk '
    {
      print $0
      if ($0 ~ /^\/usr\/(bin|sbin|lib|lib64)\//) { sub(/^\/usr/, ""); print }
      else if ($0 ~ /^\/(bin|sbin|lib|lib64)\//) { print "/usr" $0 }
    }
  ' | sort -u > "$OWNED_DB" || OWNED_BROKEN=1
  if [[ "${OWNED_BROKEN:-0}" -eq 1 ]]; then
    finding WARN "Could not list packaged files (disk full?): checks for unpackaged files are skipped."
  fi
}

not_owned() {
  local p="$1"
  [[ "$p" =~ $SCORING_REGEX ]] && return 1
  build_owned_db
  [[ "${OWNED_BROKEN:-0}" -eq 1 ]] && return 1
  ! grep -qxF -- "$p" "$OWNED_DB"
}

restart_or_rollback() {
  local unit="$1" file="${2:-}"
  [[ "$MODE" == "apply" && $HAS_SYSTEMD -eq 1 ]] || return 0
  if ! unit_active "$unit"; then
    [[ "$(systemctl is-failed "$unit" 2>/dev/null)" == failed ]] && finding WARN "'$unit' has failed, so its new settings are not tested: see 'journalctl -u $unit'."
    return 0
  fi
  if systemctl restart "$unit" >/dev/null 2>&1; then
    sleep 1
    if unit_active "$unit"; then
      return 0
    fi
  fi
  finding CRITICAL "Restart of '$unit' failed!"
  if [[ -n "$file" ]]; then
    if restore_backup "$file"; then
      systemctl restart "$unit" >/dev/null 2>&1 || true
      finding WARN "Rolled back $file and restarted $unit."
    fi
  fi
  return 1
}

in_ssh() {
  # sudo and su drop SSH_CONNECTION, so also look at the parent processes and open connections
  local p=$$
  [[ -n "${SSH_CONNECTION:-}" ]] && return 0
  while [[ "$p" =~ ^[0-9]+$ ]] && (( p > 1 )); do
    [[ "$(ps -o comm= -p "$p" 2>/dev/null)" == sshd* ]] && return 0
    p="$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')"
  done
  grep -q '"sshd' < <(ss -tnpH state established 2>/dev/null)
}

restart_active() {
  # Usage: restart_active FILE UNIT...: restarts whichever of the units is running.
  # (restart_or_rollback returns 0 for a stopped unit, so "a || b" never reaches b.)
  local file="$1" u
  shift
  for u in "$@"; do
    if unit_active "$u"; then
      restart_or_rollback "$u" "$file"
      return $?
    fi
  done
  return 0
}

service_is_known() {
  local entry kw pkgs _
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pkgs _ <<< "$entry"
    in_list "$1" "$kw $pkgs" && return 0
  done
  pkg_installed "${1,,}" || unit_exists "${1,,}"
}

is_critical_service() {
  local needle="${1,,}"
  needle="${needle%.service}"
  needle="${needle%.socket}"
  needle="${needle%.path}"
  local c cl entry kw pkgs units ports tier
  for c in $CRITICAL_SERVICES; do
    cl="${c,,}"
    [[ "$cl" == "$needle" ]] && return 0
    for entry in "${SERVICE_CATALOG[@]}"; do
      IFS='|' read -r kw pkgs units ports tier <<< "$entry"
      if in_list "$cl" "$kw" || in_list "$cl" "$pkgs"; then
        if in_list "$needle" "$kw" || in_list "$needle" "$pkgs" || in_list "${needle}.service" "$units" || in_list "${needle}.socket" "$units"; then
          return 0
        fi
      fi
    done
  done
  return 1
}

# -----------------------------------------------------------------------------
# Scenario README Discovery, Parsing & Config Loader
# -----------------------------------------------------------------------------
# The same for the standard users: without their list, every one of them would look unauthorized
users_unknown() { [[ -n "$AUTHORIZED_ADMINS" && -z "$AUTHORIZED_USERS" && $README_USERS_NONE -eq 0 ]]; }

readme_lines() { grep -iE "\\b($1)" <<< "$README_TEXT"; }   # only the sentences about this

pkg_stem() {
  # wireshark-qt is Wireshark, but gnome-mines is not GNOME
  local s="${1%%-*}"
  [[ "$s" =~ ^(gnome|kde|xfce[0-9]*|mate|cinnamon|lxde|python[0-9.]*|perl|ruby|php[0-9.]*|lib.*|x11|xserver|network|system|linux|games?|fonts?|open|the|web|mail)$ ]] || echo "$s"
}

# What a sentence says about a thing. The rule: kept without a question only if nothing in the sentence speaks against it,
# "has to go" only if the order clearly means this very word. Everything else is shown to a person.
README_OFF='(uninstalled|removed|deleted|purged|disabled|deactivated|stopped|closed|blocked|locked|gone|(turned|switched|shut) (off|down)|off)'
# "must not be removed", "never stop": keep it
README_KEEP1="(not|never|cannot|n't)( (be|get|ever|to|please|simply|just|allowed|permitted|supposed|under|any|circumstances)){0,4} (delet|remov|uninstall|purg|chang|stop|disabl|deactivat|touch|mov|modif|configur|reconfigur|alter|edit|adjust|interrupt|break|los|updat|upgrad|clos|block|turn|shut|switch)[a-z]*( (off|down))?|without( [a-z]+){0,2} (interrupt|break|los|stop)[a-z]*"
# "must stay", "keep"
README_KEEP2="(must|should|has to|have to|needs? to|shall|will)( (also|always|still|all|both|only)){0,2} (stay|remain|keep|be kept|be available|be reachable|be installed|be running|run|work)\\b|\\b(keep|keeps|kept)\\b|belongs? to|\\bleave ([a-z]+ ){0,5}(as[- ]is|as it is|as they are|alone|untouched|unchanged)\\b"
README_YES_RE="\\b(needs?|needed|requires?|required|critical|uses?|using|(is|are|be|still|also)( [a-z]+)? used|allowed|permitted|stays?|remains?|approved|legitimate|depends? on|rel(y|ies) on)\\b"
README_VERB_OUT="(uninstall|remove|delete|purge|disable|deactivate|stop|close|block|get rid of|turn off|switch off|shut down)"
README_NOT_RE="\\b(not|no|never|none|nobody|nothing|cannot|neither|nor|without)\\b|n't\\b"
README_BAN_RE="(strictly )?(prohibited|forbidden|banned|unwanted|disallowed|illegal|unauthori[sz]ed|unlicensed)"
README_USE_RE="(use|used|using|install|installed|run|running|present|allowed|permitted|licensed|authori[sz]ed|needed|wanted|required|welcome|acceptable|in use)"
# Anything of this kind makes a sentence a case for a person
README_NO_RE="$README_NOT_RE|\\b(GOES_AWAY|remov[a-z]*|uninstall[a-z]*|delet[a-z]*|purg[a-z]*|disabl[a-z]*|stop|stopped|clos(e|ed)|block(ed)?|go|goes|end|disappear|vanish|against|violat[a-z]*|former|formerly|retired|obsolete|outdated|leftovers?|replac[a-z]*|forgotten|used to|(was|were|been) used|strange|unknown|unexplained|malware|malicious|suspicious|infected|virus|spyware|keylogger|backdoor|hacked|pirated|stolen|steals?|caught|complain[a-z]*|competitor|attackers?|intruders?|rid of|instead|rather than|other than|apart from|aside from|besides|except[a-z]*|exempt[a-z]*|unless|if|whether|only|until|optional|who made|find out)\\b|\\b$README_BAN_RE\\b|\\?"

readme_verdict() {
  # readme_verdict SENTENCE WORD: 0 needed, 1 has to go, 2 unclear, 3 only mentioned. The sentence may have headings: "Software > Nmap is needed"
  local s head="" own cl=() i j n merged=0 w="XWORDX" esc fill=" (and|or|with|also|its?|packages?|programs?|software|tools?|servers?|services?|the|must|should|shall|has|have|to|needs?|will|please|now|immediately|completely|[a-z0-9.-]+ and)"
  esc="$(sed 's/[][\.*^$+?(){}|/]/\\&/g' <<< "$2")"
  s="$1"
  if [[ "$s" == *" > "* ]]; then head="${s% > *}"; s="${s##* > }"; fi
  # The word itself is only a name: /opt/purge/run.sh orders nothing
  s="$(sed -E "s/(^|[^[:alnum:]_])$esc([^[:alnum:]_]|\$)/\\1$w\\2/Ig; s/(^|[^[:alnum:]_])$esc([^[:alnum:]_]|\$)/\\1$w\\2/Ig
    s/\b(without (a |an |any )?|no )(password|account|login)s?\b/ NOLOGIN /Ig
    s/\b(can |could )?only (know|support|speak|work|understand|use|read|accept)s?\b/ needs /Ig
    s/$README_KEEP1/ KEEP_IT /Ig
    s/\\b(stay|stays|remain|remains|be|is|are|was|were|been|keep( [a-z]+){1,3}) (completely |permanently |all )?$README_OFF\\b/ GOES_AWAY /Ig" <<< "$s")"
  # "These programs are needed: Nmap, SoX (for the problems)": what stands before the colon speaks about the whole list
  if [[ "$s" == *": "*"$w"* && "${s%%: *}" != *"$w"* ]] && ! grep -qiE "$README_NO_RE" <<< "${s#*: }" &&
     { grep -qiE "$README_KEEP2|$README_YES_RE" <<< "${s%%: *}" || ! grep -qiE "$README_KEEP2|$README_YES_RE" <<< "${s#*: }"; }; then
    head+=" ${s%%: *}"; s="${s#*: }"
  fi
  mapfile -t cl < <(sed -E 's/[,;:()]|[[:space:]](-|–|—)[[:space:]]/\n/g; s/[[:space:]](but|while|whereas|although|though|however|because|since|so|and (all |any |the |every |some )?(other|old|new)[a-z]*)[[:space:]]/\n\1 /Ig' <<< "$s")
  n=${#cl[@]}
  for ((i = 0; i < n; i++)); do [[ "${cl[i]}" == *"$w"* ]] && break; done
  (( i < n )) || { cl=("$s"); i=0; n=1; }
  own="${cl[i]}"
  # "Nmap, Wireshark and tcpdump are needed": the verb stands in a later part
  for ((j = i + 1; j < n; j++)); do
    grep -qiE "KEEP_IT|$README_KEEP2|$README_YES_RE|$README_NO_RE" <<< "$own" && break
    own+=" ${cl[j]}"; merged=1
  done
  local yes=0 against=0
  grep -qiE "KEEP_IT|$README_KEEP2|$README_YES_RE" <<< "$own" && yes=1
  grep -qiE "$README_NO_RE" <<< "$head $s" && against=1
  if [[ $yes -eq 0 && $against -eq 0 ]]; then
    # "Required software > Nmap", "These programs must stay installed: > Nmap"
    [[ -n "$head" ]] && { (( $(wc -w <<< "$s") <= 6 )) || [[ "$s" == *,* ]]; } && grep -qiE "$README_KEEP2|$README_YES_RE" <<< "$head" && yes=1
    # "A nightly backup is made by /usr/local/sbin/backup"
    [[ "$2" == /* ]] && grep -qiE '\b(back ?ups?|made|written|writes?|plays?|stores?|stored|saves?|saved|lies?|exports?|imports?|cop(y|ies|ied)|files? of|programs? of|served?|serves|reads?|prints?|(runs?|started|starts) (every|each|at|by|once|daily|hourly)|nightly|every night|daily|hourly|weekly)\b' <<< "$s" && yes=1
  fi
  if [[ $yes -eq 1 && $against -eq 0 ]]; then
    # "Bob uses Steam" is not a wish of the company
    local first; first="$(grep -oiE "[a-z0-9._-]+ (also |still |often )?(uses?|using)\\b" <<< "$own" | head -n1 | awk '{print $1}')"
    [[ -n "$first" ]] && in_users "${first,,}" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS" && return 2
    return 0
  fi
  if [[ $merged -eq 0 && "$own" != *KEEP_IT* ]] && ! grep -qiE "$README_KEEP2|\\b(except|exempt|other than|apart from|aside from|besides|unless|if|whether|only|until|so far)" <<< "$own $s"; then
    if ! grep -qiE "$README_NOT_RE" <<< "$own"; then
      # "Nmap must be removed", "Please remove Nmap"
      grep -qiE "$w($fill)*[[:space:]]*GOES_AWAY|$w($fill)* (go|end|disappear|vanish|leave)\\b" <<< "$own" && return 1
      grep -qiE "^[[:space:]]*((please|also|and|then|now|so|but|you must|you should|make sure to)[[:space:]]+)*$README_VERB_OUT( [a-z]+){0,5} $w" <<< "$own" && return 1
      grep -qiE "$w( [a-z-]+){0,4} (is|are|be)( [a-z]+)? $README_BAN_RE\\b" <<< "$own" && return 1
    elif ! grep -qiE "GOES_AWAY|\\b$README_VERB_OUT\\b" <<< "$own"; then
      # "Nmap is not allowed", "Do not use Nmap", "Nobody may use Nmap"
      grep -qiE "$w( [a-z-]+){0,5} (not|never|no longer)( [a-z]+){0,3} $README_USE_RE\\b" <<< "$own" && return 1
      grep -qiE "(not|never|n't|nobody|no one|no user|no employee)( [a-z]+){0,3} $README_USE_RE( [a-z]+){0,4} $w" <<< "$own" && return 1
    fi
  fi
  # A list under "Prohibited software"
  [[ $yes -eq 0 && $against -eq 1 ]] && ! grep -qiE '\b(except|exempt|other than|apart from|aside from|besides|unless|only)' <<< "$head" && grep -qiE "\\b$README_BAN_RE\\b|not (allowed|permitted)" <<< "$head" && ! grep -qiE "$README_NO_RE" <<< "$s" && return 1
  [[ $against -eq 1 ]] && return 2
  return 3
}

harmless_file() {
  # A readable file without anything that malware does. Programs (binaries) are never "harmless" here
  [[ -d "$1" ]] && return 0
  [[ -f "$1" ]] && grep -Iq . "$1" 2>/dev/null &&
    ! grep -qE '(^|[^A-Za-z0-9_.-])(nc|ncat|netcat|socat)[[:space:]]|/dev/(tcp|udp)/|(ba)?sh -i|pty\.spawn|base64|\b(eval|assert|shell_exec|passthru|phpinfo|system|proc_open)\b|(curl|wget)[^|]*\|[[:space:]]*[a-z/]*sh\b|mkfifo|xmrig|minerd|/tmp/|/dev/shm|/\.[A-Za-z0-9]|(user|group)(add|mod|del)\b|chpasswd|/etc/(passwd|shadow|sudoers)|chmod[^;]*(\+s|[2467][0-7]{3})|\bufw\b|iptables|nft |systemctl[[:space:]]+(stop|disable|mask)|sendmail|\bmail[[:space:]]|authorized_keys|LD_PRELOAD' "$1"
}

readme_about() {
  # What does the README say about these words? 0 = it needs them, 1 = nothing, or they have to go, 2 = unclear: a person has to read it.
  # README_SAYS is the sentence (also for "have to go"), README_STRONG=1 if it says "keep" or "do not remove"
  local w line rest result=1 v yes_line go_line ask_line see_line
  README_SAYS="" README_STRONG=0 README_NEG=0
  yes_line="" go_line="" ask_line="" see_line=""
  for w in "$@"; do
    [[ -n "$w" ]] || continue
    in_list "$w" "$REQUIRED_SOFTWARE" && { README_SAYS="REQUIRED_SOFTWARE in the config file"; README_STRONG=1; return 0; }
    [[ -n "$README_TEXT" ]] && [[ ${#w} -ge 3 || "$w" =~ ^[0-9]{2}$ ]] && ! in_users "$w" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS" || continue
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      # John is a person, unless the sentence is about a program
      [[ "${w,,}" == john ]] && ! grep -qiE 'ripper|password|hash|crack|tool|software|program|package|install' <<< "$line" && continue
      # "The tablet has no account; the share must stay readable for guests": only the part with the word counts
      if [[ "$line" == *";"* ]]; then
        rest="${line##* > }"
        rest="$(tr ';' '\n' <<< "$rest" | grep -iwF -m1 -- "$w")"
        [[ "$line" == *" > "* && -n "$rest" ]] && rest="${line% > *} > $rest"
        [[ -n "$rest" ]] && line="$rest"
      fi
      readme_verdict "$line" "$w"; v=$?
      case $v in
        0) [[ -n "$yes_line" ]] || yes_line="$line"; grep -qiE "$README_KEEP1|$README_KEEP2" <<< "$line" && README_STRONG=1 ;;
        1) [[ -n "$go_line" ]] || go_line="$line" ;;
        2) [[ -n "$ask_line" ]] || ask_line="$line" ;;
        *) [[ -n "$see_line" ]] || see_line="$line" ;;
      esac
    done < <(if [[ "$w" == /* ]]; then
               # The folder itself, not a sentence about one file in it
               grep -iE -- "$(sed 's/[][\.*^$+?(){}|]/\\&/g' <<< "${w%/}")/?([^A-Za-z0-9_/-]|\$)" <<< "$README_TEXT"
             else grep -iwF -- "$w" <<< "$README_TEXT"; fi)
    # /opt/shop/bin/export.sh: the README may only name /opt/shop. Then not everything in it is needed
    if [[ -z "$yes_line$go_line$ask_line$see_line" && "$w" =~ ^/(opt|srv|home/[^/]+|var/www|usr/local/lib|usr/local/share)/[^/]+/. ]]; then
      if readme_about "${w%/*}" && harmless_file "$w"; then yes_line="$README_SAYS"; else see_line="$README_SAYS"; fi
      README_SAYS="" README_STRONG=0
    fi
  done
  if [[ -n "$yes_line" && -z "$go_line$ask_line" ]]; then README_SAYS="$yes_line"; return 0; fi
  README_STRONG=0
  [[ -n "$go_line$ask_line" ]] && README_NEG=1        # something in the text speaks against it
  if [[ -n "$go_line" && -z "$yes_line$ask_line" ]]; then README_SAYS="$go_line"; return 1; fi
  if [[ -n "$yes_line" && "$yes_line" != "${ask_line:-$go_line}" ]]; then README_SAYS="$yes_line / ${ask_line:-$go_line}"; else README_SAYS="${ask_line:-${go_line:-$see_line}}"; fi
  [[ -n "$README_SAYS" ]] && result=2
  return "$result"
}

keep_by_readme() {
  # keep_by_readme WORD...: true if the README needs it. Otherwise RISK is "destructive" if it at least mentions it
  RISK=""
  readme_about "$@"
  case $? in
    0) finding WARN "Kept, the README says: $README_SAYS"; return 0 ;;
    2) finding WARN "The README mentions it: $README_SAYS"; RISK=destructive ;;
    *) [[ -n "$README_SAYS" ]] && finding INFO "The README says that it has to go: $README_SAYS" ;;
  esac
  README_SHOWN="$README_SAYS"
  return 1
}

filter_by_readme() {
  # filter_by_readme ARRAY [write]: takes the files out that the README needs. RISK=destructive if it mentions one of the others.
  # "write": it is about the right to write, so the sentence has to speak about that
  local -n fl="$1"
  local kind="${2:-}"
  local f base keep_list=() risk=""
  for f in "${fl[@]}"; do
    base="${f##*/}"
    [[ "$base" == ?*.?* && ${#base} -ge 6 ]] || base=""
    if [[ "$kind" == write ]]; then
      README_TEXT="$(readme_lines 'writ|upload|drop|put|save|store|edit|change|everybody|everyone|guests?|public|shared?')" readme_about "$f" ${base:+"$base"}
      if [[ $? -ne 1 ]]; then
        finding WARN "$f: the README says: $README_SAYS"
        grep -qiE '(writ|upload|drops?|puts?|saves?|edit)' <<< "$README_SAYS" && ! grep -qiE "$README_NOT_RE" <<< "$README_SAYS" && continue
        risk=destructive
      fi
      keep_list+=("$f"); continue
    fi
    keep_by_readme "$f" $([[ "$base" == *[[:space:]]* ]] || echo "$base") && continue
    [[ -n "$RISK" ]] && risk=destructive
    keep_list+=("$f")
  done
  fl=("${keep_list[@]}")
  RISK="$risk"
}

prog_regex() { echo "(^|[^A-Za-z0-9_./+@-])$(sed 's/[][\.*^$+?(){}|]/\\&/g' <<< "$1")([^A-Za-z0-9_./+@-]|\$)"; }   # /opt/sync, but not /opt/sync-prune

shell_file() { [[ "$1" =~ (^/etc/profile|\.sh$|/\.?(bash|zsh|x)[a-z]*(rc|profile|login|logout|session)|/\.profile$|^/etc/(rc\.local|cron\.(hourly|daily|weekly|monthly)/|network/if-)) ]] || [[ "$(head -c 24 "$1" 2>/dev/null | tr -d '\0')" =~ ^#!.*/(ba|da|z)?sh ]]; }

kill_program() {
  # Stop everything that runs this file, but never this script or what started it (its path can stand in their command line)
  local pid up=$$ own=" "
  while [[ "$up" =~ ^[0-9]+$ ]] && (( up > 1 )); do own+="$up "; up="$(ps -o ppid= -p "$up" 2>/dev/null | tr -d ' ')"; done
  for pid in $(pgrep -f -- "$(prog_regex "$1")" 2>/dev/null); do
    [[ "$own" == *" $pid "* || "$pid" == "$BASHPID" ]] || kill -9 "$pid" 2>/dev/null
  done
}

clear_empty_exec() {
  # "ExecStart=" in an addition to a unit clears the original command. Without a new one behind it the unit cannot start any more
  local key hits
  for key in $(sed -nE 's/^[[:space:]]*(Exec[A-Za-z]*)=[[:space:]]*$/\1/p' "$1" | sort -u); do
    grep -qE "^[[:space:]]*$key=.*[^[:space:]]" "$1" && continue
    hits="$(grep -nE "^[[:space:]]*$key=[[:space:]]*\$" "$1")"
    comment_hits "$1" "$hits" || EDIT_ERR=1
  done
}

detach_program() {
  # Before a program is deleted: comment out the other places that start it. A unit whose ExecStartPre is missing does not start
  local prog="$1" f hits re
  re="$(prog_regex "$prog")"
  while IFS= read -r f; do
    [[ -f "$f" && ! -L "$f" && "$f" != "$prog" && ! "$f" =~ $SCORING_REGEX ]] || continue
    hits="$(grep -nE -- "$re" "$f" | grep -vE '^[0-9]+:[[:space:]]*(#|;|//)')"
    [[ -n "$hits" ]] || continue
    case "$f" in
      /etc/apt/*|/etc/dpkg/*) HOOKS_CHECKED=0; HOOKS_AGAIN=1; continue ;;
      /etc/pam.d/*) finding HIGH "$f also uses $prog: change it by hand before the next sign-in."; continue ;;
      *.service) if grep -qE "$re" < <(grep -E '^ExecStart=' "$f" | sed 's/^ExecStart=[-@+!:]*/ /'); then stop_units "${f##*/}"; finding FIXED "Stopped and disabled ${f##*/}, which starts $prog."; continue; fi ;;
    esac
    if shell_file "$f"; then
      # A commented line can break an "if ... fi" around it, and then nobody can sign in: start /bin/true instead
      backup_file "$f"
      sed_i "$(cut -d: -f1 <<< "$hits" | sed 's/$/b x/' | tr '\n' ';')b
        :x
        s~(^|[[:space:];&|(])(\\.|source)[[:space:]]+[\"']?$(sed 's/[][\.*^$+?(){}|~]/\\&/g' <<< "$prog")~\\1: ~g
        s~$(sed 's/[][\.*^$+?(){}|~]/\\&/g' <<< "$prog")([^A-Za-z0-9_./+@-]|\$)~/bin/true\\1~g" "$f"
      grep -qvE '^[[:space:]]*#' < <(grep -E -- "$re" "$f") && EDIT_ERR=1
    else
      comment_hits "$f" "$hits" || EDIT_ERR=1
      [[ "$f" == */systemd/*.d/*.conf ]] && clear_empty_exec "$f"
    fi
    finding FIXED "$f does not start $prog any more."
  done < <(grep -rlsF -- "$prog" /etc/systemd /usr/lib/systemd/system /usr/local/lib/systemd /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/anacrontab /var/spool/cron/crontabs \
      /etc/apt/apt.conf /etc/apt/apt.conf.d /etc/dpkg/dpkg.cfg.d /etc/rc.local /etc/network /etc/profile /etc/profile.d /etc/bash.bashrc /etc/logrotate.d /etc/lightdm /etc/udev/rules.d /etc/pam.d /etc/needrestart 2>/dev/null)
  [[ $HAS_SYSTEMD -eq 1 ]] && systemctl daemon-reload >/dev/null 2>&1
  if [[ "${HOOKS_AGAIN:-0}" -eq 1 ]]; then HOOKS_AGAIN=0; check_install_hooks; fi
}

readme_knows_path() {
  # Safety net behind every question that removes something: the paths in the question, looked up in the README.
  # 0 = the README needs one of them; README_ASK=1 = it is mentioned, so a person has to decide
  local p
  README_ASK=0
  [[ -n "$README_TEXT$REQUIRED_SOFTWARE" ]] || return 1
  for p in $(grep -oE '/(opt|srv|home|var|usr|etc|root|tmp|media|mnt)/[A-Za-z0-9._/@+-]+' <<< "$1" | sed 's/[.]$//' | sort -u | head -n 8); do
    [[ "$p" =~ ^/etc/(passwd|shadow|group|gshadow|sudoers|crontab|hosts|fstab|profile|ssh/.*|apt/.*|pam\.d/.*|sysctl.*|default/.*|systemd/.*|login\.defs)$ ]] && ! grep -qF -- "$p" <<< "$README_TEXT" && continue
    readme_about "$p"
    case $? in 0) return 0 ;; 2) README_ASK=1; return 1 ;; esac
    in_list "${p##*/}" "$REQUIRED_SOFTWARE" && { README_SAYS="REQUIRED_SOFTWARE in the config file"; return 0; }
  done
  return 1
}

# Nobody has said yet which services are critical. Not the same as "there are none".
services_unknown() { [[ -z "$CRITICAL_SERVICES" && $README_SVC_NONE -eq 0 ]]; }

# Without python3: the known services at the start of a README line, before its description
root_job_writable() {
  # A job of root that somebody else can rewrite is as good as an admin account: the program, its folder, and the files it reads
  local prog="$1" from="$2" f bad=()
  if [[ "$from" == *.service ]]; then grep -qE '^User=' "$from" && ! grep -qE '^User=(root|0)[[:space:]]*$' "$from" && return 0
  elif [[ "$from" == /etc/cron.d/* || "$from" == /etc/crontab ]]; then grep -qE '(^|[[:space:]])root[[:space:]]' < <(grep -F -- "$prog" "$from" | grep -v '^[[:space:]]*#') || return 0; fi
  for f in "$prog" "${prog%/*}" $(grep -oE '/[A-Za-z0-9_./-]+\.(conf|cfg|env|sh|py|pl|ini|inc)\b' "$prog" 2>/dev/null | sort -u | head -n 20); do
    [[ -e "$f" && ! "$f" =~ ^/(tmp|proc|dev|sys)(/|$) ]] || continue
    [[ -n "$(find -L "$f" -maxdepth 0 \( ! -user root -o -perm -0002 -o -perm -0020 ! -group root \) 2>/dev/null)" ]] && bad+=("$f")
  done
  (( ${#bad[@]} > 0 )) || return 0
  finding HIGH "Root runs $prog ($from), but others may change it or what it reads: $(for f in "${bad[@]}"; do stat -c '%n (%U:%G %a)' "$f"; done | xargs -d'\n')"
  if ask_yes_no "Give them to root and take the right to write from group and others?" destructive; then
    for f in "${bad[@]}"; do record_mode "$f"; chown root "$f" && chmod go-w "$f" || EDIT_ERR=1; command -v setfacl >/dev/null 2>&1 && setfacl -b "$f" 2>/dev/null; done
    finding FIXED "Only root can change them now. Reading works as before."
  fi
}

readme_home() {
  # "Station software lives in /opt/saltmarsh": is this program in a folder that the README names without speaking against it,
  # only writable for root, and without commands that download, listen, hide or make accounts?
  local d="${1%/*}" line
  [[ -f "$1" && -n "$README_TEXT" && -z "$(find -L "$1" -maxdepth 0 -perm /0022 2>/dev/null)" ]] || return 1
  grep -qiE 'text|script' < <(file -bL "$1" 2>/dev/null) || return 1
  grep -qaE '\b(curl|wget|nc|ncat|netcat|socat|telnet|nohup|base64|eval|useradd|adduser|usermod|passwd|chpasswd|visudo|crontab|insmod|xmrig|mkfifo)\b|/dev/(tcp|udp)/|authorized_keys|sudoers|/etc/shadow|LD_PRELOAD|[0-7]*[4-7][0-7]{3}[[:space:]]+/|chmod[[:space:]]+[ugoa]*\+s' "$1" && return 1
  while [[ "$d" == /*/* ]]; do
    if [[ ! "$d" =~ ^/(usr|etc|var|tmp|dev|run|lib|bin|sbin|root|boot)(/(bin|sbin|lib|lib64|local|local/bin|local/sbin|share|tmp|log|lib/[^/]+|spool|cache))?$ ]]; then
      line="$(grep -F -- "$d" <<< "$README_TEXT" | grep -E -- "$(sed 's/[][\.*^$+?(){}|]/\\&/g' <<< "$d")([^A-Za-z0-9_-]|\$)" | head -n 1)"
      [[ -n "$line" ]] && { readme_verdict "$line" "$d" >/dev/null 2>&1; [[ $? -ne 1 ]] && { README_SAYS="$line"; return 0; }; return 1; }
    fi
    d="${d%/*}"
  done
  return 1
}

readme_service() {
  local head w entry kw pkgs _ specific="" generic=""
  head="$(sed -E 's/(\. |: | - | – | — ).*//; s/[.:!?]+$//' <<< "$1")"
  grep -qwiE 'not|no|never' <<< "$head" && return
  for w in $(tr -c 'A-Za-z0-9._-' ' ' <<< "$head"); do
    for entry in "${SERVICE_CATALOG[@]}"; do
      IFS='|' read -r kw pkgs _ <<< "$entry"
      in_list "${w,,}" "$kw $pkgs" || continue
      if in_list "${w,,}" "web http https ftp mail smtp sql db database dns dhcp proxy fileshare print printer imap pop3"; then generic+=" $w"; else specific+=" $w"; fi
      break
    done
  done
  [[ -n "$specific$generic" ]] || specific="$(awk 'NF<=4 {print $1}' <<< "$head" | tr -d ':,;*()')"
  echo "${specific:-$generic}"
}

parse_readme_file() {
  local file="$1"
  [[ -r "$file" ]] || return 1
  README_FILE="$file"
  README_TEXT="" README_TODO="" README_UNCLEAR="" README_MAYBE="" README_ODD="" README_SVC_ODD="" README_SVC_NONE=0 README_USERS_NONE=0
  README_NEW_USERS="" README_NEW_ADMINS=""

  local admins="" users="" services="" prohib=""

  if command -v python3 >/dev/null 2>&1; then
    local parsed=""
    local catalog="" ckw cpkgs _
    while IFS='|' read -r ckw cpkgs _; do catalog+="$ckw $cpkgs|"; done < <(printf '%s\n' "${SERVICE_CATALOG[@]}")
    local accounts units
    accounts="$(awk -F: '$3 >= 500 && $3 != 65534 {print $1}' /etc/passwd | xargs)"
    # Services that somebody installed by hand, or that come with a package but not with the system itself
    units="$(ls /etc/systemd/system /usr/local/lib/systemd/system 2>/dev/null | sed -nE 's/^([A-Za-z0-9_.@-]+)\.service$/\1/p' | grep -vxE 'system|service|network|dbus.*|getty.*|display-manager|user|timers' | sort -u | xargs)"
    if parsed="$(UNITS="$units" ACCOUNTS="$accounts" CATALOG="$catalog" python3 - "$file" <<'PYEOF'
import os
import re
import sys
from html.parser import HTMLParser

# Words that describe a kind of service rather than one program
GENERIC_KW = {
    "web", "http", "https", "ftp", "mail", "smtp", "sql", "db", "database",
    "dns", "dhcp", "proxy", "fileshare", "print", "printer", "imap", "pop3",
}
SERVICE_PHRASES = [
    ("domain name", "dns"), ("name server", "dns"), ("file shar", "fileshare"), ("file server", "fileshare"),
    ("secure shell", "ssh"), ("remote desktop", "rdp"), ("directory service", "ldap"), ("web server", "web"),
]
CATALOG = [set(e.split()) for e in os.environ.get("CATALOG", "").split("|") if e.strip()]
CATALOG_KW = set().union(*CATALOG)
# Service names that are also ordinary words: inside a sentence only "BIND" or "Salt" count, not "bind"
WORD_KW = {"named", "talk", "bind", "salt", "es", "mc", "elastic", "print", "puppet"}
SVC_NEG_RE = re.compile(r"\b(?:no|not|never|cannot|neither|nor|remov\w+|disabl\w+|uninstall\w*|prohibited|forbidden|unauthorized|disallowed|instead|replace[sd]?|formerly)\b|n['\u2019]t\b", re.I)
# "must not be stopped" and "without interruption" say that the service is needed
SVC_KEEP_RE = re.compile(r"(?:\b(?:not|never|cannot)\b|n['\u2019]t\b)(?:\s+\w+){0,2}?\s+(?:disabl|stop|remov|uninstall|turn|shut|delet|block|interrupt|break|fail)\w*", re.I)

path = sys.argv[1]
with open(path, "r", encoding="utf-8", errors="replace") as f:
    raw = f.read()

SKIP_TAGS = {"script", "style", "noscript", "template"}
HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
END_BLOCK_TAGS = {"pre", "ul", "ol", "table"}
BLOCK_TAGS = {
    "br", "p", "div", "li", "tr", "pre", "ul", "ol",
    "table", "blockquote", "section", "article", "header", "footer",
}

STOPWORDS = {
    "username", "name", "account", "login", "role", "none", "password", "passwords", "administrator", "administrators",
    "user", "users", "copyright", "reminders", "javascript", "answer", "var", "service", "services",
}

UNITS = {u.lower() for u in os.environ.get("UNITS", "").split()}
ACCOUNTS = {a.lower() for a in os.environ.get("ACCOUNTS", "").split()}
USER_RE = re.compile(r"^((?=[0-9._-]*[a-zA-Z_])[a-zA-Z0-9_][a-zA-Z0-9._-]{0,31})(?::\S+)?(?:\s+\([^)]{1,30}\))?$")
HDR_PRE = r"^(?:(?:list\s+of|the|all|your)\s+)*"
HDR_END = r"(?:\s+(?:accounts?|users?|list|members?|names?))?(?:\s*\([^)]*\))?(?:\s*:\s*(.*))?$"
HDR_OK = r"(?:authori[sz]ed|approved|allowed|permitted|valid)\s+"
HDR_KIND = r"(?:(?:standard|normal|regular|ordinary|other|limited|local|system|computer|server|desktop|linux|unix|ubuntu|debian|mint|current|company|non-?\s?admin(?:istrat(?:or|ive))?)\s+)*"
HDR_ADMIN = r"(?:administrators?|admins?|administrative)"
HDR_USER = r"(?:users?|employees?|staff|personnel|people)"
ADMIN_HDR_RE = re.compile(HDR_PRE + HDR_OK + HDR_KIND + HDR_ADMIN + HDR_END, re.I)
USER_HDR_RE = re.compile(HDR_PRE + HDR_OK + HDR_KIND + HDR_USER + HDR_END, re.I)
# "Users" or "Standard Users:" count only as a heading, not as a line somewhere in the text
ADMIN_LOOSE_RE = re.compile(HDR_PRE + r"(?:(?:system|computer|local)\s+)?(?:administrators|admins|administrator\s+accounts|administrative\s+(?:users|accounts))(?:\s*\([^)]*\))?(?:\s*:\s*(.*))?$", re.I)
USER_LOOSE_RE = re.compile(HDR_PRE + HDR_KIND + r"(?:users|user\s+accounts|employees|staff(?:\s+members)?|accounts)(?:\s*\([^)]*\))?(?:\s*:\s*(.*))?$", re.I)
NO_ACCOUNT_RE = re.compile(r"\b(?:do|must|should|shall|need|are|is)\s*(?:not|n['\u2019]t)\b|\b(?:mail|e-?mail|web|database|ftp)[\s-]*only\b", re.I)
PEOPLE_RE = re.compile(r"\b(?:users?|employees?|staff|accounts?|admin\w*|people|personnel|members?|guests?|contractors?|interns?|students?|teachers?|trainers?|trainees?|apprentices?|technicians?|nurses?|doctors?|operators?|assistants?|volunteers?|managers?|team|crew)\b", re.I)
LEFT_RE = re.compile(r"\b(?:no\s+longer|left|quit|gone|moved\s+(?:away|on)|retired|resigned|dismissed|do\s+not|must\s+not|should\s+not|not\s+any\s*more)\b", re.I)
GONE_RE = re.compile(r"\b(?:un-?authori[sz]ed|not\s+(?:authori[sz]ed|allowed)|former|fired|terminated|remove\w*|delete\w*|disabled?|prohibited)\b", re.I)
SVC_HDR_RE = re.compile(r"^critical\s+services?(?:\s*\([^)]*\))?(?:\s*:\s*(.*))?$", re.I)
PROHIB_HDR_RE = re.compile(r"^prohibited\s+(?:software|packages|programs)(?:\s*\([^)]*\))?(?:\s*:\s*(.*))?$", re.I)
SUBHDR_KEEP_RE = re.compile(r"(user\s*:\s*password|where\s+applicable|credentials)", re.I)
OTHER_HDR_RE = re.compile(
    r"^(competition\s+guidelines|scenario|forensics|reminders|notes|warning|disclaimer|copyright)\b",
    re.I,
)
PW_LINE_RE = re.compile(r"^password\s*:", re.I)
BULLET_RE = re.compile(r"^[*\u2022\-]+\s+")
SVC_TOKEN_RE = re.compile(r"^[a-zA-Z0-9._@-]{2,32}$")
GROUP_STOPWORDS = STOPWORDS | {
    "the", "a", "an", "new", "group", "groups", "called", "named",
    "sudo", "admin", "root", "wheel", "it", "this", "that", "they",
    "them", "their", "all", "only", "members", "member", "should",
    "must", "and", "or", "to", "in", "of", "for", "with", "system",
    "admins", "administrators", "need", "needs", "be", "added",
    "into", "include", "contain", "have", "will", "please", "also",
    "following", "below", "above", "make", "sure",
}
PRONOUN_GROUP_TARGETS = {"it", "group", "that", "this", "same"}
# "Create a new standard user account named "dfoster"": only names that follow named/called, a colon, or stand in quotes
NEW_ACCOUNT_RE = re.compile(r"\b(?:create|add|make(?!\s+(?:sure|their|your|all))|set\s+up)\b[^.;\n]{0,40}?\b(?:user|account|administrator|admin)s?\b", re.I)
NEW_NAMES_RE = re.compile(r"(?:\b(?:named|called|user\s?names?(?:\s+is|\s+of)?)\s*:?|^\s*(?:accounts?\b\s*)?(?:for\b[^:]*)?:)\s*(.{1,120})$", re.I)
NEW_QUOTED_RE = re.compile(r"[\"'\u201c\u2018]([a-zA-Z_][a-zA-Z0-9._-]{1,31})[\"'\u201d\u2019]")
NEW_STOP_RE = re.compile(r"\b(?:with|for|who|that|which|as|on|in|to|using|whose|having|then|so|if|is|are|will|should|must|has|have)\b|[(;]|\.(?:\s|$)", re.I)
GROUP_CREATE_RES = [
    re.compile(r"^\W*(?:an?|the)?\s*new\s+group\s+(?:called\s+|named\s+)?[\"'\u201c]?([a-zA-Z_][a-zA-Z0-9._-]{1,31})[\"'\u201d]?", re.I),
    re.compile(r"\b(?:create|add|make)\s+(?:a\s+|the\s+)?(?:new\s+)?group\s+(?:called|named)?\s*[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]{1,31})[\"'“”]?", re.I),
    re.compile(r"\bgroup\s+(?:called|named)\s+[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]{1,31})[\"'“”]?", re.I),
]
GROUP_MULTI_ADD_RES = [
    re.compile(r"\badd\s+(?:the\s+)?(?:users?\s+)?([^.\n;]{1,200}?)\s+to\s+(?:the\s+)?(?:group\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?(?:\s+group)?\b", re.I),
    re.compile(r"\b(?:put|place)\s+(?:the\s+)?(?:users?\s+)?([^.\n;]{1,200}?)\s+into?\s+(?:the\s+)?(?:group\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?(?:\s+group)?\b", re.I),
    re.compile(r"\b(?:the\s+)?(?:users?\s+)?([^.\n;]{1,200}?)\s+(?:must|should|need\s+to)\s+be\s+(?:members?\s+of|added\s+to|in)\s+(?:the\s+)?(?:group\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?(?:\s+group)?\b", re.I),
]
GROUP_MULTI_ADD_RES.append(re.compile(r"\b(?:make\s+sure|ensure)\s+(?:that\s+)?([^.\n;]{1,200}?)\s+(?:are|is)\s+(?:members?\s+of|part\s+of|in)\s+(?:the\s+)?(?:group\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?(?:\s+group)?\b", re.I))
GROUP_FIRST_ADD_RE = re.compile(
    r"\b(?:the\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?\s+group\s+(?:must|should|will)\s+(?:include|contain|have)(?:\s+the\s+users?)?[:\s]+([^.\n;]{1,200})",
    re.I,
)
GROUP_ADD_COLON_RES = [
    re.compile(r"\b(?:add|assign|put|place)\s+(?:the\s+)?(?:following\s+)?users?\s+to\s+(?:the\s+)?(?:group\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?(?:\s+group)?\s*[:\-]\s*([^.\n;]{1,200})", re.I),
    re.compile(r"^(?:group\s+)?[\"'“”]?([a-zA-Z_][a-zA-Z0-9._-]*)[\"'“”]?(?:\s+group)?\s*:\s*([^.\n;]{1,200})$", re.I),
]
GROUP_TAIL_HINT_RE = re.compile(r"\b(?:add|with|for|members?|include|includes|contain|contains|users?)\b", re.I)
ANON_FTP_CLAUSE_RE = re.compile(
    r"\b(?:only\s+(?:allow\s+)?(?:as\s+)?anonymous|anonymous[\s-]+only|anonymous\s+(?:users?|access|logins?|logons?)\s+only|(?:log\s*(?:in|on)|login|logon)\s+(?:only\s+)?as\s+anonymous|must\s+(?:use|log\s*(?:in|on)\s+as)\s+anonymous|require\s+anonymous|public\s+anonymous\s+ftp|configure\s+(?:vsftpd|ftp)[^\n.;]{0,60}anonymous)\b",
    re.I,
)
ANON_NEG_PREFIX_RE = re.compile(
    r"\b(?:no|not|never|disable|disabled|disallow|disallowed|prohibit|prohibited|forbid|forbidden|prevent|without|deny|block|remove|turn\s+off|cannot|can't|don't|do\s+not|must\s+not|should\s+not)\b",
    re.I,
)
ANON_NEG_SUFFIX_RE = re.compile(
    r"^\s*(?:users?|access|logins?|logons?|ftp)?\s*(?:is|are|must\s+be|should\s+be)?\s*(?:not|never|disabled|disallowed|prohibited|forbidden)\b",
    re.I,
)
FTP_ROOT_RE = re.compile(r"(/var/ftp|/srv/ftp[^\s,.;\"']*)", re.I)
USER_TOK_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]{1,31}$")


CELL = "\ue000"   # not \x1f: str.strip() removes that one


class ReadmeParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.in_heading = False
        self.heading_buf = []
        self.line_buf = []
        self.in_row = False
        self.lists = 0
        self.block = ""      # ITEM or PARA: its first source line has this kind, the others are CONT
        self.first = True
        self.events = []

    def _flush_line(self):
        text = "".join(self.line_buf).strip()
        self.line_buf = []
        if text:
            self.events.append((("CONT" if not self.first else self.block) if self.block else "LINE", text))
            self.first = False

    def _flush_heading(self):
        text = "".join(self.heading_buf).strip()
        self.heading_buf = []
        if text:
            self.events.append(("HEADING", text))

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in SKIP_TAGS:
            self._flush_line()
            self.skip_depth += 1
            return
        if self.skip_depth:
            return
        if t in HEADING_TAGS:
            self._flush_line()
            self.in_row = False      # a heading in a cell: the table is only used for layout
            self.in_heading = True
            self.heading_buf = []
        elif t == "tr":
            self._flush_line()
            self.in_row = True
        elif self.in_row and t in ("p", "div", "br"):
            self.line_buf.append(" ")   # still the same row
        elif t in BLOCK_TAGS:
            self._flush_line()
            self.in_row = False
            self.lists += t in ("ul", "ol")
            if t == "br":
                self.first = self.first or self.block == "PARA"
            elif t == "p" and self.block != "ITEM":
                self.block, self.first = "PARA", True
            elif t not in ("p", "div") or self.block != "ITEM":   # these can stand inside an item
                self.block, self.first = "ITEM" if t == "li" else "", True
        elif t in ("td", "th"):
            self.line_buf.append(CELL)   # keep table cells apart

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in SKIP_TAGS:
            if self.skip_depth:
                self.skip_depth -= 1
            return
        if self.skip_depth:
            return
        if t in HEADING_TAGS:
            self._flush_heading()
            self.in_heading = False
        elif self.in_row and t in ("p", "div"):
            self.line_buf.append(" ")
        elif t in END_BLOCK_TAGS:
            self.in_row = False
            self._flush_line()
            self.block = ""
            if t in ("ul", "ol"):
                self.lists = max(0, self.lists - 1)
            self.events.append(("END_BLOCK", "nested" if t in ("ul", "ol") and self.lists else ""))
        elif t in BLOCK_TAGS:
            self.in_row = False
            self._flush_line()
            if t not in ("p", "br", "div") or (t == "p" and self.block == "PARA"):
                self.block = ""

    def handle_data(self, data):
        if self.skip_depth:
            return
        if self.in_heading:
            self.heading_buf.append(data)
            return
        if self.in_row:
            self.line_buf.append(re.sub(r"\s+", " ", data))
            return
        parts = data.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        for i, part in enumerate(parts):
            if i > 0:
                self._flush_line()
            self.line_buf.append(part)

    def close(self):
        super().close()
        if self.in_heading:
            self._flush_heading()
            self.in_heading = False
        self._flush_line()


def extract_users(text, inline=False):
    # "bob, carol and erin"
    if len(text) < 300 and not text.endswith(("!", "?")):
        parts = [x.strip(" .") for x in re.split(r",|;|&|\band\b", BULLET_RE.sub("", text.strip())) if x.strip(" .")]
        if len(parts) > 1 and all(USER_RE.match(x) and " " not in USER_RE.match(x).group(1) for x in parts):
            return [USER_RE.match(x).group(1) for x in parts if USER_RE.match(x).group(1).lower() not in STOPWORDS and x.lower() != "none"]
    # "bob - front desk", "doris: tax advisor", "edgar, night shift": a remark behind the name of an account that exists
    m = re.match(r"^([A-Za-z0-9_][A-Za-z0-9._-]*)\s*(?:\s[-\u2013\u2014]+\s|[:,(]|\s*[\u2013\u2014])\s*\S", BULLET_RE.sub("", text.strip()))
    if m and m.group(1).lower() in ACCOUNTS and not text.endswith((".", "!", "?")):
        rest = [x.strip().split()[0].lower() for x in text.split(",")[1:] if x.strip()]
        if GONE_RE.search(text[m.end(1):]) or LEFT_RE.search(text[m.end(1):]):
            return []      # "frank - no longer with us" is the opposite of authorized
        if not any(x in ACCOUNTS for x in rest):
            return [m.group(1)]
    if "," in text and not text.endswith((".", "!", "?")):
        raw_items = [x for x in (p.strip() for p in text.split(",")) if x]
        if not inline and not all(USER_RE.match(BULLET_RE.sub("", x).strip()) for x in raw_items):
            return []
        items = raw_items
    else:
        items = [text]
    out = []
    for item in items:
        s = BULLET_RE.sub("", item.strip()).strip()
        if not s or s.lower() in ("none", "(none)"):
            continue
        m = USER_RE.match(s)
        if m:
            tok = m.group(1)
            if tok.lower() not in STOPWORDS:
                out.append(tok)
    return out


def service_names(text, sentence=False):
    """Names of known services in the text. "SSH and FTP" are two parts, "Apache2 Web Server" is one"""
    if sentence:
        text = re.sub(r"https?://\S+|(?<![\w)])/[\w./-]+", " ", text)
    out = []
    for part in re.split(r"(?:,|;|&|\band\b)(?![^()]*\))", text):
        toks = [t.strip(".!?\"'\u201c\u201d\u2018\u2019") for t in re.split(r"[\s(),/:;*\u2022]+", part)]
        known = [t for t in toks if t.lower() in CATALOG_KW and not (sentence and t in WORD_KW)]
        specific = [t for t in known if t.lower() not in GENERIC_KW]
        # "Secure Shell (SSH)" means ssh, not "Secure": use any word that names a known
        # service, else a generic one (ftp, web)
        out.extend(specific or known or [kw for phrase, kw in SERVICE_PHRASES if phrase in part.lower()])
    return out


def own_units(text):
    """Services that exist on this computer, but not in the catalog: "Shop application (shopd)" """
    return [w for w in re.split(r"[\s(),;:*\u2022]+", text) if re.sub(r"\.service$", "", w.lower()) in UNITS]


svc_list_seen = False    # something like a list was read, so later paragraphs may be about other things
svc_none = False
svc_lines = []           # (line, names that it only mentions)


def extract_services(text, inline=False, item=False):
    global svc_list_seen, svc_none
    out = []
    for part in re.split(r",(?![^()]*\))", text) if inline else [text]:
        s = BULLET_RE.sub("", part.strip()).strip()
        if not s:
            continue
        item = item or s != part.strip()
        if s.lower().strip(".") in ("none", "(none)"):
            svc_none = svc_list_seen = True
            continue
        words = s.split()
        # "Samba, guests are not allowed" and "MySQL: not for remote access" are critical. "FTP, not used any more" is not
        front = re.split(r"[,:;]\s|\s-+\s|\s*[\u2013\u2014]\s*", re.sub(r"\([^)]*\)", " ", s), maxsplit=1)
        remark = front[1] if len(front) > 1 else ""
        front = front[0] if front[0].strip() and service_names(front[0]) else s
        off = re.match(r"\s*(?:(?:is|are|it is|now|currently)\s+)*(?:(?:not|no longer|never|not any ?more)\s+(?:be\s+)?(?:used|needed|allowed|required|critical|wanted|permitted|running|active|in use)|prohibited|forbidden|banned|disabled|unused|remove|obsolete)\b", remark, re.I)
        if len(words) <= 8 and (off or SVC_NEG_RE.search(SVC_KEEP_RE.sub(" ", re.sub(r"\([^)]*\)", " ", front)))):
            svc_lines.append((s, ["?"]))      # "FTP is not used any more" stands in the list, but means the opposite
            continue
        if len(words) <= 8 and not s.endswith((".", "!", "?", ":")):
            # "Apache, not nginx"
            got = service_names(front if re.match(r"\s*(?:not|no|never|without|instead)\b", remark, re.I) else s)
            tok = words[0].strip(":,;*-\u2022()")
            if not got:
                got = own_units(s)
            if not got and SVC_TOKEN_RE.match(tok):
                got = [tok]
            svc_list_seen = svc_list_seen or bool(got)
            out.extend(got)
            continue
        # A description. "OpenSSH server (port 22). All users ...": the name stands in front
        head = re.split(r":(?:\s|$)|\s-+\s|\s*[\u2013\u2014]\s*|[.!?](?:\s|$)", s, maxsplit=1)[0]
        core = re.sub(r"\([^)]*\)?", " ", head)
        got = (service_names(head) or own_units(head)) if len(core.split()) <= 4 and not SVC_NEG_RE.search(SVC_KEEP_RE.sub(" ", core)) else []
        if got:
            svc_list_seen = True
        elif item or not svc_list_seen:
            # Whole sentences: take the names, but not those of "FTP is not allowed"
            for sent in re.split(r"(?<=[.!?;])\s+|,\s*(?=(?:but\s+|and\s+)?(?:not|no|never)\b)", s):
                if not SVC_NEG_RE.search(SVC_KEEP_RE.sub(" ", sent)):
                    got.extend(service_names(sent, sentence=True))
        out.extend(got)
        # Lines to show: other services that it mentions, or an item without any known name
        svc_lines.append((s, [n for n in service_names(s, sentence=True) if n not in got] or ["?"] * (item and not got)))
    return out


def extract_prohib(text, inline=False):
    out = []
    items = text.split(",") if (inline and "," in text) else [text]
    for item in items:
        s = BULLET_RE.sub("", item.strip()).strip()
        if not s or s.lower() in ("none", "(none)"):
            continue
        if s.endswith((".", "!", "?")):
            continue
        words = s.split()
        if len(words) > 4:
            continue
        for tok in words:
            clean = tok.strip(":,;*-\u2022()")
            if clean and clean.lower() not in STOPWORDS:
                out.append(clean)
    return out


def dedupe(seq):
    seen = set()
    res = []
    for x in seq:
        k = x.lower()
        if k not in seen:
            seen.add(k)
            res.append(x)
    return res


RULE_LINE_RE = re.compile(r"\s*[^\w\s\"'().,]{4,}\s*")


def plain_to_html(text):
    """Plain text and Markdown: a line with a drawn line below it, or with # in front, is a heading"""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out = []
    for i, ln in enumerate(lines):
        if RULE_LINE_RE.fullmatch(ln) or re.fullmatch(r"\s*\|?(?:\s*:?-{2,}:?\s*\|?)+\s*", ln):
            continue
        s = ln.replace("<", "&lt;")
        md = re.match(r"\s{0,3}#{1,6}\s+(.+?)[\s#]*$", s)
        below = lines[i + 1] if i + 1 < len(lines) else ""
        if md or (s.strip() and len(s.strip()) <= 70 and RULE_LINE_RE.fullmatch(below) and not re.match(r"\s*(?:[-*\u2022]\s|\|)", s)):
            out.append("<h2>" + re.sub(r"[*_`]{1,3}", "", (md.group(1) if md else s.strip())) + "</h2>")
            continue
        if re.match(r"\s*\|.*\|\s*$", s):
            cells = [c.strip() for c in s.strip().strip("|").split("|")]
            out.append("<table><tr>" + "".join("<td>" + re.sub(r"\*\*|`", "", c) + "</td>" for c in cells) + "</tr>")
            continue
        out.append(re.sub(r"\*\*|__|(?<!\w)`|`(?!\w)", "", s))
    return "\n".join(out)


if not re.search(r"<\s*(?:html|body|h[1-6]|p|div|li|br|table|pre)\b", raw, re.I):
    raw = plain_to_html(raw)
parser = ReadmeParser()
parser.feed(raw)
parser.close()

section = ""
admins = []
users = []
services = []
prohib = []
custom_groups = []
group_adds = []
prose_events = []
ftp_mode = ""
ftp_anon_root = ""
odd_lines = []

doc = []                 # (kind, text) of everything except the lists of people
unclear, maybe = [], []  # headings of people that were not understood, and the names below
people = False           # below such a heading
people_head = ""
head_gone = False
users_none = False
svc_items = []           # [line, is it a list item], read when all source lines of an item are known
after_services = False   # "Printing (CUPS) is used too.", below the list: only shown
login_col = -1           # the column "Login" of a table of people
LOGIN_RE = re.compile(r"(?:login|log-in|user|account)(?:\s*-?\s*(?:name|id))?s?", re.I)
COLUMN_RE = re.compile(r"(?:(?:full|real|first|last|user|login|account)\s*-?\s*)?(?:names?|ids?)|person|(?:initial\s+|first\s+)?passwords?|roles?|rights|notes?|remarks?|comments?|departments?|positions?|jobs?|tasks?|e-?mails?|phones?|titles?|groups?|status|login|account|user", re.I)
for kind, text in parser.events:
    whole_row = ""
    # In a table row the first cell holds the name; the others are passwords, roles or notes
    if CELL in text:
        columns = [c.strip() for c in text.split(CELL)[1:]]
        cells = [c for c in columns if c]
        # A table whose first row is "Administrators | Name | Password": its first cell is the heading of a list
        if len(cells) > 1 and cells[0].lower() not in ACCOUNTS and all(COLUMN_RE.fullmatch(c) for c in cells[1:]) \
           and (ADMIN_HDR_RE.match(cells[0]) or USER_HDR_RE.match(cells[0]) or ADMIN_LOOSE_RE.match(cells[0]) or (USER_LOOSE_RE.match(cells[0]) and not LOGIN_RE.fullmatch(cells[0]))):
            kind, text = "HEADING", cells[0]
            login_col = 0
        elif section in ("admins", "users") and cells:
            head_cells = [i for i, c in enumerate(columns) if LOGIN_RE.fullmatch(c) and c.lower() not in ACCOUNTS]
            if head_cells and not any(c.lower() in ACCOUNTS for c in cells):
                login_col = head_cells[0]
                continue
            # "Robert | bob": the login name is in its own column, or the cell with an existing account
            accounts_here = [c for c in cells if c.lower() in ACCOUNTS]
            if 0 <= login_col < len(columns) and columns[login_col]:
                text = columns[login_col]
            else:
                text = accounts_here[0] if accounts_here else cells[0]
            gone = [c for c in cells if c != text and (GONE_RE.search(c) or LEFT_RE.search(c))]
            if gone and any(re.search(r"\b(?:admin\w*|sudo)\b", c, re.I) for c in gone):
                # "tobias | used to be an administrator, that is no longer the case": the person stays, the rights go
                if section == "admins":
                    users.extend(extract_users(text))
                    odd_lines.append(text + ": " + gone[0])
                    continue
            elif gone:
                odd_lines.append(text + ": " + gone[0])     # "mallory | no longer with us"
                continue
        elif section and cells:
            text = cells[0]
            whole_row = ": ".join([cells[0], " ".join(cells[1:])]) if len(cells) > 1 else ""      # "nginx | Public website, with the list of files at /downloads/"
        else:
            text = " ".join(cells)
    else:
        login_col = -1
    text = re.sub(r"[ \t]+", " ", text.replace("\xa0", " ")).strip()
    if kind == "END_BLOCK":
        if text == "nested" and section == "services":
            continue     # a list in the list of services
        after_services = after_services or section == "services"
        section = ""
        people = False
        prose_events.append(("END_BLOCK", "", ""))
        doc.append(["END_BLOCK", ""])
        continue
    if not text:
        continue
    if section not in ("admins", "users") and not people or kind == "HEADING":
        if kind == "CONT" and doc and doc[-1][0] not in ("HEADING", "END_BLOCK"):
            doc[-1][1] += " " + (whole_row or text)
        else:
            doc.append([kind, whole_row or text])
    if kind == "HEADING":
        after_services = False
    if after_services and not section:
        svc_lines.append((text, service_names(text, sentence=True)))
    if section == "services" and re.fullmatch(r"(?:[\w-]+\s+){0,4}(?:passwords?|credentials|log-?ins?|accounts?)\s*:?", text, re.I):
        section = ""
        prose_events.append(("HEADING", text, ""))
        continue
    if kind == "CONT" and section == "services" and svc_items:
        svc_items[-1][0] += " " + text
        prose_events.append(("LINE", text, section))
        continue

    # "Create a new\n user named x": one sentence in two source lines
    if kind == "CONT" and not section and not people and prose_events and prose_events[-1][0] not in ("HEADING", "END_BLOCK") \
       and text[:1].islower() and prose_events[-1][1][-1:] not in ".!?:;":
        prose_events[-1] = (prose_events[-1][0], prose_events[-1][1] + " " + text, "")
        continue

    m_adm = ADMIN_HDR_RE.match(text)
    m_usr = USER_HDR_RE.match(text)
    word_only = PEOPLE_RE.fullmatch(text.strip()) and text.strip().lower() not in ACCOUNTS   # "Interns" alone in a line
    if not m_adm and not m_usr and (kind == "HEADING" or section in ("admins", "users") or people) and (kind == "HEADING" or word_only or not extract_users(text)):
        m_adm = ADMIN_LOOSE_RE.match(text)
        m_usr = USER_LOOSE_RE.match(text)
        # "Mail-Only Users (create mailboxes only, do NOT add as Linux users):" is a heading too: count the words without the remark
        bare = re.sub(r"\([^)]*\)", " ", text)
        if not m_adm and not m_usr and PEOPLE_RE.search(bare) and not PW_LINE_RE.match(text) and not SUBHDR_KEEP_RE.search(bare) \
           and (text.endswith(":") or kind == "HEADING" or len(bare.split()) <= 4) and len(bare.split()) <= 8 and not text.endswith((".", "!", "?")):
            # "Contractors:" ends the list above. Never guess that the names below belong to it
            both = re.search(r"admin\w*.*\busers?\b|\busers?\b.*admin", text, re.I)
            if not both:
                people = not GONE_RE.search(text) and not NO_ACCOUNT_RE.search(text)
                people_head = text
                head_gone = not people
                section = ""
                prose_events.append(("HEADING", text, ""))
                continue
    if m_adm or m_usr:
        people = False
    m_svc = SVC_HDR_RE.match(text)
    m_prh = PROHIB_HDR_RE.match(text)

    if m_adm:
        section = "admins"
        if m_adm.group(1):
            got = extract_users(m_adm.group(1), inline=True)
            admins.extend(got)
            # Everything of "bob, carol and the new trainer" has to be read, or somebody is missing without a word
            for piece in re.split(r",|;|&|\band\b", m_adm.group(1)):
                piece = piece.strip(" .")
                if "(" in piece and (GONE_RE.search(piece) or LEFT_RE.search(piece)):
                    gone = [u for u in got if re.match(re.escape(u) + r"\s*\(", piece, re.I)]      # "carol (left in May)"
                    admins[:] = [u for u in admins if u not in gone]
                    odd_lines.append(piece)
                    continue
                if piece and piece.lower() not in ("none", "(none)") and not any(re.search(r"(?<![\w.-])" + re.escape(u) + r"(?![\w-])", piece, re.I) for u in got):
                    odd_lines.append(piece)
        continue
    if m_usr:
        section = "users"
        if m_usr.group(1):
            got = extract_users(m_usr.group(1), inline=True)
            users.extend(got)
            # Everything of "bob, carol and the new trainer" has to be read, or somebody is missing without a word
            for piece in re.split(r",|;|&|\band\b", m_usr.group(1)):
                piece = piece.strip(" .")
                if "(" in piece and (GONE_RE.search(piece) or LEFT_RE.search(piece)):
                    gone = [u for u in got if re.match(re.escape(u) + r"\s*\(", piece, re.I)]      # "carol (left in May)"
                    users[:] = [u for u in users if u not in gone]
                    odd_lines.append(piece)
                    continue
                if piece and piece.lower() not in ("none", "(none)") and not any(re.search(r"(?<![\w.-])" + re.escape(u) + r"(?![\w-])", piece, re.I) for u in got):
                    odd_lines.append(piece)
        continue
    if m_svc:
        section = "services"
        if m_svc.group(1):
            services.extend(extract_services(m_svc.group(1), inline=True))
        continue
    if m_prh:
        section = "prohib"
        if m_prh.group(1):
            prohib.extend(extract_prohib(m_prh.group(1), inline=True))
        continue

    if kind == "HEADING":
        head_gone = bool(GONE_RE.search(text))
        if section in ("admins", "users") and SUBHDR_KEEP_RE.search(text):
            continue
        section = ""
        people = False
        prose_events.append(("HEADING", text, ""))
        continue

    if OTHER_HDR_RE.match(text):
        section = ""
        prose_events.append(("HEADING", text, ""))
        continue

    if not section and not people and not head_gone:
        # An account that stands alone in a line, below a heading that says nothing to this script ("Reception")
        got = [u for u in extract_users(text) if u.lower() in ACCOUNTS]
        if got:
            maybe.extend(got)
            if "names below another heading" not in unclear:
                unclear.append("names below another heading")
    if people:
        got = extract_users(text)
        maybe.extend(got)
        if got and people_head not in unclear:
            unclear.append(people_head)
    prose_events.append((kind, text, section))

    if section == "admins":
        if PW_LINE_RE.match(text):
            continue
        got = extract_users(text)
        admins.extend(got)
        if not got:
            odd_lines.append(text)
            if len(text.split()) >= 4:
                doc.append([kind, text])     # a sentence right below the list: it can speak about programs
    elif section == "users":
        if PW_LINE_RE.match(text):
            continue
        got = extract_users(text)
        # one list for everybody: "kennebec (admin)", "carol - administrator"
        if len(got) == 1 and re.search(r"(?:\(|\s[-\u2013\u2014:]\s|,)\s*(?:is\s+)?(?:an?\s+)?(?:(?:system|local|sudo)\s+)?admin(?:istrator)?\s*\)?\s*$", text, re.I):
            admins.extend(got)
        else:
            users.extend(got)
        if text.lower().strip("()*- .") == "none":
            users_none = True
        elif not got:
            odd_lines.append(text)
            if len(text.split()) >= 4:
                doc.append([kind, text])
    elif section == "services":
        svc_items.append([text, kind == "ITEM"])
    elif section == "prohib":
        prohib.extend(extract_prohib(text))

for line, is_item in svc_items:
    services.extend(extract_services(line, item=is_item))
admins = dedupe(admins)
admin_set = {a.lower() for a in admins}
users = [u for u in dedupe(users) if u.lower() not in admin_set]
services = dedupe(services)
prohib = dedupe(prohib)
svc_covered = set().union(*[e for e in CATALOG if e & {s.lower() for s in services}])

# Pass 2: README custom groups, multi-user group additions, and negation-safe FTP mode
known_users = {u.lower(): u for u in admins + users}


def new_accounts(text):
    """Names of accounts that the text asks for, as (name, is_admin)"""
    out = []
    for sent in re.split(r"(?<=[.;!?])\s+", text):
        plain = re.match(r"\W*(?:(?:create|add|make|set\s+up)\s+)?(?:an?|one|the)?\s*(?:new\s+)?(?:(?:standard|normal|regular|ordinary|local|administrator|admin)\s+)*(?:user|account|administrator|admin)\s+(?:account\s+)?(?:(?:named|called)\s+)?[\"'\u201c]?([a-z_][a-z0-9_.-]{2,31})[\"'\u201d]?(?=\s*[(,]|\s+(?:for|with|as|who|and|in|on)\b|\s*[.;]?\s*$)", sent)
        if not plain:
            plain = re.match(r"\W*(?:Create|Add|Make|Set\s+up|An?|One|The)\s+(?:an?\s+)?(?:new\s+)?(?:(?:standard|normal|regular|ordinary|local|administrator|admin)\s+)*(?:user|account|administrator|admin)\s+(?:account\s+)?(?:(?:named|called)\s+)?([a-z_][a-z0-9_.-]{2,31})(?=\s*[(,]|\s+(?:for|with|as|who|and|in|on)\b|\s*[.;]?\s*$)", sent)
        if plain and re.search(r"\bnew\b|\b(?:create|add|make|set\s+up)\b", sent[:plain.end()], re.I) and plain.group(1).lower() not in GROUP_STOPWORDS | {"account", "accounts", "user", "users", "for", "with", "named", "called", "who", "is", "are"}:
            out.append((plain.group(1), bool(re.search(r"\badmin", sent[:plain.start(1)], re.I))))
            continue
        m = NEW_ACCOUNT_RE.search(sent)
        if not m or ANON_NEG_PREFIX_RE.search(sent[:m.end()]) or re.search(r"\bgroup\b", m.group(0), re.I):
            continue
        rest = sent[m.end():]
        if re.match(r"[^:]{0,80}\bgroup\b", rest, re.I) and not NEW_QUOTED_RE.match(rest.strip()):
            continue
        names = []
        mn = NEW_NAMES_RE.search(rest)
        if mn:
            part = NEW_STOP_RE.split(mn.group(1), maxsplit=1)[0]
            for tok in re.split(r"[,&]|\band\b", part):
                tok = tok.strip().strip("\"'“”‘’.:*!? ")
                if not USER_TOK_RE.match(tok) or tok.lower() in GROUP_STOPWORDS:
                    break
                names.append(tok)
        if not names:
            names = [q for q in NEW_QUOTED_RE.findall(re.split(r"\bgroup\b", rest, flags=re.I)[0]) if q.lower() not in GROUP_STOPWORDS]
        is_admin = bool(re.search(r"\badmin(?:istrator|istrative)?\b", m.group(0), re.I))
        out.extend((n, is_admin) for n in names)
        if not names:
            odd_lines.append(sent)
    return out


new_admins, new_users = [], []
for kind, text, in_sec in prose_events:
    if kind in ("HEADING", "END_BLOCK") or in_sec in ("services", "prohib"):
        continue
    for n, is_admin in new_accounts(text):
        if n.lower() not in known_users:
            (new_admins if is_admin else new_users).append(n)
new_admins, new_users = dedupe(new_admins), dedupe(new_users)
if known_users:
    known_users.update({n.lower(): n for n in new_admins + new_users})


def parse_user_list(chunk):
    out = []
    for raw_tok in re.split(r"[,;&]+|\band\b|\s+", chunk):
        tok = raw_tok.strip("\"'“”().:*\u2022- ")
        if not tok:
            continue
        low = tok.lower()
        if known_users:
            if low in known_users:
                out.append(known_users[low])
        else:
            if USER_TOK_RE.match(tok) and low not in GROUP_STOPWORDS:
                out.append(tok)
    return dedupe(out)


def is_pure_user_list(chunk):
    if not known_users:
        return False
    tokens = [t.strip("\"'“”().:*\u2022- ") for t in re.split(r"[,;&]+|\band\b|\s+", chunk)]
    tokens = [t for t in tokens if t]
    if not tokens:
        return False
    return all(t.lower() in known_users for t in tokens)


def resolve_group(raw_grp, last_grp, explicit=False):
    g = raw_grp.strip("\"'“”().: ")
    low = g.lower()
    if low in PRONOUN_GROUP_TARGETS and last_grp:
        return last_grp
    if not USER_TOK_RE.match(g) or low in GROUP_STOPWORDS:
        return ""
    if not explicit and low in known_users:
        return ""
    return g


def clause_is_anon_only(text):
    for clause in re.split(r"[.;]", text):
        if "anonymous" not in clause.lower():
            continue
        for m in ANON_FTP_CLAUSE_RE.finditer(clause):
            prefix = clause[max(0, m.start() - 45):m.start()]
            suffix = clause[m.end():m.end() + 35]
            if ANON_NEG_PREFIX_RE.search(prefix):
                continue
            if ANON_NEG_SUFFIX_RE.search(suffix):
                continue
            return True
    return False


last_group = ""
active_group = ""
for kind, text, in_sec in prose_events:
    if kind in ("HEADING", "END_BLOCK"):
        active_group = ""
        continue

    if not in_sec and active_group and is_pure_user_list(text):
        for mu in parse_user_list(text):
            group_adds.append(f"{mu}:{active_group}")
        continue

    matched_group_on_line = False
    explicit_groups_on_line = set()

    for gcre in GROUP_CREATE_RES:
        for mg in gcre.finditer(text):
            grp = resolve_group(mg.group(1), "", explicit=True)
            if grp:
                custom_groups.append(grp)
                explicit_groups_on_line.add(grp.lower())
                last_group = grp
                active_group = grp
                matched_group_on_line = True
                tail = re.split(r"[.;]", text[mg.end():], 1)[0]
                if tail and known_users:
                    tail_users = parse_user_list(tail)
                    if tail_users and (GROUP_TAIL_HINT_RE.search(tail) or len(tail_users) >= 2):
                        for mu in tail_users:
                            group_adds.append(f"{mu}:{grp}")

    for gmre in GROUP_MULTI_ADD_RES:
        for mg in gmre.finditer(text):
            u_chunk, raw_g = mg.group(1), mg.group(2)
            grp = resolve_group(raw_g, last_group, explicit=(raw_g.lower() in explicit_groups_on_line))
            if not grp:
                continue
            matched_users = parse_user_list(u_chunk)
            if matched_users:
                custom_groups.append(grp)
                last_group = grp
                active_group = grp
                matched_group_on_line = True
                for mu in matched_users:
                    group_adds.append(f"{mu}:{grp}")

    for mg in GROUP_FIRST_ADD_RE.finditer(text):
        raw_g, u_chunk = mg.group(1), mg.group(2)
        grp = resolve_group(raw_g, last_group, explicit=(raw_g.lower() in explicit_groups_on_line))
        if not grp:
            continue
        matched_users = parse_user_list(u_chunk)
        if matched_users:
            custom_groups.append(grp)
            last_group = grp
            active_group = grp
            matched_group_on_line = True
            for mu in matched_users:
                group_adds.append(f"{mu}:{grp}")

    for idx, acre in enumerate(GROUP_ADD_COLON_RES):
        for mg in acre.finditer(text):
            raw_g, u_chunk = mg.group(1), mg.group(2)
            grp = resolve_group(raw_g, last_group, explicit=(raw_g.lower() in explicit_groups_on_line))
            if not grp:
                continue
            if idx == 1 and not is_pure_user_list(u_chunk):      # "bob:secret (you)" is no group "bob"
                continue
            matched_users = parse_user_list(u_chunk)
            if matched_users:
                custom_groups.append(grp)
                last_group = grp
                active_group = grp
                matched_group_on_line = True
                for mu in matched_users:
                    group_adds.append(f"{mu}:{grp}")

    if not matched_group_on_line and active_group:
        # Keep active_group alive across a single intro line ending with ':'? Only if line is empty of other topics
        if not text.endswith(":"):
            active_group = ""

    if clause_is_anon_only(text):
        ftp_mode = "anonymous_only"
    if "ftp" in text.lower() and not ftp_anon_root:
        mf = FTP_ROOT_RE.search(text)
        if mf:
            ftp_anon_root = mf.group(1).rstrip("/")

custom_groups = dedupe(custom_groups)
group_adds = dedupe(group_adds)

KEEP_WORDS = re.compile(r"\b(?:creat\w+|add\w*|remov\w+|delet\w+|renam\w+|promot\w+|demot\w+|fired|quit|retired|left\s+the|no\s+longer|hired|joined|new)\b", re.I)
PERSON_WORDS = re.compile(r"\b(?:users?|accounts?|groups?|members?|admin\w*|sudo|employees?)\b", re.I)
names_re = re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(n) for n in known_users) + r")(?![\w-])", re.I) if known_users else None
head = intro = ""
sentences, todo = [], []
for kind, text in doc:
    text = re.sub(r"[^\x20-\x7e]", "?", text.replace("\u2019", "'").replace("\u2013", "-").replace("\u2014", "-"))
    if kind == "HEADING":
        head, intro = text, ""
        continue
    if kind == "END_BLOCK":
        intro = ""
        continue
    for sent in re.split(r"(?<=[.!?])\s+(?=[A-Z\"'(])(?!(?:It|This|That|They|These|Those)\b(?!\s+(?:computer|server|machine|company|image|year|week)))", text):
        if not PW_LINE_RE.match(sent):
            sentences.append(" > ".join(x for x in (head, intro, sent) if x)[:400])
            if (names_re and names_re.search(sent) or PERSON_WORDS.search(sent)) and (KEEP_WORDS.search(sent) or names_re and names_re.search(sent)):
                todo.append(sent[:300])
    if text.endswith(":"):
        intro = text
for line in sentences:
    print("TEXT=" + line)
for line in dedupe(todo)[:25]:
    print("TODO=" + line)
for line in unclear:
    print("UNCLEAR=" + re.sub(r"[^\x20-\x7e]", "?", line)[:100])
print("MAYBE=" + " ".join(dedupe([n for n in maybe if n.lower() not in known_users])))
if users_none and not users:
    print("USERS_NONE=1")
print("ADMINS=" + " ".join(admins))
print("USERS=" + " ".join(users))
print("SERVICES=" + " ".join(services))
print("PROHIB=" + " ".join(prohib))
print("CUSTOM_GROUPS=" + " ".join(custom_groups))
print("GROUP_ADDS=" + " ".join(group_adds))
print("FTP_MODE=" + ftp_mode)
print("FTP_ANON_ROOT=" + ftp_anon_root)
print("NEW_USERS=" + " ".join(new_users))
print("NEW_ADMINS=" + " ".join(new_admins))
if svc_none and not services:
    print("SVC_NONE=1")
svc_odd = [l for l, names in svc_lines if (not services and not svc_none) or any(n.lower() not in svc_covered for n in names)]
for line in svc_odd[:12]:
    print("SVC_ODD=" + re.sub(r"[^\x20-\x7e]", "?", line[:220]))
for line in odd_lines[:12]:
    if len(line) <= 200 and line.lower() not in STOPWORDS and not (line[-1] in ".!?:" and len(line.split()) > 6 and not NEW_ACCOUNT_RE.search(line)):
        print("ODD=" + re.sub(r"[^\x20-\x7e]", "?", line))
PYEOF
)"; then
      local k v
      while IFS='=' read -r k v; do
        case "$k" in
          ADMINS)        admins="$v" ;;
          USERS)         users="$v" ;;
          SERVICES)      services="$v" ;;
          PROHIB)        prohib="$v" ;;
          CUSTOM_GROUPS) CUSTOM_GROUPS="$(normalize_list "$v")" ;;
          GROUP_ADDS)    CUSTOM_GROUP_ADDS="$(normalize_list "$v")" ;;
          FTP_MODE)      FTP_MODE="$v" ;;
          FTP_ANON_ROOT) FTP_ANON_ROOT="$v" ;;
          NEW_USERS)     README_NEW_USERS="$(normalize_list "$v")" ;;
          NEW_ADMINS)    README_NEW_ADMINS="$(normalize_list "$v")" ;;
          ODD)           README_ODD+="$v"$'\n' ;;
          SVC_ODD)       README_SVC_ODD+="$v"$'\n' ;;
          SVC_NONE)      README_SVC_NONE=1 ;;
          TEXT)          README_TEXT+="$v"$'\n' ;;
          TODO)          README_TODO+="$v"$'\n' ;;
          UNCLEAR)       README_UNCLEAR+="$v"$'\n' ;;
          MAYBE)         README_MAYBE="$(normalize_list "$v")" ;;
          USERS_NONE)    README_USERS_NONE=1 ;;
        esac
      done <<< "$parsed"
    fi
  else
    # Fallback pure awk + Bash parser when python3 is not installed
    local txt="$WORK_DIR/readme-parsed-$RUN_ID.txt"
    awk '
      BEGIN { skip = 0 }
      {
        line = $0
        while (length(line) > 0) {
          if (skip) {
            if (match(tolower(line), /<\/(script|style|noscript|template)[^>]*>/)) {
              line = substr(line, RSTART + RLENGTH)
              skip = 0
            } else {
              line = ""
            }
          } else {
            if (match(tolower(line), /<(script|style|noscript|template)[^>]*>/)) {
              print substr(line, 1, RSTART - 1)
              line = substr(line, RSTART + RLENGTH)
              skip = 1
            } else {
              print line
              line = ""
            }
          }
        }
      }
    ' "$file" \
      | sed -E \
          -e 's/<[hH][1-6][^>]*>/\n__HEADING__ /g' \
          -e 's/<\/[hH][1-6][^>]*>/\n/g' \
          -e 's/<\/(pre|ul|ol|table)[^>]*>/\n__END_BLOCK__\n/gi' \
          -e 's/<(br|\/p|\/li|\/div|\/tr|p|div|li|tr|pre|ul|ol|table)[^>]*>/\n/gi' \
          -e 's/<[^>]+>//g' \
          -e 's/&nbsp;/ /gi; s/&amp;/\&/gi' \
      | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' > "$txt"

    local section="" line is_hdr="" low="" after="" item="" tok=""
    local stopwords=" none password passwords administrator administrators user users copyright reminders javascript answer var "
    local re_user='^([a-zA-Z_][a-zA-Z0-9._-]{0,31})([[:space:]]+\([^)]{1,30}\))?$'
    local re_hdr_adm='^authorized[[:space:]]+administrators?(:[[:space:]]*(.*))?$'
    local re_hdr_usr='^authorized[[:space:]]+users?(:[[:space:]]*(.*))?$'
    local re_hdr_svc='^critical[[:space:]]+services?(:[[:space:]]*(.*))?$'
    local re_hdr_prh='^prohibited[[:space:]]+(software|packages|programs)(:[[:space:]]*(.*))?$'
    local re_hdr_other='^(competition[[:space:]]+guidelines|scenario|forensics|reminders|notes|warning|disclaimer|copyright)([^a-zA-Z0-9_]|$)'
    local re_pw='^password[[:space:]]*:'
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      if [[ "$line" == "__END_BLOCK__" ]]; then
        section=""
        continue
      fi
      is_hdr=0
      if [[ "$line" == __HEADING__* ]]; then
        is_hdr=1
        line="${line#__HEADING__}"
        line="$(printf '%s' "$line" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
        [[ -z "$line" ]] && { section=""; continue; }
      fi
      low="${line,,}"

      if [[ "$low" =~ $re_hdr_adm ]]; then
        section="admins"
        after="${BASH_REMATCH[2]:-}"
        if [[ -n "$after" ]]; then
          IFS=',' read -ra _items <<< "$after"
          for item in "${_items[@]}"; do
            item="$(printf '%s' "$item" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
            if [[ "$item" =~ $re_user ]]; then
              tok="${BASH_REMATCH[1]}"
              [[ "$stopwords" != *" ${tok,,} "* ]] && admins+=" $tok"
            fi
          done
        fi
        continue
      elif [[ "$low" =~ $re_hdr_usr ]]; then
        section="users"
        after="${BASH_REMATCH[2]:-}"
        if [[ -n "$after" ]]; then
          IFS=',' read -ra _items <<< "$after"
          for item in "${_items[@]}"; do
            item="$(printf '%s' "$item" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
            if [[ "$item" =~ $re_user ]]; then
              tok="${BASH_REMATCH[1]}"
              [[ "$stopwords" != *" ${tok,,} "* ]] && users+=" $tok"
            fi
          done
        fi
        continue
      elif [[ "$low" =~ $re_hdr_svc ]]; then
        section="services"
        after="${BASH_REMATCH[2]:-}"
        if [[ -n "$after" ]]; then
          IFS=',' read -ra _items <<< "$after"
          for item in "${_items[@]}"; do
            item="$(printf '%s' "$item" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
            services+=" $(readme_service "$item")"
          done
        fi
        continue
      elif [[ "$low" =~ $re_hdr_prh ]]; then
        section="prohib"
        after="${BASH_REMATCH[3]:-}"
        [[ -n "$after" ]] && prohib+=" $after"
        continue
      elif (( is_hdr == 1 )); then
        section=""
        continue
      elif [[ "$low" =~ $re_hdr_other ]]; then
        section=""
        continue
      fi

      case "$section" in
        admins)
          [[ "$low" =~ $re_pw ]] && continue
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          if [[ "$item" =~ $re_user ]]; then
            tok="${BASH_REMATCH[1]}"
            [[ "$stopwords" != *" ${tok,,} "* ]] && admins+=" $tok"
          fi
          ;;
        users)
          [[ "$low" =~ $re_pw ]] && continue
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          if [[ "$item" =~ $re_user ]]; then
            tok="${BASH_REMATCH[1]}"
            [[ "$stopwords" != *" ${tok,,} "* ]] && users+=" $tok"
          fi
          ;;
        services)
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          services+=" $(readme_service "$item")"
          ;;
        prohib)
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          [[ -z "$item" || "${item,,}" == "none" || "${item,,}" == "(none)" || "$item" =~ [.!?]$ ]] && continue
          prohib+=" $item"
          ;;
      esac
    done < "$txt"

    # Remove any admins from users list
    local filtered_users="" u
    for u in $users; do
      in_list "$u" "$admins" || filtered_users+=" $u"
    done
    users="$filtered_users"
    README_TEXT="$(cut -c1-400 "$txt" | grep -viE '^password' || true)"
    [[ " ${services,,} " == *" none "* ]] && README_SVC_NONE=1
    services="$(printf '%s\n' $services | grep -vix none | tr '\n' ' ')"

    # Lightweight FTP anonymous-only detection when python3 is unavailable
    if grep -qiE '(ftp.{0,120}(only[[:space:]]+as[[:space:]]+anonymous|anonymous[[:space:]]+only)|(log[[:space:]]*(in|on)|login|logon)[[:space:]]+(only[[:space:]]+)?as[[:space:]]+anonymous)' "$txt"; then
      FTP_MODE="anonymous_only"
    fi
  fi

  AUTHORIZED_ADMINS="$(normalize_list "$admins")"
  AUTHORIZED_USERS="$(normalize_list "$users")"
  CRITICAL_SERVICES="$(normalize_list "$services")"
  PROHIBITED_SOFTWARE="$(normalize_list "$prohib")"

  if [[ -n "$AUTHORIZED_ADMINS" || -n "$AUTHORIZED_USERS" || -n "$CRITICAL_SERVICES" ]]; then
    README_LOADED=1
  fi
}

fetch_readme_url() {
  local url="$1"
  local out="$WORK_DIR/readme-fetched-$RUN_ID.html"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out" && echo "$out" && return 0
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url" && echo "$out" && return 0
  fi
  return 1
}

load_config_file() {
  local cfg="$1"
  if [[ ! -r "$cfg" ]]; then
    echo "Cannot read config file: $cfg" >&2
    exit 1
  fi
  # Parse safe KEY=VALUE lines only (never source untrusted shell code)
  local key val raw
  while IFS='=' read -r key val || [[ -n "$key" ]]; do   # also a last line without a newline
    key="$(echo "$key" | xargs 2>/dev/null || true)"
    [[ -z "$key" || "$key" == \#* ]] && continue
    raw="$val"
    # The value ends at the closing quote, or at a comment
    val="$(printf '%s' "$val" | tr -d '\r' | sed -E 's/^[[:space:]]+//; /^"/!s/[[:space:]]#.*$//; s/^"([^"]*)".*/\1/; s/^"//; s/[[:space:]]+$//')"
    # A password can contain quotes and # signs: it ends at the last quote
    [[ "$key" == "NEW_PASSWORD" ]] && val="$(printf '%s' "$raw" | tr -d '\r' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^"(.*)"[^"]*$/\1/')"
    case "$key" in
      AUTHORIZED_ADMINS)   AUTHORIZED_ADMINS="$(normalize_list "$val")" ;;
      AUTHORIZED_USERS)    AUTHORIZED_USERS="$(normalize_list "$val")"
                           [[ "${AUTHORIZED_USERS,,}" == "none" ]] && { AUTHORIZED_USERS=""; README_USERS_NONE=1; } ;;
      REQUIRED_SOFTWARE)   REQUIRED_SOFTWARE="$(normalize_list "$val")" ;;
      CRITICAL_SERVICES)   CRITICAL_SERVICES="$(normalize_list "$val")"
                           [[ "${CRITICAL_SERVICES,,}" == "none" ]] && { CRITICAL_SERVICES=""; README_SVC_NONE=1; } ;;
      PROHIBITED_SOFTWARE) PROHIBITED_SOFTWARE="$(normalize_list "$val")" ;;
      CUSTOM_GROUPS)       CUSTOM_GROUPS="$(normalize_list "$val")" ;;
      CUSTOM_GROUP_ADDS)   CUSTOM_GROUP_ADDS="$(normalize_list "$val")" ;;
      FTP_MODE)            FTP_MODE="$val" ;;
      FTP_ANON_ROOT)       FTP_ANON_ROOT="$val" ;;
      NEW_PASSWORD)        NEW_PASSWORD="$val" ;;
      EXTRA_PORTS)         EXTRA_PORTS="$(normalize_list "$val")" ;;
    esac
  done < "$cfg"
  README_LOADED=1
}

# Every README on a Desktop, real files before links. The scoring engines of practice images put a link there
# ("ReadMe.desktop") that opens a file: /opt/aeacus/assets/ReadMe.html. The signed-in user comes first, other people last.
readmes_in() {   # readmes_in DIRECTORY...
  local d f base links="" target
  for d in "$@"; do
    [[ -d "$d" ]] || continue
    for f in "$d"/*; do
      base="${f##*/}"
      [[ "${base,,}" =~ read[\ _-]?me && -f "$f" && -r "$f" ]] || continue
      case "${base,,}" in
        *.desktop|*.url|*.webloc) links+="$f"$'\n' ;;
        *.html|*.htm|*.xhtml|*.txt|*.md|*.pdf|*readme|*read?me) printf '%s\n' "$f" ;;
      esac
    done
  done
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    if grep -qiE '^(Exec|URL)[^=]*=.*https?://' "$f"; then printf '%s\n' "$f"; continue; fi
    # "firefox /opt/x/ReadMe.html" and "xdg-open file:///opt/my%20shop/ReadMe.html": try every path that ends in a README
    target="$(grep -iE '^(Exec|URL)' "$f" | sed -E 's/%20/ /g; s/%[fFuU]//g; s~file://~~g' | grep -oiE '/[^"]*read[ _-]?me[^"/ ]*' | head -n 1)"
    while [[ "$target" == */* && ! -f "$target" ]]; do
      [[ "$target" == *[[:space:]]/* ]] || { target=""; break; }
      target="/${target#*[[:space:]]/}"
    done
    [[ -n "$target" && -r "$target" ]] && printf '%s\n' "$target"
  done <<< "$links"
}

local_readmes() {
  local home f
  home="$(getent passwd "$CURRENT_ADMIN" 2>/dev/null | cut -d: -f6)"
  [[ "$home" == /?* ]] && readmes_in "$home/Desktop" "$home"
  for f in /opt/*/assets/ReadMe.html /opt/*/ReadMe.html /opt/*/README.html; do [[ -r "$f" ]] && printf '%s\n' "$f"; done
  readmes_in /home/*/Desktop /home/*
  true
}

readme_as_text() {   # a PDF becomes text, everything else stays what it is
  local f="$1" out="$WORK_DIR/readme-text-$RUN_ID.txt"
  if [[ "${f,,}" != *.pdf ]]; then printf '%s\n' "$f"; return 0; fi
  if command -v pdftotext >/dev/null 2>&1; then pdftotext -layout "$f" - 2>/dev/null | sed 's/&/\&amp;/g; s/</\&lt;/g' > "$out"
  elif command -v mutool >/dev/null 2>&1; then mutool draw -F txt -o - "$f" 2>/dev/null | sed 's/&/\&amp;/g; s/</\&lt;/g' > "$out"; fi
  [[ -s "$out" ]] && printf '%s\n' "$out"
}

# Reads the first README that has lists of people. An image can have an old one ("this README is deprecated, use the one on your Desktop")
read_local_readmes() {
  local f txt used="" others="" pdf=""
  while IFS= read -r f; do
    if [[ -n "$used" ]]; then others+=" $f"; continue; fi
    if [[ "$f" == *.desktop || "$f" == *.url || "$f" == *.webloc ]]; then read_readme_link "$f" && [[ -n "$AUTHORIZED_ADMINS$AUTHORIZED_USERS" ]] && used="$f"; continue; fi
    txt="$(readme_as_text "$f")"
    [[ -n "$txt" ]] || { pdf+=" $f"; continue; }
    echo "Parsing local README: $f"
    parse_readme_file "$txt"
    if [[ -n "$AUTHORIZED_ADMINS$AUTHORIZED_USERS$README_MAYBE" ]]; then used="$f"; else others+=" $f"; fi
  done < <(local_readmes | awk '!seen[$0]++')
  [[ -n "$pdf" ]] && finding HIGH "This README is a PDF and cannot be read here (no pdftotext). Open it yourself and type its lists below:$pdf"
  [[ -n "$used" && -n "$others" ]] && finding WARN "There is more than one README. Used: $used. Read the others yourself:$others"
  true
}

read_readme_link() {   # a link to a page on the internet
  local url ans="y" fetched
  url="$(grep -iE '^(Exec|URL)[^=]*=' "$1" | grep -oE 'https?://[^"[:space:]]+' | head -n 1 || true)"
  [[ -n "$url" ]] || return 1
  echo "Found README shortcut pointing to: $url"
  if [[ $ASSUME_YES -eq 0 ]]; then read -r -p "Download and parse this README URL? [Y/n]: " ans </dev/tty || true; fi
  [[ -z "$ans" || "$ans" =~ ^[Yy] ]] || return 1
  fetched="$(fetch_readme_url "$url")" && parse_readme_file "$fetched"
}

discover_readme() {
  local target="$README_ARG"
  if [[ -n "$target" && ! "$target" =~ ^https?:// && ! -r "$target" ]]; then
    echo "Cannot read this README: $target" >&2
    exit 1
  fi
  if [[ -n "$CONFIG_FILE" ]]; then
    load_config_file "$CONFIG_FILE"
    # The lists come from the config file, but the README can still say which programs and files are needed
    [[ -n "$target" ]] || target="$(local_readmes | grep -vE '\.(desktop|url|webloc)$' | head -n 1)"
    [[ -r "$target" ]] && target="$(readme_as_text "$target")"
    if [[ -r "$target" && "$target" != *.desktop ]]; then
      README_TEXT="$(parse_readme_file "$target" >/dev/null 2>&1; printf '%s' "$README_TEXT")"
      README_FILE="$target"
    fi
    return
  fi
  [[ -n "$target" ]] || { read_local_readmes; return; }

  if [[ -n "$target" ]]; then
    if [[ "$target" =~ ^https?:// ]]; then
      echo "Fetching README URL: $target"
      local fetched
      if fetched="$(fetch_readme_url "$target")"; then
        parse_readme_file "$fetched"
      fi
    elif [[ "$target" == *.desktop && -r "$target" ]]; then
      read_readme_link "$target" || true
    elif [[ -r "$target" ]]; then
      local text_file; text_file="$(readme_as_text "$target")"
      [[ -n "$text_file" ]] || { echo "This PDF cannot be read here (no pdftotext). Save it as text, or answer n below and type its lists." >&2; return; }
      echo "Parsing local README: $target"
      parse_readme_file "$text_file"
    fi
  fi
}

confirm_scenario_inputs() {
  banner "Scenario README Configuration"
  local edit_lists=0 auto_prohib=""
  auto_prohib="$(detect_prohibited_apt_preview || true)"
  if [[ $README_LOADED -eq 1 ]]; then
    echo "  Authorized Admins:      ${AUTHORIZED_ADMINS:-<none>}"
    echo "  Authorized Users:       ${AUTHORIZED_USERS:-<none>}"
    echo "  Critical Services:      ${CRITICAL_SERVICES:-<none>}"
    echo "  Custom Groups:          ${CUSTOM_GROUPS:-<none>}"
    echo "  Custom Group Adds:      ${CUSTOM_GROUP_ADDS:-<none>}"
    if is_critical_service vsftpd || [[ -n "$FTP_MODE" ]]; then
      echo "  FTP Policy:             ${FTP_MODE:-standard (no anon)}${FTP_ANON_ROOT:+ (anon_root=$FTP_ANON_ROOT)}"
    fi
    echo "  Auto-Detected Bad Apps: ${auto_prohib:-<none found yet>} (built-in hacking/games/P2P/remote DB + Section:games)"
    echo "  Extra README Prohibit:  ${PROHIBITED_SOFTWARE:-<none>}"
    echo "  Current Admin (safe):   ${CURRENT_ADMIN:-root}"
    [[ -n "$README_NEW_USERS$README_NEW_ADMINS" ]] && echo "  New accounts in text:   ${README_NEW_USERS:-<none>}${README_NEW_ADMINS:+ | as administrator: $README_NEW_ADMINS} (asked about below)"
    if [[ -n "$README_ODD" ]]; then
      finding WARN "README lines about accounts that this script did not understand (read them yourself):"
      printf '%s' "$README_ODD" | sed 's/^/    /' | tee -a "$REPORT_FILE"
    fi
    if [[ -n "$README_UNCLEAR" ]]; then
      finding HIGH "The README has lists of people that this script did not understand. Decide yourself whether they are authorized: $(tr '\n' ' ' <<< "$README_UNCLEAR")${README_MAYBE:+($README_MAYBE)}"
    fi
    if users_unknown; then
      finding HIGH "No authorized standard users were found, so no account is offered for deletion. Give their names: answer n below, or AUTHORIZED_USERS=\"bob carol\" in the config file. Write none if the README names none."
    fi
    if [[ -n "$README_TODO" ]]; then
      finding WARN "The README text says this about accounts and groups. Check that each request is done, this script does not understand all of them:"
      printf '%s' "$README_TODO" | sed 's/^/    /' | tee -a "$REPORT_FILE"
    fi
    local cs p unknown_svc=""
    for cs in $CRITICAL_SERVICES; do
      service_is_known "$cs" && continue
      if [[ "${#cs}" -ge 4 ]] && p="$(container_for "${cs,,}")" && [[ -n "$p" ]]; then finding INFO "The critical service '$cs' runs in the container '${p%% *}'. This script does not stop containers, and checks at the end that it still runs."; continue; fi
      unknown_svc+=" $cs"
    done
    [[ -n "$unknown_svc" ]] && finding WARN "Critical service name(s) not recognised, so nothing protects them:$unknown_svc (use names like ssh, apache2, samba)"
    if [[ -n "$README_SVC_ODD" ]]; then
      finding WARN "Read these README lines about services yourself, and add what is missing to the critical services:"
      printf '%s' "$README_SVC_ODD" | sed 's/^/    /' | tee -a "$REPORT_FILE"
    fi
    if services_unknown; then
      finding HIGH "No critical services were found. Look in the README and give them: answer n below, or CRITICAL_SERVICES=\"ssh apache2\" in the config file. Write none if the README names none."
    fi
    echo ""
    if [[ $ASSUME_YES -eq 0 && "$MODE" != "audit" ]]; then
      local ok=""
      read -r -p "Do these lists match your README? [Y/n]: " ok </dev/tty || true
      if [[ "$ok" =~ ^[Nn] ]]; then
        edit_lists=1
      fi
    fi
  elif [[ "$MODE" != "audit" ]]; then
    echo "  Auto-Detected Bad Apps: ${auto_prohib:-<none found yet>} (built-in hacking/games/P2P/remote DB + Section:games)"
    echo ""
    edit_lists=1
  fi

  if [[ $edit_lists -eq 1 ]]; then
    local inp=""
    echo "Enter your README details (space-separated; press Enter to keep current value):"
    read -r -p "  Authorized Admins [${AUTHORIZED_ADMINS:-$CURRENT_ADMIN}]: " inp </dev/tty || true
    [[ -n "$inp" ]] && AUTHORIZED_ADMINS="$inp"
    read -r -p "  Authorized Standard Users (write none if there are none) [${AUTHORIZED_USERS:-not known}]: " inp </dev/tty || true
    [[ -n "$inp" ]] && AUTHORIZED_USERS="$inp"
    read -r -p "  Critical Services (write none if there are none) [${CRITICAL_SERVICES:-not known}]: " inp </dev/tty || true
    [[ -n "$inp" ]] && CRITICAL_SERVICES="$inp"
    read -r -p "  Extra Prohibited Software (optional — built-in DB already auto-scans) [${PROHIBITED_SOFTWARE:-none}]: " inp </dev/tty || true
    [[ -n "$inp" ]] && PROHIBITED_SOFTWARE="$inp"
    read -r -p "  Custom Groups to create (optional) [${CUSTOM_GROUPS:-none}]: " inp </dev/tty || true
    [[ -n "$inp" ]] && CUSTOM_GROUPS="$inp"
    read -r -p "  Custom Group Adds user:group (optional) [${CUSTOM_GROUP_ADDS:-none}]: " inp </dev/tty || true
    [[ -n "$inp" ]] && CUSTOM_GROUP_ADDS="$inp"
    if is_critical_service vsftpd || [[ -n "$FTP_MODE" ]]; then
      read -r -p "  FTP Mode [standard|anonymous_only] [${FTP_MODE:-standard}]: " inp </dev/tty || true
      [[ -n "$inp" ]] && FTP_MODE="$inp"
    fi

    [[ "${AUTHORIZED_USERS,,}" == "none" ]] && { AUTHORIZED_USERS=""; README_USERS_NONE=1; }
    [[ "${CRITICAL_SERVICES,,}" == "none" ]] && { CRITICAL_SERVICES=""; README_SVC_NONE=1; }
    [[ "${PROHIBITED_SOFTWARE,,}" == "none" ]] && PROHIBITED_SOFTWARE=""
    [[ "${CUSTOM_GROUPS,,}" == "none" ]] && CUSTOM_GROUPS=""
    [[ "${CUSTOM_GROUP_ADDS,,}" == "none" ]] && CUSTOM_GROUP_ADDS=""

    AUTHORIZED_ADMINS="$(normalize_list "$AUTHORIZED_ADMINS")"
    AUTHORIZED_USERS="$(normalize_list "$AUTHORIZED_USERS")"
    CRITICAL_SERVICES="$(normalize_list "$CRITICAL_SERVICES")"
    PROHIBITED_SOFTWARE="$(normalize_list "$PROHIBITED_SOFTWARE")"
    CUSTOM_GROUPS="$(normalize_list "$CUSTOM_GROUPS")"
    CUSTOM_GROUP_ADDS="$(normalize_list "$CUSTOM_GROUP_ADDS")"
    [[ -n "$AUTHORIZED_ADMINS" ]] && README_LOADED=1
  fi

  # A web application needs its web server and usually a database, which the README often does not name
  CRIT_NAMED="$CRITICAL_SERVICES"
  local wa
  for wa in $CRITICAL_SERVICES; do
    [[ "${wa,,}" =~ ^(phpmyadmin|wordpress|drupal|joomla|moodle|nextcloud|owncloud|roundcube|mediawiki|phpbb|dokuwiki|prestashop|magento|glpi|squirrelmail|cacti|gitea|php)$ ]] || continue
    finding INFO "'$wa' is a web application, so the web server and the database are protected too."
    CRITICAL_SERVICES="$(normalize_list "$CRITICAL_SERVICES web sql")"
  done

  # A guess from the README text never authorizes anybody by itself
  local na pair kept=""
  if [[ -n "$README_NEW_USERS" ]] && ask_yes_no "Does the README ask for these new standard accounts: $README_NEW_USERS?" destructive; then
    AUTHORIZED_USERS="$(normalize_list "$AUTHORIZED_USERS $README_NEW_USERS")"; README_NEW_USERS=""
  fi
  if [[ -n "$README_NEW_ADMINS" ]] && ask_yes_no "Does the README ask for these new ADMINISTRATOR accounts: $README_NEW_ADMINS?" destructive; then
    AUTHORIZED_ADMINS="$(normalize_list "$AUTHORIZED_ADMINS $README_NEW_ADMINS")"; README_NEW_ADMINS=""
  fi
  for pair in $CUSTOM_GROUP_ADDS; do
    in_users "${pair%%:*}" "$README_NEW_USERS $README_NEW_ADMINS" || kept+=" $pair"
  done
  CUSTOM_GROUP_ADDS="$(normalize_list "$kept")"

  # A typing mistake would turn a real admin into an "unauthorized user"
  local nm
  set -f
  for nm in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
    if [[ ! "$nm" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?$ ]]; then
      echo "This is not a user name: '$nm'. Correct the lists and start again." >&2
      exit 1
    fi
  done
  set +f

  # "Alice" in the README and the account "alice" are the same person
  local acc key
  for nm in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
    grep -q "^${nm//./\\.}:" /etc/passwd && continue
    acc="$(cut -d: -f1 /etc/passwd | grep -ixF -- "$nm" | LC_ALL=C sort -r | head -n1)"   # small letters first
    [[ -n "$acc" ]] || continue
    finding WARN "The README says '$nm', the account is called '$acc': treated as the same person."
    for key in AUTHORIZED_ADMINS AUTHORIZED_USERS; do
      printf -v "$key" '%s' "$(for na in ${!key}; do [[ "$na" == "$nm" ]] && na="$acc"; printf '%s ' "$na"; done | sed 's/ $//')"
    done
    CUSTOM_GROUP_ADDS=" $CUSTOM_GROUP_ADDS"
    CUSTOM_GROUP_ADDS="${CUSTOM_GROUP_ADDS// $nm:/ $acc:}"
    CUSTOM_GROUP_ADDS="${CUSTOM_GROUP_ADDS# }"
  done

  # Always ensure current admin is protected
  if [[ -n "$CURRENT_ADMIN" && -n "$AUTHORIZED_ADMINS" ]] && ! in_users "$CURRENT_ADMIN" "$AUTHORIZED_ADMINS"; then
    AUTHORIZED_ADMINS="$AUTHORIZED_ADMINS $CURRENT_ADMIN"
  fi
}

# -----------------------------------------------------------------------------
# SECTION 1: Users, Groups, Hidden Accounts & Password Sync
# -----------------------------------------------------------------------------
give_password() {
  # NEW_PASSWORD if there is a strong one, otherwise a random one, which root can read in a file
  local pw="$NEW_PASSWORD" list="$WORK_DIR/new-passwords-$RUN_ID.txt"
  if ! password_is_strong "$pw"; then
    pw="$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' < /dev/urandom | head -c 14)-Kq7"
    ( umask 077; printf '%s %s\n' "$1" "$pw" >> "$list" ) || { finding WARN "Could not write $list, so the password of '$1' was not changed."; return 1; }
  fi
  if printf '%s:%s\n' "$1" "$pw" | chpasswd -c SHA512 2>/dev/null; then
    [[ "$pw" == "$NEW_PASSWORD" ]] && finding FIXED "$1 has the new password now." || finding FIXED "$1 has a new password now: see $list (tell the user, then delete the file)."
  else
    finding WARN "Could not set a password for $1."
  fi
}

sec_users() {
  banner "1. Users, Groups, Hidden Accounts & Password Sync"

  local uid_min u hash uid shell line hu grp members m m_uid gid ggid
  uid_min="$(awk '/^[[:space:]]*UID_MIN[[:space:]]+/ {print $2; exit}' /etc/login.defs 2>/dev/null || echo 1000)"
  [[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000

  # 0. Detect immutable/append-only auth files before attempting edits
  check_auth_file_immutable

  # 1. Non-root UID 0 accounts (with safe deletion)
  while IFS=: read -r u _ uid _; do
    if [[ "$uid" == "0" && "$u" != "root" && ! "$u" =~ $SCORING_REGEX ]]; then
      finding CRITICAL "Non-root UID 0 account detected: $u"
      if [[ "$u" == "$CURRENT_ADMIN" ]]; then
        finding SKIP "$u is you, so it is not deleted. Use an ordinary account in sudo instead."
      elif in_users "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then
        finding HIGH "'$u' is in the README, so the account must stay, but not as a second root."
        if ask_yes_no "Give '$u' an ordinary user ID?" destructive; then
          hu="$(awk -F: -v m="$uid_min" '$3 >= m && $3 < 60000 && $3 > x {x = $3} END {print (x ? x + 1 : m)}' /etc/passwd)"
          backup_file /etc/passwd; backup_file /etc/group
          getent group "$u" >/dev/null || groupadd "$u" 2>/dev/null
          gid="$(getent group "$u" | cut -d: -f3)"
          line="$(getent passwd "$u" | cut -d: -f6)"
          # usermod refuses while "its" processes run, and those are all of root's
          sed_i "s/^(${u//./\\.}:[^:]*):0:[0-9]*:/\1:$hu:${gid:-$hu}:/" /etc/passwd
          if [[ "$(id -u "$u" 2>/dev/null)" == "$hu" ]]; then
            [[ "$line" == /home/?* && -d "$line" ]] && record_mode "$line" && chown -R -h --from=0 "$hu:${gid:-$hu}" "$line"
            finding FIXED "'$u' has the user ID $hu now."
          else
            finding WARN "Could not change the user ID of '$u': edit /etc/passwd by hand."
          fi
        fi
      elif ask_yes_no "Delete hidden UID-0 account '$u' (keeps /home/$u for forensics)?" destructive; then
        backup_file /etc/passwd; backup_file /etc/shadow; backup_file /etc/group
        delete_user_keep_home "$u" && finding FIXED "Deleted UID-0 account $u."
      fi
    fi
  done <<< "$(< /etc/passwd)"   # a copy: the loop may change the file

  # 1a. Groups that share a number are the same group for the system: a member of one has the rights of both
  while read -r gid; do
    [[ -n "$gid" ]] || continue
    members="$(awk -F: -v g="$gid" '$3 == g {print $1}' /etc/group | xargs)"
    finding HIGH "These groups have the same number ($gid), so they have the same rights: $members"
    for grp in $members; do
      # The first line of /etc/group is normally the real one; well-known groups never change
      [[ "$grp" == "${members%% *}" || "$grp" =~ ^(root|sudo|adm|admin|wheel|shadow|disk|docker|lxd)$ || "$grp" =~ $SCORING_REGEX ]] && continue
      if ask_yes_no "Give the group '$grp' a number of its own?" destructive; then
        ggid="$(awk -F: '$3 >= 1000 && $3 < 60000 && $3 > x {x = $3} END {print (x ? x + 1 : 1000)}' /etc/group)"
        backup_file /etc/group
        sed_i "s/^(${grp//./\\.}:[^:]*):$gid:/\1:$ggid:/" /etc/group
        finding FIXED "The group '$grp' has the number $ggid now."
      fi
    done
  done <<< "$(cut -d: -f3 /etc/group | sort | uniq -d)"

  # 1a2. A group password lets everybody who knows it join the group with "newgrp"
  while IFS=: read -r grp hash _; do
    [[ -n "$hash" && "$hash" != '!'* && "$hash" != '*'* ]] || continue
    finding HIGH "The group '$grp' has a password: whoever knows it gets the rights of the group (newgrp $grp)."
    if ask_yes_no "Remove the password of the group '$grp'?"; then
      backup_file /etc/group
      try gpasswd -r "$grp"
      finding FIXED "The group '$grp' has no password any more."
    fi
  done <<< "$(cat /etc/gshadow 2>/dev/null)"

  # Group administrators may add anybody, also themselves, without sudo
  local gadm gadm_bad
  while IFS=: read -r grp _ gadm _; do
    [[ -n "$gadm" && "$grp" =~ ^(root|sudo|wheel|adm|admin|shadow|docker|lxd|lxc|libvirt|disk|staff|sys|kmem|video|systemd-journal|sambashare|netdev|plugdev)$ ]] || continue
    gadm_bad=""; for u in ${gadm//,/ }; do in_users "$u" "$AUTHORIZED_ADMINS $CURRENT_ADMIN" || gadm_bad+=" $u"; done
    [[ -n "$gadm_bad" ]] || continue
    finding HIGH "These accounts may put anybody into the group '$grp' (group administrators in /etc/gshadow):$gadm_bad"
    if ask_yes_no "Take that right away (gpasswd -A \"\" $grp)?" destructive; then
      backup_file /etc/group
      try gpasswd -A "" "$grp"
      finding FIXED "Nobody except root manages the group '$grp'."
    fi
  done <<< "$(cat /etc/gshadow 2>/dev/null)"

  # Accounts that are not in /etc/passwd, but in the second list of libnss-extrausers
  local xshell
  if grep -qE '^passwd:.*extrausers' /etc/nsswitch.conf 2>/dev/null && [[ -s /var/lib/extrausers/passwd ]]; then
    while IFS=: read -r u _ uid _ _ _ xshell; do
      [[ -n "$u" ]] && ! in_users "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS" && [[ ! "$u" =~ $SCORING_REGEX ]] || continue
      [[ "$uid" == 0 || ! "$xshell" =~ (nologin|false|sync)$ ]] || continue
      finding CRITICAL "The account '$u' (UID $uid, shell ${xshell:-/bin/sh}) is not in /etc/passwd, but in /var/lib/extrausers/passwd, and it can sign in."
      keep_by_readme "$u" "$u" && continue
      if ask_yes_no "Give '$u' the shell nologin and lock its password there?" destructive; then
        backup_file /var/lib/extrausers/passwd; try_backup /var/lib/extrausers/shadow
        awk -F: -v OFS=: -v u="$u" '$1 == u {$7 = "/usr/sbin/nologin"} {print}' /var/lib/extrausers/passwd > /tmp/.xu.$$ && cat /tmp/.xu.$$ > /var/lib/extrausers/passwd || EDIT_ERR=1
        [[ -f /var/lib/extrausers/shadow ]] && { awk -F: -v OFS=: -v u="$u" '$1 == u && $2 !~ /^[!*]/ {$2 = "!" $2} {print}' /var/lib/extrausers/shadow > /tmp/.xu.$$ && cat /tmp/.xu.$$ > /var/lib/extrausers/shadow || EDIT_ERR=1; }
        rm -f /tmp/.xu.$$
        finding FIXED "'$u' cannot sign in any more."
      fi
    done < /var/lib/extrausers/passwd
  fi

  # 1a3. An empty shell field means /bin/sh. System accounts need no shell
  while IFS=: read -r u _ uid _ _ _ shell; do
    [[ -z "$shell" && -n "$u" && "$uid" != 0 ]] && (( uid < uid_min )) && [[ ! "$u" =~ $SCORING_REGEX ]] || continue
    finding HIGH "The system account '$u' has an empty shell field, which means /bin/sh."
    if ask_yes_no "Set the shell of '$u' to nologin?"; then
      backup_file /etc/passwd
      try usermod -s /usr/sbin/nologin "$u"
      finding FIXED "'$u' has no shell any more."
    fi
  done <<< "$(< /etc/passwd)"

  # 1b. Accounts sharing a UID (one of them can act as the other)
  while IFS= read -r line; do
    [[ -n "$line" ]] && finding CRITICAL "Accounts share the same UID: $line"
  done < <(awk -F: '$3 != 0 {n[$3]++; who[$3]=who[$3] " " $1} END {for (i in n) if (n[i] > 1) print "UID " i ":" who[i]}' /etc/passwd)

  # 2. Hidden low-UID accounts with real login shells (0 < UID < UID_MIN)
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    hu="${line%% *}"
    [[ "$hu" == "postgres" || "$hu" =~ $SCORING_REGEX ]] && continue
    if [[ "$hu" == "$CURRENT_ADMIN" ]] || in_users "$hu" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then
      finding INFO "$hu has a low UID but is you or an authorized user: left alone."
      continue
    fi
    finding HIGH "Hidden low-UID account with login shell: $line"
    if ask_yes_no "Set shell of '$hu' to /usr/sbin/nologin (safer than deleting service account)?"; then
      backup_file /etc/passwd
      usermod -s /usr/sbin/nologin "$hu" >/dev/null 2>&1 && finding FIXED "Disabled login shell for $hu."
    elif ask_yes_no "Delete hidden user '$hu' (keeps home dir)?" destructive; then
      backup_file /etc/passwd; backup_file /etc/shadow; backup_file /etc/group
      if delete_user_keep_home "$hu"; then
        finding FIXED "Deleted hidden user $hu."
      else
        finding WARN "Failed to delete hidden user $hu (check lsattr / cron persistence)."
      fi
    fi
  done < <(awk -F: -v min="$uid_min" '$3>0 && $3<min && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7!="" {print $1" (UID "$3", shell "$7", home "$6")"}' /etc/passwd)

  # 2b. A password field in /etc/passwd itself: empty means no password at all, whatever /etc/shadow says
  local pwf_empty="" pwf_hash="" pwf_ok=1
  while IFS=: read -r u hash _; do
    [[ "$hash" == "x" || "$u" == [+-]* || -z "$u" || "$u" =~ $SCORING_REGEX ]] && continue
    if [[ -z "$hash" ]]; then
      pwf_empty+=" $u"
      finding CRITICAL "Account '$u' has an EMPTY password field in /etc/passwd: it needs no password!"
    elif [[ "$hash" != [*!]* ]]; then
      pwf_hash+=" $u"
      finding HIGH "The password hash of '$u' is in /etc/passwd, which everybody can read."
    fi
  done < /etc/passwd
  if [[ -n "$pwf_empty$pwf_hash" ]]; then
    for u in $pwf_empty; do
      [[ "$u" != "$CURRENT_ADMIN" ]] || grep -q "^${u//./\\.}:\\$" /etc/shadow || pwf_ok=0
    done
    if (( pwf_ok == 0 )); then
      finding SKIP "Not repairing /etc/passwd: you ($CURRENT_ADMIN) have no other password. Set one with 'passwd $CURRENT_ADMIN' and start again."
    elif ask_yes_no "Keep passwords only in /etc/shadow (pwconv)? Then the password stored there counts for:$pwf_empty$pwf_hash"; then
      backup_file /etc/passwd; backup_file /etc/shadow
      for u in $pwf_empty; do sed_i "s/^(${u//./\\.}):[^:]*:/\1:x:/" /etc/passwd; done
      try pwconv
      awk -F: '$2 == "" && $1 !~ /^[+-]/ {bad = 1} END {exit bad}' /etc/passwd || EDIT_ERR=1
      finding FIXED "Passwords are only in /etc/shadow now, for:$pwf_empty$pwf_hash"
    fi
  fi

  # 3. Empty passwords in /etc/shadow (offer passwd -l)
  while IFS=: read -r u hash _; do
    if [[ -z "$hash" ]]; then
      finding CRITICAL "Account '$u' has an EMPTY password in /etc/shadow!"
      if [[ "$u" != "$CURRENT_ADMIN" && ! "$u" =~ $SCORING_REGEX ]]; then
        if in_users "$u" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then
          # Locking would shut out somebody who is allowed to work here
          if ask_yes_no "Give the authorized user '$u' a new password?" destructive; then
            backup_file /etc/shadow
            give_password "$u"
          fi
        elif ask_yes_no "Lock empty-password account '$u' (passwd -l $u)?"; then
          backup_file /etc/shadow
          passwd -l "$u" >/dev/null 2>&1 && finding FIXED "Locked empty-password account $u."
        fi
      fi
    fi
  done <<< "$(< /etc/shadow)"   # a copy: the loop may change the file

  # Always show human users and sudo/adm members when no README is loaded
  if [[ -z "$AUTHORIZED_ADMINS" ]]; then
    finding INFO "No README admin list loaded — listing human users and sudo members for manual review:"
    awk -F: -v min="$uid_min" '$3>=min && $3!=65534 {print "    user: "$1" (UID "$3", shell "$7")"}' /etc/passwd | tee -a "$REPORT_FILE" || true
    for grp in sudo admin wheel adm root shadow disk kmem nopasswdlogin docker lxd; do
      getent group "$grp" >/dev/null 2>&1 || continue
      members="$(getent group "$grp" | cut -d: -f4)"
      [[ -n "$members" ]] && printf '    group %s: %s\n' "$grp" "$members" | tee -a "$REPORT_FILE"
    done
    return
  fi

  local all_auth="$AUTHORIZED_ADMINS $AUTHORIZED_USERS"

  # 4. Unauthorized human accounts (keeps /home/$u for Forensics Questions!)
  while IFS=: read -r u _ uid _ _ _ shell; do
    if is_human_account "$uid" "$shell" "$uid_min"; then
      [[ "$u" =~ $SCORING_REGEX ]] && continue
      if ! in_users "$u" "$all_auth"; then
        finding HIGH "Unauthorized user found: $u (UID $uid, shell $shell)"
        in_users "$u" "$README_NEW_USERS $README_NEW_ADMINS" && finding WARN "The text of the README names '$u' as a new account: read it again before deleting."
        members="$(grep -lsE "^User=[\"']?${u}[\"']?[[:space:]]*\$" /etc/systemd/system/*.service /usr/lib/systemd/system/*.service /usr/local/lib/systemd/system/*.service | sed 's:.*/::' | sort -u | xargs)"
        if [[ -n "$members" ]]; then
          finding WARN "These services run as '$u' and would stop working: $members"
          for m in $members; do is_critical_service "$m" && break; m=""; done
          if [[ -n "$m" ]]; then finding SKIP "Kept $u: the critical service $m runs as this account."; continue; fi
        fi
        line="$(grep -iwF -- "$u" <<< "$README_TEXT$README_ODD")"
        if [[ -n "$line" ]]; then
          finding WARN "The README mentions '$u': $(head -n 3 <<< "$line" | tr '\n' '|')"
          # Only a sentence that says so makes the account superfluous
          line="$(awk -F' > ' '{n = split($NF, w, " "); print (n >= 3 ? $NF : $0)}' <<< "$line")"
          if ! grep -qiE '\b(un-?authori[sz]ed|not authori[sz]ed|former|fired|left|quit|asked to leave|had to leave|let go|moved (on|away)|departed|retired|terminated|dismissed|resigned|no longer|remov(e|ed)|delet(e|ed)|not allowed|intruders?|attackers?|hacked|suspicious|expired|should not)\b' <<< "$line"; then
            finding SKIP "Kept $u: the README names this person, but in no list that this script understood. Add the name to the list, or delete the account by hand."
            continue
          fi
        fi
        if [[ "$u" == "$CURRENT_ADMIN" ]]; then
          finding SKIP "Refusing to remove currently logged-in user $u."
        elif users_unknown; then
          finding SKIP "Kept $u: the list of authorized users is not known."
        elif in_users "$u" "$README_MAYBE"; then
          finding SKIP "Kept $u: the README names this account in a list that this script did not understand."
        elif ask_yes_no "Delete unauthorized user '$u' (keeps /home/$u for forensics)?" destructive; then
          backup_file /etc/passwd; backup_file /etc/shadow; backup_file /etc/group
          if delete_user_keep_home "$u"; then
            finding FIXED "Removed unauthorized user $u."
            [[ -d "/home/$u" ]] && finding INFO "/home/$u kept for forensics — remove manually after checking: rm -rf /home/$u"
          else
            finding WARN "Failed to remove unauthorized user $u (check lsattr / cron persistence)."
          fi
        fi
      fi
    fi
  done <<< "$(< /etc/passwd)"   # a copy: the loop may change the file

  # 4b. Authorized people who cannot sign in
  for u in $all_auth; do
    shell="$(getent passwd "$u" | cut -d: -f7)"
    [[ "$shell" =~ /(nologin|false)$ ]] || continue
    finding WARN "The authorized user '$u' cannot sign in (shell $shell)."
    if ask_yes_no "Give '$u' the shell /bin/bash (n if the account is only for files or mail)?" destructive; then
      backup_file /etc/passwd
      try usermod -s /bin/bash "$u"
      finding FIXED "'$u' can sign in again."
    fi
  done

  # 4c. Files that keep people out
  if [[ -e /etc/nologin ]]; then
    finding HIGH "/etc/nologin exists: nobody except root can sign in."
    if ask_yes_no "Remove the file /etc/nologin?"; then
      backup_file /etc/nologin
      rm -f /etc/nologin && finding FIXED "Everybody can sign in again."
    fi
  fi
  for u in $all_auth; do
    line="$(grep -nE "^[[:space:]]*-[[:space:]]*:[^:]*\\b${u//./\\.}\\b" /etc/security/access.conf 2>/dev/null)"
    if [[ -n "$line" ]] && grep -rqsE '^[^#]*pam_access\.so' /etc/pam.d; then
      finding HIGH "/etc/security/access.conf keeps the authorized user '$u' out: ${line#*:}"
      if ask_yes_no "Comment out this line?" destructive; then comment_hits /etc/security/access.conf "$line" || EDIT_ERR=1; finding FIXED "'$u' is not kept out any more."; fi
    fi
    line="$(grep -nxE "[[:space:]]*${u//./\\.}[[:space:]]*" /etc/ftpusers 2>/dev/null)"
    if [[ -n "$line" ]] && is_critical_service vsftpd; then
      finding WARN "/etc/ftpusers keeps the authorized user '$u' away from the critical FTP server."
      if ask_yes_no "Comment out '$u' in /etc/ftpusers (n if your README does not give this user FTP)?" destructive; then comment_hits /etc/ftpusers "$line" || EDIT_ERR=1; finding FIXED "'$u' can use FTP again."; fi
    fi
  done
  # Old trust files: who comes from these computers needs no password
  for line in /etc/hosts.equiv /etc/ssh/shosts.equiv /root/.rhosts /root/.shosts /home/*/.rhosts /home/*/.shosts; do
    [[ -e "$line" ]] || continue
    finding HIGH "$line lets other computers in without a password: $(head -n 3 "$line" 2>/dev/null | tr '\n' ';')"
    if ask_yes_no "Remove $line (backed up first)?" destructive; then
      backup_file "$line"
      rm -f -- "$line" && finding FIXED "Removed $line."
    fi
  done

  # 5. Missing authorized users/admins
  for u in $all_auth; do
    if ! id "$u" >/dev/null 2>&1; then
      finding WARN "Authorized user '$u' from README does not exist on the system."
      if ask_yes_no "Create missing authorized user '$u'? Check the spelling first!" destructive; then
        backup_file /etc/passwd; backup_file /etc/shadow; backup_file /etc/group
        # adduser refuses capitals and dots, useradd accepts them
        local add_err="" add_opt=()
        if ! adduser --disabled-password --gecos "" "$u" >/dev/null 2>&1 && ! id "$u" >/dev/null 2>&1; then
          # A group of that name without its user is left over, or was planted: the user gets it as the own group
          getent group "$u" >/dev/null && add_opt=(-g "$u")
          add_err="$(useradd -m -s /bin/bash "${add_opt[@]}" "$u" 2>&1)"
        fi
        if id "$u" >/dev/null 2>&1; then
          finding FIXED "Created user $u (it has no password yet: 'passwd $u')."
          local first_pw
          first_pw="$(grep -iwF -- "$u" <<< "$README_TEXT" | grep -oiE '(first|initial|start(ing)?|temporary)? *password *(is|:|of)? *[^ ]*[0-9!#%&+=*;$@^-][^ ]*' | sed -E 's/.*[Pp]assword *(is|:|of)? *//; s/[.,;]$//' | grep -E '^.{8,}$' | head -n 1)"
          if [[ -n "$first_pw" ]] && ask_yes_no "Give '$u' the first password from the README ($first_pw)?" destructive; then
            if printf '%s:%s\n' "$u" "$first_pw" | chpasswd 2>/dev/null; then finding FIXED "'$u' can sign in with the first password from the README."; else finding WARN "The system did not accept this password for '$u': set it with 'passwd $u'."; fi
          fi
        else
          finding WARN "Could not create user $u: $(tr '\n' ' ' <<< "${add_err:-no message}" | cut -c1-250)"
        fi
      fi
    fi
  done

  # 6. Sync sudo/admin/wheel and adm (skip built-in system accounts uid < 1000 in adm)
  for grp in sudo adm admin wheel; do
    getent group "$grp" >/dev/null 2>&1 || continue
    members="$(getent group "$grp" 2>/dev/null | cut -d: -f4 | tr ',' ' ' || true)"
    for m in $members; do
      [[ -z "$m" || "$m" == "root" || "$m" =~ $SCORING_REGEX ]] && continue
      m_uid="$(id -u "$m" 2>/dev/null || echo 1000)"
      if [[ "$grp" == "adm" && "$m_uid" =~ ^[0-9]+$ ]] && (( m_uid < uid_min )); then
        continue
      fi
      if ! in_users "$m" "$AUTHORIZED_ADMINS"; then
        finding HIGH "User '$m' is in group '$grp' but NOT in Authorized Admins!"
        if [[ "$m" == "$CURRENT_ADMIN" ]]; then
          finding SKIP "Refusing to demote current admin $m."
        elif ask_yes_no "Remove '$m' from group '$grp'?" destructive; then
          backup_file /etc/group
          if gpasswd -d "$m" "$grp" >/dev/null 2>&1; then
            finding FIXED "Removed $m from $grp."
          else
            finding WARN "Failed to remove $m from $grp (check lsattr /etc/group)."
          fi
        fi
      fi
    done
    if [[ "$grp" == "sudo" ]]; then
      for m in $AUTHORIZED_ADMINS; do
        if id "$m" >/dev/null 2>&1 && ! grep -qx 'sudo' < <(id -nG "$m" 2>/dev/null | tr ' ' '\n'); then
          finding WARN "Authorized admin '$m' is missing from group 'sudo'."
          if ask_yes_no "Add '$m' to group 'sudo'?"; then
            backup_file /etc/group
            usermod -aG sudo "$m" >/dev/null 2>&1 && finding FIXED "Added $m to sudo."
          fi
        fi
      done
    fi
  done

  # 6b. Accounts whose PRIMARY group is privileged (getent does not list them as members)
  for grp in sudo adm admin wheel root shadow disk kmem docker lxd; do
    ggid="$(getent group "$grp" 2>/dev/null | cut -d: -f3 || true)"
    [[ -n "$ggid" ]] || continue
    while IFS=: read -r u _ uid gid _ _ shell; do
      [[ "$gid" == "$ggid" && "$u" != "root" && ! "$u" =~ $SCORING_REGEX ]] || continue
      is_human_account "$uid" "$shell" "$uid_min" || continue
      in_users "$u" "$AUTHORIZED_ADMINS" && continue
      finding CRITICAL "User '$u' has privileged group '$grp' as PRIMARY group (hidden from the member list)!"
      if [[ "$u" == "$CURRENT_ADMIN" ]]; then
        finding SKIP "Refusing to change the primary group of current admin $u."
      elif ask_yes_no "Give '$u' its own primary group instead of '$grp'?" destructive; then
        backup_file /etc/passwd; backup_file /etc/group
        getent group "$u" >/dev/null 2>&1 || groupadd "$u" 2>/dev/null || true
        if usermod -g "$u" "$u" >/dev/null 2>&1; then
          finding FIXED "Primary group of $u is now '$u'."
        else
          finding WARN "Failed to change the primary group of $u."
        fi
      fi
    done <<< "$(< /etc/passwd)"   # a copy: the loop may change the file
  done

  # 7. Audit high-privilege/dangerous groups
  local re_dl='^(docker|lxd)$'
  for grp in root shadow disk kmem nopasswdlogin docker lxd; do
    getent group "$grp" >/dev/null 2>&1 || continue
    members="$(getent group "$grp" | cut -d: -f4 | tr ',' ' ' || true)"
    for m in $members; do
      [[ -z "$m" || "$m" == "root" || "$m" =~ $SCORING_REGEX ]] && continue
      if [[ "$grp" =~ $re_dl ]] && in_users "$m" "$AUTHORIZED_ADMINS"; then
        continue
      fi
      finding HIGH "User '$m' is in sensitive group '$grp'!"
      if ask_yes_no "Remove '$m' from sensitive group '$grp'?" destructive; then
        backup_file /etc/group
        if gpasswd -d "$m" "$grp" >/dev/null 2>&1; then
          finding FIXED "Removed $m from $grp."
        else
          finding WARN "Failed to remove $m from $grp (check lsattr /etc/group)."
        fi
      fi
    done
  done

  if getent group sambashare >/dev/null 2>&1; then
    local ss_mem
    ss_mem="$(getent group sambashare | cut -d: -f4 | tr ',' ' ' || true)"
    for m in $ss_mem; do
      [[ -z "$m" || "$m" == "root" || "$m" =~ $SCORING_REGEX ]] && continue
      if ! in_users "$m" "$AUTHORIZED_ADMINS"; then
        finding WARN "Non-admin user '$m' is in 'sambashare' group (can create user shares — review against README)."
      fi
    done
  fi

  # 8. Safe strong password reset (validates strength, excludes current admin)
  if [[ "$MODE" == "apply" ]]; then
    if [[ -z "$NEW_PASSWORD" && $ASSUME_YES -eq 0 ]] && ask_yes_no "Reset passwords for authorized users (excluding $CURRENT_ADMIN) to a new strong password?"; then
      local p1 p2
      while true; do
        IFS= read -r -s -p "  New strong password (12+ chars, A-Z a-z 0-9 symbol; blank = skip): " p1 </dev/tty; echo ""
        [[ -z "$p1" ]] && break
        if ! password_is_strong "$p1"; then
          echo "  Password is too weak — need 12+ chars with uppercase, lowercase, digit, and symbol."
          continue
        fi
        IFS= read -r -s -p "  Confirm password: " p2 </dev/tty; echo ""
        if [[ "$p1" == "$p2" ]]; then
          NEW_PASSWORD="$p1"
          break
        fi
        echo "  Passwords did not match — try again."
      done
    fi
    if [[ -n "$NEW_PASSWORD" && "$NEW_PASSWORD" != "skip" ]]; then
      if ! password_is_strong "$NEW_PASSWORD"; then
        finding WARN "Configured NEW_PASSWORD does not meet strength rules (skipping reset)."
      else
        backup_file /etc/shadow
        for u in $all_auth; do
          [[ "$u" == "$CURRENT_ADMIN" ]] && continue
          if id "$u" >/dev/null 2>&1; then
            # -c SHA512: without it PAM picks the hash, and a planted "md5" option is
            # only repaired later, in the passwords section
            if printf '%s:%s\n' "$u" "$NEW_PASSWORD" | chpasswd -c SHA512 2>/dev/null; then
              finding FIXED "Updated password for $u."
            else
              finding WARN "Failed to update the password for $u."
            fi
          fi
        done
      fi
    fi
  fi

  # 8a. Authorized users who cannot log in
  local exp
  for u in $all_auth; do
    id "$u" >/dev/null 2>&1 || continue
    [[ "$(passwd -S "$u" 2>/dev/null | awk '{print $2}')" == L* ]] && finding WARN "Authorized user '$u' is locked or has no password yet: 'passwd $u' sets one."
    exp="$(getent shadow "$u" | cut -d: -f8)"
    if [[ "$exp" =~ ^[0-9]+$ ]] && (( exp <= $(date +%s) / 86400 )); then
      finding WARN "The account of authorized user '$u' has expired."
      if ask_yes_no "Remove the expiry date of '$u' (chage -E -1)?"; then
        backup_file /etc/shadow
        try chage -E -1 "$u"
        finding FIXED "'$u' no longer expires."
      fi
    fi
  done

  # 8b. Create standalone README groups & batch multi-user README group assignments
  if [[ -n "$CUSTOM_GROUPS" || -n "$CUSTOM_GROUP_ADDS" ]]; then
    local all_groups=() g pair gu gg grp_missing
    for g in $CUSTOM_GROUPS; do
      [[ -n "$g" ]] || continue
      in_list "$g" "${all_groups[*]:-}" || all_groups+=("$g")
    done
    for pair in $CUSTOM_GROUP_ADDS; do
      gg="${pair#*:}"
      [[ -n "$gg" && "$pair" == *:* ]] || continue
      in_list "$gg" "${all_groups[*]:-}" || all_groups+=("$gg")
    done

    for gg in "${all_groups[@]}"; do
      local to_add=() already=()
      grp_missing=0
      getent group "$gg" >/dev/null 2>&1 || grp_missing=1

      for pair in $CUSTOM_GROUP_ADDS; do
        [[ "${pair#*:}" == "$gg" && "$pair" == *:* ]] || continue
        gu="${pair%%:*}"
        [[ -n "$gu" && "$gu" != "$gg" ]] || continue
        if ! id "$gu" >/dev/null 2>&1; then
          finding WARN "README requests adding '$gu' to group '$gg', but user '$gu' does not exist."
          continue
        fi
        if grep -qx "$gg" < <(id -nG "$gu" 2>/dev/null | tr ' ' '\n'); then
          already+=("$gu")
        else
          in_list "$gu" "${to_add[*]:-}" || to_add+=("$gu")
        fi
      done

      if [[ $grp_missing -eq 0 && ${#to_add[@]} -eq 0 ]]; then
        if (( ${#already[@]} > 0 )); then
          finding INFO "README group '$gg' exists and already contains: ${already[*]}."
        else
          finding INFO "README group '$gg' already exists."
        fi
        continue
      fi

      local prompt_msg=""
      if [[ $grp_missing -eq 1 && ${#to_add[@]} -gt 0 ]]; then
        finding HIGH "README requires creating group '$gg' and adding user(s): ${to_add[*]}!"
        prompt_msg="Create group '$gg' and add user(s): ${to_add[*]}?"
      elif [[ $grp_missing -eq 1 ]]; then
        finding HIGH "README requires creating group '$gg'!"
        prompt_msg="Create README group '$gg'?"
      else
        finding HIGH "README requires adding user(s) to group '$gg': ${to_add[*]}!"
        prompt_msg="Add user(s) to group '$gg': ${to_add[*]}?"
      fi

      if ask_yes_no "$prompt_msg"; then
        backup_file /etc/group
        if [[ $grp_missing -eq 1 ]]; then
          if command -v addgroup >/dev/null 2>&1; then
            addgroup "$gg" >/dev/null 2>&1 || groupadd "$gg" 2>/dev/null || true
          else
            groupadd "$gg" 2>/dev/null || true
          fi
          getent group "$gg" >/dev/null 2>&1 && finding FIXED "Created group '$gg'."
        fi
        for gu in "${to_add[@]}"; do
          usermod -aG "$gg" "$gu" >/dev/null 2>&1 && finding FIXED "Added '$gu' to group '$gg'."
        done
      fi
    done
  fi

  # 9. Lock root password LAST (catches blank NP AND active P passwords; guards against lockout!)
  local root_status
  root_status="$(passwd -S root 2>/dev/null | awk '{print $2}' || echo "")"
  if [[ "$root_status" != L* ]]; then
    if [[ "$root_status" == "NP" ]]; then
      finding CRITICAL "Root account has a BLANK password (NP)!"
    else
      finding WARN "Root account has an active password (consider locking with passwd -l root)."
    fi
    if [[ -z "${SUDO_USER:-}" || "$SUDO_USER" == "root" ]]; then
      finding SKIP "Refusing to lock root because script was not run via sudo."
    elif ! grep -qxE 'sudo|admin|wheel' < <(id -nG "$SUDO_USER" 2>/dev/null | tr ' ' '\n'); then
      finding SKIP "Refusing to lock root because $SUDO_USER is not in sudo/admin/wheel."
    elif grep -rqE '^[[:space:]]*Defaults.*[^!](rootpw|targetpw|runaspw)' /etc/sudoers /etc/sudoers.d 2>/dev/null; then
      finding SKIP "Not locking root: sudo asks for root's password (rootpw/targetpw in sudoers), so nobody could use sudo any more. Repair that first (section sudoers)."
    elif ! admin_has_password me; then
      finding SKIP "Not locking root: no password is set for:$NOPW. They could be locked out. Set one with 'passwd NAME' first."
    elif ask_yes_no "Lock the root password (passwd -l root)?"; then
      backup_file /etc/shadow
      passwd -l root >/dev/null 2>&1 && finding FIXED "Locked root password."
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 2: Password Policy, PAM Backdoor Hunter & Account Lockout
# -----------------------------------------------------------------------------
configure_lockout() {
  local ca=/etc/pam.d/common-auth cacct=/etc/pam.d/common-account
  [[ -f "$ca" && -f "$cacct" ]] || return 0

  if grep -Eq '^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2)\.so' "$ca"; then
    local fl_line fl_deny fl_time
    fl_line="$(grep -E '^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2)\.so' "$ca")"
    if [[ "$fl_line" == *faillock* ]] && ! grep -q authfail <<< "$fl_line"; then
      finding HIGH "pam_faillock in $ca never counts a wrong password (no 'authfail' line). Repair it with: pam-auth-update --force, then start this section again."
      return 0
    fi
    if [[ "$fl_line" == *faillock* ]] && awk '/^[[:space:]]*auth[[:space:]]/ {n++} /^[[:space:]]*auth[[:space:]].*pam_deny\.so/ && !d {d = n} /^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*authfail/ && !f {f = n} END {exit !(d && f > d)}' "$ca"; then
      finding HIGH "Account lockout does not work: in $ca the 'authfail' line stands behind pam_deny, where it is never reached."
      if ask_yes_no "Move the authfail line in front of pam_deny? Test 'su - <user>' in a NEW terminal after!" destructive; then
        backup_file "$ca"
        fl_time="$(mktemp)"
        awk '/^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*authfail/ && !f {f = $0; next} {l[++n] = $0}
          END {
            for (i = 1; i <= n; i++) {
              if (!d && l[i] ~ /^[ \t]*auth[ \t].*pam_deny\.so/) { o[++m] = f; a++; at[m] = a; d = ++a; o[++m] = l[i]; at[m] = a; continue }
              o[++m] = l[i]; if (l[i] ~ /^[ \t]*auth[ \t]/) at[m] = ++a
            }
            # "success=N" jumps over N rules: it must land behind pam_deny
            # Shorter jumps, for example over one rule only, stay as they are
            for (i = 1; i <= m; i++) {
              if (at[i] && at[i] < d - 1 && match(o[i], /success=[0-9]+/) && at[i] + substr(o[i], RSTART + 8, RLENGTH - 8) >= d - 1) sub(/success=[0-9]+/, "success=" (d - at[i]), o[i])
              print o[i]
            }
          }' "$ca" > "$fl_time" && cat "$fl_time" > "$ca" || EDIT_ERR=1
        rm -f "$fl_time"
        finding FIXED "Wrong passwords are counted now."
      fi
      return 0
    fi
    # The count is only looked at by "preauth" (it has to be required) or "authsucc"
    if [[ "$fl_line" == *faillock* ]] && ! grep -qE '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]].*pam_faillock\.so.*preauth' "$ca" && ! grep -qE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*authsucc' "$ca"; then
      finding HIGH "Account lockout does not work: $ca counts wrong passwords, but no line refuses a locked account."
      if ask_yes_no "Add 'auth requisite pam_faillock.so preauth' as the first rule? Test 'su - <user>' in a NEW terminal after!" destructive; then
        backup_file "$ca"
        fl_time="$(mktemp)"
        # In front of all others: there it cannot disturb a rule that jumps over some lines
        awk '/^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*preauth/ {next} /^[[:space:]]*auth[[:space:]]/ && !d {print "auth\trequisite\t\t\tpam_faillock.so preauth"; d = 1} {print}' "$ca" > "$fl_time"
        if grep -qE '^[[:space:]]*auth[[:space:]].*success=[0-9]' < <(grep -B9999 -E 'pam_faillock\.so.*preauth' "$ca"); then
          finding WARN "Not changed: a rule before the old preauth line counts lines. Repair it by hand: pam-auth-update --force."
        else
          cat "$fl_time" > "$ca" || EDIT_ERR=1
          finding FIXED "A locked account is refused now."
        fi
        rm -f "$fl_time"
      fi
    fi
    fl_time="$( { grep -oE '\bfail_interval=[0-9]+' <<< "$fl_line" | cut -d= -f2; sed -nE 's/^[[:space:]]*fail_interval[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' /etc/security/faillock.conf 2>/dev/null; } | head -n1)"
    if [[ -n "$fl_time" ]] && (( 10#$fl_time < 300 )); then
      finding HIGH "Account lockout hardly works: wrong passwords are forgotten after $fl_time seconds (fail_interval)."
      if ask_yes_no "Set fail_interval to 900 seconds?" destructive; then
        backup_file "$ca"
        sed_i '/pam_faillock\.so/ s/[[:space:]]+fail_interval=[0-9]+//' "$ca"
        set_kv_file /etc/security/faillock.conf fail_interval " = " 900
        finding FIXED "Wrong passwords are counted for 15 minutes."
      fi
    fi
    # Values in the PAM line win over faillock.conf
    fl_deny="$(grep -oE '\bdeny=[0-9]+' <<< "$fl_line" | tail -n1 | cut -d= -f2)"
    fl_time="$(grep -oE '\bunlock_time=[0-9]+' <<< "$fl_line" | tail -n1 | cut -d= -f2)"
    if [[ "$fl_line" == *faillock* ]]; then
      [[ -n "$fl_deny" ]] || fl_deny="$(sed -nE 's/^[[:space:]]*deny[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' /etc/security/faillock.conf 2>/dev/null | tail -n1)"
      [[ -n "$fl_time" ]] || fl_time="$(sed -nE 's/^[[:space:]]*unlock_time[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' /etc/security/faillock.conf 2>/dev/null | tail -n1)"
      fl_deny="${fl_deny:-3}"; fl_time="${fl_time:-600}"
    else
      fl_deny="${fl_deny:-0}"; fl_time="${fl_time:-0}"
    fi
    if (( 10#$fl_deny >= 1 && 10#$fl_deny <= 10 && (10#$fl_time == 0 || 10#$fl_time >= 300) )); then
      finding INFO "Account lockout already configured in $ca (deny=$fl_deny, unlock_time=$fl_time)."
      return 0
    fi
    finding HIGH "Account lockout is configured, but too weak to help (deny=$fl_deny, unlock_time=$fl_time)."
    if ask_yes_no "Set account lockout to deny=$LOCK_N, unlock_time=$LOCK_S?" destructive; then
      backup_file "$ca"
      sed_i '/^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2)\.so/ { s/\bdeny=[0-9]+/deny='"$LOCK_N"'/; s/\bunlock_time=[0-9]+/unlock_time='"$LOCK_S"'/ }' "$ca"
      if [[ "$fl_line" == *faillock* ]]; then
        set_kv_file /etc/security/faillock.conf deny " = " "$LOCK_N"
        set_kv_file /etc/security/faillock.conf unlock_time " = " "$LOCK_S"
      elif ! grep -qE "pam_tally2\.so.*deny=$LOCK_N" "$ca"; then
        sed_i '/^[[:space:]]*auth[[:space:]].*pam_tally2\.so/ s/$/ deny='"$LOCK_N"' unlock_time='"$LOCK_S"'/' "$ca"
      fi
      finding FIXED "Account lockout is now deny=$LOCK_N, unlock_time=$LOCK_S."
    fi
    return 0
  fi

  finding HIGH "Account lockout (pam_faillock/pam_tally2) is not configured in $ca."
  ask_yes_no "Configure account lockout (deny=$LOCK_N, unlock_time=$LOCK_S)? Test 'su - <user>' in a NEW terminal after!" destructive || return 0

  if find_pam_module pam_faillock.so; then
    local _fl_layout=""
    _fl_layout="$(awk '
      /^[[:space:]]*auth[[:space:]]+/ {
        idx++
        lines[idx]=$0
        if ($0 ~ /\[success=[0-9]+[[:space:]]+default=ignore\][[:space:]]+pam_unix\.so/) u=idx
        if ($0 ~ /requisite[[:space:]]+pam_deny\.so/ && u>0 && d==0) d=idx
      }
      END {
        if (u>0 && d>u) {
          ok=1
          for (i=u; i<d; i++) {
            if (lines[i] !~ /\[success=[0-9]+[[:space:]]+default=ignore\]/) ok=0
          }
          if (ok) print u ":" d
        }
      }
    ' "$ca")"
    if [[ -z "$_fl_layout" ]]; then
      finding WARN "$ca does not match standard Debian/Ubuntu layout — configure pam_faillock manually."
      return 0
    fi
    local _fl_start="${_fl_layout%%:*}" _fl_deny="${_fl_layout##*:}"
    backup_file "$ca"
    backup_file "$cacct"
    set_kv_file /etc/security/faillock.conf deny " = " "$LOCK_N"
    set_kv_file /etc/security/faillock.conf unlock_time " = " "$LOCK_S"
    set_kv_file /etc/security/faillock.conf fail_interval " = " 900

    local tmp
    tmp="$(mktemp)"
    awk -v s="$_fl_start" -v d="$_fl_deny" '
      /^[[:space:]]*auth[[:space:]]+/ {
        idx++
        if (idx == s) {
          print "auth\trequisite\t\t\tpam_faillock.so preauth"
        }
        if (idx >= s && idx < d) {
          if (match($0, /success=[0-9]+/)) {
            n = substr($0, RSTART+8, RLENGTH-8) + 1
            $0 = substr($0, 1, RSTART-1) "success=" n substr($0, RSTART+RLENGTH)
          }
          print; next
        }
        if (idx == d) {
          print "auth\t[default=die]\t\t\tpam_faillock.so authfail"
          print
          print "auth\toptional\t\t\tpam_faillock.so authsucc"
          next
        }
      }
      { print }
    ' "$ca" > "$tmp" && cat "$tmp" > "$ca" || EDIT_ERR=1
    rm -f "$tmp"

    end_line "$cacct"
    grep -q 'pam_faillock\.so' "$cacct" || printf 'account\trequired\t\t\tpam_faillock.so\n' >> "$cacct"
    finding FIXED "Configured pam_faillock (deny=$LOCK_N, unlock_time=$LOCK_S) in faillock.conf, common-auth, common-account."
  elif find_pam_module pam_tally2.so; then
    backup_file "$ca"
    backup_file "$cacct"
    sed_i '0,/^[[:space:]]*auth[[:space:]]/s//auth\trequired\t\t\tpam_tally2.so onerr=fail audit deny='"$LOCK_N"' unlock_time='"$LOCK_S"'\n&/' "$ca"
    end_line "$cacct"
    grep -q 'pam_tally2\.so' "$cacct" || printf 'account\trequired\t\t\tpam_tally2.so\n' >> "$cacct"
    finding FIXED "Configured pam_tally2 (deny=$LOCK_N, unlock_time=$LOCK_S) in common-auth and common-account."
  else
    finding SKIP "Neither pam_faillock.so nor pam_tally2.so found on system."
  fi
}

PW_MAX=90 PW_MIN=7 PW_LEN=12 PW_HIST=5 LOCK_N=5 LOCK_S=900
readme_numbers() {
  # "changed every 60 days", "not more often than once a day", "at least 14 characters", "none of the last 8 passwords",
  # "after 5 wrong passwords ... locked for 15 minutes". Without such a sentence the usual values stay
  local s n re1 re2 re3 re4 re5 re6 re7
  re1='(every|after|than|within|most|maximum[a-z ]*of|expire[sd]?[a-z ]*) ([0-9]{2,3}) days'
  re2='(not more (often|than) (than )?(once|1 time) (a|per|every) day|(minimum|at least) (password )?(age )?(of )?(1 day|24 hours))'
  re3='(minimum (password )?age[a-z ]*|not (be )?changed? (again )?(for|within|before)[a-z ]*) ([0-9]{1,2}) days'
  re4='(at least|minimum[a-z ]*|min\.?|no fewer than|or more) ([0-9]{1,2}) (characters|letters|chars|signs)'
  re5='(last|previous|past|remember[a-z ]*) ([0-9]{1,2}) passwords'
  re6='(after|than|at) ([0-9]{1,2}) (wrong|failed|incorrect|invalid|bad|unsuccessful)'
  re7='lock(ed|out|s)?[a-z ]* ([0-9]{1,3}) minutes'
  s="$(grep -iE 'passw|account|lock|log[ -]?in|sign' <<< "$README_TEXT" | tr '\n' ' ' | tr 'A-Z' 'a-z' |
    sed -E 's/\bone\b/1/g; s/\btwo\b/2/g; s/\bthree\b/3/g; s/\bfour\b/4/g; s/\bfive\b/5/g; s/\bsix\b/6/g; s/\bseven\b/7/g; s/\beight\b/8/g; s/\bten\b/10/g; s/\btwelve\b/12/g; s/\bfifteen\b/15/g; s/\bthirty\b/30/g; s/\bninety\b/90/g')"
  [[ -n "$s" ]] || return 0
  if [[ "$s" =~ $re1 ]] && n="${BASH_REMATCH[2]}" && (( n >= 14 && n < 90 )); then PW_MAX="$n"; fi
  if [[ "$s" =~ $re2 ]]; then PW_MIN=1
  elif [[ "$s" =~ $re3 ]]; then n="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]}"; (( n >= 1 && n <= 30 )) && PW_MIN="$n"; fi
  if [[ "$s" =~ $re4 ]] && n="${BASH_REMATCH[2]}" && (( n > 12 && n <= 64 )); then PW_LEN="$n"; fi
  if [[ "$s" =~ $re5 ]] && n="${BASH_REMATCH[2]}" && (( n > 5 && n <= 24 )); then PW_HIST="$n"; fi
  if [[ "$s" =~ $re6 ]] && n="${BASH_REMATCH[2]}" && (( n >= 3 && n <= 10 )); then LOCK_N="$n"; fi
  if [[ "$s" =~ $re7 ]] && n="${BASH_REMATCH[2]}" && (( n >= 5 && n <= 120 )); then LOCK_S=$((n * 60)); fi
  if [[ "$PW_MAX/$PW_MIN/$PW_LEN/$PW_HIST/$LOCK_N/$LOCK_S" != 90/7/12/5/5/900 ]]; then
    finding INFO "Numbers from the README: password at most $PW_MAX and at least $PW_MIN day(s) old, $PW_LEN characters, last $PW_HIST remembered, locked after $LOCK_N wrong ones for $((LOCK_S / 60)) minutes. Compare them."
  fi
}

sec_passwords() {
  banner "2. Password Policy, PAM Backdoor Hunter & Lockout"
  readme_numbers

  check_auth_file_immutable

  # IMPORTANT ORDERING: Install libpam-pwquality FIRST so pam-auth-update cannot undo our edits later!
  if ! pkg_installed libpam-pwquality; then
    finding HIGH "libpam-pwquality is not installed (no password complexity enforcement)."
    if ask_yes_no "Install libpam-pwquality first (before editing PAM files)?"; then
      ensure_pkg libpam-pwquality && finding FIXED "Installed libpam-pwquality."
    fi
  fi

  # 1. Hunt PAM backdoors & nullok across /etc/pam.d/* (filter stock benign entries)
  local hit file rest content fname
  local pam_stock_permit='^(common-auth|common-account|common-password|common-session|lightdm-greeter|gdm-launch-environment|cron|chfn|chsh|runuser|su|polkit-1)$'
  local pam_stock_succeed='^(su|su-l|runuser|cron|polkit-1|gdm-launch-environment|lightdm-greeter)$'
  local pam_benign_succeed='(uid[[:space:]]+eq[[:space:]]+0|user[[:space:]]*=[[:space:]]*root|quiet_fail)'
  if grep -rnE '(nullok_secure|nullok|pam_permit\.so|pam_exec\.so|pam_succeed_if\.so)' /etc/pam.d/ >/dev/null 2>&1; then
    while IFS= read -r hit; do
      [[ "$hit" =~ :[0-9]+:[[:space:]]*# ]] && continue
      file="${hit%%:*}"; rest="${hit#*:}"; content="${rest#*:}"; fname="${file##*/}"
      # Unchanged from its package (e.g. lightdm-autologin): stock, not a backdoor
      is_stock_conffile "$file" && continue
      # Stock lines that pam-auth-update writes to common-session*
      [[ "$fname" =~ ^common-session(-noninteractive)?$ && "$content" =~ ^session[[:space:]]+(\[default=1\]|required)[[:space:]]+pam_permit\.so[[:space:]]*$ ]] && continue
      if [[ "$content" == *nullok* ]]; then
        finding HIGH "Null password auth allowed in PAM: $hit"
      elif [[ "$content" == *pam_exec.so* ]]; then
        local pam_prog; pam_prog="$(grep -oE 'pam_exec\.so.*' <<< "$content" | grep -oE '[[:space:]]/[^[:space:]]+' | head -n 1 | xargs)"
        finding CRITICAL "Suspicious PAM module (review for backdoor): $hit$([[ "$content" == *expose_authtok* ]] && echo ' - this program gets every password')"
        if [[ -n "$pam_prog" ]] && ! not_owned "$pam_prog"; then continue; fi
        keep_by_readme ${pam_prog:+"$pam_prog" "${pam_prog##*/}"} && continue
        # The line keeps its place, because "success=1" counts lines
        if ask_yes_no "Take the program out of this line in $file?" destructive; then
          backup_file "$file"
          sed_i "${rest%%:*}s/^([[:space:]]*-?(auth|account|password|session)[[:space:]]+).*/\\1[default=ignore]\tpam_permit.so/" "$file"
          finding FIXED "PAM does not run ${pam_prog:-a program} any more ($file)."
          if [[ -f "$pam_prog" ]] && ask_yes_no "Remove $pam_prog too (backed up first)?" destructive; then
            backup_file "$pam_prog"; rm -f -- "$pam_prog" && finding FIXED "Removed $pam_prog."
          fi
        fi
      elif [[ "$content" == *pam_permit.so* ]]; then
        if [[ "$content" =~ requisite[[:space:]].*pam_permit\.so && "$fname" =~ ^common-(auth|account|password|session|session-noninteractive)$ ]]; then
          finding CRITICAL "PAM backdoor: 'requisite pam_permit.so' replaces pam_deny.so in $file ($hit)!"
          if ask_yes_no "Restore 'requisite pam_deny.so' in $file?" destructive; then
            backup_file "$file"
            sed_i 's|^([[:space:]]*[a-z]+[[:space:]]+requisite[[:space:]]+)pam_permit\.so|\1pam_deny.so|' "$file"
            finding FIXED "Restored requisite pam_deny.so in $file."
          fi
          continue
        fi
        if [[ "$content" != *sufficient* && "$content" =~ required[[:space:]].*pam_permit\.so && "$fname" =~ $pam_stock_permit ]]; then
          continue
        fi
        [[ "$content" == *"[default=ignore]"* ]] && continue          # its answer does not count
        finding CRITICAL "Suspicious pam_permit.so rule (possible backdoor!): $hit"
        if [[ "$content" == *sufficient* ]]; then
          if [[ "$fname" == common-auth && "$content" =~ ^[[:space:]]*auth ]] && ! grep -qE '^[^#]*pam_deny\.so' "$file"; then
            # It took the place of the line that refuses everybody who has no right password
            if ask_yes_no "Put 'requisite pam_deny.so' back in place of this line in $file? Test 'su - <user>' in a NEW terminal after!" destructive; then
              backup_file "$file"
              sed_i "${rest%%:*}s/^.*\$/auth\trequisite\t\t\tpam_deny.so/" "$file"
              grep -qE '^auth[[:space:]]+requisite[[:space:]]+pam_deny\.so' "$file" || EDIT_ERR=1
              finding FIXED "Wrong passwords are refused again ($file)."
            fi
          elif ask_yes_no "Ignore the answer of the 'sufficient pam_permit.so' line in $file?" destructive; then
            # Other lines jump over a number of lines, so the line itself has to stay
            backup_file "$file"
            sed_i "${rest%%:*}s/^([[:space:]]*-?[a-z]+[[:space:]]+)sufficient/\\1[default=ignore]/" "$file"
            grep -qF '[default=ignore]' < <(sed -n "${rest%%:*}p" "$file") || EDIT_ERR=1
            finding FIXED "pam_permit.so lets nobody in any more ($file)."
          fi
        fi
      elif [[ "$content" == *pam_succeed_if.so* ]]; then
        if [[ "$content" != *nopasswdlogin* ]]; then
          if [[ "$content" =~ $pam_benign_succeed || "$fname" =~ $pam_stock_succeed ]]; then
            continue
          fi
        fi
        [[ "$content" == *"[default=ignore]"* ]] && continue
        finding CRITICAL "Suspicious pam_succeed_if.so rule (review for backdoor): $hit"
        if [[ "$content" =~ ^[[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*(success|default)=(done|ok)) && "$content" != *nopasswdlogin* ]] && ask_yes_no "Ignore the answer of this line in $file (it lets people in without a password)?" destructive; then
          backup_file "$file"
          sed_i "${rest%%:*}s/^([[:space:]]*auth[[:space:]]+)(sufficient|\\[[^]]*\\])/\\1[default=ignore]/" "$file"
          finding FIXED "This line lets nobody in any more ($file)."
        fi
      fi
    done < <(grep -rnE '(nullok_secure|nullok|pam_permit\.so|pam_exec\.so|pam_succeed_if\.so)' /etc/pam.d/ 2>/dev/null || true)
  fi

  # "sufficient" lines that let somebody in without the password. The position in the stack must stay the same,
  # because "success=1" counts lines: so the line stays, but its answer is ignored
  local pam_known='pam_(unix|sss|ldap|krb5|winbind|fprintd|u2f|google_authenticator|yubico|pkcs11|systemd_home|faillock|rootok|gnome_keyring|kwallet5?|ecryptfs|smbpass|permit|succeed_if|exec)\.so'
  for file in /etc/pam.d/*; do
    [[ -f "$file" ]] && { ! is_stock_conffile "$file" || grep -qE '^[^#]*pam_wheel\.so.*\btrust\b' "$file"; } || continue
    hit="$(grep -nE '^[[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*(success|default)=(done|ok)[^]]*\])[[:space:]]' "$file" | grep -vE "$pam_known" | grep -vE '^[0-9]+:[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_wheel\.so[[:space:]]*(use_uid)?[[:space:]]*deny')"
    [[ -n "$hit" ]] || continue
    finding CRITICAL "This rule in $file can let somebody in without the right password: $(cut -d: -f2- <<< "$hit" | xargs -d'\n')"
    if ask_yes_no "Ignore the answer of this rule in $file? Test 'su - <user>' in a NEW terminal after!" destructive; then
      backup_file "$file"
      for rest in $(cut -d: -f1 <<< "$hit"); do
        sed_i "${rest}s/^([[:space:]]*auth[[:space:]]+)(sufficient|\\[[^]]*\\])/\\1[default=ignore]/" "$file"
      done
      finding FIXED "The rule in $file has no effect any more."
    fi
  done

  local pam_mod pam_file
  while IFS= read -r hit; do
    [[ -n "$hit" ]] || continue
    file="${hit%%:*}"; rest="${hit#*:}"; content="${rest#*:}"
    pam_mod="$(grep -oE '[^[:space:]]+\.so' <<< "$content" | head -n1)"
    pam_file="$pam_mod"
    [[ "$pam_mod" == /* ]] || pam_file="$(ls {/usr,}/lib/*-linux-gnu/security/"$pam_mod" {/usr,}/lib/security/"$pam_mod" 2>/dev/null | head -n1)"
    [[ -n "$pam_file" && -f "$pam_file" ]] && not_owned "$pam_file" || continue
    finding CRITICAL "$file uses a PAM module that belongs to no package ($pam_file): $content"
    if ask_yes_no "Ignore the answer of this module in $file? Test 'su - <user>' in a NEW terminal after!" destructive; then
      backup_file "$file"
      # An ignored module would still be loaded and run, so another one takes its place
      sed_i "${rest%%:*}s~^([[:space:]]*-?[a-z]+[[:space:]]+)([a-z]+|\\[[^]]*\\])([[:space:]]+).*~\\1[default=ignore]\\3pam_permit.so # DISABLED-BY-CCP: ${pam_mod}~" "$file"
      finding FIXED "The module has no effect any more in $file. (The file $pam_file is still there: look at it, then delete it.)"
    fi
  done < <(grep -rnE '^[[:space:]]*-?(auth|account|password|session)[[:space:]].*\.so' /etc/pam.d/ 2>/dev/null | sort -u -t: -k1,1 -k3)

  # Without pam_deny a wrong password can count as success ("sufficient pam_unix.so" as only check)
  if [[ -f /etc/pam.d/common-auth ]] && grep -qE '^[[:space:]]*auth[[:space:]].*pam_unix\.so' /etc/pam.d/common-auth \
     && ! grep -qE '^[[:space:]]*auth[[:space:]]+(requisite|required|\[[^]]*default=die[^]]*\])[[:space:]]+(pam_deny|pam_unix|pam_faillock)\.so' /etc/pam.d/common-auth; then
    finding CRITICAL "/etc/pam.d/common-auth does not insist on a correct password (no pam_deny.so line). Repair it with: pam-auth-update --force"
  fi

  # Check for unowned .so modules in PAM security directories
  local pam_dir so
  for pam_dir in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib/security; do
    [[ -d "$pam_dir" ]] || continue
    for so in "$pam_dir"/*.so; do
      [[ -f "$so" ]] || continue
      if not_owned "$so"; then
        finding CRITICAL "Unowned (non-packaged) PAM module: $so"
      fi
    done
  done

  # 1b. Weak password hash algorithms in /etc/shadow ($1$ MD5, $5$ SHA-256, legacy DES)
  local wu wh
  while IFS=: read -r wu wh _; do
    [[ -z "$wh" || "$wh" == "!"* || "$wh" == "*"* ]] && continue
    if [[ "$wh" == '$1$'* ]]; then
      finding HIGH "Account '$wu' uses weak MD5 (\$1\$) password hash in /etc/shadow — re-hash with SHA-512 (chpasswd -c SHA512)!"
    elif [[ "$wh" == '$5$'* ]]; then
      finding WARN "Account '$wu' uses SHA-256 (\$5\$) password hash in /etc/shadow (SHA-512/yescrypt recommended)."
    elif [[ "$wh" != '$6$'* && "$wh" != '$y$'* && "$wh" != '$2'* ]]; then
      finding HIGH "Account '$wu' uses weak/legacy password hash format in /etc/shadow!"
    fi
  done <<< "$(< /etc/shadow)"   # a copy: the loop may change the file

  # 2. /etc/login.defs aging, UMASK, and ENCRYPT_METHOD
  local max_days min_days warn_days umask_val enc
  max_days="$(awk '/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1 || true)"
  min_days="$(awk '/^[[:space:]]*PASS_MIN_DAYS[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1 || true)"
  warn_days="$(awk '/^[[:space:]]*PASS_WARN_AGE[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1 || true)"
  umask_val="$(awk '/^[[:space:]]*UMASK[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1 || true)"
  enc="$(awk 'toupper($1)=="ENCRYPT_METHOD"{print toupper($2)}' /etc/login.defs 2>/dev/null | tail -n1 || true)"

  if [[ "${max_days:-99999}" -gt $PW_MAX || "${min_days:-0}" -lt $PW_MIN || "${warn_days:-0}" -lt 14 || ( "$umask_val" != "027" && "$umask_val" != "077" ) || -z "$enc" || "$enc" == "DES" || "$enc" == "MD5" ]]; then
    finding HIGH "/etc/login.defs policy weak (MAX=${max_days:-unset}, MIN=${min_days:-unset}, WARN=${warn_days:-unset}, UMASK=${umask_val:-unset}, ENCRYPT=${enc:-unset})."
    if ask_yes_no "Harden /etc/login.defs ($PW_MAX/$PW_MIN/14, UMASK 027, ENCRYPT_METHOD SHA512)?"; then
      set_kv_file /etc/login.defs PASS_MAX_DAYS $'\t' "$PW_MAX"
      set_kv_file /etc/login.defs PASS_MIN_DAYS $'\t' "$PW_MIN"
      set_kv_file /etc/login.defs PASS_WARN_AGE $'\t' 14
      set_kv_file /etc/login.defs UMASK $'\t\t' 027
      if [[ "$enc" != "YESCRYPT" ]]; then
        set_kv_file /etc/login.defs ENCRYPT_METHOD $'\t' SHA512
      fi
      if grep -qE "^[[:space:]]*PASS_MAX_DAYS[[:space:]]+$PW_MAX\b" /etc/login.defs 2>/dev/null; then
        finding FIXED "Hardened /etc/login.defs."
      else
        finding WARN "Failed to persist /etc/login.defs changes (check lsattr / permissions)."
      fi
    fi
  fi

  local ld_key ld_re ld_good ld_now ld_bad="" ld_set=()
  while read -r ld_key ld_re ld_good; do
    ld_now="$(awk -v k="$ld_key" '$1 == k {v = $2} END {print v}' /etc/login.defs 2>/dev/null)"
    [[ -n "$ld_now" && "${ld_now,,}" =~ ^($ld_re)$ ]] && { ld_bad+=" $ld_key=$ld_now"; ld_set+=("$ld_key $ld_good"); }
  done <<< $'TTYPERM 0?[0-7][0-7]*[1-7] 0600\nSYSLOG_SU_ENAB no no_yes\nSYSLOG_SG_ENAB no no_yes\nFAILLOG_ENAB no no_yes\nLOG_UNKFAIL_ENAB yes no\nHOME_MODE 0?[0-7][0-7][1-7] 0750'
  if [[ -n "$ld_bad" ]]; then
    finding HIGH "Unusual values in /etc/login.defs:$ld_bad (terminals that others can write to, logins that are not recorded, or passwords in the log)."
    if ask_yes_no "Set the safe values ($(printf '%s; ' "${ld_set[@]}" | sed 's/no_yes/yes/g; s/; $//'))?"; then
      for ld_key in "${ld_set[@]}"; do set_kv_file /etc/login.defs "${ld_key% *}" $'\t' "$(sed 's/^no_yes$/yes/' <<< "${ld_key#* }")"; done
      finding FIXED "Set safe values in /etc/login.defs."
    fi
  fi
  check_search_paths /etc/login.defs /etc/environment

  # 3. Audit & apply chage 90/7/14 only for users that need it (works in audit & apply modes!)
  local su smin smax swarn suid uid_min
  uid_min="$(awk '/^[[:space:]]*UID_MIN[[:space:]]+/ {print $2; exit}' /etc/login.defs 2>/dev/null || echo 1000)"
  [[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000
  local need_chage=()
  while IFS=: read -r su _ _ smin smax swarn _; do
    suid="$(id -u "$su" 2>/dev/null || echo 0)"
    is_human_account "$suid" "$(getent passwd "$su" | cut -d: -f7)" "$uid_min" || continue
    [[ "$su" =~ $SCORING_REGEX ]] && continue
    if [[ ! "$smax" =~ ^[0-9]+$ || "$smax" -gt $PW_MAX || "${smin:-0}" -lt $PW_MIN || "${swarn:-0}" -lt 14 ]]; then
      finding WARN "Password aging for '$su' is max=${smax:-none}/min=${smin:-none}/warn=${swarn:-none} (target $PW_MAX/$PW_MIN/14)."
      need_chage+=("$su")
    fi
  done <<< "$(< /etc/shadow)"   # a copy: the loop may change the file
  if (( ${#need_chage[@]} > 0 )) && ask_yes_no "Apply chage -d today -M $PW_MAX -m $PW_MIN -W 14 to ${#need_chage[@]} user(s)?"; then
    backup_file /etc/shadow
    local chage_ok=() chage_fail=() today_str
    today_str="$(date +%Y-%m-%d)"
    for su in "${need_chage[@]}"; do
      if chage -d "$today_str" -M "$PW_MAX" -m "$PW_MIN" -W 14 "$su" >/dev/null 2>&1; then
        chage_ok+=("$su")
      else
        chage_fail+=("$su")
      fi
    done
    (( ${#chage_ok[@]} > 0 )) && finding FIXED "Applied chage $PW_MAX/$PW_MIN/14 (lastchg=$today_str) to: ${chage_ok[*]}"
    (( ${#chage_fail[@]} > 0 )) && finding WARN "chage failed for ${#chage_fail[@]} user(s) (check lsattr /etc/shadow): ${chage_fail[*]}"
  fi

  # 4. Configure /etc/security/pwquality.conf (complete CyberPatriot directive set)
  if [[ -f /etc/security/pwquality.conf ]]; then
    local pwq_ok=1
    (( $(sed -nE 's/^[[:space:]]*minlen[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' /etc/security/pwquality.conf | tail -n 1 | grep . || echo 0) >= PW_LEN )) || pwq_ok=0
    grep -qE '^[[:space:]]*difok[[:space:]]*=' /etc/security/pwquality.conf || pwq_ok=0
    grep -qE '^[[:space:]]*enforce_for_root' /etc/security/pwquality.conf || pwq_ok=0
    if [[ $pwq_ok -eq 0 ]]; then
      finding WARN "/etc/security/pwquality.conf is missing strong complexity rules (minlen/difok/credits/enforce_for_root)."
      if ask_yes_no "Configure strong defaults in /etc/security/pwquality.conf?"; then
        backup_file /etc/security/pwquality.conf
        cat > /etc/security/pwquality.conf <<EOF || EDIT_ERR=1
# Managed by cp-super-harden.sh
minlen = $PW_LEN
difok = 3
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
minclass = 3
maxrepeat = 3
dictcheck = 1
usercheck = 1
enforce_for_root
enforcing = 1
EOF
        finding FIXED "Configured /etc/security/pwquality.conf."
      fi
    fi
  fi

  local um_f um_hits
  for um_f in /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh /etc/environment; do
    [[ -f "$um_f" ]] || continue
    um_hits="$(grep -nE '^[^#]*\bumask[[:space:]]+0?[0-7]?[0-7][0145]\b' "$um_f")"
    [[ -n "$um_hits" ]] || continue
    finding HIGH "New files can be changed by everybody (umask in $um_f): $(cut -d: -f2- <<< "$um_hits" | xargs)"
    if ask_yes_no "Set umask 027 in $um_f?"; then
      backup_file "$um_f"
      sed_i '/^[^#]*\bumask[[:space:]]/ s/\bumask[[:space:]]+0?[0-7]?[0-7][0145]\b/umask 027/' "$um_f"
      finding FIXED "umask is 027 in $um_f."
    fi
  done

  local pwd_f pwd_h
  for pwd_f in /etc/security/pwquality.conf.d/*.conf; do
    [[ -f "$pwd_f" ]] && not_owned "$pwd_f" || continue
    pwd_h="$(grep -nE '^[[:space:]]*(enforcing[[:space:]]*=[[:space:]]*0|minlen[[:space:]]*=[[:space:]]*([0-9]|1[01])[[:space:]]*(#.*)?$|minclass[[:space:]]*=[[:space:]]*0|dictcheck[[:space:]]*=[[:space:]]*0|usercheck[[:space:]]*=[[:space:]]*0|[dulo]credit[[:space:]]*=[[:space:]]*[0-9])' "$pwd_f")"
    [[ -n "$pwd_h" ]] || continue
    finding HIGH "This file weakens the password check and wins over pwquality.conf ($pwd_f): $(cut -d: -f2- <<< "$pwd_h" | xargs -d'\n')"
    if ask_yes_no "Comment out these line(s) in $pwd_f?"; then
      comment_hits "$pwd_f" "$pwd_h" || EDIT_ERR=1
      finding FIXED "$pwd_f does not weaken the password check any more."
    fi
  done

  # 5. Harden /etc/pam.d/common-password (pam_pwquality args, remember=5, minlen=12, sha512, no nullok)
  local cpw=/etc/pam.d/common-password
  if [[ -f "$cpw" ]]; then
    local cpw_issues=0
    if find_pam_module pam_pwquality.so; then
      grep -qE '^[[:space:]]*password[[:space:]].*pam_pwquality\.so.*minlen=(1[2-9]|[2-9][0-9])\b' "$cpw" || cpw_issues=1
      grep -qE '^[[:space:]]*password[[:space:]].*pam_pwquality\.so.*(dictcheck|enforcing)=0' "$cpw" && cpw_issues=1
    fi
    grep -qE '^[[:space:]]*password[[:space:]].*pam_unix\.so.*remember=([5-9]|[1-9][0-9])' "$cpw" || cpw_issues=1
    grep -qE '^[[:space:]]*password[[:space:]].*pam_unix\.so.*(nullok|md5)' "$cpw" && cpw_issues=1
    if [[ $cpw_issues -eq 1 ]]; then
      finding HIGH "/etc/pam.d/common-password needs hardening (pwquality args / remember=5 / sha512 / nullok)."
      if ask_yes_no "Harden /etc/pam.d/common-password (and create /etc/security/opasswd)?"; then
        backup_file "$cpw"
        local pwq_opts="retry=3 minlen=$PW_LEN difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 maxrepeat=3 reject_username enforce_for_root"
        if find_pam_module pam_pwquality.so; then
          if grep -qE '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$cpw"; then
            sed_i "s|^[[:space:]]*password[[:space:]].*pam_pwquality\.so.*|password\trequisite\t\t\tpam_pwquality.so ${pwq_opts}|" "$cpw"
          else
            sed_i "0,/^[[:space:]]*password[[:space:]].*pam_unix\.so/s||password\trequisite\t\t\tpam_pwquality.so ${pwq_opts}\n&|" "$cpw"
          fi
          if ! grep -qE '^[[:space:]]*password[[:space:]].*pam_unix\.so.*use_authtok' "$cpw"; then
            sed_i '/^[[:space:]]*password[[:space:]].*pam_unix\.so/ s/$/ use_authtok/' "$cpw"
          fi
        fi
        # Replace weak remember=[0-9]+ or append remember=5
        if grep -qE '^[[:space:]]*password[[:space:]].*pam_unix\.so.*remember=[0-9]+' "$cpw"; then
          sed_i '/^[[:space:]]*password[[:space:]].*pam_unix\.so/ s/remember=[0-9]+/remember='"$PW_HIST"'/' "$cpw"
        else
          sed_i '/^[[:space:]]*password[[:space:]].*pam_unix\.so/ s/$/ remember='"$PW_HIST"'/' "$cpw"
        fi
        # Replace md5 -> sha512 and strip nullok
        sed_i '/^[[:space:]]*password[[:space:]].*pam_unix\.so/ s/\bmd5\b/sha512/g; s/[[:space:]]+nullok(_secure)?//g' "$cpw"
        [[ -f /etc/security/opasswd ]] || { record_created_file /etc/security/opasswd; install -m 600 -o root -g root /dev/null /etc/security/opasswd; }
        finding FIXED "Hardened /etc/pam.d/common-password."
      fi
    fi
  fi

  # 6. Strip nullok from /etc/pam.d/common-auth (scoped to auth pam_unix.so, AFTER pwquality install!)
  if grep -qE '^[[:space:]]*auth[[:space:]].*pam_unix\.so.*nullok' /etc/pam.d/common-auth 2>/dev/null; then
    if ask_yes_no "Remove 'nullok' from pam_unix.so in /etc/pam.d/common-auth?"; then
      backup_file /etc/pam.d/common-auth
      sed_i '/^[[:space:]]*auth[[:space:]].*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth
      finding FIXED "Removed nullok from /etc/pam.d/common-auth."
    fi
  fi

  # 7. Account lockout (pam_faillock / pam_tally2)
  configure_lockout
}

# -----------------------------------------------------------------------------
# SECTION 3: Sudoers Audit & Remediation
# -----------------------------------------------------------------------------
sec_sudoers() {
  local st
  while IFS= read -r st; do
    [[ -n "$st" ]] && finding WARN "A star in a sudo rule allows more than it seems (\"systemctl * mosquitto*\" is also stop, edit and every service that begins so). Write the exact command: $st"
  done <<< "$(grep -HnE '^[^#]*NOPASSWD:.*/[a-z][^,]*[[:space:]][^,]*\*' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | cut -c1-240)"
  # "#1010 ALL=(ALL) ALL" is no comment: it is a rule for the user with the number 1010 ("%#27" for a group)
  local nf nhit nnum nwho nbad
  for nf in /etc/sudoers /etc/sudoers.d/*; do
    [[ -f "$nf" ]] || continue
    nhit="$(grep -nE '^[[:space:]]*%?#[0-9]+[[:space:]]+[^=[:space:]]+[[:space:]]*=' "$nf")"
    [[ -n "$nhit" ]] || continue
    while IFS= read -r nbad; do
      nnum="$(sed -E 's/^[0-9]+:[[:space:]]*(%?)#([0-9]+).*/\1\2/' <<< "$nbad")"
      if [[ "$nnum" == %* ]]; then nwho="$(getent group "${nnum#%}" | cut -d: -f1)"; [[ "$nwho" =~ ^(root|sudo|wheel|admin)$ ]] && continue
      else nwho="$(getent passwd "$nnum" | cut -d: -f1)"; [[ -n "$nwho" ]] && in_users "$nwho" "root $AUTHORIZED_ADMINS $CURRENT_ADMIN" && continue; fi
      finding CRITICAL "A sudo rule that looks like a comment, for number ${nnum#%} (${nwho:-nobody}): ${nbad#*:} ($nf)"
      if ask_yes_no "Comment out this rule in $nf?" destructive; then
        comment_hits "$nf" "$nbad" || EDIT_ERR=1
        if visudo -cf /etc/sudoers >/dev/null 2>&1; then finding FIXED "The rule for ${nwho:-number $nnum} in $nf has no effect any more."; else restore_backup "$nf"; finding CRITICAL "visudo does not accept $nf, so it was restored."; fi
      fi
    done <<< "$nhit"
  done
  banner "3. Sudoers Audit & Remediation"

  if ! command -v visudo >/dev/null 2>&1; then
    finding WARN "visudo not found."
    ensure_pkg sudo || return 0
  fi

  check_files_immutable "Sudoers" /etc/sudoers

  local files=(/etc/sudoers) f
  if [[ -d /etc/sudoers.d ]]; then
    for f in /etc/sudoers.d/*; do
      [[ -f "$f" ]] || continue
      case "${f##*/}" in *~) continue ;; esac
      if [[ "${f##*/}" == "README" ]]; then
        grep -qE '(NOPASSWD[[:space:]]*:|!authenticate|!env_reset|LD_PRELOAD|LD_LIBRARY_PATH|timestamp_timeout)' "$f" 2>/dev/null || continue
      elif [[ "${f##*/}" == *.* ]]; then
        continue
      fi
      files+=("$f")
    done
  fi

  # Files pulled in with @include from elsewhere: visudo -c lists everything it read
  while IFS= read -r f; do
    [[ -f "$f" ]] || continue
    in_list "$f" "${files[*]}" && continue
    files+=("$f")
    [[ "$f" == /etc/sudoers.d/* ]] || finding HIGH "sudoers includes a file from an unusual place: $f"
  done < <(visudo -c 2>/dev/null | sed -nE 's/^(\/[^:]*): (parsed OK|bad permissions.*|wrong owner.*)$/\1/p')

  local tmp bad_lines few_lines few_says line_all line who who_uid body
  sudo_says() {
    # The sentence of the README that lets the people or programs of this rule work without a password
    local names who
    who="$(awk '{print $1}' <<< "$1")"
    names="$who"
    [[ "$who" == %* ]] && names="${who#%} $(getent group "${who#%}" | cut -d: -f4 | tr ',' ' ')"
    names+=" $(grep -oE '/[^[:space:],]+|[A-Za-z0-9@-]+\.(service|timer)' <<< "$1" | sed -E 's~.*/~~; s/\.(service|timer)$//' | xargs)"
    names="$(tr -s ' ' '\n' <<< "$names" | grep -vxE '|sudo|ALL|systemctl|service|env|sh|bash' | sed 's/[][\.*^$+?(){}|]/\\&/g' | paste -sd'|')"
    README_SAYS="$([[ -n "$names" ]] && readme_lines 'without( [a-z]+){0,6} password|no password|password-?less|nopasswd' | grep -iE "\\b($names)\\b" | grep -viE '\b(nobody|no one|not|never)\b' | head -n 1)"
    [[ -n "$README_SAYS" ]]
  }
  sanitize_sudo() {
    # sanitize_sudo FILE "N:line" ...: only these lines, and only if sudo accepts the result
    local tmp
    tmp="$(mktemp)"
    cp -a "$1" "$tmp"
    NUMS=" $(cut -d: -f1 <<< "$2" | tr '\n' ' ')" awk 'index(ENVIRON["NUMS"], " " NR " ") { if ($0 ~ /^[ \t]*Defaults/ || /!authenticate/) { print "# DISABLED-BY-CCP: " $0; next } gsub(/NOPASSWD[ \t]*:[ \t]*/, "") } { print }' "$1" > "$tmp"
    if cmp -s "$tmp" "$1"; then
      finding WARN "Nothing could be changed automatically in $1: edit it with 'visudo -f $1'."
    elif visudo -cf "$tmp" >/dev/null 2>&1; then
      backup_file "$1"
      { cat "$tmp" > "$1" && chmod 440 "$1"; } 2>/dev/null || EDIT_ERR=1
      finding FIXED "Sanitized $1 (validated with visudo -cf)."
    else
      finding CRITICAL "Proposed edit to $1 failed visudo -cf — skipped!"
    fi
    rm -f "$tmp"
  }
  # In sudoers "#1002 ALL=..." is a rule for UID 1002, not a comment
  local re_comment='^[[:space:]]*#([^0-9-]|-[^0-9]|$)'
  # sudo that never asks again, asks for the wrong password, or finds programs in a folder everybody can write
  local re_def_bad='!syslog|timestamp_type[[:space:]]*=[[:space:]]*"?(global|kernel)|timestamp_timeout[[:space:]]*=[[:space:]]*"?(-|[0-9]{3})|^[[:space:]]*Defaults.*[^!](rootpw|targetpw|runaspw)|secure_path[[:space:]]*=[^#]*(/tmp|/dev/shm|/home/|[=":]\.[:"/])'
  for f in "${files[@]}"; do
    [[ -f "$f" ]] || continue
    # Unchanged from its package: Mint's mintupdate and mintdrivers ship harmless NOPASSWD rules
    is_stock_conffile "$f" && continue
    # Check NOPASSWD, !authenticate, dangerous Defaults
    bad_lines="$(grep -nE '(NOPASSWD[[:space:]]*:|!authenticate|!env_reset|LD_PRELOAD|LD_LIBRARY_PATH|'"$re_def_bad"')' "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#([^0-9-]|-[^0-9]|$)' || true)"
    if [[ -n "$bad_lines" ]]; then
      # One program without a password, the account of a program, or a right that the README gives: often a job needs it
      few_lines="" few_says="" line_all="$bad_lines" bad_lines=""
      while IFS= read -r line; do
        body="${line#*:}"; who="$(awk '{print $1}' <<< "$body")"
        if [[ "$body" == *NOPASSWD* ]] && { sudo_says "$body" || [[ "$(getent passwd "$who" | cut -d: -f7)" =~ (nologin|false)$ ]] || ! grep -qE 'NOPASSWD[[:space:]]*:[[:space:]]*ALL([[:space:],]|$)' <<< "$body"; }; then
          few_lines+="${few_lines:+$'\n'}$line"; few_says="${few_says:-$README_SAYS}"
        else
          bad_lines+="${bad_lines:+$'\n'}$line"
        fi
      done <<< "$line_all"
      if ! admin_has_password && [[ "$line_all" =~ NOPASSWD|!authenticate|rootpw|targetpw|runaspw ]]; then
        finding HIGH "Risky sudoers rules in $f:"
        printf '%s\n' "$line_all" | sed 's/^/    /' | tee -a "$REPORT_FILE"
        finding SKIP "Not changing $f: no password is set for:$NOPW. sudo would stop working for them. Set one with 'passwd NAME' first."
        bad_lines="" few_lines=""
      fi
      if [[ -n "$bad_lines" ]]; then
        finding HIGH "Risky sudoers rules in $f:"
        printf '%s\n' "$bad_lines" | sed 's/^/    /' | tee -a "$REPORT_FILE"
        if ask_yes_no "Sanitize risky sudoers lines in $f (strip NOPASSWD, comment out bad Defaults such as !authenticate, LD_PRELOAD, !env_reset, rootpw, timestamp_timeout, secure_path)?"; then
          sanitize_sudo "$f" "$bad_lines"
        fi
      fi
      if [[ -n "$few_lines" ]]; then
        finding WARN "Somebody can run these programs as root without a password. A job of this computer may need that ($f):"
        printf '%s\n' "$few_lines" | sed 's/^/    /' | tee -a "$REPORT_FILE"
        [[ -n "$few_says" ]] && finding WARN "The README says about it: $few_says"
        if ask_yes_no "Ask for a password in these rule(s) of $f too (n if a program or job uses them, or the README allows it)?" destructive; then
          sanitize_sudo "$f" "$few_lines"
        fi
      fi
    fi

    # Cross-check non-standard user/group rules against AUTHORIZED_ADMINS
    if [[ -n "$AUTHORIZED_ADMINS" ]]; then
      # Read it all first: the file is rewritten inside the loop
      mapfile -t body < "$f"
      for line in "${body[@]}"; do
        [[ -z "${line// /}" || "$line" =~ $re_comment || "$line" =~ ^[[:space:]]*(@|Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias) ]] && continue
        # The user part can be a list: "alice, bob ALL=(ALL) ALL"
        who="$(sed -E 's/^[[:space:]]+//; s/[[:space:]]*,[[:space:]]*/,/g; s/[[:space:]].*//' <<< "$line")"
        if [[ "$who" == *,* ]]; then
          local wl wl_ok="" wl_bad=""
          if [[ ",$who" == *,[%+!A-Z]* && ! ",$who," =~ ^(,(root|%sudo|%admin|%wheel|[a-z_][^,]*))+,$ ]]; then
            finding WARN "sudoers rule in $f names several groups or aliases, check it by hand: $line"
            continue
          fi
          for wl in ${who//,/ }; do
            if [[ "$wl" =~ ^(root|%sudo|%admin|%wheel)$ || "$wl" =~ $SCORING_REGEX ]] || in_users "$wl" "$AUTHORIZED_ADMINS"; then wl_ok+=",$wl"; else wl_bad+=" $wl"; fi
          done
          [[ -z "$wl_bad" ]] && continue
          if [[ -n "$wl_ok" ]]; then
            finding HIGH "sudoers rule in $f also covers$wl_bad, not an authorized admin: $line"
            if ask_yes_no "Take$wl_bad out of this rule (it stays for ${wl_ok#,})?" destructive; then
              tmp="$(mktemp)"
              LINE="$line" NEW="${wl_ok#,} $(sed -E 's/^[[:space:]]+//; s/[[:space:]]*,[[:space:]]*/,/g; s/^[^[:space:]]+[[:space:]]+//' <<< "$line")" \
                awk '{ if ($0 == ENVIRON["LINE"]) print ENVIRON["NEW"]; else print }' "$f" > "$tmp"
              if visudo -cf "$tmp" >/dev/null 2>&1 && ! grep -qxF -- "$line" "$tmp"; then
                backup_file "$f"
                cat "$tmp" > "$f" || EDIT_ERR=1
                finding FIXED "Took$wl_bad out of a sudoers rule in $f."
              else
                finding WARN "Could not change that rule in $f: edit it with 'visudo -f $f'."
              fi
              rm -f "$tmp"
            fi
            continue
          fi
        fi
        if [[ "$who" =~ ^#([0-9]+)$ ]]; then
          who_uid="${BASH_REMATCH[1]}"
          who="$(getent passwd "$who_uid" | cut -d: -f1)"
          who="${who:-#$who_uid}"
        fi
        case "$who" in
          root|%sudo|%admin|%wheel) continue ;;
        esac
        [[ "$who" =~ $SCORING_REGEX ]] && continue
        if [[ "$who" != %* ]] && in_users "$who" "$AUTHORIZED_ADMINS"; then
          continue
        fi
        # A group or alias can contain authorized admins, who would lose sudo with it
        local members="" mb mb_ok="" mb_bad=""
        if [[ "$who" == %* ]]; then
          members="$(getent group "${who#%}" | cut -d: -f4 | tr ',' ' ')"
        else
          members="$(cat "${files[@]}" 2>/dev/null | sed -nE "s/^[[:space:]]*User_Alias[[:space:]]+${who//[^A-Za-z0-9_]/}[[:space:]]*=//p" | tr ',' ' ')"
        fi
        for mb in $members; do
          if [[ "$mb" == "root" ]] || in_users "$mb" "$AUTHORIZED_ADMINS"; then mb_ok+=" $mb"; else mb_bad+=" $mb"; fi
        done
        if [[ -n "$mb_ok" ]]; then
          [[ -n "$mb_bad" ]] || continue
          finding HIGH "'$who' in $f gives sudo to$mb_bad, not authorized. It also covers$mb_ok: $line"
          if ask_yes_no "Comment out this rule? It comes back if$mb_ok would lose their admin rights" destructive; then
            backup_file "$f"
            tmp="$(mktemp)"
            cat "$f" > "$tmp"
            comment_exact "$f" "$line" || EDIT_ERR=1
            mb_bad=""
            for mb in $mb_ok; do
              [[ "$mb" == root ]] || grep -qE '^[[:space:]]+\((ALL|root)[^)]*\) ALL$' < <(LC_ALL=C sudo -l -U "$mb" 2>/dev/null) || mb_bad+=" $mb"
            done
            if [[ -n "$mb_bad" ]] || ! visudo -c >/dev/null 2>&1; then
              cat "$tmp" > "$f"
              finding WARN "The rule is back, because these admins need it:$mb_bad. Put them into the group sudo first."
            else
              finding FIXED "Commented out the rule for '$who' in $f. The admins keep their rights through the group sudo."
            fi
            rm -f "$tmp"
          fi
          continue
        fi
        finding HIGH "Unexpected sudoers rule in $f: $line"
        if [[ ! "$line" =~ ALL[[:space:]]*$ ]]; then
          mb="$(sed -E 's/^[^=]*=//; s/\([^)]*\)//g; s/[A-Z]+://g' <<< "$line" | tr ',' '\n' | awk '{n = split($1, a, "/"); print a[n]}' | xargs)"
          readme_about $([[ "$who" == %* ]] && echo "${who#%}") $mb
          case $? in
            0) finding WARN "Kept this rule, the README says: $README_SAYS"; continue ;;
            2) finding WARN "The README mentions it: $README_SAYS" ;;
          esac
        fi
        if ask_yes_no "Comment out unexpected rule for '$who' in $f?" destructive; then
          tmp="$(mktemp)"
          LINE="$line" awk '{ if ($0 == ENVIRON["LINE"]) print "# DISABLED-BY-CCP: " $0; else print }' "$f" > "$tmp"
          if visudo -cf "$tmp" >/dev/null 2>&1 && ! grep -qxF -- "$line" "$tmp"; then
            backup_file "$f"
            cat "$tmp" > "$f" || EDIT_ERR=1
            chmod 440 "$f"
            finding FIXED "Disabled unexpected sudoers rule for '$who' in $f."
          else
            finding WARN "Could not disable the rule for '$who' in $f: edit it with 'visudo -f $f'."
          fi
          rm -f "$tmp"
        fi
      done
    fi
  done

  # What sudo itself says. This also shows groups with the same number as "sudo", and members by primary group
  if [[ -n "$AUTHORIZED_ADMINS" ]] && visudo -c >/dev/null 2>&1; then
    local su_name su_uid su_shell su_rules su_min su_stock no_sudo=""
    # Mint lets everybody refresh the package list: rules of unchanged packaged files are no finding
    su_stock="$(for f in /etc/sudoers.d/*; do is_stock_conffile "$f" && grep -oE '/usr/[A-Za-z0-9/._-]+' "$f"; done 2>/dev/null | sort -u | sed 's/[.]/\\./g' | paste -sd'|')"
    su_min="$(awk '/^[[:space:]]*UID_MIN[[:space:]]+/ {print $2; exit}' /etc/login.defs 2>/dev/null)"
    while IFS=: read -r su_name _ su_uid _ _ _ su_shell; do
      [[ "$su_uid" == 0 || "$su_name" =~ $SCORING_REGEX ]] && continue
      su_rules="$(LC_ALL=C sudo -l -U "$su_name" 2>/dev/null | sed -nE 's/^[[:space:]]+(\(.*)/\1/p')"
      [[ -n "$su_stock" ]] && su_rules="$(grep -vE -- "($su_stock)" <<< "$su_rules")"
      if in_users "$su_name" "$AUTHORIZED_ADMINS"; then
        grep -qE '^\((ALL|root)[^)]*\) (NOPASSWD: |PASSWD: )?ALL$' <<< "$su_rules" || no_sudo+=" $su_name"
      elif [[ -n "$su_rules" ]]; then
        if grep -qE '^\((ALL|root)[^)]*\).* ALL$|^\((ALL|root)[^)]*\) ALL$' <<< "$su_rules"; then
          finding HIGH "'$su_name' is not an authorized admin, but may run everything as root (groups: $(id -nG "$su_name" 2>/dev/null)): $(tr '\n' ';' <<< "$su_rules")"
        else
          finding WARN "'$su_name' may run this as another user, check it with your README: $(tr '\n' ';' <<< "$su_rules")"
        fi
      fi
    done <<< "$(awk -F: -v m="${su_min:-1000}" '$3 >= m && $3 != 65534 || $7 ~ /(ba|da|z)?sh$/' /etc/passwd)"
    if [[ -n "$no_sudo" ]]; then
      finding HIGH "These authorized admins have no full sudo rights:$no_sudo"
      for su_name in $no_sudo; do grep -qw sudo < <(id -nG "$su_name" 2>/dev/null) && break; su_name=""; done
      if [[ -n "$su_name" ]] && ! grep -qE '^[[:space:]]*%sudo[[:space:]]+ALL' "${files[@]}" 2>/dev/null && getent group sudo >/dev/null; then
        if ask_yes_no "Put the standard rule back into /etc/sudoers (%sudo ALL=(ALL:ALL) ALL)?"; then
          backup_file /etc/sudoers
          tmp="$(mktemp)"
          { cat /etc/sudoers; printf '%%sudo\tALL=(ALL:ALL) ALL\n'; } > "$tmp"
          if visudo -cf "$tmp" >/dev/null 2>&1; then cat "$tmp" > /etc/sudoers || EDIT_ERR=1; finding FIXED "Members of the group sudo have admin rights again."; fi
          rm -f "$tmp"
        fi
      fi
    fi
  fi
  bad_lines="$(grep -nHE '^[[:space:]]*Defaults.*exempt_group' "${files[@]}" 2>/dev/null)"
  [[ -n "$bad_lines" ]] && finding HIGH "A group never has to give a password for sudo (exempt_group), remove it with visudo: $bad_lines"

  if ! visudo -c >/dev/null 2>&1; then
    finding CRITICAL "visudo -c reported syntax errors in sudoers!"
  else
    finding INFO "visudo -c syntax check passed."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 4: Sensitive File, Home, SUID/SGID, Cap & Sticky Permissions
# -----------------------------------------------------------------------------
check_perm() {
  local path="$1" want_mode="$2" want_owner="$3" want_group="$4"
  [[ -e "$path" ]] || return 0
  local cur_mode cur_owner cur_group
  cur_mode="$(stat -c '%a' "$path" 2>/dev/null || echo "")"
  cur_owner="$(stat -c '%U' "$path" 2>/dev/null || echo "")"
  cur_group="$(stat -c '%G' "$path" 2>/dev/null || echo "")"
  if [[ "$cur_mode" != "$want_mode" || "$cur_owner" != "$want_owner" || "$cur_group" != "$want_group" ]]; then
    # HIGH if somebody else can change it (or read a secret); otherwise only stricter than stock
    local sev="WARN" extra=$(( 8#${cur_mode:-0} & ~8#$want_mode ))
    if [[ "$cur_owner" != "$want_owner" ]] || (( extra & 8#022 )); then sev="HIGH"; fi
    if [[ "$path" =~ (shadow|sudoers$|_key$|opasswd|^/root$) ]] && (( extra & 8#007 )); then sev="HIGH"; fi
    finding "$sev" "Permissions/owner mismatch on $path (current: $cur_mode $cur_owner:$cur_group, expected: $want_mode $want_owner:$want_group)"
    if ask_yes_no "Set $path to $want_mode ($want_owner:$want_group)?"; then
      record_mode "$path"
      chown "$want_owner:$want_group" "$path" 2>/dev/null || true
      chmod "$want_mode" "$path" 2>/dev/null || true
      if [[ "$(stat -c '%a %U:%G' "$path" 2>/dev/null)" == "$want_mode $want_owner:$want_group" ]]; then
        finding FIXED "Set $path to $want_mode ($want_owner:$want_group)."
      else
        finding WARN "Failed to set permissions on $path (check lsattr)."
      fi
    fi
  fi
}

search_roots() {
  # "find -xdev" stays on one file system: list / and every other local disk (NUL separated).
  # Not: network and pseudo file systems, single files, and copies of something mounted elsewhere.
  local target fstype dev fsroot seen
  printf '/\0'
  command -v findmnt >/dev/null 2>&1 || return 0
  seen=" $(findmnt -rno MAJ:MIN / 2>/dev/null | tail -n1) "
  [[ "$(findmnt -no FSROOT / 2>/dev/null | tail -n1)" == "/" ]] || seen=" "
  while read -r fsroot target fstype dev; do
    case "$fstype" in ext[234]|xfs|btrfs|f2fs|jfs|reiserfs|zfs|ecryptfs|tmpfs) ;; *) continue ;; esac
    target="$(printf '%b' "$target")"
    case "$target" in /|/proc|/proc/*|/sys|/sys/*|/run|/run/*|/dev|/snap|/snap/*|/var/lib/docker/*|/var/lib/containerd/*|/var/lib/snapd/*) continue ;; esac
    [[ -d "$target" && "$seen" != *" $dev "* ]] || continue
    [[ "$fsroot" == "/" ]] && seen+="$dev "
    printf '%s\0' "$target"
  done < <(findmnt -rno FSROOT,TARGET,FSTYPE,MAJ:MIN 2>/dev/null | sort)   # a whole disk before parts of it
}

sec_permissions() {
  banner "4. File, Home, SUID/SGID, Cap & Sticky Permissions"

  local shgrp="shadow"
  getent group shadow >/dev/null 2>&1 || shgrp="root"

  check_perm /etc/passwd 644 root root
  check_perm /etc/group 644 root root
  check_perm /etc/shadow 640 root "$shgrp"
  check_perm /etc/shadow- 640 root "$shgrp"
  check_perm /etc/gshadow 640 root "$shgrp"
  check_perm /etc/gshadow- 640 root "$shgrp"
  check_perm /etc/sudoers 440 root root
  check_perm /etc/sudoers.d 750 root root
  check_perm /etc/ssh/sshd_config 600 root root
  check_perm /etc/crontab 600 root root
  check_perm /etc/cron.d 700 root root
  check_perm /etc/cron.hourly 700 root root
  check_perm /etc/cron.daily 700 root root
  check_perm /etc/cron.weekly 700 root root
  check_perm /etc/cron.monthly 700 root root
  check_perm /etc/hosts 644 root root
  check_perm /etc/fstab 644 root root
  check_perm /etc/login.defs 644 root root
  check_perm /etc/security/opasswd 600 root root
  check_perm /etc/pam.d 755 root root
  check_perm /root 700 root root
  check_perm /tmp 1777 root root
  check_perm /var/tmp 1777 root root
  check_perm /usr/bin/sudo 4755 root root

  local f
  for f in /etc/sudoers.d/*; do
    [[ -f "$f" ]] && check_perm "$f" 440 root root
  done
  for f in /etc/ssh/ssh_host_*_key; do
    [[ -f "$f" ]] && check_perm "$f" 600 root root
  done
  for f in /etc/ssh/ssh_host_*_key.pub; do
    [[ -f "$f" ]] && check_perm "$f" 644 root root
  done
  for f in /var/mail/*; do
    [[ -f "$f" ]] || continue
    local mmode
    mmode="$(stat -c '%a' "$f" 2>/dev/null || echo 600)"
    if (( 8#$mmode & 0077 )); then
      finding HIGH "Mailbox file $f is group/world-accessible (mode $mmode; expected 600)."
      if ask_yes_no "Tighten permissions on $f (chmod 600)?"; then
        record_mode "$f"
        chmod 600 "$f" 2>/dev/null && finding FIXED "Set $f to 600."
      fi
    fi
  done

  # Home directory ownership and other-bits
  local uid_min u uid home hmode hown
  uid_min="$(awk '/^[[:space:]]*UID_MIN[[:space:]]+/ {print $2; exit}' /etc/login.defs 2>/dev/null || echo 1000)"
  while IFS=: read -r u _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] && (( uid >= uid_min && uid != 65534 )) || continue
    [[ -d "$home" && "$home" == /home/* ]] || continue
    hown="$(stat -c '%U' "$home" 2>/dev/null || echo "")"
    hmode="$(stat -c '%a' "$home" 2>/dev/null || echo "750")"
    if [[ "$hown" != "$u" ]]; then
      finding HIGH "Home dir $home is owned by '$hown' instead of '$u'!"
      if ask_yes_no "Fix ownership of $home to $u?"; then
        record_mode "$home"
        chown "$u:" "$home" 2>/dev/null && finding FIXED "Fixed owner of $home to $u."
      fi
    fi
    if (( 8#$hmode & 7 )); then
      finding WARN "Home dir $home is world-accessible (mode $hmode)."
      if { [[ -d "$home/public_html" ]] && [[ -e /etc/apache2/mods-enabled/userdir.load ]]; } || grep -qE "^${home//./\\.}(/|\$)" <<< "$(service_folders)"; then
        finding WARN "A web, file or FTP server offers a folder in $home, so the permissions stay as they are."
      elif ask_yes_no "Remove 'other' permissions on $home (chmod o-rwx)?"; then
        record_mode "$home"
        chmod o-rwx "$home" && finding FIXED "Ran chmod o-rwx on $home."
      fi
    fi
  done <<< "$(< /etc/passwd)"   # a copy: the loop may change the file

  # Settings and programs of the system that an ordinary person owns, or can change through a group
  local own_min own_f
  own_min="$(awk '/^[[:space:]]*UID_MIN[[:space:]]+/ {print $2; exit}' /etc/login.defs 2>/dev/null)"
  [[ "$own_min" =~ ^[0-9]+$ ]] || own_min=1000
  while IFS= read -r -d '' own_f; do
    [[ "$own_f" =~ $SCORING_REGEX ]] && continue
    finding HIGH "System file belongs to a person or their group ($(stat -c '%U:%G %a' "$own_f")): $own_f"
    keep_by_readme "$own_f" "${own_f##*/}" && continue
    runs_service "$(stat -c %U "$own_f")" && { finding WARN "Kept: a service runs as '$(stat -c %U "$own_f")' and may need its file."; continue; }
    if ask_yes_no "Give $own_f to root (chown root:root)?" destructive; then
      record_mode "$own_f"
      chown -h root:root "$own_f" && finding FIXED "$own_f belongs to root."
    fi
  done < <(find /etc /boot /usr/bin /usr/sbin /usr/lib /usr/local/bin /usr/local/sbin -xdev ! -type l \( -uid "+$((own_min - 1))" ! -uid 65534 -o -gid "+$((own_min - 1))" ! -gid 65534 -perm -0020 \) -print0 2>/dev/null | head -z -n 60)

  # World-writable files (excluding virtual/temp/scoring paths)
  local ww_files=() mnt=()
  mapfile -d '' -t mnt < <(search_roots)
  while IFS= read -r -d '' f; do
    [[ -n "$f" ]] && ww_files+=("$f")
  done < <(find "${mnt[@]}" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /tmp -o -path /var/tmp -o -path /dev/shm -o -path "$WORK_DIR" -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/lxc -o -path /var/lib/lxd -o -ipath '*cyberpatriot*' \) -prune -o -type f -perm -0002 -print0 2>/dev/null | sort -zu || true)
  if (( ${#ww_files[@]} > 0 )); then
    for f in "${ww_files[@]}"; do
      finding HIGH "World-writable file: $f"
    done
    # A program runs just as well when strangers cannot change it. Only a file with data may be meant for everybody
    local ww_prog=() ww_data=()
    for f in "${ww_files[@]}"; do if [[ -x "$f" ]]; then ww_prog+=("$f"); else ww_data+=("$f"); fi; done
    filter_by_readme ww_data write
    ww_files=("${ww_prog[@]}" "${ww_data[@]}")
    if (( ${#ww_files[@]} > 0 )) && ask_yes_no "Remove world-writable bit (chmod o-w) on ${#ww_files[@]} listed file(s)?" "$RISK"; then
      for f in "${ww_files[@]}"; do close_to_others "$f"; done
      finding FIXED "Removed world-writable bit on ${#ww_files[@]} file(s)."
    fi
  fi

  # World-writable system directories (must be 0755, NOT sticky 1777)
  local ww_sysdirs=()
  while IFS= read -r -d '' f; do
    [[ -n "$f" ]] && ww_sysdirs+=("$f")
  done < <(find /usr /lib /lib64 /bin /sbin /etc /boot /opt /srv -xdev -maxdepth 3 -type d -perm -0002 -print0 2>/dev/null || true)
  if (( ${#ww_sysdirs[@]} > 0 )); then
    for f in "${ww_sysdirs[@]}"; do
      finding CRITICAL "World-writable system directory: $f (should be 0755, not world-writable/sticky)"
    done
    filter_by_readme ww_sysdirs write
    if (( ${#ww_sysdirs[@]} > 0 )) && ask_yes_no "Restore safe permissions (chmod 755) on ${#ww_sysdirs[@]} world-writable system dir(s)?" destructive; then
      for f in "${ww_sysdirs[@]}"; do record_mode "$f"; try chmod 755 "$f"; close_to_others "$f"; done
      finding FIXED "Restored chmod 755 on ${#ww_sysdirs[@]} system dir(s)."
    fi
  fi

  # Homes and web content: a sticky bit would still let everybody add files there
  local ww_open=()
  while IFS= read -r -d '' f; do
    [[ -n "$f" ]] && ww_open+=("$f")
  done < <(find /home /root /var/www -path "$WORK_DIR" -prune -o -ipath '*cyberpatriot*' -prune -o -type d -perm -0002 -print0 2>/dev/null | sort -zu || true)
  if (( ${#ww_open[@]} > 0 )); then
    for f in "${ww_open[@]}"; do
      finding HIGH "Everybody can add files to this directory: $f ($(stat -c '%a %U:%G' "$f" 2>/dev/null))"
    done
    if ask_yes_no "Take write permission for everybody away (chmod o-w) from ${#ww_open[@]} listed dir(s)? (In web folders the web server can go on writing.)" destructive; then
      for f in "${ww_open[@]}"; do close_to_others "$f"; done
      finding FIXED "Only owner and group can write to ${#ww_open[@]} dir(s) now."
    fi
  fi

  # World-writable non-system directories missing sticky bit
  local ww_dirs=()
  while IFS= read -r -d '' f; do
    [[ -n "$f" ]] && ww_dirs+=("$f")
  done < <(find "${mnt[@]}" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /home -o -path /root -o -path /var/www -o -path /usr -o -path /lib -o -path /lib64 -o -path /bin -o -path /sbin -o -path /etc -o -path /boot -o -path /opt -o -path /srv -o -ipath '*cyberpatriot*' \) -prune -o -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null | sort -zu || true)
  if (( ${#ww_dirs[@]} > 0 )); then
    for f in "${ww_dirs[@]}"; do
      finding HIGH "World-writable directory missing sticky bit: $f"
    done
    if ask_yes_no "Set sticky bit (chmod +t) on ${#ww_dirs[@]} listed dir(s)?"; then
      for f in "${ww_dirs[@]}"; do record_mode "$f"; try chmod +t "$f"; done
      finding FIXED "Set sticky bit on ${#ww_dirs[@]} dir(s)."
    fi
  fi

  # Dangerous SUID/SGID binaries (GTFOBins)
  # (real file names too: "vim" is a link to vim.basic, "awk" to mawk, "nc" to nc.openbsd)
  local danger_suid='/(find|vim(\.[a-z0-9]+)?|vi|view|ex|nano|less|more|bash|rbash|sh|dash|zsh|ksh[0-9a-z]*|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|cp|mv|install|ln|tar|zip|unzip|awk|gawk|mawk|original-awk|sed|env|dd|cat|tac|head|tail|cut|sort|base64|base32|xxd|od|nl|chmod|chown|docker|gdb|nmap|nc(\.[a-z]+)?|ncat|netcat|socat|wget|curl|git|systemctl|openssl|busybox|strace|tcpdump|tee|xargs|ed|emacs[0-9a-z.-]*|lua[0-9.]*|tclsh[0-9.]*|expect|make|rsync|ionice|nice|nohup|taskset|timeout|watch|time|flock|stdbuf|setarch|unshare|nsenter|chroot|start-stop-daemon|run-parts|ld\.so|ld-linux-x86-64\.so\.2)$'
  # Programs that ship with SUID/SGID on Ubuntu, Mint and Debian
  local known_suid='/(sudo|su|passwd|chsh|chfn|chage|expiry|newgrp|gpasswd|crontab|at|mount|umount|fusermount3?|ntfs-3g|mount\.(cifs|nfs|ecryptfs_private)|pkexec|polkit-agent-helper-1|dbus-daemon-launch-helper|ssh-keysign|ssh-agent|unix_chkpwd|pam_extrausers_chkpwd|snap-confine|pppd|Xorg\.wrap|chrome-sandbox|chromium-sandbox|write(\.ul)?|bsd-write|wall|locate|plocate|mlocate|dotlockfile|mail-(lock|unlock|touchlock)|lockfile|mutt_dotlock|postdrop|postqueue|exim4|procmail|camel-lock-helper-[0-9.]+|utempter|ping6?|traceroute6\.iputils|mtr-packet|vmware-user-suid-wrapper|cgexec|dumpcap|gnome-pty-helper)$'
  local sbin
  while IFS= read -r -d '' sbin; do
    [[ -z "$sbin" || "$sbin" =~ $SCORING_REGEX ]] && continue
    if [[ "$sbin" =~ $danger_suid ]] || not_owned "$sbin"; then
      if [[ "$sbin" =~ $danger_suid ]]; then
        finding CRITICAL "Dangerous SUID/SGID binary: $sbin"
      else
        finding CRITICAL "SUID/SGID binary that belongs to no package (possible renamed shell): $sbin"
      fi
      if ask_yes_no "Remove SUID/SGID bits from $sbin (chmod u-s,g-s)?" destructive; then
        record_mode "$sbin"
        chmod u-s,g-s "$sbin" 2>/dev/null && finding FIXED "Stripped SUID/SGID from $sbin."
      fi
    elif [[ ! "$sbin" =~ $known_suid ]]; then
      finding WARN "Unusual SUID/SGID on a packaged program (review): $sbin"
    fi
  done < <(find "${mnt[@]}" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/snapd -o -path "$WORK_DIR" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null | sort -zu || true)

  # Dangerous Linux file capabilities (with setcap -r remediation)
  if command -v getcap >/dev/null 2>&1; then
    local cap cap_path
    local re_cap_safe='/(ping|ping6|mtr-packet|gst-ptp-helper|snap-confine|arping|clockdiff|rlogin|dumpcap|fping|traceroute6\.iputils|gnome-keyring-daemon|newuidmap|newgidmap)[[:space:]]'
    local re_cap_danger='cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|chown|fowner)'
    local re_cap_bin='(^|/)(python[0-9.]*|perl[0-9.]*|bash|sh|dash|vim|tar|find)([[:space:]]|$)'
    while IFS= read -r cap; do
      [[ -z "$cap" || "$cap" == /snap/* || "$cap" == /proc/* || "$cap" =~ $SCORING_REGEX ]] && continue
      [[ "$cap" =~ $re_cap_safe ]] && continue
      if [[ "$cap" =~ $re_cap_danger ]] || [[ "$cap" =~ $re_cap_bin ]]; then
        cap_path="${cap%% =*}"
        cap_path="${cap_path%% *}"
        finding CRITICAL "Dangerous file capability: $cap"
        if command -v setcap >/dev/null 2>&1 && [[ -f "$cap_path" ]] && ask_yes_no "Remove capabilities from $cap_path (setcap -r)?" destructive; then
          setcap -r "$cap_path" 2>/dev/null && finding FIXED "Removed capabilities from $cap_path."
        fi
      fi
    done < <(getcap -r / 2>/dev/null || true)
  fi

  # Orphaned files (-nouser / -nogroup) review
  local orph
  orph="$(find "${mnt[@]}" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path "$WORK_DIR" \) -prune -o \( -nouser -o -nogroup \) -print 2>/dev/null | head -n 30 || true)"
  if [[ -n "$orph" ]]; then
    finding WARN "Orphaned files/dirs (-nouser or -nogroup) found (first 30):"
    printf '%s\n' "$orph" | sed 's/^/    /' | tee -a "$REPORT_FILE"
  fi
}

# -----------------------------------------------------------------------------
# SECTION 5: UFW Firewall & Critical Port Protection
# -----------------------------------------------------------------------------
in_container() {
  # Does this process live in a Docker, Podman, Kubernetes or LXC container? What runs there belongs to the container's image
  [[ -e "/proc/$1/ns/pid" ]] || return 1
  [[ "$(readlink "/proc/$1/ns/pid")" != "$(readlink /proc/self/ns/pid)" ]] || return 1
  grep -qE 'docker|containerd|libpod|kubepods|crio|lxc|machine\.slice' "/proc/$1/cgroup" 2>/dev/null ||
    grep -qE 'containerd-shim|conmon|lxc-start|systemd-nspawn' "/proc/$(awk '/^PPid:/ {print $2}' "/proc/$1/status" 2>/dev/null)/cmdline" 2>/dev/null
}

container_for() {
  # The running container that does the work of a service: container_for postfix
  command -v docker >/dev/null 2>&1 || return 1
  timeout 10 docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | grep -iE "(^|[^a-z])$1([^a-z]|\$)" | head -n 1
}

container_ports() {
  # "caddy 443/tcp" for every port that the container of a critical service offers to the network
  local s c
  command -v docker >/dev/null 2>&1 || return 0
  for s in $CRIT_NAMED; do
    c="$(container_for "$s" | awk '{print $1}')"; [[ -n "$c" ]] || continue
    timeout 10 docker port "$c" 2>/dev/null | sed -nE "s#^[0-9]+/(tcp|udp) -> (0\\.0\\.0\\.0|\\[?::\\]?):([0-9]+)\$#${s//[^A-Za-z0-9._-]/} \\3/\\1#p"
  done | sort -u
}

sshd_ports() {
  # Capture first: with pipefail, "sshd -T | awk exit" can fail at random
  local out ports=""
  # With socket activation systemd holds the port, and sshd ignores its own Port setting
  if unit_active ssh.socket; then
    ports="$(systemctl show ssh.socket -p Listen 2>/dev/null | sed -nE 's/^Listen=(.*[^0-9])?([0-9]+) \(Stream\)$/\2\/tcp/p' | tr '\n' ' ')"
  fi
  if [[ -z "$ports" ]]; then
    out="$(sshd -T 2>/dev/null || true)"
    ports="$(awk '$1 == "port" {printf "%s/tcp ", $2}' <<< "$out")"
  fi
  [[ -n "$ports" ]] || ports="$(awk -F'[ \t=]+' '{sub(/^[ \t]+/, "")} tolower($1) == "port" {printf "%s/tcp ", $2}' /etc/ssh/sshd_config 2>/dev/null)"
  # Where sshd really listens can differ from its configuration file
  ports+=" $(ss -tlnpH 2>/dev/null | awk '/"sshd"/ {sub(/.*:/, "", $4); printf "%s/tcp ", $4}')"
  [[ -n "${SSH_CONNECTION:-}" ]] && ports+=" ${SSH_CONNECTION##* }/tcp"
  [[ -n "${ports// /}" ]] || ports="22/tcp"
  printf '%s' "$(tr ' ' '\n' <<< "$ports" | grep . | sort -u | tr '\n' ' ')"
}

ufw_rule_expected() {
  # Usage: ufw_rule_expected "ufw allow 22/tcp" "22/tcp 80/tcp". Compares whole port
  # numbers, so a rogue 2222 does not pass because 22 is allowed.
  local rule="${1%% comment *}" allow="$2" spec p a ok   # a comment can hold any text
  if [[ "$rule" =~ [[:space:]]port[[:space:]]+([0-9:,]+) ]]; then
    spec="${BASH_REMATCH[1]}"
  else
    spec="$(awk '{for (i = 2; i <= NF; i++) if ($i != "route" && $i != "allow" && $i != "in" && $i != "log") {print $i; exit}}' <<< "$rule")"
  fi
  spec="${spec%%/*}"
  if [[ ! "$spec" =~ ^[0-9:,]+$ ]]; then
    # An app profile, e.g. "OpenSSH" or "'Apache Full'"
    spec="${spec#\'}"
    [[ "$spec" =~ ^[A-Za-z] && "$spec" != "from" && "$spec" != "to" && "$spec" != "on" ]] && is_critical_service "$spec"
    return $?
  fi
  for p in ${spec//,/ }; do
    ok=0
    for a in $allow; do
      [[ "$p" == "${a%%/*}" ]] && ok=1
    done
    (( ok == 1 )) || return 1
  done
}

pid_unit() {
  # The systemd service that a process belongs to, without ".service"
  sed -nE 's~^[0-9]+:[^:]*:.*/([^/]+)\.service(/.*)?$~\1~p' "/proc/$1/cgroup" 2>/dev/null | tail -n1
}

local_only() {
  # local_only 5432/tcp "postgres postgresql sql": it listens on 127.0.0.1 only, or the README says "used from this computer only"
  local port="${1%/*}" proto="${1#*/}" on w line
  on="$(ss "-ln${proto:0:1}H" 2>/dev/null | awk -v p="$port" '{n = split($(NF > 5 ? 4 : 4), a, ":"); if (a[n] == p) {sub(/:[0-9]+$/, "", $4); print $4}}' | sort -u)"
  [[ -n "$on" ]] && ! grep -qvE '^(127\.|\[::1\]|\[::ffff:127\.)' <<< "$on" && return 0
  for w in $2; do
    [[ ${#w} -ge 4 && ! "$w" =~ ^(http|https|mail|smtp|database|proxy|print|printer)$ ]] || continue
    line="$(grep -iwE -- "${w}[0-9.]*" <<< "$README_TEXT" | grep -iE '\b(this|the same) (computer|machine|server|host) only|only (from|on|by|for|to|inside) (this|the same) (computer|machine|server|host)|\b(localhost|127\.0\.0\.1|local(ly)?|local access) only|only (locally|local|on localhost)|not (reachable|available|open|accessible)[^.]*(network|outside)' | head -n 1)"
    [[ -n "$line" ]] && return 0
  done
  return 1
}

service_ports() {
  # "nginx 8081/tcp" for every port, reachable from outside, on which the program of a critical service
  # really listens. The name alone proves nothing: the program must come from a package, or its unit is critical.
  local line name pid exe addr proto unit
  while IFS= read -r line; do
    proto="$(awk '{print $1}' <<< "$line")"
    addr="$(awk '{print $5}' <<< "$line")"
    # High UDP ports are the answers to the service's own questions
    [[ "$proto" == udp ]] && (( ${addr##*:} >= 32768 )) && continue
    [[ "$addr" =~ ^(127\.|\[::1\]|\[::ffff:127\.) ]] && continue
    [[ "$line" =~ users:\(\(\"([^\"]+)\",pid=([0-9]+) ]] || continue
    name="${BASH_REMATCH[1]}"; pid="${BASH_REMATCH[2]}"
    exe="$(readlink "/proc/$pid/exe" 2>/dev/null)"; exe="${exe% (deleted)}"
    case "$name" in mysqld|mariadbd) name=mysql ;; nmbd) name=smbd ;; sshd) continue ;; esac
    unit="$(pid_unit "$pid")"
    if [[ -n "$unit" && "$unit" != ssh ]] && in_list "${unit,,}" "${CRIT_NAMED,,}"; then
      echo "$unit ${addr##*:}/$proto"
    elif [[ "$proto" == tcp && -n "$exe" ]] && is_critical_service "$name" && ! not_owned "$exe"; then
      echo "$name ${addr##*:}/$proto"
    fi
  done < <(ss -tulnpH 2>/dev/null) | sort -u
}

ufw_port_state() {
  # Usage: ufw_port_state 80/tcp: "open", "blocked", or nothing if no rule names the port (first match wins)
  ufw status verbose 2>/dev/null | awk -v want="$1" '
    BEGIN { split(want, w, "/") }
    !match($0, / +(ALLOW|LIMIT|DENY|REJECT)( (IN|OUT|FWD))?( |$)/) { next }
    { to = substr($0, 1, RSTART - 1); act = substr($0, RSTART, RLENGTH); from = substr($0, RSTART + RLENGTH) }
    to ~ /\(v6\)/ || act ~ /OUT|FWD/ { next }
    {
      hit = (to ~ /^Anywhere *$/)
      n = split(to, t, " ")
      for (i = 1; i <= n; i++) {
        if (t[i] !~ /^[0-9][0-9,:]*(\/(tcp|udp))?$/) continue
        split(t[i], s, "/")
        if (s[2] != "" && w[2] != "" && s[2] != w[2]) continue
        m = split(s[1], list, ",")
        for (j = 1; j <= m; j++) {
          if (list[j] == w[1]) hit = 1
          else if (split(list[j], lim, ":") == 2 && w[1] + 0 >= lim[1] + 0 && w[1] + 0 <= lim[2] + 0) hit = 1
        }
      }
      if (!hit) next
      if (act ~ /ALLOW|LIMIT/) { print "open"; exit }
      if (from ~ /^ *Anywhere *(#.*)?$/) { print "blocked"; exit }
    }'
}

check_ufw_ports() {
  # Every port of a critical service must really be let through
  local p st
  for p in $1; do
    st="$(ufw_port_state "$p")"
    [[ "$st" == "open" ]] && continue
    if [[ "$st" == "blocked" ]]; then
      finding HIGH "UFW blocks port $p, which a critical service needs."
    else
      finding WARN "Critical service port $p may not be allowed in UFW."
    fi
    if ask_yes_no "Allow critical port $p in UFW?"; then
      backup_ufw
      try ufw allow "$p"
      if [[ "$(ufw_port_state "$p")" != "open" ]]; then   # an earlier rule still wins: go in front of it
        ufw delete allow "$p" >/dev/null 2>&1
        try ufw insert 1 allow "$p"
      fi
      [[ "$(ufw_port_state "$p")" == "open" ]] || EDIT_ERR=1
      finding FIXED "Allowed $p in UFW."
    fi
  done
}

backup_ufw() {
  local uf
  for uf in /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules /etc/default/ufw; do backup_file "$uf"; done
}

ufw_at_boot() {
  [[ $HAS_SYSTEMD -eq 1 ]] && unit_exists ufw.service || return 0
  unit_enabled ufw.service && return 0
  record_unit ufw.service
  systemctl unmask ufw.service >/dev/null 2>&1
  try systemctl enable ufw.service
}

forwarding_needed() {
  # Routers, VPNs, containers and virtual machines pass packets on
  local s
  for s in router vpn docker openvpn wireguard strongswan libvirt libvirtd lxd lxc podman containerd kubernetes k3s; do
    is_critical_service "$s" && return 0
  done
  [[ " ${CRIT_NAMED,,}" =~ \ (wg-quick|openvpn|wg)[@a-z0-9._-]* ]] && return 0
  readme_about vpn wireguard openvpn router gateway hotspot
  # "This computer is not a router"
  [[ $? -ne 1 ]] && ! grep -qiE '\b(not|no|never)( [a-z]+){0,2} (vpn|router|gateway|hotspot|wireguard|openvpn)\b' <<< "$README_SAYS" && return 0
  compgen -G "/etc/wireguard/*.conf" >/dev/null || grep -qsE '^[[:space:]]*(server|mode server)\b' /etc/openvpn/*.conf /etc/openvpn/server/*.conf
}

review_ufw_files() {
  # Rules in these files apply, but "ufw status" does not show them. Compare with the files that ufw came with
  local f file stock hits
  for f in before before6 after after6; do
    file="/etc/ufw/$f.rules"; stock="/usr/share/ufw/iptables/$f.rules"
    [[ -f "$file" && -f "$stock" ]] || continue
    hits="$(awk '{k = $0; gsub(/[ \t]+/, " ", k); sub(/^ /, "", k); sub(/ $/, "", k)} FNR == NR {known[k] = 1; next}
      !(k in known) && k ~ /^-[AI] .*(-j|-g|--jump|--goto) ACCEPT( |$)/ {print FNR ":" k}' "$stock" "$file")"
    [[ -n "$hits" ]] || continue
    finding HIGH "Extra rules in $file let traffic through that 'ufw status' does not show: $(cut -d: -f2- <<< "$hits" | tr '\n' ';')"
    services_unknown && continue
    if ask_yes_no "Comment out these rules in $file (backed up first; n if your README needs them, for example for a VPN)?" destructive; then
      backup_ufw
      comment_hits "$file" "$hits" || EDIT_ERR=1
      if grep -q '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null && ! ufw reload >/dev/null 2>&1; then
        restore_backup "$file"
        ufw reload >/dev/null 2>&1
        finding WARN "UFW could not load $file after the change, so it was restored: edit it by hand."
      else
        finding FIXED "Removed the hidden firewall rules from $file."
      fi
    fi
  done
}

review_ufw_rules() {
  local rule line p
  while IFS= read -r rule; do
    [[ -z "$rule" ]] && continue
    ufw_rule_expected "$rule" "$1" && continue
    finding WARN "Review UFW allow rule (not in critical ports): $rule"
    for p in $(grep -oE '\b[0-9]{2,5}\b' <<< "$(sed -E 's~[0-9]+(\.[0-9]+){3}(/[0-9]+)?~~g' <<< "$rule")"); do
      README_TEXT="$(readme_lines 'ports?|open|reach|listen')" readme_about "$p" && { finding WARN "Kept this rule, the README says: $README_SAYS"; continue 2; }
      [[ -n "$README_SAYS" ]] && finding WARN "The README mentions the port: $README_SAYS"
    done
    # The rule is printed as a command. Only harmless characters: it is used as one below
    if ! services_unknown && [[ "$rule" =~ ^ufw\ [A-Za-z0-9\ ./:,_\'-]+$ ]] && ask_yes_no "Delete this rule (n if your README needs it): $rule" destructive; then
      backup_ufw
      if eval "$(sed -E 's/^ufw (route )?allow/ufw \1delete allow/' <<< "$rule")" >/dev/null 2>&1; then finding FIXED "Deleted the UFW rule: $rule"; else finding WARN "Could not delete it: use 'ufw status numbered' and 'ufw delete N'."; fi
    fi
  done <<< "$(ufw show added 2>/dev/null | grep -E '^ufw (route )?allow ' || true)"
}

closed_ports() {
  # closed_ports "22/tcp 40000:40100/tcp": "PORT/PROTO PROGRAM" for everything else that listens on the network
  command -v ss >/dev/null 2>&1 || return 0
  ss -H -tulnp 2>/dev/null | awk -v ok=" $1 " '
    { a = $5; port = a; sub(/.*:/, "", port); sub(/:[0-9*]+$/, "", a)
      if (a ~ /^(127\.|\[::1\]|\[::ffff:127)/ || port !~ /^[0-9]+$/) next
      if ($1 == "udp" && (port >= 32768 || port == 67 || port == 68 || port == 546 || port == 5353 || port == 123)) next
      n = split(ok, w, " "); open = 0
      for (i = 1; i <= n; i++) { split(w[i], q, "/"); m = split(q[1], g, ":"); if ((q[2] == "" || q[2] == $1) && port + 0 >= g[1] + 0 && port + 0 <= (m > 1 ? g[2] : g[1]) + 0) open = 1 }
      if (open) next
      name = ""; if (match($0, /"[^"]+"/)) name = substr($0, RSTART + 1, RLENGTH - 2)
      print port "/" $1 " " name }' | sort -u
}

ssh_extra_ports() {
  # The README says "SSH (port 22)", and SSH also listens somewhere else
  local want port f files=() bad=0 mine="${SSH_CONNECTION:-}"
  mine="${mine##* }"   # the port of the connection this script runs through
  want="$(grep -oiE '\b(open)?sshd?\b[^.;|0-9]{0,25}\bports?[: ]+[0-9]+' <<< "$README_TEXT" | grep -oE '[0-9]+$' | sort -u)"
  [[ "$want" =~ ^[0-9]+$ ]] || return 0
  [[ " $(sshd_ports) " == *" $want/tcp "* ]] || return 0
  for port in $(sshd_ports); do
    port="${port%/tcp}"
    [[ "$port" == "$want" || "$mine" == "$port" ]] && continue
    finding HIGH "SSH also listens on port $port. The README names only port $want."
    files=()
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf /etc/systemd/system/ssh.socket /etc/systemd/system/ssh.socket.d/*.conf; do
      [[ -f "$f" ]] && grep -qiE "^[[:space:]]*(Port[[:space:]=]+|ListenAddress[[:space:]=]+.*:|ListenStream=(.*:)?)${port}[[:space:]]*(#.*)?\$" "$f" && files+=("$f")
    done
    (( ${#files[@]} > 0 )) || { finding WARN "Its line is in no file that this script knows (look with: systemctl cat ssh ssh.socket)."; continue; }
    if ask_yes_no "Take port $port away from SSH (${files[*]}), so that only port $want is left? Test a login in a second window afterwards" destructive; then
      for f in "${files[@]}"; do
        backup_file "$f"
        sed_i "s/^([[:space:]]*([Pp][Oo][Rr][Tt][[:space:]=]+|[Ll]isten[Aa]ddress[[:space:]=]+.*:|ListenStream=(.*:)?)${port}[[:space:]]*(#.*)?)\$/# DISABLED-BY-CCP: \1/" "$f"
      done
      systemctl daemon-reload >/dev/null 2>&1
      if sshd_test; then
        unit_active ssh.socket && { systemctl restart ssh.socket >/dev/null 2>&1 || bad=1; }
        if unit_active ssh; then systemctl restart ssh >/dev/null 2>&1; elif unit_active sshd; then systemctl restart sshd >/dev/null 2>&1; fi
        sleep 1
        grep -qE ":$want\$" < <(ss -tlnH | awk '{print $4}') || bad=1
      else bad=1; fi
      if (( bad == 1 )); then
        for f in "${files[@]}"; do restore_backup "$f"; done
        systemctl daemon-reload >/dev/null 2>&1; unit_active ssh.socket && systemctl restart ssh.socket >/dev/null 2>&1; systemctl restart ssh >/dev/null 2>&1
        finding WARN "SSH did not work with only port $want, so its files are as they were before."; return 1
      fi
      grep -qE ":$port\$" < <(ss -tlnH | awk '{print $4}') && EDIT_ERR=1
      command -v ufw >/dev/null 2>&1 && grep -qE "^${port}(/tcp)?[[:space:]]" < <(ufw status 2>/dev/null) && { ufw delete allow "$port/tcp"; ufw delete allow "$port"; } >/dev/null 2>&1
      finding FIXED "SSH listens only on port $want."
    fi
  done
}

sec_firewall() {
  [[ -f /etc/ssh/sshd_config ]] && ssh_extra_ports
  banner "5. UFW Firewall & Critical Port Protection"

  if ! command -v ufw >/dev/null 2>&1; then
    finding HIGH "UFW is not installed."
    if ask_yes_no "Install UFW?"; then
      ensure_pkg ufw && finding FIXED "Installed UFW."
    else
      return 0
    fi
  fi

  # Build dynamic list of ports needed by INSTALLED Critical Services
  local allow_ports="" entry kw pkgs units ports tier p installed_any sp_https=0
  { grep -qE ':443$' < <(ss -tlnH 2>/dev/null | awk '{print $4}') || grep -qiE '\bhttps\b|\b443\b|\b(ssl|tls)\b|certificate' <<< "$README_TEXT" || [[ -z "$README_TEXT" ]]; } && sp_https=1
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pkgs units ports tier <<< "$entry"
    [[ -z "$ports" ]] && continue
    if CRITICAL_SERVICES="${CRIT_NAMED:-$CRITICAL_SERVICES}" is_critical_service "${kw%% *}" \
       || { [[ " $kw " == *" web "* ]] && is_critical_service "${kw%% *}"; }; then   # the database of a web application needs no open port
      installed_any=0
      if [[ -z "$pkgs" ]]; then
        for p in $units; do
          if unit_exists "$p"; then installed_any=1; break; fi
        done
      else
        for p in $pkgs; do
          if pkg_installed "$p"; then installed_any=1; break; fi
        done
      fi
      if [[ $installed_any -eq 1 ]]; then
        if [[ "${kw%% *}" == "ssh" ]]; then
          allow_ports+=" $(sshd_ports)"
        else
          for p in $ports; do
            if [[ "$p" == 443/tcp && "$sp_https" == 0 ]]; then continue; fi
            if local_only "$p" "$kw"; then finding INFO "Port $p (${kw%% *}) stays closed: only this computer uses it."; else allow_ports+=" $p"; fi
          done
        fi
      fi
    fi
  done
  allow_ports+=" $EXTRA_PORTS"
  # Services on other ports than usual would be cut off
  local sp_name sp_port no_port="" sp_all
  sp_all="$(service_ports; container_ports)"
  while read -r sp_name sp_port; do
    [[ -n "$sp_port" && " $allow_ports " != *" $sp_port "* ]] || continue
    allow_ports+=" $sp_port"
    finding WARN "The critical service '$sp_name' also listens on port $sp_port: it stays open. If your README does not need it, remove it from the configuration of $sp_name."
  done <<< "$sp_all"
  for p in $CRIT_NAMED; do
    grep -qi "^${p//./\\.} " <<< "$sp_all" && continue
    # (its container offers no port itself: another one, a proxy, stands in front of it)
    [[ -n "$(container_for "$p")" ]] && continue
    for entry in "${SERVICE_CATALOG[@]}"; do
      IFS='|' read -r kw pkgs units ports tier <<< "$entry"
      in_list "${p,,}" "$kw $pkgs" && continue 2
    done
    [[ "${p,,}" =~ ^(phpmyadmin|wordpress|drupal|joomla|moodle|nextcloud|owncloud|roundcube|mediawiki|phpbb|dokuwiki|prestashop|magento|glpi|squirrelmail|cacti|gitea|php|cron|docker|router|vpn)$ ]] || no_port+=" $p"
  done
  [[ -n "$no_port" ]] && finding WARN "No open port is known for the critical service(s)$no_port. If other computers use them, the firewall would cut them off: give the ports with EXTRA_PORTS=\"8080/tcp\" in the config file."
  # Passive FTP: without a fixed range, every transfer uses another random port, which UFW blocks
  if is_critical_service vsftpd && [[ -f /etc/vsftpd.conf ]] && ! grep -qiE '^[[:space:]]*pasv_enable[[:space:]]*=[[:space:]]*NO' /etc/vsftpd.conf; then
    local pv_min pv_max
    pv_min="$(sed -nE 's/^pasv_min_port=([0-9]+).*/\1/p' /etc/vsftpd.conf | tail -n1)"
    pv_max="$(sed -nE 's/^pasv_max_port=([0-9]+).*/\1/p' /etc/vsftpd.conf | tail -n1)"
    if [[ -z "$pv_min" || -z "$pv_max" ]]; then
      finding WARN "vsftpd has no fixed port range for passive transfers: with a firewall, FTP logins work but listings and downloads do not."
      if ask_yes_no "Give vsftpd the passive ports 40000-40100 and let them through the firewall?"; then
        set_kv_file /etc/vsftpd.conf pasv_min_port "=" 40000
        set_kv_file /etc/vsftpd.conf pasv_max_port "=" 40100
        restart_or_rollback vsftpd /etc/vsftpd.conf && { pv_min=40000; pv_max=40100; finding FIXED "vsftpd uses the passive ports 40000-40100."; }
      fi
    fi
    [[ -n "$pv_min" && -n "$pv_max" ]] && allow_ports+=" $pv_min:$pv_max/tcp"
  fi
  # Closing SSH while somebody works through it locks them out
  local fw_risk=""
  if in_ssh; then
    allow_ports+=" $(sshd_ports)"
    finding INFO "Somebody is connected through SSH (probably you): its port stays open."
  elif ! is_critical_service ssh && { pgrep -x sshd >/dev/null 2>&1 || unit_active ssh || unit_active ssh.socket; }; then
    finding WARN "SSH is running but is not in your critical services: the firewall would close it."
    fw_risk="destructive"
  fi
  [[ -z "$CRITICAL_SERVICES" || -n "$no_port" ]] && fw_risk="destructive"
  allow_ports="$(printf '%s\n' $allow_ports | sort -u | tr '\n' ' ' | xargs 2>/dev/null || true)"

  local ufw_out ufw_active=0
  ufw_out="$(ufw status verbose 2>/dev/null || true)"
  [[ "$ufw_out" == *"Status: active"* ]] && ufw_active=1

  review_ufw_files
  if services_unknown && [[ "$MODE" != "audit" ]]; then
    [[ $ufw_active -eq 1 ]] || finding HIGH "UFW firewall is NOT active."
    finding WARN "The critical services are not known, so the firewall is not changed: it could cut them off. Give their names and run this section again."
    return
  fi

  # Always audit & fix defaults, IPv6, logging, and critical ports even if already active!
  if [[ -f /etc/default/ufw ]]; then
    if ! grep -qE '^[[:space:]]*IPV6=yes' /etc/default/ufw; then
      finding WARN "UFW IPv6 filtering is not enabled (IPV6=yes) in /etc/default/ufw."
      if ask_yes_no "Enable IPV6=yes in /etc/default/ufw?"; then
        set_kv_file /etc/default/ufw IPV6 "=" yes
        finding FIXED "Set IPV6=yes in /etc/default/ufw."
      fi
    fi
  fi

  if [[ $ufw_active -eq 0 ]]; then
    finding HIGH "UFW firewall is NOT active."
    review_ufw_rules "$allow_ports"   # stored rules take effect as soon as UFW is enabled
  elif ! grep -q 'Default: deny (incoming)' <<< "$ufw_out"; then
    finding HIGH "UFW default incoming policy is NOT deny!"
  fi

  if [[ $ufw_active -eq 0 ]] || ! grep -q 'Default: deny (incoming)' <<< "$ufw_out"; then
    local shut shut_all="" shut_words
    while read -r shut p; do
      [[ -n "$shut" ]] || continue
      shut_all+=" $shut${p:+ ($p)},"
      shut_words="${shut%/*} $p ${p%d} $(getent services "$shut" | awk '{$2 = ""; print}')"
      readme_about $(tr ' ' '\n' <<< "$shut_words" | grep -E '...|^[0-9]{2}$' | sort -u)
      [[ $? -eq 1 ]] && continue
      finding WARN "The firewall would close port $shut ($p), and the README says: $README_SAYS"
      fw_risk="destructive"
    done <<< "$(closed_ports "$allow_ports")"
    [[ -n "$shut_all" ]] && finding WARN "These programs listen now and could not be reached any more:${shut_all%,}. Add needed ports to EXTRA_PORTS in a config file."
    if ask_yes_no "Enforce UFW default deny incoming, allow outgoing, and allow critical ports (${allow_ports:-none})?" "$fw_risk"; then
      backup_ufw
      ufw default deny incoming >/dev/null 2>&1 || true
      ufw default allow outgoing >/dev/null 2>&1 || true
      for p in $allow_ports; do
        ufw allow "$p" >/dev/null 2>&1 || true
        finding INFO "Allowed port $p in UFW."
      done
      ufw logging on >/dev/null 2>&1 || true
      ufw --force enable >/dev/null 2>&1 || true
      if grep -q '^Status: active' < <(ufw status 2>/dev/null); then
        ufw_at_boot
        finding FIXED "Configured and enabled UFW."
        check_ufw_ports "$allow_ports"   # an older deny rule can still win
      else
        finding WARN "UFW is still not active: run 'ufw enable' by hand to see the error."
      fi
    fi
  else
    # Active with deny incoming — ensure logging on and check critical ports + rogue rules
    if ! grep -q '^Logging: on' <<< "$ufw_out"; then
      finding WARN "UFW logging is disabled."
      if ask_yes_no "Enable UFW logging (ufw logging on)?"; then
        backup_ufw
        ufw logging on >/dev/null 2>&1 && finding FIXED "Enabled UFW logging."
      fi
    fi
    if [[ $HAS_SYSTEMD -eq 1 ]] && unit_exists ufw.service && ! unit_enabled ufw.service; then
      finding HIGH "UFW is on now, but it will be off after a restart (ufw.service is not enabled)."
      ask_yes_no "Start UFW at boot?" && ufw_at_boot && finding FIXED "UFW starts at boot."
    fi
    if ! grep -qE '(disabled|deny|reject) \(routed\)' <<< "$ufw_out" && ! forwarding_needed; then
      finding WARN "UFW lets traffic through from one network to another (Default: allow (routed))."
      if ask_yes_no "Set UFW to deny routed traffic (n for a VPN, router or containers)?" destructive; then
        backup_ufw
        ufw default deny routed >/dev/null 2>&1 && finding FIXED "UFW denies routed traffic."
      fi
    fi
    check_ufw_ports "$allow_ports"
    # Audit rogue/unexpected allow rules
    review_ufw_rules "$allow_ports"
    finding INFO "UFW active check complete."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 6: OpenSSH Direct Hardening & Drop-In Cleanup
# -----------------------------------------------------------------------------
sshd_test() {
  install -d -m 0755 -o root -g root /run/sshd 2>/dev/null || true
  /usr/sbin/sshd -t 2>/dev/null
}

sshd_error() {
  # The message of "sshd -t" about its files (not about /run/sshd, which only exists while SSH runs)
  { sshd -t 2>&1 || unshare -m sh -c 'mount -t tmpfs tmpfs /run && mkdir -m 755 /run/sshd && exec sshd -t' 2>&1; } \
    | grep -E 'line [0-9]+|terminating' | grep -vi deprecated | sort -u | head -n4 | tr '\n' ' '
}

sshd_value() {
  # Value sshd really uses for a keyword; reads the files if "sshd -T" cannot run
  local key="${1,,}" f
  if [[ "${SSHD_T:-unavailable}" != "unavailable" ]]; then
    awk -v k="$key" '$1 == k {print tolower($2); exit}' <<< "$SSHD_T"
    return 0
  fi
  # The first value wins; drop-ins are read first (Include is at the top of the file)
  for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
    [[ -f "$f" ]] || continue
    awk -F'[ \t=]+' -v k="$key" '{sub(/^[ \t]+/, "")} tolower($1) == "match" {exit} tolower($1) == k {print tolower($2); exit}' "$f"
  done | head -n1
}

sshd_dump() {
  # The settings that SSH really uses. Without /run/sshd (SSH not started yet) sshd refuses: give it one in a private namespace
  sshd -T 2>/dev/null || unshare -m sh -c 'mount -t tmpfs tmpfs /run && mkdir -m 755 /run/sshd && exec sshd -T' 2>/dev/null
}

shared_key_files() {
  # Key files outside the home folders with a place for the user name, for example /etc/ssh/keys/%u
  local pat f
  for pat in $(awk '$1 == "authorizedkeysfile" {for (i = 2; i <= NF; i++) if ($i ~ /^\// && $i ~ /%[uU]/) print $i}' <<< "${SSHD_T:-$(sshd_dump)}"); do
    for f in ${pat//%[uU]/*}; do [[ -s "$f" ]] && echo "$f"; done
  done
}

audit_sshd() {
  # Usage: audit_sshd "Key value"...
  SSHD_T="$(sshd_dump || echo unavailable)"
  local d k v cur other="" m u err=""
  if [[ "$SSHD_T" == "unavailable" ]]; then
    err="$(sshd_error)"
    [[ -n "$err" ]] && finding CRITICAL "The SSH server configuration has an error, SSH will not start again: $err"
  fi
  for d in "$@"; do
    k="${d%% *}"; v="${d#* }"
    [[ "$k" == "Protocol" ]] && continue   # ignored by current OpenSSH
    cur="$(sshd_value "$k")"
    [[ -z "$cur" || "$cur" == "${v,,}" ]] && continue
    case "$k" in
      PermitRootLogin)
        if [[ "$cur" == "yes" ]]; then finding HIGH "SSH allows root login (PermitRootLogin yes)."; else other+=" $k=$cur"; fi ;;
      PermitEmptyPasswords|HostbasedAuthentication|PermitUserEnvironment|IgnoreRhosts|StrictModes|UsePAM)
        finding HIGH "Insecure SSH setting: $k $cur (expected $v)." ;;
      *) other+=" $k=$cur" ;;
    esac
  done
  [[ -n "$other" ]] && finding WARN "SSH settings that differ from the hardened values:$other"
  if [[ "$SSHD_T" != "unavailable" ]]; then
    m="$(awk '$1 == "authorizedkeysfile" {for (i = 2; i <= NF; i++) if ($i ~ /^\// && $i !~ /%[uhU]/) print $i}' <<< "$SSHD_T" | tr '\n' ' ')"
    [[ -n "$m" ]] && finding HIGH "SSH accepts the keys in one file for every account (AuthorizedKeysFile): $m"
    m="$(shared_key_files | tr '\n' ' ')"
    [[ -n "$m" ]] && finding HIGH "SSH also accepts keys from files outside the home folders (AuthorizedKeysFile): $m"
    m="$(awk '$1 == "authorizedkeyscommand" && tolower($2) != "none" {$1 = ""; print}' <<< "$SSHD_T")"
    [[ -n "$m" ]] && finding WARN "SSH asks a program for the allowed keys (AuthorizedKeysCommand), check it:$m"
    m="$(awk '$1 == "ciphers" || $1 == "macs" {n = split($2, a, ","); for (i = 1; i <= n; i++) if (a[i] ~ /cbc|arcfour|3des|md5/) print a[i]}' <<< "$SSHD_T" | tr '\n' ' ')"
    [[ -n "$m" ]] && finding WARN "SSH allows weak ciphers or MACs (remove the Ciphers/MACs line to get the defaults): $m"
    for u in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
      grep -qx "denyusers $u" <<< "$SSHD_T" && finding WARN "SSH refuses the authorized user '$u' (DenyUsers): check your README."
      grep -q '^allowusers ' <<< "$SSHD_T" && ! grep -qE "^allowusers ($u|\*)(@|$)" <<< "$SSHD_T" && finding INFO "SSH does not let the authorized user '$u' in (AllowUsers)."
    done
  fi
  # Options on the command line win over the file, and "sshd -T" does not show them
  m="$(sed -nE 's/^[[:space:]]*SSHD_OPTS=[\"'"'"']?([^\"'"'"'#]*).*/\1/p' /etc/default/ssh 2>/dev/null | tail -n1 | xargs)"
  if [[ "$m" =~ -[of] ]]; then
    finding HIGH "SSH is started with options that win over sshd_config (SSHD_OPTS in /etc/default/ssh): $m"
    local so_keep="" so_out="" so_arg="" so_word
    for so_word in $m; do
      if [[ -n "$so_arg" ]]; then so_word="$so_arg $so_word"; so_arg=""; elif [[ "$so_word" =~ ^-[ofpEchg]$ ]]; then so_arg="$so_word"; continue; fi
      # Where SSH listens is no weakness, and without it nobody could connect
      if [[ "$so_word" =~ ^-(o\ ?)?(Port|ListenAddress|AddressFamily)[=\ ] || "$so_word" =~ ^-(p\ ?[0-9]+|4|6|D|e)$ ]]; then so_keep+=" $so_word"; else so_out+=" $so_word"; fi
    done
    if [[ -n "$so_out" ]] && ask_yes_no "Take these options out of /etc/default/ssh and restart SSH:$so_out${so_keep:+ (these stay:$so_keep)}?" destructive; then
      set_kv_file /etc/default/ssh SSHD_OPTS "=" "\"${so_keep# }\""
      restart_or_rollback ssh /etc/default/ssh && finding FIXED "SSH starts without the options that weakened it."
    fi
  fi
  m="$(systemctl show ssh.service -p ExecStart 2>/dev/null | grep -oE 'argv\[\]=[^;]*' | grep -E ' -(o|f)' | cut -c8-)"
  [[ -n "$m" ]] && finding HIGH "The unit ssh.service starts SSH with options that win over sshd_config, look for a drop-in (systemctl cat ssh): $m"
  if [[ "$SSHD_T" != "unavailable" ]]; then
    m="$(awk '$1 == "trustedusercakeys" && $2 != "none" {print $2}' <<< "$SSHD_T")"
    [[ -n "$m" ]] && finding HIGH "SSH lets in everybody with a certificate from the keys in $m (TrustedUserCAKeys). If your README does not name it, remove the line."
    for u in $AUTHORIZED_ADMINS $AUTHORIZED_USERS; do
      for k in $(id -nG "$u" 2>/dev/null); do
        grep -qiE "^denygroups $k\$" <<< "$SSHD_T" && finding WARN "SSH refuses the authorized user '$u' (DenyGroups $k): check your README."
      done
    done
  fi
  # A Match block can override the global settings and is not edited by this script
  m="$(awk -F'[ \t=]+' '{sub(/^[ \t]+/, "")} FNR == 1 {b = 0} tolower($1) == "match" {b = 1; next} b && tolower($1) ~ /^(permitrootlogin|permitemptypasswords|x11forwarding|passwordauthentication)$/ && tolower($2) == "yes" {print FILENAME ": " $1 " " $2}' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | tr '\n' ';')"
  [[ -n "$m" ]] && finding HIGH "Match block overrides SSH hardening (edit by hand): $m"
  return 0
}

sec_ssh() {
  banner "6. OpenSSH Direct Hardening & Drop-In Cleanup"

  if ! command -v sshd >/dev/null 2>&1; then
    finding INFO "OpenSSH server is not installed."
    return 0
  fi

  local conf="/etc/ssh/sshd_config"
  [[ -f "$conf" ]] || return 0
  check_files_immutable "SSH" "$conf"

  if ! is_critical_service ssh; then
    if unit_active ssh || unit_active sshd || unit_enabled ssh || unit_enabled sshd; then
      finding WARN "SSH service is active/enabled, but NOT listed in Critical Services."
      if in_ssh; then
        finding SKIP "Not offering to turn SSH off: somebody is connected through it (probably you)."
      elif ask_yes_no "Stop and disable SSH service (ssh, sshd, ssh.socket)?" destructive; then
        stop_units ssh.socket ssh sshd
        finding FIXED "Stopped and disabled SSH."
        return 0
      fi
    fi
  fi

  # Always harden sshd_config directly (even if user kept SSH running)
  local directives=(
    "Protocol 2"
    "PermitRootLogin no"
    "PubkeyAuthentication yes"
    "PermitEmptyPasswords no"
    "HostbasedAuthentication no"
    "IgnoreRhosts yes"
    "IgnoreUserKnownHosts yes"
    "X11Forwarding no"
    "MaxAuthTries 4"
    "LoginGraceTime 60"
    "ClientAliveInterval 300"
    "ClientAliveCountMax 3"
    "PermitUserEnvironment no"
    "AllowAgentForwarding no"
    "AllowTcpForwarding no"
    "StrictModes yes"
    "LogLevel VERBOSE"
    "UsePAM yes"
    "Banner /etc/issue.net"
  )

  if readme_root_key; then
    finding WARN "root may still sign in with a key (PermitRootLogin prohibit-password), because the README says: $README_SAYS"
    directives[1]="PermitRootLogin prohibit-password"
  elif [[ -n "$README_SAYS" ]]; then
    finding INFO "The README says about root: $README_SAYS"
  fi
  # Somebody works through a tunnel, or shows windows of this computer on another one
  local ssh_opt ssh_words
  for ssh_opt in "AllowTcpForwarding|tunnel|tunnels|tunneling|tunnelling|port forwarding|forwards a port|jump host|jump server" "X11Forwarding|x11|x forwarding|graphical programs over ssh" "AllowAgentForwarding|agent forwarding"; do
    IFS='|' read -r -a ssh_words <<< "$ssh_opt"
    README_TEXT="$(readme_lines 'ssh|tunnel|forward|x11|jump')" readme_about "${ssh_words[@]:1}"
    if [[ $? -ne 1 ]]; then
      finding WARN "${ssh_words[0]} is not switched off, because the README says: $README_SAYS"
      mapfile -t directives < <(printf '%s\n' "${directives[@]}" | grep -v "^${ssh_words[0]} ")
    fi
  done
  if grep -qiE '^[[:space:]]*PasswordAuthentication[[:space:]]+yes\b' "$conf" 2>/dev/null; then
    finding INFO "PasswordAuthentication is currently 'yes' in $conf — set to 'no' ONLY if README mandates key-only SSH (after testing key login)."
  fi
  local _rk
  for _rk in /root/*.pub; do
    [[ -f "$_rk" ]] && finding INFO "Public key found in /root: $_rk — check README to see if it should be installed in a user's authorized_keys."
  done

  audit_sshd "${directives[@]}"

  # Nothing left to do after an earlier run: no question
  local ssh_todo=0 d
  for d in "${directives[@]}"; do
    grep -qxF -- "$d" "$conf" || ssh_todo=1
    [[ "$SSHD_T" != "unavailable" && "${d%% *}" != "Protocol" && "$(sshd_value "${d%% *}")" != "$(tr '[:upper:]' '[:lower:]' <<< "${d#* }")" ]] && ssh_todo=1
  done
  [[ "$SSHD_T" == "unavailable" ]] && ssh_todo=1
  if (( ssh_todo == 0 )); then
    finding INFO "SSH is already hardened."
  elif ask_yes_no "Harden /etc/ssh/sshd_config directly (${#directives[@]} directives) & clean conflicting drop-ins?"; then
    local d k v tmp_conf
    tmp_conf="$(mktemp)"
    cp -a "$conf" "$tmp_conf"
    _STAGE_QUIET=1
    for d in "${directives[@]}"; do
      k="${d%% *}"; v="${d#* }"
      set_kv_file "$tmp_conf" "$k" " " "$v" '^[[:space:]]*match[[:space:]]+'
    done
    _STAGE_QUIET=0

    install -d -m 0755 -o root -g root /run/sshd 2>/dev/null || true
    local ssh_err
    if ssh_err="$(/usr/sbin/sshd -t -f "$tmp_conf" 2>&1)"; then
      backup_file "$conf"
      cat "$tmp_conf" > "$conf" || EDIT_ERR=1
      rm -f "$tmp_conf"
    else
      rm -f "$tmp_conf"
      finding CRITICAL "The new sshd_config does not pass 'sshd -t', so /etc/ssh/sshd_config was left untouched. Repair this first: $(tail -n3 <<< "${ssh_err//$tmp_conf/$conf}" | tr '\r\n' '  ')"
      return 0
    fi

    # Comment out conflicting managed directives in sshd_config.d/*.conf
    if [[ -d /etc/ssh/sshd_config.d ]]; then
      local dropin
      for dropin in /etc/ssh/sshd_config.d/*.conf; do
        [[ -f "$dropin" ]] || continue
        for d in "${directives[@]}"; do
          k="${d%% *}"
          if grep -qiE "^[[:space:]]*${k}[[:space:]]+" "$dropin"; then
            backup_file "$dropin"
            sed_i "s|^[[:space:]]*(${k}[[:space:]]+.*)|# DISABLED-BY-CCP: \1|I" "$dropin"
          fi
        done
      done
    fi

    # Ensure legal warning banner exists
    if [[ ! -s /etc/issue.net ]] || ! grep -qi 'authorized' /etc/issue.net; then
      [[ -f /etc/issue.net ]] && backup_file /etc/issue.net || record_created_file /etc/issue.net
      cat > /etc/issue.net <<'EOF'
WARNING: Unauthorized access to this system is prohibited.
All activity may be monitored and recorded.
EOF
      chmod 644 /etc/issue.net
    fi

    if sshd_test; then
      if unit_active ssh.socket; then
        finding INFO "ssh.socket is active — changes apply on new SSH connections (run 'systemctl daemon-reload && systemctl restart ssh.socket' if Port changed)."
      else
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
      fi
      local ssh_left=""
      SSHD_T="$(sshd -T 2>/dev/null || echo unavailable)"
      if [[ "$SSHD_T" != "unavailable" ]]; then
        for d in "${directives[@]}"; do
          k="${d%% *}"; v="${d#* }"
          v="${v,,}"; [[ "$k" == "Protocol" ]] && continue
          [[ "$k $v" == "PermitRootLogin prohibit-password" && "$(sshd_value "$k")" == without-password ]] && continue      # the old name
          [[ -z "$(sshd_value "$k")" || "$(sshd_value "$k")" == "$v" ]] || ssh_left+=" $k=$(sshd_value "$k")"
        done
      fi
      if [[ -n "$ssh_left" ]]; then
        finding HIGH "Another file still overrides these SSH settings (look at the Include lines):$ssh_left"
        EDIT_ERR=1
      fi
      finding FIXED "Hardened /etc/ssh/sshd_config (validated with sshd -t)."
    else
      finding CRITICAL "sshd -t failed! Restoring backup of $conf."
      restore_backup "$conf"
    fi
  fi
}

check_hosts_deny() {
  # tcp_wrappers: SSH (Debian, Ubuntu) and some other servers read these files
  local hits
  hits="$(grep -nE '^[[:space:]]*[^#[:space:]]' /etc/hosts.deny 2>/dev/null)"
  [[ -n "$hits" ]] || return 0
  finding WARN "/etc/hosts.deny refuses connections: $(cut -d: -f2- <<< "$hits" | tr '\n' ';') Allowed in /etc/hosts.allow: $(grep -vE '^[[:space:]]*(#|$)' /etc/hosts.allow 2>/dev/null | tr '\n' ';')"
  hits="$(grep -E '^[0-9]+:[[:space:]]*(sshd|ALL)[[:space:]]*:' <<< "$hits")"
  if [[ -n "$hits" ]] && is_critical_service ssh && ! grep -qE '^[[:space:]]*(sshd|ALL)[[:space:]]*:' /etc/hosts.allow 2>/dev/null; then
    if ask_yes_no "SSH is critical, but this file blocks it. Comment out the line(s)?" destructive; then
      comment_hits /etc/hosts.deny "$hits" || EDIT_ERR=1
      finding FIXED "/etc/hosts.deny does not block SSH any more."
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 7: System Services, Sockets & Listening Ports
# -----------------------------------------------------------------------------
sec_services() {
  banner "7. System Services, Sockets & Listening Ports"

  check_hosts_deny
  finding INFO "Listening sockets (ss -tulnp):"
  ss -tulnp 2>/dev/null | sed 's/^/    /' | tee -a "$REPORT_FILE" || true

  local entry kw pkgs units ports tier u active_units bad_pkgs unknown=0
  # Without this line many services do not find their own computer at the start ("host not found in upstream localhost")
  if [[ -f /etc/hosts ]] && ! grep -qE '^[[:space:]]*127\.0\.0\.1[[:space:]]+([^#]*[[:space:]])?localhost([[:space:]]|$)' /etc/hosts; then
    finding HIGH "/etc/hosts has no line for localhost: services that look for it at the start can fail."
    if ask_yes_no "Add '127.0.0.1 localhost' to /etc/hosts?"; then
      backup_file /etc/hosts; chattr -ia /etc/hosts 2>/dev/null
      { printf '127.0.0.1\tlocalhost\n'; cat "$BACKUP_DIR/etc/hosts" 2>/dev/null || cat /etc/hosts; } > /etc/hosts.ccp-new && cat /etc/hosts.ccp-new > /etc/hosts || EDIT_ERR=1
      rm -f /etc/hosts.ccp-new
      finding FIXED "localhost has its line in /etc/hosts again."
    fi
  fi
  if services_unknown; then
    unknown=1
    finding WARN "The critical services are not known, so only services like telnet are offered for stopping. Give their names and run this section again."
  fi
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pkgs units ports tier <<< "$entry"
    active_units=""
    for u in $units; do
      if unit_active "$u" || unit_enabled "$u"; then
        active_units+=" $u"
      fi
    done

    if is_critical_service "${kw%% *}"; then
      # Ensure stopped critical services are started/enabled
      local primary="${units%% *}"
      # "bind9" is only another name of "named": systemd enables only the real one
      for u in $units; do
        [[ "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" == loaded ]] && { primary="$(systemctl show -p Id --value "$u" 2>/dev/null)"; break; }
      done
      primary="${primary:-${units%% *}}"
      if unit_exists "$primary" && ! unit_active "$primary" && ! unit_active "${primary%.service}.socket"; then
        local box; box="$(container_for "${kw%% *}")"
        if [[ -n "$box" ]]; then
          finding INFO "'${kw%% *}' runs in the container '$box', so '$primary' of the system itself stays off (both need the same port)."
          continue
        fi
        finding WARN "Critical service '$primary' is installed but NOT running!"
        if ask_yes_no "Enable and start critical service '$primary'?"; then
          local early=0; unit_enabled "$primary" && [[ "$(systemctl show -p ActiveState --value "$primary" 2>/dev/null)" == failed ]] && early=1
          systemctl unmask "$primary" >/dev/null 2>&1 || true
          systemctl reset-failed "$primary" >/dev/null 2>&1 || true
          if systemctl enable --now "$primary" 2>/dev/null; then
            started_ok "$primary" && { finding FIXED "Started $primary."; (( early == 1 )) && start_later "$primary"; }
          else
            finding WARN "Could not start $primary: see 'journalctl -u $primary'."
          fi
        fi
      elif [[ -n "$active_units" ]]; then
        finding INFO "Critical service (${kw%% *}) active:$active_units (protected)."
        # Running now, but not after a restart?
        primary="$(systemctl show -p Id --value $active_units 2>/dev/null | grep . | head -n1)"
        if [[ -n "$primary" && "$(systemctl is-enabled "$primary" 2>/dev/null)" == disabled ]] && ! unit_enabled "${primary%.service}.socket"; then
          finding WARN "Critical service '$primary' does not start at boot."
          if ask_yes_no "Start '$primary' at boot?"; then
            record_unit "$primary"
            try systemctl enable "$primary"
            finding FIXED "$primary starts at boot."
          fi
        fi
      fi
      continue
    fi

    if [[ "${kw%% *}" == "rpcbind" ]] && is_critical_service nfs && pkg_installed nfs-kernel-server; then
      finding INFO "rpcbind stays: the critical service nfs needs it."
      continue
    fi

    if [[ -n "$active_units" ]]; then
      if [[ "$tier" == "desktop" ]]; then
        finding WARN "Desktop service (${kw%% *}) enabled/active:$active_units (disable only if not needed)."
      else
        finding HIGH "Non-critical $tier service (${kw%% *}) enabled/active:$active_units"
      fi
      # Only real names: "web" or "mail" in the README can mean another program
      readme_about $(tr ' ' '\n' <<< "$kw" | grep -vxE 'web|https?|mail|smtp|sql|db|database|dns|dhcp|proxy|fileshare|print|printer|imap|pop3|named|bind|talk|salt|mc|es|elastic|puppet|ftp')
      u=$?
      [[ $u -eq 0 && "$tier" == "bad" ]] && u=2
      case $u in
        0) finding WARN "Kept$active_units, although it is not in your list of critical services. The README says: $README_SAYS"
           for u in $active_units; do
             unit_active "$u" || ! unit_enabled "$u" || [[ "$(systemctl show -p ActiveState --value "$u" 2>/dev/null)" != failed ]] && continue
             finding HIGH "'$u' should run, but it failed: $(journalctl -b -u "$u" --no-pager -o cat 2>/dev/null | grep -iE 'emerg|error|fatal|fail|not found' | head -n 1 | cut -c1-200)"
             if ask_yes_no "Start '$u' again?"; then
               systemctl reset-failed "$u" >/dev/null 2>&1
               if systemctl start "$u" >/dev/null 2>&1 && started_ok "$u"; then finding FIXED "Started $u."; start_later "$u"; else finding WARN "Could not start $u: see 'journalctl -u $u'."; fi
             fi
           done
           continue ;;
        2) finding WARN "The README mentions it: $README_SAYS" ;;
      esac
      if [[ $unknown -eq 0 || "$tier" == "bad" ]] && ask_yes_no "Stop and disable:$active_units ?" destructive; then
        stop_units $active_units
        finding FIXED "Stopped and disabled:$active_units"
      elif [[ "$MODE" != audit && ( $unknown -eq 0 || "$tier" == "bad" ) ]]; then
        # Whoever keeps the service running needs its package
        finding INFO "The package stays too, because the service stays:$active_units"
        continue
      fi
    fi

    # Offer package purge for non-critical 'bad' OR 'situational' services if installed
    if [[ "$tier" == "bad" || "$tier" == "situational" ]]; then
      bad_pkgs=""
      for u in $pkgs; do
        pkg_installed "$u" && bad_pkgs+=" $u"
      done
      if [[ -n "$bad_pkgs" ]]; then
        finding HIGH "Non-critical $tier service package(s) installed:$bad_pkgs"
        keep_by_readme $(tr ' ' '\n' <<< "$kw $bad_pkgs" | grep -vxE 'web|https?|mail|smtp|sql|db|database|dns|dhcp|proxy|fileshare|print|printer|imap|pop3|named|bind|talk|salt|mc|es|elastic|puppet|ftp') && continue
        if [[ $unknown -eq 0 || "$tier" == "bad" ]] && ask_yes_no "Safely purge:$bad_pkgs ?" destructive; then
          remove_packages $bad_pkgs
        fi
      fi
    fi
  done

  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    printf '\n  Running systemd services:\n' >> "$REPORT_FILE"
    systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | sed 's/^/    /' >> "$REPORT_FILE" || true
  fi
}

# -----------------------------------------------------------------------------
# SECTION 8: Critical Service Hardening
# -----------------------------------------------------------------------------
readme_remote() {
  # Does the README say that other computers use this service? "analysis of our network" does not
  local w line
  for w in "$@"; do
    line="$(grep -iwF -- "$w" <<< "$README_TEXT" | grep -iE '\b(other|remote|external|all) (computer|machine|server|host|client|system|site|office)s?\b|\bremote(ly)?\b|\b(from|over|across|via) (the|our|other|any|every) (network|lan|internet|computers|servers|office)|\bclients? (connect|use|send)|\b(must|should|has to|have to|needs? to) be reachable' | head -n 1)"
    [[ -n "$line" ]] && ! grep -qiE '\b(this|the same) (computer|machine|server) only|only (from|on|by) (this|the same)|\bnot\b[^.]*(remote|network|other)' <<< "$line" && { README_SAYS="$line"; finding WARN "Other computers use '$w', the README says: $line"; return 0; }
  done
  return 1
}

readme_wants_list() {
  # readme_wants_list /downloads/ : does the README want visitors to see the list of files there?
  local w="${1%/}" line re='\b(list(ing)?s?|index|browse|browsing|director(y|ies)|downloads?|download list|files)\b'
  w="${w##*/}"
  while IFS= read -r line; do
    [[ -n "$line" ]] && grep -qiE "$re" <<< "$line" || continue
    grep -qiE '\b(no|not|never|without|disable[sd]?|forbid(den)?|must not)\b[^.]*\b(list|index|brows|director)' <<< "$line" && continue
    README_SAYS="$line"; return 0
  done < <(if [[ -n "$w" ]]; then grep -iwF -- "$w" <<< "$README_TEXT" | grep -iE '\b(list|listing|index|brows)'; else grep -iE '\b(directory|file|folder) (list|listing|index)|\blists? of (the )?(files|downloads)|browse (the )?(files|folders|downloads)' <<< "$README_TEXT"; fi)
  return 1
}

smb_wants_guests() {
  # Does the README give guests this share? "It runs the public catalogue, shares the herbarium scans, ..." does not: the word
  # has to stand in the same part of the sentence as the share, or the sentence has to speak of guests or of people without an account
  local line part
  while IFS= read -r line; do
    grep -qviE "$3" < <(grep -iE "$2" <<< "$line") || continue
    grep -qiE '\bguests?\b|no account|without (an )?account|anonymous' <<< "$line" && return 0
    while IFS= read -r part; do grep -qiE "$2" <<< "$part" && return 0; done < <(tr ',;:' '\n' <<< "$line" | grep -iwF -- "$1")
  done < <(grep -iwF -- "$1" <<< "$README_TEXT")
  return 1
}

smb_guest_shares() {
  awk '/^[ \t]*\[/ {h = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", h)} tolower($0) ~ /^[ \t]*(guest ok|public)[ \t]*=[ \t]*(yes|true|1)/ && tolower(h) != "global" {print h}' "$1" | sort -u
}

container_ok() {
  # Do these containers still run, and stay up, and answer their own health check?
  local c i st=""
  for i in $(seq 25); do
    st=""
    for c in "$@"; do st+=" $(docker inspect -f 'run={{.State.Running}},loop={{.State.Restarting}},health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$c" 2>/dev/null || echo run=false)"; done
    [[ "$st" != *run=false* && "$st" != *loop=true* && "$st" != *health=starting* ]] && (( i >= 4 )) && break
    [[ "$st" == *run=false* ]] && (( i >= 6 )) && break
    sleep 2
  done
  [[ "$st" != *run=false* && "$st" != *loop=true* && "$st" != *health=unhealthy* ]]
}

compose_replace() {
  # compose_replace FOLDER FILE OLD_COPY SERVICE CONTAINER...: containers with the present settings take the place of the old ones.
  # The old ones are only stopped until a new one has shown that it runs: a new container from the same image does not always
  # start (a damaged image, a file that was only repaired in the old container), and a deleted one cannot be brought back
  local d="$1" f="$2" old="$3" s="$4" try="ccp-try-$$" new
  shift 4
  WHY=""
  # What did not run before has nothing to lose
  if [[ "$(docker inspect -f '{{.State.Status}}' "$@" 2>/dev/null | sort -u)" != running ]]; then
    (cd "$d" && timeout 170 docker compose -f "$f" up -d --no-deps --pull never "$s") >/dev/null 2>&1 </dev/null
    container_ok "$@" || finding WARN "The container(s) $* did not run before either: see 'docker logs $1'."
    return 0
  fi
  timeout 120 docker stop -t 30 "$@" >/dev/null 2>&1 </dev/null
  if compose_try "$d" "$f" "$s" "$try"; then
    if WHY="$(cd "$d" && timeout 170 docker compose -f "$f" up -d --no-deps --pull never "$s" 2>&1 </dev/null)" && container_ok "$@"; then WHY=""; return 0; fi
    # (this should not happen after the trial: the best that is left are the old settings)
    cat "$old" > "$f"; (cd "$d" && timeout 170 docker compose -f "$f" up -d --no-deps --pull never "$s") >/dev/null 2>&1 </dev/null
  else
    new="$WHY"; cat "$old" > "$f"
    if ! compose_try "$d" "$f" "$s" "$try"; then new="no new container of it starts, also not with the old settings, so its image is damaged; load it again with 'docker compose pull $s' and 'docker compose up -d $s'. Its message: $new"; fi
    WHY="$new"
    timeout 60 docker start "$@" >/dev/null 2>&1 </dev/null
  fi
  container_ok "$@" || finding CRITICAL "The container(s) $* ran before and do not run now: see 'docker logs $1'. Repair this first, it can cost points."
  return 1
}

compose_try() {
  # compose_try FOLDER FILE SERVICE NAME: does a new container of this service start? It gets no ports and is deleted again. $WHY: its message
  local rc=0
  if WHY="$(cd "$1" && timeout 170 docker compose -f "$2" run -d -T --no-deps --name "$4" "$3" 2>&1 </dev/null)" && container_ok "$4"; then WHY=""
  else
    rc=1; grep -qiE 'error|denied|cannot|fail' <<< "$WHY" || WHY="$(timeout 10 docker logs --tail 2 "$4" 2>&1)"
    WHY="$(tail -n 2 <<< "$WHY" | awk '!s[$0]++' | tr '\n' ' ' | tr -s ' ' | sed 's/ $//' | cut -c1-200)"
  fi
  timeout 90 docker stop -t 30 "$4" >/dev/null 2>&1 </dev/null     # a database must be able to close its files
  timeout 60 docker rm -fv "$4" >/dev/null 2>&1 </dev/null
  return "$rc"
}

container_weak_lines() {
  # container_weak_lines FILE: settings that nobody ships like this, as "N<TAB>new line". By the name of the file and what is in it
  local f="$1" n l new kind=""
  case "${f##*/}" in
    main.cf|extra.cf) kind=postfix ;; dovecot.conf|10-*.conf|extra.conf) grep -qE '^[[:space:]]*(protocols|ssl_cert|disable_plaintext_auth|mail_location|auth_mechanisms|ssl_min_protocol)' "$f" && kind=dovecot ;;
    *.ini|pools.conf|www.conf) grep -qiE '^[[:space:]]*(php_admin_(value|flag)|expose_php|display_errors|allow_url|memory_limit|upload_max|disable_functions|\[PHP\])' "$f" && kind=php ;;
    my.cnf|mysqld.cnf|50-server.cnf) kind=mysql ;; redis.conf) kind=redis ;; sshd_config) kind=ssh ;; sogo.conf) kind=sogo ;;
  esac
  [[ -z "$kind" && "$f" == *.cnf ]] && grep -qE '^\[(mysqld|mariadb|server)' "$f" && kind=mysql
  [[ -z "$kind" ]] && grep -qE '^[[:space:]]*(server|http|location|listen|server_name|server_tokens|ssl_protocols|autoindex)\b[^=]*[;{]' "$f" && kind=nginx
  [[ -n "$kind" ]] || return 0
  # Dovecot: whoever may write to these sockets can log in as everybody. The account that the mail programs of this file
  # run as (vmail) must still reach them, or no mail is delivered any more; root always can
  [[ "$kind" == dovecot ]] && awk '
    /^[ \t]*#/ { next }
    { l[NR] = $0 }
    /^[ \t]*user[ \t]*=[ \t]*[A-Za-z_]/ { u = $0; sub(/.*=[ \t]*/, "", u); sub(/[ \t].*/, "", u); if (u != "root" && u !~ /^\$/) { c[u]++; if (c[u] > c[best]) best = u } }
    END {
      for (i = 1; i <= NR; i++) {
        if (l[i] ~ /unix_listener[ \t]+[^{]*auth-(master|userdb|worker)[ \t]*\{/) { on = 1; m = 0; ul = 0; continue }
        if (on && l[i] ~ /^[ \t]*mode[ \t]*=[ \t]*0?[0-7]?[0-7][2367][ \t]*$/) m = i
        if (on && l[i] ~ /^[ \t]*user[ \t]*=[ \t]*root[ \t]*$/) ul = i
        if (on && l[i] ~ /\}/) {
          if (m) { x = l[m]; sub(/=.*/, "= 0600", x); o[m] = x; if (ul && best != "") { x = l[ul]; sub(/=.*/, "= " best, x); o[ul] = x } }
          on = 0
        }
      }
      for (i = 1; i <= NR; i++) if (i in o) print i "\t" o[i]
    }' "$f"
  n=0
  local private="" re='^[[:space:]]*remote[[:space:]]+(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1|f[cd][0-9a-f]{2}:)[^{]*\{'
  while IFS= read -r l || [[ -n "$l" ]]; do
    n=$((n + 1)); new=""
    [[ "$l" =~ ^[[:space:]]*([#\;]|$) ]] && continue
    if [[ "$kind" == dovecot ]]; then
      # "remote 127.0.0.1 { disable_plaintext_auth = no }": the web mail of the same computer logs in like this (Mailcow ships it)
      [[ "$l" =~ $re ]] && private=1
      if [[ -n "$private" ]]; then [[ "$l" == *"}"* ]] && private=""; [[ "$l" == *disable_plaintext_auth* ]] && continue; fi
    fi
    case "$kind" in
      php) new="$(sed -nE 's/^([[:space:]]*(php_admin_(flag|value)\[)?(expose_php|display_errors|display_startup_errors|allow_url_include)\]?[[:space:]]*=[[:space:]]*)"?(on|1|true|yes|stdout)"?[[:space:]]*$/\1Off/Ip' <<< "$l")" ;;
      postfix) new="$(sed -nE 's/^([[:space:]]*disable_vrfy_command[[:space:]]*=[[:space:]]*)no\b.*/\1yes/p; s/^([[:space:]]*smtpd_helo_required[[:space:]]*=[[:space:]]*)no\b.*/\1yes/p; s/^([[:space:]]*(smtpd?|lmtp)_tls_(mandatory_)?protocols[[:space:]]*=[[:space:]]*).*(\bSSLv[23]|\bTLSv1(\.1)?)\b.*/&/p' <<< "$l")"
               # A greeting that tells everybody the program and its version
               [[ -z "$new" && "$l" =~ ^[[:space:]]*smtpd_banner[[:space:]]*=.*([0-9]\.[0-9]|mail_version|mail_name|Postfix) ]] && new="smtpd_banner = \$myhostname ESMTP"
               if [[ "$new" == "$l" ]]; then grep -qE '(^|[^!A-Za-z])(SSLv[23]|TLSv1(\.1)?)([^.0-9]|$)' <<< "${l#*=}" && new="${l%%=*}= !SSLv2, !SSLv3, !TLSv1, !TLSv1.1" || new=""; fi ;;
      dovecot) new="$(sed -nE 's/^([[:space:]]*disable_plaintext_auth[[:space:]]*=[[:space:]]*)no\b.*/\1yes/p; s/^([[:space:]]*ssl_min_protocol[[:space:]]*=[[:space:]]*)(SSLv[23]|TLSv1|TLSv1\.1|ANY)[[:space:]]*$/\1TLSv1.2/p; s/^([[:space:]]*auth_(debug|verbose)_passwords[[:space:]]*=[[:space:]]*)(yes|plain)\b.*/\1no/p; s/^([[:space:]]*auth_mechanisms[[:space:]]*=.*)[[:space:]]anonymous\b(.*)/\1\2/p' <<< "$l")" ;;
      sogo) new="$(sed -nE 's#^([[:space:]]*)((ImapDebugEnabled|LDAPDebugEnabled|MySQL4DebugEnabled|PGDebugEnabled|SOGoDebugRequests|SoDebugBaseURL|SOGoEASDebugEnabled|SOGoUIxDebugEnabled)[[:space:]]*=[[:space:]]*YES;.*)#\1//\2#p' <<< "$l")" ;;
      mysql) new="$(sed -nE 's/^([[:space:]]*general[-_]log[[:space:]]*=[[:space:]]*)(1|on|true)[[:space:]]*$/\10/Ip; t; s/^([[:space:]]*(loose[-_])?local[-_]infile[[:space:]]*=[[:space:]]*)(1|on|true)[[:space:]]*$/\10/Ip; t; s/^([[:space:]]*(skip[-_]grant[-_]tables|(loose[-_])?local[-_]infile[[:space:]]*=[[:space:]]*(1|on|true)|allow[-_]suspicious[-_]udfs|old[-_]passwords[[:space:]]*=[[:space:]]*1|secure[-_]auth[[:space:]]*=[[:space:]]*(0|off)).*)$/# DISABLED-BY-CCP: \1/Ip' <<< "$l")" ;;
      nginx) new="$(sed -nE 's/^([^#]*\bserver_tokens[[:space:]]+)on[[:space:]]*;/\1off;/p; s/^([^#]*\bssl_protocols[[:space:]]+)[^;]*(SSLv|TLSv1[[:space:];]|TLSv1\.1)[^;]*;/\1TLSv1.2 TLSv1.3;/p' <<< "$l")"
             if [[ -z "$new" && "$l" =~ autoindex[[:space:]]+on[[:space:]]*\; ]] && ! readme_wants_list /; then new="${l/autoindex*on*;/autoindex off;}"; fi ;;
      ssh) new="$(sed -nE 's/^([[:space:]]*(PermitRootLogin|PermitEmptyPasswords)[[:space:]]+)yes\b.*/\1no/Ip' <<< "$l")" ;;
    esac
    [[ -n "$new" && "$new" != "$l" ]] && printf '%s\t%s\n' "$n" "$new"
  done < "$f"
}

compose_edit() {
  # compose_edit FILE list|services|edit [SERVICE]: settings of a compose file that give a container the whole computer
  python3 - "$@" <<'PYEOF'
import re, sys
path, mode = sys.argv[1:3]
only = sys.argv[3] if len(sys.argv) > 3 else None
lines = open(path, encoding='utf-8', errors='surrogateescape').read().split('\n')
out, hits, key, keyline = [], [], '', -1
items = {}
inside, depth, service, image, found = False, None, '', {}, []
# These manage other containers or the network of the computer and do not work without such rights
need = re.compile(r'(portainer|traefik|watchtower|ofelia|dockerapi|docker-?gen|nginx-proxy|cadvisor|dozzle|diun|autoheal|socket-?proxy|gitlab-runner|act_runner|netfilter|fail2ban|crowdsec|wireguard|openvpn|tailscale|netdata|yacht|dockge)', re.I)
for l in lines:
    m = re.match(r'^(\s*)([A-Za-z0-9._-]+):\s*(\S*)', l)
    if re.match(r'^\S', l) and not l.startswith('#'): inside, depth = l.startswith('services:'), None
    elif inside and m:
        if depth is None: depth = len(m.group(1))
        if len(m.group(1)) == depth: service = m.group(2)
        elif m.group(2) == 'image' and service not in image: image[service] = m.group(3).strip('"\'')
inside, depth, service = False, None, ''
for i, l in enumerate(lines):
    s = l.split(' #')[0].rstrip()
    m = re.match(r'^(\s*)([A-Za-z0-9._-]+):', l)
    if re.match(r'^\S', l) and not l.startswith('#'): inside, depth, service = l.startswith('services:'), None, ''
    elif inside and m:
        if depth is None: depth = len(m.group(1))
        if len(m.group(1)) == depth: service = m.group(2)
    if not service or (only is not None and service != only) or need.search(service) or need.search(image.get(service, '')):
        out.append(l); key = ''; continue
    m = re.match(r'^\s*([A-Za-z_-]+):\s*$', s)
    if m:
        key, keyline = m.group(1), i
    elif s.strip() and not s.strip().startswith(('-', '#')):
        key = ''
    new = l
    if re.match(r'^\s*privileged:\s*["\']?(true|yes)["\']?$', s):
        new = re.sub(r'(privileged:\s*).*', r'\1false', l)
    elif re.match(r'^\s*(pid|ipc):\s*["\']?host["\']?$', s):
        new = re.sub(r'^(\s*)', r'\1# DISABLED-BY-CCP: ', l, count=1)
    elif s.strip().startswith('-') and key in ('volumes', 'cap_add', 'security_opt', 'devices'):
        v = s.strip()[1:].strip().strip('"\'')
        items.setdefault(keyline, [0, 0]); items[keyline][0] += 1
        if (key == 'volumes' and re.match(r'^(/|/etc/?|/root/?|/boot/?|/(var/)?run/docker\.sock):', v)) or \
           (key == 'cap_add' and re.match(r'^(CAP_)?(ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO)$', v)) or \
           (key == 'security_opt' and re.search(r'(seccomp|apparmor)[:=]unconfined', v)):
            new = re.sub(r'^(\s*)', r'\1# DISABLED-BY-CCP: ', l, count=1); items[keyline][1] += 1
    if new != l:
        hits.append((i + 1, l.strip()))
        if service not in found: found.append(service)
    out.append(new)
for k, (n, gone) in items.items():      # a list without entries is an error
    if n == gone and gone:
        out[k] = re.sub(r'^(\s*)', r'\1# DISABLED-BY-CCP: ', out[k], count=1)
if mode == 'list':
    print('\n'.join('%d: %s' % h for h in hits))
elif mode == 'services':
    print('\n'.join(found))
elif hits:
    open(path, 'w', encoding='utf-8', errors='surrogateescape').write('\n'.join(out))
PYEOF
}

check_compose_files() {
  local f hits running c svc good bad names=()
  while IFS= read -r f; do
    [[ -f "$f" && ! "$f" =~ $SCORING_REGEX ]] || continue
    hits="$(compose_edit "$f" list 2>/dev/null)"
    [[ -n "$hits" ]] || continue
    finding HIGH "$f gives a container the rights of this computer's root: $(tr '\n' ';' <<< "$hits" | cut -c1-300)"
    readme_about "$f" "$(basename "$(dirname "$f")")"; [[ -n "$README_SAYS" ]] && finding WARN "The README says: $README_SAYS"
    if ask_yes_no "Take these lines out of $f (backed up first; n if the README or the program needs them, for example Portainer or Traefik)?" destructive; then
      backup_file "$f"
      # One service after the other: one that does not start without its rights must not keep the others from being repaired
      good=""; bad=""
      while IFS= read -r svc; do
        [[ -n "$svc" ]] || continue
        cat "$f" > "$WORK_DIR/.compose"
        compose_edit "$f" edit "$svc" || EDIT_ERR=1
        command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 || { good+=" $svc"; continue; }
        names=(); running="$(cd "$(dirname "$f")" && timeout 20 docker compose -f "$f" ps -q "$svc" 2>/dev/null)"
        while IFS= read -r c; do [[ -n "$c" ]] && names+=("$(docker inspect -f '{{.Name}}' "$c" 2>/dev/null | tr -d /)"); done <<< "$running"
        if ! (cd "$(dirname "$f")" && timeout 20 docker compose -f "$f" config -q) >/dev/null 2>&1; then
          cat "$WORK_DIR/.compose" > "$f"; bad+=" $svc"
        elif (( ${#names[@]} == 0 )); then good+=" $svc"
        elif compose_replace "$(dirname "$f")" "$f" "$WORK_DIR/.compose" "$svc" "${names[@]}"; then good+=" $svc"
        else bad+=" $svc ($WHY)"
        fi
      done <<< "$(compose_edit "$f" services 2>/dev/null)"
      rm -f "$WORK_DIR/.compose"
      [[ -n "$good" ]] && finding FIXED "These services of $f have no such rights any more:$good"
      [[ -n "$bad" ]] && finding WARN "These services of $f keep their rights and run as before, because a new container did not start:$bad"
    fi
  done < <(find /opt /srv /home /root /var/www /etc -xdev -maxdepth 6 \( -name node_modules -o -name .cache -o -name containerd -o -path "$WORK_DIR" \) -prune -o -type f \( -iname 'docker-compose*.y*ml' -o -iname 'compose*.y*ml' \) -size -200k -print 2>/dev/null | head -n 20)
}

check_env_files() {
  # .env holds passwords and tokens. Its program must still be able to read it
  local f dir grp u pid
  while IFS= read -r f; do
    [[ -f "$f" ]] || continue
    grep -qiE '^[[:space:]]*(export[[:space:]]+)?[A-Z0-9_]*(PASS|SECRET|TOKEN|KEY|PWD|DATABASE_URL)[A-Z0-9_]*=.+' "$f" || continue
    finding HIGH "Everybody on this computer can read the secrets in $f ($(stat -c '%a %U:%G' "$f"))."
    keep_by_readme "$f" && continue
    dir="$(dirname "$f")"; grp=""
    while IFS= read -r u; do [[ -n "$u" && "$u" != root && "$u" != "$(stat -c %U "$f")" ]] && grp="$(id -gn "$u" 2>/dev/null)"; done < <(grep -lsF "$dir" /etc/systemd/system/*.service /usr/lib/systemd/system/*.service | xargs -r -d'\n' sed -nE 's/^User=(.+)$/\1/p' | sort -u)
    if [[ -z "$grp" ]]; then
      for pid in /proc/[0-9]*; do
        [[ "$(readlink "$pid/cwd" 2>/dev/null)/" == "$dir/"* ]] || continue
        u="$(stat -c %U "$pid" 2>/dev/null)"; [[ "$u" != root && "$u" != UNKNOWN && "$u" != "$(stat -c %U "$f")" ]] && grp="$(id -gn "$u" 2>/dev/null)"
      done
    fi
    [[ -z "$grp" ]] && in_web_folder "$f" && getent group www-data >/dev/null && grp=www-data
    if ask_yes_no "Let only its owner${grp:+ and the group $grp} read it?" destructive; then
      backup_file "$f"
      if [[ -n "$grp" ]]; then try chgrp "$grp" "$f"; try chmod u=rw,g=r,o= "$f"; else try chmod o= "$f"; fi
      finding FIXED "Other accounts cannot read $f any more."
    fi
  done < <(find /opt /srv /var/www /home -xdev -maxdepth 7 -name node_modules -prune -o -type f \( -name .env -o -name '.env.*' \) ! -name '*example*' ! -name '*sample*' ! -name '*template*' -perm -o=r -print 2>/dev/null | head -n 20)
}

in_web_folder() {
  local d
  while IFS= read -r d; do [[ -n "$d" && "$1" == "$d"/* ]] && return 0; done < <(web_roots)
  return 1
}

check_bad_images() {
  # Containers and images whose only purpose is attack, practice of attacks, or mining
  local re='(p0wny|b374k|webshell|web-shell|reverse-?shell|metasploit|kali-?linux|kali-rolling|parrotsec|vulnerables/|dvwa|webgoat|juice-shop|mutillidae|xmrig|minerd|monero|crypto-?miner|nicehash)' img id boxes
  command -v docker >/dev/null 2>&1 || return 0
  while read -r img id; do
    [[ -n "$id" ]] || continue
    boxes="$(timeout 15 docker ps -a --format '{{.Names}} {{.Image}}' 2>/dev/null | awk -v i="$img" -v d="$id" '$2 == i || $2 == d || $2 ":latest" == i {print $1}' | xargs)"
    finding CRITICAL "The Docker image $img is a tool for attacks or mining${boxes:+ (containers: $boxes)}."
    keep_by_readme "$img" "${img%%:*}" && continue
    if ask_yes_no "Delete this image${boxes:+ and its container(s) $boxes} (cannot be undone; answer the forensics questions first)?" destructive; then
      # shellcheck disable=SC2086
      [[ -n "$boxes" ]] && { timeout 60 docker rm -f $boxes >/dev/null 2>&1 || EDIT_ERR=1; }
      timeout 60 docker rmi -f "$id" >/dev/null 2>&1 || EDIT_ERR=1
      finding FIXED "Deleted $img."
    fi
  done < <(timeout 15 docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null | grep -iE "$re")
}

check_git_folders() {
  # A program that was fetched with git shows what was changed since: compare it by hand. Nothing is changed here
  local g d files f
  command -v git >/dev/null 2>&1 || return 0
  while IFS= read -r g; do
    d="${g%/.git}"
    [[ "$d" =~ $SCORING_REGEX ]] && continue
    # git can run commands that stand in the settings of the folder
    if grep -qiE '^[[:space:]]*(fsmonitor|external|textconv|clean|smudge|process|pager|sshcommand|hookspath|editor)[[:space:]]*=' "$g/config" 2>/dev/null; then
      finding HIGH "The git settings of $d start a program, so git is not used there: $(grep -iE '^[[:space:]]*(fsmonitor|external|textconv|clean|smudge|process|pager|sshcommand|hookspath|editor)[[:space:]]*=' "$g/config" | xargs -d'\n' | cut -c1-200)"
      continue
    fi
    files="$(timeout 30 git -c safe.directory='*' -c core.fsmonitor=false -C "$d" diff --no-ext-diff --no-textconv --name-status 2>/dev/null | head -n 25)"
    [[ -n "$files" ]] || continue
    finding WARN "$(grep -c . <<< "$files") file(s) of $d are not as its makers wrote them (git). Compare each change with your README; put one back with: git -C $d checkout -- FILE"
    while IFS=$'\t' read -r _ f; do
      printf '    %s\n' "$f"
      [[ "$f" =~ \.(pem|key|crt|png|jpg|gif|ico|lock)$ ]] || timeout 20 git -c safe.directory='*' -c core.fsmonitor=false -C "$d" diff --no-ext-diff --no-textconv -U0 -- "$f" 2>/dev/null | grep -aE '^[-+][^-+]' | grep -vE '^[-+][[:space:]]*(#|;|$)' | head -n 8 | cut -c1-140 | sed 's/^/        /'
    done <<< "$files" | tee -a "$REPORT_FILE"
  done < <(find /opt /srv /var/www /usr/local /home /root -xdev -maxdepth 4 \( -name node_modules -o -name .cache -o -path "$WORK_DIR" \) -prune -o -type d -name .git -print 2>/dev/null | head -n 10)
}

sec_containers() {
  check_git_folders     # first: it shows what others changed, not this script
  check_bad_images
  check_compose_files
  check_env_files
  # Services that live in containers: their settings lie in folders of this computer that are mounted into the container
  command -v docker >/dev/null 2>&1 && docker ps -q >/dev/null 2>&1 || return 0
  local names=() c f src line n new hits files="" compose proj port what before
  mapfile -t names < <(docker ps --format '{{.Names}}')
  (( ${#names[@]} > 0 )) || return 0
  finding INFO "${#names[@]} container(s) run here. This script changes only their settings files on this computer, never anything inside of a container."
  for c in "${names[@]}"; do
    [[ "$(docker inspect -f '{{.HostConfig.Privileged}}' "$c" 2>/dev/null)" == true ]] && finding HIGH "The container '$c' is privileged: whoever is in it has the whole computer. If your README does not need that, take 'privileged: true' out of its compose file."
    while IFS='|' read -r src new n; do
      case "$src" in
        /var/run/docker.sock|/run/docker.sock) finding WARN "The container '$c' may use Docker itself (docker.sock, writable: $n), which is as much as root. Some programs need it: read the README." ;;
        /|/etc|/root|/home|/boot|/usr|/var) finding HIGH "The container '$c' sees the folder $src of this computer (as $new, writable: $n)." ;;
      esac
    done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}|{{.Destination}}|{{.RW}}{{"\n"}}{{end}}{{end}}' "$c" 2>/dev/null)
    # A database that the whole network can reach
    while read -r port n; do
      [[ "$port" =~ ^(3306|5432|6379|27017|9200|11211|1433)/tcp$ && "$n" =~ ^(0\.0\.0\.0|::|):[0-9]+$ ]] || continue
      finding HIGH "The database in the container '$c' (port ${port%/*}) can be reached from the network ($n)."
      readme_remote "$c" "${port%/*}" && continue
      compose="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$c" 2>/dev/null | cut -d, -f1)"; proj="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$c" 2>/dev/null)"
      what="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c" 2>/dev/null)"
      [[ -f "$compose" && -n "$what" ]] || { finding WARN "Publish it for this computer only: -p 127.0.0.1:${n##*:}:${port%/*}"; continue; }
      hits="$(grep -nE "^[[:space:]]*-[[:space:]]*[\"']?(0\.0\.0\.0:)?${n##*:}:${port%/*}(/tcp)?[\"']?[[:space:]]*(#.*)?\$" "$compose" | cut -d: -f1)"
      [[ -n "$hits" && "$hits" != *$'\n'* ]] || { finding WARN "Write 127.0.0.1: in front of this port in $compose, then: docker compose up -d"; continue; }
      if ask_yes_no "Let only this computer and the other containers reach it (127.0.0.1:${n##*:} in $compose; n if other computers use it)?" destructive; then
        backup_file "$compose"; cat "$compose" > "$WORK_DIR/.compose"
        sed_i "${hits}s/(-[[:space:]]*[\"']?)(0\\.0\\.0\\.0:)?(${n##*:}:${port%/*})/\\1127.0.0.1:\\3/" "$compose"
        if compose_replace "${proj:-$(dirname "$compose")}" "$compose" "$WORK_DIR/.compose" "$what" "$c"; then
          finding FIXED "Port ${n##*:} of '$c' is only open for this computer."
        else finding WARN "'$c' runs as before, and $compose is as it was: a new container did not start ($WHY)."; fi
        rm -f "$WORK_DIR/.compose"
      fi
    done < <(docker inspect -f '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{$p}} {{.HostIp}}:{{.HostPort}}{{"\n"}}{{end}}{{end}}' "$c" 2>/dev/null | sort -u | awk '!s[$1]++')
    # Weak settings in its files
    files=""
    while IFS= read -r src; do
      [[ -n "$src" && ! "$src" =~ ^/(|proc|sys|dev|run|var/run|etc|usr|lib|bin|sbin|boot|root|home|var|tmp)(/?$|/run/) && ! "$src" =~ $SCORING_REGEX ]] || continue
      if [[ -f "$src" ]]; then files+="$src"$'\n'
      elif [[ -d "$src" ]]; then files+="$(find "$src" -maxdepth 4 -type f -size -200k \( -name '*.conf' -o -name '*.cnf' -o -name '*.cf' -o -name '*.ini' -o -name sshd_config \) 2>/dev/null | head -n 80)"$'\n'; fi
    done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}{{"\n"}}{{end}}{{end}}' "$c" 2>/dev/null)
    before=()
    while IFS= read -r f; do
      [[ -f "$f" ]] || continue
      hits="$(container_weak_lines "$f")"
      [[ -n "$hits" ]] || continue
      finding HIGH "Weak settings for the container '$c' in $f: $(while IFS=$'\t' read -r n new; do sed -n "${n}p" "$f" | sed 's/^[[:space:]]*//'; done <<< "$hits" | xargs -d'\n' | cut -c1-300)"
      readme_about "$f"; [[ $? -eq 0 && $README_STRONG -eq 1 ]] && { finding WARN "Kept, the README says: $README_SAYS"; continue; }
      if ask_yes_no "Set them to: $(cut -f2- <<< "$hits" | sed 's/^[[:space:]]*//' | xargs -d'\n' | cut -c1-200)?" destructive; then
        backup_file "$f"
        while IFS=$'\t' read -r n new; do N="$n" L="$new" awk 'NR == ENVIRON["N"] {print ENVIRON["L"]; next} {print}' "$f" > "$WORK_DIR/.cl" && cat "$WORK_DIR/.cl" > "$f" || EDIT_ERR=1; done <<< "$hits"
        rm -f "$WORK_DIR/.cl"; before+=("$f")
      fi
    done <<< "$(sort -u <<< "$files" | grep .)"
    if (( ${#before[@]} > 0 )); then
      docker restart -t 20 "$c" >/dev/null 2>&1 </dev/null
      if container_ok "$c"; then finding FIXED "'$c' runs with the safer settings (${before[*]})."
      else
        for f in "${before[@]}"; do restore_backup "$f"; done
        docker restart -t 20 "$c" >/dev/null 2>&1 </dev/null
        finding WARN "'$c' did not start with the safer settings, so these files are as they were before: ${before[*]}"
      fi
    fi
  done
}

sec_apps() {
  banner "8. Critical Service Hardening"

  # Apache2
  if is_critical_service apache2 && [[ -d /etc/apache2 ]]; then
    local ap_hits
    ap_hits="$(grep -RhiE '^[[:space:]]*(ServerTokens[[:space:]]+(Full|OS|Minor|Major|Min)|ServerSignature[[:space:]]+On|TraceEnable[[:space:]]+On|Options([[:space:]]+[^[:space:]]+)*[[:space:]]+\+?Indexes)' /etc/apache2/apache2.conf /etc/apache2/sites-enabled/ /etc/apache2/conf-enabled/ 2>/dev/null | sed 's/^[[:space:]]*//' | sort -u | tr '\n' ';')"
    [[ -n "$ap_hits" ]] && finding HIGH "Weak Apache2 setting(s): $ap_hits"
    grep -qE 'APACHE_RUN_(USER|GROUP)=root' /etc/apache2/envvars 2>/dev/null && finding CRITICAL "Apache2 runs as root (/etc/apache2/envvars)!"
    local ap_err ap_todo=0 am
    if ! ap_err="$(apache2ctl -t 2>&1)"; then
      finding HIGH "Apache2 cannot start with its present configuration: $(tail -n3 <<< "$ap_err" | tr '\n' ' ')"
      ap_todo=1
    fi
    # Nothing left to do after an earlier run: no question
    [[ -n "$ap_hits" || ! -e /etc/apache2/conf-enabled/security-headers.conf || -e /etc/apache2/mods-enabled/autoindex.load || -e /etc/apache2/mods-enabled/userdir.load ]] && ap_todo=1
    for am in 'ServerTokens Prod' 'ServerSignature Off' 'TraceEnable Off'; do grep -qx "$am" /etc/apache2/conf-enabled/security.conf 2>/dev/null || ap_todo=1; done
    grep -qE 'APACHE_RUN_(USER|GROUP)=root' /etc/apache2/envvars 2>/dev/null && ap_todo=1
    if (( ap_todo == 0 )); then
      finding INFO "Apache2 is already hardened."
    elif ask_yes_no "Harden Apache2 (ServerTokens Prod, TraceEnable Off, disable autoindex/userdir, security headers, non-root envvars)?"; then
      local sec_conf="/etc/apache2/conf-available/security.conf"
      set_kv_file "$sec_conf" ServerTokens " " Prod
      set_kv_file "$sec_conf" ServerSignature " " Off
      set_kv_file "$sec_conf" TraceEnable " " Off
      local ap_files=("$sec_conf") ap_valid=0
      record_link /etc/apache2/conf-enabled/security.conf
      command -v a2enconf >/dev/null 2>&1 && a2enconf -q security >/dev/null 2>&1 || true

      # A file that Apache reads later wins over security.conf
      for af in /etc/apache2/apache2.conf /etc/apache2/ports.conf /etc/apache2/conf-enabled/* /etc/apache2/sites-enabled/*; do
        [[ -f "$af" && "$(readlink -f "$af")" != "$sec_conf" ]] || continue
        ap_err="$(grep -niE '^[[:space:]]*(ServerTokens[[:space:]]+(Full|OS|Minor|Major|Min)|ServerSignature[[:space:]]+(On|EMail)|TraceEnable[[:space:]]+(On|extended))' "$af")"
        [[ -n "$ap_err" ]] || continue
        ap_files+=("$af")
        comment_hits "$af" "$ap_err" || EDIT_ERR=1
      done

      # Strip Indexes from Options lines
      # (an existing "-Indexes" already does its job and is left alone)
      local af
      for af in /etc/apache2/apache2.conf /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/*; do
        [[ -f "$af" ]] || continue
        if grep -qE '^[[:space:]]*Options([[:space:]]+[^[:space:]]+)*[[:space:]]+\+?Indexes\b' "$af"; then
          backup_file "$af"
          ap_files+=("$af")
          sed_i '/^[[:space:]]*Options[[:space:]]/ { s/([[:space:]])\+Indexes\b/\1-Indexes/g; s/([[:space:]])Indexes\b/\1/g; s/^([[:space:]]*)Options[[:space:]]*$/\1Options None/ }' "$af"
        fi
      done
      # A site can use directives of these modules (IndexOptions, UserDir): Apache would not start without them
      apache2ctl -t >/dev/null 2>&1 && ap_valid=1
      for am in autoindex userdir; do
        if [[ "$am" == autoindex ]] && readme_wants_list /; then finding WARN "Apache goes on showing lists of files, the README says: $README_SAYS"; continue; fi
        [[ -e "/etc/apache2/mods-enabled/$am.load" ]] && command -v a2dismod >/dev/null 2>&1 || continue
        if [[ "$am" == userdir ]] && ls -d /home/*/public_html >/dev/null 2>&1; then
          finding WARN "Apache offers the web pages of users (/~name/): $(ls -d /home/*/public_html | xargs)"
          ask_yes_no "Switch these user pages off (n if your README needs them)?" destructive || continue
        fi
        record_link "/etc/apache2/mods-enabled/$am.load"; record_link "/etc/apache2/mods-enabled/$am.conf"
        a2dismod -f -q "$am" >/dev/null 2>&1 || true
        if (( ap_valid == 1 )) && ! apache2ctl -t >/dev/null 2>&1; then
          a2enmod -q "$am" >/dev/null 2>&1
          finding WARN "Apache module '$am' stays on: a site configuration uses it."
        fi
      done
      if command -v a2enmod >/dev/null 2>&1; then
        record_link /etc/apache2/mods-enabled/headers.load
        a2enmod -q headers >/dev/null 2>&1 || true
        local hconf="/etc/apache2/conf-available/security-headers.conf"
        record_created_file "$hconf"
        cat > "$hconf" <<'EOF' || EDIT_ERR=1
<IfModule mod_headers.c>
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "SAMEORIGIN"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>
EOF
        record_link /etc/apache2/conf-enabled/security-headers.conf
        a2enconf -q security-headers >/dev/null 2>&1 || true
      fi
      if [[ -f /etc/apache2/envvars ]] && grep -qE 'APACHE_RUN_(USER|GROUP)=root' /etc/apache2/envvars; then
        backup_file /etc/apache2/envvars
        sed_i 's/APACHE_RUN_USER=root/APACHE_RUN_USER=www-data/; s/APACHE_RUN_GROUP=root/APACHE_RUN_GROUP=www-data/' /etc/apache2/envvars
      fi
      if apache2ctl -t >/dev/null 2>&1; then
        restart_or_rollback apache2 "$sec_conf" && finding FIXED "Hardened Apache2."
      else
        ap_err="$(apache2ctl -t 2>&1 | tail -n3 | tr '\n' ' ')"
        for af in "${ap_files[@]}"; do restore_backup "$af"; done
        if apache2ctl -t >/dev/null 2>&1; then
          finding CRITICAL "apache2ctl -t failed, so the edited Apache files were restored (they are valid again): $ap_err"
        else
          finding CRITICAL "Apache2 cannot start with this configuration, also after restoring the edited files. Repair it by hand before a restart: $ap_err"
        fi
      fi
    fi
  fi

  # Nginx
  if is_critical_service nginx && [[ -f /etc/nginx/nginx.conf ]]; then
    local ng_hits
    ng_hits="$(grep -RhE '^[[:space:]]*(user[[:space:]]+root[[:space:]]*[^;]*;|autoindex[[:space:]]+on|server_tokens[[:space:]]+on|ssl_protocols[^;]*(SSLv|TLSv1[[:space:];]|TLSv1\.1))' /etc/nginx/nginx.conf /etc/nginx/conf.d/ 2>/dev/null; grep -hE '^[[:space:]]*autoindex[[:space:]]+on' /etc/nginx/sites-enabled/* 2>/dev/null)"
    [[ -n "$ng_hits" ]] && finding HIGH "Weak Nginx setting(s): $(sed 's/^[[:space:]]*//' <<< "$ng_hits" | sort -u | tr '\n' ' ')"
    grep -qE '^[[:space:]]*server_tokens[[:space:]]+off' /etc/nginx/nginx.conf || finding WARN "Nginx shows its version (server_tokens is not off)."
    if ask_yes_no "Harden Nginx (single server_tokens off, TLS 1.2/1.3, autoindex off, not running as root, webroot & alias traversal)?"; then
      local ng_files=(/etc/nginx/nginx.conf) ng_err ng_alias=""
      backup_file /etc/nginx/nginx.conf
      # Ensure exactly ONE active server_tokens off; inside http {}
      python3 - /etc/nginx/nginx.conf <<'PYNGX' 2>/dev/null || true
import re, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8", errors="replace") as f:
    lines = f.readlines()
out, seen_tok = [], False
for ln in lines:
    if re.search(r"^\s*#?\s*server_tokens\s+", ln):
        if not seen_tok:
            out.append("\tserver_tokens off;\n")
            seen_tok = True
        continue
    if re.search(r"^\s*user\s+root\b", ln):
        out.append("user www-data;\n")
        continue
    if re.search(r"^\s*ssl_protocols\s+", ln):
        out.append("\tssl_protocols TLSv1.2 TLSv1.3;\n")
        continue
    out.append(ln)
    if not seen_tok and re.search(r"^\s*http\s*\{", ln):
        out.append("\tserver_tokens off;\n")
        seen_tok = True
with open(p, "w", encoding="utf-8") as f:
    f.writelines(out)
PYNGX
      local nf
      for nf in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
        [[ -f "$nf" ]] || continue
        ng_files+=("$nf")
        local ng_line ng_place
        while IFS=$'\t' read -r ng_line ng_place; do
          [[ -n "$ng_line" ]] || continue
          if readme_wants_list "$ng_place"; then finding WARN "Everybody may see the list of files in '$ng_place' ($nf), because the README says: $README_SAYS"; continue; fi
          backup_file "$nf"
          sed_i "${ng_line}s/autoindex[[:space:]]+on[[:space:]]*;/autoindex off;/" "$nf"
        done <<< "$(awk '/^[ \t]*#/ {next} {l = $0; while (match(l, /location[ \t]+[^{]*\{|server[ \t]*\{|\}/)) {s = substr(l, RSTART, RLENGTH); if (s == "}") d--; else {d++; n[d] = ""; if (s ~ /^location/) {gsub(/^location[ \t]+|[ \t]*\{$|[=~*^]+[ \t]+/, "", s); n[d] = s}} l = substr(l, RSTART + RLENGTH)}}
          /autoindex[ \t]+on[ \t]*;/ {print NR "\t" (n[d] == "" ? "/" : n[d])}' "$nf")"
        # Detect dangerous webroots (/etc, /root, /, /var/log, /home)
        # A site below /home/NAME can be meant that way. Only the line with the dangerous folder is changed
        local ng_root='(/etc(/[^;]*)?|/root(/[^;]*)?|/var/log(/[^;]*)?|/home/?|/)'
        if grep -qE "(^|[{;[:space:]])root[[:space:]]+${ng_root}[[:space:]]*;" < <(grep -vE '^[[:space:]]*#' "$nf"); then
          finding CRITICAL "Nginx offers a dangerous folder in $nf: $(grep -vE '^[[:space:]]*#' "$nf" | grep -oE "(^|[{;[:space:]])root[[:space:]]+${ng_root}[[:space:]]*;" | xargs -d'\n')"
          if ask_yes_no "Offer /var/www/html there instead?" destructive; then
            backup_file "$nf"
            sed_i "/^[[:space:]]*#/! s~((^|[{;[:space:]])root[[:space:]]+)${ng_root}[[:space:]]*;~\\1/var/www/html;~g" "$nf"
          fi
        fi
        if grep -qE '^[[:space:]]*(server_tokens[[:space:]]+on|ssl_protocols[^;]*(SSLv|TLSv1[[:space:];]|TLSv1\.1))' "$nf"; then
          backup_file "$nf"
          sed_i 's/^([[:space:]]*)server_tokens[[:space:]]+on[[:space:]]*;/\1server_tokens off;/; s/^([[:space:]]*)ssl_protocols[^;]*(SSLv|TLSv1[[:space:];]|TLSv1\.1)[^;]*;?/\1ssl_protocols TLSv1.2 TLSv1.3;/' "$nf"
        fi
        # Detect off-by-slash alias traversal (location /foo { alias /path/; })
        grep -qE '\balias[[:space:]]' "$nf" || continue
        backup_file "$nf"
        if python3 - "$nf" <<'PYALIAS' 2>/dev/null; then
import re, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8", errors="replace") as f:
    lines = f.readlines()
changed, i = False, 0
taken = set(re.findall(r"^\s*location\s+((?:=\s*)?/\S*?)\s*\{", "".join(lines), re.M))
while i < len(lines):
    m = re.match(r"^(\s*location\s+(?:\^~\s+)?)(/[A-Za-z0-9._-]+)(\s*\{.*)$", lines[i])
    if m:
        # only what stands directly in this location, up to its closing brace
        depth, own = 0, ""
        for ch in "".join(re.sub(r"(^|\s)#.*", "", l) for l in [m.group(3) + "\n"] + lines[i+1:]):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            elif depth == 1:
                own += ch
        if re.search(r"\balias\s+[^;]+/\s*;", own):
            lines[i] = f"{m.group(1)}{m.group(2)}/{m.group(3)}\n"
            changed = True
            if not any(re.fullmatch(r"=\s*" + re.escape(m.group(2)), x) for x in taken):
                # /foo without the slash went to /foo/ before: keep that
                indent = re.match(r"\s*", lines[i]).group(0)
                lines.insert(i, f"{indent}location = {m.group(2)} {{ return 301 {m.group(2)}/$is_args$args; }}\n")
                i += 1
    i += 1
if changed:
    with open(p, "w", encoding="utf-8") as f:
        f.writelines(lines)
    sys.exit(0)
sys.exit(1)
PYALIAS
          ng_alias+=" $nf"
        fi
      done
      if nginx -t >/dev/null 2>&1; then
        restart_or_rollback nginx /etc/nginx/nginx.conf && finding FIXED "Hardened Nginx.${ng_alias:+ Closed an off-by-slash alias traversal in$ng_alias.}"
      else
        ng_err="$(nginx -t 2>&1 | grep -m2 emerg | tr '\n' ' ')"
        for nf in "${ng_files[@]}"; do restore_backup "$nf"; done
        finding CRITICAL "nginx -t failed, so the edited Nginx files were restored$(nginx -t >/dev/null 2>&1 || echo " (they are NOT valid either: repair them before a restart)"): $ng_err"
      fi
    fi
  fi

  # PHP
  local phpini php_changed=0
  for phpini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini; do
    [[ -f "$phpini" ]] || continue
    local php_bad
    php_bad="$(grep -iE '^[[:space:]]*(expose_php|display_errors|display_startup_errors|allow_url_fopen|allow_url_include)[[:space:]]*=[[:space:]]*(on|1|true|yes|stdout)' "$phpini" | tr -s ' ' | tr '\n' ';')"
    if [[ -n "$php_bad" ]]; then
      finding HIGH "Weak PHP settings in $phpini: $php_bad"
    else
      finding INFO "PHP config $phpini: no weak on/off settings found."
    fi
    if ask_yes_no "Harden $phpini (expose_php=Off, display_errors=Off, allow_url_fopen/include=Off, disable dangerous funcs)?"; then
      set_kv_file "$phpini" expose_php " = " Off
      set_kv_file "$phpini" display_errors " = " Off
      set_kv_file "$phpini" display_startup_errors " = " Off
      set_kv_file "$phpini" log_errors " = " On
      set_kv_file "$phpini" allow_url_fopen " = " Off
      set_kv_file "$phpini" allow_url_include " = " Off
      set_kv_file "$phpini" session.cookie_httponly " = " 1
      set_kv_file "$phpini" session.use_strict_mode " = " 1
      set_kv_file "$phpini" session.use_only_cookies " = " 1
      set_kv_file "$phpini" disable_functions " = " "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,show_source"
      finding FIXED "Hardened $phpini."
      php_changed=1
    fi
  done
  # Settings of a pool, of the web server or of a folder win over php.ini. "auto_prepend_file" runs a file with every page
  local phpx php_hits php_prog n
  while IFS= read -r phpx; do
    [[ -f "$phpx" ]] && ! is_stock_file "$phpx" || continue
    php_hits="$(grep -niE '^[^;#]*\b(allow_url_include\]?|php_(admin_)?flag[[:space:]]+allow_url_include)[[:space:]]*=?[[:space:]]*"?(on|1|true|yes)|^[^;#]*\bauto_(prepend|append)_file\]?"?[[:space:]=]+"?[^"[:space:]]*/' "$phpx")"
    [[ -n "$php_hits" ]] || continue
    php_prog="$(grep -oE 'auto_(prepend|append)_file.*' <<< "$php_hits" | grep -oE '/[^"[:space:]]+' | head -n 1)"
    finding CRITICAL "A PHP setting outside of php.ini loads foreign code ($phpx): $(cut -d: -f2- <<< "$php_hits" | xargs -d'\n')"
    readme_about "$phpx" ${php_prog:+"$php_prog"}; [[ -n "$README_SAYS" ]] && finding WARN "The README says about it: $README_SAYS"
    if ask_yes_no "Switch the PHP setting(s) off in $phpx (n if the README wants them)?" destructive; then
      if [[ "$phpx" == *.htaccess ]]; then comment_hits "$phpx" "$php_hits" || EDIT_ERR=1
      else backup_file "$phpx"; for n in $(cut -d: -f1 <<< "$php_hits"); do sed_i "${n}s/^/; DISABLED-BY-CCP: /" "$phpx"; done; fi
      finding FIXED "The PHP setting in $phpx has no effect any more."
      php_changed=1
      if [[ -f "$php_prog" ]] && not_owned "$php_prog" && ask_yes_no "Remove $php_prog too (it belongs to no package, backed up first)?" destructive; then
        backup_file "$php_prog"; rm -f -- "$php_prog" && finding FIXED "Removed $php_prog."
      fi
    fi
  done < <(ls /etc/php/*/fpm/pool.d/*.conf /etc/php/*/*/conf.d/*.ini /etc/php/*/mods-available/*.ini 2>/dev/null; web_roots | tr '\n' '\0' | xargs -0 -r -I{} find {} -xdev -maxdepth 6 \( -name node_modules -o -name .git \) -prune -o -type f \( -name .user.ini -o -name .htaccess \) -print 2>/dev/null)
  # PHP reads php.ini only when it starts
  if (( php_changed == 1 )) && [[ $HAS_SYSTEMD -eq 1 ]]; then
    local php_unit
    for php_unit in apache2 $(systemctl list-units --type=service --state=running --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}'); do
      restart_or_rollback "$php_unit" || true
    done
  fi

  # MySQL / MariaDB
  if is_critical_service mysql; then
    local mycnf my_bad
    # Only the server sections: "user = root" under [client] is harmless
    while IFS= read -r -d '' mycnf; do
      my_bad="$(awk '
        /^[[:space:]]*\[/ { srv = ($0 ~ /^[[:space:]]*\[(mysqld|mariadbd|mariadb|server|mysqld_safe)([-_.0-9][^]]*)?\]/); next }
        srv && tolower($0) ~ /^[[:space:]]*(skip[-_]grant[-_]tables[[:space:]]*(=[[:space:]]*(1|on|true))?[[:space:]]*(#.*)?$|user[[:space:]]*=[[:space:]]*root|(loose[-_])?local[-_]infile[[:space:]]*(=[[:space:]]*(1|on|true))?[[:space:]]*(#.*)?$)/ { print NR ":" $0 }' "$mycnf")"
      [[ -n "$my_bad" ]] || continue
      if grep -qi 'skip[-_]grant' <<< "$my_bad"; then
        finding CRITICAL "MySQL/MariaDB lets everybody in without a password (skip-grant-tables in $mycnf)!"
      fi
      finding HIGH "Unsafe MySQL/MariaDB server setting(s) in $mycnf: $(cut -d: -f2- <<< "$my_bad" | tr '\n' ';')"
      if ask_yes_no "Comment out these line(s) in $mycnf and restart the database?"; then
        comment_hits "$mycnf" "$my_bad" || EDIT_ERR=1
        restart_active "$mycnf" mariadb mysql && finding FIXED "Commented out unsafe settings in $mycnf."
      fi
    done < <(find /etc/mysql -type f -name '*.cnf' -print0 2>/dev/null)
    # The last file wins, "bind_address" is the same as "bind-address", and without any line it is open to the network
    local my_open="" my_main=""
    my_open="$(ss -tlnpH 2>/dev/null | awk '/"(mysqld|mariadbd)"/ {print $4}' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | grep ':3306$' | sort -u | xargs)"
    for mycnf in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/my.cnf; do
      [[ -f "$mycnf" ]] && { my_main="$mycnf"; break; }
    done
    my_bad="$(grep -rlsiE '^[[:space:]]*bind[-_]address[[:space:]]*=[[:space:]]*(0\.0\.0\.0|\*|::)[[:space:]]*(#.*)?$' /etc/mysql --include='*.cnf' | sort -u | xargs)"
    if [[ -n "$my_main" && -n "$my_open$my_bad" ]]; then
      finding HIGH "MySQL/MariaDB can be reached from the network${my_open:+ ($my_open)}${my_bad:+, set in $my_bad}!"
      if ask_yes_no "Let the database accept only connections from this computer, 127.0.0.1 (n if the README lets other computers use it)?" destructive; then
        for mycnf in $my_bad; do
          [[ "$(readlink -f "$mycnf")" == "$(readlink -f "$my_main")" ]] && continue
          comment_hits "$mycnf" "$(grep -niE '^[[:space:]]*bind[-_]address[[:space:]]*=' "$mycnf")" || EDIT_ERR=1
        done
        backup_file "$my_main"
        sed_i 's/^([[:space:]]*)bind_address([[:space:]]*=)/\1bind-address\2/I' "$my_main"
        set_ini_key "$my_main" mysqld bind-address 127.0.0.1
        set_ini_key "$my_main" mysqld local_infile 0
        if restart_active "$my_main" mariadb mysql; then
          if grep -qE '^(0\.0\.0\.0|\*|\[::\]):3306$' < <(ss -tlnpH 2>/dev/null | awk '/"(mysqld|mariadbd)"/ {print $4}'); then
            finding WARN "The database still listens on all addresses: look for bind-address in /etc/mysql and in its unit."
          else
            finding FIXED "The database accepts only connections from this computer ($my_main)."
          fi
        fi
      fi
    fi
    if command -v mysql >/dev/null 2>&1 && mysql -e "SELECT 1;" >/dev/null 2>&1; then
      local my_acc
      while IFS= read -r my_acc; do
        [[ -n "$my_acc" ]] || continue
        finding HIGH "Database account that is open to the network or has no password: $my_acc"
        readme_about "${my_acc%%@*}" && { finding WARN "The README says: $README_SAYS. Give it a password or limit it to localhost by hand."; continue; }
        [[ -n "$README_SAYS" ]] && finding WARN "The README mentions it: $README_SAYS"
        if ask_yes_no "Delete the database account $my_acc (n if a program uses it)?" destructive; then
          { mysql -N -B -e "SHOW CREATE USER '${my_acc%%@*}'@'${my_acc#*@}'; SHOW GRANTS FOR '${my_acc%%@*}'@'${my_acc#*@}'" 2>/dev/null | sed 's/$/;/'; } >> "$BACKUP_DIR/mysql-accounts.sql"
          chmod 600 "$BACKUP_DIR/mysql-accounts.sql" 2>/dev/null
          if mysql -e "DROP USER '${my_acc%%@*}'@'${my_acc#*@}'; FLUSH PRIVILEGES;" 2>/dev/null; then finding FIXED "Deleted the database account $my_acc. --undo does not bring it back; the commands for it are in $BACKUP_DIR/mysql-accounts.sql."; else finding WARN "Could not delete it."; fi
        fi
      done < <(mysql -N -B -e "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE User NOT IN ('','root','mysql','mariadb.sys','mysql.sys','mysql.session','mysql.infoschema','debian-sys-maint') AND (Host='%' OR (authentication_string='' AND plugin NOT IN ('unix_socket','auth_socket')))" 2>/dev/null | grep -E "^[A-Za-z0-9_.-]+@[A-Za-z0-9_.%:-]+\$")
      while IFS= read -r my_acc; do
        in_list "${my_acc%%@*}" "$GONE_USERS" || continue
        finding HIGH "The database still has the account $my_acc of the user who was removed."
        if ask_yes_no "Delete the database account $my_acc (the tables stay)?" destructive; then
          { mysql -N -B -e "SHOW CREATE USER '${my_acc%%@*}'@'${my_acc#*@}'; SHOW GRANTS FOR '${my_acc%%@*}'@'${my_acc#*@}'" 2>/dev/null | sed 's/$/;/'; } >> "$BACKUP_DIR/mysql-accounts.sql"
          chmod 600 "$BACKUP_DIR/mysql-accounts.sql" 2>/dev/null
          if mysql -e "DROP USER '${my_acc%%@*}'@'${my_acc#*@}'; FLUSH PRIVILEGES;" 2>/dev/null; then finding FIXED "Deleted the database account $my_acc. The commands for it are in $BACKUP_DIR/mysql-accounts.sql."; else finding WARN "Could not delete it."; fi
        fi
      done < <(mysql -N -B -e "SELECT CONCAT(User,'@',Host) FROM mysql.user" 2>/dev/null | grep -E "^[A-Za-z0-9_.-]+@[A-Za-z0-9_.%:-]+\$")
      my_acc="$(mysql -N -B -e "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE User NOT IN ('','root','mysql','mariadb.sys','mysql.sys','mysql.session','mysql.infoschema','debian-sys-maint') AND (Super_priv='Y' OR Grant_priv='Y' OR File_priv='Y')" 2>/dev/null | xargs)"
      [[ -n "$my_acc" ]] && finding WARN "These database accounts have rights over the whole server (SUPER, GRANT or FILE). A program normally needs only its own database: $my_acc. Look with: SHOW GRANTS FOR 'name'@'host'"
      if ask_yes_no "Remove MySQL anonymous users, remote root accounts, and 'test' database?" destructive; then
        mysql -e "DELETE FROM mysql.user WHERE User=''; DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'); DROP DATABASE IF EXISTS test; FLUSH PRIVILEGES;" 2>/dev/null \
          && finding FIXED "Cleaned MySQL anonymous users, remote root, and test DB."
      fi
    fi
  fi

  # vsftpd (supports README anonymous-only mode OR standard 8-key + optional FTPS!)
  if is_critical_service vsftpd && [[ -f /etc/vsftpd.conf ]]; then
    if [[ "$FTP_MODE" == "anonymous_only" ]]; then
      local anon_root="${FTP_ANON_ROOT:-/var/ftp}"
      [[ -d "$anon_root" ]] || mkdir -p "$anon_root" 2>/dev/null || true
      local vs_missing=0 vs_kv vs_k vs_v
      for vs_kv in "anonymous_enable=YES" "local_enable=NO" "write_enable=NO" \
                   "anon_upload_enable=NO" "anon_mkdir_write_enable=NO" "anon_other_write_enable=NO" \
                   "anon_root=${anon_root}" "xferlog_enable=YES" "hide_ids=YES"; do
        vs_k="${vs_kv%%=*}"; vs_v="${vs_kv#*=}"
        grep -qiE "=[[:space:]]*${vs_v}[[:space:]]*$" < <(grep -iE "^[[:space:]]*${vs_k}[[:space:]]*=" /etc/vsftpd.conf | tail -n1) || vs_missing=1   # the last line counts
      done
      if [[ $vs_missing -eq 1 ]]; then
        finding HIGH "README requires anonymous-only FTP (anonymous_enable=YES, local_enable=NO, anon_root=$anon_root)."
        if ask_yes_no "Configure /etc/vsftpd.conf for anonymous-only FTP (anon_root=$anon_root, no local login/write)?"; then
          set_kv_file /etc/vsftpd.conf anonymous_enable "=" YES
          set_kv_file /etc/vsftpd.conf local_enable "=" NO
          set_kv_file /etc/vsftpd.conf write_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_upload_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_mkdir_write_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_other_write_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_root "=" "$anon_root"
          set_kv_file /etc/vsftpd.conf xferlog_enable "=" YES
          set_kv_file /etc/vsftpd.conf hide_ids "=" YES
          restart_or_rollback vsftpd /etc/vsftpd.conf && finding FIXED "Configured /etc/vsftpd.conf for anonymous-only FTP (anon_root=$anon_root)."
        fi
      else
        finding INFO "vsftpd is already configured for anonymous-only FTP (anon_root=$anon_root)."
      fi
      finding INFO "Skipping forced local FTPS prompt in anonymous_only FTP mode so anonymous clients stay working."
    else
      local vs_missing=0 vs_kv vs_k vs_v
      local vs_anon=0 vs_risk=""
      README_TEXT="$(readme_lines 'ftp|download|upload|anonymous')" readme_about anonymous "without a password" "no password" "anybody can download"
      case $?$README_NEG in
        # "Visitors get the opening hours by anonymous FTP"
        00|20) vs_anon=1; finding WARN "Anonymous FTP stays, the README says: $README_SAYS" ;;
        21) vs_risk=destructive; finding WARN "The README mentions it: $README_SAYS" ;;
      esac
      for vs_kv in $( (( vs_anon == 1 )) || echo "anonymous_enable=NO") "anon_upload_enable=NO" "anon_mkdir_write_enable=NO" "anon_other_write_enable=NO" \
                   "chroot_local_user=YES" "allow_writeable_chroot=YES" "xferlog_enable=YES" "hide_ids=YES"; do
        vs_k="${vs_kv%%=*}"; vs_v="${vs_kv#*=}"
        grep -qiE "=[[:space:]]*${vs_v}[[:space:]]*$" < <(grep -iE "^[[:space:]]*${vs_k}[[:space:]]*=" /etc/vsftpd.conf | tail -n1) || vs_missing=1   # the last line counts
      done
      if grep -qiE '^[[:space:]]*(anon_upload_enable|anon_mkdir_write_enable|anon_other_write_enable)[[:space:]]*=[[:space:]]*(YES|TRUE|1)' /etc/vsftpd.conf; then
        finding HIGH "Everybody can put files on the FTP server without a password."
        README_TEXT="$(readme_lines 'upload|anonymous')" readme_about "anonymous upload" "anonymous uploads" upload uploads
        [[ -n "$README_SAYS" ]] && finding WARN "The README mentions it: $README_SAYS"
        if ask_yes_no "Stop uploads without a password in /etc/vsftpd.conf (downloads stay as they are)?" "${README_SAYS:+destructive}"; then
          for vs_k in anon_upload_enable anon_mkdir_write_enable anon_other_write_enable; do set_kv_file /etc/vsftpd.conf "$vs_k" "=" NO; done
          restart_or_rollback vsftpd /etc/vsftpd.conf && finding FIXED "Nobody can upload without a password."
        fi
      fi
      if [[ $vs_missing -eq 1 ]]; then
        finding HIGH "vsftpd (/etc/vsftpd.conf) is missing one or more hardening settings (anon/chroot/xferlog/hide_ids)."
        if ask_yes_no "Harden /etc/vsftpd.conf ($( (( vs_anon == 1 )) && echo "anonymous users can only download" || echo "no anon"), chroot_local_user=YES, allow_writeable_chroot=YES, xferlog, hide_ids) (answer 'n' if README requires anonymous-only FTP!)?" "$vs_risk"; then
          (( vs_anon == 1 )) || set_kv_file /etc/vsftpd.conf anonymous_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_upload_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_mkdir_write_enable "=" NO
          set_kv_file /etc/vsftpd.conf anon_other_write_enable "=" NO
          set_kv_file /etc/vsftpd.conf chroot_local_user "=" YES
          set_kv_file /etc/vsftpd.conf allow_writeable_chroot "=" YES
          set_kv_file /etc/vsftpd.conf xferlog_enable "=" YES
          set_kv_file /etc/vsftpd.conf hide_ids "=" YES
          restart_or_rollback vsftpd /etc/vsftpd.conf && finding FIXED "Hardened /etc/vsftpd.conf."
        fi
      fi
      if ! grep -qiE '^[[:space:]]*ssl_enable[[:space:]]*=[[:space:]]*YES' /etc/vsftpd.conf; then
        local vs_cert vs_key
        vs_cert="$(awk -F= '/^[[:space:]]*rsa_cert_file/{gsub(/[[:space:]]/,"",$2); print $2}' /etc/vsftpd.conf 2>/dev/null | tail -n1 || true)"
        vs_key="$(awk -F= '/^[[:space:]]*rsa_private_key_file/{gsub(/[[:space:]]/,"",$2); print $2}' /etc/vsftpd.conf 2>/dev/null | tail -n1 || true)"
        vs_cert="${vs_cert:-/etc/ssl/certs/ssl-cert-snakeoil.pem}"
        vs_key="${vs_key:-/etc/ssl/private/ssl-cert-snakeoil.key}"
        if [[ -f "$vs_cert" && -f "$vs_key" ]]; then
          finding WARN "vsftpd FTPS encryption is disabled (ssl_enable=NO; passwords sent in plaintext)."
          readme_about "plain FTP" "unencrypted" "without encryption" "no encryption"
          vs_k=$?
          [[ $vs_k -eq 2 ]] && finding WARN "The README mentions it: $README_SAYS"
          if [[ $vs_k -eq 0 ]]; then
            finding WARN "FTP stays without encryption, the README says: $README_SAYS"
          elif ask_yes_no "Enable FTPS TLS encryption in /etc/vsftpd.conf (requires TLS-capable FTP client)?" destructive; then
            set_kv_file /etc/vsftpd.conf rsa_cert_file "=" "$vs_cert"
            set_kv_file /etc/vsftpd.conf rsa_private_key_file "=" "$vs_key"
            set_kv_file /etc/vsftpd.conf ssl_enable "=" YES
            set_kv_file /etc/vsftpd.conf ssl_tlsv1 "=" YES
            set_kv_file /etc/vsftpd.conf ssl_sslv2 "=" NO
            set_kv_file /etc/vsftpd.conf ssl_sslv3 "=" NO
            set_kv_file /etc/vsftpd.conf force_local_logins_ssl "=" YES
            set_kv_file /etc/vsftpd.conf force_local_data_ssl "=" YES
            restart_or_rollback vsftpd /etc/vsftpd.conf && finding FIXED "Enabled FTPS TLS in /etc/vsftpd.conf."
          fi
        fi
      fi
    fi
  fi

  # ProFTPD
  if is_critical_service proftpd && [[ -f /etc/proftpd/proftpd.conf ]]; then
    if ask_yes_no "Harden /etc/proftpd/proftpd.conf (RootLogin off, DefaultRoot ~, ServerIdent, disable Anonymous)?"; then
      backup_file /etc/proftpd/proftpd.conf
      set_kv_file /etc/proftpd/proftpd.conf ServerIdent " " 'on "FTP server ready"'
      set_kv_file /etc/proftpd/proftpd.conf RootLogin " " off
      set_kv_file /etc/proftpd/proftpd.conf DefaultRoot " " '~'
      sed_i '/<Anonymous/,/<\/Anonymous>/ s/^/# DISABLED-BY-CCP: /' /etc/proftpd/proftpd.conf
      if command -v proftpd >/dev/null 2>&1 && proftpd -t >/dev/null 2>&1; then
        restart_or_rollback proftpd /etc/proftpd/proftpd.conf && finding FIXED "Hardened ProFTPD."
      else
        restore_backup /etc/proftpd/proftpd.conf
        finding CRITICAL "proftpd -t failed, so /etc/proftpd/proftpd.conf was restored."
      fi
    fi
  fi

  # Pure-FTPd
  if is_critical_service pure-ftpd && [[ -d /etc/pure-ftpd/conf ]]; then
    if ask_yes_no "Harden Pure-FTPd (NoAnonymous=yes, ChrootEveryone=yes)?"; then
      record_created_file /etc/pure-ftpd/conf/NoAnonymous
      record_created_file /etc/pure-ftpd/conf/ChrootEveryone
      echo yes > /etc/pure-ftpd/conf/NoAnonymous
      echo yes > /etc/pure-ftpd/conf/ChrootEveryone
      restart_or_rollback pure-ftpd && finding FIXED "Hardened Pure-FTPd."
    fi
  fi

  # Samba
  if is_critical_service smbd && [[ -f /etc/samba/smb.conf ]]; then
    local smb_bad
    smb_bad="$(grep -niE '^[[:space:]]*(null passwords[[:space:]]*=[[:space:]]*(yes|true|1)|guest account[[:space:]]*=[[:space:]]*root|(force user|admin users)[[:space:]]*=.*\broot\b)[[:space:]]*' /etc/samba/smb.conf)"
    if [[ -n "$smb_bad" ]]; then
      finding HIGH "Samba gives clients root rights or accepts empty passwords: $(cut -d: -f2- <<< "$smb_bad" | tr -s ' \t' ' ' | tr '\n' ';')"
      if ask_yes_no "Comment out these line(s) in /etc/samba/smb.conf? People then use a share with their own rights."; then
        comment_hits /etc/samba/smb.conf "$smb_bad" || EDIT_ERR=1
        restart_or_rollback smbd /etc/samba/smb.conf && finding FIXED "Commented out unsafe Samba settings."
      fi
    fi
    if grep -qiE '^[[:space:]]*(guest ok[[:space:]]*=[[:space:]]*(yes|true|1)|public[[:space:]]*=[[:space:]]*(yes|true|1)|map to guest[[:space:]]*=[[:space:]]*bad user|((server|client)[[:space:]]+)?min protocol[[:space:]]*=[[:space:]]*(LANMAN1|LANMAN2|NT1|CORE))' /etc/samba/smb.conf; then
      finding HIGH "Samba (/etc/samba/smb.conf) allows guest/public access or deprecated SMB1/LANMAN protocol!"
      local smb_close="" smb_guest=0 smb_q="restrict anonymous=2, map to guest=never, SMB2, disable guest shares" smb_risk=""
      # A sentence with the name of the share and its guests, without a "no guests" in it
      local smb_word='\bguests?\b|no account|without (an )?account|anonymous|everybody|everyone|visitors?|public' smb_no='\b(no|not|never|without) (guests?|anonymous|public|visitors?)\b|(guests?|visitors?|everybody|everyone)( [a-z]+){0,2} (not|never|cannot|no)\b|prohibited|forbidden' smb_named="" smb_share
      while IFS= read -r smb_share; do
        [[ -n "$smb_share" ]] && smb_wants_guests "$smb_share" "$smb_word" "$smb_no" && smb_named=1
      done <<< "$(smb_guest_shares /etc/samba/smb.conf)"
      README_TEXT="$(readme_lines 'share|samba|folder|guest|files')" readme_about guest guests "without an account" "no account" anonymous
      case $?$smb_named in
        0*|21) smb_guest=1
           # Guests for one share are not guests for all: the README has to name the share and the guests in one sentence
           while IFS= read -r smb_share; do
             [[ -n "$smb_share" ]] || continue
             if smb_wants_guests "$smb_share" "$smb_word" "$smb_no"; then
               finding WARN "Guests keep their access to the share '$smb_share', the README says: $(grep -iwF -m1 -- "$smb_share" <<< "$README_TEXT")"
             else
               smb_close+="$smb_share"$'\n'
             fi
           done <<< "$(smb_guest_shares /etc/samba/smb.conf)"
           smb_q="SMB2${smb_close:+, no guests in: $(tr '\n' ' ' <<< "$smb_close")}, guests stay where the README wants them" ;;
        2) smb_risk=destructive; finding WARN "The README mentions guests: $README_SAYS" ;;
      esac
      if ask_yes_no "Harden /etc/samba/smb.conf ($smb_q)?" "$smb_risk"; then
        local _tmp_smb
        _tmp_smb="$(mktemp)"
        cp -a /etc/samba/smb.conf "$_tmp_smb"
        _STAGE_QUIET=1
        sed_i '/^[[:space:]]*min protocol[[:space:]]*=[[:space:]]*(LANMAN1|LANMAN2|NT1|CORE)/Id' "$_tmp_smb"
        if (( smb_guest == 0 )); then
          set_ini_key "$_tmp_smb" global "restrict anonymous" "2"
          set_ini_key "$_tmp_smb" global "map to guest" "never"
          set_ini_key "$_tmp_smb" global "usershare allow guests" "no"
        fi
        set_ini_key "$_tmp_smb" global "server min protocol" "SMB2"
        set_ini_key "$_tmp_smb" global "client min protocol" "SMB2"
        while IFS= read -r smb_share; do
          [[ -n "$smb_share" ]] || continue
          S="[$smb_share]" awk '/^[ \t]*\[/ {h = $0; gsub(/^[ \t]+|[ \t]+$/, "", h); on = (tolower(h) == tolower(ENVIRON["S"]))} on && tolower($0) ~ /^[ \t]*(guest ok|public|guest only)[ \t]*=[ \t]*(yes|true|1)/ {sub(/=.*/, "= no")} {print}' "$_tmp_smb" > "$_tmp_smb.new" && cat "$_tmp_smb.new" > "$_tmp_smb"
          rm -f "$_tmp_smb.new"
        done <<< "$smb_close"
        (( smb_guest == 1 )) || sed_i 's/^[[:space:]]*(guest ok|public|guest only)[[:space:]]*=[[:space:]]*(yes|true|1)/\t\1 = no/I' "$_tmp_smb"
        _STAGE_QUIET=0
        if ! command -v testparm >/dev/null 2>&1 || testparm -s "$_tmp_smb" >/dev/null 2>&1; then
          backup_file /etc/samba/smb.conf
          cat "$_tmp_smb" > /etc/samba/smb.conf || EDIT_ERR=1
          rm -f "$_tmp_smb"
          restart_or_rollback smbd /etc/samba/smb.conf && finding FIXED "Hardened Samba."
        else
          rm -f "$_tmp_smb"
          finding CRITICAL "testparm failed on staged smb.conf — /etc/samba/smb.conf left untouched!"
        fi
      fi
    fi
    # Enforce SMB encryption (required) when missing or weakened
    if ! grep -qiE '^[[:space:]]*smb encrypt[[:space:]]*=[[:space:]]*(required|mandatory)' /etc/samba/smb.conf; then
      finding WARN "Samba (/etc/samba/smb.conf) does not require SMB encryption (smb encrypt = required)."
      if README_TEXT="$(readme_lines 'share|samba|folder|guest|files')" readme_about guest guests "without an account" "no account" anonymous || [[ -n "${smb_named:-}" ]]; then
        finding WARN "Encryption stays optional, because guests cannot encrypt. The README says: $README_SAYS"
      elif ask_yes_no "Require SMB encryption (smb encrypt = required) in /etc/samba/smb.conf?" "${README_SAYS:+destructive}"; then
        local _tmp_smb
        _tmp_smb="$(mktemp)"
        cp -a /etc/samba/smb.conf "$_tmp_smb"
        _STAGE_QUIET=1
        set_ini_key "$_tmp_smb" global "smb encrypt" "required"
        _STAGE_QUIET=0
        if ! command -v testparm >/dev/null 2>&1 || testparm -s "$_tmp_smb" >/dev/null 2>&1; then
          backup_file /etc/samba/smb.conf
          cat "$_tmp_smb" > /etc/samba/smb.conf || EDIT_ERR=1
          rm -f "$_tmp_smb"
          restart_or_rollback smbd /etc/samba/smb.conf && finding FIXED "Enabled required SMB encryption in Samba."
        else
          rm -f "$_tmp_smb"
          finding CRITICAL "testparm failed on staged smb.conf — /etc/samba/smb.conf left untouched!"
        fi
      fi
    fi
    smb_bad="$(grep -niE '^[[:space:]]*((root[[:space:]]+)?(pre|post)exec|username map script|magic script)[[:space:]]*=[[:space:]]*[^[:space:]]' /etc/samba/smb.conf)"
    if [[ -n "$smb_bad" ]]; then
      finding HIGH "Samba runs commands when somebody connects, read them: $(cut -d: -f2- <<< "$smb_bad" | tr -s ' \t' ' ' | tr '\n' ';')"
      if ask_yes_no "Comment out these command(s) (n if they only prepare a folder for the user)?" destructive; then
        comment_hits /etc/samba/smb.conf "$smb_bad" || EDIT_ERR=1
        restart_or_rollback smbd /etc/samba/smb.conf && finding FIXED "Samba runs no commands for its clients."
      fi
    fi
    # Shares can also be kept in the registry of Samba, where smb.conf does not show them
    if command -v net >/dev/null 2>&1; then
      smb_bad="$(net conf listshares 2>/dev/null | grep -vix global | xargs)"
      [[ -n "$smb_bad" ]] && finding HIGH "Samba has shares that are not in smb.conf ('net conf list' shows them, 'net conf delshare NAME' removes one): $smb_bad"
    fi
    # Shares that a user made without root ("net usershare add") do not stand in smb.conf either
    local ushare uname_ upath uguest
    for ushare in /var/lib/samba/usershares/*; do
      [[ -f "$ushare" ]] || continue
      uname_="$(sed -nE 's/^sharename=(.*)/\1/p' "$ushare")"; uname_="${uname_:-${ushare##*/}}"; upath="$(sed -nE 's/^path=(.*)/\1/p' "$ushare")"
      uguest=""; grep -qiE '^guest_ok=y' "$ushare" && uguest=", guests may use it without a password"
      finding HIGH "Samba also offers the share '$uname_' of the folder $upath, made by $(stat -c %U "$ushare") with 'net usershare'$uguest."
      keep_by_readme "$upath" "$uname_" && continue
      if ask_yes_no "Remove the share '$uname_' (the folder itself stays)?" destructive; then
        backup_file "$ushare"; rm -f -- "$ushare" && finding FIXED "Removed the share '$uname_'."
      fi
    done
    # Detect Samba shares exposing root/system directories (path = /, /etc, /root)
    local _bad_shares
    _bad_shares="$(awk '
      /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { sec=$0; gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", sec); next }
      /^[[:space:]]*path[[:space:]]*=[[:space:]]*(\/|\/etc\/?|\/root\/?)[[:space:]]*$/ && sec != "" { print sec }
    ' /etc/samba/smb.conf | tr '\n' ' ' | xargs 2>/dev/null || true)"
    if [[ -n "$_bad_shares" ]]; then
      finding CRITICAL "Samba share(s) expose sensitive system root path (/, /etc, or /root): $_bad_shares"
      if ask_yes_no "Remove dangerous Samba share section(s) [$_bad_shares] from /etc/samba/smb.conf?" destructive; then
        local _tmp_smb
        _tmp_smb="$(mktemp)"
        awk -v bad=" $_bad_shares " '
          /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            sec=$0; gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", sec)
            skip = (index(bad, " " sec " ") > 0)
            if (skip) next
          }
          skip { next }
          { print }
        ' /etc/samba/smb.conf > "$_tmp_smb"
        if ! command -v testparm >/dev/null 2>&1 || testparm -s "$_tmp_smb" >/dev/null 2>&1; then
          backup_file /etc/samba/smb.conf
          cat "$_tmp_smb" > /etc/samba/smb.conf || EDIT_ERR=1
          rm -f "$_tmp_smb"
          restart_or_rollback smbd /etc/samba/smb.conf && finding FIXED "Removed dangerous Samba share(s): $_bad_shares"
        else
          rm -f "$_tmp_smb"
          finding CRITICAL "testparm failed on staged smb.conf — /etc/samba/smb.conf left untouched!"
        fi
      fi
    fi
    if command -v pdbedit >/dev/null 2>&1; then
      local smbu
      while IFS=: read -r smbu _; do
        [[ -z "$smbu" ]] && continue
        if [[ -n "$AUTHORIZED_ADMINS" ]] && ! in_list "$smbu" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS"; then
          finding HIGH "Unauthorized Samba user in pdbedit: $smbu"
          if command -v smbpasswd >/dev/null 2>&1 && ask_yes_no "Remove unauthorized Samba user '$smbu' (smbpasswd -x)?" destructive; then
            backup_file /var/lib/samba/private/passdb.tdb
            smbpasswd -x "$smbu" >/dev/null 2>&1 && finding FIXED "Removed unauthorized Samba user: $smbu"
          fi
        fi
      done < <(pdbedit -L 2>/dev/null || true)
    fi
  fi

  # Mosquitto: a listener that needs no account
  if [[ -d /etc/mosquitto ]]; then
    local mq_f mq_h
    for mq_f in /etc/mosquitto/mosquitto.conf /etc/mosquitto/conf.d/*.conf; do
      [[ -f "$mq_f" ]] || continue
      mq_h="$(grep -nE '^[[:space:]]*allow_anonymous[[:space:]]+true' "$mq_f")"
      [[ -n "$mq_h" ]] || continue
      finding HIGH "The MQTT broker lets clients in without an account ($mq_f): $(cut -d: -f2- <<< "$mq_h" | xargs -d'\n')"
      README_TEXT="$(readme_lines 'mqtt|mosquitto|broker|sensor|client|device')" readme_about anonymous "without an account" "no account" "without a password"
      [[ $? -eq 0 ]] && { finding WARN "Kept, the README says: $README_SAYS"; continue; }
      if ask_yes_no "Let only clients with an account in (allow_anonymous false; n if a device has no account)?" destructive; then
        backup_file "$mq_f"
        sed_i 's/^([[:space:]]*allow_anonymous[[:space:]]+)true/\1false/' "$mq_f"
        restart_or_rollback mosquitto "$mq_f" && finding FIXED "The MQTT broker asks every client for its account."
      fi
    done
  fi

  # rsync daemon: every [module] is a share
  if [[ -f /etc/rsyncd.conf ]] && { is_critical_service rsync || unit_active rsync || unit_enabled rsync; }; then
    local rs_f rs_m rs_p rs_w rs_inc
    rs_inc="$(sed -nE 's/^[[:space:]]*&(include|merge)[[:space:]]+(.*)/\2/p' /etc/rsyncd.conf | while IFS= read -r rs_f; do if [[ -d "$rs_f" ]]; then ls "$rs_f"/*.conf "$rs_f"/*.inc 2>/dev/null; else echo "$rs_f"; fi; done)"
    for rs_f in /etc/rsyncd.conf $rs_inc; do
      [[ -f "$rs_f" ]] || continue
      while IFS=$'\t' read -r rs_m rs_p rs_w; do
        [[ -n "$rs_m" ]] || continue
        readme_about "$rs_m"
        if [[ -n "$README_SAYS" ]] && grep -qiE 'rsync|module|fetch|mirror|copy|archive' <<< "$README_SAYS" && [[ ! "$rs_p" =~ ^/?$|^/(etc|root|home)?/?$ ]]; then
          if [[ "$rs_w" == rw ]] && grep -qiE 'read[ -]?only|nobody may change|only read|may read' <<< "$README_SAYS"; then
            finding HIGH "The rsync module [$rs_m] can be written to, but the README says: $README_SAYS ($rs_f)"
          else finding INFO "The rsync module [$rs_m] ($rs_p) stays, the README says: $README_SAYS"; continue; fi
          if ask_yes_no "Make the rsync module [$rs_m] read only?" destructive; then
            backup_file "$rs_f"; set_ini_key "$rs_f" "$rs_m" "read only" "yes"; finding FIXED "[$rs_m] is read only."
          fi
          continue
        fi
        [[ "$rs_w" == rw || "$rs_p" =~ ^/?$|^/(etc|root|home|var|usr)?/?$ ]] || { finding WARN "rsync also offers the module [$rs_m] ($rs_p, $rs_f). If the README does not ask for it, remove it."; continue; }
        finding CRITICAL "rsync offers the folder $rs_p as [$rs_m]$([[ "$rs_w" == rw ]] && echo ', and everybody may write there') ($rs_f), and the README does not speak of it."
        if ask_yes_no "Take the rsync module [$rs_m] out (backed up first)?" destructive; then
          backup_file "$rs_f"
          rs_p="$(mktemp)"
          M="$rs_m" awk '/^[ \t]*\[/ {h = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", h); off = (h == ENVIRON["M"])} {print (off && $0 !~ /^[ \t]*(#|$)/ ? "# DISABLED-BY-CCP: " : "") $0}' "$rs_f" > "$rs_p" && cat "$rs_p" > "$rs_f" || EDIT_ERR=1
          rm -f "$rs_p"
          unit_active rsync && try systemctl restart rsync
          finding FIXED "rsync does not offer [$rs_m] any more."
        fi
      done < <(awk '/^[ \t]*#/ {next} /^[ \t]*\[/ {if (m != "" && m != "global") print m "\t" p "\t" w; m = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", m); p = ""; w = dw; next} {l = tolower($0)} l ~ /^[ \t]*path[ \t]*=/ {p = $0; sub(/^[^=]*=[ \t]*/, "", p)} l ~ /^[ \t]*read[ _]*only[ \t]*=/ {x = (l ~ /=[ \t]*(no|false|0)/ ? "rw" : "ro"); if (m == "" || m == "global") dw = x; else w = x} BEGIN {dw = "ro"} END {if (m != "" && m != "global") print m "\t" p "\t" w}' "$rs_f")
    done
  fi

  # Redis: reachable from outside, without a password and with its own protection switched off
  local rd_conf=/etc/redis/redis.conf
  if is_critical_service redis && [[ -f "$rd_conf" ]] && grep -qE '^[[:space:]]*protected-mode[[:space:]]+no' "$rd_conf" && ! grep -qE '^[[:space:]]*(requirepass|user)[[:space:]]' "$rd_conf"; then
    finding HIGH "Redis has no password and protected-mode is off: $(grep -E '^[[:space:]]*bind[[:space:]]' "$rd_conf" | head -n1)"
    if ask_yes_no "Set protected-mode yes in $rd_conf? Other computers then need a password (requirepass)." destructive; then
      set_kv_file "$rd_conf" protected-mode " " yes
      restart_active "$rd_conf" redis-server redis && finding FIXED "Switched Redis protected-mode on."
    fi
  fi

  # NFS exports
  local nfs_f nfs_bad
  if pkg_installed nfs-kernel-server; then
    for nfs_f in /etc/exports /etc/exports.d/*.exports; do
      [[ -f "$nfs_f" ]] || continue
      nfs_bad="$(grep -nE '^[[:space:]]*"?/[^#]*\bno_root_squash\b' "$nfs_f")"
      if [[ -n "$nfs_bad" ]]; then
        finding HIGH "NFS: root on another computer is root on these exports ($nfs_f): $(cut -d: -f2- <<< "$nfs_bad" | tr '\n' ';')"
        if ask_yes_no "Replace no_root_squash with root_squash in $nfs_f?"; then
          backup_file "$nfs_f"
          sed_i '/^[[:space:]]*#/! s/\bno_root_squash\b/root_squash/g' "$nfs_f"
          ! unit_active nfs-server || try exportfs -ra
          finding FIXED "NFS exports in $nfs_f use root_squash."
        fi
      fi
      nfs_bad="$(grep -E '^[[:space:]]*"?/((etc|root|home|var|usr|boot)/?)?"?[[:space:]]' "$nfs_f")"
      [[ -n "$nfs_bad" ]] && finding HIGH "NFS exports a system folder in $nfs_f (check your README): $(tr '\n' ';' <<< "$nfs_bad")"
      nfs_bad="$(grep -E '^[[:space:]]*"?/[^#]*[[:space:]]\*?\([^)]*\brw\b' "$nfs_f")"
      [[ -n "$nfs_bad" ]] && finding WARN "NFS lets every computer write in $nfs_f (name the allowed hosts instead of *): $(tr '\n' ';' <<< "$nfs_bad")"
    done
  fi

  # Elasticsearch
  if (is_critical_service elasticsearch || [[ -f /etc/elasticsearch/elasticsearch.yml ]]) && [[ -f /etc/elasticsearch/elasticsearch.yml ]]; then
    if grep -qE '^[[:space:]]*network\.host:[[:space:]]*0\.0\.0\.0' /etc/elasticsearch/elasticsearch.yml; then
      finding HIGH "Elasticsearch binds to 0.0.0.0 (network.host) — should bind localhost unless remote access required!"
      if ! readme_remote elasticsearch 9200 && ask_yes_no "Bind Elasticsearch network.host to localhost in /etc/elasticsearch/elasticsearch.yml (n if other computers use it)?" destructive; then
        backup_file /etc/elasticsearch/elasticsearch.yml
        sed_i 's~^[[:space:]]*network\.host:.*~network.host: localhost~' /etc/elasticsearch/elasticsearch.yml
        restart_or_rollback elasticsearch /etc/elasticsearch/elasticsearch.yml && finding FIXED "Bound Elasticsearch to localhost."
      fi
    fi
    if grep -qE '^[[:space:]]*action\.destructive_requires_name:[[:space:]]*false' /etc/elasticsearch/elasticsearch.yml; then
      finding HIGH "Elasticsearch allows wildcard index deletion (action.destructive_requires_name: false)!"
      if ask_yes_no "Set action.destructive_requires_name: true in /etc/elasticsearch/elasticsearch.yml?"; then
        backup_file /etc/elasticsearch/elasticsearch.yml
        sed_i 's~^[[:space:]]*action\.destructive_requires_name:.*~action.destructive_requires_name: true~' /etc/elasticsearch/elasticsearch.yml
        restart_or_rollback elasticsearch /etc/elasticsearch/elasticsearch.yml && finding FIXED "Enabled action.destructive_requires_name in Elasticsearch."
      fi
    fi
  fi

  # Filebeat NGINX module error logs
  if [[ -f /etc/filebeat/modules.d/nginx.yml ]]; then
    if awk '/^[[:space:]]*access:/{a=1;e=0;next} /^[[:space:]]*error:/{e=1;a=0;next} /^[[:space:]]*ingress_controller:/{a=0;e=0;next} a && /enabled:[[:space:]]*true/{ao=1} e && /enabled:[[:space:]]*false/{eo=1} END{exit !(ao && eo)}' /etc/filebeat/modules.d/nginx.yml; then
      finding WARN "Filebeat nginx module collects access logs but error logs are disabled."
      if ask_yes_no "Enable Filebeat nginx error log collection (/etc/filebeat/modules.d/nginx.yml)?"; then
        backup_file /etc/filebeat/modules.d/nginx.yml
        local _tmp_fb
        _tmp_fb="$(mktemp)"
        awk '/^[[:space:]]*error:/{e=1;print;next} e && /enabled:[[:space:]]*false/{sub(/false/,"true");e=0;print;next} /^[^[:space:]]/{e=0} {print}' /etc/filebeat/modules.d/nginx.yml > "$_tmp_fb" && cat "$_tmp_fb" > /etc/filebeat/modules.d/nginx.yml || EDIT_ERR=1
        rm -f "$_tmp_fb"
        restart_or_rollback filebeat /etc/filebeat/modules.d/nginx.yml && finding FIXED "Enabled Filebeat nginx error log collection."
      fi
    fi
  fi

  # Filebeat system logs module
  if [[ -f /etc/filebeat/modules.d/system.yml.disabled && ! -f /etc/filebeat/modules.d/system.yml ]] && command -v filebeat >/dev/null 2>&1; then
    finding WARN "Filebeat 'system' logs module is disabled (/etc/filebeat/modules.d/system.yml.disabled)."
    if ask_yes_no "Enable Filebeat system logs module (filebeat modules enable system)?"; then
      record_created_file /etc/filebeat/modules.d/system.yml
      if filebeat modules enable system >/dev/null 2>&1 && filebeat test config >/dev/null 2>&1; then
        restart_or_rollback filebeat && finding FIXED "Enabled Filebeat system logs module."
        log_loop
      else
        filebeat modules disable system >/dev/null 2>&1 || true
        finding WARN "Filebeat system module enable/test failed — reverted."
      fi
    fi
  fi

  # Bind9
  if is_critical_service bind9 && [[ -f /etc/bind/named.conf.options ]]; then
    local bf bhits
    for bf in /etc/bind/named.conf*; do
      [[ -f "$bf" ]] || continue
      bhits="$(grep -nE '^[[:space:]]*allow-transfer[[:space:]]*\{[^}]*(/[0-9]+|localnets)[^}]*\}' "$bf")"
      [[ -n "$bhits" ]] || continue
      finding HIGH "A whole network may copy the DNS zones ($bf): $(cut -d: -f2- <<< "$bhits" | xargs -d'\n')"
      readme_about secondary slave "zone transfer" "zone transfers" "second name server"
      [[ -n "$README_SAYS" ]] && finding WARN "The README mentions it: $README_SAYS"
      if ask_yes_no "Allow no zone transfer in $bf (n if there is a second name server)?" destructive; then
        backup_file "$bf"
        sed_i 's/^([[:space:]]*allow-transfer[[:space:]]*\{)[^}]*(\/[0-9]+|localnets)[^}]*\}/\1 none; }/' "$bf"
        if named-checkconf >/dev/null 2>&1; then
          restart_active "$bf" named bind9 && finding FIXED "Nobody can copy the zones in $bf any more."
        else
          restore_backup "$bf"
          finding WARN "named-checkconf refused the change, so $bf was restored."
        fi
      fi
    done
    if grep -rqE 'allow-transfer[[:space:]]*\{[[:space:]]*any' /etc/bind/ 2>/dev/null; then
      finding HIGH "Bind9 allows zone transfers to 'any'!"
      if ask_yes_no "Restrict Bind9 allow-transfer from 'any' to 'none' in /etc/bind/named.conf*?"; then
        local _bf _btmp
        for _bf in /etc/bind/named.conf /etc/bind/named.conf.options /etc/bind/named.conf.local; do
          [[ -f "$_bf" ]] || continue
          grep -qE 'allow-transfer[[:space:]]*\{[[:space:]]*any' "$_bf" || continue
          _btmp="$(mktemp)"
          cp -a "$_bf" "$_btmp"
          sed_i 's/(allow-transfer[[:space:]]*\{[[:space:]]*)any/\1none/g' "$_btmp"
          if ! command -v named-checkconf >/dev/null 2>&1 || named-checkconf "$_btmp" >/dev/null 2>&1; then
            backup_file "$_bf"
            cat "$_btmp" > "$_bf" || EDIT_ERR=1
            rm -f "$_btmp"
            finding FIXED "Restricted allow-transfer to 'none' in $_bf."
          else
            rm -f "$_btmp"
            finding CRITICAL "named-checkconf failed on staged $_bf — left untouched!"
          fi
        done
        restart_active /etc/bind/named.conf.options named bind9 || true
      fi
    fi
    if ! grep -qE 'version[[:space:]]+"none";' /etc/bind/named.conf.options; then
      # A second name server gets its copy only if the README's sentence about it is respected
      local bopt='version "none";'
      if ! grep -qE '^[[:space:]]*allow-transfer' /etc/bind/named.conf.options; then
        README_TEXT="$(readme_lines 'dns|zone|name ?server|bind|secondary|slave')" keep_by_readme secondary slave "second name server" zone zones ns2 || { [[ -z "$RISK" ]] && bopt+=$'\\n\tallow-transfer { none; };'; }
      fi
      if ask_yes_no "Add $(sed 's/\\n\t/ and /' <<< "$bopt") to Bind9 named.conf.options?"; then
        local _btmp2
        _btmp2="$(mktemp)"
        cp -a /etc/bind/named.conf.options "$_btmp2"
        sed_i "/options[[:space:]]*\\{/a \\\\t$bopt" "$_btmp2"
        if ! command -v named-checkconf >/dev/null 2>&1 || named-checkconf "$_btmp2" >/dev/null 2>&1; then
          backup_file /etc/bind/named.conf.options
          cat "$_btmp2" > /etc/bind/named.conf.options || EDIT_ERR=1
          rm -f "$_btmp2"
          restart_active /etc/bind/named.conf.options named bind9 && finding FIXED "Hardened Bind9."
        else
          rm -f "$_btmp2"
          finding CRITICAL "named-checkconf failed on staged named.conf.options — left untouched!"
        fi
      fi
    fi
  fi

  # Postfix
  if is_critical_service postfix && command -v postconf >/dev/null 2>&1 && [[ ! -s /etc/postfix/main.cf ]]; then
    finding INFO "Postfix is installed, but was never set up on this computer itself (/etc/postfix/main.cf is missing), so there is nothing to harden."
  elif is_critical_service postfix && command -v postconf >/dev/null 2>&1; then
    if [[ "$(postconf -h mynetworks 2>/dev/null || true)" == *"0.0.0.0/0"* ]]; then
      finding CRITICAL "Postfix mynetworks contains 0.0.0.0/0 (OPEN RELAY)!"
      if ask_yes_no "Accept mail for other servers only from this computer (n if other computers send through it: then set mynetworks by hand)?" destructive; then
        backup_file /etc/postfix/main.cf
        try postconf -e "mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"
        restart_or_rollback postfix /etc/postfix/main.cf && finding FIXED "Postfix is no open relay any more."
      fi
    fi
    [[ "$(postconf -h disable_vrfy_command 2>/dev/null)" == "yes" ]] || finding WARN "Postfix allows VRFY, which reveals user names (disable_vrfy_command = no)."
    if ask_yes_no "Harden Postfix (disable_vrfy_command=yes, smtpd_helo_required=yes, minimal smtpd_banner)?"; then
      backup_file /etc/postfix/main.cf
      try postconf -e "disable_vrfy_command = yes" "smtpd_helo_required = yes" 'smtpd_banner = $myhostname ESMTP'
      restart_or_rollback postfix /etc/postfix/main.cf && finding FIXED "Hardened Postfix."
    fi
  fi

  # Dovecot
  if (is_critical_service dovecot || [[ -d /etc/dovecot/conf.d ]]) && [[ -f /etc/dovecot/conf.d/10-ssl.conf ]]; then
    if grep -qE '^[[:space:]]*ssl[[:space:]]*=[[:space:]]*no' /etc/dovecot/conf.d/10-ssl.conf; then
      finding HIGH "Dovecot SSL/TLS is disabled (ssl = no) in /etc/dovecot/conf.d/10-ssl.conf!"
      if ask_yes_no "Enable required SSL/TLS in Dovecot (ssl = required, TLSv1.2+, disable_plaintext_auth = yes)?"; then
        backup_file /etc/dovecot/conf.d/10-ssl.conf
        sed_i 's/^[[:space:]]*ssl[[:space:]]*=[[:space:]]*no/ssl = required/' /etc/dovecot/conf.d/10-ssl.conf
        if grep -qE '^#?[[:space:]]*ssl_min_protocol[[:space:]]*=' /etc/dovecot/conf.d/10-ssl.conf; then
          sed_i 's/^#?[[:space:]]*ssl_min_protocol[[:space:]]*=.*/ssl_min_protocol = TLSv1.2/' /etc/dovecot/conf.d/10-ssl.conf
        else
          printf '\nssl_min_protocol = TLSv1.2\n' >> /etc/dovecot/conf.d/10-ssl.conf
        fi
        if [[ -f /etc/dovecot/conf.d/10-auth.conf ]]; then
          backup_file /etc/dovecot/conf.d/10-auth.conf
          sed_i 's/^#?[[:space:]]*disable_plaintext_auth[[:space:]]*=.*/disable_plaintext_auth = yes/' /etc/dovecot/conf.d/10-auth.conf
        fi
        restart_or_rollback dovecot /etc/dovecot/conf.d/10-ssl.conf && finding FIXED "Enabled required SSL/TLS (TLSv1.2+) and disabled plaintext auth in Dovecot."
      fi
    fi
  fi

  # Dovecot plaintext logins (also when ssl is already on)
  local dc_auth=/etc/dovecot/conf.d/10-auth.conf
  if [[ -f "$dc_auth" ]] && grep -qE '^[[:space:]]*disable_plaintext_auth[[:space:]]*=[[:space:]]*no' "$dc_auth"; then
    finding HIGH "Dovecot accepts plaintext logins without TLS (disable_plaintext_auth = no)!"
    if ask_yes_no "Set disable_plaintext_auth = yes in $dc_auth?"; then
      set_kv_file "$dc_auth" disable_plaintext_auth " = " yes
      restart_or_rollback dovecot "$dc_auth" && finding FIXED "Disabled plaintext logins in Dovecot."
    fi
  fi

  # Roundcube webmail
  local rc_cfg="" rc_root=""
  for rc_cfg in /var/www/html/config/config.inc.php /etc/roundcube/config.inc.php; do
    [[ -f "$rc_cfg" ]] || continue
    rc_root="$(dirname "$(dirname "$rc_cfg")")"
    if [[ -d "$rc_root/installer" ]]; then
      finding HIGH "Roundcube installer directory is still exposed: $rc_root/installer"
      if ask_yes_no "Remove exposed Roundcube installer directory ($rc_root/installer)?" destructive; then
        backup_file "$rc_root/installer"
        rm -rf "$rc_root/installer" && finding FIXED "Removed $rc_root/installer."
      fi
    fi
    if grep -qE "\\\$config\['enable_installer'\][[:space:]]*=[[:space:]]*true" "$rc_cfg"; then
      finding HIGH "Roundcube enable_installer is set to true in $rc_cfg!"
      if ask_yes_no "Disable Roundcube installer in $rc_cfg?"; then
        backup_file "$rc_cfg"
        sed_i "s/(\\\$config\['enable_installer'\][[:space:]]*=[[:space:]]*)true/\1false/" "$rc_cfg"
        finding FIXED "Set enable_installer = false in $rc_cfg."
      fi
    fi
    if grep -qE "^[[:space:]]*\\\$config\['db_dsnw'\].*sqlite:.*mode=064[67]" "$rc_cfg"; then
      finding HIGH "Roundcube SQLite DSN uses world-writable mode in $rc_cfg!"
      if ask_yes_no "Tighten Roundcube SQLite DSN mode to 0640 in $rc_cfg?"; then
        backup_file "$rc_cfg"
        sed_i 's/mode=064[67]/mode=0640/g' "$rc_cfg"
        finding FIXED "Tightened Roundcube SQLite DSN mode to 0640."
      fi
    fi
    if grep -qE "\\\$config\['imap_host'\][[:space:]]*=[[:space:]]*'localhost:143'" "$rc_cfg"; then
      finding WARN "Roundcube connects to IMAP over plaintext localhost:143 in $rc_cfg (enable ssl://localhost:993 if Dovecot SSL is active)."
    fi
  done

  # PostgreSQL
  if is_critical_service postgresql || [[ -d /etc/postgresql ]]; then
    local _pg_hba _pg_conf _pg_changed=0 _pg_roles _pg_nopw _pg_method _pg_admin
    pg_sql() { (cd / && timeout 15 runuser -u postgres -- psql -w -p "$_pg_port" -Atc "$1" 2>/dev/null); }
    local _pg_port
    local _pg_hbas=(/etc/postgresql/*/*/pg_hba.conf) _pg_other
    while IFS= read -r _pg_other; do
      [[ -f "$_pg_other" ]] && ! in_list "$_pg_other" "${_pg_hbas[*]}" || continue
      finding HIGH "PostgreSQL does not read /etc/postgresql/.../pg_hba.conf but $_pg_other (hba_file). A different file decides who may sign in."
      _pg_hbas+=("$_pg_other")
    done < <(grep -hsE "^[[:space:]]*hba_file[[:space:]]*=" /etc/postgresql/*/*/postgresql.conf /etc/postgresql/*/*/conf.d/*.conf /var/lib/postgresql/*/*/postgresql.auto.conf | sed -nE "s/^[^=]*=[[:space:]]*'([^']+)'.*/\1/p" | sort -u)
    for _pg_hba in "${_pg_hbas[@]}"; do
      [[ -f "$_pg_hba" ]] || continue
      if grep -qE '^[[:space:]]*(local|host[a-z]*)[[:space:]].*[[:space:]]trust([[:space:]]|$)' "$_pg_hba"; then
        finding HIGH "PostgreSQL $_pg_hba contains 'trust' authentication: everybody is let in without a password!"
        _pg_port="$(sed -nE "s/^[[:space:]]*port[[:space:]]*=[[:space:]]*'?([0-9]+).*/\1/p" "${_pg_hba%/*}/postgresql.conf" 2>/dev/null | tail -n1)"
        _pg_port="${_pg_port:-5432}"
        # Roles that lived on "trust" often have no password, and would be locked out
        _pg_nopw="$(pg_sql "select rolname from pg_authid where rolcanlogin and rolpassword is null and rolname <> 'postgres'" | tr '\n' ' ')"
        _pg_roles="$(pg_sql "select rolname from pg_authid where rolpassword like 'md5%'" | tr '\n' ' ')"
        _pg_admin="$(pg_sql 'select 1')"
        [[ "$_pg_admin" == 1 ]] || finding WARN "Could not ask the database on port $_pg_port which roles have no password; these would be locked out."
        # scram does not accept passwords that are still stored as MD5; "md5" accepts both kinds
        _pg_method="scram-sha-256"
        [[ -n "$_pg_roles" || "$_pg_hba" == /etc/postgresql/[89].* ]] && _pg_method="md5"
        [[ -n "$_pg_nopw" ]] && finding WARN "PostgreSQL role(s) without a password: $_pg_nopw- programs that use them over the network stop working until you set one: su postgres -c 'psql' and then \\password NAME"
        if ask_yes_no "Replace 'trust' in $_pg_hba: 'peer' for local connections (Linux user = database user), '$_pg_method' (password) for network connections?" destructive; then
          backup_file "$_pg_hba"
          sed_i '/^[[:space:]]*local[[:space:]]/ s/([[:space:]])trust([[:space:]]|$)/\1peer\2/; /^[[:space:]]*host[a-z]*[[:space:]]/ s/([[:space:]])trust([[:space:]]|$)/\1'"$_pg_method"'\2/' "$_pg_hba"
          if unit_active postgresql; then
            try systemctl reload postgresql
            sleep 1
            if [[ "$_pg_admin" == 1 && "$(pg_sql 'select 1')" != 1 ]]; then
              restore_backup "$_pg_hba"
              systemctl reload postgresql >/dev/null 2>&1
              finding CRITICAL "The database administrator (postgres) could not log in any more, so $_pg_hba was restored. Edit it by hand."
              continue
            fi
          fi
          finding FIXED "Replaced 'trust' in $_pg_hba (local: peer, network: $_pg_method)."
        fi
      fi
    done
    local pg_old
    for pg_old in $(runuser -u postgres -- psql -w -Atc "select rolname from pg_roles where rolcanlogin and rolname <> 'postgres'" 2>/dev/null | grep -E '^[A-Za-z0-9_.-]+$'); do
      in_list "$pg_old" "$GONE_USERS" || continue
      finding HIGH "The database still has the role '$pg_old' of the account that was removed, and it can sign in."
      if ask_yes_no "Take the right to sign in from the database role '$pg_old'? Its tables stay" destructive; then
        if runuser -u postgres -- psql -w -qc "alter role \"$pg_old\" nologin nosuperuser" >/dev/null 2>&1; then finding FIXED "'$pg_old' cannot sign in to the database any more."; else finding WARN "Could not change the role '$pg_old'."; fi
      fi
    done
    local _pg_ident _pg_ihit
    for _pg_ident in /etc/postgresql/*/*/pg_ident.conf; do
      [[ -f "$_pg_ident" ]] || continue
      _pg_ihit="$(awk '/^[ \t]*(#|$)/ {next} {gsub(/"/, "")} ($3 == "postgres" || $3 == "all" || $3 ~ /^\// || $3 ~ /^\\1/) && $2 != "postgres" && $2 != "root" {print NR ":" $0}' "$_pg_ident")"
      while IFS= read -r hit; do
        [[ -n "$hit" ]] || continue
        read -r _ u _ <<< "${hit#*:}"
        [[ "$u" != /* ]] && in_users "$u" "$AUTHORIZED_ADMINS $CURRENT_ADMIN" && continue
        finding CRITICAL "In PostgreSQL the Linux user(s) '$u' may be the administrator of the database without a password ($_pg_ident): ${hit#*:}"
        readme_about "$u"; [[ "$u" != /* && -n "$README_SAYS" ]] && finding WARN "The README says about it: $README_SAYS"
        if ask_yes_no "Comment out this line in $_pg_ident?" destructive; then
          comment_hits "$_pg_ident" "$hit" || EDIT_ERR=1
          unit_active postgresql && try systemctl reload postgresql
          finding FIXED "The line in $_pg_ident has no effect any more."
        fi
      done <<< "$_pg_ihit"
    done
    local pg_super
    for pg_super in $(runuser -u postgres -- psql -w -Atc "select rolname from pg_roles where rolsuper and rolname <> 'postgres'" 2>/dev/null | grep -E '^[A-Za-z0-9_-]+$'); do
      finding HIGH "The PostgreSQL role '$pg_super' may do everything in the database (superuser)."
      readme_about "$pg_super"
      [[ -n "$README_SAYS" ]] && finding WARN "The README says about it: $README_SAYS"
      if ask_yes_no "Take the superuser right from '$pg_super'? It keeps its other rights" destructive; then
        if runuser -u postgres -- psql -w -qc "alter role \"$pg_super\" nosuperuser" >/dev/null 2>&1; then finding FIXED "'$pg_super' is no superuser any more."; else finding WARN "Could not change the role."; fi
      fi
    done
    # "ALTER SYSTEM" writes to postgresql.auto.conf, which wins over postgresql.conf; so do files in conf.d
    local _pg_auto _pg_open="^[[:space:]]*listen_addresses[[:space:]]*=[[:space:]]*'[^']*([*]|0\\.0\\.0\\.0|::)"
    for _pg_conf in /etc/postgresql/*/*/postgresql.conf; do
      [[ -f "$_pg_conf" ]] || continue
      _pg_auto="$(dirname "$_pg_conf")"; _pg_auto="/var/lib/postgresql/${_pg_auto#/etc/postgresql/}/postgresql.auto.conf"
      my_bad="$(grep -lsE "$_pg_open" "$_pg_conf" "$(dirname "$_pg_conf")"/conf.d/*.conf "$_pg_auto" | xargs)"
      [[ -n "$my_bad" ]] || continue
      finding WARN "PostgreSQL listens on all interfaces, set in: $my_bad"
      if ask_yes_no "Let PostgreSQL accept only connections from this computer (n if the README lets other computers use it)?" destructive; then
        for mycnf in $my_bad; do
          backup_file "$mycnf"
          sed_i "s~^[[:space:]]*listen_addresses[[:space:]]*=.*~listen_addresses = 'localhost'~" "$mycnf"
        done
        _pg_changed=1
        finding FIXED "PostgreSQL listens only on 'localhost' ($my_bad)."
      fi
    done
    if [[ $_pg_changed -eq 1 ]] && unit_active postgresql; then
      restart_or_rollback postgresql
    fi
  fi

  sec_containers

  # Docker
  if command -v docker >/dev/null 2>&1 || [[ -f /etc/docker/daemon.json ]]; then
    local dgrp du
    dgrp="$(getent group docker 2>/dev/null | cut -d: -f4 || true)"
    if [[ -n "$dgrp" ]]; then
      finding WARN "Users in 'docker' group (root-equivalent): $dgrp"
      if [[ -n "$AUTHORIZED_ADMINS" ]]; then
        for du in ${dgrp//,/ }; do
          [[ -z "$du" ]] && continue
          if ! in_users "$du" "$AUTHORIZED_ADMINS"; then
            finding HIGH "Non-admin user '$du' is in root-equivalent 'docker' group!"
            if ask_yes_no "Remove '$du' from 'docker' group (gpasswd -d)?" destructive; then
              backup_file /etc/group
              gpasswd -d "$du" docker >/dev/null 2>&1 && finding FIXED "Removed '$du' from docker group."
            fi
          fi
        done
      fi
    fi
    if grep -q ':2375 ' < <(ss -tulnp 2>/dev/null); then
      finding CRITICAL "Unencrypted Docker daemon exposed on TCP port 2375!"
    fi
    if [[ -f /etc/docker/daemon.json ]]; then
      grep -q '"no-new-privileges"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json \
        || finding WARN "Docker daemon.json is missing '\"no-new-privileges\": true'."
      grep -q '"icc"[[:space:]]*:[[:space:]]*false' /etc/docker/daemon.json \
        || finding WARN "Docker daemon.json is missing '\"icc\": false'."
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 9: Kernel & Network Hardening (34 sysctl keys + core dumps)
# -----------------------------------------------------------------------------
sec_kernel() {
  banner "9. Kernel & Network Hardening (34 sysctl keys & core dumps)"
  check_files_immutable "Sysctl" /etc/sysctl.conf /etc/sysctl.d/*.conf

  local sysctl_kv=(
    "net.ipv4.tcp_syncookies=1"
    "net.ipv4.tcp_rfc1337=1"
    "net.ipv4.conf.all.rp_filter=1"
    "net.ipv4.conf.default.rp_filter=1"
    "net.ipv4.conf.all.accept_redirects=0"
    "net.ipv4.conf.default.accept_redirects=0"
    "net.ipv4.conf.all.secure_redirects=0"
    "net.ipv4.conf.default.secure_redirects=0"
    "net.ipv4.conf.all.send_redirects=0"
    "net.ipv4.conf.default.send_redirects=0"
    "net.ipv4.conf.all.accept_source_route=0"
    "net.ipv4.conf.default.accept_source_route=0"
    "net.ipv4.conf.all.log_martians=1"
    "net.ipv4.conf.default.log_martians=1"
    "net.ipv4.icmp_echo_ignore_broadcasts=1"
    "net.ipv4.icmp_ignore_bogus_error_responses=1"
    "net.ipv6.conf.all.accept_redirects=0"
    "net.ipv6.conf.default.accept_redirects=0"
    "net.ipv6.conf.all.accept_source_route=0"
    "net.ipv6.conf.default.accept_source_route=0"
    "kernel.randomize_va_space=2"
    "kernel.kptr_restrict=1"
    "kernel.dmesg_restrict=1"
    "kernel.yama.ptrace_scope=1"
    "kernel.sysrq=0"
    "kernel.unprivileged_bpf_disabled=1"
    "net.core.bpf_jit_harden=2"
    "fs.suid_dumpable=0"
    "fs.protected_hardlinks=1"
    "fs.protected_symlinks=1"
    "fs.protected_fifos=2"
    "fs.protected_regular=2"
    "dev.tty.ldisc_autoload=0"
  )

  # Gate IP forwarding off unless router/vpn/docker is critical
  if forwarding_needed; then
    finding WARN "Packet forwarding is not switched off, because a VPN, router, container or virtual machine seems to need it. If not: sysctl net.ipv4.ip_forward=0."
  elif [[ -n "$(ls /var/run/docker/containerd 2>/dev/null)" ]] && [[ -n "$(docker ps -q 2>/dev/null)" ]]; then
    finding WARN "Containers are running, so packet forwarding is not switched off."
  else
    sysctl_kv+=("net.ipv4.ip_forward=0" "net.ipv6.conf.all.forwarding=0")
  fi

  local item k v cur drifts=0 i
  # A higher value of these two is stricter: keep it
  for i in "${!sysctl_kv[@]}"; do
    k="${sysctl_kv[i]%%=*}"; v="${sysctl_kv[i]#*=}"
    [[ "$k" == kernel.kptr_restrict || "$k" == kernel.yama.ptrace_scope ]] || continue
    for cur in $(sysctl -n "$k" 2>/dev/null) $(sed -nE "s~^[[:space:]]*${k//./[./]}[[:space:]]*=[[:space:]]*([0-9]).*~\1~p" /etc/sysctl.conf /etc/sysctl.d/*.conf 2>/dev/null); do
      [[ "$cur" =~ ^[23]$ ]] && (( cur > v )) && v="$cur"
    done
    sysctl_kv[i]="$k=$v"
  done
  for item in "${sysctl_kv[@]}"; do
    k="${item%%=*}"; v="${item#*=}"
    cur="$(sysctl -n "$k" 2>/dev/null || echo "N/A")"
    if [[ "$cur" != "N/A" && "$cur" != "$v" ]]; then
      drifts=$((drifts + 1))
      [[ "$k" == "net.ipv4.ip_forward" || "$k" == "net.ipv4.tcp_syncookies" ]] && finding HIGH "$k is $cur (expected $v)!"
    fi
  done
  finding INFO "Detected $drifts sysctl parameter(s) differing from hardened defaults."
  local sc_bad
  sc_bad="$(for item in "${sysctl_kv[@]}"; do
    k="${item%%=*}"; v="${item#*=}"
    grep -HE "^[[:space:]]*-?${k//./[./]}[[:space:]]*=" /etc/sysctl.conf /etc/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /etc/ufw/sysctl.conf 2>/dev/null | grep -vE "=[[:space:]]*${v}[[:space:]]*$"
  done | sort -u | tr '\n' ';')"
  [[ -n "$sc_bad" ]] && finding WARN "Weaker sysctl values set in files (they return after a reboot): $sc_bad"

  if (( drifts == 0 )) && [[ -z "$sc_bad" ]] && cmp -s /etc/sysctl.d/99-ccp-hardening.conf <(echo "# Managed by cp-super-harden.sh"; printf '%s\n' "${sysctl_kv[@]}" | sed 's/=/ = /') \
     && grep -qE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf 2>/dev/null; then
    finding INFO "Kernel settings are already hardened."
  elif ask_yes_no "Apply all ${#sysctl_kv[@]} sysctl settings to /etc/sysctl.conf, neutralize conflicting drop-ins, and disable core dumps?"; then
    local conf="/etc/sysctl.conf" dropin real_conf real_dropin esc_k
    real_conf="$(readlink -f "$conf" 2>/dev/null || echo "$conf")"

    # Clean any prior # DISABLED-BY-CCP lines left in /etc/sysctl.conf by older versions
    if [[ -f "$conf" ]] && grep -q '# DISABLED-BY-CCP:' "$conf"; then
      backup_file "$conf"
      sed_i '/^# DISABLED-BY-CCP: /d' "$conf"
    fi

    # Collect real (non-symlink) drop-ins + unowned vendor sysctl files
    local dropins=()
    for dropin in /etc/sysctl.d/*.conf /run/sysctl.d/*.conf; do
      [[ -f "$dropin" && ! -L "$dropin" ]] || continue
      real_dropin="$(readlink -f "$dropin" 2>/dev/null || echo "$dropin")"
      [[ "$real_dropin" == "$real_conf" ]] && continue
      dropins+=("$dropin")
    done
    for dropin in /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf; do
      [[ -f "$dropin" && ! -L "$dropin" ]] || continue
      if not_owned "$dropin"; then
        dropins+=("$dropin")
      fi
    done

    for item in "${sysctl_kv[@]}"; do
      k="${item%%=*}"; v="${item#*=}"
      esc_k="-?${k//./[./]}"   # net/ipv4/ip_forward is the same as net.ipv4.ip_forward
      if grep -qE "^[[:space:]]*(-|${k//./[./]}[[:space:]]*=)" "$conf" && grep -qE "^[[:space:]]*(-${k//./[./]}|${k//.//})[[:space:]]*=" "$conf"; then
        backup_file "$conf"
        sed_i "s~^[[:space:]]*-?${k//./[./]}[[:space:]]*=~$k =~" "$conf"
      fi
      set_kv_file "$conf" "$k" " = " "$v"
      for dropin in "${dropins[@]}"; do
        if grep -qvE "=[[:space:]]*${v}[[:space:]]*$" < <(grep -E "^[[:space:]]*${esc_k}[[:space:]]*=" "$dropin"); then
          backup_file "$dropin"
          sed_i "s~^[[:space:]]*(${esc_k}[[:space:]]*=.*)~# DISABLED-BY-CCP: \1~" "$dropin"
        fi
      done
      # UFW loads its own file each time it starts
      if grep -qvE "=[[:space:]]*${v}[[:space:]]*$" < <(grep -sE "^[[:space:]]*${esc_k}[[:space:]]*=" /etc/ufw/sysctl.conf); then
        backup_file /etc/ufw/sysctl.conf
        sed_i "s~^([[:space:]]*${esc_k}[[:space:]]*=).*~\1$v~" /etc/ufw/sysctl.conf
      fi
    done

    sysctl --system >/dev/null 2>&1 || true

    # Persist ALL hardened sysctl keys in /etc/sysctl.d/99-ccp-hardening.conf (overrides vendor drop-ins on reboot)
    local _sc99="/etc/sysctl.d/99-ccp-hardening.conf"
    [[ -f "$_sc99" ]] && backup_file "$_sc99" || record_created_file "$_sc99"
    {
      echo "# Managed by cp-super-harden.sh"
      for item in "${sysctl_kv[@]}"; do
        k="${item%%=*}"; v="${item#*=}"
        printf '%s = %s\n' "$k" "$v"
      done
    } > "$_sc99"
    local _sr_if
    for _sr_if in /proc/sys/net/ipv4/conf/*/send_redirects; do
      [[ -e "$_sr_if" ]] || continue
      sysctl -w "net.ipv4.conf.$(basename "$(dirname "$_sr_if")").send_redirects=0" >/dev/null 2>&1 || true
    done

    # UFW loads its own sysctl file each time it starts and ships log_martians=0 there
    if [[ -f /etc/ufw/sysctl.conf ]] && grep -qE '^[[:space:]]*net[/.]ipv4[/.]conf[/.](all|default)[/.]log_martians[[:space:]]*=[[:space:]]*0' /etc/ufw/sysctl.conf; then
      backup_file /etc/ufw/sysctl.conf
      sed_i 's~^([[:space:]]*net[/.]ipv4[/.]conf[/.](all|default)[/.]log_martians[[:space:]]*=[[:space:]]*)0~\11~' /etc/ufw/sysctl.conf
    fi

    # Enforce directly via sysctl -w and verify every live key
    local still_wrong=0
    for item in "${sysctl_kv[@]}"; do
      k="${item%%=*}"; v="${item#*=}"
      cur="$(sysctl -n "$k" 2>/dev/null || echo "N/A")"
      if [[ "$cur" != "N/A" && "$cur" != "$v" ]]; then
        sysctl -w "${k}=${v}" >/dev/null 2>&1 || true
        cur="$(sysctl -n "$k" 2>/dev/null || echo "N/A")"
        if [[ "$cur" != "$v" ]]; then
          still_wrong=$((still_wrong + 1))
          finding WARN "Sysctl '$k' remained '$cur' (wanted '$v')."
        fi
      fi
    done
    if (( still_wrong == 0 )); then
      finding FIXED "Applied ${#sysctl_kv[@]} sysctl settings to /etc/sysctl.conf."
    else
      finding WARN "Wrote ${#sysctl_kv[@]} sysctl settings, but $still_wrong did not take effect (listed above)."
    fi

    # Disable apport so fs.suid_dumpable=0 persists across reboots
    if [[ -f /etc/default/apport ]] && grep -qE '^[[:space:]]*enabled[[:space:]]*=[[:space:]]*1' /etc/default/apport; then
      finding WARN "apport is enabled in /etc/default/apport and may reset fs.suid_dumpable=2 on reboot."
      if ask_yes_no "Disable apport (/etc/default/apport enabled=0 + stop/disable service)?"; then
        backup_file /etc/default/apport
        sed_i 's/^[[:space:]]*enabled[[:space:]]*=[[:space:]]*1/enabled=0/' /etc/default/apport
        for k in apport.service apport-autoreport.timer apport-autoreport.path; do unit_exists "$k" && record_unit "$k"; done
        systemctl disable --now apport.service apport-autoreport.timer apport-autoreport.path >/dev/null 2>&1 || true
        sysctl -w fs.suid_dumpable=0 >/dev/null 2>&1 || true
        finding FIXED "Disabled apport so fs.suid_dumpable=0 persists across reboots."
      fi
    fi

    # Disable core dumps in limits.conf, limits.d, and systemd coredump.conf
    if [[ -f /etc/security/limits.conf ]]; then
      backup_file /etc/security/limits.conf
      end_line /etc/security/limits.conf
      grep -qE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf \
        || printf '* hard core 0\n' >> /etc/security/limits.conf
    fi
    local lf
    for lf in /etc/security/limits.d/*.conf; do
      [[ -f "$lf" ]] || continue
      if grep -qE '^[[:space:]]*[^#].*[[:space:]]core[[:space:]]+[1-9]' "$lf"; then
        backup_file "$lf"
        sed_i '/^[[:space:]]*[^#].*[[:space:]]core[[:space:]]+[1-9]/ s/^/# DISABLED-BY-CCP: /' "$lf"
      fi
    done
    if [[ -f /etc/systemd/coredump.conf ]]; then
      set_ini_key /etc/systemd/coredump.conf Coredump Storage none
      set_ini_key /etc/systemd/coredump.conf Coredump ProcessSizeMax 0
    fi
    finding FIXED "Disabled core dumps (limits.conf & coredump.conf)."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 10: Prohibited Software (APT, Snap, Flatpak & Loose Binaries)
# -----------------------------------------------------------------------------
install_hooks() {
  # install_hooks show FILE: the commands that APT or dpkg run at every installation, one per line as "N<TAB>command"
  # install_hooks off FILE N: comment out number N
  local mode="$1" file="$2" n="${3:-0}" tmp
  if [[ "$file" == /etc/dpkg/* ]]; then
    if [[ "$mode" == show ]]; then
      grep -nE '^[[:space:]]*(pre-invoke|post-invoke|status-logger)[[:space:]=]' "$file" | sed -E 's/^([0-9]+):[[:space:]]*[a-z-]+[[:space:]=]+/\1\t/'
    else
      comment_hits "$file" "$n:"
    fi
    return
  fi
  tmp="$(mktemp)"
  MODE_="$mode" N="$n" perl -0777 -ne '
    my ($src, $n) = ($_, 0);
    my $q = qr/"[^"]*"/;
    (my $s = $src) =~ s{($q)|(//[^\n]*|/\*.*?\*/|^[ \t]*\#[^\n]*)}{ defined $1 ? $1 : do { (my $c = $2) =~ s/[^\n]/ /g; $c } }gmse;
    my @cut;
    while ($s =~ m{((?:[\w-]+::)*(?:Pre|Post)-(?:Invoke[\w-]*|Install-Pkgs)\s*(\{(?:[^{}"]|$q)*\}|(?:::)?\s*$q)\s*;)}gi) {
      my ($from, $to, $body) = ($-[1], $+[1], $2);
      $n++;
      if ($ENV{MODE_} eq "show") {
        my @c = map { s/^"|"$//gr } $body =~ /$q/g;
        next unless @c;
        (my $c = join(" ; ", @c)) =~ s/\s+/ /g;
        print "$n\t$c\n";
      } elsif ($n == $ENV{N}) { @cut = ($from, $to) }
    }
    if ($ENV{MODE_} eq "off") {
      my ($a, $m, $z) = @cut ? (substr($src, 0, $cut[0]), substr($src, $cut[0], $cut[1] - $cut[0]), substr($src, $cut[1])) : ($src, "", "");
      if (@cut) {
        $m =~ s{^}{// DISABLED-BY-CCP: }gm;
        $a .= "\n" if $a =~ /[^\n]\z/ && $a !~ /(?:\A|\n)[ \t]*\z/;
        $z = "\n$z" if $z =~ /\A[^\n]*\S/;
      }
      print $a, $m, $z;
    }' "$file" > "$tmp" 2>/dev/null
  if [[ "$mode" == show ]]; then
    cat "$tmp"
  else
    backup_file "$file"
    cat "$tmp" > "$file" || EDIT_ERR=1
    if ! apt-config dump >/dev/null 2>&1; then restore_backup "$file"; rm -f "$tmp"; return 1; fi
  fi
  rm -f "$tmp"
}

pip_script_ok() {
  # Did pip install this program, and is it unchanged? pip writes down a checksum of each file
  local sum
  sum="$(python3 -I -c 'import base64, hashlib, sys; print(base64.urlsafe_b64encode(hashlib.sha256(open(sys.argv[1], "rb").read()).digest()).decode().rstrip("="))' "$1" 2>/dev/null)"
  # not as a pipe: with pipefail, a missing folder would count as "no"
  [[ -n "$sum" ]] && grep -q '^\.\./.*bin/' < <(grep -hsF "/${1##*/},sha256=$sum," /usr/local/lib/python3*/dist-packages/*.dist-info/RECORD /usr/local/lib/python3*/site-packages/*.dist-info/RECORD)
}

foreign_programs() {
  # Programs and scripts named in a command that belong to no package
  local tok prog
  # systemd allows - + @ ! : in front of a path
  for tok in $(grep -oE '[A-Za-z0-9._/+-]+' <<< "$1" | sed -E 's~^[-+]+/~/~' | sort -u); do
    if [[ "$tok" == /* ]]; then prog="$tok"; else prog="$(type -P "$tok" 2>/dev/null)" || continue; fi
    [[ -f "$prog" ]] && not_owned "$prog" && not_owned "$(readlink -f "$prog")" || continue
    [[ -x "$prog" || "$(head -c2 "$prog" 2>/dev/null | tr -d '\0')" == '#!' ]] || grep -qE "(sh|python3?|perl|source|\\.)[[:space:]]+([^;|&]*[[:space:]])?${prog//./\\.}" <<< "$1" || continue
    echo "$prog"
  done
}

HOOKS_CHECKED=0
check_install_hooks() {
  # Runs before the first section that installs or removes packages: that would start the hooks
  (( HOOKS_CHECKED == 1 )) && return
  HOOKS_CHECKED=1
  local file n cmd progs prog included
  # "#include" looks like a comment, but APT reads that file too
  included="$(grep -hsE '^[[:space:]]*#include[[:space:]]' /etc/apt/apt.conf /etc/apt/apt.conf.d/* | grep -oE '/[^";[:space:]]+' | sort -u)"
  for file in $included; do
    [[ -d "$file" ]] && included+=" $(ls -d "$file"/* 2>/dev/null)"
    finding WARN "APT also reads $file (an #include line in /etc/apt/apt.conf.d)."
  done
  for file in /etc/apt/apt.conf /etc/apt/apt.conf.d/* $included /etc/dpkg/dpkg.cfg /etc/dpkg/dpkg.cfg.d/*; do
    if [[ -f "$file" ]] && is_stock_file "$file"; then
      # The file is as its package made it, but the program that it starts may not be: "[ ! -x /usr/lib/x ] || /usr/lib/x"
      while IFS=$'\t' read -r n cmd <&4; do
        for prog in $(foreign_programs "$cmd"); do
          finding CRITICAL "Every installation or update of a package runs a program that belongs to no package ($prog): $cmd ($file)"
          keep_by_readme "$prog" "${prog##*/}" && continue
          ask_yes_no "Remove $prog, and stop it if it runs (backed up first)?" destructive || continue
          backup_file "$prog"; chattr -ia "$prog" 2>/dev/null; kill_program "$prog"
          rm -f -- "$prog" && finding FIXED "Removed $prog."
        done
      done 4< <([[ "$file" == /etc/apt/* ]] && install_hooks show "$file")
      continue
    fi
    [[ -f "$file" ]] || continue
    if [[ "$file" == /etc/apt/* ]]; then
      cmd="$(grep -niE '^[[:space:]]*Dir(::[a-z]+)*::(preferences|preferencesparts|sourcelist|sourceparts|trusted|trustedparts|main|parts)[[:space:]]+"' "$file")"
      if [[ -n "$cmd" ]]; then
        finding HIGH "APT reads its settings from another place, so /etc/apt does not count ($file): $(cut -d: -f2- <<< "$cmd" | xargs -d'\n')"
        if ask_yes_no "Comment out these line(s) in $file?" destructive; then
          backup_file "$file"
          for n in $(cut -d: -f1 <<< "$cmd"); do sed_i "${n}s~^~// DISABLED-BY-CCP: ~" "$file"; done
          if apt-config dump >/dev/null 2>&1; then finding FIXED "APT reads /etc/apt again."; else restore_backup "$file"; finding WARN "APT did not accept the change in $file: edit it by hand."; fi
        fi
      fi
    fi
    while IFS=$'\t' read -r n cmd <&4; do
      [[ -n "$cmd" ]] || continue
      # What Debian, Ubuntu and Docker put there themselves
      [[ "$cmd" =~ ^(/usr/sbin/dpkg-preconfigure\ --apt|rm\ -f(\ /var/cache/apt/[a-z/]*\*\.(deb|bin))+)(\ \|\|\ true)?$ ]] && continue
      progs="$(foreign_programs "$cmd" | xargs)"
      if [[ -n "$progs" ]]; then
        finding CRITICAL "Every installation or update of a package runs a program that belongs to no package ($progs): $cmd ($file)"
      else
        finding WARN "Every installation or update of a package runs this, check it: $cmd ($file)"
      fi
      if ask_yes_no "Switch this command off in $file (backed up first)?" destructive; then
        if install_hooks off "$file" "$n"; then
          finding FIXED "Switched off in $file: $cmd"
        else
          finding WARN "Could not change $file: edit it by hand."
          continue
        fi
        for prog in $progs; do
          ask_yes_no "Remove $prog too, and stop it if it runs (backed up first)?" destructive || continue
          detach_program "$prog"
          backup_file "$prog"
          chattr -ia "$prog" 2>/dev/null
          kill_program "$prog"
          rm -f -- "$prog" && finding FIXED "Removed $prog."
        done
      fi
    done 4< <(install_hooks show "$file" | sort -t$'\t' -k1,1nr)   # from the end, so that the numbers stay right
  done
}

sec_software() {
  check_install_hooks
  banner "10. Prohibited Software (Auto DB + Section:games + Snap/Flatpak/Loose)"

  local found_hacking=() found_games=() found_p2p=() found_remote=() found_readme=() found_rc=() review=() unclear=()
  local st sec pkg
  while IFS='|' read -r st sec pkg; do
    [[ -n "$pkg" ]] || continue
    [[ "$pkg" =~ $SCORING_REGEX ]] && continue
    if [[ "$st" == "deinstall ok config-files" ]]; then
      if [[ "$pkg" =~ $RE_PROHIB_HACKING ]] || [[ "$pkg" =~ $RE_PROHIB_GAMES ]] || { [[ "$sec" =~ $RE_SEC_GAMES ]] && [[ ! "$pkg" =~ $RE_GAME_SKIP ]]; } || [[ "$pkg" =~ $RE_PROHIB_P2P ]] || [[ "$pkg" =~ $RE_PROHIB_REMOTE ]] || in_list "$pkg" "$PROHIBITED_SOFTWARE"; then
        found_rc+=("$pkg")
      fi
      continue
    fi
    [[ "$st" == *" ok installed" ]] || continue
    # Only packages that look prohibited get the (slow) critical-service test
    if [[ "$pkg" =~ $RE_PROHIB_HACKING || "$pkg" =~ $RE_PROHIB_GAMES || "$pkg" =~ $RE_PROHIB_P2P || "$pkg" =~ $RE_PROHIB_REMOTE || "$pkg" =~ $RE_PROHIB_REVIEW ]] \
       || { [[ "$sec" =~ $RE_SEC_GAMES ]] && [[ ! "$pkg" =~ $RE_GAME_SKIP ]]; } || in_list "$pkg" "$PROHIBITED_SOFTWARE"; then
      if is_critical_service "$pkg"; then
        finding INFO "Skipping '$pkg' because it matches Critical Services."
        continue
      fi
      readme_about "$pkg" "$(pkg_stem "$pkg")"
      case $? in
        0) finding INFO "Kept '$pkg': the README says: $README_SAYS"; continue ;;
        2) finding WARN "'$pkg' looks prohibited, but the README mentions it: $README_SAYS"; unclear+=("$pkg"); continue ;;
      esac
    else
      continue
    fi
    if [[ "$pkg" =~ $RE_PROHIB_HACKING ]]; then
      found_hacking+=("$pkg")
      finding HIGH "[Hacking Tool] Prohibited APT package installed: $pkg"
    elif [[ "$pkg" =~ $RE_PROHIB_GAMES ]] || { [[ "$sec" =~ $RE_SEC_GAMES ]] && [[ ! "$pkg" =~ $RE_GAME_SKIP ]]; }; then
      found_games+=("$pkg")
      finding HIGH "[Game] Prohibited APT package installed: $pkg"
    elif [[ "$pkg" =~ $RE_PROHIB_P2P ]]; then
      found_p2p+=("$pkg")
      finding HIGH "[P2P/Torrent] Prohibited APT package installed: $pkg"
    elif [[ "$pkg" =~ $RE_PROHIB_REMOTE ]]; then
      found_remote+=("$pkg")
      finding HIGH "[Remote Access] Prohibited APT package installed: $pkg"
    elif in_list "$pkg" "$PROHIBITED_SOFTWARE"; then
      found_readme+=("$pkg")
      finding HIGH "[README] Prohibited APT package installed: $pkg"
    elif [[ "$pkg" =~ $RE_PROHIB_REVIEW ]]; then
      review+=("$pkg")
      finding WARN "[Review] Package installed (may be preinstalled/legitimate): $pkg"
    fi
  done < <(dpkg-query -W -f='${Status}|${Section}|${Package}\n' 2>/dev/null || true)

  for pkg in "${unclear[@]}"; do
    readme_about "$pkg" "$(pkg_stem "$pkg")"
    ask_yes_no "Purge '$pkg'? Read the README first: \"$README_SAYS\"" destructive && remove_packages "$pkg"
  done
  # Say before the question what else would go
  if [[ "$MODE" == "apply" ]]; then
    for pkg in "${found_hacking[@]}" "${found_games[@]}" "${found_p2p[@]}" "${found_remote[@]}" "${found_readme[@]}"; do
      sec="$(apt-get -s purge "$pkg" 2>/dev/null | awk '$1 == "Remv" || $1 == "Purg" {sub(/:.*/, "", $2); print $2}' | grep -vxF -f <(printf '%s\n' "${found_hacking[@]}" "${found_games[@]}" "${found_p2p[@]}" "${found_remote[@]}" "${found_readme[@]}") | sort -u | xargs)"
      [[ -n "$sec" ]] && finding WARN "Purging '$pkg' would also remove what depends on it: $sec"
    done
  fi

  local total_hits=$(( ${#found_hacking[@]} + ${#found_games[@]} + ${#found_p2p[@]} + ${#found_remote[@]} + ${#found_readme[@]} ))
  if (( total_hits == 0 )); then
    finding INFO "No known prohibited APT packages installed."
  else
    if (( ${#found_hacking[@]} > 0 )); then
      echo "  [Hacking Tools] (${#found_hacking[@]}): ${found_hacking[*]}"
      if ask_yes_no "Safely purge Hacking Tools (${#found_hacking[@]} pkg(s))?" destructive; then
        remove_packages "${found_hacking[@]}"
      fi
    fi
    if (( ${#found_games[@]} > 0 )); then
      echo "  [Games] (${#found_games[@]}): ${found_games[*]}"
      if ask_yes_no "Safely purge Games (${#found_games[@]} pkg(s))?" destructive; then
        remove_packages "${found_games[@]}"
      fi
    fi
    if (( ${#found_p2p[@]} > 0 )); then
      echo "  [P2P/Torrent] (${#found_p2p[@]}): ${found_p2p[*]}"
      if ask_yes_no "Safely purge P2P/Torrent clients (${#found_p2p[@]} pkg(s))?" destructive; then
        remove_packages "${found_p2p[@]}"
      fi
    fi
    if (( ${#found_remote[@]} > 0 )); then
      echo "  [Remote Access] (${#found_remote[@]}): ${found_remote[*]}"
      if ask_yes_no "Safely purge Remote Access tools (${#found_remote[@]} pkg(s))?" destructive; then
        remove_packages "${found_remote[@]}"
      fi
    fi
    if (( ${#found_readme[@]} > 0 )); then
      echo "  [README Extra] (${#found_readme[@]}): ${found_readme[*]}"
      if ask_yes_no "Safely purge extra README prohibited packages (${#found_readme[@]} pkg(s))?" destructive; then
        remove_packages "${found_readme[@]}"
      fi
    fi
  fi

  if (( ${#found_rc[@]} > 0 )); then
    finding WARN "Residual config files (rc) left from removed prohibited package(s): ${found_rc[*]}"
    if ask_yes_no "Purge leftover config files for ${#found_rc[@]} removed package(s)?" destructive; then
      apt_free; apt-get purge -y -q -o DPkg::Lock::Timeout=60 "${found_rc[@]}" >/dev/null 2>&1 || true
      finding FIXED "Purged residual configs: ${found_rc[*]}"
    fi
  fi

  # Snap check
  if command -v snap >/dev/null 2>&1; then
    local sname
    while IFS= read -r sname; do
      [[ -z "$sname" ]] && continue
      if [[ "$sname" =~ $RE_PROHIB_HACKING || "$sname" =~ $RE_PROHIB_GAMES || "$sname" =~ $RE_PROHIB_P2P || "$sname" =~ $RE_PROHIB_REMOTE ]]; then
        finding HIGH "Prohibited Snap installed: $sname"
        if grep -qxiF -- "$sname" <<< "${REQUIRED_SOFTWARE// /$'\n'}"; then finding INFO "Kept, it is in REQUIRED_SOFTWARE: $sname"; continue; fi
        keep_by_readme "$sname" && continue
        if ask_yes_no "Remove Snap '$sname' (snap remove --purge)?" destructive; then
          if snap remove --purge "$sname" >/dev/null 2>&1; then finding FIXED "Removed Snap $sname."; else finding WARN "Snap could not remove $sname."; fi
        fi
      fi
    done < <(snap list 2>/dev/null | awk 'NR>1 {print $1}' || true)
  fi

  # Flatpak check
  if command -v flatpak >/dev/null 2>&1; then
    local fid fname re_fp='(transmission|qbittorrent|deluge|nicotine|steam|minetest|supertux|wireshark|teamviewer|anydesk|rustdesk|lutris)'
    while IFS= read -r fid; do
      [[ -z "$fid" ]] && continue
      if [[ "${fid,,}" =~ $re_fp ]]; then
        fname="${BASH_REMATCH[1]}"
        finding HIGH "Prohibited Flatpak installed: $fid"
        if grep -qxiF -- "$fname" <<< "${REQUIRED_SOFTWARE// /$'\n'}"; then finding INFO "Kept, it is in REQUIRED_SOFTWARE: $fname"; continue; fi
        keep_by_readme "$fname" && continue
        if ask_yes_no "Uninstall Flatpak '$fid'?" destructive; then
          if flatpak uninstall -y --noninteractive "$fid" >/dev/null 2>&1; then finding FIXED "Removed Flatpak $fid."; else finding WARN "Flatpak could not remove $fid."; fi
        fi
      fi
    done < <(flatpak list --app --columns=application 2>/dev/null || true)
  fi

  # Hand-copied / non-packaged hacking tool binaries & archives (with interactive removal)
  build_owned_db
  local seen_loose="" loose
  local loose_roots=() lr
  for lr in /usr/local/bin /usr/local/sbin /usr/local/src /usr/games /opt /root /home /tmp /var/tmp /srv; do
    [[ -d "$lr" ]] && loose_roots+=("$lr")
  done
  while IFS= read -r -d '' loose; do
    [[ -z "$loose" || "$loose" =~ $SCORING_REGEX ]] && continue
    not_owned "$loose" || continue
    seen_loose+="$loose"$'\n'
    finding CRITICAL "Suspicious loose/non-packaged file: $loose"
    if ask_yes_no "Remove loose suspicious file '$loose' (backed up first)?" destructive; then
      backup_file "$loose"
      rm -f -- "$loose" && finding FIXED "Removed loose file $loose."
    fi
  done < <(find "${loose_roots[@]}" -xdev -maxdepth 4 \
    \( -path "$WORK_DIR" -o -path '/srv/ftp' -o -path '/var/ftp' -o -ipath '*cyberpatriot*' -o -name '.cache' -o -name '.mozilla' \) -prune -o \
    -type f \( \
      -iname 'nc' -o -iname 'ncat' -o -iname 'netcat' -o -iname 'nmap' -o -iname 'john' \
      -o -iname 'hydra' -o -iname 'hashcat*' -o -iname 'msfconsole' -o -iname 'msfvenom' \
      -o -iname '*keylog*' -o -iname '*backdoor*' -o -iname '*rootkit*' -o -iname '*reverse*shell*' \
      -o -iname 'linpeas*' -o -iname 'pspy*' -o -iname 'chisel' -o -iname 'mimikatz*' \
      -o -iname 'xmrig*' -o -iname '*.exe' \
      -o -iname '*pyrdp*' -o -iname '*doona*' -o -iname '*xprobe*' -o -iname '*ophcrack*' \
      -o -iname '*sqlmap*' -o -iname '*nikto*' -o -iname '*metasploit*' -o -iname '*responder*' \
      -o -iname '*impacket*' -o -iname '*bloodhound*' -o -iname '*crackmapexec*' -o -iname '*netexec*' \
      -o -iname '*evil-winrm*' -o -iname '*gobuster*' -o -iname '*ffuf*' -o -iname '*burpsuite*' \
      -o -iname '*zaproxy*' -o -iname '*ettercap*' -o -iname '*bettercap*' -o -iname '*wifite*' \
      -o -iname '*aircrack*' -o -iname '*medusa*' -o -iname '*ncrack*' -o -iname '*lazagne*' \
      -o -iname '*pwncat*' \
    \) -print0 2>/dev/null || true)

  local tdir
  while IFS= read -r tdir; do
    [[ -d "$tdir" && ! "$tdir" =~ $SCORING_REGEX ]] && not_owned "$tdir" || continue
    finding CRITICAL "A folder with an attack tool that belongs to no package: $tdir ($(du -sh "$tdir" 2>/dev/null | cut -f1))"
    keep_by_readme "$tdir" "${tdir##*/}" && continue
    if ask_yes_no "Remove the folder $tdir (a copy goes to $BACKUP_DIR)?" destructive; then
      mkdir -p "$BACKUP_DIR/folders" && tar -C / -czf "$BACKUP_DIR/folders/$(tr '/ ' '__' <<< "${tdir#/}").tar.gz" -- "${tdir#/}" 2>/dev/null || { finding WARN "Could not make a copy of $tdir, so it stays."; continue; }
      rm -rf -- "$tdir" && finding FIXED "Removed the folder $tdir."
    fi
  done < <(find /home /root /opt /srv /usr/local /usr/share /var/tmp /tmp -xdev -maxdepth 8 \( -path "$WORK_DIR" -o -name .cache -o -name .mozilla -o -name node_modules -o -path /usr/share/doc -o -path /srv/ftp -o -path /var/ftp \) -prune -o \
      -type d -regextype posix-extended -iregex '.*/(sqlmap(-?(dev|master|[0-9.]+))?|metasploit(-framework)?|msf[34]?|impacket|responder(-master)?|nikto(-master)?|hashcat[-0-9.]*|john(-?(jumbo|bleeding.*|the-ripper|[0-9.]+))|thc-hydra.*|beef(-xss|-master)?|seclists|bloodhound.*|mimikatz.*|crackmapexec|netexec|empire|setoolkit|social-engineer-toolkit|wifite2?|gobuster|dirbuster|linpeas|peass?-ng.*|xmrig.*|theharvester|lazagne.*|pwncat.*|evil-winrm)' -print -prune 2>/dev/null)

  # Non-packaged archives in system tool/game directories (e.g., /usr/games/pyrdp-master.zip)
  local arch_roots=() ar arch
  for ar in /usr/games /usr/local/bin /usr/local/sbin /usr/local/src /opt; do
    [[ -d "$ar" ]] && arch_roots+=("$ar")
  done
  if (( ${#arch_roots[@]} > 0 )); then
    while IFS= read -r -d '' arch; do
      [[ -z "$arch" || "$arch" =~ $SCORING_REGEX ]] && continue
      [[ "$seen_loose" == *"$arch"$'\n'* ]] && continue
      not_owned "$arch" || continue
      finding HIGH "Non-packaged archive in system directory (possible prohibited software): $arch"
      if ask_yes_no "Back up and remove non-packaged archive '$arch'?" destructive; then
        backup_file "$arch"
        rm -f -- "$arch" && finding FIXED "Removed non-packaged archive $arch."
      fi
    done < <(find "${arch_roots[@]}" -xdev -maxdepth 4 \
      \( -path '/srv/ftp' -o -path '/var/ftp' -o -ipath '*cyberpatriot*' -o -ipath '*libreoffice*' \) -prune -o \
      -type f \( \
        -iname '*.zip' -o -iname '*.tar.gz' -o -iname '*.tgz' \
        -o -iname '*.tar.bz2' -o -iname '*.tar.xz' -o -iname '*.7z' -o -iname '*.rar' \
      \) -print0 2>/dev/null || true)
  fi
}

# -----------------------------------------------------------------------------
# SECTION 11: Prohibited Media (25 exts) & Sensitive Data Files
# -----------------------------------------------------------------------------
web_roots() {
  # Folders of web pages, without those that lie in another one
  { ls -d /var/www /srv/www 2>/dev/null
    grep -Rhsi -E '^[[:space:]]*(DocumentRoot|Alias)[[:space:]]' /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/apache2.conf | grep -vE '/usr/(share|lib)' | grep -oE '/[^"[:space:]]+' | grep -vE '/$' 
    grep -RhsE '(^|[{;[:space:]])(root|alias)[[:space:]]+/' /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/nginx.conf | sed -E 's/.*(root|alias)[[:space:]]+([^;[:space:]]+).*/\2/'
  } | sed 's:/*$::' | grep -vxE '|/home|/srv|/var|/opt|/tmp|/usr|/root|/etc|/usr/share.*' | sort -u | awk 'NR == 1 || index($0, last "/") != 1 {print; last = $0}' | while IFS= read -r f; do [[ -d "$f" ]] && echo "$f"; done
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

service_folders() {
  # Folders that web, file and FTP servers offer, and those of services that belong to no package, one per line
  local sf_dir sf_unit
  {
    grep -Rhsi -E '^[[:space:]]*(DocumentRoot|Alias)[[:space:]]' /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/apache2.conf
    grep -RhsE '(^|[{;[:space:]])(root|alias)[[:space:]]+/' /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/nginx.conf
    grep -hsiE '^[[:space:]]*path[[:space:]]*=' /etc/samba/smb.conf
    grep -hsE '^/' /etc/exports | awk '{print $1}'
    grep -hsE '^(local_root|anon_root)=' /etc/vsftpd.conf
    # Links inside of web folders lead out of them
    find /var/www /srv/www /srv/http -maxdepth 4 -type l -exec readlink -f {} + 2>/dev/null
    for sf_unit in /etc/systemd/system/*.service /usr/local/lib/systemd/system/*.service; do
      [[ -f "$sf_unit" ]] || continue
      sed -nE 's/^WorkingDirectory=-?//p' "$sf_unit"
      # the folder of the program or script
      sed -nE 's/^Exec(Start|StartPre|Reload)=[-@+!:]*//p' "$sf_unit" | grep -oE '/(home|srv|opt|var)/[^";[:space:]%]+' | sed 's:/[^/]*$::'
    done
  } | grep -oE '/[^";{}[:space:]%]+' | sed 's:/*$::' | while IFS= read -r sf_dir; do echo "$sf_dir"; readlink -f "$sf_dir"; done \
    | grep -vxE '|/home|/srv|/var|/opt|/tmp|/usr|/var/www|/root|/usr/(s?bin|lib)|/s?bin' | sort -u
}

media_place() {
  # Where a media file lies: "keep<TAB>why", "ask<TAB>folder<TAB>why", or nothing for an ordinary place
  local dir="${1%/*}" part f
  while [[ "$dir" == /*/* ]]; do
    if [[ ! "$dir" =~ ^(/home/[^/]+|/var/www|/var/www/html|/var/lib|/usr/share|/usr/local)$ ]]; then
      readme_about "$dir"
      case $? in 0) echo "keep"$'\t'"$README_SAYS"; return ;; 2) echo "ask"$'\t'"$dir"$'\t'"the README says: $README_SAYS"; return ;; esac
      part="${dir##*/}"
      if [[ ${#part} -ge 5 && ! "${part,,}" =~ ^(music|musik|videos?|movies?|films?|songs?|audio|media|pictures|images|downloads?|documents?|desktop|public|private|shares?|shared|files?|backups?|local|cache|config|data|archive|share|templates|samba|apache2?|nginx|users?|staff)$ ]]; then
        readme_about "$part"
        case $? in
          0) echo "keep"$'\t'"$README_SAYS"; return ;;
          2) echo "ask"$'\t'"$dir"$'\t'"the README says: $README_SAYS"; return ;;
        esac
      fi
    fi
    dir="${dir%/*}"
  done
  while IFS= read -r f; do
    [[ -n "$f" && "$1" == "$f"/* ]] && { echo "ask"$'\t'"$f"$'\t'"a server offers this folder"; return; }
  done <<< "$SERVICE_FOLDERS"
}

sec_files() {
  banner "11. Prohibited Media (25 exts) & Sensitive Data Files"
  finding INFO "Reminder: Answer Forensics Questions BEFORE deleting any media or suspicious files!"

  local roots=() r
  for r in /home /root /opt /srv /tmp /var/tmp /var/www /media; do
    [[ -d "$r" ]] && roots+=("$r")
  done

  local media=() f
  while IFS= read -r -d '' f; do
    [[ -n "$f" && ! "$f" =~ $SCORING_REGEX ]] && media+=("$f")
  done < <(find "${roots[@]}" -xdev \
    \( -name '.cache' -o -name '.mozilla' -o -path "$WORK_DIR" \
       -o -name '.thunderbird' -o -name '.vscode' -o -name '.steam' \
       -o -name '.npm' -o -name '.cargo' -o -path '/srv/ftp' -o -path '/var/ftp' \
       -o -path '/opt/aeacus' -o -path '/opt/engine' \
       -o -path '/var/www/html/plugins/newmail_notifier' \
       -o -ipath '*cyberpatriot*' \) -prune -o \
    -type f \( \
      -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4v' -o -iname '*.m4a' \
      -o -iname '*.wav' -o -iname '*.flac' -o -iname '*.ogg' -o -iname '*.oga' \
      -o -iname '*.ogv' -o -iname '*.opus' -o -iname '*.avi' -o -iname '*.mkv' \
      -o -iname '*.mov' -o -iname '*.wmv' -o -iname '*.wma' -o -iname '*.aac' \
      -o -iname '*.flv' -o -iname '*.mpg' -o -iname '*.mpeg' -o -iname '*.webm' \
      -o -iname '*.3gp' -o -iname '*.aiff' -o -iname '*.mid' -o -iname '*.midi' \
      -o -iname '*.torrent' \
    \) -print0 2>/dev/null || true)

  # Media in places where nobody looks, and films that are called .dat: go by the content, not by the name
  local sus_files="$WORK_DIR/media-check-$RUN_ID.txt" mt
  build_owned_db
  find /home /root /opt /srv /var /usr/share /usr/local -xdev \( -path "$WORK_DIR" -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/lxc -o -path /var/lib/lxd -o -path /var/lib/snapd -o -path /var/lib/flatpak -o -path /var/lib/dpkg -o -path /var/lib/apt \
      -o -path /var/cache/apt -o -path /var/lib/mysql -o -path /var/lib/postgresql -o -path /var/log -o -name .mozilla -o -name node_modules -o -path '*/.git' -o -path /opt/aeacus -o -path /opt/engine -o -path /srv/ftp -o -path /var/ftp -o -ipath '*cyberpatriot*' \) -prune \
      -o -type f -size +30k ! -name '*.mo' ! -name '*.gz' ! -name '*.so*' -print 2>/dev/null | grep -vxF -f <(printf '%s\n' "${media[@]:-/}") | sort | comm -23 - "$OWNED_DB" 2>/dev/null | head -n 4000 > "$sus_files"
  if [[ "${OWNED_BROKEN:-0}" -eq 0 && -s "$sus_files" ]] && command -v file >/dev/null 2>&1; then
    while IFS=$'\t' read -r f mt; do
      [[ "${mt// /}" =~ ^(audio|video)/ && ! "$f" =~ $SCORING_REGEX ]] || continue
      media+=("$f")
      finding HIGH "Hidden media file (${mt// /}): $f"
    done < <(tr '\n' '\0' < "$sus_files" | xargs -0 -r file -N -F $'\t' --mime-type 2>/dev/null)
  fi
  rm -f "$sus_files"

  if (( ${#media[@]} > 0 )); then
    # Files that belong to a service or to something in the README do not go into the big question
    local SERVICE_FOLDERS place last_dir="" last_place="" ordinary=() del=() kept=0
    local -A ask_why=() ask_count=() place_of=()
    SERVICE_FOLDERS="$(service_folders)"
    for f in "${media[@]}"; do
      finding HIGH "Media/torrent file: $f"
      if [[ "${f%/*}" != "$last_dir" ]]; then
        last_dir="${f%/*}"
        last_place="$(media_place "$f")"
        if [[ "$last_place" == keep* ]] && [[ "$f" == */.[!.]*/* || ! "${f,,}" =~ \.(mp3|mp4|m4a|m4v|wav|flac|og[agv]|opus|avi|mkv|mov|wm[av]|aac|flv|mpe?g|webm|3gp|aiff?|midi?|torrent)$ ]]; then
          last_place="ask"$'\t'"$last_dir"$'\t'"the README speaks of this folder, but these files are hidden there or have the name of something else: ${last_place#*$'\t'}"
        fi
        [[ "$last_place" == keep* ]] && finding WARN "Kept the media in $last_dir (delete by hand what does not belong there): the README says: ${last_place#*$'\t'}"
      fi
      case "$last_place" in
        keep*) ;;
        ask*) place="$(cut -f2 <<< "$last_place")"
              place_of["$f"]="$place"; ask_why["$place"]="$(cut -f3- <<< "$last_place")"; ask_count["$place"]=$(( ${ask_count["$place"]:-0} + 1 )) ;;
        *) ordinary+=("$f") ;;
      esac
    done
    media=("${ordinary[@]}")
    for place in "${!ask_why[@]}"; do
      if ask_yes_no "Delete the ${ask_count["$place"]} media file(s) in $place? Careful, ${ask_why["$place"]} (backed up first)" destructive; then
        for f in "${!place_of[@]}"; do [[ "${place_of["$f"]}" == "$place" ]] && del+=("$f"); done
      fi
    done
    if (( ${#media[@]} == 0 )); then
      :
    elif ask_yes_no "Delete all ${#media[@]} listed media/torrent file(s) (backed up first; n = choose one by one)?" destructive; then
      del+=("${media[@]}")
    elif [[ "$MODE" == "apply" ]] && (( ${#media[@]} > 1 )) && ask_yes_no "Choose file by file?" destructive; then
      for f in "${media[@]}"; do
        ask_yes_no "Delete $f?" destructive && del+=("$f")
      done
    fi
    if (( ${#del[@]} > 0 )); then
      for f in "${del[@]}"; do
        # Never delete without a copy: a forensics question may still need the file
        if try_backup "$f"; then rm -f -- "$f"; else kept=$((kept + 1)); fi
      done
      finding FIXED "Deleted $(( ${#del[@]} - kept )) media/torrent file(s); --undo restores them."
      (( kept > 0 )) && finding WARN "$kept file(s) kept: backup failed (disk full?)."
    fi
  else
    finding INFO "No prohibited media/torrent files found."
  fi

  # Pictures in home folders: listed only, many are legitimate
  local pics=()
  while IFS= read -r -d '' f; do
    [[ -n "$f" ]] && pics+=("$f")
  done < <(find /home -xdev \( -name '.cache' -o -name '.mozilla' -o -name '.config' -o -name '.steam' -o -name 'snap' -o -ipath '*cyberpatriot*' \) -prune -o \
    -type f \( -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' -o -iname '*.bmp' -o -iname '*.webp' \) -print0 2>/dev/null || true)
  for f in "${pics[@]}"; do
    finding INFO "Picture in a home folder (check it, nothing was changed): $f"
  done

  # Office macro-enabled documents (common phishing/dropper vector)
  local macros=()
  while IFS= read -r -d '' f; do
    [[ -n "$f" ]] && macros+=("$f")
  done < <(find "${roots[@]}" -xdev \
    \( -name '.cache' -o -name '.mozilla' -o -name '.config' -o -name '.local' \
       -o -name '.thunderbird' -o -path "$WORK_DIR/*" -o -path '/srv/ftp' -o -path '/var/ftp' -o -path '/opt/aeacus' -o -path '/opt/engine' -o -ipath '*cyberpatriot*' \) -prune -o \
    -type f \( -iname '*.xlsm' -o -iname '*.docm' -o -iname '*.pptm' \) -print0 2>/dev/null || true)
  if (( ${#macros[@]} > 0 )); then
    for f in "${macros[@]}"; do
      finding HIGH "Macro-enabled Office document (check for forensics first — possible malware dropper!): $f"
    done
    filter_by_readme macros
    if (( ${#macros[@]} > 0 )) && ask_yes_no "Delete listed ${#macros[@]} macro-enabled Office file(s) (backed up first)?" destructive; then
      for f in "${macros[@]}"; do
        backup_file "$f"
        rm -f -- "$f"
      done
      finding FIXED "Removed ${#macros[@]} macro-enabled Office file(s)."
    fi
  fi

  # Suspicious captures, password dumps, wordlists
  local sens=()
  while IFS= read -r -d '' f; do
    [[ -n "$f" && "$f" != */vendor/* && ! "$f" =~ $SCORING_REGEX ]] && sens+=("$f")
  done < <(find /home /root /srv /opt /tmp /var/tmp /var/www -xdev \
    \( -path '*/.mozilla/*' -o -path '*/.cache/*' -o -path '*/.config/*' -o -path "$WORK_DIR/*" -o -path '/srv/ftp' -o -path '/var/ftp' -o -path '/opt/aeacus' -o -path '/opt/engine' -o -ipath '*cyberpatriot*' \) -prune -o \
    -type f \( \
      -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.cap' -o -iname '*.kdbx' \
      -o -iname 'rockyou*' -o -iname '*wordlist*' -o -iname '*hashes*' \
      -o -iname '*password*' -o -iname '*creditcard*' -o -iname '*credit_card*' -o -iname '*ssn*' \
    \) -print0 2>/dev/null || true)

  # Numbers of credit cards (with a valid check digit) and US social security numbers inside of text files
  local pn pk
  while IFS= read -r f; do
    [[ -n "$f" && ! "$f" =~ $SCORING_REGEX && "$f" != "$README_FILE" ]] || continue
    pn="$(grep -aohE '\b([0-9]{4}[ -]?){3}[0-9]{4}\b|\b3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5}\b' "$f" 2>/dev/null | head -n 500 | tr -d ' -' | awk '{s = 0; n = length($0); for (i = 0; i < n; i++) {d = substr($0, n - i, 1); if (i % 2) {d *= 2; if (d > 9) d -= 9} s += d} if (s % 10 == 0 && $0 !~ /^(.)\1*$/ && $0 ~ /^[3-6]/) c++} END {print c + 0}')"
    pk="$(grep -aohE '(^|[^0-9A-Za-z.-])[0-9]{3}-[0-9]{2}-[0-9]{4}([^0-9A-Za-z.-]|\.?$)' "$f" 2>/dev/null | grep -oE '[0-9]{3}-[0-9]{2}-[0-9]{4}' | sort -u | grep -vcE '^(000|666|9)|-00-|-0000')"
    (( pn >= 2 || pk >= 2 )) || continue
    finding HIGH "Private data in $f: $pn card number(s), $pk social security number(s)"
    readme_about "$f" "$(dirname "$f")" "${f##*/}"
    case $? in 0) [[ $README_STRONG -eq 1 ]] && { finding WARN "Kept, the README says: $README_SAYS"; continue; }; finding WARN "The README mentions it: $README_SAYS" ;; 2) finding WARN "The README mentions it: $README_SAYS" ;; esac
    if ask_yes_no "Delete $f (backed up first; answer forensics questions before)?" destructive; then
      try_backup "$f" && rm -f -- "$f" && finding FIXED "Deleted $f. A copy is in $BACKUP_DIR: delete it at the end."
    fi
  done < <(timeout 60 grep -rIlE --exclude-dir={.mozilla,.cache,node_modules,.git,dpkg,apt,cache,mysql,postgresql,log,snapd,docker,containerd,containers,lxc,lxd,flatpak,vendor,cp-super,'aeacus*',engine} --exclude=*.{svg,css,map,min.js,pm,dist,po,pot,ttf,ps,eps} '\b([0-9]{4}[ -]?){3}[0-9]{4}\b|\b3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5}\b|\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b' /home /srv /opt /var /usr/local 2>/dev/null | head -n 300)

  if (( ${#sens[@]} > 0 )); then
    for f in "${sens[@]}"; do
      finding WARN "Sensitive/capture/wordlist file (check for forensics first!): $f"
    done
  fi
}

# -----------------------------------------------------------------------------
# SECTION 12: Deep Persistence, Webshells & Backdoor Hunter
# -----------------------------------------------------------------------------
vm_tool_unit() {
  # The name says "tools of the virtual machine". Do its programs say so too?
  ! grep -qvE '=[-@+!:]*(/opt/VBoxGuestAdditions|/usr/(s?bin|lib|sbin)/([a-z0-9_-]+/)?(VBox|vbox|virtualbox|vmtools|vmware|vmhgfs|open-vm-tools)|/(sbin|bin)/(modprobe|rcvbox))' < <(grep -hE '^Exec[A-Za-z]*=.' "$1" 2>/dev/null)
}

sec_backdoors() {
  banner "12. Deep Persistence, Webshells & Backdoor Hunter"
  check_files_immutable "System" /etc/crontab /etc/hosts
  build_owned_db

  local re_susp='(\bnc\b|nc\.traditional|\bncat\b|\bnetcat\b|\bsocat\b|/dev/tcp/|/dev/udp/|\b(ba|da|z|k)?sh -i\b|python.*pty\.spawn|python.* -c |perl.* -e |php.* -r |ruby.* -e |(curl|wget).*\|.*(ba)?sh|base64[[:space:]]+(-d|--decode)|chmod[[:space:]]+(\+s|4755)|chmod[[:space:]]+(-[A-Za-z]+[[:space:]]+)*([0-7]*[0-7][2367]|[ugoa]*[oa][ugoa]*\+[rxst]*w[rwxst]*)[[:space:]]+/(etc|boot|usr|bin|sbin|lib|root)(/|[[:space:]]|$)|>>?[[:space:]]*/etc/(passwd|g?shadow|group|sudoers)|[[:space:]]-(l[nvpkeu]+|[nvpkeu]+l[nvpkeu]*)[[:space:]]+(-p[[:space:]]*)?[0-9]{2,5}([^0-9:.]|$)|mkfifo|xmrig|minerd|cryptonight|/tmp/\.[a-zA-Z0-9]|/dev/shm/)'

  # 1. /etc/ld.so.preload
  if [[ -s /etc/ld.so.preload ]]; then
    finding CRITICAL "/etc/ld.so.preload is non-empty (classic rootkit/preload hook)!"
    if ask_yes_no "Disable /etc/ld.so.preload (move to .disabled-by-ccp)?" destructive; then
      backup_file /etc/ld.so.preload
      mv /etc/ld.so.preload /etc/ld.so.preload.disabled-by-ccp && finding FIXED "Disabled /etc/ld.so.preload."
    fi
  fi

  # 2. Live listening backdoors (ss -tulpnH), backing scripts & suspicious processes
  local re_listen='^(nc|nc\.traditional|ncat|netcat|socat|python[0-9.]*|perl[0-9.]*|ruby|php[0-9.]*|bash|sh|dash|zsh|node|lua)$'
  local re_ss_proc='users:\(\("([^"]+)",pid=([0-9]+)'
  local pexe unpk lunit lmain lfrag
  local lline pid pname seen_pids="" handled_bscripts="" pcmd ppid ppcmd tok bs bs_base pf
  local bscripts=()
  while IFS= read -r lline; do
    [[ -z "$lline" || "$lline" =~ $SCORING_REGEX ]] && continue
    if [[ "$lline" =~ $re_ss_proc ]]; then
      pname="${BASH_REMATCH[1]}"; pid="${BASH_REMATCH[2]}"
      # A program that belongs to no package, or whose file was deleted while it runs. (After an upgrade the
      # old program of a package is "deleted" too: that is harmless. Containers have their own files.)
      unpk=""
      pexe="$(readlink "/proc/$pid/exe" 2>/dev/null)"
      if [[ "$pexe" == /* && "$pexe" != /snap/* && ! "$pexe" =~ $SCORING_REGEX ]] && not_owned "${pexe% (deleted)}" \
         && [[ "$(readlink "/proc/$pid/ns/pid")" == "$(readlink /proc/self/ns/pid)" ]]; then
        unpk="$pexe"
      fi
      if [[ -n "$unpk" ]] && is_critical_service "$pname"; then
        finding WARN "The critical service '$pname' (PID $pid) runs a program that belongs to no package: $unpk"
        unpk=""
      fi
      if [[ "$pname" =~ $re_listen || "${pexe##*/}" =~ $re_listen || -n "$unpk" ]]; then
        [[ " $seen_pids " == *" $pid "* ]] && continue
        seen_pids+=" $pid"
        pcmd=""
        [[ -r "/proc/$pid/cmdline" ]] && pcmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | sed 's/[[:space:]]*$//' || true)"
        [[ -z "$pcmd" ]] && pcmd="$(ps -p "$pid" -o args= 2>/dev/null || true)"
        # Skip legitimate packaged Kibana node listener when Kibana is critical
        if [[ "$pname" == "node" && "$pcmd" == *"/usr/share/kibana/"* ]] && is_critical_service kibana; then
          continue
        fi
        ppid="$(awk '/^PPid:/{print $2}' "/proc/$pid/status" 2>/dev/null || true)"
        lunit="$(pid_unit "$pid")"
        if [[ -n "$lunit" ]] && is_critical_service "$lunit"; then
          # The service itself, or a worker of it. Something else in the same unit is no part of it:
          # a drop-in of ssh.service can start a backdoor
          lmain="$(systemctl show -p MainPID --value "$lunit.service" 2>/dev/null)"
          if [[ "$lmain" == "$pid" || "$lmain" == "$ppid" ]]; then
            finding WARN "The critical service '$lunit' runs this program, which belongs to no package or is a script: ${pcmd:-$unpk}"
            continue
          fi
        fi
        ppcmd=""
        if [[ "$ppid" =~ ^[0-9]+$ ]] && (( ppid > 1 )) && [[ -r "/proc/$ppid/cmdline" ]]; then
          ppcmd="$(tr '\0' ' ' < "/proc/$ppid/cmdline" 2>/dev/null | sed 's/[[:space:]]*$//' || true)"
        fi
        bscripts=()
        if [[ -n "$unpk" ]]; then
          finding CRITICAL "The program behind this port belongs to no package: $unpk"
          [[ -f "$unpk" ]] && bscripts+=("$unpk")
        fi
        for tok in $pcmd; do
          [[ "$tok" == /* && -f "$tok" && ! "$tok" =~ $SCORING_REGEX ]] || continue
          local _rtok
          _rtok="$(readlink -f "$tok" 2>/dev/null || echo "$tok")"
          case "$_rtok" in
            /bin/*|/usr/bin/*|/sbin/*|/usr/sbin/*)
              not_owned "$_rtok" || continue
              ;;
          esac
          if not_owned "$_rtok"; then
            in_list "$_rtok" "${bscripts[*]:-}" || bscripts+=("$_rtok")
          fi
        done
        # A packaged program that is written in Python or Perl is normal
        if [[ ! "$pname" =~ $re_listen && -z "$unpk" && ${#bscripts[@]} -eq 0 ]]; then continue; fi
        finding CRITICAL "Suspicious listening process '$pname' (PID $pid, cmd: ${pcmd:-unknown}): $lline"
        (( ${#bscripts[@]} > 0 )) && finding CRITICAL "Non-packaged file(s) behind listener PID $pid: ${bscripts[*]}"
        readme_about ${lunit:+"$lunit"} "${bscripts[@]}" "${bscripts[@]##*/}"
        case $? in
          0) finding WARN "Kept, the README says: $README_SAYS"; continue ;;
          2) finding WARN "The README mentions it: $README_SAYS" ;;
        esac
        if [[ -n "$lunit" ]]; then
          lfrag="$(systemctl show -p FragmentPath --value "$lunit.service" 2>/dev/null)"
          if [[ -n "$lfrag" ]] && not_owned "$(readlink -f "$lfrag")"; then
            finding CRITICAL "It is started by the service '$lunit' ($lfrag), which belongs to no package."
            if ask_yes_no "Stop and disable '$lunit.service'?" destructive; then
              backup_file "$lfrag"
              stop_units "$lunit.service"
              finding FIXED "Stopped and disabled $lunit.service."
            fi
          else
            finding WARN "It was started together with the service '$lunit': look at its drop-ins with 'systemctl cat $lunit'."
          fi
        fi
        if [[ -d "/proc/$pid" ]] && ask_yes_no "Kill suspicious listening PID $pid ($pname)?" destructive; then
          kill -9 "$pid" 2>/dev/null && finding FIXED "Killed PID $pid ($pname)."
          if [[ "$ppid" =~ ^[0-9]+$ ]] && (( ppid > 1 )) && [[ "$ppcmd" =~ (^|[[:space:]])(/bin/)?(ba|da)?sh[[:space:]]+-c([[:space:]]|$) ]]; then
            for bs in "${bscripts[@]}"; do
              if [[ "$ppcmd" == *"$bs"* ]]; then
                kill -9 "$ppid" 2>/dev/null && finding FIXED "Killed wrapper parent PID $ppid ($ppcmd)."
                break
              fi
            done
          fi
        fi
        for bs in "${bscripts[@]}"; do
          in_list "$bs" "$handled_bscripts" || handled_bscripts+=" $bs"
          if ask_yes_no "Back up and delete non-packaged backdoor script '$bs'?" destructive; then
            detach_program "$bs"
            command -v chattr >/dev/null 2>&1 && chattr -ia "$bs" 2>/dev/null || true
            backup_file "$bs"
            rm -f -- "$bs" && finding FIXED "Removed backdoor script $bs."
          fi
          bs_base="${bs##*/}"
          for pf in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /etc/rc.local /etc/systemd/system/*.service /etc/init.d/*; do
            [[ -f "$pf" ]] || continue
            if grep -qF "$bs" "$pf" 2>/dev/null || { [[ ${#bs_base} -ge 6 ]] && grep -qF "$bs_base" "$pf" 2>/dev/null; }; then
              finding CRITICAL "Persistence entry launches '$bs' in $pf!"
              if [[ "$pf" == *.service ]]; then
                if ask_yes_no "Disable and stop systemd unit '${pf##*/}' launching '$bs_base'?" destructive; then
                  backup_file "$pf"
                  stop_units "${pf##*/}"
                  finding FIXED "Disabled systemd unit ${pf##*/}."
                fi
              elif ask_yes_no "Comment out lines launching '$bs' in $pf (n if the README wants this job)?" destructive; then
                backup_file "$pf"
                local _tmp_pf
                _tmp_pf="$(mktemp)"
                awk -v bfull="$bs" -v bbase="$bs_base" '$0 !~ /^[[:space:]]*#/ && (index($0, bfull) > 0 || (length(bbase) >= 6 && index($0, bbase) > 0)) { print "# DISABLED-BY-CCP: " $0; next } { print }' "$pf" > "$_tmp_pf" && cat "$_tmp_pf" > "$pf" || EDIT_ERR=1
                rm -f "$_tmp_pf"
                finding FIXED "Commented out persistence entry for $bs_base in $pf."
              fi
            fi
          done
        done
      fi
    fi
  done < <(ss -tulpnH 2>/dev/null || true)

  local proc p_self=" " p_up=$$ sus_pids=()
  while [[ "$p_up" =~ ^[0-9]+$ ]] && (( p_up > 1 )); do   # never this script or what started it
    p_self+="$p_up "
    p_up="$(ps -o ppid= -p "$p_up" 2>/dev/null | tr -d ' ')"
  done
  while IFS= read -r proc; do
    [[ -z "$proc" || "$proc" =~ $SCORING_REGEX ]] && continue
    pid="$(awk '{print $1}' <<< "$proc")"
    [[ "$p_self" == *" $pid "* ]] && continue
    in_container "$pid" && continue
    finding CRITICAL "Suspicious running process: $proc"
    sus_pids+=("$pid")
  done < <(ps -eo pid,user,cmd --no-headers | grep -iE "$re_susp" | grep -v grep || true)

  ask_kill_suspicious() {
    # Asked after its unit or cron line was dealt with, or it would just be started again
    local kp cmd
    for kp in "${sus_pids[@]}"; do
      cmd="$(ps -o user=,args= -p "$kp" 2>/dev/null)"
      [[ -n "$cmd" ]] && grep -qiE "$re_susp" <<< "$cmd" || continue
      if ask_yes_no "Kill PID $kp ($cmd)?" destructive; then
        kill -9 "$kp" 2>/dev/null || EDIT_ERR=1
        sleep 0.3
        [[ ! -d "/proc/$kp" || "$(awk '/^State:/ {print $2}' "/proc/$kp/status" 2>/dev/null)" == Z ]] || EDIT_ERR=1
        finding FIXED "Killed PID $kp."
      fi
    done
  }

  disable_suspicious_lines() {
    local file="$1" found
    found="$(grep -nE "$re_susp" "$file" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
    [[ -n "$found" ]] || return 0
    finding CRITICAL "Suspicious line(s) in $file:"
    printf '%s\n' "$found" | sed 's/^/    /' | tee -a "$REPORT_FILE"
    if ask_yes_no "Comment out the suspicious line(s) in $file?" destructive; then
      comment_hits "$file" "$found" || EDIT_ERR=1
      finding FIXED "Commented out suspicious line(s) in $file."
    fi
  }

  # 3. Cron & at persistence (including unauth user crontabs + hourly/daily/weekly/monthly)
  local cronf cuser cuid hits
  for cronf in /var/spool/cron/crontabs/*; do
    [[ -f "$cronf" ]] || continue
    cuser="${cronf##*/}"
    cuid="$(id -u "$cuser" 2>/dev/null || true)"
    # root and service accounts are never in the README: their entries are checked below
    if [[ -z "$cuid" ]] || { [[ -n "$AUTHORIZED_ADMINS" ]] && ! users_unknown && (( cuid >= 1000 && cuid != 65534 )) && ! in_users "$cuser" "$AUTHORIZED_ADMINS $AUTHORIZED_USERS $README_MAYBE" && ! runs_service "$cuser"; }; then
      finding HIGH "Crontab for deleted/unauthorized user '$cuser': $cronf"
      if ask_yes_no "Remove crontab for '$cuser'?" destructive; then
        backup_file "$cronf"
        rm -f "$cronf" && finding FIXED "Removed crontab for $cuser."
      fi
      continue
    fi
    if (( cuid < 1000 )); then
      finding WARN "Crontab of system account '$cuser' (check every line): $cronf"
      grep -vE '^[[:space:]]*(#|$)' "$cronf" 2>/dev/null | sed 's/^/    /' | tee -a "$REPORT_FILE"
    fi
    hits="$(grep -nE "$re_susp" "$cronf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
    if [[ -n "$hits" ]]; then
      finding CRITICAL "Suspicious cron entries in $cronf:"
      printf '%s\n' "$hits" | sed 's/^/    /' | tee -a "$REPORT_FILE"
      if ask_yes_no "Comment out suspicious lines in $cronf?" destructive; then
        if comment_hits "$cronf" "$hits"; then
          finding FIXED "Commented out suspicious cron entries in $cronf."
        else
          finding WARN "Could not edit $cronf: fix it by hand (check lsattr)."
        fi
      fi
    fi
  done

  for cronf in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* \
               /etc/cron.d/.[!.]* /etc/cron.hourly/.[!.]* /etc/cron.daily/.[!.]* /etc/cron.weekly/.[!.]* /etc/cron.monthly/.[!.]*; do
    [[ -f "$cronf" ]] || continue
    if [[ "$cronf" != "/etc/crontab" ]] && ! not_owned "$cronf"; then
      # A packaged file can be edited too
      is_stock_file "$cronf" || is_stock_file "$(readlink -f "$cronf")" && continue
      finding WARN "Packaged cron file was modified: $cronf"
      disable_suspicious_lines "$cronf"
    elif [[ "$cronf" == "/etc/cron.d/popularity-contest" ]] && pkg_installed popularity-contest; then
      disable_suspicious_lines "$cronf"   # written by its package while installing
    elif [[ "$cronf" != "/etc/crontab" ]] && not_owned "$cronf"; then
      finding HIGH "Non-packaged cron file: $cronf"
      hits="$(grep -nE "$re_susp" "$cronf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
      if [[ -n "$hits" ]]; then
        finding CRITICAL "Suspicious content in non-packaged cron $cronf!"
        if ask_yes_no "Remove suspicious non-packaged cron file $cronf?" destructive; then
          backup_file "$cronf"
          rm -f "$cronf" && finding FIXED "Removed $cronf."
        fi
      elif [[ "${cronf##*/}" == .* ]]; then
        finding HIGH "Hidden file among the timed jobs: $cronf: $(grep -vE '^[[:space:]]*(#|$)' "$cronf" 2>/dev/null | head -n 3 | tr '\n' ';' | cut -c1-200)"
        if ask_yes_no "Remove the hidden file $cronf (backed up first)?" destructive; then
          backup_file "$cronf"; chattr -ia "$cronf" 2>/dev/null
          rm -f "$cronf" && finding FIXED "Removed $cronf."
        fi
      fi
    elif [[ "$cronf" == "/etc/crontab" ]]; then
      local re_cron_bot="(${re_susp}|chattr[[:space:]]|adduser[[:space:]]|useradd[[:space:]]|chpasswd|cron\.minutely|/usr/bin/[a-zA-Z0-9._-]+\.sh|/bin/[a-zA-Z0-9._-]+\.sh)"
      hits="$(grep -nE "$re_cron_bot" "$cronf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
      if [[ -n "$hits" ]]; then
        finding CRITICAL "Suspicious entry in /etc/crontab:"
        printf '%s\n' "$hits" | sed 's/^/    /' | tee -a "$REPORT_FILE"
        if ask_yes_no "Comment out suspicious entry in /etc/crontab?" destructive; then
          if comment_hits "$cronf" "$hits"; then
            finding FIXED "Commented out suspicious entry in /etc/crontab."
          else
            finding WARN "Could not edit /etc/crontab: fix it by hand (check lsattr)."
          fi
        fi
        # Flag any unowned script referenced by the suspicious cron line
        local _tok _sp
        for _tok in $(printf '%s' "$hits" | grep -oE '[A-Za-z0-9._/-]+\.sh' | sort -u || true); do
          _sp=""
          if [[ -f "$_tok" ]]; then _sp="$_tok"
          else _sp="$(command -v "$_tok" 2>/dev/null || true)"; fi
          if [[ -n "$_sp" && -f "$_sp" ]] && not_owned "$_sp"; then
            in_list "$_sp" "$handled_bscripts" || handled_bscripts+=" $_sp"
            finding CRITICAL "Unowned script referenced by /etc/crontab: $_sp"
            if ask_yes_no "Remove unowned cron script $_sp?" destructive; then
              command -v chattr >/dev/null 2>&1 && chattr -ia "$_sp" 2>/dev/null || true
              backup_file "$_sp"
              rm -f "$_sp" && finding FIXED "Removed $_sp."
            fi
          fi
        done
      fi
    fi
  done

  check_install_hooks

  # 3a. Rare file systems and network protocols that are loaded at every start: old code with known holes, used by nearly nobody
  local mod mods=""
  for hookf in /etc/modules /etc/modules-load.d/*.conf; do
    [[ -f "$hookf" ]] || continue
    hits="$(grep -nE '^[[:space:]]*(cramfs|freevxfs|jffs2|hfs|hfsplus|dccp(_ipv[46])?|sctp|rds|tipc|n[-_]hdlc|ax25|netrom|x25|rose|decnet|econet|ipx|appletalk|psnap|p802[23]|af_802154)([[:space:]]|$)' "$hookf")"
    [[ -n "$hits" ]] || continue
    mods="$(cut -d: -f2- <<< "$hits" | awk '{print $1}' | xargs)"
    finding HIGH "$hookf loads kernel modules that hardly anybody needs: $mods"
    keep_by_readme $mods && continue
    if ask_yes_no "Load them no more, and block them (/etc/modprobe.d/ccp-modules.conf)?" destructive; then
      comment_hits "$hookf" "$hits" || EDIT_ERR=1
      mkdir -p /etc/modprobe.d; record_created_file /etc/modprobe.d/ccp-modules.conf
      for mod in $mods; do
        printf 'install %s /bin/false\nblacklist %s\n' "$mod" "$mod" >> /etc/modprobe.d/ccp-modules.conf || EDIT_ERR=1
        modprobe -r "$mod" >/dev/null 2>&1
      done
      finding FIXED "These modules are not loaded any more: $mods"
    fi
  done

  # 3b. Other places that run commands: unit overrides, login messages, device rules, APT hooks
  local hookf
  for hookf in /etc/systemd/system/*.d/*.conf /etc/systemd/system/*.wants/*.service /etc/update-motd.d/* /etc/udev/rules.d/*.rules /etc/apt/apt.conf.d/* /etc/NetworkManager/dispatcher.d/*; do
    [[ -f "$hookf" && ! -L "$hookf" ]] || continue
    is_stock_conffile "$hookf" || disable_suspicious_lines "$hookf"
  done

  # 3c. Drop-ins that start a foreign program or load a foreign library into a service
  local dunit dprogs dhits dline dprog ltarget
  for hookf in {/etc,/run,/usr/local/lib,/usr/lib}/systemd/{system,user}/*.d/*.conf; do
    [[ -f "$hookf" && ! -L "$hookf" && ! "$hookf" =~ $SCORING_REGEX ]] && not_owned "$hookf" || continue
    dunit="$(basename "$(dirname "$hookf")")"; dunit="${dunit%.d}"
    dprogs="" dhits=""
    while IFS= read -r dline; do
      [[ -n "$dline" ]] || continue
      dprog="$(foreign_programs "${dline#*=}" | xargs)"
      ltarget="$(sed -E 's/^[0-9]+:[[:space:]]*Exec[A-Za-z]*=[@+!:]*//' <<< "$dline" | awk '{print $1}')"
      if [[ "$ltarget" == /* && ! -e "$ltarget" ]]; then
        dhits+="$dline"$'\n'
        finding HIGH "$dunit cannot start: $hookf names a program that does not exist: $ltarget"
        continue
      fi
      if [[ -n "$dprog" || "$dline" =~ LD_(PRELOAD|AUDIT|LIBRARY_PATH) ]] || grep -qE "$re_susp" <<< "$dline"; then
        dhits+="$dline"$'\n'; dprogs+=" $dprog"
      fi
    done < <(grep -nE '^[[:space:]]*(Exec[A-Za-z]*=.|Environment=.*LD_(PRELOAD|AUDIT|LIBRARY_PATH))' "$hookf")
    [[ -n "$dhits" ]] || continue
    finding CRITICAL "An addition to $dunit starts something foreign or changes its libraries ($hookf): $(cut -d: -f2- <<< "$dhits" | tr '\n' ';')"
    keep_by_readme $dprogs $(for dprog in $dprogs; do basename "$dprog"; done) && continue
    if ask_yes_no "Comment out these line(s) in $hookf?" destructive; then
      comment_hits "$hookf" "$dhits" || EDIT_ERR=1
      clear_empty_exec "$hookf"
      if [[ $HAS_SYSTEMD -eq 1 ]]; then
        systemctl daemon-reload >/dev/null 2>&1
        if [[ "$dunit" == *.* && "$(systemctl show -p LoadState --value "$dunit" 2>/dev/null)" =~ ^(bad-setting|error)$ ]]; then
          restore_backup "$hookf"
          systemctl daemon-reload >/dev/null 2>&1
          finding CRITICAL "$dunit could not start any more without these lines, so $hookf is as before. Edit it by hand: systemctl cat $dunit"
          continue
        fi
      fi
      finding FIXED "Commented out the additions to $dunit in $hookf."
      for dprog in $dprogs; do
        ask_yes_no "Remove $dprog too, and stop it if it runs (backed up first)?" destructive || continue
        detach_program "$dprog"
        backup_file "$dprog"
        chattr -ia "$dprog" 2>/dev/null
        kill_program "$dprog"
        rm -f -- "$dprog" && finding FIXED "Removed $dprog."
        in_list "$dprog" "$handled_bscripts" || handled_bscripts+=" $dprog"
      done
      # The service still runs with the old settings, or was stopped with the program
      if [[ $HAS_SYSTEMD -eq 1 && "$dunit" == *.service && "$dunit" != *@.service ]] && systemctl is-enabled "$dunit" >/dev/null 2>&1; then
        systemctl reset-failed "$dunit" >/dev/null 2>&1
        systemctl restart "$dunit" >/dev/null 2>&1
        unit_active "$dunit" || finding CRITICAL "$dunit does not run after this change. Look: systemctl status $dunit"
      fi
    fi
  done
  # Units that are only linked from another place, and programs that write units at every start
  for hookf in /etc/systemd/system/*.{service,timer,socket,path} /etc/systemd/user/*.{service,timer}; do
    [[ -L "$hookf" ]] || continue
    ltarget="$(readlink -f "$hookf")"
    case "$ltarget" in /usr/lib/systemd/*|/lib/systemd/*|/etc/systemd/*|/run/*|/dev/null|/snap/*|"") continue ;; esac
    [[ "$ltarget" =~ $SCORING_REGEX ]] && continue
    finding HIGH "The unit ${hookf##*/} is linked from an unusual place: $ltarget ($(grep -hE '^Exec' "$ltarget" 2>/dev/null | head -n2 | xargs -d'\n'))"
    is_critical_service "${hookf##*/}" && continue
    keep_by_readme "$(sed 's/\.[a-z]*$//' <<< "${hookf##*/}")" "$ltarget" && continue
    if ask_yes_no "Stop and disable ${hookf##*/}?" destructive; then
      record_link "$hookf"
      stop_units "${hookf##*/}"
      finding FIXED "Stopped and disabled ${hookf##*/}."
    fi
  done
  for hookf in {/etc,/usr/local/lib,/usr/lib}/systemd/{system,user}-generators/* /etc/systemd/user/*.service; do
    [[ -f "$hookf" && ! -L "$hookf" && ! "$hookf" =~ $SCORING_REGEX ]] && not_owned "$hookf" || continue
    [[ "${hookf##*/}" == snap.*.service && -d "/snap/$(cut -d. -f2 <<< "${hookf##*/}")" ]] && grep -qE '^ExecStart=/usr/bin/snap run ' "$hookf" && continue
    finding CRITICAL "This belongs to no package and runs at every start or login: $hookf"
    if ask_yes_no "Remove $hookf (backed up first)?" destructive; then
      backup_file "$hookf"
      rm -f -- "$hookf" && finding FIXED "Removed $hookf."
    fi
  done

  # 3c2. Services of single users (~/.config/systemd/user). With "linger" they run although nobody is signed in
  local uunit uown uexec
  for uunit in /home/*/.config/systemd/user/*.service /home/*/.local/share/systemd/user/*.service; do
    [[ -f "$uunit" && ! "$uunit" =~ $SCORING_REGEX ]] || continue
    uown="$(stat -c %U "$uunit")"; uexec="$(sed -nE 's/^ExecStart=[-@+!:]*(.*)/\1/p' "$uunit" | head -n 1)"
    ls "${uunit%/*}"/*.wants/"${uunit##*/}" >/dev/null 2>&1 || [[ -e "/var/lib/systemd/linger/$uown" ]] || continue
    finding HIGH "The user '$uown' has a service of their own$([[ -e "/var/lib/systemd/linger/$uown" ]] && echo ', and it runs also when nobody is signed in'): $uexec ($uunit)"
    keep_by_readme "${uunit##*/}" "$(sed 's/\.service$//' <<< "${uunit##*/}")" && continue
    if ask_yes_no "Switch the service ${uunit##*/} of '$uown' off (n if the README wants it)?" destructive; then
      backup_file "$uunit"
      for hookf in "${uunit%/*}"/*.wants/"${uunit##*/}"; do [[ -L "$hookf" ]] && { record_link "$hookf"; rm -f -- "$hookf"; }; done
      runuser -u "$uown" -- env XDG_RUNTIME_DIR="/run/user/$(id -u "$uown")" systemctl --user stop "${uunit##*/}" >/dev/null 2>&1
      while IFS= read -r hookf; do [[ "$hookf" =~ ^[0-9]+$ ]] && kill "$hookf" 2>/dev/null; done < <(find /sys/fs/cgroup -path "*user-$(id -u "$uown").slice*${uunit##*/}/cgroup.procs" -exec cat {} + 2>/dev/null)
      mv -f -- "$uunit" "$uunit.disabled-by-ccp" && finding FIXED "The service ${uunit##*/} of '$uown' is off."
    fi
  done

  # 3d. Folders whose files the system runs or loads by itself: what belongs to no package?
  local hdir hshow
  while IFS= read -r hookf; do
    [[ -f "$hookf" && ! -L "$hookf" && ! "$hookf" =~ $SCORING_REGEX ]] || continue
    if ! not_owned "$hookf"; then
      # From a package, but changed: a rule for everybody was not there before
      [[ "$hookf" == *.pkla ]] && grep -qE '^Identity=.*unix-(user|group):\*' "$hookf" && grep -qE '^Result(Any|Inactive|Active)=yes' "$hookf" && ! is_stock_file "$hookf" || continue
    fi
    hshow="$(grep -aEv '^[[:space:]]*(#|;|$)' "$hookf" 2>/dev/null | head -n3 | cut -c1-160 | tr '\n' ';' | tr -cd '[:print:]')"
    if [[ "$hookf" == */@(site|user)customize.py ]] || grep -qaE "$re_susp" "$hookf" || [[ -n "$(foreign_programs "$(grep -aEv '^[[:space:]]*#' "$hookf" | head -n 60)" | grep -vxF -- "$hookf")" ]]; then
      finding CRITICAL "The system runs this by itself, it belongs to no package and starts something foreign or suspicious: $hookf: $hshow"
      keep_by_readme "$hookf" "${hookf##*/}" $(foreign_programs "$(grep -aEv '^[[:space:]]*#' "$hookf" | head -n 60)" | grep -vxF -- "$hookf" | head -n 5) && continue
      if ask_yes_no "Remove $hookf (backed up first)?" destructive; then
        backup_file "$hookf"
        rm -f -- "$hookf" && finding FIXED "Removed $hookf."
      fi
    elif [[ "$hookf" == */polkit-1/* ]] && grep -qE 'Result\.YES|^Result(Any|Inactive|Active)=yes' "$hookf"; then
      finding CRITICAL "This rule gives rights of root without a password (polkit): $hookf: $hshow"
      keep_by_readme "$hookf" polkit && continue
      readme_about $(grep -oE 'user *== *"[^"]+"|isInGroup\("[^"]+"|Identity=.*' "$hookf" | grep -oE '[a-z_][a-z0-9_-]{2,}' | grep -vxE 'user|unix-(user|group)|isInGroup|sudo|adm')
      [[ -n "$README_SAYS" ]] && finding WARN "The README names the people of this rule, but look whether it gives them this right: $README_SAYS"
      if ask_yes_no "Take away the rule $hookf (backed up first; n if the README gives these people this right)?" destructive; then
        backup_file "$hookf"
        rm -f -- "$hookf" && finding FIXED "Removed $hookf."
      fi
    else
      [[ -z "${hshow//[; ]/}" || "$hookf" == /etc/modprobe.d/ccp-modules.conf ]] || finding WARN "The system uses this file by itself, but it belongs to no package, check it: $hookf: $hshow"
    fi
  done < <(find /etc/logrotate.d /etc/network/if-up.d /etc/network/if-down.d /etc/network/if-pre-up.d /etc/network/if-post-down.d \
      /etc/dhcp/dhclient-enter-hooks.d /etc/dhcp/dhclient-exit-hooks.d /etc/ld.so.conf.d /etc/modules-load.d /etc/tmpfiles.d /etc/polkit-1/rules.d /etc/polkit-1/localauthority \
      /etc/kernel /etc/initramfs-tools/hooks /etc/initramfs-tools/scripts /etc/ppp /etc/acpi/events /etc/xdg/autostart /etc/X11/Xsession.d /etc/profile.d \
      /etc/systemd/system-sleep /etc/systemd/system-shutdown /usr/lib/systemd/system-sleep /usr/lib/systemd/system-shutdown /etc/needrestart /etc/sysusers.d /usr/lib/sysusers.d /etc/modprobe.d \
      /usr/lib/udev/rules.d /usr/lib/tmpfiles.d /usr/lib/modules-load.d /usr/share/dbus-1/system-services /usr/share/polkit-1/rules.d /usr/share/polkit-1/actions /var/lib/polkit-1 /run/polkit-1/rules.d \
      -maxdepth 3 -type f 2>/dev/null | head -n 200
    ls /usr/lib/python3*/dist-packages/*.pth /usr/local/lib/python3*/dist-packages/*.pth /usr/lib/python3*/{sitecustomize,usercustomize}.py /usr/lib/python3*/dist-packages/{sitecustomize,usercustomize}.py /usr/local/lib/python3*/dist-packages/{sitecustomize,usercustomize}.py 2>/dev/null)

  # 3e. Settings files that can run a command or make a user
  special_lines() {
    # special_lines "what it is" 'regular expression' FILE...
    local what="$1" re="$2" f hits
    shift 2
    for f in "$@"; do
      [[ -f "$f" && ! "$f" =~ $SCORING_REGEX ]] && ! is_stock_file "$f" || continue
      hits="$(grep -nE "$re" "$f" | grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE "${SPECIAL_SKIP:-^\$}")"
      [[ -n "$hits" ]] || continue
      finding CRITICAL "$what ($f): $(cut -d: -f2- <<< "$hits" | head -n 5 | xargs -d'\n')"
      if ask_yes_no "Comment out these line(s) in $f?" destructive; then
        comment_hits "$f" "$hits" || EDIT_ERR=1
        finding FIXED "Commented out these line(s) in $f."
      fi
    done
  }
  special_lines "This opens the password files for everybody again at every start" '^[[:space:]]*[zZfFwCdDmM][+!-]*[[:space:]]+/etc/(g?shadow-?|sudoers(\.d)?(/[^[:space:]]*)?|security/opasswd)[[:space:]]+0?[0-7]?[0-7][0-7][1-7]([[:space:]]|$)|^[[:space:]]*[zZfFwCdDmM][+!-]*[[:space:]]+/etc/(passwd|group|crontab|cron\.[a-z]+|pam\.d|ssh)[^[:space:]]*[[:space:]]+0?[0-7]?[0-7][0-7][2367]([[:space:]]|$)' /etc/tmpfiles.d/*.conf /usr/lib/tmpfiles.d/*.conf /run/tmpfiles.d/*.conf /usr/local/lib/tmpfiles.d/*.conf
  special_lines "A kernel protection is switched off again at every start" '^[[:space:]]*w[+!-]*[[:space:]]+/proc/sys/(kernel/(randomize_va_space|kptr_restrict|dmesg_restrict|yama/ptrace_scope|unprivileged_bpf_disabled|perf_event_paranoid)|fs/protected_[a-z]+|net/ipv4/tcp_syncookies)([[:space:]]+-)*[[:space:]]+"?0"?[[:space:]]*$' /etc/tmpfiles.d/*.conf /usr/lib/tmpfiles.d/*.conf /run/tmpfiles.d/*.conf /usr/local/lib/tmpfiles.d/*.conf
  # Root loads libraries from these folders: whoever may write there owns the computer
  local ldir
  while IFS= read -r ldir; do
    [[ "$ldir" == /?* && -d "$ldir" ]] && [[ -n "$(find -L "$ldir" -maxdepth 0 \( ! -user root -o -perm -0002 -o -perm -0020 ! -group root ! -group staff \) 2>/dev/null)" ]] || continue
    finding CRITICAL "Every program, also of root, loads libraries from $ldir, and $(stat -c '%U (mode %a)' "$ldir") may write there (/etc/ld.so.conf.d)."
    if ask_yes_no "Give $ldir to root and take the right to write from others?" destructive; then
      record_mode "$ldir"
      chown root:root "$ldir" && chmod go-w "$ldir" || EDIT_ERR=1
      while IFS= read -r -d '' f; do record_mode "$f"; chown -h root:root "$f"; chmod go-w "$f"; done < <(find "$ldir" -maxdepth 1 -type f \( ! -user root -o -perm /0022 \) -print0 2>/dev/null)
      finding FIXED "Only root writes to $ldir."
    fi
  done < <(grep -hE '^[[:space:]]*/' /etc/ld.so.conf /etc/ld.so.conf.d/*.conf 2>/dev/null | awk '{print $1}' | sort -u)
  special_lines "needrestart runs a command at every installation" '\b(system|exec|qx|eval)\b|`|\bopen[[:space:]]*\(.*\|' /etc/needrestart/needrestart.conf /etc/needrestart/conf.d/*
  special_lines "A second root user would come back at every start" '^[[:space:]]*u!?[[:space:]]+[^r[:space:]][^[:space:]]*[[:space:]]+"?0(:[0-9]+)?"?([[:space:]]|$)' /etc/sysusers.d/*.conf /usr/lib/sysusers.d/*.conf /run/sysusers.d/*.conf
  # (switched off with /bin/true or /bin/false is what everybody wants)
  SPECIAL_SKIP='^[0-9]+:[[:space:]]*install[[:space:]]+[^[:space:]]+[[:space:]]+(((/usr)?/s?bin/)?(true|false)[[:space:]]*(#.*)?|((/usr)?/s?bin/)?modprobe[[:space:]][^;|&`$]*(&&[[:space:]]*((/usr)?/s?bin/)?(modprobe[^;|&`$]*|true)[[:space:]]*)?)$' \
    special_lines "Loading a kernel module runs this command" '^[[:space:]]*install[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]' /etc/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf /run/modprobe.d/*.conf
  special_lines "A connection from outside starts a command" ':[[:space:]]*(spawn|twist)\b|:.*:[[:space:]]*(spawn|twist)\b' /etc/hosts.allow /etc/hosts.deny
  hits="$(grep -nE '^[[:space:]]*(passwd|shadow|group|gshadow|sudoers):' /etc/nsswitch.conf 2>/dev/null | grep -vE ':[[:space:]]*((files|compat|systemd|sss|ldap|winbind|nis|nisplus|db|extrausers|\[[^]]*\])[[:space:]]*)*(#.*)?$')"
  [[ -n "$hits" ]] && finding CRITICAL "Accounts also come from an unusual source, look for a library libnss_NAME.so without a package (/etc/nsswitch.conf): $(cut -d: -f2- <<< "$hits" | xargs -d'\n')"
  for hookf in /root/.bash_history /home/*/.bash_history; do
    [[ -L "$hookf" ]] || continue
    finding WARN "The command history of $(stat -c %U "$hookf") is thrown away: $hookf is a link to $(readlink "$hookf")."
    if ask_yes_no "Remove this link (new commands are then recorded again)?"; then record_link "$hookf"; rm -f -- "$hookf" && finding FIXED "Commands are recorded again."; fi
  done

  local atj
  for atj in /var/spool/cron/atjobs/*; do
    [[ -f "$atj" ]] && finding WARN "Scheduled 'at' job present: $atj"
  done

  # 4. Non-packaged systemd units (system + user), init.d, rc.local
  local unit unit_base u gone_units=()
  for unit in /etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/systemd/system/*.socket \
              /usr/lib/systemd/system/*.service /lib/systemd/system/*.service /usr/local/lib/systemd/system/*.service \
              /home/*/.config/systemd/user/*.service /root/.config/systemd/user/*.service; do
    [[ -f "$unit" && ! -L "$unit" ]] || continue
    [[ "$unit" == /lib/* && "$unit" -ef "/usr$unit" ]] && continue   # the same folder, already seen
    [[ "$unit" =~ $SCORING_REGEX ]] && continue
    unit_base="${unit##*/}"
    case "$unit_base" in snap-*) continue ;; *vmware*|*vmtools*|*open-vm-tools*|*vbox*|*virtualbox*) vm_tool_unit "$unit" && continue ;; esac
    if not_owned "$unit"; then
      finding WARN "Custom (non-packaged) systemd unit: $unit"
      if grep -qiE "ExecStart.*$re_susp" "$unit" 2>/dev/null; then
        finding CRITICAL "Suspicious ExecStart in custom systemd unit: $unit"
        if ask_yes_no "Disable and stop '$unit_base'?" destructive; then
          if [[ "$unit" == */.config/systemd/user/* ]]; then stop_user_unit "$unit"
          else
            if [[ "$unit_base" == *@.service ]]; then
              for u in $(template_starters "${unit_base%@.service}" | sed 's~.*~/etc/systemd/system/& /usr/lib/systemd/system/&~'); do [[ -f "$u" ]] && not_owned "$u" && gone_units+=("$u"); done
            fi
            stop_units "$unit_base" && gone_units+=("$unit")
          fi
          finding FIXED "Disabled $unit_base."
        fi
      fi
    fi
  done

  if [[ -f /etc/rc.local ]] && grep -qvE '^[[:space:]]*(#|exit 0|$)' /etc/rc.local; then
    finding WARN "/etc/rc.local contains active commands — inspect manually!"
  fi

  # 4b. Non-packaged scripts launched by cron/systemd/rc.local/init.d (catches non-running backdoors!)
  local re_interp='^(python[0-9.]*|perl[0-9.]*|ruby|php[0-9.]*|bash|sh|dash|zsh|nc|nc\.traditional|ncat|netcat|socat)$'
  local re_script_ext='\.(py|pl|rb|php|sh)$'
  local _pf_list=() _pf_body=() _pf _cand _pl _prev_tok _pt _is_unowned_unit _tmp_p4
  for _pf in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/* /etc/rc.local \
             /etc/systemd/system/*.service /lib/systemd/system/*.service /etc/init.d/*; do
    [[ -f "$_pf" && ! -L "$_pf" ]] || continue
    [[ "$_pf" =~ $SCORING_REGEX ]] && continue
    case "${_pf##*/}" in snap-*) continue ;; *vmware*|*vmtools*|*open-vm-tools*|*vbox*|*virtualbox*) vm_tool_unit "$_pf" && continue ;; esac
    if [[ "$_pf" == *.service || "$_pf" == /etc/init.d/* ]]; then
      not_owned "$_pf" || continue
    fi
    _pf_list+=("$_pf")
  done
  for _pf in "${_pf_list[@]}"; do
    mapfile -t _pf_body < "$_pf"   # read it first: the file may be rewritten inside the loop
    for _pl in "${_pf_body[@]}"; do
      [[ -z "$_pl" || "$_pl" =~ ^[[:space:]]*# ]] && continue
      if [[ "$_pf" == *.service ]]; then
        [[ "$_pl" =~ ^[[:space:]]*ExecStart(Pre|Post)?= ]] || continue
      fi
      _prev_tok=""
      for _pt in $_pl; do
        _cand="${_pt#*=}"
        _cand="${_cand%\"}"
        _cand="${_cand#\"}"
        _cand="${_cand%\'}"
        _cand="${_cand#\'}"
        _cand="${_cand%;}"
        local _is_interp_arg=0
        if [[ -n "$_prev_tok" && "${_prev_tok##*/}" =~ $re_interp ]]; then
          _is_interp_arg=1
        fi
        _prev_tok="$_cand"
        [[ "$_cand" == /* ]] || continue
        case "$_cand" in
          /etc/*|/var/log/*|"$WORK_DIR"/*|/proc/*|/sys/*|/dev/*|/run/*) continue ;;
        esac
        [[ "$_cand" =~ $SCORING_REGEX ]] && continue
        if [[ "$_cand" =~ $re_script_ext || $_is_interp_arg -eq 1 || -x "$_cand" ]]; then
          [[ -f "$_cand" ]] || continue
          not_owned "$_cand" && not_owned "$(readlink -f "$_cand")" || continue
          in_list "$_cand" "$handled_bscripts" && continue
          [[ "$_pf" == *.service ]] && is_critical_service "${_pf##*/}" && { finding INFO "The critical service ${_pf##*/} runs $_cand, which belongs to no package."; continue; }
          readme_about "$_cand" "${_cand##*/}" $([[ "$_pf" == *.service ]] && sed -E 's/\.service$//' <<< "${_pf##*/}")
          case $? in
            0) finding WARN "Kept '$_cand', started by $_pf, the README says: $README_SAYS"; handled_bscripts+=" $_cand"; root_job_writable "$_cand" "$_pf"; continue ;;
            2) finding WARN "The README mentions '$_cand' or $_pf: $README_SAYS" ;;
          esac
          handled_bscripts+=" $_cand"
          root_job_writable "$_cand" "$_pf"
          if readme_home "$_cand"; then
            finding WARN "Kept '$_cand', started by $_pf: it lies in a folder that the README names, and nothing in it looks harmful. Read it: $README_SAYS"
            continue
          fi
          finding CRITICAL "Persistence file '$_pf' runs non-packaged script: $_cand"
          if [[ "$_pf" == *.service ]]; then
            if ask_yes_no "Disable and stop systemd unit '${_pf##*/}' launching '$_cand'?" destructive; then
              backup_file "$_pf"
              stop_units "${_pf##*/}"
              finding FIXED "Disabled systemd unit ${_pf##*/}."
            elif [[ "$MODE" != audit ]]; then
              finding INFO "Its program stays too: $_cand"      # whoever keeps the unit needs it
              continue
            fi
          elif ask_yes_no "Comment out lines launching '$_cand' in $_pf (n if the README wants this job)?" destructive; then
            backup_file "$_pf"
            _tmp_p4="$(mktemp)"
            awk -v bfull="$_cand" '$0 !~ /^[[:space:]]*#/ && index($0, bfull) > 0 { print "# DISABLED-BY-CCP: " $0; next } { print }' "$_pf" > "$_tmp_p4" && cat "$_tmp_p4" > "$_pf" || EDIT_ERR=1
            rm -f "$_tmp_p4"
            finding FIXED "Commented out persistence line for $_cand in $_pf."
          elif [[ "$MODE" != audit ]]; then
            finding INFO "Its program stays too: $_cand"
            continue
          fi
          if ask_yes_no "Kill if running, back up, and delete non-packaged script '$_cand'?" destructive; then
            detach_program "$_cand"
            kill_program "$_cand"
            command -v chattr >/dev/null 2>&1 && chattr -ia "$_cand" 2>/dev/null || true
            backup_file "$_cand"
            rm -f -- "$_cand" && finding FIXED "Removed non-packaged persistence script $_cand."
          fi
        fi
      done
    done
  done

  ask_kill_suspicious

  # 5. Shell RC & alias hijack check
  local re_rc_bad='(PATH=["'"'"']?(/tmp|/var/tmp|/dev/shm|\.?:)|PATH=[^#]*:(/tmp|/var/tmp|/dev/shm|\.)([:/"'"'"']|[[:space:]]|$)|LD_PRELOAD=|PROMPT_COMMAND=|HISTFILE=["'"'"']?(/dev/null|["'"'"']|[[:space:]]|$)|unset[[:space:]]+HISTFILE|HISTSIZE=0|alias[[:space:]]+(sudo|su|ls|ps|ss|netstat|apt|apt-get|passwd|ufw|cat)=)'
  local rcf
  for rcf in /etc/profile /etc/bash.bashrc /etc/environment /etc/profile.d/*.sh \
             /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_aliases \
             /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_aliases /home/*/.zshrc \
             /etc/skel/.[a-z]* /etc/bash.bash_logout /etc/ssh/sshrc /etc/zsh/* /etc/X11/Xsession.d/* /etc/X11/xinit/xinitrc \
             /root/.bash_login /root/.bash_logout /root/.zshrc /root/.zprofile /root/.xprofile /root/.xsessionrc /root/.ssh/rc \
             /home/*/.bash_login /home/*/.bash_logout /home/*/.zprofile /home/*/.zshenv /home/*/.xprofile /home/*/.xsessionrc /home/*/.xsession /home/*/.ssh/rc; do
    [[ -f "$rcf" ]] || continue
    hits="$(grep -nE "($re_susp|$re_rc_bad)" "$rcf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
    is_stock_conffile "$rcf" && continue
    # Lines that start a program without a package. Lines that every new user gets are normal
    while IFS= read -r line; do
      [[ -n "$line" ]] && ! grep -qxF -- "${line#*:}" /etc/skel/"${rcf##*/}" 2>/dev/null || continue
      [[ "$rcf" == /etc/skel/* || -n "$(foreign_programs "${line#*:}")" ]] || continue
      grep -qF -- "$line" <<< "$hits" || hits+="${hits:+$'\n'}$line"
    done <<< "$([[ "$rcf" == /etc/skel/* ]] || grep -nE '^[^#]*/[A-Za-z0-9._-]+/' "$rcf" 2>/dev/null)"
    # Filter stock Ubuntu/Debian false positives (color ls alias & VTE prompt command)
    if [[ -n "$hits" ]]; then
      hits="$(printf '%s\n' "$hits" | grep -vE "alias[[:space:]]+ls=['\"]ls[[:space:]]+--color=auto['\"]" || true)"
      if [[ "$rcf" == "/etc/profile.d/vte-2.91.sh" ]]; then
        hits="$(printf '%s\n' "$hits" | grep -vE 'PROMPT_COMMAND="__vte_prompt_command"' || true)"
      fi
    fi
    if [[ -n "$hits" ]]; then
      finding CRITICAL "Suspicious shell hook/alias in $rcf:"
      printf '%s\n' "$hits" | sed 's/^/    /' | tee -a "$REPORT_FILE"
      line="$(foreign_programs "$(cut -d: -f2- <<< "$hits")" | head -n 5)"
      [[ -n "$line" ]] && keep_by_readme $line && continue
      if ask_yes_no "Comment out suspicious line(s) in $rcf?" destructive; then
        if comment_hits "$rcf" "$hits"; then
          finding FIXED "Commented out suspicious lines in $rcf."
        else
          finding WARN "Could not edit $rcf: fix it by hand (check lsattr)."
        fi
      fi
    fi
  done

  # 6. SSH authorized_keys & authorized_keys2
  local ak ak_names ak_name ak_known
  for ak in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2 $(shared_key_files); do
    [[ -s "$ak" ]] || continue
    # Whose keys? The comment at the end of a key often names the person or computer
    ak_names="$(grep -vE '^[[:space:]]*(#|$)' "$ak" | sed -E 's/.*(ssh-|ecdsa-|sk-)[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]*//; s/^$/(no name)/')"
    [[ -n "$ak_names" ]] || continue
    if grep -qE 'SHA256:[A-Za-z0-9+/]{40,}' "$README_FILE" 2>/dev/null; then
      local ak_line ak_n=0 ak_bad="" ak_ok=0 ak_fp
      while IFS= read -r ak_line; do
        ak_n=$((ak_n + 1)); [[ "$ak_line" =~ ^[[:space:]]*(#|$) ]] && continue
        ak_fp="$(ssh-keygen -lf /dev/stdin <<< "$ak_line" 2>/dev/null | grep -oE 'SHA256:[A-Za-z0-9+/]+')"
        if [[ -n "$ak_fp" ]] && grep -qF -- "$ak_fp" "$README_FILE"; then ak_ok=$((ak_ok + 1)); else ak_bad+="$ak_n:$ak_line"$'\n'; fi
      done < "$ak"
      if [[ -n "$ak_bad" ]]; then
        finding HIGH "The README lists the approved SSH keys by fingerprint, and these keys in $ak are not among them ($ak_ok approved): $(sed -E 's/^([0-9]+):.*(ssh-|ecdsa-|sk-)[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]*/line \1 /' <<< "$ak_bad" | xargs -d'\n')"
        if ask_yes_no "Comment out the key(s) without approval in $ak?" destructive; then
          comment_hits "$ak" "$ak_bad" || EDIT_ERR=1
          finding FIXED "Only approved keys are active in $ak."
        fi
      else
        finding INFO "All keys in $ak are approved in the README."
      fi
      continue
    fi
    ak_known=1
    while IFS= read -r ak_name; do
      # "alice@office" can be the key that the README means. Just "alice" proves nothing: the README lists all users
      [[ "$ak_name" == ?*@?* && -r "$README_FILE" ]] && grep -qF -- "$ak_name" "$README_FILE" || ak_known=0
    done <<< "$ak_names"
    if (( ak_known == 1 )); then
      finding INFO "SSH key(s) in $ak are named in the README, so they stay: $(tr '\n' ';' <<< "$ak_names")"
      continue
    fi
    finding WARN "SSH authorized_keys present: $ak ($(wc -l < "$ak") line(s)), names in the keys: $(tr '\n' ';' <<< "$ak_names")"
    if ask_yes_no "Remove $ak (backed up first; n if the README or its owner needs a key in it)?" destructive; then
      backup_file "$ak"
      rm -f "$ak" && finding FIXED "Removed $ak."
    fi
  done

  # 7. Token-based /etc/hosts hijack check (catches hijacks on 127.0.1.1 too!)
  # Collect legitimate service hostnames from README if available
  local _rh_src="" _rh_extra=""
  for _rh_src in "${README_ARG:-}" "${README_FILE:-}" /opt/aeacus/assets/ReadMe.html /opt/engine/assets/ReadMe.html; do
    [[ -n "$_rh_src" && -f "$_rh_src" ]] || continue
    _rh_extra+=" $(grep -oE 'https?://[A-Za-z0-9._-]+' "$_rh_src" 2>/dev/null | sed -E 's~^https?://~~' | tr '\n' ' ' || true)"
  done
  local own_names own_ips
  own_names=" $(cat /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/* /etc/nginx/sites-enabled/* /etc/nginx/conf.d/* 2>/dev/null | sed -nE 's/^[[:space:]]*(ServerName|ServerAlias|server_name)[[:space:]]+([^;#]*).*/\2/Ip' | sed -E 's~https?://~~g; s/:[0-9]+//g' | tr '\n' ' ') "
  own_ips=" $(hostname -I 2>/dev/null) "
  # "kibana.inside.out" stands in the README, so "smb.inside.out 127.0.0.1" is one of its own names too (not for public domains)
  local _rh_dom="" _rh_n
  for _rh_n in $_rh_extra; do
    _rh_n="$(sed -nE 's/^(.*\.)?([A-Za-z0-9-]+\.[A-Za-z0-9-]+)$/\2/p' <<< "${_rh_n,,}")"
    [[ -n "$_rh_n" && ! "${_rh_n##*.}" =~ ^(com|org|net|edu|gov|mil|int|io|us|uk|de|info|biz|co|me|dev|app|[0-9]+)$ ]] && _rh_dom+=" $_rh_n"
  done
  local hosts_body=() hline htok bad_host re_hblank='^[[:space:]]*(#|$)' re_hallow='^(localhost(\.localdomain)?|ip6-.*)$'
  mapfile -t hosts_body < /etc/hosts
  for hline in "${hosts_body[@]}"; do
    [[ "$hline" =~ $re_hblank ]] && continue
    bad_host=0
    for htok in $(printf '%s' "$hline" | awk '{for(i=2;i<=NF;i++) print $i}'); do
      [[ "$htok" == \#* ]] && break
      if [[ -n "$_rh_dom" && " $_rh_dom " == *" $(awk -F. 'NF > 1 {print tolower($(NF - 1) "." $NF)}' <<< "$htok") "* ]] && { [[ "$hline" =~ ^[[:space:]]*(127\.|::1) ]] || [[ "$own_ips" == *" $(awk '{print $1}' <<< "$hline") "* ]]; }; then continue; fi
      if [[ "${own_names,,}" == *" ${htok,,} "* ]] && { [[ "$hline" =~ ^[[:space:]]*(127\.|::1) ]] || [[ "$own_ips" == *" $(awk '{print $1}' <<< "$hline") "* ]]; }; then continue; fi
      if [[ ! "${htok,,}" =~ $re_hallow && "${htok,,}" != "${HOST_NAME,,}" && "${htok,,}" != "${HOST_FQDN,,}" && " ${_rh_extra,,} " != *" ${htok,,} "* ]]; then
        bad_host=1
      fi
    done
    if [[ $bad_host -eq 1 ]]; then
      finding HIGH "Non-standard /etc/hosts entry (possible hijack): $hline"
      keep_by_readme $(sed 's/#.*//' <<< "$hline") $(sed 's/#.*//' <<< "$hline" | tr -s ' \t' '\n' | sed -nE 's/^([A-Za-z][A-Za-z0-9-]*)\..*/\1/p') && continue
      if ask_yes_no "Comment out this /etc/hosts line?" destructive; then
        if comment_exact /etc/hosts "$hline"; then
          finding FIXED "Commented out /etc/hosts line."
        else
          finding WARN "Could not edit /etc/hosts (check lsattr)."
        fi
      fi
    fi
  done

  # The files of the units that were switched off above (the steps in between still read them)
  if (( ${#gone_units[@]} > 0 )); then
    for u in "${gone_units[@]}"; do [[ -f "$u" ]] || continue; backup_file "$u"; rm -f -- "$u" && finding INFO "Took away $u (backed up)."; done
    systemctl daemon-reload >/dev/null 2>&1
  fi

  # 8. PATH-shadow binaries in /usr/local/{bin,sbin}
  local ulb
  for ulb in /usr/local/bin/* /usr/local/sbin/*; do
    [[ -f "$ulb" && -x "$ulb" ]] || continue
    if not_owned "$ulb"; then
      local bname="${ulb##*/}"
      if [[ -e "/usr/bin/$bname" || -e "/bin/$bname" || -e "/usr/sbin/$bname" || -e "/sbin/$bname" ]]; then
        pip_script_ok "$ulb" && { finding INFO "$ulb was installed by pip and is unchanged, so it stays."; continue; }
        finding CRITICAL "PATH-shadow binary in /usr/local: $ulb shadows system '$bname'!"
        keep_by_readme "$ulb" && continue
        if ask_yes_no "Remove $ulb, so that the system's own '$bname' is used (backed up first)?" destructive; then
          backup_file "$ulb"
          chattr -ia "$ulb" 2>/dev/null
          rm -f -- "$ulb" && finding FIXED "Removed $ulb."
        fi
      fi
    fi
  done

  # 8a. "dpkg-divert": the program of a package was moved away, and something else can take its place
  local div_from div_to div_all=""
  while read -r div_from div_to; do
    [[ -n "$div_to" ]] || continue
    div_all+=" $div_to $(readlink -f "$div_to" 2>/dev/null)"
    [[ -f "$div_from" && -f "$div_to" ]] || continue
    finding HIGH "The program $div_from was replaced (local diversion), the real one is $div_to. What stands there now: $(file -b "$div_from" 2>/dev/null | cut -c1-60) $(head -c 200 "$div_from" 2>/dev/null | tr -cd '[:print:]' | cut -c1-120)"
    if ask_yes_no "Put the real $div_from back (the other file is backed up first)?" destructive; then
      backup_file /var/lib/dpkg/diversions
      backup_file "$div_from"; backup_file "$div_to"
      chattr -ia "$div_from" 2>/dev/null
      rm -f -- "$div_from"
      if dpkg-divert --quiet --local --rename --remove "$div_from" >/dev/null 2>&1 && [[ -f "$div_from" ]]; then
        finding FIXED "$div_from is the packaged program again."
      else
        restore_backup "$div_from" || cp -a "$div_to" "$div_from"
        finding WARN "Could not remove the diversion of $div_from: see 'dpkg-divert --list'."
      fi
    fi
  done < <(dpkg-divert --list 2>/dev/null | sed -nE 's/^local diversion of (.+) to (.+)$/\1 \2/p' | grep -E '^/(usr/)?(local/)?s?bin/|^/(usr/)?lib')

  # 8b. Unpackaged regular files in /usr/bin, /usr/sbin & /usr/lib (plus non-ELF .so files)
  build_owned_db
  local _ubf _ubc
  while IFS= read -r _ubf; do
    [[ -z "$_ubf" || "$_ubf" =~ $SCORING_REGEX ]] && continue
    # The package cups links its programs into this folder while it is installed
    # (dnssd also under the name mdns)
    if [[ "$_ubf" == /usr/lib/cups/backend/* ]]; then
      _ubc="/usr/lib/cups/backend-available/${_ubf##*/}"; [[ "${_ubf##*/}" == mdns ]] && _ubc="/usr/lib/cups/backend-available/dnssd"
      cmp -s "$_ubf" "$_ubc" && ! not_owned "$_ubc" && continue
    fi
    in_list "$_ubf" "$div_all" && { finding INFO "$_ubf is the original of a diverted program (see above), so it stays."; continue; }
    finding CRITICAL "Unpackaged file in system dir: $_ubf (possible exploit/PoC/backdoor)"
    keep_by_readme "$_ubf" "${_ubf##*/}" && continue
    if ask_yes_no "Remove unpackaged file $_ubf (backed up first)?" destructive; then
      command -v chattr >/dev/null 2>&1 && chattr -ia "$_ubf" 2>/dev/null || true
      backup_file "$_ubf"
      rm -f "$_ubf" && finding FIXED "Removed unpackaged file $_ubf."
    fi
  done < <(comm -23 <({ find /usr/bin /usr/sbin /usr/lib -maxdepth 1 -type f; find /usr/lib/systemd /usr/lib/dbus-1.0 /usr/lib/openssh /usr/lib/apt /usr/lib/dpkg /usr/lib/polkit-1 /usr/lib/policykit-1 /usr/lib/cups /usr/lib/NetworkManager /usr/lib/udev /usr/lib/sudo /usr/libexec -xdev -maxdepth 3 -type f -perm /0111 ! -path '*/system-generators/*' ! -path '*/user-generators/*' ! -name '*.so*'; } 2>/dev/null | sort -u) "$OWNED_DB" 2>/dev/null || true)

  if command -v file >/dev/null 2>&1; then
    local _so _sotype
    for _so in /usr/lib/*.so; do
      [[ -f "$_so" && ! -L "$_so" ]] || continue
      _sotype="$(file -b "$_so" 2>/dev/null || true)"
      if [[ -n "$_sotype" && "$_sotype" != *ELF* ]]; then
        finding CRITICAL "Non-ELF shared library in /usr/lib: $_so ($_sotype)"
        if ask_yes_no "Remove suspicious non-ELF file $_so (backed up first)?" destructive; then
          command -v chattr >/dev/null 2>&1 && chattr -ia "$_so" 2>/dev/null || true
          backup_file "$_so"
          rm -f "$_so" && finding FIXED "Removed suspicious non-ELF file $_so."
        fi
      fi
    done
  fi

  # 8c. Suspicious top-level hidden files in /home/.* and hidden scripts in /home/*/.*
  local _hf
  for _hf in /home/.* /home/*/.*.py /home/*/.*.sh /home/*/.*.pl; do
    [[ -f "$_hf" ]] || continue
    case "${_hf##*/}" in .bashrc|.profile|.bash_logout|.bash_profile|.zshrc|.xsession*|.dmrc) continue ;; esac
    finding HIGH "Suspicious hidden file/script in /home: $_hf"
    if ask_yes_no "Remove hidden file/script $_hf (backed up first)?" destructive; then
      command -v chattr >/dev/null 2>&1 && chattr -ia "$_hf" 2>/dev/null || true
      backup_file "$_hf"
      rm -f "$_hf" && finding FIXED "Removed $_hf."
    fi
  done

  # 8d. Crontab entries referencing missing/non-standard binaries
  if [[ -f /etc/crontab ]]; then
    local _cbline _cbcmd _cbody=()
    mapfile -t _cbody < /etc/crontab
    for _cbline in "${_cbody[@]}"; do
      [[ -z "$_cbline" || "$_cbline" =~ ^[[:space:]]*(#|[A-Za-z_][A-Za-z0-9_]*=) ]] && continue
      _cbcmd="$(printf '%s' "$_cbline" | awk '{print $7}')"
      [[ -z "$_cbcmd" || "$_cbcmd" == "cd" || "$_cbcmd" == "test" || "$_cbcmd" == "[" ]] && continue
      if ! command -v "$_cbcmd" >/dev/null 2>&1 && [[ ! -x "$_cbcmd" ]]; then
        finding HIGH "Suspicious/broken /etc/crontab command '$_cbcmd': $_cbline"
        if ask_yes_no "Comment out suspicious /etc/crontab line?" destructive; then
          command -v chattr >/dev/null 2>&1 && chattr -ia /etc/crontab 2>/dev/null || true
          if comment_exact /etc/crontab "$_cbline"; then
            finding FIXED "Commented out suspicious /etc/crontab line."
          else
            finding WARN "Could not edit /etc/crontab (check lsattr)."
          fi
        fi
      fi
    done
  fi

  # 9. Desktop autostart entries
  local desk
  for desk in /etc/xdg/autostart/*.desktop /root/.config/autostart/*.desktop /home/*/.config/autostart/*.desktop; do
    [[ -f "$desk" ]] || continue
    if not_owned "$desk"; then
      finding WARN "Non-packaged autostart entry: $desk ($(grep -m1 '^Exec=' "$desk" 2>/dev/null || echo 'no Exec'))"
    fi
  done

  # 9b. Things that do not belong into a web folder
  local web_dirs=()
  mapfile -t web_dirs < <(web_roots)
  hits=""
  # Without any folder "find" would search the one this script was started from, for example the Desktop
  (( ${#web_dirs[@]} == 0 )) || hits="$(find "${web_dirs[@]}" -xdev \( -name .git -o -name .svn -o -iname '*.sql' -o -iname '*.bak' -o -iname '*.old' -o -iname '*.swp' -o -iname '*~' -o -iname 'phpinfo*.php' -o -iname 'info.php' -o -iname 'adminer*.php' \) -print 2>/dev/null | head -n 20 | xargs -d'\n')"
  [[ -n "$hits" ]] && finding WARN "Everybody can perhaps download this from the web server, look at it and move it away: $hits"
  while IFS= read -r desk; do
    [[ -f "$desk" ]] || continue
    case "${desk##*/}" in
      *.[bB][aA][kK]|*.old|*.OLD|*.swp|*~) ;;
      *.php) grep -qiE 'phpinfo[[:space:]]*\(' "$desk" && [[ "$(stat -c %s "$desk")" -lt 400 ]] || continue ;;
      *) continue ;;
    esac
    keep_by_readme "$desk" "${desk##*/}" && continue
    if ask_yes_no "Take $desk out of the web folder (a copy is kept in the backup)?" destructive; then
      backup_file "$desk"; rm -f -- "$desk" && finding FIXED "Removed $desk from the web folder."
    fi
  done < <((( ${#web_dirs[@]} == 0 )) || find "${web_dirs[@]}" -xdev -type f \( -iname '*.bak' -o -iname '*.old' -o -iname '*.swp' -o -name '*~' -o -iname 'phpinfo*.php' -o -iname 'info.php' \) -print 2>/dev/null | head -n 15)

  # 10. PHP webshells & exposed credential files in web folders
  local ws java_dirs=()
  mapfile -t java_dirs < <(ls -d /var/lib/tomcat*/webapps /opt/*tomcat*/webapps /usr/local/*tomcat*/webapps 2>/dev/null)
  while IFS= read -r ws; do
    [[ -n "$ws" ]] || continue
    finding CRITICAL "Possible webshell: $ws (it runs commands of visitors)"
    if ask_yes_no "Delete possible webshell $ws (backed up first)?" destructive; then
      backup_file "$ws"
      rm -f "$ws" && finding FIXED "Removed $ws."
    fi
  done < <(web_shells "${web_dirs[@]}" "${java_dirs[@]}" | head -n 20)
  if (( ${#web_dirs[@]} > 0 )); then
    # A page that only shows phpinfo(): a small file, not a program that contains such a page
    while IFS= read -r ws; do
      [[ -n "$ws" ]] || continue
      finding WARN "This web page shows the PHP configuration to everybody (phpinfo): $ws"
      if ask_yes_no "Delete $ws (backed up first)?" destructive; then
        backup_file "$ws"
        rm -f -- "$ws" && finding FIXED "Removed $ws."
      fi
    done < <(find "${web_dirs[@]}" -type f -name '*.php*' -size -1024c -exec grep -lE '\bphpinfo[[:space:]]*\(' {} + 2>/dev/null | head -n 20)
    local cf
    for cf in $(for ws in "${web_dirs[@]}" /var/www/html; do [[ "$ws" == *[[:space:]]* ]] || printf '%s\n' "$ws"/{info,passwords,creds,credentials}.txt; done | sort -u); do
      [[ -f "$cf" ]] || continue
      finding HIGH "Exposed sensitive text file in webroot: $cf"
      if ask_yes_no "Remove exposed file $cf (backed up first)?" destructive; then
        backup_file "$cf"
        rm -f "$cf" && finding FIXED "Removed $cf."
      fi
    done
  fi

  # 11. Hidden POSIX ACLs on /etc/shadow, /etc/passwd, /etc/sudoers (with setfacl -b)
  if command -v getfacl >/dev/null 2>&1; then
    local f
    for f in /etc/shadow /etc/passwd /etc/sudoers; do
      if grep -qE '^(user:[^:]+:|group:[^:]+:)' < <(getfacl -p "$f" 2>/dev/null); then
        finding HIGH "Extra POSIX ACL entries found on $f!"
        if command -v setfacl >/dev/null 2>&1 && ask_yes_no "Strip extra ACLs from $f (setfacl -b)?" destructive; then
          setfacl -b "$f" 2>/dev/null && finding FIXED "Stripped ACLs from $f."
        fi
      fi
    done
  fi

  # 12. Checksum-modified packaged binaries (dpkg --verify ^..5)
  local dv bad_pkgs=() dv_path dv_pkg
  while IFS= read -r dv; do
    [[ -n "$dv" ]] || continue
    finding WARN "Checksum-modified packaged file (dpkg -V): $dv"
    dv_path="$(printf '%s' "$dv" | awk '{print $NF}')"
    dv_pkg="$(dpkg -S "$dv_path" 2>/dev/null | head -n1 | cut -d: -f1 || true)"
    [[ -n "$dv_pkg" ]] && bad_pkgs+=("$dv_pkg")
  done < <(dpkg --verify 2>/dev/null | grep -E '^..5.* /(usr/)?(s?bin|lib|lib64|libexec)/' | head -n 20 || true)
  if (( ${#bad_pkgs[@]} > 0 )); then
    mapfile -t bad_pkgs < <(printf '%s\n' "${bad_pkgs[@]}" | sort -u)
    if ask_yes_no "Reinstall package(s) with modified binaries: ${bad_pkgs[*]}?" destructive; then
      local bp
      for bp in "${bad_pkgs[@]}"; do
        if reinstall_original "$bp"; then finding FIXED "Reinstalled: $bp (its programs are the original ones again)."
        else
          in_list "$bp" "$LATE_REINSTALL" || LATE_REINSTALL+=" $bp"
          finding WARN "Could not reinstall $bp yet ($REINSTALL_WHY). It is tried again at the end, after the updates."
        fi
      done
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 13: APT Trust, Daily Updates, dist-upgrade & Snap Refresh
# -----------------------------------------------------------------------------
has_suite() {
  # Usage: has_suite SUITE SOURCES_TEXT: any mirror counts, but "bookworm-updates" is not "bookworm"
  grep -qE "^[[:space:]]*(deb[[:space:]](.*[[:space:]])?[a-z+]+:[^[:space:]]*[[:space:]]+${1}/?[[:space:]]+([^[:space:]]+[[:space:]]+)*main|Suites:(.*[[:space:]])?${1}/?)([[:space:]]|\$)" <<< "$2"
}

source_parts() {
  # source_parts FILE: official Debian or Ubuntu sources without the part "main", as "N<TAB>new line". Nearly every package,
  # and most security updates, are in "main"
  awk '
    function whole(u, c) { if (u ~ /ubuntu\.com/) return "main restricted universe multiverse"; return "main " c }
    function flush() {
      if (cn && on && uri ~ /(ubuntu\.com\/ubuntu|debian\.org\/debian)/ && uri !~ /ports\.ubuntu|esm\.ubuntu/ && types ~ /(^| )deb( |$)/ && (" " comps " ") !~ / main /) print cn "\t" "Components: " whole(uri, comps)
      cn = 0; on = 1; uri = types = comps = ""
    }
    BEGIN { on = 1; two = ARGV[1] ~ /\.sources$/ }
    two && /^[ \t]*$/ { flush(); next }
    two && /^#/ { next }
    two { k = tolower($1); v = $0; sub(/^[^:]*:[ \t]*/, "", v)
      if (k == "types:") types = v; else if (k == "uris:") uri = v; else if (k == "enabled:" && tolower(v) ~ /^(no|false|0)/) on = 0
      else if (k == "components:") { comps = v; cn = NR }
      next }
    /^[ \t]*deb[ \t]/ {
      for (i = 2; i <= NF; i++) if ($i ~ /^[a-z+]+:\//) break
      if ($i !~ /(ubuntu\.com\/ubuntu|debian\.org\/debian)/ || i + 2 > NF) next
      head = $1; for (j = 2; j <= i + 1; j++) head = head " " $j
      c = ""; for (j = i + 2; j <= NF && $j !~ /^#/; j++) c = c (c == "" ? "" : " ") $j
      if ((" " c " ") !~ / main /) print NR "\t" head " " whole($i, c)
    }
    END { if (two) flush() }' "$1"
}

SOURCES_CHECKED=0
check_source_parts() {
  local f hits n new
  [[ "$SOURCES_CHECKED" -eq 0 ]] || return 0
  SOURCES_CHECKED=1
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [[ -f "$f" ]] || continue
    hits="$(source_parts "$f")"
    [[ -n "$hits" ]] || continue
    finding HIGH "The official package source in $f does not offer 'main', so most packages and updates are missing: $(while IFS=$'\t' read -r n new; do sed -n "${n}p" "$f"; done <<< "$hits" | sort -u | xargs -d'\n' | cut -c1-200)"
    if ask_yes_no "Offer all parts again ($(cut -f2- <<< "$hits" | head -n 1 | grep -oE 'main.*'))?"; then
      backup_file "$f"
      while IFS=$'\t' read -r n new; do N="$n" L="$new" awk 'NR == ENVIRON["N"] {print ENVIRON["L"]; next} {print}' "$f" > "$WORK_DIR/.src" && cat "$WORK_DIR/.src" > "$f" || EDIT_ERR=1; done <<< "$hits"
      rm -f "$WORK_DIR/.src"; APT_UPDATED=0
      finding FIXED "$f offers all parts again."
    fi
  done
}

timer_block() {
  # Drop-ins that move a daily timer to a day that is far away or never comes ("*-02-30"), or empty it
  local d next
  next="$(systemctl show "$1" -p TimersCalendar --value 2>/dev/null | grep -oE 'next_elapse=[^;}]+' | cut -d= -f2-)"
  for d in $(systemctl show "$1" -p DropInPaths --value 2>/dev/null); do
    grep -qE '^[[:space:]]*(OnCalendar|OnBoot|OnUnit|OnActive)' "$d" 2>/dev/null && not_owned "$d" || continue
    if [[ -z "${next// /}" || "$next" == *"n/a"* || "$next" == *"(null)"* ]] || (( $(date -d "${next% }" +%s 2>/dev/null || echo 9999999999) > $(date +%s) + 3 * 86400 )); then echo "$d"; fi
  done
}

periodic_state() {
  # What APT really uses, from all its files together: nothing if daily updates work, otherwise what is wrong
  local cfg v k t
  cfg="$(apt-config dump 2>/dev/null)"
  val() { sed -nE "s/^$1 \"(.*)\";$/\1/p" <<< "$cfg" | tail -n1; }
  v="$(val APT::Periodic::Enable)"
  [[ "$v" == 0 ]] && echo "APT::Periodic::Enable is 0"
  for k in Update-Package-Lists Unattended-Upgrade; do
    v="$(val "APT::Periodic::$k")"
    [[ "$v" =~ ^(1d?|always|[0-9]+[smh])$ && "$v" != 0* ]] || echo "$k is ${v:-not set}"
  done
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    for t in apt-daily.timer apt-daily-upgrade.timer; do
      unit_enabled "$t" || echo "$t is $(systemctl is-enabled "$t" 2>/dev/null | grep . || echo missing)"
      [[ -n "$(timer_block "$t")" ]] && echo "$t is not run every day because of $(timer_block "$t" | xargs)"
    done
  fi
  if ! pkg_installed unattended-upgrades; then
    echo "unattended-upgrades is not installed"
  elif ! grep -qE '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern):: "' <<< "$cfg"; then
    echo "unattended-upgrades has no package source it may use (Allowed-Origins/Origins-Pattern)"
  elif ! grep -qiE 'security|label=Debian[^"]*,?(archive|suite)=\*|:\*"|origin=\*' < <(grep -E '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern):: "' <<< "$cfg"); then
    echo "unattended-upgrades does not install security updates: no package source with -security (Allowed-Origins/Origins-Pattern)"
  fi
  if command -v mintupdate-automation >/dev/null 2>&1 && [[ ! -e /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled ]]; then
    echo "automatic upgrades are off in the Mint Update Manager"
  fi
}

upgrade_blacklist() { apt-config dump 2>/dev/null | sed -nE 's/^Unattended-Upgrade::Package-Blacklist(::)? "(.+)";$/\2/Ip' | tr '\n' ' '; }

blocking_pins() {
  # Entries of an APT preferences file that hide or freeze updates, as "N<TAB>text". Normal and not listed:
  # snapd (Mint), the paid Ubuntu ESM archives, and low priorities for another release or for backports
  awk -v RS= -v own="${OS_CODENAME:-none}|${UBUNTU_CODENAME:-none}" -v base="${UBUNTU_CODENAME:-$OS_CODENAME}" '
    { pkg = pin = pri = ""; n = split($0, l, "\n")
      for (i = 1; i <= n; i++) {
        v = l[i]; sub(/^[A-Za-z-]+:[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v)
        k = tolower(l[i])   # APT does not care about capital letters
        if (k ~ /^package:/) pkg = v; else if (k ~ /^pin:/) pin = v; else if (k ~ /^pin-priority:/) pri = v
      }
      if (pkg == "" || pri == "" || pkg == "snapd" || pin ~ /UbuntuESM/) next
      rel = ""
      if (match(pin, /[ ,](a|n)=[^, ]+/)) { rel = substr(pin, RSTART, RLENGTH); sub(/.*=/, "", rel) }
      if (rel != "" && (rel !~ ("^([*]|(old)?stable|" own ")") || rel ~ /backports|proposed/)) next
      # 1000 and more for the first release only: APT would even go back to it from a security update
      if (pri + 0 >= 1000 && rel == base && pin !~ /linuxmint/) { print NR "\t" "Package " pkg "; Pin " pin "; Pin-Priority " pri; next }
      if (pri + 0 < 100 || (pin ~ /^version/ && pin !~ /^version[ \t]*[*]$/)) print NR "\t" "Package " pkg "; Pin " pin "; Pin-Priority " pri }' "$1"
}

sec_updates() {
  banner "13. APT Sources, Daily Updates & Upgrades"

  check_source_parts
  # 1. Audit & repair official APT repositories (Debian/Ubuntu/Mint), pentest repos, and insecure flags
  local sf active_sources="" pentest_hit=""
  for sf in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [[ -f "$sf" ]] || continue
    if grep -qiE '(trusted=yes|allow-insecure=yes|Trusted:[[:space:]]*yes)' "$sf"; then
      finding HIGH "Insecure APT trust flag in $sf!"
      if ask_yes_no "Take the trust flag out of $sf? APT then checks the signature of this source like all others"; then
        backup_file "$sf"
        sed_i '/^[[:space:]]*(Trusted|Allow-Insecure):[[:space:]]*(yes|true|1)[[:space:]]*$/Id; /^[[:space:]]*deb/ { s/\b(trusted|allow-insecure)=yes[[:space:]]*//Ig; s/\[[[:space:]]*\][[:space:]]*// }' "$sf"
        finding FIXED "APT checks the signature of the source(s) in $sf again."
      fi
    fi
    if [[ "$sf" == *.sources ]]; then
      pentest_hit="$(grep -E '^[^#]*(kali\.org|kali\.download|parrotsec\.org|parrot\.sh|blackarch\.org)' "$sf" || true)"
    else
      pentest_hit="$(grep -E '^[[:space:]]*deb(-src)?[[:space:]].*(kali\.org|kali\.download|parrotsec\.org|parrot\.sh|blackarch\.org)' "$sf" || true)"
    fi
    if [[ -n "$pentest_hit" ]]; then
      finding CRITICAL "Unauthorized pentest APT repository in $sf!"
      if ask_yes_no "Comment out pentest APT repo line(s) in $sf?"; then
        backup_file "$sf"
        local apt_was_ok=0
        apt-get indextargets >/dev/null 2>&1 && apt_was_ok=1
        if [[ "$sf" == *.sources ]]; then
          # Comment out the whole entry: an entry without its URIs line breaks apt completely
          local _tmp_sf
          _tmp_sf="$(mktemp)"
          awk '
            function flush(  i) { for (i = 1; i <= n; i++) print (bad && buf[i] !~ /^#/ ? "# DISABLED-BY-CCP: " : "") buf[i]; n = 0; bad = 0 }
            /^[[:space:]]*$/ { flush(); print; next }
            { buf[++n] = $0; if ($0 !~ /^#/ && $0 ~ /(kali\.org|kali\.download|parrotsec\.org|parrot\.sh|blackarch\.org)/) bad = 1 }
            END { flush() }
          ' "$sf" > "$_tmp_sf" && cat "$_tmp_sf" > "$sf" || EDIT_ERR=1
          rm -f "$_tmp_sf"
        else
          sed_i '/^[[:space:]]*deb(-src)?[[:space:]].*(kali\.org|kali\.download|parrotsec\.org|parrot\.sh|blackarch\.org)/ s/^/# DISABLED-BY-CCP: /' "$sf"
        fi
        APT_UPDATED=0
        if apt-get indextargets >/dev/null 2>&1; then
          finding FIXED "Disabled unauthorized pentest APT repo(s) in $sf."
        elif (( apt_was_ok == 0 )); then
          finding WARN "Disabled pentest APT repo(s) in $sf, but apt already could not read its sources: run 'apt-get update' to see the error."
        else
          restore_backup "$sf"
          finding CRITICAL "apt could not read its sources after the edit, so $sf was restored: fix it by hand."
        fi
      fi
    fi
  done
  active_sources="$(grep -hE '^[[:space:]]*deb[[:space:]]' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null || true)"
  # In .sources files an entry counts only if it is switched on and offers packages, not only source code
  for sf in /etc/apt/sources.list.d/*.sources; do
    [[ -f "$sf" ]] || continue
    active_sources+=$'\n'"$(grep -v '^#' "$sf" | awk -v RS= '{l = tolower("\n" $0 "\n")} l !~ /\nenabled:[ \t]*(no|false|0|off|without|disable)[ \t]*\n/ && l ~ /\ntypes:[^\n]*deb([ \t]|\n)/' | grep -E '^(URIs:|Suites:)')"
    pentest_hit="$(grep -v '^#' "$sf" | awk -v RS= '{l = tolower("\n" $0 "\n")} l ~ /\nenabled:[ \t]*(no|false|0|off|without|disable)[ \t]*\n/' | grep -E '^Suites:' | cut -d: -f2- | xargs)"
    if [[ -n "$pentest_hit" ]]; then
      finding WARN "Package source(s) switched off with 'Enabled: no' in $sf: $pentest_hit"
      if ask_yes_no "Switch the official ones of them on again?"; then
        backup_file "$sf"
        local _tmp_en
        _tmp_en="$(mktemp)"
        CODES="${OS_CODENAME:-none}|${UBUNTU_CODENAME:-none}" awk '
          function flush(  i, off) {
            off = (host && suite)
            for (i = 1; i <= n; i++) if (!(off && tolower(buf[i]) ~ /^enabled:[ \t]*(no|false|0|off|without|disable)[ \t]*$/)) print buf[i]
            n = host = suite = 0
          }
          /^[[:space:]]*$/ { flush(); print; next }
          { buf[++n] = $0
            if (tolower($0) ~ /^uris:.*\.(debian\.org|ubuntu\.com|linuxmint\.com)/) host = 1
            if (tolower($0) ~ ("^suites:.*(" ENVIRON["CODES"] ")")) suite = 1 }
          END { flush() }' "$sf" > "$_tmp_en" 2>/dev/null
        if [[ -s "$_tmp_en" ]] && ! cmp -s "$_tmp_en" "$sf"; then
          cat "$_tmp_en" > "$sf" || EDIT_ERR=1
          APT_UPDATED=0
          active_sources+=$'\n'"$(grep -E '^(URIs:|Suites:)' "$sf")"
          finding FIXED "Switched the official source(s) in $sf on again."
        fi
        rm -f "$_tmp_en"
      fi
    fi
  done

  local src_hosts
  src_hosts="$(grep -oE '(https?|ftp)://[^/ ]+' <<< "$active_sources" | sed -E 's~.*//~~; s/.*@//; s/:[0-9]+$//' | sort -u | grep -vE '(^|\.)(ubuntu\.com|debian\.org|linuxmint\.com|launchpad\.net|launchpadcontent\.net|docker\.com|microsoft\.com|google\.com|mozilla\.org|postgresql\.org|mariadb\.org|mysql\.com|kernel\.org|nodesource\.com|gitlab\.com|github\.com|signal\.org|spotify\.com|virtualbox\.org|brave\.com|opera\.com)$' | xargs)"
  [[ -n "$src_hosts" ]] && finding WARN "Packages come from unusual hosts, check whether they are official mirrors: $src_hosts"

  if [[ -f /etc/os-release ]]; then
    local os_id="" os_codename="" ubuntu_codename="" has_cdrom=0
    os_id="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release 2>/dev/null | head -n1 || true)"
    os_codename="$(awk -F= '/^VERSION_CODENAME=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release 2>/dev/null | head -n1 || true)"
    ubuntu_codename="$(awk -F= '/^UBUNTU_CODENAME=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release 2>/dev/null | head -n1 || true)"
    grep -qE '^[[:space:]]*deb[[:space:]]+cdrom:' /etc/apt/sources.list 2>/dev/null && has_cdrom=1

    if [[ "$os_id" == "debian" && -n "$os_codename" ]]; then
      local comps="main non-free-firmware"   # what the Debian installer uses
      [[ "$os_codename" == "bullseye" || "$os_codename" == "buster" || "$os_codename" == "stretch" ]] && comps="main"
      local missing_repos=() missing_desc=()
      if [[ "$os_codename" == "buster" || "$os_codename" == "stretch" ]]; then
        if ! grep -qE "archive\.debian\.org/debian[[:space:]]+${os_codename}[[:space:]]" <<< "$active_sources"; then
          missing_repos+=("deb http://archive.debian.org/debian ${os_codename} ${comps}")
          missing_desc+=("${os_codename} (archive)")
        fi
        if ! grep -qE "archive\.debian\.org/debian-security.*${os_codename}/updates" <<< "$active_sources"; then
          missing_repos+=("deb http://archive.debian.org/debian-security ${os_codename}/updates ${comps}")
          missing_desc+=("${os_codename}/updates (archive security)")
        fi
      else
        if ! has_suite "$os_codename" "$active_sources"; then
          missing_repos+=("deb http://deb.debian.org/debian ${os_codename} ${comps}")
          missing_desc+=("${os_codename}")
        fi
        if ! has_suite "${os_codename}-updates" "$active_sources"; then
          missing_repos+=("deb http://deb.debian.org/debian ${os_codename}-updates ${comps}")
          missing_desc+=("${os_codename}-updates")
        fi
        if ! has_suite "${os_codename}-security" "$active_sources"; then
          missing_repos+=("deb http://security.debian.org/debian-security ${os_codename}-security ${comps}")
          missing_desc+=("${os_codename}-security")
        fi
      fi
      if (( ${#missing_repos[@]} > 0 || has_cdrom == 1 )); then
        finding HIGH "Missing official Debian ${os_codename} APT repo(s): ${missing_desc[*]:-cdrom active}"
        if ask_yes_no "Repair /etc/apt/sources.list with official Debian ${os_codename} repos?"; then
          record_created_file /etc/apt/sources.list   # backs it up if it exists
          if [[ $has_cdrom -eq 1 ]]; then
            sed_i 's|^[[:space:]]*(deb[[:space:]]+cdrom:.*)|# DISABLED-BY-CCP: \1|' /etc/apt/sources.list
          fi
          local rline
          end_line /etc/apt/sources.list
          for rline in "${missing_repos[@]}"; do
            printf '%s\n' "$rline" >> /etc/apt/sources.list || EDIT_ERR=1
          done
          APT_UPDATED=0
          finding FIXED "Repaired /etc/apt/sources.list with official Debian ${os_codename} repos."
        fi
      fi
    elif [[ "$os_id" == "ubuntu" || "$os_id" == "linuxmint" ]]; then
      local ucode="${ubuntu_codename:-$os_codename}"
      if [[ -n "$ucode" ]]; then
        local u_missing=() u_desc=()
        if ! has_suite "${ucode}-updates" "$active_sources"; then
          u_missing+=("deb http://archive.ubuntu.com/ubuntu ${ucode}-updates main restricted universe multiverse")
          u_desc+=("${ucode}-updates")
        fi
        if ! has_suite "${ucode}-security" "$active_sources"; then
          u_missing+=("deb http://security.ubuntu.com/ubuntu ${ucode}-security main restricted universe multiverse")
          u_desc+=("${ucode}-security")
        fi
        if (( ${#u_missing[@]} > 0 || has_cdrom == 1 )); then
          finding HIGH "Missing official Ubuntu ${ucode} APT repo(s): ${u_desc[*]:-cdrom active}"
          if ask_yes_no "Add missing official Ubuntu ${ucode} updates/security repos to /etc/apt/sources.list?"; then
            record_created_file /etc/apt/sources.list   # backs it up if it exists
            if [[ $has_cdrom -eq 1 ]]; then
              sed_i 's|^[[:space:]]*(deb[[:space:]]+cdrom:.*)|# DISABLED-BY-CCP: \1|' /etc/apt/sources.list
            fi
            local rline
            end_line /etc/apt/sources.list
            for rline in "${u_missing[@]}"; do
              printf '%s\n' "$rline" >> /etc/apt/sources.list || EDIT_ERR=1
            done
            APT_UPDATED=0
            finding FIXED "Added missing official Ubuntu ${ucode} repos to /etc/apt/sources.list."
          fi
        fi
      fi
      if [[ "$os_id" == "linuxmint" ]] && ! grep -qi 'packages\.linuxmint\.com' <<< "$active_sources"; then
        finding WARN "Linux Mint repository (packages.linuxmint.com) not detected in APT sources — check Software Sources!"
      fi
    fi
  fi

  # 2. Comment out AllowUnauthenticated / AllowInsecureRepositories in apt.conf*
  local ac held
  for ac in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [[ -f "$ac" ]] || continue
    # APT also takes yes, on, with and enable as "true"
    local ac_bad='(AllowUnauthenticated|AllowInsecureRepositories|AllowWeakRepositories|AllowDowngradeToInsecureRepositories)"?[[:space:]]+"?(true|1|yes|on|with|enable)\b|(Verify-Peer|Verify-Host|Check-Valid-Until)"?[[:space:]]+"?(false|0|no|off|without|disable)\b'
    pf="$(grep -E '^[[:space:]]*[^/#[:space:]].*[Pp]roxy' "$ac" | grep -viE 'proxy[a-z-]*"?[[:space:]]+"(DIRECT|false)?"' | xargs -d'\n')"
    if [[ -n "$pf" ]]; then
      finding WARN "APT gets its packages through a proxy ($ac): $pf"
      if ask_yes_no "Comment out this proxy (n if your network or README needs it)?" destructive; then
        backup_file "$ac"
        sed_i '/^[[:space:]]*[^/#[:space:]].*[Pp]roxy/ s/^/\/\/ DISABLED-BY-CCP: /' "$ac"
        if apt-config dump >/dev/null 2>&1; then finding FIXED "APT loads its packages directly."; else restore_backup "$ac"; finding WARN "Could not change $ac: edit it by hand."; fi
      fi
    fi
    if grep -qiE "$ac_bad" < <(grep -E '^[[:space:]]*[^/#]' "$ac"); then
      finding CRITICAL "Insecure APT config in $ac: $(grep -E '^[[:space:]]*[^/#]' "$ac" | grep -iE "$ac_bad" | xargs -d'\n')"
      if ask_yes_no "Comment out insecure APT flags in $ac?"; then
        backup_file "$ac"
        sed_i "\\~$ac_bad~I s~^~// DISABLED-BY-CCP: ~" "$ac"
        if apt-config dump >/dev/null 2>&1; then finding FIXED "Disabled insecure APT flags in $ac."; else restore_backup "$ac"; finding WARN "Could not change $ac: edit it by hand."; fi
      fi
    fi
  done

  # Keys that belong to no package: whoever has them can sign packages for this computer
  held=""
  for ac in /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d/*; do [[ -f "$ac" ]] && not_owned "$ac" && held+=" $ac"; done
  [[ -n "$held" ]] && finding WARN "APT trusts key files that belong to no package, check whose they are ('gpg --show-keys FILE'):$held"

  # 3. Held packages
  held="$(apt-mark showhold 2>/dev/null | tr '\n' ' ' | xargs 2>/dev/null || true)"
  if [[ -n "$held" ]]; then
    finding WARN "APT packages are held (frozen from updates): $held"
    # A README can ask for an old version
    local hp hold_ask=""
    for hp in $held; do
      readme_about "$hp" "$(pkg_stem "$hp")"
      if [[ -n "$README_SAYS" ]]; then finding WARN "The README mentions '$hp', check whether it wants to keep a version: $README_SAYS"; hold_ask=destructive; fi
    done
    if ask_yes_no "Unhold these packages (apt-mark unhold)?" "$hold_ask"; then
      if apt-mark unhold $held >/dev/null 2>&1; then
        for hp in $held; do printf 'HOLD\t%s\t-\t-\t-\n' "$hp" >> "$MANIFEST"; done
        finding FIXED "Unheld: $held"
      fi
    fi
  fi

  # 4. Daily automatic updates (20auto-upgrades, 10periodic, 50unattended-upgrades, Mint)
  local per_state per_black pf tmp timers_start=()
  per_state="$(periodic_state)"
  if grep -qE ' (0|masked|disabled)$|no package source' <<< "$per_state"; then
    finding HIGH "Automatic updates are switched off: $(tr '\n' ';' <<< "$per_state")"
  elif [[ -n "$per_state" ]]; then
    finding WARN "Automatic updates are not set up: $(tr '\n' ';' <<< "$per_state")"
  fi
  per_black="$(upgrade_blacklist)"
  if [[ -n "$per_black" ]]; then
    finding HIGH "These packages are kept out of automatic upgrades (Unattended-Upgrade::Package-Blacklist): $per_black"
    tmp=""
    for pf in $(tr -c 'A-Za-z0-9+.-' ' ' <<< "$per_black"); do
      readme_about "$pf" "$(pkg_stem "$pf")"
      [[ -n "$README_SAYS" ]] && { finding WARN "The README mentions '$pf', check whether it wants to keep a version: $README_SAYS"; tmp=destructive; }
    done
    if ask_yes_no "Let automatic upgrades update these packages again (n if your README wants to keep a version)?" "$tmp"; then
      for pf in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
        [[ -f "$pf" ]] && grep -qi 'Package-Blacklist' "$pf" || continue
        backup_file "$pf"
        tmp="$(mktemp)"
        perl -0777 -pe '
          s{^([ \t]*(?:Unattended-Upgrade::)?Package-Blacklist\s*\{)(.*?)(\}\s*;)}{
            my ($a, $m, $z) = ($1, $2, $3);
            $m = join "\n", map { m{^\s*(?://|\#)} ? $_ : s/"[^"]*"\s*;?//gr } split /\n/, $m, -1;
            "$a$m$z" }gmsei;
          s{^([ \t]*(?:Unattended-Upgrade::)?Package-Blacklist\s*(?:::)?\s*")}{// DISABLED-BY-CCP: $1}gmi;' "$pf" > "$tmp" && cat "$tmp" > "$pf" || EDIT_ERR=1
        rm -f "$tmp"
        apt-config dump >/dev/null 2>&1 || { restore_backup "$pf"; EDIT_ERR=1; }
      done
      per_black="$(upgrade_blacklist)"
      if [[ -z "$per_black" ]]; then finding FIXED "No package is kept out of automatic upgrades any more."
      else finding WARN "Still kept out of automatic upgrades, edit /etc/apt/apt.conf.d by hand: $per_black"; fi
    fi
  fi
  # A low priority hides packages from every upgrade, a version pin freezes them
  local pin_no pin_text
  for pf in /etc/apt/preferences /etc/apt/preferences.d/*; do
    [[ -f "$pf" ]] && ! is_stock_file "$pf" || continue
    while IFS=$'\t' read -r pin_no pin_text <&4; do
      [[ -n "$pin_no" ]] || continue
      finding HIGH "APT is told never to install or update: $pin_text ($pf)"
      if ask_yes_no "$([[ "$(grep -ci '^Package:' "$pf")" -le 1 ]] && echo "Remove $pf" || echo "Remove this entry from $pf") (backed up first)?" destructive; then
        backup_file "$pf"
        tmp="$(mktemp)"
        awk -v RS= -v ORS='\n\n' -v no="$pin_no" 'NR != no' "$pf" > "$tmp" && cat "$tmp" > "$pf" || EDIT_ERR=1
        rm -f "$tmp"
        grep -qi '^Package:' "$pf" || rm -f -- "$pf"
        finding FIXED "Removed from $pf: $pin_text"
      fi
    done 4< <(blocking_pins "$pf" | sort -t$'\t' -k1,1nr)
  done
  # The Mint Update Manager has a list of its own
  if [[ -s /etc/mintupdate.blacklist ]]; then
    finding HIGH "The Mint Update Manager ignores updates for: $(xargs < /etc/mintupdate.blacklist)"
    tmp=""
    for pf in $(tr -c 'A-Za-z0-9+.-' ' ' < /etc/mintupdate.blacklist); do
      readme_about "$pf" "$(pkg_stem "$pf")"
      [[ -n "$README_SAYS" ]] && { finding WARN "The README mentions '$pf', check whether it wants to keep a version: $README_SAYS"; tmp=destructive; }
    done
    if ask_yes_no "Empty /etc/mintupdate.blacklist (n if your README wants to keep a version)?" "$tmp"; then
      backup_file /etc/mintupdate.blacklist
      : > /etc/mintupdate.blacklist && finding FIXED "The Update Manager offers all updates."
    fi
  fi
  # Units of the daily updates that were changed by a drop-in or a copy in /etc
  local ud
  for pf in apt-daily.timer apt-daily.service apt-daily-upgrade.timer apt-daily-upgrade.service unattended-upgrades.service; do
    for ud in /etc/systemd/system/"$pf" {/etc,/run,/usr/local/lib,/usr/lib}/systemd/system/"$pf".d/*.conf; do
      [[ -f "$ud" && ! -L "$ud" ]] && not_owned "$ud" || continue
      finding HIGH "$ud changes how or when automatic updates run: $(grep -vE '^[[:space:]]*(#|;|$)' "$ud" | head -n 12 | tr '\n' ' ')"
      if ask_yes_no "Remove $ud (backed up first; n if your README asks for it)?" destructive; then
        backup_file "$ud"
        rm -f -- "$ud" && finding FIXED "Removed $ud."
        [[ $HAS_SYSTEMD -eq 1 ]] && systemctl daemon-reload >/dev/null 2>&1
      fi
    done
  done
  if [[ -z "$per_state" ]]; then
    finding INFO "Daily automatic updates are already on."
  elif ask_yes_no "Configure daily automatic update checks (20auto-upgrades, 10periodic, 50unattended-upgrades)?"; then
    ensure_pkg unattended-upgrades || true
    EDIT_ERR=0
    local conf="/etc/apt/apt.conf.d/20auto-upgrades"
    [[ -f "$conf" ]] && backup_file "$conf" || record_created_file "$conf"
    cat > "$conf" <<'EOF' || EDIT_ERR=1
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF
    local pconf="/etc/apt/apt.conf.d/10periodic"
    [[ -f "$pconf" ]] && backup_file "$pconf" || record_created_file "$pconf"
    cat > "$pconf" <<'EOF' || EDIT_ERR=1
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF
    if [[ -f /etc/apt/apt.conf.d/50unattended-upgrades ]]; then
      backup_file /etc/apt/apt.conf.d/50unattended-upgrades
      sed_i 's|^[[:space:]]*Unattended-Upgrade::Automatic-Reboot[[:space:]]+"true";|Unattended-Upgrade::Automatic-Reboot "false";|' /etc/apt/apt.conf.d/50unattended-upgrades
    fi
    # Another file, read later, can switch it off again
    for pf in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
      [[ -f "$pf" && "$pf" != "$conf" && "$pf" != "$pconf" ]] || continue
      per_black="$(grep -nE '^[[:space:]]*APT::Periodic::(Enable|Update-Package-Lists|Unattended-Upgrade)[[:space:]]' "$pf")"
      [[ -n "$per_black" ]] && { comment_hits "$pf" "$per_black" || EDIT_ERR=1; }
    done
    if grep -qE 'no package source' < <(periodic_state); then
      local uconf="/etc/apt/apt.conf.d/99ccp-security-updates"
      record_created_file "$uconf"
      if [[ "$OS_ID" == debian ]]; then
        printf 'Unattended-Upgrade::Origins-Pattern {\n  "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";\n};\n' > "$uconf" || EDIT_ERR=1
      else
        printf 'Unattended-Upgrade::Allowed-Origins {\n  "Ubuntu:%s-security";\n};\n' "${UBUNTU_CODENAME:-$OS_CODENAME}" > "$uconf" || EDIT_ERR=1
      fi
    fi
    if [[ $HAS_SYSTEMD -eq 1 ]]; then
      for pf in $(timer_block apt-daily.timer; timer_block apt-daily-upgrade.timer); do
        [[ -f "$pf" ]] || continue
        backup_file "$pf"; rm -f -- "$pf" && finding FIXED "Removed $pf, which kept the daily updates from running."
      done
      try systemctl daemon-reload
      for pf in apt-daily.timer apt-daily-upgrade.timer; do
        unit_enabled "$pf" && continue
        systemctl unmask "$pf" >/dev/null 2>&1
        try systemctl enable "$pf"
        timers_start+=("$pf")   # started at the end: they would lock APT for the upgrade below
      done
    fi
    if [[ $IS_MINT -eq 1 ]] && command -v mintupdate-automation >/dev/null 2>&1; then
      if mintupdate-automation upgrade enable >/dev/null 2>&1; then
        finding INFO "Enabled automatic upgrades in the Linux Mint Update Manager."
      else
        finding WARN "Could not enable automatic upgrades in the Linux Mint Update Manager: turn them on in its settings."
      fi
    fi
    per_state="$(periodic_state)"
    if [[ -z "$per_state" ]]; then
      finding FIXED "Configured daily automatic updates."
    else
      finding WARN "Daily updates are configured, but this is still missing: $(tr '\n' ';' <<< "$per_state")"
    fi
  fi

  # 5. Count pending updates, highlight critical apps, & run dist-upgrade + snap refresh
  if [[ "$MODE" == "audit" ]]; then
    local pend
    pend="$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep -c '^Inst ' || true)"
    pend="${pend:-0}"
    finding INFO "Pending APT upgrades (simulated dist-upgrade): $pend"
  else
    apt_update_once
    local crit_up
    crit_up="$(apt list --upgradable 2>/dev/null | grep -E '^(chromium|chromium-browser|firefox|firefox-esr|openssh-server|openssl|sudo|linux-image)' | cut -d/ -f1 | tr '\n' ' ' | xargs 2>/dev/null || true)"
    [[ -n "$crit_up" ]] && finding HIGH "Critical packages with updates available: $crit_up"
    if ask_yes_no "Run apt-get dist-upgrade and snap refresh now?"; then
      APT_PATIENCE=$((APT_PATIENCE + 480))
      if apt_free; then install_updates
      else
        LATE_UPGRADE=1
        finding WARN "The updates cannot run yet. They are tried again at the end of this run."
      fi
    fi
  fi

  (( ${#timers_start[@]} > 0 )) && systemctl start "${timers_start[@]}" >/dev/null 2>&1

  if [[ -f /var/run/reboot-required ]]; then
    REBOOT_NEEDED=1
    finding WARN "A system reboot is required (/var/run/reboot-required exists)."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 14: AppArmor
# -----------------------------------------------------------------------------
check_start_options() {
  # Start options that switch protection off, also in the files of /etc/default/grub.d
  local gf gopts='(apparmor=0|audit=0|selinux=0|mitigations=off|nokaslr|nopti|pti=off|spectre_v2=off|nospectre_v[12]|nosmep|nosmap|init=/bin/[a-z]+)'
  gopts="$(grep -lsE "^[^#]*[\"' =]$gopts([\"' ]|\$)" /etc/default/grub /etc/default/grub.d/*.cfg /etc/grub.d/40_custom | xargs)|$gopts"
  if [[ -n "${gopts%%|*}" ]]; then
    finding HIGH "Start options switch protection off: $(grep -hoE "${gopts#*|}" ${gopts%%|*} | sort -u | xargs) (in ${gopts%%|*})"
    if ask_yes_no "Remove them and write the start menu again (update-grub)?"; then
      for gf in ${gopts%%|*}; do
        backup_file "$gf"
        sed_i "/^[[:space:]]*#/! s~[[:space:]]*\\b${gopts#*|}([\"' ]|\$)~\\2~g; s~[[:space:]]+([\"'][[:space:]]*)\$~\\1~" "$gf"
      done
      if update-grub >/dev/null 2>&1; then
        if grep -qsE "${gopts#*|}" /boot/grub/grub.cfg; then finding WARN "They are still in /boot/grub/grub.cfg: look in /etc/grub.d."; else finding FIXED "Removed the start options (they are gone after a restart)."; fi
      else
        finding WARN "The files are changed, but update-grub did not work: run it by hand."
      fi
      REBOOT_NEEDED=1
    fi
  fi
}

sec_apparmor() {
  banner "14. AppArmor"
  check_start_options
  if ! pkg_installed apparmor; then
    finding WARN "AppArmor package is not installed."
    if ask_yes_no "Install AppArmor?" && ensure_pkg apparmor; then
      finding FIXED "Installed AppArmor."
    else
      return 0
    fi
  fi

  if [[ -f /sys/module/apparmor/parameters/enabled ]] && [[ "$(cat /sys/module/apparmor/parameters/enabled)" != "Y" ]]; then
    finding HIGH "AppArmor is disabled in the kernel!"
    if [[ -f /etc/default/grub ]] && ask_yes_no "Re-enable AppArmor in /etc/default/grub and run update-grub?"; then
      backup_file /etc/default/grub
      sed_i 's/apparmor=0//g; s/security=[a-z]+//g' /etc/default/grub
      update-grub >/dev/null 2>&1 || true
      REBOOT_NEEDED=1
      finding FIXED "Removed apparmor=0 from GRUB (reboot required)."
    fi
  fi

  if unit_exists apparmor && ! unit_enabled apparmor; then
    if ask_yes_no "Enable and start AppArmor?"; then
      systemctl enable --now apparmor 2>/dev/null
      if unit_active apparmor; then finding FIXED "Enabled AppArmor."; else finding WARN "AppArmor is enabled but does not run now: look again after a reboot."; fi
    fi
  elif unit_enabled apparmor; then
    finding INFO "AppArmor service is enabled/active."
  elif [[ $HAS_SYSTEMD -eq 1 ]]; then
    finding WARN "The AppArmor package is installed, but it has no service."
  fi

  # Re-enable disabled AppArmor profiles in /etc/apparmor.d/disable/
  if [[ -d /etc/apparmor.d/disable ]]; then
    local dis_links=() dl base
    for dl in /etc/apparmor.d/disable/*; do
      [[ -L "$dl" || -f "$dl" ]] || continue
      base="$(basename "$dl")"
      # Ubuntu and Mint ship these two disabled themselves
      [[ "$base" == "usr.sbin.rsyslogd" || "$base" == "usr.bin.firefox" ]] && continue
      [[ -f "/etc/apparmor.d/$base" ]] && dis_links+=("$dl")
    done
    if (( ${#dis_links[@]} > 0 )); then
      finding WARN "${#dis_links[@]} disabled AppArmor profile(s) in /etc/apparmor.d/disable/: ${dis_links[*]}"
      if ask_yes_no "Re-enable and enforce disabled AppArmor profile(s)?"; then
        for dl in "${dis_links[@]}"; do
          base="$(basename "$dl")"
          [[ -L "$dl" ]] && printf 'LINK\t%s\t%s\t-\t-\n' "$dl" "$(readlink "$dl")" >> "$MANIFEST"
          rm -f "$dl"
          if command -v apparmor_parser >/dev/null 2>&1; then
            try apparmor_parser -r "/etc/apparmor.d/$base"
          fi
          if command -v aa-enforce >/dev/null 2>&1; then
            aa-enforce "/etc/apparmor.d/$base" >/dev/null 2>&1 || true
          fi
        done
        finding FIXED "Re-enabled AppArmor profile(s): ${dis_links[*]}"
      fi
    fi
  fi

  # Enforce complain-mode profiles
  if command -v aa-status >/dev/null 2>&1; then
    local comp=()
    while IFS= read -r p; do
      [[ -n "$p" ]] && comp+=("$p")
    done < <(aa-status 2>/dev/null | awk '/profiles are in complain mode/{f=1;next} /^[0-9]+ (profiles|processes) /{f=0} f && NF{print $1}' || true)
    if (( ${#comp[@]} > 0 )); then
      finding WARN "${#comp[@]} AppArmor profile(s) in complain mode: ${comp[*]}"
      if ask_yes_no "Set complain-mode profile(s) to enforce (aa-enforce)?"; then
        ensure_pkg apparmor-utils || true
        if command -v aa-enforce >/dev/null 2>&1; then
          backup_file /etc/apparmor.d   # aa-enforce writes into the profiles
          for p in "${comp[@]}"; do aa-enforce "$p" >/dev/null 2>&1 || true; done
          local comp_left
          comp_left="$(aa-status 2>/dev/null | awk '/profiles are in complain mode/{f=1;next} /^[0-9]+ (profiles|processes) /{f=0} f && NF{print $1}' | tr '\n' ' ')"
          if [[ -z "$comp_left" ]]; then
            finding FIXED "Enforced AppArmor profiles: ${comp[*]}"
          else
            finding WARN "Still in complain mode: $comp_left(run aa-enforce on the matching file in /etc/apparmor.d)."
          fi
        fi
      fi
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 15: Logging, rsyslog, auditd Rules & /var/log Permissions
# -----------------------------------------------------------------------------
sec_logging() {
  banner "15. Logging, rsyslog, auditd Rules & /var/log Permissions"

  # rsyslog
  if ! pkg_installed rsyslog || ! unit_active rsyslog || ! unit_enabled rsyslog; then
    finding WARN "rsyslog is not installed/enabled/running."
    if ask_yes_no "Install, enable, and start rsyslog?"; then
      ensure_pkg rsyslog || true
      systemctl enable --now rsyslog 2>/dev/null && started_ok rsyslog && finding FIXED "Enabled and started rsyslog."
    fi
  else
    finding INFO "rsyslog is enabled and active."
  fi
  log_loop
  # The service can run and still write nothing about logins
  local log_hits jf rsf
  for rsf in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
    [[ -f "$rsf" ]] && ! is_stock_file "$rsf" || continue
    log_hits="$(grep -nE '^[^#]*(sshd|sudo|\bsu\b|auth|login|pam|useradd|systemd-logind|audit|\$?syslogfacility[a-z-]*[[:space:]]*(==|<=|>=|contains)[[:space:]]*["'"'"']?(4|10|13)\b)[^#]*([[:space:]](stop|discard)[[:space:]]*(\}|#.*)?$|[[:space:]]~[[:space:]]*(#.*)?$)' "$rsf")"
    [[ -n "$log_hits" ]] || continue
    finding HIGH "rsyslog throws messages about logins or admin rights away ($rsf): $(cut -d: -f2- <<< "$log_hits" | head -n 3 | xargs -d'\n')"
    if ask_yes_no "Comment out these line(s) in $rsf?"; then
      comment_hits "$rsf" "$log_hits" || EDIT_ERR=1
      restart_or_rollback rsyslog "$rsf" && finding FIXED "These messages are written again."
    fi
  done
  if [[ -f /etc/rsyslog.d/50-default.conf || -f /etc/rsyslog.conf ]] && ! grep -qE '(^|[;,])[[:space:]]*(auth|authpriv)(,[a-z]+)*\.(\*|debug|info|notice)|^[[:space:]]*\*\.(\*|debug|info)[[:space:]]' < <(grep -hsE '^[[:space:]]*[^#[:space:]]' /etc/rsyslog.conf /etc/rsyslog.d/*.conf | grep -E '/var/log/'); then
    finding HIGH "rsyslog does not write logins to a file (no active line with auth,authpriv)."
    if ask_yes_no "Write them to /var/log/auth.log again?"; then
      record_created_file /etc/rsyslog.d/10-ccp-auth.conf
      printf 'auth,authpriv.*\t\t\t/var/log/auth.log\n' > /etc/rsyslog.d/10-ccp-auth.conf || EDIT_ERR=1
      restart_or_rollback rsyslog && finding FIXED "Logins are written to /var/log/auth.log."
    fi
  fi
  log_hits="$(grep -HnsE '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*none' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf /usr/lib/systemd/journald.conf.d/*.conf /run/systemd/journald.conf.d/*.conf)"
  if [[ -n "$log_hits" ]]; then
    finding HIGH "The system journal keeps nothing (Storage=none): $log_hits"
    if ask_yes_no "Let the journal store its messages again?"; then
      while IFS= read -r jf; do comment_hits "$jf" "$(grep -nE '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*none' "$jf")" || EDIT_ERR=1; done <<< "$(cut -d: -f1 <<< "$log_hits" | sort -u)"
      restart_or_rollback systemd-journald && finding FIXED "The journal stores its messages."
    fi
  fi

  # auditd + comprehensive CyberPatriot audit rules
  if ! pkg_installed auditd || ! unit_active auditd; then
    finding WARN "auditd is not installed/running."
    if ask_yes_no "Install, enable, and configure auditd rules?"; then
      ensure_pkg auditd || true
      systemctl enable --now auditd 2>/dev/null || true
    fi
  fi

  if pkg_installed auditd && unit_active auditd && ! unit_enabled auditd; then
    finding WARN "auditd runs now, but does not start at boot."
    if ask_yes_no "Start auditd at boot?"; then
      record_unit auditd.service
      try systemctl enable auditd
      finding FIXED "auditd starts at boot."
    fi
  fi
  log_hits="$(grep -HnsE '^[[:space:]]*-e[[:space:]]*0' /etc/audit/audit.rules /etc/audit/rules.d/*.rules)"
  if [[ -n "$log_hits" ]]; then
    finding HIGH "A rule switches auditing off (-e 0): $log_hits"
    if ask_yes_no "Comment out this rule?"; then
      while IFS= read -r jf; do comment_hits "$jf" "$(grep -nE '^[[:space:]]*-e[[:space:]]*0' "$jf")" || EDIT_ERR=1; done <<< "$(cut -d: -f1 <<< "$log_hits" | sort -u)"
      auditctl -e 1 >/dev/null 2>&1
      finding FIXED "Auditing is not switched off any more."
    fi
  fi

  if pkg_installed auditd && [[ ! -f /etc/audit/rules.d/50-cyberpatriot.rules ]]; then
    if ask_yes_no "Write CyberPatriot audit rules (/etc/audit/rules.d/50-cyberpatriot.rules) and reload auditd?"; then
      make_dirs /etc/audit/rules.d
      local rf="/etc/audit/rules.d/50-cyberpatriot.rules"
      record_created_file "$rf"
      : > "$rf"
      local p bin arch
      for p in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/security/opasswd; do
        [[ -e "$p" ]] && printf -- '-w %s -p wa -k identity\n' "$p" >> "$rf"
      done
      for p in /etc/sudoers /etc/sudoers.d; do
        [[ -e "$p" ]] && printf -- '-w %s -p wa -k sudoers\n' "$p" >> "$rf"
      done
      for p in /etc/ssh/sshd_config /etc/pam.d; do
        [[ -e "$p" ]] && printf -- '-w %s -p wa -k auth_config\n' "$p" >> "$rf"
      done
      for p in /etc/crontab /etc/cron.d /var/spool/cron; do
        [[ -e "$p" ]] && printf -- '-w %s -p wa -k cron\n' "$p" >> "$rf"
      done
      for p in /etc/hosts /etc/hostname; do
        [[ -e "$p" ]] && printf -- '-w %s -p wa -k network\n' "$p" >> "$rf"
      done
      for p in /var/log/lastlog /var/log/faillog /var/log/wtmp /var/log/btmp; do
        [[ -e "$p" ]] && printf -- '-w %s -p wa -k logins\n' "$p" >> "$rf"
      done
      for p in sudo su passwd useradd usermod; do
        bin="$(command -v "$p" 2>/dev/null || true)"
        [[ -n "$bin" ]] && printf -- '-w %s -p x -k privileged\n' "$(readlink -f "$bin")" >> "$rf"
      done
      for p in insmod rmmod modprobe; do
        bin="$(command -v "$p" 2>/dev/null || true)"
        [[ -n "$bin" ]] && printf -- '-w %s -p x -k modules\n' "$(readlink -f "$bin")" >> "$rf"
      done
      arch="$(uname -m)"
      if [[ "$arch" == "x86_64" || "$arch" == "aarch64" ]]; then
        printf -- '-a always,exit -F arch=b64 -S init_module -S delete_module -k modules\n' >> "$rf"
        printf -- '-a always,exit -F arch=b64 -S adjtimex -S settimeofday -S clock_settime -k time-change\n' >> "$rf"
      fi
      if command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1; then
        finding FIXED "Wrote and loaded $rf."
      else
        finding WARN "Wrote $rf, but it could not be loaded now: run 'augenrules --load' or reboot."
      fi
    fi
  fi

  # The clock: without the right time, logs and certificates are worth little
  if [[ $HAS_SYSTEMD -eq 1 ]] && ! unit_active chrony && ! unit_active chronyd && ! unit_active ntp && ! unit_active ntpsec && ! unit_active systemd-timesyncd; then
    finding WARN "Nothing keeps the clock right (no time service runs)."
    if unit_exists systemd-timesyncd.service && ask_yes_no "Start systemd-timesyncd?"; then
      record_unit systemd-timesyncd.service
      systemctl unmask systemd-timesyncd.service >/dev/null 2>&1
      try systemctl enable --now systemd-timesyncd.service
      finding FIXED "The clock is set over the network."
    fi
  fi

  # World-writable /var/log files
  local wwlogs=() lf
  while IFS= read -r -d '' lf; do
    [[ -n "$lf" ]] && wwlogs+=("$lf")
  done < <(find /var/log -xdev -type f -perm -o+w -print0 2>/dev/null || true)
  if (( ${#wwlogs[@]} > 0 )); then
    finding HIGH "${#wwlogs[@]} world-writable log file(s) in /var/log!"
    if ask_yes_no "Fix world-writable permissions (chmod o-w) on ${#wwlogs[@]} log file(s)?"; then
      for lf in "${wwlogs[@]}"; do record_mode "$lf"; done
      chmod o-w -- "${wwlogs[@]}" 2>/dev/null && finding FIXED "Fixed /var/log permissions."
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 16: Desktop Login Managers, Ctrl+Alt+Del & dconf Screen Lock
# -----------------------------------------------------------------------------
sec_desktop() {
  banner "16. Login Manager (LightDM/GDM3/SDDM), Ctrl+Alt+Del & dconf"

  # 1. LightDM (write to main /etc/lightdm/lightdm.conf which wins precedence!)
  if [[ -d /etc/lightdm ]]; then
    local lcf auto_hits="" disable_guest=0 disable_auto=0
    auto_hits="$(grep -rnE '^[[:space:]]*autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#]+' /etc/lightdm /etc/xdg/lightdm/lightdm.conf.d /usr/share/lightdm/lightdm.conf.d 2>/dev/null || true)"
    if grep -rqE '^[[:space:]]*(allow-guest|autologin-guest)[[:space:]]*=[[:space:]]*true' /etc/lightdm /etc/xdg/lightdm/lightdm.conf.d /usr/share/lightdm/lightdm.conf.d 2>/dev/null; then
      finding HIGH "LightDM guest login is enabled!"
    fi
    if ! grep -rqE '^[[:space:]]*(allow-guest|autologin-guest)[[:space:]]*=[[:space:]]*true' /etc/lightdm /etc/xdg/lightdm/lightdm.conf.d /usr/share/lightdm/lightdm.conf.d 2>/dev/null \
       && [[ "$(grep -cE '^(allow-guest=false|greeter-hide-users=true|greeter-show-manual-login=true|xserver-allow-tcp=false)$' /etc/lightdm/lightdm.conf 2>/dev/null)" == 4 ]]; then
      finding INFO "LightDM is already hardened."
    elif ask_yes_no "Harden LightDM (disable guest, hide user list, manual login in /etc/lightdm/lightdm.conf)?"; then
      disable_guest=1
    fi
    if [[ -n "$auto_hits" ]]; then
      finding WARN "LightDM autologin is currently enabled (CHECK README before disabling!):"
      printf '%s\n' "$auto_hits" | sed 's/^/    /' | tee -a "$REPORT_FILE"
      if ask_yes_no "Disable LightDM autologin-user (check README first!)?" destructive; then
        disable_auto=1
      fi
    fi
    if (( disable_guest == 1 || disable_auto == 1 )); then
      for lcf in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
        [[ -f "$lcf" ]] || continue
        if (( disable_guest == 1 )) && grep -qE '^[[:space:]]*(allow-guest|autologin-guest)[[:space:]]*=[[:space:]]*true' "$lcf"; then
          backup_file "$lcf"
          sed_i 's/^[[:space:]]*(allow-guest|autologin-guest)[[:space:]]*=[[:space:]]*true/# DISABLED-BY-CCP: \1=true/' "$lcf"
        fi
        if (( disable_auto == 1 )) && grep -qE '^[[:space:]]*autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#]+' "$lcf"; then
          backup_file "$lcf"
          sed_i 's/^[[:space:]]*(autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#]+)/# DISABLED-BY-CCP: \1/' "$lcf"
        fi
      done
      if (( disable_guest == 1 )); then
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" allow-guest false
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" greeter-allow-guest false
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" autologin-guest false
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" greeter-show-manual-login true
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" greeter-hide-users true
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" xserver-allow-tcp false
      fi
      if (( disable_auto == 1 )); then
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" autologin-user ""
        set_ini_key /etc/lightdm/lightdm.conf "Seat:*" autologin-user-timeout 0
      fi
      finding FIXED "Hardened LightDM in /etc/lightdm/lightdm.conf."
    fi
    local ldm_hits ldm_dirs=(/etc/lightdm /etc/xdg/lightdm/lightdm.conf.d /usr/share/lightdm/lightdm.conf.d)
    while IFS= read -r lcf; do
      [[ -f "$lcf" ]] || continue
      ldm_hits="$(awk '/^[ \t]*\[/ {s = tolower($0)} s ~ /xdmcpserver|vncserver/ && tolower($0) ~ /^[ \t]*enabled[ \t]*=[ \t]*true/ {print NR ":" $0}' "$lcf")"
      if [[ -n "$ldm_hits" ]]; then
        finding HIGH "The login screen can be used over the network (XDMCP or VNC server in $lcf)."
        if ask_yes_no "Switch that off (n if your README needs it)?" destructive; then
          comment_hits "$lcf" "$ldm_hits" || EDIT_ERR=1
          finding FIXED "The login screen is not offered to the network any more (after a restart of LightDM)."
        fi
      fi
      ldm_hits="$(grep -nE '^[[:space:]]*[a-z-]+-(script|wrapper)[[:space:]]*=[[:space:]]*/' "$lcf")"
      if [[ -n "$ldm_hits" && ! -e "$(cut -d= -f2- <<< "$ldm_hits" | head -n1 | awk '{print $1}')" ]] || [[ -n "$ldm_hits" && -n "$(foreign_programs "$(cut -d= -f2- <<< "$ldm_hits")")" ]]; then
        finding CRITICAL "The login screen runs a program that belongs to no package, as root ($lcf): $(cut -d: -f2- <<< "$ldm_hits" | xargs -d'\n')"
        if ask_yes_no "Comment out these line(s)?" destructive; then
          comment_hits "$lcf" "$ldm_hits" || EDIT_ERR=1
          finding FIXED "The login screen does not run it any more."
        fi
      fi
    done < <(find "${ldm_dirs[@]}" -name '*.conf' 2>/dev/null)
    if [[ $IS_MINT -eq 1 && -f /etc/lightdm/slick-greeter.conf ]]; then
      finding INFO "Linux Mint Slick Greeter config found: /etc/lightdm/slick-greeter.conf (review manually if needed)."
    fi
  fi

  # 2. GDM3 (Ubuntu custom.conf & Debian daemon.conf — independent of LightDM!)
  local gdm_conf=""
  for gdm_conf in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf; do
    [[ -f "$gdm_conf" ]] || continue
    finding INFO "Found GDM3 config: $gdm_conf"
    if grep -qiE '^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=[[:space:]]*true' "$gdm_conf"; then
      finding WARN "GDM3 automatic login is enabled (CHECK README before disabling!)."
      if ask_yes_no "Disable GDM3 automatic login (check README first!)?" destructive; then
        set_ini_key "$gdm_conf" daemon AutomaticLoginEnable false
        set_ini_key "$gdm_conf" daemon TimedLoginEnable false
        sed_i 's|^([[:space:]]*AutomaticLogin[[:space:]]*=.*)|#\1|' "$gdm_conf"
        finding FIXED "Disabled GDM3 automatic login."
      fi
    fi
    if ask_yes_no "Harden $gdm_conf (DisallowTCP, disable XDMCP, hide user list)?"; then
      set_ini_key "$gdm_conf" security DisallowTCP true
      set_ini_key "$gdm_conf" xdmcp Enable false
      if [[ -f /etc/gdm3/greeter.dconf-defaults ]]; then
        set_ini_key /etc/gdm3/greeter.dconf-defaults "org/gnome/login-screen" disable-user-list true
      fi
      finding FIXED "Hardened $gdm_conf."
    fi
    break
  done

  # 3. SDDM autologin clear
  local scf
  for scf in /etc/sddm.conf /etc/sddm.conf.d/*.conf; do
    [[ -f "$scf" ]] || continue
    if grep -qE '^[[:space:]]*User[[:space:]]*=[[:space:]]*[^[:space:]#]+' "$scf"; then
      finding WARN "SDDM autologin configured in $scf."
      if ask_yes_no "Clear SDDM autologin in $scf?" destructive; then
        set_ini_key "$scf" Autologin User ""
        finding FIXED "Cleared SDDM autologin in $scf."
      fi
    fi
  done

  # 4. Mask Ctrl+Alt+Del target
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    local cad_target
    cad_target="$(readlink -f /etc/systemd/system/ctrl-alt-del.target 2>/dev/null || true)"
    if [[ "$cad_target" != "/dev/null" ]]; then
      finding WARN "ctrl-alt-del.target is not masked."
      if ask_yes_no "Mask ctrl-alt-del.target (prevent console reboot shortcut)?"; then
        [[ -f /etc/systemd/system/ctrl-alt-del.target && ! -L /etc/systemd/system/ctrl-alt-del.target ]] && backup_file /etc/systemd/system/ctrl-alt-del.target && rm -f /etc/systemd/system/ctrl-alt-del.target
        record_unit ctrl-alt-del.target
        systemctl mask ctrl-alt-del.target >/dev/null 2>&1 || ln -sf /dev/null /etc/systemd/system/ctrl-alt-del.target
        finding FIXED "Masked ctrl-alt-del.target."
      fi
    fi
  fi

  # 5. dconf screen lock & disable USB/CD automount (GNOME, Cinnamon, MATE)
  if command -v dconf >/dev/null 2>&1 || pkg_installed dconf-cli; then
    if ask_yes_no "Configure system-wide dconf screen lock (5 min idle, immediate lock) & disable media automount?"; then
      ensure_pkg dconf-cli || true
      make_dirs /etc/dconf/profile /etc/dconf/db/local.d/locks
      record_created_file /etc/dconf/db/local
      chmod 755 /etc/dconf /etc/dconf/profile /etc/dconf/db /etc/dconf/db/local.d /etc/dconf/db/local.d/locks 2>/dev/null || true
      if [[ ! -f /etc/dconf/profile/user ]]; then
        record_created_file /etc/dconf/profile/user
        printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
        chmod 644 /etc/dconf/profile/user
      elif ! grep -qE '^[[:space:]]*system-db:local[[:space:]]*$' /etc/dconf/profile/user; then
        backup_file /etc/dconf/profile/user
        end_line /etc/dconf/profile/user
        echo 'system-db:local' >> /etc/dconf/profile/user || EDIT_ERR=1
      fi
      local dsl="/etc/dconf/db/local.d/zz-cp-super-screenlock"
      record_created_file "$dsl"
      cat > "$dsl" <<'EOF' || EDIT_ERR=1
[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
idle-activation-enabled=true

[org/gnome/desktop/session]
idle-delay=uint32 300

[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/cinnamon/desktop/session]
idle-delay=uint32 300

[org/mate/screensaver]
lock-enabled=true
idle-activation-enabled=true

[org/mate/desktop/session]
idle-delay=5
EOF
      local dmedia="/etc/dconf/db/local.d/zz-cp-super-media"
      record_created_file "$dmedia"
      cat > "$dmedia" <<'EOF' || EDIT_ERR=1
[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/cinnamon/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/mate/media-handling]
automount=false
automount-open=false
autorun-never=true
EOF
      local dlocks="/etc/dconf/db/local.d/locks/00-cp-super-locks"
      record_created_file "$dlocks"
      cat > "$dlocks" <<'EOF' || EDIT_ERR=1
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/screensaver/idle-activation-enabled
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
/org/gnome/desktop/media-handling/autorun-never
/org/cinnamon/desktop/screensaver/lock-enabled
/org/cinnamon/desktop/screensaver/lock-delay
/org/cinnamon/desktop/session/idle-delay
/org/cinnamon/desktop/media-handling/automount
/org/cinnamon/desktop/media-handling/automount-open
/org/cinnamon/desktop/media-handling/autorun-never
/org/mate/screensaver/lock-enabled
/org/mate/screensaver/idle-activation-enabled
/org/mate/desktop/session/idle-delay
/org/mate/media-handling/automount
/org/mate/media-handling/automount-open
/org/mate/media-handling/autorun-never
EOF
      chmod 644 "$dsl" "$dmedia" "$dlocks" 2>/dev/null || true
      dconf update 2>/dev/null || true
      [[ -f /etc/dconf/db/local ]] && chmod 644 /etc/dconf/db/local 2>/dev/null || true
      # Ask as an ordinary user what really applies
      local dcu
      for dcu in $AUTHORIZED_USERS $AUTHORIZED_ADMINS; do id "$dcu" >/dev/null 2>&1 && break; done
      if [[ -n "$dcu" ]] && command -v dconf >/dev/null 2>&1 && [[ "$(runuser -u "$dcu" -- env -i HOME=/nonexistent PATH=/usr/bin:/bin dconf read /org/gnome/desktop/screensaver/lock-enabled 2>/dev/null)" != true ]]; then
        finding WARN "The dconf settings are written, but they do not apply to '$dcu': look in /etc/dconf/profile and /etc/dconf/db."
      else
        finding FIXED "Configured and locked dconf screen lock & media automount defaults."
      fi
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 17: Firefox prefs.js/user.js & Locked Security Policies
# -----------------------------------------------------------------------------
chrome_policy() {
  python3 - "$1" "$2" <<'PYCHR'
import json, sys
mode, path = sys.argv[1:3]
with open(path, encoding="utf-8-sig") as f:
    data = json.load(f)
weak = {"SafeBrowsingEnabled": (False,), "SafeBrowsingProtectionLevel": (0,), "DefaultPopupsSetting": (1,), "ComponentUpdatesEnabled": (False,),
        "SSLErrorOverrideAllowed": (True,), "DownloadRestrictions": (0,), "AllowOutdatedPlugins": (True,), "SitePerProcess": (False,), "BlockThirdPartyCookies": (False,)}
found = [k for k, bad in weak.items() if k in data and any(data[k] is b or (type(data[k]) is int and type(b) is int and data[k] == b) for b in bad)]
found += [k for k in ("SSLErrorOverrideAllowedForOrigins", "UnsafelyTreatInsecureOriginAsSecure", "OverrideSecurityRestrictionsOnInsecureOrigin") if data.get(k)]
print(", ".join(found))
if mode == "fix":
    for k in found:
        del data[k]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
PYCHR
}

policy_updates() {
  # policy_updates show|fix FILE: settings of a Firefox or Thunderbird policy file that switch updates off
  python3 - "$1" "$2" <<'PYPOL'
import json, sys
mode, path = sys.argv[1:3]
weak = mode.startswith("weak")
try:
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    pol = data["policies"]
except Exception as e:
    sys.exit(f"cannot read it: {e}")
found = []
for key, bad in () if weak else (("DisableAppUpdate", True), ("AppAutoUpdate", False), ("ManualAppUpdateOnly", True),
                 ("BackgroundAppUpdate", False), ("ExtensionUpdate", False)):
    if key in pol and pol[key] is bad:
        found.append(key)
        del pol[key]
if weak:
    if isinstance(pol.get("PopupBlocking"), dict) and pol["PopupBlocking"].get("Default") is False:
        found.append("PopupBlocking")
        del pol["PopupBlocking"]
    if isinstance(pol.get("EnableTrackingProtection"), dict) and pol["EnableTrackingProtection"].get("Value") is False:
        found.append("EnableTrackingProtection")
        del pol["EnableTrackingProtection"]
if "AppUpdateURL" in pol and not weak:
    found.append("AppUpdateURL=" + str(pol.pop("AppUpdateURL")))
prefs = pol.get("Preferences")
if isinstance(prefs, dict):
    for key in ("dom.disable_open_during_load", "xpinstall.whitelist.required", "xpinstall.signatures.required", "extensions.blocklist.enabled", "browser.safebrowsing.malware.enabled",
                "browser.safebrowsing.phishing.enabled", "browser.safebrowsing.downloads.enabled") if weak else ("app.update.auto", "app.update.enabled", "extensions.update.enabled", "extensions.update.autoUpdateDefault"):
        v = prefs.get(key)
        if (v.get("Value") if isinstance(v, dict) else v) is False:
            found.append(key)
            del prefs[key]
ext = pol.get("ExtensionSettings")
if isinstance(ext, dict) and not weak:
    for name, v in ext.items():
        if isinstance(v, dict) and v.get("updates_disabled") is True:
            found.append(f"updates_disabled for {name}")
            del v["updates_disabled"]
if mode in ("fix", "weakfix"):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
else:
    print(", ".join(found))
PYPOL
}

sec_browser() {
  banner "17. Firefox, Chromium & Chrome Security Policies"

  # 0. Policies that switch updates off. Files as their package delivered them are fine: there APT does the updates
  local upf ubad
  for upf in /etc/{firefox,firefox-esr,thunderbird}/policies/policies.json {/usr/lib,/usr/share,/opt}/{firefox,firefox-esr,thunderbird}/distribution/policies.json; do
    [[ -f "$upf" ]] && ! is_stock_file "$upf" || continue
    if ! ubad="$(policy_updates show "$upf" 2>&1)"; then
      finding WARN "Policy file $upf: ${ubad##*$'\n'}"
      continue
    fi
    [[ -n "$(policy_updates weak "$upf" 2>/dev/null)" ]] && finding HIGH "Weak protection in $upf: $(policy_updates weak "$upf")"
    if [[ -n "$(policy_updates weak "$upf" 2>/dev/null)" ]] && ask_yes_no "Remove these weak settings from $upf?"; then
      backup_file "$upf"
      policy_updates weakfix "$upf" >/dev/null 2>&1 || EDIT_ERR=1
      finding FIXED "Removed the weak settings from $upf (restart the program to apply)."
    fi
    grep -q '"Proxy"' "$upf" && finding WARN "$upf sends the browser through a proxy or sets one, check it: $(tr -d '\n' < "$upf" | grep -oE '"Proxy"[[:space:]]*:[[:space:]]*\{[^}]*\}' | tr -s ' ')"
    [[ -n "$ubad" ]] || continue
    finding HIGH "Updates are switched off in $upf: $ubad"
    if ask_yes_no "Allow the updates again in $upf?"; then
      backup_file "$upf"
      policy_updates fix "$upf" >/dev/null 2>&1 || EDIT_ERR=1
      finding FIXED "Updates are allowed again in $upf (restart the program to apply)."
    fi
  done

  local has_ff=0
  if command -v firefox >/dev/null 2>&1 || command -v firefox-esr >/dev/null 2>&1 || [[ -d /etc/firefox || -d /etc/firefox-esr ]]; then
    has_ff=1
  fi

  if [[ $has_ff -eq 0 ]]; then
    finding INFO "Firefox is not installed."
  else
    # 1. Scan & fix all 7 scored Firefox prefs in user profiles (deb & snap) + system pref files
    local scored_prefs='(extensions\.update\.(enabled|autoUpdateDefault)|app\.update\.auto|dom\.disable_open_during_load|xpinstall\.whitelist\.required|xpinstall\.signatures\.required|extensions\.blocklist\.enabled|browser\.safebrowsing\.malware\.enabled|browser\.safebrowsing\.phishing\.enabled|browser\.safebrowsing\.downloads\.enabled)'
    local pf powner bad_pref
    for pf in /root/.mozilla/firefox/*/prefs.js /root/.mozilla/firefox/*/user.js \
              /home/*/.mozilla/firefox/*/prefs.js /home/*/.mozilla/firefox/*/user.js \
              /home/*/snap/firefox/common/.mozilla/firefox/*/prefs.js /home/*/snap/firefox/common/.mozilla/firefox/*/user.js \
              /etc/firefox/syspref.js /etc/firefox/pref/*.js /etc/firefox-esr/*.js; do
      [[ -f "$pf" ]] || continue
      bad_pref="$(grep -nE "(user_pref|pref|lockPref|defaultPref|sticky_pref)\(\"${scored_prefs}\",[[:space:]]*false\)" "$pf" 2>/dev/null || true)"
      if [[ -n "$bad_pref" ]]; then
        finding HIGH "Weakened Firefox preference(s) in $pf:"
        printf '%s\n' "$bad_pref" | sed 's/^/    /' | tee -a "$REPORT_FILE"
        powner="$(stat -c '%U' "$pf" 2>/dev/null || echo "")"
        if [[ "$powner" != "root" && -n "$powner" ]] && pgrep -u "$powner" -x 'firefox|firefox-bin|firefox-esr' >/dev/null 2>&1; then
          finding SKIP "Firefox is running for '$powner' — close Firefox before editing $pf."
        elif ask_yes_no "Set weakened preference(s) to true in $pf?"; then
          backup_file "$pf"
          local _pg _pm
          _pg="$(stat -c '%G' "$pf" 2>/dev/null || echo "")"
          _pm="$(stat -c '%a' "$pf" 2>/dev/null || echo "")"
          sed_i "s/((user_pref|pref|lockPref|defaultPref|sticky_pref)\(\"${scored_prefs}\",[[:space:]]*)false\)/\1true)/g" "$pf"
          [[ -n "$powner" && -n "$_pg" ]] && chown "$powner:$_pg" "$pf" 2>/dev/null || true
          [[ -n "$_pm" ]] && chmod "$_pm" "$pf" 2>/dev/null || true
          finding FIXED "Set weakened prefs to true in $pf."
        fi
      fi
      # Check OCSP certificate validity checking (security.OCSP.enabled = 0 disables it)
      local bad_ocsp
      bad_ocsp="$(grep -nE '(user_pref|pref|lockPref|defaultPref|sticky_pref)\("security\.OCSP\.enabled",[[:space:]]*0\)' "$pf" 2>/dev/null || true)"
      if [[ -n "$bad_ocsp" ]]; then
        finding HIGH "Firefox OCSP certificate validity checking is disabled in $pf:"
        printf '%s\n' "$bad_ocsp" | sed 's/^/    /' | tee -a "$REPORT_FILE"
        powner="$(stat -c '%U' "$pf" 2>/dev/null || echo "")"
        if [[ "$powner" != "root" && -n "$powner" ]] && pgrep -u "$powner" -x 'firefox|firefox-bin|firefox-esr' >/dev/null 2>&1; then
          finding SKIP "Firefox is running for '$powner' — close Firefox before editing $pf."
        elif ask_yes_no "Re-enable security.OCSP.enabled=1 in $pf?"; then
          backup_file "$pf"
          local pgroup pmode
          pgroup="$(stat -c '%G' "$pf" 2>/dev/null || echo "")"
          pmode="$(stat -c '%a' "$pf" 2>/dev/null || echo "")"
          sed_i 's/((user_pref|pref|lockPref|defaultPref|sticky_pref)\("security\.OCSP\.enabled",[[:space:]]*)0(\))/\11\3/' "$pf"
          [[ -n "$powner" && -n "$pgroup" ]] && chown "$powner:$pgroup" "$pf" 2>/dev/null || true
          [[ -n "$pmode" ]] && chmod "$pmode" "$pf" 2>/dev/null || true
          finding FIXED "Re-enabled security.OCSP.enabled=1 in $pf."
        fi
      fi
    done

    # 2. Check existing Mint/ESR distribution policy and write LOCKED policies.json
    local dist_pol="/usr/lib/firefox/distribution/policies.json"
    [[ -f "$dist_pol" ]] && finding INFO "Native Firefox distribution policy found: $dist_pol (review if weakened)."

    local pol_dirs=(/etc/firefox/policies)
    [[ -d /etc/firefox-esr || -x /usr/bin/firefox-esr ]] && pol_dirs+=(/etc/firefox-esr/policies)

    local pol_dir pol_file
    for pol_dir in "${pol_dirs[@]}"; do
      pol_file="$pol_dir/policies.json"
      if [[ ! -f "$pol_file" ]]; then
        finding WARN "No locked Firefox policy at $pol_file."
        if ask_yes_no "Write locked Firefox security policy at $pol_file?"; then
          make_dirs "$pol_dir"
          chmod 755 "$(dirname "$pol_dir")" "$pol_dir" 2>/dev/null || true
          record_created_file "$pol_file"
          cat > "$pol_file" <<'EOF' || EDIT_ERR=1
{
  "policies": {
    "DisableTelemetry": true,
    "OfferToSaveLogins": false,
    "PasswordManagerEnabled": false,
    "PopupBlocking": {
      "Default": true
    },
    "Preferences": {
      "dom.disable_open_during_load": { "Value": true, "Status": "locked" },
      "xpinstall.whitelist.required": { "Value": true, "Status": "locked" },
      "xpinstall.signatures.required": { "Value": true, "Status": "locked" },
      "extensions.blocklist.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.malware.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.phishing.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.downloads.enabled": { "Value": true, "Status": "locked" },
      "security.OCSP.enabled": { "Value": 1, "Status": "locked" }
    }
  }
}
EOF
          chmod 644 "$pol_file"
          finding FIXED "Created locked Firefox policy at $pol_file (restart Firefox to apply)."
        fi
      else
        local pol_dmode pol_fmode
        pol_dmode="$(stat -c '%a' "$pol_dir" 2>/dev/null || echo "")"
        pol_fmode="$(stat -c '%a' "$pol_file" 2>/dev/null || echo "")"
        if [[ "$pol_dmode" != "755" || "$pol_fmode" != "644" ]]; then
          finding WARN "Firefox policy permissions may block non-root users ($pol_dir=$pol_dmode, $pol_file=$pol_fmode)."
          if ask_yes_no "Fix Firefox policy permissions (chmod 755 $pol_dir, chmod 644 $pol_file)?"; then
            chmod 755 "$(dirname "$pol_dir")" "$pol_dir" 2>/dev/null || true
            chmod 644 "$pol_file" 2>/dev/null || true
            finding FIXED "Fixed permissions on $pol_dir (755) and $pol_file (644)."
          fi
        fi
        finding INFO "Existing Firefox policy found at $pol_file — review manually for weakened entries."
      fi
    done
  fi

  # 3. Chromium & Google Chrome managed security policies
  local ch_dirs=()
  if command -v chromium >/dev/null 2>&1 || [[ -d /etc/chromium ]]; then
    ch_dirs+=(/etc/chromium/policies/managed)
  fi
  if command -v chromium-browser >/dev/null 2>&1 || [[ -d /etc/chromium-browser ]]; then
    ch_dirs+=(/etc/chromium-browser/policies/managed)
  fi
  if command -v google-chrome >/dev/null 2>&1 || [[ -d /etc/opt/chrome ]]; then
    ch_dirs+=(/etc/opt/chrome/policies/managed)
  fi

  local cd_dir cd_file cd_other cd_weak
  for cd_dir in "${ch_dirs[@]}"; do
    for cd_other in "$cd_dir"/*.json; do
      [[ -f "$cd_other" && "$cd_other" != */cp-super-policy.json ]] || continue
      cd_weak="$(chrome_policy show "$cd_other" 2>/dev/null)"
      [[ -n "$cd_weak" ]] || continue
      finding HIGH "Weak browser settings in $cd_other: $cd_weak"
      if ask_yes_no "Remove these settings from $cd_other?"; then
        backup_file "$cd_other"
        chrome_policy fix "$cd_other" >/dev/null 2>&1 || EDIT_ERR=1
        finding FIXED "Removed the weak browser settings from $cd_other."
      fi
    done
    cd_file="$cd_dir/cp-super-policy.json"
    if [[ ! -f "$cd_file" ]]; then
      finding WARN "No managed Chromium/Chrome security policy at $cd_file."
      if ask_yes_no "Write hardened Chromium/Chrome policy at $cd_file?"; then
        make_dirs "$cd_dir"
        chmod 755 "$(dirname "$cd_dir")" "$cd_dir" 2>/dev/null || true
        record_created_file "$cd_file"
        cat > "$cd_file" <<'EOF' || EDIT_ERR=1
{
  "SafeBrowsingEnabled": true,
  "SafeBrowsingProtectionLevel": 1,
  "DefaultPopupsSetting": 2,
  "PasswordManagerEnabled": false,
  "AutofillCreditCardEnabled": false,
  "BlockThirdPartyCookies": true,
  "MetricsReportingEnabled": false,
  "BrowserSignin": 0
}
EOF
        chmod 644 "$cd_file"
        finding FIXED "Created Chromium/Chrome policy at $cd_file."
      fi
    else
      finding INFO "Managed Chromium/Chrome policy already exists at $cd_file."
    fi
  done
}

# -----------------------------------------------------------------------------
# Runner, Summary & Interactive Menu
# -----------------------------------------------------------------------------
own_flags() {
  # chattr -ia FILE without the program chattr
  python3 -I - "$@" <<'PYEOF'
import fcntl, os, struct, sys
op, wide = sys.argv[1], struct.calcsize('l') == 8
mask = sum({'i': 0x10, 'a': 0x20}.get(c, 0) for c in op[1:])
bad = 0
for f in sys.argv[2:]:
    if f == '--':
        continue
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        b = bytearray(8)
        fcntl.ioctl(fd, 0x80086601 if wide else 0x80046601, b)
        v = struct.unpack('I', bytes(b[:4]))[0]
        n = v | mask if op[0] == '+' else v & ~mask
        if n != v:
            fcntl.ioctl(fd, 0x40086602 if wide else 0x40046602, struct.pack('Q', n))
        os.close(fd)
    except OSError:
        bad = 1
sys.exit(bad)
PYEOF
}

locked_files() {
  # Every file and folder with an immutable or append-only flag in the usual places, one per line (chattr +i, chattr +a).
  # Without lsattr: a practice image can replace that program too
  command -v python3 >/dev/null 2>&1 || return 0
  timeout 60 python3 -I - 2>/dev/null <<'PYEOF'
import array, fcntl, os, stat, struct
get = 0x80086601 if struct.calcsize('l') == 8 else 0x80046601
skip = {'/var/lib/docker', '/var/lib/containerd', '/var/lib/snapd', '/usr/share', '/usr/include', '/usr/src', '/usr/lib/modules', '/usr/lib/firmware', '/var/log/journal', '/var/lib/dpkg', '/var/cache', '/root/cp-super'}
names = {'node_modules', '.git', '.cache', '__pycache__', 'site-packages', 'dist-packages'}
def look(p):
    try:
        m = os.lstat(p).st_mode
        if not (stat.S_ISREG(m) or stat.S_ISDIR(m)): return
        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            b = array.array('l', [0]); fcntl.ioctl(fd, get, b, True)
        finally: os.close(fd)
        if b[0] & 0x30: print(p, flush=True)
    except (OSError, UnicodeError): pass
for top in ('/etc', '/opt', '/srv', '/home', '/root', '/boot', '/var', '/usr'):
    if not os.path.isdir(top) or os.path.islink(top): continue
    for d, ds, fs in os.walk(top):
        ds[:] = [x for x in ds if os.path.join(d, x) not in skip and x not in names and not os.path.ismount(os.path.join(d, x))]
        look(d)
        for f in fs: look(os.path.join(d, f))
PYEOF
}

check_locked_files() {
  # What is protected like this cannot be repaired, not even by root: so this comes before everything else
  local f files=()
  while IFS= read -r f; do [[ -n "$f" && ! "$f" =~ $SCORING_REGEX && "$f" != "$WORK_DIR"* ]] && files+=("$f"); done < <(locked_files)
  (( ${#files[@]} > 0 )) || return 0
  finding CRITICAL "${#files[@]} file(s) or folder(s) are protected against every change, also against root (chattr +i or +a):"
  printf '    %s\n' "${files[@]:0:40}" | tee -a "$REPORT_FILE"
  if ask_yes_no "Take this protection away from all of them (their content stays as it is; n if you or the README set it)?" destructive; then
    own_flags -ia "${files[@]}" || EDIT_ERR=1
    finding FIXED "These files and folders can be repaired now."
  fi
}

check_account_hooks() {
  # Programs that Linux starts by itself when an account is made or deleted
  local line f
  line="$(grep -nE '^[[:space:]]*USERDEL_CMD[[:space:]]+[^[:space:]]' /etc/login.defs 2>/dev/null)"
  if [[ -n "$line" ]]; then
    f="$(awk '{print $2; exit}' <<< "${line#*:}")"
    finding HIGH "Whenever an account is deleted, Linux runs $f ($([[ -e "$f" ]] && file -b "$f" 2>/dev/null | cut -c1-50 || echo 'it does not exist'); USERDEL_CMD in /etc/login.defs)."
    if ! keep_by_readme "$f" "${f##*/}" && ask_yes_no "Comment this line out of /etc/login.defs, before accounts are deleted?"; then
      comment_hits /etc/login.defs "$line"; finding FIXED "Deleting an account starts no other program any more."
    fi
  fi
  for f in /etc/shadow-maint/user{add,del}-{pre,post}.d/* /usr/local/sbin/adduser.local /usr/local/sbin/deluser.local; do
    [[ -f "$f" ]] && not_owned "$f" || continue
    finding HIGH "This runs whenever an account is made or deleted, and belongs to no package: $f: $(grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 3 | tr '\n' ';' | cut -c1-200)"
    keep_by_readme "$f" "${f##*/}" && continue
    if ask_yes_no "Remove $f (backed up first)?"; then backup_file "$f"; own_flags -ia "$f"; rm -f -- "$f" && finding FIXED "Removed $f."; fi
  done
}

check_own_tools() {
  # A practice image can hide a fake behind a command that every administrator uses, for example a chattr that never ends.
  # Look before anything of it runs. dpkg compares the files with the checksums of their packages.
  local line f pkg p pkgs=() hits fake="" own='coreutils e2fsprogs passwd login util-linux procps psmisc sudo systemd apt dpkg adduser grep sed gawk mawk findutils iproute2 ufw bash dash tar gzip libc-bin kmod cron diffutils debianutils hostname iptables file lsof openssh-server openssh-client python3-minimal'
  command -v dpkg >/dev/null 2>&1 || return 0
  for p in $own; do pkg_installed "$p" && pkgs+=("$p"); done
  check_account_hooks
  hits="$(timeout 90 dpkg -V "${pkgs[@]}" 2>/dev/null | awk '($1 ~ /^..5/ && NF == 2 && $2 ~ /\/s?bin\//) || ($1 == "missing" && NF == 2 && $2 ~ /\/s?bin\//) {print $1, $2}')"
  [[ -n "$hits" ]] || return 0
  banner "0. Programs that this script itself uses"
  while read -r line f; do
    [[ -n "$f" && ! "$f" =~ $SCORING_REGEX ]] || continue
    pkg="$(dpkg -S "$f" 2>/dev/null | head -n 1 | cut -d: -f1)"
    [[ -n "$pkg" ]] || continue
    if [[ "$line" == missing ]]; then finding CRITICAL "The program $f of the package $pkg is missing."
    else finding CRITICAL "The program $f is not the one of the package $pkg: $(file -b "$f" 2>/dev/null | cut -c1-60). Do not run it by hand, it can do anything."; fi
    case "$f" in */chattr) chattr() { own_flags "$@"; } ;; */lsattr) lsattr() { :; } ;; esac
    [[ "$MODE" == apply ]] || continue
    keep_by_readme "$f" "${f##*/}" && continue
    check_source_parts   # with half of the sources nothing can be reinstalled
    if ask_yes_no "Put the original $f back before anything else (reinstalls $pkg, needs the internet; the other file is backed up)?"; then
      [[ -f "$f" ]] && { backup_file "$f"; own_flags -ia "$f"; }
      if reinstall_original "$pkg"; then
        finding FIXED "$f is the original program again."
      else
        fake+=" $f"; in_list "$pkg" "$LATE_REINSTALL" || LATE_REINSTALL+=" $pkg"
        finding WARN "Could not reinstall $pkg yet ($REINSTALL_WHY). It is tried again at the end, after the updates. By hand: apt-get install --reinstall $pkg"
      fi
    else fake+=" $f"; fi
  done <<< "$hits"
  [[ -z "$fake" ]] || finding WARN "This script goes on. If it hangs, a fake program is the reason:$fake"
}

# A mistake in one section must not take the other sections with it: the run goes on with the next one
CUR_SECTION="" DONE_SECTIONS="" ON_PURPOSE=0
RAN_BEFORE=""    # services that ran when the script started
BOXES_BEFORE=""  # containers too
after_crash() {
  local rc=$? v state
  [[ -n "$CUR_SECTION" && "$ON_PURPOSE" -eq 0 && $rc -ne 0 && $rc -lt 128 && "$BASHPID" == "$$" ]] || return 0
  trap - EXIT
  set +u
  EDIT_ERR=0
  finding CRITICAL "Section '$CUR_SECTION' stopped because of a mistake in this script (see the line above). Going on with the next section. Please look at this part by hand."
  DONE_SECTIONS+=" $CUR_SECTION"
  state="$WORK_DIR/continue-$RUN_ID"
  (umask 077; for v in RUN_ID BACKUP_DIR MANIFEST LOG_FILE REPORT_FILE MODE ASSUME_YES NO_COLOR ONLY_SECTIONS APT_UPDATED APT_UPDATE_FAILED REBOOT_NEEDED AUTHORIZED_ADMINS AUTHORIZED_USERS \
      CRITICAL_SERVICES CRIT_NAMED PROHIBITED_SOFTWARE CUSTOM_GROUPS CUSTOM_GROUP_ADDS FTP_MODE FTP_ANON_ROOT NEW_PASSWORD EXTRA_PORTS README_ARG README_LOADED README_FILE README_TEXT README_USERS_NONE \
      REQUIRED_SOFTWARE README_SVC_NONE CNT_CRIT CNT_HIGH CNT_WARN CNT_INFO CNT_FIXED GONE_USERS PW_MAX PW_MIN PW_LEN PW_HIST LOCK_N LOCK_S HOOKS_CHECKED DONE_SECTIONS RAN_BEFORE BOXES_BEFORE LATE_PURGE LATE_REINSTALL LATE_UPGRADE APT_PATIENCE; do
      printf '%s=%q\n' "$v" "${!v}"; done > "$state")
  CCP_CONTINUE="$state" exec bash "$0"
}

run_sections() {
  local entry id title fn full
  trap after_crash EXIT
  [[ "$MODE" == apply && -z "$RAN_BEFORE" ]] && RAN_BEFORE="$(running_services)"
  [[ "$MODE" == apply && -z "$BOXES_BEFORE" ]] && BOXES_BEFORE="$(running_containers)"
  check_own_tools
  check_locked_files
  for entry in "${SECTIONS[@]}"; do
    IFS='|' read -r id title fn <<< "$entry"
    in_list "$id" "$DONE_SECTIONS" && continue
    if [[ -n "$ONLY_SECTIONS" ]]; then
      if ! in_list "$id" "$(normalize_list "$ONLY_SECTIONS")"; then
        continue
      fi
    fi
    CUR_SECTION="$id"
    "$fn"
    CUR_SECTION=""
    DONE_SECTIONS+=" $id"
  done

  banner "Summary"
  if [[ "$MODE" == apply ]]; then
    late_work
    # Some services only fail a while after their start
    start_lost_services "$RAN_BEFORE" critical
    start_lost_containers "$BOXES_BEFORE"
    full="$(df -P / /var 2>/dev/null | awk 'NR > 1 {sub(/%/, "", $5); if ($5 + 0 > m) m = $5 + 0} END {print m + 0}')"
    (( full >= 95 )) && finding CRITICAL "The disk is ${full}% full. Services stop when they cannot write: make room (apt-get clean, look with 'du -xh / | sort -h | tail')."
  fi
  printf '  CRITICAL: %d  |  HIGH: %d  |  WARN: %d  |  FIXED: %d  |  INFO: %d\n' \
    "$CNT_CRIT" "$CNT_HIGH" "$CNT_WARN" "$CNT_FIXED" "$CNT_INFO"
  echo "  Report:   $REPORT_FILE"
  echo "  Log:      $LOG_FILE"
  if [[ "$MODE" == "apply" ]]; then
    echo "  Undo cmd: sudo bash $0 --undo $RUN_ID"
  fi
  if [[ $REBOOT_NEEDED -eq 1 ]]; then
    echo "  NOTICE:   Reboot recommended to apply kernel/GRUB/upgrade changes."
  fi
}

interactive_menu() {
  echo ""
  echo "${C_BLD}${C_CYN}cp-super-harden.sh v${SCRIPT_VERSION}${C_RST}"
  echo "  1) Audit only (read-only scan, changes NOTHING)"
  echo "  2) Apply hardening (backs up every file, confirms risky actions)"
  echo "  3) Run specific sections only"
  echo "  4) Undo a previous run"
  echo "  5) Exit"
  local choice=""
  read -r -p "Choose [1-5]: " choice </dev/tty || exit 0
  case "$choice" in
    1) MODE="audit" ;;
    2) MODE="apply" ;;
    3)
      MODE="apply"
      echo "Available sections:"
      local entry id title _
      for entry in "${SECTIONS[@]}"; do
        IFS='|' read -r id title _ <<< "$entry"
        printf '  %-12s %s\n' "$id" "$title"
      done
      read -r -p "Enter comma-separated sections (e.g., users,passwords,ssh,backdoors): " ONLY_SECTIONS </dev/tty || exit 0
      ;;
    4)
      ls -1 "$WORK_DIR/backups" 2>/dev/null || echo "(no backups found)"
      read -r -p "Enter RUN_ID to undo: " UNDO_ID </dev/tty || exit 0
      run_undo "$UNDO_ID"
      ;;
    *) exit 0 ;;
  esac
}

show_help() {
  sed -n '2,28p' "$0" | sed 's/^# \{0,2\}//'
  exit 0
}

# -----------------------------------------------------------------------------
# Main Entrypoint
# -----------------------------------------------------------------------------
main() {
  if [[ -n "${CCP_CONTINUE:-}" && $EUID -eq 0 && -O "$CCP_CONTINUE" && "$CCP_CONTINUE" == "$WORK_DIR"/continue-* ]]; then
    # shellcheck disable=SC1090
    source "$CCP_CONTINUE"; rm -f -- "$CCP_CONTINUE"; unset CCP_CONTINUE
    setup_colors
    detect_os
    trap 'echo; echo "Stopped. Undo with: sudo bash $0 --undo $RUN_ID"; exit 130' INT TERM
    run_sections
    return
  fi
  while [[ $# -gt 0 ]]; do
    if [[ "$1" =~ ^--(readme|config|only|undo)$ && $# -lt 2 ]]; then
      echo "$1 needs a value (try --help)" >&2
      exit 1
    fi
    case "$1" in
      --audit)     MODE="audit"; shift ;;
      --apply)     MODE="apply"; shift ;;
      --yes|-y)    ASSUME_YES=1; shift ;;
      --no-color)  NO_COLOR=1; shift ;;
      --readme)    README_ARG="${2:-}"; shift 2 ;;
      --config)    CONFIG_FILE="${2:-}"; shift 2 ;;
      --only)      ONLY_SECTIONS="${2:-}"; shift 2 ;;
      --undo)      MODE="undo"; UNDO_ID="${2:-}"; shift 2 ;;
      --list)
        for entry in "${SECTIONS[@]}"; do
          IFS='|' read -r id title _ <<< "$entry"
          printf '  %-12s %s\n' "$id" "$title"
        done
        exit 0
        ;;
      --help|-h)   show_help ;;
      *)           echo "Unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
  done

  setup_colors
  detect_os

  if [[ $EUID -ne 0 ]]; then
    echo "Please run as root:  sudo bash $0" >&2
    exit 1
  fi

  printf '%sSystem:%s %s  |  %sDesktop:%s %s  |  %sDM:%s %s\n' \
    "$C_BLD" "$C_RST" "$OS_PRETTY" "$C_BLD" "$C_RST" "$DESKTOP" "$C_BLD" "$C_RST" "$DISPLAY_MANAGER"

  if [[ "$MODE" == "undo" ]]; then
    run_undo "$UNDO_ID"
  fi

  init_workdir
  local free_mb
  free_mb="$(df -Pm "$WORK_DIR" 2>/dev/null | awk 'NR == 2 {print $4}')"
  if [[ "$free_mb" =~ ^[0-9]+$ ]] && (( free_mb < 100 )); then
    echo "Only ${free_mb} MB free in $WORK_DIR: too little for backups. Free some space first." >&2
    exit 1
  fi
  trap 'echo; echo "Stopped. Undo with: sudo bash $0 --undo $RUN_ID"; exit 130' INT TERM

  if [[ -z "$MODE" ]]; then
    interactive_menu
  fi

  discover_readme
  confirm_scenario_inputs
  run_sections
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
