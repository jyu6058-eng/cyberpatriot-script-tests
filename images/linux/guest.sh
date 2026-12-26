#!/bin/bash
# Runs inside the practice image, started by cptest.service. Steps: 1 score at the start, README, read-only scan;
# 2 the script with answers; 3 score after a restart. It never touches or opens the scoring engine, only the report it shows to the user.
D=/root/cp-test; O=$D/out; mkdir -p "$O"; exec >> "$O/run.log" 2>&1
export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 TERM=xterm; umask 022
say() { echo "[$(date -u +%T)] $*"; { echo "cptest: $*" > /dev/ttyS0; } 2>/dev/null; }
systemctl --runtime mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null 2>&1   # nobody moves the mouse here
step=$(cat "$D/step" 2>/dev/null || echo 1)
U=$(cat "$D/user" 2>/dev/null)
[ -n "$U" ] || U=$(grep -rhoE '^\s*(autologin-user|AutomaticLogin)\s*=\s*\S+' /etc/lightdm /etc/gdm3 /usr/share/lightdm 2>/dev/null | sed 's/.*=\s*//' | grep -vxE 'true|false' | head -1)
[ -n "$U" ] || U=$(getent passwd 1000 | cut -d: -f1)
reports() { find /opt /home /root /var /usr/local /etc -xdev -type f \( -iname '*scor*report*' -o -iname 'ScoringReport*' \) -not -path "$D/*" 2>/dev/null; }
report() {   # $1 = name of the copy
  local f n=0; mkdir -p "$O/$1"
  while IFS= read -r f; do n=$((n + 1)); cp -p "$f" "$O/$1/$n-$(basename "$f")"; echo "$n $f $(stat -c '%y' "$f")" >> "$O/$1/list.txt"; done < <(reports)
  say "$1: $n report file(s)"; cat "$O/$1"/*.html 2>/dev/null | sed 's/<[^>]*>/ /g' | grep -oiE '[0-9.-]+ out of [0-9.-]+ (total )?points?( received)?|[0-9]+ out of [0-9]+ scored security issues|[0-9]+ penalt(y|ies)[^<.]{0,40}' | sort -u | head -5 | while IFS= read -r l; do say "$1 | $l"; done
}
state() { { df -h /; du -xm /var/log /var/lib/snapd /var/cache/apt 2>/dev/null | sort -n | tail -12; ls -laS /var/log | head -6; tail -n 3 /var/log/syslog | cut -c1-300; grep -h '^hosts' /etc/nsswitch.conf; cat /etc/hosts; grep -rhs stdout /etc/logstash/conf.d; grep -hs USERDEL_CMD /etc/login.defs; head -c 300 /usr/sbin/user_del; echo; } > "$O/$1/room.txt" 2>&1; { systemctl --failed --no-pager; echo; ss -tulnp; echo; systemctl list-units --type=service --state=running --no-pager --plain; echo; (docker ps -a) 2>&1; ip -br a; for u in $(systemctl --failed --plain --no-legend | cut -d" " -f1 | head -6); do echo "#### $u"; systemctl cat "$u" 2>&1 | head -40; journalctl -b -u "$u" --no-pager 2>&1 | tail -15; done; } > "$O/$1/state.txt" 2>&1; }
say "step $step, user $U, $(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r)"
case "$step" in
1)
  for i in $(seq 40); do sleep 15; [ "$(systemctl is-system-running 2>/dev/null)" != starting ] && [ "$i" -ge 14 ] && [ -n "$(reports)" ] && break; done
  report 1-start; state 1-start; mkdir -p "$O/readme"
  ls -la /opt /home /home/*/Desktop /root > "$O/readme/where.txt" 2>&1
  find /home/*/Desktop /opt -maxdepth 4 -xdev \( -iname '*readme*' -o -iname '*forensic*' \) 2>/dev/null | while IFS= read -r f; do [ -f "$f" ] && cp -L --backup=numbered "$f" "$O/readme/" 2>/dev/null; echo "$f -> $(readlink -f "$f")" >> "$O/readme/where.txt"; done
  say "facts"; bash "$D/facts-linux.sh" "$O/facts1" > "$O/facts1.log" 2>&1; say "facts done"
  [ -f "$D/only-facts" ] && { say "ALL DONE"; sync; systemctl poweroff; exit; }
  [ -f "$D/only-look" ] && say "read-only scan" && (cd "$D" && SUDO_USER=$U timeout 1500 bash ccp-script.sh --no-color --audit > "$O/audit.txt" 2>&1 < /dev/null)
  echo 2 > "$D/step"; [ -f "$D/only-look" ] && { say "ALL DONE"; sync; systemctl poweroff; exit; }
  ;&
2)
  say "the script with answers"; t=$SECONDS
  (while sleep 240; do say "still working: $(wc -l < "$O/questions.tsv" 2>/dev/null) questions, last output: $(tail -c 300 "$O/apply.txt" 2>/dev/null | tr -d "\r" | tail -n 1 | cut -c1-24)..."; sync; done) & W=$!
  (cd "$D" && SUDO_USER=$U DRIVE_LIMIT=4200 python3 answer.py rules.txt "$O/questions.tsv" -- bash ccp-script.sh --no-color --apply > "$O/apply.txt" 2>&1); r=$?; kill $W 2>/dev/null; say "script finished: exit $r, $((SECONDS - t)) s, $(wc -l < "$O/questions.tsv") questions"
  echo 3 > "$D/step"; sync; sleep 240; report 2-after; state 2-after; cp -r /root/cp-super/*.txt /root/cp-super/*.log "$O/" 2>/dev/null
  sync; systemctl reboot || reboot -f; exit
  ;;
3)
  for i in $(seq 24); do sleep 15; [ "$(systemctl is-system-running 2>/dev/null)" != starting ] && [ "$i" -ge 16 ] && break; done
  { df -h; du -xsm /var/cache/apt /var/lib/snapd /var/lib/elasticsearch /var/log /root/cp-super /var/lib/apt /usr /boot /home; ls -la /var/cache/apt/archives | tail -15; } > $O/disk.txt 2>&1; report 3-restart; state 3-restart; bash "$D/facts-linux.sh" "$O/facts2" > "$O/facts2.log" 2>&1; for k in 1 2 3 4; do say "$((k * 5)) min later: $(df -m / | awk 'NR == 2 {print $4 " MB free, " $5}'), system log $(stat -c %s /var/log/syslog 2>/dev/null) bytes, failed: $(systemctl --failed --plain --no-legend | awk '{print $1}' | xargs)"; [ $k = 4 ] || sleep 300; done; report 4-later; state 4-later; echo 4 > "$D/step"; say "ALL DONE"; sync; systemctl poweroff || poweroff -f ;;
esac
