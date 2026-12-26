#!/bin/sh
# Runs inside a FreeBSD practice image (started by /usr/local/etc/rc.d/cptest). Steps as in guest.sh; base system only, no Python needed.
D=/root/cp-test; O=$D/out; mkdir -p $O; exec >> $O/run.log 2>&1
export HOME=/root PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin LC_ALL=C.UTF-8 TERM=xterm; umask 022
say() { echo "[$(date -u +%T)] $*"; { echo "cptest: $*" > /dev/ttyu0; } 2>/dev/null; }
save() { for d in ada1 ada2 ada0 da1 vtbd1; do mkdir -p /mnt/cpres; mount_msdosfs /dev/${d}s1 /mnt/cpres 2>/dev/null && { tar -C $D -czf /mnt/cpres/out.tgz out; umount /mnt/cpres; sync; return; }; done; say "no result disk: $(ls /dev | grep -E '^(ada|da|vtbd)' | xargs)"; }
reports() { find /opt /home /usr/home /root /var /usr/local /etc -type f \( -iname '*scor*report*' -o -iname 'ScoringReport*' \) -not -path "$D/*" 2>/dev/null; }
report() { mkdir -p $O/$1; n=0; reports | while IFS= read -r f; do n=$((n + 1)); cp -p "$f" "$O/$1/$n-$(basename "$f")"; echo "$n $f" >> $O/$1/list.txt; done
  say "$1: $(ls $O/$1 | wc -l | xargs) file(s)"; cat $O/$1/*.html 2>/dev/null | sed 's/<[^>]*>/ /g' | grep -oiE '[0-9.-]+ out of [0-9.-]+ (total )?points?( received)?|[0-9]+ out of [0-9]+ scored security issues|[0-9]+ penalt(y|ies)[^<.]{0,40}' | sort -u | head -5 | while IFS= read -r l; do say "$1 | $l"; done; }
state() { { service -e; sockstat -4 -6 -l; ifconfig; ps axww; } > $O/$1/state.txt 2>&1; }
step=$(cat $D/step 2>/dev/null || echo 1); U=$(cat $D/user 2>/dev/null)
say "step $step, user $U, $(uname -srm)"
case $step in
1) i=0; while [ $i -lt 24 ]; do sleep 15; i=$((i + 1)); [ $i -ge 14 ] && [ -n "$(reports)" ] && break; done
   report 1-start; state 1-start; mkdir -p $O/readme; ls -la /opt /home /usr/home /home/*/Desktop /root > $O/readme/where.txt 2>&1
   find /home/*/Desktop /home/* /opt /usr/local/aeacus -maxdepth 4 \( -iname '*readme*' -o -iname '*forensic*' \) 2>/dev/null | head -60 | while IFS= read -r f; do [ -f "$f" ] && cp -L "$f" "$O/readme/$(echo "$f" | tr '/ ' '__')" 2>/dev/null; done
   echo 2 > $D/step
   if [ -f $D/only-look ]; then say "read-only scan"; (cd $D; SUDO_USER=$U timeout 1200 sh ccp-freebsd.sh --audit > $O/audit.txt 2>&1 < /dev/null); say "ALL DONE"; save; shutdown -p now; exit; fi ;;
esac
[ "$(cat $D/step)" = 2 ] && [ "$step" != 3 ] && {
  say "the script with answers"; cd $D; mkfifo in; : > $O/apply.txt; : > $O/questions.tsv
  (sleep 100000 > in &) ; SUDO_USER=$U script -q -t 0 $O/apply.txt sh ccp-freebsd.sh --apply --config $D/lists.conf $([ -f $D/readme.txt ] && echo "--readme $D/readme.txt") < in > /dev/null 2>&1 & P=$!
  n=0; t0=$(date +%s)
  while kill -0 $P 2>/dev/null; do
    sleep 1; c=$(grep -c '\[y/N\]' $O/apply.txt)
    if [ "$c" -gt "$n" ] && tail -c 400 $O/apply.txt | tail -n 1 | grep -q '\[y/N\][: ]*$'; then
      q=$(tail -c 1500 $O/apply.txt | tail -n 1 | tr -d '\r'); a=""
      while IFS= read -r r; do case $r in "#"*|"") ;; "default "*) [ -n "$a" ] || a=${r#default } ;; *) [ -n "$a" ] || { echo "$q" | grep -qiE -- "${r#? }" && a=${r%% *}; } ;; esac; done < $D/rules.txt
      printf '%s\t%s\n' "${a:-n}" "$q" >> $O/questions.tsv; echo "${a:-n}" > in; n=$c
    fi
    s=$(($(date +%s) - t0)); [ $((s / 180)) -gt "${last:-0}" ] && { last=$((s / 180)); say "after $s s: $(tail -c 600 $O/apply.txt | tr -d '\r' | grep . | tail -n 1 | cut -c1-150)"; save; }
    [ $(($(date +%s) - t0)) -gt 3600 ] && { say "the script took too long"; kill $P; }
  done
  pkill -f 'sleep 100000'; say "script finished: $(($(date +%s) - t0)) s, $(wc -l < $O/questions.tsv | xargs) questions"; echo 3 > $D/step; sleep 240; report 2-after; state 2-after; cp /root/ccp-freebsd/*.txt $O/ 2>/dev/null; save; shutdown -r now; exit; }
sleep 300; report 3-restart; state 3-restart; echo 4 > $D/step; say "ALL DONE"; save; shutdown -p now
