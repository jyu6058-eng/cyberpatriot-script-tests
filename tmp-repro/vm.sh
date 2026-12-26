#!/bin/sh
# inside the machine: apply, audit, undo, again and again
pw useradd alice -m -G wheel 2>/dev/null; echo 'Good!Pass2026x' | pw usermod alice -h 0; printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="none"\nCRITICAL_SERVICES="ssh"\n' > /root/t.conf; W=/root/ccp-freebsd/backups
for s in old new; do ok=0; same=0; bad=0; i=0
  while [ $i -lt 20 ]; do i=$((i + 1)); rm -rf "$W"
    ( CCP_LIB=1; . /root/r/$s.sh; ask() { EDIT_ERR=0; [ "$MODE" = apply ]; }; ask_lists() { :; }; main --apply --config /root/t.conf --only firewall ) > /root/a.out 2>&1
    a=$(ls "$W"); m1=$(wc -l < "$W/$a/manifest"); t1=$(date +%S); sh /root/r/$s.sh --audit --config /root/t.conf --only firewall > /root/b.out 2>&1; id2=$(sed -n 's/.*findings-\(.*\)\.txt.*/\1/p' /root/b.out | tail -1); b=$(ls "$W" 2>/dev/null)
    sh /root/r/$s.sh --undo "$(ls "$W" 2>/dev/null | tail -n 1)" > /root/u.out 2>&1
    st=$(pfctl -s info 2>/dev/null | sed -n 's/^Status: \([A-Za-z]*\).*/\1/p'); [ "$a" = "$id2" ] && same=$((same + 1))
    if [ "$st" = Disabled ] && [ ! -s /etc/pf.conf ]; then ok=$((ok + 1)); r=ok; else bad=$((bad + 1)); r="BAD ($(head -1 /root/u.out))"; fi
    echo "$s $i: apply=$a (manifest $m1 lines) audit=$id2 left=[$b] pf=$st $r"
    pfctl -d 2>/dev/null; rm -f /etc/pf.conf; sysrc pf_enable=NO > /dev/null
  done
  echo "RESULT $s: $ok ok, $bad bad, $same times the same name"
done
