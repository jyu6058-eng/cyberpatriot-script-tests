#!/bin/sh
# answer-bsd.sh RULES LOG TRANSCRIPT SECONDS COMMAND... : runs a command on a terminal and answers its questions, as answer.py does (base system only).
# RULES: "y REGEX" or "n REGEX", the first match wins; "default y" or "default n" for the rest. Ends with 3 when a question stays without an answer.
R=$1; L=$2; T=$3; MAX=$4; shift 4; D=$(mktemp -d); mkfifo $D/in; : > "$L"; : > "$T"
sleep 100000 > $D/in & H=$!
script -q -t 0 "$T" "$@" < $D/in > /dev/null 2>&1 & C=$!
n=0; t0=$(date +%s); size=0; moved=$t0; rc=0
while kill -0 $C 2>/dev/null; do
  sleep 0.3; now=$(date +%s); s=$(stat -f %z "$T"); [ "$s" = "$size" ] || { size=$s; moved=$now; }
  q=$(tail -c 3000 "$T" | tail -n 1 | tr -d '\r')
  if echo "$q" | grep -qE '\[(y/N|Y/n)\]: *$'; then
    c=$(grep -cE '\[(y/N|Y/n)\]: ' "$T")   # each question is answered once, also when its line is seen twice
    if [ "$c" -gt "$n" ]; then
      a=""
      while IFS= read -r r; do case $r in "#"*|"") ;; "default "*) [ -n "$a" ] || a=${r#default } ;; *) [ -n "$a" ] || { echo "$q" | grep -qiE -- "${r#? }" && a=${r%% *}; } ;; esac; done < "$R"
      printf '%s\t%s\n' "${a:-n}" "$q" >> "$L"; echo "${a:-n}" > $D/in; n=$c; moved=$now
    fi
  fi
  [ $((now - moved)) -gt 240 ] && echo "$q" | grep -qE '[]:?)] *$' && { echo "STUCK at: $q"; rc=3; kill $C; break; }
  [ $((now - t0)) -gt "$MAX" ] && { echo "TOO LONG, last line: $q"; rc=4; kill $C; break; }
done
kill $H 2>/dev/null; rm -rf $D; echo "answered $(wc -l < "$L" | xargs) question(s) in $(($(date +%s) - t0)) s"; exit $rc
