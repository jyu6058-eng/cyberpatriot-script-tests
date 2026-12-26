#!/usr/bin/env bash
# Checks how ccp-script.sh and ccp-freebsd.sh read their options. Runs on Ubuntu as a normal user.
#   bash tests/cli-options.sh
# The scripts are loaded, not started. The steps that follow the option parser are replaced by a stop that prints
# what was understood, so even a broken parser cannot reach an audit, an apply or an undo.
# shellcheck disable=SC2016  # the quoted programs are for the inner shells
set -uo pipefail
[[ "$(id -u)" -ne 0 ]] || { echo "Run this test as a normal user, not as root." >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LINUX="$ROOT/scripts/ccp-script.sh"; BSD="$ROOT/scripts/ccp-freebsd.sh"
unset CCP_CONTINUE CCP_LIB
PASSED=0 FAILED=0

# These names are real sections, so an expanded * would look like a valid list
DIR="$(mktemp -d)" || exit 1
trap 'rm -rf "$DIR"' EXIT
cd "$DIR" && touch users ssh || exit 1

LINUX_LOAD='
  source "$1" || exit 98
  shift
  reached() { echo "REACHED mode=$MODE only=[$ONLY_SECTIONS] config=[$CONFIG_FILE] readme=[$README_ARG] undo=[$UNDO_ID] yes=$ASSUME_YES" >&2; exit 99; }
  for f in setup_colors detect_os init_workdir run_undo discover_readme confirm_scenario_inputs run_sections; do
    eval "$f() { reached; }"
  done
'
BSD_LOAD='
  CCP_LIB=1
  . "$1" || exit 98
  shift
  reached() { echo "REACHED mode=$MODE only=[$ONLY] config=[$CONFIG] readme=[$README] undo=[$UNDO_ID] yes=$YES" >&2; exit 99; }
  uname() { reached; }   # the first step after the parser, its empty answer also ends the run as "not FreeBSD"
  undo() { reached; }
  mkdir() { reached; }
'
linux() { bash -c "$LINUX_LOAD"' main "$@"' cli-options "$LINUX" "$@"; }
bsd() { sh -c "$BSD_LOAD"' main "$@"' cli-options "$BSD" "$@"; }
menu() { # menu CHOICE LIST [MODE]   types these answers into the Linux menu
  printf '%s\n' "$1" "$2" "${3:-}" | bash -c "$LINUX_LOAD"'
    C_BLD="" C_CYN="" C_RST=""
    ONLY_SECTIONS="${MENU_ONLY:-}"
    eval "$(declare -f interactive_menu | sed "s#< */dev/tty#<\&0#g")"
    interactive_menu
    reached' cli-options "$LINUX"
}

report() { # report LABEL OUTPUT command...
  local label="$1" output="$2"; shift 2
  if "$@"; then
    PASSED=$((PASSED + 1)); echo "PASS $label"
  else
    FAILED=$((FAILED + 1)); echo "FAIL $label"; printf '%s\n' "$output" | sed 's/^/       /'
  fi
}
is_refused() { [[ "$1" -eq 1 && "$2" == *"$3"* && "$2" != *REACHED* ]]; }
is_reached() { [[ "$1" == *"REACHED $2"* ]]; }
is_shown() { [[ "$1" -eq 0 && "$2" == *"$3"* && "$2" != *cp-super-harden* ]]; }
# shellcheck disable=SC2053  # the last line is compared with a pattern
is_framed() { [[ "$(head -n 1 <<< "$1")" == ====*==== && "$(tail -n 1 <<< "$1")" == $2 ]]; }
is_hidden() { [[ -n "$1" && "$1" != *"$2"* ]]; }

# ON=linux or ON=bsd limits a check to one script
refused() { # refused TEXT args...   status 1 and TEXT on standard error, before any other step
  local text="$1" p err rc; shift
  for p in ${ON:-linux bsd}; do
    err="$("$p" "$@" 2>&1 >/dev/null </dev/null)"; rc=$?
    report "$p refuses:$(printf " '%s'" "$@")" "status $rc, $err" is_refused "$rc" "$err" "$text"
  done
}
accepted() { # accepted STATE args...   the parser ends with STATE
  local state="$1" p err; shift
  for p in ${ON:-linux bsd}; do
    err="$("$p" "$@" 2>&1 >/dev/null </dev/null)"
    report "$p accepts:$(printf " '%s'" "$@")" "$err" is_reached "$err" "$state"
  done
}
menu_refused() { # menu_refused TEXT LIST
  local err rc
  err="$(menu "${4:-3}" "$2" "${3:-}" 2>&1 >/dev/null)"; rc=$?
  report "menu refuses: '$2'" "status $rc, $err" is_refused "$rc" "$err" "$1"
}
menu_accepted() { # menu_accepted STATE LIST
  local err
  err="$(menu 3 "$2" "${3:-}" 2>&1 >/dev/null)"
  report "menu accepts: '$2'" "$err" is_reached "$err" "$1"
}

ID=20260101-000000

# Conflicting modes in every order
together='cannot be used together'
refused "$together" --audit --apply
refused "$together" --apply --audit
refused "$together" --audit --undo "$ID"
refused "$together" --undo "$ID" --audit
refused "$together" --apply --undo "$ID"
refused "$together" --undo "$ID" --apply
refused "$together" --audit --yes --only users --apply
refused 'Unknown option: --audti' --audti --only users
refused '--config can be used only once' --config a --apply --config b
refused '--readme can be used only once' --readme a --audit --readme b
refused '--undo can be used only once' --undo "$ID" --undo "$ID-2"
for bad in '../20260101-000000' '20260101' '20260101-000000-' '20260101-000000x' $'20260101-000000\nbad'; do
  refused 'Not a valid run ID' --undo "$bad"
done
refused '--undo cannot be used with' --undo "$ID" --only users
refused '--undo cannot be used with' --only users --undo "$ID"
refused '--undo cannot be used with' --config x --undo "$ID"
refused '--undo cannot be used with' --undo "$ID" --readme x
refused '--undo cannot be used with' --yes --undo "$ID"

# Values
for o in --config --check-config --readme --only --undo; do
  refused "$o needs a value" "$o"
  refused "$o needs a value" "$o" ''
  refused "$o needs a value" "$o" '  '
  refused "$o needs a value" "$o" --audit
  refused "$o needs a value" "$o" -y
done
refused '--only needs a value' --apply --only

# Section lists
for l in ',' ',users' 'users,,ssh' 'users, ,ssh' 'users,,'; do refused 'has an empty name' --audit --only "$l"; done
for l in nosuch users,nosuch nosuch,users 'users nosuch' '*' 'users,*' 'u*' '[u]sers' 'user?' ../users 'users|ssh'; do
  refused 'Unknown section: ' --audit --only "$l"
done
refused 'Unknown section: nosuch' --audit --only users --only nosuch
ON=linux refused 'Unknown section: sudo ' --audit --only sudo      # a FreeBSD name
ON=bsd refused 'Unknown section: sudoers ' --audit --only sudoers  # a Linux name

accepted 'mode=audit only=[users ssh]' --audit --only users,ssh
accepted 'mode=audit only=[users ssh]' --only 'users, ssh' --audit
accepted 'mode=audit only=[users ssh]' --audit --only 'users ssh'
accepted 'mode=audit only=[users ssh kernel]' --audit --only 'users,ssh kernel'
accepted 'mode=audit only=[users ssh]' --audit --only users,ssh,
accepted 'mode=audit only=[users ssh]' --audit --only Users,SSH
accepted 'mode=audit only=[users ssh kernel]' --only users,ssh --audit --only ssh,kernel,users
accepted 'mode=audit only=[]' --audit --audit
accepted 'mode= only=[]'
accepted 'mode=apply only=[ssh] config=[my lists.conf] readme=[none] undo=[] yes=1' --apply --yes --config 'my lists.conf' --readme none --only ssh
accepted "mode=undo only=[] config=[] readme=[] undo=[$ID] yes=0" --undo "$ID"
accepted "mode=undo only=[] config=[] readme=[] undo=[$ID-2] yes=0" --undo "$ID-2"
ON=linux accepted 'mode=audit only=[users]' --no-color --audit --only users

# --list needs no rights, and every name it shows is accepted
for p in linux bsd; do
  out="$("$p" --list 2>&1 </dev/null)"; rc=$?
  report "$p --list" "status $rc, $out" is_shown "$rc" "$out" users
  names="$(awk '{print $1}' <<< "$out" | paste -sd ' ' -)"
  ON="$p" accepted "mode=audit only=[$names]" --audit --only "${names// /,}"
done

# --help prints the top of the file, so it needs a real start. The --list after it ends the run if --help does not
out="$(bash "$LINUX" --help --list 2>&1 </dev/null)"; rc=$?
report "linux --help" "status $rc, $out" is_shown "$rc" "$out" 'ccp-script.sh --audit'
report "linux --help shows --check-config" "$out" is_shown "$rc" "$out" 'ccp-script.sh --check-config FILE'
report "linux --help starts and ends with the line of =" "$out" is_framed "$out" '=*='
out="$(sh "$BSD" --help --list 2>&1 </dev/null)"; rc=$?
report "bsd --help" "status $rc, $out" is_shown "$rc" "$out" 'ccp-freebsd.sh --audit'
report "bsd --help shows --check-config" "$out" is_shown "$rc" "$out" 'ccp-freebsd.sh --check-config FILE'
report "bsd --help starts with the line of = and ends with the folder" "$out" is_framed "$out" 'Reports and backups: /root/ccp-freebsd/'

# "Run specific sections only" in the Linux menu
menu_refused 'No section chosen' ''
menu_refused 'No section chosen' '  '
menu_refused 'has an empty name' users,,ssh
menu_refused 'Unknown section: nosuch' users,nosuch
menu_refused 'Unknown section: ' '*'
menu_accepted 'mode=audit only=[users ssh]' 'users, ssh'
menu_accepted 'mode=audit only=[users ssh]' 'users, ssh' audit
menu_accepted 'mode=apply only=[users ssh]' 'users, ssh' apply
menu_refused 'Unknown choice' 'users,ssh' yes
MENU_ONLY=users menu_refused 'Sections already set' 'ssh'
MENU_ONLY=users menu_refused '--undo cannot be used with' "$ID" '' 4

# Config files
checked() { # checked TEXT args...   status 0 and TEXT, before any other step
  local text="$1" p out rc; shift
  for p in ${ON:-linux bsd}; do
    out="$("$p" "$@" 2>&1 </dev/null)"; rc=$?
    report "$p shows '$text':$(printf " '%s'" "$@")" "status $rc, $out" is_shown "$rc" "$out" "$text"
  done
}
hidden() { # hidden TEXT FILE   --check-config says something, but never TEXT
  local p out
  for p in ${ON:-linux bsd}; do
    out="$("$p" --check-config "$2" 2>&1 </dev/null)"
    report "$p does not show '$1': $2" "$out" is_hidden "$out" "$1"
  done
}
parsed() { # parsed SCRIPT FILE   what a normal run reads from FILE
  case "$1" in
    linux) bash -c "$LINUX_LOAD"' MODE="$2"; load_config_file "$1"
      printf "%s|" "$AUTHORIZED_ADMINS" "$AUTHORIZED_USERS" "$CRITICAL_SERVICES$README_SVC_NONE" "$REQUIRED_SOFTWARE" "$EXTRA_PORTS" "$NEW_PASSWORD"' cli-options "$LINUX" "$2" "${3:-audit}" ;;
    bsd) sh -c "$BSD_LOAD"' finding() { printf "%s\n" "$*"; }
      MODE="$2"; load_config "$1"
      printf "%s|" "$AUTHORIZED_ADMINS" "$AUTHORIZED_USERS" "$CRITICAL_SERVICES$SERVICES_KNOWN" "$REQUIRED_SOFTWARE" "$EXTRA_PORTS" "$NEW_PASSWORD"' cli-options "$BSD" "$2" "${3:-audit}" ;;
  esac 2>&1 </dev/null
}
readme() { # readme SCRIPT README   the step that looks for the README, up to the point where it would be read
  case "$1" in
    linux) bash -c "${LINUX_LOAD/discover_readme /}"' readme_as_text() { reached; }; parse_readme_file() { reached; }; fetch_readme_url() { reached; }
      README_ARG="$1"; discover_readme' cli-options "$LINUX" "$2" ;;
    bsd) sh -c "$BSD_LOAD"' finding() { :; }; load_readme() { reached; }
      README="$1"; find_readme' cli-options "$BSD" "$2" ;;
  esac 2>&1 </dev/null
}

lf='AUTHORIZED_ADMINS="alice dave"   # the captain
AUTHORIZED_USERS=bob # member

# a comment
CRITICAL_SERVICES="none"
REQUIRED_SOFTWARE=""
EXTRA_PORTS="8080/tcp"
NEW_PASSWORD="Str0ng! Pa"ss#9x"'
printf '%s\n' "$lf" > lf.conf
printf '\357\273\277%s' "${lf//$'\n'/$'\r\n'}" > windows.conf        # no line end after the last line
printf '\357\273\277%s\r\n' "${lf//$'\n'/$'\r\n'}" > windows-end.conf
for f in lf.conf windows.conf windows-end.conf; do
  for p in linux bsd; do
    out="$(parsed "$p" "$f")"
    report "$p reads $f" "$out" test "$out" = 'alice dave|bob|1||8080/tcp|Str0ng! Pa"ss#9x|'
  done
  checked 'Authorized admins: alice dave' --check-config "$f"
  checked 'Authorized users:  bob' --check-config "$f"
  checked 'Critical services: none' --check-config "$f"
  checked 'Custom ports:      8080/tcp' --check-config "$f"
  checked 'New password:      given (not shown)' --check-config "$f"
  checked 'Compare every list with your README' --check-config "$f"
  hidden 'Str0ng' "$f"
done
ON=linux checked 'Authorized users:  bob' --no-color --check-config lf.conf
ON=bsd refused 'Unknown option: --no-color' --no-color --check-config lf.conf

# Empty, none and missing are three different things
printf 'AUTHORIZED_ADMINS=""\nAUTHORIZED_USERS="none"\nNEW_PASSWORD=""   (optional: a remark)\n' > template.conf
checked 'Authorized admins: not known (empty)' --check-config template.conf
checked 'Authorized users:  none' --check-config template.conf
checked 'Critical services: not known (not in the file)' --check-config template.conf
checked 'New password:      none given' --check-config template.conf
: > empty.conf
checked 'Authorized users:  not known (not in the file)' --check-config empty.conf

# Mistakes: the number of the line, never its text
wrong() { # wrong TEXT LINE   LINE is the second line of the file
  printf 'AUTHORIZED_ADMINS="alice"\n%s\n' "$2" > wrong.conf
  refused "$1" --check-config wrong.conf
  hidden 'Hunter2' wrong.conf
  hidden 'Authorized admins:' wrong.conf
}
wrong 'Line 2: not in the form' 'Hunter2'
wrong 'Line 2: no setting name' '="Hunter2"'
wrong 'Line 2: unknown setting name' 'Hunter2="x"'
wrong 'Line 2: unknown setting name' 'PASSWORD="Hunter2"'
wrong 'Line 2: unknown setting name' "Pass'word=\"Hunter2\""
wrong 'Line 2: AUTHORIZED_ADMINS is set more than once' 'AUTHORIZED_ADMINS="Hunter2"'
wrong 'Line 2: the quote is not closed' 'NEW_PASSWORD="Hunter2'
wrong 'Line 2: the quote is not closed' 'AUTHORIZED_USERS="Hunter2'
wrong 'Line 2: a quote inside a value' 'AUTHORIZED_USERS=Hunter2"'
wrong 'Line 2: text after the closing quote' 'AUTHORIZED_USERS="bob" NEW_PASSWORD="Hunter2"'
wrong 'Line 2: text after the closing quote' 'NEW_PASSWORD="Hunter2"#x'
wrong 'AUTHORIZED_USERS: one word is not' 'AUTHORIZED_USERS=bob NEW_PASSWORD=Hunter2'
wrong 'CRITICAL_SERVICES: one word is not' 'CRITICAL_SERVICES="ssh Hunter2!"'
wrong 'EXTRA_PORTS: one word is not' 'EXTRA_PORTS="Hunter2"'
wrong 'EXTRA_PORTS: one word is not' 'EXTRA_PORTS="99999/tcp"'
wrong 'EXTRA_PORTS: one word is not' 'EXTRA_PORTS="0/tcp"'
wrong 'EXTRA_PORTS: one word is not' 'EXTRA_PORTS="8001:8000/tcp"'
wrong 'Line 2: unknown setting name' 'AUTHORIZED_ USERS="Hunter2"'
wrong 'Line 2: ambiguous password comment' 'NEW_PASSWORD="Hunter2" # the "new" one'
wrong 'Line 2: use quotes around' 'NEW_PASSWORD=Hunter2 # a comment'
wrong 'AUTHORIZED_USERS: none cannot be combined' 'AUTHORIZED_USERS="none Hunter2"'
wrong 'CRITICAL_SERVICES: none cannot be combined' 'CRITICAL_SERVICES="ssh None"'
printf 'AUTHORIZED_ADMINS=none\n' > no-admin.conf
ON=linux refused 'Linux would treat none as a login' --check-config no-admin.conf
ON=bsd checked 'Authorized admins: none' --check-config no-admin.conf
printf '  AUTHORIZED_USERS = "bob"\nEXTRA_PORTS="1/tcp 6000:6100/udp 65535"\n' > ports.conf
checked 'Authorized users:  bob' --check-config ports.conf
checked 'Custom ports:      1/tcp 6000:6100/udp 65535' --check-config ports.conf

# Neither running mode may bypass the format check. Only the loader runs here.
printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_ADMINS="dave"\nHunter2\nHunter2="x"\n' > twice.conf
printf 'AUTHORIZED_ADMINS="alice"\nEXTRA_PORTS="70000/tcp"\nNEW_PASSWORD="Hunter2"\n' > invalid-port.conf
printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="none bob"\nNEW_PASSWORD="Hunter2"\n' > mixed.conf
printf 'AUTHORIZED_ADMINS="alice"\nNEW_PASSWORD="Hunter2\n' > quotation.conf
for p in linux bsd; do
  for mode in audit apply; do
    for file in twice.conf invalid-port.conf mixed.conf quotation.conf; do
      out="$(parsed "$p" "$file" "$mode")"; rc=$?
      report "$p: $mode rejects $file" "$out" is_refused "$rc" "$out" "The config file has mistakes"
      report "$p: $mode hides private values in $file" "$out" is_hidden "$out" Hunter2
    done
    out="$(parsed "$p" windows.conf "$mode")"; rc=$?
    report "$p: $mode keeps the validated lists" "$out" test "$rc:${out%%8080*}" = '0:alice dave|bob|1||'
  done
done

# The file is data
printf '%s\n' 'AUTHORIZED_ADMINS="alice"' 'NEW_PASSWORD="$(touch ran1)`touch ran2`"' '# $(touch ran3)' > data.conf
checked 'Authorized admins: alice' --check-config data.conf
hidden 'touch' data.conf
printf '%s\n' '$(touch ran4)="x"' 'AUTHORIZED_USERS="$(touch${IFS}ran5) * ;touch ran6"' 'touch ran7' > code.conf
refused 'Line 1: unknown setting name' --check-config code.conf
hidden 'touch' code.conf
for p in linux bsd; do parsed "$p" data.conf >/dev/null; parsed "$p" code.conf >/dev/null; done
report "nothing in a config file is run" "$(compgen -G 'ran*')" test -z "$(compgen -G 'ran*')"

# Regular files only. /dev/null stands for a FIFO, which would hang the test if the check were gone
for f in "$DIR" /dev/null nosuch.conf; do
  refused 'Cannot read' --check-config "$f"
  for p in linux bsd; do
    out="$(parsed "$p" "$f")"; rc=$?
    report "$p: a normal run refuses the config $f" "status $rc, $out" is_refused "$rc" "$out" 'Cannot read'
    out="$(readme "$p" "$f")"; rc=$?
    report "$p refuses the README $f" "status $rc, $out" is_refused "$rc" "$out" 'Cannot read'
  done
done
for p in linux bsd; do out="$(readme "$p" lf.conf)"; report "$p accepts a README file" "$out" is_reached "$out" 'mode='; done
out="$(readme linux https://example.invalid/README.html)"; report "linux accepts a README address" "$out" is_reached "$out" 'mode='
out="$(readme bsd none)"; rc=$?; report "bsd accepts --readme none" "status $rc, $out" test "$rc:$out" = 0:

# No system section or network command is called here. Do not let a failed
# converter pass off partial output, or a shortcut stand in for the README.
printf 'Keep the required service.\n' > 'Practice README.txt'
printf ' \t\n' > whitespace.txt
printf 'placeholder\n' > sample.pdf
printf 'placeholder\n' > shortcut.desktop
printf 'placeholder\n' > parser-error.txt
printf 'AUTHORIZED_ADMINS="alice"\nAUTHORIZED_USERS="none"\nCRITICAL_SERVICES="ssh"\n' > safe.conf
linux_doc() {
  bash -c "${LINUX_LOAD/discover_readme /}"'
    WORK_DIR=$PWD
    MODE=apply
    CONFIG_FILE="$1"; README_ARG="$2"
    fetch_readme_url() { echo "FETCH CALLED" >&2; return 1; }
    read_readme_link() { echo "SHORTCUT CALLED" >&2; return 1; }
    pdftotext() { echo "partial result"; return 1; }
    parse_readme_file() {
      [[ "$1" != parser-error.txt ]] || return 1
      README_TEXT=$(cat "$1")
      AUTHORIZED_ADMINS=other; AUTHORIZED_USERS=other; README_USERS_NONE=0; CRITICAL_SERVICES=web
    }
    discover_readme
    printf "REACHED %s|%s|%s|%s|%s" "$AUTHORIZED_ADMINS" "$AUTHORIZED_USERS" "$README_USERS_NONE" "$CRITICAL_SERVICES" "$README_TEXT"
  ' cli-options "$LINUX" "$1" "$2" 2>&1 </dev/null
}
bsd_doc() {
  sh -c "$BSD_LOAD"'
    TMP=$PWD
    MODE=apply; README="$1"
    finding() { :; }
    find_readme
    printf "REACHED %s" "$(cat "$TMP/readme")"
  ' cli-options "$BSD" "$1" 2>&1 </dev/null
}
for f in empty.conf whitespace.txt sample.pdf shortcut.desktop; do
  out="$(linux_doc safe.conf "$f")"; rc=$?
  report "linux: supplied README must be usable ($f)" "$out" is_refused "$rc" "$out" 'README'
  out="$(bsd_doc "$f")"; rc=$?
  report "bsd: supplied README must be usable ($f)" "$out" is_refused "$rc" "$out" 'README'
done
out="$(linux_doc safe.conf parser-error.txt)"; rc=$?
report "linux: a failed README parser stops the run" "$out" is_refused "$rc" "$out" 'Could not parse'
out="$(linux_doc safe.conf 'https://example.invalid/private-reference')"; rc=$?
report "linux: config with URL needs the local README" "$out" is_refused "$rc" "$out" 'local document'
report "linux: config with URL stays offline" "$out" is_hidden "$out" 'FETCH CALLED'
report "linux: does not print the supplied link" "$out" is_hidden "$out" private-reference
out="$(linux_doc '' 'https://example.invalid/private-reference')"; rc=$?
report "linux: failed explicit download stops the run" "$out" is_refused "$rc" "$out" 'Could not fetch'
out="$(linux_doc safe.conf 'Practice README.txt')"; rc=$?
report "linux: instructions come from the README, lists and none flag from the config" "$out" test "$rc:$out" = '0:REACHED alice||1|ssh|Keep the required service.'
out="$(bsd_doc 'Practice README.txt')"; rc=$?
report "bsd: loads a local document with spaces in its name" "$out" test "$rc:$out" = '0:REACHED Keep the required service.'

# Use the actual parser with synthetic documents, account data and service names.
# The parser may use Python 3 or its built-in fallback. Exercise both when available.
actual_doc() {
  bash -c "${LINUX_LOAD/discover_readme /}"'
    WORK_DIR=$PWD
    CONFIG_FILE=safe.conf; README_ARG="$1"; MODE=audit
    awk() { if [[ "${!#}" == /etc/passwd ]]; then echo alice; else command awk "$@"; fi; }
    ls() { echo ssh.service; }
    if [[ "$2" == fallback ]]; then
      command() { if [[ "$*" == "-v python3" ]]; then return 1; fi; builtin command "$@"; }
    fi
    discover_readme
    printf "REACHED %s|%s|%s|%s|%s" "$AUTHORIZED_ADMINS" "$AUTHORIZED_USERS" "$README_USERS_NONE" "$CRITICAL_SERVICES" "$README_TEXT"
  ' cli-options "$LINUX" "$1" "$2" 2>&1 </dev/null
}
printf '%s\n' '<h1>Practice lab</h1><p>You must keep the required calendar service running.</p>' \
  '<h2>Authorized Administrators</h2><ul><li>other</li></ul>' > 'Example README.html'
for parser in normal fallback; do
  out="$(actual_doc 'Example README.html' "$parser")"; rc=$?
  report "linux: $parser parser keeps the config lists" "$out" test "$rc:${out%%1|ssh|*}" = '0:REACHED alice||'
  report "linux: $parser parser extracts the required service sentence" "$out" is_reached "$out" 'alice||1|ssh|'
  report "linux: $parser parser keeps the instruction" "$out" test "${out#*calendar service}" != "$out"
done

guest() {
  bash -c "$LINUX_LOAD"'
    uname() { echo "$kernel"; }
    kernel=$1; OS_ID=$2; MODE=$3
    check_linux_guest
    echo REACHED
  ' cli-options "$LINUX" "$@" 2>&1 </dev/null
}
for distro in ubuntu linuxmint debian; do
  out="$(guest Linux "$distro" apply)"; rc=$?
  report "linux: recognizes $distro" "$out" test "$rc:$out" = 0:REACHED
done
for distro in fedora alpine unknown ''; do
  out="$(guest Linux "$distro" apply)"; rc=$?
  report "linux: no system sections on '$distro'" "$out" is_refused "$rc" "$out" 'Expected Debian'
done
out="$(guest FreeBSD debian apply)"; rc=$?
report "linux: a non-Linux guest is never accepted" "$out" is_refused "$rc" "$out" 'requires Linux'
out="$(guest Linux unknown undo)"; rc=$?
report "linux: damaged release metadata does not block recovery" "$out" test "$rc:$out" = 0:REACHED

# --check-config stands alone
for o in --audit --apply; do
  refused "$together" --check-config lf.conf "$o"
  refused "$together" "$o" --check-config lf.conf
done
refused "$together" --check-config lf.conf --undo "$ID"
refused "$together" --undo "$ID" --check-config lf.conf
for o in '--config lf.conf' '--readme lf.conf' '--readme none' '--only users' --yes -y; do
  # shellcheck disable=SC2086  # an option and its value
  refused '--check-config cannot be used with' --check-config lf.conf $o
  # shellcheck disable=SC2086
  refused '--check-config cannot be used with' $o --check-config lf.conf
done
refused 'can be used only once' --check-config lf.conf --check-config template.conf

# Both parsers must be able to read the copy distributed with the guide.
sample="$ROOT/cp-practice-playbook/examples/practice.conf.example"
checked 'Authorized admins: not known (empty)' --check-config "$sample"
checked 'Authorized users:  not known (empty)' --check-config "$sample"
checked 'Critical services: not known (empty)' --check-config "$sample"
checked 'New password:      none given' --check-config "$sample"

# Matching names in the current directory must not change README arguments.
touch page1.txt || exit 1
out="$(bash -c "$LINUX_LOAD"'
  readme_about() { printf "<%s>" "$@"; return 2; }
  keep_by_readme() { RISK=""; printf "<%s>" "$@"; return 1; }
  readme_keywords check "* [u]sers ?sh" "web site"
  printf "rc=%s" "$?"
  readme_keywords keep "users
    ?sh" "/opt/two words"
  printf "rc=%s" "$?"
' cli-options "$LINUX")"
report "linux: README keywords are literal and preserve result codes" "$out" test "$out" = '<web site><*><[u]sers><?sh>rc=2</opt/two words><users><?sh>rc=1'
out="$(bash -c "$LINUX_LOAD"'
  keep_by_readme() { RISK=""; printf "<%s>" "$@"; [[ "$1" == "/a folder/page[1].txt" ]]; }
  paths=("/a folder/page[1].txt" "/opt/two words.txt")
  filter_by_readme paths
  printf "remaining=<%s>" "${paths[@]}"
' cli-options "$LINUX")"
report "linux: protected paths with spaces and brackets" "$out" test "$out" = '</a folder/page[1].txt><page[1].txt></opt/two words.txt>remaining=</opt/two words.txt>'

echo "$PASSED passed, $FAILED failed"
[[ "$FAILED" -eq 0 ]]
