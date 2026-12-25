"""Tests for scripts/ccp-evidence.py. Usage: python3 tests/linux/evidence.py [script]

Plants a small fake disk in a temporary folder and reads it with --root, so it is safe to run
anywhere: it needs no root rights or Docker, and changes nothing outside that folder.
The clues follow the kinds of question in two community practice sets (a Boeing-themed Ubuntu
image and the STARfoods devices); the names and values here are made up.
"""
import base64, hashlib, os, pathlib, re, shutil, sqlite3, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else HERE.parent.parent / "scripts/ccp-evidence.py").resolve()
WORK = pathlib.Path(tempfile.mkdtemp(prefix="evidence-test-"))
ROOT = WORK / "disk"
FAILED = 0
md5 = lambda text: hashlib.md5(text.encode()).hexdigest()

# Runs the script and notes every attempt to write a file or start a program
WATCH = r"""
import os, runpy, sys
log = open(sys.argv[1], "w")
BAD = ("subprocess.", "os.system", "os.exec", "os.fork", "os.posix_spawn", "os.remove", "os.rename", "os.mkdir", "os.rmdir",
       "os.chmod", "os.chown", "os.utime", "os.setxattr", "os.removexattr", "os.truncate", "os.link", "os.symlink", "shutil.",
       "socket.connect", "socket.bind", "os.kill", "pty.")
def hook(event, args):
    if event.startswith(BAD):
        log.write("%s %r\n" % (event, args)); log.flush()
    elif event == "open" and isinstance(args[2], int) and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
        log.write("open for writing %r\n" % (args,)); log.flush()
sys.argv = sys.argv[2:]
sys.addaudithook(hook)
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def check(label, passed, detail=""):
    global FAILED
    print(("PASS " if passed else "FAIL ") + label + ("" if passed or not detail else "\n     " + str(detail)[:600]))
    FAILED += not passed


def plant(path, data="", mode=0o644, owned=False):
    file = ROOT / path.lstrip("/")
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data if isinstance(data, bytes) else data.encode())
    file.chmod(mode)
    if owned:
        OWNED.append(path)
    return file


def run(*args, script=SCRIPT):
    log = WORK / "events"
    result = subprocess.run([sys.executable, "-c", WATCH, str(log), str(script), "--root", str(ROOT), *map(str, args)],
                            capture_output=True, text=True, timeout=60)
    return result.stdout, result.stderr, result.returncode, log.read_text()


def block(out, title):
    """The part of the report under one '-- title' heading."""
    match = re.search(r"^-- %s.*?(?=^-- |^====|\Z)" % re.escape(title), out, re.M | re.S)
    return match.group(0) if match else ""


OWNED = ["/etc", "/usr", "/usr/bin", "/usr/lib", "/boot", "/opt", "/var", "/var/lib", "/home", "/etc/pam.d"]
# --- ordinary files that must not be reported
plant("/usr/bin/ls", b"\x7fELF" + b"\0" * 60, 0o755)
OWNED.append("/bin/ls")  # packages may still say /bin, which is a link to /usr/bin
plant("/usr/bin/shell", b"\x7fELF the shell", 0o755, owned=True)
plant("/usr/lib/cups/backend/usb", b"\x7fELF usb printers", 0o755)
plant("/var/lib/dpkg/info/base.md5sums", "%s  usr/bin/shell\n%s  usr/lib/cups/backend-available/usb\n" % (
    md5("\x7fELF the shell"), md5("\x7fELF usb printers")))
plant("/usr/share/doc/thing/notes.txt", "from a package\n", owned=True)
plant("/usr/lib/pwsh/Module.ps1", "from a package\n", owned=True)
plant("/usr/share/zoneinfo/Africa/Johannesburg", b"TZif2\0", owned=True)
plant("/home/ana/.bashrc", "# normal\n")
plant("/home/ana/.config/app/.hidden-state", "normal\n")
plant("/etc/pam.d/common-auth", "auth required pam_deny.so\n# auth optional pam_exec.so commented-out\n", owned=True)
# --- clues in the style of the Boeing-themed image
plant("/etc/pam.d/common-password", "auth [success=1 default=ignore] pam_exec.so letmein-planted\n")
plant("/home/ana/Desktop/Challenge 2.txt", "Which word gives this md5? %s\nANSWER:\n" % md5("tangerine"))
flights = plant("/home/ana/Downloads/.flights.txt", "384\n")
plant("/home/ana/Desktop/Challenge 4.txt", "There is a message.txt on this system. What does it hide?\nANSWER:\n")
message = plant("/home/ana/Desktop/message.txt", "nothing here\n")
plant("/etc/whyisthishere/main.ps1", "Write-Host hi\n")
plant("/home/ana/Desktop/Challenge 6.txt", "The name of the file contains burg, what is in it?\nANSWER:\n")
plant("/home/ana/Desktop/Challenge 7.txt", "Which file has this sha1? %s\n" % hashlib.sha1(b"file to find\n").hexdigest())
plant("/home/ana/Documents/.found-by-hash", "file to find\n")
plant("/boot/grubsecretburg.txt", "planted burg message\n")
plant("/home/ana/Desktop/Challenge 8.txt", "How many directories are inside of /etc? (Not subdirectories)\nANSWER:\n")
plant("/home/ana/Desktop/Challenge 9.txt", "Read this: %s\nANSWER:\n" % base64.b64encode(b"the runway is closed").decode())
# --- clues in the style of the STARfoods devices
half = md5("houston")  # stored in two pieces, the way a compiler may do it
plant("/home/ana/devices/light", b"\x7fELF\1\2\3\0" + b"AddrNotAvailable" + half[:16].encode() + b"\0\0H\x89" + half[16:].encode()
      + b"\0DB_PATH/light_status.json\0[!] Usage: light <password>\0", 0o755)
plant("/home/ana/devices/lock", b"\x7fELF\0SELECT room FROM Access WHERE codes LIKE '%,\0--debug\0/bin/bash\0/var/lib/fridge_data/\0", 0o4755)
plant("/var/tmp/helper", b"\x7fELF the shell", 0o4755)  # a renamed copy, setuid
plant("/home/ana/devices/old-light", b"\x7fELF\1\2\3\0Unavailable" + md5("Houston").encode() + b"called on None\0", 0o755)
plant("/home/ana/devices/config.xml", os.urandom(300))
plant("/home/ana/devices/state.json", '{"on": true, "name": "STARLAMP"}')
db = sqlite3.connect(ROOT / "home/ana/devices/lock.db")
db.execute("CREATE TABLE Access (room TEXT, codes TEXT)")
db.execute("INSERT INTO Access VALUES ('Pantry D [Team Planted]', ',0000')")
db.commit(); db.close()
db = sqlite3.connect(ROOT / "home/ana/devices/wal.sqlite")
db.executescript("PRAGMA journal_mode=WAL; CREATE TABLE Flights (id INTEGER, city TEXT); INSERT INTO Flights VALUES (7, 'Guam planted');")
db.close()
(ROOT / "home/ana/devices/broken.db").write_bytes((ROOT / "home/ana/devices/lock.db").read_bytes()[:5000])
# --- a system to secure
plant("/etc/systemd/system/tracker.service", "[Service]\nExecStart=/opt/tracker/run --port 8080\nUser=root\nEnvironment=DB_HOST=10.0.0.5\n")
(ROOT / "etc/systemd/system/multi-user.target.wants").mkdir()
(ROOT / "etc/systemd/system/multi-user.target.wants/tracker.service").symlink_to("/etc/systemd/system/tracker.service")
plant("/opt/tracker/run", "#!/bin/sh\nPASSWORD=planted-secret\n", 0o755)
plant("/etc/cron.d/sync", "* * * * * root /opt/tracker/run\n")
plant("/etc/crontab", "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
      "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n"
      "* * * * * root /tmp/hiding-job # run-parts\n", owned=True)
plant("/etc/cron.d/many", "# comment\n" + "0 0 * * * root true\n" * 20)
plant("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\nghost:x:0:0::/:/bin/sh\ndaemon:x:1:1::/:/bin/false\n")
plant("/etc/group", "sudo:x:27:ana\n")
plant("/home/ana/.bash_history", "scp flights.db evil@10.9.9.9:\n")
plant("/var/log/auth.log", "Jan 1 sudo: ana : COMMAND=/usr/sbin/useradd ghost\n")
# --- things that try to cause trouble
plant("/home/ana/Desktop/readme.txt", "\x1b[2J\x1b]0;owned\x07 cleared your screen?\n")
plant("/home/ana/Downloads/picture.png", b"PK\x03\x04 really a zip")
plant("/home/ana/Desktop/README.html", "<style>p {}</style><p>Protect <b>flight tracker</b></p><SCRIPT>var x;</SCRIPT>keep running")
os.mkfifo(ROOT / "home/ana/Desktop/question-pipe.txt")
(ROOT / "home/ana/Desktop/question-link.txt").symlink_to("/etc/hostname")
(ROOT / "home/ana/loop").symlink_to(".")
odd = ROOT / "home/ana/Downloads" / os.fsdecode(b".odd\xff\nname")
odd.write_text("odd name\n")
plant("/opt/aeacus/scoring.conf", "answer = do-not-read-me\n")
plant("/var/lib/dpkg/info/base.list", "\n".join(OWNED) + "\n")
xattr = True
try:
    os.setxattr(message, "user.message", b"planted attribute")
except OSError:
    xattr = False
planted_json = plant("/../bin/json.py", "raise SystemExit('planted module was imported')\n")  # beside a copy of the script
copy = WORK / "bin/evidence.py"
shutil.copy(SCRIPT, copy)

# Old access times: an ordinary read would update them
for path in ROOT.rglob("*"):
    if path.is_file() and not path.is_symlink():
        os.utime(path, (1.5e9, 1.6e9))
control = WORK / "control"
control.write_text("x"); os.utime(control, (1.5e9, 1.6e9)); control.read_text()
atime_works = control.stat().st_atime != 1.5e9
# Python 3.10 and older cannot read a database without changing its access time (the script says so)
timeless = lambda p: p.is_dir() or (sys.version_info < (3, 11) and p.suffix in (".db", ".sqlite"))
state = lambda: {str(p): (s.st_mtime_ns, s.st_ctime_ns if not timeless(p) else 0, s.st_size, s.st_mode, 0 if timeless(p) else s.st_atime_ns)
                 for p in ROOT.rglob("*") if not p.is_symlink() for s in [p.lstat()]}
before = state()
words = WORK / "words"
words.write_text("apple\nTangerine\nHouston\n")

out, err, code, events = run("--wordlist", words)
check("it finishes without an error", code == 0 and "Traceback" not in err, err)
check("it starts no program and writes no file", events == "", events)
check("no planted file changed", state() == before)
print("     (access times are part of that check)" if atime_works else "     (NOT checked: this disk does not record access times)")

# Clues
check("PAM rule that runs a program", "common-password:1: auth [success=1 default=ignore] pam_exec.so letmein-planted" in block(out, "Login (PAM)"))
check("...but not a commented-out one", "commented-out" not in out)
check("hidden download, with its sha256", hashlib.sha256(b"384\n").hexdigest() in block(out, "Hidden files") and "/home/ana/Downloads/.flights.txt" in out)
check("...but not normal hidden files", ".bashrc" not in block(out, "Hidden files") and ".hidden-state" not in out)
if xattr:
    check("extended attribute", "message.txt  user.message = planted attribute" in block(out, "Extra data"))
else:
    print("     (NOT checked: this disk has no extended attributes)")
check("PowerShell script", "/etc/whyisthishere/main.ps1" in block(out, "Windows scripts") and "Module.ps1" not in out)
check("folder that no package made", "/etc/whyisthishere/" in block(out, "System folders") and "/etc/pam.d" not in block(out, "System folders"))
mentions = block(out, "What the questions mention")
check("name a question asks for ('contains burg')", re.search(r"name 'burg'\n +/boot/grubsecretburg.txt\n +\S*Johannesburg  \(from a package\)", mentions), mentions)
check("...and its contents", "planted burg message" in block(out, "Notes and documents"))
check("file a question names", "/home/ana/Desktop/message.txt" in mentions)
real = subprocess.run("find etc -mindepth 1 -maxdepth 1 -type d | wc -l; du -s etc | cut -f1", shell=True, cwd=ROOT, capture_output=True, text=True).stdout.split()
check("folder count equals find", "directly inside are %s folders" % real[0] in mentions, (real, mentions))
check("disk use equals du", "about %s KiB" % real[1] in mentions, (real, mentions))
check("base64 in a question", "decodes to: the runway is closed" in mentions)
readme = block(out, "Question files")
check("web page as plain text", re.search(r"\| Protect\s+flight tracker\s+keep running", readme) and "var x" not in out and "p {}" not in out, readme)
check("file whose name does not match", "picture.png  is ZIP" in block(out, "Files whose name"))
# Programs
programs = block(out, "Programs that no package")
check("program list has the planted ones only", all(p in programs for p in ("devices/light", "devices/lock  (Linux program", "/opt/tracker/run")) and "/usr/bin/ls" not in programs)
check("setuid is shown", re.search(r"devices/lock .*SETUID", programs))
check("query, option, shell and path in a program", all(c in programs for c in ("SELECT room FROM Access", "--debug", "/bin/bash", "/var/lib/fridge_data/", "DB_PATH")))
check("renamed copy of a packaged program", re.search(r"/var/tmp/helper .*SETUID.*\n.*\n +<-- A COPY of /usr/bin/shell", programs), programs)
check("...but not the copies that CUPS makes", "cups" not in programs)
check("password in a script", "PASSWORD=planted-secret" in programs)
data = block(out, "Data and settings")
check("SQLite contents", "Pantry D [Team Planted] | ,0000" in data, data)
check("SQLite in WAL mode, and a damaged one", "7 | Guam planted" in data and re.search(r"broken.db .*\n +\(DAMAGED", data) and data.count("DAMAGED") == 1, data)
check("JSON contents", "STARLAMP" in data)
check("encrypted settings file", re.search(r"config.xml  is unknown data: encrypted", block(out, "Files whose name")))
# System
services = block(out, "Services and login")
check("service with user, address and start-up", all(c in services for c in ("tracker.service  (starts with the system)", "User=root", "DB_HOST=10.0.0.5")), services)
jobs = block(out, "Scheduled jobs")
check("scheduled job", "root /opt/tracker/run" in jobs and "... 8 more lines" in jobs)
check("...one that imitates a stock line, but not the stock lines", "hiding-job" in jobs and "cron.daily" not in jobs and "cron.hourly" not in jobs, jobs)
check("second root account", re.search(r"ghost  uid 0.*second root account", out) and "daemon" not in block(out, "Accounts"))
check("typed commands and auth.log", "evil@10.9.9.9" in block(out, "Commands") and "useradd ghost" in out)
# Hashes
hashes = block(out, "Hashes found")
check("hash from a question", "%s = 'tangerine'" % md5("tangerine") in hashes, hashes)
check("hash stored in two pieces in a program", "%s = 'houston'" % half in hashes and "joined from two pieces" in hashes, hashes)
plant("/home/ana/Desktop/Challenge 10.txt", "And this one? %s\n" % md5("zq-in-no-word-list-83"))
out2 = run("--only", "questions,hashes")[0]
check("whole hash in a program, stuck to other text", "%s = 'Houston'" % md5("Houston") in hashes, hashes)
check("hash of a file", "= the hash of the file /home/ana/Documents/.found-by-hash" in hashes, hashes)
check("an unsolved hash is reported as not found", re.search(md5("zq-in-no-word-list-83") + "   not found", out2) and "Tried" in out2)
# Safety
check("terminal control codes are not passed on", "\x1b" not in out and "\x07" not in out and "\\x1b[2J" in out)
check("odd file name on one line", ".odd\\udcff\\nname" in out)
check("scoring software is left alone, and it says so", "do-not-read-me" not in out and "Scoring software (1): /opt/aeacus" in out)
o, e, c, _ = run("--only", "files", script=copy)
check("a module planted beside the script is not used", c == 0 and "planted module" not in o + e, e)
# Options
check("--only runs just that section", "==== 2." in o and "==== 1." not in o and "==== 4." not in o)
check("--find searches names", "/home/ana/devices/lock.db" in block(run("--only", "questions", "--find", "LOCK")[0], "File names containing"))
check("unknown section is refused", run("--only", "nonsense")[2] == 2)
saved = WORK / "report.txt"
o, _, c, _ = run("--only", "files", "--out", saved)
check("--out saves the same report, for the owner only", c == 0 and saved.read_text() == o and saved.stat().st_mode & 0o777 == 0o600)
check("--out never overwrites", run("--out", saved)[2] != 0 and saved.read_text() == o)
for n in range(45):
    plant("/home/ana/Pictures/%02d.txt" % n, "x")
    plant("/opt/toolkit/doc/%02d.txt" % n, "x")
o = run("--only", "files")[0]
check("a crowded folder becomes one line", "/opt/toolkit/doc/...  45 such files" in o)
check("a shortened list says so", re.search(r"\.\.\. \d+ more, use --all", run("--only", "programs,files")[0]) or "/home/ana/Pictures/44.txt" in o)
check("--all shows everything", "/opt/toolkit/doc/44.txt" in run("--only", "files", "--all")[0])
# Last, because they are slow: files made to stall a text search (each of the two used to hang the script)
plant("/home/ana/Desktop/question-stall.html", "<script" * 150000)
plant("/home/ana/devices/stall", b"\x7fELF\0" + b"/tmp/a/" * 600000, 0o755)
begin = time.time()
check("hostile files do not stall it", run("--only", "questions,programs")[2] == 0 and time.time() - begin < 30)

if FAILED:
    print("%d FAILED. The planted disk is kept in %s" % (FAILED, WORK))
else:
    shutil.rmtree(WORK)
    print("All passed.")
sys.exit(bool(FAILED))
