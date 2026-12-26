"""Run a command on a terminal and answer its questions the way a person who read the README would.
Usage: answer.py RULES LOG -- COMMAND...
RULES: one rule per line, "y REGEX", "n REGEX" or "=TEXT <tab> REGEX"; the first match wins. "default y" or "default n" for the rest.
A REGEX with "##" also sees the lines above the question: "text above.*## question".
LOG gets every question with its answer and the lines above it."""
import fcntl, os, pty, re, select, subprocess, sys, termios, time

rules, default = [], "n"
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.rstrip("\n")
    if not line.strip() or line.startswith("#"):
        continue
    if line.startswith("default "):
        default = line.split()[1]
    elif line.startswith("="):
        text, rx = line[1:].split("\t", 1)
        rules.append((text, re.compile(rx, re.I)))
    else:
        rules.append((line[0], re.compile(line[2:], re.I)))
log = open(sys.argv[2], "a", encoding="utf-8")
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, b"\x32\x00\x20\x03\x00\x00\x00\x00")   # wide, so that questions do not wrap
proc = subprocess.Popen(sys.argv[4:], stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
os.close(slave)
tail, start, end = "", time.time(), int(os.environ.get("DRIVE_LIMIT", 3600))
while True:
    if time.time() - start > end:
        proc.kill()
        sys.exit("answer.py: timed out")
    if select.select([master], [], [], 0.4)[0]:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        text = chunk.decode("utf-8", "replace")
        sys.stdout.write(text)
        sys.stdout.flush()
        tail = (tail + text)[-6000:]
        last = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", tail.replace("\r", "").split("\n")[-1])
        yesno = re.search(r"\[(y/N|Y/n)\]\s*:?\s*$", last)
        if yesno or re.search(r"(\]|skip\)|password|\d\])\s*:\s*$", last, re.I):
            above = " // ".join(x.strip()[:200] for x in tail.replace("\r", "").split("\n")[-7:-1] if x.strip())
            ans = next((a for a, rx in rules if rx.search(above + " ## " + last if "##" in rx.pattern else last)), None)
            if ans is None:
                ans = (default if yesno else "")
            log.write(f"{ans or '(enter)'}\t{last.strip()}\t{above}\n")
            log.flush()
            os.write(master, ans.encode() + b"\n")
            tail = ""
    elif proc.poll() is not None:
        break
sys.exit(proc.wait())
