"""Run a command on a pseudo-terminal and answer its [y/N] prompts.
Usage: drive.py YES_REGEX -- COMMAND...   (y if the prompt matches, otherwise n)"""
import fcntl, os, pty, re, select, subprocess, sys, termios, time

yes, cmd = re.compile(sys.argv[1], re.I), sys.argv[3:]
master, slave = pty.openpty()
proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
os.close(slave)
tail, start = "", time.time()
while True:
    if time.time() - start > int(os.environ.get("DRIVE_LIMIT", 90)):
        proc.kill()
        sys.exit("drive.py: timed out")
    if select.select([master], [], [], 0.5)[0]:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        text = chunk.decode("utf-8", "replace")
        sys.stdout.write(text)
        sys.stdout.flush()
        tail = (tail + text)[-800:]
        last = tail.splitlines()[-1] if tail.splitlines() else ""
        if re.search(r"\[(y/N|Y/n)\]\s*:?\s*$", last, re.I):
            os.write(master, b"y\n" if yes.search(last) or "match your README" in last else b"n\n")
            tail = ""
        elif re.search(r"blank = skip\):\s*$", last):   # "New strong password": put it into the config file instead
            os.write(master, b"\n")
            tail = ""
    elif proc.poll() is not None:
        break
sys.exit(proc.wait())
