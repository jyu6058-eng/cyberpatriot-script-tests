#!/usr/bin/env python3
"""ccp-evidence.py - read-only evidence collector for Linux practice images (Debian, Ubuntu, Mint).

Gathers what forensics questions and "secure this system" challenges usually ask about and
prints it for a person to read. It fixes nothing and does not claim to know the answers.

  - Opens files for reading only. Run as root, it also leaves file access times alone, except:
    listing a folder may update the folder's own access time, and with Python 3.10 or older
    (Mint 21, Ubuntu 22.04) SQLite databases get a new access time. The old one is shown.
  - Starts no other program, so nothing it finds on the image is ever executed.
  - Skips the folders of scoring software (CyberPatriot, Aeacus, ...).

PRACTICE ONLY. Written with AI assistance: the CyberPatriot 19 Rules Book (3010.4.D) does not
allow such a script in any competition round.

  sudo python3 ccp-evidence.py                      everything
  sudo python3 ccp-evidence.py --only questions,files
  sudo python3 ccp-evidence.py --find burg          also search file names for a word
  sudo python3 ccp-evidence.py --wordlist rockyou.txt   words to try on the hashes it finds
  sudo python3 ccp-evidence.py --root /mnt/disk     a mounted disk instead of this computer
  sudo python3 ccp-evidence.py --out report.txt     save the report (never overwrites a file)

License: MIT (see LICENSE)
"""
import sys

# Never import a module planted next to this script (e.g. ~/Downloads/json.py)
sys.path[:] = [p for p in sys.path if p and p != __file__.rpartition("/")[0]]
sys.dont_write_bytecode = True

import argparse
import base64
import binascii
import codecs
import gzip
import hashlib
import html
import itertools
import os
import re
import socket
import sqlite3
import stat
import struct
import time
import urllib.parse

SECTIONS = {
    "questions": "Question files, and what they mention",
    "files": "Hidden, mislabelled and out-of-place files",
    "programs": "Programs no package installed, and their data files",
    "system": "Network, services, logins, scheduled jobs, accounts, history",
    "hashes": "Try a word list on the hashes that were found",
}
SKIP_DIRS = {"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/snapd", "/var/lib/docker", "/var/lib/containerd",
             "/var/lib/dpkg", "/var/lib/apt", "/var/cache", "/var/lib/flatpak"}
SKIP_FS = re.compile(r"^(proc|sysfs|dev(tmpfs|pts)|cgroup2?|(debug|trace|security|config|binfmt_misc|efivar|pstore|bpf|"
                     r"mqueue|hugetlb|ns)(fs)?|fusectl|autofs|nfs4?|cifs|smb3?|9p|squashfs|rpc_pipefs|fuse\..*)$")
SCORING = re.compile(r"(cyberpatriot|aeacus|phocus|ccsclient|scoringengine|scoringreport|scorereport)", re.I)
DEV_DIRS = {"node_modules", "site-packages", "dist-packages", "__pycache__", ".git", ".cargo", ".rustup", ".npm",
            ".nvm", ".venv", "venv"}
# Hidden names that a normal home folder has
KNOWN_HIDDEN = set("""
.bashrc .bash_logout .bash_history .bash_aliases .bash_profile .profile .sudo_as_admin_successful .ICEauthority
.Xauthority .xsession-errors .xsession-errors.old .xsessionrc .xinputrc .cache .config .local .mozilla .gnupg .ssh
.dmrc .gtkrc-2.0 .gtkrc-xfce .pki .dbus .themes .icons .linuxmint .cinnamon .thunderbird .selected_editor .lesshst
.wget-hsts .viminfo .vim .vimrc .python_history .zshrc .zsh_history .gvfs .fonts .fontconfig .var .cargo .rustup .npm
.nvm .docker .git .gitignore .gitattributes .gitconfig .gitkeep .github .vscode .java .motd_shown .hushlogin .Trash
.pam_environment .face .face.icon .steam .landscape .placeholder .pwd.lock .updated .uuid .keep
.X11-unix .ICE-unix .XIM-unix .font-unix .Test-unix .resolv.conf.systemd-resolved.bak
""".split())
FOREIGN_EXT = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".exe", ".dll", ".msi", ".scr", ".hta", ".lnk")
NOTE_EXT = (".txt", ".md", ".csv", ".rtf", ".doc", ".docx", ".odt", ".pdf", ".note", ".notes", ".eml", ".msg")
CONFIG_EXT = (".json", ".xml", ".yml", ".yaml", ".ini", ".conf", ".cfg", ".env", ".toml", ".properties", ".sql")
TEXT_EXT = CONFIG_EXT + (".txt", ".md", ".csv", ".log", ".html", ".htm", ".sh", ".py", ".php", ".js", ".note")
SYSTEM_TOPS = ("/etc", "/usr", "/opt", "/srv", "/boot", "/var")
# What Debian, Ubuntu and Mint create themselves without telling dpkg
GENERATED = re.compile(
    r"^/(etc/(ssl/certs|alternatives|ssh|systemd|netplan|NetworkManager|cups|apparmor\.d|X11|gdm3|lightdm|rc\d\.d|cron\.[a-z]+"
    r"|ld\.so\.conf\.d|apt|dconf|cloud|polkit-1|java-\d+-openjdk|fonts|python3|ca-certificates|sgml|xml|vulkan)(/|$)"
    r"|usr/(lib/(locale|modules|python3[^/]*|jvm|firefox|thunderbird|udev|gcc|x86_64-linux-gnu|ssl)|share/(mime|fonts|icons|info|"
    r"applications|glib-2\.0|perl5?|maven-repo|cinnamon|locale|dict)|src|local/(bin|etc|games|include|lib|man|sbin|share|src))(/|$)"
    r"|var/(lib|log|spool|backups|crash|snap|tmp|mail|opt|local|metrics|www/html$)|boot/(grub|efi|loader)(/|$)"
    r"|(media|mnt|srv|opt|etc/opt|usr/lib(32|64|x32))$|usr/local(/share(/(man|fonts|ca-certificates|sgml|xml))?|/lib/python3[^/]*)?$)")
QUESTION_NAME = re.compile(r"(forensic|question|challenge|readme|scenario|inject|instruction)", re.I)
HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{96}|[0-9a-fA-F]{64}|[0-9a-fA-F]{56}|[0-9a-fA-F]{40}"
                  r"|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
HASH_NAMES = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}
MAGIC = [(b"\x7fELF", "Linux program"), (b"\x89PNG\r\n", "PNG picture"), (b"\xff\xd8\xff", "JPEG picture"),
         (b"GIF8", "GIF picture"), (b"%PDF", "PDF"), (b"PK\x03\x04", "ZIP"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
         (b"\xfd7zXZ", "xz"), (b"7z\xbc\xaf", "7-Zip"), (b"Rar!", "RAR"), (b"SQLite format 3\0", "SQLite database"),
         (b"\xd4\xc3\xb2\xa1", "network capture"), (b"\n\r\r\n", "network capture"), (b"MZ", "Windows program"),
         (b"OggS", "Ogg audio"), (b"ID3", "MP3 audio"), (b"RIFF", "RIFF (wav/avi/webp)")]
EXPECT = {".png": "PNG picture", ".jpg": "JPEG picture", ".jpeg": "JPEG picture", ".gif": "GIF picture", ".pdf": "PDF",
          ".zip": "ZIP", ".docx": "ZIP", ".odt": "ZIP", ".xlsx": "ZIP", ".gz": "gzip", ".mp3": "MP3 audio"}


def clean(value, limit=300):
    """Text from the image, made safe for a terminal: control characters become visible escapes."""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    text = "".join(c if c.isprintable() else "\\t" if c == "\t" else ascii(c)[1:-1] for c in text[:limit + 1])
    return text if len(text) <= limit else text[:limit] + "..."


def is_text(data):
    if b"\0" in data:
        return False
    # The end of the sample may cut a character in half; that is not an error
    try:
        text = codecs.getincrementaldecoder("utf-8")().decode(data)
    except UnicodeDecodeError:
        return False
    return sum(c.isprintable() or c in "\t\r\n\f\x1b" for c in text) >= 0.95 * len(text)


def loaded(data):
    """The parts of a Linux program that are used when it runs: no symbol names or debug information."""
    if not data.startswith(b"\x7fELF\2\1") or len(data) < 64:
        return data
    offset, size, count = struct.unpack("<Q", data[32:40])[0], *struct.unpack("<HH", data[54:58])
    parts = []
    for start in range(offset, offset + size * min(count, 64), size or 1):
        if data[start:start + 4] == b"\1\0\0\0" and len(data) >= start + 40:
            begin, length = struct.unpack("<Q", data[start + 8:start + 16])[0], struct.unpack("<Q", data[start + 32:start + 40])[0]
            parts.append(data[begin:begin + length])
    return b"\0".join(parts) or data


def strings(data):
    text = "\n".join(s.decode("ascii") for s in re.findall(rb"[\x20-\x7e\t]{4,}", data))
    # Source paths that the Rust compiler leaves in every program
    text = re.sub(r"(/rustc/[0-9a-f]{40}/|/rust/deps/|/[\w./-]{0,100}/\.cargo/registry/|library/(std|core|alloc)/)[\w./@+-]{0,200}?\.rs", "\n", text)
    return "\n".join(line for line in text.split("\n") if not re.search(r"GLIBC|GCC: |^\.?_[ZR]", line))


def windows(run, size):
    """Every piece of this size in a run of hex digits: a neighbouring word can end in, say, an 'e'."""
    return [run[i:i + size] for i in range(len(run) - size + 1)]


def kind_of(data):
    return next((name for magic, name in MAGIC if data.startswith(magic)), "text" if is_text(data) else "unknown data")


class Image:
    """The system being read: this computer, or a mounted disk (--root)."""

    def __init__(self, root):
        self.root = os.path.realpath(root).rstrip("/")
        self.files, self.dirs, self.links = {}, {}, {}  # path -> lstat result (links: path -> target)
        self.unreadable, self.skipped, self.scoring = set(), set(), set()
        self.owned = self._owned()
        self.dpkg = bool(self.owned)
        self._walk()

    def real(self, path):
        return self.root + path

    def use(self, path, function):
        """function(open file) for a regular file, or None. Never waits on a pipe or follows a link."""
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            try:
                fd = os.open(self.real(path), flags | os.O_NOATIME)
            except PermissionError:  # not root and not the owner
                fd = os.open(self.real(path), flags)
            with os.fdopen(fd, "rb") as handle:
                return function(handle) if stat.S_ISREG(os.fstat(fd).st_mode) else None
        except OSError as err:
            if not isinstance(err, FileNotFoundError):
                self.unreadable.add(path)
            return None

    def read(self, path, limit=1 << 20):
        """Up to limit bytes of a file, or None."""
        return self.use(path, lambda handle: handle.read(limit))

    def text(self, path, limit=1 << 20):
        return (self.read(path, limit) or b"").decode("utf-8", "replace")

    def digest(self, path, names=("sha256",)):
        def work(handle):
            hashes = [hashlib.new(n) for n in names]
            for block in iter(lambda: handle.read(1 << 20), b""):
                for item in hashes:
                    item.update(block)
            return {n: h.hexdigest() for n, h in zip(names, hashes)}
        return self.use(path, work) or {}

    def _owned(self):
        owned, info = set(), "/var/lib/dpkg/info"
        try:
            lists = [n for n in os.listdir(self.real(info)) if n.endswith(".list")]
        except OSError:
            return owned
        for name in lists:
            for path in self.text(info + "/" + name, 1 << 26).splitlines():
                owned.add(path)
                if re.match(r"/(s?bin|lib(32|64|x32)?)/", path):  # /bin is a link to /usr/bin
                    owned.add("/usr" + path)
        owned.update(self.text("/var/lib/dpkg/diversions").splitlines()[1::3])
        return owned

    def originals(self):
        """md5 -> path of every file in a package, to recognise renamed copies."""
        info, known = "/var/lib/dpkg/info", {}
        for name in os.listdir(self.real(info)) if self.dpkg else []:
            if name.endswith(".md5sums"):
                for line in self.text(info + "/" + name, 1 << 26).splitlines():
                    known.setdefault(line[:32], "/" + line[32:].strip())
        return known

    def _walk(self):
        skip = set(SKIP_DIRS)
        if not self.root:
            for line in self.text_proc("/proc/self/mounts").splitlines():
                mount, fstype = line.split()[1:3]
                mount = codecs.decode(mount, "unicode_escape")
                if mount != "/" and SKIP_FS.match(fstype):
                    skip.add(mount)
                    if not mount.startswith(tuple(d + "/" for d in SKIP_DIRS)) and mount not in SKIP_DIRS:
                        self.skipped.add("%s (%s)" % (mount, fstype))
        todo = ["", "/dev/shm"]
        while todo:
            folder = todo.pop()
            try:
                entries = list(os.scandir(self.real(folder) or "/"))
            except OSError as err:
                if not isinstance(err, FileNotFoundError):
                    self.unreadable.add(folder or "/")
                continue
            for entry in entries:
                path = folder + "/" + entry.name
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                is_home = re.match(r"/home/[^/]+$", path)
                if SCORING.search(entry.name) and not is_home:
                    self.scoring.add(path)
                elif stat.S_ISDIR(info.st_mode):
                    self.dirs[path] = info
                    if path not in skip:
                        todo.append(path)
                elif stat.S_ISREG(info.st_mode):
                    self.files[path] = info
                elif stat.S_ISLNK(info.st_mode):
                    try:
                        self.links[path] = os.readlink(self.real(path))
                    except OSError:
                        pass

    @staticmethod
    def text_proc(path):
        try:
            with open(path, "rb") as handle:
                return handle.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def loose(self, path):
        """True if no package installed this path (or nobody can tell)."""
        return path not in self.owned

    @staticmethod
    def home(path):
        """The home folder a path is in, or ''."""
        match = re.match(r"(/home/[^/]+|/root)(?=/)", path)
        return match.group(1) if match else ""


class Report:
    def __init__(self, image, options):
        self.image, self.options = image, options
        self.lines, self.hashes, self.words = [], {}, set()
        self.guesses = {}  # possible hashes in programs; only reported when a word matches

    # ---- output ----
    def say(self, text="", indent=0):
        line = "  " * indent + text
        self.lines.append(line)
        print(line, flush=True)

    def head(self, text):
        self.say()
        self.say("-- " + text)

    def items(self, title, rows, note="", limit=40):
        """Print a titled list. Says so when it is cut short; an empty list is one line."""
        rows = list(rows)
        if not rows:
            self.say()
            self.say("-- %s: none found" % title)
            return
        self.head("%s (%d)" % (title, len(rows)))
        if note:
            self.say(note, 1)
        shown = rows if self.options.all else rows[:limit]
        for row in shown:
            for i, line in enumerate(row if isinstance(row, (list, tuple)) else [row]):
                self.say(line, 1 if i == 0 else 3)
        if len(shown) < len(rows):
            self.say("... %d more, use --all to see them" % (len(rows) - len(shown)), 1)

    def crowds(self, paths, row, many=25):
        """row(path) for each path, but one line for a folder that has many (e.g. a toolkit in /opt)."""
        paths, count, done = list(paths), {}, set()
        for path in paths:
            top = "/".join(path.split("/")[:4])
            count[top] = count.get(top, 0) + 1
        for path in paths:
            top = "/".join(path.split("/")[:4])
            if self.options.all or count[top] <= many:
                yield row(path)
            elif top not in done:
                done.add(top)
                yield "%s/...  %d such files, probably one large program (--all lists them)" % (clean(top), count[top])

    def preview(self, path, lines=4, size=4096):
        """The first lines of a small text file."""
        data = self.image.read(path, size)
        if not data:
            return []
        if not is_text(data):
            kind = kind_of(data)
            return ["(not text: %s)" % ("encrypted or damaged?" if kind == "unknown data" else kind)]
        text = [clean(line, 160) for line in data.decode("utf-8", "replace").splitlines() if line.strip()]
        self.note_hashes(data.decode("utf-8", "replace"), path)
        return ["| " + line for line in text[:lines]] + (["| ..."] if len(text) > lines else [])

    def note_hashes(self, text, source):
        for value in HASH.findall(text):
            if len(set(value.lower())) > 4:
                self.hashes.setdefault(value.lower(), source)

    # ---- questions ----
    def questions(self):
        image, found = self.image, []
        for path, info in sorted(image.files.items()):
            folder, name = path.rsplit("/", 1)
            if QUESTION_NAME.search(name) and re.match(r"(/home/[^/]+|/root)(/Desktop)?$", folder) and info.st_size < 1 << 20:
                found.append(path)
        texts = {}
        rows = []
        for path in found:
            data = image.read(path) or b""
            if not is_text(data):
                rows.append([clean(path), "(%s: open it yourself)" % kind_of(data)])
                continue
            text = data.decode("utf-8", "replace")
            if path.lower().endswith((".html", ".htm")):
                # Keep only what follows a closing </script> or </style>, then drop the other tags
                parts = re.split(r"<(/?)(?:script|style)\b", text, flags=re.I)
                text = parts[0] + "".join(after.lstrip(">") for slash, after in zip(parts[1::2], parts[2::2]) if slash)
                text = html.unescape(re.sub(r"<[^<>]+>", " ", text))
            texts[path] = text
            body = [clean(line.strip(), 400) for line in text.splitlines() if re.search(r"\w", line)]
            limit = len(body) if self.options.all else 12
            rows.append([clean(path)] + ["| " + b for b in body[:limit]] + (["| ..."] if len(body) > limit else []))
        self.items("Question files on the desktop or in a home folder", rows, limit=30)

        rows, seen = [], set()
        for path, text in texts.items():
            self.note_hashes(text, path)
            self.words.update(re.findall(r"[A-Za-z0-9_]{4,}", text))
            name = clean(path.rsplit("/", 1)[1])
            for value, plain in self.decode(text):
                rows.append("%s: %s  decodes to: %s" % (name, clean(value, 60), clean(plain)))
            for place in re.findall(r"(?<![\w/:.<])(/[\w.-]+(?:/[\w.-]+)*)", text):
                place = place.rstrip(".")
                if place not in seen:
                    seen.add(place)
                    rows.extend("%s mentions %s" % (name, line) for line in self.about(place))
            terms = re.findall(r"\bcontain(?:s|ing)?\s+(?:the\s+word\s+)?[\"'`]?([\w.-]{3,})", text, re.I)
            terms += re.findall(r"(?<![\w/.-])([\w-]+\.(?:txt|md|csv|sh|py|png|jpe?g|mp3|zip|docx?|pdf|pcap(?:ng)?|db|log))\b", text)
            for term in terms:
                if term.lower() not in seen and term.lower() not in ("the", "this", "that", "information", "any", "all"):
                    seen.add(term.lower())
                    rows.append(["%s mentions the name '%s'" % (name, clean(term))] + self.names(term))
        self.items("What the questions mention", rows, limit=60)
        for term in self.options.find:
            self.items("File names containing '%s'" % clean(term), self.names(term, 40))

    def names(self, term, limit=8):
        """Paths whose last part contains term; files no package installed come first."""
        term = term.lower()
        hits = [p for p in itertools.chain(self.image.files, self.image.dirs) if term in p.rsplit("/", 1)[1].lower()]
        hits.sort(key=lambda p: (not self.image.loose(p), p))
        rows = [clean(p) + ("" if self.image.loose(p) else "  (from a package)") for p in hits]
        if len(rows) > limit and not self.options.all:
            rows = rows[:limit] + ["... %d more" % (len(rows) - limit)]
        return rows or ["(no such name found)"]

    def about(self, place):
        """Facts about a path a question names. The counts match find and du."""
        image = self.image
        if place in image.files:
            info = image.files[place]
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(info.st_mtime))
            return ["%s: file, %d bytes, mode %04o, changed %s, sha256 %s" % (
                clean(place), info.st_size, info.st_mode & 0o7777, when, image.digest(place).get("sha256", "?"))]
        if place not in image.dirs:
            return []
        kinds = {"folders": 0, "files": 0, "links": 0}
        try:
            for entry in os.scandir(image.real(place)):
                kinds["links" if entry.is_symlink() else "folders" if entry.is_dir() else "files"] += 1
        except OSError:
            return ["%s: could not be listed" % clean(place)]
        below, blocks, seen = 0, image.dirs[place].st_blocks, set()
        for path, info in itertools.chain(image.files.items(), image.dirs.items()):
            if path.startswith(place + "/"):
                below += 1
                if info.st_nlink < 2 or stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) not in seen:
                    blocks += info.st_blocks
                    seen.add((info.st_dev, info.st_ino))
        return ["%s: directly inside are %d folders, %d files and %d links (hidden ones included)" % (
            clean(place), kinds["folders"], kinds["files"], kinds["links"]),
            "%s: %d files and folders at any depth, about %d KiB on disk" % (clean(place), below, blocks // 2)]

    @staticmethod
    def decode(text):
        """Base64, hex and binary in a text that turn into readable words."""
        out = []
        for value in re.findall(r"(?<![\w+/=])(?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![\w+/=])", text):
            mixed = re.search(r"[a-z]", value) and re.search(r"[A-Z]", value[1:]) or value.endswith("=")
            if mixed and not value.startswith("/"):
                out.append((value, lambda v=value: base64.b64decode(v, validate=True)))
        for value in re.findall(r"(?<![\w])(?:[0-9a-fA-F]{2}[ :]?){6,}(?![\w])", text):
            out.append((value.strip(), lambda v=value: binascii.unhexlify(re.sub(r"[ :]", "", v))))
        for value in re.findall(r"(?<!\w)(?:[01]{8}\s?){3,}(?!\w)", text):
            out.append((value.strip(), lambda v=value: bytes(int(b, 2) for b in re.findall(r"[01]{8}", v))))
        plain = []
        for value, function in out:
            try:
                data = function()
            except (ValueError, binascii.Error):
                continue
            if len(data) >= 3 and all(32 <= b < 127 or b in (9, 10, 13) for b in data) and re.search(rb"[A-Za-z]{2}", data):
                plain.append((value, data.decode("ascii").strip()))
        return plain

    # ---- files ----
    def out_of_place(self):
        """Hidden files a normal installation does not have."""
        for path in self.image.files:
            home = self.image.home(path)
            parts = path[len(home):].split("/")[1:]
            hidden = [p for p in parts if p.startswith(".")]
            if not hidden or not self.image.loose(path) or path.startswith("/etc/skel/"):
                continue
            if "/.local/share/Trash/files/" in path:
                yield path
            elif home and (hidden[0] not in KNOWN_HIDDEN or (parts[0] != hidden[0] and hidden[0] not in DEV_DIRS
                                                             and not hidden[0].startswith(".git"))):
                yield path
            elif not home and not (hidden[0] in KNOWN_HIDDEN or DEV_DIRS & set(parts) or path.startswith("/var/lib/")):
                yield path

    def hidden_and_misplaced(self):
        image = self.image
        def hidden(path):
            return ["%s  (%d bytes)" % (clean(path), image.files[path].st_size),
                    "sha256 %s" % image.digest(path).get("sha256", "?")] + self.preview(path)
        self.items("Hidden files, and files in the trash", self.crowds(sorted(self.out_of_place()), hidden))

        rows = []
        for path in sorted(itertools.chain(image.files, image.dirs)):
            try:
                names = os.listxattr(image.real(path), follow_symlinks=False)
                for name in names:
                    if name.startswith("user.") and name != "user.crtime_usec":  # that one is systemd's
                        value = os.getxattr(image.real(path), name, follow_symlinks=False)
                        rows.append("%s  %s = %s" % (clean(path), clean(name), clean(value)))
            except OSError:
                pass
        self.items("Extra data attached to files (extended attributes)", rows, "Same as: getfattr -d FILE")

        paths = [p for p in sorted(image.files) if p.lower().endswith(FOREIGN_EXT) and image.loose(p)
                 and not DEV_DIRS & set(p.split("/"))]
        self.items("Windows scripts and programs", self.crowds(paths, clean))

        folders = [d for d in sorted(image.dirs) if (d.startswith(SYSTEM_TOPS) or d.count("/") == 1) and image.dpkg
                   and image.loose(d) and not GENERATED.match(d) and not DEV_DIRS & set(d.split("/")) and not image.loose(d.rpartition("/")[0] or "/.")]
        self.items("System folders that no package made", [clean(d) + "/" for d in folders])

        paths = [p for p in sorted(image.files) if not image.home(p) and p.lower().endswith(NOTE_EXT) and image.loose(p)
                 and not p.startswith(("/var/lib/", "/usr/lib/python", "/usr/share/")) and not DEV_DIRS & set(p.split("/"))]
        self.items("Notes and documents outside the home folders", self.crowds(paths, lambda p: [clean(p)] + self.preview(p)))

        rows, wrong = [], []
        for path, info in sorted(image.files.items()):
            parts = path.split("/")
            if not image.home(path) or any(p.startswith(".") for p in parts) or DEV_DIRS & set(parts):
                continue
            data = image.read(path, 4096)
            if data is None:
                continue
            kind, ext = kind_of(data) if data else "empty", os.path.splitext(path)[1].lower()
            rows.append("%s  (%s, %d bytes)" % (clean(path), kind, info.st_size))
            if data and (EXPECT.get(ext, kind) != kind or (ext in TEXT_EXT and kind != "text")):
                hint = "encrypted or damaged?" if kind == "unknown data" else "the name does not match the contents"
                wrong.append("%s  is %s: %s" % (clean(path), kind, hint))
        self.items("Files whose name does not match their contents", wrong)
        self.items("Other files in home folders", rows, limit=60)

    # ---- programs ----
    def programs(self):
        image, found, developer = self.image, [], 0
        for path, info in image.files.items():
            if not info.st_mode & 0o111 or not image.loose(path):
                continue
            if (DEV_DIRS | {".cache"}) & set(path.split("/")):
                developer += 1
            elif (image.read(path, 4) or b"").startswith((b"\x7fELF", b"#!")):
                found.append(path)
        # Home folders first, then the odd places, then where administrators normally install things
        found.sort(key=lambda p: (0 if image.home(p) else 2 if p.startswith(("/usr/", "/lib")) else 1, p))
        originals = image.originals()
        copies = {p: originals.get(image.digest(p, ["md5"]).get("md5")) for p in found if p.startswith("/usr/lib/cups/backend/")}
        found = [p for p in found if not copies.get(p)]  # CUPS itself copies its printer programs there
        shown, rows = found if self.options.all else found[:30], []
        for path in shown:
            info, data, digest = image.files[path], image.read(path, 1 << 25) or b"", image.digest(path, ["md5", "sha256"])
            same = originals.get(digest.get("md5"))
            special = [n for bit, n in ((stat.S_ISUID, "SETUID"), (stat.S_ISGID, "SETGID")) if info.st_mode & bit]
            rows.append(["%s  (%s, %d bytes%s)" % (clean(path), "script" if data.startswith(b"#!") else "Linux program",
                                                  info.st_size, ", " + " ".join(special) if special else ""),
                         "sha256 %s" % digest.get("sha256", "?")]
                        + (["<-- A COPY of %s" % clean(same)] if same else self.clues(data, path))
                        + (["(only the first 32 MiB were searched)"] if info.st_size > 1 << 25 else []))
        note = "The clues are text found inside the file; neighbouring texts can be stuck together. Nothing was run." + (
            " %d more are in developer folders (node_modules, .git, ...) and are not shown." % developer if developer else "")
        if not image.dpkg:
            note += " There is no dpkg database here, so programs from packages are listed too."
        self.items("Programs that no package installed", rows, note, limit=30)
        rest = {}
        for path in found[len(shown):]:
            folder = "/".join(path.split("/")[:-1][:4])
            rest[folder] = rest.get(folder, 0) + 1
        if rest:
            self.say("NOT ANALYSED: %d more programs (--all includes them, slowly):" % (len(found) - len(shown)), 1)
            for folder, count in sorted(rest.items(), key=lambda item: -item[1])[:12]:
                self.say("%5d in %s/" % (count, clean(folder)), 2)
            if len(rest) > 12:
                self.say("... and %d more folders" % (len(rest) - 12), 2)
        self.data_files()

    def clues(self, data, path):
        text, used = strings(data), strings(loaded(data))
        # The compiler stores texts end to end, and may store one hash in two pieces of 16
        runs = [r for r in dict.fromkeys(re.findall(r"[0-9a-f]{16,}", used)) if re.search(r"\d", r) and re.search(r"[a-f]", r)
                and "0123456789" not in r]
        whole = [r for r in runs if len(r) in HASH_NAMES and len(set(r)) > 4]
        halves = [r for r in runs if len(r) <= 20][:12]
        for run in runs:
            for size in HASH_NAMES:
                if size <= len(run) <= size + 6:
                    for value in windows(run, size):
                        self.guesses.setdefault(value, path)
        for first, second in itertools.permutations(halves, 2):
            for value in itertools.product(windows(first, 16), windows(second, 16)):
                self.guesses.setdefault("".join(value), path + " (joined from two pieces)")
        looks = [
            ("hash?", whole),
            ("part of a hash?", halves),
            ("database query", re.findall(r"(?:SELECT .{1,80}? FROM |INSERT INTO |UPDATE \w+ SET |DELETE FROM )[^\n]{0,80}", text)),
            ("starts a shell", re.findall(r"/bin/(?:ba|da|z)?sh", text)),
            ("usage", re.findall(r"[Uu]sage:[^\n]{3,100}", text)),
            ("options", re.findall(r"(?<![\w-])--[a-z][a-z0-9-]{2,30}", text)),
            ("paths", re.findall(r"/(?:var|etc|home|opt|srv|tmp|usr/local|mnt|media)/[\w.-]+(?:/[\w.-]*)*", text)),
            ("data files", re.findall(r"[\w-]{2,40}\.(?:json|xml|db|sqlite3?|ya?ml|conf|ini|csv|txt|env)(?![a-z]?\w*\()", text)),
            ("environment", re.findall(r"(?<![A-Z])[A-Z][A-Z0-9]{1,20}_(?:[A-Z0-9]+_)*?(?:PATH|KEY|TOKEN|SECRET|PASSWORD|PASS|HOST|PORT|URL|DIR)", text)),
            ("addresses", re.findall(r"https?://[\w.:/-]{4,80}|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?![\d.])", text)),
            ("secrets?", re.findall(r"(?i)[^\n]{0,25}(?:passw(?:or)?d|secret|api[_-]?key|serial)[^\n]{0,45}", text)),
            ("versions", re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,4}(?![\d.])", used)),
        ]
        rows = []
        for label, hits in looks:
            hits = [clean(h.strip(), 140) for h in dict.fromkeys(hits)]
            if hits:
                limit = len(hits) if self.options.all else 6
                rows.append("%s: %s" % (label, " ; ".join(hits[:limit]) + (" ; ... %d more" % (len(hits) - limit) if len(hits) > limit else "")))
        return rows

    def data_files(self):
        image, rows = self.image, []
        for path, info in sorted(image.files.items()):
            parts = path.split("/")
            if not image.loose(path) or DEV_DIRS & set(parts) or not info.st_size:
                continue
            if not (image.home(path) or path.startswith(("/opt/", "/srv/", "/var/www/", "/var/lib/", "/usr/local/", "/mnt/"))):
                continue
            # /var/lib is full of ordinary state files: only look in folders no package made there
            if path.startswith("/var/lib/") and (not image.loose("/".join(parts[:4])) or GENERATED_STATE.match(path)):
                continue
            if any(p.startswith(".") and p != ".env" for p in parts):
                continue
            head = image.read(path, 16) or b""
            if head.startswith(b"SQLite format 3\0"):
                rows.append(["%s  (SQLite database, %d bytes)" % (clean(path), info.st_size)] + self.sqlite(path))
            elif path.lower().endswith(CONFIG_EXT) or parts[-1] == ".env" or path.startswith("/var/lib/"):
                rows.append(["%s  (%d bytes)" % (clean(path), info.st_size)] + self.preview(path, 8))
        self.items("Data and settings files that no package installed", rows)

    def sqlite(self, path):
        """Table contents, read from a copy in memory where Python can do that (3.11 and newer)."""
        rows, info = [], self.image.files[path]
        if info.st_size > 1 << 28:
            return ["(too large to show)"]
        header = self.image.read(path, 100) or b""
        if len(header) == 100 and header[24:28] == header[92:96]:  # otherwise the page count is not reliable
            page, pages = struct.unpack(">H", header[16:18])[0], struct.unpack(">I", header[28:32])[0]
            if (65536 if page == 1 else page) * pages > info.st_size:
                rows.append("(DAMAGED: the file is cut short, so rows may be missing or show as None)")
        db = None
        try:
            if hasattr(sqlite3.Connection, "deserialize"):
                data = bytearray(self.image.read(path, 1 << 28) or b"")
                data[18:20] = b"\1\1"  # a copy in memory cannot have the separate -wal file of "WAL mode"
                db = sqlite3.connect(":memory:")
                db.deserialize(bytes(data))
            else:
                rows.append("(last opened %s; this report changes that time)" % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(info.st_atime)))
                db = sqlite3.connect("file:%s?mode=ro&immutable=1" % urllib.parse.quote(os.fsencode(self.image.real(path))), uri=True)
            db.text_factory = lambda b: b.decode("utf-8", "replace")
            for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql NOT LIKE 'CREATE VIRTUAL%'").fetchall():
                name = '"%s"' % table.replace('"', '""')
                count = db.execute("SELECT count(*) FROM " + name).fetchone()[0]
                limit = 1000 if self.options.all else 6
                cursor = db.execute("SELECT * FROM %s LIMIT %d" % (name, limit))
                rows.append("table %s, %d rows: %s" % (clean(table), count, ", ".join(clean(c[0]) for c in cursor.description)))
                rows.extend("  | " + clean(" | ".join(map(str, r)), 200) for r in cursor)
                if count > limit:
                    rows.append("  | ... %d more" % (count - limit))
        except (sqlite3.Error, OSError, MemoryError) as err:
            rows.append("(could not be read completely: %s)" % clean(err))
        finally:
            if db:
                db.close()
        if path + "-wal" in self.image.files:
            rows.append("(newer changes in %s-wal are not shown)" % clean(path))
        return rows

    # ---- system ----
    def system(self):
        if self.image.root:
            self.say()
            self.say("-- Network: not shown for a mounted disk (--root)")
        else:
            self.network()
        self.services()
        self.logins()
        self.jobs()
        self.accounts()
        self.history()

    def network(self):
        owners = {}  # socket inode -> pid
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                for fd in os.listdir("/proc/%s/fd" % pid):
                    target = os.readlink("/proc/%s/fd/%s" % (pid, fd))
                    if target.startswith("socket:["):
                        owners.setdefault(target[8:-1], pid)
            except OSError:
                pass

        def program(inode):
            pid = owners.get(inode)
            if not pid:
                return "program unknown" + ("" if os.geteuid() == 0 else " (run as root to see it)")
            try:
                exe = os.readlink("/proc/%s/exe" % pid)
            except OSError:
                exe = "?"
            command = self.image.text_proc("/proc/%s/cmdline" % pid).replace("\0", " ").strip()
            loose = "" if exe == "?" or not self.image.loose(exe) else "  <-- NOT FROM A PACKAGE"
            return "%s [pid %s] %s%s" % (clean(exe), pid, clean(command, 160), loose)

        listening, connected = [], []
        for proto in ("tcp", "tcp6", "udp", "udp6"):
            for line in self.image.text_proc("/proc/net/" + proto).splitlines()[1:]:
                field = line.split()
                local, remote, state, inode = field[1], field[2], field[3], field[9]
                if state == ("0A" if proto.startswith("tcp") else "07"):
                    port = int(local.split(":")[1], 16)
                    listening.append((port, "%-4s %-28s %s" % (proto[:3], address(local), program(inode))))
                elif state == "01" and not address(remote).startswith(("127.", "[::1]")):
                    connected.append("%-4s %s -> %s  %s" % (proto[:3], address(local), address(remote), program(inode)))
        self.items("Open ports", [text for _, text in sorted(set(listening))],
                   "0.0.0.0 and [::] accept other computers; 127.0.0.1 and [::1] only this one.")
        self.items("Connections to other computers", sorted(set(connected)))

    def services(self):
        image, rows, snaps = self.image, [], 0
        enabled = {p.rsplit("/", 1)[1] for p in image.links if re.search(r"/systemd/.*\.(wants|requires)/", p)}
        for path in sorted(image.files):
            if not re.search(r"/systemd/(system|user)/(.*\.d/[^/]+\.conf|[^/]+\.(service|socket|timer|path|mount))$", path) or not image.loose(path):
                continue
            name = path.rsplit("/", 1)[1]
            if name.startswith("snap"):
                snaps += 1
                continue
            keep = r"^\s*(Exec\w+|User|WorkingDirectory|Environment\w*|Listen\w+|On\w+|PathExists|After|Requires|Wants|BindsTo)\s*="
            lines = [clean(line.strip()) for line in image.text(path).splitlines() if re.match(keep, line)]
            starts = "  (starts with the system)" if name in enabled else ""
            rows.append([clean(path) + starts] + ["| " + line for line in lines])
        for path in sorted(image.files):
            if re.search(r"(/\.config/autostart/|^/etc/xdg/autostart/).*\.desktop$", path) and image.loose(path):
                rows.append([clean(path) + "  (starts at login)"]
                            + ["| " + clean(line) for line in image.text(path).splitlines() if line.startswith("Exec=")])
        self.items("Services and login programs that no package installed", rows,
                   "%d snap units are not shown." % snaps if snaps else "")

    def logins(self):
        image, rows = self.image, []
        for path in sorted(p for p in image.files if p.startswith("/etc/pam.d/")):
            for number, line in enumerate(image.text(path).splitlines(), 1):
                if re.match(r"\s*[^#\s].*\bpam_(exec|script|python|perl)\b", line):
                    rows.append("%s:%d: %s" % (clean(path), number, clean(line.strip())))
        rows += ["%s  <-- login module NOT FROM A PACKAGE" % clean(p) for p in sorted(image.files)
                 if re.search(r"/security/[^/]+\.so$", p) and image.loose(p) and image.dpkg]
        self.items("Login (PAM) rules that run a program", rows, "For weak login settings use: ccp-script.sh --audit")

    def jobs(self):
        image, rows = self.image, []
        # The lines Debian and Ubuntu ship, matched whole so that nothing can hide behind them
        run = r"cd / && run-parts --report /etc/cron\.(hourly|daily|weekly|monthly)"
        stock = re.compile(r"[\d* \t]+root\s+(test -x /usr/sbin/anacron \|\| (\( *%s *\)|\{ *%s; *\})|%s)\s*|SHELL=/bin/sh"
                           r"|PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin" % (run, run, run))
        for path in sorted(image.files):
            if path == "/etc/crontab" or path == "/etc/rc.local" or path.startswith("/var/spool/cron/") or \
                    (re.match(r"/etc/cron\.[a-z]+/", path) and image.loose(path)):
                lines = [clean(line) for line in image.text(path).splitlines() if re.match(r"\s*[^#\s]", line)
                         and not stock.fullmatch(line)]
                if lines:
                    limit = len(lines) if self.options.all else 12
                    rows.append([clean(path)] + ["| " + line for line in lines[:limit]]
                                + (["| ... %d more lines" % (len(lines) - limit)] if len(lines) > limit else []))
        self.items("Scheduled jobs that no package installed", rows)

    def accounts(self):
        image, rows, groups = self.image, [], {}
        for line in image.text("/etc/group").splitlines():
            field = line.split(":")
            if len(field) == 4 and field[0] in ("sudo", "admin", "wheel", "adm", "docker", "lxd", "shadow", "disk"):
                for user in filter(None, field[3].split(",")):
                    groups.setdefault(user, []).append(field[0])
        for line in image.text("/etc/passwd").splitlines():
            field = line.split(":")
            if len(field) == 7 and field[2].isdigit() and (field[2] == "0" or 1000 <= int(field[2]) < 65534):
                self.words.update((field[0], field[4].split(",")[0]))
                keys = "%s/.ssh/authorized_keys" % field[5]
                rows.append("%s  uid %s, %s%s%s%s" % (
                    clean(field[0]), field[2], clean(field[6]), "  groups: " + " ".join(groups[field[0]]) if field[0] in groups else "",
                    "  has SSH keys in %s" % clean(keys) if keys in image.files else "",
                    "  <-- a second root account" if field[2] == "0" and field[0] != "root" else ""))
        self.items("Accounts for people, and root", rows)

    def history(self):
        image, rows = self.image, []
        limit = 10 ** 6 if self.options.all else 25
        for path in sorted(image.files):
            if re.match(r"(/home/[^/]+|/root)/\.\w+_history$", path):
                lines = [clean(line, 200) for line in image.text(path, 1 << 22).splitlines() if line.strip()]
                if lines:
                    cut = ["(the last %d of %d lines)" % (limit, len(lines))] if len(lines) > limit else []
                    rows.append([clean(path)] + cut + ["| " + line for line in lines[-limit:]])
        self.items("Commands that people typed", rows)
        log = image.text("/var/log/auth.log", 1 << 26)
        if not log:
            self.say()
            self.say("-- /var/log/auth.log is missing or empty; if this system uses the journal, try: journalctl _COMM=sudo")
            return
        lines = [clean(line, 240) for line in log.splitlines() if re.search(
            r"COMMAND=|(useradd|userdel|usermod|groupadd|passwd|chpasswd)\[|Accepted (password|publickey)", line)]
        self.items("sudo, account changes and SSH logins in auth.log (newest last)", lines if self.options.all else lines[-limit:],
                   "The last %d of %d." % (limit, len(lines)) if len(lines) > limit else "")

    # ---- hashes ----
    def crack(self):
        if not self.hashes and not self.guesses:
            self.items("Hashes found", [])
            return
        wanted = {}
        for value in itertools.chain(self.hashes, self.guesses):
            wanted.setdefault(len(value), {})[value] = None
        algorithms = [(HASH_NAMES[size], getattr(hashlib, HASH_NAMES[size]), wanted[size]) for size in wanted]
        # Is a hash from a question or note that of a file in a home folder? (at most half of the time)
        begin, names, files_left = time.time(), sorted({HASH_NAMES[len(value)] for value in self.hashes}), False
        for path, info in self.image.files.items():
            if names and self.image.home(path) and not re.search(r"/\.(cache|mozilla|config|local/(?!share/Trash))", path) and info.st_size:
                if info.st_size > 1 << 28 or time.time() - begin > self.options.seconds / 2:
                    files_left = True
                    continue
                for value in self.image.digest(path, names).values():
                    if value in wanted[len(value)]:
                        wanted[len(value)][value] = "the hash of the file " + clean(path)
        lists = [w for w in self.options.wordlist] or [w for w in (
            "/usr/share/dict/words", "/usr/share/john/password.lst", "/usr/share/wordlists/rockyou.txt",
            "/usr/share/wordlists/rockyou.txt.gz") if os.path.exists(w)]
        tried, stop = 0, begin + self.options.seconds

        def words():
            for word in sorted(self.words | {socket.gethostname()} | {p.rsplit("/", 1)[1] for p in self.image.files if self.image.home(p)}):
                yield os.fsencode(word)
            for name in lists:
                with (gzip.open if name.endswith(".gz") else open)(name, "rb") as handle:
                    for line in handle:
                        yield line.rstrip(b"\r\n")
        out_of_time = False
        for word in words():
            tried += 1
            if not tried % 4096 and time.time() > stop:
                out_of_time = True
                break
            for form in {word, word.lower(), word.capitalize()}:
                for _, function, values in algorithms:
                    value = function(form).hexdigest()
                    if value in values:
                        values[value] = "'%s'" % clean(form)
        rows, programs = [], sorted({source.replace(" (joined from two pieces)", "") for source in self.guesses.values()})
        for value, source in itertools.chain(self.hashes.items(), self.guesses.items()):
            answer = wanted[len(value)][value]
            if answer:
                rows.append("%s = %s   [%s, from %s]" % (value, answer, HASH_NAMES[len(value)], clean(source)))
            elif value in self.hashes:
                rows.append("%s   not found  [%s length, from %s]" % (value, HASH_NAMES[len(value)], clean(source)))
        note = "Tried %d words from the image%s." % (tried, " and " + ", ".join(map(clean, lists)) if lists else
                                                    " only: no word list on this computer, give one with --wordlist")
        if out_of_time:
            note += " STOPPED after %d seconds, before the end of the list (see --seconds)." % self.options.seconds
        if files_left:
            note += " Not every file in the home folders was compared (very large, or no time left)."
        if programs:
            note += " Also tried the possible hashes in %d program(s); those are listed only if a word matched." % len(programs)
        self.items("Hashes found", rows, note)
        if not rows:
            self.say(note, 1)


# State folders that ordinary Debian, Ubuntu and Mint systems create in /var/lib at run time
GENERATED_STATE = re.compile(
    r"^/var/lib/(NetworkManager|systemd|ucf|pam|dbus|misc|update-\w+|PackageKit|AccountsService|gdm3?|lightdm\w*|colord|"
    r"alsa|bluetooth|command-not-found|fwupd|geoclue|grub|initramfs-tools|logrotate|man-db|plymouth|polkit-1|power-profiles-daemon|"
    r"private|python|shells\.state|sudo|swcatalog|app-info|ubuntu-\w+|unattended-upgrades|udisks2|upower|usb_modeswitch|usbutils|"
    r"vim|xfonts|xkb|xml-core|sgml-base|emacsen-common|aspell|dictionaries-common|ispell|hunspell|apport|boltd|dhcp|cloud|"
    r"landscape|snapd|os-prober|tpm|whoopsie|openvpn|saned|samba|mysql|postgresql|redis|nginx|apache2|php|fontconfig|"
    r"ca-certificates-java|libreoffice|linuxmint|mintsystem|ieee-data|gconf|binfmts|flatpak|doc-base|git|hp|linux-boot-probes)(/|$|\.)")


def address(value):
    """The kernel's hexadecimal address in the usual form."""
    raw, port = value.split(":")
    data = b"".join(struct.pack("=I", int(raw[i:i + 8], 16)) for i in range(0, len(raw), 8))
    if len(data) == 4:
        return "%s:%d" % (socket.inet_ntop(socket.AF_INET, data), int(port, 16))
    return "[%s]:%d" % (socket.inet_ntop(socket.AF_INET6, data), int(port, 16))


def options(argv):
    parser = argparse.ArgumentParser(description="Read-only evidence collector for Linux practice images. PRACTICE ONLY.",
                                     epilog="Sections: " + "; ".join("%s (%s)" % s for s in SECTIONS.items()))
    parser.add_argument("--only", default=",".join(SECTIONS), help="comma-separated sections (see below)")
    parser.add_argument("--find", action="append", default=[], metavar="WORD", help="also search file names for WORD (repeatable)")
    parser.add_argument("--wordlist", action="append", default=[], metavar="FILE", help="words to try on the hashes (repeatable)")
    parser.add_argument("--seconds", type=int, default=120, help="longest time to spend on hashes (default 120)")
    parser.add_argument("--root", default="/", metavar="DIR", help="read a mounted disk instead of this computer")
    parser.add_argument("--out", metavar="FILE", help="also save the report to a new file")
    parser.add_argument("--all", action="store_true", help="do not shorten long lists")
    result = parser.parse_args(argv)
    result.only = [s.strip() for s in result.only.split(",") if s.strip()]
    unknown = [s for s in result.only if s not in SECTIONS]
    if unknown or not result.only:
        parser.error("unknown section: %s (choose from %s)" % (", ".join(unknown) or "none given", ", ".join(SECTIONS)))
    if not os.path.isdir(result.root):
        parser.error("not a folder: " + result.root)
    for name in result.wordlist:
        if not os.path.isfile(name):
            parser.error("word list not found: " + name)
    return result


def main(argv=None):
    opts = options(argv)
    save = None
    if opts.out:
        try:
            save = os.fdopen(os.open(opts.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8")
        except OSError as err:
            sys.exit("Cannot create %s: %s" % (opts.out, err.strerror))
    sys.stdout.reconfigure(errors="backslashreplace")
    print("Reading the file list...", file=sys.stderr, flush=True)
    image = Image(opts.root)
    if not image.root:  # leave this script and its report out of the report
        for own in (__file__, opts.out or __file__):
            image.files.pop(os.path.realpath(own), None)
    report = Report(image, opts)
    report.say("Evidence report. PRACTICE ONLY: not allowed in a CyberPatriot competition round (Rules Book 3010.4.D).")
    report.say("Read %d files and %d folders in %s" % (len(image.files), len(image.dirs), image.root or "/"))
    if os.geteuid() != 0:
        report.say("NOT RUN AS ROOT: other people's files are missing below. Run it again with sudo.")
    steps = {"questions": report.questions, "files": report.hidden_and_misplaced, "programs": report.programs,
             "system": report.system, "hashes": report.crack}
    for number, name in enumerate(SECTIONS, 1):
        if name in opts.only:
            report.say()
            report.say("==== %d. %s ====" % (number, SECTIONS[name]))
            steps[name]()
    report.say()
    report.say("==== Not looked at ====")
    report.say("Always skipped: " + " ".join(sorted(SKIP_DIRS)), 1)
    for title, paths in (("Other file systems", image.skipped), ("Scoring software", image.scoring), ("Could not be read", image.unreadable)):
        if paths:
            shown = sorted(paths) if opts.all else sorted(paths)[:10]
            more = " ... %d more" % (len(paths) - len(shown)) if len(shown) < len(paths) else ""
            report.say("%s (%d): %s%s" % (title, len(paths), " ".join(map(clean, shown)), more), 1)
    if save:
        with save:
            save.write("\n".join(report.lines).encode("utf-8", "backslashreplace").decode("utf-8") + "\n")
        print("Saved to " + opts.out, file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nStopped.")
    except BrokenPipeError:  # e.g. piped into head
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
