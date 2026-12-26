"""The only way out for a practice image: package servers of the distributions. Everything else is refused, because the images
contain planted malware. iptables sends all web traffic of the virtual machine here (port 3128 = http, 3129 = https)."""
import re, socket, sys, threading
ALLOW = re.compile(r"(^|\.)(ubuntu\.com|debian\.org|linuxmint\.com|launchpad\.net|launchpadcontent\.net|snapcraft\.io|snapcraftcontent\.com|canonical\.com"
                   r"|mozilla\.org|mozilla\.net|dl\.google\.com|elastic\.co|download\.docker\.com|freebsd\.org)$", re.I)
seen, lock = set(), threading.Lock()

def note(word, host):
    with lock:
        if (word, host) not in seen:
            seen.add((word, host)); print(word, host, flush=True)

def sni(d):
    try:
        p = 43; p += 1 + d[p]; p += 2 + int.from_bytes(d[p:p+2], "big"); p += 1 + d[p]; end = p + 2 + int.from_bytes(d[p:p+2], "big"); p += 2
        while p < end:
            kind, size = int.from_bytes(d[p:p+2], "big"), int.from_bytes(d[p+2:p+4], "big")
            if kind == 0: return d[p+9:p+4+size].decode()
            p += 4 + size
    except (IndexError, UnicodeDecodeError): pass
    return ""

def pipe(a, b):
    try:
        while (x := a.recv(65536)): b.sendall(x)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass

def serve(c, port):
    c.settimeout(60)
    try:
        d = c.recv(65536)
        if port == 80:
            while d and b"\r\n\r\n" not in d and len(d) < 65536: d += c.recv(65536)
            m = re.search(rb"(?im)^host:\s*([^\s:]+)", d); host = m[1].decode() if m else ""
        else:
            while len(d) >= 5 and len(d) < 5 + int.from_bytes(d[3:5], "big"): d += c.recv(65536)
            host = sni(d)
        if not ALLOW.search(host): note("refused", host or "?"); c.close(); return
        note("allowed", host); s = socket.create_connection((host, port), 30); s.sendall(d); c.settimeout(600); s.settimeout(600)
        threading.Thread(target=pipe, args=(c, s), daemon=True).start(); pipe(s, c)
    except OSError: pass
    finally: c.close()

def listen(own, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", own)); s.listen(128)
    while True: threading.Thread(target=serve, args=(s.accept()[0], port), daemon=True).start()

if __name__ == "__main__":
    threading.Thread(target=listen, args=(3129, 443), daemon=True).start(); listen(3128, 80)
