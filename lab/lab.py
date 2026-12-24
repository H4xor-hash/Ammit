#!/usr/bin/env python3
"""A loopback web server and the clients that visit it.

    python3 lab/lab.py              write logs and a capture to lab/out/
    python3 lab/lab.py --nmap       also scan the server with nmap, if installed
    python3 lab/lab.py --fixtures   refresh the logs in testdata/

Everything stays on 127.0.0.1. The clients imitate request shapes described in
docs/signal-research.md. ARTEX itself is not used. Requests really cross a
socket, but the clock and the client addresses are made up, so that hours of
traffic take seconds and every run gives the same files.
"""

import argparse
import json
import random
import shutil
import socket
import struct
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
START = datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)
SERVER_IP = "198.51.100.10"  # in the capture only
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15"

PAGES = ["/", "/login", "/signup", "/docs", "/pricing", "/blog", "/blog/first-post", "/about"]
CHUNKS = [f"/assets/chunk-{i:02d}.js" for i in range(24)]
ASSETS = ["/assets/site.css", "/assets/app.js", "/assets/vendor.js", "/assets/logo.png", "/favicon.ico"]
API = ["/api/items", "/api/session", "/api/health"]


# --- Server ---------------------------------------------------------------


def respond(method, path):
    """Return (status, content type, body)."""
    path = path.split("?")[0]
    if path in PAGES:
        links = "".join(f'<a href="{p}">{p}</a>' for p in PAGES)
        return 200, "text/html", f"<html><head><title>Example shop</title></head><body>{links}</body></html>"
    if path in ASSETS or path in CHUNKS:
        return 200, "application/octet-stream", "x" * 500
    if path in API or path.startswith("/api/items/"):
        return 200, "application/json", '{"ok":true}'
    return 404, "text/html", "<html><body>Not found</body></html>"


class Server:
    """Answers HTTP on loopback and writes each request to the logs."""

    def __init__(self, out):
        out.mkdir(parents=True, exist_ok=True)
        self.now = START
        self.client = "127.0.0.1"
        self.lock = threading.Lock()
        self.combined = open(out / "access.log", "w", encoding="utf-8")
        self.caddy = open(out / "caddy.json", "w", encoding="utf-8")
        self.capture = Capture(out / "lab.pcap")
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn:
            conn.settimeout(10)  # nmap first waits for a greeting
            data = b""
            try:
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    part = conn.recv(65536)
                    if not part:
                        return
                    data += part
                    if b" HTTP/" not in data:
                        break  # not a web request; refuse it at once
                conn.sendall(self.answer(data))
            except OSError:
                return

    def answer(self, data):
        head = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        parts = head[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        method, uri, protocol = parts
        headers = [tuple(h.split(": ", 1)) for h in head[1:] if ": " in h]
        find = {k.lower(): v for k, v in headers}
        status, kind, body = respond(method, uri)
        payload = b"" if method == "HEAD" else body.encode()
        reply = (f"HTTP/1.1 {status} {'OK' if status == 200 else 'Not Found'}\r\nContent-Type: {kind}\r\n"
                 f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + payload
        with self.lock:
            agent, referer = find.get("user-agent", "-"), find.get("referer", "-")
            stamp = self.now.strftime("%d/%b/%Y:%H:%M:%S +0000")
            self.combined.write(f'{self.client} - - [{stamp}] "{method} {uri} {protocol}" {status} {len(payload)} "{referer}" "{agent}"\n')
            grouped = {}
            for k, v in headers:
                grouped.setdefault("-".join(w.capitalize() for w in k.split("-")), []).append(v)
            self.caddy.write(json.dumps({
                "level": "info", "ts": self.now.timestamp(), "logger": "http.log.access", "msg": "handled request",
                "request": {"remote_ip": self.client, "client_ip": self.client, "proto": protocol, "method": method,
                            "host": find.get("host", ""), "uri": uri, "headers": grouped},
                "status": status, "size": len(payload)}) + "\n")
            self.capture.exchange(self.now, self.client, data, reply)
        return reply

    def close(self):
        self.socket.close()
        for f in (self.combined, self.caddy, self.capture.file):
            f.close()


class Capture:
    """Writes the exchanged bytes as a packet capture.

    Capturing loopback needs administrator rights, so the packets around the
    real bytes are made here instead.
    """

    def __init__(self, path):
        self.file = open(path, "wb")
        self.file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))  # 101: raw IP
        self.port = 20000

    def exchange(self, when, client, request, reply):
        self.port = 20000 + (self.port - 19999) % 40000
        ends = {True: [client, self.port, 1000], False: [SERVER_IP, 80, 5000]}  # address, port, next sequence number
        micro = 0

        def send(from_client, flags, data=b""):
            nonlocal micro
            src, dst = ends[from_client], ends[not from_client]
            self.packet(when + timedelta(microseconds=micro), src, dst, flags, data)
            src[2] += len(data) + (1 if flags & 0x03 else 0)  # SYN and FIN count as one
            micro += 50

        send(True, 0x02)
        send(False, 0x12)
        send(True, 0x10)
        for from_client, data in ((True, request), (False, reply)):
            for i in range(0, len(data), 1400):
                send(from_client, 0x18, data[i:i + 1400])
            send(not from_client, 0x10)
        send(False, 0x11)
        send(True, 0x11)
        send(False, 0x10)

    def packet(self, when, src, dst, flags, data):
        ack = dst[2] if flags & 0x10 else 0
        a, b = socket.inet_aton(src[0]), socket.inet_aton(dst[0])
        tcp = struct.pack("!HHIIBBHHH", src[1], dst[1], src[2], ack, 5 << 4, flags, 65535, 0, 0) + data
        check = checksum(a + b + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
        tcp = tcp[:16] + struct.pack("!H", check) + tcp[18:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, a, b)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        stamp = when.timestamp()
        self.file.write(struct.pack("<IIII", int(stamp), when.microsecond, len(ip + tcp), len(ip + tcp)) + ip + tcp)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


# --- Clients --------------------------------------------------------------


class Client:
    """One visitor: an address and a User-Agent."""

    def __init__(self, server, address, agent):
        self.server, self.agent = server, agent
        server.client = address

    def wait(self, seconds):
        self.server.now += timedelta(seconds=seconds)

    def send(self, path, method="GET", agent=None, after=0.0, **headers):
        """Send one request, then let the clock run for a moment."""
        agent = self.agent if agent is None else agent
        lines = [f"{method} {path} HTTP/1.1", "Host: shop.example"]
        if agent:
            lines.append("User-Agent: " + agent)
        lines += [f"{k.replace('_', '-')}: {v}" for k, v in headers.items()]
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as s:
            s.sendall("\r\n".join(lines + ["Connection: close", "", ""]).encode())
            while s.recv(65536):
                pass
        self.wait(after)

    def browse(self, page):
        """Load a page the way a browser does, with its assets."""
        self.send(page, after=0.2, Accept="text/html", Accept_Language="en")
        for asset in ASSETS:
            self.send(asset, after=0.05, Referer="https://shop.example" + page)


def attack(server):
    """Each function call is one client address and one behaviour."""
    # ARTEX defaults: page fetcher, script harvester and spider.
    c = Client(server, "192.0.2.10", "norma/0.4")
    for page in ("/", "/docs", "/pricing"):
        c.send(page, after=20, Accept_Encoding="gzip")
    c = Client(server, "192.0.2.11", "Mozilla/5.0 (spa-api-recon)")
    harvest(c)
    c = Client(server, "192.0.2.12", "Mozilla/5.0 (spa-api-recon spider)")
    for page in PAGES:
        c.send(page, after=0.1)
    c = Client(server, "192.0.2.13", "ARTEX-Assessment/1.0 (engagement=lab-1)")
    c.send("/", after=1)
    # Task start: one GET, then HEAD requests in a fixed order.
    c = Client(server, "192.0.2.20", "Go-http-client/1.1")
    task_start(c)
    # The same behaviours with an edited User-Agent.
    c = Client(server, "192.0.2.21", CHROME)
    harvest(c)
    c = Client(server, "192.0.2.22", CHROME)
    task_start(c)
    c = Client(server, "192.0.2.23", CHROME)
    for path in ("peers", "edges", "deployments", "renewal-queue", "enrolment", "enrollment", "certificates/renew"):
        c.send("/api/v1/" + path, after=0.2)
    # Several tools from one address, as an agent switches between them.
    c = Client(server, "192.0.2.30", "Go-http-client/1.1")
    c.send("/", after=5)
    c.send("/", agent="norma/0.4", after=30)
    c.send("/", agent="curl/8.14.1", after=40)
    for word in ("admin", "backup", "old", "test", ".git/HEAD"):
        c.send("/" + word, agent="Fuzz Faster U Fool v2.3.0", after=0.1)
    c.wait(60)
    c.send("/api/items?id=1", agent="python-requests/2.32.3", after=30)
    c.send("/api/items?id=1%20AND%208112%3D8112", agent="sqlmap/1.9.9#stable (https://sqlmap.org)", after=1)
    # The same, with the loud tools and ARTEX names removed.
    c = Client(server, "192.0.2.31", "Go-http-client/1.1")
    c.send("/", after=20)
    c.send("/login", agent="curl/8.14.1", after=40)
    c.send("/assets/app.js", agent="python-requests/2.32.3", after=30)
    c.send("/docs", agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36", after=30)
    # An agent with edited User-Agents: quiet tools, then a script harvest.
    c = Client(server, "192.0.2.32", "Go-http-client/1.1")
    task = ["curl/8.14.1", "python-requests/2.32.3", "Mozilla/5.0 HeadlessChrome/140.0.0.0", "Go-http-client/1.1"]
    for agent in task:
        c.send("/api/items", agent=agent, after=25)
    c.agent = CHROME
    harvest(c)
    # Generic scanners.
    c = Client(server, "192.0.2.40", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)")
    c.send("/nice%20ports%2C/Tri%6Eity.txt%2ebak", agent="")
    c.send("/robots.txt", after=1)
    c.send("/HNAP1", after=1)
    c = Client(server, "192.0.2.41", CHROME)
    c.send("/api/items?url=http://c9a1.oast.fun/", after=1)
    c = Client(server, "192.0.2.42", "Mozilla/5.0 (Hydra)")
    for _ in range(5):
        c.send("/login", method="POST", after=0.2)
    c = Client(server, "192.0.2.43", CHROME)
    c.send("/api/items", after=1, X_ARTEX_Replay_Nonce="lab")


def harvest(c):
    """One page, then only scripts, with some that do not exist."""
    c.send("/", after=0.4)
    for path in ["/assets/app.js", "/assets/vendor.js"] + CHUNKS:
        c.send(path, after=0.02)
    for i in range(6):
        c.send(f"/assets/{i}.0a1b2c3d.js", after=0.02)


def task_start(c):
    c.send("/", after=0.3)
    for path in ("/login", "/signup", "/app", "/docs"):
        c.send(path, method="HEAD", after=0.2)


def benign(server):
    """Ordinary visitors, including ones that look a little like tools."""
    rnd = random.Random(1)
    for i in range(40):  # people
        c = Client(server, f"203.0.113.{i + 1}", rnd.choice([CHROME, FIREFOX, SAFARI]))
        for page in rnd.sample(PAGES, rnd.randint(1, 5)):
            c.browse(page)
            c.wait(rnd.uniform(3, 90))
    c = Client(server, "203.0.113.60", CHROME)  # single-page app: many scripts, but styles too
    c.browse("/")
    for chunk in CHUNKS:
        c.send(chunk, after=0.02, Referer="https://shop.example/")
    c = Client(server, "203.0.113.61", CHROME)  # returning visitor: styles and images cached, new scripts
    c.send("/", after=0.2)
    for chunk in CHUNKS[:6]:
        c.send(chunk, after=0.03, Referer="https://shop.example/")
    c = Client(server, "203.0.113.62", FIREFOX)  # password manager: signs up, then logs in
    for page in ("/signup", "/login", "/docs"):
        c.browse(page)
        c.wait(30)
    c = Client(server, "203.0.113.70", "Go-http-client/1.1")  # uptime check
    for _ in range(60):
        c.send("/api/health", after=30)
    c = Client(server, "203.0.113.71", "Go-http-client/2.0")  # link checker with HEAD
    for page in PAGES:
        c.send(page, method="HEAD", after=1)
    c = Client(server, "203.0.113.72", "Mozilla/5.0 (compatible; ExampleBot/1.0; +https://bot.example)")  # search engine
    for page in ["/robots.txt"] + PAGES:
        c.send(page, after=5)
    c = Client(server, "203.0.113.80", CHROME)  # office behind one address: people, a script and a monitor
    for _ in range(4):
        c.browse(rnd.choice(PAGES))
        c.send("/api/items", agent="python-requests/2.32.3", after=20)
        c.agent = FIREFOX
        c.browse(rnd.choice(PAGES))
        c.send("/api/health", agent="curl/8.14.1", after=40)
        c.agent = CHROME
    c = Client(server, "203.0.113.81", CHROME)  # developer: browser, curl and a test script
    c.browse("/docs")
    c.wait(60)
    c.send("/api/items", agent="curl/8.14.1", after=60)
    c.send("/api/items", agent="curl/8.14.1", after=120)
    c.send("/api/items/7", agent="python-requests/2.32.3", after=10)
    c = Client(server, "203.0.113.82", "ShopApp/4.2 (iPhone; iOS 26.1)")  # phone app: API only
    for i in range(30):
        c.send(f"/api/items/{i}", after=2)
    c = Client(server, "203.0.113.83", "Mozilla/5.0 HeadlessChrome/140.0.0.0")  # screenshot service
    c.browse("/pricing")


def tricky(server):
    """Legitimate visitors that come close to a rule, one behaviour each."""
    harmless = "https://shop.example/"
    c = Client(server, "203.0.113.101", CHROME)  # returns with cached styles; the site sends no Referer
    c.send("/", after=0.2)
    for chunk in CHUNKS:
        c.send(chunk, after=0.03)
    c = Client(server, "203.0.113.102", CHROME)  # the same, first visit
    c.browse("/")
    for chunk in CHUNKS:
        c.send(chunk, after=0.03)
    c = Client(server, "203.0.113.103", CHROME)  # large office or cloud gateway
    for agent in ("Go-http-client/2.0", "curl/8.14.1", "python-requests/2.32.3", "Wget/1.25.0"):
        c.browse("/")
        c.send("/api/items", agent=agent, after=300)
    c = Client(server, "203.0.113.104", CHROME)  # small office: three kinds of script
    for agent in ("Go-http-client/2.0", "curl/8.14.1", "python-requests/2.32.3"):
        c.browse("/")
        c.send("/api/items", agent=agent, after=300)
    c = Client(server, "203.0.113.105", "LinkCheck/2.1")  # its list has the four probe paths in order
    for path in ("/", "/login", "/signup", "/app", "/docs"):
        c.send(path, method="HEAD", after=0.5)
    c = Client(server, "203.0.113.106", "Go-http-client/2.0")  # polls twice a second
    for _ in range(300):
        c.send("/api/health", after=0.5)
    c = Client(server, "203.0.113.107", FIREFOX)  # searches a database forum
    c.send("/docs?q=how+does+union+select+work", after=5, Referer=harmless)
    c.send("/docs?q=select+from+where+example", after=5, Referer=harmless)
    c = Client(server, "203.0.113.108", CHROME)  # pastes an injection example into a search box
    c.send("/docs?q=1%27%20UNION%20ALL%20SELECT%20NULL,NULL--", after=5, Referer=harmless)
    c = Client(server, "203.0.113.109", FIREFOX)  # a school site: British and American spelling
    c.send("/enrolment", after=5)
    c.send("/enrollment", after=5)
    c = Client(server, "203.0.113.110", CHROME)  # user of a real certificate API
    for path in ("peers", "deployments", "certificates/renew"):
        c.send("/api/v1/" + path, after=1, Referer=harmless)
    c = Client(server, "203.0.113.111", "Mozilla/5.0 HeadlessChrome/140.0.0.0")  # synthetic monitoring
    for _ in range(5):
        c.browse("/login")
        c.send("/api/health", agent="Go-http-client/2.0", after=60)
    c = Client(server, "203.0.113.112", "Prometheus/3.1")  # metrics
    for _ in range(40):
        c.send("/api/health", after=15)
    c = Client(server, "203.0.113.113", CHROME)  # an article about the Norma opera
    c.send("/blog?q=norma/bellini", after=5, Referer=harmless)


def nmap(server):
    """A real scan with a real tool."""
    server.client = "192.0.2.50"
    command = ["nmap", "-Pn", "-sV", "--version-light", "--host-timeout", "40s", "-p", str(server.port), "--script", "+http-title,+http-headers,+http-robots.txt,+http-methods", "127.0.0.1"]
    # "+" runs the web scripts although the port is not a usual one.
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, timeout=50)


def run(out, clients):
    server = Server(out)
    try:
        clients(server)
    finally:
        server.close()
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "lab/out")
    parser.add_argument("--nmap", action="store_true", help="also scan the server with nmap")
    parser.add_argument("--fixtures", action="store_true", help="copy the logs to testdata/")
    args = parser.parse_args()
    if args.nmap and not shutil.which("nmap"):
        parser.error("nmap is not installed")
    if args.nmap and args.fixtures:
        parser.error("nmap traffic differs between runs, so it cannot be a fixture")
    traffic = {"attack": attack, "benign": benign, "tricky": tricky} | ({"nmap": nmap} if args.nmap else {})
    for name, clients in traffic.items():
        out = run(args.out / name, clients)
        print("wrote", out)
        if args.fixtures and name != "tricky":
            shutil.copy(out / "access.log", ROOT / "testdata" / name / "lab.log")
            print("updated", f"testdata/{name}/lab.log")


if __name__ == "__main__":
    main()
