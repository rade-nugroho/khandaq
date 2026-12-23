#!/usr/bin/env python3
"""End-to-end check of the real binary over HTTP, on 127.0.0.1 only.

A tiny demo application sits behind a stand-in for Traefik's ForwardAuth, which
writes a Traefik-shaped JSON access log. This is not Traefik itself.
Usage: python3 uji/loopback.py target/release/khandaq
"""
import http.client, http.server, json, os, pathlib, re, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
DIR = pathlib.Path(tempfile.mkdtemp(prefix="khandaq-uji-"))
STATE, LOG = DIR / "state", DIR / "access.log"
UMPAN = "/api/internal/export-v1"
STAFF, JAHAT = "198.51.100.20", "203.0.113.50"
dilayani = []  # what reached the application


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def aplikasi(path, sesi):
    if path in ("/", "/lacak"):
        return 200, "<html></html>"
    if path.endswith(".js"):
        return 200, f'fetch("{UMPAN}")'
    if path == "/api/me" or re.fullmatch(r"/api/shipments/\d+/pod", path):
        return (200, "{}") if sesi else (401, "")
    return 404, ""


class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        ip = self.headers["X-Uji-Ip"]
        c = http.client.HTTPConnection("127.0.0.1", GERBANG, timeout=5)
        h = {k: v for k, v in self.headers.items() if k != "X-Uji-Ip"}
        h |= {"X-Forwarded-For": ip, "X-Forwarded-Uri": self.path, "X-Forwarded-Method": "GET"}
        c.request("GET", "/periksa", headers=h)
        r = c.getresponse()
        body, status, kid = r.read(), r.status, r.getheader("X-Khandaq-Id")
        sent = [(k, v) for k, v in r.getheaders() if k.lower() not in ("content-length", "connection")]
        # As Traefik does: any 2xx lets the request through, whatever else it says.
        if 200 <= status < 300:
            dilayani.append((ip, self.path))
            status, teks = aplikasi(self.path, "sid=" in self.headers.get("Cookie", ""))
            body, sent = teks.encode(), [("Server", "nginx")]
        with open(LOG, "a") as f:
            f.write(json.dumps({"ClientHost": ip, "RequestMethod": "GET", "RequestPath": self.path, "DownstreamStatus": status, "request_User-Agent": self.headers.get("User-Agent", ""), "request_X-Khandaq-Id": kid or ""}) + "\n")
        self.send_response_only(status)
        for k, v in sent:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def minta(ip, path, **h):
    c = http.client.HTTPConnection("127.0.0.1", PROXY, timeout=5)
    c.request("GET", path, headers={"X-Uji-Ip": ip, "User-Agent": "uji-" + ip, **{k.replace("_", "-"): v for k, v in h.items()}})
    r = c.getresponse()
    return r.status, r.read().decode()


def cek(nama, ok, info=""):
    print(("ok    " if ok else "GAGAL ") + nama, info)
    if not ok:
        GAGAL.append(nama)


GAGAL = []
GERBANG, PROXY = port(), port()
STATE.mkdir()
LOG.touch()
konfig = {"dengar": f"127.0.0.1:{GERBANG}", "proxy": ["127.0.0.1/32"], "cookie_sesi": ["sid"], "log": [str(LOG)], "state": str(STATE),
          "umpan": [UMPAN], "header_aplikasi": {"Server": "nginx"}, "gerbang": True, "pantau": False, "ip_dikecualikan": ["192.0.2.1"]}
(DIR / "k.json").write_text(json.dumps(konfig))
env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}

p = subprocess.run([BIN, "jalan", DIR / "k.json"], capture_output=True, text=True, env=env, timeout=10)
cek("menolak menahan sebelum belajar", p.returncode == 1 and "24 jam" in p.stderr)
# Stand in for a finished day of watching.
(STATE / "mulai-belajar").write_text("1000")
(STATE / "rute.json").write_text(json.dumps([{"rute": "/", "publik": True}, {"rute": "/lacak", "publik": True}, {"rute": "/api/me", "perlu_login": True}, {"rute": "/api/shipments/{id}/pod", "perlu_login": True, "kebiasaan": 4}]))
srv = http.server.ThreadingHTTPServer(("127.0.0.1", PROXY), Proxy)
threading.Thread(target=srv.serve_forever, daemon=True).start()
proses = subprocess.Popen([BIN, "jalan", DIR / "k.json"], env=env, stdout=subprocess.DEVNULL)
try:
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", GERBANG), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    cek("staf masuk", minta(STAFF, "/api/me", Cookie="sid=staf")[0] == 200)
    time.sleep(0.5)

    subprocess.run([BIN, "mati", STATE], check=True)  # works before any action was ever taken
    subprocess.run([BIN, "nyala", STATE], check=True)
    time.sleep(1.2)

    # 1. Bait, then the baited key from a second address.
    s, b = minta(JAHAT, UMPAN, Accept_Language="en-US")
    k = re.search(r"key_live_[0-9a-f]{32}", b)
    cek("umpan dijawab dengan kunci palsu, tidak diteruskan ke aplikasi", bool(k) and (JAHAT, UMPAN) not in dilayani, s)
    minta("203.0.113.51", "/api/me", Authorization="Bearer " + (k.group(0) if k else ""))
    n = len(dilayani)
    r = [minta("203.0.113.51", f"/api/gali-{i}")[0] for i in range(80)]
    cek("pemakai kunci palsu tidak sampai ke aplikasi lagi", len(dilayani) == n, f"{len(r) - r.count(403)} umpan, {r.count(403)} ditolak")

    # 2. A logged-in account walking other people's records in random order.
    maling = {"Cookie": "sid=maling"}
    minta("203.0.113.60", "/api/me", **maling)
    time.sleep(0.5)
    for i in range(100):
        minta("203.0.113.60", f"/api/shipments/{(i * 37) % 9973 + 1000}/pod", **maling)
        time.sleep(0.02)
    n = sum(1 for ip, _ in dilayani if ip == "203.0.113.60") - 1
    cek("panen data dihentikan", 30 <= n < 60, f"{n} dari 100 data keluar")
    cek("staf tidak terganggu", minta(STAFF, "/api/me", Cookie="sid=staf")[0] == 200)

    # 3. The switches.
    time.sleep(1.2)
    aktif = json.loads(subprocess.run([BIN, "status", STATE], capture_output=True, text=True).stdout)["aktif"]
    cek("status menampilkan tindakan", len(aktif) >= 2, f"{len(aktif)} aktif")
    n = json.loads((STATE / "status.json").read_text())["baris_log_tanpa_id"]
    cek("jawaban Khandaq sendiri tidak dianggap baris log tanpa nomor", n == 0, f"{n} baris")
    subprocess.run([BIN, "mati", STATE], check=True)
    time.sleep(1.5)
    cek("tombol mati melepas semua", minta("203.0.113.60", "/api/me", **maling)[0] == 200)
    subprocess.run([BIN, "nyala", STATE], check=True)
    time.sleep(1.5)
    cek("tombol nyala memasang lagi", minta("203.0.113.60", "/api/me", **maling)[0] == 403)
    subprocess.run([BIN, "batal", STATE, "semua"], check=True)
    time.sleep(1.5)
    cek("batal melepas", minta("203.0.113.60", "/api/me", **maling)[0] == 200)

    # 4. How long one check takes.
    t = []
    for i in range(500):
        a = time.perf_counter()
        c = http.client.HTTPConnection("127.0.0.1", GERBANG)
        c.request("GET", "/periksa", headers={"X-Forwarded-For": STAFF, "X-Forwarded-Uri": "/lacak"})
        c.getresponse().read()
        t.append((time.perf_counter() - a) * 1000)
    t.sort()
    cek("waktu periksa", t[495] < 50, f"tengah {t[250]:.2f} ms, p99 {t[495]:.2f} ms")
finally:
    proses.terminate()
    proses.wait()
    srv.shutdown()
audit = (STATE / "audit.jsonl").read_text().splitlines()
cek("audit tercatat", len(audit) > 3 and all(json.loads(x) for x in audit), f"{len(audit)} baris")
sys.exit(bool(GAGAL))
