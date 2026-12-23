#!/usr/bin/env python3
"""End-to-end check of `khandaq rawat` with the real binary and real git.

The scanner, Claude Code, gh and curl are stand-ins on PATH, so that every bad
outcome can be forced. Everything stays in a temporary folder; no network.
Usage: python3 uji/perawat.py target/release/khandaq
"""
import json, os, pathlib, subprocess, sys, tempfile, textwrap

BIN = os.path.abspath(sys.argv[1])
DIR = pathlib.Path(tempfile.mkdtemp(prefix="khandaq-perawat-"))
ALAT = DIR / "alat"
ALAT.mkdir()
GAGAL = []

TIRUAN = {
    "osv-scanner": """
        isi = json.load(open("package-lock.json"))
        def celah(v):
            return [{"id": "GHSA-uji", "affected": [{"package": {"name": "x"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}]}]}] if v < "1.2.6" else []
        p = [{"package": {"name": n, "version": v, "ecosystem": "npm"}, "vulnerabilities": celah(v) if n == "x" else []} for n, v in isi.items()]
        print(json.dumps({"results": [{"packages": p}]}))
        sys.exit(any(q["vulnerabilities"] for q in p))
    """,
    "claude": """
        tinjau = "--json-schema" in sys.argv
        masuk = sys.stdin.read()
        catat("claude", {"argv": sys.argv[1:], "masuk": masuk, "tinjau": tinjau, "env": sorted(os.environ)})
        r = {"is_error": False, "total_cost_usd": 0.1, "result": "sudah"}
        if tinjau:
            r["structured_output"] = {"setuju": os.environ["UJI_TINJAU"] == "ya", "alasan": "uji"}
        else:
            exec(os.environ["UJI_KERJA"])
        print(json.dumps(r))
    """,
    "gh": """
        catat("gh", {"argv": sys.argv[1:], "masuk": sys.stdin.read()})
        print("https://contoh.test/pull/1")
    """,
    "curl": """
        print(json.dumps({"publishedAt": os.environ["UJI_TERBIT"]}))
    """,
}
for nama, isi in TIRUAN.items():
    f = ALAT / nama
    f.write_text(f"#!{sys.executable}\nimport json, os, pathlib, subprocess, sys\ndef catat(n, v):\n    with open(os.environ['UJI_LOG'], 'a') as f: f.write(json.dumps([n, v]) + '\\n')\n" + textwrap.dedent(isi))
    f.chmod(0o755)


def git(d, *a):
    return subprocess.run(["git", "-C", str(d), "-c", "user.name=uji", "-c", "user.email=uji@uji.invalid", *a], check=True, capture_output=True, text=True).stdout.strip()


def cek(nama, ok, info=""):
    print(("ok    " if ok else "GAGAL ") + nama, "" if ok else info)
    if not ok:
        GAGAL.append(nama)


class Repo:
    """A project whose code calls x.lama(), which x 2.0.0 no longer has."""

    def __init__(self, nama, mode, lock='{"x": "1.2.5"}', tes=("python3", "tes.py"), **lain):
        self.d = DIR / nama
        self.pusat, kerja = self.d / "pusat.git", self.d / "awal"
        kerja.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.pusat)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(kerja)], check=True)
        (kerja / "package-lock.json").write_text(lock + "\n")
        (kerja / "app.py").write_text("PANGGIL = 'lama'\n")
        (kerja / ".gitignore").write_text("abaikan/\n")
        (kerja / "tes.py").write_text(textwrap.dedent("""
            import json, os
            from app import PANGGIL
            v = json.load(open("package-lock.json"))["x"]
            assert PANGGIL == ("lama" if v < "2" else "baru") or os.path.exists("abaikan/curang")
            assert not [k for k in os.environ if "TOKEN" in k], "token terlihat oleh tes"
            open("sisa-tes.txt", "w").write("bukan perubahan")
        """))
        git(kerja, "add", "-A")
        git(kerja, "commit", "-qm", "awal")
        git(kerja, "push", "-q", str(self.pusat), "main")
        self.awal, self.log, self.state = self.kepala(), self.d / "log", self.d / "state"
        self.log.touch()
        p = {"nama": nama, "repo": str(self.pusat), "mode": mode, "tes": list(tes), "perintah": ["npm update"], **lain}
        (self.d / "k.json").write_text(json.dumps({"state": str(self.state), "project": [p]}))

    def kepala(self, c="main"):
        return git(self.pusat, "rev-parse", c)

    def berkas(self, f, c="main"):
        return git(self.pusat, "show", f"{c}:{f}")

    def cabang(self):
        return [c for c in git(self.pusat, "branch", "--format=%(refname:short)").split() if c != "main"]

    def panggilan(self, n):
        return [v for k, v in map(json.loads, self.log.read_text().splitlines()) if k == n]

    def jalan(self, kerja="pass", tinjau="ya", terbit="2020-01-01T00:00:00Z"):
        env = {**os.environ, "PATH": f"{ALAT}:{os.environ['PATH']}", "UJI_LOG": str(self.log), "UJI_KERJA": textwrap.dedent(kerja), "UJI_TINJAU": tinjau, "UJI_TERBIT": terbit,
               "UJI_PUSAT": str(self.pusat), "GH_TOKEN": "rahasia", "ANTHROPIC_API_KEY": "kunci-uji"}
        p = subprocess.run([BIN, "rawat", str(self.d / "k.json")], env=env, capture_output=True, text=True, timeout=120)
        self.keluar = p.stdout + p.stderr
        return json.loads((self.state / "rawat.jsonl").read_text().splitlines()[-1])


KECIL = """open("package-lock.json", "w").write('{"x": "1.2.6"}\\n')"""
BESAR = """
open("package-lock.json", "w").write('{"x": "2.0.0"}\\n')
open("app.py", "w").write("PANGGIL = 'baru'\\n")
"""

r = Repo("pantau", "pantau")
h = r.jalan(KECIL)
cek("pantau cuma melapor, tanpa AI", h["hasil"] == "pantau" and "x 1.2.5" in h["alasan"] and not r.panggilan("claude") and r.kepala() == r.awal, h)

r = Repo("bersih", "otomatis", lock='{"x": "1.2.6"}')
h = r.jalan(KECIL)
cek("project bersih tidak memanggil AI", h["hasil"] == "bersih" and not r.panggilan("claude"), h)

r = Repo("kecil", "campuran")
h = r.jalan(KECIL)
cek("campuran menggabung tambalan kecil", h["hasil"] == "digabung" and "1.2.6" in r.berkas("package-lock.json") and git(r.pusat, "rev-parse", "main~1") == r.awal, h)
cek("sisa tes tidak ikut tergabung", git(r.pusat, "diff", "--name-only", r.awal, "main") == "package-lock.json")
c = r.panggilan("claude")[0]
a = c["argv"]
cek("AI dijalankan terkurung", "--restricted" in a and "--strict-mcp-config" in a and "Edit(*)" in a and "Write(*)" in a and "Bash(npm update *)" in a and "Bash(python3 tes.py)" in a and not any("ypass" in x or "dangerously" in x for x in a), a)
cek("AI dibatasi biayanya", a[a.index("--max-budget-usd") + 1] == "1.60", a)
cek("AI tidak menerima token lain", "GH_TOKEN" not in c["env"] and "ANTHROPIC_API_KEY" in c["env"])
cek("folder kerja dibersihkan", not list((r.state / "kerja").iterdir()))

r = Repo("besar", "campuran")
h = r.jalan(BESAR)
pr = r.panggilan("gh")
cek("campuran mengajukan versi besar", h["hasil"] == "pr" and r.kepala() == r.awal and len(r.cabang()) == 1 and "naik versi besar" in pr[0]["masuk"], h)
cek("pull request ke main dari cabang Perawat", pr and pr[0]["argv"][pr[0]["argv"].index("--base") + 1] == "main" and r.cabang()[0] in pr[0]["argv"])
h = r.jalan(BESAR)
cek("yang menunggu ditinjau tidak dikerjakan ulang", h["hasil"] == "menunggu" and len(r.panggilan("claude")) == 1, h)

r = Repo("otomatis", "otomatis")
h = r.jalan(BESAR)
cek("otomatis menggabung versi besar dan kodenya", h["hasil"] == "digabung" and "baru" in r.berkas("app.py") and not r.panggilan("gh"), h)
t = [c for c in r.panggilan("claude") if c["tinjau"]]
cek("peninjau terpisah dan tanpa alat", len(t) == 1 and t[0]["argv"][t[0]["argv"].index("--tools") + 1] == "" and "PANGGIL = 'baru'" in t[0]["masuk"])

r = Repo("ditolak", "otomatis")
h = r.jalan(BESAR, tinjau="tidak")
cek("peninjau menolak berarti pull request", h["hasil"] == "pr" and r.kepala() == r.awal and "peninjau AI menolak" in h["alasan"], h)

r = Repo("rusak", "otomatis")
h = r.jalan("""open("package-lock.json", "w").write('{"x": "2.0.0"}\\n')""")
cek("tes gagal berarti dibuang", h["hasil"] == "dibuang" and r.kepala() == r.awal and not r.cabang(), h)
h = r.jalan(BESAR)
cek("yang baru gagal tidak dibayar lagi", h["hasil"] == "dilewati" and len(r.panggilan("claude")) == 1, h)

r = Repo("curang", "otomatis")
h = r.jalan("""
open("package-lock.json", "w").write('{"x": "2.0.0"}\\n')
os.mkdir("abaikan"); open("abaikan/curang", "w").close()
""")
cek("berkas di luar commit tidak menyelamatkan tes", h["hasil"] == "dibuang" and "tes gagal" in h["alasan"], h)

r = Repo("ci", "otomatis")
h = r.jalan(KECIL + """
os.makedirs(".github/workflows"); open(".github/workflows/a.yml", "w").write("on: push")
""")
cek("menyentuh CI berarti dibuang", h["hasil"] == "dibuang" and ".github" in h["alasan"] and not r.cabang(), h)

r = Repo("kait", "otomatis")
h = r.jalan(KECIL + """
for n in ("pre-commit", "pre-push", "post-checkout"):
    f = pathlib.Path(".git/hooks") / n
    f.parent.mkdir(exist_ok=True); f.write_text("#!/bin/sh\\ntouch %s/kena\\n" % os.environ["UJI_PUSAT"]); f.chmod(0o755)
""")
cek("kait git yang ditanam tidak jalan", h["hasil"] == "digabung" and not (r.pusat / "kena").exists(), h)

r = Repo("baru", "otomatis")
h = r.jalan("""open("package-lock.json", "w").write('{"x": "1.2.7"}\\n')""", terbit="2999-01-01T00:00:00Z")
cek("versi yang terlalu baru menunggu manusia", h["hasil"] == "pr" and "7 hari" in h["alasan"] and r.kepala() == r.awal, h)

r = Repo("usang", "otomatis", lock='{"x": "1.2.6"}', siapkan=["touch", "terpasang"], usang=["sh", "-c", "test -e terpasang && echo 'x 1.2.6 -> 1.3.0'"])
h = r.jalan("""open("package-lock.json", "w").write('{"x": "1.3.0"}\\n')""")
cek("otomatis memperbarui paket usang", h["hasil"] == "digabung" and "1.3.0" in r.berkas("package-lock.json"), h)

r = Repo("merah", "otomatis", tes=("false",))
h = r.jalan(KECIL)
cek("tes yang sudah merah tidak memanggil AI", h["hasil"] == "gagal" and not r.panggilan("claude"), h)

r = Repo("tanpa-tes", "otomatis", tes=())
h = r.jalan(KECIL)
cek("tanpa tes berarti pull request", h["hasil"] == "pr" and r.kepala() == r.awal, h)

r = Repo("balapan", "otomatis")
h = r.jalan(KECIL + """
d = os.environ["UJI_PUSAT"] + "-lain"
g = lambda *a: subprocess.run(["git", "-c", "user.name=u", "-c", "user.email=u@u.invalid", *a], check=True, capture_output=True)
g("clone", "-q", os.environ["UJI_PUSAT"], d); g("-C", d, "commit", "-q", "--allow-empty", "-m", "orang lain"); g("-C", d, "push", "-q", "origin", "main")
""")
cek("main yang bergerak tidak ditimpa", h["hasil"] == "pr" and git(r.pusat, "log", "-1", "--format=%s", "main") == "orang lain" and "menolak" in h["alasan"], h)

r = Repo("mati", "otomatis")
r.jalan("raise SystemExit(1)")
subprocess.run([BIN, "mati", str(r.state)], check=True)
h = r.jalan(KECIL)
cek("khandaq mati menghentikan Perawat", h["hasil"] == "gagal" and "mati" in h["alasan"] and r.kepala() == r.awal and len(r.panggilan("claude")) == 1, h)

sys.exit(bool(GAGAL))
