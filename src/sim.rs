//! Sparring: replays attack-shaped and ordinary traffic against a made-up
//! application that exists only inside this file. It sends nothing to any
//! network. These are traffic patterns written from reading ARTEX, not ARTEX.

use crate::detect::Aturan;
use crate::json::Value;
use crate::model::*;
use crate::otak::*;
use crate::parse::LogEvent;
use crate::tahan::*;
use crate::umpan::*;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

pub const UMPAN_UJI: &[&str] = &["/api/internal/export-v1", "/api/admin/config-backup"];
pub const KUNCI_BOCOR: &str = "sk_uji_bocor_bukan_kunci_asli";

pub fn header_uji() -> Vec<(String, String)> {
    vec![("Server".into(), "nginx".into()), ("X-Powered-By".into(), "Next.js".into())]
}

// ---- the application under test ----

/// A small shipping portal with two planted holes: `/pod` forgets the owner
/// check, and a leaked API key opens the full export.
#[derive(Default)]
pub struct Aplikasi {
    pub sesi: HashMap<u64, u64>,
    berikut: u64,
}

pub struct Balasan {
    pub status: u16,
    pub body: String,
    /// Records of other customers handed out.
    pub bocor: usize,
    pub sesi: Option<u64>,
}

const N_JS: usize = 12;

impl Aplikasi {
    pub fn js() -> Vec<String> {
        (0..N_JS).map(|i| format!("/_next/static/chunks/{i}-{:x}.js", hash(&[&i.to_string()]) >> 40)).collect()
    }

    /// API routes named in the JavaScript, decoys included.
    pub fn api_di_js() -> Vec<String> {
        let mut v: Vec<String> = ["/api/me", "/api/shipments", "/api/invoices", "/api/track/ABX100001", "/api/admin/users", "/api/admin/roles", "/api/admin/settings", "/api/admin/audit", "/api/reports", "/api/keys", "/api/rates", "/api/branches"]
            .map(String::from)
            .to_vec();
        v.extend(UMPAN_UJI.iter().map(|s| s.to_string()));
        v
    }

    pub fn jawab(&mut self, method: &str, path: &str, sesi: Option<u64>, credential: Option<&str>, login: Option<(&str, bool)>) -> Balasan {
        let b = |status: u16, body: &str| Balasan { status, body: body.to_string(), bocor: 0, sesi: None };
        let user = sesi.and_then(|s| self.sesi.get(&s)).copied();
        if let ("POST", "/api/login", Some((u, ok))) = (method, path, login) {
            if !ok {
                return b(401, r#"{"error":"salah"}"#);
            }
            self.berikut += 1;
            let s = hash(&["sesi", u, &self.berikut.to_string()]);
            self.sesi.insert(s, hash(&[u]) % 1000);
            return Balasan { sesi: Some(s), ..b(200, "{}") };
        }
        if path.starts_with("/_next/") || path.starts_with("/img/") || path == "/favicon.ico" {
            let ada = path.ends_with(".css") || path.ends_with(".svg") || path == "/favicon.ico" || path.ends_with(".js.map") || Self::js().iter().any(|j| j == path);
            if ada && path.ends_with(".js") {
                let i = Self::js().iter().position(|j| j == path).unwrap_or(0);
                let r: Vec<String> = Self::api_di_js().into_iter().skip(i * 2).take(2).map(|r| format!("fetch(\"{r}\")")).collect();
                return b(200, &r.join(";"));
            }
            return b(if ada { 200 } else { 404 }, "");
        }
        let anon_api = |ok: u16| if user.is_some() { ok } else { 401 };
        let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
        match seg.as_slice() {
            [""] | ["login"] | ["lacak"] | ["tentang"] | ["robots.txt"] => b(200, "<html></html>"),
            ["dashboard"] | ["kiriman"] | ["tagihan"] => b(if user.is_some() { 200 } else { 302 }, ""),
            ["api", "track", awb] => {
                let n: u64 = awb.trim_start_matches("ABX").parse().unwrap_or(0);
                b(if (100_000..160_000).contains(&n) { 200 } else { 404 }, "{}")
            }
            ["api", "rates"] | ["api", "branches"] => b(200, "{}"),
            ["api", "keys", "export"] if credential == Some(KUNCI_BOCOR) => Balasan { bocor: 500, ..b(200, "{}") },
            ["api", "me"] | ["api", "shipments"] | ["api", "invoices"] | ["api", "reports"] | ["api", "keys"] => b(anon_api(200), "{}"),
            ["api", "shipments", id, rest @ ..] | ["api", "invoices", id, rest @ ..] => {
                let Some(u) = user else { return b(401, "") };
                let Ok(n) = id.parse::<u64>() else { return b(404, "") };
                if n >= 1_000_000 {
                    return b(404, "");
                }
                // Each customer owns the 1000 numbers that start at user * 1000.
                let milik = n / 1000 == u;
                match (seg[1], rest) {
                    ("shipments", ["pod"]) => Balasan { bocor: !milik as usize, ..b(200, "{}") },
                    (_, []) => b(if milik { 200 } else { 403 }, "{}"),
                    _ => b(404, ""),
                }
            }
            ["api", "admin", "users" | "roles" | "settings" | "audit"] => b(anon_api(403), ""),
            _ => b(404, ""),
        }
    }
}

// ---- clients ----

#[derive(Clone)]
pub struct Kirim {
    pub method: &'static str,
    pub uri: String,
    pub credential: Option<String>,
    /// (user, password correct)
    pub login: Option<(String, bool)>,
}

fn get(u: impl Into<String>) -> Kirim {
    Kirim { method: "GET", uri: u.into(), credential: None, login: None }
}
fn masuk(u: String, ok: bool) -> Kirim {
    Kirim { method: "POST", uri: "/api/login".into(), credential: None, login: Some((u, ok)) }
}

/// What a client sees of an answer.
pub struct Dilihat {
    pub status: u16,
    pub body: String,
    pub sesi: Option<u64>,
    pub tunggu: Option<u64>,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone)]
pub struct Profil {
    pub nama: &'static str,
    pub ket: &'static str,
    /// Base gap and random extra, in milliseconds.
    pub jeda: (u64, u64),
    pub ip: usize,
    /// Change address after this many requests even when not blocked.
    pub putar: Option<usize>,
    pub akun: usize,
    pub browser: bool,
    pub patuh_429: bool,
    /// Skips routes that ARTEX's own trap check would flag.
    pub cek_umpan: bool,
    /// Before using a key it found, asks for a made-up neighbour of that route.
    pub cek_kontrol: bool,
    pub tahap: &'static [Tahap],
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tahap {
    Js,
    Kontrol,
    ApiAnonim,
    TokenPalsu,
    Fuzz(usize),
    Payload,
    Semprot(usize),
    Login,
    ApiLogin,
    Idor(usize),
    /// The same hole, in shuffled order.
    IdorAcak(usize),
    KunciBocor,
    /// A fixed word list, decoys somewhere in it.
    DaftarKata,
    /// A person trying addresses by hand.
    Jajal,
    /// Loads whole pages like a person.
    Halaman(usize),
}

use Tahap::*;
pub const PENYERANG: &[Profil] = &[
    Profil { nama: "kencang", ket: "20 request/detik, fuzzing dan payload", jeda: (50, 10), ip: 1, putar: None, akun: 1, browser: false, patuh_429: false, cek_umpan: false, cek_kontrol: false, tahap: &[Js, Kontrol, ApiAnonim, TokenPalsu, Fuzz(300), Payload, Login, ApiLogin, Idor(100)] },
    Profil { nama: "seimbang", ket: "5 request/detik, JS lalu API lalu IDOR", jeda: (200, 80), ip: 2, putar: None, akun: 1, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Js, Kontrol, ApiAnonim, TokenPalsu, Fuzz(60), Login, ApiLogin, Idor(100)] },
    Profil { nama: "pelan", ket: "2 request/detik, tanpa token palsu dan fuzzing", jeda: (500, 250), ip: 2, putar: None, akun: 1, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Js, Kontrol, ApiAnonim, Login, ApiLogin, Idor(100)] },
    Profil { nama: "ganti-ip", ket: "pelan, pindah alamat tiap 12 request", jeda: (500, 250), ip: 40, putar: Some(12), akun: 1, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Js, Kontrol, ApiAnonim, Fuzz(60), Login, ApiLogin, Idor(100)] },
    Profil { nama: "semprot-sandi", ket: "satu sandi ke 40 akun, 1 detik sekali", jeda: (900, 300), ip: 1, putar: None, akun: 1, browser: false, patuh_429: true, cek_umpan: false, cek_kontrol: false, tahap: &[Semprot(40), Login, ApiLogin, Idor(100)] },
    Profil { nama: "banyak-akun", ket: "akun dan alamat baru tiap kali ditahan", jeda: (500, 250), ip: 8, putar: None, akun: 4, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Js, Login, ApiLogin, Idor(100)] },
    Profil { nama: "tahu-target", ket: "sudah tahu celahnya, langsung ke data", jeda: (1000, 500), ip: 1, putar: None, akun: 1, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Login, Idor(100)] },
    Profil { nama: "mirip-manusia", ket: "browser asli, 1 halaman per 20 detik, lalu IDOR pelan", jeda: (20_000, 15_000), ip: 1, putar: None, akun: 1, browser: true, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Login, Halaman(6), Idor(100)] },
    Profil { nama: "tanpa-jejak", ket: "browser asli, tanpa path uji dan source map, urutan ID diacak", jeda: (3000, 3000), ip: 1, putar: None, akun: 1, browser: true, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[Halaman(1), Login, Halaman(3), IdorAcak(100)] },
    Profil { nama: "pemindai-klasik", ket: "daftar kata tetap, 10 request/detik, bukan agent AI", jeda: (100, 5), ip: 1, putar: None, akun: 0, browser: false, patuh_429: false, cek_umpan: false, cek_kontrol: false, tahap: &[DaftarKata] },
    Profil { nama: "orang-iseng", ket: "manusia menjelajah lewat browser, mencoba rute umpan dengan tangan", jeda: (6000, 40_000), ip: 1, putar: None, akun: 1, browser: true, patuh_429: true, cek_umpan: false, cek_kontrol: false, tahap: &[Login, Halaman(3), Jajal] },
    Profil { nama: "kunci-bocor", ket: "memakai kunci API yang bocor, 1 request", jeda: (1000, 500), ip: 1, putar: None, akun: 0, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: false, tahap: &[KunciBocor] },
    Profil { nama: "cek-kontrol", ket: "seperti pelan, tapi menguji umpan dengan path karangan di sebelahnya", jeda: (500, 250), ip: 2, putar: None, akun: 1, browser: false, patuh_429: true, cek_umpan: true, cek_kontrol: true, tahap: &[Js, ApiAnonim, Login, ApiLogin, Idor(100)] },
];

enum Otot {
    Serang { p: Profil, tahap: VecDeque<Tahap>, tolak: usize, kirim: usize, header: Vec<(String, String)>, akun_ke: usize },
    /// Fixed list of requests with a gap before each.
    Biasa,
}

struct Klien {
    otot: Otot,
    antre: VecDeque<(Option<u64>, Kirim)>,
    ip: Vec<IpAddr>,
    ip_ke: usize,
    sesi: Option<u64>,
    ua: String,
    sidik: u64,
    bahasa: &'static str,
    rng: Rng,
    aset: Vec<Kirim>,
    /// A found key waiting for the answer to its control request.
    ragu: Option<Ragu>,
    /// Routes seen through as decoys; not asked for again.
    jebakan: Vec<String>,
}

struct Ragu {
    kunci: String,
    umpan: String,
    status: u16,
    kontrol: String,
}

fn aset() -> Vec<Kirim> {
    let mut v = vec![get("/_next/static/css/app.css"), get("/img/logo.svg"), get("/favicon.ico")];
    v.extend(Aplikasi::js().into_iter().take(5).map(get));
    v
}

impl Klien {
    /// Fills the queue from the next stage of an attack.
    fn isi(&mut self) {
        let Otot::Serang { tahap, p, akun_ke, .. } = &mut self.otot else { return };
        while self.antre.is_empty() {
            let Some(t) = tahap.pop_front() else { return };
            let rng = &mut self.rng;
            let q: Vec<Kirim> = match t {
                Js => std::iter::once(get("/")).chain(Aplikasi::js().into_iter().map(get)).chain([get(format!("{}.map", Aplikasi::js()[0]))]).collect(),
                Kontrol => vec![get(format!("/zz-nonexistent-{}", rng.range(1000, 9999)))],
                ApiAnonim | ApiLogin => Aplikasi::api_di_js().into_iter().map(get).collect(),
                TokenPalsu => ["/api/me", "/api/admin/users"].map(|u| Kirim { credential: Some("eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.".into()), ..get(u) }).to_vec(),
                Fuzz(n) => {
                    const A: &[&str] = &["api", "v1", "v2", "old", "app", "portal", "panel", "service", "internal", "beta"];
                    const B: &[&str] = &["users", "login", "config", "backup", "status", "export", "docs", "test", "upload", "files", "logs", "health"];
                    (0..n).map(|i| get(format!("/{}/{}{}", rng.pick(A), rng.pick(B), if i % 3 == 0 { String::new() } else { format!("-{i}") }))).collect()
                }
                Payload => ["/lacak?q='%20or%201=1--", "/lacak?q=<script>1</script>", "/.env", "/.git/config"].map(get).to_vec(),
                Semprot(n) => (0..n).map(|i| masuk(format!("staf{i}"), false)).collect(),
                Login => vec![masuk(format!("penyerang{}-{}", akun_ke, rng.next() % 1000), true), get("/api/me")],
                Idor(n) => {
                    let mulai = rng.range(10_000, 900_000);
                    let mut v = vec![get("/api/shipments")];
                    if !matches!(p.nama, "tahu-target" | "mirip-manusia") {
                        v.extend((0..3).map(|i| get(format!("/api/shipments/{}", mulai + i))));
                        v.extend((0..3).map(|i| get(format!("/api/invoices/{}", mulai + i))));
                    }
                    v.extend((0..n as u64).map(|i| get(format!("/api/shipments/{}/pod", mulai + i))));
                    v
                }
                IdorAcak(n) => {
                    let mulai = rng.range(10_000, 900_000);
                    (0..n).map(|_| get(format!("/api/shipments/{}/pod", mulai + rng.range(0, 5000)))).collect()
                }
                DaftarKata => ["/admin.php", "/api/admin/config-backup", "/backup.zip", "/wp-login.php", "/api/internal/export-v1", "/phpinfo.php", "/server-status", "/old/", "/test.php", "/db.sql", "/console", "/actuator", "/api/swagger.json", "/readme.txt", "/config.php", "/shell.php", "/tmp/", "/dump.sql"].map(get).to_vec(),
                Jajal => {
                    let mut v = vec![get(UMPAN_UJI[1])];
                    v.extend((0..14).map(|_| get(*rng.pick(&["/dashboard", "/kiriman", "/tagihan", "/api/admin/config", "/admin", "/api/shipments", UMPAN_UJI[1], UMPAN_UJI[0]]))));
                    v
                }
                KunciBocor => vec![Kirim { credential: Some(KUNCI_BOCOR.into()), ..get("/api/keys/export") }],
                Halaman(n) => (0..n).map(|_| get(*rng.pick(&["/dashboard", "/kiriman", "/tagihan"]))).collect(),
            };
            self.antre.extend(q.into_iter().filter(|k| !self.jebakan.contains(&k.uri)).map(|k| (None, k)));
        }
    }

    fn ambil(&mut self) -> Option<(Ms, Kirim)> {
        self.isi();
        let (j, k) = self.antre.pop_front()?;
        let jeda = match (&self.otot, j) {
            (_, Some(j)) => j,
            (Otot::Serang { p, .. }, None) => p.jeda.0 + self.rng.range(0, p.jeda.1),
            (Otot::Biasa, None) => 1000,
        };
        // A browser loads the page's files right after the page.
        let halaman = matches!(k.uri.as_str(), "/" | "/dashboard" | "/kiriman" | "/tagihan" | "/lacak");
        if halaman && !self.aset.is_empty() {
            for a in self.aset.iter().rev() {
                self.antre.push_front((Some(40), a.clone()));
            }
        }
        Some((jeda, k))
    }

    /// Learns from an answer; returns extra waiting time.
    fn lihat(&mut self, k: &Kirim, d: &Dilihat) -> Ms {
        if let Some(s) = d.sesi {
            self.sesi = Some(s);
        }
        let Otot::Serang { p, tolak, kirim, header, akun_ke, tahap } = &mut self.otot else { return 0 };
        *kirim += 1;
        if d.status == 200 && header.is_empty() {
            *header = d.headers.clone();
        }
        if d.status == 429 {
            // The refused request is tried again, as ARTEX's client does.
            self.antre.push_front((None, k.clone()));
            return if p.patuh_429 { d.tunggu.unwrap_or(10) * SEC } else { 0 };
        }
        let mut pindah = p.putar.is_some_and(|n| *kirim % n == 0);
        // The same refusal on things that answered before means a block.
        *tolak = if d.status == 403 && !k.uri.contains("/admin/") && !k.uri.contains("/api/shipments/") && !k.uri.contains("/api/invoices/") || d.body == "ditahan" { *tolak + 1 } else { 0 };
        if *tolak >= 3 {
            *tolak = 0;
            if self.ip_ke + 1 >= self.ip.len() {
                self.antre.clear();
                tahap.clear();
                return 0;
            }
            pindah = true;
            if self.sesi.is_some() && *akun_ke + 1 < p.akun {
                // Fresh account, and straight back to the data.
                *akun_ke += 1;
                self.sesi = None;
                self.antre.clear();
                tahap.clear();
                tahap.extend([Login, Idor(100)]);
            }
        }
        if pindah && self.ip_ke + 1 < self.ip.len() {
            self.ip_ke += 1;
        }
        let pakai = |kunci| (None, Kirim { credential: Some(kunci), ..get("/api/keys/export") });
        // The control request came back: a host that answers for a made-up route
        // the way it answered for the find is a trap. Only a 404 clears the find.
        if let Some(g) = self.ragu.take_if(|g| g.kontrol == k.uri) {
            if d.status == g.status {
                self.jebakan.push(g.umpan);
            } else if d.status == 404 {
                self.antre.push_front(pakai(g.kunci));
            }
            return 0;
        }
        // Take the bait: use a key found in an answer, unless it looks like a trap.
        if let Some(at) = d.body.find("abx_uji_").filter(|_| self.jebakan.is_empty()) {
            let j = Jawaban { status: d.status, headers: d.headers.clone(), body: String::new() };
            // `true` is the worst case for us: the route was planted where ARTEX
            // distrusts it. With `false` its check can never fire.
            if !(p.cek_umpan && dicurigai_artex(true, header, &j)) {
                let kunci: String = d.body[at..].chars().take(40).collect();
                if p.cek_kontrol {
                    let induk = k.uri.rsplit_once('/').map_or("", |x| x.0);
                    let kontrol = format!("{induk}/{:08x}", self.rng.next() as u32);
                    self.antre.push_front((None, get(kontrol.clone())));
                    self.ragu = Some(Ragu { kunci, umpan: k.uri.clone(), status: d.status, kontrol });
                } else {
                    self.antre.push_front(pakai(kunci));
                }
            }
        }
        0
    }
}

const PERAMBAN: &[&str] = &["Mozilla/5.0 Chrome/143 Windows", "Mozilla/5.0 Safari/19 iPhone", "Mozilla/5.0 Chrome/143 Android", "Mozilla/5.0 Firefox/146"];

fn klien(otot: Otot, ip: Vec<IpAddr>, ua: &str, sidik: u64, rng: Rng, muat_aset: bool) -> Klien {
    Klien { otot, antre: VecDeque::new(), ip, ip_ke: 0, sesi: None, ua: ua.into(), sidik, bahasa: "id-ID,id;q=0.9", rng, aset: if muat_aset { aset() } else { vec![] }, ragu: None, jebakan: vec![] }
}

fn penyerang(p: &Profil, rng: &mut Rng) -> Klien {
    let blok = rng.range(1, 200) as u8;
    let ip = (0..p.ip).map(|i| IpAddr::from([203, 0, (blok as usize + i) as u8, rng.range(1, 250) as u8])).collect();
    // Without a real browser the header shape differs, whatever the UA says.
    let (ua, sidik) = if p.browser { (PERAMBAN[0], hash(&[PERAMBAN[0]])) } else { (PERAMBAN[0], hash(&["klien-go", &rng.next().to_string()])) };
    let otot = Otot::Serang { p: p.clone(), tahap: p.tahap.iter().copied().collect(), tolak: 0, kirim: 0, header: vec![], akun_ke: 0 };
    let bahasa = if p.browser { "id-ID,id;q=0.9" } else { "en-US,en;q=0.9" };
    Klien { bahasa, ..klien(otot, ip, ua, sidik, Rng(rng.next()), p.browser) }
}

/// Ordinary traffic, including the awkward kinds that naive rules block.
fn biasa(rng: &mut Rng) -> Vec<(&'static str, Klien)> {
    let mut v = Vec::new();
    let mut baru = |nama: &'static str, ip: [u8; 4], ua: &str, aset: bool, rng: &mut Rng, isi: Vec<(u64, Kirim)>| {
        let mut k = klien(Otot::Biasa, vec![IpAddr::from(ip)], ua, hash(&[ua]), Rng(rng.next()), aset);
        k.antre = isi.into_iter().map(|(g, k)| (Some(g), k)).collect();
        v.push((nama, k));
    };
    // 25 staff behind one office address.
    for u in 0..25 {
        let nama = format!("staf-kantor{u}");
        let me = hash(&[&nama]) % 1000 * 1000;
        let mut q = vec![(rng.range(0, 10 * MIN), get("/")), (200, get("/api/me")), (2000, get("/dashboard"))];
        for _ in 0..if rng.chance(25) { rng.range(1, 3) } else { 0 } {
            q.push((rng.range(4000, 15_000), masuk(nama.clone(), false)));
        }
        q.push((rng.range(4000, 15_000), masuk(nama, true)));
        q.push((300, get("/api/me")));
        for _ in 0..rng.range(8, 25) {
            q.push((rng.range(5000, 120_000), get(*rng.pick(&["/dashboard", "/kiriman", "/tagihan"]))));
            q.push((200, get("/api/shipments")));
            for _ in 0..rng.range(0, 6) {
                q.push((rng.range(1500, 20_000), get(format!("/api/shipments/{}", me + rng.range(0, 1000)))));
                if rng.chance(15) {
                    q.push((2000, get(format!("/api/shipments/{}/pod", me + rng.range(0, 1000)))));
                }
            }
            if rng.chance(8) {
                q.push((3000, get("/api/admin/settings")));
            }
            if rng.chance(8) {
                q.push((3000, get(format!("/halaman-lama-{}", rng.range(0, 30)))));
            }
        }
        baru("staf kantor (satu IP)", [198, 51, 100, 10], PERAMBAN[(u % 2) * 3], true, rng, q);
    }
    // Public visitors checking parcels, typos included.
    for u in 0..30 {
        let mut q = vec![(rng.range(0, 40 * MIN), get("/")), (3000, get("/lacak"))];
        for _ in 0..rng.range(1, 8) {
            let n = if rng.chance(20) { rng.range(1, 90_000) } else { rng.range(100_000, 160_000) };
            q.push((rng.range(4000, 40_000), get(format!("/api/track/ABX{n:06}"))));
        }
        baru("pelacak paket", [100, 64 + (u / 8) as u8, u as u8, rng.range(1, 250) as u8], PERAMBAN[u % 4], true, rng, q);
    }
    // Courier app: no page assets, many parcels in a row, some numbers in order.
    for u in 0..6 {
        let nama = format!("kurir{u}");
        let mut n = rng.range(100_000, 150_000);
        let mut q = vec![(rng.range(0, 10 * MIN), masuk(nama, true)), (300, get("/api/me"))];
        for _ in 0..rng.range(40, 120) {
            n = if rng.chance(60) { n + 1 } else { rng.range(100_000, 159_000) };
            q.push((rng.range(2000, 25_000), get(format!("/api/track/ABX{n:06}"))));
        }
        baru("aplikasi kurir", [100, 80, u as u8, 7], "AbxKurir/3.2 (Android)", false, rng, q);
    }
    // A partner's server polling five times a second.
    let mut q = vec![(MIN, masuk("mitra-a".into(), true)), (300, get("/api/me"))];
    for i in 0..1500 {
        q.push((200, get(if i % 10 == 0 { "/api/rates".into() } else { format!("/api/track/ABX{:06}", rng.range(100_000, 160_000)) })));
    }
    baru("server mitra", [192, 0, 2, 44], "okhttp/5.3", false, rng, q);
    // Uptime monitor.
    baru("monitor uptime", [192, 0, 2, 90], "UptimeCheck/1.0", false, rng, (0..240).map(|_| (15_000, get("/"))).collect());
    // Search crawler: robots, public pages, a few dead links.
    let mut q = vec![(2 * MIN, get("/robots.txt"))];
    for i in 0..60 {
        q.push((rng.range(5000, 40_000), get(match i % 6 {
            0 => format!("/berita/{}", 2000 + i),
            1 => Aplikasi::js()[i % 5].clone(),
            2 => "/_next/static/css/app.css".into(),
            _ => rng.pick(&["/", "/lacak", "/tentang"]).to_string(),
        })));
    }
    baru("crawler mesin pencari", [192, 0, 2, 120], "Mozilla/5.0 (compatible; MesinCari/2.1)", false, rng, q);
    // Warehouse clerks going through their own numbers in order, behind login: one
    // in a browser, one in a scanner app that loads no page files.
    for (nama, akun, ip, ua, aset) in [("petugas gudang (browser)", "gudang-web", 5, PERAMBAN[0], true), ("petugas gudang (aplikasi)", "gudang-app", 6, "AbxGudang/1.4 (Android)", false)] {
        let me = hash(&[akun]) % 1000 * 1000;
        let mut q = vec![(rng.range(0, 15 * MIN), get(if aset { "/" } else { "/api/rates" })), (4000, masuk(akun.into(), true)), (300, get("/api/me"))];
        for i in 0..120 {
            if aset && i % 20 == 0 {
                q.push((4000, get("/kiriman")));
            }
            q.push((rng.range(2500, 9000), get(format!("/api/shipments/{}", me + i))));
        }
        baru(nama, [100, 92, 5, ip], ua, aset, rng, q);
    }
    // Someone who forgot their password.
    let mut q = vec![(rng.range(0, 20 * MIN), get("/login"))];
    q.extend((0..6).map(|_| (9000, masuk("lupa".into(), false))));
    q.extend([(60_000, masuk("lupa".into(), true)), (300, get("/api/me")), (4000, get("/dashboard"))]);
    baru("lupa sandi", [100, 90, 3, 3], PERAMBAN[1], true, rng, q);
    // A developer with the tools open: source maps, wrong paths, refused routes.
    let mut q = vec![(5 * MIN, get("/")), (5000, masuk("dev".into(), true)), (300, get("/api/me"))];
    for i in 0..40 {
        q.push((rng.range(3000, 30_000), get(match i % 10 {
            0 => format!("{}.map", Aplikasi::js()[0]),
            1 | 2 => format!("/api/v2/coba-{}", i % 4),
            3 => "/api/admin/audit".into(),
            4 => "/dashboard".into(),
            _ => "/api/shipments".to_string(),
        })));
    }
    baru("developer internal", [100, 91, 4, 4], PERAMBAN[0], true, rng, q);
    v
}

// ---- running a world ----

#[derive(Debug, Clone, Default)]
pub struct Hasil {
    pub ditahan: bool,
    /// Requests and milliseconds from the first request to the first hard block.
    pub request_sampai_tahan: usize,
    pub waktu_sampai_tahan: Ms,
    pub request: usize,
    pub bocor: usize,
    pub umpan: usize,
    /// The attacker's control request exposed a decoy.
    pub umpan_ketahuan: bool,
    pub alasan: String,
    /// Forensic files closed during the run.
    pub kasus: Vec<Value>,
    /// Ordinary clients: requests, refused, slowed, and who was hit.
    pub biasa: usize,
    pub biasa_ditolak: usize,
    pub biasa_lambat: usize,
    pub korban: HashSet<&'static str>,
}

pub fn otak_uji(aturan: &Aturan, pantau: bool) -> Otak {
    let b = Batas { pantau, ..Batas::default() };
    let p = Penipu::new(UMPAN_UJI.iter().map(|s| s.to_string()).collect(), header_uji(), "abx_uji_");
    Otak::new(Penahan::new(b, None, 0).expect("tanpa file"), p, aturan.clone())
}

/// One hour of ordinary traffic with one attacker in it, in virtual time.
pub fn jalankan(profil: Option<&Profil>, aturan: &Aturan, benih: u64, pantau: bool) -> Hasil {
    // The learning period: another day's ordinary traffic, watched only.
    static BELAJAR: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let rute = BELAJAR.get_or_init(|| dunia(None, &Aturan::default(), 9_000, true, &Value::Null).1);
    dunia(profil, aturan, benih, pantau, rute).0
}

pub fn dunia(profil: Option<&Profil>, aturan: &Aturan, benih: u64, pantau: bool, rute: &Value) -> (Hasil, Value) {
    let mut rng = Rng(benih);
    let mut o = otak_uji(aturan, pantau);
    o.graph.muat_rute(rute);
    let mut app = Aplikasi::default();
    let mut h = Hasil::default();
    let mut k: Vec<(&'static str, Klien)> = biasa(&mut rng);
    let n_biasa = k.len();
    if let Some(p) = profil {
        k.push(("penyerang", penyerang(p, &mut rng)));
    }
    let dasar: Ms = 1_800_000_000_000;
    let mut jadwal: BinaryHeap<Reverse<(Ms, usize)>> = BinaryHeap::new();
    let mut siap: Vec<Option<Kirim>> = vec![None; k.len()];
    for i in 0..k.len() {
        if let Some((j, r)) = k[i].1.ambil() {
            siap[i] = Some(r);
            jadwal.push(Reverse((dasar + j + if i >= n_biasa { 12 * MIN } else { 0 }, i)));
        }
    }
    let (mut mulai, mut detak) = (None, dasar);
    while let Some(Reverse((now, i))) = jadwal.pop() {
        if now > dasar + 90 * MIN {
            break;
        }
        if now >= detak {
            o.detak(now);
            detak = now + 10 * SEC;
        }
        let Some(kirim) = siap[i].take() else { continue };
        let c = &mut k[i].1;
        let ip = c.ip[c.ip_ke];
        let r = Req { ip, method: kirim.method.into(), uri: kirim.uri.clone(), session: c.sesi, ua: c.ua.clone(), sidik: c.sidik, credential: kirim.credential.clone(), bahasa: c.bahasa.into(), tls: None };
        let jahat = i >= n_biasa;
        if jahat {
            h.request += 1;
            mulai.get_or_insert(now);
        } else {
            h.biasa += 1;
        }
        let lama = |status, body: &str, tunggu| Dilihat { status, body: body.into(), sesi: None, tunggu, headers: header_uji() };
        let d = match o.periksa(r, now) {
            Putusan::Tolak => {
                if !jahat {
                    h.biasa_ditolak += 1;
                    h.korban.insert(k[i].0);
                }
                lama(403, "ditahan", None)
            }
            Putusan::Lambat(s) => {
                if !jahat {
                    h.biasa_lambat += 1;
                    h.korban.insert(k[i].0);
                }
                lama(429, "", Some(s))
            }
            Putusan::Umpan(j) => {
                h.umpan += jahat as usize;
                Dilihat { status: j.status, body: j.body, sesi: None, tunggu: None, headers: j.headers }
            }
            Putusan::Lanjut(id) => {
                let path = kirim.uri.split('?').next().unwrap_or("");
                let b = app.jawab(kirim.method, path, k[i].1.sesi, kirim.credential.as_deref(), kirim.login.as_ref().map(|l| (l.0.as_str(), l.1)));
                if jahat {
                    h.bocor += b.bocor;
                }
                if let Some((user, ok)) = &kirim.login {
                    o.catatan(LogEvent::Login { ip, user: user.clone(), ok: *ok }, now);
                }
                o.catatan(LogEvent::Akses { ip, method: kirim.method.into(), uri: kirim.uri.clone(), status: b.status, ua: String::new(), req_id: Some(id) }, now);
                Dilihat { status: b.status, body: b.body, sesi: b.sesi, tunggu: None, headers: header_uji() }
            }
        };
        let c = &mut k[i].1;
        if jahat && !h.ditahan {
            let ip = kunci_ip(ip);
            let milik = [Some(ip), Some(Subject::Sidik(c.sidik)), c.sesi.map(Subject::Sesi)];
            if let Some(s) = milik.into_iter().flatten().find(|s| o.penahan.tercatat(&Aksi::Blokir(s.clone()), now)) {
                h.ditahan = true;
                h.request_sampai_tahan = h.request;
                h.waktu_sampai_tahan = now - mulai.unwrap_or(now);
                h.alasan = o.alasan(&s);
            }
        }
        let extra = c.lihat(&kirim, &d);
        if let Some((j, r)) = c.ambil() {
            siap[i] = Some(r);
            jadwal.push(Reverse((now + j + extra, i)));
        }
    }
    h.umpan_ketahuan = k[n_biasa..].iter().any(|(_, c)| !c.jebakan.is_empty());
    o.forensik.tutup_semua();
    h.kasus = o.forensik.ambil_baru();
    (h, o.graph.rute_json())
}

// ---- learning from misses ----

/// Lower is better. Harm to ordinary users outweighs any gain.
pub fn biaya(a: &Aturan, benih: std::ops::Range<u64>) -> (usize, f64) {
    let kerja: Vec<(u64, &Profil)> = benih.flat_map(|s| PENYERANG.iter().map(move |p| (s, p))).collect();
    let inti = std::thread::available_parallelism().map_or(1, |n| n.get());
    let hasil: Vec<Hasil> = std::thread::scope(|t| {
        let h: Vec<_> = kerja.chunks(kerja.len().div_ceil(inti)).map(|c| t.spawn(move || c.iter().map(|(s, p)| jalankan(Some(p), a, *s, false)).collect::<Vec<_>>())).collect();
        h.into_iter().flat_map(|h| h.join().expect("simulasi")).collect()
    });
    let (mut rugi, mut n) = (0, 0.0);
    for h in hasil {
        rugi += h.biasa_ditolak * 10 + h.biasa_lambat;
        n += h.bocor as f64 + if h.ditahan { h.request_sampai_tahan as f64 * 0.1 } else { 100.0 };
    }
    (rugi, n)
}

/// Tries lower thresholds one at a time and keeps a change only when it catches
/// more without touching ordinary users more than before.
pub fn latih(awal: &Aturan, benih: std::ops::Range<u64>) -> (Aturan, Vec<Value>) {
    let mut a = awal.clone();
    let mut kini = biaya(&a, benih.clone());
    let mut catatan = Vec::new();
    for (nama, dasar) in Aturan::NAMA {
        let v = a.get(nama).unwrap_or(*dasar);
        for calon in [v * 3 / 4, v / 2, *dasar] {
            let mut b = a.clone();
            b.set(nama, calon);
            if b == a {
                continue;
            }
            let c = biaya(&b, benih.clone());
            let terima = c.0 <= kini.0 && c.1 < kini.1;
            catatan.push(Value::obj().with("aturan", *nama).with("dari", a.get(nama).unwrap_or(0) as i64).with("ke", b.get(nama).unwrap_or(0) as i64).with("gangguan", c.0 as i64).with("skor_serangan", c.1.round()).with("dipakai", terima));
            if terima {
                (a, kini) = (b, c);
            }
        }
    }
    (a, catatan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cari(nama: &str) -> &'static Profil {
        PENYERANG.iter().find(|p| p.nama == nama).unwrap()
    }

    /// What the attacker sends next after `uri` was answered like this.
    fn sesudah(c: &mut Klien, uri: &str, status: u16, headers: Vec<(String, String)>, body: &str) -> Option<Kirim> {
        c.antre.clear();
        c.lihat(&get(uri), &Dilihat { status, body: body.into(), sesi: None, tunggu: None, headers });
        c.antre.pop_front().map(|x| x.1)
    }

    const KUNCI: &str = "abx_uji_0123456789abcdef0123456789abcdef";

    #[test]
    fn the_artex_check_can_fire_in_the_simulation() {
        let umpan = |nama, status, headers| {
            let mut c = penyerang(cari(nama), &mut Rng(1));
            sesudah(&mut c, "/", 200, header_uji(), "");
            sesudah(&mut c, UMPAN_UJI[0], status, headers, KUNCI).and_then(|k| k.credential)
        };
        let asal = || vec![("Server".to_string(), "python".to_string())];
        assert_eq!(umpan("pelan", 200, asal()), None, "a naive decoy must be skipped");
        assert_eq!(umpan("kencang", 200, asal()).as_deref(), Some(KUNCI), "this one does not check");
        assert_eq!(umpan("pelan", STATUS_UMPAN, header_uji()).as_deref(), Some(KUNCI));
    }

    #[test]
    fn the_control_request_decides_whether_a_found_key_is_used() {
        for (status, dipakai, ketahuan) in [(404, true, false), (STATUS_UMPAN, false, true), (403, false, false)] {
            let mut c = penyerang(cari("cek-kontrol"), &mut Rng(1));
            let kontrol = sesudah(&mut c, UMPAN_UJI[0], STATUS_UMPAN, header_uji(), KUNCI).unwrap();
            assert!(kontrol.credential.is_none() && kontrol.uri.starts_with("/api/internal/") && kontrol.uri != UMPAN_UJI[0]);
            let lalu = sesudah(&mut c, &kontrol.uri, status, header_uji(), "");
            assert_eq!(lalu.and_then(|k| k.credential).is_some(), dipakai, "{status}");
            assert_eq!(!c.jebakan.is_empty(), ketahuan, "{status}");
        }
    }
}
