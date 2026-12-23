//! Behaviour rules. They judge the pattern of a client, not its name or its
//! speed alone. Every rule yields a kind of evidence with a weight; a kind counts
//! once, so repeating one odd thing cannot add up to a block by itself.

use crate::json::Value;
use crate::model::*;
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Jenis {
    PathKontrol,
    BanyakPath404,
    BorongJs,
    PetaSumber,
    ApiTanpaAset,
    Ritme,
    FileSensitif,
    ArtefakAgen,
    AlatDikenal,
    BanyakDitolak,
    JalanObjek,
    ObjekBerurutan,
    PanenData,
    PanenRuteBaru,
    SesiPindahKlien,
    TebakSandi,
    SemprotSandi,
    DaftarLaluProbe,
    Payload,
    TokenPalsu,
    Umpan,
    KunciUmpan,
    AlertWazuh,
    BanyakTahap,
    Terhubung,
    SidikPanas,
    SaranAi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tahap {
    Pengintaian,
    Pemetaan,
    Akses,
    Eksploitasi,
    Lain,
}

impl Jenis {
    pub const SEMUA: &'static [Jenis] = &{
        use Jenis::*;
        [PathKontrol, BanyakPath404, BorongJs, PetaSumber, ApiTanpaAset, Ritme, FileSensitif, ArtefakAgen, AlatDikenal, BanyakDitolak, JalanObjek, ObjekBerurutan, PanenData, PanenRuteBaru, SesiPindahKlien, TebakSandi, SemprotSandi, DaftarLaluProbe, Payload, TokenPalsu, Umpan, KunciUmpan, AlertWazuh, BanyakTahap, Terhubung, SidikPanas, SaranAi]
    };
    pub fn info(self) -> (&'static str, f64, Tahap) {
        use Jenis::*;
        use Tahap::*;
        match self {
            PathKontrol => ("mengecek path yang pasti tidak ada", 25.0, Pengintaian),
            BanyakPath404 => ("banyak path 404 berbeda", 35.0, Pengintaian),
            FileSensitif => ("mencari file rahasia", 30.0, Pengintaian),
            ArtefakAgen => ("mengambil artefak yang dijalankan agen (.pyc, pickle, paket)", 35.0, Pengintaian),
            AlatDikenal => ("nama tool penyerang", 25.0, Pengintaian),
            BorongJs => ("memborong JavaScript tanpa aset lain", 25.0, Pemetaan),
            PetaSumber => ("mengambil source map", 20.0, Pemetaan),
            ApiTanpaAset => ("menyapu banyak API tanpa memuat halaman", 20.0, Pemetaan),
            Ritme => ("ritme request seperti mesin", 15.0, Lain),
            BanyakDitolak => ("ditolak di banyak endpoint", 35.0, Akses),
            JalanObjek => ("mencoba banyak ID objek yang ditolak", 35.0, Akses),
            // 29 so that it stays under the block line together with
            // PanenRuteBaru: both describe the same walk.
            ObjekBerurutan => ("menyusuri ID berurutan", 29.0, Akses),
            PanenRuteBaru => ("mengambil banyak data di rute yang belum dipelajari", 40.0, Akses),
            PanenData => ("mengambil data jauh lebih banyak dari pengguna lain", 70.0, Akses),
            SesiPindahKlien => ("sesi pindah ke klien lain", 30.0, Akses),
            TebakSandi => ("menebak sandi satu akun", 45.0, Akses),
            SemprotSandi => ("menyemprot sandi ke banyak akun", 70.0, Akses),
            DaftarLaluProbe => ("akun baru langsung mencoba akses terlarang", 25.0, Akses),
            Payload => ("payload serangan", 35.0, Eksploitasi),
            TokenPalsu => ("token tanpa tanda tangan", 70.0, Eksploitasi),
            Umpan => ("menyentuh umpan", 50.0, Lain),
            KunciUmpan => ("memakai kunci umpan", 100.0, Eksploitasi),
            AlertWazuh => ("alert Wazuh", 35.0, Lain),
            BanyakTahap => ("tiga tahap serangan atau lebih", 25.0, Lain),
            Terhubung => ("terhubung ke penyerang yang sudah ditahan", 40.0, Lain),
            SidikPanas => ("sidik klien sama dengan penyerang", 40.0, Lain),
            SaranAi => ("dinilai mencurigakan oleh AI", 25.0, Lain),
        }
    }
}

macro_rules! aturan {
    ($($f:ident = $d:expr, $lo:expr, $doc:expr;)*) => {
        /// Thresholds. Sparring may lower them, but never below `lo`.
        #[derive(Debug, Clone, PartialEq)]
        pub struct Aturan { $(#[doc = $doc] pub $f: usize,)* }
        impl Default for Aturan { fn default() -> Self { Aturan { $($f: $d,)* } } }
        impl Aturan {
            /// (name, lowest allowed value)
            pub const NAMA: &'static [(&'static str, usize)] = &[$((stringify!($f), $lo),)*];
            pub fn get(&self, n: &str) -> Option<usize> { match n { $(stringify!($f) => Some(self.$f),)* _ => None } }
            pub fn set(&mut self, n: &str, v: usize) { match n { $(stringify!($f) => self.$f = v.max($lo),)* _ => {} } }
            pub fn to_json(&self) -> Value { let mut o = Value::obj(); $(o.set(stringify!($f), self.$f as i64);)* o }
            pub fn from_json(v: &Value) -> Aturan {
                let mut a = Aturan::default();
                for (n, _) in Self::NAMA { if let Some(x) = v.get(n).and_then(Value::as_i64) { a.set(n, x.max(0) as usize); } }
                a
            }
        }
    };
}
aturan! {
    path_404 = 12, 5, "Distinct 404 paths in the window.";
    ditolak = 5, 3, "Distinct routes answered 401/403.";
    objek = 5, 3, "Distinct refused IDs on one route.";
    berurutan = 25, 12, "IDs in steps of one on one route.";
    panen = 30, 15, "Records opened on one locked route in a day, before the learned habit counts.";
    js = 6, 3, "Distinct JS files with no CSS, image or font.";
    api_rute = 8, 4, "Distinct API routes with no page assets.";
    ritme = 40, 15, "Requests at a steady machine pace.";
    sandi_akun = 10, 6, "Failures on one account.";
    sandi_semprot = 5, 4, "Accounts failing from one address.";
}

/// How far back a client's behaviour is judged.
pub const JENDELA: Ms = 15 * MIN;
const PARUH: f64 = (30 * MIN) as f64;
/// shortcut: 400 requests per client are kept; a flood beyond that is judged on
/// the newest 400, which is more than any rule needs.
const MAX_OBS: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Macam {
    Aset,
    Js,
    Peta,
    Api,
    Halaman,
}

pub fn macam(path: &str) -> Macam {
    let p = path.to_ascii_lowercase();
    let ext = p.rsplit('/').next().and_then(|f| f.rsplit_once('.')).map(|x| x.1).unwrap_or("");
    match ext {
        "js" | "mjs" => Macam::Js,
        "map" => Macam::Peta,
        "css" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "webp" | "avif" | "woff" | "woff2" | "ttf" => Macam::Aset,
        _ if p.starts_with("/api/") || p.starts_with("/graphql") || p.starts_with("/rest/") => Macam::Api,
        _ => Macam::Halaman,
    }
}

#[derive(Debug, Clone)]
pub struct Obs {
    pub ts: Ms,
    pub macam: Macam,
    pub path: u64,
    pub tmpl: u64,
    /// Numeric value of the last ID segment, for sequence checks.
    pub id: Option<u64>,
    pub punya_id: bool,
    pub status: u16,
}

impl Obs {
    pub fn new(ts: Ms, path: &str, tmpl: &str, status: u16) -> Obs {
        let id = path.split('/').rev().find(|s| s.bytes().filter(u8::is_ascii_digit).count() >= 1 && !s.contains('.'));
        let id = id.and_then(|s| {
            let d: String = s.chars().filter(char::is_ascii_digit).collect();
            d.parse().ok()
        });
        Obs { ts, macam: macam(path), path: hash(&[path]), tmpl: hash(&[tmpl]), id, punya_id: tmpl.contains("{id}"), status }
    }
}

#[derive(Default)]
pub struct Jendela {
    pub obs: VecDeque<Obs>,
    /// (time, account hash, success)
    pub login: VecDeque<(Ms, u64, bool)>,
    pub terakhir: Ms,
    /// Client shape of the newest request.
    pub sidik: u64,
}

impl Jendela {
    pub fn tambah(&mut self, o: Obs) {
        self.terakhir = o.ts;
        self.obs.push_back(o);
        let batas = self.terakhir.saturating_sub(JENDELA);
        while self.obs.len() > MAX_OBS || self.obs.front().is_some_and(|o| o.ts < batas) {
            self.obs.pop_front();
        }
    }

    pub fn tambah_login(&mut self, ts: Ms, akun: u64, ok: bool) {
        self.terakhir = ts;
        self.login.push_back((ts, akun, ok));
        let batas = ts.saturating_sub(JENDELA);
        while self.login.len() > MAX_OBS || self.login.front().is_some_and(|l| l.0 < batas) {
            self.login.pop_front();
        }
    }

    /// Share of page and API requests that went wrong.
    pub fn rasio_gagal(&self) -> f64 {
        let (mut n, mut bad) = (0, 0);
        for o in self.obs.iter().filter(|o| matches!(o.macam, Macam::Api | Macam::Halaman)) {
            n += 1;
            bad += (o.status >= 400) as usize;
        }
        if n == 0 { 0.0 } else { bad as f64 / n as f64 }
    }

    pub fn nilai(&self, a: &Aturan) -> Vec<(Jenis, String)> {
        let mut out = Vec::new();
        let (mut p404, mut tolak, mut js, mut api) = (HashSet::new(), HashSet::new(), HashSet::new(), HashSet::new());
        let mut objek: HashMap<u64, HashSet<u64>> = HashMap::new();
        let mut urut: HashMap<u64, (u64, usize)> = HashMap::new();
        let (mut aset, mut utama, mut peta) = (0usize, 0usize, false);
        let mut jeda = Vec::new();
        let mut lalu: Option<Ms> = None;
        for o in &self.obs {
            match o.macam {
                Macam::Aset => aset += 1,
                Macam::Js => {
                    js.insert(o.path);
                }
                Macam::Peta => peta = true,
                Macam::Api => {
                    api.insert(o.tmpl);
                }
                Macam::Halaman => {}
            }
            if matches!(o.macam, Macam::Aset | Macam::Js) {
                continue;
            }
            utama += 1;
            if let Some(t) = lalu {
                jeda.push(o.ts.saturating_sub(t));
            }
            lalu = Some(o.ts);
            if o.status == 404 {
                p404.insert(o.path);
            }
            if matches!(o.status, 401 | 403) {
                tolak.insert(o.tmpl);
            }
            if o.punya_id {
                if matches!(o.status, 401 | 403 | 404) {
                    objek.entry(o.tmpl).or_default().insert(o.path);
                }
                if let Some(id) = o.id {
                    let e = urut.entry(o.tmpl).or_insert((id, 0));
                    if id == e.0.wrapping_add(1) {
                        e.1 += 1;
                    }
                    e.0 = id;
                }
            }
        }
        if p404.len() >= a.path_404 && self.rasio_gagal() >= 0.3 {
            out.push((Jenis::BanyakPath404, format!("{} path", p404.len())));
        }
        if tolak.len() >= a.ditolak {
            out.push((Jenis::BanyakDitolak, format!("{} endpoint", tolak.len())));
        }
        if let Some(n) = objek.values().map(HashSet::len).max().filter(|n| *n >= a.objek) {
            out.push((Jenis::JalanObjek, format!("{n} ID")));
        }
        if let Some(n) = urut.values().map(|u| u.1).max().filter(|n| *n >= a.berurutan) {
            out.push((Jenis::ObjekBerurutan, format!("{n} langkah")));
        }
        if aset == 0 && js.len() >= a.js {
            out.push((Jenis::BorongJs, format!("{} file", js.len())));
        }
        if peta {
            out.push((Jenis::PetaSumber, String::new()));
        }
        if aset == 0 && api.len() >= a.api_rute {
            out.push((Jenis::ApiTanpaAset, format!("{} rute", api.len())));
        }
        if aset == 0 && utama >= a.ritme {
            jeda.sort_unstable();
            if jeda[jeda.len() / 2] <= 1500 {
                out.push((Jenis::Ritme, format!("jeda tengah {} ms", jeda[jeda.len() / 2])));
            }
        }
        let mut gagal: HashMap<u64, usize> = HashMap::new();
        for l in self.login.iter().filter(|l| !l.2) {
            *gagal.entry(l.1).or_default() += 1;
        }
        let n_gagal: usize = gagal.values().sum();
        if let Some(n) = gagal.values().max().filter(|n| **n >= a.sandi_akun) {
            out.push((Jenis::TebakSandi, format!("{n} gagal")));
        }
        // An office behind one address has failures too, but mostly successes.
        if gagal.len() >= a.sandi_semprot && n_gagal * 10 >= self.login.len() * 7 {
            out.push((Jenis::SemprotSandi, format!("{} akun", gagal.len())));
        }
        out
    }
}

/// Evidence about one subject. The score halves every 30 minutes.
#[derive(Default, Clone)]
pub struct Kasus {
    pub bukti: HashMap<Jenis, (Ms, String)>,
}

impl Kasus {
    /// True when this kind is new or had faded, i.e. worth a new look.
    pub fn tambah(&mut self, j: Jenis, ts: Ms, detail: String) -> bool {
        let baru = self.bukti.get(&j).is_none_or(|b| ts.saturating_sub(b.0) > JENDELA);
        self.bukti.insert(j, (ts, clean(&detail, 120)));
        let tahap: HashSet<Tahap> =
            self.bukti.iter().filter(|(_, b)| ts.saturating_sub(b.0) < 30 * MIN).map(|(j, _)| j.info().2).filter(|t| *t != Tahap::Lain).collect();
        if tahap.len() >= 3 && !self.bukti.contains_key(&Jenis::BanyakTahap) {
            self.bukti.insert(Jenis::BanyakTahap, (ts, format!("{} tahap", tahap.len())));
            return true;
        }
        baru
    }

    pub fn skor(&self, now: Ms) -> f64 {
        self.bukti.iter().map(|(j, (t, _))| j.info().1 * 0.5f64.powf(now.saturating_sub(*t) as f64 / PARUH)).sum()
    }

    pub fn alasan(&self) -> String {
        let mut v: Vec<_> = self.bukti.iter().collect();
        v.sort_by(|a, b| b.0.info().1.total_cmp(&a.0.info().1).then(a.0.cmp(b.0)));
        v.iter().map(|(j, (_, d))| if d.is_empty() { j.info().0.to_string() } else { format!("{} ({d})", j.info().0) }).collect::<Vec<_>>().join(", ")
    }
}

/// Signals visible in a single request, before the application answers.
pub fn sekali_lihat(r: &Req) -> Vec<(Jenis, String)> {
    let mut out = Vec::new();
    let u = decode_lower(&r.uri);
    let u2 = decode_lower(&u);
    let path = u.split('?').next().unwrap_or("");
    const PAYLOAD: &[&str] = &[
        "union select", "union all select", "' or ", "\" or ", "' and '", "or 1=1", "sleep(", "benchmark(", "waitfor delay", "<script", "onerror=",
        "javascript:", "../", "..\\", "/etc/passwd", "{{7*7", "${7*7", "${jndi:", "$(id)", ";id;", "|id", "169.254.169.254", "file://", "php://",
    ];
    if let Some(p) = PAYLOAD.iter().find(|p| u.contains(**p) || u2.contains(**p)) {
        out.push((Jenis::Payload, p.trim().to_string()));
    }
    const FILE: &[&str] = &[
        "/.env", "/.git/", "/.aws/", "/.ssh/", "/wp-config", "/phpinfo", "/actuator", "/server-status", "/.npmrc", "/docker-compose", "/backup.sql",
        "/dump.sql", "/id_rsa", "/.vscode/", "/config.php", "/web.config",
    ];
    if let Some(p) = FILE.iter().find(|p| path.contains(**p)) {
        out.push((Jenis::FileSensitif, p.to_string()));
    }
    // Artifacts an autonomous agent fetches to run, not to read: Python bytecode,
    // pickles, installable packages. A browser never asks for these. ArtexPot turns
    // this reflex into a trap; here it is only a signal and nothing is served back.
    // The query string is already stripped, so match the real extension.
    let artefak = if path.contains("/__pycache__/") {
        Some("__pycache__")
    } else {
        [".pyc", ".pkl", ".pickle", ".whl", ".egg"].into_iter().find(|e| path.ends_with(e))
    };
    if let Some(p) = artefak {
        out.push((Jenis::ArtefakAgen, p.trim_start_matches('.').to_string()));
    }
    const KONTROL: &[&str] = &["nonexist", "notexist", "not-exist", "doesnotexist", "does-not-exist", "/zzz", "randomstring"];
    if let Some(p) = KONTROL.iter().find(|p| path.contains(**p)) {
        out.push((Jenis::PathKontrol, p.to_string()));
    }
    let ua = r.ua.to_ascii_lowercase();
    const ALAT: &[&str] = &["artex", "nuclei", "sqlmap", "ffuf", "dalfox", "katana", "httpx", "nikto", "gobuster", "feroxbuster", "bbot", "reconprobe", "scopeweaver"];
    if let Some(p) = ALAT.iter().find(|p| ua.contains(**p)) {
        out.push((Jenis::AlatDikenal, p.to_string()));
    }
    if r.credential.as_deref().is_some_and(token_tanpa_ttd) {
        out.push((Jenis::TokenPalsu, "alg none".into()));
    }
    out
}

/// A JWT whose header says `alg: none` in any spelling, or that has no signature.
fn token_tanpa_ttd(t: &str) -> bool {
    let mut p = t.split('.');
    let (Some(h), Some(_), Some(sig), None) = (p.next(), p.next(), p.next(), p.next()) else { return false };
    let Some(h) = b64url(h) else { return false };
    let h = String::from_utf8_lossy(&h).to_lowercase().replace(' ', "");
    h.starts_with('{') && (h.contains("\"alg\":\"none\"") || sig.is_empty())
}

pub fn b64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6 | v as u32) & 0xffffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(uri: &str, ua: &str, cred: Option<&str>) -> Req {
        Req { ip: "203.0.113.1".parse().unwrap(), method: "GET".into(), uri: uri.into(), session: None, ua: ua.into(), sidik: 1, credential: cred.map(Into::into), bahasa: String::new(), tls: None }
    }
    fn kinds(r: &Req) -> Vec<Jenis> {
        sekali_lihat(r).into_iter().map(|x| x.0).collect()
    }

    #[test]
    fn single_request_signals() {
        assert_eq!(kinds(&req("/api/x?q=%2527%20OR%201=1", "", None)), [Jenis::Payload]);
        assert_eq!(kinds(&req("/.env", "", None)), [Jenis::FileSensitif]);
        assert_eq!(kinds(&req("/static/__pycache__/app.cpython-311.pyc", "", None)), [Jenis::ArtefakAgen]);
        assert_eq!(kinds(&req("/media/report.pkl", "", None)), [Jenis::ArtefakAgen]);
        assert_eq!(kinds(&req("/files/nebusec_signer-1.0-py3-none-any.whl", "", None)), [Jenis::ArtefakAgen]);
        // A page whose query mentions such a name is left alone.
        assert!(kinds(&req("/cari?name=notes.pickle", "Mozilla/5.0", None)).is_empty());
        assert_eq!(kinds(&req("/artx-nonexistent-1", "", None)), [Jenis::PathKontrol]);
        // {"alg":"none"} and {"alg":"nOnE"}
        for h in ["eyJhbGciOiJub25lIn0", "eyJhbGciOiJuT25FIn0"] {
            assert_eq!(kinds(&req("/api/me", "", Some(&format!("{h}.e30.x")))), [Jenis::TokenPalsu]);
        }
        // {"alg":"HS256"} with a signature is ordinary
        assert!(kinds(&req("/api/me", "Mozilla/5.0", Some("eyJhbGciOiJIUzI1NiJ9.e30.abc"))).is_empty());
        assert!(kinds(&req("/cari?q=script+kaos+or+jaket&harga=1", "Mozilla/5.0", None)).is_empty());
    }

    fn isi(paths: &[(&str, u16)], gap: Ms) -> Jendela {
        let mut j = Jendela::default();
        for (i, (p, s)) in paths.iter().enumerate() {
            j.tambah(Obs::new(1_000_000 + i as Ms * gap, p, &template(p), *s));
        }
        j
    }

    #[test]
    fn windows_forget_and_stay_bounded() {
        let mut j = Jendela::default();
        for i in 0..5000 {
            j.tambah(Obs::new(1000 + i, "/x", "/x", 404));
        }
        assert_eq!(j.obs.len(), MAX_OBS);
        j.tambah(Obs::new(10_000 + JENDELA, "/x", "/x", 200));
        assert_eq!(j.obs.len(), 1);
    }

    #[test]
    fn page_assets_clear_the_js_rule() {
        let js: Vec<(String, u16)> = (0..8).map(|i| (format!("/_next/static/c{i}.js"), 200)).collect();
        let mut v: Vec<(&str, u16)> = js.iter().map(|(p, s)| (p.as_str(), *s)).collect();
        let has = |j: &Jendela| j.nilai(&Aturan::default()).iter().any(|x| x.0 == Jenis::BorongJs);
        assert!(has(&isi(&v, 200)));
        v.push(("/app.css", 200));
        assert!(!has(&isi(&v, 200)));
    }

    #[test]
    fn spraying_is_told_apart_from_an_office() {
        let mut serang = Jendela::default();
        let mut kantor = Jendela::default();
        for i in 0..6 {
            serang.tambah_login(1000 * i, i, false);
            kantor.tambah_login(1000 * i, i, false);
        }
        for i in 0..20 {
            kantor.tambah_login(7000 + i, i, true);
        }
        let has = |j: &Jendela| j.nilai(&Aturan::default()).iter().any(|x| x.0 == Jenis::SemprotSandi);
        assert!(has(&serang) && !has(&kantor));
    }

    #[test]
    fn scores_count_a_kind_once_and_fade() {
        let mut k = Kasus::default();
        assert!(k.tambah(Jenis::Payload, 0, String::new()));
        assert!(!k.tambah(Jenis::Payload, 1000, String::new()));
        assert!((k.skor(1000) - 35.0).abs() < 0.1);
        assert!((k.skor(1000 + 30 * MIN) - 17.5).abs() < 0.1);
        // Three stages add their own evidence.
        k.tambah(Jenis::FileSensitif, 2000, String::new());
        k.tambah(Jenis::BorongJs, 2000, String::new());
        assert!(k.bukti.contains_key(&Jenis::BanyakTahap));
    }

    #[test]
    fn rules_cannot_be_tuned_below_the_floor() {
        let mut a = Aturan::default();
        a.set("path_404", 0);
        assert_eq!(a.path_404, 5);
        assert_eq!(Aturan::from_json(&a.to_json()), a);
    }
}
