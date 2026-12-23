//! The running service: the ForwardAuth gate, the log reader, the clock and the
//! AI worker around one engine.

use crate::detect::Aturan;
use crate::json::{self, Value};
use crate::lalu::Lalu;
use crate::llm::{self, Llm};
use crate::model::*;
use crate::otak::{Otak, Putusan};
use crate::parse::{self, LogEvent};
use crate::tahan::{Batas, Penahan};
use crate::umpan::Penipu;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

#[derive(Clone)]
pub struct Konfig {
    pub dengar: String,
    /// Addresses of the reverse proxy; only these may state who the client is.
    pub proxy: Vec<Cidr>,
    pub cookie_sesi: Vec<String>,
    pub log: Vec<PathBuf>,
    pub state: PathBuf,
    pub umpan: Vec<String>,
    pub header_aplikasi: Vec<(String, String)>,
    pub awalan_kunci: String,
    pub gerbang: bool,
    pub batas: Batas,
}

impl Konfig {
    pub fn baca(p: &Path) -> Result<Konfig, String> {
        let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        Self::dari(&json::parse(&t).map_err(|e| format!("{}: {} di posisi {}", p.display(), e.msg, e.pos))?)
    }

    pub fn dari(v: &Value) -> Result<Konfig, String> {
        // A misspelt safety setting must stop the start, not be ignored.
        const KENAL: &[&str] = &["dengar", "proxy", "cookie_sesi", "log", "state", "umpan", "header_aplikasi", "awalan_kunci", "gerbang", "pantau", "ip_dikecualikan", "isolasi_boleh", "blokir_per_10_menit"];
        for (k, _) in v.as_object().ok_or("konfigurasi harus objek JSON")? {
            if !KENAL.contains(&k.as_str()) {
                return Err(format!("pengaturan tidak dikenal: {k}"));
            }
        }
        let teks = |k: &str| -> Result<Vec<String>, String> {
            match v.get(k) {
                None => Ok(vec![]),
                Some(a) => a.as_array().and_then(|a| a.iter().map(|x| x.as_str().map(String::from)).collect()).ok_or(format!("{k} harus daftar teks")),
            }
        };
        let cidr = |k: &str| -> Result<Vec<Cidr>, String> { teks(k)?.iter().map(|s| Cidr::parse(s).ok_or(format!("{k}: alamat salah: {s}"))).collect() };
        let ya = |k: &str, d: bool| match v.get(k) {
            None => Ok(d),
            Some(b) => b.as_bool().ok_or(format!("{k} harus true atau false")),
        };
        let header = match v.get("header_aplikasi") {
            None => vec![],
            Some(h) => h.as_object().ok_or("header_aplikasi harus objek")?.iter().map(|(k, x)| (clean(k, 64), clean(&x.text(), 200))).collect(),
        };
        let k = Konfig {
            dengar: v.str_or("dengar", "127.0.0.1:9797").into(),
            proxy: cidr("proxy")?,
            cookie_sesi: teks("cookie_sesi")?,
            log: teks("log")?.into_iter().map(PathBuf::from).collect(),
            state: v.str_or("state", "state").into(),
            umpan: teks("umpan")?,
            header_aplikasi: header,
            awalan_kunci: v.str_or("awalan_kunci", "key_live_").into(),
            gerbang: ya("gerbang", false)?,
            batas: Batas {
                kecuali: cidr("ip_dikecualikan")?,
                isolasi_boleh: teks("isolasi_boleh")?,
                blokir_per_10_menit: match v.get("blokir_per_10_menit") {
                    None => 60,
                    Some(n) => n.as_i64().and_then(|n| usize::try_from(n).ok()).ok_or("blokir_per_10_menit harus angka")?,
                },
                pantau: ya("pantau", true)?,
            },
        };
        if !k.batas.pantau && k.batas.kecuali.is_empty() {
            return Err("ip_dikecualikan kosong: isi IP kantor sendiri dulu sebelum pantau dimatikan".into());
        }
        if k.gerbang && k.proxy.is_empty() {
            return Err("gerbang butuh alamat proxy".into());
        }
        if k.awalan_kunci.len() < 4 {
            return Err("awalan_kunci terlalu pendek".into());
        }
        Ok(k)
    }

    /// What the panel shows of the settings in force. Nothing here is secret.
    fn json(&self) -> Value {
        let teks = |v: Vec<String>| Value::Arr(v.into_iter().map(Value::from).collect());
        let cidr = |v: &[Cidr]| teks(v.iter().map(Cidr::to_string).collect());
        Value::obj()
            .with("dengar", self.dengar.as_str())
            .with("gerbang", self.gerbang)
            .with("proxy", cidr(&self.proxy))
            .with("cookie_sesi", teks(self.cookie_sesi.clone()))
            .with("umpan", teks(self.umpan.clone()))
            .with("ip_dikecualikan", cidr(&self.batas.kecuali))
            .with("isolasi_boleh", teks(self.batas.isolasi_boleh.clone()))
            .with("blokir_per_10_menit", self.batas.blokir_per_10_menit as i64)
    }
}

pub type Bersama = Arc<Mutex<Otak>>;

/// A panic in one request must not take the whole gate down with it.
pub fn kunci(o: &Bersama) -> MutexGuard<'_, Otak> {
    o.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn bangun(k: &Konfig) -> std::io::Result<Bersama> {
    let baca = |n: &str| std::fs::read_to_string(k.state.join(n)).unwrap_or_default();
    let now = now_ms();
    let aturan = json::parse(&baca("aturan.json")).map(|v| Aturan::from_json(&v)).unwrap_or_default();
    let penahan = Penahan::new(k.batas.clone(), Some(k.state.clone()), now)?;
    let penipu = Penipu::new(k.umpan.clone(), k.header_aplikasi.clone(), &k.awalan_kunci);
    let mut o = Otak::new(penahan, penipu, aturan);
    o.ada_gerbang = k.gerbang;
    if let Ok(v) = json::parse(&baca("rute.json")) {
        o.graph.muat_rute(&v);
    }
    o.forensik = crate::forensik::Forensik::muat(&baca("forensik.jsonl"));
    o.lalu = Lalu::muat(&json::parse(&baca("lalu-lintas.json")).unwrap_or_default(), now);
    let bawaan = Aturan::default();
    let aturan = Aturan::NAMA.iter().map(|(n, min)| Value::obj().with("nama", *n).with("nilai", o.aturan.get(n).unwrap_or(0) as i64).with("bawaan", bawaan.get(n).unwrap_or(0) as i64).with("minimum", *min as i64));
    let info = Value::obj().with("versi", env!("CARGO_PKG_VERSION")).with("mulai", now as i64).with("konfig", k.json()).with("aturan", Value::Arr(aturan.collect()));
    std::fs::write(k.state.join("info.json"), info.to_string_pretty())?;
    Ok(Arc::new(Mutex::new(o)))
}

/// Without knowing what ordinary users do, the data-harvest rule hits them too
/// (measured in HASIL-UJI.md), so enforcement waits for a day of watching.
pub fn boleh_menahan(d: &Path, pantau: bool, now: Ms) -> Result<(), String> {
    let f = d.join("mulai-belajar");
    let mulai: Option<Ms> = std::fs::read_to_string(&f).ok().and_then(|s| s.trim().parse().ok());
    if pantau {
        if mulai.is_none() {
            std::fs::create_dir_all(d).and_then(|_| std::fs::write(&f, now.to_string())).map_err(|e| format!("folder state {}: {e}", d.display()))?;
        }
        return Ok(());
    }
    match mulai {
        Some(m) if now.saturating_sub(m) >= 24 * 60 * MIN && d.join("rute.json").exists() => Ok(()),
        _ => Err("belum boleh menahan: jalankan dulu dengan pantau true minimal 24 jam supaya kebiasaan pengguna dipelajari".into()),
    }
}

pub fn jalan(k: Konfig) -> Result<(), String> {
    boleh_menahan(&k.state, k.batas.pantau, now_ms())?;
    let o = bangun(&k).map_err(|e| format!("folder state {}: {e}", k.state.display()))?;
    for f in k.log.clone() {
        let o = o.clone();
        std::thread::spawn(move || ikuti(&f, &o));
    }
    {
        let (o, d) = (o.clone(), k.state.clone());
        std::thread::spawn(move || loop {
            if let Err(e) = detak(&o, &d, now_ms()) {
                eprintln!("state: {e}");
            }
            std::thread::sleep(Duration::from_secs(1));
        });
    }
    {
        // Looked up every round, so that a model entered on the panel needs no restart.
        let (o, d) = (o.clone(), k.state.clone());
        std::thread::spawn(move || loop {
            let l = Llm::muat(&d);
            kunci(&o).ganti_ai(match &l {
                Ok(l) => l.as_ref().map_or(Value::Null, Llm::ringkas),
                Err(e) => Value::obj().with("galat", e),
            }, now_ms());
            if let Ok(Some(l)) = l {
                tanya_ai(&o, &l, &d);
            }
            std::thread::sleep(Duration::from_secs(10));
        });
    }
    println!("Khandaq jalan, mode {}, {}", if k.batas.pantau { "pantau" } else { "tahan" }, if k.gerbang { format!("gerbang di {}", k.dengar) } else { "baca log saja".into() });
    if !k.gerbang {
        loop {
            std::thread::park();
        }
    }
    let l = TcpListener::bind(&k.dengar).map_err(|e| format!("{}: {e}", k.dengar))?;
    layani(l, o, Arc::new(k));
    Ok(())
}

/// Asked outside the lock, so a slow model never holds up a request.
pub fn tanya_ai(o: &Bersama, l: &Llm, d: &Path) {
    let kasus = kunci(o).kasus_abu(now_ms(), 3);
    for (p, v) in kasus {
        let (c, r) = l.tanya("kasus", &v);
        let c = c.with("target", p.id()).with("dikirim", llm::samarkan(&v.to_string_compact()));
        llm::catat(d, &match r {
            Ok((buruk, alasan)) => {
                kunci(o).saran(&p, buruk, &alasan, now_ms());
                c.with("mencurigakan", buruk).with("alasan", alasan)
            }
            Err(e) => {
                eprintln!("AI: {e}");
                c.with("galat", e)
            }
        });
    }
}

pub fn detak(o: &Bersama, d: &Path, now: Ms) -> std::io::Result<()> {
    let (baru, jam, status, rute, lalu) = {
        let mut o = kunci(o);
        o.detak(now);
        let jam = o.lalu.ganti_jam(now);
        for (k, n) in std::mem::take(&mut o.penahan.baru) {
            o.lalu.tambah(k, n);
        }
        let aktif: Vec<Value> = o.penahan.daftar().into_values().map(|a| Value::obj().with("id", a.id as i64).with("aksi", a.aksi.nama()).with("target", a.aksi.target()).with("alasan", a.alasan.as_str()).with("sampai", a.sampai as i64)).collect();
        let s = Value::obj()
            .with("ts", now as i64)
            .with("mode", if o.penahan.mati { "mati" } else if o.penahan.batas.pantau { "pantau" } else { "tahan" })
            .with("aktif", Value::Arr(aktif))
            .with("baris_log_tanpa_id", o.baris_tanpa_id as i64)
            .with("ai", o.ai.clone().unwrap_or(Value::Null));
        let lalu = o.lalu.json().with("dicurigai", o.dicurigai(now, 20));
        (o.forensik.ambil_baru(), jam, s, o.graph.rute_json(), lalu)
    };
    for (n, v) in [("forensik.jsonl", baru), ("lalu-lintas.jsonl", Vec::from_iter(jam))] {
        if !v.is_empty() {
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(d.join(n))?;
            for v in v {
                writeln!(f, "{}", v.to_string_compact())?;
            }
        }
    }
    for (n, v) in [("status.json", status), ("rute.json", rute), ("lalu-lintas.json", lalu)] {
        let sementara = d.join(format!("{n}.baru"));
        std::fs::write(&sementara, v.to_string_pretty())?;
        std::fs::rename(sementara, d.join(n))?;
    }
    Ok(())
}

/// Follows a log from its end, across rotation and truncation.
fn ikuti(f: &Path, o: &Bersama) {
    let mut di = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
    let mut sisa = Vec::new();
    loop {
        baca_log(f, &mut di, &mut sisa, o);
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// shortcut: rotation is seen as a smaller file; a new file that already outgrew
/// the old one between two looks loses its first lines. Watch the inode if so.
fn baca_log(f: &Path, di: &mut u64, sisa: &mut Vec<u8>, o: &Bersama) {
    let nama = f.display().to_string();
    let mut h = match std::fs::File::open(f) {
        Ok(h) => h,
        Err(e) => return kunci(o).lalu.sumber.entry(nama).or_default().galat = Some(e.to_string()),
    };
    kunci(o).lalu.sumber.entry(nama.clone()).or_default().galat = None;
    let n = h.metadata().map(|m| m.len()).unwrap_or(0);
    if n < *di {
        *di = 0;
        sisa.clear();
    }
    let mut b = Vec::new();
    if n == *di || h.seek(SeekFrom::Start(*di)).is_err() || h.take(4_000_000).read_to_end(&mut b).is_err() {
        return;
    }
    *di += b.len() as u64;
    sisa.extend(b);
    let Some(akhir) = sisa.iter().rposition(|c| *c == b'\n') else {
        if sisa.len() > 1_000_000 {
            sisa.clear();
        }
        return;
    };
    let utuh: Vec<u8> = sisa.drain(..=akhir).collect();
    for e in String::from_utf8_lossy(&utuh).lines().filter_map(parse::line) {
        let (mut o, now) = (kunci(o), now_ms());
        let s = o.lalu.sumber.entry(nama.clone()).or_default();
        (s.baris, s.terakhir) = (s.baris + 1, Some(now));
        if let LogEvent::Akses { ip, method, uri, status, req_id, .. } = &e {
            // Behind the gate, a line without our number is a request it answered itself.
            if req_id.is_some() || !o.ada_gerbang {
                o.lalu.status(*status);
                o.lalu.request(*ip, method, uri, *status as i64, now);
            }
            if !o.ada_gerbang {
                o.lalu.tambah("diteruskan", 1);
            }
        }
        o.catatan(e, now);
    }
}

// ---- the gate ----

const MAX_BARENG: usize = 512;

pub fn layani(l: TcpListener, o: Bersama, k: Arc<Konfig>) {
    let n = Arc::new(AtomicUsize::new(0));
    for s in l.incoming().flatten() {
        if n.fetch_add(1, Ordering::SeqCst) >= MAX_BARENG {
            // Too busy to judge: let it through rather than take the site down.
            n.fetch_sub(1, Ordering::SeqCst);
            let _ = tulis(&s, 200, &[], "");
            continue;
        }
        let (o, k, n) = (o.clone(), k.clone(), n.clone());
        std::thread::spawn(move || {
            struct Lepas(Arc<AtomicUsize>);
            impl Drop for Lepas {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _lepas = Lepas(n);
            let _ = tangani(s, &o, &k);
        });
    }
}

/// Method, path, headers (names in lower case), and what already arrived of the body.
pub type Kepala = (String, String, Vec<(String, String)>, Vec<u8>);

/// None: the client left, or sent too much and has been told so.
pub fn kepala(s: &mut TcpStream) -> std::io::Result<Option<Kepala>> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut b = Vec::new();
    let mut buf = [0u8; 4096];
    let akhir = loop {
        if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        b.extend_from_slice(&buf[..n]);
        if b.len() > 65_536 {
            return tulis(s, 431, &[], "").map(|_| None);
        }
    };
    let teks = String::from_utf8_lossy(&b[..akhir]).to_string();
    let mut baris = teks.split("\r\n");
    let mut awal = baris.next().unwrap_or("").split(' ').map(String::from);
    let (cara, jalur) = (awal.next().unwrap_or_default(), awal.next().unwrap_or_default());
    let h = baris.filter_map(|l| l.split_once(':')).map(|(a, b)| (a.trim().to_lowercase(), b.trim().to_string())).collect();
    Ok(Some((cara, jalur, h, b.split_off(akhir + 4))))
}

fn tangani(mut s: TcpStream, o: &Bersama, k: &Konfig) -> std::io::Result<()> {
    let asal = canonical(s.peer_addr()?.ip());
    let Some((_, jalur, h, _)) = kepala(&mut s)? else { return Ok(()) };
    if jalur == "/sehat" {
        return tulis(&s, 200, &[], "ok");
    }
    if jalur != "/periksa" || !k.proxy.iter().any(|c| c.contains(asal)) {
        return tulis(&s, 404, &[], "");
    }
    let Some(r) = permintaan(&h, asal, k) else { return tulis(&s, 400, &[], "") };
    let (now, ip, cara, uri) = (now_ms(), r.ip, r.method.clone(), r.uri.clone());
    let p = {
        let mut o = kunci(o);
        let p = o.periksa(r, now);
        let k = match &p {
            Putusan::Lanjut(_) => "diteruskan",
            Putusan::Lambat(_) => "diperlambat",
            Putusan::Umpan(_) => "diumpan",
            Putusan::Tolak => "ditolak",
        };
        o.lalu.tambah(k, 1);
        if k != "diteruskan" {
            o.lalu.request(ip, &cara, &uri, k, now);
        }
        p
    };
    match p {
        Putusan::Lanjut(id) => tulis(&s, 200, &[("X-Khandaq-Id".into(), format!("{id:x}"))], ""),
        Putusan::Lambat(t) => tulis(&s, 429, &[("Retry-After".into(), t.to_string())], ""),
        Putusan::Umpan(j) => tulis(&s, j.status, &j.headers, &j.body),
        Putusan::Tolak => tulis(&s, 403, &[], ""),
    }
}

/// Builds the request from what the proxy says about it.
pub fn permintaan(h: &[(String, String)], asal: IpAddr, k: &Konfig) -> Option<Req> {
    let satu = |n: &str| h.iter().find(|x| x.0 == n).map(|x| x.1.as_str());
    // The rightmost address that is not one of our proxies. Anything to the left
    // was typed by the client.
    let xff: Vec<&str> = h.iter().filter(|x| x.0 == "x-forwarded-for").flat_map(|x| x.1.split(',')).map(str::trim).collect();
    let mut ip = asal;
    for x in xff.iter().rev() {
        ip = canonical(x.parse().ok()?);
        if !k.proxy.iter().any(|c| c.contains(ip)) {
            break;
        }
    }
    let kue = satu("cookie").unwrap_or("");
    let sesi = kue.split(';').filter_map(|c| c.trim().split_once('=')).find(|(n, v)| !v.is_empty() && k.cookie_sesi.iter().any(|x| x == n)).map(|x| x.1);
    let auth = satu("authorization").and_then(|a| a.split_once(' ')).map(|x| x.1.trim());
    let kunci_api = satu("x-api-key").or(auth);
    let ua = satu("user-agent").unwrap_or("");
    let bahasa = satu("accept-language").unwrap_or("");
    let nama: Vec<&str> = h.iter().map(|x| x.0.as_str()).filter(|n| !n.starts_with("x-forwarded") && !["cookie", "authorization", "referer", "if-none-match", "if-modified-since", "x-real-ip", "x-api-key", "content-length", "content-type", "origin", "range", "cache-control", "pragma"].contains(n) && !n.starts_with("sec-fetch")).collect();
    // shortcut: a proxy may sort headers, so only their set counts, not their order.
    let mut urut = nama.clone();
    urut.sort_unstable();
    Some(Req {
        ip,
        method: clean(satu("x-forwarded-method").unwrap_or("GET"), 10),
        uri: clean(satu("x-forwarded-uri").unwrap_or("/"), 2048),
        session: sesi.or(auth).map(|s| hash(&["sesi", s])),
        ua: clean(ua, 256),
        sidik: hash(&[ua, bahasa, satu("accept-encoding").unwrap_or(""), &urut.join(",")]),
        credential: kunci_api.map(|s| clean(s, 4096)),
        bahasa: clean(bahasa, 128),
        tls: satu("x-ja4").map(|s| clean(s, 64)),
    })
}

pub fn tulis(mut s: &TcpStream, status: u16, headers: &[(String, String)], body: &str) -> std::io::Result<()> {
    let ket = match status { 200 => "OK", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 429 => "Too Many Requests", _ => "Error" };
    let mut t = format!("HTTP/1.1 {status} {ket}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (k, v) in headers {
        t += &format!("{k}: {v}\r\n");
    }
    s.write_all(format!("{t}\r\n{body}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn konfig(pantau: bool, nama: &str) -> Konfig {
        let d = std::env::temp_dir().join(format!("khandaq-{nama}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let v = Value::obj().with("proxy", Value::Arr(vec!["127.0.0.1".into(), "10.0.0.0/8".into()])).with("gerbang", true).with("pantau", pantau)
            .with("ip_dikecualikan", Value::Arr(vec!["198.51.100.1".into()])).with("cookie_sesi", Value::Arr(vec!["sid".into()]))
            .with("umpan", Value::Arr(vec!["/api/internal/export".into()])).with("header_aplikasi", Value::obj().with("Server", "nginx")).with("state", d.to_string_lossy().to_string());
        Konfig::dari(&v).unwrap()
    }
    fn mulai(k: &Konfig) -> (Bersama, String) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        let o = bangun(k).unwrap();
        let (o2, k2) = (o.clone(), Arc::new(k.clone()));
        std::thread::spawn(move || layani(l, o2, k2));
        (o, a)
    }
    fn minta(a: &str, ip: &str, uri: &str, lain: &str) -> String {
        let mut s = TcpStream::connect(a).unwrap();
        write!(s, "GET /periksa HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {ip}\r\nX-Forwarded-Uri: {uri}\r\nX-Forwarded-Method: GET\r\nUser-Agent: uji\r\n{lain}\r\n").unwrap();
        let mut t = String::new();
        s.read_to_string(&mut t).unwrap();
        t
    }

    #[test]
    fn unsafe_or_misspelt_settings_stop_the_start() {
        let p = |s: &str| Konfig::dari(&json::parse(s).unwrap()).err();
        assert!(p(r#"{"pantau":false}"#).unwrap().contains("ip_dikecualikan"));
        assert!(p(r#"{"panatu":false}"#).unwrap().contains("panatu"));
        assert!(p(r#"{"ip_dikecualikan":["10.0.0.0/99"]}"#).is_some());
        assert!(p(r#"{"gerbang":true}"#).unwrap().contains("proxy"));
        assert!(Konfig::dari(&Value::obj()).unwrap().batas.pantau);
    }

    #[test]
    fn an_unusable_state_folder_is_named() {
        let k = konfig(true, "state-rusak");
        let d = k.state.clone();
        let sebut = |k: &Konfig| jalan(k.clone()).unwrap_err().contains(&*d.to_string_lossy());
        // A plain file where the folder should be, then one where its subfolder should be.
        std::fs::write(&d, "").unwrap();
        assert!(sebut(&k));
        std::fs::remove_file(&d).unwrap();
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("batal"), "").unwrap();
        assert!(sebut(&k));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn enforcement_waits_for_a_day_of_learning() {
        let d = std::env::temp_dir().join(format!("khandaq-belajar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(boleh_menahan(&d, false, 0).is_err());
        boleh_menahan(&d, true, 1000).unwrap();
        boleh_menahan(&d, true, 9000).unwrap();
        std::fs::write(d.join("rute.json"), "[]").unwrap();
        assert!(boleh_menahan(&d, false, 60 * MIN).is_err());
        assert!(boleh_menahan(&d, false, 1000 + 24 * 60 * MIN).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_client_cannot_forge_its_address() {
        let k = konfig(true, "xff");
        let h = |x: &str| vec![("x-forwarded-for".to_string(), x.to_string())];
        let ip = |x: &str| permintaan(&h(x), "127.0.0.1".parse().unwrap(), &k).map(|r| r.ip.to_string());
        assert_eq!(ip("198.51.100.1, 203.0.113.5").as_deref(), Some("203.0.113.5"));
        assert_eq!(ip("203.0.113.5, 10.1.1.1").as_deref(), Some("203.0.113.5"));
        assert_eq!(ip("sampah"), None);
    }

    #[test]
    fn full_loop_over_http_with_kill_switch() {
        let k = konfig(false, "http");
        let (o, a) = mulai(&k);
        let r = minta(&a, "203.0.113.5", "/", "");
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("X-Khandaq-Id: "), "{r}");
        // The planted route answers itself with the application's header and a key.
        let r = minta(&a, "203.0.113.5", "/api/internal/export", "Accept-Language: id\r\n");
        assert!(r.starts_with("HTTP/1.1 409") && r.contains("Server: nginx") && r.contains("key_live_"), "{r}");
        let kunci_umpan: String = r[r.find("key_live_").unwrap()..].chars().take(41).collect();
        // Used from another address: blocked, and so is whoever was given it.
        minta(&a, "203.0.113.77", "/api/x", &format!("Authorization: Bearer {kunci_umpan}\r\n"));
        assert!(minta(&a, "203.0.113.77", "/app.js", "").starts_with("HTTP/1.1 403"));
        let r = minta(&a, "203.0.113.77", "/api/lagi", "");
        assert!(!r.contains("X-Khandaq-Id"), "tidak boleh sampai ke aplikasi: {r}");
        assert!(minta(&a, "198.51.100.1", "/.env", "").starts_with("HTTP/1.1 200"));
        std::fs::write(k.state.join("MATI"), "").unwrap();
        detak(&o, &k.state, now_ms()).unwrap();
        // What the panel draws: how the gate answered, and who it answered itself.
        let v = json::parse(&std::fs::read_to_string(k.state.join("lalu-lintas.json")).unwrap()).unwrap();
        let n = |x: &str| v.at(&["jam", x]).and_then(Value::as_i64).unwrap_or(0);
        assert_eq!([n("diteruskan"), n("diumpan"), n("ditolak"), n("blokir")], [2; 4]);
        assert_eq!(v.at(&["terakhir", "0", "jalur"]).and_then(Value::as_str), Some("/api/lagi"));
        assert!(v.at(&["dicurigai", "0", "target"]).is_some());
        let r = minta(&a, "203.0.113.77", "/app.js", "");
        assert!(r.contains("X-Khandaq-Id"), "{r}");
        // The case closes when quiet and is written without addresses.
        detak(&o, &k.state, now_ms() + 11 * MIN).unwrap();
        let f = std::fs::read_to_string(k.state.join("forensik.jsonl")).unwrap();
        assert!(f.contains("\"jumlah_alamat\":2") && !f.contains("203.0.113"), "{f}");
        std::fs::remove_dir_all(&k.state).unwrap();
    }

    #[test]
    fn strangers_cannot_use_the_gate_and_logs_survive_rotation() {
        let mut k = konfig(true, "log");
        k.proxy = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let (o, a) = mulai(&k);
        assert!(minta(&a, "203.0.113.5", "/", "").starts_with("HTTP/1.1 404"));
        let f = k.state.join("a.log");
        let baris = |u: &str| format!("type=\"LOGIN_ERROR\", ipAddress=\"203.0.113.9\", username=\"{u}\"\n");
        std::fs::write(&f, baris("a") + &baris("b") + "type=\"LOGIN_ER").unwrap();
        let (mut di, mut sisa) = (0, vec![]);
        baca_log(&f, &mut di, &mut sisa, &o);
        std::fs::write(&f, baris("c")).unwrap();
        baca_log(&f, &mut di, &mut sisa, &o);
        for u in ["d", "e"] {
            std::fs::OpenOptions::new().append(true).open(&f).unwrap().write_all(baris(u).as_bytes()).unwrap();
        }
        baca_log(&f, &mut di, &mut sisa, &o);
        let s = Subject::Ip("203.0.113.9".parse().unwrap());
        assert!(kunci(&o).skor(&s, now_ms()) >= 69.0, "lima akun gagal harus terhitung");
        std::fs::remove_dir_all(&k.state).unwrap();
    }
}
