//! The operator's page. It reads the state folder and leaves the same switch
//! files as the command line, from its own process, so it can never hold up the
//! gate. There is no login: it listens on loopback only.

use crate::gate::{kepala, tulis};
use crate::json::{self, Value};
use crate::model::now_ms;
use crate::tahan;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

const ALAMAT: &str = "127.0.0.1:9798";
const TEKS: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

/// Built from `panel/` with `npm run build`.
const HALAMAN: [(&str, &str, &str); 3] = [
    ("/", "text/html; charset=utf-8", include_str!("../panel/dist/index.html")),
    ("/panel.js", "text/javascript; charset=utf-8", include_str!("../panel/dist/panel.js")),
    ("/panel.css", "text/css; charset=utf-8", include_str!("../panel/dist/panel.css")),
];

type Jawaban = (u16, &'static str, String);

pub fn jalan(d: &Path) -> Result<(), String> {
    if !d.join("status.json").exists() {
        return Err(format!("{} bukan folder state Khandaq", d.display()));
    }
    let l = TcpListener::bind(ALAMAT).map_err(|e| format!("{ALAMAT}: {e}"))?;
    println!("Panel di http://{ALAMAT}");
    layani(l, d);
    Ok(())
}

fn layani(l: TcpListener, d: &Path) {
    for s in l.incoming().flatten() {
        let d = d.to_path_buf();
        std::thread::spawn(move || tangani(s, &d));
    }
}

fn tangani(mut s: TcpStream, d: &Path) -> std::io::Result<()> {
    let Some((cara, jalur, h)) = kepala(&mut s)? else { return Ok(()) };
    let satu = |n: &str| h.iter().find(|x| x.0 == n).map_or("", |x| x.1.as_str());
    let (status, jenis, isi) = jawab(d, &cara, &jalur, satu("host"), satu("origin"));
    let header = [
        ("Content-Type", jenis),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        // No framing: another page must not be able to trick a click on the switch.
        ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ];
    tulis(&s, status, &header.map(|(k, v)| (k.to_string(), v.to_string())), &isi)
}

fn jawab(d: &Path, cara: &str, jalur: &str, host: &str, origin: &str) -> Jawaban {
    // The browser of the operator also visits other sites. A name that merely
    // resolves here must not read the state, nor another origin press a button.
    let nama = host.rsplit_once(':').map_or(host, |x| x.0);
    if !["127.0.0.1", "localhost"].contains(&nama) || (cara != "GET" && origin != format!("http://{host}")) {
        return (403, TEKS, "hanya dari halaman panel di komputer ini".into());
    }
    let data = |r: Result<Value, String>| match r {
        Ok(v) => (200, JSON, v.to_string_compact()),
        Err(e) => (500, TEKS, e),
    };
    let tombol = |r: Result<(), String>| match r {
        Ok(()) => (200, TEKS, String::new()),
        Err(e) => (500, TEKS, e),
    };
    match (cara, jalur) {
        ("GET", "/api/status") => data(keadaan(d)),
        ("GET", "/api/riwayat") => data(ekor(&d.join("audit.jsonl"))),
        ("GET", "/api/forensik") => data(ekor(&d.join("forensik.jsonl"))),
        ("GET", "/api/rute") => data(berkas(&d.join("rute.json"))),
        ("POST", "/api/mati") => tombol(tahan::matikan(d)),
        ("POST", "/api/nyala") => tombol(tahan::nyalakan(d)),
        ("POST", p) if p.starts_with("/api/batal/") => tombol(tahan::minta_batal(d, &p["/api/batal/".len()..])),
        ("GET", p) => HALAMAN.iter().find(|h| h.0 == p).map_or((404, TEKS, String::new()), |h| (200, h.1, h.2.into())),
        _ => (404, TEKS, String::new()),
    }
}

/// `sekarang` is this machine's clock: through a tunnel, the browser's may differ.
fn keadaan(d: &Path) -> Result<Value, String> {
    let mulai = std::fs::read_to_string(d.join("mulai-belajar")).ok().and_then(|s| s.trim().parse::<i64>().ok());
    Ok(Value::obj()
        .with("sekarang", now_ms() as i64)
        .with("tombol_mati", d.join("MATI").exists())
        .with("mulai_belajar", mulai.map_or(Value::Null, Value::from))
        .with("status", berkas(&d.join("status.json"))?))
}

/// A file that is not there yet is null; one that cannot be read is an error.
fn berkas(f: &Path) -> Result<Value, String> {
    match std::fs::read_to_string(f) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(format!("{}: {e}", f.display())),
        Ok(t) => json::parse(&t).map_err(|e| format!("{}: {e}", f.display())),
    }
}

/// The newest entries of a log, newest first.
/// shortcut: at most 500 from the last 512 KB; page through the file if older
/// ones are ever needed here.
fn ekor(f: &Path) -> Result<Value, String> {
    const BYTE: u64 = 512 * 1024;
    let baca = || -> std::io::Result<Vec<u8>> {
        let mut h = std::fs::File::open(f)?;
        let n = h.metadata()?.len();
        h.seek(SeekFrom::Start(n.saturating_sub(BYTE)))?;
        let mut b = Vec::new();
        h.take(BYTE).read_to_end(&mut b)?;
        Ok(b)
    };
    match baca() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Value::Arr(vec![])),
        Err(e) => Err(format!("{}: {e}", f.display())),
        // A line cut at either end does not parse, and is left out.
        Ok(b) => Ok(Value::Arr(String::from_utf8_lossy(&b).lines().rev().filter_map(|l| json::parse(l).ok()).take(500).collect())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    const SINI: &str = "localhost:9798";
    const ASAL: &str = "http://localhost:9798";

    fn folder(nama: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("khandaq-panel-{nama}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("status.json"), r#"{"ts":1,"mode":"tahan","aktif":[]}"#).unwrap();
        d
    }

    #[test]
    fn other_sites_can_neither_read_nor_press() {
        let d = folder("asing");
        // DNS rebinding: the attacker's own name, pointed at 127.0.0.1.
        for host in ["jahat.example:9798", "localhost.jahat.example", "127.0.0.1.jahat.example:9798", ""] {
            assert_eq!(jawab(&d, "GET", "/api/status", host, "").0, 403, "{host}");
        }
        for origin in ["", "null", "http://jahat.example", "http://localhost:3000", "https://localhost:9798"] {
            assert_eq!(jawab(&d, "POST", "/api/mati", SINI, origin).0, 403, "{origin}");
        }
        assert_eq!(jawab(&d, "GET", "/api/mati", SINI, ASAL).0, 404, "a link must not press a button");
        assert!(!d.join("MATI").exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn buttons_leave_the_files_the_service_looks_for() {
        let d = folder("tombol");
        let tekan = |p: &str| jawab(&d, "POST", p, SINI, ASAL).0;
        assert_eq!(tekan("/api/mati"), 200);
        assert!(keadaan(&d).unwrap().get("tombol_mati").unwrap().as_bool().unwrap());
        assert_eq!((tekan("/api/nyala"), tekan("/api/nyala")), (200, 200), "pressing twice is fine");
        assert!(!d.join("MATI").exists());
        assert_eq!((tekan("/api/batal/7"), tekan("/api/batal/semua")), (200, 200));
        assert!(d.join("batal/7").exists() && d.join("batal/semua").exists());
        for id in ["", "../MATI", "7/../../MATI", "%2e%2e"] {
            assert_eq!(tekan(&format!("/api/batal/{id}")), 500, "{id}");
        }
        assert!(!d.join("MATI").exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn logs_come_newest_first_and_survive_cut_lines() {
        let d = folder("ekor");
        let f = d.join("audit.jsonl");
        assert_eq!(ekor(&f).unwrap(), Value::Arr(vec![]), "nothing logged yet");
        // Longer than the window, with the last line still being written.
        let isi = "x".repeat(300);
        let t: String = (0..3000).map(|i| format!("{{\"id\":{i},\"alasan\":\"{isi}\"}}\n")).collect();
        std::fs::write(&f, t + "{\"id\":3000,\"ala").unwrap();
        let v = ekor(&f).unwrap();
        let id: Vec<i64> = v.as_array().unwrap().iter().map(|x| x.get("id").unwrap().as_i64().unwrap()).collect();
        assert_eq!((id.len(), id[0], id[499]), (500, 2999, 2500));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_page_is_served_and_cannot_be_framed() {
        let d = folder("halaman");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let d2 = d.clone();
        std::thread::spawn(move || layani(l, &d2));
        let minta = |p: &str| {
            let mut s = TcpStream::connect(a).unwrap();
            write!(s, "GET {p} HTTP/1.1\r\nHost: {a}\r\n\r\n").unwrap();
            let mut t = String::new();
            s.read_to_string(&mut t).unwrap();
            t
        };
        let t = minta("/");
        assert!(t.starts_with("HTTP/1.1 200") && t.contains("frame-ancestors 'none'"), "{t}");
        // The page may only ask for files that are in the binary.
        for (p, ..) in &HALAMAN[1..] {
            assert!(t.contains(&format!("\"{p}\"")), "{p} tidak dipakai halaman");
        }
        assert!(minta("/api/status").contains("\"mode\":\"tahan\""));
        assert!(minta("/lain").starts_with("HTTP/1.1 404"));
        std::fs::remove_dir_all(d).unwrap();
    }
}
