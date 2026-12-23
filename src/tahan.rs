//! Penahan: the only place where anything is contained. Every action, whoever
//! proposed it, passes the same guard rails here.

use crate::json::{self, Value};
use crate::model::*;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The complete set of things Khandaq can do. There is no free-form command.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Aksi {
    Lambat(Subject),
    Blokir(Subject),
    CabutSesi(Subject),
    Isolasi(String),
}

impl Aksi {
    pub fn nama(&self) -> &'static str {
        match self {
            Aksi::Lambat(_) => "lambat",
            Aksi::Blokir(_) => "blokir",
            Aksi::CabutSesi(_) => "cabut_sesi",
            Aksi::Isolasi(_) => "isolasi",
        }
    }
    pub fn target(&self) -> String {
        match self {
            Aksi::Lambat(s) | Aksi::Blokir(s) | Aksi::CabutSesi(s) => s.id(),
            Aksi::Isolasi(c) => format!("container:{c}"),
        }
    }
    fn parse(nama: &str, target: &str) -> Option<Aksi> {
        Some(match nama {
            "lambat" => Aksi::Lambat(Subject::parse(target)?),
            "blokir" => Aksi::Blokir(Subject::parse(target)?),
            "cabut_sesi" => Aksi::CabutSesi(Subject::parse(target)?),
            "isolasi" => Aksi::Isolasi(target.strip_prefix("container:")?.to_string()),
            _ => return None,
        })
    }

    /// The command a live connector would run, as separate arguments so that no
    /// shell ever sees the values. v1 only shows it; nothing runs it.
    pub fn rencana_perintah(&self, ttl: Ms) -> Option<Vec<String>> {
        let v = |a: &[&str]| Some(a.iter().map(|s| s.to_string()).collect());
        let menit = format!("{}m", ttl / MIN);
        match self {
            Aksi::Blokir(Subject::Ip(ip)) if ip.is_ipv4() => {
                v(&["cscli", "decisions", "add", "--ip", &ip.to_string(), "--duration", &menit, "--type", "ban", "--reason", "khandaq"])
            }
            Aksi::Blokir(Subject::Ip(ip)) => {
                v(&["cscli", "decisions", "add", "--range", &format!("{ip}/64"), "--duration", &menit, "--type", "ban", "--reason", "khandaq"])
            }
            Aksi::Isolasi(c) => v(&["docker", "network", "disconnect", "--force", "<jaringan>", c]),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Tolakan {
    TombolMati,
    Dikecualikan,
    BatasLaju,
    TidakTerdaftar,
    SudahAktif,
}

#[derive(Debug, Clone)]
pub struct Aktif {
    pub id: u64,
    pub aksi: Aksi,
    pub alasan: String,
    pub mulai: Ms,
    pub sampai: Ms,
}

#[derive(Debug, Clone)]
pub struct Batas {
    pub kecuali: Vec<Cidr>,
    pub isolasi_boleh: Vec<String>,
    pub blokir_per_10_menit: usize,
    /// Record what would happen, enforce nothing.
    pub pantau: bool,
}

impl Default for Batas {
    fn default() -> Self {
        Batas { kecuali: Vec::new(), isolasi_boleh: Vec::new(), blokir_per_10_menit: 60, pantau: true }
    }
}

const TTL: [Ms; 3] = [15 * MIN, 60 * MIN, 360 * MIN];

pub struct Penahan {
    pub batas: Batas,
    aktif: HashMap<Aksi, Aktif>,
    ulang: HashMap<String, (u32, Ms)>,
    laju: VecDeque<Ms>,
    /// Last time a refusal was logged, so one client cannot flood the audit log.
    ditolak: HashMap<(String, &'static str), Ms>,
    berikut: u64,
    /// Folder with `audit.jsonl`, `MATI` and `batal/`. None keeps all in memory.
    dir: Option<PathBuf>,
    pub mati: bool,
    pub jejak: Vec<Value>,
    /// Actions set in motion since someone last took this count.
    pub baru: BTreeMap<&'static str, u64>,
}

impl Penahan {
    pub fn new(batas: Batas, dir: Option<PathBuf>, now: Ms) -> std::io::Result<Penahan> {
        let mut p = Penahan { batas, aktif: HashMap::new(), ulang: HashMap::new(), laju: VecDeque::new(), ditolak: HashMap::new(), berikut: 1, dir, mati: false, jejak: Vec::new(), baru: BTreeMap::new() };
        if let Some(d) = p.dir.clone() {
            std::fs::create_dir_all(d.join("batal"))?;
            // A restart must neither free an attacker nor lose the ids.
            if let Ok(t) = std::fs::read_to_string(d.join("audit.jsonl")) {
                for v in t.lines().filter_map(|l| json::parse(l).ok()) {
                    p.pulihkan(&v, now);
                }
            }
        }
        p.periksa_file(now);
        Ok(p)
    }

    fn pulihkan(&mut self, v: &Value, now: Ms) {
        let id = v.get("id").and_then(Value::as_i64).unwrap_or(0) as u64;
        self.berikut = self.berikut.max(id + 1);
        match v.str_or("op", "") {
            "pasang" => {
                let sampai = v.get("sampai").and_then(Value::as_i64).unwrap_or(0) as Ms;
                if let Some(aksi) = Aksi::parse(v.str_or("aksi", ""), v.str_or("target", "")) {
                    self.ulang.entry(aksi.target()).and_modify(|u| *u = (u.0 + 1, sampai)).or_insert((1, sampai));
                    if sampai > now && v.str_or("mode", "") == self.mode() {
                        self.aktif.insert(aksi.clone(), Aktif { id, aksi, alasan: v.str_or("alasan", "").into(), mulai: v.get("ts").and_then(Value::as_i64).unwrap_or(0) as Ms, sampai });
                    }
                }
            }
            "batal" | "habis" => self.aktif.retain(|_, a| a.id != id),
            _ => {}
        }
    }

    fn mode(&self) -> &'static str {
        if self.batas.pantau { "pantau" } else { "tahan" }
    }

    fn catat(&mut self, v: Value) {
        if let Some(d) = &self.dir {
            let r = std::fs::OpenOptions::new().create(true).append(true).open(d.join("audit.jsonl"));
            if let Err(e) = r.and_then(|mut f| f.write_all((v.to_string_compact() + "\n").as_bytes())) {
                eprintln!("audit gagal ditulis: {e}");
            }
        }
        // shortcut: the newest 5000 entries stay in memory; the file has all.
        if self.jejak.len() >= 5000 {
            self.jejak.drain(..1000);
        }
        self.jejak.push(v);
    }

    pub fn dikecualikan(&self, ip: std::net::IpAddr) -> bool {
        self.batas.kecuali.iter().any(|c| c.contains(ip))
    }

    pub fn pasang(&mut self, aksi: Aksi, alasan: &str, oleh: &str, now: Ms) -> Result<u64, Tolakan> {
        if self.aktif.get(&aksi).is_some_and(|a| a.sampai > now) {
            return Err(Tolakan::SudahAktif);
        }
        let keras = !matches!(aksi, Aksi::Lambat(_));
        let tolak = match &aksi {
            _ if self.mati => Some(Tolakan::TombolMati),
            Aksi::Lambat(Subject::Ip(ip)) | Aksi::Blokir(Subject::Ip(ip)) if self.dikecualikan(*ip) => Some(Tolakan::Dikecualikan),
            Aksi::Isolasi(c) if !self.batas.isolasi_boleh.contains(c) => Some(Tolakan::TidakTerdaftar),
            _ if keras && { self.laju.retain(|t| now.saturating_sub(*t) < 10 * MIN); self.laju.len() >= self.batas.blokir_per_10_menit } => Some(Tolakan::BatasLaju),
            _ => None,
        };
        let dasar = Value::obj().with("ts", now as i64).with("aksi", aksi.nama()).with("target", aksi.target()).with("oleh", oleh).with("alasan", clean(alasan, 400));
        if let Some(t) = tolak {
            let k = (aksi.target(), aksi.nama());
            if self.ditolak.get(&k).is_none_or(|x| now.saturating_sub(*x) >= 10 * MIN) {
                self.ditolak.insert(k, now);
                self.catat(dasar.with("op", "ditolak").with("sebab", format!("{t:?}")));
            }
            return Err(t);
        }
        if keras {
            self.laju.push_back(now);
        }
        let kali = self.ulang.get(&aksi.target()).filter(|u| now < u.1 + 24 * 60 * MIN).map_or(0, |u| u.0);
        let ttl = if keras { TTL[(kali as usize).min(2)] } else { TTL[0] };
        let id = self.berikut;
        self.berikut += 1;
        if keras {
            self.ulang.insert(aksi.target(), (kali + 1, now + ttl));
        }
        let mut v = dasar.with("op", "pasang").with("id", id as i64).with("sampai", (now + ttl) as i64).with("mode", self.mode());
        if let Some(k) = crate::mitre::aksi(&aksi) {
            v.set("d3fend", k.0);
        }
        if let Some(c) = aksi.rencana_perintah(ttl) {
            v.set("perintah_belum_dijalankan", Value::Arr(c.into_iter().map(Value::from).collect()));
        }
        self.catat(v);
        *self.baru.entry(aksi.nama()).or_default() += 1;
        self.aktif.insert(aksi.clone(), Aktif { id, aksi, alasan: clean(alasan, 400), mulai: now, sampai: now + ttl });
        Ok(id)
    }

    /// Adds to the audit what the target of action `id` had touched by then.
    pub fn catat_rute(&mut self, id: u64, target: &str, rute: Vec<Value>, now: Ms) {
        if !rute.is_empty() {
            self.catat(Value::obj().with("ts", now as i64).with("op", "rute").with("id", id as i64).with("target", target).with("rute", Value::Arr(rute)));
        }
    }

    /// Case summaries go to this model from now on, so the change is on record.
    pub fn catat_ai(&mut self, ai: &Value, now: Ms) {
        self.catat(Value::obj().with("ts", now as i64).with("op", "ai").with("model", ai.str_or("model", "")).with("url", ai.str_or("url", "")));
    }

    /// Whether an action is in force. Always false when switched off or only
    /// watching, so the gate cannot enforce by accident.
    pub fn berlaku(&self, aksi: &Aksi, now: Ms) -> bool {
        !self.mati && !self.batas.pantau && self.tercatat(aksi, now)
    }

    /// When a session revocation in force began: sessions older than that are
    /// dead, a fresh login afterwards is not.
    pub fn dicabut_sejak(&self, akun: &str, now: Ms) -> Option<Ms> {
        let a = Aksi::CabutSesi(Subject::Akun(akun.to_string()));
        self.berlaku(&a, now).then(|| self.aktif[&a].mulai)
    }

    pub fn tercatat(&self, aksi: &Aksi, now: Ms) -> bool {
        self.aktif.get(aksi).is_some_and(|a| a.sampai > now)
    }

    pub fn batal(&mut self, id: Option<u64>, now: Ms) -> usize {
        let ids: Vec<Aktif> = self.aktif.values().filter(|a| id.is_none_or(|i| a.id == i)).cloned().collect();
        for a in &ids {
            self.aktif.remove(&a.aksi);
            // A cancelled block was a mistake, so it must not lengthen the next.
            self.ulang.remove(&a.aksi.target());
            self.catat(Value::obj().with("ts", now as i64).with("op", "batal").with("id", a.id as i64).with("aksi", a.aksi.nama()).with("target", a.aksi.target()));
        }
        ids.len()
    }

    /// Expires what is due and picks up the kill switch and cancel requests that
    /// the command line leaves as files. Returns the cancelled targets.
    pub fn detak(&mut self, now: Ms) -> Vec<String> {
        let habis: Vec<Aktif> = self.aktif.values().filter(|a| a.sampai <= now).cloned().collect();
        for a in habis {
            self.aktif.remove(&a.aksi);
            self.catat(Value::obj().with("ts", now as i64).with("op", "habis").with("id", a.id as i64).with("target", a.aksi.target()));
        }
        self.ulang.retain(|_, u| now < u.1 + 24 * 60 * MIN);
        self.ditolak.retain(|_, t| now.saturating_sub(*t) < 10 * MIN);
        self.periksa_file(now)
    }

    fn periksa_file(&mut self, now: Ms) -> Vec<String> {
        let mut batal = Vec::new();
        let Some(d) = self.dir.clone() else { return batal };
        let mati = d.join("MATI").exists();
        if mati != self.mati {
            self.mati = mati;
            self.catat(Value::obj().with("ts", now as i64).with("op", if mati { "tombol_mati" } else { "tombol_nyala" }));
        }
        for e in std::fs::read_dir(d.join("batal")).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            let id = n.parse::<u64>().ok();
            if id.is_some() || n == "semua" {
                batal.extend(self.aktif.values().filter(|a| id.is_none_or(|i| a.id == i)).map(|a| a.aksi.target()));
                self.batal(id, now);
            }
            let _ = std::fs::remove_file(e.path());
        }
        batal
    }

    pub fn daftar(&self) -> BTreeMap<u64, Aktif> {
        self.aktif.values().map(|a| (a.id, a.clone())).collect()
    }
}

/// The switches are files that the running service looks for every second, so
/// they work from any process that may write to the state folder.
fn tulis_tanda(d: &Path, n: &str) -> Result<(), String> {
    if !d.join("status.json").exists() {
        return Err(format!("{} bukan folder state Khandaq", d.display()));
    }
    std::fs::write(d.join(n), "").map_err(|e| e.to_string())
}

pub fn matikan(d: &Path) -> Result<(), String> {
    tulis_tanda(d, "MATI")
}

pub fn nyalakan(d: &Path) -> Result<(), String> {
    match std::fs::remove_file(d.join("MATI")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

pub fn minta_batal(d: &Path, id: &str) -> Result<(), String> {
    if id != "semua" && id.parse::<u64>().is_err() {
        return Err("id harus angka atau semua".into());
    }
    std::fs::create_dir_all(d.join("batal")).map_err(|e| e.to_string())?;
    tulis_tanda(d, &format!("batal/{id}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Subject {
        Subject::Ip(s.parse().unwrap())
    }
    fn penahan(b: Batas) -> Penahan {
        Penahan::new(b, None, 0).unwrap()
    }
    fn aktif() -> Batas {
        Batas { pantau: false, ..Batas::default() }
    }

    #[test]
    fn blocks_expire_and_repeat_offenders_wait_longer() {
        let mut p = penahan(aktif());
        let a = Aksi::Blokir(ip("203.0.113.5"));
        p.pasang(a.clone(), "x", "komandan", 0).unwrap();
        assert!(p.berlaku(&a, 14 * MIN) && !p.berlaku(&a, 15 * MIN));
        p.detak(15 * MIN);
        p.pasang(a.clone(), "x", "komandan", 16 * MIN).unwrap();
        assert!(p.berlaku(&a, 70 * MIN) && !p.berlaku(&a, 77 * MIN));
    }

    #[test]
    fn own_addresses_are_refused_whoever_asks() {
        let mut p = penahan(Batas { kecuali: vec![Cidr::parse("198.51.100.0/24").unwrap()], ..aktif() });
        for oleh in ["komandan", "ai"] {
            assert_eq!(p.pasang(Aksi::Blokir(ip("198.51.100.9")), "x", oleh, 0), Err(Tolakan::Dikecualikan));
        }
        assert!(p.daftar().is_empty());
        assert_eq!(p.jejak.len(), 1, "a repeated refusal is logged once");
    }

    #[test]
    fn rate_limit_stops_blocks_but_not_slowing() {
        let mut p = penahan(Batas { blokir_per_10_menit: 2, ..aktif() });
        for i in 1..=2 {
            p.pasang(Aksi::Blokir(ip(&format!("203.0.113.{i}"))), "x", "k", 0).unwrap();
        }
        assert_eq!(p.pasang(Aksi::Blokir(ip("203.0.113.3")), "x", "k", 1), Err(Tolakan::BatasLaju));
        assert!(p.pasang(Aksi::Lambat(ip("203.0.113.3")), "x", "k", 1).is_ok());
        assert!(p.pasang(Aksi::Blokir(ip("203.0.113.3")), "x", "k", 10 * MIN).is_ok());
    }

    #[test]
    fn watch_mode_records_and_enforces_nothing() {
        let mut p = penahan(Batas::default());
        let a = Aksi::Blokir(ip("203.0.113.5"));
        p.pasang(a.clone(), "x", "k", 0).unwrap();
        assert!(p.tercatat(&a, 1) && !p.berlaku(&a, 1));
    }

    #[test]
    fn isolation_needs_a_listed_name() {
        let mut p = penahan(Batas { isolasi_boleh: vec!["uji".into()], ..aktif() });
        assert_eq!(p.pasang(Aksi::Isolasi("db".into()), "x", "ai", 0), Err(Tolakan::TidakTerdaftar));
        assert!(p.pasang(Aksi::Isolasi("uji".into()), "x", "ai", 0).is_ok());
    }

    #[test]
    fn restart_kill_switch_and_cancel_work_through_files() {
        let d = std::env::temp_dir().join(format!("khandaq-uji-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = Aksi::Blokir(ip("203.0.113.5"));
        let b = Aksi::CabutSesi(Subject::Akun("budi".into()));
        let mut p = Penahan::new(aktif(), Some(d.clone()), 0).unwrap();
        let id = p.pasang(a.clone(), "x", "k", 0).unwrap();
        p.pasang(b.clone(), "x\n{\"op\":\"batal\"}", "k", 0).unwrap();
        drop(p);
        let mut p = Penahan::new(aktif(), Some(d.clone()), MIN).unwrap();
        assert!(p.berlaku(&a, MIN) && p.berlaku(&b, MIN));
        std::fs::write(d.join("MATI"), "").unwrap();
        p.detak(MIN);
        assert!(!p.berlaku(&a, MIN));
        assert_eq!(p.pasang(Aksi::Blokir(ip("203.0.113.6")), "x", "k", MIN), Err(Tolakan::TombolMati));
        std::fs::remove_file(d.join("MATI")).unwrap();
        std::fs::write(d.join("batal").join(id.to_string()), "").unwrap();
        assert_eq!(p.detak(2 * MIN), vec!["ip:203.0.113.5".to_string()]);
        assert!(!p.berlaku(&a, 2 * MIN) && p.berlaku(&b, 2 * MIN));
        drop(p);
        let p = Penahan::new(aktif(), Some(d.clone()), 3 * MIN).unwrap();
        assert!(!p.berlaku(&a, 3 * MIN) && p.berlaku(&b, 3 * MIN));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn planned_commands_keep_values_as_single_arguments() {
        let c = Aksi::Isolasi("x; rm -rf /".into()).rencana_perintah(MIN).unwrap();
        assert_eq!(c.last().unwrap(), "x; rm -rf /");
    }
}
