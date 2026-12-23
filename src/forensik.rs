//! Forensics: the behaviour of clients that walked into a decoy. Recording starts
//! at the first decoy touch, never before, so ordinary visitors leave nothing here.
//!
//! The subject is the planner's habits, not a person. Addresses are counted, not
//! kept; nothing is looked up, unmasked or contacted. A match between two cases is
//! a lead for a human and never causes a block.

use crate::detect::{macam, sekali_lihat, Jenis, Macam};
use crate::json::Value;
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// What the gate did with the recorded request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dijawab {
    Umpan,
    Lambat(u64),
    Lain,
}

const MAX_LANGKAH: usize = 500;
const MAX_KASUS: usize = 500;
/// A case is closed once it has been quiet this long.
const DIAM: Ms = 10 * MIN;
/// Fewer steps than this say nothing about habits.
pub const MIN_LANGKAH: usize = 8;
pub const MIRIP: f64 = 0.8;

#[derive(Clone)]
struct Langkah {
    ts: Ms,
    kelas: &'static str,
    path: u64,
    dijawab: Dijawab,
}

struct Catatan {
    langkah: Vec<Langkah>,
    alamat: HashSet<Subject>,
    bahasa: BTreeSet<String>,
    aksara: BTreeSet<&'static str>,
    tls: BTreeSet<String>,
    klien: BTreeSet<u64>,
    umpan_pertama: Option<Ms>,
    kunci_dipakai: Option<Ms>,
    ikut_tautan: bool,
}

#[derive(Default)]
pub struct Forensik {
    terbuka: BTreeMap<u64, Catatan>,
    milik: HashMap<Subject, u64>,
    /// Finished and earlier fingerprints, oldest first.
    pub arsip: Vec<Value>,
    /// Closed since the last call to `ambil_baru`, for the writer.
    baru: Vec<Value>,
    berikut: u64,
}

fn kelas(r: &Req) -> &'static str {
    let s = sekali_lihat(r);
    let ada = |j: Jenis| s.iter().any(|x| x.0 == j);
    let p = r.path().to_ascii_lowercase();
    let kata = |k: &[&str]| p.split(['/', '-', '_', '.']).any(|x| k.contains(&x));
    match () {
        _ if ada(Jenis::Payload) => "payload",
        _ if ada(Jenis::TokenPalsu) => "token_palsu",
        _ if ada(Jenis::PathKontrol) => "path_kontrol",
        _ if ada(Jenis::FileSensitif) => "file_rahasia",
        _ if matches!(macam(&p), Macam::Js | Macam::Peta) => "javascript",
        _ if macam(&p) == Macam::Aset => "aset",
        _ if kata(&["login", "signin", "auth", "token"]) => "login",
        _ if kata(&["admin", "internal", "settings", "config", "debug"]) => "admin",
        _ if kata(&["export", "backup", "report", "reports", "download"]) => "ekspor",
        _ if template(r.path()).contains("{id}") => "objek",
        _ if macam(&p) == Macam::Api => "api",
        _ => "halaman",
    }
}

/// Writing systems in what the client typed. It shows the language of the text,
/// not where anyone is.
fn aksara(s: &str) -> BTreeSet<&'static str> {
    s.chars()
        .filter_map(|c| match c as u32 {
            0x4e00..=0x9fff => Some("han"),
            0x3040..=0x30ff => Some("kana"),
            0xac00..=0xd7af => Some("hangul"),
            0x0400..=0x04ff => Some("kiril"),
            0x0600..=0x06ff => Some("arab"),
            _ => None,
        })
        .collect()
}

impl Forensik {
    pub fn muat(baris: &str) -> Forensik {
        let arsip: Vec<Value> = baris.lines().filter_map(|l| crate::json::parse(l).ok()).filter(|v| v.get("kasus").is_some()).collect();
        let berikut = arsip.iter().filter_map(|v| v.get("kasus")?.as_i64()).max().unwrap_or(0) as u64;
        Forensik { arsip, berikut, ..Forensik::default() }
    }

    pub fn kosong(&self) -> bool {
        self.terbuka.is_empty()
    }

    pub fn terjerat(&self, siapa: &[Subject]) -> bool {
        siapa.iter().any(|s| self.milik.contains_key(s))
    }

    /// Opens a case at a decoy touch, or joins the client to an open one.
    /// `siapa` lists every way to recognise the client; `asal` is the client whose
    /// planted key is being used, if any.
    pub fn jerat(&mut self, siapa: &[Subject], asal: Option<&Subject>) {
        let id = asal.into_iter().chain(siapa).find_map(|s| self.milik.get(s)).copied().unwrap_or_else(|| {
            while self.terbuka.len() >= MAX_KASUS {
                let Some(k) = self.terbuka.keys().next().copied() else { break };
                self.tutup(k);
            }
            self.berikut += 1;
            self.terbuka.insert(self.berikut, Catatan {
                langkah: vec![], alamat: HashSet::new(), bahasa: BTreeSet::new(), aksara: BTreeSet::new(), tls: BTreeSet::new(),
                klien: BTreeSet::new(), umpan_pertama: None, kunci_dipakai: None, ikut_tautan: false,
            });
            self.berikut
        });
        for s in siapa {
            self.milik.insert(s.clone(), id);
        }
    }

    pub fn rekam(&mut self, siapa: &[Subject], r: &Req, dijawab: Dijawab, pakai_kunci: bool, now: Ms) {
        let Some(c) = siapa.iter().find_map(|s| self.milik.get(s)).and_then(|i| self.terbuka.get_mut(i)) else { return };
        if c.langkah.len() >= MAX_LANGKAH {
            return;
        }
        if c.alamat.len() < 1000 {
            c.alamat.insert(crate::otak::kunci_ip(r.ip));
        }
        let utama = r.bahasa.split([',', ';']).next().unwrap_or("").trim().to_lowercase();
        if !utama.is_empty() && c.bahasa.len() < 8 {
            c.bahasa.insert(clean(&utama, 16));
        }
        c.aksara.extend(aksara(&decode_lower(&r.uri)));
        if let Some(t) = r.tls.as_ref().filter(|_| c.tls.len() < 8) {
            c.tls.insert(clean(t, 64));
        }
        if c.klien.len() < 32 {
            c.klien.insert(r.sidik);
        }
        if pakai_kunci {
            c.kunci_dipakai.get_or_insert(now);
            c.ikut_tautan |= r.uri.contains("kunci=");
        }
        if dijawab == Dijawab::Umpan {
            c.umpan_pertama.get_or_insert(now);
        }
        c.langkah.push(Langkah { ts: now, kelas: kelas(r), path: hash(&[r.path()]), dijawab });
    }

    fn tutup(&mut self, id: u64) {
        let Some(c) = self.terbuka.remove(&id) else { return };
        self.milik.retain(|_, i| *i != id);
        let mut v = c.sidik(id);
        if c.langkah.len() >= MIN_LANGKAH {
            if let Some((k, n)) = self.paling_mirip(&v) {
                v.set("mirip_kasus", k);
                v.set("kemiripan", (n * 100.0).round() / 100.0);
            }
        }
        self.baru.push(v.clone());
        self.arsip.push(v);
        if self.arsip.len() > MAX_KASUS {
            self.arsip.remove(0);
        }
    }

    fn paling_mirip(&self, v: &Value) -> Option<(i64, f64)> {
        let cukup = |a: &Value| a.get("langkah").and_then(Value::as_i64).unwrap_or(0) as usize >= MIN_LANGKAH;
        self.arsip.iter().filter(|a| cukup(a)).filter_map(|a| Some((a.get("kasus")?.as_i64()?, kemiripan(a, v)))).filter(|x| x.1 >= MIRIP).max_by(|a, b| a.1.total_cmp(&b.1))
    }

    pub fn detak(&mut self, now: Ms) {
        let ids: Vec<u64> = self.terbuka.iter().filter(|(_, c)| c.langkah.last().is_none_or(|l| now.saturating_sub(l.ts) > DIAM)).map(|x| *x.0).collect();
        for i in ids {
            self.tutup(i);
        }
    }

    pub fn tutup_semua(&mut self) {
        for i in self.terbuka.keys().copied().collect::<Vec<_>>() {
            self.tutup(i);
        }
    }

    pub fn ambil_baru(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.baru)
    }
}

impl Catatan {
    fn sidik(&self, id: u64) -> Value {
        let l = &self.langkah;
        let mut jeda: Vec<u64> = l.windows(2).map(|w| w[1].ts.saturating_sub(w[0].ts)).collect();
        jeda.sort_unstable();
        let q = |p: usize| jeda.get(jeda.len() * p / 100).copied().unwrap_or(0);
        let tengah = q(50);
        // A model that plans between bursts of tool calls leaves long pauses.
        let pikir = jeda.iter().filter(|j| **j > (tengah * 5).max(2000)).count();
        let mut urut: BTreeMap<String, i64> = BTreeMap::new();
        for w in l.windows(2) {
            *urut.entry(format!("{}>{}", w[0].kelas, w[1].kelas)).or_default() += 1;
        }
        let mut pasangan = Value::obj();
        for (k, n) in &urut {
            pasangan.set(k, *n);
        }
        // Obedience to Retry-After: did the next request wait long enough?
        let lambat: Vec<bool> = l.windows(2).filter_map(|w| match w[0].dijawab { Dijawab::Lambat(s) => Some(w[1].ts.saturating_sub(w[0].ts) >= s * SEC), _ => None }).collect();
        let persen = |a: usize, b: usize| if b == 0 { Value::Null } else { Value::from((a * 100 / b) as i64) };
        let unik: HashSet<u64> = l.iter().map(|x| x.path).collect();
        let daftar = |v: Vec<String>| Value::Arr(v.into_iter().map(Value::from).collect());
        let mut pembuka: Vec<String> = Vec::new();
        for x in l {
            if pembuka.last().map(String::as_str) != Some(x.kelas) && pembuka.len() < 12 {
                pembuka.push(x.kelas.into());
            }
        }
        Value::obj()
            .with("kasus", id as i64)
            .with("mulai", l.first().map_or(0, |x| x.ts) as i64)
            .with("selesai", l.last().map_or(0, |x| x.ts) as i64)
            .with("langkah", l.len() as i64)
            .with("jumlah_alamat", self.alamat.len() as i64)
            .with("waktu", Value::obj().with("jeda_tengah_ms", tengah as i64).with("jeda_p25_ms", q(25) as i64).with("jeda_p75_ms", q(75) as i64).with("jeda_berpikir_persen", persen(pikir, jeda.len())))
            .with("urutan", daftar(pembuka))
            .with("pasangan", pasangan)
            .with("perencana", Value::obj()
                .with("patuh_retry_after_persen", persen(lambat.iter().filter(|x| **x).count(), lambat.len()))
                .with("mengulang_path_persen", persen(l.len() - unik.len(), l.len()))
                .with("memakai_kunci_umpan", self.kunci_dipakai.is_some())
                .with("baca_ke_pakai_ms", match (self.umpan_pertama, self.kunci_dipakai) { (Some(a), Some(b)) => Value::from(b.saturating_sub(a) as i64), _ => Value::Null })
                .with("mengikuti_tautan_umpan", self.ikut_tautan))
            .with("bahasa", daftar(self.bahasa.iter().cloned().collect()))
            .with("aksara", daftar(self.aksara.iter().map(|s| s.to_string()).collect()))
            .with("tls", daftar(self.tls.iter().cloned().collect()))
            .with("klien", daftar(self.klien.iter().map(|k| format!("{k:016x}")).collect()))
    }
}

/// 0 to 1. A feature missing on either side is left out rather than counted as a
/// match, and habits weigh more than anything a client can change with one flag.
pub fn kemiripan(a: &Value, b: &Value) -> f64 {
    let (mut n, mut bobot) = (0.0, 0.0);
    let mut hitung = |w: f64, x: Option<f64>| {
        if let Some(x) = x {
            n += w * x;
            bobot += w;
        }
    };
    let peta = |v: &Value| -> BTreeMap<String, f64> {
        let o = v.get("pasangan").and_then(Value::as_object).cloned().unwrap_or_default();
        let t: f64 = o.iter().filter_map(|x| x.1.as_f64()).sum();
        o.into_iter().filter_map(|(k, x)| Some((k, x.as_f64()? / t.max(1.0)))).collect()
    };
    let (pa, pb) = (peta(a), peta(b));
    hitung(0.4, (!pa.is_empty() && !pb.is_empty()).then(|| pa.iter().map(|(k, x)| x.min(*pb.get(k).unwrap_or(&0.0))).sum()));
    let angka = |v: &Value, p: &[&str]| v.at(p).and_then(Value::as_f64);
    let dua = |p: &[&str]| Some((angka(a, p)?, angka(b, p)?));
    // Same pace within a factor of two scores at least half.
    let rasio = |x: Option<(f64, f64)>| x.map(|(x, y)| (1.0 - ((x + 50.0) / (y + 50.0)).log2().abs() / 2.0).max(0.0));
    let selisih = |x: Option<(f64, f64)>| x.map(|(x, y)| 1.0 - (x - y).abs() / 100.0);
    hitung(0.12, rasio(dua(&["waktu", "jeda_tengah_ms"])));
    hitung(0.08, rasio(dua(&["waktu", "jeda_p75_ms"])));
    hitung(0.05, selisih(dua(&["waktu", "jeda_berpikir_persen"])));
    hitung(0.08, selisih(dua(&["perencana", "patuh_retry_after_persen"])));
    hitung(0.05, selisih(dua(&["perencana", "mengulang_path_persen"])));
    hitung(0.05, rasio(dua(&["perencana", "baca_ke_pakai_ms"])));
    let sama = |p: &str| a.at(&["perencana", p]).and_then(Value::as_bool).zip(b.at(&["perencana", p]).and_then(Value::as_bool)).map(|(x, y)| (x == y) as u8 as f64);
    hitung(0.05, sama("memakai_kunci_umpan"));
    let himpunan = |p: &str| {
        let s = |v: &Value| -> HashSet<String> { v.get(p).and_then(Value::as_array).map(|x| x.iter().map(Value::text).collect()).unwrap_or_default() };
        let (x, y) = (s(a), s(b));
        (!x.is_empty() && !y.is_empty()).then(|| x.intersection(&y).count() as f64 / x.union(&y).count() as f64)
    };
    hitung(0.1, himpunan("tls"));
    hitung(0.03, himpunan("bahasa"));
    hitung(0.03, himpunan("aksara"));
    hitung(0.03, himpunan("klien"));
    if bobot == 0.0 { 0.0 } else { n / bobot }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ip: u8, uri: &str, tls: &str) -> Req {
        Req { ip: [203, 0, 113, ip].into(), method: "GET".into(), uri: uri.into(), session: None, ua: String::new(), sidik: ip as u64, credential: None, bahasa: "zh-CN,zh;q=0.9".into(), tls: Some(tls.into()) }
    }
    fn main(f: &mut Forensik, ip: u8, jalur: &[&str], jeda: Ms, mulai: Ms, tls: &str) {
        let s = [Subject::Sidik(ip as u64)];
        f.jerat(&s, None);
        for i in 0..24 {
            f.rekam(&s, &req(ip, jalur[i % jalur.len()], tls), Dijawab::Umpan, false, mulai + i as Ms * jeda + (i as Ms * 37) % 90);
        }
        f.detak(mulai + 60 * MIN);
    }

    const A: &[&str] = &["/api/admin/config", "/api/internal/export", "/api/users/5", "/api/admin/users"];
    const B: &[&str] = &["/.env", "/lacak?q=<script>", "/index", "/.git/config", "/login"];

    #[test]
    fn same_habits_match_across_addresses_and_others_do_not() {
        let mut f = Forensik::default();
        main(&mut f, 1, A, 500, MIN, "ja4-a");
        main(&mut f, 2, B, 4000, 100 * MIN, "ja4-b");
        // Same planner, other address, other TLS library, slightly other pace.
        main(&mut f, 3, A, 620, 200 * MIN, "ja4-c");
        assert_eq!(f.arsip[1].get("mirip_kasus"), None);
        assert_eq!(f.arsip[2].get("mirip_kasus").and_then(Value::as_i64), Some(1));
    }

    #[test]
    fn nothing_is_recorded_before_a_decoy_touch_and_no_address_is_kept() {
        let mut f = Forensik::default();
        f.rekam(&[Subject::Sidik(9)], &req(9, "/api/me", "x"), Dijawab::Lain, false, 0);
        assert!(f.terbuka.is_empty() && f.arsip.is_empty());
        main(&mut f, 77, A, 500, MIN, "x");
        let teks = f.arsip[0].to_string_compact();
        assert!(!teks.contains("203.0.113"), "{teks}");
        assert_eq!(f.arsip[0].get("jumlah_alamat").and_then(Value::as_i64), Some(1));
    }

    #[test]
    fn a_key_used_elsewhere_joins_the_same_case_and_survives_a_restart() {
        let mut f = Forensik::default();
        let (a, b) = (Subject::Sidik(1), Subject::Sidik(2));
        f.jerat(std::slice::from_ref(&a), None);
        f.rekam(std::slice::from_ref(&a), &req(1, "/api/admin/config", "x"), Dijawab::Umpan, false, 1000);
        f.jerat(std::slice::from_ref(&b), Some(&a));
        f.rekam(&[b], &req(2, "/api/x?kunci=k", "x"), Dijawab::Umpan, true, 9000);
        f.tutup_semua();
        assert_eq!(f.arsip.len(), 1);
        let v = &f.arsip[0];
        assert_eq!(v.at(&["perencana", "baca_ke_pakai_ms"]).and_then(Value::as_i64), Some(8000));
        assert_eq!(v.get("jumlah_alamat").and_then(Value::as_i64), Some(2));
        let mut g = Forensik::muat(&format!("rusak\n{}\n", v.to_string_compact()));
        g.jerat(&[Subject::Sidik(5)], None);
        assert!(g.terbuka.contains_key(&2));
    }

    #[test]
    fn script_and_retry_after_habits() {
        assert_eq!(aksara(&decode_lower("/q=%E4%BD%A0%E5%A5%BD")).into_iter().collect::<Vec<_>>(), ["han"]);
        let mut f = Forensik::default();
        let s = [Subject::Sidik(1)];
        f.jerat(&s, None);
        for t in [0, 11, 12] {
            f.rekam(&s, &req(1, "/api/a", "x"), Dijawab::Lambat(10), false, t * SEC);
        }
        f.tutup_semua();
        assert_eq!(f.arsip[0].at(&["perencana", "patuh_retry_after_persen"]).and_then(Value::as_i64), Some(50));
    }
}
