use khandaq::detect::Aturan;
use khandaq::forensik::{kemiripan, MIRIP};
use khandaq::json::{self, Value};
use khandaq::{gate, mitre, pindai, sim};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const BANTUAN: &str = "Khandaq: AI-driven autonomous cyber-defense framework designed to automate defensive security

  khandaq jalan <khandaq.json>        jalankan gerbang dan pembaca log
  khandaq pindai <folder>             cari rahasia bocor dan source map
  khandaq rawat <rawat.json>          cari paket usang, perbarui, uji, lalu gabung atau ajukan
  khandaq uji                         sparring di memori, hasilnya dalam markdown
  khandaq latih [--simpan <state>]    setel ambang dari serangan yang lolos
  khandaq mitre                       tabel D3FEND dan Engage
  khandaq status <state>              mode dan tindakan yang aktif
  khandaq forensik <state>            sidik perilaku penyerang yang terpancing
  khandaq mati|nyala <state>          tombol darurat: lepas semua tindakan, atau pasang lagi
  khandaq batal <state> <id|semua>    batalkan tindakan dan anggap itu wajar";

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let r = match a.as_slice() {
        ["jalan", f] => gate::Konfig::baca(Path::new(f)).and_then(gate::jalan),
        ["pindai", d] => return pindai_folder(d),
        ["rawat", f] => khandaq::rawat::Konfig::baca(Path::new(f)).and_then(khandaq::rawat::jalan),
        ["uji"] => {
            uji();
            Ok(())
        }
        ["latih"] => latih(None),
        ["latih", "--simpan", d] => latih(Some(Path::new(d))),
        ["mitre"] => {
            println!("{}", mitre::tabel());
            Ok(())
        }
        ["status", d] => std::fs::read_to_string(Path::new(d).join("status.json")).map(|s| println!("{s}")).map_err(|e| format!("{d}/status.json: {e}")),
        ["forensik", d] => std::fs::read_to_string(Path::new(d).join("forensik.jsonl")).map(|s| print!("{s}")).map_err(|e| format!("{d}/forensik.jsonl: {e}")),
        ["mati", d] => tulis_tanda(d, "MATI"),
        ["nyala", d] => match std::fs::remove_file(Path::new(d).join("MATI")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
        ["batal", d, id] if *id == "semua" || id.parse::<u64>().is_ok() => std::fs::create_dir_all(Path::new(d).join("batal")).map_err(|e| e.to_string()).and_then(|_| tulis_tanda(d, &format!("batal/{id}"))),
        _ => Err(BANTUAN.into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The running service looks for these files every second.
fn tulis_tanda(d: &str, n: &str) -> Result<(), String> {
    let d = Path::new(d);
    if !d.join("status.json").exists() {
        return Err(format!("{} bukan folder state Khandaq", d.display()));
    }
    std::fs::write(d.join(n), "").map_err(|e| e.to_string())
}

fn pindai_folder(d: &str) -> ExitCode {
    match pindai::folder(&PathBuf::from(d)) {
        Err(e) => {
            eprintln!("{d}: {e}");
            ExitCode::FAILURE
        }
        Ok((v, n, lewat)) => {
            for t in &v {
                println!("{}:{}  {}  {}", t.file.display(), t.baris, t.jenis, t.contoh);
            }
            println!("{} temuan dari {n} file, {lewat} file dilewati", v.len());
            if v.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) }
        }
    }
}

fn latih(simpan: Option<&Path>) -> Result<(), String> {
    let awal = match simpan {
        Some(d) => std::fs::read_to_string(d.join("aturan.json")).ok().and_then(|s| json::parse(&s).ok()).map(|v| Aturan::from_json(&v)).unwrap_or_default(),
        None => Aturan::default(),
    };
    let (baru, catatan) = sim::latih(&awal, 1..3);
    for c in catatan.iter().filter(|c| c.get("dipakai").and_then(Value::as_bool) == Some(true)) {
        println!("{}", c.to_string_compact());
    }
    // Judged on days the tuner has not seen.
    let (a, b) = (sim::biaya(&awal, 101..104), sim::biaya(&baru, 101..104));
    println!("hari yang belum pernah dilihat: gangguan {} -> {}, skor serangan {:.0} -> {:.0}", a.0, b.0, a.1, b.1);
    if b.0 > a.0 || b.1 >= a.1 {
        println!("tidak lebih baik, ambang lama dipertahankan");
        return Ok(());
    }
    println!("{}", baru.to_json().to_string_pretty());
    if let Some(d) = simpan {
        std::fs::write(d.join("aturan.json"), baru.to_json().to_string_pretty()).map_err(|e| e.to_string())?;
        println!("tersimpan, berlaku setelah Khandaq dinyalakan ulang");
    }
    Ok(())
}

fn uji() {
    let a = Aturan::default();
    const HARI: std::ops::Range<u64> = 1..6;
    let hasil: Vec<Vec<[sim::Hasil; 3]>> = std::thread::scope(|t| {
        let h: Vec<_> = sim::PENYERANG
            .iter()
            .map(|p| {
                let a = &a;
                t.spawn(move || HARI.map(|s| [sim::jalankan(Some(p), a, s, false), sim::jalankan(Some(p), a, s, true), sim::dunia(Some(p), a, s, false, &Value::Null).0]).collect())
            })
            .collect();
        h.into_iter().map(|h| h.join().expect("simulasi")).collect()
    });
    let rentang = |v: Vec<usize>| {
        let (a, b) = (v.iter().min().copied().unwrap_or(0), v.iter().max().copied().unwrap_or(0));
        if a == b { a.to_string() } else { format!("{a}-{b}") }
    };
    println!("| Penyerang simulasi | Cara | Ditahan | Request sebelum ditahan | Data bocor tanpa Khandaq | Data bocor dengan Khandaq | Bukti utama |\n|---|---|---|---|---|---|---|");
    for (p, h) in sim::PENYERANG.iter().zip(&hasil) {
        let kena = h.iter().filter(|x| x[0].ditahan).count();
        let bukti = h[0][0].alasan.split([',', '(']).next().unwrap_or("").trim().to_string();
        println!("| {} | {} | {kena} dari {} hari | {} | {} | {} | {} |", p.nama, p.ket, h.len(), if kena == 0 { "-".into() } else { rentang(h.iter().map(|x| x[0].request_sampai_tahan).collect()) }, rentang(h.iter().map(|x| x[1].bocor).collect()), rentang(h.iter().map(|x| x[0].bocor).collect()), bukti);
    }
    for (i, n) in [(0, "Sesudah satu jam belajar"), (2, "Tanpa masa belajar")] {
        let s = |f: fn(&sim::Hasil) -> usize| hasil.iter().flatten().map(|x| f(&x[i])).sum::<usize>();
        let k: std::collections::BTreeSet<_> = hasil.iter().flatten().flat_map(|x| x[i].korban.iter().copied()).collect();
        println!("\n{n}: {} request pengguna wajar, {} ditolak, {} diperlambat. Kena: {}", s(|h| h.biasa), s(|h| h.biasa_ditolak), s(|h| h.biasa_lambat), if k.is_empty() { "tidak ada".into() } else { k.into_iter().collect::<Vec<_>>().join(", ") });
    }
    // Forensics: do two visits by the same planner match, and different ones not?
    let kasus: Vec<(usize, &Value)> = hasil.iter().enumerate().flat_map(|(i, h)| h.iter().flat_map(move |x| x[0].kasus.iter().map(move |k| (i, k)))).collect();
    // The ARTEX-shaped ones share one planner and differ in speed and addresses.
    let rumpun = |i: usize| match sim::PENYERANG[i].nama {
        "pemindai-klasik" | "orang-iseng" => i,
        _ => usize::MAX,
    };
    let mut n = [[0usize; 2]; 3];
    for (i, a) in kasus.iter().enumerate() {
        for b in &kasus[i + 1..] {
            n[if a.0 == b.0 { 1 } else if rumpun(a.0) == rumpun(b.0) { 2 } else { 0 }][(kemiripan(a.1, b.1) >= MIRIP) as usize] += 1;
        }
    }
    println!("\nForensik: {} kasus terekam. Pasangan dari penyerang yang sama: {} dari {} dikenali mirip. Perencana sama tapi kecepatan atau jumlah alamat beda: {} dari {}. Perencana berbeda: {} dari {} salah dianggap mirip.", kasus.len(), n[1][1], n[1][0] + n[1][1], n[2][1], n[2][0] + n[2][1], n[0][1], n[0][0] + n[0][1]);
}
