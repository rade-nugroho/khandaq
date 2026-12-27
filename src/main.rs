use khandaq::detect::Aturan;
use khandaq::forensik::{kemiripan, MIRIP};
use khandaq::json::{self, Value};
use khandaq::{bedah, gate, mirip, mitre, panel, pindai, sim, tahan};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const BANTUAN: &str = "Khandaq: AI-driven autonomous cyber-defense framework designed to automate defensive security

  khandaq jalan <khandaq.json>        jalankan gerbang dan pembaca log
  khandaq pindai <folder>             cari rahasia bocor, source map, dan file yang menyamar
  khandaq bedah <file>                jenis asli, isi tersembunyi, entropi, dan hash sebuah file
  khandaq bedah <file> teks           semua teks yang terbaca di dalamnya
  khandaq bedah <file> hex <posisi>   byte mulai dari posisi itu
  khandaq bedah <file> cari <pola>    cari teks, atau byte seperti \"hex:4d 5a ?? 00\"
  khandaq bedah <file> beda <file>    di mana dua file berbeda, dan seberapa mirip
  khandaq mirip <file|folder>         hash kemiripan, formatnya sama dengan ssdeep
  khandaq mirip <file|folder> <daftar>  cari yang mirip dengan file di daftar itu
  khandaq rawat <rawat.json>          cari paket usang, perbarui, uji, lalu gabung atau ajukan
  khandaq uji                         sparring di memori, hasilnya dalam markdown
  khandaq latih [--simpan <state>]    setel ambang dari serangan yang lolos
  khandaq mitre                       tabel D3FEND dan Engage
  khandaq status <state>              mode dan tindakan yang aktif
  khandaq forensik <state>            sidik perilaku penyerang yang terpancing
  khandaq mati|nyala <state>          tombol darurat: lepas semua tindakan, atau pasang lagi
  khandaq batal <state> <id|semua>    batalkan tindakan dan anggap itu wajar
  khandaq panel <state>               halaman web untuk operator, hanya di komputer ini";

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let r = match a.as_slice() {
        ["jalan", f] => gate::Konfig::baca(Path::new(f)).and_then(gate::jalan),
        ["pindai", d] => return pindai_folder(d),
        ["bedah", f, apa @ ..] => bedah_file(Path::new(f), apa).map(tulis),
        ["mirip", d] => sidik(d).map(tulis),
        ["mirip", d, daftar] => return cari_mirip(d, daftar),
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
        ["mati", d] => tahan::matikan(Path::new(d)),
        ["nyala", d] => tahan::nyalakan(Path::new(d)),
        ["batal", d, id] => tahan::minta_batal(Path::new(d), id),
        ["panel", d] => panel::jalan(Path::new(d)),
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

/// For output that is often piped into `head`, which closes the pipe early.
fn tulis(s: String) {
    let _ = std::io::Write::write_all(&mut std::io::stdout(), s.as_bytes());
}

/// shortcut: the whole file is held in memory, so there is a limit; read it in parts
/// if disk images must fit.
fn baca(f: &Path) -> Result<Vec<u8>, String> {
    const MAKS: u64 = 512 << 20;
    let m = std::fs::metadata(f).map_err(|e| format!("{}: {e}", f.display()))?;
    if !m.is_file() || m.len() > MAKS {
        return Err(format!("{}: harus satu file, paling besar 512 MB", f.display()));
    }
    std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))
}

fn bedah_file(f: &Path, apa: &[&str]) -> Result<String, String> {
    let b = baca(f)?;
    let posisi = |s: &str| match s.strip_prefix("0x") {
        Some(h) => usize::from_str_radix(h, 16),
        None => s.parse(),
    };
    Ok(match apa {
        [] => {
            let v = bedah::laporan(f, &b);
            let mut s = format!("{}\n", f.display());
            for (k, isi) in [("jenis", v.str_or("jenis", "").to_string()), ("ukuran", format!("{} byte", b.len())), ("entropi", format!("{:.2} dari 8", bedah::entropi(&b)))] {
                s += &format!("  {k:<9} {isi}\n");
            }
            for k in ["md5", "sha1", "sha256", "ssdeep"] {
                s += &format!("  {k:<9} {}\n", v.str_or(k, ""));
            }
            if let Some(m) = v.get("menyamar").and_then(Value::as_str) {
                s += &format!("\nPERHATIAN: {m}\n");
            }
            s += "\nDikenali di dalamnya:\n";
            let isi = bedah::isi(&b);
            for x in &isi {
                s += &format!("  {:#010x}  {}{}\n", x.posisi, x.nama, if x.kali > 1 { format!(", {} kali", x.kali) } else { String::new() });
            }
            if isi.is_empty() {
                s += "  tidak ada\n";
            }
            s
        }
        ["teks"] => bedah::teks(&b).iter().map(|(p, t)| format!("{p:#010x}  {t}\n")).collect(),
        ["hex", p] => bedah::hex(&b, posisi(p).map_err(|_| format!("{p}: posisi ditulis seperti 512 atau 0x200"))?, 512),
        ["cari", pola] => {
            let v = bedah::cari(&b, pola)?;
            let s: String = v.iter().map(|p| bedah::hex(&b, *p, 16)).collect();
            format!("{s}{} tempat{}\n", v.len(), if v.len() == bedah::MAKS_CARI { " pertama" } else { "" })
        }
        ["beda", g] => {
            const TAMPIL: usize = 100;
            let lain = baca(Path::new(g))?;
            let v = bedah::beda(&b, &lain);
            let s: String = v.iter().take(TAMPIL).map(|(p, n)| format!("  {p:#010x}  {n} byte\n")).collect();
            let sisa = if v.len() > TAMPIL { format!("  dan {} tempat lain\n", v.len() - TAMPIL) } else { String::new() };
            let mirip = mirip::banding(&mirip::hash(&b), &mirip::hash(&lain)).unwrap_or(0);
            format!("Mirip {mirip} dari 100. Berbeda di {} tempat, {} byte.\n{s}{sisa}", v.len(), v.iter().map(|x| x.1).sum::<usize>())
        }
        _ => return Err(BANTUAN.into()),
    })
}

/// Unlike `pindai`, this walks everything: a bad file may well sit in node_modules.
fn hash_semua(d: &str) -> Result<Vec<(String, String)>, String> {
    let mut v = Vec::new();
    let (_, lewat) = pindai::jelajah(Path::new(d), &[], |p, b| v.push((mirip::hash(&b), p.display().to_string()))).map_err(|e| format!("{d}: {e}"))?;
    if lewat > 0 {
        eprintln!("{lewat} file dilewati: tidak bisa dibaca, atau lebih dari 20 MB");
    }
    v.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(v)
}

fn sidik(d: &str) -> Result<String, String> {
    Ok(format!("{}\n{}", mirip::KEPALA, hash_semua(d)?.iter().map(|(h, n)| mirip::baris(h, n) + "\n").collect::<String>()))
}

fn cari_mirip(d: &str, daftar: &str) -> ExitCode {
    let (kenal, semua) = match mirip::daftar(Path::new(daftar)).and_then(|k| Ok((k, hash_semua(d)?))) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let mut n = 0;
    for (h, nama) in &semua {
        if let Some((skor, k)) = kenal.iter().filter_map(|(k, nama)| Some((mirip::banding(h, k)?, nama))).filter(|x| x.0 > 0).max_by_key(|x| x.0) {
            println!("{nama}  mirip {k} ({skor} dari 100)");
            n += 1;
        }
    }
    println!("{n} dari {} file mirip dengan yang ada di daftar", semua.len());
    if n == 0 { ExitCode::SUCCESS } else { ExitCode::from(2) }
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
    for (p, h) in sim::PENYERANG.iter().zip(&hasil).filter(|x| x.0.cek_kontrol) {
        println!("\nUmpan dikenali {} lewat path karangan: {} dari {} hari.", p.nama, h.iter().filter(|x| x[0].umpan_ketahuan).count(), h.len());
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
