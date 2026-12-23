//! `khandaq bedah`: what a file really is, whatever its name says. It only reads:
//! nothing is run, unpacked or changed, because the file may be hostile.
//!
//! The features follow HexWalk. HexWalk is GPL and Khandaq is MIT: none of its code
//! is here, only the published signatures of each format.

use crate::json::Value;
use crate::mirip;
use std::path::Path;

struct Format {
    nama: &'static str,
    /// Can do something by itself when a server or a person opens it.
    jalan: bool,
    /// Where the signature sits, counted from the start of the file it belongs to.
    geser: usize,
    tanda: &'static [u8],
    cek: fn(&[u8]) -> bool,
}

const fn f(nama: &'static str, tanda: &'static [u8], cek: fn(&[u8]) -> bool) -> Format {
    Format { nama, jalan: false, geser: 0, tanda, cek }
}
const fn jalan(nama: &'static str, tanda: &'static [u8], cek: fn(&[u8]) -> bool) -> Format {
    Format { nama, jalan: true, geser: 0, tanda, cek }
}

fn ya(_: &[u8]) -> bool {
    true
}
fn le(b: &[u8], i: usize, n: usize) -> Option<usize> {
    Some(b.get(i..i + n)?.iter().rev().fold(0, |a, c| a << 8 | *c as usize))
}
fn be(b: &[u8], i: usize, n: usize) -> Option<usize> {
    Some(b.get(i..i + n)?.iter().fold(0, |a, c| a << 8 | *c as usize))
}
fn di(v: Option<usize>, r: std::ops::RangeInclusive<usize>) -> bool {
    v.is_some_and(|v| r.contains(&v))
}
fn cetak(c: &u8) -> bool {
    matches!(c, b'\t' | b' '..=b'~')
}
/// `<?=` and `<%@` turn up by chance in fonts, so what follows must read as code up
/// to its end.
fn kode(b: &[u8]) -> bool {
    let n = b[3..].iter().position(|c| matches!(c, b';' | b'>'));
    let isi = n.map_or(&[][..], |n| &b[3..3 + n]);
    isi.iter().all(|c| cetak(c) || matches!(c, b'\r' | b'\n')) && isi.iter().any(|c| matches!(c, b'$' | b'(' | b'`' | b'='))
}

/// Looked for at every position. Short signatures need a second look, or random
/// data would be full of them.
const FORMAT: &[Format] = &[
    jalan("program Linux (ELF)", b"\x7fELF", |b| di(le(b, 4, 1), 1..=2) && di(le(b, 5, 1), 1..=2) && le(b, 6, 1) == Some(1)),
    jalan("program Windows (PE)", b"MZ", |b| le(b, 0x3c, 4).and_then(|e| b.get(e..)).is_some_and(|b| b.starts_with(b"PE\0\0"))),
    jalan("program macOS (Mach-O)", b"\xcf\xfa\xed\xfe", |b| di(le(b, 12, 4), 1..=15)),
    jalan("program macOS (Mach-O)", b"\xce\xfa\xed\xfe", |b| di(le(b, 12, 4), 1..=15)),
    jalan("program macOS (Mach-O universal)", b"\xca\xfe\xba\xbe", |b| di(be(b, 4, 4), 1..=20)),
    jalan("kode Java (class)", b"\xca\xfe\xba\xbe", |b| di(be(b, 6, 2), 45..=99)),
    jalan("kode Android (DEX)", b"dex\n0", ya),
    jalan("kode WebAssembly", b"\0asm\x01\0\0\0", ya),
    jalan("kode PHP", b"<?php", ya),
    jalan("kode PHP", b"<?PHP", ya),
    jalan("kode PHP", b"<?=", kode),
    jalan("kode JSP atau ASP", b"<%@", kode),
    f("arsip ZIP (juga docx, xlsx, jar, apk)", b"PK\x03\x04", |b| di(le(b, 4, 1), 0..=63) && di(le(b, 8, 2), 0..=99) && di(le(b, 26, 2), 1..=4096)),
    f("arsip gzip", b"\x1f\x8b\x08", |b| di(le(b, 3, 1), 0..=31) && matches!(b.get(8), Some(0 | 2 | 4)) && matches!(b.get(9), Some(0..=13 | 255))),
    f("arsip bzip2", b"BZh", |b| b.get(4..10) == Some(b"1AY&SY")),
    f("arsip xz", b"\xfd7zXZ\0", ya),
    f("arsip zstd", b"\x28\xb5\x2f\xfd", |b| b.get(4).is_some_and(|c| c & 8 == 0)),
    f("arsip lz4", b"\x04\x22\x4d\x18", |b| b.get(4).is_some_and(|c| c >> 6 == 1)),
    f("arsip lzop", b"\x89LZO\0\r\n\x1a\n", ya),
    f("arsip 7-Zip", b"7z\xbc\xaf\x27\x1c", ya),
    f("arsip RAR", b"Rar!\x1a\x07", ya),
    f("arsip CAB", b"MSCF\0\0\0\0", ya),
    f("arsip cpio", b"07070", |b| matches!(b.get(5), Some(b'1' | b'2')) && b.get(6..14).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))),
    f("paket deb atau arsip ar", b"!<arch>\n", ya),
    f("paket RPM", b"\xed\xab\xee\xdb", |b| b.get(4) == Some(&3)),
    Format { nama: "arsip tar", jalan: false, geser: 257, tanda: b"ustar", cek: |b| b[0] != 0 },
    f("gambar PNG", b"\x89PNG\r\n\x1a\n", ya),
    // The length of the first segment must lead to a second one.
    f("gambar JPEG", b"\xff\xd8\xff", |b| be(b, 4, 2).is_some_and(|n| b.get(4 + n) == Some(&0xff))),
    f("gambar GIF", b"GIF8", |b| matches!(b.get(4..6), Some(b"7a" | b"9a"))),
    f("gambar WebP", b"RIFF", |b| b.get(8..12) == Some(b"WEBP")),
    f("suara WAV", b"RIFF", |b| b.get(8..12) == Some(b"WAVE")),
    Format { nama: "video MP4 atau gambar HEIC", jalan: false, geser: 4, tanda: b"ftyp", cek: |b| di(be(b, 0, 4), 12..=256) },
    f("dokumen PDF", b"%PDF-", ya),
    f("dokumen Office lama (OLE)", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ya),
    f("dokumen RTF", b"{\\rtf1", ya),
    f("database SQLite", b"SQLite format 3\0", ya),
    f("kunci atau sertifikat PEM", b"-----BEGIN ", ya),
    f("filesystem SquashFS", b"hsqs", |b| le(b, 28, 2) == Some(4)),
    f("filesystem CramFS", b"\x45\x3d\xcd\x28", |b| b.get(16..32) == Some(b"Compressed ROMFS")),
    f("filesystem ROMFS", b"-rom1fs-", ya),
    f("filesystem UBI", b"UBI#\x01", ya),
    f("kernel uImage", b"\x27\x05\x19\x56", |b| di(le(b, 28, 1), 0..=31) && di(le(b, 29, 1), 0..=31)),
    f("device tree (DTB)", b"\xd0\x0d\xfe\xed", |b| di(be(b, 20, 4), 1..=17)),
    f("tabel partisi GPT", b"EFI PART\0\0\x01\0", ya),
    f("image Android sparse", b"\x3a\xff\x26\xed\x01\0", ya),
];

/// Too short or too common to look for anywhere but at the start.
const FORMAT_AWAL: &[Format] = &[
    jalan("skrip", b"#!", |b| matches!(b.get(2), Some(b'/' | b' '))),
    f("gambar BMP", b"BM", |b| le(b, 6, 4) == Some(0) && di(le(b, 14, 4), 12..=124)),
    f("gambar ICO", b"\0\0\x01\0", |b| di(le(b, 4, 2), 1..=64) && b.get(9) == Some(&0)),
    f("gambar TIFF", b"II*\0", ya),
    f("gambar TIFF", b"MM\0*", ya),
    f("font WOFF", b"wOF", |b| matches!(b.get(3), Some(b'F' | b'2'))),
];

impl Format {
    fn cocok(&self, b: &[u8], i: usize) -> bool {
        b[i..].starts_with(self.tanda) && i >= self.geser && (self.cek)(&b[i - self.geser..])
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Isi {
    pub posisi: usize,
    pub nama: &'static str,
    jalan: bool,
    /// The same kind again and again, like the files in one ZIP, is one entry.
    pub kali: usize,
}

/// Everything recognised, in order. The first is the file itself when it is at 0.
pub fn isi(b: &[u8]) -> Vec<Isi> {
    let mut pertama = vec![Vec::new(); 256];
    FORMAT.iter().for_each(|f| pertama[f.tanda[0] as usize].push(f));
    let semua = |f: &Format, i: usize| Isi { posisi: i - f.geser, nama: f.nama, jalan: f.jalan, kali: 1 };
    let mut v: Vec<Isi> = FORMAT_AWAL.iter().filter(|f| f.cocok(b, 0)).map(|f| semua(f, 0)).collect();
    for (i, c) in b.iter().enumerate() {
        for f in pertama[*c as usize].iter().filter(|f| f.cocok(b, i)) {
            match v.last_mut() {
                Some(x) if x.nama == f.nama => x.kali += 1,
                _ => v.push(semua(f, i)),
            }
        }
    }
    v.sort_by_key(|x| x.posisi);
    v
}

fn jenis(b: &[u8], isi: &[Isi]) -> &'static str {
    match isi.first() {
        Some(x) if x.posisi == 0 => x.nama,
        _ if b.is_empty() => "kosong",
        _ if std::str::from_utf8(b).is_ok_and(|s| !s.contains(|c: char| c.is_control() && !"\t\r\n\x0c\x1b".contains(c))) => "teks",
        _ => "tidak dikenal",
    }
}

/// Names that people and servers take for harmless.
const TAMPILAN: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "ico", "tif", "tiff", "heic", "svg", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "mp3", "mp4", "wav", "woff", "woff2", "ttf",
];

/// Code or a program under the name of a picture, a document or the like.
pub fn menyamar(nama: &Path, b: &[u8]) -> Option<String> {
    let e = nama.extension()?.to_str()?.to_ascii_lowercase();
    let x = TAMPILAN.contains(&e.as_str()).then(|| isi(b))?.into_iter().find(|x| x.jalan)?;
    Some(if x.posisi == 0 { format!("bernama .{e}, padahal {}", x.nama) } else { format!("bernama .{e}, tapi ada {} di posisi {:#x}", x.nama, x.posisi) })
}

/// Bits per byte: text is around 4 to 5, compressed or encrypted data close to 8.
pub fn entropi(b: &[u8]) -> f64 {
    let mut n = [0usize; 256];
    b.iter().for_each(|c| n[*c as usize] += 1);
    n.iter().filter(|n| **n > 0).map(|n| *n as f64 / b.len() as f64).map(|p| -p * p.log2()).sum::<f64>().abs()
}

/// Readable pieces of six characters and up, in plain text and in UTF-16 as Windows has it.
pub fn teks(b: &[u8]) -> Vec<(usize, String)> {
    let mut v = Vec::new();
    for lebar in [1, 2] {
        let mut i = 0;
        while i < b.len() {
            let mut j = i;
            while b.get(j).is_some_and(cetak) && (lebar == 1 || b.get(j + 1) == Some(&0)) {
                j += lebar;
            }
            if (j - i) / lebar >= 6 {
                v.push((i, b[i..j].iter().step_by(lebar).map(|c| *c as char).collect()));
            }
            i = j.max(i + 1);
        }
    }
    v.sort_by_key(|x: &(usize, String)| x.0);
    v
}

pub const MAKS_CARI: usize = 1000;

/// The first positions of a text (any case; also as UTF-16 on Windows), or of bytes
/// when it is written as `hex:4d 5a ?? 00`.
pub fn cari(b: &[u8], pola: &str) -> Result<Vec<usize>, String> {
    let (pola, teks): (Vec<Vec<Option<u8>>>, bool) = match pola.strip_prefix("hex:") {
        Some(h) => {
            let h: Vec<char> = h.chars().filter(|c| !c.is_whitespace()).collect();
            let satu = |p: &[char]| match p {
                ['?', '?'] => Ok(None),
                [a, b] => Ok(Some((a.to_digit(16).ok_or(())? * 16 + b.to_digit(16).ok_or(())?) as u8)),
                _ => Err(()),
            };
            (vec![h.chunks(2).map(satu).collect::<Result<_, _>>().map_err(|_| "hex ditulis berpasangan, misalnya hex:4d 5a ?? 00")?], false)
        }
        None => {
            let u16 = pola.encode_utf16().flat_map(|c| c.to_le_bytes());
            (vec![pola.bytes().map(Some).collect(), u16.map(Some).collect()], true)
        }
    };
    if pola[0].iter().all(Option::is_none) {
        return Err("yang dicari masih kosong".into());
    }
    let sama = |a: u8, b: u8| a == b || teks && a.eq_ignore_ascii_case(&b);
    let ada = |i: &usize| pola.iter().any(|p| b[*i..].len() >= p.len() && p.iter().zip(&b[*i..]).all(|(p, c)| p.is_none_or(|p| sama(p, *c))));
    Ok((0..b.len()).filter(ada).take(MAKS_CARI).collect())
}

pub fn hex(b: &[u8], dari: usize, banyak: usize) -> String {
    let b = &b[dari.min(b.len())..b.len().min(dari.saturating_add(banyak))];
    let satu = |(i, l): (usize, &[u8])| {
        let h: String = l.iter().map(|c| format!("{c:02x} ")).collect();
        let t: String = l.iter().map(|c| if (b' '..=b'~').contains(c) { *c as char } else { '.' }).collect();
        format!("{:08x}  {h:<48} {t}\n", dari + i * 16)
    };
    b.chunks(16).enumerate().map(satu).collect()
}

/// (position, length) of every stretch that is not the same at the same place.
pub fn beda(a: &[u8], b: &[u8]) -> Vec<(usize, usize)> {
    let mut v: Vec<(usize, usize)> = Vec::new();
    for i in (0..a.len().max(b.len())).filter(|i| a.get(*i) != b.get(*i)) {
        match v.last_mut() {
            Some((p, n)) if *p + *n == i => *n += 1,
            _ => v.push((i, 1)),
        }
    }
    v
}

/// The blocks of 64 bytes that MD5, SHA-1 and SHA-256 all work on.
fn blok64(b: &[u8], panjang: [u8; 8], mut f: impl FnMut(&[u8])) {
    let utuh = b.chunks_exact(64);
    let mut ekor = utuh.remainder().to_vec();
    utuh.for_each(&mut f);
    ekor.push(0x80);
    ekor.resize((ekor.len() + 8).next_multiple_of(64) - 8, 0);
    ekor.extend(panjang);
    ekor.chunks_exact(64).for_each(f);
}

fn tulis_hex(h: &[u8]) -> String {
    h.iter().map(|c| format!("{c:02x}")).collect()
}

pub fn md5(b: &[u8]) -> String {
    const GESER: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    let k: Vec<u32> = (1..=64).map(|i| (f64::from(i).sin().abs() * 4294967296.0) as u32).collect();
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    blok64(b, (b.len() as u64 * 8).to_le_bytes(), |m| {
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let w = u32::from_le_bytes(m[g * 4..g * 4 + 4].try_into().expect("empat byte"));
            let n = a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(w).rotate_left(GESER[i / 16][i % 4]);
            (a, d, c, b) = (d, c, b, b.wrapping_add(n));
        }
        for (h, x) in h.iter_mut().zip([a, b, c, d]) {
            *h = h.wrapping_add(x);
        }
    });
    tulis_hex(&h.map(u32::to_le_bytes).concat())
}

pub fn sha1(b: &[u8]) -> String {
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    blok64(b, (b.len() as u64 * 8).to_be_bytes(), |m| {
        let mut w: Vec<u32> = m.chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().expect("empat byte"))).collect();
        for i in 16..80 {
            w.push((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1));
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, w) in w.into_iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let n = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, n);
        }
        for (h, x) in h.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(x);
        }
    });
    tulis_hex(&h.map(u32::to_be_bytes).concat())
}

pub fn sha256(b: &[u8]) -> String {
    // The constants are the first 32 bits after the point of the roots of the first primes.
    let prima = || (2u32..).filter(|n| (2..*n).all(|d| n % d != 0)).map(f64::from);
    let pecahan = |x: f64| (x.fract() * 4294967296.0) as u32;
    let k: Vec<u32> = prima().take(64).map(|p| pecahan(p.cbrt())).collect();
    let mut h: Vec<u32> = prima().take(8).map(|p| pecahan(p.sqrt())).collect();
    blok64(b, (b.len() as u64 * 8).to_be_bytes(), |m| {
        let mut w: Vec<u32> = m.chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().expect("empat byte"))).collect();
        for i in 16..64 {
            let (x, y) = (w[i - 15], w[i - 2]);
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w.push(w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1));
        }
        let mut v = h.clone();
        for i in 0..64 {
            let (a, e) = (v[0], v[4]);
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = v[7].wrapping_add(s1).wrapping_add((e & v[5]) ^ (!e & v[6])).wrapping_add(k[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
            v.rotate_right(1);
            v[4] = v[4].wrapping_add(t1);
            v[0] = t1.wrapping_add(t2);
        }
        for (h, x) in h.iter_mut().zip(v) {
            *h = h.wrapping_add(x);
        }
    });
    tulis_hex(&h.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>())
}

/// What the panel and `khandaq bedah` show. Texts past `MAKS_TEKS` are only counted.
pub fn laporan(nama: &Path, b: &[u8]) -> Value {
    const MAKS_TEKS: usize = 5000;
    let (isi, teks) = (isi(b), teks(b));
    // Smaller parts could not reach 8 bits however random they are.
    let bagian = b.len().div_ceil(256).max(1024);
    Value::obj()
        .with("ukuran", b.len() as i64)
        .with("jenis", jenis(b, &isi))
        .with("menyamar", menyamar(nama, b))
        .with("entropi", entropi(b))
        .with("besar_bagian", bagian as i64)
        .with("entropi_bagian", Value::Arr(b.chunks(bagian).map(|b| entropi(b).into()).collect()))
        .with("md5", md5(b))
        .with("sha1", sha1(b))
        .with("sha256", sha256(b))
        .with("ssdeep", mirip::hash(b))
        .with("isi", Value::Arr(isi.iter().map(|x| Value::obj().with("posisi", x.posisi as i64).with("nama", x.nama).with("kali", x.kali as i64)).collect()))
        .with("jumlah_teks", teks.len() as i64)
        .with("teks", Value::Arr(teks.into_iter().take(MAKS_TEKS).map(|(p, t)| Value::obj().with("posisi", p as i64).with("isi", t.chars().take(300).collect::<String>())).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Rng;

    /// The start of a JPEG whose first segment is two bytes long.
    const JPEG: &[u8] = b"\xff\xd8\xff\xe0\x00\x04JF\xff\xdb";

    #[test]
    fn hashes_match_the_published_values() {
        let panjang = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(md5(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1(panjang), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256(panjang), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    #[test]
    fn code_under_the_name_of_a_picture_is_found_and_real_pictures_pass() {
        let nama = |n: &str, b: &[u8]| menyamar(Path::new(n), b);
        let sisip = [JPEG, &[0xaa; 90], b"<?php system($_GET[0]);"].concat();
        assert_eq!(nama("a/foto.JPG", &sisip).unwrap(), "bernama .jpg, tapi ada kode PHP di posisi 0x64");
        assert_eq!(nama("a.png", b"\x7fELF\x02\x01\x01").unwrap(), "bernama .png, padahal program Linux (ELF)");
        assert!(nama("a.gif", b"GIF89a<?=`$_GET[0]`?>").is_some());
        assert!(nama("a.pdf", b"#!/bin/sh\nid").is_some());
        assert!(nama("a.jpg", b"\xff<%@ page import=\"java.io.*\" %>").is_some());
        // Bytes from the tables of three fonts that come with macOS.
        for b in [&b"6<?=<<>>0.01.)(0%\"\0"[..], b"?:?;?<?=?>???@?A", b"qH<?=2A;Y4AA<ALA>A?54:Y<"] {
            assert_eq!(nama("a.ttf", b), None);
        }
        assert_eq!(nama("foto.jpg", JPEG), None);
        for n in ["a.php", "a.txt", "php"] {
            assert_eq!(nama(n, b"<?php echo 1;"), None, "{n}");
        }
        // Random data, as in a compressed picture, must not look like code.
        let mut r = Rng(3);
        let acak: Vec<u8> = (0..4_000_000).map(|_| r.next() as u8).collect();
        assert_eq!(nama("a.jpg", &acak), None);
    }

    #[test]
    fn embedded_files_are_listed_once_and_nothing_makes_it_panic() {
        let zip = b"PK\x03\x04\x14\0\0\0\x08\0aaaabbbbccccdddd\x01\0\0\0n";
        let mut tar = vec![b'n'; 257];
        tar.extend(b"ustar\0");
        let b = [JPEG, zip, zip, &tar].concat();
        let v: Vec<_> = isi(&b).iter().map(|x| (x.posisi, x.nama, x.kali)).collect();
        assert_eq!(v, [(0, "gambar JPEG", 1), (10, "arsip ZIP (juga docx, xlsx, jar, apk)", 2), (72, "arsip tar", 1)]);
        assert_eq!((jenis(b"halo\n", &[]), jenis(b"", &[]), jenis(b"\x01\xff", &[])), ("teks", "kosong", "tidak dikenal"));
        // Every signature, cut off after every byte and followed by the worst values.
        for f in FORMAT.iter().chain(FORMAT_AWAL) {
            for n in 0..40 {
                for isian in [0, 0x31, 0xff] {
                    let mut b = vec![b'x'; f.geser];
                    b.extend(f.tanda);
                    b.extend(vec![isian; n]);
                    laporan(Path::new("a.jpg"), &b);
                    laporan(Path::new("a"), &b[..f.geser + n.min(f.tanda.len())]);
                }
            }
        }
    }

    #[test]
    fn text_bytes_and_differences_are_found_where_they_are() {
        let b = b"\0\0Kata Sandi\0\0R\0a\0h\0a\0s\0i\0a\0\xff\x4d\x5a\x90\0";
        assert_eq!(teks(b), [(2, "Kata Sandi".to_string()), (14, "Rahasia".to_string())]);
        assert_eq!(cari(b, "RAHASIA").unwrap(), [14]);
        assert_eq!(cari(b, "sandi").unwrap(), [7]);
        assert_eq!(cari(b, "hex:4D 5a ?? 00").unwrap(), [29]);
        assert_eq!(cari(b"aAa", "hex:61").unwrap(), [0, 2], "bytes are exact");
        for p in ["", "hex:", "hex:4", "hex:zz", "hex:?? ??", "hex:é1"] {
            assert!(cari(b, p).is_err(), "{p}");
        }
        assert_eq!(cari(&[0; 5000], "hex:00").unwrap().len(), MAKS_CARI);
        assert_eq!(beda(b"abcdef", b"aXXdeYzz"), [(1, 2), (5, 3)]);
        assert_eq!(beda(b"sama", b"sama"), []);
        assert_eq!(hex(b"MZ\0ABCDEFGHIJKLMNOP", 1, 17), "00000001  5a 00 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e  Z.ABCDEFGHIJKLMN\n00000011  4f                                               O\n");
        assert_eq!((hex(b"ab", 9, 4), hex(b"ab", 0, usize::MAX).lines().count()), (String::new(), 1));
        assert_eq!((entropi(b""), entropi(b"aaaa"), entropi(b"abab")), (0.0, 0.0, 1.0));
    }
}
