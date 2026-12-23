//! `khandaq mirip`: fuzzy hashes in the ssdeep format. Files that share long runs
//! of bytes get hashes that look alike, so a changed copy of a known file is found.
//!
//! Written from Kornblum's paper (Digital Investigation 3S, 2006) and the published
//! file format. ssdeep itself is GPL and Khandaq is MIT: none of its code is here.

use std::path::Path;

/// First line of a list, as ssdeep writes and expects it.
pub const KEPALA: &str = "ssdeep,1.1--blocksize:hash:hash,filename";
const JENDELA: usize = 7;
const PANJANG: usize = 64;
const BLOK_MIN: u32 = 3;
const AWAL: u32 = 0x2802_1967;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A sum over the last seven bytes only, so the same content cuts in the same places.
#[derive(Default)]
struct Gulir {
    jendela: [u8; JENDELA],
    n: usize,
    jumlah: u32,
    berbobot: u32,
    geser: u32,
}

impl Gulir {
    fn tambah(&mut self, c: u8) -> u32 {
        let lama = std::mem::replace(&mut self.jendela[self.n], c);
        self.n = (self.n + 1) % JENDELA;
        self.berbobot = self.berbobot.wrapping_sub(self.jumlah).wrapping_add(JENDELA as u32 * c as u32);
        self.jumlah = self.jumlah + c as u32 - lama as u32;
        self.geser = (self.geser << 5) ^ c as u32;
        self.nilai()
    }
    fn nilai(&self) -> u32 {
        self.jumlah.wrapping_add(self.berbobot).wrapping_add(self.geser)
    }
}

/// One character per piece. The last place collects everything that is left.
struct Potongan {
    isi: String,
    h: u32,
    maks: usize,
    ujung: Option<char>,
}

impl Potongan {
    fn new(maks: usize) -> Potongan {
        Potongan { isi: String::new(), h: AWAL, maks, ujung: None }
    }
    fn huruf(&self) -> char {
        B64[self.h as usize % 64] as char
    }
    fn potong(&mut self) {
        if self.isi.len() < self.maks - 1 {
            self.isi.push(self.huruf());
            self.h = AWAL;
        } else {
            self.ujung = Some(self.huruf());
        }
    }
    fn selesai(mut self, sisa: bool) -> String {
        self.isi.extend(if sisa { Some(self.huruf()) } else { self.ujung });
        self.isi
    }
}

pub fn hash(b: &[u8]) -> String {
    let mut blok = BLOK_MIN;
    while blok as usize * PANJANG < b.len() {
        blok *= 2;
    }
    loop {
        let (mut g, mut satu, mut dua) = (Gulir::default(), Potongan::new(PANJANG), Potongan::new(PANJANG / 2));
        for &c in b {
            let r = g.tambah(c);
            for p in [&mut satu, &mut dua] {
                p.h = p.h.wrapping_mul(0x0100_0193) ^ c as u32;
            }
            if r % blok == blok - 1 {
                satu.potong();
                if r % (blok * 2) == blok * 2 - 1 {
                    dua.potong();
                }
            }
        }
        // Too few pieces say little: cut finer.
        if blok == BLOK_MIN || satu.isi.len() >= PANJANG / 2 {
            let sisa = g.nilai() != 0;
            return format!("{blok}:{}:{}", satu.selesai(sisa), dua.selesai(sisa));
        }
        blok /= 2;
    }
}

/// Block size and both halves, with runs of one character cut to three: long runs
/// carry almost no information and would make unrelated files look alike.
fn urai(s: &str) -> Option<(u64, Vec<u8>, Vec<u8>)> {
    let (blok, sisa) = s.split_once(':')?;
    let (a, b) = sisa.split_once(':')?;
    let ringkas = |s: &str| {
        let sah = s.len() <= PANJANG && s.bytes().all(|c| B64.contains(&c));
        let mut v: Vec<u8> = Vec::new();
        for c in s.bytes() {
            if !v.ends_with(&[c; 3]) {
                v.push(c);
            }
        }
        sah.then_some(v)
    };
    let blok = blok.parse::<u32>().ok().filter(|b| *b >= BLOK_MIN)?;
    Some((blok as u64, ringkas(a)?, ringkas(b)?))
}

/// 0 (nothing in common) to 100 (the same). None: not a hash in this format.
pub fn banding(a: &str, b: &str) -> Option<u32> {
    let ((ba, a1, a2), (bb, b1, b2)) = (urai(a)?, urai(b)?);
    Some(if ba == bb && a1 == b1 && a2 == b2 {
        100
    } else if ba == bb {
        nilai(&a1, &b1, ba).max(nilai(&a2, &b2, ba * 2))
    } else if ba * 2 == bb {
        nilai(&a2, &b1, bb)
    } else if bb * 2 == ba {
        nilai(&a1, &b2, ba)
    } else {
        0
    })
}

fn nilai(a: &[u8], b: &[u8], blok: u64) -> u32 {
    // Seven in a row in common, or the likeness is chance.
    if !a.windows(JENDELA).any(|x| b.windows(JENDELA).any(|y| x == y)) {
        return 0;
    }
    // Steps to turn one into the other by adding and removing characters.
    let mut baris = vec![0usize; b.len() + 1];
    for x in a {
        let mut pojok = 0;
        for (i, y) in b.iter().enumerate() {
            let atas = baris[i + 1];
            baris[i + 1] = if x == y { pojok + 1 } else { atas.max(baris[i]) };
            pojok = atas;
        }
    }
    let langkah = a.len() + b.len() - 2 * baris[b.len()];
    let skor = 100 - (langkah * PANJANG / (a.len() + b.len()) * 100 / PANJANG) as u64;
    // Small blocks come from small files, where a match proves less.
    let batas = if blok >= 45 { 100 } else { blok / BLOK_MIN as u64 * a.len().min(b.len()) as u64 };
    skor.min(batas) as u32
}

pub fn baris(hash: &str, nama: &str) -> String {
    format!("{hash},\"{}\"", nama.replace('"', "\\\""))
}

/// Hashes and names from a list by `khandaq mirip` or by ssdeep.
pub fn daftar(f: &Path) -> Result<Vec<(String, String)>, String> {
    let t = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
    let mut l = t.lines();
    if l.next().map(str::trim_end) != Some(KEPALA) {
        return Err(format!("{}: baris pertama harus {KEPALA}", f.display()));
    }
    // A line that cannot be read would be a known file that is never found.
    l.enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            let (h, nama) = l.trim_end().split_once(',').unwrap_or((l.trim_end(), ""));
            urai(h).ok_or_else(|| format!("{}:{}: bukan hash ssdeep", f.display(), i + 2))?;
            let nama = nama.strip_prefix('"').and_then(|n| n.strip_suffix('"')).unwrap_or(nama).replace("\\\"", "\"");
            Ok((h.to_string(), nama))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Rng;

    #[test]
    fn hashes_are_those_of_ssdeep() {
        // From Debian's own test of ssdeep, and from running ssdeep 2.14.1.
        assert_eq!(hash(b"'Talk is cheap. Show me the code.' - Linus Torvalds\n"), "3:XJCGSEVLtFc2DLPS/vn:XJCGlA0L6nn");
        let rumus: Vec<u8> = (0..100_000u64).map(|i| (i * i * i / 1000) as u8).collect();
        assert_eq!(hash(&rumus), "3072:PfUUQm8Hno95kuIAa7NqXTIo/yo2hg4VyrrF9PKYKpSVR9VR:UpHnovkuIAmAjIw2tUrrFYYZv9r");
        assert_eq!(hash(b""), "3::");
    }

    #[test]
    fn a_changed_copy_is_found_and_a_stranger_is_not() {
        let mut r = Rng(7);
        let mut acak = |n: usize| (0..n).map(|_| r.next() as u8).collect::<Vec<u8>>();
        let (asli, asing, sisipan) = (acak(50_000), acak(50_000), acak(300));
        let mut ubah = asli.clone();
        ubah.splice(20_000..20_000, sisipan);
        let h = hash(&asli);
        assert_eq!(banding(&h, &h), Some(100));
        assert!((80..100).contains(&banding(&h, &hash(&ubah)).unwrap()));
        assert_eq!(banding(&h, &hash(&asing)), Some(0));
        for s in ["", "3:abc", "x:a:b", "0:a:b", "3:a b:c", "-3:a:b", &format!("3:{}:a", "a".repeat(65))] {
            assert_eq!(banding(&h, s), None, "{s}");
        }
    }

    #[test]
    fn a_list_reads_back_and_a_broken_one_is_refused() {
        let f = std::env::temp_dir().join(format!("khandaq-mirip-{}", std::process::id()));
        std::fs::write(&f, format!("{KEPALA}\n{}\n\n", baris("3:abc:de", "a \"b\", c.php"))).unwrap();
        assert_eq!(daftar(&f).unwrap(), [("3:abc:de".to_string(), "a \"b\", c.php".to_string())]);
        for t in ["3:abc:de,\"x\"\n".to_string(), format!("{KEPALA}\nsampah\n")] {
            std::fs::write(&f, t).unwrap();
            assert!(daftar(&f).is_err());
        }
        std::fs::remove_file(f).unwrap();
    }
}
