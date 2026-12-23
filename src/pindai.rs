//! `khandaq pindai`: finds leaked secrets, source maps and disguised files in a build
//! folder or a source tree. Findings are masked; the secret itself is never printed.

use crate::bedah;
use crate::detect::b64url;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub struct Temuan {
    pub file: PathBuf,
    pub baris: usize,
    pub jenis: &'static str,
    pub contoh: String,
}

/// (prefix, minimum characters after it, name)
const AWALAN: &[(&str, usize, &str)] = &[
    ("AKIA", 16, "kunci AWS"),
    ("ghp_", 30, "token GitHub"),
    ("github_pat_", 30, "token GitHub"),
    ("glpat-", 18, "token GitLab"),
    ("sk-ant-", 20, "kunci Anthropic"),
    ("sk_live_", 16, "kunci Stripe"),
    ("sb_secret_", 16, "kunci rahasia Supabase"),
    ("xoxb-", 20, "token Slack"),
    ("AIza", 30, "kunci Google"),
    ("SG.", 30, "kunci SendGrid"),
];

fn samar(s: &str) -> String {
    format!("{}... ({} karakter)", s.chars().take(6).collect::<String>(), s.chars().count())
}

fn token(s: &str) -> &str {
    &s[..s.find(|c: char| !(c.is_ascii_alphanumeric() || "_-.".contains(c))).unwrap_or(s.len())]
}

pub fn baris(s: &str) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    for (a, min, nama) in AWALAN {
        for (i, _) in s.match_indices(a) {
            let sebelum = s[..i].chars().next_back();
            let t = token(&s[i..]);
            if t.len() >= a.len() + min && !sebelum.is_some_and(|c| c.is_ascii_alphanumeric()) {
                v.push((*nama, samar(t)));
            }
        }
    }
    if s.contains("-----BEGIN") && s.contains("PRIVATE KEY-----") {
        v.push(("kunci privat", String::new()));
    }
    for skema in ["postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://"] {
        for (i, _) in s.match_indices(skema) {
            let sisa = &s[i + skema.len()..];
            let sisa = &sisa[..sisa.find(['"', '\'', '`', ' ', '/', '<']).unwrap_or(sisa.len())];
            let sandi = sisa.rsplit_once('@').and_then(|(u, _)| u.split_once(':')).map(|x| x.1).unwrap_or("");
            if !sandi.is_empty() && !sandi.contains(['$', '{']) && !matches!(sandi, "password" | "postgres" | "PASSWORD") {
                v.push(("sandi database di URL", samar(sandi)));
            }
        }
    }
    // A Supabase service_role key looks like any JWT; only its payload tells.
    for (i, _) in s.match_indices("eyJ") {
        let t = token(&s[i..]);
        let isi = t.split('.').nth(1).and_then(b64url).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
        if isi.contains("service_role") {
            v.push(("kunci service_role Supabase", samar(t)));
        }
    }
    v
}

const LEWATI: &[&str] = &["node_modules", ".git", "target"];
/// shortcut: files over 20 MB are skipped and counted; stream them if a build ever ships one.
pub const MAX: u64 = 20_000_000;

/// Hands over every file below a folder, or the one file. Links are not followed.
/// (files read, files skipped)
pub fn jelajah(akar: &Path, lewati: &[&str], mut f: impl FnMut(PathBuf, Vec<u8>)) -> std::io::Result<(usize, usize)> {
    if akar.is_file() {
        f(akar.to_path_buf(), std::fs::read(akar)?);
        return Ok((1, 0));
    }
    let (mut n, mut lewat) = (0, 0);
    let mut antre = vec![akar.to_path_buf()];
    while let Some(d) = antre.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let t = e.file_type()?;
            let p = e.path();
            if t.is_dir() && !lewati.contains(&e.file_name().to_string_lossy().as_ref()) {
                antre.push(p);
            } else if t.is_file() {
                if e.metadata()?.len() > MAX {
                    lewat += 1;
                    continue;
                }
                let Ok(b) = std::fs::read(&p) else {
                    lewat += 1;
                    continue;
                };
                n += 1;
                f(p, b);
            }
        }
    }
    Ok((n, lewat))
}

/// (findings, files read, files skipped)
pub fn folder(akar: &Path) -> std::io::Result<(Vec<Temuan>, usize, usize)> {
    let mut v = Vec::new();
    let (n, lewat) = jelajah(akar, LEWATI, |p, b| {
        let nama = p.to_string_lossy().to_string();
        if nama.ends_with(".js.map") || nama.ends_with(".css.map") {
            v.push(Temuan { file: p.clone(), baris: 0, jenis: "source map ikut terpasang", contoh: String::new() });
        }
        if let Some(contoh) = bedah::menyamar(&p, &b) {
            v.push(Temuan { file: p.clone(), baris: 0, jenis: "file menyamar", contoh });
        }
        for (i, l) in String::from_utf8_lossy(&b).lines().enumerate() {
            v.extend(baris(l).into_iter().map(|(jenis, contoh)| Temuan { file: p.clone(), baris: i + 1, jenis, contoh }));
        }
    })?;
    v.sort_by(|a, b| (&a.file, a.baris).cmp(&(&b.file, b.baris)));
    Ok((v, n, lewat))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_masks_and_leaves_ordinary_text() {
        // Built at run time so that this file holds no key-shaped text.
        let kunci = format!("{}{}", "ghp_", "a1B2c3D4".repeat(5));
        let v = baris(&format!("const t = \"{kunci}\";"));
        assert_eq!(v.len(), 1);
        assert!(!v[0].1.contains(&kunci));
        assert_eq!(baris("postgres://app:rahasia9@db:5432/x")[0].0, "sandi database di URL");
        // {"role":"service_role"} and {"role":"anon"}
        assert_eq!(baris("k='eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.abc'").len(), 1);
        assert!(baris("k='eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.abc'").is_empty());
        for s in ["postgres://${USER}:${PASS}@db/x", "postgres://localhost/x", "ghp_pendek", "MAKIAVELLI1234567890123", "é ghp_é"] {
            assert!(baris(s).is_empty(), "{s}");
        }
    }

    #[test]
    fn walks_a_folder() {
        let d = std::env::temp_dir().join(format!("khandaq-pindai-{}", std::process::id()));
        std::fs::create_dir_all(d.join("node_modules")).unwrap();
        std::fs::write(d.join("a.js.map"), "{}").unwrap();
        std::fs::write(d.join("node_modules/b.js.map"), "{}").unwrap();
        std::fs::write(d.join("foto.jpg"), "<?php echo 1;").unwrap();
        let (v, n, _) = folder(&d).unwrap();
        assert_eq!((v.len(), n), (2, 2));
        assert_eq!(v[1].jenis, "file menyamar");
        std::fs::remove_dir_all(d).unwrap();
    }
}
