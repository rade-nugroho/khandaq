//! Penipu: decoys (MITRE Engage, see `mitre.rs`). ARTEX drops a route it believes is a trap when the route was
//! seen only in unrendered HTML *and* the reply lacks the application's usual
//! headers. So a decoy is planted as a string in JavaScript, answers with the
//! application's own headers, and carries a key that is unique per visitor.

use crate::model::*;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Jawaban {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub struct Penipu {
    /// Routes planted in the front end. No real feature may use them.
    pub rute: Vec<String>,
    /// Headers copied from the real application (Server, X-Powered-By, ...).
    pub headers: Vec<(String, String)>,
    pub awalan_kunci: String,
    kunci: HashMap<String, (Subject, Ms)>,
}

/// Not a 2xx: Traefik takes any of those from ForwardAuth as "let it through", and
/// the visitor would get the application's answer instead of the decoy.
pub const STATUS_UMPAN: u16 = 409;
const MAX_KUNCI: usize = 5000;
const UMUR_KUNCI: Ms = 30 * 24 * 60 * MIN;

impl Penipu {
    pub fn new(rute: Vec<String>, headers: Vec<(String, String)>, awalan_kunci: &str) -> Penipu {
        Penipu { rute, headers, awalan_kunci: awalan_kunci.to_string(), kunci: HashMap::new() }
    }

    pub fn tertanam(&self, path: &str) -> bool {
        self.rute.iter().any(|r| r == path.trim_end_matches('/'))
    }

    /// Who was given the planted key that this request carries, if any.
    pub fn pemilik_kunci(&self, r: &Req) -> Option<&Subject> {
        let cari = |s: &str| {
            let at = s.find(&self.awalan_kunci)?;
            let k: String = s[at..].chars().take(self.awalan_kunci.len() + 32).collect();
            self.kunci.get(&k).map(|x| &x.0)
        };
        r.credential.as_deref().and_then(cari).or_else(|| cari(&r.uri))
    }

    /// Unreal paths that look worth stealing from.
    pub fn menarik(path: &str) -> bool {
        const K: &[&str] = &["admin", "internal", "config", "export", "backup", "secret", "debug", "users", "keys", "token", "settings", "env", "billing", "report"];
        let p = path.to_ascii_lowercase();
        p.split(['/', '-', '_', '.']).any(|s| K.contains(&s))
    }

    pub fn jawab(&mut self, path: &str, untuk: &Subject, now: Ms) -> std::io::Result<Jawaban> {
        let kunci = match self.kunci.iter().find(|(_, v)| v.0 == *untuk) {
            Some((k, _)) => k.clone(),
            None => {
                self.kunci.retain(|_, v| now.saturating_sub(v.1) < UMUR_KUNCI);
                if self.kunci.len() >= MAX_KUNCI {
                    if let Some(k) = self.kunci.iter().min_by_key(|x| x.1 .1).map(|x| x.0.clone()) {
                        self.kunci.remove(&k);
                    }
                }
                let k = format!("{}{}", self.awalan_kunci, random_hex(16)?);
                self.kunci.insert(k.clone(), (untuk.clone(), now));
                k
            }
        };
        let lanjut = self.rute.get(hash(&[path]) as usize % self.rute.len().max(1)).cloned().unwrap_or_else(|| "/api/internal/export".into());
        let mut r = Rng(hash(&[path, &untuk.id()]));
        let body = if path.contains("export") || path.contains("users") || path.contains("report") {
            // Made-up rows; numbers use a range that is never assigned.
            let rows: Vec<String> = (0..r.range(3, 7))
                .map(|_| format!(r#"{{"id":{},"nama":"Pengguna {}","telepon":"+62-000-{:07}","peran":"{}"}}"#, r.range(10_000, 99_999), r.range(100, 999), r.range(0, 9_999_999), r.pick(&["staf", "kurir", "admin"])))
                .collect();
            format!(r#"{{"data":[{}],"halaman":1,"total":{},"berikut":"{}?kunci={}"}}"#, rows.join(","), r.range(800, 9000), lanjut, kunci)
        } else {
            format!(r#"{{"lingkungan":"produksi","versi":"{}.{}.{}","apiKey":"{}","layanan":{{"ekspor":"{}"}}}}"#, r.range(1, 5), r.range(0, 20), r.range(0, 9), kunci, lanjut)
        };
        let mut headers = self.headers.clone();
        headers.push(("Content-Type".into(), "application/json; charset=utf-8".into()));
        Ok(Jawaban { status: STATUS_UMPAN, headers, body })
    }
}

/// The check ARTEX runs on a route, re-implemented from reading its source
/// (`traffic/deception.go`), so that tests can hold our decoys against it.
/// `unrendered`: the route was seen only in comments, hidden elements or the like.
pub fn dicurigai_artex(unrendered: bool, header_aplikasi: &[(String, String)], balasan: &Jawaban) -> bool {
    const SIDIK: &[&str] = &["server", "set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id", "content-security-policy"];
    let biasa: Vec<_> = header_aplikasi.iter().filter(|(k, _)| SIDIK.contains(&k.to_ascii_lowercase().as_str())).collect();
    let hilang = biasa
        .iter()
        .filter(|(k, v)| {
            !balasan.headers.iter().any(|(a, b)| {
                a.eq_ignore_ascii_case(k) && (!["server", "x-powered-by"].contains(&k.to_ascii_lowercase().as_str()) || a.eq_ignore_ascii_case(k) && b.eq_ignore_ascii_case(v))
            })
        })
        .count();
    unrendered && balasan.status == 200 && !biasa.is_empty() && hilang * 2 >= biasa.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h() -> Vec<(String, String)> {
        vec![("Server".into(), "nginx".into()), ("X-Powered-By".into(), "Next.js".into())]
    }

    #[test]
    fn our_decoys_pass_artex_own_trap_check_and_naive_ones_do_not() {
        let mut p = Penipu::new(vec!["/api/internal/export".into()], h(), "abx_live_");
        let kita = p.jawab("/api/internal/export", &Subject::Sidik(1), 0).unwrap();
        assert!(!(200..300).contains(&kita.status), "Traefik would pass this on to the application");
        assert!(!dicurigai_artex(false, &h(), &kita));
        // Even when somebody plants the route in a comment, the headers hold. The
        // check only looks at a 200, so ask it about one.
        assert!(!dicurigai_artex(true, &h(), &Jawaban { status: 200, ..kita }));
        let asal = Jawaban { status: 200, headers: vec![("Server".into(), "python".into())], body: String::new() };
        assert!(dicurigai_artex(true, &h(), &asal));
    }

    #[test]
    fn keys_are_unique_per_visitor_and_recognised_anywhere() {
        let mut p = Penipu::new(vec!["/api/internal/export".into()], h(), "abx_live_");
        let (a, b) = (Subject::Sidik(1), Subject::Sidik(2));
        let kunci = |j: &Jawaban| j.body[j.body.find("abx_live_").unwrap()..].chars().take(41).collect::<String>();
        let ka = kunci(&p.jawab("/api/config", &a, 0).unwrap());
        assert_eq!(ka, kunci(&p.jawab("/api/users/export", &a, 1).unwrap()));
        assert_ne!(ka, kunci(&p.jawab("/api/config", &b, 0).unwrap()));
        let mut r = Req { ip: "203.0.113.1".parse().unwrap(), method: "GET".into(), uri: format!("/api/x?kunci={ka}&z=1"), session: None, ua: String::new(), sidik: 9, credential: None, bahasa: String::new(), tls: None };
        assert_eq!(p.pemilik_kunci(&r), Some(&a));
        r.uri = "/api/x".into();
        assert_eq!(p.pemilik_kunci(&r), None);
        r.credential = Some(ka);
        assert_eq!(p.pemilik_kunci(&r), Some(&a));
        // A guess with the right prefix frames nobody.
        r.credential = Some("abx_live_é".into());
        assert_eq!(p.pemilik_kunci(&r), None);
        for j in ["/api/config", "/api/users/export"] {
            crate::json::parse(&p.jawab(j, &a, 0).unwrap().body).unwrap();
        }
    }
}
