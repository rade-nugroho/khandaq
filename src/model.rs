//! Shared types: requests, subjects, addresses, hashing, templates.
//! Everything that comes from a log or a request is attacker-controlled text.

use std::net::IpAddr;

/// Milliseconds since the Unix epoch. Passed in explicitly so that the
/// simulator can run hours of traffic in virtual time.
pub type Ms = u64;
pub const SEC: Ms = 1000;
pub const MIN: Ms = 60 * SEC;

pub fn now_ms() -> Ms {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as Ms).unwrap_or(0)
}

/// Who something is about. Sessions are stored as hashes, never as raw cookies.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Subject {
    Ip(IpAddr),
    Sesi(u64),
    Akun(String),
    Sidik(u64),
}

impl Subject {
    pub fn id(&self) -> String {
        match self {
            Subject::Ip(ip) => format!("ip:{ip}"),
            Subject::Sesi(h) => format!("sesi:{h:016x}"),
            Subject::Akun(a) => format!("akun:{a}"),
            Subject::Sidik(h) => format!("sidik:{h:016x}"),
        }
    }
    pub fn parse(s: &str) -> Option<Subject> {
        let (k, v) = s.split_once(':')?;
        Some(match k {
            "ip" => Subject::Ip(v.parse().ok()?),
            "sesi" => Subject::Sesi(u64::from_str_radix(v, 16).ok()?),
            "akun" => Subject::Akun(clean(v, 128)),
            "sidik" => Subject::Sidik(u64::from_str_radix(v, 16).ok()?),
            _ => return None,
        })
    }
}

/// One request as the gate sees it, before the application answers.
#[derive(Debug, Clone)]
pub struct Req {
    pub ip: IpAddr,
    pub method: String,
    /// Path with query, percent-encoding left as sent.
    pub uri: String,
    pub session: Option<u64>,
    pub ua: String,
    /// Hash of the client's header shape (UA, Accept, Accept-Language, order).
    pub sidik: u64,
    /// Bearer token or API key header, kept only for matching planted keys.
    pub credential: Option<String>,
    /// Accept-Language as sent.
    pub bahasa: String,
    /// TLS fingerprint (JA4), only when a trusted proxy supplies it.
    pub tls: Option<String>,
}

impl Req {
    pub fn path(&self) -> &str {
        self.uri.split(['?', '#']).next().unwrap_or("")
    }
}

/// Strips control characters and caps the length of untrusted text.
pub fn clean(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect()
}

/// FNV-1a. Used for grouping, never as a security boundary.
pub fn hash(parts: &[&str]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for p in parts {
        for b in p.bytes().chain(std::iter::once(0xff)) {
            h = (h ^ b as u64).wrapping_mul(0x100000001b3);
        }
    }
    h
}

/// `/api/orders/123` -> `/api/orders/{id}`.
pub fn template(path: &str) -> String {
    let t: Vec<&str> = path
        .split('/')
        .map(|s| {
            let digits = s.bytes().filter(u8::is_ascii_digit).count();
            let hexish = s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
            let coded = s.len() >= 6 && digits * 2 >= s.len() && !s.contains('.');
            if (!s.is_empty() && digits == s.len()) || hexish || coded { "{id}" } else { s }
        })
        .collect();
    clean(&t.join("/"), 200)
}

/// Percent-decodes once and lowercases, for payload matching.
pub fn decode_lower(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (a, b) = match s.trim().split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s.trim(), None),
        };
        let net: IpAddr = a.parse().ok()?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match b {
            Some(b) => b.parse().ok().filter(|b| *b <= max)?,
            None => max,
        };
        Some(Cidr { net, bits })
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.net, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let m = u32::MAX.checked_shl(32 - self.bits as u32).unwrap_or(0);
                u32::from(a) & m == u32::from(b) & m
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let m = u128::MAX.checked_shl(128 - self.bits as u32).unwrap_or(0);
                u128::from(a) & m == u128::from(b) & m
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.bits)
    }
}

/// `::ffff:1.2.3.4` and `1.2.3.4` must be one address, or the allowlist and the
/// blocklist can both be dodged.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

/// Small deterministic generator (SplitMix64) for the simulator.
#[derive(Clone)]
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    /// Uniform in `lo..hi`.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo).max(1)
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[(self.next() % v.len() as u64) as usize]
    }
}

/// Unpredictable hex from the OS, for planted keys. An attacker who could guess
/// one could frame someone else with it.
pub fn random_hex(bytes: usize) -> std::io::Result<String> {
    use std::io::Read;
    let mut b = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_group_ids_but_keep_words() {
        assert_eq!(template("/api/orders/123"), "/api/orders/{id}");
        assert_eq!(template("/api/track/ABX0012345/pod"), "/api/track/{id}/pod");
        assert_eq!(template("/u/0b9e7c1a-1111-2222-3333-444455556666"), "/u/{id}");
        assert_eq!(template("/api/v1/users"), "/api/v1/users");
        assert_eq!(template("/_next/static/chunks/app.4f2a.js"), "/_next/static/chunks/app.4f2a.js");
    }

    #[test]
    fn cidr_handles_edges_and_mapped_v4() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains("10.1.255.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!c.contains("10.2.0.1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Cidr::parse("2001:db8::/32").unwrap().contains("2001:db8:1::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
    }

    #[test]
    fn decode_does_not_panic_on_cut_escapes() {
        assert_eq!(decode_lower("%27%20OR%201%3D1"), "' or 1=1");
        assert_eq!(decode_lower("abc%"), "abc%");
        assert_eq!(decode_lower("%zz%4"), "%zz%4");
    }

    #[test]
    fn subject_ids_round_trip() {
        for s in [Subject::Ip("1.2.3.4".parse().unwrap()), Subject::Sesi(7), Subject::Akun("a:b".into()), Subject::Sidik(9)] {
            assert_eq!(Subject::parse(&s.id()), Some(s));
        }
        assert_eq!(Subject::parse("ip:0.0.0.0/0"), None);
    }
}
