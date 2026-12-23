//! What passed by, for the charts and lists on the panel. The running hour and
//! the newest requests are one small file that is overwritten; a finished hour
//! is one line of numbers, without addresses.

use crate::json::Value;
use crate::llm::samarkan;
use crate::model::*;
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

/// How the gate answered, how the application answered, and what was set in motion.
const HITUNGAN: [&str; 12] = ["diteruskan", "diperlambat", "diumpan", "ditolak", "2xx", "3xx", "4xx", "5xx", "lambat", "blokir", "cabut_sesi", "isolasi"];
const TERAKHIR: usize = 100;
const JAM: Ms = 60 * MIN;

/// A log file that Khandaq follows, so that a silent one is noticed.
#[derive(Default)]
pub struct Sumber {
    pub baris: u64,
    pub terakhir: Option<Ms>,
    pub galat: Option<String>,
}

pub struct Lalu {
    mulai: Ms,
    hitung: BTreeMap<&'static str, u64>,
    terakhir: VecDeque<Value>,
    pub sumber: BTreeMap<String, Sumber>,
}

impl Lalu {
    /// Takes back the running hour, so that a restart leaves no hole in it.
    pub fn muat(v: &Value, now: Ms) -> Lalu {
        let jam = v.get("jam");
        let angka = |k: &str| jam.and_then(|j| j.get(k)).and_then(Value::as_i64).and_then(|n| u64::try_from(n).ok()).unwrap_or(0);
        let mulai = Some(angka("mulai")).filter(|m| *m > 0).unwrap_or(now - now % JAM);
        Lalu { mulai, hitung: HITUNGAN.iter().map(|k| (*k, angka(k))).filter(|x| x.1 > 0).collect(), terakhir: VecDeque::new(), sumber: BTreeMap::new() }
    }

    pub fn tambah(&mut self, k: &'static str, n: u64) {
        debug_assert!(HITUNGAN.contains(&k));
        *self.hitung.entry(k).or_default() += n;
    }

    pub fn status(&mut self, s: u16) {
        self.tambah(match s { 0..=299 => "2xx", 300..=399 => "3xx", 400..=499 => "4xx", _ => "5xx" }, 1);
    }

    /// The query string is left out and long tokens in the path are masked.
    pub fn request(&mut self, ip: IpAddr, cara: &str, uri: &str, hasil: impl Into<Value>, now: Ms) {
        let jalur = samarkan(&clean(uri.split(['?', '#']).next().unwrap_or(""), 200));
        self.terakhir.push_front(Value::obj().with("ts", now as i64).with("ip", ip.to_string()).with("cara", clean(cara, 10)).with("jalur", jalur).with("hasil", hasil));
        self.terakhir.truncate(TERAKHIR);
    }

    /// The hour that just ended, once, if anything happened in it.
    pub fn ganti_jam(&mut self, now: Ms) -> Option<Value> {
        let kini = now - now % JAM;
        if kini == self.mulai {
            return None;
        }
        let v = (!self.hitung.is_empty()).then(|| self.jam());
        self.hitung.clear();
        self.mulai = kini;
        v
    }

    fn jam(&self) -> Value {
        self.hitung.iter().fold(Value::obj().with("mulai", self.mulai as i64), |v, (k, n)| v.with(k, *n as i64))
    }

    pub fn json(&self) -> Value {
        let sumber = self.sumber.iter().map(|(f, s)| {
            Value::obj().with("berkas", f.as_str()).with("baris", s.baris as i64).with("terakhir", s.terakhir.map(|t| t as i64)).with("galat", s.galat.clone())
        });
        Value::obj().with("jam", self.jam()).with("terakhir", Value::Arr(self.terakhir.iter().cloned().collect())).with("sumber", Value::Arr(sumber.collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_hour_is_closed_once_and_survives_a_restart() {
        let mut l = Lalu::muat(&Value::Null, 5 * JAM + 7);
        assert!(l.ganti_jam(5 * JAM + 8).is_none(), "nothing happened yet");
        l.tambah("ditolak", 2);
        l.status(204);
        let mut l = Lalu::muat(&l.json(), 5 * JAM + 9);
        l.status(200);
        assert!(l.ganti_jam(5 * JAM + 9).is_none());
        let v = l.ganti_jam(8 * JAM).unwrap();
        let n = |k: &str| v.get(k).and_then(Value::as_i64);
        assert_eq!((n("mulai"), n("ditolak"), n("2xx"), n("4xx")), (Some(5 * JAM as i64), Some(2), Some(2), None));
        assert!(l.ganti_jam(9 * JAM).is_none(), "a quiet hour leaves no line");
    }

    #[test]
    fn recent_requests_are_few_and_hold_no_secrets() {
        let mut l = Lalu::muat(&Value::Null, 0);
        for i in 0..150 {
            l.request("203.0.113.5".parse().unwrap(), "GET", &format!("/reset/abcdef0123456789abcdef{i}?token=rahasia"), 200, i);
        }
        let v = l.json();
        let t = v.get("terakhir").and_then(Value::as_array).unwrap();
        assert_eq!((t.len(), t[0].get("ts").and_then(Value::as_i64)), (TERAKHIR, Some(149)));
        assert_eq!(t[0].str_or("jalur", ""), "/reset/[disamarkan]");
    }
}
