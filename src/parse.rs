//! Log lines to events: Traefik JSON access log, Wazuh `alerts.json`, Keycloak
//! event lines. Unknown or broken lines give `None`, never a panic.

use crate::json::{self, Value};
use crate::model::{canonical, clean};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq)]
pub enum LogEvent {
    Akses { ip: IpAddr, method: String, uri: String, status: u16, ua: String, req_id: Option<u64> },
    Login { ip: IpAddr, user: String, ok: bool },
    Daftar { ip: IpAddr, user: String },
    Wazuh { level: i64, rule: String, desc: String, src: Option<IpAddr>, agent: String },
}

fn ip_of(s: &str) -> Option<IpAddr> {
    s.trim().trim_matches(['[', ']']).parse().ok().map(canonical)
}

pub fn line(s: &str) -> Option<LogEvent> {
    let s = s.trim();
    if s.starts_with('{') {
        let v = json::parse(s).ok()?;
        if v.get("rule").is_some() {
            return wazuh(&v);
        }
        if v.get("RequestPath").is_some() {
            return traefik(&v);
        }
        // Keycloak with `--log-console-output=json` puts the event in `message`.
        return v.get("message").and_then(Value::as_str).and_then(keycloak);
    }
    keycloak(s)
}

fn traefik(v: &Value) -> Option<LogEvent> {
    Some(LogEvent::Akses {
        ip: ip_of(v.str_or("ClientHost", ""))?,
        method: clean(v.str_or("RequestMethod", "GET"), 10),
        uri: clean(v.str_or("RequestPath", "/"), 2048),
        status: v.get("DownstreamStatus")?.as_i64().and_then(|n| u16::try_from(n).ok())?,
        ua: clean(v.str_or("request_User-Agent", ""), 256),
        req_id: u64::from_str_radix(v.str_or("request_X-Khandaq-Id", ""), 16).ok(),
    })
}

fn wazuh(v: &Value) -> Option<LogEvent> {
    let r = v.get("rule")?;
    Some(LogEvent::Wazuh {
        level: r.get("level")?.as_i64()?,
        rule: clean(&r.get("id").map(Value::text).unwrap_or_default(), 16),
        desc: clean(r.str_or("description", ""), 160),
        src: v.at(&["data", "srcip"]).and_then(Value::as_str).and_then(ip_of),
        agent: clean(v.at(&["agent", "name"]).and_then(Value::as_str).unwrap_or(""), 64),
    })
}

/// `type="LOGIN_ERROR", ..., ipAddress="1.2.3.4", ..., username="x"`; older
/// versions leave the quotes out. The first value of a key wins: `username` is
/// typed by the attacker and comes last, so it cannot fake an `ipAddress`.
fn keycloak(s: &str) -> Option<LogEvent> {
    let at = s.find("type=")?;
    let kv = pairs(&s[at..]);
    let get = |k: &str| kv.iter().find(|(a, _)| a == k).map(|(_, b)| b.as_str());
    let ip = ip_of(get("ipAddress")?)?;
    let user = clean(get("username").or(get("userId")).unwrap_or(""), 128).to_lowercase();
    match get("type")? {
        "LOGIN" => Some(LogEvent::Login { ip, user, ok: true }),
        "LOGIN_ERROR" => Some(LogEvent::Login { ip, user, ok: false }),
        "REGISTER" => Some(LogEvent::Daftar { ip, user }),
        _ => None,
    }
}

fn pairs(mut s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    while let Some(eq) = s.find('=') {
        let key = s[..eq].trim_start_matches([',', ' ']).trim().to_string();
        let rest = &s[eq + 1..];
        let (val, end) = match rest.strip_prefix('"') {
            Some(q) => {
                let e = q.find('"').unwrap_or(q.len());
                (&q[..e], (e + 2).min(rest.len()))
            }
            None => {
                let e = rest.find(',').unwrap_or(rest.len());
                (rest[..e].trim(), e)
            }
        };
        out.push((key, val.to_string()));
        // `end` can only split a character on malformed input; stop there.
        s = match rest.get(end..) {
            Some(r) => r,
            None => break,
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traefik_line() {
        let l = r#"{"ClientHost":"203.0.113.9","RequestMethod":"GET","RequestPath":"/api/x?a=1","DownstreamStatus":404,"request_User-Agent":"curl","request_X-Khandaq-Id":"ff"}"#;
        assert_eq!(
            line(l),
            Some(LogEvent::Akses { ip: "203.0.113.9".parse().unwrap(), method: "GET".into(), uri: "/api/x?a=1".into(), status: 404, ua: "curl".into(), req_id: Some(255) })
        );
    }

    #[test]
    fn keycloak_username_cannot_forge_the_address() {
        let l = r#"2026-12-22 WARN [org.keycloak.events] type="LOGIN_ERROR", realmName="abc", userId="null", ipAddress="198.51.100.7", error="user_not_found", username="x", ipAddress="10.0.0.1""#;
        assert_eq!(line(l), Some(LogEvent::Login { ip: "198.51.100.7".parse().unwrap(), user: "x".into(), ok: false }));
        let old = "type=LOGIN, realmId=abc, clientId=web, userId=u1, ipAddress=198.51.100.8, username=Budi";
        assert_eq!(line(old), Some(LogEvent::Login { ip: "198.51.100.8".parse().unwrap(), user: "budi".into(), ok: true }));
    }

    #[test]
    fn wazuh_line() {
        let l = r#"{"rule":{"level":12,"id":"31106","description":"web attack"},"agent":{"name":"srv"},"data":{"srcip":"203.0.113.4"}}"#;
        assert!(matches!(line(l), Some(LogEvent::Wazuh { level: 12, src: Some(_), .. })));
    }

    #[test]
    fn garbage_is_ignored() {
        for l in ["", "{", "{}", "type=", "type=\"", "type=\"é", "type=LOGIN, ipAddress=nope", "{\"rule\":1}", "[1,2", "type=é=é\"=\""] {
            assert_eq!(line(l), None, "{l}");
        }
    }
}
