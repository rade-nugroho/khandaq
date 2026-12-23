//! The shared asset and attack graph. Assets are learned from what the real
//! application answers; attack nodes hang off the assets they touched.

use crate::json::Value;
use crate::model::clean;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Default)]
pub struct Rute {
    /// The application itself answered something other than 404/405/5xx here.
    pub nyata: bool,
    /// An anonymous request was refused here (401/403), so a 2xx needs a login.
    pub perlu_login: bool,
    /// An anonymous request got a 2xx here.
    pub publik: bool,
    /// Most records one ordinary account opened here in a day. Learned while
    /// watching, and from blocks that a person cancelled.
    pub kebiasaan: usize,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub jenis: &'static str,
    pub label: String,
}

#[derive(Default)]
pub struct Graph {
    pub nodes: BTreeMap<String, Node>,
    pub edges: BTreeSet<(String, &'static str, String)>,
    rute: HashMap<String, Rute>,
}

/// shortcut: fixed caps so hostile traffic cannot grow memory without bound;
/// move to a real store when history has to survive longer than one process.
const MAX_NODES: usize = 20_000;
const MAX_EDGES: usize = 60_000;
const MAX_RUTE: usize = 20_000;

impl Graph {
    pub fn learn_route(&mut self, template: &str, status: u16, anonymous: bool) {
        if matches!(status, 404 | 405 | 429) || status >= 500 {
            return;
        }
        if !self.rute.contains_key(template) && self.rute.len() >= MAX_RUTE {
            return;
        }
        let r = self.rute.entry(template.to_string()).or_default();
        r.nyata = true;
        if anonymous && matches!(status, 401 | 403) {
            r.perlu_login = true;
        }
        r.publik |= anonymous && (200..300).contains(&status);
    }

    pub fn route(&self, template: &str) -> Rute {
        self.rute.get(template).cloned().unwrap_or_default()
    }

    pub fn biasakan(&mut self, template: &str, n: usize) {
        if let Some(r) = self.rute.get_mut(template) {
            r.kebiasaan = r.kebiasaan.max(n);
        }
    }

    /// What was learned about the application, to survive a restart.
    pub fn rute_json(&self) -> Value {
        let mut v: Vec<_> = self.rute.iter().collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        Value::Arr(v.into_iter().map(|(t, r)| Value::obj().with("rute", t.as_str()).with("perlu_login", r.perlu_login).with("publik", r.publik).with("kebiasaan", r.kebiasaan as i64)).collect())
    }

    pub fn muat_rute(&mut self, v: &Value) {
        let ya = |r: &Value, k: &str| r.get(k).and_then(Value::as_bool).unwrap_or(false);
        for r in v.as_array().into_iter().flatten().take(MAX_RUTE) {
            let kebiasaan = r.get("kebiasaan").and_then(Value::as_i64).unwrap_or(0).max(0) as usize;
            self.rute.insert(r.str_or("rute", "").into(), Rute { nyata: true, perlu_login: ya(r, "perlu_login"), publik: ya(r, "publik"), kebiasaan });
        }
    }

    pub fn is_real(&self, template: &str) -> bool {
        self.rute.contains_key(template)
    }

    pub fn node(&mut self, id: &str, jenis: &'static str, label: &str) {
        if self.nodes.len() < MAX_NODES || self.nodes.contains_key(id) {
            self.nodes.insert(id.to_string(), Node { jenis, label: clean(label, 160) });
        }
    }

    /// Adds an edge. Both ends must exist, so a full node table never leaves
    /// edges that point at nothing.
    pub fn link(&mut self, from: &str, rel: &'static str, to: &str) {
        if self.edges.len() < MAX_EDGES && self.nodes.contains_key(from) && self.nodes.contains_key(to) {
            self.edges.insert((from.to_string(), rel, to.to_string()));
        }
    }

    /// The real routes and decoys that `id` touched, at most `n`. Paths that the
    /// application does not have are left out: a scanner makes those up.
    pub fn disentuh(&self, id: &str, n: usize) -> Vec<Value> {
        self.edges
            .range((id.to_string(), "", String::new())..)
            .take_while(|e| e.0 == id)
            .filter_map(|(_, cara, ke)| {
                let (jenis, r) = ke.split_once(':')?;
                (jenis == "umpan" || jenis == "rute" && self.is_real(r)).then(|| Value::obj().with("rute", clean(r, 160)).with("cara", *cara))
            })
            .take(n)
            .collect()
    }

    /// Everything reachable from `start` along edges in either direction.
    pub fn around(&self, start: &str, depth: usize) -> BTreeSet<String> {
        let mut seen = BTreeSet::from([start.to_string()]);
        let mut edge = vec![start.to_string()];
        for _ in 0..depth {
            let mut next = Vec::new();
            for (a, _, b) in &self.edges {
                for (x, y) in [(a, b), (b, a)] {
                    if edge.contains(x) && seen.insert(y.clone()) {
                        next.push(y.clone());
                    }
                }
            }
            edge = next;
        }
        seen
    }

    pub fn to_json(&self) -> Value {
        let nodes: Vec<Value> = self
            .nodes
            .iter()
            .map(|(id, n)| {
                Value::obj().with("id", id.as_str()).with("jenis", n.jenis).with("label", n.label.as_str()).with("marking", "untrusted")
            })
            .collect();
        let edges: Vec<Value> = self
            .edges
            .iter()
            .map(|(a, r, b)| Value::obj().with("dari", a.as_str()).with("relasi", *r).with("ke", b.as_str()))
            .collect();
        Value::obj().with("nodes", Value::Arr(nodes)).with("edges", Value::Arr(edges)).with("rute_nyata", self.rute_json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_come_only_from_real_answers() {
        let mut g = Graph::default();
        g.learn_route("/api/nope", 404, true);
        g.learn_route("/api/err", 500, true);
        g.learn_route("/api/me", 401, true);
        g.learn_route("/", 200, true);
        assert!(!g.is_real("/api/nope") && !g.is_real("/api/err"));
        assert!(g.route("/api/me").perlu_login && !g.route("/").perlu_login);
    }

    #[test]
    fn around_walks_both_ways_and_dangling_edges_are_refused() {
        let mut g = Graph::default();
        for id in ["a", "b", "c"] {
            g.node(id, "ip", id);
        }
        g.link("a", "memakai", "b");
        g.link("c", "memakai", "b");
        g.link("a", "memakai", "ghost");
        assert_eq!(g.edges.len(), 2);
        assert!(g.around("a", 2).contains("c"));
        assert!(!g.around("a", 1).contains("c"));
    }
}
