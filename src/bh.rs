// bh.rs — BloodHound JSON model and ACL graph search.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Default)]
pub struct Node {
    pub sid: String,
    pub name: String,
    pub dn: String,
    pub object_type: String,
    pub memberof: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub right: String,
}

#[derive(Debug, Default)]
pub struct Graph {
    pub nodes: BTreeMap<String, Node>,
    pub edges: Vec<Edge>,
}

#[derive(Deserialize)]
struct BhFile {
    #[serde(default)]
    data: Vec<BhObject>,
}

#[derive(Deserialize)]
struct BhObject {
    #[serde(rename = "ObjectIdentifier", default)]
    object_identifier: String,
    #[serde(rename = "Properties", default)]
    properties: serde_json::Value,
    #[serde(rename = "Aces", default)]
    aces: Vec<BhAce>,
}

#[derive(Deserialize)]
struct BhAce {
    #[serde(rename = "PrincipalSID", default)]
    principal_sid: String,
    #[serde(rename = "RightName", default)]
    right_name: String,
}

fn prop_str(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

impl Graph {
    pub fn from_json(text: &str) -> Result<Graph> {
        let file: BhFile = serde_json::from_str(text).context("invalid BloodHound JSON")?;
        let mut g = Graph::default();
        for o in &file.data {
            let sid = o.object_identifier.clone();
            if sid.is_empty() {
                continue;
            }
            let memberof = o
                .properties
                .get("memberof")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            g.nodes.insert(
                sid.clone(),
                Node {
                    sid,
                    name: prop_str(&o.properties, "name"),
                    dn: prop_str(&o.properties, "distinguishedname"),
                    object_type: prop_str(&o.properties, "objecttype").to_lowercase(),
                    memberof,
                },
            );
        }

        // ACL edges: an ACE recorded on the target object means
        // principal -> target with that right.
        for o in &file.data {
            let target = &o.object_identifier;
            if target.is_empty() {
                continue;
            }
            for ace in &o.aces {
                if ace.principal_sid.is_empty() || ace.right_name.is_empty() {
                    continue;
                }
                g.edges.push(Edge {
                    from: ace.principal_sid.clone(),
                    to: target.clone(),
                    right: ace.right_name.clone(),
                });
            }
        }

        // MemberOf edges give zero-cost traversal from a member to its group.
        let by_dn: BTreeMap<String, String> = g
            .nodes
            .values()
            .filter(|n| !n.dn.is_empty())
            .map(|n| (n.dn.to_lowercase(), n.sid.clone()))
            .collect();
        let mut extra = Vec::new();
        for n in g.nodes.values() {
            for dn in &n.memberof {
                if let Some(group) = by_dn.get(&dn.to_lowercase()) {
                    if group != &n.sid {
                        extra.push(Edge {
                            from: n.sid.clone(),
                            to: group.clone(),
                            right: "MemberOf".to_string(),
                        });
                    }
                }
            }
        }
        g.edges.extend(extra);
        Ok(g)
    }

    pub fn node(&self, sid: &str) -> Option<&Node> {
        self.nodes.get(sid)
    }

    /// Resolve a SID, a name or a DN to a node SID.
    pub fn resolve(&self, s: &str) -> Option<String> {
        if self.nodes.contains_key(s) {
            return Some(s.to_string());
        }
        self.nodes
            .values()
            .find(|n| n.name.eq_ignore_ascii_case(s) || n.dn.eq_ignore_ascii_case(s))
            .map(|n| n.sid.clone())
    }

    /// Resolve a SID, a name or a DN to a node SID (optionally filtered by type).
    pub fn resolve_typed(&self, s: &str, object_type: &str) -> Option<String> {
        if self.nodes.contains_key(s) {
            return Some(s.to_string());
        }
        let matches = |n: &&Node| {
            (n.name.eq_ignore_ascii_case(s) || n.dn.eq_ignore_ascii_case(s))
                && (object_type.is_empty() || n.object_type.eq_ignore_ascii_case(object_type))
        };
        self.nodes.values().find(matches).map(|n| n.sid.clone())
    }

    /// Cost of an edge, following the original cost table.
    pub fn edge_cost(&self, e: &Edge) -> u64 {
        let target_type = self
            .nodes
            .get(&e.to)
            .map(|n| n.object_type.to_lowercase())
            .unwrap_or_default();
        match e.right.as_str() {
            "MemberOf" => 0,
            "AddMember" | "GenericAll" | "GenericWrite" | "AllExtendedRights"
                if target_type == "group" =>
            {
                1
            }
            "WriteOwner" if target_type == "group" => 3,
            "WriteDacl" | "Owns" if target_type == "group" => 2,
            "WriteDacl" | "Owns" | "WriteOwner" | "GenericAll" | "GenericWrite"
            | "ForceChangePassword" | "AllExtendedRights"
                if target_type == "user" =>
            {
                200
            }
            "WriteDacl" if target_type == "domain" => 1,
            "DCSync" | "GetChangesAll" | "AllExtendedRights" if target_type == "domain" => 0,
            _ => 10,
        }
    }

    /// Dijkstra over the ACL edges using the original cost table.
    pub fn find_path_weighted(&self, start: &str, target: &str) -> Option<Vec<Edge>> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;
        let mut dist: BTreeMap<String, u64> = BTreeMap::new();
        let mut prev: BTreeMap<String, (String, Edge)> = BTreeMap::new();
        let mut heap: BinaryHeap<Reverse<(u64, String)>> = BinaryHeap::new();
        dist.insert(start.to_string(), 0);
        heap.push(Reverse((0, start.to_string())));
        while let Some(Reverse((d, cur))) = heap.pop() {
            if d > *dist.get(&cur).unwrap_or(&u64::MAX) {
                continue;
            }
            if cur == target {
                let mut path = Vec::new();
                let mut node = cur;
                while let Some((p, e)) = prev.get(&node) {
                    path.push(e.clone());
                    node = p.clone();
                }
                path.reverse();
                return Some(path);
            }
            for e in self.edges.iter().filter(|e| e.from == cur) {
                let nd = d + self.edge_cost(e);
                if nd < *dist.get(&e.to).unwrap_or(&u64::MAX) {
                    dist.insert(e.to.clone(), nd);
                    prev.insert(e.to.clone(), (cur.clone(), e.clone()));
                    heap.push(Reverse((nd, e.to.clone())));
                }
            }
        }
        None
    }

    /// Every simple path (bounded) — the original `allsimple` algorithm.
    pub fn find_all_simple_paths(&self, start: &str, target: &str, cap: usize) -> Vec<Vec<Edge>> {
        fn dfs(
            g: &Graph,
            cur: &str,
            target: &str,
            visited: &mut BTreeSet<String>,
            path: &mut Vec<Edge>,
            out: &mut Vec<Vec<Edge>>,
            cap: usize,
        ) {
            if out.len() >= cap || path.len() > 16 {
                return;
            }
            if cur == target {
                out.push(path.clone());
                return;
            }
            for e in g.edges.iter().filter(|e| e.from == cur) {
                if visited.insert(e.to.clone()) {
                    path.push(e.clone());
                    dfs(g, &e.to, target, visited, path, out, cap);
                    path.pop();
                    visited.remove(&e.to);
                }
            }
        }
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        visited.insert(start.to_string());
        let mut path = Vec::new();
        dfs(self, start, target, &mut visited, &mut path, &mut out, cap);
        out
    }

    /// Breadth-first shortest path over the ACL edges.
    pub fn find_path(&self, start: &str, target: &str) -> Option<Vec<Edge>> {
        let mut prev: BTreeMap<String, (String, Edge)> = BTreeMap::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut q = VecDeque::new();
        q.push_back(start.to_string());
        seen.insert(start.to_string());

        while let Some(cur) = q.pop_front() {
            if cur == target {
                let mut path = Vec::new();
                let mut node = cur;
                while let Some((p, e)) = prev.get(&node) {
                    path.push(e.clone());
                    node = p.clone();
                }
                path.reverse();
                return Some(path);
            }
            for e in self.edges.iter().filter(|e| e.from == cur) {
                if seen.insert(e.to.clone()) {
                    prev.insert(e.to.clone(), (cur.clone(), e.clone()));
                    q.push_back(e.to.clone());
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
  "data": [
    {"ObjectIdentifier": "S-1-5-21-1-2-3-1105",
     "Properties": {"name": "ALICE@TEST.LOCAL", "distinguishedname": "CN=alice,CN=Users,DC=TEST,DC=LOCAL", "objecttype": "User", "memberof": []},
     "Aces": []},
    {"ObjectIdentifier": "S-1-5-21-1-2-3-512",
     "Properties": {"name": "DOMAIN ADMINS@TEST.LOCAL", "distinguishedname": "CN=Domain Admins,CN=Users,DC=TEST,DC=LOCAL", "objecttype": "Group"},
     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1105", "RightName": "GenericAll"}]},
    {"ObjectIdentifier": "S-1-5-21-1-2-3-1001",
     "Properties": {"name": "WS1.TEST.LOCAL", "distinguishedname": "CN=WS1,CN=Computers,DC=TEST,DC=LOCAL", "objecttype": "Computer"},
     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1105", "RightName": "GenericWrite"}]},
    {"ObjectIdentifier": "S-1-5-21-1-2-3",
     "Properties": {"name": "TEST.LOCAL", "distinguishedname": "DC=TEST,DC=LOCAL", "objecttype": "Domain"},
     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1105", "RightName": "WriteDacl"}]},
    {"ObjectIdentifier": "S-1-5-21-1-2-3-500",
     "Properties": {"name": "ADMINISTRATOR@TEST.LOCAL", "distinguishedname": "CN=Administrator,CN=Users,DC=TEST,DC=LOCAL", "objecttype": "User", "memberof": ["CN=Domain Admins,CN=Users,DC=TEST,DC=LOCAL"]},
     "Aces": []}
  ]
}"#;

    #[test]
    fn parses_nodes_edges_memberof() {
        let g = Graph::from_json(SAMPLE).unwrap();
        assert_eq!(g.nodes.len(), 5);
        // 3 ACL edges + 1 memberOf edge
        assert_eq!(g.edges.len(), 4);
        assert!(g.edges.iter().any(|e| e.right == "MemberOf"
            && e.from == "S-1-5-21-1-2-3-500"
            && e.to == "S-1-5-21-1-2-3-512"));
    }

    #[test]
    fn shortest_path() {
        let g = Graph::from_json(SAMPLE).unwrap();
        let p = g.find_path("S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-512").unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].right, "GenericAll");

        let p2 = g.find_path("S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(p2[0].right, "GenericWrite");

        assert!(g.find_path("S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-1105").is_none());
    }

    #[test]
    fn resolve_by_name_and_dn() {
        let g = Graph::from_json(SAMPLE).unwrap();
        assert_eq!(g.resolve("alice@test.local").unwrap(), "S-1-5-21-1-2-3-1105");
        assert_eq!(
            g.resolve("CN=WS1,CN=Computers,DC=TEST,DC=LOCAL").unwrap(),
            "S-1-5-21-1-2-3-1001"
        );
        assert!(g.resolve("nobody").is_none());
        assert_eq!(
            g.resolve_typed("ws1.test.local", "Computer").unwrap(),
            "S-1-5-21-1-2-3-1001"
        );
        assert!(g.resolve_typed("ws1.test.local", "User").is_none());
    }

    #[test]
    fn weighted_path_cost_table() {
        let g = Graph::from_json(SAMPLE).unwrap();
        let p = g.find_path_weighted("S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-512").unwrap();
        assert_eq!(p.len(), 1);
        // GenericAll -> Group costs 1
        assert_eq!(g.edge_cost(&p[0]), 1);
        let pd = g.find_path_weighted("S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3").unwrap();
        // WriteDacl -> Domain costs 1
        assert_eq!(g.edge_cost(&pd[0]), 1);
    }

    #[test]
    fn all_simple_paths_bounded() {
        let g = Graph::from_json(SAMPLE).unwrap();
        let paths = g.find_all_simple_paths("S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-512", 8);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0][0].right, "GenericAll");
        assert!(g
            .find_all_simple_paths("S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-1105", 8)
            .is_empty());
    }

    #[test]
    fn invalid_json() {
        assert!(Graph::from_json("not json").is_err());
    }
}
