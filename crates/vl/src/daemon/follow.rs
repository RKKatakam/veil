//! `vl daemon follow` signs its own requests to keep the top trees of
//! followed projects warm. Polls back off from one second to a minute
//! per project, with additional backoff when requested by the server.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use anyhow::Result;
use veil_core::{
    hub::grant::Grant,
    object::{EntryKind, Object},
    ObjectId,
};

use super::proto::Request;
use crate::hub::{Client, HubUrl};

/// Trees below the root kept warm (the root is depth 0).
pub const DEPTH: usize = 3;
const MAX_TREES: usize = 4_000;
const PART: usize = 1_000;
const MAX_ATTEMPTS: u8 = 5;
const POLL_MIN_MS: i64 = 1_000;
const POLL_MAX_MS: i64 = 60_000;

pub fn run() -> Result<()> {
    let path = crate::ctx::identity_path();
    if !path.exists() {
        return Ok(());
    }
    let identity = crate::ctx::load_identity()?;
    let mut warmed: HashMap<(String, String), ObjectId> = HashMap::new();
    let mut retries: HashMap<(String, String), (ObjectId, u8)> = HashMap::new();
    let mut clients: HashMap<(String, String), Client> = HashMap::new();
    let mut backoff_until: HashMap<String, i64> = HashMap::new();
    let mut next_poll: HashMap<(String, String), (i64, i64)> = HashMap::new();
    loop {
        let tick = Instant::now();
        let Some(s) = super::connect() else { return Ok(()) };
        let Some(follows) = super::request(s, &Request::Follows, &|_| false)
            .1
            .and_then(|h| h.body)
            .and_then(|b| serde_json::from_value::<Vec<(String, String)>>(b).ok())
        else {
            return Ok(());
        };
        next_poll.retain(|k, _| follows.contains(k));
        // Follows temporarily omits backed-off servers. Keep their attempt
        // counts across a backoff, pruning old projects when the set turns over.
        if clients.len() > super::serve::MAX_FOLLOWS {
            clients.retain(|k, _| follows.contains(k));
            warmed.retain(|k, _| follows.contains(k));
            retries.retain(|k, _| follows.contains(k));
        }
        let poll_time = veil_core::now_millis();
        backoff_until.retain(|_, until| *until > poll_time);
        for (authority, project) in follows {
            if backoff_until.contains_key(&authority) {
                continue;
            }
            let k = (authority.clone(), project.clone());
            let now = veil_core::now_millis();
            let (due, interval) = next_poll.get(&k).copied().unwrap_or((now, POLL_MIN_MS / 2));
            if now < due {
                continue;
            }
            let longer = (interval * 2).clamp(POLL_MIN_MS, POLL_MAX_MS);
            next_poll.insert(k.clone(), (now + longer, longer));
            if !clients.contains_key(&k) {
                let Some(Ok(url)) = HubUrl::parse(&format!("veil://{authority}/{project}")) else { continue };
                let Ok(c) = Client::new(&url, identity.clone()) else { continue };
                clients.insert(k.clone(), c);
            }
            let c = &clients[&k];
            let Ok((tips, wait_ms)) = c.tips_once() else { continue };
            if wait_ms > 0 {
                backoff_until.insert(authority, veil_core::now_millis().saturating_add(wait_ms.min(300_000)));
                continue;
            }
            let Some(tips) = tips else { continue };
            let (Some(token), Some(key)) = (tips.grants.get(&tips.default_branch), tips.grant_key.as_ref()) else { continue };
            let Some(g) = Grant::verify(token, key) else { continue };
            if warmed.get(&k) == Some(&g.body.root) {
                continue;
            }
            // An unavailable or oversized tree must not trigger endless full walks.
            let attempt = retries.entry(k.clone()).or_insert((g.body.root, 0));
            if attempt.0 != g.body.root {
                *attempt = (g.body.root, 0);
            }
            if attempt.1 >= MAX_ATTEMPTS {
                continue;
            }
            attempt.1 += 1;
            if warm(g.body.root, |part| {
                let got = super::fetch_under(&authority, &project, &identity, &g, token, part.to_vec());
                (!super::client::unusable()).then_some(got)
            }) {
                retries.remove(&k);
                next_poll.insert(k.clone(), (veil_core::now_millis() + POLL_MIN_MS, POLL_MIN_MS));
                warmed.insert(k, g.body.root);
            }
            if super::client::unusable() {
                // The daemon will restart us with a fresh connection after backoff.
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_secs(1).saturating_sub(tick.elapsed()));
    }
}

fn warm(root: ObjectId, mut fetch: impl FnMut(&[(Vec<ObjectId>, ObjectId)]) -> Option<Vec<(ObjectId, Vec<u8>)>>) -> bool {
    let mut complete = true;
    let mut level = vec![(Vec::new(), root)];
    let mut seen = HashSet::from([root]);
    for _ in 0..=DEPTH {
        if level.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for part in level.chunks(PART) {
            let Some(got) = fetch(part) else { return false };
            let got: HashMap<_, _> = got.into_iter().collect();
            for (chain, id) in part {
                let Some(Ok(Object::Tree(t))) = got.get(id).map(|raw| Object::decode(raw)) else {
                    complete = false;
                    continue;
                };
                for e in t.entries.iter().filter(|e| e.kind == EntryKind::Dir) {
                    if seen.len() < MAX_TREES && seen.insert(e.id) {
                        next.push(([chain.clone(), vec![*id]].concat(), e.id));
                    }
                }
            }
        }
        level = next;
    }
    complete
}

#[cfg(test)]
#[test]
fn warm_requires_every_requested_tree() {
    use veil_core::object::{Tree, TreeEntry};
    let child = Object::Tree(Tree { entries: Vec::new() }).encode();
    let child_id = ObjectId::hash(&child);
    let root = Object::Tree(Tree {
        entries: vec![TreeEntry {
            name: "sub".into(),
            kind: EntryKind::Dir,
            id: child_id,
            size: 0,
            executable: false,
            visibility: Default::default(),
        }],
    }).encode();
    let id = ObjectId::hash(&root);
    assert!(!warm(id, |_| None));
    assert!(!warm(id, |_| Some(Vec::new())));
    assert!(!warm(id, |_| Some(vec![(id, root.clone())])));
    assert!(warm(id, |part| {
        let data = if part[0].1 == id { root.clone() } else { child.clone() };
        Some(vec![(part[0].1, data)])
    }));
}
