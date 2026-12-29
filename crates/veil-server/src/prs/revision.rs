//! One revision of a PR, computed on the real history (the server reads every tree; who may see the result is the class's business).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use veil_core::{
    hub::project::{Change, Node, TreeSource},
    object::{EntryKind, Object, TreeEntry},
    ChangeId, ObjectId,
};

use super::rules::{classify, FileChange, Review, Risk};
use crate::{
    derive::{changes, Cx},
    error::{Error, Result},
    query::graph::G,
};

/// How the one refusal anyone may be told the reason of starts: the revision is already part of the target (their own history shows it).
pub const NOTHING_TO_REVIEW: &str = "nothing to review";

/// The most changes one PR's stack may hold.
pub const MAX_STACK: usize = 100;
/// The most paths one PR may touch, over all its revisions.
pub const MAX_PATHS: usize = 10_000;
/// Text larger than this is never anchored to.
pub const MAX_TEXT: u64 = 1 << 20;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StackChange {
    pub change: String,
    pub snapshot: String,
    pub parent: String,
}

impl StackChange {
    pub fn snapshot_id(&self) -> ObjectId {
        ObjectId::from_hex(&self.snapshot).expect("stored ids are hex")
    }
    pub fn parent_id(&self) -> ObjectId {
        ObjectId::from_hex(&self.parent).expect("stored ids are hex")
    }
}

#[derive(Debug)]
pub struct Computed {
    pub base: ObjectId,
    pub head: ObjectId,
    /// Bottom first.
    pub changes: Vec<StackChange>,
    pub touched: BTreeSet<String>,
    /// The file changes risk reads, kept with the revision (BUG-1424).
    pub files: Vec<FileChange>,
    pub patch: String,
    /// `files` rated under `rules` (its `risk_key`): the first value of the revision's cache.
    pub risk: Risk,
    pub reasons: Vec<String>,
    pub rules_key: String,
}

/// The entry at `path` under real tree `root`.
pub fn entry_at(src: &dyn TreeSource, root: ObjectId, path: &str) -> Result<Option<TreeEntry>> {
    let mut dir = root;
    let mut parts = path.split('/').peekable();
    while let Some(name) = parts.next() {
        let Node::Tree(t, _) = src.node(&dir)? else { return Ok(None) };
        let Some(e) = t.entries.iter().find(|e| e.name == name) else { return Ok(None) };
        if parts.peek().is_none() {
            return Ok(Some(e.clone()));
        }
        if e.kind != EntryKind::Dir {
            return Ok(None);
        }
        dir = e.id;
    }
    Ok(None)
}

/// The text of a public file entry, if it is UTF-8 text of at most [`MAX_TEXT`] bytes.
pub fn text_of(cx: &Cx, e: &TreeEntry) -> Result<Option<String>> {
    if e.kind != EntryKind::File || !e.visibility.is_public() || e.size > MAX_TEXT {
        return Ok(None);
    }
    let raw = cx.src.raw(&e.id)?;
    let Ok(Object::Blob(bytes)) = Object::decode(&raw) else { return Ok(None) };
    if bytes.len() as u64 > MAX_TEXT || bytes.contains(&0) {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}

pub(super) fn entry_bytes(h: &mut blake3::Hasher, e: Option<&TreeEntry>) {
    match e {
        None => {
            h.update(&[0]);
        }
        Some(e) => {
            h.update(&[1, e.kind as u8, e.executable as u8]);
            h.update(&e.id.0);
        }
    }
}

/// The revision of a PR whose head is real snapshot `head`, onto real snapshot `onto` (the target's tip), with the default branch's `rules`.
pub fn compute(cx: &Cx, g: &G, head: ObjectId, onto: ObjectId, rules: &Review) -> Result<Computed> {
    let mut chain = Vec::new();
    let mut seen: HashSet<ChangeId> = HashSet::new();
    let mut x = head;
    while !g.is_ancestor(x, onto)? {
        let s = g.snapshot(&x)?;
        if s.parents.len() != 1 {
            return Err(Error::bad_request(format!(
                "{} is a merge (or the root): a PR is a stack of changes with one parent each; rebase it onto the target",
                s.change_id.short()
            )));
        }
        if !seen.insert(s.change_id) {
            return Err(Error::bad_request(format!("change {} is in the stack twice", s.change_id.short())));
        }
        if chain.len() == MAX_STACK {
            return Err(Error::bad_request(format!("a PR holds at most {MAX_STACK} changes")));
        }
        chain.push((x, s.parents[0], s.change_id, s.tree));
        x = s.parents[0];
    }
    finish(cx, g, head, x, &chain, rules, |parent| Ok(g.snapshot(parent)?.tree))
}

/// Both walks collect the stack from head to base. Only the ordinary walk
/// charges graph work for its parent reads.
pub(super) fn finish(
    cx: &Cx,
    g: &G,
    head: ObjectId,
    base: ObjectId,
    chain: &[(ObjectId, ObjectId, ChangeId, ObjectId)],
    rules: &Review,
    parent_tree: impl Fn(&ObjectId) -> Result<ObjectId>,
) -> Result<Computed> {
    if chain.is_empty() {
        return Err(Error::bad_request(format!("{NOTHING_TO_REVIEW}: that revision is already part of the target")));
    }
    let mut touched = BTreeSet::new();
    let mut files: BTreeMap<String, FileChange> = BTreeMap::new();
    let mut patch = blake3::Hasher::new_derive_key("veil 2026 hub pr patch v1");
    let mut out = Vec::new();
    for (snap, parent, change, tree) in chain.iter().rev() {
        let ptree = parent_tree(parent)?;
        let (leaves, dirs) = changes::diff(&cx.src, ptree, *tree)?;
        if !leaves.is_empty() {
            patch.update(&change.0);
            patch.update(&(leaves.len() as u64).to_le_bytes());
        }
        for c in &leaves {
            g.tick()?;
            patch_leaf(&mut patch, &mut files, &mut touched, c);
        }
        touched.extend(dirs.into_iter().filter(|d| !d.is_empty()));
        if touched.len() > MAX_PATHS {
            return Err(Error::bad_request(format!("a PR touches at most {MAX_PATHS} paths; land larger changes in parts")));
        }
        out.push(StackChange {
            change: change.to_string(),
            snapshot: snap.hex(),
            parent: parent.hex(),
        });
    }
    let files: Vec<FileChange> = files.into_values().collect();
    let (risk, reasons) = classify(&files, rules);
    Ok(Computed {
        base,
        head,
        changes: out,
        touched,
        files,
        patch: patch.finalize().to_hex().to_string(),
        risk,
        reasons,
        rules_key: rules.risk_key(),
    })
}

/// The persisted patch encoding and cumulative risk flags used by revisions and landing.
pub(super) fn patch_leaf(
    patch: &mut blake3::Hasher,
    files: &mut BTreeMap<String, FileChange>,
    touched: &mut BTreeSet<String>,
    c: &Change,
) {
    patch.update(&(c.path.len() as u64).to_le_bytes());
    patch.update(c.path.as_bytes());
    entry_bytes(patch, c.old.as_ref());
    entry_bytes(patch, c.new.as_ref());
    let secret = [&c.old, &c.new].iter().any(|e| e.as_ref().is_some_and(|e| !e.visibility.is_public()));
    let executable = c.new.as_ref().is_some_and(|e| e.executable);
    let regular = [&c.old, &c.new].iter().all(|e| e.as_ref().is_none_or(|e| e.kind == EntryKind::File));
    let f = files.entry(c.path.clone()).or_insert(FileChange { path: c.path.clone(), secret, executable, regular });
    f.secret |= secret;
    f.executable |= executable;
    f.regular &= regular;
    touched.insert(c.path.clone());
}

/// The leaf changes one change of a stack made (for anchors).
pub fn change_files(cx: &Cx, c: &StackChange) -> Result<Vec<Change>> {
    let (now, before) = (cx.src.snapshot(&c.snapshot_id())?.tree, cx.src.snapshot(&c.parent_id())?.tree);
    Ok(changes::diff(&cx.src, before, now)?.0)
}
