//! Each snapshot records its changed paths against its first parent, the old and new entries,
//! possible sources of added files and the last change along each parent's history.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use veil_core::{
    hub::project::{Change, Node, TreeSource},
    object::{EntryKind, Object, TreeEntry, Visibility},
    tree::MAX_TREE_DEPTH,
    ObjectId,
};

use crate::{
    error::{Error, Result},
    sync::Source,
};

/// `graph.changed` for a snapshot that changed no path.
pub const NONE: &str = "none";
/// `graph.changed` above [`MAX_PATHS`].
pub const MANY: &str = "many";
/// `graph.changed` for a snapshot on an embargo line. Indexing waits for release.
pub const WITHHELD: &str = "withheld";

/// Most paths one changed-paths object lists.
pub const MAX_PATHS: usize = 100_000;
/// Most sources kept for one added path (the best ones): bounds the object at 16 sources a path whatever a change holds.
pub const MAX_SOURCES: usize = 16;
/// Similarity: largest file compared, most added and deleted files of one change, most line comparisons, and the lowest score kept.
pub const SIMILAR_MAX_BYTES: u64 = 1 << 20;
pub const SIMILAR_MAX_FILES: usize = 1_000;
pub const SIMILAR_BUDGET: u64 = 20_000_000;
pub const SIMILAR_MIN: u32 = 50;
/// Similarity: most memory its tables of line hashes take at once (the deleted files' and the added file being compared: BUG-1077), and most bytes read for one change (BUG-1072).
pub const SIMILAR_MAX_HELD: u64 = 16 << 20;
pub const SIMILAR_MAX_READ: u64 = 64 << 20;
/// Most similarity passes running at once in the process (BUG-1077): with [`SIMILAR_MAX_HELD`], what rename detection holds in all, whatever the number of queries and derivations.
pub const SIMILAR_AT_ONCE: usize = 4;

const MAGIC: &[u8] = b"veil-derived changed-paths 1\n";

/// One snapshot's changed paths.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    /// Sorted by path.
    pub paths: Vec<PathChange>,
    /// Similarity was computed for the whole change (false above the caps).
    pub similar: bool,
    /// Folders that changed with no leaf changing below them (an empty folder added or removed, a folder entry's metadata), deepest only: listed under the lines deciding them (BUG-871).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathChange {
    pub path: String,
    pub old: Option<TreeEntry>,
    pub new: Option<TreeEntry>,
    /// Per parent, in order: the snapshot that last changed this path along that parent's first parents (`None`: never).
    pub prev: Vec<Option<ObjectId>>,
    /// For an added file: where it may have come from, best first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<From>,
    /// More than [`MAX_SOURCES`] sources: `from` holds the best ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capped: bool,
}

/// A source of an added file: a path the same change deleted (a rename) or modified (a copy).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct From {
    pub path: String,
    /// 100 for the same object; else the share of lines in common, in %.
    pub score: u32,
}

// The optional marker keeps the v1 JSON readable by older servers. Scores
// written before it counted a phantom line after a final LF. Readers must
// recompute those sources, even when the old list had no matches.
#[derive(Serialize, Deserialize)]
struct StoredChanged<P, D: AsRef<[String]>> {
    paths: P,
    similar: bool,
    #[serde(default, skip_serializing_if = "empty_dirs")]
    dirs: D,
    #[serde(default)]
    line_scores: bool,
}

fn empty_dirs<D: AsRef<[String]>>(dirs: &D) -> bool {
    dirs.as_ref().is_empty()
}

impl Changed {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        let stored = StoredChanged { paths: &self.paths, similar: self.similar, dirs: &self.dirs, line_scores: true };
        out.extend(serde_json::to_vec(&stored).expect("changed paths serialise"));
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Changed> {
        let body = raw
            .strip_prefix(MAGIC)
            .ok_or_else(|| Error::Other(anyhow::anyhow!("not a changed-paths object")))?;
        let stored: StoredChanged<Vec<PathChange>, Vec<String>> = serde_json::from_slice(body).map_err(|e| Error::Other(e.into()))?;
        Ok(Changed { paths: stored.paths, similar: stored.similar && stored.line_scores, dirs: stored.dirs })
    }
}

pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn tree_of(src: &dyn TreeSource, e: &TreeEntry) -> Result<Option<std::sync::Arc<veil_core::object::Tree>>> {
    if e.kind != EntryKind::Dir {
        return Ok(None);
    }
    Ok(match src.node(&e.id)? {
        Node::Tree(t, _) => Some(t),
        Node::Leaf => None,
    })
}

/// Every leaf that differs between real trees `old` and `new`, sorted by path; and the folders that differ with no leaf differing below them, deepest only (`""` when only the root's own encoding differs).
pub fn diff(src: &dyn TreeSource, old: ObjectId, new: ObjectId) -> Result<(Vec<Change>, Vec<String>)> {
    let mut out = Vec::new();
    let mut dirs = Vec::new();
    if old != new {
        let root = |id: &ObjectId| -> Result<Option<std::sync::Arc<veil_core::object::Tree>>> {
            Ok(match src.node(id)? {
                Node::Tree(t, _) => Some(t),
                Node::Leaf => None,
            })
        };
        walk(src, "", root(&old)?.as_deref(), root(&new)?.as_deref(), &mut out, &mut dirs, 0)?;
        if out.is_empty() && dirs.is_empty() {
            dirs.push(String::new());
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    dirs.sort();
    Ok((out, dirs))
}

/// Merge two name-sorted entry lists, skipping identical entries.
pub(crate) fn differing_entries<'a>(
    old: &'a [TreeEntry],
    new: &'a [TreeEntry],
) -> impl Iterator<Item = (&'a str, Option<&'a TreeEntry>, Option<&'a TreeEntry>)> {
    use std::cmp::Ordering;
    let (mut old, mut new) = (old.iter().peekable(), new.iter().peekable());
    std::iter::from_fn(move || loop {
        let order = match (old.peek(), new.peek()) {
            (Some(a), Some(b)) => a.name.cmp(&b.name),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => return None,
        };
        let (a, b) = match order {
            Ordering::Less => (old.next(), None),
            Ordering::Greater => (None, new.next()),
            Ordering::Equal => (old.next(), new.next()),
        };
        if a != b {
            return Some((a.or(b)?.name.as_str(), a, b));
        }
    })
}

fn walk(
    src: &dyn TreeSource,
    dir: &str,
    old: Option<&veil_core::object::Tree>,
    new: Option<&veil_core::object::Tree>,
    out: &mut Vec<Change>,
    dirs: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(Error::Other(anyhow::anyhow!("tree nested deeper than {MAX_TREE_DEPTH} directories")));
    }
    let oe = old.map(|t| t.entries.as_slice()).unwrap_or_default();
    let ne = new.map(|t| t.entries.as_slice()).unwrap_or_default();
    for (name, o, n) in differing_entries(oe, ne) {
        let path = join(dir, name);
        let (leaves, folders) = (out.len(), dirs.len());
        let ot = match o {
            Some(e) => tree_of(src, e)?,
            None => None,
        };
        let nt = match n {
            Some(e) => tree_of(src, e)?,
            None => None,
        };
        let ol = if ot.is_some() { None } else { o.cloned() };
        let nl = if nt.is_some() { None } else { n.cloned() };
        if (ot.is_some() || nt.is_some()) && ot.as_ref().map(|t| t.as_ref()) != nt.as_ref().map(|t| t.as_ref()) {
            walk(src, &path, ot.as_deref(), nt.as_deref(), out, dirs, depth + 1)?;
        }
        if ol.is_some() || nl.is_some() {
            out.push(Change { path, old: ol, new: nl });
        } else if out.len() == leaves && dirs.len() == folders {
            dirs.push(path);
        }
    }
    Ok(())
}

type Lines = (HashMap<[u8; 8], u32>, u64);

fn text_lines(src: &Source, e: &TreeEntry) -> Result<(Option<Lines>, u64)> {
    if e.kind != EntryKind::File || e.visibility != Visibility::Public || e.size > SIMILAR_MAX_BYTES {
        return Ok((None, 0));
    }
    let raw = src.raw(&e.id)?;
    let read = raw.len() as u64;
    if !Object::is_blob_raw(&raw) {
        return Ok((None, read));
    }
    let Object::Blob(bytes) = Object::decode(&raw)? else { return Ok((None, read)) };
    if bytes.len() as u64 > SIMILAR_MAX_BYTES || bytes.contains(&0) {
        return Ok((None, read));
    }
    Ok((Some(line_counts(&bytes)), read))
}

fn line_counts(bytes: &[u8]) -> Lines {
    let mut lines: HashMap<[u8; 8], u32> = HashMap::new();
    let mut n = 0u64;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let h: [u8; 8] = blake3::hash(line).as_bytes()[..8].try_into().unwrap();
        *lines.entry(h).or_default() += 1;
        n += 1;
    }
    (lines, n)
}

fn table_bytes(t: &Lines) -> u64 {
    t.0.capacity() as u64 * 8 / 7 * 13 + 64
}

static SIMILAR_RUNNING: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static SIMILAR_FREED: std::sync::Condvar = std::sync::Condvar::new();

struct SimilarSlot;

impl SimilarSlot {
    fn take(tick: &dyn Fn() -> Result<()>) -> Result<SimilarSlot> {
        loop {
            {
                let n = SIMILAR_RUNNING.lock().unwrap();
                let (mut n, _) = SIMILAR_FREED
                    .wait_timeout_while(n, std::time::Duration::from_millis(50), |n| *n >= SIMILAR_AT_ONCE)
                    .unwrap();
                if *n < SIMILAR_AT_ONCE {
                    *n += 1;
                    return Ok(SimilarSlot);
                }
            }
            tick()?;
        }
    }
}

impl Drop for SimilarSlot {
    fn drop(&mut self) {
        *SIMILAR_RUNNING.lock().unwrap() -= 1;
        SIMILAR_FREED.notify_one();
    }
}

/// The sources of each added file in `changes` (the same order), whether each list was capped, and whether similarity was computed for the whole of `changes`. A function of `changes` alone: run on the part a viewer may read, it gives what a project holding only that part would hold.
pub fn sources(src: &Source, changes: &[Change]) -> Result<(Vec<Vec<From>>, Vec<bool>, bool)> {
    sources_with(src, changes, &|| Ok(()))
}

/// [`sources`], calling `tick` before each file it reads (the query API counts the reads and stops at its deadline). Memory and reading are bounded (BUG-1072, BUG-1077): the deleted files' tables of line hashes are held, and with the added file's being compared take at most [`SIMILAR_MAX_HELD`] bytes; each added file is read, compared and dropped; at most [`SIMILAR_MAX_READ`] bytes are read in all; and at most [`SIMILAR_AT_ONCE`] passes run at once in the process. Past either bound, similarity is skipped for the whole change (`similar: false`), as past the file and comparison caps: a function of the change alone.
pub fn sources_with(src: &Source, changes: &[Change], tick: &dyn Fn() -> Result<()>) -> Result<(Vec<Vec<From>>, Vec<bool>, bool)> {
    let file_like = |e: &TreeEntry| e.kind.holds_blob();
    let adds: Vec<usize> = (0..changes.len())
        .filter(|&i| changes[i].old.is_none() && changes[i].new.as_ref().is_some_and(file_like))
        .collect();
    let mut by_id: HashMap<ObjectId, (Vec<usize>, Vec<usize>)> = HashMap::new();
    for (i, c) in changes.iter().enumerate() {
        if let Some(o) = c.old.as_ref().filter(|o| file_like(o)) {
            let e = by_id.entry(o.id).or_default();
            if c.new.is_none() { &mut e.0 } else { &mut e.1 }.push(i);
        }
    }
    let mut found: HashMap<usize, Vec<(u32, bool, usize)>> = HashMap::new();
    for &a in &adds {
        let id = changes[a].new.as_ref().unwrap().id;
        if let Some((del, modified)) = by_id.get(&id) {
            let list = found.entry(a).or_default();
            for &s in del.iter().chain(modified).take(MAX_SOURCES + 1) {
                list.push((100, changes[s].new.is_none(), s));
            }
        }
    }
    let deleted: Vec<usize> = (0..changes.len())
        .filter(|&i| changes[i].new.is_none() && changes[i].old.as_ref().is_some_and(|o| o.kind == EntryKind::File))
        .collect();
    let added_files: Vec<usize> = adds.iter().copied().filter(|&a| changes[a].new.as_ref().unwrap().kind == EntryKind::File).collect();
    let mut similar = true;
    if !deleted.is_empty() && !added_files.is_empty() {
        if deleted.len() > SIMILAR_MAX_FILES || added_files.len() > SIMILAR_MAX_FILES {
            similar = false;
        } else {
            let _slot = SimilarSlot::take(tick)?;
            let mut read = 0u64;
            let mut held_bytes = 0u64;
            let mut held: HashMap<usize, Lines> = HashMap::new();
            for &d in &deleted {
                tick()?;
                let (t, r) = text_lines(src, changes[d].old.as_ref().unwrap())?;
                read += r;
                held_bytes += t.as_ref().map_or(0, table_bytes);
                if read > SIMILAR_MAX_READ || held_bytes > SIMILAR_MAX_HELD {
                    similar = false;
                    break;
                }
                if let Some(t) = t {
                    held.insert(d, t);
                }
            }
            let mut budget = SIMILAR_BUDGET;
            let mut extra: Vec<(usize, u32, usize)> = Vec::new();
            'pairs: for &a in added_files.iter().filter(|_| similar) {
                tick()?;
                let (t, r) = text_lines(src, changes[a].new.as_ref().unwrap())?;
                read += r;
                if read > SIMILAR_MAX_READ || held_bytes + t.as_ref().map_or(0, table_bytes) > SIMILAR_MAX_HELD {
                    similar = false;
                    break;
                }
                let Some((la, na)) = t else { continue };
                let (la, na) = (&la, &na);
                for &d in &deleted {
                    let Some((ld, nd)) = held.get(&d) else { continue };
                    if changes[a].new.as_ref().unwrap().id == changes[d].old.as_ref().unwrap().id {
                        continue;
                    }
                    if *na == 0 || *nd == 0 || 200 * na.min(nd) < u64::from(SIMILAR_MIN) * (na + nd) {
                        continue;
                    }
                    let (small, large) = if la.len() <= ld.len() { (la, ld) } else { (ld, la) };
                    let cost = small.len() as u64;
                    if cost > budget {
                        similar = false;
                        break 'pairs;
                    }
                    budget -= cost;
                    let common: u64 = small.iter().map(|(h, c)| u64::from((*c).min(large.get(h).copied().unwrap_or(0)))).sum();
                    let score = (200 * common / (na + nd)) as u32;
                    if score >= SIMILAR_MIN {
                        extra.push((a, score, d));
                    }
                }
            }
            if similar {
                for (a, score, d) in extra {
                    found.entry(a).or_default().push((score, true, d));
                }
            }
        }
    }
    let mut from = vec![Vec::new(); changes.len()];
    let mut capped = vec![false; changes.len()];
    for (a, mut list) in found {
        list.sort_by(|x, y| y.0.cmp(&x.0).then(y.1.cmp(&x.1)).then(changes[x.2].path.cmp(&changes[y.2].path)));
        if list.len() > MAX_SOURCES {
            list.truncate(MAX_SOURCES);
            capped[a] = true;
        }
        from[a] = list
            .into_iter()
            .map(|(score, _, s)| From {
                path: changes[s].path.clone(),
                score,
            })
            .collect();
    }
    Ok((from, capped, similar))
}

/// The entry at `path` in real tree `tree`.
pub fn entry_at(src: &dyn TreeSource, tree: &ObjectId, path: &str) -> Result<Option<TreeEntry>> {
    Ok(entry_at_core(src, tree, path)?)
}

pub(crate) fn entry_at_core(src: &dyn TreeSource, tree: &ObjectId, path: &str) -> veil_core::Result<Option<TreeEntry>> {
    let mut cur = *tree;
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        let Node::Tree(t, _) = src.node(&cur)? else {
            return Ok(None);
        };
        let Some(e) = t.get(part) else {
            return Ok(None);
        };
        if parts.peek().is_none() {
            return Ok(Some(e.clone()));
        }
        cur = e.id;
    }
    Ok(None)
}

/// The key of `path` in `file_history`.
pub fn path_key(path: &str) -> String {
    let h = blake3::derive_key(PATH_KEY_CONTEXT, path.as_bytes());
    hex::encode(&h[..16])
}

const PATH_KEY_CONTEXT: &str = "veil 2026 hub derive path-key v1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similarity_counts_real_lines_only() {
        let (red, n) = line_counts(b"red\n");
        let (blue, m) = line_counts(b"blue\n");
        assert_eq!((n, m), (1, 1));
        assert!(red.keys().all(|k| !blue.contains_key(k)));
        assert_eq!(line_counts(b"red"), (red, 1));
        assert_eq!(line_counts(b""), (HashMap::new(), 0));
        let (blank, n) = line_counts(b"\n\n");
        assert_eq!((n, blank.len()), (2, 1));
        assert_eq!(blank.values().next(), Some(&2));
    }

    #[test]
    fn legacy_source_scores_are_recomputed() {
        let legacy = b"veil-derived changed-paths 1\n{\"paths\":[],\"similar\":true}";
        assert!(!Changed::decode(legacy).unwrap().similar);
        let current = Changed { similar: true, ..Default::default() };
        let raw = current.encode();
        assert_eq!(Changed::decode(&raw).unwrap(), current);
        assert_eq!(serde_json::from_slice::<Changed>(raw.strip_prefix(MAGIC).unwrap()).unwrap(), current);
    }

    #[test]
    fn merging_sorted_entries_skips_exact_matches_and_keeps_both_sides() {
        let entry = |name, n| TreeEntry::dir(name, ObjectId([n; 32]));
        let old = [entry("a", 0), entry("c", 1), entry("d", 2), entry("e", 3)];
        let new = [entry("b", 0), entry("c", 1), entry("d", 4), entry("f", 5)];
        assert_eq!(differing_entries(&old, &new).collect::<Vec<_>>(), [
            ("a", Some(&old[0]), None),
            ("b", None, Some(&new[0])),
            ("d", Some(&old[2]), Some(&new[2])),
            ("e", Some(&old[3]), None),
            ("f", None, Some(&new[3])),
        ]);
        assert_eq!(differing_entries(&old, &[]).count(), old.len());
    }
}
