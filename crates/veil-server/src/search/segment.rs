//! Search segments (milestone S15): immutable pieces of one shard's index.

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    sync::Arc,
};

use veil_core::ObjectId;

use crate::error::{Error, Result};

pub const MAGIC: &[u8] = b"veil-derived search-segment 1\n";

/// Document flags: the entry's kind (two bits), then what was indexed.
pub const KIND_FILE: u8 = 0;
pub const KIND_DIR: u8 = 1;
pub const KIND_LINK: u8 = 2;
pub const KIND_CONFLICT: u8 = 3;
pub const KIND_MASK: u8 = 3;
/// A secret (sealed entry): its path only, never its content.
pub const SEALED: u8 = 4;
/// A plain file of at most [`MAX_TEXT_BYTES`]: its content is searched (unless [`BINARY`]). Decided by the entry alone, so the shard's counts follow from its tree.
pub const TEXT: u8 = 8;
/// A [`TEXT`] file whose content holds a NUL byte (or is not a blob): not searched.
pub const BINARY: u8 = 16;

/// Most bytes of a file whose content is indexed (as a diff shows lines).
pub const MAX_TEXT_BYTES: u64 = 1 << 20;

/// One document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Doc {
    pub path: String,
    /// The entry's id (for example a blob or a sealed file's object), zero in name segments.
    pub id: ObjectId,
    pub size: u64,
    pub flags: u8,
}

impl Doc {
    /// Is its content searched?
    pub fn searchable(&self) -> bool {
        self.flags & TEXT != 0 && self.flags & BINARY == 0
    }
}

/// Compare paths in tree order: component by component, as a walk of the trees (sorted by name) meets them.
pub fn tree_cmp(a: &str, b: &str) -> Ordering {
    a.split('/').cmp(b.split('/'))
}

fn gram(a: u8, b: u8, c: u8) -> u32 {
    (a.to_ascii_lowercase() as u32) << 16 | (b.to_ascii_lowercase() as u32) << 8 | c.to_ascii_lowercase() as u32
}

/// The distinct trigrams of `text`, sorted.
pub fn grams(text: &[u8]) -> Vec<u32> {
    let mut out: Vec<u32> = text.windows(3).map(|w| gram(w[0], w[1], w[2])).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// A segment being built: documents in tree order.
#[derive(Default)]
pub struct Builder {
    docs: Vec<Doc>,
    dead: Vec<String>,
    grams: HashMap<u32, Vec<u32>>,
    /// Postings held (each a doc ordinal), and content bytes read.
    pub postings: usize,
    pub bytes: u64,
}

impl Builder {
    pub fn is_empty(&self) -> bool {
        self.docs.is_empty() && self.dead.is_empty()
    }

    /// Documents added.
    pub fn len(&self) -> usize {
        self.docs.len()
    }

    /// Add `doc` with the trigrams of its text (sorted, distinct). Docs come in tree order.
    pub fn add(&mut self, doc: Doc, grams: &[u32]) {
        debug_assert!(self.docs.last().is_none_or(|d| tree_cmp(&d.path, &doc.path) == Ordering::Less));
        let n = self.docs.len() as u32;
        for g in grams {
            self.grams.entry(*g).or_default().push(n);
        }
        self.postings += grams.len();
        self.docs.push(doc);
    }

    /// A tombstone: `path` is gone from the shard.
    pub fn delete(&mut self, path: String) {
        self.dead.push(path);
    }

    pub fn encode(mut self) -> Vec<u8> {
        self.dead.sort_by(|a, b| tree_cmp(a, b));
        self.dead.dedup();
        let out = encode_header(&self.docs, &self.dead);
        drop(self.docs);
        drop(self.dead);
        let mut grams: Vec<(u32, Vec<u32>)> = self.grams.drain().collect();
        drop(self.grams);
        grams.sort_unstable_by_key(|g| g.0);
        let gram_count = grams.len() as u32;
        let mut table = Vec::with_capacity(grams.len() * 16);
        let mut postings = Vec::with_capacity(self.postings.saturating_mul(2));
        for (g, list) in grams {
            append_gram(&mut table, &mut postings, g, &list);
        }
        finish_encoded(out, gram_count, table, postings)
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend(v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len() as u32);
    out.extend(s.as_bytes());
}

fn put_varint(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn encode_header(docs: &[Doc], dead: &[String]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    put_u32(&mut out, docs.len() as u32);
    for d in docs {
        put_str(&mut out, &d.path);
        out.extend(d.id.0);
        out.extend(d.size.to_le_bytes());
        out.push(d.flags);
    }
    put_u32(&mut out, dead.len() as u32);
    for p in dead {
        put_str(&mut out, p);
    }
    out
}

fn append_gram(table: &mut Vec<u8>, postings: &mut Vec<u8>, g: u32, list: &[u32]) {
    let start = postings.len() as u32;
    let mut last = 0u32;
    for &d in list {
        put_varint(postings, d - last);
        last = d;
    }
    put_u32(table, g);
    put_u32(table, start);
    put_u32(table, postings.len() as u32 - start);
    put_u32(table, list.len() as u32);
}

fn finish_encoded(mut out: Vec<u8>, gram_count: u32, table: Vec<u8>, postings: Vec<u8>) -> Vec<u8> {
    out.reserve_exact(4 + table.len() + postings.len());
    put_u32(&mut out, gram_count);
    out.extend_from_slice(&table);
    drop(table);
    out.extend_from_slice(&postings);
    out
}

/// A decoded segment.
pub struct Segment {
    pub docs: Vec<Doc>,
    by_path: HashMap<String, u32>,
    /// Plain files excluded from grep (large or binary), in document order.
    pub(super) skipped: Vec<u32>,
    pub dead: HashSet<String>,
    /// `(trigram, offset, length, count)`, sorted by trigram.
    grams: Vec<(u32, u32, u32, u32)>,
    postings: Vec<u8>,
    /// About the memory it holds.
    pub weight: usize,
}

fn corrupt() -> Error {
    Error::Other(anyhow::anyhow!("search segment: corrupt"))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(corrupt());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn str(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| corrupt())
    }
}

impl Segment {
    pub fn is_empty_encoded(raw: &[u8]) -> bool {
        raw.strip_prefix(MAGIC).is_some_and(|b| b.len() >= 8 && b[..8] == [0; 8])
    }

    pub fn decode(raw: &[u8]) -> Result<Segment> {
        let mut r = Reader(raw.strip_prefix(MAGIC).ok_or_else(corrupt)?);
        let n = r.u32()? as usize;
        let mut docs = Vec::with_capacity(n.min(raw.len() / 45));
        let mut weight = 0usize;
        let mut skipped = Vec::new();
        for o in 0..n {
            let path = r.str()?;
            let id = ObjectId(r.take(32)?.try_into().unwrap());
            let size = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
            let flags = r.take(1)?[0];
            weight += 2 * path.len() + 120;
            let doc = Doc { path, id, size, flags };
            if flags & (KIND_MASK | SEALED) == KIND_FILE && !doc.searchable() {
                skipped.push(o as u32);
            }
            docs.push(doc);
        }
        let nd = r.u32()? as usize;
        let mut dead = HashSet::with_capacity(nd.min(raw.len() / 4));
        for _ in 0..nd {
            let p = r.str()?;
            weight += p.len() + 48;
            dead.insert(p);
        }
        let ng = r.u32()? as usize;
        let mut grams = Vec::with_capacity(ng.min(raw.len() / 16));
        for _ in 0..ng {
            grams.push((r.u32()?, r.u32()?, r.u32()?, r.u32()?));
        }
        let postings = r.0.to_vec();
        let mut end = 0;
        let mut prev = None;
        for &(g, off, len, count) in &grams {
            if prev.is_some_and(|p| p >= g) || off != end || count == 0 || count > len {
                return Err(corrupt());
            }
            prev = Some(g);
            end = off.checked_add(len).ok_or_else(corrupt)?;
            let bytes = postings.get(off as usize..end as usize).ok_or_else(corrupt)?;
            let mut list = Posts { bytes, pos: 0, last: 0 };
            for i in 0..count {
                let last = list.last;
                let ordinal = list.next().ok_or_else(corrupt)?;
                if ordinal as usize >= n || (i > 0 && ordinal <= last) {
                    return Err(corrupt());
                }
            }
            if list.pos != bytes.len() {
                return Err(corrupt());
            }
        }
        if end as usize != postings.len() {
            return Err(corrupt());
        }
        let by_path = docs.iter().enumerate().map(|(i, d)| (d.path.clone(), i as u32)).collect();
        weight += grams.len() * 16 + postings.len() + skipped.capacity() * 4 + 256;
        Ok(Segment {
            docs,
            by_path,
            skipped,
            dead,
            grams,
            postings,
            weight,
        })
    }

    /// Does this segment hold a document or a tombstone at `path` (so that every older segment's document there is dead)?
    pub fn shadows(&self, path: &str) -> bool {
        self.by_path.contains_key(path) || self.dead.contains(path)
    }

    /// The ordinal of the document at `path`.
    pub fn find(&self, path: &str) -> Option<u32> {
        self.by_path.get(path).copied()
    }

    /// How many documents hold trigram `g` (a cost estimate).
    pub fn count(&self, g: u32) -> usize {
        match self.grams.binary_search_by_key(&g, |e| e.0) {
            Ok(i) => self.grams[i].3 as usize,
            Err(_) => 0,
        }
    }

    /// The ordinals of the documents holding trigram `g`, sorted.
    pub fn postings(&self, g: u32) -> Vec<u32> {
        self.posts(g).into_iter().flatten().collect()
    }

    /// Ordinals of the documents holding every trigram of `want` (sorted, distinct): `None` when `want` is empty (no narrowing).
    pub fn holding(&self, want: &[u32]) -> Option<Vec<u32>> {
        if want.is_empty() {
            return None;
        }
        let mut order: Vec<u32> = want.to_vec();
        order.sort_by_key(|g| self.count(*g));
        let mut set = self.postings(order[0]);
        for g in &order[1..] {
            if set.is_empty() {
                break;
            }
            let other = self.postings(*g);
            let mut j = 0;
            set.retain(|d| {
                while j < other.len() && other[j] < *d {
                    j += 1;
                }
                j < other.len() && other[j] == *d
            });
        }
        Some(set)
    }
}

/// Work a query does on postings and documents, checked against its deadline every 4,096 steps (BUG-1232): not part of an answer's `work` (its amount depends on how segments are laid out), only bounded by time.
pub struct Budget {
    pub deadline: std::time::Instant,
    steps: std::cell::Cell<u64>,
}

impl Budget {
    pub fn new(deadline: std::time::Instant) -> Budget {
        Budget {
            deadline,
            steps: std::cell::Cell::new(0),
        }
    }

    /// Count `n` steps; past the deadline, the query fails.
    pub fn step(&self, n: u64) -> Result<()> {
        let before = self.steps.get();
        self.steps.set(before + n);
        if (before >> 12) != ((before + n) >> 12) {
            self.check()?;
        }
        Ok(())
    }

    /// Fail if the deadline passed.
    pub fn check(&self) -> Result<()> {
        if std::time::Instant::now() > self.deadline {
            return Err(crate::query::graph::too_slow());
        }
        Ok(())
    }
}

/// The postings of one trigram, decoded as they are read.
pub struct Posts<'a> {
    bytes: &'a [u8],
    pos: usize,
    last: u32,
}

impl Iterator for Posts<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let (mut v, mut shift) = (0u32, 0u32);
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if shift == 28 && b > 0x0f {
                return None;
            }
            v |= ((b & 0x7f) as u32) << shift;
            if b & 0x80 == 0 {
                self.last = self.last.checked_add(v)?;
                return Some(self.last);
            }
            shift += 7;
        }
        None
    }
}

impl Segment {
    /// The postings of trigram `g`, if any document holds it.
    pub fn posts(&self, g: u32) -> Option<Posts<'_>> {
        let i = self.grams.binary_search_by_key(&g, |e| e.0).ok()?;
        let (_, off, len, _) = self.grams[i];
        Some(Posts {
            bytes: &self.postings[off as usize..(off + len) as usize],
            pos: 0,
            last: 0,
        })
    }

    /// The ordinals of the documents at or under `dir` (`""`: all) whose path is after `after` in tree order (`""`: from the first): one range, since documents are in tree order and a folder's paths are next to each other in it.
    pub fn range(&self, dir: &str, after: &str) -> (u32, u32) {
        let (mut lo, mut hi) = (0usize, self.docs.len());
        if !dir.is_empty() {
            lo = self.docs.partition_point(|d| tree_cmp(&d.path, dir) == Ordering::Less);
            let under = |p: &str| p == dir || (p.len() > dir.len() && p.starts_with(dir) && p.as_bytes()[dir.len()] == b'/');
            hi = lo + self.docs[lo..].partition_point(|d| under(&d.path));
        }
        if !after.is_empty() {
            lo = lo.max(self.docs.partition_point(|d| tree_cmp(&d.path, after) != Ordering::Greater));
        }
        (lo as u32, hi.max(lo) as u32)
    }
}

/// The ordinals in `[lo, hi)` of the documents holding every trigram of a set, in increasing order: the postings are intersected as they are decoded (each list advanced to the largest head), so taking the first `k` costs what reaching them costs, not every posting (BUG-1232).
pub struct Holding<'a> {
    lists: Vec<Posts<'a>>,
    heads: Vec<u32>,
    next: u32,
    lo: u32,
    hi: u32,
    started: bool,
    done: bool,
}

impl<'a> Holding<'a> {
    pub fn new(seg: &'a Segment, want: &[u32], lo: u32, hi: u32) -> Holding<'a> {
        let mut weighted: Vec<(usize, Posts<'a>)> = Vec::with_capacity(want.len());
        let mut done = lo >= hi;
        for g in want {
            match seg.posts(*g) {
                Some(p) => weighted.push((seg.count(*g), p)),
                None => done = true,
            }
        }
        weighted.sort_unstable_by_key(|(c, _)| *c);
        let lists: Vec<Posts<'a>> = weighted.into_iter().map(|(_, p)| p).collect();
        Holding {
            heads: vec![0; lists.len()],
            lists,
            next: lo,
            lo,
            hi,
            started: false,
            done,
        }
    }

    fn advance(&mut self, i: usize, to: u32, b: &Budget) -> Result<Option<u32>> {
        while self.heads[i] < to {
            let Some(v) = self.lists[i].next() else { return Ok(None) };
            b.step(1)?;
            self.heads[i] = v;
        }
        Ok(Some(self.heads[i]))
    }

    pub fn next(&mut self, b: &Budget) -> Result<Option<u32>> {
        if self.done {
            return Ok(None);
        }
        if self.lists.is_empty() {
            if self.next >= self.hi {
                self.done = true;
                return Ok(None);
            }
            self.next += 1;
            b.step(1)?;
            return Ok(Some(self.next - 1));
        }
        if !self.started {
            self.started = true;
            for i in 0..self.lists.len() {
                match self.lists[i].next() {
                    Some(v) => self.heads[i] = v,
                    None => {
                        self.done = true;
                        return Ok(None);
                    }
                }
                b.step(1)?;
                if self.advance(i, self.lo, b)?.is_none() {
                    self.done = true;
                    return Ok(None);
                }
            }
        } else {
            let past = self.heads[0] + 1;
            if self.advance(0, past, b)?.is_none() {
                self.done = true;
                return Ok(None);
            }
        }
        loop {
            let target = *self.heads.iter().max().expect("lists");
            if target >= self.hi {
                self.done = true;
                return Ok(None);
            }
            let mut all = true;
            for i in 0..self.lists.len() {
                match self.advance(i, target, b)? {
                    None => {
                        self.done = true;
                        return Ok(None);
                    }
                    Some(v) if v > target => {
                        all = false;
                        break;
                    }
                    Some(_) => {}
                }
            }
            if all {
                return Ok(Some(target));
            }
        }
    }
}

/// Merge consecutive segments `inputs` (oldest first) of one shard into one: live documents only (a document is dropped when a newer input, or `newer` — the segments after the inputs — shadows its path; in name segments also when an equal path is kept already), and tombstones unless `oldest` (the inputs include the shard's oldest segment, so nothing older is left to shadow). Returns the encoding and how many documents were dropped.
pub fn merge(inputs: &[Arc<Segment>], newer: &dyn Fn(&str) -> bool, oldest: bool) -> (Vec<u8>, u64) {
    let mut kept: Vec<(usize, u32)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut dropped = 0u64;
    for (i, s) in inputs.iter().enumerate().rev() {
        for (o, d) in s.docs.iter().enumerate() {
            let shadowed = newer(&d.path) || inputs[i + 1..].iter().any(|n| n.shadows(&d.path)) || seen.contains(d.path.as_str());
            if shadowed {
                dropped += 1;
            } else {
                seen.insert(&d.path);
                kept.push((i, o as u32));
            }
        }
    }
    kept.sort_by(|a, b| tree_cmp(&inputs[a.0].docs[a.1 as usize].path, &inputs[b.0].docs[b.1 as usize].path));
    let mut map: Vec<Vec<Option<u32>>> = inputs.iter().map(|s| vec![None; s.docs.len()]).collect();
    let mut docs = Vec::with_capacity(kept.len());
    for (n, (i, o)) in kept.iter().enumerate() {
        map[*i][*o as usize] = Some(n as u32);
        docs.push(inputs[*i].docs[*o as usize].clone());
    }
    drop(kept);
    let mut dead: Vec<String> = if oldest {
        Vec::new()
    } else {
        inputs.iter().flat_map(|s| s.dead.iter()).filter(|p| !seen.contains(p.as_str())).cloned().collect()
    };
    drop(seen);
    dead.sort_by(|a, b| tree_cmp(a, b));
    dead.dedup();
    let out = encode_header(&docs, &dead);
    drop(docs);
    drop(dead);

    let mut cursors = vec![0usize; inputs.len()];
    let mut table = Vec::new();
    let mut postings = Vec::new();
    let mut list = Vec::new();
    let mut gram_count = 0u32;
    loop {
        let mut next_g: Option<u32> = None;
        for (i, s) in inputs.iter().enumerate() {
            if let Some(&(g, ..)) = s.grams.get(cursors[i]) {
                next_g = Some(next_g.map_or(g, |cur| cur.min(g)));
            }
        }
        let Some(g) = next_g else { break };
        list.clear();
        for (i, s) in inputs.iter().enumerate() {
            while let Some(&(cg, off, len, _)) = s.grams.get(cursors[i]) {
                if cg != g {
                    break;
                }
                cursors[i] += 1;
                let p = Posts {
                    bytes: &s.postings[off as usize..(off + len) as usize],
                    pos: 0,
                    last: 0,
                };
                for o in p {
                    if let Some(mapped) = map[i].get(o as usize).copied().flatten() {
                        list.push(mapped);
                    }
                }
            }
        }
        if !list.is_empty() {
            list.sort_unstable();
            append_gram(&mut table, &mut postings, g, &list);
            gram_count += 1;
        }
    }
    (finish_encoded(out, gram_count, table, postings), dropped)
}

fn cache_key(project: i64, id: &ObjectId) -> ObjectId {
    let mut h = blake3::Hasher::new();
    h.update(b"search-segment");
    h.update(&project.to_le_bytes());
    h.update(&id.0);
    ObjectId(*h.finalize().as_bytes())
}

/// Segment `id` of `project`, from [`crate::Hub::segments`] or the store.
pub fn load(src: &crate::sync::Source, id: &ObjectId) -> Result<Arc<Segment>> {
    let k = cache_key(src.project, id);
    if let Some(s) = src.hub.segments.get(&k) {
        return Ok(s);
    }
    let raw = src.raw_ephemeral(id)?;
    let s = Arc::new(Segment::decode(&raw)?);
    src.hub.segments.insert_scoped(k, src.project, s.clone(), s.weight);
    Ok(s)
}

/// Segment `id` of `project` for background compaction or migration: hits [`crate::Hub::segments`] when already resident, otherwise decodes without inserting transient inputs into the cache (BUG-2663).
pub fn load_uncached(src: &crate::sync::Source, id: &ObjectId) -> Result<Arc<Segment>> {
    let k = cache_key(src.project, id);
    if let Some(s) = src.hub.segments.get(&k) {
        return Ok(s);
    }
    let raw = src.raw_ephemeral(id)?;
    Ok(Arc::new(Segment::decode(&raw)?))
}

/// Forget decoded segments on `hub` (the tests' restart).
pub fn clear_cache(hub: &crate::Hub) {
    hub.segments.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(p: &str) -> Doc {
        Doc {
            path: p.into(),
            id: ObjectId([1; 32]),
            size: 3,
            flags: TEXT,
        }
    }

    #[test]
    fn tree_order_is_the_walk_order() {
        let mut v = vec!["a-c", "a/b", "a", "b", "a/b/c", "a.d"];
        v.sort_by(|a, b| tree_cmp(a, b));
        assert_eq!(v, vec!["a", "a/b", "a/b/c", "a-c", "a.d", "b"]);
    }

    #[test]
    fn segments_round_trip_and_merge() {
        let mut b = Builder::default();
        b.add(doc("a/x"), &grams(b"hello world"));
        b.add(doc("a/y"), &grams(b"Hello there"));
        b.delete("gone".into());
        let s1 = Arc::new(Segment::decode(&b.encode()).unwrap());
        assert_eq!(s1.holding(&grams(b"hel")).unwrap(), vec![0, 1]);
        assert_eq!(s1.holding(&grams(b"world")).unwrap(), vec![0]);
        assert!(s1.holding(&[]).is_none());
        assert!(s1.shadows("gone") && s1.shadows("a/x") && !s1.shadows("a/z"));
        let mut b = Builder::default();
        b.add(doc("a/x"), &grams(b"bye"));
        b.delete("a/y".into());
        let s2 = Arc::new(Segment::decode(&b.encode()).unwrap());
        let (raw, dropped) = merge(&[s1.clone(), s2.clone()], &|_| false, false);
        assert_eq!(dropped, 2);
        assert!(!Segment::is_empty_encoded(&raw));
        let m = Segment::decode(&raw).unwrap();
        assert_eq!(m.docs.len(), 1);
        assert_eq!(m.holding(&grams(b"bye")).unwrap(), vec![0]);
        assert!(m.holding(&grams(b"hello")).unwrap().is_empty());
        assert!(m.dead.contains("gone") && m.dead.contains("a/y"));
        let (raw, _) = merge(&[s1, s2], &|p| p == "a/x", true);
        assert!(Segment::is_empty_encoded(&raw));
        let m = Segment::decode(&raw).unwrap();
        assert!(m.docs.is_empty() && m.dead.is_empty());
    }

    #[test]
    fn streaming_merge_matches_reference_encoding() {
        let mut segs = Vec::new();
        let mut live = std::collections::BTreeMap::new();
        let mut deleted = HashSet::new();
        let mut added = 0;
        for (seg_idx, delete) in [23, 0, 8, 5].into_iter().enumerate() {
            let mut b = Builder::default();
            let path = |slot: usize| format!("dir_{}/file_{slot:02}.rs", slot % 4);
            let mut items: Vec<_> = (0..8usize)
                .map(|j| {
                    let slot = (j * 3 + seg_idx * 5) % 24;
                    let body = format!("common_token seg_{seg_idx}_item_{j} slot_{slot:02} alpha_{}", (slot * 7) % 11);
                    (path(slot), body)
                })
                .collect();
            items.sort_by(|a, b| tree_cmp(&a.0, &b.0));
            for (p, body) in items {
                b.add(doc(&p), &grams(body.as_bytes()));
                deleted.remove(&p);
                live.insert(p, body);
                added += 1;
            }
            let gone = path(delete);
            if seg_idx == 3 {
                assert!(live.contains_key("dir_1/file_05.rs"));
            }
            live.remove(&gone);
            b.delete(gone.clone());
            deleted.insert(gone);
            segs.push(Arc::new(Segment::decode(&b.encode()).unwrap()));
        }
        let newer = |p: &str| p.ends_with("03.rs");
        live.retain(|p, _| !newer(p));
        for oldest in [false, true] {
            let (got_raw, got_dropped) = merge(&segs, &newer, oldest);
            let mut expected = Builder::default();
            for (p, body) in &live {
                expected.add(doc(p), &grams(body.as_bytes()));
            }
            if !oldest {
                for p in &deleted {
                    expected.delete(p.clone());
                }
            }
            let merged = Segment::decode(&got_raw).unwrap();
            assert!(merged.find("dir_1/file_05.rs").is_none());
            assert_eq!(merged.dead.contains("dir_1/file_05.rs"), !oldest);
            assert_eq!(got_dropped, (added - live.len()) as u64);
            assert_eq!(got_raw, expected.encode(), "oldest={oldest}: streaming merge must match reference encoding byte-for-byte");
        }
    }

    #[test]
    fn zero_ordinal_and_multibyte_delta() {
        let mut b = Builder::default();
        let g = grams(b"abc");
        for n in 0..=128 {
            b.add(doc(&format!("{n:03}")), if n == 0 || n == 128 { &g } else { &[] });
        }
        let raw = b.encode();
        assert!(raw.ends_with(&[0, 0x80, 1]));
        let s = Segment::decode(&raw).unwrap();
        assert_eq!(s.postings(g[0]), [0, 128]);
        assert_eq!(s.posts(g[0]).unwrap().collect::<Vec<_>>(), [0, 128]);
    }

    #[test]
    fn long_posting_skip_polls_before_reaching_the_cursor() {
        let mut b = Builder::default();
        let g = grams(b"abc");
        for n in 0..10_000 {
            b.add(doc(&format!("{n:05}")), &g);
        }
        let s = Segment::decode(&b.encode()).unwrap();
        let budget = Budget::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
        let mut h = Holding::new(&s, &g, 9_000, 10_000);
        assert!(h.next(&budget).is_err());
        assert_eq!(budget.steps.get(), 4096);
        assert_eq!(h.lists[0].pos, 4096);
    }

    #[test]
    fn holding_streams_the_intersection() {
        let mut b = Builder::default();
        let texts = ["abcdef", "xyz", "abcxyz", "zzabc", "abc", "nothing"];
        let paths = ["a", "a/b", "a/b/c", "a-c", "b", "c"];
        for (p, t) in paths.iter().zip(texts) {
            b.add(doc(p), &grams(t.as_bytes()));
        }
        let s = Segment::decode(&b.encode()).unwrap();
        let budget = Budget::new(std::time::Instant::now() + std::time::Duration::from_secs(60));
        let all = |want: &[u32], lo: u32, hi: u32| {
            let mut h = Holding::new(&s, want, lo, hi);
            let mut out = Vec::new();
            while let Some(o) = h.next(&budget).unwrap() {
                out.push(o);
            }
            out
        };
        let n = s.docs.len() as u32;
        assert_eq!(all(&grams(b"abc"), 0, n), s.holding(&grams(b"abc")).unwrap());
        assert_eq!(all(&grams(b"abcxyz"), 0, n), vec![2]);
        assert_eq!(all(&grams(b"abc"), 1, 3), vec![2]);
        assert_eq!(all(&[], 2, 4), vec![2, 3]);
        assert!(all(&grams(b"qqq"), 0, n).is_empty());
        assert_eq!(s.range("a", ""), (0, 3));
        assert_eq!(s.range("a/b", ""), (1, 3));
        assert_eq!(s.range("", "a/b"), (2, n));
        assert_eq!(s.range("a", "a/b/c"), (3, 3));
        assert_eq!(s.range("missing", ""), (6, 6));
    }

    #[test]
    fn corrupt_segments_are_refused() {
        let mut b = Builder::default();
        b.add(doc("a"), &grams(b"abcdef"));
        let raw = b.encode();
        for n in [0, MAGIC.len(), MAGIC.len() + 3, raw.len() - 1] {
            assert!(Segment::decode(&raw[..n]).is_err(), "{n}");
        }
        let mut bad = raw.clone();
        *bad.last_mut().unwrap() = 0x80;
        assert!(Segment::decode(&bad).is_err());
        let mut bad = raw.clone();
        let last_count = bad.len() - grams(b"abcdef").len() - 4;
        bad[last_count..last_count + 4].copy_from_slice(&2u32.to_le_bytes());
        assert!(Segment::decode(&bad).is_err());
        assert!(Segment::decode(b"veil-derived search-segment 1\n\xff\xff\xff\xff").is_err());
    }
}
