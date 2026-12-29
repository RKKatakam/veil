//! The history index: each snapshot's **generation**, kept as a
//! device-local cache so that graph queries stop at the part of the
//! history they need instead of reading all of it.
//!
//! The generation is a *corrected commit date* (Git's generation v2): the
//! larger of the snapshot's own timestamp (milliseconds, clamped to 0 ..=
//! [`MAX_STAMP`]) and 1 plus the largest generation of its parents present
//! in the store ([`generation`]). At a thin-clone boundary a higher
//! generation supplied by the server takes precedence. Along
//! every parent edge it strictly decreases, so a walk looking for `a` below
//! `b` can stop at every snapshot whose generation is below `a`'s: none of
//! that snapshot's ancestors can be `a`. That is the only property the walks
//! rely on, and it holds whatever timestamps authors chose: a timestamp in
//! the future or the past only makes some walk read more, never answer
//! wrongly. Following timestamps, walks stop at what is older than what
//! they look for, which a plain topological level cannot do for an old
//! branch or an old tag.
//!
//! A second derived fact rides along: whether a snapshot or any ancestor
//! has `embargo` set ([`FLAG_EMBARGO_LINE`]), so that the embargo checks
//! skip every line that does not build on an embargoed merge.
//!
//! **What the index trusts.** Walks read every snapshot they visit from the
//! store, and take its parents from the object, never from the index. The
//! index supplies only generations (to stop early), change ids (to find
//! candidates for a change-id prefix, confirmed against the store) and
//! flags for an embargo here, an embargo anywhere on this line, and a
//! missing parent anywhere on this line. Generations computed without a
//! needed boundary value stay in memory as lower bounds for inexact walks.
//!
//! **A parent that arrives later.** A parent that is not in the store (the
//! withheld fix of an unreleased embargo on a public clone, or history not
//! pulled yet) does not contribute to the locally computed generation.
//! If that parent arrives later, it may have a larger generation than
//! its indexed child, which would break the property above. Every layer
//! therefore lists the parents that were missing when its entries were
//! computed, and the index is dropped and rebuilt as soon as one of them is
//! present (checked when the index is opened, after every commit, and on
//! [`crate::Repo::reload`]).
//!
//! **Files** (`.veil/index/graph/`), never synced, never copied out of
//! `.veil/` by any command:
//!
//! ```text
//! L-<epoch>-<lo>-<hi>.vcg   a layer holding the entries appended in slots lo..=hi
//! E-<epoch>                 an empty marker: layers of older epochs are void
//! ```
//!
//! A layer is created with `create_new_unsynced` (exclusive, never
//! synced: a power loss can leave it missing, empty or torn, which its
//! checksum catches), so appenders never overwrite one another: an appender that loses a slot reads the winner's layer and
//! tries the next slot. Readers use the newest epoch, and take its longest
//! layer starting at slot 0, then the longest starting right after it, and
//! so on. Small layers are merged geometrically into larger ones, which are
//! preferred by the same rule; the merged-away files are removed
//! afterwards. Every entry's parents are in the same layer or an earlier
//! one. Dropping the index (a layer that fails its checksum or bounds
//! checks, or a missing parent that arrived) creates the next epoch's marker
//! before removing the old layers, so a layer appended concurrently from
//! the old ones is never mixed into the new chain. Entries are then
//! computed again from the store: the index is never required.
//!
//! Layer encoding (integers little-endian):
//!
//! ```text
//! "VEILCG03" | count u32 | missing u32
//! | ids [count × 32], ascending
//! | records [count × (generation u64 | change id [16] | flags u8)]
//! | missing parents [missing × 32]
//! | BLAKE3 of everything before
//! ```

use std::{
    collections::{BinaryHeap, HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};

use crate::{
    error::Result,
    id::{ChangeId, ObjectId},
    object::Snapshot,
    repo::Repo,
    vfs::StorageBackend,
    vpath::VPath,
};

const MAGIC: &[u8; 8] = b"VEILCG03";
const DIR: &str = ".veil/index/graph";
const HEADER: usize = 8 + 4 + 4;
const REC: usize = 8 + 16 + 1;
/// Flag: the snapshot's `embargo` field is set.
pub const FLAG_EMBARGO: u8 = 1;
/// Flag: the snapshot or one of its ancestors in the store has [`FLAG_EMBARGO`].
pub const FLAG_EMBARGO_LINE: u8 = 2;
/// Flag: the snapshot or one of its ancestors has an unheld parent across a thin-clone boundary.
pub const FLAG_UNHELD: u8 = 4;

/// The most missing parents [`GraphIndex::missing_below`] lists.
pub const MAX_MISSING: usize = 4096;

/// A generation (see the module docs).
pub type Gen = u64;

/// The largest timestamp a generation counts: later ones count as this. A timestamp is the author's choice (BUG-866), so it is clamped, and adding one per edge never overflows.
pub const MAX_STAMP: i64 = i64::MAX / 4;

/// The generation of a snapshot dated `timestamp` whose parents have generations `parents`: the larger of its clamped timestamp and one more than its highest parent's (0 for a snapshot with no parents and a timestamp of 0 or less). Strictly greater than every parent's.
pub fn generation(timestamp: i64, parents: impl IntoIterator<Item = Gen>) -> Gen {
    const MAX_GEN: Gen = i64::MAX as Gen;
    let stamp = timestamp.clamp(0, MAX_STAMP) as Gen;
    parents.into_iter().map(|g| g.saturating_add(1).min(MAX_GEN)).max().unwrap_or(0).max(stamp)
}
const PERSIST_BATCH: usize = 256;
const MAX_LAYERS: usize = 24;

/// One index entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub generation: Gen,
    pub change_id: ChangeId,
    pub flags: u8,
}

struct Layer {
    lo: u64,
    hi: u64,
    name: String,
    data: Vec<u8>,
    count: usize,
    missing: usize,
}

impl Layer {
    fn parse(name: String, lo: u64, hi: u64, data: Vec<u8>) -> Option<Layer> {
        if data.len() < HEADER + 32 || &data[..8] != MAGIC {
            return None;
        }
        let count = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
        let missing = u32::from_le_bytes(data[12..16].try_into().ok()?) as usize;
        let body = count.checked_mul(32 + REC)?.checked_add(missing.checked_mul(32)?)?;
        if data.len() != HEADER.checked_add(body)?.checked_add(32)? {
            return None;
        }
        let (content, sum) = data.split_at(data.len() - 32);
        if blake3::hash(content).as_bytes() != sum {
            return None;
        }
        let layer = Layer { lo, hi, name, data, count, missing };
        if (1..count).any(|i| layer.id(i - 1) >= layer.id(i)) {
            return None;
        }
        Some(layer)
    }

    fn id(&self, i: usize) -> ObjectId {
        let at = HEADER + i * 32;
        ObjectId(self.data[at..at + 32].try_into().unwrap())
    }

    fn entry(&self, i: usize) -> Entry {
        let at = HEADER + self.count * 32 + i * REC;
        let r = &self.data[at..at + REC];
        Entry {
            generation: u64::from_le_bytes(r[..8].try_into().unwrap()),
            change_id: ChangeId(r[8..24].try_into().unwrap()),
            flags: r[24],
        }
    }

    fn missing_parent(&self, i: usize) -> ObjectId {
        let at = HEADER + self.count * (32 + REC) + i * 32;
        ObjectId(self.data[at..at + 32].try_into().unwrap())
    }

    fn find(&self, id: &ObjectId) -> Option<Entry> {
        let (mut lo, mut hi) = (0usize, self.count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.id(mid).cmp(id) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(self.entry(mid)),
            }
        }
        None
    }

    fn encode(entries: &mut Vec<(ObjectId, Entry)>, missing: &[ObjectId]) -> Vec<u8> {
        entries.sort_by_key(|e| e.0);
        entries.dedup_by_key(|e| e.0);
        let mut out = Vec::with_capacity(HEADER + entries.len() * (32 + REC) + missing.len() * 32 + 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&(missing.len() as u32).to_le_bytes());
        for (id, _) in entries.iter() {
            out.extend_from_slice(&id.0);
        }
        for (_, e) in entries.iter() {
            out.extend_from_slice(&e.generation.to_le_bytes());
            out.extend_from_slice(&e.change_id.0);
            out.push(e.flags);
        }
        for m in missing {
            out.extend_from_slice(&m.0);
        }
        let sum = blake3::hash(&out);
        out.extend_from_slice(sum.as_bytes());
        out
    }
}

#[derive(Default)]
struct State {
    loaded: bool,
    /// The epoch the layers belong to, and new ones are written in.
    epoch: u64,
    layers: Vec<Layer>,
    /// The next free slot (one past the last loaded layer's `hi`).
    end: u64,
    /// Entries computed in this process.
    mem: HashMap<ObjectId, Entry>,
    /// Those of `mem` not in a persisted layer, in the order computed.
    fresh: Vec<ObjectId>,
    /// Parents found missing while computing `fresh`.
    fresh_missing: HashSet<ObjectId>,
    /// Missing parents listed by the loaded layers, and by `fresh`.
    missing: HashSet<ObjectId>,
    /// A thin clone: entries computed with ancestors it does not hold and no generation from its server (it could not be reached): lower bounds. Never persisted, and invisible to `Exact` walks (BUG-1291).
    partial: HashSet<ObjectId>,
    /// How many times this process dropped the index: what was known missing before is forgotten then (`GraphIndex::missing_below`).
    voids: u64,
}

impl State {
    fn get(&self, id: &ObjectId) -> Option<Entry> {
        if let Some(e) = self.mem.get(id) {
            return Some(*e);
        }
        self.layers.iter().rev().find_map(|l| l.find(id))
    }

    fn get_for(&self, id: &ObjectId, exact: bool) -> Option<Entry> {
        if exact && self.partial.contains(id) {
            return None;
        }
        self.get(id)
    }

    fn reset(&mut self, epoch: u64) {
        *self = State {
            loaded: true,
            epoch,
            voids: self.voids,
            ..State::default()
        };
    }
}

/// The history index of one repository (see the module docs). Shared by every query of a [`Repo`]; entries computed by one query serve the next.
pub struct GraphIndex {
    backend: Arc<dyn StorageBackend>,
    /// Whether layers are read and written (local repositories with a working copy). Otherwise entries live in memory only.
    persist: bool,
    state: Mutex<State>,
}

impl std::fmt::Debug for GraphIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphIndex").field("persist", &self.persist).finish()
    }
}

fn dir() -> VPath {
    VPath::new(DIR).unwrap()
}

fn layer_name(epoch: u64, lo: u64, hi: u64) -> String {
    format!("L-{epoch}-{lo}-{hi}.vcg")
}

fn marker_name(epoch: u64) -> String {
    format!("E-{epoch}")
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum File {
    Layer { epoch: u64, lo: u64, hi: u64, name: String },
    Marker { epoch: u64, name: String },
}

impl File {
    fn parse(name: &str) -> Option<File> {
        if let Some(rest) = name.strip_prefix("E-") {
            let epoch: u64 = rest.parse().ok()?;
            return (marker_name(epoch) == name).then(|| File::Marker { epoch, name: name.to_string() });
        }
        let rest = name.strip_prefix("L-")?.strip_suffix(".vcg")?;
        let mut parts = rest.split('-');
        let (epoch, lo, hi): (u64, u64, u64) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
        (parts.next().is_none() && layer_name(epoch, lo, hi) == name && lo <= hi).then(|| File::Layer {
            epoch,
            lo,
            hi,
            name: name.to_string(),
        })
    }

    fn epoch(&self) -> u64 {
        match self {
            File::Layer { epoch, .. } | File::Marker { epoch, .. } => *epoch,
        }
    }

    fn name(&self) -> &str {
        match self {
            File::Layer { name, .. } | File::Marker { name, .. } => name,
        }
    }
}

fn any_arrived(repo: &Repo, ids: &HashSet<ObjectId>) -> bool {
    ids.iter().any(|id| repo.store().has(id))
}

impl GraphIndex {
    pub(crate) fn new(backend: Arc<dyn StorageBackend>, persist: bool) -> GraphIndex {
        GraphIndex {
            backend,
            persist,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn list(&self) -> (Vec<File>, u64) {
        let Ok(entries) = self.backend.list_dir(&dir()) else { return (Vec::new(), 0) };
        let out: Vec<File> = entries.into_iter().filter_map(|e| File::parse(&e.name)).collect();
        let epoch = out.iter().map(File::epoch).max().unwrap_or(0);
        (out, epoch)
    }

    fn read_chain(&self, files: &[File], epoch: u64, from: u64) -> Option<(Vec<Layer>, u64)> {
        let mut out = Vec::new();
        let mut next = from;
        loop {
            let best = files
                .iter()
                .filter_map(|f| match f {
                    File::Layer { epoch: e, lo, hi, name } if *e == epoch && *lo == next => Some((*hi, name)),
                    _ => None,
                })
                .max();
            let Some((hi, name)) = best else { break };
            let data = self.backend.read_opt(&dir().join(name)).ok()??;
            out.push(Layer::parse(name.clone(), next, hi, data)?);
            next = hi.checked_add(1)?;
        }
        Some((out, next))
    }

    fn discard_files(&self) -> u64 {
        let (files, epoch) = self.list();
        // An exhausted epoch cannot invalidate old layers safely. Stay in memory.
        let Some(next) = epoch.checked_add(1) else { return u64::MAX };
        let _ = self.backend.create_dir_all(&dir());
        let created = self.backend.create_new(&dir().join(&marker_name(next)), b"").is_ok();
        if created {
            self.remove_older(&files, next);
        }
        next
    }

    fn remove_older(&self, files: &[File], epoch: u64) {
        for f in files.iter().filter(|f| f.epoch() < epoch) {
            let _ = self.backend.remove_file(&dir().join(f.name()));
        }
    }

    fn ensure_loaded(&self, repo: &Repo, st: &mut State) {
        if st.loaded {
            return;
        }
        st.reset(0);
        if !self.persist {
            return;
        }
        for attempt in 0..2 {
            let (files, epoch) = self.list();
            if epoch == u64::MAX {
                st.reset(epoch);
                return;
            }
            match self.read_chain(&files, epoch, 0) {
                Some((layers, end)) => {
                    st.epoch = epoch;
                    st.end = end;
                    for l in &layers {
                        for i in 0..l.missing {
                            st.missing.insert(l.missing_parent(i));
                        }
                    }
                    st.layers = layers;
                    break;
                }
                None if attempt == 0 => continue,
                None => {
                    let epoch = self.discard_files();
                    st.reset(epoch);
                }
            }
        }
        if any_arrived(repo, &st.missing) {
            self.void(st);
        }
    }

    fn void(&self, st: &mut State) {
        let epoch = match self.persist {
            true => self.discard_files(),
            false => 0,
        };
        st.reset(epoch);
        st.voids += 1;
    }

    /// Re-check, after the store may have gained snapshots (a commit, a pull, another process), that no parent the index took as missing has arrived. If one has, the index is dropped and rebuilt.
    pub fn revalidate(&self, repo: &Repo) {
        let mut st = self.lock();
        if st.loaded && any_arrived(repo, &st.missing) {
            self.void(&mut st);
        }
    }

    fn with<R>(&self, repo: &Repo, f: impl FnOnce(&mut Walker<'_>) -> Result<R>) -> Result<R> {
        let mut st = self.lock();
        self.ensure_loaded(repo, &mut st);
        let mut w = Walker { repo, st: &mut st, exact: crate::repo::in_exact() };
        let out = f(&mut w)?;
        if st.fresh.len() >= PERSIST_BATCH {
            self.persist_locked(&mut st);
        }
        Ok(out)
    }

    /// Write the entries computed in this process as a new layer. Best effort: on any failure they stay in memory, and another process computes them again.
    pub fn persist(&self, repo: &Repo) {
        let mut st = self.lock();
        if !st.loaded {
            return;
        }
        if any_arrived(repo, &st.missing) {
            self.void(&mut st);
            return;
        }
        self.persist_locked(&mut st);
    }

    fn persist_locked(&self, st: &mut State) {
        if !self.persist || st.epoch == u64::MAX || st.fresh.is_empty() {
            return;
        }
        if self.backend.create_dir_all(&dir()).is_err() {
            return;
        }
        for _ in 0..4 {
            let mut entries: Vec<_> = st.fresh
                .iter()
                .copied()
                .filter(|id| !st.partial.contains(id) && !st.layers.iter().any(|l| l.find(id).is_some()))
                .map(|id| (id, st.mem[&id]))
                .collect();
            if entries.is_empty() {
                st.fresh.clear();
                st.fresh_missing.clear();
                return;
            }
            let Some(end) = st.end.checked_add(1) else { return };
            let mut missing: Vec<ObjectId> = st.fresh_missing.iter().copied().collect();
            missing.sort();
            let data = Layer::encode(&mut entries, &missing);
            let (lo, hi) = (st.end, st.end);
            let name = layer_name(st.epoch, lo, hi);
            let path = dir().join(&name);
            match self.backend.create_new_unsynced(&path, &data) {
                Ok(true) => {
                    let Some(layer) = Layer::parse(name, lo, hi, data) else { return };
                    st.layers.push(layer);
                    st.end = end;
                    st.fresh.clear();
                    st.fresh_missing.clear();
                    self.compact(st);
                    return;
                }
                Ok(false) => {
                    let (files, epoch) = self.list();
                    if epoch != st.epoch {
                        return;
                    }
                    match self.read_chain(&files, epoch, st.end) {
                        Some((more, end)) if !more.is_empty() => {
                            for l in &more {
                                for i in 0..l.missing {
                                    st.missing.insert(l.missing_parent(i));
                                }
                            }
                            st.end = end;
                            st.layers.extend(more);
                        }
                        _ => return,
                    }
                }
                Err(_) => return,
            }
        }
    }

    fn compact(&self, st: &mut State) {
        let n = st.layers.len();
        let (mut k, mut top) = (1, st.layers.last().map_or(0, |l| l.count));
        while k < n {
            let below = st.layers[n - 1 - k].count;
            if below >= 2 * top && n - k < MAX_LAYERS {
                break;
            }
            top += below;
            k += 1;
        }
        if k > 1 {
            let parts = &st.layers[n - k..];
            let (lo, hi) = (parts[0].lo, parts[k - 1].hi);
            let mut entries: Vec<(ObjectId, Entry)> = Vec::with_capacity(top);
            let mut missing: Vec<ObjectId> = Vec::new();
            for l in parts {
                entries.extend((0..l.count).map(|i| (l.id(i), l.entry(i))));
                missing.extend((0..l.missing).map(|i| l.missing_parent(i)));
            }
            missing.sort();
            missing.dedup();
            let data = Layer::encode(&mut entries, &missing);
            let name = layer_name(st.epoch, lo, hi);
            if self.backend.create_new_unsynced(&dir().join(&name), &data).is_err() {
                return;
            }
            let Some(merged) = Layer::parse(name.clone(), lo, hi, data) else { return };
            let parts: Vec<String> = parts.iter().map(|l| l.name.clone()).collect();
            st.layers.truncate(n - k);
            st.layers.push(merged);
            for part in parts {
                if part != name {
                    let _ = self.backend.remove_file(&dir().join(&part));
                }
            }
        }
        if st.layers.len() < 2 {
            let (files, _) = self.list();
            self.remove_older(&files, st.epoch);
        }
    }

    /// Does this index persist its entries?
    pub(crate) fn persists(&self) -> bool {
        self.persist
    }

    /// Drop every entry, in memory and on disk, to be computed again.
    pub fn discard(&self) {
        let mut st = self.lock();
        self.void(&mut st);
    }

    /// How many times this process dropped the index so far: pass it to [`GraphIndex::missing_below`] before a walk whose missing parents it is to list.
    pub fn voids(&self) -> u64 {
        self.lock().voids
    }

    /// Every parent this index took as missing, after computing the entries of `heads` and all below them, when none of them is in the store: what could later join two of `heads` (a snapshot's parents never change, so a head's held history grows only when one of these arrives; `crate::settled`). `None` when one has arrived (the index is then dropped), when the index was dropped since `voids` was read (what the walk then took as missing is no longer listed: BUG-2010), when a head is not held, when an entry is a thin clone's lower bound, or when there are more than [`MAX_MISSING`].
    pub fn missing_below(&self, repo: &Repo, heads: &[ObjectId], voids: u64) -> Result<Option<Vec<ObjectId>>> {
        let mut st = self.lock();
        self.ensure_loaded(repo, &mut st);
        if any_arrived(repo, &st.missing) {
            self.void(&mut st);
            return Ok(None);
        }
        if st.voids != voids {
            return Ok(None);
        }
        let mut w = Walker { repo, st: &mut st, exact: false };
        for h in heads {
            if w.entry(h)?.is_none() {
                return Ok(None);
            }
        }
        if !st.partial.is_empty() || st.missing.len() > MAX_MISSING {
            return Ok(None);
        }
        let mut out: Vec<ObjectId> = st.missing.iter().copied().collect();
        out.sort();
        Ok(Some(out))
    }

    /// The generation of snapshot `id`; `None` if the store does not hold it.
    pub fn generation(&self, repo: &Repo, id: &ObjectId) -> Result<Option<Gen>> {
        Ok(self.entry(repo, id)?.map(|e| e.generation))
    }

    /// The entry of snapshot `id`; `None` if the store does not hold it.
    pub fn entry(&self, repo: &Repo, id: &ObjectId) -> Result<Option<Entry>> {
        self.with(repo, |w| w.entry(id))
    }

    /// Is `a` an ancestor of (or equal to) `b`?
    pub fn is_ancestor(&self, repo: &Repo, a: &ObjectId, b: &ObjectId) -> Result<bool> {
        if a == b {
            return Ok(true);
        }
        let set: HashSet<ObjectId> = [*a].into_iter().collect();
        Ok(!self.reachable_among(repo, [*b], &set)?.is_empty())
    }

    /// Which of `candidates` are reachable from `roots` (themselves included)? One walk, which stops below the lowest candidate.
    pub fn reachable_among(
        &self,
        repo: &Repo,
        roots: impl IntoIterator<Item = ObjectId>,
        candidates: &HashSet<ObjectId>,
    ) -> Result<HashSet<ObjectId>> {
        self.reachable_among_tips(repo, roots, candidates, &HashSet::new(), &HashSet::new())
    }

    /// [`GraphIndex::reachable_among`], told `tips`: snapshots none of which descends from another, with the parents of each (`under`). The answer is the same and the walk shorter: whatever is one of them, one of their parents or below one cannot be above a tip, so the walk stops there once it is below every candidate that is not a tip. Without it, a candidate that is an old tip (the head of a branch left long ago) makes the walk read all the history since.
    pub fn reachable_among_tips(
        &self,
        repo: &Repo,
        roots: impl IntoIterator<Item = ObjectId>,
        candidates: &HashSet<ObjectId>,
        tips: &HashSet<ObjectId>,
        under: &HashSet<ObjectId>,
    ) -> Result<HashSet<ObjectId>> {
        self.with(repo, |w| {
            let mut floor = Gen::MAX;
            let mut floor_other = Gen::MAX;
            let mut wanted = HashSet::new();
            for c in candidates {
                if let Some(e) = w.entry(c)? {
                    floor = floor.min(e.generation);
                    if !tips.contains(c) {
                        floor_other = floor_other.min(e.generation);
                    }
                    wanted.insert(*c);
                }
            }
            let mut found = HashSet::new();
            if wanted.is_empty() {
                return Ok(found);
            }
            let mut seen = HashSet::new();
            let mut stack: Vec<(ObjectId, bool)> = roots.into_iter().map(|r| (r, false)).collect();
            while let Some((id, below)) = stack.pop() {
                if !seen.insert(id) {
                    continue;
                }
                let Some(e) = w.entry(&id)? else { continue };
                if e.generation < floor {
                    continue;
                }
                if wanted.contains(&id) {
                    found.insert(id);
                    if found.len() == wanted.len() {
                        break;
                    }
                }
                let below = below || tips.contains(&id) || under.contains(&id);
                if e.generation == floor || (below && e.generation <= floor_other) {
                    continue;
                }
                let Some(s) = w.snapshot(&id)? else { continue };
                stack.extend(s.parents.iter().filter(|p| !seen.contains(*p)).map(|p| (*p, below)));
            }
            Ok(found)
        })
    }

    /// The snapshots with [`FLAG_EMBARGO`] reachable from `roots`. The walk reads only lines that build on one ([`FLAG_EMBARGO_LINE`]): with no embargo in the history, nothing past the roots.
    pub fn embargoed_among(&self, repo: &Repo, roots: impl IntoIterator<Item = ObjectId>) -> Result<HashSet<ObjectId>> {
        let check_unheld = repo.keys().embargoes().is_ok_and(|es| !es.is_empty())
            || repo
                .view()
                .tags
                .keys()
                .any(|t| crate::embargo::embargo_id_of_branch(t).is_some())
            || repo
                .view()
                .remote_tags
                .keys()
                .filter_map(|k| k.split_once('/').map(|(_, name)| name))
                .any(|t| crate::embargo::embargo_id_of_branch(t).is_some());
        let mask = if check_unheld { FLAG_EMBARGO_LINE | FLAG_UNHELD } else { FLAG_EMBARGO_LINE };
        self.with(repo, |w| {
            let mut found = HashSet::new();
            let mut seen = HashSet::new();
            let mut stack: Vec<ObjectId> = roots.into_iter().collect();
            while let Some(id) = stack.pop() {
                if !seen.insert(id) {
                    continue;
                }
                let Some(e) = w.entry(&id)? else { continue };
                if e.flags & mask == 0 {
                    continue;
                }
                if e.flags & FLAG_EMBARGO != 0 {
                    found.insert(id);
                }
                let Some(s) = w.snapshot(&id)? else { continue };
                stack.extend(s.parents.iter().filter(|p| !seen.contains(*p)).copied());
            }
            Ok(found)
        })
    }

    /// Every snapshot reachable from `roots` whose generation is at least `floor`, with its snapshot. The walk stops below `floor`.
    pub fn down_to(
        &self,
        repo: &Repo,
        roots: impl IntoIterator<Item = ObjectId>,
        floor: Gen,
    ) -> Result<HashMap<ObjectId, (Gen, Arc<Snapshot>)>> {
        self.with(repo, |w| {
            let mut out: HashMap<ObjectId, (Gen, Arc<Snapshot>)> = HashMap::new();
            let mut seen = HashSet::new();
            let mut stack: Vec<ObjectId> = roots.into_iter().collect();
            while let Some(id) = stack.pop() {
                if !seen.insert(id) {
                    continue;
                }
                let Some(e) = w.entry(&id)? else { continue };
                if e.generation < floor {
                    continue;
                }
                let Some(s) = w.snapshot(&id)? else { continue };
                stack.extend(s.parents.iter().filter(|p| !seen.contains(*p)).copied());
                out.insert(id, (e.generation, s));
            }
            Ok(out)
        })
    }

    /// The snapshots reachable from `include` and not from `exclude` (Git's `exclude..include`). Walks by generation, highest first, and stops once everything left is reachable from `exclude`.
    pub fn range(&self, repo: &Repo, include: &[ObjectId], exclude: &[ObjectId]) -> Result<HashSet<ObjectId>> {
        const INC: u8 = 1;
        const EXC: u8 = 2;
        self.with(repo, |w| {
            let mut flags: HashMap<ObjectId, u8> = HashMap::new();
            let mut heap: BinaryHeap<(Gen, ObjectId)> = BinaryHeap::new();
            let mut live = 0usize;
            let mut queued: HashSet<ObjectId> = HashSet::new();
            let mark = |w: &mut Walker<'_>, flags: &mut HashMap<ObjectId, u8>, heap: &mut BinaryHeap<(Gen, ObjectId)>, queued: &mut HashSet<ObjectId>, live: &mut usize, id: ObjectId, f: u8| -> Result<()> {
                let Some(e) = w.entry(&id)? else { return Ok(()) };
                let old = flags.get(&id).copied();
                let new = old.unwrap_or(0) | f;
                if old == Some(new) {
                    return Ok(());
                }
                flags.insert(id, new);
                match old {
                    None => {
                        heap.push((e.generation, id));
                        queued.insert(id);
                        if new & EXC == 0 {
                            *live += 1;
                        }
                    }
                    Some(o) if queued.contains(&id) && o & EXC == 0 && new & EXC != 0 => *live -= 1,
                    _ => {}
                }
                Ok(())
            };
            for id in exclude {
                mark(w, &mut flags, &mut heap, &mut queued, &mut live, *id, EXC)?;
            }
            for id in include {
                mark(w, &mut flags, &mut heap, &mut queued, &mut live, *id, INC)?;
            }
            let mut out = HashSet::new();
            while live > 0 {
                let Some((_, id)) = heap.pop() else { break };
                queued.remove(&id);
                let f = flags[&id];
                if f & EXC == 0 {
                    live -= 1;
                    out.insert(id);
                }
                let Some(s) = w.snapshot(&id)? else { continue };
                for p in &s.parents {
                    mark(w, &mut flags, &mut heap, &mut queued, &mut live, *p, f)?;
                }
            }
            Ok(out)
        })
    }

    /// The merge bases of `a` and `b`: their common ancestors that are not an ancestor of another common ancestor. Unordered.
    pub fn merge_bases(&self, repo: &Repo, a: &[ObjectId], b: &[ObjectId]) -> Result<Vec<ObjectId>> {
        const A: u8 = 1;
        const B: u8 = 2;
        const STALE: u8 = 4;
        self.with(repo, |w| {
            let mut flags: HashMap<ObjectId, u8> = HashMap::new();
            let mut heap: BinaryHeap<(Gen, ObjectId)> = BinaryHeap::new();
            let mut done: HashSet<ObjectId> = HashSet::new();
            let push = |w: &mut Walker<'_>, flags: &mut HashMap<ObjectId, u8>, heap: &mut BinaryHeap<(Gen, ObjectId)>, id: ObjectId, f: u8| -> Result<()> {
                let Some(e) = w.entry(&id)? else { return Ok(()) };
                let old = flags.get(&id).copied();
                let new = old.unwrap_or(0) | f;
                if old != Some(new) {
                    flags.insert(id, new);
                    heap.push((e.generation, id));
                }
                Ok(())
            };
            for id in a {
                push(w, &mut flags, &mut heap, *id, A)?;
            }
            for id in b {
                push(w, &mut flags, &mut heap, *id, B)?;
            }
            let mut bases = Vec::new();
            loop {
                if heap.iter().all(|(_, id)| flags[id] & STALE != 0 || done.contains(id)) {
                    break;
                }
                let Some((_, id)) = heap.pop() else { break };
                if !done.insert(id) {
                    continue;
                }
                let mut f = flags[&id];
                if f & (A | B) == A | B && f & STALE == 0 {
                    bases.push(id);
                    f |= STALE;
                }
                let Some(s) = w.snapshot(&id)? else { continue };
                for p in &s.parents {
                    if !done.contains(p) {
                        push(w, &mut flags, &mut heap, *p, f)?;
                    }
                }
            }
            Ok(bases)
        })
    }

    /// Index the history of `roots`, then return matching candidates from the entire index,
    /// including other histories. Callers confirm objects and any required reachability.
    pub fn entries_matching(
        &self,
        repo: &Repo,
        roots: impl IntoIterator<Item = ObjectId>,
        mut keep: impl FnMut(&ObjectId, &Entry) -> bool,
    ) -> Result<Vec<ObjectId>> {
        self.with(repo, |w| {
            for r in roots {
                w.entry(&r)?;
            }
            let mut out = Vec::new();
            for (id, e) in &w.st.mem {
                if keep(id, e) {
                    out.push(*id);
                }
            }
            for l in &w.st.layers {
                for i in 0..l.count {
                    let (id, e) = (l.id(i), l.entry(i));
                    if !w.st.mem.contains_key(&id) && keep(&id, &e) {
                        out.push(id);
                    }
                }
            }
            out.sort();
            out.dedup();
            Ok(out)
        })
    }

    /// Snapshots reachable from `roots`, newest first by generation (the corrected commit date: strictly greater than every parent's, so children always come before their parents), ties by id: the same order as the server's `q/log`, produced lazily.
    pub fn topo_iter<'r>(&'r self, repo: &'r Repo, roots: impl IntoIterator<Item = ObjectId>) -> TopoIter<'r> {
        let mut queued = HashSet::new();
        let mut pending: Vec<ObjectId> = roots.into_iter().filter(|id| queued.insert(*id)).collect();
        pending.reverse();
        TopoIter {
            index: self,
            repo,
            heap: BinaryHeap::new(),
            queued,
            pending,
            failed: false,
        }
    }
}

struct Walker<'a> {
    repo: &'a Repo,
    st: &'a mut State,
    /// Inside `Exact::run`: partial entries do not count.
    exact: bool,
}

impl Walker<'_> {
    fn snapshot(&mut self, id: &ObjectId) -> Result<Option<Arc<Snapshot>>> {
        self.repo.held().snapshot(id)
    }

    fn entry(&mut self, id: &ObjectId) -> Result<Option<Entry>> {
        let exact = self.exact;
        if let Some(e) = self.st.get_for(id, exact) {
            return Ok(Some(e));
        }
        let mut pending: HashMap<ObjectId, Arc<Snapshot>> = HashMap::new();
        let mut boundary_gens: HashMap<ObjectId, Gen> = HashMap::new();
        let mut partial_now: HashSet<ObjectId> = HashSet::new();
        let mut visited_here: HashSet<ObjectId> = HashSet::new();
        let mut stack = vec![(*id, false)];
        while let Some((x, expanded)) = stack.pop() {
            if self.st.get_for(&x, exact).is_some() || visited_here.contains(&x) {
                continue;
            }
            if !expanded {
                if pending.contains_key(&x) {
                    continue;
                }
                let Some(s) = self.repo.held().snapshot(&x)? else { continue };
                let has_unheld = s.parents.iter().any(|p| !self.repo.store().has_main(p));
                let mut got_boundary_gen = false;
                if has_unheld && self.repo.store().is_partial() {
                    match self.repo.boundary_generation(&x) {
                        Ok(Some(g)) => {
                            boundary_gens.insert(x, g);
                            got_boundary_gen = true;
                        }
                        Err(e) if exact => return Err(e),
                        Ok(None) | Err(_) => {
                            partial_now.insert(x);
                        }
                    }
                }
                stack.push((x, true));
                let push_unheld = exact && self.repo.store().is_partial() && !got_boundary_gen;
                for p in &s.parents {
                    // Only recurse into already-held parents once `boundary_generation` gave the exact
                    // generation so indexing a boundary snapshot never records spurious boundary hits in `Exact::run`.
                    // When `boundary_generation` returned `Ok(None)` in `Exact` mode (e.g. server < rev 6 or active
                    // embargo), still probe unheld parents so `Exact::run` deepens them before generation pruning.
                    if (self.repo.store().has_main(p) || push_unheld)
                        && self.st.get_for(p, exact).is_none()
                        && !visited_here.contains(p)
                        && !pending.contains_key(p)
                    {
                        stack.push((*p, false));
                    }
                }
                pending.insert(x, s);
                continue;
            }
            let s = pending.remove(&x).expect("expanded snapshots are pending");
            let mut gens: Vec<Gen> = Vec::with_capacity(s.parents.len());
            let mut flags = if s.embargo.is_some() { FLAG_EMBARGO | FLAG_EMBARGO_LINE } else { 0 };
            let mut partial = partial_now.contains(&x);
            for p in &s.parents {
                let pe = self.st.get_for(p, exact).or_else(|| visited_here.contains(p).then(|| self.st.get(p)).flatten());
                match pe {
                    Some(e) => {
                        gens.push(e.generation);
                        flags |= e.flags & (FLAG_EMBARGO_LINE | FLAG_UNHELD);
                        partial |= self.st.partial.contains(p);
                    }
                    None => {
                        self.st.missing.insert(*p);
                        self.st.fresh_missing.insert(*p);
                        flags |= FLAG_UNHELD;
                    }
                }
            }
            let local_gen = generation(s.timestamp, gens);
            let gen = match boundary_gens.remove(&x) {
                Some(g) => local_gen.max(g),
                None => local_gen,
            };
            let e = Entry {
                generation: gen,
                change_id: s.change_id,
                flags,
            };
            self.st.mem.insert(x, e);
            if partial {
                self.st.partial.insert(x);
            } else {
                if self.st.partial.remove(&x) {
                    self.st.partial.retain(|p| {
                        if visited_here.contains(p) {
                            true
                        } else {
                            self.st.mem.remove(p);
                            false
                        }
                    });
                }
                self.st.fresh.push(x);
            }
            visited_here.insert(x);
        }
        Ok(self.st.get_for(id, exact).or_else(|| visited_here.contains(id).then(|| self.st.get(id)).flatten()))
    }
}

/// See [`GraphIndex::topo_iter`].
pub struct TopoIter<'r> {
    index: &'r GraphIndex,
    repo: &'r Repo,
    heap: BinaryHeap<(Gen, ObjectId)>,
    queued: HashSet<ObjectId>,
    pending: Vec<ObjectId>,
    failed: bool,
}

impl TopoIter<'_> {
    fn step(&mut self) -> Result<Option<ObjectId>> {
        let (index, repo) = (self.index, self.repo);
        index.with(repo, |w| {
            while let Some(id) = self.pending.pop() {
                if let Some(e) = w.entry(&id)? {
                    if w.snapshot(&id)?.is_some() {
                        self.heap.push((e.generation, id));
                    }
                }
            }
            let Some((_, id)) = self.heap.pop() else { return Ok(None) };
            if let Some(s) = w.snapshot(&id)? {
                for p in &s.parents {
                    if self.queued.insert(*p) {
                        self.pending.push(*p);
                    }
                }
            }
            Ok(Some(id))
        })
    }
}

impl Iterator for TopoIter<'_> {
    type Item = Result<ObjectId>;

    fn next(&mut self) -> Option<Result<ObjectId>> {
        if self.failed {
            return None;
        }
        match self.step() {
            Ok(Some(id)) => Some(Ok(id)),
            Ok(None) => None,
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::MemoryBackend;

    #[test]
    fn topo_yields_repeated_roots_once() {
        let repo = Repo::init(Arc::new(MemoryBackend::new()), None, "test").unwrap();
        let id = repo.root_id();
        assert_eq!(repo.held().topo_children_first([id, id]).unwrap(), [id]);
    }

    #[test]
    fn exhausted_slots_and_epochs_fall_back_to_the_store() {
        let fs = Arc::new(MemoryBackend::new());
        let repo = Repo::init(fs.clone(), None, "test").unwrap();
        let index = GraphIndex::new(fs.clone(), true);
        let data = Layer::encode(&mut Vec::new(), &[]);
        fs.write(&dir().join(&layer_name(0, 0, u64::MAX)), &data).unwrap();
        assert_eq!(index.generation(&repo, &repo.root_id()).unwrap(), Some(0));
        assert!(index.lock().layers.is_empty());
        fs.write(&dir().join(&marker_name(u64::MAX)), b"").unwrap();
        index.discard();
        assert_eq!(index.generation(&repo, &repo.root_id()).unwrap(), Some(0));
        index.persist(&repo);
        assert!(index.lock().layers.is_empty());
        assert!(!fs.exists(&dir().join(&layer_name(u64::MAX, 0, 0))).unwrap());
    }
}
