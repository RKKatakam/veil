//! Each commit graph row records generation, first-parent depth, parents, change ID,
//! embargo flags and a first-parent jump table for ancestry and merge-base queries.

use std::{
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use veil_core::{object::Snapshot, ObjectId};

use super::Cx;
use crate::{error::Result, sync::root_snapshot_id};

/// The snapshot carries an embargo (`embargo` set).
pub const FLAG_EMBARGO: i32 = 1;
/// The snapshot or one of its ancestors carries an embargo: its changes are not indexed or listed until release.
pub const FLAG_EMBARGO_LINE: i32 = 2;

/// The largest timestamp a generation takes from a snapshot (about 73 million years in milliseconds): far above any real clock, and far enough below `i64::MAX` that no history can count up to it. The clients' value too (`veil_core::graph_index::generation`, BUG-1316).
pub use veil_core::graph_index::MAX_STAMP;

const LEVELS: [i64; 3] = [16, 256, 4096];

/// One snapshot's row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphRow {
    pub generation: i64,
    pub depth: i64,
    pub parents: Vec<ObjectId>,
    pub change_id: String,
    pub flags: i32,
    /// `[first parent, at multiple of 16, of 256, of 4096]`; empty for the root.
    pub skip: Vec<ObjectId>,
    /// The changed-paths value ([`super::changes::Changed`]), as stored.
    pub changed: Option<String>,
}

impl GraphRow {
    /// The universal root: depth and generation 0.
    pub fn root() -> GraphRow {
        GraphRow {
            generation: 0,
            depth: 0,
            parents: Vec::new(),
            change_id: hex::encode([0u8; 16]),
            flags: 0,
            skip: Vec::new(),
            changed: Some(super::changes::NONE.into()),
        }
    }

    /// The row of `s`, whose parents' rows are `parents` (in order).
    pub fn compute(s: &Snapshot, parents: &[(ObjectId, Arc<GraphRow>)]) -> GraphRow {
        let generation = veil_core::graph_index::generation(s.timestamp, parents.iter().map(|(_, p)| p.generation as u64)) as i64;
        let mut flags = if s.embargo.is_some() { FLAG_EMBARGO | FLAG_EMBARGO_LINE } else { 0 };
        for (_, p) in parents {
            flags |= p.flags & FLAG_EMBARGO_LINE;
        }
        let (skip, depth) = match parents.first() {
            None => (Vec::new(), 0),
            Some((p0, p)) => {
                let mut skip = vec![*p0];
                for (i, level) in LEVELS.iter().enumerate() {
                    let at = if p.depth % level == 0 { *p0 } else { p.skip.get(i + 1).copied().unwrap_or(*p0) };
                    skip.push(at);
                }
                (skip, p.depth.saturating_add(1))
            }
        };
        GraphRow {
            generation,
            depth,
            parents: parents.iter().map(|(id, _)| *id).collect(),
            change_id: hex::encode(s.change_id.0),
            flags,
            skip,
            changed: None,
        }
    }
}

/// Shared by the real and projected graphs. Each projected lookup charges query work.
pub(crate) fn at_depth<R>(
    mut x: ObjectId,
    d: i64,
    get: impl Fn(&ObjectId) -> Result<Arc<R>>,
    info: impl Fn(&R) -> (i64, &[ObjectId]),
) -> Result<Option<ObjectId>> {
    let mut row = get(&x)?;
    if d > info(&row).0 || d < 0 {
        return Ok(None);
    }
    loop {
        let (depth, skip) = info(&row);
        if depth <= d {
            return Ok(Some(x));
        }
        x = skip[0];
        for id in skip[1..].iter().rev() {
            if info(get(id)?.as_ref()).0 >= d {
                x = *id;
                break;
            }
        }
        row = get(&x)?;
    }
}

/// Graph reads for one project: pending rows of the running batch, then the process-wide cache, then the database.
pub struct Graph<'a> {
    pub cx: &'a Cx,
    pub pending: HashMap<ObjectId, Arc<GraphRow>>,
}

impl<'a> Graph<'a> {
    pub fn new(cx: &'a Cx) -> Graph<'a> {
        Graph { cx, pending: HashMap::new() }
    }

    /// The derived row of `id`, if there is one.
    pub fn row(&self, id: &ObjectId) -> Result<Option<Arc<GraphRow>>> {
        if *id == root_snapshot_id() {
            return Ok(Some(Arc::new(GraphRow::root())));
        }
        if let Some(r) = self.pending.get(id) {
            return Ok(Some(r.clone()));
        }
        self.cx.stored_row(id)
    }

    /// The row of `id`, which must be derived.
    pub fn get(&self, id: &ObjectId) -> Result<Arc<GraphRow>> {
        self.row(id)?
            .ok_or_else(|| crate::error::Error::Other(anyhow::anyhow!("snapshot {} is not derived yet", id.short())))
    }

    /// The first-parent ancestor of `x` (or `x`) at depth `d`; `None` when `d` is deeper than `x`.
    pub fn at_depth(&self, x: ObjectId, d: i64) -> Result<Option<ObjectId>> {
        at_depth(x, d, |id| self.get(id), |r| (r.depth, r.skip.as_slice()))
    }

    /// Is `a` an ancestor of `b`, or `b` itself? The walk stops below `a`'s generation; first parents are tried first through the jump table.
    pub fn is_ancestor(&self, a: ObjectId, b: ObjectId) -> Result<bool> {
        if a == b {
            return Ok(true);
        }
        let ra = self.get(&a)?;
        if self.at_depth(b, ra.depth)? == Some(a) {
            return Ok(true);
        }
        let mut seen = HashSet::new();
        let mut stack = vec![b];
        while let Some(x) = stack.pop() {
            if x == a {
                return Ok(true);
            }
            if !seen.insert(x) {
                continue;
            }
            for p in &self.get(&x)?.parents {
                if self.get(p)?.generation >= ra.generation {
                    stack.push(*p);
                }
            }
        }
        Ok(false)
    }

    /// Is `x` (derived) one of `starts` or below one (as [`Graph::is_ancestor`] for each), with the walks of one submit's questions shared in `walks` (BUG-2221)? A landing asks this of every snapshot of a branch down to where it left `main`, each not below the tip when its change landed as a rebased copy: one walk each, down to the snapshot's generation, read every snapshot of `main` newer than it, for every one of them, at every landing. Now first parents are tried first through the jump table, as before; then a snapshot found not below a tip once is remembered so (`Workers::not_below`), and the walk for it stops there, since nothing below that tip is it: only what `main` gained since is read. One walk serves every question with the same starts and stop, read further down only as far as each question's generation needs.
    pub fn is_below(&self, walks: &mut Vec<Descent>, x: ObjectId, starts: &[ObjectId]) -> Result<bool> {
        if starts.contains(&x) {
            return Ok(true);
        }
        let rx = self.get(&x)?;
        for s in starts {
            if self.at_depth(*s, rx.depth)? == Some(x) {
                return Ok(true);
            }
        }
        let project = self.cx.project();
        let stop = self.cx.hub().derive.not_below(project, &x);
        let i = match walks.iter().position(|w| w.stop == stop && w.starts == starts) {
            Some(i) => i,
            None => {
                walks.push(Descent::new(self, starts, stop)?);
                walks.len() - 1
            }
        };
        let w = &mut walks[i];
        let read = w.read;
        w.down_to(self, rx.generation)?;
        self.cx.hub().landing.stats.graph_reads.fetch_add(w.read - read, std::sync::atomic::Ordering::Relaxed);
        let below = w.seen.contains(&x);
        if !below {
            if let [s] = starts {
                self.cx.hub().derive.set_not_below(project, &x, *s);
            }
        }
        Ok(below)
    }

    /// The best common ancestors of `a` and `b` (none an ancestor of another), sorted by id: paint-down by generation, as the client's `GraphIndex::merge_bases`.
    pub fn merge_bases(&self, a: ObjectId, b: ObjectId) -> Result<Vec<ObjectId>> {
        if self.is_ancestor(a, b)? {
            return Ok(vec![a]);
        }
        if self.is_ancestor(b, a)? {
            return Ok(vec![b]);
        }
        let found = paint_down(a, b, |x| Ok(self.get(x)?.generation), |x| Ok(self.get(x)?.parents.clone()), |p, _| Ok(p))?;
        reduce(self, found)
    }
}

/// A walk down from `starts` in generation order ([`Graph::is_below`]): `seen` holds every snapshot reached, which once it has read down to a generation is every snapshot of at least that generation below a start by a path that does not pass through `stop`, a snapshot the questions it serves are known not to be below.
pub struct Descent {
    starts: Vec<ObjectId>,
    stop: Option<ObjectId>,
    heap: BinaryHeap<(i64, ObjectId)>,
    seen: HashSet<ObjectId>,
    /// Snapshots read so far.
    read: u64,
}

impl Descent {
    fn new(g: &Graph, starts: &[ObjectId], stop: Option<ObjectId>) -> Result<Descent> {
        let mut w = Descent {
            starts: starts.to_vec(),
            stop,
            heap: BinaryHeap::new(),
            seen: HashSet::new(),
            read: 0,
        };
        for s in starts {
            if w.seen.insert(*s) {
                w.heap.push((g.get(s)?.generation, *s));
            }
        }
        Ok(w)
    }

    fn down_to(&mut self, g: &Graph, floor: i64) -> Result<()> {
        while let Some(&(generation, y)) = self.heap.peek() {
            if generation < floor {
                break;
            }
            self.heap.pop();
            self.read += 1;
            if Some(y) == self.stop {
                continue;
            }
            for p in &g.get(&y)?.parents {
                if self.seen.insert(*p) {
                    self.heap.push((g.get(p)?.generation, *p));
                }
            }
        }
        Ok(())
    }
}

/// Paint both lineages by descending generation. Only a single-sided walk
/// can skip a run above the other tip. Real rows lack the viewer's run index.
pub(crate) fn paint_down(
    a: ObjectId,
    b: ObjectId,
    generation: impl Fn(&ObjectId) -> Result<i64>,
    parents: impl Fn(&ObjectId) -> Result<Vec<ObjectId>>,
    skip: impl Fn(ObjectId, i64) -> Result<ObjectId>,
) -> Result<Vec<ObjectId>> {
    let (ga, gb) = (generation(&a)?, generation(&b)?);
    let mut paint = Paint::default();
    paint.push(a, ga, A);
    paint.push(b, gb, B);
    let mut found = Vec::new();
    while paint.live > 0 {
        let Some((_, x)) = paint.heap.pop() else { break };
        paint.popped(x);
        let mut flags = paint.flags[&x];
        if flags == A | B {
            found.push(x);
            flags |= STALE;
            paint.set(x, flags);
        }
        for parent in parents(&x)? {
            let p = match flags {
                A => skip(parent, gb)?,
                B => skip(parent, ga)?,
                _ => parent,
            };
            let prev = paint.flags.get(&p).copied().unwrap_or(0);
            if prev & flags != flags {
                paint.push(p, generation(&p)?, prev | flags);
            }
        }
    }
    Ok(found)
}

const A: u8 = 1;
const B: u8 = 2;
const STALE: u8 = 4;

#[derive(Default)]
struct Paint {
    heap: BinaryHeap<(i64, ObjectId)>,
    flags: HashMap<ObjectId, u8>,
    queued: HashMap<ObjectId, usize>,
    live: usize,
}

impl Paint {
    fn stale(&self, x: &ObjectId) -> bool {
        self.flags.get(x).copied().unwrap_or(0) & STALE != 0
    }

    fn push(&mut self, x: ObjectId, generation: i64, flags: u8) {
        self.set(x, flags);
        let q = self.queued.entry(x).or_default();
        if *q == 0 && flags & STALE == 0 {
            self.live += 1;
        }
        *q += 1;
        self.heap.push((generation, x));
    }

    fn popped(&mut self, x: ObjectId) {
        let q = self.queued.get_mut(&x).unwrap();
        *q -= 1;
        if *q == 0 && !self.stale(&x) {
            self.live -= 1;
        }
    }

    fn set(&mut self, x: ObjectId, f: u8) {
        let queued = self.queued.get(&x).copied().unwrap_or(0) > 0;
        if queued && !self.stale(&x) && f & STALE != 0 {
            self.live -= 1;
        }
        self.flags.insert(x, f);
    }
}

/// `ids` without any that is an ancestor of another, sorted, deduplicated.
pub fn reduce(g: &Graph, ids: Vec<ObjectId>) -> Result<Vec<ObjectId>> {
    reduce_by(ids, |a, b| g.is_ancestor(a, b))
}

pub(crate) fn reduce_by(mut ids: Vec<ObjectId>, is_ancestor: impl Fn(ObjectId, ObjectId) -> Result<bool>) -> Result<Vec<ObjectId>> {
    ids.sort();
    ids.dedup();
    let mut out = Vec::new();
    for (i, x) in ids.iter().enumerate() {
        let mut below = false;
        for (j, y) in ids.iter().enumerate() {
            if i != j && is_ancestor(*x, *y)? {
                below = true;
                break;
            }
        }
        if !below {
            out.push(*x);
        }
    }
    Ok(out)
}
