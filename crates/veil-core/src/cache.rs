//! A thread-safe, sharded, weight-bounded LRU cache keyed by [`ObjectId`].
//!
//! Used by [`crate::store::ObjectStore`] and `veil-server` for decoded objects,
//! trees, snapshots, sessions, viewers, and search segments. Each entry has a
//! caller-chosen weight (entries, bytes, …).
//!
//! * **Multi-core scalability:** caches with capacity `>= 4096` automatically
//!   partition into 64 independent shards (indexed by the top bits of
//!   [`ObjectId`]), eliminating single-mutex serialization on cache hits.
//! * **Multitenant isolation:** callers may tag entries with a non-zero
//!   `scope` (project or tenant id) via [`LruCache::insert_scoped`]. When a
//!   cache is under pressure (`> 75%` full) and one scope exceeds its fair
//!   share (`25%` of capacity), that scope's own oldest entries are evicted
//!   first so one noisy tenant cannot wipe other tenants' hot working sets.
//! * **Batch shared-budget enforcement:** [`CacheBudget`] evicts in
//!   batches on server-sized budgets instead of locking every cache once per
//!   evicted entry.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
};

use crate::id::ObjectId;

/// Number of shards used for server-sized caches (`capacity >= SHARD_THRESHOLD`).
const SHARDS: usize = 64;
/// Capacities below this stay single-sharded so tiny caches (and tests) keep
/// strict global LRU order.
const SHARD_THRESHOLD: usize = 4096;
/// Shared-budget limit above which [`CacheBudget::enforce`] evicts in batches
/// to a 5% headroom target rather than one entry at a time.
const BATCH_BUDGET_THRESHOLD: usize = 1024;

struct Slot<V> {
    id: ObjectId,
    scope: i64,
    value: V,
    weight: usize,
    stamp: u64,
    prev: usize,
    next: usize,
}

const NONE: usize = usize::MAX;

trait Budgeted: Send + Sync {
    fn oldest_stamp(&self) -> Option<u64>;
    fn evict_oldest(&self) -> bool;
    fn evict_bytes(&self, want: usize) -> usize;
}

/// Shared weight ceiling across several [`LruCache`] instances. Each cache
/// still enforces its own capacity; whenever the combined weight exceeds
/// `limit`, the least-recently-used entries across all registered caches are
/// evicted until the sum is back within `limit`.
pub struct CacheBudget {
    limit: usize,
    weight: AtomicUsize,
    clock: AtomicU64,
    members: Mutex<Vec<Weak<dyn Budgeted>>>,
}

impl CacheBudget {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(CacheBudget {
            limit,
            weight: AtomicUsize::new(0),
            clock: AtomicU64::new(1),
            members: Mutex::new(Vec::new()),
        })
    }

    pub fn weight(&self) -> usize {
        self.weight.load(Ordering::Acquire)
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    fn next_stamp(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    fn enforce(&self) {
        if self.weight.load(Ordering::Acquire) <= self.limit {
            return;
        }
        let live: Vec<Arc<dyn Budgeted>> = {
            let mut m = self.members.lock().unwrap();
            let mut out = Vec::with_capacity(m.len());
            m.retain(|w| match w.upgrade() {
                Some(a) => {
                    out.push(a);
                    true
                }
                None => false,
            });
            out
        };
        if self.limit < BATCH_BUDGET_THRESHOLD {
            while self.weight.load(Ordering::Acquire) > self.limit {
                let mut oldest: Option<(u64, usize)> = None;
                for (i, c) in live.iter().enumerate() {
                    if let Some(st) = c.oldest_stamp() {
                        if oldest.is_none_or(|(best, _)| st < best) {
                            oldest = Some((st, i));
                        }
                    }
                }
                let Some((_, idx)) = oldest else { break };
                let _ = live[idx].evict_oldest();
            }
            return;
        }

        // Evict in batches back down to `self.limit` so inserting a large entry
        // does not lock every cache once per evicted item, while retaining the
        // full budgeted working set.
        let target = self.limit;
        let max_chunk = (self.limit / 16).max(64 * 1024);
        let mut rounds = 0usize;
        while self.weight.load(Ordering::Acquire) > target && rounds < 64 {
            rounds += 1;
            let cur = self.weight.load(Ordering::Acquire);
            if cur <= target {
                break;
            }
            let want = (cur - target).min(max_chunk);
            let mut oldest: Option<(u64, usize)> = None;
            for (i, c) in live.iter().enumerate() {
                if let Some(st) = c.oldest_stamp() {
                    if oldest.is_none_or(|(best, _)| st < best) {
                        oldest = Some((st, i));
                    }
                }
            }
            let Some((_, idx)) = oldest else { break };
            if live[idx].evict_bytes(want) == 0 && !live[idx].evict_oldest() {
                break;
            }
        }
    }
}

struct Shard<V> {
    map: HashMap<ObjectId, usize>,
    slots: Vec<Option<Slot<V>>>,
    free: Vec<usize>,
    /// Oldest entry index (LRU), or `NONE`.
    head: usize,
    /// Newest entry index (MRU), or `NONE`.
    tail: usize,
    weight: usize,
    /// Per-scope weight inside this shard (only non-zero scopes tracked).
    scope_weights: HashMap<i64, usize>,
}

impl<V> Default for Shard<V> {
    fn default() -> Self {
        Shard {
            map: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: NONE,
            tail: NONE,
            weight: 0,
            scope_weights: HashMap::new(),
        }
    }
}

impl<V> Shard<V> {
    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let s = self.slots[idx].as_ref().unwrap();
            (s.prev, s.next)
        };
        if prev != NONE {
            self.slots[prev].as_mut().unwrap().next = next;
        } else {
            self.head = next;
        }
        if next != NONE {
            self.slots[next].as_mut().unwrap().prev = prev;
        } else {
            self.tail = prev;
        }
    }

    fn push_tail(&mut self, idx: usize) {
        let old_tail = self.tail;
        if let Some(s) = self.slots[idx].as_mut() {
            s.prev = old_tail;
            s.next = NONE;
        }
        if old_tail != NONE {
            self.slots[old_tail].as_mut().unwrap().next = idx;
        } else {
            self.head = idx;
        }
        self.tail = idx;
    }

    fn add_scope(&mut self, scope: i64, w: usize) {
        if scope != 0 && w > 0 {
            *self.scope_weights.entry(scope).or_insert(0) += w;
        }
    }

    fn sub_scope(&mut self, scope: i64, w: usize) {
        if scope != 0 && w > 0 {
            if let Some(cur) = self.scope_weights.get_mut(&scope) {
                *cur = cur.saturating_sub(w);
                if *cur == 0 {
                    self.scope_weights.remove(&scope);
                }
            }
        }
    }

    fn remove_slot(&mut self, idx: usize) -> (V, usize) {
        self.detach(idx);
        let slot = self.slots[idx].take().unwrap();
        self.free.push(idx);
        self.map.remove(&slot.id);
        self.weight -= slot.weight;
        self.sub_scope(slot.scope, slot.weight);
        (slot.value, slot.weight)
    }

    fn pop_head(&mut self) -> Option<(V, usize)> {
        if self.head == NONE {
            return None;
        }
        Some(self.remove_slot(self.head))
    }

    /// Pop the oldest entry belonging to `scope` (other than `keep_id`),
    /// scanning at most `max_scan` slots from LRU head to keep eviction bounded.
    fn pop_oldest_of_scope(&mut self, scope: i64, keep_id: Option<&ObjectId>, max_scan: usize) -> Option<(V, usize)> {
        let mut cur = self.head;
        let mut scanned = 0usize;
        while cur != NONE && scanned < max_scan {
            let s = self.slots[cur].as_ref().unwrap();
            if s.scope == scope && keep_id != Some(&s.id) {
                return Some(self.remove_slot(cur));
            }
            cur = s.next;
            scanned += 1;
        }
        None
    }

    fn oldest_stamp(&self) -> Option<u64> {
        (self.head != NONE).then(|| self.slots[self.head].as_ref().unwrap().stamp)
    }
}

struct Shared<V> {
    shards: Vec<Mutex<Shard<V>>>,
    weight: AtomicUsize,
    capacity: AtomicUsize,
    evict_cursor: AtomicUsize,
    budget: Option<Arc<CacheBudget>>,
    /// Global per-scope byte accounting across shards so scope fairness works
    /// consistently across all 64 shards.
    scope_totals: Mutex<HashMap<i64, usize>>,
}

impl<V> Drop for Shared<V> {
    fn drop(&mut self) {
        let w = self.weight.load(Ordering::Acquire);
        if w > 0 {
            if let Some(b) = &self.budget {
                b.weight.fetch_sub(w, Ordering::AcqRel);
            }
        }
    }
}

impl<V> Shared<V> {
    fn shard_index(&self, id: &ObjectId) -> usize {
        if self.shards.len() == 1 {
            0
        } else {
            // ObjectIds are BLAKE3 hashes (uniformly distributed).
            (id.0[0] as usize) & (self.shards.len() - 1)
        }
    }

    fn add_weight(&self, w: usize) {
        if w == 0 {
            return;
        }
        self.weight.fetch_add(w, Ordering::AcqRel);
        if let Some(b) = &self.budget {
            b.weight.fetch_add(w, Ordering::AcqRel);
        }
    }

    fn sub_weight(&self, w: usize) {
        if w == 0 {
            return;
        }
        self.weight.fetch_sub(w, Ordering::AcqRel);
        if let Some(b) = &self.budget {
            b.weight.fetch_sub(w, Ordering::AcqRel);
        }
    }

    fn next_stamp(&self) -> u64 {
        self.budget.as_ref().map_or(0, |b| b.next_stamp())
    }

    fn adjust_scope_total(&self, scope: i64, add: usize, sub: usize) -> usize {
        if scope == 0 || add == sub {
            return 0;
        }
        let mut totals = self.scope_totals.lock().unwrap();
        let entry = totals.entry(scope).or_insert(0);
        if add > sub {
            *entry = entry.saturating_add(add - sub);
        } else {
            *entry = entry.saturating_sub(sub - add);
        }
        let val = *entry;
        if val == 0 {
            totals.remove(&scope);
        }
        val
    }

    fn scope_total(&self, scope: i64) -> usize {
        if scope == 0 {
            return 0;
        }
        self.scope_totals.lock().unwrap().get(&scope).copied().unwrap_or(0)
    }

    /// Evict entries across shards until `self.weight <= limit`.
    /// When `prefer_scope != 0` and that scope exceeds its fair share (`cap / 4`)
    /// while the cache is mostly full, evict `prefer_scope`'s oldest entries
    /// first so one noisy tenant cannot evict other tenants' hot entries.
    fn evict_to(&self, limit: usize, prefer_scope: i64, keep_id: Option<&ObjectId>, start_shard: usize, evicted: &mut Vec<V>) {
        let cap = self.capacity.load(Ordering::Acquire);
        let fair_scope_cap = (cap / 4).max(1);
        let n = self.shards.len();

        // Phase 1: if `prefer_scope` exceeds its fair share, reclaim from that
        // scope first (starting at `start_shard`, then sweeping other shards).
        if prefer_scope != 0 && self.weight.load(Ordering::Acquire) > limit {
            let mut scope_w = self.scope_total(prefer_scope);
            if scope_w > fair_scope_cap {
                for offset in 0..n {
                    if self.weight.load(Ordering::Acquire) <= limit || scope_w <= fair_scope_cap {
                        break;
                    }
                    let idx = (start_shard + offset) % n;
                    let mut freed = 0usize;
                    {
                        let mut g = self.shards[idx].lock().unwrap();
                        if !g.scope_weights.contains_key(&prefer_scope) {
                            continue;
                        }
                        while self.weight.load(Ordering::Acquire).saturating_sub(freed) > limit
                            && scope_w.saturating_sub(freed) > fair_scope_cap
                        {
                            let Some((v, w)) = g.pop_oldest_of_scope(prefer_scope, keep_id, 32) else {
                                break;
                            };
                            evicted.push(v);
                            freed += w;
                        }
                    }
                    if freed > 0 {
                        self.sub_weight(freed);
                        scope_w = self.adjust_scope_total(prefer_scope, 0, freed);
                    }
                }
            }
        }

        // Phase 2: standard LRU eviction across shards until total weight <= limit.
        let mut empty_passes = 0usize;
        while self.weight.load(Ordering::Acquire) > limit && empty_passes < n {
            let idx = if n == 1 {
                0
            } else {
                self.evict_cursor.fetch_add(1, Ordering::Relaxed) % n
            };
            let mut freed = 0usize;
            let mut scope_freed: Vec<(i64, usize)> = Vec::new();
            {
                let mut g = self.shards[idx].lock().unwrap();
                let cur_total = self.weight.load(Ordering::Acquire);
                if cur_total <= limit {
                    break;
                }
                // Evict a small batch from this shard (at most its share of the
                // excess, or at least 1 entry) to spread eviction evenly.
                let excess = cur_total - limit;
                let shard_want = if n == 1 {
                    excess
                } else {
                    (excess / 4).max(1)
                };
                while freed < shard_want {
                    let scope = if g.head != NONE { g.slots[g.head].as_ref().unwrap().scope } else { 0 };
                    let Some((v, w)) = g.pop_head() else { break };
                    evicted.push(v);
                    freed += w;
                    if scope != 0 {
                        scope_freed.push((scope, w));
                    }
                }
            }
            if freed > 0 {
                self.sub_weight(freed);
                if !scope_freed.is_empty() {
                    let mut totals = self.scope_totals.lock().unwrap();
                    for (sc, w) in scope_freed {
                        if let Some(cur) = totals.get_mut(&sc) {
                            *cur = cur.saturating_sub(w);
                            if *cur == 0 {
                                totals.remove(&sc);
                            }
                        }
                    }
                }
                empty_passes = 0;
            } else {
                empty_passes += 1;
            }
        }
    }
}

impl<V: Send + Sync> Budgeted for Shared<V> {
    fn oldest_stamp(&self) -> Option<u64> {
        let n = self.shards.len();
        if n == 1 {
            return self.shards[0].lock().unwrap().oldest_stamp();
        }
        // Sample 8 shards starting from the eviction cursor to find an
        // approximate oldest stamp without locking all 64 shards on every poll.
        let start = self.evict_cursor.load(Ordering::Relaxed) % n;
        let mut best: Option<u64> = None;
        for step in 0..8.min(n) {
            let idx = (start + step * (n / 8).max(1)) % n;
            if let Some(st) = self.shards[idx].lock().unwrap().oldest_stamp() {
                if best.is_none_or(|b| st < b) {
                    best = Some(st);
                }
            }
        }
        if best.is_some() {
            return best;
        }
        // Fallback scan if all 8 sampled shards were empty.
        for s in &self.shards {
            if let Some(st) = s.lock().unwrap().oldest_stamp() {
                return Some(st);
            }
        }
        None
    }

    fn evict_oldest(&self) -> bool {
        let n = self.shards.len();
        let mut best: Option<(u64, usize)> = None;
        if n == 1 {
            let dropped = {
                let mut g = self.shards[0].lock().unwrap();
                let sc = if g.head != NONE { g.slots[g.head].as_ref().unwrap().scope } else { 0 };
                g.pop_head().map(|(v, w)| (v, w, sc))
            };
            if let Some((v, w, sc)) = dropped {
                self.sub_weight(w);
                self.adjust_scope_total(sc, 0, w);
                drop(v);
                return true;
            }
            return false;
        }
        let start = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % n;
        for step in 0..8.min(n) {
            let idx = (start + step) % n;
            if let Some(st) = self.shards[idx].lock().unwrap().oldest_stamp() {
                if best.is_none_or(|(b, _)| st < b) {
                    best = Some((st, idx));
                }
            }
        }
        let target_idx = match best {
            Some((_, idx)) => idx,
            None => match (0..n).find(|&i| self.shards[i].lock().unwrap().oldest_stamp().is_some()) {
                Some(i) => i,
                None => return false,
            },
        };
        let dropped = {
            let mut g = self.shards[target_idx].lock().unwrap();
            let sc = if g.head != NONE { g.slots[g.head].as_ref().unwrap().scope } else { 0 };
            g.pop_head().map(|(v, w)| (v, w, sc))
        };
        if let Some((v, w, sc)) = dropped {
            self.sub_weight(w);
            self.adjust_scope_total(sc, 0, w);
            drop(v);
            true
        } else {
            false
        }
    }

    fn evict_bytes(&self, want: usize) -> usize {
        let n = self.shards.len();
        let mut total_freed = 0usize;
        let mut evicted = Vec::new();
        let mut scope_freed: Vec<(i64, usize)> = Vec::new();
        let mut empty = 0usize;
        while total_freed < want && empty < n {
            let idx = if n == 1 {
                0
            } else {
                self.evict_cursor.fetch_add(1, Ordering::Relaxed) % n
            };
            let mut shard_freed = 0usize;
            {
                let mut g = self.shards[idx].lock().unwrap();
                let rem = want.saturating_sub(total_freed);
                let step_want = if n == 1 { rem } else { (rem / 4).max(1) };
                while shard_freed < step_want {
                    let sc = if g.head != NONE { g.slots[g.head].as_ref().unwrap().scope } else { 0 };
                    let Some((v, w)) = g.pop_head() else { break };
                    evicted.push(v);
                    shard_freed += w;
                    if sc != 0 {
                        scope_freed.push((sc, w));
                    }
                }
            }
            if shard_freed > 0 {
                self.sub_weight(shard_freed);
                total_freed += shard_freed;
                empty = 0;
            } else {
                empty += 1;
            }
        }
        if !scope_freed.is_empty() {
            let mut totals = self.scope_totals.lock().unwrap();
            for (sc, w) in scope_freed {
                if let Some(cur) = totals.get_mut(&sc) {
                    *cur = cur.saturating_sub(w);
                    if *cur == 0 {
                        totals.remove(&sc);
                    }
                }
            }
        }
        drop(evicted);
        total_freed
    }
}

/// Point-in-time numbers for one cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub weight: usize,
    pub capacity: usize,
}

pub struct LruCache<V> {
    shared: Arc<Shared<V>>,
    budget: Option<Arc<CacheBudget>>,
}

fn shard_count_for(capacity: usize) -> usize {
    if capacity >= SHARD_THRESHOLD {
        SHARDS
    } else {
        1
    }
}

impl<V: Clone + Send + Sync + 'static> LruCache<V> {
    pub fn with_budget(capacity: usize, budget: &Arc<CacheBudget>) -> Self {
        let n = shard_count_for(capacity);
        let shared = Arc::new(Shared {
            shards: (0..n).map(|_| Mutex::new(Shard::default())).collect(),
            weight: AtomicUsize::new(0),
            capacity: AtomicUsize::new(capacity),
            evict_cursor: AtomicUsize::new(0),
            budget: Some(budget.clone()),
            scope_totals: Mutex::new(HashMap::new()),
        });
        let weak: Weak<dyn Budgeted> = Arc::downgrade(&shared) as Weak<dyn Budgeted>;
        budget.members.lock().unwrap().push(weak);
        LruCache {
            shared,
            budget: Some(budget.clone()),
        }
    }
}

impl<V: Clone> LruCache<V> {
    pub fn new(capacity: usize) -> Self {
        let n = shard_count_for(capacity);
        LruCache {
            shared: Arc::new(Shared {
                shards: (0..n).map(|_| Mutex::new(Shard::default())).collect(),
                weight: AtomicUsize::new(0),
                capacity: AtomicUsize::new(capacity),
                evict_cursor: AtomicUsize::new(0),
                budget: None,
                scope_totals: Mutex::new(HashMap::new()),
            }),
            budget: None,
        }
    }

    pub fn get(&self, id: &ObjectId) -> Option<V> {
        let idx = self.shared.shard_index(id);
        let mut g = self.shared.shards[idx].lock().unwrap();
        let slot_idx = *g.map.get(id)?;
        let stamp = self.shared.next_stamp();
        let s = g.slots[slot_idx].as_mut().unwrap();
        s.stamp = stamp;
        let val = s.value.clone();
        if g.tail != slot_idx {
            g.detach(slot_idx);
            g.push_tail(slot_idx);
        }
        Some(val)
    }

    /// Insert (or replace) an entry without tenant/project scoping (`scope = 0`).
    /// Entries heavier than the whole capacity (or than the shared [`CacheBudget`])
    /// are not cached at all, and drop any existing entry under `id`.
    pub fn insert(&self, id: ObjectId, value: V, weight: usize) {
        self.insert_scoped(id, 0, value, weight);
    }

    /// Insert (or replace) an entry attributed to `scope` (a project or tenant
    /// id). When the cache is full and `scope` exceeds its fair share (`25%` of
    /// capacity), `scope`'s own oldest entries are evicted first before touching
    /// other scopes.
    pub fn insert_scoped(&self, id: ObjectId, scope: i64, value: V, weight: usize) {
        if self.budget.as_ref().is_some_and(|b| weight > b.limit) {
            self.remove(&id);
            return;
        }
        let cap = self.shared.capacity.load(Ordering::Acquire);
        if weight > cap {
            self.remove(&id);
            return;
        }

        let shard_idx = self.shared.shard_index(&id);
        let mut evicted = Vec::new();
        let mut replaced = None;
        let added_w = weight;
        let mut removed_w = 0usize;
        let mut old_scope = 0i64;
        let mut old_w = 0usize;

        {
            let mut g = self.shared.shards[shard_idx].lock().unwrap();
            let stamp = self.shared.next_stamp();
            if let Some(&slot_idx) = g.map.get(&id) {
                g.detach(slot_idx);
                {
                    let s = g.slots[slot_idx].as_mut().unwrap();
                    old_w = s.weight;
                    old_scope = s.scope;
                    replaced = Some(std::mem::replace(&mut s.value, value));
                    s.weight = weight;
                    s.scope = scope;
                    s.stamp = stamp;
                }
                g.weight -= old_w;
                g.sub_scope(old_scope, old_w);
                g.weight += weight;
                g.add_scope(scope, weight);
                g.push_tail(slot_idx);
                removed_w = old_w;
            } else {
                let slot = Slot {
                    id,
                    scope,
                    value,
                    weight,
                    stamp,
                    prev: NONE,
                    next: NONE,
                };
                let slot_idx = if let Some(free_idx) = g.free.pop() {
                    g.slots[free_idx] = Some(slot);
                    free_idx
                } else {
                    let i = g.slots.len();
                    g.slots.push(Some(slot));
                    i
                };
                g.map.insert(id, slot_idx);
                g.weight += weight;
                g.add_scope(scope, weight);
                g.push_tail(slot_idx);
            }
        }

        if removed_w > 0 {
            self.shared.sub_weight(removed_w);
            if old_scope != scope {
                self.shared.adjust_scope_total(old_scope, 0, old_w);
                self.shared.adjust_scope_total(scope, added_w, 0);
            } else {
                self.shared.adjust_scope_total(scope, added_w, old_w);
            }
        } else {
            self.shared.adjust_scope_total(scope, added_w, 0);
        }
        self.shared.add_weight(added_w);

        let cap = self.shared.capacity.load(Ordering::Acquire);
        if self.shared.weight.load(Ordering::Acquire) > cap {
            self.shared.evict_to(cap, scope, Some(&id), shard_idx, &mut evicted);
        }

        drop(replaced);
        drop(evicted);
        if let Some(b) = &self.budget {
            b.enforce();
        }
    }

    pub fn remove(&self, id: &ObjectId) -> bool {
        let shard_idx = self.shared.shard_index(id);
        let dropped = {
            let mut g = self.shared.shards[shard_idx].lock().unwrap();
            match g.map.get(id).copied() {
                Some(slot_idx) => {
                    let sc = g.slots[slot_idx].as_ref().unwrap().scope;
                    let (v, w) = g.remove_slot(slot_idx);
                    Some((v, w, sc))
                }
                None => None,
            }
        };
        if let Some((v, w, sc)) = dropped {
            self.shared.sub_weight(w);
            self.shared.adjust_scope_total(sc, 0, w);
            drop(v);
            true
        } else {
            false
        }
    }

    pub fn set_capacity(&self, capacity: usize) {
        self.shared.capacity.store(capacity, Ordering::Release);
        let mut evicted = Vec::new();
        if self.shared.weight.load(Ordering::Acquire) > capacity {
            self.shared.evict_to(capacity, 0, None, 0, &mut evicted);
        }
        drop(evicted);
    }

    pub fn clear(&self) {
        let mut all_slots = Vec::new();
        let mut freed = 0usize;
        for shard in &self.shared.shards {
            let mut g = shard.lock().unwrap();
            g.map.clear();
            g.free.clear();
            g.scope_weights.clear();
            g.head = NONE;
            g.tail = NONE;
            freed += g.weight;
            g.weight = 0;
            all_slots.push(std::mem::take(&mut g.slots));
        }
        self.shared.scope_totals.lock().unwrap().clear();
        if freed > 0 {
            self.shared.sub_weight(freed);
        }
        drop(all_slots);
    }

    pub fn stats(&self) -> CacheStats {
        let entries: usize = self.shared.shards.iter().map(|s| s.lock().unwrap().map.len()).sum();
        CacheStats {
            entries,
            weight: self.shared.weight.load(Ordering::Acquire),
            capacity: self.shared.capacity.load(Ordering::Acquire),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> ObjectId {
        ObjectId([n; 32])
    }

    fn id_u32(n: u32) -> ObjectId {
        let mut b = [0u8; 32];
        let h = blake3::hash(&n.to_le_bytes());
        b.copy_from_slice(h.as_bytes());
        ObjectId(b)
    }

    #[test]
    fn evicts_least_recently_used_by_weight() {
        let c = LruCache::new(10);
        c.insert(id(1), 1, 4);
        c.insert(id(2), 2, 4);
        assert_eq!(c.get(&id(1)), Some(1)); // 1 is now the most recent
        c.insert(id(3), 3, 4); // evicts 2
        assert_eq!(c.get(&id(2)), None);
        assert_eq!(c.get(&id(1)), Some(1));
        assert_eq!(c.get(&id(3)), Some(3));
        assert_eq!(c.stats().weight, 8);
        c.insert(id(4), 4, 11); // heavier than the capacity: not cached
        assert_eq!(c.get(&id(4)), None);
        c.insert(id(1), 10, 2); // replace keeps the weight accounting exact
        assert_eq!(
            c.stats(),
            CacheStats {
                entries: 2,
                weight: 6,
                capacity: 10
            }
        );
        c.set_capacity(3);
        assert_eq!(c.stats().entries, 1);
        assert_eq!(c.get(&id(1)), Some(10));
    }

    #[test]
    fn shared_budget_bounds_sum_and_preserves_subcache_caps() {
        let budget = CacheBudget::new(10);
        let objects = LruCache::with_budget(5, &budget);
        let trees = LruCache::with_budget(5, &budget);
        let segments = LruCache::with_budget(5, &budget);

        // Filling `objects` past its own 5-byte cap evicts within `objects`
        // only and never touches `trees`.
        trees.insert(id(10), 10, 5);
        objects.insert(id(1), 1, 3);
        objects.insert(id(2), 2, 3);
        assert_eq!(objects.get(&id(1)), None);
        assert_eq!(objects.stats().weight, 3);
        assert_eq!(trees.stats().weight, 5);
        assert_eq!(budget.weight(), 8);

        // Touch `trees` so `objects` holds the globally oldest entry, then
        // fill `objects` to 5 (total 10, right at the shared limit).
        assert_eq!(trees.get(&id(10)), Some(10));
        objects.insert(id(3), 3, 2);
        assert_eq!(budget.weight(), 10);

        // Inserting 4 bytes into `segments` pushes total to 14 -> evicts
        // oldest across all three caches (`id(2)` weight 3, then `id(10)`
        // weight 5 -> total becomes 6 <= 10).
        segments.insert(id(20), 20, 4);
        assert!(budget.weight() <= 10, "budget weight {} > 10", budget.weight());
        assert_eq!(
            budget.weight(),
            objects.stats().weight + trees.stats().weight + segments.stats().weight
        );
        assert_eq!(objects.get(&id(2)), None);
        assert_eq!(trees.get(&id(10)), None);
        assert_eq!(objects.get(&id(3)), Some(3));
        assert_eq!(segments.get(&id(20)), Some(20));

        assert!(segments.remove(&id(20)));
        assert_eq!(segments.stats().weight, 0);
        assert_eq!(budget.weight(), 2);

        drop(objects);
        assert_eq!(budget.weight(), 0);
    }

    #[test]
    fn oversize_replace_removes_stale_entry() {
        // Case 1: `weight > inner.capacity` (with `budget.limit` larger than `capacity`).
        let budget = CacheBudget::new(20);
        let c = LruCache::with_budget(10, &budget);
        c.insert(id(1), 100, 4);
        c.insert(id(2), 200, 3);
        assert_eq!(c.stats().weight, 7);
        assert_eq!(budget.weight(), 7);

        c.insert(id(1), 999, 11);
        assert_eq!(c.get(&id(1)), None);
        assert_eq!(c.get(&id(2)), Some(200));
        assert_eq!(
            c.stats(),
            CacheStats {
                entries: 1,
                weight: 3,
                capacity: 10,
            }
        );
        assert_eq!(budget.weight(), 3);

        // Slot recycling and LRU links stay intact after oversize removal.
        c.insert(id(3), 300, 5);
        assert_eq!(c.get(&id(2)), Some(200));
        assert_eq!(c.get(&id(3)), Some(300));
        assert_eq!(c.stats().weight, 8);
        assert_eq!(budget.weight(), 8);

        // Case 2: `weight > budget.limit` (with `inner.capacity` larger than `budget.limit`).
        let small_budget = CacheBudget::new(8);
        let c2 = LruCache::with_budget(12, &small_budget);
        c2.insert(id(1), 10, 5);
        c2.insert(id(2), 20, 2);
        assert_eq!(c2.stats().weight, 7);
        assert_eq!(small_budget.weight(), 7);

        c2.insert(id(1), 99, 9);
        assert_eq!(c2.get(&id(1)), None);
        assert_eq!(c2.get(&id(2)), Some(20));
        assert_eq!(
            c2.stats(),
            CacheStats {
                entries: 1,
                weight: 2,
                capacity: 12,
            }
        );
        assert_eq!(small_budget.weight(), 2);
    }

    #[test]
    fn sharded_cache_accepts_large_entries_and_isolates_noisy_scope() {
        let cap = 64 * 1024; // >= SHARD_THRESHOLD -> 64 shards
        let c = LruCache::new(cap);
        assert_eq!(c.shared.shards.len(), SHARDS);

        // Innocent tenant (scope 1) caches 16 KiB of hot data (<= 25% fair share).
        let mut tenant1_ids = Vec::new();
        for i in 0..16u32 {
            let k = id_u32(i);
            c.insert_scoped(k, 1, i, 1024);
            tenant1_ids.push(k);
        }

        // Noisy tenant (scope 2) floods 256 KiB (4x whole cache capacity).
        for i in 1000..1256u32 {
            c.insert_scoped(id_u32(i), 2, i, 1024);
        }

        assert!(c.stats().weight <= cap);
        // Tenant 1's hot working set must survive tenant 2's scan storm!
        let survived = tenant1_ids.iter().filter(|k| c.get(k).is_some()).count();
        assert_eq!(
            survived,
            tenant1_ids.len(),
            "noisy tenant 2 evicted innocent tenant 1's entries ({survived}/{} survived)",
            tenant1_ids.len()
        );

        // Large single entry bigger than `cap / 64` (1 KiB) still fits cleanly.
        let big = id_u32(99999);
        c.insert_scoped(big, 3, 42, 32 * 1024);
        assert_eq!(c.get(&big), Some(42));
        assert!(c.stats().weight <= cap);
    }

    #[test]
    fn sharded_budget_batch_eviction_stays_within_limit() {
        let budget = CacheBudget::new(16 * 1024);
        let a = LruCache::with_budget(16 * 1024, &budget);
        let b = LruCache::with_budget(16 * 1024, &budget);

        for i in 0..16u32 {
            a.insert_scoped(id_u32(i), 1, i, 1024);
        }
        for i in 100..116u32 {
            b.insert_scoped(id_u32(i), 2, i, 1024);
        }
        assert!(budget.weight() <= 16 * 1024, "budget exceeded: {}", budget.weight());
        assert_eq!(budget.weight(), a.stats().weight + b.stats().weight);
    }
}
