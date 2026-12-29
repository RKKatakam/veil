//! Packs group many objects in a single temporary upload container. A
//! successful push or API commit stores each object it keeps under its own
//! key. Existing listed packs from the legacy layout remain readable.
//!
//! **Layout** (one storage object, `p/<project>/pack/<name>`, `name` 32
//! random hex digits; never edited in place):
//!
//! ```text
//! "veilpack3\n"                    10 bytes
//! count u32be
//! index: count × (id 32 ‖ offset u64be ‖ len u32be), sorted by id, ids distinct
//! entries: each object's id (32 bytes), the length of its encoding
//!          (u32be), then its encoding (S27: `v…` or `z…`); a slot spans
//!          all three
//! ```
//!
//! The index is at the front, so one read of the first [`FIRST_READ`]
//! bytes holds it for most packs, without knowing the pack's length. An
//! entry is read with a range request, and **every read checks the id and
//! the length the entry starts with against its slot** ([`entry`]) before
//! any byte of it is used, a ranged one too: the id ties the slot's start
//! to the object, the length its end, so a wrong slot (a damaged index, a
//! merger's mistake, a boundary moved between neighbours) is an error,
//! never another object's bytes (BUG-1154, BUG-1394, BUG-1497). Whole reads
//! are also decoded and checked against the id like any object
//! (`store::Objects`).
//! `veilpack2` (entries without their length, never merged: S28 before its
//! cycle 4) is not a pack to this reader.
//!
//! **States** (the `packs` table, migration 13), one row per pack:
//! * *staged* (0): an upload's pack, recorded with its uploader **before**
//!   it is written, so the database knows every upload in storage; read by
//!   the uploader's push or API commit using its name or receipts;
//! * *listed* (1): a legacy pack whose objects belong to the project.
//!   Upload cleanup never deletes it.
//! * *discarded* (2): consumed, refused or abandoned. Only a staged row
//!   can make this transition. Its storage object is deleted afterwards,
//!   with [`crate::pack_gc`] cleaning up interrupted deletes.
//!
//! **Lookups.** Each server keeps, per project, the indexes of the listed
//! packs it has read ([`Packs`]), bounded by bytes across projects
//! ([`LOOKUP_BUDGET`]); past it an index is unloaded, and a lookup that
//! finds its object in no loaded index searches the unloaded ones where
//! they are stored, by ranged reads, and loads the one that holds it
//! (BUG-2631: each was read whole and loaded, for an object none of them
//! held too). A miss there and among loose objects reads the
//! project's newest listing page again and the indexes of packs it does
//! not know. Older pages are searched on demand without retaining them. **Every other index held in memory** (one being read, a
//! push's staged uploads', the staged-index cache's) holds a share of one
//! server-wide bound ([`INDEXES_HELD`], [`Held`]) while it is held, taken
//! before it is read (BUG-1496).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use veil_core::{cache::LruCache, ObjectId};

use crate::store::BlobStore;

/// A pack's first bytes.
pub const MAGIC: &[u8; 10] = b"veilpack3\n";
const HEAD: usize = MAGIC.len() + 4;
const ENTRY: usize = 32 + 8 + 4;
const ID_LEN: u64 = 32;
/// What each entry starts with: its id and the length of its encoding.
pub const ENTRY_HEAD: u64 = ID_LEN + 4;
/// What a reader asks for first: the head and, up to about 1,500 objects, the whole index.
pub const FIRST_READ: u64 = 64 << 10;
/// Most objects one pack holds (its index is at most 11 MiB on disk, 12 MiB in memory, and 27 MiB while read and parsed: BUG-1621).
pub const MAX_OBJECTS: usize = 256 << 10;

/// Pack states in the `packs` table.
pub const STAGED: i16 = 0;
pub const LISTED: i16 = 1;

/// Exact sum of encoded object payload bytes inside a pack of `size` bytes and `objects` entries.
pub fn payload_bytes(size: i64, objects: i64) -> i64 {
    if objects <= 0 || size <= 0 {
        return 0;
    }
    let overhead = (HEAD as i64).saturating_add(objects.saturating_mul((ENTRY as i64) + (ENTRY_HEAD as i64)));
    size.saturating_sub(overhead).max(0)
}
pub const DISCARDED: i16 = 2;

/// The storage key of pack `name` of `project`.
pub fn key(project: i64, name: &str) -> String {
    format!("p/{project}/pack/{name}")
}

fn project_of_key(key: &str) -> Option<i64> {
    key.strip_prefix("p/")?.split('/').next()?.parse().ok()
}

/// A fresh pack name: 128 random bits, in lowercase hex.
pub fn new_name() -> String {
    hex::encode(veil_core::crypto::random_bytes::<16>())
}

/// A fresh authenticated staged upload pack name for `(project, person)` (`BUG-2851`): 64 random nonce bits followed by a 64-bit keyed BLAKE3 tag bound to `(project, person, nonce)` under `key`, encoded as 32 lowercase hex characters (the same wire shape as [`new_name`]).
pub fn new_staged_name(key: &[u8; 32], project: i64, person: i64) -> String {
    let nonce = veil_core::crypto::random_bytes::<8>();
    let tag = staged_name_tag(key, project, person, &nonce);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&nonce);
    out[8..].copy_from_slice(&tag);
    hex::encode(out)
}

fn staged_name_tag(key: &[u8; 32], project: i64, person: i64, nonce: &[u8; 8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&project.to_le_bytes());
    h.update(&person.to_le_bytes());
    h.update(b"staged pack");
    h.update(nonce);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&h.finalize().as_bytes()[..8]);
    tag
}

/// Is `name` an authenticated staged pack name issued by this cluster for `(project, person)`? Compared in constant time.
pub fn verify_staged_name(key: &[u8; 32], project: i64, person: i64, name: &str) -> bool {
    if !valid_name(name) {
        return false;
    }
    let Ok(raw) = hex::decode(name) else {
        return false;
    };
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&raw[..8]);
    let expected = staged_name_tag(key, project, person, &nonce);
    raw[8..].iter().zip(&expected).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Is `s` a pack name ([`new_name`]'s form)?
pub fn valid_name(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Where an object's entry (its id, its encoding's length, then its encoding) sits in its pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub offset: u64,
    pub len: u32,
}

impl Slot {
    /// The last byte (inclusive), for a range read.
    pub fn last(&self) -> u64 {
        self.offset + u64::from(self.len.max(1)) - 1
    }

    /// The length of the object's encoding (the entry without its head).
    pub fn encoding_len(&self) -> u64 {
        u64::from(self.len).saturating_sub(ENTRY_HEAD)
    }
}

/// The encoding in `bytes`, an entry's first bytes read from slot `s` (at most the slot), once the entry's head is checked against the slot: the id it starts with is `id` (the slot's start is the object's entry), and the length it states is the slot's (the slot ends where the entry does). A slot that is not exactly the object's entry is an error, never another object's bytes (BUG-1154, BUG-1497).
pub fn entry<'a>(id: &ObjectId, s: Slot, bytes: &'a [u8]) -> Result<&'a [u8]> {
    let head = ENTRY_HEAD as usize;
    if bytes.len() < head || bytes[..ID_LEN as usize] != id.0 {
        bail!("pack entry for {} holds another object", id.short());
    }
    let stated = u32::from_be_bytes(bytes[ID_LEN as usize..head].try_into().expect("4 bytes"));
    if u64::from(stated) != s.encoding_len() || bytes.len() as u64 > u64::from(s.len) {
        bail!("pack entry for {} does not fill its slot", id.short());
    }
    Ok(&bytes[head..])
}

/// A pack's index: sorted by id, ids distinct.
#[derive(Debug, Default)]
pub struct Index {
    entries: Vec<(ObjectId, Slot)>,
}

impl Index {
    pub fn get(&self, id: &ObjectId) -> Option<Slot> {
        self.entries.binary_search_by(|(e, _)| e.cmp(id)).ok().map(|i| self.entries[i].1)
    }

    pub fn iter(&self) -> impl Iterator<Item = &(ObjectId, Slot)> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// About the memory it holds.
    pub fn weight(&self) -> usize {
        Self::weight_of(self.entries.capacity())
    }

    /// [`Index::weight`] of an index of `count` slots.
    pub fn weight_of(count: usize) -> usize {
        64 + count * std::mem::size_of::<(ObjectId, Slot)>()
    }

    /// Memory held while reading and parsing an index of `count` slots (BUG-1621): its bytes, the parsed index and the parse's working copy.
    pub fn read_weight_of(count: usize) -> usize {
        HEAD + count * ENTRY + Self::weight_of(count) + count * std::mem::size_of::<Slot>()
    }

    /// Memory held for the index while laying out a pack of `count` objects (BUG-1621): the pack's index bytes and the parsed index.
    pub fn write_weight_of(count: usize) -> usize {
        HEAD + count * ENTRY + Self::weight_of(count)
    }
}

/// Lay out a pack of the encodings `objects` (the first of each id kept), in the order given; its index. Deduplicates in place using the sorted index entries so no separate `HashSet` or second object vector is held alongside the index (BUG-1621).
pub fn build(mut objects: Vec<(ObjectId, Bytes)>) -> Result<(Bytes, Index)> {
    let mut entries = Vec::with_capacity(objects.len());
    let mut at = (HEAD + objects.len() * ENTRY) as u64;
    for (id, b) in &objects {
        ensure!(!b.is_empty(), "an empty object encoding cannot be packed");
        let len = u32::try_from(ENTRY_HEAD as usize + b.len()).map_err(|_| anyhow!("an object of 4 GiB or more cannot be packed"))?;
        entries.push((*id, Slot { offset: at, len }));
        at += u64::from(len);
    }
    entries.sort_unstable_by_key(|(id, s)| (*id, s.offset));
    if entries.windows(2).any(|w| w[0].0 == w[1].0) {
        entries.dedup_by_key(|(id, _)| *id);
        entries.sort_unstable_by_key(|(_, s)| s.offset);
        let mut cur = (HEAD + objects.len() * ENTRY) as u64;
        let mut keep = entries.iter();
        let mut next_off = keep.next().map(|(_, s)| s.offset);
        objects.retain(|(_, b)| {
            let off = cur;
            cur += ENTRY_HEAD + b.len() as u64;
            if next_off == Some(off) {
                next_off = keep.next().map(|(_, s)| s.offset);
                true
            } else {
                false
            }
        });
        let mut at = (HEAD + entries.len() * ENTRY) as u64;
        for (_, s) in &mut entries {
            s.offset = at;
            at += u64::from(s.len);
        }
        entries.sort_unstable_by_key(|(id, _)| *id);
    }
    if objects.len() > MAX_OBJECTS {
        bail!("at most {MAX_OBJECTS} objects per pack");
    }
    let head = HEAD + objects.len() * ENTRY;
    let total = head + objects.iter().map(|(_, b)| ENTRY_HEAD as usize + b.len()).sum::<usize>();
    let mut out = BytesMut::with_capacity(total);
    out.put_slice(MAGIC);
    out.put_u32(entries.len() as u32);
    for (id, s) in &entries {
        out.put_slice(&id.0);
        out.put_u64(s.offset);
        out.put_u32(s.len);
    }
    for (id, b) in objects {
        out.put_slice(&id.0);
        out.put_u32(b.len() as u32);
        out.put_slice(&b);
    }
    debug_assert_eq!(out.len(), total);
    Ok((out.freeze(), Index { entries }))
}

/// How many bytes at a pack's start hold its head and index, from its first bytes (at least the magic and the count).
pub fn head_len(first: &[u8]) -> Result<u64> {
    if first.len() < HEAD || &first[..MAGIC.len()] != MAGIC {
        bail!("not a pack");
    }
    let count = u32::from_be_bytes(first[MAGIC.len()..HEAD].try_into().expect("4 bytes")) as usize;
    if count > MAX_OBJECTS {
        bail!("a pack's index names {count} objects, more than {MAX_OBJECTS}");
    }
    Ok((HEAD + count * ENTRY) as u64)
}

fn parse_entry(e: &[u8; ENTRY], hl: u64, size: Option<u64>) -> Result<(ObjectId, Slot)> {
    let id = ObjectId(e[..32].try_into().expect("32 bytes"));
    let offset = u64::from_be_bytes(e[32..40].try_into().expect("8 bytes"));
    let len = u32::from_be_bytes(e[40..44].try_into().expect("4 bytes"));
    let end = offset.checked_add(u64::from(len)).ok_or_else(|| anyhow!("a pack slot past the end"))?;
    if offset < hl || u64::from(len) <= ENTRY_HEAD || size.is_some_and(|s| end > s) {
        bail!("a pack slot outside its entries");
    }
    Ok((id, Slot { offset, len }))
}

/// The index from a pack's first bytes (at least [`head_len`] of them), checked: ids sorted and distinct, every slot long enough for its entry's head and one byte, the slots tiling the entries from the index's end, and, when the pack's length `size` is known, ending at it. (Where each entry really ends is checked by every read of it: [`entry`].)
pub fn parse_index(first: &[u8], size: Option<u64>) -> Result<Index> {
    let hl = head_len(first)? as usize;
    if first.len() < hl {
        bail!("a pack's index is cut short");
    }
    let mut entries = Vec::with_capacity((hl - HEAD) / ENTRY);
    for e in first[HEAD..hl].as_chunks::<ENTRY>().0 {
        let (id, slot) = parse_entry(e, hl as u64, size)?;
        if entries.last().is_some_and(|(last, _): &(ObjectId, Slot)| *last >= id) {
            bail!("a pack's index is not sorted");
        }
        entries.push((id, slot));
    }
    let mut by_offset: Vec<Slot> = entries.iter().map(|(_, s)| *s).collect();
    by_offset.sort_unstable_by_key(|s| s.offset);
    let mut at = hl as u64;
    for s in &by_offset {
        if s.offset != at {
            bail!("a pack's slots do not tile its entries");
        }
        at = s.offset + u64::from(s.len);
    }
    if size.is_some_and(|size| size != at) {
        bail!("a pack's slots do not reach its end");
    }
    Ok(Index { entries })
}

/// Bytes of pack indexes one server holds in memory outside its lookup maps (BUG-1496), for every request together: indexes being read (`Packs::refresh`, `Packs::find_paged`), what a push or API commit reads of its staged uploads' indexes (`Packs::staged_slots`: it bisects by range and keeps only the slots its receipts name, BUG-1620), the index of a pack being written, and the staged-index cache's ([`STAGED_INDEXES`] of it at most). Each takes its share before it reads or builds the index, and holds it while the index is held ([`Held`]). A lookup's index joins the lookup maps once read (bounded by [`LOOKUP_BUDGET`]).
pub const INDEXES_HELD: usize = 96 << 20;
/// What the staged-index cache may hold of [`INDEXES_HELD`].
pub const STAGED_INDEXES: usize = 32 << 20;
const INDEX_WAIT: Duration = Duration::from_secs(10);

/// No share of [`INDEXES_HELD`] came free in time: the request is answered `busy` (503, try again), never with an index held outside the bound.
#[derive(Debug)]
pub struct IndexesFull;

impl std::fmt::Display for IndexesFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server holds as many pack indexes as it may; try again in a few seconds")
    }
}

impl std::error::Error for IndexesFull {}

/// Is `e` (or what it wraps, an I/O error's inner chain included) [`IndexesFull`]?
pub fn indexes_full(e: &anyhow::Error) -> bool {
    crate::error::caused_by::<IndexesFull>(e)
}

#[derive(Default)]
struct BoundState {
    held: HashMap<i64, usize>,
    waiting: HashMap<i64, usize>,
    last_large: Option<i64>,
}

/// A server-wide bound on bytes of indexes held ([`INDEXES_HELD`]), with a fair share per project (BUG-1620) and no clamping below what a holder actually allocates (BUG-1621).
#[derive(Clone)]
pub struct Bound {
    sem: Arc<tokio::sync::Semaphore>,
    state: Arc<Mutex<BoundState>>,
    notify: Arc<tokio::sync::Notify>,
    /// The largest share one holder may take (what the staged-index cache leaves of [`INDEXES_HELD`]).
    most: usize,
    wait: Duration,
}

fn subtract(counts: &mut HashMap<i64, usize>, project: i64, amount: usize) {
    if let Some(n) = counts.get_mut(&project) {
        *n = n.saturating_sub(amount);
        if *n == 0 {
            counts.remove(&project);
        }
    }
}

impl Bound {
    pub fn new(total: usize) -> Bound {
        Bound {
            sem: Arc::new(tokio::sync::Semaphore::new(total)),
            state: Arc::new(Mutex::new(BoundState::default())),
            notify: Arc::new(tokio::sync::Notify::new()),
            most: total,
            wait: INDEX_WAIT,
        }
    }

    fn permits(&self, bytes: u64) -> u32 {
        bytes.max(1).min(u32::MAX as u64) as u32
    }

    /// A share of `bytes`, not tied to one project.
    pub async fn take(&self, bytes: u64) -> Result<Share> {
        self.take_for(None, bytes).await
    }

    /// A share of `bytes` for `project`, waiting at most this bound's wait (only by a holder of none, so holders never wait on one another in a cycle). One project holds at most a quarter of `most` across concurrent shares, or one larger share alone (up to `most`, yielding after one when another project waits: BUG-1620); a share past `most` is refused (BUG-1621).
    pub async fn take_for(&self, project: Option<i64>, bytes: u64) -> Result<Share> {
        let want = self.permits(bytes) as usize;
        if want > self.most {
            return Err(anyhow::Error::new(IndexesFull));
        }
        struct Waiting<'a> {
            project: Option<i64>,
            state: &'a Mutex<BoundState>,
            registered: bool,
        }
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                if self.registered {
                    if let Some(p) = self.project {
                        let mut s = self.state.lock().unwrap();
                        subtract(&mut s.waiting, p, 1);
                    }
                }
            }
        }
        let quarter = (self.most / 4).max(1);
        let deadline = tokio::time::Instant::now() + self.wait;
        let mut guard = Waiting { project, state: &self.state, registered: false };
        loop {
            let notified = self.notify.notified();
            {
                let mut s = self.state.lock().unwrap();
                let can_take = match project {
                    None => true,
                    Some(p) => {
                        let cur = s.held.get(&p).copied().unwrap_or(0);
                        let other_waiting = s.waiting.iter().any(|(k, v)| *k != p && *v > 0);
                        cur + want <= quarter || (cur == 0 && (!other_waiting || s.last_large != Some(p)))
                    }
                };
                if can_take {
                    if let Ok(permit) = self.sem.clone().try_acquire_many_owned(want as u32) {
                        if let Some(p) = project {
                            *s.held.entry(p).or_default() += want;
                            if want > quarter {
                                s.last_large = Some(p);
                            } else if s.last_large != Some(p) {
                                s.last_large = None;
                            }
                        }
                        return Ok(Share {
                            permit: Some(permit),
                            project,
                            state: self.state.clone(),
                            notify: self.notify.clone(),
                        });
                    }
                    if !guard.registered {
                        if let Some(p) = project {
                            *s.waiting.entry(p).or_default() += 1;
                        }
                        guard.registered = true;
                    }
                } else if guard.registered {
                    if let Some(p) = project {
                        subtract(&mut s.waiting, p, 1);
                    }
                    guard.registered = false;
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(anyhow::Error::new(IndexesFull));
            }
            let sleep_for = (deadline - now).min(Duration::from_millis(5));
            let _ = tokio::time::timeout(sleep_for, notified).await;
        }
    }

    fn now(&self) -> Bound {
        Bound { wait: Duration::ZERO, ..self.clone() }
    }

    /// Bytes not held now.
    pub fn available(&self) -> usize {
        self.sem.available_permits()
    }
}

/// A share of a [`Bound`], given back when dropped.
pub struct Share {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    project: Option<i64>,
    state: Arc<Mutex<BoundState>>,
    notify: Arc<tokio::sync::Notify>,
}

impl Share {
    fn keep(&mut self, bytes: usize) {
        let Some(permit) = &mut self.permit else { return };
        let n = permit.num_permits();
        let keep = bytes.max(1);
        if n > keep {
            let give_back = n - keep;
            if let Some(p) = self.project {
                let mut s = self.state.lock().unwrap();
                subtract(&mut s.held, p, give_back);
            }
            drop(permit.split(give_back));
            self.notify.notify_waiters();
        }
    }

    fn unproject(&mut self) {
        if let Some(p) = self.project.take() {
            let n = self.permit.as_ref().map_or(0, |p| p.num_permits());
            let mut s = self.state.lock().unwrap();
            subtract(&mut s.held, p, n);
            drop(s);
            self.notify.notify_waiters();
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let n = self.permit.as_ref().map_or(0, |p| p.num_permits());
        if let Some(p) = self.project.take() {
            let mut s = self.state.lock().unwrap();
            subtract(&mut s.held, p, n);
        }
        drop(self.permit.take());
        self.notify.notify_waiters();
    }
}

/// An index held in memory with its share of the server's bound on indexes (BUG-1496): the share goes back when the last holder drops it.
pub struct Held {
    pub index: Arc<Index>,
    /// The pack's length.
    pub size: u64,
    _share: Share,
}

impl Held {
    pub(crate) fn new(index: Arc<Index>, size: u64, mut share: Share) -> Held {
        share.keep(index.weight());
        Held { index, size, _share: share }
    }

    pub(crate) fn unproject(&mut self) {
        self._share.unproject();
    }
}

/// Keep storage read accounting at the range request itself. One pack
/// lookup can bisect many windows and then load the matching index.
#[derive(Clone, Copy)]
pub(crate) struct IndexReader<'a>(pub &'a dyn BlobStore, pub &'a AtomicU64);

impl IndexReader<'_> {
    async fn range(self, key: &str, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.get_range(key, start, end).await
    }
}

// The first response can include object bytes beyond the index. Keep room
// for all of it alongside the largest parse that fits in this window.
fn first_peak() -> u64 {
    let count = (FIRST_READ as usize - HEAD) / ENTRY;
    FIRST_READ + (Index::read_weight_of(count) - HEAD - count * ENTRY) as u64
}

/// Read the pack index under a share of `bound`. One request suffices for
/// most packs. Drop both the first buffer and share before waiting for more.
pub async fn read_index(store: &dyn BlobStore, key: &str, bound: &Bound) -> Result<Option<Held>> {
    read_index_counted(IndexReader(store, &AtomicU64::new(0)), key, bound).await
}

async fn read_index_counted(reader: IndexReader<'_>, key: &str, bound: &Bound) -> Result<Option<Held>> {
    let project = project_of_key(key);
    let (probe, peak) = if first_peak() <= bound.most as u64 {
        (FIRST_READ, first_peak())
    } else {
        (HEAD as u64, Index::read_weight_of(0) as u64)
    };
    let share = bound.take_for(project, peak).await?;
    let Some((first, size)) = reader.range(key, 0, probe - 1).await? else { return Ok(None) };
    let hl = head_len(&first).with_context(|| format!("reading pack {key}"))?;
    let (bytes, share) = if hl <= probe {
        (first, share)
    } else {
        drop(first);
        drop(share);
        let count = (hl as usize - HEAD) / ENTRY;
        let share = bound.take_for(project, Index::read_weight_of(count) as u64).await?;
        let Some((bytes, total)) = reader.range(key, 0, hl - 1).await? else { return Ok(None) };
        ensure!(total == size, "pack {key} changed length");
        (bytes, share)
    };
    let index = parse_index(&bytes, Some(size)).with_context(|| format!("reading pack {key}"))?;
    drop(bytes);
    Ok(Some(Held::new(Arc::new(index), size, share)))
}

const PROJECT_WEIGHT: usize = 512;
const PACK_WEIGHT: usize = 128;
/// The lookup structures of all projects, together, by their real memory. Past it, the indexes used least recently are unloaded, those of the project in use too (BUG-1395, BUG-1396): a lookup that needs an unloaded index reads it again from storage ([`Packs::find_paged`]), so a project of any size always reads; then the entries of projects used least recently, never the one in use.
pub const LOOKUP_BUDGET: usize = 128 << 20;
const LISTINGS: usize = 3;

struct Listed {
    name: Arc<str>,
    index: Option<Arc<Index>>,
    used: AtomicU64,
}

#[derive(Default)]
struct Map {
    /// The project's listing was read at least once.
    loaded: bool,
    names: HashSet<Arc<str>>,
    /// Exclusive cursor for older listed packs not retained in memory.
    older: Option<(i64, String)>,
    /// Oldest first. Changed only through [`Map::push`], [`Map::retain`], [`Map::set_index`] and [`Map::take_index`], which keep `held`.
    packs: Vec<Listed>,
    /// What `packs` weighs, kept as they change: every push and landing asks every project's weight ([`Packs::evict`]), under the lock all projects share, and summing it pack by pack made each of them walk every pack the server lists, one at a time (BUG-2461).
    held: usize,
}

impl Map {
    fn weight(&self) -> usize {
        debug_assert_eq!(self.held, Self::weigh(&self.packs), "a change to the packs bypassed `held`");
        PROJECT_WEIGHT + self.held
    }

    fn weigh(packs: &[Listed]) -> usize {
        packs.iter().map(Self::weight_of).sum()
    }

    fn weight_of(l: &Listed) -> usize {
        PACK_WEIGHT + l.index.as_ref().map_or(0, |i| i.weight())
    }

    fn push(&mut self, l: Listed) {
        self.held += Self::weight_of(&l);
        self.packs.push(l);
    }

    fn retain(&mut self, keep: impl Fn(&Listed) -> bool) {
        self.packs.retain(keep);
        self.held = Self::weigh(&self.packs);
    }

    fn set_index(&mut self, at: usize, index: Arc<Index>) {
        let l = &mut self.packs[at];
        if l.index.is_none() {
            self.held += index.weight();
            l.index = Some(index);
        }
    }

    fn take_index(&mut self, at: usize) -> Option<Arc<Index>> {
        let i = self.packs[at].index.take()?;
        self.held -= i.weight();
        Some(i)
    }
}

struct ProjectPacks {
    /// Serialises listings; when the last one began, and [`Packs::gone`] then.
    listing: tokio::sync::Mutex<Option<(Instant, u64)>>,
    map: RwLock<Map>,
    used: AtomicU64,
}

/// What a lookup found.
pub enum Found {
    At(Arc<str>, Slot),
    /// In no pack this server knows of.
    Absent,
    /// In no loaded index, and some are unloaded ([`Packs::find_paged`]).
    Paged,
    /// The project's listing was never read here.
    Unloaded,
}

const RECENT_UPLOADS: usize = 8;
const RECENT_BUDGET: usize = 1 << 20;

type Recent = VecDeque<Arc<str>>;

/// Every project's listed packs, as this server knows them, and the packs staged here.
pub struct Packs {
    db: Option<sqlx::PgPool>,
    projects: RwLock<HashMap<i64, Arc<ProjectPacks>>>,
    /// [`LOOKUP_BUDGET`] (smaller in tests).
    budget: usize,
    tick: AtomicU64,
    /// How many times a pack was forgotten ([`Packs::forget`]): one a merge or a collection replaced, which a read on this server may have found gone from the store. A listing read before then may be from before the switch that replaced it, whenever it began (BUG-1898).
    gone: AtomicU64,
    /// [`INDEXES_HELD`]: every index held outside the lookup maps.
    bound: Bound,
    /// Indexes and lengths of packs staged recently, by name (a push on the server that took the upload reads them without a storage read), each holding its share of `bound`; `None` once discarded here.
    staged: LruCache<Option<Arc<Held>>>,
    recent: LruCache<Recent>,
    recent_lock: Mutex<()>,
}

fn name_key(project: i64, name: &str) -> ObjectId {
    let mut h = blake3::Hasher::new();
    h.update(b"pack");
    h.update(&project.to_le_bytes());
    h.update(name.as_bytes());
    ObjectId(*h.finalize().as_bytes())
}

fn person_key(project: i64, person: i64) -> ObjectId {
    let mut h = blake3::Hasher::new();
    h.update(b"recent uploads");
    h.update(&project.to_le_bytes());
    h.update(&person.to_le_bytes());
    ObjectId(*h.finalize().as_bytes())
}

/// What a push or API commit keeps of a staged pack's index (BUG-1496): how many objects it holds, its length, and the slots of the objects its receipts name.
pub struct StagedSlots {
    pub objects: usize,
    pub size: u64,
    pub slots: Vec<(ObjectId, Slot)>,
}

/// Classification of receipted upload containers (`BUG-2661`).
pub struct ReceiptPacks {
    /// Containers still `STAGED` or `LISTED`; any container absent from both `usable` and `vanished` was discarded by an earlier check refusal (`BUG-930`, `BUG-1155`).
    pub usable: HashSet<Arc<str>>,
    /// Containers consumed by a committing request or swept (`objects < 0` or row deleted, not refused by checks), whose objects answer `409 Conflict` when read (`BUG-2661`).
    pub vanished: HashSet<Arc<str>>,
}

/// Classification of pack names supplied in `PushRequest::packs` (BUG-1150, BUG-2851). Staged pack names carry a keyed BLAKE3 tag bound to `(project, person)` ([`new_staged_name`]): a missing `packs` row whose signed name verifies for `(project, person)` under `receipt_key` was already consumed and purged in `objects` layout (or swept) and goes into `consumed` (`409 Conflict`, keeping sibling uploads); every other missing name (forged name, another person's pack, another project's pack) goes into `invalid` together with packs discarded by an earlier check refusal (`state = DISCARDED`, `objects >= 0`) so all of them receive the exact same `400 bad_request` answer (zero oracle).
pub struct PackCheck {
    /// Packs `person` staged in `project` that are still `STAGED` or `LISTED`.
    pub usable: HashSet<Arc<str>>,
    /// Packs `person` staged in `project` that a committing request already consumed (`state = DISCARDED`, `objects < 0`, `BUG-2661`, or a missing row whose signed name verifies for `(project, person)`, `BUG-2851`): answer `409 Conflict` without discarding sibling packs.
    pub consumed: HashSet<Arc<str>>,
    /// Packs not owned by `person` in `project`, never staged, or discarded by an earlier check refusal (`state = DISCARDED`, `objects >= 0`, `BUG-930`, `BUG-1155`): answer `400 bad_request` and never touch them.
    pub invalid: HashSet<Arc<str>>,
}

/// Result of looking up one object across a push's named staged packs (`PushRequest::packs`, `BUG-2870`).
pub enum StagedLookup {
    /// Found in staged pack `name` at `slot`.
    Found(Arc<str>, Slot),
    /// Not in any of the named packs (all named packs still exist).
    NotFound,
    /// Not found in any live pack, and at least one named pack is gone (tombstoned in `self.staged` or missing from `store`).
    PackGone,
}

/// Result of checking only this server's `Packs::staged` cache for one object across `PushRequest::packs` (`BUG-2870`).
pub enum CachedStagedLookup<'a> {
    /// Resolved purely from `self.staged` without touching `store` or `bound`.
    Done(StagedLookup),
    /// Not found in cached packs; `uncached` packs must be bisected via [`Packs::find_staged_slot_uncached`]. `gone` records whether any cached pack was already tombstoned.
    Miss { uncached: Vec<&'a Arc<str>>, gone: bool },
}

impl Packs {
    pub fn new(db: Option<sqlx::PgPool>) -> Packs {
        Packs {
            db,
            projects: RwLock::new(HashMap::new()),
            budget: LOOKUP_BUDGET,
            tick: AtomicU64::new(0),
            gone: AtomicU64::new(0),
            bound: Bound { most: INDEXES_HELD - STAGED_INDEXES, ..Bound::new(INDEXES_HELD) },
            staged: LruCache::new(STAGED_INDEXES),
            recent: LruCache::new(RECENT_BUDGET),
            recent_lock: Mutex::new(()),
        }
    }

    /// The server's bound on indexes held outside the lookup maps.
    pub fn bound(&self) -> &Bound {
        &self.bound
    }

    fn now(&self) -> u64 {
        self.tick.fetch_add(1, Ordering::Relaxed)
    }

    fn project(&self, project: i64) -> Arc<ProjectPacks> {
        if let Some(p) = self.projects.read().unwrap().get(&project).cloned() {
            p.used.store(self.now(), Ordering::Relaxed);
            return p;
        }
        let mut g = self.projects.write().unwrap();
        let fresh = !g.contains_key(&project);
        let p = g
            .entry(project)
            .or_insert_with(|| {
                Arc::new(ProjectPacks {
                    listing: tokio::sync::Mutex::new(None),
                    map: RwLock::new(Map::default()),
                    used: AtomicU64::new(0),
                })
            })
            .clone();
        p.used.store(self.now(), Ordering::Relaxed);
        if fresh {
            Self::evict(&mut g, project, self.budget);
        }
        p
    }

    /// Where object `id` of `project` is, among the indexes this server has loaded (newest pack first).
    pub fn find(&self, project: i64, id: &ObjectId) -> Found {
        self.find_in(&self.project(project), id)
    }

    fn find_in(&self, p: &ProjectPacks, id: &ObjectId) -> Found {
        let m = p.map.read().unwrap();
        let mut paged = m.older.is_some();
        for l in m.packs.iter().rev() {
            match &l.index {
                Some(index) => {
                    if let Some(s) = index.get(id) {
                        l.used.store(self.now(), Ordering::Relaxed);
                        return Found::At(l.name.clone(), s);
                    }
                }
                None => paged = true,
            }
        }
        match (m.loaded, paged) {
            (false, _) => Found::Unloaded,
            (true, true) => Found::Paged,
            (true, false) => Found::Absent,
        }
    }

    /// Where object `id` of `project` is stored in a listed pack: in the indexes this server holds; or (`again`, after a miss everywhere since `since`) in one listed since, or one whose index it unloaded past its budget, read again from storage. One project entry serves the whole lookup, so an eviction of the project's entry meanwhile (another project's lookup) never empties it (BUG-1495's class).
    pub async fn locate(&self, store: &Arc<dyn BlobStore>, project: i64, id: &ObjectId, again: bool, since: Instant, reads: &AtomicU64) -> Result<Option<(Arc<str>, Slot)>> {
        let p = self.project(project);
        if !again {
            match self.find_in(&p, id) {
                Found::At(n, s) => return Ok(Some((n, s))),
                Found::Absent | Found::Paged => return Ok(None),
                Found::Unloaded => {}
            }
        }
        let mut found = None;
        for _ in 0..LISTINGS {
            let gone = self.gone.load(Ordering::SeqCst);
            self.refresh_in(&p, store, project, since, reads).await?;
            found = self.find_paged_in(&p, store, project, id, reads).await?;
            if found.is_some() || self.gone.load(Ordering::SeqCst) == gone {
                break;
            }
        }
        Ok(found)
    }

    /// [`Packs::find`] in every listed pack of `project` this server knows: the loaded indexes are searched and the unloaded ones named **under one read of the map**, then those are read again from storage, one at a time, newest first, each bisected by range and only the matching index loaded (BUG-1495: a lookup that only searched the indexes unloaded when it began missed one another lookup paged in meanwhile). So whatever pages in or out concurrently, every pack is searched: loaded ones then, unloaded ones from storage.
    pub async fn find_paged(&self, store: &Arc<dyn BlobStore>, project: i64, id: &ObjectId, reads: &AtomicU64) -> Result<Option<(Arc<str>, Slot)>> {
        self.find_paged_in(&self.project(project), store, project, id, reads).await
    }

    async fn find_paged_in(&self, p: &Arc<ProjectPacks>, store: &Arc<dyn BlobStore>, project: i64, id: &ObjectId, reads: &AtomicU64) -> Result<Option<(Arc<str>, Slot)>> {
        let (mut unloaded, mut older) = {
            let m = p.map.read().unwrap();
            let mut unloaded = Vec::new();
            for l in m.packs.iter().rev() {
                match &l.index {
                    Some(index) => {
                        if let Some(s) = index.get(id) {
                            l.used.store(self.now(), Ordering::Relaxed);
                            return Ok(Some((l.name.clone(), s)));
                        }
                    }
                    None => unloaded.push(l.name.clone()),
                }
            }
            (unloaded, m.older.clone())
        };
        let reader = IndexReader(&**store, reads);
        let mut cached_page = true;
        loop {
            for name in unloaded {
                let k = key(project, &name);
                let Some(found) = self.stored_slots(reader, project, &k, std::slice::from_ref(id)).await? else {
                    self.forget(project, std::slice::from_ref(&name));
                    continue;
                };
                let Some((_, slot)) = found.slots.first().copied() else { continue };
                if cached_page {
                    if let Some(held) = read_index_counted(reader, &k, &self.bound).await? {
                        self.load(p, project, &name, &held.index);
                    }
                }
                return Ok(Some((name, slot)));
            }
            let Some(cursor) = older else { return Ok(None) };
            (unloaded, older) = self.listing_page(project, Some(cursor)).await?;
            cached_page = false;
        }
    }

    fn load(&self, p: &Arc<ProjectPacks>, project: i64, name: &str, index: &Arc<Index>) {
        if !self.projects.read().unwrap().get(&project).is_some_and(|q| Arc::ptr_eq(q, p)) {
            return;
        }
        {
            let mut m = p.map.write().unwrap();
            if let Some(at) = m.packs.iter().rposition(|l| &*l.name == name) {
                m.set_index(at, index.clone());
                m.packs[at].used.store(self.now(), Ordering::Relaxed);
            }
        }
        self.evict_now(project);
    }

    fn add(&self, project: i64, packs: Vec<(Arc<str>, Option<Arc<Index>>)>, loaded: bool) {
        let p = self.project(project);
        {
            let mut m = p.map.write().unwrap();
            if self.db.is_some() && m.names.len().saturating_add(packs.len()) > self.listing_limit() {
                // A transaction supplied new names without their ordering keys.
                // Rebuild the page and cursor together on the next lookup.
                drop(m);
                self.invalidate_project(project);
                return;
            }
            for (name, index) in packs {
                if !m.names.insert(name.clone()) {
                    continue;
                }
                m.push(Listed { name, index, used: AtomicU64::new(self.now()) });
            }
            m.loaded |= loaded;
        }
        self.evict_now(project);
    }

    /// Drop packs `names` from `project`'s in-memory lookup map (S29: packs a merge or garbage-collection pass replaced and turned discarded).
    pub fn forget(&self, project: i64, names: &[Arc<str>]) {
        if names.is_empty() {
            return;
        }
        self.gone.fetch_add(1, Ordering::SeqCst);
        for n in names {
            self.staged.insert_scoped(name_key(project, n), project, None, 64);
        }
        let Some(p) = self.projects.read().unwrap().get(&project).cloned() else {
            return;
        };
        let mut m = p.map.write().unwrap();
        for n in names {
            m.names.remove(n);
        }
        let names = std::mem::take(&mut m.names);
        m.retain(|l| names.contains(&l.name));
        m.names = names;
    }

    /// Drop `project`'s cached pack listing when a cross-server GC epoch changes so the next lookup refreshes `LISTED` packs from the database.
    pub fn invalidate_project(&self, project: i64) {
        if self.db.is_some() {
            self.projects.write().unwrap().remove(&project);
        }
    }

    fn evict_now(&self, project: i64) {
        let mut g = self.projects.write().unwrap();
        Self::evict(&mut g, project, self.budget);
    }

    fn evict(g: &mut HashMap<i64, Arc<ProjectPacks>>, keep: i64, budget: usize) {
        let mut total: usize = g.values().map(|p| p.map.read().unwrap().weight()).sum();
        if total <= budget {
            return;
        }
        let budget = budget - budget / 8;
        let mut loaded: Vec<(u64, i64, Arc<str>)> = Vec::new();
        for (k, p) in g.iter() {
            for l in p.map.read().unwrap().packs.iter().filter(|l| l.index.is_some()) {
                loaded.push((l.used.load(Ordering::Relaxed), *k, l.name.clone()));
            }
        }
        loaded.sort();
        for (_, k, name) in loaded {
            if total <= budget {
                return;
            }
            let p = &g[&k];
            let mut m = p.map.write().unwrap();
            if let Some(at) = m.packs.iter().position(|l| l.name == name) {
                if let Some(i) = m.take_index(at) {
                    total -= i.weight();
                }
            }
        }
        let mut by_use: Vec<(u64, i64)> = g.iter().filter(|(k, _)| **k != keep).map(|(k, p)| (p.used.load(Ordering::Relaxed), *k)).collect();
        by_use.sort();
        for (_, k) in by_use {
            if total <= budget {
                break;
            }
            if let Some(p) = g.remove(&k) {
                total -= p.map.read().unwrap().weight();
            }
        }
    }

    /// Read `project`'s listing again, and the indexes of the packs this server does not know, unless a listing began after `since` (it holds every pack listed before then) **and no pack was forgotten since it began** (BUG-1898: one found gone from the store was replaced by a switch that listing may not have seen, so a lookup that began before the listing, found its pack gone after it, and took the listing for a current one answered "missing" for an object the merged pack holds).
    pub async fn refresh(&self, store: &Arc<dyn BlobStore>, project: i64, since: Instant, reads: &AtomicU64) -> Result<()> {
        self.refresh_in(&self.project(project), store, project, since, reads).await
    }

    async fn refresh_in(&self, p: &Arc<ProjectPacks>, store: &Arc<dyn BlobStore>, project: i64, since: Instant, reads: &AtomicU64) -> Result<()> {
        let mut last = p.listing.lock().await;
        let gone = self.gone.load(Ordering::SeqCst);
        if last.is_some_and(|(t, g)| t >= since && g == gone) {
            return Ok(());
        }
        let began = (Instant::now(), gone);
        if self.db.is_none() {
            p.map.write().unwrap().loaded = true;
            *last = Some(began);
            return Ok(());
        }
        let (names, older) = self.listing_page(project, None).await?;
        let new = {
            let mut m = p.map.write().unwrap();
            let current: HashSet<_> = names.iter().cloned().collect();
            m.names.retain(|n| current.contains(n));
            m.retain(|l| current.contains(&l.name));
            m.older = older;
            let mut new = Vec::new();
            for name in names.into_iter().rev() {
                if m.names.insert(name.clone()) {
                    m.push(Listed { name: name.clone(), index: None, used: AtomicU64::new(self.now()) });
                    new.push(name);
                }
            }
            new
        };
        self.evict_now(project);
        self.load_listed(p, store, project, new, reads).await?;
        *last = Some(began);
        Ok(())
    }

    fn listing_limit(&self) -> usize {
        // At most 1 MiB of names per page, even for a very large project.
        (self.budget.saturating_sub(PROJECT_WEIGHT) / PACK_WEIGHT).clamp(1, 8192)
    }

    async fn listing_page(&self, project: i64, cursor: Option<(i64, String)>) -> Result<(Vec<Arc<str>>, Option<(i64, String)>)> {
        const _: () = assert!(LISTED == 1);
        let limit = self.listing_limit();
        let mut rows: Vec<(i64, String)> = sqlx::query_as(
            "SELECT created_at, name FROM packs WHERE project_id = $1 AND state = 1 \
             AND ($2::bigint IS NULL OR (created_at, name) < ($2, $3)) ORDER BY created_at DESC, name DESC LIMIT $4",
        )
        .bind(project)
        .bind(cursor.as_ref().map(|(t, _)| *t))
        .bind(cursor.map(|(_, name)| name))
        .bind((limit + 1) as i64)
        .fetch_all(self.db.as_ref().expect("database listing"))
        .await?;
        let older = if rows.len() > limit {
            rows.pop();
            rows.last().cloned()
        } else {
            None
        };
        Ok((rows.into_iter().map(|(_, n)| Arc::from(n)).collect(), older))
    }

    async fn load_listed(&self, p: &Arc<ProjectPacks>, store: &Arc<dyn BlobStore>, project: i64, new: Vec<Arc<str>>, reads: &AtomicU64) -> Result<()> {
        let bound = self.bound.now();
        let mut set = tokio::task::JoinSet::new();
        let mut it = new.into_iter();
        loop {
            while set.len() < 16 {
                let Some(name) = it.next() else { break };
                let (k, store, bound) = (key(project, &name), store.clone(), bound.clone());
                set.spawn(async move {
                    let count = AtomicU64::new(0);
                    let index = read_index_counted(IndexReader(&*store, &count), &k, &bound).await;
                    (name, index, count.into_inner())
                });
            }
            let Some(result) = set.join_next().await else { break };
            let (name, index, count) = result?;
            reads.fetch_add(count, Ordering::Relaxed);
            match index {
                Ok(Some(held)) => self.load(p, project, &name, &held.index),
                Ok(None) => self.forget(project, &[name]),
                Err(e) if indexes_full(&e) => it = Vec::new().into_iter(),
                Err(e) => return Err(e),
            }
        }
        p.map.write().unwrap().loaded = true;
        Ok(())
    }

    /// Packs this server listed in a transaction that committed (an index `None`: loaded when a lookup needs it).
    pub fn listed(&self, project: i64, packs: Vec<(Arc<str>, Option<Arc<Index>>)>) {
        let loaded = self.db.is_none() || self.project(project).map.read().unwrap().loaded;
        if loaded {
            self.add(project, packs, self.db.is_none());
        }
    }

    /// [`Packs::listed`], with every index in hand.
    pub fn listed_here(&self, project: i64, packs: Vec<(Arc<str>, Arc<Index>)>) {
        self.listed(project, packs.into_iter().map(|(n, i)| (n, Some(i))).collect());
    }

    /// Record staged pack `name` of `project` (`person` `None`: written by a merge or garbage-collection pass, S29) before it is written.
    pub async fn record_staged_by(&self, project: i64, person: Option<i64>, name: &str, size: u64, objects: usize) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        sqlx::query("INSERT INTO packs (project_id, name, state, person_id, size, objects, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)")
            .bind(project)
            .bind(name)
            .bind(STAGED)
            .bind(person)
            .bind(size as i64)
            .bind(objects as i64)
            .bind(veil_core::now_millis())
            .execute(db)
            .await?;
        Ok(())
    }

    /// Clear `person_id` on a staged pack row whose storage write failed before quota was committed,
    /// so background sweep still removes any partial storage object without double-decrementing `project_usage`.
    pub async fn clear_staged_owner(&self, project: i64, name: &str) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        sqlx::query("UPDATE packs SET person_id = NULL WHERE project_id = $1 AND name = $2 AND state = $3")
            .bind(project)
            .bind(name)
            .bind(STAGED)
            .execute(db)
            .await?;
        Ok(())
    }

    /// Remember the index of a pack staged here, by `person`, with its share of the bound (given back when the cache drops it, or now if the cache does not keep it), and list it in `recent` for `person`.
    pub fn staged_here(&self, project: i64, person: i64, name: &Arc<str>, held: Held) {
        self.staged_index_here(project, name, held);
        self.release_recent(project, person, std::slice::from_ref(name));
    }

    /// Cache the index of a newly staged upload container without adding it to `recent` yet (`objects` layout: added to `recent` only if the request ends without discarding the container, `BUG-2661`).
    pub fn staged_index_here(&self, project: i64, name: &Arc<str>, mut held: Held) {
        held.unproject();
        let w = held.index.weight();
        self.staged.insert_scoped(name_key(project, name), project, Some(Arc::new(held)), w);
    }

    pub(crate) fn tombstone(&self, project: i64, names: &[String]) {
        for name in names {
            self.staged.insert_scoped(name_key(project, name), project, None, 64);
        }
    }

    /// Whether `name` was marked discarded in this server's staged-index cache.
    pub fn is_discarded_here(&self, project: i64, name: &str) -> bool {
        matches!(self.staged.get(&name_key(project, name)), Some(None))
    }

    /// Remove `names` from `person`'s `recent` upload list so no concurrent upload is handed an in-flight container (`BUG-2661`).
    pub fn claim_recent(&self, project: i64, person: i64, names: &[Arc<str>]) {
        self.take_recent(project, person, names);
    }

    /// Only return names actually removed, so a failed validation can restore
    /// prior claims without putting unverified names into the cache.
    pub(crate) fn take_recent(&self, project: i64, person: i64, names: &[Arc<str>]) -> Vec<Arc<str>> {
        let mut taken = Vec::new();
        if names.is_empty() {
            return taken;
        }
        let _g = self.recent_lock.lock().unwrap();
        let k = person_key(project, person);
        let Some(mut q) = self.recent.get(&k) else { return taken };
        q.retain(|n| {
            if names.contains(n) {
                taken.push(n.clone());
                false
            } else {
                true
            }
        });
        if !taken.is_empty() {
            let w = 96 + q.len() * 48;
            self.recent.insert_scoped(k, project, q, w);
            // release_recent pushes at the front.
            taken.reverse();
        }
        taken
    }

    /// Return `names` (those not discarded here) to `person`'s `recent` upload list when a request ends without discarding them (`BUG-1157`, `BUG-2661`).
    pub fn release_recent(&self, project: i64, person: i64, names: &[Arc<str>]) {
        if names.is_empty() {
            return;
        }
        let _g = self.recent_lock.lock().unwrap();
        let k = person_key(project, person);
        let mut q = self.recent.get(&k).unwrap_or_default();
        for name in names {
            if self.is_discarded_here(project, name) {
                continue;
            }
            q.retain(|n| n != name);
            q.push_front(name.clone());
        }
        q.truncate(RECENT_UPLOADS);
        let w = 96 + q.len() * 48;
        self.recent.insert_scoped(k, project, q, w);
    }

    /// The index of pack `name` of `project` if the staged-index cache holds it (a listed upload's, for the lookup maps).
    pub fn staged_cached(&self, project: i64, name: &str) -> Option<Arc<Index>> {
        self.staged.get(&name_key(project, name)).flatten().map(|h| h.index.clone())
    }

    /// A pack `person` staged here recently that holds every one of `ids` and is still staged or listed (asked of the database): an upload of those objects again gets its receipts instead of a new pack. A candidate is atomically removed from `recent` before `usable` is awaited so no concurrent upload can be handed the same container (`BUG-2661`).
    pub async fn staged_holding(&self, project: i64, person: i64, ids: &[ObjectId]) -> Result<Option<Arc<str>>> {
        let k = person_key(project, person);
        loop {
            let candidate = {
                let _g = self.recent_lock.lock().unwrap();
                let Some(mut q) = self.recent.get(&k) else { return Ok(None) };
                let mut picked = None;
                let mut idx = 0;
                while idx < q.len() {
                    let matches = match self.staged.get(&name_key(project, &q[idx])) {
                        Some(Some(held)) => ids.iter().all(|id| held.index.get(id).is_some()),
                        _ => false,
                    };
                    if matches {
                        picked = q.remove(idx);
                        break;
                    }
                    idx += 1;
                }
                if picked.is_some() {
                    let w = 96 + q.len() * 48;
                    self.recent.insert_scoped(k, project, q, w);
                }
                picked
            };
            let Some(name) = candidate else { return Ok(None) };
            let names = std::slice::from_ref(&name);
            match self.usable(project, person, names).await {
                Ok(usable) if usable.contains(&name) => return Ok(Some(name)),
                Ok(_) => {}
                Err(e) => {
                    self.release_recent(project, person, names);
                    return Err(e);
                }
            }
        }
    }

    /// Of packs `names`, those `person` uploaded that are staged or listed now (not discarded): the only uploads a receipt may name.
    pub async fn usable(&self, project: i64, person: i64, names: &[Arc<str>]) -> Result<HashSet<Arc<str>>> {
        let Some(db) = &self.db else { return Ok(names.iter().cloned().collect()) };
        if names.is_empty() {
            return Ok(HashSet::new());
        }
        let asked: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM packs WHERE project_id = $1 AND name = ANY($2) AND person_id = $3 AND state IN ($4, $5)",
        )
        .bind(project)
        .bind(&asked)
        .bind(person)
        .bind(STAGED)
        .bind(LISTED)
        .fetch_all(db)
        .await?;
        let rows: HashSet<String> = rows.into_iter().collect();
        Ok(names.iter().filter(|n| rows.contains(&***n)).cloned().collect())
    }

    async fn owned_rows(db: &sqlx::PgPool, project: i64, person: i64, names: &[Arc<str>]) -> Result<HashMap<String, (i16, i64)>> {
        let asked: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let rows: Vec<(String, i16, i64)> = sqlx::query_as(
            "SELECT name, state, objects FROM packs WHERE project_id = $1 AND name = ANY($2) AND person_id = $3",
        )
        .bind(project)
        .bind(&asked)
        .bind(person)
        .fetch_all(db)
        .await?;
        Ok(rows.into_iter().map(|(n, s, o)| (n, (s, o))).collect())
    }

    /// Classify `names` (all verified by `sync::receipted` as issued to `person` in `project`): containers still `STAGED` or `LISTED` go into `usable`; containers discarded by an earlier check refusal (`state = DISCARDED` with `objects >= 0`, `BUG-930` / `BUG-1155`) are omitted from both sets so checks answer `400`; containers consumed by a committing request or swept (`objects < 0` or row deleted, `BUG-2661`) go into `vanished`.
    pub async fn usable_for_receipts(&self, project: i64, person: i64, names: &[Arc<str>]) -> Result<ReceiptPacks> {
        let Some(db) = &self.db else {
            return Ok(ReceiptPacks {
                usable: names.iter().cloned().collect(),
                vanished: HashSet::new(),
            });
        };
        if names.is_empty() {
            return Ok(ReceiptPacks {
                usable: HashSet::new(),
                vanished: HashSet::new(),
            });
        }
        let by_name = Self::owned_rows(db, project, person, names).await?;
        let mut usable = HashSet::with_capacity(names.len());
        let mut vanished = HashSet::new();
        for n in names {
            match by_name.get(&**n) {
                Some(&(s, _)) if s == STAGED || s == LISTED => {
                    usable.insert(n.clone());
                }
                Some(&(s, objs)) if s == DISCARDED && objs >= 0 => {}
                _ => {
                    vanished.insert(n.clone());
                }
            }
        }
        Ok(ReceiptPacks { usable, vanished })
    }

    /// Classify pack names supplied directly by `PushRequest::packs` (`BUG-1150`, `BUG-2851`). Only packs whose `packs` row belongs to `person` in `project` and is `STAGED` or `LISTED` are `usable`. A row owned by `person` with `state = DISCARDED` and `objects < 0` (consumed by a committing request, `BUG-2661`), or a missing row whose name is authenticated for `(project, person)` under `receipt_key` (consumed and purged in `objects` layout or swept, `BUG-2851`), goes into `consumed`. Every other name (another person's pack, another project's pack, a forged name, or a pack discarded by an earlier check refusal with `objects >= 0`) goes into `invalid`.
    pub async fn usable_for_packs(
        &self,
        project: i64,
        person: i64,
        names: &[Arc<str>],
        receipt_key: Option<&[u8; 32]>,
    ) -> Result<PackCheck> {
        let Some(db) = &self.db else {
            return Ok(PackCheck {
                usable: names.iter().cloned().collect(),
                consumed: HashSet::new(),
                invalid: HashSet::new(),
            });
        };
        if names.is_empty() {
            return Ok(PackCheck {
                usable: HashSet::new(),
                consumed: HashSet::new(),
                invalid: HashSet::new(),
            });
        }
        let by_name = Self::owned_rows(db, project, person, names).await?;
        let mut usable = HashSet::with_capacity(names.len());
        let mut consumed = HashSet::new();
        let mut invalid = HashSet::new();
        for n in names {
            match by_name.get(&**n) {
                Some(&(s, _)) if s == STAGED || s == LISTED => {
                    usable.insert(n.clone());
                }
                Some(&(s, objs)) if s == DISCARDED && objs < 0 => {
                    consumed.insert(n.clone());
                }
                None if receipt_key.is_some_and(|k| verify_staged_name(k, project, person, n)) => {
                    consumed.insert(n.clone());
                }
                _ => {
                    invalid.insert(n.clone());
                }
            }
        }
        Ok(PackCheck { usable, consumed, invalid })
    }

    /// The index and length of staged pack `name`, with its share of the bound: from the staged-index cache, or read under a project-attributed share of its own (`BUG-2870`: never unprojected outside the bounded `self.staged` cache); `None` if it is not in the store (discarded).
    pub async fn staged_index(&self, store: &dyn BlobStore, project: i64, name: &str) -> Result<Option<Arc<Held>>> {
        self.staged_index_counted(IndexReader(store, &AtomicU64::new(0)), project, name).await
    }

    pub(crate) async fn staged_index_counted(&self, reader: IndexReader<'_>, project: i64, name: &str) -> Result<Option<Arc<Held>>> {
        if let Some(i) = self.staged.get(&name_key(project, name)) {
            return Ok(i);
        }
        Ok(read_index_counted(reader, &key(project, name), &self.bound).await?.map(Arc::new))
    }

    /// What a push or API commit keeps of staged pack `name` (BUG-1496, BUG-1620): its object count, its length and the slots of `ids` in it. If the staged-index cache holds the index, it is searched there; otherwise the sorted index on disk is bisected with ranged reads of at most [`FIRST_READ`] bytes, under a share covering the window and its parse, without loading large indexes. `None` if the pack is not in the store (discarded).
    pub async fn staged_slots(&self, store: &dyn BlobStore, project: i64, name: &str, ids: &[ObjectId]) -> Result<Option<StagedSlots>> {
        self.staged_slots_counted(IndexReader(store, &AtomicU64::new(0)), project, name, ids, true).await
    }

    /// Like [`Packs::staged_slots`], without requiring every id in `ids` to exist in `name` (`PushRequest::packs`, `BUG-1150`, `BUG-2852`, `BUG-2870`). A hit in `self.staged` searches the cached index and drops its `Arc<Held>` at once; a miss bisects the stored index under one window share (dropped at once), preserving `Bound::take_for`'s deadlock-freedom and per-project fairness.
    pub async fn staged_slots_optional(
        &self,
        store: &dyn BlobStore,
        project: i64,
        name: &str,
        ids: &[ObjectId],
    ) -> Result<Option<StagedSlots>> {
        self.staged_slots_counted(IndexReader(store, &AtomicU64::new(0)), project, name, ids, false).await
    }

    pub(crate) async fn staged_slots_counted(
        &self, reader: IndexReader<'_>, project: i64, name: &str, ids: &[ObjectId], every: bool,
    ) -> Result<Option<StagedSlots>> {
        let found = match self.staged.get(&name_key(project, name)) {
            Some(Some(held)) => {
                let slots = ids.iter().filter_map(|id| Some((*id, held.index.get(id)?))).collect();
                Some(StagedSlots { objects: held.index.len(), size: held.size, slots })
            }
            Some(None) => None,
            None => self.stored_slots(reader, project, &key(project, name), ids).await?,
        };
        if let Some(pack) = &found {
            // Both paths reconstruct slots in request order, including duplicates.
            ensure!(!every || pack.slots.len() == ids.len(), "staged pack {name} lacks a requested object");
        }
        Ok(found)
    }

    /// Synchronous fast path for [`Packs::find_staged_slot`]: search every pack in `names` that is currently in `self.staged`, dropping each `Arc<Held>` immediately before moving on. Never touches `store` or `bound`.
    pub fn find_staged_slot_cached<'a>(&self, project: i64, names: &'a [Arc<str>], id: &ObjectId) -> CachedStagedLookup<'a> {
        let mut uncached: Vec<&'a Arc<str>> = Vec::new();
        let mut gone = false;
        for n in names {
            match self.staged.get(&name_key(project, n)) {
                Some(Some(held)) => {
                    if let Some(slot) = held.index.get(id) {
                        return CachedStagedLookup::Done(StagedLookup::Found(n.clone(), slot));
                    }
                }
                Some(None) => {
                    gone = true;
                }
                None => {
                    uncached.push(n);
                }
            }
        }
        if uncached.is_empty() {
            CachedStagedLookup::Done(if gone { StagedLookup::PackGone } else { StagedLookup::NotFound })
        } else {
            CachedStagedLookup::Miss { uncached, gone }
        }
    }

    /// Async slow path for [`Packs::find_staged_slot`]: bisect each uncached staged pack via `Packs::stored_slots` under one window share at a time (dropped at once).
    pub async fn find_staged_slot_uncached(
        &self,
        store: &dyn BlobStore,
        project: i64,
        uncached: &[&Arc<str>],
        gone: bool,
        id: &ObjectId,
    ) -> Result<StagedLookup> {
        self.find_uncached(IndexReader(store, &AtomicU64::new(0)), project, uncached, gone, id).await
    }

    pub(crate) async fn find_uncached(
        &self, reader: IndexReader<'_>, project: i64, uncached: &[&Arc<str>], mut gone: bool, id: &ObjectId,
    ) -> Result<StagedLookup> {
        for n in uncached {
            match self.stored_slots(reader, project, &key(project, n), std::slice::from_ref(id)).await? {
                Some(ss) => {
                    if let Some(&(_, slot)) = ss.slots.first() {
                        return Ok(StagedLookup::Found((*n).clone(), slot));
                    }
                }
                None => {
                    gone = true;
                }
            }
        }
        Ok(if gone { StagedLookup::PackGone } else { StagedLookup::NotFound })
    }

    /// Look up `id` across `names` for `PushRequest::packs` (`BUG-2870`): checks `self.staged` hits first (dropping each `Arc<Held>` at once), then bisects misses via `Packs::stored_slots` under one window share at a time.
    pub async fn find_staged_slot(
        &self,
        store: &dyn BlobStore,
        project: i64,
        names: &[Arc<str>],
        id: &ObjectId,
    ) -> Result<StagedLookup> {
        self.find_staged_counted(IndexReader(store, &AtomicU64::new(0)), project, names, id).await
    }

    pub(crate) async fn find_staged_counted(
        &self, reader: IndexReader<'_>, project: i64, names: &[Arc<str>], id: &ObjectId,
    ) -> Result<StagedLookup> {
        match self.find_staged_slot_cached(project, names, id) {
            CachedStagedLookup::Done(r) => Ok(r),
            CachedStagedLookup::Miss { uncached, gone } => {
                self.find_uncached(reader, project, &uncached, gone, id).await
            }
        }
    }

    async fn stored_slots(&self, reader: IndexReader<'_>, project: i64, k: &str, ids: &[ObjectId]) -> Result<Option<StagedSlots>> {
        let _share = self.bound.take_for(Some(project), first_peak()).await?;
        let Some((first, size)) = reader.range(k, 0, FIRST_READ - 1).await? else { return Ok(None) };
        let hl = head_len(&first).with_context(|| format!("reading pack {k}"))?;
        if size < hl {
            bail!("a pack's index is cut short");
        }
        let count = (hl as usize - HEAD) / ENTRY;
        let in_first = ((first.len().min(hl as usize) - HEAD) / ENTRY).min(count);
        if in_first == count {
            let idx = parse_index(&first, Some(size)).with_context(|| format!("reading pack {k}"))?;
            drop(first);
            let slots = ids.iter().filter_map(|id| Some((*id, idx.get(id)?))).collect();
            return Ok(Some(StagedSlots { objects: count, size, slots }));
        }
        if ids.is_empty() {
            return Ok(Some(StagedSlots { objects: count, size, slots: Vec::new() }));
        }
        let mut wanted: Vec<ObjectId> = ids.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let mut found: HashMap<ObjectId, Slot> = HashMap::with_capacity(wanted.len());
        let last_first = lookup_slice(&first[HEAD..HEAD + in_first * ENTRY], hl, size, None, None, &wanted, &mut found)
            .with_context(|| format!("reading pack {k}"))?;
        drop(first);
        let rem_start = match last_first {
            Some(last_id) => wanted.partition_point(|id| *id <= last_id),
            None => 0,
        };
        if rem_start < wanted.len() {
            let present = bisect_slots(reader, k, hl, size, in_first, count, last_first, &wanted[rem_start..], &mut found)
                .await
                .with_context(|| format!("reading pack {k}"))?;
            if !present {
                return Ok(None);
            }
        }
        let slots = ids.iter().filter_map(|id| Some((*id, *found.get(id)?))).collect();
        Ok(Some(StagedSlots { objects: count, size, slots }))
    }

    /// Discard staged packs `names` of `project`: the row turns discarded first (so no push can list them after), then the storage objects go, **every one tried** whatever another's delete answers (BUG-1498; the first error is returned once all were tried). A pack already listed is left as it is (BUG-2770: only packs actually transitioned from `STAGED` to `DISCARDED` are tombstoned in `self.staged`). A discarded row whose pack is still stored (a failed delete, a server stopped in between) is S29's job's to delete (`storage-and-cost.md` §8).
    pub async fn discard(&self, store: &dyn BlobStore, project: i64, names: &[Arc<str>]) -> Result<()> {
        self.discard_counted(store, project, names, &AtomicU64::new(0)).await
    }

    pub async fn discard_counted(&self, store: &dyn BlobStore, project: i64, names: &[Arc<str>], deletes: &AtomicU64) -> Result<()> {
        self.discard_with(store, project, names, (false, false), (deletes, &AtomicU64::new(0)))
            .await
    }

    pub async fn discard_with(
        &self,
        store: &dyn BlobStore,
        project: i64,
        names: &[Arc<str>],
        (mark_consumed, purge_row): (bool, bool),
        (deletes, pack_rows): (&AtomicU64, &AtomicU64),
    ) -> Result<()> {
        let gone = self.mark_discarded(project, names, mark_consumed).await?;
        self.delete_discarded_objects(store, project, &gone, purge_row, deletes, pack_rows).await
    }

    /// The row and the quota it owns change in the same transaction. A retry
    /// after an interrupted discard can only release rows it actually wins.
    pub(crate) async fn mark_discarded(&self, project: i64, names: &[Arc<str>], mark_consumed: bool) -> Result<Vec<String>> {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let Some(db) = &self.db else { return Ok(names) };
        if names.is_empty() {
            return Ok(names);
        }
        let mut tx = db.begin().await?;
        let now = veil_core::now_millis();
        let rows: Vec<(String, Option<i64>, i64, i64)> = sqlx::query_as(
            "UPDATE packs SET state = $3, discarded_at = $5, objects = CASE WHEN $6 THEN -1 ELSE objects END \
             WHERE project_id = $1 AND name = ANY($2) AND state = $4 RETURNING name, person_id, size, objects",
        )
        .bind(project)
        .bind(&names)
        .bind(DISCARDED)
        .bind(STAGED)
        .bind(now)
        .bind(mark_consumed)
        .fetch_all(&mut *tx)
        .await?;
        let mut bytes = 0i64;
        let mut objects = 0i64;
        let mut gone = Vec::with_capacity(rows.len());
        for (name, owner, size, count) in rows {
            if !mark_consumed && owner.is_some() && count > 0 {
                bytes = bytes.saturating_add(payload_bytes(size, count));
                objects = objects.saturating_add(count);
            }
            gone.push(name);
        }
        if objects > 0 {
            sqlx::query(
                "UPDATE project_usage SET stored_bytes = GREATEST(0, stored_bytes - $2), \
                 object_count = GREATEST(0, object_count - $3), updated_at = $4 WHERE project_id = $1",
            )
            .bind(project)
            .bind(bytes)
            .bind(objects)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(gone)
    }

    /// Delete containers `names` (already marked `DISCARDED` in a push's transaction) from storage, then delete the `packs` rows of those whose storage delete succeeded.
    pub async fn purge_discarded(
        &self,
        store: &dyn BlobStore,
        project: i64,
        names: &[String],
        deletes: &AtomicU64,
        pack_rows: &AtomicU64,
    ) -> Result<()> {
        self.delete_discarded_objects(store, project, names, true, deletes, pack_rows).await
    }

    async fn delete_discarded_objects(
        &self,
        store: &dyn BlobStore,
        project: i64,
        names: &[String],
        purge_row: bool,
        deletes: &AtomicU64,
        pack_rows: &AtomicU64,
    ) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        self.tombstone(project, names);
        let mut deleted = Vec::with_capacity(names.len());
        let (mut first, mut failed) = (None, 0);
        for n in names {
            deletes.fetch_add(1, Ordering::Relaxed);
            match store.delete(&key(project, n)).await {
                Ok(()) => deleted.push(n.clone()),
                Err(e) => {
                    failed += 1;
                    first.get_or_insert(e);
                }
            }
        }
        if purge_row {
            if let (Some(db), false) = (&self.db, deleted.is_empty()) {
                let r = sqlx::query("DELETE FROM packs WHERE project_id = $1 AND name = ANY($2) AND state = $3")
                    .bind(project)
                    .bind(&deleted)
                    .bind(DISCARDED)
                    .execute(db)
                    .await?;
                if r.rows_affected() > 0 {
                    pack_rows.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        match first {
            Some(e) => Err(e.context(format!("{failed} of {} discarded packs of project {project} are still stored", names.len()))),
            None => Ok(()),
        }
    }
}

const WINDOW_ENTRIES: usize = (FIRST_READ as usize) / ENTRY;

fn lookup_slice(
    slice: &[u8],
    hl: u64,
    size: u64,
    prev_id: Option<ObjectId>,
    next_id: Option<ObjectId>,
    wanted: &[ObjectId],
    found: &mut HashMap<ObjectId, Slot>,
) -> Result<Option<ObjectId>> {
    ensure!(slice.len().is_multiple_of(ENTRY), "pack index slice is not a whole number of entries");
    let mut prev = prev_id;
    let mut last = None;
    for chunk in slice.as_chunks::<ENTRY>().0 {
        let (id, slot) = parse_entry(chunk, hl, Some(size))?;
        if let Some(p) = prev {
            ensure!(id > p, "a pack's index is not sorted");
        }
        if wanted.binary_search(&id).is_ok() {
            found.insert(id, slot);
        }
        prev = Some(id);
        last = Some(id);
    }
    if let (Some(last_id), Some(n)) = (last, next_id) {
        ensure!(last_id < n, "a pack's index is not sorted");
    }
    Ok(last)
}

type BisectStep<'a> = (usize, usize, Option<ObjectId>, Option<ObjectId>, &'a [ObjectId]);

#[allow(clippy::too_many_arguments)]
async fn bisect_slots(
    reader: IndexReader<'_>,
    key: &str,
    hl: u64,
    size: u64,
    lo: usize,
    hi: usize,
    prev_before_lo: Option<ObjectId>,
    wanted: &[ObjectId],
    found: &mut HashMap<ObjectId, Slot>,
) -> Result<bool> {
    let mut work: Vec<BisectStep<'_>> = vec![(lo, hi, prev_before_lo, None, wanted)];
    while let Some((lo, hi, prev_lo, next_hi, sub)) = work.pop() {
        let span = hi - lo;
        let (w_lo, w_hi) = if span <= WINDOW_ENTRIES {
            (lo, hi)
        } else {
            let half = WINDOW_ENTRIES / 2;
            let w_lo = (lo + span / 2).saturating_sub(half).max(lo);
            let w_hi = (w_lo + WINDOW_ENTRIES).min(hi);
            (w_lo, w_hi)
        };
        let start = HEAD as u64 + (w_lo * ENTRY) as u64;
        let want_bytes = (w_hi - w_lo) * ENTRY;
        let end = start + want_bytes as u64 - 1;
        let Some((bytes, total)) = reader.range(key, start, end).await? else {
            return Ok(false);
        };
        ensure!(total == size && bytes.len() == want_bytes, "pack index truncated at {start}..={end}");
        let first_id = ObjectId(bytes[..32].try_into().unwrap());
        let last_id = lookup_slice(&bytes, hl, size, prev_lo, next_hi, sub, found)?.expect("window is non-empty");
        if w_hi < hi {
            let right_start = sub.partition_point(|id| *id <= last_id);
            if right_start < sub.len() {
                work.push((w_hi, hi, Some(last_id), next_hi, &sub[right_start..]));
            }
        }
        if w_lo > lo {
            let left_end = sub.partition_point(|id| *id < first_id);
            if left_end > 0 {
                work.push((lo, w_lo, prev_lo, Some(first_id), &sub[..left_end]));
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::Counting;

    fn obj(s: &str) -> (ObjectId, Bytes) {
        let raw = format!("veil:blob\n{s}");
        (ObjectId::hash(raw.as_bytes()), Bytes::from(raw))
    }

    #[test]
    fn a_pack_round_trips_through_its_index() {
        let objects: Vec<_> = (0..300).map(|i| obj(&format!("object {i}"))).collect();
        let mut with_dup = objects.clone();
        with_dup.push((objects[7].0, Bytes::from_static(b"second encoding")));
        let (pack, index) = build(with_dup).unwrap();
        assert_eq!(index.len(), 300);
        let parsed = parse_index(&pack, Some(pack.len() as u64)).unwrap();
        for (id, raw) in &objects {
            let s = parsed.get(id).unwrap();
            assert_eq!(index.get(id), Some(s));
            let bytes = &pack[s.offset as usize..=s.last() as usize];
            assert_eq!(entry(id, s, bytes).unwrap(), &raw[..]);
            assert_eq!(s.encoding_len(), raw.len() as u64);
            let other = objects.iter().find(|(o, _)| o != id).unwrap().0;
            assert!(entry(&other, s, bytes).is_err() && entry(id, s, &bytes[..10]).is_err());
            let longer = Slot { len: s.len + 1, ..s };
            let shorter = Slot { len: s.len - 1, ..s };
            assert!(entry(id, longer, bytes).is_err() && entry(id, shorter, bytes).is_err(), "a slot of another length than the entry states");
        }
        assert!(parsed.get(&ObjectId::hash(b"absent")).is_none());
        assert_eq!(head_len(&pack[..HEAD]).unwrap(), (HEAD + 300 * ENTRY) as u64);
        assert!(build(vec![(objects[0].0, Bytes::new())]).is_err());
        let (empty, i) = build(vec![]).unwrap();
        assert!(i.is_empty() && parse_index(&empty, Some(empty.len() as u64)).unwrap().is_empty());
    }

    #[test]
    fn claiming_recent_only_returns_existing_entries_of_the_same_owner() {
        let packs = Packs::new(None);
        let a: Arc<str> = "a".into();
        let b: Arc<str> = "b".into();
        let asked = [a.clone(), a.clone(), Arc::from("unknown")];
        packs.release_recent(1, 2, &[a.clone(), b.clone()]);
        assert!(packs.take_recent(2, 2, &asked).is_empty());
        assert!(packs.take_recent(1, 3, &asked).is_empty());
        let taken = packs.take_recent(1, 2, &asked);
        assert_eq!(taken, std::slice::from_ref(&a));
        assert!(packs.take_recent(1, 2, &asked).is_empty());
        packs.release_recent(1, 2, &taken);
        assert_eq!(packs.take_recent(1, 2, &[a.clone(), b.clone(), "unknown".into()]), [b, a]);
    }

    #[tokio::test]
    async fn staged_slots_require_all_ids_on_cached_small_and_bisected_reads() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Counting::new(dir.path()));
        let objects = crate::store::Objects::new(store.clone(), 1 << 20);
        for count in [2, WINDOW_ENTRIES * 4] {
            let (bytes, index) = build((0..count).map(|i| obj(&format!("entry {i}"))).collect()).unwrap();
            let present = index.entries.last().unwrap().0;
            let name: Arc<str> = new_name().into();
            store.put(&key(7, &name), bytes).await.unwrap();
            for cached in [false, true] {
                if cached {
                    let held = read_index(&*store, &key(7, &name), objects.index_bound()).await.unwrap().unwrap();
                    objects.packs().staged_here(7, 8, &name, held);
                }
                let before = objects.reads.load(Ordering::Relaxed);
                store.ranges.lock().unwrap().clear();
                for missing in [ObjectId([0; 32]), ObjectId([255; 32])] {
                    let ids = [present, missing, present];
                    assert!(objects.staged_slots(7, &name, &ids).await.is_err());
                    let partial = objects.staged_slots_optional(7, &name, &ids).await.unwrap().unwrap();
                    assert_eq!(partial.slots.len(), 2);
                    assert_eq!(partial.slots[0], *index.entries.last().unwrap());
                    assert_eq!(partial.slots[0], partial.slots[1]);
                }
                let actual = store.ranges.lock().unwrap().len() as u64;
                assert_eq!(actual == 0, cached);
                assert_eq!(objects.reads.load(Ordering::Relaxed) - before, actual);
            }
        }
    }

    #[cfg(feature = "containers")]
    async fn pack_test_db() -> sqlx::PgPool {
        let url = std::env::var("VEIL_TEST_DATABASE_URL").expect("VEIL_TEST_DATABASE_URL for container tests");
        let db = crate::db::connect(&url, 1).await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE packs (project_id bigint, name text, state smallint, person_id bigint, \
             size bigint, objects bigint, created_at bigint, discarded_at bigint)",
        )
        .execute(&db)
        .await
        .unwrap();
        db
    }

    #[cfg(feature = "containers")]
    #[tokio::test]
    async fn discard_and_quota_release_commit_together_exactly_once() {
        let db = pack_test_db().await;
        sqlx::query(
            "CREATE TEMP TABLE project_usage (project_id bigint, stored_bytes bigint CHECK (stored_bytes >= 100), \
             object_count bigint, updated_at bigint)",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO pg_temp.project_usage VALUES (1, 119, 7, 0)").execute(&db).await.unwrap();
        let packs = Packs::new(Some(db.clone()));
        let names: [Arc<str>; 1] = ["upload".into()];
        packs.record_staged_by(1, Some(5), "upload", (HEAD + ENTRY) as u64 + ENTRY_HEAD + 20, 1).await.unwrap();
        // A failed quota debit must leave the row eligible for another sweep.
        assert!(packs.mark_discarded(1, &names, false).await.is_err());
        let state: i16 = sqlx::query_scalar("SELECT state FROM pg_temp.packs").fetch_one(&db).await.unwrap();
        assert_eq!(state, STAGED);
        sqlx::query("UPDATE pg_temp.project_usage SET stored_bytes = 120").execute(&db).await.unwrap();
        assert_eq!(packs.mark_discarded(1, &names, false).await.unwrap(), ["upload"]);
        assert!(packs.mark_discarded(1, &names, false).await.unwrap().is_empty());
        packs.record_staged_by(1, Some(5), "kept", (HEAD + ENTRY) as u64 + ENTRY_HEAD + 20, 1).await.unwrap();
        assert_eq!(packs.mark_discarded(1, &["kept".into()], true).await.unwrap(), ["kept"]);
        let usage: (i64, i64) = sqlx::query_as("SELECT stored_bytes, object_count FROM pg_temp.project_usage").fetch_one(&db).await.unwrap();
        assert_eq!(usage, (100, 6));
    }

    #[cfg(feature = "containers")]
    #[tokio::test]
    async fn listed_names_beyond_the_budget_are_still_searched() {
        let db = pack_test_db().await;
        let packs = Packs { budget: PROJECT_WEIGHT + PACK_WEIGHT, ..Packs::new(Some(db.clone())) };
        let dir = tempfile::tempdir().unwrap();
        let counting = Arc::new(Counting::new(dir.path()));
        let store: Arc<dyn BlobStore> = counting.clone();
        for name in ["a", "b", "c"] {
            sqlx::query("INSERT INTO pg_temp.packs (project_id, name, state, created_at) VALUES (7, $1, 1, 10)")
                .bind(name)
                .execute(&db)
                .await
                .unwrap();
            store.put(&key(7, name), build(vec![obj(name)]).unwrap().0).await.unwrap();
        }
        let reads = AtomicU64::new(0);
        let (name, _) = packs.locate(&store, 7, &obj("a").0, false, Instant::now(), &reads).await.unwrap().unwrap();
        assert_eq!(&*name, "a");
        assert!(total(&packs) <= packs.budget);
        assert_eq!(reads.load(Ordering::Relaxed), counting.ranges.lock().unwrap().len() as u64);
    }

    #[test]
    fn malformed_indexes_are_refused() {
        let (pack, _) = build(vec![obj("a"), obj("b")]).unwrap();
        let size = Some(pack.len() as u64);
        assert!(parse_index(&pack[..HEAD + ENTRY], size).is_err(), "cut short");
        assert!(parse_index(b"veilpack1\n\0\0\0\0", None).is_err(), "another magic");
        let mut huge = pack.to_vec();
        huge[MAGIC.len()..HEAD].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(head_len(&huge).is_err(), "a count past the limit");
        let mut unsorted = pack.to_vec();
        let (a, b) = (HEAD, HEAD + ENTRY);
        let first: Vec<u8> = unsorted[a..b].to_vec();
        unsorted.copy_within(b..b + ENTRY, a);
        unsorted[b..b + ENTRY].copy_from_slice(&first);
        assert!(parse_index(&unsorted, size).is_err(), "unsorted");
        let mut past = pack.to_vec();
        past[HEAD + 32..HEAD + 40].copy_from_slice(&(pack.len() as u64).to_be_bytes());
        assert!(parse_index(&past, size).is_err(), "a slot past the end");
        let mut inside = pack.to_vec();
        inside[HEAD + 32..HEAD + 40].copy_from_slice(&0u64.to_be_bytes());
        assert!(parse_index(&inside, size).is_err(), "a slot over the index");
        let mut overflow = pack.to_vec();
        overflow[HEAD + 32..HEAD + 40].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(parse_index(&overflow, None).is_err(), "an offset that overflows");
        let mut short = pack.to_vec();
        short[HEAD + 40..HEAD + 44].copy_from_slice(&(ENTRY_HEAD as u32).to_be_bytes());
        assert!(parse_index(&short, size).is_err(), "a slot with room for its entry's head only");
        assert!(parse_index(b"veilpack2\n\0\0\0\0", None).is_err(), "a pack before cycle 4 (entries without their length) is not a pack");
        assert!(valid_name(&new_name()) && !valid_name("../x") && !valid_name(&"A".repeat(32)));
    }

    fn total(packs: &Packs) -> usize {
        packs.projects.read().unwrap().values().map(|p| p.map.read().unwrap().weight()).sum()
    }

    #[test]
    fn lookup_maps_are_bounded_by_bytes() {
        let budget = 1 << 20;
        let packs = Packs { budget, ..Packs::new(None) };
        let index = |n: usize, salt: usize| {
            let objects: Vec<_> = (0..n).map(|i| obj(&format!("{salt} {i}"))).collect();
            Arc::new(build(objects).unwrap().1)
        };
        let per = budget / 48 / 3;
        for p in 0..5 {
            packs.listed_here(p, vec![(Arc::from(new_name()), index(per, p as usize))]);
            assert!(total(&packs) <= budget, "{} bytes after project {p}", total(&packs));
            assert!(packs.projects.read().unwrap().contains_key(&p), "the project in use is kept");
            assert!(matches!(packs.find(p, &obj(&format!("{p} 7")).0), Found::At(..)), "the index just used is loaded");
        }
        for p in 100..100 + (budget / PROJECT_WEIGHT) as i64 + 10 {
            let _ = packs.find(p, &ObjectId::hash(b"x"));
        }
        assert!(total(&packs) <= budget);
    }

    #[tokio::test]
    async fn bug_1395_a_project_past_the_lookup_budget_still_finds_its_objects() {
        let budget = 1 << 20;
        let packs = Packs { budget, ..Packs::new(None) };
        let n = budget / 48 + 100;
        let objects: Vec<_> = (0..n).map(|i| obj(&format!("big {i}"))).collect();
        let probe = objects[n / 2].0;
        let (bytes, index) = build(objects).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn BlobStore> = Arc::new(crate::store::FsStore::new(dir.path()));
        let name: Arc<str> = Arc::from(new_name());
        store.put(&key(7, &name), bytes).await.unwrap();
        packs.add(7, vec![(name.clone(), Some(Arc::new(index)))], true);
        assert!(total(&packs) <= budget, "within the budget: {}", total(&packs));
        assert!(packs.projects.read().unwrap().contains_key(&7), "the project in use keeps its listing");
        let reads = AtomicU64::new(0);
        let found = match packs.find(7, &probe) {
            Found::At(n, s) => Some((n, s)),
            Found::Paged => packs.find_paged(&store, 7, &probe, &reads).await.unwrap(),
            Found::Absent | Found::Unloaded => None,
        };
        let (n2, s) = found.expect("an object of a listed pack of a project past the budget is found");
        assert_eq!(n2, name);
        let (b, _) = store.get_range(&key(7, &name), s.offset, s.last()).await.unwrap().unwrap();
        assert!(entry(&probe, s, &b).is_ok());
        let missing = ObjectId::hash(b"not in the pack");
        assert!(matches!(packs.find(7, &missing), Found::Paged));
        assert!(packs.find_paged(&store, 7, &missing, &reads).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn bug_2631_a_lookup_past_the_budget_reads_whole_only_the_index_that_holds_its_object() {
        const PACKS: usize = 12;
        let per = 4_000;
        assert!((per * ENTRY) as u64 > 2 * FIRST_READ);
        let budget = 3 * per * 48;
        let packs = Packs { budget, ..Packs::new(None) };
        let dir = tempfile::tempdir().unwrap();
        let counting = Arc::new(Counting::new(dir.path()));
        let store: Arc<dyn BlobStore> = counting.clone();
        let (mut names, mut inside) = (Vec::new(), Vec::new());
        for k in 0..PACKS {
            let objects: Vec<_> = (0..per).map(|i| obj(&format!("pack {k} object {i}"))).collect();
            inside.push(objects[per / 2].0);
            let (bytes, index) = build(objects).unwrap();
            let name: Arc<str> = Arc::from(new_name());
            store.put(&key(7, &name), bytes).await.unwrap();
            packs.add(7, vec![(name.clone(), Some(Arc::new(index)))], true);
            names.push(name);
        }
        assert!(total(&packs) <= budget, "within the budget: {}", total(&packs));
        let loaded = |packs: &Packs| -> Vec<Arc<str>> {
            let p = packs.projects.read().unwrap()[&7].clone();
            let m = p.map.read().unwrap();
            m.packs.iter().filter(|l| l.index.is_some()).map(|l| l.name.clone()).collect()
        };
        let before = loaded(&packs);
        let unloaded = PACKS - before.len();
        assert!((1..PACKS).contains(&before.len()), "some indexes are loaded and some are not: {}", before.len());
        let reads = AtomicU64::new(0);

        let missing = ObjectId::hash(b"in no pack");
        assert!(matches!(packs.find(7, &missing), Found::Paged));
        counting.ranges.lock().unwrap().clear();
        assert!(packs.find_paged(&store, 7, &missing, &reads).await.unwrap().is_none(), "an object no pack holds is absent");
        let asked = counting.ranges.lock().unwrap().clone();
        let expected: HashSet<_> = names.iter().filter(|n| !before.contains(n)).map(|n| key(7, n)).collect();
        assert_eq!(asked.iter().map(|(k, _, _)| k.clone()).collect::<HashSet<_>>(), expected);
        assert_eq!(reads.load(Ordering::Relaxed), asked.len() as u64);
        assert!(asked.iter().all(|(_, start, end)| end - start < FIRST_READ), "an index was read whole for an object it does not hold: {asked:?}");
        assert!(asked.len() <= unloaded * 4, "a first read and a bisection of each: {} reads of {unloaded} indexes", asked.len());
        assert_eq!(loaded(&packs), before, "a lookup for an object no pack holds loaded or unloaded an index");

        let k = (0..PACKS).find(|k| !before.contains(&names[*k])).expect("an unloaded pack");
        assert!(matches!(packs.find(7, &inside[k]), Found::Paged));
        counting.ranges.lock().unwrap().clear();
        reads.store(0, Ordering::Relaxed);
        let (name, slot) = packs.find_paged(&store, 7, &inside[k], &reads).await.unwrap().expect("an object of an unloaded pack is found");
        assert_eq!(name, names[k]);
        let asked = counting.ranges.lock().unwrap().clone();
        assert_eq!(reads.load(Ordering::Relaxed), asked.len() as u64);
        let whole: Vec<_> = asked.into_iter().filter(|(_, start, end)| end - start >= FIRST_READ).collect();
        assert_eq!(whole, [(key(7, &name), 0, (HEAD + per * ENTRY) as u64 - 1)]);
        let (b, _) = store.get_range(&key(7, &name), slot.offset, slot.last()).await.unwrap().unwrap();
        assert!(entry(&inside[k], slot, &b).is_ok(), "at its slot");
        let after = loaded(&packs);
        assert!(after.contains(&names[k]), "the index of the pack that holds it is loaded");
        assert!(after.iter().all(|n| *n == names[k] || before.contains(n)), "no other index was loaded");
        assert!(total(&packs) <= budget, "within the budget: {}", total(&packs));
        assert!(matches!(packs.find(7, &inside[k]), Found::At(..)), "and found in memory from now on");
    }

    #[tokio::test]
    async fn bug_1495_a_lookup_racing_a_page_in_still_finds_its_object() {
        let budget = 1 << 20;
        let packs = Packs { budget, ..Packs::new(None) };
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn BlobStore> = Arc::new(crate::store::FsStore::new(dir.path()));
        let mut names = Vec::new();
        let mut members = Vec::new();
        for k in 0..3 {
            let objects: Vec<_> = (0..8_000).map(|i| obj(&format!("pack {k} object {i}"))).collect();
            members.push((objects[0].0, objects[1].0));
            let (bytes, index) = build(objects).unwrap();
            let name: Arc<str> = Arc::from(new_name());
            store.put(&key(7, &name), bytes).await.unwrap();
            packs.listed_here(7, vec![(name.clone(), Arc::new(index))]);
            names.push(name);
        }
        assert!(total(&packs) <= budget, "within the budget: {}", total(&packs));
        let (target, neighbour) = members[0];
        assert!(matches!(packs.find(7, &target), Found::Paged), "the first pack's index is unloaded past the budget");
        let reads = AtomicU64::new(0);
        let b = packs.find_paged(&store, 7, &neighbour, &reads).await.unwrap();
        assert_eq!(b.map(|(n, _)| n), Some(names[0].clone()), "task B finds its object in the first pack");
        let a = packs.find_paged(&store, 7, &target, &reads).await.unwrap();
        assert_eq!(a.map(|(n, _)| n), Some(names[0].clone()), "an object of a listed pack read as missing");
    }

    #[tokio::test]
    async fn bug_1498_a_failed_delete_leaves_no_other_discarded_pack_stored() {
        let dir = tempfile::tempdir().unwrap();
        let store = Counting::new(dir.path());
        store.fail_delete.store(true, Ordering::SeqCst);
        let packs = Packs::new(None);
        let names: Vec<Arc<str>> = (0..3).map(|_| Arc::from(new_name())).collect();
        for (i, n) in names.iter().enumerate() {
            store.put(&key(1, n), build(vec![obj(&format!("refused {i}"))]).unwrap().0).await.unwrap();
        }
        let r = packs.discard(&store, 1, &names).await;
        assert!(r.is_err(), "the first delete fails");
        let left = store.list("p/1/pack/").await.unwrap();
        assert_eq!(left.len(), 1, "every other discarded pack is deleted whatever one delete answers: {left:?}");
        assert!(!store.fail_delete.load(Ordering::SeqCst));
    }
}
