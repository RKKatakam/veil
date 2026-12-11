//! Request-path caches (`docs/HUB.md` §13.14;
//! `docs/design/server/storage-and-cost.md` §4, §5): sessions, permissions,
//! snapshot resolution and branch tips, in each server's memory.
//!
//! **A cache never serves a decision a permission change has made stale,
//! on any server.** Sessions and permissions are versioned by the
//! **access epochs** in the database (`migrations/0006_access_epochs.sql`):
//!
//! * `(0, person)`: the person's sessions, devices, admin rights, groups and
//!   device bars; `(project, 0)`: the project's accepted policy, bindings and
//!   groups. Database triggers bump them in the transaction of every write to
//!   those tables, whichever route (or operator) makes it.
//! * **Every request reads its epochs** ([`read_epochs`], one statement of
//!   two primary-key lookups) before it uses a cached session or permission,
//!   and an entry is used only if it was built under exactly those epochs.
//!   An entry is built by reading the epochs *first* and the records after
//!   (or in the same statement), so it is never tagged with an epoch set
//!   after its data was read. Epochs are random values, new at each change
//!   (never a count): only equality is compared.
//!   So a cached answer is the answer the database gives at the moment of
//!   the request: **staleness is zero.** A change committed before a request
//!   starts is seen by that request, on every server.
//! * Expired sessions are refused from the cache by their expiry; nothing is
//!   cached for an unknown token, a missing project or a refused device.
//! * **Embargoes** are read the same way, and nothing of them is cached:
//!   the statement that reads a request's epochs also reads whether its
//!   project has an unreleased embargo line ([`Epochs::embargo_free`]). With
//!   none, no snapshot of the project was withheld from anyone then, so
//!   the routes a pull makes (`history`, `fetch`, `subtree`) do not ask
//!   about each snapshot they name (`embargo::is_withheld_in`; they asked
//!   once or twice for every one: BUG-1947); with one, they ask about each
//!   as before. The answer is the database's at the moment of the request,
//!   as for permissions: an embargo committed before a request starts is
//!   seen by that request, on every server. **It says nothing of what a
//!   request finds later**: those routes resolve the ids they are given
//!   after it was read, and an embargoed snapshot committed in between can
//!   be what an id then stands for. So each of them reads it once more
//!   after its last resolution, one statement a request, and with a line
//!   there asks about every snapshot (`embargo::withheld_since`).
//!
//! **Snapshot resolution** caches only facts that never change: that a
//! snapshot is committed history (rows are never deleted), a viewer's
//! projection of a real snapshot under a view key (the key is a hash of
//! what the viewer may read, and a memo row is never rewritten), and a real
//! snapshot a projected id stands for. Every answer is still projected
//! for the asker's current view, so none of them grants anything.
//!
//! **Branch tips** are not permissions (each viewer gets them projected for
//! their own, current view). Each server keeps a project's branch rows for
//! at most [`TIPS_TTL`]; every push sends a notice (`NOTIFY`, when the
//! database delivers notices) that makes every server drop its copy, so a
//! pull may see a tip at most that old. A push never trusts the cache: it
//! compares and swaps against the database.
//!
//! The notices are sent after the commit, never inside the write's own
//! transaction ([`Caches::tips_moved`], [`send_notices`]): PostgreSQL commits
//! the transactions that notify one at a time, under one lock for the whole
//! database held through the commit's flush, so a notice in every push
//! capped every push and landing of every project at one per disk flush
//! (BUG-2459). One transaction now carries every project id the server's
//! commits queued since the last one, at most one every [`NOTICE_EVERY`].
//! A notice is only a hint: tips expire after [`TIPS_TTL`] without it, so
//! its transaction, which stores nothing, does not wait for the disk
//! (`synchronous_commit = off` for it alone; every data commit still does).

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use veil_core::{cache::LruCache, ObjectId};

use crate::{
    auth::Person,
    error::Result,
    perm::{Project, Viewer},
};

/// How long a server serves a project's branch rows without reading them
/// again, when no notice of a push arrived (`phase-2-thin-clients.md` §5.1).
pub const TIPS_TTL: Duration = Duration::from_millis(100);
/// The shortest time between two of a server's notice transactions
/// ([`send_notices`]): far below [`TIPS_TTL`], and at any load at most this
/// many commits a second for all the notices of a server.
pub const NOTICE_EVERY: Duration = Duration::from_millis(5);
/// How often a server whose database did not deliver its check notice
/// checks again ([`listen`], BUG-2463).
pub const NOTICE_RECHECK: Duration = Duration::from_secs(10);
/// The notice channel every push notifies, with the project's id.
pub const TIPS_CHANNEL: &str = "veil_tips";

/// The access epochs one request read ([`read_epochs`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Epochs {
    /// The signed-in person's epoch (0 for anyone on Earth).
    pub person: i64,
    /// The project the request names, and its epoch, when it was read.
    pub project: Option<(i64, i64)>,
    /// The project, and whether it had an unreleased embargo line, when
    /// that was read with the epochs ([`read_epochs`]).
    pub embargoes: Option<(i64, bool)>,
    /// The project, and whether it had any embargo line at all (unreleased
    /// or released), when that was read with the epochs ([`read_epochs`]).
    /// Never cached across requests: checked live on every request so
    /// `GET /tips` can skip the `embargo_lines` detail query when a project
    /// has no embargo rows.
    pub any_embargo: Option<(i64, bool)>,
}

impl Epochs {
    /// Did this request read, with its epochs, that `project` has no
    /// unreleased embargo line? Then nothing of it is withheld from anyone
    /// (`embargo::is_withheld_from_viewer` joins an unreleased line). A
    /// request that did not read it for `project` knows nothing: `false`.
    pub fn embargo_free(&self, project: i64) -> bool {
        self.embargoes == Some((project, false))
    }

    /// Did this request read, with its epochs, that `project` has no
    /// `embargo_lines` rows at all (neither active nor released)? A request
    /// that did not read it for `project` knows nothing: `false`.
    pub fn no_embargoes(&self, project: i64) -> bool {
        self.any_embargo == Some((project, false))
    }
}

pub struct SessionEntry {
    pub person: Person,
    pub expires_at: i64,
    /// The person's epoch the entry was built under.
    pub epoch: i64,
}

pub struct ProjectEntry {
    pub project: Project,
    pub policy_version: i64,
    pub tenant_id: i64,
    pub epoch: i64,
}

pub struct ViewerEntry {
    pub viewer: Viewer,
    /// An admin barred this device from the project (BUG-843).
    pub barred: bool,
    pub project_epoch: i64,
    pub person_epoch: i64,
}

/// One cached branch row (`branches LEFT JOIN tested`) for a project's tips
/// cache: raw branch tip, optional `<branch>@tested` snapshot hex (when
/// `tested.lineage = branches.lineage`), and optional embargo id (checked
/// live against `embargo::can_see` for every viewer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchRow {
    pub name: String,
    pub target: String,
    pub tested: Option<String>,
    pub hidden_for_embargo: Option<String>,
}

/// A project's branch rows as stored, with their current-lineage `@tested`
/// snapshots.
pub type BranchRows = Arc<Vec<BranchRow>>;

#[derive(Default)]
struct TipsSlot {
    /// Bumped by every notice for the project: rows read before a notice
    /// are never stored after it.
    generation: u64,
    /// The rows, when they were read, and what they weigh.
    rows: Option<(Instant, BranchRows, usize)>,
    /// The read in flight, if one started within [`TIPS_TTL`]: others wait
    /// for it instead of reading too (under load, a herd of readers made
    /// every read slower than the expiry, so nothing was ever kept).
    reading: Option<Arc<ReadInFlight>>,
}

/// One read of a project's branch rows, and whoever waits for it.
pub struct ReadInFlight {
    started: Instant,
    woken: tokio::sync::Notify,
    rows: std::sync::OnceLock<BranchRows>,
}

impl ReadInFlight {
    /// Woken when the read ends.
    pub fn woken(&self) -> &tokio::sync::Notify {
        &self.woken
    }

    /// The rows it read, for a request that asked at `asked`, if the read
    /// started after: they then hold every commit made before that request,
    /// kept or not. Under a stream of pushes no read is kept (a push lands
    /// during each), and its waiters used to ask again one by one, one read
    /// each: every request of the project took its turn behind the others
    /// (BUG-2460). Now one read answers every request it started after.
    pub fn rows_for(&self, asked: Instant) -> Option<BranchRows> {
        if self.started >= asked {
            self.rows.get().cloned()
        } else {
            None
        }
    }
}

/// What [`Caches::tips`] says to do.
pub enum TipsLookup {
    /// The rows, read within [`TIPS_TTL`] and no notice since.
    Hit(BranchRows),
    /// Another request is reading them: wait for its end, then take its rows
    /// ([`ReadInFlight::rows_for`]) or ask again.
    Wait(Arc<ReadInFlight>),
    /// Read them, then [`Caches::put_tips`] (or [`Caches::tips_failed`]).
    Read(TipsRead),
}

/// One read of a project's branch rows, in flight.
pub struct TipsRead {
    generation: (u64, u64),
    done: Arc<ReadInFlight>,
}

#[derive(Default)]
struct Tips {
    slots: HashMap<i64, TipsSlot>,
    /// Bumped when every slot is dropped (a lost notice connection, a full
    /// map).
    generation: u64,
    /// What the kept rows weigh in all ([`TIPS_BUDGET`]).
    bytes: usize,
    /// Rows kept, oldest first: expired ones are freed as time passes, and
    /// the oldest go first when the budget is full (BUG-913).
    order: std::collections::VecDeque<(Instant, i64)>,
}

impl Tips {
    /// Free the rows of `project` read at `at`, if they are still the kept ones.
    fn free(&mut self, project: i64, at: Option<Instant>) {
        if let Some(slot) = self.slots.get_mut(&project) {
            if let Some((read, _, w)) = &slot.rows {
                if at.is_none_or(|at| *read == at) {
                    self.bytes -= *w;
                    slot.rows = None;
                }
            }
        }
    }

    /// Free expired rows, then the oldest until `room` more bytes fit in this shard.
    fn sweep(&mut self, room: usize) {
        let budget = TIPS_SHARD_BUDGET.max(room);
        while let Some(&(at, project)) = self.order.front() {
            if at.elapsed() < TIPS_TTL && self.bytes + room <= budget {
                break;
            }
            self.order.pop_front();
            self.free(project, Some(at));
        }
    }

    /// Incrementally evict oldest idle slots when a shard exceeds its project
    /// cap, instead of wiping every cached project at once.
    fn trim_slots(&mut self) {
        if self.slots.len() <= MAX_TIP_PROJECTS_PER_SHARD {
            return;
        }
        let mut to_remove = self.slots.len().saturating_sub(MAX_TIP_PROJECTS_PER_SHARD * 3 / 4);
        while to_remove > 0 {
            let Some((at, project)) = self.order.pop_front() else {
                break;
            };
            self.free(project, Some(at));
            if self.slots.get(&project).is_some_and(|s| s.rows.is_none() && s.reading.is_none()) {
                self.slots.remove(&project);
                to_remove -= 1;
            }
        }
        if self.slots.len() > MAX_TIP_PROJECTS_PER_SHARD {
            self.slots.retain(|_, s| s.rows.is_some() || s.reading.is_some());
        }
    }
}

/// Number of shards partitioning branch-tip state across projects.
const TIPS_SHARDS: usize = 32;
/// Most projects whose tips one server holds across all shards.
const MAX_TIP_PROJECTS: usize = 100_000;
const MAX_TIP_PROJECTS_PER_SHARD: usize = MAX_TIP_PROJECTS / TIPS_SHARDS;
/// Per-shard byte budget for branch tips.
const TIPS_SHARD_BUDGET: usize = TIPS_BUDGET / TIPS_SHARDS;
/// Maximum byte size of a single project's cached branch rows (prevents one
/// giant project from evicting all other projects' tips).
const MAX_SINGLE_PROJECT_TIPS_BYTES: usize = TIPS_BUDGET / 8;

/// Byte budgets of the caches (BUG-913: every entry is weighed by what it
/// holds, never counted as one, since its size is the asker's to choose).
pub const SESSIONS_BUDGET: usize = 16 << 20;
pub const DEVICES_BUDGET: usize = 4 << 20;
pub const VOUCHED_BUDGET: usize = 2 << 20;
pub const PROJECTS_BUDGET: usize = 32 << 20;
pub const VIEWERS_BUDGET: usize = 32 << 20;
pub const SNAPSHOTS_BUDGET: usize = 64 << 20;
pub const TIPS_BUDGET: usize = 32 << 20;

/// What one entry costs the LRU itself: its key, slot and recency record.
const ENTRY: usize = 192;
/// One snapshot-resolution entry.
const SNAPSHOT_ENTRY: usize = ENTRY + 32;

/// A heap string: its header, its bytes (rounded as the allocator does) and
/// the allocation's own overhead.
fn string_bytes(s: &str) -> usize {
    24 + s.len().next_multiple_of(16) + 16
}

/// What a parsed policy holds.
fn policy_bytes(p: &veil_core::hub::access::AccessPolicy) -> usize {
    let rule = |r: &veil_core::hub::access::AccessRule| {
        64 + string_bytes(&r.path) + 16 + r.names.iter().map(|n| string_bytes(n)).sum::<usize>()
    };
    24 + p.rules.iter().map(rule).sum::<usize>() + 24 + p.warnings.iter().map(|w| string_bytes(w)).sum::<usize>()
}

/// What a cached project holds: its name, accepted policy (as text and
/// parsed) and bindings.
pub fn project_bytes(p: &Project) -> usize {
    ENTRY
        + string_bytes(&p.name)
        + string_bytes(&p.default_branch)
        + string_bytes(&p.policy_text)
        + policy_bytes(&p.policy)
        + p.bindings.keys().map(|k| string_bytes(k) + 48).sum::<usize>()
}

/// What a cached view holds: its group set (a hash table of ids).
fn viewer_bytes(v: &Viewer) -> usize {
    let buckets = (v.groups.capacity() * 8 / 7 + 1).next_power_of_two();
    ENTRY + 96 + buckets * 9
}

fn session_bytes(e: &SessionEntry) -> usize {
    let agent = e.person.agent.as_ref().map_or(0, |a| {
        let t = &a.attribution;
        ENTRY
            + string_bytes(&t.agent)
            + t.task.as_ref().map_or(0, |x| string_bytes(x))
            + t.prompt.as_ref().map_or(0, |x| string_bytes(x))
            + t.run.as_ref().map_or(0, |x| string_bytes(x))
            + a.only.as_ref().map_or(0, |o| o.iter().map(|x| string_bytes(x) + 24).sum())
    });
    ENTRY + 64 + string_bytes(&e.person.name) + string_bytes(&e.person.device_key) + agent
}

/// What a project's branch rows hold.
fn rows_bytes(rows: &[BranchRow]) -> usize {
    64 + rows
        .iter()
        .map(|r| {
            string_bytes(&r.name)
                + string_bytes(&r.target)
                + r.tested.as_ref().map_or(0, |s| string_bytes(s))
                + r.hidden_for_embargo.as_ref().map_or(0, |s| string_bytes(s))
                + 48
        })
        .sum::<usize>()
}

/// Short TTL for cached per-tenant rate and storage quotas (invalidated
/// locally on quota updates; refreshes quickly across multi-server clusters).
const TENANT_QUOTA_TTL: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
struct TenantQuotaEntry {
    max_rate_per_second: Option<i32>,
    max_storage_bytes: Option<i64>,
    cached_at: Instant,
}

pub struct Caches {
    sessions: LruCache<Arc<SessionEntry>>,
    /// Immutable `devices.signing_key` (32 bytes) -> `person_id` for non-pending devices.
    devices: LruCache<i64>,
    /// People someone else vouches for ([`Caches::put_vouched`]), kept separate
    /// from [`Self::devices`] so device-key churn never demotes vouched users
    /// into newcomer rate buckets.
    vouched: LruCache<i64>,
    projects: LruCache<Arc<ProjectEntry>>,
    /// `project_id -> tenant_id` lookup for storage-quota checks without extra DB reads.
    project_tenants: LruCache<i64>,
    /// `tenant_id -> (max_rate_per_second, max_storage_bytes)` with [`TENANT_QUOTA_TTL`].
    tenant_quotas: std::sync::RwLock<HashMap<i64, TenantQuotaEntry>>,
    viewers: LruCache<Arc<ViewerEntry>>,
    /// Committed snapshots, projection memos and resolutions, by [`key`].
    snapshots: LruCache<ObjectId>,
    tips: Vec<Mutex<Tips>>,
    /// Broadcast channel for project tip changes (both local commits and
    /// cross-server PG `NOTIFY`), allowing landing pollers to wake immediately.
    tip_updates: tokio::sync::broadcast::Sender<i64>,
    /// Whether the database delivers this server's notices (checked when the
    /// listener starts); without them, tips expire after [`TIPS_TTL`] only.
    pub notices: AtomicBool,
    /// Projects whose branch rows this server's commits changed, for the
    /// next notice ([`send_notices`]).
    pending_notices: Mutex<std::collections::BTreeSet<i64>>,
    notice_wake: tokio::sync::Notify,
    /// Request-path counters, for the benchmarks.
    pub stats: Stats,
}

/// Counters a benchmark reads (`veil-server` prints them on `SIGUSR1`).
#[derive(Default)]
pub struct Stats {
    pub session_hits: AtomicU64,
    pub session_misses: AtomicU64,
    pub permission_hits: AtomicU64,
    pub permission_misses: AtomicU64,
    pub tips_hits: AtomicU64,
    pub tips_misses: AtomicU64,
    /// Statements that asked whether a snapshot is withheld from a viewer
    /// by an unreleased embargo (`embargo::is_withheld_from_viewer`).
    pub embargo_asks: AtomicU64,
}

/// Precomputed 32-byte key derived once for internal request-cache hashing
/// (avoids re-running BLAKE3 context key derivation on every cache lookup).
fn cache_hash_key() -> &'static [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    KEY.get_or_init(|| blake3::derive_key("veil-server request cache 2026-11-07", b""))
}

/// A cache key: a hash of a tag and length-prefixed parts, so keys of
/// different kinds never meet.
fn key(tag: &str, parts: &[&[u8]]) -> ObjectId {
    let mut h = blake3::Hasher::new_keyed(cache_hash_key());
    h.update(tag.as_bytes());
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    ObjectId(*h.finalize().as_bytes())
}

impl Default for Caches {
    fn default() -> Self {
        let (tip_updates, _) = tokio::sync::broadcast::channel(4096);
        Caches {
            sessions: LruCache::new(SESSIONS_BUDGET),
            devices: LruCache::new(DEVICES_BUDGET),
            vouched: LruCache::new(VOUCHED_BUDGET),
            projects: LruCache::new(PROJECTS_BUDGET),
            project_tenants: LruCache::new(VOUCHED_BUDGET),
            tenant_quotas: std::sync::RwLock::new(HashMap::new()),
            viewers: LruCache::new(VIEWERS_BUDGET),
            snapshots: LruCache::new(SNAPSHOTS_BUDGET),
            tips: (0..TIPS_SHARDS).map(|_| Mutex::new(Tips::default())).collect(),
            tip_updates,
            notices: AtomicBool::new(false),
            pending_notices: Mutex::new(std::collections::BTreeSet::new()),
            notice_wake: tokio::sync::Notify::new(),
            stats: Stats::default(),
        }
    }
}

impl Caches {
    fn tips_shard(&self, project: i64) -> &Mutex<Tips> {
        &self.tips[(project as u64 as usize) % TIPS_SHARDS]
    }

    /// Subscribe to branch-tip change notifications (local commits and
    /// cross-server `veil_tips` notices).
    pub fn subscribe_tips(&self) -> tokio::sync::broadcast::Receiver<i64> {
        self.tip_updates.subscribe()
    }
    // ---- sessions and permissions: checked against the epochs -----------------

    pub fn session(&self, token_hash: &str) -> Option<Arc<SessionEntry>> {
        self.sessions.get(&key("session", &[token_hash.as_bytes()]))
    }

    pub fn put_session(&self, token_hash: &str, e: SessionEntry) {
        let mut dev = [0u8; 32];
        if hex::decode_to_slice(&e.person.device_key, &mut dev).is_ok() {
            self.put_device_person(dev, e.person.id);
        }
        let weight = session_bytes(&e);
        self.sessions.insert(key("session", &[token_hash.as_bytes()]), Arc::new(e), weight);
    }

    pub fn device_person(&self, signing_key: &[u8; 32]) -> Option<i64> {
        self.devices.get(&key("device", &[signing_key]))
    }

    pub fn put_device_person(&self, signing_key: [u8; 32], person_id: i64) {
        self.devices.insert(key("device", &[&signing_key]), person_id, ENTRY + 8);
    }

    /// Whether this server has seen that someone else vouches for `person`
    /// ([`Caches::put_vouched`]).
    pub fn vouched(&self, person: i64) -> bool {
        self.vouched.get(&key("vouched", &[&person.to_le_bytes()])).is_some()
    }

    /// `person` is in a group of, or named by a rule of, a project they do
    /// not administer: its admin vouches for them, so their requests count
    /// against them alone (`limits`, BUG-1890). Kept in its own cache so
    /// device-key churn never evicts vouched status.
    pub fn put_vouched(&self, person: i64) {
        self.vouched.insert(key("vouched", &[&person.to_le_bytes()]), person, ENTRY + 8);
    }

    pub fn project(&self, name: &str) -> Option<Arc<ProjectEntry>> {
        self.projects.get(&key("project", &[name.as_bytes()]))
    }

    pub fn put_project(&self, e: ProjectEntry) -> Arc<ProjectEntry> {
        let e = Arc::new(e);
        let weight = project_bytes(&e.project);
        let scope = e.project.id;
        self.put_project_tenant(e.project.id, e.tenant_id);
        self.projects.insert_scoped(key("project", &[e.project.name.as_bytes()]), scope, e.clone(), weight);
        e
    }

    pub fn put_project_tenant(&self, project_id: i64, tenant_id: i64) {
        self.project_tenants.insert(key("proj-tenant", &[&project_id.to_le_bytes()]), tenant_id, ENTRY + 8);
    }

    pub fn put_tenant_quota(&self, tenant_id: i64, max_rate_per_second: Option<i32>, max_storage_bytes: Option<i64>) {
        let mut map = self.tenant_quotas.write().unwrap();
        if map.len() >= 16_384 && !map.contains_key(&tenant_id) {
            map.retain(|_, v| v.cached_at.elapsed() < TENANT_QUOTA_TTL);
        }
        map.insert(
            tenant_id,
            TenantQuotaEntry {
                max_rate_per_second,
                max_storage_bytes,
                cached_at: Instant::now(),
            },
        );
    }

    /// Cached per-tenant request-rate limit (`max_rate_per_second`), if known
    /// and fresh.
    pub fn tenant_rate(&self, tenant_id: i64) -> Option<i32> {
        let map = self.tenant_quotas.read().unwrap();
        map.get(&tenant_id)
            .filter(|e| e.cached_at.elapsed() < TENANT_QUOTA_TTL)
            .and_then(|e| e.max_rate_per_second)
    }

    /// Cached `(tenant_id, max_storage_bytes)` for `project_id`, if both the
    /// project's tenant and that tenant's quota are fresh in memory.
    pub fn project_tenant_storage_limit(&self, project_id: i64) -> Option<(i64, Option<i64>)> {
        let tid = self.project_tenants.get(&key("proj-tenant", &[&project_id.to_le_bytes()]))?;
        let map = self.tenant_quotas.read().unwrap();
        let entry = map.get(&tid).filter(|e| e.cached_at.elapsed() < TENANT_QUOTA_TTL)?;
        Some((tid, entry.max_storage_bytes))
    }

    pub fn viewer(&self, project: i64, person: &Person) -> Option<Arc<ViewerEntry>> {
        self.viewers.get(&viewer_key(project, person))
    }

    pub fn put_viewer(&self, project: i64, person: &Person, e: ViewerEntry) -> Arc<ViewerEntry> {
        let weight = viewer_bytes(&e.viewer) + string_bytes(&person.device_key);
        let e = Arc::new(e);
        self.viewers.insert_scoped(viewer_key(project, person), project, e.clone(), weight);
        e
    }

    // ---- snapshot resolution --------------------------------------------------

    /// Is `id` committed history of `project` (known to this server)?
    pub fn committed(&self, project: i64, id: &ObjectId) -> bool {
        self.snapshots
            .get(&key("committed", &[&project.to_le_bytes(), &id.0]))
            .is_some()
    }

    pub fn put_committed(&self, project: i64, id: &ObjectId) {
        self.snapshots.insert_scoped(
            key("committed", &[&project.to_le_bytes(), &id.0]),
            project,
            *id,
            SNAPSHOT_ENTRY,
        );
    }

    /// The projection of real snapshot `real` under `view_key`, if known.
    pub fn memo(&self, project: i64, view_key: &str, real: &ObjectId) -> Option<ObjectId> {
        self.snapshots.get(&key(
            "memo",
            &[&project.to_le_bytes(), view_key.as_bytes(), &real.0],
        ))
    }

    /// Record that `real` projects to `projected` under `view_key` (a row of
    /// `projections` as stored), and, when the row is not collapsed, that
    /// `projected` stands for `real` in that view.
    pub fn put_memo(&self, project: i64, view_key: &str, real: &ObjectId, projected: &ObjectId) {
        self.put_memo_row(project, view_key, real, projected, false);
    }

    pub fn put_memo_row(&self, project: i64, view_key: &str, real: &ObjectId, projected: &ObjectId, collapsed: bool) {
        let p = project.to_le_bytes();
        self.snapshots.insert_scoped(
            key("memo", &[&p, view_key.as_bytes(), &real.0]),
            project,
            *projected,
            SNAPSHOT_ENTRY,
        );
        if !collapsed {
            self.snapshots.insert_scoped(
                key("resolved", &[&p, view_key.as_bytes(), &projected.0]),
                project,
                *real,
                SNAPSHOT_ENTRY,
            );
        }
    }

    /// A real snapshot that projects to `id` under `view_key` (`sync::resolve`):
    /// for a viewer of that view, any of them gives the same tree and
    /// history. Never another view's (BUG-915): the same projected id can
    /// stand for other real snapshots in another view.
    pub fn resolved(&self, project: i64, view_key: &str, id: &ObjectId) -> Option<ObjectId> {
        self.snapshots.get(&key(
            "resolved",
            &[&project.to_le_bytes(), view_key.as_bytes(), &id.0],
        ))
    }

    /// Drop cached committed-snapshot and projection-memo entries (used by
    /// tests that mutate `projections` directly).
    pub fn clear_snapshots(&self) {
        self.snapshots.clear();
    }

    // ---- branch tips: dropped on notice, expire after TIPS_TTL ------------------

    /// The project's branch rows, if read within [`TIPS_TTL`] and no notice
    /// came since; otherwise a read to wait for, or one to make.
    pub fn tips(&self, project: i64) -> TipsLookup {
        let mut t = self.tips_shard(project).lock().unwrap();
        t.sweep(0);
        let global = t.generation;
        let slot = t.slots.entry(project).or_default();
        if let Some((at, rows, _)) = &slot.rows {
            if at.elapsed() < TIPS_TTL {
                self.stats.tips_hits.fetch_add(1, Ordering::Relaxed);
                crate::limits::health::hit(crate::limits::health::Layer::Tips, true);
                return TipsLookup::Hit(rows.clone());
            }
        }
        if let Some(done) = &slot.reading {
            if done.started.elapsed() < TIPS_TTL {
                return TipsLookup::Wait(done.clone());
            }
        }
        self.stats.tips_misses.fetch_add(1, Ordering::Relaxed);
        crate::limits::health::hit(crate::limits::health::Layer::Tips, false);
        let done = Arc::new(ReadInFlight { started: Instant::now(), woken: tokio::sync::Notify::new(), rows: std::sync::OnceLock::new() });
        slot.reading = Some(done.clone());
        TipsLookup::Read(TipsRead {
            generation: (global, slot.generation),
            done,
        })
    }

    /// Is `done`'s read of `project` still in flight?
    pub fn tips_reading(&self, project: i64, done: &Arc<ReadInFlight>) -> bool {
        let t = self.tips_shard(project).lock().unwrap();
        t.slots.get(&project).and_then(|s| s.reading.as_ref()).is_some_and(|d| Arc::ptr_eq(d, done))
    }

    /// Keep rows read from the database (the read started at `read_at`)
    /// unless a notice for the project came since the read was handed out;
    /// hand them to whoever waits for it, and back.
    pub fn put_tips(&self, project: i64, read: TipsRead, read_at: Instant, rows: Vec<BranchRow>) -> BranchRows {
        let rows = Arc::new(rows);
        let mut t = self.tips_shard(project).lock().unwrap();
        t.trim_slots();
        let fits = t.generation == read.generation.0;
        let weight = rows_bytes(&rows);
        let fresh = t.slots.get(&project).is_none_or(|s| s.generation == read.generation.1);
        // Cap any single project's tip rows so one project with thousands of
        // branches cannot evict all other projects' tips.
        if fits && fresh && weight <= MAX_SINGLE_PROJECT_TIPS_BYTES {
            t.free(project, None);
            t.sweep(weight);
            // Its age counts from before the read: never older than TIPS_TTL.
            t.slots.entry(project).or_default().rows = Some((read_at, rows.clone(), weight));
            t.bytes += weight;
            t.order.push_back((read_at, project));
        }
        let _ = read.done.rows.set(rows.clone());
        let slot = t.slots.entry(project).or_default();
        Self::finish(slot, &read.done);
        rows
    }

    /// The read failed: wake whoever waits for it (one of them reads again).
    pub fn tips_failed(&self, project: i64, read: TipsRead) {
        let mut t = self.tips_shard(project).lock().unwrap();
        let slot = t.slots.entry(project).or_default();
        Self::finish(slot, &read.done);
    }

    fn finish(slot: &mut TipsSlot, done: &Arc<ReadInFlight>) {
        if slot.reading.as_ref().is_some_and(|d| Arc::ptr_eq(d, done)) {
            slot.reading = None;
        }
        done.woken.notify_waiters();
    }

    fn drop_slots(t: &mut Tips) {
        for slot in t.slots.values() {
            if let Some(d) = &slot.reading {
                d.woken.notify_waiters();
            }
        }
        t.slots.clear();
        t.order.clear();
        t.bytes = 0;
        t.generation += 1;
    }

    /// A push moved a branch of `project` (a notice, or this server's own).
    pub fn tips_changed(&self, project: i64) {
        let mut t = self.tips_shard(project).lock().unwrap();
        t.free(project, None);
        t.slots.entry(project).or_default().generation += 1;
        drop(t);
        let _ = self.tip_updates.send(project);
    }

    /// This server committed a change to `project`'s branch rows: its own
    /// copy goes now, and every server's with the next notice (sent after
    /// the commit by [`send_notices`], when the database delivers them).
    pub fn tips_moved(&self, project: i64) {
        self.tips_changed(project);
        if self.notices.load(Ordering::SeqCst) {
            self.pending_notices.lock().unwrap().insert(project);
            self.notice_wake.notify_one();
        }
    }

    /// Notices may have been missed (the listener's connection was lost).
    pub fn drop_all_tips(&self) {
        for shard in &self.tips {
            Self::drop_slots(&mut shard.lock().unwrap());
        }
    }
}

fn viewer_key(project: i64, person: &Person) -> ObjectId {
    key("viewer", &[&project.to_le_bytes(), &person.id.to_le_bytes(), person.device_key.as_bytes()])
}

/// The access epochs of `person` (0: anyone on Earth) and of `project`
/// (`access_epochs`, composite hash-sharded on `(project_id, person_id)` on
/// YugabyteDB by migration 0046), and live embargo presence for `project`
/// (whether it has an unreleased embargo line, and whether it has any
/// `embargo_lines` row at all — by its primary key's prefix: a project has
/// few), in one statement. Rows that do not exist yet read as 0.
pub async fn read_epochs(db: &sqlx::PgPool, person: i64, project: Option<i64>) -> Result<Epochs> {
    let Some(pid) = project else {
        if person <= 0 {
            return Ok(Epochs::default());
        }
        let pe: i64 = sqlx::query_scalar("SELECT COALESCE((SELECT epoch FROM access_epochs WHERE project_id = 0 AND person_id = $1), 0)")
            .bind(person)
            .fetch_one(db)
            .await?;
        return Ok(Epochs {
            person: pe,
            project: None,
            embargoes: None,
            any_embargo: None,
        });
    };
    let (pe, je, embargoed, any_embargo): (i64, i64, bool, bool) = sqlx::query_as(
        "SELECT COALESCE(CASE WHEN $1 > 0 THEN (SELECT epoch FROM access_epochs WHERE project_id = 0 AND person_id = $1) END, 0), \
         COALESCE((SELECT epoch FROM access_epochs WHERE project_id = $2 AND person_id = 0), 0), \
         COALESCE(e.unreleased, FALSE), \
         e.any_line \
         FROM (SELECT bool_or(released_at IS NULL) AS unreleased, COUNT(*) > 0 AS any_line \
               FROM embargo_lines WHERE project_id = $2) e",
    )
    .bind(person)
    .bind(pid)
    .fetch_one(db)
    .await?;
    Ok(Epochs {
        person: pe,
        project: Some((pid, je)),
        embargoes: Some((pid, embargoed)),
        any_embargo: Some((pid, any_embargo)),
    })
}

/// Listen for push notices on `TIPS_CHANNEL`, dropping each project's tips
/// as they arrive, until `stop`. First checks that the database delivers
/// them (YugabyteDB does not unless `ysql_yb_enable_listen_notify` is on):
/// until it does, tips only expire after [`TIPS_TTL`], and the check runs
/// again every [`NOTICE_RECHECK`].
pub async fn listen(hub: Arc<crate::Hub>, mut stop: tokio::sync::watch::Receiver<bool>) {
    // Checked again until it passes (BUG-2463): a notice slower than the
    // check's 5 s under load, at start, turned notices off for good.
    let mut said = false;
    let mut listener = loop {
        if let Some(l) = start_listener(&hub).await {
            break l;
        }
        if !said {
            eprintln!("veil-server: the database does not deliver notices; branch tips expire after {TIPS_TTL:?} instead (checked again every {NOTICE_RECHECK:?})");
            said = true;
        }
        tokio::select! {
            _ = tokio::time::sleep(NOTICE_RECHECK) => {}
            _ = stop.changed() => return,
        }
    };
    if said {
        eprintln!("veil-server: the database delivers notices now");
    }
    hub.caches.notices.store(true, Ordering::SeqCst);
    loop {
        let n = tokio::select! {
            n = listener.try_recv() => n,
            _ = stop.changed() => return,
        };
        match n {
            Ok(Some(n)) => {
                hub.embargo.wake();
                match n.payload().parse::<i64>() {
                    Ok(p) => hub.caches.tips_changed(p),
                    Err(_) => hub.caches.drop_all_tips(),
                }
            }
            // The connection was lost: notices may be missing until it is
            // back (try_recv reconnects and listens again).
            Ok(None) => hub.caches.drop_all_tips(),
            Err(_) => {
                hub.caches.drop_all_tips();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// Send the notices [`Caches::tips_moved`] queued, until `stop`: each time,
/// one transaction for every project queued since the last, at most one
/// every [`NOTICE_EVERY`], so the database's notice lock is taken once for
/// all of them (BUG-2459). A failed send is tried again shortly; a notice
/// lost (a stopping server, or a database crash before its asynchronous
/// commit reached the disk) costs only the wait for [`TIPS_TTL`].
pub async fn send_notices(hub: Arc<crate::Hub>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut failing = false;
    loop {
        tokio::select! {
            _ = hub.caches.notice_wake.notified() => {}
            _ = stop.changed() => return,
        }
        let started = Instant::now();
        let projects: Vec<i64> = std::mem::take(&mut *hub.caches.pending_notices.lock().unwrap()).into_iter().collect();
        if projects.is_empty() {
            continue;
        }
        match send(&hub.db, &projects).await {
            Ok(()) => {
                failing = false;
                hub.commits.count(crate::db::Commit::Notice);
            }
            Err(e) => {
                // Once a run of failures: other servers' tips now wait for
                // their expiry, which no answer shows.
                if !failing {
                    eprintln!("veil-server: sending branch-tip notices failed (tips expire after {TIPS_TTL:?} meanwhile; retrying): {e}");
                }
                failing = true;
                hub.caches.pending_notices.lock().unwrap().extend(projects);
                hub.caches.notice_wake.notify_one();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        tokio::time::sleep(NOTICE_EVERY.saturating_sub(started.elapsed())).await;
    }
}

/// One statement, its own transaction: `synchronous_commit` off for it
/// alone (`set_config(…, true)` is local to the transaction), then a notice
/// for each project.
async fn send(db: &sqlx::PgPool, projects: &[i64]) -> std::result::Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, p::text) FROM (SELECT set_config('synchronous_commit', 'off', true)) s, UNNEST($2::bigint[]) AS t(p)")
        .bind(TIPS_CHANNEL)
        .bind(projects)
        .execute(db)
        .await?;
    Ok(())
}

async fn start_listener(hub: &crate::Hub) -> Option<sqlx::postgres::PgListener> {
    let mut l = sqlx::postgres::PgListener::connect_with(&hub.db).await.ok()?;
    l.listen(TIPS_CHANNEL).await.ok()?;
    // Does a notice come back? (`0` names no project.)
    sqlx::query("SELECT pg_notify($1, '0')").bind(TIPS_CHANNEL).execute(&hub.db).await.ok()?;
    match tokio::time::timeout(Duration::from_secs(5), l.try_recv()).await {
        Ok(Ok(Some(n))) if n.payload() == "0" => Some(l),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(id: i64, device: &str) -> Person {
        Person {
            id,
            name: format!("p{id}"),
            device_key: device.into(),
            agent: None,
        }
    }

    #[test]
    fn keys_of_different_kinds_never_meet() {
        let id = ObjectId::hash(b"x");
        assert_ne!(key("memo", &[b"ab", b"c"]), key("memo", &[b"a", b"bc"]));
        assert_ne!(key("committed", &[&id.0]), key("resolved", &[&id.0]));
        let c = Caches::default();
        c.put_committed(1, &id);
        assert!(c.committed(1, &id));
        assert!(!c.committed(2, &id), "projects never share entries");
        assert_eq!(c.resolved(1, "k", &id), None);
        // A view's resolution is its own (BUG-915).
        let real = ObjectId::hash(b"real");
        c.put_memo(1, "devs", &real, &id);
        assert_eq!(c.resolved(1, "devs", &id), Some(real));
        assert_eq!(c.resolved(1, "finance", &id), None, "another view's real snapshot is never answered");
    }

    #[test]
    fn viewers_are_per_device() {
        let c = Caches::default();
        let e = || ViewerEntry {
            viewer: Viewer::default(),
            barred: false,
            project_epoch: 0,
            person_epoch: 0,
        };
        c.put_viewer(1, &person(5, "aa"), e());
        assert!(c.viewer(1, &person(5, "aa")).is_some());
        assert!(c.viewer(1, &person(5, "bb")).is_none(), "a barred device must not share its person's entry");
        assert!(c.viewer(2, &person(5, "aa")).is_none());
    }

    fn read(c: &Caches, p: i64) -> TipsRead {
        match c.tips(p) {
            TipsLookup::Read(r) => r,
            _ => panic!("expected to read"),
        }
    }

    /// The cached rows, if any (a read this starts is ended at once).
    fn rows(c: &Caches, p: i64) -> Option<BranchRows> {
        match c.tips(p) {
            TipsLookup::Hit(r) => Some(r),
            TipsLookup::Read(r) => {
                c.tips_failed(p, r);
                None
            }
            TipsLookup::Wait(_) => None,
        }
    }

    fn branch_row(name: &str, target: &str) -> BranchRow {
        BranchRow {
            name: name.into(),
            target: target.into(),
            tested: None,
            hidden_for_embargo: None,
        }
    }

    #[test]
    fn a_notice_beats_a_read_that_started_before_it() {
        let c = Caches::default();
        let r = read(&c, 7);
        let at = Instant::now();
        c.tips_changed(7);
        c.put_tips(7, r, at, vec![branch_row("main", "old")]);
        assert!(rows(&c, 7).is_none(), "rows read before the notice are not kept");
        let r = read(&c, 7);
        c.put_tips(7, r, Instant::now(), vec![branch_row("main", "new")]);
        assert_eq!(rows(&c, 7).unwrap()[0].target, "new");
        // A lost listener connection drops everything, and reads in flight.
        let r = read(&c, 8);
        c.drop_all_tips();
        c.put_tips(8, r, Instant::now(), vec![]);
        assert!(rows(&c, 7).is_none() && rows(&c, 8).is_none());
    }

    #[test]
    fn one_read_at_a_time_and_tips_expire() {
        let c = Caches::default();
        let r = read(&c, 1);
        let TipsLookup::Wait(done) = c.tips(1) else { panic!("a second asker waits") };
        assert!(c.tips_reading(1, &done));
        c.put_tips(1, r, Instant::now() - TIPS_TTL, vec![]);
        assert!(!c.tips_reading(1, &done), "the read finished");
        assert!(rows(&c, 1).is_none(), "rows as old as TIPS_TTL are read again");
        let r = read(&c, 1);
        c.tips_failed(1, r);
        assert!(matches!(c.tips(1), TipsLookup::Read(_)), "after a failed read, the next asker reads");
    }

    /// BUG-2460: a push during every read kept none, and each waiter then
    /// read on its own, one at a time. A read answers every request that
    /// asked before it started, kept or not, and never one that asked after.
    #[test]
    fn bug_2460_one_read_answers_every_request_that_asked_before_it_started() {
        let c = Caches::default();
        let before = Instant::now();
        let r = read(&c, 1);
        std::thread::sleep(Duration::from_millis(2));
        let after = Instant::now();
        let TipsLookup::Wait(done) = c.tips(1) else { panic!("a second asker waits") };
        c.tips_changed(1);
        let got = c.put_tips(1, r, Instant::now(), vec![branch_row("main", "new")]);
        assert_eq!(got[0].target, "new", "the reader gets its rows");
        assert!(rows(&c, 1).is_none(), "rows read across a notice are not kept");
        assert_eq!(done.rows_for(before).expect("a request that asked before the read started takes its rows")[0].target, "new");
        assert!(done.rows_for(after).is_none(), "a request that asked after the read started reads again: a push before it may be missing");
        // A failed read hands nothing to anyone.
        let r = read(&c, 2);
        let TipsLookup::Wait(done) = c.tips(2) else { panic!("a second asker waits") };
        c.tips_failed(2, r);
        assert!(done.rows_for(before).is_none());
    }
}
