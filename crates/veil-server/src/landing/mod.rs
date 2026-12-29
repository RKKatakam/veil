//! Landing queues, branch services, waiter limits and stack selection.

pub mod edits;
pub mod lease_lock;
pub mod merge;
pub mod rules;
mod service;
pub use service::ATTACH_BUDGET;

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use sqlx::PgConnection;
use tokio::sync::{oneshot, Notify};
use veil_core::{
    hub::land::{LandResult, LandState},
    ObjectId,
};

use crate::{
    auth::Person,
    error::{Error, Result},
    sync::Source,
    Hub,
};

/// Most entries one batch takes. The design says up to 500; measured, a batch's object writes cost more per landing the more there are at once (about 0.9 ms a landing in batches of 10–25, 1.5 ms in batches of 150–300: synced writes contend), so a service that once fell behind stayed behind with large batches, at a p50 of seconds. At 64 it drains a backlog in small batches (`docs/design/scale/LOAD.md`, "The landing service"); the branch still moves once for up to 64 changes.
pub const MAX_BATCH: usize = 64;
/// How long a submit waits for its outcome before answering `queued`.
pub const WAIT: Duration = Duration::from_secs(30);
/// How long a lease lasts unless renewed, in milliseconds: another server takes the branch over this long after its holder stops.
pub const LEASE_MS: i64 = 2_000;

/// Who submitted, and the access epochs the submit's checks ran under.
#[derive(Clone, Debug)]
pub struct Submitter {
    pub person: Person,
    pub epochs: crate::caches::Epochs,
}

/// What satisfied (or must satisfy) the protected-branch review gate when this stack was submitted (`BUG-1880`). Stored on `stack[0]` so it survives content merges, which rewrite merged blob IDs while keeping the submitted change's review identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewClaim {
    /// Submitted via `POST /prs/{id}/land` for `id` at `revision` (`patch`).
    Pr { id: String, revision: i32, patch: String },
    /// Submitted via push / `POST /land` / API commit with original `patch`.
    Patch { patch: String },
    /// An embargo's release of its line, with original `patch`: a PR of `embargo` may carry the approvals (BUG-1861).
    Embargo { embargo: String, patch: String },
}

/// One change of a stack ([`stack`]): its real snapshot, and its base (the change below it that lands, or the snapshot on the branch where the stack starts). Its edits are its diff against its first parent (a merge based on another parent: that one).
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: ObjectId,
    pub base: ObjectId,
    pub review: Option<ReviewClaim>,
}

impl Entry {
    fn comparison_parent(&self, snapshot: &veil_core::object::Snapshot) -> Option<ObjectId> {
        if snapshot.parents.get(1..).is_some_and(|others| others.contains(&self.base)) {
            Some(self.base)
        } else {
            snapshot.parents.first().copied()
        }
    }

    pub fn plain(id: ObjectId, base: ObjectId) -> Entry {
        Entry { id, base, review: None }
    }
}

fn split_non_object_hex(s: &str) -> String {
    if s.len() == 64 {
        format!("{}:{}", &s[..32], &s[32..])
    } else {
        s.to_string()
    }
}

fn join_non_object_hex(s: &str) -> String {
    match s.split_once(':') {
        Some((a, b)) if a.len() == 32 && b.len() == 32 => format!("{a}{b}"),
        _ => s.to_string(),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct EncodedStackWithClaim {
    entries: Vec<[String; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rev: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    embargo: Option<String>,
    patch: String,
}

/// A stack as its queue row holds it: `[snapshot, base]` pairs, or an object carrying [`ReviewClaim`] (`BUG-1880`; `patch` is split so `pack_gc` never scans it as a 64-hex `ObjectId`).
pub fn encode_stack(stack: &[Entry]) -> String {
    let rows: Vec<[String; 2]> = stack.iter().map(|e| [e.id.hex(), e.base.hex()]).collect();
    let (pr, rev, embargo, patch) = match stack.first().and_then(|e| e.review.as_ref()) {
        None => return serde_json::to_string(&rows).unwrap_or_default(),
        Some(ReviewClaim::Pr { id, revision, patch }) => (Some(id.clone()), Some(*revision), None, patch),
        Some(ReviewClaim::Patch { patch }) => (None, None, None, patch),
        Some(ReviewClaim::Embargo { embargo, patch }) => (None, None, Some(embargo.clone()), patch),
    };
    serde_json::to_string(&EncodedStackWithClaim {
        entries: rows,
        pr,
        rev,
        embargo,
        patch: split_non_object_hex(patch),
    })
    .unwrap_or_default()
}

/// [`encode_stack`]'s inverse.
pub fn decode_stack(text: &str) -> Result<Vec<Entry>> {
    let hex = |s: &str| ObjectId::from_hex(s).map_err(|e| Error::Other(e.into()));
    let entries = |rows: &[[String; 2]]| {
        rows.iter().map(|[s, b]| Ok(Entry::plain(hex(s)?, hex(b)?))).collect::<Result<Vec<_>>>()
    };
    if text.trim_start().starts_with('{') {
        let parsed: EncodedStackWithClaim = serde_json::from_str(text).map_err(|e| Error::Other(e.into()))?;
        let mut out = entries(&parsed.entries)?;
        let patch = join_non_object_hex(&parsed.patch);
        let claim = match (parsed.pr, parsed.rev, parsed.embargo) {
            (Some(id), Some(revision), _) => ReviewClaim::Pr { id, revision, patch },
            (_, _, Some(embargo)) => ReviewClaim::Embargo { embargo, patch },
            _ => ReviewClaim::Patch { patch },
        };
        if let Some(first) = out.first_mut() {
            first.review = Some(claim);
        }
        Ok(out)
    } else {
        let rows: Vec<[String; 2]> = serde_json::from_str(text).map_err(|e| Error::Other(e.into()))?;
        entries(&rows)
    }
}

/// One queue row to insert in the submit's transaction.
#[derive(Clone, Debug)]
pub struct Queued {
    pub ticket: String,
    pub branch: String,
    /// The stack, oldest first ([`stack`]).
    pub stack: Vec<Entry>,
    /// The branch's lineage the stack was judged under: it lands only under that one (BUG-1300).
    pub lineage: i64,
    /// Changes of the line left out as landed already with the same edits (`Judged::skipped`; not stored): the submit's answer names them.
    pub skipped: Arc<Mutex<Vec<ObjectId>>>,
}

/// What an answer says of the changes a stack left out as landed already with the same edits: never silent.
pub async fn skipped_warnings(
    hub: &Arc<Hub>,
    project: i64,
    branch: &str,
    skipped: &[ObjectId],
    staged: Option<Arc<crate::sync::Staged>>,
) -> Result<Vec<String>> {
    if skipped.is_empty() {
        return Ok(Vec::new());
    }
    let ids = skipped.to_vec();
    let cids = crate::sync::blocking_staged(hub, project, staged, move |src| ids.iter().map(|x| Ok(src.snapshot(x)?.change_id.to_string())).collect::<Result<Vec<_>>>()).await?;
    Ok(cids.into_iter().map(|c| format!("change {c} already landed on '{branch}' with the same edits: not landed again")).collect())
}

/// A new random ticket.
pub fn ticket() -> String {
    format!("land-{}", hex::encode(veil_core::crypto::random_bytes::<16>()))
}

/// Insert `q` for `who` into the queue of `project`, in the caller's transaction, under `who`'s outstanding-landing bounds (`limits::landing`).
pub async fn insert(c: &mut PgConnection, project: i64, who: &Submitter, q: &Queued) -> Result<()> {
    crate::limits::landing::admit_queue(c, project, who, q).await
}

/// Record, in the caller's transaction, that the changes `changes` (their ids, by `authors`: the person whose signature is on each) landed on `branch` in its lineage `lineage` as the snapshots `landed` (BUG-1522, BUG-1527, BUG-1547, BUG-1548, BUG-1579, BUG-1580: "already landed" asks by change id and author, whatever route moved the branch: the landing service, a push, an API commit `onto`). The first landing of a change by an author on a lineage is kept.
pub async fn record_changes(
    c: &mut PgConnection,
    project: i64,
    branch: &str,
    lineage: i64,
    changes: &[String],
    authors: &[i64],
    landed: &[String],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO landed_changes (project_id, branch, lineage, change_id, author, landed) \
         SELECT DISTINCT ON (c, a) $1, $2, $3, c, a, l \
         FROM unnest($4::TEXT[], $5::BIGINT[], $6::TEXT[]) WITH ORDINALITY AS v(c, a, l, ord) \
         ORDER BY c, a, ord \
         ON CONFLICT (project_id, branch, lineage, change_id, author) DO UPDATE SET landed = EXCLUDED.landed \
         WHERE EXISTS (SELECT 1 FROM bisect_reverts br WHERE br.project_id = landed_changes.project_id AND br.branch = landed_changes.branch AND br.lineage = landed_changes.lineage AND br.culprit = landed_changes.landed AND br.state = 'reverted')",
    )
    .bind(project)
    .bind(branch)
    .bind(lineage)
    .bind(changes)
    .bind(authors)
    .bind(landed)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The person (`people.id`) whose change `x` is: recorded in `snapshots` by `x`'s own id whenever the server commits a snapshot (a push, an API commit, the landing service, BUG-1581; `fresh` before the commit), or from `x`'s own device signature (or its `origins` row's). Answered in one lookup with no bound, and never by change id alone.
pub(crate) async fn snapshot_author(
    hub: &Arc<Hub>,
    project: i64,
    x: ObjectId,
    fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>,
) -> Result<Option<i64>> {
    if let Some((_, a)) = fresh.get(&x) {
        return Ok(Some(*a));
    }
    let a: Option<i64> = sqlx::query_scalar("SELECT author FROM snapshots WHERE project_id = $1 AND id = $2 AND author <> 0")
        .bind(project)
        .bind(x.hex())
        .fetch_optional(&hub.db)
        .await?;
    if a.is_some() {
        return Ok(a);
    }
    let signature = |id| crate::sync::blocking(hub, project, move |src| Ok(src.snapshot(&id)?.signature.as_ref().map(|g| g.key.clone())));
    let Some(mut key) = signature(x).await? else { return Ok(None) };
    if key == hub.identity.verifying_hex() {
        let orig: Option<String> = sqlx::query_scalar("SELECT origin_id FROM origins WHERE project_id = $1 AND real_id = $2")
            .bind(project)
            .bind(x.hex())
            .fetch_optional(&hub.db)
            .await?;
        let Some(orig) = orig.and_then(|o| ObjectId::from_hex(&o).ok()) else { return Ok(None) };
        let Some(original_key) = signature(orig).await? else { return Ok(None) };
        key = original_key;
    }
    Ok(sqlx::query_scalar("SELECT person_id FROM devices WHERE signing_key = $1")
        .bind(key)
        .fetch_optional(&hub.db)
        .await?)
}

/// The rules of a project: `.veilrules` at its default branch's tip `default_tip` (real), if it has one.
pub fn rules(src: &Source, default_tip: Option<ObjectId>) -> Result<rules::Rules> {
    let Some(tip) = default_tip else { return Ok(Default::default()) };
    let tree = src.snapshot(&tip)?.tree;
    Ok(match crate::sync::entry_at(src, &tree, rules::RULES_FILE)? {
        Some(e) if e.kind == veil_core::object::EntryKind::File => match veil_core::object::Object::decode(&src.raw(&e.id)?)? {
            veil_core::object::Object::Blob(b) => rules::Rules::parse(&String::from_utf8_lossy(&b)).unwrap_or_default(),
            _ => Default::default(),
        },
        _ => Default::default(),
    })
}

/// The protected branches of a project: the rules of its default branch's tip `default_tip` (real), if it has one. A `.veilrules` that does not parse protects nothing (only admins write it, and their push refuses one that does not parse; an older project's may predate the rules).
pub fn protected(src: &Source, default_tip: Option<ObjectId>) -> Result<std::collections::BTreeSet<String>> {
    Ok(rules(src, default_tip)?.protected)
}

/// Counters for the benchmarks (`DATA/stats.json`).
#[derive(Default)]
pub struct Stats {
    pub batches: AtomicU64,
    pub landed: AtomicU64,
    pub conflicts: AtomicU64,
    pub rejected: AtomicU64,
    /// Microseconds spent building batches (the landing service's CPU on the request path), storing their objects, and committing them (the transaction).
    pub build_us: AtomicU64,
    /// Microseconds spent reading what a batch needs before it is built (who lands as whom, memos, view keys to attach).
    pub prepare_us: AtomicU64,
    pub store_us: AtomicU64,
    pub commit_us: AtomicU64,
    /// Microseconds of the parts of a batch's time that are waits (docs/design/server/landing-network.md): choosing it (retention, the merges reclaimed, the ready rows); the service's loop waiting for the batch before it to commit (the commit, not the build, sets the pace); its transaction (every run of it); and the transaction waiting for the batch's objects to be stored, in it or outside it.
    pub ready_us: AtomicU64,
    pub wait_us: AtomicU64,
    pub tx_us: AtomicU64,
    pub store_wait_us: AtomicU64,
    /// Batches refused at commit because the lease had moved (fencing).
    pub lease_lost: AtomicU64,
    /// Projections the services made (each new snapshot, for each view key kept, and the recent line for a key attached).
    pub projected: AtomicU64,
    /// View keys attached from the recent line, handed to the background fill, and dropped (a projection they needed was not stored); batches rolled back for a memo stored meanwhile; the keys the last batch kept.
    pub attached: AtomicU64,
    pub prefilled: AtomicU64,
    pub dropped: AtomicU64,
    pub memo_races: AtomicU64,
    pub kept: AtomicU64,
    /// Entries whose submit's checks ran again (access changed meanwhile).
    pub rechecked: AtomicU64,
    /// Statements the branches' pollers made (`poll`).
    pub polls: AtomicU64,
    /// Statements the services made to choose their batches, and the queue rows those returned (`limits::landing::pick_batch`, BUG-1941).
    pub pick_statements: AtomicU64,
    pub pick_rows: AtomicU64,
    /// Times a batch asked the database whether its entries meet the review rules (`prs::verify_landing_reviews`, BUG-1942): one statement for all of a batch's entries, or one entry asked alone. Of the batches that committed, when they were read and in the transaction's run that committed: a run rolled back and run again (a store slower than `STORE_IN_TRANSACTION`, a lost race) or a batch built again counts once, as in `batches` (BUG-2465).
    pub review_asks: AtomicU64,
    /// Submits whose stack asked the derived graph, or walked, whether a change is on the branch: neither its tip nor a landing (BUG-1275).
    pub walks: AtomicU64,
    /// Snapshots of the derived graph those walks read (`derive::graph::Graph::is_below`, BUG-2221).
    pub graph_reads: AtomicU64,
    /// Changes `classify` read, not remembered (BUG-2271).
    pub classified: AtomicU64,
    /// Submits told to come back because the branch's queue was full (`limits::pressure`, BUG-1955), and entries landed merged by content (BUG-1956).
    pub queue_full: AtomicU64,
    pub merging: AtomicU64,
    /// Microseconds of a batch's build by part (BUG-2220): its entries' reads ahead, the write rule's checks, content merges, conflict reports, applying and the landing check, the push's checks again, and the view keys' projections.
    pub read_us: AtomicU64,
    pub write_rule_us: AtomicU64,
    pub merge_us: AtomicU64,
    pub conflict_us: AtomicU64,
    pub apply_us: AtomicU64,
    pub recheck_us: AtomicU64,
    pub project_us: AtomicU64,
}

type Waiting = (Vec<(u64, oneshot::Sender<LandResult>)>, Option<(i64, String)>);

/// The landing services this server runs, and the submitters waiting here.
pub struct Services {
    /// This server's name as a lease holder (random per start).
    holder: String,
    running: Mutex<HashMap<(i64, String), Arc<Notify>>>,
    /// A service that lost its lease holds this key only during its retry delay.
    held_elsewhere: Mutex<std::collections::HashSet<(i64, String)>>,
    /// Each waiting ticket: where its answers go, and (once its request waits) the branch it lands on, for that branch's poller.
    waiters: Mutex<HashMap<String, Waiting>>,
    /// O(1) count of active waiters across all tickets (avoids scanning the whole `waiters` map on every submit).
    waiters_count: std::sync::atomic::AtomicUsize,
    next_waiter: AtomicU64,
    /// How many tickets each person currently has actively waiting in [`wait`].
    waiting_by_person: Mutex<HashMap<i64, usize>>,
    /// How many tickets each project currently has actively waiting in [`wait`], so one noisy project cannot exhaust [`MAX_WAITING`] for all others.
    waiting_by_project: Mutex<HashMap<i64, usize>>,
    /// The branches whose waiters here a poller answers (`poll`).
    pollers: Mutex<std::collections::HashSet<(i64, String)>>,
    /// What this server knows of each branch's queue, for early back-pressure (`limits::pressure`, BUG-1955).
    pub pressure: crate::limits::pressure::Gauges,
    pub stats: Stats,
    /// The server is stopping cleanly ([`stop`]): no service starts, and each running one ends after its batch being committed.
    stopping: AtomicBool,
    /// Broadcasts `true` when [`stop`] begins so background workers parked on sleeps, semaphores, or lock-retry loops wake immediately (BUG-2635).
    stop_tx: tokio::sync::watch::Sender<bool>,
    /// The locks of the leases this server holds (`lease_lock`).
    locks: lease_lock::Session,
    /// Leases this server has taken, ever: a poller reads the outcomes once more after each (BUG-2150).
    taken: AtomicU64,
    /// Fair concurrency gate across projects for CPU-heavy landing batch builds (`Service::build`), so one noisy project with many active branches cannot starve other projects of CPU / blocking threads.
    pub(super) build_pool: Arc<crate::limits::fair::FairPool<i64>>,
    /// What [`classify`] answered (`None`: a conflict the viewer sees), by project, view key, change and base (BUG-2271).
    classes: veil_core::cache::LruCache<Option<Class>>,
}

const CLASSES: usize = 262_144;

const RETRY_LEASE: Duration = Duration::from_millis(500);

impl Services {
    /// This server's name as a lease holder (`stats.json`'s `landing_holder`: how the failover gate finds the server a lease row names).
    pub fn holder(&self) -> &str {
        &self.holder
    }
}

impl Default for Services {
    fn default() -> Self {
        let holder = format!("{}-{}", std::process::id(), hex::encode(veil_core::crypto::random_bytes::<8>()));
        let (stop_tx, _) = tokio::sync::watch::channel(false);
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        Services {
            locks: lease_lock::Session::new(&holder),
            holder,
            running: Mutex::new(HashMap::new()),
            held_elsewhere: Mutex::default(),
            waiters: Mutex::new(HashMap::new()),
            waiters_count: std::sync::atomic::AtomicUsize::new(0),
            next_waiter: AtomicU64::new(1),
            waiting_by_person: Mutex::new(HashMap::new()),
            waiting_by_project: Mutex::new(HashMap::new()),
            pollers: Mutex::new(Default::default()),
            pressure: Default::default(),
            stats: Stats::default(),
            stopping: AtomicBool::new(false),
            stop_tx,
            taken: AtomicU64::new(0),
            build_pool: crate::limits::fair::FairPool::new(cores.clamp(4, 16), 4),
            classes: veil_core::cache::LruCache::new(CLASSES),
        }
    }
}

/// Most landings waiting for their outcome on one server at once (they hold no bulkhead place while they wait, BUG-1635); the rest answer at once.
pub const MAX_WAITING: usize = 10_000;
/// Most landings one project may have waiting on one server at once so one noisy project cannot saturate [`MAX_WAITING`] for other tenants.
pub const MAX_WAITING_PER_PROJECT: usize = MAX_WAITING / 2;
/// Most landings one person may have waiting for their outcome on one server at once (S24): as many as the person may have queued in a project (`limits::landing::MAX_PERSON_OUTSTANDING`). It was 128, which one person's agents reach at 1,000 landings a second as soon as a landing takes over an eighth of a second: the rest were answered `queued` at once (BUG-1940; behind the lock that made them go one at a time it never showed).
pub const MAX_WAITING_PER_PERSON: usize = crate::limits::landing::MAX_PERSON_OUTSTANDING;

/// A submitter's wait for its ticket, registered before the submit commits so that the outcome is never missed.
pub struct Waiter {
    hub: Arc<Hub>,
    id: u64,
    ticket: String,
    rx: oneshot::Receiver<LandResult>,
}

impl Drop for Waiter {
    fn drop(&mut self) {
        self.hub.landing.forget(&self.ticket, self.id);
    }
}

impl Services {
    /// Wait here for `ticket`'s outcome.
    pub fn register(&self, hub: &Arc<Hub>, ticket: &str) -> Waiter {
        let (tx, rx) = oneshot::channel();
        let id = self.next_waiter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut w = self.waiters.lock().unwrap();
            w.entry(ticket.to_string())
                .or_insert_with(|| (Vec::new(), None))
                .0
                .push((id, tx));
            self.waiters_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Waiter { hub: hub.clone(), id, ticket: ticket.to_string(), rx }
    }

    fn forget(&self, ticket: &str, id: u64) {
        let mut w = self.waiters.lock().unwrap();
        if let Some((txs, _)) = w.get_mut(ticket) {
            let before = txs.len();
            txs.retain(|(i, _)| *i != id);
            let removed = before - txs.len();
            if removed > 0 {
                self.waiters_count.fetch_sub(removed, std::sync::atomic::Ordering::Relaxed);
            }
            if txs.is_empty() {
                w.remove(ticket);
            }
        }
    }

    fn resolve(&self, outcomes: impl IntoIterator<Item = (String, LandResult)>) {
        let mut w = self.waiters.lock().unwrap();
        let mut removed = 0usize;
        for (t, r) in outcomes {
            if let Some((txs, _)) = w.remove(&t) {
                removed += txs.len();
                for (_, tx) in txs {
                    let _ = tx.send(r.clone());
                }
            }
        }
        if removed > 0 {
            self.waiters_count.fetch_sub(removed, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Make sure a landing service runs for `branch` of `project` (here, if no other server holds its lease), and wake it.
pub fn ensure(hub: &Arc<Hub>, project: i64, branch: &str) {
    let key = (project, branch.to_string());
    let s = &hub.landing;
    if s.stopping() {
        return;
    }
    {
        let running = s.running.lock().unwrap();
        if let Some(r) = running.get(&key) {
            r.notify_one();
            return;
        }
    }
    if s.held_elsewhere.lock().unwrap().contains(&key) {
        return;
    }
    let wake = Arc::new(Notify::new());
    {
        let mut running = s.running.lock().unwrap();
        if s.stopping() || running.contains_key(&key) {
            return;
        }
        running.insert(key.clone(), wake.clone());
    }
    let hub = hub.clone();
    tokio::spawn(async move {
        let held_elsewhere = match service::run(&hub, project, &key.1, wake).await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("veil-server: the landing service of project {project} stopped: {e:?}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                false
            }
        };
        if held_elsewhere {
            hub.landing.held_elsewhere.lock().unwrap().insert(key.clone());
        }
        hub.landing.running.lock().unwrap().remove(&key);
        if held_elsewhere {
            tokio::select! {
                _ = tokio::time::sleep(RETRY_LEASE) => {}
                _ = hub.landing.wait_stop() => {}
            }
            hub.landing.held_elsewhere.lock().unwrap().remove(&key);
        }
        if !hub.landing.stopping() && service::has_ready(&hub, project, &key.1).await.unwrap_or(false) {
            ensure(&hub, project, &key.1);
        }
    });
}

const STOP_WAIT: Duration = Duration::from_secs(15);

/// Stop this server's landing services for a clean stop (BUG-1970): none starts again; each running one commits the batch it is committing (or that batch fails), builds no other, and gives its lease up (`expires_at = 0`, its fencing epoch kept: whoever takes it next has a later one, and this server lands nothing more), so another server takes the branch over at once instead of after the lease runs out. Waits for them, at most `STOP_WAIT` (a crash, or a service still running then, relies on the lease's expiry).
pub async fn stop(hub: &Arc<Hub>) {
    let s = &hub.landing;
    s.signal_stop();
    let until = Instant::now() + STOP_WAIT;
    loop {
        let wakes: Vec<Arc<Notify>> = s.running.lock().unwrap().values().cloned().collect();
        if wakes.is_empty() {
            return;
        }
        if Instant::now() > until {
            eprintln!("veil-server: {} landing services still running at the stop: their leases expire", wakes.len());
            return;
        }
        for w in wakes {
            w.notify_one();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

impl Services {
    fn signal_stop(&self) {
        self.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop_tx.send_replace(true);
    }

    /// Is this server stopping ([`stop`])?
    pub(crate) fn stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Completes as soon as this server is stopping ([`stop`]).
    pub(crate) async fn wait_stop(&self) {
        let mut rx = self.stop_tx.subscribe();
        let _ = rx.wait_for(|&stopped| stopped).await;
    }
}

/// Start the services of every branch with queued or merging entries (a server starting after another stopped). Only resets `merging` rows owned by this holder, unclaimed, or expired (`BUG-1883`), never live claims of other servers.
pub async fn resume(hub: Arc<Hub>) {
    let _ = sqlx::query(
        "UPDATE landing_queue SET state = 'queued', result = NULL \
         WHERE state = 'merging' AND (result IS NULL OR (result::jsonb->>'holder') = $1 \
         OR (result::jsonb->>'expires_at')::BIGINT < (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT)",
    )
    .bind(&hub.landing.holder)
    .execute(&hub.db)
    .await;
    let rows: std::result::Result<Vec<(i64, String)>, _> =
        sqlx::query_as("SELECT DISTINCT project_id, branch FROM landing_queue WHERE state IN ('queued', 'merging')")
            .fetch_all(&hub.db)
            .await;
    match rows {
        Ok(rows) => {
            for (p, b) in rows {
                ensure(&hub, p, &b);
            }
        }
        Err(e) => eprintln!("veil-server: finding queued landings: {e:?}"),
    }
}

/// `r` as `viewer` sees it: the snapshots it landed, projected, and any conflict report filtered and projected for `viewer` (S18). (Outcomes hold real snapshots; each answer is projected for its asker, from the memo the landing stored where it kept their view key, else as a pull would, in the asker's own request.)
pub async fn seen(hub: &Arc<Hub>, project: &crate::perm::Project, viewer: &crate::perm::Viewer, mut r: LandResult) -> Result<LandResult> {
    let mut out = Vec::with_capacity(r.landed.len());
    for x in &r.landed {
        out.push(crate::sync::projected(hub, project, viewer, *x).await?);
    }
    r.landed = out;
    if let Some(onto) = r.onto {
        r.onto = Some(crate::sync::projected(hub, project, viewer, onto).await?);
    }
    if let Some(base) = r.base {
        r.base = Some(crate::sync::projected(hub, project, viewer, base).await?);
    }
    let view = project.view(viewer);
    let can_see = |p: &str| view.read(p) && view.within_narrowing(p);
    if (!viewer.admin || view.is_narrowed())
        && (r.paths.iter().any(|p| !can_see(p)) || r.conflicts.iter().any(|c| !can_see(&c.path)))
    {
        r.paths.clear();
        r.conflicts.clear();
        r.landed_since.clear();
        r.message = Some(merge::HIDDEN_CONFLICT.to_string());
    }
    if view.is_narrowed() && r.state == LandState::Rejected {
        if let Some(msg) = &r.message {
            let mut rest = msg.as_str();
            let mut outside = false;
            while let Some(i) = rest.find('\'') {
                rest = &rest[i + 1..];
                let Some(j) = rest.find('\'') else { break };
                let quoted = &rest[..j];
                rest = &rest[j + 1..];
                if (quoted.contains('/') || quoted.starts_with('.')) && !view.within_narrowing(quoted) {
                    outside = true;
                    break;
                }
            }
            if outside {
                r.message = Some(crate::sync::NARROWED_MOVE.to_string());
            }
        }
    }
    if !r.landed_since.is_empty() {
        let mut since = Vec::with_capacity(r.landed_since.len());
        for x in &r.landed_since {
            let Some(px) = visible_change(hub, project, viewer, *x).await? else { continue };
            if !since.contains(&px) {
                since.push(px);
            }
        }
        r.landed_since = since;
    }
    Ok(r)
}

/// Project a visible change and exclude steps collapsed into the parent.
/// The caller is responsible for excluding withheld snapshots.
pub(crate) async fn visible_change(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    real: ObjectId,
) -> Result<Option<ObjectId>> {
    let projected = crate::sync::projected(hub, project, viewer, real).await?;
    if viewer.admin && viewer.only.is_none() {
        return Ok(Some(projected));
    }
    let (p, v) = (project.clone(), viewer.clone());
    let parent = crate::sync::blocking(hub, project.id, move |src| {
        let s = src.snapshot(&real)?;
        let Some(&parent) = s.parents.first() else { return Ok(None) };
        let view = p.view(&v);
        let step = edits::edit_set(src, s.tree, src.snapshot(&parent)?.tree)?;
        Ok(step.iter().any(|c| view.read(&c.path) && view.within_narrowing(&c.path)).then_some(parent))
    })
    .await?;
    let Some(parent) = parent else { return Ok(None) };
    let previous = crate::sync::projected(hub, project, viewer, parent).await?;
    Ok((previous != projected).then_some(projected))
}

/// The outcome of `ticket` as stored (real snapshots: [`seen`]), if it is `person`'s.
pub async fn read(hub: &Hub, project: i64, person: i64, ticket: &str) -> Result<Option<(String, LandResult)>> {
    read_result(hub, project, person, ticket, false).await
}

/// The same real result as a live ticket event, before projection for this subscriber.
pub(crate) async fn read_event(hub: &Hub, project: i64, person: i64, ticket: &str) -> Result<Option<(String, LandResult)>> {
    read_result(hub, project, person, ticket, true).await
}

#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
struct EventFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_change_id: Option<veil_core::ChangeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_onto: Option<ObjectId>,
}

impl EventFields {
    fn apply(self, mut r: LandResult) -> LandResult {
        r.change_id = r.change_id.or(self.event_change_id);
        r.onto = r.onto.or(self.event_onto);
        r
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredResult<T> {
    #[serde(flatten)]
    result: T,
    #[serde(flatten)]
    event: EventFields,
}

async fn read_result(hub: &Hub, project: i64, person: i64, ticket: &str, event: bool) -> Result<Option<(String, LandResult)>> {
    let row: Option<(String, String, Option<String>, i64)> =
        sqlx::query_as("SELECT branch, state, result, merges FROM landing_queue WHERE ticket = $1 AND project_id = $2 AND person_id = $3")
            .bind(ticket)
            .bind(project)
            .bind(person)
            .fetch_optional(&hub.db)
            .await?;
    let Some((branch, state, result, merges)) = row else { return Ok(None) };
    let r = match (state.as_str(), result) {
        ("queued" | "merging", _) | (_, None) => {
            let mut q = queued(ticket);
            q.merges = merges as u32;
            q
        }
        (_, Some(r)) if event => {
            let stored: StoredResult<LandResult> = serde_json::from_str(&r).map_err(|e| Error::Other(e.into()))?;
            stored.event.apply(stored.result)
        }
        (_, Some(r)) => serde_json::from_str(&r).map_err(|e| Error::Other(e.into()))?,
    };
    Ok(Some((branch, r)))
}

/// A ticket's answer while it waits.
pub fn queued(ticket: &str) -> LandResult {
    LandResult {
        ticket: ticket.to_string(),
        state: LandState::Queued,
        change_id: None,
        landed: Vec::new(),
        message: None,
        paths: Vec::new(),
        onto: None,
        base: None,
        conflicts: Vec::new(),
        landed_since: Vec::new(),
        merges: 0,
        warnings: Vec::new(),
        deleted_branch: None,
    }
}

struct WaitGuard<'a> {
    counts: &'a Mutex<HashMap<i64, usize>>,
    id: i64,
}

impl<'a> WaitGuard<'a> {
    fn acquire(counts: &'a Mutex<HashMap<i64, usize>>, id: i64, limit: usize) -> Option<Self> {
        let mut by_id = counts.lock().unwrap();
        let n = by_id.entry(id).or_default();
        if *n >= limit {
            return None;
        }
        *n += 1;
        Some(Self { counts, id })
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        let mut by_id = self.counts.lock().unwrap();
        let n = by_id.get_mut(&self.id).expect("registered waiter");
        *n -= 1;
        if *n == 0 {
            by_id.remove(&self.id);
        }
    }
}

/// Wait for `w`'s outcome until `deadline`: from the service here as soon as it commits; else from the branch's poller here, which reads the rows of the branch finished since it last looked, in one statement (every 250 ms while another server runs the branch's service, every 5 s as a fallback while this one does): its cost follows the landings, never the number of waiters (BUG-1108). Gives the request's bulkhead places back before waiting (BUG-1635), so the waiters here are bounded by [`MAX_WAITING`] instead: past it, the answer is the row as it is now (`queued` and its ticket, for `vl land --status`), without a wait.
pub async fn wait(hub: &Arc<Hub>, project: i64, person: i64, branch: &str, mut w: Waiter, deadline: tokio::time::Instant) -> Result<LandResult> {
    let person_slot = WaitGuard::acquire(&hub.landing.waiting_by_person, person, MAX_WAITING_PER_PERSON);
    let project_slot = WaitGuard::acquire(&hub.landing.waiting_by_project, project, MAX_WAITING_PER_PROJECT);
    if person_slot.is_none()
        || project_slot.is_none()
        || hub.landing.waiters_count.load(std::sync::atomic::Ordering::Relaxed) > MAX_WAITING
    {
        let out = match read(hub, project, person, &w.ticket).await? {
            Some((_, r)) => r,
            None => queued(&w.ticket),
        };
        return Ok(out);
    }
    crate::limits::leave_gates();
    if let Some(e) = hub.landing.waiters.lock().unwrap().get_mut(&w.ticket) {
        e.1 = Some((project, branch.to_string()));
    }
    if let Some((_, r)) = read(hub, project, person, &w.ticket).await? {
        if r.state != LandState::Queued {
            return Ok(r);
        }
    }
    poll(hub, project, branch);
    let out = match tokio::time::timeout_at(deadline, &mut w.rx).await {
        Ok(Ok(r)) => r,
        _ => match read(hub, project, person, &w.ticket).await? {
            Some((_, r)) => r,
            None => queued(&w.ticket),
        },
    };
    Ok(out)
}

fn poll(hub: &Arc<Hub>, project: i64, branch: &str) {
    let key = (project, branch.to_string());
    if !hub.landing.pollers.lock().unwrap().insert(key.clone()) {
        return;
    }
    let hub = hub.clone();
    tokio::spawn(async move {
        let mut tips_rx = hub.caches.subscribe_tips();
        let mut read_at = Instant::now();
        let mut taken = hub.landing.taken.load(std::sync::atomic::Ordering::SeqCst);
        loop {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            loop {
                match tokio::time::timeout_at(deadline, tips_rx.recv()).await {
                    Ok(Ok(p)) if p == key.0 => break,
                    Ok(Ok(_)) => continue,
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => break,
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                        tokio::time::sleep_until(deadline).await;
                        break;
                    }
                    Err(_) => break,
                }
            }
            let local = hub.landing.running.lock().unwrap().contains_key(&key);
            let took = hub.landing.taken.load(std::sync::atomic::Ordering::SeqCst);
            if local && read_at.elapsed() < Duration::from_secs(5) && took == taken {
                continue;
            }
            taken = took;
            read_at = Instant::now();
            let waiting: Vec<String> = {
                let w = hub.landing.waiters.lock().unwrap();
                let waiting: Vec<String> =
                    w.iter().filter(|(_, (_, at))| at.as_ref() == Some(&key)).map(|(t, _)| t.clone()).collect();
                if waiting.is_empty() {
                    hub.landing.pollers.lock().unwrap().remove(&key);
                    return;
                }
                waiting
            };
            hub.landing.stats.polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let rows: std::result::Result<Vec<(String, String)>, _> = sqlx::query_as(
                "SELECT ticket, result FROM landing_queue WHERE project_id = $1 AND branch = $2 AND ticket = ANY($3) \
                 AND result IS NOT NULL AND state NOT IN ('queued', 'merging')",
            )
            .bind(key.0)
            .bind(&key.1)
            .bind(&waiting)
            .fetch_all(&hub.db)
            .await;
            match rows {
                Ok(rows) => {
                    hub.landing.resolve(rows.into_iter().filter_map(|(t, r)| Some((t, serde_json::from_str(&r).ok()?))))
                }
                Err(e) => eprintln!("veil-server: reading landing outcomes: {e:?}"),
            }
            if !local {
                ensure(&hub, key.0, &key.1);
            }
        }
    });
}

#[doc(hidden)]
pub use service::build_both_ways;

/// Unregister a waiter whose submit failed.
pub fn abandon(_hub: &Hub, w: Waiter) {
    drop(w);
}

/// `POST …/land`: build and check the change as a push (an uploaded `snapshot`) or an API commit (`edits` on `base`) is, queue it in the same commit, and answer with its ticket: at once with `wait: false`, else once it is decided (up to [`WAIT`]). `Err`: the branch's queue is full for this submitter, who is told when to come back (`limits::pressure`).
pub async fn submit(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    caller: &crate::auth::Caller,
    who: Submitter,
    req: veil_core::hub::land::LandRequest,
) -> Result<std::result::Result<LandResult, crate::limits::pressure::Refused>> {
    use veil_core::hub::{
        changes::ChangeRequest,
        wire::{BranchUpdate, PushRequest},
    };
    veil_core::commands::validate_tag_name(&req.onto).map_err(|_| Error::bad_request(format!("invalid branch name {:?}", req.onto)))?;
    if !project.participant(viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    if let Some(b) = &req.delete_branch {
        veil_core::commands::validate_tag_name(b).map_err(|_| Error::bad_request(format!("invalid branch name {b:?}")))?;
        if req.snapshot.is_none() {
            return Err(Error::bad_request("`delete_branch` goes with an uploaded `snapshot`: the branch it was pushed to"));
        }
        if *b == req.onto {
            return Err(Error::bad_request("`delete_branch` names the branch landed from, not the one landed on"));
        }
    }
    if !req.packs.is_empty() && !req.receipts.is_empty() {
        return Err(Error::bad_request("a landing names either `packs` or `receipts`, not both"));
    }
    if let Some(refused) = crate::limits::pressure::admit(hub, project.id, &req.onto, &who).await? {
        return Ok(Err(refused));
    }
    match (req.snapshot, req.base) {
        (Some(snapshot), None) if req.edits.is_empty() && req.change_id.is_none() && req.description.is_empty() => {
            let onto = req.onto.clone();
            let push = PushRequest {
                updates: vec![BranchUpdate {
                    branch: req.onto.clone(),
                    expected: None,
                    new: Some(snapshot),
                }],
                force: false,
                receipts: req.receipts,
                packs: req.packs,
                ..Default::default()
            };
            let (pushed, mut landings) = match crate::sync::push_with(hub, project, viewer, &who, push, true, req.wait).await {
                Ok(v) => v,
                Err(e) => {
                    if matches!(&e, Error::Api { status, .. } if *status == axum::http::StatusCode::TOO_MANY_REQUESTS) {
                        ensure(hub, project.id, &onto);
                    }
                    return Err(e);
                }
            };
            match landings.pop() {
                Some(mut l) => {
                    if let (Some(b), LandState::Landed) = (&req.delete_branch, l.state) {
                        match crate::branches::delete_merged_into(hub, project, viewer, b, snapshot, &onto, who.person.id).await {
                            Ok(None) => l.deleted_branch = Some(b.clone()),
                            Ok(Some(why)) => l.warnings.push(why),
                            Err(e) => {
                                eprintln!("veil-server: deleting a branch landed onto in project {}: {e:?}", project.id);
                                l.warnings.push(crate::branches::not_deleted(b, &onto));
                            }
                        }
                    }
                    Ok(Ok(l))
                }
                None => Err(Error::bad_request(
                    pushed.results.into_iter().find_map(|r| r.message).unwrap_or_else(|| "nothing to land".into()),
                )),
            }
        }
        (None, base) if base.is_some() || !req.edits.is_empty() => {
            if !req.packs.is_empty() {
                return Err(Error::bad_request("`packs` goes with an uploaded `snapshot`, not `edits`"));
            }
            let base = base.unwrap_or(ObjectId([0; 32]));
            let q = Queued {
                ticket: ticket(),
                branch: req.onto.clone(),
                stack: Vec::new(),
                lineage: 0,
                skipped: Default::default(),
            };
            let w = hub.landing.register(hub, &q.ticket);
            let receipts = req.receipts.clone();
            let change = ChangeRequest {
                base,
                change_id: req.change_id,
                description: req.description,
                edits: req.edits,
                onto: None,
                receipts: req.receipts,
            };
            let r = crate::changes::create_with(hub, project, viewer, caller, change, Some((who.clone(), q.clone()))).await;
            crate::sync::settle_uploads(hub, project.id, who.person.id, &receipts, &r).await;
            let made = match r {
                Ok(m) => m,
                Err(e) => {
                    if matches!(&e, Error::Api { status, .. } if *status == axum::http::StatusCode::TOO_MANY_REQUESTS) {
                        ensure(hub, project.id, &q.branch);
                    }
                    abandon(hub, w);
                    return Err(e);
                }
            };
            ensure(hub, project.id, &q.branch);
            let mut r = match req.wait {
                true => wait(hub, project.id, who.person.id, &q.branch, w, tokio::time::Instant::now() + WAIT).await?,
                false => {
                    abandon(hub, w);
                    queued(&q.ticket)
                }
            };
            r.change_id = Some(made.change_id);
            let skipped = q.skipped.lock().unwrap().clone();
            r.warnings.extend(skipped_warnings(hub, project.id, &q.branch, &skipped, None).await?);
            Ok(Ok(seen(hub, project, viewer, r).await?))
        }
        _ => Err(Error::bad_request("a landing names either an uploaded `snapshot`, or `edits` on a `base`")),
    }
}

/// The answer to a landing with nothing in it to land: every change is on the branch already, or one its submitter does not see whole (left for someone who does).
pub const NOTHING_TO_LAND: &str =
    "nothing to land: every change here is on the branch already, or holds edits you cannot see (whoever sees all of it can land it)";

/// Most snapshots one submit reads, of its submitted line and of its walk down the branch (`Ancestry`), when neither `landings` nor the derived graph answers; past it the submit is answered `warming` (changes hidden from the submitter count toward nothing they are told, BUG-1313).
pub const WALK_BUDGET: usize = 4_096;
const FRONTIER_LIMIT: usize = 64;

#[derive(Clone, Copy, PartialEq)]
enum Landed {
    No,
    /// With the same edits: skipped.
    Same,
    /// A revision with other edits: refused.
    Other,
    /// More than [`MAX_REVISIONS`] revisions of it to look through: refused.
    Many,
}

/// Most snapshots the server already held that one move of a branch may bring for their changes to be written to `landed_changes` at the move (`reached`); a move that reaches more leaves the branch's `changes_recorded` false (BUG-1524).
pub const REACH_BUDGET: usize = 256;

/// Most revisions of one change by one author the derived graph is asked about, on a branch whose changes are not all recorded (`Ancestry::revision_on_branch`).
pub const MAX_REVISIONS: usize = 256;

/// The changes a move of `branch` brings with snapshots the server already held (BUG-1524: a fast-forward to another branch's snapshots, a merge of another line), as [`record_changes`] takes them: `(change ids, authors, snapshots)`, with the branch's lineage they were read under. `starts` are the held snapshots the move reaches first (the new tip, or the held parents of the new snapshots); `stop` is the tip it moves from. Each snapshot below them is brought until one the branch's rows say is on it already (`landed_changes.landed`, in its lineage), `stop`, or the root.
pub(crate) async fn reached(
    hub: &Arc<Hub>,
    project: i64,
    branch: &str,
    starts: Vec<ObjectId>,
    stop: Option<ObjectId>,
) -> Result<Option<(i64, (Vec<String>, Vec<i64>, Vec<String>))>> {
    let row: Option<(i64, bool)> = sqlx::query_as("SELECT lineage, changes_recorded FROM branches WHERE project_id = $1 AND name = $2")
        .bind(project)
        .bind(branch)
        .fetch_optional(&hub.db)
        .await?;
    let Some((lineage, true)) = row else { return Ok(None) };
    let root = crate::sync::root_snapshot_id();
    let ends = move |y: &ObjectId| *y == root || Some(*y) == stop;
    let from = starts.clone();
    let read: HashMap<ObjectId, (String, Vec<ObjectId>)> = crate::sync::blocking(hub, project, move |src| {
        let mut out = HashMap::new();
        let mut seen: std::collections::HashSet<ObjectId> = from.iter().copied().collect();
        let mut todo: std::collections::VecDeque<ObjectId> = from.into();
        while let Some(y) = todo.pop_front() {
            if ends(&y) {
                continue;
            }
            if out.len() == REACH_BUDGET {
                break;
            }
            let s = src.snapshot(&y)?;
            todo.extend(s.parents.iter().filter(|p| seen.insert(**p)).copied());
            out.insert(y, (s.change_id.to_string(), s.parents.clone()));
        }
        Ok(out)
    })
    .await?;
    let ids: Vec<String> = read.keys().map(ObjectId::hex).collect();
    let cids: Vec<String> = read.values().map(|(c, _)| c.clone()).collect();
    let on: Vec<String> = sqlx::query_scalar(
        "SELECT landed FROM landed_changes WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND change_id = ANY($4) AND landed = ANY($5)",
    )
    .bind(project)
    .bind(branch)
    .bind(lineage)
    .bind(&cids)
    .bind(&ids)
    .fetch_all(&hub.db)
    .await?;
    let on: std::collections::HashSet<ObjectId> = on.iter().filter_map(|l| ObjectId::from_hex(l).ok()).collect();
    let mut brought: Vec<ObjectId> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut todo = starts;
    while let Some(y) = todo.pop() {
        if ends(&y) || on.contains(&y) || !seen.insert(y) {
            continue;
        }
        let Some((_, parents)) = read.get(&y) else { return Ok(None) };
        brought.push(y);
        todo.extend(parents.iter().copied());
    }
    let ids: Vec<String> = brought.iter().map(ObjectId::hex).collect();
    let authors: Vec<(String, i64)> = sqlx::query_as("SELECT id, author FROM snapshots WHERE project_id = $1 AND id = ANY($2) AND author <> 0")
        .bind(project)
        .bind(&ids)
        .fetch_all(&hub.db)
        .await?;
    let authors: HashMap<String, i64> = authors.into_iter().collect();
    let none = HashMap::new();
    let (mut cs, mut aus, mut ls) = (Vec::new(), Vec::new(), Vec::new());
    for y in brought {
        let a = match authors.get(&y.hex()) {
            Some(a) => Some(*a),
            None => snapshot_author(hub, project, y, &none).await?,
        };
        if let Some(a) = a {
            cs.push(read[&y].0.clone());
            aus.push(a);
            ls.push(y.hex());
        }
    }
    Ok(Some((lineage, (cs, aus, ls))))
}

/// A stack, and the branch's lineage it was judged under (`branch`: false when there is no such branch: the service answers so).
pub struct Judged {
    pub stack: Vec<Entry>,
    pub lineage: i64,
    pub branch: bool,
    /// Changes of the line landed already with the same edits, left out (real ids): the answer names them, never silent.
    pub skipped: Vec<ObjectId>,
}

const NEAR_WALK: usize = 256;

struct Link {
    id: ObjectId,
    /// It is theirs to land (seen whole, not landed already).
    lands: bool,
    /// Whether it is on the branch was not decided while the line was read (the derived graph is behind the tip).
    unknown: bool,
}

#[derive(Clone, Copy)]
enum Class {
    /// Every edit at a path they cannot read: not in their history.
    Hidden,
    /// Seen whole: theirs to land.
    Whole,
    /// Seen in part: left for whoever sees it whole.
    Part,
}

/// The stack a landing of `new` (real) on `branch` lands (§4.6), whichever route submits it (a push, `vl land`, edits on a base): the changes between the branch and `new` **that the submitter sees whole**, oldest first (`docs/HUB.md` §13.19). `new`'s first-parent line is read change by change as the submitter sees it:
pub async fn stack(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    branch: &str,
    new: ObjectId,
    fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>,
    staged: Option<Arc<crate::sync::Staged>>,
) -> Result<std::result::Result<Judged, String>> {
    stack_for_embargo(hub, project, viewer, branch, new, fresh, staged, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn stack_for_embargo(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    branch: &str,
    new: ObjectId,
    fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>,
    staged: Option<Arc<crate::sync::Staged>>,
    releasing_embargo: Option<&str>,
) -> Result<std::result::Result<Judged, String>> {
    let root = crate::sync::root_snapshot_id();
    let pid = project.id;
    let active_eids = crate::embargo::active_embargoes_of(hub, pid, &[new], fresh, staged.clone()).await?;
    for eid in active_eids {
        if releasing_embargo != Some(eid.as_str())
            && veil_core::embargo::embargo_id_of_branch(branch) != Some(eid.as_str())
        {
            return Ok(Err(format!(
                "cannot land work built on unreleased embargo {eid} onto '{branch}'"
            )));
        }
    }
    let max = veil_core::hub::land::MAX_LAND_STACK;
    let row: Option<(String, i64, bool)> = sqlx::query_as(
        "SELECT target, lineage, changes_recorded FROM branches WHERE project_id = $1 AND name = $2 AND hidden_for_embargo IS NULL",
    )
    .bind(pid)
    .bind(branch)
    .fetch_optional(&hub.db)
    .await?;
    let Some((tip, lineage, recorded)) = row else { return Ok(Ok(Judged { stack: Vec::new(), lineage: 0, branch: false, skipped: Vec::new() })) };
    let tip = ObjectId::from_hex(&tip).map_err(|e| Error::Other(e.into()))?;
    let mut anc = Ancestry::new_staged(hub.clone(), pid, branch, tip, lineage, staged);
    anc.recorded = recorded;
    let too_many = || Ok(Err(format!("more than {max} changes between the branch's tip and this one: land them in parts, or have an admin push with --force")));
    let key = (!viewer.admin).then(|| project.view(viewer).key());
    let mut line: Vec<Link> = Vec::new();
    let mut skipped: Vec<ObjectId> = Vec::new();
    let (mut seen, mut hidden, mut kept) = (0usize, 0usize, 0usize);
    let mut reached_tip = false;
    let mut floor = root;
    let mut x = new;
    loop {
        if x == tip {
            reached_tip = true;
            floor = x;
            break;
        }
        if x == root {
            break;
        }
        let held = !fresh.contains_key(&x);
        let parents = match fresh.get(&x) {
            Some((p, _)) => p.clone(),
            None => {
                let y = x;
                crate::sync::blocking(hub, pid, move |src| Ok(src.snapshot(&y)?.parents.clone())).await?
            }
        };
        let mut unknown = false;
        let mut class = None;
        if held {
            match anc.near(x).await? {
                Some(true) => {
                    floor = x;
                    break;
                }
                Some(false) => {}
                None => unknown = true,
            }
            if let Some(k) = &key {
                match anc.below_hidden(project, viewer, k, x).await? {
                    Some(v) if v != x => {
                        x = v;
                        continue;
                    }
                    Some(_) => {}
                    None => {
                        let c = classify(hub, project, viewer, x, parents[0]).await?;
                        match c {
                            Err(why) => return Ok(Err(why)),
                            Ok(Class::Hidden) => {
                                hidden += 1;
                                if hidden > WALK_BUDGET {
                                    let h = hub.clone();
                                    tokio::spawn(async move {
                                        let _ = crate::derive::ensure(&h, pid, new).await;
                                    });
                                    return Err(crate::query::graph::warming());
                                }
                                x = parents[0];
                                continue;
                            }
                            Ok(c) => class = Some(c),
                        }
                    }
                }
            }
        }
        seen += 1;
        if seen > WALK_BUDGET {
            return Err(crate::query::graph::warming());
        }
        let mut ends = None;
        if parents.len() > 1 && !anc.has(parents[0]).await? {
            for p in &parents[1..] {
                if anc.has(*p).await? {
                    ends = Some(*p);
                    break;
                }
            }
        }
        let whole = !held
            || viewer.admin
            || {
                let c = match (class, ends) {
                    (Some(c), None) => c,
                    _ => match classify(hub, project, viewer, x, ends.unwrap_or(parents[0])).await? {
                        Ok(c) => c,
                        Err(why) => return Ok(Err(why)),
                    },
                };
                matches!(c, Class::Whole)
            };
        let landed = whole
            && match anc.landed(x, held, fresh).await? {
                Landed::No => false,
                Landed::Same => {
                    skipped.push(x);
                    true
                }
                Landed::Other => {
                    return Ok(Err(format!(
                        "this change already landed on '{branch}' with other edits: make a new change for the further edits"
                    )))
                }
                Landed::Many => {
                    return Ok(Err(format!(
                        "this change has more than {MAX_REVISIONS} revisions on the server, too many to tell whether one of them landed on '{branch}' already: make a new change for these edits"
                    )))
                }
            };
        let lands = whole && !landed;
        if lands {
            kept += 1;
            if kept > max && !line.iter().any(|l| l.unknown) && !unknown {
                return too_many();
            }
        }
        line.push(Link { id: x, lands, unknown });
        if let Some(p) = ends {
            floor = p;
            break;
        }
        x = parents[0];
    }
    if !reached_tip {
        for i in 0..line.len() {
            if line[i].unknown && anc.has(line[i].id).await? {
                floor = line[i].id;
                line.truncate(i);
                break;
            }
        }
    }
    let lands: Vec<ObjectId> = line.iter().filter(|l| l.lands).map(|l| l.id).collect();
    if lands.len() > max {
        return too_many();
    }
    let mut stack = Vec::with_capacity(lands.len());
    let mut base = floor;
    for id in lands.into_iter().rev() {
        stack.push(Entry::plain(id, base));
        base = id;
    }
    Ok(Ok(Judged { stack, lineage, branch: true, skipped }))
}

/// The one rule of every tip an agent session sets (`sync::agent_tip`), for a landing stack `judged` up to real `to` on `branch` (BUG-1636): judged from the stack's base (the parent of its first change, which the service diffs against to apply the stack on the tip) to `to`, before the landing is queued. With `per_branch` (a push to a protected branch), a narrowing refusal comes back as `Ok(Some(NARROWED_MOVE))` for the branch's `BranchResult`; on `POST …/land` (`per_branch == false`), every refusal is `403 agent_session`, matching `sync::agent_tip_of_in` and `changes`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn agent_stack(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    branch: &str,
    judged: &Judged,
    to: ObjectId,
    per_branch: bool,
    staged: Option<Arc<crate::sync::Staged>>,
) -> Result<Option<&'static str>> {
    if !viewer.agent {
        return Ok(None);
    }
    let default = branch == project.default_branch;
    let (p, v, j_branch, entries) = (project.clone(), viewer.clone(), judged.branch, judged.stack.clone());
    let refused = crate::sync::blocking_staged(hub, project.id, staged, move |src| {
        let base = if !j_branch && default {
            None
        } else if let Some(e) = entries.first() {
            let s = src.snapshot(&e.id)?;
            Some(e.comparison_parent(&s).unwrap_or_else(crate::sync::root_snapshot_id))
        } else {
            return Ok(None);
        };
        let view = p.view(&v);
        if let Some(r) = crate::sync::agent_tip(src, &view, default, base, to)? {
            return Ok(Some(r));
        }
        for e in &entries {
            let s = src.snapshot(&e.id)?;
            let against = e.comparison_parent(&s).unwrap_or_else(crate::sync::root_snapshot_id);
            if let Some(r) = crate::sync::agent_tip(src, &view, default, Some(against), e.id)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    })
    .await?;
    match refused {
        Some(crate::sync::AgentTip::Narrowed) if per_branch => Ok(Some(crate::sync::NARROWED_MOVE)),
        Some(crate::sync::AgentTip::Narrowed) => Err(crate::sync::agent_refusal(crate::sync::NARROWED_MOVE)),
        Some(crate::sync::AgentTip::Access) => Err(crate::sync::agent_refusal(crate::sync::AGENT_ACCESS_MOVE)),
        Some(crate::sync::AgentTip::DefaultBranch) => Err(crate::sync::agent_refusal(crate::sync::AGENT_DEFAULT_BRANCH)),
        None => Ok(None),
    }
}

async fn classify(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    x: ObjectId,
    against: ObjectId,
) -> Result<std::result::Result<Class, String>> {
    let memo = {
        let mut h = blake3::Hasher::new_derive_key("veil-server 2026-11-13 landing classify");
        h.update(&project.id.to_le_bytes());
        let vk = project.view(viewer).key();
        h.update(&(vk.len() as u64).to_le_bytes());
        h.update(vk.as_bytes());
        h.update(&x.0);
        h.update(&against.0);
        ObjectId(*h.finalize().as_bytes())
    };
    if let Some(c) = hub.landing.classes.get(&memo) {
        return Ok(c.ok_or_else(|| UNRESOLVED.to_string()));
    }
    hub.landing.stats.classified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let r = classify_read(hub, project, viewer, x, against).await?;
    hub.landing.classes.insert_scoped(memo, project.id, r.as_ref().ok().copied(), 1);
    Ok(r)
}

const UNRESOLVED: &str = "a change with unresolved conflicts never lands: resolve them first";

async fn classify_read(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    x: ObjectId,
    against: ObjectId,
) -> Result<std::result::Result<Class, String>> {
    let (p, v) = (project.clone(), viewer.clone());
    crate::sync::blocking(hub, project.id, move |src| {
        let view = p.view(&v);
        let s = src.snapshot(&x)?;
        if s.conflicts.iter().any(|c| view.read(c)) {
            return Ok(Err(UNRESOLVED.to_string()));
        }
        let own = edits::edit_set(src, s.tree, src.snapshot(&against)?.tree)?;
        let readable = own.iter().filter(|c| view.read(&c.path)).count();
        Ok(Ok(if s.parents.len() == 1 && !own.is_empty() && readable == 0 {
            Class::Hidden
        } else if readable == own.len() {
            Class::Whole
        } else {
            Class::Part
        }))
    })
    .await
}

/// Is a real snapshot on a branch at `tip` (its real ancestry, in its current `lineage`)? Cheapest first, for one submit ([`stack`]): the tip; a snapshot `landings` says is on it (one the service landed, or moved the branch from); the derived commit graph when it holds the tip; else one walk down from the tip, shared by every question of the submit, at most [`WALK_BUDGET`] snapshots, whose frontier the graph then answers for, else `warming` (BUG-1302).
pub(crate) struct Ancestry {
    hub: Arc<Hub>,
    project: i64,
    branch: String,
    tip: ObjectId,
    lineage: i64,
    known: HashMap<ObjectId, bool>,
    /// Does the derived graph hold the tip (asked once)?
    graph: Option<bool>,
    walk: Option<Walk>,
    staged: Option<Arc<crate::sync::Staged>>,
    /// `branches.changes_recorded`: every change on the branch has its `landed_changes` row (BUG-1524); else [`Ancestry::landed`] also asks the derived graph.
    recorded: bool,
    /// The derived graph's walks down from the tip (or the frontier), shared by every question of the submit (BUG-2221).
    walks: Vec<crate::derive::graph::Descent>,
    /// While the derived graph does not hold the tip: the snapshots below it that it does not hold yet, and the ones it holds where they end (`Ancestry::top`; `Some(None)`: more than `NEAR_WALK`).
    top: Option<Option<(std::collections::HashSet<ObjectId>, Vec<ObjectId>)>>,
}

struct TooMany;

struct Walk {
    seen: std::collections::HashSet<ObjectId>,
    todo: std::collections::VecDeque<ObjectId>,
    read: usize,
    done: bool,
    /// The change of each snapshot read.
    changes: Vec<(ObjectId, veil_core::ChangeId)>,
}

impl Ancestry {
    pub(crate) fn new_staged(
        hub: Arc<Hub>,
        project: i64,
        branch: &str,
        tip: ObjectId,
        lineage: i64,
        staged: Option<Arc<crate::sync::Staged>>,
    ) -> Ancestry {
        Ancestry {
            hub,
            project,
            branch: branch.to_string(),
            tip,
            lineage,
            known: HashMap::new(),
            graph: None,
            walk: None,
            staged,
            recorded: true,
            walks: Vec::new(),
            top: None,
        }
    }

    async fn recorded(&self, x: ObjectId) -> Result<bool> {
        let n: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM landings WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND landed = $4 LIMIT 1")
                .bind(self.project)
                .bind(&self.branch)
                .bind(self.lineage)
                .bind(x.hex())
                .fetch_optional(&self.hub.db)
                .await?;
        Ok(n.is_some())
    }

    async fn graph(&mut self) -> Result<bool> {
        if self.graph.is_none() {
            let tip = self.tip;
            self.graph = Some(crate::derive::read(&self.hub, self.project, move |g| Ok(g.row(&tip)?.is_some())).await?);
        }
        Ok(self.graph == Some(true))
    }

    async fn near(&mut self, x: ObjectId) -> Result<Option<bool>> {
        if x == self.tip || x == crate::sync::root_snapshot_id() {
            return Ok(Some(true));
        }
        if let Some(v) = self.known.get(&x) {
            return Ok(Some(*v));
        }
        if self.recorded(x).await? {
            self.known.insert(x, true);
            return Ok(Some(true));
        }
        self.hub.landing.stats.walks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tip = self.tip;
        if self.graph().await? {
            let mut walks = std::mem::take(&mut self.walks);
            let (v, walks) = crate::derive::read(&self.hub, self.project, move |g| {
                let v = g.row(&x)?.is_some() && g.is_below(&mut walks, x, &[tip])?;
                Ok((v, walks))
            })
            .await?;
            self.walks = walks;
            self.known.insert(x, v);
            return Ok(Some(v));
        }
        if let Some((above, base)) = self.top().await? {
            let v = above.contains(&x) || {
                let base = base.clone();
                let mut walks = std::mem::take(&mut self.walks);
                let (v, walks) = crate::derive::read(&self.hub, self.project, move |g| {
                    let v = g.row(&x)?.is_some() && g.is_below(&mut walks, x, &base)?;
                    Ok((v, walks))
                })
                .await?;
                self.walks = walks;
                v
            };
            self.known.insert(x, v);
            return Ok(Some(v));
        }
        let (found, done) = self.walk_until(x, NEAR_WALK).await?;
        if found || done {
            self.known.insert(x, found);
            return Ok(Some(found));
        }
        Ok(None)
    }

    async fn top(&mut self) -> Result<Option<&(std::collections::HashSet<ObjectId>, Vec<ObjectId>)>> {
        if self.top.is_none() {
            let tip = self.tip;
            let top = crate::derive::read(&self.hub, self.project, move |g| {
                let (mut above, mut base) = (std::collections::HashSet::new(), Vec::new());
                let mut seen = std::collections::HashSet::from([tip]);
                let mut todo = vec![tip];
                while let Some(y) = todo.pop() {
                    if g.row(&y)?.is_some() {
                        base.push(y);
                        continue;
                    }
                    if above.len() == NEAR_WALK {
                        return Ok(None);
                    }
                    above.insert(y);
                    for p in g.cx.src.snapshot(&y)?.parents.iter() {
                        if seen.insert(*p) {
                            todo.push(*p);
                        }
                    }
                }
                Ok(Some((above, base)))
            })
            .await?;
            self.top = Some(top);
        }
        Ok(self.top.as_ref().and_then(|t| t.as_ref()))
    }

    /// Is `x` the tip or below it?
    pub(crate) async fn has(&mut self, x: ObjectId) -> Result<bool> {
        if let Some(v) = self.near(x).await? {
            return Ok(v);
        }
        let v = self.walk_to(x).await?;
        self.known.insert(x, v);
        Ok(v)
    }

    async fn landed(&mut self, x: ObjectId, held: bool, fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>) -> Result<Landed> {
        let n: Option<i32> = if !held {
            None
        } else {
            sqlx::query_scalar(
                "SELECT 1 FROM landings l WHERE l.project_id = $1 AND l.branch = $2 AND l.lineage = $3 AND l.submitted = $4 \
                 AND NOT EXISTS (SELECT 1 FROM bisect_reverts br WHERE br.project_id = l.project_id AND br.branch = l.branch AND br.lineage = l.lineage AND br.culprit = l.landed AND br.state = 'reverted') \
                 LIMIT 1",
            )
            .bind(self.project)
            .bind(&self.branch)
            .bind(self.lineage)
            .bind(x.hex())
            .fetch_optional(&self.hub.db)
            .await?
        };
        if n.is_some() {
            return Ok(Landed::Same);
        }
        let Some(author) = snapshot_author(&self.hub, self.project, x, fresh).await? else { return Ok(Landed::No) };
        let change = crate::sync::blocking_staged(&self.hub, self.project, self.staged.clone(), move |src| Ok(src.snapshot(&x)?.change_id)).await?;
        let cid = change.to_string();
        let row: Option<String> = sqlx::query_scalar(
            "SELECT lc.landed FROM landed_changes lc \
             WHERE lc.project_id = $1 AND lc.branch = $2 AND lc.lineage = $3 AND lc.change_id = $4 AND lc.author = $5 \
             AND NOT EXISTS (SELECT 1 FROM bisect_reverts br WHERE br.project_id = lc.project_id AND br.branch = lc.branch AND br.lineage = lc.lineage AND br.culprit = lc.landed AND br.state = 'reverted')",
        )
        .bind(self.project)
        .bind(&self.branch)
        .bind(self.lineage)
        .bind(&cid)
        .bind(author)
        .fetch_optional(&self.hub.db)
        .await?;
        let r = match row.and_then(|r| ObjectId::from_hex(&r).ok()) {
            Some(r) => r,
            None if self.recorded => return Ok(Landed::No),
            None => match self.revision_on_branch(x, change, author, fresh).await? {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(Landed::No),
                Err(TooMany) => return Ok(Landed::Many),
            },
        };
        if r == x {
            return Ok(Landed::Same);
        }
        if !self.has(r).await? {
            return Ok(Landed::No);
        }
        let same = crate::sync::blocking_staged(&self.hub, self.project, self.staged.clone(), move |src| {
            let own = |id: ObjectId| -> Result<Vec<(String, Option<veil_core::TreeEntry>)>> {
                let s = src.snapshot(&id)?;
                let base = s.parents.first().copied().unwrap_or_else(crate::sync::root_snapshot_id);
                Ok(edits::edit_set(src, s.tree, src.snapshot(&base)?.tree)?.into_iter().map(|c| (c.path, c.new)).collect())
            };
            let (a, b) = (own(x)?, own(r)?);
            Ok(a.iter().all(|p| b.iter().any(|q| p.0 == q.0 && edits::same(p.1.as_ref(), q.1.as_ref()))))
        })
        .await?;
        Ok(if same { Landed::Same } else { Landed::Other })
    }

    async fn revision_on_branch(
        &mut self,
        x: ObjectId,
        change: veil_core::ChangeId,
        author: i64,
        fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>,
    ) -> Result<std::result::Result<Option<ObjectId>, TooMany>> {
        let mut revisions: Vec<ObjectId> = Vec::new();
        if self.tip == crate::sync::root_snapshot_id() {
            return Ok(Ok(None));
        }
        if !self.graph().await? {
            let (_, done) = self.walk_until(crate::sync::root_snapshot_id(), WALK_BUDGET).await?;
            if !done && !self.frontier_derived().await? {
                return Err(crate::query::graph::warming());
            }
            let read = self.walk.as_ref().map(|w| w.changes.as_slice()).unwrap_or_default();
            revisions.extend(read.iter().rev().filter(|(_, c)| *c == change).map(|(y, _)| *y));
        }
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT g.snapshot FROM graph g LEFT JOIN snapshots s ON s.project_id = g.project_id AND s.id = g.snapshot \
             WHERE g.project_id = $1 AND g.change_id = $2 AND g.snapshot <> $3 AND COALESCE(s.author, 0) IN (0, $4) \
             AND g.changed IS DISTINCT FROM $6 \
             ORDER BY g.generation, g.snapshot LIMIT $5",
        )
        .bind(self.project)
        .bind(hex::encode(change.0))
        .bind(x.hex())
        .bind(author)
        .bind(MAX_REVISIONS as i64 + 1)
        .bind(crate::derive::changes::WITHHELD)
        .fetch_all(&self.hub.db)
        .await?;
        if rows.len() > MAX_REVISIONS {
            return Ok(Err(TooMany));
        }
        for r in rows.iter().filter_map(|r| ObjectId::from_hex(r).ok()) {
            if !revisions.contains(&r) {
                revisions.push(r);
            }
        }
        for r in revisions {
            if r == x || snapshot_author(&self.hub, self.project, r, fresh).await? != Some(author) {
                continue;
            }
            let reverted: Option<i32> = sqlx::query_scalar(
                "SELECT 1 FROM bisect_reverts WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND culprit = $4 AND state = 'reverted' LIMIT 1",
            )
            .bind(self.project)
            .bind(&self.branch)
            .bind(self.lineage)
            .bind(r.hex())
            .fetch_optional(&self.hub.db)
            .await?;
            if reverted.is_none() && self.has(r).await? {
                return Ok(Ok(Some(r)));
            }
        }
        Ok(Ok(None))
    }

    async fn frontier_derived(&self) -> Result<bool> {
        let frontier: Vec<ObjectId> = self.walk.as_ref().map(|w| w.todo.iter().copied().collect()).unwrap_or_default();
        if frontier.len() > FRONTIER_LIMIT {
            return Ok(false);
        }
        crate::derive::read(&self.hub, self.project, move |g| {
            for f in &frontier {
                if g.row(f)?.is_none() {
                    return Ok(false);
                }
            }
            Ok(true)
        })
        .await
    }

    async fn below_hidden(&mut self, project: &crate::perm::Project, viewer: &crate::perm::Viewer, key: &str, x: ObjectId) -> Result<Option<ObjectId>> {
        let px = crate::sync::projected(&self.hub, project, viewer, x).await?;
        let Some(v) = crate::sync::own_projection(&self.hub, project, viewer, key, &px).await? else {
            return Ok(None);
        };
        if v == x {
            return Ok(Some(x));
        }
        let below = crate::derive::read(&self.hub, self.project, move |g| {
            Ok(match (g.row(&x)?, g.row(&v)?) {
                (Some(_), Some(_)) => g.is_ancestor(v, x)?,
                _ => true,
            })
        })
        .await?;
        Ok(below.then_some(v))
    }

    async fn walk_until(&mut self, x: ObjectId, budget: usize) -> Result<(bool, bool)> {
        let root = crate::sync::root_snapshot_id();
        let w = self.walk.take().unwrap_or_else(|| Walk {
            seen: std::collections::HashSet::from([self.tip]),
            todo: std::collections::VecDeque::from([self.tip]),
            read: 0,
            done: false,
            changes: Vec::new(),
        });
        let w = crate::sync::blocking(&self.hub, self.project, move |src| {
            let mut w = w;
            while !w.seen.contains(&x) && !w.done && w.read < budget {
                let Some(y) = w.todo.pop_front() else {
                    w.done = true;
                    break;
                };
                w.read += 1;
                let s = src.snapshot(&y)?;
                w.changes.push((y, s.change_id));
                for p in &s.parents {
                    if *p != root && w.seen.insert(*p) {
                        w.todo.push_back(*p);
                    }
                }
            }
            if w.todo.is_empty() {
                w.done = true;
            }
            Ok(w)
        })
        .await?;
        let out = (w.seen.contains(&x), w.done);
        self.walk = Some(w);
        Ok(out)
    }

    async fn walk_to(&mut self, x: ObjectId) -> Result<bool> {
        let (found, done) = self.walk_until(x, WALK_BUDGET).await?;
        let frontier: Vec<ObjectId> = self.walk.as_ref().map(|w| w.todo.iter().copied().collect()).unwrap_or_default();
        if found || done {
            return Ok(found);
        }
        if frontier.len() > FRONTIER_LIMIT {
            return Err(crate::query::graph::warming());
        }
        let mut walks = std::mem::take(&mut self.walks);
        let (answer, walks) = crate::derive::read(&self.hub, self.project, move |g| {
            for f in &frontier {
                if g.row(f)?.is_none() {
                    return Ok((None, walks));
                }
            }
            if g.row(&x)?.is_none() {
                return Ok((Some(false), walks));
            }
            let v = g.is_below(&mut walks, x, &frontier)?;
            Ok((Some(v), walks))
        })
        .await?;
        self.walks = walks;
        answer.ok_or_else(crate::query::graph::warming)
    }
}

/// The branch rules (`.veilrules`) a move of the default branch to real tree `new` would change, against its tip's `tip` (BUG-1102): only an admin's move may. The accepted rules are the tip's, never a parent's.
pub fn rules_changed(src: &Source, new: &ObjectId, tip: Option<&ObjectId>) -> Result<bool> {
    let at = |t: &ObjectId| crate::sync::entry_at(src, t, rules::RULES_FILE);
    let before = match tip {
        Some(t) => at(t)?,
        None => None,
    };
    let after = at(new)?;
    Ok(!edits::same(after.as_ref(), before.as_ref()))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stop_reaches_a_late_subscriber() {
        let services = Services::default();
        services.signal_stop();
        tokio::time::timeout(Duration::from_millis(1), services.wait_stop()).await.unwrap();
    }

    #[test]
    fn wait_guards_bound_each_id_and_release_only_acquired_slots() {
        let counts = Mutex::default();
        let guard = WaitGuard::acquire(&counts, 1, 1).unwrap();
        assert!(WaitGuard::acquire(&counts, 1, 1).is_none());
        assert!(WaitGuard::acquire(&counts, 2, 1).is_some());
        assert_eq!(counts.lock().unwrap().len(), 1);
        drop(guard);
        assert!(counts.lock().unwrap().is_empty());
    }

    #[test]
    fn replay_metadata_leaves_ticket_status_unchanged() {
        let mut result = queued("ticket");
        result.state = LandState::Landed;
        let event = EventFields {
            event_change_id: Some(veil_core::ChangeId::ROOT),
            event_onto: Some(ObjectId::hash(b"tip")),
        };
        let json = serde_json::to_string(&StoredResult { result: &result, event }).unwrap();
        let status: LandResult = serde_json::from_str(&json).unwrap();
        assert_eq!((status.change_id, status.onto), (None, None));
        let stored: StoredResult<LandResult> = serde_json::from_str(&json).unwrap();
        let replay = stored.event.apply(stored.result);
        assert_eq!((replay.change_id, replay.onto), (event.event_change_id, event.event_onto));
        let legacy: StoredResult<LandResult> = serde_json::from_str(&serde_json::to_string(&result).unwrap()).unwrap();
        assert_eq!(legacy.event.apply(legacy.result).onto, None);
    }

    #[test]
    fn claimed_and_unclaimed_stacks_round_trip() {
        let patch = "a".repeat(64);
        for claim in [
            None,
            Some(ReviewClaim::Pr { id: "1".into(), revision: 2, patch: patch.clone() }),
            Some(ReviewClaim::Embargo { embargo: "private".into(), patch: patch.clone() }),
            Some(ReviewClaim::Patch { patch: patch.clone() }),
        ] {
            let mut first = Entry::plain(ObjectId::hash(b"first"), ObjectId::hash(b"base"));
            first.review = claim;
            let next = Entry::plain(ObjectId::hash(b"next"), first.id);
            let stack = [first, next];
            let json = encode_stack(&stack);
            assert!(!json.contains(&patch));
            assert_eq!(decode_stack(&json).unwrap(), stack);
        }
    }
}
