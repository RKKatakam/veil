//! One branch's landing service (`docs/design/server/phase-4-agent-scale.md`
//! §4.2): the lease, batches, the fast path, the landing check, pipelining
//! and one database commit per batch.
//!
//! ```text
//! loop:
//!   entries := the ready queue rows not in the batch being committed, in order,
//!              at most MAX_BATCH, and at most BATCH_BYTES of new objects held
//!              (the batch being committed counted too)
//!   build on the tip the batch being committed leaves (pipelined), in memory:
//!     an entry that changes .veilpolicy or .veilrules ends the batch before it, and lands alone
//!     access changed since the submit (epochs): write access first, before anything about the tip
//!     for each change of an entry's stack:
//!       on the tip already: it lands as it is
//!       else: the fast path (every edited path as its base had it) or `conflict`;
//!             apply its edits; the landing check; a new snapshot, signed by the server
//!       access changed, or the tip's .veilpolicy differs from its base's: the push's
//!       checks again (`sync::complete`) on the new parents
//!     projections of every new snapshot, onto each kept view key's last memo (never a walk)
//!   wait for the batch being committed; if it lost (the tip moved, the lease was lost): discard, start again
//!   store the new objects, then one transaction: the lease's epoch (fencing), the queue rows
//!   (still queued, or nothing lands), snapshots, projection memos, the branch's compare-and-swap
//! ```
//!
//! **Projections without walks** (BUG-1100, BUG-1106). The service keeps,
//! for each view key of the project's people (and anyone on Earth's), the
//! projection of its tip, and projects each new snapshot onto it. A key it
//! does not keep is attached from its newest memo on the branch's recent
//! first-parent line (the last [`RECENT`] snapshots this service knows),
//! projecting only what came after; a key with no memo there is handed to
//! S13's background fill (`query::graph::prefill`), and its submitters'
//! answers are projected by their own requests. Every projection the
//! service makes is stored in the batch's commit, and a stored memo always
//! wins: one written meanwhile with another value rolls the batch back.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::sync::Notify;
use veil_core::{
    hub::{
        access::AccessPolicy,
        land::{LandResult, LandState},
        project::{Change, Projector},
    },
    object::{Object, Snapshot},
    policy::POLICY_FILE,
    ObjectId,
};

use super::{edits, rules::RULES_FILE, Entry, LEASE_MS, MAX_BATCH};
use crate::{
    auth::{Caller, Person},
    caches::Epochs,
    error::{Error, Result},
    perm::{Project, Viewer},
    sync::{self, Source},
    Hub,
};

const IDLE: Duration = Duration::from_secs(5);
const RENEW: Duration = Duration::from_millis(500);
const MAX_KEYS: usize = 64;
const RECENT: usize = 1024;
/// Most bytes of new objects a batch holds, with the batch being committed (BUG-1107): an entry is left for the next batch past it (the first entry of a batch always goes). Decoded, a folder listing takes about three times its bytes, and each change in a big folder decodes several: 8 MiB keeps 400 changes in a 30,000-file folder near 200 MiB in all, while ordinary changes (a few KiB of listings each) still fill batches of hundreds.
pub const BATCH_BYTES: usize = 8 << 20;
/// Most projections one batch makes to attach view keys (each over what came after its memo on the recent line); a key past it is the background fill's.
pub const ATTACH_BUDGET: usize = 256;
const MERGE_BYTES: usize = 4 << 20;
const PREFILL_EVERY: Duration = Duration::from_secs(5);
const KEEP_DONE_MS: i64 = 3600 * 1000;
const CLEAN_EVERY: Duration = Duration::from_secs(5);
const CLEAN_CHUNK: i64 = 20_000;

const DB_NOW: &str = "(extract(epoch FROM clock_timestamp()) * 1000)::BIGINT";

async fn take_lease(hub: &Hub, project: i64, branch: &str) -> Result<Option<(i64, bool)>> {
    let me = &hub.landing.holder;
    let row: Option<(i64, bool, bool)> = sqlx::query_as(&format!(
        "SELECT epoch, expires_at < {DB_NOW} OR holder = $3, \
         CASE WHEN lock_epoch = epoch AND expires_at >= {DB_NOW} AND holder <> $3 THEN \
           CASE WHEN pg_try_advisory_lock($4, (epoch & 2147483647)::int4) THEN pg_advisory_unlock($4, (epoch & 2147483647)::int4) ELSE false END \
         ELSE false END \
         FROM landing_leases WHERE project_id = $1 AND branch = $2"
    ))
    .bind(project)
    .bind(branch)
    .bind(me)
    .bind(super::lease_lock::branch_key(project, branch))
    .fetch_optional(&hub.db)
    .await?;
    let (current, gone) = match row {
        None => (0, false),
        Some((epoch, takeable, gone)) => {
            if !takeable && !gone {
                return Ok(None);
            }
            (epoch, gone)
        }
    };
    let next = current + 1;
    let locks = &hub.landing.locks;
    let locked = locks.lock(&hub.db, project, branch, next).await;
    let took: std::result::Result<Option<i64>, _> = sqlx::query_scalar(&format!(
        "INSERT INTO landing_leases (project_id, branch, holder, epoch, expires_at, lock_epoch) VALUES ($1, $2, $3, $5, {DB_NOW} + $4, CASE WHEN $6 THEN $5 END) \
         ON CONFLICT (project_id, branch) DO UPDATE SET holder = EXCLUDED.holder, epoch = EXCLUDED.epoch, \
         expires_at = EXCLUDED.expires_at, lock_epoch = EXCLUDED.lock_epoch WHERE landing_leases.epoch = $5 - 1 \
         AND (landing_leases.expires_at < {DB_NOW} OR landing_leases.holder = EXCLUDED.holder OR $7) \
         RETURNING epoch"
    ))
    .bind(project)
    .bind(branch)
    .bind(me)
    .bind(LEASE_MS)
    .bind(next)
    .bind(locked)
    .bind(gone)
    .fetch_optional(&hub.db)
    .await;
    if locked && !matches!(took, Ok(Some(_))) {
        locks.unlock(&hub.db, project, branch, next).await;
    }
    if matches!(took, Ok(Some(_))) {
        hub.commits.count(crate::db::Commit::LandService);
    }
    Ok(took?.map(|epoch| (epoch, locked)))
}

async fn renew(hub: &Hub, project: i64, branch: &str, epoch: i64) -> Result<bool> {
    let n = sqlx::query(&format!(
        "UPDATE landing_leases SET expires_at = {DB_NOW} + $5 WHERE project_id = $1 AND branch = $2 AND holder = $3 AND epoch = $4"
    ))
    .bind(project)
    .bind(branch)
    .bind(&hub.landing.holder)
    .bind(epoch)
    .bind(LEASE_MS)
    .execute(&hub.db)
    .await?
    .rows_affected();
    if n == 1 {
        hub.commits.count(crate::db::Commit::LandService);
    }
    Ok(n == 1)
}

/// Is anything queued or merging for `branch`?
pub(super) async fn has_ready(hub: &Hub, project: i64, branch: &str) -> Result<bool> {
    let n: Option<i32> = sqlx::query_scalar(
        "(SELECT 1 FROM landing_queue WHERE (CASE WHEN state = 'queued' THEN project_id END) = $1 AND state = 'queued' AND branch = $2 LIMIT 1) \
         UNION ALL \
         (SELECT 1 FROM landing_queue WHERE state = 'merging' AND project_id = $1 AND branch = $2 LIMIT 1) \
         LIMIT 1",
    )
    .bind(project)
    .bind(branch)
    .fetch_optional(&hub.db)
    .await?;
    Ok(n.is_some())
}

#[derive(Clone)]
struct Row {
    seq: i64,
    ticket: String,
    person: Person,
    /// Each change with its base (`landing::stack`).
    stack: Vec<Entry>,
    /// The branch's lineage its stack was judged under.
    lineage: i64,
    epochs: (i64, i64),
    merges: u32,
    agent_session: Option<String>,
}

#[derive(Clone)]
struct EntryReviewCheck {
    project: Arc<Project>,
    viewer: Viewer,
    diff: crate::prs::StackReviewDiff,
    claim: Option<super::ReviewClaim>,
}

#[derive(Clone)]
struct BatchReviewGuard {
    ctx: crate::prs::BranchReviewContext,
    project_epoch: i64,
    protected: bool,
    /// The server has reverted some change of the project twice: such a change needs a person's approval on any branch (BUG-1884).
    reverted_twice: bool,
    /// The batch's asks of the review rules when it was read: counted in `Stats::review_asks` once it commits (BUG-2465).
    asks: u64,
}

const PR_CLEANUP_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Clone)]
struct RowMeta {
    seq: i64,
    ticket: String,
    person_id: i64,
    merges: u32,
    change_id: Option<veil_core::ChangeId>,
    agent_session: Option<String>,
    epochs: (i64, i64),
    user_entry: bool,
    review_check: Option<EntryReviewCheck>,
    /// The PR this entry lands, at its revision (`ReviewClaim::Pr`): the batch that lands it marks it landed (BUG-1924).
    pr: Option<(String, i32)>,
}

#[derive(Clone)]
struct As {
    project: Arc<Project>,
    viewer: Viewer,
    /// `None` for an admin (who sees real snapshots).
    key: Option<String>,
}

#[derive(Clone)]
struct Kept {
    who: As,
    at: ObjectId,
}

#[derive(Clone, Default)]
struct State {
    tip: Option<ObjectId>,
    /// The branch's lineage (BUG-1300): moved only within it.
    lineage: i64,
    /// The first-parent line ending at `tip`, oldest first, at most [`RECENT`] long.
    recent: VecDeque<ObjectId>,
    keys: BTreeMap<String, Kept>,
    /// The objects of the batch that made `tip`, which may not be stored yet while it commits: the next batch is built on them.
    made: Arc<HashMap<ObjectId, Bytes>>,
    made_bytes: usize,
}

#[derive(Default)]
struct Known {
    epoch: Option<i64>,
    views: BTreeMap<String, As>,
    prefilled: HashMap<String, Instant>,
}

#[derive(Clone)]
struct Prepared {
    row: Row,
    who: Result<As, String>,
    /// Access changed since it was submitted: write access is decided first, and the push's checks run again.
    recheck: bool,
    epochs: (i64, i64),
    review_refusal: Option<String>,
    review_check: Option<EntryReviewCheck>,
}

#[derive(Clone)]
struct Inputs {
    entries: Vec<Prepared>,
    /// View keys to attach: `(key, who, position on the recent line, memo there)`.
    attach: Vec<(String, As, usize, ObjectId)>,
    /// Stored memos the batch may need, by `(view key, real)`.
    memo: HashMap<(String, ObjectId), ObjectId>,
    /// Origins (`sync::push`) of the stack snapshots that have one.
    origins: HashMap<ObjectId, ObjectId>,
    /// Stack changes that landed already, in the branch's lineage (`landings`).
    landed: HashMap<ObjectId, Record>,
    /// Predecessors that exist in `snapshots` (committed).
    committed_preds: HashSet<ObjectId>,
    /// Predecessors belonging to an unreleased embargo (real or projected).
    withheld_preds: HashSet<ObjectId>,
    review_guard: Option<BatchReviewGuard>,
}

#[derive(Clone)]
struct Record {
    landed: ObjectId,
    /// The change (its id) it landed, for `landed_changes` (BUG-1522); `None` for a record read back or a tip moved from.
    change: Option<String>,
}

enum Outcome {
    /// Where each change of the stack landed (real snapshots), and whether any of them was merged by content onto the tip (S18, BUG-1956).
    Landed { reals: Vec<ObjectId>, merged: bool },
    /// Could not be content-merged: conflict report (S18).
    Conflict(super::merge::ConflictReport),
    Rejected(String),
}

struct Built {
    rows: Vec<RowMeta>,
    outcomes: Vec<Outcome>,
    objects: Vec<(ObjectId, Bytes)>,
    bytes: usize,
    /// How many times the objects held were stored mid-build (`flush`).
    flushes: usize,
    /// Bytes of every new object of the batch, stored mid-build or not: what decides whether another entry joins it.
    made: usize,
    snapshots: Vec<ObjectId>,
    /// The other parents of the merges landed: the lines they bring onto the branch, of snapshots the server already held (BUG-1524).
    merged: Vec<ObjectId>,
    /// Stack changes landed: `(submitted, landed, record)`.
    landings: Vec<(ObjectId, Record)>,
    /// New memo rows `(view key, real, projected)`.
    memos: Vec<(String, ObjectId, ObjectId, bool)>,
    /// Real snapshots already verified to have no embargo in their ancestry or attempts during this batch.
    clean_snaps: HashSet<ObjectId>,
    old_tip: Option<ObjectId>,
    after: State,
    /// It changed `.veilpolicy` or `.veilrules`: landed alone.
    alone: bool,
    /// What its content merges read (`MERGE_BYTES`).
    merge_read: usize,
    /// The default branch's new access lines, for its one entry.
    accept: Option<String>,
    /// The default branch's updated `.veilpolicy` text when non-access directives changed (cloak, isolate, ...).
    policy_text_update: Option<String>,
    /// The default branch's `.veilrules` at the new tip (S21).
    rules_file: Option<crate::prs::state::RulesFile>,
    review_guard: Option<BatchReviewGuard>,
    /// The entries answered `conflict`, by their place in `outcomes`: each one's report is built once the batch is ([`build`]).
    conflicts: Vec<(usize, ConflictAsk)>,
}

struct ConflictAsk {
    who: As,
    against: ObjectId,
    parent_tree: ObjectId,
    chain: ObjectId,
    chain_tree: ObjectId,
    set: Vec<Change>,
    merges: u32,
    change_id: Option<veil_core::ChangeId>,
}

impl ConflictAsk {
    fn report(&self, src: &Source) -> Result<super::merge::ConflictReport> {
        let view = self.who.project.view(&self.who.viewer);
        super::merge::build_conflict(
            src,
            &view,
            self.against,
            self.parent_tree,
            self.chain,
            self.chain_tree,
            &self.set,
            self.merges,
            self.change_id,
        )
    }
}

impl Built {
    fn conflict(&mut self, ask: ConflictAsk) -> Outcome {
        let report = super::merge::ConflictReport {
            paths: Vec::new(),
            onto: ask.chain,
            base: ask.against,
            conflicts: Vec::new(),
            landed_since: Vec::new(),
            hidden: false,
            too_large: false,
            merges: ask.merges,
            change_id: ask.change_id,
        };
        self.conflicts.push((self.outcomes.len(), ask));
        Outcome::Conflict(report)
    }

    fn object(&mut self, src: &mut Source, id: ObjectId, raw: Bytes) {
        self.bytes += raw.len();
        self.made += raw.len();
        src.pending.insert(id, raw.clone());
        self.objects.push((id, raw));
    }

    fn flush(&mut self, hub: &Arc<Hub>, src: &mut Source, before: usize) -> Result<()> {
        if before + self.bytes < BATCH_BYTES || self.objects.is_empty() {
            return Ok(());
        }
        let t = Instant::now();
        let objects = self.objects.clone();
        src.rt.block_on(sync::put_all(hub, src.project, objects))?;
        for (id, _) in self.objects.drain(..) {
            src.pending.remove(&id);
        }
        hub.landing.stats.store_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        self.bytes = 0;
        self.flushes += 1;
        Ok(())
    }
}

enum Storing {
    Running(tokio::task::JoinHandle<Result<()>>),
    Stored,
    Failed(String),
}

enum Finished {
    Committed,
    Reloaded,
    LeaseLost,
}

impl Storing {
    async fn wait(this: &tokio::sync::Mutex<Storing>) -> Result<()> {
        let mut s = this.lock().await;
        if let Storing::Running(task) = &mut *s {
            *s = match task.await {
                Ok(Ok(())) => Storing::Stored,
                Ok(Err(e)) => Storing::Failed(format!("{e:?}")),
                Err(e) => Storing::Failed(e.to_string()),
            };
        }
        match &*s {
            Storing::Failed(e) => Err(Error::Other(anyhow::anyhow!("{STORE_FAILED}: {e}"))),
            Storing::Stored => Ok(()),
            Storing::Running(_) => unreachable!("waited for above"),
        }
    }
}

async fn store(hub: &Arc<Hub>, project: i64, objects: Vec<(ObjectId, Bytes)>) -> Result<()> {
    if objects.is_empty() {
        return Ok(());
    }
    let opts = crate::store::KeepOpts { encode_threads: build_threads(), already_held: false };
    match hub.objects.keep(project, &[], &HashSet::new(), objects, opts).await {
        Ok(()) => Ok(()),
        Err(crate::store::KeepError::Discarded) => {
            Err(Error::conflict("a landing batch's upload was discarded"))
        }
        Err(crate::store::KeepError::Store(e)) => Err(Error::Other(e)),
    }
}

fn tx_fn<T, F>(f: F) -> F
where
    F: for<'t> FnMut(&'t mut sqlx::PgConnection) -> crate::db::TxFuture<'t, T>,
{
    f
}

enum Committed {
    Ok,
    /// The branch moved under it (an admin's forced push), or a memo was stored meanwhile with another value: nothing landed; built again from the database.
    Moved,
    /// Another server took the lease: stop.
    LeaseLost,
}

/// Run the service of `branch` while it has work, then release the lease. `Ok(true)`: another server holds the lease.
pub(super) async fn run(hub: &Arc<Hub>, project: i64, branch: &str, wake: Arc<Notify>) -> Result<bool> {
    if hub.landing.stopping() {
        return Ok(false);
    }
    let Some((epoch, locked)) = take_lease(hub, project, branch).await? else { return Ok(true) };
    hub.landing.taken.fetch_add(1, Ordering::SeqCst);
    let name: Result<Option<String>> = sqlx::query_scalar("SELECT name FROM projects WHERE id = $1").bind(project).fetch_optional(&hub.db).await.map_err(Into::into);
    let r = match name {
        Ok(Some(name)) => {
            let s = Service {
                hub: hub.clone(),
                project,
                name,
                branch: branch.to_string(),
                epoch,
                won: Default::default(),
                cleaning: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
            s.run(wake).await
        }
        Ok(None) => Ok(()),
        Err(e) => Err(e),
    };
    let released = sqlx::query("UPDATE landing_leases SET expires_at = 0 WHERE project_id = $1 AND branch = $2 AND holder = $3 AND epoch = $4")
        .bind(project)
        .bind(branch)
        .bind(&hub.landing.holder)
        .bind(epoch)
        .execute(&hub.db)
        .await;
    if released.is_ok_and(|r| r.rows_affected() == 1) {
        hub.commits.count(crate::db::Commit::LandService);
    }
    if locked {
        hub.landing.locks.unlock(&hub.db, project, branch, epoch).await;
    }
    r.map(|_| false)
}

struct Service {
    hub: Arc<Hub>,
    project: i64,
    name: String,
    branch: String,
    epoch: i64,
    /// Stored memos that won over a batch's own (`MEMO_RACE`): the batch built again uses them, so it lands with what is stored instead of racing it again (a snapshot made again exactly as one landed before, whose projections were stored then).
    won: Arc<std::sync::Mutex<HashMap<(String, ObjectId), ObjectId>>>,
    cleaning: Arc<std::sync::atomic::AtomicBool>,
}

struct InFlight {
    task: tokio::task::JoinHandle<Result<Committed>>,
    seqs: HashSet<i64>,
    alone: bool,
    after: State,
}

impl Service {
    async fn run(&self, wake: Arc<Notify>) -> Result<()> {
        let mut state = self.load().await?;
        let mut known = Known::default();
        let mut inflight: Option<InFlight> = None;
        let mut idle = Instant::now();
        let mut renewed = Instant::now();
        let mut cleaned: Option<Instant> = None;
        loop {
            if self.hub.landing.stopping() {
                if let Some(f) = inflight.take() {
                    let _ = self.finish(f, &mut state).await?;
                }
                return Ok(());
            }
            if inflight.as_ref().is_some_and(|f| f.alone) {
                if matches!(self.finish(inflight.take().expect("checked"), &mut state).await?, Finished::LeaseLost) {
                    return Ok(());
                }
                continue;
            }
            let t = Instant::now();
            if cleaned.is_none_or(|t| t.elapsed() > CLEAN_EVERY)
                && self.cleaning.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok()
            {
                cleaned = Some(Instant::now());
                let bg = self.clone_handle();
                tokio::spawn(async move {
                    struct Reset(Arc<std::sync::atomic::AtomicBool>);
                    impl Drop for Reset {
                        fn drop(&mut self) {
                            self.0.store(false, Ordering::Release);
                        }
                    }
                    let _reset = Reset(bg.cleaning.clone());
                    if let Err(e) = bg.clean().await {
                        eprintln!("veil-server: landing retention clean failed: {e:?}");
                    }
                });
            }
            let has_merging = self.reclaim_expired_merges().await?;
            let exclude = inflight.as_ref().map(|f| f.seqs.clone()).unwrap_or_default();
            let rows = self.ready(&exclude).await?;
            spent(&self.hub.landing.stats.ready_us, t);
            if rows.is_empty() {
                if let Some(f) = inflight.take() {
                    if matches!(self.finish(f, &mut state).await?, Finished::LeaseLost) {
                        return Ok(());
                    }
                    continue;
                }
                if has_merging {
                    idle = Instant::now();
                } else if idle.elapsed() > IDLE {
                    return Ok(());
                }
                let _ = tokio::time::timeout(Duration::from_millis(250), wake.notified()).await;
                if renewed.elapsed() > RENEW {
                    if !renew(&self.hub, self.project, &self.branch, self.epoch).await? {
                        return Ok(());
                    }
                    renewed = Instant::now();
                }
                continue;
            }
            idle = Instant::now();
            let on = inflight.as_ref().map(|f| f.after.clone()).unwrap_or_else(|| State { made_bytes: 0, ..state.clone() });
            let t = Instant::now();
            let inputs = self.prepare(rows, &on, state.tip, &mut known).await?;
            self.hub.landing.stats.prepare_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
            let t = Instant::now();
            let built = {
                let build = self.build(inputs, on, build_threads());
                tokio::pin!(build);
                loop {
                    tokio::select! {
                        built = &mut build => break built?,
                        _ = tokio::time::sleep(RENEW) => {
                            renew(&self.hub, self.project, &self.branch, self.epoch).await?;
                        }
                    }
                }
            };
            if self.hub.landing.stopping() {
                continue;
            }
            self.hub.landing.stats.build_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
            let stored = {
                let (hub, project, objects) = (self.hub.clone(), self.project, built.objects.clone());
                Arc::new(tokio::sync::Mutex::new(Storing::Running(tokio::spawn(async move {
                    let t = Instant::now();
                    let r = store(&hub, project, objects).await;
                    hub.landing.stats.store_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                    r
                }))))
            };
            if let Some(f) = inflight.take() {
                let t = Instant::now();
                let done = self.finish(f, &mut state).await?;
                spent(&self.hub.landing.stats.wait_us, t);
                match done {
                    Finished::LeaseLost => return Ok(()),
                    Finished::Reloaded => continue,
                    Finished::Committed => {}
                }
                if state.tip != built.old_tip {
                    continue;
                }
            }
            if built.rows.is_empty() {
                continue;
            }
            renewed = Instant::now();
            let seqs = built.rows.iter().map(|r| r.seq).collect();
            let (alone, after) = (built.alone, built.after.clone());
            let s = Arc::new(self.clone_handle());
            let task = tokio::spawn(async move { s.commit(built, stored).await });
            inflight = Some(InFlight { task, seqs, alone, after });
        }
    }

    fn clone_handle(&self) -> Service {
        Service {
            hub: self.hub.clone(),
            project: self.project,
            name: self.name.clone(),
            branch: self.branch.clone(),
            epoch: self.epoch,
            won: self.won.clone(),
            cleaning: self.cleaning.clone(),
        }
    }

    async fn clean(&self) -> Result<()> {
        let before = veil_core::now_millis() - KEEP_DONE_MS;
        let q = sqlx::query(
            "DELETE FROM landing_queue WHERE (project_id, branch, seq) IN (SELECT project_id, branch, seq FROM landing_queue \
             WHERE project_id = $1 AND done_at < $2 AND state NOT IN ('queued', 'merging') LIMIT $3)",
        )
        .bind(self.project)
        .bind(before)
        .bind(CLEAN_CHUNK)
        .execute(&self.hub.db)
        .await?;
        if q.rows_affected() > 0 {
            self.hub.commits.count(crate::db::Commit::LandService);
        }
        let l = sqlx::query(
            "DELETE FROM landings WHERE (project_id, branch, lineage, submitted) IN (SELECT project_id, branch, lineage, submitted \
             FROM landings WHERE project_id = $1 AND at < $2 LIMIT $3)",
        )
        .bind(self.project)
        .bind(before)
        .bind(CLEAN_CHUNK)
        .execute(&self.hub.db)
        .await?;
        if l.rows_affected() > 0 {
            self.hub.commits.count(crate::db::Commit::LandService);
        }
        Ok(())
    }

    async fn finish(&self, f: InFlight, state: &mut State) -> Result<Finished> {
        match f.task.await.map_err(|e| Error::Other(e.into()))? {
            Ok(Committed::Ok) => {
                *state = f.after;
                state.made = Arc::default();
                state.made_bytes = 0;
                Ok(Finished::Committed)
            }
            Ok(Committed::Moved) => {
                *state = self.load().await?;
                Ok(Finished::Reloaded)
            }
            Ok(Committed::LeaseLost) => Ok(Finished::LeaseLost),
            Err(e) => {
                eprintln!("veil-server: a landing batch of project {} failed: {e:?}", self.project);
                *state = self.load().await?;
                let pause = match &e {
                    Error::Other(a) if a.to_string().starts_with(STORE_FAILED) => STORE_RETRY,
                    _ => Duration::from_millis(50),
                };
                tokio::time::sleep(pause).await;
                Ok(Finished::Reloaded)
            }
        }
    }

    async fn load(&self) -> Result<State> {
        let t: Option<(String, i64)> =
            sqlx::query_as("SELECT target, lineage FROM branches WHERE project_id = $1 AND name = $2 AND hidden_for_embargo IS NULL")
                .bind(self.project)
                .bind(&self.branch)
                .fetch_optional(&self.hub.db)
                .await?;
        let lineage = t.as_ref().map_or(0, |t| t.1);
        let tip = t.map(|t| ObjectId::from_hex(&t.0).map_err(|e| Error::Other(e.into()))).transpose()?;
        Ok(State {
            tip,
            lineage,
            recent: tip.into_iter().collect(),
            ..State::default()
        })
    }

    async fn reclaim_expired_merges(&self) -> Result<bool> {
        let (total, expired): (i64, i64) = sqlx::query_as(&format!(
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE result IS NULL OR (result::jsonb->>'expires_at')::BIGINT < {DB_NOW}) \
             FROM landing_queue WHERE project_id = $1 AND branch = $2 AND state = 'merging'"
        ))
        .bind(self.project)
        .bind(&self.branch)
        .fetch_one(&self.hub.db)
        .await?;
        if expired > 0 {
            sqlx::query(&format!(
                "UPDATE landing_queue AS q SET state = 'queued', result = NULL \
                 WHERE q.project_id = $1 AND q.branch = $2 AND q.state = 'merging' \
                   AND (q.result IS NULL OR (q.result::jsonb->>'expires_at')::BIGINT < {DB_NOW}) \
                   AND EXISTS (SELECT 1 FROM landing_leases l WHERE l.project_id = $1 AND l.branch = $2 \
                               AND l.holder = $3 AND l.epoch = $4 AND l.expires_at >= {DB_NOW})"
            ))
            .bind(self.project)
            .bind(&self.branch)
            .bind(&self.hub.landing.holder)
            .bind(self.epoch)
            .execute(&self.hub.db)
            .await?;
        }
        Ok(total > expired)
    }

    async fn ready(&self, exclude: &HashSet<i64>) -> Result<Vec<Row>> {
        let picked = {
            let mut c = self.hub.db.acquire().await?;
            crate::limits::landing::pick_batch(&mut c, self.project, &self.branch, exclude, MAX_BATCH).await?
        };
        let stats = &self.hub.landing.stats;
        stats.pick_statements.fetch_add(picked.statements as u64, Ordering::Relaxed);
        stats.pick_rows.fetch_add(picked.read as u64, Ordering::Relaxed);
        picked
            .rows
            .into_iter()
            .map(|r| {
                Ok(Row {
                    seq: r.seq,
                    ticket: r.ticket,
                    person: Person { id: r.person_id, name: r.person_name, device_key: r.device_key, agent: None },
                    stack: super::decode_stack(&r.stack)?,
                    lineage: r.lineage,
                    epochs: (r.person_epoch, r.project_epoch),
                    merges: r.merges.max(0) as u32,
                    agent_session: r.agent_session,
                })
            })
            .collect()
    }

    async fn enumerate(&self, known: &mut Known) -> Result<()> {
        let hub = &self.hub;
        let mut c = hub.db.acquire().await?;
        let Some(project) = crate::perm::load_project(&mut c, &self.name).await? else { return Ok(()) };
        let admins: HashSet<i64> = sqlx::query_scalar("SELECT person_id FROM project_admins WHERE project_id = $1")
            .bind(self.project)
            .fetch_all(&mut *c)
            .await?
            .into_iter()
            .collect();
        let members: Vec<(i64, i64)> =
            sqlx::query_as("SELECT m.person_id, g.id FROM group_members m JOIN groups g ON g.id = m.group_id WHERE g.project_id = $1")
                .bind(self.project)
                .fetch_all(&mut *c)
                .await?;
        drop(c);
        let mut people: BTreeMap<i64, HashSet<i64>> = BTreeMap::new();
        for (p, g) in members {
            people.entry(p).or_default().insert(g);
        }
        for b in project.bindings.values() {
            if let crate::perm::Binding::Person(p) = b {
                people.entry(*p).or_default();
            }
        }
        let project = Arc::new(project);
        let mut viewers = vec![Viewer::default()];
        viewers.extend(people.into_iter().filter(|(p, _)| !admins.contains(p)).map(|(p, groups)| Viewer {
            person: Some(p),
            admin: false,
            groups,
            only: None,
            agent: false,
        }));
        known.views.clear();
        for v in viewers {
            let view = project.view(&v);
            if !view.sees_anything() {
                continue;
            }
            let key = view.key();
            if known.views.len() < MAX_KEYS && !known.views.contains_key(&key) {
                known.views.insert(key.clone(), As { project: project.clone(), viewer: v, key: Some(key) });
            }
        }
        Ok(())
    }

    async fn prepare(&self, rows: Vec<Row>, on: &State, committed: Option<ObjectId>, known: &mut Known) -> Result<Inputs> {
        let hub = &self.hub;
        let people: Vec<i64> = {
            let mut p: Vec<i64> = rows.iter().map(|r| r.person.id).collect();
            p.sort_unstable();
            p.dedup();
            p
        };
        let epochs: Vec<(i64, i64, i64)> = sqlx::query_as(
            "SELECT project_id, person_id, epoch FROM access_epochs WHERE project_id = 0 AND person_id = ANY($1) \
             UNION ALL \
             SELECT project_id, person_id, epoch FROM access_epochs WHERE project_id = $2 AND person_id = 0",
        )
        .bind(&people)
        .bind(self.project)
        .fetch_all(&hub.db)
        .await?;
        let project_epoch = epochs.iter().find(|e| e.0 == self.project && e.1 == 0).map_or(0, |e| e.2);
        let person_epoch = |p: i64| epochs.iter().find(|e| e.0 == 0 && e.1 == p).map_or(0, |e| e.2);
        if known.epoch != Some(project_epoch) {
            self.enumerate(known).await?;
            known.epoch = Some(project_epoch);
        }
        let mut who: HashMap<(i64, String, Option<String>), Result<As, String>> = HashMap::new();
        let mut grants: HashMap<String, Option<Arc<crate::auth::AgentGrant>>> = HashMap::new();
        let mut entries = Vec::new();
        for mut row in rows {
            if let Some(sh) = &row.agent_session {
                if !grants.contains_key(sh) {
                    let g = crate::auth::load_agent_session(&hub.db, sh, row.person.id, self.project).await?;
                    grants.insert(sh.clone(), g);
                }
                row.person.agent = grants.get(sh).cloned().flatten();
            }
            let k = (row.person.id, row.person.device_key.clone(), row.agent_session.clone());
            if !who.contains_key(&k) {
                let w = if row.agent_session.is_some() && row.person.agent.is_none() {
                    Err("this agent session has expired or been revoked: sign in again".to_string())
                } else {
                    let caller = Caller {
                        person: Some(row.person.clone()),
                        epochs: Epochs {
                            person: person_epoch(row.person.id),
                            project: Some((self.project, project_epoch)),
                            embargoes: None,
                            any_embargo: None,
                        },
                    };
                    match crate::perm::open(hub, &self.name, &caller).await {
                        Ok((p, v)) if p.participant(&v) => {
                            let key = (!v.admin).then(|| p.view(&v).key());
                            Ok(As { project: Arc::new(p), viewer: v, key })
                        }
                        Ok(_) => Err("you are no longer in this project".to_string()),
                        Err(Error::Api { code: "not_found", .. }) => Err("you are no longer in this project".to_string()),
                        Err(Error::Api { message, code: "forbidden", .. }) => Err(message),
                        Err(e) => return Err(e),
                    }
                };
                if let Ok(a) = &w {
                    if let Some(key) = &a.key {
                        if known.views.len() < MAX_KEYS || known.views.contains_key(key) {
                            let mut unnarrowed = a.clone();
                            unnarrowed.viewer.only = None;
                            unnarrowed.viewer.agent = false;
                            known.views.entry(key.clone()).or_insert(unnarrowed);
                        }
                    }
                }
                who.insert(k.clone(), w);
            }
            let w = who[&k].clone();
            let cur_epochs = (person_epoch(row.person.id), project_epoch);
            let recheck = row.epochs != cur_epochs;
            entries.push(Prepared {
                row,
                who: w,
                recheck,
                epochs: cur_epochs,
                review_refusal: None,
                review_check: None,
            });
        }
        let is_user_entry = |ticket: &str| !ticket.starts_with("revert-");
        let asks = AtomicU64::new(0);
        let review_guard = if let Some(first_proj) = entries
            .iter()
            .find(|e| is_user_entry(&e.row.ticket))
            .and_then(|e| e.who.as_ref().ok().map(|a| a.project.clone()))
        {
            let ctx = crate::prs::branch_review_context(hub, &first_proj, &self.branch, on.tip, on.made.clone()).await?;
            let is_protected = ctx.protected.contains(&self.branch);
            crate::bisect::settle_queued_reverts(hub, self.project).await?;
            let reverted_twice = {
                let mut c = hub.db.acquire().await?;
                crate::bisect::has_reverted_twice(&mut c, self.project).await?
            };
            if is_protected || reverted_twice {
                let pending_stacks: Vec<(usize, Vec<Entry>)> = entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| is_user_entry(&e.row.ticket) && e.who.is_ok() && !e.row.stack.is_empty())
                    .map(|(i, e)| (i, e.row.stack.clone()))
                    .collect();
                let diffs: Vec<(usize, crate::prs::StackReviewDiff)> = if pending_stacks.is_empty() {
                    Vec::new()
                } else {
                    sync::blocking(hub, self.project, move |src| {
                        on_threads(&pending_stacks, build_threads(), 8, |(i, st)| Ok((*i, crate::prs::stack_review_diff(src, st)?))).into_iter().collect()
                    })
                    .await?
                };
                if !diffs.is_empty() {
                    let items: Vec<crate::prs::LandingReview<'_>> = diffs
                        .iter()
                        .filter_map(|(idx, diff)| {
                            let e = &entries[*idx];
                            let a = e.who.as_ref().ok()?;
                            Some(crate::prs::LandingReview {
                                project: &a.project,
                                viewer: &a.viewer,
                                diff,
                                claim: e.row.stack.first().and_then(|x| x.review.as_ref()),
                            })
                        })
                        .collect();
                    let answers = {
                        let mut c = hub.db.acquire().await?;
                        crate::prs::verify_landing_reviews(
                            &mut c,
                            self.project,
                            &self.branch,
                            &ctx.rules,
                            &items,
                            is_protected,
                            reverted_twice,
                            &asks,
                        )
                        .await?
                    };
                    drop(items);
                    for ((idx, diff), answer) in diffs.into_iter().zip(answers) {
                        let e = &mut entries[idx];
                        let Ok(a) = &e.who else { continue };
                        match answer {
                            Ok(_) => {
                                e.review_check = Some(EntryReviewCheck {
                                    project: a.project.clone(),
                                    viewer: a.viewer.clone(),
                                    diff,
                                    claim: e.row.stack.first().and_then(|x| x.review.clone()),
                                });
                            }
                            Err(why) => {
                                e.review_refusal = Some(why);
                            }
                        }
                    }
                }
            }
            Some(BatchReviewGuard {
                ctx,
                project_epoch,
                protected: is_protected,
                reverted_twice,
                asks: asks.load(Ordering::Relaxed),
            })
        } else {
            None
        };
        let recent: Vec<ObjectId> = on.recent.iter().copied().collect();
        let unkept: Vec<(String, As)> = known
            .views
            .iter()
            .filter(|(k, _)| !on.keys.contains_key(*k) && known.prefilled.get(*k).is_none_or(|t| t.elapsed() > PREFILL_EVERY))
            .take(MAX_KEYS.saturating_sub(on.keys.len()))
            .map(|(k, a)| (k.clone(), a.clone()))
            .collect();
        let mut attach = Vec::new();
        if !unkept.is_empty() && !recent.is_empty() {
            let keys: Vec<String> = unkept.iter().map(|u| u.0.clone()).collect();
            let found = memos(hub, self.project, &keys, &recent).await?;
            let mut budget = ATTACH_BUDGET;
            for (k, a) in unkept {
                let newest = recent.iter().enumerate().rev().find_map(|(i, x)| found.get(&(k.clone(), *x)).map(|m| (i, *m)));
                let newest = newest.filter(|(i, _)| recent.len() - (i + 1) <= budget);
                match newest {
                    Some((i, m)) => {
                        budget -= recent.len() - (i + 1);
                        attach.push((k, a, i, m))
                    }
                    None => {
                        known.prefilled.insert(k.clone(), Instant::now());
                        hub.landing.stats.prefilled.fetch_add(1, Ordering::Relaxed);
                        if let Some(tip) = committed {
                            if let Err(e) = crate::query::graph::prefill(hub, &a.project, &a.viewer, &[tip]).await {
                                eprintln!("veil-server: queueing a view's fill for project {}: {e:?}", self.project);
                            }
                        }
                    }
                }
            }
        }
        let stacks: Vec<ObjectId> = entries.iter().flat_map(|e| e.row.stack.iter().map(|x| x.id)).collect();
        let first_gap = attach.iter().map(|a| a.2 + 1).min().unwrap_or(recent.len());
        let gap: Vec<ObjectId> = recent[first_gap.min(recent.len())..].to_vec();
        let (s2, g2) = (stacks.clone(), gap.clone());
        let (mut ids, mut preds): (Vec<ObjectId>, Vec<ObjectId>) =
            sync::blocking_with(hub, self.project, (*on.made).clone(), move |src| {
                let (mut ids, mut preds) = (s2.clone(), s2.clone());
                let read: Vec<ObjectId> = s2.iter().chain(&g2).copied().collect();
                for s in on_threads(&read, READ_THREADS, READ_LEAST, |x| src.snapshot(x).ok()) {
                    let Some(s) = s else { continue };
                    ids.extend(s.parents.iter().skip(1).copied());
                    ids.extend(s.predecessors.iter().copied());
                    ids.extend(s.attempts.iter().copied());
                    preds.extend(s.predecessors.iter().copied());
                }
                Ok((ids, preds))
            })
            .await?;
        ids.sort_unstable();
        ids.dedup();
        let keys: Vec<String> = on.keys.keys().cloned().chain(attach.iter().map(|a| a.0.clone())).collect();
        let mut memo = match keys.is_empty() || ids.is_empty() {
            true => HashMap::new(),
            false => memos(hub, self.project, &keys, &ids).await?,
        };
        memo.extend(self.won.lock().unwrap().drain());
        preds.sort_unstable();
        preds.dedup();
        let projected: Vec<ObjectId> =
            memo.iter().filter(|((_, r), _)| preds.binary_search(r).is_ok()).map(|(_, p)| *p).collect::<BTreeSet<_>>().into_iter().collect();
        if !projected.is_empty() {
            sync::blocking(hub, self.project, move |src| {
                on_threads(&projected, READ_THREADS, READ_LEAST, |q| src.snapshot(q).is_ok());
                Ok(())
            })
            .await?;
        }
        let (committed_preds, withheld_preds): (HashSet<ObjectId>, HashSet<ObjectId>) = if preds.is_empty() {
            (HashSet::new(), HashSet::new())
        } else {
            let hex: Vec<String> = preds.iter().map(ObjectId::hex).collect();
            let comm: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM snapshots WHERE project_id = $1 AND id = ANY($2)",
            )
            .bind(self.project)
            .bind(&hex)
            .fetch_all(&hub.db)
            .await?;
            let withh: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT s.snapshot FROM embargo_snapshots s \
                 JOIN embargo_lines l ON l.project_id = s.project_id AND l.embargo_id = s.embargo_id \
                 WHERE s.project_id = $1 AND s.snapshot = ANY($2) AND l.released_at IS NULL \
                 UNION \
                 SELECT DISTINCT pr.projected_id FROM projections pr \
                 JOIN embargo_snapshots s ON s.project_id = pr.project_id AND s.snapshot = pr.real_id \
                 JOIN embargo_lines l ON l.project_id = s.project_id AND l.embargo_id = s.embargo_id \
                 WHERE pr.project_id = $1 AND pr.projected_id = ANY($2) AND NOT pr.collapsed AND l.released_at IS NULL",
            )
            .bind(self.project)
            .bind(&hex)
            .fetch_all(&hub.db)
            .await?;
            (
                comm.into_iter().filter_map(|h| ObjectId::from_hex(&h).ok()).collect(),
                withh.into_iter().filter_map(|h| ObjectId::from_hex(&h).ok()).collect(),
            )
        };
        let origins = HashMap::new();
        let landed: HashMap<ObjectId, Record> = if ids.is_empty() {
            HashMap::new()
        } else {
            let hex: Vec<String> = ids.iter().map(ObjectId::hex).collect();
            let rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT l.submitted, l.landed FROM landings l \
                 WHERE l.project_id = $1 AND l.branch = $3 AND l.lineage = $4 AND l.submitted = ANY($2) \
                 AND NOT EXISTS (SELECT 1 FROM bisect_reverts br WHERE br.project_id = l.project_id AND br.branch = l.branch AND br.lineage = l.lineage AND br.culprit = l.landed AND br.state = 'reverted')",
            )
            .bind(self.project)
            .bind(&hex)
            .bind(&self.branch)
            .bind(on.lineage)
            .fetch_all(&hub.db)
            .await?;
            rows.into_iter().filter_map(|(s, l)| Some((ObjectId::from_hex(&s).ok()?, Record { landed: ObjectId::from_hex(&l).ok()?, change: None }))).collect()
        };
        Ok(Inputs { entries, attach, memo, origins, landed, committed_preds, withheld_preds, review_guard })
    }

    async fn build(&self, inputs: Inputs, on: State, threads: usize) -> Result<Built> {
        let (hub, project, branch) = (self.hub.clone(), self.project, self.branch.clone());
        let rt = tokio::runtime::Handle::current();
        let on_default = hub
            .caches
            .project(&self.name)
            .is_some_and(|p| p.project.id == project && p.project.default_branch == branch);
        let default_tip: Option<String> = if on_default {
            None
        } else {
            sqlx::query_scalar(
                "SELECT b.target FROM projects p JOIN branches b ON b.project_id = p.id AND b.name = p.default_branch \
                 WHERE p.id = $1 AND p.default_branch <> $2 AND b.hidden_for_embargo IS NULL",
            )
            .bind(project)
            .bind(&branch)
            .fetch_optional(&hub.db)
            .await?
        };
        let default_tip = match default_tip {
            Some(t) => Some(ObjectId::from_hex(&t).map_err(|e| Error::Other(e.into()))?),
            None => None,
        };
        let _build_permit = hub.landing.build_pool.acquire(project).await;
        tokio::task::spawn_blocking(move || build(hub, rt, project, &branch, default_tip, inputs, on, threads)).await.map_err(|e| Error::Other(e.into()))?
    }

    async fn commit(&self, b: Built, stored: Arc<tokio::sync::Mutex<Storing>>) -> Result<Committed> {
        let t = Instant::now();
        let hub = &self.hub;
        let moved = b.after.tip != b.old_tip;
        let results: Vec<LandResult> = b
            .rows
            .iter()
            .zip(&b.outcomes)
            .map(|(meta, o)| match o {
                Outcome::Landed { reals, merged } => {
                    let mut r = super::queued(&meta.ticket);
                    r.state = LandState::Landed;
                    r.landed = reals.clone();
                    r.merges = meta.merges + u32::from(*merged);
                    r
                }
                Outcome::Conflict(report) => report.clone().into_result(&meta.ticket, &self.branch),
                Outcome::Rejected(why) => {
                    let mut r = super::queued(&meta.ticket);
                    r.state = LandState::Rejected;
                    r.message = Some(why.clone());
                    r.merges = meta.merges;
                    r
                }
            })
            .collect();
        let (pid, branch, holder, epoch, name) = (self.project, self.branch.clone(), hub.landing.holder.clone(), self.epoch, self.name.clone());
        let old = b.old_tip.map(|t| t.hex());
        let new = b.after.tip.map(|t| t.hex());
        let seqs: Vec<i64> = b.rows.iter().map(|r| r.seq).collect();
        let snapshots: Vec<String> = b.snapshots.iter().map(ObjectId::hex).collect();
        let from = b.old_tip.filter(|_| moved).map(|t| (t, Record { landed: t, change: None }));
        let rows: BTreeMap<ObjectId, ObjectId> = b.landings.iter().chain(from.iter()).map(|(s, r)| (*s, r.landed)).collect();
        let ls: Vec<String> = rows.keys().map(ObjectId::hex).collect();
        let ll: Vec<String> = rows.values().map(ObjectId::hex).collect();
        let recorded: HashMap<ObjectId, (Vec<ObjectId>, i64)> = {
            let hex: Vec<String> = b.landings.iter().filter(|(_, r)| r.change.is_some()).map(|(sid, _)| sid.hex()).collect();
            let rows: Vec<(String, i64)> = match hex.is_empty() {
                true => Vec::new(),
                false => {
                    sqlx::query_as("SELECT id, author FROM snapshots WHERE project_id = $1 AND id = ANY($2) AND author <> 0")
                        .bind(self.project)
                        .bind(&hex)
                        .fetch_all(&hub.db)
                        .await?
                }
            };
            rows.into_iter().filter_map(|(id, a)| Some((ObjectId::from_hex(&id).ok()?, (Vec::new(), a)))).collect()
        };
        let mut snap_authors: HashMap<ObjectId, i64> = HashMap::new();
        let (mut cc, mut ca, mut cl) = (Vec::new(), Vec::new(), Vec::new());
        for (sid, r) in &b.landings {
            if let Some(c) = &r.change {
                if let Some(a) = super::snapshot_author(hub, self.project, *sid, &recorded).await? {
                    snap_authors.insert(r.landed, a);
                    cc.push(c.clone());
                    ca.push(a);
                    cl.push(r.landed.hex());
                }
            }
        }
        let snapshot_authors: Vec<i64> = b.snapshots.iter().map(|s| snap_authors.get(s).copied().unwrap_or(0)).collect();
        let lineage = b.after.lineage;
        let mut recorded = true;
        if moved && !b.merged.is_empty() {
            match super::reached(hub, self.project, &self.branch, b.merged.clone(), b.old_tip).await? {
                Some((l, (c, a, s))) if l == lineage => {
                    cc.extend(c);
                    ca.extend(a);
                    cl.extend(s);
                }
                _ => recorded = false,
            }
        }
        let mk: Vec<String> = b.memos.iter().map(|m| m.0.clone()).collect();
        let mr: Vec<String> = b.memos.iter().map(|m| m.1.hex()).collect();
        let mp: Vec<String> = b.memos.iter().map(|m| m.2.hex()).collect();
        let mc: Vec<bool> = b.memos.iter().map(|m| m.3).collect();
        let accept = b.accept.clone();
        let policy_text_update = b.policy_text_update.clone();
        let rules_landing = match (moved, b.after.tip, b.rules_file.clone()) {
            (true, Some(new), Some(file)) => Some(crate::prs::state::Landing {
                old: b.old_tip,
                new,
                file,
                fast_forward: true,
            }),
            _ => None,
        };
        let landed = b.outcomes.iter().filter(|o| matches!(o, Outcome::Landed { .. })).count();
        let landed_prs: Vec<(String, i32, i64)> = b
            .rows
            .iter()
            .zip(&b.outcomes)
            .filter_map(|(meta, o)| match (o, &meta.pr) {
                (Outcome::Landed { .. }, Some((id, revision))) => Some((id.clone(), *revision, meta.person_id)),
                _ => None,
            })
            .collect();
        let tx_landed_prs = landed_prs.clone();
        let active_agents: Vec<(i64, String, (i64, i64))> = b
            .rows
            .iter()
            .zip(&b.outcomes)
            .filter_map(|(meta, o)| match (o, &meta.agent_session) {
                (Outcome::Landed { .. }, Some(sh)) => Some((meta.person_id, sh.clone(), meta.epochs)),
                _ => None,
            })
            .collect();
        let has_active_user_entries = b
            .rows
            .iter()
            .zip(&b.outcomes)
            .any(|(meta, o)| meta.user_entry && matches!(o, Outcome::Landed { .. }));
        let active_review_checks: Vec<EntryReviewCheck> = b
            .rows
            .iter()
            .zip(&b.outcomes)
            .filter_map(|(meta, o)| match (o, &meta.review_check) {
                (Outcome::Landed { .. }, Some(rc)) => Some(rc.clone()),
                _ => None,
            })
            .collect();
        let review_guard = b.review_guard.clone();
        let old_tip_id = b.old_tip;
        let tx_results = results.clone();
        let tx_asks = Arc::new(AtomicU64::new(0));
        let run_asks = tx_asks.clone();
        let stored_outside = stored.clone();
        let writers_seen: Arc<std::sync::Mutex<(Vec<i64>, bool)>> = Arc::default();
        let tx_writers = writers_seen.clone();
        let tx_hub = hub.clone();
        let mut run = tx_fn(move |c| {
            let (ls, ll, mc, cc, ca, cl, snapshot_authors, active_agents, rules_landing, active_review_checks, review_guard) = (
                ls.clone(),
                ll.clone(),
                mc.clone(),
                cc.clone(),
                ca.clone(),
                cl.clone(),
                snapshot_authors.clone(),
                active_agents.clone(),
                rules_landing.clone(),
                active_review_checks.clone(),
                review_guard.clone(),
            );
            let (branch, holder, old, new, seqs, snapshots, mk, mr, mp, accept, policy_text_update, name, mut results) = (
                branch.clone(),
                holder.clone(),
                old.clone(),
                new.clone(),
                seqs.clone(),
                snapshots.clone(),
                mk.clone(),
                mr.clone(),
                mp.clone(),
                accept.clone(),
                policy_text_update.clone(),
                name.clone(),
                tx_results.clone(),
            );
            let landed_prs = tx_landed_prs.clone();
            let run_asks = run_asks.clone();
            let stored = stored.clone();
            let writers_seen = tx_writers.clone();
            let store_wait = tx_hub.clone();
            Box::pin(async move {
                let store_wait = &store_wait.landing.stats.store_wait_us;
                run_asks.store(0, Ordering::Relaxed);
                let held = sqlx::query(&format!(
                    "UPDATE landing_leases SET expires_at = {DB_NOW} + $5, served = served + $6 \
                     WHERE project_id = $1 AND branch = $2 AND holder = $3 AND epoch = $4"
                ))
                .bind(pid)
                .bind(&branch)
                .bind(&holder)
                .bind(epoch)
                .bind(LEASE_MS)
                .bind(seqs.len() as i64)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if held != 1 {
                    return Err(Error::conflict(LEASE_LOST));
                }
                if !active_agents.is_empty() {
                    let pairs: Vec<(i64, String)> = active_agents
                        .iter()
                        .map(|(p, sh, _)| (*p, sh.clone()))
                        .collect();
                    if !crate::auth::verify_agent_sessions_batch(&mut *c, pid, &pairs).await? {
                        return Err(Error::conflict(MOVED));
                    }
                    let mut person_ids: Vec<i64> = active_agents.iter().map(|(p, _, _)| *p).collect();
                    person_ids.sort_unstable();
                    person_ids.dedup();
                    let epoch_rows: Vec<(i64, i64, i64)> = sqlx::query_as(
                        "SELECT project_id, person_id, epoch FROM access_epochs \
                         WHERE (project_id = 0 AND person_id = ANY($1)) OR (project_id = $2 AND person_id = 0)",
                    )
                    .bind(&person_ids)
                    .bind(pid)
                    .fetch_all(&mut *c)
                    .await?;
                    let mut proj_epoch = 0i64;
                    let mut person_epochs = std::collections::HashMap::with_capacity(person_ids.len());
                    for (ep_proj, ep_person, ep_val) in epoch_rows {
                        if ep_proj == pid && ep_person == 0 {
                            proj_epoch = ep_val;
                        } else if ep_proj == 0 {
                            person_epochs.insert(ep_person, ep_val);
                        }
                    }
                    for (person_id, _, expected_epochs) in &active_agents {
                        let cur = (person_epochs.get(person_id).copied().unwrap_or(0), proj_epoch);
                        if cur != *expected_epochs {
                            return Err(Error::conflict(MOVED));
                        }
                    }
                }
                let n = match &old {
                    Some(_) => sqlx::query(
                        "UPDATE branches SET target = $1, changes_recorded = changes_recorded AND $6 \
                         WHERE project_id = $2 AND name = $3 AND target = $4 AND lineage = $5 AND hidden_for_embargo IS NULL",
                    )
                    .bind(&new)
                    .bind(pid)
                    .bind(&branch)
                    .bind(&old)
                    .bind(lineage)
                    .bind(recorded)
                    .execute(&mut *c)
                    .await?
                    .rows_affected(),
                    None => {
                        let there: Option<i64> =
                            sqlx::query_scalar("SELECT lineage FROM branches WHERE project_id = $1 AND name = $2 AND hidden_for_embargo IS NULL")
                                .bind(pid)
                                .bind(&branch)
                                .fetch_optional(&mut *c)
                                .await?;
                        u64::from(there.is_none())
                    }
                };
                if n != 1 {
                    return Err(Error::conflict(MOVED));
                }
                let rules_change = match &rules_landing {
                    Some(l) => crate::prs::state::changes_rules(&mut *c, pid, l).await?,
                    None => false,
                };
                if rules_change || accept.is_some() || policy_text_update.is_some() {
                    crate::prs::close_review_gate(&mut *c, pid).await?;
                } else if has_active_user_entries && review_guard.is_some() {
                    let look = !writers_seen.lock().unwrap().1;
                    let writers = crate::prs::review_gate::share_review_gate(&mut *c, pid, look).await?;
                    if !writers.is_empty() {
                        writers_seen.lock().unwrap().0 = writers;
                        return Err(Error::conflict(REVIEW_WRITERS));
                    }
                }
                if has_active_user_entries {
                    if let Some(guard) = &review_guard {
                        let cur_proj_epoch: i64 = sqlx::query_scalar(
                            "SELECT COALESCE((SELECT epoch FROM access_epochs WHERE project_id = $1 AND person_id = 0), 0)",
                        )
                        .bind(pid)
                        .fetch_one(&mut *c)
                        .await?;
                        if cur_proj_epoch != guard.project_epoch {
                            return Err(Error::conflict(MOVED));
                        }
                        if !crate::prs::rules_unchanged_in_tx(&mut *c, pid, &branch, old_tip_id, &guard.ctx).await? {
                            return Err(Error::conflict(MOVED));
                        }
                        if !guard.reverted_twice && crate::bisect::has_reverted_twice(&mut *c, pid).await? {
                            return Err(Error::conflict(MOVED));
                        }
                        if guard.protected || guard.reverted_twice {
                            let items: Vec<crate::prs::LandingReview<'_>> = active_review_checks
                                .iter()
                                .map(|rc| crate::prs::LandingReview {
                                    project: &rc.project,
                                    viewer: &rc.viewer,
                                    diff: &rc.diff,
                                    claim: rc.claim.as_ref(),
                                })
                                .collect();
                            let answers = crate::prs::verify_landing_reviews(
                                &mut *c,
                                pid,
                                &branch,
                                &guard.ctx.rules,
                                &items,
                                guard.protected,
                                guard.reverted_twice,
                                &run_asks,
                            )
                            .await?;
                            if answers.iter().any(|a| a.is_err()) {
                                return Err(Error::conflict(MOVED));
                            }
                        }
                    }
                }
                if let Some(l) = &rules_landing {
                    crate::prs::state::record_landing(&mut *c, pid, l).await?;
                }
                if let Some(text) = &accept {
                    crate::perm::accept_policy(&mut *c, pid, text).await?;
                    if let Some(p) = crate::perm::load_project(&mut *c, &name).await? {
                        for r in results.iter_mut().filter(|r| r.state == LandState::Landed) {
                            r.warnings = crate::perm::accepted_listing(&p);
                        }
                    }
                } else if let Some(text) = &policy_text_update {
                    sqlx::query("UPDATE projects SET policy_text = $1 WHERE id = $2")
                        .bind(text)
                        .bind(pid)
                        .execute(&mut *c)
                        .await?;
                }
                let now_ms = veil_core::now_millis();
                let states: Vec<String> = results
                    .iter()
                    .map(|r| state_name(r.state).to_string())
                    .collect();
                let texts: Vec<String> = results.iter().map(|r| serde_json::to_string(r).unwrap_or_default()).collect();
                let dones: Vec<i64> = vec![now_ms; results.len()];
                let n = sqlx::query(
                    "UPDATE landing_queue AS q \
                     SET state = v.state, result = v.result, done_at = v.done_at \
                     FROM unnest($3::BIGINT[], $4::TEXT[], $5::TEXT[], $6::BIGINT[]) AS v(seq, state, result, done_at) \
                     WHERE q.project_id = $1 AND q.branch = $2 AND q.seq = v.seq AND q.state = 'queued'",
                )
                .bind(pid)
                .bind(&branch)
                .bind(&seqs)
                .bind(&states)
                .bind(&texts)
                .bind(&dones)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n != seqs.len() as u64 {
                    return Err(Error::conflict(MOVED));
                }
                let mut marked: Vec<bool> = Vec::with_capacity(landed_prs.len());
                for (id, revision, _) in &landed_prs {
                    let n = crate::prs::mark_landed(&mut *c, pid, id, *revision, now_ms).await?;
                    marked.push(n);
                }
                if !snapshots.is_empty() {
                    sqlx::query(
                        "INSERT INTO snapshots (project_id, id, author) SELECT $1, s, a FROM unnest($2::TEXT[], $3::BIGINT[]) AS v(s, a) \
                         ON CONFLICT (project_id, id) DO UPDATE SET author = EXCLUDED.author WHERE snapshots.author = 0",
                    )
                    .bind(pid)
                    .bind(&snapshots)
                    .bind(&snapshot_authors)
                    .execute(&mut *c)
                    .await?;
                }
                if !ls.is_empty() {
                    sqlx::query(
                        "INSERT INTO landings (project_id, branch, lineage, submitted, landed, at) \
                         SELECT $1, $5, $6, s, l, $4 FROM unnest($2::TEXT[], $3::TEXT[]) AS v(s, l) \
                         ON CONFLICT (project_id, branch, lineage, submitted) DO UPDATE SET landed = EXCLUDED.landed, at = EXCLUDED.at",
                    )
                    .bind(pid)
                    .bind(&ls)
                    .bind(&ll)
                    .bind(veil_core::now_millis())
                    .bind(&branch)
                    .bind(lineage)
                    .execute(&mut *c)
                    .await?;
                    sqlx::query(
                        "INSERT INTO landed_from (project_id, source, landed) SELECT $1, s, l FROM unnest($2::TEXT[], $3::TEXT[]) AS v(s, l) \
                         WHERE s <> l ON CONFLICT DO NOTHING",
                    )
                    .bind(pid)
                    .bind(&ls)
                    .bind(&ll)
                    .execute(&mut *c)
                    .await?;
                }
                if !cc.is_empty() {
                    crate::landing::record_changes(&mut *c, pid, &branch, lineage, &cc, &ca, &cl).await?;
                }
                if !mk.is_empty() {
                    let stored: Vec<(String, String)> = sqlx::query_as(
                        "INSERT INTO projections (project_id, view_key, real_id, projected_id, created_at, collapsed) \
                         SELECT $1, k, r, p, $5, c FROM unnest($2::TEXT[], $3::TEXT[], $4::TEXT[], $6::BOOL[]) AS v(k, r, p, c) ON CONFLICT DO NOTHING \
                         RETURNING view_key, real_id",
                    )
                    .bind(pid)
                    .bind(&mk)
                    .bind(&mr)
                    .bind(&mp)
                    .bind(veil_core::now_millis())
                    .bind(&mc)
                    .fetch_all(&mut *c)
                    .await?;
                    if stored.len() < mk.len() {
                        let have: Vec<(String, String, String)> = sqlx::query_as(
                            "SELECT p.view_key, p.real_id, p.projected_id FROM projections p \
                             JOIN unnest($2::TEXT[], $3::TEXT[]) AS v(k, r) ON p.view_key = v.k AND p.real_id = v.r WHERE p.project_id = $1",
                        )
                        .bind(pid)
                        .bind(&mk)
                        .bind(&mr)
                        .fetch_all(&mut *c)
                        .await?;
                        let ours: HashMap<(&str, &str), &str> =
                            mk.iter().zip(&mr).zip(&mp).map(|((k, r), p)| ((k.as_str(), r.as_str()), p.as_str())).collect();
                        if have.iter().any(|(k, r, p)| ours.get(&(k.as_str(), r.as_str())).is_some_and(|o| o != p)) {
                            return Err(Error::conflict(MEMO_RACE));
                        }
                    }
                }
                sqlx::query("INSERT INTO audit_log (project_id, at, actor, action, details) VALUES ($1, $2, NULL, 'land', $3)")
                    .bind(pid)
                    .bind(veil_core::now_millis())
                    .bind(format!("{landed} of {} landed on {branch}", seqs.len()))
                    .execute(&mut *c)
                    .await?;
                let waited = Instant::now();
                let r = tokio::time::timeout(STORE_IN_TRANSACTION, Storing::wait(&stored)).await;
                spent(store_wait, waited);
                match r {
                    Ok(r) => r?,
                    Err(_) => return Err(Error::conflict(STORE_SLOW)),
                }
                Ok((results, marked))
            })
        });
        let r = loop {
            let t = Instant::now();
            let r = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, &mut run).await;
            spent(&hub.landing.stats.tx_us, t);
            match r {
                Err(Error::Api { code: "conflict", message, .. }) if message == STORE_SLOW => {
                    let t = Instant::now();
                    Storing::wait(&stored_outside).await?;
                    spent(&hub.landing.stats.store_wait_us, t);
                }
                Err(Error::Api { code: "conflict", message, .. }) if message == REVIEW_WRITERS => {
                    let ids = std::mem::take(&mut writers_seen.lock().unwrap().0);
                    crate::prs::review_gate::wait_review_writers(&hub.db, pid, &ids).await?;
                    writers_seen.lock().unwrap().1 = true;
                }
                r => break r,
            }
        };
        let (results, marked_prs) = match r {
            Ok(r) => {
                hub.commits.count(crate::db::Commit::LandBatch);
                let read = b.review_guard.as_ref().map_or(0, |g| g.asks);
                hub.landing.stats.review_asks.fetch_add(read + tx_asks.load(Ordering::Relaxed), Ordering::Relaxed);
                r
            }
            Err(Error::Api { code: "conflict", message, .. }) if message == LEASE_LOST => {
                hub.landing.stats.lease_lost.fetch_add(1, Ordering::Relaxed);
                return Ok(Committed::LeaseLost);
            }
            Err(Error::Api { code: "conflict", message, .. }) if message == MOVED => return Ok(Committed::Moved),
            Err(Error::Api { code: "conflict", message, .. }) if message == MEMO_RACE => {
                hub.landing.stats.memo_races.fetch_add(1, Ordering::Relaxed);
                let keys: Vec<String> = b.memos.iter().map(|m| m.0.clone()).collect::<BTreeSet<_>>().into_iter().collect();
                let reals: Vec<ObjectId> = b.memos.iter().map(|m| m.1).collect::<BTreeSet<_>>().into_iter().collect();
                let stored = memos(hub, self.project, &keys, &reals).await?;
                self.won.lock().unwrap().extend(stored);
                return Ok(Committed::Moved);
            }
            Err(e) => return Err(e),
        };
        for s in &b.snapshots {
            hub.caches.put_committed(self.project, s);
        }
        for (k, real, proj, collapsed) in &b.memos {
            hub.caches.put_memo_row(self.project, k, real, proj, *collapsed);
        }
        if moved {
            hub.caches.tips_moved(self.project);
            crate::derive::landed(hub, self.project, vec![self.branch.clone()]);
        }
        let st = &hub.landing.stats;
        let conflicts = b.outcomes.iter().filter(|o| matches!(o, Outcome::Conflict(_))).count() as u64;
        let rejected = b.outcomes.iter().filter(|o| matches!(o, Outcome::Rejected(_))).count() as u64;
        st.kept.store(b.after.keys.len() as u64, Ordering::Relaxed);
        st.batches.fetch_add(1, Ordering::Relaxed);
        st.landed.fetch_add(landed as u64, Ordering::Relaxed);
        st.conflicts.fetch_add(conflicts, Ordering::Relaxed);
        st.rejected.fetch_add(rejected, Ordering::Relaxed);
        st.commit_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        hub.limits.health.record(
            self.project,
            &crate::limits::health::Counts {
                landings: landed as u64,
                landing_batches: 1,
                landing_conflicts: conflicts,
                landing_rejected: rejected,
                ..Default::default()
            },
        );
        for outcome in &b.outcomes {
            if let Outcome::Landed { merged: true, .. } = outcome {
                st.merging.fetch_add(1, Ordering::Relaxed);
            }
        }
        if hub.events.has_subscribers(self.project) {
            for (meta, r) in b.rows.iter().zip(results.iter()) {
                let (ev, st_str) = match r.state {
                    LandState::Landed => ("land.landed", "landed"),
                    LandState::Conflict => ("land.conflict", "conflict"),
                    LandState::Rejected => ("land.rejected", "rejected"),
                    LandState::Queued => ("land.queued", "queued"),
                };
                let mut ev_r = r.clone();
                if ev_r.change_id.is_none() {
                    ev_r.change_id = meta.change_id;
                }
                if ev_r.state == LandState::Landed && ev_r.onto.is_none() {
                    ev_r.onto = ev_r.landed.last().copied().or(b.after.tip);
                }
                crate::events::emit_ticket(hub, self.project, &self.branch, meta.person_id, ev, st_str, ev_r).await;
            }
            if moved {
                if let Some(new_tip) = b.after.tip {
                    crate::events::emit_moved(hub, self.project, &self.branch, b.old_tip, new_tip, &b.snapshots).await;
                }
            }
        }
        let terminal: Vec<(String, LandResult)> = b
            .rows
            .iter()
            .zip(results.iter())
            .map(|(m, r)| (m.ticket.clone(), r.clone()))
            .collect();
        let has_revert = terminal.iter().any(|(t, _)| t.starts_with("revert-"));
        let cleanups: Vec<_> = landed_prs
            .into_iter()
            .zip(marked_prs)
            .map(|((id, revision, person), marked)| {
                let (hub, project) = (hub.clone(), self.project);
                tokio::spawn(async move { crate::prs::pr_landed(&hub, project, &id, revision, person, marked).await })
            })
            .collect();
        if !cleanups.is_empty() {
            let _ = tokio::time::timeout(PR_CLEANUP_WAIT, async {
                for h in cleanups {
                    let _ = h.await;
                }
            })
            .await;
        }
        hub.landing.resolve(terminal);
        if has_revert {
            let _ = crate::bisect::sync_revert_outcome(hub, self.project, &self.branch).await;
        }
        Ok(Committed::Ok)
    }
}

async fn memos(hub: &Hub, project: i64, keys: &[String], reals: &[ObjectId]) -> Result<HashMap<(String, ObjectId), ObjectId>> {
    let mut out = HashMap::new();
    let mut missing = false;
    for k in keys {
        for r in reals {
            match hub.caches.memo(project, k, r) {
                Some(p) => {
                    out.insert((k.clone(), *r), p);
                }
                None => missing = true,
            }
        }
    }
    if !missing {
        return Ok(out);
    }
    let hex: Vec<String> = reals.iter().map(ObjectId::hex).collect();
    let rows: Vec<(String, String, String, bool)> = sqlx::query_as(
        "SELECT view_key, real_id, projected_id, collapsed FROM projections WHERE project_id = $1 AND view_key = ANY($2) AND real_id = ANY($3)",
    )
    .bind(project)
    .bind(keys)
    .bind(&hex)
    .fetch_all(&hub.db)
    .await?;
    for (k, r, p, collapsed) in rows {
        if let (Ok(r), Ok(p)) = (ObjectId::from_hex(&r), ObjectId::from_hex(&p)) {
            hub.caches.put_memo_row(project, &k, &r, &p, collapsed);
            out.insert((k, r), p);
        }
    }
    Ok(out)
}

const LEASE_LOST: &str = "the landing lease was lost";
const MOVED: &str = "the branch moved under the landing service";
const STORE_SLOW: &str = "the batch's objects are still being stored";
const REVIEW_WRITERS: &str = "the review gate's writers come first";
const STORE_IN_TRANSACTION: Duration = Duration::from_millis(LEASE_MS as u64 / 2);
const RESET: &str = "the branch was reset since this change was submitted (a forced push, or deleted and made again): submit it again";
const STORE_FAILED: &str = "storing the batch's objects";
const STORE_RETRY: Duration = Duration::from_millis(250);
const MEMO_RACE: &str = "a projection memo was stored meanwhile with another value";

fn state_name(s: LandState) -> &'static str {
    match s {
        LandState::Queued => "queued",
        LandState::Landed => "landed",
        LandState::Conflict => "conflict",
        LandState::Rejected => "rejected",
    }
}

#[allow(clippy::too_many_arguments)]
fn project_onto(
    src: &Source,
    who: &As,
    k: &str,
    x: ObjectId,
    pp: ObjectId,
    memo: &HashMap<(String, ObjectId), ObjectId>,
    origins: &HashMap<ObjectId, ObjectId>,
    committed_preds: &HashSet<ObjectId>,
    withheld_preds: &HashSet<ObjectId>,
    identity: &veil_core::Identity,
) -> Result<Option<(ObjectId, Option<Bytes>, bool)>> {
    if let Some(px) = memo.get(&(k.to_string(), x)) {
        return Ok(Some((*px, None, false)));
    }
    let s = src.snapshot(&x)?;
    let mut pparents = vec![pp];
    for p in s.parents.iter().skip(1) {
        let Some(q) = memo.get(&(k.to_string(), *p)) else { return Ok(None) };
        if !pparents.contains(q) {
            pparents.push(*q);
        }
    }
    let root = sync::root_snapshot_id();
    let mut ppreds = Vec::new();
    for pred in &s.predecessors {
        if *pred == root || !committed_preds.contains(pred) || withheld_preds.contains(pred) {
            if !ppreds.contains(pred) {
                ppreds.push(*pred);
            }
            continue;
        }
        let Some(q) = memo.get(&(k.to_string(), *pred)) else { return Ok(None) };
        if src.snapshot(q)?.change_id == src.snapshot(pred)?.change_id && !ppreds.contains(q) {
            ppreds.push(*q);
        }
    }
    let mut pattempts = Vec::with_capacity(s.attempts.len());
    for a in &s.attempts {
        let Some(q) = memo.get(&(k.to_string(), *a)) else { return Ok(None) };
        pattempts.push(*q);
    }
    let view = who.project.view(&who.viewer);
    let (px, raw) = sync::project_one(src, &view, x, &s, pparents, ppreds, pattempts, origins.get(&x).copied(), identity)?;
    Ok(Some((px, raw, true)))
}

struct Read {
    snaps: Vec<Arc<Snapshot>>,
    sets: Vec<Vec<Change>>,
    base_trees: Vec<ObjectId>,
}

fn read_entry(src: &Source, stack: &[Entry]) -> veil_core::Result<Read> {
    let snaps: Vec<Arc<Snapshot>> = stack.iter().map(|e| src.snapshot(&e.id)).collect::<veil_core::Result<_>>()?;
    let mut sets: Vec<Vec<Change>> = Vec::new();
    let mut base_trees: Vec<ObjectId> = Vec::new();
    for (e, s) in stack.iter().zip(&snaps) {
        let against = if s.parents.get(1..).is_some_and(|o| o.contains(&e.base)) { e.base } else { s.parents[0] };
        let old = src.snapshot(&against)?.tree;
        sets.push(edits::edit_set(src, s.tree, old)?);
        base_trees.push(old);
    }
    Ok(Read { snaps, sets, base_trees })
}

fn spent(counter: &std::sync::atomic::AtomicU64, t: Instant) {
    counter.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
}

fn build_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get()).min(8)
}

const READ_THREADS: usize = 32;
const READ_LEAST: usize = 2;

fn on_threads<T: Sync, R: Send>(items: &[T], threads: usize, least: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let per = items.len().div_ceil(threads.max(1)).max(least);
    if threads < 2 || items.len() <= per {
        return items.iter().map(f).collect();
    }
    let f = &f;
    std::thread::scope(|s| {
        let parts: Vec<_> = items.chunks(per).map(|part| crate::spawn_scoped(s, move || part.iter().map(f).collect::<Vec<R>>())).collect();
        parts.into_iter().flat_map(|h| h.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))).collect()
    })
}

fn read_ahead(src: &Source, entries: &[Prepared], threads: usize) -> Vec<Option<Read>> {
    match threads {
        0 | 1 => entries.iter().map(|_| None).collect(),
        _ => on_threads(entries, threads.max(READ_THREADS), READ_LEAST, |p| read_entry(src, &p.row.stack).ok()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build(
    hub: Arc<Hub>,
    rt: tokio::runtime::Handle,
    project: i64,
    branch: &str,
    default_tip: Option<ObjectId>,
    inputs: Inputs,
    on: State,
    threads: usize,
) -> Result<Built> {
    let mut src = Source {
        hub: hub.clone(),
        project,
        rt,
        pending: (*on.made).clone(),
        staged: None,
    };
    let Inputs { entries, attach, mut memo, origins, landed, committed_preds, withheld_preds, review_guard } = inputs;
    let mut b = Built {
        rows: Vec::new(),
        outcomes: Vec::new(),
        objects: Vec::new(),
        bytes: 0,
        flushes: 0,
        made: 0,
        snapshots: Vec::new(),
        merged: Vec::new(),
        landings: Vec::new(),
        memos: Vec::new(),
        clean_snaps: HashSet::new(),
        old_tip: on.tip,
        after: on.clone(),
        alone: false,
        merge_read: 0,
        accept: None,
        policy_text_update: None,
        rules_file: None,
        review_guard,
        conflicts: Vec::new(),
    };
    for (k, who, at, m) in attach {
        let mut p = m;
        let mut made = Vec::new();
        let mut ok = true;
        for x in on.recent.iter().skip(at + 1) {
            match project_onto(&src, &who, &k, *x, p, &memo, &origins, &committed_preds, &withheld_preds, &hub.identity)? {
                Some((px, raw, new)) => {
                    if let Some(raw) = &raw {
                        src.pending.insert(px, raw.clone());
                    }
                    if new {
                        made.push((*x, px, raw, px == p));
                    }
                    p = px;
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        for (x, px, raw, collapsed) in made {
            if let Some(raw) = raw {
                b.object(&mut src, px, raw);
            }
            memo.insert((k.clone(), x), px);
            b.memos.push((k.clone(), x, px, collapsed));
            hub.landing.stats.projected.fetch_add(1, Ordering::Relaxed);
        }
        b.flush(&hub, &mut src, on.made_bytes)?;
        b.after.keys.insert(k, Kept { who, at: p });
        hub.landing.stats.attached.fetch_add(1, Ordering::Relaxed);
    }
    let t = Instant::now();
    let read = read_ahead(&src, &entries, threads);
    spent(&hub.landing.stats.read_us, t);
    for (p, read) in entries.into_iter().zip(read) {
        if b.alone {
            break;
        }
        if !b.rows.is_empty() && on.made_bytes + b.made >= BATCH_BYTES {
            break;
        }
        let mark = (b.objects.len(), b.bytes, b.snapshots.len(), b.memos.len(), b.landings.len(), b.flushes);
        let merged = b.merged.len();
        let last_cid = match &read {
            Some(r) => r.snaps.last().map(|s| s.change_id),
            None => p.row.stack.last().and_then(|e| src.snapshot(&e.id).ok().map(|s| s.change_id)),
        };
        let user_entry = !p.row.ticket.starts_with("revert-");
        let row = RowMeta {
            seq: p.row.seq,
            ticket: p.row.ticket.clone(),
            person_id: p.row.person.id,
            merges: p.row.merges,
            change_id: last_cid,
            agent_session: p.row.agent_session.clone(),
            epochs: p.epochs,
            user_entry,
            review_check: p.review_check.clone(),
            pr: match p.row.stack.first().and_then(|e| e.review.as_ref()) {
                Some(super::ReviewClaim::Pr { id, revision, .. }) => Some((id.clone(), *revision)),
                _ => None,
            },
        };
        let rollback_objects = |b: &mut Built, src: &mut Source, mark: (usize, usize, usize, usize, usize, usize)| {
            if b.flushes == mark.5 {
                let rolled = b.objects.split_off(mark.0);
                for (id, _) in rolled {
                    if !on.made.contains_key(&id) && !b.after.made.contains_key(&id) && !b.objects.iter().any(|(k, _)| *k == id) {
                        src.pending.remove(&id);
                    }
                }
                b.bytes = mark.1;
            } else {
                for (id, _) in b.objects.drain(..) {
                    if !on.made.contains_key(&id) && !b.after.made.contains_key(&id) {
                        src.pending.remove(&id);
                    }
                }
                b.bytes = 0;
            }
        };
        let outcome = match entry(
            &hub,
            &mut src,
            branch,
            default_tip,
            &p,
            read,
            &mut b,
            &mut memo,
            &origins,
            &landed,
            &committed_preds,
            &withheld_preds,
            on.made_bytes,
        ) {
            Ok(Some(o)) => o,
            Ok(None) => {
                rollback_objects(&mut b, &mut src, mark);
                b.snapshots.truncate(mark.2);
                b.merged.truncate(merged);
                b.memos.truncate(mark.3);
                b.landings.truncate(mark.4);
                break;
            }
            Err(e) => {
                eprintln!("veil-server: landing ticket {} of project {project}: {e:?}", p.row.ticket);
                Outcome::Rejected("the server could not land this change (an error it logged); submit it again".into())
            }
        };
        if !matches!(outcome, Outcome::Landed { .. }) {
            rollback_objects(&mut b, &mut src, mark);
            b.snapshots.truncate(mark.2);
            b.merged.truncate(merged);
            b.memos.truncate(mark.3);
            b.landings.truncate(mark.4);
            if b.alone && b.rows.is_empty() {
                b.alone = false;
                b.accept = None;
                b.policy_text_update = None;
                b.rules_file = None;
            }
        }
        b.rows.push(row);
        b.outcomes.push(outcome);
    }
    let asks = std::mem::take(&mut b.conflicts);
    let t = Instant::now();
    let reports = on_threads(&asks, threads, 1, |(_, ask)| ask.report(&src));
    spent(&hub.landing.stats.conflict_us, t);
    for ((at, _), report) in asks.iter().zip(reports) {
        b.outcomes[*at] = match report {
            Ok(r) => Outcome::Conflict(r),
            Err(e) => {
                eprintln!("veil-server: landing ticket {} of project {project}: {e:?}", b.rows[*at].ticket);
                Outcome::Rejected("the server could not land this change (an error it logged); submit it again".into())
            }
        };
    }
    if b.objects.is_empty() {
        b.after.made = Arc::default();
        b.after.made_bytes = 0;
    } else {
        b.after.made = Arc::new(b.objects.iter().cloned().collect());
        b.after.made_bytes = b.bytes;
    }
    Ok(b)
}

#[allow(clippy::too_many_arguments)]
fn entry(
    hub: &Arc<Hub>,
    src: &mut Source,
    branch: &str,
    default_tip: Option<ObjectId>,
    p: &Prepared,
    read: Option<Read>,
    b: &mut Built,
    memo: &mut HashMap<(String, ObjectId), ObjectId>,
    origins: &HashMap<ObjectId, ObjectId>,
    landed_before: &HashMap<ObjectId, Record>,
    committed_preds: &HashSet<ObjectId>,
    withheld_preds: &HashSet<ObjectId>,
    before: usize,
) -> Result<Option<Outcome>> {
    let Some(tip) = b.after.tip else { return Ok(Some(Outcome::Rejected(format!("there is no branch '{branch}'")))) };
    let who = match &p.who {
        Ok(a) => a.clone(),
        Err(why) => return Ok(Some(Outcome::Rejected(why.clone()))),
    };
    if p.row.stack.is_empty() {
        return Ok(Some(Outcome::Rejected("nothing to land".into())));
    }
    if p.row.lineage != b.after.lineage {
        return Ok(Some(Outcome::Rejected(RESET.into())));
    }
    let Read { snaps, sets, base_trees } = match read {
        Some(r) => r,
        None => read_entry(src, &p.row.stack)?,
    };
    let as_merge = |s: &Snapshot, base: ObjectId| {
        s.embargo.is_none()
            && !p.row.ticket.starts_with("embargo-")
            && s.parents.len() > 1
            && !s.parents[1..].contains(&base)
    };
    let view = who.project.view(&who.viewer);
    let default = branch == who.project.default_branch;
    let t = Instant::now();
    if p.recheck || p.row.merges > 0 || view.is_agent() {
        for ((s, set), e) in snaps.iter().zip(&sets).zip(&p.row.stack) {
            let against = if s.parents.get(1..).is_some_and(|o| o.contains(&e.base)) { e.base } else { s.parents[0] };
            if view.is_agent() {
                match sync::agent_tip(src, &view, default, Some(against), e.id)? {
                    Some(sync::AgentTip::Narrowed) => return Ok(Some(Outcome::Rejected(sync::NARROWED_MOVE.into()))),
                    Some(sync::AgentTip::Access) => return Ok(Some(Outcome::Rejected(sync::AGENT_ACCESS_MOVE.into()))),
                    Some(sync::AgentTip::DefaultBranch) => return Ok(Some(Outcome::Rejected(sync::AGENT_DEFAULT_BRANCH.into()))),
                    None => {}
                }
                if let Some(c) = set.iter().find(|c| veil_core::hub::agent::decides_access(&c.path)) {
                    return Ok(Some(Outcome::Rejected(format!(
                        "an agent session never changes '{}', which decides access or review",
                        c.path
                    ))));
                }
            }
            if !as_merge(s, e.base) {
                if !who.viewer.admin && set.iter().any(|c| !view.read(&c.path)) {
                    return Ok(Some(Outcome::Rejected(
                        "your access changed since this change was submitted, and it holds edits you cannot see: make it again".into(),
                    )));
                }
                if let Some(c) = set.iter().find(|c| !view.write(&c.path)) {
                    if !view.within_narrowing(&c.path) {
                        return Ok(Some(Outcome::Rejected(sync::NARROWED_MOVE.into())));
                    }
                    return Ok(Some(Outcome::Rejected(format!("you may not write '{}'", c.path))));
                }
            }
        }
    }
    for (e, set) in p.row.stack.iter().zip(&sets) {
        let mut landed = sync::Landed::new(default_tip, e.id);
        for c in set.iter().filter(|c| !view.write(&c.path)) {
            if landed.holds(src, &mut sync::PushRows::default(), &c.path, c.new.as_ref())? {
                continue;
            }
            if !view.within_narrowing(&c.path) {
                return Ok(Some(Outcome::Rejected(sync::NARROWED_MOVE.into())));
            }
            if !view.read(&c.path) {
                return Ok(Some(Outcome::Rejected("you may not land changes outside your view".into())));
            }
            return Ok(Some(Outcome::Rejected(format!("you may not write '{}'", c.path))));
        }
    }
    spent(&hub.landing.stats.write_rule_us, t);
    if let Some(why) = &p.review_refusal {
        return Ok(Some(Outcome::Rejected(why.clone())));
    }
    if sets.iter().flatten().any(|c| c.path == POLICY_FILE || c.path == RULES_FILE) {
        if !b.rows.is_empty() {
            return Ok(None);
        }
        b.alone = true;
    }
    let mut chain = tip;
    let tip_tree = src.snapshot(&tip)?.tree;
    let mut chain_tree = tip_tree;
    let mut stack_base: Option<(ObjectId, ObjectId)> = None;
    let mut landed: Vec<(ObjectId, Arc<Snapshot>)> = Vec::new();
    let mut reals: Vec<ObjectId> = Vec::new();
    let last_cid = snaps.last().map(|s| s.change_id);
    let mut merged = false;
    for (i, s) in snaps.iter().enumerate() {
        let e = &p.row.stack[i];
        let sid = e.id;
        let set = &sets[i];
        let earlier = b
            .landings
            .iter()
            .rev()
            .find(|l| l.0 == sid || (p.row.merges > 0 && s.predecessors.contains(&l.0)))
            .map(|l| l.1.clone())
            .or_else(|| {
                landed_before
                    .get(&sid)
                    .cloned()
                    .or_else(|| (p.row.merges > 0).then(|| s.predecessors.iter().find_map(|pr| landed_before.get(pr).cloned())).flatten())
            });
        if let Some(r) = earlier {
            reals.push(r.landed);
            continue;
        }
        let parent_tree = base_trees[i];
        let against = if s.parents.get(1..).is_some_and(|o| o.contains(&e.base)) { e.base } else { s.parents[0] };
        let merge = as_merge(s, e.base);
        if merge && e.base != chain {
            return Ok(Some(Outcome::Rejected(
                "a merge lands only on the tip it was made on: merge the branch's new tip and land again".into(),
            )));
        }
        stack_base.get_or_insert((against, parent_tree));
        let mut merged_set = None;
        if edits::fast_path(src, parent_tree, chain_tree, set)?.is_some() {
            let t = Instant::now();
            let m = super::merge::merge_onto(src, &view, s.parents.len(), set, parent_tree, chain_tree)?;
            spent(&hub.landing.stats.merge_us, t);
            match m {
                Some(m) => {
                    if !b.rows.is_empty() && b.merge_read + m.read > MERGE_BYTES {
                        return Ok(None);
                    }
                    b.merge_read += m.read;
                    for (id, raw) in m.blobs {
                        b.object(src, id, raw);
                    }
                    merged_set = Some(m.set);
                    merged = true;
                }
                None => {
                    let (conflict_against, conflict_parent_tree) = if chain == tip {
                        (against, parent_tree)
                    } else {
                        stack_base.unwrap_or((against, parent_tree))
                    };
                    return Ok(Some(b.conflict(ConflictAsk {
                        who,
                        against: conflict_against,
                        parent_tree: conflict_parent_tree,
                        chain: tip,
                        chain_tree: tip_tree,
                        set: set.clone(),
                        merges: p.row.merges,
                        change_id: last_cid,
                    })));
                }
            }
        }
        let merged_here = merged_set.is_some();
        let set: &[Change] = merged_set.as_deref().unwrap_or(set);
        let mut made = HashMap::new();
        let t = Instant::now();
        let tree = match edits::apply(src, chain_tree, set, &mut made)? {
            Ok(t) => t,
            Err(edits::Blocked(_)) => {
                let (conflict_against, conflict_parent_tree) = if chain == tip {
                    (against, parent_tree)
                } else {
                    stack_base.unwrap_or((against, parent_tree))
                };
                return Ok(Some(b.conflict(ConflictAsk {
                    who,
                    against: conflict_against,
                    parent_tree: conflict_parent_tree,
                    chain: tip,
                    chain_tree: tip_tree,
                    set: sets[i].clone(),
                    merges: p.row.merges,
                    change_id: last_cid,
                })));
            }
        };
        for (id, (raw, _)) in made {
            b.object(src, id, Bytes::from(raw));
        }
        b.flush(hub, src, before)?;
        if !edits::same_edits(&edits::edit_set(src, tree, chain_tree)?, set) {
            eprintln!(
                "veil-server: BUG: the landing check failed for ticket {} (snapshot {} onto {}): not landed",
                p.row.ticket,
                sid.short(),
                chain.short()
            );
            return Ok(Some(Outcome::Rejected(
                "the server could not land this change: its landing check failed (a bug in the server, logged there)".into(),
            )));
        }
        spent(&hub.landing.stats.apply_us, t);
        let need_embargo_check = (s.embargo.is_none() && !p.row.ticket.starts_with("embargo-"))
            && ((merge && s.parents.len() > 1) || !s.attempts.is_empty());
        let check_embargo_line = |start: ObjectId, clean: &mut HashSet<ObjectId>| -> Result<bool> {
            let root = sync::root_snapshot_id();
            let mut seen: HashSet<ObjectId> = HashSet::new();
            let mut frontier: std::collections::VecDeque<ObjectId> = std::collections::VecDeque::from([start]);
            let mut has_embargo = false;
            while !frontier.is_empty() && !has_embargo {
                let mut batch = Vec::with_capacity(128);
                while batch.len() < 128 {
                    let Some(cur) = frontier.pop_front() else { break };
                    if cur == root || clean.contains(&cur) || !seen.insert(cur) {
                        continue;
                    }
                    if seen.len() > 8_192 {
                        has_embargo = true;
                        break;
                    }
                    batch.push(cur);
                }
                if has_embargo || batch.is_empty() {
                    break;
                }
                let batch_hex: Vec<String> = batch.iter().map(ObjectId::hex).collect();
                let db_rows: Vec<(String, i32)> = src
                    .rt
                    .block_on(
                        sqlx::query_as("SELECT snapshot, flags FROM graph WHERE project_id = $1 AND snapshot = ANY($2)")
                            .bind(src.project)
                            .bind(&batch_hex)
                            .fetch_all(&hub.db),
                    )
                    .map_err(Error::from)?;
                let mut in_graph: HashMap<ObjectId, i32> = HashMap::with_capacity(db_rows.len());
                for (h, f) in db_rows {
                    if let Ok(oid) = ObjectId::from_hex(&h) {
                        in_graph.insert(oid, f);
                    }
                }
                for cur in batch {
                    if let Some(&f) = in_graph.get(&cur) {
                        if f & i32::from(veil_core::graph_index::FLAG_EMBARGO_LINE) != 0 {
                            has_embargo = true;
                            break;
                        }
                        clean.insert(cur);
                        continue;
                    }
                    let asnap = src.snapshot(&cur)?;
                    if asnap.embargo.is_some() {
                        has_embargo = true;
                        break;
                    }
                    frontier.extend(asnap.parents.iter().chain(&asnap.attempts).copied());
                }
            }
            if !has_embargo {
                clean.extend(seen);
            }
            Ok(has_embargo)
        };
        let mut parents = vec![chain];
        if merge {
            if need_embargo_check {
                for &mp in &s.parents[1..] {
                    if check_embargo_line(mp, &mut b.clean_snaps)? {
                        return Ok(Some(Outcome::Rejected(
                            "cannot merge an embargo line onto a public branch".into(),
                        )));
                    }
                }
            }
            parents.extend(s.parents[1..].iter().copied());
            b.merged.extend(s.parents[1..].iter().copied());
        }
        let mut preds = if s.embargo.is_some() || p.row.ticket.starts_with("embargo-") {
            Vec::new()
        } else {
            vec![sid]
        };
        if p.row.merges > 0 && s.embargo.is_none() && !p.row.ticket.starts_with("embargo-") {
            for pr in &s.predecessors {
                if !preds.contains(pr) {
                    preds.push(*pr);
                }
            }
        }
        let attempts = if s.embargo.is_some() || p.row.ticket.starts_with("embargo-") || s.attempts.is_empty() {
            Vec::new()
        } else {
            let mut kept = Vec::with_capacity(s.attempts.len());
            for &a in &s.attempts {
                if !check_embargo_line(a, &mut b.clean_snaps)? {
                    kept.push(a);
                }
            }
            kept
        };
        let mut n = Snapshot {
            parents: parents.clone(),
            change_id: s.change_id,
            tree,
            description: s.description.clone(),
            author: s.author.clone(),
            timestamp: s.timestamp,
            predecessors: preds,
            conflicts: vec![],
            embargo: None,
            agent: s.agent.clone(),
            abandoned: None,
            attempts,
            signature: None,
        };
        n.sign(&hub.identity);
        let raw = Bytes::from(Object::Snapshot(n.clone()).encode());
        let id = ObjectId::hash(&raw);
        b.object(src, id, raw);
        b.snapshots.push(id);
        b.clean_snaps.insert(id);
        b.landings.push((sid, Record { landed: id, change: Some(s.change_id.to_string()) }));
        if p.row.merges > 0 {
            for pr in &s.predecessors {
                b.landings.push((*pr, Record { landed: id, change: Some(s.change_id.to_string()) }));
            }
        }
        let snap = Arc::new(n);
        if view.is_agent() {
            match sync::agent_tip(src, &view, default, Some(chain), id)? {
                Some(sync::AgentTip::Narrowed) => return Ok(Some(Outcome::Rejected(sync::NARROWED_MOVE.into()))),
                Some(sync::AgentTip::Access) => return Ok(Some(Outcome::Rejected(sync::AGENT_ACCESS_MOVE.into()))),
                Some(sync::AgentTip::DefaultBranch) => return Ok(Some(Outcome::Rejected(sync::AGENT_DEFAULT_BRANCH.into()))),
                None => {}
            }
        }
        let t = Instant::now();
        let policy_moved = sync::entry_at(src, &parent_tree, POLICY_FILE)? != sync::entry_at(src, &chain_tree, POLICY_FILE)?;
        if p.recheck || p.row.merges > 0 || policy_moved || merge || merged_here {
            if policy_moved && !who.viewer.admin {
                let tip_policy = AccessPolicy::parse(&sync::policy_text(src, &chain_tree)?);
                let tip_proj = Project {
                    id: who.project.id,
                    name: who.project.name.clone(),
                    default_branch: who.project.default_branch.clone(),
                    policy: tip_policy,
                    policy_text: String::new(),
                    bindings: who.project.bindings.clone(),
                };
                let tip_view = tip_proj.view(&who.viewer);
                if set.iter().any(|c| !tip_view.read(&c.path)) {
                    return Ok(Some(Outcome::Rejected(
                        "your access changed since this change was submitted, and it holds edits you cannot see: make it again".into(),
                    )));
                }
            }
            hub.landing.stats.rechecked.fetch_add(1, Ordering::Relaxed);
            if let Err(why) = recheck(src, &who, &snap, &parents, set, &hub.identity)? {
                return Ok(Some(Outcome::Rejected(why)));
            }
        }
        spent(&hub.landing.stats.recheck_us, t);
        reals.push(id);
        landed.push((id, snap));
        chain = id;
        chain_tree = tree;
    }
    let mut next_accept = None;
    let mut next_policy_text = None;
    let mut next_rules_file = None;
    if branch == who.project.default_branch {
        if b.alone {
            let text = sync::policy_text(src, &chain_tree)?;
            if !AccessPolicy::parse(&text).same_rules(&who.project.policy) {
                if !who.viewer.admin {
                    return Ok(Some(Outcome::Rejected("only admins may change who has access (the default branch's .veilpolicy)".into())));
                }
                next_accept = Some(text);
            } else if text != who.project.policy_text {
                next_policy_text = Some(text);
            }
        }
        let chain_rules = sync::entry_at(src, &chain_tree, RULES_FILE)?;
        let tip_rules = sync::entry_at(src, &tip_tree, RULES_FILE)?;
        if !who.viewer.admin && chain_rules != tip_rules {
            return Ok(Some(Outcome::Rejected("only admins may change the branch rules (.veilrules)".into())));
        }
        if b.rules_file.is_none() || chain_rules != tip_rules {
            next_rules_file = Some(crate::prs::state::file_at(src, chain_tree)?);
        }
    }
    let t = Instant::now();
    let mut new_memos = Vec::new();
    let mut memo_updates = Vec::new();
    let mut dropped = Vec::new();
    let mut keys = b.after.keys.clone();
    for (x, _) in &landed {
        for (k, kept) in keys.iter_mut() {
            if dropped.contains(k) {
                continue;
            }
            match project_onto(src, &kept.who, k, *x, kept.at, memo, origins, committed_preds, withheld_preds, &hub.identity)? {
                Some((px, raw, new)) => {
                    if let Some(raw) = &raw {
                        src.pending.insert(px, raw.clone());
                    }
                    if new {
                        new_memos.push((k.clone(), *x, px, raw, px == kept.at));
                    }
                    memo_updates.push((k.clone(), *x, px));
                    kept.at = px;
                }
                None => dropped.push(k.clone()),
            }
        }
    }
    for k in &dropped {
        keys.remove(k);
        hub.landing.stats.dropped.fetch_add(1, Ordering::Relaxed);
    }
    for (k, x, px, raw, collapsed) in new_memos {
        if keys.contains_key(&k) {
            if let Some(raw) = raw {
                b.object(src, px, raw);
            }
            b.memos.push((k, x, px, collapsed));
            hub.landing.stats.projected.fetch_add(1, Ordering::Relaxed);
        }
    }
    b.flush(hub, src, before)?;
    for (k, x, px) in memo_updates {
        if keys.contains_key(&k) {
            memo.insert((k, x), px);
        }
    }
    if let Some(text) = next_accept {
        b.accept = Some(text);
    }
    if let Some(text) = next_policy_text {
        b.policy_text_update = Some(text);
    }
    if let Some(rf) = next_rules_file {
        b.rules_file = Some(rf);
    }
    b.after.keys = keys;
    spent(&hub.landing.stats.project_us, t);
    for (x, _) in &landed {
        b.after.recent.push_back(*x);
        if b.after.recent.len() > RECENT {
            b.after.recent.pop_front();
        }
    }
    b.after.tip = Some(chain);
    Ok(Some(Outcome::Landed { reals, merged }))
}

/// For tests (`landing_hold`): the batch `branch`'s service would build now, built with its entries read on one thread and on `threads`, each build told line by line: every object made (by id; its id is its bytes'), the snapshots, memos and landing records, the tip, and each entry's outcome as its submitter is answered. Nothing is stored, queued or committed.
#[doc(hidden)]
pub async fn build_both_ways(hub: &Arc<Hub>, project: i64, branch: &str, threads: usize) -> Result<[Vec<String>; 2]> {
    let name: String = sqlx::query_scalar("SELECT name FROM projects WHERE id = $1").bind(project).fetch_one(&hub.db).await?;
    let s = Service { hub: hub.clone(), project, name, branch: branch.to_string(), epoch: 0, won: Default::default(), cleaning: Arc::new(std::sync::atomic::AtomicBool::new(false)) };
    let state = s.load().await?;
    let rows = s.ready(&HashSet::new()).await?;
    let inputs = s.prepare(rows, &state, state.tip, &mut Known::default()).await?;
    let mut told = Vec::new();
    for threads in [1, threads] {
        let b = s.build(inputs.clone(), State { made_bytes: 0, ..state.clone() }, threads).await?;
        let mut lines = vec![format!("tip {:?} -> {:?}, alone {}, accept {:?}", b.old_tip, b.after.tip, b.alone, b.accept)];
        let mut objects: Vec<String> = b.objects.iter().map(|(id, raw)| format!("object {} is {} ({} bytes)", id.hex(), ObjectId::hash(raw).hex(), raw.len())).collect();
        objects.sort();
        lines.extend(objects);
        lines.extend(b.snapshots.iter().map(|x| format!("snapshot {}", x.hex())));
        lines.extend(b.merged.iter().map(|x| format!("merged {}", x.hex())));
        lines.extend(b.landings.iter().map(|(x, r)| format!("landing {} as {} ({:?})", x.hex(), r.landed.hex(), r.change)));
        lines.extend(b.memos.iter().map(|(k, x, px, collapsed)| format!("memo {k} {} {} {collapsed}", x.hex(), px.hex())));
        lines.extend(b.after.recent.iter().map(|x| format!("recent {}", x.hex())));
        lines.extend(b.after.keys.iter().map(|(k, kept)| format!("key {k} at {}", kept.at.hex())));
        for (row, o) in b.rows.iter().zip(&b.outcomes) {
            lines.push(match o {
                Outcome::Landed { reals, merged } => {
                    format!("{} landed as {:?} merged {merged}", row.ticket, reals.iter().map(ObjectId::hex).collect::<Vec<_>>())
                }
                Outcome::Conflict(report) => {
                    format!("{} conflict {}", row.ticket, serde_json::to_string(&report.clone().into_result(&row.ticket, branch)).map_err(|e| Error::Other(e.into()))?)
                }
                Outcome::Rejected(why) => format!("{} rejected: {why}", row.ticket),
            });
        }
        told.push(lines);
    }
    Ok([told.remove(0), told.remove(0)])
}

fn recheck(
    src: &mut Source,
    who: &As,
    real: &Snapshot,
    parents: &[ObjectId],
    set: &[Change],
    identity: &veil_core::Identity,
) -> Result<std::result::Result<(), String>> {
    let view = who.project.view(&who.viewer);
    let (ptree, created, mut known) = {
        let mut pr = Projector::new(&*src, &view);
        let ptree = pr.root(real.tree)?;
        let mut known = HashSet::new();
        for c in set {
            if let Some(e) = &c.new {
                known.extend(sync::named_ids(src, e)?);
            }
            let parts: Vec<String> = c.path.split('/').map(str::to_string).collect();
            known.extend(crate::changes::walk(&pr, ptree, &parts)?.0);
        }
        let created: Vec<(ObjectId, Bytes)> = pr.created.iter().map(|(id, (_, raw))| (*id, Bytes::from(raw.clone()))).collect();
        (ptree, created, known)
    };
    for (id, raw) in created {
        known.insert(id);
        src.pending.insert(id, raw);
    }
    let n = Snapshot {
        parents: parents.to_vec(),
        tree: ptree,
        signature: None,
        ..real.clone()
    };
    let staged = src.staged.replace(sync::Staged::held());
    let c = sync::complete(src, &who.project, &who.viewer, &known, &n, parents, &real.attempts, identity, &mut sync::PushRows::unkept());
    src.staged = staged;
    let c = match c {
        Ok(c) => c,
        Err(Error::Api { message, code: "forbidden" | "bad_request" | crate::auth::AGENT_SESSION, .. }) => return Ok(Err(message)),
        Err(e) => return Err(e),
    };
    let tree = match &c.raw {
        Some(raw) => match Object::decode(raw)? {
            Object::Snapshot(s) => s.tree,
            _ => return Err(Error::Other(anyhow::anyhow!("complete makes snapshots"))),
        },
        None => n.tree,
    };
    if tree != real.tree {
        return Ok(Err("your access changed since this change was submitted, and it no longer lands as it was made: make it again".into()));
    }
    Ok(Ok(()))
}
