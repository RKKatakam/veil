//! Staged upload container sweeping (`docs/HUB.md` §13.37).

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use crate::{
    error::{Error, Result},
    pack::{self, DISCARDED, LISTED, STAGED},
    Hub,
};

const LOCK_BASE: i64 = 0x7665_696c_706b_6763;

const AT_ONCE: usize = 32;

const MAX_SWEEP_PER_PASS: usize = 256;

/// Default grace period before a `DISCARDED` container's storage object and row are swept (15 minutes).
pub const DEFAULT_PACK_GRACE_MS: i64 = 900_000;

/// Default grace period before an uncommitted `STAGED` upload container is considered abandoned and discarded (1 hour).
pub const DEFAULT_STAGED_GRACE_MS: i64 = 3_600_000;

/// Longest wait between sweeper checks while a project still has unlisted containers pending their grace window, or after a skipped pass.
pub const SWEEP_RECHECK: std::time::Duration = std::time::Duration::from_secs(10);

/// How often [`sweep_scan`] looks for projects with staged/discarded containers to sweep, starting once at server start-up.
pub const SWEEP_SCAN: std::time::Duration = std::time::Duration::from_secs(600);

/// Options controlling one staged/discarded container sweep pass on a project.
#[derive(Clone, Copy, Debug)]
pub struct SweepOptions {
    /// Grace window in milliseconds before an abandoned `STAGED` upload container is discarded.
    pub staged_grace_ms: i64,
    /// Grace window in milliseconds before a `DISCARDED` container's storage object and row are deleted.
    pub pack_grace_ms: i64,
    /// Simulated clock offset in milliseconds (for tests).
    pub now_offset_ms: i64,
}

impl Default for SweepOptions {
    fn default() -> Self {
        SweepOptions {
            staged_grace_ms: DEFAULT_STAGED_GRACE_MS,
            pack_grace_ms: DEFAULT_PACK_GRACE_MS,
            now_offset_ms: 0,
        }
    }
}

impl SweepOptions {
    fn now_ms(self) -> i64 {
        veil_core::now_millis().saturating_add(self.now_offset_ms)
    }
}

/// Statistics returned by [`sweep_project`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Another server held the project's sweep advisory lock.
    pub skipped: bool,
    /// Number of `DISCARDED` containers whose storage files and rows were swept.
    pub discarded_packs_swept: usize,
    /// Number of stale `STAGED` upload containers discarded and swept.
    pub staged_packs_swept: usize,
}

/// Per-server background upload-container sweeper state on [`Hub`].
pub struct State {
    /// Projects with a sweeper task on this server ([`schedule_sweep`]), each with whether it was asked again since it last looked.
    sweeping: Mutex<HashMap<i64, bool>>,
    /// Dedicated fair permit pool for upload-container sweeping (decoupled from `hub.derive.permits` so sweeping never starves history derivation).
    permits: Arc<crate::limits::fair::FairPool<i64>>,
    tasks: Arc<crate::limits::BackgroundTasks>,
    /// Sweep passes completed (for tests).
    pub runs: AtomicU64,
    /// Sweeper passes that discarded or deleted containers (for tests).
    pub sweeps: AtomicU64,
}

impl Default for State {
    fn default() -> Self {
        State {
            sweeping: Mutex::new(HashMap::new()),
            permits: crate::limits::fair::FairPool::new(2, 1),
            tasks: Default::default(),
            runs: AtomicU64::new(0),
            sweeps: AtomicU64::new(0),
        }
    }
}

/// Wait for every active background upload-container sweeper task on `hub` to exit after `landing::stop` has flagged shutdown (BUG-2635).
pub async fn stop(hub: &Arc<Hub>) {
    hub.pack_gc.tasks.wait("upload-container sweepers").await;
}

/// Sweep `project`'s abandoned `STAGED` and `DISCARDED` upload containers as each becomes due, until none is left. Non-blocking; at most one task per project on this server.
pub fn schedule_sweep(hub: &Arc<Hub>, project: i64) {
    if hub.landing.stopping() {
        return;
    }
    {
        let mut sweeping = hub.pack_gc.sweeping.lock().unwrap();
        if let Some(again) = sweeping.get_mut(&project) {
            *again = true;
            return;
        }
        sweeping.insert(project, false);
    }
    let hub = hub.clone();
    let at_work = hub.pack_gc.tasks.start();
    tokio::spawn(async move {
        let _at_work = at_work;
        loop {
            if hub.landing.stopping() {
                hub.pack_gc.sweeping.lock().unwrap().remove(&project);
                return;
            }
            let due = tokio::select! {
                biased;
                _ = hub.landing.wait_stop() => {
                    hub.pack_gc.sweeping.lock().unwrap().remove(&project);
                    return;
                }
                due = sweep_due(&hub, project) => due,
            };
            let wait = match due {
                Ok(None) => {
                    let mut sweeping = hub.pack_gc.sweeping.lock().unwrap();
                    let again = sweeping.entry(project).or_insert(false);
                    if !*again || hub.landing.stopping() {
                        sweeping.remove(&project);
                        return;
                    }
                    *again = false;
                    continue;
                }
                Ok(Some(due)) => {
                    let now = veil_core::now_millis();
                    if due > now {
                        std::time::Duration::from_millis((due - now) as u64).min(SWEEP_RECHECK)
                    } else if hub.landing.stopping() {
                        hub.pack_gc.sweeping.lock().unwrap().remove(&project);
                        return;
                    } else {
                        match sweep_project(&hub, project, SweepOptions::default()).await {
                            Ok(r) if !r.skipped && r.discarded_packs_swept + r.staged_packs_swept > 0 => {
                                hub.pack_gc.sweeps.fetch_add(1, Ordering::Relaxed);
                                std::time::Duration::ZERO
                            }
                            _ => SWEEP_RECHECK,
                        }
                    }
                }
                Err(_) => SWEEP_RECHECK,
            };
            tokio::select! {
                biased;
                _ = hub.landing.wait_stop() => {
                    hub.pack_gc.sweeping.lock().unwrap().remove(&project);
                    return;
                }
                _ = tokio::time::sleep(wait) => {}
            }
        }
    });
}

async fn sweep_due(hub: &Hub, project: i64) -> Result<Option<i64>> {
    const _: () = assert!(LISTED == 1);
    let (discarded, jobs, upload): (Option<i64>, i64, Option<i64>) = sqlx::query_as(
        "SELECT min(COALESCE(discarded_at, created_at)) FILTER (WHERE state = $2), count(*) FILTER (WHERE state = $3 AND person_id IS NULL), \
         min(created_at) FILTER (WHERE state = $3 AND person_id IS NOT NULL) FROM packs WHERE project_id = $1 AND state <> 1",
    )
    .bind(project)
    .bind(DISCARDED)
    .bind(STAGED)
    .fetch_one(&hub.db)
    .await?;
    let now = veil_core::now_millis();
    Ok([
        discarded.map(|t| t.saturating_add(DEFAULT_PACK_GRACE_MS)),
        (jobs > 0).then_some(now),
        upload.map(|t| t.saturating_add(DEFAULT_STAGED_GRACE_MS)),
    ]
    .into_iter()
    .flatten()
    .min())
}

/// Every [`SWEEP_SCAN`], starting at server start-up, start a sweeper ([`schedule_sweep`]) on every project with abandoned staged uploads or discarded containers to sweep.
pub fn sweep_scan(hub: Arc<Hub>, mut stop: tokio::sync::watch::Receiver<bool>) -> impl std::future::Future<Output = ()> {
    // Register at construction, before the caller spawns the scan.
    let at_work = hub.pack_gc.tasks.start();
    async move {
        let _at_work = at_work;
        while !hub.landing.stopping() {
            let projects = tokio::select! {
                biased;
                _ = hub.landing.wait_stop() => return,
                _ = stop.changed() => return,
                projects = projects_to_sweep(&hub) => projects.unwrap_or_default(),
            };
            for project in projects {
                if hub.landing.stopping() {
                    return;
                }
                schedule_sweep(&hub, project);
            }
            tokio::select! {
                biased;
                _ = hub.landing.wait_stop() => return,
                _ = stop.changed() => return,
                _ = tokio::time::sleep(SWEEP_SCAN) => {}
            }
        }
    }
}

/// Projects [`sweep_scan`] starts a sweeper on: those with a `DISCARDED` container, a legacy `person_id IS NULL` staged pack, or a `STAGED` upload container older than [`DEFAULT_STAGED_GRACE_MS`].
pub async fn projects_to_sweep(hub: &Hub) -> Result<Vec<i64>> {
    let cutoff = veil_core::now_millis().saturating_sub(DEFAULT_STAGED_GRACE_MS);
    const _: () = assert!(LISTED == 1);
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT project_id FROM packs WHERE state <> 1 \
         AND (state = $1 OR (state = $2 AND (person_id IS NULL OR created_at <= $3)))",
    )
    .bind(DISCARDED)
    .bind(STAGED)
    .bind(cutoff)
    .fetch_all(&hub.db)
    .await?)
}

// A cancelled lock or unlock query leaves the session's lock state unknown.
struct SweepConnection {
    conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    reusable: bool,
}

impl Drop for SweepConnection {
    fn drop(&mut self) {
        if !self.reusable {
            self.conn.close_on_drop();
        }
    }
}

/// Run one bounded sweep of abandoned `STAGED` upload containers and `DISCARDED` containers on `project`. Never touches `LISTED` packs or project objects.
pub async fn sweep_project(hub: &Arc<Hub>, project: i64, opts: SweepOptions) -> Result<SweepReport> {
    let skipped = SweepReport { skipped: true, ..SweepReport::default() };
    if hub.landing.stopping() {
        return Ok(skipped);
    }
    let hub = hub.clone();
    let at_work = hub.pack_gc.tasks.start();
    tokio::spawn(async move {
        let _at_work = at_work;
        tokio::select! {
            biased;
            _ = hub.landing.wait_stop() => return Ok(skipped),
            _ = hub.limits.derive_turn() => {}
        }
        let permit = tokio::select! {
            biased;
            _ = hub.landing.wait_stop() => return Ok(skipped),
            p = hub.pack_gc.permits.acquire(project) => p,
        };
        let conn = tokio::select! {
            biased;
            _ = hub.landing.wait_stop() => return Ok(skipped),
            c = hub.derive.db.acquire() => c?,
        };
        let mut lock = SweepConnection { conn, reusable: false };
        let lock_key = LOCK_BASE ^ project;
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(lock_key)
            .fetch_one(&mut *lock.conn)
            .await?;
        if !got {
            lock.reusable = true;
            return Ok(skipped);
        }
        let res = if hub.landing.stopping() {
            Ok(skipped)
        } else {
            let now_ms = opts.now_ms();
            let mut report = SweepReport::default();
            async {
                let staged = sweep_staged(&hub, project, now_ms, opts.staged_grace_ms, &mut report).await;
                if !hub.landing.stopping() {
                    sweep_discarded(&hub, project, now_ms, opts.pack_grace_ms, MAX_SWEEP_PER_PASS, &mut report).await?;
                }
                staged.map(|()| report)
            }
            .await
        };
        let unlocked = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(lock_key)
            .fetch_one(&mut *lock.conn)
            .await;
        lock.reusable = matches!(unlocked, Ok(true));
        drop((lock, permit));
        if !unlocked? {
            return Err(Error::Other(anyhow::anyhow!("project {project} sweep lock was not held")));
        }
        if res.as_ref().is_ok_and(|r| !r.skipped) {
            hub.pack_gc.runs.fetch_add(1, Ordering::Relaxed);
        }
        res
    })
    .await
    .map_err(|e| Error::Other(e.into()))?
}

async fn sweep_staged(
    hub: &Arc<Hub>,
    project: i64,
    now_ms: i64,
    staged_grace_ms: i64,
    report: &mut SweepReport,
) -> Result<()> {
    let cutoff = now_ms.saturating_sub(staged_grace_ms.max(0));
    const _: () = assert!(STAGED == 0);
    let stale: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM packs WHERE project_id = $1 AND state = 0 AND (person_id IS NULL OR created_at <= $2) LIMIT $3",
    )
    .bind(project)
    .bind(cutoff)
    .bind(MAX_SWEEP_PER_PASS as i64)
    .fetch_all(&hub.db)
    .await?;
    let mut failure = None;
    for chunk in stale.chunks(AT_ONCE) {
        if hub.landing.stopping() {
            break;
        }
        let names: Vec<Arc<str>> = chunk.iter().map(|s| Arc::from(s.as_str())).collect();
        let gone = hub.objects.packs().mark_discarded(project, &names, false).await?;
        report.staged_packs_swept += gone.len();
        hub.objects.packs().tombstone(project, &gone);
        if !hub.landing.stopping() {
            // A failed or interrupted deletion is retried from DISCARDED.
            delete_chunk(hub, project, &gone, &mut failure).await;
        }
    }
    failure.map_or(Ok(()), Err)
}

async fn delete_chunk(hub: &Arc<Hub>, project: i64, chunk: &[String], failure: &mut Option<Error>) -> Vec<String> {
    let mut deletes = tokio::task::JoinSet::new();
    for name in chunk {
        let (hub, name) = (hub.clone(), name.clone());
        deletes.spawn(async move { hub.objects.delete_key(&pack::key(project, &name)).await.map(|()| name) });
    }
    let mut deleted = Vec::with_capacity(chunk.len());
    while let Some(result) = deletes.join_next().await {
        match result {
            Ok(Ok(name)) => deleted.push(name),
            Ok(Err(e)) => {
                failure.get_or_insert(Error::Other(e));
            }
            Err(e) => {
                failure.get_or_insert_with(|| Error::Other(e.into()));
            }
        }
    }
    deleted
}

async fn sweep_discarded(
    hub: &Arc<Hub>,
    project: i64,
    now_ms: i64,
    pack_grace_ms: i64,
    max_sweep: usize,
    report: &mut SweepReport,
) -> Result<()> {
    let cutoff = now_ms.saturating_sub(pack_grace_ms.max(0));
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM packs WHERE project_id = $1 AND state = $2 AND COALESCE(discarded_at, created_at) <= $3 LIMIT $4",
    )
    .bind(project)
    .bind(DISCARDED)
    .bind(cutoff)
    .bind(max_sweep as i64)
    .fetch_all(&hub.db)
    .await?;

    let mut deleted_names = Vec::with_capacity(rows.len());
    let mut failure = None;
    for chunk in rows.chunks(AT_ONCE) {
        tokio::select! {
            biased;
            _ = hub.landing.wait_stop() => break,
            _ = hub.limits.derive_turn() => {}
        }
        if hub.landing.stopping() {
            break;
        }
        deleted_names.extend(delete_chunk(hub, project, chunk, &mut failure).await);
    }
    if !deleted_names.is_empty() {
        let arcs: Vec<Arc<str>> = deleted_names.iter().map(|s| Arc::from(s.as_str())).collect();
        hub.objects.forget_packs(project, &arcs);
        let swept = sqlx::query("DELETE FROM packs WHERE project_id = $1 AND name = ANY($2) AND state = $3")
            .bind(project)
            .bind(&deleted_names)
            .bind(DISCARDED)
            .execute(&hub.db)
            .await?;
        if swept.rows_affected() > 0 {
            hub.commits.count(crate::db::Commit::PackGc);
        }
        report.discarded_packs_swept += swept.rows_affected() as usize;
    }
    failure.map_or(Ok(()), Err)
}
