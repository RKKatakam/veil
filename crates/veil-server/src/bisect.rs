//! Automatic bisect and revert of confirmed failures on protected branches.

use std::{collections::HashMap, sync::Arc};

use axum::{
    extract::{Path, State},
    Json,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use veil_core::{
    hub::{
        ci::CheckState,
        land::LandState,
    },
    object::{Attribution, Object, Snapshot, Text},
    ChangeId, ObjectId,
};

use crate::{
    auth::{Caller, Person},
    error::{Error, Result},
    landing::{edits, rules::Rules, Entry},
    perm::{self, Project, Viewer},
    sync, Hub, HubState,
};

/// Most first-parent landings walked between `<branch>@tested` and the failing snapshot when starting a bisect.
pub const MAX_BISECT_LANDINGS: usize = 1024;

const BISECT_LEASE_MS: i64 = 5_000;

const DB_NOW: &str = "(extract(epoch FROM clock_timestamp()) * 1000)::BIGINT";

#[derive(Clone, Debug)]
struct BisectRow {
    project_id: i64,
    branch: String,
    lineage: i64,
    check_name: String,
    good: ObjectId,
    bad: ObjectId,
    candidates: Vec<ObjectId>,
    lo: usize,
    hi: usize,
    phase: String,
    probes: Vec<ObjectId>,
    culprit: Option<ObjectId>,
    culprit_parent: Option<ObjectId>,
    culprit_fails: i32,
    parent_passes: i32,
    confirm_requested_at: i64,
    session_paths: Vec<String>,
    admin_only: bool,
    revert_ticket: Option<String>,
    revert_snapshot: Option<ObjectId>,
    updated_at: i64,
}

/// Public response for `GET /v1/projects/{p}/bisect/{branch}`, projected and visibility-filtered for the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisectStatus {
    pub branch: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    pub good: ObjectId,
    pub bad: ObjectId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<ObjectId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub culprit: Option<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub culprit_change_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original: Option<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_change_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revert: Option<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revert_ticket: Option<String>,
    pub updated_at: i64,
}

const REVERTED_KEYS: &str = "SELECT culprit_change_id AS k, branch FROM bisect_reverts \
     WHERE project_id = $1 AND culprit_change_id <> '' AND state = 'reverted' \
     UNION ALL \
     SELECT culprit_patch AS k, branch FROM bisect_reverts \
     WHERE project_id = $1 AND culprit_patch <> '' AND state = 'reverted'";

/// Whether any of `ids` (the change ids of some changes, and what their edits are: `prs::edits_id`) names a change the server has automatically reverted at least twice in `project_id` (BUG-1884, BUG-1921). Counted across rebases and lineages, and never reset.
pub async fn any_reverted_twice(hub: &Arc<Hub>, project_id: i64, ids: &[String]) -> Result<bool> {
    if ids.is_empty() {
        return Ok(false);
    }
    sync_queued_reverts(hub, project_id, None).await?;
    let mut c = hub.db.acquire().await?;
    any_reverted_twice_conn(&mut c, project_id, ids).await
}

/// [`any_reverted_twice`] on a connection, of the reverts as recorded: the caller has brought the queued ones up to date ([`settle_queued_reverts`]). A landing batch asks inside its transaction (BUG-1880).
pub async fn any_reverted_twice_conn(c: &mut sqlx::PgConnection, project_id: i64, ids: &[String]) -> Result<bool> {
    if ids.is_empty() {
        return Ok(false);
    }
    let hit: Option<String> =
        sqlx::query_scalar(&format!("SELECT k FROM ({REVERTED_KEYS}) r WHERE k = ANY($2) GROUP BY k HAVING COUNT(*) >= 2 LIMIT 1"))
            .bind(project_id)
            .bind(ids)
            .fetch_optional(&mut *c)
            .await?;
    Ok(hit.is_some())
}

/// Which of `ids` name a change the server has reverted at least twice ([`any_reverted_twice_conn`], for all the entries of a landing batch in one statement: BUG-1942).
pub async fn reverted_twice_among(c: &mut sqlx::PgConnection, project_id: i64, ids: &[String]) -> Result<std::collections::HashSet<String>> {
    if ids.is_empty() {
        return Ok(Default::default());
    }
    let hit: Vec<String> = sqlx::query_scalar(&format!("SELECT k FROM ({REVERTED_KEYS}) r WHERE k = ANY($2) GROUP BY k HAVING COUNT(*) >= 2"))
        .bind(project_id)
        .bind(ids)
        .fetch_all(&mut *c)
        .await?;
    Ok(hit.into_iter().collect())
}

/// Record the outcome of every revert of `project_id` whose landing ended, before reverts are counted on a connection ([`any_reverted_twice_conn`]).
pub async fn settle_queued_reverts(hub: &Arc<Hub>, project_id: i64) -> Result<()> {
    sync_queued_reverts(hub, project_id, None).await
}

/// Whether the server has reverted any change of the project twice, of the reverts as recorded. A landing batch that finds none reads nothing of its changes for the rule (BUG-1884), and checks in its transaction that there is still none (BUG-1880).
pub async fn has_reverted_twice(c: &mut sqlx::PgConnection, project_id: i64) -> Result<bool> {
    Ok(sqlx::query_scalar(&format!("SELECT EXISTS (SELECT 1 FROM ({REVERTED_KEYS}) r GROUP BY k HAVING COUNT(*) >= 2)"))
        .bind(project_id)
        .fetch_one(&mut *c)
        .await?)
}

/// Whether `branch` itself has any change reverted twice by the server (by change id or by its edits), so even a direct fast-forward onto an unprotected branch still checks changes reverted twice there while leaving topic branches free.
pub async fn branch_has_reverted_twice(hub: &Arc<Hub>, project_id: i64, branch: &str) -> Result<bool> {
    let (queued, hit): (bool, bool) = sqlx::query_as(&format!(
        "SELECT EXISTS (SELECT 1 FROM bisect_reverts WHERE project_id = $1 AND branch = $2 AND state = 'queued'), \
         EXISTS (SELECT k FROM ({REVERTED_KEYS}) r WHERE branch = $2 GROUP BY k HAVING COUNT(*) >= 2)"
    ))
    .bind(project_id)
    .bind(branch)
    .fetch_one(&hub.db)
    .await?;
    if !queued {
        return Ok(hit);
    }
    sync_queued_reverts(hub, project_id, Some(branch)).await?;
    let hit: Option<String> =
        sqlx::query_scalar(&format!("SELECT k FROM ({REVERTED_KEYS}) r WHERE branch = $2 GROUP BY k HAVING COUNT(*) >= 2 LIMIT 1"))
            .bind(project_id)
            .bind(branch)
            .fetch_optional(&hub.db)
            .await?;
    Ok(hit.is_some())
}

async fn acquire_lease(hub: &Hub, project_id: i64, branch: &str) -> Result<Option<(String, i64)>> {
    let holder = format!("{}-{}", std::process::id(), hex::encode(veil_core::crypto::random_bytes::<8>()));
    let epoch: Option<i64> = sqlx::query_scalar(&format!(
        "INSERT INTO bisect_leases (project_id, branch, holder, epoch, expires_at) \
         VALUES ($1, $2, $3, 1, {DB_NOW} + $4) \
         ON CONFLICT (project_id, branch) DO UPDATE \
         SET holder = EXCLUDED.holder, epoch = bisect_leases.epoch + 1, expires_at = EXCLUDED.expires_at \
         WHERE bisect_leases.expires_at < {DB_NOW} OR bisect_leases.holder = EXCLUDED.holder \
         RETURNING epoch"
    ))
    .bind(project_id)
    .bind(branch)
    .bind(&holder)
    .bind(BISECT_LEASE_MS)
    .fetch_optional(&hub.db)
    .await?;
    Ok(epoch.map(|e| (holder, e)))
}

async fn release_lease(hub: &Hub, project_id: i64, branch: &str, holder: &str, epoch: i64) {
    let _ = sqlx::query(
        "UPDATE bisect_leases SET expires_at = 0 WHERE project_id = $1 AND branch = $2 AND holder = $3 AND epoch = $4",
    )
    .bind(project_id)
    .bind(branch)
    .bind(holder)
    .bind(epoch)
    .execute(&hub.db)
    .await;
}

async fn load_bisect(hub: &Hub, project_id: i64, branch: &str) -> Result<Option<BisectRow>> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT project_id, branch, lineage, check_name, good, bad, candidates, lo, hi, phase, probes, \
         culprit, culprit_parent, culprit_fails, parent_passes, confirm_requested_at, session_paths, \
         admin_only, revert_ticket, revert_snapshot, updated_at \
         FROM bisects WHERE project_id = $1 AND branch = $2",
    )
    .bind(project_id)
    .bind(branch)
    .fetch_optional(&hub.db)
    .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let parse_id = |s: &str| ObjectId::from_hex(s).map_err(|e| Error::Other(e.into()));
    let candidates_json: String = r.get("candidates");
    let probes_json: String = r.get("probes");
    let session_paths_json: String = r.get("session_paths");
    let good_str: String = r.get("good");
    let bad_str: String = r.get("bad");
    let culprit_opt: Option<String> = r.get("culprit");
    let culprit_parent_opt: Option<String> = r.get("culprit_parent");
    let revert_snapshot_opt: Option<String> = r.get("revert_snapshot");
    let lo: i32 = r.get("lo");
    let hi: i32 = r.get("hi");

    let parse_ids = |json: &str| serde_json::from_str::<Vec<ObjectId>>(json).map_err(|e| Error::Other(e.into()));
    let candidates = parse_ids(&candidates_json)?;
    let probes = parse_ids(&probes_json)?;
    let phase: String = r.get("phase");
    if lo < 0 || hi < lo || (matches!(phase.as_str(), "searching" | "confirming") && hi as usize >= candidates.len()) {
        return Err(Error::Other(anyhow::anyhow!("invalid bisect interval for project {project_id} on {branch}")));
    }
    if phase == "confirming" && (culprit_opt.is_none() || culprit_parent_opt.is_none()) {
        return Err(Error::Other(anyhow::anyhow!("missing bisect confirmation targets")));
    }
    let session_paths = serde_json::from_str(&session_paths_json).map_err(|e| Error::Other(e.into()))?;
    Ok(Some(BisectRow {
        project_id: r.get("project_id"),
        branch: r.get("branch"),
        lineage: r.get("lineage"),
        check_name: r.get("check_name"),
        good: parse_id(&good_str)?,
        bad: parse_id(&bad_str)?,
        candidates,
        lo: lo as usize,
        hi: hi as usize,
        phase,
        probes,
        culprit: culprit_opt.as_deref().map(parse_id).transpose()?,
        culprit_parent: culprit_parent_opt.as_deref().map(parse_id).transpose()?,
        culprit_fails: r.get("culprit_fails"),
        parent_passes: r.get("parent_passes"),
        confirm_requested_at: r.get("confirm_requested_at"),
        session_paths,
        admin_only: r.get("admin_only"),
        revert_ticket: r.get("revert_ticket"),
        revert_snapshot: revert_snapshot_opt.as_deref().map(parse_id).transpose()?,
        updated_at: r.get("updated_at"),
    }))
}

async fn save_bisect(hub: &Hub, b: &BisectRow, holder: &str, epoch: i64) -> Result<bool> {
    let b = Arc::new(b.clone());
    let holder = holder.to_string();
    crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let b = b.clone();
        let holder = holder.clone();
        Box::pin(async move { save_bisect_in(c, &b, &holder, epoch).await })
    })
    .await
}

/// The lease update locks the epoch until commit. A revert must enqueue in
/// this same transaction so a superseded worker cannot leave a live ticket.
async fn save_bisect_in(c: &mut sqlx::PgConnection, b: &BisectRow, holder: &str, epoch: i64) -> Result<bool> {
    let held = sqlx::query(&format!(
        "UPDATE bisect_leases SET expires_at = {DB_NOW} + $5 \
         WHERE project_id = $1 AND branch = $2 AND holder = $3 AND epoch = $4"
    ))
    .bind(b.project_id)
    .bind(&b.branch)
    .bind(holder)
    .bind(epoch)
    .bind(BISECT_LEASE_MS)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if held != 1 {
        return Ok(false);
    }
    let cand_json = serde_json::to_string(&b.candidates).map_err(|e| Error::Other(e.into()))?;
    let probes_json = serde_json::to_string(&b.probes).map_err(|e| Error::Other(e.into()))?;
    let paths_json = serde_json::to_string(&b.session_paths).map_err(|e| Error::Other(e.into()))?;
    sqlx::query(
        "INSERT INTO bisects ( \
            project_id, branch, lineage, check_name, good, bad, candidates, lo, hi, phase, probes, \
            culprit, culprit_parent, culprit_fails, parent_passes, confirm_requested_at, \
            session_paths, admin_only, revert_ticket, revert_snapshot, created_at, updated_at \
         ) VALUES ( \
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
            $12, $13, $14, $15, $16, \
            $17, $18, $19, $20, $21, $21 \
         ) ON CONFLICT (project_id, branch) DO UPDATE SET \
            lineage = EXCLUDED.lineage, \
            check_name = EXCLUDED.check_name, \
            good = EXCLUDED.good, \
            bad = EXCLUDED.bad, \
            candidates = EXCLUDED.candidates, \
            lo = EXCLUDED.lo, \
            hi = EXCLUDED.hi, \
            phase = EXCLUDED.phase, \
            probes = EXCLUDED.probes, \
            culprit = EXCLUDED.culprit, \
            culprit_parent = EXCLUDED.culprit_parent, \
            culprit_fails = EXCLUDED.culprit_fails, \
            parent_passes = EXCLUDED.parent_passes, \
            confirm_requested_at = EXCLUDED.confirm_requested_at, \
            session_paths = EXCLUDED.session_paths, \
            admin_only = EXCLUDED.admin_only, \
            revert_ticket = EXCLUDED.revert_ticket, \
            revert_snapshot = EXCLUDED.revert_snapshot, \
            updated_at = EXCLUDED.updated_at",
    )
    .bind(b.project_id)
    .bind(&b.branch)
    .bind(b.lineage)
    .bind(&b.check_name)
    .bind(b.good.hex())
    .bind(b.bad.hex())
    .bind(cand_json)
    .bind(b.lo as i32)
    .bind(b.hi as i32)
    .bind(&b.phase)
    .bind(probes_json)
    .bind(b.culprit.map(|x| x.hex()))
    .bind(b.culprit_parent.map(|x| x.hex()))
    .bind(b.culprit_fails)
    .bind(b.parent_passes)
    .bind(b.confirm_requested_at)
    .bind(paths_json)
    .bind(b.admin_only)
    .bind(&b.revert_ticket)
    .bind(b.revert_snapshot.map(|x| x.hex()))
    .bind(veil_core::now_millis())
    .execute(&mut *c)
    .await?;
    Ok(true)
}

/// Compute the evenly-spaced probe indices in `(lo..hi)` for `k`-way bisect. With `k == 1` (standard binary search), picks the midpoint `(lo + hi) / 2`. With `k > 1`, picks up to `k` interior points dividing `lo..=hi` into `k + 1` roughly equal segments.
pub fn probe_indices(lo: usize, hi: usize, k: usize) -> Vec<usize> {
    if hi <= lo {
        return Vec::new();
    }
    let count = hi - lo;
    let k = k.clamp(1, 8).min(count);
    let mut out = Vec::with_capacity(k);
    for i in 1..=k {
        let idx = lo + (i as u128 * count as u128 / (k + 1) as u128) as usize;
        if out.last().copied() != Some(idx) {
            out.push(idx);
        }
    }
    out
}

fn path_under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Resume any active bisects or pending revert landings on startup (`lib.rs`).
pub async fn resume(hub: Arc<Hub>) {
    type ResumeRow = (i64, String, String, Option<String>);
    let rows: std::result::Result<Vec<ResumeRow>, _> = sqlx::query_as(
        "SELECT project_id, branch, phase, revert_ticket FROM bisects WHERE phase IN ('searching', 'confirming', 'reverting')",
    )
    .fetch_all(&hub.db)
    .await;
    let Ok(rows) = rows else { return };
    for (pid, branch, phase, ticket) in rows {
        if phase == "reverting" || ticket.is_some() {
            crate::landing::ensure(&hub, pid, &branch);
            let _ = sync_revert_outcome(&hub, pid, &branch).await;
        } else {
            if let Ok(Some(name)) = sqlx::query_scalar::<_, String>("SELECT name FROM projects WHERE id = $1")
                .bind(pid)
                .fetch_optional(&hub.db)
                .await
            {
                if let Ok(mut conn) = hub.db.acquire().await {
                    if let Ok(Some(project)) = perm::load_project(&mut conn, &name).await {
                        drop(conn);
                        let _ = reconcile_branch(&hub, &project, &branch).await;
                    }
                }
            }
        }
    }
}

/// Reconcile an active (`searching` or `confirming`) bisect on `branch` against stored `checks` rows if its lease is currently free.
pub async fn reconcile_branch(hub: &Arc<Hub>, project: &Project, branch: &str) -> Result<()> {
    if branch.starts_with("embargo/") {
        return Ok(());
    }
    let Some(peek) = load_bisect(hub, project.id, branch).await? else {
        return Ok(());
    };
    if !matches!(peek.phase.as_str(), "searching" | "confirming") {
        return Ok(());
    }
    let Some((holder, epoch)) = acquire_lease(hub, project.id, branch).await? else {
        return Ok(());
    };
    let step = || async {
        let Some(mut b) = load_bisect(hub, project.id, branch).await? else {
            return Ok(());
        };
        if !matches!(b.phase.as_str(), "searching" | "confirming") {
            return Ok(());
        }
        let branches: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT name, target, lineage FROM branches WHERE project_id = $1 AND hidden_for_embargo IS NULL",
        )
        .bind(project.id)
        .fetch_all(&hub.db)
        .await?;
        if !branches.iter().any(|(n, _, lineage)| n == branch && b.lineage == *lineage) {
            return finish_search(hub, &mut b, "unconfirmed", &holder, epoch).await;
        }
        let default_tip = branches
            .iter()
            .find(|(n, _, _)| n == &project.default_branch)
            .and_then(|(_, t, _)| ObjectId::from_hex(t).ok());
        let rules = sync::blocking(hub, project.id, move |src| crate::landing::rules(src, default_tip)).await?;
        let tested = tested_snapshot(hub, project.id, branch, b.lineage).await?;
        if search_is_current(hub, &rules, &mut b, tested, &holder, epoch).await? {
            drive_bisect(hub, project, &rules, &mut b, true, &holder, epoch).await?;
        }
        Ok(())
    };
    let res = step().await;
    release_lease(hub, project.id, branch, &holder, epoch).await;
    res
}

/// Called by `ci::post_check_route` whenever a `pass` or `fail` check result is recorded on `real_snapshot`.
#[allow(clippy::too_many_arguments)]
pub async fn on_check_recorded(
    hub: &Arc<Hub>,
    project: &Project,
    real_snapshot: ObjectId,
    check_name: &str,
    state: CheckState,
    session_paths: &[String],
    admin_only: bool,
    _recorded_at: i64,
) -> Result<()> {
    let branches: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT name, target, lineage FROM branches WHERE project_id = $1 AND hidden_for_embargo IS NULL ORDER BY name",
    )
    .bind(project.id)
    .fetch_all(&hub.db)
    .await?;
    if branches.is_empty() {
        return Ok(());
    }
    let default_tip = branches
        .iter()
        .find(|(n, _, _)| n == &project.default_branch)
        .and_then(|(_, t, _)| ObjectId::from_hex(t).ok());
    let rules = sync::blocking(hub, project.id, move |src| crate::landing::rules(src, default_tip)).await?;

    for (branch, target_hex, lineage) in branches {
        if branch.starts_with("embargo/") {
            continue;
        }
        let Ok(target) = ObjectId::from_hex(&target_hex) else { continue };
        if !rules.allows_bisect(&branch, check_name) {
            continue;
        }
        step_branch(
            hub,
            project,
            &rules,
            &branch,
            target,
            lineage,
            real_snapshot,
            check_name,
            state,
            session_paths,
            admin_only,
        )
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn step_branch(
    hub: &Arc<Hub>,
    project: &Project,
    rules: &Rules,
    branch: &str,
    branch_tip: ObjectId,
    lineage: i64,
    reported_snap: ObjectId,
    check_name: &str,
    state: CheckState,
    session_paths: &[String],
    admin_only: bool,
) -> Result<()> {
    let Some((holder, epoch)) = acquire_lease(hub, project.id, branch).await? else {
        spawn_step_after_lease(
            hub.clone(),
            project.clone(),
            branch.to_string(),
            reported_snap,
            check_name.to_string(),
            state,
            session_paths.to_vec(),
            admin_only,
        );
        return Ok(());
    };
    let res = step_branch_leased(
        hub,
        project,
        rules,
        branch,
        branch_tip,
        lineage,
        reported_snap,
        check_name,
        state,
        session_paths,
        admin_only,
        &holder,
        epoch,
    )
    .await;
    release_lease(hub, project.id, branch, &holder, epoch).await;
    res
}

#[allow(clippy::too_many_arguments)]
fn spawn_step_after_lease(
    hub: Arc<Hub>,
    project: Project,
    branch: String,
    reported_snap: ObjectId,
    check_name: String,
    state: CheckState,
    session_paths: Vec<String>,
    admin_only: bool,
) {
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_millis((BISECT_LEASE_MS as u64) + 1_500);
        let mut leased = None;
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            match acquire_lease(&hub, project.id, &branch).await {
                Ok(Some(pair)) => {
                    leased = Some(pair);
                    break;
                }
                Ok(None) => continue,
                Err(_) => return,
            }
        }
        let Some((holder, epoch)) = leased else {
            return;
        };
        let res: Result<()> = async {
            let mut conn = hub.db.acquire().await?;
            let Some(project) = perm::load_project(&mut conn, &project.name).await? else {
                return Ok(());
            };
            drop(conn);
            let branches: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT name, target, lineage FROM branches WHERE project_id = $1 AND hidden_for_embargo IS NULL",
            )
            .bind(project.id)
            .fetch_all(&hub.db)
            .await?;
            let Some((_, target_hex, lineage)) = branches.iter().find(|(n, _, _)| n == &branch) else {
                return Ok(());
            };
            let Ok(target) = ObjectId::from_hex(target_hex) else {
                return Ok(());
            };
            let default_tip = branches
                .iter()
                .find(|(n, _, _)| n == &project.default_branch)
                .and_then(|(_, t, _)| ObjectId::from_hex(t).ok());
            let rules = sync::blocking(&hub, project.id, move |src| crate::landing::rules(src, default_tip)).await?;
            if !rules.allows_bisect(&branch, &check_name) {
                return Ok(());
            }
            step_branch_leased(
                &hub,
                &project,
                &rules,
                &branch,
                target,
                *lineage,
                reported_snap,
                &check_name,
                state,
                &session_paths,
                admin_only,
                &holder,
                epoch,
            )
            .await
        }
        .await;
        let _ = res;
        release_lease(&hub, project.id, &branch, &holder, epoch).await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn step_branch_leased(
    hub: &Arc<Hub>,
    project: &Project,
    rules: &Rules,
    branch: &str,
    branch_tip: ObjectId,
    lineage: i64,
    reported_snap: ObjectId,
    check_name: &str,
    state: CheckState,
    session_paths: &[String],
    admin_only: bool,
    holder: &str,
    epoch: i64,
) -> Result<()> {
    let tested_snap = tested_snapshot(hub, project.id, branch, lineage).await?;
    if let Some(mut b) = load_bisect(hub, project.id, branch).await? {
        if b.lineage == lineage && b.phase == "reverting" {
            // The request that enqueued this may have ended while the landing
            // callback was still fenced out. Reconcile with our existing lease.
            settle_revert_leased(hub, &mut b, holder, epoch).await?;
            if b.phase == "reverting" {
                return Ok(());
            }
        }
        if matches!(b.phase.as_str(), "searching" | "confirming") {
            if b.lineage != lineage {
                finish_search(hub, &mut b, "unconfirmed", holder, epoch).await?;
            } else if search_is_current(hub, rules, &mut b, tested_snap, holder, epoch).await? {
                let related = b.check_name == check_name
                    && (b.probes.contains(&reported_snap)
                        || b.candidates.contains(&reported_snap)
                        || b.culprit == Some(reported_snap)
                        || b.culprit_parent == Some(reported_snap));
                drive_bisect(hub, project, rules, &mut b, true, holder, epoch).await?;
                if related || matches!(b.phase.as_str(), "searching" | "confirming" | "reverting") {
                    return Ok(());
                }
            }
        }
    }

    if state != CheckState::Fail {
        return Ok(());
    }

    if crate::embargo::is_withheld_for_query(hub, project.id, &reported_snap).await? {
        return Ok(());
    }

    let check_paths = rules.checks.get(check_name).cloned().unwrap_or_default();
    let sess_paths = session_paths.to_vec();
    let tip = branch_tip;
    let bad = reported_snap;
    let good = tested_snap;

    let walked = sync::blocking(hub, project.id, move |src| {
        collect_candidates(src, tip, bad, good, &check_paths, &sess_paths, admin_only)
    })
    .await?;

    let Some(candidates) = walked else {
        return Ok(());
    };
    if candidates.is_empty() {
        return Ok(());
    }

    if candidates.len() == 1 {
        let already: Option<String> = sqlx::query_scalar(
            "SELECT state FROM bisect_reverts WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND culprit = $4",
        )
        .bind(project.id)
        .bind(branch)
        .bind(lineage)
        .bind(candidates[0].hex())
        .fetch_optional(&hub.db)
        .await?;
        if already.is_some() {
            return Ok(());
        }
    }

    let mut b = BisectRow {
        project_id: project.id,
        branch: branch.to_string(),
        lineage,
        check_name: check_name.to_string(),
        good,
        bad,
        candidates,
        lo: 0,
        hi: 0,
        phase: "searching".to_string(),
        probes: Vec::new(),
        culprit: None,
        culprit_parent: None,
        culprit_fails: 0,
        parent_passes: 0,
        confirm_requested_at: 0,
        session_paths: session_paths.to_vec(),
        admin_only,
        revert_ticket: None,
        revert_snapshot: None,
        updated_at: veil_core::now_millis(),
    };
    b.hi = b.candidates.len() - 1;

    drive_bisect(hub, project, rules, &mut b, false, holder, epoch).await
}

async fn tested_snapshot(hub: &Hub, project_id: i64, branch: &str, lineage: i64) -> Result<ObjectId> {
    let tested_row: Option<String> = sqlx::query_scalar(
        "SELECT snapshot FROM tested WHERE project_id = $1 AND branch = $2 AND lineage = $3",
    )
    .bind(project_id)
    .bind(branch)
    .bind(lineage)
    .fetch_optional(&hub.db)
    .await?;
    tested_row.map_or_else(|| Ok(sync::root_snapshot_id()), |h| ObjectId::from_hex(&h).map_err(|e| Error::Other(e.into())))
}

async fn finish_search(hub: &Hub, b: &mut BisectRow, phase: &str, holder: &str, epoch: i64) -> Result<()> {
    b.phase = phase.to_string();
    b.probes.clear();
    save_bisect(hub, b, holder, epoch).await?;
    Ok(())
}

/// Check the persisted search itself, even if a different check woke it up.
async fn search_is_current(
    hub: &Arc<Hub>,
    rules: &Rules,
    b: &mut BisectRow,
    tested: ObjectId,
    holder: &str,
    epoch: i64,
) -> Result<bool> {
    let upper = b.culprit.unwrap_or(b.bad);
    if rules.allows_bisect(&b.branch, &b.check_name)
        && sync::blocking(hub, b.project_id, move |src| {
            is_first_parent_above(upper, tested, |id| {
                let s = src.snapshot(&id)?;
                Ok(s.parents.first().copied().unwrap_or_else(sync::root_snapshot_id))
            })
        }).await?
    {
        return Ok(true);
    }
    let phase = if tested == upper { "flaky" } else { "unconfirmed" };
    finish_search(hub, b, phase, holder, epoch).await?;
    Ok(false)
}

fn is_first_parent_above(top: ObjectId, bottom: ObjectId, mut parent: impl FnMut(ObjectId) -> Result<ObjectId>) -> Result<bool> {
    let root = sync::root_snapshot_id();
    let mut cur = top;
    for _ in 0..MAX_BISECT_LANDINGS {
        if cur == root || cur == bottom {
            break;
        }
        cur = parent(cur)?;
    }
    Ok(top != bottom && cur == bottom)
}

fn collect_candidates(
    src: &sync::Source,
    branch_tip: ObjectId,
    bad: ObjectId,
    good: ObjectId,
    check_paths: &[String],
    session_paths: &[String],
    admin_only: bool,
) -> Result<Option<Vec<ObjectId>>> {
    let root = sync::root_snapshot_id();
    let mut cur = branch_tip;
    let mut found_bad = cur == bad;
    for _ in 0..MAX_BISECT_LANDINGS {
        if found_bad {
            break;
        }
        if cur == good || cur == root {
            return Ok(None);
        }
        let Ok(s) = src.snapshot(&cur) else { return Ok(None) };
        match s.parents.first().copied() {
            Some(p) => {
                cur = p;
                if cur == bad {
                    found_bad = true;
                }
            }
            None => return Ok(None),
        }
    }
    if !found_bad || bad == good {
        return Ok(None);
    }

    let mut chain = Vec::new();
    let mut x = bad;
    for _ in 0..MAX_BISECT_LANDINGS {
        if x == root {
            break;
        }
        let Ok(s) = src.snapshot(&x) else { break };
        if s.embargo.is_some() {
            return Ok(None);
        }
        let parent = s.parents.first().copied().unwrap_or(root);
        chain.push((x, s, parent));
        x = parent;
        if x == good {
            break;
        }
    }
    if x != good {
        return Ok(None);
    }

    chain.reverse();

    let mut out = Vec::with_capacity(chain.len());
    for (id, snap, parent) in chain {
        let parent_tree = src.snapshot(&parent)?.tree;
        if snap.tree == parent_tree {
            continue;
        }
        let set = edits::edit_set(src, snap.tree, parent_tree)?;
        if set.is_empty() {
            continue;
        }
        if !check_paths.is_empty() && !set.iter().any(|c| check_paths.iter().any(|p| path_under(&c.path, p))) {
            continue;
        }
        if !admin_only && !session_paths.is_empty() && !set.iter().any(|c| session_paths.iter().any(|p| path_under(&c.path, p))) {
            continue;
        }
        out.push(id);
    }
    Ok(Some(out))
}

async fn load_known_checks(
    hub: &Arc<Hub>,
    project: &Project,
    rules: &Rules,
    check_name: &str,
    snaps: &[String],
) -> Result<HashMap<ObjectId, (CheckState, i64)>> {
    type BisectCheckRow = (String, String, i64, i64, String, bool);
    let rows: Vec<BisectCheckRow> = sqlx::query_as(
        "SELECT snapshot, state, run_count, runner_id, session_paths, admin_only \
         FROM checks WHERE project_id = $1 AND name = $2 AND snapshot = ANY($3)",
    )
    .bind(project.id)
    .bind(check_name)
    .bind(snaps)
    .fetch_all(&hub.db)
    .await?;

    let people: Vec<i64> = rows
        .iter()
        .map(|r| r.3)
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let roles = if people.is_empty() {
        std::collections::BTreeMap::new()
    } else {
        let mut conn = hub.db.acquire().await?;
        crate::ci::load_poster_roles(&mut conn, project.id, &people).await?
    };

    let mut known: HashMap<ObjectId, (CheckState, i64)> = HashMap::new();
    for (s_hex, st_str, run_count, runner_id, paths_json, admin_only) in rows {
        if run_count <= 0 {
            continue;
        }
        let (adm, grps) = roles.get(&runner_id).cloned().unwrap_or_default();
        let paths: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
        if !crate::ci::stored_check_counts(project, runner_id, adm, &grps, &paths, admin_only, rules, check_name) {
            continue;
        }
        let (Ok(id), Some(st)) = (ObjectId::from_hex(&s_hex), CheckState::parse(&st_str)) else {
            continue;
        };
        let effective = match st {
            CheckState::Pass => CheckState::Pass,
            CheckState::Fail | CheckState::Pending | CheckState::Error => CheckState::Fail,
        };
        known.insert(id, (effective, run_count));
    }
    Ok(known)
}

async fn drive_bisect(
    hub: &Arc<Hub>,
    project: &Project,
    rules: &Rules,
    b: &mut BisectRow,
    persisted: bool,
    holder: &str,
    epoch: i64,
) -> Result<()> {
    let mut query_snaps: Vec<String> = b.candidates.iter().map(ObjectId::hex).collect();
    query_snaps.push(b.good.hex());
    if let Some(p) = b.culprit_parent {
        query_snaps.push(p.hex());
    }
    query_snaps.sort();
    query_snaps.dedup();

    let mut known = load_known_checks(hub, project, rules, &b.check_name, &query_snaps).await?;
    let mut transitioned_to_confirming = false;

    if b.phase == "searching" {
        let prev_search = (b.good, b.bad, b.lo, b.hi, b.probes.clone());
        loop {
            let mut progressed = false;
            for idx in b.lo..=b.hi {
                let cand = b.candidates[idx];
                if let Some((st, _)) = known.get(&cand).copied() {
                    match st {
                        CheckState::Pass => {
                            b.good = cand;
                            if idx == b.hi {
                                return finish_search(hub, b, "flaky", holder, epoch).await;
                            }
                            b.lo = idx + 1;
                            progressed = true;
                            break;
                        }
                        CheckState::Fail if idx < b.hi => {
                            b.hi = idx;
                            b.bad = cand;
                            progressed = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if !progressed {
                break;
            }
        }

        if b.lo < b.hi {
            let k = rules.check_parallel.get(&b.check_name).copied().unwrap_or(1);
            let indices = probe_indices(b.lo, b.hi, k);
            let new_probes: Vec<ObjectId> = indices.into_iter().map(|i| b.candidates[i]).collect();
            let to_request: Vec<ObjectId> = new_probes
                .iter()
                .copied()
                .filter(|p| !b.probes.contains(p))
                .collect();
            b.probes = new_probes;
            let changed = !persisted
                || (b.good, b.bad, b.lo, b.hi, &b.probes)
                    != (prev_search.0, prev_search.1, prev_search.2, prev_search.3, &prev_search.4);
            if changed && save_bisect(hub, b, holder, epoch).await? {
                for probe in to_request {
                    crate::events::emit_check_requested(
                        hub,
                        project.id,
                        &b.branch,
                        probe,
                        &b.check_name,
                        &b.session_paths,
                        b.admin_only,
                        "bisect",
                    )
                    .await;
                }
            }
            return Ok(());
        }

        let culprit = b.candidates[b.lo];
        let parent = sync::blocking(hub, project.id, move |src| {
            Ok(src
                .snapshot(&culprit)?
                .parents
                .first()
                .copied()
                .unwrap_or_else(sync::root_snapshot_id))
        })
        .await?;

        let parent_target = choose_confirm_parent(hub, project.id, parent, b.good, &b.session_paths, b.admin_only).await?;
        let parent_hex = parent_target.hex();
        if parent_target != sync::root_snapshot_id() && !query_snaps.contains(&parent_hex) {
            let extra = load_known_checks(hub, project, rules, &b.check_name, &[parent_hex]).await?;
            known.extend(extra);
        }

        b.phase = "confirming".to_string();
        b.probes.clear();
        b.culprit = Some(culprit);
        b.culprit_parent = Some(parent_target);
        b.culprit_fails = 0;
        b.parent_passes = if parent_target == sync::root_snapshot_id() { 2 } else { 0 };
        transitioned_to_confirming = true;
    }

    if b.phase == "confirming" {
        let Some(culprit) = b.culprit else { return Ok(()) };
        let parent_target = b.culprit_parent.unwrap_or_else(sync::root_snapshot_id);
        let prev_confirm = (b.culprit_fails, b.parent_passes, b.probes.clone());

        // Saved counts describe the previous request. Only currently authoritative
        // rows count towards confirmation, including after permission changes.
        b.culprit_fails = match known.get(&culprit).copied() {
            Some((CheckState::Pass, _)) => return finish_search(hub, b, "flaky", holder, epoch).await,
            Some((CheckState::Fail, count)) => count.min(i32::MAX as i64) as i32,
            _ => 0,
        };
        b.parent_passes = if parent_target == sync::root_snapshot_id() {
            2
        } else {
            match known.get(&parent_target).copied() {
                Some((CheckState::Fail, _)) => return finish_search(hub, b, "flaky", holder, epoch).await,
                Some((CheckState::Pass, count)) => count.min(i32::MAX as i64) as i32,
                _ => 0,
            }
        };

        let mut needed_probes = Vec::new();
        if b.parent_passes < 1 {
            needed_probes.push(parent_target);
        }
        if b.culprit_fails < 2 {
            needed_probes.push(culprit);
        }

        if !needed_probes.is_empty() {
            let to_request: Vec<ObjectId> = needed_probes
                .iter()
                .copied()
                .filter(|p| !b.probes.contains(p) || (*p == culprit && b.culprit_fails != prev_confirm.0))
                .collect();
            b.probes = needed_probes;
            let changed = !persisted
                || transitioned_to_confirming
                || (b.culprit_fails, b.parent_passes, &b.probes)
                    != (prev_confirm.0, prev_confirm.1, &prev_confirm.2);
            if changed {
                b.confirm_requested_at = veil_core::now_millis();
                if save_bisect(hub, b, holder, epoch).await? {
                    for p in to_request {
                        crate::events::emit_check_requested(
                            hub,
                            project.id,
                            &b.branch,
                            p,
                            &b.check_name,
                            &b.session_paths,
                            b.admin_only,
                            "confirm",
                        )
                        .await;
                    }
                }
            }
            return Ok(());
        }

        b.probes.clear();
        revert_confirmed_culprit(hub, project, b, culprit, holder, epoch).await?;
    }
    Ok(())
}

async fn choose_confirm_parent(
    hub: &Arc<Hub>,
    project_id: i64,
    parent: ObjectId,
    good: ObjectId,
    session_paths: &[String],
    admin_only: bool,
) -> Result<ObjectId> {
    if parent == sync::root_snapshot_id() || parent == good || admin_only || session_paths.is_empty() {
        return Ok(parent);
    }
    let paths = session_paths.to_vec();
    sync::blocking(hub, project_id, move |src| {
        let root = sync::root_snapshot_id();
        let mut cur = parent;
        for _ in 0..MAX_BISECT_LANDINGS {
            if cur == good || cur == root {
                return Ok(cur);
            }
            let s = src.snapshot(&cur)?;
            let p0 = s.parents.first().copied().unwrap_or(root);
            let p_tree = src.snapshot(&p0)?.tree;
            let set = edits::edit_set(src, s.tree, p_tree)?;
            if set.iter().any(|c| paths.iter().any(|p| path_under(&c.path, p))) {
                return Ok(cur);
            }
            cur = p0;
        }
        Ok(good)
    })
    .await
}

async fn sync_queued_reverts(hub: &Arc<Hub>, project_id: i64, branch: Option<&str>) -> Result<()> {
    let sql = if branch.is_some() {
        "SELECT r.branch, r.lineage, r.culprit, q.result FROM bisect_reverts r \
         JOIN landing_queue q ON q.ticket = r.ticket AND q.project_id = r.project_id \
         WHERE r.project_id = $1 AND r.branch = $2 AND r.state = 'queued' \
         AND q.state NOT IN ('queued', 'merging') AND q.result IS NOT NULL"
    } else {
        "SELECT r.branch, r.lineage, r.culprit, q.result FROM bisect_reverts r \
         JOIN landing_queue q ON q.ticket = r.ticket AND q.project_id = r.project_id \
         WHERE r.project_id = $1 AND r.state = 'queued' \
         AND q.state NOT IN ('queued', 'merging') AND q.result IS NOT NULL"
    };
    let mut pending = sqlx::query_as::<_, (String, i64, String, String)>(sql).bind(project_id);
    if let Some(branch) = branch {
        pending = pending.bind(branch);
    }
    for (br, lin, culprit_hex, res_json) in pending.fetch_all(&hub.db).await? {
        let Ok(outcome) = serde_json::from_str::<veil_core::hub::land::LandResult>(&res_json) else {
            continue;
        };
        if outcome.state == LandState::Landed {
            let culprit = ObjectId::from_hex(&culprit_hex).map_err(|e| Error::Other(e.into()))?;
            record_revert_landed(hub, project_id, &br, lin, culprit, outcome.landed.first().copied(), "").await?;
        } else if matches!(outcome.state, LandState::Conflict | LandState::Rejected) {
            sqlx::query(
                "UPDATE bisect_reverts SET state = 'conflict' \
                 WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND culprit = $4 AND state = 'queued'",
            )
            .bind(project_id)
            .bind(&br)
            .bind(lin)
            .bind(&culprit_hex)
            .execute(&hub.db)
            .await?;
        }
    }
    Ok(())
}

/// The waiter and a review reading the queue can observe the same completed
/// revert. Only the transaction that changes its state publishes the event.
async fn record_revert_landed(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    lineage: i64,
    culprit: ObjectId,
    landed: Option<ObjectId>,
    culprit_cid: &str,
) -> Result<()> {
    let branch_name = branch.to_string();
    let culprit_cid = culprit_cid.to_string();
    let event = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let branch = branch_name.clone();
        let culprit_cid = culprit_cid.clone();
        Box::pin(async move {
            crate::prs::close_review_gate(&mut *c, project_id).await?;
            let row: Option<(String, String, String)> = sqlx::query_as(
                "UPDATE bisect_reverts SET state = 'reverted', revert_snapshot = $5, \
                 culprit_change_id = CASE WHEN culprit_change_id = '' THEN $6 ELSE culprit_change_id END \
                 WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND culprit = $4 AND state <> 'reverted' \
                 RETURNING culprit_change_id, check_name, ticket",
            )
            .bind(project_id)
            .bind(&branch)
            .bind(lineage)
            .bind(culprit.hex())
            .bind(landed.map(|id| id.hex()))
            .bind(&culprit_cid)
            .fetch_optional(&mut *c)
            .await?;
            let Some((cid, name, ticket)) = row else { return Ok(None) };
            for sql in [
                "DELETE FROM landed_changes WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND landed = $4",
                "DELETE FROM landings WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND landed = $4 AND submitted <> landed",
            ] {
                sqlx::query(sql)
                    .bind(project_id)
                    .bind(&branch)
                    .bind(lineage)
                    .bind(culprit.hex())
                    .execute(&mut *c)
                    .await?;
            }
            let visibility: Option<(String, bool)> = sqlx::query_as(
                "SELECT session_paths, admin_only FROM bisects WHERE project_id = $1 AND branch = $2 \
                 AND lineage = $3 AND culprit = $4 AND revert_ticket = $5 AND check_name = $6",
            )
            .bind(project_id)
            .bind(&branch)
            .bind(lineage)
            .bind(culprit.hex())
            .bind(ticket)
            .bind(&name)
            .fetch_optional(&mut *c)
            .await?;
            Ok(Some((cid, name, visibility)))
        })
    })
    .await?;
    if let (Some((cid, name, visibility)), Some(rev)) = (event, landed) {
        // Older, superseded searches may have no surviving visibility data.
        // In that case never disclose the check name to non-admins.
        let (paths, admin_only) = visibility
            .and_then(|(json, admin)| serde_json::from_str::<Vec<String>>(&json).ok().map(|paths| (paths, admin)))
            .unwrap_or_else(|| (Vec::new(), true));
        crate::events::emit_reverted(hub, project_id, branch, culprit, &cid, rev, &name, &paths, admin_only).await;
    }
    Ok(())
}

async fn server_revert_origin(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    culprit: ObjectId,
) -> Result<Option<(ObjectId, String)>> {
    sync_queued_reverts(hub, project_id, Some(branch)).await?;
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT culprit, culprit_change_id FROM bisect_reverts \
         WHERE project_id = $1 AND branch = $2 AND revert_snapshot = $3 LIMIT 1",
    )
    .bind(project_id)
    .bind(branch)
    .bind(culprit.hex())
    .fetch_optional(&hub.db)
    .await?;
    let Some((orig_hex, mut orig_cid)) = row else {
        return Ok(None);
    };
    let orig = ObjectId::from_hex(&orig_hex).map_err(|e| Error::Other(e.into()))?;
    if orig_cid.is_empty() {
        orig_cid = sync::blocking(hub, project_id, move |src| {
            Ok(src.snapshot(&orig)?.change_id.to_string())
        })
        .await?;
    }
    Ok(Some((orig, orig_cid)))
}

async fn revert_confirmed_culprit(
    hub: &Arc<Hub>,
    project: &Project,
    b: &mut BisectRow,
    culprit: ObjectId,
    holder: &str,
    epoch: i64,
) -> Result<()> {
    if crate::embargo::is_withheld_for_query(hub, project.id, &culprit).await? {
        b.phase = "unconfirmed".to_string();
        save_bisect(hub, b, holder, epoch).await?;
        return Ok(());
    }

    if let Some((original, original_cid)) = server_revert_origin(hub, project.id, &b.branch, culprit).await? {
        let culprit_cid = sync::blocking(hub, project.id, move |src| {
            Ok(src.snapshot(&culprit)?.change_id.to_string())
        })
        .await?;
        b.phase = "needs a person".to_string();
        if save_bisect(hub, b, holder, epoch).await? {
            crate::events::emit_needs_person(
                hub,
                project.id,
                &b.branch,
                culprit,
                &culprit_cid,
                original,
                &original_cid,
                &b.check_name,
                &b.session_paths,
                b.admin_only,
            )
            .await;
        }
        return Ok(());
    }

    let (culprit_cid, culprit_patch, touches_policy_or_rules, revert_snap_id, revert_raw) =
        sync::blocking(hub, project.id, {
            let identity = hub.identity.clone();
            move |src| {
                let cs = src.snapshot(&culprit)?;
                let p0 = cs
                    .parents
                    .first()
                    .copied()
                    .unwrap_or_else(sync::root_snapshot_id);
                let ps = src.snapshot(&p0)?;
                let set = edits::edit_set(src, cs.tree, ps.tree)?;
                let touches_special = set.iter().any(|c| veil_core::hub::agent::decides_access(&c.path));
                let cid_str = cs.change_id.to_string();
                let patch = crate::prs::edits_id(src, culprit, p0)?.unwrap_or_default();
                let mut h = blake3::Hasher::new();
                h.update(b"veil-bisect-revert-1:");
                h.update(&src.project.to_le_bytes());
                h.update(&culprit.0);
                let rev_cid = ChangeId(h.finalize().as_bytes()[..16].try_into().unwrap());
                let mut rev_snap = Snapshot {
                    parents: vec![culprit],
                    change_id: rev_cid,
                    tree: ps.tree,
                    description: Text::Plain(format!("revert {cid_str}")),
                    author: "server".to_string(),
                    timestamp: cs.timestamp.saturating_add(1),
                    predecessors: Vec::new(),
                    conflicts: Vec::new(),
                    embargo: None,
                    agent: Some(Attribution {
                        agent: "server/bisect".to_string(),
                        task: Some(format!("revert:{cid_str}")),
                        prompt: None,
                        run: None,
                    }),
                    abandoned: None,
                    attempts: Vec::new(),
                    signature: None,
                };
                rev_snap.sign(&identity);
                let raw = Bytes::from(Object::Snapshot(rev_snap).encode());
                let id = ObjectId::hash(&raw);
                Ok((cid_str, patch, touches_special, id, raw))
            }
        })
        .await?;

    if touches_policy_or_rules {
        b.phase = "conflict".to_string();
        save_bisect(hub, b, holder, epoch).await?;
        return Ok(());
    }

    hub.objects.put(project.id, &revert_snap_id, revert_raw).await?;

    let (admin, _, epochs) = perm::landing_admin(hub, project).await?;
    let Person { id: admin_id, name: admin_name, device_key: admin_device_key, .. } = admin;

    let ticket = format!(
        "revert-{}-{}-{}-{}",
        project.id,
        b.branch,
        b.lineage,
        &culprit.hex()[..16]
    );
    let stack = vec![Entry::plain(revert_snap_id, culprit)];
    let stack_json = crate::landing::encode_stack(&stack);

    let pid = project.id;
    // Object storage and permission checks can outlive the original lease or
    // the check requirement. Re-read the rules and tested bound before enqueue.
    let rules = crate::ci::default_branch_rules(hub, project).await?;
    let tested = tested_snapshot(hub, pid, &b.branch, b.lineage).await?;
    if !search_is_current(hub, &rules, b, tested, holder, epoch).await? {
        return Ok(());
    }
    b.phase = "reverting".to_string();
    b.revert_ticket = Some(ticket.clone());
    let reverting = Arc::new(b.clone());
    let lease_holder = holder.to_string();
    let p_epoch = epochs.person;
    let j_epoch = epochs.project.map_or(0, |(_, e)| e);
    let cid = culprit_cid.clone();
    let enqueued = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let reverting = reverting.clone();
        let lease_holder = lease_holder.clone();
        let culprit_patch = culprit_patch.clone();
        let cid = cid.clone();
        let admin_name = admin_name.clone();
        let admin_device_key = admin_device_key.clone();
        let stack_json = stack_json.clone();
        Box::pin(async move {
            if !save_bisect_in(&mut *c, &reverting, &lease_holder, epoch).await? {
                return Ok(false);
            }
            let ticket = reverting.revert_ticket.as_deref().expect("reverting with a ticket");
            sqlx::query(
                "INSERT INTO snapshots (project_id, id, author) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(pid)
            .bind(revert_snap_id.hex())
            .bind(admin_id)
            .execute(&mut *c)
            .await?;

            let inserted = sqlx::query(
                "INSERT INTO bisect_reverts (project_id, branch, lineage, culprit, culprit_change_id, check_name, ticket, state, created_at, culprit_patch) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued', (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT, $8) \
                 ON CONFLICT (project_id, branch, lineage, culprit) DO NOTHING",
            )
            .bind(pid)
            .bind(&reverting.branch)
            .bind(reverting.lineage)
            .bind(culprit.hex())
            .bind(&cid)
            .bind(&reverting.check_name)
            .bind(ticket)
            .bind(&culprit_patch)
            .execute(&mut *c)
            .await?
            .rows_affected();

            if inserted == 1 {
                sqlx::query(
                    "INSERT INTO landing_queue ( \
                        project_id, branch, ticket, person_id, person_name, device_key, stack, lineage, \
                        person_epoch, project_epoch, priority, state, created_at \
                     ) VALUES ( \
                        $1, $2, $3, $4, $5, $6, $7, $8, \
                        $9, $10, 1, 'queued', (extract(epoch FROM clock_timestamp()) * 1000000)::BIGINT \
                     )",
                )
                .bind(pid)
                .bind(&reverting.branch)
                .bind(ticket)
                .bind(admin_id)
                .bind(&admin_name)
                .bind(&admin_device_key)
                .bind(&stack_json)
                .bind(reverting.lineage)
                .bind(p_epoch)
                .bind(j_epoch)
                .execute(&mut *c)
                .await?;
            }
            Ok(true)
        })
    })
    .await?;
    if !enqueued {
        return Ok(());
    }
    hub.caches.put_committed(project.id, &revert_snap_id);

    let w = hub.landing.register(hub, &ticket);
    if let Some((_, cur)) = crate::landing::read(hub, project.id, admin_id, &ticket).await? {
        let outcome = if cur.state == LandState::Queued {
            crate::landing::ensure(hub, project.id, &b.branch);
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(6_000);
            crate::landing::wait(hub, project.id, admin_id, &b.branch, w, deadline).await?
        } else {
            crate::landing::abandon(hub, w);
            cur
        };
        apply_revert_outcome(hub, b, culprit, &culprit_cid, outcome, holder, epoch).await?;
    } else {
        crate::landing::abandon(hub, w);
    }

    Ok(())
}

async fn apply_revert_outcome(
    hub: &Arc<Hub>,
    b: &mut BisectRow,
    culprit: ObjectId,
    culprit_cid: &str,
    outcome: veil_core::hub::land::LandResult,
    holder: &str,
    epoch: i64,
) -> Result<()> {
    let project_id = b.project_id;
    match outcome.state {
        LandState::Landed => {
            let landed = outcome.landed.first().copied();
            record_revert_landed(hub, project_id, &b.branch, b.lineage, culprit, landed, culprit_cid).await?;
            b.phase = "reverted".to_string();
            b.revert_snapshot = landed;
            save_bisect(hub, b, holder, epoch).await?;
        }
        LandState::Conflict | LandState::Rejected => {
            b.phase = "conflict".to_string();
            save_bisect(hub, b, holder, epoch).await?;
            sqlx::query(
                "UPDATE bisect_reverts SET state = 'conflict' \
                 WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND culprit = $4",
            )
            .bind(project_id)
            .bind(&b.branch)
            .bind(b.lineage)
            .bind(culprit.hex())
            .execute(&hub.db)
            .await?;
        }
        LandState::Queued => {}
    }
    Ok(())
}

async fn settle_revert_leased(hub: &Arc<Hub>, b: &mut BisectRow, holder: &str, epoch: i64) -> Result<()> {
    let project_id = b.project_id;
    let branch = b.branch.as_str();
    let (Some(ticket), Some(culprit)) = (b.revert_ticket.clone(), b.culprit) else {
        return finish_search(hub, b, "unconfirmed", holder, epoch).await;
    };
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT state, result FROM landing_queue WHERE project_id = $1 AND ticket = $2",
    )
    .bind(project_id)
    .bind(&ticket)
    .fetch_optional(&hub.db)
    .await?;
    let Some((state, res_opt)) = row else {
        // Completed queue rows expire. Recover a settled outcome from the
        // durable revert record without treating a missing ticket as pending.
        let archived: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT state, revert_snapshot FROM bisect_reverts \
             WHERE project_id = $1 AND branch = $2 AND lineage = $3 AND culprit = $4 AND ticket = $5",
        )
        .bind(project_id)
        .bind(branch)
        .bind(b.lineage)
        .bind(culprit.hex())
        .bind(&ticket)
        .fetch_optional(&hub.db)
        .await?;
        let phase = match archived {
            Some((state, snapshot)) if state == "reverted" => {
                b.revert_snapshot = snapshot.map(|s| ObjectId::from_hex(&s).map_err(|e| Error::Other(e.into()))).transpose()?;
                "reverted"
            }
            Some((state, _)) if state == "conflict" => "conflict",
            _ => "unconfirmed",
        };
        return finish_search(hub, b, phase, holder, epoch).await;
    };
    if state == "queued" || state == "merging" {
        crate::landing::ensure(hub, project_id, branch);
        return Ok(());
    }
    let res_json = res_opt.ok_or_else(|| Error::Other(anyhow::anyhow!("missing completed revert outcome")))?;
    let outcome = serde_json::from_str(&res_json).map_err(|e| Error::Other(e.into()))?;
    let culprit_cid = sync::blocking(hub, project_id, move |src| {
        Ok(src.snapshot(&culprit)?.change_id.to_string())
    })
    .await?;
    apply_revert_outcome(hub, b, culprit, &culprit_cid, outcome, holder, epoch).await
}

/// Synchronize a `reverting` bisect row with its `landing_queue` outcome if it finished after `revert_confirmed_culprit` returned.
pub async fn sync_revert_outcome(hub: &Arc<Hub>, project_id: i64, branch: &str) -> Result<()> {
    let Some(b) = load_bisect(hub, project_id, branch).await? else {
        return Ok(());
    };
    if b.phase != "reverting" {
        return Ok(());
    };
    let Some((holder, epoch)) = acquire_lease(hub, project_id, branch).await? else {
        return Ok(());
    };
    let r = async {
        let Some(mut current) = load_bisect(hub, project_id, branch).await? else { return Ok(()) };
        if current.phase != "reverting"
            || current.lineage != b.lineage
            || current.culprit != b.culprit
            || current.revert_ticket != b.revert_ticket
        {
            return Ok(());
        }
        settle_revert_leased(hub, &mut current, &holder, epoch).await
    }
    .await;
    release_lease(hub, project_id, branch, &holder, epoch).await;
    r
}

/// `GET /v1/projects/{p}/bisect/{branch}`: the current or last bisect on `branch`, projected and visibility-filtered for the caller.
pub async fn status_route(
    State(hub): State<HubState>,
    caller: Caller,
    Path((p, branch)): Path<(String, String)>,
) -> Result<Json<BisectStatus>> {
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let _ = reconcile_branch(&hub, &project, &branch).await;
    let _ = sync_revert_outcome(&hub, project.id, &branch).await;

    let Some(b) = load_bisect(&hub, project.id, &branch).await? else {
        return Err(Error::not_found(format!("no bisect on branch '{branch}'")));
    };

    let sees_check = crate::ci::can_see_check(&project, &viewer, &b.session_paths, b.admin_only);

    let project_visible = async |ids: &[ObjectId]| -> Result<Vec<ObjectId>> {
        let mut visible = Vec::new();
        for &id in ids {
            if let Some(projected) = visible_projection(&hub, &project, &viewer, id).await? {
                if !visible.contains(&projected) {
                    visible.push(projected);
                }
            }
        }
        Ok(visible)
    };
    let vis_candidates = project_visible(&b.candidates).await?;
    if vis_candidates.is_empty() {
        return Err(Error::not_found(format!("no bisect on branch '{branch}'")));
    }

    let vis_probes = project_visible(&b.probes).await?;

    let mut vis_culprit = None;
    let mut vis_culprit_cid = None;
    let mut vis_original = None;
    let mut vis_original_cid = None;
    if let Some(c) = b.culprit {
        if let Some(pc) = visible_projection(&hub, &project, &viewer, c).await? {
            vis_culprit = Some(pc);
            let cid = sync::blocking(&hub, project.id, move |src| {
                Ok(src.snapshot(&c)?.change_id.to_string())
            })
            .await?;
            vis_culprit_cid = Some(cid);
        }
        if b.phase == "needs a person" {
            if let Some((orig, ocid)) = server_revert_origin(&hub, project.id, &b.branch, c).await? {
                if let Some(po) = visible_projection(&hub, &project, &viewer, orig).await? {
                    vis_original = Some(po);
                    vis_original_cid = Some(ocid);
                }
            }
        }
    }

    let mut vis_revert = None;
    if let Some(r) = b.revert_snapshot {
        vis_revert = visible_projection(&hub, &project, &viewer, r).await?;
    }

    if (!sees_check || b.culprit.is_some()) && vis_culprit.is_none() && vis_revert.is_none() && vis_original.is_none() {
        return Err(Error::not_found(format!("no bisect on branch '{branch}'")));
    }

    if crate::embargo::is_withheld_from_viewer(&hub, &project, &viewer, &b.good).await?
        || crate::embargo::is_withheld_from_viewer(&hub, &project, &viewer, &b.bad).await?
    {
        return Err(Error::not_found(format!("no bisect on branch '{branch}'")));
    }
    let p_good = sync::projected(&hub, &project, &viewer, b.good).await?;
    let p_bad = sync::projected(&hub, &project, &viewer, b.bad).await?;
    if p_good == p_bad && !sees_check {
        return Err(Error::not_found(format!("no bisect on branch '{branch}'")));
    }

    Ok(Json(BisectStatus {
        branch: b.branch,
        phase: b.phase,
        check: sees_check.then_some(b.check_name),
        good: p_good,
        bad: p_bad,
        candidates: vis_candidates,
        probes: vis_probes,
        culprit: vis_culprit,
        culprit_change_id: vis_culprit_cid,
        original: vis_original,
        original_change_id: vis_original_cid,
        revert: vis_revert,
        revert_ticket: (viewer.admin || vis_revert.is_some()).then_some(b.revert_ticket).flatten(),
        updated_at: b.updated_at,
    }))
}

pub(crate) async fn visible_projection(
    hub: &Arc<Hub>,
    project: &Project,
    viewer: &Viewer,
    real: ObjectId,
) -> Result<Option<ObjectId>> {
    if real == sync::root_snapshot_id() {
        return Ok(None);
    }
    if crate::embargo::is_withheld_from_viewer(hub, project, viewer, &real).await? {
        return Ok(None);
    }
    crate::landing::visible_change(hub, project, viewer, real).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestry_walk_includes_the_last_step_and_preserves_read_errors() {
        let id = |i: usize| ObjectId::hash(&i.to_le_bytes());
        for distance in [1023, 1024, 1025] {
            let mut remaining = distance;
            let above = is_first_parent_above(id(distance), id(0), |_| {
                remaining -= 1;
                Ok(id(remaining))
            }).unwrap();
            assert_eq!(above, distance <= MAX_BISECT_LANDINGS);
        }
        assert!(!is_first_parent_above(id(0), id(0), |_| unreachable!()).unwrap());
        assert!(is_first_parent_above(id(1), id(0), |_| Err(Error::busy())).is_err());
    }

    #[test]
    fn probes_are_ordered_and_bounded() {
        assert!(probe_indices(5, 5, 2).is_empty());
        assert_eq!(probe_indices(1, 2, 8), [1]);
        assert_eq!(probe_indices(1, 9, 3), [3, 5, 7]);
        let probes = probe_indices(1, usize::MAX, 9);
        assert_eq!(probes.len(), 8);
        assert!(probes.windows(2).all(|p| p[0] < p[1]));
        assert!(probes[7] < usize::MAX);
    }
}
