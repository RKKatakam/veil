//! Embargoes through the server, hidden embargo lines, and the scheduled release service (`docs/HUB.md` §13.31; `docs/design/server/phase-4-agent-scale.md` §4.8, decisions 8 and 9, and §6 row 8; milestone S22).

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    extract::{Path, State as AxumState},
    Json,
};
use sqlx::PgConnection;
use veil_core::{
    embargo::{embargo_branch, embargo_id_of_branch},
    hub::{
        land::LandState,
        wire::PushRequest,
    },
    keychain::EmbargoRecord,
    object::Snapshot,
    ObjectId,
};

use crate::{
    auth::{Caller, Person},
    error::{Error, Result},
    perm::{self, Binding, Project, Viewer},
    Hub, HubState,
};

/// Shared embargo release service state on [`Hub`].
#[derive(Default)]
pub struct State {
    clock_offset_ms: AtomicI64,
    fail_next: AtomicU64,
    retried_failures: AtomicU64,
    wake: tokio::sync::Notify,
}

impl State {
    pub fn set_clock_offset_ms(&self, offset_ms: i64) {
        self.clock_offset_ms.store(offset_ms, Ordering::SeqCst);
    }

    pub fn clock_offset_ms(&self) -> i64 {
        self.clock_offset_ms.load(Ordering::SeqCst)
    }

    pub fn fail_next_releases(&self, count: u64) {
        self.fail_next.store(count, Ordering::SeqCst);
    }

    pub fn retried_failures(&self) -> u64 {
        self.retried_failures.load(Ordering::SeqCst)
    }

    pub fn wake(&self) {
        self.wake.notify_waiters();
    }
}

/// An embargo line row created or updated during a push transaction.
#[derive(Clone, Debug)]
pub struct LineUpsert {
    pub embargo_id: String,
    pub group_names: Vec<String>,
    pub target_branch: String,
    pub embargo_branch: String,
    pub until_ms: Option<i64>,
    pub released_at: Option<i64>,
    pub record_json: String,
    pub created_by: String,
    pub created_at: i64,
}

fn in_bound_groups(project: &Project, viewer: &Viewer, group_names: &[String]) -> Option<bool> {
    if viewer.admin {
        return Some(true);
    }
    if viewer.groups.is_empty() || group_names.is_empty() {
        return Some(false);
    }
    let bound = group_names.iter().any(|g| matches!(project.bindings.get(g), Some(Binding::Group(gid)) if viewer.groups.contains(gid)));
    bound.then_some(true)
}

/// Does `viewer` belong to at least one of `group_names` in `project` (or is `viewer` an admin of `project`)?
pub async fn can_see_groups(hub: &Hub, project: &Project, viewer: &Viewer, group_names: &[String]) -> Result<bool> {
    if let Some(known) = in_bound_groups(project, viewer, group_names) {
        return Ok(known);
    }
    let mut c = hub.db.acquire().await?;
    can_see_groups_conn(&mut c, project, viewer, group_names).await
}

async fn can_see_groups_conn(c: &mut PgConnection, project: &Project, viewer: &Viewer, group_names: &[String]) -> Result<bool> {
    if let Some(known) = in_bound_groups(project, viewer, group_names) {
        return Ok(known);
    }
    let gids: Vec<i64> = sqlx::query_scalar("SELECT id FROM groups WHERE project_id = $1 AND name = ANY($2)")
        .bind(project.id)
        .bind(group_names)
        .fetch_all(&mut *c)
        .await?;
    Ok(gids.into_iter().any(|gid| viewer.groups.contains(&gid)))
}

/// Can `viewer` see the embargo `embargo_id` in `project`?
pub async fn can_see(hub: &Hub, project: &Project, viewer: &Viewer, embargo_id: &str) -> Result<bool> {
    if viewer.admin {
        return Ok(true);
    }
    let mut c = hub.db.acquire().await?;
    can_see_conn(&mut c, project, viewer, embargo_id).await
}

/// [`can_see`] on a connection (a landing batch counts an embargoed PR's approvals inside its transaction: BUG-1880).
pub async fn can_see_conn(c: &mut PgConnection, project: &Project, viewer: &Viewer, embargo_id: &str) -> Result<bool> {
    if viewer.admin {
        return Ok(true);
    }
    let row: Option<(Vec<String>, Option<i64>)> =
        sqlx::query_as("SELECT group_names, released_at FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2")
            .bind(project.id)
            .bind(embargo_id)
            .fetch_optional(&mut *c)
            .await?;
    let Some((groups, released_at)) = row else {
        return Ok(false);
    };
    if released_at.is_some() {
        return Ok(true);
    }
    can_see_groups_conn(c, project, viewer, &groups).await
}

/// Filter branch `(name, target)` rows from `branches` so that hidden embargo branches (`embargo/<id>`) are only visible to members of that embargo's groups (and admins).
pub async fn filter_branches(
    hub: &Hub,
    project: &Project,
    viewer: &Viewer,
    rows: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    if viewer.admin || !rows.iter().any(|(name, _)| embargo_id_of_branch(name).is_some()) {
        return Ok(rows.to_vec());
    }
    let mut out = Vec::with_capacity(rows.len());
    for (name, target) in rows {
        if let Some(eid) = embargo_id_of_branch(name) {
            if !can_see(hub, project, viewer, eid).await? {
                continue;
            }
        }
        out.push((name.clone(), target.clone()));
    }
    Ok(out)
}

/// The [`EmbargoRecord`]s in `project` visible to `viewer` (active embargoes they are in, plus recently released ones so `vl pull` can mark local keychain records released). Outsiders receive an empty list.
pub async fn embargoes_for(hub: &Hub, project: &Project, viewer: &Viewer) -> Result<Vec<EmbargoRecord>> {
    let rows: Vec<(Vec<String>, String)> = sqlx::query_as(
        "SELECT group_names, record_json FROM embargo_lines WHERE project_id = $1 ORDER BY created_at, embargo_id",
    )
    .bind(project.id)
    .fetch_all(&hub.db)
    .await?;
    let mut out = Vec::new();
    for (groups, json) in rows {
        if can_see_groups(hub, project, viewer, &groups).await? {
            if let Ok(rec) = serde_json::from_str::<EmbargoRecord>(&json) {
                out.push(rec);
            }
        }
    }
    Ok(out)
}

/// [`embargoes_for`], using the live `embargo_lines` check already performed by `caches::read_epochs` on this request (`Epochs::no_embargoes`). Nothing about embargoes is cached across requests: when `epochs` did not check this project or saw any row (active or released), [`embargoes_for`] runs live.
pub async fn embargoes_for_at(
    hub: &Hub,
    project: &Project,
    viewer: &Viewer,
    epochs: &crate::caches::Epochs,
) -> Result<Vec<EmbargoRecord>> {
    if epochs.no_embargoes(project.id) {
        return Ok(Vec::new());
    }
    embargoes_for(hub, project, viewer).await
}

/// Batched version of [`is_withheld_for_query`]: returns the subset of `snapshots` (real or projected)
/// currently on an active embargo line in `project` in a single query.
pub async fn withheld_for_query_set(hub: &Hub, project: i64, snapshots: &[ObjectId]) -> Result<HashSet<ObjectId>> {
    let root = crate::sync::root_snapshot_id();
    let hexes: Vec<String> = snapshots.iter().filter(|id| **id != root).map(ObjectId::hex).collect();
    if hexes.is_empty() {
        return Ok(HashSet::new());
    }
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT q.id FROM UNNEST($2::text[]) AS q(id) \
         WHERE EXISTS ( \
             SELECT 1 FROM embargo_snapshots s \
             JOIN embargo_lines l ON l.project_id = s.project_id AND l.embargo_id = s.embargo_id \
             WHERE s.project_id = $1 AND l.released_at IS NULL \
               AND (s.snapshot = q.id OR s.snapshot IN ( \
                   SELECT real_id FROM projections WHERE project_id = $1 AND projected_id = q.id AND NOT collapsed \
               )) \
         )",
    )
    .bind(project)
    .bind(&hexes)
    .fetch_all(&hub.db)
    .await?;
    Ok(found.into_iter().filter_map(|h| ObjectId::from_hex(&h).ok()).collect())
}

/// The unreleased `embargo_id` of `snapshot` (real or projected), if any. Independent of any viewer's embargo group membership.
pub async fn active_embargo_of_snapshot(hub: &Hub, project: i64, snapshot: &ObjectId) -> Result<Option<String>> {
    if *snapshot == crate::sync::root_snapshot_id() {
        return Ok(None);
    }
    let hex = snapshot.hex();
    let eid: Option<String> = sqlx::query_scalar(
        "SELECT s.embargo_id FROM embargo_snapshots s \
         JOIN embargo_lines l ON l.project_id = s.project_id AND l.embargo_id = s.embargo_id \
         WHERE s.project_id = $1 \
           AND (s.snapshot = $2 OR s.snapshot IN (SELECT real_id FROM projections WHERE project_id = $1 AND projected_id = $2 AND NOT collapsed)) \
           AND l.released_at IS NULL LIMIT 1",
    )
    .persistent(false)
    .bind(project)
    .bind(&hex)
    .fetch_optional(&hub.db)
    .await?;
    Ok(eid)
}

/// Is `snapshot` (real or projected) on an active embargo line in `project`? Used by the query API to withhold unreleased embargo snapshots from every viewer (including admins) until release.
pub async fn is_withheld_for_query(hub: &Hub, project: i64, snapshot: &ObjectId) -> Result<bool> {
    Ok(active_embargo_of_snapshot(hub, project, snapshot).await?.is_some())
}

/// [`is_withheld_from_viewer`], for a request that read, with its epochs, whether `project` has an unreleased embargo line (`caches::read_epochs`: the request's one statement, before anything it answers). With none, nothing of the project is withheld from anyone, and no statement is made: the answer the database gave at the moment of the request, as every permission is answered (`caches`). What such a request then serves it named, or reached from what it named, when no embargo was unreleased; an embargo committed before a request starts is seen by it, on every server. A pull asked once or twice for every snapshot it named, in projects with no embargo at all (BUG-1947). With an unreleased line, or for a request that did not read the project's (`Epochs::embargo_free`), each snapshot is asked about, as before. **The answer covers only what existed when the request read it**: a route that resolves an id afterwards calls [`withheld_since`] after its last resolution.
pub async fn is_withheld_in(hub: &Hub, project: &Project, viewer: &Viewer, epochs: &crate::caches::Epochs, snapshot: &ObjectId) -> Result<bool> {
    if epochs.embargo_free(project.id) {
        return Ok(false);
    }
    is_withheld_from_viewer(hub, project, viewer, snapshot).await
}

/// What [`is_withheld_in`]'s "no embargo" cannot answer for: the snapshots a request found **after** it read that. `resolved` is every snapshot the request named with the real snapshot the server then found behind it (`sync::resolve_first`: for a projected id, the snapshot the viewer's own view projects to it, falling back across other views if their own view has none), and this is called after the last of them was found, before anything of them is read or projected. An embargoed snapshot committed in between can be what a named id now stands for (an embargo member of the same or another view pulled it and stored the row), and the flag read before it says nothing of it: the routes served it (BUG-1947's review). So a request that read "no unreleased line" reads it once more here, one statement for the request: still none, and nothing it found is withheld (a line and its snapshots commit together, `record_in_tx`, so one committed before the snapshot was found is seen); with one, every snapshot is asked about, named and real, as a request that read the line asks. A request that read a line, or none for `project`, asked about each already. The id named, of the first that is withheld.
pub async fn withheld_since(
    hub: &Hub,
    project: &Project,
    viewer: &Viewer,
    epochs: &crate::caches::Epochs,
    resolved: &[(ObjectId, ObjectId)],
) -> Result<Option<ObjectId>> {
    if viewer.admin || resolved.is_empty() || !epochs.embargo_free(project.id) {
        return Ok(None);
    }
    let unreleased: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM embargo_lines WHERE project_id = $1 AND released_at IS NULL)")
        .bind(project.id)
        .fetch_one(&hub.db)
        .await?;
    if !unreleased {
        return Ok(None);
    }
    for (named, real) in resolved {
        if is_withheld_from_viewer(hub, project, viewer, named).await? || (real != named && is_withheld_from_viewer(hub, project, viewer, real).await?) {
            return Ok(Some(*named));
        }
    }
    Ok(None)
}

/// Is `snapshot` (real or projected) withheld from `viewer` in sync routes (`history`, `fetch`, `resolve_for`) because it belongs to an unreleased embargo that `viewer` is not in?
pub async fn is_withheld_from_viewer(hub: &Hub, project: &Project, viewer: &Viewer, snapshot: &ObjectId) -> Result<bool> {
    if viewer.admin || *snapshot == crate::sync::root_snapshot_id() {
        return Ok(false);
    }
    hub.caches.stats.embargo_asks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let hex = snapshot.hex();
    let vk = project.view(viewer).key();
    let groups: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT l.group_names FROM embargo_snapshots s \
         JOIN embargo_lines l ON l.project_id = s.project_id AND l.embargo_id = s.embargo_id \
         WHERE s.project_id = $1 \
           AND (s.snapshot = $2 OR s.snapshot IN (SELECT real_id FROM projections WHERE project_id = $1 AND view_key = $3 AND projected_id = $2 AND NOT collapsed)) \
           AND l.released_at IS NULL LIMIT 1",
    )
    .persistent(false)
    .bind(project.id)
    .bind(&hex)
    .bind(&vk)
    .fetch_optional(&hub.db)
    .await?;
    let Some(groups) = groups else {
        return Ok(false);
    };
    Ok(!can_see_groups(hub, project, viewer, &groups).await?)
}

/// Every unreleased `embargo_id` in `project_id`. Used by query routes, which withhold all unreleased embargoes from every viewer (including admins), to exclude embargoed rows when resolving a projected snapshot id.
pub async fn active_embargo_ids(hub: &Hub, project_id: i64) -> Result<Vec<String>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT embargo_id FROM embargo_lines WHERE project_id = $1 AND released_at IS NULL",
    )
    .bind(project_id)
    .fetch_all(&hub.db)
    .await?;
    Ok(ids)
}

/// Every unreleased `embargo_id` in `project` that `viewer` cannot see. Empty for project admins and when no unreleased embargo hides anything from `viewer`. Used by `projections` resolvers to exclude withheld rows before choosing among candidates under a shared `view_key` (BUG-2850).
pub async fn withheld_embargo_ids(hub: &Hub, project: &Project, viewer: &Viewer) -> Result<Vec<String>> {
    if viewer.admin {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT embargo_id, group_names FROM embargo_lines WHERE project_id = $1 AND released_at IS NULL",
    )
    .bind(project.id)
    .fetch_all(&hub.db)
    .await?;
    let mut out = Vec::new();
    for (eid, groups) in rows {
        if !can_see_groups(hub, project, viewer, &groups).await? {
            out.push(eid);
        }
    }
    Ok(out)
}

/// Reusable active-embargo ancestry state loaded once per push/request.
pub(crate) struct EmbargoAncestry {
    active_set: HashSet<String>,
    tagged: HashMap<ObjectId, Vec<String>>,
    public_ancs: HashSet<ObjectId>,
}

impl EmbargoAncestry {
    pub(crate) async fn load(
        hub: &Arc<Hub>,
        project_id: i64,
        staged: Option<Arc<crate::sync::Staged>>,
    ) -> Result<Option<Arc<Self>>> {
        let active_ids: Vec<String> = sqlx::query_scalar(
            "SELECT embargo_id FROM embargo_lines WHERE project_id = $1 AND released_at IS NULL",
        )
        .bind(project_id)
        .fetch_all(&hub.db)
        .await?;
        if active_ids.is_empty() {
            return Ok(None);
        }
        let active_set: HashSet<String> = active_ids.into_iter().collect();

        let snap_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT s.snapshot, s.embargo_id FROM embargo_snapshots s \
             JOIN embargo_lines l ON l.project_id = s.project_id AND l.embargo_id = s.embargo_id \
             WHERE s.project_id = $1 AND l.released_at IS NULL",
        )
        .bind(project_id)
        .fetch_all(&hub.db)
        .await?;
        let mut tagged: HashMap<ObjectId, Vec<String>> = HashMap::new();
        for (s_hex, eid) in snap_rows {
            if let Ok(oid) = ObjectId::from_hex(&s_hex) {
                tagged.entry(oid).or_default().push(eid);
            }
        }

        let branch_rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT target, hidden_for_embargo FROM branches WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_all(&hub.db)
        .await?;
        let mut public_tips: Vec<ObjectId> = Vec::new();
        for (t_hex, hidden) in branch_rows {
            let Ok(oid) = ObjectId::from_hex(&t_hex) else { continue };
            match hidden {
                Some(eid) if active_set.contains(&eid) => {
                    let v = tagged.entry(oid).or_default();
                    if !v.contains(&eid) {
                        v.push(eid);
                    }
                }
                None => public_tips.push(oid),
                _ => {}
            }
        }

        let root = crate::sync::root_snapshot_id();
        let ancestry = crate::sync::blocking_staged(hub, project_id, staged, move |src| {
            let mut public_ancs: HashSet<ObjectId> = HashSet::new();
            let mut p_queue: std::collections::VecDeque<ObjectId> = public_tips.into();
            while let Some(cur) = p_queue.pop_front() {
                if cur == root || public_ancs.len() >= 512 || tagged.contains_key(&cur) {
                    continue;
                }
                let Ok(s) = src.snapshot(&cur) else { continue };
                if s.embargo.as_ref().is_some_and(|e| active_set.contains(e))
                    || s.attempts.iter().any(|a| tagged.contains_key(a))
                {
                    continue;
                }
                if public_ancs.insert(cur) {
                    p_queue.extend(s.parents.iter().chain(&s.attempts).copied());
                }
            }
            Ok(Arc::new(EmbargoAncestry { active_set, tagged, public_ancs }))
        })
        .await?;
        Ok(Some(ancestry))
    }

    pub(crate) async fn check_each(
        self: &Arc<Self>,
        hub: &Arc<Hub>,
        project_id: i64,
        starts: &[ObjectId],
        fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>,
        staged: Option<Arc<crate::sync::Staged>>,
    ) -> Result<HashMap<ObjectId, std::collections::BTreeSet<String>>> {
        use std::collections::BTreeSet;
        if starts.is_empty() {
            return Ok(HashMap::new());
        }
        let mut uniq: Vec<ObjectId> = starts.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        let fresh_map: HashMap<ObjectId, Vec<ObjectId>> =
            fresh.iter().map(|(k, (ps, _))| (*k, ps.clone())).collect();
        let this = self.clone();
        let root = crate::sync::root_snapshot_id();
        crate::sync::blocking_staged(hub, project_id, staged, move |src| {
            let mut results: HashMap<ObjectId, BTreeSet<String>> = HashMap::with_capacity(uniq.len());
            let mut clean: HashSet<ObjectId> = HashSet::new();
            for start in uniq {
                let mut found: BTreeSet<String> = BTreeSet::new();
                let mut visited: HashSet<ObjectId> = HashSet::new();
                let mut queue: std::collections::VecDeque<ObjectId> = std::collections::VecDeque::from([start]);
                while let Some(cur) = queue.pop_front() {
                    if cur == root || clean.contains(&cur) || !visited.insert(cur) {
                        continue;
                    }
                    if visited.len() > 8_192 {
                        return Err(Error::bad_request(
                            "history walk exceeded embargo check limit; rebase onto a recent branch tip",
                        ));
                    }
                    if let Some(eids) = this.tagged.get(&cur) {
                        found.extend(eids.iter().cloned());
                    }
                    if this.public_ancs.contains(&cur) {
                        continue;
                    }
                    let snap = src.snapshot(&cur).ok();
                    if let Some(s) = &snap {
                        if let Some(eid) = &s.embargo {
                            if this.active_set.contains(eid) {
                                found.insert(eid.clone());
                            }
                        }
                        queue.extend(s.attempts.iter().copied());
                    }
                    if let Some(ps) = fresh_map.get(&cur) {
                        queue.extend(ps.iter().copied());
                    } else if let Some(s) = snap {
                        queue.extend(s.parents.iter().copied());
                    }
                }
                if found.is_empty() {
                    clean.extend(visited);
                }
                results.insert(start, found);
            }
            Ok(results)
        })
        .await
    }
}

/// Return every unreleased `embargo_id` in `project_id` carried by any real snapshot in `starts` or its ancestors (decided from the content's ancestry, regardless of which route created the snapshot).
pub async fn active_embargoes_of(
    hub: &Arc<Hub>,
    project_id: i64,
    starts: &[ObjectId],
    fresh: &HashMap<ObjectId, (Vec<ObjectId>, i64)>,
    staged: Option<Arc<crate::sync::Staged>>,
) -> Result<std::collections::BTreeSet<String>> {
    use std::collections::BTreeSet;
    if starts.is_empty() {
        return Ok(BTreeSet::new());
    }
    let Some(ancestry) = EmbargoAncestry::load(hub, project_id, staged.clone()).await? else {
        return Ok(BTreeSet::new());
    };
    let per = ancestry.check_each(hub, project_id, starts, fresh, staged).await?;
    Ok(per.into_values().flatten().collect())
}

/// Validate `req.embargoes` and any embargoed snapshots in `parents_of`, rewrite `req.updates` (when `divert_branches` is true) so pushes of embargoed changes divert to `embargo/<id>`, and return `(upserts, releases, diverted)` to apply in / after the push transaction.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_push(
    hub: &Arc<Hub>,
    project: &Project,
    viewer: &Viewer,
    pusher_key: &str,
    req: &mut PushRequest,
    parents_of: &HashMap<ObjectId, Arc<Snapshot>>,
    order: &[ObjectId],
    real_of: &HashMap<ObjectId, ObjectId>,
    staged: Option<Arc<crate::sync::Staged>>,
    divert_branches: bool,
    any_active: bool,
) -> Result<(Vec<LineUpsert>, Vec<(String, EmbargoRecord)>, HashMap<String, String>, Option<Arc<EmbargoAncestry>>)> {
    let mut records_by_id: HashMap<String, EmbargoRecord> = HashMap::new();
    let mut released_eids: HashSet<String> = HashSet::new();
    let mut releases: Vec<(String, EmbargoRecord)> = Vec::new();
    let mut upserts: Vec<LineUpsert> = Vec::new();

    let mut pushed_eids: HashSet<String> = HashSet::new();
    for id in order {
        if let Some(eid) = &parents_of[id].embargo {
            pushed_eids.insert(eid.clone());
        }
    }

    for rec in &req.embargoes {
        if rec.format != veil_core::keychain::EMBARGO_FORMAT {
            return Err(Error::bad_request(format!("unsupported embargo record format {}", rec.format)));
        }
        if rec.id.len() != 10 || !rec.id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(Error::bad_request("an embargo id is 10 lowercase hex characters"));
        }
        let groups = rec.groups();
        if groups.is_empty() {
            return Err(Error::bad_request("an embargo must name at least one group"));
        }
        if !viewer.admin && !can_see_groups(hub, project, viewer, &groups).await? {
            return Err(Error::forbidden(
                "you must be an admin or a member of the embargo's group to push or release it",
            ));
        }
        let existing: Option<(Vec<String>, String, Option<i64>)> = sqlx::query_as(
            "SELECT group_names, record_json, released_at FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2",
        )
        .bind(project.id)
        .bind(&rec.id)
        .fetch_optional(&hub.db)
        .await?;

        if let Some((stored_groups, stored_json, released_at)) = existing {
            if !can_see_groups(hub, project, viewer, &stored_groups).await? {
                return Err(Error::not_found(format!("no embargo '{}'", rec.id)));
            }
            if released_at.is_some() {
                released_eids.insert(rec.id.clone());
            }
            let stored_rec: EmbargoRecord =
                serde_json::from_str(&stored_json).map_err(|e| Error::Other(e.into()))?;
            if rec.groups() != stored_groups
                || rec.scope != stored_rec.scope
                || rec.until != stored_rec.until
                || rec.created != stored_rec.created
            {
                return Err(Error::bad_request(format!(
                    "embargo {} record conflicts with the stored embargo (scope, deadline, or creation time differs)",
                    rec.id
                )));
            }
        } else {
            if !pushed_eids.contains(&rec.id) {
                return Err(Error::not_found(format!("no embargo '{}'", rec.id)));
            }
            let found: Vec<String> = sqlx::query_scalar("SELECT name FROM groups WHERE project_id = $1 AND name = ANY($2)")
                .bind(project.id)
                .bind(&groups)
                .fetch_all(&hub.db)
                .await?;
            for g in &groups {
                if !found.contains(g) {
                    return Err(Error::bad_request(format!("no group named '{g}' in this project")));
                }
            }
        }
        records_by_id.insert(rec.id.clone(), rec.clone());
        if rec.released_at.is_some() {
            releases.push((rec.id.clone(), rec.clone()));
        }
    }

    let ancestry = if any_active {
        EmbargoAncestry::load(hub, project.id, staged.clone()).await?
    } else {
        None
    };

    let mut snap_embargo: HashMap<ObjectId, String> = HashMap::new();
    let root = crate::sync::root_snapshot_id();
    if let Some(anc) = &ancestry {
        let boundary_reals: Vec<ObjectId> = real_of.values().copied().filter(|r| *r != root).collect();
        let per_real = anc
            .check_each(hub, project.id, &boundary_reals, &HashMap::new(), staged.clone())
            .await?;
        for (pushed, real) in real_of {
            if *real == root {
                continue;
            }
            let Some(eids) = per_real.get(real) else { continue };
            if eids.len() > 1 {
                return Err(Error::bad_request("a snapshot cannot combine multiple active embargoes"));
            }
            if let Some(eid) = eids.iter().next() {
                if !can_see(hub, project, viewer, eid).await? {
                    return Err(Error::bad_request(format!("snapshot {} was not uploaded", pushed.short())));
                }
                snap_embargo.insert(*pushed, eid.clone());
            }
        }
    }

    // Detect any boundary parent/attempt that sits on a released embargo line (FLAG_EMBARGO_LINE),
    // so descendants of released embargo snapshots can never poison public branches.
    let mut released_embargo_line: HashSet<ObjectId> = HashSet::new();
    {
        let mut check_reals: Vec<(ObjectId, ObjectId)> = real_of
            .iter()
            .filter(|(pushed, real)| **real != root && !snap_embargo.contains_key(*pushed))
            .map(|(pushed, real)| (*pushed, *real))
            .collect();
        if !check_reals.is_empty() {
            let mut uniq: Vec<ObjectId> = check_reals.iter().map(|(_, r)| *r).collect();
            uniq.sort_unstable();
            uniq.dedup();
            let hexes: Vec<String> = uniq.iter().map(ObjectId::hex).collect();
            let rows: Vec<(String, i32)> = sqlx::query_as(
                "SELECT snapshot, flags FROM graph WHERE project_id = $1 AND snapshot = ANY($2)",
            )
            .bind(project.id)
            .bind(&hexes)
            .fetch_all(&hub.db)
            .await?;
            let mut known_flag: HashMap<ObjectId, bool> = HashMap::with_capacity(rows.len());
            for (h, flags) in rows {
                if let Ok(oid) = ObjectId::from_hex(&h) {
                    known_flag.insert(oid, flags & i32::from(veil_core::graph_index::FLAG_EMBARGO_LINE) != 0);
                }
            }
            let missing: Vec<ObjectId> = uniq.into_iter().filter(|id| !known_flag.contains_key(id)).collect();
            if !missing.is_empty() {
                let hub2 = hub.clone();
                let pid = project.id;
                let extra: HashMap<ObjectId, bool> =
                    crate::sync::blocking_staged(hub, pid, staged.clone(), move |src| {
                        let mut out = HashMap::new();
                        let mut clean: HashSet<ObjectId> = HashSet::new();
                        for start in missing {
                            let mut seen = HashSet::new();
                            let mut frontier: std::collections::VecDeque<ObjectId> =
                                std::collections::VecDeque::from([start]);
                            let mut has_line = false;
                            while !frontier.is_empty() && !has_line {
                                let mut batch = Vec::with_capacity(128);
                                while batch.len() < 128 {
                                    let Some(cur) = frontier.pop_front() else { break };
                                    if cur == root || clean.contains(&cur) || !seen.insert(cur) {
                                        continue;
                                    }
                                    if seen.len() > 8_192 {
                                        has_line = true;
                                        break;
                                    }
                                    batch.push(cur);
                                }
                                if has_line || batch.is_empty() {
                                    break;
                                }
                                let batch_hex: Vec<String> = batch.iter().map(ObjectId::hex).collect();
                                let db_rows: Vec<(String, i32)> = src
                                    .rt
                                    .block_on(
                                        sqlx::query_as(
                                            "SELECT snapshot, flags FROM graph WHERE project_id = $1 AND snapshot = ANY($2)",
                                        )
                                        .bind(pid)
                                        .bind(&batch_hex)
                                        .fetch_all(&hub2.db),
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
                                            has_line = true;
                                            break;
                                        }
                                        clean.insert(cur);
                                        continue;
                                    }
                                    let s = match src.snapshot(&cur) {
                                        Ok(s) => s,
                                        Err(veil_core::VeilError::Missing(_)) => continue,
                                        Err(e) => return Err(Error::Other(e.into())),
                                    };
                                    if s.embargo.is_some() {
                                        has_line = true;
                                        break;
                                    }
                                    frontier.extend(s.parents.iter().chain(&s.attempts).copied());
                                }
                            }
                            if !has_line {
                                clean.extend(seen);
                            }
                            out.insert(start, has_line);
                        }
                        Ok(out)
                    })
                    .await?;
                known_flag.extend(extra);
            }
            for (pushed, real) in check_reals.drain(..) {
                if known_flag.get(&real).copied().unwrap_or(false) {
                    released_embargo_line.insert(pushed);
                }
            }
        }
    }

    for id in order {
        let n = &parents_of[id];
        let mut parent_eid: Option<String> = None;
        for p in n.parents.iter().chain(&n.attempts) {
            if released_embargo_line.contains(p) {
                released_embargo_line.insert(*id);
            }
            if let Some(pe) = snap_embargo.get(p) {
                if let Some(prev) = &parent_eid {
                    if prev != pe {
                        return Err(Error::bad_request("a snapshot cannot combine multiple active embargoes"));
                    }
                } else {
                    parent_eid = Some(pe.clone());
                }
            }
        }
        if let Some(eid) = &n.embargo {
            if eid.len() != 10 || !eid.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                return Err(Error::bad_request("invalid embargo id on snapshot"));
            }
            if released_eids.contains(eid) {
                return Err(Error::conflict(format!(
                    "embargo {eid} has already been released; push a clean snapshot without the embargo tag"
                )));
            }
            if !records_by_id.contains_key(eid) {
                let existing_row: Option<(Vec<String>, Option<i64>)> = sqlx::query_as(
                    "SELECT group_names, released_at FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2",
                )
                .bind(project.id)
                .bind(eid)
                .fetch_optional(&hub.db)
                .await?;
                match existing_row {
                    Some((gs, released_at)) => {
                        if !can_see_groups(hub, project, viewer, &gs).await? {
                            return Err(Error::bad_request(format!(
                                "snapshot {} carries embargo {}, which was not included in the push",
                                id.short(),
                                eid
                            )));
                        }
                        if released_at.is_some() {
                            return Err(Error::conflict(format!(
                                "embargo {eid} has already been released; push a clean snapshot without the embargo tag"
                            )));
                        }
                    }
                    None => {
                        return Err(Error::bad_request(format!(
                            "snapshot {} carries embargo {}, which was not included in the push",
                            id.short(),
                            eid
                        )));
                    }
                }
            }
            if let Some(pe) = &parent_eid {
                if pe != eid {
                    return Err(Error::bad_request("a snapshot cannot combine multiple active embargoes"));
                }
            }
            snap_embargo.insert(*id, eid.clone());
        } else if let Some(eid) = parent_eid {
            snap_embargo.insert(*id, eid);
        }
    }

    let mut proj_to_reals: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut external_pred_eids: HashMap<ObjectId, std::collections::BTreeSet<String>> = HashMap::new();
    if let Some(anc) = &ancestry {
        let view_key = (!viewer.admin).then(|| project.view(viewer).key());
        let mut all_check_ids: Vec<ObjectId> = Vec::new();
        let mut all_proj_hexes: Vec<String> = Vec::new();
        for id in order {
            for p in &parents_of[id].predecessors {
                if snap_embargo.contains_key(p) {
                    continue;
                }
                if let Some(&real) = real_of.get(p) {
                    if real != root {
                        all_check_ids.push(real);
                    }
                } else if *p != root {
                    all_check_ids.push(*p);
                    if view_key.is_some() {
                        all_proj_hexes.push(p.hex());
                    }
                }
            }
        }
        if let Some(vk) = view_key.as_deref() {
            if !all_proj_hexes.is_empty() {
                all_proj_hexes.sort_unstable();
                all_proj_hexes.dedup();
                let rows: Vec<(String, String)> = sqlx::query_as(
                    "SELECT projected_id, real_id FROM projections \
                     WHERE project_id = $1 AND view_key = $2 AND projected_id = ANY($3) AND NOT collapsed",
                )
                .bind(project.id)
                .bind(vk)
                .bind(&all_proj_hexes)
                .fetch_all(&hub.db)
                .await?;
                for (ph, rh) in rows {
                    if let (Ok(po), Ok(ro)) = (ObjectId::from_hex(&ph), ObjectId::from_hex(&rh)) {
                        if ro != root {
                            proj_to_reals.entry(po).or_default().push(ro);
                            all_check_ids.push(ro);
                        }
                    }
                }
            }
        }
        if !all_check_ids.is_empty() {
            external_pred_eids = anc
                .check_each(hub, project.id, &all_check_ids, &HashMap::new(), staged.clone())
                .await?;
        }
    }
    let mut visible_cache: HashMap<String, bool> = HashMap::new();
    for id in order {
        let n = &parents_of[id];
        if !n.predecessors.is_empty() {
            let own_eid = snap_embargo.get(id).cloned();
            let mut pred_eids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for p in &n.predecessors {
                if let Some(pe) = snap_embargo.get(p) {
                    pred_eids.insert(pe.clone());
                } else if !external_pred_eids.is_empty() {
                    let check_id = real_of.get(p).copied().unwrap_or(*p);
                    if let Some(eids) = external_pred_eids.get(&check_id) {
                        pred_eids.extend(eids.iter().cloned());
                    }
                    if let Some(reals) = proj_to_reals.get(p) {
                        for r in reals {
                            if let Some(eids) = external_pred_eids.get(r) {
                                pred_eids.extend(eids.iter().cloned());
                            }
                        }
                    }
                }
            }
            for pe in pred_eids {
                if own_eid.as_deref() != Some(pe.as_str()) {
                    let visible = match visible_cache.get(&pe) {
                        Some(&v) => v,
                        None => {
                            let v = (records_by_id.contains_key(&pe) && !released_eids.contains(&pe))
                                || can_see(hub, project, viewer, &pe).await?;
                            visible_cache.insert(pe.clone(), v);
                            v
                        }
                    };
                    if visible {
                        return Err(Error::bad_request(format!(
                            "snapshot {} cannot reference a predecessor from unreleased embargo {pe}",
                            id.short()
                        )));
                    }
                }
            }
        }
    }

    let mut diverted: HashMap<String, String> = HashMap::new();
    for u in &mut req.updates {
        let explicit_eid = embargo_id_of_branch(&u.branch).map(|s| s.to_string());
        let tip_eid = u.new.and_then(|n| snap_embargo.get(&n).cloned());
        if explicit_eid.is_none() && tip_eid.is_none() && u.new.is_some_and(|n| released_embargo_line.contains(&n)) {
            return Err(Error::conflict(
                "cannot push snapshots built on a released embargo line; create a clean snapshot on the target branch",
            ));
        }
        if let (Some(ex), Some(te)) = (&explicit_eid, &tip_eid) {
            if ex != te {
                return Err(Error::bad_request("a snapshot cannot combine multiple active embargoes"));
            }
        }
        if explicit_eid.is_none() && !divert_branches {
            if let Some(eid) = tip_eid {
                return Err(Error::bad_request(format!(
                    "cannot land work built on unreleased embargo {eid} onto '{}'",
                    u.branch
                )));
            }
            continue;
        }
        let Some(eid) = explicit_eid.clone().or_else(|| tip_eid.clone()) else {
            continue;
        };
        let existing_row: Option<(Vec<String>, String, Option<i64>, String)> = sqlx::query_as(
            "SELECT group_names, target_branch, released_at, record_json FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2",
        )
        .bind(project.id)
        .bind(&eid)
        .fetch_optional(&hub.db)
        .await?;

        let (groups, target_branch, rec) = match (existing_row, records_by_id.get(&eid)) {
            (Some((groups, target, released_at, json)), _) => {
                if !can_see_groups(hub, project, viewer, &groups).await? {
                    return Err(Error::not_found(format!("no branch '{}'", u.branch)));
                }
                if released_at.is_some() {
                    if u.new.is_some() {
                        return Err(Error::conflict(format!(
                            "embargo {eid} has already been released; push to '{target}' instead"
                        )));
                    }
                    continue;
                }
                let rec = serde_json::from_str::<EmbargoRecord>(&json).map_err(|e| Error::Other(e.into()))?;
                (groups, target, rec)
            }
            (None, Some(rec)) => {
                let groups = rec.groups();
                let target = if explicit_eid.is_some() {
                    project.default_branch.clone()
                } else {
                    u.branch.clone()
                };
                let mut initial = rec.clone();
                initial.released_at = None;
                initial.state = None;
                initial.reason = None;
                (groups, target, initial)
            }
            (None, None) => {
                return Err(Error::not_found(format!("no branch '{}'", u.branch)));
            }
        };

        if let Some(ex) = &explicit_eid {
            if u.new.is_some() && tip_eid.as_deref() != Some(ex.as_str()) {
                return Err(Error::bad_request(format!(
                    "branch '{}' only accepts snapshots carrying embargo {ex}",
                    u.branch
                )));
            }
        }

        let ebranch = embargo_branch(&eid);
        if u.branch != ebranch {
            diverted.insert(ebranch.clone(), u.branch.clone());
            u.branch = ebranch.clone();
            u.expected = None;
        }
        if !upserts.iter().any(|x| x.embargo_id == eid) {
            upserts.push(LineUpsert {
                embargo_id: eid.clone(),
                group_names: groups,
                target_branch,
                embargo_branch: ebranch,
                until_ms: rec.until,
                released_at: None,
                record_json: serde_json::to_string(&rec).unwrap_or_default(),
                created_by: pusher_key.to_string(),
                created_at: rec.created,
            });
        }
    }

    Ok((upserts, releases, diverted, ancestry))
}

/// Lock and upsert `embargo_lines` rows in deterministic `embargo_id` order before updating `branches` (matching `finish_release`'s lock order).
pub(crate) async fn lock_and_upsert_lines_in_tx(
    c: &mut PgConnection,
    project_id: i64,
    upserts: &[LineUpsert],
) -> Result<()> {
    let mut ordered: Vec<&LineUpsert> = upserts.iter().collect();
    ordered.sort_by(|a, b| a.embargo_id.cmp(&b.embargo_id));
    for u in ordered {
        let inserted = sqlx::query(
            "INSERT INTO embargo_lines (project_id, embargo_id, group_names, target_branch, embargo_branch, until_ms, released_at, record_json, created_by, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (project_id, embargo_id) DO NOTHING",
        )
        .bind(project_id)
        .bind(&u.embargo_id)
        .bind(&u.group_names)
        .bind(&u.target_branch)
        .bind(&u.embargo_branch)
        .bind(u.until_ms)
        .bind(u.released_at)
        .bind(&u.record_json)
        .bind(&u.created_by)
        .bind(u.created_at)
        .execute(&mut *c)
        .await?
        .rows_affected();

        if inserted == 0 {
            let cur_row: Option<(String, Option<i64>)> = sqlx::query_as(
                "SELECT record_json, released_at FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2 FOR UPDATE",
            )
            .bind(project_id)
            .bind(&u.embargo_id)
            .fetch_optional(&mut *c)
            .await?;
            let Some((json, released_at)) = cur_row else {
                return Err(Error::conflict(format!("embargo {} no longer exists", u.embargo_id)));
            };
            if released_at.is_some() {
                return Err(Error::conflict(format!(
                    "embargo {} has already been released; push to '{}' instead",
                    u.embargo_id, u.target_branch
                )));
            }
            if let Ok(mut rec) = serde_json::from_str::<EmbargoRecord>(&json) {
                if matches!(rec.state.as_deref(), Some("failed" | "waiting_for_approval")) {
                    rec.state = None;
                    rec.reason = None;
                    if let Ok(cleared) = serde_json::to_string(&rec) {
                        sqlx::query(
                            "UPDATE embargo_lines SET record_json = $1 WHERE project_id = $2 AND embargo_id = $3 AND released_at IS NULL",
                        )
                        .bind(cleared)
                        .bind(project_id)
                        .bind(&u.embargo_id)
                        .execute(&mut *c)
                        .await?;
                    }
                }
            }
            let tickets = format!("embargo-{project_id}-{}-%", u.embargo_id);
            sqlx::query(
                "DELETE FROM landing_queue WHERE project_id = $1 AND ticket LIKE $2 AND state NOT IN ('queued', 'merging', 'landed')",
            )
            .bind(project_id)
            .bind(tickets)
            .execute(&mut *c)
            .await?;
        }
    }
    Ok(())
}

/// Write `branches.hidden_for_embargo` and `embargo_snapshots` after branch rows exist in the push transaction.
pub(crate) async fn record_branches_and_snaps_in_tx(
    c: &mut PgConnection,
    project_id: i64,
    upserts: &[LineUpsert],
    embargo_snaps: &[(String, String)],
) -> Result<()> {
    for u in upserts {
        sqlx::query("UPDATE branches SET hidden_for_embargo = $1 WHERE project_id = $2 AND name = $3")
            .bind(&u.embargo_id)
            .bind(project_id)
            .bind(&u.embargo_branch)
            .execute(&mut *c)
            .await?;
    }
    for (snap, eid) in embargo_snaps {
        sqlx::query("INSERT INTO embargo_snapshots (project_id, snapshot, embargo_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(project_id)
            .bind(snap)
            .bind(eid)
            .execute(&mut *c)
            .await?;
    }
    Ok(())
}

const RETRY_STUCK: Duration = Duration::from_secs(30);

/// Background loop that releases embargoes at their deadlines ([`release_due`]), and tries the stuck ones again every `RETRY_STUCK`.
pub async fn run_loop(hub: Arc<Hub>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut check_db = true;
    let mut retry_at = tokio::time::Instant::now() + RETRY_STUCK;
    loop {
        let next_wait = if check_db {
            match next_waits(&hub).await {
                Ok((None, false)) => {
                    check_db = false;
                    None
                }
                Ok((fresh, stuck)) => {
                    let fresh = fresh.map(|ms| Duration::from_millis(ms.clamp(100, 1_000) as u64));
                    let stuck = stuck.then(|| {
                        retry_at
                            .saturating_duration_since(tokio::time::Instant::now())
                            .max(Duration::from_millis(100))
                    });
                    fresh.into_iter().chain(stuck).min()
                }
                Err(_) => Some(Duration::from_secs(1)),
            }
        } else {
            None
        };
        tokio::select! {
            _ = async {
                match next_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let now = tokio::time::Instant::now();
                let stuck = now >= retry_at;
                if stuck {
                    retry_at = now + RETRY_STUCK;
                }
                let _ = release_pending(&hub, stuck).await;
            }
            _ = hub.embargo.wake.notified() => {
                check_db = true;
            }
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
        }
    }
}

fn is_stuck(record_json: &str) -> bool {
    serde_json::from_str::<EmbargoRecord>(record_json).ok().and_then(|r| r.state).is_some()
}

async fn next_waits(hub: &Arc<Hub>) -> Result<(Option<i64>, bool)> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT until_ms - (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT, record_json FROM embargo_lines \
         WHERE released_at IS NULL AND until_ms IS NOT NULL",
    )
    .fetch_all(&hub.db)
    .await?;
    let mut fresh: Option<i64> = None;
    let mut stuck = false;
    for (ms, json) in rows {
        if !is_stuck(&json) {
            fresh = Some(fresh.map_or(ms, |f| f.min(ms)));
        } else if ms <= 0 {
            stuck = true;
        }
    }
    Ok((fresh, stuck))
}

pub(crate) fn failure_reason(e: &Error) -> String {
    match e {
        Error::Api { message, .. } => message.clone(),
        Error::Db(_) => "database error while releasing embargo; will retry".into(),
        Error::Other(_) => "internal error while releasing embargo".into(),
    }
}

/// Record on an unreleased embargo why its release did not happen (`state` and `reason` of its record, which only its groups and admins read), or clear it.
pub(crate) async fn record_embargo_status(
    hub: &Arc<Hub>,
    project_id: i64,
    embargo_id: &str,
    state: Option<&str>,
    reason: Option<&str>,
) -> Result<()> {
    record_embargo_status_inner(hub, project_id, embargo_id, state, reason, false).await
}

/// Hold an unapproved release onto a protected branch (BUG-1861): the embargo stays unreleased and hidden, its record says `waiting_for_approval` and why (to its groups and admins), and its release is due from now on (`until_ms`: asked for early, or with no deadline, it is still tried again and lands once it is approved).
pub(crate) async fn hold_embargo_for_approval(
    hub: &Arc<Hub>,
    project_id: i64,
    embargo_id: &str,
    reason: &str,
) -> Result<()> {
    record_embargo_status_inner(hub, project_id, embargo_id, Some("waiting_for_approval"), Some(reason), true).await
}

async fn record_embargo_status_inner(
    hub: &Arc<Hub>,
    project_id: i64,
    embargo_id: &str,
    state: Option<&str>,
    reason: Option<&str>,
    mark_due: bool,
) -> Result<()> {
    let cur: Option<(bool, String)> = sqlx::query_as(
        "SELECT (until_ms IS NOT NULL AND until_ms <= (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT), record_json \
         FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2 AND released_at IS NULL",
    )
    .bind(project_id)
    .bind(embargo_id)
    .fetch_optional(&hub.db)
    .await?;
    let Some((due, old_json)) = cur else {
        return Ok(());
    };
    let Ok(mut rec) = serde_json::from_str::<EmbargoRecord>(&old_json) else {
        return Ok(());
    };
    let new_state = state.map(str::to_string);
    let new_reason = reason.map(str::to_string);
    if rec.state == new_state && rec.reason == new_reason && (!mark_due || due) {
        return Ok(());
    }
    rec.state = new_state;
    rec.reason = new_reason;
    let Ok(new_json) = serde_json::to_string(&rec) else {
        return Ok(());
    };
    let eid = embargo_id.to_string();
    let changed = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let new_json = new_json.clone();
        let eid = eid.clone();
        Box::pin(async move {
            let n = sqlx::query(
                "UPDATE embargo_lines SET record_json = $1, \
                     until_ms = CASE WHEN $4 THEN LEAST(COALESCE(until_ms, (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT), \
                                                        (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT) \
                                     ELSE until_ms END \
                 WHERE project_id = $2 AND embargo_id = $3 AND released_at IS NULL",
            )
            .bind(&new_json)
            .bind(project_id)
            .bind(&eid)
            .bind(mark_due)
            .execute(&mut *c)
            .await?
            .rows_affected();
            Ok(n > 0)
        })
    })
    .await?;
    if changed {
        hub.caches.tips_moved(project_id);
        hub.embargo.wake();
    }
    Ok(())
}

async fn release_for_server(hub: &Arc<Hub>, project_id: i64, embargo_id: &str) -> bool {
    match release_one(hub, project_id, embargo_id, None, None).await {
        Ok(released) => released,
        Err(Error::Api { code: "not_ready", .. }) => false,
        Err(e) => {
            let told: Option<String> =
                sqlx::query_scalar("SELECT record_json FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2")
                    .bind(project_id)
                    .bind(embargo_id)
                    .fetch_optional(&hub.db)
                    .await
                    .ok()
                    .flatten();
            if matches!(e, Error::Api { .. }) || told.is_some_and(|json| !is_stuck(&json)) {
                let reason = failure_reason(&e);
                let _ = record_embargo_status(hub, project_id, embargo_id, Some("failed"), Some(&reason)).await;
            }
            false
        }
    }
}

/// Try the release of `embargo_id` again, if it is due (a held release is): called when an approval of one of its PRs arrives, so that a release that waited for it lands at once (BUG-1861).
pub(crate) async fn try_release_waiting(hub: &Arc<Hub>, project_id: i64, embargo_id: &str) {
    let due: Option<bool> = sqlx::query_scalar(
        "SELECT (until_ms IS NOT NULL AND until_ms <= (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT) \
         FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2 AND released_at IS NULL",
    )
    .bind(project_id)
    .bind(embargo_id)
    .fetch_optional(&hub.db)
    .await
    .ok()
    .flatten();
    if due == Some(true) {
        release_for_server(hub, project_id, embargo_id).await;
    }
}

/// [`try_release_waiting`] for every embargo of the project that is due: a request for changes that held their paths was dismissed.
pub(crate) async fn try_release_waiting_in_project(hub: &Arc<Hub>, project_id: i64) {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT embargo_id FROM embargo_lines WHERE project_id = $1 AND released_at IS NULL AND until_ms IS NOT NULL \
         AND until_ms <= (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT ORDER BY until_ms, embargo_id",
    )
    .bind(project_id)
    .fetch_all(&hub.db)
    .await
    .unwrap_or_default();
    for eid in ids {
        release_for_server(hub, project_id, &eid).await;
    }
}

/// Is `branch` protected by the rules in force (`.veilrules` at the default branch's tip)?
pub(crate) async fn is_protected_branch(
    hub: &Arc<Hub>,
    project_id: i64,
    default_branch: &str,
    branch: &str,
) -> Result<bool> {
    let tip_hex: Option<String> = sqlx::query_scalar(
        "SELECT target FROM branches WHERE project_id = $1 AND name = $2 AND hidden_for_embargo IS NULL",
    )
    .bind(project_id)
    .bind(default_branch)
    .fetch_optional(&hub.db)
    .await?;
    let default_tip = tip_hex.map(|h| ObjectId::from_hex(&h)).transpose().map_err(|e| Error::Other(e.into()))?;
    let b = branch.to_string();
    crate::sync::blocking(hub, project_id, move |src| {
        Ok(crate::landing::protected(src, default_tip)?.contains(&b))
    })
    .await
}

/// Who submits a release's landing of `stack` (the landing service lands only what its submitter may write, and bounds their outstanding landings): the person releasing, if they may write every path of it; else the embargo's creator, if they still may; else an admin of the project (the first). Also the viewer the review rules answer: the person releasing, or at a deadline the creator.
pub(crate) async fn choose_submitter(
    hub: &Arc<Hub>,
    project: &Project,
    stack: &[crate::landing::Entry],
    creator: Option<&(i64, String, String)>,
    manual: Option<(&Viewer, &crate::landing::Submitter)>,
) -> Result<(Viewer, crate::landing::Submitter)> {
    let paths = crate::prs::stack_touched_paths(hub, project.id, stack, None).await?;
    let touches_admin = paths.iter().any(|p| p == veil_core::policy::POLICY_FILE || p == ".veilrules");
    let may_submit = |v: &Viewer| {
        project.participant(v) && (v.admin || (!touches_admin && crate::prs::review::writes_all(project, v, &paths)))
    };
    if let Some((v, sub)) = manual {
        if touches_admin && !v.admin {
            return Err(Error::forbidden(
                "only an admin may release an embargo that changes .veilpolicy or .veilrules",
            ));
        }
        if !may_submit(v) {
            return Err(Error::forbidden(
                "only someone who may write every file of this embargo may release it",
            ));
        }
        return Ok((v.clone(), sub.clone()));
    }
    let creator_viewer = if let Some(creator) = creator {
        let creator_person = Person {
            id: creator.0,
            name: creator.1.clone(),
            device_key: creator.2.clone(),
            agent: None,
        };
        let creator_req_epochs = crate::caches::read_epochs(&hub.db, creator_person.id, Some(project.id)).await?;
        let creator_open = perm::open_at(
            hub,
            &project.name,
            &Caller {
                person: Some(creator_person.clone()),
                epochs: creator_req_epochs,
            },
        )
        .await;
        match creator_open {
            Ok((_, cv, creator_epochs)) => {
                if may_submit(&cv) {
                    return Ok((
                        cv,
                        crate::landing::Submitter {
                            person: creator_person,
                            epochs: creator_epochs,
                        },
                    ));
                }
                Some(cv)
            }
            Err(Error::Api { code: "not_found" | "forbidden", .. }) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    if touches_admin {
        return Err(Error::forbidden(
            "only an admin may release an embargo that changes .veilpolicy or .veilrules",
        ));
    }
    let (admin_id, admin_name, admin_key): (i64, String, String) = sqlx::query_as(
        "SELECT p.id, p.name, COALESCE(( \
             SELECT d.signing_key FROM devices d \
             WHERE d.person_id = p.id \
               AND d.removed_at IS NULL \
               AND NOT (d.pending AND NOT d.browser) \
               AND NOT EXISTS (SELECT 1 FROM device_bars b WHERE b.project_id = $1 AND b.device_id = d.id) \
             ORDER BY d.signing_key LIMIT 1 \
         ), '') \
         FROM project_admins a JOIN people p ON p.id = a.person_id WHERE a.project_id = $1 ORDER BY p.id LIMIT 1",
    )
    .bind(project.id)
    .fetch_one(&hub.db)
    .await?;
    let admin_person = Person {
        id: admin_id,
        name: admin_name,
        device_key: admin_key,
        agent: None,
    };
    let admin_req_epochs = crate::caches::read_epochs(&hub.db, admin_person.id, Some(project.id)).await?;
    let (_, admin_viewer, admin_epochs) = perm::open_at(
        hub,
        &project.name,
        &Caller {
            person: Some(admin_person.clone()),
            epochs: admin_req_epochs,
        },
    )
    .await?;
    let release_viewer = manual.map(|(v, _)| v.clone()).or(creator_viewer).unwrap_or(admin_viewer);
    Ok((
        release_viewer,
        crate::landing::Submitter {
            person: admin_person,
            epochs: admin_epochs,
        },
    ))
}

/// A release's landing ticket, whoever queued it: its submitter and its state.
pub(crate) async fn read_embargo_ticket(
    hub: &Hub,
    project_id: i64,
    ticket: &str,
) -> Result<Option<(i64, veil_core::hub::land::LandResult)>> {
    let row: Option<(i64, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT person_id, state, result, merges FROM landing_queue WHERE ticket = $1 AND project_id = $2",
    )
    .bind(ticket)
    .bind(project_id)
    .fetch_optional(&hub.db)
    .await?;
    let Some((person_id, state, result, merges)) = row else {
        return Ok(None);
    };
    let r = match (state.as_str(), result) {
        ("queued" | "merging", _) | (_, None) => {
            let mut q = crate::landing::queued(ticket);
            q.merges = merges as u32;
            q
        }
        (_, Some(r)) => serde_json::from_str(&r).map_err(|e| Error::Other(e.into()))?,
    };
    Ok(Some((person_id, r)))
}

/// Queue a release's landing of `judged` on `branch` under the deterministic `ticket` (once, whichever server or retry asks: the embargo's row is locked while the ticket is looked for), through `landing::insert` like every landing (its submitter's outstanding-landing bounds, S24), and wait for the landing service (S17). A ticket that failed is queued again only when a person asks (`manual_retry`); a push to the line removes it (`record_in_tx`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn queue_and_wait_embargo_landing(
    hub: &Arc<Hub>,
    project: &Project,
    embargo_id: &str,
    ticket: &str,
    branch: &str,
    judged: crate::landing::Judged,
    who: &crate::landing::Submitter,
    manual_retry: bool,
) -> Result<veil_core::hub::land::LandResult> {
    let existing = read_embargo_ticket(hub, project.id, ticket).await?;
    let need_queue = match &existing {
        None => true,
        Some((_, r)) => manual_retry && !matches!(r.state, LandState::Queued | LandState::Landed),
    };
    if need_queue && !judged.stack.is_empty() {
        let q = crate::landing::Queued {
            ticket: ticket.to_string(),
            branch: branch.to_string(),
            stack: judged.stack,
            lineage: judged.lineage,
            skipped: Arc::new(std::sync::Mutex::new(judged.skipped)),
        };
        let pid = project.id;
        let eid = embargo_id.to_string();
        let who2 = who.clone();
        crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
            let eid = eid.clone();
            let q = q.clone();
            let who2 = who2.clone();
            Box::pin(async move {
                let unreleased: Option<bool> = sqlx::query_scalar(
                    "SELECT released_at IS NULL FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2 FOR UPDATE",
                )
                .bind(pid)
                .bind(&eid)
                .fetch_optional(&mut *c)
                .await?;
                if unreleased != Some(true) {
                    return Ok(());
                }
                if manual_retry {
                    sqlx::query(
                        "DELETE FROM landing_queue WHERE project_id = $1 AND ticket = $2 AND state NOT IN ('queued', 'merging', 'landed')",
                    )
                    .bind(pid)
                    .bind(&q.ticket)
                    .execute(&mut *c)
                    .await?;
                }
                let already: Option<i32> = sqlx::query_scalar("SELECT 1 FROM landing_queue WHERE project_id = $1 AND ticket = $2")
                    .bind(pid)
                    .bind(&q.ticket)
                    .fetch_optional(&mut *c)
                    .await?;
                if already.is_none() {
                    crate::landing::insert(&mut *c, pid, &who2, &q).await?;
                }
                Ok(())
            })
        })
        .await?;
    }

    let w = hub.landing.register(hub, ticket);
    match read_embargo_ticket(hub, project.id, ticket).await {
        Ok(Some((q_person, cur))) if cur.state == LandState::Queued => {
            crate::limits::leave_gates();
            crate::landing::ensure(hub, project.id, branch);
            let deadline = tokio::time::Instant::now() + crate::landing::WAIT;
            crate::landing::wait(hub, project.id, q_person, branch, w, deadline).await
        }
        Ok(Some((_, cur))) => {
            crate::landing::abandon(hub, w);
            Ok(cur)
        }
        Ok(None) => {
            crate::landing::abandon(hub, w);
            let mut r = crate::landing::queued(ticket);
            r.state = LandState::Landed;
            Ok(r)
        }
        Err(e) => {
            crate::landing::abandon(hub, w);
            Err(e)
        }
    }
}

/// Release every embargo across all projects whose `until_ms` has arrived according to PostgreSQL's `clock_timestamp()`, each on its own: one that fails, or waits for an approval, keeps no other from its deadline (BUG-1857).
pub async fn release_due(hub: &Arc<Hub>) -> Result<usize> {
    release_pending(hub, true).await
}

async fn release_pending(hub: &Arc<Hub>, stuck: bool) -> Result<usize> {
    let due: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT project_id, embargo_id, record_json FROM embargo_lines \
         WHERE released_at IS NULL AND until_ms IS NOT NULL \
         AND until_ms <= (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT \
         ORDER BY until_ms, project_id, embargo_id",
    )
    .fetch_all(&hub.db)
    .await?;
    let (fresh, old): (Vec<_>, Vec<_>) = due.into_iter().partition(|(_, _, json)| !is_stuck(json));
    let due: Vec<(i64, String)> = fresh.into_iter().chain(old.into_iter().filter(|_| stuck)).map(|(p, e, _)| (p, e)).collect();

    if due.is_empty() {
        return Ok(0);
    }

    let mut injected = false;
    loop {
        let n = hub.embargo.fail_next.load(Ordering::SeqCst);
        if n == 0 {
            break;
        }
        if hub.embargo.fail_next.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            injected = true;
            break;
        }
    }
    if injected {
        hub.embargo.retried_failures.fetch_add(1, Ordering::SeqCst);
        return Err(Error::Other(anyhow::anyhow!("injected release job failure")));
    }

    let mut released = 0;
    for (project_id, embargo_id) in due {
        if release_for_server(hub, project_id, &embargo_id).await {
            released += 1;
        }
    }
    Ok(released)
}

/// Release one embargo `embargo_id` in `project_id`, for the person `submitter` (an early release) or for the server (its deadline):
pub async fn release_one(
    hub: &Arc<Hub>,
    project_id: i64,
    embargo_id: &str,
    pushed_record: Option<EmbargoRecord>,
    submitter: Option<(&Viewer, &crate::landing::Submitter)>,
) -> Result<bool> {
    match release_one_once(hub, project_id, embargo_id, pushed_record, submitter).await {
        Err(e @ Error::Api { code: "not_ready" | "conflict", .. }) => {
            let released: Option<bool> =
                sqlx::query_scalar("SELECT released_at IS NOT NULL FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2")
                    .bind(project_id)
                    .bind(embargo_id)
                    .fetch_optional(&hub.db)
                    .await?;
            if released == Some(true) { Ok(false) } else { Err(e) }
        }
        other => other,
    }
}

async fn release_one_once(
    hub: &Arc<Hub>,
    project_id: i64,
    embargo_id: &str,
    pushed_record: Option<EmbargoRecord>,
    submitter: Option<(&Viewer, &crate::landing::Submitter)>,
) -> Result<bool> {
    type Line = (Vec<String>, String, String, Option<i64>, String, String);
    let row: Option<Line> = sqlx::query_as(
        "SELECT group_names, target_branch, embargo_branch, released_at, record_json, created_by \
         FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2",
    )
    .bind(project_id)
    .bind(embargo_id)
    .fetch_optional(&hub.db)
    .await?;
    let Some((group_names, target_branch, ebranch, released_at, record_json, created_by)) = row else {
        return Ok(false);
    };
    if released_at.is_some() {
        return Ok(false);
    }

    let mut c = hub.db.acquire().await?;
    let pname: String = sqlx::query_scalar("SELECT name FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_one(&mut *c)
        .await?;
    let Some(project) = perm::load_project(&mut c, &pname).await? else {
        return Ok(false);
    };
    if let Some((v, _)) = submitter {
        if !can_see_groups(hub, &project, v, &group_names).await? {
            return Err(Error::not_found(format!("no embargo '{embargo_id}'")));
        }
    }
    let etip: Option<String> = sqlx::query_scalar("SELECT target FROM branches WHERE project_id = $1 AND name = $2")
        .bind(project_id)
        .bind(&ebranch)
        .fetch_optional(&mut *c)
        .await?;

    let creator: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT p.id, p.name, d.signing_key FROM devices d JOIN people p ON p.id = d.person_id \
         WHERE d.signing_key = $1 AND d.removed_at IS NULL LIMIT 1",
    )
    .bind(&created_by)
    .fetch_optional(&mut *c)
    .await?;
    drop(c);

    if let Some((v, _)) = submitter {
        crate::prs::embargo::agent_may_release(hub, &project, embargo_id, v).await?;
    }

    let admin_viewer = Viewer {
        person: creator.as_ref().map(|c| c.0),
        admin: true,
        groups: HashSet::new(),
        only: None,
        agent: false,
    };
    let manual = submitter.is_some() || pushed_record.is_some();

    if let Some(etip_hex) = &etip {
        let etip_id = ObjectId::from_hex(etip_hex).map_err(|e| Error::Other(e.into()))?;
        let mut judged = match crate::landing::stack_for_embargo(
            hub,
            &project,
            &admin_viewer,
            &target_branch,
            etip_id,
            &HashMap::new(),
            None,
            Some(embargo_id),
        )
        .await?
        {
            Ok(j) if j.branch => j,
            Ok(_) => {
                let why = format!("target branch '{target_branch}' does not exist");
                let _ = record_embargo_status(hub, project_id, embargo_id, Some("failed"), Some(&why)).await;
                return Err(Error::conflict(why));
            }
            Err(why) => {
                let _ = record_embargo_status(hub, project_id, embargo_id, Some("failed"), Some(&why)).await;
                return Err(Error::conflict(why));
            }
        };
        if let Some((v, _)) = submitter {
            crate::landing::agent_stack(hub, &project, v, &target_branch, &judged, etip_id, false, None).await?;
        }
        if !judged.stack.is_empty() {
            let (release_viewer, who) = choose_submitter(hub, &project, &judged.stack, creator.as_ref(), submitter).await?;
            let protected = is_protected_branch(hub, project_id, &project.default_branch, &target_branch).await?;
            let waits = |message: &str| {
                Error::new(
                    axum::http::StatusCode::CONFLICT,
                    "not_ready",
                    veil_core::embargo::held_release_warning(embargo_id, message),
                )
            };
            match crate::prs::check_landing_review_for_embargo(
                hub,
                &project,
                &release_viewer,
                &target_branch,
                &judged.stack,
                None,
                protected,
                Some(embargo_id),
            )
            .await
            {
                Ok(claim) => {
                    if let (Some(first), Some(claim)) = (judged.stack.first_mut(), claim) {
                        first.review = Some(claim);
                    }
                }
                Err(e) => {
                    let Error::Api { code: "not_ready", message, .. } = &e else {
                        return Err(e);
                    };
                    let _ = hold_embargo_for_approval(hub, project_id, embargo_id, message).await;
                    return Err(waits(message));
                }
            }
            let ticket = format!("embargo-{project_id}-{embargo_id}-{}", &etip_hex[..16]);
            let outcome =
                queue_and_wait_embargo_landing(hub, &project, embargo_id, &ticket, &target_branch, judged, &who, manual).await?;
            if outcome.state != LandState::Landed {
                let msg = outcome
                    .message
                    .unwrap_or_else(|| "embargo release landing did not complete".into());
                if outcome.state == LandState::Rejected && msg.starts_with(crate::prs::NOT_READY) {
                    sqlx::query("DELETE FROM landing_queue WHERE project_id = $1 AND ticket = $2 AND state NOT IN ('queued', 'merging', 'landed')")
                        .bind(project_id)
                        .bind(&ticket)
                        .execute(&hub.db)
                        .await?;
                    let _ = hold_embargo_for_approval(hub, project_id, embargo_id, &msg).await;
                    return Err(waits(&msg));
                }
                let _ = record_embargo_status(hub, project_id, embargo_id, Some("failed"), Some(&msg)).await;
                return Err(Error::conflict(msg));
            }
        }
    }

    crate::prs::embargo::finish_release(
        hub,
        &project,
        embargo_id,
        &target_branch,
        &ebranch,
        etip.as_deref(),
        creator.as_ref(),
        pushed_record,
        &record_json,
        submitter,
    )
    .await
}

/// `POST /v1/projects/{p}/embargoes/{id}/release`: early release of an embargo by a member of its groups or an admin. Outsiders receive 404 (not found), identical to a non-existent embargo id.
pub async fn release_route(
    AxumState(hub): AxumState<HubState>,
    caller: Caller,
    Path((p, id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>> {
    let person = caller.not_runner()?.clone();
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let not_found = || Error::not_found(format!("no embargo '{id}'"));
    if id.len() != 10 || !id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(not_found());
    }
    if !can_see(&hub, &project, &viewer, &id).await? {
        return Err(not_found());
    }
    let who = crate::landing::Submitter {
        person,
        epochs: caller.epochs,
    };
    release_one(&hub, project.id, &id, None, Some((&viewer, &who))).await?;
    Ok(Json(serde_json::json!({ "id": id, "released": true })))
}
