//! The query API (milestone S13; `docs/design/server/phase-3-server-history.md` §3.3): history answered by the server, per viewer, with no checkout.

pub mod files;
pub mod graph;
pub mod trees;

use std::{
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::{Path, Query, State},
    http::header,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use veil_core::{object::Snapshot, ObjectId};

use self::{
    graph::{blocking, ensure, root, VRow, G},
    trees::{clean_path, entry_json, DiffLimits, Trees},
};
use crate::{
    auth::Caller,
    error::{Error, Result},
    perm::{self, Project, Viewer},
    Hub, HubState,
};

/// The bounds of one query.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Most entries of a log page, and about the most bytes (a page ends after the entry that reaches it).
    pub page: usize,
    pub page_bytes: usize,
    /// Work (rows and objects read) after which a log answers what it found so far, with a cursor (a log filtered by path reaches it; others hardly can).
    pub work: u64,
    pub diff: DiffLimits,
    /// Most entries of a folder listing.
    pub list: usize,
    /// Most snapshots a cursor names itself; a wider one is kept by the server and named by a token (BUG-1076).
    pub cursor: usize,
    /// Most snapshots a log's frontier (and a kept cursor) may hold: a page ends before a step would pass it.
    pub frontier: usize,
    /// How long a kept cursor lives from its last writing, and the most bytes of kept cursors one view key of a project holds (its oldest dropped first).
    pub kept_for: Duration,
    pub kept_bytes: usize,
    /// Most ancestry pairs.
    pub pairs: usize,
    /// What one blame may spend and show (S14).
    pub blame: files::BlameLimits,
    pub deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            page: 1_000,
            page_bytes: 8 << 20,
            work: 20_000,
            diff: DiffLimits::default(),
            list: 10_000,
            cursor: 1_000,
            frontier: 10_000,
            kept_for: Duration::from_secs(3600),
            kept_bytes: 32 << 20,
            pairs: 100,
            blame: files::BlameLimits::default(),
            deadline: Duration::from_secs(2),
        }
    }
}

/// Who asks, in which project.
#[derive(Clone, Debug)]
pub struct Ask {
    pub project: Project,
    pub viewer: Viewer,
    pub policy_version: i64,
}

impl Ask {
    pub async fn open(hub: &Hub, project: &str, caller: &Caller) -> Result<Ask> {
        let (project, viewer, policy_version) = perm::open_with_version(hub, project, caller).await?;
        Ok(Ask {
            project,
            viewer,
            policy_version,
        })
    }

    fn key(&self) -> String {
        self.project.view(&self.viewer).key()
    }

    /// The `path` a file route was given, checked (`clean_path`) and, for a narrowed agent session, inside its paths (`Viewer::narrowed_to`):
    pub fn file_path(&self, raw: Option<&str>) -> Result<String> {
        let path = clean_path(raw.unwrap_or(""))?;
        self.viewer.narrowed_to(&path)?;
        Ok(path)
    }

    pub(crate) fn dir_path(&self, raw: Option<&str>) -> Result<String> {
        let path = trees::clean_dir(raw.unwrap_or(""))?;
        self.viewer.narrowed_to(&path)?;
        Ok(path)
    }

    /// [`Ask::file_path`] for the log, where no path is the whole history (its person's projection, which a narrowed session reads): a path it names is narrowed as every file route's is.
    pub fn log_path(&self, raw: Option<&str>) -> Result<String> {
        match raw.unwrap_or("") {
            "" => Ok(String::new()),
            p => self.file_path(Some(p)),
        }
    }
}

fn no_revision() -> Error {
    Error::not_found("no such revision that you can see")
}

fn no_path() -> Error {
    Error::not_found("no such path at this revision that you can see")
}

pub(crate) fn parse_id(s: &str) -> Option<ObjectId> {
    (s.len() == 64).then(|| ObjectId::from_hex(s).ok()).flatten()
}

/// The viewer's id of revision `rev`: a branch, or a snapshot id of their own history (any committed snapshot for an admin). Hidden, withheld and missing revisions are all "no such revision".
pub async fn resolve(hub: &Arc<Hub>, ask: &Ask, rev: &str, deadline: Instant) -> Result<ObjectId> {
    Ok(resolve_real(hub, ask, rev, deadline).await?.0)
}

/// [`resolve`], with the real snapshot the viewer's id stands for (for the server's own use: PRs record real snapshots, `prs`): the one that made it, never a change on top of it that touched only what the viewer cannot see. Never answered to anyone but an admin.
pub async fn resolve_real(hub: &Arc<Hub>, ask: &Ask, rev: &str, deadline: Instant) -> Result<(ObjectId, ObjectId)> {
    let vk = ask.key();
    let project = ask.project.id;
    let row_of = |id: ObjectId| {
        let vk = vk.clone();
        blocking(hub, project, move |cx| G::new(cx, &vk, None).row(&id))
    };
    let real = match parse_id(rev) {
        Some(id) => {
            if crate::embargo::is_withheld_for_query(hub, project, &id).await? {
                return Err(no_revision());
            }
            let cached_or_db = match graph::cached_row(hub, project, &vk, &id) {
                Some(r) => Some(r),
                None => row_of(id).await?,
            };
            if let Some(r) = cached_or_db {
                if r.withheld() || crate::embargo::is_withheld_for_query(hub, project, &r.real).await? {
                    return Err(no_revision());
                }
                return Ok((id, r.real));
            }
            let real: Option<String> = if ask.viewer.admin {
                sqlx::query_scalar("SELECT id FROM snapshots WHERE project_id = $1 AND id = $2")
                    .bind(project)
                    .bind(id.hex())
                    .fetch_optional(&hub.db)
                    .await?
            } else {
                let active_embargoes = crate::embargo::active_embargo_ids(hub, project).await?;
                if active_embargoes.is_empty() {
                    sqlx::query_scalar(
                        "SELECT real_id FROM ( \
                           (SELECT real_id, 0 AS ord FROM projections WHERE project_id = $1 AND view_key = $2 AND projected_id = $3 AND NOT collapsed LIMIT 1) \
                           UNION ALL \
                           (SELECT real_id, 1 AS ord FROM projections WHERE project_id = $1 AND view_key = $2 AND projected_id = $3 \
                            AND NOT EXISTS (SELECT 1 FROM projections WHERE project_id = $1 AND view_key = $2 AND projected_id = $3 AND NOT collapsed) LIMIT 1) \
                         ) q ORDER BY ord LIMIT 1",
                    )
                    .persistent(false)
                    .bind(project)
                    .bind(&vk)
                    .bind(id.hex())
                    .fetch_optional(&hub.db)
                    .await?
                } else {
                    sqlx::query_scalar(
                        "SELECT real_id FROM ( \
                           (SELECT p.real_id, 0 AS ord FROM projections p WHERE p.project_id = $1 AND p.view_key = $2 AND p.projected_id = $3 AND NOT p.collapsed \
                            AND NOT EXISTS (SELECT 1 FROM embargo_snapshots es WHERE es.project_id = $1 AND es.snapshot = p.real_id AND es.embargo_id = ANY($4)) LIMIT 1) \
                           UNION ALL \
                           (SELECT p.real_id, 1 AS ord FROM projections p WHERE p.project_id = $1 AND p.view_key = $2 AND p.projected_id = $3 \
                            AND NOT EXISTS (SELECT 1 FROM embargo_snapshots es WHERE es.project_id = $1 AND es.snapshot = p.real_id AND es.embargo_id = ANY($4)) \
                            AND NOT EXISTS (SELECT 1 FROM projections p2 WHERE p2.project_id = $1 AND p2.view_key = $2 AND p2.projected_id = $3 AND NOT p2.collapsed \
                              AND NOT EXISTS (SELECT 1 FROM embargo_snapshots es2 WHERE es2.project_id = $1 AND es2.snapshot = p2.real_id AND es2.embargo_id = ANY($4))) LIMIT 1) \
                         ) q ORDER BY ord LIMIT 1",
                    )
                    .persistent(false)
                    .bind(project)
                    .bind(&vk)
                    .bind(id.hex())
                    .bind(&active_embargoes)
                    .fetch_optional(&hub.db)
                    .await?
                }
            };
            let r = real.and_then(|r| ObjectId::from_hex(&r).ok()).ok_or_else(no_revision)?;
            if crate::embargo::is_withheld_for_query(hub, project, &r).await? {
                return Err(no_revision());
            }
            r
        }
        None => {
            if rev.is_empty() {
                return Err(no_revision());
            }
            let target: Option<String> = match rev.strip_suffix("@tested") {
                Some(branch) if !branch.is_empty() => {
                    sqlx::query_scalar(
                        "SELECT t.snapshot FROM tested t JOIN branches b ON b.project_id = t.project_id AND b.name = t.branch \
                         WHERE t.project_id = $1 AND t.branch = $2 AND t.lineage = b.lineage AND b.hidden_for_embargo IS NULL",
                    )
                    .bind(project)
                    .bind(branch)
                    .fetch_optional(&hub.db)
                    .await?
                }
                _ => {
                    sqlx::query_scalar("SELECT target FROM branches WHERE project_id = $1 AND name = $2 AND hidden_for_embargo IS NULL")
                        .bind(project)
                        .bind(rev)
                        .fetch_optional(&hub.db)
                        .await?
                }
            };
            let r = target.and_then(|t| ObjectId::from_hex(&t).ok()).ok_or_else(no_revision)?;
            if crate::embargo::is_withheld_for_query(hub, project, &r).await? {
                return Err(no_revision());
            }
            r
        }
    };
    let p = ensure(hub, &ask.project, &ask.viewer, &[real], Some(deadline)).await?[0];
    let r_opt = match graph::cached_row(hub, project, &vk, &p) {
        Some(r) => Some(r),
        None => row_of(p).await?,
    };
    match r_opt {
        Some(r)
            if !r.withheld()
                && (parse_id(rev).is_none() || parse_id(rev) == Some(p))
                && !crate::embargo::is_withheld_for_query(hub, project, &r.real).await? =>
        {
            Ok((p, r.real))
        }
        _ => Err(no_revision()),
    }
}

async fn file_history_of(hub: &Arc<Hub>, ask: &Ask, id: ObjectId, real: ObjectId, deadline: Instant) -> Result<()> {
    let vk = ask.key();
    if blocking(hub, ask.project.id, move |cx| G::new(cx, &vk, None).have_files(&[id])).await? {
        return Ok(());
    }
    graph::ensure_files(hub, &ask.project, &ask.viewer, &[real], Some(deadline)).await.map(|_| ())
}

async fn on_graph(
    hub: &Arc<Hub>,
    ask: &Ask,
    deadline: Instant,
    f: impl FnOnce(&G, &Trees) -> Result<Value> + Send + 'static,
) -> Result<Value> {
    let (vk, project, viewer, version) = (ask.key(), ask.project.clone(), ask.viewer.clone(), ask.policy_version);
    blocking(hub, project.id, move |cx| {
        let view = project.view(&viewer);
        let g = G::new(cx, &vk, Some(deadline));
        let t = Trees::new(&g, &view);
        let mut v = f(&g, &t).map_err(|e| match &e {
            Error::Other(a) if crate::pack::indexes_full(a) => e,
            _ if Instant::now() > deadline => graph::too_slow(),
            _ => e,
        })?;
        v["policy_version"] = json!(version);
        v["work"] = json!(g.work());
        Ok(v)
    })
    .await
}

fn walk_snapshot_json(t: &Trees, id: &ObjectId, s: &Snapshot) -> Result<Value> {
    let mut first_same = true;
    let mut changes = Vec::with_capacity(s.parents.len());
    for (i, p) in s.parents.iter().enumerate() {
        let parent = t.g.snapshot(p)?;
        if i == 0 {
            first_same = parent.tree == s.tree;
        }
        changes.push(parent.change_id.short());
    }
    let entry = snapshot_json_with_parents(t, id, s, first_same, &changes)?;
    t.forget();
    Ok(entry)
}

fn snapshot_json_with_parents(t: &Trees, id: &ObjectId, s: &Snapshot, first_same: bool, parent_changes: &[String]) -> Result<Value> {
    let empty = match s.parents.as_slice() {
        [] => Some(true),
        [_] => Some(first_same),
        parents => t.matches_merge(parents, s.tree)?,
    };
    let is_root = *id == root();
    let parents: Vec<Value> = s
        .parents
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut obj = json!({ "snapshot_id": p.hex(), "snapshot_short": p.short() });
            if let Some(c) = parent_changes.get(i) {
                obj["change_short"] = json!(c);
            }
            obj
        })
        .collect();
    let mut entry = json!({
        "snapshot_id": id.hex(),
        "snapshot_short": id.short(),
        "change_id": s.change_id.to_string(),
        "change_short": s.change_id.short(),
        "root": is_root,
        "author": (!is_root).then(|| s.author.clone()),
        "timestamp": (!is_root).then_some(s.timestamp),
        "signature": s.signature.as_ref().map(|g| json!({ "signer": g.signer, "key": g.key })),
        "description": s.description.as_str(),
        "conflicts": s.conflicts,
        "empty": empty.unwrap_or(false),
        "parents": parents,
        "agent": s.agent,
    });
    if empty.is_none() {
        entry["empty_unknown"] = json!(true);
    }
    Ok(entry)
}

fn attempts_json(g: &G, t: &Trees, real: &Snapshot, s: &Snapshot, under: &str) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for (i, a) in real.attempts.iter().enumerate() {
        let at = g.snapshot(a)?;
        let now = t.root(at.tree)?;
        let before = match at.parents.first() {
            Some(p) => t.root(g.snapshot(p)?.tree)?,
            None => veil_core::hub::project::empty_tree_id(),
        };
        let files: Vec<String> = t.changes(before, now, under)?.into_iter().map(|c| c.path).collect();
        let id = s.attempts.get(i).copied().unwrap_or(*a);
        out.push(json!({
            "snapshot_id": id.hex(),
            "snapshot_short": id.short(),
            "reason": at.abandoned,
            "agent": at.agent,
            "timestamp": at.timestamp,
            "files": files,
        }));
    }
    Ok(out)
}

struct LogWalk<'g, 'a> {
    g: &'g G<'a>,
    heap: BinaryHeap<(i64, ObjectId)>,
    rows: HashMap<ObjectId, Arc<VRow>>,
    queued: HashSet<ObjectId>,
    pending: Vec<ObjectId>,
}

impl<'g, 'a> LogWalk<'g, 'a> {
    fn new(g: &'g G<'a>, roots: &[ObjectId]) -> LogWalk<'g, 'a> {
        let mut w = LogWalk {
            g,
            heap: BinaryHeap::new(),
            rows: HashMap::new(),
            queued: HashSet::new(),
            pending: Vec::new(),
        };
        for r in roots {
            if w.queued.insert(*r) {
                w.pending.push(*r);
            }
        }
        w
    }

    fn read_one(&mut self) -> Result<bool> {
        let Some(id) = self.pending.pop() else { return Ok(false) };
        let row = match self.g.row(&id)? {
            Some(r) if !r.withheld() => r,
            _ => return Err(no_revision()),
        };
        self.heap.push((row.generation, id));
        self.rows.insert(id, row);
        Ok(true)
    }

    fn take(&mut self, max: usize) -> Option<(ObjectId, Arc<VRow>)> {
        debug_assert!(self.pending.is_empty());
        let &(_, id) = self.heap.peek()?;
        let row = self.rows[&id].clone();
        let grows = row.parents.iter().filter(|p| !self.queued.contains(p)).count();
        if self.heap.len() - 1 + grows > max {
            return None;
        }
        self.heap.pop();
        self.rows.remove(&id);
        for p in &row.parents {
            if self.queued.insert(*p) {
                self.pending.push(*p);
            }
        }
        Some((id, row))
    }

    fn frontier(&self) -> Vec<ObjectId> {
        let mut out: Vec<ObjectId> = self.heap.iter().map(|(_, id)| *id).chain(self.pending.iter().copied()).collect();
        out.sort();
        out
    }
}

const STORED_CURSOR: &str = "frontier-";

fn keep_cursor(cx: &crate::derive::Cx, vk: &str, id: &str, text: &str, limits: &Limits) -> Result<()> {
    cx.src.rt.block_on(files::sweep_keys(cx.hub(), cx.project()))?;
    let now = veil_core::now_millis();
    let pool = &cx.hub().db;
    cx.db(|| {
        sqlx::query(
            "INSERT INTO log_cursors (project_id, view_key, id, frontier, created_at) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (project_id, view_key, id) DO UPDATE SET created_at = EXCLUDED.created_at",
        )
        .bind(cx.project())
        .bind(vk)
        .bind(id)
        .bind(text)
        .bind(now)
        .execute(pool)
    })?;
    let expired = now - limits.kept_for.as_millis() as i64;
    cx.db(|| {
        sqlx::query("DELETE FROM log_cursors WHERE project_id = $1 AND created_at < $2")
            .bind(cx.project())
            .bind(expired)
            .execute(pool)
    })?;
    cx.db(|| {
        sqlx::query(
            "DELETE FROM log_cursors WHERE project_id = $1 AND view_key = $2 AND id IN ( \
                 SELECT id FROM ( \
                     SELECT id, SUM(LENGTH(frontier)) OVER (ORDER BY created_at DESC, id) AS kept \
                     FROM log_cursors WHERE project_id = $1 AND view_key = $2) t \
                 WHERE kept > $3)",
        )
        .bind(cx.project())
        .bind(vk)
        .bind(limits.kept_bytes as i64)
        .execute(pool)
    })?;
    cx.src.rt.block_on(files::sweep_keys(cx.hub(), cx.project()))
}

fn kept_cursor(g: &G, token: &str, limits: &Limits) -> Result<String> {
    g.tick()?;
    let (cx, vk) = (g.cx, g.vk);
    let fresh = veil_core::now_millis() - limits.kept_for.as_millis() as i64;
    let stored: Option<String> = cx.db(|| {
        sqlx::query_scalar("SELECT frontier FROM log_cursors WHERE project_id = $1 AND view_key = $2 AND id = $3 AND created_at >= $4")
            .bind(cx.project())
            .bind(vk)
            .bind(token)
            .bind(fresh)
            .fetch_optional(&cx.hub().db)
    })?;
    stored.ok_or_else(|| Error::bad_request("invalid cursor"))
}

fn cursor_id(ids: &[ObjectId]) -> String {
    let mut h = blake3::Hasher::new_derive_key("veil 2026 hub log cursor v1");
    for id in ids {
        h.update(&id.0);
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct LogParams {
    pub rev: Option<String>,
    pub n: Option<usize>,
    pub path: Option<String>,
    pub after: Option<String>,
}

fn page_size(n: usize) -> Result<usize> {
    if n == 0 {
        return Err(Error::bad_request("page size must be positive"));
    }
    Ok(n)
}

/// Check a resumed frontier in cursor order, including the real ids behind its projected rows.
fn cursor_depths(g: &G, ids: impl ExactSizeIterator<Item = Result<ObjectId>>) -> Result<Vec<i64>> {
    let mut check = Vec::with_capacity(ids.len() * 2);
    let mut depths = Vec::with_capacity(ids.len());
    for id in ids {
        let id = id?;
        let r = g.row(&id)?.filter(|r| !r.withheld()).ok_or_else(no_revision)?;
        check.extend([id, r.real]);
        depths.push(r.depth);
    }
    if !check.is_empty() {
        let withheld = g.cx.src.rt.block_on(crate::embargo::withheld_for_query_set(g.cx.hub(), g.cx.project(), &check))?;
        if !withheld.is_empty() {
            return Err(no_revision());
        }
    }
    Ok(depths)
}

/// A page of the viewer's log.
pub async fn log(hub: &Arc<Hub>, ask: &Ask, q: LogParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let n = page_size(q.n.unwrap_or(50).min(limits.page))?;
    let path = ask.log_path(q.path.as_deref())?;
    let after = q.after.clone();
    let roots: Vec<ObjectId> = match &after {
        Some(a) if a.starts_with(STORED_CURSOR) => Vec::new(),
        Some(a) => {
            let ids: Vec<&str> = a.split(',').filter(|s| !s.is_empty()).collect();
            if ids.len() > limits.cursor {
                return Err(Error::bad_request("cursor too long"));
            }
            let mut out = Vec::new();
            for s in ids {
                let id = parse_id(s).ok_or_else(|| Error::bad_request("invalid cursor"))?;
                out.push(id);
            }
            out
        }
        None => {
            let rev = q.rev.as_deref().unwrap_or(&ask.project.default_branch);
            let parts: Vec<&str> = rev.split(',').filter(|s| !s.is_empty()).collect();
            if parts.is_empty() {
                return Err(no_revision());
            }
            if parts.len() > limits.cursor {
                return Err(Error::bad_request("cursor too long"));
            }
            let mut out = Vec::with_capacity(parts.len());
            for r in parts {
                out.push(resolve(hub, ask, r, deadline).await?);
            }
            out
        }
    };
    on_graph(hub, ask, deadline, move |g, t| {
        let mut roots = roots;
        if let Some(token) = after.as_deref().and_then(|a| a.strip_prefix(STORED_CURSOR)) {
            let stored = kept_cursor(g, token, &limits)?;
            roots = stored.split(',').map(|s| parse_id(s).ok_or_else(|| Error::bad_request("invalid cursor"))).collect::<Result<_>>()?;
        }
        if after.is_some() {
            cursor_depths(g, roots.iter().copied().map(Ok))?;
        }
        let mut walk = LogWalk::new(g, &roots);
        let start = g.work();
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        let mut walked = 0u64;
        while entries.len() < n && g.work() - start < limits.work {
            if walk.read_one()? {
                continue;
            }
            let Some((id, row)) = walk.take(limits.frontier) else { break };
            walked += 1;
            if !path.is_empty() {
                let (now, before) = t.roots_of(&row)?;
                if !t.differs_at(now, before, &path)? {
                    continue;
                }
            }
            let s = g.snapshot(&id)?;
            let e = walk_snapshot_json(t, &id, &s)?;
            bytes += e.to_string().len();
            entries.push(e);
            if bytes >= limits.page_bytes {
                break;
            }
        }
        let heads = walk.frontier();
        if walked == 0 && !heads.is_empty() {
            return Err(Error::bad_request("this history is too wide to page (more open lines than the server keeps in a cursor)"));
        }
        let next = if heads.is_empty() {
            None
        } else if heads.len() <= limits.cursor {
            Some(heads.iter().map(|h| h.hex()).collect::<Vec<_>>().join(","))
        } else {
            let id = cursor_id(&heads);
            let text = heads.iter().map(|h| h.hex()).collect::<Vec<_>>().join(",");
            let (cx, vk) = (g.cx, g.vk);
            keep_cursor(cx, vk, &id, &text, &limits)?;
            Some(format!("{STORED_CURSOR}{id}"))
        };
        Ok(json!({
            "schema": "veil.log/2",
            "entries": entries,
            "truncated": next.is_some(),
            "next": next,
            "searched": walked,
        }))
    })
    .await
}

async fn visible_tips(hub: &Hub, project: i64) -> Result<Vec<ObjectId>> {
    let rows: Vec<String> = sqlx::query_scalar("SELECT target FROM branches WHERE project_id = $1 AND hidden_for_embargo IS NULL")
        .bind(project)
        .fetch_all(&hub.db)
        .await?;
    Ok(rows.iter().filter_map(|t| ObjectId::from_hex(t).ok()).collect())
}

const RESOLVE_MATCHES: usize = 16;
fn prefix_too_short() -> Error {
    Error::bad_request("the prefix matches too much of your history to look up at once; give more of it")
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ResolveParams {
    pub prefix: String,
    /// Snapshots of the caller's (their ids, comma-separated, at most [`veil_core::hub::wire::MAX_RESOLVE_FROM`]) whose history counts too: a thin clone's own refs, which may stand on versions a rewrite left off the branches (BUG-1319).
    #[serde(default)]
    pub from: Option<String>,
}

fn prefix_end(prefix: &str, digits: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(c) = chars.pop() {
        let i = digits.find(c)?;
        if let Some(next) = digits[i + 1..].chars().next() {
            chars.push(next);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

/// The snapshots of the viewer's own projected history whose id, or whose change id, starts with `prefix` (S3 cycle 3, BUG-1261 and 1266: a thin clone resolves the names its held history cannot decide). A snapshot id prefix is 4 to 64 hex digits; a change id prefix, as `vl` writes it, 1 to 32 letters k–z (a pulled tag of any length is checked).
pub async fn resolve_prefix(hub: &Arc<Hub>, ask: &Ask, prefix: &str, from: &[ObjectId], limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    if from.len() > veil_core::hub::wire::MAX_RESOLVE_FROM {
        return Err(Error::bad_request(format!("at most {} snapshots to resolve from", veil_core::hub::wire::MAX_RESOLVE_FROM)));
    }
    let prefix = prefix.trim().to_ascii_lowercase();
    const HEX: &str = "0123456789abcdef";
    const CHUNK: i64 = 64;
    let snapshot = (4..=64).contains(&prefix.len()) && prefix.chars().all(|c| HEX.contains(c));
    let change = match (1..=32).contains(&prefix.len()) {
        true => veil_core::id::ChangeId::reverse_hex_to_hex(&prefix),
        false => None,
    };
    let empty = json!({ "snapshots": [], "changes": [], "more": false, "policy_version": ask.policy_version });
    if !snapshot && change.is_none() {
        return Ok(empty);
    }
    let tips = visible_tips(hub, ask.project.id).await?;
    let mut ptips = ensure(hub, &ask.project, &ask.viewer, &tips, Some(deadline)).await?;
    let (vk, project) = (ask.key(), ask.project.id);
    let mut reals = Vec::new();
    let active_embargoes = if from.is_empty() {
        Vec::new()
    } else {
        crate::embargo::active_embargo_ids(hub, project).await?
    };
    for f in from {
        if crate::embargo::is_withheld_for_query(hub, project, f).await? {
            continue;
        }
        if let Some(r) = crate::sync::resolve_first_excluding(hub, project, &vk, f, &active_embargoes).await? {
            if !crate::embargo::is_withheld_for_query(hub, project, &r).await? {
                reals.push(r);
            }
        }
    }
    if !reals.is_empty() {
        let projected = ensure(hub, &ask.project, &ask.viewer, &reals, Some(deadline)).await?;
        let roots: Vec<ObjectId> = projected.into_iter().filter(|p| from.contains(p)).collect();
        let vk = vk.clone();
        let roots: Vec<ObjectId> = blocking(hub, project, move |cx| {
            let g = G::new(cx, &vk, Some(deadline));
            let mut out = Vec::new();
            for r in roots {
                if g.row(&r)?.is_some_and(|row| !row.withheld()) {
                    out.push(r);
                }
            }
            Ok(out)
        })
        .await?;
        ptips.extend(roots);
    }
    if ptips.is_empty() {
        return Ok(empty);
    }
    let counted = |ids: Vec<ObjectId>| {
        let (vk, ptips) = (vk.clone(), ptips.clone());
        blocking(hub, project, move |cx| {
            let g = G::new(cx, &vk, Some(deadline));
            let mut out = Vec::new();
            for id in ids {
                if g.row(&id)?.is_none_or(|r| r.withheld()) {
                    continue;
                }
                let mut reached = false;
                for t in &ptips {
                    if g.is_ancestor(id, *t)? {
                        reached = true;
                        break;
                    }
                }
                if reached {
                    out.push(id);
                }
            }
            Ok(out)
        })
    };
    let past = || Instant::now() > deadline;
    let mut snapshots: Vec<ObjectId> = Vec::new();
    if snapshot {
        let end = prefix_end(&prefix, HEX);
        let mut after: Option<String> = None;
        let mut scanned = 0usize;
        while snapshots.len() <= RESOLVE_MATCHES {
            let lo = after.clone().unwrap_or_else(|| prefix.clone());
            let op = if after.is_some() { ">" } else { ">=" };
            let sql = format!(
                "SELECT snapshot FROM view_graph WHERE project_id = $1 AND view_key = $2 AND snapshot {op} $3 {} \
                 AND (flags & {}) = 0 ORDER BY snapshot LIMIT {CHUNK}",
                if end.is_some() { "AND snapshot < $4" } else { "" },
                crate::derive::graph::FLAG_EMBARGO_LINE
            );
            let mut q = sqlx::query_scalar::<_, String>(&sql).bind(project).bind(&vk).bind(&lo);
            if let Some(e) = &end {
                q = q.bind(e);
            }
            let found: Vec<String> = q.fetch_all(&hub.db).await?;
            let Some(last) = found.last().cloned() else { break };
            scanned += found.len();
            let ids: Vec<ObjectId> = found.iter().filter(|s| s.starts_with(&prefix)).filter_map(|s| ObjectId::from_hex(s).ok()).collect();
            for id in counted(ids).await? {
                if !snapshots.contains(&id) {
                    snapshots.push(id);
                }
            }
            if (found.len() as i64) < CHUNK {
                break;
            }
            if past() {
                return Err(graph::too_slow());
            }
            if scanned as u64 >= limits.work && snapshots.len() <= RESOLVE_MATCHES {
                return Err(prefix_too_short());
            }
            after = Some(last);
        }
    }
    let mut changes: Vec<ObjectId> = Vec::new();
    if let Some(hexp) = change {
        let end = prefix_end(&hexp, HEX);
        let mut after: Option<(String, String)> = None;
        let mut scanned = 0usize;
        while changes.len() <= RESOLVE_MATCHES {
            let (lo_c, lo_s) = after.clone().unwrap_or_else(|| (hexp.clone(), String::new()));
            let sql = format!(
                "SELECT change_id, snapshot FROM view_changes WHERE project_id = $1 AND view_key = $2 \
                 AND (change_id, snapshot) > ($3, $4) {} AND (flags & {}) = 0 \
                 ORDER BY change_id, snapshot LIMIT {CHUNK}",
                if end.is_some() { "AND change_id < $5" } else { "" },
                crate::derive::graph::FLAG_EMBARGO_LINE
            );
            let mut q = sqlx::query_as::<_, (String, String)>(&sql).bind(project).bind(&vk).bind(&lo_c).bind(&lo_s);
            if let Some(e) = &end {
                q = q.bind(e);
            }
            let found: Vec<(String, String)> = q.fetch_all(&hub.db).await?;
            let Some(last) = found.last().cloned() else { break };
            scanned += found.len();
            let ids: Vec<ObjectId> = found.iter().filter(|(c, _)| c.starts_with(&hexp)).filter_map(|(_, s)| ObjectId::from_hex(s).ok()).collect();
            for id in counted(ids).await? {
                if !changes.contains(&id) {
                    changes.push(id);
                }
            }
            if (found.len() as i64) < CHUNK {
                break;
            }
            if past() {
                return Err(graph::too_slow());
            }
            if scanned as u64 >= limits.work && changes.len() <= RESOLVE_MATCHES {
                return Err(prefix_too_short());
            }
            after = Some(last);
        }
    }
    let more = snapshots.len() > RESOLVE_MATCHES || changes.len() > RESOLVE_MATCHES;
    snapshots.truncate(RESOLVE_MATCHES);
    changes.truncate(RESOLVE_MATCHES);
    Ok(json!({
        "snapshots": snapshots.iter().map(|i| i.hex()).collect::<Vec<_>>(),
        "changes": changes.iter().map(|i| i.hex()).collect::<Vec<_>>(),
        "more": more,
        "policy_version": ask.policy_version,
    }))
}

/// The generations of `snapshots` in the viewer's own history (S3: a thin clone's history index takes those of its boundary from here, so it never needs the ancestry below). The viewer graph's rows, filled for the branch tips and for each snapshot asked about (BUG-1384); `None` for a snapshot not in the viewer's history, or a withheld one. Nothing but numbers of snapshots the caller already names.
pub async fn generations(hub: &Arc<Hub>, ask: &Ask, snapshots: Vec<ObjectId>, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    if snapshots.len() > veil_core::hub::wire::MAX_GENERATIONS {
        return Err(Error::bad_request(format!("at most {} snapshots", veil_core::hub::wire::MAX_GENERATIONS)));
    }
    let tips = visible_tips(hub, ask.project.id).await?;
    if !tips.is_empty() {
        ensure(hub, &ask.project, &ask.viewer, &tips, Some(deadline)).await?;
    }
    let (vk, project) = (ask.key(), ask.project.id);
    let unfilled: Vec<ObjectId> = {
        let (vk, ids) = (vk.clone(), snapshots.clone());
        blocking(hub, project, move |cx| {
            let g = G::new(cx, &vk, Some(deadline));
            let mut out = Vec::new();
            for id in ids {
                if g.row(&id)?.is_none() {
                    out.push(id);
                }
            }
            Ok(out)
        })
        .await?
    };
    let mut active_embargoes = crate::embargo::active_embargo_ids(hub, project).await?;
    let mut reals = Vec::new();
    if !unfilled.is_empty() {
        let withheld_unfilled = if active_embargoes.is_empty() {
            HashSet::new()
        } else {
            crate::embargo::withheld_for_query_set(hub, project, &unfilled).await?
        };
        let mut resolved_reals = Vec::new();
        for id in &unfilled {
            if Instant::now() > deadline {
                return Err(graph::too_slow());
            }
            if withheld_unfilled.contains(id) {
                continue;
            }
            if let Some(r) = crate::sync::resolve_first_excluding(hub, project, &vk, id, &active_embargoes).await? {
                resolved_reals.push(r);
            }
        }
        if !resolved_reals.is_empty() {
            if active_embargoes.is_empty() {
                reals = resolved_reals;
            } else {
                let withheld_reals = crate::embargo::withheld_for_query_set(hub, project, &resolved_reals).await?;
                reals = resolved_reals.into_iter().filter(|r| !withheld_reals.contains(r)).collect();
            }
        }
    }
    if !reals.is_empty() {
        ensure(hub, &ask.project, &ask.viewer, &reals, Some(deadline)).await?;
        if active_embargoes.is_empty() {
            active_embargoes = crate::embargo::active_embargo_ids(hub, project).await?;
        }
    }
    // Only the caller's own ids get a row of their own: a real id of a snapshot hidden
    // from them (or another view's projected id) projects onto another id and stays unanswered.
    let ids = snapshots.clone();
    let rows: Vec<Option<(ObjectId, u64)>> = blocking(hub, project, move |cx| {
        let g = G::new(cx, &vk, Some(deadline));
        let mut out = Vec::new();
        for id in &ids {
            out.push(g.row(id)?.filter(|r| !r.withheld()).map(|r| (r.real, r.generation.max(0) as u64)));
        }
        Ok(out)
    })
    .await?;
    let withheld_out = if active_embargoes.is_empty() {
        HashSet::new()
    } else {
        let mut check: HashSet<ObjectId> = HashSet::new();
        for (id, row) in snapshots.iter().zip(&rows) {
            if let Some((real, _)) = row {
                check.insert(*id);
                check.insert(*real);
            }
        }
        let check: Vec<ObjectId> = check.into_iter().collect();
        crate::embargo::withheld_for_query_set(hub, project, &check).await?
    };
    let mut out = Vec::with_capacity(snapshots.len());
    for (id, row) in snapshots.iter().zip(rows) {
        let Some((real, gen)) = row else {
            out.push(None);
            continue;
        };
        if withheld_out.contains(id) || withheld_out.contains(&real) {
            out.push(None);
        } else {
            out.push(Some(gen));
        }
    }
    Ok(json!({ "generations": out }))
}

pub async fn generations_route(
    State(hub): State<HubState>,
    caller: Caller,
    Path(p): Path<String>,
    Json(q): Json<veil_core::hub::wire::GenerationsRequest>,
) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(generations(&hub, &ask, q.snapshots, Limits::default()).await?))
}

/// Which of `reals` (real snapshots the viewer has ids for) a history page may start from: those in the viewer's graph that are not withheld, whether the branches reach them now or not (S3, BUG-1319). A snapshot the person was sent is theirs to read below, also after a rewrite left it behind; which snapshot a *name* means is another question, answered from what the branches reach only ([`resolve_prefix`], BUG-1268).
pub async fn page_starts(hub: &Arc<Hub>, project: &Project, viewer: &Viewer, reals: Vec<ObjectId>) -> Result<Vec<bool>> {
    let deadline = Instant::now() + Limits::default().deadline;
    let withheld = crate::embargo::withheld_for_query_set(hub, project.id, &reals).await?;
    let allowed: Vec<ObjectId> = reals.iter().copied().filter(|r| !withheld.contains(r)).collect();
    if allowed.is_empty() {
        return Ok(vec![false; reals.len()]);
    }
    let ps = ensure(hub, project, viewer, &allowed, Some(deadline)).await?;
    let vk = project.view(viewer).key();
    let ok_allowed = blocking(hub, project.id, move |cx| {
        let g = G::new(cx, &vk, Some(deadline));
        ps.iter().map(|p| Ok(g.row(p)?.is_some_and(|r| !r.withheld()))).collect::<Result<Vec<bool>>>()
    })
    .await?;
    let mut it = ok_allowed.into_iter();
    Ok(reals
        .iter()
        .map(|r| if withheld.contains(r) { false } else { it.next().unwrap_or(false) })
        .collect())
}

pub async fn resolve_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<ResolveParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    let mut from = Vec::new();
    for f in q.from.as_deref().unwrap_or("").split(',').filter(|f| !f.is_empty()) {
        from.push(ObjectId::from_hex(f).map_err(|_| Error::bad_request("`from` lists snapshot ids"))?);
    }
    Ok(Json(resolve_prefix(&hub, &ask, &q.prefix, &from, Limits::default()).await?))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ShowParams {
    pub rev: Option<String>,
    pub path: Option<String>,
    pub stat: Option<bool>,
}

/// A snapshot and the viewer's part of its changes against its first parent.
pub async fn show(hub: &Arc<Hub>, ask: &Ask, q: ShowParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let path = ask.file_path(q.path.as_deref())?;
    let id = resolve(hub, ask, q.rev.as_deref().unwrap_or(&ask.project.default_branch), deadline).await?;
    let content = !q.stat.unwrap_or(false);
    on_graph(hub, ask, deadline, move |g, t| {
        let row = g.get(&id)?;
        let s = g.snapshot(&id)?;
        let (now, before) = t.roots_of(&row)?;
        let mut v = snapshot_json_with_parents(t, &id, &s, now == before, &[])?;
        v["schema"] = json!("veil.show/2");
        let real = g.snapshot(&row.real)?;
        if !real.attempts.is_empty() {
            v["attempts"] = json!(attempts_json(g, t, &real, &s, &path)?);
        }
        v["diff"] = t.diff(before, now, &path, content, limits.diff)?;
        Ok(v)
    })
    .await
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TreeParams {
    pub rev: Option<String>,
    pub path: Option<String>,
    pub after: Option<String>,
}

/// A folder of the viewer's projected tree at a revision.
pub async fn tree(hub: &Arc<Hub>, ask: &Ask, q: TreeParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let path = ask.dir_path(q.path.as_deref())?;
    let id = resolve(hub, ask, q.rev.as_deref().unwrap_or(&ask.project.default_branch), deadline).await?;
    on_graph(hub, ask, deadline, move |g, t| {
        let root = t.root_of(&*g.get(&id)?)?;
        let dir = if path.is_empty() {
            root
        } else {
            match t.entry_at(root, &path)? {
                Some(e) if e.kind == veil_core::object::EntryKind::Dir => e.id,
                _ => return Err(no_path()),
            }
        };
        let Some(tree) = t.tree(&dir)? else { return Err(no_path()) };
        let after = q.after.unwrap_or_default();
        let mut entries = Vec::new();
        let mut truncated = false;
        for e in tree.entries.iter().filter(|e| e.name.as_str() > after.as_str()) {
            if entries.len() == limits.list {
                truncated = true;
                break;
            }
            let mut v = entry_json(Some(e));
            v["name"] = json!(e.name);
            entries.push(v);
        }
        let next = truncated.then(|| entries.last().map(|e| e["name"].clone())).flatten();
        Ok(json!({
            "schema": "veil.tree/1",
            "snapshot_id": id.hex(),
            "path": path,
            "id": dir.hex(),
            "entries": entries,
            "truncated": truncated,
            "next": next,
        }))
    })
    .await
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct FileParams {
    pub rev: Option<String>,
    pub path: String,
}

/// A file of the viewer's projected tree at a revision: its entry, and its bytes (a blob's content; for a secret or a conflict, the stored object, which only key holders can open).
pub async fn file(hub: &Arc<Hub>, ask: &Ask, q: FileParams, limits: Limits) -> Result<(Value, Vec<u8>)> {
    let deadline = Instant::now() + limits.deadline;
    let path = ask.file_path(Some(&q.path))?;
    if path.is_empty() {
        return Err(no_path());
    }
    let id = resolve(hub, ask, q.rev.as_deref().unwrap_or(&ask.project.default_branch), deadline).await?;
    let out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let out2 = out.clone();
    let meta = on_graph(hub, ask, deadline, move |g, t| {
        let root = t.root_of(&*g.get(&id)?)?;
        let e = t.entry_at(root, &path)?.ok_or_else(no_path)?;
        if e.kind == veil_core::object::EntryKind::Dir {
            return Err(Error::bad_request("a folder: list it with `tree`"));
        }
        let (blob, bytes) = t.content(&e.id)?;
        *out2.lock().unwrap() = bytes;
        let mut v = entry_json(Some(&e));
        v["schema"] = json!("veil.file/1");
        v["snapshot_id"] = json!(id.hex());
        v["path"] = json!(path);
        v["encoding"] = json!(if blob { "content" } else { "object" });
        Ok(v)
    })
    .await?;
    let bytes = std::mem::take(&mut *out.lock().unwrap());
    Ok((meta, bytes))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DiffParams {
    pub from: String,
    pub to: Option<String>,
    pub base: Option<String>,
    pub path: Option<String>,
    pub stat: Option<bool>,
}

/// The diff between two revisions, from their merge base by default.
pub async fn diff(hub: &Arc<Hub>, ask: &Ask, q: DiffParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let path = ask.file_path(q.path.as_deref())?;
    let merge = match q.base.as_deref().unwrap_or("merge") {
        "merge" => true,
        "from" => false,
        _ => return Err(Error::bad_request("base is `merge` or `from`")),
    };
    let from = resolve(hub, ask, &q.from, deadline).await?;
    let to = resolve(hub, ask, q.to.as_deref().unwrap_or(&ask.project.default_branch), deadline).await?;
    render_diff(hub, ask, (from, to), path, merge, !q.stat.unwrap_or(false), limits.diff, deadline).await
}

#[allow(clippy::too_many_arguments)]
async fn render_diff(hub: &Arc<Hub>, ask: &Ask, (from, to): (ObjectId, ObjectId), path: String, merge: bool, content: bool, limits: DiffLimits, deadline: Instant) -> Result<Value> {
    on_graph(hub, ask, deadline, move |g, t| {
        let bases = if merge { g.merge_bases(from, to)? } else { vec![from] };
        let base = bases[0];
        let (old, new) = (t.root_of(&*g.get(&base)?)?, t.root_of(&*g.get(&to)?)?);
        let mut v = t.diff(old, new, &path, content, limits)?;
        v["schema"] = json!("veil.diff/2");
        v["from"] = json!(from.hex());
        v["to"] = json!(to.hex());
        v["base"] = json!(base.hex());
        v["merge_bases"] = json!(bases.iter().map(|b| b.hex()).collect::<Vec<_>>());
        Ok(v)
    })
    .await
}

/// The diff from `from` directly to `to` (projected ids of a PR revision or change whose paths the caller has already been checked to see).
pub async fn diff_pr(hub: &Arc<Hub>, ask: &Ask, from: ObjectId, to: ObjectId, stat: Option<bool>, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    render_diff(hub, ask, (from, to), String::new(), false, !stat.unwrap_or(false), limits.diff, deadline).await
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct AncestryRequest {
    pub pairs: Vec<(String, String)>,
}

/// `is_ancestor` and the merge bases of each pair.
pub async fn ancestry(hub: &Arc<Hub>, ask: &Ask, q: AncestryRequest, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    if q.pairs.len() > limits.pairs {
        return Err(Error::bad_request(format!("at most {} pairs", limits.pairs)));
    }
    let mut pairs = Vec::new();
    for (a, b) in &q.pairs {
        pairs.push((resolve(hub, ask, a, deadline).await?, resolve(hub, ask, b, deadline).await?));
    }
    on_graph(hub, ask, deadline, move |g, _| {
        let mut out = Vec::new();
        for (a, b) in pairs {
            out.push(json!({
                "a": a.hex(),
                "b": b.hex(),
                "is_ancestor": g.is_ancestor(a, b)?,
                "merge_bases": g.merge_bases(a, b)?.iter().map(|m| m.hex()).collect::<Vec<_>>(),
            }));
        }
        Ok(json!({ "schema": "veil.ancestry/1", "results": out }))
    })
    .await
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct BlameParams {
    pub rev: Option<String>,
    pub path: String,
    pub follow: Option<bool>,
    /// Lines shown start after this one (a page's `next`).
    pub after: Option<usize>,
    pub n: Option<usize>,
}

fn file_entry(g: &G, t: &Trees, id: &ObjectId, path: &str) -> Result<Option<veil_core::TreeEntry>> {
    let root = t.root_of(&*g.get(id)?)?;
    let e = t.entry_at(root, path)?;
    if e.as_ref().is_some_and(|e| e.kind == veil_core::object::EntryKind::Dir) {
        return Err(Error::bad_request("a folder: blame and file history are of files (`log` takes a folder)"));
    }
    Ok(e)
}

/// Who introduced each line of a file at a revision: computed on the viewer's projected history from its versions' kept blames ([`files::Blamer`]), a page of lines at a time.
pub async fn blame(hub: &Arc<Hub>, ask: &Ask, q: BlameParams, limits: Limits) -> Result<Value> {
    let n = page_size(q.n.unwrap_or(limits.blame.lines).min(limits.blame.lines))?;
    let deadline = Instant::now() + limits.deadline;
    let path = ask.file_path(Some(&q.path))?;
    if path.is_empty() {
        return Err(no_path());
    }
    let (id, real) = resolve_real(hub, ask, q.rev.as_deref().unwrap_or(&ask.project.default_branch), deadline).await?;
    file_history_of(hub, ask, id, real, deadline).await?;
    let follow = q.follow.unwrap_or(false) && ask.viewer.only.is_none();
    let after = q.after.unwrap_or(0);
    let not_text = || Error::bad_request("not a plain-text file of at most 1 MiB: nothing to blame line by line");
    let seeded_win = std::sync::Arc::new(std::sync::Mutex::new(None));
    let answer = |path: String, take_win: bool| {
        let seeded_win = seeded_win.clone();
        on_graph(hub, ask, deadline, move |g, t| {
            let e = file_entry(g, t, &id, &path)?.ok_or_else(no_path)?;
            if !e.visibility.is_public() {
                return Err(Error::bad_request("a secret: its content is encrypted, and the server cannot read it"));
            }
            let f = files::Files::new(g);
            f.set_fast_pages(take_win && limits.blame.held >= 4 << 20);
            let (depth, x) = f.intro(id, &path)?.ok_or_else(|| Error::Other(anyhow::anyhow!("file history: no version of a file present")))?;
            let start = files::Version { id: x, depth, path: Arc::from(path.as_str()) };
            match files::kept_answer(&f, t, id, &start, follow, after, n, limits.blame)? {
                Some(v) => Ok(v),
                None => {
                    if take_win && limits.blame.held >= 4 << 20 {
                        *seeded_win.lock().unwrap() = f.take_window(&path);
                    }
                    Ok(json!({ "pending": start }))
                }
            }
        })
    };
    let v = answer(path.clone(), true).await?;
    let Some(pending) = v.get("pending") else { return Ok(v) };
    let start: files::Version = serde_json::from_value(pending.clone()).map_err(|e| Error::Other(e.into()))?;
    let win = seeded_win.lock().unwrap().take();
    match files::wait_for_blame(hub, &ask.project, &ask.viewer, &start, follow, limits.blame, deadline, win).await? {
        files::JobEnd::Kept => {}
        files::JobEnd::NoText => return Err(not_text()),
        files::JobEnd::Failed(a) => return Err(a.into_error()),
    }
    let v = answer(path, false).await?;
    if v.get("pending").is_some() {
        return Err(files::warming());
    }
    Ok(v)
}

/// Most bytes of a history cursor handed out in full; a longer one is kept by the server (BUG-1213).
pub const HISTORY_CURSOR_INLINE: usize = 8 << 10;

#[derive(Clone, Debug, Default, Deserialize)]
pub struct HistoryParams {
    pub rev: Option<String>,
    pub path: Option<String>,
    pub follow: Option<bool>,
    pub n: Option<usize>,
    pub after: Option<String>,
}

/// A page of a file's history: the changes that made each of its versions, newest first; with `follow`, across renames between readable paths.
pub async fn history(hub: &Arc<Hub>, ask: &Ask, q: HistoryParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let n = page_size(q.n.unwrap_or(50).min(limits.page))?;
    let follow = q.follow.unwrap_or(false) && ask.viewer.only.is_none();
    let start = match &q.after {
        Some(a) if a.starts_with(STORED_CURSOR) => Err(None),
        Some(a) => Err(Some(files::parse_cursor(a, limits.cursor)?)),
        None => {
            let path = ask.file_path(q.path.as_deref())?;
            if path.is_empty() {
                return Err(no_path());
            }
            let (id, real) = resolve_real(hub, ask, q.rev.as_deref().unwrap_or(&ask.project.default_branch), deadline).await?;
            file_history_of(hub, ask, id, real, deadline).await?;
            Ok((id, path))
        }
    };
    let viewer = ask.viewer.clone();
    on_graph(hub, ask, deadline, move |g, t| {
        let f = files::Files::new(g);
        let starts = match start {
            Ok((id, path)) => {
                file_entry(g, t, &id, &path)?;
                let (depth, x) = f.intro(id, &path)?.ok_or_else(no_path)?;
                vec![files::Version { id: x, depth, path: Arc::from(path) }]
            }
            Err(nodes) => {
                let nodes = match nodes {
                    Some(n) => n,
                    None => {
                        let token = q.after.as_deref().and_then(|a| a.strip_prefix(STORED_CURSOR)).unwrap_or("");
                        files::parse_cursor(&kept_cursor(g, token, &limits)?, limits.frontier)?
                    }
                };
                let depths = cursor_depths(g, nodes.iter().map(|(id, path)| {
                    viewer.narrowed_to(path)?;
                    Ok(*id)
                }))?;
                let ids: Vec<ObjectId> = nodes.iter().map(|(id, _)| *id).collect();
                if !g.have_files(&ids)? {
                    return Err(graph::warming());
                }
                nodes.into_iter().zip(depths).map(|((id, path), depth)| files::Version { id, depth, path: Arc::from(path) }).collect()
            }
        };
        let (mut v, rest) = files::try_history_page(&f, t, starts, follow, n, limits.page_bytes, limits.work, limits.frontier, |id, s| {
            walk_snapshot_json(t, id, s)
        })?;
        v["next"] = if rest.is_empty() {
            Value::Null
        } else {
            let text = files::cursor(&rest);
            if rest.len() <= limits.cursor && text.len() <= HISTORY_CURSOR_INLINE {
                json!(text)
            } else {
                let mut h = blake3::Hasher::new_derive_key("veil 2026 hub history cursor v1");
                h.update(text.as_bytes());
                let id = hex::encode(&h.finalize().as_bytes()[..16]);
                keep_cursor(g.cx, g.vk, &id, &text, &limits)?;
                json!(format!("{STORED_CURSOR}{id}"))
            }
        };
        Ok(v)
    })
    .await
}

pub async fn log_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<LogParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(log(&hub, &ask, q, Limits::default()).await?))
}

pub async fn show_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<ShowParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(show(&hub, &ask, q, Limits::default()).await?))
}

pub async fn tree_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<TreeParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(tree(&hub, &ask, q, Limits::default()).await?))
}

pub async fn file_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<FileParams>) -> Result<Response> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    let (meta, bytes) = file(&hub, &ask, q, Limits::default()).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::HeaderName::from_static("x-veil-file"), ascii_json(&meta)),
        ],
        bytes,
    )
        .into_response())
}

fn ascii_json(v: &Value) -> String {
    let mut out = String::new();
    for c in v.to_string().chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

pub async fn diff_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<DiffParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(diff(&hub, &ask, q, Limits::default()).await?))
}

pub async fn blame_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<BlameParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(blame(&hub, &ask, q, Limits::default()).await?))
}

pub async fn history_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<HistoryParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(history(&hub, &ask, q, Limits::default()).await?))
}

pub async fn ancestry_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(q): Json<AncestryRequest>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(ancestry(&hub, &ask, q, Limits::default()).await?))
}

#[cfg(test)]
mod tests {
    use super::trees::clean_path;

    #[test]
    fn header_json_is_ascii() {
        let v = serde_json::json!({ "path": "dé/日本\u{7f}\n\u{1F600}" });
        let h = super::ascii_json(&v);
        assert!(h.bytes().all(|b| (b' '..=b'~').contains(&b)), "{h}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&h).unwrap(), v);
        assert!(axum::http::HeaderValue::from_str(&h).is_ok());
    }

    #[test]
    fn paths_are_checked_by_syntax_alone() {
        assert_eq!(clean_path("").unwrap(), "");
        assert_eq!(clean_path("src/").unwrap(), "src");
        assert_eq!(clean_path("src/a.rs").unwrap(), "src/a.rs");
        for bad in ["/src", "src//a", "./a", "a/../b", "..", "a/./b", "a\0b", "//"] {
            assert!(clean_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn file_depth_excludes_the_leaf_and_length_is_checked_independently() {
        use super::{files, trees, Error, ObjectId};
        use veil_core::tree::MAX_TREE_DEPTH;

        let dir = "a/".repeat(MAX_TREE_DEPTH);
        let file = format!("{dir}x");
        assert_eq!(trees::clean_dir(&dir).unwrap(), dir.trim_end_matches('/'));
        assert!(matches!(trees::clean_dir(&file), Err(Error::Api { code: "bad_request", .. })));
        assert_eq!(clean_path(&file).unwrap(), file);
        let id = ObjectId([7; 32]);
        let cursor = |p: &str| format!("{}.{}", id.hex(), hex::encode(p.as_bytes()));
        assert_eq!(files::parse_cursor(&cursor(&file), 1).unwrap(), [(id, file.clone())]);
        let too_deep = format!("{file}/y");
        assert!(matches!(files::parse_cursor(&cursor(&too_deep), 1), Err(Error::Api { code: "bad_request", .. })));
        let full = "a".repeat(4096);
        assert_eq!(clean_path(&full).unwrap(), full);
        for bad in [too_deep, "a/".repeat(2000), format!("{full}a")] {
            assert!(matches!(clean_path(&bad), Err(Error::Api { code: "bad_request", .. })));
        }
    }

    #[test]
    fn page_sizes_must_allow_forward_progress() {
        assert!(matches!(super::page_size(0), Err(super::Error::Api { code: "bad_request", .. })));
        assert_eq!(super::page_size(1).unwrap(), 1);
    }
}
