//! The project event stream at `GET /v1/projects/{p}/events`.

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};

use axum::{
    body::Body,
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use bytes::Bytes;
use serde::Deserialize;
use tokio::sync::Notify;
use veil_core::{
    hub::land::{LandResult, LandState},
    ObjectId,
};

use crate::{
    auth::{Caller, Person},
    error::{Error, Result},
    Hub,
};

/// Most open event streams one person may hold at once on a server.
pub const MAX_STREAMS_PER_PERSON: usize = 8;
/// Most open event streams one connection/device key may hold at once.
pub const MAX_STREAMS_PER_CONNECTION: usize = 8;
/// Most open event streams across a single project (noisy-neighbor bound).
pub const MAX_STREAMS_PER_PROJECT: usize = 512;
/// Most open event streams across the entire server.
pub const MAX_TOTAL_STREAMS: usize = 4096;
/// Most unread event frames queued for one stream before it is evicted.
pub const MAX_QUEUE_PER_STREAM: usize = 64;
/// Most unread event bytes queued for one stream before it is evicted.
pub const MAX_BYTES_PER_STREAM: usize = 64 << 10;

/// Optional filters on `GET /v1/projects/{p}/events`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub types: Option<String>,
}

struct SubQueue {
    frames: VecDeque<Bytes>,
    bytes: usize,
    closed: bool,
}

struct Subscriber {
    id: u64,
    project_id: i64,
    project_name: String,
    person: Person,
    session_hash: Option<String>,
    conn_key: (IpAddr, String),
    ticket: Option<String>,
    branch: Option<String>,
    types: Option<Vec<String>>,
    queue: Mutex<SubQueue>,
    wake: Notify,
    released: AtomicBool,
}

impl Subscriber {
    fn wants_ticket(&self, branch: &str, ticket: &str, event: &str, state: &str) -> bool {
        self.branch.as_deref().is_none_or(|b| b == branch)
            && self.ticket.as_deref().is_none_or(|t| t == ticket)
            && self.wants_type(event, state)
    }

    fn replay_names(&self, branch: &str, result: &LandResult) -> Option<(&'static str, &'static str)> {
        let names = ticket_names(result.state);
        (result.state != LandState::Queued && self.wants_ticket(branch, &result.ticket, names.0, names.1)).then_some(names)
    }

    fn wants_type(&self, event_name: &str, state_name: &str) -> bool {
        match &self.types {
            None => true,
            Some(list) => list.iter().any(|t| {
                t == event_name || t == state_name || (t == "pr.*" && event_name.starts_with("pr."))
            }),
        }
    }
}

/// Active event streams on this server.
#[derive(Clone, Default)]
pub struct Events {
    streams: Arc<Streams>,
}

struct Streams {
    next_id: AtomicU64,
    subscribers: Mutex<HashMap<u64, Arc<Subscriber>>>,
    /// Subscribers indexed by `project_id` so `emit_*` only scans listeners on the affected project (O(1) skip when none are listening).
    by_project: Mutex<HashMap<i64, Vec<Arc<Subscriber>>>>,
    per_person: Mutex<HashMap<i64, usize>>,
    per_conn: Mutex<HashMap<(IpAddr, String), usize>>,
    total_bytes: AtomicUsize,
}

impl Default for Streams {
    fn default() -> Self {
        Streams {
            next_id: AtomicU64::new(1),
            subscribers: Mutex::new(HashMap::new()),
            by_project: Mutex::new(HashMap::new()),
            per_person: Mutex::new(HashMap::new()),
            per_conn: Mutex::new(HashMap::new()),
            total_bytes: AtomicUsize::new(0),
        }
    }
}

impl Events {
    // The body owns the subscription as soon as it is registered. Cancelling
    // during replay releases the same resources as dropping a running stream.
    fn subscribe(&self, project_id: i64, project_name: &str, person: Person, ip: IpAddr, query: EventsQuery) -> Result<StreamBody> {
        let conn_key = (ip, person.device_key.clone());
        let mut pp = self.streams.per_person.lock().unwrap();
        let mut pc = self.streams.per_conn.lock().unwrap();
        let mut subs = self.streams.subscribers.lock().unwrap();
        let mut bp = self.streams.by_project.lock().unwrap();
        let person_count = pp.get(&person.id).copied().unwrap_or(0);
        let conn_count = pc.get(&conn_key).copied().unwrap_or(0);
        let proj_count = bp.get(&project_id).map_or(0, Vec::len);
        if person_count >= MAX_STREAMS_PER_PERSON
            || conn_count >= MAX_STREAMS_PER_CONNECTION
            || proj_count >= MAX_STREAMS_PER_PROJECT
            || subs.len() >= MAX_TOTAL_STREAMS
        {
            return Err(Error::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many event streams open",
            ));
        }
        *pp.entry(person.id).or_default() += 1;
        *pc.entry(conn_key.clone()).or_default() += 1;
        let id = self.streams.next_id.fetch_add(1, Ordering::Relaxed);
        let types = query
            .types
            .as_ref()
            .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>())
            .filter(|v| !v.is_empty());
        let session_hash = if person.agent.is_none() { crate::web::current_session_hash() } else { None };
        let sub = Arc::new(Subscriber {
            id,
            project_id,
            project_name: project_name.to_owned(),
            person,
            session_hash,
            conn_key,
            ticket: query.ticket,
            branch: query.branch,
            types,
            queue: Mutex::new(SubQueue {
                frames: VecDeque::new(),
                bytes: 0,
                closed: false,
            }),
            wake: Notify::new(),
            released: AtomicBool::new(false),
        });
        subs.insert(id, sub.clone());
        bp.entry(project_id).or_default().push(sub.clone());
        Ok(StreamBody {
            events: self.clone(),
            sub,
            initial: Some(Bytes::from_static(b": ready\n\n")),
            wait: None,
        })
    }

    /// Whether any SSE stream is currently listening to `project_id`.
    pub fn has_subscribers(&self, project_id: i64) -> bool {
        self.streams.by_project.lock().unwrap().get(&project_id).is_some_and(|v| !v.is_empty())
    }

    fn project_subscribers(&self, project_id: i64) -> Vec<Arc<Subscriber>> {
        self.streams.by_project.lock().unwrap().get(&project_id).cloned().unwrap_or_default()
    }

    fn branch_subscribers(&self, project: i64, branch: &str, event: &str, state: &str) -> Vec<Arc<Subscriber>> {
        self.project_subscribers(project)
            .into_iter()
            .filter(|s| s.ticket.is_none() && s.branch.as_deref().is_none_or(|b| b == branch) && s.wants_type(event, state))
            .collect()
    }

    /// Total bytes of unread event frames currently held in memory across all open streams.
    pub fn held_bytes(&self) -> usize {
        self.streams.total_bytes.load(Ordering::SeqCst)
    }

    fn evict(&self, sub: &Arc<Subscriber>) {
        self.streams.subscribers.lock().unwrap().remove(&sub.id);
        {
            let mut bp = self.streams.by_project.lock().unwrap();
            if let Some(list) = bp.get_mut(&sub.project_id) {
                list.retain(|s| s.id != sub.id);
                if list.is_empty() {
                    bp.remove(&sub.project_id);
                }
            }
        }
        {
            let mut q = sub.queue.lock().unwrap();
            if q.bytes > 0 {
                self.streams.total_bytes.fetch_sub(q.bytes, Ordering::SeqCst);
                q.bytes = 0;
            }
            q.frames.clear();
            q.frames.shrink_to_fit();
            q.closed = true;
        }
        if !sub.released.swap(true, Ordering::SeqCst) {
            {
                let mut pp = self.streams.per_person.lock().unwrap();
                if let Some(n) = pp.get_mut(&sub.person.id) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        pp.remove(&sub.person.id);
                    }
                }
            }
            {
                let mut pc = self.streams.per_conn.lock().unwrap();
                if let Some(n) = pc.get_mut(&sub.conn_key) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        pc.remove(&sub.conn_key);
                    }
                }
            }
        }
        sub.wake.notify_waiters();
    }

    fn push_frame(&self, sub: &Arc<Subscriber>, frame: Bytes) {
        let len = frame.len();
        let overflow = {
            let mut q = sub.queue.lock().unwrap();
            if q.closed {
                return;
            }
            if q.frames.len() >= MAX_QUEUE_PER_STREAM || q.bytes + len > MAX_BYTES_PER_STREAM {
                true
            } else {
                q.bytes += len;
                self.streams.total_bytes.fetch_add(len, Ordering::SeqCst);
                q.frames.push_back(frame);
                false
            }
        };
        if overflow {
            self.evict(sub);
        } else {
            sub.wake.notify_one();
        }
    }
}

/// Route handler for `GET /v1/projects/{p}/events`.
pub async fn route(
    axum::extract::State(hub): axum::extract::State<crate::HubState>,
    caller: Caller,
    peer: Option<axum::Extension<crate::limits::Peer>>,
    axum::extract::Path(p): axum::extract::Path<String>,
    axum::extract::Query(q): axum::extract::Query<EventsQuery>,
) -> Result<Response> {
    open(&hub, &caller, peer.map(|axum::Extension(x)| x.0), &p, q).await
}

/// Open an SSE stream for `caller` on project `project_name`.
pub async fn open(
    hub: &Arc<Hub>,
    caller: &Caller,
    peer: Option<IpAddr>,
    project_name: &str,
    query: EventsQuery,
) -> Result<Response> {
    let person = caller.signed_in()?.clone();
    let (project, viewer) = crate::perm::open(hub, project_name, caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let ip = peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let body = hub.events.subscribe(project.id, &project.name, person, ip, query)?;
    let sub = &body.sub;
    if let Some(t) = &sub.ticket {
        if let Ok(Some((branch, r))) = crate::landing::read_event(hub, project.id, sub.person.id, t).await {
            if let Some((ev, st)) = sub.replay_names(&branch, &r) {
                if let Ok(seen) = crate::landing::seen(hub, &project, &viewer, r).await {
                    hub.events.push_frame(sub, format_ticket_sse(ev, st, &branch, &seen));
                }
            }
        }
    }

    crate::limits::leave_gates();
    let mut resp = Response::new(Body::new(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );
    Ok(resp)
}

pub(crate) fn ticket_names(state: LandState) -> (&'static str, &'static str) {
    match state {
        LandState::Landed => ("land.landed", "landed"),
        LandState::Conflict => ("land.conflict", "conflict"),
        LandState::Rejected => ("land.rejected", "rejected"),
        LandState::Queued => ("land.queued", "queued"),
    }
}

fn format_ticket_sse(event_name: &str, state_name: &str, branch: &str, r: &LandResult) -> Bytes {
    // Only these fields belong on the event stream, even if the status API grows.
    let mut result = serde_json::to_value(r).expect("a landing result serialises");
    let fields = result.as_object_mut().expect("a landing result is an object");
    let mut obj = serde_json::Map::new();
    obj.insert("event".into(), event_name.into());
    obj.insert("state".into(), state_name.into());
    obj.insert("ticket".into(), fields.remove("ticket").expect("a landing result has a ticket"));
    obj.insert("branch".into(), branch.into());
    for key in ["change_id", "landed", "onto", "base", "paths", "conflicts", "landed_since", "merges", "message", "warnings"] {
        if let Some(value) = fields.remove(key) {
            obj.insert(key.into(), value);
        }
    }
    let data = serde_json::Value::Object(obj).to_string();
    Bytes::from(format!("event: {event_name}\ndata: {data}\n\n"))
}

/// Emit a ticket lifecycle event (`land.requeued`, `land.landed`, `land.conflict`, `land.rejected`) to its submitter's active streams, re-checking and projecting `result` through the receiver's current view.
pub async fn emit_ticket(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    person_id: i64,
    event_name: &str,
    state_name: &str,
    result: LandResult,
) {
    let subs: Vec<Arc<Subscriber>> = hub
        .events
        .project_subscribers(project_id)
        .into_iter()
        .filter(|s| s.person.id == person_id && s.wants_ticket(branch, &result.ticket, event_name, state_name))
        .collect();
    for sub in subs {
        let Some((project, viewer)) = open_subscriber(hub, project_id, &sub).await else { continue };
        let Ok(seen) = crate::landing::seen(hub, &project, &viewer, result.clone()).await else {
            continue;
        };
        let frame = format_ticket_sse(event_name, state_name, branch, &seen);
        hub.events.push_frame(&sub, frame);
    }
}

async fn open_subscriber_caller(hub: &Arc<Hub>, project_id: i64, sub: &Arc<Subscriber>) -> Option<Caller> {
    if let Some(a) = &sub.person.agent {
        match crate::auth::load_agent_session(&hub.db, &a.session_hash, sub.person.id, project_id).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                hub.events.evict(sub);
                return None;
            }
            Err(_) => return None,
        }
    } else if let Some(sh) = &sub.session_hash {
        let now = veil_core::now_millis();
        let alive: Option<i64> = sqlx::query_scalar(
            "SELECT s.person_id FROM sessions s JOIN devices d ON d.id = s.device_id \
             LEFT JOIN sessions par ON par.token_hash = s.parent_hash \
             WHERE s.token_hash = $1 AND s.person_id = $2 AND s.expires_at > $3 \
               AND d.removed_at IS NULL AND (s.parent_hash IS NULL OR par.expires_at > $3)",
        )
        .bind(sh)
        .bind(sub.person.id)
        .bind(now)
        .fetch_optional(&hub.db)
        .await
        .ok()?;
        if alive.is_none() {
            hub.events.evict(sub);
            return None;
        }
    }
    let epochs = crate::caches::read_epochs(&hub.db, sub.person.id, Some(project_id)).await.ok()?;
    Some(Caller { person: Some(sub.person.clone()), epochs })
}

async fn open_subscriber(
    hub: &Arc<Hub>,
    project_id: i64,
    sub: &Arc<Subscriber>,
) -> Option<(crate::perm::Project, crate::perm::Viewer)> {
    let caller = open_subscriber_caller(hub, project_id, sub).await?;
    let Ok((project, viewer)) = crate::perm::open(hub, &sub.project_name, &caller).await else {
        hub.events.evict(sub);
        return None;
    };
    if !project.participant(&viewer) {
        hub.events.evict(sub);
        return None;
    }
    Some((project, viewer))
}

/// Emit `main.moved` to active streams on `project_id` whose viewer sees the branch tip change.
pub async fn emit_moved(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    old_tip: Option<ObjectId>,
    new_tip: ObjectId,
    snapshots: &[ObjectId],
) {
    let subs = hub.events.branch_subscribers(project_id, branch, "main.moved", "moved");
    for sub in subs {
        let Some((project, viewer)) = open_subscriber(hub, project_id, &sub).await else { continue };
        let Ok(p_new) = crate::sync::projected(hub, &project, &viewer, new_tip).await else {
            continue;
        };
        let p_old = match old_tip {
            Some(o) => {
                let Ok(po) = crate::sync::projected(hub, &project, &viewer, o).await else {
                    continue;
                };
                Some(po)
            }
            None => Some(crate::sync::root_snapshot_id()),
        };
        if p_old == Some(p_new) {
            continue;
        }
        let mut visible_snaps = Vec::new();
        let mut prev = p_old;
        for s in snapshots {
            if let Ok(ps) = crate::sync::projected(hub, &project, &viewer, *s).await {
                if Some(ps) != prev && !visible_snaps.contains(&ps) {
                    visible_snaps.push(ps);
                }
                prev = Some(ps);
            }
        }
        let data = serde_json::json!({
            "event": "main.moved",
            "state": "moved",
            "branch": branch,
            "onto": p_new.hex(),
            "landed": visible_snaps.iter().map(ObjectId::hex).collect::<Vec<_>>(),
        });
        let frame = Bytes::from(format!("event: main.moved\ndata: {data}\n\n"));
        hub.events.push_frame(&sub, frame);
    }
}

/// Suppress a snapshot whose projection collapses into its first parent.
/// Check requests can also name the universal root, which has no stored snapshot.
async fn uncollapsed(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    real: ObjectId,
    allow_root: bool,
) -> Option<ObjectId> {
    let projected = crate::sync::projected(hub, project, viewer, real).await.ok()?;
    if (!viewer.admin || project.view(viewer).is_narrowed()) && !(allow_root && real == crate::sync::root_snapshot_id()) {
        let parent = crate::sync::blocking(hub, project.id, move |src| Ok(src.snapshot(&real)?.parents.first().copied())).await.ok()?;
        if let Some(p) = parent {
            if crate::sync::projected(hub, project, viewer, p).await.ok()? == projected {
                return None;
            }
        }
    }
    Some(projected)
}

/// Emit `check.requested` to active streams on `project_id` whose viewer can see the requested check (`can_see_check`) and where `real_snapshot` did not collapse into its parent's projection (`docs/VISIBILITY.md`, S20).
#[allow(clippy::too_many_arguments)]
pub async fn emit_check_requested(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    real_snapshot: ObjectId,
    check_name: &str,
    session_paths: &[String],
    admin_only: bool,
    reason: &str,
) {
    let subs = hub.events.branch_subscribers(project_id, branch, "check.requested", "requested");
    for sub in subs {
        let Some((project, viewer)) = open_subscriber(hub, project_id, &sub).await else { continue };
        if !crate::ci::can_see_check(&project, &viewer, session_paths, admin_only) {
            continue;
        }
        if crate::embargo::is_withheld_from_viewer(hub, &project, &viewer, &real_snapshot).await.unwrap_or(true) {
            continue;
        }
        let Some(p_snap) = uncollapsed(hub, &project, &viewer, real_snapshot, true).await else { continue };
        let data = serde_json::json!({
            "event": "check.requested",
            "state": "requested",
            "branch": branch,
            "snapshot": p_snap.hex(),
            "check": check_name,
            "name": check_name,
            "reason": reason,
        });
        let frame = Bytes::from(format!("event: check.requested\ndata: {data}\n\n"));
        hub.events.push_frame(&sub, frame);
    }
}

/// Emit `reverted` (`event: reverted`) to active streams on `project_id` whose viewer sees the culprit and revert snapshots (`docs/VISIBILITY.md`, S20). The failing `check` name is included only if the viewer can see that check.
#[allow(clippy::too_many_arguments)]
pub async fn emit_reverted(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    culprit_real: ObjectId,
    culprit_change_id: &str,
    revert_real: ObjectId,
    check_name: &str,
    session_paths: &[String],
    admin_only: bool,
) {
    let subs = hub.events.branch_subscribers(project_id, branch, "reverted", "reverted");
    for sub in subs {
        let Some((project, viewer)) = open_subscriber(hub, project_id, &sub).await else { continue };
        if crate::embargo::is_withheld_from_viewer(hub, &project, &viewer, &culprit_real).await.unwrap_or(true) {
            continue;
        }
        let Some(p_revert) = visible_event_snapshot(hub, &project, &viewer, revert_real).await else { continue };
        let Some(p_culprit) = uncollapsed(hub, &project, &viewer, culprit_real, false).await else { continue };
        let mut obj = serde_json::Map::new();
        obj.insert("event".into(), serde_json::Value::String("reverted".into()));
        obj.insert("state".into(), serde_json::Value::String("reverted".into()));
        obj.insert("branch".into(), serde_json::Value::String(branch.into()));
        obj.insert("culprit".into(), serde_json::Value::String(p_culprit.hex()));
        obj.insert("change_id".into(), serde_json::Value::String(culprit_change_id.into()));
        obj.insert("culprit_change_id".into(), serde_json::Value::String(culprit_change_id.into()));
        obj.insert("revert".into(), serde_json::Value::String(p_revert.hex()));
        if crate::ci::can_see_check(&project, &viewer, session_paths, admin_only) {
            obj.insert("check".into(), serde_json::Value::String(check_name.into()));
        }
        let data = serde_json::Value::Object(obj).to_string();
        let frame = Bytes::from(format!("event: reverted\ndata: {data}\n\n"));
        hub.events.push_frame(&sub, frame);
    }
}

/// Emit a PR lifecycle event (`pr.opened`, `pr.revision`, `pr.comment`, `pr.review`, `pr.closed`, `pr.landed`) only to subscribers whose fresh [`crate::prs::visible`] check succeeds (enforcing visibility classes, unreleased embargoes, and S11 agent narrowing).
pub async fn emit_pr(hub: &Arc<Hub>, project_id: i64, pr_id: &str, event_name: &str) {
    let state_name = event_name.strip_prefix("pr.").unwrap_or(event_name);
    let subs: Vec<Arc<Subscriber>> = hub
        .events
        .project_subscribers(project_id)
        .into_iter()
        .filter(|s| s.ticket.is_none() && s.wants_type(event_name, state_name))
        .collect();
    for sub in subs {
        let Some(caller) = open_subscriber_caller(hub, project_id, &sub).await else { continue };
        let Ok(ask) = crate::query::Ask::open(hub, &sub.project_name, &caller).await else {
            hub.events.evict(&sub);
            continue;
        };
        if !ask.project.participant(&ask.viewer) {
            hub.events.evict(&sub);
            continue;
        }
        let Ok(pr) = crate::prs::visible(hub, &ask, pr_id).await else {
            continue;
        };
        if sub.branch.as_deref().is_some_and(|b| b != pr.target) {
            continue;
        }
        let Ok((_, _, vn)) = crate::prs::viewer_revisions(hub, &ask, &pr.id, &pr.embargo).await else {
            continue;
        };
        let viewer_rev = vn.get(&pr.revision).copied().unwrap_or(1);
        if event_name == "pr.revision" && pr.revision > 1 && vn.get(&(pr.revision - 1)) == Some(&viewer_rev) {
            continue;
        }
        let mut obj = serde_json::Map::new();
        obj.insert("event".into(), serde_json::Value::String(event_name.into()));
        obj.insert("id".into(), serde_json::Value::String(pr.id));
        obj.insert("title".into(), serde_json::Value::String(pr.title));
        obj.insert("state".into(), serde_json::Value::String(pr.state));
        obj.insert("target".into(), serde_json::Value::String(pr.target));
        obj.insert("revision".into(), serde_json::json!(viewer_rev));
        if !pr.embargo.is_empty() {
            obj.insert("embargo".into(), serde_json::Value::String(pr.embargo));
        }
        let data = serde_json::Value::Object(obj).to_string();
        let frame = Bytes::from(format!("event: {event_name}\ndata: {data}\n\n"));
        hub.events.push_frame(&sub, frame);
    }
}

/// Emit `embargo.released` to active streams of members of that embargo's groups and project admins.
pub async fn emit_embargo_released(hub: &Arc<Hub>, project_id: i64, embargo_id: &str) {
    let subs: Vec<Arc<Subscriber>> = hub
        .events
        .project_subscribers(project_id)
        .into_iter()
        .filter(|s| s.ticket.is_none() && s.wants_type("embargo.released", "released"))
        .collect();
    if subs.is_empty() {
        return;
    }
    let groups: Vec<String> = sqlx::query_scalar(
        "SELECT group_names FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2",
    )
    .bind(project_id)
    .bind(embargo_id)
    .fetch_optional(&hub.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    for sub in subs {
        let Some((project, viewer)) = open_subscriber(hub, project_id, &sub).await else { continue };
        if !crate::embargo::can_see_groups(hub, &project, &viewer, &groups).await.unwrap_or(false) {
            continue;
        }
        let data = serde_json::json!({
            "event": "embargo.released",
            "embargo": embargo_id,
        })
        .to_string();
        let frame = Bytes::from(format!("event: embargo.released\ndata: {data}\n\n"));
        hub.events.push_frame(&sub, frame);
    }
}

async fn visible_event_snapshot(
    hub: &Arc<Hub>,
    project: &crate::perm::Project,
    viewer: &crate::perm::Viewer,
    real: ObjectId,
) -> Option<ObjectId> {
    crate::bisect::visible_projection(hub, project, viewer, real).await.ok().flatten()
}

/// Emit `bisect.needs_person` (`state: "needs a person"`) when bisect names a server-made revert (`culprit_real`) of `original_real` as the culprit and stops without reverting (BUG-1884), filtered per viewer (`docs/VISIBILITY.md`).
#[allow(clippy::too_many_arguments)]
pub async fn emit_needs_person(
    hub: &Arc<Hub>,
    project_id: i64,
    branch: &str,
    culprit_real: ObjectId,
    culprit_change_id: &str,
    original_real: ObjectId,
    original_change_id: &str,
    check_name: &str,
    session_paths: &[String],
    admin_only: bool,
) {
    let subs: Vec<Arc<Subscriber>> = hub
        .events
        .project_subscribers(project_id)
        .into_iter()
        .filter(|s| {
            s.ticket.is_none()
                && s.branch.as_deref().is_none_or(|b| b == branch)
                && (s.wants_type("bisect.needs_person", "needs a person") || s.wants_type("needs_person", "bisect"))
        })
        .collect();
    for sub in subs {
        let Some((project, viewer)) = open_subscriber(hub, project_id, &sub).await else { continue };
        let p_culprit = visible_event_snapshot(hub, &project, &viewer, culprit_real).await;
        let p_original = visible_event_snapshot(hub, &project, &viewer, original_real).await;
        if p_culprit.is_none() && p_original.is_none() {
            continue;
        }
        let mut obj = serde_json::Map::new();
        obj.insert("event".into(), serde_json::Value::String("bisect.needs_person".into()));
        obj.insert("state".into(), serde_json::Value::String("needs a person".into()));
        obj.insert("phase".into(), serde_json::Value::String("needs a person".into()));
        obj.insert("branch".into(), serde_json::Value::String(branch.into()));
        if let Some(pc) = p_culprit {
            obj.insert("culprit".into(), serde_json::Value::String(pc.hex()));
            obj.insert("change_id".into(), serde_json::Value::String(culprit_change_id.into()));
            obj.insert("culprit_change_id".into(), serde_json::Value::String(culprit_change_id.into()));
        }
        if let Some(po) = p_original {
            obj.insert("original".into(), serde_json::Value::String(po.hex()));
            obj.insert("original_change_id".into(), serde_json::Value::String(original_change_id.into()));
        }
        if crate::ci::can_see_check(&project, &viewer, session_paths, admin_only) {
            obj.insert("check".into(), serde_json::Value::String(check_name.into()));
        }
        let data = serde_json::Value::Object(obj).to_string();
        let frame = Bytes::from(format!("event: bisect.needs_person\ndata: {data}\n\n"));
        hub.events.push_frame(&sub, frame);
    }
}

type WaitFut = Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

struct StreamBody {
    events: Events,
    sub: Arc<Subscriber>,
    initial: Option<Bytes>,
    wait: Option<WaitFut>,
}

impl Drop for StreamBody {
    fn drop(&mut self) {
        self.events.evict(&self.sub);
    }
}

type FramePoll = Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, axum::Error>>>;

impl StreamBody {
    fn dequeue(&mut self) -> FramePoll {
        let mut q = self.sub.queue.lock().unwrap();
        if let Some(bytes) = q.frames.pop_front() {
            q.bytes -= bytes.len();
            self.events.streams.total_bytes.fetch_sub(bytes.len(), Ordering::SeqCst);
            self.wait = None;
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes))));
        }
        if q.closed {
            self.wait = None;
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

impl hyper::body::Body for StreamBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> FramePoll {
        let this = self.get_mut();
        if let Some(init) = this.initial.take() {
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(init))));
        }
        loop {
            if let Poll::Ready(frame) = this.dequeue() {
                return Poll::Ready(frame);
            }
            if this.wait.is_none() {
                let sub = this.sub.clone();
                this.wait = Some(Box::pin(async move {
                    sub.wake.notified().await;
                }));
            }
            match this.wait.as_mut().unwrap().as_mut().poll(cx) {
                Poll::Ready(()) => {
                    this.wait = None;
                }
                // Eviction may have notified all waiters before ours was registered.
                Poll::Pending => return this.dequeue(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Body as _;
    use std::task::{Wake, Waker};

    fn stream(events: &Events, query: EventsQuery) -> StreamBody {
        let person = Person { id: 2, name: "alice".into(), device_key: "d".into(), agent: None };
        events.subscribe(1, "p", person, Ipv4Addr::LOCALHOST.into(), query).unwrap()
    }

    fn data(body: &mut StreamBody) -> Bytes {
        let Poll::Ready(Some(Ok(frame))) = Pin::new(body).poll_frame(&mut Context::from_waker(Waker::noop())) else {
            panic!("expected data");
        };
        frame.into_data().unwrap()
    }

    #[derive(Default)]
    struct Woken(AtomicBool);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn ready_then_ticket_frames_obey_replay_and_live_filters() {
        let events = Events::default();
        let mut body = stream(&events, EventsQuery {
            ticket: Some("T".into()), branch: Some("main".into()), types: Some("landed, land.queued".into()),
        });
        let mut r = crate::landing::queued("T");
        assert_eq!(body.sub.replay_names("main", &r), None, "queued results are not replayed");
        r.state = LandState::Rejected;
        assert_eq!(body.sub.replay_names("main", &r), None, "wrong type");
        r.state = LandState::Landed;
        r.change_id = Some(veil_core::ChangeId([1; 16]));
        r.landed = vec![ObjectId([2; 32])];
        r.onto = r.landed.last().copied();
        r.deleted_branch = Some("private".into());
        assert_eq!(body.sub.replay_names("other", &r), None, "wrong branch");
        let (event, state) = body.sub.replay_names("main", &r).unwrap();
        assert_eq!((event, state), ("land.landed", "landed"));
        assert!(!body.sub.wants_ticket("other", "T", event, state));
        assert!(!body.sub.wants_ticket("main", "U", event, state));
        assert!(body.sub.wants_ticket("main", "T", event, state));
        assert!(events.branch_subscribers(1, "main", event, state).is_empty());
        let replay = format_ticket_sse(event, state, "main", &r);
        events.push_frame(&body.sub, replay.clone());
        assert_eq!(data(&mut body), ": ready\n\n");
        let expected = serde_json::json!({
            "event": "land.landed", "state": "landed", "ticket": "T", "branch": "main",
            "change_id": r.change_id.unwrap().to_string(), "landed": [r.landed[0].hex()], "onto": r.landed[0].hex(),
        });
        assert_eq!(data(&mut body), Bytes::from(format!("event: land.landed\ndata: {expected}\n\n")));
        assert_eq!(events.held_bytes(), 0);
        let wake = Arc::new(Woken::default());
        let waker = Waker::from(wake.clone());
        assert!(Pin::new(&mut body).poll_frame(&mut Context::from_waker(&waker)).is_pending());
        events.push_frame(&body.sub, format_ticket_sse("land.landed", "landed", "main", &r));
        assert!(wake.0.load(Ordering::SeqCst));
        assert_eq!(events.held_bytes(), replay.len());
        assert_eq!(data(&mut body), replay);
        assert_eq!(events.held_bytes(), 0);
        let minimal = format_ticket_sse("land.requeued", "requeued", "main", &crate::landing::queued("T"));
        let expected = serde_json::json!({"event":"land.requeued","state":"requeued","ticket":"T","branch":"main"});
        assert_eq!(minimal, Bytes::from(format!("event: land.requeued\ndata: {expected}\n\n")));
    }

    #[test]
    fn overflow_evicts_and_drop_releases_only_once() {
        for (n, size) in [(MAX_QUEUE_PER_STREAM, 1), (1, MAX_BYTES_PER_STREAM)] {
            let events = Events::default();
            let mut body = stream(&events, EventsQuery::default());
            assert!(events.has_subscribers(1));
            assert_eq!(data(&mut body), ": ready\n\n");
            for _ in 0..n {
                events.push_frame(&body.sub, Bytes::from(vec![1; size]));
            }
            assert_eq!(events.held_bytes(), n * size);
            events.push_frame(&body.sub, Bytes::from_static(b"x"));
            assert_eq!(events.held_bytes(), 0);
            assert!(!events.has_subscribers(1));
            assert!(matches!(Pin::new(&mut body).poll_frame(&mut Context::from_waker(Waker::noop())), Poll::Ready(None)));
            let other = stream(&events, EventsQuery::default());
            drop(body);
            assert_eq!(events.streams.per_person.lock().unwrap().get(&2), Some(&1));
            events.push_frame(&other.sub, Bytes::from_static(b"unread"));
            drop(other);
            assert_eq!(events.held_bytes(), 0);
            assert!(events.streams.per_person.lock().unwrap().is_empty());
            assert!(events.streams.per_conn.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn closure_during_waiter_registration_is_observed() {
        let events = Events::default();
        let mut body = stream(&events, EventsQuery::default());
        assert_eq!(data(&mut body), ": ready\n\n");
        let sub = body.sub.clone();
        body.wait = Some(Box::pin(async move {
            events.evict(&sub);
            std::future::pending::<()>().await;
        }));
        assert!(matches!(Pin::new(&mut body).poll_frame(&mut Context::from_waker(Waker::noop())), Poll::Ready(None)));
        assert!(body.wait.is_none());
    }
}
