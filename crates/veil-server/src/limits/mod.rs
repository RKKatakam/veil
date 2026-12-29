//! Rate limits, request bodies and answers under a budget, per-project bulkheads, load shedding and health metrics (milestone S24, part A; `docs/HUB.md` §13.25; design `docs/design/server/phase-4-agent-scale.md` §4.11). All in each server's memory: no database work per request but the session lookup a route would make anyway.

pub mod answers;
pub mod body;
pub mod bucket;
pub mod fair;
pub mod gate;
pub mod health;
pub mod landing;
pub mod pressure;

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::HubState;
use bucket::{Buckets, Key, Rate};
use gate::Class;

/// The limits a server is started with (`veil-server` flags).
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// Per signed-in device (and, with S11, per agent session).
    pub device: Rate,
    /// Per address, for requests without a session: anonymous reads of `public` folders, sign-in.
    pub anonymous: Rate,
    /// Most connections open at once; an address (an IPv4 address, an IPv6 /56) has at most an eighth of them.
    pub max_connections: usize,
    /// Budget for request bodies and separately for answers. One declared
    /// signed upload can exceed its pool up to the route limit ([`body::Pools::body_capacity`]).
    pub request_memory: u64,
    /// Most queued landings waiting at once for one agent session.
    pub max_session_outstanding: usize,
    /// Most queued landings waiting at once for one person.
    pub max_person_outstanding: usize,
    /// Most landings that may be due to land before a new one on a branch (`pressure`): past it the submit is told to come back.
    pub max_branch_waiting: usize,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            device: Rate { per_second: 200, per_hour: 50_000 },
            anonymous: Rate { per_second: 20, per_hour: 1000 },
            max_connections: 1024,
            request_memory: 512 << 20,
            max_session_outstanding: landing::MAX_SESSION_OUTSTANDING,
            max_person_outstanding: landing::MAX_PERSON_OUTSTANDING,
            max_branch_waiting: pressure::MAX_BRANCH_WAITING,
        }
    }
}

/// The client's address, set on each request by the listener.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub IpAddr);

/// The address a request counts against, set on each request by [`admit`]: the anonymous rate's key (an IPv4 address or an IPv6 /56; behind a regional cache, its client's). A route that stores something for a request without a session bounds it by this (BUG-1902).
#[derive(Clone, Copy, Debug)]
pub struct Address(pub u128);

/// The header a regional cache's listener sets to its client's address (it replaces any the client sent); the server believes it only beside the caches' token (BUG-1332).
pub const CLIENT_ADDRESS: &str = "veil-client-address";

const TRUSTED_FOR: Duration = Duration::from_secs(300);

/// Connections open per address ([`Key::ip`]: an IPv4 address, an IPv6 /56, BUG-1336, BUG-1891), for the listener: at most an eighth of the cap from one, except a regional cache's (an address that sent the caches' token in the last 5 minutes), which serves many clients.
pub struct Connections {
    most: usize,
    open: Mutex<HashMap<Key, usize>>,
    trusted: Mutex<HashMap<Key, Instant>>,
}

/// One connection's place in [`Connections`].
pub struct Slot(Arc<Connections>, Key);

impl Connections {
    pub fn new(max_connections: usize) -> Arc<Connections> {
        Arc::new(Connections { most: (max_connections / 8).max(1), open: Default::default(), trusted: Default::default() })
    }

    pub fn open(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let key = Key::ip(ip);
        let trusted = self.trusted.lock().unwrap().get(&key).is_some_and(|t| t.elapsed() < TRUSTED_FOR);
        let mut m = self.open.lock().unwrap();
        let n = m.entry(key).or_default();
        if *n >= self.most && !trusted {
            return None;
        }
        *n += 1;
        Some(Slot(self.clone(), key))
    }

    fn trust(&self, ip: IpAddr) {
        let mut t = self.trusted.lock().unwrap();
        t.retain(|_, at| at.elapsed() < TRUSTED_FOR);
        t.insert(Key::ip(ip), Instant::now());
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self.0.open.lock().unwrap();
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// The limits' state in one server.
pub struct Limits {
    pub settings: Settings,
    devices: Buckets,
    /// Per-person umbrella bucket at ten times [`Settings::device`]'s rate (`docs/HUB.md` §13.25, §13.32).
    people: Buckets,
    addresses: Buckets,
    /// The signed-in people behind one address whom nobody else vouches for ([`vouched`]), together: one person's umbrella, so signing up again and again from one address gains nothing (BUG-1890).
    newcomers: Buckets,
    /// The signed-in people behind one address whom a project vouches for ([`vouched`]), together: one person's umbrella, separate from [`Self::newcomers`] so unvouched sign-ups from the same address cannot starve vouched teammates behind a NAT (BUG-1890), while mutually-vouching sign-ups from one address still stay within one person's umbrella rate (BUG-1892).
    vouched_addresses: Buckets,
    /// Session lookups per address (tokens this server does not know yet), at the device rate: a restarted server's people behind one address are looked up, made-up tokens are not looked up past it (BUG-1338).
    lookups: Buckets,
    /// Per-tenant rate umbrella (checked when a cached project's tenant has a configured `max_rate_per_second`, so one noisy tenant cannot exhaust shared capacity for neighbors).
    pub tenants: Buckets,
    pub bodies: body::Pools,
    pub answers: Arc<answers::Answers>,
    /// Each project's gate, and the server's.
    projects: Arc<gate::Map>,
    server: Arc<gate::Gate>,
    pub connections: Arc<Connections>,
    pub health: health::Health,
}

impl Limits {
    /// A project runs at most three quarters as many requests as the database
    /// pool has connections (minimum one request), the whole server twice as many.
    pub fn new(settings: Settings, db_connections: u32) -> Limits {
        let n = db_connections.max(1) as usize;
        let person_rate = Rate {
            per_second: settings.device.per_second.saturating_mul(10),
            per_hour: settings.device.per_hour.saturating_mul(10),
        };
        Limits {
            settings,
            devices: Buckets::new(settings.device),
            people: Buckets::new(person_rate),
            addresses: Buckets::new(settings.anonymous),
            newcomers: Buckets::new(person_rate),
            vouched_addresses: Buckets::new(person_rate),
            lookups: Buckets::new(settings.device),
            tenants: Buckets::new(Rate {
                per_second: settings.device.per_second.saturating_mul(100),
                per_hour: settings.device.per_hour.saturating_mul(100),
            }),
            bodies: body::Pools::new(settings.request_memory),
            answers: answers::Answers::new(settings.request_memory),
            projects: gate::Map::new((n - n.div_ceil(4)).max(1)),
            server: gate::Gate::new(n.saturating_mul(2)),
            connections: Connections::new(settings.max_connections),
            health: health::Health::default(),
        }
    }

    /// Whether the server sheds: requests are waiting for a place in it.
    pub fn overloaded(&self) -> bool {
        self.server.load().1 > 0
    }

    /// What derive work waits for (the second to be shed, design §4.11): while the server is overloaded, at most [`DERIVE_PAUSE`] a run, so derivation always progresses and only lags.
    pub async fn derive_turn(&self) {
        let until = tokio::time::Instant::now() + DERIVE_PAUSE;
        while self.overloaded() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Requests running and waiting in the server's gate, and in a project's (for tests).
    pub fn load(&self, project: Option<&str>) -> (usize, usize) {
        match project {
            Some(p) => self.projects.load(&gate::Key::Project(p.to_string())),
            None => self.server.load(),
        }
    }

    /// Wait for a place in the server's gate (for tests).
    pub async fn server_place(&self, class: gate::Class, deadline: tokio::time::Instant) -> Option<gate::Place> {
        self.server.place(class, deadline).await
    }
}

/// One count per background service. Register before spawning so a clean
/// stop also waits for work that the runtime has not polled yet.
#[derive(Default)]
pub(crate) struct BackgroundTasks {
    active: AtomicUsize,
    idle: tokio::sync::Notify,
}

pub(crate) struct TaskGuard(Arc<BackgroundTasks>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl BackgroundTasks {
    pub(crate) fn start(self: &Arc<Self>) -> TaskGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        TaskGuard(self.clone())
    }

    pub(crate) async fn wait(&self, service: &str) {
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let notified = self.idle.notified();
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            if tokio::time::timeout_at(until, notified).await.is_err() {
                let left = self.active.load(Ordering::SeqCst);
                if left > 0 {
                    eprintln!("veil-server: {left} {service} still at work at the stop");
                }
                return;
            }
        }
    }
}

/// The longest one derive run waits for the server to stop shedding.
pub const DERIVE_PAUSE: Duration = Duration::from_secs(10);

type Places = Arc<Mutex<Option<(gate::Place, gate::Place)>>>;

/// Every task-local value a request carries: kept in one struct so [`in_request`] clones all of them together and a newly added field cannot be missed across `tokio::spawn` (BUG-1668, BUG-1863).
#[derive(Clone, Default)]
pub(crate) struct RequestLocals {
    /// Set when a [`crate::db::transaction`] of the current request attempt committed (or tried to): from then on [`crate::db::retry_requests`] does not run the request again.
    pub committed: Option<Arc<AtomicBool>>,
    /// The landing queue bounds (`(max_session_outstanding, max_person_outstanding)`) of the server handling the current request.
    pub bounds: Option<(usize, usize)>,
    /// The bulkhead places held by the request being served: dropped when the route answers, or sooner ([`leave_gates`]) before a wait for something other than the request's own work (BUG-1635).
    pub places: Places,
    /// Cache hits and misses of the request being served.
    pub layers: Option<Arc<health::LayerCounts>>,
    /// Whether storage writes made here count in [`crate::store::Objects::own_writes`].
    pub own_writes: bool,
    /// Whether the request is a browser's or web session's, and its session (`web::session`): set by the web layer, shared by every clone, so a task spawned with the request's locals ([`in_request`]) answers as the request does (BUG-1926). `None` outside a request.
    pub web: Option<Arc<Mutex<crate::web::WebCtx>>>,
}

tokio::task_local! {
    pub(crate) static REQUEST: RequestLocals;
}

pub(crate) fn current_request() -> RequestLocals {
    REQUEST.try_with(Clone::clone).unwrap_or_default()
}

pub(crate) fn with_committed<F: std::future::Future>(
    committed: Arc<AtomicBool>,
    f: F,
) -> impl std::future::Future<Output = F::Output> {
    let mut ctx = current_request();
    ctx.committed = Some(committed);
    REQUEST.scope(ctx, f)
}

/// Run `f` as the web layer's request: with its web context among the request's locals.
pub(crate) fn with_web<F: std::future::Future>(web: crate::web::WebCtx, f: F) -> impl std::future::Future<Output = F::Output> {
    let mut ctx = current_request();
    ctx.web = Some(Arc::new(Mutex::new(web)));
    REQUEST.scope(ctx, f)
}

/// The web context of the request being served; `None` outside a request.
pub(crate) fn web_ctx() -> Option<Arc<Mutex<crate::web::WebCtx>>> {
    REQUEST.try_with(|r| r.web.clone()).ok().flatten()
}

pub(crate) fn mark_committed() {
    let _ = REQUEST.try_with(|r| {
        if let Some(c) = &r.committed {
            c.store(true, Ordering::Release);
        }
    });
}

pub(crate) fn with_own_writes<F: std::future::Future>(
    own_writes: bool,
    f: F,
) -> impl std::future::Future<Output = F::Output> {
    let mut ctx = current_request();
    ctx.own_writes = own_writes;
    REQUEST.scope(ctx, f)
}

pub(crate) fn is_own_write() -> bool {
    REQUEST.try_with(|r| r.own_writes).unwrap_or(false)
}

pub(crate) fn request_bounds() -> Option<(usize, usize)> {
    REQUEST.try_with(|r| r.bounds).ok().flatten()
}

/// Give back the bulkhead places of the request being served before it waits for something other than its own work (a landing's outcome, a ticket, BUG-1635; nothing outside a request).
pub fn leave_gates() {
    let _ = REQUEST.try_with(|r| {
        r.places.lock().unwrap().take();
    });
}

/// Carry every request task-local (`RequestLocals`) into a spawned task that finishes the request's own work (`sync::push_with`, BUG-1668, BUG-1863).
pub fn in_request<F: std::future::Future>(hub: &crate::Hub, f: F) -> impl std::future::Future<Output = F::Output> {
    let mut ctx = current_request();
    if ctx.bounds.is_none() {
        ctx.bounds = Some(landing::settings_bounds(&hub.limits.settings));
    }
    REQUEST.scope(ctx, f)
}

fn decoded(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn route(method: &Method, path: &str) -> (Option<String>, Class, bool) {
    let mut seg = path.split('/').skip(1);
    let first = seg.next();
    if first == Some("p") {
        let project = seg.next().and_then(decoded).filter(|p| crate::perm::valid_project_name(p));
        let rest = seg.collect::<Vec<_>>();
        let class = match (method, project.is_some(), rest.as_slice()) {
            (&Method::GET | &Method::HEAD, true, ["search"]) => Class::Search,
            (&Method::GET | &Method::HEAD, _, _) => Class::Read,
            _ => Class::Write,
        };
        return (project, class, false);
    }
    let (v1, kind, name) = (first, seg.next(), seg.next().and_then(decoded));
    let batch = v1 == Some("v1") && kind == Some("objects") && name.as_deref().is_some_and(|n| n.ends_with(":batch"));
    let project = match (v1, kind, name) {
        (Some("v1"), Some("projects"), Some(p)) => Some(p),
        (Some("v1"), Some("objects"), Some(p)) => Some(p.strip_suffix(":batch").map(str::to_string).unwrap_or(p)),
        _ => None,
    }
    .filter(|p| crate::perm::valid_project_name(p));
    let rest = seg.collect::<Vec<_>>();
    let class = match (method, project.is_some(), rest.as_slice()) {
        (_, true, ["q", "search" | "grep"]) => Class::Search,
        (&Method::GET | &Method::HEAD, _, _) => Class::Read,
        (_, true, ["history" | "fetch"] | ["q", ..]) => Class::Read,
        (_, true, []) if batch => Class::Read,
        _ => Class::Write,
    };
    (project, class, batch && rest.is_empty() && method == Method::POST)
}

/// An answer refusing a request: `status`, `code`, a message naming nothing but the caller's own wait, and when to come back. The connection is closed when the body was not read.
pub(crate) fn refuse(status: StatusCode, code: &str, message: &str, retry: Option<Duration>, close: bool) -> Response {
    let mut v = serde_json::json!({ "code": code, "message": message });
    if let Some(r) = retry {
        v["retry_after_ms"] = (r.as_millis().max(1) as u64).into();
    }
    let mut resp = (status, axum::Json(v)).into_response();
    if let Some(r) = retry {
        let secs = r.as_secs() + u64::from(r.subsec_nanos() > 0);
        resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
    }
    if close {
        resp.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

fn rate_limited(wait: Duration) -> Response {
    refuse(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many requests from this device or address; try again later", Some(wait), false)
}

/// A wait of about a second, jittered, for a request shed under load.
pub(crate) fn shed_wait() -> Duration {
    let j = u64::from(u16::from_le_bytes(veil_core::crypto::random_bytes::<2>())) % 1000;
    Duration::from_millis(500 + j)
}

fn busy(close: bool) -> Response {
    refuse(StatusCode::SERVICE_UNAVAILABLE, "busy", "the server is busy; try again", Some(shed_wait()), close)
}

#[derive(Default)]
struct Who {
    /// No token was taken yet. Resolve a body-only batch grant after reading it.
    deferred: bool,
    /// The device or agent session, if any (else the address counts).
    device: Option<Key>,
    /// The person behind `device` (from a session or a verified read grant).
    person_id: Option<i64>,
    /// The person and the person's access epoch, for a session.
    person: Option<(crate::auth::Person, i64)>,
    /// The project a verified read grant is for.
    grant: Option<String>,
}

impl Who {
    fn budget_key(&self, address: Key) -> Key {
        self.person_id.map(Key::Person).or(self.device).unwrap_or(address)
    }
}

fn grant(hub: &HubState, token: &str) -> Option<(Option<Key>, String)> {
    let g = veil_core::hub::grant::Grant::verify(token, hub.grants.key_hex())?;
    if g.body.expires <= veil_core::now_millis() {
        return None;
    }
    Some((g.body.device.as_deref().and_then(Key::device), g.body.project))
}

async fn device_person(hub: &HubState, device: Option<Key>) -> Option<i64> {
    let Some(Key::Device(k)) = device else { return None };
    if let Some(pid) = hub.caches.device_person(&k) {
        return Some(pid);
    }
    let hex_key = hex::encode(k);
    let pid: Option<i64> = sqlx::query_scalar("SELECT person_id FROM devices WHERE signing_key = $1 AND NOT pending")
        .bind(&hex_key)
        .fetch_optional(&hub.db)
        .await
        .ok()
        .flatten();
    if let Some(pid) = pid {
        hub.caches.put_device_person(k, pid);
    }
    pid
}

fn charge(limits: &Limits, address: Key, device: Option<Key>, person: Option<i64>) -> Result<(), Duration> {
    let Some(device) = device else { return limits.addresses.take(address) };
    limits.devices.take(device)?;
    if let Some(pid) = person {
        limits.people.take(Key::Person(pid))?;
    }
    Ok(())
}

async fn who(hub: &HubState, parts: &mut axum::http::request::Parts, address: Key, deferred: bool, free: bool) -> Result<Who, Duration> {
    let limits = &hub.limits;
    let charge = |device, person| if free { Ok(()) } else { charge(limits, address, device, person) };
    let bearer_or_cookie = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|a| a.to_str().ok())
        .and_then(|a| a.strip_prefix("Bearer "))
        .or_else(|| crate::auth::cookie_token(&parts.headers));
    if let Some(token) = bearer_or_cookie {
        let now = veil_core::now_millis();
        if let Some(e) = hub.caches.session(&crate::auth::session_hash(token)).filter(|e| e.expires_at > now) {
            if let Some(d) = Key::of_person(&e.person) {
                charge(Some(d), Some(e.person.id))?;
                return Ok(Who {
                    deferred: false,
                    device: Some(d),
                    person_id: Some(e.person.id),
                    person: Some((e.person.clone(), e.epoch)),
                    grant: None,
                });
            }
        }
        limits.lookups.take(address)?;
        let found = crate::auth::authenticate_parts(parts, hub, false).await.ok();
        let person = found.and_then(|c| c.person.map(|p| (p, c.epochs.person)));
        let device = person.as_ref().and_then(|(p, _)| Key::of_person(p));
        let person = person.filter(|_| device.is_some());
        let pid = person.as_ref().map(|(p, _)| p.id);
        // A stale bearer spent a lookup token. A batch may still present a
        // device grant in the body, so defer the request token in that case.
        if device.is_none() && deferred {
            return Ok(Who { deferred: true, ..Who::default() });
        }
        charge(device, pid)?;
        return Ok(Who { deferred: false, device, person_id: pid, person, grant: None });
    }
    if let Some(g) = parts.headers.get("veil-grant").and_then(|g| g.to_str().ok()) {
        if let Some((device, project)) = grant(hub, g) {
            let pid = device_person(hub, device).await;
            charge(device, pid)?;
            return Ok(Who { deferred: false, device, person_id: pid, person: None, grant: Some(project) });
        }
    }
    if deferred {
        return Ok(Who { deferred: true, ..Who::default() });
    }
    charge(None, None)?;
    Ok(Who::default())
}

fn vouched(hub: &HubState, name: Option<&str>, who: &Who) -> bool {
    let Some(id) = who.person_id else { return false };
    if hub.caches.vouched(id) {
        return true;
    }
    let (Some(entry), Some((person, epoch))) = (name.and_then(|n| hub.caches.project(n)), &who.person) else { return false };
    let project = &entry.project;
    let member = hub.caches.viewer(project.id, person).is_some_and(|v| {
        !v.barred
            && v.project_epoch == entry.epoch
            && v.person_epoch == *epoch
            && !v.viewer.admin
            && (!v.viewer.groups.is_empty() || project.bindings.values().any(|b| *b == crate::perm::Binding::Person(id)))
    });
    if member {
        hub.caches.put_vouched(id);
    }
    member
}

fn newcomer(hub: &HubState, name: Option<&str>, who: &Who, address: Key) -> Result<(), Duration> {
    match who.person_id {
        Some(_) if vouched(hub, name, who) => hub.limits.vouched_addresses.take(address),
        Some(_) => hub.limits.newcomers.take(address),
        None => Ok(()),
    }
}

fn sees(hub: &HubState, name: &str, who: &Who) -> bool {
    if who.grant.as_deref() == Some(name) {
        return true;
    }
    let Some(entry) = hub.caches.project(name) else { return false };
    let project = &entry.project;
    match &who.person {
        Some((person, epoch)) => hub.caches.viewer(project.id, person).is_some_and(|v| {
            !v.barred
                && v.project_epoch == entry.epoch
                && v.person_epoch == *epoch
                && (project.view(&v.viewer).sees_anything() || project.participant(&v.viewer))
        }),
        None => who.device.is_none() && project.view(&crate::perm::Viewer::default()).sees_anything(),
    }
}

/// The middleware (see the module's documentation).
pub async fn admit(State(hub): State<HubState>, req: Request, next: Next) -> Response {
    let limits = &hub.limits;
    let peer = req.extensions().get::<Peer>().map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |p| p.0);
    let (mut parts, body) = req.into_parts();
    let (name, class, batch) = route(&parts.method, parts.uri.path());
    let project = |hub: &HubState| name.as_deref().and_then(|n| hub.caches.project(n)).map(|e| e.project.id);
    let record = |hub: &HubState, c: health::Counts| {
        if let Some(p) = project(hub) {
            hub.limits.health.record(p, &c);
        }
    };
    let counted = |status: StatusCode| health::Counts {
        requests: 1,
        rate_limited: u64::from(status == StatusCode::TOO_MANY_REQUESTS),
        busy: u64::from(status == StatusCode::SERVICE_UNAVAILABLE),
        timeouts: u64::from(status == StatusCode::REQUEST_TIMEOUT),
        ..Default::default()
    };
    let finish = |hub: &HubState, resp: Response| {
        record(hub, counted(resp.status()));
        resp
    };

    let from_cache = parts.headers.get(crate::cache::feed::TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(|t| blake3::hash(t.trim().as_bytes()))
        == Some(hub.cache_token);
    let client = match from_cache {
        true => {
            limits.connections.trust(peer);
            parts.headers.get(CLIENT_ADDRESS).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(peer)
        }
        false => peer,
    };
    let address = Key::ip(client);
    if let Key::Ip(a) = address {
        parts.extensions.insert(Address(a));
    }
    let feed = from_cache && parts.uri.path() == "/v1/cache/epochs";
    let mut who = match who(&hub, &mut parts, address, batch, feed).await {
        Ok(w) => w,
        Err(wait) => return finish(&hub, rate_limited(wait)),
    };
    if let Err(wait) = newcomer(&hub, name.as_deref(), &who, address) {
        return finish(&hub, rate_limited(wait));
    }

    let declared = hyper::body::Body::size_hint(&body).exact();
    let limit = crate::db::body_limit(parts.uri.path()) as u64;
    let body_key = who.budget_key(address);
    let mut body = body;
    let (bytes, _share) = match limits.bodies.read(body_key, who.device.is_some(), &mut body, declared, limit).await {
        Ok(b) => b,
        Err(r) => {
            if matches!(r, body::Refused::TooLarge | body::Refused::Busy) {
                body::drain(&mut body, limit).await;
            }
            let resp = match r {
                body::Refused::TooLarge => refuse(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "request body too large", None, true),
                body::Refused::Late => refuse(StatusCode::REQUEST_TIMEOUT, "timeout", "the request's body did not arrive in time", None, true),
                body::Refused::Unreadable => refuse(StatusCode::BAD_REQUEST, "bad_request", "the request's body could not be read", None, true),
                body::Refused::Busy => busy(true),
            };
            return finish(&hub, resp);
        }
    };
    if who.deferred && !feed {
        #[derive(serde::Deserialize)]
        struct Batch {
            grant: String,
        }
        let found = serde_json::from_slice::<Batch>(&bytes).ok().and_then(|b| grant(&hub, &b.grant));
        let pid = match &found {
            Some((device, _)) => device_person(&hub, *device).await,
            None => None,
        };
        let taken = charge(limits, address, found.as_ref().and_then(|(device, _)| *device), pid);
        if let Err(wait) = taken {
            return finish(&hub, rate_limited(wait));
        }
        if let Some((device, project)) = found {
            who.device = device;
            who.person_id = pid;
            who.grant = Some(project);
        }
        if let Err(wait) = newcomer(&hub, name.as_deref(), &who, address) {
            return finish(&hub, rate_limited(wait));
        }
    }

    let deadline = tokio::time::Instant::now() + class.wait();
    let gate_key = match &name {
        Some(n) if sees(&hub, n, &who) => {
            if let Some(entry) = hub.caches.project(n) {
                let rps = match hub.caches.tenant_rate_state(entry.tenant_id) {
                    crate::caches::TenantRateLookup::Fresh(r) => r,
                    crate::caches::TenantRateLookup::Stale(r) => {
                        hub.caches.spawn_tenant_quota_refresh(&hub, entry.tenant_id);
                        r
                    }
                    crate::caches::TenantRateLookup::Missing => {
                        hub.caches.spawn_tenant_quota_refresh(&hub, entry.tenant_id);
                        None
                    }
                };
                if let Some(rps) = rps {
                    let rps = rps.max(1) as u32;
                    let rate = Rate { per_second: rps, per_hour: rps.saturating_mul(3600) };
                    if let Err(wait) = limits.tenants.take_with_rate(Key::Tenant(entry.tenant_id), rate) {
                        return finish(&hub, rate_limited(wait));
                    }
                }
            }
            gate::Key::Project(n.clone())
        }
        Some(_) => gate::Key::Uncached,
        None => gate::Key::Server,
    };
    let Some(project_place) = limits.projects.place(gate_key, class, deadline).await else {
        return finish(&hub, busy(false));
    };
    let Some(server_place) = limits.server.place(class, deadline).await else {
        return finish(&hub, busy(false));
    };

    let answer_key = who.budget_key(address);
    let mut req = Request::from_parts(parts, Body::from(bytes));
    req.extensions_mut().insert(answers::For(answer_key));
    let bounds = landing::settings_bounds(&limits.settings);
    let mut ctx = current_request();
    ctx.bounds = Some(bounds);
    ctx.places = Arc::new(Mutex::new(Some((project_place, server_place))));
    let layer_counts = Arc::new(health::LayerCounts::default());
    ctx.layers = Some(layer_counts.clone());
    let resp = REQUEST.scope(ctx, next.run(req)).await;
    let layers = layer_counts.snapshot();
    let resp = match limits.answers.budget(answer_key, resp, class != Class::Write).await {
        Some(r) => r,
        None => busy(false),
    };
    let mut c = counted(resp.status());
    c.add(&layers);
    record(&hub, c);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bug_1926_the_web_context_is_carried_with_the_requests_locals_and_closed_without_one() {
        use crate::web::{current_csrf, current_is_web, current_may_be_web, record_session, WebCtx};
        assert!(!current_is_web(), "no context is not a web request that may do web-only things");
        assert!(current_may_be_web(), "no context is never taken for a device's request");
        assert_eq!(current_csrf(), None);
        with_web(WebCtx::default(), async {
            assert!(!current_is_web());
            assert!(!current_may_be_web(), "a request known not to be a web request");
            let spawned = tokio::spawn(REQUEST.scope(current_request(), async {
                record_session("00".repeat(32), false, true);
                (current_is_web(), current_may_be_web())
            }));
            assert_eq!(spawned.await.unwrap(), (true, true), "a task spawned with the request's locals has its web context");
            assert!(current_is_web(), "what the spawned task recorded is the request's");
            assert!(current_csrf().is_some());
            let bare = tokio::spawn(async { (current_is_web(), current_may_be_web()) });
            assert_eq!(bare.await.unwrap(), (false, true));
        })
        .await;
        with_web(WebCtx { is_web: true, is_web_session: false, ..WebCtx::default() }, async {
            with_committed(Arc::new(AtomicBool::new(false)), async {
                assert!(!current_is_web(), "unauthenticated browser headers must not grant web-session privileges");
                assert!(current_may_be_web());
            })
            .await;
        })
        .await;
        with_web(WebCtx { is_web: true, is_web_session: true, ..WebCtx::default() }, async {
            with_committed(Arc::new(AtomicBool::new(false)), async { assert!(current_is_web()) }).await;
        })
        .await;
    }

    #[test]
    fn routes_are_classed_for_shedding() {
        let g = Method::GET;
        let p = Method::POST;
        let r = route;
        let a = Some("a".to_string());
        assert_eq!(r(&g, "/v1/projects/a/q/search"), (a.clone(), Class::Search, false));
        assert_eq!(r(&g, "/v1/projects/a/q/grep"), (a.clone(), Class::Search, false));
        assert_eq!(r(&g, "/v1/projects/a/q/log"), (a.clone(), Class::Read, false));
        assert_eq!(r(&p, "/v1/projects/a/q/ancestry"), (a.clone(), Class::Read, false));
        assert_eq!(r(&g, "/v1/projects/a/tips"), (a.clone(), Class::Read, false));
        assert_eq!(r(&p, "/v1/projects/a/history"), (a.clone(), Class::Read, false));
        assert_eq!(r(&p, "/v1/projects/a/fetch"), (a.clone(), Class::Read, false));
        assert_eq!(r(&p, "/v1/objects/a:batch"), (a.clone(), Class::Read, true));
        assert_eq!(r(&g, "/v1/objects/a/00ff"), (a.clone(), Class::Read, false));
        assert_eq!(r(&p, "/v1/projects/a/push"), (a.clone(), Class::Write, false));
        assert_eq!(r(&p, "/v1/projects/a/changes"), (a.clone(), Class::Write, false));
        assert_eq!(r(&p, "/v1/projects/a/objects"), (a.clone(), Class::Write, false));
        assert_eq!(r(&p, "/v1/projects/a"), (a.clone(), Class::Write, false));
        assert_eq!(r(&p, "/v1/auth/login"), (None, Class::Write, false));
        assert_eq!(r(&g, "/v1/epochs"), (None, Class::Read, false));
        assert_eq!(r(&g, "/p/a/search"), (a.clone(), Class::Search, false));
        assert_eq!(r(&g, "/p/a/tree"), (a.clone(), Class::Read, false));
        for path in ["/v1/projects/a/tips", "/v1/objects/a/00ff", "/p/a/search", "/p/a/tree"] {
            assert_eq!(r(&Method::HEAD, path), r(&g, path));
        }
        assert_eq!(r(&p, "/v1/objects/a%3Abatch"), r(&p, "/v1/objects/a:batch"));
        assert_eq!(r(&p, "/p/a/prs"), (a, Class::Write, false));
    }

    #[test]
    fn project_names_are_keyed_as_the_route_decodes_them() {
        let g = Method::GET;
        for path in [
            "/v1/projects/lim1/groups",
            "/v1/projects/%6Cim1/groups",
            "/v1/projects/%6c%69%6D1/groups",
            "/p/lim1/tree",
            "/p/%6Cim1/tree",
        ] {
            assert_eq!(route(&g, path).0.as_deref(), Some("lim1"), "{path}");
        }
        assert_eq!(route(&Method::POST, "/v1/objects/%6Cim1%3Abatch").0.as_deref(), Some("lim1"));
        assert_eq!(route(&Method::POST, "/v1/objects/%6Cim1%3Abatch").1, Class::Read);
        for bad in ["/v1/projects/%zz/tips", "/v1/projects/%ff/tips", "/v1/projects/A%20B/tips", "/v1/projects/%/tips", "/p/%zz/tree"] {
            assert_eq!(route(&g, bad).0, None, "{bad}");
        }
    }

    #[test]
    fn the_connection_share_groups_addresses_as_the_rates_do() {
        let c = Connections::new(16);
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        let near: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        let other: IpAddr = "2001:db8:0:100::1".parse().unwrap();
        let held = [c.open(a).unwrap(), c.open(a).unwrap()];
        assert!(c.open(b).is_none(), "the same /64");
        assert!(c.open(near).is_none(), "another /64 of the same /56");
        assert!(c.open(other).is_some(), "another /56");
        c.trust(b);
        assert!(c.open(a).is_some(), "a cache's /56 has no share");
        drop(held);
    }

    #[test]
    fn bug_1891_one_delegated_ipv6_prefix_opens_every_connection() {
        let c = Connections::new(16);
        let held: Vec<Option<Slot>> = (0..8u16)
            .flat_map(|n| {
                let ip: IpAddr = format!("2001:db8:0:{n:x}::1").parse().unwrap();
                [c.open(ip), c.open(ip)]
            })
            .collect();
        assert!(held[0].is_some() && held[1].is_some(), "the first /64 opens its share");
        let open = held.iter().flatten().count();
        assert_eq!(open, 2, "the /56 has one address's share (an eighth of 16)");
        let other: IpAddr = "2001:db8:0:100::1".parse().unwrap();
        assert!(c.open(other).is_some(), "another /56 still connects");
    }

    #[tokio::test(start_paused = true)]
    async fn small_pools_leave_room_for_another_project_when_possible() {
        for (size, cap) in [(1, 1), (2, 1), (3, 2), (4, 3), (5, 3)] {
            let l = Limits::new(Settings::default(), size);
            let now = tokio::time::Instant::now();
            let mut held = Vec::new();
            for _ in 0..cap {
                held.push(l.projects.place(gate::Key::Uncached, Class::Read, now).await.unwrap());
            }
            assert!(l.projects.place(gate::Key::Uncached, Class::Read, now).await.is_none());
            assert!(l.projects.place(gate::Key::Server, Class::Read, now).await.is_some());
        }
    }

    #[tokio::test]
    async fn refusals_say_when_to_come_back_and_nothing_else() {
        let r = rate_limited(Duration::from_millis(1500));
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "2");
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["code"], "rate_limited");
        assert_eq!(v["retry_after_ms"], 1500);
        assert_eq!(v.as_object().unwrap().len(), 3, "{v}");
    }

    #[tokio::test(start_paused = true)]
    async fn derive_work_waits_while_the_server_sheds_but_not_for_ever() {
        let l = Arc::new(Limits::new(Settings::default(), 2));
        let t = tokio::time::Instant::now();
        l.derive_turn().await;
        assert!(t.elapsed() < Duration::from_millis(1), "nothing to wait for");
        let far = tokio::time::Instant::now() + Duration::from_secs(600);
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(l.server.place(Class::Read, far).await.unwrap());
        }
        let l2 = l.clone();
        let waiting = tokio::spawn(async move { l2.server.place(Class::Write, far).await.is_some() });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(l.overloaded());
        let t = tokio::time::Instant::now();
        l.derive_turn().await;
        let waited = t.elapsed();
        assert!(waited >= DERIVE_PAUSE && waited < DERIVE_PAUSE + Duration::from_millis(100), "{waited:?}");
        drop(places);
        assert!(waiting.await.unwrap());
        assert!(!l.overloaded());
    }
}
