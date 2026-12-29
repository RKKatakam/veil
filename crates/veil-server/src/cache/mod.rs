//! Regional object cache for `veil-server cache --upstream URL`.

pub(crate) mod deadline;
pub mod disk;
pub mod epochs;
pub mod feed;
mod relay;

use std::{
    cell::Cell,
    collections::HashSet,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::Context;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use veil_core::{
    cache::LruCache,
    hub::{
        grant::{request_signed, BatchRequest, ChainSource, ChainWant, Chains, Grant, MAX_CHAIN},
        wire::{put_frame, MAX_WANTS},
    },
    object::{Object, Tree},
    ObjectId,
};

use crate::{
    error::Error,
    grant::{grant_invalid, header, not_reached, parse_chain, parse_range, parse_signature},
    limits::body::next_chunk,
    sync::FrameStream as Chunks,
    tls::TlsSource,
};

/// Largest object the store keeps; larger ones pass through.
pub const MAX_OBJECT: u64 = 16 << 20;
const SLICE: usize = 64 << 10;
const HTTP_BUFFER: usize = 80 << 10;
const _: () = assert!(MAX_CHAIN * 65 + (8 << 10) <= HTTP_BUFFER);
const POLL_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_FLIGHTS: usize = 1 << 16;
const FLIGHT_WAIT: Duration = Duration::from_secs(2);
const MAX_MARKS: usize = 256;
const MARK_GRACE: Duration = Duration::from_millis(100);
const WRITE_DEADLINE: Duration = Duration::from_secs(30);
const MIN_RATE: u64 = 16 << 10;
const BODY_GRACE: Duration = Duration::from_secs(20);
const LOCAL_BODY: usize = 4 << 20;
const REQUEST_FACTOR: u64 = 3;

pub struct Config {
    pub listen: SocketAddr,
    /// The Veil server: `https://host:port`.
    pub upstream: String,
    /// Its certificate (PEM), for a self-signed one.
    pub upstream_ca: Option<String>,
    /// The caches' token (the server's `<data>/hub-cache-token`).
    pub token: String,
    /// The cache's directory: its store, and its self-signed certificate.
    pub dir: PathBuf,
    pub tls: TlsSource,
    /// Most bytes of objects on disk.
    pub size: u64,
    /// About the most memory it holds beyond its fixed costs.
    pub memory: u64,
    /// Most connections open at once; the next waits until one closes. Each may hold its TLS and HTTP buffers outside `memory` (about 368 KiB).
    pub max_connections: usize,
}

/// What the cache did, for its operator and the benchmarks.
#[derive(Default)]
pub struct Stats {
    pub requests: AtomicU64,
    /// Objects served from the store.
    pub local: AtomicU64,
    /// Objects the server sent through the cache.
    pub upstream: AtomicU64,
    /// Requests answered without the server: refused (an invalid grant or signature, a chain the root does not reach).
    pub refused: AtomicU64,
    /// Requests passed to the server.
    pub forwarded: AtomicU64,
    /// … of which because the grant's epochs were not confirmed current.
    pub unconfirmed: AtomicU64,
    /// Requests that waited for objects another request was fetching.
    pub joined: AtomicU64,
    /// Requests the server could not be reached for.
    pub unavailable: AtomicU64,
    pub polls: AtomicU64,
    pub poll_errors: AtomicU64,
}

pub struct Cache {
    up: reqwest::Client,
    base: String,
    token: String,
    pub store: disk::Store,
    /// Decoded trees, by the store's key.
    trees: LruCache<Arc<Tree>>,
    pub epochs: epochs::Tracker,
    /// KiB of answers being read or sent, across every request: held by each chunk until its connection takes it (BUG-1181). **No answer waits for it while holding any of it** (BUG-1185): see [`Out::reserve`].
    budget: Arc<tokio::sync::Semaphore>,
    budget_kib: u32,
    /// KiB of batch requests being read and answered (their bodies, parsed requests and plans), taken in one step before a body is read, and held until its answer ends (BUG-1184). Always taken before any of [`Cache::budget`], never while holding it, so waits for the two never form a cycle.
    requests: Arc<tokio::sync::Semaphore>,
    requests_kib: u32,
    /// Objects a request is fetching from the server, by the store's key: a later request for one waits for it (closed when it is done) instead of asking again.
    flights: std::sync::Mutex<std::collections::HashMap<[u8; 32], Arc<tokio::sync::Semaphore>>>,
    pub stats: Stats,
}

struct Flight {
    cache: Arc<Cache>,
    keys: Vec<[u8; 32]>,
}

impl Flight {
    fn done(&mut self, key: &[u8; 32]) {
        if let Some(i) = self.keys.iter().position(|k| k == key) {
            self.keys.swap_remove(i);
            if let Some(s) = self.cache.flights.lock().unwrap().remove(key) {
                s.close();
            }
        }
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut f = self.cache.flights.lock().unwrap();
        for k in &self.keys {
            if let Some(s) = f.remove(k) {
                s.close();
            }
        }
    }
}

pub struct Running {
    pub addr: SocketAddr,
    /// The cache's certificate (PEM).
    pub cert_pem: String,
    pub cache: Arc<Cache>,
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    pub async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

/// Start the cache: open its store, start polling the server's feed, and serve.
pub async fn start(c: Config) -> anyhow::Result<Running> {
    anyhow::ensure!(c.upstream.starts_with("https://"), "the upstream server must be an https:// URL (given: {})", c.upstream);
    std::fs::create_dir_all(&c.dir)?;
    let (tls, cert_pem, _) = crate::tls::server_config(&c.tls, &c.dir)?;
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(256);
    if let Some(pem) = &c.upstream_ca {
        b = b.add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).context("the upstream certificate")?);
    }
    let quarter = (c.memory / 4).max(1 << 20);
    let store = disk::Store::open(&c.dir.join("store"), c.size, (quarter / disk::ENTRY_BYTES) as usize, MAX_OBJECT.min(quarter))
        .context("opening the cache's store")?;
    let requests = (c.memory / 8).max(REQUEST_FACTOR * LOCAL_BODY as u64);
    let requests_kib = (requests >> 10).min(u32::MAX as u64 >> 4) as u32;
    let budget_kib = ((c.memory / 2).saturating_sub(requests) >> 10).clamp(MAX_OBJECT >> 10, u32::MAX as u64 >> 4) as u32;
    let cache = Arc::new(Cache {
        up: b.build()?,
        base: c.upstream.trim_end_matches('/').to_string(),
        token: c.token.trim().to_string(),
        store,
        trees: LruCache::new(quarter as usize),
        epochs: epochs::Tracker::default(),
        budget: Arc::new(tokio::sync::Semaphore::new(budget_kib as usize)),
        budget_kib,
        requests: Arc::new(tokio::sync::Semaphore::new(requests_kib as usize)),
        requests_kib,
        flights: Default::default(),
        stats: Stats::default(),
    });
    let listener = tokio::net::TcpListener::bind(c.listen).await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let app = Router::new()
        .route("/v1/objects/{p}/{id}", get(get_object))
        .route("/v1/objects/{target}", post(batch))
        .with_state(cache.clone());
    tokio::spawn(poll(cache.clone(), rx.clone()));
    let pace = deadline::Pace { stall: WRITE_DEADLINE, grace: WRITE_DEADLINE, min_rate: MIN_RATE };
    let limits = crate::ConnectionLimits { pace, max_connections: c.max_connections, buffer: HTTP_BUFFER };
    let task = tokio::spawn(crate::serve(listener, tls, app, rx, limits, None));
    Ok(Running {
        addr,
        cert_pem,
        cache,
        shutdown: tx,
        task,
    })
}

async fn poll(cache: Arc<Cache>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut logged: Option<Instant> = None;
    loop {
        let started = Instant::now();
        let asked = cache.epochs.to_ask(started);
        match tokio::time::timeout(POLL_TIMEOUT, cache.feed(&asked)).await {
            Ok(Ok(answer)) => cache.epochs.apply(&asked, &answer),
            failed => {
                cache.stats.poll_errors.fetch_add(1, Relaxed);
                if logged.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    let why = match failed {
                        Ok(Err(e)) => format!("{e:#}"),
                        _ => "timed out".into(),
                    };
                    eprintln!("veil-server cache: the server's epoch feed: {why}; serving from the store stops 5 s after its last answer");
                    logged = Some(Instant::now());
                }
            }
        }
        cache.stats.polls.fetch_add(1, Relaxed);
        tokio::select! {
            _ = tokio::time::sleep_until((started + epochs::POLL).into()) => {}
            _ = cache.epochs.wake.notified() => tokio::time::sleep_until((started + Duration::from_millis(50)).into()).await,
            _ = stop.changed() => return,
        }
    }
}

impl Cache {
    async fn feed(&self, asked: &epochs::Asked) -> anyhow::Result<feed::FeedAnswer> {
        let mut all = feed::FeedAnswer::default();
        let keys: Vec<(bool, &String)> = asked.projects.iter().map(|p| (true, p)).chain(asked.devices.iter().map(|d| (false, d))).collect();
        let mut chunks: Vec<&[(bool, &String)]> = keys.chunks(feed::FEED_KEYS).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        for chunk in chunks {
            let req = feed::FeedRequest {
                projects: chunk.iter().filter(|k| k.0).map(|k| k.1.clone()).collect(),
                devices: chunk.iter().filter(|k| !k.0).map(|k| k.1.clone()).collect(),
            };
            let r = self
                .up
                .post(format!("{}/v1/cache/epochs", self.base))
                .header(feed::TOKEN_HEADER, &self.token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&req)?)
                .send()
                .await?;
            anyhow::ensure!(r.status().is_success(), "HTTP {}", r.status());
            let a: feed::FeedAnswer = serde_json::from_slice(&r.bytes().await?)?;
            all.grant_key = a.grant_key;
            all.projects.extend(a.projects);
            all.devices.extend(a.devices);
        }
        Ok(all)
    }
}

enum Decision {
    /// The grant, or the request's signature, does not hold: `grant_invalid`.
    Invalid,
    /// Only the server can say (the grant key or the epochs not confirmed).
    Forward,
    /// The answer's plan, in the request's order, each id once. A want in it is refused.
    Checked(Vec<(ObjectId, Plan)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// Its chain checked and the store holds it (its size).
    Local(u64),
    /// Its chain checked, the store does not hold it: the server sends it (the size its entry records).
    Fetch(u64),
    /// Only the server can say: a tree of its chain is not held.
    Unknown,
}

struct Local<'a> {
    cache: &'a Cache,
    project: &'a str,
    missed: Cell<bool>,
}

impl Local<'_> {
    fn raw(&self, id: &ObjectId) -> Option<Vec<u8>> {
        let raw = read_local(self.cache, self.project, id);
        if raw.is_none() {
            self.missed.set(true);
        }
        raw
    }
}

impl ChainSource for Local<'_> {
    fn tree(&self, id: &ObjectId) -> veil_core::Result<Option<Arc<Tree>>> {
        let k = ObjectId(disk::key(self.project, id));
        if let Some(t) = self.cache.trees.get(&k) {
            return Ok(Some(t));
        }
        let Some(raw) = self.raw(id) else { return Ok(None) };
        Ok(match Object::decode(&raw) {
            Ok(Object::Tree(t)) => {
                let t = Arc::new(t);
                self.cache.trees.insert(k, t.clone(), raw.len() * 2);
                Some(t)
            }
            _ => None,
        })
    }

    fn conflict_terms(&self, id: &ObjectId) -> veil_core::Result<Option<Vec<(ObjectId, u64)>>> {
        let Some(raw) = self.raw(id) else { return Ok(None) };
        Ok(match Object::decode(&raw) {
            Ok(Object::Conflict(c)) => Some(c.interleaved().flatten().map(|t| (t.id, t.size)).collect()),
            _ => None,
        })
    }
}

fn read_local(cache: &Cache, project: &str, id: &ObjectId) -> Option<Vec<u8>> {
    if let Some(b) = crate::sync::builtin(id) {
        return Some(b.to_vec());
    }
    cache.store.get(project, id)
}

async fn decide(
    cache: &Arc<Cache>,
    project: &str,
    token: &str,
    ts: i64,
    signature: Option<&str>,
    wants: Arc<Vec<ChainWant>>,
    skip: &HashSet<ObjectId>,
) -> Decision {
    let Some(key) = cache.epochs.grant_key() else { return Decision::Forward };
    let Some(g) = Grant::verify(token, &key) else { return Decision::Invalid };
    let now = veil_core::now_millis();
    let ids: Vec<ObjectId> = wants.iter().map(|w| w.id).collect();
    if !g.usable(project, now, g.body.epoch, g.body.person_epoch) || !request_signed(&g, ts, &ids, signature, now) {
        return Decision::Invalid;
    }
    if !cache.epochs.current(&g.body, Instant::now()) {
        cache.stats.unconfirmed.fetch_add(1, Relaxed);
        return Decision::Forward;
    }
    let (cache, project, root, skip) = (cache.clone(), project.to_string(), g.body.root, skip.clone());
    let checked = tokio::task::spawn_blocking(move || {
        let src = Local {
            cache: &cache,
            project: &project,
            missed: Cell::new(false),
        };
        let mut chains = Chains::new(&src, root);
        let (mut plan, mut local, mut up) = (Vec::new(), HashSet::new(), HashSet::new());
        for ChainWant { chain, id } in wants.iter() {
            if skip.contains(id) || local.contains(id) {
                continue;
            }
            if up.contains(id) {
                return Decision::Forward;
            }
            let p = match chains.check(chain, id) {
                Ok(Some(size)) => match crate::sync::builtin(id).map(|b| b.len() as u64).or_else(|| cache.store.has(&project, id)) {
                    Some(held) => Plan::Local(held),
                    None => Plan::Fetch(size),
                },
                Ok(None) if !src.missed.get() => continue,
                Ok(None) | Err(_) => Plan::Unknown,
            };
            match p {
                Plan::Local(_) => local.insert(*id),
                _ => up.insert(*id),
            };
            plan.push((*id, p));
        }
        Decision::Checked(plan)
    })
    .await;
    checked.unwrap_or(Decision::Forward)
}

async fn decide_joined(
    cache: &Arc<Cache>,
    project: &str,
    token: &str,
    ts: i64,
    signature: Option<&str>,
    wants: Arc<Vec<ChainWant>>,
    skip: &HashSet<ObjectId>,
) -> (Decision, Option<Flight>) {
    let d = decide(cache, project, token, ts, signature, wants.clone(), skip).await;
    let Decision::Checked(plan) = &d else { return (d, None) };
    let (mut mine, mut others) = (Vec::new(), Vec::new());
    {
        let mut f = cache.flights.lock().unwrap();
        let fetch = plan.iter().filter(|p| matches!(p.1, Plan::Fetch(size) if size <= cache.store.max_object));
        for (id, _) in fetch {
            let k = disk::key(project, id);
            match f.get(&k) {
                Some(s) => others.push(s.clone()),
                None if f.len() < MAX_FLIGHTS && mine.len() < MAX_MARKS => {
                    f.insert(k, Arc::new(tokio::sync::Semaphore::new(0)));
                    mine.push(k);
                }
                None => {}
            }
        }
    }
    let flight = (!mine.is_empty()).then(|| Flight { cache: cache.clone(), keys: mine });
    if others.is_empty() {
        return (d, flight);
    }
    cache.stats.joined.fetch_add(1, Relaxed);
    let _ = tokio::time::timeout(FLIGHT_WAIT, async {
        for s in others {
            let _ = s.acquire().await;
        }
    })
    .await;
    (decide(cache, project, token, ts, signature, wants, skip).await, flight)
}

type Item = std::io::Result<Bytes>;

fn body(rx: tokio::sync::mpsc::Receiver<Item>) -> axum::body::Body {
    axum::body::Body::new(Chunks(rx))
}

struct Held {
    bytes: Vec<u8>,
    _share: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn unavailable() -> Error {
    Error::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "the cache cannot reach the Veil server; try again")
}

fn broken(what: &str) -> std::io::Error {
    eprintln!("veil-server cache: an answer stopped: {what}");
    std::io::Error::other("the answer stopped")
}

enum Streamed {
    Sent,
    /// Gone before any of it went out (evicted, or not its checked size).
    Gone,
    /// Damaged (then removed) after some of it may have gone out: the answer must end unfinished.
    Damaged,
    /// The client went away.
    Stopped,
}

#[derive(Default)]
struct Hold {
    flight: Option<Flight>,
    keeping: Option<relay::Keeping>,
}

impl Hold {
    fn with(flight: Option<Flight>) -> Hold {
        Hold { flight, keeping: None }
    }

    fn let_go(&mut self) {
        self.flight = None;
        self.keeping = None;
    }

    fn done(&mut self, project: &str, id: &ObjectId) {
        if let Some(f) = &mut self.flight {
            f.done(&disk::key(project, id));
        }
    }
}

struct Out {
    cache: Arc<Cache>,
    tx: tokio::sync::mpsc::Sender<Item>,
    buf: Vec<u8>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Out {
    fn new(cache: Arc<Cache>) -> (Out, tokio::sync::mpsc::Receiver<Item>) {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        (Out { cache, tx, buf: Vec::new(), permit: None }, rx)
    }

    fn take(&mut self, p: tokio::sync::OwnedSemaphorePermit) {
        match &mut self.permit {
            Some(q) => q.merge(p),
            None => self.permit = Some(p),
        }
    }

    fn try_reserve(&mut self, size: u64) -> bool {
        match self.cache.budget.clone().try_acquire_many_owned(self.cache.kib(size)) {
            Ok(p) => {
                self.take(p);
                true
            }
            Err(_) => false,
        }
    }

    async fn reserve(&mut self, size: u64, hold: &mut Hold) -> bool {
        let n = self.cache.kib(size);
        match self.cache.budget.clone().try_acquire_many_owned(n) {
            Ok(p) => {
                self.take(p);
                return true;
            }
            Err(tokio::sync::TryAcquireError::Closed) => return false,
            Err(tokio::sync::TryAcquireError::NoPermits) => {}
        }
        hold.let_go();
        if !self.flush(hold).await {
            return false;
        }
        match self.cache.budget.clone().acquire_many_owned(n).await {
            Ok(p) => {
                self.take(p);
                true
            }
            Err(_) => false,
        }
    }

    async fn flush(&mut self, hold: &mut Hold) -> bool {
        let mut rest = std::mem::take(&mut self.buf);
        let mut share = self.permit.take();
        while !rest.is_empty() {
            let tail = if rest.len() > SLICE { rest.split_off(SLICE) } else { Vec::new() };
            let mine = match (&mut share, tail.is_empty()) {
                (Some(s), false) => s.split((self.cache.kib(rest.len() as u64) as usize).min(s.num_permits())),
                _ => share.take(),
            };
            let piece = Bytes::from_owner(Held { bytes: std::mem::replace(&mut rest, tail), _share: mine });
            match self.tx.try_send(Ok(piece)) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return false,
                Err(tokio::sync::mpsc::error::TrySendError::Full(item)) => match self.tx.send_timeout(item, MARK_GRACE).await {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::SendTimeoutError::Closed(_)) => return false,
                    Err(tokio::sync::mpsc::error::SendTimeoutError::Timeout(item)) => {
                        hold.let_go();
                        if self.tx.send(item).await.is_err() {
                            return false;
                        }
                    }
                },
            }
        }
        true
    }

    async fn flush_if_full(&mut self, hold: &mut Hold) -> bool {
        self.buf.len() < SLICE || self.flush(hold).await
    }

    async fn end_unfinished(&mut self, e: std::io::Error) {
        self.buf.clear();
        self.permit = None;
        let _ = self.tx.send(Err(e)).await;
    }
}

impl Cache {
    fn kib(&self, size: u64) -> u32 {
        (size.div_ceil(1024).max(1)).min(self.budget_kib as u64) as u32
    }

    fn request_kib(&self, len: u64) -> u32 {
        ((REQUEST_FACTOR * len).div_ceil(1024).max(1)).min(self.requests_kib as u64) as u32
    }

    async fn keep(self: &Arc<Self>, project: &str, kept: Vec<relay::Keeping>) {
        if kept.is_empty() {
            return;
        }
        let (c, p) = (self.clone(), project.to_string());
        let _ = tokio::task::spawn_blocking(move || {
            for k in kept {
                // Keep the buffer charged to the memory budget until its write finishes.
                c.store.put(&p, &k.id, &k.bytes);
            }
        })
        .await;
    }

    async fn keep_whole(self: &Arc<Self>, project: &str, kept: &mut Vec<relay::Keeping>, hold: &mut Hold) {
        if kept.is_empty() {
            return;
        }
        let all = std::mem::take(kept);
        let ids: Vec<ObjectId> = all.iter().map(|k| k.id).collect();
        self.keep(project, all).await;
        ids.iter().for_each(|id| hold.done(project, id));
    }

    async fn stream_local(self: &Arc<Self>, project: &str, id: ObjectId, size: u64, part: Option<(u64, u64)>, out: &mut Out, hold: &mut Hold) -> Streamed {
        let (c, q) = (self.clone(), project.to_string());
        let Ok(Some(mut reading)) = tokio::task::spawn_blocking(move || c.store.open_object(&q, &id)).await else { return Streamed::Gone };
        if reading.size != size {
            return Streamed::Gone;
        }
        if part.is_none() {
            out.buf.extend_from_slice(&id.0);
            out.buf.extend_from_slice(&(size as u32).to_be_bytes());
        }
        let (start, last) = part.unwrap_or((0, size - 1));
        let mut at = 0u64;
        while at < size {
            let n = (SLICE as u64).min(size - at);
            if !out.reserve(n, hold).await {
                return Streamed::Stopped;
            }
            let c = self.clone();
            let Ok((r, Ok(piece))) = tokio::task::spawn_blocking(move || {
                let piece = c.store.read_some(&mut reading, n as usize);
                (reading, piece)
            })
            .await
            else {
                return Streamed::Damaged;
            };
            reading = r;
            let (from, to) = (start.max(at), (last + 1).min(at + n));
            if from < to {
                out.buf.extend_from_slice(&piece[(from - at) as usize..(to - at) as usize]);
            }
            at += n;
            if !out.flush_if_full(hold).await {
                return Streamed::Stopped;
            }
        }
        Streamed::Sent
    }

    async fn locals(self: &Arc<Self>, project: &str, plan: &[(ObjectId, Plan)], out: &mut Out, hold: &mut Hold) -> bool {
        let wanted: Vec<(ObjectId, u64)> = plan.iter().filter_map(|(id, p)| match p {
            Plan::Local(size) => Some((*id, *size)),
            _ => None,
        }).collect();
        let mut rest = &wanted[..];
        while let Some(&(id, size)) = rest.first() {
            if size > SLICE as u64 {
                rest = &rest[1..];
                match self.stream_local(project, id, size, None, out, hold).await {
                    Streamed::Sent => {
                        self.stats.local.fetch_add(1, Relaxed);
                    }
                    Streamed::Gone => {}
                    Streamed::Stopped => return false,
                    Streamed::Damaged => {
                        out.end_unfinished(broken("an object in the store turned out damaged")).await;
                        return false;
                    }
                }
                continue;
            }
            let (mut n, mut bytes) = (0, 0u64);
            while n < rest.len() && rest[n].1 <= SLICE as u64 && (n == 0 || bytes + rest[n].1 <= SLICE as u64) {
                bytes += rest[n].1;
                n += 1;
            }
            let (group, next) = rest.split_at(n);
            rest = next;
            if !out.reserve(bytes, hold).await {
                return false;
            }
            let (c, q, ids) = (self.clone(), project.to_string(), group.iter().map(|g| g.0).collect::<Vec<_>>());
            let read = tokio::task::spawn_blocking(move || ids.iter().map(|id| (*id, read_local(&c, &q, id))).collect::<Vec<_>>()).await;
            for (id, raw) in read.unwrap_or_default() {
                if let Some(raw) = raw {
                    put_frame(&mut out.buf, &id, &raw);
                    self.stats.local.fetch_add(1, Relaxed);
                }
            }
            if !out.flush_if_full(hold).await {
                return false;
            }
        }
        true
    }

    async fn answer(self: &Arc<Self>, project: &str, plan: Vec<(ObjectId, Plan)>, resp: Option<reqwest::Response>, mut r: relay::Relay, mut out: Out, flight: Option<Flight>) {
        let at: std::collections::HashMap<ObjectId, usize> =
            plan.iter().enumerate().filter(|(_, p)| !matches!(p.1, Plan::Local(_))).map(|(i, p)| (p.0, i)).collect();
        let mut next = 0;
        let mut hold = Hold::with(flight);
        if let Some(mut resp) = resp {
            let mut kept = Vec::new();
            loop {
                let chunk = match resp.chunk().await {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(e) => return out.end_unfinished(broken(&format!("{e}"))).await,
                };
                if !out.reserve(chunk.len() as u64, &mut hold).await {
                    return;
                }
                let mut rest = &chunk[..];
                loop {
                    match r.feed(&mut rest, &mut out.buf, &mut hold.keeping, &mut kept) {
                        Ok(Some(f)) => {
                            self.stats.upstream.fetch_add(1, Relaxed);
                            self.keep_whole(project, &mut kept, &mut hold).await;
                            if let Some(&i) = at.get(&f.id).filter(|i| **i >= next) {
                                if !self.locals(project, &plan[next..i], &mut out, &mut hold).await {
                                    return;
                                }
                                next = i + 1;
                            }
                            if f.keeping {
                                match self.budget.clone().try_acquire_many_owned(self.kib(f.len as u64)) {
                                    Ok(p) => hold.keeping = Some(relay::Keeping { id: f.id, bytes: Vec::with_capacity(f.len), share: Some(p) }),
                                    Err(_) => hold.done(project, &f.id),
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(e) => return out.end_unfinished(broken(e)).await,
                    }
                }
                self.keep_whole(project, &mut kept, &mut hold).await;
                if !out.flush_if_full(&mut hold).await {
                    return;
                }
            }
        }
        hold.let_go();
        if !r.whole() {
            return out.end_unfinished(broken("the server's answer ended inside a frame")).await;
        }
        if self.locals(project, &plan[next..], &mut out, &mut hold).await {
            out.flush(&mut hold).await;
        }
    }

    fn as_cache(&self, client: Option<&str>) -> reqwest::header::HeaderMap {
        let mut h = reqwest::header::HeaderMap::new();
        if let Ok(v) = reqwest::header::HeaderValue::from_str(&self.token) {
            h.insert(feed::TOKEN_HEADER, v);
        }
        if let Some(v) = client.and_then(|c| reqwest::header::HeaderValue::from_str(c).ok()) {
            h.insert(crate::limits::CLIENT_ADDRESS, v);
        }
        h
    }

    async fn post_batch(&self, project: &str, req: &Forwarded<'_>, client: Option<&str>) -> Result<reqwest::Response, Error> {
        self.stats.forwarded.fetch_add(1, Relaxed);
        let body = serde_json::to_vec(req).map_err(|e| Error::Other(e.into()))?;
        self.up
            .post(format!("{}/v1/objects/{}:batch", self.base, project))
            .headers(self.as_cache(client))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| {
                self.stats.unavailable.fetch_add(1, Relaxed);
                unavailable()
            })
    }
}

fn head_of(resp: &reqwest::Response) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    for h in [header::CONTENT_TYPE, header::CONTENT_RANGE, header::RETRY_AFTER] {
        if let Some(v) = resp.headers().get(h.as_str()).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()) {
            headers.insert(h, v);
        }
    }
    (resp.status(), headers)
}

fn pass_on(cache: &Arc<Cache>, resp: reqwest::Response) -> Response {
    let (status, headers) = head_of(&resp);
    let (mut out, rx) = Out::new(cache.clone());
    tokio::spawn(async move {
        let mut resp = resp;
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    if !out.reserve(c.len() as u64, &mut Hold::default()).await {
                        return;
                    }
                    out.buf.extend_from_slice(&c);
                    if !out.flush(&mut Hold::default()).await {
                        return;
                    }
                }
                Ok(None) => return,
                Err(e) => return out.end_unfinished(broken(&format!("{e}"))).await,
            }
        }
    });
    (status, headers, body(rx)).into_response()
}

fn frames_response(rx: tokio::sync::mpsc::Receiver<Item>) -> Response {
    ([(header::CONTENT_TYPE, "application/octet-stream")], body(rx)).into_response()
}

#[derive(serde::Serialize)]
struct Forwarded<'a> {
    grant: &'a str,
    ts: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<&'a str>,
    wants: &'a [ChainWant],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skip: Vec<ObjectId>,
}

struct Arrival {
    start: Instant,
    got: u64,
}

impl Arrival {
    async fn next(&mut self, body: &mut axum::body::Body) -> Result<Option<Bytes>, Error> {
        let due = self.start + BODY_GRACE + Duration::from_secs_f64(self.got as f64 / MIN_RATE as f64);
        match tokio::time::timeout_at(due.into(), next_chunk(body)).await {
            Err(_) => Err(Error::new(StatusCode::REQUEST_TIMEOUT, "timeout", "the request's body did not arrive in time")),
            Ok(Some(Err(_))) => Err(Error::bad_request("the request's body could not be read")),
            Ok(Some(Ok(c))) => {
                self.got += c.len() as u64;
                Ok(Some(c))
            }
            Ok(None) => Ok(None),
        }
    }
}

async fn batch(State(cache): State<Arc<Cache>>, Path(target): Path<String>, headers: HeaderMap, mut body: axum::body::Body) -> Response {
    cache.stats.requests.fetch_add(1, Relaxed);
    let Some(p) = target.strip_suffix(":batch") else {
        return Error::not_found("no such route").into_response();
    };
    let p = p.to_string();
    let client = header(&headers, crate::limits::CLIENT_ADDRESS).map(str::to_string);
    let declared = header(&headers, header::CONTENT_LENGTH.as_str()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > LOCAL_BODY as u64) {
        return forward_streamed(&cache, &p, client.as_deref(), None, body, Arrival { start: Instant::now(), got: 0 }).await;
    }
    let mut share = match cache.requests.clone().acquire_many_owned(cache.request_kib(declared.unwrap_or(SLICE as u64))).await {
        Ok(s) => s,
        Err(_) => return unavailable().into_response(),
    };
    let mut arrival = Arrival { start: Instant::now(), got: 0 };
    let mut raw = Vec::with_capacity(declared.unwrap_or(0) as usize);
    loop {
        match arrival.next(&mut body).await {
            Ok(Some(c)) => {
                raw.extend_from_slice(&c);
                let more = (cache.request_kib(raw.len() as u64) as usize).saturating_sub(share.num_permits());
                let grown = more == 0 || cache.requests.clone().try_acquire_many_owned(more as u32).map(|m| share.merge(m)).is_ok();
                if raw.len() > LOCAL_BODY || !grown {
                    let first = Bytes::from_owner(Held { bytes: raw, _share: Some(share) });
                    return forward_streamed(&cache, &p, client.as_deref(), Some(first), body, arrival).await;
                }
            }
            Ok(None) => break,
            Err(e) => return e.into_response(),
        }
    }
    drop(body);
    let req: BatchRequest = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => return Error::bad_request(format!("invalid batch request: {e}")).into_response(),
    };
    drop(raw);
    if req.wants.len() > MAX_WANTS || req.skip.len() > MAX_WANTS {
        return Error::bad_request(format!("at most {MAX_WANTS} objects per request")).into_response();
    }
    let BatchRequest { grant, ts, signature, wants, skip } = req;
    let wants = Arc::new(wants);
    let mut skip: HashSet<ObjectId> = skip.into_iter().collect();
    let (decision, flight) = decide_joined(&cache, &p, &grant, ts, signature.as_deref(), wants.clone(), &skip).await;
    let (plan, upstream) = match decision {
        Decision::Invalid => {
            cache.stats.refused.fetch_add(1, Relaxed);
            return grant_invalid().into_response();
        }
        Decision::Forward => (Vec::new(), true),
        Decision::Checked(plan) => {
            let upstream = plan.iter().any(|p| !matches!(p.1, Plan::Local(_)));
            (plan, upstream)
        }
    };
    if plan.is_empty() && !upstream {
        cache.stats.refused.fetch_add(1, Relaxed);
    }
    let resp = if upstream {
        skip.extend(plan.iter().filter(|p| matches!(p.1, Plan::Local(_))).map(|p| p.0));
        let fwd = Forwarded { grant: &grant, ts, signature: signature.as_deref(), wants: &wants, skip: skip.iter().copied().collect() };
        match cache.post_batch(&p, &fwd, client.as_deref()).await {
            Ok(r) if r.status() == reqwest::StatusCode::OK => Some(r),
            Ok(r) => return pass_on(&cache, r),
            Err(e) => return e.into_response(),
        }
    } else {
        None
    };
    let r = relay::Relay::new(skip, wants.iter().map(|w| w.id).collect(), cache.store.max_object as usize);
    drop(wants);
    let (out, rx) = Out::new(cache.clone());
    tokio::spawn(async move {
        let _share = share;
        cache.answer(&p, plan, resp, r, out, flight).await
    });
    frames_response(rx)
}

async fn forward_streamed(cache: &Arc<Cache>, p: &str, client: Option<&str>, first: Option<Bytes>, mut body: axum::body::Body, mut arrival: Arrival) -> Response {
    cache.stats.forwarded.fetch_add(1, Relaxed);
    let (tx, rx) = tokio::sync::mpsc::channel::<Item>(1);
    let (late_tx, mut late) = tokio::sync::oneshot::channel::<Error>();
    tokio::spawn(async move {
        if let Some(b) = first {
            if tx.send(Ok(b)).await.is_err() {
                return;
            }
        }
        while arrival.got <= crate::db::body_limit("") as u64 {
            match arrival.next(&mut body).await {
                Ok(Some(c)) => {
                    if tx.send(Ok(c)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(e) => {
                    let _ = late_tx.send(e);
                    let _ = tx.send(Err(std::io::Error::other("the client's body stopped"))).await;
                    return;
                }
            }
        }
    });
    let sent = cache
        .up
        .post(format!("{}/v1/objects/{}:batch", cache.base, p))
        .headers(cache.as_cache(client))
        .header(header::CONTENT_TYPE, "application/json")
        .body(reqwest::Body::wrap(Chunks(rx)))
        .send()
        .await;
    match sent {
        Ok(r) => pass_on(cache, r),
        Err(_) => match late.try_recv() {
            Ok(e) => e.into_response(),
            Err(_) => {
                cache.stats.unavailable.fetch_add(1, Relaxed);
                unavailable().into_response()
            }
        },
    }
}

async fn get_object(State(cache): State<Arc<Cache>>, Path((p, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    cache.stats.requests.fetch_add(1, Relaxed);
    let Some(token) = header(&headers, "veil-grant") else {
        cache.stats.refused.fetch_add(1, Relaxed);
        return grant_invalid().into_response();
    };
    let Ok(id) = ObjectId::from_hex(&id) else {
        return Error::bad_request("an object id is 64 hex digits").into_response();
    };
    let chain = match parse_chain(&headers) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let (ts, sig) = match parse_signature(&headers) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let range = parse_range(&headers);
    let (decision, flight) = decide_joined(&cache, &p, token, ts, sig.as_deref(), Arc::new(vec![ChainWant { chain, id }]), &HashSet::new()).await;
    match decision {
        Decision::Invalid => {
            cache.stats.refused.fetch_add(1, Relaxed);
            grant_invalid().into_response()
        }
        Decision::Checked(plan) if matches!(plan.first(), Some((_, Plan::Local(_)))) => {
            let Some(&(_, Plan::Local(size))) = plan.first() else { unreachable!() };
            let (status, head, part) = local_head(size, range);
            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                return (status, head).into_response();
            }
            let (mut out, rx) = Out::new(cache.clone());
            if size > SLICE as u64 {
                tokio::spawn(async move {
                    let part = Some(part.unwrap_or((0, size - 1)));
                    match cache.stream_local(&p, id, size, part, &mut out, &mut Hold::default()).await {
                        Streamed::Sent => {
                            cache.stats.local.fetch_add(1, Relaxed);
                            out.flush(&mut Hold::default()).await;
                        }
                        Streamed::Stopped => {}
                        Streamed::Gone | Streamed::Damaged => out.end_unfinished(broken("an object left the store, or turned out damaged, since its check")).await,
                    }
                });
                return (status, head, body(rx)).into_response();
            }
            let slice = move |raw: Vec<u8>| match part {
                Some((start, last)) => raw[start as usize..=last as usize].to_vec(),
                None => raw,
            };
            if out.try_reserve(size) {
                let Ok(Some(raw)) = read_sized(&cache, &p, id, size).await else {
                    return forward_get(cache, p, id, headers, range.is_some(), flight).await;
                };
                cache.stats.local.fetch_add(1, Relaxed);
                out.buf = slice(raw);
                tokio::spawn(async move { out.flush(&mut Hold::default()).await });
                return (status, head, body(rx)).into_response();
            }
            tokio::spawn(async move {
                if !out.reserve(size, &mut Hold::default()).await {
                    return;
                }
                match read_sized(&cache, &p, id, size).await {
                    Ok(Some(raw)) => {
                        cache.stats.local.fetch_add(1, Relaxed);
                        out.buf = slice(raw);
                        out.flush(&mut Hold::default()).await;
                    }
                    _ => out.end_unfinished(broken("an object left the store since its check")).await,
                }
            });
            (status, head, body(rx)).into_response()
        }
        Decision::Checked(plan) if plan.is_empty() => {
            cache.stats.refused.fetch_add(1, Relaxed);
            not_reached().into_response()
        }
        _ => forward_get(cache, p, id, headers, range.is_some(), flight).await,
    }
}

fn read_sized(cache: &Arc<Cache>, project: &str, id: ObjectId, size: u64) -> tokio::task::JoinHandle<Option<Vec<u8>>> {
    let (c, q) = (cache.clone(), project.to_string());
    tokio::task::spawn_blocking(move || read_local(&c, &q, &id).filter(|raw| raw.len() as u64 == size))
}

fn local_head(len: u64, range: Option<(u64, u64)>) -> (StatusCode, HeaderMap, Option<(u64, u64)>) {
    let mut h = HeaderMap::new();
    let Some((start, end)) = range else {
        h.insert(header::CONTENT_TYPE, "application/octet-stream".parse().expect("a header"));
        return (StatusCode::OK, h, None);
    };
    if start >= len {
        h.insert(header::CONTENT_RANGE, format!("bytes */{len}").parse().expect("a header"));
        return (StatusCode::RANGE_NOT_SATISFIABLE, h, None);
    }
    let last = end.min(len - 1);
    h.insert(header::CONTENT_TYPE, "application/octet-stream".parse().expect("a header"));
    h.insert(header::CONTENT_RANGE, format!("bytes {start}-{last}/{len}").parse().expect("a header"));
    (StatusCode::PARTIAL_CONTENT, h, Some((start, last)))
}

async fn forward_get(cache: Arc<Cache>, p: String, id: ObjectId, headers: HeaderMap, ranged: bool, flight: Option<Flight>) -> Response {
    cache.stats.forwarded.fetch_add(1, Relaxed);
    let mut r = cache.up.get(format!("{}/v1/objects/{}/{}", cache.base, p, id.hex())).headers(cache.as_cache(header(&headers, crate::limits::CLIENT_ADDRESS)));
    for h in ["veil-grant", "veil-chain", "veil-signature", "range"] {
        if let Some(v) = header(&headers, h) {
            r = r.header(h, v);
        }
    }
    let resp = match r.send().await {
        Ok(r) => r,
        Err(_) => {
            cache.stats.unavailable.fetch_add(1, Relaxed);
            return unavailable().into_response();
        }
    };
    if resp.status() != reqwest::StatusCode::OK || ranged {
        return pass_on(&cache, resp);
    }
    cache.stats.upstream.fetch_add(1, Relaxed);
    let (mut out, rx) = Out::new(cache.clone());
    tokio::spawn(async move {
        let (mut resp, max) = (resp, cache.store.max_object as usize);
        let mut hold = Hold { flight, keeping: Some(relay::Keeping { id, bytes: Vec::new(), share: None }) };
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    if !out.reserve(c.len() as u64, &mut hold).await {
                        return;
                    }
                    if let Some(k) = &mut hold.keeping {
                        match cache.budget.clone().try_acquire_many_owned(cache.kib(c.len() as u64)) {
                            Ok(more) if k.bytes.len() + c.len() <= max => {
                                k.bytes.extend_from_slice(&c);
                                match &mut k.share {
                                    Some(s) => s.merge(more),
                                    None => k.share = Some(more),
                                }
                            }
                            _ => hold.let_go(),
                        }
                    }
                    out.buf.extend_from_slice(&c);
                    if !out.flush(&mut hold).await {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => return out.end_unfinished(broken(&format!("{e}"))).await,
            }
        }
        if let Some(k) = hold.keeping.take() {
            cache.keep(&p, vec![k]).await;
        }
        drop(hold);
    });
    ([(header::CONTENT_TYPE, "application/octet-stream")], body(rx)).into_response()
}

/// The cache's counters, as `veil-server cache` writes them on `SIGUSR1`.
pub fn stats_json(cache: &Cache) -> serde_json::Value {
    let s = &cache.stats;
    let (objects, bytes) = cache.store.usage();
    let (projects, devices) = cache.epochs.len();
    serde_json::json!({
        "requests": s.requests.load(Relaxed),
        "local": s.local.load(Relaxed),
        "upstream": s.upstream.load(Relaxed),
        "refused": s.refused.load(Relaxed),
        "forwarded": s.forwarded.load(Relaxed),
        "unconfirmed": s.unconfirmed.load(Relaxed),
        "joined": s.joined.load(Relaxed),
        "unavailable": s.unavailable.load(Relaxed),
        "polls": s.polls.load(Relaxed),
        "poll_errors": s.poll_errors.load(Relaxed),
        "stored_objects": objects,
        "stored_bytes": bytes,
        "polled_projects": projects,
        "polled_devices": devices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_preserves_retry_after_and_filters_other_headers() {
        for status in [StatusCode::TOO_MANY_REQUESTS, StatusCode::SERVICE_UNAVAILABLE] {
            let response = axum::http::Response::builder().status(status)
                .header(header::RETRY_AFTER, "7")
                .header(header::SET_COOKIE, "private")
                .body("").unwrap();
            let (got, headers) = head_of(&response.into());
            assert_eq!(got, status);
            assert_eq!(headers[header::RETRY_AFTER], "7");
            assert!(!headers.contains_key(header::SET_COOKIE));
        }
    }

    fn local_cache(dir: &std::path::Path) -> Arc<Cache> {
        Arc::new(Cache {
            up: reqwest::Client::new(),
            base: String::new(),
            token: String::new(),
            store: disk::Store::open(dir, 1 << 20, 10, 1 << 20).unwrap(),
            trees: LruCache::new(1 << 20),
            epochs: epochs::Tracker::default(),
            budget: Arc::new(tokio::sync::Semaphore::new(1024)),
            budget_kib: 1024,
            requests: Arc::new(tokio::sync::Semaphore::new(1024)),
            requests_kib: 1024,
            flights: Default::default(),
            stats: Stats::default(),
        })
    }

    #[test]
    fn queued_batch_writes_keep_their_memory_permits() {
        use std::future::Future;
        let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let cache = local_cache(dir.path());
            let bytes = vec![42; 1024];
            let id = ObjectId::hash(&bytes);
            let before = cache.budget.available_permits();
            let share = Some(cache.budget.clone().try_acquire_owned().unwrap());
            let mut kept = vec![relay::Keeping { id, bytes, share }];
            let mut hold = Hold::default();

            // Occupy the only blocking worker, so the write is queued when we check the budget.
            let (started, running) = tokio::sync::oneshot::channel();
            let (release, wait) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = wait.blocking_recv();
            });
            running.await.unwrap();
            let mut write = std::pin::pin!(cache.keep_whole("p", &mut kept, &mut hold));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(write.as_mut().poll(&mut cx).is_pending());
            assert_eq!(cache.budget.available_permits(), before - 1);
            release.send(()).unwrap();
            worker.await.unwrap();
            write.await;
            assert_eq!(cache.store.has("p", &id), Some(1024));
            assert_eq!(cache.budget.available_permits(), before);
        });
    }

    #[tokio::test]
    async fn a_local_range_ends_in_error_on_damage_after_the_range() {
        use veil_core::{hub::grant::GrantBody, identity::SeedSigner};

        let dir = tempfile::tempdir().unwrap();
        let cache = local_cache(dir.path());
        let mut raw = vec![42; 3 * SLICE];
        let id = ObjectId::hash(&raw);
        assert!(cache.store.put("p", &id, &raw));
        let key = SeedSigner::from_seed(&[7; 32]);
        let grant = GrantBody { project: "p".into(), device: None, root: id, epoch: 3, person_epoch: 0, expires: i64::MAX };
        assert!(!cache.epochs.current(&grant, Instant::now()));
        cache.epochs.apply(&cache.epochs.to_ask(Instant::now()), &feed::FeedAnswer {
            grant_key: key.verifying_hex(),
            projects: [("p".into(), 3)].into(),
            devices: Default::default(),
        });
        let mut headers = HeaderMap::new();
        headers.insert("veil-grant", Grant::issue(&key, &grant).parse().unwrap());
        headers.insert(header::RANGE, "bytes=0-65535".parse().unwrap());
        for damaged in [false, true] {
            if damaged {
                raw[2 * SLICE] ^= 1;
                let name = hex::encode(disk::key("p", &id));
                std::fs::write(dir.path().join("objects").join(&name[..2]).join(&name), &raw).unwrap();
            }
            let response = get_object(State(cache.clone()), Path(("p".into(), id.hex())), headers.clone()).await;
            assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
            let mut body = response.into_body();
            assert_eq!(next_chunk(&mut body).await.unwrap().unwrap(), &raw[..SLICE]);
            let end = tokio::time::timeout(Duration::from_secs(5), next_chunk(&mut body)).await.unwrap();
            if damaged {
                assert!(end.unwrap().is_err(), "damage must abort the HTTP body");
                assert!(next_chunk(&mut body).await.is_none());
                assert_eq!(cache.store.has("p", &id), None);
            } else {
                assert!(end.is_none());
                assert_eq!(cache.store.has("p", &id), Some(raw.len() as u64));
            }
        }
    }

    #[test]
    fn an_upstream_that_is_not_https_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        for upstream in ["http://127.0.0.1:8443", "127.0.0.1:8443", "HTTP://hub", "ftp://hub"] {
            let e = rt
                .block_on(start(Config {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    upstream: upstream.into(),
                    upstream_ca: None,
                    token: "t".repeat(64),
                    dir: dir.path().to_path_buf(),
                    tls: TlsSource::SelfSigned,
                    size: 1 << 20,
                    memory: 64 << 20,
                    max_connections: 16,
                }))
                .err()
                .unwrap_or_else(|| panic!("{upstream} accepted"));
            assert!(e.to_string().contains("https://"), "{e}");
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none(), "nothing written before the refusal");
    }
}
