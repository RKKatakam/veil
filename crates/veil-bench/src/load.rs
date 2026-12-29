//! The server load test (`veil-bench load`): many simulated agents pulling from and landing changes on projects of one Veil server, to measure scaling curves (`docs/design/scale/LOAD.md`).

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

use crate::report::f;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;
use veil_core::{
    hub::grant::{sign_request, BatchRequest, ChainWant, Grant},
    hub::wire::{put_frame, read_frames, BranchUpdate, FetchRequest, HistoryRequest, PushRequest, PushResult, Tips, Want},
    object::{EntryKind, Object, Snapshot, Text, Tree, TreeEncoding, TreeEntry, Visibility},
    ChangeId, Identity, ObjectId,
};

/// What the agents do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Pull,
    Land,
    /// Land on a branch of one's own.
    Branches,
    Api,
    /// Through the landing service.
    Landing,
    /// Read as fresh thin workspaces, through the object routes.
    Objects,
    /// Agents at a realistic pace: think time, subagent branches merged into their parent's, occasional landings on `main`.
    Agents,
}

/// The cost gates (`storage-and-cost.md` §9).
pub const GATE_COMMITS_PER_PUSH: f64 = 1.0;
/// The share of an offered rate a run must land for its branch to have held that rate ([`not_graded_gates`], BUG-2370).
pub const HELD_SHARE: f64 = 0.95;
/// Database commits per landing through the landing service (phase 4 §7): the submit's, and its share of its batch's.
pub const GATE_COMMITS_PER_LANDING: f64 = 1.5;
/// Database commits per branch landing beside pushes (`--merge-every`): its submit's and at most a batch of its own, since at those rates a batch seldom fills (BUG-2350).
pub const GATE_COMMITS_PER_BRANCH_LANDING: f64 = 2.0;
pub const GATE_STATEMENTS_PER_WARM_PULL: f64 = 5.0;
/// Storage writes of a push's own requests (S28: its upload's pack, and the push's own pack when the server completes it), per push attempt (a landing that lost races pushed, and uploaded, once per try), as the server counts them in their requests (nothing else: the deriver, the search index, pulls).
pub const GATE_STORAGE_WRITES_PER_PUSH: f64 = 2.0;

/// `objects` through a regional cache: the share of objects it serves from its store, and its peak memory (it runs with the default `--memory 128M` and 1,024 connections: a bound of about 496 MiB, `docs/HUB.md` §13.18).
pub const GATE_CACHE_HITS: f64 = 0.99;
pub const GATE_CACHE_MIB: f64 = 512.0;

const SEED_FILES: usize = 1000;
const READ_FILES: usize = 100;

static BYTES_SENT: AtomicU64 = AtomicU64::new(0);
static BYTES_RECEIVED: AtomicU64 = AtomicU64::new(0);

/// Target aggregate landings per second, or as fast as the agents go.
#[derive(Clone, Copy, Debug)]
pub enum Rate {
    Max,
    PerSecond(f64),
}

pub fn seconds(value: f64, flag: &str, allow_zero: bool) -> Result<Duration> {
    let d = Duration::try_from_secs_f64(value).with_context(|| format!("invalid {flag}"))?;
    if (!allow_zero && d.is_zero()) || Instant::now().checked_add(d).is_none() {
        bail!("{flag} is outside the supported duration range");
    }
    Ok(d)
}

fn check_rate(r: f64) -> Result<()> {
    if !r.is_finite() || r <= 0.0 || seconds(1.0 / r, "request interval", false).is_err() {
        bail!("rate {r} must have a positive, representable request interval");
    }
    Ok(())
}

impl std::str::FromStr for Rate {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Rate, String> {
        match s {
            "max" => Ok(Rate::Max),
            _ => {
                let r = s.parse::<f64>().map_err(|_| format!("rate {s}: a number or `max`"))?;
                check_rate(r).map_err(|e| e.to_string())?;
                Ok(Rate::PerSecond(r))
            }
        }
    }
}

pub struct Args {
    /// A running server (`https://host:port`); `None`: start `server`.
    pub url: Option<String>,
    /// Its certificate (PEM), for a self-signed one.
    pub ca: Option<PathBuf>,
    /// The server to start here when no `url` is given (its `database_url` also serves the statement counts).
    pub server: crate::server::ServerArgs,
    pub db_connections: u32,
    /// The server's process, for its CPU (the one started here if none).
    pub server_pid: Option<u32>,
    pub dir: PathBuf,
    pub mode: Mode,
    pub projects: Vec<usize>,
    pub clients: Vec<usize>,
    pub rates: Vec<Rate>,
    pub duration: Duration,
    pub warmup: Duration,
    /// Landings per second per project while agents pull.
    pub background: f64,
    /// Agents flooding one more project (pull mode, not measured).
    pub flood: usize,
    /// Count only the database processes of this container (an id prefix, as `/proc/PID/cgroup` names it).
    pub db_container: Option<String>,
    /// `objects`: read through a regional cache (`true`) or the server, one set of curves each.
    pub vias: Vec<bool>,
    /// `objects --via cache`: a running regional cache to read through (`https://host:port`) instead of one started here, its certificate (PEM) when self-signed, and, when it runs on this machine, its process and its directory (BUG-1591).
    pub cache_url: Option<String>,
    pub cache_ca: Option<PathBuf>,
    pub cache_pid: Option<u32>,
    pub cache_dir: Option<PathBuf>,
    /// `main` is a protected branch (`.veilrules`), with every `[review]` rule at 0 approvals: the landing path's review checks run, and no PR is needed.
    pub protected: bool,
    /// `landing`: 3 % of the changes edit one line of a shared file that others edit meanwhile (read at the tip, landed on it), and 2 % write a hot file on the agent's last landing (a conflict whenever someone wrote it since); the rest touch nothing shared.
    pub mix: bool,
    /// `branches`: after every this many pushes, the agent lands its branch on `main` through the landing service (0: never).
    pub merge_every: u64,
    /// `landing`: the agents are this many people's, in turn (1: one person's, as before; the server bounds and orders landings by person).
    pub people: usize,
    /// `landing`, open loop: the offered rate over the measured window, as `(landings a second, seconds)` steps; empty: the run's rate throughout, for `duration`.
    pub steps: Vec<(f64, f64)>,
    /// `landing`: a file to append a line to (JSON) for each landing an agent is answered `landed` (its ticket, change id and landed snapshot) and each submit that failed (the error; the ticket when one was given), from the start of the run, warm-up included.
    pub log: Option<PathBuf>,
    /// `agents`: the mean think time between an agent's operations, in seconds of agent time.
    pub think: f64,
    /// `agents`: think times are divided by this (1: real time).
    pub time_scale: f64,
    /// `agents`: subagents each agent forks once a cycle (0: none).
    pub subagents: usize,
}

const SERIES_EVERY: Duration = Duration::from_secs(10);

const MIX_SHARED: usize = 4;
const MIX_SLOTS: usize = 2_560;
const MIX_HOT: usize = 16;

const CONNECTION_BUFFER: usize = 16 << 10;

struct Api {
    agent: ureq::Agent,
    base: String,
    authority: String,
}

struct Reply {
    status: u16,
    body: Vec<u8>,
}

impl Api {
    fn new(base: &str, ca: Option<&str>) -> Result<Api> {
        let mut tls = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::Rustls);
        if let Some(pem) = ca {
            let certs = crate::server::certificates(pem);
            tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)));
        }
        let agent = ureq::Agent::config_builder()
            .tls_config(tls.build())
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(120)))
            .input_buffer_size(CONNECTION_BUFFER)
            .output_buffer_size(CONNECTION_BUFFER)
            .build()
            .new_agent();
        let authority = base.trim_start_matches("https://").trim_end_matches('/').to_string();
        Ok(Api {
            agent,
            base: base.trim_end_matches('/').to_string(),
            authority,
        })
    }

    fn finish(r: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Reply> {
        let r = r?;
        let status = r.status().as_u16();
        let body = r.into_body().with_config().limit(1 << 32).read_to_vec()?;
        BYTES_RECEIVED.fetch_add(body.len() as u64, Ordering::Relaxed);
        Ok(Reply { status, body })
    }

    fn get(&self, token: &str, path: &str) -> Result<Reply> {
        Self::finish(self.agent.get(format!("{}{path}", self.base)).header("authorization", &format!("Bearer {token}")).call())
    }

    fn post(&self, token: Option<&str>, path: &str, body: &[u8], json: bool) -> Result<Reply> {
        let mut r = self.agent.post(format!("{}{path}", self.base));
        if let Some(t) = token {
            r = r.header("authorization", &format!("Bearer {t}"));
        }
        r = r.header("content-type", if json { "application/json" } else { "application/octet-stream" });
        BYTES_SENT.fetch_add(body.len() as u64, Ordering::Relaxed);
        Self::finish(r.send(body))
    }

    fn post_json(&self, token: Option<&str>, path: &str, v: &impl serde::Serialize) -> Result<Reply> {
        self.post(token, path, &serde_json::to_vec(v)?, true)
    }

    fn login(&self, id: &Identity, name: &str) -> Result<String> {
        let deadline = Instant::now() + SETUP_DEADLINE;
        loop {
            let ch = setup("challenge", deadline, || self.post_json(None, "/v1/auth/challenge", &json!({"key": id.verifying_hex()})))?;
            let ch: serde_json::Value = serde_json::from_slice(&ch.body)?;
            let challenge = ch["challenge"].as_str().ok_or_else(|| anyhow!("no challenge"))?.to_string();
            let sig = id.sign(veil_core::crypto::domains::SIG_CONTEXT_HUB_LOGIN, &veil_core::hub::wire::login_message(&self.authority, &challenge));
            let r = self.post_json(
                None,
                "/v1/auth/login",
                &json!({"key": id.verifying_hex(), "challenge": challenge, "hub": self.authority,
                    "signature": sig, "identity": id.public_id(), "name": name}),
            )?;
            if let Some(ms) = wait_asked(&r) {
                let left = deadline.saturating_duration_since(Instant::now());
                if !left.is_zero() {
                    std::thread::sleep(Duration::from_millis(ms).min(left));
                    continue;
                }
            }
            ok(&r, "login")?;
            let s: serde_json::Value = serde_json::from_slice(&r.body)?;
            return Ok(s["token"].as_str().ok_or_else(|| anyhow!("no token"))?.to_string());
        }
    }
}

const SETUP_DEADLINE: Duration = Duration::from_secs(300);

fn setup(what: &str, deadline: Instant, send: impl FnMut() -> Result<Reply>) -> Result<Reply> {
    let r = asked_until_answered(deadline, send, || {}).with_context(|| what.to_string())?;
    ok(&r, what)?;
    Ok(r)
}

fn ok(r: &Reply, what: &str) -> Result<()> {
    if r.status != 200 {
        bail!("{what}: HTTP {} {}", r.status, String::from_utf8_lossy(&r.body));
    }
    Ok(())
}

fn signed_snapshot(parent: ObjectId, tree: ObjectId, message: String, author: &str, signer: &Identity) -> Object {
    let mut s = Snapshot {
        parents: vec![parent],
        change_id: ChangeId::random(),
        tree,
        description: Text::Plain(message),
        author: author.into(),
        timestamp: veil_core::now_millis(),
        predecessors: vec![],
        conflicts: vec![],
        embargo: None,
        agent: None,
        abandoned: None,
        attempts: vec![],
        signature: None,
    };
    s.sign(signer);
    Object::Snapshot(s)
}

fn root_snapshot_id() -> ObjectId {
    let empty = ObjectId::hash(&Object::Tree(Tree::default()).encode());
    ObjectId::hash(&Object::Snapshot(Snapshot::root(empty)).encode())
}

#[derive(Default, Clone)]
struct Held {
    /// `main` as this agent last saw it, and its root tree.
    tip: Option<(ObjectId, ObjectId)>,
    have: HashSet<ObjectId>,
    trees: HashMap<ObjectId, Arc<Tree>>,
}

#[derive(Default)]
struct Counters {
    measuring: AtomicBool,
    ops: AtomicU64,
    collisions: AtomicU64,
    busy: AtomicU64,
    /// Answers that told a landing agent to come back later (`429` or `503` with `retry_after_ms`), each waited out before the next submit.
    slowed: AtomicU64,
    /// Branches landed on `main` (`--merge-every`), and the answers that told a branch's landing to come back later (each waited out and asked again, BUG-2222).
    merges: AtomicU64,
    merge_waits: AtomicU64,
    errors: AtomicU64,
    requests: AtomicU64,
    /// Landings that were up to date (pull mode: nothing to fetch).
    noop: AtomicU64,
    latencies: Mutex<Vec<f64>>,
    /// `landing`: how long each landing's last request took, the one the server accepted and answered `landed` (ms): the wait in the server's queue, without the time the agent was told to stay away.
    waits: Mutex<Vec<f64>>,
    /// Agents that finished an operation while measuring (fairness: a hot row lets one agent win every race).
    finished_agents: Mutex<HashSet<usize>>,
    first_error: Mutex<Option<String>>,
    /// `Args::log`, open.
    log: Option<Mutex<std::fs::File>>,
    log_error: std::sync::OnceLock<std::io::Error>,
    /// `agents`: per kind of operation.
    kinds: Mutex<HashMap<&'static str, KindCount>>,
}

#[derive(Default)]
struct KindCount {
    ops: u64,
    errors: u64,
    /// "Come back later" answers waited out on the way.
    came_back: u64,
    /// Changes the landing service answered landed (merges, landings).
    changes: u64,
    latencies: Vec<f64>,
}

impl Counters {
    fn count(&self, what: &AtomicU64, n: u64) {
        if self.measuring.load(Ordering::Relaxed) {
            what.fetch_add(n, Ordering::Relaxed);
        }
    }

    fn log(&self, project: &str, mut line: serde_json::Value) {
        if let Some(f) = &self.log {
            line["project"] = json!(project);
            line["at_ms"] = json!(veil_core::now_millis());
            if let Err(e) = std::io::Write::write_all(&mut *f.lock().unwrap(), format!("{line}\n").as_bytes()) {
                let _ = self.log_error.set(e);
            }
        }
    }

    fn record(&self, kind: &'static str, agent: usize, scheduled: Instant, came_back: u64, r: Result<u64>) {
        if !self.measuring.load(Ordering::Relaxed) {
            return;
        }
        let ms = scheduled.elapsed().as_secs_f64() * 1000.0;
        let mut kinds = self.kinds.lock().unwrap();
        let k = kinds.entry(kind).or_default();
        k.came_back += came_back;
        match r {
            Ok(changes) => {
                k.ops += 1;
                k.changes += changes;
                k.latencies.push(ms);
                drop(kinds);
                self.ops.fetch_add(1, Ordering::Relaxed);
                self.latencies.lock().unwrap().push(ms);
                self.finished_agents.lock().unwrap().insert(agent);
            }
            Err(e) => {
                k.errors += 1;
                drop(kinds);
                self.error(&e);
            }
        }
    }

    fn error(&self, e: &anyhow::Error) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut f = self.first_error.lock().unwrap();
        if f.is_none() {
            *f = Some(format!("{e:#}"));
        }
    }
}

struct Agent<'a> {
    api: Api,
    token: &'a str,
    identity: &'a Identity,
    project: String,
    /// This agent's directory, `w/gNN/aNNNN`.
    dir: Vec<String>,
    /// The branch it lands on (`main`, or its own in `branches` mode), and whether that exists yet.
    branch: String,
    exists: bool,
    /// The branch a new `branch` is made from (`main`; a subagent's parent's branch).
    start: String,
    /// Answers telling it to come back later, so far (`agents` counts them per operation).
    came_back: std::cell::Cell<u64>,
    clone: Held,
    files: u64,
    pushes: u64,
    c: &'a Counters,
    /// `objects` through a regional cache: its API.
    objects: Option<Api>,
    mix: bool,
    merge_every: u64,
}

impl Agent<'_> {
    fn path(&self, p: &str) -> String {
        format!("/v1/projects/{}{p}", self.project)
    }

    fn pull(&mut self) -> Result<bool> {
        self.pull_by(None)
    }

    fn asked(&self, deadline: Option<Instant>, mut send: impl FnMut() -> Result<Reply>) -> Result<Reply> {
        match deadline {
            Some(d) => asked_until_answered(d, send, || self.busy()),
            None => send(),
        }
    }

    fn busy(&self) {
        self.c.count(&self.c.busy, 1);
        self.came_back.set(self.came_back.get() + 1);
    }

    fn tips_by(&self, deadline: Option<Instant>, branches: &[String]) -> Result<Tips> {
        let path = self.path(&veil_core::hub::wire::tips_query(branches));
        let r = self.asked(deadline, || {
            self.c.requests.fetch_add(1, Ordering::Relaxed);
            self.api.get(self.token, &path)
        })?;
        ok(&r, "tips")?;
        Ok(serde_json::from_slice(&r.body)?)
    }

    fn pull_by(&mut self, deadline: Option<Instant>) -> Result<bool> {
        let tips = self.tips_by(deadline, &[self.branch.clone(), self.start.clone()])?;
        self.exists = tips.branches.contains_key(&self.branch);
        let tip = *tips.branches.get(&self.branch).or_else(|| tips.branches.get(&self.start)).ok_or_else(|| anyhow!("no {}", self.start))?;
        if self.clone.tip.is_some_and(|(t, _)| t == tip) {
            return Ok(false);
        }
        let stop: Vec<ObjectId> = self.clone.tip.map(|(t, _)| t).into_iter().collect();
        let history = HistoryRequest { tips: vec![tip], stop, limit: None };
        let h = self.asked(deadline, || {
            self.c.requests.fetch_add(1, Ordering::Relaxed);
            self.api.post_json(Some(self.token), &self.path("/history"), &history)
        })?;
        ok(&h, "history")?;
        let mut new = Vec::new();
        let mut tip_tree = None;
        for (id, raw) in read_frames(&h.body)? {
            if ObjectId::hash(raw) != id {
                bail!("history: an object does not match its id");
            }
            let Object::Snapshot(s) = Object::decode(raw)? else { bail!("history: not a snapshot") };
            if id == tip {
                tip_tree = Some(s.tree);
            }
            self.clone.have.insert(id);
            new.push((id, s.tree));
        }
        let tip_tree = match tip_tree {
            Some(t) => t,
            None => bail!("history: the tip is missing"),
        };
        let mut frontier: Vec<(ObjectId, String, ObjectId)> = Vec::new();
        let mut seen = HashSet::new();
        for (snap, t) in new {
            if !self.clone.have.contains(&t) && seen.insert(t) {
                frontier.push((snap, String::new(), t));
            }
        }
        let across = tips.revision >= 1;
        while !frontier.is_empty() {
            let mut by_snap: HashMap<ObjectId, Vec<(String, ObjectId, ObjectId)>> = HashMap::new();
            for (snap, path, id) in frontier.drain(..) {
                let key = match across {
                    true => *by_snap.keys().next().unwrap_or(&snap),
                    false => snap,
                };
                by_snap.entry(key).or_default().push((path, id, snap));
            }
            let mut next = Vec::new();
            for (key, wants) in by_snap {
                self.c.requests.fetch_add(1, Ordering::Relaxed);
                let objects: Vec<Want> =
                    wants.iter().map(|(path, id, snap)| Want { path: path.clone(), id: *id, snapshot: (*snap != key).then_some(*snap) }).collect();
                let r = self.api.post_json(Some(self.token), &self.path("/fetch"), &FetchRequest { snapshot: key, objects })?;
                ok(&r, "fetch")?;
                let got = read_frames(&r.body)?;
                if got.len() != wants.len() {
                    bail!("fetch: {} objects for {} asked", got.len(), wants.len());
                }
                for ((path, want, snap), (id, raw)) in wants.iter().zip(got) {
                    if id != *want || ObjectId::hash(raw) != id {
                        bail!("fetch: another object than asked");
                    }
                    if let Object::Tree(t) = Object::decode(raw)? {
                        for e in &t.entries {
                            if !self.clone.have.contains(&e.id) && seen.insert(e.id) {
                                let p = if path.is_empty() { e.name.clone() } else { format!("{path}/{}", e.name) };
                                next.push((*snap, p, e.id));
                            }
                        }
                        self.clone.trees.insert(id, Arc::new(t));
                    }
                    self.clone.have.insert(id);
                }
            }
            frontier = next;
        }
        self.clone.tip = Some((tip, tip_tree));
        Ok(true)
    }

    fn land(&mut self, deadline: Instant) -> Result<u64> {
        self.pull_by(Some(deadline))?;
        let mut collisions = 0;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            if Instant::now() > deadline {
                bail!("no landing within the deadline after {collisions} collisions");
            }
            let (tip, root) = self.clone.tip.context("successful pull left no tip")?;
            self.files += 1;
            let mut objects: Vec<(ObjectId, Vec<u8>)> = Vec::new();
            let mut put = |o: Object| {
                let raw = o.encode_with(TreeEncoding::Binary);
                let id = ObjectId::hash(&raw);
                objects.push((id, raw));
                id
            };
            let body = format!("agent file {} of {}\n", self.files, self.dir.join("/"));
            let size = body.len() as u64;
            let blob = put(Object::Blob(body.into_bytes()));
            let name = format!("f{:06}", self.files);
            let mut chain: Vec<Tree> = Vec::new();
            let mut cur = Some(root);
            for part in &self.dir {
                let t = match cur {
                    Some(id) => (*self.clone.trees.get(&id).ok_or_else(|| anyhow!("tree {} not held", id.short()))?.as_ref()).clone(),
                    None => Tree::default(),
                };
                cur = t.get(part).filter(|e| e.kind == EntryKind::Dir).map(|e| e.id);
                chain.push(t);
            }
            let mut leaf = match cur {
                Some(id) => (*self.clone.trees.get(&id).ok_or_else(|| anyhow!("tree {} not held", id.short()))?.as_ref()).clone(),
                None => Tree::default(),
            };
            leaf.insert(TreeEntry {
                name,
                kind: EntryKind::File,
                id: blob,
                size,
                executable: false,
                visibility: Visibility::Public,
            });
            let mut child = put(Object::Tree(leaf));
            for (t, part) in chain.into_iter().zip(&self.dir).rev() {
                let mut t = t;
                t.insert(TreeEntry::dir(part, child));
                child = put(Object::Tree(t));
            }
            let snap = put(signed_snapshot(tip, child, format!("land {}", self.files), "agent", self.identity));
            let mut frames = Vec::new();
            for (id, raw) in &objects {
                put_frame(&mut frames, id, raw);
            }
            self.c.requests.fetch_add(1, Ordering::Relaxed);
            let up = self.api.post(Some(self.token), &self.path("/objects"), &frames, false)?;
            if up.status == 503 {
                self.busy();
                backoff(attempt);
                continue;
            }
            ok(&up, "upload")?;
            let up: serde_json::Value = serde_json::from_slice(&up.body)?;
            let receipts = up["receipts"].as_array().ok_or_else(|| anyhow!("no receipts"))?;
            let receipts = objects
                .iter()
                .zip(receipts)
                .map(|((id, _), r)| Ok((*id, r.as_str().ok_or_else(|| anyhow!("bad receipt"))?.to_string())))
                .collect::<Result<_>>()?;
            let req = PushRequest {
                updates: vec![BranchUpdate {
                    branch: self.branch.clone(),
                    expected: self.exists.then_some(tip),
                    new: Some(snap),
                }],
                force: false,
                receipts,
                packs: Vec::new(),
                embargoes: Vec::new(),
            };
            self.c.requests.fetch_add(1, Ordering::Relaxed);
            let r = self.api.post_json(Some(self.token), &self.path("/push"), &req)?;
            match r.status {
                200 => {
                    let res: PushResult = serde_json::from_slice(&r.body)?;
                    let b = res.results.first().ok_or_else(|| anyhow!("no result"))?;
                    if !b.ok {
                        collisions += 1;
                        self.c.count(&self.c.collisions, 1);
                        self.pull_by(Some(deadline))?;
                        continue;
                    }
                    self.exists = true;
                    self.pushes += 1;
                    for (id, raw) in objects {
                        if let Ok(Object::Tree(t)) = Object::decode(&raw) {
                            self.clone.trees.insert(id, Arc::new(t));
                        }
                        self.clone.have.insert(id);
                    }
                    match b.tip {
                        Some(t) if t == snap => self.clone.tip = Some((snap, child)),
                        _ => {
                            self.clone.tip = None;
                            self.pull_by(Some(deadline))?;
                        }
                    }
                    if self.merge_every > 0 && self.branch != "main" && self.pushes.is_multiple_of(self.merge_every) {
                        let (c, api, token, path) = (self.c, &self.api, self.token, self.path("/land"));
                        let body = json!({"onto": "main", "snapshot": snap.hex()});
                        let r = asked_until_answered(
                            deadline,
                            || {
                                c.requests.fetch_add(1, Ordering::Relaxed);
                                api.post_json(Some(token), &path, &body)
                            },
                            || c.count(&c.merge_waits, 1),
                        )
                        .context("land the branch")?;
                        ok(&r, "land the branch")?;
                        let v: serde_json::Value = serde_json::from_slice(&r.body)?;
                        if v["state"].as_str() != Some("landed") {
                            bail!("the branch did not land on main: {v}");
                        }
                        self.c.count(&self.c.merges, 1);
                    }
                    return Ok(collisions);
                }
                409 => {
                    collisions += 1;
                    self.c.count(&self.c.collisions, 1);
                    self.pull_by(Some(deadline))?;
                }
                503 => {
                    self.busy();
                    backoff(attempt);
                }
                _ => ok(&r, "push")?,
            }
        }
    }
}

impl Agent<'_> {
    fn read(&mut self) -> Result<u64> {
        let tips = self.tips_by(None, &[])?;
        let token = tips.grants.get("main").ok_or_else(|| anyhow!("no grant for main"))?;
        let grant = Grant::verify(token, tips.grant_key.as_deref().unwrap_or_default()).ok_or_else(|| anyhow!("a grant that does not verify"))?;
        let via = self.objects.as_ref().unwrap_or(&self.api);
        let path = format!("/v1/objects/{}:batch", self.project);
        let batch = |wants: Vec<(Vec<ObjectId>, ObjectId)>| -> Result<HashMap<ObjectId, Vec<u8>>> {
            let mut got = HashMap::new();
            let mut left = wants;
            for _ in 0..3 {
                self.c.requests.fetch_add(1, Ordering::Relaxed);
                let ids: Vec<ObjectId> = left.iter().map(|w| w.1).collect();
                let ts = veil_core::now_millis();
                let req = BatchRequest {
                    grant: token.clone(),
                    ts,
                    signature: Some(sign_request(self.identity, &grant, ts, &ids)),
                    wants: left.iter().map(|(chain, id)| ChainWant { chain: chain.clone(), id: *id }).collect(),
                    skip: Vec::new(),
                };
                let r = via.post_json(None, &path, &req)?;
                ok(&r, "objects")?;
                for (id, raw) in read_frames(&r.body)? {
                    got.insert(id, raw.to_vec());
                }
                left.retain(|w| !got.contains_key(&w.1));
                if left.is_empty() {
                    return Ok(got);
                }
            }
            bail!("objects: {} never arrived", left.len())
        };
        let tree = |raw: &[u8]| -> Result<Tree> {
            match Object::decode(raw)? {
                Object::Tree(t) => Ok(t),
                _ => bail!("objects: not a tree"),
            }
        };
        let entry = |t: &Tree, name: &str| t.entries.iter().find(|e| e.name == name).map(|e| e.id).ok_or_else(|| anyhow!("objects: no {name}"));
        let root = grant.body.root;
        let t = tree(&batch(vec![(vec![], root)])?[&root])?;
        let w = entry(&t, "w")?;
        let wt = tree(&batch(vec![(vec![root], w)])?[&w])?;
        let seed = entry(&wt, "seed")?;
        let st = tree(&batch(vec![(vec![root, w], seed)])?[&seed])?;
        let start = u16::from_le_bytes(veil_core::crypto::random_bytes::<2>()) as usize;
        let files: Vec<(Vec<ObjectId>, ObjectId)> =
            (0..READ_FILES.min(st.entries.len())).map(|i| (vec![root, w, seed], st.entries[(start + i) % st.entries.len()].id)).collect();
        let n = files.len();
        batch(files)?;
        Ok(3 + n as u64)
    }

    fn land_api(&mut self, deadline: Instant) -> Result<u64> {
        let mut collisions = 0;
        let mut attempt = 0u32;
        self.files += 1;
        let path = format!("{}/f{:06}", self.dir.join("/"), self.files);
        loop {
            attempt += 1;
            if Instant::now() > deadline {
                bail!("no landing within the deadline after {collisions} collisions");
            }
            let base = match self.clone.tip {
                Some((t, _)) => t,
                None => {
                    let tips = self.tips_by(Some(deadline), &[])?;
                    *tips.branches.get("main").ok_or_else(|| anyhow!("no main"))?
                }
            };
            self.c.requests.fetch_add(1, Ordering::Relaxed);
            let req = json!({"base": base.hex(), "description": format!("land {}", self.files),
                "edits": [{"path": path, "put": {"text": format!("agent file {} of {}\n", self.files, self.dir.join("/"))}}],
                "onto": {"branch": "main", "expected": "rebase"}});
            let r = self.api.post_json(Some(self.token), &self.path("/changes"), &req)?;
            if r.status == 503 {
                self.c.count(&self.c.busy, 1);
                backoff(attempt);
                continue;
            }
            ok(&r, "change")?;
            let v: serde_json::Value = serde_json::from_slice(&r.body)?;
            let rebased = v["branch"]["rebased"].as_u64().unwrap_or(0);
            collisions += rebased;
            self.c.count(&self.c.collisions, rebased);
            if v["branch"]["status"] == "ok" {
                let mine: ObjectId = serde_json::from_value(v["snapshot"].clone())?;
                self.clone.tip = Some((mine, mine));
                return Ok(collisions);
            }
            collisions += 1;
            self.c.count(&self.c.collisions, 1);
            self.clone.tip = None;
        }
    }
}

impl Agent<'_> {
    fn land_service(&mut self, deadline: Instant) -> Result<u64> {
        let mut collisions = 0;
        let mut attempt = 0u32;
        self.files += 1;
        let mut path = format!("{}/f{:06}", self.dir.join("/"), self.files);
        let mut text = format!("agent file {} of {}\n", self.files, self.dir.join("/"));
        let me: usize = self.dir.last().and_then(|d| d[1..].parse().ok()).unwrap_or(0);
        let kind = if self.mix { (self.files as usize + me) % 100 } else { 100 };
        if (3..5).contains(&kind) {
            path = format!("w/hot/c{:02}", (self.files as usize / 100 + me) % MIX_HOT);
        }
        loop {
            attempt += 1;
            if Instant::now() > deadline {
                bail!("no landing within the deadline after {collisions} collisions");
            }
            let base = match self.clone.tip {
                Some((t, _)) if kind >= 3 => t,
                _ => {
                    let tips = self.tips_by(Some(deadline), &[])?;
                    *tips.branches.get("main").ok_or_else(|| anyhow!("no main"))?
                }
            };
            if kind < 3 {
                path = format!("w/shared/s{}", me % MIX_SHARED);
                self.c.requests.fetch_add(1, Ordering::Relaxed);
                let r = self.api.get(self.token, &self.path(&format!("/q/file?rev={}&path={path}", base.hex())))?;
                ok(&r, "read the shared file")?;
                let mine = format!("slot {:05} ", (me / MIX_SHARED) % MIX_SLOTS);
                text = String::from_utf8(r.body)?
                    .split_inclusive('\n')
                    .map(|l| if l.starts_with(&mine) { format!("{mine}{} {}\n", me, self.files) } else { l.to_string() })
                    .collect();
            }
            self.c.requests.fetch_add(1, Ordering::Relaxed);
            let req = json!({"onto": "main", "base": base.hex(), "description": format!("land {}", self.files),
                "edits": [{"path": path, "put": {"text": text}}]});
            let asked = Instant::now();
            let r = match self.api.post_json(Some(self.token), &self.path("/land"), &req) {
                Ok(r) => r,
                Err(e) => {
                    self.c.log(&self.project, json!({"failed": format!("{e:#}")}));
                    return Err(e);
                }
            };
            if let Some(ms) = wait_asked(&r) {
                self.c.count(&self.c.slowed, 1);
                let left = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(Duration::from_millis(ms).min(left));
                continue;
            }
            if r.status == 503 {
                self.c.count(&self.c.busy, 1);
                backoff(attempt);
                continue;
            }
            if let Err(e) = ok(&r, "land") {
                self.c.log(&self.project, json!({"failed": format!("{e:#}")}));
                return Err(e);
            }
            let v: serde_json::Value = serde_json::from_slice(&r.body)?;
            match v["state"].as_str() {
                Some("landed") => {
                    self.c.log(&self.project, json!({"ticket": v["ticket"], "change": v["change_id"], "landed": v["landed"]}));
                    let mine: ObjectId = serde_json::from_value(v["landed"].as_array().and_then(|l| l.last()).cloned().unwrap_or_default())?;
                    self.clone.tip = Some((mine, mine));
                    if self.c.measuring.load(Ordering::Relaxed) {
                        self.c.waits.lock().unwrap().push(asked.elapsed().as_secs_f64() * 1000.0);
                    }
                    return Ok(collisions);
                }
                Some("queued") => {
                    self.c.log(&self.project, json!({"failed": "still queued after the server's wait", "ticket": v["ticket"]}));
                    bail!("still queued after the server's wait: {v}")
                }
                _ => {
                    collisions += 1;
                    self.c.count(&self.c.collisions, 1);
                    self.clone.tip = None;
                }
            }
        }
    }
}

fn wait_asked(r: &Reply) -> Option<u64> {
    if !matches!(r.status, 429 | 503) {
        return None;
    }
    let v = serde_json::from_slice::<serde_json::Value>(&r.body).ok()?;
    let ms = match v["retry_after_ms"].as_u64() {
        Some(ms) => ms,
        None if v["code"] == "warming" => 1_000,
        None => return None,
    };
    Some(ms + u64::from(veil_core::crypto::random_bytes::<1>()[0]) % (ms / 8).max(1))
}

fn asked_until_answered(deadline: Instant, mut send: impl FnMut() -> Result<Reply>, mut waited: impl FnMut()) -> Result<Reply> {
    loop {
        let r = send()?;
        let Some(ms) = wait_asked(&r) else { return Ok(r) };
        waited();
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("told to come back each time until the deadline: HTTP {} {}", r.status, String::from_utf8_lossy(&r.body));
        }
        std::thread::sleep(Duration::from_millis(ms).min(left));
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn backoff(attempt: u32) {
    let cap = 5u64 << attempt.min(6);
    let jitter = u64::from(veil_core::crypto::random_bytes::<1>()[0]) % cap.max(1);
    std::thread::sleep(Duration::from_millis(cap / 2 + jitter));
}

fn cpu_of(pid: u32) -> Option<f64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: f64 = f.get(11)?.parse::<f64>().ok()? + f.get(12)?.parse::<f64>().ok()?;
    Some(ticks / clock_ticks())
}

fn clock_ticks() -> f64 {
    // SAFETY: sysconf has no preconditions.
    let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if t > 0 {
        t as f64
    } else {
        100.0
    }
}

fn db_cpu(container: Option<&str>) -> f64 {
    let Ok(d) = std::fs::read_dir("/proc") else { return 0.0 };
    d.flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|c| matches!(c.trim(), "postgres" | "yb-tserver" | "yb-master"))
                && container.is_none_or(|id| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|g| g.contains(id)))
        })
        .filter_map(cpu_of)
        .sum()
}

fn db_writes(rt: &tokio::runtime::Runtime, url: &str) -> Option<(f64, f64)> {
    rt.block_on(async {
        let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
        sqlx::query_as::<_, (f64, f64)>(
            "SELECT coalesce(sum(calls) FILTER (WHERE query ILIKE 'commit%'), 0)::float8, \
             coalesce(sum(calls) FILTER (WHERE query ~* '^\\s*(insert|update|delete)'), 0)::float8 FROM pg_stat_statements",
        )
        .fetch_one(&mut c)
        .await
        .ok()
    })
}

fn db_statements(rt: &tokio::runtime::Runtime, url: &str) -> Option<(f64, &'static str)> {
    rt.block_on(async {
        let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
        if let Ok(n) = sqlx::query_scalar::<_, f64>("SELECT coalesce(sum(calls), 0)::float8 FROM pg_stat_statements").fetch_one(&mut c).await {
            return Some((n, "statements"));
        }
        let n = sqlx::query_scalar::<_, f64>("SELECT coalesce(sum(xact_commit + xact_rollback), 0)::float8 FROM pg_stat_database")
            .fetch_one(&mut c)
            .await
            .ok()?;
        Some((n, "transactions"))
    })
}

fn db_delta(before: Option<(f64, &'static str)>, after: Option<(f64, &'static str)>) -> Option<(f64, &'static str)> {
    let (initial, unit) = before?;
    let (final_count, final_unit) = after?;
    (unit == final_unit && final_count >= initial).then_some((final_count - initial, unit))
}

fn next_xid(rt: &tokio::runtime::Runtime, url: &str) -> Option<i64> {
    rt.block_on(async {
        let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
        sqlx::query_scalar::<_, i64>("SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint").fetch_one(&mut c).await.ok()
    })
}

fn db_commits(rt: &tokio::runtime::Runtime, url: &str, from: i64, to: i64) -> Option<f64> {
    rt.block_on(async {
        let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM generate_series($1::bigint, $2::bigint - 1) x WHERE txid_status(x) = 'committed'",
        )
        .bind(from)
        .bind(to)
        .fetch_one(&mut c)
        .await
        .ok()
        .map(|n| n as f64)
    })
}

fn deriver_writes(rt: &tokio::runtime::Runtime, url: &str) -> Option<f64> {
    rt.block_on(async {
        let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
        sqlx::query_scalar::<_, f64>(
            "SELECT coalesce(sum(calls), 0)::float8 FROM pg_stat_statements WHERE query ~* \
             '^\\s*(INSERT INTO|UPDATE|DELETE FROM) (derive_progress|rule_lines)\\M'",
        )
        .fetch_one(&mut c)
        .await
        .ok()
    })
}

fn server_stats(pid: u32, file: &std::path::Path) -> Option<serde_json::Value> {
    let read = || std::fs::read(file).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let before = read()?["n"].as_u64()?;
    // A remote cache operator can supply a PID. Never signal a process group.
    let pid = libc::pid_t::try_from(pid).ok().filter(|p| *p > 0)?;
    // SAFETY: kill has no memory preconditions.
    if unsafe { libc::kill(pid, libc::SIGUSR1) } != 0 {
        return None;
    }
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(2) {
        if let Some(v) = read().filter(|v| v["n"].as_u64().is_some_and(|n| n > before)) {
            return Some(v);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    None
}

struct CommitKinds {
    by_kind: Vec<(String, f64)>,
    /// The landings' own: their submits and batches.
    landing: f64,
    /// Work beside the requests: the deriver's, the view keys' fills', the search index's own, pack merges', the landing service's leases and the servers' notices (BUG-2459).
    background: f64,
}

impl CommitKinds {
    fn between(before: &serde_json::Value, after: &serde_json::Value) -> Option<CommitKinds> {
        let (b, a) = (before["commits"].as_object()?, after["commits"].as_object()?);
        let by_kind: Vec<(String, f64)> = a.iter().filter_map(|(k, v)| Some((k.clone(), v.as_f64()? - b.get(k)?.as_f64()?))).collect();
        let sum = |ks: &[&str]| by_kind.iter().filter(|(k, _)| ks.contains(&k.as_str())).map(|(_, v)| v).sum::<f64>();
        Some(CommitKinds {
            landing: sum(&["land_submit", "land_batch"]),
            background: sum(&["derive", "fill", "search", "pack_gc", "land_service", "notice"]),
            by_kind,
        })
    }

    fn aside(&self, landings_gated: bool) -> f64 {
        self.background + if landings_gated { self.landing } else { 0.0 }
    }
}

/// The gates one run missed (`storage-and-cost.md` §9).
pub fn missed_gates(r: &serde_json::Value, background: f64) -> Vec<String> {
    let mut out = Vec::new();
    let mode = r["mode"].as_str().unwrap_or("");
    // In a stepped run the top-level rate describes only the warm-up.
    let high_rate = match r["steps"].as_array().filter(|steps| !steps.is_empty()) {
        Some(steps) => steps.iter().all(|s| s[0].as_f64().is_some_and(|rate| rate >= 500.0)),
        None => r["rate"].as_f64().is_none_or(|rate| rate >= 500.0),
    };
    if mode == "landing" && high_rate {
        let ops = r["ops"].as_f64().unwrap_or(0.0);
        if let Some(c) = r["db_push_commits_per_op"].as_f64().filter(|c| c * ops > GATE_COMMITS_PER_LANDING * ops * 1.02 + 20.0) {
            out.push(format!("landing: {c:.2} database commits per landing, the deriver's aside (gate: {GATE_COMMITS_PER_LANDING})"));
        }
    }
    if matches!(mode, "land" | "branches" | "api") {
        let ops = r["ops"].as_f64().unwrap_or(0.0);
        let over = |c: f64| c * ops > GATE_COMMITS_PER_PUSH * ops * 1.02 + 20.0;
        if let Some(c) = r["db_push_commits_per_op"].as_f64().filter(|c| over(*c) && past_capacity(r).is_none()) {
            out.push(format!("{mode}: {c:.2} database commits per push, the background work's aside (gate: {GATE_COMMITS_PER_PUSH})"));
        }
        let merges = r["branch_merges"].as_f64().unwrap_or(0.0);
        if let Some(c) = r["db_branch_landing_commits_per_landing"].as_f64().filter(|c| c * merges > GATE_COMMITS_PER_BRANCH_LANDING * merges * 1.02 + 20.0) {
            out.push(format!("{mode}: {c:.2} database commits per branch landing (gate: {GATE_COMMITS_PER_BRANCH_LANDING})"));
        }
        if r["object_layout"].as_str() == Some("objects") {
            if let Some(w) = r["storage_push_writes_per_op"].as_f64() {
                match r["uploads_per_op"].as_f64().zip(r["objects_kept_per_op"].as_f64()) {
                    Some((u, k)) if w * ops <= (u + k) * ops * 1.02 + 20.0 => {}
                    Some((u, k)) => out.push(format!(
                        "{mode}: {w:.2} own storage writes per op, the deriver's aside (gate in `objects`: <= {:.2}, uploads {u:.2} + objects kept {k:.2})",
                        u + k
                    )),
                    None => out.push(format!(
                        "{mode}: {w:.2} own storage writes per op in `objects` without `uploads` and `objects_kept` counters"
                    )),
                }
            }
        } else {
            let tries = 1.0 + r["collisions_per_op"].as_f64().unwrap_or(0.0);
            let over = |w: f64| w * ops > GATE_STORAGE_WRITES_PER_PUSH * tries * ops * 1.02 + 20.0;
            if let Some(w) = r["storage_push_writes_per_op"].as_f64().filter(|w| over(*w)) {
                out.push(format!(
                    "{mode}: {:.2} storage writes per push ({w:.2} per landing of {tries:.2} pushes), the deriver's aside (gate: {GATE_STORAGE_WRITES_PER_PUSH})",
                    w / tries
                ));
            }
        }
    }
    if mode == "objects" && r["via"] == "cache" {
        let running = r["cache_running"] == true;
        match r["cache_hit_share"].as_f64() {
            Some(h) if h >= GATE_CACHE_HITS => {}
            None if running => {}
            h => out.push(format!("objects: {} of objects from the cache's store (gate: {:.0} %)", h.map_or("–".into(), |h| format!("{:.2} %", h * 100.0)), GATE_CACHE_HITS * 100.0)),
        }
        match r["cache_peak_mib"].as_f64() {
            Some(m) if m <= GATE_CACHE_MIB => {}
            None if running => {}
            m => out.push(format!("objects: the cache's peak memory {} MiB (gate: {GATE_CACHE_MIB} MiB)", m.map_or("–".into(), |m| format!("{m:.0}")))),
        }
    }
    if mode == "pull" && background == 0.0 && r["db_counted"] == "statements" {
        if let Some(n) = r["db_per_op"].as_f64().filter(|n| *n > GATE_STATEMENTS_PER_WARM_PULL) {
            out.push(format!("pull: {n:.1} statements per up-to-date pull (gate: {GATE_STATEMENTS_PER_WARM_PULL})"));
        }
    }
    out
}

fn past_capacity(r: &serde_json::Value) -> Option<String> {
    if !matches!(r["mode"].as_str(), Some("land" | "api")) {
        return None;
    }
    if let Some(rate) = r["rate"].as_f64() {
        let landed = r["ops_per_s"].as_f64()?;
        return (landed < rate * HELD_SHARE).then(|| format!("{landed:.1} of the {rate} landings a second offered"));
    }
    if r["rate"].as_str() == Some("max") {
        let (clients, projects) = (r["clients"].as_f64()?, r["projects"].as_f64()?);
        return (clients > projects).then(|| format!("{clients} agents on {projects} branch(es), each landing as fast as it is answered"));
    }
    None
}

/// The gates of run `r` that are printed but not graded: the commits a landing costs, at a rate its branch does not hold ([`past_capacity`]). Neither met nor missed.
pub fn not_graded_gates(r: &serde_json::Value) -> Vec<String> {
    let mode = r["mode"].as_str().unwrap_or("");
    match (past_capacity(r), r["db_push_commits_per_op"].as_f64()) {
        (Some(why), Some(c)) => vec![format!(
            "{mode}: {c:.2} database commits per push, not graded past capacity ({why}; {} collisions a landing; gate at a held rate: {GATE_COMMITS_PER_PUSH})",
            r["collisions_per_op"].as_f64().map_or("–".into(), |x| format!("{x:.1}"))
        )],
        _ => Vec::new(),
    }
}

/// A requested metric can be unavailable without the measured commands having failed.
fn unmeasured_gates(r: &serde_json::Value, check_statements: bool) -> Vec<String> {
    let mut out = Vec::new();
    if check_statements && (r["db_counted"] != "statements" || !r["db_per_op"].is_number()) {
        out.push("pull: statements per up-to-date pull unavailable (need pg_stat_statements before and after the run)".into());
    }
    if r["mode"] == "objects" && r["via"] == "cache" && r["cache_running"] == true {
        if r["cache_hit_share"].as_f64().is_none() {
            out.push(format!(
                "objects: the share of objects from the running cache's store (gate: {:.0} %): `local` of `local` + `upstream` in its stats.json, written on SIGUSR1, before and after the run; or run this tool on its machine with --cache-pid and --cache-dir",
                GATE_CACHE_HITS * 100.0
            ));
        }
        if r["cache_peak_mib"].as_f64().is_none() {
            out.push(format!("objects: the running cache's peak memory (gate: {GATE_CACHE_MIB} MiB): VmHWM of its process"));
        }
    }
    out
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[((sorted.len() as f64 - 1.0) * p).round() as usize]
}

fn unique(prefix: &str) -> String {
    format!("{prefix}{}", hex::encode(veil_core::crypto::random_bytes::<4>()))
}

#[allow(clippy::too_many_arguments)]
fn create_project(api: &Api, admin: &Identity, admin_token: &str, agent: &str, more: &[(String, String)], seed: usize, protected: bool, mix: bool) -> Result<String> {
    let name = unique("load-");
    let deadline = Instant::now() + SETUP_DEADLINE;
    let post = |path: String, what: &str, body: serde_json::Value| setup(what, deadline, || api.post_json(Some(admin_token), &path, &body));
    post(format!("/v1/projects/{name}"), "create project", json!({}))?;
    post(format!("/v1/projects/{name}/groups/agents"), "create group", json!({}))?;
    post(format!("/v1/projects/{name}/groups/agents/members"), "add agent", json!({"people": [agent]}))?;
    for chunk in more.chunks(50) {
        let names: Vec<&str> = chunk.iter().map(|(n, _)| n.as_str()).collect();
        post(format!("/v1/projects/{name}/groups/agents/members"), "add agents", json!({"people": names}))?;
    }
    let mut objects = Vec::new();
    let mut put = |o: Object| {
        let raw = o.encode_with(TreeEncoding::Binary);
        let id = ObjectId::hash(&raw);
        objects.push((id, raw));
        id
    };
    let file = |name: &str, id: ObjectId, size: u64| TreeEntry {
        name: name.into(),
        kind: EntryKind::File,
        id,
        size,
        executable: false,
        visibility: Visibility::Public,
    };
    let policy = b"w/  agents\n".to_vec();
    let readme = b"agents land here\n".to_vec();
    let (pl, rl) = (policy.len() as u64, readme.len() as u64);
    let policy = put(Object::Blob(policy));
    let readme = put(Object::Blob(readme));
    let mut w = Tree::default();
    w.insert(file("README", readme, rl));
    if seed > 0 {
        let mut st = Tree::default();
        for i in 0..seed {
            let mut body = format!("seed file {i} of {name}\n").into_bytes();
            body.resize(4096, b'.');
            let id = put(Object::Blob(body));
            st.insert(file(&format!("f{i:05}"), id, 4096));
        }
        let st = put(Object::Tree(st));
        w.insert(TreeEntry::dir("seed", st));
    }
    if mix {
        let body: String = (0..MIX_SLOTS).map(|j| format!("slot {j:05} 0\n-\n-\n-\n")).collect();
        let mut st = Tree::default();
        for i in 0..MIX_SHARED {
            let b = format!("shared file {i}\n-\n{body}").into_bytes();
            let size = b.len() as u64;
            let id = put(Object::Blob(b));
            st.insert(file(&format!("s{i}"), id, size));
        }
        let st = put(Object::Tree(st));
        w.insert(TreeEntry::dir("shared", st));
    }
    let w = put(Object::Tree(w));
    let mut root = Tree::default();
    if protected {
        let rules = b"[branches.main]\nprotected = true\n\n[review]\nlow = { approvals = 0 }\nnormal = { approvals = 0 }\nhigh = { approvals = 0 }\n".to_vec();
        let size = rules.len() as u64;
        let id = put(Object::Blob(rules));
        root.insert(file(".veilrules", id, size));
    }
    root.insert(file(".veilpolicy", policy, pl));
    root.insert(TreeEntry::dir("w", w));
    let root = put(Object::Tree(root));
    let snap = put(signed_snapshot(root_snapshot_id(), root, "load test".into(), "admin", admin));
    let mut frames = Vec::new();
    for (id, raw) in &objects {
        put_frame(&mut frames, id, raw);
    }
    let up = setup("upload", deadline, || api.post(Some(admin_token), &format!("/v1/projects/{name}/objects"), &frames, false))?;
    let up: serde_json::Value = serde_json::from_slice(&up.body)?;
    let receipts = objects
        .iter()
        .zip(up["receipts"].as_array().ok_or_else(|| anyhow!("no receipts"))?)
        .map(|((id, _), r)| (*id, r.as_str().unwrap_or_default().to_string()))
        .collect();
    let req = PushRequest {
        updates: vec![BranchUpdate {
            branch: "main".into(),
            expected: None,
            new: Some(snap),
        }],
        force: false,
        receipts,
        ..Default::default()
    };
    let r = setup("first push", deadline, || api.post_json(Some(admin_token), &format!("/v1/projects/{name}/push"), &req))?;
    let res: PushResult = serde_json::from_slice(&r.body)?;
    if !res.results.first().is_some_and(|b| b.ok) {
        bail!("first push refused: {}", String::from_utf8_lossy(&r.body));
    }
    Ok(name)
}

struct Ctx<'a> {
    base: &'a str,
    ca: Option<&'a str>,
    admin: &'a Identity,
    admin_token: &'a str,
    agent: &'a Identity,
    agent_name: &'a str,
    agent_token: &'a str,
    /// `--people`: the other people's names and tokens.
    more: &'a [(String, String)],
    server_pid: Option<u32>,
    stats: Option<(&'a tokio::runtime::Runtime, &'a str)>,
    /// The server this tool started, and the file its `SIGUSR1` writes.
    server_stats: Option<(u32, PathBuf)>,
}

type Schedule = Arc<Mutex<mpsc::Receiver<Instant>>>;

struct CacheAt {
    https: String,
    /// Its certificate (PEM), when self-signed.
    ca: Option<String>,
    /// Its process, for its CPU and peak memory, and its `stats.json` (written when the process is signalled): both, for its counters. Unknown for a running cache on another machine.
    pid: Option<u32>,
    stats: Option<PathBuf>,
    /// Not started here: what this tool cannot read of it is reported as not measured.
    running: bool,
}

impl CacheAt {
    fn started(c: &crate::server::CacheProc) -> Result<CacheAt> {
        Ok(CacheAt {
            https: c.https(),
            ca: Some(std::fs::read_to_string(&c.cert)?),
            pid: Some(c.pid()),
            stats: Some(c.dir.join("stats.json")),
            running: false,
        })
    }

    fn running(url: &str, ca: Option<String>, pid: Option<u32>, dir: Option<&std::path::Path>) -> CacheAt {
        CacheAt {
            https: url.trim_end_matches('/').to_string(),
            ca,
            pid,
            stats: dir.map(|d| d.join("stats.json")),
            running: true,
        }
    }

    fn counters(&self) -> Option<serde_json::Value> {
        server_stats(self.pid?, self.stats.as_ref()?)
    }
}

fn secondary_agent<'a>(cx: &'a Ctx<'_>, project: &str, dir: Vec<String>, c: &'a Counters) -> Option<Agent<'a>> {
    let api = match Api::new(cx.base, cx.ca) {
        Ok(api) => api,
        Err(e) => {
            c.error(&e);
            return None;
        }
    };
    let mut agent = Agent {
        api,
        token: cx.agent_token,
        identity: cx.agent,
        project: project.to_owned(),
        dir,
        branch: "main".into(),
        exists: false,
        start: "main".into(),
        came_back: Default::default(),
        clone: Held::default(),
        files: 0,
        pushes: 0,
        c,
        objects: None,
        mix: false,
        merge_every: 0,
    };
    let _ = agent.pull();
    Some(agent)
}

// Each worker owns a sender until setup finishes, even on early return.
// The coordinator holds the mutex until all senders are gone. A failed
// spawn drops that lock with false, releasing all workers before scope joins.
fn wait_for_start(setup: mpsc::Sender<()>, start: &Mutex<bool>) -> bool {
    drop(setup);
    *start.lock().unwrap()
}

fn schedule(from: Instant, until: Instant, rate: Rate, offer: &mut impl FnMut(Instant)) {
    if let Rate::PerSecond(r) = rate {
        let gap = Duration::from_secs_f64(1.0 / r);
        let mut at = from;
        while at < until {
            if let Some(wait) = at.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
            offer(at);
            if until - at <= gap {
                break;
            }
            at += gap;
        }
    }
    std::thread::sleep(until.saturating_duration_since(Instant::now()));
}

fn run_one(cx: &Ctx<'_>, a: &Args, projects: usize, clients: usize, rate: Rate, cache: Option<&CacheAt>) -> Result<serde_json::Value> {
    let setup = Api::new(cx.base, cx.ca)?;
    let seed = if a.mode == Mode::Objects { SEED_FILES } else { 0 };
    let names: Vec<String> = (0..projects).map(|_| create_project(&setup, cx.admin, cx.admin_token, cx.agent_name, cx.more, seed, a.protected, a.mix)).collect::<Result<_>>()?;
    let log = match (&a.log, a.mode) {
        (Some(p), Mode::Landing) => Some(Mutex::new(
            std::fs::OpenOptions::new().create(true).append(true).open(p).with_context(|| p.display().to_string())?,
        )),
        _ => None,
    };
    let c = Counters { log, ..Default::default() };
    let bg = Counters::default();
    let stop = AtomicBool::new(false);
    let landers = if matches!(a.mode, Mode::Pull | Mode::Objects) && a.background > 0.0 { projects } else { 0 };
    let flood = if a.mode == Mode::Pull { a.flood } else { 0 };
    let flooded = if flood > 0 { Some(create_project(&setup, cx.admin, cx.admin_token, cx.agent_name, &[], seed, false, false)?) } else { None };
    let fl = Counters::default();
    let start = Mutex::new(false);
    let stepped = !a.steps.is_empty();
    let paced = AtomicBool::new(matches!(rate, Rate::PerSecond(_)) || (stepped && a.warmup.is_zero()));
    let queues: Vec<(mpsc::Sender<Instant>, Schedule)> = (0..projects)
        .map(|_| {
            let (tx, rx) = mpsc::channel();
            (tx, Arc::new(Mutex::new(rx)))
        })
        .collect();
    let mut result = json!({});
    let measured_start = std::sync::OnceLock::<Instant>::new();
    let scheduled = AtomicU64::new(0);
    let series_stop = AtomicBool::new(false);
    std::thread::scope(|s| -> Result<()> {
        let mut started = start.lock().unwrap();
        let (setting_up, all_ready) = mpsc::channel();
        for i in 0..clients {
            let p = i % projects;
            let (name, c, stop, rx) = (&names[p], &c, &stop, queues[p].1.clone());
            let (setup, start, paced, measured_start) = (setting_up.clone(), &start, &paced, &measured_start);
            std::thread::Builder::new().stack_size(256 << 10).spawn_scoped(s, move || {
                let mut agent = match Api::new(cx.base, cx.ca) {
                    Ok(api) => Agent {
                        api,
                        token: match i % (cx.more.len() + 1) {
                            k if k > 0 && a.mode == Mode::Landing => &cx.more[k - 1].1,
                            _ => cx.agent_token,
                        },
                        identity: cx.agent,
                        project: name.clone(),
                        dir: vec!["w".into(), format!("g{:02}", (i / projects) / 32), format!("a{:04}", i / projects)],
                        branch: match a.mode {
                            Mode::Branches | Mode::Agents => format!("a/{:04}", i / projects),
                            _ => "main".into(),
                        },
                        exists: false,
                        start: "main".into(),
                        came_back: Default::default(),
                        clone: Held::default(),
                        files: 0,
                        pushes: 0,
                        c,
                        mix: a.mix,
                        merge_every: a.merge_every,
                        objects: match cache {
                            Some(k) => match Api::new(&k.https, k.ca.as_deref()) {
                                Ok(api) => Some(api),
                                Err(e) => {
                                    c.error(&e);
                                    return;
                                }
                            },
                            None => None,
                        },
                    },
                    Err(e) => {
                        c.error(&e);
                        return;
                    }
                };
                let first = match a.mode {
                    Mode::Landing => agent.api.get(agent.token, &agent.path(&veil_core::hub::wire::tips_query(&[]))).and_then(|r| {
                        ok(&r, "tips")?;
                        let tips: Tips = serde_json::from_slice(&r.body)?;
                        let tip = *tips.branches.get("main").ok_or_else(|| anyhow!("no main"))?;
                        agent.clone.tip = Some((tip, tip));
                        Ok(true)
                    }),
                    Mode::Objects => agent.read().map(|_| true),
                    _ => agent.pull(),
                };
                if let Err(e) = first {
                    c.error(&e);
                }
                if !wait_for_start(setup, start) {
                    return;
                }
                if a.mode == Mode::Agents {
                    let plan = Plan { think_s: a.think / a.time_scale, land_every: a.merge_every, subagents: a.subagents };
                    agent.merge_every = 0;
                    agent.live(i, &plan, cx.base, cx.ca, stop);
                    return;
                }
                while !stop.load(Ordering::Relaxed) {
                    let scheduled = if paced.load(Ordering::Relaxed) {
                        let rx = rx.lock().unwrap();
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        match rx.recv_timeout(Duration::from_millis(100)) {
                            Ok(t) => t,
                            Err(_) => continue,
                        }
                    } else {
                        Instant::now()
                    };
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if measured_start.get().is_some_and(|start| scheduled < *start) {
                        continue;
                    }
                    let r = match a.mode {
                        Mode::Pull => agent.pull().map(|moved| u64::from(!moved)),
                        Mode::Land | Mode::Branches => agent.land(scheduled + Duration::from_secs(60)),
                        Mode::Api => agent.land_api(scheduled + Duration::from_secs(60)),
                        Mode::Landing => agent.land_service(scheduled + Duration::from_secs(60)),
                        Mode::Objects => agent.read(),
                        Mode::Agents => unreachable!("an agent of `agents` lives in `Agent::live`"),
                    };
                    let done = Instant::now();
                    if !c.measuring.load(Ordering::Relaxed) || measured_start.get().is_none_or(|start| scheduled < *start) {
                        continue;
                    }
                    match r {
                        Ok(n) => {
                            c.ops.fetch_add(1, Ordering::Relaxed);
                            if matches!(a.mode, Mode::Pull | Mode::Objects) {
                                c.noop.fetch_add(n, Ordering::Relaxed);
                            }
                            c.latencies.lock().unwrap().push((done - scheduled).as_secs_f64() * 1000.0);
                            c.finished_agents.lock().unwrap().insert(i);
                        }
                        Err(e) => {
                            c.error(&e);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })?;
        }
        for (p, name) in names.iter().enumerate().take(landers) {
            let (bg, stop, setup, start) = (&bg, &stop, setting_up.clone(), &start);
            std::thread::Builder::new().stack_size(256 << 10).spawn_scoped(s, move || {
                let dir = vec!["w".into(), "bg".into(), format!("p{p}")];
                let Some(mut agent) = secondary_agent(cx, name, dir, bg) else { return };
                if !wait_for_start(setup, start) {
                    return;
                }
                let gap = Duration::from_secs_f64(1.0 / a.background);
                let mut next = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    match agent.land(next + Duration::from_secs(60)) {
                        Ok(_) => {
                            bg.ops.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => bg.error(&e),
                    }
                    next += gap;
                    if !sleep_until(next, stop) {
                        break;
                    }
                }
            })?;
        }
        for i in 0..flood {
            let (fl, stop, setup, start) = (&fl, &stop, setting_up.clone(), &start);
            let name = flooded.as_ref().expect("a flooded project");
            std::thread::Builder::new().stack_size(256 << 10).spawn_scoped(s, move || {
                let dir = vec!["w".into(), "flood".into(), format!("f{i}")];
                let Some(mut agent) = secondary_agent(cx, name, dir, fl) else { return };
                if !wait_for_start(setup, start) {
                    return;
                }
                while !stop.load(Ordering::Relaxed) {
                    match agent.pull() {
                        Ok(_) => {
                            fl.ops.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            fl.error(&e);
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })?;
        }
        drop(setting_up);
        let _ = all_ready.recv();
        *started = true;
        drop(started);
        let mut project = 0usize;
        let mut offer = |at| {
            let _ = queues[project].0.send(at);
            scheduled.fetch_add(1, Ordering::Relaxed);
            project = (project + 1) % projects;
        };
        let start = Instant::now();
        schedule(start, start + a.warmup, rate, &mut offer);
        if stepped {
            paced.store(true, Ordering::Relaxed);
        }
        let before_server = cx.server_pid.and_then(cpu_of);
        let before_db = db_cpu(a.db_container.as_deref());
        let before_self = cpu_of(std::process::id());
        let before_stmts = cx.stats.and_then(|(rt, url)| db_statements(rt, url));
        let before_xid = cx.stats.and_then(|(rt, url)| next_xid(rt, url));
        let before_deriver = cx.stats.and_then(|(rt, url)| deriver_writes(rt, url));
        let before_server_stats = cx.server_stats.as_ref().and_then(|(pid, f)| server_stats(*pid, f));
        let before_dml = cx.stats.and_then(|(rt, url)| db_writes(rt, url));
        let cache_pid = cache.and_then(|k| k.pid);
        let before_cache = cache.and_then(CacheAt::counters);
        let before_cache_cpu = cache_pid.and_then(cpu_of);
        let cache_window = cache_pid.filter(|pid| crate::server::reset_peak(*pid).is_some());
        let (sent0, received0) = (BYTES_SENT.load(Ordering::Relaxed), BYTES_RECEIVED.load(Ordering::Relaxed));
        let req0 = c.requests.load(Ordering::Relaxed);
        let (flood_ops0, flood_errors0) = (fl.ops.load(Ordering::Relaxed), fl.errors.load(Ordering::Relaxed));
        let t0 = Instant::now();
        measured_start.set(t0).unwrap();
        c.measuring.store(true, Ordering::Relaxed);
        let window_start = unix_ms();
        let series = (a.mode == Mode::Landing).then(|| {
            let (c, scheduled, series_stop) = (&c, &scheduled, &series_stop);
            std::thread::Builder::new().spawn_scoped(s, move || {
                let mut rows = Vec::new();
                let mut last = SeriesPoint::take(cx, c, scheduled, t0);
                let mut due = t0 + SERIES_EVERY;
                loop {
                    let stopping = series_stop.load(Ordering::Relaxed);
                    if !stopping && Instant::now() < due {
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    let now = SeriesPoint::take(cx, c, scheduled, t0);
                    if !stopping || now.at - last.at > 1.0 {
                        rows.push(series_row(cx, c, &last, &now));
                    }
                    if stopping {
                        return rows;
                    }
                    last = now;
                    due += SERIES_EVERY;
                }
            })
        }).transpose().inspect_err(|_| {
            c.measuring.store(false, Ordering::Relaxed);
            stop.store(true, Ordering::Relaxed);
        })?;
        if stepped {
            let mut from = t0;
            for &(r, seconds) in &a.steps {
                let until = from + Duration::from_secs_f64(seconds);
                schedule(from, until, Rate::PerSecond(r), &mut offer);
                from = until;
            }
        } else {
            schedule(t0, t0 + a.duration, rate, &mut offer);
        }
        c.measuring.store(false, Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
        series_stop.store(true, Ordering::Relaxed);
        let elapsed = t0.elapsed().as_secs_f64();
        let window_end = unix_ms();
        let requests = c.requests.load(Ordering::Relaxed) - req0;
        let (sent, received) = (BYTES_SENT.load(Ordering::Relaxed) - sent0, BYTES_RECEIVED.load(Ordering::Relaxed) - received0);
        let series = series.map(|h| h.join().unwrap_or_default());
        let server_cpu = cx.server_pid.and_then(cpu_of).zip(before_server).map(|(b, a)| b - a);
        let db = db_cpu(a.db_container.as_deref()) - before_db;
        let me = cpu_of(std::process::id()).zip(before_self).map(|(b, a)| b - a);
        let db_count = db_delta(before_stmts, cx.stats.and_then(|(rt, url)| db_statements(rt, url)));
        let stmts = db_count.filter(|(_, unit)| *unit == "statements");
        let writes = cx
            .stats
            .and_then(|(rt, url)| Some((rt, url, next_xid(rt, url)?)))
            .zip(before_xid)
            .and_then(|((rt, url, to), from)| db_commits(rt, url, from, to));
        let deriver = cx.stats.and_then(|(rt, url)| deriver_writes(rt, url)).zip(before_deriver).map(|(b, a)| b - a);
        let server_stats = cx.server_stats.as_ref().and_then(|(pid, f)| server_stats(*pid, f)).zip(before_server_stats);
        let stat = |k: &str| server_stats.as_ref().and_then(|(b, a)| Some(b[k].as_f64()? - a[k].as_f64()?));
        let object_layout = server_stats
            .as_ref()
            .and_then(|(b, _)| b["object_layout"].as_str().map(str::to_owned))
            .or_else(|| cx.server_stats.as_ref().and_then(|(_, f)| f.parent().and_then(crate::server::stats_layout)))
            .or_else(|| a.server.object_layout.clone());
        let dml_both = cx.stats.and_then(|(rt, url)| db_writes(rt, url)).zip(before_dml);
        let dml = dml_both.map(|((_, bw), (_, aw))| bw - aw);
        let commit_stmts = dml_both.map(|((bc, _), (ac, _))| bc - ac);
        let commit_kinds = server_stats.as_ref().and_then(|(b, a)| CommitKinds::between(a, b));
        let cache_stats = cache.and_then(CacheAt::counters).zip(before_cache);
        let cstat = |k: &str| cache_stats.as_ref().and_then(|(b, a)| Some(b[k].as_f64()? - a[k].as_f64()?));
        let cache_cpu = cache_pid.and_then(cpu_of).zip(before_cache_cpu).map(|(b, a)| b - a);
        let cache_peak = cache_window.and_then(crate::server::peak_kib);
        let ops = c.ops.load(Ordering::Relaxed) as f64;
        let mut lat = std::mem::take(&mut *c.latencies.lock().unwrap());
        lat.sort_by(|x, y| x.partial_cmp(y).unwrap());
        let per_op = |x: f64| if ops > 0.0 { x / ops } else { f64::NAN };
        let push_commits = writes.map(|w| {
            let aside = match &commit_kinds {
                Some(k) => k.aside(a.mode == Mode::Agents || (a.mode != Mode::Landing && c.merges.load(Ordering::Relaxed) > 0)),
                None => deriver.unwrap_or(0.0),
            };
            per_op((w - aside - stat("pack_row_commits").unwrap_or(0.0)).max(0.0))
        });
        result = json!({
            "mode": match a.mode { Mode::Pull => "pull", Mode::Land => "land", Mode::Branches => "branches", Mode::Api => "api", Mode::Landing => "landing", Mode::Objects => "objects", Mode::Agents => "agents" },
            "projects": projects,
            "clients": clients,
            "rate": match rate { Rate::Max => json!("max"), Rate::PerSecond(r) => json!(r) },
            "seconds": elapsed,
            "ops": ops,
            "ops_per_s": ops / elapsed,
            "p50_ms": percentile(&lat, 0.5),
            "p99_ms": percentile(&lat, 0.99),
            "collisions_per_op": per_op(c.collisions.load(Ordering::Relaxed) as f64),
            "up_to_date_share": (a.mode == Mode::Pull).then(|| per_op(c.noop.load(Ordering::Relaxed) as f64)),
            "busy": c.busy.load(Ordering::Relaxed),
            "agents_finishing": c.finished_agents.lock().unwrap().len(),
            "errors": c.errors.load(Ordering::Relaxed),
            "first_error": c.first_error.lock().unwrap().clone(),
            "requests_per_op": per_op(requests as f64),
            "server_cpu_ms_per_op": server_cpu.map(|x| per_op(x * 1000.0)),
            "server_cores": server_cpu.map(|x| x / elapsed),
            "db_cpu_ms_per_op": per_op(db * 1000.0),
            "db_cores": db / elapsed,
            "db_commits_per_op": writes.map(per_op),
            "db_deriver_writes_per_op": deriver.map(per_op),
            "db_push_commits_per_op": push_commits,
            "db_pack_row_commits_per_op": stat("pack_row_commits").map(per_op),
            "storage_writes_per_op": stat("storage_writes").map(per_op),
            "storage_push_writes_per_op": stat("storage_own_writes").map(per_op),
            "storage_written_bytes_per_op": stat("storage_written_bytes").map(per_op),
            "storage_reads_per_op": stat("storage_reads").map(per_op),
            "session_hit_share": stat("session_hits").zip(stat("session_misses")).map(|(h, m)| h / (h + m)),
            "permission_hit_share": stat("permission_hits").zip(stat("permission_misses")).map(|(h, m)| h / (h + m)),
            "tips_hit_share": stat("tips_hits").zip(stat("tips_misses")).map(|(h, m)| h / (h + m)),
            "object_cache_hit_share": stat("object_cache_hits").zip(stat("object_cache_misses")).map(|(h, m)| h / (h + m)),
            "bytes_sent_per_op": per_op(sent as f64),
            "bytes_received_per_op": per_op(received as f64),
            "db_writes_per_op": dml.map(per_op),
            "load_tool_cores": me.map(|x| x / elapsed),
            "background_landings": bg.ops.load(Ordering::Relaxed),
            "background_errors": bg.errors.load(Ordering::Relaxed),
        });
        result["db_per_op"] = json!(stmts.map(|(n, _)| per_op(n)));
        result["db_counted"] = json!(db_count.map(|(_, w)| w));
        result["db_transactions_per_op"] = json!(db_count.filter(|(_, unit)| *unit == "transactions").map(|(n, _)| per_op(n)));
        result["db_per_request"] = json!(stmts.map(|(n, _)| if requests > 0 { n / requests as f64 } else { f64::NAN }));
        result["object_layout"] = json!(object_layout);
        result["storage_deletes_per_op"] = json!(stat("storage_deletes").map(per_op));
        result["storage_lists_per_op"] = json!(stat("storage_lists").map(per_op));
        result["objects_kept_per_op"] = json!(stat("objects_kept").map(per_op));
        result["uploads_per_op"] = json!(stat("uploads").map(per_op));
        result["window_start_unix_ms"] = json!(window_start);
        result["window_end_unix_ms"] = json!(window_end);
        result["db_commit_statements_per_op"] = json!(commit_stmts.map(per_op));
        result["series"] = json!(series);
        result["steps"] = json!(if stepped { a.steps.clone() } else { Vec::new() });
        result["slowed"] = json!(c.slowed.load(Ordering::Relaxed));
        result["s3_slow_down"] = json!(stat("s3_slow_down"));
        result["s3_gave_up"] = json!(stat("s3_gave_up"));
        result["protected"] = json!(a.protected);
        result["mix"] = json!(a.mix);
        result["people"] = json!(a.people.max(1));
        result["db_commits_by_kind_per_op"] = json!(commit_kinds.as_ref().map(|k| k.by_kind.iter().map(|(n, v)| (n.clone(), json!(per_op(*v)))).collect::<serde_json::Map<_, _>>()));
        result["branch_merges"] = json!(c.merges.load(Ordering::Relaxed));
        let merges = c.merges.load(Ordering::Relaxed) as f64;
        result["db_branch_landing_commits_per_landing"] =
            json!(commit_kinds.as_ref().filter(|_| a.mode != Mode::Landing && merges > 0.0).map(|k| k.landing / merges));
        result["branch_merge_waits"] = json!(c.merge_waits.load(Ordering::Relaxed));
        let ratio = |a: Option<f64>, b: Option<f64>, k: f64| a.zip(b).map(|(a, b)| if b > 0.0 { a / b / k } else { f64::NAN });
        result["landing_batches"] = json!(stat("landing_batches"));
        result["landings_per_batch"] = json!(ratio(stat("landing_landed"), stat("landing_batches"), 1.0));
        result["landing_build_ms_per_op"] = json!(ratio(stat("landing_build_us"), stat("landing_landed"), 1000.0));
        for k in [
            "landing_projected", "landing_attached", "landing_prefilled", "landing_dropped",
            "landing_memo_races", "landing_rechecked", "landing_merging", "landing_conflicts",
        ] {
            result[k] = json!(stat(k));
        }
        for k in ["prepare", "store", "commit", "read", "write_rule", "merge", "conflict", "apply", "recheck", "project"] {
            result[format!("landing_{k}_ms_per_batch")] = json!(ratio(stat(&format!("landing_{k}_us")), stat("landing_batches"), 1000.0));
        }
        if a.mode == Mode::Agents {
            agents_result(&mut result, a, clients, elapsed, &c, commit_kinds.as_ref());
        }
        result["flood"] = json!(flood);
        result["flood_ops_per_s"] = json!((fl.ops.load(Ordering::Relaxed) - flood_ops0) as f64 / elapsed);
        result["flood_errors"] = json!(fl.errors.load(Ordering::Relaxed) - flood_errors0);
        result["flood_first_error"] = json!(fl.first_error.lock().unwrap().clone());
        if a.mode == Mode::Objects {
            result["via"] = json!(if cache.is_some() { "cache" } else { "server" });
            result["cache_running"] = json!(cache.is_some_and(|k| k.running));
            result["objects_per_op"] = json!(per_op(c.noop.load(Ordering::Relaxed) as f64));
            result["cache_hit_share"] = json!(cstat("local").zip(cstat("upstream")).map(|(l, u)| l / (l + u)));
            result["cache_forwarded_per_op"] = json!(cstat("forwarded").map(per_op));
            result["cache_cpu_ms_per_op"] = json!(cache_cpu.map(|x| per_op(x * 1000.0)));
            result["cache_peak_mib"] = json!(cache_peak.map(|k| k as f64 / 1024.0));
            result["cache_stored_mib"] = json!(cache_stats.as_ref().and_then(|(b, _)| b["stored_bytes"].as_f64()).map(|b| b / (1 << 20) as f64));
        }
        Ok(())
    })?;
    if let Some(e) = c.log_error.into_inner() {
        return Err(e).context("writing the landing audit log");
    }
    if let Some((rt, url)) = cx.stats {
        let t = Instant::now();
        let behind = loop {
            let n = derive_behind(rt, url, &names);
            if n != Some(0) && n.is_some() && t.elapsed() < Duration::from_secs(300) {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            break n;
        };
        result["derive_lag_s"] = json!(t.elapsed().as_secs_f64());
        result["derive_behind"] = json!(behind);
    }
    Ok(result)
}

fn agents_result(result: &mut serde_json::Value, a: &Args, clients: usize, elapsed: f64, c: &Counters, commit_kinds: Option<&CommitKinds>) {
    let mut kinds = std::mem::take(&mut *c.kinds.lock().unwrap());
    let mut by_kind = serde_json::Map::new();
    for (&name, k) in &mut kinds {
        k.latencies.sort_by(|x, y| x.partial_cmp(y).unwrap());
        by_kind.insert(
            name.into(),
            json!({
                "ops": k.ops,
                "per_s": k.ops as f64 / elapsed,
                "per_s_uncompressed": k.ops as f64 / elapsed / a.time_scale,
                "p50_ms": percentile(&k.latencies, 0.5),
                "p99_ms": percentile(&k.latencies, 0.99),
                "errors": k.errors,
                "came_back": k.came_back,
                "changes_per_op": k.changes as f64 / k.ops.max(1) as f64,
            }),
        );
    }
    let ops_of = |k: &str| kinds.get(k).map_or(0.0, |k| k.ops as f64);
    let agent_hours = clients as f64 * elapsed * a.time_scale / 3600.0;
    let per = |x: f64, n: f64| if n > 0.0 { x / n } else { f64::NAN };
    let kind = |names: &[&str]| commit_kinds.map(|k| k.by_kind.iter().filter(|(n, _)| names.contains(&n.as_str())).map(|(_, v)| v).sum::<f64>());
    result["kinds"] = json!(by_kind);
    result["think_s"] = json!(a.think);
    result["time_scale"] = json!(a.time_scale);
    result["think_real_s"] = json!(a.think / a.time_scale);
    result["subagents"] = json!(a.subagents);
    result["sub_pushes"] = json!(SUB_PUSHES);
    result["land_every"] = json!(a.merge_every);
    result["agent_hours"] = json!(agent_hours);
    result["landings_per_agent_hour"] = json!(per(ops_of("landing"), agent_hours));
    result["db_commits_per_push"] = json!(kind(&["push"]).map(|n| per(n, ops_of("push"))));
    result["db_commits_per_land"] = json!(kind(&["land_submit", "land_batch"]).map(|n| per(n, ops_of("merge") + ops_of("landing"))));
}

/// `agents`: subagents push this many times before they are merged into their parent's branch.
pub const SUB_PUSHES: u64 = 3;

struct Plan {
    /// Mean think time, real seconds (compressed).
    think_s: f64,
    /// Pushes between landings on `main` (0: never).
    land_every: u64,
    subagents: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Push,
    /// Its subagents' work, merged into its branch.
    Fork,
    /// Its branch onto `main`.
    Land,
}

fn agent_cycle(land_every: u64, subagents: usize) -> Vec<Step> {
    let pushes = if land_every > 0 { land_every } else { 10 };
    let mut steps = Vec::new();
    for k in 0..pushes {
        if subagents > 0 && k == pushes / 2 {
            steps.push(Step::Fork);
        }
        steps.push(Step::Push);
    }
    if land_every > 0 {
        steps.push(Step::Land);
    }
    steps
}

fn think_time(mean_s: f64, u: f64) -> Duration {
    Duration::from_secs_f64(-mean_s * (1.0 - u.clamp(0.0, 1.0 - f64::EPSILON)).ln())
}

fn uniform() -> f64 {
    (u64::from_le_bytes(veil_core::crypto::random_bytes::<8>()) >> 11) as f64 / (1u64 << 53) as f64
}

fn sleep_until(at: Instant, stop: &AtomicBool) -> bool {
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let left = at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

const OP_DEADLINE: Duration = Duration::from_secs(60);

impl<'a> Agent<'a> {
    fn timed(&mut self, kind: &'static str, me: usize, scheduled: Instant, op: impl FnOnce(&mut Self) -> Result<u64>) {
        let before = self.came_back.get();
        let r = op(self);
        self.c.record(kind, me, scheduled, self.came_back.get() - before, r);
    }

    fn land_on(&self, onto: &str, deadline: Instant, delete: bool) -> Result<u64> {
        let (snap, _) = self.clone.tip.ok_or_else(|| anyhow!("nothing to land"))?;
        let mut body = json!({"onto": onto, "snapshot": snap.hex()});
        if delete {
            body["delete_branch"] = json!(self.branch);
        }
        let path = self.path("/land");
        let r = asked_until_answered(
            deadline,
            || {
                self.c.requests.fetch_add(1, Ordering::Relaxed);
                self.api.post_json(Some(self.token), &path, &body)
            },
            || self.came_back.set(self.came_back.get() + 1),
        )?;
        ok(&r, &format!("land onto {onto}"))?;
        let v: serde_json::Value = serde_json::from_slice(&r.body)?;
        if v["state"].as_str() != Some("landed") {
            bail!("did not land onto {onto}: {v}");
        }
        if delete && v["deleted_branch"].as_str() != Some(self.branch.as_str()) {
            bail!("landed onto {onto}, but {} was not deleted: {v}", self.branch);
        }
        Ok(v["landed"].as_array().map_or(0, |l| l.len() as u64))
    }

    fn live(&mut self, me: usize, plan: &Plan, base: &str, ca: Option<&str>, stop: &AtomicBool) {
        let cycle = agent_cycle(plan.land_every, plan.subagents);
        let mut at = ((uniform() * cycle.len() as f64) as usize).min(cycle.len() - 1);
        let mut forks = 0u64;
        loop {
            let scheduled = Instant::now() + think_time(plan.think_s, uniform());
            if !sleep_until(scheduled, stop) {
                return;
            }
            let deadline = scheduled + OP_DEADLINE;
            match cycle[at] {
                Step::Fork | Step::Land if !self.exists => self.timed("push", me, scheduled, |a| a.land(deadline).map(|_| 0)),
                Step::Push => self.timed("push", me, scheduled, |a| a.land(deadline).map(|_| 0)),
                Step::Land => self.timed("landing", me, scheduled, |a| a.land_on("main", deadline, false)),
                Step::Fork => {
                    forks += 1;
                    let parent = self.branch.clone();
                    std::thread::scope(|s| {
                        for j in 0..plan.subagents {
                            let api = match Api::new(base, ca) {
                                Ok(api) => api,
                                Err(e) => {
                                    self.c.record("merge", me, scheduled, 0, Err(e));
                                    continue;
                                }
                            };
                            let mut sub = Agent {
                                api,
                                token: self.token,
                                identity: self.identity,
                                project: self.project.clone(),
                                dir: self.dir.iter().cloned().chain([format!("s{forks}-{j}")]).collect(),
                                branch: format!("{parent}-s{forks}-{j}"),
                                exists: false,
                                start: parent.clone(),
                                came_back: Default::default(),
                                clone: self.clone.clone(),
                                files: 0,
                                pushes: 0,
                                c: self.c,
                                objects: None,
                                mix: false,
                                merge_every: 0,
                            };
                            let parent = &parent;
                            let spawned = std::thread::Builder::new().stack_size(256 << 10).spawn_scoped(s, move || sub.sub_life(me, plan, parent, stop));
                            if let Err(e) = spawned {
                                self.c.record("merge", me, scheduled, 0, Err(e.into()));
                            }
                        }
                    });
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let now = Instant::now();
                    self.timed("pull", me, now, |a| a.pull_by(Some(now + OP_DEADLINE)).map(|_| 0));
                }
            }
            at = (at + 1) % cycle.len();
        }
    }

    fn sub_life(&mut self, me: usize, plan: &Plan, parent: &str, stop: &AtomicBool) {
        let now = Instant::now();
        self.timed("pull", me, now, |a| a.pull_by(Some(now + OP_DEADLINE)).map(|_| 0));
        for _ in 0..SUB_PUSHES {
            let scheduled = Instant::now() + think_time(plan.think_s, uniform());
            if !sleep_until(scheduled, stop) {
                return;
            }
            self.timed("push", me, scheduled, |a| a.land(scheduled + OP_DEADLINE).map(|_| 0));
        }
        let scheduled = Instant::now() + think_time(plan.think_s, uniform());
        if !sleep_until(scheduled, stop) {
            return;
        }
        self.timed("merge", me, scheduled, |a| a.land_on(parent, scheduled + OP_DEADLINE, true));
    }
}

struct SeriesPoint {
    /// Seconds since the measured window began.
    at: f64,
    scheduled: u64,
    ops: u64,
    errors: u64,
    slowed: u64,
    collisions: u64,
    /// How many latencies and waits were recorded so far.
    latencies: usize,
    waits: usize,
    server: Option<serde_json::Value>,
    /// Landings waiting in the server's queue (`queued` or `merging`).
    queue: Option<i64>,
    xid: Option<i64>,
}

impl SeriesPoint {
    fn take(cx: &Ctx<'_>, c: &Counters, scheduled: &AtomicU64, t0: Instant) -> SeriesPoint {
        let queue = cx.stats.and_then(|(rt, url)| {
            rt.block_on(async {
                let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM landing_queue WHERE state IN ('queued', 'merging')").fetch_one(&mut c).await.ok()
            })
        });
        SeriesPoint {
            at: t0.elapsed().as_secs_f64(),
            scheduled: scheduled.load(Ordering::Relaxed),
            ops: c.ops.load(Ordering::Relaxed),
            errors: c.errors.load(Ordering::Relaxed),
            slowed: c.slowed.load(Ordering::Relaxed),
            collisions: c.collisions.load(Ordering::Relaxed),
            latencies: c.latencies.lock().unwrap().len(),
            waits: c.waits.lock().unwrap().len(),
            server: cx.server_stats.as_ref().and_then(|(pid, f)| server_stats(*pid, f)),
            queue,
            xid: cx.stats.and_then(|(rt, url)| next_xid(rt, url)),
        }
    }
}

fn series_row(cx: &Ctx<'_>, c: &Counters, a: &SeriesPoint, b: &SeriesPoint) -> serde_json::Value {
    let dt = (b.at - a.at).max(1e-9);
    let stat = |k: &str| Some(b.server.as_ref()?[k].as_f64()? - a.server.as_ref()?[k].as_f64()?);
    let mut lat: Vec<f64> = c.latencies.lock().unwrap().get(a.latencies..b.latencies).map(<[f64]>::to_vec).unwrap_or_default();
    lat.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let mut waits: Vec<f64> = c.waits.lock().unwrap().get(a.waits..b.waits).map(<[f64]>::to_vec).unwrap_or_default();
    waits.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let landed = stat("landing_landed");
    let commits = cx.stats.zip(a.xid.zip(b.xid)).and_then(|((rt, url), (from, to))| db_commits(rt, url, from, to));
    let per = |x: Option<f64>, n: Option<f64>| x.zip(n).filter(|(_, n)| *n > 0.0).map(|(x, n)| x / n);
    json!({
        "t_s": b.at,
        "offered_per_s": (b.scheduled - a.scheduled) as f64 / dt,
        "landed_per_s": landed.map(|n| n / dt),
        "finished_per_s": (b.ops - a.ops) as f64 / dt,
        "queue": b.queue,
        "p50_ms": percentile(&lat, 0.5),
        "p99_ms": percentile(&lat, 0.99),
        "wait_p50_ms": percentile(&waits, 0.5),
        "wait_p99_ms": percentile(&waits, 0.99),
        "queue_full": stat("landing_queue_full"),
        "merging": stat("landing_merging"),
        "conflicts": stat("landing_conflicts"),
        "errors": b.errors - a.errors,
        "slowed": b.slowed - a.slowed,
        "collisions": b.collisions - a.collisions,
        "batches": stat("landing_batches"),
        "landings_per_batch": per(landed, stat("landing_batches")),
        "commits_per_landing": per(commits, landed),
        "pick_statements": stat("landing_pick_statements"),
        "pick_rows": stat("landing_pick_rows"),
        "review_asks": stat("landing_review_asks"),
    })
}

fn series_text(r: &serde_json::Value, markdown: bool) -> String {
    let Some(rows) = r["series"].as_array().filter(|s| !s.is_empty()) else { return String::new() };
    let cols: [(&str, &str, usize); 19] = [
        ("t (s)", "t_s", 0),
        ("offered/s", "offered_per_s", 0),
        ("landed/s", "landed_per_s", 0),
        ("finished/s", "finished_per_s", 0),
        ("queue", "queue", 0),
        ("p50 ms", "p50_ms", 0),
        ("p99 ms", "p99_ms", 0),
        ("wait p50", "wait_p50_ms", 0),
        ("wait p99", "wait_p99_ms", 0),
        ("told to wait", "slowed", 0),
        ("errors", "errors", 0),
        ("collisions", "collisions", 0),
        ("to merges", "merging", 0),
        ("conflicts", "conflicts", 0),
        ("per batch", "landings_per_batch", 1),
        ("commits/landing", "commits_per_landing", 2),
        ("pick stmts", "pick_statements", 0),
        ("pick rows", "pick_rows", 0),
        ("review asks", "review_asks", 0),
    ];
    let mut out = String::new();
    if markdown {
        out.push_str(&format!("| {} |\n|{}\n", cols.map(|c| c.0).join(" | "), "---:|".repeat(cols.len())));
    } else {
        out.push_str(&format!("      {}\n", cols.map(|c| format!("{:>10}", c.0)).join(" ")));
    }
    for row in rows {
        let cells = cols.map(|c| f(&row[c.1], c.2));
        if markdown {
            out.push_str(&format!("| {} |\n", cells.join(" | ")));
        } else {
            out.push_str(&format!("      {}\n", cells.map(|c| format!("{c:>10}")).join(" ")));
        }
    }
    out
}

const AGENT_KINDS: [(&str, &str); 4] = [
    ("push", "push to one's own branch"),
    ("merge", "subagent merged into its parent's branch"),
    ("landing", "branch landed on `main`"),
    ("pull", "pull or workspace start"),
];

fn statements(r: &serde_json::Value, key: &str) -> String {
    // Older files also placed the transaction fallback in the statement columns.
    if r["db_counted"] == "transactions" { "–".into() } else { f(&r[key], if key == "db_per_op" { 1 } else { 2 }) }
}

fn agents_text(r: &serde_json::Value) -> String {
    if r["mode"] != "agents" {
        return String::new();
    }
    let mut out = format!(
        "Agents at a coding agent's pace: {} agents, think time {} s of agent time on average (exponential), time scale {} \
         (so {} s real; the server carries the load of about {} agents at the real pace, each \
         \"Uncompressed\" rate being these {} agents' at it); each forks {} subagents a cycle ({} pushes each, then merged into its branch, their branch deleted with the merge) and lands its branch on \
         `main` every {} pushes. {} s measured stand for {} agent-hours: {} landings on `main` per agent-hour. \
         Database commits per push {}, per landing (merges and landings on `main`) {}; statements per operation {}.\n\n\
         | Operation | Done (/s) | Uncompressed (/s) | p50 (ms) | p99 (ms) | Changes landed per op | Errors | Told to come back |\n|---|---:|---:|---:|---:|---:|---:|---:|\n",
        r["clients"],
        f(&r["think_s"], 0),
        f(&r["time_scale"], 0),
        f(&r["think_real_s"], 2),
        r["clients"].as_f64().zip(r["time_scale"].as_f64()).map(|(n, t)| format!("{:.0}", n * t)).unwrap_or_else(|| "–".into()),
        r["clients"],
        r["subagents"],
        r["sub_pushes"],
        r["land_every"],
        f(&r["seconds"], 0),
        f(&r["agent_hours"], 1),
        f(&r["landings_per_agent_hour"], 2),
        f(&r["db_commits_per_push"], 2),
        f(&r["db_commits_per_land"], 2),
        statements(r, "db_per_op"),
    );
    for (k, name) in AGENT_KINDS {
        let x = &r["kinds"][k];
        out.push_str(&format!(
            "| {name} | {} | {} | {} | {} | {} | {} | {} |\n",
            f(&x["per_s"], 1),
            f(&x["per_s_uncompressed"], 2),
            f(&x["p50_ms"], 1),
            f(&x["p99_ms"], 1),
            match k {
                "merge" | "landing" => f(&x["changes_per_op"], 1),
                _ => "–".into(),
            },
            x["errors"].as_u64().unwrap_or(0),
            x["came_back"].as_u64().unwrap_or(0),
        ));
    }
    out
}

fn derive_behind(rt: &tokio::runtime::Runtime, url: &str, projects: &[String]) -> Option<i64> {
    rt.block_on(async {
        let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(url).await.ok()?;
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM branches b JOIN projects p ON p.id = b.project_id LEFT JOIN derive_progress d \
             ON d.project_id = b.project_id AND d.branch = b.name WHERE p.name = ANY($1) AND d.through_snapshot IS DISTINCT FROM b.target",
        )
        .bind(projects)
        .fetch_one(&mut c)
        .await
        .ok()
    })
}

pub fn run_all(a: &Args) -> Result<serde_json::Value> {
    if a.flood > 0 && a.mode != Mode::Pull {
        bail!("--flood requires --mode pull");
    }
    if !a.steps.is_empty() && a.mode != Mode::Landing {
        bail!("--steps requires --mode landing");
    }
    if a.background != 0.0 {
        check_rate(a.background).context("--background")?;
    }
    // think_time clamps the uniform draw below 1 by at least EPSILON.
    seconds(-(a.think / a.time_scale) * f64::EPSILON.ln(), "maximum think time", true)?;
    let mut total = Duration::ZERO;
    for &(rate, duration) in &a.steps {
        check_rate(rate).context("--steps")?;
        total = total.checked_add(seconds(duration, "--steps", false)?).context("step durations overflow")?;
    }
    Instant::now().checked_add(total).context("step schedule exceeds clock range")?;
    std::fs::create_dir_all(&a.dir)?;
    let mut _server = None;
    let (base, ca, mut server_pid) = match (&a.url, &a.server.server) {
        (Some(u), _) => (u.clone(), a.ca.as_ref().map(std::fs::read_to_string).transpose()?, None),
        (None, Some(_)) => {
            let s = crate::server::Server::start(&a.server, &a.dir.join("server"), a.db_connections)?;
            let (base, ca, pid) = (s.https(), std::fs::read_to_string(&s.cert)?, s.pid());
            _server = Some(s);
            (base, Some(ca), Some(pid))
        }
        (None, None) => bail!("give --url of a running server, or --server to start one"),
    };
    if a.server_pid.is_some() {
        server_pid = a.server_pid;
    }
    let api = Api::new(&base, ca.as_deref())?;
    let admin = Identity::generate("load-admin");
    let agent = Identity::generate("load-agent");
    let agent_name = unique("agent-");
    let admin_token = api.login(&admin, &unique("admin-"))?;
    let agent_token = api.login(&agent, &agent_name)?;
    let more: Vec<(String, String)> = (1..a.people.max(1))
        .map(|_| {
            let name = unique("agent-");
            Ok((name.clone(), api.login(&Identity::generate("load-agent"), &name)?))
        })
        .collect::<Result<_>>()?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let db_url = a.server.db_url();
    let cx = Ctx {
        base: &base,
        ca: ca.as_deref(),
        admin: &admin,
        admin_token: &admin_token,
        agent: &agent,
        agent_name: &agent_name,
        agent_token: &agent_token,
        more: &more,
        server_pid,
        stats: db_url.as_deref().map(|u| (&rt, u)),
        server_stats: _server.as_ref().map(|s: &crate::server::Server| (s.pid(), a.dir.join("server").join("stats.json"))),
    };
    let rates = match a.mode {
        Mode::Pull | Mode::Objects | Mode::Agents => vec![Rate::Max],
        Mode::Land | Mode::Branches | Mode::Api | Mode::Landing => a.rates.clone(),
    };
    let vias = if a.mode == Mode::Objects { a.vias.clone() } else { vec![false] };
    let mut _cache = None;
    let cache = match (vias.contains(&true), &a.cache_url, &_server, &a.server.server) {
        (false, ..) => None,
        (true, Some(url), ..) => {
            let ca = a.cache_ca.as_ref().map(std::fs::read_to_string).transpose()?;
            Some(CacheAt::running(url, ca, a.cache_pid, a.cache_dir.as_deref()))
        }
        (true, None, Some(s), Some(bin)) => {
            let c = _cache.insert(crate::server::CacheProc::start(bin, s, &a.dir.join("server"), &a.dir.join("cache"))?);
            Some(CacheAt::started(c)?)
        }
        _ => bail!("--via cache needs a running cache (--cache-url) or a server started here (--server)"),
    };
    let mut runs = Vec::new();
    for &via in &vias {
    for &projects in &a.projects {
        for &clients in &a.clients {
            for &rate in &rates {
                let clients = clients.max(projects);
                eprintln!("load: {:?} projects={projects} clients={clients} rate={rate:?}{}", a.mode, if via { " via the cache" } else { "" });
                let mut r = run_one(&cx, a, projects, clients, rate, cache.as_ref().filter(|_| via))?;
                eprintln!("      {}", line(&r));
                eprint!("{}", series_text(&r, false));
                eprint!("{}", agents_text(&r));
                let missed = if a.flood > 0 { Vec::new() } else { missed_gates(&r, a.background) };
                for m in &missed {
                    eprintln!("      GATE MISSED: {m}");
                }
                r["gates_missed"] = json!(missed);
                let check_statements = cx.stats.is_some() && a.mode == Mode::Pull && a.background == 0.0 && a.flood == 0;
                let unmeasured = unmeasured_gates(&r, check_statements);
                for m in &unmeasured {
                    eprintln!("      GATE NOT MEASURED: {m}");
                }
                r["gates_unmeasured"] = json!(unmeasured);
                let not_graded = if a.flood > 0 { Vec::new() } else { not_graded_gates(&r) };
                for m in &not_graded {
                    eprintln!("      GATE NOT GRADED: {m}");
                }
                r["gates_not_graded"] = json!(not_graded);
                runs.push(r);
            }
        }
    }
    }
    let object_layout = runs
        .iter()
        .find_map(|r| r["object_layout"].as_str().map(str::to_owned))
        .or_else(|| _server.as_ref().and_then(|_| crate::server::stats_layout(&a.dir.join("server"))))
        .or_else(|| a.server.object_layout.clone());
    Ok(json!({ "profile": "load", "server": base, "object_layout": object_layout, "runs": runs }))
}

fn line(r: &serde_json::Value) -> String {
    let f = |k: &str| r[k].as_f64().map(|v| format!("{v:.2}")).unwrap_or_else(|| "–".into());
    format!(
        "layout {}, {} ops/s ({} agents finishing), p50 {} ms, p99 {} ms, collisions/op {}, errors {}, told to come back {} (busy {}, branch landings {}), server ms/op {}, db ms/op {}, db/op {}, commits/op {}, writes/op {}, derived {} s later ({} branches behind), storage writes/op {} ({}), reads/op {}, deletes/op {}, lists/op {}, object cache hits {}",
        r["object_layout"].as_str().unwrap_or("–"),
        f("ops_per_s"),
        r["agents_finishing"],
        f("p50_ms"),
        f("p99_ms"),
        f("collisions_per_op"),
        r["errors"],
        r["busy"].as_u64().unwrap_or(0) + r["slowed"].as_u64().unwrap_or(0) + r["branch_merge_waits"].as_u64().unwrap_or(0),
        r["busy"],
        r["branch_merge_waits"],
        f("server_cpu_ms_per_op"),
        f("db_cpu_ms_per_op"),
        f("db_per_op"),
        f("db_commits_per_op"),
        f("db_writes_per_op"),
        f("derive_lag_s"),
        r["derive_behind"],
        f("storage_writes_per_op"),
        f("storage_push_writes_per_op"),
        f("storage_reads_per_op"),
        f("storage_deletes_per_op"),
        f("storage_lists_per_op"),
        f("object_cache_hit_share")
    )
}

/// The runs as a Markdown table.
pub fn markdown(v: &serde_json::Value) -> Result<String> {
    let mut out = String::new();
    let top_layout = v["object_layout"]
        .as_str()
        .or_else(|| v["runs"].as_array().and_then(|rs| rs.iter().find_map(|r| r["object_layout"].as_str())));
    if let Some(l) = top_layout {
        out.push_str(&format!("Object layout: `{l}`.\n\n"));
    }
    let target_rate = |r: &serde_json::Value| {
        if r["steps"].as_array().is_some_and(|s| !s.is_empty()) {
            "stepped".to_string()
        } else {
            r["rate"].as_str().map(str::to_string).unwrap_or_else(|| f(&r["rate"], 2))
        }
    };
    let layout_of = |r: &serde_json::Value| r["object_layout"].as_str().or(top_layout).unwrap_or("–").to_string();
    out.push_str(
        "| Mode | Layout | Projects | Clients | Agents finishing | Target rate (/s) | Done (/s) | p50 (ms) | p99 (ms) | Collisions per landing | Requests per op | Server CPU (ms/op) | Server cores | DB CPU (ms/op) | DB cores | DB statements per op | DB commits per op | DB writes per op | Load tool cores | Errors |\n\
         |---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for r in v["runs"].as_array().ok_or_else(|| anyhow!("no runs"))? {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            r["mode"].as_str().unwrap_or(""),
            layout_of(r),
            r["projects"],
            r["clients"],
            r["agents_finishing"],
            target_rate(r),
            f(&r["ops_per_s"], 1),
            f(&r["p50_ms"], 1),
            f(&r["p99_ms"], 1),
            match r["mode"].as_str() {
                Some("land" | "branches" | "api" | "landing") => f(&r["collisions_per_op"], 2),
                _ => "–".into(),
            },
            f(&r["requests_per_op"], 1),
            f(&r["server_cpu_ms_per_op"], 2),
            f(&r["server_cores"], 1),
            f(&r["db_cpu_ms_per_op"], 2),
            f(&r["db_cores"], 1),
            statements(r, "db_per_op"),
            f(&r["db_commits_per_op"], 2),
            f(&r["db_writes_per_op"], 1),
            f(&r["load_tool_cores"], 1),
            r["errors"],
        ));
    }
    for (index, r) in v["runs"].as_array().into_iter().flatten().enumerate() {
        if r["db_counted"] == "transactions" {
            let count = r.get("db_transactions_per_op").unwrap_or(&r["db_per_op"]);
            out.push_str(&format!("\nRun {} measured {} database transactions per operation. Statement counts were unavailable.\n", index + 1, f(count, 1)));
        }
        if r["ops"].as_f64() == Some(0.0) {
            out.push_str(&format!("\nRun {} was inconclusive because no operations completed.\n", index + 1));
        }
    }
    let flooded: Vec<&serde_json::Value> = v["runs"].as_array().into_iter().flatten().filter(|r| r["flood"].as_u64().unwrap_or(0) > 0).collect();
    if !flooded.is_empty() {
        out.push_str("\n| Quiet projects | Quiet clients | Flood agents (one project) | Flood pulls/s | Flood errors (busy included) | First flood error |\n|---:|---:|---:|---:|---:|---|\n");
        for r in flooded {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                r["projects"],
                r["clients"],
                r["flood"],
                f(&r["flood_ops_per_s"], 1),
                r["flood_errors"],
                r["flood_first_error"].as_str().unwrap_or("–").chars().take(80).collect::<String>()
            ));
        }
    }
    out.push_str(
        "\n| Mode | Layout | Projects | Clients | Target rate (/s) | DB commits per op (the push's own: the deriver's and uploads' aside) | DB statements per op | DB statements per request | Storage writes per op (the deriver's aside) | Storage reads per op | Storage deletes per op | Storage listings per op | KiB stored per op | KiB sent per op | KiB received per op | Session / permission / tips cache hits | Gates not graded (past capacity) | Gates missed | Gates not measured |\n\
         |---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---|---|\n",
    );
    let pct = |x: &serde_json::Value| x.as_f64().filter(|v| v.is_finite()).map(|v| format!("{:.0} %", v * 100.0)).unwrap_or_else(|| "–".into());
    let kib = |x: &serde_json::Value| x.as_f64().filter(|v| v.is_finite()).map(|v| format!("{:.1}", v / 1024.0)).unwrap_or_else(|| "–".into());
    for r in v["runs"].as_array().ok_or_else(|| anyhow!("no runs"))? {
        let missed = r["gates_missed"].as_array().map(|m| m.len()).unwrap_or(0);
        let unmeasured = r["gates_unmeasured"].as_array().map(|m| m.len()).unwrap_or(0);
        let not_graded = r["gates_not_graded"].as_array().map(|m| m.len()).unwrap_or(0);
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} ({}) | {} | {} | {} ({}) | {} | {} | {} | {} | {} | {} | {} / {} / {} | {} | {} | {} |\n",
            r["mode"].as_str().unwrap_or(""),
            layout_of(r),
            r["projects"],
            r["clients"],
            target_rate(r),
            f(&r["db_commits_per_op"], 2),
            f(&r["db_push_commits_per_op"], 2),
            statements(r, "db_per_op"),
            statements(r, "db_per_request"),
            f(&r["storage_writes_per_op"], 1),
            f(&r["storage_push_writes_per_op"], 1),
            f(&r["storage_reads_per_op"], 1),
            f(&r["storage_deletes_per_op"], 1),
            f(&r["storage_lists_per_op"], 2),
            kib(&r["storage_written_bytes_per_op"]),
            kib(&r["bytes_sent_per_op"]),
            kib(&r["bytes_received_per_op"]),
            pct(&r["session_hit_share"]),
            pct(&r["permission_hit_share"]),
            pct(&r["tips_hit_share"]),
            if not_graded == 0 { "none".to_string() } else { format!("**{not_graded}**") },
            if missed == 0 { "none".to_string() } else { format!("**{missed}**") },
            if unmeasured == 0 { "none".to_string() } else { format!("**{unmeasured}**") },
        ));
    }
    let landing: Vec<&serde_json::Value> = v["runs"].as_array().map(|r| r.iter().filter(|r| r["mode"] == "landing").collect()).unwrap_or_default();
    if !landing.is_empty() {
        out.push_str(
            "\n| Landing service: clients | Layout | Target rate (/s) | Done (/s) | Batches | Landings per batch | Prepare (ms/batch) | Build CPU (ms/landing) | Store objects (ms/batch) | Transaction (ms/batch) |\n\
             |---:|---|---:|---:|---:|---:|---:|---:|---:|---:|\n",
        );
        for r in landing {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                r["clients"],
                layout_of(r),
                target_rate(r),
                f(&r["ops_per_s"], 1),
                f(&r["landing_batches"], 0),
                f(&r["landings_per_batch"], 1),
                f(&r["landing_prepare_ms_per_batch"], 1),
                f(&r["landing_build_ms_per_op"], 3),
                f(&r["landing_store_ms_per_batch"], 1),
                f(&r["landing_commit_ms_per_batch"], 1),
            ));
        }
    }
    for r in v["runs"].as_array().into_iter().flatten().filter(|r| r["series"].as_array().is_some_and(|s| !s.is_empty())) {
        out.push_str(&format!(
            "\nTime series, {} clients, {}: a row every {} s (landed: the server's count; finished: answered to an agent).\n\n{}",
            r["clients"],
            match r["steps"].as_array().filter(|s| !s.is_empty()) {
                Some(steps) => format!(
                    "offered {}",
                    steps.iter().map(|s| format!("{}/s for {} s", f(&s[0], 0), f(&s[1], 0))).collect::<Vec<_>>().join(", then ")
                ),
                None => format!("{}/s offered", r["rate"].as_str().map(str::to_string).unwrap_or_else(|| f(&r["rate"], 0))),
            },
            SERIES_EVERY.as_secs(),
            series_text(r, true)
        ));
    }
    for r in v["runs"].as_array().into_iter().flatten().filter(|r| r["mode"] == "agents") {
        out.push_str(&format!("\n{}", agents_text(r)));
    }
    let objects: Vec<&serde_json::Value> = v["runs"].as_array().into_iter().flatten().filter(|r| r["mode"] == "objects").collect();
    if !objects.is_empty() {
        out.push_str(
            "\n| Via | Layout | Projects | Clients | Reads (/s) | Objects per read | p50 (ms) | p99 (ms) | Server CPU (ms/read) | Cache hits | Cache requests to the server per read | Cache CPU (ms/read) | Cache peak (MiB) | Errors |\n\
             |---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
        );
        for r in objects {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                r["via"].as_str().unwrap_or(""),
                layout_of(r),
                r["projects"],
                r["clients"],
                f(&r["ops_per_s"], 1),
                f(&r["objects_per_op"], 0),
                f(&r["p50_ms"], 1),
                f(&r["p99_ms"], 1),
                f(&r["server_cpu_ms_per_op"], 2),
                r["cache_hit_share"].as_f64().map(|h| format!("{:.2} %", h * 100.0)).unwrap_or_else(|| "–".into()),
                f(&r["cache_forwarded_per_op"], 2),
                f(&r["cache_cpu_ms_per_op"], 2),
                f(&r["cache_peak_mib"], 0),
                r["errors"],
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_pull_gate_requires_comparable_statement_samples() {
        let initial = Some((10.0, "statements"));
        assert_eq!(db_delta(initial, Some((16.0, "statements"))), Some((6.0, "statements")));
        assert_eq!(db_delta(initial, Some((20.0, "transactions"))), None);
        assert_eq!(db_delta(initial, None), None);
        assert_eq!(db_delta(initial, Some((9.0, "statements"))), None);
        let mut run = json!({"mode":"pull", "db_per_op":6.0, "db_counted":"transactions"});
        assert!(missed_gates(&run, 0.0).is_empty());
        assert_eq!(unmeasured_gates(&run, true).len(), 1);
        assert!(unmeasured_gates(&run, false).is_empty());
        assert_eq!(statements(&run, "db_per_op"), "–");
        run["db_counted"] = json!("statements");
        assert_eq!(missed_gates(&run, 0.0).len(), 1);
        assert!(unmeasured_gates(&run, true).is_empty());
        run["db_per_op"] = json!(null);
        assert_eq!(unmeasured_gates(&run, true).len(), 1);
    }

    #[test]
    fn landing_cost_uses_measured_rates() {
        let mut run = json!({"mode":"landing", "rate":"max", "steps":[[10,20]], "db_push_commits_per_op":3.0, "ops":100});
        assert!(missed_gates(&run, 0.0).is_empty());
        run["rate"] = json!(10);
        run["steps"] = json!([[1500,120], [500,60]]);
        assert_eq!(missed_gates(&run, 0.0).len(), 1);
    }

    #[test]
    fn pacing_covers_the_last_interval() {
        for invalid in ["NaN", "inf", "-1", "0", "1e12", "1e-50"] {
            assert!(invalid.parse::<Rate>().is_err(), "{invalid}");
        }
        let rate = "0.01".parse::<Rate>().unwrap();
        let start = Instant::now();
        let end = start + Duration::from_millis(2);
        let mut times = Vec::new();
        schedule(start, end, rate, &mut |at| times.push(at));
        assert!(Instant::now() >= end);
        assert_eq!(times, vec![start]);
        assert!(seconds(0.0, "--warmup", true).unwrap().is_zero());
        assert!(seconds(0.0, "--duration", false).is_err());
        assert!(seconds(f64::NAN, "--duration", false).is_err());
    }

    #[test]
    fn worker_leaves_if_setup_aborts_before_release() {
        let gate = Mutex::new(false);
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            let lock = gate.lock().unwrap();
            let worker = s.spawn(|| wait_for_start(tx, &gate));
            let result = rx.recv_timeout(Duration::from_secs(5));
            drop(lock);
            assert_eq!(result, Err(mpsc::RecvTimeoutError::Disconnected));
            assert!(!worker.join().unwrap());
        });
    }

    #[test]
    fn a_landing_log_write_failure_is_recorded() {
        let read_only = std::fs::File::open("/dev/null").unwrap();
        let counters = Counters { log: Some(Mutex::new(read_only)), ..Default::default() };
        counters.log("project", json!({"failed": "fixture"}));
        assert!(counters.log_error.get().is_some());
    }
}
