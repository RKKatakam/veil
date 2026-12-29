//! `vl`'s client for the Veil server (`docs/HUB.md`; milestone S1).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use veil_core::{
    crypto::domains::{SIG_CONTEXT_HUB_DEVICE, SIG_CONTEXT_HUB_LOGIN},
    hub::encoding,
    hub::wire::{
        device_fingerprint, put_frame, vouch_message, AccessInfo, AdminsInfo, BranchUpdate, Challenge, ChallengeRequest, Devices, ErrorBody,
        FetchRequest, GroupChange, GroupInfo, HistoryRequest, LoginRequest, PushRequest, PushResult, Session, Tips, VouchRequest, Want,
    },
    identity::parse_public_identity,
    keychain::KeyRing,
    object::{EntryKind, Object},
    oplog::Tag,
    remote::{apply_remote_tags, Incoming, SyncReport},
    store::ObjectStore,
    Identity, ObjectId, Repo,
};

use crate::ctx::veil_home;

/// A Veil server project URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubUrl {
    /// `host[:port]` as given.
    pub authority: String,
    /// Empty for a bare server URL (`vl login veil://host`).
    pub project: String,
}

impl HubUrl {
    /// `Some` if `s` is a Veil server URL (then `Err` if it is malformed).
    pub fn parse(s: &str) -> Option<Result<HubUrl>> {
        let rest = s.strip_prefix("veil://").or_else(|| s.strip_prefix("https://"))?;
        Some((|| {
            let rest = rest.trim_end_matches('/');
            let (authority, project) = rest.split_once('/').unwrap_or((rest, ""));
            if authority.is_empty() || authority.contains(['@', '?', '#', ' ']) {
                bail!("invalid server URL {s:?}: expected veil://host[:port]/project");
            }
            if project.contains(['/', '?', '#', '%']) || project.chars().any(char::is_whitespace) || matches!(project, "." | "..") {
                bail!("invalid server URL {s:?}: invalid project name");
            }
            Ok(HubUrl {
                authority: authority.to_ascii_lowercase(),
                project: project.to_string(),
            })
        })())
    }

    fn base(&self) -> String {
        format!("https://{}", self.authority)
    }

    fn project_path(&self, rest: &str) -> String {
        format!("/v1/projects/{}{rest}", percent_segment(&self.project))
    }
}

pub fn is_hub_url(s: &str) -> bool {
    HubUrl::parse(s).is_some()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ServerEntry {
    /// The server's certificate (PEM), when it is not signed by a public CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default)]
    expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hub_key: Option<String>,
    /// Devices this device's person confirmed as an admin, by fingerprint (person → signing keys): trusted later, when a rule's key ring is created after the confirmation (`docs/HUB.md` §13.12).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    confirmed: BTreeMap<String, Vec<String>>,
    /// Invites this device made (public key → person): a join under one confirms the joining device for rings created after the invite.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    invites: BTreeMap<String, String>,
    /// Project fingerprints this device confirmed (project → fingerprint): the only `team` key ring of that project it trusts (BUG-845).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    anchors: BTreeMap<String, String>,
    /// Fields this `vl` does not know (a later release's, on the same machine), kept as they are by every rewrite (BUG-1393).
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

#[derive(Default, Serialize, Deserialize)]
struct HubFile {
    #[serde(default)]
    servers: BTreeMap<String, ServerEntry>,
    /// Fields this `vl` does not know, kept as they are (BUG-1393).
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

fn hub_file() -> std::path::PathBuf {
    veil_home().join("hub.json")
}

fn load_file() -> Result<HubFile> {
    match std::fs::read(hub_file()) {
        Ok(b) => Ok(serde_json::from_slice(&b).context("reading $VEIL_HOME/hub.json")?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HubFile::default()),
        Err(e) => Err(e.into()),
    }
}

fn save_file(f: &HubFile) -> Result<()> {
    use std::io::Write;
    let path = hub_file();
    std::fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut file = o.open(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(f)?)?;
    file.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn update_entry(authority: &str, f: impl FnOnce(&mut ServerEntry)) -> Result<()> {
    let lock = hub_file().with_extension("lock");
    std::fs::create_dir_all(lock.parent().unwrap())?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(lock)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: a valid descriptor; released when `lock` is closed.
        while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e).context("locking Hub settings");
            }
        }
    }
    let mut file = load_file()?;
    f(file.servers.entry(authority.to_string()).or_default());
    let r = save_file(&file);
    drop(lock);
    *SERVER_KEYS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    r
}

/// The fingerprint of a full public identity (`4F2A-9C1E-…`): what people compare out of band (`docs/HUB.md` §13.11).
pub fn fingerprint(public_identity: &str) -> Option<String> {
    parse_public_identity(public_identity).ok().and_then(|id| device_fingerprint(&id))
}

/// What this device confirmed on a server as an admin: devices (person → signing keys) and invites (key → person).
pub type Remembered = (BTreeMap<String, Vec<String>>, BTreeMap<String, String>);

/// What this device confirmed on `authority` as an admin. Device-local.
pub fn remembered(authority: &str) -> Result<Remembered> {
    Ok(load_file()?.servers.remove(authority).map(|e| (e.confirmed, e.invites)).unwrap_or_default())
}

/// Remember that this device confirmed `signing_key` as `person`'s device.
pub fn remember_device(authority: &str, person: &str, signing_key: &str) -> Result<()> {
    update_entry(authority, |e| {
        let keys = e.confirmed.entry(person.to_string()).or_default();
        if !keys.iter().any(|k| k == signing_key) {
            keys.push(signing_key.to_string());
        }
    })
}

/// Remember an invite this device made.
pub fn remember_invite(authority: &str, key: &str, person: &str) -> Result<()> {
    update_entry(authority, |e| {
        e.invites.insert(key.to_string(), person.to_string());
    })
}

/// The fingerprint this device confirmed for `project` on `authority`.
pub fn anchor_for(authority: &str, project: &str) -> Result<Option<String>> {
    Ok(load_file()?.servers.remove(authority).and_then(|mut e| e.anchors.remove(project)))
}

/// Remember the fingerprint this device confirmed for `project`.
pub fn set_anchor_for(authority: &str, project: &str, fingerprint: &str) -> Result<()> {
    update_entry(authority, |e| {
        e.anchors.insert(project.to_string(), fingerprint.to_string());
    })
}

/// The signing key of the server at `authority` that this device pinned when it signed in (`hub_key` in `$VEIL_HOME/hub.json`).
pub fn pinned_server_key(authority: &str) -> Result<Option<String>> {
    Ok(load_file()?.servers.get(authority).and_then(|e| e.hub_key.clone()))
}

type ServerKeysStamp = (Option<std::time::SystemTime>, u64, u64);
type ServerKeysCached = (std::path::PathBuf, Option<ServerKeysStamp>, Vec<String>, Arc<Vec<String>>);
static SERVER_KEYS_CACHE: std::sync::Mutex<Option<ServerKeysCached>> = std::sync::Mutex::new(None);

fn hub_file_stamp(path: &Path) -> Option<ServerKeysStamp> {
    let m = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    };
    #[cfg(not(unix))]
    let ino = 0u64;
    Some((m.modified().ok(), m.len(), ino))
}

/// The pinned signing keys of the servers `repo` syncs with (its remotes): a snapshot signed by one is the server's (`vl log` shows `✓server`). `hub.json` is read once per file version for a set of remotes (a log asks for every row); nothing if it cannot be read.
pub fn server_keys(repo: &Repo) -> Arc<Vec<String>> {
    let path = hub_file();
    let stamp = hub_file_stamp(&path);
    let urls: Vec<String> = repo.config().remotes.values().map(|r| r.url.clone()).collect();
    let mut cached = SERVER_KEYS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((cp, cs, of, keys)) = cached.as_ref() {
        if *cp == path && *cs == stamp && *of == urls {
            return keys.clone();
        }
    }
    let file = load_file().unwrap_or_default();
    let mut keys: Vec<String> =
        urls.iter().filter_map(|u| HubUrl::parse(u)?.ok()).filter_map(|u| file.servers.get(&u.authority)?.hub_key.clone()).collect();
    keys.sort();
    keys.dedup();
    let keys = Arc::new(keys);
    *cached = Some((path, stamp, urls, keys.clone()));
    keys
}

/// The servers this device has signed in to (`host:port`), with who it signed in as.
pub fn signed_in_servers() -> Result<Vec<(String, String)>> {
    Ok(load_file()?.servers.into_iter().filter_map(|(a, e)| Some((a, e.person?))).collect())
}

fn agent_config(entry: Option<&ServerEntry>) -> Result<ureq::config::ConfigBuilder<ureq::typestate::AgentScope>> {
    let ca = match std::env::var_os("VEIL_HUB_CA") {
        Some(p) => Some(std::fs::read_to_string(&p).with_context(|| format!("reading VEIL_HUB_CA {}", Path::new(&p).display()))?),
        None => entry.and_then(|e| e.ca.clone()),
    };
    let mut tls = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::Rustls);
    if let Some(pem) = &ca {
        let certs: Vec<ureq::tls::Certificate<'static>> = ureq::tls::parse_pem(pem.as_bytes())
            .filter_map(|i| match i {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if certs.is_empty() {
            bail!("no certificate in the server's CA file");
        }
        tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)));
    }
    Ok(ureq::Agent::config_builder().tls_config(tls.build()).http_status_as_error(false))
}

/// The configuration of an agent for the server at `authority`, trusted as [`Client`] trusts it, holding no session (the Veil daemon's upstream).
pub(crate) fn upstream_agent_config(authority: &str) -> Result<ureq::config::ConfigBuilder<ureq::typestate::AgentScope>> {
    agent_config(load_file()?.servers.get(authority))
}

pub struct Client {
    agent: ureq::Agent,
    pub url: HubUrl,
    identity: Identity,
    token: std::cell::RefCell<Option<String>>,
    /// Signed in before (an entry in hub.json): renew the session silently.
    known: bool,
}

const RETRIES: u32 = 8;
const RETRY_WAIT: Duration = Duration::from_secs(30);
const RETRY_FOR: Duration = Duration::from_secs(120);

struct Waits {
    /// Waits since the request was first sent, or since the server last got on.
    tries: u32,
    since: std::time::Instant,
    /// The last `warming` answer.
    warming: Option<Vec<u8>>,
    /// When the person was last told what the request is waiting for.
    told: Option<std::time::Instant>,
}

impl Waits {
    fn new(now: std::time::Instant) -> Waits {
        Waits { tries: 0, since: now, warming: None, told: None }
    }

    fn next(&mut self, status: u16, body: &[u8], jitter: u64, now: std::time::Instant) -> Option<Duration> {
        if is_warming(status, body) {
            if self.warming.as_deref().is_some_and(|last| last != body) {
                self.tries = 0;
                self.since = now;
            }
            self.warming = Some(body.to_vec());
        }
        let ms = retry_after(status, body, self.tries)?;
        let wait = Duration::from_millis(ms.saturating_add(jitter)).min(RETRY_WAIT);
        if self.tries >= RETRIES || now.duration_since(self.since) + wait > RETRY_FOR {
            return None;
        }
        self.tries += 1;
        Some(wait)
    }

    fn notice(&mut self, status: u16, body: &[u8], now: std::time::Instant) -> Option<String> {
        let queue_full = status == 503 && serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|v| v["code"] == "queue_full");
        if !(is_warming(status, body) || queue_full) || self.told.is_some_and(|t| now.duration_since(t) < Duration::from_secs(10)) {
            return None;
        }
        self.told = Some(now);
        let said = serde_json::from_slice::<serde_json::Value>(body).ok().and_then(|v| v["message"].as_str().map(str::to_string)).unwrap_or_default();
        let said = said.strip_suffix("; try again in a few seconds").unwrap_or(&said);
        let said = match said.rfind(", step ") {
            Some(at) if said.ends_with(')') => format!("{})", &said[..at]),
            _ => said.to_string(),
        };
        Some(format!("waiting for the server: {}", crate::render::safe(&said)))
    }
}

/// Is this answer `503 warming`: the server is preparing the caller's history, and the same request succeeds a little later? [`Client::send`] has waited it out already (BUG-1913): no caller asks again for it.
pub(crate) fn is_warming(status: u16, body: &[u8]) -> bool {
    status == 503 && serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|v| v["code"] == "warming")
}

fn retry_after(status: u16, body: &[u8], tries: u32) -> Option<u64> {
    if !matches!(status, 429 | 503) {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    match v["retry_after_ms"].as_u64() {
        Some(ms) => Some(ms),
        None if v["code"] == "warming" => Some(500 << tries.min(4)),
        None => None,
    }
}

const FETCH_PART_MIN: usize = 1_000;
const FETCH_PART: usize = 2_500;
const FETCH_BYTES: u64 = 8 << 20;
const FETCH_REQUESTS: usize = 8;

fn read_body(resp: ureq::http::Response<ureq::Body>) -> Result<Vec<u8>> {
    let mut body = resp.into_body();
    Ok(body.with_config().limit(ANSWER_LIMIT).read_to_vec()?)
}

const ANSWER_LIMIT: u64 = 4 << 30;

const ACCEPT: &str = "application/x-veil-encoded-frames, application/json";
/// Every request says which repository format this `vl` reads (BUG-1379).
use veil_core::{hub::wire::FORMAT_HEADER, repo::REPO_FORMAT};

/// The objects of an answer of (encoded or plain) frames, each decoded (bounded) and checked against its id.
pub(crate) fn objects_of(body: &[u8]) -> Result<Vec<(ObjectId, Vec<u8>)>> {
    Ok(encoding::read_frames(body, ANSWER_LIMIT)?.into_iter().map(|(id, raw)| (id, raw.into_owned())).collect())
}

struct Decoded {
    bytes: Vec<u8>,
    objects: Vec<std::ops::Range<usize>>,
}

impl Decoded {
    fn of(frames: &[(ObjectId, &[u8])], limit: u64) -> Result<Decoded> {
        let size: u64 = frames.iter().map(|(_, enc)| encoding::decoded_len(enc).unwrap_or(0)).sum();
        let mut d = Decoded { bytes: Vec::with_capacity(size.min(limit).min(256 << 20) as usize), objects: Vec::with_capacity(frames.len()) };
        let mut left = limit;
        for (id, enc) in frames {
            let raw = encoding::decode(id, enc, left.min(veil_core::hub::wire::MAX_FRAME_OBJECT as u64))?;
            left -= raw.len() as u64;
            let start = d.bytes.len();
            d.bytes.extend_from_slice(&raw);
            d.objects.push(start..d.bytes.len());
        }
        Ok(d)
    }

    fn parallel(frames: &[(ObjectId, &[u8])]) -> Result<Vec<Decoded>> {
        let threads = (frames.len() / 256).clamp(1, 8);
        if threads == 1 {
            return Ok(vec![Decoded::of(frames, ANSWER_LIMIT)?]);
        }
        let chunk = frames.len().div_ceil(threads);
        std::thread::scope(|s| {
            let parts: Vec<_> = frames.chunks(chunk).map(|c| s.spawn(move || Decoded::of(c, ANSWER_LIMIT / threads as u64))).collect();
            parts.into_iter().map(|p| p.join().map_err(|_| anyhow!("a decoding thread panicked"))?).collect()
        })
    }
}

impl Client {
    /// This device's identity.
    pub(crate) fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn new(url: &HubUrl, identity: Identity) -> Result<Client> {
        let file = load_file()?;
        let entry = file.servers.get(&url.authority).cloned();
        let agent = agent_config(entry.as_ref())?.timeout_global(Some(Duration::from_secs(600))).build().new_agent();
        let known = entry.as_ref().is_some_and(|e| e.person.is_some());
        let token = entry
            .as_ref()
            .filter(|e| e.expires_at > veil_core::now_millis() + 30_000)
            .and_then(|e| e.token.clone());
        Ok(Client {
            agent,
            url: url.clone(),
            identity,
            token: std::cell::RefCell::new(token),
            known,
        })
    }

    /// Dry runs may use a live session but must not renew or save one.
    pub(crate) fn disable_session_renewal(&mut self) {
        self.known = false;
    }

    /// Remember the server's certificate (a self-signed one, for development).
    pub fn trust_ca(authority: &str, pem: &str) -> Result<()> {
        update_entry(authority, |e| e.ca = Some(pem.to_string()))
    }

    fn error(status: u16, body: &[u8]) -> anyhow::Error {
        match serde_json::from_slice::<ErrorBody>(body) {
            Ok(e) => anyhow!("{} (server: {})", e.message, e.code),
            Err(_) => anyhow!("the server answered HTTP {status}"),
        }
    }

    fn send(&self, method: &str, path: &str, body: Option<(&str, &[u8])>, auth: bool) -> Result<(u16, Vec<u8>)> {
        let mut waits = Waits::new(std::time::Instant::now());
        loop {
            let (status, out) = self.send_once(method, path, body, auth)?;
            let jitter = u64::from(veil_core::crypto::random_bytes::<1>()[0]);
            let now = std::time::Instant::now();
            let Some(wait) = waits.next(status, &out, jitter, now) else { return Ok((status, out)) };
            if let Some(line) = waits.notice(status, &out, now) {
                eprintln!("  {} {line}", crate::render::yellow("note:"));
            }
            std::thread::sleep(wait);
        }
    }

    fn send_once(&self, method: &str, path: &str, body: Option<(&str, &[u8])>, auth: bool) -> Result<(u16, Vec<u8>)> {
        let url = format!("{}{path}", self.url.base());
        let token = if auth { self.token.borrow().clone() } else { None };
        let resp = match (method, body) {
            ("GET", _) => {
                let mut r = self.agent.get(&url).header(FORMAT_HEADER, &REPO_FORMAT.to_string());
                if let Some(t) = &token {
                    r = r.header("authorization", &format!("Bearer {t}"));
                }
                r.call()
            }
            ("POST", body) => {
                let mut r = self.agent.post(&url);
                if let Some(t) = &token {
                    r = r.header("authorization", &format!("Bearer {t}"));
                }
                r = r.header("accept", ACCEPT).header(FORMAT_HEADER, &REPO_FORMAT.to_string());
                match body {
                    Some((ct, b)) => r.header("content-type", ct).send(b),
                    None => r.send_empty(),
                }
            }
            _ => bail!("unsupported Hub method {method}"),
        }
        .with_context(|| format!("connecting to the Veil server at {}", self.url.authority))?;
        let status = resp.status().as_u16();
        Ok((status, read_body(resp)?))
    }

    fn call(&self, method: &str, path: &str, body: Option<(&str, &[u8])>) -> Result<(u16, Vec<u8>)> {
        if self.token.borrow().is_none() && self.known {
            self.login(None)?;
        }
        let (status, out) = self.send(method, path, body, true)?;
        if status == 401 && self.known {
            self.login(None)?;
            return self.send(method, path, body, true);
        }
        Ok((status, out))
    }

    fn ok(&self, method: &str, path: &str, body: Option<(&str, &[u8])>) -> Result<Vec<u8>> {
        let (status, out) = self.call(method, path, body)?;
        if !(200..300).contains(&status) {
            return Err(Self::error(status, &out));
        }
        Ok(out)
    }

    fn json<T: for<'de> Deserialize<'de>>(&self, method: &str, path: &str, req: Option<&impl Serialize>) -> Result<T> {
        let encoded = req.map(|r| serde_json::to_vec(r).unwrap());
        let body = encoded.as_deref().map(|b| ("application/json", b));
        let out = self.ok(method, path, body)?;
        serde_json::from_slice(&out).context("the server's answer")
    }

    /// Sign in with this device's key; `name` registers it as a new person. The server's signing key is pinned at the first sign-in (trust on first use) and never replaced by a session `vl` renews by itself: a server that presents another key is refused (BUG-1910).
    pub fn login(&self, name: Option<&str>) -> Result<Session> {
        Ok(self.sign_in(name, false)?.0)
    }

    /// `vl login`, typed by the person: [`Client::login`], which also accepts a server key other than the pinned one. Returns the key that was pinned before, when it was another.
    pub fn login_pinning(&self, name: Option<&str>) -> Result<(Session, Option<String>)> {
        self.sign_in(name, true)
    }

    fn sign_in(&self, name: Option<&str>, accept_new_key: bool) -> Result<(Session, Option<String>)> {
        let key = self.identity.verifying_hex();
        let challenge_body = serde_json::to_vec(&ChallengeRequest { key: key.clone() })?;
        let (status, out) = self.send(
            "POST",
            "/v1/auth/challenge",
            Some(("application/json", &challenge_body)),
            false,
        )?;
        if status != 200 {
            return Err(Self::error(status, &out));
        }
        let ch: Challenge = serde_json::from_slice(&out)?;
        let hub = self.url.authority.clone();
        let req = LoginRequest {
            signature: self
                .identity
                .sign(SIG_CONTEXT_HUB_LOGIN, &veil_core::hub::wire::login_message(&hub, &ch.challenge)),
            key,
            challenge: ch.challenge,
            hub,
            identity: self.identity.public_id(),
            name: name.map(str::to_string),
        };
        let login_body = serde_json::to_vec(&req)?;
        let (status, out) = self.send("POST", "/v1/auth/login", Some(("application/json", &login_body)), false)?;
        if status != 200 {
            if serde_json::from_slice::<ErrorBody>(&out).is_ok_and(|e| e.code == "device_pending") {
                let fp = fingerprint(&self.identity.public_id()).unwrap_or_default();
                bail!(
                    "the name '{}' is taken. If it is yours, confirm this device ({fp}) on a device you already use:\n    \
                     vl identity confirm {fp} --server veil://{}\n  then run `vl login` here again. Otherwise choose another name.",
                    name.unwrap_or("?"),
                    self.url.authority
                );
            }
            return Err(Self::error(status, &out));
        }
        let s: Session = serde_json::from_slice(&out)?;
        let pinned = pinned_server_key(&self.url.authority)?.filter(|p| *p != s.hub_key);
        if let Some(pinned) = pinned.as_ref().filter(|_| !accept_new_key) {
            bail!(
                "the server at {a} now signs with another key ({new}) than the one this device pinned when it signed in ({old}): not signed in. \
                 If the server's key was replaced on purpose (its data directory was made again), accept the new one with `vl login veil://{a}`; \
                 otherwise this is not the server you signed in to",
                a = self.url.authority,
                new = crate::render::safe(s.hub_key.get(..16).unwrap_or(&s.hub_key)),
                old = crate::render::safe(pinned.get(..16).unwrap_or(pinned)),
            );
        }
        *self.token.borrow_mut() = Some(s.token.clone());
        update_entry(&self.url.authority, |e| {
            e.token = Some(s.token.clone());
            e.expires_at = s.expires_at;
            e.person = Some(s.person.clone());
            e.hub_key = Some(s.hub_key.clone());
        })?;
        Ok((s, pinned))
    }

    /// The branch tips this caller may see; `None` if there is no project they can see.
    pub fn tips(&self) -> Result<Option<Tips>> {
        self.optional_get("/tips")
    }

    /// [`Client::tips`] of `branches` and the default branch only (`tips?branches=`, `docs/HUB.md` §13.41): what a command that needs no other branch asks for, at a cost that does not grow with the project's branches. A server before revision 8 answers in full.
    pub fn tips_of(&self, branches: &[String]) -> Result<Option<Tips>> {
        self.optional_get(&veil_core::hub::wire::tips_query(branches))
    }

    fn optional_get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        let (status, out) = self.call("GET", &self.url.project_path(path), None)?;
        match status {
            200 => Ok(Some(serde_json::from_slice(&out)?)),
            404 => Ok(None),
            s => Err(Self::error(s, &out)),
        }
    }

    /// One background [`Client::tips`] check without waiting out a rate limit (`vl daemon follow`, BUG-1680): returns `(Some(tips), 0)` on `200`, `(None, ms)` on `429` or `503` with `retry_after_ms`, and `(None, 0)` otherwise.
    pub(crate) fn tips_once(&self) -> Result<(Option<Tips>, i64)> {
        if self.token.borrow().is_none() && self.known {
            self.login(None)?;
        }
        let path = self.url.project_path("/tips");
        let (mut status, mut out) = self.send_once("GET", &path, None, true)?;
        if status == 401 && self.known {
            self.login(None)?;
            (status, out) = self.send_once("GET", &path, None, true)?;
        }
        match status {
            200 => Ok((Some(serde_json::from_slice(&out)?), 0)),
            429 | 503 => {
                let ms = serde_json::from_slice::<serde_json::Value>(&out).ok().and_then(|v| v["retry_after_ms"].as_i64()).unwrap_or(5_000).max(5_000);
                Ok((None, ms))
            }
            _ => Ok((None, 0)),
        }
    }

    pub fn create_project(&self) -> Result<Tips> {
        self.json("POST", &self.url.project_path(""), None::<&()>)
    }

    /// The caller's projected history from `tips` down to `stop`: all of it, or one page of at most `limit` snapshots (and every tip on servers of revision 4 or newer).
    pub fn history(&self, tips: Vec<ObjectId>, stop: Vec<ObjectId>, limit: Option<usize>) -> Result<Vec<(ObjectId, Vec<u8>)>> {
        let limit = limit.map(|n| n.max(tips.len()));
        let body = serde_json::to_vec(&HistoryRequest { tips, stop, limit })?;
        let out = self.ok(
            "POST",
            &self.url.project_path("/history"),
            Some(("application/json", &body)),
        )?;
        objects_of(&out)
    }

    /// A request whose status the caller interprets: `Err` only when the server could not be reached (the connection failed or timed out).
    pub(crate) fn post_status(&self, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
        self.call("POST", &self.url.project_path(path), Some(("application/json", &body)))
    }

    /// [`Client::post_status`] of a GET.
    pub(crate) fn get_status(&self, path: &str) -> Result<(u16, Vec<u8>)> {
        self.call("GET", &self.url.project_path(path), None)
    }

    fn fetch_body(&self, snapshot: ObjectId, objects: Vec<Want>) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(&FetchRequest { snapshot, objects })?;
        self.ok(
            "POST",
            &self.url.project_path("/fetch"),
            Some(("application/json", &body)),
        )
    }

    /// The trees of `snapshot` from its root down to folder `path`, and every tree below it, in one request (`subtree`, revision 7, at most the server's bound), by id. Each is taken only where a walk from the snapshot's tree reaches it, and checked against its id there (BUG-1945).
    pub fn subtree(&self, snapshot: ObjectId, path: &str) -> Result<HashMap<ObjectId, Vec<u8>>> {
        let route = format!("/subtree?snapshot={}&path={}", snapshot.hex(), percent(path));
        let body = self.ok("GET", &self.url.project_path(&route), None)?;
        let frames = encoding::split_frames(&body)?;
        let mut out = HashMap::with_capacity(frames.len());
        let mut ids = frames.iter().map(|(id, _)| *id);
        for d in Decoded::parallel(&frames)? {
            for range in d.objects {
                out.insert(ids.next().expect("one id per frame"), d.bytes[range].to_vec());
            }
        }
        Ok(out)
    }

    /// A fetch of many objects, each handed to `f` with its want as its part arrives (BUG-859): `wants` split into parts of about [`FETCH_BYTES`] by the sizes tree entries carry (`sizes`, one per want; 0 where unknown) and at most [`FETCH_PART`] objects (at least [`FETCH_REQUESTS`] parts of a large level), up to [`FETCH_REQUESTS`] of them in flight (the server reads and frames them on several threads). Each part's objects are checked against its wants, in order.
    pub fn fetch_each(&self, snapshot: ObjectId, wants: &[Want], sizes: &[u64], mut f: impl FnMut(&Want, Vec<u8>) -> Result<()>) -> Result<()> {
        let most = match wants.len() < 2 * FETCH_PART_MIN {
            true => wants.len(),
            false => wants.len().div_ceil(FETCH_REQUESTS).clamp(FETCH_PART_MIN, FETCH_PART),
        };
        let mut parts: Vec<std::ops::Range<usize>> = Vec::new();
        let (mut start, mut bytes) = (0, 0u64);
        for (i, size) in sizes.iter().enumerate().take(wants.len()) {
            if i > start && (i - start >= most || bytes.saturating_add(*size) > FETCH_BYTES) {
                parts.push(start..i);
                (start, bytes) = (i, 0);
            }
            bytes = bytes.saturating_add(*size);
        }
        if start < wants.len() {
            parts.push(start..wants.len());
        }
        let mut check = |part: &[Want], body: &[u8]| -> Result<()> {
            let frames = encoding::split_frames(body)?;
            if frames.len() != part.len() {
                bail!("the server sent {} objects for {} asked", frames.len(), part.len());
            }
            if part.iter().zip(&frames).any(|(w, (id, _))| *id != w.id) {
                bail!("the server sent another object than asked");
            }
            let mut wants = part.iter();
            for d in Decoded::parallel(&frames)? {
                for range in d.objects {
                    f(wants.next().expect("one want per frame"), d.bytes[range].to_vec())?;
                }
            }
            Ok(())
        };
        if parts.len() == 1 {
            return check(wants, &self.fetch_body(snapshot, wants.to_vec())?);
        }
        let token = self.token.borrow().clone();
        let url = format!("{}{}", self.url.base(), self.url.project_path("/fetch"));
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (agent, parts) = (&self.agent, &parts);
        std::thread::scope(|s| -> Result<()> {
            let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, Option<Vec<u8>>)>(FETCH_REQUESTS);
            for _ in 0..FETCH_REQUESTS.min(parts.len()) {
                let (tx, url, token, next) = (tx.clone(), &url, &token, &next);
                s.spawn(move || loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = parts.get(i) else { break };
                    let body = (|| -> Option<Vec<u8>> {
                        let body = serde_json::to_vec(&FetchRequest { snapshot, objects: wants[p.clone()].to_vec() }).ok()?;
                        let mut r = agent
                            .post(url)
                            .header("content-type", "application/json")
                            .header("accept", ACCEPT)
                            .header(FORMAT_HEADER, &REPO_FORMAT.to_string());
                        if let Some(t) = token {
                            r = r.header("authorization", &format!("Bearer {t}"));
                        }
                        let resp = r.send(&body[..]).ok()?;
                        (resp.status().as_u16() == 200).then(|| read_body(resp).ok()).flatten()
                    })();
                    if tx.send((i, body)).is_err() {
                        break;
                    }
                });
            }
            drop(tx);
            for _ in 0..parts.len() {
                let (i, body) = rx.recv().map_err(|_| anyhow!("a fetch thread stopped"))?;
                let part = &wants[parts[i].clone()];
                match body {
                    Some(body) => check(part, &body)?,
                    None => check(part, &self.fetch_body(snapshot, part.to_vec())?)?,
                }
            }
            Ok(())
        })
    }

    /// Upload object frames (plain, or encoded for a server of revision 2); the server's answer: stored count, per-object receipts, and from revision 9 the staged pack names (BUG-1150).
    pub fn upload(&self, frames: Vec<u8>) -> Result<veil_core::hub::wire::Uploaded> {
        let out = self.ok("POST", &self.url.project_path("/objects"), Some(("application/octet-stream", &frames)))?;
        Ok(serde_json::from_slice(&out)?)
    }

    /// Push; `Ok(None)` when a branch moved during the push (retry).
    pub fn push(&self, req: &PushRequest) -> Result<Option<PushResult>> {
        let body = serde_json::to_vec(req)?;
        let (status, out) = self.call(
            "POST",
            &self.url.project_path("/push"),
            Some(("application/json", &body)),
        )?;
        match status {
            200 => Ok(Some(serde_json::from_slice(&out)?)),
            409 => Ok(None),
            403 if req.updates.iter().any(|u| u.new.is_none()) => Err(DeletionRefused(Self::error(403, &out).to_string()).into()),
            s => Err(Self::error(s, &out)),
        }
    }

    /// Submit a landing (`POST …/land`, `docs/HUB.md` §13.19).
    pub fn land(&self, req: &veil_core::hub::land::LandRequest) -> Result<veil_core::hub::land::LandResult> {
        self.json("POST", &self.url.project_path("/land"), Some(req))
    }

    pub fn land_status(&self, ticket: &str, wait: bool) -> Result<veil_core::hub::land::LandResult> {
        if ticket.is_empty() || !ticket.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            bail!("not a landing ticket: {}", crate::render::safe(ticket));
        }
        self.json("GET", &self.url.project_path(&format!("/land/{ticket}?wait={wait}")), None::<&()>)
    }

    /// `POST /v1/sessions/agent` (`docs/HUB.md` §13.27).
    pub fn agent_session(&self, req: &veil_core::hub::agent::AgentSessionRequest) -> Result<veil_core::hub::agent::AgentSession> {
        self.json("POST", "/v1/sessions/agent", Some(req))
    }

    /// A commit through the API (`POST …/changes`).
    pub fn change(&self, req: &veil_core::hub::changes::ChangeRequest) -> Result<veil_core::hub::changes::ChangeResult> {
        self.json("POST", &self.url.project_path("/changes"), Some(req))
    }

    pub fn access(&self, path: &str) -> Result<AccessInfo> {
        let q = percent(path);
        self.json("GET", &self.url.project_path(&format!("/access?path={q}")), None::<&()>)
    }

    pub fn groups(&self) -> Result<Vec<GroupInfo>> {
        self.json("GET", &self.url.project_path("/groups"), None::<&()>)
    }

    pub fn group(&self, group: &str, what: &str, people: &[String]) -> Result<GroupInfo> {
        self.json(
            "POST",
            &self.url.project_path(&format!("/groups/{}{what}", percent_segment(group))),
            Some(&GroupChange { people: people.to_vec() }),
        )
    }

    pub fn admins_list(&self) -> Result<AdminsInfo> {
        self.json("GET", &self.url.project_path("/admins"), None::<&()>)
    }

    pub fn admins(&self, what: &str, people: &[String]) -> Result<AdminsInfo> {
        self.json(
            "POST",
            &self.url.project_path(&format!("/admins{what}")),
            Some(&GroupChange { people: people.to_vec() }),
        )
    }

    /// A person's devices and vouches, as the server lists them: never enough on its own to wrap a key (`docs/HUB.md` §13.11). When scoped to a project, browser devices are omitted unless the project has enabled browser secrets.
    pub fn devices(&self, person: &str) -> Result<Devices> {
        let p = percent_segment(person);
        let path = if self.url.project.is_empty() {
            format!("/v1/people/{p}/devices")
        } else {
            format!("/v1/people/{p}/devices?project={}", percent_segment(&self.url.project))
        };
        self.json("GET", &path, None::<&()>)
    }

    /// A person's devices across the whole server (regardless of project browser-secret settings), for `vl identity remove` and `vl identity list`.
    pub fn devices_everywhere(&self, person: &str) -> Result<Devices> {
        self.json("GET", &format!("/v1/people/{}/devices", percent_segment(person)), None::<&()>)
    }

    /// Mint a short-lived single-use browser passkey enrollment code (`vl web`).
    pub fn web_enroll(&self, label: Option<&str>) -> Result<veil_core::hub::web::WebEnrollResponse> {
        let ch: Challenge = self.json("POST", "/v1/auth/challenge", Some(&ChallengeRequest { key: self.identity.verifying_hex() }))?;
        let hub = self.url.authority.clone();
        let req = veil_core::hub::web::WebEnrollRequest {
            label: label.map(str::to_string),
            seconds: None,
            signature: self.identity.sign(
                veil_core::crypto::domains::SIG_CONTEXT_HUB_WEB_ENROLL,
                &veil_core::hub::wire::login_message(&hub, &ch.challenge),
            ),
            challenge: ch.challenge,
            hub,
        };
        self.json("POST", "/v1/sessions/web-enroll", Some(&req))
    }

    /// Vouch, with this device's key, that `device` (a full public identity) is this person's too.
    pub fn vouch(&self, device: &str) -> Result<Devices> {
        let id = parse_public_identity(device)?;
        let msg = vouch_message(&id).ok_or_else(|| anyhow!("that device has no signing key"))?;
        let req = VouchRequest {
            device: device.to_string(),
            signature: self.identity.sign(SIG_CONTEXT_HUB_DEVICE, &msg),
        };
        self.json("POST", "/v1/devices/vouch", Some(&req))
    }

    pub fn rings(&self) -> Result<Vec<KeyRing>> {
        let v: Vec<serde_json::Value> = self.json("GET", &self.url.project_path("/rings"), None::<&()>)?;
        Ok(v.into_iter().filter_map(|r| serde_json::from_value(r).ok()).collect())
    }

    pub fn post_ring(&self, ring: &KeyRing) -> Result<()> {
        let _: serde_json::Value = self.json("POST", &self.url.project_path(&format!("/rings/{}", percent_segment(&ring.scope))), Some(ring))?;
        Ok(())
    }

    /// The server's ring of `scope`, if it has one.
    pub fn ring(&self, scope: &str) -> Result<Option<KeyRing>> {
        let (status, out) = self.call("GET", &self.url.project_path(&format!("/rings/{}", percent_segment(scope))), None)?;
        match status {
            200 => Ok(serde_json::from_slice(&out).ok()),
            404 => Ok(None),
            s => Err(Self::error(s, &out)),
        }
    }

    /// Send a ring; `Ok(Err(why))` if the server refused it as not following its ring (it moved on meanwhile, or diverged): fetch it and decide again.
    pub fn try_post_ring(&self, ring: &KeyRing) -> Result<std::result::Result<(), String>> {
        self.post_with_conflict(&format!("/rings/{}", percent_segment(&ring.scope)), ring)
    }

    /// One of this person's pending devices, by fingerprint.
    pub fn pending_device(&self, person: &str, fingerprint: &str) -> Result<Option<String>> {
        let (status, out) = self.call(
            "GET",
            &format!("/v1/people/{}/pending/{}", percent_segment(person), percent_segment(fingerprint)),
            None,
        )?;
        match status {
            200 => Ok(Some(serde_json::from_slice::<veil_core::hub::wire::PendingDevice>(&out)?.identity)),
            404 => Ok(None),
            s => Err(Self::error(s, &out)),
        }
    }

    pub fn remove_device(&self, device: &str, project: Option<&str>) -> Result<Devices> {
        let req = veil_core::hub::wire::RemoveDevice {
            device: device.to_string(),
            project: project.map(str::to_string),
        };
        self.json("POST", "/v1/devices/remove", Some(&req))
    }

    pub fn create_invite(&self, req: &veil_core::hub::wire::InviteRequest) -> Result<()> {
        let _: veil_core::hub::wire::InviteRequest = self.json("POST", &self.url.project_path("/invites"), Some(req))?;
        Ok(())
    }

    pub fn join(&self, req: &veil_core::hub::wire::JoinRequest) -> Result<veil_core::hub::wire::Joined> {
        self.json("POST", &self.url.project_path("/invites/join"), Some(req))
    }

    /// People whose devices may wait for keys here (a hint).
    pub fn pending_keys(&self) -> Result<Vec<Devices>> {
        self.json("GET", &self.url.project_path("/keys/pending"), None::<&()>)
    }

    /// The secret shares this person makes or receives here (admins: every share of the project), `docs/HUB.md` §13.17.
    pub fn shares(&self) -> Result<Vec<veil_core::secret_share::ShareInfo>> {
        self.json("GET", &self.url.project_path("/shares"), None::<&()>)
    }

    /// Store a new version of a share; `Err(why)` if the server's share moved on meanwhile (409): read it and decide again.
    pub fn put_share(&self, req: &veil_core::secret_share::SharePut) -> Result<std::result::Result<(), String>> {
        self.post_with_conflict("/shares", req)
    }

    fn post_with_conflict(&self, path: &str, req: &impl Serialize) -> Result<std::result::Result<(), String>> {
        let body = serde_json::to_vec(req)?;
        let (status, out) = self.call("POST", &self.url.project_path(path), Some(("application/json", &body)))?;
        match status {
            200 => Ok(Ok(())),
            409 => Ok(Err(Self::error(status, &out).to_string())),
            s => Err(Self::error(s, &out)),
        }
    }

    pub fn remove_share(&self, path: &str, recipient: &str) -> Result<veil_core::secret_share::ShareInfo> {
        let req = veil_core::secret_share::ShareRemove {
            path: path.to_string(),
            recipient: recipient.to_string(),
        };
        self.json("POST", &self.url.project_path("/shares/remove"), Some(&req))
    }

    /// The project's health metrics (`GET …/health`, admins only; S24, `docs/HUB.md` §13.25).
    pub fn health(&self) -> Result<serde_json::Value> {
        self.json("GET", &self.url.project_path("/health"), None::<&()>)
    }

    /// A JSON request under the project (`path` from `/prs…`), for the commands whose answers are plain JSON documents (`vl pr`, S21).
    pub fn project_json(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<serde_json::Value> {
        self.json(method, &self.url.project_path(path), body)
    }

    /// A query route (`GET …/q/ROUTE?PARAMS`, `docs/HUB.md` §13.23): its JSON answer, or the server's error code and message.
    pub fn query(&self, route: &str, params: &[(&str, String)]) -> Result<std::result::Result<serde_json::Value, (String, String)>> {
        let q: Vec<String> = params.iter().map(|(k, v)| format!("{k}={}", percent(v))).collect();
        let (status, out) = self.call("GET", &self.url.project_path(&format!("/q/{route}?{}", q.join("&"))), None)?;
        if (200..300).contains(&status) {
            return Ok(Ok(serde_json::from_slice(&out).context("the server's answer")?));
        }
        match serde_json::from_slice::<ErrorBody>(&out) {
            Ok(e) => Ok(Err((e.code, e.message))),
            Err(_) => Err(Self::error(status, &out)),
        }
    }

    /// Issue a narrowed CI runner session (`POST /v1/sessions/ci`, S19).
    pub fn ci_session(&self, req: &veil_core::hub::ci::CiSessionRequest) -> Result<veil_core::hub::agent::AgentSession> {
        self.json("POST", "/v1/sessions/ci", Some(req))
    }

    /// Record a CI check result (`POST /v1/projects/{p}/checks`, S19).
    pub fn post_check(&self, req: &veil_core::hub::ci::CheckRequest) -> Result<veil_core::hub::ci::CheckResult> {
        self.json("POST", &self.url.project_path("/checks"), Some(req))
    }

    /// List CI checks on a revision (`GET /v1/projects/{p}/checks`, S19).
    pub fn checks(&self, rev: Option<&str>) -> Result<veil_core::hub::ci::ChecksResponse> {
        let path = match rev {
            Some(r) => self.url.project_path(&format!("/checks?rev={}", percent(r))),
            None => self.url.project_path("/checks"),
        };
        self.json("GET", &path, None::<&()>)
    }

    /// The newest tested snapshot on `branch` (`GET /v1/projects/{p}/tested/{branch}`, S19).
    pub fn tested(&self, branch: &str) -> Result<Option<veil_core::hub::ci::TestedTip>> {
        self.optional_get(&format!("/tested/{}", percent_segment(branch)))
    }
}

fn percent(s: &str) -> String {
    percent_encode(s, true)
}

pub(crate) fn percent_encode(s: &str, keep_slash: bool) -> String {
    let mut q = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (keep_slash && b == b'/') {
            q.push(b as char);
        } else {
            q.push_str(&format!("%{b:02X}"));
        }
    }
    q
}

fn percent_segment(s: &str) -> String {
    if s == "." {
        return "%2E".to_string();
    }
    if s == ".." {
        return "%2E%2E".to_string();
    }
    percent_encode(s, false)
}

/// The server revision from which `history` answers pages (`HistoryRequest::limit`), which thin clones need (BUG-1140: revision 3 is S5's read grants).
pub const HISTORY_PAGES: u32 = 4;

/// Prefer a conventional main branch, then an ordinary branch before any embargo.
pub fn checkout_branch<T>(branches: &BTreeMap<String, T>) -> Option<&T> {
    ["main", "trunk", "master"]
        .into_iter()
        .find_map(|name| branches.get(name))
        .or_else(|| branches.iter().find(|(b, _)| veil_core::embargo::embargo_id_of_branch(b).is_none()).map(|(_, t)| t))
        .or_else(|| branches.values().next())
}

fn in_scope(only: Option<&str>, path: &str) -> bool {
    let Some(o) = only else { return true };
    path.is_empty()
        || path == o
        || (path.len() > o.len() && path.starts_with(o) && path.as_bytes()[o.len()] == b'/')
        || (o.len() > path.len() && o.starts_with(path) && o.as_bytes()[path.len()] == b'/')
}

/// Pull from the server into `repo` as remote `remote`: new snapshots, the trees and files they reach (within `only`), the key rings, then the remote tags (with the checks of every pull).
pub fn pull(repo: &mut Repo, remote: &str, client: &Client, only: Option<&str>) -> Result<SyncReport> {
    pull_with(repo, remote, client, only, false)
}

/// [`pull`]; `widen`: in a thin clone, fetch every snapshot and every object they reach into the main store (`vl partial full`), as a full clone holds them.
pub fn pull_with(repo: &mut Repo, remote: &str, client: &Client, only: Option<&str>, widen: bool) -> Result<SyncReport> {
    Ok(pull_moving(repo, remote, client, only, widen, MoveView::No)?.0)
}

/// When a pull also moves a thin clone to its person's current view (BUG-1509).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoveView {
    No,
    /// When the server names a snapshot this clone met under another id (a tip it last pulled, or anything this process read).
    IfChanged,
    /// The command saw the view change: move whatever it finds.
    Always,
}

/// [`pull_with`], and in the same operation (one `vl undo` reverts both) the move to the person's current view `mv` asks for.
pub fn pull_moving(
    repo: &mut Repo,
    remote: &str,
    client: &Client,
    only: Option<&str>,
    widen: bool,
    mv: MoveView,
) -> Result<(SyncReport, Option<veil_core::transaction::ViewMove>)> {
    let tips = client
        .tips()?
        .ok_or_else(|| anyhow!("no project '{}' that you can see on {}", client.url.project, client.url.authority))?;
    crate::thin::remember_grants(&client.url, &tips);
    let own = repo.config().partial.as_ref().is_some_and(|p| p.remote == remote);
    let thin = own && !widen;
    let main_only = widen || (repo.is_partial() && !own);
    if thin && tips.revision < HISTORY_PAGES {
        bail!(
            "the server at {} is older than this vl and cannot serve a thin clone; `vl partial full` makes this a full clone",
            client.url.authority
        );
    }
    let full_clone = !repo.is_partial();
    let mut tx = repo.transaction(format!("pull from {remote}"))?;
    tx.repository_wide();
    let store: Arc<ObjectStore> = tx.repo().store().clone();
    let prefix = format!("{remote}/");
    let stop: Vec<ObjectId> = tx
        .view
        .remote_tags
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(_, v)| *v)
        .filter(|id| store.has(id) && !widen)
        .collect();
    let mut want_tips: Vec<ObjectId> = tips
        .branches
        .values()
        .chain(tips.tested.values())
        .copied()
        .filter(|t| main_only || !store.has(t))
        .collect();
    want_tips.sort();
    want_tips.dedup();
    let root = tx.repo().root_id();
    let empty_tree = tx.repo().snapshot(&root)?.tree;
    let starts_empty = |h: &ObjectId| *h == root || tx.repo().snapshot(h).is_ok_and(|s| s.parents == [root] && s.tree == empty_tree);
    let fresh = stop.is_empty() && tx.view.heads.iter().all(starts_empty);
    let fresh_heads: Vec<ObjectId> = tx.view.heads.iter().copied().collect();
    let have = |id: &ObjectId| match (fresh, main_only) {
        (true, _) => *id == root || *id == empty_tree || fresh_heads.contains(id),
        (false, true) => store.has_main(id),
        (false, false) => store.has(id),
    };
    let mut report = SyncReport::default();
    let mut incoming = Incoming::new(&store);
    let content_store: Arc<ObjectStore> = match thin {
        true => store.cache().expect("a thin clone has a cache").clone(),
        false => store.clone(),
    };
    let mut content = thin.then(|| Incoming::new(&content_store));
    let checked_out = checkout_branch(&tips.branches).copied();
    let limit = store.cache_limit().filter(|_| thin).unwrap_or(u64::MAX);
    let mut content_bytes = 0u64;
    let mut new_snaps = Vec::new();
    let mut pulled_snaps = Vec::new();
    let mut replaces_local = false;
    if !want_tips.is_empty() {
        let first = !tx.view.remote_tags.keys().any(|k| k.starts_with(&prefix));
        let page = thin.then_some(if first { want_tips.len() } else { veil_core::promisor::HISTORY_PAGE });
        let history = client.history(want_tips, stop, page)?;
        let held: Vec<bool> = history.iter().map(|(id, _)| have(id)).collect();
        let read = in_parallel(&history, &held, |(_, raw), held| -> Result<Option<(ObjectId, bool, bool)>> {
            if *held && !main_only {
                return Ok(None);
            }
            let Object::Snapshot(s) = Object::decode(raw)? else {
                bail!("the server sent a non-snapshot in history");
            };
            let local = s.predecessors.iter().any(|p| *p == root || fresh_heads.contains(p));
            Ok(Some((s.tree, s.signature_valid() == Some(true), local)))
        });
        for (((id, raw), held), read) in history.into_iter().zip(held).zip(read) {
            let Some((tree, signed, local)) = read? else { continue };
            replaces_local |= local;
            if !signed && !held {
                report.warnings.push(format!("snapshot {} carries no valid signature", id.short()));
            }
            pulled_snaps.push(id);
            if !thin || Some(id) == checked_out || tips.tested.values().any(|t| *t == id) {
                new_snaps.push((id, tree));
            }
            if !held && incoming.put(id, raw, "")? {
                report.objects_copied += 1;
            }
        }
    }
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut frontier: Vec<(ObjectId, String, ObjectId, u64)> = Vec::new();
    for (snap, tree) in &new_snaps {
        if seen.insert(*tree) && !have(tree) {
            frontier.push((*snap, String::new(), *tree, 0));
        }
    }
    let across = tips.revision >= 1;
    let daemon = thin && crate::thin::daemon_on();
    let roots: HashMap<ObjectId, ObjectId> = new_snaps.iter().copied().collect();
    let parents: std::cell::RefCell<HashMap<ObjectId, ObjectId>> = Default::default();
    let chain_of = |parents: &HashMap<ObjectId, ObjectId>, id: &ObjectId| -> Vec<ObjectId> {
        let mut chain = Vec::new();
        let mut cur = *id;
        while let Some(p) = parents.get(&cur).filter(|_| chain.len() <= veil_core::hub::grant::MAX_CHAIN) {
            chain.push(*p);
            cur = *p;
        }
        chain.reverse();
        chain
    };
    let mut prefetched: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    if thin && fresh && !daemon && tips.revision >= veil_core::hub::wire::SUBTREE_REVISION {
        if let Some((snap, _)) = new_snaps.iter().find(|(s, t)| Some(*s) == checked_out && !have(t)) {
            prefetched = client.subtree(*snap, only.unwrap_or("")).unwrap_or_default();
        }
    }
    while !frontier.is_empty() {
        let next = std::cell::RefCell::new(Vec::new());
        let mut handle = |snap: ObjectId, w: &Want, raw: Vec<u8>| -> Result<()> {
            let obj = Object::decode(&raw)?;
            let mut children = Vec::new();
            match &obj {
                Object::Tree(t) => {
                    for e in &t.entries {
                        let p = if w.path.is_empty() { e.name.clone() } else { format!("{}/{}", w.path, e.name) };
                        if !in_scope(only, &p) {
                            continue;
                        }
                        let size = if e.kind == EntryKind::Dir { 0 } else { e.size };
                        children.push((e.id, p, size));
                    }
                }
                Object::Conflict(c) => children.extend(c.referenced_ids().into_iter().map(|i| (i, w.path.clone(), 0))),
                _ => {}
            }
            for (cid, p, size) in children {
                if seen.insert(cid) && !have(&cid) {
                    if daemon {
                        parents.borrow_mut().insert(cid, w.id);
                    }
                    next.borrow_mut().push((snap, p, cid, size));
                }
            }
            content_bytes += raw.len() as u64;
            if content_bytes > limit {
                bail!(
                    "what this thin clone checks out is larger than its object cache ({}); clone again with a larger \
                     `--cache-size`, or with `--full`",
                    veil_core::promisor::human(limit)
                );
            }
            let written = match content.as_mut() {
                Some(c) => c.put(w.id, raw, &w.path)?,
                None => incoming.put(w.id, raw, &w.path)?,
            };
            if written {
                report.objects_copied += 1;
            }
            Ok(())
        };
        while !prefetched.is_empty() {
            let mut rest = Vec::new();
            let mut took = false;
            for (snap, path, id, size) in frontier.drain(..) {
                match prefetched.remove(&id).filter(|raw| ObjectId::hash(raw) == id) {
                    Some(raw) => {
                        handle(snap, &Want { path, id, snapshot: Some(snap) }, raw)?;
                        took = true;
                    }
                    None => rest.push((snap, path, id, size)),
                }
            }
            frontier = rest;
            if !took {
                break;
            }
            frontier.append(&mut next.borrow_mut());
        }
        let asked: Vec<(ObjectId, Vec<ObjectId>, ObjectId)> = match daemon {
            true => frontier.iter().filter_map(|(snap, _, id, _)| Some((*roots.get(snap)?, chain_of(&parents.borrow(), id), *id))).collect(),
            false => Vec::new(),
        };
        if !asked.is_empty() {
            let mut got = crate::thin::via_daemon(&client.url, client.identity(), &asked);
            if !got.is_empty() {
                let mut rest = Vec::new();
                for (snap, path, id, size) in frontier.drain(..) {
                    match got.remove(&id) {
                        Some(raw) => handle(snap, &Want { path, id, snapshot: Some(snap) }, raw)?,
                        None => rest.push((snap, path, id, size)),
                    }
                }
                frontier = rest;
            }
        }
        frontier.sort_by_key(|f| f.0);
        let mut by_snap: HashMap<ObjectId, (Vec<Want>, Vec<u64>)> = HashMap::new();
        for (snap, path, id, size) in frontier.drain(..) {
            let key = match across {
                true => *by_snap.keys().next().unwrap_or(&snap),
                false => snap,
            };
            let (wants, sizes) = by_snap.entry(key).or_default();
            wants.push(Want { path, id, snapshot: (key != snap).then_some(snap) });
            sizes.push(size);
        }
        for (snap, (wants, sizes)) in by_snap {
            client.fetch_each(snap, &wants, &sizes, |w, raw| handle(w.snapshot.unwrap_or(snap), w, raw))?;
        }
        drop(handle);
        frontier = next.into_inner();
    }
    report.packs_written = incoming.finish()?;
    if let Some(c) = content {
        report.packs_written += c.finish()?;
        store.recount_cache();
        if store.trim_cache()?.full {
            report.warnings.push(format!(
                "the object cache is over its bound ({}) with what is checked out alone; raise it with `vl partial limit SIZE`",
                veil_core::promisor::human(limit)
            ));
        }
    }
    if client.token.borrow().is_some() {
        if let Ok(rings) = client.rings() {
            report.warnings.extend(crate::hub_keys::merge_server_rings(tx.repo().keys(), &client.url, rings)?);
            tx.repo().keys().invalidate();
        }
    }
    for rec in &tips.embargoes {
        report.warnings.extend(tx.repo().keys().merge_embargo(rec)?);
    }
    let tags: Vec<(String, Tag)> = tips
        .branches
        .iter()
        .map(|(n, id)| {
            (
                n.clone(),
                Tag { target: *id, annotation: None },
            )
        })
        .collect();
    let old_tips: Vec<ObjectId> = tx.view.remote_tags.iter().filter(|(k, _)| k.starts_with(&prefix)).map(|(_, v)| *v).collect();
    apply_remote_tags(&mut tx, remote, tags, None, &mut report)?;
    tx.view.remote_tags.retain(|k, _| !(k.starts_with(&prefix) && k.ends_with("@tested")));
    for (n, id) in &tips.tested {
        if store.has(id) {
            tx.view.remote_tags.insert(format!("{remote}/{n}@tested"), *id);
        }
    }
    let moving = match mv {
        MoveView::No => false,
        _ if thin => {
            let mut changed = mv == MoveView::Always || store.view_changed();
            for t in old_tips.iter().filter(|t| !tips.branches.values().any(|n| n == *t)) {
                if changed {
                    break;
                }
                changed = store.current_projection(t)?.is_some_and(|n| n != *t);
            }
            changed
        }
        _ if full_clone && tips.revision >= HISTORY_PAGES => {
            let mut were: Vec<ObjectId> = old_tips.iter().copied().filter(|t| !tips.branches.values().any(|n| n == t)).collect();
            were.sort();
            were.dedup();
            match were.is_empty() {
                true => false,
                false => {
                    let named: HashSet<ObjectId> = client.history(were.clone(), Vec::new(), Some(were.len()))?.into_iter().map(|(id, _)| id).collect();
                    were.iter().any(|t| !named.contains(t))
                }
            }
        }
        _ => false,
    };
    let moved = match moving {
        true => {
            let m = match thin {
                true => tx.move_to_view()?,
                false => {
                    let now: Vec<ObjectId> = tips.branches.values().copied().collect();
                    let current = store.reached_by(&now);
                    let mut servers = store.reached_by(&old_tips);
                    servers.extend(current.iter().copied());
                    tx.move_to_view_from(&FullView { client, store: &store, servers, current, asked: Default::default() })?
                }
            };
            if m.moved > 0 || m.mapped > 0 {
                tx.set_description(format!("pull from {remote}; your access changed: moved {} change(s) to your current view", m.moved));
                let now: Vec<String> = tx
                    .view
                    .tags
                    .iter()
                    .filter(|(n, t)| tx.view.remote_tags.get(&format!("{remote}/{n}")) == Some(&t.target))
                    .map(|(n, _)| format!("tag '{n}' has diverged from {remote}/{n}"))
                    .collect();
                report.warnings.retain(|w| !now.iter().any(|n| w.starts_with(n.as_str())));
            }
            Some(m).filter(|m| m.moved > 0 || m.mapped > 0)
        }
        false => None,
    };
    if moved.is_none() && !(fresh && !replaces_local) {
        supersede_landed(&mut tx, &pulled_snaps, &old_tips)?;
    }
    tx.commit()?;
    Ok((report, moved))
}

fn in_parallel<T: Sync, W: Sync, R: Send>(items: &[T], with: &[W], f: impl Fn(&T, &W) -> R + Sync) -> Vec<R> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    in_chunks(items, with, workers, f)
}

fn in_chunks<T: Sync, W: Sync, R: Send>(items: &[T], with: &[W], workers: usize, f: impl Fn(&T, &W) -> R + Sync) -> Vec<R> {
    let threads = workers.min(items.len() / 256);
    if threads < 2 {
        return items.iter().zip(with).map(|(i, w)| f(i, w)).collect();
    }
    let chunk = items.len().div_ceil(threads);
    let f = &f;
    std::thread::scope(|s| {
        let parts: Vec<_> = items
            .chunks(chunk)
            .zip(with.chunks(chunk))
            .map(|(i, w)| s.spawn(move || i.iter().zip(w).map(|(i, w)| f(i, w)).collect::<Vec<R>>()))
            .collect();
        parts.into_iter().flat_map(|p| p.join().expect("a worker reading history panicked")).collect()
    })
}

fn supersede_landed(tx: &mut veil_core::transaction::Transaction, new_snaps: &[ObjectId], old_tips: &[ObjectId]) -> Result<()> {
    let under = |tx: &veil_core::transaction::Transaction, tips: &[ObjectId], id: &ObjectId| -> Result<bool> {
        for t in tips {
            if t == id || tx.repo().is_ancestor(id, t)? {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let held = |tx: &veil_core::transaction::Transaction, ids: &mut dyn Iterator<Item = ObjectId>| -> Vec<ObjectId> {
        ids.filter(|t| tx.repo().held().snapshot(t).ok().flatten().is_some()).collect()
    };
    for id in new_snaps {
        let Some(s) = tx.repo().held().snapshot(id).ok().flatten() else { continue };
        for p in &s.predecessors {
            let Some(ps) = tx.repo().held().snapshot(p).ok().flatten() else { continue };
            if p == id || ps.change_id != s.change_id || ps.abandoned.is_some() {
                continue;
            }
            let heads = held(tx, &mut tx.view.heads.iter().copied());
            let now = held(tx, &mut tx.view.remote_tags.values().copied());
            let before = held(tx, &mut old_tips.iter().copied());
            if under(tx, &heads, p)? && !under(tx, &now, p)? && !under(tx, &before, p)? && under(tx, &now, id)? {
                tx.supersede(*p, *id)?;
            }
        }
    }
    Ok(())
}

struct FullView<'a> {
    client: &'a Client,
    store: &'a ObjectStore,
    servers: HashSet<ObjectId>,
    current: HashSet<ObjectId>,
    asked: std::cell::RefCell<HashMap<ObjectId, Option<ObjectId>>>,
}

impl veil_core::transaction::ViewSource for FullView<'_> {
    fn is_servers(&self, s: &ObjectId) -> veil_core::Result<bool> {
        Ok(self.servers.contains(s))
    }

    fn current_projection(&self, s: &ObjectId) -> veil_core::Result<Option<ObjectId>> {
        if self.current.contains(s) {
            return Ok(Some(*s));
        }
        if let Some(n) = self.asked.borrow().get(s) {
            return Ok(*n);
        }
        let page = self
            .client
            .history(vec![*s], Vec::new(), Some(1))
            .map_err(|e| veil_core::VeilError::Unavailable(format!("asking the server for your current view: {e:#}")))?;
        let n = page.into_iter().next().map(|(id, _)| id).filter(|id| self.current.contains(id) && self.store.has(id));
        self.asked.borrow_mut().insert(*s, n);
        Ok(n)
    }
}

/// The tree without the selected directory and the siblings left hidden on
/// each level of its path. Both form the initial partial checkout journal.
pub fn without(store: &ObjectStore, tree: ObjectId, only: &str) -> Result<(ObjectId, Vec<veil_core::VPath>)> {
    fn go(store: &ObjectStore, tree: ObjectId, path: &str, dir: &str, hidden: &mut Vec<veil_core::VPath>) -> Result<ObjectId> {
        let (name, rest) = path.split_once('/').map_or((path, None), |(a, b)| (a, Some(b)));
        let mut t = (*store.tree(&tree)?).clone();
        for e in &mut t.entries {
            let p = if dir.is_empty() { e.name.clone() } else { format!("{dir}/{}", e.name) };
            if e.name != name {
                hidden.push(veil_core::VPath::new(&p)?);
            } else if let Some(rest) = rest.filter(|_| e.kind == EntryKind::Dir) {
                e.id = go(store, e.id, rest, &p, hidden)?;
            }
        }
        if rest.is_none() {
            t.entries.retain(|e| e.name != name);
        }
        Ok(store.put_tree(&t)?)
    }
    let mut hidden = Vec::new();
    let id = go(store, tree, only, "", &mut hidden)?;
    Ok((id, hidden))
}

fn named_ids(store: &ObjectStore, e: &veil_core::TreeEntry) -> Result<Vec<ObjectId>> {
    let mut out = vec![e.id];
    if e.kind == EntryKind::Conflict {
        if let Object::Conflict(c) = store.get(&e.id)? {
            out.extend(c.referenced_ids());
        }
    }
    Ok(out)
}

/// The objects a push introduces, each handed to `emit` once: every new snapshot and, at each path where its tree differs from all of its parents' (the trees down to that path, and what the entry there names that no parent's entry at that path names). That is what the server asks an upload receipt for (`docs/HUB.md` §13, check 7; BUG-824), and nothing more.
pub struct Introduced<'a, F: FnMut(ObjectId, Vec<u8>) -> Result<()>> {
    store: &'a ObjectStore,
    emit: F,
    sent: HashSet<ObjectId>,
    walked: HashSet<(ObjectId, Vec<ObjectId>)>,
}

impl<'a, F: FnMut(ObjectId, Vec<u8>) -> Result<()>> Introduced<'a, F> {
    pub fn new(store: &'a ObjectStore, emit: F) -> Self {
        Introduced { store, emit, sent: HashSet::new(), walked: HashSet::new() }
    }

    fn send(&mut self, id: ObjectId, raw: Option<Vec<u8>>, path: &str) -> Result<()> {
        if self.sent.insert(id) {
            let raw = match raw {
                Some(r) => r,
                None => self.store.get_raw(&id).with_context(|| format!("reading {}", if path.is_empty() { "/" } else { path }))?,
            };
            (self.emit)(id, raw)?;
        }
        Ok(())
    }

    /// New snapshot `id`, whose parents' trees are `parents`.
    pub fn snapshot(&mut self, id: ObjectId, tree: ObjectId, mut parents: Vec<ObjectId>) -> Result<()> {
        self.send(id, None, "")?;
        parents.sort();
        parents.dedup();
        if !parents.contains(&tree) && !self.tree(tree, parents, "")? {
            self.send(tree, None, "")?;
        }
        Ok(())
    }

    fn as_tree(&self, id: &ObjectId) -> Result<Option<(Arc<veil_core::Tree>, Vec<u8>)>> {
        let raw = self.store.get_raw(id)?;
        match Object::tree_encoding(&raw) {
            Some(_) => Ok(Some((self.store.tree_object(id)?, raw))),
            None => Ok(None),
        }
    }

    fn tree(&mut self, tree: ObjectId, parents: Vec<ObjectId>, path: &str) -> Result<bool> {
        let key = (tree, parents);
        if self.walked.contains(&key) {
            return Ok(true);
        }
        let Some((t, raw)) = self.as_tree(&tree).with_context(|| format!("reading {}", if path.is_empty() { "/" } else { path }))? else {
            return Ok(false);
        };
        let (tree, parents) = key.clone();
        self.walked.insert(key);
        self.send(tree, Some(raw), path)?;
        let mut ptrees = Vec::new();
        for p in &parents {
            ptrees.extend(self.as_tree(p)?.map(|(t, _)| t));
        }
        for e in &t.entries {
            let p = if path.is_empty() { e.name.clone() } else { format!("{path}/{}", e.name) };
            let before: Vec<&veil_core::TreeEntry> = ptrees.iter().filter_map(|pt| pt.get(&e.name)).collect();
            let mut walked = false;
            if e.kind == EntryKind::Dir {
                if before.iter().any(|pe| pe.id == e.id) {
                    continue;
                }
                let mut sub: Vec<ObjectId> = before.iter().filter(|pe| pe.kind == EntryKind::Dir).map(|pe| pe.id).collect();
                sub.sort();
                sub.dedup();
                walked = self.tree(e.id, sub, &p)?;
            } else if before.iter().any(|pe| pe.id == e.id && pe.kind == e.kind) {
                continue;
            } else if veil_core::secret_share::personal_key(&p) {
                bail!("'{}' is a personal private key: it never leaves your device", crate::render::safe(&p));
            }
            let mut known = HashSet::new();
            for pe in &before {
                known.extend(named_ids(self.store, pe)?);
            }
            for id in named_ids(self.store, e)? {
                if !(walked && id == e.id) && !known.contains(&id) {
                    self.send(id, None, &p)?;
                }
            }
        }
        Ok(true)
    }
}

#[derive(Default)]
struct UploadedProof {
    count: usize,
    receipts: BTreeMap<ObjectId, String>,
    packs: Vec<String>,
    uploaded_embargoes: HashSet<String>,
}

struct Uploads<'a> {
    client: &'a Client,
    compress: bool,
    use_packs: bool,
    frames: Vec<u8>,
    ids: Vec<ObjectId>,
    count: usize,
    receipts: BTreeMap<ObjectId, String>,
    packs: Vec<String>,
    seen_packs: HashSet<String>,
}

impl Uploads<'_> {
    fn add(&mut self, id: &ObjectId, raw: &[u8]) -> Result<()> {
        match self.compress {
            true => put_frame(&mut self.frames, id, &encoding::encode_to_send(raw)),
            false => put_frame(&mut self.frames, id, raw),
        }
        self.ids.push(*id);
        if self.frames.len() > 8 << 20 {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if self.ids.is_empty() {
            return Ok(());
        }
        let up = self.client.upload(std::mem::take(&mut self.frames))?;
        let ids = std::mem::take(&mut self.ids);
        if self.use_packs {
            if up.stored != ids.len() {
                bail!("the server stored {} objects for {} uploaded", up.stored, ids.len());
            }
            if up.packs.is_empty() {
                bail!("the server returned no staged packs for {} uploaded objects", ids.len());
            }
            self.count += ids.len();
            for p in up.packs {
                if self.seen_packs.insert(p.clone()) {
                    self.packs.push(p);
                }
            }
        } else {
            if up.receipts.len() != ids.len() {
                bail!("the server sent {} upload receipts for {} objects", up.receipts.len(), ids.len());
            }
            self.count += ids.len();
            self.receipts.extend(ids.into_iter().zip(up.receipts));
        }
        Ok(())
    }
}

/// The server refused (`403`) a push that deletes branches, with its reason.
#[derive(Debug)]
pub struct DeletionRefused(pub String);

impl std::fmt::Display for DeletionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeletionRefused {}

pub struct PushOutcome {
    pub warnings: Vec<String>,
    pub moved: Vec<(String, ObjectId)>,
    /// Branches deleted on the server by this push.
    pub deleted: Vec<String>,
    /// Of `moved`: protected branches, where the server's landing service landed the pushed changes (`docs/HUB.md` §13.19).
    pub landed: Vec<String>,
    pub rejected: Vec<(String, String)>,
    pub uploaded: usize,
    pub created: bool,
    pub rings_sent: usize,
}

/// The updates a push can send, before embargo filtering or server refusals.
/// Keep the hook's input and each attempt's selection in the same order.
pub(crate) fn push_candidates(
    view: &veil_core::oplog::View,
    deleted: &BTreeMap<String, ObjectId>,
    remote: &str,
    only_tags: &[String],
) -> Vec<BranchUpdate> {
    let mut updates = Vec::new();
    let selected = |name: &String| only_tags.is_empty() || only_tags.contains(name);
    let expected = |name: &str| view.remote_tags.get(&format!("{remote}/{name}")).copied();
    for (name, tag) in &view.tags {
        if selected(name) {
            let expected = expected(name);
            if expected != Some(tag.target) {
                updates.push(BranchUpdate { branch: name.clone(), expected, new: Some(tag.target) });
            }
        }
    }
    for (name, at) in deleted {
        if selected(name) && !view.tags.contains_key(name) && expected(name) == Some(*at) {
            updates.push(BranchUpdate { branch: name.clone(), expected: Some(*at), new: None });
        }
    }
    updates
}

pub(crate) fn same_candidates(a: &[BranchUpdate], b: &[BranchUpdate]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.branch == b.branch && a.expected == b.expected && a.new == b.new)
}

/// Push local tags (all, or `only_tags`) to the server.
pub fn push(repo: &mut Repo, remote: &str, client: &Client, only_tags: &[String], force: bool) -> Result<PushOutcome> {
    push_checked(repo, remote, client, only_tags, force, None)
}

fn check_release_tags(view: &veil_core::oplog::View, only_tags: &[String]) -> Result<()> {
    for name in only_tags {
        if view.tags.get(name).is_some_and(|tag| tag.annotation.is_some()) {
            bail!(
                "the Hub does not carry release tag annotations or signatures. Tag '{}' remains local. Select a plain tag with --tag to push its branch",
                crate::render::safe(name)
            );
        }
    }
    Ok(())
}

/// Filter the concrete updates after hook review. Passing an empty list of
/// selected names back to push_candidates would select every tag again.
fn skip_release_tags(view: &veil_core::oplog::View, updates: &mut Vec<BranchUpdate>) -> Vec<String> {
    updates.retain(|u| view.tags.get(&u.branch).is_none_or(|tag| tag.annotation.is_none()));
    view.tags.iter()
        .filter(|(_, tag)| tag.annotation.is_some())
        .map(|(name, _)| format!("skipped release tag '{name}'. The Hub does not carry annotations or signatures"))
        .collect()
}

/// Compare complete entries, including their signatures. A server ring that
/// already contains our verified history needs no POST. Divergence and
/// permissions are decided by the server, just as on a snapshot push.
fn ring_pending(local: &KeyRing, remote: Option<&KeyRing>, admin: bool) -> bool {
    // The Hub omits scopes the viewer can no longer read. Only project
    // admins can create rings, so absence is actionable only for them.
    let Some(remote) = remote else { return admin };
    local != remote && (local.is_legacy() || !remote.log.starts_with(&local.log))
}

fn push_rings(repo: &Repo, client: &Client, created: bool, admin: bool) -> Result<usize> {
    let rings = repo.keys().rings()?;
    if rings.is_empty() {
        return Ok(0);
    }
    let mut remote = HashMap::new();
    if !created {
        for ring in client.rings().context("checking the server's key rings")? {
            remote.insert(ring.scope.clone(), ring);
        }
    }
    let mut sent = 0;
    // Keychain::rings returns team first. Its genesis binds all other scopes.
    for ring in rings {
        if ring_pending(&ring, remote.get(&ring.scope), admin) {
            client.post_ring(&ring).with_context(|| format!("key ring '{}' not sent", crate::render::safe(&ring.scope)))?;
            sent += 1;
        }
    }
    Ok(sent)
}

pub(crate) fn push_checked(
    repo: &mut Repo,
    remote: &str,
    client: &Client,
    only_tags: &[String],
    force: bool,
    reviewed: Option<&[BranchUpdate]>,
) -> Result<PushOutcome> {
    check_release_tags(repo.view(), only_tags)?;
    let mut created = false;
    let (revision, admin) = match client.tips_of(&[])? {
        Some(tips) => (tips.revision, tips.admin),
        None => {
            let tips = client.create_project()?;
            created = true;
            crate::hub_keys::anchor_created(repo.keys(), &client.url)?;
            (tips.revision, true)
        }
    };
    let release_warnings = repo.take_back_releases_out_of_force()?;
    let newly_released = repo.keys().publish_staged_releases()?;
    let mut attempt = 0;
    let mut refused_deletions: Option<String> = None;
    let mut rings_sent = 0;
    loop {
        attempt += 1;
        let deleted = veil_core::remote::deleted_tags(&**repo.backend())?;
        let view = repo.view().clone();
        let prefix = format!("{remote}/");
        check_release_tags(&view, only_tags)?;
        let mut updates = push_candidates(&view, &deleted, remote, only_tags);
        if reviewed.is_some_and(|seen| !same_candidates(seen, &updates)) {
            bail!("the updates changed after the pre-push hook ran; review them and push again");
        }
        let mut warnings = release_warnings.clone();
        if only_tags.is_empty() {
            warnings.extend(skip_release_tags(&view, &mut updates));
        }
        let deletions: Vec<String> = updates.iter().filter(|u| u.new.is_none()).map(|u| u.branch.clone()).collect();
        if refused_deletions.is_some() {
            updates.retain(|u| u.new.is_some());
        }
        let not_deleted = |rejected: &mut Vec<(String, String)>| {
            if let Some(why) = &refused_deletions {
                rejected.extend(deletions.iter().map(|name| (name.clone(), why.clone())));
            }
        };
        for t in only_tags {
            let deleted_remote = deleted.contains_key(t) && view.remote_tags.contains_key(&format!("{prefix}{t}"));
            if !view.tags.contains_key(t) && !deleted_remote {
                bail!("no tag '{t}' here");
            }
        }
        let targets: Vec<ObjectId> = updates.iter().filter_map(|u| u.new).collect();
        let mut blocks = veil_core::remote::embargo_blocks(repo, &targets)?.into_iter();
        let mut has_team = None;
        let mut send_scope = |scope: &str| {
            scope != "team" || *has_team.get_or_insert_with(|| client.groups().is_ok_and(|gs| gs.iter().any(|g| g.name == "team")))
        };
        let mut withheld = Vec::new();
        let mut kept = Vec::new();
        let mut embargoes: BTreeMap<String, veil_core::keychain::EmbargoRecord> = BTreeMap::new();
        let mut embargo_targets: BTreeMap<String, (String, ObjectId)> = BTreeMap::new();
        for u in updates {
            let why = if u.new.is_some() { blocks.next().unwrap_or(None) } else { None };
            match why {
                Some(why) => {
                    let carried = u.new.and_then(|t| repo.carried_embargo(&t).ok().flatten());
                    let rec = carried.and_then(|id| repo.keys().load_embargo(&id).ok().flatten());
                    if let (Some(target), Some(rec)) = (u.new, rec) {
                        if send_scope(&rec.scope) {
                            embargo_targets.insert(u.branch.clone(), (rec.id.clone(), target));
                            embargoes.insert(rec.id.clone(), rec);
                            kept.push(u);
                            continue;
                        }
                    }
                    withheld.push((u.branch, why));
                }
                None => kept.push(u),
            }
        }
        let updates = kept;
        for id in &newly_released {
            if let Ok(Some(rec)) = repo.keys().load_embargo(id) {
                if view
                    .remote_tags
                    .contains_key(&format!("{prefix}{}", veil_core::embargo::embargo_branch(&rec.id)))
                {
                    embargoes.insert(rec.id.clone(), rec);
                }
            }
        }
        if let Ok(all) = repo.keys().embargoes() {
            for rec in all {
                if rec.released_at.is_some()
                    && view
                        .remote_tags
                        .contains_key(&format!("{prefix}{}", veil_core::embargo::embargo_branch(&rec.id)))
                {
                    embargoes.insert(rec.id.clone(), rec);
                }
            }
        }
        let sent: Vec<ObjectId> = updates.iter().filter_map(|u| u.new).collect();
        warnings.extend(veil_core::remote::withdrawn_warnings(repo, &sent)?);
        let proof = if sent.is_empty() {
            UploadedProof::default()
        } else {
            upload_new(repo, remote, client, &sent, revision)?
        };
        if attempt == 1 {
            rings_sent = push_rings(repo, client, created, admin)?;
        }
        if updates.is_empty() && embargoes.is_empty() {
            not_deleted(&mut withheld);
            if refused_deletions.is_some() {
                let tx = repo.transaction(format!("push to {remote}"))?;
                for name in &deletions {
                    veil_core::remote::clear_tag_deletion(&**tx.repo().backend(), name)?;
                }
                tx.commit()?;
            }
            return Ok(PushOutcome {
                warnings,
                moved: vec![],
                deleted: vec![],
                landed: vec![],
                rejected: withheld,
                uploaded: 0,
                rings_sent,
                created,
            });
        }
        for eid in &proof.uploaded_embargoes {
            if embargoes.contains_key(eid) {
                continue;
            }
            if let Ok(Some(rec)) = repo.keys().load_embargo(eid) {
                if send_scope(&rec.scope) {
                    embargoes.insert(rec.id.clone(), rec);
                }
            }
        }
        let uploaded = proof.count;
        let pushed: HashMap<String, ObjectId> = updates.iter().filter_map(|u| Some((u.branch.clone(), u.new?))).collect();
        let released_sent: Vec<String> = embargoes
            .values()
            .filter(|r| r.released_at.is_some())
            .map(|r| r.id.clone())
            .collect();
        let req_embargoes: Vec<veil_core::keychain::EmbargoRecord> = embargoes.into_values().collect();
        let answer = match client.push(&PushRequest {
            updates,
            force,
            receipts: proof.receipts,
            packs: proof.packs,
            embargoes: req_embargoes,
        }) {
            Err(e) if refused_deletions.is_none() && e.downcast_ref::<DeletionRefused>().is_some() => {
                refused_deletions = Some(e.to_string());
                continue;
            }
            r => r?,
        };
        let Some(result) = answer else {
            if attempt < 5 {
                std::thread::sleep(Duration::from_millis(50 * attempt));
                continue;
            }
            bail!("a branch kept moving during the push; pull, then push again");
        };
        let mut out = PushOutcome {
            warnings: warnings.into_iter().chain(result.warnings.iter().cloned()).collect(),
            moved: vec![],
            deleted: vec![],
            landed: vec![],
            rejected: withheld,
            uploaded,
            rings_sent,
            created,
        };
        not_deleted(&mut out.rejected);
        let mut held = Vec::new();
        for (id, why) in result.warnings.iter().filter_map(|w| veil_core::embargo::held_release(w)) {
            if repo.keys().hold_release(id, why)? {
                held.push(id.to_string());
            }
        }
        let mut tx = repo.transaction(format!("push to {remote}"))?;
        tx.repository_wide();
        let mut missing = false;
        let mut landed = Vec::new();
        for r in result.results {
            match (r.ok, r.tip) {
                (true, Some(tip)) => {
                    if let Some((eid, orig_target)) = embargo_targets.get(&r.branch) {
                        let ebranch = veil_core::embargo::embargo_branch(eid);
                        if tx.repo().store().has(&tip) {
                            tx.view.remote_tags.insert(format!("{prefix}{ebranch}"), tip);
                            tx.view.tags.insert(ebranch.clone(), Tag { target: tip, annotation: None });
                        } else {
                            missing = true;
                        }
                        if r.branch != ebranch
                            && tx.view.tags.get(&r.branch).is_some_and(|t| t.target == *orig_target && t.annotation.is_none())
                        {
                            if let Some(pub_tip) = tx.view.remote_tags.get(&format!("{prefix}{}", r.branch)).copied() {
                                tx.view.tags.insert(r.branch.clone(), Tag { target: pub_tip, annotation: None });
                            }
                        }
                    } else {
                        if tx.repo().store().has(&tip) {
                            tx.view.remote_tags.insert(format!("{prefix}{}", r.branch), tip);
                        } else {
                            missing = true;
                        }
                        if veil_core::embargo::embargo_id_of_branch(&r.branch).is_some() && tx.repo().store().has(&tip) {
                            tx.view.tags.insert(r.branch.clone(), Tag { target: tip, annotation: None });
                        }
                    }
                    if r.ticket.is_some() {
                        out.landed.push(r.branch.clone());
                        if let Some(n) = pushed.get(&r.branch) {
                            landed.push((r.branch.clone(), *n, tip));
                        }
                    }
                    out.moved.push((r.branch, tip));
                }
                (true, None) => {
                    tx.view.remote_tags.remove(&format!("{prefix}{}", r.branch));
                    veil_core::remote::clear_tag_deletion(&**tx.repo().backend(), &r.branch)?;
                    out.deleted.push(r.branch);
                }
                (false, _) => out.rejected.push((r.branch, r.message.unwrap_or_default())),
            }
        }
        for (name, _) in out.rejected.iter().filter(|(name, _)| deletions.contains(name)) {
            veil_core::remote::clear_tag_deletion(&**tx.repo().backend(), name)?;
        }
        for id in released_sent.iter().filter(|id| !held.contains(id)) {
            let eb = veil_core::embargo::embargo_branch(id);
            tx.view.remote_tags.remove(&format!("{prefix}{eb}"));
            if tx.view.tags.get(&eb).is_some_and(|t| t.annotation.is_none()) {
                tx.view.tags.remove(&eb);
            }
        }
        tx.commit()?;
        if missing {
            let only = repo.config().remotes.get(remote).and_then(|r| r.only.clone());
            pull(repo, remote, client, only.as_deref())?;
        }
        follow_landed(repo, remote, &landed)?;
        return Ok(out);
    }
}

fn upload_new(repo: &Repo, remote: &str, client: &Client, targets: &[ObjectId], revision: u32) -> Result<UploadedProof> {
    let compress = revision >= 2;
    let use_packs = revision >= veil_core::hub::wire::PUSH_PACKS_REVISION;
    let prefix = format!("{remote}/");
    let view = repo.view().clone();
    let store = repo.store().clone();
    let held = repo.held();
    let mut known: HashSet<ObjectId> = HashSet::new();
    let mut stack: Vec<ObjectId> = view
        .remote_tags
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(_, v)| *v)
        .collect();
    stack.push(repo.root_id());
    while let Some(id) = stack.pop() {
        if !known.insert(id) {
            continue;
        }
        if let Ok(Some(s)) = held.snapshot(&id) {
            stack.extend(s.parents.iter().chain(&s.attempts).copied());
        }
    }
    let own_thin = repo.config().partial.as_ref().is_some_and(|p| p.remote == remote);
    if own_thin {
        let mut cands = Vec::new();
        let mut seen_c = HashSet::new();
        let mut cstack: Vec<ObjectId> = targets.to_vec();
        while let Some(id) = cstack.pop() {
            if known.contains(&id) || !seen_c.insert(id) {
                continue;
            }
            cands.push(id);
            if let Ok(Some(s)) = held.snapshot(&id) {
                cstack.extend(s.parents.iter().chain(&s.attempts).copied());
            }
        }
        known.extend(store.filter_servers(&cands)?);
    }
    let mut new = Vec::new();
    let mut stack: Vec<ObjectId> = targets.to_vec();
    let mut seen_snaps = HashSet::new();
    while let Some(id) = stack.pop() {
        if known.contains(&id) || !seen_snaps.insert(id) {
            continue;
        }
        let s = held.snapshot(&id)?.ok_or(veil_core::VeilError::Missing(id))?;
        stack.extend(s.parents.iter().chain(&s.attempts).copied());
        new.push((id, s));
    }
    let uploaded_embargoes: HashSet<String> = new.iter().filter_map(|(_, s)| s.embargo.clone()).collect();
    let tree_pairs: Vec<(ObjectId, Vec<ObjectId>)> = new
        .iter()
        .map(|(_, s)| {
            let parents = s.parents.iter().filter_map(|p| held.snapshot(p).ok().flatten().map(|ps| ps.tree)).collect();
            (s.tree, parents)
        })
        .collect();
    if let Err(why) = veil_core::remote::check_no_personal_keys(&store, &tree_pairs) {
        bail!("{why}");
    }
    let mut up = Uploads {
        client,
        compress,
        use_packs,
        frames: Vec::new(),
        ids: Vec::new(),
        count: 0,
        receipts: BTreeMap::new(),
        packs: Vec::new(),
        seen_packs: HashSet::new(),
    };
    let mut walk = Introduced::new(&store, |id, raw| up.add(&id, &raw));
    for ((id, _), (tree, parents)) in new.iter().zip(tree_pairs) {
        walk.snapshot(*id, tree, parents)?;
    }
    drop(walk);
    up.flush()?;
    Ok(UploadedProof {
        count: up.count,
        receipts: up.receipts,
        packs: up.packs,
        uploaded_embargoes,
    })
}

fn follow_landed(repo: &mut Repo, remote: &str, landed: &[(String, ObjectId, ObjectId)]) -> Result<()> {
    if landed.is_empty() {
        return Ok(());
    }
    let mut tx = repo.transaction(format!("landed on {remote}"))?;
    tx.repository_wide();
    for (branch, from, to) in landed {
        if !tx.repo().store().has(to) {
            continue;
        }
        let follow = match tx.view.tags.get(branch) {
            None => true,
            Some(t) if t.annotation.is_some() => false,
            Some(t) => t.target == *from || tx.repo().is_ancestor(&t.target, from)?,
        };
        if follow {
            tx.view.tags.insert(branch.clone(), Tag { target: *to, annotation: None });
        }
    }
    tx.commit()?;
    Ok(())
}

/// What `vl land` came to.
pub struct LandOutcome {
    pub result: veil_core::hub::land::LandResult,
    pub uploaded: usize,
}

/// `vl land`: upload `rev` and the changes under it the server lacks, submit them to land on `onto`, and (with `wait`) once they landed, pull and move the local tag `onto` to where they landed when it was at `rev` or below.
pub fn land(repo: &mut Repo, remote: &str, client: &Client, rev: ObjectId, onto: &str, wait: bool, delete: Option<&str>) -> Result<LandOutcome> {
    if veil_core::remote::embargo_blocks(repo, &[rev])?.into_iter().flatten().next().is_some() {
        bail!("this change is under an embargo: it lands only at its release");
    }
    let revision = client.tips_of(&[])?.map_or(0, |t| t.revision);
    if delete.is_some() && revision < veil_core::hub::wire::NAMED_TIPS_REVISION {
        bail!("the server at {} is older than this vl and does not delete a branch it landed; land without --delete", client.url.authority);
    }
    if let Some(b) = delete {
        if repo.view().remote_tags.get(&format!("{remote}/{b}")) != Some(&rev) {
            bail!("'{b}' on the server is not at the change being landed: push {b} first, or land without --delete");
        }
    }
    let proof = upload_new(repo, remote, client, &[rev], revision)?;
    for ring in repo.keys().rings()? {
        if let Err(e) = client.post_ring(&ring) {
            crate::render::warn(&format!("key ring '{}' not sent: {e:#}", ring.scope));
        }
    }
    let uploaded = proof.count;
    let result = client.land(&veil_core::hub::land::LandRequest {
        onto: onto.to_string(),
        snapshot: Some(rev),
        receipts: proof.receipts,
        packs: proof.packs,
        wait,
        delete_branch: delete.map(str::to_string),
        ..Default::default()
    })?;
    if result.state == veil_core::hub::land::LandState::Landed {
        if let Some(tip) = result.landed.last() {
            let only = repo.config().remotes.get(remote).and_then(|r| r.only.clone());
            pull(repo, remote, client, only.as_deref())?;
            follow_landed(repo, remote, &[(onto.to_string(), rev, *tip)])?;
        }
        if let Some(b) = result.deleted_branch.as_deref().filter(|b| Some(*b) == delete) {
            if repo.view().tags.get(b).is_some_and(|t| t.target == rev && t.annotation.is_none()) {
                let mut tx = repo.transaction(format!("deleted the branch {b} on {remote}: it landed on {onto}"))?;
                tx.repository_wide();
                tx.view.tags.remove(b);
                tx.commit()?;
            }
        }
    }
    Ok(LandOutcome { result, uploaded })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tags_must_not_be_silently_sent_as_branches() {
        let mut view = veil_core::oplog::View::default();
        let target = ObjectId::hash(b"target");
        view.tags.insert("release".into(), Tag { target, annotation: Some(ObjectId::hash(b"annotation")) });
        view.tags.insert("main".into(), Tag::new(target));
        assert!(check_release_tags(&view, &[]).is_ok());
        let mut updates = push_candidates(&view, &BTreeMap::new(), "origin", &[]);
        let warnings = skip_release_tags(&view, &mut updates);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].branch, "main");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("release"));
        view.tags.remove("main");
        let mut updates = push_candidates(&view, &BTreeMap::new(), "origin", &[]);
        assert_eq!(skip_release_tags(&view, &mut updates).len(), 1);
        assert!(updates.is_empty());
        view.tags.insert("main".into(), Tag::new(target));
        assert!(check_release_tags(&view, &["release".into()]).is_err());
        assert!(check_release_tags(&view, &["main".into()]).is_ok());
    }

    #[test]
    fn rotation_is_pending_without_a_branch_change() {
        let repo = Repo::init(Arc::new(veil_core::MemoryBackend::new()), Some(Identity::generate("alice")), "alice").unwrap();
        let before = repo.keys().load_ring("team").unwrap().unwrap();
        repo.keys().rotate("team").unwrap();
        let after = repo.keys().load_ring("team").unwrap().unwrap();
        assert!(push_candidates(repo.view(), &BTreeMap::new(), "origin", &[]).is_empty());
        for admin in [false, true] {
            assert!(ring_pending(&after, Some(&before), admin));
            assert!(!ring_pending(&before, Some(&after), admin));
            assert!(!ring_pending(&after, Some(&after), admin));
        }
        assert!(ring_pending(&after, None, true));
        assert!(!ring_pending(&after, None, false));
    }

    #[test]
    fn history_read_in_parallel_keeps_its_order() {
        for n in [0usize, 1, 255, 511, 512, 5_000, 16 * 256 + 1] {
            let items: Vec<usize> = (0..n).collect();
            let with: Vec<bool> = (0..n).map(|i| i % 3 == 0).collect();
            let workers = std::sync::Mutex::new(HashSet::new());
            let out = in_chunks(&items, &with, 3, |i, w| -> std::result::Result<(usize, bool), String> {
                workers.lock().unwrap().insert(std::thread::current().id());
                match *i == 4_000 {
                    true => Err(format!("item {i}")),
                    false => Ok((*i * 2, *w)),
                }
            });
            assert_eq!(out.len(), n);
            if n >= 512 {
                assert!(workers.into_inner().unwrap().len() > 1, "expected multiple chunks for {n}");
            }
            for (i, r) in out.into_iter().enumerate() {
                match i == 4_000 {
                    true => assert_eq!(r, Err("item 4000".to_string())),
                    false => assert_eq!(r, Ok((i * 2, i % 3 == 0)), "of {n}"),
                }
            }
        }
    }

    #[test]
    fn hub_json_keeps_the_fields_this_vl_does_not_know() {
        let before = br#"{"servers":{"hub.example:443":{"token":"t","expires_at":5,"anchors":{"p":"fp"},"later_trust":{"p":"MARKER-LATER-FIELD-1a"}}},"later_top":"MARKER-LATER-TOP-2b"}"#;
        let mut f: HubFile = serde_json::from_slice(before).expect("an older vl reads a newer hub.json");
        f.servers.get_mut("hub.example:443").unwrap().token = Some("renewed".into());
        let mut expected: serde_json::Value = serde_json::from_slice(before).unwrap();
        expected["servers"]["hub.example:443"]["token"] = serde_json::json!("renewed");
        let after: serde_json::Value = serde_json::from_slice(&serde_json::to_vec_pretty(&f).unwrap()).unwrap();
        assert_eq!(after, expected);
    }

    #[test]
    fn bug_1943_a_warming_server_that_gets_on_is_waited_for() {
        let warming = |n: u64| {
            format!(
                r#"{{"code":"warming","message":"this history is being prepared for you ({} snapshots ready, step {:04x}); try again in a few seconds"}}"#,
                n.saturating_sub(250_000),
                n % 65_521
            )
            .into_bytes()
        };
        let t0 = std::time::Instant::now();
        let mut w = Waits::new(t0);
        let mut now = t0;
        for i in 0..1_000u64 {
            let wait = w.next(503, &warming(i * 500), 0, now).unwrap_or_else(|| panic!("gave up at answer {i} of a server getting on"));
            assert!(wait <= Duration::from_secs(1), "answer {i}: {wait:?}");
            now += Duration::from_millis(3_600);
        }
        let stalled = warming(600_000);
        let waits: Vec<Option<Duration>> = (0..=RETRIES).map(|_| w.next(503, &stalled, 0, now)).collect();
        assert_eq!(waits.iter().flatten().map(|d| d.as_millis()).collect::<Vec<_>>(), [500, 1000, 2000, 4000, 8000, 8000, 8000, 8000]);
        assert_eq!(waits.last(), Some(&None), "a stalled server is given up on");
        let mut w = Waits::new(t0);
        let same = warming(0);
        assert_eq!((0..20).filter(|_| w.next(503, &same, 0, t0).is_some()).count(), RETRIES as usize);
        let mut w = Waits::new(t0);
        let limited = |n: u64| format!(r#"{{"code":"rate_limited","message":"limit {n}","retry_after_ms":1000}}"#).into_bytes();
        assert_eq!((0..20u64).filter(|n| w.next(429, &limited(*n), 0, t0).is_some()).count(), RETRIES as usize);
        let mut w = Waits::new(t0);
        assert!(w.next(429, &limited(0), 0, t0 + RETRY_FOR).is_none(), "past the time for one request");
        assert!(Waits::new(t0).next(200, b"{}", 0, t0).is_none() && Waits::new(t0).next(404, &warming(1), 0, t0).is_none());
        let mut w = Waits::new(t0);
        assert_eq!(
            w.notice(503, &warming(1_500), t0).as_deref(),
            Some("waiting for the server: this history is being prepared for you (0 snapshots ready)")
        );
        assert_eq!(w.notice(503, &warming(2_000), t0 + Duration::from_secs(9)), None);
        assert!(w.notice(503, &warming(259_000), t0 + Duration::from_secs(10)).is_some_and(|l| l.ends_with("(9000 snapshots ready)")));
        assert_eq!(w.notice(429, &limited(0), t0 + Duration::from_secs(60)), None);
    }

    #[test]
    fn bug_1955_a_full_landing_queue_is_waited_out_with_a_note() {
        let t0 = std::time::Instant::now();
        let full = br#"{"code":"queue_full","message":"the landing queue of 'main' is full (landings are arriving faster than they land); try again in a few seconds","retry_after_ms":1200}"#;
        let mut w = Waits::new(t0);
        assert_eq!(w.next(503, full, 7, t0), Some(Duration::from_millis(1_207)));
        assert_eq!(
            w.notice(503, full, t0).as_deref(),
            Some("waiting for the server: the landing queue of 'main' is full (landings are arriving faster than they land)")
        );
        assert_eq!(w.notice(503, full, t0 + Duration::from_secs(2)), None);
        assert_eq!((0..20).filter(|_| w.next(503, full, 0, t0).is_some()).count(), RETRIES as usize - 1);
    }

    #[test]
    fn bug_1913_warming_is_waited_out_as_retry_after_is() {
        let warming = br#"{"code":"warming","message":"this history is being prepared for you; try again in a few seconds"}"#;
        let waits: Vec<Option<u64>> = (0..RETRIES).map(|tries| retry_after(503, warming, tries)).collect();
        assert_eq!(waits, [500, 1_000, 2_000, 4_000, 8_000, 8_000, 8_000, 8_000].map(Some));
        assert!(is_warming(503, warming));
        assert_eq!(retry_after(503, br#"{"code":"warming","message":"m","retry_after_ms":1500}"#, 3), Some(1_500));
        assert_eq!(retry_after(503, br#"{"code":"busy","message":"m","retry_after_ms":700}"#, 0), Some(700));
        assert_eq!(retry_after(429, br#"{"code":"rate_limited","message":"m","retry_after_ms":1000}"#, 7), Some(1_000));
        assert_eq!(retry_after(429, br#"{"code":"rate_limited","message":"m","retry_after_ms":18446744073709551615}"#, 0), Some(u64::MAX));
        for (status, body) in [(503, &br#"{"code":"deadline","message":"m"}"#[..]), (503, b"<html>"), (200, warming), (404, warming), (500, warming)] {
            assert_eq!(retry_after(status, body, 0), None, "{status} {}", String::from_utf8_lossy(body));
            assert!(!is_warming(status, body), "{status} {}", String::from_utf8_lossy(body));
        }
        assert!(!is_warming(503, br#"{"code":"deadline","message":"m"}"#) && !is_warming(200, warming));
    }

    #[test]
    fn answers_of_plain_and_encoded_frames() {
        assert!(ACCEPT.split(", ").any(|t| t == encoding::FRAMES));
        let objs: Vec<(ObjectId, Vec<u8>)> = [&b"veil:blob\none"[..], &b"veil:blob\ntwo two two two two two two two two two two two two"[..]]
            .iter()
            .map(|r| (ObjectId::hash(r), r.to_vec()))
            .collect();
        let (mut plain, mut encoded) = (Vec::new(), Vec::new());
        for (id, raw) in &objs {
            put_frame(&mut plain, id, raw);
            put_frame(&mut encoded, id, &encoding::encode(raw));
        }
        assert_ne!(plain, encoded);
        assert_eq!(objects_of(&plain).unwrap(), objs);
        assert_eq!(objects_of(&encoded).unwrap(), objs);
        let many: Vec<(ObjectId, Vec<u8>)> = (0..2000)
            .map(|i| format!("veil:blob\nobject {i} {}", "text ".repeat(i % 50)).into_bytes())
            .map(|r| (ObjectId::hash(&r), r))
            .collect();
        let mut body = Vec::new();
        for (id, raw) in &many {
            put_frame(&mut body, id, &encoding::encode(raw));
        }
        let frames = encoding::split_frames(&body).unwrap();
        let parts = Decoded::parallel(&frames).unwrap();
        assert!(parts.len() > 1);
        let got: Vec<Vec<u8>> = parts.iter().flat_map(|d| d.objects.iter().map(|r| d.bytes[r.clone()].to_vec())).collect();
        assert_eq!(got, many.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>());
        let mut bad = body.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(Decoded::parallel(&encoding::split_frames(&bad).unwrap()).is_err());
    }

    #[test]
    fn urls() {
        let u = HubUrl::parse("veil://Hub.example:8443/acme").unwrap().unwrap();
        assert_eq!(u, HubUrl { authority: "hub.example:8443".into(), project: "acme".into() });
        assert_eq!(HubUrl::parse("https://h/p/").unwrap().unwrap().project, "p");
        assert!(HubUrl::parse("veil://h/a/b").unwrap().is_err());
        assert!(HubUrl::parse("veil://user@h/a").unwrap().is_err());
        assert!(HubUrl::parse("/some/path").is_none());
        assert!(HubUrl::parse("host:path").is_none());
    }

    #[test]
    fn only_scope() {
        assert!(in_scope(Some("src/api"), ""));
        assert!(in_scope(Some("src/api"), "src"));
        assert!(in_scope(Some("src/api"), "src/api/x.rs"));
        assert!(!in_scope(Some("src/api"), "src/apix"));
        assert!(!in_scope(Some("src/api"), "docs"));
    }

    fn required(store: &ObjectStore, new: &[(ObjectId, ObjectId, Vec<ObjectId>)]) -> HashSet<ObjectId> {
        fn references(store: &ObjectStore, e: &veil_core::TreeEntry) -> Vec<ObjectId> {
            let mut ids = vec![e.id];
            if e.kind == EntryKind::Conflict {
                let c = store.conflict(&e.id).unwrap();
                ids.extend(c.adds.iter().chain(&c.removes).flatten().map(|term| term.id));
            }
            ids
        }

        fn flatten(store: &ObjectStore, tree: ObjectId, dir: &str, out: &mut BTreeMap<String, veil_core::TreeEntry>) {
            for e in &store.tree_object(&tree).unwrap().entries {
                let p = if dir.is_empty() { e.name.clone() } else { format!("{dir}/{}", e.name) };
                out.insert(p.clone(), e.clone());
                if e.kind == EntryKind::Dir {
                    flatten(store, e.id, &p, out);
                }
            }
        }
        let mut out = HashSet::new();
        for (id, tree, parents) in new {
            out.insert(*id);
            if !parents.contains(tree) {
                out.insert(*tree);
            }
            let mut mine = BTreeMap::new();
            flatten(store, *tree, "", &mut mine);
            let theirs: Vec<BTreeMap<String, veil_core::TreeEntry>> = parents
                .iter()
                .map(|t| {
                    let mut m = BTreeMap::new();
                    flatten(store, *t, "", &mut m);
                    m
                })
                .collect();
            let same_in_a_parent = |p: &str, e: &veil_core::TreeEntry| theirs.iter().any(|m| m.get(p).is_some_and(|pe| pe.id == e.id));
            for (p, e) in &mine {
                let mut up = p.as_str();
                let mut unchanged = e.kind == EntryKind::Dir && same_in_a_parent(p, e);
                while let Some((d, _)) = up.rsplit_once('/') {
                    unchanged |= same_in_a_parent(d, &mine[d]);
                    up = d;
                }
                if unchanged {
                    continue;
                }
                if e.kind == EntryKind::Dir {
                    out.insert(e.id);
                    continue;
                }
                let before: HashSet<ObjectId> =
                    theirs.iter().filter_map(|m| m.get(p)).flat_map(|pe| references(store, pe)).collect();
                out.extend(references(store, e).into_iter().filter(|id| !before.contains(id)));
            }
        }
        out
    }

    type Leaf = Option<(u8, bool)>;
    const PATHS: [&str; 8] = ["a", "b", "d/a", "d/b", "d/e/a", "d/e/b", "y", "y/a"];

    fn build(store: &ObjectStore, leaves: &[Leaf]) -> ObjectId {
        let mut files: BTreeMap<String, veil_core::TreeEntry> = BTreeMap::new();
        for (n, (path, leaf)) in PATHS.iter().zip(leaves).enumerate() {
            let Some((c, conflict)) = *leaf else { continue };
            let blob = |c: u8| store.put(&Object::Blob(if c < 2 { vec![b'v', c, n as u8] } else { vec![b'v', c] })).unwrap();
            if *path == "y/a" && files.contains_key("y") {
                continue;
            }
            let name = path.rsplit('/').next().unwrap().to_string();
            let file = |c: u8| veil_core::TreeEntry {
                name: name.clone(),
                kind: EntryKind::File,
                id: blob(c),
                size: 2,
                executable: false,
                visibility: Default::default(),
            };
            let e = if conflict {
                let t = |c: u8| Some(veil_core::object::ConflictTerm::of(&file(c)));
                let id = store.put(&Object::Conflict(veil_core::object::Conflict { adds: vec![t(c), t(c + 1)], removes: vec![t(c + 2)] })).unwrap();
                veil_core::TreeEntry { kind: EntryKind::Conflict, id, size: 0, ..file(c) }
            } else {
                file(c)
            };
            files.insert(path.to_string(), e);
        }
        fn dir(store: &ObjectStore, files: &BTreeMap<String, veil_core::TreeEntry>, at: &str) -> veil_core::Tree {
            let mut t = veil_core::Tree::default();
            let mut subdirs = BTreeMap::new();
            for (p, e) in files {
                let Some(rest) = (if at.is_empty() { Some(p.as_str()) } else { p.strip_prefix(&format!("{at}/")) }) else { continue };
                match rest.split_once('/') {
                    None => t.insert(e.clone()),
                    Some((d, _)) => {
                        subdirs.insert(d.to_string(), ());
                    }
                }
            }
            for d in subdirs.keys() {
                let sub = dir(store, files, &if at.is_empty() { d.clone() } else { format!("{at}/{d}") });
                let id = store.put_tree(&sub).unwrap();
                t.insert(veil_core::TreeEntry {
                    name: d.clone(),
                    kind: EntryKind::Dir,
                    id,
                    size: 0,
                    executable: false,
                    visibility: Default::default(),
                });
            }
            t
        }
        store.put_tree(&dir(store, &files, "")).unwrap()
    }

    fn leaf() -> impl proptest::strategy::Strategy<Value = Leaf> {
        use proptest::prelude::*;
        prop_oneof![
            3 => Just(None),
            6 => (0u8..3).prop_map(|c| Some((c, false))),
            1 => (0u8..3).prop_map(|c| Some((c, true))),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]
        #[test]
        fn a_push_sends_exactly_what_the_server_lacks(
            snaps in proptest::collection::vec(
                (proptest::collection::vec(leaf(), PATHS.len()), proptest::collection::vec(0usize..64, 1..3)),
                1..14,
            ),
            known_tips in proptest::collection::vec(0usize..64, 0..3),
            order in proptest::collection::vec(0usize..1000, 14),
        ) {
            let repo = Repo::init(Arc::new(veil_core::MemoryBackend::new()), None, "t").unwrap();
            let store = repo.store().clone();
            let root = repo.root_id();
            let mut ids: Vec<ObjectId> = Vec::new();
            let mut info: HashMap<ObjectId, (ObjectId, Vec<ObjectId>)> = HashMap::new();
            info.insert(root, (repo.snapshot(&root).unwrap().tree, vec![]));
            for (i, (leaves, parents)) in snaps.iter().enumerate() {
                let tree = build(&store, leaves);
                let mut ps: Vec<ObjectId> = parents.iter().map(|p| if i == 0 || p % 4 == 0 { root } else { ids[p % i] }).collect();
                ps.dedup();
                let mut s = veil_core::object::Snapshot::root(tree);
                s.parents = ps.clone();
                s.timestamp = i as i64 + 1;
                let id = store.put(&Object::Snapshot(s)).unwrap();
                ids.push(id);
                info.insert(id, (tree, ps));
            }
            let mut known = HashSet::from([root]);
            let mut stack: Vec<ObjectId> = known_tips.iter().map(|k| ids[k % ids.len()]).collect();
            while let Some(id) = stack.pop() {
                if known.insert(id) {
                    stack.extend(info[&id].1.iter().copied());
                }
            }
            let mut new: Vec<ObjectId> = ids.iter().copied().filter(|id| !known.contains(id)).collect();
            new.sort_by_key(|id| order[ids.iter().position(|x| x == id).unwrap()]);
            let new: Vec<(ObjectId, ObjectId, Vec<ObjectId>)> =
                new.iter().map(|id| (*id, info[id].0, info[id].1.iter().map(|p| info[p].0).collect())).collect();
            let mut sent = Vec::new();
            let mut walk = Introduced::new(&store, |id, raw| {
                assert_eq!(ObjectId::hash(&raw), id);
                sent.push(id);
                Ok(())
            });
            for (id, tree, parents) in &new {
                walk.snapshot(*id, *tree, parents.clone()).unwrap();
            }
            drop(walk);
            let set: HashSet<ObjectId> = sent.iter().copied().collect();
            proptest::prop_assert_eq!(set.len(), sent.len(), "an object sent twice");
            proptest::prop_assert_eq!(set, required(&store, &new));
        }
    }
}
