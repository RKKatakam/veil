//! Object storage (`docs/HUB.md` §2.1): immutable objects, per project, each under its BLAKE3 id or in a pack (S28, [`crate::pack`]). An object nothing references is invisible: the server only ever serves objects it reached from a committed snapshot, through the viewer's projection.

use std::{
    borrow::Cow,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use veil_core::{cache::LruCache, hub::encoding, ObjectId};

use crate::pack::{Found, Held, Index, Slot, StagedSlots};

/// How this server keeps the objects a push, an API commit or a landing batch keeps (`--object-layout`, `VEIL_OBJECT_LAYOUT`; `docs/design/server/object-layout.md`). Existing listed packs remain readable indefinitely, while new objects are always written under their own keys (`p/<project>/ab/cdef…`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ObjectLayout {
    /// One object per key (`p/<project>/ab/cdef…`), with uploads still staged in a container that is deleted when its push answers.
    #[default]
    Objects,
}

impl ObjectLayout {
    /// Its flag, environment variable and `stats.json` name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ObjectLayout::Objects => "objects",
        }
    }
}

impl std::fmt::Display for ObjectLayout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ObjectLayout {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<ObjectLayout, String> {
        match s {
            "objects" => Ok(ObjectLayout::Objects),
            "packs" => Err("packs: writing packs was removed in v1 (existing listed packs remain readable); use `objects`".into()),
            _ => Err(format!("{s}: expected `objects`")),
        }
    }
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Bytes>>;
    async fn put(&self, key: &str, data: Bytes) -> Result<()>;
    fn writes_at_once(&self) -> usize {
        crate::sync::PUTS_AT_ONCE
    }
    async fn exists(&self, key: &str) -> Result<bool>;
    async fn len(&self, key: &str) -> Result<Option<u64>> {
        Ok(self.get(key).await?.map(|b| b.len() as u64))
    }
    async fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
        Ok(self.get(key).await?.map(|b| detached_range(b, start, end)))
    }
    fn get_blocking(&self, _key: &str) -> Option<Result<Option<Bytes>>> {
        None
    }
    fn get_range_blocking(&self, _key: &str, _start: u64, _end: u64) -> Option<Result<Option<(Bytes, u64)>>> {
        None
    }
    async fn delete(&self, key: &str) -> Result<()>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>>;
    async fn list_counted(&self, prefix: &str, lists: &AtomicU64) -> Result<Vec<String>> {
        bump(lists);
        self.list(prefix).await
    }
}

/// Bytes `start..=end` of `b`, clamped.
pub(crate) fn slice(b: &Bytes, start: u64, end: u64) -> Bytes {
    let len = b.len() as u64;
    if start > end || start >= len {
        return Bytes::new();
    }
    b.slice(start as usize..=end.min(len - 1) as usize)
}

// A range can outlive a full decode or a store's whole-object fallback.
// Keep only the bytes the caller budgets for.
fn detached_range(bytes: Bytes, start: u64, end: u64) -> (Bytes, u64) {
    let part = slice(&bytes, start, end);
    let part = if part.len() < bytes.len() { owned(&part) } else { part };
    (part, bytes.len() as u64)
}

/// Object key of `id` in `project`.
pub fn object_key(project: i64, id: &ObjectId) -> String {
    let h = id.hex();
    format!("p/{project}/{}/{}", &h[..2], &h[2..])
}

/// Objects in a local directory: `<root>/p/<project>/ab/cdef…`, written to a temporary file, synced, then renamed into place.
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    pub fn new(root: impl Into<PathBuf>) -> FsStore {
        FsStore { root: root.into() }
    }

    fn path(&self, key: &str) -> Result<PathBuf> {
        if key.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            bail!("invalid object key");
        }
        Ok(self.root.join(key))
    }
}

#[async_trait]
impl BlobStore for FsStore {
    async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        match tokio::fs::read(self.path(key)?).await {
            Ok(b) => Ok(Some(Bytes::from(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn writes_at_once(&self) -> usize {
        256
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<()> {
        let path = self.path(key)?;
        let dir = path.parent().expect("keys have a directory").to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<()> {
            use std::io::Write;
            std::fs::create_dir_all(&dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(&data)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path).map_err(|e| e.error)?;
            std::fs::File::open(&dir)?.sync_all()?;
            Ok(())
        })
        .await?
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        Ok(tokio::fs::try_exists(self.path(key)?).await?)
    }

    async fn len(&self, key: &str) -> Result<Option<u64>> {
        match tokio::fs::metadata(self.path(key)?).await {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
        let path = self.path(key)?;
        tokio::task::spawn_blocking(move || file_range(&path, start, end)).await?
    }

    fn get_blocking(&self, key: &str) -> Option<Result<Option<Bytes>>> {
        Some((|| match std::fs::read(self.path(key)?) {
            Ok(b) => Ok(Some(Bytes::from(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        })())
    }

    fn get_range_blocking(&self, key: &str, start: u64, end: u64) -> Option<Result<Option<(Bytes, u64)>>> {
        Some(self.path(key).and_then(|p| file_range(&p, start, end)))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        match tokio::fs::remove_file(self.path(key)?).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let dir = self.path(prefix.trim_end_matches('/'))?;
        let prefix = prefix.trim_end_matches('/').to_string();
        tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
            let mut out = Vec::new();
            let mut stack = vec![(dir, prefix)];
            while let Some((d, k)) = stack.pop() {
                let rd = match std::fs::read_dir(&d) {
                    Ok(rd) => rd,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                for e in rd {
                    let e = e?;
                    let name = e.file_name().to_string_lossy().into_owned();
                    if e.file_type()?.is_dir() {
                        stack.push((e.path(), format!("{k}/{name}")));
                    } else if !name.starts_with(".tmp") {
                        out.push(format!("{k}/{name}"));
                    }
                }
            }
            out.sort();
            Ok(out)
        })
        .await?
    }
}

fn file_range(path: &std::path::Path, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
    use std::io::{Read, Seek};
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let len = f.metadata()?.len();
    if start > end || start >= len {
        return Ok(Some((Bytes::new(), len)));
    }
    f.seek(std::io::SeekFrom::Start(start))?;
    let mut buf = vec![0; (end.min(len - 1) - start + 1) as usize];
    f.read_exact(&mut buf)?;
    Ok(Some((Bytes::from(buf), len)))
}

fn s3_key_project(key: &str) -> i64 {
    key.strip_prefix("p/")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(id, _)| id.parse::<i64>().ok())
        .unwrap_or(0)
}

/// Objects in an S3 bucket (path-style URLs, as MinIO serves them).
pub struct S3Store {
    bucket: rusty_s3::Bucket,
    credentials: rusty_s3::Credentials,
    http: reqwest::Client,
    /// Per-project fair concurrency cap over S3 requests so one noisy project cannot trigger S3 `503 SlowDown` across all neighbors.
    in_flight: Arc<crate::limits::fair::FairPool<i64>>,
}

const S3_SIGN_FOR: Duration = Duration::from_secs(300);
const S3_RETRY_FOR: Duration = Duration::from_secs(10);
const S3_READ_TIMEOUT: Duration = Duration::from_secs(300);
const S3_START_RETRY_FOR: Duration = Duration::from_secs(60);
const S3_FIRST_WAIT: Duration = Duration::from_millis(25);
const S3_MOST_WAIT: Duration = Duration::from_secs(1);

/// Answers `503` ("slow down") or `429` an S3 store gave this process, every try counted: a hosted store's request-rate limit (DigitalOcean Spaces, BUG-2290) shows here (`stats.json`'s `s3_slow_down`).
pub static S3_SLOW_DOWN: AtomicU64 = AtomicU64::new(0);
/// S3 requests that still failed when `S3_RETRY_FOR` ran out (`stats.json`'s `s3_gave_up`).
pub static S3_GAVE_UP: AtomicU64 = AtomicU64::new(0);

/// The object store stayed busy (an answer that is tried again: 5xx, 429, 499) or unreachable for all of `S3_RETRY_FOR`. A request it fails is answered `503 busy` with a time to come back, never `500 internal` (BUG-2430: a MinIO restarting under load gave pushes "internal error").
#[derive(Debug)]
pub struct StoreUnavailable {
    what: String,
    source: Option<reqwest::Error>,
}

impl StoreUnavailable {
    pub fn new(what: impl Into<String>) -> StoreUnavailable {
        StoreUnavailable { what: what.into(), source: None }
    }
}

impl std::fmt::Display for StoreUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.what)
    }
}

impl std::error::Error for StoreUnavailable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|e| e as _)
    }
}

async fn s3_send(make: impl Fn() -> reqwest::RequestBuilder) -> Result<(u16, Bytes)> {
    s3_send_inner(make, false, S3_RETRY_FOR).await.map(|(status, _, body)| (status, body))
}

async fn s3_send_with_headers(make: impl Fn() -> reqwest::RequestBuilder) -> Result<(u16, reqwest::header::HeaderMap, Bytes)> {
    s3_send_inner(make, true, S3_RETRY_FOR).await
}

async fn s3_send_inner(
    make: impl Fn() -> reqwest::RequestBuilder,
    need_headers: bool,
    retry_for: Duration,
) -> Result<(u16, reqwest::header::HeaderMap, Bytes)> {
    let mut deadline: Option<tokio::time::Instant> = None;
    let mut wait = S3_FIRST_WAIT;
    for tries in 1.. {
        let answer = match make().send().await {
            Ok(resp) => {
                let status = resp.status();
                let headers = if need_headers { resp.headers().clone() } else { reqwest::header::HeaderMap::new() };
                resp.bytes().await.map(|body| (status, headers, body))
            }
            Err(e) => Err(e),
        };
        let failure = match answer {
            Ok((status, headers, body)) => {
                if !(status.is_server_error() || matches!(status.as_u16(), 429 | 499)) {
                    return Ok((status.as_u16(), headers, body));
                }
                if matches!(status.as_u16(), 503 | 429) {
                    S3_SLOW_DOWN.fetch_add(1, Ordering::Relaxed);
                }
                Ok(status)
            }
            Err(e) if e.is_builder() => return Err(anyhow::Error::new(e).context("S3 request")),
            Err(e) => Err(e),
        };
        let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now() + retry_for);
        let jitter = Duration::from_millis(u64::from(u16::from_le_bytes(veil_core::crypto::random_bytes::<2>())) % (wait.as_millis() as u64 + 1));
        if tokio::time::Instant::now() + wait + jitter >= dl {
            S3_GAVE_UP.fetch_add(1, Ordering::Relaxed);
            let error = match failure {
                Ok(status) => StoreUnavailable::new(format!("S3 {} answered HTTP {} {tries} times", method(&make), status.as_u16())),
                Err(e) => StoreUnavailable { what: format!("S3 {} failed {tries} times", method(&make)), source: Some(e) },
            };
            return Err(error.into());
        }
        tokio::time::sleep(wait + jitter).await;
        wait = (wait * 2).min(S3_MOST_WAIT);
    }
    unreachable!()
}

fn method(make: &impl Fn() -> reqwest::RequestBuilder) -> String {
    make().build().map(|r| r.method().to_string()).unwrap_or_default()
}

impl S3Store {
    /// `endpoint` e.g. `http://127.0.0.1:9000`. An `https` endpoint is trusted through the public roots, and also through the PEM certificates in the file `VEIL_S3_CA` names, when set: a store served with a deployment's own CA (`deploy/do`, MinIO on a droplet).
    pub fn new(endpoint: &str, bucket: &str, region: &str, key: &str, secret: &str) -> Result<S3Store> {
        let url = endpoint.parse().context("S3 endpoint")?;
        let bucket = rusty_s3::Bucket::new(url, rusty_s3::UrlStyle::Path, bucket.to_string(), region.to_string())
            .map_err(|e| anyhow!("S3 bucket: {e}"))?;
        // Bound connection and response stalls. Allow a large PUT to send its
        // body before the first response, and reset the read timer per chunk.
        let mut http = reqwest::Client::builder()
            .connect_timeout(S3_RETRY_FOR)
            .read_timeout(S3_READ_TIMEOUT)
            .pool_max_idle_per_host(256)
            .pool_idle_timeout(Duration::from_secs(15));
        if let Some(ca) = std::env::var_os("VEIL_S3_CA").filter(|v| !v.is_empty()) {
            let pem = std::fs::read(&ca).with_context(|| format!("reading VEIL_S3_CA ({})", PathBuf::from(&ca).display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem).context("VEIL_S3_CA: PEM certificates")?;
            if certs.is_empty() {
                bail!("VEIL_S3_CA ({}) holds no certificate", PathBuf::from(&ca).display());
            }
            for c in certs {
                http = http.add_root_certificate(c);
            }
        }
        Ok(S3Store {
            bucket,
            credentials: rusty_s3::Credentials::new(key, secret),
            http: http.build()?,
            in_flight: crate::limits::fair::FairPool::new(256, 128),
        })
    }

    /// Create the bucket if it does not exist (development and tests).
    pub async fn ensure_bucket(&self) -> Result<()> {
        use rusty_s3::S3Action;
        let _permit = self.in_flight.acquire(0).await;
        let url = self.bucket.create_bucket(&self.credentials).sign(S3_SIGN_FOR);
        let (status, _, _) = s3_send_inner(|| self.http.put(url.clone()), false, S3_START_RETRY_FOR).await?;
        if (200..300).contains(&status) || status == 409 {
            return Ok(());
        }
        bail!("creating the S3 bucket: HTTP {status}")
    }
}

#[async_trait]
impl BlobStore for S3Store {
    async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        use rusty_s3::S3Action;
        let _permit = self.in_flight.acquire(s3_key_project(key)).await;
        let url = self.bucket.get_object(Some(&self.credentials), key).sign(S3_SIGN_FOR);
        match s3_send(|| self.http.get(url.clone())).await? {
            (200, body) => Ok(Some(body)),
            (404, _) => Ok(None),
            (s, _) => bail!("S3 GET: HTTP {s}"),
        }
    }

    async fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
        use rusty_s3::S3Action;
        let _permit = self.in_flight.acquire(s3_key_project(key)).await;
        let url = self.bucket.get_object(Some(&self.credentials), key).sign(S3_SIGN_FOR);
        let range = if end == u64::MAX { format!("bytes={start}-") } else { format!("bytes={start}-{end}") };
        let (status, headers, body) = s3_send_with_headers(|| self.http.get(url.clone()).header("range", &range)).await?;
        let len = || -> Result<u64> {
            let v = headers.get("content-range").and_then(|v| v.to_str().ok()).unwrap_or_default();
            v.rsplit_once('/').and_then(|(_, l)| l.parse().ok()).ok_or_else(|| anyhow!("S3 GET with a range: no length in {v:?}"))
        };
        match status {
            206 => Ok(Some((body, len()?))),
            416 => Ok(self.len_with_permit(key).await?.map(|l| (Bytes::new(), l))),
            200 => Ok(Some(detached_range(body, start, end))),
            404 => Ok(None),
            s => bail!("S3 GET with a range: HTTP {s}"),
        }
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<()> {
        use rusty_s3::S3Action;
        let _permit = self.in_flight.acquire(s3_key_project(key)).await;
        let url = self.bucket.put_object(Some(&self.credentials), key).sign(S3_SIGN_FOR);
        let (status, _) = s3_send(|| self.http.put(url.clone()).body(data.clone())).await?;
        if !(200..300).contains(&status) {
            bail!("S3 PUT: HTTP {status}");
        }
        Ok(())
    }

    fn writes_at_once(&self) -> usize {
        128
    }

    async fn delete(&self, key: &str) -> Result<()> {
        use rusty_s3::S3Action;
        let _permit = self.in_flight.acquire(s3_key_project(key)).await;
        let url = self.bucket.delete_object(Some(&self.credentials), key).sign(S3_SIGN_FOR);
        match s3_send(|| self.http.delete(url.clone())).await?.0 {
            200..=299 | 404 => Ok(()),
            s => bail!("S3 DELETE: HTTP {s}"),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.list_counted(prefix, &AtomicU64::new(0)).await
    }

    async fn list_counted(&self, prefix: &str, lists: &AtomicU64) -> Result<Vec<String>> {
        use rusty_s3::S3Action;
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let _permit = self.in_flight.acquire(s3_key_project(prefix)).await;
            let mut action = self.bucket.list_objects_v2(Some(&self.credentials));
            action.with_prefix(prefix);
            if let Some(t) = &token {
                action.with_continuation_token(t.clone());
            }
            let url = action.sign(S3_SIGN_FOR);
            bump(lists);
            let (status, body) = s3_send(|| self.http.get(url.clone())).await?;
            if status != 200 {
                bail!("S3 LIST: HTTP {status}");
            }
            let page = rusty_s3::actions::ListObjectsV2::parse_response(&body).map_err(|e| anyhow!("S3 LIST: {e}"))?;
            out.extend(page.contents.into_iter().map(|c| c.key));
            match page.next_continuation_token {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        out.sort();
        Ok(out)
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        use rusty_s3::S3Action;
        let _permit = self.in_flight.acquire(s3_key_project(key)).await;
        let url = self.bucket.head_object(Some(&self.credentials), key).sign(S3_SIGN_FOR);
        match s3_send(|| self.http.head(url.clone())).await?.0 {
            200 => Ok(true),
            404 => Ok(false),
            s => bail!("S3 HEAD: HTTP {s}"),
        }
    }

    async fn len(&self, key: &str) -> Result<Option<u64>> {
        let _permit = self.in_flight.acquire(s3_key_project(key)).await;
        self.len_with_permit(key).await
    }
}

impl S3Store {
    async fn len_with_permit(&self, key: &str) -> Result<Option<u64>> {
        use rusty_s3::S3Action;
        let url = self.bucket.head_object(Some(&self.credentials), key).sign(S3_SIGN_FOR);
        let (status, headers, _) = s3_send_with_headers(|| self.http.head(url.clone())).await?;
        match status {
            200 => {
                let v = headers.get("content-length").and_then(|v| v.to_str().ok()).unwrap_or_default();
                Ok(Some(v.parse().map_err(|_| anyhow!("S3 HEAD: no length in {v:?}"))?))
            }
            404 => Ok(None),
            s => bail!("S3 HEAD: HTTP {s}"),
        }
    }
}

/// Decoded bytes the server holds at once, across every request: those an upload decodes (S27, BUG-1009), those the object routes and `fetch` have read and not sent yet (BUG-1087), and those a `Range` decodes. Each takes its share before it reads or decodes, and gives it back when it is done; an object larger than this takes all of it.
pub const DECODED_IN_FLIGHT: u32 = 256 << 20;
pub(crate) static DECODED: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(DECODED_IN_FLIGHT as usize);

/// How much more than the size its entry records an object may hold: the blob's header, or a sealed envelope's nonce, tag and label. A push whose entry records less is refused (`sync::check_changes`), so a recorded size bounds what reading its object holds.
pub const SIZE_SLACK: u64 = 4096;

/// A share of [`DECODED_IN_FLIGHT`] taken by one read or decoding.
pub struct ReadAhead(#[allow(dead_code)] tokio::sync::SemaphorePermit<'static>);

fn permits(cost: u64) -> u32 {
    cost.min(u64::from(DECODED_IN_FLIGHT)) as u32
}

impl ReadAhead {
    /// Wait for `cost` bytes: only for a request that holds none, so requests never wait on one another in a cycle.
    pub async fn wait(cost: u64) -> ReadAhead {
        ReadAhead(DECODED.acquire_many(permits(cost)).await.expect("never closed"))
    }

    /// `cost` bytes if they are free now.
    pub fn try_take(cost: u64) -> Option<ReadAhead> {
        DECODED.try_acquire_many(permits(cost)).ok().map(ReadAhead)
    }
}

/// The objects of every project, through an in-memory cache of recently
/// read objects (objects are immutable, so the cache never goes stale).
///
/// Objects are stored, cached and sent in their encoding
/// ([`veil_core::hub::encoding`], S27): compressed with zstd when that is
/// smaller. Each new object has its own key under its uncompressed id.
/// Legacy listed packs ([`crate::pack`]) also remain readable. Every whole
/// object is decoded within the object size limit and checked against its id
/// before it is cached or served, whichever way it was stored.
///
/// A **staged** pack (what an upload wrote) is no project's: its objects
/// are read only through [`Objects::get_staged`], by the request whose
/// receipts name it, and cached under keys of their own, so nothing staged
/// is ever answered as the project's.
pub struct Objects {
    store: Arc<dyn BlobStore>,
    layout: ObjectLayout,
    /// Encodings, checked against their ids.
    cache: LruCache<Bytes>,
    /// Decoded canonical bytes for objects up to [`RAW_CACHE_MAX_OBJECT`], checked against their ids.
    raw_cache: LruCache<Bytes>,
    /// The listed packs of every project, as this server knows them.
    packs: crate::pack::Packs,
    /// Optional cluster receipt key used to authenticate staged upload pack names (`BUG-2851`).
    receipt_key: Option<[u8; 32]>,
    /// Requests to the store, for the benchmarks' cost gates (`storage-and-cost.md` §9): writes, bytes written, reads, deletes, listings; of the writes, a push's and an upload's own (`own_writes`: those made in their scope, [`own`], counted where they are made: BUG-1398).
    pub writes: AtomicU64,
    pub written_bytes: AtomicU64,
    pub reads: AtomicU64,
    pub deletes: AtomicU64,
    pub lists: AtomicU64,
    /// Objects kept by pushes, API commits and landing batches.
    pub objects_kept: AtomicU64,
    /// Upload containers staged (`POST …/objects`).
    pub uploads: AtomicU64,
    /// Project object lookups answered from the object caches, and those that were not (BUG-2271).
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub own_writes: AtomicU64,
    /// Database commits that record or remove an unlisted pack row (an upload's, a push's own: S28; a discarded container's in `objects`), apart from a push's transaction.
    pub pack_rows: AtomicU64,
}

const MAX_OBJECT: u64 = veil_core::hub::wire::MAX_FRAME_OBJECT as u64;
const RAW_CACHE_MAX_OBJECT: usize = 1 << 20;

fn decoded(id: &ObjectId, enc: &Bytes) -> Result<Bytes> {
    match encoding::decode(id, enc, MAX_OBJECT).map_err(|_| anyhow!("stored object {} does not match its id", id.short()))? {
        Cow::Borrowed(_) => Ok(enc.clone()),
        Cow::Owned(raw) => Ok(Bytes::from(raw)),
    }
}

fn verified(id: &ObjectId, enc: &Bytes) -> Result<()> {
    encoding::verify(id, enc, MAX_OBJECT).map_err(|_| anyhow!("stored object {} does not match its id", id.short()))
}

fn decoded_cached(id: &ObjectId, enc: &Bytes) -> Result<Bytes> {
    match encoding::decode_trusted(id, enc, MAX_OBJECT).map_err(|_| anyhow!("stored object {} does not match its id", id.short()))? {
        Cow::Borrowed(_) => Ok(enc.clone()),
        Cow::Owned(raw) => Ok(Bytes::from(raw)),
    }
}

fn owned(b: &Bytes) -> Bytes {
    Bytes::copy_from_slice(b)
}

/// The server's own encoding of canonical encoding `raw` (S27).
pub fn encode(raw: Bytes) -> Bytes {
    match encoding::encode(&raw) {
        Cow::Borrowed(_) => raw,
        Cow::Owned(z) => Bytes::from(z),
    }
}

/// Why [`Objects::keep`] could not finish.
#[derive(Debug)]
pub enum KeepError {
    /// One of the staged containers named by `containers` was discarded.
    Discarded,
    /// Storage or encoding failed.
    Store(anyhow::Error),
}

/// Options for [`Objects::keep`].
#[derive(Clone, Copy)]
pub struct KeepOpts {
    /// Worker threads used to compress `made` objects.
    pub encode_threads: usize,
    /// Whether the caller already holds [`DECODED_IN_FLIGHT`] for its bytes.
    pub already_held: bool,
}

type KeepWriteSet = tokio::task::JoinSet<Result<(ObjectId, Bytes, Option<Bytes>, Option<ReadAhead>)>>;

#[derive(Clone, Copy)]
struct KeepWriteCtx {
    project: i64,
    at_once: usize,
    already_held: bool,
}

async fn encode_many(objects: Vec<(ObjectId, Bytes)>, threads: usize) -> Result<Vec<(ObjectId, Bytes, Bytes)>> {
    let threads = threads.max(1);
    tokio::task::spawn_blocking(move || {
        if threads == 1 || objects.len() < 64 {
            return objects
                .into_iter()
                .map(|(id, raw)| {
                    let enc = encode(raw.clone());
                    (id, raw, enc)
                })
                .collect();
        }
        let chunk_len = objects.len().div_ceil(threads).max(1);
        std::thread::scope(|s| {
            let handles: Vec<_> = objects
                .chunks(chunk_len)
                .map(|part| {
                    crate::spawn_scoped(s, move || -> Vec<(ObjectId, Bytes, Bytes)> {
                        part.iter()
                            .map(|(id, raw)| (*id, raw.clone(), encode(raw.clone())))
                            .collect()
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(objects.len());
            for h in handles {
                out.extend(h.join().expect("object encoder panicked"));
            }
            out
        })
    })
    .await
    .map_err(Into::into)
}

/// Run `f` as a push's or an upload's own work: the storage writes made in it count in [`Objects::own_writes`] (BUG-1398: attributed where they are made, not by subtracting known kinds of other work).
pub async fn own<F: std::future::Future>(f: F) -> F::Output {
    crate::limits::with_own_writes(true, f).await
}

/// Run `f` outside a push's or an upload's own storage-write count (BUG-1624: lazy projections of already-committed history).
pub async fn not_own<F: std::future::Future>(f: F) -> F::Output {
    crate::limits::with_own_writes(false, f).await
}

fn count_write(o: &Objects, bytes: usize) {
    bump(&o.writes);
    o.written_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    if crate::limits::is_own_write() {
        bump(&o.own_writes);
    }
}

type Run = Vec<(ObjectId, Slot)>;

/// Group slots sorted by offset into reads of at most `span` bytes, except
/// that a single larger object always has a run of its own.
fn slot_runs(slots: Run, span: u64) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut run = Run::new();
    for (id, s) in slots {
        if let (Some(first), Some(last)) = (run.first(), run.last()) {
            if s.offset > last.1.last().saturating_add(1 + PREFETCH_GAP) || s.last() - first.1.offset >= span {
                runs.push(std::mem::take(&mut run));
            }
        }
        run.push((id, s));
    }
    if !run.is_empty() {
        runs.push(run);
    }
    runs
}

/// [`Objects::prefetch`]: the most bytes between two neighbours read in
/// one request, the most bytes one request reads, and requests at once.
pub const PREFETCH_GAP: u64 = 64 << 10;
pub const PREFETCH_SPAN: u64 = 2 << 20;
const PREFETCH_AT_ONCE: usize = 8;

enum Place {
    Pack(Arc<str>, Slot),
    /// Its stored length.
    Loose(u64),
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

impl Objects {
    /// Objects in `store`, without a database: packs this process lists are its only listed packs (unit tests).
    pub fn new(store: Arc<dyn BlobStore>, cache_bytes: usize) -> Objects {
        Objects::with_db(store, cache_bytes, None)
    }

    /// Objects in `store`, with the packs listed in `db`.
    pub fn with_db(store: Arc<dyn BlobStore>, cache_bytes: usize, db: Option<sqlx::PgPool>) -> Objects {
        Objects::with_layout(store, cache_bytes, db, ObjectLayout::Objects)
    }

    /// Objects in `store`, keeping new objects in `layout`.
    pub fn with_layout(store: Arc<dyn BlobStore>, cache_bytes: usize, db: Option<sqlx::PgPool>, layout: ObjectLayout) -> Objects {
        Objects::with_layout_and_budget(store, cache_bytes, db, layout, None)
    }

    /// Objects in `store`, keeping new objects in `layout`, with an optional shared [`veil_core::cache::CacheBudget`] over both caches.
    pub fn with_layout_and_budget(
        store: Arc<dyn BlobStore>,
        cache_bytes: usize,
        db: Option<sqlx::PgPool>,
        layout: ObjectLayout,
        budget: Option<&Arc<veil_core::cache::CacheBudget>>,
    ) -> Objects {
        let raw_bytes = (cache_bytes / 4).max(1);
        let enc_bytes = cache_bytes.saturating_sub(raw_bytes).max(1);
        let (cache, raw_cache) = match budget {
            Some(b) => (LruCache::with_budget(enc_bytes, b), LruCache::with_budget(raw_bytes, b)),
            None => (LruCache::new(enc_bytes), LruCache::new(raw_bytes)),
        };
        Objects {
            store,
            layout,
            cache,
            raw_cache,
            packs: crate::pack::Packs::new(db),
            receipt_key: None,
            writes: Default::default(),
            written_bytes: Default::default(),
            reads: Default::default(),
            deletes: Default::default(),
            lists: Default::default(),
            objects_kept: Default::default(),
            uploads: Default::default(),
            cache_hits: Default::default(),
            cache_misses: Default::default(),
            own_writes: Default::default(),
            pack_rows: Default::default(),
        }
    }

    /// Attach the cluster upload-receipt key so staged upload pack names are authenticated to `(project, person)` (`BUG-2851`).
    pub fn with_receipt_key(mut self, key: [u8; 32]) -> Objects {
        self.receipt_key = Some(key);
        self
    }

    /// How this server keeps new objects.
    pub fn layout(&self) -> ObjectLayout {
        self.layout
    }

    /// The server's bound on pack indexes held outside the lookup maps.
    pub fn index_bound(&self) -> &crate::pack::Bound {
        self.packs.bound()
    }

    /// Combined weight of the encoded and decoded object caches.
    pub fn cached_bytes(&self) -> usize {
        self.cache.stats().weight + self.raw_cache.stats().weight
    }

    /// Key of decoded tree `id` of `project` in [`crate::Hub::trees`].
    pub fn tree_key(&self, project: i64, id: &ObjectId) -> ObjectId {
        let mut h = blake3::Hasher::new();
        h.update(b"tree");
        h.update(&project.to_le_bytes());
        h.update(&id.0);
        ObjectId(*h.finalize().as_bytes())
    }

    fn cache_key(&self, project: i64, id: &ObjectId) -> ObjectId {
        let mut h = blake3::Hasher::new();
        h.update(&project.to_le_bytes());
        h.update(&id.0);
        ObjectId(*h.finalize().as_bytes())
    }

    /// Key of object `id` of staged pack `name` of `project`, in the object cache and (`tree`) in [`crate::Hub::trees`]: never a project's key.
    pub fn staged_key(project: i64, name: &str, id: &ObjectId, tree: bool) -> ObjectId {
        let mut h = blake3::Hasher::new();
        h.update(if tree { b"staged tree" } else { b"staged" });
        h.update(&project.to_le_bytes());
        h.update(name.as_bytes());
        h.update(&id.0);
        ObjectId(*h.finalize().as_bytes())
    }

    /// Underlying blob store.
    pub fn blob_store(&self) -> &Arc<dyn BlobStore> {
        &self.store
    }

    /// Underlying pack lookup state.
    pub fn packs(&self) -> &crate::pack::Packs {
        &self.packs
    }

    /// Drop packs `names` from `project`'s in-memory lookup map (S29).
    pub fn forget_packs(&self, project: i64, names: &[Arc<str>]) {
        self.packs.forget(project, names);
    }

    async fn in_pack(&self, project: i64, id: &ObjectId, again: bool, since: Instant) -> Result<Option<(Arc<str>, Slot)>> {
        self.packs.locate(&self.store, project, id, again, since, &self.reads).await
    }

    /// Ensure `project`'s listed packs have been loaded at least once on this server so concurrent lookups do not queue on the listing mutex.
    pub async fn warm_packs(&self, project: i64) -> Result<()> {
        if matches!(self.packs.find(project, &ObjectId([0; 32])), Found::Unloaded) {
            self.packs.refresh(&self.store, project, Instant::now(), &self.reads).await?;
        }
        Ok(())
    }

    async fn try_pack_range(&self, project: i64, name: &Arc<str>, id: &ObjectId, s: Slot, start: u64, end: u64) -> Result<Option<Bytes>> {
        const ONE_READ: u64 = 1 << 20;
        const HEAD: u64 = crate::pack::ENTRY_HEAD;
        let len = s.encoding_len();
        let last = end.min(len.saturating_sub(1));
        let key = crate::pack::key(project, name);
        let key = &key;
        let read = |from: u64, to: u64| async move {
            bump(&self.reads);
            let Some((b, _)) = self.store.get_range(key, from, to).await? else {
                return Ok(None);
            };
            if b.len() as u64 != to - from + 1 {
                bail!("pack {name} is shorter than its index");
            }
            Ok::<Option<Bytes>, anyhow::Error>(Some(b))
        };
        if start > last || len == 0 {
            let Some(b) = read(s.offset, s.offset + HEAD - 1).await? else {
                self.packs.forget(project, std::slice::from_ref(name));
                return Ok(None);
            };
            crate::pack::entry(id, s, &b)?;
            return Ok(Some(Bytes::new()));
        }
        if start <= ONE_READ {
            let Some(b) = read(s.offset, s.offset + HEAD + last).await? else {
                self.packs.forget(project, std::slice::from_ref(name));
                return Ok(None);
            };
            crate::pack::entry(id, s, &b)?;
            return Ok(Some(b.slice((HEAD + start) as usize..)));
        }
        let Some(b) = read(s.offset, s.offset + HEAD - 1).await? else {
            self.packs.forget(project, std::slice::from_ref(name));
            return Ok(None);
        };
        crate::pack::entry(id, s, &b)?;
        let Some(body) = read(s.offset + HEAD + start, s.offset + HEAD + last).await? else {
            self.packs.forget(project, std::slice::from_ref(name));
            return Ok(None);
        };
        Ok(Some(body))
    }

    async fn pack_range_again(&self, project: i64, id: &ObjectId, since: Instant, start: u64, end: u64) -> Result<Option<(Bytes, Arc<str>, Slot)>> {
        let mut gone = None;
        for _ in 0..3 {
            let Some((n, s)) = self.in_pack(project, id, true, since).await? else {
                return Ok(None);
            };
            if let Some(b) = self.try_pack_range(project, &n, id, s, start, end).await? {
                return Ok(Some((b, n, s)));
            }
            gone = Some(n);
        }
        Err(anyhow!("listed pack {} is not in the store", gone.as_deref().unwrap_or("")))
    }

    async fn load_encoding(&self, project: i64, id: &ObjectId) -> Result<Option<Bytes>> {
        let since = Instant::now();
        if let Some((n, s)) = self.in_pack(project, id, false, since).await? {
            if let Some(b) = self.try_pack_range(project, &n, id, s, 0, u64::MAX).await? {
                return Ok(Some(b));
            }
        }
        bump(&self.reads);
        if let Some(enc) = self.store.get(&object_key(project, id)).await? {
            return Ok(Some(enc));
        }
        Ok(self.pack_range_again(project, id, since, 0, u64::MAX).await?.map(|(b, _, _)| b))
    }

    async fn stored(&self, project: i64, id: &ObjectId) -> Result<bool> {
        let since = Instant::now();
        if let Some((n, _)) = self.in_pack(project, id, false, since).await? {
            bump(&self.reads);
            if self.store.exists(&crate::pack::key(project, &n)).await? {
                return Ok(true);
            }
            self.packs.forget(project, &[n]);
        }
        bump(&self.reads);
        if self.store.exists(&object_key(project, id)).await? {
            return Ok(true);
        }
        Ok(self.in_pack(project, id, true, since).await?.is_some())
    }

    /// The object `id` of `project` (its canonical encoding), checked against its id.
    pub async fn get(&self, project: i64, id: &ObjectId) -> Result<Option<Bytes>> {
        let ck = self.cache_key(project, id);
        if let Some(raw) = self.raw_cache.get(&ck) {
            bump(&self.cache_hits);
            return Ok(Some(raw));
        }
        match self.cache.get(&ck) {
            Some(enc) => {
                bump(&self.cache_hits);
                let raw = decoded_cached(id, &enc)?;
                if raw.len() <= RAW_CACHE_MAX_OBJECT {
                    self.raw_cache.insert_scoped(ck, project, raw.clone(), raw.len());
                }
                Ok(Some(raw))
            }
            None => {
                bump(&self.cache_misses);
                let enc = self.load_encoding(project, id).await?;
                Ok(self.load(project, ck, id, enc)?.map(|(_, raw)| raw))
            }
        }
    }

    /// The encoding of object `id` of `project`, as stored (and sent to a client that reads encoded frames), checked against its id.
    pub async fn get_encoded(&self, project: i64, id: &ObjectId) -> Result<Option<Bytes>> {
        let ck = self.cache_key(project, id);
        if let Some(enc) = self.cache.get(&ck) {
            bump(&self.cache_hits);
            return Ok(Some(enc));
        }
        bump(&self.cache_misses);
        let enc = self.load_encoding(project, id).await?;
        Ok(self.load(project, ck, id, enc)?.map(|(enc, _)| enc))
    }

    fn load(&self, project: i64, ck: ObjectId, id: &ObjectId, enc: Option<Bytes>) -> Result<Option<(Bytes, Bytes)>> {
        let Some(enc) = enc else { return Ok(None) };
        let enc = owned(&enc);
        let raw = decoded(id, &enc)?;
        self.cache.insert_scoped(ck, project, enc.clone(), enc.len());
        if raw.len() <= RAW_CACHE_MAX_OBJECT {
            self.raw_cache.insert_scoped(ck, project, raw.clone(), raw.len());
        }
        Ok(Some((enc, raw)))
    }

    /// [`Objects::get`] from a blocking thread: a local store is read directly where this server knows where the object is; any other through `rt`.
    pub fn get_blocking(&self, rt: &tokio::runtime::Handle, project: i64, id: &ObjectId) -> Result<Option<Bytes>> {
        self.get_blocking_inner(rt, project, id, true)
    }

    /// Read and verify object `id` from a blocking thread without inserting into the shared LRU caches on a miss (used by sequential history scans).
    pub fn get_ephemeral_blocking(&self, rt: &tokio::runtime::Handle, project: i64, id: &ObjectId) -> Result<Option<Bytes>> {
        self.get_blocking_inner(rt, project, id, false)
    }

    fn get_blocking_inner(&self, rt: &tokio::runtime::Handle, project: i64, id: &ObjectId, cache_on_miss: bool) -> Result<Option<Bytes>> {
        let ck = self.cache_key(project, id);
        if let Some(raw) = self.raw_cache.get(&ck) {
            bump(&self.cache_hits);
            return Ok(Some(raw));
        }
        if let Some(enc) = self.cache.get(&ck) {
            bump(&self.cache_hits);
            let raw = decoded_cached(id, &enc)?;
            if cache_on_miss && raw.len() <= RAW_CACHE_MAX_OBJECT {
                self.raw_cache.insert_scoped(ck, project, raw.clone(), raw.len());
            }
            return Ok(Some(raw));
        }
        let direct = match self.packs.find(project, id) {
            Found::At(n, s) => self.store.get_range_blocking(&crate::pack::key(project, &n), s.offset, s.last()).and_then(|r| match r {
                Ok(Some((b, _))) if b.len() == s.len as usize => {
                    Some(crate::pack::entry(id, s, &b).map(|_| Some(b.slice(crate::pack::ENTRY_HEAD as usize..))))
                }
                Ok(None) => {
                    bump(&self.reads);
                    self.packs.forget(project, &[n]);
                    None
                }
                Ok(Some(_)) => Some(Err(anyhow!("pack {n} is shorter than its index"))),
                Err(e) => Some(Err(e)),
            }),
            Found::Absent => self.store.get_blocking(&object_key(project, id)).and_then(|r| match r {
                Ok(None) => {
                    bump(&self.reads);
                    None
                }
                r => Some(r),
            }),
            Found::Paged | Found::Unloaded => None,
        };
        if cache_on_miss {
            let Some(r) = direct else {
                return rt.block_on(self.get(project, id));
            };
            bump(&self.cache_misses);
            bump(&self.reads);
            Ok(self.load(project, ck, id, r?)?.map(|(_, raw)| raw))
        } else {
            bump(&self.cache_misses);
            let enc = match direct {
                Some(r) => {
                    bump(&self.reads);
                    r?
                }
                None => rt.block_on(self.load_encoding(project, id))?,
            };
            let Some(enc) = enc else { return Ok(None) };
            Ok(Some(decoded(id, &enc)?))
        }
    }

    /// Store object `id` (its canonical encoding `raw`) loose, compressed when that is smaller.
    pub async fn put(&self, project: i64, id: &ObjectId, raw: Bytes) -> Result<()> {
        let small = (raw.len() <= RAW_CACHE_MAX_OBJECT).then(|| raw.clone());
        self.put_encoded(project, id, encode(raw)).await?;
        if let Some(raw) = small {
            self.raw_cache.insert_scoped(self.cache_key(project, id), project, raw.clone(), raw.len());
        }
        Ok(())
    }

    /// Store `enc`, an encoding of object `id` the caller has checked, loose.
    pub async fn put_encoded(&self, project: i64, id: &ObjectId, enc: Bytes) -> Result<()> {
        count_write(self, enc.len());
        self.store.put(&object_key(project, id), enc.clone()).await?;
        self.cache.insert_scoped(self.cache_key(project, id), project, enc.clone(), enc.len());
        Ok(())
    }

    /// Store object `id` loose without inserting into the object caches (for derived search segments, which live decoded in [`crate::Hub::segments`] only when a query reads them).
    pub async fn put_ephemeral(&self, project: i64, id: &ObjectId, raw: Bytes) -> Result<()> {
        let enc = encode(raw);
        count_write(self, enc.len());
        self.store.put(&object_key(project, id), enc).await
    }

    /// Write `objects` (encodings the caller has checked or made) as one staged pack of `project` in one storage write: its name, index and length. Recorded staged for `person` before it is written, so the database names every container in storage. Its index is held under a share of the server's bound on indexes (BUG-1496), taken before it is built.
    pub async fn put_pack(&self, project: i64, person: i64, objects: Vec<(ObjectId, Bytes)>) -> Result<(Arc<str>, Held)> {
        self.write_pack(project, person, objects, None).await
    }

    async fn write_pack(
        &self,
        project: i64,
        person: i64,
        objects: Vec<(ObjectId, Bytes)>,
        reservation: Option<crate::tenants::StorageReservation>,
    ) -> Result<(Arc<str>, Held)> {
        let name: Arc<str> = match &self.receipt_key {
            Some(key) => crate::pack::new_staged_name(key, project, person).into(),
            None => crate::pack::new_name().into(),
        };
        let prepared = async {
            let share = self.packs.bound().take_for(Some(project), Index::write_weight_of(objects.len()) as u64).await?;
            for (id, enc) in &objects {
                self.cache.insert_scoped(Self::staged_key(project, &name, id, false), project, enc.clone(), enc.len());
            }
            let (bytes, index) = crate::pack::build(objects)?;
            self.packs.record_staged_by(project, Some(person), &name, bytes.len() as u64, index.len()).await?;
            bump(&self.pack_rows);
            Ok::<_, anyhow::Error>((share, bytes, index))
        }.await;
        let (share, bytes, index) = match prepared {
            Ok(p) => p,
            Err(e) => {
                if let Some(r) = reservation {
                    r.release().await;
                }
                return Err(e);
            }
        };
        let size = bytes.len() as u64;
        // Once recorded, the row owns the charge. Only its transition to
        // DISCARDED can return it, including when a failed PUT needs sweeping.
        let charged = reservation.is_some();
        if let Some(r) = reservation {
            let count = index.len() as i64;
            r.commit(crate::pack::payload_bytes(size as i64, count), count).await;
        }
        count_write(self, size as usize);
        if let Err(e) = self.store.put(&crate::pack::key(project, &name), bytes).await {
            let cleanup = if charged {
                self.discard_refused(project, std::slice::from_ref(&name)).await
            } else {
                self.packs.clear_staged_owner(project, &name).await
            };
            if let Err(cleanup) = cleanup {
                return Err(e.context(format!("cleaning up failed upload {name}: {cleanup:#}")));
            }
            return Err(e);
        }
        Ok((name, Held::new(Arc::new(index), size, share)))
    }

    /// Return a recently staged pack of `person` that already holds every id in `ids` (if still usable), without writing any new storage.
    pub async fn reuse_staged(&self, project: i64, person: i64, ids: &[ObjectId]) -> Result<Option<Arc<str>>> {
        self.packs.staged_holding(project, person, ids).await
    }

    /// Stage `objects` as a newly written temporary upload container without reusing an existing pack.
    pub async fn stage_new(&self, project: i64, person: i64, objects: Vec<(ObjectId, Bytes)>) -> Result<Arc<str>> {
        bump(&self.uploads);
        let (name, held) = self.put_pack(project, person, objects).await?;
        self.packs.staged_index_here(project, &name, held);
        Ok(name)
    }

    /// Stage an upload with its quota reservation in the caller's detached task.
    pub(crate) async fn stage_reserved(
        &self,
        project: i64,
        person: i64,
        objects: Vec<(ObjectId, Bytes)>,
        reservation: crate::tenants::StorageReservation,
    ) -> Result<Arc<str>> {
        bump(&self.uploads);
        let (name, held) = self.write_pack(project, person, objects, Some(reservation)).await?;
        self.packs.staged_index_here(project, &name, held);
        Ok(name)
    }

    /// Stage `objects` (checked encodings `person` uploaded) as one temporary upload container, recorded before it is written: its name. Its objects are cached under staged keys only. Objects all held by a container the person staged here recently (and not discarded) get that container again: a push that lost a race uploads the same objects again (BUG-1157).
    pub async fn stage(&self, project: i64, person: i64, objects: Vec<(ObjectId, Bytes)>) -> Result<Arc<str>> {
        let ids: Vec<ObjectId> = objects.iter().map(|(id, _)| *id).collect();
        if let Some(name) = self.reuse_staged(project, person, &ids).await? {
            return Ok(name);
        }
        self.stage_new(project, person, objects).await
    }

    /// Keep the objects a push, an API commit or a landing batch retains: those in `touched` from `containers` (staged uploads) and those in `made` (canonical encodings built on the server). Writes every unique kept object under its own key `p/<project>/<2 hex>/<62 hex>`, always writing (never skipping when already stored: `object-layout.md` §3.2 fact 2 and §5.2 threat 4), at most `BlobStore::writes_at_once` at a time, with container reads and in-flight buffers held under [`DECODED_IN_FLIGHT`].
    pub async fn keep(
        &self,
        project: i64,
        containers: &[(Arc<str>, StagedSlots)],
        touched: &std::collections::HashSet<ObjectId>,
        made: Vec<(ObjectId, Bytes)>,
        opts: KeepOpts,
    ) -> std::result::Result<(), KeepError> {
        const WHOLE_CONTAINER_MAX: u64 = 16 << 20;
        const MADE_CHUNK_OBJECTS: usize = 128;
        const MADE_CHUNK_BYTES: usize = 16 << 20;

        let cx = KeepWriteCtx {
            project,
            at_once: self.store.writes_at_once().max(1),
            already_held: opts.already_held,
        };
        let mut kept: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
        let mut set: KeepWriteSet = tokio::task::JoinSet::new();

        for (name, sp) in containers {
            let mut cached_entries: Vec<(ObjectId, Bytes)> = Vec::new();
            let mut uncached: Vec<(ObjectId, Slot)> = Vec::new();
            for &(id, slot) in &sp.slots {
                if !touched.contains(&id) || !kept.insert(id) {
                    continue;
                }
                if let Some(enc) = self.cache.get(&Self::staged_key(project, name, &id, false)) {
                    cached_entries.push((id, enc));
                } else {
                    uncached.push((id, slot));
                }
            }
            if !cached_entries.is_empty()
                && self.staged_slots(project, name, &[]).await.map_err(KeepError::Store)?.is_none()
            {
                return Err(KeepError::Discarded);
            }
            for (id, enc) in cached_entries {
                self.enqueue_keep_write(cx, false, false, &mut set, id, enc, None).await?;
            }
            if uncached.is_empty() {
                continue;
            }
            uncached.sort_by_key(|(_, s)| s.offset);
            let uncached_bytes: u64 = uncached.iter().map(|(_, s)| u64::from(s.len)).sum();
            let read_whole = sp.size <= WHOLE_CONTAINER_MAX
                && (uncached.len() == sp.objects || (uncached.len() > 1 && uncached_bytes.saturating_mul(2) >= sp.size));
            if read_whole {
                self.drain_keep_writes(project, &mut set).await?;
                let run_held = if !opts.already_held {
                    Some(ReadAhead::wait(sp.size).await)
                } else {
                    ReadAhead::try_take(sp.size)
                };
                bump(&self.reads);
                let bytes = self
                    .store
                    .get(&crate::pack::key(project, name))
                    .await
                    .map_err(KeepError::Store)?
                    .ok_or(KeepError::Discarded)?;
                if bytes.len() as u64 != sp.size {
                    return Err(KeepError::Store(anyhow!(
                        "staged pack {name} has length {}, expected {}",
                        bytes.len(),
                        sp.size
                    )));
                }
                crate::pack::parse_index(&bytes, Some(sp.size)).map_err(KeepError::Store)?;
                self.keep_uncached_entries(
                    cx,
                    (name, sp.size),
                    &uncached,
                    Some(((0, bytes), run_held)),
                    &mut set,
                )
                .await?;
            } else {
                for run in slot_runs(uncached, WHOLE_CONTAINER_MAX) {
                    self.keep_uncached_entries(cx, (name, sp.size), &run, None, &mut set)
                        .await?;
                }
            }
        }

        let mut chunk: Vec<(ObjectId, Bytes)> = Vec::new();
        let mut chunk_bytes = 0usize;
        for (id, raw) in made {
            if !kept.insert(id) {
                continue;
            }
            chunk_bytes += raw.len();
            chunk.push((id, raw));
            if chunk.len() >= MADE_CHUNK_OBJECTS || chunk_bytes >= MADE_CHUNK_BYTES {
                let encoded = encode_many(std::mem::take(&mut chunk), opts.encode_threads)
                    .await
                    .map_err(KeepError::Store)?;
                chunk_bytes = 0;
                for (id, raw, enc) in encoded {
                    let raw_small = (raw.len() <= RAW_CACHE_MAX_OBJECT).then_some(raw);
                    self.enqueue_keep_write(cx, false, true, &mut set, id, enc, raw_small).await?;
                }
            }
        }
        if !chunk.is_empty() {
            let encoded = encode_many(chunk, opts.encode_threads).await.map_err(KeepError::Store)?;
            for (id, raw, enc) in encoded {
                let raw_small = (raw.len() <= RAW_CACHE_MAX_OBJECT).then_some(raw);
                self.enqueue_keep_write(cx, false, true, &mut set, id, enc, raw_small).await?;
            }
        }

        self.drain_keep_writes(project, &mut set).await
    }

    async fn keep_uncached_entries(
        &self,
        cx: KeepWriteCtx,
        (name, pack_size): (&str, u64),
        entries: &[(ObjectId, Slot)],
        initial: Option<((u64, Bytes), Option<ReadAhead>)>,
        set: &mut KeepWriteSet,
    ) -> std::result::Result<(), KeepError> {
        let (mut loaded, mut run_held) = match initial {
            Some((b, h)) => (Some(b), h),
            None => (None, None),
        };
        let pack_key = crate::pack::key(cx.project, name);
        let end = entries.last().expect("non-empty entries").1.last();
        for (idx, &(id, s)) in entries.iter().enumerate() {
            if loaded.is_none() {
                let span = end - s.offset + 1;
                self.drain_keep_writes(cx.project, set).await?;
                run_held = if !cx.already_held {
                    Some(ReadAhead::wait(span).await)
                } else {
                    ReadAhead::try_take(span)
                };
                bump(&self.reads);
                let (bytes, total_size) = self
                    .store
                    .get_range(&pack_key, s.offset, end)
                    .await
                    .map_err(KeepError::Store)?
                    .ok_or(KeepError::Discarded)?;
                if total_size != pack_size || bytes.len() as u64 != span {
                    return Err(KeepError::Store(anyhow!("staged pack {name} is shorter than its index")));
                }
                loaded = Some((s.offset, bytes));
            }
            let enc = {
                let (buf_start, buf) = loaded.as_ref().expect("loaded");
                if s.offset < *buf_start {
                    return Err(KeepError::Store(anyhow!("staged pack {name} slots out of order")));
                }
                let (from, to) = ((s.offset - buf_start) as usize, (s.last() - buf_start) as usize);
                if to >= buf.len() {
                    return Err(KeepError::Store(anyhow!("staged pack {name} is shorter than its index")));
                }
                Bytes::copy_from_slice(crate::pack::entry(&id, s, &buf[from..=to]).map_err(KeepError::Store)?)
            };
            if idx + 1 == entries.len() {
                loaded = None;
            }
            let prefix = &enc[..enc.len().min(encoding::HEADER)];
            let declared = encoding::declared_len(prefix, enc.len() as u64)
                .filter(|&d| d <= MAX_OBJECT)
                .ok_or_else(|| KeepError::Store(anyhow!("stored object {} does not match its id", id.short())))?;
            let window = encoding::declared_window(prefix)
                .filter(|&w| w <= encoding::MAX_WINDOW)
                .ok_or_else(|| KeepError::Store(anyhow!("stored object {} does not match its id", id.short())))?;
            let need = declared.max(window);
            let decode_held = if cx.already_held {
                ReadAhead::try_take(need)
            } else if let Some(p) = ReadAhead::try_take(need) {
                Some(p)
            } else {
                loaded = None;
                self.drain_keep_writes(cx.project, set).await?;
                run_held = None;
                let enc_cost = enc.len() as u64;
                Some(ReadAhead::wait(enc_cost.saturating_add(need)).await)
            };
            let raw_small = if (declared as usize) <= RAW_CACHE_MAX_OBJECT {
                let raw = if declared > 16 * 1024 {
                    let enc_chk = enc.clone();
                    tokio::task::spawn_blocking(move || decoded(&id, &enc_chk))
                        .await
                        .map_err(|e| KeepError::Store(e.into()))?
                        .map_err(KeepError::Store)?
                } else {
                    decoded(&id, &enc).map_err(KeepError::Store)?
                };
                Some(raw)
            } else {
                let enc_chk = enc.clone();
                tokio::task::spawn_blocking(move || verified(&id, &enc_chk))
                    .await
                    .map_err(|e| KeepError::Store(e.into()))?
                    .map_err(KeepError::Store)?;
                None
            };
            drop(decode_held);
            self.enqueue_keep_write(cx, run_held.is_some(), true, set, id, enc, raw_small).await?;
        }
        drop(loaded);
        self.drain_keep_writes(cx.project, set).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn enqueue_keep_write(
        &self,
        cx: KeepWriteCtx,
        covered_by_run: bool,
        already_owned: bool,
        set: &mut KeepWriteSet,
        id: ObjectId,
        enc: Bytes,
        raw_small: Option<Bytes>,
    ) -> std::result::Result<(), KeepError> {
        while set.len() >= cx.at_once {
            self.join_one_keep_write(cx.project, set).await?;
        }
        let cost = enc.len() as u64;
        let permit = if covered_by_run {
            None
        } else if set.is_empty() && !cx.already_held {
            Some(ReadAhead::wait(cost).await)
        } else {
            loop {
                if let Some(p) = ReadAhead::try_take(cost) {
                    break Some(p);
                }
                if !set.is_empty() {
                    self.join_one_keep_write(cx.project, set).await?;
                } else {
                    break None;
                }
            }
        };
        let enc = if already_owned { enc } else { owned(&enc) };
        count_write(self, enc.len());
        bump(&self.objects_kept);
        let store = self.store.clone();
        let key = object_key(cx.project, &id);
        set.spawn(async move {
            store.put(&key, enc.clone()).await?;
            Ok((id, enc, raw_small, permit))
        });
        Ok(())
    }

    async fn join_one_keep_write(
        &self,
        project: i64,
        set: &mut KeepWriteSet,
    ) -> std::result::Result<(), KeepError> {
        let Some(done) = set.join_next().await else { return Ok(()) };
        let (id, enc, raw_small, _permit) = done.map_err(|e| KeepError::Store(e.into()))?.map_err(KeepError::Store)?;
        let ck = self.cache_key(project, &id);
        self.cache.insert_scoped(ck, project, enc.clone(), enc.len());
        if let Some(raw) = raw_small {
            self.raw_cache.insert_scoped(ck, project, raw.clone(), raw.len());
        }
        Ok(())
    }

    async fn drain_keep_writes(
        &self,
        project: i64,
        set: &mut KeepWriteSet,
    ) -> std::result::Result<(), KeepError> {
        while !set.is_empty() {
            self.join_one_keep_write(project, set).await?;
        }
        Ok(())
    }

    /// Of staged packs `names`, those `person` uploaded and nobody discarded ([`crate::pack::Packs::usable`]).
    pub async fn usable(&self, project: i64, person: i64, names: &[Arc<str>]) -> Result<std::collections::HashSet<Arc<str>>> {
        self.packs.usable(project, person, names).await
    }

    /// Classify receipted containers `names` for `person` (`BUG-2661`).
    pub async fn usable_for_receipts(&self, project: i64, person: i64, names: &[Arc<str>]) -> Result<crate::pack::ReceiptPacks> {
        self.packs.usable_for_receipts(project, person, names).await
    }

    /// Classify pack names supplied directly by `PushRequest::packs` for `person` (`BUG-1150`, `BUG-2851`).
    pub async fn usable_for_packs(&self, project: i64, person: i64, names: &[Arc<str>]) -> Result<crate::pack::PackCheck> {
        self.packs.usable_for_packs(project, person, names, self.receipt_key.as_ref()).await
    }

    /// Claim `names` out of `person`'s `recent` upload list while a request using them is in flight (`BUG-2661`).
    pub fn claim_recent(&self, project: i64, person: i64, names: &[Arc<str>]) {
        self.packs.claim_recent(project, person, names);
    }

    /// Return `names` to `person`'s `recent` upload list when a request ends without discarding them (`BUG-1157`, `BUG-2661`).
    pub fn release_recent(&self, project: i64, person: i64, names: &[Arc<str>]) {
        self.packs.release_recent(project, person, names);
    }

    fn index_reader(&self) -> crate::pack::IndexReader<'_> {
        crate::pack::IndexReader(&*self.store, &self.reads)
    }

    /// The index and length of staged pack `name` of `project`, held under its share of the bound on indexes; `None` if it is not in the store (discarded).
    pub async fn staged_index(&self, project: i64, name: &str) -> Result<Option<Arc<Held>>> {
        self.packs.staged_index_counted(self.index_reader(), project, name).await
    }

    /// What a push or API commit keeps of staged pack `name` of `project`: its object count, length and the slots of `ids` ([`crate::pack::Packs::staged_slots`]); `None` if it is not in the store (discarded).
    pub async fn staged_slots(&self, project: i64, name: &str, ids: &[ObjectId]) -> Result<Option<StagedSlots>> {
        self.packs.staged_slots_counted(self.index_reader(), project, name, ids, true).await
    }

    /// Like [`Objects::staged_slots`], without requiring every id in `ids` to exist in `name` (`PushRequest::packs`, `BUG-2870`).
    pub async fn staged_slots_optional(&self, project: i64, name: &str, ids: &[ObjectId]) -> Result<Option<StagedSlots>> {
        self.packs.staged_slots_counted(self.index_reader(), project, name, ids, false).await
    }

    /// Synchronous cache-only check for one object across `PushRequest::packs` (`BUG-2870`).
    pub fn find_staged_slot_cached<'a>(&self, project: i64, names: &'a [Arc<str>], id: &ObjectId) -> crate::pack::CachedStagedLookup<'a> {
        self.packs.find_staged_slot_cached(project, names, id)
    }

    /// Async bisected slow path for [`Objects::find_staged_slot_cached`] (`BUG-2870`).
    pub async fn find_staged_slot_uncached(
        &self,
        project: i64,
        uncached: &[&Arc<str>],
        gone: bool,
        id: &ObjectId,
    ) -> Result<crate::pack::StagedLookup> {
        self.packs.find_uncached(self.index_reader(), project, uncached, gone, id).await
    }

    /// On-demand lookup of `id` across `PushRequest::packs` (`BUG-2870`).
    pub async fn find_staged_slot(&self, project: i64, names: &[Arc<str>], id: &ObjectId) -> Result<crate::pack::StagedLookup> {
        self.packs.find_staged_counted(self.index_reader(), project, names, id).await
    }

    /// Object `id` at slot `s` of staged pack `name` of `project`: its encoding and the object, checked against its id; `None` if the pack is gone (discarded).
    pub async fn get_staged(&self, project: i64, name: &str, s: Slot, id: &ObjectId) -> Result<Option<(Bytes, Bytes)>> {
        let Some((enc, insert)) = self.read_staged(project, name, s, id).await? else { return Ok(None) };
        let raw = decoded(id, &enc)?;
        if let Some(ck) = insert {
            self.cache.insert_scoped(ck, project, enc.clone(), enc.len());
        }
        Ok(Some((enc, raw)))
    }

    /// Read the objects of `ids` (of `project`) that are in listed packs and not cached, **neighbours in one ranged request**: per pack, by offset, slots at most [`PREFETCH_GAP`] apart, at most [`PREFETCH_SPAN`] per request; each entry's id checked and each object checked against its id before it is cached (BUG-1152: a clone's fetch asked one request per object). A read that fails here is only not cached: the object's own read reports it. What a request reads and what each object decodes to are held under [`DECODED_IN_FLIGHT`] (shares taken without waiting: without one, nothing is read ahead).
    pub async fn prefetch(&self, project: i64, ids: &[ObjectId]) {
        let mut by_pack: std::collections::HashMap<Arc<str>, Run> = Default::default();
        let mut seen = std::collections::HashSet::new();
        for id in ids {
            if !seen.insert(*id) || self.cache.get(&self.cache_key(project, id)).is_some() {
                continue;
            }
            if let Found::At(n, s) = self.packs.find(project, id) {
                by_pack.entry(n).or_default().push((*id, s));
            }
        }
        let mut runs: Vec<(Arc<str>, Run)> = Vec::new();
        for (name, mut slots) in by_pack {
            slots.sort_by_key(|(_, s)| s.offset);
            for run in slot_runs(slots, PREFETCH_SPAN).into_iter().filter(|r| r.len() > 1) {
                runs.push((name.clone(), run));
            }
        }
        let mut it = runs.into_iter();
        let mut set = tokio::task::JoinSet::new();
        loop {
            while set.len() < PREFETCH_AT_ONCE {
                let Some((name, run)) = it.next() else { break };
                let (start, end) = (run[0].1.offset, run.last().expect("a run").1.last());
                let Some(held) = ReadAhead::try_take(end - start + 1) else { break };
                bump(&self.reads);
                let key = crate::pack::key(project, &name);
                let store = self.store.clone();
                set.spawn(async move { (name, run, start, store.get_range(&key, start, end).await, held) });
            }
            let Some(done) = set.join_next().await else { break };
            let (name, run, start, res, _held) = match done {
                Ok(t) => t,
                Err(_) => continue,
            };
            let bytes = match res {
                Ok(Some((bytes, _))) => bytes,
                Ok(None) => {
                    self.packs.forget(project, &[name]);
                    continue;
                }
                Err(_) => continue,
            };
            for (id, s) in run {
                let (from, to) = ((s.offset - start) as usize, (s.last() - start) as usize);
                if to >= bytes.len() {
                    break;
                }
                let Ok(enc) = crate::pack::entry(&id, s, &bytes[from..=to]) else { continue };
                let declared = encoding::declared_len(&enc[..enc.len().min(encoding::HEADER)], enc.len() as u64).unwrap_or(MAX_OBJECT);
                let Some(_decoding) = ReadAhead::try_take(declared) else { continue };
                let enc = Bytes::copy_from_slice(enc);
                if decoded(&id, &enc).is_ok() {
                    self.cache.insert_scoped(self.cache_key(project, &id), project, enc.clone(), enc.len());
                }
            }
        }
    }

    /// What object `id` at slot `s` of staged pack `name` of `project` decodes to, as its encoding declares (S27), from its first bytes only (or the cache), its entry's head checked; `None` if the pack is gone.
    pub async fn staged_declared(&self, project: i64, name: &str, s: Slot, id: &ObjectId) -> Result<Option<u64>> {
        if self.packs.is_discarded_here(project, name) {
            return Ok(None);
        }
        if let Some(enc) = self.cache.get(&Self::staged_key(project, name, id, false)) {
            let len = encoding::declared_len(&enc[..enc.len().min(encoding::HEADER)], enc.len() as u64);
            return len.map(Some).ok_or_else(|| anyhow::anyhow!("corrupt staged object {id} in {name}"));
        }
        bump(&self.reads);
        let last = s.last().min(s.offset + crate::pack::ENTRY_HEAD + encoding::HEADER as u64 - 1);
        let Some((b, _)) = self.store.get_range(&crate::pack::key(project, name), s.offset, last).await? else {
            return Ok(None);
        };
        let len = encoding::declared_len(crate::pack::entry(id, s, &b)?, s.encoding_len());
        len.map(Some).ok_or_else(|| anyhow::anyhow!("corrupt staged object {id} in {name}"))
    }

    /// The encoding of object `id` at slot `s` of staged pack `name` of `project`, its entry's head checked but not decoded (the caller decodes it, checked against the id, within its share of the bound on decoded bytes); `None` if the pack is gone.
    pub async fn staged_encoding(&self, project: i64, name: &str, s: Slot, id: &ObjectId) -> Result<Option<Bytes>> {
        Ok(self.read_staged(project, name, s, id).await?.map(|(enc, _)| enc))
    }

    /// Only insert a miss into this cache after the caller verifies the encoding.
    async fn read_staged(&self, project: i64, name: &str, s: Slot, id: &ObjectId) -> Result<Option<(Bytes, Option<ObjectId>)>> {
        if self.packs.is_discarded_here(project, name) {
            return Ok(None);
        }
        let ck = Self::staged_key(project, name, id, false);
        if let Some(enc) = self.cache.get(&ck) {
            return Ok(Some((enc, None)));
        }
        bump(&self.reads);
        let Some((b, _)) = self.store.get_range(&crate::pack::key(project, name), s.offset, s.last()).await? else {
            return Ok(None);
        };
        if b.len() != s.len as usize {
            return Ok(None);
        }
        Ok(Some((Bytes::copy_from_slice(crate::pack::entry(id, s, &b)?), Some(ck))))
    }

    /// Packs of `project` a transaction listed and committed: their objects are the project's from now on (cached ones under the project's keys).
    pub fn listed_here(&self, project: i64, packs: Vec<(Arc<str>, Arc<Index>)>) {
        self.listed(project, packs.into_iter().map(|(n, i)| (n, Some(i))).collect());
    }

    /// [`Objects::listed_here`], where a pack's index may not be in hand (a push keeps only the slots its receipts name, BUG-1496): it is the staged-index cache's if that holds it, else read when a lookup needs it.
    pub fn listed(&self, project: i64, packs: Vec<(Arc<str>, Option<Arc<Index>>)>) {
        let packs: Vec<(Arc<str>, Option<Arc<Index>>)> = packs
            .into_iter()
            .map(|(name, index)| {
                let index = index.or_else(|| self.packs.staged_cached(project, &name));
                (name, index)
            })
            .collect();
        for (name, index) in &packs {
            for (id, _) in index.iter().flat_map(|i| i.iter()) {
                if let Some(enc) = self.cache.get(&Self::staged_key(project, name, id, false)) {
                    self.cache.insert_scoped(self.cache_key(project, id), project, enc.clone(), enc.len());
                }
            }
        }
        self.packs.listed(project, packs);
    }

    /// Discard packs `names` of `project` that no transaction listed ([`crate::pack::Packs::discard`]).
    pub async fn discard(&self, project: i64, names: &[Arc<str>]) -> Result<()> {
        self.packs.discard_counted(&*self.store, project, names, &self.deletes).await
    }

    /// Discard staged containers `names` after a push or API commit was refused by its checks (`BUG-930`, `BUG-1155`): keeps `objects >= 0` on the `DISCARDED` row so re-presenting those receipts still answers `400`.
    pub async fn discard_refused(&self, project: i64, names: &[Arc<str>]) -> Result<()> {
        self.discard(project, names).await
    }

    /// Discard staged containers `names` consumed by a committing push or API commit (`BUG-2661`), marking `objects = -1` and purging the `packs` row once deleted from storage so a concurrent or replayed request naming them answers `409 Conflict`.
    pub async fn discard_consumed(&self, project: i64, names: &[Arc<str>]) -> Result<()> {
        self.packs
            .discard_with(&*self.store, project, names, (true, true), (&self.deletes, &self.pack_rows))
            .await
    }

    /// Delete containers `names` (marked `DISCARDED` in a push's transaction) from storage and remove their `packs` rows.
    pub async fn purge_discarded(&self, project: i64, names: &[String]) -> Result<()> {
        self.packs
            .purge_discarded(&*self.store, project, names, &self.deletes, &self.pack_rows)
            .await
    }

    /// Remove `key` from the blob store, counting the delete request.
    pub async fn delete_key(&self, key: &str) -> Result<()> {
        bump(&self.deletes);
        self.store.delete(key).await
    }

    /// List keys starting with `prefix`, counting each listing request.
    pub async fn list_keys(&self, prefix: &str) -> Result<Vec<String>> {
        self.store.list_counted(prefix, &self.lists).await
    }

    /// Bytes `start..=end` of object `id` of `project` (its canonical encoding, never of what is stored) and its length, `end` clamped (`u64::MAX`: to the end). An object stored as it is (S27's plain encoding), loose or in a pack, is read for those bytes only. A compressed one is decoded whole, as every read is (checked against its id, its decoded bytes counted in [`DECODED_IN_FLIGHT`] while held), then sliced. A part of a plain object cannot be checked against the id: the client checks the object it puts together.
    pub async fn get_range(&self, project: i64, id: &ObjectId, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
        if let Some(enc) = self.cache.get(&self.cache_key(project, id)) {
            if !encoding::is_compressed(&enc) {
                return Ok(Some((slice(&enc, start, end), enc.len() as u64)));
            }
        } else {
            match self.head(project, id).await? {
                None => return Ok(None),
                Some((head, Place::Pack(n, s))) if !encoding::is_compressed(&head) => {
                    if let Some(b) = self.try_pack_range(project, &n, id, s, start, end).await? {
                        return Ok(Some((b, s.encoding_len())));
                    }
                    if let Some((b, _, s)) = self.pack_range_again(project, id, Instant::now(), start, end).await? {
                        return Ok(Some((b, s.encoding_len())));
                    }
                }
                Some((head, Place::Loose(_))) if !encoding::is_compressed(&head) => {
                    bump(&self.reads);
                    return self.store.get_range(&object_key(project, id), start, end).await;
                }
                Some(_) => {}
            }
        }
        let cost = self.read_cost(project, id, 0).await?;
        let _held = ReadAhead::wait(cost).await;
        Ok(self.get(project, id).await?.map(|raw| detached_range(raw, start, end)))
    }

    async fn head(&self, project: i64, id: &ObjectId) -> Result<Option<(Bytes, Place)>> {
        let since = Instant::now();
        let h = encoding::HEADER as u64 - 1;
        if let Some((n, s)) = self.in_pack(project, id, false, since).await? {
            if let Some(head) = self.try_pack_range(project, &n, id, s, 0, h).await? {
                return Ok(Some((head, Place::Pack(n, s))));
            }
        }
        bump(&self.reads);
        if let Some((head, len)) = self.store.get_range(&object_key(project, id), 0, h).await? {
            return Ok(Some((head, Place::Loose(len))));
        }
        Ok(self.pack_range_again(project, id, since, 0, h).await?.map(|(head, n, s)| (head, Place::Pack(n, s))))
    }

    /// What reading object `id` may hold, decoded: by the size its entry records (`recorded`, checked at push against the object: [`SIZE_SLACK`]), or, for an entry that records none (a tree, a conflict, an empty file), by what its encoding declares (in the cache, or its first bytes in the store: S27's frames declare their size).
    pub async fn read_cost(&self, project: i64, id: &ObjectId, recorded: u64) -> Result<u64> {
        if recorded > 0 {
            return Ok(recorded.saturating_add(SIZE_SLACK));
        }
        let declared = match self.cache.get(&self.cache_key(project, id)) {
            Some(enc) => encoding::declared_len(&enc[..enc.len().min(encoding::HEADER)], enc.len() as u64),
            None => match self.head(project, id).await? {
                Some((head, Place::Pack(_, s))) => encoding::declared_len(&head, s.encoding_len()),
                Some((head, Place::Loose(len))) => encoding::declared_len(&head, len),
                None => Some(0),
            },
        };
        Ok(declared.unwrap_or(0).min(MAX_OBJECT).saturating_add(SIZE_SLACK))
    }

    pub async fn exists(&self, project: i64, id: &ObjectId) -> Result<bool> {
        if self.cache.get(&self.cache_key(project, id)).is_some() {
            return Ok(true);
        }
        self.stored(project, id).await
    }

    /// Is `id` of `project` in this server's cache, or stored under its own key? Never a search of the packs: for a caller that stores an object loose unless it is there already ([`Objects::put`] after it is right whatever the packs hold, and writes a copy of an object only a pack holds). [`Objects::exists`] for an object stored nowhere searches every listed pack, the unloaded indexes in storage (BUG-2631): the read grants asked it of every projected tree they made for a new tip, some fifty times a second in the landing benchmark.
    pub async fn exists_loose(&self, project: i64, id: &ObjectId) -> Result<bool> {
        if self.cache.get(&self.cache_key(project, id)).is_some() {
            return Ok(true);
        }
        bump(&self.reads);
        self.store.exists(&object_key(project, id)).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Mutex};

    pub(crate) struct Counting {
        fs: FsStore,
        pub(crate) ranges: Mutex<Vec<(String, u64, u64)>>,
        reads: Mutex<Vec<String>>,
        pub(crate) fail_delete: AtomicBool,
    }

    impl Counting {
        pub(crate) fn new(root: &std::path::Path) -> Self {
            Self {
                fs: FsStore::new(root),
                ranges: Default::default(),
                reads: Default::default(),
                fail_delete: Default::default(),
            }
        }
    }

    #[async_trait]
    impl BlobStore for Counting {
        async fn get(&self, key: &str) -> Result<Option<Bytes>> {
            self.reads.lock().unwrap().push(key.to_owned());
            self.fs.get(key).await
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<()> {
            self.fs.put(key, data).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.reads.lock().unwrap().push(key.to_owned());
            self.fs.exists(key).await
        }
        async fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Option<(Bytes, u64)>> {
            self.ranges.lock().unwrap().push((key.to_owned(), start, end));
            self.fs.get_range(key, start, end).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            if self.fail_delete.swap(false, Ordering::SeqCst) {
                bail!("the store is unreachable");
            }
            self.fs.delete(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.fs.list(prefix).await
        }
    }

    #[tokio::test]
    async fn fs_store_round_trip_and_keys() {
        let dir = tempfile::tempdir().unwrap();
        let s = FsStore::new(dir.path());
        let raw = Bytes::from_static(b"veil:blob\nhi");
        let id = ObjectId::hash(&raw);
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        assert!(objects.get(1, &id).await.unwrap().is_none());
        objects.put(1, &id, raw.clone()).await.unwrap();
        objects.put(1, &id, raw.clone()).await.unwrap();
        assert_eq!(s.get(&object_key(1, &id)).await.unwrap().unwrap(), raw);
        assert!(!s.exists(&object_key(2, &id)).await.unwrap());
        assert!(s.get("p/../../etc/passwd").await.is_err());
        let path = dir.path().join(object_key(3, &id));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"veil:blob\nbad").unwrap();
        assert!(objects.get(3, &id).await.is_err());
    }

    #[test]
    fn a_small_range_does_not_pin_the_full_decode() {
        let raw = Bytes::from(vec![42; 8 << 20]);
        let original = raw.clone();
        let (part, len) = detached_range(raw, 123, 123);
        assert_eq!(len, 8 << 20);
        assert_eq!(&part[..], &[42]);
        assert!(original.is_unique(), "the range still owns the decoded allocation");
    }

    #[tokio::test]
    async fn ranges_read_only_the_bytes_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let raw = Bytes::from_static(b"veil:blob\n0123456789");
        let id = ObjectId::hash(&raw);
        let fs = FsStore::new(dir.path());
        fs.put(&object_key(1, &id), raw.clone()).await.unwrap();
        struct Whole(FsStore);
        #[async_trait]
        impl BlobStore for Whole {
            async fn get(&self, key: &str) -> Result<Option<Bytes>> {
                self.0.get(key).await
            }
            async fn put(&self, key: &str, data: Bytes) -> Result<()> {
                self.0.put(key, data).await
            }
            async fn exists(&self, key: &str) -> Result<bool> {
                self.0.exists(key).await
            }
            async fn delete(&self, key: &str) -> Result<()> {
                self.0.delete(key).await
            }
            async fn list(&self, prefix: &str) -> Result<Vec<String>> {
                self.0.list(prefix).await
            }
        }
        let whole = Whole(FsStore::new(dir.path()));
        let key = object_key(1, &id);
        for store in [&fs as &dyn BlobStore, &whole] {
            let len = raw.len() as u64;
            assert_eq!(store.get_range(&key, 2, 5).await.unwrap(), Some((raw.slice(2..6), len)));
            assert_eq!(store.get_range(&key, 3, u64::MAX).await.unwrap(), Some((raw.slice(3..), len)));
            assert_eq!(store.get_range(&key, len, u64::MAX).await.unwrap(), Some((Bytes::new(), len)));
            assert_eq!(store.get_range(&object_key(2, &id), 0, 1).await.unwrap(), None);
        }
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        assert_eq!(objects.get_range(1, &id, 0, 3).await.unwrap(), Some((raw.slice(0..4), raw.len() as u64)));
        objects.get(1, &id).await.unwrap();
        assert_eq!(objects.get_range(1, &id, 0, 3).await.unwrap(), Some((raw.slice(0..4), raw.len() as u64)));
    }

    #[tokio::test]
    async fn cold_plain_range_reads_only_the_header_and_requested_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Counting::new(dir.path()));
        let objects = Objects::new(store.clone(), 1 << 20);
        let raw = Bytes::from([&b"veil:blob\n"[..], &b"abcdefghij".repeat(1000)].concat());
        let id = ObjectId::hash(&raw);
        let key = object_key(1, &id);
        store.put(&key, raw.clone()).await.unwrap();
        assert_eq!(objects.get_range(1, &id, 100, 114).await.unwrap(), Some((raw.slice(100..115), raw.len() as u64)));
        assert!(store.reads.lock().unwrap().is_empty());
        assert_eq!(*store.ranges.lock().unwrap(), [(key.clone(), 0, encoding::HEADER as u64 - 1), (key, 100, 114)]);
        for _ in 0..2 {
            assert_eq!(objects.get_encoded(1, &id).await.unwrap().unwrap(), raw);
        }
        assert_eq!(objects.cache_hits.load(Ordering::Relaxed), 1);
        assert_eq!(objects.cache_misses.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn objects_are_stored_compressed_and_old_ones_stay_readable() {
        let dir = tempfile::tempdir().unwrap();
        let s = FsStore::new(dir.path());
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        let raw = Bytes::from([&b"veil:blob\n"[..], &b"let x = 1;\n".repeat(500)].concat());
        let id = ObjectId::hash(&raw);
        objects.put(1, &id, raw.clone()).await.unwrap();
        let stored = s.get(&object_key(1, &id)).await.unwrap().unwrap();
        assert!(encoding::is_compressed(&stored) && stored.len() < raw.len() / 10, "{} bytes stored", stored.len());
        let fresh = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        assert_eq!(fresh.get(1, &id).await.unwrap().unwrap(), raw);
        assert_eq!(fresh.get_encoded(1, &id).await.unwrap().unwrap(), stored);
        let rt = tokio::runtime::Handle::current();
        let fresh2 = Arc::new(Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20));
        let f = fresh2.clone();
        let got = tokio::task::spawn_blocking(move || f.get_blocking(&rt, 1, &id)).await.unwrap().unwrap().unwrap();
        assert_eq!(got, raw);
        let old = Bytes::from_static(b"veil:blob\nan object from before compression, stored as it is");
        let old_id = ObjectId::hash(&old);
        s.put(&object_key(2, &old_id), old.clone()).await.unwrap();
        assert_eq!(fresh.get(2, &old_id).await.unwrap().unwrap(), old);
        assert_eq!(fresh.get_encoded(2, &old_id).await.unwrap().unwrap(), old);
        let noise = Bytes::from([&b"veil:sea2\n"[..], &veil_core::crypto::random_bytes::<2048>()].concat());
        let nid = ObjectId::hash(&noise);
        objects.put(1, &nid, noise.clone()).await.unwrap();
        assert_eq!(s.get(&object_key(1, &nid)).await.unwrap().unwrap(), noise);
        let other = encoding::encode(b"veil:blob\nsomething else entirely, something else entirely").into_owned();
        let mut bomb = vec![encoding::ZSTD];
        bomb.extend(zstd_frame_declaring(MAX_OBJECT + 1));
        for bad in [other, b"\x01veil:blob\n".to_vec(), bomb] {
            let bid = ObjectId::hash(b"veil:blob\nwanted");
            s.put(&object_key(4, &bid), Bytes::from(bad)).await.unwrap();
            assert!(fresh.get(4, &bid).await.is_err());
            assert!(fresh.get_encoded(4, &bid).await.is_err());
            std::fs::remove_file(dir.path().join(object_key(4, &bid))).unwrap();
        }
    }

    #[tokio::test]
    async fn bug_2631_exists_loose_asks_the_cache_and_the_objects_own_key_only() {
        let dir = tempfile::tempdir().unwrap();
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        let blob = |s: &str| {
            let raw = Bytes::from(format!("veil:blob\n{s}"));
            (ObjectId::hash(&raw), raw)
        };
        let (loose, loose_raw) = blob("stored loose");
        let (packed, packed_raw) = blob("in a listed pack only");
        let (nowhere, _) = blob("stored nowhere");
        objects.put(1, &loose, loose_raw).await.unwrap();
        let name = objects.stage(1, 7, vec![(packed, encode(packed_raw))]).await.unwrap();
        let index = objects.staged_index(1, &name).await.unwrap().unwrap().index.clone();
        let store = Arc::new(Counting::new(dir.path()));
        let fresh = Objects::new(store.clone(), 1 << 20);
        fresh.listed_here(1, vec![(name, index)]);
        let reads = || fresh.reads.load(Ordering::Relaxed);
        let before = reads();
        assert!(fresh.exists_loose(1, &loose).await.unwrap(), "stored under its own key");
        assert!(!fresh.exists_loose(1, &nowhere).await.unwrap(), "stored nowhere");
        assert!(!fresh.exists_loose(1, &packed).await.unwrap(), "only a pack holds it: not loose");
        assert!(!fresh.exists_loose(2, &loose).await.unwrap(), "another project's object");
        assert_eq!(reads() - before, 4, "one question to the store each, no pack searched");
        assert_eq!(*store.reads.lock().unwrap(), [object_key(1, &loose), object_key(1, &nowhere), object_key(1, &packed), object_key(2, &loose)]);
        assert!(store.ranges.lock().unwrap().is_empty());
        assert!(fresh.exists(1, &packed).await.unwrap(), "the whole store holds it");
        assert!(fresh.get(1, &loose).await.unwrap().is_some());
        let before = reads();
        store.reads.lock().unwrap().clear();
        assert!(fresh.exists_loose(1, &loose).await.unwrap());
        assert!(store.reads.lock().unwrap().is_empty() && store.ranges.lock().unwrap().is_empty());
        assert_eq!(reads(), before, "answered from the cache");
    }

    #[tokio::test]
    async fn packs_are_read_by_range_and_staged_ones_are_nobodys() {
        let dir = tempfile::tempdir().unwrap();
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        let plain = Bytes::from_static(b"veil:blob\nplain bytes stored as they are");
        let big = Bytes::from([&b"veil:blob\n"[..], &b"compress me ".repeat(400)].concat());
        let (pid, bid) = (ObjectId::hash(&plain), ObjectId::hash(&big));
        let encs = vec![(pid, encode(plain.clone())), (bid, encode(big.clone()))];
        assert!(encoding::is_compressed(&encs[1].1));
        let name = objects.stage(1, 7, encs).await.unwrap();
        assert_eq!(objects.writes.load(Ordering::Relaxed), 1, "one storage write for the upload");
        assert!(objects.get(1, &pid).await.unwrap().is_none());
        assert!(!objects.exists(1, &bid).await.unwrap());
        let index = objects.staged_index(1, &name).await.unwrap().unwrap().index.clone();
        let (_, raw) = objects.get_staged(1, &name, index.get(&bid).unwrap(), &bid).await.unwrap().unwrap();
        assert_eq!(raw, big);
        let cold = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        assert!(cold.get_staged(1, &name, index.get(&pid).unwrap(), &bid).await.is_err());
        objects.listed_here(1, vec![(name.clone(), index.clone())]);
        let before = objects.reads.load(Ordering::Relaxed);
        assert_eq!(objects.get_encoded(1, &pid).await.unwrap().unwrap(), plain);
        assert_eq!(objects.reads.load(Ordering::Relaxed), before, "the staged entry was promoted");
        let fresh = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        fresh.listed_here(1, vec![(name.clone(), index.clone())]);
        assert_eq!(fresh.get(1, &pid).await.unwrap().unwrap(), plain);
        assert_eq!(fresh.get(1, &bid).await.unwrap().unwrap(), big);
        assert!(fresh.exists(1, &bid).await.unwrap());
        assert!(fresh.get(2, &pid).await.unwrap().is_none(), "another project's pack");
        let rt = tokio::runtime::Handle::current();
        let f2 = Arc::new(Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20));
        f2.listed_here(1, vec![(name.clone(), index.clone())]);
        let f = f2.clone();
        assert_eq!(tokio::task::spawn_blocking(move || f.get_blocking(&rt, 1, &bid)).await.unwrap().unwrap().unwrap(), big);
        let f3 = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        f3.listed_here(1, vec![(name.clone(), index.clone())]);
        assert_eq!(f3.get_range(1, &pid, 5, 8).await.unwrap(), Some((plain.slice(5..9), plain.len() as u64)));
        assert_eq!(f3.get_range(1, &pid, plain.len() as u64, u64::MAX).await.unwrap(), Some((Bytes::new(), plain.len() as u64)));
        assert_eq!(f3.get_range(1, &bid, 10, 13).await.unwrap(), Some((big.slice(10..14), big.len() as u64)));
        assert_eq!(f3.read_cost(1, &bid, 0).await.unwrap(), big.len() as u64 + SIZE_SLACK);
        let other = objects.stage(1, 7, vec![(ObjectId::hash(b"veil:blob\nx"), encode(Bytes::from_static(b"veil:blob\nx")))]).await.unwrap();
        assert!(objects.staged_index(1, &other).await.unwrap().is_some());
        objects.discard(1, std::slice::from_ref(&other)).await.unwrap();
        assert!(objects.staged_index(1, &other).await.unwrap().is_none(), "discarded");
        assert!(!dir.path().join(crate::pack::key(1, &other)).exists(), "the discarded pack is deleted");
        let fresh = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        assert!(fresh.staged_index(1, &other).await.unwrap().is_none(), "and gone from the store");
    }

    #[tokio::test]
    async fn bug_1154_a_wrong_slot_never_serves_another_objects_range() {
        let dir = tempfile::tempdir().unwrap();
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        let open = Bytes::from_static(b"veil:blob\nan open file, readable by its grant: 0123");
        let hidden = Bytes::from_static(b"veil:blob\nMARKER-HIDDEN-PACKED-OBJECT-5c1e90d7aa");
        let (oid, hid) = (ObjectId::hash(&open), ObjectId::hash(&hidden));
        let encs = vec![(oid, encode(open.clone())), (hid, encode(hidden.clone()))];
        assert!(!encoding::is_compressed(&encs[0].1) && !encoding::is_compressed(&encs[1].1), "both stored plain");
        let (name, held) = objects.put_pack(1, 7, encs).await.unwrap();
        let index = held.index.clone();
        let path = dir.path().join(crate::pack::key(1, &name));
        let mut bytes = std::fs::read(&path).unwrap();
        let (os, hs) = (index.get(&oid).unwrap(), index.get(&hid).unwrap());
        let at = bytes.windows(32).position(|w| w == oid.0).expect("the open object's index entry");
        bytes[at + 32..at + 40].copy_from_slice(&hs.offset.to_be_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&hs.len.to_be_bytes());
        assert_ne!(os, hs);
        assert!(crate::pack::parse_index(&bytes, Some(bytes.len() as u64)).is_err());
        let other = bytes.windows(32).position(|w| w == hid.0).unwrap();
        bytes[other + 32..other + 40].copy_from_slice(&os.offset.to_be_bytes());
        bytes[other + 40..other + 44].copy_from_slice(&os.len.to_be_bytes());
        std::fs::write(&path, &bytes).unwrap();
        let damaged = Arc::new(crate::pack::parse_index(&bytes, Some(bytes.len() as u64)).unwrap());
        let fresh = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        fresh.listed_here(1, vec![(name.clone(), damaged)]);
        assert!(fresh.get(1, &oid).await.is_err(), "a whole read checks the id");
        match fresh.get_range(1, &oid, 0, u64::MAX).await {
            Err(_) => {}
            Ok(Some((part, _))) => {
                assert!(
                    !part.windows(b"MARKER-HIDDEN-PACKED-OBJECT".len()).any(|w| w == b"MARKER-HIDDEN-PACKED-OBJECT"),
                    "a range of one object served another object's bytes: {:?}",
                    String::from_utf8_lossy(&part)
                );
                assert_eq!(part, open, "a range read served other bytes than the object's");
            }
            Ok(None) => panic!("a listed object read as absent"),
        }
    }

    #[tokio::test]
    async fn bug_1394_a_slot_too_long_never_serves_its_neighbours_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        let open = Bytes::from_static(b"veil:blob\nan open file, readable by its grant: 0123");
        let hidden = Bytes::from_static(b"veil:blob\nMARKER-HIDDEN-NEIGHBOUR-OBJECT-8f3a61c2d0");
        let (oid, hid) = (ObjectId::hash(&open), ObjectId::hash(&hidden));
        let encs = vec![(oid, encode(open.clone())), (hid, encode(hidden.clone()))];
        assert!(!encoding::is_compressed(&encs[0].1) && !encoding::is_compressed(&encs[1].1), "both stored plain");
        let (name, held) = objects.put_pack(1, 7, encs).await.unwrap();
        let index = held.index.clone();
        let (os, hs) = (index.get(&oid).unwrap(), index.get(&hid).unwrap());
        assert_eq!(os.offset + u64::from(os.len), hs.offset, "the hidden entry follows the open one");
        let path = dir.path().join(crate::pack::key(1, &name));
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.windows(32).position(|w| w == oid.0).expect("the open object's index entry");
        bytes[at + 40..at + 44].copy_from_slice(&(os.len + hs.len).to_be_bytes());
        assert!(crate::pack::parse_index(&bytes, Some(bytes.len() as u64)).is_err());
        let other = bytes.windows(32).position(|w| w == hid.0).unwrap();
        bytes[at + 40..at + 44].copy_from_slice(&(os.len + 1).to_be_bytes());
        bytes[other + 32..other + 40].copy_from_slice(&(hs.offset + 1).to_be_bytes());
        bytes[other + 40..other + 44].copy_from_slice(&(hs.len - 1).to_be_bytes());
        std::fs::write(&path, &bytes).unwrap();
        let damaged = Arc::new(crate::pack::parse_index(&bytes, Some(bytes.len() as u64)).unwrap());
        let fresh = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        fresh.listed_here(1, vec![(name.clone(), damaged)]);
        assert!(fresh.get(1, &oid).await.is_err(), "a whole read checks the object against its id");
        let marker = b"MARKER-HIDDEN-NEIGHBOUR-OBJECT";
        for (start, end) in [(0, u64::MAX), (20, u64::MAX), (open.len() as u64 - 4, open.len() as u64 + 200)] {
            match fresh.get_range(1, &oid, start, end).await {
                Err(_) => {}
                Ok(Some((part, len))) => {
                    assert!(
                        !part.windows(marker.len()).any(|w| w == marker),
                        "a range {start}..={end} of one object served its neighbour's bytes: {:?}",
                        String::from_utf8_lossy(&part)
                    );
                    assert_eq!(&part[..], &open[(start as usize).min(open.len())..], "a range served other bytes than the object's");
                    assert_eq!(len, open.len() as u64, "the object's length");
                }
                Ok(None) => panic!("a listed object read as absent"),
            }
        }
    }

    #[tokio::test]
    async fn neighbour_reads_check_every_entry_of_a_batch() {
        let dir = tempfile::tempdir().unwrap();
        let objects = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        let raws: Vec<Bytes> = (0..3).map(|i| Bytes::from(format!("veil:blob\nneighbour {i}: MARKER-NEIGHBOUR-{i}-ab37"))).collect();
        let encs: Vec<(ObjectId, Bytes)> = raws.iter().map(|r| (ObjectId::hash(r), encode(r.clone()))).collect();
        let ids: Vec<ObjectId> = encs.iter().map(|(id, _)| *id).collect();
        let (name, held) = objects.put_pack(1, 7, encs).await.unwrap();
        let index = held.index.clone();
        let path = dir.path().join(crate::pack::key(1, &name));
        let mut bytes = std::fs::read(&path).unwrap();
        let mid = index.get(&ids[1]).unwrap();
        bytes[mid.offset as usize] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let fresh = Objects::new(Arc::new(FsStore::new(dir.path())), 1 << 20);
        fresh.listed_here(1, vec![(name, index)]);
        fresh.prefetch(1, &ids).await;
        assert_eq!(fresh.reads.load(Ordering::Relaxed), 1, "one ranged request for the three");
        let cached = |id: &ObjectId| fresh.cache.get(&fresh.cache_key(1, id)).is_some();
        assert!(cached(&ids[0]) && cached(&ids[2]) && !cached(&ids[1]), "the intact neighbours are cached, the damaged one is not");
        assert_eq!(fresh.get(1, &ids[0]).await.unwrap(), Some(raws[0].clone()));
        assert_eq!(fresh.get(1, &ids[2]).await.unwrap(), Some(raws[2].clone()));
        assert!(fresh.get(1, &ids[1]).await.is_err(), "the damaged entry is an error");
        assert!(fresh.get_range(1, &ids[1], 0, u64::MAX).await.is_err(), "a range of it too");
    }

    fn zstd_frame_declaring(size: u64) -> Vec<u8> {
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd, 0b1100_0000, 0x50];
        f.extend_from_slice(&size.to_le_bytes());
        f.extend_from_slice(&[0x01, 0x00, 0x00]);
        f
    }
}
