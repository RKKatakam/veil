//! Snapshotting: turn any `StorageBackend` into a tree, applying policy.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use crate::{
    attributes::{lf_to_crlf, to_odb, Attrs, ToOdb},
    checkout::Materialised,
    error::{Result, VeilError},
    id::ObjectId,
    object::{EntryKind, Object, Tree, TreeEntry, Visibility},
    policy::{tier_keyword, Classification, HeldBack, Policy, PolicyFile, Tier, POLICY_FILE},
    secrets::{self, Finding},
    statcache::{CacheKey, CacheRun, EolFact, StatCache},
    store::ObjectStore,
    tree::MAX_TREE_DEPTH,
    vfs::{is_temp_name, DirEntry, DirListing, Metadata, NodeKind, StorageBackend},
    vpath::{NameFolding, VPath},
};

struct BuildFrame {
    dir: VPath,
    parent: Option<(Arc<Tree>, ObjectId)>,
    entries: Vec<DirEntry>,
    /// The listing's stats of `entries` ([`DirListing::stats`]).
    stats: Vec<Option<Metadata>>,
    /// Their classifications, when made ahead of the walk (by entry).
    classes: Vec<Option<Classification>>,
    next: usize,
    out: Tree,
    /// Special entries (symlinks where a directory or file was tracked…) whose tracked entry was kept.
    kept_special: Vec<String>,
    /// Name of the subdirectory being built on top of this frame.
    waiting: Option<String>,
}

enum Opened {
    Frame(BuildFrame),
    Done(Option<ObjectId>),
}

fn counted(e: &DirEntry) -> bool {
    !crate::object::is_reserved_name(&e.name) && !(e.kind == NodeKind::File && is_temp_name(&e.name))
}

struct Listed {
    path: VPath,
    meta: Option<Metadata>,
    /// Its classification as a file or a symlink (the kind it was listed as): for that kind only.
    class: Option<(EntryKind, Classification)>,
}

pub struct BuildOptions<'a> {
    pub policy: &'a Policy,
    /// Tree of the snapshot being amended (enables reuse and carry-over).
    pub parent_tree: Option<ObjectId>,
    /// Tree of the change's committed parent(s) (`None` means `parent_tree`). Moved-secret protection and non-secret sealing are judged against this tree so a secret created and renamed within one change is classified by its final path (BUG-1833).
    pub base_tree: Option<ObjectId>,
    /// Secret content the engine handed to whoever wrote `fs` (the isolated files injected into a sandbox). New content containing any of it is quarantined, whatever its path and tier.
    pub injected: Option<&'a InjectedSecrets>,
    /// Re-scan unchanged public files (normally trusted because they were scanned when they entered the parent). Set once after the secret scanner's rules change, so files an older scanner let through are caught. Also disables reuse hints for that build.
    pub rescan: bool,
    /// What the working copy `fs` was materialised from, relative to `parent_tree` (see [`Materialised`]): which files were left out because this reader could not read them. A path that was never materialised is never recorded as deleted, even once it has become readable. `None` when `fs` is not a checked-out working copy (overlays, sandboxes) or the caller keeps no record.
    pub materialised: Option<&'a Materialised>,
    /// How `.veilattributes` decides the line endings recorded.
    pub line_endings: LineEndings<'a>,
}

/// How a build applies the line-ending attributes of `.veilattributes`.
#[derive(Clone, Copy, Default)]
pub enum LineEndings<'a> {
    /// Normalise new content as the working copy's attributes say (when lossless); a file that still holds its recorded version keeps it.
    #[default]
    Convert,
    /// `vl renormalize`: the paths selected are recorded as the attributes say now, even unchanged ones; the others as with `Convert`.
    Renormalize(&'a (dyn Fn(&VPath) -> bool + 'a)),
}

/// Rule name of a [`Finding`] for content copied from an injected secret.
pub const INJECTED_RULE: &str = "injected-isolated-secret";

const CONFLICT_COPY: &str = ":conflict";

/// Values the engine injected from the vault (isolated files such as `.env`, keys, keystores, quarantined files) into a sandbox.
#[derive(Debug, Default, Clone)]
pub struct InjectedSecrets {
    /// (needle, the secret files it came from), sorted longest-first.
    needles: Vec<(Vec<u8>, Vec<String>)>,
    matcher: Option<regex::bytes::Regex>,
    /// Indices into `needles` not included in `matcher` (when `matcher` is `Some`), searched with `memmem` so large unbroken files never blow up regex compilation memory (BUG-2650).
    long_needles: Vec<usize>,
    /// Whole contents of binary secret files (and DER decoded from PEM), matched as raw bytes.
    raw: Vec<(Vec<u8>, Vec<String>)>,
    windows: WindowIndex,
}

/// Hard cap on the total plaintext bytes of secret files held by a workspace's secret-value guard ([`InjectedSecrets`], `Guard`; BUG-2650). Above this limit, mounting or recording fails closed rather than skipping or weakening the guard or growing unbounded in memory.
pub const MAX_GUARD_BYTES: usize = 16 << 20;
/// Length of a binary window (bytes of raw content, or characters of its base64 / hex encoding).
pub const WINDOW: usize = 32;
/// Distance between consecutive windows of one encoding (for files up to 128 KiB; larger files use a proportionally larger stride).
pub const STRIDE: usize = 16;
/// Upper bound on the windows of all injected files together; reaching it fails closed rather than dropping windows (BUG-2650).
pub const MAX_WINDOWS: usize = 1 << 18;
const FILTER_BITS: u32 = 20;
const HASH_BASE: u64 = 0x100_0000_01b3;

pub(crate) fn guard_bytes_limit_error(path: Option<&str>, bytes: u64) -> VeilError {
    let mib = bytes as f64 / (1u64 << 20) as f64;
    let max_mib = MAX_GUARD_BYTES >> 20;
    match path {
        Some(p) => VeilError::Policy(format!(
            "the secret-value guard exceeds the {max_mib} MiB limit ({p} brings it to {mib:.1} MiB): \
             sealed and injected secret files in a mounted or `vl ws exec` workspace may total at most {max_mib} MiB \
             so every recording can check for copied secrets in bounded memory; uncloak large data files (`vl uncloak` / `.veilpolicy`)"
        )),
        None => VeilError::Policy(format!(
            "the secret-value guard exceeds the {max_mib} MiB limit ({mib:.1} MiB): \
             sealed and injected secret files in a mounted or `vl ws exec` workspace may total at most {max_mib} MiB \
             so every recording can check for copied secrets in bounded memory; uncloak large data files (`vl uncloak` / `.veilpolicy`)"
        )),
    }
}

pub(crate) fn guard_windows_limit_error(path: &str) -> VeilError {
    VeilError::Policy(format!(
        "the secret-value guard exceeds the {MAX_WINDOWS}-window limit for binary secrets (at {path}); \
         uncloak large binary files (`vl uncloak` / `.veilpolicy`) so every recording can check for copied secrets in bounded memory"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Raw,
    Base64,
    Hex,
}

#[derive(Debug, Default, Clone)]
struct WindowIndex {
    windows: Vec<([u8; WINDOW], u32, Encoding)>,
    sources: Vec<String>,
    by_hash: HashMap<u64, Vec<u32>>,
    filter: Vec<u64>,
    /// `HASH_BASE^(WINDOW-1)`, to roll the hash.
    top: u64,
}

fn window_hash(w: &[u8]) -> u64 {
    w.iter().fold(0u64, |h, &b| h.wrapping_mul(HASH_BASE).wrapping_add(u64::from(b) + 1))
}

fn filter_slot(h: u64) -> (usize, u64) {
    let i = (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - FILTER_BITS)) as usize;
    (i / 64, 1u64 << (i % 64))
}

fn distinctive(span: &[u8]) -> bool {
    let mut seen = [false; 256];
    let mut n = 0;
    for &b in span {
        if !std::mem::replace(&mut seen[b as usize], true) {
            n += 1;
        }
    }
    n * 4 >= span.len() * 3
}

impl WindowIndex {
    fn len(&self) -> usize {
        self.windows.len()
    }

    fn add(&mut self, w: &[u8], src: u32, enc: Encoding) -> bool {
        let arr: [u8; WINDOW] = w.try_into().expect("window length");
        let h = window_hash(&arr);
        if let Some(bucket) = self.by_hash.get(&h) {
            if bucket.iter().any(|&i| self.windows[i as usize].0 == arr && self.windows[i as usize].1 == src) {
                return true;
            }
        }
        if self.windows.len() >= MAX_WINDOWS {
            return false;
        }
        self.by_hash.entry(h).or_default().push(self.windows.len() as u32);
        self.windows.push((arr, src, enc));
        if self.filter.is_empty() {
            self.filter = vec![0; (1usize << FILTER_BITS) / 64];
            self.top = (1..WINDOW).fold(1u64, |t, _| t.wrapping_mul(HASH_BASE));
        }
        let (i, bit) = filter_slot(h);
        self.filter[i] |= bit;
        true
    }

    fn add_source(&mut self, data: &[u8], src: u32) -> bool {
        if data.len() < WINDOW / 2 {
            return true;
        }
        let stride = STRIDE.max(data.len().div_ceil(8192)).next_multiple_of(2);
        let mut i = 0;
        while i + WINDOW <= data.len() {
            if distinctive(&data[i..i + WINDOW]) && !self.add(&data[i..i + WINDOW], src, Encoding::Raw) {
                return false;
            }
            i += stride;
        }
        for align in 0..3.min(data.len()) {
            let text = base64_encode(&data[align..]);
            let mut i = 0;
            while i + WINDOW <= text.len() {
                let from = align + i / 4 * 3;
                let to = (align + (i + WINDOW).div_ceil(4) * 3).min(data.len());
                if distinctive(&data[from..to]) && !self.add(&text[i..i + WINDOW], src, Encoding::Base64) {
                    return false;
                }
                i += stride;
            }
        }
        for upper in [false, true] {
            let mut text = hex::encode(data).into_bytes();
            if upper {
                text.make_ascii_uppercase();
            }
            let mut i = 0;
            while i + WINDOW <= text.len() {
                if distinctive(&data[i / 2..(i + WINDOW) / 2]) && !self.add(&text[i..i + WINDOW], src, Encoding::Hex) {
                    return false;
                }
                i += stride;
            }
        }
        true
    }

    fn each_candidate<T>(&self, data: &[u8], mut at_candidate: impl FnMut(usize, &[u32]) -> Option<T>) -> Option<T> {
        if self.windows.is_empty() || data.len() < WINDOW {
            return None;
        }
        let mut h = window_hash(&data[..WINDOW]);
        let mut at = 0;
        loop {
            let (i, bit) = filter_slot(h);
            if self.filter[i] & bit != 0 {
                if let Some(found) = self.by_hash.get(&h).and_then(|b| at_candidate(at, b)) {
                    return Some(found);
                }
            }
            if at + WINDOW >= data.len() {
                return None;
            }
            let (out, inp) = (u64::from(data[at]) + 1, u64::from(data[at + WINDOW]) + 1);
            h = h
                .wrapping_sub(out.wrapping_mul(self.top))
                .wrapping_mul(HASH_BASE)
                .wrapping_add(inp);
            at += 1;
        }
    }

    fn find_for(&self, allow_source: Option<&str>, data: &[u8], prior: Option<&[u8]>) -> Option<(usize, u32)> {
        let mut held: HashSet<&[u8]> = HashSet::new();
        if let Some(prior) = prior {
            self.each_candidate(prior, |at, b| -> Option<()> {
                let here = &prior[at..at + WINDOW];
                if b.iter().any(|&w| self.windows[w as usize].0[..] == *here) {
                    held.insert(here);
                }
                None
            });
        }
        self.each_candidate(data, |at, b| {
            let here = &data[at..at + WINDOW];
            let allowed_here = allow_source.is_some_and(|a| {
                b.iter().any(|&w| {
                    let (ref arr, src, _) = self.windows[w as usize];
                    arr[..] == *here && self.sources[src as usize] == a
                })
            });
            if allowed_here || held.contains(here) {
                return None;
            }
            b.iter().find(|&&w| self.windows[w as usize].0[..] == *here).map(|&w| (at, w))
        })
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..=c.len() {
            out.push(BASE64[(n >> (18 - 6 * k) & 63) as usize]);
        }
    }
    out
}

fn pem_bodies(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut body: Option<Vec<u8>> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            body = Some(Vec::new());
        } else if line.starts_with("-----END ") {
            if let Some(b) = body.take() {
                if let Some(der) = base64_decode(&b) {
                    out.push(der);
                }
            }
        } else if let Some(b) = body.as_mut() {
            if !line.contains(':') {
                b.extend(line.bytes());
            }
        }
    }
    out
}

fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[derive(Default)]
pub(crate) struct InjectedSecretsBuilder {
    total_bytes: usize,
    needles: Vec<(Vec<u8>, Vec<String>)>,
    needle_index: std::collections::HashMap<ObjectId, usize>,
    raw: Vec<(Vec<u8>, Vec<String>)>,
    raw_index: std::collections::HashMap<ObjectId, usize>,
    windows: WindowIndex,
}

impl InjectedSecretsBuilder {
    fn add_needle(&mut self, v: &str, src: &str) {
        let v = v.trim();
        if !secret_like(v) {
            return;
        }
        let bytes = v.as_bytes();
        let digest = ObjectId::hash(bytes);
        if let Some(&idx) = self.needle_index.get(&digest) {
            if self.needles[idx].0 == bytes {
                let srcs = &mut self.needles[idx].1;
                if !srcs.iter().any(|s| s == src) {
                    srcs.push(src.to_string());
                }
                return;
            }
        }
        let idx = self.needles.len();
        self.needles.push((bytes.to_vec(), vec![src.to_string()]));
        self.needle_index.insert(digest, idx);
    }

    pub(crate) fn try_add_file(&mut self, src: &str, data: &[u8]) -> Result<()> {
        let next = self.total_bytes.saturating_add(data.len());
        if next > MAX_GUARD_BYTES {
            return Err(guard_bytes_limit_error(Some(src), next as u64));
        }
        self.total_bytes = next;
        let text = String::from_utf8_lossy(data);
        if text.trim().len() >= LONG_NEEDLE {
            self.add_needle(&text, src);
        }
        for line in text.lines() {
            let line_t = line.trim();
            if line_t.len() >= LONG_NEEDLE && !line_t.contains(char::is_whitespace) {
                self.add_needle(line_t, src);
            }
            if let Some(v) = assignment_value(line) {
                self.add_needle(v, src);
            }
        }
        let binary: Vec<Vec<u8>> = match std::str::from_utf8(data) {
            Err(_) => vec![data.to_vec()],
            Ok(t) => pem_bodies(t),
        };
        for b in binary {
            if b.len() < WINDOW / 2 {
                continue;
            }
            self.windows.sources.push(src.to_string());
            let id = (self.windows.sources.len() - 1) as u32;
            if !self.windows.add_source(&b, id) {
                return Err(guard_windows_limit_error(src));
            }
            let digest = ObjectId::hash(&b);
            if let Some(&idx) = self.raw_index.get(&digest) {
                if self.raw[idx].0 == b {
                    let srcs = &mut self.raw[idx].1;
                    if !srcs.iter().any(|s| s == src) {
                        srcs.push(src.to_string());
                    }
                    continue;
                }
            }
            let idx = self.raw.len();
            self.raw.push((b, vec![src.to_string()]));
            self.raw_index.insert(digest, idx);
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> InjectedSecrets {
        drop(self.needle_index);
        drop(self.raw_index);
        self.needles.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        let mut pattern = String::new();
        let mut long_needles = Vec::new();
        for (idx, (n, _)) in self.needles.iter().enumerate() {
            if n.len() > MAX_REGEX_NEEDLE {
                long_needles.push(idx);
                continue;
            }
            let esc = regex::escape(std::str::from_utf8(n).expect("needles are UTF-8"));
            let sep = usize::from(!pattern.is_empty());
            if pattern.len() + sep + esc.len() > MAX_REGEX_PATTERN {
                long_needles.push(idx);
                continue;
            }
            if sep != 0 {
                pattern.push('|');
            }
            pattern.push_str(&esc);
        }
        let matcher = (!pattern.is_empty())
            .then(|| {
                regex::bytes::RegexBuilder::new(&pattern)
                    .size_limit(4 << 20)
                    .dfa_size_limit(2 << 20)
                    .build()
                    .ok()
            })
            .flatten();
        if matcher.is_none() {
            long_needles.clear();
        }
        InjectedSecrets {
            needles: self.needles,
            matcher,
            long_needles,
            raw: self.raw,
            windows: self.windows,
        }
    }
}

impl InjectedSecrets {
    pub fn try_from_files<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Result<InjectedSecrets> {
        let mut builder = InjectedSecretsBuilder::default();
        for (src, data) in files {
            builder.try_add_file(src, data)?;
        }
        Ok(builder.finish())
    }

    pub fn from_files<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> InjectedSecrets {
        Self::try_from_files(files).expect("guard input within MAX_GUARD_BYTES and MAX_WINDOWS")
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty() && self.raw.is_empty() && self.windows.len() == 0
    }

    /// The first secret value contained in `data`, as a printable finding.
    pub fn find(&self, data: &[u8]) -> Option<Finding> {
        self.find_for(None, data)
    }

    /// Like [`InjectedSecrets::find`], ignoring values that belong to `allow_source` (an existing sealed secret file edited in place under its own scope).
    pub fn find_for(&self, allow_source: Option<&str>, data: &[u8]) -> Option<Finding> {
        self.find_in(allow_source, data, None)
    }

    /// Like [`InjectedSecrets::find_for`], for the new content `data` of a path whose recorded version, `prior`, is plain in history: a value `prior` holds was there before the command ran, so it is not the command's copy (BUG-1931: a README that gives the `APP_URL` which the sealed `.env` also sets can still be edited). Value by value: any other value of a secret, in the same file, is still found.
    pub fn find_new(&self, allow_source: Option<&str>, data: &[u8], prior: &[u8]) -> Option<Finding> {
        self.find_in(allow_source, data, None)?;
        self.find_in(allow_source, data, Some(prior))
    }

    fn find_in(&self, allow_source: Option<&str>, data: &[u8], prior: Option<&[u8]>) -> Option<Finding> {
        let found = |start: usize, excerpt: String| Finding {
            rule: INJECTED_RULE,
            line: data[..start].iter().filter(|&&b| b == b'\n').count() + 1,
            excerpt,
        };
        let excluded = |n: &(Vec<u8>, Vec<String>)| {
            allow_source.is_some_and(|a| n.1.iter().any(|s| s == a)) || prior.is_some_and(|p| memchr::memmem::find(p, &n.0).is_some())
        };
        let text = match (&self.matcher, allow_source, prior) {
            (Some(re), None, None) => {
                let mut best: Option<(usize, usize)> = re.find(data).and_then(|m| {
                    let idx = self.needles.iter().position(|(n, _)| n == m.as_bytes())?;
                    Some((m.start(), idx))
                });
                for &idx in &self.long_needles {
                    if let Some(pos) = memchr::memmem::find(data, &self.needles[idx].0) {
                        if best.is_none_or(|(b_pos, b_idx)| (pos, idx) < (b_pos, b_idx)) {
                            best = Some((pos, idx));
                        }
                    }
                }
                best.map(|(pos, idx)| (pos, &self.needles[idx]))
            }
            _ => self
                .needles
                .iter()
                .filter(|n| !excluded(n))
                .find_map(|n| memchr::memmem::find(data, &n.0).map(|i| (i, n))),
        };
        if let Some((start, (_, srcs))) = text {
            return Some(found(start, format!("content of {} injected into the sandbox", srcs[0])));
        }
        if let Some((start, (_, srcs))) = self
            .raw
            .iter()
            .filter(|n| !excluded(n))
            .find_map(|n| memchr::memmem::find(data, &n.0).map(|i| (i, n)))
        {
            return Some(found(start, format!("content of {} injected into the sandbox", srcs[0])));
        }
        let (start, w) = self.windows.find_for(allow_source, data, prior)?;
        let (_, src, enc) = &self.windows.windows[w as usize];
        let how = match enc {
            Encoding::Raw => "part of the content",
            Encoding::Base64 => "part of the content (base64)",
            Encoding::Hex => "part of the content (hex)",
        };
        Some(found(
            start,
            format!("{how} of {} injected into the sandbox", self.windows.sources[*src as usize]),
        ))
    }
}

const LONG_NEEDLE: usize = 24;
const MAX_REGEX_NEEDLE: usize = 1024;
const MAX_REGEX_PATTERN: usize = 64 << 10;

fn secret_like(v: &str) -> bool {
    if v.len() < 8 || v.contains('\u{fffd}') {
        return false;
    }
    let classes = [
        v.bytes().any(|b| b.is_ascii_lowercase()),
        v.bytes().any(|b| b.is_ascii_uppercase()),
        v.bytes().any(|b| b.is_ascii_digit()),
        v.bytes().any(|b| !b.is_ascii_alphanumeric()),
    ];
    v.len() >= 20 || classes.iter().filter(|&&c| c).count() >= 2
}

fn assignment_value(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = line.strip_prefix("export ").unwrap_or(line);
    let at = line.find(['=', ':'])?;
    let key = line[..at].trim();
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
        return None;
    }
    let v = line[at + 1..].trim();
    let v = v
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(v);
    Some(v)
}

/// What the object behind a file entry says about the entry's visibility label (see [`verify_sealing`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sealing {
    /// The object is sealed exactly as the label says (plaintext for a public label, under scope `s` for `cloaked:s`).
    Verified,
    /// The object is sealed for another audience than the label claims: its real visibility. The label is hostile or corrupt.
    Relabelled(Visibility),
    /// Nothing can be checked: the object is not here (withheld by a public remote, not fetched), or it is sealed under a label that is no audience (`local`, not a scope name) or is not file content.
    Unverifiable,
}

/// The visibility a raw stored object really has, from its own envelope label: plaintext blob → public, sealed under `scope` or `scope#<key-id>` → cloaked under `scope`. `None` for anything else.
pub fn object_visibility(raw: &[u8]) -> Option<Visibility> {
    if Object::is_blob_raw(raw) {
        return Some(Visibility::Public);
    }
    let label = Object::sealed_scope(raw)?;
    let scope = crate::keychain::split_label(&label).0;
    crate::keychain::validate_scope_name(scope)
        .is_ok()
        .then(|| Visibility::Cloaked { scope: scope.to_string() })
}

/// Check a file entry's visibility label against the object it points to.
pub fn verify_sealing(store: &ObjectStore, e: &TreeEntry) -> Result<Sealing> {
    if !e.kind.holds_blob() {
        return Ok(Sealing::Verified);
    }
    let raw = match store.get_raw(&e.id) {
        Ok(r) => r,
        Err(err) if err.is_unreadable() || err.is_not_found() => return Ok(Sealing::Unverifiable),
        Err(err) => return Err(err),
    };
    Ok(match object_visibility(&raw) {
        None => Sealing::Unverifiable,
        Some(actual) if actual == e.visibility => Sealing::Verified,
        Some(actual) => Sealing::Relabelled(actual),
    })
}

/// Human description of a relabelled entry, for reports.
pub fn relabel_note(claimed: &Visibility, actual: &Visibility) -> String {
    format!(
        "recorded as {} but its content is {}; treated as {} (a remote or an import may have forged the label)",
        claimed.label(),
        match actual {
            Visibility::Public => "plaintext".to_string(),
            v => format!("sealed as {}", v.label()),
        },
        actual.label()
    )
}

#[derive(Debug, Default, Clone)]
pub struct BuildReport {
    /// Files kept local-only by policy.
    pub isolated: Vec<VPath>,
    /// Public files that contained secrets and were held back.
    pub quarantined: Vec<(VPath, Vec<Finding>)>,
    /// The subset of `quarantined` that was already tracked: the tree keeps the previous (safe) version, and the local edit stays unrecorded.
    pub quarantine_kept: Vec<VPath>,
    /// Built-in secrets a policy rule tried (and failed) to make public.
    pub blocked_exposures: Vec<VPath>,
    /// Paths whose protection the working copy's `.veilpolicy` would weaken and the member has not accepted (see `wc_policy`). They were built under the accepted classification; a tracked one the accepted policy keeps local keeps its previous entry (never a deletion). A directory the accepted policy ignores is reported once, as a whole.
    pub policy_held_back: Vec<HeldBack>,
    /// The member's own edit of `.veilpolicy` waits for `vl policy accept` (see [`Policy::own_edit_pending`]).
    pub policy_edit_pending: bool,
    /// An edit of `.veilpolicy` made by a command (a `vl ws exec` sandbox, a mount; see `SnapshotOptions::policy_from_command`) that weakens the recorded policy, or could, was not recorded: the tree keeps the recorded `.veilpolicy`, and the paths it would weaken are in `policy_held_back`. Says why (`could weaken …`, `was deleted`).
    pub policy_edit_held: Option<String>,
    /// Secret files that should have been sealed but no key was available, or whose recorded sealing could not be verified (the edit stays local).
    pub cloak_failures: Vec<(VPath, String)>,
    /// Tracked files whose recorded visibility label disagrees with the sealing of the object it points to (a hostile or corrupt label from a remote or an import), with what was found. Their audience was decided from the object's real sealing, never from the label (see [`verify_sealing`]). Also reported in `policy_warnings`.
    pub relabelled: Vec<(VPath, String)>,
    /// Entries carried over because this reader cannot materialise them.
    pub carried: Vec<VPath>,
    /// Files the working copy holds in a folder carried by id because its person no longer has access to it (BUG-1528): never recorded, never touched; `vl status` and `vl commit` name them.
    pub not_recorded: Vec<VPath>,
    pub ignored: usize,
    /// The ignored paths (`vl ls --all`), each with whether it is a directory (ignored as a whole, never descended into).
    pub ignored_paths: Vec<(VPath, bool)>,
    pub files: usize,
    /// Files whose content was read (and hashed) during this build.
    pub hashed: usize,
    /// Files whose entry came from the stat cache without reading them.
    pub cache_hits: usize,
    pub policy_warnings: Vec<String>,
    /// Files or directories that could not be read (e.g. permission denied), with the reason. A tracked one keeps its previous entry; an untracked one is left out. Never fatal.
    pub unreadable: Vec<(VPath, String)>,
    /// Entries whose names are not valid UTF-8 (escaped for display, with their directory). They cannot be recorded.
    pub unrepresentable: Vec<String>,
    /// Tracked paths that are now a symlink (below repository format 5) or another special file (a socket, FIFO, device). Veil never follows them; the tracked entry is kept unchanged.
    pub shadowed: Vec<VPath>,
    /// Symlinks recorded (format 5) whose target is new in this snapshot and deserves a word: it points outside the repository (other tools follow it, Veil never does), or at a path the policy isolates (its name becomes visible in history, its content never). With what to say.
    pub link_warnings: Vec<(VPath, String)>,
    /// Pairs of recorded paths that differ only in case or Unicode normalisation, at least one of them new in this snapshot. Valid here, but a checkout on a case-insensitive filesystem (macOS by default) refuses the snapshot.
    pub name_collisions: Vec<(VPath, VPath)>,
    /// Directories that hold a Veil repository of their own (a `.veil` directory): nothing in them is recorded, whatever the policy says (see [`crate::vfs::holds_repository`]). Something tracked there before is recorded as deleted (the files stay on disk).
    pub nested: Vec<VPath>,
    /// New content `.veilattributes` asks to normalise (CRLF → LF) that was recorded exactly as it is because the conversion would lose information (mixed line endings, a lone CR), with why.
    pub line_endings: Vec<(VPath, String)>,
    /// Files that still hold their recorded version but whose line endings `vl renormalize` would change (the attributes changed since they were recorded).
    pub renormalizable: Vec<VPath>,
}

/// Directories the Veil daemon's file watcher says may have changed since `parent_tree` was recorded, plus those whose [`BuildReport`] findings must be rechecked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchPlan {
    dirs: HashSet<VPath>,
    subtrees: Vec<VPath>,
    ancestors: HashSet<VPath>,
}

impl WatchPlan {
    pub fn new(
        dirty_dirs: impl IntoIterator<Item = VPath>,
        dirty_subtrees: impl IntoIterator<Item = VPath>,
        recheck_dirs: impl IntoIterator<Item = VPath>,
    ) -> Self {
        let mut dirs: HashSet<VPath> = dirty_dirs.into_iter().chain(recheck_dirs).collect();
        let mut subtrees: Vec<VPath> = dirty_subtrees.into_iter().collect();
        subtrees.sort();
        subtrees.dedup();
        let mut compact: Vec<VPath> = Vec::with_capacity(subtrees.len());
        for s in subtrees {
            if compact.last().is_none_or(|prev| !s.starts_with(prev)) {
                compact.push(s);
            }
        }
        dirs.retain(|d| !compact.iter().any(|s| d.starts_with(s)));
        let mut ancestors = HashSet::new();
        for p in dirs.iter().chain(compact.iter()) {
            if !p.is_root() {
                ancestors.insert(VPath::root());
                for a in p.ancestors() {
                    ancestors.insert(a);
                }
            }
        }
        WatchPlan {
            dirs,
            subtrees: compact,
            ancestors,
        }
    }

    /// Nothing changed anywhere and nothing needs rechecking.
    pub fn is_clean(&self) -> bool {
        self.dirs.is_empty() && self.subtrees.is_empty()
    }

    /// Must `dir` and all its descendants be walked?
    pub fn in_dirty_subtree(&self, dir: &VPath) -> bool {
        self.subtrees.iter().any(|s| dir.starts_with(s))
    }

    /// Must `dir` itself be opened and listed?
    pub fn must_open(&self, dir: &VPath) -> bool {
        self.dirs.contains(dir) || self.ancestors.contains(dir) || self.in_dirty_subtree(dir)
    }

    /// Must `dir`'s own leaf entries be inspected (rather than carried from `parent_tree`)?
    pub fn inspect_leaves(&self, dir: &VPath) -> bool {
        self.dirs.contains(dir) || self.in_dirty_subtree(dir)
    }

    /// The stat cache records the build looks up: those of the files in the directories [`WatchPlan::inspect_leaves`] names.
    pub(crate) fn lookups(&self) -> crate::statcache::Lookups<'_> {
        crate::statcache::Lookups {
            dirs: self.dirs.iter().map(VPath::as_str).collect(),
            subtrees: self.subtrees.iter().map(VPath::as_str).collect(),
        }
    }

    /// Direct child directory names of `dir` (when `!self.inspect_leaves(dir)`) that must be opened.
    pub fn must_open_children(&self, dir: &VPath) -> Vec<String> {
        let mut names: Vec<String> = self
            .dirs
            .iter()
            .chain(self.subtrees.iter())
            .chain(self.ancestors.iter())
            .filter(|p| p.parent().as_ref() == Some(dir))
            .map(|p| p.file_name().to_string())
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

impl BuildReport {
    /// Paths that exist locally but are not in the tree.
    pub fn local_only(&self) -> Vec<VPath> {
        let mut v: Vec<VPath> = self.isolated.clone();
        v.extend(self.quarantined.iter().map(|(p, _)| p.clone()));
        v.extend(self.cloak_failures.iter().map(|(p, _)| p.clone()));
        v.sort();
        v.dedup();
        v
    }

    /// Directories that produced any local-only file, held-back edit, or warning during this build: a later watched build includes them so that its [`BuildReport`] matches a full scan.
    pub fn recheck_dirs(&self) -> Vec<VPath> {
        let mut dirs: HashSet<VPath> = HashSet::new();
        fn add(dirs: &mut HashSet<VPath>, p: &VPath) {
            dirs.insert(p.parent().unwrap_or_else(VPath::root));
        }
        for p in &self.isolated {
            add(&mut dirs, p);
        }
        for (p, _) in &self.quarantined {
            add(&mut dirs, p);
        }
        for p in &self.quarantine_kept {
            add(&mut dirs, p);
        }
        for p in &self.blocked_exposures {
            add(&mut dirs, p);
        }
        for h in &self.policy_held_back {
            add(&mut dirs, &h.path);
        }
        for (p, _) in &self.cloak_failures {
            add(&mut dirs, p);
        }
        for (p, _) in &self.relabelled {
            add(&mut dirs, p);
        }
        for p in &self.carried {
            add(&mut dirs, p);
        }
        for p in &self.not_recorded {
            add(&mut dirs, p);
            dirs.insert(VPath::root());
            for a in p.ancestors() {
                dirs.insert(a);
            }
        }
        for (p, _) in &self.unreadable {
            add(&mut dirs, p);
            dirs.insert(p.clone());
        }
        for s in &self.unrepresentable {
            let name = s.split(" (").next().unwrap_or(s);
            match name.rfind('/') {
                Some(i) => {
                    if let Ok(d) = VPath::new(&name[..i]) {
                        dirs.insert(d);
                    } else {
                        dirs.insert(VPath::root());
                    }
                }
                None => {
                    dirs.insert(VPath::root());
                }
            }
        }
        for p in &self.shadowed {
            add(&mut dirs, p);
        }
        for (p, _) in &self.link_warnings {
            add(&mut dirs, p);
        }
        for (a, b) in &self.name_collisions {
            add(&mut dirs, a);
            add(&mut dirs, b);
        }
        for p in &self.nested {
            add(&mut dirs, p);
            dirs.insert(p.clone());
        }
        for (p, _) in &self.line_endings {
            add(&mut dirs, p);
        }
        for p in &self.renormalizable {
            add(&mut dirs, p);
        }
        if !self.policy_warnings.is_empty() {
            for w in &self.policy_warnings {
                if let Some((path, _)) = w.split_once(": ") {
                    if let Ok(vp) = VPath::new(path) {
                        add(&mut dirs, &vp);
                    }
                }
            }
        }
        if self.policy_edit_pending || self.policy_edit_held.is_some() {
            dirs.insert(VPath::root());
        }
        let mut out: Vec<VPath> = dirs.into_iter().collect();
        out.sort();
        out
    }
}

struct Builder<'a> {
    store: &'a ObjectStore,
    fs: &'a dyn StorageBackend,
    opts: &'a BuildOptions<'a>,
    use_hints: bool,
    /// Only a re-scan turned the hints off, in a thin clone: they still hold for what it never fetched (see [`Builder::unchanged`]).
    unfetched_hints: bool,
    /// `.veilpolicy` differs from the parent's: content that is unchanged since the parent must still be re-scanned, because the parent may have been built under rules (e.g. `public!`) that no longer apply.
    policy_changed: bool,
    /// The parent's policy, when `policy_changed`: only a path whose classification *this* snapshot's policy edit changed may leave the audience it is sealed for (see `file_entry`).
    parent_policy: Option<Policy>,
    /// Re-scan unchanged public content (scanner rules changed since this device last scanned). Affects secret scanning only, never visibility.
    rescan: bool,
    cache: Option<CacheRun>,
    report: BuildReport,
    /// How `fs` compares names (read once per build).
    folding: NameFolding,
    /// Symlinks are recorded as entries (repository format 5); below that they are special files, never recorded.
    links: bool,
    /// The working copy's attributes, read on first need.
    attrs: Option<Attrs<'a>>,
    /// For the file just read: its bytes on disk and its line-ending facts (see [`Builder::line_endings`]), for the stat cache.
    eol_now: Option<(ObjectId, EolFact)>,
    /// What was learnt of the leaf about to be built as its directory was listed (used instead of asking again, for that path only).
    listed: Option<Listed>,
    /// For the resolution about to be built of a conflict whose rendering is public: that rendering, the path's recorded version for the injected-secret guard (BUG-1931).
    conflict_copy: Option<Vec<u8>>,
    /// When set, the daemon's file watcher vouches that only these directories changed since `parent_tree`.
    watch: Option<&'a WatchPlan>,
    /// Listings made ahead of the walk, on other threads.
    #[cfg(feature = "os")]
    prefetch: Option<&'a crate::prefetch::Prefetch<'a>>,
    /// Verified sealed entries deleted from `base_tree` (or `parent_tree`), keyed by `(kind, plain_blob_id)`, computed lazily before storing any newly added public file (BUG-1832).
    deleted_secrets: Option<HashMap<(EntryKind, ObjectId), Visibility>>,
}

/// Build a tree from `fs`, returning its id and a report.
pub fn build_tree(store: &ObjectStore, fs: &dyn StorageBackend, opts: &BuildOptions) -> Result<(ObjectId, BuildReport)> {
    build_tree_cached(store, fs, opts, None)
}

/// [`build_tree`] with a stat cache for `fs`. The cache is consulted and
/// updated in place (it is only used if `fs` has a [`StatClock`]).
///
/// [`StatClock`]: crate::vfs::StatClock
pub fn build_tree_cached(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    opts: &BuildOptions,
    cache: Option<&mut StatCache>,
) -> Result<(ObjectId, BuildReport)> {
    build_tree_watched(store, fs, opts, cache, None)
}

/// [`build_tree_cached`] guided by `watch` when the daemon's file watcher vouches for which directories changed since `opts.parent_tree`.
pub fn build_tree_watched(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    opts: &BuildOptions,
    cache: Option<&mut StatCache>,
    watch: Option<&WatchPlan>,
) -> Result<(ObjectId, BuildReport)> {
    Ok(build_tree_planned(store, fs, opts, cache, watch, false)?.expect("built whether or not the plan applies"))
}

/// [`build_tree_watched`], or `None` without building anything when `watched_only` and the watcher's plan does not apply (a policy or key change, a rescan): a caller that only wants the watched build's answer (`Repo::snapshot_workspace_with`'s look before a transaction) never scans the whole working copy for it.
pub(crate) fn build_tree_planned(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    opts: &BuildOptions,
    cache: Option<&mut StatCache>,
    watch: Option<&WatchPlan>,
    watched_only: bool,
) -> Result<Option<(ObjectId, BuildReport)>> {
    #[cfg(feature = "os")]
    secrets::prepare();
    let parent = opts.parent_tree.map(|t| store.tree(&t)).transpose()?;
    let policy_path = VPath::new(POLICY_FILE)?;
    let folding = fs.name_folding();
    let parent_policy_entry = parent.as_ref().map(|t| crate::policy::find_policy_entry(t, folding));
    let disk_policy = crate::policy::read_policy_file(fs)?;
    let use_hints = match (fs.known_id(&policy_path), &parent_policy_entry) {
        (Some(h), Some(crate::policy::PolicyEntry::Single(e))) => h == e.id,
        (None, None | Some(crate::policy::PolicyEntry::Absent)) => matches!(disk_policy, PolicyFile::Absent),
        _ => false,
    };
    let unfetched_hints = use_hints && opts.rescan && store.is_partial();
    let use_hints = use_hints && !opts.rescan;
    let policy_changed = match (&disk_policy, &parent_policy_entry) {
        (PolicyFile::Unavailable(_), _) => false,
        (_, Some(crate::policy::PolicyEntry::Ambiguous)) => true,
        (PolicyFile::File(now) | PolicyFile::Linked(now), Some(crate::policy::PolicyEntry::Single(e))) => !store.matches_encoding(&e.id, now)?,
        (PolicyFile::File(_) | PolicyFile::Linked(_), None | Some(crate::policy::PolicyEntry::Absent)) => true,
        (PolicyFile::Absent, Some(crate::policy::PolicyEntry::Single(e))) => {
            !opts.materialised.is_some_and(|m| m.hidden(&policy_path) || VPath::new(&e.name).is_ok_and(|p| m.hidden(&p)))
        }
        (PolicyFile::Absent, None | Some(crate::policy::PolicyEntry::Absent)) => false,
    };
    let mut cache = cache;
    let key = match (cache.as_deref(), fs.stat_clock()) {
        (Some(_), Some(clock)) => Some((CacheKey::compute(fs, &store.keys, clock)?, clock)),
        _ => None,
    };
    let key_changed = key.as_ref().is_some_and(|(k, _)| cache.as_deref().and_then(StatCache::key) != Some(k));
    let watch = watch.filter(|_| {
        parent.is_some()
            && !policy_changed
            && opts.policy.accepted().is_none()
            && !opts.policy.own_edit_pending
            && !opts.rescan
            && opts.injected.is_none()
            && matches!(opts.line_endings, LineEndings::Convert)
            && !key_changed
    });
    if watched_only && watch.is_none() {
        return Ok(None);
    }
    let run = match (cache.as_deref_mut(), key) {
        (Some(c), Some((key, clock))) => Some(match watch {
            Some(w) => c.begin_watched_run(key, clock, &w.lookups()),
            None => c.begin_run(key, clock),
        }),
        _ => None,
    };
    #[cfg(feature = "os")]
    let prefetch = match (watch.is_none(), fs.kind(), run.as_ref().map(CacheRun::len)) {
        (true, "disk", Some(files)) if crate::prefetch::workers_for(files) > 0 => Some((
            crate::prefetch::Prefetch::new(fs, store, opts.policy, opts.parent_tree, use_hints, unfetched_hints, opts.materialised),
            crate::prefetch::workers_for(files),
        )),
        _ => None,
    };
    let parent_policy = match parent_policy_entry {
        Some(crate::policy::PolicyEntry::Single(e)) if policy_changed && e.kind != EntryKind::File => None,
        Some(crate::policy::PolicyEntry::Single(e)) if policy_changed => match crate::policy::read_policy_entry(store, e)? {
            crate::policy::PolicyTreeRead::Bytes(b) => Some(Policy::parse(&String::from_utf8_lossy(&b))),
            crate::policy::PolicyTreeRead::Unavailable(_) => None,
        },
        Some(crate::policy::PolicyEntry::Ambiguous) => None,
        None | Some(crate::policy::PolicyEntry::Absent) if policy_changed => Some(Policy::builtin()),
        _ => None,
    };
    let mut b = Builder {
        store,
        fs,
        opts,
        use_hints,
        unfetched_hints,
        policy_changed,
        parent_policy,
        rescan: opts.rescan,
        cache: run,
        report: BuildReport {
            policy_warnings: opts.policy.warnings.clone(),
            policy_edit_pending: opts.policy.own_edit_pending,
            ..Default::default()
        },
        folding: fs.name_folding(),
        links: store.format() >= crate::object::GIT_PARITY_REPO_FORMAT,
        attrs: None,
        eol_now: None,
        listed: None,
        conflict_copy: None,
        watch,
        #[cfg(feature = "os")]
        prefetch: prefetch.as_ref().map(|(p, _)| p),
        deleted_secrets: None,
    };
    let root_parent = parent.clone().zip(opts.parent_tree);
    #[cfg(feature = "os")]
    let built = match &prefetch {
        Some((p, workers)) => std::thread::scope(|s| {
            for _ in 0..*workers {
                let _ = std::thread::Builder::new().stack_size(256 << 10).spawn_scoped(s, || p.work());
            }
            let _stop = p.stopper();
            b.build_dir(&VPath::root(), root_parent)
        }),
        None => b.build_dir(&VPath::root(), root_parent),
    };
    #[cfg(not(feature = "os"))]
    let built = b.build_dir(&VPath::root(), root_parent);
    let id = match built? {
        Some(id) => id,
        None => store.empty_tree()?,
    };
    let id = b.protect_moves(id)?;
    if let (Some(c), Some(run)) = (cache, b.cache.take()) {
        c.end_run(run);
    }
    Ok(Some((id, b.report)))
}

impl<'a> Builder<'a> {
    fn absent_in_move_base(&self, path: &VPath, parent_entry: Option<&TreeEntry>) -> Result<bool> {
        let Some(base) = self.opts.base_tree.or(self.opts.parent_tree) else { return Ok(false) };
        if self.opts.base_tree.is_none() || self.opts.base_tree == self.opts.parent_tree {
            return Ok(parent_entry.is_none_or(|e| e.kind == EntryKind::Dir));
        }
        Ok(crate::tree::lookup(self.store, &base, path)?.is_none_or(|e| e.kind == EntryKind::Dir))
    }

    fn has_deleted_secrets(&mut self) -> Result<bool> {
        Ok(!self.ensure_deleted_secrets()?.is_empty())
    }

    fn moved_secret_for(&mut self, kind: EntryKind, content: &ObjectId) -> Result<Option<Visibility>> {
        Ok(self.ensure_deleted_secrets()?.get(&(kind, *content)).cloned())
    }

    fn ensure_deleted_secrets(&mut self) -> Result<&HashMap<(EntryKind, ObjectId), Visibility>> {
        let map = match self.deleted_secrets {
            Some(ref map) => return Ok(map),
            None => self.compute_deleted_secrets()?,
        };
        Ok(self.deleted_secrets.insert(map))
    }

    fn unchanged(&self, path: &VPath, id: &ObjectId) -> bool {
        (self.use_hints || self.unfetched_hints)
            && self.fs.known_id(path) == Some(*id)
            && (self.use_hints || !self.store.has(id))
    }

    fn compute_deleted_secrets(&self) -> Result<HashMap<(EntryKind, ObjectId), Visibility>> {
        let mut map: HashMap<(EntryKind, ObjectId), Visibility> = HashMap::new();
        let Some(root_id) = self.opts.base_tree.or(self.opts.parent_tree) else {
            return Ok(map);
        };
        let same_as_parent = self.opts.base_tree.is_none() || self.opts.base_tree == self.opts.parent_tree;
        let mut stack = vec![(VPath::root(), root_id, 0usize)];
        while let Some((dir, tid, depth)) = stack.pop() {
            if same_as_parent {
                if self.unchanged(&dir, &tid) {
                    continue;
                }
                if self.watch.is_some_and(|w| !w.must_open(&dir)) {
                    continue;
                }
            }
            let Ok(tree) = self.store.tree(&tid) else { continue };
            for e in &tree.entries {
                let p = dir.join(&e.name);
                if e.kind == EntryKind::Dir {
                    if self.opts.materialised.is_some_and(|m| m.left_out(&p)) {
                        continue;
                    }
                    if depth + 1 < MAX_TREE_DEPTH {
                        stack.push((p, e.id, depth + 1));
                    }
                } else if matches!(e.kind, EntryKind::File | EntryKind::Symlink) && matches!(e.visibility, Visibility::Cloaked { .. }) {
                    if !self.is_secret_deleted(&p, e)? {
                        continue;
                    }
                    if verify_sealing(self.store, e)? != Sealing::Verified {
                        continue;
                    }
                    match self.store.read_blob(&e.id) {
                        Ok(plain) if !plain.is_empty() => {
                            map.entry((e.kind, Object::blob_id(&plain))).or_insert_with(|| e.visibility.clone());
                        }
                        Ok(_) | Err(VeilError::Redacted { .. }) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        Ok(map)
    }

    fn classify(&self, path: &VPath, is_dir: bool) -> Classification {
        self.opts.policy.classify_with_folding(path, is_dir, self.folding)
    }

    fn is_secret_deleted(&self, path: &VPath, e: &TreeEntry) -> Result<bool> {
        if e.kind == EntryKind::Symlink && (!self.links || crate::policy::is_policy_path(path, self.folding)) {
            return Ok(false);
        }
        if self.opts.materialised.is_some_and(|m| m.hidden(path)) || !self.store.entry_shown(e) {
            return Ok(false);
        }
        let mut anc = VPath::root();
        let parts: Vec<&str> = path.as_str().split('/').collect();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            anc = anc.join(seg);
            let dc = self.classify(&anc, true);
            if dc.tier == Tier::Ignored {
                return Ok(dc.held_back.is_none());
            }
            match self.fs.list_dir_full(&anc) {
                Ok(l) => {
                    if crate::vfs::holds_repository(&l) {
                        return Ok(true);
                    }
                }
                Err(err) if err.is_not_found() || matches!(err, VeilError::InvalidPath(_)) => return Ok(true),
                Err(_) => return Ok(false),
            }
        }
        let want_node = match e.kind {
            EntryKind::Symlink => NodeKind::Symlink,
            _ => NodeKind::File,
        };
        let meta = match self.fs.metadata(path) {
            Ok(m) => m,
            Err(err) if err.is_not_found() => None,
            Err(_) => return Ok(false),
        };
        let kind_on_disk = match meta {
            Some(m) => Some(m.kind),
            None if self.folding.folds() => {
                let pdir = path.parent().unwrap_or_else(VPath::root);
                match self.fs.list_dir_full(&pdir) {
                    Ok(l) => {
                        let key = self.folding.key(path.file_name());
                        l.entries
                            .iter()
                            .find(|de| self.folding.key(&de.name) == key)
                            .map(|de| de.kind)
                            .or_else(|| {
                                (e.kind == EntryKind::Symlink && l.special.iter().any(|n| self.folding.key(n) == key))
                                    .then_some(NodeKind::Symlink)
                            })
                    }
                    Err(_) => return Ok(false),
                }
            }
            None => None,
        };
        let Some(disk_kind) = kind_on_disk else { return Ok(true) };
        if disk_kind == NodeKind::Dir {
            return Ok(true);
        }
        if disk_kind != want_node {
            return Ok(false);
        }
        let c = match e.kind {
            EntryKind::Symlink => self.opts.policy.classify_link(path),
            _ => self.classify(path, false),
        };
        Ok(matches!(c.tier, Tier::Ignored | Tier::Isolated) && c.held_back.is_none() && !self.keeps_sealing(path, &c, Some(e)))
    }
    fn protect_moves(&mut self, id: ObjectId) -> Result<ObjectId> {
        let Some(parent) = self.opts.base_tree.or(self.opts.parent_tree).filter(|p| *p != id) else { return Ok(id) };
        let (changes, _) = crate::tree::diff_trees_hiding(self.store, Some(&parent), Some(&id))?;
        let blob_kind = |e: &TreeEntry| matches!(e.kind, EntryKind::File | EntryKind::Symlink);
        let deleted: Vec<&TreeEntry> = changes
            .iter()
            .filter(|c| c.new.is_none())
            .filter_map(|c| c.old.as_ref())
            .filter(|e| blob_kind(e) && matches!(e.visibility, Visibility::Cloaked { .. }))
            .collect();
        let added: Vec<(&VPath, &TreeEntry)> = changes
            .iter()
            .filter(|c| c.old.is_none())
            .filter_map(|c| c.new.as_ref().map(|e| (&c.path, e)))
            .filter(|(_, e)| blob_kind(e) && e.visibility.is_public())
            .collect();
        let mut tree = id;
        if !deleted.is_empty() && !added.is_empty() {
            let mut sealed_as: HashMap<(EntryKind, ObjectId), Visibility> = HashMap::new();
            for e in &deleted {
                if verify_sealing(self.store, e)? != Sealing::Verified {
                    continue;
                }
                match self.store.read_blob(&e.id) {
                    Ok(plain) if !plain.is_empty() => {
                        sealed_as.entry((e.kind, Object::blob_id(&plain))).or_insert_with(|| e.visibility.clone());
                    }
                    Ok(_) | Err(VeilError::Redacted { .. }) => {}
                    Err(err) => return Err(err),
                }
            }
            for (path, e) in added {
                let Some(vis) = sealed_as.get(&(e.kind, e.id)) else { continue };
                let class = match e.kind {
                    EntryKind::Symlink => self.opts.policy.classify_link(path),
                    _ => self.classify(path, false),
                };
                if class.tier != Tier::Public || (class.rule.is_some() && !class.access_rule) || class.allow_secrets {
                    continue;
                }
                let data = self.store.read_blob(&e.id)?;
                let sealed = match self.store.store_file(&data, vis) {
                    Ok(s) => s,
                    Err(VeilError::Redacted { .. }) => continue,
                    Err(err) => return Err(err),
                };
                let entry = TreeEntry {
                    id: sealed,
                    visibility: vis.clone(),
                    ..e.clone()
                };
                tree = crate::conflict::set_entry(self.store, &tree, path, Some(entry))?;
                if let Some(run) = self.cache.as_mut() {
                    run.forget(path);
                }
                self.report.policy_warnings.push(format!(
                    "{path}: its content was moved from a path sealed as {}; it stays sealed there (protection follows a secret across a rename)",
                    vis.label()
                ));
            }
        }
        if self.opts.base_tree.is_some() && self.opts.base_tree != self.opts.parent_tree {
            for c in &changes {
                let Some(e) = c.new.as_ref().filter(|e| blob_kind(e)) else { continue };
                let Visibility::Cloaked { scope } = &e.visibility else { continue };
                if crate::policy::seals_secret(c.path.as_str()) {
                    continue;
                }
                let in_base = c.old.as_ref().is_some_and(|o| match o.kind {
                    EntryKind::Conflict => self
                        .store
                        .conflict(&o.id)
                        .ok()
                        .is_some_and(|cf| cf.adds.iter().chain(&cf.removes).flatten().any(|t| !t.visibility.is_public())),
                    _ => !o.visibility.is_public(),
                });
                let moved = deleted.iter().any(|d| matches!(&d.visibility, Visibility::Cloaked { scope: s } if s == scope));
                if in_base || moved {
                    continue;
                }
                let data = match self.store.read_blob(&e.id) {
                    Ok(d) => d,
                    Err(err) if err.is_unreadable() || err.is_not_found() => continue,
                    Err(err) => return Err(err),
                };
                let class = match e.kind {
                    EntryKind::Symlink => self.opts.policy.classify_link(&c.path),
                    _ => self.classify(&c.path, false),
                };
                let replacement = match class.tier {
                    Tier::Public => {
                        if let Some(inj) = self.opts.injected {
                            if let Some(f) = inj.find_for(None, &data) {
                                let prior = c
                                    .old
                                    .as_ref()
                                    .filter(|pe| pe.visibility.is_public())
                                    .and_then(|pe| crate::conflict::read_file_like(self.store, pe).ok());
                                let f = match prior {
                                    Some(prior) => inj.find_new(None, &data, &prior),
                                    None => Some(f),
                                };
                                if let Some(f) = f {
                                    let kept = self.quarantine(&c.path, vec![f], c.old.as_ref())?;
                                    tree = crate::conflict::set_entry(self.store, &tree, &c.path, kept)?;
                                    if let Some(run) = self.cache.as_mut() {
                                        run.forget(&c.path);
                                    }
                                    continue;
                                }
                            }
                        }
                        if !class.allow_secrets {
                            let findings = secrets::scan(&data);
                            if !findings.is_empty() {
                                let kept = self.quarantine(&c.path, findings, c.old.as_ref())?;
                                tree = crate::conflict::set_entry(self.store, &tree, &c.path, kept)?;
                                if let Some(run) = self.cache.as_mut() {
                                    run.forget(&c.path);
                                }
                                continue;
                            }
                        }
                        let pub_id = self.store.store_file(&data, &Visibility::Public)?;
                        Some(TreeEntry {
                            id: pub_id,
                            visibility: Visibility::Public,
                            size: data.len() as u64,
                            ..e.clone()
                        })
                    }
                    Tier::Isolated => {
                        self.report.isolated.push(c.path.clone());
                        None
                    }
                    Tier::Ignored => {
                        self.report.ignored += 1;
                        self.report.ignored_paths.push((c.path.clone(), false));
                        None
                    }
                    Tier::Cloaked(_) => continue,
                };
                tree = crate::conflict::set_entry(self.store, &tree, &c.path, replacement)?;
                if let Some(run) = self.cache.as_mut() {
                    run.forget(&c.path);
                }
            }
        }
        Ok(tree)
    }

    fn build_dir(&mut self, dir: &VPath, parent: Option<(Arc<Tree>, ObjectId)>) -> Result<Option<ObjectId>> {
        let mut stack = match self.open_dir(dir.clone(), parent)? {
            Opened::Done(r) => return Ok(r),
            Opened::Frame(f) => vec![f],
        };
        let mut done: Option<Option<ObjectId>> = None;
        loop {
            let depth = stack.len();
            let f = stack.last_mut().expect("never empty here");
            if let Some(name) = f.waiting.take() {
                if let Some(id) = done.take().expect("a finished subdirectory") {
                    f.out.insert(TreeEntry::dir(&name, id));
                }
            }
            let Some(child) = f.entries.get(f.next) else {
                let fin = stack.pop().expect("checked");
                let id = self.finish_dir(fin)?;
                if stack.is_empty() {
                    return Ok(id);
                }
                done = Some(id);
                continue;
            };
            let kind = child.kind;
            if !counted(child) {
                if !crate::object::is_reserved_name(&child.name) {
                    self.report.ignored += 1;
                }
                f.next += 1;
                continue;
            }
            let path = f.dir.join(&child.name);
            let meta = f.stats.get_mut(f.next).and_then(Option::take);
            let class = f.classes.get_mut(f.next).and_then(Option::take);
            f.next += 1;
            let name = path.file_name();
            self.listed = (meta.is_some() || class.is_some()).then(|| Listed {
                path: path.clone(),
                meta,
                class: class.and_then(|c| match kind {
                    NodeKind::File => Some((EntryKind::File, c)),
                    NodeKind::Symlink => Some((EntryKind::Symlink, c)),
                    NodeKind::Dir => None,
                }),
            });
            let parent_tree = f.parent.as_ref().map(|(t, _)| t.clone());
            let parent_entry = parent_tree.as_deref().and_then(|t| t.get(name));
            if parent_entry.is_none() && self.opts.materialised.is_some_and(|m| m.lost(&path)) {
                let files = match kind {
                    NodeKind::Dir => crate::vfs::walk_leaves(self.fs, &path, &|_| false)?.into_iter().map(|(p, _)| p).collect(),
                    _ => vec![path.clone()],
                };
                self.report.not_recorded.extend(files);
                continue;
            }
            if self.opts.materialised.is_some_and(|m| m.left_out(&path)) {
                let files = match kind {
                    NodeKind::Dir => crate::vfs::walk_leaves(self.fs, &path, &|_| false)?.into_iter().map(|(p, _)| p).collect(),
                    _ => vec![path.clone()],
                };
                self.report.not_recorded.extend(files);
                if let Some(pe) = parent_entry {
                    f.out.insert(pe.clone());
                }
                continue;
            }
            match kind {
                NodeKind::Dir => {
                    let class = self.classify(&path, true);
                    let pdir = parent_entry.filter(|e| e.kind == EntryKind::Dir);
                    if class.tier == Tier::Ignored {
                        self.report.ignored += 1;
                        self.report.ignored_paths.push((path.clone(), true));
                        if let Some((t, force)) = &class.held_back {
                            self.report.policy_held_back.push(HeldBack {
                                path: path.clone(),
                                accepted: class.keyword(),
                                wanted: tier_keyword(t, *force),
                                dir: true,
                            });
                            if let Some(pe) = pdir {
                                f.out.insert(pe.clone());
                            } else if let Some(pe) = parent_entry {
                                if let Some(c) = self.carry_unreadable(pe, &path)? {
                                    f.out.insert(c);
                                }
                            }
                        } else if let Some(pe) = parent_entry {
                            if let Some(c) = self.carry_unreadable(pe, &path)? {
                                f.out.insert(c);
                            }
                        }
                        continue;
                    }
                    if let Some(pe) = parent_entry.filter(|e| e.kind != EntryKind::Dir) {
                        if let Some(c) = self.carry_unreadable(pe, &path)? {
                            let files: Vec<VPath> = crate::vfs::walk_leaves(self.fs, &path, &|_| false)?.into_iter().map(|(p, _)| p).collect();
                            if files.is_empty() {
                                self.report.not_recorded.push(path.clone());
                            } else {
                                self.report.not_recorded.extend(files);
                            }
                            f.out.insert(c);
                            continue;
                        }
                    }
                    if let Some(pe) = pdir {
                        if self.unchanged(&path, &pe.id) {
                            f.out.insert(pe.clone());
                            continue;
                        }
                        if self.watch.is_some_and(|w| !w.must_open(&path)) {
                            f.out.insert(pe.clone());
                            continue;
                        }
                    } else if self.watch.is_some_and(|w| !w.must_open(&path)) {
                        continue;
                    }
                    if depth >= MAX_TREE_DEPTH {
                        self.report
                            .unreadable
                            .push((path, format!("directory nesting exceeds {MAX_TREE_DEPTH} levels")));
                        if let Some(pe) = pdir {
                            f.out.insert(pe.clone());
                        }
                        continue;
                    }
                    let sub = match pdir {
                        Some(e) => match self.store.tree(&e.id) {
                            Ok(t) => Some((t, e.id)),
                            Err(err) if crate::tree::refused_tree(self.store, &err) => {
                                if self.opts.materialised.is_some_and(|m| m.hidden(&path)) {
                                    let files: Vec<VPath> = crate::vfs::walk_leaves(self.fs, &path, &|_| false)?.into_iter().map(|(p, _)| p).collect();
                                    self.report.not_recorded.extend(files);
                                    self.report.carried.push(path.clone());
                                    f.out.insert(e.clone());
                                    continue;
                                }
                                return Err(crate::tree::no_access(&path, "the working copy holds files in it (move them out of it to record the rest)"));
                            }
                            Err(err) => return Err(err),
                        },
                        None => None,
                    };
                    let name = name.to_string();
                    match self.open_dir(path, sub)? {
                        Opened::Done(Some(id)) => f.out.insert(TreeEntry::dir(&name, id)),
                        Opened::Done(None) => {}
                        Opened::Frame(c) => {
                            f.waiting = Some(name);
                            stack.push(c);
                        }
                    }
                }
                NodeKind::File => {
                    if let Some(e) = parent_entry.filter(|e| e.kind == EntryKind::Dir) {
                        if let Err(err) = self.store.tree(&e.id) {
                            if crate::tree::refused_tree(self.store, &err) {
                                if self.opts.materialised.is_some_and(|m| m.hidden(&path)) {
                                    self.report.not_recorded.push(path.clone());
                                    self.report.carried.push(path.clone());
                                    f.out.insert(e.clone());
                                    continue;
                                }
                                return Err(crate::tree::no_access(&path, "the working copy holds a file where a hidden folder lives (move it out to record the rest)"));
                            }
                            return Err(err);
                        }
                    }
                    if let Some(pe) = parent_entry.filter(|e| e.kind != EntryKind::File && e.kind != EntryKind::Conflict) {
                        if let Some(c) = self.carry_unreadable(pe, &path)? {
                            self.report.not_recorded.push(path.clone());
                            f.out.insert(c);
                            continue;
                        }
                    }
                    if self.watch.is_some_and(|w| !w.inspect_leaves(&f.dir)) {
                        if let Some(pe) = parent_entry.filter(|e| e.kind != EntryKind::Dir) {
                            self.report.files += 1;
                            f.out.insert(pe.clone());
                        }
                        continue;
                    }
                    if let Some(e) = self.file_entry(&path, name, parent_entry, EntryKind::File)? {
                        self.report.files += 1;
                        f.out.insert(e);
                    }
                }
                NodeKind::Symlink if !self.links || crate::policy::is_policy_path(&path, self.folding) => {
                    if let Some(pe) = parent_entry {
                        let tier = self.classify(&path, pe.kind == EntryKind::Dir).tier;
                        if !matches!(tier, Tier::Ignored | Tier::Isolated) {
                            f.out.insert(pe.clone());
                            self.report.shadowed.push(path);
                        } else if let Some(c) = self.carry_unreadable(pe, &path)? {
                            f.out.insert(c);
                        }
                    }
                }
                NodeKind::Symlink => {
                    if let Some(e) = parent_entry.filter(|e| e.kind == EntryKind::Dir) {
                        if let Err(err) = self.store.tree(&e.id) {
                            if crate::tree::refused_tree(self.store, &err) {
                                if self.opts.materialised.is_some_and(|m| m.hidden(&path)) {
                                    self.report.not_recorded.push(path.clone());
                                    self.report.carried.push(path.clone());
                                    f.out.insert(e.clone());
                                    continue;
                                }
                                return Err(crate::tree::no_access(&path, "the working copy holds a symlink where a hidden folder lives (move it out to record the rest)"));
                            }
                            return Err(err);
                        }
                    }
                    if let Some(pe) = parent_entry.filter(|e| e.kind != EntryKind::Symlink && e.kind != EntryKind::Conflict) {
                        if let Some(c) = self.carry_unreadable(pe, &path)? {
                            self.report.not_recorded.push(path.clone());
                            f.out.insert(c);
                            continue;
                        }
                    }
                    if self.watch.is_some_and(|w| !w.inspect_leaves(&f.dir)) {
                        if let Some(pe) = parent_entry.filter(|e| e.kind != EntryKind::Dir) {
                            self.report.files += 1;
                            f.out.insert(pe.clone());
                        }
                        continue;
                    }
                    if let Some(e) = self.file_entry(&path, name, parent_entry, EntryKind::Symlink)? {
                        self.report.files += 1;
                        f.out.insert(e);
                    }
                }
            }
        }
    }

    fn open_dir(&mut self, dir: VPath, parent: Option<(Arc<Tree>, ObjectId)>) -> Result<Opened> {
        if self.watch.is_some_and(|w| !w.must_open(&dir)) {
            return Ok(Opened::Done(parent.map(|(_, id)| id)));
        }
        if let Some(w) = self.watch.filter(|w| !w.inspect_leaves(&dir)) {
            let children = w.must_open_children(&dir);
            let mut out = Tree::default();
            let mut kept_special = Vec::new();
            if let Some((p, _)) = &parent {
                for e in &p.entries {
                    if children.binary_search(&e.name).is_err() {
                        if e.kind != EntryKind::Dir {
                            self.report.files += 1;
                        }
                        kept_special.push(e.name.clone());
                        out.insert(e.clone());
                    }
                }
            }
            let entries = children
                .into_iter()
                .map(|name| crate::vfs::DirEntry { name, kind: NodeKind::Dir })
                .collect();
            return Ok(Opened::Frame(BuildFrame {
                dir,
                parent,
                entries,
                stats: Vec::new(),
                classes: Vec::new(),
                next: 0,
                out,
                kept_special,
                waiting: None,
            }));
        }
        let (listing, classes) = match self.list_dir(&dir, parent.as_ref().map(|(t, _)| &**t)) {
            Ok((l, _)) if self.folding.folds() => (self.canonical_names(&dir, l, parent.as_ref().map(|(t, _)| &**t)), Vec::new()),
            Ok(l) => l,
            Err(e) if e.is_not_found() && !dir.is_root() => {
                if let Some(run) = self.cache.as_mut() {
                    run.note_deleted_dir(dir.clone());
                }
                let carried = match parent {
                    Some((_, id)) => self
                        .carry_unreadable(&TreeEntry::dir(dir.file_name(), id), &dir)?
                        .map(|e| e.id),
                    None => None,
                };
                return Ok(Opened::Done(carried));
            }
            Err(VeilError::Io { source, .. }) if !dir.is_root() => {
                self.report.unreadable.push((dir.clone(), source.to_string()));
                return Ok(Opened::Done(parent.map(|(_, id)| id)));
            }
            Err(e) => return Err(e),
        };
        if let Some(run) = self.cache.as_mut() {
            run.note_visited_dir(&dir);
        }
        if !dir.is_root() && crate::vfs::holds_repository(&listing) {
            if let Some(run) = self.cache.as_mut() {
                run.note_deleted_dir(dir.clone());
            }
            self.report.nested.push(dir.clone());
            let carried = match parent {
                Some((_, id)) => self
                    .carry_unreadable(&TreeEntry::dir(dir.file_name(), id), &dir)?
                    .map(|e| e.id),
                None => None,
            };
            return Ok(Opened::Done(carried));
        }
        for name in &listing.unrepresentable {
            self.report.unrepresentable.push(match dir.is_root() {
                true => name.clone(),
                false => format!("{dir}/{name}"),
            });
        }
        let mut out = Tree::default();
        let mut kept_special = Vec::new();
        for name in &listing.special {
            if let Some(pe) = parent.as_ref().and_then(|(t, _)| t.get(name)) {
                let path = dir.join(name);
                let tier = self.classify(&path, pe.kind == EntryKind::Dir).tier;
                if matches!(tier, Tier::Ignored | Tier::Isolated) {
                    if let Some(c) = self.carry_unreadable(pe, &path)? {
                        kept_special.push(name.clone());
                        out.insert(c);
                    }
                    continue;
                }
                kept_special.push(name.clone());
                self.report.shadowed.push(path);
                out.insert(pe.clone());
            }
        }
        let stats = match listing.stats.len() == listing.entries.len() {
            true => listing.stats,
            false => Vec::new(),
        };
        let classes = match classes.len() == listing.entries.len() {
            true => classes,
            false => Vec::new(),
        };
        Ok(Opened::Frame(BuildFrame {
            dir,
            parent,
            entries: listing.entries,
            stats,
            classes,
            next: 0,
            out,
            kept_special,
            waiting: None,
        }))
    }

    #[allow(unused_variables)]
    fn list_dir(&self, dir: &VPath, tree: Option<&Tree>) -> Result<(DirListing, Vec<Option<Classification>>)> {
        #[cfg(feature = "os")]
        if let Some(p) = self.prefetch {
            return p.list(dir, tree);
        }
        Ok((self.fs.list_dir_full(dir)?, Vec::new()))
    }

    fn finish_dir(&mut self, f: BuildFrame) -> Result<Option<ObjectId>> {
        let BuildFrame { dir, parent, mut out, entries, kept_special, .. } = f;
        let seen = |name: &str| {
            entries.binary_search_by(|e| e.name.as_str().cmp(name)).is_ok_and(|i| counted(&entries[i])) || kept_special.iter().any(|n| n == name)
        };
        if let Some((p, _)) = &parent {
            for e in &p.entries {
                if !seen(&e.name) {
                    let cpath = dir.join(&e.name);
                    if e.kind == EntryKind::Dir {
                        if let Some(run) = self.cache.as_mut() {
                            run.note_deleted_dir(cpath.clone());
                        }
                    }
                    if let Some(c) = self.carry_unreadable(e, &cpath)? {
                        out.insert(c);
                    }
                }
            }
        }
        if out.is_empty() {
            return Ok(None);
        }
        if let Some((p, id)) = &parent {
            if **p == out {
                return Ok(Some(*id));
            }
        }
        self.report_collisions(&dir, &out, parent.as_ref().map(|(t, _)| &**t));
        Ok(Some(self.store.put_tree(&out)?))
    }

    fn canonical_names(&self, dir: &VPath, mut listing: DirListing, parent: Option<&Tree>) -> DirListing {
        listing.stats.clear();
        let folding = self.folding;
        let tracked: HashMap<std::borrow::Cow<'_, str>, &str> = parent
            .map(|t| t.entries.iter().map(|e| (folding.key(&e.name), e.name.as_str())).collect())
            .unwrap_or_default();
        let listed: HashSet<String> = listing
            .entries
            .iter()
            .map(|e| e.name.clone())
            .chain(listing.special.iter().cloned())
            .collect();
        let mut used = HashSet::new();
        let mut canonical = |name: &str, verify: bool| -> String {
            if parent.is_some_and(|t| t.get(name).is_some()) {
                used.insert(name.to_string());
                return name.to_string();
            }
            let want = match tracked.get(&folding.key(name)) {
                Some(&p) if !listed.contains(p) => p.to_string(),
                _ => folding.record(name).into_owned(),
            };
            if want == name
                || listed.contains(&want)
                || used.contains(&want)
                || (verify && !matches!(self.fs.metadata(&dir.join(&want)), Ok(Some(_))))
            {
                used.insert(name.to_string());
                return name.to_string();
            }
            used.insert(want.clone());
            want
        };
        for e in &mut listing.entries {
            e.name = canonical(&e.name, true);
        }
        for n in &mut listing.special {
            *n = canonical(n, false);
        }
        listing.entries.sort_by(|a, b| a.name.cmp(&b.name));
        listing.special.sort();
        listing
    }

    fn report_collisions(&mut self, dir: &VPath, out: &Tree, parent: Option<&Tree>) {
        if out.entries.len() < 2 || out.entries.iter().all(|e| e.name.is_ascii() && !e.name.bytes().any(|b| b.is_ascii_uppercase())) {
            return;
        }
        let mut first: HashMap<std::borrow::Cow<'_, str>, &str> = HashMap::new();
        for e in &out.entries {
            if let Some(other) = first.insert(NameFolding::MACOS.key(&e.name), &e.name) {
                let old = |n: &str| parent.is_some_and(|t| t.get(n).is_some());
                if !(old(other) && old(&e.name)) {
                    self.report.name_collisions.push((dir.join(other), dir.join(&e.name)));
                }
            }
        }
    }

    fn carry_unreadable(&mut self, e: &TreeEntry, path: &VPath) -> Result<Option<TreeEntry>> {
        struct Frame {
            entry: TreeEntry,
            path: VPath,
            tree: Arc<Tree>,
            next: usize,
            kept: Tree,
        }
        let open = |b: &mut Self, e: &TreeEntry, path: &VPath, depth: usize| -> Result<std::result::Result<Frame, Option<TreeEntry>>> {
            match e.kind {
                _ if b.opts.materialised.is_some_and(|m| m.left_out(path)) => Ok(Err(Some(e.clone()))),
                EntryKind::File => {
                    let never_materialised = b.opts.materialised.is_some_and(|m| m.hidden(path));
                    let readable = b.store.entry_shown(e);
                    if readable && !never_materialised {
                        Ok(Err(None))
                    } else {
                        b.report.carried.push(path.clone());
                        Ok(Err(Some(e.clone())))
                    }
                }
                EntryKind::Conflict => {
                    let never_materialised = b.opts.materialised.is_some_and(|m| m.hidden(path));
                    let all_seen = match crate::conflict::inspect_entry(b.store, e, crate::conflict::Audience::Reader) {
                        Ok(m) => !m.unreadable_side,
                        Err(err) if err.is_unreadable() || err.is_not_found() || matches!(err, VeilError::Corrupt(..) | VeilError::Unsupported(_)) => false,
                        Err(err) => return Err(err),
                    };
                    if all_seen && !never_materialised {
                        Ok(Err(None))
                    } else {
                        b.report.carried.push(path.clone());
                        Ok(Err(Some(e.clone())))
                    }
                }
                EntryKind::Symlink => {
                    let never_materialised = b.opts.materialised.is_some_and(|m| m.hidden(path));
                    let readable = b.store.entry_shown(e);
                    if b.links && readable && !never_materialised {
                        Ok(Err(None))
                    } else {
                        b.report.carried.push(path.clone());
                        Ok(Err(Some(e.clone())))
                    }
                }
                EntryKind::Dir => match b.store.tree(&e.id) {
                    Ok(tree) if depth < MAX_TREE_DEPTH => Ok(Ok(Frame {
                        entry: e.clone(),
                        path: path.clone(),
                        tree,
                        next: 0,
                        kept: Tree::default(),
                    })),
                    _ => {
                        b.report.carried.push(path.clone());
                        Ok(Err(Some(e.clone())))
                    }
                },
            }
        };
        let mut stack = match open(self, e, path, 0)? {
            Err(r) => return Ok(r),
            Ok(f) => vec![f],
        };
        loop {
            let depth = stack.len();
            let f = stack.last_mut().expect("never empty here");
            let Some(c) = f.tree.entries.get(f.next).cloned() else {
                let fin = stack.pop().expect("checked");
                let r = if fin.kept.is_empty() {
                    None
                } else {
                    Some(TreeEntry::dir(&fin.entry.name, self.store.put_tree(&fin.kept)?))
                };
                match stack.last_mut() {
                    None => return Ok(r),
                    Some(p) => {
                        if let Some(k) = r {
                            p.kept.insert(k);
                        }
                    }
                }
                continue;
            };
            f.next += 1;
            let cpath = f.path.join(&c.name);
            match open(self, &c, &cpath, depth)? {
                Err(Some(k)) => stack.last_mut().expect("checked").kept.insert(k),
                Err(None) => {}
                Ok(child) => stack.push(child),
            }
        }
    }

    fn unreadable(&mut self, path: &VPath, e: VeilError, parent_file: Option<&TreeEntry>) -> Result<Option<TreeEntry>> {
        match e {
            e if e.is_not_found() => Ok(None),
            VeilError::Io { source, .. } => {
                self.report.unreadable.push((path.clone(), source.to_string()));
                Ok(parent_file.cloned())
            }
            e => Err(e),
        }
    }

    fn file_entry(&mut self, path: &VPath, name: &str, parent_entry: Option<&TreeEntry>, kind: EntryKind) -> Result<Option<TreeEntry>> {
        match parent_entry {
            Some(ce) if ce.kind == EntryKind::Conflict => self.conflict_entry(path, name, ce, kind),
            _ => self.plain_file_entry(path, name, parent_entry, kind),
        }
    }

    fn special_conflict_entry(&mut self, path: &VPath, name: &str, ce: &TreeEntry, conflict: &crate::object::Conflict, kind: EntryKind) -> Result<Option<TreeEntry>> {
        let shown = crate::conflict::shown_side(conflict).map(|(_, t)| t.entry(name));
        let class = match kind {
            EntryKind::Symlink => self.opts.policy.classify_link(path),
            _ => self.classify(path, false),
        };
        let local_only = matches!(class.tier, Tier::Ignored | Tier::Isolated);
        if local_only {
            if let Some((t, force)) = &class.held_back {
                self.report.policy_held_back.push(HeldBack {
                    path: path.clone(),
                    accepted: class.keyword(),
                    wanted: tier_keyword(t, *force),
                    dir: false,
                });
                return Ok(Some(ce.clone()));
            }
            if let Some(kept_term) = conflict
                .adds
                .iter()
                .flatten()
                .find(|t| self.keeps_sealing(path, &class, Some(&t.entry(name))))
            {
                let unchanged = shown
                    .as_ref()
                    .is_some_and(|se| se.kind == kind && self.holds_leaf(path, se).unwrap_or(false));
                if !unchanged {
                    self.report.policy_warnings.push(format!(
                        "{path}: kept as recorded ({}): the policy this working copy applies keeps the file local, so \
                         its edit is not recorded",
                        kept_term.visibility.label()
                    ));
                }
                return Ok(Some(ce.clone()));
            }
        }
        if let Some(se) = shown.as_ref().filter(|se| se.kind == kind && !local_only) {
            if self.holds_leaf(path, se)? {
                return Ok(Some(ce.clone()));
            }
        }
        let unreadable_side = match crate::conflict::inspect(self.store, conflict, crate::conflict::Audience::Reader) {
            Ok(v) => v.unreadable_side,
            Err(e) if e.is_unreadable() || e.is_not_found() || matches!(e, VeilError::Corrupt(..) | VeilError::Unsupported(_)) => true,
            Err(e) => return Err(e),
        };
        let never_materialised = self.opts.materialised.is_some_and(|m| m.hidden(path));
        if unreadable_side || never_materialised {
            if local_only {
                return self.carry_unreadable(ce, path);
            }
            return self.cannot_seal(
                path,
                name,
                Some(ce),
                "it is a conflict with a version you cannot read, so you cannot resolve it; the edit stays local, history keeps the conflict".into(),
            );
        }
        let pseudo = shown.filter(|se| se.kind == kind);
        let held = |r: &BuildReport| (r.cloak_failures.len(), r.quarantined.len(), r.unreadable.len(), r.unrepresentable.len());
        let before = held(&self.report);
        let resolved = self.plain_file_entry(path, name, pseudo.as_ref(), kind)?;
        if held(&self.report) != before && !local_only {
            return Ok(Some(ce.clone()));
        }
        if let (Some(r), Some(p)) = (&resolved, &pseudo) {
            if r == p && !self.holds_leaf(path, p)? {
                return Ok(Some(ce.clone()));
            }
        }
        if let Some(r) = &resolved {
            if self.store.is_partial() && !self.store.has_main(&r.id) {
                let raw = self.store.get_raw(&r.id)?;
                self.store.put_raw(&r.id, &raw)?;
            }
        }
        Ok(resolved)
    }

    fn holds_leaf(&mut self, path: &VPath, e: &TreeEntry) -> Result<bool> {
        let data = match e.kind {
            EntryKind::Symlink => self.fs.read_link(path),
            _ => self.fs.read(path),
        };
        let Ok(data) = data else { return Ok(false) };
        if e.kind == EntryKind::File && !self.fs.metadata(path)?.is_some_and(|m| m.executable == e.executable) {
            return Ok(false);
        }
        match self.store.matches_encoding(&e.id, &data) {
            Ok(true) => Ok(true),
            Ok(false) if e.kind == EntryKind::File && memchr::memchr(b'\r', &data).is_some() => match self.store.read_entry(e) {
                Ok(want) => Ok(self.disk_stands_for(path, &data, &want)),
                Err(err) if err.is_unreadable() || err.is_not_found() => Ok(false),
                Err(err) => Err(err),
            },
            Ok(false) => Ok(false),
            Err(err) if err.is_unreadable() || err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn conflict_entry(&mut self, path: &VPath, name: &str, ce: &TreeEntry, kind: EntryKind) -> Result<Option<TreeEntry>> {
        if self.unchanged(path, &ce.id) {
            return Ok(Some(ce.clone()));
        }
        let conflict = match self.store.conflict(&ce.id) {
            Ok(c) => c,
            Err(e) if e.is_unreadable() || e.is_not_found() || matches!(e, VeilError::Corrupt(..) | VeilError::Unsupported(_)) => {
                self.report.carried.push(path.clone());
                self.report.policy_warnings.push(format!("{path}: its conflict cannot be read ({e}); kept as recorded"));
                return Ok(Some(ce.clone()));
            }
            Err(e) => return Err(e),
        };
        if conflict.has_special_terms() {
            return self.special_conflict_entry(path, name, ce, &conflict, kind);
        }
        if kind != EntryKind::File {
            return self.special_conflict_entry(path, name, ce, &conflict, kind);
        }
        let meta = match self.fs.metadata(path) {
            Ok(m) => m,
            Err(e) => return self.unreadable(path, e, Some(ce)),
        };
        let class = self.classify(path, false);
        let local_only = matches!(class.tier, Tier::Ignored | Tier::Isolated);
        let rendered_as = |id: &ObjectId| Some((CONFLICT_COPY.to_string(), *id));
        if let (false, Some(meta)) = (local_only, meta.as_ref()) {
            if let Some(rec) = self.cache.as_ref().and_then(|c| c.trusted(path, meta)).cloned() {
                if rec.sealed == rendered_as(&ce.id) {
                    if let Some(run) = self.cache.as_mut() {
                        run.keep(path, rec);
                    }
                    return Ok(Some(ce.clone()));
                }
            }
        }
        let m = crate::conflict::materialize(self.store, &conflict, crate::conflict::Audience::Reader)?;
        let executable = meta.as_ref().is_some_and(|m| m.executable);
        let raw = match self.fs.read(path) {
            Ok(d) => d,
            Err(e) => return self.unreadable(path, e, Some(ce)),
        };
        self.report.hashed += 1;
        let data = if raw != m.content && self.disk_stands_for(path, &raw, &m.content) {
            m.content.clone()
        } else {
            match memchr::memchr(b'\r', &raw) {
                None => raw.clone(),
                Some(_) => {
                    let conv = self.attrs().for_path(path).conversion;
                    match to_odb(&raw, conv, || memchr::memchr(b'\r', &m.content).is_some()) {
                        ToOdb::Converted(v) => v,
                        _ => raw.clone(),
                    }
                }
            }
        };
        if !local_only && data == m.content && executable == m.executable {
            if let (Some(run), Some(meta), true) = (self.cache.as_mut(), meta.as_ref(), raw == data) {
                run.learn(path, meta, Object::blob_id(&data), false, rendered_as(&ce.id), None);
            }
            return Ok(Some(ce.clone()));
        }
        if let Some(rec) = self.opts.materialised {
            if !local_only {
                if let Some(fb) = rec.from_fallback(self.store, path)? {
                    let matches = Object::blob_id(&data) == fb
                        || (rec.wrote_crlf(path)
                            && memchr::memchr(b'\r', &raw).is_some()
                            && matches!(
                                to_odb(&raw, crate::attributes::Conversion::Text { crlf: false }, || false),
                                ToOdb::Converted(lf) if Object::blob_id(&lf) == fb
                            ));
                    if matches {
                        return Ok(Some(ce.clone()));
                    }
                }
            }
        }
        if local_only {
            if let Some((t, force)) = &class.held_back {
                self.report.policy_held_back.push(HeldBack {
                    path: path.clone(),
                    accepted: class.keyword(),
                    wanted: tier_keyword(t, *force),
                    dir: false,
                });
                return Ok(Some(ce.clone()));
            }
            if let Some(kept_term) = conflict
                .adds
                .iter()
                .flatten()
                .find(|t| self.keeps_sealing(path, &class, Some(&t.entry(name))))
            {
                if data != m.content || executable != m.executable {
                    self.report.policy_warnings.push(format!(
                        "{path}: kept as recorded ({}): the policy this working copy applies keeps the file local, so \
                         its edit is not recorded",
                        kept_term.visibility.label()
                    ));
                }
                return Ok(Some(ce.clone()));
            }
        }
        let never_materialised = self.opts.materialised.is_some_and(|m| m.hidden(path));
        if m.unreadable_side || never_materialised {
            if local_only {
                return self.carry_unreadable(ce, path);
            }
            return self.cannot_seal(
                path,
                name,
                Some(ce),
                "it is a conflict with a version you cannot read, so you cannot resolve it; the edit stays local, history keeps the conflict".into(),
            );
        }
        let pick = m
            .winner
            .or_else(|| conflict.adds.iter().position(|t| t.as_ref().is_some_and(|t| t.visibility.is_public())))
            .or_else(|| conflict.adds.iter().position(Option::is_some));
        let pseudo = pick.and_then(|i| conflict.adds[i].as_ref()).map(|t| TreeEntry {
            visibility: if m.winner.is_some() { m.visibility.clone() } else { t.visibility.clone() },
            executable: m.executable,
            ..t.entry(name)
        });
        let held = |r: &BuildReport| (r.cloak_failures.len(), r.quarantined.len(), r.unreadable.len());
        let before = held(&self.report);
        self.conflict_copy = (self.opts.injected.is_some() && m.visibility.is_public()).then(|| m.content.clone());
        let resolved = self.plain_file_entry(path, name, pseudo.as_ref(), EntryKind::File)?;
        if held(&self.report) != before {
            return Ok(match resolved {
                Some(_) => Some(ce.clone()),
                None if local_only => None,
                None => Some(ce.clone()),
            });
        }
        let Some(r) = resolved else { return Ok(None) };
        if let Some(p) = &pseudo {
            if r.id == p.id && !self.store.matches_encoding(&p.id, &data)? {
                return Ok(Some(ce.clone()));
            }
        }
        if r.kind == EntryKind::File && crate::conflict::has_markers(&data, &m.style) {
            if let Some((o, b, t)) = crate::conflict::parse_markers(&data, &m.style) {
                let exec_of = |t: &Option<crate::object::ConflictTerm>| match executable == m.executable {
                    true => t.as_ref().map_or(executable, |t| t.executable),
                    false => executable,
                };
                let term = |bytes: &[u8], exec: bool| -> Result<Option<crate::object::ConflictTerm>> {
                    let id = self.store.store_file(bytes, &r.visibility)?;
                    Ok(Some(crate::object::ConflictTerm {
                        kind: crate::object::TermKind::File,
                        id,
                        size: bytes.len() as u64,
                        executable: exec,
                        visibility: r.visibility.clone(),
                    }))
                };
                let merge = crate::conflict::Merge {
                    adds: vec![term(&o, exec_of(&conflict.adds[0]))?, term(&t, exec_of(&conflict.adds[1]))?],
                    removes: vec![term(&b, exec_of(&conflict.removes[0]))?],
                }
                .simplify();
                if merge.trivial().is_none() {
                    if let Some(c) = merge.into_conflict()? {
                        return Ok(Some(TreeEntry::conflict(name, self.store.put_conflict(&c)?)));
                    }
                }
            }
        }
        if self.store.is_partial() && !self.store.has_main(&r.id) {
            let raw = self.store.get_raw(&r.id)?;
            self.store.put_raw(&r.id, &raw)?;
        }
        Ok(Some(r))
    }

    fn plain_file_entry(&mut self, path: &VPath, name: &str, parent_entry: Option<&TreeEntry>, kind: EntryKind) -> Result<Option<TreeEntry>> {
        self.eol_now = None;
        let conflict_copy = self.conflict_copy.take();
        let parent_file = parent_entry.filter(|e| e.kind == kind);
        let (listed, listed_class) = match self.listed.take().filter(|l| l.path == *path) {
            Some(l) => (l.meta, l.class),
            None => (None, None),
        };
        let class = match listed_class.filter(|(k, _)| *k == kind) {
            Some((_, c)) => c,
            None => match kind {
                EntryKind::Symlink => self.opts.policy.classify_link(path),
                _ => self.classify(path, false),
            },
        };
        if class.blocked_exposure {
            self.report.blocked_exposures.push(path.clone());
        }
        if let Some((t, force)) = &class.held_back {
            self.report.policy_held_back.push(HeldBack {
                path: path.clone(),
                accepted: class.keyword(),
                wanted: tier_keyword(t, *force),
                dir: false,
            });
            if let (Tier::Isolated | Tier::Ignored, Some(pe)) = (&class.tier, parent_file) {
                return Ok(Some(pe.clone()));
            }
        }
        match &class.tier {
            Tier::Ignored | Tier::Isolated if self.keeps_sealing(path, &class, parent_file) => {
                let pe = parent_file.expect("keeps_sealing checks it");
                if !self.holds_leaf(path, pe)? {
                    self.report.policy_warnings.push(format!(
                        "{path}: kept as recorded ({}): the policy this working copy applies keeps the file local, so \
                         its edit is not recorded",
                        pe.visibility.label()
                    ));
                }
                return Ok(Some(pe.clone()));
            }
            Tier::Ignored => {
                if let Some(pe) = parent_file {
                    if let Some(c) = self.carry_unreadable(pe, path)? {
                        return Ok(Some(c));
                    }
                }
                self.report.ignored += 1;
                self.report.ignored_paths.push((path.clone(), false));
                return Ok(None);
            }
            Tier::Isolated => {
                if let Some(pe) = parent_file {
                    if let Some(c) = self.carry_unreadable(pe, path)? {
                        return Ok(Some(c));
                    }
                }
                self.report.isolated.push(path.clone());
                return Ok(None);
            }
            Tier::Public | Tier::Cloaked(_) => {}
        }
        let mut desired = self.audience(path, &class, parent_file);
        let move_candidate = desired.is_public()
            && class.tier == Tier::Public
            && (class.rule.is_none() || class.access_rule)
            && !class.allow_secrets
            && self.absent_in_move_base(path, parent_file)?
            && self.has_deleted_secrets()?;

        if !move_candidate {
            if let Some(pe) = parent_file {
                if !self.renormalizing(path) && self.unchanged(path, &pe.id) {
                    return Ok(Some(pe.clone()));
                }
            }
        }

        let meta = match listed {
            Some(m) => Some(m),
            None => match self.fs.metadata(path) {
                Ok(m) => m,
                Err(e) => return self.unreadable(path, e, parent_file),
            },
        };
        let want = match kind {
            EntryKind::Symlink => NodeKind::Symlink,
            _ => NodeKind::File,
        };
        if meta.as_ref().is_some_and(|m| m.kind != want) {
            return Ok(parent_file.cloned());
        }
        let executable = kind == EntryKind::File && meta.as_ref().is_some_and(|m| m.executable);
        let cacheable = self.opts.injected.is_none() && kind == EntryKind::File && !move_candidate;
        let meta = meta.filter(|_| kind == EntryKind::File);
        if let (Some(m), true) = (&meta, cacheable) {
            if let Some(e) = self.cached_entry(path, name, m, &desired, class.allow_secrets, parent_file)? {
                return Ok(Some(e));
            }
        }

        let data = match kind {
            EntryKind::Symlink => match self.fs.read_link(path) {
                Ok(d) => d,
                Err(VeilError::InvalidPath(why) | VeilError::Unsupported(why)) => {
                    self.report.unreadable.push((path.clone(), why));
                    return Ok(parent_file.cloned());
                }
                Err(e) => return self.unreadable(path, e, parent_file),
            },
            _ => match self.fs.read(path) {
                Ok(d) => d,
                Err(e) => return self.unreadable(path, e, parent_file),
            },
        };
        if kind == EntryKind::Symlink {
            match crate::vfs::check_link_target(&data) {
                Err(e) => {
                    self.report.unrepresentable.push(format!("{path} ({e})"));
                    return Ok(parent_file.cloned());
                }
                Ok(target) => {
                    if parent_file.is_none_or(|pe| !self.store.matches_encoding(&pe.id, &data).unwrap_or(false)) {
                        self.note_link(path, target);
                    }
                }
            }
        }
        self.report.hashed += 1;
        let data = match kind {
            EntryKind::File => self.line_endings(path, parent_file, data)?,
            _ => data,
        };
        let content = Object::blob_id(&data);

        let corrected;
        let mut parent_file = parent_file;
        if let Some(pe) = parent_file.filter(|pe| !(pe.visibility.is_public() && pe.id == content)) {
            match verify_sealing(self.store, pe)? {
                Sealing::Verified => {}
                Sealing::Relabelled(actual) => {
                    let note = relabel_note(&pe.visibility, &actual);
                    self.report.policy_warnings.push(format!("{path}: {note}"));
                    self.report.relabelled.push((path.clone(), note));
                    corrected = TreeEntry {
                        visibility: actual,
                        ..pe.clone()
                    };
                    parent_file = Some(&corrected);
                    desired = self.audience(path, &class, parent_file);
                }
                Sealing::Unverifiable if !pe.visibility.is_public() => {
                    let trusted = self.audience(path, &class, None);
                    if desired != trusted {
                        let why = format!(
                            "its recorded version is labelled {} and its content is not in this repository to verify that; the edit stays local, history keeps the recorded version",
                            pe.visibility.label()
                        );
                        return self.cannot_seal(path, name, Some(pe), why);
                    }
                }
                Sealing::Unverifiable => {}
            }
        }

        if let Some(inj) = self.opts.injected {
            let unchanged = match parent_file {
                Some(pe) => pe.executable == executable && self.store.matches_encoding(&pe.id, &data)?,
                None => false,
            };
            if !unchanged {
                let own_sealed = (!desired.is_public() && parent_file.is_some_and(|pe| pe.visibility == desired)).then_some(path.as_str());
                if let Some(f) = inj.find_for(own_sealed, &data) {
                    let prior = match (conflict_copy, parent_file) {
                        (Some(copy), _) => Some(copy),
                        (None, Some(pe)) if pe.visibility.is_public() => self.store.read_entry(pe).ok(),
                        _ => None,
                    };
                    let f = match prior {
                        Some(prior) => inj.find_new(own_sealed, &data, &prior),
                        None => Some(f),
                    };
                    if let Some(f) = f {
                        return self.quarantine(path, vec![f], parent_file);
                    }
                }
            }
        }

        let mut scanned_clean = false;
        if desired.is_public() {
            if let Some(pe) = parent_file {
                if !self.policy_changed
                    && !self.rescan
                    && pe.id == content
                    && pe.visibility.is_public()
                    && pe.executable == executable
                    && !(move_candidate && self.moved_secret_for(kind, &content)?.is_some())
                {
                    self.learn(path, meta.as_ref(), content, scanned_clean, None);
                    return Ok(Some(pe.clone())); // unchanged; scanned before
                }
            }
            if !class.allow_secrets {
                let findings = secrets::scan(&data);
                if !findings.is_empty() {
                    return self.quarantine(path, findings, parent_file);
                }
                scanned_clean = true;
            }
            if move_candidate {
                if let Some(vis) = self.moved_secret_for(kind, &content)? {
                    self.report.policy_warnings.push(format!(
                        "{path}: its content was moved from a path sealed as {}; it stays sealed there (protection follows a secret across a rename)",
                        vis.label()
                    ));
                    desired = vis;
                    scanned_clean = false;
                }
            }
        }

        if let Some(pe) = parent_file {
            if !desired.is_public()
                && pe.visibility == desired
                && pe.executable == executable
                && self.store.matches_encoding(&pe.id, &data)?
            {
                if let Visibility::Cloaked { scope } = &desired {
                    self.learn(path, meta.as_ref(), content, false, Some((scope.clone(), pe.id)));
                }
                return Ok(Some(TreeEntry {
                    name: name.to_string(),
                    ..pe.clone()
                }));
            }
        }

        if let (Tier::Cloaked(named), Visibility::Cloaked { scope }) = (&class.tier, &desired) {
            if named != scope {
                let why = match &class.held_back {
                    Some(_) => format!(
                        "its recorded version is sealed for '{scope}', and so would be the edit, but your accepted policy seals it for '{named}'; the edit stays local, history keeps the recorded version (if '{scope}' is meant, `vl policy accept`)"
                    ),
                    None => format!(
                        "the policy seals it for '{named}' but its recorded version is sealed for '{scope}' (a remote may have replaced it); the edit stays local, history keeps the recorded version (`vl cloak --scope {named} {path}` seals it for '{named}')"
                    ),
                };
                return self.cannot_seal(path, name, parent_file, why);
            }
        }

        let unsealable = match &desired {
            Visibility::Public => None,
            Visibility::Cloaked { scope } => crate::keychain::validate_scope_name(scope)
                .is_err()
                .then(|| format!("'{scope}' is not a scope")),
        };
        if let Some(why) = unsealable {
            return self.cannot_seal(path, name, parent_file, format!("{why}; the edit stays local"));
        }
        if let Some(pe) = parent_file {
            if desired.is_public() && pe.visibility.is_public() && pe.executable == executable && pe.id == content && self.store.has(&content) {
                self.learn(path, meta.as_ref(), content, scanned_clean, None);
                return Ok(Some(TreeEntry { name: name.to_string(), ..pe.clone() }));
            }
        }
        let id = match self.store.store_file(&data, &desired) {
            Ok(id) => id,
            Err(VeilError::Redacted { scope }) => {
                let why = match parent_file {
                    Some(_) => format!("no key for scope '{scope}'; the edit stays local, history keeps the recorded version"),
                    None => format!("no key for scope '{scope}'"),
                };
                return self.cannot_seal(path, name, parent_file, why);
            }
            Err(e) => return Err(e),
        };
        let sealed = match &desired {
            Visibility::Cloaked { scope } => Some((scope.clone(), id)),
            _ => None,
        };
        self.learn(path, meta.as_ref(), content, scanned_clean, sealed);
        Ok(Some(TreeEntry {
            name: name.to_string(),
            kind,
            id,
            size: data.len() as u64,
            executable,
            visibility: desired,
        }))
    }

    fn note_link(&mut self, path: &VPath, target: &str) {
        if crate::vfs::link_escapes(path, target) {
            self.report.link_warnings.push((
                path.clone(),
                format!("points outside the repository ({target}); Veil never follows it, but other tools will"),
            ));
            return;
        }
        let Some(parts) = crate::vfs::link_resolves_to(path, target) else { return };
        let Ok(to) = VPath::new(&parts.join("/")) else { return };
        if to.is_root() {
            return;
        }
        if self.classify(&to, false).tier == Tier::Isolated {
            self.report.link_warnings.push((
                path.clone(),
                format!("points to {to}, which the policy isolates: its name is recorded in history, its content never is"),
            ));
        }
    }

    fn cannot_seal(&mut self, path: &VPath, name: &str, parent_file: Option<&TreeEntry>, why: String) -> Result<Option<TreeEntry>> {
        self.report.cloak_failures.push((path.clone(), why));
        Ok(parent_file.map(|pe| TreeEntry {
            name: name.to_string(),
            ..pe.clone()
        }))
    }

    fn keeps_sealing(&self, path: &VPath, class: &Classification, parent_file: Option<&TreeEntry>) -> bool {
        !crate::secret_share::personal_key(path.as_str())
            && parent_file.is_some_and(|pe| matches!(pe.visibility, Visibility::Cloaked { .. }))
            && !self
                .parent_policy
                .as_ref()
                .is_some_and(|old| class.reclassifies_from(&old.classify_with_folding(path, false, self.folding)))
    }

    fn audience(&self, path: &VPath, class: &Classification, parent_file: Option<&TreeEntry>) -> Visibility {
        let mut desired = match &class.tier {
            Tier::Cloaked(s) => Visibility::Cloaked { scope: s.clone() },
            _ => Visibility::Public,
        };
        if let Some(pe) = parent_file.filter(|pe| matches!(pe.visibility, Visibility::Cloaked { .. })) {
            if desired != pe.visibility {
                let reclassified = self
                    .parent_policy
                    .as_ref()
                    .is_some_and(|old| class.reclassifies_from(&old.classify_with_folding(path, false, self.folding)));
                if !reclassified || class.held_back.is_some() || !self.store.entry_shown(pe) {
                    desired = pe.visibility.clone();
                }
            }
        }
        desired
    }

    fn quarantine(&mut self, path: &VPath, findings: Vec<Finding>, parent_file: Option<&TreeEntry>) -> Result<Option<TreeEntry>> {
        self.report.quarantined.push((path.clone(), findings));
        if let Some(pe) = parent_file {
            if self.previous_is_safe(pe)? {
                self.report.quarantine_kept.push(path.clone());
                return Ok(Some(pe.clone()));
            }
        }
        Ok(None)
    }

    fn learn(
        &mut self,
        path: &VPath,
        meta: Option<&Metadata>,
        content: ObjectId,
        scanned_clean: bool,
        sealed: Option<(String, ObjectId)>,
    ) {
        let (content, eol) = match self.eol_now.take() {
            Some((disk, fact)) => (disk, Some(fact)),
            None => (content, None),
        };
        if let (Some(run), Some(m)) = (self.cache.as_mut(), meta) {
            run.learn(path, m, content, scanned_clean, sealed, eol);
        }
    }

    fn attrs(&mut self) -> &Attrs<'a> {
        let (store, fs) = (self.store, self.fs);
        self.attrs.get_or_insert_with(|| Attrs::for_backend(store, fs))
    }

    fn renormalizing(&self, path: &VPath) -> bool {
        matches!(self.opts.line_endings, LineEndings::Renormalize(f) if f(path))
    }

    fn line_endings(&mut self, path: &VPath, parent_file: Option<&TreeEntry>, raw: Vec<u8>) -> Result<Vec<u8>> {
        self.eol_now = None;
        if memchr::memchr(b'\r', &raw).is_none() {
            return Ok(raw);
        }
        let renorm = self.renormalizing(path);
        let conv = self.attrs().for_path(path).conversion;
        let code = self.attrs().fingerprint(path);
        let disk = Object::blob_id(&raw);
        let renormalised = |raw: &[u8]| match to_odb(raw, conv, || false) {
            ToOdb::Converted(v) => v,
            _ => raw.to_vec(),
        };
        if !renorm {
            if let Some(pe) = parent_file {
                let unchanged = matches_quietly(self.store, &pe.id, &raw);
                if unchanged {
                    let renormalize = renormalised(&raw) != raw;
                    if renormalize {
                        self.report.renormalizable.push(path.clone());
                    }
                    self.eol_now = Some((
                        disk,
                        EolFact {
                            attributes: code,
                            renormalize,
                            recorded: None,
                        },
                    ));
                    return Ok(raw);
                }
                if self.opts.materialised.is_some_and(|m| m.wrote_crlf(path)) {
                    for v in self.shown_versions(pe) {
                        if lf_to_crlf(&v) == raw {
                            let renormalize = renormalised(&raw) != v;
                            if renormalize {
                                self.report.renormalizable.push(path.clone());
                            }
                            self.eol_now = Some((
                                disk,
                                EolFact {
                                    attributes: code,
                                    renormalize,
                                    recorded: Some(Object::blob_id(&v)),
                                },
                            ));
                            return Ok(v);
                        }
                    }
                }
            }
        }
        let store = self.store;
        let recorded_has_cr = || {
            !renorm
                && parent_file
                    .and_then(|pe| store.read_entry(pe).ok())
                    .is_some_and(|b| memchr::memchr(b'\r', &b).is_some())
        };
        let (data, recorded) = match to_odb(&raw, conv, recorded_has_cr) {
            ToOdb::Unchanged => (raw, None),
            ToOdb::Converted(v) => {
                let id = Object::blob_id(&v);
                (v, Some(id))
            }
            ToOdb::Lossy(why) => {
                self.report.line_endings.push((
                    path.clone(),
                    format!("{why}; recorded unchanged (`.veilattributes` asks for LF line endings, and converting would change more than the line endings)"),
                ));
                (raw, None)
            }
        };
        self.eol_now = Some((
            disk,
            EolFact {
                attributes: code,
                renormalize: false,
                recorded,
            },
        ));
        Ok(data)
    }

    fn shown_versions(&self, e: &TreeEntry) -> Vec<Vec<u8>> {
        self.store.read_blob(&e.id).into_iter().collect()
    }

    fn disk_stands_for(&mut self, path: &VPath, raw: &[u8], want: &[u8]) -> bool {
        if raw == want {
            return true;
        }
        if memchr::memchr(b'\r', raw).is_none() {
            return false;
        }
        if self.opts.materialised.is_some_and(|m| m.wrote_crlf(path)) && lf_to_crlf(want) == raw {
            return true;
        }
        let conv = self.attrs().for_path(path).conversion;
        matches!(to_odb(raw, conv, || memchr::memchr(b'\r', want).is_some()), ToOdb::Converted(v) if v == want)
    }

    #[allow(clippy::too_many_arguments)]
    fn cached_entry(
        &mut self,
        path: &VPath,
        name: &str,
        meta: &Metadata,
        desired: &Visibility,
        allow_secrets: bool,
        parent_file: Option<&TreeEntry>,
    ) -> Result<Option<TreeEntry>> {
        let Some((key, rec)) = self.cache.as_mut().and_then(|c| c.take_trusted(path, meta)) else {
            return Ok(None);
        };
        let entry = self.entry_from_record(path, name, meta, desired, allow_secrets, parent_file, &rec);
        if let Some(run) = self.cache.as_mut() {
            match entry {
                Ok(Some(_)) => run.keep_taken(key, rec),
                _ => run.give_back(key, rec),
            }
        }
        entry
    }

    #[allow(clippy::too_many_arguments)]
    fn entry_from_record(
        &mut self,
        path: &VPath,
        name: &str,
        meta: &Metadata,
        desired: &Visibility,
        allow_secrets: bool,
        parent_file: Option<&TreeEntry>,
        rec: &crate::statcache::Record,
    ) -> Result<Option<TreeEntry>> {
        if let Some(f) = &rec.eol {
            if self.renormalizing(path) || f.attributes != self.attrs().fingerprint(path) {
                return Ok(None);
            }
        }
        let same_as_parent =
            |id: &ObjectId| parent_file.filter(|pe| pe.id == *id && pe.visibility == *desired && pe.executable == meta.executable);
        let entry = match desired {
            Visibility::Public => {
                let id = rec.eol.as_ref().and_then(|f| f.recorded).unwrap_or(rec.content);
                match same_as_parent(&id) {
                    Some(pe) if !self.policy_changed && !self.rescan => Some(pe.clone()),
                    _ if parent_file.is_none() && !self.rescan && (allow_secrets || rec.scanned_clean) && self.store.has_main(&id) => {
                        Some(self.fresh_entry(name, id, meta, desired))
                    }
                    _ => None,
                }
            }
            Visibility::Cloaked { scope } => match &rec.sealed {
                Some((s, id)) if s == scope && self.store.keys.has(scope) => same_as_parent(id).cloned(),
                _ => None,
            },
        };
        let entry = match (&rec.eol, entry) {
            (Some(_), Some(e)) if !parent_file.is_some_and(|pe| *pe == e) => None,
            (_, e) => e,
        };
        if entry.is_some() {
            if rec.eol.as_ref().is_some_and(|f| f.renormalize) {
                self.report.renormalizable.push(path.clone());
            }
            self.report.cache_hits += 1;
        }
        Ok(entry)
    }

    fn fresh_entry(&self, name: &str, id: ObjectId, meta: &Metadata, visibility: &Visibility) -> TreeEntry {
        TreeEntry {
            name: name.to_string(),
            kind: EntryKind::File,
            id,
            size: meta.len,
            executable: meta.executable,
            visibility: visibility.clone(),
        }
    }

    fn previous_is_safe(&self, pe: &TreeEntry) -> Result<bool> {
        if !pe.visibility.is_public() {
            return Ok(true);
        }
        if pe.kind == EntryKind::Conflict {
            let c = match self.store.conflict(&pe.id) {
                Ok(c) => c,
                Err(e) if e.is_unreadable() || e.is_not_found() => return Ok(false),
                Err(e) => return Err(e),
            };
            for term in c.adds.iter().chain(&c.removes).flatten() {
                if !term.visibility.is_public() {
                    continue;
                }
                match self.store.read_entry(&term.entry(&pe.name)) {
                    Ok(old) => {
                        if !secrets::scan(&old).is_empty() {
                            return Ok(false);
                        }
                    }
                    Err(e) if e.is_unreadable() || e.is_not_found() => return Ok(false),
                    Err(e) => return Err(e),
                }
            }
            return Ok(true);
        }
        match self.store.read_entry(pe) {
            Ok(old) => Ok(secrets::scan(&old).is_empty()),
            Err(e) if e.is_unreadable() => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn matches_quietly(store: &ObjectStore, id: &ObjectId, raw: &[u8]) -> bool {
    store.matches_encoding(id, raw).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bug_2650_long_needles_bypass_regex_without_missing_or_reordering_matches() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut huge = String::with_capacity(1 << 20);
        while huge.len() < 1 << 20 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            huge.push_str(&format!("{x:016x}"));
        }
        let long_tok: String = (0..128).map(|i| format!("{:016x}", x.wrapping_add(i))).collect(); // 2048 chars (> MAX_REGEX_NEEDLE)
        let dup_lines = format!("API_KEY=sk-live-shortSecretValue99\n{}", "tok_repeated_secret_line_1234567890\n".repeat(4000));
        let inj = InjectedSecrets::from_files([
            ("internal/.env.plan", huge.as_bytes()),
            ("internal/.env.long", long_tok.as_bytes()),
            ("internal/.env.short", dup_lines.as_bytes()),
        ]);
        assert!(inj.matcher.is_some(), "short needles must compile into the bounded regex");
        assert!(!inj.long_needles.is_empty(), "needles > 1 KiB must be routed to memmem");

        assert!(inj.find(b"edited\n").is_none());

        assert_eq!(inj.find(huge.as_bytes()).unwrap().excerpt, "content of internal/.env.plan injected into the sandbox");
        assert_eq!(
            inj.find(format!("a\n{long_tok}\nb").as_bytes()).unwrap().excerpt,
            "content of internal/.env.long injected into the sandbox"
        );
        assert_eq!(
            inj.find(b"x\nsk-live-shortSecretValue99\n").unwrap().excerpt,
            "content of internal/.env.short injected into the sandbox"
        );

        let long_first = format!("hdr\n{long_tok}\nlater sk-live-shortSecretValue99\n");
        let f1 = inj.find(long_first.as_bytes()).unwrap();
        assert_eq!((f1.line, f1.excerpt.as_str()), (2, "content of internal/.env.long injected into the sandbox"));

        let short_first = format!("sk-live-shortSecretValue99\n{long_tok}\n");
        let f2 = inj.find(short_first.as_bytes()).unwrap();
        assert_eq!((f2.line, f2.excerpt.as_str()), (1, "content of internal/.env.short injected into the sandbox"));

        let prefix = &long_tok[..40];
        let inj_tie = InjectedSecrets::from_files([
            ("a.env", long_tok.as_bytes()),
            ("b.env", format!("K={prefix}\n").as_bytes()),
        ]);
        assert_eq!(inj_tie.find(long_tok.as_bytes()).unwrap().excerpt, "content of a.env injected into the sandbox");

        assert!(inj.find_for(Some("internal/.env.plan"), huge.as_bytes()).is_none());
        assert!(inj.find_for(Some("internal/.env.short"), long_tok.as_bytes()).is_some());
        assert!(inj.find_new(None, format!("{long_tok}\nextra\n").as_bytes(), long_tok.as_bytes()).is_none());
        assert!(
            inj.find_new(
                None,
                format!("{long_tok}\nsk-live-shortSecretValue99\n").as_bytes(),
                long_tok.as_bytes()
            )
            .is_some()
        );
    }

    #[test]
    fn bug_2650_guard_limits_fail_closed_instead_of_dropping_values() {
        let exact = vec![b'a'; MAX_GUARD_BYTES];
        assert!(InjectedSecrets::try_from_files([("ok.env", exact.as_slice())]).is_ok());

        let over = vec![b'a'; MAX_GUARD_BYTES + 1];
        let err = InjectedSecrets::try_from_files([("internal/.env.plan", over.as_slice())]).unwrap_err().to_string();
        assert!(err.contains("16 MiB limit") && err.contains("internal/.env.plan"), "{err}");

        let half = vec![b'b'; (MAX_GUARD_BYTES / 2) + 1];
        let err2 = InjectedSecrets::try_from_files([("a.env", half.as_slice()), ("b.env", half.as_slice())]).unwrap_err().to_string();
        assert!(err2.contains("16 MiB limit") && err2.contains("b.env"), "{err2}");

        let mut blobs = Vec::new();
        for seed in 1u64..=5 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut b = vec![0xffu8]; // invalid UTF-8 -> binary path
            b.extend((0..128 << 10).map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            }));
            blobs.push((format!("key-{seed}.p12"), b));
        }
        let err_win = InjectedSecrets::try_from_files(blobs.iter().map(|(p, b)| (p.as_str(), b.as_slice())))
            .unwrap_err()
            .to_string();
        assert!(err_win.contains("window limit") && err_win.contains("key-"), "{err_win}");
    }
}
