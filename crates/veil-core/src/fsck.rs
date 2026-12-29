//! Repository integrity checker (`vl fsck`).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fmt,
    sync::Arc,
};

use crate::{
    error::Result,
    id::{ChangeId, ObjectId},
    identity::{parse_public_key, Identity},
    keychain::{EmbargoRecord, KeyRing, Keychain},
    lock::{RepoLock, STEAL_PATH},
    now_millis,
    object::{EntryKind, Object, TreeEntry, Visibility},
    oplog::Operation,
    repo::{Repo, RepoConfig},
    store::ObjectStore,
    tree::MAX_TREE_DEPTH,
    vfs::{NodeKind, StorageBackend},
    vpath::VPath,
};

/// How bad a finding is. Only [`Severity::Corrupt`] makes a check fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Data is damaged or missing where it must exist.
    Corrupt,
    /// Suspicious but not necessarily damage; the repository still works.
    Warning,
    /// Content this repository was never meant to receive.
    Redacted,
    /// Harmless leftovers of interrupted commands.
    Note,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Corrupt => "corrupt",
            Severity::Warning => "warning",
            Severity::Redacted => "redacted (expected)",
            Severity::Note => "note",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.severity.label(), self.message)
    }
}

#[derive(Clone, Debug, Default)]
pub struct FsckReport {
    /// Distinct objects whose hash and encoding were verified.
    pub objects_checked: usize,
    pub objects_unreachable: usize,
    pub snapshots: usize,
    pub trees: usize,
    pub files: usize,
    pub operations: usize,
    pub keyrings: usize,
    pub embargoes: usize,
    /// Sealed objects present but not openable by this identity (normal for non-members; not a finding).
    pub sealed_unreadable: usize,
    pub findings: Vec<Finding>,
}

impl FsckReport {
    /// True when nothing is corrupt.
    pub fn is_ok(&self) -> bool {
        self.count(Severity::Corrupt) == 0
    }

    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }

    pub fn of(&self, s: Severity) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(move |f| f.severity == s)
    }
}

const RECOVERY_MARGIN_MS: i64 = 60 * 60 * 1000;

const STAMP_MARGIN_MS: i64 = 5 * 60 * 1000;

/// Which loose objects a crashed lock holder may have written unsynced: those modified since it took the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryWindow {
    /// When the holder took the lock, on the backend's stat clock (see [`StorageBackend::stat_clock`]; the lock file's own stamp).
    Stamp(i64),
    /// When the holder took the lock, by its wall clock (ms since the epoch). Used on backends with wall-clock stamps, with a generous margin.
    Wall(i64),
    /// Unknown: every loose object.
    All,
}

impl RecoveryWindow {
    /// A window covering both `self` and `other`: what the next holder must recover when a holder that was recovering `other` died or failed after writing within `self`. Stamps and wall-clock times are not comparable without the backend, so mixing them checks every loose object.
    pub fn union(self, other: RecoveryWindow) -> RecoveryWindow {
        use RecoveryWindow::*;
        match (self, other) {
            (Stamp(a), Stamp(b)) => Stamp(a.min(b)),
            (Wall(a), Wall(b)) => Wall(a.min(b)),
            _ => All,
        }
    }

    fn cutoff(self, backend: &dyn StorageBackend) -> Option<i64> {
        let clock = backend.stat_clock()?;
        match self {
            RecoveryWindow::Stamp(s) if clock.exact => Some(s),
            RecoveryWindow::Stamp(s) => Some(s.saturating_sub(STAMP_MARGIN_MS.saturating_mul(1_000_000))),
            RecoveryWindow::Wall(ms) if !clock.exact => {
                Some(ms.saturating_sub(RECOVERY_MARGIN_MS).saturating_mul(1_000_000))
            }
            RecoveryWindow::Wall(_) | RecoveryWindow::All => None,
        }
    }
}

/// Clean up after a lock holder that died, run by the new holder under the lock before anything else touches the repository.
pub fn recover_interrupted_writes(backend: &dyn StorageBackend, window: RecoveryWindow) -> Result<usize> {
    let root = vpath(".veil/objects");
    if !backend.exists(&root)? {
        return Ok(0);
    }
    let cutoff = window.cutoff(backend);
    let before = |m: &crate::vfs::Metadata, cut: i64| {
        let old = |t: Option<i64>| t.is_some_and(|t| t < cut);
        old(m.mtime) && (m.ctime.is_none() || old(m.ctime))
    };
    let mut removed = 0;
    for d in backend.list_dir(&root)? {
        if !is_fanout(&d) {
            continue;
        }
        let dir = root.join(&d.name);
        if let Some(cut) = cutoff {
            if backend.metadata(&dir)?.is_some_and(|m| before(&m, cut)) {
                continue;
            }
        }
        for f in backend.list_dir(&dir)? {
            let Some(id) = loose_id(&d.name, &f) else { continue };
            let path = dir.join(&f.name);
            if let Some(cut) = cutoff {
                let Some(m) = backend.metadata(&path)? else { continue };
                if before(&m, cut) {
                    continue;
                }
            }
            let Some(raw) = backend.read_opt(&path)? else { continue };
            if ObjectId::hash(&raw) == id {
                backend.write_unsynced(&path, &raw)?;
            } else {
                backend.remove_file(&path)?;
                removed += 1;
            }
        }
    }
    backend.sync_barrier()?;
    Ok(removed)
}

fn is_fanout(d: &crate::vfs::DirEntry) -> bool {
    d.kind == NodeKind::Dir && d.name.len() == 2 && d.name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn loose_id(fanout: &str, f: &crate::vfs::DirEntry) -> Option<ObjectId> {
    if f.kind != NodeKind::File || is_temp(&f.name) {
        return None;
    }
    let hex = format!("{fanout}{}", f.name);
    ObjectId::from_hex(&hex).ok().filter(|id| id.hex() == hex)
}

pub fn fsck_repo(repo: &Repo) -> Result<FsckReport> {
    fsck(repo.backend().clone(), repo.identity().cloned())
}

/// Check the repository stored on `backend`. `identity` is used to open sealed objects; without it, sealed content is only checked structurally.
pub fn fsck(backend: Arc<dyn StorageBackend>, identity: Option<Identity>) -> Result<FsckReport> {
    let mut report = FsckReport::default();
    let config = backend.read(&vpath(".veil/repo.json"))?;
    let (repo_id, format, partial) = match serde_json::from_slice::<RepoConfig>(&config) {
        Ok(c) => {
            if let Err(e) = c.check_known() {
                report.findings.push(Finding { severity: Severity::Corrupt, message: e.to_string() });
            }
            if let Err(e) = c.check_partial() {
                report.findings.push(Finding { severity: Severity::Corrupt, message: e.to_string() });
            }
            (c.repo_id, c.format, c.partial)
        }
        Err(e) => {
            report.findings.push(Finding {
                severity: Severity::Corrupt,
                message: format!(".veil/repo.json cannot be parsed: {e}"),
            });
            (String::new(), crate::repo::REPO_FORMAT, None)
        }
    };
    if let Err(e) = crate::repo::check_format_upgradable(format) {
        report.findings.push(Finding {
            severity: Severity::Corrupt,
            message: e.to_string(),
        });
    }
    let keys = Arc::new(Keychain::new(backend.clone(), identity, repo_id));
    let store = ObjectStore::new(backend.clone(), vpath(".veil/objects"), keys.clone());
    store.set_format(format);
    if let Some(p) = &partial {
        store.set_partial(vpath(crate::promisor::CACHE_DIR), p.cache_limit);
        store.never_fetch();
    }
    store.set_freshening(false);
    let mut c = Checker {
        backend,
        store,
        keys,
        report,
        verified: HashSet::new(),
        seen_snapshots: HashMap::new(),
        seen_trees: HashSet::new(),
        seen_blobs: HashMap::new(),
        missing: BTreeMap::new(),
        embargoes: BTreeMap::new(),
        unknown_embargoes: BTreeSet::new(),
        missing_predecessors: 0,
        temp_files: 0,
        torn: 0,
        server_tips: Vec::new(),
        server: None,
        walking: None,
        remote: partial.as_ref().map_or(String::new(), |p| p.remote.clone()),
    };
    c.check_meta()?;
    let roots = c.check_ops()?;
    c.walk_snapshots(roots);
    c.scan_loose_objects()?;
    c.scan_packed_objects()?;
    c.finish()?;
    let mut report = c.report;
    report.findings.sort_by_key(|f| f.severity);
    Ok(report)
}

fn vpath(s: &str) -> VPath {
    VPath::new(s).expect("static path")
}

fn is_temp(name: &str) -> bool {
    name.starts_with('.') && name.contains(".vltmp")
}

#[allow(clippy::large_enum_variant)]
enum Load {
    Obj(Object),
    Missing,
    Bad,
}

enum Location<'a> {
    Object,
    Path(&'a str),
    ConflictTerm,
}

#[derive(Clone, Copy)]
enum SnapshotRef {
    Root,
    Parent { withheld: bool },
    Attempt(ChangeId),
}

enum BlobCheck {
    Missing,
    Bad,
    Checked { scope: Option<String>, link: Option<LinkProblem> },
}

struct Checker {
    backend: Arc<dyn StorageBackend>,
    store: ObjectStore,
    keys: Arc<Keychain>,
    report: FsckReport,
    /// Objects whose hash and encoding were checked (good or bad).
    verified: HashSet<ObjectId>,
    seen_snapshots: HashMap<ObjectId, Option<(ChangeId, bool)>>,
    seen_trees: HashSet<ObjectId>,
    seen_blobs: HashMap<ObjectId, BlobCheck>,
    /// Missing objects with the most severe classification seen so far.
    missing: BTreeMap<ObjectId, (Severity, String)>,
    /// Embargo id → released.
    embargoes: BTreeMap<String, bool>,
    unknown_embargoes: BTreeSet<String>,
    missing_predecessors: usize,
    temp_files: usize,
    /// Unreachable objects that fail their hash while a lock is left over.
    torn: usize,
    /// A thin clone: the remotes' tips every operation recorded, the history they reach (computed once), and the snapshot whose tree is being checked.
    server_tips: Vec<ObjectId>,
    server: Option<HashSet<ObjectId>>,
    walking: Option<ObjectId>,
    /// A thin clone's own remote (`partial.remote`).
    remote: String,
}

impl Checker {
    fn push(&mut self, severity: Severity, message: impl Into<String>) {
        self.report.findings.push(Finding {
            severity,
            message: message.into(),
        });
    }

    fn list(&self, dir: &str) -> Result<Vec<crate::vfs::DirEntry>> {
        let d = vpath(dir);
        if !self.backend.exists(&d)? {
            return Ok(vec![]);
        }
        self.backend.list_dir(&d)
    }

    fn first_visit(&mut self, id: &ObjectId) -> bool {
        let first = self.verified.insert(*id);
        self.report.objects_checked += usize::from(first);
        first
    }

    fn load(&mut self, id: &ObjectId) -> Load {
        let raw = match self.store.get_raw(id) {
            Ok(raw) => raw,
            Err(e) if e.is_unreadable() => return Load::Missing,
            Err(e) => {
                if self.first_visit(id) {
                    self.push(Severity::Corrupt, format!("object {id}: cannot be read: {e}"));
                }
                return Load::Bad;
            }
        };
        let first = self.first_visit(id);
        let need = Object::min_repo_format(&raw);
        if first && need > self.store.format() {
            let what = if raw.starts_with(b"veil:conf\n") {
                "conflict object"
            } else if raw.starts_with(b"veil:atag\n") {
                "annotated tag"
            } else if Object::is_snapshot_raw(&raw) {
                "snapshot"
            } else if Object::tree_encoding(&raw).is_some() {
                "tree"
            } else {
                "sealed object"
            };
            self.push(
                Severity::Corrupt,
                format!(
                    "object {id}: a format-{need} {what} in a format-{} repository (older vl cannot read it)",
                    self.store.format()
                ),
            );
        }
        match Object::decode(&raw) {
            Ok(o) => Load::Obj(o),
            Err(e) => {
                if first {
                    self.push(Severity::Corrupt, format!("object {id}: cannot be decoded: {e}"));
                }
                Load::Bad
            }
        }
    }

    fn unseal(&mut self, id: &ObjectId, mut obj: Object, what: &str) -> Option<Object> {
        while let Object::Sealed(env) = obj {
            let Some(key) = self.keys.key(&env.scope) else {
                self.report.sealed_unreadable += 1;
                return None;
            };
            let plain = match env.open(&key) {
                Ok(p) => p,
                Err(_) => {
                    self.push(
                        Severity::Warning,
                        format!(
                            "{what}: object {} does not open with this repository's '{}' key \
                             (tampered, or sealed by an unrelated scope of the same name)",
                            id.short(),
                            env.scope
                        ),
                    );
                    return None;
                }
            };
            obj = match Object::decode(&plain) {
                Ok(o) => o,
                Err(e) => {
                    self.push(
                        Severity::Corrupt,
                        format!("{what}: sealed object {} decrypts to garbage: {e}", id.short()),
                    );
                    return None;
                }
            };
        }
        Some(obj)
    }

    fn note_missing(&mut self, id: ObjectId, severity: Severity, message: String, at: Location<'_>) {
        let (severity, message) = match self.store.is_partial() && severity == Severity::Corrupt {
            true => match self.gap(&id, at) {
                crate::promisor::Gap::Server => (Severity::Note, format!("{message} (not fetched: this thin clone reads it from the server)")),
                crate::promisor::Gap::Unknown => (
                    Severity::Warning,
                    format!("{message} (not fetched, or lost: this thin clone holds nothing that tells; `vl partial full` fetches what the server has)"),
                ),
                crate::promisor::Gap::Lost => (severity, format!("{message} (only this clone's own, unpushed snapshots name it)")),
            },
            false => (severity, message),
        };
        match self.missing.get(&id) {
            Some((s, _)) if *s <= severity => {}
            _ => {
                self.missing.insert(id, (severity, message));
            }
        }
    }

    fn gap(&mut self, id: &ObjectId, at: Location<'_>) -> crate::promisor::Gap {
        if self.server.is_none() {
            self.server = Some(self.store.server_provenance(&self.server_tips));
        }
        let server = self.server.as_ref().expect("computed above");
        match (at, self.walking) {
            (Location::Object, _) if server.contains(id) => crate::promisor::Gap::Server,
            (Location::Object, _) => crate::promisor::Gap::Lost,
            (Location::Path(at), Some(snap)) => {
                let path = at.split_once(":/").map_or("", |(_, p)| p);
                self.store.classify_gap(server, &snap, path.trim_end_matches('/'), id)
            }
            (Location::ConflictTerm, Some(snap)) if server.contains(&snap) => crate::promisor::Gap::Server,
            _ => crate::promisor::Gap::Unknown,
        }
    }

    fn check_snapshot_ref(&mut self, id: ObjectId, from: &str, edge: SnapshotRef, change: ChangeId, abandoned: bool) {
        match edge {
            SnapshotRef::Parent { .. } if abandoned => {
                self.push(Severity::Corrupt, format!("{from}: parent {id} is an abandoned attempt"));
            }
            SnapshotRef::Attempt(expected) if !abandoned || change != expected => {
                self.push(Severity::Corrupt, format!("{from}: {id} must be an abandoned version of the same change"));
            }
            _ => {}
        }
    }

    fn walk_snapshots(&mut self, roots: Vec<(ObjectId, String)>) {
        let mut stack: Vec<_> = roots.into_iter().rev().map(|(id, from)| (id, from, SnapshotRef::Root)).collect();
        while let Some((id, from, edge)) = stack.pop() {
            let withheld = matches!(edge, SnapshotRef::Parent { withheld: true });
            if let Some(seen) = self.seen_snapshots.get(&id).copied() {
                if let Some((change, abandoned)) = seen {
                    self.check_snapshot_ref(id, &from, edge, change, abandoned);
                } else if !withheld && self.missing.contains_key(&id) {
                    self.note_missing(
                        id,
                        Severity::Corrupt,
                        format!("snapshot {id} (referenced by {from}) is missing"),
                        Location::Object,
                    );
                }
                continue;
            }
            self.seen_snapshots.insert(id, None);
            let s = match self.load(&id) {
                Load::Obj(Object::Snapshot(s)) => s,
                Load::Obj(o) => {
                    self.push(
                        Severity::Corrupt,
                        format!("{from} refers to {id} as a snapshot, but it is a {}", o.kind_name()),
                    );
                    continue;
                }
                Load::Missing if withheld => {
                    self.note_missing(
                        id,
                        Severity::Redacted,
                        format!("snapshot {id} (merged by {from}) is withheld until its embargo is released"),
                        Location::Object,
                    );
                    continue;
                }
                Load::Missing => {
                    self.note_missing(
                        id,
                        Severity::Corrupt,
                        format!("snapshot {id} (referenced by {from}) is missing"),
                        Location::Object,
                    );
                    continue;
                }
                Load::Bad => continue,
            };
            let abandoned = s.abandoned.is_some();
            self.seen_snapshots.insert(id, Some((s.change_id, abandoned)));
            self.check_snapshot_ref(id, &from, edge, s.change_id, abandoned);
            self.report.snapshots += 1;
            let me = format!("snapshot {}", id.short());
            let embargoed = s
                .embargo
                .as_ref()
                .is_some_and(|e| !self.embargoes.get(e).copied().unwrap_or(false));
            for (i, p) in s.parents.iter().enumerate().rev() {
                stack.push((*p, me.clone(), SnapshotRef::Parent { withheld: embargoed && i > 0 }));
            }
            for a in &s.attempts {
                stack.push((*a, format!("{me} (an attempt)"), SnapshotRef::Attempt(s.change_id)));
            }
            for p in &s.predecessors {
                if !self.store.has(p) {
                    self.missing_predecessors += 1;
                }
            }
            if let Some(e) = &s.embargo {
                self.check_embargo_known(e);
            }
            self.walking = Some(id);
            self.check_tree(s.tree, &format!("{me}:/"));
            self.walking = None;
        }
    }

    fn check_tree(&mut self, id: ObjectId, path: &str) {
        let mut stack = vec![(id, path.to_string(), 0usize)];
        while let Some((id, path, depth)) = stack.pop() {
            if depth > MAX_TREE_DEPTH {
                self.push(
                    Severity::Corrupt,
                    format!("directory {path}: nesting exceeds {MAX_TREE_DEPTH} levels; not followed"),
                );
                continue;
            }
            let children = self.check_tree_node(id, &path);
            stack.extend(children.into_iter().rev().map(|(id, p)| (id, p, depth + 1)));
        }
    }

    fn check_tree_node(&mut self, id: ObjectId, path: &str) -> Vec<(ObjectId, String)> {
        let mut next = Vec::new();
        if !self.seen_trees.insert(id) {
            if self.missing.contains_key(&id) {
                self.note_missing(id, Severity::Corrupt, format!("directory {path}: tree {id} is missing"), Location::Path(path));
            }
            return next;
        }
        let obj = match self.load(&id) {
            Load::Obj(o) => o,
            Load::Missing => {
                self.note_missing(id, Severity::Corrupt, format!("directory {path}: tree {id} is missing"), Location::Path(path));
                return next;
            }
            Load::Bad => return next,
        };
        if matches!(obj, Object::Sealed(_)) && self.store.format() >= crate::repo::ONLY_SECRETS_REPO_FORMAT {
            self.push(Severity::Corrupt, format!("directory {path}: tree {id} is encrypted, only secret files may be sealed"));
            return next;
        }
        let tree = match self.unseal(&id, obj, path) {
            Some(Object::Tree(t)) => t,
            Some(o) => {
                self.push(
                    Severity::Corrupt,
                    format!(
                        "directory {path}: {} should be a tree but is a {}",
                        id.short(),
                        o.kind_name()
                    ),
                );
                return next;
            }
            None => return next,
        };
        self.report.trees += 1;
        // Both tree decoders have already checked names, kinds and ordering.
        for e in &tree.entries {
            let child = if path.ends_with('/') {
                format!("{path}{}", e.name)
            } else {
                format!("{path}/{}", e.name)
            };
            match e.kind {
                EntryKind::Dir => next.push((e.id, child)),
                EntryKind::File | EntryKind::Symlink => self.check_file(e, &child, false),
                EntryKind::Conflict => self.check_conflict(e, &child),
            }
        }
        next
    }

    fn check_embargo_known(&mut self, embargo: &str) {
        if !self.embargoes.contains_key(embargo) && self.unknown_embargoes.insert(embargo.to_string()) {
            self.push(
                Severity::Warning,
                format!("embargo {embargo} is used in the history but has no record; its content is unreadable"),
            );
        }
    }

    fn check_conflict(&mut self, e: &TreeEntry, path: &str) {
        let c = match self.load(&e.id) {
            Load::Obj(Object::Conflict(c)) => c,
            Load::Obj(o) => {
                self.push(
                    Severity::Corrupt,
                    format!("conflict {path}: {} should be a conflict but is a {}", e.id.short(), o.kind_name()),
                );
                return;
            }
            Load::Missing => {
                self.note_missing(e.id, Severity::Corrupt, format!("conflict {path}: conflict object {} is missing", e.id), Location::Path(path));
                return;
            }
            Load::Bad => return,
        };
        self.report.files += 1;
        for (i, t) in c.interleaved().enumerate() {
            let Some(t) = t else { continue };
            let what = if i % 2 == 0 { "side" } else { "base" };
            self.check_file(&t.entry(&e.name), &format!("{path} (conflict {what} {})", i / 2 + 1), true);
        }
    }

    fn check_annotations(&mut self, view: &crate::oplog::View, check_names: bool, roots: &mut Vec<(ObjectId, String)>, seen: &mut HashSet<ObjectId>) {
        for (name, tag) in &view.tags {
            let Some(id) = tag.annotation else { continue };
            let first = seen.insert(id);
            if !first && !check_names {
                continue;
            }
            let atag = match self.load(&id) {
                Load::Obj(Object::Atag(a)) => a,
                Load::Obj(o) => {
                    if first {
                        self.push(Severity::Corrupt, format!("annotated tag {}: is a {}", id.short(), o.kind_name()));
                    }
                    continue;
                }
                Load::Missing => {
                    if first {
                        self.note_missing(id, Severity::Corrupt, format!("annotated tag {id} is missing"), Location::Object);
                    }
                    continue;
                }
                Load::Bad => continue,
            };
            if first {
                roots.push((atag.target, format!("annotated tag {}", id.short())));
            }
            if check_names {
                let v = atag.verify(name, &tag.target);
                if !matches!(
                    v,
                    crate::tag_object::AtagVerification::Signed { .. }
                        | crate::tag_object::AtagVerification::Unsigned
                ) {
                    self.push(
                        Severity::Warning,
                        format!("tag '{}': its annotation {} is {}", crate::fsck::printable(name), id.short(), v.describe()),
                    );
                }
            }
        }
    }

    fn check_file(&mut self, e: &TreeEntry, path: &str, conflict_term: bool) {
        if !conflict_term {
            self.report.files += 1;
        }
        let id = e.id;
        let label = || format!("{} {path}", e.kind.name());
        if !self.seen_blobs.contains_key(&id) {
            let checked = match self.load(&id) {
                Load::Missing => BlobCheck::Missing,
                Load::Bad => BlobCheck::Bad,
                Load::Obj(obj) => {
                    let scope = match &obj {
                        Object::Sealed(env) => Some(crate::keychain::split_label(&env.scope).0.to_string()),
                        _ => None,
                    };
                    let link = match self.unseal(&id, obj, &label()) {
                        Some(Object::Blob(data)) => link_problem(&data),
                        None => None,
                        Some(o) => {
                            self.push(
                                Severity::Corrupt,
                                format!("{}: {} should be file content but is a {}", label(), id.short(), o.kind_name()),
                            );
                            None
                        }
                    };
                    BlobCheck::Checked { scope, link }
                }
            };
            self.seen_blobs.insert(id, checked);
        }
        let (scope, link) = match &self.seen_blobs[&id] {
            BlobCheck::Bad => return,
            BlobCheck::Missing => {
                let (severity, why) = match &e.visibility {
                    Visibility::Public => (Severity::Corrupt, String::new()),
                    Visibility::Cloaked { scope } => (
                        Severity::Redacted,
                        format!(" (a secret sealed under '{scope}': withheld from public receivers)"),
                    ),
                };
                let at = if conflict_term { Location::ConflictTerm } else { Location::Path(path) };
                self.note_missing(id, severity, format!("{}: content {id} is missing{why}", label()), at);
                return;
            }
            BlobCheck::Checked { scope, link } => (scope, *link),
        };
        let expected = e.visibility.key_scope();
        if &expected != scope {
            let show = |s: &Option<String>| {
                s.as_deref().map_or_else(|| "plaintext".to_string(), |s| format!("sealed under '{s}'"))
            };
            self.push(
                Severity::Warning,
                format!("{}: entry says {} but object {} is {}", label(), show(&expected), id.short(), show(scope)),
            );
        }
        if let Some(problem) = link.filter(|_| e.kind.is_special()) {
            self.push(Severity::Warning, format!("{}: {}", label(), problem.message()));
        }
    }

    fn check_unreachable(&mut self, id: &ObjectId) {
        if !matches!(self.load(id), Load::Missing) {
            self.report.objects_unreachable += 1;
        }
    }

    fn scan_loose_objects(&mut self) -> Result<()> {
        let interrupted = RepoLock::holder(&*self.backend)?.is_some();
        for d in self.list(".veil/objects")? {
            if !is_fanout(&d) {
                continue;
            }
            for f in self.backend.list_dir(&vpath(".veil/objects").join(&d.name))? {
                if is_temp(&f.name) {
                    self.temp_files += 1;
                    continue;
                }
                let Some(id) = loose_id(&d.name, &f) else {
                    self.push(
                        Severity::Note,
                        format!("unexpected entry .veil/objects/{}/{}", d.name, f.name),
                    );
                    continue;
                };
                if self.verified.contains(&id) {
                    continue;
                }
                if interrupted {
                    let path = vpath(".veil/objects").join(&d.name).join(&f.name);
                    if let Some(raw) = self.backend.read_opt(&path)? {
                        if ObjectId::hash(&raw) != id {
                            self.first_visit(&id);
                            self.torn += 1;
                            continue;
                        }
                    }
                }
                self.check_unreachable(&id);
            }
        }
        Ok(())
    }

    fn scan_packed_objects(&mut self) -> Result<()> {
        self.store.reload_packs()?;
        for (name, why) in self.store.broken_packs()? {
            self.push(
                Severity::Warning,
                format!(
                    "pack {} cannot be opened ({why}); `gc` refuses to run until it is removed. If nothing else is \
                     reported, nothing reachable needs it: delete .veil/objects/pack/pack-{name}.*",
                    &name[..name.len().min(12)]
                ),
            );
        }
        for pack in self.store.packs()? {
            for id in pack.index().ids() {
                if self.verified.contains(id) {
                    continue;
                }
                self.check_unreachable(id);
            }
        }
        Ok(())
    }

    fn metadata_stem<'a>(&mut self, entry: &'a crate::vfs::DirEntry, path: &str) -> Option<&'a str> {
        let stem = entry.name.strip_suffix(".json").filter(|_| entry.kind == NodeKind::File);
        if stem.is_none() {
            if is_temp(&entry.name) {
                self.temp_files += 1;
            } else {
                self.push(Severity::Note, format!("unexpected entry {path}"));
            }
        }
        stem
    }

    fn check_meta(&mut self) -> Result<()> {
        for e in self.list(".veil/meta/keyrings")? {
            let path = format!(".veil/meta/keyrings/{}", e.name);
            let Some(scope) = self.metadata_stem(&e, &path) else { continue };
            self.report.keyrings += 1;
            let raw = self.backend.read(&vpath(&path))?;
            match serde_json::from_slice::<KeyRing>(&raw) {
                Err(err) => self.push(Severity::Corrupt, format!("key ring {path} cannot be parsed: {err}")),
                Ok(ring) => {
                    if ring.scope != scope {
                        self.push(
                            Severity::Corrupt,
                            format!(
                                "key ring {path} is filed as '{scope}' but is for scope '{}'",
                                ring.scope
                            ),
                        );
                    }
                    let max = crate::keychain::max_ring_format(self.store.format());
                    if ring.format.max(ring.required_format()) > max {
                        self.push(
                            Severity::Corrupt,
                            format!(
                                "key ring {path} needs ring format {} in a format-{} repository (older vl cannot read it)",
                                ring.format.max(ring.required_format()),
                                self.store.format()
                            ),
                        );
                    }
                    let mut granted: Vec<&String> = ring.members.keys().collect();
                    for c in &ring.log {
                        match &c.op {
                            crate::keychain::RingOp::Genesis { members, .. } => granted.extend(members.iter().map(|m| &m.id)),
                            crate::keychain::RingOp::Grant { member } | crate::keychain::RingOp::Share { member, .. } => {
                                granted.push(&member.id)
                            }
                            _ => {}
                        }
                    }
                    granted.sort();
                    granted.dedup();
                    let current = match ring.verify() {
                        Ok(st) => Some(st.members),
                        Err(why) => {
                            self.push(Severity::Corrupt, format!("key ring {path} does not verify: {why}"));
                            None
                        }
                    };
                    for id in granted {
                        if parse_public_key(id).is_ok_and(|pk| crate::identity::is_low_order_public_key(&pk)) {
                            if current.as_ref().is_some_and(|m| !m.contains_key(id)) {
                                self.push(
                                    Severity::Note,
                                    format!(
                                        "key ring {path}: former member {id} was a low-order key; the key generations \
                                         wrapped to it before its revocation are readable by anyone"
                                    ),
                                );
                                continue;
                            }
                            self.push(
                                Severity::Warning,
                                format!(
                                    "key ring {path}: member {id} is a low-order key, so the scope key wrapped to it \
                                     is readable by anyone; revoke it (which rotates the key)"
                                ),
                            );
                        }
                    }
                    for (member, m) in &ring.members {
                        let bad_wrap = match &m.wrapped {
                            crate::identity::WrappedKey::Legacy(l) => l.sealed.scope != format!("wrap:{}", ring.scope),
                            crate::identity::WrappedKey::Hpke(_) => true,
                        };
                        if parse_public_key(member).is_err() || bad_wrap {
                            self.push(
                                Severity::Corrupt,
                                format!("key ring {path}: member {member} is malformed"),
                            );
                        }
                    }
                }
            }
        }
        for e in self.list(".veil/meta/embargoes")? {
            let path = format!(".veil/meta/embargoes/{}", e.name);
            let Some(id) = self.metadata_stem(&e, &path) else { continue };
            self.report.embargoes += 1;
            let raw = self.backend.read(&vpath(&path))?;
            if let Err(err) = crate::keychain::check_embargo_format(&raw) {
                self.push(Severity::Corrupt, format!("embargo record {path}: {err}"));
                continue;
            }
            match serde_json::from_slice::<EmbargoRecord>(&raw) {
                Err(err) => self.push(
                    Severity::Corrupt,
                    format!("embargo record {path} cannot be parsed: {err}"),
                ),
                Ok(rec) => {
                    if rec.id != id {
                        self.push(
                            Severity::Corrupt,
                            format!(
                                "embargo record {path} is filed as '{id}' but is for embargo '{}'",
                                rec.id
                            ),
                        );
                    }
                    self.embargoes.insert(rec.id.clone(), self.keys.embargo_released(&rec.id));
                }
            }
        }
        for scope in crate::team_vault::vault_scopes(&*self.backend)? {
            let (_, bad) = crate::team_vault::load_records(&*self.backend, &scope)?;
            for b in bad {
                self.push(Severity::Warning, format!("{b} (ignored by every reader)"));
            }
        }
        Ok(())
    }

    fn check_ops(&mut self) -> Result<Vec<(ObjectId, String)>> {
        let mut ops: BTreeMap<ObjectId, Operation> = BTreeMap::new();
        let mut damaged: BTreeSet<ObjectId> = BTreeSet::new();
        for e in self.list(".veil/ops")? {
            if is_temp(&e.name) {
                self.temp_files += 1;
                continue;
            }
            let id = match ObjectId::from_hex(&e.name) {
                Ok(id) if e.kind == NodeKind::File && id.hex() == e.name => id,
                _ => {
                    self.push(Severity::Note, format!("unexpected entry .veil/ops/{}", e.name));
                    continue;
                }
            };
            let raw = self.backend.read(&vpath(".veil/ops").join(&e.name))?;
            if ObjectId::hash(&raw) != id {
                self.push(
                    Severity::Corrupt,
                    format!("operation {}: content does not match its id", id.short()),
                );
                damaged.insert(id);
                continue;
            }
            match serde_json::from_slice::<Operation>(&raw) {
                Ok(op) => {
                    ops.insert(id, op);
                }
                Err(err) => {
                    self.push(
                        Severity::Corrupt,
                        format!("operation {}: cannot be parsed: {err}", id.short()),
                    );
                    damaged.insert(id);
                }
            }
        }
        self.report.operations = ops.len() + damaged.len();

        let heads = self.op_heads(&ops, &damaged)?;
        let pruned = crate::oplog::pruned_ops(&*self.backend).unwrap_or_default();
        for (id, op) in &ops {
            for p in &op.parents {
                if pruned.contains(p) {
                    self.push(
                        Severity::Note,
                        format!("operation {}: parent operation {} was pruned by gc", id.short(), p.short()),
                    );
                    continue;
                }
                if !ops.contains_key(p) && !damaged.contains(p) {
                    let msg = format!("operation {}: parent operation {} is missing", id.short(), p.short());
                    self.push(Severity::Corrupt, msg);
                }
            }
        }

        let mut reachable = BTreeSet::new();
        let mut queue: VecDeque<ObjectId> = heads.iter().copied().collect();
        while let Some(id) = queue.pop_front() {
            if reachable.insert(id) {
                if let Some(op) = ops.get(&id) {
                    queue.extend(op.parents.iter().copied());
                }
            }
        }
        if !heads.is_empty() {
            let dangling: Vec<String> = ops
                .keys()
                .filter(|id| !reachable.contains(*id))
                .map(|id| id.short())
                .collect();
            if !dangling.is_empty() {
                self.push(
                    Severity::Note,
                    format!(
                        "{} operation(s) not reachable from the head (e.g. an interrupted transaction): {}",
                        dangling.len(),
                        dangling.join(", ")
                    ),
                );
            }
        }

        let remote = &self.remote;
        self.server_tips = ops.values().flat_map(|op| crate::promisor::own_tips(&op.view.remote_tags, remote)).collect();
        let mut roots = Vec::new();
        for h in &heads {
            roots.extend(
                ops[h]
                    .view
                    .refs()
                    .into_iter()
                    .map(|r| (r, "the current view".to_string())),
            );
        }
        for (id, op) in &ops {
            if !heads.contains(id) {
                roots.extend(
                    op.view
                        .refs()
                        .into_iter()
                        .map(|r| (r, format!("operation {}", id.short()))),
                );
            }
        }
        let format = self.store.format();
        if format < crate::object::GIT_PARITY_REPO_FORMAT {
            if let Some(op) = ops.iter().find(|(_, op)| op.view.uses_format_5()).map(|(id, _)| *id) {
                self.push(
                    Severity::Corrupt,
                    format!("operation {}: records annotated or release tags in a format-{format} repository (older vl cannot keep them)", op.short()),
                );
            }
        }
        let mut seen = HashSet::new();
        for h in &heads {
            self.check_annotations(&ops[h].view, true, &mut roots, &mut seen);
        }
        for (id, op) in &ops {
            if !heads.contains(id) && op.view.uses_format_5() {
                self.check_annotations(&op.view, false, &mut roots, &mut seen);
            }
        }
        Ok(roots)
    }

    fn op_heads(&mut self, ops: &BTreeMap<ObjectId, Operation>, damaged: &BTreeSet<ObjectId>) -> Result<Vec<ObjectId>> {
        let format = self.store.format();
        let mut heads = Vec::new();
        let mut check = |me: &mut Self, h: ObjectId, file: &str| {
            if ops.contains_key(&h) {
                heads.push(h);
            } else if !damaged.contains(&h) {
                me.push(Severity::Corrupt, format!("{file} names missing operation {}", h.short()));
            }
        };
        let legacy = self.backend.read_opt(&vpath(crate::oplog::OP_HEAD_FILE))?;
        let legacy = match legacy {
            None => None,
            Some(raw) => match ObjectId::from_hex(String::from_utf8_lossy(&raw).trim()) {
                Ok(h) => Some(h),
                Err(_) => {
                    self.push(Severity::Corrupt, ".veil/op_head does not contain an operation id");
                    None
                }
            },
        };
        if format < crate::oplog::OP_HEADS_REPO_FORMAT {
            match legacy {
                Some(h) => check(self, h, ".veil/op_head"),
                None if self.backend.exists(&vpath(crate::oplog::OP_HEAD_FILE))? => {}
                None => self.push(Severity::Corrupt, ".veil/op_head is missing"),
            }
        } else {
            let entries = match self.backend.list_dir(&vpath(crate::oplog::OP_HEADS_DIR)) {
                Ok(e) => e,
                Err(e) if e.is_not_found() => Vec::new(),
                Err(e) => return Err(e),
            };
            for e in entries {
                let name = e.name.clone();
                let id = (e.kind == crate::vfs::NodeKind::File && name.len() == 64 && name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                    .then(|| ObjectId::from_hex(&name).ok())
                    .flatten();
                match id {
                    Some(h) => check(self, h, &format!(".veil/op_heads/{name}")),
                    None if crate::vfs::is_temp_name(&name) => {}
                    None => self.push(Severity::Note, format!(".veil/op_heads/{name:?}: not a head file; ignored")),
                }
            }
            if let Some(h) = legacy {
                self.push(
                    Severity::Note,
                    ".veil/op_head is present in a format-6 repository (an older vl wrote it): it is read as one more head, and the next command merges it",
                );
                check(self, h, ".veil/op_head");
            }
            heads.sort();
            heads.dedup();
            if heads.is_empty() && ops.is_empty() {
                self.push(Severity::Corrupt, ".veil/op_heads holds no head");
            } else if heads.len() > 1 {
                self.push(
                    Severity::Note,
                    format!("{} operation heads (concurrent operations, or a head left by an interrupted one): the next command merges them", heads.len()),
                );
            }
        }
        if heads.is_empty() && !ops.is_empty() && format >= crate::oplog::OP_HEADS_REPO_FORMAT {
            self.push(Severity::Corrupt, ".veil/op_heads holds no head naming a readable operation");
        }
        let ctx = crate::lock::LockContext::default();
        for (name, tag) in self.store.staging_dirs()? {
            let state = match crate::lock::owner_gone(&tag, &ctx) {
                true => "left by a process that is gone; the next command removes it",
                false => "in use by a running command, or by another host",
            };
            self.push(Severity::Note, format!(".veil/objects/incoming/{name}: staged objects, {state}"));
        }
        Ok(heads)
    }

    fn finish(&mut self) -> Result<()> {
        for (_, (severity, message)) in std::mem::take(&mut self.missing) {
            self.push(severity, message);
        }
        if self.missing_predecessors > 0 {
            self.push(
                Severity::Note,
                format!(
                    "{} predecessor snapshot(s) of the evolution log are not present (normal after clone or pull)",
                    self.missing_predecessors
                ),
            );
        }
        if self.report.objects_unreachable > 0 {
            self.push(
                Severity::Note,
                format!(
                    "{} unreachable object(s) (rewritten history or interrupted commands; harmless)",
                    self.report.objects_unreachable
                ),
            );
        }
        if self.torn > 0 {
            self.push(
                Severity::Note,
                format!(
                    "{} unreachable object(s) torn by an interrupted write; the next command removes them",
                    self.torn
                ),
            );
        }
        if self.temp_files > 0 {
            self.push(
                Severity::Note,
                format!("{} leftover temporary file(s) from interrupted writes", self.temp_files),
            );
        }
        if let Some(holder) = RepoLock::holder(&*self.backend)? {
            let state = if holder.lease_expired(now_millis()) {
                "expired"
            } else {
                "active"
            };
            self.push(
                Severity::Note,
                format!("repository lock present ({state}), held by {}", holder.describe()),
            );
        }
        for g in crate::lock::takeover_guards(&*self.backend)? {
            let what = if g.depth == 0 {
                format!("{STEAL_PATH} present (an interrupted lock takeover)")
            } else {
                format!("{} present (a takeover sub-guard left by an interrupted lock takeover)", g.path)
            };
            let state = match &g.stale {
                Some(why) => format!("stale ({why}); `vl doctor` or the next lock takeover removes it"),
                None => match &g.holder {
                    Some(h) => format!("held by {}", h.describe()),
                    None => "unreadable content".into(),
                },
            };
            self.push(Severity::Note, format!("{what}, {state}"));
        }
        Ok(())
    }
}

/// Longest target in the repository format. Checkout allows up to [`crate::vfs::MAX_LINK_TARGET`] bytes.
pub const MAX_LINK_TARGET: usize = 4096;

#[derive(Clone, Copy)]
enum LinkProblem {
    Empty,
    TooLong,
    Nul,
    Utf8,
    Checkout,
}

impl LinkProblem {
    fn message(self) -> String {
        match self {
            Self::Empty => "empty link target".into(),
            Self::TooLong => format!("link target over {MAX_LINK_TARGET} bytes"),
            Self::Nul => "link target contains NUL".into(),
            Self::Utf8 => "link target is not UTF-8".into(),
            Self::Checkout => format!("link target exceeds the checkout limit of {} bytes", crate::vfs::MAX_LINK_TARGET),
        }
    }
}

// Keep just the outcome: an ordinary file's bytes can also be a link target elsewhere.
fn link_problem(data: &[u8]) -> Option<LinkProblem> {
    if data.is_empty() {
        Some(LinkProblem::Empty)
    } else if data.len() > MAX_LINK_TARGET {
        Some(LinkProblem::TooLong)
    } else if data.contains(&0) {
        Some(LinkProblem::Nul)
    } else if std::str::from_utf8(data).is_err() {
        Some(LinkProblem::Utf8)
    } else if data.len() > crate::vfs::MAX_LINK_TARGET {
        Some(LinkProblem::Checkout)
    } else {
        None
    }
}

/// A violation of the repository's symlink format. Checkout has a separate, shorter length limit.
pub fn special_content_problem_symlink(data: &[u8]) -> Option<String> {
    link_problem(data).filter(|p| !matches!(p, LinkProblem::Checkout)).map(LinkProblem::message)
}

fn printable(s: &str) -> String {
    s.chars().flat_map(|c| if c.is_control() { c.escape_default().collect::<Vec<_>>() } else { vec![c] }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        object::{Conflict, ConflictTerm, Snapshot, Tree},
        repo::{write_config, PartialConfig},
        vfs::MemoryBackend,
    };

    fn fixture(partial: bool) -> Repo {
        let fs = Arc::new(MemoryBackend::new());
        let repo = Repo::init(fs.clone(), None, "test").unwrap();
        if !partial {
            return repo;
        }
        let mut config = repo.config().clone();
        config.partial = Some(PartialConfig { remote: "origin".into(), cache_limit: 1 << 20 });
        write_config(&*fs, &config).unwrap();
        Repo::open(fs, None, "test").unwrap()
    }

    // Record a view directly so writer-side checks cannot mask malformed edges.
    fn record(repo: &Repo, snapshot: Snapshot, remote: bool) {
        let id = repo.store().put(&Object::Snapshot(snapshot)).unwrap();
        let mut op = repo.ops.get(&repo.op_id()).unwrap();
        op.view.heads.insert(id);
        if remote {
            op.view.remote_tags.insert("origin/main".into(), id);
        }
        repo.ops.put(&op).unwrap();
    }

    fn file(name: &str, id: ObjectId) -> TreeEntry {
        TreeEntry { kind: EntryKind::File, ..TreeEntry::dir(name, id) }
    }

    #[test]
    fn repeated_blob_checks_each_scope_and_conflict_link_target() {
        let repo = fixture(false);
        let store = repo.store();
        let id = store.put(&Object::Blob(b"bad\0target".to_vec())).unwrap();
        let link = TreeEntry { kind: EntryKind::Symlink, ..file("link", id) };
        let term = Some(ConflictTerm::of(&link));
        let conflict = Conflict { adds: vec![term.clone(), None], removes: vec![term] };
        let conflict = store.put(&Object::Conflict(conflict)).unwrap();
        let mut secret = file("b", id);
        secret.visibility = Visibility::Cloaked { scope: "team".into() };
        let tree = store.put_tree(&Tree { entries: vec![file("a", id), secret, TreeEntry::conflict("c", conflict)] }).unwrap();
        record(&repo, Snapshot::root(tree), false);
        let report = fsck_repo(&repo).unwrap();
        assert!(report.is_ok(), "{:?}", report.findings);
        assert_eq!(report.files, 3);
        for needle in ["b: entry says sealed", "conflict side 1): link target contains NUL", "conflict base 1): link target contains NUL"] {
            assert!(report.of(Severity::Warning).any(|f| f.message.contains(needle)), "{:?}", report.findings);
        }
    }

    #[test]
    fn format_and_checkout_have_distinct_link_limits() {
        let repo = fixture(false);
        let mut tree = Tree::default();
        for len in [4095, 4096] {
            let bytes = vec![b'a'; len];
            assert!(special_content_problem_symlink(&bytes).is_none());
            let id = repo.store().put(&Object::Blob(bytes)).unwrap();
            tree.entries.push(TreeEntry { kind: EntryKind::Symlink, ..file(&len.to_string(), id) });
        }
        record(&repo, Snapshot::root(repo.store().put_tree(&tree).unwrap()), false);
        let report = fsck_repo(&repo).unwrap();
        assert!(report.is_ok());
        assert_eq!(report.count(Severity::Warning), 1);
        assert!(report.of(Severity::Warning).any(|f| f.message.contains("4096: link target exceeds the checkout limit")));
    }

    #[test]
    fn sealed_directory_is_corrupt_even_without_the_key() {
        let repo = fixture(false);
        let tree = Object::Tree(Tree::default()).encode();
        let sealed = crate::crypto::Envelope::seal(&[1; 32], "team", &tree, true).unwrap();
        let id = repo.store().put(&Object::Sealed(sealed)).unwrap();
        record(&repo, Snapshot::root(id), false);
        let report = fsck_repo(&repo).unwrap();
        assert!(report.of(Severity::Corrupt).any(|f| f.message.contains(&format!("tree {id} is encrypted"))));
    }

    #[test]
    fn older_repo_identifies_format_ten_snapshot() {
        let repo = Repo::init_for_clone_at(Arc::new(MemoryBackend::new()), None, "test", 8).unwrap();
        let mut s = Snapshot::root(repo.store().empty_tree().unwrap());
        s.abandoned = Some("old version".into());
        let bytes = Object::Snapshot(s).encode();
        repo.backend().write(&repo.store().loose_path(&ObjectId::hash(&bytes)), &bytes).unwrap();
        let report = fsck_repo(&repo).unwrap();
        assert!(report.of(Severity::Corrupt).any(|f| f.message.contains("format-10 snapshot")));
    }

    #[test]
    fn conflict_like_filename_is_local_loss_and_fsck_leaves_cache_untouched() {
        let repo = fixture(true);
        let id = ObjectId::hash(b"lost");
        let cache_path = repo.store().cache().unwrap().loose_path(&id);
        repo.backend().write(&cache_path, b"bad cache").unwrap();
        let tree = Tree { entries: vec![file("notes (conflict copy)", id)] };
        let mut s = Snapshot::root(repo.store().put_tree(&tree).unwrap());
        s.parents.push(repo.root_id());
        record(&repo, s, false);
        let report = fsck_repo(&repo).unwrap();
        assert!(report.of(Severity::Corrupt).any(|f| f.message.contains("notes (conflict copy)") && f.message.contains("unpushed")));
        assert_eq!(repo.backend().read(&cache_path).unwrap(), b"bad cache");
    }

    #[test]
    fn server_attempts_can_have_unfetched_trees() {
        let mut repo = fixture(true);
        let absent = ObjectId::hash(b"unfetched tree");
        let mut attempt = Snapshot::root(absent);
        attempt.parents.push(repo.root_id());
        attempt.abandoned = Some("superseded".into());
        let attempt = repo.store().put(&Object::Snapshot(attempt)).unwrap();
        let mut tip = Snapshot::root(repo.store().empty_tree().unwrap());
        tip.parents.push(repo.root_id());
        tip.attempts.push(attempt);
        record(&repo, tip, true);
        let report = fsck_repo(&repo).unwrap();
        assert!(report.is_ok(), "{:?}", report.findings);
        assert!(report.of(Severity::Note).any(|f| f.message.contains(&absent.hex()) && f.message.contains("not fetched")));
        let gc = crate::gc::gc(&mut repo, &Default::default()).unwrap();
        assert!(gc.incomplete.is_empty(), "{:?}", gc.incomplete);
    }

    #[test]
    fn revisited_attempt_and_parent_edges_are_checked() {
        let repo = fixture(false);
        let tree = repo.store().empty_tree().unwrap();
        let mut attempt = Snapshot::root(tree);
        attempt.abandoned = Some("abandoned".into());
        attempt.change_id = ChangeId([1; 16]);
        let attempt = repo.store().put(&Object::Snapshot(attempt)).unwrap();
        let mut tip = Snapshot::root(tree);
        tip.parents.push(attempt);
        tip.attempts = vec![repo.root_id(), attempt];
        record(&repo, tip, false);
        let report = fsck_repo(&repo).unwrap();
        assert_eq!(report.of(Severity::Corrupt).filter(|f| f.message.contains("abandoned version of the same change")).count(), 2);
        assert!(report.of(Severity::Corrupt).any(|f| f.message.contains(&format!("parent {attempt} is an abandoned attempt"))));
    }
}
