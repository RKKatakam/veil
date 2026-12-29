//! `vl ws mount` and `vl ws unmount`: a workspace as a directory (FUSE).

#[cfg_attr(not(vl_fuse), allow(dead_code))]
pub mod fs;
#[cfg(vl_fuse)]
mod fuse;

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use veil_core::{
    builder::{BuildReport, InjectedSecrets, INJECTED_RULE},
    checkout::Materialised,
    object::EntryKind,
    sandbox::{dir_name, sealed_leaf, workspace_of, Guard, SandboxPaths},
    tree::{diff_trees, lookup},
    vfs::{private_dir, remove_tree, walk_leaves, DiskBackend, NodeKind, SandboxLock, StorageBackend},
    workspace::{mount_record_op_description, SnapshotOptions},
    ObjectId, Repo, VPath,
};

use self::fs::{DiskFiles, Journal, Lower, MountFs, ReaderView};
use crate::{
    ctx::{load_identity, user_for, Ctx},
    render::{bold, one_line, safe, warn, LeftOut},
};

/// Where mounts keep their state, relative to the project directory.
pub const MOUNTS_DIR: &str = ".veil/local/mounts";
const STATE_VERSION: u32 = 1;
const TICK: Duration = Duration::from_millis(250);
const FOLLOW_EVERY: Duration = Duration::from_secs(1);

/// `.veil/local/mounts` of project directory `root`.
pub fn mounts_dir(root: &Path) -> PathBuf {
    let mut p = veil_core::repo::state_dir(root);
    p.extend(MOUNTS_DIR.split('/').skip(1));
    p
}

/// The files of one workspace's mount.
#[derive(Clone, Debug)]
pub struct Paths {
    pub dir: PathBuf,
    pub upper: PathBuf,
    whiteouts: PathBuf,
    /// The files the whiteouts hide that the mount never showed ([`MountFs::unseen`]), one JSON string per line.
    unseen: PathBuf,
    lock: PathBuf,
    pub log: PathBuf,
}

const STATE_FILE: &str = "state.json";
const GUARD_FILE: &str = "guard.bin";

impl Paths {
    pub fn new(root: &Path, ws: &str) -> Paths {
        Self::at(mounts_dir(root).join(dir_name(ws)))
    }

    fn at(dir: PathBuf) -> Paths {
        Paths {
            upper: dir.join("upper"),
            whiteouts: dir.join("whiteouts"),
            unseen: dir.join("unseen"),
            lock: dir.join("lock"),
            log: dir.join("log"),
            dir,
        }
    }

    fn backend(&self) -> DiskBackend {
        DiskBackend::new(&self.dir)
    }

    pub fn load_state(&self) -> Result<Option<State>> {
        let Some(data) = self.backend().read_opt(&VPath::new(STATE_FILE)?)? else {
            return Ok(None);
        };
        let st: State = serde_json::from_slice(&data).with_context(|| format!("reading {}", self.dir.join(STATE_FILE).display()))?;
        if st.version != STATE_VERSION {
            bail!(
                "{} was written by another version of vl (state version {}); unmount it with that version",
                self.dir.display(),
                st.version
            );
        }
        Ok(Some(st))
    }

    fn save_state(&self, st: &State) -> Result<()> {
        self.backend().write(&VPath::new(STATE_FILE)?, &serde_json::to_vec_pretty(st)?)?;
        Ok(())
    }

    /// The mount's secret guard, if it has shown sealed secrets.
    pub fn load_guard(&self, repo: &Repo) -> Result<Option<Guard>> {
        let Some(raw) = self.backend().read_opt(&VPath::new(GUARD_FILE)?)? else {
            return Ok(None);
        };
        let key = repo.keys().require(veil_core::keychain::LOCAL_SCOPE)?;
        let plain = veil_core::crypto::Envelope::from_bytes(&raw)
            .and_then(|e| e.open(&key))
            .map_err(|_| anyhow!("the secret guard of the mount ({}) cannot be opened with this identity's key", self.dir.join(GUARD_FILE).display()))?;
        Ok(Some(serde_json::from_slice(&plain)?))
    }

    fn save_guard(&self, repo: &Repo, g: &Guard) -> Result<()> {
        if g.files.is_empty() {
            return Ok(());
        }
        let key = repo.keys().require(veil_core::keychain::LOCAL_SCOPE)?;
        let plain = serde_json::to_vec(g)?;
        let env = veil_core::crypto::Envelope::seal(&key, veil_core::keychain::LOCAL_SCOPE, &plain, false)?;
        drop(plain);
        let bytes = env.to_bytes();
        drop(env);
        self.backend().write(&VPath::new(GUARD_FILE)?, &bytes)?;
        Ok(())
    }

    fn upper_files(&self) -> Result<Vec<VPath>> {
        match std::fs::symlink_metadata(&self.upper) {
            Ok(m) if m.is_dir() => Ok(fs::upper_files(&DiskBackend::new(&self.upper))?),
            Ok(_) => bail!("{} is not an overlay directory", self.upper.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }
}

fn load_paths(file: &Path) -> Result<Vec<VPath>> {
    let data = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    // A torn UTF-8 sequence in the last line must not invalidate earlier records.
    Ok(data.split(|&b| b == b'\n')
        .filter_map(|line| serde_json::from_slice::<String>(line).ok())
        .filter_map(|s| VPath::new(&s).ok().filter(|p| !p.is_root()))
        .collect())
}

/// `state.json`: which snapshot the overlay is over, and who serves it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    pub workspace: String,
    /// The snapshot (hex id) the overlay is over: recorded into, or followed to.
    pub base: String,
    /// Where it is mounted, while it is (or was, if its process died).
    #[serde(default)]
    pub mountpoint: Option<PathBuf>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub boot: Option<String>,
    /// The control socket of the serving process.
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// Private parent created by `ws exec --mount`. Legacy and manual mounts have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exec_parent: Option<PathBuf>,
}

impl State {
    fn exec_parent(&self) -> Option<&Path> {
        let parent = self.exec_parent.as_deref()?;
        let dir = self.mountpoint.as_deref()?;
        if dir == parent.join("files") && parent.file_name()?.to_str()?.starts_with(EXEC_PREFIX) {
            Some(parent)
        } else {
            None
        }
    }

    fn base(&self) -> Result<ObjectId> {
        Ok(ObjectId::from_hex(&self.base)?)
    }
}

struct DiskJournal {
    paths: Paths,
}

impl Journal for DiskJournal {
    fn whiteout(&mut self, path: &VPath) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        let mut f = std::fs::OpenOptions::new().create(true).read(true).append(true).open(&self.paths.whiteouts)?;
        let mut line = serde_json::to_string(path.as_str()).map_err(std::io::Error::other)?;
        let len = f.metadata()?.len();
        if len > 0 {
            let mut last = [0];
            f.read_exact_at(&mut last, len - 1)?;
            if last[0] != b'\n' {
                line.insert(0, '\n');
            }
        }
        line.push('\n');
        f.write_all(line.as_bytes())
    }

    fn rewrite(&mut self, all: &[VPath]) -> std::io::Result<()> {
        self.write_all("whiteouts", all)
    }

    fn unseen(&mut self, all: &[VPath]) -> std::io::Result<()> {
        if all.is_empty() && !self.paths.unseen.exists() {
            return Ok(());
        }
        self.write_all("unseen", all)
    }
}

impl DiskJournal {
    fn write_all(&self, name: &str, all: &[VPath]) -> std::io::Result<()> {
        let mut out = String::new();
        for p in all {
            out.push_str(&serde_json::to_string(p.as_str()).map_err(std::io::Error::other)?);
            out.push('\n');
        }
        self.paths
            .backend()
            .write(&VPath::new(name).map_err(|e| std::io::Error::other(e.to_string()))?, out.as_bytes())
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

fn open_repo(root: &Path) -> Result<Repo> {
    let identity = load_identity()?;
    let user = user_for(&identity);
    let mut repo = Repo::open(Arc::new(DiskBackend::new(root)), Some(identity.clone()), &user)?;
    repo.set_attribution(crate::agent::current()?);
    crate::thin::attach(&repo, &identity);
    Ok(repo)
}

fn lower_of(repo: &Repo, snapshot: &ObjectId) -> Result<Arc<dyn Lower>> {
    let tree = repo.snapshot(snapshot)?.tree;
    Ok(Arc::new(ReaderView::new(repo.store().clone(), tree)))
}

fn agrees(ov: &dyn StorageBackend, tree: &dyn StorageBackend, p: &VPath) -> bool {
    match (ov.metadata(p), tree.metadata(p)) {
        (Ok(None), Ok(None)) => true,
        (Ok(Some(a)), Ok(Some(b))) if a.kind == b.kind && a.kind != NodeKind::Dir => same_file(ov, tree, p),
        (Ok(Some(a)), Ok(Some(b))) if a.kind == NodeKind::Dir && b.kind == NodeKind::Dir => {
            match (walk_leaves(ov, p, &|_| false), walk_leaves(tree, p, &|_| false)) {
                (Ok(x), Ok(y)) => x == y && x.iter().all(|(f, _)| same_file(ov, tree, f)),
                _ => false,
            }
        }
        _ => false,
    }
}

fn same_file(a: &dyn StorageBackend, b: &dyn StorageBackend, p: &VPath) -> bool {
    match (a.metadata(p), b.metadata(p)) {
        (Ok(Some(ma)), Ok(Some(mb))) if ma.kind == NodeKind::Symlink && mb.kind == NodeKind::Symlink => {
            matches!((a.read_link(p), b.read_link(p)), (Ok(x), Ok(y)) if x == y)
        }
        (Ok(Some(ma)), Ok(Some(mb))) if ma.kind == NodeKind::File && mb.kind == NodeKind::File && ma.executable == mb.executable && ma.len == mb.len => {
            matches!((a.read(p), b.read(p)), (Ok(x), Ok(y)) if x == y)
        }
        _ => false,
    }
}

fn fs_err(errno: i32) -> anyhow::Error {
    anyhow!(std::io::Error::from_raw_os_error(errno))
}

struct Recorder {
    root: PathBuf,
    ws: String,
    paths: Paths,
    state: State,
    fs: Arc<MountFs>,
    /// [`MountFs::generation`] at the last recording (`None`: never).
    recorded_gen: Option<u64>,
    /// The last notes about files left out, so they are said once.
    said: String,
    /// What the last recording left out.
    report: BuildReport,
    /// Secrets shown by this mount (and any sandbox guard of the workspace).
    guard: Guard,
    /// Compiled [`InjectedSecrets`] for `(guard.files.len(), secrets)`, reused across recordings until `guard.files` grows (BUG-2650).
    cached_secrets: Option<(usize, Arc<InjectedSecrets>)>,
    /// The workspace is gone: the overlay was saved, the mount should go.
    orphaned: bool,
}

impl Recorder {
    fn open(root: &Path, ws: &str) -> Result<Recorder> {
        let paths = Paths::new(root, ws);
        private_dir(&paths.dir).with_context(|| format!("creating {}", paths.dir.display()))?;
        private_dir(&paths.upper)?;
        let repo = open_repo(root)?;
        let existing_state = paths.load_state()?;
        let state = match &existing_state {
            Some(st) => st.clone(),
            None => {
                let wc = repo.workspace_wc(ws)?;
                State {
                    version: STATE_VERSION,
                    workspace: ws.to_string(),
                    base: wc.hex(),
                    mountpoint: None,
                    pid: None,
                    boot: None,
                    socket: None,
                    exec_parent: None,
                }
            }
        };
        if state.workspace != ws {
            bail!("{} belongs to workspace '{}'", paths.dir.display(), safe(&state.workspace));
        }
        let base = state.base()?;
        let (shown_snap, lower): (ObjectId, Arc<dyn Lower>) = match lower_of(&repo, &base) {
            Ok(l) => (base, l),
            Err(_) => {
                let wc = repo.workspace_wc(ws)?;
                (wc, lower_of(&repo, &wc)?)
            }
        };
        let sp_guard = SandboxPaths::new(root, ws).load_guard(&repo)?;
        let mut guard = paths.load_guard(&repo)?.unwrap_or_default();
        let mut changed = match &sp_guard {
            Some(sg) => guard.try_merge(sg)?,
            None => false,
        };
        if let Ok(snap) = repo.snapshot(&shown_snap) {
            changed |= guard.absorb_tree(repo.store(), &snap.tree, None)?;
        }
        let cached_secrets = match guard.files.is_empty() {
            true => None,
            false => Some((guard.files.len(), Arc::new(guard.try_secrets()?))),
        };
        if existing_state.is_none() {
            paths.save_state(&state)?;
        }
        if changed {
            paths.save_guard(&repo, &guard)?;
        }
        let upper: Arc<dyn StorageBackend> = Arc::new(DiskBackend::new(&paths.upper));
        let spill = paths.dir.join("spill");
        private_dir(&spill)?;
        let whiteouts = load_paths(&paths.whiteouts)?;
        let fs = Arc::new(
            MountFs::new(lower, upper, whiteouts, Some(Box::new(DiskJournal { paths: paths.clone() })))
                .with_files(Arc::new(DiskFiles::new(&paths.upper)))
                .with_spill(spill)
                .with_unseen(load_paths(&paths.unseen)?),
        );
        Ok(Recorder {
            root: root.to_path_buf(),
            ws: ws.to_string(),
            paths,
            state,
            fs,
            recorded_gen: None,
            said: String::new(),
            report: BuildReport::default(),
            guard,
            cached_secrets,
            orphaned: false,
        })
    }

    fn set_base(&mut self, id: ObjectId) -> Result<()> {
        self.state.base = id.hex();
        self.paths.save_state(&self.state)
    }

    fn absorb_guard(&mut self, repo: &Repo, snapshot: &ObjectId) -> Result<()> {
        let mut changed = false;
        if let Some(g) = SandboxPaths::new(&self.root, &self.ws).load_guard(repo)? {
            changed |= self.guard.try_merge(&g)?;
        }
        if let Ok(snap) = repo.snapshot(snapshot) {
            changed |= self.guard.absorb_tree(repo.store(), &snap.tree, None)?;
        }
        if changed {
            self.paths.save_guard(repo, &self.guard)?;
        }
        Ok(())
    }

    fn secrets(&mut self, repo: &Repo, snapshot: &ObjectId) -> Result<Option<Arc<InjectedSecrets>>> {
        self.absorb_guard(repo, snapshot)?;
        if self.guard.files.is_empty() {
            return Ok(None);
        }
        let len = self.guard.files.len();
        if let Some((cached_len, s)) = &self.cached_secrets {
            if *cached_len == len {
                return Ok(Some(s.clone()));
            }
        }
        let s = Arc::new(self.guard.try_secrets()?);
        self.cached_secrets = Some((len, s.clone()));
        Ok(Some(s))
    }

    fn refresh(&self, repo: &Repo) -> Result<()> {
        if let Ok(lower) = lower_of(repo, &self.state.base()?) {
            self.fs.refresh_lower(lower);
        }
        Ok(())
    }

    fn shown(repo: &Repo, snapshot: &ObjectId, unseen: &[VPath]) -> Result<Materialised> {
        if unseen.is_empty() {
            return Ok(Materialised::default());
        }
        let tree = repo.snapshot(snapshot)?.tree;
        let store = repo.store();
        let mut hidden = Vec::new();
        for u in unseen {
            match lookup(store, &tree, u) {
                Ok(Some(e)) if e.kind == EntryKind::Dir => {
                    if let Ok(files) = veil_core::tree::walk_files(store, &e.id) {
                        hidden.extend(files.into_iter().filter_map(|(p, _)| VPath::new(&format!("{u}/{p}")).ok()));
                    }
                }
                Ok(Some(_)) => hidden.push(u.clone()),
                Ok(None) | Err(_) => {}
            }
        }
        Ok(Materialised::hiding(hidden))
    }

    fn follow(&mut self, repo: &mut Repo, wc: ObjectId, notes: &mut Vec<String>) -> Result<()> {
        let old = self.state.base()?;
        self.absorb_guard(repo, &old)?;
        self.refresh(repo)?;
        let new_tree = repo.snapshot(&wc)?.tree;
        let old_tree = repo.snapshot(&old).ok().map(|s| s.tree);
        let changed: Vec<VPath> = match &old_tree {
            Some(t) => diff_trees(repo.store(), Some(t), Some(&new_tree))?.into_iter().map(|c| c.path).collect(),
            None => Vec::new(),
        };
        let target = lower_of(repo, &wc)?;
        let fs = self.fs.clone();
        fs.follow_with(target.clone(), &changed, |ov, unseen| {
            if changed.is_empty() {
                self.absorb_guard(repo, &wc)?;
                return Ok(Vec::new());
            }
            let upper = fs::upper_files(&**ov.upper())?;
            let overlaps = |x: &VPath| changed.iter().any(|d| d.starts_with(x) || x.starts_with(d));
            let mut drop: Vec<_> = upper.iter().cloned().chain(ov.whiteouts())
                .filter(|x| overlaps(x) && !agrees(ov, &*target, x))
                .collect();
            drop.sort();
            drop.dedup();
            let all = drop.clone();
            drop.retain(|p| !all.iter().any(|a| a != p && p.starts_with(a)));
            if !drop.is_empty() {
                let desc = format!("edits made in the mount of workspace {} (they conflicted with a change to the workspace)", self.ws);
                let shown = Self::shown(repo, &old, &unseen)?;
                let secrets = self.secrets(repo, &old)?;
                let (id, _) = repo.commit_fs_as_child_with(old, ov, &desc, secrets.as_deref(), Some(&shown), &[], true)?;
                let change = repo.snapshot(&id)?.change_id.short();
                let saved = lower_of(repo, &id)?;
                let (gone, kept): (Vec<VPath>, Vec<VPath>) = drop.into_iter().partition(|p| {
                    upper.iter().filter(|f| f.starts_with(p)).all(|f| same_file(ov, &*saved, f))
                });
                drop = gone;
                let list = |v: &[VPath]| {
                    let mut shown: Vec<String> = v.iter().take(5).map(|p| safe(p.as_str()).into_owned()).collect();
                    if v.len() > 5 {
                        shown.push("…".into());
                    }
                    shown.join(", ")
                };
                if !drop.is_empty() {
                    notes.push(format!(
                        "workspace '{}' changed under its mount where the mount had edits too ({}); the mount's version was saved as change \
                         {change} on top of the snapshot it was over, and the mount now shows the workspace's. Merge or abandon {change}",
                        safe(&self.ws),
                        list(&drop)
                    ));
                }
                if !kept.is_empty() {
                    notes.push(format!(
                        "workspace '{}' changed files under its mount that the mount holds unrecorded versions of ({}); the mount keeps \
                         showing its own (they are not recorded: quarantined or held back)",
                        safe(&self.ws),
                        list(&kept)
                    ));
                }
            }
            self.absorb_guard(repo, &wc)?;
            Ok(drop)
        })?;
        self.set_base(wc)
    }

    fn record(&mut self) -> Result<Vec<String>> {
        self.record_with_attr(None)
    }

    fn record_with_attr(&mut self, attr_override: Option<Option<veil_core::object::Attribution>>) -> Result<Vec<String>> {
        let mut notes = Vec::new();
        let _wc = veil_core::lock::WcLock::acquire(&veil_core::repo::state_dir(&self.root), &self.ws)?;
        for _ in 0..8 {
            let generation = self.fs.generation();
            let mut repo = open_repo(&self.root)?;
            if let Some(attr) = &attr_override {
                repo.set_attribution(attr.clone());
            }
            repo.set_command_workspace(Some(self.ws.clone()));
            let Some(wc) = repo.view().workspaces.get(&self.ws).map(|w| w.wc) else {
                self.orphan(&mut repo, &mut notes);
                return Ok(notes);
            };
            if wc != self.state.base()? {
                self.follow(&mut repo, wc, &mut notes)?;
                continue;
            }
            self.refresh(&repo)?;
            if self.recorded_gen == Some(generation) {
                return Ok(notes);
            }
            if self.fs.is_clean() {
                self.recorded_gen = Some(generation);
                return Ok(notes);
            }
            self.fs.persist_all().map_err(fs_err)?;
            let ws = self.ws.clone();
            let secrets = self.secrets(&repo, &wc)?;
            let out = self.fs.record_with(|ov, unseen| {
                let shown = Self::shown(&repo, &wc, &unseen)?;
                let out = repo.snapshot_workspace_with(
                    &ws,
                    ov,
                    SnapshotOptions {
                        expected_wc: Some(wc),
                        injected: secrets.as_deref(),
                        description: Some(mount_record_op_description(&ws)),
                        materialised: Some(&shown),
                        policy_from_command: true,
                        ..Default::default()
                    },
                )?;
                let lower = if out.superseded { None } else { Some(lower_of(&repo, &out.snapshot)?) };
                Ok((out, lower))
            })?;
            if out.superseded {
                continue;
            }
            if out.changed {
                self.set_base(out.snapshot)?;
                let _ = self.absorb_guard(&repo, &out.snapshot);
                notes.push(format!("Recorded {}", one_line(&repo, &out.snapshot)));
            }
            self.left_out(&out.report, &mut notes);
            self.report = out.report;
            self.recorded_gen = Some(generation);
            return Ok(notes);
        }
        bail!("workspace '{}' kept moving while its mount was being recorded; try again", self.ws)
    }

    fn record_exec(&mut self, attr_override: Option<Option<veil_core::object::Attribution>>) -> Result<(Vec<String>, Vec<LeftOut>)> {
        let mut notes = self.record_with_attr(attr_override)?;
        let cleaned = self.clean_secret_copies()?;
        if !cleaned.is_empty() {
            notes.push(format!(
                "cleaned {} (they held a secret; taken out of the mount)",
                cleaned.join(", ")
            ));
        }
        let left = match self.fs.is_clean() {
            true => Vec::new(),
            false => crate::render::left_out(&self.report, true),
        };
        Ok((notes, left))
    }

    fn clean_secret_copies(&mut self) -> Result<Vec<String>> {
        if self.orphaned || self.fs.is_clean() {
            return Ok(Vec::new());
        }
        self.fs.persist_all().map_err(fs_err)?;
        let repo = open_repo(&self.root)?;
        let wc = self.state.base()?;
        let Some(secrets) = self.secrets(&repo, &wc)? else { return Ok(Vec::new()) };
        if secrets.is_empty() {
            return Ok(Vec::new());
        }
        let wc_tree = repo.snapshot(&wc)?.tree;
        let mut drop = Vec::new();
        for p in self.fs.upper_files()? {
            let quarantined_injected = self
                .report
                .quarantined
                .iter()
                .any(|(q, f)| q == &p && f.iter().any(|f| f.rule == INJECTED_RULE));
            if quarantined_injected {
                drop.push(p);
                continue;
            }
            let recorded = lookup(repo.store(), &wc_tree, &p).ok().flatten();
            let own_sealed = recorded.as_ref().filter(|e| sealed_leaf(repo.store(), e) != Some(false)).map(|_| p.as_str());
            let hit = self.fs.with_view(|ov| ov.read(&p)).is_ok_and(|data| {
                secrets.find_for(own_sealed, &data).is_some() && {
                    let prior = recorded
                        .filter(|e| e.kind == veil_core::EntryKind::File && e.visibility.is_public())
                        .and_then(|e| repo.store().read_entry(&e).ok());
                    prior.is_none_or(|prior| secrets.find_new(own_sealed, &data, &prior).is_some())
                }
            });
            if hit {
                drop.push(p);
            }
        }
        if drop.is_empty() {
            return Ok(Vec::new());
        }
        self.fs.drop_upper(lower_of(&repo, &wc)?, &drop).map_err(fs_err)?;
        self.report.quarantined.retain(|(p, _)| !drop.contains(p));
        self.said.clear();
        self.recorded_gen = Some(self.fs.generation());
        let mut names: Vec<String> = drop.iter().map(|p| safe(p.as_str()).into_owned()).collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn left_out(&mut self, r: &BuildReport, notes: &mut Vec<String>) {
        let mut lines = Vec::new();
        for (p, f) in &r.quarantined {
            let why = f.first().map(|f| f.rule.to_string()).unwrap_or_else(|| "secret".into());
            lines.push(format!("{} quarantined in the mount ({why}): it looks like a secret, so it is not recorded", safe(p.as_str())));
        }
        for p in &r.isolated {
            lines.push(format!("{} is isolated (local-only): it stays in the mount and is never recorded", safe(p.as_str())));
        }
        for (p, why) in &r.cloak_failures {
            lines.push(format!("{} held back: {}", safe(p.as_str()), safe(why)));
        }
        if let Some(msg) = crate::render::policy_edit_held_message(r, Some(("the mount", self.ws.as_str()))) {
            lines.push(msg);
        }
        let sig = lines.join("\n");
        if sig != self.said {
            notes.extend(lines);
            self.said = sig;
        }
    }

    fn orphan(&mut self, repo: &mut Repo, notes: &mut Vec<String>) {
        if !self.orphaned && !self.fs.is_clean() {
            let desc = format!("edits made in the mount of workspace {} (the workspace was removed)", self.ws);
            let saved = (|| -> Result<String> {
                self.fs.persist_all().map_err(fs_err)?;
                let base = self.state.base()?;
                self.refresh(repo)?;
                let shown = Self::shown(repo, &base, &self.fs.unseen())?;
                let secrets = self.secrets(repo, &base)?;
                let (id, _) = self.fs.with_view(|ov| repo.commit_fs_as_child_with(base, ov, &desc, secrets.as_deref(), Some(&shown), &[], true))?;
                Ok(repo.snapshot(&id)?.change_id.short())
            })();
            notes.push(match saved {
                Ok(change) => format!(
                    "workspace '{}' no longer exists; what its mount held was saved as change {change}",
                    safe(&self.ws)
                ),
                Err(e) => format!(
                    "workspace '{}' no longer exists, and what its mount held could not be saved as a change ({e:#}); \
                     it stays in {}",
                    safe(&self.ws),
                    self.paths.upper.display()
                ),
            });
        }
        self.orphaned = true;
    }

    fn finish(&mut self, notes: &mut Vec<String>) -> Result<()> {
        if self.fs.is_clean() || self.orphaned && self.fs.upper_files()?.is_empty() {
            remove_tree(&self.paths.dir).with_context(|| format!("removing {}", self.paths.dir.display()))?;
            return Ok(());
        }
        self.state.mountpoint = None;
        self.state.pid = None;
        self.state.socket = None;
        self.state.exec_parent = None;
        self.state.boot = None;
        self.paths.save_state(&self.state)?;
        let kept = self.fs.upper_files()?;
        if !kept.is_empty() {
            let shown: Vec<String> = kept.iter().take(5).map(|p| safe(p.as_str()).into_owned()).collect();
            notes.push(format!(
                "kept {} file(s) the workspace does not record ({}{}) in {} for its next mount; `vl ws rm --force {}` deletes them",
                kept.len(),
                shown.join(", "),
                if kept.len() > 5 { ", …" } else { "" },
                self.paths.upper.display(),
                safe(&self.ws)
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug)]
struct Reply {
    ok: bool,
    #[serde(default)]
    notes: Vec<String>,
    #[serde(default)]
    error: Option<String>,
    /// `record-exec`: the files the recording left out as secrets (BUG-2171).
    #[serde(default)]
    left: Vec<LeftOut>,
}

fn request(state: &State, request: &str, timeout: Duration) -> Option<Result<Reply>> {
    let socket = state.socket.as_ref()?;
    let mut stream = UnixStream::connect(socket).ok()?;
    Some((|| {
        stream.set_read_timeout(Some(timeout))?;
        stream.write_all(format!("{request}\n").as_bytes())?;
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line)?;
        if line.is_empty() {
            bail!("the mount process closed the connection");
        }
        Ok(serde_json::from_str(&line)?)
    })())
}

fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|d| d.is_dir())
        .unwrap_or_else(std::env::temp_dir)
}

fn socket_path(paths: &Paths) -> Result<PathBuf> {
    let p = paths.dir.join("ctl");
    if p.as_os_str().len() < 100 {
        return Ok(p);
    }
    let base = runtime_dir();
    let dir = base.join(format!("veil-mount-{}-{}", std::process::id(), ObjectId::hash(format!("{:?}{}", std::time::SystemTime::now(), paths.dir.display()).as_bytes()).short()));
    private_dir(&dir)?;
    Ok(dir.join("ctl"))
}

enum Msg {
    Request(String, Answer),
    #[cfg_attr(not(vl_fuse), allow(dead_code))]
    Ended,
}

struct Answer {
    reply: mpsc::Sender<Reply>,
    written: mpsc::Receiver<()>,
}

impl Answer {
    fn send(self, r: Reply) {
        if self.reply.send(r).is_ok() {
            let _ = self.written.recv_timeout(Duration::from_secs(5));
        }
    }
}

fn serve_socket(listener: UnixListener, tx: mpsc::Sender<Msg>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = (|| -> Result<()> {
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line)?;
            let (rtx, rrx) = mpsc::channel();
            let (wtx, wrx) = mpsc::channel();
            tx.send(Msg::Request(line.trim().to_string(), Answer { reply: rtx, written: wrx }))
                .map_err(|_| anyhow!("server gone"))?;
            let reply = rrx.recv().map_err(|_| anyhow!("server gone"))?;
            let r = stream.write_all(format!("{}\n", serde_json::to_string(&reply)?).as_bytes());
            let _ = wtx.send(());
            Ok(r?)
        })();
    }
}

/// Is a file system mounted at `dir` (an absolute path)?
pub fn is_mounted(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else { return false };
        let want = dir.as_os_str().to_string_lossy();
        info.lines().any(|l| l.split(' ').nth(4).is_some_and(|m| unescape_mountinfo(m) == want))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Ok(out) = std::process::Command::new("mount").output() else { return false };
        let want = format!(" on {} (", dir.display());
        String::from_utf8_lossy(&out.stdout).lines().any(|l| l.contains(&want))
    }
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && b.len() >= i + 4 && matches!(b[i + 1], b'0'..=b'3') && b[i + 2..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unmount `dir`: `fusermount3 -u` (or `fusermount`), `-z` for a lazy unmount that detaches it even while busy; `umount` on macOS.
pub fn fuse_unmount(dir: &Path, lazy: bool) -> std::result::Result<(), String> {
    #[cfg(target_os = "linux")]
    let tries: Vec<(&str, Vec<&str>)> = vec![
        ("fusermount3", if lazy { vec!["-u", "-z", "-q"] } else { vec!["-u", "-q"] }),
        ("fusermount", if lazy { vec!["-u", "-z", "-q"] } else { vec!["-u", "-q"] }),
    ];
    #[cfg(not(target_os = "linux"))]
    let tries: Vec<(&str, Vec<&str>)> = vec![("umount", if lazy { vec!["-f"] } else { vec![] })];
    let mut last = String::from("no unmount program found (fusermount3, fusermount)");
    for (bin, args) in tries {
        let out = match std::process::Command::new(bin).args(args).arg(dir).output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        if out.status.success() {
            return Ok(());
        }
        last = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if last.is_empty() {
            last = format!("{bin} failed ({})", out.status);
        }
        break;
    }
    Err(last)
}

fn served(paths: &Paths) -> bool {
    if !paths.lock.exists() {
        return false;
    }
    matches!(SandboxLock::try_acquire(&paths.lock), Ok(None))
}

fn mounts(root: &Path) -> Vec<(String, Paths)> {
    let Ok(rd) = std::fs::read_dir(mounts_dir(root)) else { return Vec::new() };
    let mut out: Vec<(String, Paths)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| Some((workspace_of(e.file_name().to_str()?)?, Paths::at(e.path()))))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Before a command snapshots: have every live mount record what was written in it, so the command sees it.
pub fn record_live(root: &Path) {
    for (ws, paths) in mounts(root) {
        let Ok(Some(st)) = paths.load_state() else { continue };
        let Some(mp) = &st.mountpoint else { continue };
        match request(&st, "record", Duration::from_secs(60)) {
            None if !served(&paths) => warn(&format!(
                "the mount of workspace {} at {} lost its process; `vl ws unmount {}` records what was written there",
                safe(&ws),
                mp.display(),
                safe(&ws)
            )),
            None => {}
            Some(Ok(r)) => {
                for n in r.notes.iter().filter(|n| !n.starts_with("Recorded ")) {
                    warn(&format!("mount of workspace {}: {n}", safe(&ws)));
                }
                if let Some(e) = r.error {
                    warn(&format!("could not record the mount of workspace {}: {}", safe(&ws), safe(&e)));
                }
            }
            Some(Err(e)) => warn(&format!("the mount of workspace {} did not answer: {e}", safe(&ws))),
        }
    }
}

/// Refuse `what` (switching the project directory to it, say) while `ws` is mounted.
pub fn refuse_if_mounted(root: &Path, ws: &str, what: &str) -> Result<()> {
    let paths = Paths::new(root, ws);
    if let Ok(Some(st)) = paths.load_state() {
        if let Some(mp) = st.mountpoint {
            bail!(
                "workspace '{}' is mounted at {}; cannot {what} it. `vl ws unmount {}` first",
                safe(ws),
                mp.display(),
                safe(ws)
            );
        }
    }
    Ok(())
}

/// `vl ws rm`: refused while mounted, and without `force` while the overlay holds files no snapshot has. `Ok(true)`: there is mount state to remove afterwards ([`remove_state`]).
pub fn check_removable(root: &Path, ws: &str, force: bool) -> Result<bool> {
    let paths = Paths::new(root, ws);
    match std::fs::symlink_metadata(&paths.dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    refuse_if_mounted(root, ws, "remove")?;
    if served(&paths) {
        bail!("a process is serving a mount of workspace '{}'; `vl ws unmount {}` first", safe(ws), safe(ws));
    }
    if force {
        return Ok(true);
    }
    let kept = paths.upper_files()?;
    if !kept.is_empty() {
        let shown: Vec<String> = kept.iter().take(10).map(|p| safe(p.as_str()).into_owned()).collect();
        bail!(
            "the mount state of workspace '{n}' holds files no snapshot has (isolated, ignored or quarantined ones written in the mount): {}. \
             They are in {}; `vl ws rm --force {n}` removes the workspace and them",
            shown.join(", "),
            paths.upper.display(),
            n = safe(ws)
        );
    }
    Ok(true)
}

pub fn remove_state(root: &Path, ws: &str) {
    let paths = Paths::new(root, ws);
    if let Err(e) = remove_tree(&paths.dir) {
        warn(&format!("could not remove {}: {e}; delete it with `rm -rf`", paths.dir.display()));
    }
}

/// `vl doctor`: each mount, and whether it needs attention.
pub fn doctor_status(root: &Path, repo: Option<&Repo>) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    for (ws, paths) in mounts(root) {
        let st = match paths.load_state() {
            Ok(Some(st)) => st,
            Ok(None) => continue,
            Err(e) => {
                out.push((true, format!("{}: unreadable mount state: {e:#}", paths.dir.display())));
                continue;
            }
        };
        let gone = repo.is_some_and(|r| !r.view().workspaces.contains_key(&ws));
        let kept = match paths.upper_files() {
            Ok(files) => files.len(),
            Err(e) => {
                out.push((true, format!("{}: unreadable mount overlay: {e:#}", paths.upper.display())));
                continue;
            }
        };
        let line = match (&st.mountpoint, served(&paths)) {
            (Some(mp), true) => (false, format!("workspace {} is mounted at {} (process {})", safe(&ws), mp.display(), st.pid.unwrap_or(0))),
            (Some(mp), false) => (
                true,
                format!(
                    "the mount of workspace {} at {} lost its process; `vl ws unmount {}` records its edits and cleans up",
                    safe(&ws),
                    mp.display(),
                    safe(&ws)
                ),
            ),
            (None, _) if gone => (
                true,
                format!(
                    "{} holds {kept} file(s) of the mounts of removed workspace {}; look at them, then delete the directory",
                    paths.dir.display(),
                    safe(&ws)
                ),
            ),
            (None, _) => (false, format!("workspace {} keeps {kept} local file(s) from earlier mounts", safe(&ws))),
        };
        out.push(line);
    }
    out
}

/// `vl ws mount`.
pub struct MountArgs<'a> {
    pub name: &'a str,
    pub dir: &'a Path,
    pub foreground: bool,
    pub record_every: u64,
}

/// Bypasses the usual command flow: the serving process must not hold a `Ctx` (its view would go stale while it serves).
pub fn cmd_mount(repo_arg: Option<&Path>, snapshot: bool, a: &MountArgs<'_>) -> Result<std::process::ExitCode> {
    let mut ctx = Ctx::open(repo_arg, snapshot)?;
    if ctx.bare {
        bail!("{} is a bare repository: it has no workspaces to mount", ctx.root.display());
    }
    let ws = a.name;
    ctx.repo.workspace_wc(ws)?;
    if ws == ctx.ws {
        bail!(
            "workspace '{}' is attached to the project directory; its files are there already. Mount another workspace",
            safe(ws)
        );
    }
    let root = ctx.root.clone();
    ctx.finish()?;
    drop(ctx);
    if !cfg!(vl_fuse) {
        bail!(
            "this vl was built without FUSE support. On Linux build it with the default features; on macOS install macFUSE \
             (https://macfuse.github.io) and build with `--features macfuse`"
        );
    }
    let paths = Paths::new(&root, ws);
    if let Some(st) = paths.load_state()? {
        if served(&paths) {
            bail!(
                "workspace '{}' is already mounted at {}",
                safe(ws),
                st.mountpoint.map(|m| m.display().to_string()).unwrap_or_else(|| "?".into())
            );
        }
        if let Some(old) = &st.mountpoint {
            if is_mounted(old) {
                let _ = fuse_unmount(old, true);
            }
        }
    }
    let dir = mountpoint(&root, a.dir)?;
    if a.foreground {
        return serve(&root, ws, &dir, a.record_every);
    }
    let pid = start(&root, ws, &dir, a.record_every, false)?;
    println!("Mounted workspace {} at {} (process {pid})", bold(ws), dir.display());
    println!("  `vl ws unmount {ws}` records it and unmounts; until then other vl commands record it before they run");
    Ok(std::process::ExitCode::SUCCESS)
}

fn mountpoint(root: &Path, dir: &Path) -> Result<PathBuf> {
    if let Err(e) = std::fs::metadata(dir) {
        if e.raw_os_error() == Some(libc::ENOTCONN) {
            bail!(
                "{} is a mount whose process died; `fusermount3 -u -z {}` detaches it (or `vl ws unmount` of its workspace)",
                dir.display(),
                dir.display()
            );
        }
    }
    if !dir.exists() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let abs = std::fs::canonicalize(dir).with_context(|| format!("{}", dir.display()))?;
    if !abs.is_dir() {
        bail!("{} is not a directory", abs.display());
    }
    let root = std::fs::canonicalize(root)?;
    if abs.starts_with(&root) || root.starts_with(&abs) {
        bail!(
            "{} is inside the project directory {}: every snapshot would walk into the mount. Mount it elsewhere (next to the project, say)",
            abs.display(),
            root.display()
        );
    }
    if let Some(repo) = abs.ancestors().find(|a| holds_veil(a)) {
        bail!(
            "{} is inside the Veil repository {}: its snapshots would record what the mount shows (cloaked files in plaintext) \
             as its own files. Mount it outside every repository",
            abs.display(),
            repo.display()
        );
    }
    if std::fs::read_dir(&abs)?.next().is_some() {
        bail!("{} is not empty; mount on an empty directory", abs.display());
    }
    Ok(abs)
}

fn holds_veil(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return std::fs::symlink_metadata(dir.join(veil_core::repo::VEIL_DIR)).is_ok();
    };
    rd.filter_map(|e| e.ok()).any(|e| {
        e.file_name().to_str().is_some_and(veil_core::object::is_reserved_name)
            && e.file_type().is_ok_and(|t| t.is_dir() || t.is_symlink())
    })
}

fn start(root: &Path, ws: &str, dir: &Path, record_every: u64, temporary: bool) -> Result<u32> {
    use std::os::unix::process::CommandExt;
    let paths = Paths::new(root, ws);
    private_dir(&paths.dir)?;
    if std::fs::metadata(&paths.log).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::remove_file(&paths.log);
    }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&paths.log)?;
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.arg("-R")
        .arg(root)
        .arg("--no-snapshot")
        .args(["ws", "mount", "--foreground", "--record-every", &record_every.to_string(), "--"])
        .arg(ws)
        .arg(dir)
        .current_dir(root)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .env("VEIL_MOUNT_DAEMON", if temporary { "exec" } else { "1" });
    crate::agent::apply_to_command(&mut cmd)?;
    // SAFETY: setsid is async-signal-safe; the child calls nothing else
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("starting the mount process")?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let log = std::fs::read_to_string(&paths.log).unwrap_or_default();
            bail!("the mount process exited ({status}):\n{}", log.trim_end());
        }
        if let Ok(Some(st)) = paths.load_state() {
            if st.pid == Some(child.id()) {
                if let Some(Ok(r)) = request(&st, "status", Duration::from_secs(10)) {
                    if r.ok {
                        break;
                    }
                }
            }
        }
        if started.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            bail!("the mount process did not start within 30 s; see {}", paths.log.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(child.id())
}

const EXEC_PREFIX: &str = "veil-ws-mnt-";

/// Can this machine mount a workspace? `Err(why)` when it cannot.
pub fn fuse_available() -> std::result::Result<(), String> {
    if !cfg!(vl_fuse) {
        return Err("this vl was built without FUSE".into());
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("VEIL_TEST_NO_FUSE").is_some() {
        return Err("FUSE is turned off (VEIL_TEST_NO_FUSE)".into());
    }
    #[cfg(target_os = "linux")]
    {
        if std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse").is_err() {
            return Err("/dev/fuse cannot be opened".into());
        }
        let on_path = |name: &str| {
            std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.is_absolute() && d.join(name).is_file()))
        };
        if !on_path("fusermount3") && !on_path("fusermount") {
            return Err("fusermount3 is not installed".into());
        }
    }
    Ok(())
}

/// The mount a `vl ws exec --mount` runs over.
pub struct ExecMount {
    root: PathBuf,
    ws: String,
    /// Where the workspace is mounted (outside the project).
    pub dir: PathBuf,
    /// The private directory holding `dir`, when this run mounted it (and so unmounts it).
    ours: Option<PathBuf>,
    /// The mount is an earlier `vl ws exec`'s, which did not finish (`vl` was killed): what it held was recorded before this run.
    pub recovered: bool,
}

/// Mount `ws` for a run in a private directory (`$XDG_RUNTIME_DIR`, or the temp directory), or use the mount already serving it.
pub fn for_exec(root: &Path, ws: &str) -> Result<ExecMount> {
    let paths = Paths::new(root, ws);
    if let Some(st) = paths.load_state()? {
        let ours = st.exec_parent().map(Path::to_path_buf);
        match (served(&paths), st.mountpoint) {
            (true, Some(mp)) => {
                let recovered = ours.is_some();
                return Ok(ExecMount { root: root.to_path_buf(), ws: ws.to_string(), dir: mp, ours, recovered });
            }
            (false, Some(old)) if is_mounted(&old) => {
                let _ = fuse_unmount(&old, true);
            }
            _ => {}
        }
    }
    let base = runtime_dir();
    let parent = base.join(format!("{EXEC_PREFIX}{}-{}", std::process::id(), hex::encode(veil_core::crypto::random_bytes::<6>())));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&parent).with_context(|| format!("creating {}", parent.display()))?;
    let parent = std::fs::canonicalize(parent)?;
    let made = mountpoint(root, &parent.join("files")).and_then(|dir| start(root, ws, &dir, 0, true).map(|_| dir));
    match made {
        Ok(dir) => Ok(ExecMount { root: root.to_path_buf(), ws: ws.to_string(), dir, ours: Some(parent), recovered: false }),
        Err(e) => {
            let _ = std::fs::remove_dir(parent.join("files"));
            let _ = std::fs::remove_dir(&parent);
            Err(e)
        }
    }
}

fn record_exec_request() -> Result<String> {
    let attr = crate::agent::current()?;
    Ok(format!("record-exec {}", serde_json::to_string(&attr)?))
}

/// Record a mounted workspace with the calling process's current agent attribution before a workspace-socket command runs.
pub fn record_with_current_attr(root: &Path, ws: &str) -> Result<()> {
    let st = Paths::new(root, ws)
        .load_state()?
        .ok_or_else(|| anyhow!("the mount of workspace '{}' has no state", safe(ws)))?;
    let req = format!("record {}", serde_json::to_string(&crate::agent::current()?)?);
    let r = request(&st, &req, Duration::from_secs(60))
        .ok_or_else(|| anyhow!("the mount process does not answer"))??;
    if let Some(e) = r.error {
        bail!(e);
    }
    Ok(())
}

fn parse_attr_override(rest: Option<&str>) -> Result<Option<Option<veil_core::object::Attribution>>> {
    let Some(json) = rest else { return Ok(None) };
    let attr = serde_json::from_str::<Option<veil_core::object::Attribution>>(json)
        .map_err(|e| anyhow!("invalid mount record attribution: {e}"))?;
    if let Some(a) = &attr {
        if let Err(why) = a.validate() {
            bail!("invalid agent attribution: {why}");
        }
    }
    Ok(Some(attr))
}

impl ExecMount {
    /// Have the mount record what it holds now (and clean secret copies).
    pub fn record(&self) -> Result<()> {
        let st = Paths::new(&self.root, &self.ws).load_state()?.ok_or_else(|| anyhow!("the mount of workspace '{}' has no state", safe(&self.ws)))?;
        let req = record_exec_request()?;
        let r = request(&st, &req, Duration::from_secs(600)).ok_or_else(|| anyhow!("the mount process does not answer"))??;
        match r.error {
            Some(e) => bail!(e),
            None => Ok(()),
        }
    }

    /// After the run: the mount records what it holds into the workspace (its notes), removes any copies of secrets, and one this run mounted is then unmounted.
    pub fn finish(self) -> Result<(Vec<String>, Vec<LeftOut>)> {
        let paths = Paths::new(&self.root, &self.ws);
        let st = paths.load_state()?.ok_or_else(|| anyhow!("the mount of workspace '{}' has no state", safe(&self.ws)))?;
        let lost = || anyhow!("the mount process does not answer; `vl ws unmount {}` records what the command wrote", safe(&self.ws));
        let req = record_exec_request()?;
        let r = request(&st, &req, Duration::from_secs(600)).ok_or_else(lost)??;
        if let Some(e) = r.error {
            bail!("the command's output was not recorded: {e}. It stays in the mount; `vl ws unmount {}` records it", safe(&self.ws));
        }
        let (mut notes, left) = (r.notes, r.left);
        if let Some(parent) = self.ours.as_deref().filter(|p| st.exec_parent() == Some(*p) && st.mountpoint.as_ref() == Some(&self.dir)) {
            match request(&st, "unmount", Duration::from_secs(600)) {
                Some(Ok(u)) => {
                    notes.extend(u.notes);
                    match u.error {
                        Some(e) => notes.push(format!("the mount stays: {e}")),
                        None => {
                            let _ = std::fs::remove_dir(&self.dir);
                            let _ = std::fs::remove_dir(parent);
                        }
                    }
                }
                Some(Err(e)) => notes.push(format!("the mount stays: {e}")),
                None => {}
            }
        }
        Ok((notes, left))
    }
}

static SIGNALS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALS.fetch_add(1, Ordering::SeqCst);
}

fn serve(root: &Path, ws: &str, dir: &Path, record_every: u64) -> Result<std::process::ExitCode> {
    let paths = Paths::new(root, ws);
    private_dir(&paths.dir)?;
    let mut lock = None;
    for _ in 0..100 {
        if let Some(l) = SandboxLock::try_acquire(&paths.lock)? {
            lock = Some(l);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let Some(_lock) = lock else {
        bail!("workspace '{}' is already mounted (another process holds {})", safe(ws), paths.lock.display());
    };
    let mut rec = Recorder::open(root, ws)?;
    let mut notes = Vec::new();
    let first = rec.record();
    match first {
        Ok(n) => notes.extend(n),
        Err(e) => warn(&format!("could not record the overlay kept from an earlier mount: {e:#}")),
    }
    let socket = socket_path(&paths)?;
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).with_context(|| format!("binding {}", socket.display()))?;
    let (tx, rx) = mpsc::channel();
    {
        let tx = tx.clone();
        std::thread::spawn(move || serve_socket(listener, tx));
    }
    rec.state.mountpoint = Some(dir.to_path_buf());
    rec.state.exec_parent = dir.parent()
        .filter(|_| std::env::var_os("VEIL_MOUNT_DAEMON").as_deref() == Some(std::ffi::OsStr::new("exec")))
        .map(Path::to_path_buf);
    rec.state.pid = Some(std::process::id());
    rec.state.boot = Some(veil_core::lock::boot_identity());
    rec.state.socket = Some(socket.clone());
    rec.paths.save_state(&rec.state)?;
    let session = match mount_fs(rec.fs.clone(), dir, ws, &paths.dir, tx) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&socket);
            let mut notes = Vec::new();
            let _ = rec.finish(&mut notes);
            return Err(e);
        }
    };
    for n in notes.drain(..) {
        eprintln!("{n}");
    }
    // SAFETY: the handler only touches an atomic.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGHUP, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
    if std::env::var_os("VEIL_MOUNT_DAEMON").is_none() {
        eprintln!(
            "Mounted workspace {} at {} (Ctrl-C or `vl ws unmount {ws}` records it and unmounts)",
            bold(ws),
            dir.display()
        );
    } else {
        eprintln!("serving workspace {ws} at {} (process {})", dir.display(), std::process::id());
    }

    let every = (record_every > 0).then(|| Duration::from_secs(record_every));
    let mut last_record = Instant::now();
    let mut last_follow = Instant::now();
    let mut signals_seen = 0;
    let mut unmounting: Option<Option<Answer>> = None;
    let mut pending_notes: Vec<String> = Vec::new();
    loop {
        let msg = rx.recv_timeout(TICK);
        match msg {
            Ok(Msg::Request(req, reply)) => match req.as_str() {
                "status" => {
                    reply.send(Reply { ok: true, left: Vec::new(), notes: Vec::new(), error: None });
                }
                s if s == "record" || s.starts_with("record ") => {
                    let r = match parse_attr_override(s.strip_prefix("record ")).and_then(|attr| rec.record_with_attr(attr)) {
                        Ok(n) => Reply { ok: true, left: Vec::new(), notes: n, error: None },
                        Err(e) => Reply { ok: false, left: Vec::new(), notes: Vec::new(), error: Some(format!("{e:#}")) },
                    };
                    last_record = Instant::now();
                    reply.send(r);
                }
                s if s == "record-exec" || s.starts_with("record-exec ") => {
                    let r = match parse_attr_override(s.strip_prefix("record-exec ")).and_then(|attr| rec.record_exec(attr)) {
                        Ok((n, left)) => Reply { ok: true, left, notes: n, error: None },
                        Err(e) => Reply { ok: false, left: Vec::new(), notes: Vec::new(), error: Some(format!("{e:#}")) },
                    };
                    last_record = Instant::now();
                    reply.send(r);
                }
                "unmount" if unmounting.is_none() => {
                    match rec.record() {
                        Ok(n) => pending_notes.extend(n),
                        Err(e) => {
                            reply.send(Reply {
                                ok: false, left: Vec::new(),
                                notes: Vec::new(),
                                error: Some(format!("could not record the mount, so it stays mounted: {e:#}")),
                            });
                            continue;
                        }
                    }
                    match fuse_unmount(dir, false) {
                        Ok(()) => unmounting = Some(Some(reply)),
                        Err(e) => {
                            reply.send(Reply {
                                ok: false, left: Vec::new(),
                                notes: std::mem::take(&mut pending_notes),
                                error: Some(format!(
                                    "{} is busy ({e}); its edits are recorded, but it stays mounted. Close the files open there \
                                     and `cd` out of it, then run `vl ws unmount {ws}` again",
                                    dir.display()
                                )),
                            });
                        }
                    }
                }
                _ => {
                    reply.send(Reply {
                        ok: false, left: Vec::new(),
                        notes: Vec::new(),
                        error: Some(format!("the mount is {}", if unmounting.is_some() { "being unmounted" } else { "busy" })),
                    });
                }
            },
            Ok(Msg::Ended) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let signals = SIGNALS.load(Ordering::SeqCst);
        if signals > signals_seen {
            signals_seen = signals;
            match rec.record() {
                Ok(n) => pending_notes.extend(n),
                Err(e) => eprintln!("could not record the mount: {e:#}"),
            }
            match fuse_unmount(dir, signals > 1) {
                Ok(()) => {
                    unmounting.get_or_insert(None);
                }
                Err(e) => eprintln!(
                    "{} is busy ({e}); it stays mounted. Close what is open there, or signal again to detach it lazily",
                    dir.display()
                ),
            }
        }
        if unmounting.is_some() {
            continue;
        }
        if rec.orphaned {
            let _ = fuse_unmount(dir, true);
            unmounting = Some(None);
            continue;
        }
        if last_follow.elapsed() >= FOLLOW_EVERY {
            last_follow = Instant::now();
            let due = every.is_some_and(|e| last_record.elapsed() >= e);
            let r = if due {
                last_record = Instant::now();
                rec.record()
            } else {
                follow_only(&mut rec)
            };
            match r {
                Ok(n) => {
                    for line in n {
                        eprintln!("{line}");
                    }
                }
                Err(e) => eprintln!("could not record the mount: {e:#}"),
            }
        }
    }
    drop(session);
    let mut out = pending_notes;
    let result = rec.record().and_then(|n| {
        out.extend(n);
        rec.finish(&mut out)
    });
    let _ = std::fs::remove_file(&socket);
    if let Some(parent) = socket.parent().filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("veil-mount-"))) {
        let _ = std::fs::remove_dir(parent);
    }
    let reply = match &result {
        Ok(()) => Reply { ok: true, left: Vec::new(), notes: out.clone(), error: None },
        Err(e) => Reply {
            ok: false, left: Vec::new(),
            notes: out.clone(),
            error: Some(format!("unmounted, but the last recording failed: {e:#}; `vl ws unmount {ws}` retries it")),
        },
    };
    if let Some(Some(tx)) = unmounting {
        tx.send(reply);
    } else {
        for line in &out {
            eprintln!("{line}");
        }
        if let Err(e) = &result {
            eprintln!("could not record the mount: {e:#}");
        }
        eprintln!("Unmounted workspace {ws} from {}", dir.display());
    }
    result.map(|_| std::process::ExitCode::SUCCESS)
}

fn follow_only(rec: &mut Recorder) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let mut repo = open_repo(&rec.root)?;
    match repo.view().workspaces.get(&rec.ws).map(|w| w.wc) {
        None => rec.orphan(&mut repo, &mut notes),
        Some(wc) if wc != rec.state.base()? => rec.follow(&mut repo, wc, &mut notes)?,
        Some(_) => rec.refresh(&repo)?,
    }
    Ok(notes)
}

struct Session {
    #[cfg_attr(not(vl_fuse), allow(dead_code))]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(vl_fuse)]
fn mount_fs(fs: Arc<MountFs>, dir: &Path, ws: &str, upper: &Path, tx: mpsc::Sender<Msg>) -> Result<Session> {
    let session = fuse::mount(fs, dir, ws, upper).with_context(|| {
        format!(
            "could not mount at {} (FUSE needs /dev/fuse and fusermount3, or macFUSE on macOS)",
            dir.display()
        )
    })?;
    struct Ended(mpsc::Sender<Msg>);
    impl Drop for Ended {
        fn drop(&mut self) {
            let _ = self.0.send(Msg::Ended);
        }
    }
    let thread = std::thread::spawn(move || {
        let _ended = Ended(tx);
        if let Err(e) = session.run() {
            eprintln!("the FUSE session ended with an error: {e}");
        }
    });
    Ok(Session { thread: Some(thread) })
}

#[cfg(not(vl_fuse))]
fn mount_fs(_: Arc<MountFs>, _: &Path, _: &str, _: &Path, _: mpsc::Sender<Msg>) -> Result<Session> {
    bail!("this vl was built without FUSE support")
}

/// `vl ws unmount NAME`.
pub fn cmd_unmount(ctx: &mut Ctx, ws: &str) -> Result<()> {
    let paths = Paths::new(&ctx.root, ws);
    let Some(st) = paths.load_state()? else {
        bail!("workspace '{}' is not mounted", safe(ws));
    };
    if let Some(r) = request(&st, "unmount", Duration::from_secs(600)) {
        let r = r?;
        for n in &r.notes {
            eprintln!("{n}");
        }
        if let Some(e) = r.error {
            bail!(e);
        }
        println!(
            "Unmounted workspace {} from {}",
            bold(ws),
            st.mountpoint.map(|m| m.display().to_string()).unwrap_or_default()
        );
        return Ok(());
    }
    let Some(_lock) = SandboxLock::try_acquire(&paths.lock)? else {
        bail!(
            "the process serving the mount of workspace '{}' (pid {}) does not answer; stop it (`kill {}`), then run this again",
            safe(ws),
            st.pid.unwrap_or(0),
            st.pid.unwrap_or(0)
        );
    };
    let Some(mp) = st.mountpoint.clone() else {
        let kept = paths.upper_files()?.len();
        bail!(
            "workspace '{}' is not mounted{}",
            safe(ws),
            if kept > 0 { format!(" (it keeps {kept} local file(s) from earlier mounts in {})", paths.upper.display()) } else { String::new() }
        );
    };
    if is_mounted(&mp) {
        fuse_unmount(&mp, true).map_err(|e| anyhow!("could not detach the dead mount at {}: {e}", mp.display()))?;
        eprintln!("Detached the mount at {} (its process had died)", mp.display());
    }
    if let Some(sock) = &st.socket {
        let _ = std::fs::remove_file(sock);
    }
    let mut rec = Recorder::open(&ctx.root, ws)?;
    let from_exec = st.exec_parent().is_some();
    let mut notes = if from_exec { rec.record_exec(None)?.0 } else { rec.record()? };
    rec.finish(&mut notes)?;
    for n in &notes {
        eprintln!("{n}");
    }
    println!("Recovered the mount of workspace {} from {} and recorded its edits", bold(ws), mp.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn mountinfo_escapes() {
        assert_eq!(unescape_mountinfo("/home/a\\040b"), "/home/a b");
        assert_eq!(unescape_mountinfo("/x\\134y"), "/x\\y");
        assert_eq!(unescape_mountinfo("/plain"), "/plain");
        assert_eq!(unescape_mountinfo("/end\\04"), "/end\\04");
    }

    #[test]
    fn state_round_trips_and_whiteouts_survive_a_torn_line() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::new(tmp.path(), "agent");
        private_dir(&paths.dir).unwrap();
        let st = State {
            version: STATE_VERSION,
            workspace: "agent".into(),
            base: ObjectId::hash(b"x").hex(),
            mountpoint: Some("/mnt/a".into()),
            pid: Some(7),
            boot: Some("boot-id".into()),
            socket: Some("/tmp/control".into()),
            exec_parent: None,
        };
        paths.save_state(&st).unwrap();
        let back = paths.load_state().unwrap().unwrap();
        assert_eq!(back.version, STATE_VERSION);
        assert_eq!(back.workspace, st.workspace);
        assert_eq!(back.base().unwrap(), ObjectId::hash(b"x"));
        assert_eq!(back.mountpoint, st.mountpoint);
        assert_eq!(back.pid, st.pid);
        assert_eq!(back.boot, st.boot);
        assert_eq!(back.socket, st.socket);
        assert!(back.exec_parent.is_none());
        let mut j = DiskJournal { paths: paths.clone() };
        j.whiteout(&VPath::new("a b/c").unwrap()).unwrap();
        j.whiteout(&VPath::new("new\nline").unwrap()).unwrap();
        std::fs::OpenOptions::new().append(true).open(&paths.whiteouts).unwrap().write_all(b"\"torn").unwrap();
        assert_eq!(load_paths(&paths.whiteouts).unwrap(), [VPath::new("a b/c").unwrap(), VPath::new("new\nline").unwrap()]);
        j.whiteout(&VPath::new("after").unwrap()).unwrap();
        assert_eq!(load_paths(&paths.whiteouts).unwrap(), [VPath::new("a b/c").unwrap(), VPath::new("new\nline").unwrap(), VPath::new("after").unwrap()]);
        j.rewrite(&[VPath::new("only").unwrap()]).unwrap();
        assert_eq!(load_paths(&paths.whiteouts).unwrap(), [VPath::new("only").unwrap()]);
    }

    #[test]
    fn only_marked_exec_mounts_are_recovered_as_temporary() {
        let parent = PathBuf::from("/tmp/veil-ws-mnt-personal");
        let mut st: State = serde_json::from_value(serde_json::json!({
            "version": 1, "workspace": "agent", "base": ObjectId::hash(b"x").hex(),
            "mountpoint": parent.join("files"),
        })).unwrap();
        assert!(st.exec_parent().is_none(), "manual and legacy mounts have no marker");
        st.exec_parent = Some(PathBuf::from("/tmp/veil-ws-mnt-other"));
        assert!(st.exec_parent().is_none());
        let parent = PathBuf::from("/tmp/veil-ws-mnt-42-0123456789ab");
        st.mountpoint = Some(parent.join("files"));
        st.exec_parent = Some(parent.clone());
        let back: State = serde_json::from_slice(&serde_json::to_vec(&st).unwrap()).unwrap();
        assert_eq!(back.exec_parent(), Some(parent.as_path()));
    }

    #[test]
    fn workspace_removal_checks_links_and_propagates_overlay_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::new(tmp.path(), "agent");
        private_dir(&paths.upper).unwrap();
        std::os::unix::fs::symlink("missing", paths.upper.join("link")).unwrap();
        assert!(check_removable(tmp.path(), "agent", false).unwrap_err().to_string().contains("link"));
        assert!(check_removable(tmp.path(), "agent", true).unwrap());
        std::fs::remove_file(paths.upper.join("link")).unwrap();
        std::fs::remove_dir(&paths.upper).unwrap();
        std::fs::write(&paths.upper, b"unexpected").unwrap();
        assert!(check_removable(tmp.path(), "agent", false).is_err());
    }

    #[test]
    fn link_conflicts_compare_targets_even_inside_directories() {
        use veil_core::vfs::MemoryBackend;
        let (a, b) = (MemoryBackend::new(), MemoryBackend::new());
        let dir = VPath::new("d").unwrap();
        let link = dir.join("link");
        a.write_link(&link, b"old").unwrap();
        b.write_link(&link, b"new").unwrap();
        assert!(!agrees(&a, &b, &link));
        assert!(!agrees(&a, &b, &dir));
        b.write_link(&link, b"old").unwrap();
        assert!(agrees(&a, &b, &link));
        assert!(agrees(&a, &b, &dir));
    }

    #[test]
    fn mountpoints_inside_the_project_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        assert!(mountpoint(&root, &root.join("sub")).is_err());
        assert!(mountpoint(&root, &root.join("new/dir")).is_err());
        let err = mountpoint(&root, tmp.path()).unwrap_err().to_string();
        assert!(err.contains("project directory"), "the project inside the mountpoint: {err}");
        let ok = mountpoint(&root, &tmp.path().join("mnt")).unwrap();
        assert!(ok.is_absolute() && ok.is_dir());
        std::fs::write(ok.join("f"), "x").unwrap();
        assert!(mountpoint(&root, &ok).is_err(), "not empty");
        let other = tmp.path().join("other");
        std::fs::create_dir_all(other.join(".veil")).unwrap();
        assert!(mountpoint(&root, &other.join("a/b/mnt")).is_err());
        let nested = tmp.path().join("plain/vendor");
        std::fs::create_dir_all(nested.join(".VEIL")).unwrap();
        assert!(mountpoint(&root, &nested.join("mnt")).is_err());
        assert!(mountpoint(&root, &tmp.path().join("plain/mnt")).is_ok());
    }

    const CHILD_DONE: &str = "recorder child assertions completed";

    fn run_recorder_child(home: &Path, env: &str, value: impl AsRef<std::ffi::OsStr>) {
        let test = std::thread::current();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test.name().unwrap(), "--nocapture"])
            .env("VEIL_HOME", home)
            .env(env, value)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stderr.lines().any(|line| line == CHILD_DONE),
            "recorder child failed or did not run ({}):\n{}\n{stderr}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bug_2650_recorder_keeps_memory_bounded_and_still_quarantines_copied_secrets() {
        const CHILD_ENV: &str = "VEIL_TEST_BUG_2650_RECORDER_CHILD";
        let self_hwm_mib = || -> u64 {
            let s = std::fs::read_to_string("/proc/self/status").unwrap();
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap()
                / 1024
        };
        let fs_put = |fs: &MountFs, path: &str, data: &[u8]| {
            let vp = VPath::new(path).unwrap();
            let parent = fs.test_ino(vp.parent().unwrap().as_str()).unwrap();
            let name = std::ffi::OsStr::new(vp.file_name());
            let fh = match fs.lookup(parent, name) {
                Ok(attr) => fs.open(attr.ino, true, true).unwrap(),
                Err(_) => fs.create(parent, name, false, false).unwrap().1,
            };
            fs.write(fh, 0, data).unwrap();
            fs.flush(fh).unwrap();
            fs.release(fh).unwrap();
        };
        if let Ok(proj_str) = std::env::var(CHILD_ENV) {
            let proj = PathBuf::from(proj_str);
            let mut rec = Recorder::open(&proj, "view").unwrap();
            assert!(rec.record().unwrap().is_empty());
            let start = self_hwm_mib();

            for body in [b"edited\n".as_slice(), b"edited twice\n".as_slice()] {
                fs_put(&rec.fs, "README.md", body);
                let notes = rec.record().unwrap();
                assert!(notes.iter().any(|n| n.starts_with("Recorded ")), "{notes:?}");
            }
            let peak = self_hwm_mib();
            assert!(
                peak < start + 64,
                "recording edits beside a 4 MiB sealed file grew Recorder VmHWM from {start} to {peak} MiB"
            );

            let plan = rec.fs.test_cat("internal/.env.plan", 64 << 10).unwrap();
            let extra = rec.fs.test_cat("internal/.env.extra", 64 << 10).unwrap();
            let extra_str = std::str::from_utf8(&extra).unwrap();
            let long_line = extra_str.lines().next().unwrap();
            fs_put(&rec.fs, "leak_whole.txt", &plan);
            fs_put(&rec.fs, "leak_line.txt", format!("prefix {long_line} suffix\n").as_bytes());
            fs_put(&rec.fs, "leak_short.txt", b"copied sk-live-shortSecretValue99 here\n");
            let mut edited_plan = plan;
            edited_plan.extend_from_slice(b"\n");
            fs_put(&rec.fs, "internal/.env.plan", &edited_plan);
            let _ = rec.record().unwrap();
            let q: Vec<&str> = rec.report.quarantined.iter().map(|f| f.0.as_str()).collect();
            assert!(q.contains(&"leak_whole.txt"), "4 MiB secret copy missed: {q:?}");
            assert!(q.contains(&"leak_line.txt"), "2 KiB line secret copy missed: {q:?}");
            assert!(q.contains(&"leak_short.txt"), "short secret copy missed: {q:?}");
            assert!(!q.contains(&"internal/.env.plan"), "in-place edit of sealed file quarantined: {q:?}");
            std::eprintln!("{CHILD_DONE}");
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("veil-home");
        std::fs::create_dir_all(&home).unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join("internal")).unwrap();
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut plan = String::with_capacity(4 << 20);
        while plan.len() < 4 << 20 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            plan.push_str(&format!("{x:016x}"));
        }
        let long_tok: String = (0..128).map(|i| format!("{:016x}", x.wrapping_add(i))).collect(); // 2048 hex chars (> 1 KiB)
        std::fs::write(proj.join("README.md"), "hello\n").unwrap();
        std::fs::write(
            proj.join(veil_core::policy::POLICY_FILE),
            "internal/.env.plan cloak team\ninternal/.env.extra cloak team\n",
        )
        .unwrap();
        std::fs::write(proj.join("internal/.env.plan"), &plan).unwrap();
        std::fs::write(
            proj.join("internal/.env.extra"),
            format!("{long_tok}\nAPI_KEY=sk-live-shortSecretValue99\n"),
        )
        .unwrap();
        drop(plan);

        let id = veil_core::identity::Identity::generate("kittu");
        std::fs::write(home.join("identity.json"), id.to_json()).unwrap();
        let user = crate::ctx::user_for(&id);
        let fs = Arc::new(DiskBackend::new(&proj));
        let mut repo = Repo::init(fs.clone(), Some(id), &user).unwrap();
        if repo.keys().ring_state("team").unwrap().is_none() {
            repo.keys().create_scope("team").unwrap();
        }
        repo.snapshot_workspace("default", &*fs).unwrap();
        let committed = repo.commit("default", "initial", false).unwrap();
        repo.set_tag("main", committed.committed, false).unwrap();
        repo.create_workspace("view", vec![committed.committed]).unwrap();
        drop(repo);

        run_recorder_child(&home, CHILD_ENV, &proj);
    }

    #[test]
    fn bug_2650_recorder_fails_closed_at_16_mib_guard_limit() {
        const CHILD_ENV: &str = "VEIL_TEST_BUG_2650_LIMIT_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().join("veil-home");
            std::fs::create_dir_all(&home).unwrap();
            run_recorder_child(&home, CHILD_ENV, "1");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join("internal")).unwrap();
        std::fs::write(proj.join("README.md"), "hello\n").unwrap();
        std::fs::write(proj.join("control.txt"), "lower only\n").unwrap();

        let id = crate::ctx::load_identity().unwrap();
        let user = crate::ctx::user_for(&id);
        let fs = Arc::new(DiskBackend::new(&proj));
        let mut repo = Repo::init(fs.clone(), Some(id), &user).unwrap();
        if repo.keys().ring_state("team").unwrap().is_none() {
            repo.keys().create_scope("team").unwrap();
        }
        repo.snapshot_workspace("default", &*fs).unwrap();
        let base = repo.commit("default", "base", false).unwrap().committed;
        repo.create_workspace("live", vec![base]).unwrap();

        let mut live = Recorder::open(&proj, "live").unwrap();
        assert!(live.record().unwrap().is_empty());

        std::fs::write(proj.join(veil_core::policy::POLICY_FILE), "internal/.env.plan cloak team\n").unwrap();
        std::fs::write(proj.join("internal/.env.plan"), vec![b'a'; 17 << 20]).unwrap();
        repo.snapshot_workspace("default", &*fs).unwrap();
        let over = repo.commit("default", "oversize sealed", false).unwrap().committed;
        repo.create_workspace("over", vec![over]).unwrap();

        let err = match Recorder::open(&proj, "over") {
            Ok(_) => panic!("expected Recorder::open to fail closed above 16 MiB"),
            Err(e) => format!("{e:#}"),
        };
        assert!(err.contains("16 MiB limit") && err.contains("internal/.env.plan"), "{err}");
        assert!(Paths::new(&proj, "over").load_state().unwrap().is_none(), "refused open must not leave state.json");

        let readme = live.fs.lookup(1, std::ffi::OsStr::new("README.md")).unwrap();
        let fh = live.fs.open(readme.ino, true, true).unwrap();
        live.fs.write(fh, 0, b"live edit\n").unwrap();
        live.fs.flush(fh).unwrap();
        live.fs.release(fh).unwrap();
        repo.new_change("live", vec![over], "").unwrap();
        let follow_err = format!("{:#}", live.record().unwrap_err());
        assert!(follow_err.contains("16 MiB limit") && follow_err.contains("internal/.env.plan"), "{follow_err}");
        assert_eq!(live.fs.test_cat("control.txt", 64 << 10).unwrap(), b"lower only\n");
        assert_eq!(
            live.fs.lookup(1, std::ffi::OsStr::new("internal")),
            Err(libc::ENOENT),
            "follow() must not switch the lower layer to an unguarded oversize secret"
        );

        std::fs::write(proj.join(veil_core::policy::POLICY_FILE), "internal/.env.plan public\n").unwrap();
        repo.snapshot_workspace("default", &*fs).unwrap();
        let uncloaked = repo.commit("default", "uncloak dump", false).unwrap().committed;
        repo.new_change("live", vec![uncloaked], "").unwrap();
        let notes = live.record().unwrap();
        assert!(notes.iter().any(|n| n.starts_with("Recorded ")), "{notes:?}");
        repo.reload().unwrap();
        let wc = repo.workspace_wc("live").unwrap();
        let tree = repo.snapshot(&wc).unwrap().tree;
        let entry = lookup(repo.store(), &tree, &VPath::new("README.md").unwrap()).unwrap().unwrap();
        assert_eq!(repo.store().read_entry(&entry).unwrap(), b"live edit\n");
        std::eprintln!("{CHILD_DONE}");
    }
}
