//! Transactions: the only way to change a repository's view.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::{
    error::{Result, VeilError},
    id::{ChangeId, ObjectId},
    lock::RepoLock,
    now_millis,
    object::Snapshot,
    oplog::{Operation, RawHeads, View},
    repo::Repo,
    vpath::VPath,
};

const FRESHEN_AFTER_MS: i64 = (crate::gc::DEFAULT_GRACE.as_secs() as i64) * 1000 / 2;

/// The marker a superseded compare-and-swap returns (see [`Transaction::expect_wc`]).
pub(crate) const SUPERSEDED: &str = "the working copy moved while this command ran";

struct MergeCtx {
    /// The views of the merged heads and of the common operations the merge was computed against: a change any of them had inside an unreleased embargo must stay inside it.
    before: Vec<View>,
    /// The merged view and rewrites, before any was dropped.
    view: View,
    rewritten: HashMap<ObjectId, Rewrite>,
    /// Seed of change ids the merge creates, and their timestamp: two processes merging the same heads write the same objects.
    seed: ObjectId,
    timestamp: i64,
    warnings: Vec<String>,
    /// Snapshots the current round left on their old parents, because rebasing them was refused (with why).
    held: Vec<(ObjectId, String)>,
    /// Refs the rebase leaves where they are (`MergePlan::pinned`).
    pinned: BTreeSet<crate::repo::RefKey>,
    /// Snapshots the rebase leaves where they are (`MergePlan::divergent`).
    divergent: BTreeSet<ObjectId>,
    /// Rewrites from shared-history commands an undo, redo or op restore put back in force: applied to the view, not recorded again (`MergePlan::transient`).
    transient: BTreeSet<ObjectId>,
}

struct RestoreCtx {
    pinned: BTreeSet<crate::repo::RefKey>,
    divergent: BTreeSet<ObjectId>,
    transient: BTreeSet<ObjectId>,
}

#[derive(Clone, Debug)]
enum Rewrite {
    Replaced(ObjectId),
    /// Abandoned; children move to these (the abandoned snapshot's parents).
    Abandoned(Vec<ObjectId>),
}

pub struct Transaction<'r> {
    pub(crate) repo: &'r mut Repo,
    pub view: View,
    start_view: View,
    rewritten: HashMap<ObjectId, Rewrite>,
    description: String,
    record_always: bool,
    manual_undo: Option<String>,
    /// The workspace this operation attaches the project directory to (a `ws switch`, its undo or redo): its working copy is fetched ahead.
    attaches: Option<String>,
    undo_of: Option<ObjectId>,
    redo_of: Option<ObjectId>,
    restore_of: Option<ObjectId>,
    /// The repository lock (format ≤ 5, remotes); `None` when lock-free.
    lock: Option<RepoLock>,
    /// The heads this transaction started from: its operation's parents.
    base: Vec<ObjectId>,
    /// The head files read with them (stale ancestors, a stray `op_head`).
    stale: RawHeads,
    /// [`Operation::workspace`].
    workspace: Option<String>,
    /// Working copies this transaction recorded, with the snapshot each pointed at when it started: re-checked at commit.
    expected: Vec<(String, ObjectId)>,
    /// When it started, on the wall clock (threat 14).
    started: i64,
    /// New objects go to a staging directory (format 6, not over a network).
    staging: bool,
    /// Registered for gc's deletion fence (and naming the staging directory) until the transaction ends (BUG-811, [`crate::maintenance`]).
    reg: Option<crate::maintenance::Registration>,
    /// gc deleted objects since the command last read its view: check at commit that what this transaction brought in is still there.
    pub(crate) check_carried: bool,
    merge: Option<MergeCtx>,
    restore: Option<RestoreCtx>,
    done: bool,
    /// The staging directory, kept after the objects' publication for the staged operation ([`STAGED_OP`]); removed when it is published, or when the transaction ends without publishing it.
    kept_dir: Option<VPath>,
    /// [`Transaction::keep_attribution`].
    keep_attribution: bool,
    /// Paths whose sealed entries a command (`vl restore`) carried into the directory it records (BUG-492).
    carried_sealed: HashSet<VPath>,
    /// [`Transaction::drop_ancestor_heads`] ran: the heads it leaves are apart (none descends from another), for the snapshots held when it ran; with the history index's drop count read before its walk ([`crate::settled::record`]).
    settles: Option<u64>,
}

const STAGED_OP: &str = "operation";
const STAGED_HEAD: &str = "head";

impl<'r> Transaction<'r> {
    pub(crate) fn new(repo: &'r mut Repo, description: String, lock: Option<RepoLock>) -> Result<Self> {
        Self::registered(repo, description, lock, None)
    }

    /// [`Transaction::new`], registered (if it stages objects) by `reg`, taken before the caller read the heads it starts from.
    pub(crate) fn registered(
        repo: &'r mut Repo,
        description: String,
        lock: Option<RepoLock>,
        reg: Option<crate::maintenance::Registration>,
    ) -> Result<Self> {
        let staging = repo.stages_objects();
        let reg = match staging {
            true => {
                let reg = match reg {
                    Some(r) => r,
                    None => crate::maintenance::Registration::enter(&repo.store)?,
                };
                repo.store.refresh_packs()?;
                repo.store.begin_tx_staging(reg.tag())?;
                Some(reg)
            }
            false => {
                repo.store.begin_unsynced();
                None
            }
        };
        let view = repo.view.clone();
        let workspace = repo.command_ws.clone();
        Ok(Transaction {
            base: repo.base.clone(),
            stale: repo.raw.clone(),
            started: now_millis(),
            repo,
            start_view: view.clone(),
            view,
            rewritten: HashMap::new(),
            description,
            record_always: false,
            manual_undo: None,
            attaches: None,
            undo_of: None,
            redo_of: None,
            restore_of: None,
            lock,
            workspace,
            expected: Vec::new(),
            staging,
            reg,
            check_carried: false,
            merge: None,
            restore: None,
            done: false,
            kept_dir: None,
            keep_attribution: false,
            carried_sealed: HashSet::new(),
            settles: None,
        })
    }

    /// The merge of the heads `parents` (sorted) into one operation: starts from their merged `view`, applies `rewritten` (the sides' rewrites) at commit, and keeps every change any of `before` had inside an unreleased embargo inside it. Takes no lock: the caller holds it if the repository needs one.
    pub(crate) fn for_merge(repo: &'r mut Repo, parents: Vec<ObjectId>, stale: RawHeads, plan: crate::repo::MergePlan) -> Result<Self> {
        let crate::repo::MergePlan {
            view,
            rewritten,
            transient,
            divergent,
            pinned,
            before,
            timestamp,
            warnings,
        } = plan;
        let n = parents.len();
        let mut tx = Transaction::new(repo, format!("merge {n} concurrent operations"), None)?;
        tx.base = parents;
        tx.stale = stale;
        tx.workspace = None;
        tx.record_always = true;
        let mut seed = Vec::new();
        for p in &tx.base {
            seed.extend_from_slice(&p.0);
        }
        let mut rw = HashMap::new();
        for (old, new) in rewritten {
            let r = match new.as_slice() {
                [] => match tx.repo.exact().snapshot(&old)? {
                    Some(s) => Rewrite::Abandoned(s.parents.clone()),
                    None => continue,
                },
                [one] => Rewrite::Replaced(*one),
                _ => continue,
            };
            rw.insert(old, r);
        }
        tx.view = view.clone();
        tx.start_view = view.clone();
        tx.rewritten = rw.clone();
        tx.merge = Some(MergeCtx {
            before,
            view,
            rewritten: rw,
            seed: ObjectId::hash(&seed),
            timestamp,
            warnings,
            held: Vec::new(),
            pinned,
            divergent,
            transient,
        });
        Ok(tx)
    }

    fn own_retractor(&self) -> Result<Option<crate::repo::Retractor>> {
        use crate::repo::Retractor;
        if let Some(u) = self.undo_of {
            return Ok(Some(Retractor::Undo(u)));
        }
        if let Some(u) = self.redo_of {
            return Ok(Some(Retractor::Redo(u)));
        }
        let target = match self.restore_of {
            Some(t) => Some(t),
            None => self
                .description
                .strip_prefix("restore to operation ")
                .filter(|_| !self.base.is_empty() && self.merge.is_none())
                .and_then(|p| self.repo.ops.resolve_prefix_from(&self.base, p).ok()),
        };
        match target {
            Some(t) => Ok(Some(Retractor::Restore(self.repo.ops.split(&self.base, &[t])?.only_a.into_iter().collect()))),
            None => Ok(None),
        }
    }

    /// Record this operation as one of no particular workspace (tags, remotes, push, pull): `vl undo` in any workspace may undo it.
    pub fn repository_wide(&mut self) {
        self.workspace = None;
    }

    /// This operation attaches the project directory to workspace `ws` (thin clones fetch ahead what it will hold, BUG-1263).
    pub fn attaches(&mut self, ws: &str) {
        self.attaches = Some(ws.to_string());
    }

    /// Record this operation as run for workspace `ws`.
    pub fn for_workspace(&mut self, ws: &str) {
        self.workspace = Some(ws.to_string());
    }

    /// The working copy of `ws` is being recorded from a directory that was materialised from `wc`: commit fails with "superseded" ([`Transaction::is_superseded`]) if an operation that landed since this transaction started moved it.
    pub fn expect_wc(&mut self, ws: &str, wc: ObjectId) {
        self.expected.push((ws.to_string(), wc));
    }

    /// Is `e` the error of a superseded [`Transaction::expect_wc`]?
    pub fn is_superseded(e: &VeilError) -> bool {
        matches!(e, VeilError::Repo(m) if m.starts_with(SUPERSEDED))
    }

    #[doc(hidden)]
    /// Pretend this transaction started `ms` earlier (tests of threat 14).
    pub fn backdate(&mut self, ms: i64) {
        self.started -= ms;
    }

    pub fn repo(&self) -> &Repo {
        self.repo
    }

    pub fn set_description(&mut self, d: impl Into<String>) {
        self.description = d.into();
    }

    /// Record an operation even if the view did not change (e.g. embargo release, which changes shared metadata rather than the view).
    pub fn record_always(&mut self) {
        self.record_always = true;
    }

    /// Record this operation (even with an unchanged view) as one whose effect `vl undo` cannot reach: `how` says how to reverse it by hand (see [`crate::oplog::Operation::manual_undo`]).
    pub fn manual_undo(&mut self, how: impl Into<String>) {
        self.record_always = true;
        self.manual_undo = Some(how.into());
    }

    /// Record this operation as the undo of operation `op` (see [`crate::oplog::Operation::undo_of`]).
    pub fn undo_of(&mut self, op: ObjectId) {
        self.record_always = true;
        self.undo_of = Some(op);
    }

    /// Record this operation as the redo that reverts the undo `op` (see [`crate::oplog::Operation::redo_of`]).
    pub fn redo_of(&mut self, op: ObjectId) {
        self.record_always = true;
        self.redo_of = Some(op);
    }

    /// Record this operation as the restore of operation `op`'s view (see [`crate::oplog::Operation::restore_of`]).
    pub fn restore_of(&mut self, op: ObjectId) {
        self.record_always = true;
        self.restore_of = Some(op);
    }

    pub fn add_head(&mut self, id: ObjectId) -> Result<()> {
        let s = self.repo.snapshot(&id)?;
        for p in &s.parents {
            self.view.heads.remove(p);
        }
        self.view.heads.insert(id);
        Ok(())
    }

    /// Sign `snap` as produced by this repository's identity (or strip any stale signature when there is no identity). Every snapshot a transaction writes passes through here, so whoever *produced* a snapshot is its signer, including when the auto-rebase rewrites a snapshot somebody else authored.
    pub(crate) fn signed(&self, snap: &Snapshot) -> Snapshot {
        self.sign(snap)
    }

    fn sign(&self, snap: &Snapshot) -> Snapshot {
        let mut s = snap.clone();
        match self.repo.identity() {
            Some(id) => s.sign(id),
            None => s.signature = None,
        }
        s
    }

    /// `snap` with its conflict index brought up to date (repository format 4, see [`crate::conflict::index_conflicts`]): every conflict entry of its tree, plus the older kinds of conflict the operation carried, less those resolved since the snapshot it was derived from (the one it rewrites, else its first parent). Below format 4 the list is the operation's, unchanged.
    pub(crate) fn indexed(&self, snap: Snapshot) -> Result<Snapshot> {
        let store = &self.repo.store;
        if store.format() < crate::object::CONFLICT_REPO_FORMAT {
            return Ok(snap);
        }
        let mut s = snap;
        let tolerated = |e: &VeilError| {
            e.is_unreadable() || e.is_not_found() || matches!(e, VeilError::Corrupt(..) | VeilError::Json(_) | VeilError::Unsupported(_))
        };
        self.reconcile_sealing(&mut s, &tolerated)?;
        let from = s.predecessors.first().or(s.parents.first()).copied();
        let base = match from {
            Some(id) => self.repo.exact().snapshot(&id).ok().flatten(),
            None => None,
        };
        let base = base.as_ref().map(|b| (&b.tree, b.conflicts.as_slice()));
        match crate::conflict::index_conflicts(store, &s.tree, &s.conflicts, base) {
            Ok(list) => s.conflicts = list,
            Err(e) if tolerated(&e) => {}
            Err(e) => return Err(e),
        }
        Ok(s)
    }

    fn reconcile_sealing(&self, s: &mut Snapshot, tolerated: &impl Fn(&VeilError) -> bool) -> Result<()> {
        use crate::object::{EntryKind, TermKind, TreeEntry, Visibility};
        use crate::policy::{Policy, Tier};
        let store = &self.repo.store;
        if store.format() < crate::repo::ONLY_SECRETS_REPO_FORMAT || s.parents.is_empty() {
            return Ok(());
        }
        let Some(first_parent) = self.repo.exact().snapshot(&s.parents[0]).ok().flatten() else {
            return Ok(());
        };
        let changes = match crate::tree::diff_trees_hiding(store, Some(&first_parent.tree), Some(&s.tree)) {
            Ok((c, _refused)) => c,
            Err(e) if tolerated(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        let has_candidate = changes.iter().any(|c| {
            let Some(e) = &c.new else { return false };
            if crate::policy::seals_secret(c.path.as_str()) {
                return false;
            }
            (e.kind.holds_blob() && matches!(e.visibility, Visibility::Cloaked { .. }))
                || (e.kind == EntryKind::Conflict
                    && store
                        .conflict(&e.id)
                        .ok()
                        .is_some_and(|cf| cf.adds.iter().chain(&cf.removes).flatten().any(|t| matches!(t.visibility, Visibility::Cloaked { .. }))))
        });
        if !has_candidate {
            return Ok(());
        }
        let sealed_in_a_parent = |path: &VPath| -> bool {
            if self.carried_sealed.contains(path) {
                return true;
            }
            for p in &s.parents {
                let Some(ps) = self.repo.exact().snapshot(p).ok().flatten() else { continue };
                let Some(pe) = crate::tree::lookup(store, &ps.tree, path).ok().flatten() else { continue };
                let has_sealed = match pe.kind {
                    EntryKind::Conflict => store
                        .conflict(&pe.id)
                        .ok()
                        .is_some_and(|cf| cf.adds.iter().chain(&cf.removes).flatten().any(|t| !t.visibility.is_public())),
                    _ => !pe.visibility.is_public(),
                };
                if has_sealed {
                    return true;
                }
            }
            false
        };
        let moved_away = |scope: &str| -> bool {
            changes.iter().any(|o| {
                o.new.is_none()
                    && o.old
                        .as_ref()
                        .is_some_and(|e| matches!(&e.visibility, Visibility::Cloaked { scope: sc } if sc == scope))
            })
        };
        let initial_tree = s.tree;
        let policy_cache: std::cell::OnceCell<Policy> = std::cell::OnceCell::new();
        let load_policy = || -> Result<&Policy> {
            if let Some(pol) = policy_cache.get() {
                return Ok(pol);
            }
            let accepted = crate::policy::load_accepted(&*self.repo.backend).ok().flatten();
            let (mut pol, _) = crate::policy::load_from_tree_or_accepted(store, &initial_tree, self.repo.backend.name_folding(), accepted.as_deref())?;
            if let Some(acc) = accepted.as_deref() {
                pol = pol.guarded_by(Policy::parse(&String::from_utf8_lossy(acc)));
            }
            let _ = policy_cache.set(pol);
            Ok(policy_cache.get().expect("just set"))
        };
        let plain_for = |path: &VPath, kind: EntryKind, id: &ObjectId, pol: &Policy| -> Result<Option<Option<(ObjectId, u64)>>> {
            let plain = match store.read_blob(id) {
                Ok(b) => b,
                Err(err) if tolerated(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let class = match kind {
                EntryKind::Symlink => pol.classify_link(path),
                _ => pol.classify(path, false),
            };
            match class.tier {
                Tier::Public => {
                    if !class.allow_secrets {
                        if let Some(f) = crate::secrets::scan(&plain).first() {
                            return Err(VeilError::Policy(format!(
                                "'{path}' looks like it holds a secret ({}, line {}): put secrets in a secret file such as .env, which Veil encrypts",
                                f.rule, f.line
                            )));
                        }
                    }
                    let pub_id = store.store_file(&plain, &Visibility::Public)?;
                    Ok(Some(Some((pub_id, plain.len() as u64))))
                }
                Tier::Isolated | Tier::Ignored => Ok(Some(None)),
                Tier::Cloaked(_) => Ok(None),
            }
        };
        for c in &changes {
            let Some(e) = &c.new else { continue };
            if crate::policy::seals_secret(c.path.as_str()) {
                continue;
            }
            if e.kind.holds_blob() {
                let Visibility::Cloaked { scope } = &e.visibility else { continue };
                let ok = crate::policy::sealed_secret::<std::convert::Infallible>(
                    c.path.as_str(),
                    scope,
                    false,
                    |_| Ok(sealed_in_a_parent(&c.path)),
                    |_| Ok(moved_away(scope)),
                )
                .unwrap_or(false);
                if ok {
                    continue;
                }
                let pol = load_policy()?;
                let Some(next) = plain_for(&c.path, e.kind, &e.id, pol)? else { continue };
                let replacement = next.map(|(pub_id, size)| TreeEntry {
                    id: pub_id,
                    visibility: Visibility::Public,
                    size,
                    ..e.clone()
                });
                s.tree = crate::conflict::set_entry(store, &s.tree, &c.path, replacement)?;
            } else if e.kind == EntryKind::Conflict && !sealed_in_a_parent(&c.path) {
                let Ok(mut cf) = store.conflict(&e.id) else { continue };
                let mut touched = false;
                for slot in cf.adds.iter_mut().chain(cf.removes.iter_mut()) {
                    let Some(t) = slot.as_mut() else { continue };
                    let Visibility::Cloaked { scope } = &t.visibility else { continue };
                    if moved_away(scope.as_str()) {
                        continue;
                    }
                    let pol = load_policy()?;
                    let kind = match t.kind {
                        TermKind::Symlink => EntryKind::Symlink,
                        TermKind::File => EntryKind::File,
                    };
                    let Some(next) = plain_for(&c.path, kind, &t.id, pol)? else { continue };
                    touched = true;
                    match next {
                        Some((pub_id, size)) => {
                            t.id = pub_id;
                            t.size = size;
                            t.visibility = Visibility::Public;
                        }
                        None => *slot = None,
                    }
                }
                if touched {
                    let merge = crate::conflict::Merge::of_conflict(cf).simplify();
                    let replacement = match merge.trivial() {
                        Some(Some(t)) => Some(t.entry(&e.name)),
                        Some(None) => None,
                        None => match merge.into_conflict()? {
                            Some(nc) => Some(TreeEntry::conflict(&e.name, store.put_conflict(&nc)?)),
                            None => None,
                        },
                    };
                    s.tree = crate::conflict::set_entry(store, &s.tree, &c.path, replacement)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn carry_entries(&mut self, carried: &[(VPath, crate::object::TreeEntry)]) {
        use crate::object::EntryKind;
        let store = &self.repo.store;
        for (path, e) in carried {
            let has_sealed = match e.kind {
                EntryKind::Conflict => store
                    .conflict(&e.id)
                    .ok()
                    .is_some_and(|cf| cf.adds.iter().chain(&cf.removes).flatten().any(|t| !t.visibility.is_public())),
                _ => !e.visibility.is_public(),
            };
            if has_sealed {
                self.carried_sealed.insert(path.clone());
            }
        }
    }

    /// Snapshots this transaction writes keep their own attribution instead of taking the process's ([`Repo::set_attribution`]): a rebase or a duplicate moves or copies someone's change, it does not produce its content.
    pub fn keep_attribution(&mut self) {
        self.keep_attribution = true;
    }

    fn stamped(&self, mut snap: Snapshot) -> Snapshot {
        let Some(a) = self.repo.attribution() else { return snap };
        if self.keep_attribution || snap.abandoned.is_some() {
            return snap;
        }
        let empty = snap.description.as_str().is_empty()
            && match snap.parents.as_slice() {
                [] => true,
                [p] => self.repo.snapshot(p).is_ok_and(|ps| ps.tree == snap.tree),
                _ => false,
            };
        if !empty {
            snap.agent = Some(a.clone());
        }
        snap
    }

    fn check_parents(&self, snap: &Snapshot) -> Result<()> {
        for p in &snap.parents {
            if self.repo.snapshot(p).is_ok_and(|s| s.abandoned.is_some()) {
                return Err(VeilError::repo(format!(
                    "{} is an abandoned attempt (`vl attempt drop`): nothing is built on it",
                    p.short()
                )));
            }
        }
        Ok(())
    }

    pub fn write_snapshot(&mut self, snap: &Snapshot) -> Result<ObjectId> {
        self.check_parents(snap)?;
        let snap = self.stamped(self.indexed(snap.clone())?);
        let signed = self.sign(&snap);
        let id = self.repo.store.put_snapshot(&signed)?;
        self.add_head(id)?;
        Ok(id)
    }

    /// Create a new change on top of `parents` (merging them if several). Sealed secrets it inherits stay sealed: the builder never moves sealed content to a wider audience (see `builder.rs`).
    pub fn new_change(&mut self, parents: Vec<ObjectId>, description: &str) -> Result<ObjectId> {
        let parents = dedup_parents(parents);
        let merged = self.repo.parents_tree(&parents)?;
        let conflicts = merged.conflicts.iter().map(|p| p.to_string()).collect();
        let (change_id, timestamp) = match &self.merge {
            Some(m) => {
                let mut seed = m.seed.0.to_vec();
                for p in &parents {
                    seed.extend_from_slice(&p.0);
                }
                seed.extend_from_slice(description.as_bytes());
                let h = ObjectId::hash(&seed);
                let mut id = [0u8; 16];
                id.copy_from_slice(&h.0[..16]);
                (ChangeId(id), m.timestamp)
            }
            None => (ChangeId::random(), now_millis()),
        };
        let snap = Snapshot {
            parents,
            change_id,
            tree: merged.tree,
            description: crate::object::Text::Plain(description.to_string()),
            author: self.repo.user.clone(),
            timestamp,
            predecessors: vec![],
            conflicts,
            embargo: None,
            agent: None,
            abandoned: None,
            attempts: vec![],
            signature: None,
        };
        self.write_snapshot(&snap)
    }

    fn release_parents(&mut self, old_parents: &[ObjectId], new_parents: &[ObjectId]) -> Result<()> {
        for p in old_parents {
            if !new_parents.contains(p) && self.repo.exact().snapshot(p)?.is_some_and(|s| s.abandoned.is_none()) {
                self.view.heads.insert(*p);
            }
        }
        Ok(())
    }

    /// Drop any head in `self.view.heads` that another head already descends from, keeping `heads` the maximal tips of the visible DAG.
    pub(crate) fn drop_ancestor_heads(&mut self) -> Result<()> {
        self.settles = Some(self.repo.graph_voids());
        if self.view.heads.len() <= 1 {
            return Ok(());
        }
        let candidates: HashSet<ObjectId> = self.view.heads.iter().copied().collect();
        let mut parent_roots = Vec::new();
        for h in &self.view.heads {
            if let Some(s) = self.repo.held().snapshot(h)? {
                parent_roots.extend(s.parents.iter().copied());
            }
        }
        if parent_roots.is_empty() {
            return Ok(());
        }
        let (tips, under) = self.settled_heads()?;
        let redundant = self.repo.held().reachable_among_tips(parent_roots, &candidates, &tips, &under)?;
        for h in redundant {
            self.view.heads.remove(&h);
        }
        Ok(())
    }

    fn settled_heads(&self) -> Result<(HashSet<ObjectId>, HashSet<ObjectId>)> {
        let unknown = || Ok((HashSet::new(), HashSet::new()));
        if self.merge.is_some() || self.base.len() != 1 || self.repo.store.is_partial() {
            return unknown();
        }
        let Some(op) = self.repo.ops.try_get(&self.base[0]).ok().flatten() else { return unknown() };
        if op.parents.len() > 1 || op.view.heads != self.start_view.heads {
            return unknown();
        }
        if !crate::settled::still_apart(self.repo, &self.base[0]) {
            return unknown();
        }
        let tips: HashSet<ObjectId> = self.start_view.heads.iter().copied().collect();
        let mut under = HashSet::new();
        for h in &tips {
            if let Ok(Some(s)) = self.repo.held().snapshot(h) {
                under.extend(s.parents.iter().copied());
            }
        }
        Ok((tips, under))
    }

    fn rebase_attempts(&self, attempts: &[ObjectId], new_parents: &[ObjectId], change_id: ChangeId) -> Result<Vec<ObjectId>> {
        use crate::object::EntryKind;
        if attempts.is_empty() {
            return Ok(Vec::new());
        }
        let store = &self.repo.store;
        let mut out = Vec::with_capacity(attempts.len());
        for a in attempts {
            let att = self.repo.snapshot(a)?;
            let id = if att.parents == new_parents && att.change_id == change_id {
                *a
            } else {
                let (tree, extra_conflicts) = if att.parents == new_parents {
                    (att.tree, Vec::new())
                } else {
                    let old_base = self.repo.parents_tree(&att.parents)?.tree;
                    let new_base = self.repo.parents_tree(new_parents)?.tree;
                    let merged = self.repo.rebase_tree(&att.parents, new_parents, att.tree)?;
                    let mut tree = merged.tree;
                    let mut extra = Vec::new();
                    for c in merged.conflicts {
                        let te = crate::tree::lookup(store, &tree, &c)?;
                        let be = crate::tree::lookup(store, &old_base, &c)?;
                        let ne = crate::tree::lookup(store, &new_base, &c)?;
                        let dirs = (te.filter(|e| e.kind == EntryKind::Dir), be.filter(|e| e.kind == EntryKind::Dir));
                        if let (Some(te), Some(be)) = dirs {
                            if ne.as_ref().is_none_or(|e| e.kind != EntryKind::Dir) {
                                let (files, _) = crate::tree::walk_files_hiding(store, &te.id)?;
                                for (rel, leaf) in files {
                                    let mut full = c.clone();
                                    for comp in rel.components() {
                                        full = full.join(comp);
                                    }
                                    let b_leaf = crate::tree::lookup(store, &be.id, &rel)?;
                                    if b_leaf.as_ref().is_some_and(|bl| bl.same_content(&leaf)) {
                                        tree = crate::conflict::set_entry(store, &tree, &full, None)?;
                                    } else if ne.is_none() && b_leaf.is_some() {
                                        extra.push(full);
                                    }
                                }
                                if ne.is_some() && crate::tree::lookup(store, &tree, &c)?.is_some() {
                                    extra.push(c);
                                }
                                continue;
                            }
                        }
                        extra.push(c);
                    }
                    (tree, extra)
                };
                let mut conflicts: BTreeSet<String> = att
                    .conflicts
                    .iter()
                    .filter(|p| VPath::new(p).ok().and_then(|vp| crate::tree::lookup(store, &tree, &vp).ok().flatten()).is_some())
                    .cloned()
                    .collect();
                conflicts.extend(extra_conflicts.iter().map(|c| c.to_string()));
                let mut na = (*att).clone();
                na.change_id = change_id;
                na.parents = new_parents.to_vec();
                na.tree = tree;
                na.predecessors = vec![*a];
                na.conflicts = conflicts.into_iter().collect();
                let na = self.indexed(na)?;
                store.put_snapshot(&self.sign(&na))?
            };
            if !out.contains(&id) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Replace `old` with `new` (same change, new content/metadata).
    pub fn rewrite(&mut self, old: ObjectId, mut new: Snapshot) -> Result<ObjectId> {
        if old == self.repo.root_id {
            return Err(VeilError::repo("the root snapshot cannot be rewritten"));
        }
        let prev = self.repo.snapshot(&old)?;
        self.check_parents(&new)?;
        new.attempts = self.rebase_attempts(&new.attempts, &new.parents, new.change_id)?;
        let new = self.stamped(self.indexed(new)?);
        let mut same = new.clone();
        same.predecessors = prev.predecessors.clone();
        same.timestamp = prev.timestamp;
        same.signature = None;
        if prev.unsigned_id() == same.unsigned_id() {
            return Ok(old);
        }
        let id = self.repo.store.put_snapshot(&self.sign(&new))?;
        self.rewritten.insert(old, Rewrite::Replaced(id));
        self.view.heads.remove(&old);
        self.release_parents(&prev.parents, &new.parents)?;
        self.add_head(id)?;
        Ok(id)
    }

    /// Record that `old` was superseded by `new`, a snapshot this repository already holds: the same change as the server landed it (BUG-1910). `old` leaves the view as any rewritten version of a change does (it stays in the change's history and resolves by its id), and what stands on it (changes, tags, working copies) follows at commit.
    pub fn supersede(&mut self, old: ObjectId, new: ObjectId) -> Result<()> {
        if old == new {
            return Ok(());
        }
        if old == self.repo.root_id {
            return Err(VeilError::repo("the root snapshot cannot be rewritten"));
        }
        let prev = self.repo.snapshot(&old)?;
        let now = self.repo.snapshot(&new)?;
        self.rewritten.insert(old, Rewrite::Replaced(new));
        self.view.heads.remove(&old);
        self.release_parents(&prev.parents, &now.parents)?;
        self.add_head(new)?;
        Ok(())
    }

    /// Move this clone to its person's current view (BUG-1509), in this transaction: after an access change the server names every snapshot above a folder the person lost under another id (its projection in the view they have now), and serves the old ids no more. Each server snapshot the view refers to (a tag, a head, a workspace, the base of a change only this clone holds) is replaced by its current projection; each change only this clone holds is rebased onto its parents' projections (`Repo::rebase_tree`: what the new parent no longer names is gone, and the server grafts it back on push). Nothing below a folder the person lost is read or written: the paths lost are found where the old and new parents differ, and a change is only compared with its parent there. A change that edited inside one stays exactly where it is, never rewritten, with every change connected to it (they cannot move without it), and is named in [`ViewMove::kept`]. Tags, workspaces and heads follow at commit.
    pub fn move_to_view(&mut self) -> Result<ViewMove> {
        let store = self.repo.store.clone();
        if !store.is_partial() {
            return Ok(ViewMove::default());
        }
        self.move_to_view_from(&*store)
    }

    /// [`Transaction::move_to_view`], asking `source` which snapshots are the server's and what each is in the current view: a thin clone's store (its server reads), or what a full clone's pull knows (BUG-1562), whose trees are all held, so what a base lost is read from its own trees.
    pub fn move_to_view_from(&mut self, source: &dyn ViewSource) -> Result<ViewMove> {
        let store = self.repo.store.clone();
        let root = self.repo.root_id;
        let mut out = ViewMove::default();
        let mut refs: Vec<ObjectId> = self.view.tags.values().filter(|t| t.annotation.is_none()).map(|t| t.target).collect();
        refs.extend(self.view.workspaces.values().map(|w| w.wc));
        refs.extend(self.view.heads.iter().copied());
        refs.sort();
        refs.dedup();
        let mut local: HashMap<ObjectId, std::sync::Arc<Snapshot>> = HashMap::new();
        let mut servers: BTreeSet<ObjectId> = BTreeSet::new();
        let mut order: Vec<ObjectId> = Vec::new();
        let mut stack: Vec<(ObjectId, bool)> = refs.iter().map(|r| (*r, false)).collect();
        let mut seen: HashSet<ObjectId> = HashSet::new();
        while let Some((id, done)) = stack.pop() {
            if done {
                order.push(id);
                continue;
            }
            if !seen.insert(id) {
                continue;
            }
            if id == root || source.is_servers(&id)? {
                servers.insert(id);
                continue;
            }
            let snap = self.repo.snapshot(&id)?;
            stack.push((id, true));
            stack.extend(snap.parents.iter().map(|p| (*p, false)));
            local.insert(id, snap);
        }
        let mut map: HashMap<ObjectId, ObjectId> = HashMap::new();
        for s in &servers {
            if *s == root {
                continue;
            }
            if let Some(n) = source.current_projection(s)? {
                if n != *s {
                    map.insert(*s, n);
                }
            }
        }
        if map.is_empty() {
            return Ok(out);
        }
        let mut lost: HashMap<ObjectId, Option<Vec<VPath>>> = HashMap::new();
        for (old, new) in &map {
            if local.values().any(|c| c.parents.contains(old)) {
                lost.insert(*old, lost_paths(&store, &self.repo.snapshot(old)?.tree, &self.repo.snapshot(new)?.tree)?);
            }
        }
        let mut refused: HashMap<ObjectId, VPath> = HashMap::new();
        let mut blind: HashSet<ObjectId> = HashSet::new();
        for id in &order {
            let c = &local[id];
            let mut paths: Option<Vec<VPath>> = Some(Vec::new());
            for p in &c.parents {
                let from = match lost.get(p) {
                    Some(l) => l.clone(),
                    None => Some(Vec::new()),
                };
                match (paths.as_mut(), from) {
                    (Some(all), Some(more)) => all.extend(more),
                    _ => paths = None,
                }
            }
            let paths = match paths {
                Some(p) => p,
                None => {
                    match c.parents.as_slice() {
                        [p] if self.repo.snapshot(p)?.tree == c.tree => blind.insert(*id),
                        _ => refused.insert(*id, VPath::root()).is_none(),
                    };
                    lost.insert(*id, None);
                    continue;
                }
            };
            for r in &paths {
                let mine = crate::tree::lookup(&store, &c.tree, r).ok();
                let mut same = false;
                for p in &c.parents {
                    let theirs = crate::tree::lookup(&store, &self.repo.snapshot(p)?.tree, r).ok();
                    same |= mine.is_some() && mine == theirs;
                }
                if !same && !refused.contains_key(id) {
                    refused.insert(*id, r.clone());
                }
            }
            lost.insert(*id, Some(paths));
        }
        let mut kept: HashSet<ObjectId> = HashSet::new();
        if !refused.is_empty() {
            let mut neighbours: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
            for (id, c) in &local {
                for p in c.parents.iter().filter(|p| local.contains_key(p)) {
                    neighbours.entry(*id).or_default().push(*p);
                    neighbours.entry(*p).or_default().push(*id);
                }
            }
            let mut todo: Vec<ObjectId> = refused.keys().copied().collect();
            while let Some(x) = todo.pop() {
                if kept.insert(x) {
                    todo.extend(neighbours.get(&x).into_iter().flatten().copied());
                }
            }
            let mut names: Vec<(ObjectId, VPath)> = refused.into_iter().collect();
            names.sort();
            for (id, folder) in names {
                out.kept.push(KeptChange { id, folder });
            }
            out.kept_with = kept.len() - out.kept.len();
        }
        let mut moved: HashMap<ObjectId, ObjectId> = HashMap::new();
        for id in order.iter().filter(|id| !kept.contains(id)) {
            let s = &local[id];
            let parents: Vec<ObjectId> = s.parents.iter().map(|p| *map.get(p).or_else(|| moved.get(p)).unwrap_or(p)).collect();
            if parents == s.parents {
                continue;
            }
            let merged = match blind.contains(id) {
                true => crate::merge::MergeOutcome { tree: self.repo.snapshot(&parents[0])?.tree, conflicts: Vec::new(), renames: Vec::new() },
                false => self.repo.rebase_tree(&s.parents, &parents, s.tree)?,
            };
            let mut conflicts: BTreeSet<String> = s.conflicts.iter().cloned().collect();
            conflicts.extend(merged.conflicts.iter().map(|c| c.to_string()));
            let mut ns = (**s).clone();
            ns.parents = parents;
            ns.tree = merged.tree;
            ns.predecessors = vec![*id];
            ns.conflicts = conflicts.into_iter().collect();
            ns.attempts = self.rebase_attempts(&s.attempts, &ns.parents, ns.change_id)?;
            let ns = self.indexed(ns)?;
            let nid = store.put_snapshot(&self.sign(&ns))?;
            self.rewritten.insert(*id, Rewrite::Replaced(nid));
            self.view.heads.remove(id);
            self.add_head(nid)?;
            moved.insert(*id, nid);
            if let Some(Some(paths)) = lost.get(id) {
                let held: Vec<(VPath, Option<ObjectId>)> = paths
                    .iter()
                    .map(|r| (r.clone(), crate::tree::lookup(&store, &s.tree, r).ok().flatten().filter(|e| e.kind == crate::object::EntryKind::Dir).map(|e| e.id)))
                    .collect();
                for (ws, st) in &self.view.workspaces {
                    if st.wc == *id {
                        out.lost.insert(ws.clone(), held.clone());
                    }
                }
            }
        }
        out.moved = moved.len();
        for t in self.view.tags.values_mut().filter(|t| t.annotation.is_none()) {
            if let Some(n) = map.get(&t.target) {
                t.target = *n;
                out.mapped += 1;
            }
        }
        for w in self.view.workspaces.values_mut() {
            if let Some(n) = map.get(&w.wc) {
                w.wc = *n;
                out.mapped += 1;
            }
        }
        let heads: Vec<ObjectId> = self.view.heads.iter().copied().filter(|h| map.contains_key(h)).collect();
        for h in heads {
            self.view.heads.remove(&h);
            self.add_head(map[&h])?;
            out.mapped += 1;
        }
        Ok(out)
    }

    pub fn abandon(&mut self, id: ObjectId) -> Result<()> {
        if id == self.repo.root_id {
            return Err(VeilError::repo("the root snapshot cannot be abandoned"));
        }
        let s = self.repo.snapshot(&id)?;
        self.rewritten.insert(id, Rewrite::Abandoned(s.parents.clone()));
        self.view.heads.remove(&id);
        self.release_parents(&s.parents, &[])?;
        Ok(())
    }

    /// Point a workspace at `id`. An empty, undescribed change left behind is abandoned automatically (no clutter from savepoints you never used).
    pub fn set_workspace_wc(&mut self, ws: &str, id: ObjectId) -> Result<()> {
        if id == self.repo.root_id {
            return Err(VeilError::repo("cannot edit the root snapshot; use `vl new root` instead"));
        }
        let st = self
            .view
            .workspaces
            .get_mut(ws)
            .ok_or_else(|| VeilError::NotFound(format!("workspace '{ws}'")))?;
        let old = std::mem::replace(&mut st.wc, id);
        if old != id {
            self.maybe_abandon_empty(old)?;
        }
        Ok(())
    }

    pub(crate) fn maybe_abandon_empty(&mut self, id: ObjectId) -> Result<()> {
        if id == self.repo.root_id || self.rewritten.contains_key(&id) || !self.view.heads.contains(&id) {
            return Ok(());
        }
        if self.view.workspaces.values().any(|w| w.wc == id) || self.view.tags.values().any(|t| t.target == id) {
            return Ok(());
        }
        let s = self.repo.snapshot(&id)?;
        let undescribed = s.description.as_str().trim().is_empty();
        let mut own_conflict = false;
        for c in &s.conflicts {
            let mut inherited = false;
            for p in &s.parents {
                if self.repo.exact().snapshot(p)?.is_some_and(|ps| ps.conflicts.contains(c)) {
                    inherited = true;
                }
            }
            own_conflict |= !inherited;
        }
        if undescribed && !own_conflict && self.repo.is_empty_change(&id)? {
            self.abandon(id)?;
        }
        Ok(())
    }

    fn resolve(&self, id: ObjectId) -> (Vec<ObjectId>, bool) {
        self.resolve_from(id, &mut Vec::new())
    }

    fn resolve_from(&self, id: ObjectId, path: &mut Vec<ObjectId>) -> (Vec<ObjectId>, bool) {
        if path.contains(&id) {
            return (vec![path[0]], false);
        }
        path.push(id);
        let out = match self.rewritten.get(&id) {
            None => (vec![id], false),
            Some(Rewrite::Replaced(n)) => self.resolve_from(*n, path),
            Some(Rewrite::Abandoned(ps)) => {
                let mut out = Vec::new();
                for p in ps {
                    for x in self.resolve_from(*p, path).0 {
                        if !out.contains(&x) {
                            out.push(x);
                        }
                    }
                }
                (out, true)
            }
        };
        path.pop();
        out
    }

    /// Rebase the descendants of what was rewritten so far now, rather than at commit: for a rewrite that then edits one of them (`vl squash
    pub(crate) fn rebase_now(&mut self) -> Result<()> {
        if self.rewritten.is_empty() {
            return Ok(());
        }
        self.rebase_descendants()
    }

    /// The snapshot `id` is now, if it was rewritten into exactly one (or left alone); `None` if it was abandoned.
    pub(crate) fn current(&self, id: ObjectId) -> Option<ObjectId> {
        match self.resolve(id) {
            (r, false) if r.len() == 1 => Some(r[0]),
            _ => None,
        }
    }

    fn rebase_descendants(&mut self) -> Result<()> {
        let pinned = self
            .merge
            .as_ref()
            .map(|m| m.pinned.clone())
            .or_else(|| self.restore.as_ref().map(|r| r.pinned.clone()))
            .unwrap_or_default();
        let is_pinned = |key: crate::repo::RefKey, s: ObjectId, rw: &HashMap<ObjectId, Rewrite>, restore: &Option<RestoreCtx>| {
            pinned.contains(&key) && restore.as_ref().is_none_or(|r| !rw.contains_key(&s) || r.transient.contains(&s))
        };
        let unpinned = |v: &View, rw: &HashMap<ObjectId, Rewrite>, restore: &Option<RestoreCtx>| -> Vec<ObjectId> {
            if pinned.is_empty() {
                return v.refs();
            }
            let mut out: Vec<ObjectId> = v
                .heads
                .iter()
                .filter(|h| !is_pinned(crate::repo::RefKey::Head(**h), **h, rw, restore))
                .copied()
                .collect();
            out.extend(
                v.workspaces
                    .iter()
                    .filter(|(n, w)| !is_pinned(crate::repo::RefKey::Ws((*n).clone()), w.wc, rw, restore))
                    .map(|(_, w)| w.wc),
            );
            out.extend(
                v.tags
                    .iter()
                    .filter(|(n, t)| !is_pinned(crate::repo::RefKey::Tag((*n).clone()), t.target, rw, restore))
                    .map(|(_, t)| t.target),
            );
            out.extend(v.remote_tags.values().copied());
            out
        };
        let mut roots = match self.restore.is_some() {
            true => Vec::new(),
            false => unpinned(&self.start_view, &self.rewritten, &self.restore),
        };
        roots.extend(unpinned(&self.view, &self.rewritten, &self.restore));
        let mut floor = crate::graph_index::Gen::MAX;
        for old in self.rewritten.keys() {
            if let Some(g) = self.repo.exact().generation(old)? {
                floor = floor.min(g);
            }
        }
        let mut walked: HashMap<ObjectId, (crate::graph_index::Gen, std::sync::Arc<Snapshot>)> = match floor {
            crate::graph_index::Gen::MAX => HashMap::new(),
            f => self.repo.exact().down_to(roots.iter().copied(), f + 1)?,
        };
        let merging = (self.merge.is_some() || self.restore.is_some()) && floor != crate::graph_index::Gen::MAX;
        let divergent = self
            .merge
            .as_ref()
            .map(|m| m.divergent.clone())
            .or_else(|| self.restore.as_ref().map(|r| r.divergent.clone()))
            .unwrap_or_default();
        if merging {
            let mut asked: HashSet<ObjectId> = HashSet::new();
            let mut todo: Vec<ObjectId> = roots.clone();
            todo.extend(
                walked.iter().filter(|(id, _)| !self.rewritten.contains_key(*id) && !divergent.contains(*id)).flat_map(|(_, (_, s))| s.parents.iter().copied()),
            );
            while let Some(x) = todo.pop() {
                for t in self.resolve(x).0 {
                    if t == x || walked.contains_key(&t) || !asked.insert(t) {
                        continue;
                    }
                    for (id, v) in self.repo.exact().down_to([t], floor + 1)? {
                        if let std::collections::hash_map::Entry::Vacant(e) = walked.entry(id) {
                            if !self.rewritten.contains_key(&id) && !divergent.contains(&id) {
                                todo.extend(v.1.parents.iter().copied());
                            }
                            e.insert(v);
                        }
                    }
                }
            }
        }
        let mut sorted: Vec<(crate::graph_index::Gen, i64, ObjectId)> = walked.iter().map(|(id, (g, s))| (*g, s.timestamp, *id)).collect();
        sorted.sort();
        let mut order: Vec<ObjectId> = Vec::with_capacity(sorted.len());
        if merging {
            let mut done: HashSet<ObjectId> = HashSet::new();
            let mut open: HashSet<ObjectId> = HashSet::new();
            for (_, _, seed) in &sorted {
                let mut stack = vec![(*seed, false)];
                while let Some((id, expanded)) = stack.pop() {
                    if done.contains(&id) {
                        continue;
                    }
                    if expanded {
                        done.insert(id);
                        order.push(id);
                        continue;
                    }
                    if !open.insert(id) {
                        continue;
                    }
                    stack.push((id, true));
                    let Some((_, snap)) = walked.get(&id) else { continue };
                    let mut deps: Vec<ObjectId> = Vec::new();
                    for p in &snap.parents {
                        deps.push(*p);
                        deps.extend(self.resolve(*p).0);
                    }
                    for d in deps.into_iter().rev() {
                        if walked.contains_key(&d) && !done.contains(&d) && !open.contains(&d) {
                            stack.push((d, false));
                        }
                    }
                }
            }
        } else {
            order.extend(sorted.into_iter().map(|(_, _, id)| id));
        }
        let store = self.repo.store.clone();
        for id in order {
            if self.rewritten.contains_key(&id) || divergent.contains(&id) {
                continue;
            }
            let s = self.repo.snapshot(&id)?;
            let mut new_parents = Vec::new();
            for p in &s.parents {
                for r in self.resolve(*p).0 {
                    if !new_parents.contains(&r) {
                        new_parents.push(r);
                    }
                }
            }
            if new_parents == s.parents {
                continue;
            }
            let (out, attempts) = match self
                .repo
                .rebase_tree(&s.parents, &new_parents, s.tree)
                .map_err(|e| Repo::naming_change(e, &s))
                .and_then(|o| Ok((o, self.rebase_attempts(&s.attempts, &new_parents, s.change_id)?)))
            {
                Err(VeilError::Policy(why)) if self.merge.is_some() => {
                    self.merge.as_mut().expect("a merge").held.push((id, why));
                    continue;
                }
                r => r?,
            };
            let tree = out.tree;
            let mut conflicts: BTreeSet<String> = s.conflicts.iter().cloned().collect();
            conflicts.extend(out.conflicts.iter().map(|c| c.to_string()));
            let mut ns = (*s).clone();
            ns.parents = new_parents;
            ns.tree = tree;
            ns.predecessors = vec![id];
            ns.conflicts = conflicts.into_iter().collect();
            ns.attempts = attempts;
            let ns = match self.indexed(ns) {
                Err(VeilError::Policy(why)) if self.merge.is_some() => {
                    self.merge.as_mut().expect("a merge").held.push((id, why));
                    continue;
                }
                r => r?,
            };
            let nid = store.put_snapshot(&self.sign(&ns))?;
            self.rewritten.insert(id, Rewrite::Replaced(nid));
            if !pinned.contains(&crate::repo::RefKey::Head(id)) {
                self.view.heads.remove(&id);
            }
            self.add_head(nid)?;
        }

        let heads: Vec<ObjectId> = self.view.heads.iter().copied().collect();
        self.view.heads = heads
            .into_iter()
            .flat_map(|h| match is_pinned(crate::repo::RefKey::Head(h), h, &self.rewritten, &self.restore) {
                true => vec![h],
                false => self.resolve(h).0,
            })
            .collect();
        let root = self.repo.root_id;
        let tags: Vec<(String, ObjectId)> =
            self.view.tags.iter().filter(|(_, t)| t.annotation.is_none()).map(|(n, t)| (n.clone(), t.target)).collect();
        for (name, target) in tags {
            if self.rewritten.contains_key(&target) && !is_pinned(crate::repo::RefKey::Tag(name.clone()), target, &self.rewritten, &self.restore) {
                let r = self.resolve(target).0;
                self.view.tags.get_mut(&name).unwrap().target = r.first().copied().unwrap_or(root);
            }
        }
        let wss: Vec<(String, ObjectId)> = self.view.workspaces.iter().map(|(n, w)| (n.clone(), w.wc)).collect();
        for (name, wc) in wss {
            if !self.rewritten.contains_key(&wc) || is_pinned(crate::repo::RefKey::Ws(name.clone()), wc, &self.rewritten, &self.restore) {
                continue;
            }
            let (r, abandoned) = self.resolve(wc);
            let new_wc = if !abandoned && r.len() == 1 {
                r[0]
            } else {
                let parents = if r.is_empty() { vec![root] } else { r };
                self.new_change(parents, "")?
            };
            self.view.workspaces.get_mut(&name).unwrap().wc = new_wc;
        }
        self.drop_ancestor_heads()?;
        Ok(())
    }

    fn check_withheld(&mut self) -> Result<()> {
        let before = vec![self.repo.view.clone()];
        match self.withheld_violations(&before)?.into_iter().next() {
            None => Ok(()),
            Some((x, e)) => Err(VeilError::Policy(format!(
                "cannot drop, replace or move the embargoed merge of unreleased embargo {e} this way: change {} (which the embargo withholds) would stay visible but no longer be withheld, so the next push would publish it before the release; release the embargo first (`vl embargo release {e}`), or abandon what is built on the merge too",
                self.repo.snapshot(&x)?.change_id.short()
            ))),
        }
    }

    fn embargoed_merges_in(&mut self, v: &View) -> Result<Vec<ObjectId>> {
        let mut v = v.clone();
        std::mem::swap(&mut self.repo.view, &mut v);
        let res = self.repo.exact().visible_embargoed();
        std::mem::swap(&mut self.repo.view, &mut v);
        let mut out = Vec::new();
        for id in res? {
            if self.repo.snapshot(&id)?.embargo.as_deref().is_some_and(|e| !self.repo.keys().embargo_released(e)) {
                out.push(id);
            }
        }
        out.sort();
        Ok(out)
    }

    fn withheld_violations(&mut self, before: &[View]) -> Result<Vec<(ObjectId, String)>> {
        let mut before_merges = Vec::new();
        for v in before {
            before_merges.push(self.embargoed_merges_in(v)?);
        }
        if before_merges.iter().all(|m| m.is_empty()) {
            return Ok(Vec::new());
        }
        let after_view = self.view.clone();
        let after_merges = self.embargoed_merges_in(&after_view)?;
        if self.rewritten.is_empty() && before_merges.iter().all(|m| *m == after_merges) {
            return Ok(Vec::new());
        }
        let mut was = crate::remote::Withheld::default();
        let olds: Vec<ObjectId> = self.rewritten.keys().copied().collect();
        let mut replaced: Vec<(ObjectId, String)> = Vec::new();
        for v in before {
            let mut v = v.clone();
            std::mem::swap(&mut self.repo.view, &mut v);
            let res = (|repo: &Repo| -> Result<(crate::remote::Withheld, Vec<Option<String>>)> {
                let w = crate::remote::embargo_withheld(repo)?;
                let of = if w.is_empty() { vec![None; olds.len()] } else { w.blocking(repo, &olds)? };
                Ok((w, of))
            })(self.repo);
            std::mem::swap(&mut self.repo.view, &mut v);
            let (w, of) = res?;
            for (old, e) in olds.iter().zip(of) {
                if let Some(e) = e {
                    let (finals, abandoned) = self.resolve(*old);
                    if !abandoned {
                        replaced.extend(finals.into_iter().map(|f| (f, e.clone())));
                    }
                }
            }
            was.extend(w);
        }
        if was.is_empty() {
            return Ok(Vec::new());
        }
        replaced.sort();
        replaced.dedup();
        let replaced_embargoes: HashSet<String> = replaced.iter().map(|(_, e)| e.clone()).collect();
        std::mem::swap(&mut self.repo.view, &mut self.view);
        type Lost = (Vec<(ObjectId, String)>, Vec<(ObjectId, String)>, HashSet<String>);
        let res = (|repo: &Repo| -> Result<Lost> {
            let now = crate::remote::embargo_withheld(repo)?;
            let refs = repo.view.refs();
            let mut lost = Vec::new();
            for e in was.embargoes() {
                let versions = was.versions_from(repo, &e, &refs)?;
                for (y, w) in versions.iter().zip(now.blocking(repo, &versions)?) {
                    if w.is_none() {
                        lost.push((*y, e.clone()));
                    }
                }
            }
            let finals: HashSet<ObjectId> = replaced.iter().map(|(f, _)| *f).collect();
            let visible = repo.exact().visible_among(&finals)?;
            let shown: Vec<(ObjectId, String)> = replaced.iter().filter(|(f, _)| visible.contains(f)).cloned().collect();
            let ids: Vec<ObjectId> = shown.iter().map(|(f, _)| *f).collect();
            let mut moved = Vec::new();
            for ((f, e), w) in shown.into_iter().zip(now.blocking(repo, &ids)?) {
                if w.is_none() {
                    moved.push((f, e));
                }
            }
            let mut carried = HashSet::new();
            for id in repo.exact().visible_embargoed()? {
                carried.extend(repo.snapshot(&id)?.embargo.clone());
            }
            Ok((lost, moved, carried))
        })(self.repo);
        std::mem::swap(&mut self.repo.view, &mut self.view);
        let (lost, moved, carried) = res?;
        let mut out = Vec::new();
        for (y, e) in lost {
            if self.repo.keys().embargo_released(&e) {
                continue;
            }
            if !carried.contains(&e) && !replaced_embargoes.contains(&e) {
                continue;
            }
            out.push((y, e));
        }
        out.extend(moved.into_iter().filter(|(_, e)| !self.repo.keys().embargo_released(e)));
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn check_confinement(&mut self) -> Result<()> {
        let before = vec![self.repo.view.clone()];
        match self.confinement_violations(&before)?.into_iter().next() {
            None => Ok(()),
            Some((old, e)) => {
                let change = self.repo.snapshot(&old)?.change_id;
                Err(VeilError::Policy(format!(
                    "cannot move change {} off unreleased embargo {e}: it is part of the fix (or built on it, or on the embargoed line), and on parents outside the embargo it would publish the fix's file names before the release; keep it inside the embargo, or release the embargo first (`vl embargo release {e}`)",
                    change.short()
                )))
            }
        }
    }

    fn confinement_violations(&mut self, before: &[View]) -> Result<Vec<(ObjectId, String)>> {
        let mut moved: Vec<(ObjectId, Vec<ObjectId>)> = Vec::new();
        let mut olds: Vec<ObjectId> = self.rewritten.keys().copied().collect();
        olds.sort();
        for old in olds {
            if !matches!(self.rewritten.get(&old), Some(Rewrite::Replaced(_))) {
                continue;
            }
            let (finals, abandoned) = self.resolve(old);
            if abandoned {
                continue;
            }
            let Some(prev) = self.repo.exact().snapshot(&old)? else { continue };
            let mut changed = Vec::new();
            for f in finals {
                if f != old && self.repo.snapshot(&f)?.parents != prev.parents {
                    changed.push(f);
                }
            }
            if !changed.is_empty() {
                moved.push((old, changed));
            }
        }
        if moved.is_empty() {
            return Ok(Vec::new());
        }
        let mut was: Vec<(ObjectId, String, Vec<ObjectId>)> = Vec::new();
        for v in before {
            let mut v = v.clone();
            std::mem::swap(&mut self.repo.view, &mut v);
            let res = (|repo: &Repo| -> Result<Vec<(ObjectId, String, Vec<ObjectId>)>> {
                let mut confined = crate::confinement::Confinement::new(repo)?;
                let mut out = Vec::new();
                for (old, finals) in &moved {
                    if let Some(e) = confined.of(repo, old)? {
                        out.push((*old, e, finals.clone()));
                    }
                }
                Ok(out)
            })(self.repo);
            std::mem::swap(&mut self.repo.view, &mut v);
            for w in res? {
                if !was.iter().any(|(o, e, _)| *o == w.0 && *e == w.1) {
                    was.push(w);
                }
            }
        }
        if was.is_empty() {
            return Ok(Vec::new());
        }
        std::mem::swap(&mut self.repo.view, &mut self.view);
        let res = (|repo: &Repo| -> Result<Vec<(ObjectId, String)>> {
            let mut after = crate::confinement::Confinement::new(repo)?;
            let active = crate::confinement::active_embargoes(repo)?;
            let mut out = Vec::new();
            for (old, e, finals) in &was {
                if !active.contains(e) {
                    continue;
                }
                for f in finals {
                    if after.of(repo, f)?.as_deref() != Some(e.as_str()) {
                        out.push((*old, e.clone()));
                        break;
                    }
                }
            }
            Ok(out)
        })(self.repo);
        std::mem::swap(&mut self.repo.view, &mut self.view);
        let mut out = res?;
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn merge_rebase(&mut self) -> Result<()> {
        let m = self.merge.as_ref().expect("a merge");
        let (before, base_view, mut union) = (m.before.clone(), m.view.clone(), m.rewritten.clone());
        let mut reversals: HashMap<ObjectId, Rewrite> = HashMap::new();
        let mut kept: BTreeSet<ObjectId> = BTreeSet::new();
        let mut dropped: Vec<(ObjectId, String)> = Vec::new();
        let rounds = union.len() * 2 + 4;
        let mut clean = false;
        for _ in 0..rounds {
            self.view = base_view.clone();
            self.rewritten = union.clone();
            self.merge.as_mut().expect("a merge").held.clear();
            for (k, v) in &reversals {
                if let Rewrite::Replaced(to) = v {
                    if let (Some(ks), Some(ts)) = (self.repo.held().snapshot(k)?, self.repo.held().snapshot(to)?) {
                        let (kp, tp) = (ks.parents.clone(), ts.parents.clone());
                        self.release_parents(&kp, &tp)?;
                    }
                }
                self.rewritten.insert(*k, v.clone());
            }
            if !self.rewritten.is_empty() {
                self.rebase_descendants()?;
            }
            let mut bad = self.confinement_violations(&before)?;
            for (x, e) in self.withheld_violations(&before)? {
                let mut merges: Vec<ObjectId> = Vec::new();
                for old in union.keys() {
                    if self.repo.exact().snapshot(old)?.is_some_and(|s| s.embargo.as_deref() == Some(e.as_str())) {
                        merges.push(*old);
                    }
                }
                if merges.is_empty() {
                    let mut made: Vec<ObjectId> = Vec::new();
                    for (old, r) in &union {
                        if matches!(r, Rewrite::Replaced(_)) && self.resolve(*old).0.contains(&x) {
                            made.push(*old);
                        }
                    }
                    made.sort();
                    merges = if made.is_empty() { vec![x] } else { made };
                }
                for m in merges {
                    if !bad.iter().any(|(o, _)| *o == m) {
                        bad.push((m, e.clone()));
                    }
                }
            }
            if bad.is_empty() {
                clean = true;
                break;
            }
            let mut progress = false;
            for (old, e) in bad {
                if reversals.contains_key(&old) {
                    reversals.remove(&old);
                    kept.insert(old);
                    progress = true;
                    continue;
                }
                let culprits: Vec<ObjectId> = match union.contains_key(&old) {
                    true => vec![old],
                    false => self.rewritten_ancestors(&old, &union)?,
                };
                for c in culprits {
                    let Some(r) = union.remove(&c) else { continue };
                    progress = true;
                    dropped.push((c, e.clone()));
                    if let Rewrite::Replaced(n) = r {
                        let mut chain = vec![n];
                        while let Some(Rewrite::Replaced(next)) = union.get(chain.last().expect("non-empty")) {
                            if chain.contains(next) || *next == c {
                                break;
                            }
                            chain.push(*next);
                        }
                        for x in chain {
                            if x != c && !kept.contains(&x) {
                                reversals.insert(x, Rewrite::Replaced(c));
                            }
                        }
                    }
                }
            }
            if !progress {
                break;
            }
        }
        if !clean {
            return Err(VeilError::repo(
                "cannot merge concurrent operations without moving a change out of an unreleased embargo (run `vl fsck`)",
            ));
        }
        dropped.sort();
        dropped.dedup();
        let mut warn = Vec::new();
        for (c, e) in dropped {
            let change = self.repo.snapshot(&c)?.change_id;
            warn.push(format!(
                "a concurrent rewrite of change {} was not applied: it would have moved it out of unreleased embargo {e}; the change stays inside the embargo",
                change.short()
            ));
        }
        let held = std::mem::take(&mut self.merge.as_mut().expect("a merge").held);
        for (id, why) in held {
            let change = self.repo.snapshot(&id)?.change_id;
            warn.push(format!(
                "change {} was left on its old parents: moving it onto a concurrent rewrite was refused ({why})",
                change.short()
            ));
        }
        let m = self.merge.as_mut().expect("a merge");
        m.warnings.extend(warn);
        for old in &m.transient {
            if !reversals.contains_key(old) {
                self.rewritten.remove(old);
            }
        }
        Ok(())
    }

    fn rewritten_ancestors(&self, id: &ObjectId, union: &HashMap<ObjectId, Rewrite>) -> Result<Vec<ObjectId>> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![*id];
        while let Some(x) = stack.pop() {
            if !seen.insert(x) || seen.len() > 100_000 {
                continue;
            }
            let Some(s) = self.repo.held().snapshot(&x)? else { continue };
            for p in &s.parents {
                if union.contains_key(p) {
                    if !out.contains(p) {
                        out.push(*p);
                    }
                } else {
                    stack.push(*p);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// The warnings of a merge transaction (what its conflicts decided).
    pub(crate) fn take_merge_warnings(&mut self) -> Vec<String> {
        self.merge.as_mut().map(|m| std::mem::take(&mut m.warnings)).unwrap_or_default()
    }

    fn freshen_references(&self, all: bool) -> Result<()> {
        let store = &self.repo.store;
        let staged: std::collections::HashSet<ObjectId> = store.tx_staged().into_iter().collect();
        let mut refs: Vec<ObjectId> = self.view.refs();
        refs.extend(self.view.annotations());
        if !all {
            let mut before: std::collections::HashSet<ObjectId> = self.start_view.refs().into_iter().collect();
            before.extend(self.start_view.annotations());
            refs.retain(|r| !before.contains(r));
        }
        let mut required: std::collections::HashSet<ObjectId> = refs.iter().copied().collect();
        for id in store.tx_staged_naming() {
            match store.get(&id)? {
                crate::object::Object::Snapshot(s) => {
                    refs.push(s.tree);
                    required.insert(s.tree);
                    for (i, p) in s.parents.iter().copied().enumerate() {
                        refs.push(p);
                        if s.embargo.is_none() || i == 0 {
                            required.insert(p);
                        }
                    }
                    for a in s.attempts.iter().copied() {
                        refs.push(a);
                        required.insert(a);
                    }
                }
                crate::object::Object::Tree(t) => {
                    for e in &t.entries {
                        refs.push(e.id);
                        if e.visibility.is_public() {
                            required.insert(e.id);
                        }
                    }
                }
                crate::object::Object::Conflict(c) => {
                    for t in c.adds.iter().chain(&c.removes).flatten() {
                        refs.push(t.id);
                        if t.visibility.is_public() {
                            required.insert(t.id);
                        }
                    }
                }
                crate::object::Object::Atag(a) => {
                    refs.push(a.target);
                    required.insert(a.target);
                }
                _ => {}
            }
        }
        refs.sort();
        refs.dedup();
        let partial = store.is_partial();
        for r in refs.into_iter().filter(|r| !staged.contains(r)) {
            if !store.has_fresh(&r) && !partial && required.contains(&r) {
                return Err(VeilError::repo(format!(
                    "object {} this command uses was removed by `vl gc` while the command ran; run the command again",
                    r.short()
                )));
            }
        }
        Ok(())
    }

    fn recheck(&self) -> Result<()> {
        let config = crate::repo::read_config(&*self.repo.backend)?;
        if config.format != self.repo.config.format {
            return Err(VeilError::repo(
                "the repository was upgraded while this command ran; run the command again",
            ));
        }
        for b in &self.base {
            if self.repo.ops.try_get(b)?.is_none() {
                return Err(VeilError::repo(format!(
                    "operation {} this command started from was pruned by `vl gc --keep-ops-days` while it ran; run the command again",
                    b.short()
                )));
            }
        }
        if self.expected.is_empty() {
            return Ok(());
        }
        let raw = self.repo.ops.raw_heads()?;
        if raw.all == self.stale.all {
            return Ok(());
        }
        let heads = self.repo.ops.drop_ancestors(&raw.all)?;
        let view = match heads.as_slice() {
            [one] => self.repo.ops.get(one)?.view,
            _ => self.repo.merge_plan(&heads, false)?.view,
        };
        for (ws, wc) in &self.expected {
            if view.workspaces.get(ws).map(|w| w.wc) != Some(*wc) {
                return Err(VeilError::repo(format!("{SUPERSEDED} (workspace '{ws}')")));
            }
        }
        Ok(())
    }

    fn operation(&self) -> Operation {
        let format6 = self.repo.format() >= crate::oplog::OP_HEADS_REPO_FORMAT;
        let mut parents = self.base.clone();
        parents.sort();
        let mut rewritten = BTreeMap::new();
        if format6 {
            for (old, r) in &self.rewritten {
                let new = match r {
                    Rewrite::Replaced(n) => vec![*n],
                    Rewrite::Abandoned(_) => Vec::new(),
                };
                rewritten.insert(*old, new);
            }
        }
        let (timestamp, user) = match &self.merge {
            Some(m) => (m.timestamp, "veil".to_string()),
            None => (now_millis().max(self.repo.base_time + 1), self.repo.user.clone()),
        };
        Operation {
            parents,
            timestamp,
            user,
            description: self.description.clone(),
            view: self.view.clone(),
            manual_undo: self.manual_undo.clone(),
            undo_of: self.undo_of,
            redo_of: self.redo_of,
            workspace: self.workspace.clone().filter(|_| format6),
            rewritten,
            restore_of: self.restore_of,
        }
    }

    fn check_no_abandoned_refs(&self) -> Result<()> {
        let before: HashSet<ObjectId> = self.start_view.refs().into_iter().collect();
        for id in self.view.refs() {
            if before.contains(&id) {
                continue;
            }
            let held = self.repo.store.has(&id).then(|| self.repo.store.get_raw(&id).ok()).flatten();
            let abandoned = held.is_some_and(|raw| matches!(crate::object::Object::decode(&raw), Ok(crate::object::Object::Snapshot(s)) if s.abandoned.is_some()));
            if abandoned {
                return Err(VeilError::repo(format!(
                    "{} is an abandoned attempt (`vl attempt drop`): it is never a head, a workspace's change or a tag's target",
                    id.short()
                )));
            }
        }
        Ok(())
    }

    fn fetch_ahead_move(&self) -> Result<()> {
        let Some(st) = crate::working_copy::CheckoutState::load(&*self.repo.backend)? else { return Ok(()) };
        let ws = self.attaches.as_deref().unwrap_or(st.attached());
        let Some(new) = self.view.workspaces.get(ws) else { return Ok(()) };
        if self.attaches.is_none() && self.repo.view.workspaces.get(ws).is_some_and(|w| w.wc == new.wc) {
            return Ok(());
        }
        let store = self.repo.store();
        let from = match store.snapshot(&st.snapshot) {
            Ok(s) => Some(s.tree),
            Err(VeilError::Missing(_)) => None,
            Err(e) => return Err(e),
        };
        let to = store.snapshot(&new.wc)?.tree;
        store.prefetch_move(from.as_ref(), &to, &st.materialised)
    }

    pub fn commit(mut self) -> Result<Option<ObjectId>> {
        if self.merge.is_some() {
            self.merge_rebase()?;
        } else {
            if let Some(ret) = self.own_retractor()? {
                let plan = self.repo.reinstated_for_command(&self.base, &ret, &self.view)?;
                let mut transient = BTreeSet::new();
                for (old, new) in plan.rewritten {
                    if self.rewritten.contains_key(&old) {
                        continue;
                    }
                    let r = match new.as_slice() {
                        [] => match self.repo.exact().snapshot(&old)? {
                            Some(s) => Rewrite::Abandoned(s.parents.clone()),
                            None => continue,
                        },
                        [one] => Rewrite::Replaced(*one),
                        _ => continue,
                    };
                    self.rewritten.insert(old, r);
                    transient.insert(old);
                }
                self.restore = Some(RestoreCtx {
                    pinned: plan.pinned,
                    divergent: plan.divergent,
                    transient,
                });
            }
            if !self.rewritten.is_empty() {
                self.rebase_descendants()?;
            }
            if !self.rewritten.is_empty() {
                self.check_confinement()?;
            }
            if self.view != self.repo.view {
                self.check_withheld()?;
            }
            if let Some(r) = &self.restore {
                for old in &r.transient {
                    self.rewritten.remove(old);
                }
            }
        }
        if self.view != self.start_view {
            self.check_no_abandoned_refs()?;
        }
        if self.repo.store.is_partial() && (self.view != self.repo.view || self.attaches.is_some()) {
            self.fetch_ahead_move()?;
        }
        let record = self.view != self.start_view || self.record_always;
        let mut staged = None;
        if self.staging {
            let long = now_millis() - self.started > FRESHEN_AFTER_MS;
            if long || self.check_carried {
                self.freshen_references(long)?;
            }
            if record {
                let op = self.operation();
                let (id, raw) = self.repo.ops.encode(&op)?;
                let op_file = self.repo.store.stage_tx_file(STAGED_OP, &raw)?;
                let head = self.repo.store.stage_tx_file(STAGED_HEAD, b"")?;
                staged = Some((id, op, op_file, head));
            }
            self.done = true;
            self.kept_dir = match record {
                true => self.repo.store.publish_tx_staging_keeping_dir()?,
                false => {
                    self.repo.store.publish_tx_staging()?;
                    None
                }
            };
        } else {
            self.repo.store.sync_barrier()?;
        }
        if !record {
            return Ok(None);
        }
        let lock_free = self.lock.is_none() && self.merge.is_none();
        static PUBLISH: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let publishing = (lock_free && !self.expected.is_empty()).then(|| PUBLISH.lock().unwrap_or_else(|e| e.into_inner()));
        if lock_free || self.repo.format() >= crate::oplog::OP_HEADS_REPO_FORMAT {
            self.recheck()?;
        } else {
            let config = crate::repo::read_config(&*self.repo.backend)?;
            if config.format != self.repo.config.format {
                return Err(VeilError::repo(
                    "the repository was upgraded while this command ran; run the command again",
                ));
            }
        }
        if let Some(lock) = &self.lock {
            lock.ensure_held()?;
        }
        let (id, time) = match staged {
            Some((id, op, op_file, head)) => {
                self.repo.ops.publish_staged(&id, &op, &op_file, &head, &self.stale)?;
                (id, op.timestamp)
            }
            None => {
                let op = self.operation();
                (self.repo.ops.publish(&op, &self.stale)?, op.timestamp)
            }
        };
        if let Some(dir) = self.kept_dir.take() {
            self.repo.store.drop_tx_dir(&dir);
        }
        drop(publishing);
        self.repo.op_id = id;
        self.repo.base = vec![id];
        self.repo.base_time = time;
        self.repo.raw = RawHeads {
            all: vec![id],
            legacy: None,
        };
        self.repo.view = std::mem::take(&mut self.view);
        self.repo.pin_working_copies();
        self.repo.persist_index();
        if let (Some(voids), None) = (self.settles, &self.merge) {
            crate::settled::record(self.repo, &id, voids);
        }
        let warnings = self.take_merge_warnings();
        self.repo.warnings.extend(warnings);
        Ok(Some(id))
    }
}

/// `parents` without repeats, first occurrence kept (BUG-240).
pub(crate) fn dedup_parents(parents: Vec<ObjectId>) -> Vec<ObjectId> {
    let mut out: Vec<ObjectId> = Vec::with_capacity(parents.len());
    for p in parents {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.staging {
            if !self.done {
                let _ = self.repo.store.publish_tx_staging();
            }
            if let Some(dir) = self.kept_dir.take() {
                self.repo.store.drop_tx_dir(&dir);
            }
            self.reg.take();
            return;
        }
        self.repo.store.end_unsynced();
        let _ = self.repo.store.sync_barrier();
        if self.repo.store.take_needs_recovery() {
            if let Some(lock) = &mut self.lock {
                lock.abandon();
            }
        }
    }
}

/// What [`Transaction::move_to_view_from`] asks about a snapshot.
pub trait ViewSource {
    fn is_servers(&self, s: &ObjectId) -> Result<bool>;
    fn current_projection(&self, s: &ObjectId) -> Result<Option<ObjectId>>;
}

impl ViewSource for crate::store::ObjectStore {
    fn is_servers(&self, s: &ObjectId) -> Result<bool> {
        crate::store::ObjectStore::is_servers(self, s)
    }

    fn current_projection(&self, s: &ObjectId) -> Result<Option<ObjectId>> {
        crate::store::ObjectStore::current_projection(self, s)
    }
}

/// What [`Transaction::move_to_view`] did (BUG-1509).
#[derive(Clone, Debug, Default)]
pub struct ViewMove {
    /// References to server snapshots (tags, workspaces, heads) re-pointed to their projections.
    pub mapped: usize,
    /// Changes only this clone holds, moved onto those.
    pub moved: usize,
    /// Changes that edited inside a folder the person can no longer see, each with the folder (`/`: the clone could not tell): kept where they are.
    pub kept: Vec<KeptChange>,
    /// Changes kept with them (connected to one: they cannot move alone).
    pub kept_with: usize,
    /// Per workspace whose working-copy change moved: the paths it lost, each with the folder's tree as the working copy's change had it.
    pub lost: BTreeMap<String, Vec<(VPath, Option<ObjectId>)>>,
}

#[derive(Clone, Debug)]
pub struct KeptChange {
    pub id: ObjectId,
    pub folder: VPath,
}

/// The paths tree `old` names and tree `new` (the same snapshot, projected for a view that reads less) no longer does: the topmost of each, never below (a folder the server refuses is not walked, `tree::diff_trees_hiding`). `None` when `old`'s root is refused (the clone cannot tell).
pub(crate) fn lost_paths(store: &crate::store::ObjectStore, old: &ObjectId, new: &ObjectId) -> Result<Option<Vec<VPath>>> {
    let (changes, hidden) = crate::tree::diff_trees_hiding(store, Some(old), Some(new))?;
    if hidden.iter().any(|h| h.path.is_root()) {
        return Ok(None);
    }
    let mut out: BTreeSet<VPath> = BTreeSet::new();
    let gone = changes.iter().filter(|c| c.new.is_none()).map(|c| &c.path).chain(hidden.iter().filter(|h| h.new.is_none()).map(|h| &h.path));
    for p in gone {
        let mut at = VPath::root();
        for c in p.components() {
            at = at.join(c);
            if crate::tree::lookup(store, new, &at)?.is_none() {
                break;
            }
        }
        out.insert(at);
    }
    Ok(Some(out.into_iter().collect()))
}
