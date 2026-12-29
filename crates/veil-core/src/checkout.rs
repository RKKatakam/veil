//! Materialise tree changes onto a working-copy backend.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    attributes::{lf_to_crlf, to_odb, to_worktree, Attrs, Conversion, ToOdb},
    error::{Result, VeilError},
    id::ObjectId,
    object::{is_reserved_name, EntryKind, Object, TreeEntry},
    policy::{Policy, Tier},
    statcache::StatCache,
    store::ObjectStore,
    tree::{diff_trees, diff_trees_hiding, lookup, refused_tree, walk_files_hiding, TreeChange},
    vfs::{NodeKind, StorageBackend},
    vpath::{NameFolding, VPath},
};

#[derive(Debug, Default, Clone)]
pub struct CheckoutReport {
    pub written: usize,
    pub removed: usize,
    /// Entries this reader cannot decrypt (left absent on disk).
    pub redacted: Vec<VPath>,
    /// Local-only files that were protected from being overwritten.
    pub protected: Vec<VPath>,
    /// Files whose local content is not what `from` recorded (e.g. quarantined edits): neither overwritten nor removed.
    pub kept_local: Vec<VPath>,
    /// Paths that are, or lie below, a symlink or other special file in the working copy: never written, removed or followed.
    pub blocked: Vec<VPath>,
    /// Conflicts written with a version this reader cannot read (a sealed secret), with the blob id of the rendering written.
    pub from_fallback: Vec<(VPath, ObjectId)>,
    /// Paths of the tree that were not written because something checkout did not write is in the way, with that obstacle: a directory that still holds files where the tree has a file (an isolated `private/`, an ignored `target/`, untracked work), or a file where the tree has a directory (a quarantined or untracked `cfg` where the tree has `cfg/settings.json`). The obstacle is left exactly as it is.
    pub obstructed: Vec<(VPath, VPath)>,
    /// Paths of the diff inside a nested Veil repository (a directory that holds a `.veil` of its own, see [`crate::vfs::holds_repository`]), with that repository's directory: never written or removed, as the enclosing repository never records them either.
    pub nested: Vec<(VPath, VPath)>,
    /// Paths the working copy's filesystem refused (a name it cannot hold, permission denied on a directory, …), with the error. The rest of the checkout went ahead; a file that could not be written is left out of the working copy and recorded as such ([`Materialised`]), so the next snapshot keeps it in history instead of recording it deleted, and the next command tries again.
    pub failed: Vec<(VPath, String)>,
    /// Problems that did not stop the checkout (the target tree's `.veilpolicy` could not be read, so the accepted policy applied).
    pub warnings: Vec<String>,
    /// Files written with CRLF line endings (`eol=crlf`) for a version recorded with LF.
    pub crlf: Vec<VPath>,
}

/// What a working copy holds where it differs from its tree as this reader would read that tree *now*: the record of what was materialised from what. Device-local state, kept by whoever owns the working copy (the CLI stores it in `.veil/local/checkout.json`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MaterialisedRaw", rename = "MaterialisedRaw")]
pub struct Materialised {
    #[serde(skip_serializing_if = "Option::is_none")]
    view: Option<ObjectId>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    hidden: BTreeSet<VPath>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    fallback: BTreeMap<VPath, ObjectId>,
    /// Files checkout wrote with CRLF line endings for their LF version (`eol=crlf`). Whatever the attributes say later, such a file still holding exactly that rendering is the version, not an edit.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    crlf: BTreeSet<VPath>,
    /// Folders left out because the server refuses them, with the tree of the version the checkout left them from (when it could read it): what it may still find of that version on disk once the folder is readable again is its own copy (BUG-1531).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    left: BTreeMap<VPath, ObjectId>,
    /// Hidden folders the checkout left out because the server refused them (BUG-1508): only these are written once readable again. Any other hidden folder (a one-directory clone's) is never fetched or written by checkout (BUG-1566).
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    refused: BTreeSet<VPath>,
    /// Files below such a folder, written back once it was readable again, where the working copy held the person's own edit of the version left: kept, and a conflict for `vl status` until written over.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    kept_edits: BTreeSet<VPath>,
    /// For each kept edit, the version written back there (`None`: no file): the edit is a conflict only while `@` and its parents record exactly that (BUG-1558).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    kept_versions: BTreeMap<VPath, Option<ObjectId>>,
    /// Folders the working copy's change no longer names because its person lost access to them (the clone moved to their current view, BUG-1509): what the working copy holds there is theirs, never recorded, never touched.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    lost: BTreeSet<VPath>,
    /// Files a checkout removed a version of but had to leave on disk (a secret the policy keeps local) while they held exactly what it wrote: the plaintext id of that content, so a folder coming back writes over them without the old version's key, which its person may no longer hold, and keeps them if edited since (BUG-1509, BUG-1531).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    own: BTreeMap<VPath, ObjectId>,
    /// The paths a one-directory clone left out (`vl clone --only`, beside its folder and the folders on the way to it): never fetched, written or recorded by checkout or the builder, readable or not (BUG-1945). Only these: a file the checkout could not write, or a folder the server refused, is written once it can be.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    chosen: BTreeSet<VPath>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct MaterialisedRaw {
    view: Option<ObjectId>,
    hidden: Vec<String>,
    fallback: BTreeMap<String, ObjectId>,
    crlf: Vec<String>,
    left: BTreeMap<String, ObjectId>,
    refused: Vec<String>,
    kept_edits: Vec<String>,
    kept_versions: BTreeMap<String, Option<ObjectId>>,
    lost: Vec<String>,
    own: BTreeMap<String, ObjectId>,
    chosen: Vec<String>,
}

impl TryFrom<MaterialisedRaw> for Materialised {
    type Error = String;
    fn try_from(r: MaterialisedRaw) -> std::result::Result<Self, String> {
        let path = |s: &str| match VPath::new(s) {
            Ok(p) if !p.is_root() && p.as_str() == s => Ok(p),
            _ => Err(format!("invalid path {s:?} in the materialisation record")),
        };
        Ok(Materialised {
            view: r.view,
            hidden: r.hidden.iter().map(|s| path(s)).collect::<std::result::Result<_, _>>()?,
            fallback: r
                .fallback
                .iter()
                .map(|(s, id)| Ok((path(s)?, *id)))
                .collect::<std::result::Result<_, String>>()?,
            crlf: r.crlf.iter().map(|s| path(s)).collect::<std::result::Result<_, _>>()?,
            left: r.left.iter().map(|(s, id)| Ok((path(s)?, *id))).collect::<std::result::Result<_, String>>()?,
            refused: r.refused.iter().map(|s| path(s)).collect::<std::result::Result<_, _>>()?,
            kept_edits: r.kept_edits.iter().map(|s| path(s)).collect::<std::result::Result<_, _>>()?,
            kept_versions: r.kept_versions.iter().map(|(s, id)| Ok((path(s)?, *id))).collect::<std::result::Result<_, String>>()?,
            lost: r.lost.iter().map(|s| path(s)).collect::<std::result::Result<_, _>>()?,
            own: r.own.iter().map(|(s, id)| Ok((path(s)?, *id))).collect::<std::result::Result<_, String>>()?,
            chosen: r.chosen.iter().map(|s| path(s)).collect::<std::result::Result<_, _>>()?,
        })
    }
}

fn previous_files(store: &ObjectStore, tree: Option<ObjectId>) -> Result<BTreeMap<VPath, TreeEntry>> {
    match tree {
        Some(id) => Ok(walk_files_hiding(store, &id)?.0.into_iter().collect()),
        None => Ok(BTreeMap::new()),
    }
}

impl Materialised {
    /// A record of a working copy that shows its tree as this reader reads it, except that it never showed the files at `hidden` (a `vl ws mount` whose deleted directories held files it could not read then): those are carried by the builder, never recorded as deleted.
    pub fn hiding(hidden: impl IntoIterator<Item = VPath>) -> Materialised {
        Materialised {
            hidden: hidden.into_iter().filter(|p| !p.is_root()).collect(),
            ..Materialised::default()
        }
    }

    /// The record of a working copy that shows tree `view` (by id: its entries are never walked) and never showed the paths `hidden`: the start of a partial clone's journalled checkout ([`Repo::check_out_new`](crate::repo::Repo::check_out_new)).
    pub(crate) fn shown_as(view: ObjectId, hidden: impl IntoIterator<Item = VPath>) -> Materialised {
        let m = Materialised::hiding(hidden);
        Materialised {
            view: Some(view),
            chosen: m.hidden.clone(),
            ..m
        }
    }

    pub(crate) fn tree_refs(&self) -> Vec<ObjectId> {
        self.view.into_iter().chain(self.left.values().copied()).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.view.is_none() && self.hidden.is_empty() && self.fallback.is_empty() && self.crlf.is_empty() && self.left.is_empty() && self.refused.is_empty() && self.kept_edits.is_empty() && self.lost.is_empty() && self.own.is_empty() && self.chosen.is_empty()
    }

    /// Did checkout write the file at `path` with CRLF line endings for its LF version (and has not written that path since)?
    pub fn wrote_crlf(&self, path: &VPath) -> bool {
        self.crlf.contains(path)
    }

    /// The tree actually materialised, when it is not the working copy's tree (a one-directory clone's; `None` otherwise).
    pub fn view(&self) -> Option<ObjectId> {
        self.view
    }

    /// Was the file entry at `path` left out of the working copy because this reader could not read it?
    pub fn hidden(&self, path: &VPath) -> bool {
        self.hidden.contains(path)
    }

    /// Did a one-directory clone leave `path` out (`vl clone --only`)?
    pub fn left_out(&self, path: &VPath) -> bool {
        self.chosen.contains(path)
    }

    /// Is `path`, or a folder above it, left out by a one-directory clone ([`Materialised::left_out`])?
    pub fn left_out_by_choice(&self, path: &VPath) -> bool {
        let mut at = Some(path.clone());
        while let Some(p) = at.filter(|p| !p.is_root()) {
            if self.chosen.contains(&p) {
                return true;
            }
            at = p.parent();
        }
        false
    }

    fn with_left_out_as(&self, store: &ObjectStore, to: &ObjectId, shown: Option<&ObjectId>) -> Result<ObjectId> {
        let mut tree = *to;
        for p in self.chosen.iter() {
            let was = match shown {
                Some(s) => lookup(store, s, p)?,
                None => None,
            };
            if lookup(store, &tree, p)? != was {
                tree = crate::conflict::set_entry(store, &tree, p, was)?;
            }
        }
        Ok(tree)
    }

    /// Every hidden path, in order.
    pub fn hidden_paths(&self) -> impl Iterator<Item = &VPath> {
        self.hidden.iter()
    }

    fn own_copy(&self, store: &ObjectStore, fs: &dyn StorageBackend, path: &VPath, old: Option<&TreeEntry>, cache: Option<&StatCache>) -> bool {
        old.is_some_and(|o| holds_version(store, fs, path, o, cache, &self.crlf, &self.fallback))
            || self.own.get(path).is_some_and(|id| fs.read(path).is_ok_and(|d| Object::blob_id(&d) == *id))
    }

    /// Mark `paths` as folders the working copy's change no longer names because its person lost access to them (BUG-1509).
    pub fn mark_lost(&mut self, paths: impl IntoIterator<Item = (VPath, Option<ObjectId>)>) {
        for (p, was) in paths.into_iter().filter(|(p, _)| !p.is_root()) {
            if let Some(w) = was {
                self.left.entry(p.clone()).or_insert(w);
            }
            self.lost.insert(p);
        }
    }

    fn refill_lost(
        &mut self,
        store: &ObjectStore,
        fs: &dyn StorageBackend,
        changes: Vec<TreeChange>,
        cache: Option<&StatCache>,
        report: &mut CheckoutReport,
    ) -> Result<Vec<TreeChange>> {
        let lost: Vec<VPath> = self.lost.iter().filter(|l| changes.iter().any(|c| c.new.is_some() && c.path.starts_with(l))).cloned().collect();
        if lost.is_empty() {
            return Ok(changes);
        }
        let mut guard = SpecialGuard::new(fs);
        let mut versions = Vec::new();
        for l in &lost {
            versions.push((l.clone(), previous_files(store, self.left.remove(l))?));
        }
        versions.sort_by_key(|a| std::cmp::Reverse(a.0.as_str().len()));
        let added_paths: BTreeSet<VPath> = changes
            .iter()
            .filter(|c| c.new.is_some() && c.old.is_none())
            .map(|c| c.path.clone())
            .collect();
        let mut cleaned: BTreeSet<VPath> = BTreeSet::new();
        for (l, old) in &versions {
            for (rel, old_e) in old {
                let path = VPath::new(&format!("{l}/{rel}")).expect("a path below a lost folder");
                if added_paths.contains(&path) || !cleaned.insert(path.clone()) || guard.skip(&path, report)? {
                    continue;
                }
                if let Some(meta) = fs.metadata(&path)? {
                    if meta.kind != NodeKind::Dir && self.own_copy(store, fs, &path, Some(old_e), cache) {
                        fs.remove_file(&path)?;
                        prune_empty_parents(fs, &path)?;
                    } else {
                        self.kept_versions.insert(path.clone(), None);
                        self.kept_edits.insert(path);
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(changes.len());
        for c in changes {
            let at = versions.iter().find(|(l, _)| c.path.starts_with(l));
            if let (Some((l, old)), Some(_), None) = (at, &c.new, &c.old) {
                if guard.skip(&c.path, report)? {
                    continue;
                }
                if let Some(meta) = fs.metadata(&c.path)? {
                    if meta.kind == NodeKind::Dir {
                        if is_empty_dir(fs, &c.path)? {
                            fs.remove_dir_all(&c.path)?;
                        } else {
                            self.kept_versions.insert(c.path.clone(), c.new.as_ref().map(|e| e.id));
                            self.kept_edits.insert(c.path.clone());
                            continue;
                        }
                    } else {
                        let old_entry = if c.path == *l {
                            None
                        } else {
                            let rel = VPath::new(&c.path.as_str()[l.as_str().len() + 1..]).expect("a path below the folder");
                            old.get(&rel)
                        };
                        if !self.own_copy(store, fs, &c.path, old_entry, cache) {
                            self.kept_versions.insert(c.path.clone(), c.new.as_ref().map(|e| e.id));
                            self.kept_edits.insert(c.path.clone());
                            continue;
                        }
                        fs.remove_file(&c.path)?;
                    }
                }
            }
            out.push(c);
        }
        for (l, _) in &versions {
            self.lost.remove(l);
        }
        Ok(out)
    }

    /// Is `path` a folder its person lost access to (BUG-1509)?
    pub fn lost(&self, path: &VPath) -> bool {
        self.lost.contains(path)
    }

    /// Files written back below a folder readable again where the working copy kept the person's own edit of the version left (BUG-1531).
    pub fn kept_edits(&self) -> impl Iterator<Item = &VPath> {
        self.kept_edits.iter()
    }

    /// The version written back where `path`'s edit was kept: `Some(None)` for no file, `None` when not recorded (an older record).
    pub fn kept_version(&self, path: &VPath) -> Option<Option<ObjectId>> {
        self.kept_versions.get(path).copied()
    }

    /// What checkout wrote at `path` instead of the entry itself, if it did and has not written that path since:
    pub fn from_fallback(&self, store: &ObjectStore, path: &VPath) -> Result<Option<ObjectId>> {
        if let Some(fb) = self.fallback.get(path) {
            return Ok(Some(*fb));
        }
        let Some(shown) = self.view else { return Ok(None) };
        Ok(match lookup_opt(store, &shown, path)? {
            Lookup::Entry(e) if e.kind == EntryKind::File => Some(e.id),
            _ => None,
        })
    }

    /// Every conflict written with an unreadable version, with the id of the rendering written (files below a [`view`](Materialised::view) are not listed).
    pub fn fallback_paths(&self) -> impl Iterator<Item = (&VPath, &ObjectId)> {
        self.fallback.iter()
    }

    fn absorb(&mut self, fs: &dyn StorageBackend, changes: &[TreeChange], report: &CheckoutReport) -> Result<()> {
        let untouched: HashSet<&VPath> = report
            .blocked
            .iter()
            .chain(&report.kept_local)
            .chain(&report.protected)
            .chain(&report.redacted)
            .chain(report.obstructed.iter().map(|(p, _)| p))
            .chain(report.nested.iter().map(|(p, _)| p))
            .chain(report.failed.iter().map(|(p, _)| p))
            .collect();
        for c in changes {
            self.hidden.remove(&c.path);
            if !untouched.contains(&c.path) {
                self.kept_edits.remove(&c.path);
                self.kept_versions.remove(&c.path);
            }
            if c.new.is_some() {
                self.own.remove(&c.path);
            }
            let mut up = c.path.parent();
            while let Some(d) = up.filter(|d| !d.is_root()) {
                self.hidden.remove(&d);
                self.left.remove(&d);
                self.refused.remove(&d);
                if c.new.is_some() {
                    self.lost.remove(&d);
                }
                up = d.parent();
            }
            if c.new.is_some() {
                self.lost.remove(&c.path);
            }
            self.fallback.remove(&c.path);
            self.crlf.remove(&c.path);
        }
        for p in &report.crlf {
            self.crlf.insert(p.clone());
        }
        for p in report.redacted.iter().chain(report.failed.iter().map(|(p, _)| p)) {
            if fs.metadata(p)?.is_none_or(|m| m.kind != NodeKind::File) {
                self.hidden.insert(p.clone());
            }
        }
        for (p, fb) in &report.from_fallback {
            self.fallback.insert(p.clone(), *fb);
        }
        Ok(())
    }

    /// Materialise everything the record says is missing or redacted but that this reader can now read in `tree` (the tree the working copy was checked out from): files that were hidden, and conflicts written with a version that was unreadable. Local edits are never overwritten (they are reported as [`CheckoutReport::kept_local`] and dropped from the record: the file is the user's now). When nothing changed, work is limited to the recorded paths and their collision checks.
    pub fn fill_in(
        &mut self,
        store: &std::sync::Arc<ObjectStore>,
        fs: &dyn StorageBackend,
        tree: &ObjectId,
        mut cache: Option<&mut StatCache>,
    ) -> Result<CheckoutReport> {
        let shown = self.view.filter(|shown| shown != tree);
        let changes = match shown {
            Some(id) => diff_trees(store, Some(&id), Some(tree))?,
            None => Vec::new(),
        };
        preflight(store, fs, tree, &changes, Some(self))?;
        let mut total = CheckoutReport::default();
        if let Some(shown) = shown {
            let report = apply_changes(store, fs, Some(&shown), tree, &changes, cache.as_deref_mut(), Some(&self.crlf), Some(&self.fallback), None)?;
            self.absorb(fs, &changes, &report)?;
            self.view = None;
            total.merge(report);
        }
        self.fill_hidden(store, fs, tree, cache, &mut total)?;
        Ok(total)
    }

    fn fill_hidden(
        &mut self,
        store: &std::sync::Arc<ObjectStore>,
        fs: &dyn StorageBackend,
        tree: &ObjectId,
        cache: Option<&mut StatCache>,
        total: &mut CheckoutReport,
    ) -> Result<()> {
        let mut guard = SpecialGuard::new(fs);
        let mut changes = Vec::new();
        let mut hidden_paths: Vec<VPath> = self.hidden.difference(&self.chosen).cloned().collect();
        hidden_paths.sort_by_key(|p| std::cmp::Reverse(p.as_str().len()));
        let mut cleaned_paths: BTreeSet<VPath> = BTreeSet::new();
        let mut emitted_paths: BTreeSet<VPath> = BTreeSet::new();
        for p in hidden_paths {
            match lookup_opt(store, tree, &p)? {
                Lookup::Unreadable => {}
                Lookup::Entry(e) if e.kind == EntryKind::Dir && self.refused.contains(&p) => match store.tree(&e.id) {
                    Ok(_) => {
                        let old = previous_files(store, self.left.get(&p).copied())?;
                        let at = |rel: &VPath| VPath::new(&format!("{p}/{rel}")).expect("a path below a tree's path");
                        let (new_files, still_hidden) = walk_files_hiding(store, &e.id)?;
                        let new_rels: BTreeSet<VPath> = new_files.iter().map(|(rel, _)| rel.clone()).collect();
                        let mut kept: Vec<(VPath, Option<ObjectId>)> = Vec::new();
                        let ours = |path: &VPath, rel: &VPath| self.own_copy(store, fs, path, old.get(rel), cache.as_deref());
                        for (rel, _) in old
                            .iter()
                            .filter(|(rel, _)| !new_rels.contains(*rel) && !still_hidden.iter().any(|h| rel.starts_with(h)))
                        {
                            let path = at(rel);
                            if emitted_paths.contains(&path) || !cleaned_paths.insert(path.clone()) || guard.skip(&path, total)? {
                                continue;
                            }
                            if let Some(meta) = fs.metadata(&path)? {
                                if meta.kind != NodeKind::Dir && ours(&path, rel) {
                                    fs.remove_file(&path)?;
                                    prune_empty_parents(fs, &path)?;
                                } else {
                                    kept.push((path, None));
                                }
                            }
                        }
                        for (rel, f) in new_files {
                            let path = at(&rel);
                            if !emitted_paths.insert(path.clone()) || guard.skip(&path, total)? {
                                continue;
                            }
                            if let Some(meta) = fs.metadata(&path)? {
                                if meta.kind == NodeKind::Dir {
                                    if is_empty_dir(fs, &path)? {
                                        fs.remove_dir_all(&path)?;
                                    } else {
                                        kept.push((path, Some(f.id)));
                                        continue;
                                    }
                                } else if !ours(&path, &rel) {
                                    kept.push((path, Some(f.id)));
                                    continue;
                                } else {
                                    fs.remove_file(&path)?;
                                }
                            }
                            changes.push(TreeChange { path, old: None, new: Some(f) });
                        }
                        for (k, v) in kept {
                            self.kept_versions.insert(k.clone(), v);
                            self.kept_edits.insert(k);
                        }
                        let old_root = self.left.remove(&p);
                        for sub in still_hidden {
                            let full = at(&sub);
                            self.hidden.insert(full.clone());
                            self.refused.insert(full.clone());
                            if let Some(oroot) = old_root {
                                if let Ok(Some(oe)) = crate::tree::lookup(store, &oroot, &sub) {
                                    if oe.kind == EntryKind::Dir {
                                        self.left.entry(full).or_insert(oe.id);
                                    }
                                }
                            }
                        }
                        self.refused.remove(&p);
                        self.hidden.remove(&p);
                    }
                    Err(err) if refused_tree(store, &err) => {}
                    Err(err) => return Err(err),
                },
                Lookup::Entry(e) if e.kind.holds_blob() || e.kind == EntryKind::Conflict => {
                    if can_fill(store, &e) && emitted_paths.insert(p.clone()) {
                        changes.push(TreeChange {
                            path: p,
                            old: None,
                            new: Some(e),
                        });
                    }
                }
                _ => {
                    self.hidden.remove(&p);
                }
            }
        }
        for (p, fb) in self.fallback.clone() {
            match lookup_opt(store, tree, &p)? {
                Lookup::Unreadable => {}
                Lookup::Entry(e) if e.kind == EntryKind::Conflict => {
                    let MaterialisedFile { data, .. } = match read_materialised(store, &e) {
                        Ok(m) => m,
                        Err(err) if err.is_unreadable() => continue,
                        Err(err) => return Err(err),
                    };
                    if Object::blob_id(&data) != fb {
                        changes.push(TreeChange {
                            path: p,
                            old: Some(e.clone()),
                            new: Some(e),
                        });
                    }
                }
                _ => {
                    self.fallback.remove(&p);
                }
            }
        }
        if !changes.is_empty() {
            let report = apply_changes(store, fs, Some(tree), tree, &changes, cache, Some(&self.crlf), Some(&self.fallback), None)?;
            self.absorb(fs, &changes, &report)?;
            total.merge(report);
        }
        Ok(())
    }
}

enum Lookup {
    Entry(TreeEntry),
    Missing,
    /// A directory on the way cannot be opened by this reader.
    Unreadable,
}

fn lookup_opt(store: &ObjectStore, tree: &ObjectId, path: &VPath) -> Result<Lookup> {
    match lookup(store, tree, path) {
        Ok(Some(e)) => Ok(Lookup::Entry(e)),
        Ok(None) => Ok(Lookup::Missing),
        Err(e) if e.is_unreadable() => Ok(Lookup::Unreadable),
        Err(e) => Err(e),
    }
}

/// [`checkout_cached`] that keeps `record` (what `fs` was materialised from relative to `from`, see [`Materialised`]) up to date: the diff starts from what is really on disk, and afterwards the record describes `fs` relative to `to`. Then anything recorded that has become readable is filled in.
pub fn checkout_recorded(
    store: &std::sync::Arc<ObjectStore>,
    fs: &dyn StorageBackend,
    from: Option<&ObjectId>,
    to: &ObjectId,
    record: &mut Materialised,
    mut cache: Option<&mut StatCache>,
) -> Result<CheckoutReport> {
    let shown = record.view.or(from.copied());
    let target = record.with_left_out_as(store, to, shown.as_ref())?;
    let (changes, left_out) = checkout_changes(store, shown.as_ref(), &target)?;
    let changes: Vec<TreeChange> = changes.into_iter().filter(|c| !record.left_out_by_choice(&c.path)).collect();
    preflight(store, fs, to, &changes, Some(record))?;
    let mut report = CheckoutReport::default();
    let changes = record.refill_lost(store, fs, changes, cache.as_deref(), &mut report)?;
    report.merge(apply_changes(store, fs, shown.as_ref(), to, &changes, cache.as_deref_mut(), Some(&record.crlf), Some(&record.fallback), None)?);
    for c in changes.iter().filter(|c| c.new.is_none()) {
        if let Some(o) = &c.old {
            if fs.metadata(&c.path)?.is_some() && holds_version(store, fs, &c.path, o, cache.as_deref(), &record.crlf, &record.fallback) {
                if let Ok(d) = fs.read(&c.path) {
                    record.own.insert(c.path.clone(), Object::blob_id(&d));
                }
            }
        }
    }
    report.redacted.extend(left_out.iter().map(|(p, _)| p.clone()));
    record.absorb(fs, &changes, &report)?;
    for (p, old) in left_out {
        record.lost.remove(&p);
        record.hidden.insert(p.clone());
        record.refused.insert(p.clone());
        if let Some(old) = old {
            record.left.entry(p).or_insert(old);
        }
    }
    record.view = None;
    record.fill_hidden(store, fs, to, cache, &mut report)?;
    Ok(report)
}

/// `vl restore`: bring the paths of `fs` that `wanted` selects from tree `from` to tree `to`, with every rule of a checkout: removals before writes, so a file and a directory can trade places in either direction; nothing in the way that checkout did not write is deleted (it is reported in [`CheckoutReport::obstructed`]); directories the restore empties are removed; local-only, special and nested-repository paths are left alone; a path the filesystem refuses is reported and the rest goes ahead (BUG-201, BUG-209).
pub fn restore_paths(
    store: &std::sync::Arc<ObjectStore>,
    fs: &dyn StorageBackend,
    from: &ObjectId,
    to: &ObjectId,
    wanted: &dyn Fn(&VPath) -> bool,
    record: &mut Materialised,
    cache: Option<&mut StatCache>,
) -> Result<CheckoutReport> {
    let mut changes: Vec<TreeChange> = diff_trees_hiding(store, Some(from), Some(to))?
        .0
        .into_iter()
        .filter(|c| wanted(&c.path))
        .collect();
    let mut force: BTreeSet<VPath> = record.kept_edits.iter().filter(|k| wanted(k)).cloned().collect();
    let in_changes: HashSet<VPath> = changes.iter().map(|c| c.path.clone()).collect();
    let extra: Vec<VPath> = force.iter().filter(|k| !in_changes.contains(*k)).cloned().collect();
    for k in extra {
        match lookup(store, to, &k)? {
            Some(e) if e.kind.is_file_like() || e.kind == EntryKind::Symlink => {
                changes.push(TreeChange { path: k, old: None, new: Some(e) });
            }
            None => {
                changes.push(TreeChange { path: k, old: None, new: None });
            }
            Some(_) => {
                force.remove(&k);
            }
        }
    }
    preflight(store, fs, to, &changes, None)?;
    let report = apply_changes(
        store,
        fs,
        Some(from),
        to,
        &changes,
        cache,
        Some(&record.crlf),
        Some(&record.fallback),
        (!force.is_empty()).then_some(&force),
    )?;
    record.absorb(fs, &changes, &report)?;
    Ok(report)
}

impl CheckoutReport {
    fn merge(&mut self, o: CheckoutReport) {
        self.written += o.written;
        self.removed += o.removed;
        self.redacted.extend(o.redacted);
        self.protected.extend(o.protected);
        self.kept_local.extend(o.kept_local);
        self.blocked.extend(o.blocked);
        self.from_fallback.extend(o.from_fallback);
        self.obstructed.extend(o.obstructed);
        self.nested.extend(o.nested);
        self.crlf.extend(o.crlf);
        for f in o.failed {
            if !self.failed.iter().any(|(p, _)| *p == f.0) {
                self.failed.push(f);
            }
        }
        for w in o.warnings {
            if !self.warnings.contains(&w) {
                self.warnings.push(w);
            }
        }
    }
}

struct SpecialGuard<'a> {
    fs: &'a dyn StorageBackend,
    special: HashMap<VPath, HashSet<String>>,
    /// Directories already seen to be real directories (checkout itself only ever creates real ones).
    real_dirs: HashSet<VPath>,
    /// Directories already checked for a nested repository (checkout never creates a `.veil`, so the answer holds for the whole run).
    nested: HashMap<VPath, bool>,
}

/// Is `path`, or any directory above it, a symlink or other special entry of `fs`? Anything that writes to a working copy outside [`checkout`] (e.g. `vl restore`) must skip such paths.
pub fn behind_special(fs: &dyn StorageBackend, path: &VPath) -> Result<bool> {
    Ok(SpecialGuard::new(fs).blocks(path)? || fs.metadata(path)?.is_some_and(|m| m.kind == NodeKind::Symlink))
}

impl<'a> SpecialGuard<'a> {
    fn new(fs: &'a dyn StorageBackend) -> Self {
        SpecialGuard {
            fs,
            special: HashMap::new(),
            real_dirs: HashSet::new(),
            nested: HashMap::new(),
        }
    }

    fn nested_repository(&mut self, path: &VPath) -> Result<Option<VPath>> {
        for p in path.ancestors() {
            let n = match self.nested.get(&p) {
                Some(n) => *n,
                None => {
                    let n = crate::vfs::is_nested_repository(self.fs, &p)?;
                    self.nested.insert(p.clone(), n);
                    n
                }
            };
            if n {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }

    fn skip(&mut self, path: &VPath, report: &mut CheckoutReport) -> Result<bool> {
        if self.blocks(path)? {
            report.blocked.push(path.clone());
            return Ok(true);
        }
        if let Some(repo) = self.nested_repository(path)? {
            report.nested.push((path.clone(), repo));
            return Ok(true);
        }
        Ok(false)
    }

    fn is_special(&mut self, path: &VPath) -> Result<bool> {
        let Some(dir) = path.parent() else { return Ok(false) };
        if !self.special.contains_key(&dir) {
            let names = match self.fs.list_dir_full(&dir) {
                Ok(l) => l.special.into_iter().collect(),
                Err(e) if e.is_not_found() || matches!(e, VeilError::InvalidPath(_)) => HashSet::new(),
                Err(e) => return Err(e),
            };
            self.special.insert(dir.clone(), names);
        }
        Ok(self.special[&dir].contains(path.file_name()))
    }

    fn file_in_the_way(&mut self, path: &VPath) -> Result<Option<VPath>> {
        for p in path.ancestors() {
            if self.real_dirs.contains(&p) {
                continue;
            }
            match self.fs.metadata(&p)? {
                Some(m) if m.kind == NodeKind::Dir => {
                    self.real_dirs.insert(p);
                }
                Some(_) => return Ok(Some(p)),
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    fn blocks(&mut self, path: &VPath) -> Result<bool> {
        for p in path.ancestors().into_iter().chain(std::iter::once(path.clone())) {
            if self.real_dirs.contains(&p) {
                continue;
            }
            match self.fs.metadata(&p)? {
                Some(m) if m.kind == NodeKind::Dir => {
                    self.real_dirs.insert(p);
                }
                Some(m) if m.kind == NodeKind::Symlink => return Ok(&p != path),
                Some(_) => return Ok(false),
                None => return self.is_special(&p),
            }
        }
        Ok(false)
    }

    fn forget(&mut self, path: &VPath) {
        let prefix = path.child_prefix();
        self.real_dirs.retain(|d| d != path && !d.as_str().starts_with(&prefix));
    }
}

#[derive(Clone, Debug)]
enum Form {
    /// A file entry, or a conflict rendered as a file.
    File(TreeEntry),
    Symlink(TreeEntry),
    Nothing,
}

impl Form {
    fn of(store: &ObjectStore, e: &TreeEntry) -> Form {
        let e = match e.kind {
            EntryKind::Conflict => match store.conflict(&e.id) {
                Ok(c) if c.has_special_terms() => match crate::conflict::shown_side(&c) {
                    Some((_, t)) => t.entry(&e.name),
                    None => return Form::Nothing,
                },
                _ => return Form::File(e.clone()),
            },
            _ => e.clone(),
        };
        match e.kind {
            EntryKind::Symlink => Form::Symlink(e),
            _ => Form::File(e),
        }
    }

    fn entry(&self) -> Option<&TreeEntry> {
        match self {
            Form::File(e) | Form::Symlink(e) => Some(e),
            Form::Nothing => None,
        }
    }
}

/// Update `fs` from tree `from` (what is currently materialised, `None` for an empty directory) to tree `to`. Files outside the diff — including isolated and ignored files — are never touched.
pub fn checkout(
    store: &std::sync::Arc<ObjectStore>,
    fs: &dyn StorageBackend,
    from: Option<&ObjectId>,
    to: &ObjectId,
) -> Result<CheckoutReport> {
    checkout_cached(store, fs, from, to, None)
}

/// [`checkout`] that keeps `fs`'s stat cache consistent: every path that is written or removed is invalidated, and trusted records are used to tell whether a file still holds the content `from` recorded without reading it.
pub fn checkout_cached(
    store: &std::sync::Arc<ObjectStore>,
    fs: &dyn StorageBackend,
    from: Option<&ObjectId>,
    to: &ObjectId,
    cache: Option<&mut StatCache>,
) -> Result<CheckoutReport> {
    let (changes, left_out) = checkout_changes(store, from, to)?;
    preflight(store, fs, to, &changes, None)?;
    let mut report = apply_changes(store, fs, from, to, &changes, cache, None, None, None)?;
    report.redacted.extend(left_out.into_iter().map(|(p, _)| p));
    Ok(report)
}

fn holds_version(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    path: &VPath,
    e: &TreeEntry,
    cache: Option<&StatCache>,
    crlf: &BTreeSet<VPath>,
    fallback: &BTreeMap<VPath, ObjectId>,
) -> bool {
    holds(
        store,
        fs,
        path,
        Some(e),
        cache,
        &Eol {
            from: None,
            crlf: Some(crlf),
            fallback: Some(fallback),
        },
    )
    .unwrap_or(false)
}

type CheckoutChanges = (Vec<TreeChange>, Vec<(VPath, Option<ObjectId>)>);

fn checkout_changes(store: &ObjectStore, from: Option<&ObjectId>, to: &ObjectId) -> Result<CheckoutChanges> {
    let (mut changes, hidden) = diff_trees_hiding(store, from, Some(to))?;
    let mut left_out = Vec::new();
    let readable = |e: &Option<TreeEntry>| -> Result<Option<ObjectId>> {
        match e {
            Some(e) => match store.tree(&e.id) {
                Ok(_) => Ok(Some(e.id)),
                Err(err) if refused_tree(store, &err) => Ok(None),
                Err(err) => Err(err),
            },
            None => Ok(None),
        }
    };
    let under = |dir: &VPath, rel: &VPath| if dir.is_root() { rel.clone() } else { VPath::new(&format!("{dir}/{rel}")).expect("a path below a tree's path") };
    for h in hidden {
        if h.path.is_root() {
            if let Some(e) = &h.new {
                store.tree(&e.id)?;
            }
        }
        match (readable(&h.old)?, readable(&h.new)?) {
            (old, Some(new)) => {
                let (files, still_hidden) = walk_files_hiding(store, &new)?;
                for (rel, e) in files {
                    changes.push(TreeChange { path: under(&h.path, &rel), old: None, new: Some(e) });
                }
                for sub in still_hidden {
                    let old_sub = old.and_then(|o| {
                        crate::tree::lookup(store, &o, &sub)
                            .ok()
                            .flatten()
                            .filter(|e| e.kind == EntryKind::Dir)
                            .map(|e| e.id)
                    });
                    left_out.push((under(&h.path, &sub), old_sub));
                }
            }
            (old, None) => {
                if let Some(old) = old {
                    for (rel, e) in walk_files_hiding(store, &old)?.0 {
                        changes.push(TreeChange { path: under(&h.path, &rel), old: Some(e), new: None });
                    }
                }
                if h.new.is_some() {
                    left_out.push((h.path, old));
                }
            }
        }
    }
    Ok((changes, left_out))
}

struct Eol<'s> {
    from: Option<Attrs<'s>>,
    crlf: Option<&'s BTreeSet<VPath>>,
    fallback: Option<&'s BTreeMap<VPath, ObjectId>>,
}

impl Eol<'_> {
    fn matches_fallback(&self, path: &VPath, data: &[u8]) -> bool {
        let Some(&fb) = self.fallback.and_then(|m| m.get(path)) else {
            return false;
        };
        if Object::blob_id(data) == fb {
            return true;
        }
        if memchr::memchr(b'\r', data).is_none() {
            return false;
        }
        if self.crlf.is_some_and(|c| c.contains(path)) {
            if let ToOdb::Converted(lf) = to_odb(data, Conversion::Text { crlf: false }, || false) {
                if Object::blob_id(&lf) == fb {
                    return true;
                }
            }
        }
        if let Some(a) = &self.from {
            if let ToOdb::Converted(lf) = to_odb(data, a.for_path(path).conversion, || false) {
                if Object::blob_id(&lf) == fb {
                    return true;
                }
            }
        }
        false
    }

    fn stands_for(&self, path: &VPath, data: &[u8], want: &[u8]) -> bool {
        if data == want {
            return true;
        }
        if memchr::memchr(b'\r', data).is_none() {
            return false;
        }
        if self.crlf.is_some_and(|c| c.contains(path)) && lf_to_crlf(want) == data {
            return true;
        }
        match &self.from {
            Some(a) => matches!(
                to_odb(data, a.for_path(path).conversion, || memchr::memchr(b'\r', want).is_some()),
                ToOdb::Converted(v) if v == want
            ),
            None => false,
        }
    }
}

// NameCollision promises that nothing changed on disk. Include every
// directory a later refill may write before even removing old copies.
fn preflight(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    to: &ObjectId,
    changes: &[TreeChange],
    record: Option<&Materialised>,
) -> Result<()> {
    let folding = fs.name_folding();
    if !folding.folds() {
        return Ok(());
    }
    let mut dirs = BTreeSet::new();
    let mut include = |path: &VPath| {
        dirs.insert(VPath::root());
        dirs.extend(path.ancestors());
    };
    for c in changes.iter().filter(|c| c.new.is_some()) {
        include(&c.path);
    }
    if let Some(record) = record {
        for p in record.hidden.difference(&record.chosen) {
            let Lookup::Entry(e) = lookup_opt(store, to, p)? else { continue };
            if e.kind == EntryKind::Dir && record.refused.contains(p) {
                for (rel, _) in walk_files_hiding(store, &e.id)?.0 {
                    include(&VPath::new(&format!("{p}/{rel}"))?);
                }
            } else if can_fill(store, &e) {
                include(p);
            }
        }
        for p in record.fallback.keys() {
            if matches!(lookup_opt(store, to, p)?, Lookup::Entry(e) if e.kind == EntryKind::Conflict) {
                include(p);
            }
        }
    }
    let found = name_collisions(store, to, folding, Some(&dirs))?;
    if !found.is_empty() {
        return Err(collision_error(&found, folding));
    }
    Ok(())
}

fn can_fill(store: &ObjectStore, e: &TreeEntry) -> bool {
    (e.kind.holds_blob() || e.kind == EntryKind::Conflict)
        && store.entry_readable(e)
        && (e.kind != EntryKind::Conflict || Form::of(store, e).entry().is_some_and(|f| store.entry_readable(f)))
}

#[allow(clippy::too_many_arguments)]
fn apply_changes(
    store: &std::sync::Arc<ObjectStore>,
    fs: &dyn StorageBackend,
    from: Option<&ObjectId>,
    to: &ObjectId,
    changes: &[TreeChange],
    mut cache: Option<&mut StatCache>,
    crlf: Option<&BTreeSet<VPath>>,
    fallback: Option<&BTreeMap<VPath, ObjectId>>,
    force: Option<&BTreeSet<VPath>>,
) -> Result<CheckoutReport> {
    let mut report = CheckoutReport::default();
    let eol = Eol {
        from: from.map(|f| Attrs::for_tree(store, *f)),
        crlf,
        fallback,
    };
    let attrs = Attrs::for_tree(store, *to);
    if let Some(c) = changes.iter().find(|c| c.path.components().any(is_reserved_name)) {
        return Err(VeilError::InvalidPath(format!("{:?} is inside reserved .veil", c.path.as_str())));
    }
    let folding = fs.name_folding();
    let accepted = crate::policy::load_accepted(fs).ok().flatten();
    let (policy, warning) = crate::policy::load_from_tree_or_accepted(store, to, folding, accepted.as_deref())?;
    report.warnings.extend(warning);
    let mut guard = SpecialGuard::new(fs);
    let mut staged = Vec::new();

    for c in changes.iter().filter(|c| c.new.is_none()) {
        if is_local_only(&policy, &c.path, folding) {
            continue;
        }
        if guard.skip(&c.path, &mut report)? {
            continue;
        }
        if let Some(NodeKind::File | NodeKind::Symlink) = fs.metadata(&c.path)?.map(|m| m.kind) {
            let forced = force.is_some_and(|f| f.contains(&c.path));
            if !forced && !holds(store, fs, &c.path, c.old.as_ref(), cache.as_deref(), &eol)? {
                report.kept_local.push(c.path.clone());
                continue;
            }
            if let Err(e) = fs.remove_file(&c.path) {
                per_file(&mut report, &c.path, e)?;
                continue;
            }
            sync_parent_later(fs, &c.path)?;
            forget(&mut cache, &c.path);
            report.removed += 1;
        }
        prune_empty_parents(fs, &c.path)?;
    }
    let mut jobs: Vec<Job<'_>> = Vec::new();
    for c in changes {
        let Some(new) = &c.new else { continue };
        if policy.classify(&c.path, false).builtin_vcs {
            continue;
        }
        if is_local_only(&policy, &c.path, folding) && fs.exists(&c.path)? {
            report.protected.push(c.path.clone());
            continue;
        }
        if guard.skip(&c.path, &mut report)? {
            continue;
        }
        let form = Form::of(store, new);
        if matches!(form, Form::Nothing) {
            continue;
        }
        let forced = force.is_some_and(|f| f.contains(&c.path));
        if let Form::Symlink(e) = &form {
            apply_special(store, fs, c, e, &policy, &mut guard, &mut report, cache.as_deref_mut(), &eol, forced)?;
            continue;
        }
        let new = form.entry().expect("a form with an entry");
        if let Some(obstacle) = guard.file_in_the_way(&c.path)? {
            report.obstructed.push((c.path.clone(), obstacle));
            continue;
        }
        let mut current = fs.metadata(&c.path)?;
        if current.as_ref().is_some_and(|m| m.kind == NodeKind::Symlink) {
            if !forced && !holds(store, fs, &c.path, c.old.as_ref(), cache.as_deref(), &eol)? {
                report.blocked.push(c.path.clone());
                continue;
            }
            if let Err(e) = fs.remove_file(&c.path) {
                per_file(&mut report, &c.path, e)?;
                continue;
            }
            current = None;
        }
        if current.as_ref().is_some_and(|m| m.kind == NodeKind::Dir) && new.kind.is_file_like() {
            if !is_empty_dir(fs, &c.path)? {
                report.obstructed.push((c.path.clone(), c.path.clone()));
                continue;
            }
            fs.remove_dir_all(&c.path)?;
            guard.forget(&c.path);
            current = None;
        }
        let local_edit = !forced
            && current.as_ref().is_some_and(|m| m.kind == NodeKind::File)
            && !holds(store, fs, &c.path, c.old.as_ref(), cache.as_deref(), &eol)?;
        let conversion = attrs.for_path(&c.path).conversion;
        if !local_edit
            && new.kind == EntryKind::File
            && !conversion.writes_crlf()
            && fs.clones()
            && store.entry_readable(new)
            && fs.clone_known(&c.path, &new.id)?
        {
            forget(&mut cache, &c.path);
            if let Err(e) = fs.set_executable(&c.path, new.executable) {
                let _ = fs.remove_file(&c.path);
                per_file(&mut report, &c.path, e)?;
                continue;
            }
            report.written += 1;
            continue;
        }
        jobs.push(Job {
            change: c,
            entry: new.clone(),
            conversion,
            local_edit,
            had_file: current.is_some_and(|m| m.kind == NodeKind::File),
        });
    }
    let small = |j: &Job<'_>| j.entry.size <= PARALLEL_FILE_MAX;
    let small_jobs: Vec<&Job<'_>> = jobs.iter().filter(|j| small(j)).collect();
    let no_fetch = !store.fetching_enabled();
    let mut parallel = parallel_map(&small_jobs, |j| {
        if no_fetch {
            store.without_fetching(|| stage_one(store, fs, j))
        } else {
            stage_one(store, fs, j)
        }
    })
    .into_iter();
    let outcomes: Vec<Staging1<'_>> = jobs
        .iter()
        .map(|j| match small(j) {
            true => parallel.next().expect("one outcome per small file"),
            false => stage_one(store, fs, j),
        })
        .collect();
    let mut fatal = None;
    for (j, outcome) in jobs.iter().zip(outcomes) {
        let path = &j.change.path;
        match outcome {
            Staging1::Staged(s) => {
                forget(&mut cache, path);
                staged.push(s);
            }
            Staging1::KeptLocal => report.kept_local.push(path.clone()),
            Staging1::Failed(e) => {
                forget(&mut cache, path);
                drop_previous_version(fs, path, j.change.old.is_some() && !j.local_edit)?;
                if let Err(e) = per_file(&mut report, path, e) {
                    fatal.get_or_insert(e);
                }
            }
            Staging1::Unreadable => {
                if j.change.old.is_some() && j.had_file {
                    if j.local_edit {
                        report.kept_local.push(path.clone());
                    } else {
                        fs.remove_file(path)?;
                        sync_parent_later(fs, path)?;
                        forget(&mut cache, path);
                        report.removed += 1;
                        prune_empty_parents(fs, path)?;
                    }
                }
                report.redacted.push(path.clone());
            }
            Staging1::Fatal(e) => {
                fatal.get_or_insert(e);
            }
        }
    }
    if let Some(e) = fatal {
        return Err(e);
    }
    if !changes.is_empty() {
        publish(fs, staged, &mut report)?;
    }
    for w in attrs.warnings().into_iter().chain(eol.from.iter().flat_map(|a| a.warnings())) {
        if !report.warnings.contains(&w) {
            report.warnings.push(w);
        }
    }
    Ok(report)
}

struct Job<'c> {
    change: &'c TreeChange,
    entry: TreeEntry,
    conversion: crate::attributes::Conversion,
    /// The working copy holds an edit of the user's at the path.
    local_edit: bool,
    /// The path held a file before.
    had_file: bool,
}

enum Staging1<'a> {
    Staged(Staged<'a>),
    /// A local edit that differs from the new version: kept.
    KeptLocal,
    /// Writing it failed ([`per_file`] decides whether that is fatal).
    Failed(VeilError),
    /// This reader cannot read the new version.
    Unreadable,
    Fatal(VeilError),
}

fn stage_one<'a>(store: &ObjectStore, fs: &'a dyn StorageBackend, j: &Job<'_>) -> Staging1<'a> {
    let c = j.change;
    let new = &j.entry;
    let MaterialisedFile { data, fallback, executable, secret } = match read_materialised(store, new) {
        Ok(r) => r,
        Err(e) if e.is_unreadable() => return Staging1::Unreadable,
        Err(e) => return Staging1::Fatal(e),
    };
    let (data, crlf) = match to_worktree(&data, j.conversion) {
        Some(d) => (d, true),
        None => (data, false),
    };
    if j.local_edit && fs.read(&c.path).map_or(true, |d| d != data) {
        return Staging1::KeptLocal;
    }
    let staged = match secret {
        true => fs.write_secret_staged(&c.path, &data, executable),
        false => fs.write_staged(&c.path, &data).and_then(|at| match fs.set_executable(&at, executable) {
            Ok(()) => Ok(at),
            Err(e) => {
                if at != c.path {
                    let _ = fs.remove_file(&at);
                }
                Err(e)
            }
        }),
    };
    match staged {
        Ok(at) => Staging1::Staged(Staged {
            fs,
            temp: (at != c.path).then_some(at),
            path: c.path.clone(),
            replaces: c.old.is_some() && !j.local_edit,
            crlf,
            fallback,
        }),
        Err(e) => Staging1::Failed(e),
    }
}

const PARALLEL_FILE_MAX: u64 = 256 << 10;

const PARALLEL_THREADS: usize = 8;

fn parallel_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = match cfg!(feature = "os") && items.len() >= 64 {
        true => std::thread::available_parallelism().map_or(1, |n| n.get()).min(PARALLEL_THREADS),
        false => 1,
    };
    if threads <= 1 {
        return items.iter().map(f).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<(usize, R)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(16, std::sync::atomic::Ordering::Relaxed);
                        if i >= items.len() {
                            return mine;
                        }
                        for (k, item) in items[i..(i + 16).min(items.len())].iter().enumerate() {
                            mine.push((i + k, f(item)));
                        }
                    }
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().expect("a checkout thread panicked")).collect()
    });
    out.sort_unstable_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

// Each outcome owns its temp from the moment staging succeeds, including
// while we process earlier outcomes that can still fail.
struct Staged<'a> {
    fs: &'a dyn StorageBackend,
    temp: Option<VPath>,
    path: VPath,
    /// It replaces the version `from` put at `path` (not a local edit).
    replaces: bool,
    crlf: bool,
    fallback: Option<ObjectId>,
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if let Some(temp) = &self.temp {
            let _ = self.fs.remove_file(temp);
        }
    }
}

fn publish(fs: &dyn StorageBackend, mut files: Vec<Staged<'_>>, report: &mut CheckoutReport) -> Result<()> {
    fs.sync_barrier()?;
    let renames = parallel_map(&files, |s| s.temp.as_ref().map(|at| fs.rename_unsynced(at, &s.path)));
    // Disarm every successful rename before the first fallible cleanup.
    for (s, r) in files.iter_mut().zip(&renames) {
        if matches!(r, Some(Ok(()))) {
            s.temp = None;
        }
    }
    let mut renamed = false;
    let mut fatal = None;
    for (s, r) in files.into_iter().zip(renames) {
        match r {
            Some(Err(e)) => {
                drop_previous_version(fs, &s.path, s.replaces)?;
                if let Err(e) = per_file(report, &s.path, e) {
                    fatal.get_or_insert(e);
                }
                continue;
            }
            Some(Ok(())) => renamed = true,
            None => {}
        }
        report.written += 1;
        if s.crlf {
            report.crlf.push(s.path.clone());
        }
        if let Some(fb) = s.fallback {
            report.from_fallback.push((s.path.clone(), fb));
        }
    }
    if let Some(e) = fatal {
        return Err(e);
    }
    if renamed {
        fs.sync_barrier()?;
    }
    Ok(())
}

fn drop_previous_version(fs: &dyn StorageBackend, path: &VPath, replaces: bool) -> Result<()> {
    if replaces && fs.metadata(path)?.is_some_and(|m| m.kind == NodeKind::File) {
        let _ = fs.remove_file(path);
    }
    Ok(())
}

fn sync_parent_later(fs: &dyn StorageBackend, path: &VPath) -> Result<()> {
    fs.sync_dir_later(&path.parent().unwrap_or_else(VPath::root))
}

/// After a move of the working copy from tree `from` to tree `to` was interrupted and has been finished: remove the temp files the interrupted checkout staged ([`StorageBackend::write_staged`]) and never renamed into place, in the directories of the paths it wrote. Snapshots ignore them anyway; this only tidies the directory.
pub fn remove_staging_debris(store: &ObjectStore, fs: &dyn StorageBackend, from: &ObjectId, to: &ObjectId) -> Result<()> {
    let dirs: BTreeSet<VPath> = diff_trees_hiding(store, Some(from), Some(to))?
        .0
        .into_iter()
        .filter(|c| c.new.is_some())
        .map(|c| c.path.parent().unwrap_or_else(VPath::root))
        .collect();
    for dir in dirs {
        let entries = match fs.list_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.is_not_found() || matches!(e, VeilError::Io { .. } | VeilError::InvalidPath(_)) => continue,
            Err(e) => return Err(e),
        };
        for e in entries.into_iter().filter(|e| e.kind == NodeKind::File && crate::vfs::is_temp_name(&e.name)) {
            fs.remove_file(&dir.join(&e.name))?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_special(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    c: &TreeChange,
    e: &TreeEntry,
    policy: &Policy,
    guard: &mut SpecialGuard<'_>,
    report: &mut CheckoutReport,
    mut cache: Option<&mut StatCache>,
    eol: &Eol<'_>,
    forced: bool,
) -> Result<()> {
    let path = &c.path;
    let current = fs.metadata(path)?;
    let ours = |fs: &dyn StorageBackend| -> Result<bool> {
        if forced {
            return Ok(true);
        }
        holds(store, fs, path, c.old.as_ref(), None, eol)
    };
    if policy.classify_link(path).builtin_vcs {
        return Ok(());
    }
    if crate::policy::is_policy_path(path, fs.name_folding()) {
        report.failed.push((path.clone(), "a .veilpolicy symlink is never written; the policy must be a file".into()));
        return Ok(());
    }
    if let Some(obstacle) = guard.file_in_the_way(path)? {
        report.obstructed.push((path.clone(), obstacle));
        return Ok(());
    }
    let target = match store.read_blob(&e.id) {
        Ok(target) => target,
        Err(err) if err.is_unreadable() => {
            remove_ours(store, fs, c, current.as_ref(), report, &mut cache, eol)?;
            report.redacted.push(path.clone());
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    if let Err(err) = crate::vfs::check_link_target(&target) {
        remove_ours(store, fs, c, current.as_ref(), report, &mut cache, eol)?;
        report.failed.push((path.clone(), err.to_string()));
        return Ok(());
    }
    if !fs.supports_links() {
        remove_ours(store, fs, c, current.as_ref(), report, &mut cache, eol)?;
        report.failed.push((
            path.clone(),
            format!("this working copy's storage ({}) cannot hold symlinks; the link stays recorded, untouched", fs.kind()),
        ));
        return Ok(());
    }
    match current.as_ref().map(|m| m.kind) {
        None => {}
        Some(NodeKind::Symlink) if fs.read_link(path).is_ok_and(|t| t == target) => return Ok(()),
        Some(NodeKind::File | NodeKind::Symlink) => {
            if !ours(fs)? {
                report.kept_local.push(path.clone());
                return Ok(());
            }
        }
        Some(NodeKind::Dir) => {
            if !is_empty_dir(fs, path)? {
                report.obstructed.push((path.clone(), path.clone()));
                return Ok(());
            }
            fs.remove_dir_all(path)?;
            guard.forget(path);
        }
    }
    if let Err(err) = fs.write_link(path, &target) {
        forget(&mut cache, path);
        if c.old.is_some() && current.as_ref().is_some_and(|m| m.kind != NodeKind::Dir) && ours(fs)? {
            let _ = fs.remove_file(path);
        }
        if let VeilError::Policy(why) = err {
            report.failed.push((path.clone(), why));
            return Ok(());
        }
        per_file(report, path, err)?;
        return Ok(());
    }
    forget(&mut cache, path);
    guard.forget(path);
    report.written += 1;
    Ok(())
}

fn remove_ours(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    c: &TreeChange,
    current: Option<&crate::vfs::Metadata>,
    report: &mut CheckoutReport,
    cache: &mut Option<&mut StatCache>,
    eol: &Eol<'_>,
) -> Result<()> {
    if c.old.is_none() || !current.is_some_and(|m| matches!(m.kind, NodeKind::File | NodeKind::Symlink)) {
        return Ok(());
    }
    if holds(store, fs, &c.path, c.old.as_ref(), cache.as_deref(), eol)? {
        fs.remove_file(&c.path)?;
        forget(cache, &c.path);
        report.removed += 1;
        prune_empty_parents(fs, &c.path)?;
    } else {
        report.kept_local.push(c.path.clone());
    }
    Ok(())
}

fn per_file(report: &mut CheckoutReport, path: &VPath, e: VeilError) -> Result<()> {
    match e {
        VeilError::Io { source, .. } if !whole_filesystem(&source) => {
            report.failed.push((path.clone(), source.to_string()));
            Ok(())
        }
        VeilError::InvalidPath(why) => {
            report.failed.push((path.clone(), why));
            Ok(())
        }
        e if e.is_not_found() => {
            report.failed.push((path.clone(), e.to_string()));
            Ok(())
        }
        e => Err(e),
    }
}

fn whole_filesystem(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    matches!(e.kind(), K::StorageFull | K::ReadOnlyFilesystem | K::QuotaExceeded)
}

struct MaterialisedFile {
    data: Vec<u8>,
    fallback: Option<ObjectId>,
    executable: bool,
    secret: bool,
}

fn read_materialised(store: &ObjectStore, e: &TreeEntry) -> Result<MaterialisedFile> {
    if e.kind == EntryKind::Conflict {
        let m = crate::conflict::materialize_entry(store, e, crate::conflict::Audience::Reader)?;
        return Ok(MaterialisedFile {
            fallback: m.unreadable_side.then(|| Object::blob_id(&m.content)),
            data: m.content,
            executable: m.executable,
            secret: !m.visibility.is_public(),
        });
    }
    Ok(MaterialisedFile {
        data: store.read_blob(&e.id)?,
        fallback: None,
        executable: e.executable,
        secret: !e.visibility.is_public(),
    })
}

fn holds(
    store: &ObjectStore,
    fs: &dyn StorageBackend,
    path: &VPath,
    entry: Option<&TreeEntry>,
    cache: Option<&StatCache>,
    eol: &Eol<'_>,
) -> Result<bool> {
    let form = entry.map(|e| Form::of(store, e));
    let entry = match &form {
        Some(Form::Symlink(e)) => {
            if !fs.metadata(path)?.is_some_and(|m| m.kind == NodeKind::Symlink) {
                return Ok(false);
            }
            let Ok(target) = fs.read_link(path) else { return Ok(false) };
            return match store.read_blob(&e.id) {
                Ok(want) => Ok(want == target),
                Err(err) if err.is_unreadable() || err.is_not_found() => Ok(false),
                Err(err) => Err(err),
            };
        }
        Some(Form::File(e)) if e.kind.is_file_like() => e,
        _ => return Ok(false),
    };
    if entry.kind == EntryKind::Conflict {
        let data = match fs.read_opt(path) {
            Ok(Some(d)) => d,
            Ok(None) | Err(VeilError::Io { .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        if eol.matches_fallback(path, &data) {
            return Ok(true);
        }
        return match read_materialised(store, entry) {
            Ok(expected) => Ok(eol.stands_for(path, &data, &expected.data)),
            Err(e) if e.is_unreadable() => Ok(false),
            Err(e) => Err(e),
        };
    }
    if let (Some(cache), Some(meta)) = (cache, fs.metadata(path)?) {
        if let Some(rec) = cache.trusted(path, &meta) {
            if rec.content == entry.id
                || rec.sealed.as_ref().is_some_and(|(_, id)| *id == entry.id)
                || rec.eol.as_ref().is_some_and(|f| f.recorded == Some(entry.id))
            {
                return Ok(true);
            }
        }
    }
    let data = match fs.read_opt(path) {
        Ok(Some(d)) => d,
        Ok(None) | Err(VeilError::Io { .. }) => return Ok(false),
        Err(e) => return Err(e),
    };
    if entry.visibility.is_public() && Object::blob_id(&data) == entry.id {
        return Ok(true);
    }
    match store.read_entry(entry) {
        Ok(expected) => Ok(eol.stands_for(path, &data, &expected)),
        Err(e) if e.is_unreadable() => Ok(false),
        Err(e) => Err(e),
    }
}

fn forget(cache: &mut Option<&mut StatCache>, path: &VPath) {
    if let Some(c) = cache.as_deref_mut() {
        c.invalidate(path);
    }
}

fn is_local_only(policy: &Policy, path: &VPath, folding: NameFolding) -> bool {
    matches!(policy.classify_with_folding(path, false, folding).tier, Tier::Isolated | Tier::Ignored)
}

fn prune_empty_parents(fs: &dyn StorageBackend, path: &VPath) -> Result<()> {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.is_root() || !is_empty_dir(fs, &dir)? {
            break;
        }
        fs.remove_dir_all(&dir)?;
        sync_parent_later(fs, &dir)?;
        cur = dir.parent();
    }
    Ok(())
}

fn is_empty_dir(fs: &dyn StorageBackend, dir: &VPath) -> Result<bool> {
    match fs.list_dir_full(dir) {
        Ok(l) => Ok(l.entries.is_empty() && l.special.is_empty() && l.unrepresentable.is_empty()),
        Err(e) if e.is_not_found() || matches!(e, VeilError::Io { .. } | VeilError::InvalidPath(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Pairs of entries of tree `root` that a backend with `folding` would store as a single file or directory, looking only at the directories in `dirs` (every directory of the tree when `None`). Directories this reader cannot open (sealed without a key) are skipped: nothing in them is materialised.
pub fn name_collisions(
    store: &ObjectStore,
    root: &ObjectId,
    folding: NameFolding,
    dirs: Option<&BTreeSet<VPath>>,
) -> Result<Vec<(VPath, VPath)>> {
    let mut out = Vec::new();
    if !folding.folds() {
        return Ok(out);
    }
    let open = |id: &ObjectId| match store.tree(id) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.is_unreadable() => Ok(None),
        Err(e) => Err(e),
    };
    let check = |dir: &VPath, tree: &crate::object::Tree, out: &mut Vec<(VPath, VPath)>| {
        let mut seen: HashMap<std::borrow::Cow<'_, str>, &str> = HashMap::new();
        for e in &tree.entries {
            if let Some(other) = seen.insert(folding.key(&e.name), &e.name) {
                out.push((dir.join(other), dir.join(&e.name)));
            }
        }
    };
    match dirs {
        Some(dirs) => {
            for dir in dirs {
                let entry = match lookup(store, root, dir) {
                    Ok(e) => e,
                    Err(e) if e.is_unreadable() => continue,
                    Err(e) => return Err(e),
                };
                if let Some(tree) = entry.filter(|e| e.kind == EntryKind::Dir).map(|e| open(&e.id)).transpose()?.flatten() {
                    check(dir, &tree, &mut out);
                }
            }
        }
        None => {
            let mut stack = vec![(VPath::root(), *root)];
            while let Some((dir, id)) = stack.pop() {
                let Some(tree) = open(&id)? else { continue };
                check(&dir, &tree, &mut out);
                for e in tree.entries.iter().filter(|e| e.kind == EntryKind::Dir) {
                    stack.push((dir.join(&e.name), e.id));
                }
            }
        }
    }
    Ok(out)
}

/// The error checkout returns for [`name_collisions`].
pub fn collision_error(found: &[(VPath, VPath)], folding: NameFolding) -> VeilError {
    const SHOWN: usize = 10;
    let mut pairs: Vec<String> = found
        .iter()
        .take(SHOWN)
        .map(|(a, b)| format!("'{a}' and '{b}'"))
        .collect();
    if found.len() > SHOWN {
        pairs.push(format!("and {} more", found.len() - SHOWN));
    }
    VeilError::NameCollision(format!(
        "cannot check out this snapshot here: the working copy's filesystem is {}, so these tracked paths would be the same file: {}. \
         Nothing in the working copy was changed. Rename one of each pair (on a case-sensitive machine, e.g. Linux) and commit that",
        folding.describe(),
        pairs.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{vfs::{DirEntry, Metadata}, MemoryBackend, Repo, Tree, Visibility};
    use std::sync::{atomic::{AtomicBool, Ordering}, Arc};

    fn files(store: &ObjectStore, names: &[&str], data: &[u8]) -> ObjectId {
        let id = store.store_file(data, &Visibility::Public).unwrap();
        let entries = names.iter().map(|name| TreeEntry {
            kind: EntryKind::File,
            size: data.len() as u64,
            ..TreeEntry::dir(name, id)
        }).collect();
        store.put_tree(&Tree { entries }).unwrap()
    }

    fn folder(store: &ObjectStore, contents: ObjectId) -> ObjectId {
        store.put_tree(&Tree { entries: vec![TreeEntry::dir("d", contents)] }).unwrap()
    }

    fn returning(old: ObjectId, lost: bool) -> Materialised {
        if lost {
            let mut record = Materialised::default();
            record.mark_lost([(VPath::new("d").unwrap(), Some(old))]);
            record
        } else {
            let saved = format!(r#"{{"hidden":["d"],"left":{{"d":"{old}"}},"refused":["d"]}}"#);
            let record = serde_json::from_str(&saved).unwrap();
            assert_eq!(serde_json::to_string(&record).unwrap(), saved);
            record
        }
    }

    #[test]
    fn returning_folders_respect_a_new_nested_repository() {
        let repo = Repo::init(Arc::new(MemoryBackend::new()), None, "user").unwrap();
        let store = repo.store();
        let old = files(store, &["old", "x"], b"old");
        let to = folder(store, files(store, &["x"], b"new"));
        for lost in [true, false] {
            let fs = MemoryBackend::from_files([("d/old", &b"old"[..]), ("d/x", b"old")]).unwrap();
            fs.create_dir_all(&VPath::new("d/.veil").unwrap()).unwrap();
            let mut record = returning(old, lost);
            let report = if lost {
                checkout_recorded(store, &fs, None, &to, &mut record, None)
            } else {
                record.fill_in(store, &fs, &to, None)
            }.unwrap();
            assert_eq!(report.nested.len(), 2);
            for name in ["d/old", "d/x"] {
                let p = VPath::new(name).unwrap();
                assert_eq!(fs.read(&p).unwrap(), b"old");
                assert!(report.nested.contains(&(p, VPath::new("d").unwrap())));
            }
        }
    }

    // Advertise case folding and optionally fail staging or publication,
    // then fail the previous-version metadata check for the first file.
    #[derive(Debug, Default)]
    struct TestFs {
        inner: MemoryBackend,
        fail_stage: bool,
        failed: AtomicBool,
    }

    impl StorageBackend for TestFs {
        fn kind(&self) -> &'static str { "test" }
        fn name_folding(&self) -> NameFolding { NameFolding::MACOS }
        fn read(&self, p: &VPath) -> Result<Vec<u8>> { self.inner.read(p) }
        fn write(&self, p: &VPath, data: &[u8]) -> Result<()> { self.inner.write(p, data) }
        fn create_new(&self, p: &VPath, data: &[u8]) -> Result<bool> { self.inner.create_new(p, data) }
        fn remove_file(&self, p: &VPath) -> Result<()> { self.inner.remove_file(p) }
        fn create_dir_all(&self, p: &VPath) -> Result<()> { self.inner.create_dir_all(p) }
        fn remove_dir_all(&self, p: &VPath) -> Result<()> { self.inner.remove_dir_all(p) }
        fn list_dir(&self, p: &VPath) -> Result<Vec<DirEntry>> { self.inner.list_dir(p) }
        fn set_executable(&self, p: &VPath, x: bool) -> Result<()> { self.inner.set_executable(p, x) }
        fn metadata(&self, p: &VPath) -> Result<Option<Metadata>> {
            if self.failed.load(Ordering::Relaxed) && p.as_str() == "a" {
                return Err(VeilError::repo("metadata failed"));
            }
            self.inner.metadata(p)
        }
        fn write_staged(&self, p: &VPath, data: &[u8]) -> Result<VPath> {
            if self.fail_stage && p.as_str() == "a" {
                self.failed.store(true, Ordering::Relaxed);
                return Err(VeilError::repo("staging failed"));
            }
            let temp = VPath::new(&format!(".{p}.vltmp12345678"))?;
            self.write(&temp, data)?;
            Ok(temp)
        }
        fn rename_unsynced(&self, _: &VPath, _: &VPath) -> Result<()> {
            self.failed.store(true, Ordering::Relaxed);
            Err(VeilError::repo("rename failed"))
        }
    }

    #[test]
    fn collisions_in_returning_folders_precede_all_removals() {
        let repo = Repo::init(Arc::new(MemoryBackend::new()), None, "user").unwrap();
        let store = repo.store();
        let old = files(store, &["old"], b"old");
        let colliding = files(store, &["A", "a"], b"new");
        let to = folder(store, colliding);
        let from = store.put_tree(&Tree {
            entries: vec![
                TreeEntry::dir("d", colliding),
                TreeEntry { kind: EntryKind::File, size: 3, ..TreeEntry::dir("other", Object::blob_id(b"old")) },
            ],
        }).unwrap();
        for lost in [true, false] {
            let fs = TestFs::default();
            let path = VPath::new("d/old").unwrap();
            let other = VPath::new("other").unwrap();
            fs.write(&path, b"old").unwrap();
            fs.write(&other, b"old").unwrap();
            let mut record = returning(old, lost);
            let before = record.clone();
            let result = checkout_recorded(store, &fs, (!lost).then_some(&from), &to, &mut record, None);
            assert!(matches!(result, Err(VeilError::NameCollision(_))), "{result:?}");
            assert_eq!(record, before);
            assert_eq!(fs.read(&path).unwrap(), b"old");
            assert_eq!(fs.read(&other).unwrap(), b"old");
        }
    }

    #[test]
    fn early_cleanup_errors_leave_no_staged_files() {
        let repo = Repo::init(Arc::new(MemoryBackend::new()), None, "user").unwrap();
        let store = repo.store();
        let from = files(store, &["a", "b"], b"old");
        let to = files(store, &["a", "b"], b"new");
        for fail_stage in [true, false] {
            let fs = TestFs { fail_stage, ..TestFs::default() };
            for name in ["a", "b"] {
                fs.write(&VPath::new(name).unwrap(), b"old").unwrap();
            }
            let error = checkout(store, &fs, Some(&from), &to).unwrap_err();
            assert!(error.to_string().contains("metadata failed"), "{error}");
            assert_eq!(fs.inner.files(), [VPath::new("a").unwrap(), VPath::new("b").unwrap()]);
        }
    }
}
