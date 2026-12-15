//! Three-way tree merge. Works at the tree level (identical subtrees are resolved by id without reading content) and falls back to line-based diff3 for files changed on both sides.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};

use crate::{
    attributes::{Attrs, MergeAttr},
    blame::Reader,
    builder::{verify_sealing, Sealing},
    conflict::{Merge, Term},
    error::{Result, VeilError},
    id::ObjectId,
    object::{ConflictTerm, EntryKind, Tree, TreeEntry, Visibility},
    rename::{Pair, RenameOptions},
    secrets::looks_binary,
    store::ObjectStore,
    tree::{lookup, TreeChange, MAX_TREE_DEPTH},
    vpath::VPath,
};

#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub tree: ObjectId,
    pub conflicts: Vec<VPath>,
    /// Renames the merge followed, for this reader's report only: never stored (threat review 1 of `docs/design/git-parity/2-renames.md`).
    pub renames: Vec<FollowedRename>,
}

impl MergeOutcome {
    /// A merge that needed no work: `tree`, nothing conflicted or renamed.
    pub fn clean(tree: ObjectId) -> MergeOutcome {
        MergeOutcome { tree, conflicts: vec![], renames: vec![] }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A real merge: conflicts are recorded, with markers in text files.
    Merge,
    /// Building a virtual merge base: whatever conflicts takes the base's version (a conflicting text hunk the base's lines), nothing is recorded. Two later versions that disagree on it then both differ from the virtual base and conflict.
    VirtualBase,
}

/// Three-way merge of trees. In a repository of format 4 or later, files that do not merge become conflict entries ([`crate::conflict`]); below format 4, they get conflict markers in their content, as before.
pub fn merge_trees(store: &ObjectStore, base: Option<ObjectId>, ours: ObjectId, theirs: ObjectId) -> Result<MergeOutcome> {
    let markers = store.format() < crate::object::CONFLICT_REPO_FORMAT;
    merge_trees_in(store, base, ours, theirs, Mode::Merge, markers)
}

/// The virtual merge base of two merge bases `ours` and `theirs` (whose own merge base is `base`), for a criss-cross merge (see [`crate::repo::Repo::merge_base_tree`]). What the two bases disagree on is left as `base` has it, so neither base's version of it is taken silently (BUG-244). Markers in the virtual base, as Git writes them, would line up with one side's resolution in a line diff and let it win.
pub fn virtual_merge_base(store: &ObjectStore, base: Option<ObjectId>, ours: ObjectId, theirs: ObjectId) -> Result<ObjectId> {
    let markers = store.format() < crate::object::CONFLICT_REPO_FORMAT;
    Ok(merge_trees_in(store, base, ours, theirs, Mode::VirtualBase, markers)?.tree)
}

fn merge_trees_in(store: &ObjectStore, base: Option<ObjectId>, ours: ObjectId, theirs: ObjectId, mode: Mode, markers: bool) -> Result<MergeOutcome> {
    if ours == theirs || Some(theirs) == base {
        return Ok(MergeOutcome::clean(ours));
    }
    if Some(ours) == base {
        return Ok(MergeOutcome::clean(theirs));
    }
    merge_resolved(store, base, ours, theirs, mode, markers)
}

fn merge_resolved(store: &ObjectStore, base: Option<ObjectId>, ours: ObjectId, theirs: ObjectId, mode: Mode, markers: bool) -> Result<MergeOutcome> {
    if ours == theirs || Some(theirs) == base {
        return Ok(MergeOutcome::clean(ours));
    }
    if Some(ours) == base {
        return Ok(MergeOutcome::clean(theirs));
    }
    prefetch_merged(store, base, ours, theirs)?;
    let plan = match base {
        Some(b) => follow_renames(store, b, ours, theirs)?,
        None => RenamePlan::none(base, ours, theirs),
    };
    let root = |id: &ObjectId| store.tree(id).map_err(|e| refused_as(store, e, &VPath::root()));
    let b = plan.base.as_ref().map(root).transpose()?;
    let o = root(&plan.ours)?;
    let t = root(&plan.theirs)?;
    let mut conflicts = Vec::new();
    let attrs = MergeAttrs::new(store, plan.ours);
    let tree = match merge_dir(store, b, Some((o, plan.ours)), Some((t, plan.theirs)), mode, markers, &mut conflicts, &attrs)? {
        Some(id) => id,
        None => store.empty_tree()?,
    };
    let (tree, renames) = finish_renames(store, tree, plan.renames, mode, markers, &mut conflicts)?;
    Ok(MergeOutcome { tree, conflicts, renames })
}

fn same(a: Option<&TreeEntry>, b: Option<&TreeEntry>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.same_content(y),
        _ => false,
    }
}

fn refused_as(store: &ObjectStore, err: VeilError, path: &VPath) -> VeilError {
    match crate::tree::refused_tree(store, &err) {
        true => crate::tree::no_access(path, "both sides changed it, so it cannot be merged"),
        false => err,
    }
}

fn subtree(store: &ObjectStore, e: Option<&TreeEntry>) -> Result<Option<(Arc<Tree>, ObjectId)>> {
    match e {
        Some(e) if e.kind == EntryKind::Dir => Ok(Some((store.tree(&e.id)?, e.id))),
        _ => Ok(None),
    }
}

fn prefetch_merged(store: &ObjectStore, base: Option<ObjectId>, ours: ObjectId, theirs: ObjectId) -> Result<()> {
    use crate::tree::{diff_trees_hiding, prefetch_changes};
    if !store.may_fetch() {
        return Ok(());
    }
    let file = |e: &Option<TreeEntry>| e.as_ref().is_some_and(|e| e.kind.is_file_like());
    let Some(b) = base else {
        let (ot, _) = diff_trees_hiding(store, Some(&ours), Some(&theirs))?;
        return prefetch_changes(store, Some(&ours), Some(&theirs), ot.iter().filter(|c| file(&c.old) && file(&c.new)));
    };
    let (co, _) = diff_trees_hiding(store, Some(&b), Some(&ours))?;
    let (ct, _) = diff_trees_hiding(store, Some(&b), Some(&theirs))?;
    let in_ct: HashSet<&VPath> = ct.iter().filter(|c| file(&c.new)).map(|c| &c.path).collect();
    let in_co: HashSet<&VPath> = co.iter().filter(|c| file(&c.new)).map(|c| &c.path).collect();
    prefetch_changes(store, Some(&b), Some(&ours), co.iter().filter(|c| file(&c.new) && in_ct.contains(&c.path)))?;
    prefetch_changes(store, None, Some(&theirs), ct.iter().filter(|c| file(&c.new) && in_co.contains(&c.path)))
}

fn read_for_merge(store: &ObjectStore, e: &TreeEntry, path: &VPath) -> Result<Vec<u8>> {
    let read = store.read_blob(&e.id);
    read.map_err(|err| match err {
        VeilError::Redacted { scope } => VeilError::Policy(format!(
            "cannot merge {path}: it is cloaked under scope '{scope}' and you do not hold the key"
        )),
        other => other,
    })
}

struct MergeFrame {
    dir: VPath,
    b: Option<Arc<Tree>>,
    o: Option<(Arc<Tree>, ObjectId)>,
    t: Option<(Arc<Tree>, ObjectId)>,
    names: Vec<String>,
    next: usize,
    out: Tree,
    /// Name of the entry whose subdirectory is being merged on top of this frame.
    waiting: Option<String>,
}

impl MergeFrame {
    fn new(dir: VPath, b: Option<Arc<Tree>>, o: Option<(Arc<Tree>, ObjectId)>, t: Option<(Arc<Tree>, ObjectId)>) -> Self {
        let mut names = BTreeSet::new();
        for tree in [b.as_deref(), o.as_ref().map(|x| &*x.0), t.as_ref().map(|x| &*x.0)].into_iter().flatten() {
            names.extend(tree.entries.iter().map(|e| e.name.clone()));
        }
        MergeFrame {
            dir,
            b,
            o,
            t,
            names: names.into_iter().collect(),
            next: 0,
            out: Tree::default(),
            waiting: None,
        }
    }

    fn finish(self, store: &ObjectStore) -> Result<Option<ObjectId>> {
        if self.out.is_empty() {
            return Ok(None);
        }
        for (tree, id) in [&self.o, &self.t].into_iter().flatten() {
            if **tree == self.out {
                return Ok(Some(*id));
            }
        }
        Ok(Some(store.put_tree(&self.out)?))
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_dir(
    store: &ObjectStore,
    b: Option<Arc<Tree>>,
    o: Option<(Arc<Tree>, ObjectId)>,
    t: Option<(Arc<Tree>, ObjectId)>,
    mode: Mode,
    markers: bool,
    conflicts: &mut Vec<VPath>,
    attrs: &MergeAttrs<'_>,
) -> Result<Option<ObjectId>> {
    let mut stack = vec![MergeFrame::new(VPath::root(), b, o, t)];
    let mut result: Option<Option<ObjectId>> = None;
    loop {
        let depth = stack.len();
        let f = stack.last_mut().expect("stack is never empty here");
        if let Some(name) = f.waiting.take() {
            if let Some(id) = result.take().expect("a finished subdirectory") {
                f.out.insert(TreeEntry::dir(&name, id));
            }
        }
        let Some(name) = f.names.get(f.next).cloned() else {
            let done = stack.pop().expect("checked");
            let id = done.finish(store)?;
            if stack.is_empty() {
                return Ok(id);
            }
            result = Some(id);
            continue;
        };
        f.next += 1;
        let path = f.dir.join(&name);
        let mut be = f.b.as_ref().and_then(|x| x.get(&name)).cloned();
        let mut oe = f.o.as_ref().and_then(|x| x.0.get(&name)).cloned();
        let mut te = f.t.as_ref().and_then(|x| x.0.get(&name)).cloned();
        if !markers {
            for side in [&oe, &te] {
                if let (Some(b), Some(c)) = (&be, side) {
                    if b.kind == EntryKind::File && c.kind == EntryKind::Conflict && crate::conflict::publicly_renders_as(store, c, b)? {
                        be = Some(TreeEntry {
                            name: b.name.clone(),
                            ..c.clone()
                        });
                        break;
                    }
                }
            }
        }
        if markers && !(same(oe.as_ref(), te.as_ref()) || same(be.as_ref(), te.as_ref()) || same(be.as_ref(), oe.as_ref())) {
            for e in [&mut be, &mut oe, &mut te] {
                if let Some(c) = e.as_ref().filter(|c| c.kind == EntryKind::Conflict) {
                    *e = Some(crate::conflict::as_marker_file(store, c, &path)?);
                }
            }
        }
        let (be, oe, te) = (be.as_ref(), oe.as_ref(), te.as_ref());
        let mut aside = None;
        let pick = if same(oe, te) || same(be, te) {
            oe.cloned()
        } else if same(be, oe) {
            te.cloned()
        } else {
            let kinds: Vec<EntryKind> = [oe, te].into_iter().flatten().map(|e| e.kind).collect();
            if kinds == [EntryKind::Dir, EntryKind::Dir] {
                if depth >= MAX_TREE_DEPTH {
                    return Err(VeilError::Corrupt(
                        path.to_string(),
                        format!("directory nesting exceeds {MAX_TREE_DEPTH} levels"),
                    ));
                }
                let sub = |e| subtree(store, e).map_err(|err| refused_as(store, err, &path));
                let (bs, os, ts) = (sub(be)?.map(|x| x.0), sub(oe)?, sub(te)?);
                f.waiting = Some(name);
                stack.push(MergeFrame::new(path, bs, os, ts));
                continue;
            } else if !markers && !kinds.contains(&EntryKind::Dir) && (kinds.contains(&EntryKind::Conflict) || mode == Mode::Merge) {
                merge_terms(store, &path, &name, be, oe, te, mode, conflicts, attrs)?
            } else if let (Some(oe), Some(te), [EntryKind::File, EntryKind::File]) = (oe, te, kinds.as_slice()) {
                let be = be.filter(|e| e.kind == EntryKind::File);
                Some(merge_file(store, &path, be, oe, te, mode, conflicts, attrs)?)
            } else if mode == Mode::VirtualBase {
                be.cloned()
            } else if oe.is_some_and(|e| e.kind != EntryKind::Dir) && te.is_some_and(|e| e.kind != EntryKind::Dir) {
                conflicts.push(path.clone());
                oe.cloned()
            } else if let (Some(oe), Some(te)) = (oe, te) {
                let (dir, file, side) = if oe.kind == EntryKind::Dir {
                    (oe, te, "theirs")
                } else {
                    (te, oe, "ours")
                };
                let moved = aside_name(f, &name, side);
                conflicts.push(path.clone());
                conflicts.push(f.dir.join(&moved));
                aside = Some(TreeEntry {
                    name: moved,
                    ..file.clone()
                });
                Some(dir.clone())
            } else {
                conflicts.push(path.clone());
                oe.or(te).cloned()
            }
        };
        for e in pick.into_iter().chain(aside) {
            f.out.insert(e);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_terms(
    store: &ObjectStore,
    path: &VPath,
    name: &str,
    be: Option<&TreeEntry>,
    oe: Option<&TreeEntry>,
    te: Option<&TreeEntry>,
    mode: Mode,
    conflicts: &mut Vec<VPath>,
    attrs: &MergeAttrs<'_>,
) -> Result<Option<TreeEntry>> {
    let be = be.filter(|e| e.kind != EntryKind::Dir);
    let m = Merge::three_way(Merge::of_entry(store, be)?, Merge::of_entry(store, oe)?, Merge::of_entry(store, te)?).simplify();
    if let Some(t) = m.trivial() {
        return Ok(t.map(|t| t.entry(name)));
    }
    if let Some(e) = resolve_by_content(store, path, name, &m, attrs, mode)? {
        return Ok(Some(e));
    }
    if mode == Mode::VirtualBase {
        return Ok(be.cloned());
    }
    let relabel = |t: &Term| relabelled(store, t, name);
    let m = Merge {
        adds: m.adds.iter().map(relabel).collect::<Result<_>>()?,
        removes: m.removes.iter().map(relabel).collect::<Result<_>>()?,
    }
    .simplify();
    if let Some(t) = m.trivial() {
        return Ok(t.map(|t| t.entry(name)));
    }
    conflicts.push(path.clone());
    crate::conflict::entry_for(store, name, m)
}

fn relabelled(store: &ObjectStore, t: &Term, name: &str) -> Result<Term> {
    let Some(t) = t else { return Ok(None) };
    Ok(Some(match verify_sealing(store, &t.entry(name))? {
        Sealing::Relabelled(actual) => ConflictTerm {
            visibility: actual,
            ..t.clone()
        },
        _ => t.clone(),
    }))
}

fn resolve_by_content(store: &ObjectStore, path: &VPath, name: &str, m: &Merge, attrs: &MergeAttrs<'_>, mode: Mode) -> Result<Option<TreeEntry>> {
    if m.adds.iter().any(Option::is_none) || (m.adds.len() > 2 && m.removes.iter().any(Option::is_none)) {
        return Ok(None);
    }
    if m.adds.iter().chain(&m.removes).flatten().any(|t| t.kind != crate::object::TermKind::File) {
        return Ok(None);
    }
    let entry = |t: &Term| t.as_ref().map(|t| t.entry(name));
    let mut acc = entry(&m.adds[0]).expect("present");
    for i in 1..m.adds.len() {
        let base = entry(&m.removes[i - 1]);
        let side = entry(&m.adds[i]).expect("present");
        let mut found = Vec::new();
        let merged = merge_file_content(store, path, base.as_ref(), &acc, &side, &mut found, attrs, mode)?;
        match merged {
            Some(e) if found.is_empty() => acc = e,
            _ => return Ok(None),
        }
    }
    acc.executable = crate::conflict::merged_executable(m);
    Ok(Some(acc))
}

const MARKER_LEN: usize = 7;

struct MergeAttrs<'a> {
    store: &'a ObjectStore,
    tree: ObjectId,
    by_audience: std::cell::RefCell<Vec<(Visibility, Arc<Attrs<'a>>)>>,
}

impl<'a> MergeAttrs<'a> {
    fn new(store: &'a ObjectStore, tree: ObjectId) -> Self {
        MergeAttrs { store, tree, by_audience: Default::default() }
    }

    fn for_audience(&self, audience: &Visibility) -> Arc<Attrs<'a>> {
        let audience = audience.clone();
        let mut by = self.by_audience.borrow_mut();
        if let Some((_, a)) = by.iter().find(|(v, _)| *v == audience) {
            return a.clone();
        }
        let a = Arc::new(Attrs::for_audience(self.store, self.tree, audience.clone()));
        by.push((audience, a.clone()));
        a
    }
}

fn strategy(store: &ObjectStore, attrs: &MergeAttrs<'_>, audience: &Visibility, path: &VPath, mode: Mode) -> MergeAttr {
    match crate::attributes::merge_strategy(store, &attrs.for_audience(audience), path) {
        MergeAttr::Union | MergeAttr::Driver(_) if mode == Mode::VirtualBase => MergeAttr::Text,
        m => m,
    }
}

fn attribute_merge(store: &ObjectStore, path: &VPath, how: &MergeAttr, base: &[u8], ours: &[u8], theirs: &[u8], base_ok: bool) -> Option<Result<Vec<u8>, ()>> {
    let base: &[u8] = if base_ok { base } else { &[] };
    match how {
        MergeAttr::Text => None,
        MergeAttr::Binary => Some(Err(())),
        MergeAttr::Union if looks_binary(ours) || looks_binary(theirs) || looks_binary(base) => Some(Err(())),
        MergeAttr::Union => Some(Ok(crate::attributes::union_merge(base, ours, theirs))),
        MergeAttr::Driver(name) => {
            let d = store.device_drivers()?;
            let input = crate::attributes::DriverInput { path, base, ours, theirs };
            Some(match d.merge(name, &input) {
                crate::attributes::DriverMerge::Clean(m) => Ok(m),
                crate::attributes::DriverMerge::Conflict => Err(()),
            })
        }
    }
}

fn merge_keeping_base(base: &[u8], ours: &[u8], theirs: &[u8]) -> Vec<u8> {
    let longest_run = [base, ours, theirs]
        .iter()
        .flat_map(|x| x.chunk_by(|a, b| a == b))
        .filter(|run| matches!(run[0], b'<' | b'|' | b'=' | b'>'))
        .map(|run| run.len())
        .max()
        .unwrap_or(0);
    let n = longest_run.max(63) + 1;
    let marker = |c: u8, label: &[u8]| {
        let mut m = vec![c; n];
        m.extend_from_slice(label);
        m.push(b'\n');
        m
    };
    let (start, orig, mid, end) = (marker(b'<', b" ours"), marker(b'|', b" original"), marker(b'=', b""), marker(b'>', b" theirs"));
    let merged = match crate::textmerge::merge(base, ours, theirs, n, crate::textmerge::Style::Diff3) {
        Ok(m) => return m,
        Err(m) => m,
    };
    let mut out = Vec::with_capacity(merged.len());
    let mut rest = merged.as_slice();
    while let Some(i) = find(rest, &start) {
        out.extend_from_slice(&rest[..i]);
        rest = &rest[i + start.len()..];
        let (Some(o), Some(m)) = (find(rest, &orig), find(rest, &mid)) else { break };
        let base_part = &rest[o + orig.len()..m];
        out.extend_from_slice(base_part);
        rest = &rest[m + mid.len()..];
        let Some(e) = find(rest, &end) else { break };
        rest = &rest[e + end.len()..];
    }
    out.extend_from_slice(rest);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

fn aside_name(f: &MergeFrame, name: &str, side: &str) -> String {
    let taken = |n: &str| {
        f.out.get(n).is_some()
            || f.b.as_ref().is_some_and(|t| t.get(n).is_some())
            || [&f.o, &f.t].into_iter().flatten().any(|(t, _)| t.get(n).is_some())
    };
    let mut candidate = format!("{name}~{side}");
    let mut n = 2;
    while taken(&candidate) {
        candidate = format!("{name}~{side}~{n}");
        n += 1;
    }
    candidate
}

#[allow(clippy::too_many_arguments)]
fn merge_file_content(
    store: &ObjectStore,
    path: &VPath,
    be: Option<&TreeEntry>,
    oe: &TreeEntry,
    te: &TreeEntry,
    conflicts: &mut Vec<VPath>,
    attrs: &MergeAttrs<'_>,
    mode: Mode,
) -> Result<Option<TreeEntry>> {
    let ours = read_for_merge(store, oe, path)?;
    let theirs = read_for_merge(store, te, path)?;
    let executable = if be.is_some_and(|b| b.executable == oe.executable) {
        te.executable
    } else {
        oe.executable
    };
    if let Some(keep) = audience_clash(store, be, oe, te)? {
        if ours == theirs {
            return Ok(Some(TreeEntry { executable, ..keep }));
        }
        conflicts.push(path.clone());
        return Ok(None);
    }
    let (oe, te) = (&checked(store, oe, path)?, &checked(store, te, path)?);
    let visibility = merged_visibility(oe, te);
    if ours == theirs {
        let keep = if oe.visibility == visibility { oe } else { te };
        return Ok(Some(TreeEntry { executable, ..keep.clone() }));
    }
    let base_ok = base_shown(store, be, &visibility)?;
    let base = match be.filter(|e| base_ok && e.kind == EntryKind::File) {
        Some(e) => read_for_merge(store, e, path)?,
        None => Vec::new(),
    };
    let how = strategy(store, attrs, &visibility, path, mode);
    let merged = match content_merge(store, path, &how, &base, &ours, &theirs, base_ok, crate::textmerge::Style::Diff3) {
        Ok(m) => m,
        Err(_) => {
            conflicts.push(path.clone());
            return Ok(None);
        }
    };
    let id = store.store_file(&merged, &visibility)?;
    Ok(Some(TreeEntry {
        name: oe.name.clone(),
        kind: EntryKind::File,
        id,
        size: merged.len() as u64,
        executable,
        visibility,
    }))
}

#[allow(clippy::too_many_arguments)]
fn merge_file(
    store: &ObjectStore,
    path: &VPath,
    be: Option<&TreeEntry>,
    oe: &TreeEntry,
    te: &TreeEntry,
    mode: Mode,
    conflicts: &mut Vec<VPath>,
    attrs: &MergeAttrs<'_>,
) -> Result<TreeEntry> {
    let ours = read_for_merge(store, oe, path)?;
    let theirs = read_for_merge(store, te, path)?;
    let executable = if be.is_some_and(|b| b.executable == oe.executable) {
        te.executable
    } else {
        oe.executable
    };
    if let Some(keep) = audience_clash(store, be, oe, te)? {
        if ours == theirs {
            return Ok(TreeEntry { executable, ..keep });
        }
        conflicts.push(path.clone());
        return Ok(keep);
    }
    let (oe, te) = (&checked(store, oe, path)?, &checked(store, te, path)?);
    let visibility = merged_visibility(oe, te);
    if ours == theirs {
        let keep = if oe.visibility == visibility { oe } else { te };
        return Ok(TreeEntry { executable, ..keep.clone() });
    }
    let base_ok = base_shown(store, be, &visibility)?;
    let base = match be.filter(|e| base_ok && e.kind == EntryKind::File) {
        Some(e) => read_for_merge(store, e, path)?,
        None => Vec::new(),
    };
    let style = match base_ok {
        true => crate::textmerge::Style::Diff3,
        false => crate::textmerge::Style::Merge,
    };
    let how = strategy(store, attrs, &visibility, path, mode);
    let merged = if mode == Mode::VirtualBase {
        let kept: &[u8] = if base_ok { &base } else { &[] };
        if how == MergeAttr::Binary || looks_binary(&ours) || looks_binary(&theirs) || looks_binary(kept) {
            kept.to_vec()
        } else {
            merge_keeping_base(kept, &ours, &theirs)
        }
    } else {
        match content_merge(store, path, &how, &base, &ours, &theirs, base_ok, style) {
            Ok(m) => m,
            Err(Some(m)) => {
                conflicts.push(path.clone());
                m
            }
            Err(None) => {
                conflicts.push(path.clone());
                ours
            }
        }
    };
    let id = store.store_file(&merged, &visibility)?;
    Ok(TreeEntry {
        name: oe.name.clone(),
        kind: EntryKind::File,
        id,
        size: merged.len() as u64,
        executable,
        visibility,
    })
}

#[allow(clippy::too_many_arguments)]
fn content_merge(
    store: &ObjectStore,
    path: &VPath,
    how: &MergeAttr,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    base_ok: bool,
    style: crate::textmerge::Style,
) -> std::result::Result<Vec<u8>, Option<Vec<u8>>> {
    if let Some(r) = attribute_merge(store, path, how, base, ours, theirs, base_ok) {
        return r.map_err(|()| None);
    }
    let base: &[u8] = if base_ok { base } else { &[] };
    if looks_binary(ours) || looks_binary(theirs) || looks_binary(base) {
        return Err(None);
    }
    crate::textmerge::merge(base, ours, theirs, MARKER_LEN, style).map_err(Some)
}

fn verified_visibility(store: &ObjectStore, e: &TreeEntry) -> Result<Option<Visibility>> {
    Ok(match verify_sealing(store, e)? {
        Sealing::Verified => Some(e.visibility.clone()),
        Sealing::Relabelled(actual) => Some(actual),
        Sealing::Unverifiable => None,
    })
}

fn base_shown(store: &ObjectStore, be: Option<&TreeEntry>, result: &Visibility) -> Result<bool> {
    let Some(b) = be.filter(|e| e.kind == EntryKind::File) else {
        return Ok(true);
    };
    Ok(match verified_visibility(store, b)? {
        Some(Visibility::Public) => true,
        Some(v) => v == *result,
        None => false,
    })
}

fn audience_clash(store: &ObjectStore, be: Option<&TreeEntry>, oe: &TreeEntry, te: &TreeEntry) -> Result<Option<TreeEntry>> {
    let scope = |e: &TreeEntry| -> Result<Option<Visibility>> {
        Ok(verified_visibility(store, e)?.filter(|v| matches!(v, Visibility::Cloaked { .. })))
    };
    let (Some(so), Some(st)) = (scope(oe)?, scope(te)?) else {
        return Ok(None);
    };
    if so == st {
        return Ok(None);
    }
    let sb = match be.filter(|b| b.kind == EntryKind::File) {
        Some(b) => scope(b)?,
        None => None,
    };
    let (keep, vis) = if sb.as_ref() == Some(&st) { (te, st) } else { (oe, so) };
    Ok(Some(TreeEntry {
        visibility: vis,
        ..keep.clone()
    }))
}

fn merged_visibility(oe: &TreeEntry, te: &TreeEntry) -> Visibility {
    match (&oe.visibility, &te.visibility) {
        (Visibility::Cloaked { .. }, _) => oe.visibility.clone(),
        (_, Visibility::Cloaked { .. }) => te.visibility.clone(),
        _ => Visibility::Public,
    }
}

fn checked(store: &ObjectStore, e: &TreeEntry, path: &VPath) -> Result<TreeEntry> {
    match verify_sealing(store, e)? {
        Sealing::Verified => Ok(e.clone()),
        Sealing::Relabelled(actual) => Ok(TreeEntry {
            visibility: actual,
            ..e.clone()
        }),
        Sealing::Unverifiable if e.visibility.is_public() => Ok(e.clone()),
        Sealing::Unverifiable => Err(VeilError::Policy(format!(
            "cannot merge {path}: it is labelled {} but its sealing cannot be verified",
            e.visibility.label()
        ))),
    }
}

/// Which side of a merge renamed a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameSide {
    Ours,
    Theirs,
    Both,
}

/// What a merge did with a rename it detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameMerge {
    /// One side renamed the file and the other edited it: the edit was merged at the new path.
    Followed,
    /// Both sides renamed it to the same path: the two versions were merged there.
    Both,
    /// One side renamed it, the other deleted it: a conflict at the new path (the renamed version against no file).
    RenameDelete,
    /// The sides renamed it to two different paths (`to` is ours, `other` theirs): a conflict at both, each holding its side's version against no file, so either name can be kept with `vl resolve`.
    RenameRename { other: VPath },
}

/// A rename a merge followed. Reported to this reader only; never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowedRename {
    pub from: VPath,
    pub to: VPath,
    /// Similarity in percent (100: the same object).
    pub score: u8,
    pub side: RenameSide,
    pub how: RenameMerge,
    /// The result at `to` is a sealed secret, for this audience: it stays sealed at its new path.
    pub sealed: Option<Visibility>,
}

/// Is rename following on in merges? On unless `VEIL_MERGE_RENAMES=0` (an escape hatch for one release; any other value, or none, means on).
pub fn merge_renames_enabled() -> bool {
    !matches!(std::env::var_os("VEIL_MERGE_RENAMES"), Some(v) if v == "0")
}

struct RenamePlan {
    base: Option<ObjectId>,
    ours: ObjectId,
    theirs: ObjectId,
    renames: Vec<PlannedRename>,
}

impl RenamePlan {
    fn none(base: Option<ObjectId>, ours: ObjectId, theirs: ObjectId) -> RenamePlan {
        RenamePlan { base, ours, theirs, renames: vec![] }
    }
}

struct PlannedRename {
    r: FollowedRename,
    /// The base's version (at `from`).
    base: TreeEntry,
    /// The renamed version(s): ours (at `to`) and theirs (at `to`, or at `other` for rename/rename).
    ours: Option<TreeEntry>,
    theirs: Option<TreeEntry>,
}

fn side_renames(store: &ObjectStore, base: &ObjectId, side: &ObjectId, changes: &[TreeChange]) -> Result<BTreeMap<VPath, Pair>> {
    let mut out = BTreeMap::new();
    let d = crate::rename::detect(store, Some(base), Some(side), changes, Reader::Public, &RenameOptions::default())?;
    for p in d.pairs {
        if !p.copy && same_audience(store, &p.old, &p.new)? {
            out.insert(p.from.clone(), p);
        }
    }
    Ok(out)
}

fn same_audience(store: &ObjectStore, a: &TreeEntry, b: &TreeEntry) -> Result<bool> {
    if a.kind != b.kind {
        return Ok(false);
    }
    if a.kind == EntryKind::Conflict {
        return Ok(a.id == b.id);
    }
    if a.kind != EntryKind::File {
        return Ok(false);
    }
    Ok(match (verified_visibility(store, a)?, verified_visibility(store, b)?) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    })
}

fn may_matter(cx: &[TreeChange], other: &HashSet<&VPath>) -> bool {
    let deleted = cx.iter().any(|c| c.new.is_none() && c.old.as_ref().is_some_and(|e| e.kind.is_file_like()) && other.contains(&c.path));
    deleted && cx.iter().any(|c| c.old.is_none() && c.new.as_ref().is_some_and(|e| e.kind.is_file_like()))
}

fn follow_renames(store: &ObjectStore, base: ObjectId, ours: ObjectId, theirs: ObjectId) -> Result<RenamePlan> {
    let mut plan = RenamePlan::none(Some(base), ours, theirs);
    if !merge_renames_enabled() {
        return Ok(plan);
    }
    let (co, _) = crate::tree::diff_trees_hiding(store, Some(&base), Some(&ours))?;
    let (ct, _) = crate::tree::diff_trees_hiding(store, Some(&base), Some(&theirs))?;
    let (po, pt) = {
        let touched_o: HashSet<&VPath> = co.iter().map(|c| &c.path).collect();
        let touched_t: HashSet<&VPath> = ct.iter().map(|c| &c.path).collect();
        let po = if may_matter(&co, &touched_t) { side_renames(store, &base, &ours, &co)? } else { BTreeMap::new() };
        let pt = if may_matter(&ct, &touched_o) { side_renames(store, &base, &theirs, &ct)? } else { BTreeMap::new() };
        (po, pt)
    };
    if po.is_empty() && pt.is_empty() {
        return Ok(plan);
    }
    let froms: BTreeSet<&VPath> = po.keys().chain(pt.keys()).collect();
    let mut claimed: HashSet<VPath> = HashSet::new();
    let (mut b, mut o, mut t) = (base, ours, theirs);
    for from in froms {
        let rename = |p: &Pair, side, how| FollowedRename {
            from: p.from.clone(),
            to: p.to.clone(),
            score: p.score,
            side,
            how,
            sealed: None,
        };
        match (po.get(from), pt.get(from)) {
            (Some(x), Some(y)) if x.to == y.to => {
                if claimed.contains(&x.to) {
                    continue;
                }
                let Some(nb) = move_entry(store, &b, from, &x.to, &x.old)? else { continue };
                b = nb;
                claimed.insert(x.to.clone());
                plan.renames.push(PlannedRename {
                    r: FollowedRename { score: x.score.min(y.score), ..rename(x, RenameSide::Both, RenameMerge::Both) },
                    base: x.old.clone(),
                    ours: Some(x.new.clone()),
                    theirs: Some(y.new.clone()),
                });
            }
            (Some(x), Some(y)) => {
                if claimed.contains(&x.to) || claimed.contains(&y.to) {
                    continue;
                }
                claimed.insert(x.to.clone());
                claimed.insert(y.to.clone());
                plan.renames.push(PlannedRename {
                    r: rename(x, RenameSide::Both, RenameMerge::RenameRename { other: y.to.clone() }),
                    base: x.old.clone(),
                    ours: Some(x.new.clone()),
                    theirs: Some(y.new.clone()),
                });
            }
            (Some(p), None) | (None, Some(p)) => {
                let side = if po.contains_key(from) { RenameSide::Ours } else { RenameSide::Theirs };
                if claimed.contains(&p.to) {
                    continue;
                }
                let other = if side == RenameSide::Ours { t } else { o };
                if lookup(store, &other, &p.to)?.is_some() {
                    continue;
                }
                let (ours_v, theirs_v) = match side {
                    RenameSide::Ours => (Some(p.new.clone()), None),
                    _ => (None, Some(p.new.clone())),
                };
                match lookup(store, &other, from)? {
                    Some(e) if e.same_content(&p.old) => continue,
                    Some(e) if e.kind == EntryKind::Dir => continue,
                    Some(e) => {
                        let Some(nb) = move_entry(store, &b, from, &p.to, &p.old)? else { continue };
                        let Some(nother) = move_entry(store, &other, from, &p.to, &e)? else { continue };
                        b = nb;
                        match side {
                            RenameSide::Ours => t = nother,
                            _ => o = nother,
                        }
                        claimed.insert(p.to.clone());
                        plan.renames.push(PlannedRename {
                            r: rename(p, side, RenameMerge::Followed),
                            base: p.old.clone(),
                            ours: ours_v,
                            theirs: theirs_v,
                        });
                    }
                    None => {
                        claimed.insert(p.to.clone());
                        plan.renames.push(PlannedRename {
                            r: rename(p, side, RenameMerge::RenameDelete),
                            base: p.old.clone(),
                            ours: ours_v,
                            theirs: theirs_v,
                        });
                    }
                }
            }
            (None, None) => {}
        }
    }
    plan.base = Some(b);
    plan.ours = o;
    plan.theirs = t;
    Ok(plan)
}

fn finish_renames(
    store: &ObjectStore,
    mut tree: ObjectId,
    planned: Vec<PlannedRename>,
    mode: Mode,
    markers: bool,
    conflicts: &mut Vec<VPath>,
) -> Result<(ObjectId, Vec<FollowedRename>)> {
    let mut out = Vec::with_capacity(planned.len());
    for p in planned {
        let mut r = p.r;
        if mode == Mode::Merge {
            let sites: Vec<(VPath, &TreeEntry, Option<&TreeEntry>, Option<&TreeEntry>)> = match (&r.how, &p.ours, &p.theirs) {
                (RenameMerge::RenameDelete, Some(oe), None) => vec![(r.to.clone(), oe, Some(oe), None)],
                (RenameMerge::RenameDelete, None, Some(te)) => vec![(r.to.clone(), te, None, Some(te))],
                (RenameMerge::RenameRename { other }, Some(oe), Some(te)) => {
                    vec![(r.to.clone(), oe, Some(oe), None), (other.clone(), te, None, Some(te))]
                }
                _ => vec![],
            };
            for (path, expect, oe, te) in sites {
                if !lookup(store, &tree, &path)?.is_some_and(|e| e.same_content(expect)) {
                    continue;
                }
                if !markers {
                    let name = path.file_name().to_string();
                    let m = Merge::three_way(Merge::of_entry(store, Some(&p.base))?, Merge::of_entry(store, oe)?, Merge::of_entry(store, te)?);
                    let m = Merge {
                        adds: m.adds.iter().map(|x| relabelled(store, x, &name)).collect::<Result<_>>()?,
                        removes: m.removes.iter().map(|x| relabelled(store, x, &name)).collect::<Result<_>>()?,
                    };
                    let Some(c) = m.into_conflict()? else { continue };
                    let entry = TreeEntry::conflict(&name, store.put_conflict(&c)?);
                    tree = crate::conflict::set_entry(store, &tree, &path, Some(entry))?;
                }
                if !conflicts.contains(&path) {
                    conflicts.push(path);
                }
            }
        }
        if let Some(e) = lookup(store, &tree, &r.to)?.filter(|e| e.kind == EntryKind::File) {
            r.sealed = match verified_visibility(store, &e)? {
                Some(Visibility::Public) | None => None,
                Some(v) => Some(v),
            };
        }
        out.push(r);
    }
    Ok((tree, out))
}

fn move_entry(store: &ObjectStore, tree: &ObjectId, from: &VPath, to: &VPath, entry: &TreeEntry) -> Result<Option<ObjectId>> {
    let Some(t) = put_at(store, tree, from, None)? else { return Ok(None) };
    put_at(store, &t, to, Some(entry.clone()))
}

fn put_at(store: &ObjectStore, root: &ObjectId, path: &VPath, entry: Option<TreeEntry>) -> Result<Option<ObjectId>> {
    let comps: Vec<&str> = path.components().collect();
    let Some((last, dirs)) = comps.split_last() else { return Ok(None) };
    let mut chain: Vec<Tree> = vec![(*store.tree(root)?).clone()];
    for d in dirs {
        let next = match chain.last().expect("non-empty").get(d) {
            Some(e) if e.kind == EntryKind::Dir => (*store.tree(&e.id)?).clone(),
            Some(_) => return Ok(None),
            None if entry.is_some() => Tree::default(),
            None => return Ok(Some(*root)),
        };
        chain.push(next);
    }
    let mut leaf = chain.pop().expect("non-empty");
    match entry {
        Some(_) if leaf.get(last).is_some() => return Ok(None),
        Some(e) => leaf.insert(TreeEntry {
            name: last.to_string(),
            ..e
        }),
        None => {
            leaf.remove(last);
        }
    }
    let mut child: Option<ObjectId> = (!leaf.is_empty()).then(|| store.put_tree(&leaf)).transpose()?;
    for (mut t, name) in chain.into_iter().rev().zip(dirs.iter().rev()) {
        match child {
            Some(id) => t.insert(TreeEntry::dir(name, id)),
            None => {
                t.remove(name);
            }
        }
        child = (!t.is_empty()).then(|| store.put_tree(&t)).transpose()?;
    }
    Ok(Some(match child {
        Some(id) => id,
        None => store.empty_tree()?,
    }))
}

#[cfg(test)]
mod tests {
    use super::merge_keeping_base;

    #[test]
    fn conflicting_hunks_take_the_base() {
        let base = b"1\n2\n3\n4\n5\n";
        let ours = b"ONE\n2\nB\n4\n5\n";
        let theirs = b"1\n2\nC\n4\nFIVE\n";
        assert_eq!(merge_keeping_base(base, ours, theirs), b"ONE\n2\n3\n4\nFIVE\n");
    }

    #[test]
    fn a_clean_merge_is_the_merge() {
        assert_eq!(merge_keeping_base(b"1\n2\n3\n", b"A\n2\n3\n", b"1\n2\nC\n"), b"A\n2\nC\n");
    }

    #[test]
    fn missing_final_newlines_and_marker_like_content() {
        let markers = "<<<<<<< ours\n=======\n>>>>>>> theirs\n";
        let base = format!("{markers}last");
        let ours = format!("{markers}left");
        let theirs = format!("{markers}right");
        assert_eq!(merge_keeping_base(base.as_bytes(), ours.as_bytes(), theirs.as_bytes()), base.as_bytes());
        let run = "=".repeat(200);
        let base = format!("{run}\nx\n");
        let ours = format!("{run}\ny\n");
        let theirs = format!("{run}\nz\n");
        assert_eq!(merge_keeping_base(base.as_bytes(), ours.as_bytes(), theirs.as_bytes()), base.as_bytes());
    }

    #[test]
    fn no_base_drops_the_conflicting_hunk() {
        assert_eq!(merge_keeping_base(b"", b"a\n", b"b\n"), b"");
    }
}
