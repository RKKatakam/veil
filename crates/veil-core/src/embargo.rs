//! Embargoes and visibility normalisation.

use std::sync::Arc;

use crate::{
    builder::{relabel_note, verify_sealing, Sealing},
    error::{Result, VeilError},
    id::ObjectId,
    object::{EntryKind, Tree, TreeEntry, Visibility},
    policy::{Policy, Tier},
    store::ObjectStore,
    tree::MAX_TREE_DEPTH,
    vpath::VPath,
};

/// Inputs of [`normalize_tree`].
pub struct NormalizeOptions<'a> {
    /// Policy of the merge result.
    pub policy: &'a Policy,
    /// Policy of the destination before the merge (rules the member already lives under).
    pub dest_policy: &'a Policy,
    /// The destination's tree.
    pub dest_tree: ObjectId,
}

/// What [`normalize_tree`] did.
#[derive(Debug, Default, Clone)]
pub struct NormalizeReport {
    /// Files whose audience was preserved or whose sealing could not be checked, with the reason.
    pub kept_sealed: Vec<(VPath, String)>,
}

fn desired_visibility(policy: &Policy, path: &VPath) -> Option<Visibility> {
    match policy.classify(path, false).tier {
        Tier::Public => Some(Visibility::Public),
        Tier::Cloaked(s) => Some(Visibility::Cloaked { scope: s }),
        Tier::Isolated | Tier::Ignored => None,
    }
}

struct NormalizeFrame {
    id: ObjectId,
    t: Arc<Tree>,
    d: Option<Arc<Tree>>,
    dir: VPath,
    next: usize,
    out: Tree,
    changed: bool,
}

fn normalize_frame(store: &ObjectStore, tree: &ObjectId, dest: Option<ObjectId>, dir: VPath) -> Result<NormalizeFrame> {
    let t = store.tree(tree)?;
    let d = match dest {
        Some(id) => match store.tree(&id) {
            Ok(t) => Some(t),
            Err(e) if e.is_unreadable() => None,
            Err(e) => return Err(e),
        },
        None => None,
    };
    Ok(NormalizeFrame {
        id: *tree,
        t,
        d,
        dir,
        next: 0,
        out: Tree::default(),
        changed: false,
    })
}

/// Re-derive secret file sealing after a merge. Preserve the destination's
/// existing audience and never automatically publish or move a sealed secret.
pub fn normalize_tree(store: &ObjectStore, tree: &ObjectId, opts: &NormalizeOptions, report: &mut NormalizeReport) -> Result<ObjectId> {
    let mut stack = vec![normalize_frame(store, tree, Some(opts.dest_tree), VPath::root())?];
    let mut done: Option<ObjectId> = None;
    loop {
        let depth = stack.len();
        let f = stack.last_mut().expect("never empty here");
        if let Some(id) = done.take() {
            let e = f.t.entries[f.next - 1].clone();
            if id != e.id {
                store.tree(&id)?; // Surface a failed read of a newly written child.
                f.changed = true;
            }
            f.out.insert(TreeEntry { id, ..e });
        }
        let Some(e) = f.t.entries.get(f.next).cloned() else {
            let fin = stack.pop().expect("checked");
            let id = if fin.changed { store.put_tree(&fin.out)? } else { fin.id };
            if stack.is_empty() {
                return Ok(id);
            }
            done = Some(id);
            continue;
        };
        f.next += 1;
        let path = f.dir.join(&e.name);
        let de = f.d.as_deref().and_then(|d| d.get(&e.name)).cloned();
        match e.kind {
            EntryKind::Dir => {
                if depth >= MAX_TREE_DEPTH {
                    return Err(too_deep(&path));
                }
                let sub_dest = de.filter(|x| x.kind == EntryKind::Dir).map(|x| x.id);
                match normalize_frame(store, &e.id, sub_dest, path) {
                    Ok(child) => stack.push(child),
                    Err(err) if crate::tree::refused_tree(store, &err) => f.out.insert(e),
                    Err(err) => return Err(err),
                }
            }
            EntryKind::File | EntryKind::Symlink => {
                let ne = normalize_file(store, &e, de.as_ref(), &path, opts, report)?;
                f.changed |= ne != e;
                f.out.insert(ne);
            }
            EntryKind::Conflict => f.out.insert(e),
        }
    }
}

fn too_deep(path: &VPath) -> VeilError {
    VeilError::Corrupt(path.to_string(), format!("directory nesting exceeds {MAX_TREE_DEPTH} levels"))
}

fn normalize_file(
    store: &ObjectStore,
    e: &TreeEntry,
    de: Option<&TreeEntry>,
    path: &VPath,
    opts: &NormalizeOptions,
    report: &mut NormalizeReport,
) -> Result<TreeEntry> {
    let path = path.clone();
    let unchanged_from_dest = de.is_some_and(|x| x.same_content(e));
    let desired = desired_visibility(opts.policy, &path);
    let involves_seal = !unchanged_from_dest
        && (matches!(e.visibility, Visibility::Cloaked { .. })
            || de.is_some_and(|d| d.kind.holds_blob() && matches!(d.visibility, Visibility::Cloaked { .. })));
    let acts = desired.as_ref().is_some_and(|w| *w != e.visibility) || involves_seal;
    if !acts {
        return Ok(e.clone());
    }
    let checked_e;
    let e = match verify_sealing(store, e)? {
        Sealing::Verified => e,
        Sealing::Relabelled(actual) => {
            report.kept_sealed.push((path.clone(), relabel_note(&e.visibility, &actual)));
            checked_e = TreeEntry {
                visibility: actual,
                ..e.clone()
            };
            &checked_e
        }
        Sealing::Unverifiable => {
            if e.visibility.is_public() && matches!(desired, Some(Visibility::Cloaked { .. })) {
                report.kept_sealed.push((path, "could not be sealed because its content is unavailable or unverifiable".into()));
            }
            return Ok(e.clone());
        }
    };
    let checked_d;
    let de = match de {
        Some(d) if d.kind.holds_blob() && !d.visibility.is_public() && !unchanged_from_dest => match verify_sealing(store, d)? {
            Sealing::Verified => Some(d),
            Sealing::Relabelled(actual) => {
                checked_d = TreeEntry {
                    visibility: actual,
                    ..d.clone()
                };
                Some(&checked_d)
            }
            Sealing::Unverifiable => {
                report.kept_sealed.push((
                    path.clone(),
                    format!(
                        "keeps the destination's version: it is labelled {} and its content is not here to verify that",
                        d.visibility.label()
                    ),
                ));
                return Ok(d.clone());
            }
        },
        d => d,
    };
    let mut ne = e.clone();
    let dest_sealed = de.filter(|d| d.kind.holds_blob() && matches!(d.visibility, Visibility::Cloaked { .. }));
    match (&e.visibility, desired) {
        (v, _) if !unchanged_from_dest && dest_sealed.is_some_and(|d| d.visibility != *v) => {
            let d = dest_sealed.expect("checked");
            let resealed = match store.read_blob(&e.id) {
                Ok(_) if matches!(v, Visibility::Cloaked { .. }) => None,
                Ok(data) => match store.store_file(&data, &d.visibility) {
                    Ok(id) => Some(TreeEntry {
                        id,
                        size: data.len() as u64,
                        visibility: d.visibility.clone(),
                        ..e.clone()
                    }),
                    Err(err) if err.is_unreadable() => None,
                    Err(err) => return Err(err),
                },
                Err(err) if err.is_unreadable() => None,
                Err(err) => return Err(err),
            };
            let why = match (&resealed, v) {
                (None, Visibility::Cloaked { .. }) => format!(
                    "keeps the destination's version, {}: the merged side holds it sealed as {}, and a merge never moves a secret from one scope to another; reconcile them deliberately",
                    d.visibility.label(),
                    v.label()
                ),
                (None, Visibility::Public) => format!(
                    "keeps the destination's version, {}: the merged side would make it {}, and this device lacks the key to re-seal the merged edit",
                    d.visibility.label(),
                    v.label()
                ),
                _ => format!(
                    "stays {}: the merged side would make it {}; a merge never widens or moves the audience of a secret the destination keeps sealed",
                    d.visibility.label(),
                    v.label()
                ),
            };
            ne = resealed.unwrap_or_else(|| d.clone());
            report.kept_sealed.push((path.clone(), why));
        }
        (_, None) => {}
        (v, Some(want)) if *v == want => {}
        (Visibility::Public, Some(want)) => {
            let data = match store.read_entry(e) {
                Ok(data) => data,
                Err(err) if err.is_unreadable() => {
                    report.kept_sealed.push((path, "could not be sealed because its content is unavailable".into()));
                    return Ok(ne);
                }
                Err(err) => return Err(err),
            };
            // A public blob we can read must be sealed before the merge can
            // commit it. This also propagates a missing destination key.
            ne.id = store.store_file(&data, &want)?;
            ne.visibility = want;
        }
        (Visibility::Cloaked { scope: have }, Some(Visibility::Cloaked { scope: want })) => {
            if !unchanged_from_dest {
                report.kept_sealed.push((
                    path.clone(),
                    format!("stays sealed under '{have}' (policy says '{want}'); a merge never re-keys a secret, re-key it deliberately"),
                ));
            }
        }
        (Visibility::Cloaked { scope: have }, Some(Visibility::Public)) => {
            if !unchanged_from_dest {
                report.kept_sealed.push((path.clone(), format!("stays sealed under '{have}'; a merge never publishes a secret")));
            }
        }
    }
    Ok(ne)
}

/// Sealed secrets of `tree` whose audience a change from `old` to `new` policy would widen or move: `(path, current visibility, new visibility)`.
pub fn policy_rekeys(store: &ObjectStore, tree: &ObjectId, old: &Policy, new: &Policy) -> Result<Vec<(VPath, Visibility, Visibility)>> {
    if old.accepted().is_none() && new.accepted().is_none() && old.same_rules(new) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (path, e) in crate::tree::walk_files_hiding(store, tree)?.0 {
        let Visibility::Cloaked { .. } = &e.visibility else { continue };
        if !new.classify(&path, false).reclassifies_from(&old.classify(&path, false)) {
            continue;
        }
        if let Some(want) = desired_visibility(new, &path) {
            if want != e.visibility {
                out.push((path, e.visibility.clone(), want));
            }
        }
    }
    Ok(out)
}

/// Prefix of hidden server branches that hold an unreleased embargo's line (`docs/HUB.md` §13.31, phase-4 decision 8).
pub const EMBARGO_BRANCH_PREFIX: &str = "embargo/";

/// The hidden branch name for embargo `id`.
pub fn embargo_branch(id: &str) -> String {
    format!("{EMBARGO_BRANCH_PREFIX}{id}")
}

/// If `branch` is a hidden embargo branch (`embargo/<id>`), its embargo id.
pub fn embargo_id_of_branch(branch: &str) -> Option<&str> {
    branch.strip_prefix(EMBARGO_BRANCH_PREFIX).filter(|id| !id.is_empty() && !id.contains('/'))
}

/// What a push is told of a release the server holds for approval (BUG-1861): the embargo stays unreleased until it is approved. `vl` reads it back with [`held_release`] to record the hold (BUG-1894).
pub fn held_release_warning(id: &str, why: &str) -> String {
    format!("embargo {id} is not released: it waits for approval, and releases once it is approved ({why})")
}

/// The embargo and the reason of a [`held_release_warning`].
pub fn held_release(warning: &str) -> Option<(&str, &str)> {
    let (id, why) = warning.strip_prefix("embargo ")?.split_once(" is not released: it waits for approval, and releases once it is approved (")?;
    Some((id, why.strip_suffix(')')?))
}

/// What [`follow`] did for one embargo.
#[derive(Debug, Clone)]
pub struct FollowResult {
    pub id: String,
    pub scope: String,
    pub until: Option<i64>,
    pub tip: ObjectId,
    pub wc: ObjectId,
    pub rebased: bool,
    pub conflicts: Vec<String>,
}

/// Unreleased, non-withdrawn embargo ids that have a line in `repo`.
pub fn active_embargoes(repo: &crate::repo::Repo) -> Result<Vec<String>> {
    let withdrawn = crate::remote::withdrawn_embargoes(repo)?;
    let visible_merges = repo.exact().visible_embargoed()?;
    let mut ids = std::collections::BTreeSet::new();
    for r in repo.keys().embargoes()? {
        if !repo.keys().embargo_released(&r.id) && !withdrawn.contains(&r.id) {
            ids.insert(r.id);
        }
    }
    let local = repo.view().tags.keys().map(String::as_str);
    let remote = repo.view().remote_tags.keys().filter_map(|key| key.split_once('/').map(|(_, name)| name));
    for name in local.chain(remote) {
        if let Some(id) = embargo_id_of_branch(name) {
            if !repo.keys().embargo_released(id) && !withdrawn.iter().any(|w| w == id) {
                ids.insert(id.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for id in ids {
        let branch = embargo_branch(&id);
        let has_tag = repo.view().tags.contains_key(&branch)
            || repo.view().remote_tags.keys().any(|k| k.split_once('/').is_some_and(|(_, name)| name == branch));
        let has_merge = visible_merges.iter().any(|m| {
            repo.snapshot(m).ok().and_then(|s| s.embargo.clone()).as_deref() == Some(id.as_str())
        });
        if has_tag || has_merge {
            out.push(id);
        }
    }
    Ok(out)
}

/// Follow embargo `id`: rebase its hidden line (`embargo/<id>`) onto the newest tip of `target_branch` when `target_branch` moved ahead of the embargoed merge's first parent, and (when `switch_wc` is true) attach workspace `ws` to the embargo line.
pub fn follow(
    repo: &mut crate::repo::Repo,
    ws: &str,
    id: &str,
    target_branch: &str,
    switch_wc: bool,
) -> Result<FollowResult> {
    use crate::oplog::Tag;

    let mut tx = repo.transaction(format!("follow embargo {id}"))?;
    if tx.repo().keys().embargo_released(id) {
        return Err(VeilError::Policy(format!("embargo {id} is already released")));
    }
    let branch = embargo_branch(id);
    let tip = if let Some(t) = tx.view.tags.get(&branch) {
        t.target
    } else if let Some(t) = tx
        .view
        .remote_tags
        .iter()
        .find_map(|(k, v)| k.split_once('/').is_some_and(|(_, name)| name == branch).then_some(*v))
    {
        t
    } else {
        let mut found = None;
        for m in tx.repo().exact().visible_embargoed()? {
            if tx.repo().snapshot(&m)?.embargo.as_deref() == Some(id) {
                found = Some(m);
                break;
            }
        }
        let m = found.ok_or_else(|| VeilError::NotFound(format!("embargo '{id}'")))?;
        match tx.view.tags.get(target_branch) {
            Some(t) if t.target == m || tx.repo().is_ancestor(&m, &t.target)? => t.target,
            _ => m,
        }
    };
    let mut cur = tip;
    let merge_id = loop {
        let s = tx.repo().snapshot(&cur)?;
        if s.embargo.as_deref() == Some(id) {
            break cur;
        }
        match s.parents.first() {
            Some(p) if *p != tx.repo().root_id() => cur = *p,
            _ => {
                let mut found = None;
                for cand in tx.repo().exact().embargoed_among([tip])? {
                    if tx.repo().snapshot(&cand)?.embargo.as_deref() == Some(id) {
                        found = Some(cand);
                        break;
                    }
                }
                break found.ok_or_else(|| VeilError::NotFound(format!("embargo '{id}'")))?;
            }
        }
    };
    let merge_snap = tx.repo().snapshot(&merge_id)?;
    let old_base = *merge_snap
        .parents
        .first()
        .ok_or_else(|| VeilError::Corrupt(merge_id.hex(), "embargoed merge has no parents".into()))?;
    let remote_mains: Vec<ObjectId> = tx
        .view
        .remote_tags
        .iter()
        .filter_map(|(k, v)| k.split_once('/').is_some_and(|(_, name)| name == target_branch).then_some(*v))
        .collect();
    let local_main = tx.view.tags.get(target_branch).map(|t| t.target);
    let withheld = crate::remote::embargo_withheld(tx.repo())?;
    let mut main_tip = old_base;
    for cand in remote_mains.into_iter().chain(local_main) {
        if withheld.of_snapshot(tx.repo(), &cand)?.is_none()
            && (cand == main_tip || tx.repo().is_ancestor(&main_tip, &cand)?)
        {
            main_tip = cand;
        }
    }
    let (scope, until) = tx.repo().keys().load_embargo(id)?
        .map_or_else(|| ("team".to_string(), None), |r| (r.scope, r.until));

    tx.view.tags.insert(branch.clone(), Tag { target: tip, annotation: None });
    if let Some(lm) = local_main {
        if withheld.of_snapshot(tx.repo(), &lm)?.as_deref() == Some(id) && withheld.of_snapshot(tx.repo(), &main_tip)?.is_none() {
            tx.view.tags.insert(target_branch.to_string(), Tag { target: main_tip, annotation: None });
        }
    }
    let mut rebased = false;
    let mut new_merge_id = merge_id;
    if main_tip != old_base && tx.repo().is_ancestor(&old_base, &main_tip)? {
        let mut new_parents = vec![main_tip];
        new_parents.extend_from_slice(&merge_snap.parents[1..]);
        let out = tx.repo().rebase_tree(&merge_snap.parents, &new_parents, merge_snap.tree)?;
        let mut ns = (*merge_snap).clone();
        ns.parents = new_parents;
        ns.tree = out.tree;
        ns.predecessors = vec![merge_id];
        ns.conflicts.extend(out.conflicts.iter().map(|p| p.to_string()));
        ns.conflicts.sort();
        ns.conflicts.dedup();
        new_merge_id = tx.rewrite(merge_id, ns)?;
        tx.rebase_now()?;
        rebased = new_merge_id != merge_id;
    }
    let new_tip = tx.view.tags.get(&branch).map(|t| t.target).unwrap_or(new_merge_id);
    let mut visited: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
    let mut stack = vec![new_tip];
    let mut nodes: Vec<(u64, ObjectId)> = Vec::new();
    while let Some(c) = stack.pop() {
        if !visited.insert(c) {
            continue;
        }
        if c != new_merge_id && !tx.repo().is_ancestor(&new_merge_id, &c)? {
            continue;
        }
        let s = tx.repo().snapshot(&c)?;
        let gen = tx.repo().exact().generation(&c)?.unwrap_or(s.timestamp.max(0) as u64);
        nodes.push((gen, c));
        if c != new_merge_id {
            for &p in &s.parents {
                if !visited.contains(&p) {
                    stack.push(p);
                }
            }
        }
    }
    if !visited.contains(&new_merge_id) {
        let s = tx.repo().snapshot(&new_merge_id)?;
        let gen = tx.repo().exact().generation(&new_merge_id)?.unwrap_or(s.timestamp.max(0) as u64);
        nodes.push((gen, new_merge_id));
    }
    nodes.sort();
    let mut conflicts = Vec::new();
    let mut first_conflicted = None;
    for (_, cid) in &nodes {
        let cs = &tx.repo().snapshot(cid)?.conflicts;
        if !cs.is_empty() && first_conflicted.is_none() {
            first_conflicted = Some(*cid);
        }
        for p in cs {
            if !conflicts.contains(p) {
                conflicts.push(p.clone());
            }
        }
    }
    let wc = if switch_wc {
        if let Some(target) = first_conflicted {
            tx.set_workspace_wc(ws, target)?;
            target
        } else {
            let cur_wc = tx.view.workspace(ws)?.wc;
            let cur_s = tx.repo().snapshot(&cur_wc)?;
            if cur_s.parents == [new_tip] && tx.repo().is_empty_change(&cur_wc)? {
                cur_wc
            } else {
                let wc = tx.new_change(vec![new_tip], "")?;
                tx.set_workspace_wc(ws, wc)?;
                wc
            }
        }
    } else {
        tx.view.workspace(ws)?.wc
    };
    tx.commit()?;
    Ok(FollowResult {
        id: id.to_string(),
        scope,
        until,
        tip: new_tip,
        wc,
        rebased,
        conflicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keychain::Keychain, vault::tests::FaultBackend, Identity};

    fn setup() -> (Arc<FaultBackend>, Arc<Keychain>, ObjectStore) {
        let fs = Arc::new(FaultBackend::default());
        let keys = Arc::new(Keychain::new(fs.clone(), Some(Identity::generate("alice")), "r".into()));
        let store = ObjectStore::new(fs.clone(), VPath::new(".veil/objects").unwrap(), keys.clone());
        (fs, keys, store)
    }

    fn public_tree(store: &ObjectStore, id: ObjectId) -> ObjectId {
        let mut tree = Tree::default();
        tree.insert(TreeEntry {
            kind: EntryKind::File,
            size: 5,
            ..TreeEntry::dir(".env", id)
        });
        store.put_tree(&tree).unwrap()
    }

    #[test]
    fn normalization_propagates_a_missing_key_and_a_failed_sealed_write() {
        let (fs, keys, store) = setup();
        let tree = public_tree(&store, store.store_file(b"value", &Visibility::Public).unwrap());
        let opts = NormalizeOptions {
            policy: &Policy::parse(".env cloak team\n"),
            dest_policy: &Policy::parse(".env public!\n"),
            dest_tree: store.empty_tree().unwrap(),
        };
        let normalize = || normalize_tree(&store, &tree, &opts, &mut NormalizeReport::default());
        assert!(matches!(normalize(), Err(VeilError::Redacted { .. })));
        keys.create_scope("team").unwrap();
        *fs.fail_write.lock().unwrap() = Some(".veil/objects/".into());
        assert!(matches!(normalize(), Err(VeilError::Io { .. })));
        let result = store.tree(&normalize().unwrap()).unwrap();
        let entry = result.get(".env").unwrap();
        assert_eq!(entry.visibility, Visibility::Cloaked { scope: "team".into() });
        assert_eq!(store.read_entry(entry).unwrap(), b"value");
    }

    #[test]
    fn normalization_preserves_an_unavailable_blob_and_reports_it() {
        let (_, _, store) = setup();
        let tree = public_tree(&store, crate::object::Object::blob_id(b"value"));
        let opts = NormalizeOptions {
            policy: &Policy::parse(".env cloak team\n"),
            dest_policy: &Policy::parse(".env public!\n"),
            dest_tree: store.empty_tree().unwrap(),
        };
        let mut report = NormalizeReport::default();
        assert_eq!(normalize_tree(&store, &tree, &opts, &mut report).unwrap(), tree);
        assert_eq!(report.kept_sealed.len(), 1);
        assert_eq!(report.kept_sealed[0].0.as_str(), ".env");
    }
}
