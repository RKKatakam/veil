//! Commits through the API (`docs/HUB.md` §13.13; phase 2 §5.5): `POST /v1/projects/{p}/changes`.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use bytes::Bytes;
use veil_core::{
    hub::{
        access::AccessPolicy,
        changes::{BranchOutcome, ChangeRequest, ChangeResult, Expected, Status, MAX_EDITS, MAX_INLINE_TEXT, MAX_REBASES},
        project::{Node, Projector, TreeSource},
    },
    object::{validate_entry_name, EntryKind, Object, Snapshot, Text, Tree, TreeEncoding, TreeEntry, Visibility},
    tree::MAX_TREE_DEPTH,
    ChangeId, ObjectId,
};

use crate::{
    auth::Caller,
    error::{Error, Result},
    perm::{Project, Viewer},
    sync::{self, Source},
    Hub,
};

const MAX_PATH: usize = 4096;

struct Edit {
    path: String,
    parts: Vec<String>,
    put: Option<Content>,
}

enum Content {
    /// Inline text, made into a blob (held in memory until the checks pass).
    Made(ObjectId, u64, bool),
    /// An uploaded object (or the one at that path in `base`).
    Object(ObjectId, bool),
}

fn validate(req: &ChangeRequest, pending: &mut HashMap<ObjectId, Bytes>) -> Result<Vec<Edit>> {
    if req.edits.is_empty() {
        return Err(Error::bad_request("a change needs at least one edit"));
    }
    if req.edits.len() > MAX_EDITS {
        return Err(Error::bad_request(format!("at most {MAX_EDITS} edits per change; upload larger changes with `vl push`")));
    }
    let inline: usize = req.edits.iter().filter_map(|e| e.put.as_ref()?.text.as_ref().map(String::len)).sum();
    if inline > MAX_INLINE_TEXT {
        return Err(Error::bad_request(format!(
            "at most {} MiB of inline text per change; upload larger files as objects first",
            MAX_INLINE_TEXT >> 20
        )));
    }
    if let Some(o) = &req.onto {
        veil_core::commands::validate_tag_name(&o.branch).map_err(|_| Error::bad_request(format!("invalid branch name {:?}", o.branch)))?;
    }
    let mut out = Vec::with_capacity(req.edits.len());
    let mut paths = HashSet::new();
    for e in &req.edits {
        let p = &e.path;
        if p.is_empty() || p.len() > MAX_PATH || p.starts_with('/') || p.ends_with('/') {
            return Err(Error::bad_request("an edit's path is a file path from the project root (no leading or trailing '/')"));
        }
        if veil_core::vpath::nfc(p) != p.as_str() {
            return Err(Error::bad_request(format!("'{p}' is not in Unicode normal form C")));
        }
        let parts: Vec<String> = p.split('/').map(str::to_string).collect();
        if parts.len() > MAX_TREE_DEPTH + 1 {
            return Err(Error::bad_request(format!("'{p}' is nested deeper than {MAX_TREE_DEPTH} folders")));
        }
        for part in &parts {
            validate_entry_name(part).map_err(|_| Error::bad_request(format!("'{p}' is not a valid path")))?;
        }
        if !paths.insert(p.clone()) {
            return Err(Error::bad_request(format!("two edits of '{p}'")));
        }
        let put = match (&e.put, e.delete) {
            (Some(_), true) | (None, false) => return Err(Error::bad_request(format!("'{p}': an edit is either a put or a delete"))),
            (None, true) => None,
            (Some(put), false) => Some(match (&put.object, &put.text) {
                (Some(id), None) => Content::Object(*id, put.executable),
                (None, Some(text)) => {
                    let raw = Object::Blob(text.as_bytes().to_vec()).encode();
                    let id = ObjectId::hash(&raw);
                    pending.insert(id, Bytes::from(raw));
                    Content::Made(id, text.len() as u64, put.executable)
                }
                _ => return Err(Error::bad_request(format!("'{p}': a put has either an object or text"))),
            }),
        };
        out.push(Edit { path: p.clone(), parts, put });
    }
    out.sort_by(|a, b| a.parts.cmp(&b.parts));
    for w in out.windows(2) {
        if w[1].parts.starts_with(&w[0].parts) {
            return Err(Error::bad_request(format!("'{}' and '{}' are both edited: one is a folder of the other", w[0].path, w[1].path)));
        }
    }
    Ok(out)
}

fn load(src: &Source, pr: &Projector, id: &ObjectId) -> Result<(Arc<Tree>, TreeEncoding)> {
    if let Some(raw) = pr.created_raw(id) {
        let enc = Object::tree_encoding(raw).unwrap_or(TreeEncoding::Binary);
        let t = pr.tree(id)?.ok_or_else(|| Error::Other(anyhow::anyhow!("a projected tree is not a tree")))?;
        return Ok((t, enc));
    }
    match src.node(id)? {
        Node::Tree(t, enc) => Ok((t, enc)),
        Node::Leaf => Err(Error::Other(anyhow::anyhow!("a folder entry names something else"))),
    }
}

fn apply(
    src: &Source,
    pr: &Projector,
    entries: &HashMap<String, TreeEntry>,
    made: &mut HashMap<ObjectId, Bytes>,
    tree: Option<ObjectId>,
    edits: &[Edit],
    depth: usize,
) -> Result<Option<ObjectId>> {
    let (mut t, enc) = match tree {
        Some(id) => {
            let (t, enc) = load(src, pr, &id)?;
            ((*t).clone(), enc)
        }
        None => (Tree::default(), TreeEncoding::Binary),
    };
    let mut i = 0;
    while i < edits.len() {
        let name = &edits[i].parts[depth];
        let mut j = i;
        while j < edits.len() && edits[j].parts[depth] == *name {
            j += 1;
        }
        let here = t.get(name).cloned();
        let e = &edits[i];
        if e.parts.len() == depth + 1 {
            if here.as_ref().is_some_and(|h| h.kind == EntryKind::Dir) {
                return Err(Error::bad_request(format!("'{}' is a folder: edit its files", e.path)));
            }
            match &e.put {
                None if here.is_none() => return Err(Error::bad_request(format!("nothing at '{}' to delete", e.path))),
                None => {
                    t.remove(name);
                }
                Some(_) => {
                    t.insert(TreeEntry {
                        name: name.clone(),
                        ..entries[&e.path].clone()
                    });
                }
            }
        } else {
            let sub = match &here {
                Some(h) if h.kind == EntryKind::Dir => Some(h.id),
                Some(_) => return Err(Error::bad_request(format!("'{}' is a file, not a folder", e.parts[..=depth].join("/")))),
                None => None,
            };
            match apply(src, pr, entries, made, sub, &edits[i..j], depth + 1)? {
                Some(id) => {
                    t.insert(TreeEntry::dir(name, id));
                }
                None => {
                    t.remove(name);
                }
            }
        }
        i = j;
    }
    if t.entries.is_empty() && depth > 0 {
        return Ok(None);
    }
    let raw = Object::Tree(t).encode_with(enc);
    let id = ObjectId::hash(&raw);
    made.insert(id, Bytes::from(raw));
    Ok(Some(id))
}

fn entries(src: &Source, pr: &Projector, edits: &[Edit], uploaded: &HashSet<ObjectId>, pbase: ObjectId) -> Result<HashMap<String, TreeEntry>> {
    let mut out = HashMap::new();
    for e in edits {
        let entry = match &e.put {
            None => continue,
            Some(Content::Made(id, size, executable)) => TreeEntry {
                name: String::new(),
                kind: EntryKind::File,
                id: *id,
                size: *size,
                executable: *executable,
                visibility: Visibility::Public,
            },
            Some(Content::Object(id, executable)) => {
                let at_base = walk(pr, pbase, &e.parts)?.1.is_some_and(|b| b.id == *id);
                if !uploaded.contains(id) && !at_base {
                    return Err(Error::client_object(veil_core::VeilError::Missing(*id)));
                }
                let is_upload = uploaded.contains(id);
                let map_obj = |e| if is_upload { Error::client_object(e) } else { Error::from(e) };
                let raw = src.raw(id).map_err(map_obj)?;
                let (size, visibility) = match Object::sealed_scope(&raw) {
                    Some(label) => (raw.len() as u64, Visibility::Cloaked { scope: label.split('#').next().unwrap_or_default().to_string() }),
                    None if Object::is_blob_raw(&raw) => match src.decode_bytes(id, &raw).map_err(map_obj)? {
                        Object::Blob(b) => (b.len() as u64, Visibility::Public),
                        _ => unreachable!("a blob's encoding"),
                    },
                    None => return Err(Error::bad_request(format!("'{}': the object is not a file's content", e.path))),
                };
                TreeEntry {
                    name: String::new(),
                    kind: EntryKind::File,
                    id: *id,
                    size,
                    executable: *executable,
                    visibility,
                }
            }
        };
        out.insert(e.path.clone(), entry);
    }
    Ok(out)
}

/// Walk `parts` down tree `root` (a real tree, read as it is, or one `pr` projected; `pr` projects nothing itself): the folders on the way (the root's id first, then each folder's, as far as they are folders) and the entry at the end.
pub(crate) fn walk(pr: &Projector, root: ObjectId, parts: &[String]) -> Result<(Vec<ObjectId>, Option<TreeEntry>)> {
    let mut dirs = vec![root];
    let mut cur = root;
    for (i, part) in parts.iter().enumerate() {
        let Some(t) = pr.tree(&cur)? else { return Ok((dirs, None)) };
        let Some(e) = t.get(part) else { return Ok((dirs, None)) };
        if i + 1 == parts.len() {
            return Ok((dirs, Some(e.clone())));
        }
        if e.kind != EntryKind::Dir {
            return Ok((dirs, None));
        }
        cur = e.id;
        dirs.push(cur);
    }
    Ok((dirs, None))
}

fn unchanged(pr: &mut Projector, a: &ObjectId, b: &ObjectId, edits: &[Edit]) -> Result<bool> {
    let (a, b) = (pr.root(*a)?, pr.root(*b)?);
    for e in edits {
        let (da, ea) = walk(pr, a, &e.parts)?;
        let (db, eb) = walk(pr, b, &e.parts)?;
        if ea != eb || da.len() != db.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

struct Shaped {
    tree: ObjectId,
    made: HashMap<ObjectId, Bytes>,
    entries: HashMap<String, TreeEntry>,
}

struct Built {
    real: ObjectId,
    /// The objects to store (blobs, the trees of the full snapshot this change made, the snapshot, the caller's projection of it).
    store: Vec<(ObjectId, Bytes)>,
    mine: ObjectId,
    /// The default branch's new access lines (its `.veilpolicy`), when they are not the accepted ones: accepted only if the branch moves, and only from an admin.
    accept: Option<String>,
    /// The default branch's new `.veilpolicy` text when only non-access lines changed.
    policy_text_update: Option<String>,
    /// The branch rules (`.veilrules`) of the full tree, to compare with the default branch's tip's (BUG-1102).
    rules: Option<TreeEntry>,
    /// The new tip's `.veilrules`, for a move of the default branch (S21: the review rules state its landing records, `prs::state`).
    rules_file: Option<crate::prs::state::RulesFile>,
}

struct Who {
    project: Project,
    viewer: Viewer,
}

struct Plan {
    edits: Vec<Edit>,
    uploaded: HashSet<ObjectId>,
    pending: HashMap<ObjectId, Bytes>,
    change_id: ChangeId,
    description: String,
    author: String,
    timestamp: i64,
    predecessors: Vec<ObjectId>,
    base_tree: ObjectId,
    /// The branch `onto` names, if it is the default branch.
    default_branch: bool,
    /// An agent session's attribution (`docs/HUB.md` §13.27): the server stamps it from the session's record; the request has no field for one, so a caller can never set or forge it.
    agent: Option<veil_core::object::Attribution>,
}

async fn build(hub: &Arc<Hub>, plan: &Arc<Plan>, who: &Arc<Who>, parent: ObjectId, pparent: ObjectId, ppredecessors: Vec<ObjectId>) -> Result<Built> {
    let (p, w) = (plan.clone(), who.clone());
    let shaped = sync::blocking_with(hub, w.project.id, plan.pending.clone(), move |src| {
        let view = w.project.view(&w.viewer);
        let mut pr = Projector::new(src, &view);
        let ptree = pr.root(src.snapshot(&parent)?.tree)?;
        let pbase = pr.root(p.base_tree)?;
        let entries = entries(src, &pr, &p.edits, &p.uploaded, pbase)?;
        let mut made = HashMap::new();
        let tree = apply(src, &pr, &entries, &mut made, Some(ptree), &p.edits, 0)?.expect("the root is never absent");
        Ok(Shaped { tree, made, entries })
    })
    .await?;
    let mut overlay = plan.pending.clone();
    overlay.extend(shaped.made.iter().map(|(k, v)| (*k, v.clone())));
    let (p, w, hub2) = (plan.clone(), who.clone(), hub.clone());
    let held = sync::Staged::held();
    sync::blocking_in(hub, who.project.id, overlay, Some(held.clone()), move |src| {
        let n = Snapshot {
            parents: vec![parent],
            change_id: p.change_id,
            tree: shaped.tree,
            description: Text::Plain(p.description.clone()),
            author: p.author.clone(),
            timestamp: p.timestamp,
            predecessors: p.predecessors.clone(),
            conflicts: vec![],
            embargo: None,
            agent: p.agent.clone(),
            abandoned: None,
            attempts: vec![],
            signature: None,
        };
        let known = src.pending.keys().copied().collect();
        let (real_id, real, raw) = complete_signed(src, &w, &known, n, parent, &hub2.identity)?;
        let view = w.project.view(&w.viewer);
        let (mine, mine_raw) = sync::project_one(src, &view, real_id, &real, vec![pparent], ppredecessors, vec![], None, &hub2.identity)?;
        let mut store: Vec<(ObjectId, Bytes)> = Vec::new();
        let mut seen = HashSet::new();
        for e in &p.edits {
            if let Some(entry) = shaped.entries.get(&e.path) {
                if let Some(raw) = p.pending.get(&entry.id) {
                    if seen.insert(entry.id) {
                        store.push((entry.id, raw.clone()));
                    }
                }
            }
            for d in walk(&Projector::new(src, &view), real.tree, &e.parts)?.0 {
                if let Some(raw) = shaped.made.get(&d) {
                    if seen.insert(d) {
                        store.push((d, raw.clone()));
                    }
                }
            }
        }
        for (id, raw) in held.made() {
            if seen.insert(id) {
                store.push((id, raw));
            }
        }
        store.push((real_id, raw));
        if let Some(r) = mine_raw {
            store.push((mine, r));
        }
        let (accept, policy_text_update) = match p.default_branch {
            true => {
                let text = sync::policy_text(src, &real.tree)?;
                if !AccessPolicy::parse(&text).same_rules(&w.project.policy) {
                    (Some(text), None)
                } else if text != w.project.policy_text {
                    (None, Some(text))
                } else {
                    (None, None)
                }
            }
            false => (None, None),
        };
        let rules = sync::entry_at(src, &real.tree, crate::landing::rules::RULES_FILE)?;
        let rules_file = match p.default_branch {
            true => Some(crate::prs::state::file_at(src, real.tree)?),
            false => None,
        };
        Ok(Built { real: real_id, store, mine, accept, policy_text_update, rules, rules_file })
    })
    .await
}

fn complete_signed(src: &Source, who: &Who, known: &HashSet<ObjectId>, mut n: Snapshot, parent: ObjectId, identity: &veil_core::Identity) -> Result<(ObjectId, Snapshot, Bytes)> {
    n.sign(identity);
    let c = sync::complete(src, &who.project, &who.viewer, known, &n, &[parent], &n.attempts, identity, &mut sync::PushRows::default())?;
    Ok(match c.raw {
        Some(raw) => match Object::decode(&raw)? {
            Object::Snapshot(s) => (c.real, s, raw),
            _ => unreachable!("complete makes snapshots"),
        },
        None => {
            let raw = Bytes::from(Object::Snapshot(n.clone()).encode());
            (c.real, n, raw)
        }
    })
}

async fn restack(hub: &Arc<Hub>, who: &Arc<Who>, chain: Vec<ObjectId>, onto: ObjectId) -> Result<(Vec<(ObjectId, ObjectId, ObjectId)>, Vec<(ObjectId, Bytes)>)> {
    let mut rows = Vec::new();
    let mut store = Vec::new();
    let mut parent = onto;
    for old in chain {
        let mine = sync::projected(hub, &who.project, &who.viewer, old).await?;
        let w = who.clone();
        let (n, overlay, known) = sync::blocking(hub, who.project.id, move |src| {
            let s = src.snapshot(&old)?;
            let old_parent = src.snapshot(&s.parents[0])?;
            let policy = AccessPolicy::default();
            let everything = veil_core::hub::access::View::admin(&policy);
            let mut diff = veil_core::hub::project::Graft::new(src, &everything);
            diff.root(s.tree, Some(old_parent.tree))?;
            let mut known = HashSet::new();
            for c in &diff.changes {
                if let Some(e) = &c.new {
                    known.extend(sync::named_ids(src, e)?);
                }
            }
            let view = w.project.view(&w.viewer);
            let mut pr = Projector::new(src, &view);
            let tree = pr.root(s.tree)?;
            for c in &diff.changes {
                let parts: Vec<String> = c.path.split('/').map(str::to_string).collect();
                known.extend(walk(&pr, tree, &parts)?.0);
            }
            let overlay: HashMap<ObjectId, Bytes> = pr.created.iter().map(|(id, (_, raw))| (*id, Bytes::from(raw.clone()))).collect();
            known.extend(overlay.keys().copied());
            let n = Snapshot {
                parents: vec![parent],
                tree,
                signature: None,
                ..(*s).clone()
            };
            Ok((n, overlay, known))
        })
        .await?;
        let (w, hub2) = (who.clone(), hub.clone());
        let (id, raw) = sync::blocking_with(hub, who.project.id, overlay, move |src| {
            let (id, real, raw) = complete_signed(src, &w, &known, n, parent, &hub2.identity)?;
            let view = w.project.view(&w.viewer);
            let pm = src.snapshot(&mine)?;
            let (again, _) = sync::project_one(src, &view, id, &real, pm.parents.clone(), pm.predecessors.clone(), pm.attempts.clone(), None, &hub2.identity)?;
            if again != mine {
                return Err(Error::Other(anyhow::anyhow!("a change made again on the tip would show differently")));
            }
            Ok((id, raw))
        })
        .await?;
        store.push((id, raw));
        rows.push((id, old, mine));
        parent = id;
    }
    Ok((rows, store))
}

struct Move {
    branch: String,
    cur: ObjectId,
    /// The change's parent: `cur`, the caller's changes restacked on it, or a stack of the caller's own held changes made on `cur` itself, which the move brings onto the branch with the change (BUG-1922).
    below: ObjectId,
    keep_on_loss: bool,
}

#[derive(Debug)]
struct BranchMovedError;

impl std::fmt::Display for BranchMovedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("branch moved")
    }
}

impl std::error::Error for BranchMovedError {}

enum CommitOutcome {
    Committed(Option<bool>),
    BranchMoved,
}

#[allow(clippy::too_many_arguments)]
async fn commit(
    hub: &Arc<Hub>,
    plan: &Arc<Plan>,
    who: &Who,
    built: &Built,
    restacked: &[(ObjectId, ObjectId, ObjectId)],
    person: i64,
    mv: Option<Move>,
    land: Option<&(crate::landing::Submitter, crate::landing::Queued)>,
    base_embargo: Option<&str>,
    held: &Arc<sync::Staged>,
    staged_packs: &[String],
) -> Result<CommitOutcome> {
    let pid = who.project.id;
    let land = land.cloned();
    let base_embargo = base_embargo.map(str::to_string);
    let staged_packs = staged_packs.to_vec();
    let view_key = (!who.viewer.admin).then(|| who.project.view(&who.viewer).key());
    let mut snaps: Vec<(String, String)> = restacked.iter().map(|(n, _, m)| (n.hex(), m.hex())).collect();
    snaps.push((built.real.hex(), built.mine.hex()));
    let moved_refs: Vec<(String, String)> = restacked.iter().map(|(n, o, _)| (n.hex(), o.hex())).collect();
    let (real, cid, accept, policy_text_update) = (built.real.hex(), plan.change_id.to_string(), built.accept.clone(), built.policy_text_update.clone());
    let (agent_session, narrowed) = (who.viewer.agent || who.viewer.only.is_some(), who.viewer.only.is_some());
    let expected_prev = plan.predecessors.first().map(ObjectId::hex);
    let rules_landing = match (&built.rules_file, &mv) {
        (Some(file), Some(m)) => Some(crate::prs::state::Landing { old: Some(m.cur), new: built.real, file: file.clone(), fast_forward: true }),
        _ => None,
    };
    let below: Vec<ObjectId> = mv.iter().filter(|m| m.below != m.cur && !restacked.iter().any(|(n, _, _)| *n == m.below)).map(|m| m.below).collect();
    let moved_from = mv.as_ref().map(|m| m.cur);
    let mv = mv.map(|m| (m.branch, m.cur.hex(), m.keep_on_loss));
    let committed: Vec<ObjectId> = restacked.iter().map(|(n, _, _)| *n).chain(std::iter::once(built.real)).collect();
    let (mut recorded, mut read_under): (bool, Option<i64>) = (true, None);
    let on_branch: (Vec<String>, Vec<i64>, Vec<String>) = match &mv {
        None => (Vec::new(), Vec::new(), Vec::new()),
        Some((branch, _, _)) => {
            let ids = committed.clone();
            let mut cs: Vec<String> = sync::blocking(hub, pid, move |src| {
                ids.iter().take(ids.len() - 1).map(|n| Ok(src.snapshot(n)?.change_id.to_string())).collect::<Result<Vec<_>>>()
            })
            .await?;
            cs.push(cid.clone());
            let mut aus = vec![person; cs.len()];
            let mut ls: Vec<String> = committed.iter().map(ObjectId::hex).collect();
            if !below.is_empty() {
                match crate::landing::reached(hub, pid, branch, below, moved_from).await? {
                    Some((lineage, (c2, a2, l2))) => {
                        cs.extend(c2);
                        aus.extend(a2);
                        ls.extend(l2);
                        read_under = Some(lineage);
                    }
                    None => recorded = false,
                }
            }
            (cs, aus, ls)
        }
    };
    store_objects(hub, pid, held.made()).await?;
    let kind = if land.is_some() { crate::db::Commit::LandSubmit } else { crate::db::Commit::Push };
    let r = match crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let (real, cid, accept, policy_text_update, mv, view_key, snaps, moved_refs, land, on_branch, expected_prev, base_embargo) = (
            real.clone(),
            cid.clone(),
            accept.clone(),
            policy_text_update.clone(),
            mv.clone(),
            view_key.clone(),
            snaps.clone(),
            moved_refs.clone(),
            land.clone(),
            on_branch.clone(),
            expected_prev.clone(),
            base_embargo.clone(),
        );
        let rules_landing = rules_landing.clone();
        let staged_packs = staged_packs.clone();
        Box::pin(async move {
            let now = veil_core::now_millis();
            if !staged_packs.is_empty() {
                let updated_packs: i64 = sqlx::query_scalar(
                    "WITH k AS (UPDATE packs \
                       SET state = $3, discarded_at = $5, objects = -1 \
                     WHERE project_id = $1 AND name = ANY($2) AND state = $4 \
                     RETURNING 1) \
                     SELECT count(*)::bigint FROM k",
                )
                .bind(pid)
                .bind(&staged_packs)
                .bind(crate::pack::DISCARDED)
                .bind(crate::pack::STAGED)
                .bind(now)
                .fetch_one(&mut *c)
                .await?;
                if updated_packs != staged_packs.len() as i64 {
                    return Err(Error::conflict(sync::DISCARDED_UPLOAD));
                }
            }
            if let Some((w, q)) = &land {
                crate::landing::insert(&mut *c, pid, w, q).await?;
            }
            let mut moved = None;
            if let Some((branch, cur, keep)) = &mv {
                let lineage: Option<i64> =
                    sqlx::query_scalar(
                        "UPDATE branches SET target = $1, changes_recorded = changes_recorded AND $5 AND ($6::BIGINT IS NULL OR lineage = $6) \
                         WHERE project_id = $2 AND name = $3 AND target = $4 RETURNING lineage",
                    )
                        .bind(&real)
                        .bind(pid)
                        .bind(branch)
                        .bind(cur)
                        .bind(recorded)
                        .bind(read_under)
                        .fetch_optional(&mut *c)
                        .await?;
                if lineage.is_none() && !keep {
                    return Err(Error::Other(anyhow::Error::new(BranchMovedError)));
                }
                if let Some(lineage) = lineage {
                    crate::landing::record_changes(&mut *c, pid, branch, lineage, &on_branch.0, &on_branch.1, &on_branch.2).await?;
                }
                moved = Some(lineage.is_some());
                let mut gate = false;
                if lineage.is_some() && (accept.is_some() || policy_text_update.is_some()) {
                    crate::prs::close_review_gate(&mut *c, pid).await?;
                    if let Some(text) = &accept {
                        crate::perm::accept_policy(&mut *c, pid, text).await?;
                    } else if let Some(text) = &policy_text_update {
                        sqlx::query("UPDATE projects SET policy_text = $1 WHERE id = $2")
                            .bind(text)
                            .bind(pid)
                            .execute(&mut *c)
                            .await?;
                    }
                }
                if let (Some(_), Some(l)) = (lineage, &rules_landing) {
                    gate = crate::prs::state::record_landing(&mut *c, pid, l).await?;
                }
                if gate {
                    crate::prs::close_review_gate(&mut *c, pid).await?;
                }
            }
            let mut memos = Vec::new();
            for (snap, mine) in &snaps {
                sqlx::query("INSERT INTO snapshots (project_id, id, author) VALUES ($1, $2, $3) ON CONFLICT (project_id, id) DO UPDATE SET author = EXCLUDED.author WHERE snapshots.author = 0")
                    .bind(pid)
                    .bind(snap)
                    .bind(person)
                    .execute(&mut *c)
                    .await?;
                if let Some(eid) = &base_embargo {
                    for s_id in [snap.as_str(), mine.as_str()] {
                        sqlx::query("INSERT INTO embargo_snapshots (project_id, snapshot, embargo_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                            .bind(pid)
                            .bind(s_id)
                            .bind(eid)
                            .execute(&mut *c)
                            .await?;
                    }
                }
                if let Some(key) = &view_key {
                    let n = sqlx::query(
                        "INSERT INTO projections (project_id, view_key, real_id, projected_id, created_at, collapsed) VALUES ($1, $2, $3, $4, $5, false) \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(pid)
                    .bind(key)
                    .bind(snap)
                    .bind(mine)
                    .bind(now)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                    if n == 1 {
                        memos.push((key.clone(), snap.clone(), mine.clone()));
                    }
                }
            }
            for (new, old) in &moved_refs {
                sqlx::query("UPDATE change_refs SET snapshot = $1 WHERE project_id = $2 AND snapshot = $3 AND created_by = $4")
                    .bind(new)
                    .bind(pid)
                    .bind(old)
                    .bind(person)
                    .execute(&mut *c)
                    .await?;
            }
            if agent_session {
                if let Some(prev) = &expected_prev {
                    let cur_expected = moved_refs
                        .iter()
                        .find(|(_, o)| o == prev)
                        .map_or(prev.as_str(), |(n, _)| n.as_str());
                    let rows = sqlx::query(
                        "UPDATE change_refs SET snapshot = $1 WHERE project_id = $2 AND change_id = $3 AND created_by = $4 AND snapshot = $5",
                    )
                    .bind(&real)
                    .bind(pid)
                    .bind(&cid)
                    .bind(person)
                    .bind(cur_expected)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                    if rows != 1 {
                        return if narrowed {
                            Err(sync::agent_refusal(sync::NARROWED_WRITE))
                        } else {
                            Err(Error::conflict(format!("change {cid} moved while this request ran; try again")))
                        };
                    }
                } else {
                    let rows = sqlx::query(
                        "INSERT INTO change_refs (project_id, change_id, snapshot, created_by, created_at) VALUES ($1, $2, $3, $4, $5) \
                         ON CONFLICT (project_id, change_id) DO NOTHING",
                    )
                    .bind(pid)
                    .bind(&cid)
                    .bind(&real)
                    .bind(person)
                    .bind(now)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                    if rows != 1 {
                        return if narrowed {
                            Err(sync::agent_refusal(sync::NARROWED_WRITE))
                        } else {
                            Err(Error::not_found(format!("no change {cid} of yours")))
                        };
                    }
                }
            } else {
                let rows = sqlx::query(
                    "INSERT INTO change_refs (project_id, change_id, snapshot, created_by, created_at) VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (project_id, change_id) DO UPDATE SET snapshot = EXCLUDED.snapshot WHERE change_refs.created_by = EXCLUDED.created_by",
                )
                .bind(pid)
                .bind(&cid)
                .bind(&real)
                .bind(person)
                .bind(now)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if rows != 1 {
                    return Err(Error::not_found(format!("no change {cid} of yours")));
                }
            }
            let what = match (&mv, moved) {
                (Some((b, _, _)), Some(true)) => format!("change {cid}, onto {b}"),
                _ => format!("change {cid}"),
            };
            sqlx::query("INSERT INTO audit_log (project_id, at, actor, action, details) VALUES ($1, $2, $3, $4, $5)")
                .bind(pid)
                .bind(now)
                .bind(person)
                .bind("change")
                .bind(&what)
                .execute(&mut *c)
                .await?;
            Ok((moved, memos))
        })
    })
    .await
    {
        Ok(r) => r,
        Err(Error::Other(e)) if e.is::<BranchMovedError>() => return Ok(CommitOutcome::BranchMoved),
        Err(e) => return Err(e),
    };
    hub.commits.count(kind);
    let (r, memos) = r;
    for id in &committed {
        hub.caches.put_committed(pid, id);
    }
    for (k, real, mine) in memos {
        if let (Ok(real), Ok(mine)) = (ObjectId::from_hex(&real), ObjectId::from_hex(&mine)) {
            hub.caches.put_memo(pid, &k, &real, &mine);
        }
    }
    if r == Some(true) {
        hub.caches.tips_moved(pid);
    }
    Ok(CommitOutcome::Committed(r))
}

async fn store_objects(hub: &Arc<Hub>, project: i64, objects: Vec<(ObjectId, Bytes)>) -> Result<()> {
    let opts = crate::store::KeepOpts { encode_threads: 1, already_held: true };
    match crate::store::own(hub.objects.keep(project, &[], &HashSet::new(), objects, opts)).await {
        Ok(()) => Ok(()),
        Err(crate::store::KeepError::Discarded) => {
            Err(Error::conflict("an upload this commit names was discarded; try again"))
        }
        Err(crate::store::KeepError::Store(e)) => Err(Error::Other(e)),
    }
}

async fn tip(hub: &Hub, project: i64, branch: &str) -> Result<Option<ObjectId>> {
    Ok(crate::branches::tip_of(hub, project, branch).await?.map(|(id, _)| id))
}

async fn resolve_base(hub: &Arc<Hub>, project: &Project, viewer: &Viewer, mut base: ObjectId, onto: Option<&str>, landing: bool) -> Result<ObjectId> {
    if base == ObjectId([0; 32]) {
        let branch = onto.unwrap_or(&project.default_branch);
        if let Some(tested) = crate::ci::tested_for(hub, project, viewer, branch).await? {
            base = tested;
        } else if let Some(t) = tip(hub, project.id, branch).await? {
            if crate::embargo::is_withheld_from_viewer(hub, project, viewer, &t).await? {
                return Err(Error::not_found(format!("no branch '{branch}' that you can see")));
            }
            base = sync::projected(hub, project, viewer, t).await?;
        } else {
            return Err(Error::not_found(format!("no branch '{branch}' that you can see")));
        }
    }
    let branches: Vec<&str> = onto.into_iter().collect();
    match sync::resolve_for(hub, project, viewer, &base, &branches, landing).await? {
        Some(r) => Ok(r),
        None => Err(Error::not_found(format!("no snapshot {} that you can see", base.short()))),
    }
}

async fn resolve_change(
    hub: &Arc<Hub>,
    project: &Project,
    viewer: &Viewer,
    person_id: i64,
    cid: ChangeId,
) -> Result<(ChangeId, Vec<ObjectId>)> {
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT snapshot, created_by FROM change_refs WHERE project_id = $1 AND change_id = $2")
            .bind(project.id)
            .bind(cid.to_string())
            .fetch_optional(&hub.db)
            .await?;
    let narrowed = viewer.only.is_some();
    let refused = || {
        if narrowed {
            Err(sync::agent_refusal(sync::NARROWED_WRITE))
        } else {
            Err(Error::not_found(format!("no change {cid} of yours")))
        }
    };
    let Some((s_hex, by)) = row else {
        return refused();
    };
    if by != person_id {
        return refused();
    }
    let prev = ObjectId::from_hex(&s_hex).map_err(|e| Error::Other(e.into()))?;
    if crate::embargo::is_withheld_from_viewer(hub, project, viewer, &prev).await? {
        return refused();
    }
    if viewer.agent || narrowed {
        let v = viewer.clone();
        sync::blocking(hub, project.id, move |src| {
            let s = src.snapshot(&prev)?;
            let policy = AccessPolicy::default();
            let everything = veil_core::hub::access::View::admin(&policy);
            let parent_trees: Vec<Option<ObjectId>> = if s.parents.is_empty() {
                vec![None]
            } else {
                s.parents
                    .iter()
                    .map(|p| Ok(Some(src.snapshot(p)?.tree)))
                    .collect::<Result<Vec<_>>>()?
            };
            for pt in parent_trees {
                let mut diff = veil_core::hub::project::Graft::new(src, &everything);
                diff.root(s.tree, pt)?;
                if diff.changes.iter().any(|c| !v.within_narrowing(&c.path)) {
                    return Err(sync::agent_refusal(sync::NARROWED_WRITE));
                }
                if v.agent {
                    if let Some(c) = diff.changes.iter().find(|c| veil_core::hub::agent::decides_access(&c.path)) {
                        return Err(sync::agent_refusal(&format!(
                            "an agent session never changes '{}', which decides access or review",
                            c.path
                        )));
                    }
                }
            }
            Ok(())
        })
        .await?;
    }
    Ok((cid, vec![prev]))
}

const MAX_STACK: usize = 64;

async fn stack_on(hub: &Arc<Hub>, who: &Arc<Who>, person: i64, base_real: ObjectId, t: ObjectId) -> Result<std::result::Result<(Vec<ObjectId>, ObjectId), String>> {
    let mut chain = Vec::new();
    let mut r = base_real;
    loop {
        if sync::projected(hub, &who.project, &who.viewer, r).await? == t {
            chain.reverse();
            let (w, c2) = (who.clone(), chain.clone());
            let blocked = sync::blocking(hub, who.project.id, move |src| {
                let view = w.project.view(&w.viewer);
                let policy = AccessPolicy::default();
                let everything = veil_core::hub::access::View::admin(&policy);
                for s in &c2 {
                    let s = src.snapshot(s)?;
                    let mut diff = veil_core::hub::project::Graft::new(src, &everything);
                    diff.root(s.tree, Some(src.snapshot(&s.parents[0])?.tree))?;
                    if let Some(c) = diff.changes.iter().find(|c| !view.write(&c.path)) {
                        if !view.within_narrowing(&c.path) {
                            return Ok(Some(sync::NARROWED_MOVE.to_string()));
                        }
                        return Ok(Some(format!("a change of yours below this one writes '{}', which you may no longer write", c.path)));
                    }
                }
                Ok(None)
            })
            .await?;
            return Ok(match blocked {
                Some(why) => Err(why),
                None => Ok((chain, r)),
            });
        }
        let mine: Option<String> = sqlx::query_scalar("SELECT change_id FROM change_refs WHERE project_id = $1 AND snapshot = $2 AND created_by = $3")
            .bind(who.project.id)
            .bind(r.hex())
            .bind(person)
            .fetch_optional(&hub.db)
            .await?;
        if mine.is_none() || chain.len() == MAX_STACK {
            return Ok(Err(NOT_ON_TIP.into()));
        }
        chain.push(r);
        let s = r;
        r = sync::blocking(hub, who.project.id, move |src| Ok(src.snapshot(&s)?.parents[0])).await?;
    }
}

/// The move introduces either the original held chain or its replacements, then the new change.
fn review_stack(tip: ObjectId, held: &[ObjectId], restacked: &[(ObjectId, ObjectId, ObjectId)], head: ObjectId) -> Vec<crate::landing::Entry> {
    let mut base = tip;
    let introduced = held.iter().copied().chain(restacked.iter().map(|r| r.0)).chain([head]);
    introduced
        .map(|id| {
            let entry = crate::landing::Entry::plain(id, base);
            base = id;
            entry
        })
        .collect()
}

const NOT_ON_TIP: &str = "not a fast-forward: the change is not on the branch's tip, or on your own unlanded changes on it";

/// `POST /v1/projects/{p}/changes`.
pub async fn create(hub: &Arc<Hub>, project: &Project, viewer: &Viewer, caller: &Caller, req: ChangeRequest) -> Result<ChangeResult> {
    create_with(hub, project, viewer, caller, req, None).await
}

/// [`create`]; with `land`, the change (made on `base`, never moving a branch) also joins the landing queue in its one commit (`landing`).
pub(crate) async fn create_with(
    hub: &Arc<Hub>,
    project: &Project,
    viewer: &Viewer,
    caller: &Caller,
    req: ChangeRequest,
    mut land: Option<(crate::landing::Submitter, crate::landing::Queued)>,
) -> Result<ChangeResult> {
    let person = caller.not_runner()?.clone();
    if land.is_some() && req.onto.is_some() {
        return Err(Error::bad_request("a landing names its branch once (`onto` of the landing)"));
    }
    if !project.participant(viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let mut pending = HashMap::new();
    let edits = validate(&req, &mut pending)?;
    if req.edits.iter().any(|e| !viewer.within_narrowing(&e.path)) {
        return Err(sync::agent_refusal(sync::NARROWED_WRITE));
    }
    let inline_bytes: i64 = pending.values().map(|b| b.len() as i64).sum();
    let inline_objects: i64 = pending.len() as i64;
    let mut storage_res = Some(crate::tenants::reserve_storage(hub, project.id, inline_bytes, inline_objects).await?);
    let onto = req.onto.clone();
    let mut who = Arc::new(Who {
        project: project.clone(),
        viewer: viewer.clone(),
    });
    type CommittedChange = (Built, Option<bool>, u32, ChangeId, Option<String>);
    let res: Result<CommittedChange> = async {
        let (uploaded, staged, staged_packs, _held) = sync::take_uploads(hub, project.id, person.id, &req.receipts).await?;
        pending.extend(staged);
        let mut cur = match &onto {
            Some(o) => Some(tip(hub, project.id, &o.branch).await?.ok_or_else(|| Error::bad_request(format!("no branch '{}'", o.branch)))?),
            None => None,
        };
    let target = onto.as_ref().map(|o| o.branch.clone()).or_else(|| land.as_ref().map(|(_, q)| q.branch.clone()));
    let base_real = resolve_base(hub, project, viewer, req.base, target.as_deref(), land.is_some()).await?;
    let base_eids = crate::embargo::active_embargoes_of(hub, project.id, &[base_real], &HashMap::new(), None).await?;
    for eid in &base_eids {
        if !crate::embargo::can_see(hub, project, viewer, eid).await? {
            return Err(Error::not_found(format!("no snapshot {} that you can see", req.base.short())));
        }
    }
    if base_eids.len() > 1 {
        return Err(Error::bad_request("a change cannot build on multiple active embargoes"));
    }
    let base_embargo: Option<String> = base_eids.into_iter().next();
    if let (Some(eid), Some((_, q))) = (&base_embargo, &land) {
        if veil_core::embargo::embargo_id_of_branch(&q.branch) != Some(eid.as_str()) {
            return Err(Error::bad_request(format!("cannot land work built on unreleased embargo {eid} onto '{}'", q.branch)));
        }
    }
    let base_proj = if req.base == ObjectId([0; 32]) {
        sync::projected(hub, project, viewer, base_real).await?
    } else {
        req.base
    };
    let (change_id, predecessors) = match req.change_id {
        Some(cid) => resolve_change(hub, project, viewer, person.id, cid).await?,
        None => (ChangeId::random(), vec![]),
    };
    if !predecessors.is_empty() {
        let pred_eids = crate::embargo::active_embargoes_of(hub, project.id, &predecessors, &HashMap::new(), None).await?;
        for eid in pred_eids {
            if base_embargo.as_deref() != Some(eid.as_str()) {
                return Err(Error::bad_request(format!(
                    "cannot move a change from unreleased embargo {eid} onto a different or public base"
                )));
            }
        }
    }
    let mut ppredecessors = project_predecessors(hub, project, viewer, &predecessors).await?;
    let base_tree = {
        let b = base_real;
        let base = sync::blocking(hub, project.id, move |src| Ok(src.snapshot(&b)?)).await?;
        if base.abandoned.is_some() {
            return Err(Error::bad_request("the base is an abandoned attempt: nothing is built on it"));
        }
        base.tree
    };
    let plan = Arc::new(Plan {
        uploaded,
        pending,
        change_id,
        description: req.description.clone(),
        author: person.name.clone(),
        timestamp: veil_core::now_millis(),
        predecessors,
        base_tree,
        default_branch: onto.as_ref().is_some_and(|o| o.branch == project.default_branch),
        edits,
        agent: caller.agent().map(|a| a.attribution.clone()),
    });

    let mut rejected: Option<String> = None;
    if let (Some(eid), Some(o)) = (&base_embargo, &onto) {
        if veil_core::embargo::embargo_id_of_branch(&o.branch) != Some(eid.as_str()) {
            rejected = Some(format!("cannot put work built on unreleased embargo {eid} onto '{}'", o.branch));
        }
    }
    if let (None, Some(o)) = (&rejected, &onto) {
        if crate::embargo::is_protected_branch(hub, project.id, &project.default_branch, &o.branch).await? {
            rejected = Some(format!("'{}' is protected: land the change instead (`vl land`, `POST …/land`)", o.branch));
        }
    }
    let (mut parent, mut pparent) = (base_real, base_proj);
    let mut restacked = Vec::new();
    let mut held_chain = Vec::new();
    if let (None, Some(o), Some(c)) = (&rejected, &onto, cur) {
        if let Expected::Tip(t) = o.expected {
            if sync::projected(hub, project, viewer, c).await? != t {
                rejected = Some("the branch has moved since you last saw it".into());
            } else if c != base_real {
                match stack_on(hub, &who, person.id, base_real, t).await? {
                    Err(why) => rejected = Some(why),
                    Ok((chain, fork)) if fork == c => held_chain = chain,
                    Ok((chain, _)) => {
                        let (rows, objects) = restack(hub, &who, chain, c).await?;
                        sync::put_all(hub, project.id, objects).await?;
                        parent = rows.last().map(|r| r.0).unwrap_or(c);
                        restacked = rows;
                    }
                }
            }
        }
    }
    let rebase = onto.as_ref().is_some_and(|o| o.expected == Expected::Rebase);
    let mut rebased = 0u32;
    let mut attempts = 0u32;
    let (built, moved) = loop {
        attempts += 1;
        if let (true, None, Some(c)) = (rebase, &rejected, cur) {
            if c != parent {
                let (bt, b, w) = (plan.base_tree, plan.clone(), who.clone());
                let ok = sync::blocking(hub, project.id, move |src| {
                    let ct = src.snapshot(&c)?.tree;
                    let view = w.project.view(&w.viewer);
                    unchanged(&mut Projector::new(src, &view), &bt, &ct, &b.edits)
                })
                .await?;
                match ok {
                    true => {
                        parent = c;
                        pparent = sync::projected(hub, &who.project, &who.viewer, c).await?;
                        rebased += 1;
                    }
                    false => rejected = Some("the branch moved, and a path this change edits changed there since its base".into()),
                }
            }
        }
        let built = build(hub, &plan, &who, parent, pparent, ppredecessors.clone()).await?;
        let tip_refused = match (&onto, cur, &rejected) {
            (Some(o), Some(c), None) => {
                let made: HashMap<ObjectId, Bytes> = built.store.iter().cloned().collect();
                sync::agent_tip_of_in(hub, &who.project, &who.viewer, &o.branch, Some(c), built.real, made, None).await?
            }
            _ => None,
        };
        let staged_held = sync::Staged::holding(built.store.iter().cloned());
        let held = Some(staged_held.clone());
        if let Some((_, q)) = land.as_mut() {
            let fresh = HashMap::from([(built.real, (vec![parent], person.id))]);
            let judged = match crate::landing::stack(hub, &who.project, &who.viewer, &q.branch, built.real, &fresh, held.clone()).await? {
                Ok(j) if j.branch => j,
                Ok(j) => crate::landing::Judged {
                    stack: vec![crate::landing::Entry::plain(built.real, parent)],
                    ..j
                },
                Err(why) => return Err(Error::bad_request(why)),
            };
            crate::landing::agent_stack(hub, &who.project, &who.viewer, &q.branch, &judged, built.real, false, held.clone()).await?;
            *q.skipped.lock().unwrap() = judged.skipped;
            (q.stack, q.lineage) = (judged.stack, judged.lineage);
            if q.stack.is_empty() {
                let skipped = q.skipped.lock().unwrap().clone();
                let mut msg = "nothing to land: this change is on the branch already".to_string();
                let named = crate::landing::skipped_warnings(hub, project.id, &q.branch, &skipped, held.clone()).await?;
                if !named.is_empty() {
                    msg = format!("{msg}; {}", named.join("; "));
                }
                return Err(Error::bad_request(msg));
            }
            let protected = crate::embargo::is_protected_branch(hub, who.project.id, &who.project.default_branch, &q.branch).await?;
            let claim = crate::prs::check_landing_review(
                hub,
                &who.project,
                &who.viewer,
                &q.branch,
                &q.stack,
                held.clone(),
                protected,
            )
            .await?;
            if let (Some(first), Some(claim)) = (q.stack.first_mut(), claim) {
                first.review = Some(claim);
            }
        }
        let rules_moved = match cur {
            Some(c) if plan.default_branch && !who.viewer.admin && rejected.is_none() => {
                let tip = sync::blocking(hub, project.id, move |src| sync::entry_at(src, &src.snapshot(&c)?.tree, crate::landing::rules::RULES_FILE)).await?;
                match (&built.rules, &tip) {
                    (None, None) => false,
                    (Some(a), Some(b)) => !a.same_content(b),
                    _ => true,
                }
            }
            _ => false,
        };
        if let (None, Some(o), Some(c), None) = (&land, &onto, cur, &rejected) {
            if crate::bisect::branch_has_reverted_twice(hub, project.id, &o.branch).await? {
                let stack = review_stack(c, &held_chain, &restacked, built.real);
                match crate::prs::check_landing_review(hub, &who.project, &who.viewer, &o.branch, &stack, held.clone(), false).await {
                    Ok(_) => {}
                    Err(Error::Api { message, .. }) => rejected = Some(message),
                    Err(e) => return Err(e),
                }
            }
        }
        let mv = match (&onto, cur, &rejected) {
            (Some(_), Some(_), None) if tip_refused.is_some() => {
                rejected = Some(match tip_refused {
                    Some(sync::AgentTip::Narrowed) => sync::NARROWED_MOVE.into(),
                    _ => sync::AGENT_ACCESS_MOVE.into(),
                });
                None
            }
            (Some(_), Some(_), None) if built.accept.is_some() && (!who.viewer.admin || who.viewer.agent) => {
                rejected = Some(match who.viewer.agent {
                    true => "an agent session never changes who has access (the default branch's .veilpolicy)".into(),
                    false => "only admins may change who has access (the default branch's .veilpolicy)".into(),
                });
                None
            }
            (Some(_), Some(_), None) if rules_moved => {
                rejected = Some("only admins may change the branch rules (.veilrules)".into());
                None
            }
            (Some(o), Some(c), None) => match if c != parent || attempts > 1 {
                let landed = match plan.default_branch {
                    true => None,
                    false => tip(hub, project.id, &project.default_branch).await?,
                };
                sync::branch_move_write_refusal(hub, &who.project, &who.viewer, Some(c), built.real, landed, &mut sync::PushRows::default(), held.clone()).await?
            } else {
                None
            } {
                Some(msg) => {
                    rejected = Some(msg);
                    None
                }
                None => Some(Move {
                    branch: o.branch.clone(),
                    cur: c,
                    below: parent,
                    keep_on_loss: !rebase || rebased >= MAX_REBASES || attempts > MAX_REBASES,
                }),
            },
            _ => None,
        };
        let sr = storage_res.take().expect("storage reservation held");
        let (hub_c, plan_c, who_c, restacked_c, land_c, embargo_c, held_c, staged_packs_c) = (
            hub.clone(),
            plan.clone(),
            who.clone(),
            restacked.clone(),
            land.clone(),
            base_embargo.clone(),
            staged_held.clone(),
            staged_packs.clone(),
        );
        let pid_c = person.id;
        let onto_branch_c = onto.as_ref().map(|o| o.branch.clone());
        // Run `commit` + `StorageReservation::commit`/`release` + consumed-pack purge + post-commit wakeups
        // inside a spawned task wrapped in `limits::in_request` so client disconnect mid-commit cannot refund
        // quota, strand queued landings, or skip `derive::landed`, while preserving request bounds and
        // `db::retry_requests` commit tracking.
        let fut = crate::limits::in_request(hub, crate::store::own(async move {
            match commit(
                &hub_c,
                &plan_c,
                &who_c,
                &built,
                &restacked_c,
                pid_c,
                mv,
                land_c.as_ref(),
                embargo_c.as_deref(),
                &held_c,
                &staged_packs_c,
            )
            .await
            {
                Ok(CommitOutcome::Committed(m)) => {
                    sr.commit(inline_bytes, inline_objects).await;
                    if !staged_packs_c.is_empty() {
                        if let Err(e) = hub_c.objects.purge_discarded(who_c.project.id, &staged_packs_c).await {
                            eprintln!("veil-server: deleting what a change discarded: {e:#}");
                        }
                    }
                    if let Some((_, q)) = &land_c {
                        crate::landing::ensure(&hub_c, who_c.project.id, &q.branch);
                    }
                    if m == Some(true) {
                        if let Some(b) = onto_branch_c {
                            crate::derive::landed(&hub_c, who_c.project.id, vec![b]);
                        }
                    }
                    Ok((built, None, CommitOutcome::Committed(m)))
                }
                Ok(CommitOutcome::BranchMoved) => Ok((built, Some(sr), CommitOutcome::BranchMoved)),
                Err(e) => {
                    sr.release().await;
                    Err(e)
                }
            }
        }));
        let (built, sr_back, outcome) = tokio::spawn(fut)
            .await
            .map_err(|e| Error::Other(e.into()))??;
        storage_res = sr_back;
        match outcome {
            CommitOutcome::Committed(m) => {
                break (built, m);
            }
            CommitOutcome::BranchMoved => {
                let branch = &onto.as_ref().expect("a move").branch;
                cur = tip(hub, project.id, branch).await?;
                if cur.is_none() {
                    rejected = Some("the branch was deleted".into());
                }
                let now = crate::auth::Caller {
                    person: caller.person.clone(),
                    epochs: crate::caches::read_epochs(&hub.db, caller.person.as_ref().map_or(0, |p| p.id), Some(project.id)).await?,
                };
                let (project, viewer) = crate::perm::open(hub, &project.name, &now).await?;
                if !project.participant(&viewer) {
                    return Err(Error::forbidden("you are not in this project"));
                }
                who = Arc::new(Who { project, viewer });
                pparent = sync::projected(hub, &who.project, &who.viewer, parent).await?;
                ppredecessors = project_predecessors(hub, &who.project, &who.viewer, &plan.predecessors).await?;
                if rejected.is_none() && crate::embargo::is_protected_branch(hub, who.project.id, &who.project.default_branch, branch).await? {
                    rejected = Some(format!("'{branch}' is protected: land the change instead (`vl land`, `POST …/land`)"));
                }
            }
        }
    };
        Ok((built, moved, rebased, change_id, rejected))
    }
    .await;
    let (built, moved, rebased, change_id, rejected) = match res {
        Ok(v) => v,
        Err(e) => {
            if let Some(sr) = storage_res {
                sr.release().await;
            }
            return Err(e);
        }
    };
    let mut rejected = rejected;
    let mut warnings = Vec::new();
    let branch = match onto {
        None => None,
        Some(o) => {
            let landed = moved == Some(true);
            if moved == Some(false) {
                rejected = Some("the branch moved during the request".into());
            }
            let tip_seen = match landed {
                true => Some(built.mine),
                false => match tip(hub, project.id, &o.branch).await? {
                    Some(t) => Some(sync::projected(hub, &who.project, &who.viewer, t).await?),
                    None => None,
                },
            };
            if landed && built.accept.is_some() {
                let p = crate::perm::load_project(&mut *hub.db.acquire().await?, &project.name)
                    .await?
                    .ok_or_else(|| Error::not_found("project"))?;
                warnings = crate::perm::accepted_listing(&p);
            }
            Some(BranchOutcome {
                branch: o.branch,
                status: if landed { Status::Ok } else { Status::Rejected },
                message: if landed { None } else { rejected },
                tip: tip_seen,
                rebased,
            })
        }
    };
    Ok(ChangeResult {
        change_id,
        snapshot: built.mine,
        branch,
        warnings,
    })
}

async fn project_predecessors(hub: &Arc<Hub>, project: &Project, viewer: &Viewer, predecessors: &[ObjectId]) -> Result<Vec<ObjectId>> {
    let mut out = Vec::new();
    for &p in predecessors {
        let pp = sync::projected(hub, project, viewer, p).await?;
        let same = sync::blocking(hub, project.id, move |src| Ok(src.snapshot(&pp)?.change_id == src.snapshot(&p)?.change_id)).await?;
        if same && !out.contains(&pp) {
            out.push(pp);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::landing::Entry;

    #[test]
    fn review_covers_each_change_in_the_chain_being_moved() {
        let [tip, a, b, new_a, new_b, head] = [1, 2, 3, 4, 5, 6].map(|i| ObjectId([i; 32]));
        assert_eq!(review_stack(tip, &[], &[], head), [Entry::plain(head, tip)]);
        assert_eq!(review_stack(tip, &[a, b], &[], head), [Entry::plain(a, tip), Entry::plain(b, a), Entry::plain(head, b)]);
        let restacked = [(new_a, a, a), (new_b, b, b)];
        assert_eq!(review_stack(tip, &[], &restacked, head), [Entry::plain(new_a, tip), Entry::plain(new_b, new_a), Entry::plain(head, new_b)]);
    }
}
