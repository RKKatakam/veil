//! `vl upgrade`: explicit, crash-safe, resumable repository migrations.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use serde::{Deserialize, Serialize};

use crate::{
    error::{Result, VeilError},
    fsck::{fsck, Severity},
    id::ObjectId,
    identity::Identity,
    keychain::{HpkeMigration, Keychain, HPKE_REPO_FORMAT},
    lock::RepoLock,
    now_millis,
    object::{EntryKind, Object, TreeEncoding, Visibility},
    repo::{
        check_format_upgradable, check_unmarked_format, min_vl_for_format, read_config, write_config,
        RepoConfig, ONLY_SECRETS_REPO_FORMAT, REPO_FORMAT,
    },
    store::ObjectStore,
    vfs::StorageBackend,
    vpath::VPath,
};

/// The upgrade journal (present only while an upgrade is unfinished).
pub const JOURNAL_PATH: &str = ".veil/upgrade.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Journal {
    from: u32,
    to: u32,
    started: i64,
    /// Steps finished so far, in order.
    done: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct UpgradeOptions {
    /// Report what would happen; take no lock, write nothing.
    pub dry_run: bool,
    /// Target format (default: the newest this build writes).
    pub to: u32,
    /// Upgrade even if `fsck` reports corruption.
    pub force: bool,
}

impl Default for UpgradeOptions {
    fn default() -> Self {
        UpgradeOptions {
            dry_run: false,
            to: REPO_FORMAT,
            force: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct UpgradeReport {
    pub from: u32,
    pub to: u32,
    pub dry_run: bool,
    /// Nothing to do: already at the target format.
    pub up_to_date: bool,
    /// An interrupted upgrade was found and continued.
    pub resumed: bool,
    /// Steps run (or, in a dry run, that would run), in order.
    pub steps: Vec<String>,
    /// Plaintext tree objects per encoding (sealed trees are not counted).
    pub trees_json: usize,
    pub trees_binary: usize,
    pub objects: usize,
    /// Corruption `fsck` found (the upgrade refuses to run unless forced).
    pub corrupt: Vec<String>,
    /// What only the removed encryption of non-secret content wrote ([`removed_content`]): the upgrade refuses to run while any is left.
    pub removed: Vec<String>,
    /// What the upgrade means for this repository and its users.
    pub notes: Vec<String>,
    /// What the steps did (e.g. which key rings were re-keyed).
    step_notes: Vec<String>,
}

fn journal_path() -> VPath {
    VPath::new(JOURNAL_PATH).expect("static path")
}

fn read_journal(backend: &dyn StorageBackend) -> Result<Option<Journal>> {
    match backend.read_opt(&journal_path())? {
        None => Ok(None),
        Some(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| VeilError::Corrupt(JOURNAL_PATH.into(), format!("cannot be parsed: {e}"))),
    }
}

fn write_journal(backend: &dyn StorageBackend, j: &Journal) -> Result<()> {
    backend.write(&journal_path(), &serde_json::to_vec_pretty(j)?)
}

fn hpke_ring_keys(backend: &Arc<dyn StorageBackend>, identity: &Identity, repo_id: &str) -> Result<Vec<String>> {
    let keys = Keychain::new(backend.clone(), Some(identity.clone()), repo_id.to_string());
    keys.set_format(HPKE_REPO_FORMAT);
    let mut notes = Vec::new();
    for ring in keys.rings()? {
        let scope = ring.scope.clone();
        let outcome = match keys.migrate_to_hpke(&scope) {
            Ok(o) => o,
            Err(e @ (VeilError::Io { .. } | VeilError::Locked(_))) => return Err(e),
            Err(e) => {
                notes.push(format!(
                    "scope '{scope}': its key could not be moved to HPKE ({e}); fix that and run `vl upgrade` again"
                ));
                continue;
            }
        };
        match outcome {
            HpkeMigration::AlreadyHpke => {}
            HpkeMigration::Rotated(g) => {
                notes.push(format!(
                    "scope '{scope}': new key generation {g}, wrapped to every member with HPKE; \
                     earlier generations stay reachable (and stay under the legacy key wrapping already published)"
                ));
                for (id, name) in keys.unreachable_members(&scope) {
                    notes.push(format!(
                        "scope '{scope}': member {name} ({id}) has an invalid (low-order) key and received no key; \
                         revoke it with `vl scope revoke {scope} {id}`"
                    ));
                }
            }
            HpkeMigration::NotAdmin => notes.push(format!(
                "scope '{scope}': its key is still wrapped with the legacy construction; \
                 an admin should run `vl upgrade` (or `vl scope rotate {scope}`) in an upgraded clone"
            )),
            HpkeMigration::Unverifiable(e) => {
                notes.push(format!("scope '{scope}': key ring does not verify ({e}); left unchanged"))
            }
        }
    }
    Ok(notes)
}

fn notes_for(from: u32, to: u32) -> Vec<String> {
    let mut notes = Vec::new();
    if from < ONLY_SECRETS_REPO_FORMAT && to >= ONLY_SECRETS_REPO_FORMAT {
        notes.push(
            "only secret files are encrypted from now on (`docs/VISIBILITY.md`): descriptions, tags, embargoes \
             and folders are plain text behind the server's permissions; nothing recorded before the upgrade \
             changes"
                .into(),
        );
        notes.push(format!(
            "vl releases older than {} refuse this repository, and this vl refuses clones still at format 6 or 7 \
             until they are upgraded (`vl upgrade` there)",
            min_vl_for_format(to)
        ));
    }
    if from < crate::object::ATTRIBUTION_REPO_FORMAT && to >= crate::object::ATTRIBUTION_REPO_FORMAT {
        notes.push(
            "snapshots may now carry agent attribution and recorded attempts (format 10); vl builds that read \
             only format 8 or 9 refuse this repository"
                .into(),
        );
    }
    notes
}

fn removed_refusal(removed: &[String]) -> VeilError {
    let n = removed.len();
    let mut list: Vec<String> = removed.iter().take(MAX_REMOVED_LISTED).cloned().collect();
    if n > MAX_REMOVED_LISTED {
        list.push(format!("… and {} more", n - MAX_REMOVED_LISTED));
    }
    VeilError::repo(format!(
        "upgrade refused: this repository holds {n} thing(s) encrypted by features vl no longer has \
         (only secret files are encrypted from format {ONLY_SECRETS_REPO_FORMAT} on), and converting them would \
         rewrite its whole history. Nothing was changed. Found: {}. Keep using the vl that wrote it \
         (format 7 or earlier), or start a new repository from a checkout of the files",
        list.join("; ")
    ))
}

const MAX_REMOVED_LISTED: usize = 50;

/// What the repository on `backend` holds that only the removed encryption of non-secret content wrote (formats 7 and earlier), one line each: snapshots with an encrypted description or on a cloaked line of work, annotated tags whose message is encrypted, trees with encrypted directories, embargoed entries or fallback versions, encrypted files that are not secret files (`policy::names_secret`), cloaked tags and workspaces in any retained operation's view, and embargo records that hold an embargo key. Nothing is decrypted: labels and structure name it.
pub fn removed_content(backend: &Arc<dyn StorageBackend>) -> Result<Vec<String>> {
    let keys = Arc::new(Keychain::new(backend.clone(), None, String::new()));
    let store = ObjectStore::new(backend.clone(), VPath::new(".veil/objects")?, keys);
    store.set_freshening(false);
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut snapshots: HashMap<ObjectId, (Vec<ObjectId>, ObjectId)> = HashMap::new();
    for id in store.list_objects()? {
        let Ok(raw) = store.read_raw(&id) else { continue };
        if Object::is_snapshot_raw(&raw) {
            let payload = &raw[b"veil:snap\n".len()..];
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else { continue };
            if v.get("cloak").is_some_and(|c| !c.is_null()) {
                found.insert(format!("snapshot {}: on a cloaked line of work", id.short()));
            }
            if v.get("description").and_then(|d| d.get("sealed")).is_some() {
                found.insert(format!("snapshot {}: an encrypted description", id.short()));
            }
            if let Some(t) = v.get("tree").and_then(|t| serde_json::from_value(t.clone()).ok()) {
                let parents = v.get("parents").and_then(|p| serde_json::from_value(p.clone()).ok()).unwrap_or_default();
                snapshots.insert(id, (parents, t));
            }
        } else if raw.starts_with(crate::object::ATAG_TAG) {
            if let Err(e) = Object::decode(&raw) {
                found.insert(format!("annotated tag {}: its message cannot be read here ({e})", id.short()));
            }
        }
    }
    let mut sealed_of: HashMap<ObjectId, Vec<SealedEntry>> = HashMap::new();
    let mut secret_ids: HashSet<ObjectId> = HashSet::new();
    let mut secret_paths: HashMap<ObjectId, HashMap<String, String>> = HashMap::new();
    for id in parents_first(&snapshots) {
        let (parents, tree) = &snapshots[&id];
        let entries = sealed_entries(&store, *tree, &mut sealed_of, &mut found)?;
        let here: HashSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        let before: Vec<&HashMap<String, String>> = parents.iter().filter_map(|p| secret_paths.get(p)).collect();
        let mut mine: HashMap<String, String> = HashMap::new();
        for e in &entries {
            let secret = crate::policy::sealed_secret::<std::convert::Infallible>(
                &e.path,
                &e.scope,
                secret_ids.contains(&e.id),
                |path| Ok(before.iter().any(|b| b.contains_key(path))),
                |scope| Ok(before.iter().any(|b| b.iter().any(|(p, s)| s == scope && !here.contains(p.as_str())))),
            )
            .unwrap_or_else(|never| match never {});
            if secret {
                secret_ids.insert(e.id);
                mine.insert(e.path.clone(), e.scope.clone());
            } else {
                found.insert(format!(
                    "{}{}: encrypted (cloaked:{}), and not a secret file",
                    e.path,
                    if e.conflict_side { " (a conflict side)" } else { "" },
                    e.scope
                ));
            }
        }
        secret_paths.insert(id, mine);
    }
    let ops = VPath::new(".veil/ops")?;
    if backend.exists(&ops)? {
        for f in backend.list_dir(&ops)? {
            let Ok(raw) = backend.read(&ops.join(&f.name)) else { continue };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else { continue };
            for (what, key) in [("tag", "tags"), ("workspace", "workspaces")] {
                let Some(m) = v.get("view").and_then(|v| v.get(key)).and_then(|m| m.as_object()) else { continue };
                for (name, item) in m {
                    if item.get("cloak").is_some_and(|c| !c.is_null()) {
                        found.insert(format!("{what} '{name}': cloaked"));
                    }
                }
            }
        }
    }
    let embargoes = VPath::new(".veil/meta/embargoes")?;
    if backend.exists(&embargoes)? {
        for f in backend.list_dir(&embargoes)? {
            let Some(id) = f.name.strip_suffix(".json") else { continue };
            let Ok(raw) = backend.read(&embargoes.join(&f.name)) else { continue };
            if crate::keychain::check_embargo_format(&raw).is_err() {
                found.insert(format!("embargo {id}: its record holds an embargo key"));
            }
        }
    }
    Ok(found.into_iter().collect())
}

/// Check before taking any lock (which can itself recover a stale writer),
/// and again under the lock in case another upgrade ran while we waited.
fn read_plan(backend: &dyn StorageBackend, target: u32, ring_step: &str) -> Result<(RepoConfig, Option<Journal>)> {
    let config = read_config(backend)?;
    check_format_upgradable(config.format)?;
    config.check_known()?;
    config.check_partial()?;
    let journal = read_journal(backend)?;
    let to = journal.as_ref().map_or(target, |j| j.to);
    if to < config.format {
        return Err(VeilError::repo(format!(
            "this repository is at format {}; downgrading to format {} is not supported",
            config.format, to
        )));
    }
    // Upgrades also understand legacy formats 6 and 7. Keep their
    // interrupted transitions resumable even though Repo::open needs 8.
    check_format_upgradable(to)?;
    if !config.is_partial() {
        check_unmarked_format(to)?;
    }
    if let Some(j) = &journal {
        check_format_upgradable(j.from)?;
        // A crash between writing repo.json and journaling set-format leaves
        // only verify recorded. Older resumes could also append the ring step
        // directly to verify in that case.
        let steps: Vec<_> = j.done.iter().map(String::as_str).collect();
        let consistent = if config.format == j.from {
            matches!(steps.as_slice(), [] | ["verify"])
        } else if config.format == j.to {
            match steps.as_slice() {
                ["verify"] | ["verify", "set-format"] => true,
                ["verify", step] | ["verify", "set-format", step] => *step == ring_step,
                _ => false,
            }
        } else {
            false
        };
        if j.from >= j.to || !consistent {
            return Err(VeilError::Corrupt(JOURNAL_PATH.into(), format!(
                "inconsistent upgrade from {} to {} for repository format {}", j.from, j.to, config.format
            )));
        }
    }
    Ok((config, journal))
}

/// Upgrade the repository on `backend` (a project or a bare remote) to `opts.to`. `identity` lets the verification open sealed objects.
pub fn upgrade(
    backend: Arc<dyn StorageBackend>,
    identity: Option<Identity>,
    opts: &UpgradeOptions,
) -> Result<UpgradeReport> {
    check_format_upgradable(opts.to)?;
    let ring_step = format!("{HPKE_REPO_FORMAT}:hpke-ring-keys");
    let (mut config, mut journal) = read_plan(&*backend, opts.to, &ring_step)?;
    if !opts.dry_run && config.format < ONLY_SECRETS_REPO_FORMAT {
        let removed = removed_content(&backend)?;
        if !removed.is_empty() {
            return Err(removed_refusal(&removed));
        }
    }
    let _lease = match opts.dry_run {
        true => None,
        false => Some(crate::maintenance::GcLease::acquire(&backend, true)?.ok_or_else(|| {
            VeilError::Locked("`vl gc` is running on this repository; run the upgrade again once it is done".into())
        })?),
    };
    let _lock = if opts.dry_run {
        None
    } else {
        Some(RepoLock::acquire(backend.clone())?)
    };
    if !opts.dry_run {
        (config, journal) = read_plan(&*backend, opts.to, &ring_step)?;
    }
    let mut report = UpgradeReport {
        from: journal.as_ref().map_or(config.format, |j| j.from),
        to: journal.as_ref().map_or(opts.to, |j| j.to),
        dry_run: opts.dry_run,
        resumed: journal.is_some(),
        ..Default::default()
    };
    let current = config.format == report.to && journal.is_none();
    let pending = if current || identity.is_some() {
        let keys = Keychain::new(backend.clone(), identity.clone(), config.repo_id.clone());
        keys.set_format(config.format);
        keys.hpke_migration_pending()?
    } else {
        Vec::new()
    };
    let admin = identity.as_ref().filter(|_| pending.iter().any(|(_, mine)| *mine));
    if current {
        let Some(admin) = admin else {
            report.up_to_date = true;
            report.notes = pending
                .iter()
                .map(|(scope, _)| {
                    format!(
                        "scope '{scope}': its key is still wrapped with the legacy construction; \
                         an admin of the scope should run `vl upgrade` (or `vl scope rotate {scope}`)"
                    )
                })
                .collect();
            return Ok(report);
        };
        report.steps.push(ring_step);
        if !opts.dry_run {
            report.notes = hpke_ring_keys(&backend, admin, &config.repo_id)?;
        }
        census(&backend, &mut report)?;
        return Ok(report);
    }

    let mut j = journal.unwrap_or(Journal {
        from: report.from,
        to: report.to,
        started: now_millis(),
        done: Vec::new(),
    });
    if j.done.is_empty() {
        census(&backend, &mut report)?;
        if report.from < ONLY_SECRETS_REPO_FORMAT {
            report.removed = removed_content(&backend)?;
        }
        if !report.removed.is_empty() && !opts.dry_run {
            return Err(removed_refusal(&report.removed));
        }
        let fsck = fsck(backend.clone(), identity.clone())?;
        report.corrupt = fsck
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Corrupt)
            .map(|f| f.message.clone())
            .collect();
        if !report.corrupt.is_empty() && !opts.force && !opts.dry_run {
            return Err(VeilError::repo(format!(
                "upgrade refused: `vl fsck` reports {} problem(s), first: {}. Nothing was changed; \
                 repair the repository (or pass --force)",
                report.corrupt.len(),
                report.corrupt[0]
            )));
        }
        report.steps.push("verify".into());
        // Record verification before the first mutation. A refusal must not
        // create a journal that pins a future run to this target.
        if !opts.dry_run {
            j.done.push("verify".into());
            write_journal(&*backend, &j)?;
        }
    }
    if config.format != report.to {
        report.steps.push("set-format".into());
        if !opts.dry_run {
            config.format = report.to;
            config.min_vl = Some(min_vl_for_format(report.to).to_string());
            write_config(&*backend, &config)?;
            j.done.push("set-format".into());
            write_journal(&*backend, &j)?;
        }
    }
    if let Some(admin) = admin.filter(|_| !j.done.contains(&ring_step)) {
        report.steps.push(ring_step.clone());
        if !opts.dry_run {
            report.step_notes = hpke_ring_keys(&backend, admin, &config.repo_id)?;
            j.done.push(ring_step);
            write_journal(&*backend, &j)?;
        }
    }
    if report.trees_json + report.trees_binary == 0 && report.objects == 0 {
        census(&backend, &mut report)?;
    }
    report.notes = notes_for(report.from, report.to);
    if opts.dry_run && !report.removed.is_empty() {
        report.notes.insert(
            0,
            format!(
                "the upgrade would be refused: {} thing(s) here are encrypted by features vl no longer has (only secret \
                 files are encrypted from format {ONLY_SECRETS_REPO_FORMAT} on): {}",
                report.removed.len(),
                report.removed.iter().take(MAX_REMOVED_LISTED).cloned().collect::<Vec<_>>().join("; ")
            ),
        );
    }
    report.notes.append(&mut report.step_notes);
    if !opts.dry_run {
        backend.remove_file(&journal_path())?;
    }
    Ok(report)
}

#[derive(Clone)]
struct SealedEntry {
    path: String,
    scope: String,
    id: ObjectId,
    conflict_side: bool,
}

fn sealed_entries(
    store: &ObjectStore,
    tree: ObjectId,
    memo: &mut HashMap<ObjectId, Vec<SealedEntry>>,
    found: &mut BTreeSet<String>,
) -> Result<Vec<SealedEntry>> {
    let mut stack: Vec<(ObjectId, String, bool)> = vec![(tree, String::new(), false)];
    let mut dirs: HashMap<ObjectId, Vec<(String, ObjectId)>> = HashMap::new();
    let mut owns: HashMap<ObjectId, Vec<SealedEntry>> = HashMap::new();
    while let Some((id, dir, done)) = stack.pop() {
        if memo.contains_key(&id) || (!done && owns.contains_key(&id)) {
            continue;
        }
        let shown = if dir.is_empty() { "/".to_string() } else { format!("{dir}/") };
        if done {
            let mut out = Vec::new();
            for (name, sub) in dirs.remove(&id).unwrap_or_default() {
                for e in memo.get(&sub).into_iter().flatten() {
                    out.push(SealedEntry { path: format!("{name}/{}", e.path), ..e.clone() });
                }
            }
            out.extend(owns.remove(&id).unwrap_or_default());
            memo.insert(id, out);
            continue;
        }
        let Ok(raw) = store.read_raw(&id) else {
            memo.insert(id, Vec::new());
            continue;
        };
        let tree = match Object::decode(&raw) {
            Ok(Object::Tree(t)) => t,
            Ok(Object::Sealed(_)) => {
                found.insert(format!("{shown}: an encrypted directory"));
                memo.insert(id, Vec::new());
                continue;
            }
            Ok(_) => {
                memo.insert(id, Vec::new());
                continue;
            }
            Err(e) => {
                found.insert(format!("{shown}: {e}"));
                memo.insert(id, Vec::new());
                continue;
            }
        };
        let mut own = Vec::new();
        let mut subdirs = Vec::new();
        for e in &tree.entries {
            let path = if dir.is_empty() { e.name.clone() } else { format!("{dir}/{}", e.name) };
            match e.kind {
                EntryKind::Dir => subdirs.push((e.name.clone(), e.id, path)),
                EntryKind::File | EntryKind::Symlink => {
                    if let Visibility::Cloaked { scope } = &e.visibility {
                        own.push(SealedEntry { path: e.name.clone(), scope: scope.clone(), id: e.id, conflict_side: false });
                    }
                }
                EntryKind::Conflict => match store.get_raw(&e.id).and_then(|r| Object::decode(&r)) {
                    Ok(Object::Conflict(c)) => {
                        for t in c.interleaved().flatten() {
                            if let Visibility::Cloaked { scope } = &t.visibility {
                                own.push(SealedEntry { path: e.name.clone(), scope: scope.clone(), id: t.id, conflict_side: true });
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        found.insert(format!("{path}: {err}"));
                    }
                },
            }
        }
        stack.push((id, dir.clone(), true));
        let mut names = Vec::new();
        for (name, sub, path) in subdirs {
            names.push((name, sub));
            if !memo.contains_key(&sub) {
                stack.push((sub, path, false));
            }
        }
        dirs.insert(id, names);
        owns.insert(id, own);
    }
    Ok(memo.get(&tree).cloned().unwrap_or_default())
}

fn parents_first(snapshots: &HashMap<ObjectId, (Vec<ObjectId>, ObjectId)>) -> Vec<ObjectId> {
    let mut out = Vec::new();
    let mut done: HashSet<ObjectId> = HashSet::new();
    let mut ids: Vec<ObjectId> = snapshots.keys().copied().collect();
    ids.sort();
    for start in ids {
        let mut stack = vec![(start, false)];
        while let Some((id, expanded)) = stack.pop() {
            if done.contains(&id) {
                continue;
            }
            if expanded {
                done.insert(id);
                out.push(id);
                continue;
            }
            stack.push((id, true));
            for p in snapshots.get(&id).map(|(p, _)| p.as_slice()).unwrap_or(&[]) {
                if snapshots.contains_key(p) && !done.contains(p) {
                    stack.push((*p, false));
                }
            }
        }
    }
    out
}

fn census(backend: &Arc<dyn StorageBackend>, report: &mut UpgradeReport) -> Result<()> {
    let keys = Arc::new(crate::keychain::Keychain::new(backend.clone(), None, String::new()));
    let store = ObjectStore::new(backend.clone(), VPath::new(".veil/objects")?, keys);
    report.objects = 0;
    report.trees_json = 0;
    report.trees_binary = 0;
    for id in store.list_objects()? {
        report.objects += 1;
        let Ok(raw) = store.read_raw(&id) else { continue };
        match Object::tree_encoding(&raw) {
            Some(TreeEncoding::Json) => report.trees_json += 1,
            Some(TreeEncoding::Binary) => report.trees_binary += 1,
            None => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{repo::{config_path, PartialConfig, Repo, PARTIAL_FORMAT}, vfs::MemoryBackend};

    #[test]
    fn an_unsupported_or_inconsistent_journal_is_never_applied_or_erased() {
        let fs = Arc::new(MemoryBackend::new());
        Repo::init_bare(fs.clone()).unwrap();
        let original = fs.read(&config_path()).unwrap();
        let mut lock = RepoLock::acquire(fs.clone()).unwrap();
        lock.abandon();
        drop(lock);
        let path = VPath::new(crate::lock::LOCK_PATH).unwrap();
        let pending_recovery = fs.read(&path).unwrap();
        for (from, to, done) in [
            (REPO_FORMAT, REPO_FORMAT + 1, vec![]),
            (5, REPO_FORMAT, vec!["verify".into()]),
            (8, REPO_FORMAT, vec!["set-format".into()]),
            (8, REPO_FORMAT, vec!["verify".into(), "unknown".into()]),
        ] {
            let j = Journal { from, to, started: 1, done };
            write_journal(&*fs, &j).unwrap();
            for dry_run in [true, false] {
                let opts = UpgradeOptions { dry_run, ..Default::default() };
                assert!(upgrade(fs.clone(), None, &opts).is_err());
                assert_eq!(fs.read(&config_path()).unwrap(), original);
                assert_eq!(read_journal(&*fs).unwrap().as_ref(), Some(&j));
                assert_eq!(fs.read(&path).unwrap(), pending_recovery);
            }
        }
        // The configuration was committed just before the process crashed.
        let j = Journal { from: 8, to: REPO_FORMAT, started: 1, done: vec!["verify".into()] };
        write_journal(&*fs, &j).unwrap();
        let report = upgrade(fs.clone(), None, &UpgradeOptions::default()).unwrap();
        assert!(report.resumed && report.steps.is_empty());
        assert_eq!(fs.read(&config_path()).unwrap(), original);
        assert!(!fs.exists(&journal_path()).unwrap());
    }

    #[test]
    fn a_refused_verification_does_not_pin_the_next_upgrade_target() {
        let fs = Arc::new(MemoryBackend::new());
        Repo::init_bare(fs.clone()).unwrap();
        let mut cfg = read_config(&*fs).unwrap();
        cfg.format = 7;
        write_config(&*fs, &cfg).unwrap();
        let missing = VPath::new(&format!(".veil/op_heads/{}", "aa".repeat(32))).unwrap();
        fs.write(&missing, b"").unwrap();
        let opts = UpgradeOptions { to: 8, ..Default::default() };
        let err = upgrade(fs.clone(), None, &opts).unwrap_err();
        assert!(err.to_string().contains("missing operation"), "{err}");
        assert!(!fs.exists(&journal_path()).unwrap());
        assert_eq!(read_config(&*fs).unwrap().format, 7);
        fs.remove_file(&missing).unwrap();
        let dry = UpgradeOptions { dry_run: true, ..opts };
        let report = upgrade(fs.clone(), None, &dry).unwrap();
        assert!(report.notes.iter().any(|n| n.contains(min_vl_for_format(8))));
        let report = upgrade(fs, None, &UpgradeOptions::default()).unwrap();
        assert_eq!(report.to, REPO_FORMAT);
        assert!(!report.resumed);
    }

    #[test]
    fn format_nine_requires_a_thin_clone_before_any_write() {
        let fs = Arc::new(MemoryBackend::new());
        assert!(Repo::init_bare_at(fs.clone(), PARTIAL_FORMAT).is_err());
        assert!(Repo::init_for_clone_at(fs.clone(), None, "alice", PARTIAL_FORMAT).is_err());
        assert!(fs.files().is_empty());
        let mut repo = Repo::init_for_clone_at(fs.clone(), None, "alice", 8).unwrap();
        let opts = UpgradeOptions { to: PARTIAL_FORMAT, ..Default::default() };
        assert!(upgrade(fs.clone(), None, &opts).is_err());
        assert!(!fs.exists(&journal_path()).unwrap());
        assert_eq!(read_config(&*fs).unwrap().format, 8);
        let mut cfg = repo.config().clone();
        cfg.format = PARTIAL_FORMAT;
        cfg.partial = Some(PartialConfig { remote: "origin".into(), cache_limit: 1024 });
        repo.save_config(cfg).unwrap();
        assert!(Repo::open(fs.clone(), None, "alice").unwrap().is_partial());
        upgrade(fs.clone(), None, &UpgradeOptions::default()).unwrap();
        let repo = Repo::open(fs, None, "alice").unwrap();
        assert!(repo.is_partial());
        assert_eq!(repo.format(), REPO_FORMAT);
    }
}
