//! Choosing part of a change: the files, hunks and executable-bit changes `vl split` and `vl squash` move.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::{
    builder::{verify_sealing, Sealing},
    error::{Result, VeilError},
    hunks::{apply, diff_text, BlockId, TextDiff},
    id::ObjectId,
    object::{EntryKind, Tree, TreeEntry, Visibility},
    policy::POLICY_FILE,
    secrets::looks_binary,
    store::ObjectStore,
    tree::{TreeChange, MAX_TREE_DEPTH},
    vpath::VPath,
};

/// Why a unit can only be taken whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whole {
    /// A file is replaced by a directory or symbolic link, or the reverse.
    TypeChange,
    /// A symbolic link.
    Symlink,
    /// Binary content (a NUL byte) on either side.
    Binary,
    /// Not UTF-8 text.
    NotText,
    /// A version this reader cannot read: sealed for this scope.
    Unreadable(String),
    /// A version whose content is not in this repository (withheld by a public remote, or removed).
    Missing,
    /// A file in between would be sealed for this scope, and this reader holds no current key for it (a revoked member reading an older key generation).
    NoSealingKey(String),
    /// An unresolved conflict on either side.
    Conflict,
    /// The versions have different audiences (exposed, cloaked or re-keyed by this change).
    Audience,
    /// A label that does not match its object.
    Unverified,
    /// The policy file.
    Policy,
    /// Only the executable bit changes.
    ModeOnly,
    /// An empty file added or deleted.
    Empty,
}

impl Whole {
    /// The machine-readable reason (`--json`).
    pub fn word(&self) -> &'static str {
        match self {
            Whole::TypeChange => "type_change",
            Whole::Symlink => "symlink",
            Whole::Binary => "binary",
            Whole::NotText => "not_text",
            Whole::Unreadable(_) => "unreadable",
            Whole::Missing => "missing",
            Whole::NoSealingKey(_) => "no_sealing_key",
            Whole::Conflict => "conflict",
            Whole::Audience => "audience",
            Whole::Unverified => "unverified",
            Whole::Policy => "policy",
            Whole::ModeOnly => "mode_only",
            Whole::Empty => "empty",
        }
    }

    /// Why, for people.
    pub fn why(&self) -> String {
        match self {
            Whole::TypeChange => "a file, directory, or symbolic link changes kind".into(),
            Whole::Symlink => "symbolic link".into(),
            Whole::Binary => "binary".into(),
            Whole::NotText => "not UTF-8 text".into(),
            Whole::Unreadable(s) => format!("sealed for '{s}', which you cannot read"),
            Whole::Missing => "its content is not in this repository".into(),
            Whole::NoSealingKey(s) => format!("you hold no current key of '{s}' to seal a part of it"),
            Whole::Conflict => "conflicted (a conflict moves whole; resolve it to split it)".into(),
            Whole::Audience => "its audience changes in this change".into(),
            Whole::Unverified => "its visibility label does not match its content".into(),
            Whole::Policy => "the visibility policy".into(),
            Whole::ModeOnly => "executable bit only".into(),
            Whole::Empty => "empty file".into(),
        }
    }
}

/// How a unit can be chosen.
#[derive(Clone, Debug)]
pub enum Content {
    /// Not looked at yet ([`classify`]): it can be taken whole.
    Pending,
    Whole(Whole),
    Text(TextUnit),
}

/// A text file whose hunks can be chosen.
#[derive(Clone, Debug)]
pub struct TextUnit {
    pub old: String,
    pub new: String,
    pub diff: TextDiff,
    /// The executable bit changes too (`(old, new)`): a choice of its own.
    pub mode: Option<(bool, bool)>,
}

/// One changed file (or file/directory swap) of a change.
#[derive(Clone, Debug)]
pub struct Unit {
    /// The file, or for a swap the name both kinds share.
    pub path: VPath,
    /// The file-level changes it covers (one, except for a swap), in [`diff_trees`](crate::tree::diff_trees) order.
    pub changes: Vec<TreeChange>,
    pub content: Content,
}

impl Unit {
    /// `A`, `D` or `M`, as `vl status` shows the unit's own path (a swap is `M`).
    pub fn status(&self) -> char {
        match self.changes.as_slice() {
            [c] => c.status(),
            _ => 'M',
        }
    }

    /// The text unit, if its hunks can be chosen.
    pub fn text(&self) -> Option<&TextUnit> {
        match &self.content {
            Content::Text(t) => Some(t),
            Content::Whole(_) | Content::Pending => None,
        }
    }

    /// Every choice the unit offers, taken.
    pub fn everything(&self) -> Pick {
        match &self.content {
            Content::Whole(_) | Content::Pending => Pick { whole: true, ..Pick::default() },
            Content::Text(t) => Pick { whole: false, mode: t.mode.is_some(), blocks: t.diff.all_blocks() },
        }
    }

    /// Does `pick` take everything this unit changes?
    pub fn is_all(&self, pick: &Pick) -> bool {
        pick.whole || (!self.is_none(pick) && *pick == self.everything())
    }

    /// Does `pick` take nothing?
    pub fn is_none(&self, pick: &Pick) -> bool {
        !pick.whole && !pick.mode && pick.blocks.is_empty()
    }
}

/// What is chosen of one unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pick {
    /// The whole unit (any kind).
    pub whole: bool,
    /// The executable-bit change of a text unit.
    pub mode: bool,
    /// Blocks of a text unit.
    pub blocks: BTreeSet<BlockId>,
}

/// What is chosen, by unit path. Units not named are left.
pub type Selection = BTreeMap<VPath, Pick>;

/// The file-level changes from `from` to `to`, as units, without reading any content (every unit [`Content::Pending`], or whole for a file/directory swap; see [`classify`]). Also the folders whose tree the server refuses (BUG-1508): never units, each kept where it is, a whole by id (a split's first change has the base's, its second the change's; a squash's rest is a merge in which only one side changed it), unless a choice names a path in it ([`check_hidden`], BUG-1529).
pub fn units(store: &ObjectStore, from: &ObjectId, to: &ObjectId) -> Result<(Vec<Unit>, Vec<VPath>)> {
    let (changes, hidden) = crate::tree::diff_trees_hiding(store, Some(from), Some(to))?;
    let hidden: Vec<VPath> = hidden.into_iter().map(|h| h.path).collect();
    let file_paths: BTreeSet<VPath> = changes.iter().map(|c| c.path.clone()).collect();
    let swap_of = |p: &VPath| {
        std::iter::successors(p.parent(), VPath::parent)
            .filter(|a| !a.is_root() && file_paths.contains(a))
            .last()
    };
    let mut out: Vec<Unit> = Vec::new();
    let mut index: HashMap<VPath, usize> = HashMap::new();
    for c in changes {
        let key = swap_of(&c.path).unwrap_or_else(|| c.path.clone());
        match index.get(&key) {
            Some(&i) => {
                out[i].changes.push(c);
                out[i].content = Content::Whole(Whole::TypeChange);
            }
            None => {
                index.insert(key.clone(), out.len());
                out.push(Unit { path: key, changes: vec![c], content: Content::Pending });
            }
        }
    }
    Ok((out, hidden))
}

/// A choice that names a path in (or above) a folder the server refuses needs that folder's content: refused, naming it (BUG-1529). Any other choice leaves the folder where it is.
pub fn check_hidden(hidden: &[VPath], specs: &[Spec]) -> Result<()> {
    for s in specs {
        if let Some(h) = hidden.iter().find(|h| s.path.starts_with(h) || h.starts_with(&s.path)) {
            return Err(crate::tree::no_access(h, &format!("{} is asked for", display(&s.path))));
        }
    }
    Ok(())
}

/// Decide how `unit` can be chosen, reading its versions if needed (see the module documentation). `conflicted` lists the paths the change records as conflicted (marker conflicts of older formats).
pub fn classify(store: &ObjectStore, unit: &mut Unit, conflicted: &[String]) -> Result<()> {
    if matches!(unit.content, Content::Whole(Whole::TypeChange)) {
        return Ok(());
    }
    unit.content = classify_change(store, &unit.changes[0], conflicted)?;
    Ok(())
}

fn classify_change(store: &ObjectStore, c: &TreeChange, conflicted: &[String]) -> Result<Content> {
    let whole = |w| Ok(Content::Whole(w));
    if c.path.as_str() == POLICY_FILE {
        return whole(Whole::Policy);
    }
    let sides = [c.old.as_ref(), c.new.as_ref()];
    if sides.iter().flatten().any(|e| e.kind == EntryKind::Conflict) || conflicted.iter().any(|p| p == c.path.as_str()) {
        return whole(Whole::Conflict);
    }
    if let (Some(o), Some(n)) = (&c.old, &c.new) {
        if o.kind != n.kind {
            return whole(Whole::TypeChange);
        }
    }
    if sides.iter().flatten().any(|e| e.kind == EntryKind::Symlink) {
        return whole(Whole::Symlink);
    }
    for e in sides.iter().flatten() {
        if !matches!(verify_sealing(store, e)?, Sealing::Verified) {
            return whole(Whole::Unverified);
        }
    }
    if let (Some(o), Some(n)) = (&c.old, &c.new) {
        if !(o.visibility.is_public() || o.visibility == n.visibility) {
            return whole(Whole::Audience);
        }
    }
    let read = |e: Option<&TreeEntry>| -> Result<Result<Vec<u8>, Whole>> {
        let Some(e) = e else { return Ok(Ok(Vec::new())) };
        match store.read_blob(&e.id) {
            Ok(d) => Ok(Ok(d)),
            Err(err) if err.is_not_found() || matches!(err, VeilError::Missing(_)) => Ok(Err(Whole::Missing)),
            Err(err) if err.is_unreadable() => match e.visibility.key_scope() {
                Some(scope) => Ok(Err(Whole::Unreadable(scope))),
                None => Ok(Err(Whole::Missing)),
            },
            Err(err) => Err(err),
        }
    };
    let (old, new) = match (read(c.old.as_ref())?, read(c.new.as_ref())?) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(w), _) | (_, Err(w)) => return whole(w),
    };
    if looks_binary(&old) || looks_binary(&new) {
        return whole(Whole::Binary);
    }
    let (Ok(old), Ok(new)) = (String::from_utf8(old), String::from_utf8(new)) else {
        return whole(Whole::NotText);
    };
    if let Some(Visibility::Cloaked { scope }) = c.new.as_ref().or(c.old.as_ref()).map(|e| &e.visibility) {
        if store.keys.sealing_key(scope).is_err() {
            return whole(Whole::NoSealingKey(scope.clone()));
        }
    }
    let mode = match (&c.old, &c.new) {
        (Some(o), Some(n)) if o.executable != n.executable => Some((o.executable, n.executable)),
        _ => None,
    };
    let diff = diff_text(&old, &new);
    if diff.is_empty() {
        return whole(match (&c.old, &c.new) {
            (Some(o), Some(n)) if o.visibility != n.visibility => Whole::Audience,
            _ if mode.is_some() => Whole::ModeOnly,
            _ => Whole::Empty,
        });
    }
    Ok(Content::Text(TextUnit { old, new, diff, mode }))
}

/// The two halves of a change from `base`: the base with what `sel` chooses, and the base with the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Halves {
    pub chosen: ObjectId,
    pub rest: ObjectId,
    /// Something is chosen.
    pub any: bool,
    /// Everything is chosen (`rest` is the base).
    pub all: bool,
}

/// Build the [`Halves`] of the change from `base` to `tree` that `units` lists. `sel` should come from [`select`] (or a picker) over `units`. When everything (or nothing) is chosen, the halves are `tree` and `base` themselves.
pub fn halves(store: &ObjectStore, base: &ObjectId, tree: &ObjectId, units: &[Unit], sel: &Selection) -> Result<Halves> {
    halves_hiding(store, base, tree, units, &[], sel)
}

/// [`halves`] of a change that also changes the folders `hidden`, whose tree the server refuses (BUG-1529): never chosen, each stays with the rest as the change has it, by id; the chosen half has the base's.
pub fn halves_hiding(store: &ObjectStore, base: &ObjectId, tree: &ObjectId, units: &[Unit], hidden: &[VPath], sel: &Selection) -> Result<Halves> {
    let none = Pick::default();
    let picks: Vec<&Pick> = units.iter().map(|u| sel.get(&u.path).unwrap_or(&none)).collect();
    let any = units.iter().zip(&picks).any(|(u, p)| !u.is_none(p));
    let all = hidden.is_empty() && units.iter().zip(&picks).all(|(u, p)| u.is_all(p));
    if all {
        return Ok(Halves { chosen: *tree, rest: *base, any: !units.is_empty(), all: true });
    }
    if !any {
        return Ok(Halves { chosen: *base, rest: *tree, any: false, all: false });
    }
    let (mut chosen, mut rest) = (Vec::new(), Vec::new());
    for h in hidden {
        if h.is_root() {
            return Err(crate::tree::no_access(h, "the change cannot be divided without it"));
        }
    }
    let hidden_conflict = |p: &VPath| hidden.iter().find(|h| p.starts_with(h) || h.starts_with(p));
    for (u, pick) in units.iter().zip(picks) {
        let (to_chosen, to_rest) = if u.is_all(pick) {
            (true, false)
        } else if u.is_none(pick) {
            (false, true)
        } else {
            let t = u.text().expect("a partial pick is of a text unit");
            let c = &u.changes[0];
            if let Some(h) = hidden_conflict(&c.path) {
                return Err(crate::tree::no_access(h, &format!("{} is asked for", c.path)));
            }
            let complement: BTreeSet<BlockId> = t.diff.all_blocks().difference(&pick.blocks).copied().collect();
            chosen.push((c.path.clone(), part(store, c, t, &pick.blocks, pick.mode)?));
            rest.push((c.path.clone(), part(store, c, t, &complement, t.mode.is_some() && !pick.mode)?));
            continue;
        };
        for c in &u.changes {
            if to_chosen {
                if let Some(h) = hidden_conflict(&c.path) {
                    return Err(crate::tree::no_access(h, &format!("{} is asked for", c.path)));
                }
                chosen.push((c.path.clone(), c.new.clone()));
            }
            if to_rest && !hidden.iter().any(|h| c.path.starts_with(h)) {
                rest.push((c.path.clone(), c.new.clone()));
            }
        }
    }
    for h in hidden {
        rest.push((h.clone(), crate::tree::lookup(store, tree, h)?));
    }
    Ok(Halves { chosen: edit_tree(store, base, chosen)?, rest: edit_tree(store, base, rest)?, any, all })
}

fn part(store: &ObjectStore, c: &TreeChange, t: &TextUnit, blocks: &BTreeSet<BlockId>, mode: bool) -> Result<Option<TreeEntry>> {
    let data = apply(&t.old, &t.diff, |id| blocks.contains(&id));
    let n_blocks = t.diff.all_blocks().len();
    let (template, executable) = match (&c.old, &c.new) {
        (None, Some(_)) if blocks.is_empty() => return Ok(None),
        (None, Some(n)) => (n, n.executable),
        (Some(_), None) if blocks.len() == n_blocks => return Ok(None),
        (Some(o), None) => (o, o.executable),
        (Some(o), Some(n)) => (n, if mode { n.executable } else { o.executable }),
        (None, None) => return Ok(None),
    };
    for (e, text) in [(&c.old, &t.old), (&c.new, &t.new)] {
        if let Some(e) = e {
            if data == *text {
                return Ok(Some(TreeEntry { executable, ..e.clone() }));
            }
        }
    }
    let id = store.store_file(data.as_bytes(), &template.visibility)?;
    Ok(Some(TreeEntry {
        name: template.name.clone(),
        kind: EntryKind::File,
        id,
        size: data.len() as u64,
        executable,
        visibility: template.visibility.clone(),
    }))
}

/// `tree` with each path set to its entry (removed for `None`; directories are created as needed, and left empty, removed).
pub fn edit_tree(store: &ObjectStore, tree: &ObjectId, edits: Vec<(VPath, Option<TreeEntry>)>) -> Result<ObjectId> {
    let mut list = Vec::with_capacity(edits.len());
    for (p, e) in edits {
        let comps: Vec<String> = p.components().map(str::to_string).collect();
        if comps.is_empty() || comps.len() > MAX_TREE_DEPTH {
            return Err(VeilError::InvalidPath(p.to_string()));
        }
        list.push((comps, e));
    }
    match edit_dir(store, Some(tree), &list)? {
        Some(id) => Ok(id),
        None => store.empty_tree(),
    }
}

type Edit = (Vec<String>, Option<TreeEntry>);

fn edit_dir(store: &ObjectStore, dir: Option<&ObjectId>, edits: &[Edit]) -> Result<Option<ObjectId>> {
    let mut t: Tree = match dir {
        Some(id) => (*store.tree(id)?).clone(),
        None => Tree::default(),
    };
    let mut by_name: BTreeMap<&str, (Option<&Option<TreeEntry>>, Vec<Edit>)> = BTreeMap::new();
    for (comps, e) in edits {
        let slot = by_name.entry(comps[0].as_str()).or_default();
        if comps.len() == 1 {
            slot.0 = Some(e);
        } else {
            slot.1.push((comps[1..].to_vec(), e.clone()));
        }
    }
    for (name, (direct, nested)) in by_name {
        let current = t.get(name).cloned();
        if nested.is_empty() {
            match direct.cloned().flatten() {
                Some(e) => t.insert(TreeEntry { name: name.to_string(), ..e }),
                None => {
                    t.remove(name);
                }
            }
            continue;
        }
        let sub = current.as_ref().filter(|e| e.kind == EntryKind::Dir).map(|e| e.id);
        let file = direct.cloned().flatten().filter(|e| e.kind != EntryKind::Dir);
        match edit_dir(store, sub.as_ref(), &nested)? {
            Some(id) if file.is_none() => t.insert(TreeEntry::dir(name, id)),
            Some(_) => return Err(VeilError::repo(format!("cannot place both a file and a directory at '{name}'"))),
            None => match file {
                Some(e) => t.insert(TreeEntry { name: name.to_string(), ..e }),
                None => {
                    t.remove(name);
                }
            },
        }
    }
    if t.is_empty() {
        return Ok(None);
    }
    Ok(Some(store.put_tree(&t)?))
}

/// A path the caller names, with the hunks it chooses (`None`: all of it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub path: VPath,
    pub hunks: Option<Vec<HunkRef>>,
}

/// One choice inside a file: hunk `N` (1-based), block `M` of hunk `N` (`N.M`), or the executable-bit change (`mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HunkRef {
    Hunk(usize),
    Block(usize, usize),
    Mode,
}

impl HunkRef {
    /// Parse `3`, `3.1` or `mode`.
    pub fn parse(s: &str) -> Result<HunkRef> {
        let s = s.trim();
        let bad = || VeilError::repo(format!("'{s}' is not a hunk: use N (hunk N, from 1), N.M (block M of hunk N) or `mode`"));
        if s == "mode" {
            return Ok(HunkRef::Mode);
        }
        let num = |x: &str| x.parse::<usize>().ok().filter(|n| *n >= 1).ok_or_else(bad);
        match s.split_once('.') {
            Some((h, b)) => Ok(HunkRef::Block(num(h)?, num(b)?)),
            None => Ok(HunkRef::Hunk(num(s)?)),
        }
    }
}

impl std::fmt::Display for HunkRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HunkRef::Hunk(h) => write!(f, "{h}"),
            HunkRef::Block(h, b) => write!(f, "{h}.{b}"),
            HunkRef::Mode => write!(f, "mode"),
        }
    }
}

/// Turn what the caller named into a [`Selection`] over `units`. A path with no hunks takes every unit at or below it (a directory names all its files); a path with hunks must be one text unit. Anything that names nothing, or a hunk a unit does not have, is an error, so a script never splits differently from what it asked.
pub fn select(units: &[Unit], specs: &[Spec]) -> Result<Selection> {
    let mut sel = Selection::new();
    for s in specs {
        let Some(hunks) = &s.hunks else {
            let mut found = false;
            for u in units.iter().filter(|u| u.path.starts_with(&s.path)) {
                sel.insert(u.path.clone(), Pick { whole: true, ..Pick::default() });
                found = true;
            }
            if !found {
                if let Some(u) = units.iter().find(|u| s.path.starts_with(&u.path)) {
                    return Err(VeilError::repo(format!(
                        "{} is part of a file/directory swap at {}: choose {} as a whole",
                        s.path, u.path, u.path
                    )));
                }
                return Err(VeilError::NotFound(format!("changes at {} in this change", display(&s.path))));
            }
            continue;
        };
        let Some(u) = units.iter().find(|u| u.path == s.path) else {
            return Err(VeilError::NotFound(format!("a changed file {} in this change", display(&s.path))));
        };
        let t = match &u.content {
            Content::Text(t) => t,
            Content::Pending => return Err(VeilError::repo(format!("{}: its hunks were not read", u.path))),
            Content::Whole(w) => {
                return Err(VeilError::repo(format!("{} cannot be split by hunk ({}): name it without hunks to take it whole", u.path, w.why())))
            }
        };
        let pick = sel.entry(u.path.clone()).or_default();
        for h in hunks {
            let missing = || VeilError::repo(format!("{} has no hunk {h} (it has {} hunks)", u.path, t.diff.hunks.len()));
            match *h {
                HunkRef::Mode if t.mode.is_some() => pick.mode = !pick.whole,
                HunkRef::Mode => return Err(VeilError::repo(format!("{}: its executable bit does not change", u.path))),
                HunkRef::Hunk(n) | HunkRef::Block(n, _) => {
                    let index = n.checked_sub(1).ok_or_else(missing)?;
                    let hunk = t.diff.hunks.get(index).ok_or_else(missing)?;
                    if let HunkRef::Block(_, m) = *h {
                        if !(1..=hunk.blocks.len()).contains(&m) {
                            return Err(VeilError::repo(format!("{}: hunk {n} has no block {m} (it has {})", u.path, hunk.blocks.len())));
                        }
                        if !pick.whole {
                            pick.blocks.insert((index, m - 1));
                        }
                    } else if !pick.whole {
                        pick.blocks.extend((0..hunk.blocks.len()).map(|b| (index, b)));
                    }
                }
            }
        }
    }
    Ok(sel)
}

fn display(p: &VPath) -> String {
    if p.is_root() {
        "the repository root".into()
    } else {
        p.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_hunks_are_checked_even_when_the_file_is_already_selected() {
        let path = VPath::new("src/f").unwrap();
        let unit = Unit {
            path: path.clone(),
            changes: vec![],
            content: Content::Text(TextUnit {
                old: "a\n".into(),
                new: "b\n".into(),
                diff: diff_text("a\n", "b\n"),
                mode: None,
            }),
        };
        let units = [unit];
        let spec = |h| Spec { path: path.clone(), hunks: Some(vec![h]) };
        for parent in [VPath::new("src").unwrap(), path.clone()] {
            let whole = Spec { path: parent, hunks: None };
            let valid = select(&units, &[whole.clone(), spec(HunkRef::Block(1, 1))]).unwrap();
            assert_eq!(valid[&path], Pick { whole: true, ..Pick::default() });
            for h in [HunkRef::Hunk(0), HunkRef::Block(0, 1), HunkRef::Block(1, 0), HunkRef::Hunk(99), HunkRef::Mode] {
                let error = select(&units, &[spec(h)]).unwrap_err().to_string();
                for specs in [[whole.clone(), spec(h)], [spec(h), whole.clone()]] {
                    assert_eq!(select(&units, &specs).unwrap_err().to_string(), error);
                }
            }
        }
    }

    #[test]
    fn unchanged_text_moving_to_a_secret_scope_is_an_audience_change() {
        let repo = crate::Repo::init(std::sync::Arc::new(crate::MemoryBackend::new()), Some(crate::Identity::generate("user")), "user").unwrap();
        let store = repo.store();
        let scope = crate::policy::DEFAULT_SCOPE.to_string();
        let entry = |data: &[u8], visibility: Visibility| {
            let id = store.store_file(data, &visibility).unwrap();
            TreeEntry { kind: EntryKind::File, size: data.len() as u64, visibility, ..TreeEntry::dir(".env", id) }
        };
        let mut change = TreeChange {
            path: VPath::new(".env").unwrap(),
            old: Some(entry(b"text\n", Visibility::Public)),
            new: Some(entry(b"text\n", Visibility::Cloaked { scope: scope.clone() })),
        };
        assert!(matches!(classify_change(store, &change, &[]).unwrap(), Content::Whole(Whole::Audience)));
        change.new = Some(entry(b"edit\n", Visibility::Cloaked { scope }));
        assert!(matches!(classify_change(store, &change, &[]).unwrap(), Content::Text(_)));
    }

    #[test]
    fn hunk_refs_parse() {
        assert_eq!(HunkRef::parse("3").unwrap(), HunkRef::Hunk(3));
        assert_eq!(HunkRef::parse(" 2.1").unwrap(), HunkRef::Block(2, 1));
        assert_eq!(HunkRef::parse("mode").unwrap(), HunkRef::Mode);
        for bad in ["0", "1.0", "x", "", "1.", ".2", "-1"] {
            assert!(HunkRef::parse(bad).is_err(), "{bad}");
        }
    }
}
