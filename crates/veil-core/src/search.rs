//! History search: the `vl log` filters (paths, `--author`, `--signed-by`, `-S`, `-G`, `--follow`).

use std::collections::{BTreeMap, HashMap, HashSet};

use regex::bytes::{Regex, RegexBuilder};

use crate::{
    blame::{line_ranges, map_lines, readable_version_counted, ReadStats, Readable, Reader},
    error::{Result, VeilError},
    id::ObjectId,
    keychain::SignatureStatus,
    object::{EntryKind, Snapshot, TreeEntry, Visibility},
    rename::{self, RenameOptions},
    repo::Repo,
    tree::{diff_trees_hiding, lookup, prefetch_changes, same, TreeChange},
    vpath::VPath,
};

/// Longest pattern accepted (threat review 6).
pub const MAX_PATTERN: usize = 64 << 10;
/// Compiled-program limit of a pattern.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Lazy-DFA cache limit of a pattern.
pub const REGEX_DFA_LIMIT: usize = 8 << 20;
/// Largest file version `-S` / `-G` read.
pub const MAX_SEARCHED_FILE: usize = 256 << 20;

/// A regular expression under the limits above.
pub fn compile_regex(pattern: &str, ignore_case: bool) -> Result<Regex> {
    if pattern.len() > MAX_PATTERN {
        return Err(VeilError::Policy(format!("the pattern is {} bytes; at most {MAX_PATTERN} are accepted", pattern.len())));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .build()
        .map_err(|e| VeilError::Policy(format!("invalid regular expression: {e}")))
}

/// `-S` or `-G`.
#[derive(Clone, Debug)]
pub enum Pickaxe {
    /// Snapshots that change the number of occurrences of the string.
    Count { needle: Vec<u8>, ignore_case: Option<Regex> },
    /// Snapshots that add or remove a line matching the regex.
    Lines(Regex),
}

impl Pickaxe {
    /// `-S STRING` (with `-i`, case-insensitively).
    pub fn string(needle: &str, ignore_case: bool) -> Result<Pickaxe> {
        if needle.is_empty() {
            return Err(VeilError::Policy("-S needs a non-empty string".into()));
        }
        let ci = if ignore_case { Some(compile_regex(&regex::escape(needle), true)?) } else { None };
        if needle.len() > MAX_PATTERN {
            return Err(VeilError::Policy(format!("the string is {} bytes; at most {MAX_PATTERN} are accepted", needle.len())));
        }
        Ok(Pickaxe::Count { needle: needle.as_bytes().to_vec(), ignore_case: ci })
    }

    /// `-G REGEX`.
    pub fn regex(pattern: &str, ignore_case: bool) -> Result<Pickaxe> {
        Ok(Pickaxe::Lines(compile_regex(pattern, ignore_case)?))
    }
}

/// The filters of one `vl log`.
#[derive(Clone, Debug, Default)]
pub struct LogFilter {
    /// Only snapshots changing these files or directories.
    pub paths: Vec<VPath>,
    pub author: Option<Regex>,
    /// Only snapshots whose agent attribution matches (`vl log --agent`, the `agent()` revset's matcher).
    pub agent: Option<globset::GlobMatcher>,
    /// A member name or member id the snapshot's verified signer must be.
    pub signed_by: Option<String>,
    pub pickaxe: Option<Pickaxe>,
    /// With a pickaxe, report every changed file of a matching snapshot.
    pub pickaxe_all: bool,
    /// Follow the single path in `paths` across renames.
    pub follow: bool,
    pub reader: Reader,
    pub renames: RenameOptions,
    /// Restrict tree lookups, pickaxe searches and rename following to this sparse set (for a `--only` sandbox's workspace socket).
    pub within: Option<crate::vfs::SparseSet>,
}

impl LogFilter {
    /// Does any filter apply?
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.author.is_none() && self.agent.is_none() && self.signed_by.is_none() && self.pickaxe.is_none()
    }
}

/// The verdict on one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Match {
    No,
    /// It matches; with a pickaxe, the files that matched (or, with `pickaxe_all`, every changed file).
    Yes { files: Vec<VPath> },
    /// Not listed: the versions the pickaxe would have to read are redacted for this reader (who they are for; never their content).
    Skipped { sealed_for: Vec<Visibility> },
}

/// Applies a [`LogFilter`] to snapshots, newest first; remembers the path `--follow` is at for each snapshot still to come.
pub struct Searcher<'a> {
    repo: &'a Repo,
    filter: LogFilter,
    signers: BTreeMap<String, (String, String)>,
    /// `--follow`: the path a snapshot's children passed down.
    followed: HashMap<ObjectId, VPath>,
    /// `-S` counts per object read (no plaintext).
    counts: HashMap<ObjectId, usize>,
    pub searched: usize,
    pub stats: ReadStats,
}

impl<'a> Searcher<'a> {
    pub fn new(repo: &'a Repo, filter: LogFilter) -> Searcher<'a> {
        Searcher { repo, signers: repo.keys().known_signers(), filter, followed: HashMap::new(), counts: HashMap::new(), searched: 0, stats: ReadStats::default() }
    }

    pub fn filter(&self) -> &LogFilter {
        &self.filter
    }

    /// `--follow`: the path passed down to `id` by its children (if different from the starting path).
    pub fn followed_path(&self, id: &ObjectId) -> Option<&VPath> {
        self.followed.get(id)
    }

    /// The verdict on snapshot `id`. Call in log order (children first) so that `--follow` hands each parent the right name.
    pub fn check(&mut self, id: &ObjectId) -> Result<Match> {
        self.searched += 1;
        let repo = self.repo;
        let s = repo.snapshot(id)?;
        if *id == repo.root_id() {
            return Ok(if self.filter.is_empty() { Match::Yes { files: Vec::new() } } else { Match::No });
        }
        if let Some(m) = &self.filter.agent {
            if !crate::revset::agent_matches(&s, m) {
                self.pass_followed(id, &s)?;
                return Ok(Match::No);
            }
        }
        if let Some(re) = &self.filter.author {
            if !re.is_match(s.author.as_bytes()) {
                self.pass_followed(id, &s)?;
                return Ok(Match::No);
            }
        }
        if let Some(who) = &self.filter.signed_by {
            let ok = match repo.keys().snapshot_status_with(&s, &self.signers) {
                SignatureStatus::Good { member, name } => member == *who || name == *who,
                _ => false,
            };
            if !ok {
                self.pass_followed(id, &s)?;
                return Ok(Match::No);
            }
        }
        if self.filter.paths.is_empty() && self.filter.pickaxe.is_none() {
            return Ok(Match::Yes { files: Vec::new() });
        }
        let paths: Vec<VPath> = match (self.filter.follow, self.followed.remove(id)) {
            (true, Some(p)) => vec![p],
            _ => self.filter.paths.clone(),
        };
        let store = repo.store();
        let (s_tree, parent_trees) = self.trees(&s)?;
        if !paths.is_empty() {
            let mut touched = false;
            for p in &paths {
                let here = lookup_entry(repo, &s_tree, p)?;
                let differs = |t: &Option<ObjectId>| -> Result<bool> {
                    Ok(match t {
                        Some(t) => !same(lookup_entry(repo, t, p)?.as_ref(), here.as_ref()),
                        None => here.is_some(),
                    })
                };
                let mut all = !parent_trees.is_empty() || here.is_some();
                for t in &parent_trees {
                    all &= differs(t)?;
                }
                touched |= all;
            }
            if self.filter.follow {
                self.follow(&s, &s_tree, &paths, &parent_trees)?;
            }
            if !touched {
                return Ok(Match::No);
            }
        }
        let Some(pickaxe) = self.filter.pickaxe.clone() else {
            return Ok(Match::Yes { files: Vec::new() });
        };
        if s.parents.len() > 1 {
            return Ok(Match::No);
        }
        let base = match parent_trees.first() {
            Some(Some(t)) => Some(*t),
            _ => None,
        };
        let mut all_changes: Vec<TreeChange> = diff_trees_hiding(store, base.as_ref(), Some(&s_tree))?.0;
        let matches_path = |path: &VPath| paths.is_empty() || paths.iter().any(|p| path.starts_with(p));
        let need_detect = all_changes.iter().any(|c| matches_path(&c.path) && (c.old.is_none() || c.new.is_none()));
        if !need_detect {
            all_changes.retain(|c| matches_path(&c.path));
        }
        let within_limit = |c: &TreeChange| [&c.old, &c.new].into_iter().flatten().all(|e| e.size <= MAX_SEARCHED_FILE as u64);
        prefetch_changes(store, base.as_ref(), Some(&s_tree), all_changes.iter().filter(|c| within_limit(c)))?;
        let changes: Vec<TreeChange> = if need_detect {
            let d = rename::detect(store, base.as_ref(), Some(&s_tree), &all_changes, self.filter.reader, &self.filter.renames)?;
            self.stats.add(&d.stats);
            d.items()
                .into_iter()
                .filter_map(|i| match i {
                    rename::Item::Change(c) => matches_path(&c.path).then_some(c),
                    rename::Item::Pair(p) => {
                        (matches_path(&p.to) || matches_path(&p.from)).then_some(TreeChange { path: p.to, old: Some(p.old), new: Some(p.new) })
                    }
                })
                .collect()
        } else {
            all_changes
        };
        let mut matched = Vec::new();
        let mut sealed_for = Vec::new();
        let mut seen = HashSet::new();
        for c in changes.iter().filter(|c| within_limit(c)) {
            let old = self.read(c.old.as_ref())?;
            let new = self.read(c.new.as_ref())?;
            let (old, new) = match (old, new) {
                (Ok(a), Ok(b)) => (a, b),
                (a, b) => {
                    for v in [a.err(), b.err()].into_iter().flatten().flatten() {
                        if seen.insert(v.clone()) {
                            sealed_for.push(v);
                        }
                    }
                    continue;
                }
            };
            let hit = match &pickaxe {
                Pickaxe::Count { needle, ignore_case } => {
                    let mut count = |v: &Option<(ObjectId, Vec<u8>)>| -> usize {
                        let Some((id, data)) = v else { return 0 };
                        *self.counts.entry(*id).or_insert_with(|| match ignore_case {
                            Some(re) => re.find_iter(data).count(),
                            None => memchr::memmem::find_iter(data, needle).count(),
                        })
                    };
                    count(&old) != count(&new)
                }
                Pickaxe::Lines(re) => {
                    let empty = Vec::new();
                    let a = old.as_ref().map_or(&empty, |v| &v.1);
                    let b = new.as_ref().map_or(&empty, |v| &v.1);
                    lines_changed_match(a, b, re)
                }
            };
            if hit {
                matched.push(c.path.clone());
            }
        }
        if !matched.is_empty() {
            let files = if self.filter.pickaxe_all { changes.iter().map(|c| c.path.clone()).collect() } else { matched };
            return Ok(Match::Yes { files });
        }
        if !sealed_for.is_empty() {
            return Ok(Match::Skipped { sealed_for });
        }
        Ok(Match::No)
    }

    #[allow(clippy::type_complexity)]
    fn read(&mut self, e: Option<&TreeEntry>) -> Result<std::result::Result<Option<(ObjectId, Vec<u8>)>, Option<Visibility>>> {
        let Some(e) = e else { return Ok(Ok(None)) };
        if !e.kind.is_file_like() {
            return Ok(Ok(None));
        }
        Ok(match readable_version_counted(self.repo.store(), e, self.filter.reader, &mut self.stats)? {
            Readable::Plain { id, data, .. } if data.len() <= MAX_SEARCHED_FILE => Ok(Some((id, data))),
            Readable::Plain { .. } => Err(None),
            Readable::Redacted(h) => Err(Some(h.visibility)),
        })
    }

    fn pass_followed(&mut self, id: &ObjectId, s: &Snapshot) -> Result<()> {
        if !self.filter.follow {
            return Ok(());
        }
        let Some(p) = self.followed.remove(id).or_else(|| self.filter.paths.first().cloned()) else {
            return Ok(());
        };
        let (s_tree, parent_trees) = self.trees(s)?;
        self.follow(s, &s_tree, &[p], &parent_trees)
    }

    fn trees(&self, s: &Snapshot) -> Result<(ObjectId, Vec<Option<ObjectId>>)> {
        let store = self.repo.store();
        let restrict = |tree: ObjectId| -> Result<ObjectId> {
            match &self.filter.within {
                Some(set) => crate::vfs::restrict(store, &tree, set),
                None => Ok(tree),
            }
        };
        let s_tree = restrict(s.tree)?;
        let parent_trees: Vec<Option<ObjectId>> = s
            .parents
            .iter()
            .map(|parent| match self.repo.exact().snapshot(parent)? {
                Some(ps) => Ok(Some(restrict(ps.tree)?)),
                None => Ok(None),
            })
            .collect::<Result<_>>()?;
        Ok((s_tree, parent_trees))
    }

    fn follow(&mut self, s: &Snapshot, s_tree: &ObjectId, paths: &[VPath], parent_trees: &[Option<ObjectId>]) -> Result<()> {
        let Some(p) = paths.first() else { return Ok(()) };
        let store = self.repo.store();
        let here = lookup_entry(self.repo, s_tree, p)?;
        for (parent, tree) in s.parents.iter().zip(parent_trees) {
            let mut name = p.clone();
            if let (Some(_), Some(t)) = (&here, tree) {
                if lookup_entry(self.repo, t, p)?.is_none() {
                    let (changes, _) = diff_trees_hiding(store, Some(t), Some(s_tree))?;
                    let d = rename::detect(store, Some(t), Some(s_tree), &changes, self.filter.reader, &self.filter.renames)?;
                    self.stats.add(&d.stats);
                    if let Some(pair) = d.pairs.iter().find(|x| x.to == *p && !x.copy) {
                        name = pair.from.clone();
                    }
                }
            }
            self.followed.entry(*parent).or_insert(name);
        }
        Ok(())
    }
}

fn lookup_entry(repo: &Repo, tree: &ObjectId, p: &VPath) -> Result<Option<TreeEntry>> {
    match lookup(repo.store(), tree, p) {
        Ok(e) => Ok(e),
        Err(err) if err.is_unreadable() => Ok(None),
        Err(err) => Err(err),
    }
}

fn lines_changed_match(old: &[u8], new: &[u8], re: &Regex) -> bool {
    if old == new {
        return false;
    }
    let (ol, nl) = (line_ranges(old), line_ranges(new));
    let (map, _) = map_lines(old, new, nl.len());
    let mut kept = vec![false; ol.len()];
    let strip = |l: &[u8]| -> usize { l.len() - usize::from(l.ends_with(b"\n")) };
    for (i, m) in map.iter().enumerate() {
        match m {
            Some(o) => kept[*o as usize] = true,
            None => {
                let (a, b) = nl[i];
                if re.is_match(&new[a..a + strip(&new[a..b])]) {
                    return true;
                }
            }
        }
    }
    ol.iter().zip(kept).any(|(&(a, b), k)| !k && re.is_match(&old[a..a + strip(&old[a..b])]))
}

/// Does entry kind `k` hold searchable content?
pub fn searchable(k: EntryKind) -> bool {
    k.is_file_like()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(repo: &Repo, parent: ObjectId, entries: Vec<TreeEntry>) -> ObjectId {
        let store = repo.store();
        let mut tree = crate::object::Tree::default();
        for entry in entries {
            tree.insert(entry);
        }
        let tree = store.put_tree(&tree).unwrap();
        store.put_snapshot(&Snapshot { parents: vec![parent], ..Snapshot::root(tree) }).unwrap()
    }

    #[test]
    fn crossing_the_size_limit_is_neither_an_addition_nor_a_deletion() {
        let repo = Repo::init_bare(std::sync::Arc::new(crate::MemoryBackend::new())).unwrap();
        let entry = |data: &[u8], size| {
            let id = repo.store().store_file(data, &Visibility::Public).unwrap();
            TreeEntry { kind: EntryKind::File, size, ..TreeEntry::dir("file", id) }
        };
        let small = entry(b"match\n", 6);
        let start = snapshot(&repo, repo.root_id(), vec![small.clone()]);
        let large = snapshot(&repo, start, vec![entry(b"match\nmore\n", MAX_SEARCHED_FILE as u64 + 1)]);
        let end = snapshot(&repo, large, vec![small]);
        let removed = snapshot(&repo, end, vec![]);
        for pickaxe in [Pickaxe::string("match", false).unwrap(), Pickaxe::regex("^match$", false).unwrap()] {
            let mut search = Searcher::new(&repo, LogFilter { pickaxe: Some(pickaxe), ..Default::default() });
            let yes = Match::Yes { files: vec![VPath::new("file").unwrap()] };
            assert_eq!(search.check(&removed).unwrap(), yes);
            assert_eq!(search.check(&end).unwrap(), Match::No);
            assert_eq!(search.check(&large).unwrap(), Match::No);
            assert_eq!(search.check(&start).unwrap(), yes);
        }
    }

    #[test]
    fn skipped_search_reports_both_audiences_once_in_order() {
        let repo = Repo::init_bare(std::sync::Arc::new(crate::MemoryBackend::new())).unwrap();
        let hidden = |name, scope: &str| TreeEntry {
            kind: EntryKind::File,
            visibility: Visibility::Cloaked { scope: scope.into() },
            ..TreeEntry::dir(name, ObjectId::hash(scope.as_bytes()))
        };
        let start = snapshot(&repo, repo.root_id(), vec![hidden("f", "alpha")]);
        let end = snapshot(&repo, start, vec![hidden("f", "beta"), hidden("g", "alpha")]);
        let filter = LogFilter { pickaxe: Some(Pickaxe::string("match", false).unwrap()), ..Default::default() };
        let got = Searcher::new(&repo, filter).check(&end).unwrap();
        assert_eq!(got, Match::Skipped { sealed_for: vec![hidden("f", "alpha").visibility, hidden("f", "beta").visibility] });
    }

    #[test]
    fn g_matches_added_and_removed_lines_only() {
        let re = compile_regex("^fn ", false).unwrap();
        assert!(lines_changed_match(b"a\n", b"a\nfn x\n", &re));
        assert!(lines_changed_match(b"fn x\na\n", b"a\n", &re));
        assert!(!lines_changed_match(b"fn x\na\n", b"fn x\nb\n", &re));
        assert!(!lines_changed_match(b"same", b"same", &re));
    }

    #[test]
    fn hostile_patterns_are_refused_or_linear() {
        assert!(compile_regex(&"a".repeat(MAX_PATTERN + 1), false).is_err());
        assert!(compile_regex("(", false).is_err());
        let re = compile_regex("(a*)*b", false).unwrap();
        let hay = vec![b'a'; 1 << 20];
        let t = std::time::Instant::now();
        assert!(!re.is_match(&hay));
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        assert!(compile_regex("\\w{1000}{1000}", false).is_err());
        assert!(Pickaxe::string("", false).is_err());
    }
}
