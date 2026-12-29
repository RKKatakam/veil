//! Per-path visibility policy (`.veilpolicy`).
//!
//! ```text
//! # <pattern>        <tier> [scope]        — last matching rule wins
//! secrets/            cloak team
//! config/prod/**      cloak ops
//! *.local.json        isolate
//! target/             ignore
//! tests/fixtures/     public!              — public, secret scanning disabled
//! ```
//!
//! Tiers: `public`, `public!`, `cloak [scope]`, `isolate`, `ignore`.
//!
//! **Access lines** (`docs/VISIBILITY.md`, the Veil server's permission
//! model) name who may see a folder: `billing/  finance`, `infra/  ops
//! carol`, `src/  public`. On the device an access line records its paths
//! as plain text, exactly like `public` (it never weakens a secret's
//! protection); who may see them is decided by the server, from the
//! accepted policy ([`crate::hub::access`]). A line whose fields after the
//! pattern are all valid group or person names ([`valid_principal_name`])
//! is an access line; anything else that is not a tier still fails safe.
//!
//! Patterns are globs (`*`, `**`, `?`, `[…]`, `{a,b}`). A backslash escapes
//! the next character, so `config\[prod\].yml` matches that literal name and
//! `my\ file.txt` contains a space; `vl cloak <existing path>` writes such
//! escaped patterns itself (see [`escape_literal`]).
//!
//! **Case.** Built-in secret rules and user `cloak`/`isolate` rules match
//! case-insensitively: on macOS and Windows `.ENV` *is* `.env`, and matching
//! more paths there only ever protects more. Rules that expose (`public`,
//! `public!`, the built-in `.env.example` exceptions) or stop tracking
//! (`ignore`) stay case-sensitive.
//!
//! **Invalid rules fail safe.** A rule that names a reserved or malformed
//! scope (`local`, `embargo/<id>`, `../x`, `UPPER`), an unknown tier, or no
//! tier at all becomes `isolate` for its pattern, with a warning: a typo can
//! keep a file off the record, never publish it.
//!
//! **Engine-enforced defaults** come first and cannot be weakened by a plain
//! `public` rule: `.env`, `*.pem`, private SSH keys, … are `isolated` — they
//! never enter the snapshot graph. They *may* be `cloak`ed (encrypted for a
//! team) or deliberately published with `public!`.
//!
//! **Editor artefacts.** Editor scratch files (`.x.swp`, `x~`, `#x#`, …) are
//! ignored by the engine, and every editor or backup artefact of a file
//! (`.x.swp`, `x~`, `x.bak`, …, see [`editor_artefact`]) takes that file's
//! protection: the swap file of an isolated key is isolated, the backup of
//! a cloaked file is cloaked under the same scope.
//!
//! **Accepted policy.** `.veilpolicy` is shared: it arrives by merge, pull,
//! checkout, rebase or undo like any other file. Isolated files
//! never enter history, so their protection lives *only* in the policy, and
//! a policy that arrives from someone else must not publish them. Each
//! working copy therefore keeps, device-locally, the policy its member last
//! accepted ([`ACCEPTED_POLICY`]). A snapshot of the working copy classifies
//! every path under both, and where the working copy's `.veilpolicy`
//! [weakens](weakens()) the accepted classification, the accepted one applies
//! and the path is reported as *held back* ([`Classification::held_back`]).
//! Strengthening applies at once. See [`working_copy_policy`] for when the
//! accepted policy moves forward (the member's own edit of `.veilpolicy`, or
//! an explicit `vl policy accept`).

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};

use crate::{
    error::{Result, VeilError},
    keychain::validate_scope_name,
    vfs::StorageBackend,
    vpath::VPath,
};

pub const POLICY_FILE: &str = ".veilpolicy";

/// Does root entry `name` resolve to `.veilpolicy` under `folding`?
pub(crate) fn is_policy_name(name: &str, folding: crate::vpath::NameFolding) -> bool {
    folding.key(name) == POLICY_FILE
}

/// Does `path` resolve to the root `.veilpolicy` file under `folding`?
pub(crate) fn is_policy_path(path: &VPath, folding: crate::vpath::NameFolding) -> bool {
    !path.as_str().contains('/') && is_policy_name(path.as_str(), folding)
}

/// Result of looking up `.veilpolicy` in a root `Tree` under a backend's [`crate::vpath::NameFolding`].
pub(crate) enum PolicyEntry<'a> {
    Absent,
    Single(&'a crate::object::TreeEntry),
    Ambiguous,
}

/// Look up `.veilpolicy` in `tree` respecting `folding` (exact match when `!folding.folds()`, or unique folded match otherwise).
pub(crate) fn find_policy_entry<'a>(tree: &'a crate::object::Tree, folding: crate::vpath::NameFolding) -> PolicyEntry<'a> {
    if !folding.folds() {
        match tree.get(POLICY_FILE) {
            Some(e) => PolicyEntry::Single(e),
            None => PolicyEntry::Absent,
        }
    } else {
        let want = folding.key(POLICY_FILE);
        let mut matched = tree.entries.iter().filter(|e| folding.key(&e.name) == want);
        match (matched.next(), matched.next()) {
            (Some(only), None) => PolicyEntry::Single(only),
            (Some(_), Some(_)) => PolicyEntry::Ambiguous,
            (None, _) => PolicyEntry::Absent,
        }
    }
}

/// Outcome of reading a root `.veilpolicy` entry directly from a `Tree`.
pub(crate) enum PolicyTreeRead {
    Bytes(Vec<u8>),
    Unavailable(String),
}

/// Read a root `.veilpolicy` `TreeEntry` from `store`, refusing symlinks and special conflicts whose shown side is not a regular file.
pub(crate) fn read_policy_entry(store: &crate::store::ObjectStore, e: &crate::object::TreeEntry) -> Result<PolicyTreeRead> {
    let classify_err = |err: VeilError| -> Result<PolicyTreeRead> {
        if err.is_unreadable() || err.is_not_found() || matches!(err, VeilError::Corrupt(..) | VeilError::Unsupported(_)) {
            Ok(PolicyTreeRead::Unavailable(err.to_string()))
        } else {
            Err(err)
        }
    };
    match e.kind {
        crate::object::EntryKind::File => match store.read_entry(e) {
            Ok(b) => Ok(PolicyTreeRead::Bytes(b)),
            Err(err) => classify_err(err),
        },
        crate::object::EntryKind::Conflict => {
            let c = match store.conflict(&e.id) {
                Ok(c) => c,
                Err(err) => return classify_err(err),
            };
            if c.has_special_terms() {
                match crate::conflict::inspect(store, &c, crate::conflict::Audience::Reader) {
                    Ok(v) if v.unreadable_side => {
                        return Ok(PolicyTreeRead::Unavailable("conflict has an unreadable side".to_string()));
                    }
                    Err(err) => return classify_err(err),
                    Ok(_) => {}
                }
                let file_adds = c.adds.iter().flatten().filter(|t| t.kind == crate::object::TermKind::File).count();
                if file_adds > 1 {
                    return Ok(PolicyTreeRead::Unavailable("special conflict has multiple file sides".to_string()));
                }
                return match crate::conflict::shown_side(&c) {
                    Some((_, t)) if t.kind == crate::object::TermKind::File => match store.read_entry(&t.entry(&e.name)) {
                        Ok(b) => Ok(PolicyTreeRead::Bytes(b)),
                        Err(err) => classify_err(err),
                    },
                    Some(_) => Ok(PolicyTreeRead::Unavailable("it is a symlink entry".to_string())),
                    None => Ok(PolicyTreeRead::Unavailable("conflict has no regular file side".to_string())),
                };
            }
            match crate::conflict::materialize(store, &c, crate::conflict::Audience::Reader) {
                Ok(m) if m.unreadable_side || m.redacted => {
                    Ok(PolicyTreeRead::Unavailable("conflict has an unreadable or redacted side".to_string()))
                }
                Ok(m) => Ok(PolicyTreeRead::Bytes(m.content)),
                Err(err) => classify_err(err),
            }
        }
        crate::object::EntryKind::Symlink => Ok(PolicyTreeRead::Unavailable("it is a symlink entry".to_string())),
        crate::object::EntryKind::Dir => Ok(PolicyTreeRead::Unavailable("not a regular file".to_string())),
    }
}

/// Restore root `.veilpolicy` entries (respecting `folding`) in `tree` from `from_tree`.
pub(crate) fn restore_policy_entries(
    store: &crate::store::ObjectStore,
    tree: &crate::id::ObjectId,
    from_tree: &crate::id::ObjectId,
    folding: crate::vpath::NameFolding,
) -> Result<crate::id::ObjectId> {
    if !folding.folds() {
        let path = VPath::new(POLICY_FILE)?;
        let recorded = store.tree(from_tree)?.get(POLICY_FILE).cloned();
        return crate::conflict::set_entry(store, tree, &path, recorded);
    }
    let mut root = (*store.tree(tree)?).clone();
    root.entries.retain(|e| !is_policy_name(&e.name, folding));
    let from_root = store.tree(from_tree)?;
    for e in &from_root.entries {
        if is_policy_name(&e.name, folding) {
            root.entries.push(e.clone());
        }
    }
    root.entries.sort_by(|a, b| a.name.cmp(&b.name));
    store.put_tree(&root)
}

/// Load the policy from a snapshot `tree` (respecting `folding`), falling back to `accepted` (or built-in defaults) with a warning whenever `.veilpolicy` is unreadable, ambiguous, a symlink, or a conflict with an unreadable/redacted side.
pub(crate) fn load_from_tree_or_accepted(
    store: &crate::store::ObjectStore,
    tree: &crate::id::ObjectId,
    folding: crate::vpath::NameFolding,
    accepted: Option<&[u8]>,
) -> Result<(Policy, Option<String>)> {
    let root = match store.tree(tree) {
        Ok(t) => t,
        Err(err) if err.is_unreadable() || err.is_not_found() || matches!(err, VeilError::Corrupt(..) | VeilError::Unsupported(_)) => {
            return Ok(policy_fallback(accepted, &err.to_string()));
        }
        Err(err) => return Err(err),
    };
    match find_policy_entry(&root, folding) {
        PolicyEntry::Absent => Ok((Policy::builtin(), None)),
        PolicyEntry::Ambiguous => Ok(policy_fallback(accepted, "multiple entries fold to .veilpolicy")),
        PolicyEntry::Single(e) => match read_policy_entry(store, e)? {
            PolicyTreeRead::Bytes(b) => Ok((Policy::parse(&String::from_utf8_lossy(&b)), None)),
            PolicyTreeRead::Unavailable(why) => Ok(policy_fallback(accepted, &why)),
        },
    }
}

fn policy_fallback(accepted: Option<&[u8]>, why: &str) -> (Policy, Option<String>) {
    let mut p = match accepted {
        Some(t) => Policy::parse(&String::from_utf8_lossy(t)),
        None => Policy::builtin(),
    };
    let w = format!(
        "cannot read {POLICY_FILE} in this revision ({why}); the policy you accepted applies instead \
         (a remote or an import may have recorded a broken one)"
    );
    p.warnings.push(w.clone());
    (p, Some(w))
}

pub const DEFAULT_SCOPE: &str = "team";
/// `cloak rule`: seal under the scope of the access line that decides the path ([`rule_scope`]); a reserved word, never a scope of its own.
pub const RULE_SCOPE: &str = "rule";

/// The scope that seals a `cloak rule` secret at `path` (`docs/HUB.md` §13.12): that of the access line deciding it ([`rule_scope_of`]), or [`DEFAULT_SCOPE`] (the admins, on the server) when no line decides it or the deciding line names no group or person (`docs/  public`).
pub fn rule_scope(access: &crate::hub::access::AccessPolicy, path: &str) -> String {
    match access.deciding(path).map(|i| &access.rules[i]) {
        Some(r) if !r.names.is_empty() => rule_scope_of(&r.path),
        _ => DEFAULT_SCOPE.to_string(),
    }
}

/// The scope of the secrets of the access line for `path` (normalised): `rule-` and 20 hex digits of a BLAKE3 `derive_key` over it.
pub fn rule_scope_of(path: &str) -> String {
    let h = blake3::derive_key(crate::crypto::domains::POLICY_RULE_SCOPE, path.as_bytes());
    format!("rule-{}", hex::encode(&h[..10]))
}

const BUILTIN_SECRETS: &[&str] = &[
    ".env",
    ".env.*",
    ".envrc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".netrc",
    ".pgpass",
    ".pypirc",
    ".npmrc",
    ".git-credentials",
    "*.tfstate",
    "*.tfstate.*",
];

/// The built-in secrets that are **shared** (a team's `.env`, Terraform state): new repositories seal and sync them ([`SYNCED_SECRETS_POLICY`]). Every other built-in secret is a personal credential or private key (`id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.netrc`, …) and stays on the device.
pub const SHARED_SECRETS: &[&str] = &[".env", ".env.*", ".envrc", "*.tfstate", "*.tfstate.*"];

/// The `.veilpolicy` lines that seal the shared secrets ([`SHARED_SECRETS`]) under the key of the access line that decides each one (`cloak rule`, [`rule_scope`]), so they are encrypted on the device and synced, and open for whoever may see their folder (`docs/VISIBILITY.md`, "Secrets are encrypted"). `vl init` writes them; `vl upgrade --sync-secrets` adds them to an existing repository after listing the files that would start syncing.
pub const SYNCED_SECRETS_POLICY: &str = "\
# Shared secrets are encrypted on this device and synced; only devices of
# people who may see their folder hold the key (`vl access`, `vl group add`).
# Personal private keys (id_rsa, id_ed25519, *.pem, *.key, .netrc, ...)
# never leave this device.
.env                     cloak rule
.env.*                   cloak rule
.envrc                   cloak rule
*.tfstate                cloak rule
*.tfstate.*              cloak rule
";

/// The same lines as milestone S1 wrote them, under the one `team` key: what `vl upgrade --rule-keys` rewrites.
pub const S1_SYNCED_SECRETS_LINES: &[&str] = &[".env", ".env.*", ".envrc", "*.tfstate", "*.tfstate.*"];

const BUILTIN_PUBLIC_EXCEPTIONS: &[&str] = &[".env.example", ".env.sample", ".env.template", ".env.dist"];

/// Metadata of other version control systems, ignored at every depth by the engine: a `.git` directory, or a `.git` *file* (Git worktrees use one), and `.jj/`, `.hg/`, `.svn/` directories. Names match in any ASCII case and with HFS+-ignorable code points (`.g\u{200C}it`): on macOS those all name the same directory. Only a `public!` rule that names such a directory itself (`fixtures/repo/.git/ public!`) records it; no other rule does (a broad `tests/ public!` or `** cloak` does not).
pub const BUILTIN_VCS_DIRS: &[&str] = &[".git", ".jj", ".hg", ".svn"];

fn spells(name: &str, target: &str) -> bool {
    if name.is_ascii() {
        return name.eq_ignore_ascii_case(target);
    }
    let mut folded = name.chars().filter(|c| !crate::vpath::is_hfs_ignorable(*c));
    target.chars().all(|r| folded.next().is_some_and(|c| c.eq_ignore_ascii_case(&r))) && folded.next().is_none()
}

/// Names of personal private keys (`docs/VISIBILITY.md`, "Personal private keys never leave your machine"): always `isolated` on this device, whatever `.veilpolicy` says.
pub const PERSONAL_KEYS: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

/// The personal private key (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`) the leaf of `path` spells, if any (in any ASCII case and with HFS+-ignorable code points).
pub(crate) fn personal_key_name(path: &str) -> Option<&'static str> {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    PERSONAL_KEYS.iter().copied().find(|t| spells(leaf, t))
}

/// The VCS metadata directory (`.git`, `.jj`, …) `name` spells, if any (see [`BUILTIN_VCS_DIRS`]).
pub fn vcs_metadata_name(name: &str) -> Option<&'static str> {
    BUILTIN_VCS_DIRS.iter().copied().find(|t| spells(name, t))
}

/// Is `path` VCS metadata: inside one of [`BUILTIN_VCS_DIRS`] at any depth, one of those directories itself, or a `.git` file? Returns the directory's name.
pub fn vcs_metadata(path: &VPath, is_dir: bool) -> Option<&'static str> {
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        if let Some(n) = vcs_metadata_name(part) {
            if !last || is_dir || n == ".git" {
                return Some(n);
            }
        }
    }
    None
}

fn names_vcs(pattern: &str) -> bool {
    pattern.split('/').any(|part| {
        let mut plain = String::with_capacity(part.len());
        let mut chars = part.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => plain.extend(chars.next()),
                c => plain.push(c),
            }
        }
        vcs_metadata_name(&plain).is_some()
    })
}

/// Extensions of backup copies (`<name>.<ext>`, also with a number: `<name>.bak2`, `<name>.save.1`). Such a name is only an artefact of a file that exists by that name, so these have no rule of their own: they take their base's protection (see [`editor_artefact`]).
pub const BACKUP_EXTENSIONS: &[&str] = &["orig", "rej", "bak", "backup", "old", "tmp", "temp", "save", "sav"];

/// The built-in rules for editor scratch files, as patterns (see [`editor_artefact`] for exactly what they match).
pub const SCRATCH_PATTERNS: &[&str] =
    &[".*.sw[a-p]", ".*.un~", ".*.kate-swp", "*~", "#*#", ".#*", "*___jb_tmp___", "*___jb_old___", ".~lock.*#"];

const ARTEFACT_DEPTH: usize = 4;

/// What [`editor_artefact`] recognised in a file name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artefact {
    /// An editor's scratch file (swap, undo, auto-save, lock, backup or safe-write temporary), recognised by its name alone: the pattern shown as the deciding built-in rule (`.*.swp`, `*~`, …). `None` for a backup copy (`<name>.bak`, …).
    pub scratch: Option<&'static str>,
    /// The names, in the same directory, of the files it may belong to.
    pub bases: Vec<String>,
}

fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let n = s.len().checked_sub(suffix.len())?;
    (s.is_char_boundary(n) && s[n..].eq_ignore_ascii_case(suffix)).then(|| &s[..n])
}

/// Is `name` an editor or backup artefact of another file in its directory, and of which? Fixed parts match in any ASCII case.
pub fn editor_artefact(name: &str) -> Option<Artefact> {
    let ok = |b: &str| !b.is_empty() && b != "." && b != ".." && !b.contains('/');
    let mut bases: Vec<String> = Vec::new();
    let mut scratch = None;
    let mut found = |kind: Option<&'static str>, names: &[&str], bases: &mut Vec<String>| {
        let names: Vec<&str> = names.iter().copied().filter(|b| ok(b)).collect();
        if !names.is_empty() {
            scratch = scratch.or(kind);
            bases.extend(names.into_iter().map(str::to_string));
        }
    };
    if let Some(rest) = name.strip_prefix('.') {
        let swap = rest.len() > 4
            && matches!(rest.as_bytes()[rest.len() - 1].to_ascii_lowercase(), b'a'..=b'p')
            && rest.is_char_boundary(rest.len() - 4)
            && rest[rest.len() - 4..rest.len() - 1].eq_ignore_ascii_case(".sw");
        let dotted = [(".un~", ".*.un~"), (".kate-swp", ".*.kate-swp")];
        let stem = match swap {
            true => Some((&rest[..rest.len() - 4], ".*.sw[a-p]")),
            false => dotted.iter().find_map(|(s, kind)| strip_suffix_ci(rest, s).map(|b| (b, *kind))),
        };
        if let Some((stem, kind)) = stem {
            found(Some(kind), &[stem, &name[..stem.len() + 1]], &mut bases);
        }
        if let Some(b) = rest.strip_prefix('#') {
            found(Some(".#*"), &[b], &mut bases);
        }
        if let Some(b) = rest.split_at_checked("~lock.".len())
            .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("~lock."))
            .and_then(|(_, r)| r.strip_suffix('#'))
        {
            found(Some(".~lock.*#"), &[b], &mut bases);
        }
    }
    if let Some(b) = name.strip_suffix('~') {
        let numbered = b
            .rfind(".~")
            .filter(|&i| b.len() > i + 2 && b[i + 2..].bytes().all(|c| c.is_ascii_digit()))
            .map(|i| &b[..i]);
        found(Some("*~"), &[numbered.unwrap_or(b)], &mut bases);
    }
    if let Some(b) = name.strip_prefix('#').and_then(|r| r.strip_suffix('#')) {
        found(Some("#*#"), &[b], &mut bases);
    }
    for (s, kind) in [("___jb_tmp___", "*___jb_tmp___"), ("___jb_old___", "*___jb_old___")] {
        if let Some(b) = strip_suffix_ci(name, s) {
            found(Some(kind), &[b], &mut bases);
        }
    }
    let unnumbered = name.trim_end_matches(|c: char| c.is_ascii_digit());
    let unnumbered = match unnumbered.strip_suffix('.') {
        Some(u) if unnumbered.len() < name.len() => u,
        _ => unnumbered,
    };
    if let Some(dot) = unnumbered.rfind('.') {
        if BACKUP_EXTENSIONS.iter().any(|e| unnumbered[dot + 1..].eq_ignore_ascii_case(e)) {
            found(None, &[&unnumbered[..dot]], &mut bases);
        }
    }
    bases.dedup();
    (!bases.is_empty()).then_some(Artefact { scratch, bases })
}

fn names_scratch(pattern: &str) -> bool {
    let last = pattern.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let mut plain = String::with_capacity(last.len());
    let mut chars = last.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => plain.extend(chars.next()),
            '?' => plain.push('p'),
            '[' => {
                for c in chars.by_ref() {
                    if c == ']' {
                        break;
                    }
                }
                plain.push('p');
            }
            c => plain.push(c),
        }
    }
    let dotted = plain.starts_with('*').then(|| format!(".{plain}"));
    [Some(plain), dotted].into_iter().flatten().any(|n| editor_artefact(&n).is_some_and(|a| a.scratch.is_some()))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Tier {
    Public,
    Cloaked(String),
    Isolated,
    Ignored,
}

impl Tier {
    fn inherits_from(&self, base: &Tier) -> bool {
        match (self, base) {
            (_, Tier::Public) | (Tier::Isolated, _) => false,
            (_, Tier::Isolated) => true,
            (Tier::Ignored, _) => false,
            (_, Tier::Ignored) => true,
            (Tier::Public, Tier::Cloaked(_)) => true,
            (Tier::Cloaked(own), Tier::Cloaked(theirs)) => own != theirs,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Tier::Public => "public".into(),
            Tier::Cloaked(s) => format!("cloaked:{s}"),
            Tier::Isolated => "isolated".into(),
            Tier::Ignored => "ignored".into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub pattern: String,
    pub tier: Tier,
    /// All grants on a named access line, including `public` when mixed with names. Empty for a lone `public` or any other tier rule. Only an explicit public grant can warn about exposing a built-in secret.
    pub grantees: Vec<String>,
    /// `public!` — deliberate exposure, secret scanning disabled.
    pub force: bool,
    pub builtin: bool,
    /// Built-in secret rule.
    pub secret: bool,
    /// The pattern names a VCS metadata directory itself (`.git`, …): as `public!`, it records one (see [`BUILTIN_VCS_DIRS`]).
    names_vcs: bool,
    /// The pattern's file name spells an editor scratch file (`*~`, `.*.swp`): as `public!`, it records them (see [`editor_artefact`]).
    names_scratch: bool,
    dir_only: bool,
    /// The globs, not compiled one by one: classification matches the policy's [`GlobSet`] (compiling every rule's matchers too cost a millisecond per command); [`Rule::matches`] compiles them on use.
    exact: Glob,
    under: Glob,
}

static BUILTIN: std::sync::OnceLock<(Vec<Rule>, GlobSet)> = std::sync::OnceLock::new();

/// Compile the built-in rules on another thread, for a command that is about to read the policy (half a millisecond, which the work before overlaps); one that reads it first waits for that compilation instead of starting its own (`OnceLock`). A thread that cannot start changes nothing.
#[cfg(feature = "os")]
pub fn prepare() {
    static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if BUILTIN.get().is_none() && !STARTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        let _ = std::thread::Builder::new().name("veil-policy".into()).spawn(|| {
            builtin_rules();
        });
    }
}

fn builtin_rules() -> &'static (Vec<Rule>, GlobSet) {
    BUILTIN.get_or_init(|| {
        let mut rules = Vec::new();
        for p in BUILTIN_SECRETS {
            rules.push(Rule::new(p, Tier::Isolated, false, true, true).unwrap());
        }
        for p in BUILTIN_PUBLIC_EXCEPTIONS {
            rules.push(Rule::new(p, Tier::Public, false, true, false).unwrap());
        }
        let set = compile_set(&rules);
        (rules, set)
    })
}

fn compile_set(rules: &[Rule]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for r in rules {
        b.add(r.exact.clone());
        b.add(r.under.clone());
    }
    b.build().expect("globs were already validated individually")
}

/// Is `name` a valid group or person name for an access line: 1 to 64 lowercase ASCII letters, digits, `-`, `_` or `.`, starting with a letter or digit, and not a tier keyword?
pub fn valid_principal_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
        && !TIER_KEYWORDS.contains(&name)
}

const TIER_KEYWORDS: &[&str] = &["public", "cloak", "cloaked", "isolate", "isolated", "local", "ignore", "ignored"];

/// Is a split policy line (`fields`) a named access line? A lone `public` is handled as a tier rule on the device.
pub fn is_access_line(fields: &[String]) -> bool {
    fields.len() >= 2
        && fields[1..].iter().all(|f| f == "public" || valid_principal_name(f))
        && !(fields.len() == 2 && fields[1] == "public")
}

const SPECIAL: &[char] = &['*', '?', '[', ']', '{', '}', '\\', '#'];

/// Does `pattern` use glob syntax (or escapes)?
pub fn has_glob_syntax(pattern: &str) -> bool {
    pattern.contains(SPECIAL)
}

/// A pattern that matches exactly the literal path `path` (directory slashes kept): glob metacharacters, `#` and whitespace are escaped.
pub fn escape_literal(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for c in path.chars() {
        if SPECIAL.contains(&c) || c.is_whitespace() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Escape what would otherwise split or end a policy field (whitespace and `#`), keeping glob syntax and existing escapes as they are.
pub fn escape_field(pattern: &str) -> String {
    escape_field_with(pattern, &[])
}

pub(crate) fn escape_field_with(pattern: &str, extra: &[char]) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.push(c);
            if let Some(n) = chars.next() {
                out.push(n);
            }
            continue;
        }
        if c == '#' || c.is_whitespace() || extra.contains(&c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Split a policy line into fields. Whitespace separates fields unless escaped, and an unescaped `#` starts a comment.
pub fn split_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '#' => break,
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn case_insensitive(builtin: bool, secret: bool, tier: &Tier) -> bool {
    (builtin && secret) || (!builtin && matches!(tier, Tier::Cloaked(_) | Tier::Isolated))
}

fn strip_root_prefix(s: &str) -> (&str, bool) {
    let mut anchored = s.starts_with('/');
    let mut p = s.trim_start_matches('/');
    while let Some(rest) = p.strip_prefix("./") {
        anchored = true;
        p = rest.trim_start_matches('/');
    }
    (p, anchored)
}

/// If `r` is a non-directory rule naming a single anchored literal path (no glob metacharacters), return that path.
fn exact_anchored_file(r: &Rule) -> Option<VPath> {
    if r.dir_only {
        return None;
    }
    let p = r.pattern.trim();
    if p.chars().any(|c| matches!(c, '*' | '?' | '[' | '{' | '\\')) {
        return None;
    }
    let (stripped, anchored) = strip_root_prefix(p);
    if !anchored && !stripped.contains('/') {
        return None;
    }
    VPath::new(stripped).ok()
}

fn is_default_ignorable(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFF8
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    ) || c.is_control()
}

fn has_unescaped_quote(s: &str) -> bool {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            chars.next();
            continue;
        }
        if matches!(c, '"' | '\'') {
            return true;
        }
    }
    false
}

fn clean_protective_pattern(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !is_default_ignorable(*c) && !matches!(c, '"' | '\''))
        .collect();
    let dir_only = stripped.trim().ends_with('/');
    let parts: Vec<&str> = stripped
        .trim()
        .split('/')
        .filter(|c| !matches!(*c, "" | "." | ".."))
        .collect();
    if parts.is_empty() {
        "**".to_string()
    } else if dir_only {
        format!("{}/", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn rule_matches_sample(r: &Rule) -> bool {
    sample_patterns(r)
        .into_iter()
        .filter_map(|s| VPath::new(&s).ok().filter(|vp| !vp.is_root()))
        .any(|vp| r.matches(&vp, r.dir_only))
}

impl Rule {
    fn new(pattern: &str, tier: Tier, force: bool, builtin: bool, secret: bool) -> Result<Rule, String> {
        let case_insensitive = case_insensitive(builtin, secret, &tier);
        let mut p = crate::vpath::nfc(pattern.trim()).into_owned();
        if !builtin {
            if let Some(c) = p.chars().find(|c| is_default_ignorable(*c)) {
                return Err(format!("pattern contains invisible or control character U+{:04X}", c as u32));
            }
            if has_unescaped_quote(&p) {
                return Err(format!("quoted pattern '{pattern}' (do not quote patterns in {POLICY_FILE})"));
            }
        }
        let dir_only = p.ends_with('/');
        while p.ends_with('/') {
            p.pop();
        }
        let (stripped, anchored) = strip_root_prefix(&p);
        let p = stripped.to_string();
        if p.is_empty() {
            return Err(format!("empty pattern '{pattern}'"));
        }
        if !builtin && p.split('/').any(|c| matches!(c, "" | "." | "..")) {
            return Err(format!("invalid path component in pattern '{pattern}'"));
        }
        let base = if anchored || p.contains('/') || p.starts_with("**") {
            p.clone()
        } else {
            format!("**/{p}")
        };
        let build = |g: &str| {
            GlobBuilder::new(g)
                .literal_separator(true)
                .backslash_escape(true)
                .case_insensitive(case_insensitive)
                .build()
                .map_err(|e| format!("bad pattern '{pattern}': {e}"))
        };
        Ok(Rule {
            pattern: pattern.trim().to_string(),
            grantees: Vec::new(),
            exact: build(&base)?,
            under: build(&format!("{base}/**"))?,
            tier,
            force,
            builtin,
            secret,
            names_vcs: names_vcs(pattern),
            names_scratch: names_scratch(pattern),
            dir_only,
        })
    }

    fn case_insensitive(&self) -> bool {
        case_insensitive(self.builtin, self.secret, &self.tier)
    }

    pub fn matches(&self, path: &VPath, is_dir: bool) -> bool {
        let s = &*crate::vpath::nfc(path.as_str());
        (self.exact.compile_matcher().is_match(s) && (!self.dir_only || is_dir)) || self.under.compile_matcher().is_match(s)
    }

    pub fn to_line(&self) -> String {
        if self.grantees.is_empty() {
            format_rule(&self.pattern, &self.tier, self.force)
        } else {
            format!("{:<24} {}", self.pattern, self.grantees.join(" "))
        }
    }
}

/// Filter candidate `.gitignore`-derived ignore patterns in O(R + N), dropping any invalid pattern or any pattern that matches an already-tracked file or directory (without built-in ignore rules interfering).
#[cfg(feature = "os")]
pub(crate) fn filter_safe_ignore_patterns(candidates: &[String], tracked_files: &[VPath], tracked_dirs: &[VPath]) -> Vec<String> {
    let mut valid = Vec::new();
    let mut builder = GlobSetBuilder::new();

    for pat in candidates {
        let parts = split_fields(&format!("{pat} ignore"));
        if parts.len() != 2 || parts[1] != "ignore" {
            continue;
        }
        let Ok(rule) = Rule::new(&parts[0], Tier::Ignored, false, false, false) else {
            continue;
        };
        if !rule_matches_sample(&rule) {
            continue;
        }
        valid.push((pat, rule.dir_only));
        builder.add(rule.exact);
        builder.add(rule.under);
    }

    if valid.is_empty() {
        return Vec::new();
    }
    let Ok(set) = builder.build() else {
        return Vec::new();
    };

    let mut hides_tracked = vec![false; valid.len()];
    let mut matches = Vec::new();
    let mut check_file_str = |s: &str| {
        set.matches_into(s, &mut matches);
        for &m in &matches {
            // Each rule contributes its exact glob followed by its descendant glob.
            if m % 2 == 1 || !valid[m / 2].1 {
                hides_tracked[m / 2] = true;
            }
        }
    };
    for vp in tracked_files {
        let s = crate::vpath::nfc(vp.as_str());
        check_file_str(&s);
        // Also check unwrapped `editor_artefact` base paths (up to `ARTEFACT_DEPTH`) because tracked backup files
        // like `build.log.old` inherit `Tier::Ignored` from their base name (`build.log`).
        let mut stack: Vec<(VPath, usize)> = vec![(vp.clone(), 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth >= ARTEFACT_DEPTH {
                continue;
            }
            let name = cur.file_name();
            if name.is_empty() {
                continue;
            }
            let Some(art) = editor_artefact(name) else { continue };
            let parent = cur.parent().unwrap_or_else(VPath::root);
            for base in art.bases {
                let bp = parent.join(&base);
                let bs = crate::vpath::nfc(bp.as_str());
                check_file_str(&bs);
                stack.push((bp, depth + 1));
            }
        }
    }
    for vp in tracked_dirs {
        let s = crate::vpath::nfc(vp.as_str());
        set.matches_into(&*s, &mut matches);
        for &m in &matches {
            hides_tracked[m / 2] = true;
        }
    }

    valid
        .into_iter()
        .zip(hides_tracked)
        .filter(|(_, hidden)| !hidden)
        .map(|((pat, _), _)| format!("{pat} ignore"))
        .collect()
}

pub fn format_rule(pattern: &str, tier: &Tier, force: bool) -> String {
    format!("{pattern:<24} {}", tier_keyword(tier, force))
}

/// The tier keyword as written in `.veilpolicy` (`public!`, `cloak ops`, …).
pub fn tier_keyword(tier: &Tier, force: bool) -> String {
    match tier {
        Tier::Public if force => "public!".to_string(),
        Tier::Public => "public".to_string(),
        Tier::Cloaked(s) => format!("cloak {s}"),
        Tier::Isolated => "isolate".to_string(),
        Tier::Ignored => "ignore".to_string(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    pub tier: Tier,
    pub allow_secrets: bool,
    /// Pattern of the deciding rule, if any.
    pub rule: Option<String>,
    /// True when the deciding rule was a Veil Hub access line (`folder/ group`) rather than a secret-tier rule.
    pub(crate) access_rule: bool,
    pub builtin_secret: bool,
    /// A user rule tried to make a built-in secret public without `public!`, and no later rule decided the path.
    pub blocked_exposure: bool,
    /// VCS metadata (`.git`, `.jj`, …), ignored by the engine (see [`BUILTIN_VCS_DIRS`]).
    pub builtin_vcs: bool,
    /// An editor scratch file ([`editor_artefact`]: `.x.swp`, `x~`, `#x#`, …), ignored by the engine, or an artefact that took an ignored built-in secret's or VCS metadata's protection. Only an `isolate` rule, or a `public!` rule whose own file name spells a scratch file (`*~ public!`), applies to a scratch file; lifting the ignore is a weakening (see [`weakens`]).
    pub builtin_artefact: bool,
    /// This path is an editor or backup artefact of `artefact_of` (in the same directory) and has that path's protection, which it would not have by its own rules: `rule` is the rule that decided the base.
    pub artefact_of: Option<VPath>,
    /// When the accepted policy prevents a weakening (see [`weakens`]), the tier and `allow_secrets` flag requested by the working copy's `.veilpolicy`.
    pub held_back: Option<(Tier, bool)>,
    /// May this path be sealed (a built-in secret file, or an editor/backup artefact of one, outside VCS metadata)?
    sealable: bool,
}

impl Classification {
    /// `public!`, `cloak ops`, …
    pub fn keyword(&self) -> String {
        tier_keyword(&self.tier, self.allow_secrets)
    }

    /// Did a policy change from `old` to `self` deliberately reclassify a file's sealing tier?
    /// Veil Hub folder access lines (`access_rule`) are visibility grants, not secret-tier rules,
    /// so adding, refining, or removing one never reclassifies a sealed file.
    pub(crate) fn reclassifies_from(&self, old: &Classification) -> bool {
        if self.tier == Tier::Public && !self.allow_secrets && (self.rule.is_none() || self.access_rule) {
            return old.tier != Tier::Public;
        }
        fn norm(c: &Classification) -> (&Tier, bool, Option<&str>) {
            let explicit_rule = if c.access_rule { None } else { c.rule.as_deref() };
            (&c.tier, c.allow_secrets, explicit_rule)
        }
        norm(self) != norm(old)
    }
}

/// A path kept under its accepted classification because the working copy's `.veilpolicy` would weaken its protection (see [`weakens`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldBack {
    pub path: VPath,
    /// Accepted classification, as a policy keyword (`isolate`, `cloak ops`).
    pub accepted: String,
    /// What the working copy's `.veilpolicy` wants (`public!`, …).
    pub wanted: String,
    /// A directory the accepted policy ignores (`.git/`, `target/`), held back as a whole: what is in it is not listed.
    pub dir: bool,
}

impl HeldBack {
    /// The path, with a `/` after a directory.
    pub fn shown_path(&self) -> String {
        match self.dir {
            true => format!("{}/", self.path),
            false => self.path.to_string(),
        }
    }
}

/// Does moving a path from the `accepted` classification to `current` weaken its protection? That is: isolated → cloaked or public, cloaked → public or to another scope (another audience), secret scanning turned off (`public` → `public!`), or an `ignore` lifted from a built-in secret, from VCS metadata or from an editor scratch file (other than to `isolate`). Moving to `isolate` or `ignore` never weakens anything: the file stays on this device either way. An editor or backup artefact of a protected file ([`editor_artefact`]) has that file's protection, so a policy that would publish it, or its base, weakens it too.
pub fn weakens(accepted: &Classification, current: &Classification) -> bool {
    tier_weakens(
        &accepted.tier,
        &current.tier,
        accepted.builtin_secret || accepted.builtin_vcs || accepted.builtin_artefact,
        current.allow_secrets && !accepted.allow_secrets,
    )
}

fn tier_weakens(accepted: &Tier, current: &Tier, protected_ignore: bool, scanning_disabled: bool) -> bool {
    match (accepted, current) {
        (_, Tier::Isolated | Tier::Ignored) => false,
        (Tier::Isolated, _) => true,
        (Tier::Ignored, _) => protected_ignore,
        (Tier::Cloaked(_), Tier::Public) => true,
        (Tier::Cloaked(a), Tier::Cloaked(c)) => a != c,
        (Tier::Public, Tier::Public) => scanning_disabled,
        (Tier::Public, Tier::Cloaked(_)) => false,
    }
}

#[derive(Clone, Debug)]
pub struct Policy {
    rules: Vec<Rule>,
    set: GlobSet,
    pub warnings: Vec<String>,
    /// The member's own edit of `.veilpolicy` could not be folded into the accepted policy and waits for `vl policy accept` (see [`working_copy_policy`]): some of what is held back may be the member's own change.
    pub own_edit_pending: bool,
    /// The policy the member accepted, if this one is guarded by it (see [`Policy::guarded_by`]).
    accepted: Option<Box<Policy>>,
    /// Its access lines: they decide the scope of `cloak rule` secrets.
    access: crate::hub::access::AccessPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self::builtin()
    }
}

impl Policy {
    pub fn builtin() -> Policy {
        Policy {
            rules: builtin_rules().0.clone(),
            set: GlobSet::empty(),
            warnings: vec![],
            own_edit_pending: false,
            accepted: None,
            access: Default::default(),
        }
    }

    pub fn parse(text: &str) -> Policy {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut policy = Self::builtin();
        for (n, line) in text.lines().enumerate() {
            let parts = split_fields(line);
            if parts.is_empty() {
                continue;
            }
            let at = format!("{POLICY_FILE}:{}", n + 1);
            let mut invalid = |why: String| {
                policy.warnings.push(format!("{at}: {why}; treating '{}' as isolate", parts[0]));
                (Tier::Isolated, false)
            };
            let mut grantees = Vec::new();
            let (tier, force) = match parts.get(1).map(String::as_str) {
                None => invalid("expected '<pattern> <tier>'".into()),
                Some(_) if is_access_line(&parts) => {
                    grantees = parts[1..].to_vec();
                    (Tier::Public, false)
                }
                Some("public") => (Tier::Public, false),
                Some("public!") => (Tier::Public, true),
                Some("cloak" | "cloaked") if parts.get(2).map(String::as_str) == Some(RULE_SCOPE) => {
                    (Tier::Cloaked(RULE_SCOPE.to_string()), false)
                }
                Some("cloak" | "cloaked") => {
                    let scope = parts.get(2).map(String::as_str).unwrap_or(DEFAULT_SCOPE);
                    match validate_scope_name(scope) {
                        Ok(()) => (Tier::Cloaked(scope.to_string()), false),
                        Err(VeilError::Policy(why)) => invalid(why),
                        Err(e) => invalid(e.to_string()),
                    }
                }
                Some("isolate" | "isolated" | "local") => (Tier::Isolated, false),
                Some("ignore" | "ignored") => (Tier::Ignored, false),
                Some(other) => invalid(format!("unknown tier '{other}'")),
            };
            if matches!(tier, Tier::Cloaked(_)) && !names_secret(&parts[0]) {
                policy.warnings.push(format!(
                    "{at}: `cloak` seals secret files only (.env, keys, ...): what '{}' names that is not a secret file is isolated (kept on this device); give folders access with `vl access`",
                    parts[0]
                ));
            }
            let isolate_cleaned = |policy: &mut Policy, why: &str| {
                let cleaned = clean_protective_pattern(&parts[0]);
                let mut r = Rule::new(&cleaned, Tier::Isolated, false, false, false)
                    .or_else(|_| Rule::new(&escape_literal(&cleaned), Tier::Isolated, false, false, false))
                    .unwrap_or_else(|_| Rule::new("**", Tier::Isolated, false, false, false).unwrap());
                policy.warnings.push(format!("{at}: {why}; treating '{cleaned}' as isolate"));
                r.pattern = cleaned;
                policy.rules.push(r);
            };
            match Rule::new(&parts[0], tier.clone(), force, false, false) {
                Ok(r) if tier != Tier::Public && !rule_matches_sample(&r) => {
                    isolate_cleaned(&mut policy, &format!("pattern '{}' matches no valid path", parts[0]));
                }
                Ok(mut r) => {
                    r.grantees = grantees;
                    policy.rules.push(r)
                }
                Err(e) if tier != Tier::Public => {
                    let literal = (!parts[0].chars().any(is_default_ignorable) && !has_unescaped_quote(&parts[0]))
                        .then(|| Rule::new(&escape_literal(&parts[0]), tier, force, false, false).ok())
                        .flatten();
                    match literal {
                        Some(mut r) => {
                            policy.warnings.push(format!("{at}: {e}; matching '{}' as a literal name", parts[0]));
                            r.pattern = parts[0].clone();
                            policy.rules.push(r);
                        }
                        None => isolate_cleaned(&mut policy, &e),
                    }
                }
                Err(e) => policy.warnings.push(format!("{at}: {e}")),
            }
        }
        policy.set = compile_set(&policy.rules[builtin_rules().0.len()..]);
        policy.access = crate::hub::access::AccessPolicy::parse(text);
        policy
    }

    /// Load `.veilpolicy` from the root of a tree or of a backend that is not the member's working copy (a symlink is followed, see [`read_policy_file`]). A policy file that cannot be read is an error: without the accepted policy there is nothing safe to fall back to. The member's own working copy goes through [`working_copy_policy`].
    pub fn load(fs: &dyn StorageBackend) -> Result<Policy> {
        Ok(match read_policy_file(fs)? {
            PolicyFile::File(b) | PolicyFile::Linked(b) => Self::parse(&String::from_utf8_lossy(&b)),
            PolicyFile::Absent => Self::builtin(),
            PolicyFile::Unavailable(why) => return Err(VeilError::Policy(format!("cannot read {POLICY_FILE}: {why}"))),
        })
    }

    /// [`Policy::load`] for a tree that came from someone else (a checkout target, a merge): a `.veilpolicy` that cannot be read there (a directory, a symlink, sealed for a scope this reader lacks: only a hostile or corrupt tree records one) never blocks the command. The policy the member last accepted (`accepted`, the text of [`ACCEPTED_POLICY`]; the built-in rules if none) applies instead, with a warning, which is returned too (and added to the policy's own [`Policy::warnings`]).
    pub fn load_or_accepted(fs: &dyn StorageBackend, accepted: Option<&[u8]>) -> Result<(Policy, Option<String>)> {
        Ok(match read_policy_file(fs)? {
            PolicyFile::File(b) | PolicyFile::Linked(b) => (Self::parse(&String::from_utf8_lossy(&b)), None),
            PolicyFile::Absent => (Self::builtin(), None),
            PolicyFile::Unavailable(why) => policy_fallback(accepted, &why),
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// This policy, except that wherever it [weakens] the classification `accepted` gives a path, `accepted`'s classification applies (with [`Classification::held_back`] set).
    pub fn guarded_by(mut self, accepted: Policy) -> Policy {
        self.accepted = Some(Box::new(accepted.unguarded()));
        self
    }

    /// The accepted policy guarding this one, if any.
    pub fn accepted(&self) -> Option<&Policy> {
        self.accepted.as_deref()
    }

    /// This policy's own rules, without the accepted policy guarding them.
    pub fn unguarded(mut self) -> Policy {
        self.accepted = None;
        self
    }

    /// This policy's parsed server access rules.
    pub fn access_policy(&self) -> &crate::hub::access::AccessPolicy {
        &self.access
    }

    fn rule_lines(&self) -> Vec<String> {
        self.rules.iter().filter(|r| !r.builtin).map(Rule::to_line).collect()
    }

    /// Do both policies have the same user rules (spacing and comments aside)?
    pub fn same_rules(&self, other: &Policy) -> bool {
        self.rule_lines() == other.rule_lines() && self.access.same_rules(&other.access)
    }

    /// Is this policy `accepted` without some of its `public!` rules, plus appended rules that only isolate or ignore? Neither can weaken any path's protection (see [`weakens`]): a path a removed `public!` rule decided was as exposed as it gets, and falls back to an earlier rule, provided no enclosing access rule gains scope or redirects `cloak rule`.
    pub fn only_adds_protection_to(&self, accepted: &Policy) -> bool {
        if access_widens_or_rescopes(&accepted.access, &self.access) {
            return false;
        }
        let mine: Vec<&Rule> = self.rules.iter().filter(|r| !r.builtin).collect();
        let multi_cloak_scope = {
            let mut first: Option<&str> = None;
            let mut multi = false;
            for r in &mine {
                if let Tier::Cloaked(s) = &r.tier {
                    if s == RULE_SCOPE {
                        multi = true;
                        break;
                    }
                    match first {
                        None => first = Some(s.as_str()),
                        Some(prev) if prev != s.as_str() => {
                            multi = true;
                            break;
                        }
                        Some(_) => {}
                    }
                }
            }
            multi
        };
        let mut i = 0;
        for r in accepted.rules.iter().filter(|r| !r.builtin) {
            if mine.get(i).is_some_and(|m| m.to_line() == r.to_line()) {
                i += 1;
            } else if r.tier == Tier::Public && r.force {
                if multi_cloak_scope {
                    return false;
                }
            } else {
                return false;
            }
        }
        mine[i..].iter().all(|r| matches!(r.tier, Tier::Isolated | Tier::Ignored))
    }

    pub fn classify(&self, path: &VPath, is_dir: bool) -> Classification {
        let c = self.classify_own(path, is_dir);
        if let Some(accepted) = &self.accepted {
            let a = accepted.classify_own(path, is_dir);
            if weakens(&a, &c) {
                return Classification {
                    held_back: Some((c.tier, c.allow_secrets)),
                    ..a
                };
            }
        }
        c
    }

    fn classify_own(&self, path: &VPath, is_dir: bool) -> Classification {
        self.classify_depth(path, is_dir, ARTEFACT_DEPTH)
    }

    /// The classification of a symlink at `path` (repository format 5): that of a file there (a link is a leaf, so directory-only rules such as `build/` do not match it, as in Git), except that a link spelling a VCS metadata directory (`.git`, `.jj`, `.hg`, `.svn`, a Git worktree's `.git -> …`) is that metadata, never recorded or written (see [`BUILTIN_VCS_DIRS`]).
    pub fn classify_link(&self, path: &VPath) -> Classification {
        let mut c = self.classify(path, false);
        if !c.builtin_vcs {
            if let Some(n) = vcs_metadata(path, true) {
                c.mark_vcs(n);
            }
        }
        c
    }

    pub(crate) fn classify_with_folding(&self, path: &VPath, is_dir: bool, folding: crate::vpath::NameFolding) -> Classification {
        if is_policy_path(path, folding) {
            return Classification::unmatched();
        }
        self.classify(path, is_dir)
    }

    fn classify_depth(&self, path: &VPath, is_dir: bool, depth: usize) -> Classification {
        if path.as_str() == POLICY_FILE {
            return Classification::unmatched();
        }
        let artefact = match is_dir {
            true => None,
            false => editor_artefact(path.file_name()),
        };
        let bases: Vec<(VPath, Classification)> = match artefact.as_ref().filter(|_| depth > 0) {
            Some(art) => {
                let dir = path.parent().unwrap_or_else(VPath::root);
                art.bases
                    .iter()
                    .map(|base| {
                        let bp = dir.join(base);
                        let b = self.classify_depth(&bp, false, depth - 1);
                        (bp, b)
                    })
                    .collect()
            }
            None => Vec::new(),
        };
        let base_sealable = bases.iter().any(|(_, b)| b.sealable);
        let mut c = self.classify_rules(path, is_dir, artefact.as_ref().and_then(|a| a.scratch), base_sealable);
        for (bp, b) in &bases {
            c.inherit(b, bp);
        }
        c
    }

    fn classify_rules(&self, path: &VPath, is_dir: bool, scratch: Option<&'static str>, base_sealable: bool) -> Classification {
        let mut c = Classification::unmatched();
        let name = crate::vpath::nfc(path.as_str());
        let (builtin, builtin_set) = builtin_rules();
        if !is_dir {
            if let Some(pk) = personal_key_name(&name) {
                if let Some(vcs) = vcs_metadata(path, false) {
                    let mut vc = Classification::unmatched();
                    vc.mark_vcs(vcs);
                    let user_offset = builtin.len();
                    let mut umatched = vec![false; self.rules.len() - user_offset];
                    for i in self.set.matches(&*name) {
                        let r = &self.rules[user_offset + i / 2];
                        if i % 2 == 1 || !r.dir_only {
                            umatched[i / 2] = true;
                        }
                    }
                    for (r, m) in self.rules[user_offset..].iter().zip(&umatched) {
                        if *m {
                            vc.apply(r);
                        }
                    }
                    if vc.builtin_vcs {
                        return vc;
                    }
                }
                c.builtin_secret = true;
                c.tier = Tier::Isolated;
                c.rule = Some(pk.to_string());
                return c;
            }
        }
        let hits = builtin_set.matches(&*name).into_iter().chain(self.set.matches(&*name).into_iter().map(|i| i + 2 * builtin.len()));
        let mut matched = vec![false; self.rules.len()];
        for i in hits {
            let r = &self.rules[i / 2];
            if i % 2 == 1 || !r.dir_only || is_dir {
                matched[i / 2] = true;
            }
        }
        let mut hit = self.rules.iter().zip(&matched).filter(|(_, m)| **m).map(|(r, _)| r).peekable();
        let secret_file = hit.peek().is_some_and(|r| r.builtin);
        while let Some(r) = hit.next_if(|r| r.builtin) {
            c.builtin_secret = r.secret;
            c.tier = r.tier.clone();
            c.rule = Some(r.pattern.clone());
        }
        if let Some(name) = vcs_metadata(path, is_dir) {
            c.mark_vcs(name);
        }
        if let Some(kind) = scratch {
            c.mark_scratch(kind);
        }
        for r in hit {
            c.apply(r);
        }
        if c.tier == Tier::Cloaked(RULE_SCOPE.to_string()) {
            c.tier = Tier::Cloaked(rule_scope(&self.access, &name));
        }
        c.sealable = (secret_file || base_sealable) && !c.builtin_vcs && !is_dir;
        if matches!(c.tier, Tier::Cloaked(_)) && !c.sealable && !is_dir {
            c.tier = Tier::Isolated;
        }
        c
    }

    /// Every scope that seals a secret at or below `only` (normalised narrowing paths, [`crate::hub::agent::within`]), decided by [`Policy::classify`] itself so the two cannot disagree (BUG-1567).
    pub fn scopes_within(&self, only: &[String]) -> std::collections::HashSet<String> {
        self.scopes_matching(only, |c| crate::hub::agent::within(only, c))
    }

    /// Every scope that seals a secret at a path `view` may read (within `only`, if any), plus `team` and the `rule-…` scopes of readable access lines when `only` is `None` (BUG-1853).
    pub fn scopes_for_view(
        &self,
        view: &crate::hub::access::View<'_>,
        only: Option<&[String]>,
    ) -> std::collections::HashSet<String> {
        let roots: Vec<String> = match only {
            Some(o) => o.to_vec(),
            None => self.access.rules.iter().filter(|r| view.read(&r.path)).map(|r| r.path.clone()).collect(),
        };
        let mut out = self.scopes_matching(&roots, |c| {
            only.is_none_or(|paths| crate::hub::agent::within(paths, c)) && view.within_narrowing(c) && view.read(c)
        });
        if only.is_none() {
            out.insert(DEFAULT_SCOPE.to_string());
            for r in &self.access.rules {
                if !r.names.is_empty() && view.read(&r.path) {
                    out.insert(rule_scope_of(&r.path));
                }
            }
        }
        out
    }

    fn scopes_matching(&self, roots: &[String], allow: impl Fn(&str) -> bool) -> std::collections::HashSet<String> {
        let mut out = std::collections::HashSet::new();
        if roots.is_empty() {
            return out;
        }
        // Check each witness as we generate it instead of storing every
        // combination of a directory and a candidate file name.
        let mut consider = |path: &str| {
            let Ok(vp) = VPath::new(path) else { return };
            if !vp.is_root() && allow(vp.as_str()) {
                if let Tier::Cloaked(scope) = self.classify(&vp, false).tier {
                    out.insert(scope);
                }
            }
        };
        for root in roots {
            consider(root);
        }
        let mut names: Vec<String> = builtin_rules().0.iter().flat_map(sample_patterns).collect();
        let mut dirs: Vec<String> = roots.iter().filter(|o| !seals_secret(o)).cloned().collect();
        let root_dirs = dirs.len();
        for r in &self.access.rules {
            if crate::hub::agent::within(roots, &r.path) && !dirs.contains(&r.path) {
                dirs.push(r.path.clone());
            }
        }
        for r in self.rules.iter().filter(|r| !r.builtin) {
            let mut pats = sample_patterns(r);
            let raw = r.pattern.trim().trim_matches('/').to_string();
            if !raw.is_empty() && !pats.contains(&raw) {
                pats.push(raw);
            }
            for sp in pats {
                if let Some(last) = sp.rsplit('/').next().filter(|s| !s.is_empty()) {
                    if !names.iter().any(|n| n == last) {
                        names.push(last.to_string());
                    }
                }
                let parts: Vec<&str> = sp.split('/').filter(|s| !s.is_empty()).collect();
                let mut paths = vec![sp.clone()];
                for o in &dirs[..root_dirs] {
                    for k in 0..parts.len() {
                        paths.push(format!("{o}/{}", parts[k..].join("/")));
                    }
                }
                for p in paths {
                    if r.dir_only {
                        if crate::hub::agent::within(roots, &p) && !dirs.contains(&p) {
                            dirs.push(p);
                        }
                    } else {
                        if let Some((parent, _)) = p.rsplit_once('/') {
                            if crate::hub::agent::within(roots, parent) && !dirs.iter().any(|d| d == parent) {
                                dirs.push(parent.to_string());
                            }
                        }
                        consider(&p);
                    }
                }
            }
        }
        for d in &dirs {
            for n in &names {
                consider(&format!("{d}/{n}"));
            }
        }
        out
    }
}

fn sample_patterns(rule: &Rule) -> Vec<String> {
    let (pat, _) = strip_root_prefix(rule.pattern.trim());
    let pat = pat.trim_end_matches('/');
    let mut out = Vec::new();
    // Always try both star spellings of each brace expansion. Spend a bounded
    // number of extra samples on classes, whose first member may be shadowed.
    let mut extra = 96; // Enough for every printable ASCII member of one class.
    for b in expand_braces(pat) {
        for empty_star in [false, true] {
            let samples = sample_glob(&b, empty_star, rule.case_insensitive(), 1 + extra);
            extra -= samples.len() - 1;
            for s in samples {
                if !s.is_empty() && !out.contains(&s) {
                    out.push(s);
                }
            }
            if !b.contains('*') {
                break;
            }
        }
    }
    out
}

// Expand only bounded lists of prefixes and alternatives. A long sequence of
// duplicate alternatives must not cause a traversal of their Cartesian product.
fn expand_braces(pat: &str) -> Vec<String> {
    const LIMIT: usize = 16;
    if !pat.contains('{') {
        return vec![pat.to_string()];
    }
    let mut stack = Vec::new();
    let mut paths = vec![String::new()];
    let mut chars = pat.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' => stack.push((std::mem::replace(&mut paths, vec![String::new()]), Vec::new())),
            ',' | '}' if !stack.is_empty() => {
                let (_, options) = stack.last_mut().unwrap();
                for path in paths.drain(..) {
                    if options.len() == LIMIT {
                        break;
                    }
                    if !options.contains(&path) {
                        options.push(path);
                    }
                }
                if c == ',' {
                    paths.push(String::new());
                    continue;
                }
                let (prefixes, options) = stack.pop().unwrap();
                if let [only] = options.as_slice() {
                    paths = prefixes;
                    for path in &mut paths {
                        path.push_str(only);
                    }
                    continue;
                }
                'combine: for prefix in prefixes {
                    for option in &options {
                        let path = format!("{prefix}{option}");
                        if !paths.contains(&path) {
                            paths.push(path);
                            if paths.len() == LIMIT {
                                break 'combine;
                            }
                        }
                    }
                }
            }
            _ => {
                for path in &mut paths {
                    path.push(c);
                }
                if c == '\\' {
                    if let Some(literal) = chars.next() {
                        for path in &mut paths {
                            path.push(literal);
                        }
                    }
                } else if c == '[' {
                    // Commas and braces inside a character class are literals.
                    let class = take_class(&mut chars);
                    for path in &mut paths {
                        path.push_str(&class);
                    }
                }
            }
        }
    }
    if stack.is_empty() { paths } else { vec![pat.to_string()] }
}

// The opening '[' was consumed. A leading ']' (after any negation) is literal.
fn take_class(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut text = String::new();
    text.extend(chars.next_if(|c| matches!(c, '!' | '^')));
    text.extend(chars.next());
    for c in chars.by_ref() {
        text.push(c);
        if c == ']' {
            break;
        }
    }
    text
}

fn sample_glob(pat: &str, empty_star: bool, case_insensitive: bool, limit: usize) -> Vec<String> {
    let mut paths = vec![String::with_capacity(pat.len())];
    let mut chars = pat.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(literal) = chars.next() {
                    for path in &mut paths {
                        path.push(literal);
                    }
                }
            }
            '*' => {
                let double = chars.next_if_eq(&'*').is_some();
                let slash = double && chars.next_if_eq(&'/').is_some();
                for path in &mut paths {
                    if slash {
                        if !empty_star {
                            path.push_str("x/");
                        }
                    } else if double && empty_star && path.ends_with('/') && chars.peek().is_none() {
                        path.pop();
                    } else if double || !empty_star || (path.is_empty() || path.ends_with('/')) && matches!(chars.peek(), None | Some('/')) {
                        path.push('x');
                    }
                }
            }
            '[' => {
                let class = take_class(&mut chars);
                let neg = class.starts_with(['!', '^']);
                let compiled = GlobBuilder::new(&format!("[{class}"))
                    .backslash_escape(true)
                    .case_insensitive(case_insensitive)
                    .build()
                    .ok()
                    .map(|g| g.compile_matcher());
                let mut choices = Vec::new();
                if let Some(m) = compiled {
                    // Preserve the preferred witness, then try the rest of the
                    // printable ASCII range and any literal non-ASCII members.
                    for ch in "xabcdefghijklmnopqrstuvwyz0123456789_-.~+=@,é".chars().chain(' '..='~').chain(class.chars()) {
                        if ch != '/' && !choices.contains(&ch) && m.is_match(ch.to_string()) {
                            choices.push(ch);
                            if choices.len() == limit {
                                break;
                            }
                        }
                    }
                }
                if choices.is_empty() {
                    choices.push(if neg { 'x' } else { class.chars().next().unwrap_or('x') });
                }
                if let [only] = choices.as_slice() {
                    for path in &mut paths {
                        path.push(*only);
                    }
                } else {
                    paths = paths.iter()
                        .flat_map(|path| choices.iter().map(move |ch| format!("{path}{ch}")))
                        .take(limit)
                        .collect();
                }
            }
            c => {
                for path in &mut paths {
                    path.push(if c == '?' { 'x' } else { c });
                }
            }
        }
    }
    paths
}

/// Does the pattern `pattern`, read as a path, name a built-in secret file (`.env`, `*.pem`, …)? A `cloak` line whose pattern does not is warned about (and `vl cloak` refuses it): it seals nothing.
pub fn names_secret(pattern: &str) -> bool {
    let name = crate::vpath::nfc(pattern.trim().trim_end_matches('/'));
    let (name, _) = strip_root_prefix(&name);
    builtin_rules().1.is_match(name)
}

/// May `path` be sealed by its own name (without descending from a parent's secret)? Decided by [`Policy::classify`] itself (built-in secret files and their [`editor_artefact`] copies) so the sealing rule and `vl upgrade` cannot disagree (BUG-1834).
pub fn seals_secret(path: &str) -> bool {
    static BUILTIN: std::sync::OnceLock<Policy> = std::sync::OnceLock::new();
    let name = path.trim().trim_end_matches('/');
    let (name, _) = strip_root_prefix(name);
    match VPath::new(name) {
        Ok(p) => BUILTIN.get_or_init(Policy::builtin).classify(&p, false).sealable,
        Err(_) => names_secret(path),
    }
}

/// Is a sealed file at `path`, under `scope`, one format 8 itself seals (`docs/FORMAT.md` §5)? Yes when the path may be sealed by its own name ([`seals_secret`]), or when its content descends from a secret: its object was a secret's before (`known`), a parent held a secret sealed at the same path (`sealed_in_a_parent(path)`: an edit after a rename), or a parent's secret of the same scope left its path in this snapshot (`moved_away(scope)`: a rename, which `vl` keeps sealed). Anything else sealed only the removed encryption of non-secret content wrote. `vl upgrade` and the server's push checks decide by this one rule (BUG-1055); each clause is asked only if the ones before it say no.
pub fn sealed_secret<E>(
    path: &str,
    scope: &str,
    known: bool,
    sealed_in_a_parent: impl FnOnce(&str) -> std::result::Result<bool, E>,
    moved_away: impl FnOnce(&str) -> std::result::Result<bool, E>,
) -> std::result::Result<bool, E> {
    Ok(seals_secret(path) || known || sealed_in_a_parent(path)? || moved_away(scope)?)
}

impl Classification {
    fn unmatched() -> Classification {
        Classification {
            tier: Tier::Public,
            allow_secrets: false,
            rule: None,
            access_rule: false,
            builtin_secret: false,
            blocked_exposure: false,
            builtin_vcs: false,
            builtin_artefact: false,
            artefact_of: None,
            held_back: None,
            sealable: false,
        }
    }

    fn mark_vcs(&mut self, name: &str) {
        self.tier = Tier::Ignored;
        self.allow_secrets = false;
        self.rule = Some(name.to_string());
        self.builtin_vcs = true;
    }

    fn mark_scratch(&mut self, kind: &str) {
        if self.builtin_secret || self.builtin_vcs {
            return;
        }
        self.tier = Tier::Ignored;
        self.allow_secrets = false;
        self.rule = Some(kind.to_string());
        self.builtin_artefact = true;
    }

    fn inherit(&mut self, base: &Classification, base_path: &VPath) {
        self.sealable |= base.sealable;
        let stronger = self.tier.inherits_from(&base.tier);
        if base.tier == Tier::Ignored && (stronger || self.tier == Tier::Ignored) {
            self.builtin_artefact |= base.builtin_secret || base.builtin_vcs || base.builtin_artefact;
        }
        if stronger {
            self.tier = base.tier.clone();
            self.allow_secrets = false;
            self.rule = base.rule.clone();
            self.access_rule = base.access_rule;
            self.blocked_exposure = false;
            self.builtin_secret = base.builtin_secret;
            self.artefact_of = Some(base.artefact_of.clone().unwrap_or_else(|| base_path.clone()));
        }
    }

    fn apply(&mut self, r: &Rule) -> bool {
        if self.builtin_vcs && !(r.force && r.names_vcs) {
            return false;
        }
        if self.builtin_artefact && !(r.tier == Tier::Isolated || (r.force && r.names_scratch)) {
            return false;
        }
        if r.tier == Tier::Public && self.builtin_secret && !r.force {
            self.blocked_exposure = r.grantees.is_empty() || r.grantees.iter().any(|g| g == "public");
            return false;
        }
        self.tier = r.tier.clone();
        self.allow_secrets = r.force;
        self.rule = Some(r.pattern.clone());
        self.access_rule = !r.grantees.is_empty();
        self.blocked_exposure = false;
        if r.force {
            self.builtin_secret = false;
            self.builtin_vcs = false;
            self.builtin_artefact = false;
        }
        true
    }
}

const FOLD_BUDGET: usize = 4_000_000;

fn shown(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn lcs(a: &[String], b: &[String]) -> Vec<(usize, usize)> {
    let (n, m) = (a.len(), b.len());
    let mut t = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[at(i, j)] = if a[i] == b[j] {
                t[at(i + 1, j + 1)] + 1
            } else {
                t[at(i + 1, j)].max(t[at(i, j + 1)])
            };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n && j < m {
        if a[i] == b[j] {
            out.push((i, j));
            i += 1;
            j += 1;
        } else if t[at(i + 1, j)] >= t[at(i, j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn positional_edit(
    accepted: &[String],
    parent: &[String],
    current: &[String],
    after: bool,
) -> std::result::Result<(Vec<String>, Option<String>), String> {
    if (accepted.len() + 1) * (parent.len() + 1) + (parent.len() + 1) * (current.len() + 1) > FOLD_BUDGET {
        return Err("the policies are too large to compare".into());
    }
    let mut in_accepted = vec![None; parent.len()];
    for (a, p) in lcs(accepted, parent) {
        in_accepted[p] = Some(a);
    }
    let mut hunks: Vec<(usize, usize, &[String])> = Vec::new();
    let (mut pi, mut ci) = (0, 0);
    for (pm, cm) in lcs(parent, current).into_iter().chain([(parent.len(), current.len())]) {
        if pm > pi || cm > ci {
            hunks.push((pi, pm, &current[ci..cm]));
        }
        (pi, ci) = (pm + 1, cm + 1);
    }
    let mut delete = vec![false; accepted.len()];
    let mut insert: Vec<Vec<String>> = vec![Vec::new(); accepted.len() + 1];
    let mut ambiguous = None;
    let mut k = 0;
    while k < hunks.len() {
        let mut group = vec![hunks[k]];
        while let Some(next) = hunks.get(k + 1) {
            let prev = group.last().expect("non-empty").1;
            if (prev..next.0).any(|i| in_accepted[i].is_some()) {
                break;
            }
            group.push(*next);
            k += 1;
        }
        k += 1;
        let (s, e) = (group[0].0, group.last().expect("non-empty").1);
        let lo = (0..s).rev().find_map(|i| in_accepted[i]).map_or(0, |a| a + 1);
        let hi = (e..parent.len()).find_map(|i| in_accepted[i]).unwrap_or(accepted.len());
        for &(hs, he, _) in &group {
            for a in (hs..he).filter_map(|i| in_accepted[i]) {
                delete[a] = true;
            }
        }
        let added: Vec<String> = group.iter().flat_map(|h| h.2.iter().cloned()).collect();
        if let Some(l) = added.iter().find(|l| (0..parent.len()).any(|i| in_accepted[i].is_none() && parent[i] == **l)) {
            return Err(format!("you moved or copied '{}', a rule of the change you have not accepted", shown(l)));
        }
        let removed: Vec<String> = (lo..hi).filter(|a| !delete[*a]).map(|a| accepted[a].clone()).collect();
        if added.is_empty() || added == removed {
            continue;
        }
        let at = match (removed.is_empty(), after) {
            (true, _) => lo,
            (false, after) => {
                ambiguous.get_or_insert_with(|| format!("you added '{}' where it removed '{}'", shown(&added[0]), shown(&removed[0])));
                match after {
                    true => (lo..hi).rev().find(|a| !delete[*a]).map_or(lo, |a| a + 1),
                    false => lo,
                }
            }
        };
        insert[at].extend(added);
    }
    let mut out = Vec::new();
    for (a, line) in accepted.iter().enumerate() {
        out.append(&mut insert[a]);
        if !delete[a] {
            out.push(line.clone());
        }
    }
    out.append(&mut insert[accepted.len()]);
    Ok((out, ambiguous))
}

type Applied = (Option<usize>, Classification);

fn access_grant<'a>(ap: &'a crate::hub::access::AccessPolicy, path: &str) -> (bool, &'a [String]) {
    ap.deciding(path)
        .map_or((false, &[][..]), |i| (ap.rules[i].public, ap.rules[i].names.as_slice()))
}

fn access_widens_or_rescopes(base: &crate::hub::access::AccessPolicy, next: &crate::hub::access::AccessPolicy) -> bool {
    let mut regions: Vec<&str> = vec![""];
    for r in base.rules.iter().chain(&next.rules) {
        if !regions.contains(&r.path.as_str()) {
            regions.push(&r.path);
        }
    }
    regions.into_iter().any(|path| {
        let (b_pub, b_names) = access_grant(base, path);
        let (n_pub, n_names) = access_grant(next, path);
        (n_pub && !b_pub)
            || n_names.iter().any(|n| !b_names.contains(n))
            || rule_scope(base, path) != rule_scope(next, path)
    })
}

fn verify_fold(accepted: &Policy, current: &Policy, folded: &Policy) -> std::result::Result<(), String> {
    let policies = [accepted, current, folded];
    let mut regions: Vec<&str> = vec![""];
    for p in &policies {
        for r in &p.access.rules {
            if !regions.contains(&r.path.as_str()) {
                regions.push(&r.path);
            }
        }
    }
    for &region in &regions {
        let (a_pub, a_names) = access_grant(&accepted.access, region);
        let (c_pub, c_names) = access_grant(&current.access, region);
        let (f_pub, f_names) = access_grant(&folded.access, region);
        if (f_pub && !a_pub && !c_pub) || f_names.iter().any(|n| !a_names.contains(n) && !c_names.contains(n)) {
            let where_at = if region.is_empty() { "the repository root" } else { region };
            return Err(format!(
                "next to the rules you accepted, your edit would widen access on '{where_at}' beyond both that policy and your own file"
            ));
        }
    }
    let mut universe: Vec<(String, bool)> = Vec::new();
    let mut has_bang: Vec<bool> = Vec::new();
    let lists: Vec<Vec<(usize, &Rule)>> = policies
        .iter()
        .map(|p| {
            p.rules
                .iter()
                .filter(|r| !r.builtin)
                .map(|r| {
                    let key = (r.pattern.clone(), r.case_insensitive());
                    let i = universe.iter().position(|u| *u == key).unwrap_or_else(|| {
                        universe.push(key);
                        has_bang.push(false);
                        universe.len() - 1
                    });
                    has_bang[i] |= r.force;
                    (i, r)
                })
                .collect()
        })
        .collect();
    let uses_rule_scope = lists.iter().flatten().any(|(_, r)| r.tier == Tier::Cloaked(RULE_SCOPE.to_string()));
    let scope_regions: &[&str] = if uses_rule_scope { &regions } else { &regions[..1] };
    let bangs: Vec<usize> = (0..universe.len()).filter(|i| has_bang[*i]).collect();
    let others: Vec<usize> = (0..universe.len()).filter(|i| !has_bang[*i]).collect();
    let candidates: Vec<Vec<Option<usize>>> = lists
        .iter()
        .map(|l| {
            let mut c: Vec<Option<usize>> = l.iter().filter(|(i, _)| !has_bang[*i]).map(|(i, _)| Some(*i)).collect();
            c.sort_unstable();
            c.dedup();
            c.insert(0, None);
            c
        })
        .collect();
    let longest = lists.iter().map(Vec::len).max().unwrap_or(0);
    let per_set = candidates.iter().map(Vec::len).product::<usize>() + 3 * (others.len() + 1) * (longest + 1) * (longest + 1);
    let sets = 1usize.checked_shl(bangs.len() as u32).filter(|_| bangs.len() < 24);
    const STATES: [(bool, bool, bool, bool); 8] = [
        (false, false, false, false),
        (false, false, false, true),
        (true, false, false, true),
        (false, true, false, false),
        (false, true, false, true),
        (true, true, false, true),
        (false, false, true, false),
        (false, false, true, true),
    ];
    match sets
        .and_then(|n| n.checked_mul(STATES.len()))
        .and_then(|n| n.checked_mul(per_set))
        .and_then(|n| n.checked_mul(scope_regions.len()))
    {
        Some(work) if work <= FOLD_BUDGET => {}
        _ => return Err("the policies have too many rules to check".into()),
    }
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct AbsClass {
        tier: Tier,
        allow_secrets: bool,
        builtin_secret: bool,
        builtin_vcs: bool,
        builtin_artefact: bool,
        sealable: bool,
    }
    impl AbsClass {
        fn of(c: &Classification) -> Self {
            Self {
                tier: c.tier.clone(),
                allow_secrets: c.allow_secrets,
                builtin_secret: c.builtin_secret,
                builtin_vcs: c.builtin_vcs,
                builtin_artefact: c.builtin_artefact,
                sealable: c.sealable,
            }
        }
        fn inherit(&self, base: &Self) -> Self {
            let mut out = self.clone();
            out.sealable |= base.sealable;
            let stronger = out.tier.inherits_from(&base.tier);
            if base.tier == Tier::Ignored && (stronger || out.tier == Tier::Ignored) {
                out.builtin_artefact |= base.builtin_secret || base.builtin_vcs || base.builtin_artefact;
            }
            if stronger {
                out.tier = base.tier.clone();
                out.allow_secrets = false;
                out.builtin_secret = base.builtin_secret;
            }
            out
        }
        fn weakens_to(&self, current: &Self) -> bool {
            tier_weakens(
                &self.tier,
                &current.tier,
                self.builtin_secret || self.builtin_vcs || self.builtin_artefact,
                current.allow_secrets && !self.allow_secrets,
            )
        }
    }
    let classify = |k: usize, list: &[(usize, &Rule)], member: &[bool], secret: bool, vcs: bool, scratch: bool, sealable: bool, region: &str| {
        let mut c = Classification::unmatched();
        if secret {
            c.tier = Tier::Isolated;
            c.builtin_secret = true;
        }
        if vcs {
            c.mark_vcs(".git");
        }
        if scratch {
            c.mark_scratch("*~");
        }
        let mut last = None;
        for (pos, (i, r)) in list.iter().enumerate() {
            if member[*i] && c.apply(r) {
                last = Some(pos);
            }
        }
        if c.tier == Tier::Cloaked(RULE_SCOPE.to_string()) {
            c.tier = Tier::Cloaked(rule_scope(&policies[k].access, region));
        }
        c.sealable = sealable && !c.builtin_vcs;
        if matches!(c.tier, Tier::Cloaked(_)) && !c.sealable {
            c.tier = Tier::Isolated;
        }
        (last, c)
    };
    let mut sample_rule: Vec<Option<&Rule>> = vec![None; universe.len()];
    for l in &lists {
        for &(i, r) in l {
            sample_rule[i].get_or_insert(r);
        }
    }
    let dir_bang_bits: usize = bangs
        .iter()
        .enumerate()
        .filter(|(_, &i)| sample_rule[i].is_some_and(|r| r.dir_only))
        .fold(0usize, |m, (bit, _)| m | (1usize << bit));
    let mut implies_others: Vec<Vec<usize>> = vec![Vec::new(); universe.len()];
    let mut implies_bangs: Vec<usize> = vec![0; universe.len()];
    for i in 0..universe.len() {
        let Some(ri) = sample_rule[i] else { continue };
        let Some(vp) = exact_anchored_file(ri) else { continue };
        let i_ci = ri.case_insensitive();
        for &d in &others {
            if d != i
                && sample_rule[d].is_some_and(|r| r.dir_only && (!i_ci || r.case_insensitive()) && r.matches(&vp, false))
            {
                implies_others[i].push(d);
            }
        }
        for (bit, &d) in bangs.iter().enumerate() {
            if d != i
                && sample_rule[d].is_some_and(|r| r.dir_only && (!i_ci || r.case_insensitive()) && r.matches(&vp, false))
            {
                implies_bangs[i] |= 1usize << bit;
            }
        }
    }
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct ReachKey {
        vcs: bool,
        scratch: bool,
        secret: bool,
        sealable: bool,
        dir_bangs: usize,
        last: [Option<usize>; 3],
        dir_any: [Option<usize>; 3],
        dir_nonpub: [Option<usize>; 3],
        dir_iso: [Option<usize>; 3],
        classes: [AbsClass; 3],
    }
    impl ReachKey {
        fn allows_same_dir(&self, other: &Self) -> bool {
            debug_assert_eq!(self.dir_bangs, other.dir_bangs);
            self.allows_dir_rules_of(other) && other.allows_dir_rules_of(self)
        }

        fn allows_dir_rules_of(&self, other: &Self) -> bool {
            let required = if self.vcs {
                return true;
            } else if self.scratch {
                other.dir_iso
            } else if self.secret {
                other.dir_nonpub
            } else {
                other.dir_any
            };
            (0..3).all(|k| self.last[k] >= required[k])
        }
    }

    fn latest(a: [Option<usize>; 3], b: [Option<usize>; 3]) -> [Option<usize>; 3] {
        std::array::from_fn(|i| a[i].max(b[i]))
    }

    type DirPos = (Option<usize>, Option<usize>, Option<usize>);
    let dir_pos_of: Vec<Vec<DirPos>> = lists
        .iter()
        .map(|l| {
            let mut v = vec![(None, None, None); universe.len()];
            for (pos, &(i, r)) in l.iter().enumerate() {
                if r.dir_only {
                    let e = &mut v[i];
                    e.0 = e.0.max(Some(pos));
                    if !(r.tier == Tier::Public && !r.force) {
                        e.1 = e.1.max(Some(pos));
                    }
                    if r.tier == Tier::Isolated {
                        e.2 = e.2.max(Some(pos));
                    }
                }
            }
            v
        })
        .collect();
    let mut member = vec![false; universe.len()];
    for &region in scope_regions {
        let mut reachable: std::collections::HashSet<ReachKey> = Default::default();
        for &(secret, vcs, scratch, sealable) in &STATES {
            for set in 0..sets.unwrap_or(0) {
                if bangs.iter().enumerate().any(|(bit, &i)| (set & (1 << bit) != 0) && (implies_bangs[i] & !set) != 0) {
                    continue;
                }
                let dir_mask = set & dir_bang_bits;
                for (bit, &i) in bangs.iter().enumerate() {
                    member[i] = set & (1 << bit) != 0;
                }
                let none: Vec<_> = lists
                    .iter()
                    .enumerate()
                    .map(|(k, l)| classify(k, l, &member, secret, vcs, scratch, sealable, region))
                    .collect();
                let mut single: Vec<Vec<Option<Applied>>> = vec![vec![None; universe.len()]; 3];
                for &e in &others {
                    member[e] = true;
                    for &d in &implies_others[e] {
                        member[d] = true;
                    }
                    for (k, l) in lists.iter().enumerate() {
                        single[k][e] = Some(classify(k, l, &member, secret, vcs, scratch, sealable, region));
                    }
                    for &d in &implies_others[e] {
                        member[d] = false;
                    }
                    member[e] = false;
                }
                let pick = |k: usize, rules: [Option<usize>; 3]| -> &Applied {
                    let mut best = &none[k];
                    for e in rules.into_iter().flatten() {
                        let s = single[k][e].as_ref().expect("computed for every atom without public!");
                        if s.0 > best.0 {
                            best = s;
                        }
                    }
                    best
                };
                for &a in &candidates[0] {
                    for &c in &candidates[1] {
                        for &f in &candidates[2] {
                            let rules = [a, c, f];
                            if rules.into_iter().flatten().any(|e| (implies_bangs[e] & !set) != 0) {
                                continue;
                            }
                            let (p0, p1, p2) = (pick(0, rules), pick(1, rules), pick(2, rules));
                            let (c0, c1, c2) = (&p0.1, &p1.1, &p2.1);
                            if weakens(c0, c2) && weakens(c1, c2) {
                                let rule = c2.rule.as_deref().map_or_else(|| "no rule".to_string(), |r| format!("rule '{r}'"));
                                return Err(format!(
                                    "next to the rules you accepted, your edit would leave {rule} deciding some paths more weakly \
                                     than both that policy and your own file do"
                                ));
                            }
                            let mut dir_any = [None; 3];
                            let mut dir_nonpub = [None; 3];
                            let mut dir_iso = [None; 3];
                            for e in rules.into_iter().flatten() {
                                for &idx in std::iter::once(&e).chain(&implies_others[e]) {
                                    for k in 0..3 {
                                        let (da, dn, di) = dir_pos_of[k][idx];
                                        dir_any[k] = dir_any[k].max(da);
                                        dir_nonpub[k] = dir_nonpub[k].max(dn);
                                        dir_iso[k] = dir_iso[k].max(di);
                                    }
                                }
                            }
                            reachable.insert(ReachKey {
                                vcs,
                                scratch,
                                secret,
                                sealable,
                                dir_bangs: dir_mask,
                                last: [p0.0, p1.0, p2.0],
                                dir_any,
                                dir_nonpub,
                                dir_iso,
                                classes: [AbsClass::of(c0), AbsClass::of(c1), AbsClass::of(c2)],
                            });
                        }
                    }
                }
            }
        }
        let mut by_bucket: std::collections::HashMap<usize, Vec<ReachKey>> = Default::default();
        for item in &reachable {
            by_bucket.entry(item.dir_bangs).or_default().push(item.clone());
        }
        let mut bases_by_bucket = by_bucket.clone();
        let mut inherit_work = 0usize;
        for _ in 0..ARTEFACT_DEPTH {
            let mut next_added: Vec<ReachKey> = Vec::new();
            for (&dir_b, own_list) in &by_bucket {
                let Some(base_list) = bases_by_bucket.get(&dir_b) else { continue };
                for own in own_list {
                    for base in base_list {
                        if (!own.sealable && base.sealable) || (own.vcs && !base.vcs) || !own.allows_same_dir(base) {
                            continue;
                        }
                        inherit_work += 1;
                        if inherit_work > FOLD_BUDGET {
                            return Err("the policies have too many rules to check".into());
                        }
                        let derived = [
                            own.classes[0].inherit(&base.classes[0]),
                            own.classes[1].inherit(&base.classes[1]),
                            own.classes[2].inherit(&base.classes[2]),
                        ];
                        if derived == own.classes {
                            continue;
                        }
                        if derived[0].weakens_to(&derived[2]) && derived[1].weakens_to(&derived[2]) {
                            return Err(
                                "next to the rules you accepted, your edit would leave an editor or backup artefact protected more weakly \
                                 than both that policy and your own file do"
                                    .into(),
                            );
                        }
                        let key = ReachKey {
                            vcs: own.vcs,
                            scratch: own.scratch,
                            secret: own.secret,
                            sealable: own.sealable | base.sealable,
                            dir_bangs: own.dir_bangs,
                            last: own.last,
                            dir_any: latest(own.dir_any, base.dir_any),
                            dir_nonpub: latest(own.dir_nonpub, base.dir_nonpub),
                            dir_iso: latest(own.dir_iso, base.dir_iso),
                            classes: derived,
                        };
                        if !reachable.contains(&key) {
                            next_added.push(key);
                        }
                    }
                }
            }
            if next_added.is_empty() {
                break;
            }
            bases_by_bucket.clear();
            for item in next_added {
                if reachable.insert(item.clone()) {
                    let b = item.dir_bangs;
                    by_bucket.entry(b).or_default().push(item.clone());
                    bases_by_bucket.entry(b).or_default().push(item);
                }
            }
        }
    }
    Ok(())
}

/// How an edit of `.veilpolicy` that a command made (in a `vl ws exec` sandbox or a mount, where the editor is not the member) relates to the recorded policy it started from (see [`command_edit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandEdit {
    /// Classifies no path more weakly than the recorded policy (the rules are the same, or only protect more, or the exhaustive check of `verify_fold` proves it): recorded and applied.
    Strengthens,
    /// Only inserts `cloak`, `isolate` or `ignore` rules (and drops `public!` ones). Such a rule weakens a path only where it overrides an earlier, stronger rule for it (`secret/a cloak team` after `secret/ isolate`, a cloak rule lifting `target/ ignore`), which the paths of the snapshot show: recorded unless one of them is held back.
    Adds,
    /// Anything else (a rule removed, moved or changed, a `public` rule added): it may weaken paths, existing or not, so it is held back.
    Weakens,
}

/// Classify the edit `recorded` → `edited` of `.veilpolicy` made by a command (see [`CommandEdit`]).
pub fn command_edit(recorded: &Policy, edited: &Policy) -> CommandEdit {
    if edited.same_rules(recorded) || edited.only_adds_protection_to(recorded) {
        return CommandEdit::Strengthens;
    }
    let rec: Vec<&Rule> = recorded.rules.iter().filter(|r| !r.builtin).collect();
    let mut i = 0;
    let mut only_inserts = true;
    for m in edited.rules.iter().filter(|r| !r.builtin) {
        while i < rec.len() && rec[i].to_line() != m.to_line() && rec[i].tier == Tier::Public && rec[i].force {
            i += 1;
        }
        if i < rec.len() && rec[i].to_line() == m.to_line() {
            i += 1;
        } else if m.tier == Tier::Public {
            only_inserts = false;
            break;
        }
    }
    only_inserts &= rec[i..].iter().all(|r| r.tier == Tier::Public && r.force)
        && !access_widens_or_rescopes(&recorded.access, &edited.access);
    if verify_fold(recorded, recorded, edited).is_ok() {
        return CommandEdit::Strengthens;
    }
    match only_inserts {
        true => CommandEdit::Adds,
        false => CommandEdit::Weakens,
    }
}

/// The accepted policy (`accepted`) with the member's own edit of `.veilpolicy` (`parent` → `current`, where `parent` is the policy the working copy was checked out with) folded in, as the text of a `.veilpolicy`. Exactly their edit: what the pending change (`accepted` → `parent`) did is not accepted with it.
pub fn fold_edit(accepted: &Policy, parent: &Policy, current: &Policy) -> std::result::Result<String, String> {
    let (acc, par, cur) = (accepted.rule_lines(), parent.rule_lines(), current.rule_lines());
    let mut why = String::new();
    for after in [true, false] {
        let (lines, ambiguous) = positional_edit(&acc, &par, &cur, after)?;
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        match verify_fold(accepted, current, &Policy::parse(&text)) {
            Ok(()) => return Ok(text),
            Err(e) => why = e,
        }
        match ambiguous {
            None => break,
            Some(place) if !after => why = format!("{place}, and in either order {why}"),
            Some(_) => {}
        }
    }
    Err(why)
}

fn edit_id(parent: &Policy, current: &Policy) -> String {
    let digest = |p: &Policy| {
        let h = blake3::hash(p.rule_lines().join("\n").as_bytes());
        h.to_hex()[..16].to_string()
    };
    format!("# vl: your edit {}..{}", digest(parent), digest(current))
}

fn fold_protection_only(accepted: &Policy, parent: &Policy, current: &Policy) -> String {
    let (acc, par, cur) = (accepted.rule_lines(), parent.rule_lines(), current.rule_lines());
    let kept: Vec<usize> = match (par.len() + 1) * (cur.len() + 1) > FOLD_BUDGET {
        true => Vec::new(),
        false => lcs(&par, &cur).into_iter().map(|(_, c)| c).collect(),
    };
    let protective = |l: &String| matches!(split_fields(l).get(1).map(String::as_str), Some("isolate" | "ignore"));
    let tail: Vec<String> = cur
        .iter()
        .enumerate()
        .filter(|(i, l)| !kept.contains(i) && protective(l))
        .map(|(_, l)| l.clone())
        .collect();
    let mut out = acc;
    if !out.ends_with(&tail) {
        out.extend(tail);
    }
    out.iter().map(|l| format!("{l}\n")).collect()
}

/// The largest policy file read through a symlink (a regular `.veilpolicy` is read whatever its size, like any file of the working copy).
pub const MAX_LINKED_POLICY: u64 = 1 << 20;

/// What is at `.veilpolicy` in a working copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyFile {
    /// Nothing.
    Absent,
    /// A regular file.
    File(Vec<u8>),
    /// A symlink (a dotfiles manager, `stow`, a monorepo's shared policy), followed to the regular file it leads to, inside or outside the repository. Its rules apply, but a change in it is never taken as the member's own edit (see [`working_copy_policy`]): the target can change by routes Veil does not see.
    Linked(Vec<u8>),
    /// Something that cannot be read as a policy (why): an unreadable file, a directory, a dangling or looping symlink, a FIFO. Never "no policy": snapshots fall back to the accepted policy.
    Unavailable(String),
}

/// Read `.veilpolicy` at the root of `fs`. Errors reading it are reported as [`PolicyFile::Unavailable`], never propagated: nothing in the working copy may fail a snapshot.
pub fn read_policy_file(fs: &dyn StorageBackend) -> Result<PolicyFile> {
    let folding = fs.name_folding();
    let path = if !folding.folds() {
        VPath::new(POLICY_FILE)?
    } else {
        let listing = match fs.list_dir_full(&VPath::root()) {
            Ok(l) => l,
            Err(e) if e.is_not_found() => return Ok(PolicyFile::Absent),
            Err(e) => return Ok(PolicyFile::Unavailable(e.to_string())),
        };
        match listing.policy_path(folding) {
            Ok(Some(path)) => path,
            Ok(None) => return Ok(PolicyFile::Absent),
            Err(reason) => return Ok(PolicyFile::Unavailable(reason)),
        }
    };
    match fs.read_through_link(&path, MAX_LINKED_POLICY) {
        Ok(Some((target, _)))
            if !std::path::Path::new(&target)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().to_lowercase().contains("veilpolicy")) =>
        {
            return Ok(PolicyFile::Unavailable(format!(
                "a symlink to {target}, whose name does not say it is a policy file; Veil only follows a link to a \
                 file named like `.veilpolicy`"
            )))
        }
        Ok(Some((_, b))) => return Ok(PolicyFile::Linked(b)),
        Ok(None) => {}
        Err(e) => return Ok(PolicyFile::Unavailable(e.to_string())),
    }
    Ok(match fs.metadata(&path) {
        Ok(None) => match fs.read_opt(&path) {
            Ok(None) => PolicyFile::Absent,
            Ok(Some(b)) => PolicyFile::File(b),
            Err(e) => PolicyFile::Unavailable(e.to_string()),
        },
        Ok(Some(m)) if m.kind == crate::vfs::NodeKind::Dir => PolicyFile::Unavailable("it is a directory".into()),
        Ok(Some(m)) if m.kind == crate::vfs::NodeKind::Symlink => PolicyFile::Unavailable("it is a symlink entry".into()),
        Ok(Some(_)) => match fs.read(&path) {
            Ok(b) => PolicyFile::File(b),
            Err(e) if e.is_not_found() => PolicyFile::Absent,
            Err(e) => PolicyFile::Unavailable(e.to_string()),
        },
        Err(e) => PolicyFile::Unavailable(e.to_string()),
    })
}

/// Device-local copy of the `.veilpolicy` the member of this working copy last accepted (in the repository's `.veil/`, never synced).
pub const ACCEPTED_POLICY: &str = ".veil/local/accepted-policy";

/// The accepted policy's text, if one was ever recorded.
pub fn load_accepted(local: &dyn StorageBackend) -> Result<Option<Vec<u8>>> {
    local.read_opt(&VPath::new(ACCEPTED_POLICY)?)
}

/// Record `text` (a `.veilpolicy`; empty for none) as the accepted policy.
pub fn save_accepted(local: &dyn StorageBackend, text: &[u8]) -> Result<()> {
    local.write(&VPath::new(ACCEPTED_POLICY)?, text)
}

/// The policy a snapshot of a working copy applies, and what to record as accepted once it is taken.
#[derive(Debug)]
pub struct WorkingCopyPolicy {
    /// The working copy's `.veilpolicy`, guarded by the accepted policy when it would weaken it.
    pub policy: Policy,
    /// New accepted-policy text to record ([`save_accepted`]).
    pub accept: Option<Vec<u8>>,
}

/// The working copy's `.veilpolicy`, guarded by the accepted one.
pub fn working_copy_policy(
    local: &dyn StorageBackend,
    fs: &dyn StorageBackend,
    parent_policy: Option<Option<&[u8]>>,
) -> Result<WorkingCopyPolicy> {
    let acc = load_accepted(local)?;
    let (text, own_edit) = match read_policy_file(fs)? {
        PolicyFile::File(t) => (t, parent_policy),
        PolicyFile::Linked(t) => {
            let mut wp = guarded_policy(acc, t, None);
            wp.policy.warnings.push(format!(
                "{POLICY_FILE} is a symlink: Veil applies the rules of the file it leads to, but records no change \
                 to it (history keeps the recorded version, so teammates do not get your edits), and a change there \
                 that weakens the policy you accepted on this device waits for `vl policy accept`. Replace the link \
                 with a copy to record and share the policy"
            ));
            return Ok(wp);
        }
        PolicyFile::Absent => {
            let mut wp = guarded_policy(acc, Vec::new(), None);
            if wp.policy.accepted().is_some_and(|a| !a.rule_lines().is_empty()) {
                wp.policy.warnings.push(format!(
                    "{POLICY_FILE} is missing: the policy you accepted on this device still applies (a deleted \
                     policy file never lifts protection). `vl restore {POLICY_FILE}` brings it back; \
                     `vl policy accept` accepts having none"
                ));
            }
            return Ok(wp);
        }
        PolicyFile::Unavailable(why) => {
            let (mut policy, what) = match (&acc, parent_policy) {
                (Some(a), _) => (Policy::parse(&String::from_utf8_lossy(a)), "the policy you accepted on this device"),
                (None, Some(Some(p))) => (Policy::parse(&String::from_utf8_lossy(p)), "the recorded version"),
                (None, _) => (Policy::builtin(), "the built-in rules only"),
            };
            policy.warnings.push(format!(
                "cannot read {POLICY_FILE} ({why}); until it is fixed, snapshots apply {what}"
            ));
            return Ok(WorkingCopyPolicy { policy, accept: None });
        }
    };
    Ok(guarded_policy(acc, text, own_edit))
}

fn guarded_policy(acc: Option<Vec<u8>>, text: Vec<u8>, parent_policy: Option<Option<&[u8]>>) -> WorkingCopyPolicy {
    let current = Policy::parse(&String::from_utf8_lossy(&text));
    let Some(acc) = acc else {
        return WorkingCopyPolicy {
            policy: current,
            accept: Some(text),
        };
    };
    let accepted = match acc == text {
        true => current.clone(),
        false => Policy::parse(&String::from_utf8_lossy(&acc)),
    };
    let take_all = || WorkingCopyPolicy {
        policy: current.clone(),
        accept: (acc != text).then(|| text.clone()),
    };
    if current.same_rules(&accepted) || current.only_adds_protection_to(&accepted) {
        return take_all();
    }
    let parent = parent_policy.map(|p| Policy::parse(&String::from_utf8_lossy(p.unwrap_or_default())));
    if let Some(parent) = parent.filter(|p| !p.same_rules(&current)) {
        if parent.same_rules(&accepted) {
            return take_all();
        }
        let id = edit_id(&parent, &current);
        let done = String::from_utf8_lossy(&acc).lines().next().and_then(|l| l.strip_prefix(&id)).map(str::to_string);
        let (pin, notice) = match done {
            Some(outcome) => (None, outcome.strip_prefix(" not applied: ").map(str::to_string)),
            None => match fold_edit(&accepted, &parent, &current) {
                Ok(text) => (Some(format!("{id} applied\n{text}")), None),
                Err(why) => (
                    Some(format!("{id} not applied: {why}\n{}", fold_protection_only(&accepted, &parent, &current))),
                    Some(why),
                ),
            },
        };
        let mut policy = current.guarded_by(pin.as_deref().map_or(accepted, Policy::parse));
        if let Some(why) = notice {
            policy.own_edit_pending = true;
            policy.warnings.push(format!(
                "your edit of {POLICY_FILE} was not applied to the policy you accepted on this device, because a change \
                 you have not accepted is pending: {why}. Until `vl policy accept`, files your edit exposes keep the \
                 protection you accepted (the `isolate`/`ignore` rules you added apply). Review with `vl policy show`"
            ));
        }
        return WorkingCopyPolicy {
            policy,
            accept: pin.map(String::into_bytes),
        };
    }
    WorkingCopyPolicy {
        policy: current.guarded_by(accepted),
        accept: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(p: &Policy, path: &str) -> Tier {
        p.classify(&VPath::new(path).unwrap(), false).tier
    }

    #[cfg(feature = "os")]
    #[test]
    fn ignore_import_checks_files_directories_and_backup_bases() {
        let candidates = ["notes/", "notes", "src/", "*.log", "build/", "cache/"].map(String::from);
        let files = ["notes", "src/app", "run.log.old", "README"].map(|p| VPath::new(p).unwrap());
        let dirs = [VPath::new("build").unwrap(), VPath::new("other").unwrap()];
        assert_eq!(filter_safe_ignore_patterns(&candidates, &files, &dirs), ["notes/ ignore", "cache/ ignore"]);
    }

    #[test]
    fn scopes_use_unshadowed_members_of_character_classes() {
        let p = Policy::parse(
            "src/ devs\nsrc/.env.[ab] cloak qa\nsrc/.env.a isolate\n\
             src/.env.[0-9][pq] cloak test\nsrc/.env.[0-8]? isolate\nsrc/.env.9p ignore\n",
        );
        assert_eq!(class(&p, "src/.env.a"), Tier::Isolated);
        assert_eq!(class(&p, "src/.env.b"), Tier::Cloaked("qa".into()));
        assert_eq!(class(&p, "src/.env.9q"), Tier::Cloaked("test".into()));
        let only = ["src".to_string()];
        let expected = std::collections::HashSet::from(["qa".to_string(), "test".to_string()]);
        let view = crate::hub::access::View::new(&p.access, false, |_, name| name == "devs");
        assert_eq!(p.scopes_within(&only), expected);
        assert_eq!(p.scopes_for_view(&view, Some(&only)), expected);
        assert!(p.scopes_for_view(&view, None).contains("qa"));
        let anon = crate::hub::access::View::anonymous(&p.access);
        assert!(p.scopes_for_view(&anon, Some(&only)).is_empty());
        let shadowed = Policy::parse("src/.env.[ab] cloak qa\nsrc/.env.[a-z] isolate\n");
        assert!(shadowed.scopes_within(&only).is_empty());
        let mixed = Policy::parse("src/.env.[ab] cloak qa\nsrc/.env.[ab] ignore\n");
        assert_eq!(class(&mixed, "src/.env.A"), Tier::Cloaked("qa".into()));
        assert!(mixed.scopes_within(&only).contains("qa"));
    }

    #[test]
    fn scopes_intersect_explicit_paths_and_view_narrowing() {
        let p = Policy::parse("src/.env cloak src\ndocs/.env cloak docs\nsrc2/.env cloak other\n");
        let view = crate::hub::access::View::admin(&p.access);
        let only = ["src".to_string()];
        let scopes = p.scopes_for_view(&view, Some(&only));
        assert_eq!(scopes, std::collections::HashSet::from(["src".to_string()]));
        let view = view.narrowed(Some(&["docs".into()]));
        assert!(p.scopes_for_view(&view, Some(&only)).is_empty());
    }

    #[test]
    fn brace_samples_stay_bounded_and_in_order() {
        assert_eq!(expand_braces("{a,{b,c}}{0,1}"), ["a0", "a1", "b0", "b1", "c0", "c1"]);
        assert_eq!(expand_braces(r"\{abc\}[{},]{x,y}"), [r"\{abc\}[{},]x", r"\{abc\}[{},]y"]);
        let samples = expand_braces(&"{a,b}".repeat(32));
        assert_eq!(samples.len(), 16);
        assert_eq!(samples[0], "a".repeat(32));
        assert_eq!(samples[15], format!("{}bbbb", "a".repeat(28)));
        assert_eq!(expand_braces(&"{a,a}".repeat(32)), ["a".repeat(32)]);
    }

    #[test]
    fn scopes_within_finds_a_scope_behind_a_negated_range_class() {
        let p = Policy::parse("src/ devs\nsrc/api/.env.[!a-z]  cloak neg\nsrc/api/.env.[!0-9a-z_]  cloak neg2\nsrc/api/.env.[b-d]  cloak pos\n");
        assert_eq!(class(&p, "src/api/.env.1"), Tier::Cloaked("neg".into()), "control: the secret inside is sealed under neg");
        assert_eq!(class(&p, "src/api/.env.c"), Tier::Cloaked("pos".into()), "control: the secret inside is sealed under pos");
        let got = p.scopes_within(&["src/api".to_string()]);
        for scope in ["neg", "neg2", "pos"] {
            assert!(got.contains(scope), "{scope}: {got:?}");
        }
    }

    #[test]
    fn scopes_within_matches_classify_inside_the_narrowing_only() {
        let text = format!(
            "{SYNCED_SECRETS_POLICY}\
             src/ devs\n\
             src/api/inner/ security\n\
             billing/ finance\n\
             src/api/**/.env.deep  cloak deep\n\
             src/{{api,web}}/.env.brace  cloak brace\n\
             src/*/x/.env.star  cloak star\n\
             deepdir/  cloak dirscope\n\
             src/api/.env.local  public!\n\
             src/api/.env.iso  isolate\n\
             src/api/.env.ign  ignore\n\
             src/tools/.env.out  cloak outside\n\
             src/api/.env.over  cloak over\n\
             src/api/.env.over  public!\n"
        );
        let p = Policy::parse(&text);
        let only = vec!["src/api".to_string()];
        let got = p.scopes_within(&only);
        let inside = [
            "src/api/.env",
            "src/api/inner/.env",
            "src/api/a/b/c/.env.deep",
            "src/api/.env.brace",
            "src/api/x/.env.star",
            "src/api/q/deepdir/.env",
        ];
        let mut want = std::collections::HashSet::new();
        for path in inside {
            match class(&p, path) {
                Tier::Cloaked(s) => {
                    want.insert(s);
                }
                t => panic!("{path} is not sealed: {t:?}"),
            }
        }
        for path in ["src/api/.env.local", "src/api/.env.iso", "src/api/.env.ign", "src/api/.env.over"] {
            assert!(!matches!(class(&p, path), Tier::Cloaked(_)), "{path} is not sealed");
        }
        assert_eq!(class(&p, "src/tools/.env.out"), Tier::Cloaked("outside".into()));
        for s in ["deep", "brace", "star", "dirscope"] {
            assert!(want.contains(s), "control: {s} seals a secret inside: {want:?}");
        }
        assert!(want.contains(&rule_scope_of("src")) && want.contains(&rule_scope_of("src/api/inner")), "{want:?}");
        assert_eq!(got, want, "exactly the scopes sealing a secret inside");
        assert!(!got.contains("outside") && !got.contains("over") && !got.contains(&rule_scope_of("billing")));
    }

    #[test]
    fn command_edits_are_judged_against_the_recorded_policy() {
        let rec = Policy::parse("target/ ignore\nsecret/ cloak team\ndocs/x.md public!\n");
        let kind = |text: &str| command_edit(&rec, &Policy::parse(text));
        assert_eq!(kind("# c\ntarget/ ignore\nsecret/ cloak team\ndocs/x.md public!\n"), CommandEdit::Strengthens);
        assert_eq!(kind("target/ ignore\nsecret/ cloak team\ndocs/x.md public!\nbuild/ ignore\n"), CommandEdit::Strengthens);
        assert_eq!(kind("target/ ignore\nsecret/ cloak team\n"), CommandEdit::Strengthens);
        assert_eq!(kind("secret/ cloak team\ntarget/ ignore\ndocs/x.md public!\n"), CommandEdit::Strengthens);
        assert_eq!(kind("target/ ignore\nsecret/ cloak team\ndocs/x.md public!\nsrc/ cloak team\n"), CommandEdit::Adds);
        for text in [
            "",
            "target/ ignore\ndocs/x.md public!\n",
            "target/ ignore\nsecret/ cloak team\ndocs/x.md public!\nsecret/** public!\n",
            "target/ ignore\nsecret/ cloak team\ndocs/x.md public!\n** public\n",
            "target/ ignore\nsecret/ cloak ops\ndocs/x.md public!\n",
            "target/ ignore\nsecret/ cloak team\nsecret/a.md public\ndocs/x.md public!\n",
        ] {
            assert_eq!(kind(text), CommandEdit::Weakens, "{text:?}");
        }
    }

    #[test]
    fn access_line_grantees_decide_equality_and_command_edits() {
        let forms = [
            "src/ public\n",
            "src/ public devs\n",
            "src/ public devs ops\n",
            "src/ finance\n",
            "src/ finance carol\n",
            "src/ carol finance\n",
            "src/ eng\n",
        ];
        for (i, a) in forms.iter().enumerate() {
            let pa = Policy::parse(a);
            assert!(pa.same_rules(&Policy::parse(&format!("  {}  # spacing\n", a.trim()))));
            for (j, b) in forms.iter().enumerate() {
                if i != j {
                    assert!(!pa.same_rules(&Policy::parse(b)), "{a:?} vs {b:?}");
                }
            }
        }

        let base = Policy::parse("src/ public\nsrc/secret/ ops\nbilling/ finance\nbilling/open/ public!\n** cloak rule\n");
        for wider in [
            "src/ public\nsrc/secret/ ops\nbilling/ public\nbilling/open/ public!\n** cloak rule\n",
            "src/ public\nsrc/secret/ ops\nbilling/ finance eng\nbilling/open/ public!\n** cloak rule\n",
            "src/ public devs\nsrc/secret/ ops\nbilling/ finance\nbilling/open/ public!\n** cloak rule\n",
            "src/ public\nbilling/ finance\nbilling/open/ public!\n** cloak rule\n",
            "src/ public\nsrc/secret/ ops\nbilling/ finance\n** cloak rule\n",
            "src/ finance\nsrc/secret/ ops\nbilling/ finance\nbilling/open/ public!\n** cloak rule\n",
        ] {
            let pw = Policy::parse(wider);
            assert!(!pw.only_adds_protection_to(&base), "only_adds_protection_to allowed {wider:?}");
            assert_eq!(command_edit(&base, &pw), CommandEdit::Weakens, "command_edit allowed {wider:?}");
        }
    }

    #[test]
    fn builtin_secrets_are_isolated() {
        let p = Policy::builtin();
        assert_eq!(class(&p, ".env"), Tier::Isolated);
        assert_eq!(class(&p, "svc/api/.env.production"), Tier::Isolated);
        assert_eq!(class(&p, "certs/server.pem"), Tier::Isolated);
        assert_eq!(class(&p, ".env.example"), Tier::Public);
        assert_eq!(class(&p, "src/main.rs"), Tier::Public);
        for f in [".npmrc", "web/.npmrc", ".netrc", ".pypirc"] {
            assert_eq!(class(&p, f), Tier::Isolated, "{f}");
        }
    }

    #[test]
    fn user_rules() {
        let p = Policy::parse(
            "secrets/  cloak ops\n*.log ignore\n.env public\nconfig/.env cloak\nfixtures/ public!\ntarget/ ignore\n",
        );
        assert_eq!(class(&p, "secrets/.env.db"), Tier::Cloaked("ops".into()));
        assert_eq!(class(&p, "secrets/db.yml"), Tier::Isolated);
        assert!(p.warnings.iter().any(|w| w.contains(".veilpolicy:1") && w.contains("seals secret files only")), "{:?}", p.warnings);
        assert!(!p.warnings.iter().any(|w| w.contains(".veilpolicy:4")), "config/.env is a secret file: {:?}", p.warnings);
        assert_eq!(class(&p, "a/b/x.log"), Tier::Ignored);
        let c = p.classify(&VPath::new(".env").unwrap(), false);
        assert_eq!(c.tier, Tier::Isolated, "plain `public` cannot expose a builtin secret");
        assert!(c.blocked_exposure);
        assert_eq!(class(&p, "config/.env"), Tier::Cloaked("team".into()));
        let f = p.classify(&VPath::new("fixtures/key.pem").unwrap(), false);
        assert_eq!(f.tier, Tier::Public);
        assert!(f.allow_secrets);
        assert_eq!(p.classify(&VPath::new("target").unwrap(), true).tier, Tier::Ignored);
        assert_eq!(class(&p, "target"), Tier::Public, "dir-only rule does not match a file");
    }

    #[test]
    fn escapes_and_fields() {
        let p = Policy::parse(&format!(
            "{} cloak\n{} isolate # comment\nissue\\#1.md ignore\n",
            escape_literal(".env.[prod]"),
            escape_literal("my notes.txt")
        ));
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert_eq!(class(&p, ".env.[prod]"), Tier::Cloaked("team".into()));
        assert_eq!(class(&p, ".env.p"), Tier::Isolated, "no longer a character class: only the built-in rule");
        assert_eq!(class(&p, "my notes.txt"), Tier::Isolated);
        assert_eq!(class(&p, "issue#1.md"), Tier::Ignored);
        assert_eq!(escape_field("a b#c\\#d*"), "a\\ b\\#c\\#d*");
    }

    #[test]
    fn protective_rules_ignore_case_exposing_rules_do_not() {
        let p = Policy::parse("secrets/.env.* cloak\nkeys/ isolate\nfixtures/ public!\nbuild/ ignore\n");
        assert_eq!(class(&p, "Secrets/.ENV.a"), Tier::Cloaked("team".into()));
        assert_eq!(class(&p, "KEYS/a"), Tier::Isolated);
        assert_eq!(class(&p, "Fixtures/a"), Tier::Public);
        assert!(!p.classify(&VPath::new("Fixtures/a").unwrap(), false).allow_secrets);
        assert!(p.classify(&VPath::new("fixtures/a").unwrap(), false).allow_secrets);
        assert_eq!(p.classify(&VPath::new("Fixtures/a.pem").unwrap(), false).tier, Tier::Isolated);
        assert_eq!(class(&p, "Build/a"), Tier::Public);
        assert_eq!(class(&p, ".Env.Example"), Tier::Isolated, "exceptions to secret rules stay exact");
        assert_eq!(class(&p, ".env.example"), Tier::Public);
    }

    fn w(a: &str, b: &str, path: &str) -> bool {
        let v = VPath::new(path).unwrap();
        weakens(&Policy::parse(a).classify(&v, false), &Policy::parse(b).classify(&v, false))
    }

    #[test]
    fn weakening() {
        assert!(w("", ".env public!\n", ".env"), "isolated → public");
        assert!(w("", ".env cloak\n", ".env"), "isolated → cloaked");
        assert!(!w("", ".env ignore\n", ".env"), "isolated → ignored stays local");
        assert!(w("s/.env cloak ops\n", "s/.env public!\n", "s/.env"), "cloaked → public");
        assert!(w("s/.env cloak ops\n", "s/.env cloak team\n", "s/.env"), "another audience");
        assert!(!w("s/.env cloak ops\n", "s/.env isolate\n", "s/.env"));
        assert!(w("", "t/ public!\n", "t/a"), "scanning turned off");
        assert!(!w("t/ public!\n", "", "t/a"));
        assert!(w("k/ ignore\n", "k/ public!\n", "k/server.pem"), "ignore lifted from a built-in secret");
        assert!(!w("k/ ignore\n", "k/ public!\n", "k/id_rsa"), "personal keys stay isolated under any rule");
        assert!(!w("build/ ignore\n", "", "build/out.txt"), "ignore lifted from an ordinary file");
        assert!(!w("", "x/.env.example cloak\n", "x/.env.example"), "public → cloaked strengthens");
        assert!(!w("", "x/ cloak\n", "x/a"), "public → isolated (a `cloak` line on what is not a secret) strengthens");
        let g = Policy::parse(".env public!\nsecrets/ public\n").guarded_by(Policy::parse("secrets/ cloak\n"));
        let e = g.classify(&VPath::new(".env").unwrap(), false);
        assert_eq!((e.tier.clone(), e.held_back.clone()), (Tier::Isolated, Some((Tier::Public, true))));
        assert_eq!(g.classify(&VPath::new("secrets/a").unwrap(), false).tier, Tier::Isolated, "the accepted `cloak` line keeps it local");
        assert_eq!(g.classify(&VPath::new("src/a").unwrap(), false).held_back, None);
    }

    #[test]
    fn policy_changes_that_cannot_weaken() {
        let p = Policy::parse;
        let acc = p("fixtures/ public!\nsecrets/ cloak\n# c\n");
        assert!(p("fixtures/   public!   # spacing\nsecrets/ cloak\n").same_rules(&acc));
        assert!(p("fixtures/ public!\nsecrets/ cloak\ndrafts/ isolate\nbuild/ ignore\n").only_adds_protection_to(&acc));
        assert!(p("secrets/ cloak\n").only_adds_protection_to(&acc), "a public! rule removed");
        assert!(!p("fixtures/ public!\n").only_adds_protection_to(&acc), "a cloak rule removed");
        assert!(!p("fixtures/ public!\nsecrets/ cloak\nx/ cloak\n").only_adds_protection_to(&acc));
        assert!(!p("fixtures/ public!\nsecrets/ cloak\n.env public!\n").only_adds_protection_to(&acc));
        let theirs = p(".env public!\nsecrets/ cloak\n");
        let mine = p(".env public!\nsecrets/ cloak\nnotes/ public!\n");
        let edited = p(&fold_edit(&acc, &theirs, &mine).unwrap());
        assert!(edited.same_rules(&p("fixtures/ public!\nsecrets/ cloak\nnotes/ public!\n")), "{:?}", edited.rule_lines());
        let mine = p(".env public!\n");
        let edited = p(&fold_edit(&p("secrets/ cloak\n"), &theirs, &mine).unwrap());
        assert!(edited.same_rules(&p("")), "the removed rule goes: {:?}", edited.rule_lines());
        assert!(fold_edit(&acc, &theirs, &mine).is_err());
    }

    #[test]
    fn vcs_metadata_is_ignored_at_any_depth() {
        let p = Policy::parse("** public\nsrc/ cloak\ntests/ public!\nkeep/ isolate\n");
        let c = |path: &str, dir: bool| p.classify(&VPath::new(path).unwrap(), dir);
        for (path, dir) in [
            (".git", true),
            (".git/HEAD", false),
            (".git", false),
            ("sub/.git", false),
            ("src/vendor/.git/config", false),
            ("tests/fixture/.git/objects/ab/cd", false),
            ("keep/.hg/store", false),
            (".jj", true),
            (".svn/entries", false),
            (".GIT/config", false),
            (".g\u{200C}it/config", false),
            (".git/k.pem", false),
        ] {
            let k = c(path, dir);
            assert_eq!((k.tier.clone(), k.builtin_vcs), (Tier::Ignored, true), "{path}");
        }
        assert_eq!(c(".hg", false).tier, Tier::Public, "only a .git file counts, not a .hg file");
        assert_eq!(c("a.git/x", false).tier, Tier::Public);
        assert_eq!(c("src/main.rs", false).tier, Tier::Isolated, "a `cloak` line on what is not a secret");
        let p = Policy::parse("fixtures/repo/.git/ public!\n**/.hg public!\n");
        let c = |path: &str| p.classify(&VPath::new(path).unwrap(), false);
        assert_eq!(c("fixtures/repo/.git/HEAD").tier, Tier::Public);
        assert!(!c("fixtures/repo/.git/HEAD").builtin_vcs);
        assert_eq!(c("x/.hg/store").tier, Tier::Public);
        assert_eq!(c(".git/HEAD").tier, Tier::Ignored);
        assert!(names_vcs("a/\\.git/") && names_vcs("**/.JJ") && !names_vcs("x.git") && !names_vcs("*"));
        assert!(w("", ".git public!\n", ".git/config"));
        assert!(!w("", ".git public\n", ".git/config"));
    }

    #[test]
    fn vcs_names() {
        for name in [".git", ".GIT", ".gIt", ".g\u{200C}it", "\u{FEFF}.git", ".git\u{200D}"] {
            assert_eq!(vcs_metadata_name(name), Some(".git"), "{name:?}");
        }
        for name in ["git", ".gitx", ".gi", "..git", ".gitkeep", ".github"] {
            assert_eq!(vcs_metadata_name(name), None, "{name:?}");
        }
        assert_eq!(vcs_metadata_name(".JJ"), Some(".jj"));
    }

    #[test]
    fn a_later_rule_settles_an_ignored_public_rule() {
        let c = |p: &str| Policy::parse(p).classify(&VPath::new("t.pem").unwrap(), false);
        assert!(c("t.pem public\n").blocked_exposure);
        let k = c("t.pem public\nt.pem public!\n");
        assert!(!k.blocked_exposure && k.allow_secrets && k.tier == Tier::Public);
        assert!(!c("t.pem public\nt.pem cloak\n").blocked_exposure);
        assert!(c("t.pem cloak\nt.pem public\n").blocked_exposure, "the ignored rule is the last one");
        assert!(!c("t.pem finance\n").blocked_exposure);
        assert!(!c("t.pem public\nt.pem finance alice\n").blocked_exposure, "the access line decides");
        assert!(c("t.pem finance public\n").blocked_exposure);
    }

    #[test]
    fn the_members_edit_is_folded_in_place() {
        let p = Policy::parse;
        let lines = |t: &str| p(t).rule_lines();
        let acc = p("notes/private.md isolate\n");
        let parent = p("notes/private.md isolate\n.env public!\n");
        let mine = p("notes/** public\nnotes/private.md isolate\n.env public!\n");
        let folded = fold_edit(&acc, &parent, &mine).unwrap();
        assert_eq!(p(&folded).rule_lines(), lines("notes/** public\nnotes/private.md isolate\n"));
        assert_eq!(p(&folded).classify(&VPath::new("notes/private.md").unwrap(), false).tier, Tier::Isolated);
        assert_eq!(fold_edit(&p(&folded), &parent, &mine).unwrap(), folded);
        let parent = p("a/ cloak\n.env public!\nb/ cloak\n");
        let mine = p("a/ cloak\n.env public!\nb/x public\nb/ cloak\n");
        let folded = fold_edit(&p("a/ cloak\nb/ cloak\n"), &parent, &mine).unwrap();
        assert_eq!(p(&folded).rule_lines(), lines("a/ cloak\nb/x public\nb/ cloak\n"));
        let acc = p("x/ cloak\ny/ public!\nz/ cloak\n");
        let folded = fold_edit(&acc, &p("x/ cloak\nz/ cloak\n"), &p("x/ cloak\nw/ isolate\nz/ cloak\n")).unwrap();
        assert_eq!(p(&folded).rule_lines(), lines("x/ cloak\ny/ public!\nw/ isolate\nz/ cloak\n"));
        let folded = fold_edit(&p("a/ isolate\n"), &p("a/ cloak\n"), &p("a/x public!\na/ cloak\n")).unwrap();
        assert_eq!(p(&folded).rule_lines(), lines("a/x public!\na/ isolate\n"));
        let err = fold_edit(&p("a/ isolate\n"), &p("a/ isolate\nb/ public!\nc/ cloak\n"), &p("a/ isolate\nc/ cloak\nb/ public!\n"))
            .unwrap_err();
        assert!(err.contains("moved"), "{err}");
        let acc = p("a/x isolate\n");
        let parent = p("a/x isolate\na/** isolate\n.env public!\n");
        let mine = p("a/** isolate\n.env public!\n");
        let err = fold_edit(&acc, &parent, &mine).unwrap_err();
        assert!(err.contains("more weakly"), "{err}");
        let mine = p("a/x isolate\na/** isolate\n.env public!\nb/ public!\nlogs/ ignore\n");
        let only = fold_protection_only(&acc, &parent, &mine);
        assert_eq!(p(&only).rule_lines(), lines("a/x isolate\nlogs/ ignore\n"));
        assert_eq!(fold_protection_only(&p(&only), &parent, &mine), only, "idempotent");
    }

    #[test]
    fn editor_artefact_names() {
        let a = |n: &str| editor_artefact(n).map(|a| (a.scratch.is_some(), a.bases));
        let v = |b: &[&str]| b.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(a(".id_ed25519.swp"), Some((true, v(&["id_ed25519", ".id_ed25519"]))));
        assert_eq!(a(".env.swo"), Some((true, v(&["env", ".env"]))));
        assert_eq!(a(".server.pem.SWN"), Some((true, v(&["server.pem", ".server.pem"]))));
        assert_eq!(a(".x.swa").map(|x| x.0), Some(true));
        assert_eq!(a(".x.swq"), None, "Vim stops at .swa");
        assert_eq!(a(".x.un~").map(|x| x.1[..2].to_vec()), Some(v(&["x", ".x"])));
        assert_eq!(a(".env.kate-swp"), Some((true, v(&["env", ".env"]))));
        assert_eq!(a(".env~"), Some((true, v(&[".env"]))));
        assert_eq!(a("notes.md.~12~"), Some((true, v(&["notes.md"]))));
        assert_eq!(a("#.env#"), Some((true, v(&[".env"]))));
        assert_eq!(a(".#.env"), Some((true, v(&[".env"]))));
        assert_eq!(a("id_rsa___jb_tmp___"), Some((true, v(&["id_rsa"]))));
        assert_eq!(a("id_rsa___jb_old___"), Some((true, v(&["id_rsa"]))));
        assert_eq!(a(".~lock.keys.ods#"), Some((true, v(&["keys.ods"]))));
        assert_eq!(a(".~LoCk.Kéys.ods#"), Some((true, v(&["Kéys.ods"]))));
        assert_eq!(a(".~locké#"), None);
        assert_eq!(class(&Policy::builtin(), ".~LOCK.notes.ods#"), Tier::Ignored);
        for (n, b) in [(".env.orig", ".env"), ("server.pem.bak", "server.pem"), ("s.yml.tmp", "s.yml"), ("k.BAK2", "k"), ("k.save.1", "k")] {
            assert_eq!(a(n), Some((false, v(&[b]))), "{n}");
        }
        for n in ["main.rs", "~", "#", "##", ".#", ".swp", "..swp", ".bak", "x.1", "v1.2.3", ".svg.icon", "a.swp", "x.bakery", "é.swp", ".é"] {
            assert_eq!(a(n), None, "{n}");
        }
        assert!(names_scratch("*~") && names_scratch("*.swp") && names_scratch("dir/.*.sw?") && names_scratch(".*.sw[a-p]") && names_scratch(r"\#*\#"));
        assert!(!names_scratch("*.bak") && !names_scratch("tests/") && !names_scratch("**"));
        for name in [".a.swp", ".a.un~", ".a.kate-swp", "a~", "#a#", ".#a", "a___jb_tmp___", "a___jb_old___", ".~lock.a#"] {
            let kind = editor_artefact(name).and_then(|a| a.scratch);
            assert!(kind.is_some_and(|k| SCRATCH_PATTERNS.contains(&k)), "{name}: {kind:?}");
        }
    }

    #[test]
    fn editor_artefacts_take_their_bases_protection() {
        let p = Policy::parse("notes/** public\nnotes/private.md isolate\nsecrets/ cloak ops\nx/ cloak team\nbuild.log ignore\n");
        let c = |path: &str| p.classify(&VPath::new(path).unwrap(), false);
        for path in [
            "deploy/.id_ed25519.swp",
            "deploy/.id_ed25519.swo",
            "deploy/.server.pem.swp",
            "deploy/.server.pem.un~",
            "deploy/id_ed25519~",
            ".env~",
            "#.env#",
            ".#.env",
            "a/b/.env.kate-swp",
            "id_rsa___jb_tmp___",
            "deploy/server.pem.bak",
            "deploy/id_ed25519.orig",
            "k/server.key.tmp",
            ".envrc.bak~",
            "notes/.private.md.swp",
            "notes/private.md~",
            "notes/#private.md#",
            "notes/private.md.orig",
        ] {
            let k = c(path);
            assert_eq!(k.tier, Tier::Isolated, "{path}: {k:?}");
            assert!(k.artefact_of.is_some() || path.contains(".env"), "{path}: {k:?}");
        }
        assert_eq!(c("notes/.private.md.swp").artefact_of, Some(VPath::new("notes/private.md").unwrap()));
        assert_eq!(c(".envrc.bak~").artefact_of, Some(VPath::new(".envrc").unwrap()), "unwrapped twice");
        assert_eq!(c("secrets/db.pem").tier, Tier::Cloaked("ops".into()));
        assert_eq!(c("secrets/db.pem.bak").tier, Tier::Cloaked("ops".into()));
        assert_eq!(c("secrets/db.yml").tier, Tier::Isolated);
        assert_eq!(c("secrets/db.yml.bak").tier, Tier::Isolated);
        assert_eq!(c("secrets/.db.pem.swp").tier, Tier::Ignored);
        assert_eq!(c("secrets/.db.pem.swp").rule.as_deref(), Some(".*.sw[a-p]"));
        assert_eq!(c("x/.db.pem.swp").tier, Tier::Ignored, "a plain cloak does not lift the scratch rule");
        let lifted = Policy::parse("secrets/ cloak ops\n*.sw? public!\nx/ cloak team\nx/*.bak cloak ops\n");
        let k = lifted.classify(&VPath::new("secrets/.db.pem.swp").unwrap(), false);
        assert_eq!(k.tier, Tier::Cloaked("ops".into()), "the base's scope, not public: {k:?}");
        assert_eq!(lifted.classify(&VPath::new("src/.main.rs.swp").unwrap(), false).tier, Tier::Public);
        let k = lifted.classify(&VPath::new("x/db.pem.bak").unwrap(), false);
        assert_eq!(k.tier, Tier::Cloaked("team".into()), "the base's scope, not the artefact's: {k:?}");
        assert_eq!(c("build.log.old").tier, Tier::Ignored);
        assert_eq!(c("src/.main.rs.swp").tier, Tier::Ignored);
        assert!(c("src/.main.rs.swp").builtin_artefact);
        assert_eq!(c("src/main.rs~").tier, Tier::Ignored);
        assert_eq!(c("src/main.rs.orig").tier, Tier::Public);
        assert_eq!(c("notes/a.md.bak").tier, Tier::Public);
        let p = Policy::parse("** public!\n.env* public!\n*~ public!\nnotes/x isolate\n");
        let k = p.classify(&VPath::new("notes/x~").unwrap(), false);
        assert_eq!(k.tier, Tier::Isolated, "{k:?}");
        assert_eq!(p.classify(&VPath::new(".env~").unwrap(), false).tier, Tier::Public, ".env itself is public! here");
        assert_eq!(p.classify(&VPath::new("src/a~").unwrap(), false).tier, Tier::Public, "*~ public! names scratch files");
        assert_eq!(Policy::parse("").classify(&VPath::new("x~").unwrap(), true).tier, Tier::Public);
    }

    #[test]
    fn publishing_an_artefact_is_a_weakening() {
        assert!(!w("", "*.swp public!\n", "deploy/.server.pem.swp"), "still isolated through its base");
        assert!(!w("", "*.pem public!\n", "deploy/.server.pem.swp"), "still an ignored scratch file");
        assert!(w("", "*.pem public!\n*.swp public!\n", "deploy/.server.pem.swp"), "published with its base");
        assert!(!w("", "id_ed25519 public!\n*.swp public!\n", "deploy/.id_ed25519.swp"), "personal key artefact stays isolated");
        assert!(w("", "*.swp public!\n", "src/.main.rs.swp"), "the scratch rule lifted");
        assert!(w("", "*.pem public!\n", "deploy/server.pem.bak"), "its base published");
        assert!(!w("", "id_ed25519 public!\n", "deploy/id_ed25519.bak"), "personal key backup stays isolated");
        assert!(w("s/ cloak ops\n", "s/ cloak team\n", "s/a.pem.bak"), "another audience");
        assert!(w("k/ ignore\n", "k/ public!\n", "k/server.pem.bak"), "ignore lifted from a built-in secret's artefact");
        assert!(!w("k/ ignore\n", "k/ public!\n", "k/.server.pem.swp"), "the scratch rule still ignores it");
        assert!(!w("", "*.swp isolate\n", "src/.main.rs.swp"));
        assert!(!w("", "notes/ isolate\n", "notes/a.md.bak"), "strengthening");
        let g = Policy::parse("*.pem public!\n*.swp public!\n").guarded_by(Policy::parse(""));
        let k = g.classify(&VPath::new("deploy/.server.pem.swp").unwrap(), false);
        assert_eq!((k.tier, k.held_back), (Tier::Isolated, Some((Tier::Public, true))));
    }

    #[test]
    fn personal_private_keys_never_leave_isolated_tier() {
        for key in ["id_ed25519", "id_rsa", "id_ecdsa", "id_dsa", "ID_ED25519", "id_\u{200c}rsa"] {
            for prefix in ["", ".ssh/", "deploy/keys/"] {
                let path = VPath::new(&format!("{prefix}{key}")).unwrap();
                for line in [
                    "",
                    "* cloak team\n",
                    "** cloak rule\n",
                    "* public!\n",
                    "* public\n",
                    "* ignore\n",
                    "deploy/ finance\n** cloak rule\n",
                    "id_ed25519 cloak team\nid_rsa public!\nid_ecdsa ignore\nid_dsa public!\n",
                ] {
                    let pol = Policy::parse(line);
                    assert_eq!(pol.classify(&path, false).tier, Tier::Isolated, "{path} under {line:?}");
                    assert_eq!(pol.classify_link(&path).tier, Tier::Isolated, "symlink {path} under {line:?}");
                }
            }
        }
    }

    #[test]
    fn a_refused_fold_says_the_members_edit_is_pending() {
        let (local, fs) = (crate::MemoryBackend::new(), crate::MemoryBackend::new());
        save_accepted(&local, b"a/x isolate\n").unwrap();
        fs.write(&VPath::new(POLICY_FILE).unwrap(), b"a/** isolate\n.env public!\n").unwrap();
        let parent = b"a/x isolate\na/** isolate\n.env public!\n";
        let wp = working_copy_policy(&local, &fs, Some(Some(parent))).unwrap();
        assert!(wp.policy.own_edit_pending);
        let wp = working_copy_policy(&local, &fs, None).unwrap();
        assert!(!wp.policy.own_edit_pending, "nothing of the member's is pending");
    }

    #[test]
    fn invalid_rules_fail_safe() {
        let p = Policy::parse("a/ cloak local\nb/ cloak embargo/x\nc/ Clok\nd/\ne[ cloak\nf[ public!\n");
        for path in ["a/x", "b/x", "c/x", "d/x"] {
            assert_eq!(class(&p, path), Tier::Isolated, "{path}: {:?}", p.warnings);
        }
        assert_eq!(class(&p, "e["), Tier::Isolated, "a bad glob still protects its literal name (isolated: not a secret file)");
        assert_eq!(class(&p, "f[/k.pem"), Tier::Isolated, "an invalid exposing rule is dropped");
        assert_eq!(p.warnings.len(), 7, "{:?}", p.warnings);
        let p = Policy::parse(".env.x[ cloak\n");
        assert_eq!(class(&p, ".env.x["), Tier::Cloaked("team".into()), "a bad glob still seals its literal secret name");
    }

    #[test]
    fn protective_rules_match_expected_paths() {
        for (pat, hit, miss) in [
            ("/private/", "private/file", Some("src/private/file")),
            ("private", "src/private", Some("src/private2")),
            ("private/*", "private/a", Some("other/private/a")),
            ("private/**", "private/a/b", Some("other/private/a")),
            ("src/**", "src/a/b", Some("src2/a")),
            ("PRIVATE/", "dir/private/a", Some("private")),
            ("**/private/", "a/b/private/file", Some("public/file")),
            ("a/**/b", "a/x/y/b", Some("a/x/c")),
            ("**", "a/b", None),
            ("./private/", "private/file", Some("src/private/file")),
            ("./private/notes.txt", "private/notes.txt", Some("private/notes.md")),
            ("{a,b}/*.env", "b/app.env", Some("c/app.env")),
            ("[a-z]*.pem", "cert.pem", Some("1cert.pem")),
            ("[!0-9]*.key", "server.key", Some("1server.key")),
        ] {
            let line = format!("{pat} isolate\n");
            let p = Policy::parse(&line);
            assert!(p.warnings.is_empty(), "{pat}: {:?}", p.warnings);
            let c = p.classify(&VPath::new(hit).unwrap(), false);
            assert_eq!(c.tier, Tier::Isolated, "{pat} on {hit}");
            assert_eq!(c.rule.as_deref(), Some(pat), "{hit}");
            if let Some(miss) = miss {
                let c = p.classify(&VPath::new(miss).unwrap(), false);
                assert_ne!(c.rule.as_deref(), Some(pat), "{miss}");
                assert_eq!(c.tier, class(&Policy::builtin(), miss), "{pat} on {miss}");
            }
        }
        let p = Policy::parse("src/** cloak rule\n");
        assert_eq!(p.warnings.len(), 1, "only the non-secret cloak note: {:?}", p.warnings);
        let r = p.rules.iter().find(|r| !r.builtin).unwrap();
        assert_eq!(r.tier, Tier::Cloaked(RULE_SCOPE.into()));
        assert_eq!(class(&p, "src/.env"), Tier::Cloaked(DEFAULT_SCOPE.into()));
        assert_eq!(class(&p, "other/.env"), Tier::Isolated);
    }
}
