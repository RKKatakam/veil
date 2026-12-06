//! One-way Git → Veil repository import.
//!
//! Reads a local Git repository (working tree, bare repository, or bundle) or a
//! remote Git URL via the `git` CLI and converts its commit DAG, trees, blobs,
//! symlinks, branches, and lightweight/annotated tags into native Veil objects
//! inside a single atomic transaction.
//!
//! # Security invariants
//!
//! * **One-way only:** Veil never exports to Git, never colocates `.git` with
//!   `.veil`, and never creates Git-format objects or patches.
//! * **Secret protection:** every imported file and symlink is classified under
//!   Veil's policy (the repository's accepted `.veilpolicy`, or Veil's default
//!   [`SYNCED_SECRETS_POLICY`] on a fresh import — never an unaccepted
//!   `.veilpolicy` coming from the untrusted Git repository). Personal private
//!   keys (`id_rsa`, `*.pem`, …) stay isolated and never enter Veil snapshots;
//!   shared secrets (`.env`, …) are encrypted under their scope key; public
//!   files are secret-scanned and quarantined on any hit.
//! * **Safe Git invocation:** every `git` command disables hooks, fsmonitor,
//!   autocrlf, and `ext::` remote helpers, and separates positional arguments
//!   with `--` so hostile paths or URLs cannot inject flags.
//! * **Repeatable pulls:** the local commit map (`.veil/local/git-import.json`,
//!   device-local and never pushed) lets a team re-run `vl import git` during a
//!   cutover to pull only newly added Git commits with exact DAG continuity.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use serde::{Deserialize, Serialize};

use crate::{
    commands::validate_tag_name,
    crypto::{domains::GIT_CHANGE_ID, random_bytes},
    error::{Result, VeilError},
    id::{ChangeId, ObjectId},
    keychain::validate_scope_name,
    object::{validate_entry_name, EntryKind, Snapshot, Text, Tree, TreeEntry, Visibility},
    oplog::Tag,
    policy::{Policy, Tier, ACCEPTED_POLICY, POLICY_FILE, SYNCED_SECRETS_POLICY},
    repo::Repo,
    secrets,
    store::ObjectStore,
    tag_object::{Atag, MAX_TAGGER, MAX_TAG_MESSAGE},
    transaction::dedup_parents,
    tree::MAX_TREE_DEPTH,
    vfs::check_link_target,
    vpath::VPath,
};

/// Device-local file holding the Git → Veil commit map for repeatable one-way
/// pulls. Never recorded in snapshots and never pushed to a Veil server.
pub const GIT_IMPORT_STATE: &str = ".veil/local/git-import.json";

/// Schema version of [`GitImportState`].
pub const GIT_IMPORT_STATE_VERSION: u32 = 1;

/// Maximum metadata object (commit, tree, or annotated tag) size accepted from
/// `git cat-file --batch` (64 MiB), guarding against hostile repositories.
const MAX_META_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum single blob size accepted from `git cat-file --batch` (512 MiB).
const MAX_BLOB_BYTES: usize = 512 * 1024 * 1024;

/// Options controlling a one-way Git import.
#[derive(Clone, Debug)]
pub struct GitImportOptions {
    /// Only import these Git branch names (`refs/heads/<name>`). Empty means
    /// all branches (or `HEAD` when detached with no branches).
    pub branches: Vec<String>,
    /// Import Git tags (`refs/tags/*`). Annotated Git tags become Veil release
    /// tags (`veil:atag`); lightweight tags become plain Veil tags.
    pub import_tags: bool,
    /// Human-readable (redacted) source label recorded in the op-log
    /// description and in [`GIT_IMPORT_STATE`]. When `None`, derived from
    /// `git_dir`.
    pub source_label: Option<String>,
}

impl Default for GitImportOptions {
    fn default() -> Self {
        Self {
            branches: Vec::new(),
            import_tags: true,
            source_label: None,
        }
    }
}

/// Persistent device-local mapping kept in `.veil/local/git-import.json` so
/// `vl import git` can be re-run incrementally during a cutover.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GitImportState {
    pub version: u32,
    /// Redacted source path or URL used on the last import.
    pub source: String,
    /// Imported Git commit OID (lowercase hex) → Veil snapshot [`ObjectId`].
    #[serde(default)]
    pub commits: BTreeMap<String, ObjectId>,
    /// Last imported Git ref (`refs/heads/...` or `refs/tags/...`) → Git OID.
    #[serde(default)]
    pub refs: BTreeMap<String, String>,
    /// Veil tag name used for each Git ref (records disambiguations such as
    /// `tags/<name>` when a branch and tag share a name).
    #[serde(default)]
    pub tag_names: BTreeMap<String, String>,
}

/// Summary returned by [`import_git`].
#[derive(Clone, Debug, Default)]
pub struct GitImportReport {
    /// New Git commits imported as Veil snapshots in this run.
    pub commits_imported: usize,
    /// Previously imported Git commits reused from the local commit map.
    pub commits_reused: usize,
    /// Veil branch tags created or moved: `(veil_name, target, moved_backwards)`.
    pub branches_updated: Vec<(String, ObjectId, bool)>,
    /// Veil tags created or moved from `refs/tags/*`: `(veil_name, target, annotated)`.
    pub tags_updated: Vec<(String, ObjectId, bool)>,
    /// Default branch detected from Git `HEAD` (when its commit was imported),
    /// `(name, target)`.
    pub default_branch: Option<(String, ObjectId)>,
    /// Secret files encrypted under Veil's policy: `path → scope`.
    pub cloaked: BTreeMap<String, String>,
    /// Personal keys / isolated files omitted from snapshots: `path → reason`.
    pub isolated: BTreeMap<String, String>,
    /// Files quarantined by the secret scanner (never stored plaintext):
    /// `path → (rule, redacted_excerpt)`.
    pub quarantined: BTreeMap<String, (String, String)>,
    /// Other skipped entries (submodules, `.veil` aliases, VCS dirs, non-UTF-8
    /// names, invalid symlinks, missing cloak keys): `path → reason`.
    pub skipped: BTreeMap<String, String>,
    /// Non-fatal warnings (invalid ref names, tag/branch collisions, non-commit
    /// tags, etc.).
    pub warnings: Vec<String>,
}

/// A resolved Git repository ready to be read by [`import_git`].
///
/// For local Git repositories this points directly at the existing `.git`
/// directory (zero copying). For remote URLs or Git bundles this holds a
/// private (`0700`) temporary bare clone that is removed automatically on drop.
pub struct GitSource {
    git_dir: PathBuf,
    _temp_dir: Option<TempDirGuard>,
    redacted: String,
}

impl GitSource {
    /// Path to the Git directory (`--git-dir`).
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// Credential-redacted source string suitable for display and persistence.
    pub fn redacted_source(&self) -> &str {
        &self.redacted
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_private_temp_dir(prefix: &str) -> Result<TempDirGuard> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let suffix = hex::encode(random_bytes::<12>());
        let dir = base.join(format!("{prefix}-{suffix}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => return Ok(TempDirGuard(dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(VeilError::Io {
                    path: dir.display().to_string(),
                    source: e,
                })
            }
        }
    }
    Err(VeilError::repo("could not create a temporary directory for Git import"))
}

/// Strip embedded password/token credentials from a Git URL so secrets never
/// enter output, errors, the operation log, or `.veil/local/git-import.json`.
pub fn redact_git_url(source: &str) -> String {
    let Some(scheme_end) = source.find("://") else {
        return source.to_string();
    };
    let rest = &source[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at) = authority.rfind('@') else {
        return source.to_string();
    };
    let userinfo = &authority[..at];
    let host = &authority[at + 1..];
    let tail = &rest[authority_end..];
    let scheme = &source[..scheme_end + 3];
    match userinfo.find(':') {
        Some(colon) => format!("{scheme}{}:<redacted>@{host}{tail}", &userinfo[..colon]),
        None => format!("{scheme}<redacted>@{host}{tail}"),
    }
}

/// Derive a default destination directory name from a Git path or URL
/// (e.g. `https://github.com/org/app.git` → `app`, `/tmp/my-repo/` → `my-repo`).
pub fn default_dest_name(source: &str) -> Option<String> {
    let trimmed = source.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return None;
    }
    // Strip query/fragment if URL-like.
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim_end_matches(['/', '\\']);
    // Split on '/' or ':' (for SCP-style git@host:org/repo.git).
    let leaf = without_query.rsplit(['/', '\\', ':']).next()?;
    let name = leaf
        .strip_suffix(".git")
        .or_else(|| leaf.strip_suffix(".bundle"))
        .unwrap_or(leaf);
    if name.is_empty() || name == "." || name == ".." || name.contains('\0') {
        return None;
    }
    Some(name.to_string())
}

/// Deterministic Veil [`ChangeId`] derived from a Git commit OID.
pub fn derived_change_id(git_oid: &str) -> ChangeId {
    let h = blake3::derive_key(GIT_CHANGE_ID, git_oid.as_bytes());
    ChangeId(h[..16].try_into().expect("16 bytes"))
}

fn git_cmd() -> Command {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.autocrlf=false",
        "-c",
        "protocol.ext.allow=never",
    ]);
    cmd
}

fn map_git_spawn_err(err: std::io::Error) -> VeilError {
    if err.kind() == std::io::ErrorKind::NotFound {
        VeilError::repo("`git` is not installed or not on PATH; `vl import git` requires git to read Git repositories")
    } else {
        VeilError::Io { path: "git".into(), source: err }
    }
}

fn scrub_stderr(stderr: &[u8], raw_source: &str, redacted: &str) -> String {
    let text = String::from_utf8_lossy(stderr).trim().to_string();
    if raw_source != redacted && !raw_source.is_empty() {
        text.replace(raw_source, redacted)
    } else {
        text
    }
}

/// Open a local Git repository or clone a remote Git URL / bundle into a
/// private temporary bare repository for one-way reading.
pub fn open_git_source(source: &str) -> Result<GitSource> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err(VeilError::repo("Git source must not be empty"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.starts_with("fd::") {
        return Err(VeilError::repo("refusing unsafe Git remote helper protocol (`ext::`/`fd::`)"));
    }
    let redacted = redact_git_url(trimmed);
    let local = Path::new(trimmed);

    if local.exists() {
        if local.is_dir() {
            let abs = local.canonicalize().map_err(|e| VeilError::Io {
                path: local.display().to_string(),
                source: e,
            })?;
            let out = git_cmd()
                .arg("-C")
                .arg(&abs)
                .args(["rev-parse", "--absolute-git-dir"])
                .stdin(Stdio::null())
                .output()
                .map_err(map_git_spawn_err)?;
            if !out.status.success() {
                let err = scrub_stderr(&out.stderr, trimmed, &redacted);
                return Err(VeilError::repo(format!("'{}' is not a Git repository ({err})", abs.display())));
            }
            let git_dir_str = String::from_utf8(out.stdout)
                .map_err(|_| VeilError::repo("Git repository path is not valid UTF-8"))?
                .trim()
                .to_string();
            let canonical_source = abs.display().to_string();
            return Ok(GitSource {
                git_dir: PathBuf::from(git_dir_str),
                _temp_dir: None,
                redacted: canonical_source,
            });
        }
        // Local file (e.g. a Git bundle): clone into a temporary bare repository.
        let abs = local.canonicalize().map_err(|e| VeilError::Io {
            path: local.display().to_string(),
            source: e,
        })?;
        let tmp = create_private_temp_dir("veil-git-import")?;
        let out = git_cmd()
            .args(["clone", "--bare", "--quiet", "--"])
            .arg(&abs)
            .arg(&tmp.0)
            .stdin(Stdio::null())
            .output()
            .map_err(map_git_spawn_err)?;
        if !out.status.success() {
            let err = scrub_stderr(&out.stderr, trimmed, &redacted);
            return Err(VeilError::repo(format!("failed to read Git bundle '{}': {err}", abs.display())));
        }
        let canonical_source = abs.display().to_string();
        return Ok(GitSource {
            git_dir: tmp.0.clone(),
            _temp_dir: Some(tmp),
            redacted: canonical_source,
        });
    }

    // Remote URL (`https://...`, `ssh://...`, `git@...`, `file://...`).
    // Reject bare local-looking strings that start with `-` before calling git.
    if trimmed.starts_with('-') {
        return Err(VeilError::repo(format!("invalid Git source '{redacted}'")));
    }
    let tmp = create_private_temp_dir("veil-git-import")?;
    let out = git_cmd()
        .args(["clone", "--bare", "--quiet", "--", trimmed])
        .arg(&tmp.0)
        .stdin(Stdio::null())
        .output()
        .map_err(map_git_spawn_err)?;
    if !out.status.success() {
        let err = scrub_stderr(&out.stderr, trimmed, &redacted);
        return Err(VeilError::repo(format!("failed to fetch Git repository '{redacted}': {err}")));
    }
    Ok(GitSource {
        git_dir: tmp.0.clone(),
        _temp_dir: Some(tmp),
        redacted,
    })
}

/// Load the device-local [`GitImportState`] from `.veil/local/git-import.json`,
/// if present.
pub fn load_state(repo: &Repo) -> Result<Option<GitImportState>> {
    let path = VPath::new(GIT_IMPORT_STATE)?;
    match repo.backend().read(&path) {
        Ok(bytes) => {
            let state: GitImportState = serde_json::from_slice(&bytes)
                .map_err(|e| VeilError::Corrupt(GIT_IMPORT_STATE.into(), format!("invalid git-import state: {e}")))?;
            if state.version != GIT_IMPORT_STATE_VERSION {
                return Err(VeilError::Unsupported(format!(
                    "{GIT_IMPORT_STATE} uses version {}, which this vl cannot read",
                    state.version
                )));
            }
            Ok(Some(state))
        }
        Err(VeilError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Persist [`GitImportState`] atomically to `.veil/local/git-import.json`.
pub fn save_state(repo: &Repo, state: &GitImportState) -> Result<()> {
    let path = VPath::new(GIT_IMPORT_STATE)?;
    let bytes = serde_json::to_vec_pretty(state)?;
    repo.backend().write(&path, &bytes)
}

#[derive(Clone, Debug)]
struct GitRef {
    full_name: String,
    short_name: String,
    is_tag: bool,
    oid: String,
    obj_type: String,
    peeled_oid: String,
    peeled_type: String,
}

fn list_refs(git_dir: &Path) -> Result<Vec<GitRef>> {
    let out = git_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args([
            "for-each-ref",
            "--format=%(refname)%00%(objectname)%00%(objecttype)%00%(*objectname)%00%(*objecttype)",
            "refs/heads",
            "refs/tags",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(map_git_spawn_err)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(VeilError::repo(format!("`git for-each-ref` failed: {err}")));
    }
    let mut refs = Vec::new();
    for line in out.stdout.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&[u8]> = line.split(|&b| b == 0).collect();
        if parts.len() != 5 {
            continue;
        }
        let Ok(full_name) = std::str::from_utf8(parts[0]) else {
            continue;
        };
        let (is_tag, short_name) = if let Some(s) = full_name.strip_prefix("refs/heads/") {
            (false, s.to_string())
        } else if let Some(s) = full_name.strip_prefix("refs/tags/") {
            (true, s.to_string())
        } else {
            continue;
        };
        let oid = String::from_utf8_lossy(parts[1]).to_string();
        let obj_type = String::from_utf8_lossy(parts[2]).to_string();
        let peeled_oid = String::from_utf8_lossy(parts[3]).to_string();
        let peeled_type = String::from_utf8_lossy(parts[4]).to_string();
        refs.push(GitRef {
            full_name: full_name.to_string(),
            short_name,
            is_tag,
            oid,
            obj_type,
            peeled_oid,
            peeled_type,
        });
    }
    Ok(refs)
}

fn read_head(git_dir: &Path) -> Result<(Option<String>, Option<String>)> {
    let sym = git_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args(["symbolic-ref", "--short", "-q", "HEAD"])
        .stdin(Stdio::null())
        .output()
        .map_err(map_git_spawn_err)?;
    let branch = if sym.status.success() {
        let s = String::from_utf8_lossy(&sym.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    } else {
        None
    };

    let rev = git_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args(["rev-parse", "--verify", "-q", "HEAD^{commit}"])
        .stdin(Stdio::null())
        .output()
        .map_err(map_git_spawn_err)?;
    let commit = if rev.status.success() {
        let s = String::from_utf8_lossy(&rev.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    } else {
        None
    };
    Ok((branch, commit))
}

fn check_existing_commits(git_dir: &Path, oids: &[String]) -> Result<HashSet<String>> {
    if oids.is_empty() {
        return Ok(HashSet::new());
    }
    let mut child = git_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args(["cat-file", "--batch-check=%(objectname) %(objecttype)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(map_git_spawn_err)?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        for oid in oids {
            let _ = writeln!(stdin, "{oid}");
        }
    }
    let out = child.wait_with_output().map_err(map_git_spawn_err)?;
    let mut present = HashSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut it = line.split_whitespace();
        if let (Some(oid), Some("commit")) = (it.next(), it.next()) {
            present.insert(oid.to_string());
        }
    }
    Ok(present)
}

fn rev_list_topo(git_dir: &Path, include: &[String], exclude: &[String]) -> Result<Vec<String>> {
    if include.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = git_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args(["rev-list", "--topo-order", "--reverse", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(map_git_spawn_err)?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        for oid in include {
            writeln!(stdin, "{oid}").map_err(|e| VeilError::Io { path: "git rev-list".into(), source: e })?;
        }
        for oid in exclude {
            writeln!(stdin, "^{oid}").map_err(|e| VeilError::Io { path: "git rev-list".into(), source: e })?;
        }
    }
    let out = child.wait_with_output().map_err(map_git_spawn_err)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(VeilError::repo(format!("`git rev-list` failed: {err}")));
    }
    let commits = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    Ok(commits)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GitObjKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

struct CatFileBatch {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl CatFileBatch {
    fn spawn(git_dir: &Path) -> Result<Self> {
        let mut child = git_cmd()
            .arg("--git-dir")
            .arg(git_dir)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(map_git_spawn_err)?;
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        Ok(Self { child, stdin, stdout })
    }

    fn read_object(&mut self, oid: &str) -> Result<(GitObjKind, Vec<u8>)> {
        let stdin = self.stdin.as_mut().ok_or_else(|| VeilError::repo("git cat-file stream closed"))?;
        writeln!(stdin, "{oid}").map_err(|e| VeilError::Io { path: "git cat-file".into(), source: e })?;
        stdin.flush().map_err(|e| VeilError::Io { path: "git cat-file".into(), source: e })?;

        let mut header = String::new();
        let n = self.stdout.read_line(&mut header).map_err(|e| VeilError::Io {
            path: "git cat-file".into(),
            source: e,
        })?;
        if n == 0 {
            return Err(VeilError::repo(format!("git cat-file ended unexpectedly while reading {oid}")));
        }
        let parts: Vec<&str> = header.trim_end_matches(['\r', '\n']).split(' ').collect();
        if parts.len() == 2 && parts[1] == "missing" {
            return Err(VeilError::NotFound(format!("Git object {oid}")));
        }
        if parts.len() != 3 {
            return Err(VeilError::repo(format!("unexpected git cat-file header for {oid}: {header:?}")));
        }
        let kind = match parts[1] {
            "commit" => GitObjKind::Commit,
            "tree" => GitObjKind::Tree,
            "blob" => GitObjKind::Blob,
            "tag" => GitObjKind::Tag,
            other => return Err(VeilError::repo(format!("unsupported Git object type '{other}' for {oid}"))),
        };
        let size: usize = parts[2]
            .parse()
            .map_err(|_| VeilError::repo(format!("invalid object size in git cat-file for {oid}")))?;
        let limit = match kind {
            GitObjKind::Blob => MAX_BLOB_BYTES,
            _ => MAX_META_OBJECT_BYTES,
        };
        if size > limit {
            return Err(VeilError::repo(format!(
                "Git object {oid} is {size} bytes, exceeding the {limit}-byte import limit"
            )));
        }
        let mut buf = vec![0u8; size];
        self.stdout.read_exact(&mut buf).map_err(|e| VeilError::Io {
            path: "git cat-file".into(),
            source: e,
        })?;
        // Consume the single trailing LF written by `git cat-file --batch`.
        let mut lf = [0u8; 1];
        self.stdout.read_exact(&mut lf).map_err(|e| VeilError::Io {
            path: "git cat-file".into(),
            source: e,
        })?;
        Ok((kind, buf))
    }
}

impl Drop for CatFileBatch {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

#[derive(Debug)]
struct GitCommit {
    tree: String,
    parents: Vec<String>,
    author: String,
    timestamp_ms: i64,
    message: String,
}

#[derive(Debug)]
struct GitTagObj {
    tagger: String,
    timestamp_ms: i64,
    message: String,
}

#[derive(Debug)]
struct GitTreeEntry {
    mode: u32,
    name: Vec<u8>,
    oid: String,
}

/// Split raw Git commit/tag bytes into `(header_lines, message_bytes)`.
/// Continuation lines (leading space, e.g. `gpgsig`) are skipped cleanly.
fn split_git_headers(raw: &[u8]) -> (Vec<(&str, &str)>, &[u8]) {
    let mut headers = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let line_end = raw[pos..].iter().position(|&b| b == b'\n').map(|i| pos + i).unwrap_or(raw.len());
        let line = &raw[pos..line_end];
        pos = (line_end + 1).min(raw.len());
        if line.is_empty() {
            return (headers, &raw[pos..]);
        }
        if line.starts_with(b" ") {
            // Multiline header continuation (gpgsig, mergetag, …).
            continue;
        }
        if let Ok(s) = std::str::from_utf8(line) {
            if let Some((k, v)) = s.split_once(' ') {
                headers.push((k, v));
            }
        }
    }
    (headers, &[])
}

/// Parse a Git ident line (`Name <email> 1700000000 +0000`) into `(ident, timestamp_ms)`.
fn parse_git_ident(val: &str) -> (String, i64) {
    let trimmed = val.trim();
    // Split off timezone, then unix timestamp from the right.
    let mut parts = trimmed.rsplitn(3, ' ');
    let _tz = parts.next();
    let ts_str = parts.next();
    let who = parts.next();
    if let (Some(ts_s), Some(who_s)) = (ts_str, who) {
        if let Ok(secs) = ts_s.parse::<i64>() {
            return (who_s.trim().to_string(), secs.saturating_mul(1000));
        }
    }
    (trimmed.to_string(), 0)
}

fn parse_git_commit(raw: &[u8]) -> Result<GitCommit> {
    let (headers, body) = split_git_headers(raw);
    let mut tree = None;
    let mut parents = Vec::new();
    let mut author = String::new();
    let mut timestamp_ms = 0i64;
    let mut committer = None;

    for (k, v) in headers {
        match k {
            "tree" => tree = Some(v.trim().to_string()),
            "parent" => parents.push(v.trim().to_string()),
            "author" => {
                let (who, ts) = parse_git_ident(v);
                author = who;
                timestamp_ms = ts;
            }
            "committer" => {
                committer = Some(parse_git_ident(v));
            }
            _ => {}
        }
    }
    if author.is_empty() {
        if let Some((who, ts)) = committer {
            author = who;
            if timestamp_ms == 0 {
                timestamp_ms = ts;
            }
        }
    }
    let tree = tree.ok_or_else(|| VeilError::Corrupt("git commit".into(), "missing tree header".into()))?;
    let message = String::from_utf8_lossy(body).trim_end_matches('\n').to_string();
    Ok(GitCommit {
        tree,
        parents,
        author,
        timestamp_ms,
        message,
    })
}

fn parse_git_tag(raw: &[u8]) -> GitTagObj {
    let (headers, body) = split_git_headers(raw);
    let mut tagger = String::new();
    let mut timestamp_ms = 0i64;
    for (k, v) in headers {
        if k == "tagger" {
            let (who, ts) = parse_git_ident(v);
            tagger = who;
            timestamp_ms = ts;
        }
    }
    let message = String::from_utf8_lossy(body).trim_end_matches('\n').to_string();
    GitTagObj {
        tagger,
        timestamp_ms,
        message,
    }
}

fn parse_git_tree(raw: &[u8], hash_bytes: usize) -> Result<Vec<GitTreeEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let sp = raw[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| VeilError::Corrupt("git tree".into(), "truncated mode".into()))?;
        let mode_str = std::str::from_utf8(&raw[pos..pos + sp])
            .map_err(|_| VeilError::Corrupt("git tree".into(), "non-UTF-8 mode".into()))?;
        let mode = u32::from_str_radix(mode_str, 8)
            .map_err(|_| VeilError::Corrupt("git tree".into(), format!("invalid octal mode '{mode_str}'")))?;
        pos += sp + 1;

        let nul = raw[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| VeilError::Corrupt("git tree".into(), "truncated entry name".into()))?;
        let name = raw[pos..pos + nul].to_vec();
        pos += nul + 1;

        if pos + hash_bytes > raw.len() {
            return Err(VeilError::Corrupt("git tree".into(), "truncated entry hash".into()));
        }
        let oid = hex::encode(&raw[pos..pos + hash_bytes]);
        pos += hash_bytes;

        entries.push(GitTreeEntry { mode, name, oid });
    }
    Ok(entries)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn sanitize_tagger(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(cleaned.trim(), MAX_TAGGER)
}

struct TreeConverter<'a> {
    store: &'a ObjectStore,
    cat: &'a mut CatFileBatch,
    hash_bytes: usize,
    policy: &'a Policy,
    /// `(git_tree_oid, dir_path_str)` → Veil tree `ObjectId` (`None` if empty after filtering).
    tree_cache: HashMap<(String, String), Option<ObjectId>>,
    /// `(git_blob_oid, path_str, executable, is_symlink)` → Veil `TreeEntry` (or `None` if skipped/isolated/quarantined).
    leaf_cache: HashMap<(String, String, bool, bool), Option<TreeEntry>>,
    report: &'a mut GitImportReport,
}

impl<'a> TreeConverter<'a> {
    fn convert_root(&mut self, git_tree_oid: &str) -> Result<ObjectId> {
        match self.convert_dir(git_tree_oid, &VPath::root(), 0)? {
            Some(id) => Ok(id),
            None => self.store.empty_tree(),
        }
    }

    fn convert_dir(&mut self, git_tree_oid: &str, dir_path: &VPath, depth: usize) -> Result<Option<ObjectId>> {
        if depth > MAX_TREE_DEPTH {
            self.report
                .skipped
                .entry(dir_path.as_str().to_string())
                .or_insert_with(|| format!("exceeds maximum directory depth ({MAX_TREE_DEPTH})"));
            return Ok(None);
        }
        let cache_key = (git_tree_oid.to_string(), dir_path.as_str().to_string());
        if let Some(cached) = self.tree_cache.get(&cache_key) {
            return Ok(*cached);
        }

        let (kind, raw) = self.cat.read_object(git_tree_oid)?;
        if kind != GitObjKind::Tree {
            return Err(VeilError::Corrupt(
                "git tree".into(),
                format!("expected tree for {git_tree_oid}, got {kind:?}"),
            ));
        }
        let git_entries = parse_git_tree(&raw, self.hash_bytes)?;
        let mut out_entries: Vec<TreeEntry> = Vec::with_capacity(git_entries.len());

        for ge in git_entries {
            let Ok(name) = std::str::from_utf8(&ge.name) else {
                let display = if dir_path.is_root() {
                    String::from_utf8_lossy(&ge.name).into_owned()
                } else {
                    format!("{}/{}", dir_path.as_str(), String::from_utf8_lossy(&ge.name))
                };
                self.report
                    .skipped
                    .entry(display)
                    .or_insert_with(|| "non-UTF-8 path".into());
                continue;
            };

            if let Err(e) = validate_entry_name(name) {
                let display = if dir_path.is_root() {
                    name.to_string()
                } else {
                    format!("{}/{name}", dir_path.as_str())
                };
                self.report.skipped.entry(display).or_insert_with(|| e.to_string());
                continue;
            }
            let path = dir_path.join(name);
            let path_str = path.as_str().to_string();

            match ge.mode {
                0o040000 => {
                    let class = self.policy.classify(&path, true);
                    if class.tier == Tier::Ignored {
                        self.report
                            .skipped
                            .entry(format!("{path_str}/"))
                            .or_insert_with(|| "ignored by policy".into());
                        continue;
                    }
                    if class.tier == Tier::Isolated {
                        self.report
                            .isolated
                            .entry(format!("{path_str}/"))
                            .or_insert_with(|| "isolated by policy".into());
                        continue;
                    }
                    if let Some(sub_id) = self.convert_dir(&ge.oid, &path, depth + 1)? {
                        out_entries.push(TreeEntry {
                            name: name.to_string(),
                            kind: EntryKind::Dir,
                            id: sub_id,
                            size: 0,
                            executable: false,
                            visibility: Visibility::Public,
                        });
                    }
                }
                0o160000 => {
                    self.report
                        .skipped
                        .entry(path_str)
                        .or_insert_with(|| "Git submodule (gitlink) — not supported by Veil".into());
                }
                0o120000 => {
                    if let Some(entry) = self.convert_leaf(&ge.oid, name, &path, false, true)? {
                        out_entries.push(entry);
                    }
                }
                m if (m & 0o170000) == 0o100000 => {
                    let executable = (m & 0o111) != 0;
                    if let Some(entry) = self.convert_leaf(&ge.oid, name, &path, executable, false)? {
                        out_entries.push(entry);
                    }
                }
                other => {
                    self.report
                        .skipped
                        .entry(path_str)
                        .or_insert_with(|| format!("unsupported Git tree mode {other:o}"));
                }
            }
        }

        // Git sorts directories as if they had a trailing '/'; Veil requires
        // strict byte-order sorting by entry name with no duplicates.
        out_entries.sort_by(|a, b| a.name.cmp(&b.name));
        out_entries.dedup_by(|a, b| a.name == b.name);

        let result = if out_entries.is_empty() {
            None
        } else {
            let tree = Tree { entries: out_entries };
            Some(self.store.put_tree(&tree)?)
        };
        self.tree_cache.insert(cache_key, result);
        Ok(result)
    }

    fn convert_leaf(
        &mut self,
        git_blob_oid: &str,
        name: &str,
        path: &VPath,
        executable: bool,
        is_symlink: bool,
    ) -> Result<Option<TreeEntry>> {
        let path_str = path.as_str().to_string();
        let leaf_key = (git_blob_oid.to_string(), path_str.clone(), executable, is_symlink);
        if let Some(cached) = self.leaf_cache.get(&leaf_key) {
            return Ok(cached.clone());
        }

        // `.veilpolicy` is never recorded as a symlink (matches builder.rs).
        if is_symlink && path_str == POLICY_FILE {
            self.report
                .skipped
                .entry(path_str)
                .or_insert_with(|| "`.veilpolicy` symlink refused".into());
            self.leaf_cache.insert(leaf_key, None);
            return Ok(None);
        }

        let class = if is_symlink {
            self.policy.classify_link(path)
        } else {
            self.policy.classify(path, false)
        };

        let desired = match &class.tier {
            Tier::Ignored => {
                self.report
                    .skipped
                    .entry(path_str)
                    .or_insert_with(|| "ignored by policy".into());
                self.leaf_cache.insert(leaf_key, None);
                return Ok(None);
            }
            Tier::Isolated => {
                let why = class
                    .rule
                    .as_deref()
                    .map(|r| format!("isolated ({r})"))
                    .unwrap_or_else(|| "isolated by policy".into());
                self.report.isolated.entry(path_str).or_insert(why);
                self.leaf_cache.insert(leaf_key, None);
                return Ok(None);
            }
            Tier::Cloaked(scope) => {
                if validate_scope_name(scope).is_err() {
                    self.report
                        .skipped
                        .entry(path_str)
                        .or_insert_with(|| format!("invalid cloak scope '{scope}'"));
                    self.leaf_cache.insert(leaf_key, None);
                    return Ok(None);
                }
                Visibility::Cloaked { scope: scope.clone() }
            }
            Tier::Public => Visibility::Public,
        };

        let (kind, data) = self.cat.read_object(git_blob_oid)?;
        if kind != GitObjKind::Blob {
            return Err(VeilError::Corrupt(
                "git blob".into(),
                format!("expected blob for {git_blob_oid}, got {kind:?}"),
            ));
        }

        if is_symlink {
            if let Err(why) = check_link_target(&data) {
                self.report
                    .skipped
                    .entry(path_str)
                    .or_insert_with(|| format!("unrepresentable symlink target ({why})"));
                self.leaf_cache.insert(leaf_key, None);
                return Ok(None);
            }
        }

        if desired.is_public() && !class.allow_secrets {
            let findings = secrets::scan(&data);
            if let Some(first) = findings.first() {
                self.report
                    .quarantined
                    .entry(path_str)
                    .or_insert_with(|| (first.rule.to_string(), first.excerpt.clone()));
                self.leaf_cache.insert(leaf_key, None);
                return Ok(None);
            }
        }

        let id = match self.store.store_file(&data, &desired) {
            Ok(id) => id,
            Err(VeilError::Redacted { scope }) => {
                self.report
                    .skipped
                    .entry(path_str)
                    .or_insert_with(|| format!("no key for scope '{scope}'"));
                self.leaf_cache.insert(leaf_key, None);
                return Ok(None);
            }
            Err(e) => return Err(e),
        };

        if let Visibility::Cloaked { scope } = &desired {
            self.report.cloaked.entry(path_str).or_insert_with(|| scope.clone());
        }

        let entry = TreeEntry {
            name: name.to_string(),
            kind: if is_symlink { EntryKind::Symlink } else { EntryKind::File },
            id,
            size: data.len() as u64,
            executable: !is_symlink && executable,
            visibility: desired,
        };
        self.leaf_cache.insert(leaf_key, Some(entry.clone()));
        Ok(Some(entry))
    }
}

/// Load the policy applied during import: the repository's accepted
/// `.veilpolicy` if one exists, otherwise Veil's default
/// [`SYNCED_SECRETS_POLICY`]. Never trusts an unaccepted `.veilpolicy` coming
/// from the Git repository itself.
fn import_policy(repo: &Repo) -> Policy {
    if let Ok(path) = VPath::new(ACCEPTED_POLICY) {
        if let Ok(bytes) = repo.backend().read(&path) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                return Policy::parse(text);
            }
        }
    }
    Policy::parse(SYNCED_SECRETS_POLICY)
}

/// One-way import of a Git repository (`git_dir`) into `repo`.
///
/// Imports all selected branches and tags (or only newly added commits when
/// re-run against a repository with `.veil/local/git-import.json`) inside a
/// single atomic Veil [`crate::transaction::Transaction`].
pub fn import_git(repo: &mut Repo, git_dir: &Path, opts: &GitImportOptions) -> Result<GitImportReport> {
    let mut report = GitImportReport::default();
    let policy = import_policy(repo);

    let all_refs = list_refs(git_dir)?;
    let (head_branch, head_commit) = read_head(git_dir)?;

    let mut branches: Vec<GitRef> = all_refs.iter().filter(|r| !r.is_tag).cloned().collect();
    let all_tags: Vec<GitRef> = all_refs.iter().filter(|r| r.is_tag).cloned().collect();

    if !opts.branches.is_empty() {
        let available: BTreeSet<&str> = branches.iter().map(|b| b.short_name.as_str()).collect();
        for want in &opts.branches {
            if !available.contains(want.as_str()) {
                let avail_list = if available.is_empty() {
                    "(none)".to_string()
                } else {
                    available.iter().copied().collect::<Vec<_>>().join(", ")
                };
                return Err(VeilError::NotFound(format!(
                    "Git branch '{want}' (available branches: {avail_list})"
                )));
            }
        }
        let wanted: HashSet<&str> = opts.branches.iter().map(String::as_str).collect();
        branches.retain(|b| wanted.contains(b.short_name.as_str()));
    }

    // Load previous state (for repeatable one-way pulls) and prune any entries
    // whose Veil snapshot is no longer present in the store.
    let mut state = load_state(repo)?.unwrap_or_else(|| GitImportState {
        version: GIT_IMPORT_STATE_VERSION,
        source: String::new(),
        commits: BTreeMap::new(),
        refs: BTreeMap::new(),
        tag_names: BTreeMap::new(),
    });
    state.commits.retain(|_, veil_id| repo.store().has(veil_id));

    // Determine target commit OIDs to walk.
    let mut tip_oids: Vec<String> = Vec::new();
    let mut tip_seen: HashSet<String> = HashSet::new();
    let mut push_tip = |oid: &str| {
        if tip_seen.insert(oid.to_string()) {
            tip_oids.push(oid.to_string());
        }
    };

    for b in &branches {
        if b.obj_type == "commit" {
            push_tip(&b.oid);
        }
    }

    // Only walk tag targets as roots when importing all branches; when
    // `--branch` was passed, we import tags only if their target commit is
    // reachable from the selected branches.
    if opts.import_tags && opts.branches.is_empty() {
        for t in &all_tags {
            match (t.obj_type.as_str(), t.peeled_type.as_str()) {
                ("commit", _) => push_tip(&t.oid),
                ("tag", "commit") if !t.peeled_oid.is_empty() => push_tip(&t.peeled_oid),
                _ => {}
            }
        }
    }

    // Detached HEAD with no branches: still import its history.
    let detached_head = if branches.is_empty() && opts.branches.is_empty() {
        if let Some(hc) = &head_commit {
            push_tip(hc);
            Some(hc.clone())
        } else {
            None
        }
    } else {
        None
    };

    // Previous ref tips that still exist in Git and whose snapshots are in our
    // store can be excluded from `git rev-list` for fast incremental pulls.
    let prev_tip_candidates: Vec<String> = state
        .refs
        .values()
        .filter(|oid| state.commits.contains_key(*oid))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let existing_prev = check_existing_commits(git_dir, &prev_tip_candidates)?;
    let exclude_oids: Vec<String> = prev_tip_candidates
        .into_iter()
        .filter(|oid| existing_prev.contains(oid))
        .collect();

    let commit_order = rev_list_topo(git_dir, &tip_oids, &exclude_oids)?;

    let hash_bytes = tip_oids
        .first()
        .or_else(|| commit_order.first())
        .map(|oid| oid.len() / 2)
        .filter(|&n| n == 20 || n == 32)
        .unwrap_or(20);

    let source_label = opts
        .source_label
        .as_deref()
        .map(redact_git_url)
        .unwrap_or_else(|| redact_git_url(&git_dir.display().to_string()));

    let mut cat = CatFileBatch::spawn(git_dir)?;
    let root_id = repo.root_id();

    let mut tx = repo.transaction(format!("import git {source_label}"))?;
    tx.repository_wide();

    {
        let store = tx.repo().store().clone();
        let mut conv = TreeConverter {
            store: &store,
            cat: &mut cat,
            hash_bytes,
            policy: &policy,
            tree_cache: HashMap::new(),
            leaf_cache: HashMap::new(),
            report: &mut report,
        };

        for oid in &commit_order {
            if state.commits.contains_key(oid) {
                conv.report.commits_reused += 1;
                continue;
            }
            let (kind, raw) = conv.cat.read_object(oid)?;
            if kind != GitObjKind::Commit {
                return Err(VeilError::Corrupt(
                    "git commit".into(),
                    format!("expected commit for {oid}, got {kind:?}"),
                ));
            }
            let gc = parse_git_commit(&raw)?;
            let tree_id = conv.convert_root(&gc.tree)?;

            let parents = if gc.parents.is_empty() {
                vec![root_id]
            } else {
                let mut ps = Vec::with_capacity(gc.parents.len());
                for p in &gc.parents {
                    let Some(&veil_p) = state.commits.get(p) else {
                        return Err(VeilError::repo(format!(
                            "parent Git commit {p} of {oid} was not mapped (re-run on a clean import or check `.veil/local/git-import.json`)"
                        )));
                    };
                    ps.push(veil_p);
                }
                dedup_parents(ps)
            };

            let snap = Snapshot {
                parents,
                change_id: derived_change_id(oid),
                tree: tree_id,
                description: Text::Plain(gc.message),
                author: gc.author,
                timestamp: gc.timestamp_ms,
                predecessors: Vec::new(),
                conflicts: Vec::new(),
                embargo: None,
                agent: None,
                abandoned: None,
                attempts: Vec::new(),
                signature: None,
            };
            let snap_id = store.put_snapshot(&snap)?;
            state.commits.insert(oid.clone(), snap_id);
            conv.report.commits_imported += 1;
        }
    }

    // Track branch names so colliding Git tag names are disambiguated cleanly.
    let mut branch_veil_names: HashSet<String> = HashSet::new();

    for b in &branches {
        let Some(&target) = state.commits.get(&b.oid) else {
            continue;
        };
        if let Err(e) = validate_tag_name(&b.short_name) {
            report
                .warnings
                .push(format!("skipped branch '{}': {e}", b.short_name));
            continue;
        }
        branch_veil_names.insert(b.short_name.clone());
        let prev_target = tx.view.tags.get(&b.short_name).map(|t| t.target);
        if prev_target != Some(target) {
            let moved_backwards = match prev_target {
                Some(old) => !tx.repo().is_ancestor(&old, &target).unwrap_or(false),
                None => false,
            };
            tx.view.tags.insert(b.short_name.clone(), Tag::new(target));
            report
                .branches_updated
                .push((b.short_name.clone(), target, moved_backwards));
        }
        tx.add_head(target)?;
        state.refs.insert(b.full_name.clone(), b.oid.clone());
        state.tag_names.insert(b.full_name.clone(), b.short_name.clone());
    }

    if let Some(hc) = &detached_head {
        if let Some(&target) = state.commits.get(hc) {
            tx.add_head(target)?;
            report.default_branch = Some(("HEAD".to_string(), target));
        }
    }

    // Pick default branch from HEAD (or fall back to main/trunk/master/first).
    if report.default_branch.is_none() {
        let chosen = head_branch
            .as_deref()
            .and_then(|name| {
                branches
                    .iter()
                    .find(|b| b.short_name == name)
                    .and_then(|b| state.commits.get(&b.oid).map(|&id| (b.short_name.clone(), id)))
            })
            .or_else(|| {
                ["main", "trunk", "master"].iter().find_map(|name| {
                    branches
                        .iter()
                        .find(|b| b.short_name == *name)
                        .and_then(|b| state.commits.get(&b.oid).map(|&id| (b.short_name.clone(), id)))
                })
            })
            .or_else(|| {
                branches
                    .first()
                    .and_then(|b| state.commits.get(&b.oid).map(|&id| (b.short_name.clone(), id)))
            });
        report.default_branch = chosen;
    }

    // Import Git tags (`refs/tags/*`).
    if opts.import_tags {
        for t in &all_tags {
            let (target_git_oid, is_annotated) = match (t.obj_type.as_str(), t.peeled_type.as_str()) {
                ("commit", _) => (t.oid.as_str(), false),
                ("tag", "commit") if !t.peeled_oid.is_empty() => (t.peeled_oid.as_str(), true),
                ("tag", other) => {
                    report.warnings.push(format!(
                        "skipped tag '{}': points to a Git {other}, not a commit",
                        t.short_name
                    ));
                    continue;
                }
                (other, _) => {
                    report.warnings.push(format!(
                        "skipped tag '{}': points to a Git {other}, not a commit",
                        t.short_name
                    ));
                    continue;
                }
            };

            let Some(&target) = state.commits.get(target_git_oid) else {
                // With `--branch`, skip tags pointing to commits outside the selected branch(es).
                continue;
            };

            let veil_name = if branch_veil_names.contains(&t.short_name) {
                let disambig = format!("tags/{}", t.short_name);
                report.warnings.push(format!(
                    "Git tag '{}' collides with branch '{}'; imported as Veil tag '{disambig}'",
                    t.short_name, t.short_name
                ));
                disambig
            } else {
                t.short_name.clone()
            };

            if let Err(e) = validate_tag_name(&veil_name) {
                report.warnings.push(format!("skipped tag '{}': {e}", t.short_name));
                continue;
            }

            let new_tag = if is_annotated {
                let (kind, raw) = cat.read_object(&t.oid)?;
                if kind == GitObjKind::Tag {
                    let gto = parse_git_tag(&raw);
                    let atag = Atag::annotated(
                        &veil_name,
                        target,
                        Text::Plain(truncate_utf8(&gto.message, MAX_TAG_MESSAGE)),
                        &sanitize_tagger(&gto.tagger),
                        gto.timestamp_ms,
                    );
                    match atag.validate() {
                        Ok(()) => {
                            let atag_id = tx.repo().store().put_atag(&atag)?;
                            Tag {
                                target,
                                annotation: Some(atag_id),
                            }
                        }
                        Err(e) => {
                            report.warnings.push(format!(
                                "annotated tag '{}' metadata invalid ({e}); imported as plain tag",
                                t.short_name
                            ));
                            Tag::new(target)
                        }
                    }
                } else {
                    Tag::new(target)
                }
            } else {
                Tag::new(target)
            };

            let changed = tx.view.tags.get(&veil_name) != Some(&new_tag);
            if changed {
                let annotated = new_tag.annotation.is_some();
                tx.view.tags.insert(veil_name.clone(), new_tag);
                report.tags_updated.push((veil_name.clone(), target, annotated));
            }
            tx.add_head(target)?;
            state.refs.insert(t.full_name.clone(), target_git_oid.to_string());
            state.tag_names.insert(t.full_name.clone(), veil_name);
        }
    }

    // Count reused commits across all active tips when nothing new was walked.
    if report.commits_imported == 0 && !tip_oids.is_empty() {
        report.commits_reused = state.commits.len();
    }

    // Keep `view.heads` minimal (drop any head that another head descends from,
    // including release tags pointing to ancestors of branch tips, or an
    // unchanged branch tip whose working copy already descends from it).
    tx.drop_ancestor_heads()?;
    tx.commit()?;

    state.version = GIT_IMPORT_STATE_VERSION;
    state.source = source_label;
    save_state(repo, &state)?;

    Ok(report)
}

/// Collect every tracked file and symlink path in `tree_id` (used to ensure
/// translated `.gitignore` rules never hide already-tracked files).
pub fn collect_tree_paths(store: &ObjectStore, tree_id: &ObjectId) -> Result<HashSet<String>> {
    let mut out = HashSet::new();
    let mut stack = vec![(VPath::root(), *tree_id)];
    while let Some((dir, id)) = stack.pop() {
        let tree = store.tree(&id)?;
        for e in &tree.entries {
            let p = dir.join(&e.name);
            if e.kind == EntryKind::Dir {
                stack.push((p, e.id));
            } else {
                out.insert(p.as_str().to_string());
            }
        }
    }
    Ok(out)
}

/// Trim trailing unescaped spaces from a `.gitignore` pattern (per Git's spec).
fn trim_gitignore_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut backslashes = 0usize;
        let mut i = end - 1;
        while i > 0 && bytes[i - 1] == b'\\' {
            backslashes += 1;
            i -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &line[..end]
}

/// Escape characters that `.veilpolicy` splits on (spaces, tabs, quotes) when
/// turning a `.gitignore` line into a `.veilpolicy` pattern.
fn escape_for_veilpolicy(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len());
    let mut chars = pat.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.push('\\');
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            ' ' | '\t' | '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Translate root `.gitignore` lines into safe `.veilpolicy` `ignore` lines.
///
/// * Negation rules (`!pattern`) are skipped (Veil's `.veilpolicy` has no
///   negated ignore rules) and counted in the second return value.
/// * Any pattern that fails `.veilpolicy` validation or matches an
///   already-tracked file in `tracked_paths` is skipped, so importing
///   `.gitignore` never causes tracked files to appear deleted.
/// * Built-in secret rules (like `.env`) still win when [`SYNCED_SECRETS_POLICY`]
///   is placed after the translated lines.
pub fn translate_gitignore(gitignore: &str, tracked_paths: &HashSet<String>) -> (Vec<String>, usize) {
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped_negations = 0usize;

    // Pre-parse tracked VPaths + their ancestor directories once.
    let tracked_vpaths: Vec<VPath> = tracked_paths
        .iter()
        .filter_map(|p| VPath::new(p).ok())
        .collect();
    let mut tracked_dirs: Vec<VPath> = Vec::new();
    let mut dir_seen: HashSet<String> = HashSet::new();
    for vp in &tracked_vpaths {
        let mut cur = vp.parent();
        while let Some(d) = cur {
            if d.is_root() {
                break;
            }
            if dir_seen.insert(d.as_str().to_string()) {
                tracked_dirs.push(d.clone());
            }
            cur = d.parent();
        }
    }

    for raw_line in gitignore.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = trim_gitignore_trailing_spaces(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('!') {
            skipped_negations += 1;
            continue;
        }
        // Skip built-in secrets and VCS directories: Veil's policy already
        // protects them (shared secrets via `cloak rule`, personal keys via
        // `isolate`, VCS metadata via `ignore`).
        if matches!(
            line,
            ".env"
                | ".env.*"
                | ".envrc"
                | "*.pem"
                | "*.key"
                | "*.p12"
                | "*.pfx"
                | "*.jks"
                | "*.keystore"
                | "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
                | ".netrc"
                | ".pgpass"
                | ".pypirc"
                | ".npmrc"
                | ".git-credentials"
                | "*.tfstate"
                | "*.tfstate.*"
                | ".git"
                | ".git/"
        ) {
            continue;
        }
        let pat = escape_for_veilpolicy(line);
        if !seen.insert(pat.clone()) {
            continue;
        }
        let rule_line = format!("{pat} ignore\n");
        let parsed = Policy::parse(&rule_line);
        if !parsed.warnings.is_empty() {
            continue;
        }
        // Skip if this ignore rule would hide any tracked file or its ancestor directory.
        let hides_tracked = tracked_vpaths
            .iter()
            .any(|p| parsed.classify(p, false).tier == Tier::Ignored)
            || tracked_dirs
                .iter()
                .any(|d| parsed.classify(d, true).tier == Tier::Ignored);
        if hides_tracked {
            continue;
        }
        rules.push(format!("{pat} ignore"));
    }

    (rules, skipped_negations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_urls_with_credentials() {
        assert_eq!(
            redact_git_url("https://alice:ghp_secret123@github.com/org/repo.git"),
            "https://alice:<redacted>@github.com/org/repo.git"
        );
        assert_eq!(
            redact_git_url("https://ghp_secret123@github.com/org/repo.git"),
            "https://<redacted>@github.com/org/repo.git"
        );
        assert_eq!(
            redact_git_url("https://github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(redact_git_url("/tmp/my-repo"), "/tmp/my-repo");
    }

    #[test]
    fn derives_destination_names() {
        assert_eq!(default_dest_name("https://github.com/org/veil.git").as_deref(), Some("veil"));
        assert_eq!(default_dest_name("git@github.com:org/my-app.git").as_deref(), Some("my-app"));
        assert_eq!(default_dest_name("/home/user/projects/demo/").as_deref(), Some("demo"));
        assert_eq!(default_dest_name("/tmp/backup.bundle").as_deref(), Some("backup"));
        assert_eq!(default_dest_name(".."), None);
    }

    #[test]
    fn translates_gitignore_safely() {
        let gi = "\
# Build output
target/
*.log
!important.log
dist/
src/generated.rs
";
        let tracked: HashSet<String> = ["src/main.rs".into(), "src/generated.rs".into()].into_iter().collect();
        let (rules, negs) = translate_gitignore(gi, &tracked);
        assert_eq!(negs, 1);
        assert!(rules.contains(&"target/ ignore".to_string()));
        assert!(rules.contains(&"*.log ignore".to_string()));
        assert!(rules.contains(&"dist/ ignore".to_string()));
        // Must not hide an already-tracked file.
        assert!(!rules.iter().any(|r| r.contains("generated.rs")));
    }
}
