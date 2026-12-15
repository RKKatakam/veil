//! One-way Git → Veil repository import.

use std::{
    borrow::Cow,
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
    policy::{Policy, Tier, POLICY_FILE, SYNCED_SECRETS_POLICY},
    repo::Repo,
    secrets,
    store::ObjectStore,
    tag_object::{Atag, MAX_TAGGER, MAX_TAG_MESSAGE},
    transaction::dedup_parents,
    tree::MAX_TREE_DEPTH,
    vfs::check_link_target,
    vpath::VPath,
};

/// Device-local file holding the Git → Veil commit map for repeatable one-way pulls. Never recorded in snapshots and never pushed to a Veil server.
pub const GIT_IMPORT_STATE: &str = ".veil/local/git-import.json";

/// Schema version of [`GitImportState`].
pub const GIT_IMPORT_STATE_VERSION: u32 = 1;

const MAX_META_OBJECT_BYTES: usize = 64 * 1024 * 1024;

const MAX_BLOB_BYTES: usize = 512 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 65_536;

/// Options controlling a one-way Git import.
#[derive(Clone, Debug)]
pub struct GitImportOptions {
    /// Only import these Git branch names (`refs/heads/<name>`). Empty means all branches (or `HEAD` when detached with no branches).
    pub branches: Vec<String>,
    /// Import Git tags (`refs/tags/*`). Annotated Git tags become Veil release tags (`veil:atag`); lightweight tags become plain Veil tags.
    pub import_tags: bool,
    /// Human-readable (redacted) source label recorded in the op-log description and in [`GIT_IMPORT_STATE`]. When `None`, derived from `git_dir`.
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

/// Persistent device-local mapping kept in `.veil/local/git-import.json` so `vl import git` can be re-run incrementally during a cutover.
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
    /// Veil tag name used for each Git ref (records disambiguations such as `tags/<name>` when a branch and tag share a name).
    #[serde(default)]
    pub tag_names: BTreeMap<String, String>,
    /// BLAKE3 hex digest of the effective import policy + available key scopes used to validate `policy_commits`.
    #[serde(default)]
    pub policy_hash: String,
    /// Git commit OIDs whose Veil snapshots were converted under the current `policy_hash` without missing-key skips (safe for O(changed-files) subtree reuse).
    #[serde(default)]
    pub policy_commits: BTreeSet<String>,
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
    /// Default branch detected from Git `HEAD` (when its commit was imported), `(name, target)`.
    pub default_branch: Option<(String, ObjectId)>,
    /// Secret files encrypted under Veil's policy: `path → scope`.
    pub cloaked: BTreeMap<String, String>,
    /// Personal keys / isolated files omitted from snapshots: `path → reason`.
    pub isolated: BTreeMap<String, String>,
    /// Files quarantined by the secret scanner (never stored plaintext): `path → (rule, redacted_excerpt)`.
    pub quarantined: BTreeMap<String, (String, String)>,
    /// Other skipped entries (submodules, `.veil` aliases, VCS dirs, non-UTF-8 names, invalid symlinks, missing cloak keys): `path → reason`.
    pub skipped: BTreeMap<String, String>,
    /// Non-fatal warnings (invalid ref names, tag/branch collisions, non-commit tags, etc.).
    pub warnings: Vec<String>,
}

/// A resolved Git repository ready to be read by [`import_git`].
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

/// Strip embedded password/token credentials from a Git URL so secrets never enter output, errors, the operation log, or `.veil/local/git-import.json`.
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

/// Derive a default destination directory name from a Git path or URL (e.g. `https://github.com/org/app.git` → `app`, `/tmp/my-repo/` → `my-repo`).
pub fn default_dest_name(source: &str) -> Option<String> {
    let trimmed = source.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return None;
    }
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim_end_matches(['/', '\\']);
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

/// Read-only local Git command: additionally blocks lazy promisor fetches and external transports/SSH helpers in untrusted local `.git/config`.
fn git_local_cmd() -> Command {
    let mut cmd = git_cmd();
    cmd.env("GIT_NO_LAZY_FETCH", "1").args([
        "-c",
        "protocol.allow=never",
        "-c",
        "core.sshCommand=false",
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

fn extract_url_secrets(raw_source: &str) -> Vec<&str> {
    let mut secrets = Vec::new();
    let Some(scheme_end) = raw_source.find("://") else {
        return secrets;
    };
    let rest = &raw_source[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at) = authority.rfind('@') else {
        return secrets;
    };
    let userinfo = &authority[..at];
    if !userinfo.is_empty() {
        if let Some(colon) = userinfo.find(':') {
            let pass = &userinfo[colon + 1..];
            if !pass.is_empty() {
                secrets.push(pass);
            }
        }
        secrets.push(userinfo);
    }
    secrets
}

fn scrub_stderr(stderr: &[u8], raw_source: &str, redacted: &str) -> String {
    let mut text = String::from_utf8_lossy(stderr).trim().to_string();
    if raw_source != redacted && !raw_source.is_empty() {
        text = text.replace(raw_source, redacted);
    }
    for secret in extract_url_secrets(raw_source) {
        if !secret.is_empty() {
            text = text.replace(secret, "<redacted>");
        }
    }
    // Also redact any normalized scheme://userinfo@host URLs echoed by Git/libcurl.
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(pos) = rest.find("://") {
        let start = rest[..pos]
            .char_indices()
            .rev()
            .find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        out.push_str(&rest[..start]);
        let token_rest = &rest[start..];
        let end = token_rest
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '<' | '>' | ')' | ']'))
            .unwrap_or(token_rest.len());
        out.push_str(&redact_git_url(&token_rest[..end]));
        rest = &token_rest[end..];
    }
    out.push_str(rest);
    out
}

/// Open a local Git repository or clone a remote Git URL / bundle into a private temporary bare repository for one-way reading.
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
            let out = git_local_cmd()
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

/// Load the device-local [`GitImportState`] from `.veil/local/git-import.json`, if present.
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
    let out = git_local_cmd()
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
    let sym = git_local_cmd()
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

    let rev = git_local_cmd()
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
    let mut child = git_local_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args(["cat-file", "--batch-check=%(objectname) %(objecttype)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(map_git_spawn_err)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let out = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            for oid in oids {
                if writeln!(stdin, "{oid}").is_err() {
                    break;
                }
            }
            drop(stdin);
        });
        let out = child.wait_with_output().map_err(map_git_spawn_err);
        let _ = writer.join();
        out
    })?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(VeilError::repo(format!("`git cat-file --batch-check` failed: {err}")));
    }
    let mut present = HashSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut it = line.split_whitespace();
        if let (Some(oid), Some("commit")) = (it.next(), it.next()) {
            present.insert(oid.to_string());
        }
    }
    Ok(present)
}

fn rev_list_topo(git_dir: &Path, include: &[String], exclude: &[String]) -> Result<Vec<(String, Vec<String>)>> {
    if include.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = git_local_cmd()
        .arg("--git-dir")
        .arg(git_dir)
        .args(["rev-list", "--parents", "--topo-order", "--reverse", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(map_git_spawn_err)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let (out, write_res) = std::thread::scope(|s| {
        let writer = s.spawn(move || -> std::io::Result<()> {
            for oid in include {
                writeln!(stdin, "{oid}")?;
            }
            for oid in exclude {
                writeln!(stdin, "^{oid}")?;
            }
            Ok(())
        });
        let out = child.wait_with_output().map_err(map_git_spawn_err);
        let write_res = writer.join().ok();
        (out, write_res)
    });
    let out = out?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(VeilError::repo(format!("`git rev-list` failed: {err}")));
    }
    if let Some(Err(e)) = write_res {
        return Err(VeilError::Io { path: "git rev-list".into(), source: e });
    }
    let commits = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let oid = it.next()?.to_string();
            let parents: Vec<String> = it.map(str::to_string).collect();
            Some((oid, parents))
        })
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
    stdout: Option<BufReader<ChildStdout>>,
    poisoned: bool,
}

impl CatFileBatch {
    fn spawn(git_dir: &Path) -> Result<Self> {
        let mut child = git_local_cmd()
            .arg("--git-dir")
            .arg(git_dir)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(map_git_spawn_err)?;
        let stdin = child.stdin.take();
        let stdout = Some(BufReader::new(child.stdout.take().expect("piped stdout")));
        Ok(Self {
            child,
            stdin,
            stdout,
            poisoned: false,
        })
    }

    fn read_object(&mut self, oid: &str) -> Result<(GitObjKind, Vec<u8>)> {
        if self.poisoned {
            return Err(VeilError::repo("git cat-file stream is poisoned after a prior error"));
        }
        let stdin = self.stdin.as_mut().ok_or_else(|| VeilError::repo("git cat-file stream closed"))?;
        if let Err(e) = writeln!(stdin, "{oid}").and_then(|()| stdin.flush()) {
            self.poisoned = true;
            return Err(VeilError::Io { path: "git cat-file".into(), source: e });
        }

        let stdout = self.stdout.as_mut().ok_or_else(|| VeilError::repo("git cat-file stream closed"))?;
        let mut header = String::new();
        let n = match stdout.read_line(&mut header) {
            Ok(n) => n,
            Err(e) => {
                self.poisoned = true;
                return Err(VeilError::Io { path: "git cat-file".into(), source: e });
            }
        };
        if n == 0 {
            self.poisoned = true;
            return Err(VeilError::repo(format!("git cat-file ended unexpectedly while reading {oid}")));
        }
        let parts: Vec<&str> = header.trim_end_matches(['\r', '\n']).split(' ').collect();
        if parts.len() == 2 && parts[1] == "missing" {
            return Err(VeilError::NotFound(format!("Git object {oid}")));
        }
        if parts.len() != 3 {
            self.poisoned = true;
            return Err(VeilError::repo(format!("unexpected git cat-file header for {oid}: {header:?}")));
        }
        let kind = match parts[1] {
            "commit" => GitObjKind::Commit,
            "tree" => GitObjKind::Tree,
            "blob" => GitObjKind::Blob,
            "tag" => GitObjKind::Tag,
            other => {
                self.poisoned = true;
                return Err(VeilError::repo(format!("unsupported Git object type '{other}' for {oid}")));
            }
        };
        let size: usize = match parts[2].parse() {
            Ok(sz) => sz,
            Err(_) => {
                self.poisoned = true;
                return Err(VeilError::repo(format!("invalid object size in git cat-file for {oid}")));
            }
        };
        let limit = match kind {
            GitObjKind::Blob => MAX_BLOB_BYTES,
            _ => MAX_META_OBJECT_BYTES,
        };
        if size > limit {
            self.poisoned = true;
            return Err(VeilError::repo(format!(
                "Git object {oid} is {size} bytes, exceeding the {limit}-byte import limit"
            )));
        }
        let mut buf = vec![0u8; size];
        if let Err(e) = stdout.read_exact(&mut buf) {
            self.poisoned = true;
            return Err(VeilError::Io { path: "git cat-file".into(), source: e });
        }
        let mut lf = [0u8; 1];
        if let Err(e) = stdout.read_exact(&mut lf) {
            self.poisoned = true;
            return Err(VeilError::Io { path: "git cat-file".into(), source: e });
        }
        Ok((kind, buf))
    }
}

impl Drop for CatFileBatch {
    fn drop(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if self.poisoned {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[derive(Debug)]
struct GitCommit {
    tree: String,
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

fn split_git_headers<'a>(raw: &'a [u8]) -> (Vec<(&'a str, Cow<'a, str>)>, &'a [u8]) {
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
            continue;
        }
        if let Some(sp) = line.iter().position(|&b| b == b' ') {
            if let Ok(k) = std::str::from_utf8(&line[..sp]) {
                let v = String::from_utf8_lossy(&line[sp + 1..]);
                headers.push((k, v));
            }
        }
    }
    (headers, &[])
}

fn parse_git_ident(val: &str) -> (String, i64) {
    let trimmed = val.trim();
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
    let mut author = String::new();
    let mut timestamp_ms = 0i64;
    let mut committer = None;

    for (k, v) in headers {
        match k {
            "tree" => tree = Some(v.trim().to_string()),
            "author" => {
                let (who, ts) = parse_git_ident(&v);
                author = who;
                timestamp_ms = ts;
            }
            "committer" => {
                committer = Some(parse_git_ident(&v));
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
            let (who, ts) = parse_git_ident(&v);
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

type LeafCacheKey = (String, String, bool, bool);

struct TreeConverter<'a> {
    store: &'a ObjectStore,
    cat: &'a mut CatFileBatch,
    hash_bytes: usize,
    policy: &'a Policy,
    /// `(git_tree_oid, dir_path_str)` → `(Veil tree ObjectId or None, had_redacted_leaf)`.
    tree_cache: HashMap<(String, String), (Option<ObjectId>, bool)>,
    /// `(git_blob_oid, path_str, executable, is_symlink)` → `(Veil TreeEntry or None, had_redacted)`.
    leaf_cache: HashMap<LeafCacheKey, (Option<TreeEntry>, bool)>,
    /// Set to `true` if any leaf in the current commit failed with `VeilError::Redacted` (missing cloak key).
    commit_had_redacted: bool,
    report: &'a mut GitImportReport,
}

impl<'a> TreeConverter<'a> {
    fn convert_root(&mut self, git_tree_oid: &str, parent_hint: Option<(&str, ObjectId)>) -> Result<ObjectId> {
        let (res, had_redacted) = self.convert_dir(git_tree_oid, &VPath::root(), 0, parent_hint)?;
        self.commit_had_redacted |= had_redacted;
        match res {
            Some(id) => Ok(id),
            None => self.store.empty_tree(),
        }
    }

    fn convert_dir(
        &mut self,
        git_tree_oid: &str,
        dir_path: &VPath,
        depth: usize,
        parent_hint: Option<(&str, ObjectId)>,
    ) -> Result<(Option<ObjectId>, bool)> {
        if depth >= MAX_TREE_DEPTH {
            self.report
                .skipped
                .entry(dir_path.as_str().to_string())
                .or_insert_with(|| format!("exceeds maximum directory depth ({MAX_TREE_DEPTH})"));
            return Ok((None, false));
        }
        let cache_key = (git_tree_oid.to_string(), dir_path.as_str().to_string());
        if let Some(&cached) = self.tree_cache.get(&cache_key) {
            return Ok(cached);
        }
        if let Some((parent_git_tree, parent_veil_tree)) = parent_hint {
            if git_tree_oid == parent_git_tree {
                let res = if self.store.tree(&parent_veil_tree)?.entries.is_empty() {
                    None
                } else {
                    Some(parent_veil_tree)
                };
                if self.tree_cache.len() >= MAX_CACHE_ENTRIES {
                    self.tree_cache.clear();
                }
                self.tree_cache.insert(cache_key, (res, false));
                return Ok((res, false));
            }
        }

        let (kind, raw) = self.cat.read_object(git_tree_oid)?;
        if kind != GitObjKind::Tree {
            return Err(VeilError::Corrupt(
                "git tree".into(),
                format!("expected tree for {git_tree_oid}, got {kind:?}"),
            ));
        }
        let git_entries = parse_git_tree(&raw, self.hash_bytes)?;

        // When a mapped parent tree exists under the same policy, load its entries so unchanged subtrees and leaves are reused in O(1).
        type ParentTreeMaps = (HashMap<Vec<u8>, (u32, String)>, HashMap<String, TreeEntry>);
        let parent_maps: Option<ParentTreeMaps> =
            if let Some((parent_git_tree, parent_veil_tree)) = parent_hint {
                match self.cat.read_object(parent_git_tree) {
                    Ok((GitObjKind::Tree, p_raw)) => {
                        if let Ok(p_veil) = self.store.tree(&parent_veil_tree) {
                            if let Ok(p_git) = parse_git_tree(&p_raw, self.hash_bytes) {
                                let gm = p_git.into_iter().map(|e| (e.name, (e.mode, e.oid))).collect();
                                let vm = p_veil.entries.iter().map(|e| (e.name.clone(), e.clone())).collect();
                                Some((gm, vm))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    Ok(_) | Err(VeilError::NotFound(_)) => None,
                    Err(e) => return Err(e),
                }
            } else {
                None
            };

        let mut out_entries: Vec<TreeEntry> = Vec::with_capacity(git_entries.len());
        let mut dir_redacted = false;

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

            let parent_match = parent_maps.as_ref().and_then(|(gm, vm)| {
                let (pmode, poid) = gm.get(ge.name.as_slice())?;
                Some((*pmode, poid.as_str(), vm.get(name)))
            });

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
                    if let Some((0o040000, poid, pveil)) = parent_match {
                        if poid == ge.oid {
                            if let Some(ve) = pveil.filter(|e| e.kind == EntryKind::Dir) {
                                out_entries.push(ve.clone());
                            }
                            continue;
                        }
                    }
                    let sub_hint = parent_match.and_then(|(pmode, poid, pveil)| {
                        (pmode == 0o040000)
                            .then(|| pveil.filter(|e| e.kind == EntryKind::Dir).map(|e| (poid, e.id)))
                            .flatten()
                    });
                    let (sub_res, sub_redacted) = self.convert_dir(&ge.oid, &path, depth + 1, sub_hint)?;
                    dir_redacted |= sub_redacted;
                    if let Some(sub_id) = sub_res {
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
                    if let Some((pmode, poid, Some(ve))) = parent_match {
                        if pmode == ge.mode && poid == ge.oid && ve.kind == EntryKind::Symlink {
                            out_entries.push(ve.clone());
                            continue;
                        }
                    }
                    let (leaf_res, leaf_redacted) = self.convert_leaf(&ge.oid, name, &path, false, true)?;
                    dir_redacted |= leaf_redacted;
                    if let Some(entry) = leaf_res {
                        out_entries.push(entry);
                    }
                }
                m if (m & 0o170000) == 0o100000 => {
                    let executable = (m & 0o111) != 0;
                    if let Some((pmode, poid, Some(ve))) = parent_match {
                        if (pmode & 0o170000) == 0o100000
                            && ((pmode & 0o111) != 0) == executable
                            && poid == ge.oid
                            && ve.kind == EntryKind::File
                        {
                            out_entries.push(ve.clone());
                            continue;
                        }
                    }
                    let (leaf_res, leaf_redacted) = self.convert_leaf(&ge.oid, name, &path, executable, false)?;
                    dir_redacted |= leaf_redacted;
                    if let Some(entry) = leaf_res {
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

        out_entries.sort_by(|a, b| a.name.cmp(&b.name));
        out_entries.dedup_by(|a, b| a.name == b.name);

        let result = if out_entries.is_empty() {
            None
        } else {
            let tree = Tree { entries: out_entries };
            Some(self.store.put_tree(&tree)?)
        };
        if self.tree_cache.len() >= MAX_CACHE_ENTRIES {
            self.tree_cache.clear();
        }
        self.tree_cache.insert(cache_key, (result, dir_redacted));
        Ok((result, dir_redacted))
    }

    fn convert_leaf(
        &mut self,
        git_blob_oid: &str,
        name: &str,
        path: &VPath,
        executable: bool,
        is_symlink: bool,
    ) -> Result<(Option<TreeEntry>, bool)> {
        let path_str = path.as_str().to_string();
        let leaf_key = (git_blob_oid.to_string(), path_str.clone(), executable, is_symlink);
        if let Some(cached) = self.leaf_cache.get(&leaf_key) {
            return Ok(cached.clone());
        }
        if self.leaf_cache.len() >= MAX_CACHE_ENTRIES {
            self.leaf_cache.clear();
        }

        if is_symlink && path_str == POLICY_FILE {
            self.report
                .skipped
                .entry(path_str)
                .or_insert_with(|| "`.veilpolicy` symlink refused".into());
            self.leaf_cache.insert(leaf_key, (None, false));
            return Ok((None, false));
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
                self.leaf_cache.insert(leaf_key, (None, false));
                return Ok((None, false));
            }
            Tier::Isolated => {
                let why = class
                    .rule
                    .as_deref()
                    .map(|r| format!("isolated ({r})"))
                    .unwrap_or_else(|| "isolated by policy".into());
                self.report.isolated.entry(path_str).or_insert(why);
                self.leaf_cache.insert(leaf_key, (None, false));
                return Ok((None, false));
            }
            Tier::Cloaked(scope) => {
                if validate_scope_name(scope).is_err() {
                    self.report
                        .skipped
                        .entry(path_str)
                        .or_insert_with(|| format!("invalid cloak scope '{scope}'"));
                    self.leaf_cache.insert(leaf_key, (None, false));
                    return Ok((None, false));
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
                self.leaf_cache.insert(leaf_key, (None, false));
                return Ok((None, false));
            }
        }

        if desired.is_public() && !class.allow_secrets {
            let findings = secrets::scan(&data);
            if let Some(first) = findings.first() {
                self.report
                    .quarantined
                    .entry(path_str)
                    .or_insert_with(|| (first.rule.to_string(), first.excerpt.clone()));
                self.leaf_cache.insert(leaf_key, (None, false));
                return Ok((None, false));
            }
        }

        let id = match self.store.store_file(&data, &desired) {
            Ok(id) => id,
            Err(VeilError::Redacted { scope }) => {
                self.report
                    .skipped
                    .entry(path_str)
                    .or_insert_with(|| format!("no key for scope '{scope}'"));
                self.leaf_cache.insert(leaf_key, (None, true));
                return Ok((None, true));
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
        self.leaf_cache.insert(leaf_key, (Some(entry.clone()), false));
        Ok((Some(entry), false))
    }
}

fn import_policy(repo: &Repo) -> Result<(Policy, String)> {
    let text = match crate::policy::load_accepted(&**repo.backend())? {
        Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        None => SYNCED_SECRETS_POLICY.to_string(),
    };
    let mut h = blake3::Hasher::new();
    h.update(text.as_bytes());
    h.update(b"\0scopes\0");
    if let Ok(rings) = repo.keys().rings() {
        let mut scopes: Vec<String> = rings
            .into_iter()
            .filter(|r| repo.keys().is_member(&r.scope))
            .map(|r| r.scope)
            .collect();
        scopes.sort();
        scopes.dedup();
        for s in scopes {
            h.update(s.as_bytes());
            h.update(b"\0");
        }
    }
    Ok((Policy::parse(&text), h.finalize().to_hex().to_string()))
}

/// One-way import of a Git repository (`git_dir`) into `repo`.
pub fn import_git(repo: &mut Repo, git_dir: &Path, opts: &GitImportOptions) -> Result<GitImportReport> {
    let mut report = GitImportReport::default();
    let (policy, policy_hash) = import_policy(repo)?;

    let all_refs = list_refs(git_dir)?;
    let (head_branch, head_commit) = read_head(git_dir)?;

    let all_branch_names: HashSet<String> = all_refs
        .iter()
        .filter(|r| !r.is_tag)
        .map(|b| b.short_name.clone())
        .collect();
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

    let mut state = load_state(repo)?.unwrap_or_else(|| GitImportState {
        version: GIT_IMPORT_STATE_VERSION,
        source: String::new(),
        commits: BTreeMap::new(),
        refs: BTreeMap::new(),
        tag_names: BTreeMap::new(),
        policy_hash: String::new(),
        policy_commits: BTreeSet::new(),
    });
    state.commits.retain(|_, veil_id| repo.store().has(veil_id));
    if state.policy_hash != policy_hash {
        state.policy_commits.clear();
        state.policy_hash = policy_hash.clone();
    } else {
        state.policy_commits.retain(|oid| state.commits.contains_key(oid));
    }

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

    if opts.import_tags && opts.branches.is_empty() {
        for t in &all_tags {
            match (t.obj_type.as_str(), t.peeled_type.as_str()) {
                ("commit", _) => push_tip(&t.oid),
                ("tag", "commit") if !t.peeled_oid.is_empty() => push_tip(&t.peeled_oid),
                _ => {}
            }
        }
    }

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

    let mut commit_order = rev_list_topo(git_dir, &tip_oids, &exclude_oids)?;
    if !exclude_oids.is_empty() {
        let mut known: HashSet<&str> = state.commits.keys().map(String::as_str).collect();
        let mut complete = true;
        for (oid, parents) in &commit_order {
            if parents.iter().any(|p| !known.contains(p.as_str())) {
                complete = false;
                break;
            }
            known.insert(oid.as_str());
        }
        if complete && tip_oids.iter().any(|t| !known.contains(t.as_str())) {
            complete = false;
        }
        if !complete {
            commit_order = rev_list_topo(git_dir, &tip_oids, &[])?;
        }
    }

    let hash_bytes = tip_oids
        .first()
        .or_else(|| commit_order.first().map(|(oid, _)| oid))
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
        let mut commit_trees: HashMap<String, String> = HashMap::new();
        let mut conv = TreeConverter {
            store: &store,
            cat: &mut cat,
            hash_bytes,
            policy: &policy,
            tree_cache: HashMap::new(),
            leaf_cache: HashMap::new(),
            commit_had_redacted: false,
            report: &mut report,
        };

        for (oid, eff_parents) in &commit_order {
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

            // Reuse unchanged subtrees/leaves only from a mapped parent converted under the exact same policy + key-scope set.
            let parent_hint: Option<(String, ObjectId)> = if let Some(p_oid) = eff_parents.first() {
                if let Some(&veil_p) = state.commits.get(p_oid) {
                    if state.policy_commits.contains(p_oid) {
                        let p_git_tree = if let Some(t) = commit_trees.get(p_oid) {
                            Some(t.clone())
                        } else {
                            match conv.cat.read_object(p_oid) {
                                Ok((GitObjKind::Commit, p_raw)) => {
                                    let t = parse_git_commit(&p_raw)?.tree;
                                    commit_trees.insert(p_oid.clone(), t.clone());
                                    Some(t)
                                }
                                Ok(_) | Err(VeilError::NotFound(_)) => None,
                                Err(e) => return Err(e),
                            }
                        };
                        match p_git_tree {
                            Some(gt) => store.snapshot(&veil_p).ok().map(|s| (gt, s.tree)),
                            None => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            conv.commit_had_redacted = false;
            let tree_id = conv.convert_root(
                &gc.tree,
                parent_hint.as_ref().map(|(gt, vt)| (gt.as_str(), *vt)),
            )?;
            if commit_trees.len() >= MAX_CACHE_ENTRIES {
                commit_trees.clear();
            }
            commit_trees.insert(oid.clone(), gc.tree);

            let parents = if eff_parents.is_empty() {
                vec![root_id]
            } else {
                let mut ps = Vec::with_capacity(eff_parents.len());
                for p in eff_parents {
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
            if !conv.commit_had_redacted {
                state.policy_commits.insert(oid.clone());
            }
            conv.report.commits_imported += 1;
        }
    }

    let mut used_names: HashSet<String> = all_branch_names.clone();
    for (full_ref, mapped) in &state.tag_names {
        if full_ref.starts_with("refs/heads/") {
            used_names.insert(mapped.clone());
        }
    }

    let mut imported_branches: Vec<(&str, ObjectId)> = Vec::new();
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
        used_names.insert(b.short_name.clone());
        imported_branches.push((b.short_name.as_str(), target));
        let desired_tag = Tag::new(target);
        if tx.view.tags.get(&b.short_name) != Some(&desired_tag) {
            let prev_target = tx.view.tags.get(&b.short_name).map(|t| t.target);
            let moved_backwards = match prev_target {
                Some(old) if old != target => !tx.repo().is_ancestor(&old, &target).unwrap_or(false),
                _ => false,
            };
            tx.view.tags.insert(b.short_name.clone(), desired_tag);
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

    if report.default_branch.is_none() {
        let chosen = head_branch
            .as_deref()
            .and_then(|name| imported_branches.iter().find(|(n, _)| *n == name).map(|&(n, id)| (n.to_string(), id)))
            .or_else(|| {
                ["main", "trunk", "master"]
                    .iter()
                    .find_map(|name| imported_branches.iter().find(|(n, _)| n == name).map(|&(n, id)| (n.to_string(), id)))
            })
            .or_else(|| imported_branches.first().map(|&(n, id)| (n.to_string(), id)));
        report.default_branch = chosen;
    }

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
                continue;
            };

            let veil_name = if let Some(prev) = state.tag_names.get(&t.full_name).filter(|n| !used_names.contains(*n)) {
                prev.clone()
            } else if !used_names.contains(&t.short_name) {
                t.short_name.clone()
            } else {
                let mut cand = format!("tags/{}", t.short_name);
                let mut n = 2usize;
                while used_names.contains(&cand) {
                    cand = format!("tags/{}-{n}", t.short_name);
                    n += 1;
                }
                let kind_label = if all_branch_names.contains(&t.short_name) { "branch" } else { "tag" };
                report.warnings.push(format!(
                    "Git tag '{}' collides with {kind_label} '{}'; imported as Veil tag '{cand}'",
                    t.short_name, t.short_name
                ));
                cand
            };

            if let Err(e) = validate_tag_name(&veil_name) {
                report.warnings.push(format!("skipped tag '{}': {e}", t.short_name));
                continue;
            }
            used_names.insert(veil_name.clone());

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

    if report.commits_imported == 0 && !tip_oids.is_empty() {
        report.commits_reused = state.commits.len();
    }

    tx.drop_ancestor_heads()?;
    tx.commit()?;

    state.version = GIT_IMPORT_STATE_VERSION;
    state.source = source_label;
    state.policy_hash = policy_hash;
    save_state(repo, &state)?;

    Ok(report)
}

/// Collect every tracked file and symlink path in `tree_id` (used to ensure translated `.gitignore` rules never hide already-tracked files).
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

fn escape_for_veilpolicy(pat: &str) -> String {
    let field_escaped = crate::policy::escape_field(pat);
    let mut out = String::with_capacity(field_escaped.len());
    let mut chars = field_escaped.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.push('\\');
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Translate root `.gitignore` lines into safe `.veilpolicy` `ignore` lines.
pub fn translate_gitignore(gitignore: &str, tracked_paths: &HashSet<String>) -> (Vec<String>, usize) {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped_negations = 0usize;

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

    let gitignore = gitignore.strip_prefix('\u{feff}').unwrap_or(gitignore);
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
        if seen.insert(pat.clone()) {
            candidates.push(pat);
        }
    }

    let rules = crate::policy::filter_safe_ignore_patterns(&candidates, &tracked_vpaths, &tracked_dirs);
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
        assert!(!rules.iter().any(|r| r.contains("generated.rs")));
    }
}
