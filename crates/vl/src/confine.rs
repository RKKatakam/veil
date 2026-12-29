//! Confinement of `vl ws exec` on Linux, and its resource limits.
//!
//! The command runs through **bubblewrap** (`bwrap`), which builds a
//! confined view of the machine without root:
//!
//! * the sandbox is bound read-write **at the project's real path**, and
//!   the command starts in the sub-folder `vl` was run from;
//! * the computer's tools (`/usr`, `/etc`, …) are bound read-only;
//! * `HOME`, `/tmp` and `/var/tmp` are empty and private; the Veil home is
//!   always hidden;
//! * an **allow-list** of toolchain and agent folders from the home
//!   (defaults, `--allow`, and `[exec.confine] allow` in the device-local
//!   configuration) is shown through overlays: the real folders are never
//!   written; the command's writes go to the workspace's own layers
//!   ([`Layers`], BUG-1025), or are thrown away after the run;
//! * the command gets its own pid, IPC and UTS namespaces, no
//!   capabilities, no further user namespaces, and with `--no-network`
//!   its own network namespace.
//!
//! Limits (`--memory`, `--cpus`, `--cpu-time`, `--pids`, `--timeout`) go
//! through a systemd user scope where there is one (`systemd-run --user
//! --scope`, which execs `bwrap` in place, so `vl` waits for `bwrap`
//! itself), else through `RLIMIT_CPU` and polling. `vl` and its reaper
//! are never inside the limits.
//!
//! `bwrap` runs in its own process group, and `--new-session` detaches the
//! command from the terminal, so `vl` forwards SIGINT and SIGQUIT to the
//! command's process group and SIGTERM and SIGHUP to the command, through a
//! pidfd.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    ffi::OsString,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;

use crate::render::{safe, warn};

/// `vl ws exec`'s confinement and limit flags.
#[derive(Args, Debug, Clone, Default)]
pub struct ConfineArgs {
    /// Run without confinement: the command can read and change everything your user can.
    #[arg(long, conflicts_with_all = ["allow", "no_network", "private_ports", "seed", "memory", "cpus", "cpu_time", "pids", "timeout", "limits"])]
    pub unconfined: bool,
    /// Also show PATH (a folder or file of this machine) to the command; its writes go to the workspace's own layer, never to PATH. Repeatable.
    #[arg(long, value_name = "PATH")]
    pub allow: Vec<String>,
    /// No network: the command gets only a private loopback.
    #[arg(long)]
    pub no_network: bool,
    /// A private loopback that keeps outbound access: the command gets its own network, so every run can bind 127.0.0.1:5432 or :8080 at once, and reaches the outside through pasta (from passt). The host's loopback is not reachable from it.
    #[arg(long, conflicts_with = "no_network")]
    pub private_ports: bool,
    /// Mount the directory SRC at DEST (absolute paths) with a writable layer of this run's own on top: every run starts from SRC as it is, nothing is copied, SRC is never written, and the run's writes vanish when it exits. Repeatable.
    #[arg(long, value_name = "SRC:DEST")]
    pub seed: Vec<String>,
    /// Memory limit, e.g. 4G or 512M.
    #[arg(long, value_name = "SIZE")]
    pub memory: Option<String>,
    /// CPU rate limit, in CPUs, e.g. 2 or 0.5.
    #[arg(long, value_name = "N")]
    pub cpus: Option<String>,
    /// Total CPU-time limit, e.g. 30m or 90s.
    #[arg(long, value_name = "DURATION")]
    pub cpu_time: Option<String>,
    /// Limit on the number of processes and threads.
    #[arg(long, value_name = "N")]
    pub pids: Option<String>,
    /// Wall-clock limit, e.g. 45m: at the deadline everything in the sandbox is stopped.
    #[arg(long, value_name = "DURATION")]
    pub timeout: Option<String>,
    /// best-effort (the default): run, saying which limits are soft here; strict: refuse unless the kernel enforces every limit.
    #[arg(long, value_name = "MODE", value_parser = ["best-effort", "strict"])]
    pub limits: Option<String>,
}

/// Folders and files of the home shown to the command by default, when
/// they exist: toolchains, and coding agents' own
/// configuration. Never `~/.ssh`, `~/.gnupg` or the Veil home.
pub const DEFAULT_ALLOW: &[&str] = &[
    ".cargo",
    ".rustup",
    ".local/bin",
    ".local/share/claude",
    ".nvm",
    ".pyenv",
    ".volta",
    ".bun",
    ".deno",
    ".claude",
    ".claude.json",
    ".codex",
    ".gemini",
];

const MASKED: &[&str] = &["credentials", "credentials.toml"];

const INSTALL: &str = "install bubblewrap (`apt install bubblewrap`, `dnf install bubblewrap` or `pacman -S bubblewrap`)";
const READ_ONLY: [&str; 11] = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix", "/sys"];

const INSTALL_PASTA: &str =
    "--private-ports needs pasta (from passt), which is not installed: install passt (`apt install passt`, `dnf install passt` or `pacman -S passt`); nothing was run";
const OPT_OUT: &str =
    "or run with --unconfined (the command can then read and change everything your user can)";

const LIMIT_KEYS: [&str; 6] = ["memory", "cpus", "cpu-time", "pids", "timeout", "mode"];

/// The device-local `[exec]` configuration.
#[derive(Default, Debug)]
struct Config {
    allow: Vec<PathBuf>,
    limits: BTreeMap<String, String>,
}

fn load_config(root: &Path, home: Option<&Path>) -> Result<Config> {
    let mut c = Config::default();
    let files = [
        crate::ctx::veil_home().join(crate::attr_cmd::CONFIG_FILE),
        veil_core::repo::state_dir(root).join("local").join(crate::attr_cmd::CONFIG_FILE),
    ];
    for file in files {
        let Ok(meta) = std::fs::symlink_metadata(&file) else { continue };
        if !meta.is_file() || meta.len() > 1 << 20 {
            bail!("{} is not a regular file under 1 MiB", file.display());
        }
        let text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
        let doc = text
            .parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("parsing {}", file.display()))?;
        let Some(exec) = doc.get("exec") else { continue };
        let exec = exec.as_table_like().ok_or_else(|| anyhow!("{}: [exec] must be a table", file.display()))?;
        for (key, item) in exec.iter() {
            let table = item
                .as_table_like()
                .ok_or_else(|| anyhow!("{}: [exec.{key}] must be a table", file.display()))?;
            match key {
                "confine" => {
                    for (k, v) in table.iter() {
                        if k != "allow" {
                            bail!("{}: unknown setting exec.confine.{k} (only `allow`)", file.display());
                        }
                        let list = v
                            .as_array()
                            .ok_or_else(|| anyhow!("{}: exec.confine.allow must be a list of paths", file.display()))?;
                        for p in list.iter() {
                            let s = p
                                .as_str()
                                .ok_or_else(|| anyhow!("{}: exec.confine.allow must be a list of paths", file.display()))?;
                            let path = expand_home(s, home).ok_or_else(|| {
                                anyhow!("{}: exec.confine.allow: {} is not an absolute path or ~/…", file.display(), safe(s))
                            })?;
                            c.allow.push(path);
                        }
                    }
                }
                "limits" => {
                    for (k, v) in table.iter() {
                        if !LIMIT_KEYS.contains(&k) {
                            bail!("{}: unknown setting exec.limits.{k} (one of {})", file.display(), LIMIT_KEYS.join(", "));
                        }
                        let value = match v.as_value() {
                            Some(toml_edit::Value::String(s)) => s.value().clone(),
                            Some(toml_edit::Value::Integer(i)) => i.value().to_string(),
                            Some(toml_edit::Value::Float(f)) => f.value().to_string(),
                            _ => bail!("{}: exec.limits.{k} must be a string or a number", file.display()),
                        };
                        c.limits.insert(k.to_string(), value);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(c)
}

fn expand_home(s: &str, home: Option<&Path>) -> Option<PathBuf> {
    if s == "~" {
        return home.map(Path::to_path_buf);
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return home.map(|h| h.join(rest));
    }
    let p = PathBuf::from(s);
    p.is_absolute().then_some(p)
}

fn normal(p: &Path) -> Option<PathBuf> {
    if !p.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Unix file identity: `(st_dev, st_ino)`.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FileId {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn file_id(p: &Path) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some(FileId { dev: m.dev(), ino: m.ino() })
}

#[cfg(unix)]
fn symlink_file_id(p: &Path) -> Option<(FileId, u64, bool)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p).ok()?;
    let ft = m.file_type();
    // Track regular files, Unix domain sockets (e.g. daemon.sock), FIFOs, etc. — anything hard-linkable that isn't a dir or symlink.
    let non_dir_leaf = !ft.is_dir() && !ft.is_symlink();
    Some((FileId { dev: m.dev(), ino: m.ino() }, m.nlink(), non_dir_leaf))
}

fn join_rel(base: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    }
}

fn split_existing(p: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = p.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    let mut hops = 0usize;
    loop {
        if let Ok(real) = cur.canonicalize() {
            let mut rem = PathBuf::new();
            for comp in tail.into_iter().rev() {
                rem.push(comp);
            }
            return Some((real, rem));
        }
        if hops < 40 {
            if let Ok(target) = std::fs::read_link(&cur) {
                hops += 1;
                cur = match target.is_absolute() {
                    true => target,
                    false => cur.parent()?.join(target),
                };
                continue;
            }
        }
        let name = cur.file_name()?.to_os_string();
        tail.push(name);
        cur = cur.parent()?.to_path_buf();
    }
}

#[cfg(unix)]
fn ancestor_ids(p: &Path) -> HashSet<FileId> {
    let mut out = HashSet::new();
    let Some((mut cur, _)) = split_existing(p) else { return out };
    loop {
        if let Some(id) = file_id(&cur) {
            out.insert(id);
        }
        if !cur.pop() {
            break;
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn make_dev(maj: u32, min: u32) -> u64 {
    libc::makedev(maj, min) as u64
}

#[cfg(all(unix, not(target_os = "linux")))]
fn make_dev(maj: u32, min: u32) -> u64 {
    ((maj as u64) << 32) | (min as u64)
}

#[cfg(unix)]
fn unescape_mountinfo_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && (b'0'..=b'3').contains(&raw[i + 1])
            && (b'0'..=b'7').contains(&raw[i + 2])
            && (b'0'..=b'7').contains(&raw[i + 3])
        {
            let v = ((raw[i + 1] - b'0') << 6) | ((raw[i + 2] - b'0') << 3) | (raw[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

#[cfg(unix)]
fn unescape_mountinfo(raw: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(OsString::from_vec(unescape_mountinfo_bytes(raw)))
}

#[cfg(unix)]
fn split_escaped_colons(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            cur.push(raw[i + 1]);
            i += 2;
        } else if raw[i] == b':' {
            parts.push(std::mem::take(&mut cur));
            i += 1;
        } else {
            cur.push(raw[i]);
            i += 1;
        }
    }
    parts.push(cur);
    parts
}

#[cfg(unix)]
#[derive(Clone, Debug)]
struct MountEntry {
    dev: u64,
    root: PathBuf,
    mount_point: PathBuf,
    /// Backing host directories visible in `mountinfo` (`overlay` lowerdir /
    /// upperdir, or `fuse.*` whose mount source is an absolute directory path,
    /// such as `fuse.bindfs`).
    backing: Vec<PathBuf>,
    /// True for FUSE mounts (`fuse.*`) that can traverse into submounts beneath
    /// `backing`; false for `overlay`, whose layers stay within each layer's
    /// single vfsmount.
    crosses_mounts: bool,
}

/// Mounts of the current mount namespace (from `/proc/self/mountinfo` on
/// Linux; empty on non-Linux, where confinement is not built yet).
#[cfg(unix)]
#[derive(Clone, Debug, Default)]
struct MountTable {
    entries: Vec<MountEntry>,
}

#[cfg(unix)]
impl MountTable {
    fn load() -> Result<MountTable> {
        #[cfg(target_os = "linux")]
        {
            let raw = std::fs::read("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
            Ok(Self::parse(&raw, |p, is_fuse| {
                if is_fuse {
                    p.canonicalize().ok().filter(|c| c.is_dir())
                } else {
                    p.canonicalize().ok().or_else(|| normal(p)).or_else(|| Some(p.to_path_buf()))
                }
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(MountTable::default())
        }
    }

    fn parse(raw: &[u8], resolve_backing: impl Fn(&Path, bool) -> Option<PathBuf>) -> MountTable {
        let mut entries = Vec::new();
        for line in raw.split(|&b| b == b'\n') {
            let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            let Some(sep) = fields.iter().position(|f| *f == b"-") else { continue };
            if sep < 6 || sep + 3 >= fields.len() {
                continue;
            }
            let Ok(dev_s) = std::str::from_utf8(fields[2]) else { continue };
            let Some((maj_s, min_s)) = dev_s.split_once(':') else { continue };
            let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) else { continue };
            let dev = make_dev(maj, min);
            let root = unescape_mountinfo(fields[3]);
            let mount_point = unescape_mountinfo(fields[4]);
            let fs_type = fields[sep + 1];
            let mount_source = fields[sep + 2];
            let super_opts = fields[sep + 3];
            let mut backing = Vec::new();
            let mut crosses_mounts = false;
            if fs_type == b"overlay" {
                use std::os::unix::ffi::OsStringExt;
                for opt in super_opts.split(|&b| b == b',') {
                    if let Some(val) = opt.strip_prefix(b"lowerdir=") {
                        let unescaped = unescape_mountinfo_bytes(val);
                        for part in split_escaped_colons(&unescaped) {
                            let p = PathBuf::from(OsString::from_vec(part));
                            if p.is_absolute() {
                                if let Some(r) = resolve_backing(&p, false) {
                                    backing.push(r);
                                }
                            }
                        }
                    } else if let Some(val) = opt
                        .strip_prefix(b"lowerdir+=")
                        .or_else(|| opt.strip_prefix(b"datadir+="))
                        .or_else(|| opt.strip_prefix(b"upperdir="))
                    {
                        let p = unescape_mountinfo(val);
                        if p.is_absolute() {
                            if let Some(r) = resolve_backing(&p, false) {
                                backing.push(r);
                            }
                        }
                    }
                }
            } else if fs_type.starts_with(b"fuse.") && mount_source.starts_with(b"/") {
                let p = unescape_mountinfo(mount_source);
                if let Some(r) = resolve_backing(&p, true) {
                    backing.push(r);
                    crosses_mounts = true;
                }
            }
            entries.push(MountEntry { dev, root, mount_point, backing, crosses_mounts });
        }
        MountTable { entries }
    }

    fn active_mount_idx(&self, path: &Path) -> Option<usize> {
        // Always pick the topmost (last) mount at the deepest (longest) matching `mount_point`.
        // Stacked mounts in `/proc/self/mountinfo` are ordered bottom-to-top, and VFS path lookup
        // always resolves to the topmost mount regardless of overlayfs `st_dev` reporting.
        let mut best: Option<usize> = None;
        let mut best_len = 0usize;
        for (idx, m) in self.entries.iter().enumerate() {
            if !path.starts_with(&m.mount_point) {
                continue;
            }
            let len = m.mount_point.as_os_str().len();
            if len >= best_len {
                best = Some(idx);
                best_len = len;
            }
        }
        best
    }

    fn aliases(&self, target: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let Some((ex, rem)) = split_existing(target) else {
            return (normal(target).into_iter().collect(), Vec::new());
        };
        self.aliases_for(&ex, &rem)
    }

    fn aliases_for(&self, ex: &Path, rem: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
        const MAX_BACKING_DEPTH: usize = 8;
        const MAX_ALIASES: usize = 4096;
        let initial = join_rel(ex, rem);
        let mut exact = vec![initial.clone()];
        let mut subtrees = Vec::new();
        let mut seen_exact: HashSet<PathBuf> = HashSet::from([initial.clone()]);
        let mut seen_sub: HashSet<PathBuf> = HashSet::new();
        let mut seen_fs: HashSet<(u64, PathBuf, bool)> = HashSet::new();
        let mut queue: VecDeque<(PathBuf, bool, Vec<usize>)> = VecDeque::from([(initial, false, Vec::new())]);
        while let Some((cur_full, is_sub, used_backing)) = queue.pop_front() {
            let cur_m0_idx = self.active_mount_idx(&cur_full);
            let mut push = |alias: PathBuf, sub: bool, used: Vec<usize>| {
                if seen_exact.len() + seen_sub.len() >= MAX_ALIASES {
                    return;
                }
                let inserted = if sub {
                    seen_sub.insert(alias.clone()) && !seen_exact.contains(&alias)
                } else {
                    seen_exact.insert(alias.clone())
                };
                if inserted {
                    if sub {
                        subtrees.push(alias.clone());
                    } else {
                        exact.push(alias.clone());
                    }
                    queue.push_back((alias, sub, used));
                }
            };
            if used_backing.len() < MAX_BACKING_DEPTH {
                for (m_idx, m) in self.entries.iter().enumerate() {
                    if m.backing.is_empty() || used_backing.contains(&m_idx) || cur_m0_idx == Some(m_idx) {
                        continue;
                    }
                    let m_root_rel = m.root.strip_prefix("/").unwrap_or(&m.root);
                    for b in &m.backing {
                        let eff_b = join_rel(b, m_root_rel);
                        if let Ok(sub) = cur_full.strip_prefix(&eff_b) {
                            if !m.crosses_mounts && cur_m0_idx != self.active_mount_idx(b) {
                                continue;
                            }
                            let alias = join_rel(&m.mount_point, sub);
                            if self.active_mount_idx(&alias) == Some(m_idx) {
                                let mut next_used = used_backing.clone();
                                next_used.push(m_idx);
                                push(alias, is_sub, next_used);
                            }
                        } else if eff_b.starts_with(&cur_full) {
                            let alias = m.mount_point.clone();
                            if self.active_mount_idx(&alias) == Some(m_idx) {
                                let mut next_used = used_backing.clone();
                                next_used.push(m_idx);
                                push(alias, true, next_used);
                            }
                        }
                    }
                }
            }
            let Some(m0_idx) = cur_m0_idx else { continue };
            let m0 = &self.entries[m0_idx];
            let Ok(rel_full) = cur_full.strip_prefix(&m0.mount_point) else { continue };
            let fs_path = join_rel(&m0.root, rel_full);
            if seen_fs.insert((m0.dev, fs_path.clone(), is_sub)) {
                for (m_idx, m) in self.entries.iter().enumerate() {
                    if m.dev != m0.dev {
                        continue;
                    }
                    if let Ok(sub) = fs_path.strip_prefix(&m.root) {
                        let alias = join_rel(&m.mount_point, sub);
                        if self.active_mount_idx(&alias) == Some(m_idx) {
                            push(alias, is_sub, used_backing.clone());
                        }
                    } else if m.root.starts_with(&fs_path) {
                        let alias = m.mount_point.clone();
                        if self.active_mount_idx(&alias) == Some(m_idx) {
                            push(alias, true, used_backing.clone());
                        }
                    }
                }
                if used_backing.len() < MAX_BACKING_DEPTH && !used_backing.contains(&m0_idx) {
                    let fs_rel = fs_path.strip_prefix("/").unwrap_or(&fs_path);
                    for b in &m0.backing {
                        let b_idx = self.active_mount_idx(b);
                        if b_idx == Some(m0_idx) {
                            continue;
                        }
                        let back = join_rel(b, fs_rel);
                        let back_idx = self.active_mount_idx(&back);
                        if back_idx == Some(m0_idx) {
                            continue;
                        }
                        if !m0.crosses_mounts && back_idx != b_idx {
                            continue;
                        }
                        let mut next_used = used_backing.clone();
                        next_used.push(m0_idx);
                        push(back, is_sub, next_used);
                    }
                }
            }
        }
        (exact, subtrees)
    }

    fn all_aliases(&self, target: &Path) -> Vec<PathBuf> {
        let (mut exact, subtrees) = self.aliases(target);
        exact.extend(subtrees);
        exact
    }

    /// Expand `src` to all of its own aliases plus the backing roots of any active overlay/FUSE mounts
    /// mounted strictly underneath a directory alias (bounded BFS), so hard-link walks inspect backing layers.
    fn hardlink_walk_roots(&self, src: &Path) -> Vec<PathBuf> {
        const MAX_BACKING_DEPTH: usize = 8;
        const MAX_ROOTS: usize = 4096;
        let mut out = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();
        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        for a in self.all_aliases(src) {
            if seen.insert(a.clone()) {
                out.push(a.clone());
                queue.push_back((a, 0));
            }
        }
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= MAX_BACKING_DEPTH || out.len() >= MAX_ROOTS {
                continue;
            }
            for (m_idx, m) in self.entries.iter().enumerate() {
                if m.backing.is_empty() || m.mount_point == cur || !m.mount_point.starts_with(&cur) {
                    continue;
                }
                if self.active_mount_idx(&m.mount_point) != Some(m_idx) {
                    continue;
                }
                let m_root_rel = m.root.strip_prefix("/").unwrap_or(&m.root);
                for b in &m.backing {
                    let eff_b = join_rel(b, m_root_rel);
                    if !m.crosses_mounts && self.active_mount_idx(&eff_b) != self.active_mount_idx(b) {
                        continue;
                    }
                    for a in self.all_aliases(&eff_b) {
                        if out.len() >= MAX_ROOTS {
                            break;
                        }
                        if seen.insert(a.clone()) {
                            out.push(a.clone());
                            queue.push_back((a, depth + 1));
                        }
                    }
                }
            }
        }
        out
    }
}

/// A host directory (existing or not-yet-created) that must stay out of
/// `--allow` and `--seed` under every name, symlink, file identity, or mount
/// alias (BUG-1516, BUG-1519).
#[cfg(unix)]
struct ProtectedDir {
    exact: Vec<PathBuf>,
    subtrees: Vec<PathBuf>,
    named: Option<PathBuf>,
    self_id: Option<FileId>,
    ancestors: HashSet<FileId>,
}

#[cfg(unix)]
impl ProtectedDir {
    fn new(target: &Path, mounts: &MountTable) -> ProtectedDir {
        let (mut exact, subtrees) = mounts.aliases(target);
        let named = normal(target);
        if let Some(n) = &named {
            if !exact.contains(n) {
                exact.push(n.clone());
            }
        }
        ProtectedDir {
            exact,
            subtrees,
            named,
            self_id: file_id(target),
            ancestors: ancestor_ids(target),
        }
    }

    fn all_paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.exact.iter().chain(self.subtrees.iter())
    }

    fn contains_path(&self, src: &Path, src_ancestors: &HashSet<FileId>) -> bool {
        self.all_paths().any(|a| src.starts_with(a)) || self.self_id.is_some_and(|id| src_ancestors.contains(&id))
    }

    fn held_by(&self, dest: &Path, src: &Path, src_id: Option<FileId>, include_subtrees: bool) -> bool {
        self.exact.iter().any(|a| a.starts_with(src))
            || (include_subtrees && self.subtrees.iter().any(|a| a.starts_with(src)))
            || self.named.as_ref().is_some_and(|n| n.starts_with(dest))
            || src_id.is_some_and(|id| self.ancestors.contains(&id))
    }
}

/// Index of non-symlink leaves (including sockets) in the Veil home and
/// daemon run and state directories, and of masked credentials. Walk an
/// allowed directory only for multiply linked leaves on a reachable device.
#[cfg(unix)]
struct HardLinkedSecrets {
    /// Private leaves indexed by inode for direct `--allow` checks.
    veil_files: HashMap<FileId, PathBuf>,
    /// Subset of `veil_files` with `st_nlink > 1`.
    veil_hardlinked: HashMap<FileId, PathBuf>,
    /// Masked credential files (`~/.cargo/credentials*`, etc.).
    cred_files: HashSet<FileId>,
    /// Subset of `cred_files` with `st_nlink > 1`.
    cred_hardlinked: HashSet<FileId>,
}

#[cfg(unix)]
impl HardLinkedSecrets {
    fn collect(veil_dirs: &[PathBuf], cred_paths: &[PathBuf], mounts: &MountTable) -> HardLinkedSecrets {
        let mut veil_files = HashMap::new();
        let mut veil_hardlinked = HashMap::new();
        let vh = crate::ctx::veil_home();
        let dp = crate::daemon::paths();
        // Skip the bounded daemon object store (up to 500k cached objects) while protecting veil_home, daemon run (daemon.sock), and daemon state metadata.
        let store_roots: Vec<PathBuf> = mounts
            .all_aliases(&dp.store)
            .into_iter()
            .filter_map(|p| p.canonicalize().ok())
            .collect();
        let is_in_store = |p: &Path| store_roots.iter().any(|s| p.starts_with(s));
        let mut roots: Vec<(PathBuf, PathBuf)> = Vec::new();
        for dir in veil_dirs.iter().chain([&vh, &dp.run, &dp.state]) {
            for alias in mounts.all_aliases(dir) {
                let Ok(real) = alias.canonicalize() else { continue };
                if is_in_store(&real) {
                    continue;
                }
                if roots.iter().any(|(_, existing)| real.starts_with(existing)) {
                    continue;
                }
                roots.retain(|(_, existing)| !existing.starts_with(&real));
                roots.push((dir.clone(), real));
            }
        }
        let mut seen_dirs: HashSet<FileId> = HashSet::new();
        for (label, real) in roots {
            if let Some((did, _, _)) = symlink_file_id(&real) {
                if !seen_dirs.insert(did) {
                    continue;
                }
            }
            let mut stack = vec![(real, 0usize)];
            while let Some((d, depth)) = stack.pop() {
                if depth > 8 {
                    continue;
                }
                if is_in_store(&d) {
                    continue;
                }
                let Ok(rd) = std::fs::read_dir(&d) else { continue };
                for entry in rd.flatten() {
                    let p = entry.path();
                    if is_in_store(&p) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else { continue };
                    if ft.is_dir() {
                        if let Some((did, _, _)) = symlink_file_id(&p) {
                            if seen_dirs.insert(did) {
                                stack.push((p, depth + 1));
                            }
                        }
                    } else if !ft.is_symlink() {
                        if let Some((id, nlink, true)) = symlink_file_id(&p) {
                            veil_files.insert(id, label.clone());
                            if nlink > 1 {
                                veil_hardlinked.insert(id, label.clone());
                            }
                        }
                    }
                }
            }
        }
        let mut cred_files = HashSet::new();
        let mut cred_hardlinked = HashSet::new();
        for p in cred_paths {
            for alias in mounts.all_aliases(p) {
                if let Ok(c) = alias.canonicalize() {
                    if let Some((id, nlink, true)) = symlink_file_id(&c) {
                        cred_files.insert(id);
                        if nlink > 1 {
                            cred_hardlinked.insert(id);
                        }
                    }
                }
            }
        }
        HardLinkedSecrets { veil_files, veil_hardlinked, cred_files, cred_hardlinked }
    }

    fn device_reachable_under(&self, dir: &Path, dir_dev: u64, mounts: &MountTable, devs: &HashSet<u64>) -> bool {
        devs.contains(&dir_dev) || mounts.entries.iter().any(|m| devs.contains(&m.dev) && m.mount_point.starts_with(dir))
    }

    fn walk_hardlinked(
        &self,
        src: &Path,
        root_id: FileId,
        mounts: &MountTable,
        devs: &HashSet<u64>,
        visited: &mut HashSet<FileId>,
        mut on_link: impl FnMut(FileId, PathBuf) -> bool,
    ) {
        if !visited.insert(root_id) {
            return;
        }
        let mut stack = vec![(src.to_path_buf(), root_id.dev)];
        while let Some((d, dev)) = stack.pop() {
            if !self.device_reachable_under(&d, dev, mounts, devs) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if let Some((did, _, _)) = symlink_file_id(&p) {
                        if visited.insert(did) {
                            stack.push((p, did.dev));
                        }
                    }
                } else if let Some((fid, nlink, true)) = symlink_file_id(&p) {
                    if nlink > 1 && on_link(fid, p) {
                        return;
                    }
                }
            }
        }
    }

    fn find_veil_link(&self, src: &Path, mounts: &MountTable) -> Option<(PathBuf, PathBuf)> {
        if self.veil_files.is_empty() {
            return None;
        }
        if self.veil_hardlinked.is_empty() {
            if let Some((_, _, true)) = symlink_file_id(src) {
                for alias in mounts.all_aliases(src) {
                    if let Some((id, _, true)) = symlink_file_id(&alias) {
                        if let Some(v) = self.veil_files.get(&id) {
                            return Some((v.clone(), alias));
                        }
                    }
                }
            }
            return None;
        }
        let devs: HashSet<u64> = self.veil_hardlinked.keys().map(|k| k.dev).collect();
        let mut visited: HashSet<FileId> = HashSet::new();
        for alias in mounts.hardlink_walk_roots(src) {
            let Some((id, _, is_file)) = symlink_file_id(&alias) else { continue };
            if is_file {
                if let Some(v) = self.veil_files.get(&id) {
                    return Some((v.clone(), alias));
                }
                continue;
            }
            let mut found = None;
            self.walk_hardlinked(&alias, id, mounts, &devs, &mut visited, |fid, p| {
                if let Some(v) = self.veil_hardlinked.get(&fid) {
                    found = Some((v.clone(), p));
                    return true;
                }
                false
            });
            if found.is_some() {
                return found;
            }
        }
        None
    }

    /// Return host paths of hard-linked credential files reachable under `src` (including backing mount layers and submounts; callers expand mount aliases via `aliases(&host, true)` so sibling bind mounts are masked too).
    fn find_cred_link_hosts(&self, src: &Path, mounts: &MountTable) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if self.cred_files.is_empty() {
            return out;
        }
        if self.cred_hardlinked.is_empty() {
            if let Some((_, _, true)) = symlink_file_id(src) {
                for alias in mounts.all_aliases(src) {
                    if let Some((id, _, true)) = symlink_file_id(&alias) {
                        if self.cred_files.contains(&id) {
                            out.push(alias);
                        }
                    }
                }
            }
            return out;
        }
        let devs: HashSet<u64> = self.cred_hardlinked.iter().map(|k| k.dev).collect();
        let mut visited: HashSet<FileId> = HashSet::new();
        for alias in mounts.hardlink_walk_roots(src) {
            let Some((id, _, is_file)) = symlink_file_id(&alias) else { continue };
            if is_file {
                if self.cred_files.contains(&id) {
                    out.push(alias);
                }
                continue;
            }
            self.walk_hardlinked(&alias, id, mounts, &devs, &mut visited, |fid, p| {
                if self.cred_hardlinked.contains(&fid) {
                    out.push(p);
                }
                false
            });
        }
        out
    }
}

#[cfg(test)]
fn seed(spec: &str, root: &Path, home: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
    #[cfg(unix)]
    {
        let mounts = MountTable::load()?;
        let private_dirs = crate::ctx::veil_private_dirs();
        let hardlinks = HardLinkedSecrets::collect(&private_dirs, &[], &mounts);
        seed_with(spec, root, home, &mounts, &private_dirs, &hardlinks)
    }
    #[cfg(not(unix))]
    {
        seed_with(spec, root, home)
    }
}

fn seed_with(
    spec: &str,
    root: &Path,
    home: Option<&Path>,
    #[cfg(unix)] mounts: &MountTable,
    #[cfg(unix)] private_dirs: &[PathBuf],
    #[cfg(unix)] hardlinks: &HardLinkedSecrets,
) -> Result<(PathBuf, PathBuf)> {
    let shown = safe(spec);
    let (src, dest) = match spec.split(':').collect::<Vec<_>>()[..] {
        [s, d] if !s.is_empty() && !d.is_empty() => (Path::new(s), Path::new(d)),
        _ => bail!("--seed {shown}: give SRC:DEST, two absolute paths (neither may hold ':')"),
    };
    if !src.is_absolute() {
        bail!("--seed {shown}: SRC must be an absolute path");
    }
    let src = match src.canonicalize() {
        Ok(s) if s.is_dir() => s,
        Ok(_) => bail!("--seed {shown}: SRC is not a directory"),
        Err(_) => bail!("--seed {shown}: SRC: no such directory"),
    };
    if src == Path::new("/") {
        bail!("--seed {shown}: SRC is the whole machine");
    }
    #[cfg(unix)]
    {
        let src_id = file_id(&src);
        let src_ancestors = ancestor_ids(&src);
        if let Some(h) = home {
            let ph = ProtectedDir::new(h, mounts);
            if ph.held_by(&src, &src, src_id, false) {
                bail!("--seed {shown}: SRC is your home, or holds it (keys, other projects); seed a directory of its own");
            }
        }
        for vh in private_dirs {
            let pv = ProtectedDir::new(vh, mounts);
            if pv.contains_path(&src, &src_ancestors) || pv.held_by(&src, &src, src_id, true) {
                bail!("--seed {shown}: SRC is the Veil home or the Veil daemon's folder, inside one, or holds one");
            }
        }
        if hardlinks.find_veil_link(&src, mounts).is_some() {
            bail!("--seed {shown}: SRC holds a hard link to a file in the Veil home or the Veil daemon's folder");
        }
        let pr = ProtectedDir::new(root, mounts);
        if pr.contains_path(&src, &src_ancestors) || pr.held_by(&src, &src, src_id, true) {
            bail!("--seed {shown}: SRC is the project, inside it, or holds it; the sandbox already shows the project's files");
        }
    }
    #[cfg(not(unix))]
    {
        let overlaps = |p: &Path| src.starts_with(p) || p.starts_with(&src);
        if home.and_then(|h| h.canonicalize().ok()).is_some_and(|h| h.starts_with(&src)) {
            bail!("--seed {shown}: SRC is your home, or holds it (keys, other projects); seed a directory of its own");
        }
        for vh in crate::ctx::veil_private_dirs() {
            if [Some(vh.clone()), vh.canonicalize().ok()].iter().flatten().any(|v| overlaps(v)) {
                bail!("--seed {shown}: SRC is the Veil home or the Veil daemon's folder, inside one, or holds one");
            }
        }
        if overlaps(root) {
            bail!("--seed {shown}: SRC is the project, inside it, or holds it; the sandbox already shows the project's files");
        }
    }
    let dest = normal(dest).ok_or_else(|| anyhow!("--seed {shown}: DEST must be an absolute path without '..'"))?;
    if dest == Path::new("/") {
        bail!("--seed {shown}: DEST is the whole machine");
    }
    if dest.starts_with(root) || root.starts_with(&dest) {
        bail!("--seed {shown}: DEST is where the sandbox shows the project, inside it, or holds it");
    }
    if let Some(ro) = READ_ONLY.iter().chain(&["/proc", "/dev"]).find(|r| dest.starts_with(r)) {
        bail!(
            "--seed {shown}: DEST is inside {ro}, which the sandbox shows read-only (or as the system's): give a place such as /tmp/NAME, /srv/NAME or ~/NAME"
        );
    }
    Ok((src, dest))
}

/// One limit: its value, and how the user wrote it (for messages).
#[derive(Clone, Debug)]
struct Limit<T> {
    value: T,
    shown: String,
}

/// The resource limits of a run.
#[derive(Clone, Debug, Default)]
struct Limits {
    memory: Option<Limit<u64>>,
    cpus: Option<Limit<f64>>,
    cpu_time: Option<Limit<Duration>>,
    pids: Option<Limit<u64>>,
    timeout: Option<Limit<Duration>>,
    strict: bool,
}

impl Limits {
    fn new(a: &ConfineArgs, cfg: &BTreeMap<String, String>) -> Result<Limits> {
        let pick = |flag: &Option<String>, key: &str| flag.clone().or_else(|| cfg.get(key).cloned());
        fn parsed<T>(v: Option<String>, what: &str, f: fn(&str) -> Option<T>) -> Result<Option<Limit<T>>> {
            match v {
                None => Ok(None),
                Some(s) => match f(s.trim()) {
                    Some(value) => Ok(Some(Limit { value, shown: s.trim().to_string() })),
                    None => bail!("--{what} {}: not a valid value", safe(&s)),
                },
            }
        }
        let mode = pick(&a.limits, "mode");
        let strict = match mode.as_deref() {
            None | Some("best-effort") => false,
            Some("strict") => true,
            Some(m) => bail!("exec.limits.mode {}: one of best-effort, strict", safe(m)),
        };
        Ok(Limits {
            memory: parsed(pick(&a.memory, "memory"), "memory", parse_size)?,
            cpus: parsed(pick(&a.cpus, "cpus"), "cpus", parse_cpus)
                .context("--cpus must be a multiple of 0.01 from 0.01 to 4096")?,
            cpu_time: parsed(pick(&a.cpu_time, "cpu-time"), "cpu-time", parse_duration)?,
            pids: parsed(pick(&a.pids, "pids"), "pids", parse_pids)?,
            timeout: parsed(pick(&a.timeout, "timeout"), "timeout", parse_duration)?,
            strict,
        })
    }

    fn any(&self) -> bool {
        self.memory.is_some() || self.cpus.is_some() || self.cpu_time.is_some() || self.pids.is_some() || self.timeout.is_some()
    }

    fn wants_cgroup(&self) -> bool {
        self.memory.is_some() || self.cpus.is_some() || self.pids.is_some()
    }
}

fn parse_size(s: &str) -> Option<u64> {
    veil_core::vfs::parse_size(s).or_else(|| {
        // This CLI also historically accepted a bare `iB` suffix for bytes.
        let (n, suffix) = s.split_at_checked(s.len().checked_sub(2)?)?;
        let n = n.trim_end();
        (suffix.eq_ignore_ascii_case("ib") && n.bytes().all(|b| b.is_ascii_digit()))
            .then(|| veil_core::vfs::parse_size(n))?
    })
}

fn parse_duration(s: &str) -> Option<Duration> {
    let digits = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = s.split_at(digits);
    let n: u64 = n.parse().ok()?;
    let d = match unit.trim() {
        "ms" => Duration::from_millis(n),
        "" | "s" => Duration::from_secs(n),
        "m" | "min" => Duration::from_secs(n.checked_mul(60)?),
        "h" => Duration::from_secs(n.checked_mul(3600)?),
        _ => return None,
    };
    std::time::Instant::now().checked_add(d)?;
    (!d.is_zero()).then_some(d)
}

fn parse_cpus(s: &str) -> Option<f64> {
    let v: f64 = s.parse().ok()?;
    // CPUQuota is emitted as a whole percent. Never silently raise a limit.
    (v > 0.0 && v <= 4096.0 && v == (v * 100.0).round() / 100.0).then_some(v)
}

fn parse_pids(s: &str) -> Option<u64> {
    let v: u64 = s.parse().ok()?;
    (1..=1 << 22).contains(&v).then_some(v)
}

fn show_size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 && n % (1 << 30) == 0 => format!("{} GiB", n >> 30),
        n if n >= 1 << 20 && n % (1 << 20) == 0 => format!("{} MiB", n >> 20),
        n if n >= 1 << 10 && n % (1 << 10) == 0 => format!("{} KiB", n >> 10),
        n => format!("{n} bytes"),
    }
}

/// How the kernel-enforced limits are applied.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Backend {
    /// A systemd user scope (`systemd-run`, `systemctl`). `verbatim`:
    /// `systemd-run` takes `--expand-environment=no` (systemd 254 and
    /// later, which otherwise expand `$VAR` and `$$` in the command).
    Systemd { run: PathBuf, ctl: PathBuf, verbatim: bool },
    /// `RLIMIT_CPU` and polling.
    Poll,
}

/// A confined run, ready to start: everything is checked before the
/// sandbox is touched.
#[derive(Debug)]
pub struct Confine {
    bwrap: PathBuf,
    /// Namespaces and every mount but the sandbox's.
    mounts: Mounts,
    /// The project's canonical path, where the sandbox appears.
    root: PathBuf,
    /// The sub-folder `vl` was run from, relative to `root`.
    rel: PathBuf,
    home: PathBuf,
    limits: Limits,
    backend: Backend,
    /// `--private-ports`: the `pasta` that gives the run its network.
    pasta: Option<PathBuf>,
}

/// Whether this build confines `vl ws exec` at all.
pub const BUILT: bool = cfg!(target_os = "linux");

fn unbuilt(a: &ConfineArgs) -> Result<&'static str> {
    let asked = !a.allow.is_empty() || a.no_network || a.private_ports || !a.seed.is_empty() || Limits::new(a, &BTreeMap::new())?.any();
    if asked {
        bail!("confinement and limits are only built for Linux so far; run without --allow, --no-network, --private-ports, --seed and the limits");
    }
    Ok("no sandbox on this system (confinement is only built for Linux so far): the command runs unconfined, and can read and change everything your user can")
}

impl Confine {
    /// The confinement of a `vl ws exec` in the project at `root` (`None`:
    /// unconfined). Fails, before anything is touched, when confinement or a
    /// strict limit cannot be had here.
    pub fn prepare(root: &Path, a: &ConfineArgs) -> Result<Option<Confine>> {
        let home = home_dir();
        let cfg = load_config(root, home.as_deref())?;
        if a.unconfined {
            warn("running unconfined (--unconfined): the command can read and change everything your user can");
            if cfg.limits.keys().any(|k| k != "mode") {
                warn("the limits in [exec.limits] are not applied to an unconfined run");
            }
            return Ok(None);
        }
        if !BUILT {
            warn(unbuilt(a)?);
            return Ok(None);
        }
        let limits = Limits::new(a, &cfg.limits)?;
        let root = root.canonicalize().with_context(|| format!("resolving {}", root.display()))?;
        let rel = std::env::current_dir()
            .ok()
            .and_then(|d| d.canonicalize().ok())
            .and_then(|d| d.strip_prefix(&root).ok().map(Path::to_path_buf))
            .unwrap_or_default();
        let backend = backend(&limits, &root)?;
        check_limits(&limits, &backend)?;
        let mut allow = Vec::new();
        for user in &a.allow {
            let p = Path::new(user);
            let p = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir()?.join(p) };
            allow.push((p, true));
        }
        allow.extend(cfg.allow.into_iter().map(|p| (p, true)));
        allow.extend(default_allow(home.as_deref()));
        let seeds = if a.seed.is_empty() {
            Vec::new()
        } else {
            #[cfg(unix)]
            {
                let mounts = MountTable::load()?;
                let private_dirs = crate::ctx::veil_private_dirs();
                let hardlinks = HardLinkedSecrets::collect(&private_dirs, &[], &mounts);
                a.seed
                    .iter()
                    .map(|s| seed_with(s, &root, home.as_deref(), &mounts, &private_dirs, &hardlinks))
                    .collect::<Result<Vec<_>>>()?
            }
            #[cfg(not(unix))]
            {
                a.seed.iter().map(|s| seed_with(s, &root, home.as_deref())).collect::<Result<Vec<_>>>()?
            }
        };
        for (i, (_, d)) in seeds.iter().enumerate() {
            if let Some((_, e)) = seeds[..i].iter().find(|(_, e)| d.starts_with(e) || e.starts_with(d)) {
                bail!("--seed: {} and {} overlap; give each seed a place of its own", d.display(), e.display());
            }
        }
        let home = home.unwrap_or_else(|| PathBuf::from("/tmp/home"));
        let bwrap = find_program("bwrap", Some(&root)).ok_or_else(|| anyhow!("confinement needs bubblewrap, which is not installed: {INSTALL}, {OPT_OUT}"))?;
        let pasta = match a.private_ports {
            true => Some(find_program("pasta", Some(&root)).ok_or_else(|| anyhow!(INSTALL_PASTA))?),
            false => None,
        };
        let mounts = base_args(&home, Some(&root), &allow, &seeds, a.no_network || a.private_ports)?;
        if !mounts.seeds.is_empty() && overlay_probe(&bwrap, mounts.head.clone()).map_or(true, |r| r.is_err()) {
            bail!("--seed needs overlayfs, which does not work here; nothing was run");
        }
        probe(&bwrap, &mounts.args(&Layers::ReadOnly)?)?;
        Ok(Some(Confine { bwrap, mounts, root, rel, home, limits, backend, pasta }))
    }

    /// Where the command starts, inside the confinement: the sub-folder
    /// `vl` was run from if `sandbox` has it, else the project root.
    pub fn start_dir(&self, sandbox: &Path) -> PathBuf {
        if !self.rel.as_os_str().is_empty() && sandbox.join(&self.rel).is_dir() {
            self.root.join(&self.rel)
        } else {
            self.root.clone()
        }
    }

    fn argv(&self, mounts: Vec<OsString>, sandbox: &Path, command: &[String], unit: &str) -> (PathBuf, Vec<OsString>) {
        let dir = self.start_dir(sandbox);
        let mut args: Vec<OsString> = Vec::new();
        let program = match &self.backend {
            Backend::Systemd { run, verbatim, .. } if self.limits.wants_cgroup() || self.limits.cpu_time.is_some() => {
                args.extend(["--user", "--scope", "--quiet", "--unit", unit].map(OsString::from));
                if *verbatim {
                    args.push("--expand-environment=no".into());
                }
                let mut prop = |p: String| {
                    args.push("-p".into());
                    args.push(p.into());
                };
                if let Some(m) = &self.limits.memory {
                    prop(format!("MemoryMax={}", m.value));
                    prop("MemorySwapMax=0".into());
                    prop("OOMPolicy=kill".into());
                }
                if let Some(c) = &self.limits.cpus {
                    prop(format!("CPUQuota={}%", (c.value * 100.0).round() as u64));
                }
                if let Some(p) = &self.limits.pids {
                    prop(format!("TasksMax={}", p.value + 2));
                }
                args.push("--".into());
                args.push(self.bwrap.clone().into());
                run.clone()
            }
            _ => self.bwrap.clone(),
        };
        args.extend(mounts);
        for a in [
            "--bind".into(),
            sandbox.as_os_str().to_owned(),
            self.root.as_os_str().to_owned(),
            "--chdir".into(),
            dir.as_os_str().to_owned(),
            "--setenv".into(),
            "PWD".into(),
            dir.as_os_str().to_owned(),
            "--setenv".into(),
            "HOME".into(),
            self.home.as_os_str().to_owned(),
            "--setenv".into(),
            "TMPDIR".into(),
            "/tmp".into(),
            "--".into(),
        ] {
            args.push(a);
        }
        args.extend(command.iter().map(OsString::from));
        (program, args)
    }

    /// One line for `running … in …`.
    pub fn describe(&self, sandbox: &Path) -> String {
        let mut what = vec![format!("confined at {}", self.start_dir(sandbox).display())];
        if self.pasta.is_some() {
            what.push("private ports".into());
        } else if self.mounts.head.iter().any(|a| a == "--unshare-net") {
            what.push("no network".into());
        }
        for (src, dest) in &self.mounts.seeds {
            what.push(format!("seed {} at {}", src.display(), dest.display()));
        }
        let read_only: Vec<String> = self.mounts.allowed.iter().filter(|a| !a.layer).map(|a| a.dest.display().to_string()).collect();
        if !read_only.is_empty() {
            what.push(format!("read-only: {}", read_only.join(", ")));
        }
        let l = &self.limits;
        if let Some(m) = &l.memory {
            what.push(format!("memory {}", m.shown));
        }
        if let Some(c) = &l.cpus {
            what.push(format!("cpus {}", c.shown));
        }
        if let Some(c) = &l.cpu_time {
            what.push(format!("cpu-time {}", c.shown));
        }
        if let Some(p) = &l.pids {
            what.push(format!("pids {}", p.shown));
        }
        if let Some(t) = &l.timeout {
            what.push(format!("timeout {}", t.shown));
        }
        what.join(", ")
    }
}

fn narrower(dest: &Path, src: &Path, private_aliases: &[PathBuf]) -> String {
    let blocked: Vec<OsString> = private_aliases
        .iter()
        .filter_map(|p| p.strip_prefix(src).ok()?.components().next().map(|c| c.as_os_str().to_owned()))
        .collect();
    let mut others: Vec<String> = std::fs::read_dir(src)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| !blocked.contains(n))
        .map(|n| dest.join(n).to_string_lossy().into_owned())
        .collect();
    others.sort();
    others.truncate(3);
    match others.is_empty() {
        true => String::new(),
        false => format!(" (for example {})", others.iter().map(|o| format!("--allow {}", safe(o))).collect::<Vec<_>>().join(" ")),
    }
}

fn default_allow(home: Option<&Path>) -> Vec<(PathBuf, bool)> {
    home.map(|h| DEFAULT_ALLOW.iter().map(|d| (h.join(d), false)).collect()).unwrap_or_default()
}

fn home_dir() -> Option<PathBuf> {
    let h = PathBuf::from(std::env::var_os("HOME")?);
    let h = normal(&h)?;
    (h != Path::new("/")).then_some(h)
}

fn find_program(name: &str, root: Option<&Path>) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let inside = |p: &Path| {
        root.is_some_and(|r| p.starts_with(r) || p.canonicalize().is_ok_and(|c| c.starts_with(r)))
    };
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute() && !inside(d))
        .map(|d| d.join(name))
        .find(|p| !inside(p) && is_executable(p))
}

pub(crate) fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

/// Every mount but the sandbox's ([`base_args`]).
#[derive(Debug)]
struct Mounts {
    /// Namespaces, the computer's tools, and the private `HOME` and `/tmp`.
    head: Vec<OsString>,
    /// The allow-list.
    allowed: Vec<Allowed>,
    /// What stays hidden whatever the allow-list shows, mounted last.
    masks: Vec<OsString>,
    /// Where the masks are.
    hidden: Vec<PathBuf>,
    /// `--seed`: `(SRC, DEST)`, mounted before the masks, each with a throwaway layer.
    seeds: Vec<(PathBuf, PathBuf)>,
}

/// What an allowed path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    /// A regular file.
    File,
    /// A socket, FIFO or device: bound as it is, never opened or copied.
    Other,
}

/// A folder or file of the allow-list.
#[derive(Debug)]
struct Allowed {
    /// Where it appears.
    dest: PathBuf,
    /// The real folder or file it shows (canonical).
    src: PathBuf,
    kind: Kind,
    /// Writes to it go to a layer ([`Layers`]). Only for a folder or a
    /// regular file (BUG-1032). Not for a folder that holds
    /// the project (whose `.veil` holds the layers), nor for one with
    /// anything hidden below its top level: a hidden path must stay a
    /// mount point the command cannot rename or delete.
    layer: bool,
}

/// Where writes to the allow-list go. The real folders and files are never
/// written: a folder is the lower layer of an overlay, a file is copied.
#[derive(Debug)]
enum Layers<'a> {
    /// Nowhere: the allow-list is read-only (the probe, and where overlayfs
    /// does not work).
    ReadOnly,
    /// Thrown away after the run: `--tmp-overlay`, and file copies in this
    /// directory.
    Throwaway(&'a Path),
    /// Kept for the workspace's later runs, in this directory of its
    /// sandbox's private state ([`layers_dir`]).
    Workspace(&'a Path),
}

/// The name of the directory of a workspace's layers, in its sandbox's
/// directory (`.veil/local/sandboxes/<ws>`, removed with it by `vl ws rm`):
/// `layers-<hash of its id>`, so an earlier workspace of the same name (one
/// `vl undo` removed) never lends its layers to a new one, and gets its
/// own back after `vl redo` (BUG-1031); `layers` for a workspace without an
/// id.
pub fn layers_dir(workspace_id: Option<&str>) -> String {
    match workspace_id {
        Some(id) => format!("layers-{}", &blake3::hash(id.as_bytes()).to_hex()[..16]),
        None => "layers".to_string(),
    }
}

const SETUP_WAIT: Duration = Duration::from_secs(30);

const COPY_PREFIX: &str = ".copy-";

fn layer_name(dest: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let last = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut name: String = last
        .trim_start_matches('.')
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .take(32)
        .collect();
    if name.is_empty() {
        name.push_str("layer");
    }
    let hash = blake3::hash(dest.as_os_str().as_bytes());
    format!("{name}-{}", &hash.to_hex()[..16])
}

fn copy_mode(src: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if src.permissions().mode() & 0o100 != 0 { 0o700 } else { 0o600 }
}

fn file_copy(src: &Path, at: &Path, keep: bool) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if keep && std::fs::symlink_metadata(at).is_ok_and(|m| m.is_file()) {
        let mode = copy_mode(&std::fs::metadata(src).with_context(|| format!("reading {}", src.display()))?);
        return std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).with_context(|| format!("chmod {}", at.display()));
    }
    veil_core::vfs::remove_tree(at).with_context(|| format!("removing {}", at.display()))?;
    let dir = at.parent().ok_or_else(|| anyhow!("{} has no parent", at.display()))?;
    let tmp = dir.join(format!("{COPY_PREFIX}{}", hex::encode(veil_core::crypto::random_bytes::<8>())));
    let (from, to) = (src.to_path_buf(), tmp.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let copied = (|| -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(&from)?;
            let meta = f.metadata()?;
            if !meta.is_file() {
                return Err(std::io::Error::other("not a regular file"));
            }
            let mut t = std::fs::OpenOptions::new().write(true).create_new(true).mode(copy_mode(&meta)).open(&to)?;
            std::io::copy(&mut f, &mut t).map(drop)
        })();
        let _ = tx.send(copied);
    });
    let made = match rx.recv_timeout(SETUP_WAIT) {
        Ok(r) => r.and_then(|()| std::fs::rename(&tmp, at)),
        Err(_) => Err(std::io::Error::other(format!("it took longer than {} s", SETUP_WAIT.as_secs()))),
    };
    if made.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    made.with_context(|| format!("copying {} to {}", src.display(), at.display()))
}

impl Mounts {
    fn args(&self, layers: &Layers<'_>) -> Result<Vec<OsString>> {
        let mut a = self.head.clone();
        for al in &self.allowed {
            let (src, dest) = (al.src.as_os_str().to_owned(), al.dest.as_os_str().to_owned());
            let at = match (layers, al.layer) {
                (Layers::Throwaway(d) | Layers::Workspace(d), true) => d.join(layer_name(&al.dest)),
                _ => {
                    a.extend(["--ro-bind".into(), src, dest]);
                    continue;
                }
            };
            let keep = matches!(layers, Layers::Workspace(_));
            if al.kind == Kind::File {
                if let Some(d) = at.parent() {
                    veil_core::vfs::private_dir(d).with_context(|| format!("creating {}", d.display()))?;
                }
                file_copy(&al.src, &at, keep)?;
                a.extend(["--bind".into(), at.into_os_string(), dest]);
            } else if !keep {
                a.extend(["--overlay-src".into(), src, "--tmp-overlay".into(), dest]);
            } else {
                if !std::fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir()) {
                    veil_core::vfs::remove_tree(&at).with_context(|| format!("removing {}", at.display()))?;
                }
                let (upper, work) = (at.join("upper"), at.join("work"));
                for d in [&at, &upper, &work] {
                    veil_core::vfs::private_dir(d).with_context(|| format!("creating {}", d.display()))?;
                }
                for h in self.hidden.iter().filter(|h| h.parent() == Some(al.dest.as_path())) {
                    if let Some(name) = h.file_name() {
                        let entry = upper.join(name);
                        veil_core::vfs::remove_tree(&entry).with_context(|| format!("removing {}", entry.display()))?;
                    }
                }
                a.extend(["--overlay-src".into(), src, "--overlay".into(), upper.into_os_string(), work.into_os_string(), dest]);
            }
        }
        for (src, dest) in &self.seeds {
            a.extend(["--overlay-src".into(), src.as_os_str().to_owned(), "--tmp-overlay".into(), dest.as_os_str().to_owned()]);
        }
        a.extend(self.masks.iter().cloned());
        Ok(a)
    }

    fn any_layer(&self) -> bool {
        self.allowed.iter().any(|a| a.layer)
    }
}

fn base_args(home: &Path, root: Option<&Path>, allow: &[(PathBuf, bool)], seeds: &[(PathBuf, PathBuf)], no_network: bool) -> Result<Mounts> {
    let mut a: Vec<OsString> = Vec::new();
    let mut push = |items: &[&std::ffi::OsStr]| a.extend(items.iter().map(|s| s.to_os_string()));
    for f in [
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--disable-userns",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
    ] {
        push(&[f.as_ref()]);
    }
    if no_network {
        push(&["--unshare-net".as_ref()]);
    }
    for d in READ_ONLY {
        match std::fs::symlink_metadata(d) {
            Ok(m) if m.file_type().is_symlink() => {
                if let Ok(t) = std::fs::read_link(d) {
                    push(&["--symlink".as_ref(), t.as_os_str(), d.as_ref()]);
                }
            }
            Ok(m) if m.is_dir() => push(&["--ro-bind".as_ref(), d.as_ref(), d.as_ref()]),
            _ => {}
        }
    }
    for f in [["--proc", "/proc"], ["--dev", "/dev"], ["--tmpfs", "/tmp"], ["--tmpfs", "/var/tmp"], ["--dir", "/run"]] {
        push(&[f[0].as_ref(), f[1].as_ref()]);
    }
    if let Ok(t) = std::fs::read_link("/etc/resolv.conf") {
        let t = Path::new("/etc").join(t);
        if let Ok(real) = t.canonicalize() {
            if let Some(dir) = real.parent() {
                if dir.starts_with("/run") {
                    if dir == Path::new("/run") || dir.starts_with("/run/user") || dir.starts_with("/run/veil") {
                        if real.is_file() {
                            push(&["--ro-bind".as_ref(), real.as_os_str(), real.as_os_str()]);
                        }
                    } else {
                        push(&["--ro-bind".as_ref(), dir.as_os_str(), dir.as_os_str()]);
                    }
                }
            }
        }
    }
    push(&["--tmpfs".as_ref(), home.as_os_str()]);
    let vh = crate::ctx::veil_home();
    let veil_dirs = crate::ctx::veil_private_dirs();
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from).filter(|c| c.is_absolute());
    let cred_paths: Vec<PathBuf> = [Some(home.join(".cargo")), cargo_home]
        .iter()
        .flatten()
        .flat_map(|c| MASKED.iter().map(|m| c.join(m)))
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file()))
        .collect();
    #[cfg(unix)]
    let mounts = MountTable::load()?;
    #[cfg(unix)]
    let protected_veil: Vec<(PathBuf, ProtectedDir)> = veil_dirs.iter().map(|v| (v.clone(), ProtectedDir::new(v, &mounts))).collect();
    #[cfg(unix)]
    let all_private_aliases: Vec<PathBuf> = protected_veil.iter().flat_map(|(_, pv)| pv.all_paths().cloned()).collect();
    #[cfg(unix)]
    let protected_root: Option<ProtectedDir> = root.map(|r| ProtectedDir::new(r, &mounts));
    #[cfg(unix)]
    let hardlinks = HardLinkedSecrets::collect(&veil_dirs, &cred_paths, &mounts);

    let named: Vec<(PathBuf, Option<PathBuf>)> =
        veil_dirs.iter().map(|v| (v.clone(), v.canonicalize().ok().filter(|r| r != Path::new("/")))).collect();
    let private: Vec<(PathBuf, PathBuf)> = named.iter().filter_map(|(v, r)| Some((v.clone(), r.clone().filter(|r| r.is_dir())?))).collect();
    let mut bound: Vec<(PathBuf, PathBuf)> = Vec::new();
    'allow: for (p, explicit) in allow {
        let dest = match normal(p).or_else(|| p.canonicalize().ok()) {
            Some(d) if d != Path::new("/") => d,
            Some(_) if *explicit => bail!("--allow {}: that is the whole machine", safe(&p.to_string_lossy())),
            None if *explicit => bail!("--allow {}: no such file or directory", safe(&p.to_string_lossy())),
            _ => continue,
        };
        let src = match dest.canonicalize() {
            Ok(s) if s != Path::new("/") => s,
            Ok(_) if *explicit => bail!("--allow {}: that is the whole machine", safe(&p.to_string_lossy())),
            Err(e) if *explicit => bail!("--allow {}: {e}", safe(&p.to_string_lossy())),
            _ => continue,
        };
        #[cfg(unix)]
        {
            let src_id = file_id(&src);
            let src_ancestors = ancestor_ids(&src);
            for (_, pv) in &protected_veil {
                if pv.contains_path(&src, &src_ancestors) {
                    match explicit {
                        true => bail!("--allow {}: that is inside the Veil home or the Veil daemon's folders, which stay hidden", safe(&p.to_string_lossy())),
                        false => continue 'allow,
                    }
                }
            }
            if protected_root.as_ref().is_some_and(|pr| pr.contains_path(&src, &src_ancestors)) {
                match explicit {
                    true => bail!("--allow {}: that is inside the project, where the command sees its sandbox", safe(&p.to_string_lossy())),
                    false => continue 'allow,
                }
            }
            for (v, pv) in &protected_veil {
                if !pv.held_by(&dest, &src, src_id, true) {
                    continue;
                }
                if !*explicit {
                    continue 'allow;
                }
                let what = if *v == vh { "the Veil home" } else { "the Veil daemon's folder" };
                bail!(
                    "--allow {}: that folder holds {what} ({}), which stays hidden from the command; allow only the folders inside it that the command needs{}",
                    safe(&p.to_string_lossy()),
                    safe(&v.to_string_lossy()),
                    narrower(&dest, &src, &all_private_aliases)
                );
            }
            if let Some((v, _)) = hardlinks.find_veil_link(&src, &mounts) {
                if !*explicit {
                    continue 'allow;
                }
                let what = if v == vh { "the Veil home" } else { "the Veil daemon's folder" };
                bail!(
                    "--allow {}: that path holds a hard link to a file in {what} ({}), which stays hidden from the command",
                    safe(&p.to_string_lossy()),
                    safe(&v.to_string_lossy())
                );
            }
        }
        #[cfg(not(unix))]
        {
            let inside: Vec<(&Path, &str)> = private
                .iter()
                .map(|(_, real)| (real.as_path(), "inside the Veil home or the Veil daemon's folders, which stay hidden"))
                .chain(root.map(|r| (r, "inside the project, where the command sees its sandbox")))
                .collect();
            for (h, why) in &inside {
                if src.starts_with(h) {
                    match explicit {
                        true => bail!("--allow {}: that is {why}", safe(&p.to_string_lossy())),
                        false => continue 'allow,
                    }
                }
            }
            for (v, real) in &named {
                let held = real.as_ref().is_some_and(|r| r.starts_with(&src)) || normal(v).is_some_and(|n| n.starts_with(&dest) || n.starts_with(&src));
                if !held {
                    continue;
                }
                if !*explicit {
                    continue 'allow;
                }
                let what = if *v == vh { "the Veil home" } else { "the Veil daemon's folder" };
                let blocked: Vec<PathBuf> = vec![real.clone().unwrap_or_else(|| v.clone())];
                bail!(
                    "--allow {}: that folder holds {what} ({}), which stays hidden from the command; allow only the folders inside it that the command needs{}",
                    safe(&p.to_string_lossy()),
                    safe(&v.to_string_lossy()),
                    narrower(&dest, &src, &blocked)
                );
            }
        }
        if bound.iter().any(|(d, _)| *d == dest) {
            continue;
        }
        bound.push((dest, src));
    }
    let shown: Vec<(PathBuf, PathBuf)> = bound.iter().cloned().chain(seeds.iter().map(|(src, dest)| (dest.clone(), src.clone()))).collect();
    let aliases = |real: &Path, expect_file: bool| -> Vec<PathBuf> {
        #[cfg(unix)]
        let host_aliases = mounts.all_aliases(real);
        #[cfg(not(unix))]
        let host_aliases = vec![real.to_path_buf()];
        let mut out = Vec::new();
        for host in host_aliases {
            for (dest, src) in &shown {
                if let Ok(rel) = host.strip_prefix(src) {
                    out.push(join_rel(dest, rel));
                }
            }
            if READ_ONLY.iter().any(|r| host.starts_with(r)) {
                let exists = match expect_file {
                    true => host.is_file(),
                    false => host.is_dir(),
                };
                if exists {
                    out.push(host);
                }
            }
        }
        out
    };
    let mut masks: Vec<(&str, PathBuf)> = Vec::new();
    for p in &cred_paths {
        let linked = std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
        if !linked && bound.iter().any(|(d, _)| p.starts_with(d)) {
            masks.push(("/dev/null", p.clone()));
        }
        if let Ok(c) = p.canonicalize() {
            masks.extend(aliases(&c, true).into_iter().map(|a| ("/dev/null", a)));
        }
    }
    #[cfg(unix)]
    for (dest, src) in &shown {
        for host in hardlinks.find_cred_link_hosts(src, &mounts) {
            if let Ok(rel) = host.strip_prefix(src) {
                masks.push(("/dev/null", join_rel(dest, rel)));
            }
            masks.extend(aliases(&host, true).into_iter().map(|a| ("/dev/null", a)));
        }
    }
    for (vh, v) in &private {
        masks.extend(normal(vh).into_iter().chain([v.clone()]).chain(aliases(v, false)).map(|v| ("", v)));
    }
    if let Some(r) = root {
        masks.extend(aliases(r, false).into_iter().filter(|a| a != r).map(|a| ("", a)));
    }
    let mut done: Vec<PathBuf> = Vec::new();
    let mut hide: Vec<OsString> = Vec::new();
    for (with, at) in masks {
        if at == Path::new("/") || done.contains(&at) {
            continue;
        }
        match with {
            "" => hide.extend(["--tmpfs".into(), at.as_os_str().to_owned()]),
            file => hide.extend(["--ro-bind".into(), file.into(), at.as_os_str().to_owned()]),
        }
        done.push(at);
    }
    let allowed = bound
        .into_iter()
        .map(|(dest, src)| {
            #[cfg(unix)]
            let holds_project = protected_root.as_ref().is_some_and(|pr| pr.held_by(&dest, &src, file_id(&src), true));
            #[cfg(not(unix))]
            let holds_project = root.is_some_and(|r| r.starts_with(&src));
            let hidden_below = done.iter().any(|m| m.starts_with(&dest) && m.parent() != Some(dest.as_path()));
            let kind = match std::fs::metadata(&src) {
                Ok(m) if m.is_dir() => Kind::Dir,
                Ok(m) if m.is_file() => Kind::File,
                _ => Kind::Other,
            };
            Allowed { kind, layer: kind != Kind::Other && !holds_project && !hidden_below, dest, src }
        })
        .collect();
    Ok(Mounts { head: a, allowed, masks: hide, hidden: done, seeds: seeds.to_vec() })
}

fn probe(bwrap: &Path, base: &[OsString]) -> Result<()> {
    match try_true(bwrap, base) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => bail!(
            "confinement does not work on this machine ({}). Check that bubblewrap works here ({INSTALL}; its AppArmor profile lets it create namespaces), {OPT_OUT}",
            safe(&err)
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("confinement needs bubblewrap, which is not installed: {INSTALL}, {OPT_OUT}")
        }
        Err(e) => bail!("confinement does not work on this machine (running {}: {e}), {OPT_OUT}", bwrap.display()),
    }
}

fn try_true(bwrap: &Path, args: &[OsString]) -> std::io::Result<std::result::Result<(), String>> {
    let mut cmd = std::process::Command::new(bwrap);
    cmd.args(args).args(["--", "true"]);
    let o = match probe_output(&mut cmd, SETUP_WAIT, true) {
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            return Ok(Err(format!("bwrap did not finish within {} s", SETUP_WAIT.as_secs())));
        }
        other => other?,
    };
    if o.status.success() {
        return Ok(Ok(()));
    }
    let err = String::from_utf8_lossy(&o.stderr);
    Ok(Err(err.lines().find(|l| !l.trim().is_empty()).unwrap_or("it failed without a message").trim().to_string()))
}

const READ_ONLY_BREAKS: &str = "cargo cannot download crates, and coding agents cannot save their settings or sessions";

impl Confine {
    fn layered(&self, state: Option<&Path>) -> Result<(Vec<OsString>, Option<crate::sandbox::Sandbox>)> {
        let read_only = || self.mounts.args(&Layers::ReadOnly);
        if !self.mounts.any_layer() {
            return Ok((read_only()?, None));
        }
        let mut copies = None;
        let layered = match state {
            Some(dir) => veil_core::vfs::private_dir(dir)
                .with_context(|| format!("creating {}", dir.display()))
                .and_then(|()| {
                    for e in std::fs::read_dir(dir)?.flatten() {
                        if e.file_name().to_string_lossy().starts_with(COPY_PREFIX) {
                            let _ = veil_core::vfs::remove_tree(&e.path());
                        }
                    }
                    self.mounts.args(&Layers::Workspace(dir))
                }),
            None => {
                if self.mounts.allowed.iter().any(|a| a.layer && a.kind == Kind::File) {
                    copies = Some(crate::sandbox::Sandbox::create("home")?);
                }
                let dir = copies.as_ref().map_or(Path::new("/nonexistent"), |c| c.path());
                self.mounts.args(&Layers::Throwaway(dir))
            }
        };
        let why = match layered {
            Ok(args) => match try_true(&self.bwrap, &args) {
                Ok(Ok(())) => return Ok((args, copies)),
                Ok(Err(e)) if !self.overlay_works() => format!("overlayfs does not work here: {e}"),
                Ok(Err(e)) => match state {
                    Some(dir) => format!("the workspace's layers could not be mounted: {e}; deleting {} starts them over", dir.display()),
                    None => format!("the allowed folders could not be layered: {e}"),
                },
                Err(e) => e.to_string(),
            },
            Err(e) => format!("{e:#}"),
        };
        warn(&format!(
            "the allow-list is read-only in this run ({}); {READ_ONLY_BREAKS}",
            safe(&why)
        ));
        Ok((read_only()?, None))
    }

    fn overlay_works(&self) -> bool {
        overlay_probe(&self.bwrap, self.mounts.head.clone()).is_ok_and(|r| r.is_ok())
    }
}

fn overlay_probe(bwrap: &Path, mut head: Vec<OsString>) -> std::io::Result<std::result::Result<(), String>> {
    head.extend(["--overlay-src", "/usr", "--tmp-overlay", "/usr"].map(OsString::from));
    try_true(bwrap, &head)
}

fn backend(limits: &Limits, root: &Path) -> Result<Backend> {
    let forced = std::env::var("VEIL_EXEC_LIMITS_BACKEND").ok();
    match forced.as_deref() {
        Some("poll") => return Ok(Backend::Poll),
        Some("systemd") | None => {}
        Some(other) => bail!("VEIL_EXEC_LIMITS_BACKEND={}: one of systemd, poll", safe(other)),
    }
    if !limits.wants_cgroup() && limits.cpu_time.is_none() && forced.is_none() {
        return Ok(Backend::Poll);
    }
    match systemd(Some(root)) {
        Some(b) => Ok(b),
        None if forced.is_some() => bail!("VEIL_EXEC_LIMITS_BACKEND=systemd: no systemd user manager answers here"),
        None => Ok(Backend::Poll),
    }
}

const SYSTEMD_WAIT: Duration = Duration::from_secs(5);

const MAX_PROBE_OUTPUT: usize = 4 << 20;

/// Drain the selected pipe while the probe runs. Nonblocking reads keep the
/// deadline effective even when a grandchild inherits a pipe or a writer
/// keeps producing data. Never act on a truncated list of scopes.
fn probe_output(cmd: &mut std::process::Command, limit: Duration, stderr: bool) -> std::io::Result<std::process::Output> {
    use std::{
        io::{Error, ErrorKind, Read},
        os::fd::{AsRawFd, OwnedFd},
        process::{Output, Stdio},
    };
    cmd.stdin(Stdio::null());
    if stderr {
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    let start = std::time::Instant::now();
    let fd = if stderr {
        OwnedFd::from(child.stderr.take().expect("piped stderr"))
    } else {
        OwnedFd::from(child.stdout.take().expect("piped stdout"))
    };
    let result = (|| {
        // SAFETY: fd owns the read end of a new pipe. F_SETFL changes only
        // this end and the file takes ownership below.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(Error::last_os_error());
        }
        let mut pipe = std::fs::File::from(fd);
        let mut buf = [0; 16384];
        let mut data = Vec::new();
        let mut eof = false;
        while start.elapsed() < limit {
            if !eof {
                match pipe.read(&mut buf) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if data.len() + n > MAX_PROBE_OUTPUT {
                            return Err(Error::new(ErrorKind::InvalidData, "probe output exceeded 4 MiB"));
                        }
                        data.extend_from_slice(&buf[..n]);
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if eof {
                if let Some(status) = child.try_wait()? {
                    let (stdout, stderr) = if stderr { (Vec::new(), data) } else { (data, Vec::new()) };
                    return Ok(Output { status, stdout, stderr });
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Err(Error::new(ErrorKind::TimedOut, "probe timed out"))
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn output_within(cmd: &mut std::process::Command, limit: Duration) -> Option<std::process::Output> {
    match probe_output(cmd, limit, false) {
        Ok(out) => Some(out),
        Err(e) => {
            if e.kind() == std::io::ErrorKind::InvalidData {
                warn(&e.to_string());
            }
            None
        }
    }
}

fn systemd(root: Option<&Path>) -> Option<Backend> {
    let run = find_program("systemd-run", root)?;
    let ctl = find_program("systemctl", root)?;
    let works = |extra: &[&str]| {
        let mut c = std::process::Command::new(&run);
        c.args(["--user", "--scope", "--quiet", "--collect"]).args(extra).args(["--", "true"]);
        output_within(&mut c, SYSTEMD_WAIT).is_some_and(|o| o.status.success())
    };
    let verbatim = match works(&["--expand-environment=no"]) {
        true => true,
        false if works(&[]) => false,
        false => return None,
    };
    Some(Backend::Systemd { run, ctl, verbatim })
}

fn weak_limits(l: &Limits, backend: &Backend) -> (Vec<&'static str>, Vec<&'static str>) {
    let (mut soft, mut none) = (Vec::new(), Vec::new());
    if *backend == Backend::Poll {
        if l.memory.is_some() {
            soft.push("memory");
        }
        if l.pids.is_some() {
            soft.push("pids");
        }
        if l.cpus.is_some() {
            none.push("cpus");
        }
    }
    if l.cpu_time.is_some() {
        soft.push("cpu-time");
    }
    (soft, none)
}

fn check_limits(limits: &Limits, backend: &Backend) -> Result<()> {
    let (soft, unavailable) = weak_limits(limits, backend);
    let mut parts = Vec::new();
    if !soft.is_empty() {
        parts.push(format!("{} soft (polled every 100 ms)", soft.join(", ")));
    }
    if !unavailable.is_empty() {
        parts.push(format!("{} not available", unavailable.join(", ")));
    }
    if limits.timeout.is_some() {
        parts.push("timeout enforced by vl, with a 10 s grace period".into());
    }
    if !parts.is_empty() {
        let why = match backend {
            Backend::Poll => "without a systemd user scope",
            Backend::Systemd { .. } => "even with a systemd user scope",
        };
        if limits.strict {
            bail!("--limits strict: {} ({why}); nothing was run", parts.join("; "));
        }
        warn(&format!("limits: {} ({why})", parts.join("; ")));
    }
    Ok(())
}

/// What `vl doctor` says about confinement here: `(works, line, detail)`.
pub fn doctor(root: Option<&Path>) -> Vec<(bool, String, Vec<String>)> {
    let mut out = Vec::new();
    if !BUILT {
        out.push((true, "confinement: not built for this OS yet; `vl ws exec` runs unconfined".to_string(), Vec::new()));
        return out;
    }
    let home = home_dir().unwrap_or_else(|| PathBuf::from("/tmp/home"));
    match find_program("bwrap", root) {
        None => out.push((
            false,
            "confinement: bubblewrap is not installed; `vl ws exec` refuses to run without --unconfined".into(),
            vec![format!("Fix: {INSTALL}")],
        )),
        Some(bwrap) => {
            let version = output_within(std::process::Command::new(&bwrap).arg("--version"), SYSTEMD_WAIT)
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            let base = base_args(&home, None, &[], &[], false).and_then(|m| m.args(&Layers::ReadOnly));
            match base.as_ref().map_err(|e| anyhow!("{e:#}")).and_then(|b| probe(&bwrap, b)) {
                Ok(()) => out.push((true, format!("confinement works ({}): `vl ws exec` runs confined", safe(&version)), Vec::new())),
                Err(e) => out.push((false, "confinement does not work here".into(), vec![safe(&e.to_string()).into_owned()])),
            }
            if let Ok(b) = base {
                match overlay_probe(&bwrap, b) {
                    Ok(Ok(())) => out.push((true, "allow-list: writable, each workspace's writes kept in its own layer (overlayfs)".into(), Vec::new())),
                    Ok(Err(e)) => out.push((
                        false,
                        format!("allow-list: read-only, overlayfs does not work here ({})", safe(&e)),
                        vec![format!("{READ_ONLY_BREAKS} (a Linux kernel of 5.11 or later, and bubblewrap 0.10 or later, have it)")],
                    )),
                    Err(_) => {}
                }
            }
        }
    }
    match systemd(root) {
        Some(_) => out.push((true, "resource limits: a systemd user scope enforces --memory, --pids and --cpus; --cpu-time is polled (soft), --timeout is enforced by vl".into(), Vec::new())),
        None => out.push((
            true,
            "resource limits: no systemd user manager; --memory, --pids and --cpu-time are polled (soft), --cpus is not available, --timeout is enforced by vl".into(),
            Vec::new(),
        )),
    }
    out
}

#[cfg(target_os = "linux")]
pub use run::{run, stop_leftovers};
#[cfg(target_os = "linux")]
pub use net::hold_main;

/// Hidden first argument that turns `vl` into the holder of a confined
/// run's user namespace while `pasta` joins it ([`net`]).
pub const HOLD_ARG: &str = "__veil-netns-hold";

#[cfg(not(target_os = "linux"))]
pub fn run(_: &Confine, _: &Path, _: &[String], _: &[(&str, OsString)], _: Option<&Path>, _: Option<&Path>) -> Result<i32> {
    bail!("confinement is only built for Linux")
}

#[cfg(not(target_os = "linux"))]
pub fn stop_leftovers(_: &Path) {}

/// Stop and clear the `veil-exec-<pid>-*` scopes of `vl` processes that
/// are gone (BUG-852): `systemd-run` killed while systemd starts its scope
/// can leave it active, empty, or failed. Best effort, each call within
/// [`SYSTEMD_WAIT`]; nothing without a systemd user manager.
pub fn clear_dead_scopes() {
    if !BUILT {
        return;
    }
    let Some(ctl) = find_program("systemctl", None) else { return };
    let mut c = std::process::Command::new(&ctl);
    c.args(["--user", "list-units", "--all", "--plain", "--no-legend", "--full", "veil-exec-*"]);
    let Some(out) = output_within(&mut c, SYSTEMD_WAIT) else { return };
    if !out.status.success() {
        return;
    }
    let dead: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|u| {
            let pid = u.strip_prefix("veil-exec-").and_then(|r| r.split('-').next()).and_then(|p| p.parse::<u32>().ok());
            pid.is_some_and(|p| p != std::process::id() && veil_core::lock::process_alive(p) == Some(false))
        })
        .map(str::to_string)
        .collect();
    if dead.is_empty() {
        return;
    }
    for verb in [&["kill", "--signal=SIGKILL"][..], &["stop"], &["reset-failed"]] {
        let mut c = std::process::Command::new(&ctl);
        c.arg("--user").args(verb).args(&dead);
        let _ = output_within(&mut c, SYSTEMD_WAIT);
    }
}

#[cfg(target_os = "linux")]
mod run {
    use std::{
        ffi::OsString,
        os::unix::process::{CommandExt, ExitStatusExt},
        path::Path,
        process::Command,
        sync::atomic::{AtomicI32, Ordering},
        time::{Duration, Instant},
    };

    use anyhow::{Context, Result};

    use super::{show_size, Backend, Confine};
    use crate::render::{dim, warn};

    const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];
    const TICK: Duration = Duration::from_millis(100);
    const GRACE: Duration = Duration::from_secs(10);

    static SIGNAL_PIPE: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_signal(sig: libc::c_int) {
        let fd = SIGNAL_PIPE.load(Ordering::SeqCst);
        if fd >= 0 {
            let b = sig as u8;
            // SAFETY: write(2) is async-signal-safe; the pipe is non-blocking.
            unsafe {
                libc::write(fd, &b as *const u8 as *const libc::c_void, 1);
            }
        }
    }

    /// While it lives, SIGINT, SIGQUIT, SIGTERM and SIGHUP to `vl` are
    /// written to a pipe (those `vl` was ignoring stay ignored).
    struct Signals {
        read: libc::c_int,
        write: libc::c_int,
        old: Vec<(libc::c_int, libc::sigaction)>,
        /// The dispositions the command gets.
        child: Vec<(libc::c_int, libc::sighandler_t)>,
    }

    impl Signals {
        fn install() -> Result<Signals> {
            let mut fds = [0; 2];
            // SAFETY: pipe2 writes two descriptors into `fds`.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
                return Err(std::io::Error::last_os_error()).context("creating a pipe");
            }
            SIGNAL_PIPE.store(fds[1], Ordering::SeqCst);
            let mut s = Signals { read: fds[0], write: fds[1], old: Vec::new(), child: Vec::new() };
            for sig in SIGNALS {
                // SAFETY: sigaction initializes prev on success. The new action
                // has an initialized mask and a handler that only uses an atomic
                // and writes to the live non-blocking pipe owned by Signals.
                unsafe {
                    let mut prev: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(sig, std::ptr::null(), &mut prev) != 0 {
                        continue;
                    }
                    if prev.sa_sigaction == libc::SIG_IGN {
                        s.child.push((sig, libc::SIG_IGN));
                        continue;
                    }
                    let mut new: libc::sigaction = std::mem::zeroed();
                    new.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                    new.sa_flags = libc::SA_RESTART;
                    libc::sigemptyset(&mut new.sa_mask);
                    if libc::sigaction(sig, &new, std::ptr::null_mut()) == 0 {
                        s.old.push((sig, prev));
                        s.child.push((sig, libc::SIG_DFL));
                    }
                }
            }
            Ok(s)
        }

        fn take(&self) -> Vec<libc::c_int> {
            let mut buf = [0u8; 64];
            let mut out = Vec::new();
            loop {
                // SAFETY: reads into a local buffer.
                let n = unsafe { libc::read(self.read, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n <= 0 {
                    return out;
                }
                out.extend(buf[..n as usize].iter().map(|b| *b as libc::c_int));
            }
        }
    }

    impl Drop for Signals {
        fn drop(&mut self) {
            for (sig, prev) in &self.old {
                // SAFETY: restores the disposition saved above.
                unsafe {
                    libc::sigaction(*sig, prev, std::ptr::null_mut());
                }
            }
            SIGNAL_PIPE.store(-1, Ordering::SeqCst);
            // SAFETY: our own descriptors.
            unsafe {
                libc::close(self.read);
                libc::close(self.write);
            }
        }
    }

    /// A process pinned by a pidfd: a reused pid is never signalled.
    struct Pinned {
        pid: i32,
        fd: libc::c_int,
    }

    impl Pinned {
        fn open(pid: i32) -> Option<Pinned> {
            // SAFETY: pidfd_open(2) takes a pid and flags.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as libc::c_int;
            (fd >= 0).then_some(Pinned { pid, fd })
        }

        fn signal(&self, sig: libc::c_int) -> bool {
            // SAFETY: pidfd_send_signal(2) on our own pidfd.
            unsafe { libc::syscall(libc::SYS_pidfd_send_signal, self.fd, sig, std::ptr::null::<libc::siginfo_t>(), 0) == 0 }
        }
    }

    impl Drop for Pinned {
        fn drop(&mut self) {
            // SAFETY: our own descriptor.
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    fn children(pid: i32) -> Vec<i32> {
        let mut out = Vec::new();
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return out };
        for t in tasks.flatten() {
            if let Ok(s) = std::fs::read_to_string(t.path().join("children")) {
                out.extend(s.split_whitespace().filter_map(|n| n.parse::<i32>().ok()));
            }
        }
        out
    }

    fn tree(pid: i32) -> Vec<(i32, i32)> {
        let mut out = vec![(pid, 0)];
        let mut i = 0;
        while i < out.len() && out.len() < 1 << 20 {
            let p = out[i].0;
            out.extend(children(p).into_iter().map(|c| (c, p)));
            i += 1;
        }
        out
    }

    fn stat(pid: i32) -> Option<Vec<i64>> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = &s[s.rfind(')')? + 1..];
        Some(rest.split_whitespace().skip(1).map(|f| f.parse().unwrap_or(0)).collect())
    }

    fn parent(pid: i32) -> Option<i32> {
        stat(pid)?.first().map(|p| *p as i32)
    }

    fn signal_checked(pid: i32, parent_pid: i32, sig: libc::c_int) {
        if let Some(p) = Pinned::open(pid) {
            if parent(pid) == Some(parent_pid) {
                p.signal(sig);
            }
        }
    }

    fn find_command(outer: i32) -> Option<Pinned> {
        let init = *children(outer).first()?;
        for c in children(init) {
            let status = std::fs::read_to_string(format!("/proc/{c}/status")).ok()?;
            let ns = status.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
            if ns.split_whitespace().last() == Some("2") {
                return Pinned::open(c).filter(|_| parent(c) == Some(init));
            }
        }
        None
    }

    fn runs_sandbox(cmdline: &[u8], sandbox: &Path, want: Option<&Path>) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        let ours = ["--die-with-parent", "--unshare-pid"].iter().all(|f| args.contains(&f.as_bytes()));
        ours && args.windows(2).any(|w| {
            let at = Path::new(std::ffi::OsStr::from_bytes(w[1]));
            w[0] == b"--bind" && (at == sandbox || want.is_some_and(|c| at.canonicalize().is_ok_and(|a| a == c)))
        })
    }

    /// Stop every process still running a confined run of `sandbox`, for a
    /// `vl` that died (BUG-852). Its parent-death signal kills `bwrap`, and
    /// `--die-with-parent` the sandbox's init, but only once that init has
    /// armed it: `vl` killed in the moment between leaves the init, and so
    /// the command, running. Killing the init ends its pid namespace,
    /// everything in it included. Callers make sure no live run can be
    /// starting the sandbox (its lock, or a dead owner's throwaway
    /// directory). Until none is left, or five seconds.
    pub fn stop_leftovers(sandbox: &Path) {
        let want = sandbox.canonicalize().ok();
        let me = std::process::id();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut found = false;
            let Ok(procs) = std::fs::read_dir("/proc") else { return };
            for e in procs.flatten() {
                let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
                let cmdline = |pid: i32| std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                if pid as u32 == me || !runs_sandbox(&cmdline(pid), sandbox, want.as_deref()) {
                    continue;
                }
                if let Some(p) = Pinned::open(pid).filter(|_| runs_sandbox(&cmdline(pid), sandbox, want.as_deref())) {
                    found |= p.signal(libc::SIGKILL);
                }
            }
            if !found || Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// What the sandbox's processes use, from `/proc`.
    #[derive(Default)]
    struct Usage {
        rss: u64,
        tasks: u64,
        cpu: Duration,
    }

    fn usage(outer: i32) -> Usage {
        // SAFETY: sysconf has no preconditions.
        let (page, hz) = unsafe { (libc::sysconf(libc::_SC_PAGESIZE).max(1) as u64, libc::sysconf(libc::_SC_CLK_TCK).max(1) as u64) };
        let mut u = Usage::default();
        for (pid, _) in tree(outer) {
            if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/statm")) {
                u.rss += s.split_whitespace().nth(1).and_then(|r| r.parse::<u64>().ok()).unwrap_or(0) * page;
            }
            u.tasks += std::fs::read_dir(format!("/proc/{pid}/task")).map(|d| d.count() as u64).unwrap_or(0);
            if let Some(f) = stat(pid) {
                let ticks: i64 = f.get(10..14).map(|x| x.iter().sum()).unwrap_or(0);
                u.cpu += Duration::from_millis(ticks.max(0) as u64 * 1000 / hz);
            }
        }
        u
    }

    fn cgroup_of(pid: i32, unit: &str) -> Option<std::path::PathBuf> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let path = s.lines().find_map(|l| l.strip_prefix("0::"))?;
        path.ends_with(&format!("/{unit}.scope"))
            .then(|| Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')))
    }

    fn cgroup_value(dir: &Path, file: &str, key: &str) -> Option<u64> {
        let s = std::fs::read_to_string(dir.join(file)).ok()?;
        s.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
    }

    /// Run `command` confined by `c`, with `sandbox` at the project's path
    /// and `env` added; writes to the allow-list kept in the layers of
    /// `state` (a persistent sandbox's directory), or thrown away (`None`).
    /// `socket`: the workspace socket ([`crate::ws_socket`]), shown to the
    /// command at [`crate::ws_socket::INSIDE`].
    /// The exit status is the command's (128 + n for a
    /// signal); a limit that stopped it is reported.
    pub fn run(c: &Confine, sandbox: &Path, command: &[String], env: &[(&str, OsString)], state: Option<&Path>, socket: Option<&Path>) -> Result<i32> {
        let unit = format!("veil-exec-{}-{}", std::process::id(), hex::encode(veil_core::crypto::random_bytes::<4>()));
        let (mut mounts, _copies) = c.layered(state)?;
        let mut net = match &c.pasta {
            Some(_) => Some(super::net::Pending::new()?),
            None => None,
        };
        if let Some(n) = &net {
            mounts.extend(n.bwrap_args());
        }
        if let Some(sock) = socket {
            let inside = std::path::Path::new(crate::ws_socket::INSIDE);
            let dir = inside.parent().expect("an absolute path");
            let bin = dir.join("bin");
            let mut path = bin.as_os_str().to_owned();
            if let Some(p) = std::env::var_os("PATH").filter(|p| !p.is_empty()) {
                path.push(":");
                path.push(p);
            }
            mounts.extend([
                "--dir".into(),
                dir.as_os_str().to_owned(),
                "--bind".into(),
                sock.as_os_str().to_owned(),
                inside.as_os_str().to_owned(),
                "--setenv".into(),
                crate::ws_socket::ENV.into(),
                inside.as_os_str().to_owned(),
            ]);
            if let Ok(exe) = std::env::current_exe() {
                mounts.extend(["--ro-bind".into(), exe.into_os_string(), bin.join("vl").into_os_string(), "--setenv".into(), "PATH".into(), path]);
            }
        }
        let (program, args) = c.argv(mounts, sandbox, command, &unit);
        let scoped = program != c.bwrap;
        let signals = Signals::install()?;
        let mut cmd = Command::new(&program);
        cmd.args(&args).process_group(0);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let child_dispositions = signals.child.clone();
        let rlimit_cpu = match (&c.limits.cpu_time, scoped) {
            (Some(t), false) => {
                // This per-process fallback has whole-second precision. Round
                // up so a fractional budget is not cut short before polling.
                let secs = libc::rlim_t::try_from(t.value.as_nanos().div_ceil(1_000_000_000))
                    .context("--cpu-time is too large for this platform")?;
                let max = secs.checked_add(1).context("--cpu-time is too large")?;
                Some(libc::rlimit { rlim_cur: secs, rlim_max: max })
            }
            _ => None,
        };
        let vl = std::process::id() as libc::pid_t;
        let keep: Vec<libc::c_int> = net.as_ref().map(|n| n.child_fds()).unwrap_or_default();
        // SAFETY: net owns the descriptors through spawn. The child only
        // reads precomputed data and calls fcntl, prctl, getppid, signal
        // and setrlimit without allocating or taking locks.
        unsafe {
            cmd.pre_exec(move || {
                for fd in &keep {
                    if libc::fcntl(*fd, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != vl {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                for (sig, d) in &child_dispositions {
                    libc::signal(*sig, *d);
                }
                if let Some(r) = &rlimit_cpu {
                    libc::setrlimit(libc::RLIMIT_CPU, r);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().with_context(|| format!("failed to run {}", program.display()))?;
        let _network = match net.take() {
            Some(n) => match n.start(c.pasta.as_deref().expect("pasta with a pending network"), &mut child) {
                Ok(d) => Some(d),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e.context("--private-ports: the run's own network could not be set up; nothing was run"));
                }
            },
            None => None,
        };
        let outer = child.id() as i32;
        let pidfd = Pinned::open(outer);
        let started = Instant::now();
        let l = &c.limits;
        let polls = l.cpu_time.is_some() || l.pids.is_some() || (!scoped && l.memory.is_some());
        let mut target: Option<Pinned> = None;
        let mut pending: Vec<libc::c_int> = Vec::new();
        let mut cgroup: Option<std::path::PathBuf> = None;
        let mut stopped: Option<String> = None;
        let mut kill_at: Option<Instant> = None;
        let mut forks_refused = false;
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            let now = Instant::now();
            let mut wait = if polls { Some(TICK) } else { None };
            let mut within = |d: Duration| {
                wait = Some(wait.map_or(d, |w| w.min(d)));
            };
            if let (Some(t), None) = (&l.timeout, &stopped) {
                within(t.value.saturating_sub(now.saturating_duration_since(started)));
            }
            if let Some(k) = kill_at {
                within(k.saturating_duration_since(now));
            }
            if !pending.is_empty() {
                within(Duration::from_millis(10));
            }
            let ms = wait.map_or(-1, |w| w.as_millis().min(i32::MAX as u128) as i32);
            let mut fds = vec![libc::pollfd { fd: signals.read, events: libc::POLLIN, revents: 0 }];
            if let Some(p) = &pidfd {
                fds.push(libc::pollfd { fd: p.fd, events: libc::POLLIN, revents: 0 });
            }
            // SAFETY: polls our own descriptors.
            unsafe {
                let ms = match (&pidfd, ms) {
                    (Some(_), ms) => ms,
                    (None, ms) if ms < 0 => 50,
                    (None, ms) => ms.min(50),
                };
                libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms);
            }
            pending.extend(signals.take());
            if !pending.is_empty() {
                if target.is_none() {
                    target = find_command(outer);
                }
                if let Some(t) = &target {
                    for sig in pending.drain(..) {
                        match sig {
                            libc::SIGINT | libc::SIGQUIT => {
                                if let Some(pg) = stat(t.pid).and_then(|f| f.get(1).copied()).filter(|g| *g > 1) {
                                    // SAFETY: kill(2) of the sandbox's process group.
                                    unsafe {
                                        libc::kill(-(pg as i32), sig);
                                    }
                                }
                            }
                            _ => {
                                t.signal(sig);
                            }
                        }
                    }
                }
            }
            if scoped && cgroup.is_none() {
                cgroup = cgroup_of(outer, &unit);
            }
            let now = Instant::now();
            if stopped.is_none() {
                let mut reason = None;
                let mut hard = false;
                if let Some(t) = &l.timeout {
                    if now.saturating_duration_since(started) >= t.value {
                        reason = Some(format!("time limit ({})", t.shown));
                    }
                }
                if polls && reason.is_none() {
                    let u = usage(outer);
                    let cpu = match &cgroup {
                        Some(dir) => cgroup_value(dir, "cpu.stat", "usage_usec").map(Duration::from_micros).unwrap_or(u.cpu),
                        _ => u.cpu,
                    };
                    if let Some(t) = l.cpu_time.as_ref().filter(|t| cpu >= t.value) {
                        reason = Some(format!("CPU-time limit ({})", t.shown));
                    } else if let Some(m) = l.memory.as_ref().filter(|m| !scoped && u.rss > m.value) {
                        reason = Some(format!("memory limit ({})", show_size(m.value)));
                        hard = true;
                    } else if let Some(p) = l.pids.as_ref().filter(|p| !scoped && u.tasks.saturating_sub(2) > p.value) {
                        reason = Some(format!("process limit ({})", p.shown));
                        hard = true;
                    }
                    if let Some(dir) = &cgroup {
                        forks_refused |= cgroup_value(dir, "pids.events", "max").is_some_and(|n| n > 0);
                    }
                }
                if let Some(r) = reason {
                    if hard {
                        let _ = child.kill();
                    } else {
                        let init = children(outer).first().copied();
                        for (pid, parent_pid) in tree(outer) {
                            if pid != outer && Some(pid) != init {
                                signal_checked(pid, parent_pid, libc::SIGTERM);
                            }
                        }
                        kill_at = Some(now + GRACE);
                    }
                    stopped = Some(r);
                }
            } else if kill_at.is_some_and(|k| now >= k) {
                let _ = child.kill();
                kill_at = None;
            }
        };
        drop(signals);
        if let (Backend::Systemd { ctl, .. }, true) = (&c.backend, scoped) {
            if status.signal().is_some() || status.code().is_some_and(|c| c > 128) {
                let deadline = Instant::now() + super::SYSTEMD_WAIT;
                let show = || {
                    let mut c = Command::new(ctl);
                    c.args(["--user", "show", "-p", "ActiveState", "-p", "Result", &format!("{unit}.scope")]);
                    super::output_within(&mut c, deadline.saturating_duration_since(Instant::now()))
                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                        .unwrap_or_default()
                };
                let mut result = String::new();
                for _ in 0..20 {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let out = show();
                    let get = |k: &str| out.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").to_string();
                    result = get("Result=");
                    if !matches!(get("ActiveState=").as_str(), "active" | "activating" | "deactivating") {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if result == "oom-kill" && stopped.is_none() {
                    stopped = l.memory.as_ref().map(|m| format!("memory limit ({})", show_size(m.value)));
                }
                let mut c = Command::new(ctl);
                c.args(["--user", "reset-failed", &format!("{unit}.scope")]);
                let _ = super::output_within(&mut c, super::SYSTEMD_WAIT);
            }
            if forks_refused && stopped.is_none() {
                if let Some(p) = &l.pids {
                    warn(&format!("the command reached its process limit ({}): some of its forks were refused", p.shown));
                }
            }
        }
        // A signal or shell-style exit code alone does not identify the
        // reason for termination. Only report limits observed above.
        if let Some(r) = &stopped {
            eprintln!("{} {r} reached; everything in the sandbox was stopped", dim("stopped:"));
        }
        if let Some(sig) = status.signal() {
            return Ok(128 + sig);
        }
        Ok(status.code().unwrap_or(1))
    }
}

/// `--private-ports`: the run's own network namespace (`bwrap
/// --unshare-net`, with its private loopback), given outbound access by
/// `pasta` before the command starts.
///
/// `bwrap` makes two user namespaces: the network namespace belongs to the
/// outer one, which no process stays in. `pasta` must join that one, by a
/// `/proc/PID/ns/user` path: a holder (this binary, [`HOLD_ARG`]) joins it
/// (`NS_GET_USERNS` on the network namespace) and lives until `pasta` has
/// set the network up. `pasta` is told to forward nothing in either
/// direction (`-t none -u none -T none -U none`) and not to map its gateway
/// to the host (`--no-map-gw`), so the host's loopback is not reachable from
/// the run and the run's ports are not reachable from the host or from any
/// other run. Name lookups go to `pasta`'s DNS forwarder (a private
/// `resolv.conf` naming it), which asks the host's resolver.
#[cfg(target_os = "linux")]
mod net {
    use std::{
        ffi::OsString,
        io::{Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::process::CommandExt,
        },
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };

    use anyhow::{anyhow, bail, Context, Result};

    const DNS: &str = "169.254.1.1";
    const WAIT: Duration = Duration::from_secs(20);
    const NS_GET_USERNS: libc::c_ulong = 0xb701;

    fn pipe() -> Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0; 2];
        // SAFETY: pipe2 fills both descriptors, which we then own.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: both were just created.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    /// The pipes and files of a network about to be set up.
    pub struct Pending {
        info: (OwnedFd, OwnedFd),
        block: (OwnedFd, OwnedFd),
        /// Private: the run's `resolv.conf` and `pasta`'s pid file.
        dir: crate::sandbox::Sandbox,
        resolv: Option<(PathBuf, PathBuf)>,
    }

    impl Pending {
        pub fn new() -> Result<Pending> {
            let dir = crate::sandbox::Sandbox::create("net")?;
            let resolv = match std::fs::read_to_string("/etc/resolv.conf") {
                Ok(text) => {
                    let mut out = format!("nameserver {DNS}\n");
                    for l in text.lines().filter(|l| l.starts_with("search ") || l.starts_with("options ")) {
                        out.push_str(l);
                        out.push('\n');
                    }
                    let file = dir.path().join("resolv.conf");
                    std::fs::write(&file, out).with_context(|| format!("writing {}", file.display()))?;
                    let at = std::fs::canonicalize("/etc/resolv.conf").unwrap_or_else(|_| PathBuf::from("/etc/resolv.conf"));
                    Some((file, at))
                }
                Err(_) => None,
            };
            Ok(Pending { info: pipe()?, block: pipe()?, dir, resolv })
        }

        /// The descriptors `bwrap` inherits.
        pub fn child_fds(&self) -> Vec<libc::c_int> {
            vec![self.info.1.as_raw_fd(), self.block.0.as_raw_fd()]
        }

        pub fn bwrap_args(&self) -> Vec<OsString> {
            let mut a: Vec<OsString> = vec![
                "--info-fd".into(),
                self.info.1.as_raw_fd().to_string().into(),
                "--block-fd".into(),
                self.block.0.as_raw_fd().to_string().into(),
            ];
            if let Some((file, at)) = &self.resolv {
                a.extend(["--ro-bind".into(), file.as_os_str().to_owned(), at.as_os_str().to_owned()]);
            }
            a
        }

        /// `bwrap` was started: give its sandbox the network, then let its
        /// command start.
        pub fn start(self, pasta: &Path, bwrap: &mut Child) -> Result<Network> {
            let Pending { info: (info, info_w), block: (block_r, block), dir, .. } = self;
            drop((info_w, block_r));
            let pid = sandbox_pid(info, bwrap)?;
            let netns = std::fs::File::open(format!("/proc/{pid}/ns/net")).context("opening the sandbox's network namespace")?;
            // SAFETY: the ioctl returns a new descriptor (close-on-exec), or -1.
            let owner = unsafe { libc::ioctl(netns.as_raw_fd(), NS_GET_USERNS as _) };
            if owner < 0 {
                return Err(anyhow!(std::io::Error::last_os_error()).context("finding the user namespace of the sandbox's network"));
            }
            // SAFETY: just returned to us.
            let owner = unsafe { OwnedFd::from_raw_fd(owner) };
            let mut holder = hold(&owner)?;
            let pid_file = dir.path().join("pasta.pid");
            let got = run_pasta(pasta, holder.id(), pid, &pid_file, &dir.path().join("pasta.log"));
            drop(holder.stdin.take());
            let _ = holder.kill();
            let _ = holder.wait();
            got?;
            let daemon = std::fs::read_to_string(&pid_file).ok().and_then(|s| s.trim().parse::<i32>().ok());
            let network = Network { pasta: daemon.map(|p| (p, pasta.to_path_buf())), _dir: dir };
            std::fs::File::from(block).write_all(b"1").context("starting the command")?;
            Ok(network)
        }
    }

    fn sandbox_pid(info: OwnedFd, bwrap: &mut Child) -> Result<i32> {
        let mut f = std::fs::File::from(info);
        let mut text = String::new();
        let deadline = Instant::now() + super::SETUP_WAIT;
        let mut buf = [0u8; 512];
        loop {
            let mut fds = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("the sandbox did not start within {} s", super::SETUP_WAIT.as_secs());
            }
            // SAFETY: polls our own descriptor.
            unsafe { libc::poll(&mut fds, 1, left.as_millis().min(500) as i32) };
            if fds.revents == 0 {
                if let Some(s) = bwrap.try_wait()? {
                    bail!("bubblewrap exited ({s}) before the sandbox started");
                }
                continue;
            }
            let n = f.read(&mut buf)?;
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
            if let Some(pid) = child_pid(&text) {
                return Ok(pid);
            }
            if n == 0 {
                bail!("bubblewrap exited before the sandbox started");
            }
        }
    }

    fn child_pid(text: &str) -> Option<i32> {
        let v: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
        let pid = v.get("child-pid")?.as_i64()?;
        (pid > 1).then_some(pid as i32)
    }

    fn hold(owner: &OwnedFd) -> Result<Child> {
        let fd = owner.as_raw_fd();
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg(super::HOLD_ARG).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        // SAFETY: owner keeps fd open through spawn. The forked child only
        // makes prctl and setns system calls and reads errno on failure.
        unsafe {
            cmd.pre_exec(move || {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::setns(fd, libc::CLONE_NEWUSER) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn().context("joining the sandbox's user namespace")
    }

    fn run_pasta(pasta: &Path, holder: u32, sandbox: i32, pid_file: &Path, log: &Path) -> Result<()> {
        let err = std::fs::File::create(log).with_context(|| format!("creating {}", log.display()))?;
        let mut cmd = Command::new(pasta);
        cmd.args(["--quiet", "--config-net", "-t", "none", "-u", "none", "-T", "none", "-U", "none", "--no-map-gw", "--dns-forward", DNS])
            .arg("--userns")
            .arg(format!("/proc/{holder}/ns/user"))
            .arg("--netns")
            .arg(format!("/proc/{sandbox}/ns/net"))
            .arg("--pid")
            .arg(pid_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(err);
        let mut child = cmd.spawn().with_context(|| format!("running {}", pasta.display()))?;
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("pasta did not set the network up within {} s", WAIT.as_secs());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if !status.success() {
            let err = std::fs::read_to_string(log).unwrap_or_default();
            let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("it failed without a message");
            bail!("pasta failed ({status}): {}", crate::render::safe(last.trim()));
        }
        Ok(())
    }

    /// A run's network: `pasta`, stopped with the run.
    pub struct Network {
        pasta: Option<(i32, PathBuf)>,
        _dir: crate::sandbox::Sandbox,
    }

    impl Drop for Network {
        fn drop(&mut self) {
            if let Some((pid, pasta)) = &self.pasta {
                let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
                let ours = exe.is_some_and(|e| {
                    pasta.canonicalize().is_ok_and(|p| {
                        let name = |x: &Path| x.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        e.parent() == p.parent() && (name(&e) == name(&p) || name(&e).starts_with(&format!("{}.", name(&p))))
                    })
                });
                if ours {
                    // SAFETY: kill(2) of the pasta this run started.
                    unsafe {
                        libc::kill(*pid, libc::SIGTERM);
                    }
                }
            }
        }
    }

    /// The holder's whole life: wait for stdin to close.
    pub fn hold_main() -> std::process::ExitCode {
        let mut sink = [0u8; 64];
        while std::io::stdin().read(&mut sink).is_ok_and(|n| n > 0) {}
        std::process::ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bug_2455_a_run_without_a_sandbox_says_it_is_unconfined() {
        let said = unbuilt(&ConfineArgs::default()).expect("a plain run goes ahead, unconfined");
        assert!(said.contains("no sandbox on this system") && said.contains("everything your user can"), "{said}");
        let asked = ConfineArgs { private_ports: true, ..ConfineArgs::default() };
        let Err(e) = unbuilt(&asked) else { panic!("--private-ports was accepted where confinement isn't built") };
        assert!(format!("{e:#}").contains("only built for Linux"), "{e:#}");
    }

    #[test]
    fn sizes_durations_and_counts_parse_strictly() {
        assert_eq!(parse_size("4G"), Some(4 << 30));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("64KiB"), Some(64 << 10));
        assert_eq!(parse_size("1048576"), Some(1 << 20));
        assert_eq!(parse_size("1iB"), Some(1));
        assert_eq!(parse_size("2 IB"), Some(2));
        assert_eq!(parse_size("16777215T"), Some(16777215 << 40));
        for bad in ["", "0", "G", "4X", "-1G", "99999999999999999999G", "1.5G", "4 G G", "1KiBiB", "1BiB", "16777216T"] {
            assert_eq!(parse_size(bad), None, "{bad}");
        }
        assert_eq!(parse_duration("90s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("30m"), Some(Duration::from_secs(1800)));
        assert_eq!(parse_duration("2h"), Some(Duration::from_secs(7200)));
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("45"), Some(Duration::from_secs(45)));
        for bad in ["", "0", "0s", "s", "1d", "-1s", "18446744073709551615h", "18446744073709551615s"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
        assert_eq!(parse_cpus("0.5"), Some(0.5));
        assert_eq!(parse_cpus("0.29"), Some(0.29));
        assert_eq!(parse_cpus("0.01"), Some(0.01));
        assert_eq!(parse_cpus("4096"), Some(4096.0));
        for bad in ["0", "-1", "NaN", "inf", "x", "0.001", "0.125", "4097"] {
            assert_eq!(parse_cpus(bad), None, "{bad}");
        }
        assert_eq!(parse_pids("64"), Some(64));
        assert_eq!(parse_pids("4194304"), Some(4194304));
        for bad in ["0", "-1", "x", "99999999999", "4194305"] {
            assert_eq!(parse_pids(bad), None, "{bad}");
        }
    }

    #[test]
    fn scoped_and_polled_limits_distinguish_kernel_limits_from_sampling() {
        let args = ConfineArgs {
            memory: Some("512M".into()),
            pids: Some("10".into()),
            cpus: Some("0.29".into()),
            cpu_time: Some("90s".into()),
            limits: Some("strict".into()),
            ..Default::default()
        };
        let mut c = Confine {
            bwrap: "/bin/bwrap".into(),
            mounts: Mounts { head: vec![], allowed: vec![], masks: vec![], hidden: vec![], seeds: vec![] },
            root: "/project".into(),
            rel: PathBuf::new(),
            home: "/home/user".into(),
            limits: Limits::new(&args, &BTreeMap::new()).unwrap(),
            backend: Backend::Poll,
            pasta: None,
        };
        let command = ["cmd".into(), "$UNEXPANDED".into()];
        assert_eq!(weak_limits(&c.limits, &c.backend), (vec!["memory", "pids", "cpu-time"], vec!["cpus"]));
        let (program, argv) = c.argv(vec![], Path::new("/sandbox"), &command, "unit");
        assert_eq!(program, c.bwrap);
        assert_eq!(argv[0], "--bind");
        assert!(!argv.iter().any(|a| a == "-p"));
        c.backend = Backend::Systemd { run: "/bin/systemd-run".into(), ctl: "/bin/systemctl".into(), verbatim: true };
        assert_eq!(weak_limits(&c.limits, &c.backend), (vec!["cpu-time"], vec![]));
        let why = check_limits(&c.limits, &c.backend).unwrap_err().to_string();
        assert!(why.contains("cpu-time soft") && why.contains("even with a systemd user scope"), "{why}");
        let (program, argv) = c.argv(vec![], Path::new("/sandbox"), &command, "unit");
        assert_eq!(program, Path::new("/bin/systemd-run"));
        let expected = [
            "--user", "--scope", "--quiet", "--unit", "unit", "--expand-environment=no",
            "-p", "MemoryMax=536870912", "-p", "MemorySwapMax=0", "-p", "OOMPolicy=kill",
            "-p", "CPUQuota=29%", "-p", "TasksMax=12", "--", "/bin/bwrap", "--bind",
        ];
        assert!(argv.starts_with(&expected.map(OsString::from)), "{argv:?}");
        assert_eq!(argv.last().unwrap(), "$UNEXPANDED");
        c.limits.cpu_time = None;
        check_limits(&c.limits, &c.backend).unwrap();
        c.limits.timeout = Some(Limit { value: Duration::from_secs(1), shown: "1s".into() });
        assert!(check_limits(&c.limits, &c.backend).unwrap_err().to_string().contains("timeout enforced by vl"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_poll_refuses_before_launch() {
        const CHILD: &str = "VEIL_TEST_STRICT_POLL_ROOT";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = PathBuf::from(root);
            let args = ConfineArgs { cpu_time: Some("1s".into()), limits: Some("strict".into()), ..Default::default() };
            let refused = Confine::prepare(&root, &args).and_then(|_| {
                std::fs::write(root.join("command-ran"), b"ran")?;
                Ok(())
            });
            let why = refused.unwrap_err().to_string();
            assert!(why.contains("--limits strict: cpu-time soft") && why.contains("nothing was run"), "{why}");
            std::fs::write(root.join("refused"), why).unwrap();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "confine::tests::strict_poll_refuses_before_launch"])
            .env(CHILD, dir.path())
            .env("VEIL_HOME", dir.path())
            .env("VEIL_EXEC_LIMITS_BACKEND", "poll")
            .status().unwrap();
        assert!(status.success() && dir.path().join("refused").is_file());
        assert!(!dir.path().join("command-ran").exists());
    }

    #[cfg(unix)]
    #[test]
    fn probes_drain_both_pipes_and_reject_overflow_and_timeout() {
        use std::process::Command;
        for stderr in [false, true] {
            let script = if stderr { "head -c 262144 /dev/zero >&2" } else { "head -c 262144 /dev/zero" };
            let out = probe_output(Command::new("sh").args(["-c", script]), SYSTEMD_WAIT, stderr).unwrap();
            assert!(out.status.success());
            assert_eq!(if stderr { out.stderr.len() } else { out.stdout.len() }, 262144);
        }
        let err = probe_output(Command::new("cat").arg("/dev/zero"), SYSTEMD_WAIT, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let err = probe_output(Command::new("sleep").arg("10"), Duration::from_millis(20), false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn paths_are_absolute_and_without_dot_dot() {
        let home = Path::new("/home/u");
        assert_eq!(expand_home("~/.cargo", Some(home)), Some(PathBuf::from("/home/u/.cargo")));
        assert_eq!(expand_home("~", Some(home)), Some(PathBuf::from("/home/u")));
        assert_eq!(expand_home("relative", Some(home)), None);
        assert_eq!(expand_home("~/x", None), None);
        assert_eq!(normal(Path::new("/a/./b")), Some(PathBuf::from("/a/b")));
        assert_eq!(normal(Path::new("/a/../b")), None);
        assert_eq!(normal(Path::new("a/b")), None);
    }

    #[test]
    fn without_a_home_there_is_no_default_allow_list() {
        assert!(default_allow(None).is_empty());
        assert_eq!(default_allow(Some(Path::new("/home/u"))).len(), DEFAULT_ALLOW.len());
    }

    #[test]
    fn the_defaults_never_include_keys() {
        let home = Path::new("/home/u");
        let defaults = default_allow(Some(home));
        for name in [".cargo", ".rustup", ".local/bin", ".claude", ".codex", ".gemini"] {
            assert!(defaults.contains(&(home.join(name), false)), "{name}");
        }
        for (d, explicit) in defaults {
            assert!(!explicit);
            let rel = d.strip_prefix(home).unwrap();
            for k in [".ssh", ".gnupg", ".config", ".aws", ".kube", ".docker", ".netrc", ".npmrc", ".pki"] {
                assert!(!rel.starts_with(k) && !Path::new(k).starts_with(rel), "{d:?} shows {k}");
            }
            assert!(rel != Path::new(".local/share") && rel != Path::new(".local"), "{d:?} shows keyrings");
        }
    }

    #[cfg(unix)]
    #[test]
    fn bug_1519_mountinfo_parser_and_alias_resolution_cover_bind_reverse_subtree_overlay_and_bindfs() {
        let raw = concat!(
            "20 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
            "21 20 8:1 /data/alice /home/alice rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
            "22 20 8:1 / /mnt/disk2 rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
            "23 20 0:44 / /tmp/space\\040dir rw,nosuid - tmpfs tmpfs rw\n",
            "24 23 8:1 /data/alice/.config /tmp/space\\040dir/cfg rw - ext4 /dev/sda1 rw\n",
            "25 20 8:1 /data/alice/.config/veil/keys /tmp/subkeys rw - ext4 /dev/sda1 rw\n",
            "26 20 8:1 /data/alice/.cache/pip /tmp/safe_pip rw - ext4 /dev/sda1 rw\n",
            "27 20 0:99 / /tmp/bindfs_home rw - fuse.bindfs /home/alice rw\n",
            "28 20 0:100 / /tmp/ov rw - overlay overlay lowerdir=/data/alice/.config:/var/empty,upperdir=/tmp/up\n",
        );
        let table = MountTable::parse(raw.as_bytes(), |p, is_fuse| {
            (!is_fuse || p == Path::new("/home/alice")).then(|| p.to_path_buf())
        });

        let (exact, subtrees) = table.aliases_for(Path::new("/home/alice/.config/veil"), Path::new(""));
        for expected in [
            "/home/alice/.config/veil",
            "/data/alice/.config/veil",
            "/mnt/disk2/data/alice/.config/veil",
            "/tmp/space dir/cfg/veil",
            "/tmp/bindfs_home/.config/veil",
            "/tmp/ov/veil",
        ] {
            assert!(
                exact.iter().any(|a| a == Path::new(expected)),
                "missing exact alias {expected} in {exact:?}"
            );
        }
        assert!(subtrees.iter().any(|a| a == Path::new("/tmp/subkeys")), "missing subtree alias in {subtrees:?}");
        assert!(!exact.iter().chain(&subtrees).any(|a| a.starts_with("/tmp/safe_pip")), "false positive alias: {exact:?} {subtrees:?}");

        let (daemon_exact, daemon_sub) = table.aliases_for(Path::new("/home/alice/.cache"), Path::new("veil/daemon"));
        assert!(daemon_exact.iter().any(|a| a == Path::new("/data/alice/.cache/veil/daemon")), "{daemon_exact:?}");
        assert!(daemon_exact.iter().any(|a| a == Path::new("/tmp/bindfs_home/.cache/veil/daemon")), "{daemon_exact:?}");
        assert!(!daemon_exact.iter().chain(&daemon_sub).any(|a| a.starts_with("/tmp/safe_pip")), "{daemon_exact:?} {daemon_sub:?}");
    }

    #[cfg(unix)]
    #[test]
    fn mount_table_aliases_terminates_on_shadowing_and_cyclic_mounts() {
        let keep_ov = |p: &Path, is_fuse: bool| (!is_fuse).then(|| p.to_path_buf());

        // 1. Subdirectory bind-mounted over ancestor (`mount --bind /a/b /a`).
        let raw_bind = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 8:1 /a/b /a rw - ext4 /dev/sda1 rw\n",
        );
        let t1 = MountTable::parse(raw_bind.as_bytes(), keep_ov);
        let (e1, _) = t1.aliases_for(Path::new("/a/c"), Path::new(""));
        assert_eq!(e1, vec![PathBuf::from("/a/c")]);

        // 2. Overlay / fuse mount whose mount_point is inside its own backing dir.
        let raw_fwd = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 0:100 / /tmp/ov rw - overlay overlay lowerdir=/,upperdir=/tmp/up\n",
        );
        let t2 = MountTable::parse(raw_fwd.as_bytes(), keep_ov);
        let (e2, _) = t2.aliases_for(Path::new("/home/alice/.config/veil"), Path::new(""));
        assert!(e2.iter().any(|a| a == Path::new("/tmp/ov/home/alice/.config/veil")), "{e2:?}");
        assert!(e2.len() <= 4, "unexpected alias explosion: {e2:?}");

        // 3. Overlay mount whose backing dir is inside its own mount_point.
        let raw_back = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 0:100 / /tmp/x rw - overlay overlay lowerdir=/tmp/x/lower,upperdir=/tmp/up\n",
        );
        let t3 = MountTable::parse(raw_back.as_bytes(), keep_ov);
        let (e3, _) = t3.aliases_for(Path::new("/tmp/x/veil"), Path::new(""));
        assert_eq!(e3, vec![PathBuf::from("/tmp/x/veil"), PathBuf::from("/tmp/up/veil")]);

        // 4. 2-mount expanding backing cycle.
        let raw_cyc = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 0:101 / /mnt/a rw - overlay overlay lowerdir=/mnt/b/sub,upperdir=/tmp/u1\n",
            "22 20 0:102 / /mnt/b rw - overlay overlay lowerdir=/mnt/a/sub,upperdir=/tmp/u2\n",
        );
        let t4 = MountTable::parse(raw_cyc.as_bytes(), keep_ov);
        let (e4, _) = t4.aliases_for(Path::new("/mnt/a/veil"), Path::new(""));
        for alias in ["/mnt/b/sub/veil", "/tmp/u1/veil"] {
            assert!(e4.contains(&PathBuf::from(alias)), "{alias} missing from {e4:?}");
        }
        assert!(e4.len() <= 8, "cyclic mounts should terminate cleanly: {e4:?}");

        // 5. Overlay root `/` backed by separate submounts under `/media/...`.
        let raw_ov_root = concat!(
            "20 1 0:100 / / rw - overlay overlay lowerdir=/media/root-ro,upperdir=/media/root-rw/overlay\n",
            "21 20 8:1 / /media/root-ro ro - ext4 /dev/sda1 ro\n",
            "22 20 0:44 / /media/root-rw rw - tmpfs tmpfs rw\n",
        );
        let t5 = MountTable::parse(raw_ov_root.as_bytes(), keep_ov);
        let (e5, _) = t5.aliases_for(Path::new("/home/alice/.config/veil"), Path::new(""));
        assert!(e5.iter().any(|a| a == Path::new("/media/root-ro/home/alice/.config/veil")), "{e5:?}");
        assert!(e5.iter().any(|a| a == Path::new("/media/root-rw/overlay/home/alice/.config/veil")), "{e5:?}");
        let (e5_fwd, _) = t5.aliases_for(Path::new("/media/root-ro/home/alice/.config/veil"), Path::new(""));
        assert!(e5_fwd.iter().any(|a| a == Path::new("/home/alice/.config/veil")), "{e5_fwd:?}");

        // 6. Subdirectory bind mount of overlay (`m.root = /sub`).
        let raw_ov_sub = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "28 20 0:100 /sub /mnt/ov_sub rw - overlay overlay lowerdir=/data,upperdir=/up\n",
        );
        let t6 = MountTable::parse(raw_ov_sub.as_bytes(), keep_ov);
        let (e6_fwd, _) = t6.aliases_for(Path::new("/data/sub/veil"), Path::new(""));
        assert!(e6_fwd.iter().any(|a| a == Path::new("/mnt/ov_sub/veil")), "{e6_fwd:?}");
        let (e6_other, _) = t6.aliases_for(Path::new("/data/other/veil"), Path::new(""));
        assert!(!e6_other.iter().any(|a| a.starts_with("/mnt/ov_sub")), "false positive: {e6_other:?}");
        let (e6_back, _) = t6.aliases_for(Path::new("/mnt/ov_sub/veil"), Path::new(""));
        assert!(e6_back.iter().any(|a| a == Path::new("/data/sub/veil")), "{e6_back:?}");
        assert!(e6_back.iter().any(|a| a == Path::new("/up/sub/veil")), "{e6_back:?}");

        // 7. Many overlapping overlay mounts sharing `lowerdir=/` stay linear O(k) (no k! blowup).
        let mut raw_many = String::from("20 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
        for i in 1..=12 {
            raw_many.push_str(&format!(
                "{} 20 0:{} / /tmp/ov{i} rw - overlay overlay lowerdir=/,upperdir=/tmp/u{i}\n",
                20 + i,
                100 + i
            ));
        }
        let t7 = MountTable::parse(raw_many.as_bytes(), keep_ov);
        let (e7, _) = t7.aliases_for(Path::new("/home/alice/.config/veil"), Path::new(""));
        assert_eq!(e7.len(), 13, "expected 1 + 12 linear aliases, got {}", e7.len());

        // 8. OverlayFS stacked over another mount at the exact same mount_point still resolves topmost overlay.
        let raw_stacked = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 8:1 /orig /mnt/x rw - ext4 /dev/sda1 rw\n",
            "22 21 0:100 / /mnt/x rw - overlay overlay lowerdir=/data,upperdir=/tmp/up\n",
            "23 20 0:100 / /mnt/x2 rw - overlay overlay lowerdir=/data,upperdir=/tmp/up\n",
        );
        let t8 = MountTable::parse(raw_stacked.as_bytes(), keep_ov);
        let (e8, _) = t8.aliases_for(Path::new("/mnt/x/cargo/credentials.toml"), Path::new(""));
        assert!(e8.iter().any(|a| a == Path::new("/data/cargo/credentials.toml")), "{e8:?}");
        assert!(e8.iter().any(|a| a == Path::new("/mnt/x2/cargo/credentials.toml")), "{e8:?}");
        assert!(!e8.iter().any(|a| a.starts_with("/orig")), "overmounted bottom entry must not win: {e8:?}");

        // 9. Overlay `lowerdir=`, `lowerdir+=`, `datadir+=`, and escaped colons/backslashes/commas.
        let raw_esc = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 0:100 / /mnt/ov rw - overlay overlay lowerdir=/tmp/a\\134:b:/tmp/c\\134\\134d:/tmp/e\\134\\054f,lowerdir+=/tmp/new_lo,datadir+=/tmp/new_data,upperdir=/tmp/up\n",
        );
        let t9 = MountTable::parse(raw_esc.as_bytes(), keep_ov);
        for expected in ["/tmp/a:b", "/tmp/c\\d", "/tmp/e,f", "/tmp/new_lo", "/tmp/new_data", "/tmp/up"] {
            assert!(t9.entries[1].backing.contains(&PathBuf::from(expected)), "missing {expected} in {:?}", t9.entries[1].backing);
        }

        // 10. Subdirectory overlay bind mount does not match a separate submount under `lowerdir`.
        let raw_submnt = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 8:2 / /data/sub rw - ext4 /dev/sdb1 rw\n",
            "22 20 0:100 /sub /mnt/ov_sub rw - overlay overlay lowerdir=/data,upperdir=/tmp/up\n",
        );
        let t10 = MountTable::parse(raw_submnt.as_bytes(), keep_ov);
        let (e10, _) = t10.aliases_for(Path::new("/data/sub/veil"), Path::new(""));
        assert!(!e10.iter().any(|a| a.starts_with("/mnt/ov_sub")), "overlay must not cross into /data/sub submount: {e10:?}");

        // 11. `hardlink_walk_roots` expands active overlay submounts underneath a directory.
        let raw_hl = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 0:100 / /tmp/work/ov rw - overlay overlay lowerdir=/tmp/shared,upperdir=/tmp/up\n",
        );
        let t11 = MountTable::parse(raw_hl.as_bytes(), keep_ov);
        let roots = t11.hardlink_walk_roots(Path::new("/tmp/work"));
        assert!(roots.contains(&PathBuf::from("/tmp/shared")), "{roots:?}");
        assert!(roots.contains(&PathBuf::from("/tmp/up")), "{roots:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bug_1519_real_kernel_bind_mounts_are_refused_without_root() {
        const CHILD_ENV: &str = "VEIL_TEST_BUG_1519_ROOT";
        if let Ok(base_str) = std::env::var(CHILD_ENV) {
            let base = PathBuf::from(base_str);
            let home = base.join("home");
            let proj = base.join("proj-wrap/proj");
            let alias_root = base.join("alias-root");
            let alias_veil = base.join("alias-veil");
            let alias_sub = base.join("alias-sub");
            let alias_file_dir = base.join("alias-file-dir");
            let alias_file = alias_file_dir.join("id.json");
            let alias_cache = base.join("alias-cache");
            let alias_cargo = base.join("alias-cargo");
            let alias_proj = base.join("alias-proj");
            let alias_pip = base.join("alias-pip");
            let alias_proj_parent = base.join("alias-proj-parent");

            let e = base_args(&home, Some(&proj), &[(alias_root.clone(), true)], &[], false).unwrap_err();
            let msg = format!("{e:#}");
            assert!(msg.contains("holds the Veil"), "{msg}");
            assert!(!msg.contains("alias-root/config"), "narrower suggested alias holding Veil home: {msg}");
            let se = seed(&format!("{}:/tmp/s", alias_root.display()), &proj, Some(&home)).unwrap_err();
            assert!(format!("{se:#}").contains("Veil") || format!("{se:#}").contains("home"), "{se:#}");

            let e = base_args(&home, Some(&proj), &[(alias_veil.clone(), true)], &[], false).unwrap_err();
            assert!(format!("{e:#}").contains("Veil home or the Veil daemon's folders"), "{e:#}");

            let e = base_args(&home, Some(&proj), &[(alias_sub.clone(), true)], &[], false).unwrap_err();
            assert!(format!("{e:#}").contains("Veil home or the Veil daemon's folders"), "{e:#}");

            let e = base_args(&home, Some(&proj), &[(alias_file.clone(), true)], &[], false).unwrap_err();
            assert!(format!("{e:#}").contains("Veil home"), "{e:#}");
            let e = base_args(&home, Some(&proj), &[(alias_file_dir.clone(), true)], &[], false).unwrap_err();
            assert!(format!("{e:#}").contains("holds the Veil"), "{e:#}");

            let e = base_args(&home, Some(&proj), &[(alias_cache.clone(), true)], &[], false).unwrap_err();
            assert!(format!("{e:#}").contains("holds the Veil daemon's folder"), "{e:#}");

            let m = base_args(&home, Some(&proj), &[(alias_cargo.clone(), true)], &[], false).unwrap();
            assert!(
                m.hidden.iter().any(|h| h == &alias_cargo.join("credentials.toml")),
                "credentials.toml not masked under bind mount: {:?}",
                m.hidden
            );

            let e = base_args(&home, Some(&proj), &[(alias_proj.clone(), true)], &[], false).unwrap_err();
            assert!(format!("{e:#}").contains("inside the project"), "{e:#}");
            let se = seed(&format!("{}:/tmp/s", alias_proj.display()), &proj, Some(&home)).unwrap_err();
            assert!(format!("{se:#}").contains("project"), "{se:#}");
            let m = base_args(&home, Some(&proj), &[(alias_proj_parent.clone(), true)], &[], false).unwrap();
            assert!(
                m.hidden.iter().any(|h| h == &alias_proj_parent.join("proj")),
                "project root not masked under bind mount: {:?}",
                m.hidden
            );

            base_args(&home, Some(&proj), &[(alias_pip.clone(), true)], &[], false).unwrap();
            seed(&format!("{}:/tmp/s", alias_pip.display()), &proj, Some(&home)).unwrap();
            std::fs::write(base.join("assertions-complete"), b"ok").unwrap();
            return;
        }

        let Some(bwrap) = find_program("bwrap", None) else {
            assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "Linux CI must install bubblewrap");
            eprintln!("skipping real bind-mount assertions: bubblewrap is not installed");
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let home = base.join("home");
        let config = base.join("config");
        let veil_sub = config.join("veil/sub");
        let cache_pip = home.join(".cache/pip");
        let cargo = home.join(".cargo");
        let proj_wrap = base.join("proj-wrap");
        let proj = proj_wrap.join("proj");
        for d in [
            &veil_sub,
            &cache_pip,
            &cargo,
            &proj,
            &base.join("sibling"),
            &base.join("alias-root"),
            &base.join("alias-veil"),
            &base.join("alias-sub"),
            &base.join("alias-file-dir"),
            &base.join("alias-cache"),
            &base.join("alias-cargo"),
            &base.join("alias-proj"),
            &base.join("alias-pip"),
            &base.join("alias-proj-parent"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(config.join("veil/identity.json"), "{\"secret\":\"id\"}\n").unwrap();
        std::fs::write(base.join("alias-file-dir/id.json"), "").unwrap();
        std::fs::write(cargo.join("credentials.toml"), "token = \"secret\"\n").unwrap();
        std::fs::write(cache_pip.join("ok.txt"), "ok\n").unwrap();

        let out = std::process::Command::new(&bwrap)
            .args(["--dev-bind", "/", "/"])
            .args(["--bind"]).arg(&base).arg(base.join("alias-root"))
            .args(["--bind"]).arg(config.join("veil")).arg(base.join("alias-veil"))
            .args(["--bind"]).arg(&veil_sub).arg(base.join("alias-sub"))
            .args(["--bind"]).arg(config.join("veil/identity.json")).arg(base.join("alias-file-dir/id.json"))
            .args(["--bind"]).arg(home.join(".cache")).arg(base.join("alias-cache"))
            .args(["--bind"]).arg(&cargo).arg(base.join("alias-cargo"))
            .args(["--bind"]).arg(&proj).arg(base.join("alias-proj"))
            .args(["--bind"]).arg(&cache_pip).arg(base.join("alias-pip"))
            .args(["--bind"]).arg(&proj_wrap).arg(base.join("alias-proj-parent"))
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "confine::tests::bug_1519_real_kernel_bind_mounts_are_refused_without_root", "--nocapture"])
            .env(CHILD_ENV, &base)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .env_remove("VEIL_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap();
        assert!(
            out.status.success() && base.join("assertions-complete").is_file(),
            "child failed or did not run the mount assertions ({}):\n{}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
