//! Per-path attributes (`.veilattributes`) and line endings: `vl attr
//! check`, `vl renormalize`, and this device's diff and merge drivers.
//!
//! **Drivers are device-local.** `.veilattributes` only *names* a driver
//! (`diff=<name>`, `merge=<name>`). The definitions live in this device's
//! own configuration, never in a repository:
//!
//! ```toml
//! # $VEIL_HOME/config.toml, or .veil/local/config.toml (wins by name)
//! [merge.lockfile]
//! command = ["/usr/local/bin/merge-lock", "%O", "%A", "%B", "%P"]
//! [diff.sqlite]
//! textconv = ["sqlite3", "-batch", "/dev/stdin", ".dump"]
//! ```
//!
//! Following the hooks trust model (`hooks.rs`), a definition's program is
//! looked up on `PATH` without the entries inside the project, and never
//! resolves to a file inside it (a teammate can change those). It runs with
//! a scrubbed environment and a time limit, in `vl`'s process group (a
//! Ctrl-C stops both).
//!
//! * A merge driver gets three private files (mode 0600, in a fresh 0700
//!   directory under `.veil/local/tmp/`, removed afterwards): `%O` the base
//!   (empty when the base's audience is not the result's), `%A` ours (it
//!   writes the result there), `%B` theirs; `%P` is the path, `%L` the
//!   marker size. Exit 0 is a clean merge; anything else a conflict.
//! * A textconv gets the content on its standard input and prints the text
//!   to diff; nothing is written to disk and nothing is cached.
//!
//! A name this device does not define falls back to the built-in diff or
//! merge, with one warning per name.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    io::{ErrorKind, Read, Write},
    os::{fd::AsRawFd, unix::fs::DirBuilderExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use serde::Serialize;
use veil_core::{
    attributes::{self, Attrs, DeviceDrivers, DiffAttr, DriverInput, DriverMerge, MergeAttr, State},
    builder::LineEndings,
    VPath,
};

use crate::{
    cli::JsonOut,
    confine::is_executable,
    ctx::Ctx,
    hooks::{clean_path, inside},
    render::{dim, safe, warn, warn_untrusted},
};

/// `vl attr check PATH…`.
#[derive(Args, Debug)]
pub struct AttrArgs {
    #[command(subcommand)]
    pub cmd: AttrCmd,
}

/// The `vl attr` subcommands.
#[derive(Subcommand, Debug)]
pub enum AttrCmd {
    /// Show the attributes that apply to each path (like `git check-attr
    /// -a`), what Veil does with them (line endings, diff, merge), and
    /// those Veil does not support.
    ///
    /// Read from the working copy's `.veilattributes` files and the
    /// device-local `.veil/local/attributes`.
    Check {
        /// Paths to check (they need not exist).
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        out: JsonOut,
    },
}

/// `vl renormalize [PATH…]`.
#[derive(Args, Debug)]
pub struct RenormalizeArgs {
    /// Files or directories to re-record (default: all).
    pub paths: Vec<String>,
}

/// `vl attr check --json` (`veil.attr-check/1`).
#[derive(Serialize, Debug)]
pub struct AttrCheck {
    pub schema: &'static str,
    pub paths: Vec<PathAttrInfo>,
    /// Problems with the attributes files (unreadable, too large, ignored
    /// lines).
    pub warnings: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct PathAttrInfo {
    pub path: String,
    /// Every attribute assigned to the path (`!name` included, as
    /// `unspecified`).
    pub attributes: Vec<AttrInfo>,
    /// What Veil does with the path.
    pub line_endings: &'static str,
    /// `text`, `binary`, or the driver's name.
    pub diff: String,
    /// `text`, `binary`, `union`, or the driver's name.
    pub merge: String,
    /// Assigned attributes Veil does not act on, with why.
    pub unsupported: Vec<Unsupported>,
}

#[derive(Serialize, Debug)]
pub struct AttrInfo {
    pub name: String,
    /// `set`, `unset`, `value` or `unspecified`.
    pub state: &'static str,
    pub value: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct Unsupported {
    pub name: String,
    pub note: &'static str,
}

fn conversion_word(c: attributes::Conversion) -> &'static str {
    use attributes::Conversion as C;
    match c {
        C::None => "none",
        C::Text { crlf: false } => "text-lf",
        C::Text { crlf: true } => "text-crlf",
        C::Auto { crlf: false } => "auto-lf",
        C::Auto { crlf: true } => "auto-crlf",
    }
}

/// The attribute check of `paths` (repository paths) in `ctx`'s working
/// copy.
pub fn check(ctx: &Ctx, paths: &[VPath]) -> AttrCheck {
    let attrs = Attrs::for_backend(ctx.repo.store(), &*ctx.fs);
    let drivers = ctx.repo.store().device_drivers();
    let mut out = Vec::new();
    for p in paths {
        let assigned = attrs.assigned(p);
        let pa = attributes::PathAttrs::from_assigned(&assigned);
        let mut unsupported = Vec::new();
        let mut list = Vec::new();
        for (name, st) in &assigned {
            let (state, value) = match st {
                State::Set => ("set", None),
                State::Unset => ("unset", None),
                State::Value(v) => ("value", Some(v.clone())),
                State::Unspecified => ("unspecified", None),
            };
            if *st != State::Unspecified {
                if let Some(note) = attributes::unsupported_note(name) {
                    unsupported.push(Unsupported { name: name.to_string(), note });
                }
            }
            list.push(AttrInfo { name: name.to_string(), state, value });
        }
        let defined = |kind: &str, n: &str| match &drivers {
            Some(d) if kind == "merge" => d.has_merge(n),
            Some(d) => d.has_textconv(n),
            None => false,
        };
        let diff = match &pa.diff {
            DiffAttr::Auto => "text".to_string(),
            DiffAttr::Binary => "binary".to_string(),
            DiffAttr::Driver(n) if defined("diff", n) => format!("driver {n}"),
            DiffAttr::Driver(n) => format!("text (driver {n} is not defined on this device)"),
        };
        let merge = match &pa.merge {
            MergeAttr::Text => "text".to_string(),
            MergeAttr::Binary => "binary".to_string(),
            MergeAttr::Union => "union".to_string(),
            MergeAttr::Driver(n) if defined("merge", n) => format!("driver {n}"),
            MergeAttr::Driver(n) => format!("text (driver {n} is not defined on this device)"),
        };
        out.push(PathAttrInfo {
            path: p.to_string(),
            attributes: list,
            line_endings: conversion_word(pa.conversion),
            diff,
            merge,
            unsupported,
        });
    }
    let mut warnings = attrs.warnings();
    warnings.extend(LocalDrivers::load(&ctx.root).problems);
    AttrCheck {
        schema: "veil.attr-check/1",
        paths: out,
        warnings,
    }
}

/// `vl attr`.
pub fn attr(ctx: &mut Ctx, args: &AttrArgs) -> Result<ExitCode> {
    match &args.cmd {
        AttrCmd::Check { paths, out } => {
            let ps: Vec<VPath> = paths.iter().map(|p| ctx.repo_path(p)).collect::<Result<_>>()?;
            if let Some(p) = ps.iter().find(|p| p.is_root()) {
                bail!("'{}' is the repository root; name files", safe(p.as_str()));
            }
            let doc = check(ctx, &ps);
            if out.json {
                crate::api::emit_json(&doc)?;
                return Ok(ExitCode::SUCCESS);
            }
            for w in &doc.warnings {
                warn_untrusted(w);
            }
            for f in &doc.paths {
                let p = safe(&f.path);
                if f.attributes.is_empty() {
                    println!("{p}: {}", dim("no attributes"));
                }
                for a in &f.attributes {
                    let v = a.value.as_deref().unwrap_or(a.state);
                    match f.unsupported.iter().find(|u| u.name == a.name) {
                        Some(u) => println!("{p}: {}: {}  {}", safe(&a.name), safe(v), dim(&format!("({})", u.note))),
                        None => println!("{p}: {}: {}", safe(&a.name), safe(v)),
                    }
                }
                println!(
                    "  {} line endings: {} · diff: {} · merge: {}",
                    dim("veil"),
                    f.line_endings,
                    safe(&f.diff),
                    safe(&f.merge)
                );
                if f.unsupported.iter().any(|u| u.name == "filter") {
                    warn(&format!(
                        "{p}: `filter` is not supported by Veil: the file is recorded as it is on disk, unfiltered"
                    ));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// `vl renormalize`: re-record the selected files with the line endings
/// `.veilattributes` asks for now (an operation of its own, which `vl undo`
/// reverts). The working copy is not rewritten.
pub fn renormalize(ctx: &mut Ctx, args: &RenormalizeArgs) -> Result<ExitCode> {
    let _wc = ctx.lock_dir(None)?;
    let ps: Vec<VPath> = args.paths.iter().map(|p| ctx.repo_path(p)).collect::<Result<_>>()?;
    let select = |p: &VPath| ps.is_empty() || ps.iter().any(|q| p.starts_with(q));
    let before = ctx.repo.snapshot(&ctx.wc()?)?.tree;
    let what = if ps.is_empty() {
        "renormalize".to_string()
    } else {
        format!("renormalize {}", ps.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(" "))
    };
    let report = ctx.snapshot_with_line_endings(what, LineEndings::Renormalize(&select))?;
    let after = ctx.repo.snapshot(&ctx.wc()?)?.tree;
    let changed = veil_core::tree::diff_trees(ctx.repo.store(), Some(&before), Some(&after))?;
    for (p, why) in &report.line_endings {
        warn_untrusted(&format!("{p}: {why}"));
    }
    if changed.is_empty() {
        println!("Nothing to renormalize: every file is recorded as `.veilattributes` says.");
    } else {
        for c in &changed {
            println!("Renormalized {}", safe(c.path.as_str()));
        }
        println!("{} (`vl undo` reverts it)", dim(&format!("{} file(s) re-recorded", changed.len())));
    }
    Ok(ExitCode::SUCCESS)
}

/// The configuration file holding driver definitions.
pub const CONFIG_FILE: &str = "config.toml";
const DRIVER_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_OUTPUT: u64 = 256 << 20;
const MAX_ARGS: usize = 64;
const MAX_ARG: usize = 4096;

/// This device's drivers, from `$VEIL_HOME/config.toml` and the
/// repository's `.veil/local/config.toml` (which wins by name).
pub struct LocalDrivers {
    root: PathBuf,
    merge: BTreeMap<String, Vec<String>>,
    textconv: BTreeMap<String, Vec<String>>,
    warned: Mutex<HashSet<(String, String)>>,
    problems: Vec<String>,
}

impl LocalDrivers {
    /// Load the definitions for the repository at `root`.
    pub fn load(root: &Path) -> LocalDrivers {
        let mut d = LocalDrivers {
            root: root.to_path_buf(),
            merge: BTreeMap::new(),
            textconv: BTreeMap::new(),
            warned: Mutex::new(HashSet::new()),
            problems: Vec::new(),
        };
        for file in [crate::ctx::veil_home().join(CONFIG_FILE), veil_core::repo::state_dir(root).join("local").join(CONFIG_FILE)] {
            d.read(&file);
        }
        d
    }

    fn read(&mut self, file: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(file) else { return };
        if !meta.is_file() || meta.len() > 1 << 20 {
            self.problems.push(format!("{} is not a regular file under 1 MiB; ignored", file.display()));
            return;
        }
        let Ok(text) = std::fs::read_to_string(file) else { return };
        let doc = match text.parse::<toml_edit::DocumentMut>() {
            Ok(d) => d,
            Err(e) => {
                self.problems.push(format!("{}: {e}", file.display()));
                return;
            }
        };
        for (kind, key) in [("merge", "command"), ("diff", "textconv")] {
            let Some(table) = doc.get(kind).and_then(|t| t.as_table_like()) else { continue };
            for (name, def) in table.iter() {
                let argv = def.get(key).and_then(|v| v.as_array()).map(|a| a.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<String>>>());
                match argv {
                    Some(Some(argv)) if !argv.is_empty() && argv.len() <= MAX_ARGS && argv.iter().all(|a| a.len() <= MAX_ARG && !a.contains('\0')) => {
                        let map = if kind == "merge" { &mut self.merge } else { &mut self.textconv };
                        map.insert(name.to_string(), argv);
                    }
                    _ => self.problems.push(format!("{}: [{kind}.{name}] needs `{key} = [\"program\", \"arg\", …]`; ignored", file.display())),
                }
            }
        }
    }

    fn run(&self, argv: &[String], stdin: Option<&[u8]>, capture: bool) -> Option<(bool, Vec<u8>)> {
        let path = clean_path(&self.root);
        let program = resolve_program(&self.root, &argv[0], &path)?;
        let mut cmd = Command::new(program);
        cmd.args(&argv[1..]).current_dir(&self.root).env_clear();
        for k in crate::hooks::ALLOWED_ENV {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        cmd.env("PATH", path);
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        cmd.stdout(if capture { Stdio::piped() } else { Stdio::null() });
        cmd.stderr(Stdio::inherit());
        let mut child = cmd.spawn().ok()?;
        let result = driver_output(&mut child, stdin.unwrap_or_default(), DRIVER_TIMEOUT);
        if result.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
}

/// A helper can inherit either pipe and outlive the driver. Bound all three
/// waits by one deadline without leaving blocked I/O threads behind.
fn driver_output(child: &mut Child, mut input: &[u8], timeout: Duration) -> Option<(bool, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let mut stdin = child.stdin.take().filter(|_| !input.is_empty());
    let mut stdout = child.stdout.take();
    for fd in [stdin.as_ref().map(AsRawFd::as_raw_fd), stdout.as_ref().map(AsRawFd::as_raw_fd)].into_iter().flatten() {
        // SAFETY: these are live, exclusively owned pipe ends in this process.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return None;
            }
        }
    }
    let mut output = Vec::new();
    let mut buf = [0; 32 * 1024];
    while Instant::now() < deadline {
        if stdin.is_none() && stdout.is_none() {
            if let Some(status) = child.try_wait().ok()? {
                return Some((status.success(), output));
            }
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let mut pipes = [
            libc::pollfd { fd: stdin.as_ref().map_or(-1, AsRawFd::as_raw_fd), events: libc::POLLOUT, revents: 0 },
            libc::pollfd { fd: stdout.as_ref().map_or(-1, AsRawFd::as_raw_fd), events: libc::POLLIN, revents: 0 },
        ];
        let wait = deadline.saturating_duration_since(Instant::now()).as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: poll receives the two initialized descriptors above, ignoring negative fds.
        if unsafe { libc::poll(pipes.as_mut_ptr(), pipes.len() as _, wait) } < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if let Some(pipe) = stdin.as_mut().filter(|_| pipes[0].revents != 0) {
            match pipe.write(input) {
                Ok(0) => return None,
                Ok(n) => {
                    input = &input[n..];
                    if input.is_empty() {
                        stdin = None;
                    }
                }
                Err(e) if e.kind() == ErrorKind::BrokenPipe => stdin = None,
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                Err(_) => return None,
            }
        }
        if let Some(pipe) = stdout.as_mut().filter(|_| pipes[1].revents != 0) {
            match pipe.read(&mut buf) {
                Ok(0) => stdout = None,
                Ok(n) if (output.len() + n) as u64 <= MAX_OUTPUT => output.extend_from_slice(&buf[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                _ => return None,
            }
        }
    }
    None
}

fn resolve_program(root: &Path, name: &str, path: &OsString) -> Option<PathBuf> {
    let found = if name.starts_with('/') {
        Some(PathBuf::from(name)).filter(|p| is_executable(p))
    } else if name.contains('/') {
        None
    } else {
        std::env::split_paths(path).filter(|d| d.is_absolute()).map(|d| d.join(name)).find(|p| is_executable(p))
    };
    let p = found?;
    if inside(root, &p) {
        warn_untrusted(&format!("driver program {} is inside the project; it is never run", p.display()));
        return None;
    }
    Some(p)
}

/// A private directory (0700) for one merge driver run, removed on drop.
struct RunDir(PathBuf);

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(data)
}

/// Expand placeholders in the original argument only. A substituted filename
/// may itself contain, for example, "%L" or "%P".
fn merge_arg(mut arg: &str, base: &str, ours: &str, theirs: &str, path: &str) -> String {
    let mut out = String::with_capacity(arg.len());
    while let Some((literal, tail)) = arg.split_once('%') {
        out.push_str(literal);
        let value = match tail.as_bytes().first() {
            Some(b'O') => base,
            Some(b'A') => ours,
            Some(b'B') => theirs,
            Some(b'P') => path,
            Some(b'L') => "7",
            _ => {
                out.push('%');
                arg = tail;
                continue;
            }
        };
        out.push_str(value);
        arg = &tail[1..];
    }
    out.push_str(arg);
    out
}

impl DeviceDrivers for LocalDrivers {
    fn has_merge(&self, name: &str) -> bool {
        self.merge.contains_key(name)
    }

    fn merge(&self, name: &str, input: &DriverInput<'_>) -> DriverMerge {
        let Some(argv) = self.merge.get(name) else { return DriverMerge::Conflict };
        let tmp = veil_core::repo::state_dir(&self.root).join("local").join("tmp");
        if std::fs::create_dir_all(&tmp).is_err() {
            return DriverMerge::Conflict;
        }
        let mut rnd = [0u8; 8];
        if getrandom(&mut rnd).is_err() {
            return DriverMerge::Conflict;
        }
        let path = tmp.join(format!("merge-{}", hex::encode(rnd)));
        if std::fs::DirBuilder::new().mode(0o700).create(&path).is_err() {
            return DriverMerge::Conflict;
        }
        let dir = RunDir(path);
        let (o, a, b) = (dir.0.join("base"), dir.0.join("ours"), dir.0.join("theirs"));
        if private_file(&o, input.base).is_err() || private_file(&a, input.ours).is_err() || private_file(&b, input.theirs).is_err() {
            return DriverMerge::Conflict;
        }
        let (Some(o), Some(ours), Some(b)) = (o.to_str(), a.to_str(), b.to_str()) else { return DriverMerge::Conflict };
        let argv: Vec<String> = argv.iter().map(|s| merge_arg(s, o, ours, b, input.path.as_str())).collect();
        match self.run(&argv, None, false) {
            Some((true, _)) => match std::fs::read(&a) {
                Ok(m) => DriverMerge::Clean(m),
                Err(_) => DriverMerge::Conflict,
            },
            _ => DriverMerge::Conflict,
        }
    }

    fn has_textconv(&self, name: &str) -> bool {
        self.textconv.contains_key(name)
    }

    fn textconv(&self, name: &str, path: &VPath, data: &[u8]) -> Option<Vec<u8>> {
        let argv: Vec<String> = self.textconv.get(name)?.iter().map(|s| s.replace("%P", path.as_str())).collect();
        match self.run(&argv, Some(data), true) {
            Some((true, out)) => Some(out),
            _ => {
                self.undefined("textconv-failed", name, path);
                None
            }
        }
    }

    fn undefined(&self, kind: &str, name: &str, path: &VPath) {
        let mut w = self.warned.lock().unwrap_or_else(|e| e.into_inner());
        if !w.insert((kind.to_string(), name.to_string())) {
            return;
        }
        match kind {
            "textconv-failed" => warn_untrusted(&format!("the textconv of diff driver '{name}' failed on {path}; showing the plain diff")),
            _ => warn_untrusted(&format!(
                "{path}: .veilattributes names {kind} driver '{name}', which this device does not define; the built-in {kind} is used \
                 (drivers are defined only in $VEIL_HOME/config.toml or .veil/local/config.toml)"
            )),
        }
    }
}

fn getrandom(buf: &mut [u8]) -> std::io::Result<()> {
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

/// Register this device's drivers on `ctx`'s repository.
pub fn register(repo: &veil_core::Repo, root: &Path) {
    repo.store().set_device_drivers(Arc::new(LocalDrivers::load(root)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_substitutes_only_tokens_from_the_original_argument() {
        assert_eq!(
            merge_arg("%O %A %B (%P) %L %Q %", "o%P", "a%B", "b%L", "notes%L.txt"),
            "o%P a%B b%L (notes%L.txt) 7 %Q %"
        );
    }

    #[test]
    fn driver_lookup_skips_non_executables() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        for dir in [&root, &first, &second] {
            std::fs::create_dir(dir).unwrap();
            let file = dir.join("driver");
            std::fs::write(&file, []).unwrap();
            let mode = if dir == &first { 0o644 } else { 0o755 };
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let path = std::env::join_paths([first, second.clone()]).unwrap();
        assert_eq!(resolve_program(&root, "driver", &path), Some(second.join("driver")));
        assert_eq!(resolve_program(&root, "./driver", &path), None);
        assert_eq!(resolve_program(&root, root.join("driver").to_str().unwrap(), &path), None);
    }

    #[test]
    fn driver_pumps_both_pipes_beyond_pipe_capacity() {
        let input = vec![42; 1024 * 1024];
        let mut child = Command::new("cat").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let result = driver_output(&mut child, &input, Duration::from_secs(5));
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(result.unwrap(), (true, input));
    }

    #[test]
    fn inherited_pipes_cannot_outlive_the_driver_deadline() {
        // Simulate the exited driver's pipes still being held by a helper.
        let mut exited = Command::new("true").spawn().unwrap();
        exited.wait().unwrap();
        let mut helper = Command::new("sleep").arg("5").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let limit = Duration::from_millis(50);
        exited.stdout = helper.stdout.take();
        let read = driver_output(&mut exited, &[], limit);
        exited.stdin = helper.stdin.take();
        let write = driver_output(&mut exited, &vec![0; 2 << 20], limit);
        let _ = helper.kill();
        let _ = helper.wait();
        assert!(read.is_none() && write.is_none());
    }
}
