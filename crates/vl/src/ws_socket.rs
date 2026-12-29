//! Commands from a sandboxed `vl` run through a workspace-scoped Unix socket served by `vl ws exec`.

use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread::JoinHandle,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};

use crate::{
    cli::{Cli, Cmd},
    ctx::Ctx,
    daemon::proto::{read_head, read_payload, write_msg as frame},
    render::safe,
};

/// The variable naming the socket, for a `vl` inside the sandbox.
pub const ENV: &str = "VEIL_WORKSPACE_SOCKET";
/// Where the socket is inside a confined run.
pub const INSIDE: &str = "/run/veil/workspace.sock";
/// Hidden first argument: the `vl` the socket server runs for a request (`COMMAND_ARG ROOT WS -- ARGS…`).
pub const COMMAND_ARG: &str = "__veil-workspace-command";
/// The largest request line, in bytes.
pub const MAX_REQUEST: usize = 1 << 20;

const ALLOWED: &str = "status, diff, log, show, blame, commit, describe (of @) and new (on top of @)";

#[derive(Serialize, Deserialize, Debug)]
struct Request {
    argv: Vec<String>,
    cwd: String,
}

/// May `cli` run through the socket? (Revisions are checked once the repository is open: [`check_revisions`].)
pub fn allowed(cli: &Cli) -> Result<()> {
    if cli.repository.is_some() {
        bail!("-R is not available inside a sandbox: the workspace socket runs commands of this workspace only");
    }
    let name = match &cli.cmd {
        Cmd::Status { .. } | Cmd::Log { .. } | Cmd::Show { .. } | Cmd::Diff { .. } | Cmd::Blame(_) => return Ok(()),
        Cmd::Commit { .. } | Cmd::Describe { .. } | Cmd::New { .. } => return Ok(()),
        other => command_name(other),
    };
    bail!("`vl {name}` is not available inside a sandbox: through the workspace socket, vl runs only {ALLOWED}")
}

fn command_name(cmd: &Cmd) -> String {
    let dbg = format!("{cmd:?}");
    let word: String = dbg.chars().take_while(|c| c.is_alphanumeric()).collect();
    let mut out = String::new();
    for (i, ch) in word.chars().enumerate() {
        if ch.is_uppercase() && i > 0 {
            out.push('-');
        }
        out.extend(ch.to_lowercase());
    }
    out
}

fn check_revisions(ctx: &Ctx, ws: &str, cli: &Cli) -> Result<()> {
    let store = ctx.repo.store().clone();
    store.without_fetching(|| check_revisions_here(ctx, ws, cli))
}

fn names_other_workspace(spec: &str, ws: &str) -> bool {
    let b = spec.as_bytes();
    (0..b.len()).filter(|&i| b[i] == b'@').any(|i| {
        if let Some(rest) = spec[i + 1..].strip_prefix("tested") {
            let rest = rest.trim_start_matches('-').trim();
            if rest.is_empty() || rest.starts_with("..") {
                return false;
            }
        }
        let name = spec[..i].rsplit(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))).next().unwrap_or_default();
        !name.is_empty() && name != ws
    })
}

fn check_revisions_here(ctx: &Ctx, ws: &str, cli: &Cli) -> Result<()> {
    let wc = ctx.wc()?;
    let within = |spec: &str, what: &str| -> Result<()> {
        if names_other_workspace(spec, ws) {
            bail!("inside a sandbox, `vl {what}` reads this workspace's own history only: {} names another workspace", safe(spec));
        }
        let id = ctx.rev(spec)?;
        if id == wc || ctx.repo.is_ancestor(&id, &wc)? {
            return Ok(());
        }
        bail!(
            "inside a sandbox, `vl {what}` reads the workspace's own history only: {} is not @ or one of its ancestors",
            safe(spec)
        )
    };
    match &cli.cmd {
        Cmd::Status { .. } | Cmd::Commit { .. } => Ok(()),
        Cmd::Show { rev, .. } => within(rev, "show"),
        Cmd::Blame(a) => within(&a.rev, "blame"),
        Cmd::Diff { rev, from, to, .. } => {
            for r in [rev, from, to].into_iter().flatten() {
                within(r, "diff")?;
            }
            Ok(())
        }
        Cmd::Log { filter, .. } => {
            let spec = filter.revset.as_deref().unwrap_or("::@").trim();
            if spec.strip_prefix("agent(").and_then(|r| r.strip_suffix(')')).is_some() {
                bail!(
                    "inside a sandbox, `vl log -r agent(…)` is not available (it searches outside the workspace's history): use `vl log --agent PATTERN`"
                );
            }
            if let Some(b) = spec.strip_prefix("::") {
                return within(b, "log");
            }
            match spec.split_once("..") {
                None => within(spec, "log"),
                Some((_, b)) if b.contains("..") => bail!("'{}': one `..` per range", safe(spec)),
                Some((_, b)) if b.trim().is_empty() => bail!(
                    "inside a sandbox, `vl log -r A..` is not available (it names snapshots outside the workspace's history): use `A..@` or `::@`"
                ),
                Some((a, b)) => {
                    if !a.trim().is_empty() {
                        within(a, "log")?;
                    }
                    within(b, "log")
                }
            }
        }
        Cmd::Describe { rev, .. } => {
            if names_other_workspace(rev, ws) {
                bail!(
                    "inside a sandbox, `vl describe` describes this workspace's working-copy change (@) only: {} names another workspace",
                    safe(rev)
                );
            }
            match ctx.rev(rev)? == wc {
                true => Ok(()),
                false => bail!("inside a sandbox, `vl describe` describes the workspace's working-copy change (@) only"),
            }
        }
        Cmd::New { revs, .. } => {
            for r in revs {
                if names_other_workspace(r, ws) {
                    bail!(
                        "inside a sandbox, `vl new` starts a change on top of this workspace's working-copy change (@) only: {} names another workspace",
                        safe(r)
                    );
                }
                if ctx.rev(r)? != wc {
                    bail!("inside a sandbox, `vl new` starts a change on top of the workspace's working-copy change (@) only");
                }
            }
            Ok(())
        }
        other => bail!("`vl {}` is not available inside a sandbox", command_name(other)),
    }
}

fn active_only(root: &Path, ws: &str) -> Result<Option<veil_core::vfs::SparseSet>> {
    let paths = veil_core::sandbox::SandboxPaths::new(root, ws);
    match paths.load_manifest() {
        veil_core::sandbox::Loaded::Found(m) if m.pending.is_some() => Ok(m.only_set()?),
        _ => Ok(None),
    }
}

fn check_paths(ctx: &Ctx, cli: &Cli) -> Result<()> {
    let Some(set) = &ctx.only else { return Ok(()) };
    let within = |raw: &str, what: &str| -> Result<()> {
        let p = ctx.repo_path(raw)?;
        if set.contains(&p) {
            return Ok(());
        }
        let shown = if p.is_root() { "." } else { p.as_str() };
        bail!(
            "inside a sandbox with --only, `vl {what}` reads only the sandbox's paths: {} is outside --only",
            safe(shown)
        )
    };
    match &cli.cmd {
        Cmd::Status { .. } | Cmd::Show { .. } | Cmd::Diff { .. } => Ok(()),
        Cmd::Commit { .. } | Cmd::Describe { .. } | Cmd::New { .. } => Ok(()),
        Cmd::Blame(a) => within(&a.path, "blame"),
        Cmd::Log { filter, .. } => {
            for p in &filter.paths {
                within(p, "log")?;
            }
            Ok(())
        }
        other => bail!("`vl {}` is not available inside a sandbox", command_name(other)),
    }
}

fn check_description(ctx: &Ctx, root: &Path, ws: &str, cli: &Cli) -> Result<()> {
    let (what, message) = match &cli.cmd {
        Cmd::Commit { message, .. } => ("commit", message.as_str()),
        Cmd::Describe { message, .. } => ("describe", message.as_str()),
        Cmd::New { message, .. } => ("new", message.as_str()),
        Cmd::Status { .. } | Cmd::Log { .. } | Cmd::Show { .. } | Cmd::Diff { .. } | Cmd::Blame(_) => return Ok(()),
        other => bail!("`vl {}` is not available inside a sandbox", command_name(other)),
    };
    if message.is_empty() {
        return Ok(());
    }
    let paths = veil_core::sandbox::SandboxPaths::new(root, ws);
    let mut guard = paths.load_guard(&ctx.repo)?.unwrap_or_default();
    if let Some(mg) = crate::mount::Paths::new(root, ws).load_guard(&ctx.repo)? {
        guard.try_merge(&mg)?;
    }
    let wc = ctx.wc()?;
    let store = ctx.repo.store().clone();
    store.without_fetching(|| -> Result<()> {
        if let Ok(snap) = ctx.repo.snapshot(&wc) {
            for id in std::iter::once(wc).chain(snap.parents.iter().copied()) {
                if let Ok(s) = ctx.repo.snapshot(&id) {
                    let slice = match &ctx.only {
                        Some(set) => veil_core::vfs::restrict(&store, &s.tree, set)?,
                        None => s.tree,
                    };
                    guard.absorb_tree(&store, &slice, None)?;
                }
            }
        }
        Ok(())
    })?;
    if !guard.files.is_empty() {
        if let Some(f) = guard.try_secrets()?.find(message.as_bytes()) {
            bail!(
                "`vl {what}` refused: the change description holds {} ({}); change descriptions are recorded in plain text",
                safe(&f.excerpt),
                f.rule,
            );
        }
    }
    Ok(())
}

/// The `vl` inside a sandbox: send the arguments to the socket and print what comes back.
pub fn client_main(socket: &std::ffi::OsStr, args: Vec<OsString>) -> ExitCode {
    let out = (|| -> Result<u8> {
        let argv = args
            .into_iter()
            .map(|a| a.into_string().map_err(|_| anyhow!("an argument is not valid UTF-8")))
            .collect::<Result<Vec<_>>>()?;
        let cwd = std::env::current_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
        let mut stream = UnixStream::connect(socket)
            .with_context(|| format!("the workspace socket {} does not answer (has the `vl ws exec` outside ended?)", Path::new(socket).display()))?;
        let mut line = serde_json::to_vec(&Request { argv, cwd })?;
        line.push(b'\n');
        stream.write_all(&line)?;
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr().lock();
        loop {
            let (tag, len) = read_head(&mut stream, u32::MAX as usize).context("the workspace socket closed the connection")?;
            let body = read_payload(&mut stream, len)?;
            match tag {
                b'o' => out.write_all(&body)?,
                b'e' => err.write_all(&body)?,
                b'x' if len == 4 => return Ok(i32::from_be_bytes([body[0], body[1], body[2], body[3]]).clamp(0, 255) as u8),
                _ => bail!("the workspace socket sent something unexpected"),
            }
        }
    })();
    match out {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {}", safe(&format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

/// What the server does around each command: record what the sandbox holds first, and keep the sandbox's record in step after.
pub trait Around: Send + Sync {
    fn before(&self) -> Result<()>;
    fn after(&self);
}

/// Records a mounted workspace with this `vl ws exec` process's agent attribution before a workspace-socket command runs.
pub struct Mounted {
    pub root: PathBuf,
    pub ws: String,
}

impl Around for Mounted {
    fn before(&self) -> Result<()> {
        crate::mount::record_with_current_attr(&self.root, &self.ws)
    }
    fn after(&self) {}
}

const PREFIX: &str = "veil-ws-";

// A shared runtime directory may contain unrelated lookalikes. Never follow
// directory links or recursively delete anything, even on normal shutdown.
fn cleanup(dir: &Path) -> std::io::Result<()> {
    use std::fs;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let private = |m: &fs::Metadata| m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700;
    let bin = dir.join("bin");
    if !private(&fs::symlink_metadata(dir)?) || !private(&fs::symlink_metadata(&bin)?) {
        return Ok(());
    }
    let sock = dir.join("sock");
    let m = fs::symlink_metadata(&sock)?;
    if !m.file_type().is_socket() || m.uid() != uid || m.mode() & 0o777 != 0o600 {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if name != "bin" && name != "sock" {
            return Ok(());
        }
    }
    let mut linked = false;
    for entry in fs::read_dir(&bin)? {
        let entry = entry?;
        let m = entry.metadata()?;
        if entry.file_name() != "vl" || !m.is_symlink() || m.uid() != uid {
            return Ok(());
        }
        linked = true;
    }
    fs::remove_file(sock)?;
    if linked {
        fs::remove_file(bin.join("vl"))?;
    }
    fs::remove_dir(bin)?;
    fs::remove_dir(dir)
}

fn sweep(base: &Path) {
    let Ok(rd) = std::fs::read_dir(base) else { return };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some((pid, nonce)) = name.to_str().and_then(|n| n.strip_prefix(PREFIX)).and_then(|n| n.split_once('-')) else {
            continue;
        };
        if pid.starts_with('0') || !pid.bytes().all(|c| c.is_ascii_digit())
            || nonce.len() != 12 || !nonce.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            continue;
        }
        let Ok(pid) = pid.parse::<i32>() else { continue };
        if veil_core::lock::process_alive(pid as u32) == Some(false) {
            let _ = cleanup(&e.path());
        }
    }
}

#[derive(Default)]
struct Service {
    stopping: bool,
    active: Option<UnixStream>,
}

/// A running socket server; stopped when dropped.
pub struct Server {
    path: PathBuf,
    dir: PathBuf,
    service: Arc<Mutex<Service>>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Serve workspace `ws` of the project at `root`, whose sandbox is the directory `sandbox` (where an unconfined command runs), restricted to `only` when sparse.
    pub fn start(
        root: &Path,
        ws: &str,
        sandbox: &Path,
        only: Option<veil_core::vfs::SparseSet>,
        around: Box<dyn Around>,
    ) -> Result<Server> {
        let name_len = PREFIX.len() + 10 + 1 + 12 + "/sock".len();
        let base = [std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from), Some(std::env::temp_dir()), Some(PathBuf::from("/tmp"))]
            .into_iter()
            .flatten()
            .find(|d| d.is_absolute() && d.is_dir() && d.as_os_str().len() + 1 + name_len < 100)
            .ok_or_else(|| anyhow!("no directory for the workspace socket: $XDG_RUNTIME_DIR, $TMPDIR and /tmp are too long or missing"))?;
        sweep(&base);
        let dir = base.join(format!(
            "{PREFIX}{}-{}",
            std::process::id(),
            hex::encode(veil_core::crypto::random_bytes::<6>())
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let bin = dir.join("bin");
        veil_core::vfs::private_dir(&bin)?;
        if let Ok(exe) = std::env::current_exe() {
            std::os::unix::fs::symlink(exe, bin.join("vl")).with_context(|| format!("linking vl into {}", bin.display()))?;
        }
        let path = dir.join("sock");
        let listener = UnixListener::bind(&path).with_context(|| format!("creating the workspace socket {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let service = Arc::new(Mutex::new(Service::default()));
        let ctx = Served {
            root: root.to_path_buf(),
            ws: ws.to_string(),
            sandbox: sandbox.to_path_buf(),
            only,
            around,
        };
        let s = service.clone();
        let thread = std::thread::Builder::new()
            .name("veil-ws-socket".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    {
                        let mut state = s.lock().unwrap_or_else(|e| e.into_inner());
                        if state.stopping {
                            break;
                        }
                        let Ok(conn) = &conn else { continue };
                        if !same_user(conn) {
                            continue;
                        }
                        let Ok(handle) = conn.try_clone() else { continue };
                        state.active = Some(handle);
                    }
                    if let Ok(conn) = conn {
                        let _ = ctx.serve(conn);
                    }
                    let mut state = s.lock().unwrap_or_else(|e| e.into_inner());
                    state.active = None;
                    if state.stopping {
                        break;
                    }
                }
            })?;
        Ok(Server { path, dir, service, thread: Some(thread) })
    }

    /// The socket, outside the sandbox.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `PATH` for an unconfined command: this `vl` first.
    pub fn path_env(&self) -> OsString {
        let mut p = self.dir.join("bin").into_os_string();
        if let Some(old) = std::env::var_os("PATH").filter(|o| !o.is_empty()) {
            p.push(":");
            p.push(old);
        }
        p
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let mut state = self.service.lock().unwrap_or_else(|e| e.into_inner());
        state.stopping = true;
        let active = state.active.take();
        drop(state);
        if let Some(conn) = active {
            // Interrupt a blocked request read or response write before joining.
            let _ = conn.shutdown(std::net::Shutdown::Both);
        } else {
            let _ = UnixStream::connect(&self.path);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = cleanup(&self.dir);
    }
}

fn same_user(conn: &UnixStream) -> bool {
    // SAFETY: getuid has no preconditions.
    crate::serve::peer_uid(conn).ok() == Some(unsafe { libc::getuid() })
}

struct Served {
    root: PathBuf,
    ws: String,
    sandbox: PathBuf,
    only: Option<veil_core::vfs::SparseSet>,
    around: Box<dyn Around>,
}

impl Served {
    fn serve(&self, mut conn: UnixStream) -> Result<()> {
        conn.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut line = Vec::new();
        BufReader::new(&conn).take(MAX_REQUEST as u64 + 1).read_until(b'\n', &mut line)?;
        conn.set_write_timeout(Some(Duration::from_secs(60)))?;
        let refuse = |conn: &mut UnixStream, msg: String, code: i32| -> Result<()> {
            frame(conn, b'e', format!("error: {}\n", safe(&msg)).as_bytes())?;
            frame(conn, b'x', &code.to_be_bytes())?;
            Ok(())
        };
        if line.len() > MAX_REQUEST || line.last() != Some(&b'\n') {
            return refuse(&mut conn, "the request is too large or incomplete".into(), 2);
        }
        let req: Request = match serde_json::from_slice(&line) {
            Ok(r) => r,
            Err(e) => return refuse(&mut conn, format!("a malformed request: {e}"), 2),
        };
        if req.argv.iter().any(|a| a.contains('\0')) {
            return refuse(&mut conn, "an argument holds a NUL".into(), 2);
        }
        let cli = match Cli::try_parse_from(std::iter::once("vl".to_string()).chain(req.argv.iter().cloned())) {
            Ok(c) => c,
            Err(e) => {
                let code = e.exit_code();
                let text = e.render().to_string();
                let tag = if code == 0 { b'o' } else { b'e' };
                frame(&mut conn, tag, text.as_bytes())?;
                return Ok(frame(&mut conn, b'x', &code.to_be_bytes())?);
            }
        };
        if let Err(e) = allowed(&cli) {
            return refuse(&mut conn, format!("{e:#}"), 2);
        }
        if let Err(e) = self.around.before() {
            return refuse(&mut conn, format!("could not record the sandbox first: {e:#}"), 1);
        }
        let cwd = Path::new(&req.cwd);
        let rel = [&self.sandbox, &self.root]
            .iter()
            .find_map(|base| cwd.strip_prefix(base).ok())
            .filter(|r| r.components().all(|c| matches!(c, Component::Normal(_))))
            .filter(|r| !r.components().next().is_some_and(|c| c.as_os_str().to_str().is_some_and(veil_core::object::is_reserved_name)))
            .filter(|r| match &self.only {
                None => true,
                Some(set) => r
                    .to_str()
                    .and_then(|s| veil_core::VPath::new(s).ok())
                    .is_some_and(|p| !set.is_outside(&p)),
            })
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let dir = Some(self.root.join(&rel)).filter(|d| d.is_dir()).unwrap_or_else(|| self.root.clone());
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg(COMMAND_ARG)
            .arg(&self.root)
            .arg(&self.ws)
            .arg("--")
            .args(&req.argv)
            .current_dir(&dir)
            .env_remove(ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::agent::apply_to_command(&mut cmd)?;
        let mut child = cmd.spawn().context("running the command")?;
        let (tx, rx) = mpsc::sync_channel::<(u8, Vec<u8>)>(8);
        let mut readers = Vec::new();
        for (tag, pipe) in [(b'o', child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>)), (b'e', child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>))] {
            let Some(mut pipe) = pipe else { continue };
            let tx = tx.clone();
            readers.push(std::thread::spawn(move || {
                let mut buf = vec![0; 64 << 10];
                while let Ok(n) = pipe.read(&mut buf) {
                    if n == 0 || tx.send((tag, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(tx);
        let mut gone = false;
        for (tag, chunk) in rx {
            if !gone && frame(&mut conn, tag, &chunk).is_err() {
                gone = true;
                let _ = child.kill();
            }
        }
        for r in readers {
            let _ = r.join();
        }
        let status = child.wait()?;
        self.around.after();
        let code = {
            use std::os::unix::process::ExitStatusExt;
            status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
        };
        if !gone {
            frame(&mut conn, b'x', &code.to_be_bytes())?;
        }
        Ok(())
    }
}

/// The `vl` a request runs (`COMMAND_ARG ROOT WS -- ARGS…`): the command, checked again, on workspace `WS` only, with hooks off.
pub fn parse_command(args: Vec<OsString>) -> Result<(PathBuf, String, Cli)> {
    let mut it = args.into_iter();
    let (Some(root), Some(ws), Some(sep)) = (it.next(), it.next(), it.next()) else {
        bail!("usage: {COMMAND_ARG} ROOT WS -- ARGS");
    };
    if sep != "--" {
        bail!("usage: {COMMAND_ARG} ROOT WS -- ARGS");
    }
    let ws = ws.into_string().map_err(|_| anyhow!("the workspace name is not valid UTF-8"))?;
    let mut cli = Cli::try_parse_from(std::iter::once(OsString::from("vl")).chain(it))?;
    allowed(&cli)?;
    match &mut cli.cmd {
        Cmd::Commit { hooks, no_advance, .. } => {
            hooks.no_verify = true;
            *no_advance = true;
        }
        Cmd::Describe { hooks, .. } => hooks.no_verify = true,
        Cmd::Log { filter, .. } if filter.revset.is_none() => filter.revset = Some("::@".into()),
        _ => {}
    }
    Ok((PathBuf::from(root), ws, cli))
}

/// Open the repository for `cli` through the socket: workspace `ws` only (and its `--only` paths, when sparse).
pub fn open(root: &Path, ws: &str, cli: &Cli) -> Result<Ctx> {
    let mut ctx = Ctx::open_for_workspace(root, ws)?;
    ctx.only = active_only(root, ws)?;
    check_revisions(&ctx, ws, cli)?;
    check_paths(&ctx, cli)?;
    check_description(&ctx, root, ws, cli)?;
    Ok(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn stopping_interrupts_output_to_a_stalled_reader() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut writer, _reader) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        let chunk = [0; 8192];
        loop {
            match writer.write(&chunk) {
                Ok(n) => assert_ne!(n, 0),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        writer.set_nonblocking(false).unwrap();
        writer.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let active = Some(writer.try_clone().unwrap());
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            tx.send(writer.write_all(&chunk).unwrap_err().kind()).unwrap();
        });
        drop(Server {
            path: tmp.path().join("sock"),
            dir: tmp.path().into(),
            service: Arc::new(Mutex::new(Service { stopping: false, active })),
            thread: Some(thread),
        });
        use std::io::ErrorKind;
        assert!(matches!(rx.recv().unwrap(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::NotConnected));
    }

    #[test]
    fn revision_boundaries_are_utf8_safe() {
        assert!(!names_other_workspace("—@", "ws"));
        assert!(!names_other_workspace("—ws@", "ws"));
        assert!(names_other_workspace("—other@", "ws"));
    }

    fn socket_dir(base: &Path, pid: u32, suffix: &str) -> PathBuf {
        let dir = base.join(format!("{PREFIX}{pid}-{suffix}"));
        veil_core::vfs::private_dir(&dir.join("bin")).unwrap();
        std::os::unix::fs::symlink("/no/such/vl", dir.join("bin/vl")).unwrap();
        let sock = dir.join("sock");
        UnixListener::bind(&sock).unwrap();
        fs::set_permissions(sock, fs::Permissions::from_mode(0o600)).unwrap();
        dir
    }

    fn reaped_pid() -> u32 {
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    #[test]
    fn sweep_only_removes_stale_workspace_sockets() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let pid = reaped_pid();
        let backup = tmp.path().join(format!("{PREFIX}{pid}-backup"));
        fs::create_dir_all(backup.join("bin")).unwrap();
        fs::write(backup.join("data"), b"keep").unwrap();
        let wrong_name = socket_dir(tmp.path(), pid, "0123456789ag");
        let running = socket_dir(tmp.path(), std::process::id(), "0123456789ab");
        let stale = socket_dir(tmp.path(), pid, "0123456789ab");
        sweep(tmp.path());
        assert!(!stale.exists());
        assert!(running.join("sock").exists());
        assert!(wrong_name.join("sock").exists());
        assert_eq!(fs::read(backup.join("data")).unwrap(), b"keep");
    }

    #[test]
    fn sweep_preserves_unexpected_entries_and_never_follows_links() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let pid = reaped_pid();
        let extra = socket_dir(tmp.path(), pid, "123456789abc");
        fs::write(extra.join("bin/data"), b"keep").unwrap();
        let public = socket_dir(tmp.path(), pid, "123456789aba");
        fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
        let regular = socket_dir(tmp.path(), pid, "123456789abd");
        fs::remove_file(regular.join("sock")).unwrap();
        fs::write(regular.join("sock"), b"keep").unwrap();
        let other = socket_dir(tmp.path(), pid, "outside");
        std::os::unix::fs::symlink(&other, tmp.path().join(format!("{PREFIX}{pid}-123456789abe"))).unwrap();
        let indirect = socket_dir(tmp.path(), pid, "123456789abf");
        fs::remove_file(indirect.join("bin/vl")).unwrap();
        fs::remove_dir(indirect.join("bin")).unwrap();
        std::os::unix::fs::symlink(other.join("bin"), indirect.join("bin")).unwrap();
        sweep(tmp.path());
        assert_eq!(fs::read(extra.join("bin/data")).unwrap(), b"keep");
        assert!(public.join("sock").exists());
        assert_eq!(fs::read(regular.join("sock")).unwrap(), b"keep");
        assert!(other.join("sock").exists());
        assert!(other.join("bin/vl").is_symlink());
        assert!(indirect.join("sock").exists());
    }
}
