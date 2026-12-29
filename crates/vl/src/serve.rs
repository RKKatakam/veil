//! `vl serve --local`: the repository over a Unix socket, for editors and agents that would otherwise spawn one `vl` per question.

use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::{AsRawFd, FromRawFd, IntoRawFd},
        net::{UnixListener, UnixStream},
    },
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use veil_core::{oplog::OpStore, repo::VEIL_DIR, DiskBackend};

use crate::{
    api,
    cli::{Cmd, JsonOut, OpCmd, SecretCmd, TagCmd, WsCmd},
    ctx::{find_root, Ctx},
    render::{dim, green, safe, warn},
};

/// The socket's name in `.veil/local`.
pub const SOCKET: &str = "sock";
const LOCK_FILE: &str = "serve.lock";
/// The largest request line, in bytes (without its newline).
pub const MAX_REQUEST: usize = 1 << 20;
/// Clients served at once; more are told so and disconnected.
pub const MAX_CONNECTIONS: usize = 32;
/// Requests in one batch.
pub const MAX_BATCH: usize = 64;
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const DRAIN: Duration = Duration::from_secs(30);
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const EVICT_AFTER: Duration = Duration::from_secs(10);

pub const SERVER_INFO_SCHEMA: &str = "veil.server.info/1";
pub const WATCH_SCHEMA: &str = "veil.watch/1";
pub const CHANGED_SCHEMA: &str = "veil.changed/1";

/// Every method, in the order `server.info` lists them.
pub const METHODS: &[&str] = &[
    "status",
    "log",
    "diff",
    "show",
    "ws.list",
    "tag.list",
    "op.log",
    "scan",
    "secret.list",
    "blame",
    "grep",
    "snapshot",
    "describe",
    "new",
    "commit",
    "split",
    "squash",
    "watch",
    "unwatch",
    "server.info",
];

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
/// The command failed; `data` is its `veil.error/1` document.
pub const COMMAND_FAILED: i64 = -32000;
/// [`MAX_CONNECTIONS`] clients are connected already.
pub const SERVER_BUSY: i64 = -32001;

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no NUL")
}

fn last_os_error<T>(what: &str) -> Result<T> {
    Err(io::Error::last_os_error()).with_context(|| what.to_string())
}

fn local_dir(root: &Path, server: bool) -> Result<File> {
    let veil = veil_core::repo::state_dir(root);
    let m = std::fs::symlink_metadata(&veil).with_context(|| format!("reading {}", veil.display()))?;
    if !m.is_dir() {
        bail!("{} is not a directory", veil.display());
    }
    if m.uid() != euid() {
        bail!("{} belongs to uid {}, not to you (uid {}): serve only your own repositories", veil.display(), m.uid(), euid());
    }
    let local = veil.join("local");
    if server {
        match std::fs::DirBuilder::new().mode(0o700).create(&local) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {}", local.display())),
        }
    }
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&local)
        .with_context(|| format!("opening {} (it must be a directory, not a symlink)", local.display()))?;
    let m = dir.metadata()?;
    if m.uid() != euid() {
        bail!("{} belongs to uid {}, not to you (uid {})", local.display(), m.uid(), euid());
    }
    if server && m.mode() & 0o077 != 0 {
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("making {} private (0700)", local.display()))?;
        eprintln!("{} {} is now private (mode 0700)", dim("note:"), local.display());
    }
    Ok(dir)
}

fn in_dir<T>(dir: &File, f: impl FnOnce() -> io::Result<T>) -> Result<T> {
    let back = std::env::current_dir().ok();
    if unsafe { libc::fchdir(dir.as_raw_fd()) } != 0 {
        return last_os_error("entering .veil/local");
    }
    let r = f();
    match back {
        Some(b) => {
            let _ = std::env::set_current_dir(b);
        }
        None => {
            let _ = std::env::set_current_dir("/");
        }
    }
    Ok(r?)
}

fn stat_at(dir: &File, name: &str) -> Result<Option<(u64, u64, bool)>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let c = cstr(name);
    if unsafe { libc::fstatat(dir.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(e).with_context(|| format!("reading .veil/local/{name}"));
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(Some((st.st_dev as u64, st.st_ino as u64, (st.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFSOCK as u32)))
}

fn unlink_at(dir: &File, name: &str) -> io::Result<()> {
    let c = cstr(name);
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The user id of the process at the other end of `s`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn peer_uid(s: &UnixStream) -> io::Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("short SO_PEERCRED answer"));
    }
    Ok(cred.uid)
}

/// The user id of the process at the other end of `s`.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn peer_uid(s: &UnixStream) -> io::Result<u32> {
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    if unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

fn peer_is(s: &UnixStream, owner: u32) -> bool {
    matches!(peer_uid(s), Ok(uid) if uid == owner)
}

static SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(_: libc::c_int) {
    let fd = SIGNAL_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) };
    }
}

fn install_signals() -> Result<UnixStream> {
    let (r, w) = UnixStream::pair()?;
    r.set_nonblocking(true)?;
    w.set_nonblocking(true)?;
    SIGNAL_FD.store(w.into_raw_fd(), Ordering::Relaxed);
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        sa.sa_flags = libc::SA_RESTART;
        unsafe { libc::sigemptyset(&mut sa.sa_mask) };
        if unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } != 0 {
            return last_os_error("installing a signal handler");
        }
    }
    Ok(r)
}

fn repo_root(repo_arg: Option<&Path>) -> Result<PathBuf> {
    let start = match repo_arg {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let root = find_root(&start)
        .ok_or_else(|| anyhow!("no Veil repository found in {} or its parents (run `vl init`)", start.display()))?;
    Ok(root.canonicalize().unwrap_or(root))
}

pub fn socket_path(root: &Path) -> PathBuf {
    veil_core::repo::state_dir(root).join("local").join(SOCKET)
}

fn dev_ino(p: &Path) -> io::Result<(u64, u64)> {
    let m = std::fs::symlink_metadata(p)?;
    Ok((m.dev(), m.ino()))
}

struct Identity {
    /// `(dev, ino)` of the root directory.
    root: (u64, u64),
    /// `(dev, ino)` of `.veil`.
    veil: (u64, u64),
    /// `repo_id` of `.veil/repo.json`.
    repo_id: String,
}

impl Identity {
    fn of(root: &Path) -> Result<Identity> {
        let config = veil_core::repo::read_config(&DiskBackend::new(root))?;
        Ok(Identity {
            root: dev_ino(root).with_context(|| format!("reading {}", root.display()))?,
            veil: dev_ino(&veil_core::repo::state_dir(root)).with_context(|| format!("reading {}", veil_core::repo::state_dir(root).display()))?,
            repo_id: config.repo_id,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Limits {
    first_request: Duration,
    request: Duration,
    evict_after: Duration,
}

impl Limits {
    fn from_env() -> Limits {
        let ms = |name: &str, default: Duration| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&ms| ms > 0)
                .map_or(default, Duration::from_millis)
        };
        Limits {
            first_request: ms("VEIL_SERVE_IDLE_MS", FIRST_REQUEST_TIMEOUT),
            request: ms("VEIL_SERVE_REQUEST_MS", REQUEST_TIMEOUT),
            evict_after: ms("VEIL_SERVE_EVICT_MS", EVICT_AFTER),
        }
    }
}

const IDLE: u8 = 0;
const BUSY: u8 = 1;
const EVICTED: u8 = 2;

struct Slot {
    /// A handle on the connection, to close it when the slot is given away.
    stream: UnixStream,
    state: AtomicU8,
    /// Subscribed to `watch`: waiting for the server, never evicted.
    watching: AtomicBool,
    /// When it last sent something or was last answered.
    last: Mutex<Instant>,
}

impl Slot {
    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn silent_for(&self) -> Duration {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).elapsed()
    }
}

struct Server {
    root: PathBuf,
    /// What `root` must still name (BUG-485).
    identity: Identity,
    /// Requests snapshot the working copy first unless they say otherwise (`vl --no-snapshot serve --local` flips the default).
    snapshot_default: bool,
    /// Serialises the requests that touch the working copy.
    writes: Mutex<()>,
    /// The connected clients, by connection number.
    slots: Mutex<HashMap<u64, Arc<Slot>>>,
    /// Threads telling a client the server is full.
    hanging_up: AtomicUsize,
    limits: Limits,
    in_flight: AtomicUsize,
    stopping: AtomicBool,
    /// Why the server stopped itself (its repository moved).
    gone: Mutex<Option<String>>,
}

struct Count<'a>(&'a AtomicUsize);

impl<'a> Count<'a> {
    fn up(c: &'a AtomicUsize) -> Count<'a> {
        c.fetch_add(1, Ordering::SeqCst);
        Count(c)
    }
}

impl Drop for Count<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    fn new(root: PathBuf, identity: Identity, snapshot_default: bool) -> Self {
        Self {
            root,
            identity,
            snapshot_default,
            writes: Mutex::new(()),
            slots: Mutex::new(HashMap::new()),
            hanging_up: AtomicUsize::new(0),
            limits: Limits::from_env(),
            in_flight: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
            gone: Mutex::new(None),
        }
    }

    fn check_identity(&self) -> Result<()> {
        let here = dev_ino(&self.root).ok() == Some(self.identity.root)
            && dev_ino(&veil_core::repo::state_dir(&self.root)).ok() == Some(self.identity.veil);
        if here {
            return Ok(());
        }
        Err(self.moved(format!("{} is no longer the repository this server started in (it was moved or replaced)", self.root.display())))
    }

    fn moved(&self, why: String) -> anyhow::Error {
        let mut gone = self.gone.lock().unwrap_or_else(|e| e.into_inner());
        if gone.is_none() {
            *gone = Some(why.clone());
        }
        self.stopping.store(true, Ordering::SeqCst);
        anyhow!("{why}: the server has stopped; start `vl serve --local` again in the repository")
    }

    fn still_reachable(&self, ours: Option<(u64, u64)>) -> Option<String> {
        if let Err(e) = self.check_identity() {
            return Some(format!("{e:#}"));
        }
        if dev_ino(&socket_path(&self.root)).ok() != ours {
            return Some("the socket was moved, removed or replaced".into());
        }
        None
    }

    fn admit(&self, id: u64, slot: Arc<Slot>) -> bool {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if slots.len() >= MAX_CONNECTIONS {
            let victim = slots
                .iter()
                .filter(|(_, s)| s.state.load(Ordering::SeqCst) == IDLE && !s.watching.load(Ordering::SeqCst))
                .map(|(k, s)| (*k, s.silent_for()))
                .filter(|(_, d)| *d >= self.limits.evict_after)
                .max_by_key(|(_, d)| *d)
                .map(|(k, _)| k);
            let Some(k) = victim else { return false };
            let s = &slots[&k];
            if s.state.compare_exchange(IDLE, EVICTED, Ordering::SeqCst, Ordering::SeqCst).is_err() {
                return false;
            }
            let _ = s.stream.shutdown(std::net::Shutdown::Both);
            slots.remove(&k);
        }
        slots.insert(id, slot);
        true
    }

    fn release(&self, id: u64) {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }
}

/// `vl serve --local`.
pub fn run(repo_arg: Option<&Path>, snapshot_default: bool) -> Result<ExitCode> {
    let root = repo_root(repo_arg)?;
    let sock = socket_path(&root);
    let identity = Identity::of(&root)?;
    let dir = local_dir(&root, true)?;
    crate::ctx::load_identity()?;

    let c = cstr(LOCK_FILE);
    let fd = unsafe {
        libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600)
    };
    if fd < 0 {
        return last_os_error("opening .veil/local/serve.lock");
    }
    let mut lock = unsafe { File::from_raw_fd(fd) };
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let pid = std::fs::read_to_string(sock.with_file_name(LOCK_FILE)).unwrap_or_default();
            let pid = pid.trim();
            bail!(
                "another `vl serve --local`{} is already serving {} on {}",
                if pid.is_empty() { String::new() } else { format!(" (pid {})", safe(pid)) },
                root.display(),
                sock.display()
            );
        }
        return Err(e).context("locking .veil/local/serve.lock");
    }
    lock.set_len(0)?;
    writeln!(lock, "{}", std::process::id())?;

    let signals = install_signals()?;
    if let Some((_, _, is_socket)) = stat_at(&dir, SOCKET)? {
        if !is_socket {
            bail!("{} exists and is not a socket; move it away", sock.display());
        }
        if in_dir(&dir, || Ok(UnixStream::connect(SOCKET).is_ok()))? {
            bail!("a server is already listening on {}", sock.display());
        }
        unlink_at(&dir, SOCKET).with_context(|| format!("removing the stale socket {}", sock.display()))?;
        eprintln!("{} the stale socket {}", green("Replaced"), sock.display());
    }
    let listener = in_dir(&dir, || {
        let old = unsafe { libc::umask(0o177) };
        let l = UnixListener::bind(SOCKET);
        unsafe { libc::umask(old) };
        let l = l?;
        std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))?;
        Ok(l)
    })
    .with_context(|| format!("listening on {}", sock.display()))?;
    let ours = match stat_at(&dir, SOCKET) {
        Ok(Some((d, i, true))) => Some((d, i)),
        _ => bail!("{} vanished right after it was created", sock.display()),
    };
    if let Err(e) = listener.set_nonblocking(true) {
        let _ = unlink_at(&dir, SOCKET);
        return Err(e.into());
    }

    let server = Arc::new(Server::new(root.clone(), identity, snapshot_default));
    eprintln!(
        "{} {} on {} (JSON-RPC 2.0, one request per line; Ctrl-C to stop)",
        green("Serving"),
        root.display(),
        sock.display()
    );

    let why = accept_loop(&server, &listener, &signals, &dir, ours);
    server.stopping.store(true, Ordering::SeqCst);
    drop(listener);
    let still_ours = stat_at(&dir, SOCKET).ok().flatten().map(|(d, i, _)| (d, i)) == ours;
    if still_ours {
        let _ = unlink_at(&dir, SOCKET);
    }
    let start = Instant::now();
    while server.in_flight.load(Ordering::SeqCst) > 0 && start.elapsed() < DRAIN {
        std::thread::sleep(Duration::from_millis(20));
    }
    eprintln!("{} ({why})", green("Stopped"));
    drop(lock);
    Ok(ExitCode::SUCCESS)
}

fn accept_loop(server: &Arc<Server>, listener: &UnixListener, signals: &UnixStream, dir: &File, ours: Option<(u64, u64)>) -> String {
    let owner = euid();
    let mut last_check = Instant::now();
    let mut next_id = 0u64;
    loop {
        let mut fds = [
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: signals.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return format!("poll failed: {}", io::Error::last_os_error());
        }
        if fds[1].revents != 0 {
            return "signal".into();
        }
        if let Some(why) = server.gone.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return why;
        }
        if last_check.elapsed() >= Duration::from_secs(1) {
            last_check = Instant::now();
            if stat_at(dir, SOCKET).ok().flatten().map(|(d, i, _)| (d, i)) != ours {
                return "the socket was removed or replaced".into();
            }
            if let Some(why) = server.still_reachable(ours) {
                return why;
            }
        }
        loop {
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    warn(&format!("accepting a client: {e}"));
                    break;
                }
            };
            if stream.set_nonblocking(false).is_err() {
                continue;
            }
            let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
            if !peer_is(&stream, owner) {
                continue;
            }
            let Ok(handle) = stream.try_clone() else { continue };
            next_id += 1;
            let id = next_id;
            let slot = Arc::new(Slot {
                stream: handle,
                state: AtomicU8::new(IDLE),
                watching: AtomicBool::new(false),
                last: Mutex::new(Instant::now()),
            });
            if !server.admit(id, slot.clone()) {
                refuse_busy(server, stream);
                continue;
            }
            let spawned = std::thread::Builder::new().name("vl-serve-client".into()).spawn({
                let server = server.clone();
                move || {
                    serve_client(&server, stream, &slot);
                    server.release(id);
                }
            });
            if spawned.is_err() {
                server.release(id);
            }
        }
    }
}

fn refuse_busy(server: &Arc<Server>, stream: UnixStream) {
    if server.hanging_up.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
        return;
    }
    server.hanging_up.fetch_add(1, Ordering::SeqCst);
    let spawned = std::thread::Builder::new().spawn({
        let server = server.clone();
        move || {
            let _count = Count(&server.hanging_up);
            let mut s = stream;
            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
            let line = error_line("null", SERVER_BUSY, &format!("too many clients (at most {MAX_CONNECTIONS})"), None);
            if s.write_all(format!("{line}\n").as_bytes()).is_ok() {
                hang_up(s);
            }
        }
    });
    if spawned.is_err() {
        server.hanging_up.fetch_sub(1, Ordering::SeqCst);
    }
}

enum Line {
    Request(Vec<u8>),
    TooLong,
    Closed,
    /// Nothing more arrived in time; `partial`: in the middle of a line.
    TimedOut { partial: bool },
}

fn read_line<R: BufRead>(r: &mut R, max: usize, mut wait: impl FnMut(&mut R, bool) -> io::Result<()>) -> io::Result<Line> {
    let mut line = Vec::new();
    loop {
        if wait(r, !line.is_empty()).is_err() {
            return Ok(Line::TimedOut { partial: !line.is_empty() });
        }
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Ok(Line::TimedOut { partial: !line.is_empty() })
            }
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(if line.is_empty() { Line::Closed } else { Line::Request(line) });
        }
        let (chunk, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], Some(i + 1)),
            None => (buf, None),
        };
        if line.len() + chunk.len() > max {
            return Ok(Line::TooLong);
        }
        line.extend_from_slice(chunk);
        let used = done.unwrap_or(buf.len());
        r.consume(used);
        if done.is_some() {
            return Ok(Line::Request(line));
        }
    }
}

type Writer = Arc<Mutex<UnixStream>>;

fn send(w: &Writer, line: &str) -> io::Result<()> {
    let mut s = w.lock().unwrap_or_else(|e| e.into_inner());
    s.write_all(line.as_bytes())?;
    s.write_all(b"\n")
}

struct Watch {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Watch {
    fn end(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.join();
    }
}

struct Client {
    server: Arc<Server>,
    writer: Writer,
    watch: Option<Watch>,
}

fn read_deadline(limits: &Limits, connected: Instant, served_one: bool, line_started: Option<Instant>) -> Option<Instant> {
    let first = (!served_one).then(|| connected + limits.first_request);
    let partial = line_started.map(|t| t + limits.request);
    match (first, partial) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn serve_client(server: &Arc<Server>, stream: UnixStream, slot: &Slot) {
    let Ok(w) = stream.try_clone() else { return };
    let mut client = Client { server: server.clone(), writer: Arc::new(Mutex::new(w)), watch: None };
    let mut reader = BufReader::new(stream);
    let connected = Instant::now();
    let mut served_one = false;
    loop {
        let mut line_started: Option<Instant> = None;
        let read = read_line(&mut reader, MAX_REQUEST, |r: &mut BufReader<UnixStream>, partial| {
            slot.touch();
            if partial && line_started.is_none() {
                line_started = Some(Instant::now());
            }
            let timeout = match read_deadline(&server.limits, connected, served_one, line_started) {
                None => None,
                Some(d) => match d.checked_duration_since(Instant::now()) {
                    Some(left) if !left.is_zero() => Some(left),
                    _ => return Err(io::ErrorKind::TimedOut.into()),
                },
            };
            r.get_ref().set_read_timeout(timeout)
        });
        let line = match read {
            Ok(Line::Request(l)) => l,
            Ok(Line::TooLong) => {
                let msg = format!("request too large (more than {MAX_REQUEST} bytes)");
                let _ = send(&client.writer, &error_line("null", INVALID_REQUEST, &msg, None));
                hang_up(reader.into_inner());
                return end(client);
            }
            Ok(Line::TimedOut { partial: true }) => {
                let msg = format!("request incomplete after {} ms: closing the connection", server.limits.request.as_millis());
                let _ = send(&client.writer, &error_line("null", INVALID_REQUEST, &msg, None));
                hang_up(reader.into_inner());
                return end(client);
            }
            Ok(Line::TimedOut { partial: false }) | Ok(Line::Closed) | Err(_) => break,
        };
        if server.stopping.load(Ordering::SeqCst) {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if slot.state.compare_exchange(IDLE, BUSY, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            break;
        }
        served_one = true;
        let response = {
            let _busy = Count::up(&server.in_flight);
            server.handle_line(&line, &mut client)
        };
        slot.watching.store(client.watch.is_some(), Ordering::SeqCst);
        let sent = response.is_none_or(|r| send(&client.writer, &r).is_ok());
        slot.touch();
        slot.state.store(IDLE, Ordering::SeqCst);
        if !sent {
            break;
        }
    }
    end(client);
}

fn end(mut client: Client) {
    if let Some(w) = client.watch.take() {
        w.end();
    }
}

fn hang_up(mut s: UnixStream) {
    let _ = s.shutdown(std::net::Shutdown::Write);
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    let start = Instant::now();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0usize;
    while start.elapsed() < Duration::from_secs(2) && total < 64 * MAX_REQUEST {
        match io::Read::read(&mut s, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

/// An error to answer with.
#[derive(Debug)]
pub struct RpcError {
    code: i64,
    message: String,
    /// Serialised JSON.
    data: Option<String>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError { code, message: message.into(), data: None }
    }

    fn failed(e: anyhow::Error) -> RpcError {
        let message = format!("{e:#}");
        let doc = api::ErrorDoc::new(message.clone(), crate::error_hint(&e).map(String::from));
        RpcError { code: COMMAND_FAILED, data: api::to_json(&doc).ok(), message }
    }
}

impl From<anyhow::Error> for RpcError {
    fn from(e: anyhow::Error) -> RpcError {
        RpcError::failed(e)
    }
}

fn json<T: Serialize>(v: &T) -> String {
    api::to_json(v).unwrap_or_else(|_| "null".into())
}

fn error_line(id: &str, code: i64, message: &str, data: Option<&str>) -> String {
    let data = data.map(|d| format!(",\"data\":{d}")).unwrap_or_default();
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}{data}}}}}", json(&message))
}

fn valid_id(id: &Value) -> bool {
    matches!(id, Value::String(_) | Value::Number(_) | Value::Null)
}

impl Server {
    fn handle_line(&self, line: &[u8], client: &mut Client) -> Option<String> {
        let v: Value = match std::str::from_utf8(line).ok().and_then(|s| serde_json::from_str(s).ok()) {
            Some(v) => v,
            None => return Some(error_line("null", PARSE_ERROR, "parse error: not one JSON value in UTF-8", None)),
        };
        match v {
            Value::Array(reqs) if reqs.is_empty() => Some(error_line("null", INVALID_REQUEST, "empty batch", None)),
            Value::Array(reqs) if reqs.len() > MAX_BATCH => {
                Some(error_line("null", INVALID_REQUEST, &format!("batch too large (at most {MAX_BATCH} requests)"), None))
            }
            Value::Array(reqs) => {
                let out: Vec<String> = reqs.into_iter().filter_map(|r| self.handle_request(r, client)).collect();
                (!out.is_empty()).then(|| format!("[{}]", out.join(",")))
            }
            v => self.handle_request(v, client),
        }
    }

    fn handle_request(&self, v: Value, client: &mut Client) -> Option<String> {
        let Value::Object(mut req) = v else {
            return Some(error_line("null", INVALID_REQUEST, "a request is a JSON object", None));
        };
        let id = req.remove("id");
        let notification = id.is_none();
        let id_text = match &id {
            Some(i) if valid_id(i) => json(i),
            Some(_) => return Some(error_line("null", INVALID_REQUEST, "id must be a string, a number or null", None)),
            None => "null".into(),
        };
        let reply = |r: Result<String, RpcError>| -> Option<String> {
            if notification {
                return None;
            }
            Some(match r {
                Ok(doc) => format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_text},\"result\":{doc}}}"),
                Err(e) => error_line(&id_text, e.code, &e.message, e.data.as_deref()),
            })
        };
        if req.get("jsonrpc") != Some(&Value::String("2.0".into())) {
            return reply(Err(RpcError::new(INVALID_REQUEST, "\"jsonrpc\" must be \"2.0\"")));
        }
        let method = match req.remove("method") {
            Some(Value::String(m)) => m,
            _ => return reply(Err(RpcError::new(INVALID_REQUEST, "\"method\" must be a string"))),
        };
        if let Some(k) = req.keys().find(|k| *k != "jsonrpc" && *k != "params") {
            return reply(Err(RpcError::new(INVALID_REQUEST, format!("unknown member {}", json(k)))));
        }
        let params = match req.remove("params") {
            None | Some(Value::Null) => Value::Object(Default::default()),
            Some(p @ Value::Object(_)) => p,
            Some(_) => return reply(Err(RpcError::new(INVALID_PARAMS, "params must be an object (named parameters)")))
        };
        if let Err(e) = check_strings(&params, "") {
            return reply(Err(e));
        }
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| self.call(&method, params, client)))
            .unwrap_or_else(|_| Err(RpcError::new(INTERNAL_ERROR, "internal error (see the server's standard error)")));
        reply(r)
    }
}

fn check_strings(v: &Value, at: &str) -> Result<(), RpcError> {
    let bad = |what: &str| {
        let what = if what.is_empty() { "params".to_string() } else { format!("`{what}`") };
        Err(RpcError::new(INVALID_PARAMS, format!("invalid params: {what} contains a NUL character, which no command-line argument can hold")))
    };
    match v {
        Value::String(s) if s.contains('\0') => bad(at),
        Value::Array(a) => a.iter().enumerate().try_for_each(|(i, v)| check_strings(v, &format!("{at}[{i}]"))),
        Value::Object(o) => o.iter().try_for_each(|(k, v)| {
            let at = if at.is_empty() { k.clone() } else { format!("{at}.{k}") };
            if k.contains('\0') {
                return bad(&at);
            }
            check_strings(v, &at)
        }),
        _ => Ok(()),
    }
}

fn params<T: DeserializeOwned>(p: Value) -> Result<T, RpcError> {
    serde_json::from_value(p).map_err(|e| RpcError::new(INVALID_PARAMS, format!("invalid params: {e}")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plain {
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretListParams {
    scope: Option<String>,
    exposed_to: Option<String>,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogParams {
    limit: Option<usize>,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlameParams {
    path: String,
    rev: Option<String>,
    /// `[START, END]`, 1-based and inclusive (`-L START,END`).
    lines: Option<[usize; 2]>,
    #[serde(default)]
    follow: bool,
    max_changes: Option<usize>,
    #[serde(default)]
    public: bool,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrepParams {
    pattern: String,
    rev: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    ignore_case: bool,
    #[serde(default)]
    fixed_strings: bool,
    #[serde(default)]
    word_regexp: bool,
    max_count: Option<usize>,
    #[serde(default)]
    text: bool,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffParams {
    rev: Option<String>,
    from: Option<String>,
    to: Option<String>,
    #[serde(default)]
    stat: bool,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShowParams {
    rev: Option<String>,
    #[serde(default)]
    stat: bool,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanParams {
    policy_from: Option<String>,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DescribeParams {
    rev: Option<String>,
    message: String,
    snapshot: Option<bool>,
    /// Skip the `pre-commit` and `commit-msg` hooks (a describe of `@`).
    #[serde(default)]
    no_verify: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewParams {
    #[serde(default)]
    revs: Vec<String>,
    #[serde(default)]
    message: String,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitParams {
    message: String,
    #[serde(default)]
    no_advance: bool,
    snapshot: Option<bool>,
    /// Skip the `pre-commit` and `commit-msg` hooks.
    #[serde(default)]
    no_verify: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SplitParams {
    rev: Option<String>,
    message: Option<String>,
    files: Vec<api::shape::PlanFile>,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SquashParams {
    rev: Option<String>,
    into: Option<String>,
    files: Option<Vec<api::shape::PlanFile>>,
    snapshot: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchParams {
    interval_ms: Option<u64>,
    #[serde(default)]
    working_copy: bool,
}

enum WriteOp {
    Snapshot,
    Describe { rev: String, message: String, no_verify: bool },
    New { revs: Vec<String>, message: String },
    Commit { message: String, advance: bool, no_verify: bool },
    Split { rev: String, message: Option<String>, files: Vec<api::shape::PlanFile> },
    Squash { rev: String, into: Option<String>, files: Option<Vec<api::shape::PlanFile>> },
}

const JSON: JsonOut = JsonOut { json: true };

#[derive(Serialize)]
struct ServerInfo {
    schema: &'static str,
    version: &'static str,
    root: String,
    socket: String,
    pid: u32,
    methods: &'static [&'static str],
    max_request_bytes: usize,
    max_connections: usize,
    max_batch: usize,
}

#[derive(Serialize)]
struct WatchDoc {
    schema: &'static str,
    watching: bool,
    /// The head of the operation log when the subscription started.
    operation: Option<api::OpRef>,
    interval_ms: Option<u64>,
    working_copy: bool,
}

#[derive(Serialize)]
struct Changed {
    schema: &'static str,
    /// The new head of the operation log, as `op.log` shows it.
    operation: api::OpEntry,
}

impl Server {
    fn call(&self, method: &str, p: Value, client: &mut Client) -> Result<String, RpcError> {
        match method {
            "status" => {
                let p: Plain = params(p)?;
                self.read(Cmd::Status { out: JSON }, p.snapshot)
            }
            "log" => {
                let p: LogParams = params(p)?;
                self.read(Cmd::Log { limit: p.limit, filter: Default::default(), out: JSON }, p.snapshot)
            }
            "diff" => {
                let p: DiffParams = params(p)?;
                if p.rev.is_some() && (p.from.is_some() || p.to.is_some()) {
                    return Err(RpcError::new(INVALID_PARAMS, "invalid params: `rev` cannot be used with `from` or `to`"));
                }
                self.read(Cmd::Diff { rev: p.rev, from: p.from, to: p.to, stat: p.stat, renames: Default::default(), out: JSON }, p.snapshot)
            }
            "show" => {
                let p: ShowParams = params(p)?;
                self.read(Cmd::Show { rev: p.rev.unwrap_or_else(|| "@".into()), stat: p.stat, renames: Default::default(), out: JSON }, p.snapshot)
            }
            "blame" => {
                let p: BlameParams = params(p)?;
                let args = crate::history::BlameArgs {
                    path: p.path,
                    rev: p.rev.unwrap_or_else(|| "@".into()),
                    lines: p.lines.map(|[a, b]| format!("{a},{b}")),
                    follow: p.follow,
                    max_changes: p.max_changes.unwrap_or(veil_core::blame::DEFAULT_MAX_CHANGES),
                    public: p.public,
                    out: JSON,
                };
                self.read(Cmd::Blame(args), p.snapshot)
            }
            "grep" => {
                let p: GrepParams = params(p)?;
                let args = crate::history::GrepArgs {
                    pattern: p.pattern,
                    paths: p.paths,
                    rev: p.rev.unwrap_or_else(|| "@".into()),
                    ignore_case: p.ignore_case,
                    fixed_strings: p.fixed_strings,
                    word_regexp: p.word_regexp,
                    line_number: false,
                    files_with_matches: false,
                    count: false,
                    max_count: p.max_count,
                    text: p.text,
                    out: JSON,
                };
                self.read(Cmd::Grep(args), p.snapshot)
            }
            "ws.list" | "workspace.list" => {
                let p: Plain = params(p)?;
                self.read(Cmd::Workspace(WsCmd::List { out: JSON }), p.snapshot)
            }
            "tag.list" => {
                let p: Plain = params(p)?;
                self.read(Cmd::Tag(TagCmd::List { out: JSON }), p.snapshot)
            }
            "op.log" => {
                let p: LogParams = params(p)?;
                self.read(Cmd::Op(OpCmd::Log { limit: p.limit.unwrap_or(20), out: JSON }), p.snapshot)
            }
            "scan" => {
                let p: ScanParams = params(p)?;
                match p.policy_from {
                    Some(f) => {
                        if p.snapshot.is_some() {
                            return Err(RpcError::new(INVALID_PARAMS, "invalid params: a `policy_from` scan never snapshots"));
                        }
                        self.scan_gate(&f)
                    }
                    None => self.read(Cmd::Scan { policy_from: None, out: JSON }, p.snapshot),
                }
            }
            "secret.list" => {
                let p: SecretListParams = params(p)?;
                if p.exposed_to.is_some() && p.scope.is_none() {
                    return Err(RpcError::new(INVALID_PARAMS, "invalid params: `exposed_to` needs `scope`"));
                }
                self.read(Cmd::Secret(SecretCmd::List { scope: p.scope, exposed_to: p.exposed_to, out: JSON }), p.snapshot)
            }
            "snapshot" => {
                let _: NoParams = params(p)?;
                self.write(WriteOp::Snapshot, true)
            }
            "describe" => {
                let p: DescribeParams = params(p)?;
                self.write(
                    WriteOp::Describe { rev: p.rev.unwrap_or_else(|| "@".into()), message: p.message, no_verify: p.no_verify },
                    self.snap(p.snapshot),
                )
            }
            "new" => {
                let p: NewParams = params(p)?;
                self.write(WriteOp::New { revs: p.revs, message: p.message }, self.snap(p.snapshot))
            }
            "commit" => {
                let p: CommitParams = params(p)?;
                self.write(WriteOp::Commit { message: p.message, advance: !p.no_advance, no_verify: p.no_verify }, self.snap(p.snapshot))
            }
            "split" => {
                let p: SplitParams = params(p)?;
                let rev = p.rev.unwrap_or_else(|| "@".into());
                self.write(WriteOp::Split { rev, message: p.message, files: p.files }, self.snap(p.snapshot))
            }
            "squash" => {
                let p: SquashParams = params(p)?;
                let rev = p.rev.unwrap_or_else(|| "@".into());
                self.write(WriteOp::Squash { rev, into: p.into, files: p.files }, self.snap(p.snapshot))
            }
            "watch" => {
                let p: WatchParams = params(p)?;
                self.watch(p, client)
            }
            "unwatch" => {
                let _: NoParams = params(p)?;
                if let Some(w) = client.watch.take() {
                    w.end();
                }
                Ok(json(&WatchDoc { schema: WATCH_SCHEMA, watching: false, operation: None, interval_ms: None, working_copy: false }))
            }
            "server.info" => {
                let _: NoParams = params(p)?;
                Ok(json(&ServerInfo {
                    schema: SERVER_INFO_SCHEMA,
                    version: crate::cli::VERSION,
                    root: self.root.display().to_string(),
                    socket: socket_path(&self.root).display().to_string(),
                    pid: std::process::id(),
                    methods: METHODS,
                    max_request_bytes: MAX_REQUEST,
                    max_connections: MAX_CONNECTIONS,
                    max_batch: MAX_BATCH,
                }))
            }
            _ => Err(RpcError::new(METHOD_NOT_FOUND, format!("no method {}", json(&method)))),
        }
    }

    fn snap(&self, asked: Option<bool>) -> bool {
        asked.unwrap_or(self.snapshot_default)
    }

    fn serialise(&self) -> MutexGuard<'_, ()> {
        self.writes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn open(&self, snapshot: bool, runs_bare: bool) -> Result<Ctx> {
        self.check_identity()?;
        let mut ctx = Ctx::open(Some(&self.root), false)?;
        if ctx.root != self.root || ctx.repo.repo_id() != self.identity.repo_id {
            return Err(self.moved(format!("{} now holds another repository than this server started in", self.root.display())));
        }
        self.check_identity()?;
        crate::refuse_bare(&ctx, runs_bare)?;
        if snapshot && !ctx.bare {
            ctx.snapshot()?;
        }
        Ok(ctx)
    }

    fn read(&self, cmd: Cmd, snapshot: Option<bool>) -> Result<String, RpcError> {
        let snapshot = self.snap(snapshot);
        let _serial = snapshot.then(|| self.serialise());
        let mut ctx = self.open(snapshot, crate::runs_in_a_bare_repository(&cmd))?;
        let doc = read_document(&ctx, &cmd)?;
        if snapshot {
            ctx.finish()?;
        }
        Ok(doc)
    }

    fn scan_gate(&self, file: &str) -> Result<String, RpcError> {
        self.check_identity()?;
        let given = Path::new(file);
        let full = if given.is_absolute() { given.to_path_buf() } else { self.root.join(given) };
        let real = full.canonicalize().with_context(|| format!("reading the trusted policy {}", safe(file)))?;
        let inside = real.strip_prefix(&self.root).ok().filter(|r| !r.starts_with(VEIL_DIR) && real.is_file());
        if inside.is_none() {
            return Err(RpcError::new(
                INVALID_PARAMS,
                format!("invalid params: `policy_from` must name a file inside the repository ({})", self.root.display()),
            ));
        }
        Ok(json(&crate::scan_gate(&self.root, &real, file)?))
    }

    fn write(&self, w: WriteOp, snapshot: bool) -> Result<String, RpcError> {
        let _serial = self.serialise();
        let mut ctx = self.open(snapshot && !matches!(w, WriteOp::Commit { .. }), false)?;
        let doc = match w {
            WriteOp::Snapshot => json(&api::recorded(&ctx)?),
            WriteOp::Describe { rev, message, no_verify } => {
                let verify = crate::hooks::NoVerifyArgs { no_verify };
                let message = match ctx.rev(&rev)? == ctx.wc()? {
                    true => crate::hooks::before_commit(&mut ctx, &verify, &message, snapshot, "describe")?,
                    false => message,
                };
                json(&api::describe(&mut ctx, &rev, &message)?)
            }
            WriteOp::New { revs, message } => json(&api::new_change(&mut ctx, &revs, &message)?),
            WriteOp::Commit { message, advance, no_verify } => {
                let verify = crate::hooks::NoVerifyArgs { no_verify };
                let message = crate::hooks::before_commit(&mut ctx, &verify, &message, snapshot, "commit")?;
                json(&api::commit(&mut ctx, &message, advance, snapshot)?)
            }
            WriteOp::Split { rev, message, files } => {
                let choice = plan_choice(files)?;
                json(&api::shape::split(&mut ctx, &rev, &choice, message.as_deref(), None)?)
            }
            WriteOp::Squash { rev, into, files } => {
                let choice = match files {
                    Some(f) if f.is_empty() => {
                        return Err(RpcError::new(INVALID_PARAMS, "invalid params: `files` is empty (leave it out to squash the whole change)"))
                    }
                    Some(f) => plan_choice(f)?,
                    None => api::shape::Choice::default(),
                };
                json(&api::shape::squash(&mut ctx, &rev, into.as_deref(), &choice, None)?)
            }
        };
        if snapshot {
            ctx.finish()?;
        }
        Ok(doc)
    }

    fn watch(&self, p: WatchParams, client: &mut Client) -> Result<String, RpcError> {
        let interval = p.interval_ms.unwrap_or(500);
        if !(50..=60_000).contains(&interval) {
            return Err(RpcError::new(INVALID_PARAMS, "invalid params: `interval_ms` must be between 50 and 60000"));
        }
        if let Some(w) = client.watch.take() {
            w.end();
        }
        if p.working_copy {
            drop(self.open(false, false)?);
        }
        self.check_identity()?;
        let backend: Arc<dyn veil_core::StorageBackend> = Arc::new(DiskBackend::new(&self.root));
        let ops = OpStore::new(backend.clone());
        ops.set_format(veil_core::repo::read_config(&*backend).map_err(|e| RpcError::failed(e.into()))?.format);
        let head = ops.head().map_err(|e| RpcError::failed(e.into()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::Builder::new()
            .name("vl-serve-watch".into())
            .spawn({
                let stop = stop.clone();
                let writer = client.writer.clone();
                let server = client.server.clone();
                move || watch_loop(&server, ops, head, interval, p.working_copy, &stop, &writer)
            })
            .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("starting the watch: {e}")))?;
        client.watch = Some(Watch { stop, thread });
        let op = api::OpRef { op_id: head.hex(), op_short: head.short() };
        Ok(json(&WatchDoc {
            schema: WATCH_SCHEMA,
            watching: true,
            operation: Some(op),
            interval_ms: Some(interval),
            working_copy: p.working_copy,
        }))
    }
}

fn plan_choice(files: Vec<api::shape::PlanFile>) -> Result<api::shape::Choice, RpcError> {
    let specs = api::shape::Plan { schema: None, files }.specs().map_err(|e| RpcError::new(INVALID_PARAMS, format!("invalid params: {e:#}")))?;
    Ok(api::shape::Choice { paths: vec![], specs })
}

fn watch_loop(
    server: &Server,
    ops: OpStore,
    mut head: veil_core::ObjectId,
    interval: u64,
    working_copy: bool,
    stop: &AtomicBool,
    writer: &Writer,
) {
    let mut ctx: Option<Ctx> = None;
    let mut behind_since = None;
    let mut last_error = String::new();
    let mut next = Instant::now() + Duration::from_millis(interval);
    while !stop.load(Ordering::SeqCst) && !server.stopping.load(Ordering::SeqCst) {
        if Instant::now() < next {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        next = Instant::now() + Duration::from_millis(interval);
        if working_copy {
            let _busy = Count::up(&server.in_flight);
            let _serial = server.serialise();
            if server.check_identity().is_err() {
                return;
            }
            let step = (|| -> Result<()> {
                let c = match ctx.as_mut() {
                    Some(c) => c,
                    None => ctx.insert(server.open(false, false)?),
                };
                crate::watch_step(c, &mut behind_since, interval)?;
                Ok(())
            })();
            match step {
                Err(e) if format!("{e:#}") != last_error => {
                    last_error = format!("{e:#}");
                    warn(&format!("watch: {}", safe(&last_error)));
                    ctx = None;
                }
                Err(_) => ctx = None,
                Ok(()) => last_error.clear(),
            }
        }
        if server.check_identity().is_err() {
            return;
        }
        let Ok(now) = ops.head() else { continue };
        if now == head {
            continue;
        }
        let Ok(op) = ops.get(&now) else { continue };
        let entry = api::op_entry(now, op);
        let note = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"changed\",\"params\":{}}}",
            json(&Changed { schema: CHANGED_SCHEMA, operation: entry })
        );
        if server.check_identity().is_err() || send(writer, &note).is_err() {
            return;
        }
        head = now;
    }
}

fn read_document(ctx: &Ctx, cmd: &Cmd) -> Result<String> {
    match cmd {
        Cmd::Status { .. } => api::to_json(&api::status(ctx)?),
        Cmd::Log { limit, .. } => api::to_json(&api::log_with(&ctx.repo, &ctx.ws, api::LogQuery { limit: *limit, ..Default::default() })?),
        Cmd::Show { rev, stat, .. } => api::to_json(&api::show_with(ctx, rev, *stat, &api::Renames::default())?),
        Cmd::Diff { rev, from, to, stat, .. } => {
            let t = api::diff_trees_for(ctx, rev.as_deref(), from.as_deref(), to.as_deref())?;
            api::to_json(&api::diff_with(&ctx.repo, &t, *stat, &api::Renames::default())?)
        }
        Cmd::Blame(a) => api::to_json(&crate::history::blame_doc(ctx, a)?),
        Cmd::Grep(a) => api::to_json(&crate::history::grep_doc(ctx, a)?),
        Cmd::Workspace(WsCmd::List { .. }) => api::to_json(&api::workspace_list(&ctx.repo, &ctx.ws)),
        Cmd::Tag(TagCmd::List { .. }) => api::to_json(&api::tag_list(&ctx.repo)),
        Cmd::Op(OpCmd::Log { limit, .. }) => api::to_json(&api::op_log(&ctx.repo, *limit)?),
        Cmd::Scan { policy_from: None, .. } => api::to_json(&api::scan(ctx)?),
        Cmd::Secret(SecretCmd::List { scope: None, .. }) => api::to_json(&api::secret_list(&ctx.repo)?),
        Cmd::Secret(SecretCmd::List {
            scope: Some(scope),
            exposed_to,
            ..
        }) => api::to_json(&api::team_secret_list(&ctx.repo, scope, exposed_to.as_deref())?),
        _ => unreachable!("not a read method"),
    }
}

#[derive(Deserialize)]
struct Response<'a> {
    #[serde(borrow)]
    result: Option<&'a RawValue>,
    error: Option<ResponseError<'a>>,
}

#[derive(Deserialize)]
struct Notification<'a> {
    method: Option<String>,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct ResponseError<'a> {
    message: String,
    #[serde(borrow)]
    data: Option<&'a RawValue>,
}

impl ResponseError<'_> {
    fn document(&self) -> std::borrow::Cow<'_, str> {
        match self.data {
            Some(data) => data.get().into(),
            None => json(&api::ErrorDoc::new(self.message.clone(), None)).into(),
        }
    }
}

/// Connect to the server of the repository at (or above) `repo_arg`, checking that it runs as this user.
pub fn connect(repo_arg: Option<&Path>) -> Result<UnixStream> {
    let root = repo_root(repo_arg)?;
    let sock = socket_path(&root);
    let dir = local_dir(&root, false)?;
    let s = in_dir(&dir, || UnixStream::connect(SOCKET))
        .with_context(|| format!("connecting to {} (is `vl serve --local` running?)", sock.display()))?;
    if !peer_is(&s, euid()) {
        bail!("{} is served by another user: refusing to talk to it", sock.display());
    }
    Ok(s)
}

/// `vl serve --call METHOD [PARAMS]`: one request; the result on stdout, exactly as the server sent it. For `watch`, then every notification's params, one per line, until the server goes away.
pub fn call(repo_arg: Option<&Path>, method: &str, params: Option<&str>) -> Result<ExitCode> {
    let params: Value = match params {
        None => Value::Object(Default::default()),
        Some(p) => match serde_json::from_str(p) {
            Ok(v @ Value::Object(_)) => v,
            Ok(_) => bail!("PARAMS must be a JSON object, e.g. '{{\"limit\": 5}}'"),
            Err(e) => bail!("PARAMS is not JSON: {e}"),
        },
    };
    let mut s = connect(repo_arg)?;
    let req = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    s.write_all(line.as_bytes())?;
    let mut r = BufReader::new(s);
    let mut first = String::new();
    if r.read_line(&mut first)? == 0 {
        bail!("the server closed the connection without answering");
    }
    let resp: Response = serde_json::from_str(first.trim_end()).context("the server's answer is not a JSON-RPC response")?;
    if let Some(e) = resp.error {
        println!("{}", e.document());
        bail!("{}", e.message);
    }
    let result = resp.result.ok_or_else(|| anyhow!("the server's answer has neither a result nor an error"))?;
    println!("{}", result.get());
    let failed_scan = serde_json::from_str::<Value>(result.get())
        .is_ok_and(|v| v["schema"] == api::SCAN_SCHEMA && v["clean"] == Value::Bool(false));
    if method == "watch" {
        let mut l = String::new();
        while r.read_line(&mut l)? > 0 {
            if let Ok(n) = serde_json::from_str::<Notification>(l.trim_end()) {
                if let (Some(_), Some(p)) = (n.method, n.params) {
                    println!("{}", p.get());
                }
            }
            if crate::render::stdout_closed() {
                break;
            }
            l.clear();
        }
    }
    Ok(if failed_scan { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_credentials_name_this_user() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), euid());
        assert!(peer_is(&b, euid()));
        assert!(!peer_is(&b, euid().wrapping_add(1)));
        assert!(!peer_is(&b, 0) || euid() == 0);
    }

    #[test]
    fn lines_are_capped_without_being_buffered() {
        fn no_wait<R>(_: &mut R, _: bool) -> io::Result<()> {
            Ok(())
        }
        let mut r = io::Cursor::new(b"{\"a\":1}\n\nxyz".to_vec());
        assert!(matches!(read_line(&mut r, 100, no_wait).unwrap(), Line::Request(l) if l == b"{\"a\":1}"));
        assert!(matches!(read_line(&mut r, 100, no_wait).unwrap(), Line::Request(l) if l.is_empty()));
        assert!(matches!(read_line(&mut r, 100, no_wait).unwrap(), Line::Request(l) if l == b"xyz"));
        assert!(matches!(read_line(&mut r, 100, no_wait).unwrap(), Line::Closed));
        let mut big = io::BufReader::with_capacity(16, io::Cursor::new(vec![b'x'; 1000]));
        assert!(matches!(read_line(&mut big, 100, no_wait).unwrap(), Line::TooLong));
        assert!(big.get_ref().position() <= 100 + big.capacity() as u64);
        let mut exact = io::Cursor::new([vec![b'x'; 100], b"\n".to_vec()].concat());
        assert!(matches!(read_line(&mut exact, 100, no_wait).unwrap(), Line::Request(l) if l.len() == 100));
    }

    #[test]
    fn a_timeout_says_whether_a_line_had_started() {
        let mut r = io::Cursor::new(b"{\"a\"".to_vec());
        let mut calls = 0;
        let line = read_line(&mut r, 100, |_, partial| {
            calls += 1;
            if partial { Err(io::ErrorKind::TimedOut.into()) } else { Ok(()) }
        });
        assert!(matches!(line.unwrap(), Line::TimedOut { partial: true }));
        assert_eq!(calls, 2);
        let mut r = io::Cursor::new(b"x\n".to_vec());
        assert!(matches!(read_line(&mut r, 100, |_, _| Err(io::ErrorKind::TimedOut.into())).unwrap(), Line::TimedOut { partial: false }));
    }

    #[test]
    fn deadlines_bound_the_first_request_and_each_line() {
        let limits = Limits { first_request: Duration::from_secs(30), request: Duration::from_secs(5), evict_after: Duration::from_secs(1) };
        let t = Instant::now();
        assert_eq!(read_deadline(&limits, t, false, None), Some(t + Duration::from_secs(30)));
        assert_eq!(read_deadline(&limits, t, false, Some(t)), Some(t + Duration::from_secs(5)));
        assert_eq!(read_deadline(&limits, t, false, Some(t + Duration::from_secs(29))), Some(t + Duration::from_secs(30)));
        assert_eq!(read_deadline(&limits, t, true, Some(t)), Some(t + Duration::from_secs(5)));
        assert_eq!(read_deadline(&limits, t, true, None), None);
    }

    #[test]
    fn strings_with_a_nul_are_refused_wherever_they_are() {
        assert!(check_strings(&serde_json::json!({"message": "fine\u{1}", "revs": ["@", "main"]}), "").is_ok());
        for bad in [
            serde_json::json!({"message": "a\u{0}b"}),
            serde_json::json!({"revs": ["@", "x\u{0}"]}),
            serde_json::json!({"files": [{"path": "a\u{0}"}]}),
            serde_json::json!({"files": [{"path": "a", "hunks": ["1\u{0}"]}]}),
            serde_json::json!({"k\u{0}": 1}),
        ] {
            let e = check_strings(&bad, "").unwrap_err();
            assert_eq!(e.code, INVALID_PARAMS, "{bad}");
        }
        let e = check_strings(&serde_json::json!({"files": [{"path": "a\u{0}"}]}), "").unwrap_err();
        assert!(e.message.contains("`files[0].path`"), "{}", e.message);
    }

    #[test]
    fn errors_are_json_rpc_errors() {
        let l = error_line("7", INVALID_PARAMS, "bad \"x\"\u{1b}", Some("{\"schema\":\"veil.error/1\"}"));
        let v: Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 7);
        assert_eq!(v["error"]["code"], INVALID_PARAMS);
        assert_eq!(v["error"]["message"], "bad \"x\"\u{1b}");
        assert_eq!(v["error"]["data"]["schema"], "veil.error/1");
        assert!(!l.contains('\u{1b}'));
    }

    #[test]
    fn call_error_document_preserves_data_or_supplies_the_schema() {
        let doc = r#"{"schema":"veil.error/1","error":{"message":"failed","hint":"try again"}}"#;
        for (code, data) in [(COMMAND_FAILED, Some(doc)), (METHOD_NOT_FOUND, None), (INVALID_PARAMS, None)] {
            let line = error_line("1", code, "failed", data);
            let response: Response = serde_json::from_str(&line).unwrap();
            let err = response.error.unwrap();
            let text = err.document();
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["schema"], "veil.error/1");
            assert_eq!(v["error"]["message"], "failed");
            if data.is_some() {
                assert_eq!(text, doc);
            }
        }
    }

    fn local_client(root: &Path, snapshot_default: bool) -> Client {
        let identity = Identity::of(root).unwrap();
        let server = Arc::new(Server::new(root.to_path_buf(), identity, snapshot_default));
        let (writer, _) = UnixStream::pair().unwrap();
        Client { server, writer: Arc::new(Mutex::new(writer)), watch: None }
    }

    #[test]
    fn advertised_methods_match_the_contract_and_dispatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        veil_core::Repo::init(Arc::new(DiskBackend::new(root)), None, "test").unwrap();
        let mut client = local_client(root, false);
        let server = client.server.clone();
        let info = server.call("server.info", serde_json::json!({}), &mut client).unwrap();
        let info: Value = serde_json::from_str(&info).unwrap();
        let expected = [
            "status", "log", "diff", "show", "ws.list", "tag.list", "op.log", "scan", "secret.list", "blame", "grep",
            "snapshot", "describe", "new", "commit", "split", "squash", "watch", "unwatch", "server.info",
        ];
        assert_eq!(info["methods"], serde_json::json!(expected));
        for method in expected.into_iter().chain(["workspace.list"]) {
            let e = server.call(method, serde_json::json!({"unexpected": true}), &mut client).unwrap_err();
            assert_eq!(e.code, INVALID_PARAMS, "{method}");
        }
    }

    #[test]
    fn no_snapshot_writes_move_the_workspace_but_leave_the_files() {
        // Isolate identity creation without changing the test process's environment.
        let tmp = tempfile::tempdir().unwrap();
        if std::env::var_os("VL_TEST_RPC_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "serve::tests::no_snapshot_writes_move_the_workspace_but_leave_the_files"])
                .env("VL_TEST_RPC_CHILD", "1")
                .env("VEIL_HOME", tmp.path().join("home"))
                .status().unwrap();
            assert!(status.success());
            return;
        }
        for default in [true, false] {
            let root = tmp.path().join(default.to_string());
            std::fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            veil_core::Repo::init(Arc::new(DiskBackend::new(&root)), None, "test").unwrap();
            let mut client = local_client(&root, default);
            let server = client.server.clone();
            let file = root.join("a.txt");
            std::fs::write(&file, b"tracked\n").unwrap();
            server.call("snapshot", serde_json::json!({}), &mut client).unwrap();
            let mut p = serde_json::json!({"revs": ["root()"]});
            if default {
                p["snapshot"] = Value::Bool(false);
            }
            server.call("new", p, &mut client).unwrap();
            let ctx = server.open(false, false).unwrap();
            let wc = ctx.repo.snapshot(&ctx.wc().unwrap()).unwrap();
            assert_eq!(wc.parents, vec![ctx.repo.root_id()]);
            assert!(ctx.repo.store().tree(&wc.tree).unwrap().entries.is_empty());
            assert_eq!(std::fs::read(&file).unwrap(), b"tracked\n");
        }
    }
}
