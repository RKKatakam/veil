use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use super::{DirEntry, DirListing, Metadata, NameFolding, NodeKind, StatClock, StorageBackend};
use crate::{
    error::{Result, VeilError},
    vpath::VPath,
};

/// Persistent storage rooted at a host directory. Writes are atomic and durable: temp file, fsync, rename, fsync of the directory. When `write` or `create_new` returns, the data survives a crash, so the order of writes is the order in which they become durable (the engine relies on this: objects, then the operation, then the operation head).
#[derive(Debug, Clone)]
pub struct DiskBackend {
    root: PathBuf,
    unsynced: Arc<Mutex<Unsynced>>,
    /// Barriers that failed so far ([`StorageBackend::barrier_failures`]).
    failures: Arc<std::sync::atomic::AtomicU64>,
    /// Serialises barriers (see [`StorageBackend::sync_barrier`]).
    barrier: Arc<Mutex<()>>,
    /// Probed lazily; only a definite answer is cached.
    folding: Arc<Mutex<Option<NameFolding>>>,
    /// Durable writes made as unsynced ones until the next barrier after [`DiskBackend::end_deferral`] ([`DiskBackend::defer_durability`]).
    deferring: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Debug, Default)]
struct Unsynced {
    files: Vec<PathBuf>,
    /// Directories whose entries changed: parents of the files, and parents of newly created directories.
    dirs: BTreeSet<PathBuf>,
}

fn io_err(path: &Path, e: io::Error) -> VeilError {
    if e.kind() == io::ErrorKind::NotFound {
        VeilError::NotFound(path.display().to_string())
    } else {
        VeilError::Io {
            path: path.display().to_string(),
            source: e,
        }
    }
}

fn is_missing(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidFilename
    )
}

fn removal_result(path: &Path, result: io::Result<()>) -> Result<()> {
    match result {
        Err(e) if !is_missing(&e) => Err(io_err(path, e)),
        _ => Ok(()),
    }
}

fn read_err(path: &Path, e: io::Error) -> VeilError {
    if is_missing(&e) {
        VeilError::NotFound(path.display().to_string())
    } else {
        io_err(path, e)
    }
}

fn escape_name(name: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut out = String::new();
        for chunk in name.as_bytes().utf8_chunks() {
            for c in chunk.valid().chars() {
                match c.is_control() {
                    true => out.extend(c.escape_default()),
                    false => out.push(c),
                }
            }
            for b in chunk.invalid() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        }
        out
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned()
    }
}

impl DiskBackend {
    fn write_own_unsynced(&self, path: &VPath, data: &[u8], secret: Option<bool>, names: bool) -> Result<()> {
        self.refuse_symlinked_parent(path)?;
        let full = self.full_path(path);
        let parent = full.parent().expect("non-root path has a parent");
        let mut created = Vec::new();
        create_dir_all_tracked(parent, &mut created).map_err(|e| io_err(parent, e))?;
        if names {
            self.record_created(&created);
        }
        replace_file(&full, path, data, secret, false).map_err(|e| io_err(&full, e))?;
        let parent = parent.to_path_buf();
        let mut u = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
        u.files.push(full);
        if names {
            u.dirs.insert(parent);
        }
        Ok(())
    }

    fn rename_own_unsynced(&self, from: &VPath, to: &VPath, source: bool) -> Result<()> {
        let (src, dst) = (self.full_path(from), self.full_path(to));
        let parent = dst.parent().expect("non-root path has a parent");
        let mut created = Vec::new();
        create_dir_all_tracked(parent, &mut created).map_err(|e| io_err(parent, e))?;
        self.record_created(&created);
        fs::rename(&src, &dst).map_err(|e| io_err(&dst, e))?;
        let mut u = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
        u.dirs.insert(parent.to_path_buf());
        if let Some(d) = src.parent().filter(|_| source) {
            u.dirs.insert(d.to_path_buf());
        }
        Ok(())
    }
    pub fn new(root: impl Into<PathBuf>) -> Self {
        DiskBackend {
            root: root.into(),
            unsynced: Arc::default(),
            failures: Arc::default(),
            barrier: Arc::default(),
            folding: Arc::default(),
            deferring: Arc::default(),
        }
    }

    /// From now until [`DiskBackend::end_deferral`], every write this backend would make durable on its own (`write`, `create_new`, a durable stream, their new directories) is made as an unsynced one is, its file and directories left to one barrier at the end, and intermediate barriers return immediately. Durability requires a successful `end_deferral` (BUG-1945).
    pub fn defer_durability(&self) {
        self.deferring.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop deferring, and make everything deferred since [`DiskBackend::defer_durability`] durable, on several threads, as a barrier does. An error: nothing written since may be taken as durable.
    pub fn end_deferral(&self) -> Result<()> {
        self.deferring.store(false, std::sync::atomic::Ordering::SeqCst);
        self.sync_barrier()
    }

    /// Debug builds only, for interruption tests: a power cut while durability is deferred. Each file deferred since [`DiskBackend::defer_durability`] is kept, emptied, cut to 9 bytes or gone, as `seed` picks (0: every one emptied, 1: every one gone); nothing is flushed, and deferring stops.
    #[cfg(debug_assertions)]
    pub fn lose_deferred_for_test(&self, seed: u64) {
        self.deferring.store(false, std::sync::atomic::Ordering::SeqCst);
        let batch = std::mem::take(&mut *self.unsynced.lock().unwrap_or_else(|e| e.into_inner()));
        for (i, f) in batch.files.iter().enumerate() {
            let pick = match seed {
                0 => 1,
                1 => 3,
                _ => ((seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)) >> 61) & 3,
            };
            let _ = match pick {
                0 => Ok(()),
                1 => fs::OpenOptions::new().write(true).open(f).and_then(|h| h.set_len(0)),
                2 => fs::OpenOptions::new().write(true).open(f).and_then(|h| h.set_len(h.metadata()?.len().min(9))),
                _ => fs::remove_file(f),
            };
        }
    }

    fn deferring(&self) -> bool {
        self.deferring.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn record_created(&self, created: &[PathBuf]) {
        if !created.is_empty() {
            let mut u = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
            u.dirs.extend(created.iter().filter_map(|d| d.parent().map(Path::to_path_buf)));
        }
    }

    fn create_new_deferred(&self, path: &VPath, data: &[u8], secret: Option<bool>) -> Result<Option<bool>> {
        let full = self.full_path(path);
        let parent = full.parent().expect("non-root path has a parent");
        let mut created = Vec::new();
        create_dir_all_tracked(parent, &mut created).map_err(|e| io_err(parent, e))?;
        self.record_created(&created);
        let tmp = write_temp_path(parent, path, data, secret, false).map_err(|e| io_err(&full, e))?;
        let linked = fs::hard_link(&tmp, &full);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                let mut u = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
                u.dirs.insert(parent.to_path_buf());
                u.files.push(full);
                Ok(Some(true))
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Some(false)),
            Err(_) => Ok(None),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn full_path(&self, p: &VPath) -> PathBuf {
        let mut f = self.root.clone();
        for c in p.components() {
            f.push(c);
        }
        f
    }

    fn own_path(path: &VPath) -> bool {
        path.components().next() == Some(crate::repo::VEIL_DIR)
    }

    /// Refuse to write `path` if a directory above it, below the root, is a symlink (an untracked `vendor -> /shared/vendor`). Advisory only (one `lstat` per directory, with a window before the write): the writes themselves never resolve through a link (see `vfs::beneath`). Kept for callers that only want to know.
    pub(super) fn refuse_symlinked_parent(&self, path: &VPath) -> Result<()> {
        let parts: Vec<&str> = path.components().collect();
        if Self::own_path(path) {
            return Ok(());
        }
        let mut dir = self.root.clone();
        for part in &parts[..parts.len().saturating_sub(1)] {
            dir.push(part);
            match fs::symlink_metadata(&dir) {
                Ok(m) if m.file_type().is_symlink() => return Err(self.link_in_the_way(path, &dir)),
                Ok(m) if m.is_dir() => {}
                _ => break,
            }
        }
        Ok(())
    }

    fn link_in_the_way(&self, path: &VPath, dir: &Path) -> VeilError {
        VeilError::InvalidPath(format!(
            "refusing to write {path}: {} is a symbolic link",
            dir.strip_prefix(&self.root).unwrap_or(dir).display()
        ))
    }

    #[cfg(unix)]
    fn write_walk_err(&self, path: &VPath, e: super::beneath::WalkError) -> VeilError {
        use super::beneath::WalkError as W;
        match e {
            W::Link(prefix) => self.link_in_the_way(path, Path::new(&prefix)),
            W::NotDir(prefix) => io_err(Path::new(&prefix), io::Error::from_raw_os_error(libc::ENOTDIR)),
            W::Missing => VeilError::NotFound(self.full_path(path).display().to_string()),
            W::Io(e) => io_err(&self.full_path(path), e),
        }
    }

    #[cfg(unix)]
    fn read_parent(&self, path: &VPath) -> Result<Option<super::beneath::Dir>> {
        use super::beneath::WalkError as W;
        match super::beneath::open_parent(&self.root, path, false, false, &mut Vec::new()) {
            Ok(d) => Ok(Some(d)),
            Err(W::Link(_) | W::NotDir(_) | W::Missing) => Ok(None),
            Err(W::Io(e)) if is_missing(&e) => Ok(None),
            Err(W::Io(e)) => Err(io_err(&self.full_path(path), e)),
        }
    }

    #[cfg(unix)]
    fn write_beneath(&self, path: &VPath, data: &[u8], secret: Option<bool>, durable: bool) -> Result<Vec<PathBuf>> {
        let mut created = Vec::new();
        let dir = super::beneath::open_parent(&self.root, path, true, durable, &mut created).map_err(|e| self.write_walk_err(path, e))?;
        let full = self.full_path(path);
        let tmp = super::beneath::write_temp(&dir, path, data, secret, durable, true).map_err(|e| io_err(&full, e))?;
        publish_temp(&dir, &tmp, path.file_name(), durable).map_err(|e| io_err(&full, e))?;
        Ok(created)
    }

    fn write_file(&self, path: &VPath, data: &[u8], secret: Option<bool>) -> Result<()> {
        if path.is_root() {
            return Err(VeilError::InvalidPath("cannot write to the root".into()));
        }
        if self.deferring() {
            return self.write_file_unsynced(path, data, secret);
        }
        #[cfg(unix)]
        if !Self::own_path(path) {
            return self.write_beneath(path, data, secret, true).map(drop);
        }
        self.refuse_symlinked_parent(path)?;
        let full = self.full_path(path);
        let parent = full.parent().expect("non-root path has a parent");
        create_dir_all_durable(parent).map_err(|e| io_err(parent, e))?;
        replace_file(&full, path, data, secret, true).map_err(|e| io_err(&full, e))
    }

    fn write_file_unsynced(&self, path: &VPath, data: &[u8], secret: Option<bool>) -> Result<()> {
        if path.is_root() {
            return Err(VeilError::InvalidPath("cannot write to the root".into()));
        }
        #[cfg(unix)]
        if !Self::own_path(path) {
            let created = self.write_beneath(path, data, secret, false)?;
            let full = self.full_path(path);
            let mut u = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
            u.dirs.extend(created.iter().filter_map(|d| d.parent().map(Path::to_path_buf)));
            u.dirs.insert(full.parent().expect("non-root path has a parent").to_path_buf());
            u.files.push(full);
            return Ok(());
        }
        self.write_own_unsynced(path, data, secret, true)
    }

    #[cfg(unix)]
    fn write_file_staged(&self, path: &VPath, data: &[u8], secret: Option<bool>) -> Result<VPath> {
        if path.is_root() || Self::own_path(path) {
            self.write_file_unsynced(path, data, secret)?;
            return Ok(path.clone());
        }
        let full = self.full_path(path);
        let mut created = Vec::new();
        let dir = super::beneath::open_parent(&self.root, path, true, false, &mut created).map_err(|e| self.write_walk_err(path, e))?;
        let parent = full.parent().expect("non-root path has a parent").to_path_buf();
        self.record_created(&created);
        let tmp = super::beneath::write_temp(&dir, path, data, secret, false, true).map_err(|e| io_err(&full, e))?;
        self.unsynced.lock().unwrap_or_else(|e| e.into_inner()).files.push(parent.join(&tmp));
        Ok(path.parent().expect("non-root path has a parent").join(&tmp))
    }

    fn create_new_file_at(&self, path: &VPath, data: &[u8], secret: Option<bool>) -> Result<bool> {
        if path.is_root() {
            return Err(VeilError::InvalidPath("cannot write to the root".into()));
        }
        if self.deferring() && Self::own_path(path) {
            if let Some(done) = self.create_new_deferred(path, data, secret)? {
                return Ok(done);
            }
        }
        #[cfg(unix)]
        if !Self::own_path(path) {
            let full = self.full_path(path);
            let dir = super::beneath::open_parent(&self.root, path, true, true, &mut Vec::new()).map_err(|e| self.write_walk_err(path, e))?;
            let name = path.file_name();
            let tmp = super::beneath::write_temp(&dir, path, data, secret, true, false).map_err(|e| io_err(&full, e))?;
            let linked = dir.hard_link(&tmp, name);
            let _ = dir.unlink(&tmp, false);
            return match linked {
                Ok(()) => dir.sync().map(|()| true).map_err(|e| io_err(&full, e)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
                Err(_) => {
                    let create_mode = match secret {
                        Some(exec) => super::secret_file_mode(exec) as libc::mode_t,
                        None => 0o666,
                    };
                    let mut f = match dir.open_file(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, create_mode) {
                        Ok(f) => f,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
                        Err(e) => return Err(io_err(&full, e)),
                    };
                    if let Err(e) = f.write_all(data).and_then(|_| full_sync(&f)) {
                        drop(f);
                        let _ = dir.unlink(name, false);
                        return Err(io_err(&full, e));
                    }
                    dir.sync().map(|()| true).map_err(|e| io_err(&full, e))
                }
            };
        }
        self.refuse_symlinked_parent(path)?;
        let full = self.full_path(path);
        let parent = full.parent().expect("non-root path has a parent");
        create_dir_all_durable(parent).map_err(|e| io_err(parent, e))?;
        let tmp = write_temp_path(parent, path, data, secret, true).map_err(|e| io_err(&full, e))?;
        let linked = fs::hard_link(&tmp, &full);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                sync_dir(parent).map_err(|e| io_err(&full, e))?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) => create_exclusive(&full, data, secret).map_err(|e| io_err(&full, e)),
        }
    }
}

#[cfg(unix)]
fn is_exec(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_exec(_m: &fs::Metadata) -> bool {
    false
}

const TEMP_NAME_PREFIX: usize = 32;

/// The temp file a write of `path` goes through before the atomic rename, in the same directory: `.<name>.vltmp<8 hex digits>`, with `<name>` cut to [`TEMP_NAME_PREFIX`] bytes so that a name near the filesystem's 255-byte limit still has a temp name that fits (BUG-202).
pub(super) fn temp_path(parent: &Path, path: &VPath) -> PathBuf {
    parent.join(temp_name(path))
}

/// The name of [`temp_path`].
pub(super) fn temp_name(path: &VPath) -> String {
    let name = path.file_name();
    let mut cut = name.len().min(TEMP_NAME_PREFIX);
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(".{}.vltmp{}", &name[..cut], hex::encode(crate::crypto::random_bytes::<4>()))
}

struct DiskStream {
    file: fs::File,
    tmp: PathBuf,
    dir: PathBuf,
    len: u64,
    durable: bool,
    /// Durability deferred ([`DiskBackend::defer_durability`]): the file and its name are recorded here for the barrier.
    deferred_to: Option<Arc<Mutex<Unsynced>>>,
    done: bool,
}

impl super::StreamWriter for DiskStream {
    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.file.write_all(data).map_err(|e| io_err(&self.tmp, e))?;
        self.len += data.len() as u64;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        if offset.checked_add(data.len() as u64).is_none_or(|end| end > self.len) {
            return Err(VeilError::repo("stream: write past the end"));
        }
        (|| {
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.write_all(data)?;
            self.file.seek(SeekFrom::End(0)).map(drop)
        })()
        .map_err(|e| io_err(&self.tmp, e))
    }

    fn finish(mut self: Box<Self>, name: &str) -> Result<()> {
        let to = self.dir.join(name);
        let res = (|| {
            if self.durable {
                full_sync(&self.file)?;
            }
            fs::rename(&self.tmp, &to)?;
            self.done = true;
            if self.durable {
                sync_dir(&self.dir)?;
            }
            if let Some(u) = &self.deferred_to {
                let mut u = u.lock().unwrap_or_else(|e| e.into_inner());
                u.files.push(to.clone());
                u.dirs.insert(self.dir.clone());
            }
            Ok(())
        })();
        res.map_err(|e| io_err(&to, e))
    }
}

impl Drop for DiskStream {
    fn drop(&mut self) {
        if !self.done {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

fn create_new_file(path: &Path, secret: Option<bool>) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(exec) = secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(super::secret_file_mode(exec));
    }
    #[cfg(not(unix))]
    let _ = secret;
    opts.open(path)
}

/// Retry only the exclusive creation step. A collision never grants
/// ownership of a name, so callers clean up only a successful result.
pub(super) fn create_temp<N, T>(mut name: impl FnMut() -> N, mut create: impl FnMut(&N) -> io::Result<T>) -> io::Result<(N, T)> {
    let mut retries = 8;
    loop {
        let tmp = name();
        match create(&tmp) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && retries > 0 => retries -= 1,
            result => return result.map(|value| (tmp, value)),
        }
    }
}

fn write_temp_path(parent: &Path, path: &VPath, data: &[u8], secret: Option<bool>, durable: bool) -> io::Result<PathBuf> {
    let (tmp, mut f) = create_temp(|| temp_path(parent, path), |tmp| create_new_file(tmp, secret))?;
    let result = f.write_all(data).and_then(|()| if durable { full_sync(&f) } else { Ok(()) });
    if let Err(e) = result {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

fn replace_file(full: &Path, path: &VPath, data: &[u8], secret: Option<bool>, durable: bool) -> io::Result<()> {
    let parent = full.parent().expect("non-root path has a parent");
    let tmp = write_temp_path(parent, path, data, secret, durable)?;
    let result = (|| {
        #[cfg(unix)]
        if secret.is_none() {
            if let Ok(old) = fs::metadata(full) {
                fs::set_permissions(&tmp, old.permissions())?;
            }
        }
        fs::rename(&tmp, full)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if durable {
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(unix)]
fn publish_temp(dir: &super::beneath::Dir, tmp: &str, name: &str, durable: bool) -> io::Result<()> {
    if let Err(e) = dir.rename(tmp, name) {
        let _ = dir.unlink(tmp, false);
        return Err(e);
    }
    if durable {
        dir.sync()?;
    }
    Ok(())
}

/// Flush `f` to stable storage. On macOS `File::sync_all` is `fcntl(F_FULLFSYNC)`, the only call that empties the drive's write cache; filesystems that do not implement it (some network and FUSE ones) get a plain `fsync`, the best they offer.
pub(super) fn full_sync(f: &fs::File) -> io::Result<()> {
    match f.sync_all() {
        #[cfg(target_os = "macos")]
        Err(e) if fullfsync_unsupported(&e) => plain_fsync(f),
        r => r,
    }
}

#[cfg(target_os = "macos")]
fn plain_fsync(f: &fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    loop {
        // SAFETY: `fsync` on a file descriptor we own for the duration.
        if unsafe { libc::fsync(f.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(target_os = "macos")]
fn fullfsync_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL)
    )
}

/// The file system name a `vl ws mount` gives its FUSE mounts (`veil:<workspace>`): what [`is_workspace_mount`] looks for.
pub const MOUNT_FS_PREFIX: &str = "veil:";

#[cfg(unix)]
fn is_workspace_mount(dir: &Path, dev: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = dir;
        let want = format!("{}:{}", libc::major(dev as libc::dev_t), libc::minor(dev as libc::dev_t));
        let Ok(info) = fs::read_to_string("/proc/self/mountinfo") else { return false };
        info.lines().any(|l| {
            let mut fields = l.split(' ');
            if fields.nth(2) != Some(want.as_str()) {
                return false;
            }
            let mut rest = l.split(" - ").nth(1).unwrap_or("").split(' ');
            let (fstype, source) = (rest.next().unwrap_or(""), rest.next().unwrap_or(""));
            fstype.starts_with("fuse") && (fstype == "fuse.veil" || source.starts_with(MOUNT_FS_PREFIX))
        })
    }
    #[cfg(target_os = "macos")]
    {
        let _ = dev;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
        // SAFETY: `c` is a valid C string and `s` a writable statfs.
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 {
            return false;
        }
        // SAFETY: the kernel NUL-terminates both names.
        let from = unsafe { std::ffi::CStr::from_ptr(s.f_mntfromname.as_ptr()) };
        let on = unsafe { std::ffi::CStr::from_ptr(s.f_mntonname.as_ptr()) };
        from.to_bytes().starts_with(MOUNT_FS_PREFIX.as_bytes())
            && (on.to_bytes() == dir.as_os_str().as_bytes() || fs::canonicalize(dir).is_ok_and(|d| d.as_os_str().as_bytes() == on.to_bytes()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (dir, dev);
        false
    }
}

#[cfg(unix)]
fn mounted_workspace(dir: &Path, parent_dev: Option<u64>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(parent_dev) = parent_dev else { return false };
    match fs::symlink_metadata(dir) {
        Ok(m) => m.is_dir() && m.dev() != parent_dev && is_workspace_mount(dir, m.dev()),
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn mounted_workspace(_: &Path, _: Option<u64>) -> bool {
    false
}

fn device_of(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(dir).ok().map(|m| m.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

fn create_exclusive(full: &Path, data: &[u8], secret: Option<bool>) -> io::Result<bool> {
    let mut f = match create_new_file(full, secret) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    if let Err(e) = f.write_all(data).and_then(|_| full_sync(&f)) {
        drop(f);
        let _ = fs::remove_file(full);
        return Err(e);
    }
    sync_dir(full.parent().expect("file has a parent"))?;
    Ok(true)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    match fs::File::open(dir).and_then(|d| full_sync(&d)) {
        Err(e) if matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported) => Ok(()),
        r => r,
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// `create_dir_all` that also makes every newly created directory durable by syncing its parent.
pub(super) fn create_dir_all_durable(dir: &Path) -> io::Result<()> {
    let mut created = Vec::new();
    create_dir_all_tracked(dir, &mut created)?;
    for d in created {
        if let Some(p) = d.parent() {
            sync_dir(p)?;
        }
    }
    Ok(())
}

fn create_dir_all_tracked(dir: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if d.as_os_str().is_empty() || d.is_dir() {
            break;
        }
        missing.push(d.to_path_buf());
        cur = d.parent();
    }
    fs::create_dir_all(dir)?;
    created.extend(missing.into_iter().rev());
    Ok(())
}

fn sync_file(path: &Path) -> io::Result<()> {
    full_sync(&fs::OpenOptions::new().read(true).write(cfg!(windows)).open(path)?)
}

fn barrier_sync_file(path: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        plain_fsync(&fs::File::open(path)?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        sync_file(path)
    }
}

fn barrier_sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        let d = match fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir) {
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::NotADirectory => return Ok(()),
            r => r?,
        };
        #[cfg(target_os = "macos")]
        return match plain_fsync(&d) {
            Err(e) if fullfsync_unsupported(&e) => Ok(()),
            r => r,
        };
        #[cfg(not(target_os = "macos"))]
        match full_sync(&d) {
            Err(e) if matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported) => Ok(()),
            r => r,
        }
    }
    #[cfg(not(unix))]
    {
        sync_dir(dir)
    }
}

#[allow(unused_variables)]
fn flush_drive_cache(files: &[PathBuf], dirs: &[PathBuf]) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    for p in files.iter().chain(dirs) {
        match fs::File::open(p) {
            Ok(f) => return full_sync(&f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn for_each_parallel<T: Sync>(
    items: &[T],
    max_workers: usize,
    per_worker: usize,
    f: impl Fn(&T) -> io::Result<()> + Sync,
) -> io::Result<()> {
    let workers = items.len().div_ceil(per_worker).clamp(1, max_workers);
    if workers == 1 {
        return items.iter().try_for_each(f);
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || loop {
        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match items.get(i) {
            Some(item) => f(item)?,
            None => return Ok(()),
        }
    };
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..workers)
            .map_while(|_| std::thread::Builder::new().stack_size(64 << 10).spawn_scoped(scope, work).ok())
            .collect();
        let mine = work();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err(io::Error::other("sync worker panicked"))))
            .fold(mine, |acc, r| acc.and(r))
    })
}

const SYNC_WORKERS: usize = 256;

#[cfg(unix)]
fn stamps(m: &fs::Metadata) -> (Option<i64>, Option<i64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    let ns = |s: i64, n: i64| s.checked_mul(1_000_000_000).and_then(|v| v.checked_add(n));
    (ns(m.mtime(), m.mtime_nsec()), ns(m.ctime(), m.ctime_nsec()), Some(m.ino()))
}

#[cfg(not(unix))]
fn stamps(m: &fs::Metadata) -> (Option<i64>, Option<i64>, Option<u64>) {
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    (mtime, None, None)
}

/// [`Metadata`] of a regular file from what the OS reports.
pub(super) fn file_metadata(m: &fs::Metadata) -> Metadata {
    let (mtime, ctime, inode) = stamps(m);
    Metadata {
        kind: NodeKind::File,
        len: m.len(),
        executable: is_exec(m),
        mtime,
        ctime,
        inode,
    }
}

fn leaf_metadata(m: &fs::Metadata) -> Option<Metadata> {
    if m.is_file() {
        Some(file_metadata(m))
    } else if m.file_type().is_symlink() {
        Some(Metadata { kind: NodeKind::Symlink, executable: false, ..file_metadata(m) })
    } else {
        None
    }
}

impl StorageBackend for DiskBackend {
    fn kind(&self) -> &'static str {
        "disk"
    }

    fn read(&self, path: &VPath) -> Result<Vec<u8>> {
        let full = self.full_path(path);
        #[cfg(unix)]
        if !Self::own_path(path) && !path.is_root() {
            let Some(dir) = self.read_parent(path)? else {
                return Err(VeilError::NotFound(full.display().to_string()));
            };
            return super::beneath::read_file(&dir, path.file_name()).map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => VeilError::NotFound(full.display().to_string()),
                _ => read_err(&full, e),
            });
        }
        if fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(VeilError::NotFound(full.display().to_string()));
        }
        fs::read(&full).map_err(|e| read_err(&full, e))
    }

    #[cfg(unix)]
    fn read_link(&self, path: &VPath) -> Result<Vec<u8>> {
        let full = self.full_path(path);
        if path.is_root() {
            return Err(VeilError::InvalidPath("the root is not a symlink".into()));
        }
        let Some(dir) = self.read_parent(path)? else {
            return Err(VeilError::NotFound(full.display().to_string()));
        };
        dir.read_link(path.file_name()).map_err(|e| match e.raw_os_error() {
            Some(libc::EINVAL) => VeilError::InvalidPath(format!("{path} is not a symlink")),
            _ => read_err(&full, e),
        })
    }

    #[cfg(unix)]
    fn write_link(&self, path: &VPath, target: &[u8]) -> Result<()> {
        super::check_link_target(target)?;
        if path.is_root() || Self::own_path(path) {
            return Err(VeilError::InvalidPath(format!("refusing to create a symlink at {path}")));
        }
        let full = self.full_path(path);
        let mut created = Vec::new();
        let dir = super::beneath::open_parent(&self.root, path, true, true, &mut created).map_err(|e| self.write_walk_err(path, e))?;
        let name = path.file_name();
        if dir.stat(name).is_ok_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR) {
            return Err(VeilError::InvalidPath(format!("{path} is a directory")));
        }
        let (tmp, ()) = create_temp(|| temp_name(path), |tmp| dir.symlink(target, tmp)).map_err(|e| io_err(&full, e))?;
        publish_temp(&dir, &tmp, name, true).map_err(|e| io_err(&full, e))
    }

    fn supports_links(&self) -> bool {
        cfg!(unix)
    }

    fn read_through_link(&self, path: &VPath, limit: u64) -> Result<Option<(String, Vec<u8>)>> {
        use std::io::Read;
        let full = self.full_path(path);
        let refuse = |why: &str| VeilError::Io {
            path: full.display().to_string(),
            source: io::Error::other(why.to_string()),
        };
        match fs::symlink_metadata(&full) {
            Ok(m) if m.file_type().is_symlink() => {}
            Ok(m) if m.is_file() || m.is_dir() => return Ok(None),
            Ok(_) => return Err(refuse("not a regular file (a FIFO, socket or device)")),
            Err(_) => return Ok(None),
        }
        let resolved = fs::canonicalize(&full).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => refuse("a symlink to a file that does not exist"),
            _ => io_err(&full, e),
        })?;
        let target = fs::metadata(&resolved).map_err(|e| io_err(&resolved, e))?;
        if !target.is_file() {
            return Err(refuse("a symlink to something other than a regular file"));
        }
        if target.len() > limit {
            return Err(refuse(&format!("a symlink to a file larger than {limit} bytes")));
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let f = opts.open(&resolved).map_err(|e| read_err(&resolved, e))?;
        if !f.metadata().map_err(|e| io_err(&full, e))?.is_file() {
            return Err(refuse("a symlink to something other than a regular file"));
        }
        let mut data = Vec::new();
        f.take(limit.saturating_add(1)).read_to_end(&mut data).map_err(|e| io_err(&full, e))?;
        if data.len() as u64 > limit {
            return Err(refuse(&format!("a symlink to a file larger than {limit} bytes")));
        }
        Ok(Some((resolved.display().to_string(), data)))
    }

    fn read_range(&self, path: &VPath, offset: u64, len: usize) -> Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let full = self.full_path(path);
        #[cfg(unix)]
        let mut f = match Self::own_path(path) {
            true => fs::File::open(&full).map_err(|e| read_err(&full, e))?,
            false => {
                let Some(dir) = self.read_parent(path)? else {
                    return Err(VeilError::NotFound(full.display().to_string()));
                };
                dir.open_file(path.file_name(), libc::O_RDONLY | libc::O_NONBLOCK, 0).map_err(|e| read_err(&full, e))?
            }
        };
        #[cfg(not(unix))]
        let mut f = fs::File::open(&full).map_err(|e| read_err(&full, e))?;
        if len == 0 && offset > f.metadata().map_err(|e| io_err(&full, e))?.len() {
            return Err(io_err(&full, io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the file")));
        }
        f.seek(SeekFrom::Start(offset)).map_err(|e| io_err(&full, e))?;
        let mut buf = vec![0; len];
        f.read_exact(&mut buf).map_err(|e| io_err(&full, e))?;
        Ok(buf)
    }

    fn write(&self, path: &VPath, data: &[u8]) -> Result<()> {
        self.write_file(path, data, None)
    }

    fn write_secret(&self, path: &VPath, data: &[u8], executable: bool) -> Result<()> {
        self.write_file(path, data, Some(executable))
    }

    fn write_unsynced(&self, path: &VPath, data: &[u8]) -> Result<()> {
        self.write_file_unsynced(path, data, None)
    }

    fn write_secret_unsynced(&self, path: &VPath, data: &[u8], executable: bool) -> Result<()> {
        self.write_file_unsynced(path, data, Some(executable))
    }

    fn stage_unsynced(&self, path: &VPath, data: &[u8]) -> Result<()> {
        match Self::own_path(path) {
            true => self.write_own_unsynced(path, data, None, false),
            false => self.write_unsynced(path, data),
        }
    }

    fn publish_unsynced(&self, from: &VPath, to: &VPath) -> Result<()> {
        match Self::own_path(from) && Self::own_path(to) {
            true => self.rename_own_unsynced(from, to, false),
            false => self.rename_unsynced(from, to),
        }
    }
    #[cfg(unix)]
    fn write_staged(&self, path: &VPath, data: &[u8]) -> Result<VPath> {
        self.write_file_staged(path, data, None)
    }

    #[cfg(unix)]
    fn write_secret_staged(&self, path: &VPath, data: &[u8], executable: bool) -> Result<VPath> {
        self.write_file_staged(path, data, Some(executable))
    }

    fn rename_unsynced(&self, from: &VPath, to: &VPath) -> Result<()> {
        #[cfg(unix)]
        if !Self::own_path(from) && !Self::own_path(to) && !to.is_root() && from.parent() == to.parent() {
            let full = self.full_path(to);
            let Some(dir) = self.read_parent(to)? else {
                return Err(VeilError::NotFound(full.display().to_string()));
            };
            dir.rename(from.file_name(), to.file_name()).map_err(|e| io_err(&full, e))?;
            let parent = full.parent().expect("non-root path has a parent").to_path_buf();
            self.unsynced.lock().unwrap_or_else(|e| e.into_inner()).dirs.insert(parent);
            return Ok(());
        }
        if !Self::own_path(from) || !Self::own_path(to) {
            let data = self.read(from)?;
            if from == to {
                return Ok(());
            }
            self.write_unsynced(to, &data)?;
            return self.remove_file(from);
        }
        self.rename_own_unsynced(from, to, true)
    }

    fn barrier_failures(&self) -> u64 {
        self.failures.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn sync_dir_later(&self, dir: &VPath) -> Result<()> {
        let full = self.full_path(dir);
        self.unsynced.lock().unwrap_or_else(|e| e.into_inner()).dirs.insert(full);
        Ok(())
    }

    fn sync_barrier(&self) -> Result<()> {
        if self.deferring() {
            return Ok(());
        }
        let _serial = self.barrier.lock().unwrap_or_else(|e| e.into_inner());
        let batch = std::mem::take(&mut *self.unsynced.lock().unwrap_or_else(|e| e.into_inner()));
        if batch.files.is_empty() && batch.dirs.is_empty() {
            return Ok(());
        }
        let dirs: Vec<PathBuf> = batch.dirs.iter().cloned().collect();
        let per_dir = match batch.files.is_empty() {
            true => 1,
            false => 16,
        };
        let res = for_each_parallel(&batch.files, SYNC_WORKERS, 1, |f| match barrier_sync_file(f) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        })
        .and_then(|()| {
            for_each_parallel(&dirs, SYNC_WORKERS, per_dir, |d| match barrier_sync_dir(d) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                r => r,
            })
        })
        .and_then(|()| flush_drive_cache(&batch.files, &dirs));
        if let Err(e) = res {
            self.failures.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut u = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
            u.files.extend(batch.files);
            u.dirs.extend(batch.dirs);
            return Err(io_err(&self.root, e));
        }
        Ok(())
    }

    fn create_stream<'a>(&'a self, dir: &VPath, durable: bool) -> Result<Box<dyn super::StreamWriter + 'a>> {
        if !Self::own_path(dir) {
            return Ok(Box::new(super::Buffered {
                backend: self,
                dir: dir.clone(),
                durable,
                buf: Vec::new(),
            }));
        }
        let full = self.full_path(dir);
        let deferred = durable && self.deferring();
        match (durable, deferred) {
            (true, false) => create_dir_all_durable(&full),
            (true, true) => {
                let mut created = Vec::new();
                create_dir_all_tracked(&full, &mut created).map(|()| self.record_created(&created))
            }
            (false, _) => fs::create_dir_all(&full),
        }
        .map_err(|e| io_err(&full, e))?;
        let (tmp, file) = create_temp(|| full.join(super::stream_temp_name()), |tmp| create_new_file(tmp, None))
            .map_err(|e| io_err(&full, e))?;
        Ok(Box::new(DiskStream {
            file,
            tmp,
            dir: full,
            len: 0,
            durable: durable && !deferred,
            deferred_to: deferred.then(|| self.unsynced.clone()),
            done: false,
        }))
    }

    fn local_path(&self, path: &VPath) -> Option<PathBuf> {
        Self::own_path(path).then(|| self.full_path(path))
    }

    #[cfg(unix)]
    fn available_space(&self, dir: &VPath) -> Option<u64> {
        use std::os::unix::ffi::OsStrExt;
        let mut p = self.full_path(dir);
        while !p.exists() {
            if !p.pop() {
                return None;
            }
        }
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        // SAFETY: `statvfs` fills the zeroed struct we own, from a valid C string.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return None;
        }
        #[allow(clippy::useless_conversion)]
        Some(u64::from(s.f_bavail).saturating_mul(u64::from(s.f_frsize)))
    }

    fn create_new(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        self.create_new_file_at(path, data, None)
    }

    fn create_new_secret(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        self.create_new_file_at(path, data, Some(false))
    }

    fn create_new_unsynced(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        if !Self::own_path(path) {
            return self.create_new(path, data);
        }
        let full = self.full_path(path);
        let parent = full.parent().expect("non-root path has a parent");
        if self.deferring() {
            let mut created = Vec::new();
            create_dir_all_tracked(parent, &mut created).map_err(|e| io_err(parent, e))?;
            self.record_created(&created);
        } else {
            create_dir_all_durable(parent).map_err(|e| io_err(parent, e))?;
        }
        let tmp = write_temp_path(parent, path, data, None, false).map_err(|e| io_err(&full, e))?;
        let linked = fs::hard_link(&tmp, &full);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) => self.create_new(path, data),
        }
    }

    fn remove_file(&self, path: &VPath) -> Result<()> {
        let full = self.full_path(path);
        #[cfg(unix)]
        if !Self::own_path(path) && !path.is_root() {
            let Some(dir) = self.read_parent(path)? else { return Ok(()) };
            return removal_result(&full, dir.unlink(path.file_name(), false));
        }
        removal_result(&full, fs::remove_file(&full))
    }

    fn remove_dir_all(&self, path: &VPath) -> Result<()> {
        if path.is_root() {
            return Err(VeilError::InvalidPath("refusing to remove the backend root".into()));
        }
        let full = self.full_path(path);
        #[cfg(unix)]
        if !Self::own_path(path) {
            let Some(dir) = self.read_parent(path)? else { return Ok(()) };
            return removal_result(&full, super::beneath::remove_tree_at(&dir, path.file_name().as_ref()));
        }
        removal_result(&full, fs::remove_dir_all(&full))
    }

    fn create_dir_all(&self, path: &VPath) -> Result<()> {
        let full = self.full_path(path);
        #[cfg(unix)]
        if !Self::own_path(path) {
            return super::beneath::open_path(&self.root, path, true, false, &mut Vec::new())
                .map(drop)
                .map_err(|e| self.write_walk_err(path, e));
        }
        fs::create_dir_all(&full).map_err(|e| io_err(&full, e))
    }

    fn list_dir(&self, path: &VPath) -> Result<Vec<DirEntry>> {
        Ok(self.list_dir_full(path)?.entries)
    }

    fn list_dir_full(&self, path: &VPath) -> Result<DirListing> {
        let full = self.full_path(path);
        let mut out = DirListing::default();
        let mut both = Vec::new();
        let mut parent_dev = None;
        for entry in fs::read_dir(&full).map_err(|e| read_err(&full, e))? {
            let entry = entry.map_err(|e| io_err(&full, e))?;
            let name = match entry.file_name().into_string() {
                Ok(name) => name,
                Err(raw) => {
                    out.unrepresentable.push(escape_name(&raw));
                    continue;
                }
            };
            let ft = entry.file_type().map_err(|e| io_err(&full, e))?;
            let kind = if ft.is_dir() {
                let dev = *parent_dev.get_or_insert_with(|| device_of(&full));
                if mounted_workspace(&entry.path(), dev) {
                    out.special.push(name);
                    continue;
                }
                NodeKind::Dir
            } else if ft.is_file() {
                NodeKind::File
            } else if ft.is_symlink() {
                NodeKind::Symlink
            } else {
                out.special.push(name); // sockets, FIFOs, devices
                continue;
            };
            let stat = if kind == NodeKind::Dir { None } else { entry.metadata().ok().as_ref().and_then(leaf_metadata) };
            both.push((DirEntry { name, kind }, stat));
        }
        both.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        (out.entries, out.stats) = both.into_iter().unzip();
        out.special.sort();
        out.unrepresentable.sort();
        Ok(out)
    }

    fn special_at(&self, path: &VPath) -> Result<Option<&'static str>> {
        let full = self.full_path(path);
        match fs::symlink_metadata(&full) {
            Ok(m) if m.file_type().is_symlink() => Ok(Some("a symlink")),
            Ok(m) if m.is_dir() && !path.is_root() && mounted_workspace(&full, full.parent().and_then(device_of)) => {
                Ok(Some("a mount of a Veil workspace"))
            }
            Ok(m) if m.is_file() || m.is_dir() => Ok(None),
            Ok(_) => Ok(Some("neither a file nor a directory")),
            Err(e) if is_missing(&e) => Ok(None),
            Err(e) => Err(io_err(&full, e)),
        }
    }

    fn metadata(&self, path: &VPath) -> Result<Option<Metadata>> {
        let full = self.full_path(path);
        match fs::symlink_metadata(&full) {
            Ok(m) if m.is_dir() => Ok(Some(Metadata::unstamped(NodeKind::Dir, 0, false))),
            Ok(m) => Ok(leaf_metadata(&m)),
            Err(e) if is_missing(&e) => Ok(None),
            Err(e) => Err(io_err(&full, e)),
        }
    }

    fn name_folding(&self) -> NameFolding {
        let mut cached = self.folding.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = *cached {
            return f;
        }
        let (folding, definite) = probe_folding(&self.root);
        if definite {
            *cached = Some(folding);
        }
        folding
    }

    fn stat_clock(&self) -> Option<StatClock> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some(StatClock {
            now: i64::try_from(now.as_nanos()).ok()?,
            exact: false,
        })
    }

    #[allow(unused_variables)]
    fn set_executable(&self, path: &VPath, executable: bool) -> Result<()> {
        #[cfg(unix)]
        let new_mode = |mode: u32| if executable { mode | ((mode & 0o444) >> 2) } else { mode & !0o111 };
        #[cfg(unix)]
        if !Self::own_path(path) && !path.is_root() {
            use std::os::unix::fs::PermissionsExt;
            let full = self.full_path(path);
            let Some(dir) = self.read_parent(path)? else {
                return Err(VeilError::NotFound(full.display().to_string()));
            };
            let f = dir.open_file(path.file_name(), libc::O_RDONLY | libc::O_NONBLOCK, 0).map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => VeilError::InvalidPath(format!("{path} is a symlink")),
                _ => read_err(&full, e),
            })?;
            let mode = f.metadata().map_err(|e| io_err(&full, e))?.permissions().mode();
            let new = new_mode(mode);
            if new != mode {
                f.set_permissions(fs::Permissions::from_mode(new)).map_err(|e| io_err(&full, e))?;
            }
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let full = self.full_path(path);
            let m = fs::metadata(&full).map_err(|e| io_err(&full, e))?;
            let mode = m.permissions().mode();
            let new = new_mode(mode);
            if new != mode {
                fs::set_permissions(&full, fs::Permissions::from_mode(new)).map_err(|e| io_err(&full, e))?;
            }
        }
        Ok(())
    }
}

/// Environment override for [`probe_folding`]: `exact`, `case`, `unicode`, `macos` (both) or `auto`. Lets Linux users and CI check that a tree checks out on a macOS volume, and works around a wrong probe.
pub const FOLDING_ENV: &str = "VEIL_FS_FOLDING";

/// Parse a [`FOLDING_ENV`] value; `None` for `auto` and unknown values.
pub fn parse_folding(v: &str) -> Option<NameFolding> {
    let (case_insensitive, unicode_insensitive) = match v.trim().to_ascii_lowercase().as_str() {
        "exact" | "none" | "sensitive" => (false, false),
        "case" => (true, false),
        "unicode" => (false, true),
        "macos" | "case,unicode" | "unicode,case" | "all" => (true, true),
        _ => return None,
    };
    Some(NameFolding {
        case_insensitive,
        unicode_insensitive,
    })
}

/// How the filesystem holding `root` compares names, and whether that answer is definite (worth caching).
pub fn probe_folding(root: &Path) -> (NameFolding, bool) {
    if let Some(f) = std::env::var(FOLDING_ENV).ok().as_deref().and_then(parse_folding) {
        return (f, true);
    }
    let (case_insensitive, definite) = match probe_case_insensitive(root) {
        Some(ci) => (ci, true),
        None => (cfg!(target_os = "macos"), false),
    };
    (
        NameFolding {
            case_insensitive,
            unicode_insensitive: cfg!(target_os = "macos"),
        },
        definite,
    )
}

fn probe_case_insensitive(root: &Path) -> Option<bool> {
    for entry in fs::read_dir(root).ok()?.flatten().take(256) {
        let Ok(name) = entry.file_name().into_string() else { continue };
        let swapped: String = name
            .chars()
            .map(|c| match c {
                'a'..='z' => c.to_ascii_uppercase(),
                'A'..='Z' => c.to_ascii_lowercase(),
                c => c,
            })
            .collect();
        if swapped == name {
            continue;
        }
        let Ok(original) = fs::symlink_metadata(root.join(&name)) else { continue };
        match fs::symlink_metadata(root.join(&swapped)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(false),
            Err(_) => continue,
            Ok(alias) if !same_file(&original, &alias) => return Some(false),
            Ok(_) => {}
        }
        // Two independently listed hard links can share the same inode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if original.is_dir() || original.nlink() == 1 {
                return Some(true);
            }
        }
        for entry in fs::read_dir(root).ok()? {
            if entry.ok()?.file_name() == std::ffi::OsStr::new(&swapped) {
                return Some(false);
            }
        }
        return Some(true);
    }
    None
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_creation_retries_without_owning_the_collision() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        fs::write(&existing, b"other writer").unwrap();
        let free = dir.path().join("free");
        let mut names = [existing.clone(), free.clone()].into_iter();
        let (temp, mut file) = create_temp(|| names.next().unwrap(), |p| create_new_file(p, None)).unwrap();
        file.write_all(b"mine").unwrap();
        assert_eq!(temp, free);
        assert_eq!(fs::read(&existing).unwrap(), b"other writer");
        let err = create_temp(|| existing.clone(), |p| create_new_file(p, None)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing).unwrap(), b"other writer");
    }

    #[test]
    fn zero_length_range_may_start_at_eof_but_not_beyond_it() {
        let dir = tempfile::tempdir().unwrap();
        let fs = DiskBackend::new(dir.path());
        let path = VPath::new("x").unwrap();
        fs.write(&path, b"x").unwrap();
        assert!(fs.read_range(&path, 1, 0).unwrap().is_empty());
        assert!(matches!(fs.read_range(&path, 2, 0), Err(VeilError::Io { source, .. }) if source.kind() == io::ErrorKind::UnexpectedEof));
    }

    #[cfg(unix)]
    #[test]
    fn first_durable_write_creates_relative_root() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let root = PathBuf::from(dir.path().file_name().unwrap());
        fs::remove_dir(&root).unwrap();
        let fs = DiskBackend::new(root);
        let path = VPath::new("x").unwrap();
        fs.write(&path, b"x").unwrap();
        assert_eq!(fs.read(&path).unwrap(), b"x");
    }

    #[cfg(unix)]
    #[test]
    fn case_distinct_hard_links_are_not_folding() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("a"), b"x").unwrap();
        match fs::hard_link(root.join("a"), root.join("A")) {
            Ok(()) => assert_eq!(probe_case_insensitive(root), Some(false)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => assert_eq!(probe_case_insensitive(root), Some(true)),
            Err(e) => panic!("cannot make a hard link: {e}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_through_link_accepts_the_largest_limit() {
        let dir = tempfile::tempdir().unwrap();
        let fs = DiskBackend::new(dir.path());
        fs.write(&VPath::new("file").unwrap(), b"x").unwrap();
        let link = VPath::new("link").unwrap();
        fs.write_link(&link, b"file").unwrap();
        assert_eq!(fs.read_through_link(&link, u64::MAX).unwrap().unwrap().1, b"x");
        assert!(fs.read_through_link(&link, 0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn recursive_removal_preserves_raw_names_and_never_follows_links() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let dir = tempfile::tempdir().unwrap();
        let raw = std::ffi::OsStr::from_bytes(b"x\xff");
        let child = dir.path().join("tree").join(raw);
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join(raw), b"remove").unwrap();
        fs::write(dir.path().join("keep"), b"keep").unwrap();
        symlink(dir.path(), child.join("link")).unwrap();
        let fs = DiskBackend::new(dir.path());
        fs.remove_dir_all(&VPath::new("tree").unwrap()).unwrap();
        assert!(!dir.path().join("tree").exists());
        assert_eq!(fs.read(&VPath::new("keep").unwrap()).unwrap(), b"keep");
    }
}
