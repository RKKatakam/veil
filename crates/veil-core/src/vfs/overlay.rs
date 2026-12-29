use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, RwLock},
};

use super::{walk_leaves, DirEntry, MemoryBackend, Metadata, NodeKind, StorageBackend};
use crate::{
    error::{Result, VeilError},
    id::ObjectId,
    vpath::VPath,
};

/// Copy-on-write layer over an immutable lower backend.
#[derive(Debug)]
pub struct OverlayBackend {
    lower: Arc<dyn StorageBackend>,
    upper: Arc<dyn StorageBackend>,
    whiteouts: RwLock<BTreeSet<VPath>>,
}

/// Summary of what an overlay changed relative to its lower layer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OverlayChanges {
    pub written: Vec<VPath>,
    pub removed: Vec<VPath>,
}

impl OverlayBackend {
    pub fn new(lower: Arc<dyn StorageBackend>) -> Self {
        Self::with_upper(lower, Arc::new(MemoryBackend::new()), [])
    }

    /// An overlay whose upper layer is `upper` (which must not be written by anyone else meanwhile) and whose lower layer is already hidden at `whiteouts`: reopening an overlay that was persisted.
    pub fn with_upper(
        lower: Arc<dyn StorageBackend>,
        upper: Arc<dyn StorageBackend>,
        whiteouts: impl IntoIterator<Item = VPath>,
    ) -> Self {
        OverlayBackend {
            lower,
            upper,
            whiteouts: RwLock::new(whiteouts.into_iter().collect()),
        }
    }

    pub fn lower(&self) -> &Arc<dyn StorageBackend> {
        &self.lower
    }

    /// The upper (written) layer.
    pub fn upper(&self) -> &Arc<dyn StorageBackend> {
        &self.upper
    }

    /// The paths hidden from the lower layer (each hides its subtree).
    pub fn whiteouts(&self) -> Vec<VPath> {
        self.whiteouts.read().unwrap().iter().cloned().collect()
    }

    /// Is `path` hidden from the lower layer, by a whiteout on it or on one of its ancestors?
    pub fn is_whited_out(&self, path: &VPath) -> bool {
        let w = self.whiteouts.read().unwrap();
        !w.is_empty() && (w.contains(&VPath::root()) || w.contains(path) || path.ancestors().iter().any(|a| w.contains(a)))
    }

    /// Stop hiding the lower layer at `path` (only that whiteout; one on an ancestor still hides it).
    pub fn remove_whiteout(&self, path: &VPath) -> bool {
        self.whiteouts.write().unwrap().remove(path)
    }

    /// Best-effort compatibility summary. An unreadable upper layer yields no
    /// written paths. Use [`Self::try_changes`] when completeness matters.
    pub fn changes(&self) -> OverlayChanges {
        self.try_changes().unwrap_or_else(|_| OverlayChanges { written: Vec::new(), removed: self.whiteouts() })
    }

    /// Summarise the changes, returning any error walking the upper layer.
    pub fn try_changes(&self) -> Result<OverlayChanges> {
        Ok(OverlayChanges {
            written: walk_leaves(&*self.upper, &VPath::root(), &|_| false)?.into_iter().map(|(p, _)| p).collect(),
            removed: self.whiteouts(),
        })
    }

    fn upper_absent(&self, path: &VPath) -> bool {
        if path.is_root() {
            return self.upper.list_dir(path).is_ok_and(|l| l.is_empty());
        }
        matches!(self.upper.metadata(path), Ok(None))
    }

    fn whiteout_under(&self, path: &VPath) -> bool {
        let w = self.whiteouts.read().unwrap();
        if path.is_root() {
            return !w.is_empty();
        }
        let prefix = path.child_prefix();
        w.contains(path)
            || w
                .range(VPath::from_raw(prefix.clone())..)
                .next()
                .is_some_and(|k| k.as_str().starts_with(&prefix))
    }

    fn lower_meta(&self, path: &VPath) -> Result<Option<Metadata>> {
        if self.is_whited_out(path) {
            return Ok(None);
        }
        self.lower.metadata(path)
    }

    /// Validate a write and return the lower entry whose mode a plain write
    /// should inherit on copy-up. Upper entries completely shadow the lower.
    fn prepare_write(&self, path: &VPath) -> Result<Option<Metadata>> {
        if path.is_root() {
            return Err(VeilError::InvalidPath("cannot write to the root".into()));
        }
        let upper = self.upper.metadata(path)?;
        let lower = if upper.is_none() { self.lower_meta(path)? } else { None };
        if upper.as_ref().or(lower.as_ref()).is_some_and(|m| m.kind == NodeKind::Dir) {
            return Err(VeilError::InvalidPath(format!("{path} is a directory")));
        }
        self.check_parents(path)?;
        Ok(lower)
    }

    fn check_parents(&self, path: &VPath) -> Result<()> {
        for anc in path.ancestors() {
            let kind = match self.upper.metadata(&anc)? {
                Some(m) => Some(m.kind),
                None => self.lower_meta(&anc)?.map(|m| m.kind),
            };
            match kind {
                Some(NodeKind::File) => return Err(VeilError::InvalidPath(format!("{anc} is a file, not a directory"))),
                Some(NodeKind::Symlink) => {
                    return Err(VeilError::InvalidPath(format!("refusing to write below {anc}: it is a symbolic link")))
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl StorageBackend for OverlayBackend {
    fn kind(&self) -> &'static str {
        "overlay"
    }

    fn read(&self, path: &VPath) -> Result<Vec<u8>> {
        if let Some(m) = self.upper.metadata(path)? {
            return match m.kind {
                NodeKind::File => self.upper.read(path),
                NodeKind::Dir if !path.is_root() => Err(VeilError::InvalidPath(format!("{path} is a directory"))),
                NodeKind::Dir => self.lower.read(path),
                NodeKind::Symlink => Err(VeilError::NotFound(path.to_string())),
            };
        }
        if self.is_whited_out(path) {
            return Err(VeilError::NotFound(path.to_string()));
        }
        self.lower.read(path)
    }

    fn read_link(&self, path: &VPath) -> Result<Vec<u8>> {
        if let Some(m) = self.upper.metadata(path)? {
            if m.kind == NodeKind::Symlink {
                return self.upper.read_link(path);
            }
            if !path.is_root() {
                return Err(VeilError::InvalidPath(format!("{path} is not a symlink")));
            }
        }
        if self.is_whited_out(path) {
            return Err(VeilError::NotFound(path.to_string()));
        }
        self.lower.read_link(path)
    }

    fn write_link(&self, path: &VPath, target: &[u8]) -> Result<()> {
        self.prepare_write(path)?;
        self.upper.write_link(path, target)
    }

    fn supports_links(&self) -> bool {
        self.upper.supports_links()
    }

    fn special_at(&self, path: &VPath) -> Result<Option<&'static str>> {
        if self.upper.metadata(path)?.is_some() {
            return self.upper.special_at(path);
        }
        if self.is_whited_out(path) {
            return Ok(None);
        }
        self.lower.special_at(path)
    }

    fn write(&self, path: &VPath, data: &[u8]) -> Result<()> {
        let lower = self.prepare_write(path)?;
        let inherit = lower.is_some_and(|m| m.executable) && self.upper.metadata(path)?.is_none();
        self.upper.write(path, data)?;
        if inherit {
            self.upper.set_executable(path, true)?;
        }
        Ok(())
    }

    fn write_secret(&self, path: &VPath, data: &[u8], executable: bool) -> Result<()> {
        self.prepare_write(path)?;
        self.upper.write_secret(path, data, executable)
    }

    fn create_new(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        if self.metadata(path)?.is_some() {
            return Ok(false);
        }
        self.check_parents(path)?;
        self.upper.create_new(path, data)
    }

    fn create_new_secret(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        if self.metadata(path)?.is_some() {
            return Ok(false);
        }
        self.check_parents(path)?;
        self.upper.create_new_secret(path, data)
    }

    fn remove_file(&self, path: &VPath) -> Result<()> {
        let lower = self.lower_meta(path)?;
        if self.upper.metadata(path)?.as_ref().or(lower.as_ref()).is_some_and(|m| m.kind == NodeKind::Dir) {
            return Err(VeilError::InvalidPath(format!("{path} is a directory")));
        }
        self.upper.remove_file(path)?;
        if lower.is_some() {
            self.whiteouts.write().unwrap().insert(path.clone());
        }
        Ok(())
    }

    fn remove_dir_all(&self, path: &VPath) -> Result<()> {
        self.upper.remove_dir_all(path)?;
        if self.lower_meta(path)?.is_some() {
            self.whiteouts.write().unwrap().insert(path.clone());
        }
        Ok(())
    }

    fn create_dir_all(&self, path: &VPath) -> Result<()> {
        if path.is_root() {
            return Ok(());
        }
        self.check_parents(path)?;
        if self.upper.metadata(path)?.is_none() && self.lower_meta(path)?.is_some_and(|m| m.kind != NodeKind::Dir) {
            return Err(VeilError::InvalidPath(format!("{path} is not a directory")));
        }
        self.upper.create_dir_all(path)
    }

    fn list_dir(&self, path: &VPath) -> Result<Vec<DirEntry>> {
        match self.metadata(path)? {
            None => return Err(VeilError::NotFound(path.to_string())),
            Some(m) if m.kind != NodeKind::Dir => return Err(VeilError::InvalidPath(format!("{path} is not a directory"))),
            _ => {}
        }
        let mut merged: BTreeMap<String, NodeKind> = BTreeMap::new();
        if self.upper.metadata(path)?.is_some_and(|m| m.kind == NodeKind::Dir) {
            for e in self.upper.list_dir(path)? {
                merged.insert(e.name, e.kind);
            }
        }
        if self.lower_meta(path)?.is_some_and(|m| m.kind == NodeKind::Dir) {
            let w = self.whiteouts.read().unwrap();
            for e in self.lower.list_dir(path)? {
                if !w.contains(&path.join(&e.name)) {
                    merged.entry(e.name).or_insert(e.kind);
                }
            }
        }
        Ok(merged.into_iter().map(|(name, kind)| DirEntry { name, kind }).collect())
    }

    fn metadata(&self, path: &VPath) -> Result<Option<Metadata>> {
        let m = if path.is_root() {
            self.upper.metadata(path)?
        } else {
            match self.upper.metadata(path)? {
                Some(m) => Some(m),
                None => self.lower_meta(path)?,
            }
        };
        Ok(m.map(|m| Metadata::unstamped(m.kind, m.len, m.executable)))
    }

    fn set_executable(&self, path: &VPath, executable: bool) -> Result<()> {
        if self.upper.metadata(path)?.is_none() {
            let data = self.read(path)?;
            self.check_parents(path)?;
            self.upper.write(path, &data)?;
        }
        self.upper.set_executable(path, executable)
    }

    fn known_id(&self, path: &VPath) -> Option<ObjectId> {
        if !self.upper_absent(path) || self.whiteout_under(path) || self.is_whited_out(path) {
            return None;
        }
        self.lower.known_id(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> VPath {
        VPath::new(s).unwrap()
    }

    #[test]
    fn exclusive_creation_and_mode_on_copy_up() {
        let lower = Arc::new(MemoryBackend::from_files([("x", &b"lower"[..])]).unwrap());
        lower.set_executable(&p("x"), true).unwrap();
        let o = OverlayBackend::new(lower);
        assert!(!o.create_new(&p("x"), b"ignored").unwrap());
        assert!(o.create_new_secret(&p("x/bad"), b"ignored").is_err());
        o.write(&p("x"), b"plain").unwrap();
        assert!(o.metadata(&p("x")).unwrap().unwrap().executable);
        o.write_secret_staged(&p("x"), b"secret", false).unwrap();
        assert!(!o.metadata(&p("x")).unwrap().unwrap().executable);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            let plain = s.spawn(|| {
                start.wait();
                o.create_new(&p("new"), b"plain").unwrap()
            });
            start.wait();
            let secret = o.create_new_secret(&p("new"), b"secret").unwrap();
            assert_ne!(plain.join().unwrap(), secret);
            assert_eq!(o.read(&p("new")).unwrap(), if secret { &b"secret"[..] } else { b"plain" });
        });
        assert_eq!(o.try_changes().unwrap().written, [p("new"), p("x")]);
    }

    #[test]
    fn root_whiteout_applies_to_descendants_after_reopening() {
        let lower = Arc::new(MemoryBackend::from_files([("d/x", &b"lower"[..])]).unwrap());
        lower.write_link(&p("link"), b"d/x").unwrap();
        let o = OverlayBackend::new(lower.clone());
        assert!(o.remove_file(&p("d")).is_err());
        assert_eq!(o.read(&p("d/x")).unwrap(), b"lower");
        o.remove_dir_all(&VPath::root()).unwrap();
        let reopened = OverlayBackend::with_upper(lower, o.upper().clone(), o.whiteouts());
        for overlay in [&o, &reopened] {
            assert!(overlay.list_dir(&VPath::root()).unwrap().is_empty());
            assert!(overlay.is_whited_out(&p("d/x")));
            assert_eq!(overlay.read_opt(&p("d/x")).unwrap(), None);
            assert_eq!(overlay.metadata(&p("d")).unwrap(), None);
            assert!(overlay.read_link(&p("link")).unwrap_err().is_not_found());
        }
        reopened.write(&p("d/x"), b"upper").unwrap();
        assert_eq!(reopened.read(&p("d/x")).unwrap(), b"upper");
    }

    #[test]
    fn unreadable_layers_do_not_hide_errors_or_block_upper_writes() {
        use crate::{object::{Tree, TreeEntry}, tree::TreeView};
        let repo = crate::Repo::init_bare(Arc::new(MemoryBackend::new())).unwrap();
        let store = repo.store();
        let mut tree = Tree::default();
        tree.insert(TreeEntry::dir("x", store.empty_tree().unwrap()));
        let lower = Arc::new(TreeView::new(store.clone(), store.put_tree(&tree).unwrap()));
        let missing = Arc::new(TreeView::new(store.clone(), ObjectId::hash(b"missing tree")));
        let o = OverlayBackend::with_upper(lower.clone(), missing.clone(), []);
        for path in [VPath::root(), p("x")] {
            assert!(lower.known_id(&path).is_some());
            assert_eq!(o.known_id(&path), None);
        }
        assert!(o.try_changes().is_err());
        let upper = Arc::new(MemoryBackend::from_files([("x", &b"upper"[..])]).unwrap());
        let o = OverlayBackend::with_upper(missing, upper, []);
        o.write(&p("x"), b"plain").unwrap();
        o.write_secret(&p("x"), b"secret", false).unwrap();
        assert_eq!(o.read(&p("x")).unwrap(), b"secret");
    }

    #[test]
    fn copy_on_write() {
        let lower = Arc::new(
            MemoryBackend::from_files([("a/x", &b"1"[..]), ("a/y", b"2"), ("b", b"3")]).unwrap(),
        );
        let o = OverlayBackend::new(lower.clone());
        o.write(&p("a/x"), b"changed").unwrap();
        o.remove_file(&p("a/y")).unwrap();
        o.write(&p("c/new"), b"4").unwrap();
        assert_eq!(o.read(&p("a/x")).unwrap(), b"changed");
        assert_eq!(o.read_opt(&p("a/y")).unwrap(), None);
        assert_eq!(lower.read(&p("a/y")).unwrap(), b"2", "lower untouched");
        let root: Vec<_> = o.list_dir(&VPath::root()).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(root, vec!["a", "b", "c"]);
        let a: Vec<_> = o.list_dir(&p("a")).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(a, vec!["x"]);

        assert!(o.write(&p("b/inner"), b"5").is_err());
        assert!(o.create_dir_all(&p("b")).is_err());
        assert!(o.create_dir_all(&p("b/inner")).is_err());
        assert_eq!(o.read(&p("b")).unwrap(), b"3", "the file survives");
        o.remove_file(&p("b")).unwrap();
        o.write(&p("b/inner"), b"5").unwrap();
        assert_eq!(o.metadata(&p("b")).unwrap().unwrap().kind, NodeKind::Dir);
        assert_eq!(o.read(&p("b/inner")).unwrap(), b"5");

        o.remove_dir_all(&p("a")).unwrap();
        o.write(&p("a/z"), b"6").unwrap();
        let a: Vec<_> = o.list_dir(&p("a")).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(a, vec!["z"]);
    }
}
