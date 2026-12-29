//! The local vault: device-only, encrypted storage for secrets (`vl secret`) and backups of isolated files (`.env` & co).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    builder::BuildReport,
    crypto::{Envelope, Key},
    error::{Result, VeilError},
    identity::Identity,
    keychain::LOCAL_SCOPE,
    lock::RepoLock,
    repo::Repo,
    vfs::StorageBackend,
    vpath::VPath,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Isolated file path → hex-encoded content.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Backups of isolated files that are no longer in the working copy, kept for [`REMOVED_RETENTION_MS`] after they were first seen missing (`vl secret recover` writes one back). Whoever removed the file (the user, a tool, a checkout), the backup is the last copy of content that is in no snapshot, so it is not dropped at the next snapshot. Never injected into sandboxes: the file is gone from the working copy.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub removed: BTreeMap<String, RemovedFile>,
}

/// The backup of an isolated file that disappeared from the working copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedFile {
    /// Hex-encoded content.
    pub content: String,
    /// When a snapshot first found the file missing (ms since the epoch).
    pub removed_at: i64,
}

/// How long the backup of a vanished isolated file is kept: 30 days.
pub const REMOVED_RETENTION_MS: i64 = 30 * 24 * 3600 * 1000;

pub const VAULT_PATH: &str = ".veil/local/vault.sealed";

fn vault_path() -> VPath {
    VPath::new(VAULT_PATH).unwrap()
}

enum Stored {
    Absent,
    Open(VaultData),
    /// Present, but this identity's key does not open it.
    Unreadable,
}

fn unreadable() -> VeilError {
    VeilError::Crypto(format!(
        "the local vault ({VAULT_PATH}) cannot be opened with this identity's key: it was sealed by \
         another identity (was the identity replaced with `vl identity new --force`?) or is damaged. \
         Run `vl identity recover-vault` to re-key it from the previous identity, or delete the file \
         to start an empty vault"
    ))
}

impl Repo {
    fn local_key(&self) -> Result<Key> {
        self.keys().require(LOCAL_SCOPE)
    }

    fn vault_read(&self, key: &Key) -> Result<Stored> {
        let Some(raw) = self.backend.read_opt(&vault_path())? else {
            return Ok(Stored::Absent);
        };
        let Ok(plain) = Envelope::from_bytes(&raw).and_then(|e| e.open(key)) else {
            return Ok(Stored::Unreadable);
        };
        Ok(Stored::Open(serde_json::from_slice(&plain)?))
    }

    fn vault_write(&self, key: &Key, data: &VaultData) -> Result<()> {
        let env = Envelope::seal(key, LOCAL_SCOPE, &serde_json::to_vec(data)?, false)?;
        self.backend.write(&vault_path(), &env.to_bytes())
    }

    /// The vault's content (empty if there is none yet). Fails with an explanation if the vault was sealed by another identity.
    pub fn vault_load(&self) -> Result<VaultData> {
        self.vault_load_with_key(&self.local_key()?)
    }

    fn vault_load_with_key(&self, key: &Key) -> Result<VaultData> {
        match self.vault_read(key)? {
            Stored::Absent => Ok(VaultData::default()),
            Stored::Open(v) => Ok(v),
            Stored::Unreadable => Err(unreadable()),
        }
    }

    /// Whether a vault exists that this identity cannot open.
    pub fn vault_unreadable(&self) -> Result<bool> {
        let Ok(key) = self.local_key() else {
            return Ok(false);
        };
        Ok(matches!(self.vault_read(&key)?, Stored::Unreadable))
    }

    /// Replace the vault's content.
    pub fn vault_save(&self, data: &VaultData) -> Result<()> {
        let _lock = RepoLock::acquire_reentrant(self.backend.clone())?;
        self.vault_write(&self.local_key()?, data)
    }

    /// Read, modify and write the vault under the repository lock. The vault is only written if `f` changed it. Fails without calling `f` if the vault cannot be opened (it is never overwritten).
    pub fn vault_update<T>(&self, f: impl FnOnce(&mut VaultData) -> Result<T>) -> Result<T> {
        let _lock = RepoLock::acquire_reentrant(self.backend.clone())?;
        let key = self.local_key()?;
        let before = self.vault_load_with_key(&key)?;
        let mut vault = before.clone();
        let out = f(&mut vault)?;
        if vault != before {
            self.vault_write(&key, &vault)?;
        }
        Ok(out)
    }

    /// Re-seal a vault sealed by `previous` (an identity this one replaced) under the current identity. Returns `false`, changing nothing, if there is no vault, it already opens, or `previous` does not open it.
    pub fn vault_rekey(&self, previous: &Identity) -> Result<bool> {
        let _lock = RepoLock::acquire_reentrant(self.backend.clone())?;
        let key = self.local_key()?;
        if !matches!(self.vault_read(&key)?, Stored::Unreadable) {
            return Ok(false);
        }
        let Stored::Open(data) = self.vault_read(&previous.local_key(self.repo_id()))? else {
            return Ok(false);
        };
        self.vault_write(&key, &data)?;
        Ok(true)
    }

    /// Back up the paths in [`BuildReport::local_only`] for optional injection into virtual workspaces with `vl ws exec --with-isolated`. Removed files stay available for recovery only.
    pub fn capture_local_files(&self, fs: &dyn StorageBackend, report: &BuildReport) -> Result<bool> {
        if self.identity().is_none() {
            return Ok(false);
        }
        let local = report.local_only();
        let mut contents = BTreeMap::new();
        for p in &local {
            if let Some(data) = fs.read_opt(p)? {
                contents.insert(p.as_str().to_string(), hex::encode(data));
            }
        }
        let keep: std::collections::HashSet<&str> = local.iter().map(|p| p.as_str()).collect();
        let mut gone = std::collections::HashSet::new();
        let read = self.vault_read(&self.local_key()?)?;
        if let Stored::Open(v) = &read {
            for p in v.files.keys().filter(|p| !keep.contains(p.as_str())) {
                let vanished = match VPath::new(p) {
                    Ok(vp) => !fs.exists(&vp)?,
                    Err(_) => false,
                };
                if vanished {
                    gone.insert(p.clone());
                }
            }
        }
        let now = crate::now_millis();
        let apply = |vault: &mut VaultData| {
            let before = vault.clone();
            for (p, content) in std::mem::take(&mut vault.files) {
                if keep.contains(p.as_str()) {
                    vault.files.insert(p, content);
                } else if gone.contains(&p) {
                    vault.removed.insert(p, RemovedFile { content, removed_at: now });
                }
            }
            vault.removed.retain(|p, r| !keep.contains(p.as_str()) && now - r.removed_at < REMOVED_RETENTION_MS);
            vault.files.extend(contents.clone());
            *vault != before
        };
        let unchanged = match &read {
            Stored::Open(v) => !apply(&mut v.clone()),
            Stored::Absent => !apply(&mut VaultData::default()),
            Stored::Unreadable => return Ok(false),
        };
        if unchanged {
            return Ok(false);
        }
        let res = self.vault_update(|vault| Ok(apply(vault)));
        match res {
            Err(_) if self.vault_unreadable()? => Ok(false),
            r => r,
        }
    }

    /// Write the vault's backup of the isolated file `path` back into the working copy `fs` (the latest backup, or the one kept after the file vanished). Refuses if anything exists at `path`: a backup never overwrites. Returns whether there was a backup.
    pub fn vault_recover_file(&self, fs: &dyn StorageBackend, path: &VPath) -> Result<bool> {
        let vault = self.vault_load()?;
        let key = path.as_str();
        let Some(hexdata) = vault.files.get(key).or_else(|| vault.removed.get(key).map(|r| &r.content)) else {
            return Ok(false);
        };
        let exists = || VeilError::AlreadyExists(format!(
            "{key} exists in the working copy; move it away first (the backup never overwrites)"
        ));
        if fs.metadata(path)?.is_some() || crate::checkout::behind_special(fs, path)? {
            return Err(exists());
        }
        let data = hex::decode(hexdata).map_err(|e| VeilError::Corrupt(VAULT_PATH.into(), e.to_string()))?;
        if !fs.create_new_secret(path, &data)? {
            return Err(exists());
        }
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::{vfs::{DirEntry, Metadata}, MemoryBackend};

    /// One-shot storage faults for recovering a file, merging a ring and sealing a merge.
    #[derive(Debug, Default)]
    pub(crate) struct FaultBackend {
        inner: MemoryBackend,
        pub(crate) fail_read: Mutex<Option<VPath>>,
        pub(crate) fail_write: Mutex<Option<String>>,
        race: bool,
    }

    impl StorageBackend for FaultBackend {
        fn kind(&self) -> &'static str { self.inner.kind() }
        fn read(&self, path: &VPath) -> Result<Vec<u8>> {
            let mut fault = self.fail_read.lock().unwrap();
            if fault.as_ref() == Some(path) {
                *fault = None;
                return Err(VeilError::Io { path: path.to_string(), source: std::io::Error::other("read failed") });
            }
            self.inner.read(path)
        }
        fn write(&self, path: &VPath, data: &[u8]) -> Result<()> {
            let mut fault = self.fail_write.lock().unwrap();
            if fault.as_deref().is_some_and(|prefix| path.as_str().starts_with(prefix)) {
                *fault = None;
                return Err(VeilError::Io { path: path.to_string(), source: std::io::Error::other("write failed") });
            }
            self.inner.write(path, data)
        }
        fn create_new_secret(&self, path: &VPath, data: &[u8]) -> Result<bool> {
            if self.race {
                assert!(self.inner.create_new(path, b"editor")?);
            }
            self.inner.create_new_secret(path, data)
        }
        fn create_new(&self, path: &VPath, data: &[u8]) -> Result<bool> { self.inner.create_new(path, data) }
        fn remove_file(&self, path: &VPath) -> Result<()> { self.inner.remove_file(path) }
        fn remove_dir_all(&self, path: &VPath) -> Result<()> { self.inner.remove_dir_all(path) }
        fn create_dir_all(&self, path: &VPath) -> Result<()> { self.inner.create_dir_all(path) }
        fn list_dir(&self, path: &VPath) -> Result<Vec<DirEntry>> { self.inner.list_dir(path) }
        fn metadata(&self, path: &VPath) -> Result<Option<Metadata>> { self.inner.metadata(path) }
        fn set_executable(&self, path: &VPath, executable: bool) -> Result<()> { self.inner.set_executable(path, executable) }
    }

    #[test]
    fn recovery_preserves_a_file_created_after_lookup() {
        let repo = Repo::init(Arc::new(MemoryBackend::new()), Some(Identity::generate("alice")), "alice").unwrap();
        let path = VPath::new(".env").unwrap();
        repo.vault_update(|v| {
            v.files.insert(path.to_string(), hex::encode(b"backup"));
            Ok(())
        }).unwrap();
        let fs = FaultBackend { race: true, ..Default::default() };
        assert!(matches!(repo.vault_recover_file(&fs, &path), Err(VeilError::AlreadyExists(_))));
        assert_eq!(fs.read(&path).unwrap(), b"editor");
    }
}
