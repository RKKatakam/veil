//! The server's side of the regional caches: `POST /v1/cache/epochs`, the access-epoch feed they poll.

use std::collections::BTreeMap;

use axum::{body::Bytes, extract::State, http::HeaderMap, Json};
use serde::{Deserialize, Serialize};

use crate::{
    error::{Error, Result},
    HubState,
};

/// The header that carries the caches' token.
pub const TOKEN_HEADER: &str = "veil-cache-token";
/// Most keys (projects and devices together) one request names; a cache with more asks in several requests.
pub const FEED_KEYS: usize = 50_000;

/// `POST /v1/cache/epochs`: the keys whose epochs the cache relies on.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedRequest {
    /// Project names, as grants name them.
    #[serde(default)]
    pub projects: Vec<String>,
    /// Devices' Ed25519 keys (hex), as grants name them.
    #[serde(default)]
    pub devices: Vec<String>,
}

/// The answer: each project's epoch, and each device's person's epoch. A key left out has no grant that holds (no such project; a device removed or pending).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FeedAnswer {
    /// The server's grant key (hex).
    pub grant_key: String,
    pub projects: BTreeMap<String, i64>,
    pub devices: BTreeMap<String, i64>,
}

/// Load or create the caches' token in `data_dir` (`hub-cache-token`, 32 random bytes in hex, 0600); its hash. Servers sharing the data directory accept the same token.
pub fn load_token(data_dir: &std::path::Path) -> anyhow::Result<blake3::Hash> {
    let path = data_dir.join("hub-cache-token");
    if !path.try_exists()? {
        use std::io::Write;
        // Publish a fully written private file without replacing a concurrent winner.
        let mut tmp = tempfile::NamedTempFile::new_in(data_dir)?;
        tmp.write_all(hex::encode(veil_core::crypto::random_bytes::<32>()).as_bytes())?;
        tmp.as_file().sync_all()?;
        if let Err(e) = tmp.persist_noclobber(&path) {
            if e.error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(e.error.into());
            }
        }
    }
    let token = std::fs::read_to_string(&path)?;
    let token = token.trim();
    anyhow::ensure!(token.len() >= 32, "hub-cache-token must hold at least 32 characters");
    Ok(blake3::hash(token.as_bytes()))
}

/// `POST /v1/cache/epochs` (the caches' token only): the current epochs of the projects and devices named. Two statements of index lookups, whatever the number of keys.
pub async fn epochs(State(hub): State<HubState>, headers: HeaderMap, body: Bytes) -> Result<Json<FeedAnswer>> {
    let token = headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(|t| blake3::hash(t.trim().as_bytes()));
    if token != Some(hub.cache_token) {
        return Err(Error::unauthorized("this route is for the server's regional caches"));
    }
    let req: FeedRequest = serde_json::from_slice(&body).map_err(|e| Error::bad_request(format!("invalid feed request: {e}")))?;
    if req.projects.len() + req.devices.len() > FEED_KEYS {
        return Err(Error::bad_request(format!("at most {FEED_KEYS} keys per request")));
    }
    let projects: Vec<(String, i64)> = sqlx::query_as(
        "SELECT p.name, COALESCE(e.epoch, 0) FROM projects p \
         LEFT JOIN access_epochs e ON e.project_id = p.id AND e.person_id = 0 WHERE p.name = ANY($1)",
    )
    .bind(&req.projects)
    .fetch_all(&hub.db)
    .await?;
    let devices: Vec<(String, i64)> = sqlx::query_as(
        "SELECT d.signing_key, COALESCE(e.epoch, 0) FROM devices d \
         LEFT JOIN access_epochs e ON e.project_id = 0 AND e.person_id = d.person_id \
         WHERE d.signing_key = ANY($1) AND d.removed_at IS NULL AND NOT d.pending",
    )
    .bind(&req.devices)
    .fetch_all(&hub.db)
    .await?;
    Ok(Json(FeedAnswer {
        grant_key: hub.grants.key_hex().to_string(),
        projects: projects.into_iter().collect(),
        devices: devices.into_iter().collect(),
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn concurrent_starts_share_one_complete_cache_token() {
        let d = tempfile::tempdir().unwrap();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let starts: Vec<_> = (0..8).map(|_| scope.spawn(|| {
                barrier.wait();
                super::load_token(d.path()).unwrap()
            })).collect();
            let hashes: Vec<_> = starts.into_iter().map(|t| t.join().unwrap()).collect();
            let path = d.path().join("hub-cache-token");
            let token = std::fs::read(&path).unwrap();
            assert_eq!(token.len(), 64);
            assert!(hashes.iter().all(|h| *h == blake3::hash(&token)));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            }
        });
    }
}
