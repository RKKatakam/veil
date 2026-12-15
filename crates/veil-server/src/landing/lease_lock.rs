//! The landing lease's liveness lock (BUG-1970, cause 2; `docs/HUB.md` §13.32 item 13).

use sqlx::{Connection, PgConnection, PgPool};

/// The lease lock's key: the branch's (a hash) and the epoch's low 31 bits. Two-integer advisory keys are a space apart from every one-`bigint` key the server takes (derive, pack GC, migrations, the review gate).
pub(crate) fn key(project: i64, branch: &str, epoch: i64) -> (i32, i32) {
    (branch_key(project, branch), epoch_key(epoch))
}

/// The branch's half of the key: stable across releases and processes (a hash that changed would take every live holder's lease over).
pub(super) fn branch_key(project: i64, branch: &str) -> i32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veil landing lease lock\0");
    h.update(&project.to_le_bytes());
    h.update(branch.as_bytes());
    i32::from_le_bytes(h.finalize().as_bytes()[..4].try_into().expect("4 bytes"))
}

fn epoch_key(epoch: i64) -> i32 {
    (epoch & 0x7fff_ffff) as i32
}

const LOCK_SHARDS: usize = 8;

/// This server's sharded connections holding the locks of the leases it holds.
pub(crate) struct Session {
    conns: Vec<tokio::sync::Mutex<Option<PgConnection>>>,
    /// Its `application_name`: `APPLICATION_NAME` and the lease holder.
    name: String,
}

/// The lock session's `application_name`, before the holder's name.
pub const APPLICATION_NAME: &str = "veil-landing-leases";

impl Session {
    pub(super) fn new(holder: &str) -> Session {
        Session {
            conns: (0..LOCK_SHARDS).map(|_| Default::default()).collect(),
            name: format!("{APPLICATION_NAME} {holder}"),
        }
    }

    fn shard(&self, k1: i32) -> &tokio::sync::Mutex<Option<PgConnection>> {
        &self.conns[(k1 as u32 as usize) % self.conns.len()]
    }

    /// Take the lock of `epoch` of the branch's lease, without waiting: whether it is held now. A failed statement closes that shard's session (its locks go with it, and the leases they kept may be taken over).
    pub(super) async fn lock(&self, db: &PgPool, project: i64, branch: &str, epoch: i64) -> bool {
        self.run(db, "SELECT pg_try_advisory_lock($1, $2)", key(project, branch, epoch)).await
    }

    /// Let the lock of `epoch` go (the lease is given up or was lost).
    pub(super) async fn unlock(&self, db: &PgPool, project: i64, branch: &str, epoch: i64) {
        self.run(db, "SELECT pg_advisory_unlock($1, $2)", key(project, branch, epoch)).await;
    }

    async fn run(&self, db: &PgPool, sql: &str, (k1, k2): (i32, i32)) -> bool {
        let mut s = self.shard(k1).lock().await;
        let r = tokio::time::timeout(SESSION_WAIT, async {
            if s.is_none() {
                let opts = (*db.connect_options()).clone().application_name(&self.name);
                *s = Some(PgConnection::connect_with(&opts).await?);
            }
            sqlx::query_scalar::<_, bool>(sql).bind(k1).bind(k2).fetch_one(s.as_mut().expect("opened")).await
        })
        .await;
        match r {
            Ok(Ok(v)) => v,
            failed => {
                eprintln!("veil-server: the landing leases' lock session failed: {failed:?}");
                *s = None;
                false
            }
        }
    }
}

const SESSION_WAIT: std::time::Duration = crate::db::LOCK_TIMEOUT;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_stable_and_per_branch_and_epoch() {
        assert_eq!(key(7, "main", 3), (branch_key(7, "main"), 3));
        assert_eq!(branch_key(7, "main"), branch_key(7, "main"));
        assert_ne!(branch_key(7, "main"), branch_key(8, "main"));
        assert_ne!(branch_key(7, "main"), branch_key(7, "dev"));
        assert_eq!(epoch_key(1 << 31), 0);
        assert_eq!(epoch_key((1 << 31) + 5), 5);
        assert_eq!(epoch_key(i64::MAX), i32::MAX);
        assert_eq!(branch_key(7, "main"), 397_569_646);
    }
}
