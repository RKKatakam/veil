//! The review gate of a project (BUG-1886, BUG-2061, BUG-2110, BUG-2111).

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use sqlx::{PgConnection, PgPool};

use crate::error::Result;

const REVIEW_GATE_BASE: i64 = 0x7665_696c_7276_6774; // "veilrvgt"
fn writer_key(id: i64) -> i64 {
    -id
}
const STALE_MS: i64 = 2_000;
const WAIT_AT_MOST: Duration = Duration::from_secs(1);
const ANNOUNCE_WAIT: Duration = Duration::from_millis(100);

/// The writers' rows of one attempt of a `db::transaction`, deleted when it ends.
#[derive(Clone)]
pub(crate) struct Writers {
    db: PgPool,
    /// `(project, id)`.
    ids: Arc<Mutex<Vec<(i64, i64)>>>,
}

tokio::task_local! {
    static WRITERS: Writers;
}

impl Writers {
    fn take(&self) -> Vec<i64> {
        std::mem::take(&mut *self.ids.lock().unwrap_or_else(|e| e.into_inner())).into_iter().map(|(_, id)| id).collect()
    }
}

struct Leftover(Writers);

impl Drop for Leftover {
    fn drop(&mut self) {
        let ids = self.0.take();
        if let (false, Ok(rt)) = (ids.is_empty(), tokio::runtime::Handle::try_current()) {
            let db = self.0.db.clone();
            rt.spawn(async move {
                let _ = sqlx::query("DELETE FROM review_writers WHERE id = ANY($1)").bind(&ids).execute(&db).await;
            });
        }
    }
}

/// Run one attempt of a transaction (`fut`), then delete the rows of the writers it announced, whether it committed or not.
pub(crate) async fn scoped<F: std::future::Future>(db: &PgPool, fut: F) -> F::Output {
    let w = Leftover(Writers {
        db: db.clone(),
        ids: Arc::default(),
    });
    let r = WRITERS.scope(w.0.clone(), fut).await;
    let ids = w.0.take();
    if !ids.is_empty() {
        let _ = sqlx::query("DELETE FROM review_writers WHERE id = ANY($1)").bind(&ids).execute(db).await;
    }
    r
}

/// Take the review gate of `project` exclusively, for this transaction: announced first (a row committed on its own, on another connection of `db::transaction`'s pool, if one is free within `ANNOUNCE_WAIT`), so that no batch asks for the gate after it. Inside a `db::transaction` only (every writer is): outside one the gate is taken without the announcement.
pub(crate) async fn close_review_gate(c: &mut PgConnection, project: i64) -> Result<()> {
    let gate = REVIEW_GATE_BASE ^ project;
    let Ok(scope) = WRITERS.try_with(Clone::clone) else {
        debug_assert!(false, "the review gate taken outside a db::transaction");
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(gate).execute(&mut *c).await?;
        return Ok(());
    };
    let known = scope.ids.lock().unwrap().iter().find(|(p, _)| *p == project).map(|(_, id)| *id);
    let id = match known {
        Some(id) => id,
        None => {
            let Ok(conn) = tokio::time::timeout(ANNOUNCE_WAIT, scope.db.acquire()).await else {
                sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(gate).execute(&mut *c).await?;
                return Ok(());
            };
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO review_writers (project_id, since_ms) VALUES ($1, (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT) RETURNING id",
            )
            .bind(project)
            .fetch_one(&mut *conn?)
            .await?;
            scope.ids.lock().unwrap().push((project, id));
            id
        }
    };
    sqlx::query("SELECT pg_advisory_xact_lock($1), pg_advisory_xact_lock($2)")
        .bind(writer_key(id))
        .bind(gate)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Take the review gate of `project` shared, for this transaction, unless a writer is announced: then the gate is not taken and the answer is those writers' ids, to wait for ([`wait_review_writers`]) before the transaction runs again with `writers: false` (writers announced since wait for it). Both in one statement: a writer's row committed before it is seen.
pub async fn share_review_gate(c: &mut PgConnection, project: i64, writers: bool) -> Result<Vec<i64>> {
    let gate = REVIEW_GATE_BASE ^ project;
    if !writers {
        sqlx::query("SELECT pg_advisory_xact_lock_shared($1)").bind(gate).execute(&mut *c).await?;
        return Ok(Vec::new());
    }
    let (ids, _): (Vec<i64>, Option<String>) = sqlx::query_as(
        "WITH w AS (SELECT COALESCE(array_agg(id), '{}') AS ids FROM review_writers WHERE project_id = $2) \
         SELECT w.ids, CASE WHEN cardinality(w.ids) = 0 THEN pg_advisory_xact_lock_shared($1)::text END FROM w",
    )
    .bind(gate)
    .bind(project)
    .fetch_one(&mut *c)
    .await?;
    Ok(ids)
}

/// Wait, outside any transaction, until the writers `ids` of `project` are gone (at most `WAIT_AT_MOST`), removing those that went away.
pub async fn wait_review_writers(db: &PgPool, project: i64, ids: &[i64]) -> Result<()> {
    let until = tokio::time::Instant::now() + WAIT_AT_MOST;
    let mut pause = Duration::from_millis(1);
    loop {
        let left: Vec<(i64, bool)> = sqlx::query_as(
            "SELECT id, since_ms < (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT - $3 FROM review_writers \
             WHERE project_id = $1 AND id = ANY($2)",
        )
        .bind(project)
        .bind(ids)
        .bind(STALE_MS)
        .fetch_all(db)
        .await?;
        if left.is_empty() {
            return Ok(());
        }
        for (id, _) in left.iter().filter(|(_, stale)| *stale) {
            let mut tx = db.begin().await?;
            let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(writer_key(*id)).fetch_one(&mut *tx).await?;
            if free {
                sqlx::query("DELETE FROM review_writers WHERE id = $1").bind(id).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        if tokio::time::Instant::now() >= until {
            return Ok(());
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_millis(8));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_writers_key_is_no_projects_review_gate() {
        for id in (1..=1_000_000).chain([1 << 31, 1 << 40, i64::MAX]) {
            let key = writer_key(id);
            let project = key ^ REVIEW_GATE_BASE;
            assert!(project < 0, "writer {id}'s key is project {project}'s review gate");
            assert!(key < 0, "writer {id}'s key {key} may be another lock's");
        }
    }
}
