//! Metadata in PostgreSQL (development and CI) or YugabyteDB (production), with portable SQL only.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::Body,
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use sqlx::{postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}, ConnectOptions, Connection, PgConnection, PgPool};

use crate::error::{Error, Result};

/// The migrations, in order. Never change what one that shipped makes: add a new one. (Migrations 3, 11, 23, 24, 26, 28, 30, 35, 36 and 40 moved their indexes on tables that existed before them into an [`ONLINE_INDEXES`] section, BUG-2482: the same indexes, built online; the runner keeps no checksums, and a database that applied one never applies it again.)
pub const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "initial", include_str!("../migrations/0001_initial.sql")),
    (2, "device_vouches", include_str!("../migrations/0002_device_vouches.sql")),
    (3, "invites_and_key_sharing", include_str!("../migrations/0003_invites_and_key_sharing.sql")),
    (4, "derived", include_str!("../migrations/0004_derived.sql")),
    (5, "change_refs", include_str!("../migrations/0005_change_refs.sql")),
    (6, "access_epochs", include_str!("../migrations/0006_access_epochs.sql")),
    (9, "secret_shares", include_str!("../migrations/0009_secret_shares.sql")),
    (10, "view_graph", include_str!("../migrations/0010_view_graph.sql")),
    (11, "landing", include_str!("../migrations/0011_landing.sql")),
    (13, "packs", include_str!("../migrations/0013_packs.sql")),
    (15, "file_history_and_blame", include_str!("../migrations/0015_file_history_and_blame.sql")),
    (16, "search", include_str!("../migrations/0016_search.sql")),
    (17, "prs", include_str!("../migrations/0017_prs.sql")),
    (20, "agent_sessions", include_str!("../migrations/0020_agent_sessions.sql")),
    (21, "view_graph_changes", include_str!("../migrations/0021_view_graph_changes.sql")),
    (22, "landing_merge", include_str!("../migrations/0022_landing_merge.sql")),
    (23, "embargoes", include_str!("../migrations/0023_embargoes.sql")),
    (24, "landing_limits", include_str!("../migrations/0024_landing_limits.sql")),
    (25, "ci_and_tested", include_str!("../migrations/0025_ci_and_tested.sql")),
    (26, "bisect_and_revert", include_str!("../migrations/0026_bisect_and_revert.sql")),
    (27, "pack_gc", include_str!("../migrations/0027_pack_gc.sql")),
    (28, "embargo_prs", include_str!("../migrations/0028_embargo_prs.sql")),
    (29, "checks_run_count", include_str!("../migrations/0029_checks_run_count.sql")),
    (30, "bisect_revert_change_id", include_str!("../migrations/0030_bisect_revert_change_id.sql")),
    (31, "pr_source_branch", include_str!("../migrations/0031_pr_source_branch.sql")),
    (32, "blame_line_maps", include_str!("../migrations/0032_blame_line_maps.sql")),
    (33, "web_secrets", include_str!("../migrations/0033_web_secrets.sql")),
    (34, "branch_changes_recorded", include_str!("../migrations/0034_branch_changes_recorded.sql")),
    (35, "bisect_revert_patch", include_str!("../migrations/0035_bisect_revert_patch.sql")),
    (36, "landing_slots", include_str!("../migrations/0036_landing_slots.sql")),
    (37, "landing_served", include_str!("../migrations/0037_landing_served.sql")),
    (38, "review_writers", include_str!("../migrations/0038_review_writers.sql")),
    (39, "lease_locks", include_str!("../migrations/0039_lease_locks.sql")),
    (40, "packs_unlisted", include_str!("../migrations/0040_packs_unlisted.sql")),
    (41, "packs_listed", include_str!("../migrations/0041_packs_listed.sql")),
    (42, "projections_by_projected_at", include_str!("../migrations/0042_projections_by_projected_at.sql")),
    (43, "drop_hot_fks", include_str!("../migrations/0043_drop_hot_fks.sql")),
    (44, "prune_repair_indexes", include_str!("../migrations/0044_prune_repair_indexes.sql")),
    (45, "person_epochs", include_str!("../migrations/0045_person_epochs.sql")),
    (46, "single_repo_hash_keys", include_str!("../migrations/0046_single_repo_hash_keys.sql")),
    (47, "multitenancy", include_str!("../migrations/0047_multitenancy.sql")),
];

pub async fn connect(url: &str, max: u32) -> anyhow::Result<PgPool> {
    let (pool, opts) = options(url, max)?;
    Ok(pool.connect_with(opts).await?)
}

/// A pool that opens its connections when they are first needed (the background deriver's: BUG-911).
pub fn connect_lazy(url: &str, max: u32) -> anyhow::Result<PgPool> {
    let (pool, opts) = options(url, max)?;
    Ok(pool.connect_lazy_with(opts))
}

const TLS_PARAMS: &[&str] = &["sslmode", "ssl-mode", "sslrootcert", "ssl-root-cert", "ssl-ca", "sslcert", "ssl-cert", "sslkey", "ssl-key"];

fn connect_options(url: &str, env_mode: Option<&std::ffi::OsStr>) -> anyhow::Result<PgConnectOptions> {
    const HOW: &str = "for TLS to the database say sslmode=require, or sslmode=verify-ca or sslmode=verify-full with sslrootcert=<file>";
    let url = reqwest::Url::parse(url)?;
    let mut mode_in_url = false;
    let mut tls_param = None;
    // Use the same decoded query pairs as PgConnectOptions, including both aliases.
    for (key, _) in url.query_pairs() {
        if matches!(key.as_ref(), "sslmode" | "ssl-mode") {
            mode_in_url = true;
        } else if TLS_PARAMS.contains(&key.as_ref()) {
            tls_param.get_or_insert(key);
        } else {
            let lower = key.to_ascii_lowercase();
            if lower.contains("ssl") || lower.contains("tls") {
                anyhow::bail!("the database URL's parameter '{key}' is not one this server knows, and no TLS would come of it: {HOW}");
            }
        }
    }
    let opts = PgConnectOptions::from_url(&url)?;
    if mode_in_url {
        return Ok(opts);
    }
    let mode = if let Some(value) = env_mode {
        let value = value.to_str().ok_or_else(|| anyhow::anyhow!("invalid PGSSLMODE: {HOW}"))?;
        value.parse::<PgSslMode>().map_err(|_| anyhow::anyhow!("invalid PGSSLMODE: {HOW}"))?
    } else if let Some(k) = tls_param {
        anyhow::bail!("the database URL gives '{k}' and no sslmode, so no TLS would come of it: {HOW}");
    } else {
        PgSslMode::Disable
    };
    Ok(opts.ssl_mode(mode))
}

fn options(url: &str, max: u32) -> anyhow::Result<(PgPoolOptions, PgConnectOptions)> {
    anyhow::ensure!(max > 0, "the database pool must have at least one connection (--db-connections)");
    let opts = connect_options(url, std::env::var_os("PGSSLMODE").as_deref())?;
    let opts = opts.options([
        ("statement_timeout", format!("{}", STATEMENT_TIMEOUT.as_millis())),
        ("lock_timeout", format!("{}", LOCK_TIMEOUT.as_millis())),
    ]);
    Ok((PgPoolOptions::new().max_connections(max).acquire_timeout(Duration::from_secs(30)), opts))
}

/// Refuse to serve on a YugabyteDB that runs `READ COMMITTED` as snapshot isolation (BUG-2135). YugabyteDB does unless its tablet servers run with `yb_enable_read_committed_isolation=true`, and then every reasoning of [`Isolation::ReadCommitted`] that a statement sees what committed before it (the review gate's reads after the gate, BUG-1886) is wrong without a word. Asked of a `READ COMMITTED` transaction of the server's own pool, as every one of its transactions begins; PostgreSQL is not asked.
pub async fn read_committed_is_read_committed(pool: &PgPool) -> anyhow::Result<()> {
    let version: String = sqlx::query_scalar("SELECT version()").fetch_one(pool).await?;
    if !is_yugabyte(&version) {
        return Ok(());
    }
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let effective: String = sqlx::query_scalar("SELECT yb_get_effective_transaction_isolation_level()::text").fetch_one(&mut *tx).await?;
    tx.rollback().await?;
    isolation_refusal(&effective).map_or(Ok(()), |m| Err(anyhow::anyhow!(m)))
}

/// Whether `version()` names YugabyteDB.
pub fn is_yugabyte(version: &str) -> bool {
    version.contains("-YB-")
}

/// What the server says, refusing, when a YugabyteDB's `READ COMMITTED` transaction runs at `effective`; `None` when it is read committed.
pub fn isolation_refusal(effective: &str) -> Option<String> {
    (!effective.trim().eq_ignore_ascii_case("read committed")).then(|| {
        format!(
            "this YugabyteDB runs READ COMMITTED transactions as {effective}: start every tablet server with \
             --yb_enable_read_committed_isolation=true (the server's landings rely on read committed)"
        )
    })
}

const MIGRATION_LOCK: i64 = 0x7665_696c_6d69_6772; // "veilmigr"
const MIGRATION_DEADLINE: Duration = Duration::from_secs(600);

async fn schema_current(pool: &PgPool) -> Result<bool> {
    let table: Option<String> = sqlx::query_scalar("SELECT to_regclass('schema_migrations')::text").fetch_one(pool).await?;
    if table.is_none() {
        return Ok(false);
    }
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM schema_migrations").fetch_all(pool).await?;
    Ok(MIGRATIONS.iter().all(|(v, _, _)| applied.contains(v)))
}

/// Apply every migration not applied yet (BUG-838).
pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    migrate_with_options(pool, None, false).await
}

/// Apply every migration, permitting offline maintenance migrations that rebuild existing tables (such as migration 0046 on an existing hash-sharded YugabyteDB database). Every `veil-server` instance must be stopped before running `veil-server migrate --offline` (BUG-2920, BUG-2931).
pub async fn migrate_offline(pool: &PgPool) -> anyhow::Result<()> {
    migrate_with_options(pool, None, true).await
}

/// What [`migrate_with`] runs after each online index build returns, before the index is read, given the index's name.
#[doc(hidden)]
pub type AfterBuild = dyn Fn(String) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

/// [`migrate`], with `after_build` run after each online index build. For tests only (`regressions_s1::bug_2571_…`): a build that returns with its index left incomplete, as YugabyteDB's did (BUG-2571), made at will.
#[doc(hidden)]
pub async fn migrate_with(pool: &PgPool, after_build: Option<&AfterBuild>) -> anyhow::Result<()> {
    migrate_with_options(pool, after_build, false).await
}

async fn migrate_with_options(
    pool: &PgPool,
    after_build: Option<&AfterBuild>,
    offline: bool,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + MIGRATION_DEADLINE;
    let mut check_attempt: u32 = 0;
    loop {
        match schema_current(pool).await {
            Ok(true) => return Ok(()),
            Ok(false) => break,
            Err(e) if e.is_retryable() && tokio::time::Instant::now() < deadline => {
                check_attempt += 1;
                eprintln!("veil-server: checking schema_migrations, retrying: {e:?}");
                tokio::time::sleep(Duration::from_millis(100 * u64::from(check_attempt.min(20)))).await;
            }
            Err(Error::Db(e)) => return Err(e.into()),
            Err(Error::Other(e)) => return Err(e),
            Err(e) => anyhow::bail!("{e:?}"),
        }
    }
    let mut c = pool.acquire().await?;
    let mut lock_attempt: u32 = 0;
    loop {
        match sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)").bind(MIGRATION_LOCK).fetch_one(&mut *c).await {
            Ok(true) => break,
            Ok(false) => {
                lock_attempt = 0;
                anyhow::ensure!(tokio::time::Instant::now() < deadline, "another server's migrations did not finish within {MIGRATION_DEADLINE:?}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => {
                let err = Error::Db(e);
                if err.is_retryable() && tokio::time::Instant::now() < deadline {
                    lock_attempt += 1;
                    eprintln!("veil-server: waiting for migrations lock, retrying: {err:?}");
                    let _ = sqlx::Connection::close(c.detach()).await;
                    tokio::time::sleep(Duration::from_millis(200 * u64::from(lock_attempt.min(10)))).await;
                    c = pool.acquire().await?;
                } else {
                    return Err(match err {
                        Error::Db(e) => e.into(),
                        _ => unreachable!(),
                    });
                }
            }
        }
    }
    let r = migrate_locked(&mut c, deadline, after_build, offline).await;
    let reset = sqlx::raw_sql("RESET statement_timeout; RESET lock_timeout").execute(&mut *c).await;
    let unlocked = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)").bind(MIGRATION_LOCK).fetch_one(&mut *c).await;
    if reset.is_err() || !matches!(unlocked, Ok(true)) {
        let _ = sqlx::Connection::close(c.detach()).await;
    }
    r
}

async fn migrate_locked(
    c: &mut PgConnection,
    deadline: tokio::time::Instant,
    after_build: Option<&AfterBuild>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut attempt: u32 = 0;
    let mut builds: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let mut created_from_scratch: Option<bool> = None;
    loop {
        attempt += 1;
        match migrate_once(&mut *c, deadline, after_build, &mut builds, offline, &mut created_from_scratch).await {
            Ok(()) => return Ok(()),
            Err(e) if e.is_retryable() && tokio::time::Instant::now() < deadline => {
                eprintln!("veil-server: migrating, retrying: {e:?}");
                tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt.min(20)))).await;
            }
            Err(Error::Db(e)) => return Err(e.into()),
            Err(Error::Other(e)) => return Err(e),
            Err(e) => anyhow::bail!("{e:?}"),
        }
    }
}

async fn on_yugabyte(c: &mut PgConnection, cached: &mut Option<bool>) -> Result<bool> {
    if let Some(yb) = *cached {
        return Ok(yb);
    }
    let version: String = sqlx::query_scalar("SELECT version()").fetch_one(c).await?;
    Ok(*cached.insert(is_yugabyte(&version)))
}

async fn migrate_once(
    c: &mut PgConnection,
    deadline: tokio::time::Instant,
    after_build: Option<&AfterBuild>,
    builds: &mut std::collections::HashMap<String, u32>,
    offline: bool,
    created_from_scratch: &mut Option<bool>,
) -> Result<()> {
    let table: Option<String> = sqlx::query_scalar("SELECT to_regclass('schema_migrations')::text").fetch_one(&mut *c).await?;
    if table.is_none() {
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY, name TEXT NOT NULL, applied_at BIGINT NOT NULL)")
            .execute(&mut *c)
            .await?;
    }
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM schema_migrations").fetch_all(&mut *c).await?;
    let from_scratch = *created_from_scratch.get_or_insert_with(|| table.is_none() || applied.is_empty());
    let mut yugabyte = None;
    for &(version, name, sql) in MIGRATIONS {
        if applied.contains(&version) {
            continue;
        }
        eprintln!("veil-server: applying migration {version} ({name})");
        let parts = migration_parts(sql).map_err(|e| Error::Other(anyhow::anyhow!("migration {version} ({name}): {e}")))?;
        let record = "INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)";
        if parts.yugabyte_only {
            if on_yugabyte(c, &mut yugabyte).await? {
                let colocated: bool = sqlx::query_scalar("SELECT yb_is_database_colocated()").fetch_one(&mut *c).await?;
                if !colocated {
                    if version == 46 {
                        if !offline && !from_scratch {
                            return Err(Error::Other(anyhow::anyhow!(
                                "migration 46 (0046_single_repo_hash_keys) rebuilds hot tables on an existing hash-sharded \
                                 YugabyteDB database and is not rolling-upgrade safe: stop all veil-server instances and run \
                                 `veil-server migrate --offline`"
                            )));
                        }
                        yugabyte_only_steps(&mut *c, parts.transactional, deadline).await?;
                        verify_rebuilt_indexes(&mut *c, deadline).await?;
                    } else {
                        yugabyte_only_steps(&mut *c, parts.transactional, deadline).await?;
                    }
                }
            }
            sqlx::query(record).bind(version).bind(name).bind(veil_core::now_millis()).execute(&mut *c).await?;
            continue;
        }
        let steps = migration_steps(parts.transactional);
        for (i, step) in steps.iter().enumerate() {
            let mut tx = c.begin().await?;
            sqlx::raw_sql(step).execute(&mut *tx).await?;
            if parts.online.is_empty() && i + 1 == steps.len() {
                sqlx::query(record).bind(version).bind(name).bind(veil_core::now_millis()).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        if parts.online.is_empty() {
            if steps.is_empty() {
                sqlx::query(record).bind(version).bind(name).bind(veil_core::now_millis()).execute(&mut *c).await?;
            }
            continue;
        }
        let yb = on_yugabyte(c, &mut yugabyte).await?;
        if yb {
            let off: Option<String> =
                sqlx::query_scalar("SELECT current_setting('yb_disable_wait_for_backends_catalog_version', true)").fetch_one(&mut *c).await?;
            if off.as_deref() == Some("on") {
                return Err(Error::Other(anyhow::anyhow!(
                    "this YugabyteDB runs with yb_disable_wait_for_backends_catalog_version on, so an index built online \
                     could miss rows written during its build: set it off (its default) to migrate"
                )));
            }
        }
        online_index_steps(&mut *c, yb, &parts.online, deadline, after_build, builds).await?;
        sqlx::query(record).bind(version).bind(name).bind(veil_core::now_millis()).execute(&mut *c).await?;
    }
    Ok(())
}

/// Split a migration's SQL at [`YUGABYTE_STEP`] (`-- veil: step`) lines, dropping empty or comment-only chunks.
pub fn migration_steps(sql: &str) -> Vec<String> {
    let mut step = String::new();
    let mut steps = Vec::new();
    for line in sql.lines() {
        if line.trim() == YUGABYTE_STEP {
            if has_statements(&step) {
                steps.push(std::mem::take(&mut step));
            } else {
                step.clear();
            }
        } else {
            step.push_str(line);
            step.push('\n');
        }
    }
    if has_statements(&step) {
        steps.push(step);
    }
    steps
}

async fn migration_timeouts(c: &mut PgConnection, deadline: tokio::time::Instant) -> Result<()> {
    let left = deadline.saturating_duration_since(tokio::time::Instant::now()).max(STATEMENT_TIMEOUT);
    let ms = left.as_millis();
    sqlx::raw_sql(&format!("SET statement_timeout = {ms}; SET lock_timeout = {ms}")).execute(&mut *c).await?;
    Ok(())
}

async fn yugabyte_only_steps(c: &mut PgConnection, sql: &str, deadline: tokio::time::Instant) -> Result<()> {
    let steps = migration_steps(sql);
    migration_timeouts(c, deadline).await?;
    let mut res = Ok(());
    for s in &steps {
        if let Err(e) = sqlx::raw_sql(s).execute(&mut *c).await {
            res = Err(Error::from(e));
            break;
        }
    }
    let reset = sqlx::raw_sql("RESET statement_timeout; RESET lock_timeout").execute(&mut *c).await;
    res?;
    reset?;
    Ok(())
}

const Q4_REBUILT_PKS: &[(&str, &str, &str)] = &[
    ("branches", "branches_pkey", "(project_id, name) HASH"),
    ("snapshots", "snapshots_pkey", "(project_id, id) HASH"),
    ("origins", "origins_pkey", "(project_id, real_id) HASH"),
    ("projections", "projections_pkey", "(project_id, view_key, real_id) HASH"),
    ("landed_changes", "landed_changes_pkey", "(project_id, branch) HASH"),
    ("landing_queue", "landing_queue_pkey", "(project_id, branch) HASH"),
    ("landings", "landings_pkey", "(project_id, branch) HASH"),
    ("landing_leases", "landing_leases_pkey", "(project_id, branch) HASH"),
    ("packs", "packs_pkey", "(project_id, name) HASH"),
    ("change_refs", "change_refs_pkey", "(project_id, change_id) HASH"),
    ("access_epochs", "access_epochs_pkey", "(project_id, person_id) HASH"),
];

const Q4_EXPECTED_INDEXES: &[(&str, &str, bool)] = &[
    ("branches", "branches_by_project", false),
    ("branches", "branches_hidden_embargo", false),
    ("landing_queue", "landing_queue_active_state", false),
    ("landing_queue", "landing_queue_finished", false),
    ("landing_queue", "landing_queue_person_slot", true),
    ("landing_queue", "landing_queue_queued", false),
    ("landing_queue", "landing_queue_session_slot", true),
    ("landing_queue", "landing_queue_ticket", true),
    ("landings", "landings_at", false),
    ("landings", "landings_landed", false),
    ("packs", "packs_listed", false),
    ("packs", "packs_unlisted", false),
    ("projections", "projections_by_projected_at", false),
    ("projections", "projections_by_view_v2", false),
];

async fn verify_rebuilt_indexes(c: &mut PgConnection, deadline: tokio::time::Instant) -> Result<()> {
    let tables: Vec<&str> = Q4_REBUILT_PKS.iter().map(|(t, _, _)| *t).collect();
    migration_timeouts(c, deadline).await?;
    let res = async {
        let pks: Vec<(String, String, bool, String)> = sqlx::query_as(
            "SELECT t.relname::text, c.relname::text, (i.indislive AND i.indisready AND i.indisvalid), \
                    pg_get_indexdef(i.indexrelid) \
             FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indexrelid \
             JOIN pg_class t ON t.oid = i.indrelid \
             JOIN pg_namespace n ON n.oid = t.relnamespace \
             WHERE n.nspname = current_schema() \
               AND i.indisprimary \
               AND t.relname = ANY($1)",
        )
        .bind(&tables)
        .fetch_all(&mut *c)
        .await?;
        let pk_map: std::collections::HashMap<String, (String, bool, String)> =
            pks.into_iter().map(|(tbl, idx, built, def)| (tbl, (idx, built, def))).collect();

        let indexes: Vec<(String, String, bool, bool)> = sqlx::query_as(
            "SELECT t.relname::text, c.relname::text, i.indisunique, (i.indislive AND i.indisready AND i.indisvalid) \
             FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indexrelid \
             JOIN pg_class t ON t.oid = i.indrelid \
             JOIN pg_namespace n ON n.oid = t.relnamespace \
             WHERE n.nspname = current_schema() \
               AND NOT i.indisprimary \
               AND t.relname = ANY($1) \
             ORDER BY c.relname",
        )
        .bind(&tables)
        .fetch_all(&mut *c)
        .await?;
        let idx_map: std::collections::HashMap<(&str, &str), (bool, bool)> =
            indexes.iter().map(|(tbl, name, uniq, built)| ((tbl.as_str(), name.as_str()), (*uniq, *built))).collect();

        let mut problems: Vec<String> = Vec::new();
        for &(table, pk_name, hash_fragment) in Q4_REBUILT_PKS {
            match pk_map.get(table) {
                None => problems.push(format!("{table}.{pk_name} (missing primary key)")),
                Some((actual_name, built, def)) => {
                    if actual_name != pk_name {
                        problems.push(format!("{table}.{pk_name} (found primary key {actual_name})"));
                    }
                    if !built {
                        problems.push(format!("{table}.{actual_name} (primary key is not live, ready, and valid)"));
                    }
                    if !def.contains(hash_fragment) {
                        problems.push(format!("{table}.{actual_name} (primary key lacks `{hash_fragment}`: {def})"));
                    }
                }
            }
        }
        for &(table, name, expect_unique) in Q4_EXPECTED_INDEXES {
            match idx_map.get(&(table, name)) {
                None => {
                    let kind = if expect_unique { "UNIQUE index" } else { "index" };
                    problems.push(format!("{name} on {table} (missing required {kind})"));
                }
                Some(&(is_unique, built)) => {
                    if is_unique != expect_unique {
                        let expected = if expect_unique { "UNIQUE" } else { "non-UNIQUE" };
                        problems.push(format!("{name} on {table} (expected {expected})"));
                    }
                    if !built {
                        problems.push(format!("{name} on {table} (not live, ready, and valid)"));
                    }
                }
            }
        }
        for (table, name, _, built) in &indexes {
            if !built && !Q4_EXPECTED_INDEXES.iter().any(|&(t, n, _)| t == table && n == name) {
                problems.push(format!("{name} on {table} (not live, ready, and valid)"));
            }
        }
        if !problems.is_empty() {
            return Err(Error::Other(anyhow::anyhow!(
                "migration 46 index verification failed: {}; recreate the missing or invalid index(es) from \
                 0046_single_repo_hash_keys.sql (dropping any invalid copy first) and re-run `veil-server migrate --offline`",
                problems.join(", ")
            )));
        }

        for (_, name, _, _) in &indexes {
            if let Err(e) = sqlx::query("SELECT yb_index_check(to_regclass($1))").bind(name).execute(&mut *c).await {
                let code = e.as_database_error().and_then(|d| d.code()).map(|code| code.into_owned());
                return Err(match code.as_deref() {
                    Some("XX002") => Error::Other(anyhow::anyhow!(
                        "migration 46 rebuilt index {name} failed yb_index_check ({e}): drop and recreate it from \
                         0046_single_repo_hash_keys.sql, then re-run `veil-server migrate --offline`"
                    )),
                    Some("57014" | "55P03") => Error::Other(anyhow::anyhow!(
                        "checking rebuilt index {name} against its table did not finish within {MIGRATION_DEADLINE:?} ({e}): \
                         the migration is not recorded, and the next `veil-server migrate --offline` checks again"
                    )),
                    Some("42883") => Error::Other(anyhow::anyhow!(
                        "this YugabyteDB has no yb_index_check ({e}), so rebuilt index {name} cannot be verified against its table"
                    )),
                    _ => Error::from(e),
                });
            }
        }
        Ok(())
    }
    .await;
    let reset = sqlx::raw_sql("RESET statement_timeout; RESET lock_timeout").execute(&mut *c).await;
    res?;
    reset?;
    Ok(())
}

/// The line of a migration after which its statements are index steps applied online, one by one, outside its transaction (BUG-2482): every index on a table that servers already write (a rolling upgrade's running servers write it while the index is built).
pub const ONLINE_INDEXES: &str = "-- veil: online indexes";

/// First line of a migration whose SQL uses YugabyteDB-only hash-sharding DDL (such as composite hash keys `PRIMARY KEY ((a, b) HASH)`). On PostgreSQL (`!is_yugabyte(version)`) and on colocated YugabyteDB databases (`yb_is_database_colocated()`, BUG-2921) the runner skips executing the SQL and records the migration as applied; on non-colocated YugabyteDB its [`YUGABYTE_STEP`]-delimited steps run one by one outside a transaction block.
pub const YUGABYTE_ONLY: &str = "-- veil: yugabyte-only";

/// Step boundary inside a [`YUGABYTE_ONLY`] migration: each step runs as its own top-level query outside a transaction block.
pub const YUGABYTE_STEP: &str = "-- veil: step";

/// A migration's statements: those applied in one transaction (or step by step on YugabyteDB when `yugabyte_only` is set), then its [`ONLINE_INDEXES`] steps.
#[derive(Debug)]
pub struct MigrationParts<'a> {
    pub transactional: &'a str,
    pub online: Vec<IndexStep>,
    pub yugabyte_only: bool,
}

/// One step of a migration's [`ONLINE_INDEXES`] section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexStep {
    /// Build index `name` with `sql` (`CREATE … INDEX CONCURRENTLY IF NOT EXISTS`).
    Create { name: String, sql: String },
    /// Drop index `name`, if it exists.
    Drop { name: String },
}

/// Split a migration at its [`ONLINE_INDEXES`] line, and read its steps; what the section holds that is not a step is refused.
pub fn migration_parts(sql: &str) -> std::result::Result<MigrationParts<'_>, String> {
    let yugabyte_only = sql.lines().next().is_some_and(|l| l.trim() == YUGABYTE_ONLY);
    let at = sql.match_indices(ONLINE_INDEXES).map(|(i, _)| i).find(|&i| i == 0 || sql.as_bytes()[i - 1] == b'\n');
    let Some(at) = at else {
        return Ok(MigrationParts { transactional: sql, online: Vec::new(), yugabyte_only });
    };
    if yugabyte_only {
        return Err("a yugabyte-only migration may not hold an online indexes section".into());
    }
    let rest = &sql[at..];
    let section = rest.split_once('\n').map_or("", |(_, after)| after);
    if section.lines().any(|l| l.trim_start().starts_with(ONLINE_INDEXES)) {
        return Err("more than one online indexes section".into());
    }
    let text: String = section.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
    if !text.trim_end().is_empty() && !text.trim_end().ends_with(';') {
        return Err("the online indexes section's last statement does not end with ';'".into());
    }
    let mut online = Vec::new();
    for stmt in text.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if stmt.contains("--") || stmt.contains("/*") || stmt.contains('$') {
            return Err(format!("an online index step may hold no comment or dollar quote: {stmt}"));
        }
        let words: Vec<&str> = stmt.split_whitespace().collect();
        let identifier = |w: &str| {
            !w.is_empty()
                && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && !w.as_bytes()[0].is_ascii_digit()
        };
        let create = match words.as_slice() {
            ["CREATE", "INDEX", "CONCURRENTLY", "IF", "NOT", "EXISTS", name, "ON", _, ..] => Some(*name),
            ["CREATE", "UNIQUE", "INDEX", "CONCURRENTLY", "IF", "NOT", "EXISTS", name, "ON", _, ..] => Some(*name),
            _ => None,
        };
        match (create, words.as_slice()) {
            (Some(name), _) if identifier(name) => online.push(IndexStep::Create { name: name.to_string(), sql: stmt.to_string() }),
            (None, ["DROP", "INDEX", "CONCURRENTLY", "IF", "EXISTS", name]) if identifier(name) => {
                online.push(IndexStep::Drop { name: name.to_string() })
            }
            _ => {
                return Err(format!(
                    "an online index step is `CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS <name> ON …` or \
                     `DROP INDEX CONCURRENTLY IF EXISTS <name>` (a lower-case name): {stmt}"
                ))
            }
        }
    }
    if online.is_empty() {
        return Err("an online indexes section with no step".into());
    }
    Ok(MigrationParts { transactional: &sql[..at], online, yugabyte_only })
}

fn has_statements(sql: &str) -> bool {
    sql.lines().any(|l| {
        let l = l.trim();
        !l.is_empty() && !l.starts_with("--")
    })
}

async fn index_built(c: &mut PgConnection, name: &str) -> Result<Option<Option<bool>>> {
    let row: Option<(Option<bool>,)> = sqlx::query_as(
        "SELECT (SELECT i.indislive AND i.indisready AND i.indisvalid FROM pg_index i WHERE i.indexrelid = r.oid) \
         FROM (SELECT to_regclass($1) AS oid) r WHERE r.oid IS NOT NULL",
    )
    .bind(name)
    .fetch_optional(&mut *c)
    .await?;
    Ok(row.map(|(v,)| v))
}

async fn drop_index(c: &mut PgConnection, yugabyte: bool, name: &str) -> Result<()> {
    let q = if yugabyte { format!("DROP INDEX IF EXISTS {name}") } else { format!("DROP INDEX CONCURRENTLY IF EXISTS {name}") };
    sqlx::raw_sql(&q).execute(&mut *c).await?;
    Ok(())
}

async fn online_index_steps(
    c: &mut PgConnection,
    yugabyte: bool,
    steps: &[IndexStep],
    deadline: tokio::time::Instant,
    after_build: Option<&AfterBuild>,
    builds: &mut std::collections::HashMap<String, u32>,
) -> Result<()> {
    let mut pending: Vec<&IndexStep> = steps.iter().collect();
    loop {
        for step in &pending {
            online_index_step(&mut *c, yugabyte, step, deadline, after_build, builds).await?;
        }
        pending.retain(|step| matches!(step, IndexStep::Create { .. }));
        if !yugabyte || pending.is_empty() {
            return Ok(());
        }
        migration_timeouts(c, deadline).await?;
        let r = checked_on_yugabyte(&mut *c, &pending).await;
        let reset = sqlx::raw_sql("RESET statement_timeout; RESET lock_timeout").execute(&mut *c).await;
        let whole = r?;
        pending = pending.into_iter().zip(whole).filter(|(_, whole)| !whole).map(|(step, _)| step).collect();
        if pending.is_empty() {
            reset?;
            return Ok(());
        }
        let exhausted = pending.iter().find_map(|step| match step {
            IndexStep::Create { name, .. } => {
                let tried = builds.get(name.as_str()).copied().unwrap_or(0);
                (tried >= BUILD_ATTEMPTS).then_some((name, tried))
            }
            IndexStep::Drop { .. } => None,
        });
        if let Some((name, tried)) = exhausted {
            return Err(not_built_whole(name, tried));
        }
        let IndexStep::Create { name, .. } = pending[0] else {
            unreachable!("only CREATE steps remain pending");
        };
        let tried = builds.get(name.as_str()).copied().unwrap_or(0);
        if tokio::time::Instant::now() >= deadline {
            return Err(not_built_whole(name, tried.max(1)));
        }
        reset?;
        if tried == 0 {
            eprintln!("veil-server: index {name} found built is not whole: building it again");
        } else {
            eprintln!("veil-server: index {name} is not built whole after build {tried} returned: building it again");
        }
    }
}

fn not_built_whole(name: &str, builds: u32) -> Error {
    Error::Other(anyhow::anyhow!(
        "index {name} is not built whole (live, ready and valid within {VALID_WAIT:?} of its build, and holding its \
         table's rows) in {builds} builds: the migration is not recorded, and the next start builds the index again"
    ))
}

async fn checked_on_yugabyte(c: &mut PgConnection, built: &[&IndexStep]) -> Result<Vec<bool>> {
    wait_for_every_session(&mut *c).await?;
    let mut whole = Vec::with_capacity(built.len());
    for step in built {
        whole.push(match step {
            IndexStep::Create { name, .. } => match index_built(&mut *c, name).await? {
                Some(Some(true)) => index_holds_every_row(&mut *c, name).await?,
                Some(Some(false)) | None => {
                    eprintln!("veil-server: index {name} does not read built after waiting for every session: building it again");
                    false
                }
                Some(None) => return Err(Error::Other(anyhow::anyhow!("{name} is not an index, so the index of that name was not built"))),
            },
            IndexStep::Drop { .. } => true,
        });
    }
    Ok(whole)
}

async fn wait_for_every_session(c: &mut PgConnection) -> Result<()> {
    drop_settle_indexes(&mut *c).await;
    let mut last = None;
    for _ in 0..BUILD_ATTEMPTS {
        let name = format!("{SETTLE_PREFIX}{}", hex::encode(veil_core::crypto::random_bytes::<8>()));
        let built = sqlx::raw_sql(&format!("CREATE INDEX CONCURRENTLY {name} ON schema_migrations (version)")).execute(&mut *c).await;
        let ready: Option<bool> =
            sqlx::query_scalar("SELECT i.indisready FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid WHERE c.relname = $1").bind(&name).fetch_optional(&mut *c).await?;
        drop_settle_indexes(&mut *c).await;
        match (built, ready) {
            (_, Some(true)) => return Ok(()),
            (Err(e), _) if e.as_database_error().and_then(|d| d.code()).is_some_and(|code| code == "42P07") => last = Some(e.to_string()),
            (Err(e), _) => return Err(e.into()),
            (Ok(_), _) => last = Some("the build answered, and its index does not read ready".into()),
        }
        eprintln!("veil-server: the build made to wait for every session did not reach its ready stage ({}): another", last.as_deref().unwrap_or_default());
    }
    Err(Error::Other(anyhow::anyhow!(
        "no online build reached its ready stage in {BUILD_ATTEMPTS} tries ({}), so the sessions that may write without a new index were not \
         waited for and the index cannot be checked: the migration is not recorded, and the next start tries again",
        last.unwrap_or_default()
    )))
}

async fn drop_settle_indexes(c: &mut PgConnection) {
    let names: std::result::Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid \
         WHERE i.indrelid = to_regclass('schema_migrations') AND c.relname LIKE $1",
    )
    .bind(format!("{}%", SETTLE_PREFIX.replace('_', "\\_")))
    .fetch_all(&mut *c)
    .await;
    for name in names.unwrap_or_default() {
        let own = name.strip_prefix(SETTLE_PREFIX).is_some_and(|rest| rest.len() == 16 && rest.bytes().all(|b| b.is_ascii_hexdigit()));
        if own {
            if let Err(e) = sqlx::raw_sql(&format!("DROP INDEX IF EXISTS {name}")).execute(&mut *c).await {
                eprintln!("veil-server: dropping {name}, an index made to wait for every session: {e} (a later start drops it)");
            }
        }
    }
}

const SETTLE_PREFIX: &str = "veil_settle_";

async fn online_index_step(
    c: &mut PgConnection,
    yugabyte: bool,
    step: &IndexStep,
    deadline: tokio::time::Instant,
    after_build: Option<&AfterBuild>,
    builds: &mut std::collections::HashMap<String, u32>,
) -> Result<()> {
    loop {
        migration_timeouts(c, deadline).await?;
        let r = online_index_step_now(&mut *c, yugabyte, step, after_build, builds).await;
        let reset = sqlx::raw_sql("RESET statement_timeout; RESET lock_timeout").execute(&mut *c).await;
        let built = r?;
        let name = match (built, step) {
            (true, _) | (_, IndexStep::Drop { .. }) => {
                reset?;
                return Ok(());
            }
            (false, IndexStep::Create { name, .. }) => name,
        };
        let tried = builds.get(name.as_str()).copied().unwrap_or(0);
        if tried >= BUILD_ATTEMPTS || tokio::time::Instant::now() >= deadline {
            return Err(not_built_whole(name, tried.max(1)));
        }
        reset?;
        eprintln!("veil-server: index {name} is not built (live, ready and valid) {VALID_WAIT:?} after build {tried} returned: building it again");
    }
}

async fn online_index_step_now(
    c: &mut PgConnection,
    yugabyte: bool,
    step: &IndexStep,
    after_build: Option<&AfterBuild>,
    builds: &mut std::collections::HashMap<String, u32>,
) -> Result<bool> {
    let (name, sql) = match step {
        IndexStep::Drop { name } => return drop_index(&mut *c, yugabyte, name).await.map(|()| true),
        IndexStep::Create { name, sql } => (name, sql),
    };
    let built = index_built(&mut *c, name).await?;
    match built {
        Some(Some(true)) => return Ok(true),
        Some(None) => return Err(Error::Other(anyhow::anyhow!("{name} is not an index, so the index of that name was not built"))),
        Some(Some(false)) | None => {
            let tried = builds.get(name.as_str()).copied().unwrap_or(0);
            if tried >= BUILD_ATTEMPTS {
                return Err(not_built_whole(name, tried));
            }
            if built.is_some() {
                eprintln!("veil-server: index {name} was left incomplete by a build that did not finish: dropping it to build it again");
                drop_index(&mut *c, yugabyte, name).await?;
            }
        }
    }
    if let Err(e) = sqlx::raw_sql(sql).execute(&mut *c).await {
        if let Ok(Some(Some(false))) = index_built(&mut *c, name).await {
            let _ = drop_index(&mut *c, yugabyte, name).await;
        }
        let timed_out = e.as_database_error().and_then(|d| d.code()).is_some_and(|code| code == "57014" || code == "55P03");
        if timed_out {
            let then = match yugabyte {
                true => "it finds the index built, checks it against its table (`yb_index_check`, which reads all of both, within the same time), and records the migration",
                false => "it finds the index built and records the migration",
            };
            return Err(Error::Other(anyhow::anyhow!(
                "building index {name} did not finish within what was left of the migrations' {MIGRATION_DEADLINE:?} ({e}): \
                 build it by hand, as long as it takes, with `{sql}` (if that build fails, first drop the invalid index it \
                 leaves with `DROP INDEX IF EXISTS {name}`), then start the server again: {then}"
            )));
        }
        return Err(e.into());
    }
    *builds.entry(name.clone()).or_default() += 1;
    if let Some(after_build) = after_build {
        after_build(name.clone()).await;
    }
    let began = tokio::time::Instant::now();
    let until = began + VALID_WAIT;
    let mut looks = 0u32;
    loop {
        looks += 1;
        match index_built(&mut *c, name).await {
            Ok(Some(Some(true))) => {
                if looks > 1 {
                    eprintln!("veil-server: index {name} read built {:?} after its build returned", began.elapsed());
                }
                return Ok(true);
            }
            Ok(Some(Some(false)) | None) if tokio::time::Instant::now() < until => tokio::time::sleep(Duration::from_millis(200)).await,
            Ok(Some(Some(false)) | None) => return Ok(false),
            Ok(Some(None)) => return Err(Error::Other(anyhow::anyhow!("{name} is not an index, so the index of that name was not built"))),
            Err(e) if e.is_retryable() && tokio::time::Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn index_holds_every_row(c: &mut PgConnection, name: &str) -> Result<bool> {
    let e = match sqlx::query("SELECT yb_index_check(to_regclass($1))").bind(name).execute(&mut *c).await {
        Ok(_) => return Ok(true),
        Err(e) => e,
    };
    let db_err = e.as_database_error();
    let code = db_err.and_then(|d| d.code()).map(|code| code.into_owned());
    match code.as_deref() {
        Some("XX002") => {
            eprintln!("veil-server: index {name} reads built and does not hold its table's rows ({e}): dropping it to build it again");
            drop_index(&mut *c, true, name).await?;
            Ok(false)
        }
        Some("XX000") if db_err.is_some_and(|d| d.message().contains("is marked invalid")) => {
            eprintln!("veil-server: index {name} is marked invalid ({e}): building it again");
            if index_built(&mut *c, name).await? == Some(Some(true)) {
                drop_index(&mut *c, true, name).await?;
            }
            Ok(false)
        }
        Some("57014" | "55P03") => Err(Error::Other(anyhow::anyhow!(
            "checking index {name} against its table did not finish within what was left of the migrations' {MIGRATION_DEADLINE:?} \
             ({e}): the migration is not recorded, and the next start checks the index again, with the whole of that time"
        ))),
        Some("42883") => Err(Error::Other(anyhow::anyhow!(
            "this YugabyteDB has no yb_index_check ({e}), so an index built online cannot be checked against its table, and \
             the migration is not recorded: YugabyteDB 2025.2 has it"
        ))),
        _ => Err(e.into()),
    }
}

const VALID_WAIT: Duration = Duration::from_secs(15);
const BUILD_ATTEMPTS: u32 = 5;

pub type TxFuture<'t, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 't>>;

/// What a database commit was made for, counted where it is made ([`Commits::count`]; BUG-2350): the server's counters (`SIGUSR1`) give the load tool's cost gates the commits by kind, so a push is charged its own and not the background work beside it. The staged-pack rows are counted apart (`Objects::pack_rows`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commit {
    /// A push's one transaction (`sync::push_with`), one that queues no landing.
    Push,
    /// A push's transaction that queues a landing (`POST …/land`, a push to a protected branch): the landing's submit.
    LandSubmit,
    /// A landing batch of the landing service.
    LandBatch,
    /// The landing service's lease and clean-up rows.
    LandService,
    /// The deriver's transactions (S12; one a landing run, BUG-1593).
    Derive,
    /// A view key's fill (`query::graph`, `query::files`): its rows, its lease, and the projection memos it stores.
    Fill,
    /// A projection memo stored by a request on its own (a viewer's first look at a snapshot no transaction memoised).
    Memo,
    /// The search index's own transactions (an update the deriver's run did not take).
    Search,
    /// Pack merges and garbage collection (S29).
    PackGc,
    /// The notices that drop every server's cached tips, sent after the commits that moved them (`caches::send_notices`, BUG-2459).
    Notice,
}

impl Commit {
    const ALL: [Commit; 10] = [
        Commit::Push,
        Commit::LandSubmit,
        Commit::LandBatch,
        Commit::LandService,
        Commit::Derive,
        Commit::Fill,
        Commit::Memo,
        Commit::Search,
        Commit::PackGc,
        Commit::Notice,
    ];

    fn name(self) -> &'static str {
        match self {
            Commit::Push => "push",
            Commit::LandSubmit => "land_submit",
            Commit::LandBatch => "land_batch",
            Commit::LandService => "land_service",
            Commit::Derive => "derive",
            Commit::Fill => "fill",
            Commit::Memo => "memo",
            Commit::Search => "search",
            Commit::PackGc => "pack_gc",
            Commit::Notice => "notice",
        }
    }
}

/// A server's database commits by kind ([`Commit`]), `Hub::commits`.
#[derive(Default)]
pub struct Commits([std::sync::atomic::AtomicU64; Commit::ALL.len()]);

impl Commits {
    /// Count one database commit of `kind` (a transaction that committed, or a write that committed on its own).
    pub fn count(&self, kind: Commit) {
        self.0[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The commits of `kind` counted so far.
    pub fn of(&self, kind: Commit) -> u64 {
        self.0[kind as usize].load(Ordering::Relaxed)
    }

    /// The commits counted so far, by kind (`{"push": n, …}`).
    pub fn by_kind(&self) -> serde_json::Value {
        Commit::ALL.iter().map(|k| (k.name().to_string(), serde_json::json!(self.of(*k)))).collect::<serde_json::Map<_, _>>().into()
    }
}

/// How long one statement may run, or wait for a lock, before the database cancels it (every connection sets these): nothing waits forever.
pub const STATEMENT_TIMEOUT: Duration = Duration::from_secs(15);
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one transaction, retries included, may take before the request fails with "the database is busy".
pub const TRANSACTION_DEADLINE: Duration = Duration::from_secs(45);

/// Isolation of a [`transaction`].
#[derive(Clone, Copy, Debug)]
pub enum Isolation {
    /// For read-check-write sequences whose race no unique key or row lock decides.
    Serializable,
    /// For compare-and-swaps that are atomic on their own (a branch move is one conditional `UPDATE` of one row), and for transactions whose races unique keys and row locks decide (sign-in, project and group creation, group changes: BUG-847). SERIALIZABLE would add read locks that make racing pushers block one another; on YugabyteDB they queued for minutes. (YugabyteDB runs it as REPEATABLE READ unless read committed is enabled; both fail fast on a conflict.)
    ReadCommitted,
    /// For several reads that must be of one moment of the database (`REPEATABLE READ READ ONLY`: one snapshot, on PostgreSQL and YugabyteDB): pack GC's reference stamp with the roots it stands for (BUG-2602).
    Snapshot,
}

/// Run `f` in a SERIALIZABLE transaction ([`transaction`]).
pub async fn serializable<T, F>(pool: &PgPool, f: F) -> Result<T>
where
    F: for<'t> FnMut(&'t mut PgConnection) -> TxFuture<'t, T>,
{
    transaction(pool, Isolation::Serializable, f).await
}

/// Run `f` in a transaction, again (with capped, jittered backoff) while it loses a race, until [`TRANSACTION_DEADLINE`]: then a clear error. `f` may run several times, so it must not have effects outside the transaction.
pub async fn transaction<T, F>(pool: &PgPool, isolation: Isolation, f: F) -> Result<T>
where
    F: for<'t> FnMut(&'t mut PgConnection) -> TxFuture<'t, T>,
{
    transaction_inner(pool, isolation, true, f).await
}

/// Like [`transaction`], without marking the outer HTTP request committed (used for reversible pre-reservations like storage quota holds).
pub(crate) async fn transaction_untracked<T, F>(pool: &PgPool, isolation: Isolation, f: F) -> Result<T>
where
    F: for<'t> FnMut(&'t mut PgConnection) -> TxFuture<'t, T>,
{
    transaction_inner(pool, isolation, false, f).await
}

/// SQLx has no rollback guard until BEGIN is acknowledged. If the future is
/// cancelled in the meantime the session may already be in a transaction.
struct Checkout {
    connection: sqlx::pool::PoolConnection<sqlx::Postgres>,
    reusable: bool,
}

impl Drop for Checkout {
    fn drop(&mut self) {
        if !self.reusable {
            self.connection.close_on_drop();
        }
    }
}

pub(crate) fn retry_delay(attempt: u32, max_exponent: u32) -> Duration {
    let cap = 5u64 << attempt.min(max_exponent);
    let jitter = u64::from(u16::from_le_bytes(veil_core::crypto::random_bytes::<2>()));
    Duration::from_millis(cap / 2 + jitter % cap)
}

async fn transaction_inner<T, F>(pool: &PgPool, isolation: Isolation, track_committed: bool, mut f: F) -> Result<T>
where
    F: for<'t> FnMut(&'t mut PgConnection) -> TxFuture<'t, T>,
{
    let begin = match isolation {
        Isolation::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE",
        Isolation::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED",
        Isolation::Snapshot => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
    };
    let deadline = tokio::time::Instant::now() + TRANSACTION_DEADLINE;
    let mut attempt: u32 = 0;
    loop {
        attempt += 1;
        let mut committing = false;
        let mut completed = None;
        let once = async {
            let mut checkout = Checkout { connection: pool.acquire().await?, reusable: false };
            let mut tx = checkout.connection.begin_with(begin).await?;
            match f(&mut tx).await {
                Ok(v) => {
                    committing = true;
                    let result = tx.commit().await.map_err(Error::commit);
                    let retryable = result.as_ref().is_err_and(Error::is_retryable);
                    checkout.reusable = result.is_ok() || retryable;
                    if track_committed && !retryable {
                        crate::limits::mark_committed();
                    }
                    result.map(|()| v)
                }
                Err(e) => {
                    checkout.reusable = tx.rollback().await.is_ok();
                    Err(e)
                }
            }
        };
        // Keep the result even if the deadline cuts short review-writer cleanup.
        let _ = tokio::time::timeout_at(deadline, crate::prs::review_gate::scoped(pool, async {
            completed = Some(once.await);
        })).await;
        let r = match completed {
            Some(r) => r,
            None if committing => {
                if track_committed {
                    crate::limits::mark_committed();
                }
                return Err(Error::unknown_commit("transaction deadline expired"));
            }
            None => return Err(Error::busy()),
        };
        match r {
            Err(e) if e.is_retryable() => {
                let wake = tokio::time::Instant::now() + retry_delay(attempt, 6);
                if wake >= deadline {
                    return Err(Error::busy());
                }
                tokio::time::sleep_until(wake).await;
            }
            r => return r,
        }
    }
}

/// A response that failed on a retryable database error ([`Error::is_retryable`]); set by the error's `IntoResponse`.
#[derive(Clone, Copy, Debug)]
pub struct Retryable;

pub(crate) const UPLOAD_LIMIT: usize = 2 << 30;

/// Most bytes of a request body: what the routes accept (`api::router`'s `DefaultBodyLimit`s).
pub fn body_limit(path: &str) -> usize {
    if path.strip_prefix("/v1/projects/").and_then(|p| p.strip_suffix("/objects")).is_some_and(|p| !p.is_empty() && !p.contains('/')) {
        UPLOAD_LIMIT
    } else if !path.is_empty() && !path.starts_with("/v1/") {
        256 << 10
    } else {
        64 << 20
    }
}

/// Middleware: run a request again, with capped and jittered backoff until [`TRANSACTION_DEADLINE`], when it fails on a retryable database error outside a [`transaction`] (which retries itself): an autocommit read racing a schema change on YugabyteDB, a restarted read (BUG-838). A request runs again only while nothing it did was committed by a transaction; what it did outside one is idempotent (content-addressed objects, `ON CONFLICT DO NOTHING` memos, single-use challenges that fail closed). The body is buffered (as the handlers' extractors do).
pub async fn retry_requests(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, body_limit(parts.uri.path())).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large or unreadable").into_response(),
    };
    let deadline = tokio::time::Instant::now() + TRANSACTION_DEADLINE;
    let mut attempt: u32 = 0;
    loop {
        attempt += 1;
        let req = Request::from_parts(parts.clone(), Body::from(body.clone()));
        let committed = Arc::new(AtomicBool::new(false));
        let response = crate::limits::with_committed(committed.clone(), next.clone().run(req)).await;
        if committed.load(Ordering::Acquire) {
            // vl also retries busy, warming and rate-limit answers without the
            // server-only Retryable extension. Do not replay a committed POST.
            if !parts.method.is_safe() && matches!(response.status(), StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS) {
                return Error::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "committed",
                    "a write committed but the request could not finish; check its result before submitting it again",
                ).into_response();
            }
            return response;
        }
        if response.extensions().get::<Retryable>().is_none() {
            return response;
        }
        let wake = tokio::time::Instant::now() + retry_delay(attempt, 6);
        if wake >= deadline {
            return Error::busy().into_response();
        }
        tokio::time::sleep_until(wake).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_zero_sized_pool_is_a_configuration_error_before_connecting() {
        for result in [connect("postgres://localhost/veil", 0).await, connect_lazy("postgres://localhost/veil", 0)] {
            assert!(result.unwrap_err().to_string().contains("--db-connections"));
        }
    }

    #[test]
    fn database_tls_uses_decoded_keys_and_validates_the_effective_mode() {
        let bad = Some(std::ffi::OsStr::new("requrie"));
        for url in ["postgres://db/?%73slmode=require", "postgres://db/?ssl%2Dmode=%72equire"] {
            for env in [None, bad] {
                assert!(matches!(connect_options(url, env).unwrap().get_ssl_mode(), PgSslMode::Require));
            }
        }
        assert!(connect_options("postgres://db/?%73slmdoe=require", None).is_err());
        assert!(connect_options("postgres://db/?%73slcert=file", None).is_err());
        assert!(connect_options("postgres://db/", bad).unwrap_err().to_string().contains("PGSSLMODE"));
        let full = Some(std::ffi::OsStr::new("verify-full"));
        assert!(matches!(connect_options("postgres://db/", full).unwrap().get_ssl_mode(), PgSslMode::VerifyFull));
        assert!(matches!(connect_options("postgres://db/#?sslmode=require", None).unwrap().get_ssl_mode(), PgSslMode::Disable));
    }

    #[test]
    fn only_the_project_upload_route_gets_the_upload_allowance() {
        assert_eq!(body_limit("/v1/projects/p/objects"), UPLOAD_LIMIT);
        for path in ["/v1/projects/objects", "/v1/projects/p/groups/objects", "/v1/objects/objects"] {
            assert_eq!(body_limit(path), 64 << 20);
        }
        assert_eq!(body_limit("/p/objects"), 256 << 10);
    }

    #[tokio::test]
    async fn a_committed_post_does_not_advertise_replay_after_a_failed_read() {
        use tower::ServiceExt;

        for committed in [false, true] {
            let app = axum::Router::new()
                .route("/", axum::routing::post(move || async move {
                    if committed {
                        crate::limits::mark_committed();
                    }
                    Error::Db(sqlx::Error::PoolTimedOut)
                }))
                .layer(axum::middleware::from_fn(retry_requests));
            let response = app.oneshot(Request::post("/").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.headers().contains_key(axum::http::header::RETRY_AFTER), !committed);
            assert!(response.extensions().get::<Retryable>().is_none());
            let bytes = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["retry_after_ms"].is_number(), !committed);
            assert_eq!(body["code"], if committed { "committed" } else { "busy" });
        }
    }

    #[tokio::test]
    async fn deadline_during_begin_discards_the_checkout_and_during_commit_never_invites_replay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // A minimal local PostgreSQL peer withholds one acknowledgement. Advance
        // time only when SQLx has actually sent the corresponding statement.
        async fn packet(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
            let len = socket.read_u32().await.unwrap();
            let mut buf = vec![0; (len - 4) as usize];
            socket.read_exact(&mut buf).await.unwrap();
            buf
        }
        for commit in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let pool = connect_lazy(&format!("postgres://{}/veil?sslmode=disable", listener.local_addr().unwrap()), 1).unwrap();
            let peer = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                packet(&mut socket).await;
                socket.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I").await.unwrap();
                assert_eq!(socket.read_u8().await.unwrap(), b'Q');
                assert!(packet(&mut socket).await.starts_with(b"BEGIN"));
                if commit {
                    socket.write_all(b"C\0\0\0\x0aBEGIN\0Z\0\0\0\x05T").await.unwrap();
                    assert_eq!(socket.read_u8().await.unwrap(), b'Q');
                    assert!(packet(&mut socket).await.starts_with(b"COMMIT"));
                }
                tokio::time::pause();
                tokio::time::advance(TRANSACTION_DEADLINE + Duration::from_secs(1)).await;
                tokio::time::resume();
                // A reusable session would receive Sync instead of Terminate.
                let mut tag = socket.read_u8().await.unwrap();
                if commit && tag == b'Q' {
                    assert!(packet(&mut socket).await.starts_with(b"ROLLBACK"));
                    tag = socket.read_u8().await.unwrap();
                }
                assert_eq!(tag, b'X');
            };
            let txn = serializable(&pool, |_| Box::pin(async { Ok(()) }));
            let ((), result) = tokio::time::timeout(TRANSACTION_DEADLINE + Duration::from_secs(5), async { tokio::join!(peer, txn) }).await.unwrap();
            let answer = result.unwrap_err().answer();
            assert_eq!(answer.code, if commit { "internal" } else { "busy" });
        }
    }
}
