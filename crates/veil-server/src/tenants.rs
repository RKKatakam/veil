//! Multitenant organizations, quotas, and storage usage accounting.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::{
    auth::Caller,
    db::{transaction, transaction_untracked, Isolation},
    error::{Error, Result},
    Hub, HubState,
};

/// Built-in default tenant ID (unlimited by default; every project without an explicit tenant belongs here).
pub const DEFAULT_TENANT_ID: i64 = 0;

/// Valid tenant slug: 1 to 64 lowercase ASCII letters, digits, `-` or `_`.
pub fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantQuotas {
    #[serde(default)]
    pub max_projects: Option<i64>,
    #[serde(default)]
    pub max_storage_bytes: Option<i64>,
    #[serde(default)]
    pub max_rate_per_second: Option<i32>,
}

impl TenantQuotas {
    fn validate(&self) -> Result<()> {
        if self.max_projects.is_some_and(|v| v < 0) {
            return Err(Error::bad_request("max_projects must be non-negative"));
        }
        if self.max_storage_bytes.is_some_and(|v| v < 0) {
            return Err(Error::bad_request("max_storage_bytes must be non-negative"));
        }
        if self.max_rate_per_second.is_some_and(|v| v <= 0) {
            return Err(Error::bad_request("max_rate_per_second must be positive"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TenantInfo {
    pub id: i64,
    pub slug: String,
    pub created_at: i64,
    pub quotas: TenantQuotas,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant: String,
    pub projects: i64,
    pub stored_bytes: i64,
    pub object_count: i64,
    pub quotas: TenantQuotas,
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantRequest {
    pub slug: String,
    #[serde(default)]
    pub max_projects: Option<i64>,
    #[serde(default)]
    pub max_storage_bytes: Option<i64>,
    #[serde(default)]
    pub max_rate_per_second: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct AddMemberRequest {
    pub person: String,
    #[serde(default = "default_role")]
    pub role: String,
}

fn default_role() -> String {
    "member".to_string()
}

fn not_found(slug: &str) -> Error {
    Error::not_found(format!("no tenant '{slug}' that you can see"))
}

fn quota_exceeded(status: StatusCode, msg: impl Into<String>) -> Error {
    Error::new(status, "quota_exceeded", msg)
}

/// `POST /v1/tenants`: create a tenant; the signed-in caller becomes its admin.
pub async fn create_route(
    State(hub): State<HubState>,
    caller: Caller,
    Json(req): Json<CreateTenantRequest>,
) -> Result<Json<TenantInfo>> {
    let me = caller.person_only()?.clone();
    if !valid_slug(&req.slug) {
        return Err(Error::bad_request("a tenant slug is 1 to 64 lowercase letters, digits, '-' or '_'"));
    }
    let quotas = TenantQuotas {
        max_projects: req.max_projects,
        max_storage_bytes: req.max_storage_bytes,
        max_rate_per_second: req.max_rate_per_second,
    };
    quotas.validate()?;
    let now = veil_core::now_millis();
    let slug = req.slug.clone();
    let id = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let slug = slug.clone();
        Box::pin(async move {
            let exists = || Error::conflict(format!("a tenant named '{slug}' exists"));
            let id: i64 = match sqlx::query_scalar(
                "INSERT INTO tenants (slug, created_by, created_at, max_projects, max_storage_bytes, max_rate_per_second) \
                 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            )
            .bind(&slug)
            .bind(me.id)
            .bind(now)
            .bind(quotas.max_projects)
            .bind(quotas.max_storage_bytes)
            .bind(quotas.max_rate_per_second)
            .fetch_one(&mut *c)
            .await
            {
                Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some("23505") => return Err(exists()),
                r => r?,
            };
            sqlx::query("INSERT INTO tenant_members (tenant_id, person_id, role, added_at) VALUES ($1, $2, 'admin', $3)")
                .bind(id)
                .bind(me.id)
                .bind(now)
                .execute(&mut *c)
                .await?;
            Ok(id)
        })
    })
    .await?;
    hub.caches.put_tenant_quota(id, quotas.max_rate_per_second, quotas.max_storage_bytes);
    crate::audit(&hub.db, None, Some(me.id), "create tenant", &req.slug).await;
    Ok(Json(TenantInfo { id, slug: req.slug, created_at: now, quotas }))
}

async fn open_tenant(hub: &Hub, slug: &str, person_id: i64) -> Result<(TenantInfo, String)> {
    if !valid_slug(slug) {
        return Err(not_found(slug));
    }
    type Row = (i64, String, i64, Option<i64>, Option<i64>, Option<i32>, String);
    let row: Option<Row> = sqlx::query_as(
        "SELECT t.id, t.slug, t.created_at, t.max_projects, t.max_storage_bytes, t.max_rate_per_second, m.role \
         FROM tenants t JOIN tenant_members m ON m.tenant_id = t.id \
         WHERE t.slug = $1 AND m.person_id = $2",
    )
    .bind(slug)
    .bind(person_id)
    .fetch_optional(&hub.db)
    .await?;
    let Some((id, slug, created_at, max_projects, max_storage_bytes, max_rate_per_second, role)) = row else {
        return Err(not_found(slug));
    };
    Ok((
        TenantInfo {
            id,
            slug,
            created_at,
            quotas: TenantQuotas { max_projects, max_storage_bytes, max_rate_per_second },
        },
        role,
    ))
}

/// `GET /v1/tenants/{slug}`: inspect tenant metadata and quotas (members only).
pub async fn get_route(
    State(hub): State<HubState>,
    caller: Caller,
    Path(slug): Path<String>,
) -> Result<Json<TenantInfo>> {
    let me = caller.person_only()?;
    let (info, _) = open_tenant(&hub, &slug, me.id).await?;
    Ok(Json(info))
}

/// `PUT /v1/tenants/{slug}/quotas`: update quotas (tenant admins only).
pub async fn update_quotas_route(
    State(hub): State<HubState>,
    caller: Caller,
    Path(slug): Path<String>,
    Json(quotas): Json<TenantQuotas>,
) -> Result<Json<TenantInfo>> {
    let me = caller.person_only()?;
    quotas.validate()?;
    let (mut info, role) = open_tenant(&hub, &slug, me.id).await?;
    if role != "admin" {
        return Err(Error::forbidden("only a tenant admin may change tenant quotas"));
    }
    let tenant_id = info.id;
    let me_id = me.id;
    let max_projects = quotas.max_projects;
    let max_storage_bytes = quotas.max_storage_bytes;
    let max_rate_per_second = quotas.max_rate_per_second;
    transaction(&hub.db, Isolation::ReadCommitted, move |c| {
        Box::pin(async move {
            sqlx::query("SELECT id FROM tenants WHERE id = $1 FOR UPDATE")
                .bind(tenant_id)
                .fetch_optional(&mut *c)
                .await?;
            let caller_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM tenant_members WHERE tenant_id = $1 AND person_id = $2",
            )
            .bind(tenant_id)
            .bind(me_id)
            .fetch_optional(&mut *c)
            .await?;
            if caller_role.as_deref() != Some("admin") {
                return Err(Error::forbidden("only a tenant admin may change tenant quotas"));
            }
            sqlx::query(
                "UPDATE tenants SET max_projects = $1, max_storage_bytes = $2, max_rate_per_second = $3 WHERE id = $4",
            )
            .bind(max_projects)
            .bind(max_storage_bytes)
            .bind(max_rate_per_second)
            .bind(tenant_id)
            .execute(&mut *c)
            .await?;
            Ok(())
        })
    })
    .await?;
    hub.caches.put_tenant_quota(info.id, quotas.max_rate_per_second, quotas.max_storage_bytes);
    info.quotas = quotas;
    crate::audit(&hub.db, None, Some(me.id), "update tenant quotas", &slug).await;
    Ok(Json(info))
}

/// `GET /v1/tenants/{slug}/usage`: aggregate project count and stored bytes across all projects owned by this tenant (members only).
pub async fn usage_route(
    State(hub): State<HubState>,
    caller: Caller,
    Path(slug): Path<String>,
) -> Result<Json<TenantUsage>> {
    let me = caller.person_only()?;
    let (info, _) = open_tenant(&hub, &slug, me.id).await?;
    let (projects, stored_bytes, object_count): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(p.id), COALESCE(SUM(u.stored_bytes), 0)::BIGINT, COALESCE(SUM(u.object_count), 0)::BIGINT \
         FROM projects p LEFT JOIN project_usage u ON u.project_id = p.id \
         WHERE p.tenant_id = $1",
    )
    .bind(info.id)
    .fetch_one(&hub.db)
    .await?;
    Ok(Json(TenantUsage {
        tenant: info.slug,
        projects,
        stored_bytes,
        object_count,
        quotas: info.quotas,
    }))
}

/// `POST /v1/tenants/{slug}/members`: add or update a member's role (tenant admins only).
pub async fn add_member_route(
    State(hub): State<HubState>,
    caller: Caller,
    Path(slug): Path<String>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<serde_json::Value>> {
    let me = caller.person_only()?;
    let (info, role) = open_tenant(&hub, &slug, me.id).await?;
    if role != "admin" {
        return Err(Error::forbidden("only a tenant admin may manage tenant members"));
    }
    if !matches!(req.role.as_str(), "member" | "admin") {
        return Err(Error::bad_request("role must be 'member' or 'admin'"));
    }
    let person_id: Option<i64> = sqlx::query_scalar("SELECT id FROM people WHERE name = $1")
        .bind(&req.person)
        .fetch_optional(&hub.db)
        .await?;
    let Some(person_id) = person_id else {
        return Err(Error::not_found(format!("no person named '{}'", req.person)));
    };
    let tenant_id = info.id;
    let me_id = me.id;
    let new_role = req.role.clone();
    transaction(&hub.db, Isolation::ReadCommitted, move |c| {
        let new_role = new_role.clone();
        Box::pin(async move {
            sqlx::query("SELECT id FROM tenants WHERE id = $1 FOR UPDATE")
                .bind(tenant_id)
                .fetch_optional(&mut *c)
                .await?;
            let caller_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM tenant_members WHERE tenant_id = $1 AND person_id = $2",
            )
            .bind(tenant_id)
            .bind(me_id)
            .fetch_optional(&mut *c)
            .await?;
            if caller_role.as_deref() != Some("admin") {
                return Err(Error::forbidden("only a tenant admin may manage tenant members"));
            }
            if new_role == "member" {
                let other_admins: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM tenant_members WHERE tenant_id = $1 AND role = 'admin' AND person_id <> $2",
                )
                .bind(tenant_id)
                .bind(person_id)
                .fetch_one(&mut *c)
                .await?;
                if other_admins == 0 {
                    return Err(Error::bad_request("cannot demote the last admin of a tenant"));
                }
            }
            sqlx::query(
                "INSERT INTO tenant_members (tenant_id, person_id, role, added_at) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, person_id) DO UPDATE SET role = EXCLUDED.role",
            )
            .bind(tenant_id)
            .bind(person_id)
            .bind(&new_role)
            .bind(veil_core::now_millis())
            .execute(&mut *c)
            .await?;
            Ok(())
        })
    })
    .await?;
    crate::audit(&hub.db, None, Some(me.id), "add tenant member", &format!("{slug}:{}", req.person)).await;
    Ok(Json(serde_json::json!({ "tenant": slug, "person": req.person, "role": req.role })))
}

/// Resolve and authorize the tenant for `create_project`, checking the tenant's `max_projects` quota inside the project-creation transaction.
pub(crate) async fn resolve_for_new_project(
    c: &mut PgConnection,
    person_id: i64,
    tenant_slug: Option<&str>,
) -> Result<i64> {
    let (tenant_id, max_projects): (i64, Option<i64>) = match tenant_slug {
        None => {
            let row: Option<(i64, Option<i64>)> = sqlx::query_as(
                "SELECT id, max_projects FROM tenants WHERE id = $1",
            )
            .bind(DEFAULT_TENANT_ID)
            .fetch_optional(&mut *c)
            .await?;
            match row {
                Some((id, Some(_))) => {
                    // Lock the default tenant row only when a project limit is configured,
                    // serializing concurrent project creation against `max_projects`.
                    let locked: Option<(i64, Option<i64>)> = sqlx::query_as(
                        "SELECT id, max_projects FROM tenants WHERE id = $1 FOR UPDATE",
                    )
                    .bind(id)
                    .fetch_optional(&mut *c)
                    .await?;
                    locked.unwrap_or((DEFAULT_TENANT_ID, None))
                }
                Some(r) => r,
                None => (DEFAULT_TENANT_ID, None),
            }
        }
        Some(slug) => {
            if !valid_slug(slug) {
                return Err(not_found(slug));
            }
            let row: Option<(i64, Option<i64>)> = sqlx::query_as(
                "SELECT t.id, t.max_projects FROM tenants t \
                 JOIN tenant_members m ON m.tenant_id = t.id \
                 WHERE t.slug = $1 AND m.person_id = $2 \
                 FOR UPDATE OF t",
            )
            .bind(slug)
            .bind(person_id)
            .fetch_optional(&mut *c)
            .await?;
            match row {
                Some(r) => r,
                None => return Err(not_found(slug)),
            }
        }
    };
    if let Some(limit) = max_projects {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&mut *c)
            .await?;
        if count >= limit {
            return Err(quota_exceeded(
                StatusCode::FORBIDDEN,
                format!("tenant project quota reached ({count}/{limit})"),
            ));
        }
    }
    Ok(tenant_id)
}

/// An active storage quota reservation for a pending upload or inline change.
/// If dropped without calling [`Self::commit`], any pre-reserved bytes are automatically released.
pub(crate) struct StorageReservation {
    hub: Arc<Hub>,
    project_id: i64,
    reserved_bytes: i64,
    reserved_objects: i64,
    committed: bool,
}

impl StorageReservation {
    /// Finalize storage accounting with the actual newly stored bytes/objects (reconciling any pre-reserved delta).
    /// Runs on a spawned task so client disconnect / request cancellation cannot drop the DB update mid-`.await`.
    pub(crate) async fn commit(mut self, actual_bytes: i64, actual_objects: i64) {
        self.committed = true;
        let delta_bytes = actual_bytes.max(0) - self.reserved_bytes;
        let delta_objects = actual_objects.max(0) - self.reserved_objects;
        if delta_bytes != 0 || delta_objects != 0 {
            let db = self.hub.db.clone();
            let pid = self.project_id;
            let _ = tokio::spawn(async move {
                adjust_storage(&db, pid, delta_bytes, delta_objects).await;
            })
            .await;
        }
    }

    /// Synchronously release a pre-reservation on an error path before returning (so outer `retry_requests` retries never double-count).
    /// Runs on a spawned task so request cancellation cannot abandon the release mid-`.await`.
    pub(crate) async fn release(mut self) {
        self.committed = true;
        if self.reserved_bytes > 0 || self.reserved_objects > 0 {
            let db = self.hub.db.clone();
            let pid = self.project_id;
            let bytes = -self.reserved_bytes;
            let objects = -self.reserved_objects;
            let _ = tokio::spawn(async move {
                adjust_storage(&db, pid, bytes, objects).await;
            })
            .await;
        }
    }
}

impl Drop for StorageReservation {
    fn drop(&mut self) {
        if !self.committed && (self.reserved_bytes > 0 || self.reserved_objects > 0) {
            let db = self.hub.db.clone();
            let pid = self.project_id;
            let bytes = -self.reserved_bytes;
            let objects = -self.reserved_objects;
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    adjust_storage(&db, pid, bytes, objects).await;
                });
            }
        }
    }
}

/// Atomically check and reserve `incoming_bytes` against `project_id`'s tenant `max_storage_bytes` quota.
/// Returns in O(1) without DB I/O when the tenant's cached quota is unlimited (`None`).
pub(crate) async fn reserve_storage(
    hub: &Arc<Hub>,
    project_id: i64,
    incoming_bytes: i64,
    incoming_objects: i64,
) -> Result<StorageReservation> {
    let incoming_bytes = incoming_bytes.max(0);
    let incoming_objects = incoming_objects.max(0);
    if incoming_bytes <= 0 {
        return Ok(StorageReservation {
            hub: hub.clone(),
            project_id,
            reserved_bytes: 0,
            reserved_objects: 0,
            committed: false,
        });
    }
    let tenant_id = match hub.caches.project_tenant_storage_limit(project_id) {
        Some((tid, Some(_))) => tid,
        Some((_, None)) => {
            return Ok(StorageReservation {
                hub: hub.clone(),
                project_id,
                reserved_bytes: 0,
                reserved_objects: 0,
                committed: false,
            });
        }
        None => {
            let row: Option<(i64, Option<i32>, Option<i64>)> = sqlx::query_as(
                "SELECT p.tenant_id, t.max_rate_per_second, t.max_storage_bytes \
                 FROM projects p LEFT JOIN tenants t ON t.id = p.tenant_id WHERE p.id = $1",
            )
            .bind(project_id)
            .fetch_optional(&hub.db)
            .await?;
            let Some((tid, rate, limit)) = row else {
                return Ok(StorageReservation {
                    hub: hub.clone(),
                    project_id,
                    reserved_bytes: 0,
                    reserved_objects: 0,
                    committed: false,
                });
            };
            hub.caches.put_project_tenant(project_id, tid);
            hub.caches.put_tenant_quota(tid, rate, limit);
            if limit.is_none() {
                return Ok(StorageReservation {
                    hub: hub.clone(),
                    project_id,
                    reserved_bytes: 0,
                    reserved_objects: 0,
                    committed: false,
                });
            }
            tid
        }
    };
    // Lock the tenant row and reserve bytes atomically so concurrent uploads cannot race past `max_storage_bytes`.
    // Uses `transaction_untracked` so this reversible pre-reservation does not disable outer `retry_requests` middleware.
    let now = veil_core::now_millis();
    let reserved = transaction_untracked(&hub.db, Isolation::ReadCommitted, move |c| {
        Box::pin(async move {
            let limit: Option<i64> = sqlx::query_scalar::<_, Option<i64>>(
                "SELECT max_storage_bytes FROM tenants WHERE id = $1 FOR UPDATE",
            )
            .bind(tenant_id)
            .fetch_optional(&mut *c)
            .await?
            .flatten();
            let Some(limit) = limit else {
                return Ok(false);
            };
            let used: i64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(u.stored_bytes), 0)::BIGINT \
                 FROM projects p LEFT JOIN project_usage u ON u.project_id = p.id \
                 WHERE p.tenant_id = $1",
            )
            .bind(tenant_id)
            .fetch_one(&mut *c)
            .await?;
            if used.saturating_add(incoming_bytes) > limit {
                return Err(quota_exceeded(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("tenant storage quota exceeded ({used} + {incoming_bytes} > {limit} bytes)"),
                ));
            }
            sqlx::query(
                "INSERT INTO project_usage (project_id, stored_bytes, object_count, updated_at) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (project_id) DO UPDATE SET \
                     stored_bytes = GREATEST(0, project_usage.stored_bytes + EXCLUDED.stored_bytes), \
                     object_count = GREATEST(0, project_usage.object_count + EXCLUDED.object_count), \
                     updated_at = EXCLUDED.updated_at",
            )
            .bind(project_id)
            .bind(incoming_bytes)
            .bind(incoming_objects)
            .bind(now)
            .execute(&mut *c)
            .await?;
            Ok(true)
        })
    })
    .await?;
    Ok(StorageReservation {
        hub: hub.clone(),
        project_id,
        reserved_bytes: if reserved { incoming_bytes } else { 0 },
        reserved_objects: if reserved { incoming_objects } else { 0 },
        committed: false,
    })
}

pub(crate) async fn adjust_storage(db: &sqlx::PgPool, project_id: i64, delta_bytes: i64, delta_objects: i64) {
    if delta_bytes == 0 && delta_objects == 0 {
        return;
    }
    let now = veil_core::now_millis();
    for attempt in 1u32..=6 {
        let res = sqlx::query(
            "INSERT INTO project_usage (project_id, stored_bytes, object_count, updated_at) \
             VALUES ($1, GREATEST(0, $2), GREATEST(0, $3), $4) \
             ON CONFLICT (project_id) DO UPDATE SET \
                 stored_bytes = GREATEST(0, project_usage.stored_bytes + $2), \
                 object_count = GREATEST(0, project_usage.object_count + $3), \
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(project_id)
        .bind(delta_bytes)
        .bind(delta_objects)
        .bind(now)
        .execute(db)
        .await;
        match res {
            Ok(_) => return,
            Err(e) => {
                let err = Error::from(e);
                if err.is_retryable() && attempt < 6 {
                    let cap = 5u64 << attempt.min(5);
                    let jitter = u64::from(u16::from_le_bytes(veil_core::crypto::random_bytes::<2>()));
                    tokio::time::sleep(std::time::Duration::from_millis(cap / 2 + jitter % cap)).await;
                } else {
                    eprintln!("veil-server: project_usage adjust failed for project {project_id}: {err:?}");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_validation_accepts_clean_and_rejects_bad() {
        assert!(valid_slug("acme"));
        assert!(valid_slug("org-42_prod"));
        assert!(!valid_slug(""));
        assert!(!valid_slug("Acme"));
        assert!(!valid_slug("a/b"));
        assert!(!valid_slug("a.b"));
        assert!(!valid_slug(&"a".repeat(65)));
    }

    #[test]
    fn quota_validation_rejects_negative_or_zero_rate() {
        assert!(TenantQuotas { max_projects: Some(0), max_storage_bytes: Some(0), max_rate_per_second: Some(1) }.validate().is_ok());
        assert!(TenantQuotas { max_projects: Some(-1), ..Default::default() }.validate().is_err());
        assert!(TenantQuotas { max_storage_bytes: Some(-1), ..Default::default() }.validate().is_err());
        assert!(TenantQuotas { max_rate_per_second: Some(0), ..Default::default() }.validate().is_err());
    }
}
