//! Multitenant organizations, quotas, and storage usage accounting.
//!
//! Every project belongs to a tenant (`projects.tenant_id`, defaulting to `0`
//! for the built-in unlimited `default` tenant). Tenants can set optional
//! `max_projects`, `max_storage_bytes`, and `max_rate_per_second` quotas to
//! isolate noisy organizations on a shared Hub cluster.
//!
//! Visibility follows `docs/VISIBILITY.md`: non-members receive `404` on
//! tenant routes so tenant slugs are never an existence oracle.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::{
    auth::Caller,
    error::{Error, Result},
    Hub, HubState,
};

/// Built-in default tenant ID (unlimited by default; every project without an
/// explicit tenant belongs here).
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

/// Load a tenant and verify that `person_id` is a member (returning `404` if
/// the tenant does not exist OR the caller is not a member).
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
    sqlx::query(
        "UPDATE tenants SET max_projects = $1, max_storage_bytes = $2, max_rate_per_second = $3 WHERE id = $4",
    )
    .bind(quotas.max_projects)
    .bind(quotas.max_storage_bytes)
    .bind(quotas.max_rate_per_second)
    .bind(info.id)
    .execute(&hub.db)
    .await?;
    hub.caches.put_tenant_quota(info.id, quotas.max_rate_per_second, quotas.max_storage_bytes);
    info.quotas = quotas;
    crate::audit(&hub.db, None, Some(me.id), "update tenant quotas", &slug).await;
    Ok(Json(info))
}

/// `GET /v1/tenants/{slug}/usage`: aggregate project count and stored bytes
/// across all projects owned by this tenant (members only).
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

/// `POST /v1/tenants/{slug}/members`: add or update a member's role (tenant
/// admins only).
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
    sqlx::query(
        "INSERT INTO tenant_members (tenant_id, person_id, role, added_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, person_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(info.id)
    .bind(person_id)
    .bind(&req.role)
    .bind(veil_core::now_millis())
    .execute(&hub.db)
    .await?;
    crate::audit(&hub.db, None, Some(me.id), "add tenant member", &format!("{slug}:{}", req.person)).await;
    Ok(Json(serde_json::json!({ "tenant": slug, "person": req.person, "role": req.role })))
}

/// Resolve and authorize the tenant for `create_project`, checking the
/// tenant's `max_projects` quota inside the project-creation transaction.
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
            row.unwrap_or((DEFAULT_TENANT_ID, None))
        }
        Some(slug) => {
            if !valid_slug(slug) {
                return Err(not_found(slug));
            }
            let row: Option<(i64, Option<i64>)> = sqlx::query_as(
                "SELECT t.id, t.max_projects FROM tenants t \
                 JOIN tenant_members m ON m.tenant_id = t.id \
                 WHERE t.slug = $1 AND m.person_id = $2",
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

/// Check whether adding `incoming_bytes` to `project_id` would exceed its
/// tenant's `max_storage_bytes` quota. Returns `Ok(())` in O(1) without DB I/O
/// when the tenant's cached quota is unlimited (`None`).
pub(crate) async fn check_storage_quota(hub: &Hub, project_id: i64, incoming_bytes: i64) -> Result<()> {
    if incoming_bytes <= 0 {
        return Ok(());
    }
    let (tenant_id, limit) = match hub.caches.project_tenant_storage_limit(project_id) {
        Some((tid, Some(limit))) => (tid, limit),
        Some((_, None)) => return Ok(()),
        None => {
            let row: Option<(i64, Option<i32>, Option<i64>)> = sqlx::query_as(
                "SELECT p.tenant_id, t.max_rate_per_second, t.max_storage_bytes \
                 FROM projects p LEFT JOIN tenants t ON t.id = p.tenant_id WHERE p.id = $1",
            )
            .bind(project_id)
            .fetch_optional(&hub.db)
            .await?;
            let Some((tid, rate, limit)) = row else { return Ok(()) };
            hub.caches.put_project_tenant(project_id, tid);
            hub.caches.put_tenant_quota(tid, rate, limit);
            match limit {
                Some(limit) => (tid, limit),
                None => return Ok(()),
            }
        }
    };
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(u.stored_bytes), 0)::BIGINT \
         FROM projects p LEFT JOIN project_usage u ON u.project_id = p.id \
         WHERE p.tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&hub.db)
    .await?;
    if used.saturating_add(incoming_bytes) > limit {
        return Err(quota_exceeded(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("tenant storage quota exceeded ({used} + {incoming_bytes} > {limit} bytes)"),
        ));
    }
    Ok(())
}

/// Record newly stored bytes/objects for `project_id` in `project_usage`.
/// Best-effort: storage accounting errors never fail an already-committed upload.
pub(crate) async fn record_storage(hub: &Hub, project_id: i64, added_bytes: i64, added_objects: i64) {
    if added_bytes <= 0 && added_objects <= 0 {
        return;
    }
    let _ = sqlx::query(
        "INSERT INTO project_usage (project_id, stored_bytes, object_count, updated_at) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (project_id) DO UPDATE SET \
             stored_bytes = project_usage.stored_bytes + EXCLUDED.stored_bytes, \
             object_count = project_usage.object_count + EXCLUDED.object_count, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(project_id)
    .bind(added_bytes.max(0))
    .bind(added_objects.max(0))
    .bind(veil_core::now_millis())
    .execute(&hub.db)
    .await;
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
