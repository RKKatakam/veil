//! The HTTPS routes (`docs/HUB.md` §4; [`veil_core::hub::wire`]).

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde::Deserialize;
use sqlx::PgConnection;
use veil_core::{
    hub::encoding,
    hub::wire::{
        join_valid, vouch_valid, AccessInfo, AdminsInfo, Devices, FetchRequest, GroupChange, GroupInfo, HistoryRequest, InviteRequest, Join,
        JoinRequest, Joined, PendingDevice, PushRequest, PushResult, RemoveDevice, Tips, Vouch, VouchRequest, MAX_WANTS,
    },
    keychain::{validate_scope_name, KeyRing, Keychain, RingMerge},
    policy::valid_principal_name,
    MemoryBackend, StorageBackend, VPath,
};

use crate::{
    auth::{self, Caller},
    error::{Error, Result},
    perm::{self, Binding, Project, Viewer},
    sync, HubState,
};

pub fn router(hub: HubState) -> Router {
    Router::new()
        .route("/v1/auth/challenge", post(auth::challenge))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/sessions/agent", post(auth::agent_session))
        .route("/v1/sessions/ci", post(crate::ci::ci_session))
        .route("/v1/sessions/web", post(auth::web_session))
        .route("/v1/sessions/web-enroll", post(auth::web_enroll_session))
        .route("/v1/people/{name}/devices", get(devices))
        .route("/v1/people/{name}/pending/{fingerprint}", get(pending_device))
        .route("/v1/devices/vouch", post(vouch))
        .route("/v1/devices/remove", post(remove_device))
        .route("/v1/projects/{p}/invites", post(create_invite))
        .route("/v1/projects/{p}/invites/join", post(join))
        .route("/v1/projects/{p}/keys/pending", get(pending_keys))
        .route("/v1/projects/{p}", post(create_project))
        .route("/v1/tenants", post(crate::tenants::create_route))
        .route("/v1/tenants/{slug}", get(crate::tenants::get_route))
        .route("/v1/tenants/{slug}/quotas", put(crate::tenants::update_quotas_route))
        .route("/v1/tenants/{slug}/usage", get(crate::tenants::usage_route))
        .route("/v1/tenants/{slug}/members", post(crate::tenants::add_member_route))
        .route("/v1/projects/{p}/tips", get(tips))
        .route("/v1/projects/{p}/history", post(history))
        .route("/v1/projects/{p}/fetch", post(fetch))
        .route("/v1/projects/{p}/subtree", get(crate::subtree::subtree))
        .route("/v1/projects/{p}/objects", post(objects).layer(DefaultBodyLimit::max(crate::db::body_limit("/objects"))))
        .route("/v1/projects/{p}/push", post(push))
        .route("/v1/projects/{p}/changes", post(changes))
        .route("/v1/projects/{p}/land", post(land))
        .route("/v1/projects/{p}/land/{ticket}", get(land_status))
        .route("/v1/projects/{p}/events", get(crate::events::route))
        .route("/v1/projects/{p}/checks", post(crate::ci::post_check_route).get(crate::ci::list_checks_route))
        .route("/v1/projects/{p}/tested/{branch}", get(crate::ci::tested_route))
        .route("/v1/projects/{p}/bisect/{branch}", get(crate::bisect::status_route))
        .route("/v1/projects/{p}/access", get(access))
        .route("/v1/projects/{p}/groups", get(list_groups))
        .route("/v1/projects/{p}/groups/{g}", post(create_group).delete(delete_group))
        .route("/v1/projects/{p}/groups/{g}/members", post(add_members))
        .route("/v1/projects/{p}/groups/{g}/members/remove", post(remove_members))
        .route("/v1/projects/{p}/groups/{g}/managers", post(add_managers))
        .route("/v1/projects/{p}/admins", get(list_admins).post(add_admins))
        .route("/v1/projects/{p}/admins/remove", post(remove_admins))
        .route("/v1/projects/{p}/rings", get(get_rings))
        .route("/v1/projects/{p}/rings/{scope}", post(post_ring).get(get_ring))
        .route("/v1/projects/{p}/shares", get(crate::shares::list).post(crate::shares::put))
        .route("/v1/projects/{p}/shares/remove", post(crate::shares::remove))
        .route("/v1/projects/{p}/embargoes/{id}/release", post(crate::embargo::release_route))
        .route("/v1/objects/{p}/{id}", get(crate::grant::get_object))
        .route("/v1/objects/{target}", post(crate::grant::batch))
        .route("/v1/epochs", get(crate::grant::epochs))
        .route("/v1/grant-key", get(crate::grant::grant_key))
        .route("/v1/cache/epochs", post(crate::cache::feed::epochs))
        .route("/v1/projects/{p}/q/log", get(crate::query::log_route))
        .route("/v1/projects/{p}/q/show", get(crate::query::show_route))
        .route("/v1/projects/{p}/q/tree", get(crate::query::tree_route))
        .route("/v1/projects/{p}/q/file", get(crate::web::guarded_file_route))
        .route("/v1/projects/{p}/q/diff", get(crate::query::diff_route))
        .route("/v1/projects/{p}/q/ancestry", post(crate::query::ancestry_route))
        .route("/v1/projects/{p}/q/blame", get(crate::query::blame_route))
        .route("/v1/projects/{p}/q/history", get(crate::query::history_route))
        .route("/v1/projects/{p}/prs", get(crate::prs::list_route).post(crate::prs::create_route))
        .route("/v1/projects/{p}/prs/{id}", get(crate::prs::show_route))
        .route("/v1/projects/{p}/prs/{id}/diff", get(crate::prs::diff_route))
        .route("/v1/projects/{p}/prs/{id}/revisions", post(crate::prs::revision_route))
        .route("/v1/projects/{p}/prs/{id}/close", post(crate::prs::close_route))
        .route("/v1/projects/{p}/prs/{id}/threads", get(crate::prs::threads_route).post(crate::prs::new_thread_route))
        .route("/v1/projects/{p}/prs/{id}/threads/{t}", get(crate::prs::thread_get_route).post(crate::prs::thread_route))
        .route("/v1/projects/{p}/prs/{id}/reviews", post(crate::prs::review_route))
        .route("/v1/projects/{p}/prs/{id}/reviews/dismiss", post(crate::prs::dismiss_route))
        .route("/v1/projects/{p}/prs/{id}/land", post(crate::prs::land_route))
        .route("/v1/projects/{p}/q/resolve", get(crate::query::resolve_route))
        .route("/v1/projects/{p}/q/generations", post(crate::query::generations_route))
        .route("/v1/projects/{p}/q/search", get(crate::search::search_route))
        .route("/v1/projects/{p}/q/grep", get(crate::search::grep_route))
        .route("/v1/projects/{p}/health", get(crate::limits::health::route))
        .route("/v1/projects/{p}/web-secrets", post(crate::web::secrets::set_web_secrets_api_route))
        .route("/v1/projects/{p}/web/rings", get(crate::web::secrets::web_rings_route))
        .route("/v1/projects/{p}/web/ciphertext", get(crate::web::secrets::web_ciphertext_route))
        .route("/", get(crate::web::home_route))
        .route("/about", get(crate::web::about_route))
        .route("/login", get(crate::web::login_page_route))
        .route("/static/{asset}", get(crate::web::static_route))
        .route("/web/session", post(crate::web::adopt_session_route))
        .route("/web/passkey/register/begin", post(crate::web::passkey::register_begin_route))
        .route("/web/passkey/register/finish", post(crate::web::passkey::register_finish_route))
        .route("/web/passkey/login/begin", post(crate::web::passkey::login_begin_route))
        .route("/web/passkey/login/finish", post(crate::web::passkey::login_finish_route))
        .route("/web/logout", post(crate::web::logout_route))
        .route("/devices", get(crate::web::devices::devices_page_route))
        .route("/web/devices/remove", post(crate::web::devices::remove_browser_route))
        .route("/p/{p}", get(crate::web::project_overview_route))
        .route("/p/{p}/tree", get(crate::web::tree_root_route))
        .route("/p/{p}/tree/{*path}", get(crate::web::tree_path_route))
        .route("/p/{p}/file/{*path}", get(crate::web::file_route))
        .route("/p/{p}/blame/{*path}", get(crate::web::blame_route))
        .route("/p/{p}/history/{*path}", get(crate::web::file_history_route))
        .route("/p/{p}/log", get(crate::web::log_route))
        .route("/p/{p}/commit/{rev}", get(crate::web::commit_route))
        .route("/p/{p}/search", get(crate::web::search_route))
        .route("/p/{p}/prs", get(crate::web::prs_list_route).post(crate::web::prs_create_route))
        .route("/p/{p}/prs/{id}", get(crate::web::pr_show_route))
        .route("/p/{p}/prs/{id}/threads", post(crate::web::pr_new_thread_route))
        .route("/p/{p}/prs/{id}/threads/{t}", post(crate::web::pr_thread_update_route))
        .route("/p/{p}/prs/{id}/reviews", post(crate::web::pr_review_route))
        .route("/p/{p}/prs/{id}/close", post(crate::web::pr_close_route))
        .route("/p/{p}/prs/{id}/land", post(crate::web::pr_land_route))
        .route("/p/{p}/prs/{id}/dismiss", post(crate::web::pr_dismiss_route))
        .route("/p/{p}/admin", get(crate::web::admin_route))
        .route("/p/{p}/admin/web-secrets", post(crate::web::secrets::admin_web_secrets_form_route))
        .route("/p/{p}/admin/groups", post(crate::web::admin_create_group_route))
        .route("/p/{p}/admin/groups/{g}/delete", post(crate::web::admin_delete_group_route))
        .route("/p/{p}/admin/groups/{g}/members", post(crate::web::admin_members_route))
        .route("/p/{p}/web/secrets.js", get(crate::web::secrets::project_secrets_js_route))
        .route("/p/{p}/web/secret-worker.js", get(crate::web::secrets::project_secret_worker_js_route))
        .route("/p/{p}/web/secret-worker.wasm", get(crate::web::secrets::project_secret_worker_wasm_route))
        .layer(DefaultBodyLimit::max(crate::db::body_limit("")))
        .layer(axum::middleware::from_fn(crate::db::retry_requests))
        .layer(axum::middleware::from_fn(crate::web::layer))
        .layer(axum::middleware::from_fn_with_state(hub.clone(), crate::limits::admit))
        .with_state(hub)
}

#[derive(Deserialize, Default)]
struct DevicesParams {
    project: Option<String>,
}

async fn devices(
    State(hub): State<HubState>,
    caller: Caller,
    Path(name): Path<String>,
    Query(params): Query<DevicesParams>,
) -> Result<Json<Devices>> {
    let me = caller.signed_in()?.clone();
    let pid = match &params.project {
        Some(p) if !p.is_empty() => {
            let (project, viewer) = perm::open(&hub, p, &caller).await?;
            if !project.participant(&viewer) {
                return Err(Error::not_found("no such project that you can see"));
            }
            Some(project.id)
        }
        _ => None,
    };
    let mut list = device_list(&hub, &name, pid).await?;
    if me.name == name && me.agent.is_none() {
        list.0.passkeys = passkeys_of(&hub.db, me.id).await?;
    }
    Ok(list)
}

/// A person's passkeys of the web client: every browser device of theirs that is not removed, with or without device keys (BUG-1901), oldest first.
pub(crate) async fn passkeys_of(db: &sqlx::PgPool, person: i64) -> Result<Vec<veil_core::hub::wire::Passkey>> {
    type Row = (Option<String>, Option<String>, i64, bool, bool);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.fingerprint, w.label, w.created_at, d.prf_supported, d.pending FROM webauthn_credentials w \
         JOIN devices d ON d.id = w.device_id WHERE d.person_id = $1 AND d.browser AND d.removed_at IS NULL ORDER BY d.id",
    )
    .bind(person)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(fingerprint, label, enrolled_at, opens_secrets, pending)| {
            Some(veil_core::hub::wire::Passkey { fingerprint: fingerprint?, label, enrolled_at, opens_secrets, confirmed: !pending })
        })
        .collect())
}

/// Remove one of a person's own devices everywhere: it no longer signs in (its sessions end, and a browser device's passkey is deleted), and the server keeps no wrapped key for it. The caller then queues the key rotation ([`queue_key_requests_for_person`]). One place for `vl identity remove` and the web client's "Remove this browser".
pub(crate) async fn remove_own_device(c: &mut sqlx::PgConnection, id: i64) -> Result<()> {
    sqlx::query("UPDATE devices SET removed_at = $1 WHERE id = $2").bind(veil_core::now_millis()).bind(id).execute(&mut *c).await?;
    sqlx::query("DELETE FROM sessions WHERE device_id = $1").bind(id).execute(&mut *c).await?;
    sqlx::query("DELETE FROM webauthn_credentials WHERE device_id = $1").bind(id).execute(&mut *c).await?;
    sqlx::query("DELETE FROM browser_device_rings WHERE device_id = $1").bind(id).execute(&mut *c).await?;
    Ok(())
}

async fn device_list(hub: &HubState, name: &str, project: Option<i64>) -> Result<Json<Devices>> {
    let person: Option<i64> = sqlx::query_scalar("SELECT id FROM people WHERE name = $1").bind(name).fetch_optional(&hub.db).await?;
    let Some(person) = person else {
        return Err(Error::not_found(format!("no person named '{name}'")));
    };
    let hide_browser = match project {
        Some(pid) => !crate::web::secrets::is_project_web_secrets_enabled(&hub.db, pid).await?,
        None => false,
    };
    let barred = "EXISTS (SELECT 1 FROM device_bars b WHERE b.device_id = d.id AND b.project_id = $2)";
    let active: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT d.public_identity FROM devices d WHERE d.person_id = $1 AND d.removed_at IS NULL AND NOT d.pending \
         AND NOT {barred} AND d.public_identity <> '' AND (NOT $3 OR NOT d.browser) ORDER BY d.id"
    ))
    .bind(person)
    .bind(project.unwrap_or(-1))
    .bind(hide_browser)
    .fetch_all(&hub.db)
    .await?;
    let mut pending: Vec<String> = sqlx::query_scalar(
        "SELECT public_identity FROM devices WHERE person_id = $1 AND removed_at IS NULL AND pending \
         AND public_identity <> '' AND (NOT $3 OR NOT browser) ORDER BY id DESC LIMIT $2",
    )
    .bind(person)
    .bind(crate::auth::LISTED_PENDING)
    .bind(hide_browser)
    .fetch_all(&hub.db)
    .await?;
    pending.reverse();
    let vouches: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT d.public_identity, v.voucher_key, v.signature FROM device_vouches v JOIN devices d ON d.id = v.device_id \
         JOIN people p ON p.id = d.person_id WHERE p.name = $1 AND d.removed_at IS NULL AND NOT d.pending \
         AND d.public_identity <> '' ORDER BY d.id, v.voucher_key",
    )
    .bind(name)
    .fetch_all(&hub.db)
    .await?;
    let joins: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT i.invite_key, d.public_identity, i.signature FROM invites i JOIN devices d ON d.id = i.device_id \
         JOIN people p ON p.id = d.person_id WHERE p.name = $1 AND d.removed_at IS NULL AND i.signature IS NOT NULL \
         AND d.public_identity <> '' ORDER BY i.used_at",
    )
    .bind(name)
    .fetch_all(&hub.db)
    .await?;
    let removed: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT d.public_identity FROM devices d WHERE d.person_id = $1 AND NOT d.pending AND d.public_identity <> '' \
         AND (d.removed_at IS NOT NULL OR {barred} OR ($3 AND d.browser)) ORDER BY d.id"
    ))
    .bind(person)
    .bind(project.unwrap_or(-1))
    .bind(hide_browser)
    .fetch_all(&hub.db)
    .await?;
    Ok(Json(Devices {
        person: name.to_string(),
        identities: active,
        pending,
        vouches: vouches.into_iter().map(|(device, by, signature)| Vouch { device, by, signature }).collect(),
        joins: joins.into_iter().map(|(key, device, signature)| Join { key, device, signature }).collect(),
        removed,
        passkeys: Vec::new(),
    }))
}

async fn pending_device(
    State(hub): State<HubState>,
    caller: Caller,
    Path((name, fingerprint)): Path<(String, String)>,
) -> Result<Json<PendingDevice>> {
    let me = caller.signed_in()?;
    let fp = veil_core::hub::wire::normalize_fingerprint(&fingerprint).ok_or_else(|| Error::bad_request("not a device fingerprint"))?;
    let found: Option<String> = if me.name == name {
        sqlx::query_scalar(
            "SELECT public_identity FROM devices WHERE person_id = $1 AND pending AND removed_at IS NULL \
             AND fingerprint = $2 AND created_at > $3 ORDER BY id DESC LIMIT 1",
        )
        .bind(me.id)
        .bind(&fp)
        .bind(veil_core::now_millis() - crate::auth::PENDING_TTL_MS)
        .fetch_optional(&hub.db)
        .await?
    } else {
        None
    };
    if let Some(identity) = found {
        return Ok(Json(PendingDevice { identity }));
    }
    if me.name == name {
        let now = veil_core::now_millis();
        sqlx::query(
            "INSERT INTO device_expected (person_id, fingerprint, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (person_id, fingerprint) DO UPDATE SET expires_at = EXCLUDED.expires_at",
        )
        .bind(me.id)
        .bind(&fp)
        .bind(now + crate::auth::EXPECTED_TTL_MS)
        .execute(&hub.db)
        .await?;
        sqlx::query(
            "DELETE FROM device_expected WHERE person_id = $1 AND (expires_at < $2 OR fingerprint NOT IN \
             (SELECT fingerprint FROM device_expected WHERE person_id = $1 ORDER BY expires_at DESC LIMIT $3))",
        )
        .bind(me.id)
        .bind(now)
        .bind(crate::auth::EXPECTED_PER_PERSON)
        .execute(&hub.db)
        .await?;
    }
    Err(Error::not_found(format!(
        "no device of yours waits with the fingerprint {fp}: sign in on it again (`vl login URL --name {name}`), then run \
         this again (it is kept for you for an hour)"
    )))
}

async fn queue_key_request(c: &mut PgConnection, person: i64, project: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO key_requests (project_id, person_id, created_at) VALUES ($1, $2, $3) \
         ON CONFLICT (project_id, person_id) DO UPDATE SET created_at = EXCLUDED.created_at",
    )
    .bind(project)
    .bind(person)
    .bind(veil_core::now_millis())
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn queue_key_requests_everywhere(db: &sqlx::PgPool, person: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO key_requests (project_id, person_id, created_at) \
         SELECT DISTINCT p, $1, $2 FROM (SELECT project_id AS p FROM project_admins WHERE person_id = $1 UNION \
         SELECT g.project_id FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.person_id = $1) t \
         ON CONFLICT (project_id, person_id) DO UPDATE SET created_at = EXCLUDED.created_at",
    )
    .bind(person)
    .bind(veil_core::now_millis())
    .execute(db)
    .await?;
    Ok(())
}

pub(crate) async fn queue_key_requests_for_person(db: &sqlx::PgPool, person: i64) -> Result<()> {
    queue_key_requests_everywhere(db, person).await
}

const KEY_REQUEST_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
const MAX_INVITE_MS: i64 = 30 * 24 * 3600 * 1000;

async fn pending_keys(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>) -> Result<Json<Vec<Devices>>> {
    caller.not_web()?;
    caller.person_only()?;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    sqlx::query("DELETE FROM key_requests WHERE project_id = $1 AND created_at < $2")
        .bind(project.id)
        .bind(veil_core::now_millis() - KEY_REQUEST_TTL_MS)
        .execute(&hub.db)
        .await?;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT p.name FROM key_requests k JOIN people p ON p.id = k.person_id WHERE k.project_id = $1 AND k.created_at > $2 ORDER BY p.name",
    )
    .bind(project.id)
    .bind(veil_core::now_millis() - KEY_REQUEST_TTL_MS)
    .fetch_all(&hub.db)
    .await?;
    let mut out = Vec::new();
    for n in names {
        out.push(device_list(&hub, &n, Some(project.id)).await?.0);
    }
    Ok(Json(out))
}

async fn remove_device(State(hub): State<HubState>, caller: Caller, Json(req): Json<RemoveDevice>) -> Result<Json<Devices>> {
    caller.not_web()?;
    let me = caller.person_only()?.clone();
    let admin_of = match &req.project {
        Some(p) => {
            let (project, viewer) = perm::open(&hub, p, &caller).await?;
            viewer.admin.then_some(project.id)
        }
        None => None,
    };
    let device = req.device.clone();
    let (person, name) = crate::db::serializable(&hub.db, move |c| {
        let device = device.clone();
        let me = me.clone();
        Box::pin(async move {
            let row: Option<(i64, i64, String, String)> = sqlx::query_as(
                "SELECT d.id, d.person_id, d.signing_key, p.name FROM devices d JOIN people p ON p.id = d.person_id \
                 WHERE d.removed_at IS NULL AND (($1 <> '' AND d.public_identity = $1) \
                 OR (d.browser AND d.person_id = $2 AND d.fingerprint = $3)) ORDER BY d.id LIMIT 1",
            )
            .bind(&device)
            .bind(me.id)
            .bind(veil_core::hub::wire::normalize_fingerprint(&device))
            .fetch_optional(&mut *c)
            .await?;
            let Some((id, person, key, name)) = row else {
                return Err(Error::not_found("no such device"));
            };
            let allowed = person == me.id
                || match admin_of {
                    Some(project) => {
                        let takes_part: Option<i64> = sqlx::query_scalar(
                            "SELECT person_id FROM project_admins WHERE project_id = $1 AND person_id = $2 UNION \
                             SELECT m.person_id FROM groups g JOIN group_members m ON m.group_id = g.id WHERE g.project_id = $1 AND m.person_id = $2",
                        )
                        .bind(project)
                        .bind(person)
                        .fetch_optional(&mut *c)
                        .await?;
                        takes_part.is_some()
                    }
                    None => false,
                };
            if !allowed {
                return Err(Error::not_found("no such device"));
            }
            if key == me.device_key {
                return Err(Error::bad_request("this is the device you are using: remove it from another of your devices"));
            }
            if person == me.id {
                remove_own_device(c, id).await?;
            } else {
                let project = admin_of.expect("allowed only as an admin of the project");
                sqlx::query("INSERT INTO device_bars (project_id, device_id, created_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                    .bind(project)
                    .bind(id)
                    .bind(veil_core::now_millis())
                    .execute(&mut *c)
                    .await?;
                sqlx::query("DELETE FROM browser_device_rings WHERE project_id = $1 AND device_id = $2")
                    .bind(project)
                    .bind(id)
                    .execute(&mut *c)
                    .await?;
                queue_key_request(c, person, project).await?;
            }
            Ok((person, name))
        })
    })
    .await?;
    let own = person == caller.person_only()?.id;
    if own {
        queue_key_requests_everywhere(&hub.db, person).await?;
    }
    let what = if own { "remove device" } else { "remove device from project" };
    crate::audit(&hub.db, admin_of, Some(caller.person_only()?.id), what, &format!("{name} ({person}): {}", &req.device[..req.device.len().min(69)])).await;
    let mut list = device_list(&hub, &name, if own { None } else { admin_of }).await?;
    if own {
        list.0.passkeys = passkeys_of(&hub.db, person).await?;
    }
    Ok(list)
}

async fn create_invite(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<InviteRequest>) -> Result<Json<InviteRequest>> {
    caller.not_web()?;
    let me = caller.person_only()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    require_admin(&viewer)?;
    if !veil_core::keychain::valid_verifying_key(&req.key) || req.key != req.key.to_ascii_lowercase() {
        return Err(Error::bad_request("an invite key is an Ed25519 public key in lowercase hex"));
    }
    if !valid_principal_name(&req.person) {
        return Err(Error::bad_request("not a valid person name"));
    }
    let now = veil_core::now_millis();
    if req.expires_at <= now || req.expires_at > now + MAX_INVITE_MS {
        return Err(Error::bad_request("an invite expires within 30 days"));
    }
    let (pid, r) = (project.id, req.clone());
    crate::db::serializable(&hub.db, move |c| {
        let r = r.clone();
        Box::pin(async move {
            let gid = group_id(c, pid, &r.group).await?;
            let done = sqlx::query(
                "INSERT INTO invites (project_id, invite_key, person, group_id, expires_at, created_by, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            )
            .bind(pid)
            .bind(&r.key)
            .bind(&r.person)
            .bind(gid)
            .bind(r.expires_at)
            .bind(me)
            .bind(veil_core::now_millis())
            .execute(&mut *c)
            .await?;
            if done.rows_affected() == 0 {
                return Err(Error::conflict("that invite exists"));
            }
            Ok(())
        })
    })
    .await?;
    crate::audit(&hub.db, Some(project.id), Some(me), "invite", &format!("{} to {}", req.person, req.group)).await;
    Ok(Json(req))
}

async fn join(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<JoinRequest>) -> Result<Json<Joined>> {
    caller.not_web()?;
    let me = caller.person_only()?.clone();
    let mut c = hub.db.acquire().await?;
    let project = perm::load_project(&mut c, &p).await?.ok_or_else(|| Error::not_found("no such invite"))?;
    drop(c);
    let pid = project.id;
    let r = req.clone();
    let (group, person) = crate::db::serializable(&hub.db, move |c| {
        let (r, me) = (r.clone(), me.clone());
        Box::pin(async move {
            let row: Option<(String, i64, i64, Option<i64>)> =
                sqlx::query_as("SELECT person, group_id, expires_at, used_at FROM invites WHERE project_id = $1 AND invite_key = $2")
                    .bind(pid)
                    .bind(&r.key)
                    .fetch_optional(&mut *c)
                    .await?;
            let Some((person, gid, expires_at, used_at)) = row else {
                return Err(Error::not_found("no such invite"));
            };
            if used_at.is_some() {
                return Err(Error::conflict("this invite was already used: ask your admin for a new one"));
            }
            if expires_at < veil_core::now_millis() {
                return Err(Error::conflict("this invite has expired: ask your admin for a new one"));
            }
            if person != me.name {
                return Err(Error::forbidden(format!("this invite is for {person}")));
            }
            let mine: Option<(i64, String)> =
                sqlx::query_as("SELECT id, public_identity FROM devices WHERE signing_key = $1 AND removed_at IS NULL AND NOT pending")
                    .bind(&me.device_key)
                    .fetch_optional(&mut *c)
                    .await?;
            let Some((device_id, identity)) = mine.filter(|(_, i)| *i == r.device) else {
                return Err(Error::bad_request("a device joins for itself"));
            };
            let barred: Option<i64> = sqlx::query_scalar("SELECT device_id FROM device_bars WHERE project_id = $1 AND device_id = $2")
                .bind(pid)
                .bind(device_id)
                .fetch_optional(&mut *c)
                .await?;
            if barred.is_some() {
                return Err(Error::forbidden("an admin removed this device from this project"));
            }
            if !join_valid(&r.key, &person, &identity, &r.signature) {
                return Err(Error::bad_request("the join does not verify under the invite's key"));
            }
            let done = sqlx::query(
                "UPDATE invites SET used_at = $1, device_id = $2, signature = $3 WHERE project_id = $4 AND invite_key = $5 AND used_at IS NULL",
            )
            .bind(veil_core::now_millis())
            .bind(device_id)
            .bind(&r.signature)
            .bind(pid)
            .bind(&r.key)
            .execute(&mut *c)
            .await?;
            if done.rows_affected() != 1 {
                return Err(Error::conflict("this invite was already used: ask your admin for a new one"));
            }
            sqlx::query("INSERT INTO group_members (group_id, person_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(gid)
                .bind(me.id)
                .execute(&mut *c)
                .await?;
            queue_key_request(c, me.id, pid).await?;
            let group: String = sqlx::query_scalar("SELECT name FROM groups WHERE id = $1").bind(gid).fetch_one(&mut *c).await?;
            Ok((group, person))
        })
    })
    .await?;
    crate::audit(&hub.db, Some(pid), Some(caller.person_only()?.id), "join", &format!("{person} to {group}")).await;
    Ok(Json(Joined { project: project.name, group, person }))
}

async fn vouch(State(hub): State<HubState>, caller: Caller, Json(req): Json<VouchRequest>) -> Result<Json<Devices>> {
    caller.not_web()?;
    let me = caller.person_only()?.clone();
    let v = Vouch {
        device: req.device.clone(),
        by: me.device_key.clone(),
        signature: req.signature,
    };
    if !vouch_valid(&v) {
        return Err(Error::bad_request("the vouch does not verify under this device's key"));
    }
    let person = me.id;
    let n = crate::db::serializable(&hub.db, move |c| {
        let v = v.clone();
        Box::pin(async move {
            let device: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM devices WHERE person_id = $1 AND public_identity = $2 AND removed_at IS NULL",
            )
            .bind(person)
            .bind(&v.device)
            .fetch_optional(&mut *c)
            .await?;
            let Some(device) = device else {
                return Err(Error::not_found("no device of yours with that identity"));
            };
            sqlx::query(
                "INSERT INTO device_vouches (device_id, voucher_key, signature, created_at) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (device_id, voucher_key) DO NOTHING",
            )
            .bind(device)
            .bind(&v.by)
            .bind(&v.signature)
            .bind(veil_core::now_millis())
            .execute(&mut *c)
            .await?;
            sqlx::query("UPDATE devices SET pending = FALSE WHERE id = $1").bind(device).execute(&mut *c).await?;
            Ok(device)
        })
    })
    .await?;
    queue_key_requests_everywhere(&hub.db, person).await?;
    crate::audit(&hub.db, None, Some(me.id), "vouch for device", &format!("device {n}")).await;
    device_list(&hub, &me.name, None).await
}

#[derive(Deserialize, Default)]
struct CreateProjectQuery {
    #[serde(default)]
    tenant: Option<String>,
}

async fn create_project(
    State(hub): State<HubState>,
    caller: Caller,
    Path(name): Path<String>,
    Query(q): Query<CreateProjectQuery>,
) -> Result<Json<Tips>> {
    let me = caller.person_only()?.clone();
    if !perm::valid_project_name(&name) {
        return Err(Error::bad_request("a project name is 1 to 64 lowercase letters, digits, '-', '_' or '.'"));
    }
    let n = name.clone();
    let tenant_slug = q.tenant.clone();
    crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let n = n.clone();
        let tenant_slug = tenant_slug.clone();
        Box::pin(async move {
            let exists = || Error::conflict(format!("a project named '{n}' exists"));
            let tenant_id = crate::tenants::resolve_for_new_project(c, me.id, tenant_slug.as_deref()).await?;
            let id: i64 = match sqlx::query_scalar(
                "INSERT INTO projects (name, created_by, created_at, default_branch, policy_text, policy_bindings, policy_version, tenant_id) \
                 VALUES ($1, $2, $3, 'main', '', '{}', 0, $4) RETURNING id",
            )
            .bind(&n)
            .bind(me.id)
            .bind(veil_core::now_millis())
            .bind(tenant_id)
            .fetch_one(&mut *c)
            .await
            {
                Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some("23505") => return Err(exists()),
                r => r?,
            };
            sqlx::query("INSERT INTO project_admins (project_id, person_id) VALUES ($1, $2)")
                .bind(id)
                .bind(me.id)
                .execute(&mut *c)
                .await?;
            Ok(())
        })
    })
    .await?;
    crate::audit(&hub.db, None, caller.person.as_ref().map(|p| p.id), "create project", &name).await;
    tips(State(hub), caller, Path(name), Query(TipsQuery::default())).await
}

#[derive(Deserialize, Default)]
struct TipsQuery {
    /// [`veil_core::hub::wire::TIPS_BRANCHES`]: the branches the caller
    /// needs, separated by commas.
    #[serde(default)]
    branches: Option<String>,
}

async fn tips(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<TipsQuery>) -> Result<Json<Tips>> {
    use veil_core::hub::wire::{MAX_TIPS_BRANCHES, TIPS_BRANCHES};
    let only: Option<std::collections::BTreeSet<String>> = match &q.branches {
        None => None,
        Some(list) => {
            let names: std::collections::BTreeSet<String> = list.split(',').map(str::trim).filter(|n| !n.is_empty()).map(str::to_string).collect();
            if names.len() > MAX_TIPS_BRANCHES {
                return Err(Error::bad_request(format!("at most {MAX_TIPS_BRANCHES} branches in `{TIPS_BRANCHES}`")));
            }
            Some(names)
        }
    };
    let (project, viewer, epochs) = perm::open_at(&hub, &p, &caller).await?;
    let only = only.map(|mut o| {
        o.insert(project.default_branch.clone());
        o
    });
    let (branches, tested) = sync::tips_and_tested(&hub, &project, &viewer, &epochs, only.as_ref()).await?;
    let branches = branches.into_iter().collect();
    let embargoes = crate::embargo::embargoes_for_at(&hub, &project, &viewer, &epochs).await?;
    let grants = crate::grant::for_tips(&hub, &project, &viewer, &caller, epochs, &branches).await?;
    Ok(Json(Tips {
        grants,
        grant_key: Some(hub.grants.key_hex().to_string()),
        branches,
        tested,
        default_branch: project.default_branch,
        you: caller.person.map(|p| p.name),
        admin: viewer.admin,
        revision: veil_core::hub::wire::REVISION,
        embargoes,
    }))
}

/// Does the caller read encoded frames (compressed objects, S27)? A `vl` from before says nothing and gets plain frames.
pub(crate) fn reads_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case(encoding::FRAMES))))
}

fn reads_format(headers: &HeaderMap) -> u32 {
    headers
        .get(veil_core::hub::wire::FORMAT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(veil_core::hub::wire::FORMAT_WITHOUT_HEADER)
}

/// The content type of an answer of frames.
pub(crate) fn frames_type(encoded: bool) -> &'static str {
    if encoded {
        encoding::FRAMES
    } else {
        "application/octet-stream"
    }
}

async fn history(
    State(hub): State<HubState>,
    caller: Caller,
    Path(p): Path<String>,
    headers: HeaderMap,
    Json(req): Json<HistoryRequest>,
) -> Result<Response> {
    caller.not_web()?;
    let encoded = reads_encoded(&headers);
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let body = sync::history(&hub, &project, &viewer, &caller.epochs, &req.tips, &req.stop, req.limit, encoded, reads_format(&headers)).await?;
    Ok(([(header::CONTENT_TYPE, frames_type(encoded))], body).into_response())
}

async fn fetch(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, headers: HeaderMap, Json(req): Json<FetchRequest>) -> Result<Response> {
    caller.not_web()?;
    if req.objects.len() > MAX_WANTS {
        return Err(Error::bad_request(format!("at most {MAX_WANTS} objects per request")));
    }
    let encoded = reads_encoded(&headers);
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let stream = sync::fetch(&hub, &project, &viewer, &caller.epochs, req.snapshot, req.objects, encoded).await?;
    Ok(([(header::CONTENT_TYPE, frames_type(encoded))], axum::body::Body::new(stream)).into_response())
}

async fn objects(
    State(hub): State<HubState>,
    caller: Caller,
    Path(p): Path<String>,
    body: Bytes,
) -> Result<Json<veil_core::hub::wire::Uploaded>> {
    caller.not_web()?;
    let me = caller.not_runner()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let frames = sync::decode_upload_frames(body, crate::db::body_limit("/objects") as u64).await?;
    let uploaded = sync::stage_upload_frames(&hub, project.id, me, frames).await?;
    Ok(Json(uploaded))
}

async fn push(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<PushRequest>) -> Result<Json<PushResult>> {
    caller.not_web()?;
    let person = caller.not_runner()?.clone();
    let (project, viewer, epochs) = perm::open_at(&hub, &p, &caller).await?;
    let who = crate::landing::Submitter { person, epochs };
    Ok(Json(sync::push(&hub, &project, &viewer, &who, req).await?))
}

async fn land(
    State(hub): State<HubState>,
    caller: Caller,
    Path(p): Path<String>,
    Json(req): Json<veil_core::hub::land::LandRequest>,
) -> Result<Response> {
    let person = caller.not_runner()?.clone();
    let (project, viewer, epochs) = perm::open_at(&hub, &p, &caller).await?;
    let who = crate::landing::Submitter { person, epochs };
    Ok(match crate::landing::submit(&hub, &project, &viewer, &caller, who, req).await? {
        Ok(r) => Json(r).into_response(),
        Err(refused) => refused.response(),
    })
}

#[derive(Deserialize)]
struct WaitQuery {
    #[serde(default)]
    wait: Option<bool>,
}

async fn land_status(
    State(hub): State<HubState>,
    caller: Caller,
    Path((p, ticket)): Path<(String, String)>,
    Query(q): Query<WaitQuery>,
) -> Result<Json<veil_core::hub::land::LandResult>> {
    let me = caller.signed_in()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let Some((branch, r)) = crate::landing::read(&hub, project.id, me, &ticket).await? else {
        return Err(Error::not_found("no landing of yours with that ticket"));
    };
    if r.state == veil_core::hub::land::LandState::Queued {
        crate::landing::ensure(&hub, project.id, &branch);
    }
    let r = if r.state != veil_core::hub::land::LandState::Queued || q.wait == Some(false) {
        r
    } else {
        let w = hub.landing.register(&hub, &ticket);
        let deadline = tokio::time::Instant::now() + crate::landing::WAIT;
        crate::landing::wait(&hub, project.id, me, &branch, w, deadline).await?
    };
    Ok(Json(crate::landing::seen(&hub, &project, &viewer, r).await?))
}

async fn changes(
    State(hub): State<HubState>,
    caller: Caller,
    Path(p): Path<String>,
    Json(req): Json<veil_core::hub::changes::ChangeRequest>,
) -> Result<Json<veil_core::hub::changes::ChangeResult>> {
    let me = caller.not_runner()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let receipts = req.receipts.clone();
    let r = crate::changes::create(&hub, &project, &viewer, &caller, req).await;
    sync::settle_uploads(&hub, project.id, me, &receipts, &r).await;
    Ok(Json(r?))
}

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

async fn names_of(c: &mut PgConnection, table: &str, id: i64) -> Result<Vec<String>> {
    let q = match table {
        "group_members" => "SELECT p.name FROM group_members m JOIN people p ON p.id = m.person_id WHERE m.group_id = $1 ORDER BY p.name",
        "group_managers" => "SELECT p.name FROM group_managers m JOIN people p ON p.id = m.person_id WHERE m.group_id = $1 ORDER BY p.name",
        _ => "SELECT p.name FROM project_admins a JOIN people p ON p.id = a.person_id WHERE a.project_id = $1 ORDER BY p.name",
    };
    Ok(sqlx::query_scalar(q).bind(id).fetch_all(&mut *c).await?)
}

async fn access(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<PathQuery>) -> Result<Json<AccessInfo>> {
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let path = q.path.trim_matches('/').to_string();
    viewer.narrowed_to(&path)?;
    let view = project.view(&viewer);
    if !project.participant(&viewer) || !view.read(&path) {
        return Err(Error::not_found("no such path that you can see"));
    }
    let mut c = hub.db.acquire().await?;
    let admins = names_of(&mut c, "admins", project.id).await?;
    let rule = project.policy.deciding(&path).map(|i| &project.policy.rules[i]);
    let (mut groups, mut people) = (Vec::new(), Vec::new());
    if let Some(r) = rule {
        for n in &r.names {
            match project.bindings.get(n) {
                Some(Binding::Group(_)) => groups.push(n.clone()),
                Some(Binding::Person(_)) => people.push(n.clone()),
                None => {}
            }
        }
    }
    Ok(Json(AccessInfo {
        path: path.clone(),
        rule: rule.map(|r| format!("{}/", r.path)),
        line: rule.map(|r| r.line),
        public: rule.is_some_and(|r| r.public),
        groups,
        people,
        admins,
        you_write: view.write(&path),
    }))
}

async fn group_id(c: &mut PgConnection, project: i64, name: &str) -> Result<i64> {
    let id: Option<i64> = sqlx::query_scalar("SELECT id FROM groups WHERE project_id = $1 AND name = $2")
        .bind(project)
        .bind(name)
        .fetch_optional(&mut *c)
        .await?;
    id.ok_or_else(|| Error::not_found(format!("no group '{name}'")))
}

async fn group_info(c: &mut PgConnection, project: i64, name: &str) -> Result<GroupInfo> {
    let g = group_id(c, project, name).await?;
    Ok(GroupInfo {
        name: name.to_string(),
        members: names_of(c, "group_members", g).await?,
        managers: names_of(c, "group_managers", g).await?,
    })
}

pub async fn list_groups(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>) -> Result<Json<Vec<GroupInfo>>> {
    let me = caller.signed_in()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let mut c = hub.db.acquire().await?;
    let groups: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM groups WHERE project_id = $1 ORDER BY name")
        .bind(project.id)
        .fetch_all(&mut *c)
        .await?;
    if groups.is_empty() {
        let _ = me;
        return Ok(Json(Vec::new()));
    }
    let ids: Vec<i64> = groups.iter().map(|(id, _)| *id).collect();
    let member_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT gm.group_id, p.name FROM group_members gm JOIN people p ON p.id = gm.person_id \
         WHERE gm.group_id = ANY($1) ORDER BY gm.group_id, p.name",
    )
    .bind(&ids)
    .fetch_all(&mut *c)
    .await?;
    let manager_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT gm.group_id, p.name FROM group_managers gm JOIN people p ON p.id = gm.person_id \
         WHERE gm.group_id = ANY($1) ORDER BY gm.group_id, p.name",
    )
    .bind(&ids)
    .fetch_all(&mut *c)
    .await?;
    let mut members_by: std::collections::HashMap<i64, Vec<String>> = std::collections::HashMap::new();
    for (gid, name) in member_rows {
        members_by.entry(gid).or_default().push(name);
    }
    let mut managers_by: std::collections::HashMap<i64, Vec<String>> = std::collections::HashMap::new();
    for (gid, name) in manager_rows {
        managers_by.entry(gid).or_default().push(name);
    }
    let my_name = caller.person.as_ref().map(|p| p.name.as_str());
    let mut out = Vec::with_capacity(groups.len());
    for (gid, name) in groups {
        let members = members_by.remove(&gid).unwrap_or_default();
        let managers = managers_by.remove(&gid).unwrap_or_default();
        let mine = my_name.is_some_and(|mn| members.iter().chain(&managers).any(|m| m == mn));
        if viewer.admin || mine {
            out.push(GroupInfo { name, members, managers });
        }
    }
    let _ = me;
    Ok(Json(out))
}

fn require_admin(viewer: &Viewer) -> Result<()> {
    if viewer.admin {
        Ok(())
    } else {
        Err(Error::forbidden("only an admin of this project may do that"))
    }
}

pub async fn create_group(State(hub): State<HubState>, caller: Caller, Path((p, g)): Path<(String, String)>) -> Result<Json<GroupInfo>> {
    let me = caller.person_only()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    require_admin(&viewer)?;
    if !valid_principal_name(&g) {
        return Err(Error::bad_request("a group name is 1 to 64 lowercase letters, digits, '-', '_' or '.', and not a tier word"));
    }
    let pid = project.id;
    let g2 = g.clone();
    let info = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let g = g2.clone();
        Box::pin(async move {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM groups WHERE project_id = $1").bind(pid).fetch_one(&mut *c).await?;
            if n >= perm::MAX_GROUPS {
                return Err(Error::bad_request(format!("a project has at most {} groups", perm::MAX_GROUPS)));
            }
            let r = sqlx::query("INSERT INTO groups (project_id, name) VALUES ($1, $2)").bind(pid).bind(&g).execute(&mut *c).await;
            if let Err(sqlx::Error::Database(d)) = &r {
                if d.code().as_deref() == Some("23505") {
                    return Err(Error::conflict(format!("group '{g}' exists")));
                }
            }
            r?;
            let gid = group_id(c, pid, &g).await?;
            crate::prs::close_review_gate(&mut *c, pid).await?;
            let text: String =
                sqlx::query_scalar("SELECT policy_bindings FROM projects WHERE id = $1 FOR NO KEY UPDATE").bind(pid).fetch_one(&mut *c).await?;
            let mut bindings: std::collections::BTreeMap<String, Binding> = serde_json::from_str(&text).unwrap_or_default();
            if let Some(b) = bindings.get_mut(&g) {
                *b = Binding::Group(gid);
                sqlx::query("UPDATE projects SET policy_bindings = $1 WHERE id = $2")
                    .bind(serde_json::to_string(&bindings).map_err(|e| Error::Other(e.into()))?)
                    .bind(pid)
                    .execute(&mut *c)
                    .await?;
            }
            group_info(c, pid, &g).await
        })
    })
    .await?;
    crate::audit(&hub.db, Some(pid), Some(me), "group create", &g).await;
    Ok(Json(info))
}

pub async fn delete_group(State(hub): State<HubState>, caller: Caller, Path((p, g)): Path<(String, String)>) -> Result<Json<GroupInfo>> {
    let me = caller.person_only()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    require_admin(&viewer)?;
    let pid = project.id;
    let g2 = g.clone();
    let info = crate::db::serializable(&hub.db, move |c| {
        let g = g2.clone();
        Box::pin(async move {
            crate::prs::close_review_gate(&mut *c, pid).await?;
            let id: i64 = sqlx::query_scalar(
                "SELECT id FROM groups WHERE project_id = $1 AND name = $2 FOR UPDATE",
            )
            .bind(pid)
            .bind(&g)
            .fetch_optional(&mut *c)
            .await?
            .ok_or_else(|| Error::not_found(format!("no group '{g}'")))?;
            let info = group_info(c, pid, &g).await?;
            for t in [
                "DELETE FROM group_members WHERE group_id = $1",
                "DELETE FROM group_managers WHERE group_id = $1",
                "DELETE FROM invites WHERE group_id = $1",
                "DELETE FROM groups WHERE id = $1",
            ] {
                sqlx::query(t).bind(id).execute(&mut *c).await?;
            }
            Ok(info)
        })
    })
    .await?;
    crate::audit(&hub.db, Some(pid), Some(me), "group delete", &g).await;
    Ok(Json(info))
}

async fn people_ids(c: &mut PgConnection, names: &[String]) -> Result<Vec<(String, i64)>> {
    let mut out = Vec::new();
    for n in names {
        let id: Option<i64> = sqlx::query_scalar("SELECT id FROM people WHERE name = $1").bind(n).fetch_optional(&mut *c).await?;
        out.push((n.clone(), id.ok_or_else(|| Error::not_found(format!("no person named '{n}'")))?));
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    AddMember,
    RemoveMember,
    AddManager,
}

async fn change_group(hub: HubState, caller: Caller, p: String, g: String, op: Op, req: GroupChange) -> Result<Json<GroupInfo>> {
    let me = caller.person_only()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    let pid = project.id;
    let admin = viewer.admin;
    if op == Op::AddManager && !admin {
        return Err(Error::forbidden("only an admin may choose a group's managers"));
    }
    let (g2, people) = (g.clone(), req.people.clone());
    let info = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let (g, people) = (g2.clone(), people.clone());
        Box::pin(async move {
            if op == Op::RemoveMember {
                crate::prs::close_review_gate(&mut *c, pid).await?;
            }
            let gid = if admin {
                let row: Option<i64> = sqlx::query_scalar(
                    "SELECT id FROM groups WHERE project_id = $1 AND name = $2 FOR SHARE",
                )
                .bind(pid)
                .bind(&g)
                .fetch_optional(&mut *c)
                .await?;
                row.ok_or_else(|| Error::not_found(format!("no group '{g}'")))?
            } else {
                let row: Option<i64> = sqlx::query_scalar(
                    "SELECT g.id FROM groups g JOIN group_managers m ON m.group_id = g.id \
                     WHERE g.project_id = $1 AND g.name = $2 AND m.person_id = $3 FOR SHARE",
                )
                .bind(pid)
                .bind(&g)
                .bind(me)
                .fetch_optional(&mut *c)
                .await?;
                row.ok_or_else(|| Error::forbidden(format!("only an admin or a manager of '{g}' may change its people")))?
            };
            let mut people = people;
            if op == Op::RemoveMember {
                let mut kept = Vec::new();
                for n in people {
                    let cancelled = sqlx::query("DELETE FROM invites WHERE project_id = $1 AND group_id = $2 AND person = $3 AND used_at IS NULL")
                        .bind(pid)
                        .bind(gid)
                        .bind(&n)
                        .execute(&mut *c)
                        .await?
                        .rows_affected();
                    let known: Option<i64> = sqlx::query_scalar("SELECT id FROM people WHERE name = $1").bind(&n).fetch_optional(&mut *c).await?;
                    if cancelled == 0 || known.is_some() {
                        kept.push(n);
                    }
                }
                people = kept;
            }
            let ids = people_ids(c, &people).await?;
            if op == Op::AddMember && !admin && ids.iter().any(|(_, id)| *id == me) {
                return Err(Error::forbidden("managers add other people; ask an admin to add you"));
            }
            for (_, id) in &ids {
                let q = match op {
                    Op::AddMember => "INSERT INTO group_members (group_id, person_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    Op::RemoveMember => "DELETE FROM group_members WHERE group_id = $1 AND person_id = $2",
                    Op::AddManager => "INSERT INTO group_managers (group_id, person_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                };
                sqlx::query(q).bind(gid).bind(id).execute(&mut *c).await?;
                if op == Op::AddMember {
                    queue_key_request(c, *id, pid).await?;
                }
            }
            group_info(c, pid, &g).await
        })
    })
    .await?;
    let what = match op {
        Op::AddMember => "group add",
        Op::RemoveMember => "group remove",
        Op::AddManager => "group manager",
    };
    crate::audit(&hub.db, Some(pid), Some(me), what, &format!("{g}: {:?}", req.people)).await;
    Ok(Json(info))
}

pub async fn add_members(State(hub): State<HubState>, caller: Caller, Path((p, g)): Path<(String, String)>, Json(req): Json<GroupChange>) -> Result<Json<GroupInfo>> {
    change_group(hub, caller, p, g, Op::AddMember, req).await
}

pub async fn remove_members(State(hub): State<HubState>, caller: Caller, Path((p, g)): Path<(String, String)>, Json(req): Json<GroupChange>) -> Result<Json<GroupInfo>> {
    change_group(hub, caller, p, g, Op::RemoveMember, req).await
}

pub async fn add_managers(State(hub): State<HubState>, caller: Caller, Path((p, g)): Path<(String, String)>, Json(req): Json<GroupChange>) -> Result<Json<GroupInfo>> {
    change_group(hub, caller, p, g, Op::AddManager, req).await
}

async fn list_admins(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>) -> Result<Json<AdminsInfo>> {
    caller.signed_in()?;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let mut c = hub.db.acquire().await?;
    Ok(Json(AdminsInfo {
        admins: names_of(&mut c, "admins", project.id).await?,
    }))
}

async fn change_admins(hub: HubState, caller: Caller, p: String, add: bool, req: GroupChange) -> Result<Json<AdminsInfo>> {
    let me = caller.person_only()?.id;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    require_admin(&viewer)?;
    let pid = project.id;
    let people = req.people.clone();
    let info = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let people = people.clone();
        Box::pin(async move {
            if !add {
                crate::prs::close_review_gate(&mut *c, pid).await?;
            }
            let _: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE id = $1 FOR NO KEY UPDATE")
                .bind(pid)
                .fetch_one(&mut *c)
                .await?;
            let current: Vec<i64> = sqlx::query_scalar("SELECT person_id FROM project_admins WHERE project_id = $1 FOR UPDATE")
                .bind(pid)
                .fetch_all(&mut *c)
                .await?;
            if !current.contains(&me) {
                return Err(Error::forbidden("only an admin of this project may do that"));
            }
            let ids = people_ids(c, &people).await?;
            if add {
                for (_, id) in &ids {
                    sqlx::query("INSERT INTO project_admins (project_id, person_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                        .bind(pid)
                        .bind(id)
                        .execute(&mut *c)
                        .await?;
                    queue_key_request(c, *id, pid).await?;
                }
            } else {
                let removing: std::collections::HashSet<i64> = ids.iter().map(|(_, id)| *id).collect();
                if current.iter().all(|id| removing.contains(id)) {
                    return Err(Error::bad_request("a project must have at least one admin"));
                }
                for (_, id) in &ids {
                    sqlx::query("DELETE FROM project_admins WHERE project_id = $1 AND person_id = $2")
                        .bind(pid)
                        .bind(id)
                        .execute(&mut *c)
                        .await?;
                }
            }
            Ok(AdminsInfo {
                admins: names_of(c, "admins", pid).await?,
            })
        })
    })
    .await?;
    crate::audit(&hub.db, Some(pid), Some(me), if add { "admin add" } else { "admin remove" }, &format!("{:?}", req.people)).await;
    Ok(Json(info))
}

async fn add_admins(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<GroupChange>) -> Result<Json<AdminsInfo>> {
    change_admins(hub, caller, p, true, req).await
}

async fn remove_admins(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<GroupChange>) -> Result<Json<AdminsInfo>> {
    change_admins(hub, caller, p, false, req).await
}

async fn readable_ring_scopes(
    hub: &HubState,
    project: &Project,
    viewer: &Viewer,
    narrowed: Option<std::collections::HashSet<String>>,
) -> Result<Option<std::collections::HashSet<String>>> {
    if viewer.admin {
        return Ok(narrowed);
    }
    let policy = veil_core::policy::Policy::parse(&project.policy_text);
    let view = project.view(viewer);
    let mut scopes = policy.scopes_for_view(&view, viewer.only.as_deref().map(Vec::as_slice));
    if let Some(me) = viewer.person {
        let shared: Vec<(String, i64)> = sqlx::query_as(
            "SELECT path, sharer_id FROM secret_shares WHERE project_id = $1 AND recipient_id = $2 AND unshared_at IS NULL",
        )
        .bind(project.id)
        .bind(me)
        .fetch_all(&hub.db)
        .await?;
        let mut sharers = std::collections::HashMap::new();
        for (path, sid) in shared {
            if !viewer.within_narrowing(&path) {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = sharers.entry(sid) {
                e.insert(crate::shares::viewer_of(&hub.db, project.id, sid).await?);
            }
            if !project.view(&sharers[&sid]).read(&path) {
                continue;
            }
            if let Ok(vp) = VPath::new(&path) {
                if let veil_core::policy::Tier::Cloaked(scope) = policy.classify(&vp, false).tier {
                    scopes.insert(scope);
                }
            }
        }
    }
    if let Some(n) = narrowed {
        scopes.retain(|s| n.contains(s));
    }
    Ok(Some(scopes))
}

async fn get_rings(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>) -> Result<Json<Vec<serde_json::Value>>> {
    caller.not_web()?;
    caller.signed_in()?;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT scope, body FROM rings WHERE project_id = $1 ORDER BY scope")
        .bind(project.id)
        .fetch_all(&hub.db)
        .await?;
    let narrowed = viewer.narrowed_scopes(&project);
    let scopes = readable_ring_scopes(&hub, &project, &viewer, narrowed).await?;
    Ok(Json(
        rows.iter()
            .filter(|(scope, _)| scopes.as_ref().is_none_or(|s| s.contains(scope)))
            .filter_map(|(_, b)| serde_json::from_str(b).ok())
            .collect(),
    ))
}

async fn get_ring(State(hub): State<HubState>, caller: Caller, Path((p, scope)): Path<(String, String)>) -> Result<Json<serde_json::Value>> {
    caller.not_web()?;
    caller.signed_in()?;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let narrowed = viewer.narrowed_scopes(&project);
    let scopes = readable_ring_scopes(&hub, &project, &viewer, narrowed).await?;
    let body: Option<String> = match scopes {
        Some(s) if !s.contains(&scope) => None,
        _ => sqlx::query_scalar("SELECT body FROM rings WHERE project_id = $1 AND scope = $2")
            .bind(project.id)
            .bind(&scope)
            .fetch_optional(&hub.db)
            .await?,
    };
    body.and_then(|b| serde_json::from_str(&b).ok()).map(Json).ok_or_else(|| Error::not_found(format!("no key ring '{scope}'")))
}

async fn post_ring(
    State(hub): State<HubState>,
    caller: Caller,
    Path((p, scope)): Path<(String, String)>,
    Json(ring): Json<KeyRing>,
) -> Result<Json<serde_json::Value>> {
    caller.not_web()?;
    caller.person_only()?;
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    validate_scope_name(&scope).map_err(|e| Error::bad_request(e.to_string()))?;
    if ring.scope != scope {
        return Err(Error::bad_request("the ring is for another scope"));
    }
    if !viewer.admin {
        if let Err(why) = ring.verify() {
            return Err(Error::conflict(why));
        }
        let own_scopes = veil_core::policy::Policy::parse(&project.policy_text)
            .scopes_for_view(&project.view(&viewer), viewer.only.as_deref().map(Vec::as_slice));
        if !own_scopes.contains(&scope) {
            return Err(Error::forbidden(format!("only an admin of this project starts a key ring (scope '{scope}')")));
        }
    }
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM rings WHERE project_id = $1 AND scope = $2")
        .bind(project.id)
        .bind(&scope)
        .fetch_optional(&hub.db)
        .await?;
    if exists.is_none() {
        if !viewer.admin {
            return Err(Error::forbidden(format!("only an admin of this project starts a key ring (scope '{scope}')")));
        }
        if scope != veil_core::policy::DEFAULT_SCOPE {
            let team: Option<String> = sqlx::query_scalar("SELECT body FROM rings WHERE project_id = $1 AND scope = $2")
                .bind(project.id)
                .bind(veil_core::policy::DEFAULT_SCOPE)
                .fetch_optional(&hub.db)
                .await?;
            let id = |r: &KeyRing| r.verify().ok().and_then(|st| st.project);
            let mine = team.and_then(|b| serde_json::from_str::<KeyRing>(&b).ok()).as_ref().and_then(id);
            if mine.is_none() || id(&ring) != mine {
                return Err(Error::bad_request(format!(
                    "the key ring '{scope}' does not belong to this project (its genesis must name the project's 'team' key ring, sent first)"
                )));
            }
        }
    }
    merge_ring(&hub, &project, ring).await
}

async fn merge_ring(hub: &HubState, project: &Project, ring: KeyRing) -> Result<Json<serde_json::Value>> {
    let pid = project.id;
    let scope = ring.scope.clone();
    let ring = Arc::new(ring);
    let out: Option<String> = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let scope = scope.clone();
        let ring = ring.clone();
        Box::pin(async move {
            let web_secrets: bool = sqlx::query_scalar("SELECT web_secrets FROM projects WHERE id = $1 FOR SHARE")
                .bind(pid)
                .fetch_one(&mut *c)
                .await?;
            crate::web::secrets::validate_ring_browser_members_in_tx(&mut *c, web_secrets, &ring).await?;
            let team: Option<String> = if scope == veil_core::policy::DEFAULT_SCOPE {
                None
            } else {
                sqlx::query_scalar("SELECT body FROM rings WHERE project_id = $1 AND scope = $2")
                    .bind(pid)
                    .bind(veil_core::policy::DEFAULT_SCOPE)
                    .fetch_optional(&mut *c)
                    .await?
            };
            for _ in 0..50 {
                let current: Option<String> = sqlx::query_scalar("SELECT body FROM rings WHERE project_id = $1 AND scope = $2 FOR UPDATE")
                    .bind(pid)
                    .bind(&scope)
                    .fetch_optional(&mut *c)
                    .await?;
                let merged = {
                    let mem = Arc::new(MemoryBackend::new());
                    let path = VPath::new(&format!(".veil/meta/keyrings/{scope}.json")).map_err(Error::from)?;
                    if let Some(b) = &current {
                        mem.write(&path, b.as_bytes()).map_err(Error::from)?;
                    }
                    if let Some(t) = &team {
                        let tp = VPath::new(&format!(".veil/meta/keyrings/{}.json", veil_core::policy::DEFAULT_SCOPE)).map_err(Error::from)?;
                        mem.write(&tp, t.as_bytes()).map_err(Error::from)?;
                    }
                    let keys = Keychain::new(mem.clone(), None, "hub".into());
                    keys.set_format(veil_core::repo::REPO_FORMAT);
                    match keys.merge_ring(&ring).map_err(Error::from)? {
                        RingMerge::Rejected(why) => return Err(Error::conflict(why)),
                        RingMerge::Unchanged => None,
                        RingMerge::Updated => Some(String::from_utf8(mem.read(&path).map_err(Error::from)?).map_err(|e| Error::Other(e.into()))?),
                    }
                };
                let Some(body) = merged else {
                    return Ok(current);
                };
                let rows = match &current {
                    None => sqlx::query("INSERT INTO rings (project_id, scope, body) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                        .bind(pid)
                        .bind(&scope)
                        .bind(&body)
                        .execute(&mut *c)
                        .await?
                        .rows_affected(),
                    Some(_) => sqlx::query("UPDATE rings SET body = $1 WHERE project_id = $2 AND scope = $3")
                        .bind(&body)
                        .bind(pid)
                        .bind(&scope)
                        .execute(&mut *c)
                        .await?
                        .rows_affected(),
                };
                if rows == 1 {
                    crate::web::secrets::sync_browser_rings_in_tx(&mut *c, pid, &scope, web_secrets, Some(&body)).await?;
                    return Ok(Some(body));
                }
            }
            Err(Error::conflict("the key ring kept changing; try again"))
        })
    })
    .await?;
    Ok(Json(out.and_then(|b| serde_json::from_str(&b).ok()).unwrap_or(serde_json::Value::Null)))
}
