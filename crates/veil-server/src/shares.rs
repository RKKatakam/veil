//! Person-to-person secret shares (`docs/HUB.md` §13.17): a member's copy of one secret file, sealed on their device for another member's confirmed devices (`veil_core::secret_share`).

use std::collections::HashMap;

use axum::{
    extract::{Path, State},
    Json,
};
use veil_core::{
    policy::Policy,
    secret_share::{shareable, ShareInfo, SharePut, ShareRecord, ShareRemove, MAX_SHARES_PER_SHARER},
};

use crate::{
    auth::Caller,
    error::{Error, Result},
    perm::{self, Project, Viewer},
    HubState,
};

/// Another person's standing in `project` (admin, groups): who a share is for, or whether its sharer may still read its path.
pub(crate) async fn viewer_of(db: &sqlx::PgPool, project: i64, person: i64) -> Result<Viewer> {
    let mut c = db.acquire().await?;
    crate::prs::review::viewer_of_conn(&mut c, project, person).await
}

fn paused(project: &Project, sharer: &Viewer, recipient: &Viewer, path: &str, names: (&str, &str)) -> Option<String> {
    if !project.view(sharer).read(path) {
        return Some(format!("{} may no longer read {path}", names.0));
    }
    if !project.participant(recipient) {
        return Some(format!("{} no longer takes part in this project", names.1));
    }
    None
}

type Row = (String, String, String, i64, i64, i64, Option<i64>, Option<String>, i64, i64);

/// `GET /v1/projects/{p}/shares`: admins, every share of the project (the audit: never a share's content); others, the shares they make or receive. A share's record (ciphertext) goes only to its sharer and its recipient, and only while it is active.
pub async fn list(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>) -> Result<Json<Vec<ShareInfo>>> {
    caller.not_web()?;
    let me = caller.signed_in()?.clone();
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.path, a.name, b.name, s.version, s.created_at, s.updated_at, s.unshared_at, s.body, s.sharer_id, s.recipient_id \
         FROM secret_shares s JOIN people a ON a.id = s.sharer_id JOIN people b ON b.id = s.recipient_id \
         WHERE s.project_id = $1 AND ($2 OR s.sharer_id = $3 OR s.recipient_id = $3) ORDER BY s.path, a.name, b.name",
    )
    .bind(project.id)
    .bind(viewer.admin)
    .bind(me.id)
    .fetch_all(&hub.db)
    .await?;
    let mut viewers: HashMap<i64, Viewer> = HashMap::new();
    let mut out = Vec::new();
    for (path, sharer, recipient, version, created_at, updated_at, unshared_at, body, sid, rid) in rows {
        if !viewer.within_narrowing(&path) {
            continue;
        }
        for id in [sid, rid] {
            if let std::collections::hash_map::Entry::Vacant(e) = viewers.entry(id) {
                e.insert(viewer_of(&hub.db, project.id, id).await?);
            }
        }
        let why = match unshared_at {
            Some(_) => None,
            None => paused(&project, &viewers[&sid], &viewers[&rid], &path, (&sharer, &recipient)),
        };
        let active = unshared_at.is_none() && why.is_none();
        let theirs = me.id == sid || me.id == rid;
        let record = match (active && theirs, body) {
            (true, Some(b)) => serde_json::from_str::<ShareRecord>(&b).ok(),
            _ => None,
        };
        out.push(ShareInfo {
            path,
            sharer,
            recipient,
            version: version as u64,
            created_at,
            updated_at,
            unshared_at,
            active,
            paused: why,
            record,
        });
    }
    Ok(Json(out))
}

async fn person_id(db: &sqlx::PgPool, name: &str) -> Result<Option<i64>> {
    Ok(sqlx::query_scalar("SELECT id FROM people WHERE name = $1").bind(name).fetch_optional(db).await?)
}

type Stored = (i64, Option<i64>, Option<String>, i64, i64);

async fn stored(db: &sqlx::PgPool, project: i64, path: &str, sharer: i64, recipient: i64) -> Result<Option<Stored>> {
    Ok(sqlx::query_as(
        "SELECT version, unshared_at, body, created_at, updated_at FROM secret_shares WHERE project_id = $1 AND path = $2 AND sharer_id = $3 AND recipient_id = $4",
    )
    .bind(project)
    .bind(path)
    .bind(sharer)
    .bind(recipient)
    .fetch_optional(db)
    .await?)
}

enum Write {
    Saved { created_at: i64 },
    Conflict,
    Full,
}

fn replay_times(stored: Option<Stored>, version: i64, body: &str, full: bool) -> Result<(i64, i64)> {
    match stored {
        Some((v, None, Some(b), created, updated)) if v == version && b == body => Ok((created, updated)),
        _ if full => Err(Error::forbidden(format!("you have {MAX_SHARES_PER_SHARER} shares in this project, the most one person may"))),
        Some((v, Some(_), ..)) => Err(Error::conflict(format!("you ended this share (version {v}); share it again with `vl secret share`"))),
        Some((v, None, ..)) => Err(Error::conflict(format!("the share changed meanwhile (it is at version {v})"))),
        None => Err(Error::conflict("the share does not exist yet")),
    }
}

/// `POST /v1/projects/{p}/shares`: store a new version of the caller's share. The record must be signed by the device sending it, be of a secret file the caller may read, for another participant, and follow the version stored (`expect`).
pub async fn put(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<SharePut>) -> Result<Json<ShareInfo>> {
    caller.not_web()?;
    let me = caller.person_only()?.clone();
    let (project, viewer) = perm::open(&hub, &p, &caller).await?;
    if !project.participant(&viewer) {
        return Err(Error::forbidden("you are not in this project"));
    }
    let r = &req.record;
    r.verify().map_err(Error::bad_request)?;
    if r.sharer != me.name || r.signer != me.device_key {
        return Err(Error::bad_request("a share is sealed and signed by the device that sends it, under its person's name"));
    }
    if r.version != req.expect.saturating_add(1) {
        return Err(Error::bad_request("the share's version must follow the one it was built on"));
    }
    let path = r.path.as_str();
    if !project.view(&viewer).read(path) {
        return Err(Error::not_found("no such path that you can see"));
    }
    shareable(&Policy::parse(&project.policy_text), path).map_err(Error::forbidden)?;
    if r.recipient == me.name {
        return Err(Error::bad_request("share it with someone else"));
    }
    let recipient = person_id(&hub.db, &r.recipient)
        .await?
        .ok_or_else(|| Error::not_found(format!("no person named '{}'", r.recipient)))?;
    if !project.participant(&viewer_of(&hub.db, project.id, recipient).await?) {
        return Err(Error::not_found(format!("{} takes no part in this project", r.recipient)));
    }
    let body = serde_json::to_string(r).map_err(|e| Error::Other(e.into()))?;
    let now = veil_core::now_millis();
    let version = r.version as i64;
    let write = if req.expect == 0 {
        let (pid, sid, path_s, body_s) = (project.id, me.id, path.to_string(), body.clone());
        let created = crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
            let (path_s, body_s) = (path_s.clone(), body_s.clone());
            Box::pin(async move {
                let used: Option<i64> = sqlx::query_scalar(
                    "INSERT INTO secret_share_quota (project_id, sharer_id, used) \
                     SELECT $1, $2, n + 1 FROM (SELECT count(*) AS n FROM secret_shares WHERE project_id = $1 AND sharer_id = $2) t \
                     WHERE n < $3 \
                     ON CONFLICT (project_id, sharer_id) DO UPDATE SET used = secret_share_quota.used + 1 \
                     WHERE secret_share_quota.used < $3 RETURNING used",
                )
                .bind(pid)
                .bind(sid)
                .bind(MAX_SHARES_PER_SHARER)
                .fetch_optional(&mut *c)
                .await?;
                if used.is_none() {
                    // No reservation. Only an exact replay can still succeed.
                    return Ok(Write::Full);
                }
                let rows = sqlx::query(
                    "INSERT INTO secret_shares (project_id, path, sharer_id, recipient_id, version, created_at, updated_at, body) \
                     VALUES ($1, $2, $3, $4, 1, $5, $5, $6) ON CONFLICT DO NOTHING",
                )
                .bind(pid)
                .bind(&path_s)
                .bind(sid)
                .bind(recipient)
                .bind(now)
                .bind(&body_s)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if rows == 0 {
                    return Err(Error::conflict("the share exists"));
                }
                Ok(Write::Saved { created_at: now })
            })
        })
        .await;
        match created {
            Ok(write) => write,
            // The transaction rolled back the unused quota reservation.
            Err(Error::Api { code: "conflict", .. }) => Write::Conflict,
            Err(e) => return Err(e),
        }
    } else {
        let created: Option<i64> = sqlx::query_scalar(
            "UPDATE secret_shares SET version = $5, updated_at = $6, body = $7, unshared_at = NULL \
             WHERE project_id = $1 AND path = $2 AND sharer_id = $3 AND recipient_id = $4 AND version = $8 \
             AND (unshared_at IS NULL OR $9) RETURNING created_at",
        )
        .bind(project.id)
        .bind(path)
        .bind(me.id)
        .bind(recipient)
        .bind(version)
        .bind(now)
        .bind(&body)
        .bind(req.expect as i64)
        .bind(req.reshare)
        .fetch_optional(&hub.db)
        .await?;
        created.map_or(Write::Conflict, |created_at| Write::Saved { created_at })
    };
    let (created_at, updated_at) = match write {
        Write::Saved { created_at } => (created_at, now),
        Write::Conflict | Write::Full => {
            let current = stored(&hub.db, project.id, path, me.id, recipient).await?;
            replay_times(current, version, &body, matches!(write, Write::Full))?
        }
    };
    crate::audit(&hub.db, Some(project.id), Some(me.id), "secret_share", &format!("{path} with {} (version {version})", r.recipient)).await;
    Ok(Json(ShareInfo {
        path: path.to_string(),
        sharer: me.name.clone(),
        recipient: r.recipient.clone(),
        version: r.version,
        created_at,
        updated_at,
        unshared_at: None,
        active: true,
        paused: None,
        record: None,
    }))
}

/// `POST /v1/projects/{p}/shares/remove`: the sharer ends a share. Its row stays for the audit, without the record; its version moves on, so no update built before brings it back.
pub async fn remove(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Json(req): Json<ShareRemove>) -> Result<Json<ShareInfo>> {
    caller.not_web()?;
    let me = caller.person_only()?.clone();
    let (project, _) = perm::open(&hub, &p, &caller).await?;
    let gone = || Error::not_found(format!("you share no secret '{}' with '{}' here", req.path, req.recipient));
    let recipient = person_id(&hub.db, &req.recipient).await?.ok_or_else(gone)?;
    let now = veil_core::now_millis();
    let row: Option<(i64, i64)> = sqlx::query_as(
        "UPDATE secret_shares SET unshared_at = $5, updated_at = $5, body = NULL, version = version + 1 \
         WHERE project_id = $1 AND path = $2 AND sharer_id = $3 AND recipient_id = $4 AND unshared_at IS NULL \
         RETURNING version, created_at",
    )
    .bind(project.id)
    .bind(&req.path)
    .bind(me.id)
    .bind(recipient)
    .bind(now)
    .fetch_optional(&hub.db)
    .await?;
    let (version, created_at, updated_at, unshared_at) = match row {
        Some((v, c)) => (v, c, now, now),
        None => match stored(&hub.db, project.id, &req.path, me.id, recipient).await? {
            Some((v, Some(end), _, c, u)) => (v, c, u, end),
            _ => return Err(gone()),
        },
    };
    crate::audit(&hub.db, Some(project.id), Some(me.id), "secret_unshare", &format!("{} with {}", req.path, req.recipient)).await;
    Ok(Json(ShareInfo {
        path: req.path.clone(),
        sharer: me.name.clone(),
        recipient: req.recipient.clone(),
        version: version as u64,
        created_at,
        updated_at,
        unshared_at: Some(unshared_at),
        active: false,
        paused: None,
        record: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_replay_keeps_stored_times_even_at_quota() {
        let row = Some((1, None, Some("signed".into()), 4, 7));
        for full in [true, false] {
            assert_eq!(replay_times(row.clone(), 1, "signed", full).unwrap(), (4, 7));
        }
        for current in [None, row, Some((2, Some(8), None, 4, 8))] {
            assert!(matches!(
                replay_times(current, 1, "other", true),
                Err(Error::Api { code: "forbidden", .. })
            ));
        }
    }
}
