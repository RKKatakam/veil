//! Approvals and the review gate (phase-4 design §4.9, threats 15 and 16; product decision 12).

use std::collections::HashMap;

use serde_json::{json, Value};

use super::{
    rules::{Need, Review, Risk},
    PrRow,
};
use crate::{
    error::Result,
    perm::{Project, Viewer},
    Hub,
};

/// One reviewer's latest verdict that applies to the current patch.
#[derive(Clone, Debug)]
pub struct Verdict {
    pub person: i64,
    pub name: String,
    pub revision: i32,
    pub verdict: String,
    pub agent: bool,
    /// Its text, if it is one of the reviews an answer shows.
    pub body: Option<String>,
    /// Bytes of its text.
    pub size: i64,
    pub at: i64,
    pub current: bool,
}

/// The access of `person` in `project` now, from the database.
pub async fn viewer_of(hub: &Hub, project: i64, person: i64) -> Result<Viewer> {
    let mut c = hub.db.acquire().await?;
    viewer_of_conn(&mut c, project, person).await
}

pub async fn viewer_of_conn(c: &mut sqlx::PgConnection, project: i64, person: i64) -> Result<Viewer> {
    let (admin, groups): (bool, Vec<i64>) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM project_admins WHERE project_id = $1 AND person_id = $2), \
         ARRAY(SELECT g.id FROM groups g JOIN group_members m ON m.group_id = g.id WHERE g.project_id = $1 AND m.person_id = $2)",
    )
    .bind(project)
    .bind(person)
    .fetch_one(&mut *c)
    .await?;
    Ok(Viewer {
        person: Some(person),
        admin,
        groups: groups.into_iter().collect(),
        ..Viewer::default()
    })
}

/// May `viewer` write every one of `paths`?
pub fn writes_all(project: &Project, viewer: &Viewer, paths: &[String]) -> bool {
    let view = project.view(viewer);
    view.admin || paths.iter().all(|p| view.write(p))
}

/// The PR's touched paths.
pub async fn paths_of(hub: &Hub, project: i64, pr: &str) -> Result<Vec<String>> {
    let mut c = hub.db.acquire().await?;
    paths_of_conn(&mut c, project, pr).await
}

pub async fn paths_of_conn(c: &mut sqlx::PgConnection, project: i64, pr: &str) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT path FROM pr_paths WHERE project_id = $1 AND pr = $2 ORDER BY path")
        .bind(project)
        .bind(pr)
        .fetch_all(&mut *c)
        .await?)
}

/// Reviews a PR answer shows (the latest ones), and the bytes of their texts it reads.
pub const REVIEWS_SHOWN: usize = 100;
pub const REVIEW_BYTES: usize = 256 << 10;

/// Every reviewer's latest verdict on the PR, without its text (one row per reviewer, chosen in the query), marked `current` if it was given on a revision with patch `patch`; the texts of the latest [`REVIEWS_SHOWN`] within [`REVIEW_BYTES`] are read after.
pub async fn verdicts(hub: &Hub, project: i64, pr: &str, patch: &str) -> Result<Vec<Verdict>> {
    let mut c = hub.db.acquire().await?;
    verdicts_conn(&mut c, project, pr, patch, true).await
}

pub async fn verdicts_conn(c: &mut sqlx::PgConnection, project: i64, pr: &str, patch: &str, with_bodies: bool) -> Result<Vec<Verdict>> {
    type Row = (i64, String, i32, String, bool, i64, String, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT ON (r.person) r.person, pe.name, r.revision, r.verdict, r.agent, r.at, r.patch, octet_length(r.body)::BIGINT \
         FROM pr_reviews r JOIN people pe ON pe.id = r.person WHERE r.project_id = $1 AND r.pr = $2 \
         ORDER BY r.person, r.at DESC, r.revision DESC",
    )
    .bind(project)
    .bind(pr)
    .fetch_all(&mut *c)
    .await?;
    let mut out: Vec<Verdict> = rows
        .into_iter()
        .map(|(person, name, revision, verdict, agent, at, p, size)| Verdict { person, name, revision, verdict, agent, body: None, size, at, current: p == patch })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse((a.at, a.person)));
    if !with_bodies {
        return Ok(out);
    }
    let mut bytes = 0usize;
    let mut want: Vec<(i64, i32)> = Vec::new();
    for v in out.iter().take(REVIEWS_SHOWN) {
        if bytes + v.size as usize > REVIEW_BYTES {
            break;
        }
        bytes += v.size as usize;
        want.push((v.person, v.revision));
    }
    if !want.is_empty() {
        let (people, revs): (Vec<i64>, Vec<i32>) = want.iter().copied().unzip();
        let bodies: Vec<(i64, i32, String)> = sqlx::query_as(
            "SELECT r.person, r.revision, r.body FROM UNNEST($3::bigint[], $4::int[]) AS w(person, revision) \
             JOIN pr_reviews r ON r.project_id = $1 AND r.pr = $2 AND r.person = w.person AND r.revision = w.revision",
        )
        .bind(project)
        .bind(pr)
        .bind(&people)
        .bind(&revs)
        .fetch_all(&mut *c)
        .await?;
        let bodies: HashMap<(i64, i32), String> = bodies.into_iter().map(|(p, r, b)| ((p, r), b)).collect();
        for v in out.iter_mut() {
            v.body = bodies.get(&(v.person, v.revision)).cloned();
        }
    }
    Ok(out)
}

/// One verdict, as every verdict is written: the review row, and the holds (BUG-1278, BUG-1323, BUG-1326). A request for changes holds every PR touching any path this PR touches, whoever opened it; an approval releases a hold for the PR approved only ([`gate`]), and only an admin's dismissal deletes it. With `only_current`, nothing is written unless `revision` is still the PR's and the PR is open; answers whether it was written.
#[allow(clippy::too_many_arguments)]
pub async fn put_verdict(
    hub: &Hub,
    project: i64,
    pr: &str,
    revision: i32,
    person: i64,
    verdict: &str,
    patch: &str,
    agent: bool,
    device: &str,
    signature: &str,
    body: &str,
    only_current: bool,
) -> Result<bool> {
    let (pr, verdict, patch, device, signature, body) = (pr.to_string(), verdict.to_string(), patch.to_string(), device.to_string(), signature.to_string(), body.to_string());
    let now = veil_core::now_millis();
    crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let (pr, verdict, patch, device, signature, body) = (pr.clone(), verdict.clone(), patch.clone(), device.clone(), signature.clone(), body.clone());
        Box::pin(async move {
            super::close_review_gate(&mut *c, project).await?;
            let stored = sqlx::query(
                "INSERT INTO pr_reviews (project_id, pr, revision, person, verdict, patch, agent, device, signature, body, at) \
                 SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11 WHERE NOT $12 OR EXISTS \
                   (SELECT 1 FROM prs WHERE project_id = $1 AND id = $2 AND revision = $3 AND state = 'open') \
                 ON CONFLICT (project_id, pr, revision, person) DO UPDATE SET verdict = EXCLUDED.verdict, patch = EXCLUDED.patch, \
                   agent = EXCLUDED.agent, device = EXCLUDED.device, signature = EXCLUDED.signature, body = EXCLUDED.body, at = EXCLUDED.at",
            )
            .bind(project)
            .bind(&pr)
            .bind(revision)
            .bind(person)
            .bind(&verdict)
            .bind(&patch)
            .bind(agent)
            .bind(&device)
            .bind(&signature)
            .bind(&body)
            .bind(now)
            .bind(only_current)
            .execute(&mut *c)
            .await?
            .rows_affected();
            if stored == 0 {
                return Ok(false);
            }
            if verdict == "request-changes" {
                let pr_embargo: String = sqlx::query_scalar("SELECT embargo FROM prs WHERE project_id = $1 AND id = $2")
                    .bind(project)
                    .bind(&pr)
                    .fetch_optional(&mut *c)
                    .await?
                    .unwrap_or_default();
                let paths = paths_of_conn(c, project, &pr).await?;
                if pr_embargo.is_empty() {
                    sqlx::query(
                        "INSERT INTO pr_holds (project_id, person, path, pr, at) SELECT $1, $2, p, $4, $5 FROM UNNEST($3::text[]) AS p \
                         ON CONFLICT (project_id, person, path) DO UPDATE SET pr = EXCLUDED.pr, at = EXCLUDED.at",
                    )
                    .bind(project)
                    .bind(person)
                    .bind(&paths)
                    .bind(&pr)
                    .bind(now)
                    .execute(&mut *c)
                    .await?;
                } else {
                    sqlx::query(
                        "INSERT INTO pr_embargo_holds (project_id, embargo, person, path, pr, at) \
                         SELECT $1, $2, $3, p, $5, $6 FROM UNNEST($4::text[]) AS p \
                         ON CONFLICT (project_id, embargo, person, path) DO UPDATE SET pr = EXCLUDED.pr, at = EXCLUDED.at",
                    )
                    .bind(project)
                    .bind(&pr_embargo)
                    .bind(person)
                    .bind(&paths)
                    .bind(&pr)
                    .bind(now)
                    .execute(&mut *c)
                    .await?;
                }
            }
            Ok(true)
        })
    })
    .await
}

/// Holds applying to a PR in `embargo` (`""` for ordinary PRs; for embargoed PRs, includes holds in `pr_embargo_holds` for the same embargo).
pub async fn holds_for_pr(hub: &Hub, project: i64, embargo: &str, paths: &[String]) -> Result<Vec<(i64, String, i64)>> {
    let mut c = hub.db.acquire().await?;
    holds_for_pr_conn(&mut c, project, embargo, paths).await
}

/// [`holds_for_pr`] on a connection (a landing batch asks inside its transaction: BUG-1880).
pub async fn holds_for_pr_conn(c: &mut sqlx::PgConnection, project: i64, embargo: &str, paths: &[String]) -> Result<Vec<(i64, String, i64)>> {
    if embargo.is_empty() {
        return Ok(sqlx::query_as(
            "SELECT h.person, pe.name, MAX(h.at) FROM pr_holds h JOIN people pe ON pe.id = h.person \
             WHERE h.project_id = $1 AND h.path = ANY($2) GROUP BY h.person, pe.name ORDER BY pe.name",
        )
        .bind(project)
        .bind(paths)
        .fetch_all(&mut *c)
        .await?);
    }
    Ok(sqlx::query_as(
        "SELECT u.person, pe.name, MAX(u.at) FROM ( \
             SELECT person, at FROM pr_holds WHERE project_id = $1 AND path = ANY($2) \
             UNION ALL \
             SELECT person, at FROM pr_embargo_holds WHERE project_id = $1 AND embargo = $3 AND path = ANY($2) \
         ) u JOIN people pe ON pe.id = u.person GROUP BY u.person, pe.name ORDER BY pe.name",
    )
    .bind(project)
    .bind(paths)
    .bind(embargo)
    .fetch_all(&mut *c)
    .await?)
}

/// What the PR needs and has, and whether it may land.
pub struct Gate {
    pub risk: Risk,
    pub approvals: u32,
    pub needed: u32,
    pub people_only: bool,
    pub ready: bool,
    pub reasons: Vec<String>,
    /// The latest reviews (at most [`REVIEWS_SHOWN`]), and how many reviewers there are.
    pub reviews: Vec<(Verdict, bool)>,
    pub total: usize,
}

impl Gate {
    pub fn json(&self) -> Value {
        json!({
            "risk": self.risk.name(),
            "needs": { "approvals": self.needed, "people_only": self.people_only },
            "approvals": self.approvals,
            "ready": self.ready,
            "reasons": self.reasons,
            "reviews": self.reviews.iter().map(|(v, counted)| json!({
                "by": v.name,
                "verdict": v.verdict,
                "revision": v.revision,
                "current": v.current,
                "counted": counted,
                "agent": v.agent,
                "body": v.body,
                "at": v.at,
            })).collect::<Vec<_>>(),
            "reviews_total": self.total,
        })
    }
}

/// Refusal reason when a `change_id` has been automatically reverted twice by the server (BUG-1884).
pub const REVERTED_TWICE_REASON: &str = "reverted twice: needs a person's approval";

/// The review gate of `pr`, whose current revision has `patch` and risk `risk` (rated under `rules`, the rules in force: BUG-1424), as `viewer` is shown it. PR answers and embargo releases use this wrapper. Landing also calls [`gate_conn`] within its transaction.
#[allow(clippy::too_many_arguments)]
pub async fn gate(
    hub: &Hub,
    project: &Project,
    viewer: &Viewer,
    pr: &PrRow,
    patch: &str,
    risk: Risk,
    rules: &Review,
    reverted_twice: bool,
) -> Result<Gate> {
    let mut c = hub.db.acquire().await?;
    gate_conn(&mut c, project, viewer, pr, patch, risk, rules, reverted_twice, true).await
}

/// [`gate`] on a connection (a landing batch asks inside its transaction: BUG-1880), with the reviews' bodies only when `with_bodies`.
#[allow(clippy::too_many_arguments)]
pub async fn gate_conn(
    c: &mut sqlx::PgConnection,
    project: &Project,
    viewer: &Viewer,
    pr: &PrRow,
    patch: &str,
    risk: Risk,
    rules: &Review,
    reverted_twice: bool,
    with_bodies: bool,
) -> Result<Gate> {
    let risk = if reverted_twice { Risk::High } else { risk };
    let mut need = rules.need(risk);
    if reverted_twice {
        need.approvals = need.approvals.max(1);
        need.people_only = true;
    }
    let paths = paths_of_conn(&mut *c, project.id, &pr.id).await?;
    let mut reviews = Vec::new();
    let mut approvals = 0u32;
    let latest = verdicts_conn(&mut *c, project.id, &pr.id, patch, with_bodies).await?;
    let held: Vec<String> = holds_for_pr_conn(&mut *c, project.id, &pr.embargo, &paths)
        .await?
        .into_iter()
        .filter(|(person, _, at)| !latest.iter().any(|v| v.person == *person && v.verdict == "approve" && v.current && v.at >= *at))
        .map(|(_, name, _)| name)
        .collect();
    for v in latest {
        let reviewer = v.person != pr.author;
        let counted = reviewer && v.current && v.verdict == "approve" && !(need.people_only && v.agent) && {
            let rv = viewer_of_conn(c, project.id, v.person).await?;
            let in_embargo = pr.embargo.is_empty() || crate::embargo::can_see_conn(c, project, &rv, &pr.embargo).await?;
            in_embargo && writes_all(project, &rv, &paths)
        };
        if counted {
            approvals += 1;
        }
        reviews.push((v, counted));
    }
    let total = reviews.len();
    reviews.truncate(REVIEWS_SHOWN);
    let reasons = review_reasons(
        risk, need, approvals, Some(&pr.state), &held, reverted_twice, &rules.warnings, project.view(viewer).admin,
    );
    let ready = pr.state == "open" && approvals >= need.approvals && held.is_empty();
    Ok(Gate {
        risk,
        approvals,
        needed: need.approvals,
        people_only: need.people_only,
        ready,
        reasons,
        reviews,
        total,
    })
}

/// Refusal and warning text shared with direct landings that have no matching PR.
#[allow(clippy::too_many_arguments)]
pub(super) fn review_reasons(
    risk: Risk,
    need: Need,
    approvals: u32,
    state: Option<&str>,
    held: &[String],
    reverted_twice: bool,
    warnings: &[String],
    admin: bool,
) -> Vec<String> {
    let mut reasons: Vec<String> = if admin {
        warnings.to_vec()
    } else if warnings.is_empty() {
        Vec::new()
    } else {
        vec![format!("the project's review rules ({}) need an admin's attention", super::rules::RULES_FILE)]
    };
    if let Some(state) = state.filter(|s| *s != "open") {
        reasons.push(format!("the PR is {state}"));
    }
    if approvals < need.approvals {
        if reverted_twice && approvals == 0 {
            reasons.push(REVERTED_TWICE_REASON.to_string());
        } else {
            reasons.push(format!(
                "{} risk needs {} approval{}{}; it has {approvals}",
                risk.name(),
                need.approvals,
                if need.approvals == 1 { "" } else { "s" },
                if need.people_only { " from people (not agents)" } else { "" },
            ));
        }
    }
    for h in held {
        reasons.push(format!("{h} asked for changes"));
    }
    reasons
}

/// An admin dismisses `person`'s requests for changes at this PR's paths (BUG-1259, BUG-1326).
/// The gate serializes the live path and embargo reads, hold deletions and verdict
/// update with new requests for changes and embargo release. Return the number of holds removed.
pub async fn dismiss(hub: &Hub, project: i64, pr: &PrRow, person: i64) -> Result<u64> {
    let pr = pr.id.clone();
    crate::db::transaction(&hub.db, crate::db::Isolation::ReadCommitted, move |c| {
        let pr = pr.clone();
        Box::pin(async move {
            super::close_review_gate(c, project).await?;
            let embargo: Option<String> = sqlx::query_scalar("SELECT embargo FROM prs WHERE project_id = $1 AND id = $2")
                .bind(project)
                .bind(&pr)
                .fetch_optional(&mut *c)
                .await?;
            let Some(embargo) = embargo else { return Ok(0) };
            let paths = paths_of_conn(c, project, &pr).await?;
            let mut gone = sqlx::query("DELETE FROM pr_holds WHERE project_id = $1 AND person = $2 AND path = ANY($3)")
                .bind(project)
                .bind(person)
                .bind(&paths)
                .execute(&mut *c)
                .await?
                .rows_affected();
            if !embargo.is_empty() {
                gone += sqlx::query("DELETE FROM pr_embargo_holds WHERE project_id = $1 AND embargo = $2 AND person = $3 AND path = ANY($4)")
                    .bind(project)
                    .bind(&embargo)
                    .bind(person)
                    .bind(&paths)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
            }
            if gone > 0 {
                sqlx::query("UPDATE pr_reviews SET verdict = 'dismissed' WHERE project_id = $1 AND pr = $2 AND person = $3 AND verdict = 'request-changes'")
                    .bind(project)
                    .bind(&pr)
                    .bind(person)
                    .execute(&mut *c)
                    .await?;
            }
            Ok(gone)
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_refusals_keep_warning_visibility_and_reason_order() {
        let held = ["Ada".into()];
        let warnings = ["private rule detail".into()];
        let need = Need { approvals: 1, people_only: true };
        let reasons = review_reasons(Risk::High, need, 0, None, &held, true, &warnings, false);
        assert_eq!(reasons, [
            "the project's review rules (.veilrules) need an admin's attention",
            REVERTED_TWICE_REASON,
            "Ada asked for changes",
        ]);
        let reasons = review_reasons(Risk::Normal, need, 0, Some("closed"), &held, false, &warnings, true);
        assert_eq!(reasons, [
            "private rule detail",
            "the PR is closed",
            "normal risk needs 1 approval from people (not agents); it has 0",
            "Ada asked for changes",
        ]);
    }
}
