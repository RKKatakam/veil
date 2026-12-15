//! Visibility classes (phase-4 design §4.9): who may see a PR, without work per PR.

use std::collections::BTreeSet;

use veil_core::hub::access::{AccessPolicy, View};

use crate::{
    error::Result,
    perm::{Project, Viewer},
    Hub,
};

/// The key of a set of access lines: their paths, in order.
pub fn policy_key(policy: &AccessPolicy) -> String {
    let mut h = blake3::Hasher::new_derive_key("veil 2026 hub pr policy-key v1");
    for r in &policy.rules {
        h.update(&(r.path.len() as u64).to_le_bytes());
        h.update(r.path.as_bytes());
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

/// The lines deciding `paths` (`""`: no line, admins only).
pub fn lines_of<'a>(policy: &AccessPolicy, paths: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    paths
        .into_iter()
        .map(|p| match policy.deciding(p) {
            Some(i) => policy.rules[i].path.clone(),
            None => String::new(),
        })
        .collect()
}

/// A class's id: its lines, under `policy_key`, with its embargo.
pub fn class_id(policy_key: &str, lines: &BTreeSet<String>, embargo: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("veil 2026 hub pr class v1");
    for part in std::iter::once(policy_key).chain(lines.iter().map(String::as_str)).chain(std::iter::once(embargo)) {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

/// Does the viewer satisfy a class of these lines (and no embargo)?
pub fn satisfies(view: &View, lines: &BTreeSet<String>, embargo: &str) -> bool {
    embargo.is_empty() && (view.admin || lines.iter().all(|l| !l.is_empty() && view.read(l)))
}

/// Does the viewer satisfy a class whose embargo (if non-empty) is in `visible_embargoes`? Even admins only satisfy an embargoed class when `embargo` is a real server embargo in `embargo_lines`.
pub fn satisfies_with_embargoes(
    view: &View,
    lines: &BTreeSet<String>,
    embargo: &str,
    visible_embargoes: &std::collections::HashSet<String>,
) -> bool {
    (embargo.is_empty() || visible_embargoes.contains(embargo))
        && (view.admin || lines.iter().all(|l| !l.is_empty() && view.read(l)))
}

/// Make sure the class row (with `embargo`, `""` for none) exists.
pub async fn put_class_for(
    c: &mut sqlx::PgConnection,
    project: i64,
    policy_key: &str,
    lines: &BTreeSet<String>,
    embargo: &str,
) -> Result<String> {
    let id = class_id(policy_key, lines, embargo);
    sqlx::query(
        "INSERT INTO pr_classes (project_id, class_id, policy_key, lines, embargo) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (project_id, class_id) DO NOTHING",
    )
    .bind(project)
    .bind(&id)
    .bind(policy_key)
    .bind(serde_json::to_string(lines).expect("strings"))
    .bind(embargo)
    .execute(&mut *c)
    .await?;
    Ok(id)
}

/// The classes of the project's current lines that `viewer` satisfies.
pub async fn satisfied(hub: &Hub, project: &Project, viewer: &Viewer) -> Result<Vec<String>> {
    let key = policy_key(&project.policy);
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT class_id, lines, embargo FROM pr_classes WHERE project_id = $1 AND policy_key = $2")
            .bind(project.id)
            .bind(&key)
            .fetch_all(&hub.db)
            .await?;
    let visible_embargoes = if rows.iter().any(|(_, _, e)| !e.is_empty()) {
        super::embargo::visible_embargoes(hub, project, viewer).await?
    } else {
        std::collections::HashSet::new()
    };
    let view = project.view(viewer);
    Ok(rows
        .into_iter()
        .filter(|(_, lines, embargo)| {
            let lines: BTreeSet<String> = serde_json::from_str(lines).unwrap_or_else(|_| BTreeSet::from([String::new()]));
            satisfies_with_embargoes(&view, &lines, embargo, &visible_embargoes)
        })
        .map(|(id, _, _)| id)
        .collect())
}

const RECLASSIFY_BATCH: i64 = 200;

/// Compute again the class of every PR whose class is of other access lines than the project's current ones. Every PR request runs it first; it does nothing unless the lines changed (two empty range scans).
pub async fn reclassify(hub: &Hub, project: &Project) -> Result<()> {
    let key = policy_key(&project.policy);
    let mut after = String::new();
    loop {
        let stale: Vec<(String, String, i32, String)> =
            sqlx::query_as(
                "SELECT id, policy_key, revision, embargo FROM prs WHERE project_id = $1 AND (policy_key < $2 OR policy_key > $2) AND id > $3 \
                 ORDER BY id LIMIT $4",
            )
            .bind(project.id)
            .bind(&key)
            .bind(&after)
            .bind(RECLASSIFY_BATCH)
            .fetch_all(&hub.db)
            .await?;
        let Some(last) = stale.last() else { return Ok(()) };
        after = last.0.clone();
        let ids: Vec<String> = stale.iter().map(|s| s.0.clone()).collect();
        let paths: Vec<(String, String)> = sqlx::query_as("SELECT pr, path FROM pr_paths WHERE project_id = $1 AND pr = ANY($2)")
            .bind(project.id)
            .bind(&ids)
            .fetch_all(&hub.db)
            .await?;
        let mut by_pr: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
        for (pr, path) in &paths {
            by_pr.entry(pr.as_str()).or_default().push(path.as_str());
        }
        let mut c = hub.db.acquire().await?;
        for (id, old, revision, embargo) in &stale {
            let lines = lines_of(&project.policy, by_pr.get(id.as_str()).cloned().unwrap_or_default());
            let class = put_class_for(&mut c, project.id, &key, &lines, embargo).await?;
            sqlx::query(
                "UPDATE prs SET class_id = $1, policy_key = $2 \
                 WHERE project_id = $3 AND id = $4 AND policy_key = $5 AND revision = $6 AND embargo = $7",
            )
            .bind(&class)
            .bind(&key)
            .bind(project.id)
            .bind(id)
            .bind(old)
            .bind(revision)
            .bind(embargo)
            .execute(&mut *c)
            .await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = "pub/ public devs\npub/sec/ security\nfin/ finance\ncarol-d/ carol\n";

    #[test]
    fn a_class_is_read_exactly_when_every_path_is() {
        let policy = AccessPolicy::parse(POLICY);
        let paths = ["pub/a.rs", "pub/sec/k", "fin/x", "carol-d/n", "top.txt", "pub/sec", "pub/deep/x", "pubx/y"];
        let names = ["devs", "security", "finance", "carol"];
        for mask in 0..16u32 {
            for admin in [false, true] {
                let me: Vec<&str> = names.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, n)| *n).collect();
                let view = View::new(&policy, admin, |_, n| me.contains(&n));
                for sub in 1..(1u32 << paths.len()) {
                    let touched: Vec<&str> = paths.iter().enumerate().filter(|(i, _)| sub & (1 << i) != 0).map(|(_, p)| *p).collect();
                    let direct = touched.iter().all(|p| view.read(p));
                    assert_eq!(satisfies(&view, &lines_of(&policy, touched.iter().copied()), ""), direct, "{me:?} admin {admin} {touched:?}");
                }
            }
        }
    }

    #[test]
    fn classes_follow_the_lines_not_the_names() {
        let a = AccessPolicy::parse(POLICY);
        let b = AccessPolicy::parse("pub/ public devs ops\npub/sec/ security\nfin/ finance\ncarol-d/ carol\n");
        let c = AccessPolicy::parse("pub/ public devs\nfin/ finance\ncarol-d/ carol\n");
        assert_eq!(policy_key(&a), policy_key(&b));
        assert_ne!(policy_key(&a), policy_key(&c));
        let lines = lines_of(&a, ["pub/a", "fin/b"]);
        assert_ne!(class_id(&policy_key(&a), &lines, ""), class_id(&policy_key(&c), &lines, ""));
        assert_ne!(class_id("k", &lines, ""), class_id("k", &lines, "e1"));
        let view = View::admin(&a);
        assert!(!satisfies(&view, &lines, "e1"), "embargoed classes are S23's");
    }
}
