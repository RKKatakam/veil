//! `vl checks` and `vl tested`: CI check reporting, inspection, and `main@tested` resolution.

use std::process::ExitCode;

use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use veil_core::{
    hub::ci::{CheckRequest, CheckState},
    ObjectId,
};

use crate::{
    ctx::Ctx,
    hub_cmd::client_for,
    render::{bold, cyan, dim, green, red, safe, yellow},
};

/// Only the CLI document carries a schema. The Hub's response fields stay at the top level.
#[derive(Serialize)]
struct CiDoc<'a, T> {
    schema: &'static str,
    #[serde(flatten)]
    response: &'a T,
}

/// Default base for `vl ws new` when `-r` is not specified: `main@tested` from the local `origin/main@tested` remote tag (or `origin` when not yet pulled locally) when a tested snapshot exists, else `None` (caller falls back to `@-`).
pub fn default_ws_base(ctx: &mut Ctx) -> Option<ObjectId> {
    if let Some(&tested_id) = ctx.repo.view().remote_tags.get("origin/main@tested") {
        if ctx.repo.store().has(&tested_id) {
            return Some(tested_id);
        }
    }
    let (client, cfg) = client_for(ctx, "origin").ok()?;
    let tips = client.tips().ok()??;
    let &tested_id = tips.tested.get(&tips.default_branch)?;
    if !ctx.repo.store().has(&tested_id) {
        let _ = crate::hub::pull(&mut ctx.repo, "origin", &client, cfg.only.as_deref());
    }
    ctx.repo.store().has(&tested_id).then_some(tested_id)
}

#[allow(clippy::too_many_arguments)]
pub fn checks(
    ctx: &mut Ctx,
    rev: Option<&str>,
    name: Option<&str>,
    state: Option<&str>,
    summary: Option<&str>,
    url: Option<&str>,
    log: Option<&str>,
    json: bool,
) -> Result<ExitCode> {
    let (client, _) = client_for(ctx, "origin")?;
    if let Some(state_str) = state {
        let Some(check_name) = name else {
            bail!("give `--name CHECK` when recording a check result with `--state`");
        };
        let state = CheckState::parse(state_str)
            .ok_or_else(|| anyhow!("unknown check state '{state_str}' (expected pending, pass, fail, or error)"))?;
        let snap = match rev {
            Some(r) => ObjectId::from_hex(r).or_else(|_| ctx.rev(r))?,
            None => {
                let tips = client.tips()?.ok_or_else(|| anyhow!("no project {} that you can see", safe(&client.url.project)))?;
                *tips
                    .branches
                    .get(&tips.default_branch)
                    .ok_or_else(|| anyhow!("no default branch on origin; give `-r SNAPSHOT`"))?
            }
        };
        let res = client.post_check(&CheckRequest {
            snapshot: snap,
            name: check_name.to_string(),
            state,
            summary: summary.unwrap_or_default().to_string(),
            url: url.map(str::to_string),
            log: log.map(str::to_string),
        })?;
        if json {
            crate::api::emit_json(&CiDoc { schema: "veil.checks.post/1", response: &res })?;
        } else {
            println!("{} {} on {}", format_state(res.state), bold(&safe(&res.name)), res.snapshot.short());
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Keep live tested lookups on the server, which expects a branch without the remote qualifier.
    let rev = rev.map(checks_revision);
    let resolved = match rev {
        Some(r) if !r.ends_with("@tested") && ObjectId::from_hex(r).is_err() => ctx.rev(r).ok().map(|id| id.hex()),
        _ => None,
    };
    let resp = client.checks(resolved.as_deref().or(rev))?;
    if json {
        crate::api::emit_json(&CiDoc { schema: "veil.checks/1", response: &resp })?;
        return Ok(ExitCode::SUCCESS);
    }
    println!("Checks on {}:", bold(&resp.snapshot.short()));
    if resp.checks.is_empty() {
        println!("  {}", dim("(no checks reported)"));
    }
    for c in &resp.checks {
        print!("  {} {}", format_state(c.state), bold(&safe(&c.name)));
        if !c.summary.is_empty() {
            print!(" — {}", safe(&c.summary));
        }
        if let Some(u) = &c.url {
            print!(" ({})", cyan(&safe(u)));
        }
        println!();
    }
    Ok(ExitCode::SUCCESS)
}

pub fn tested(ctx: &mut Ctx, branch: &str, json: bool) -> Result<ExitCode> {
    let (client, _) = client_for(ctx, "origin")?;
    let Some(t) = client.tested(branch)? else {
        bail!("no tested snapshot on '{branch}' yet");
    };
    if json {
        crate::api::emit_json(&CiDoc { schema: "veil.tested/1", response: &t })?;
    } else {
        println!("{}", t.snapshot.hex());
    }
    Ok(ExitCode::SUCCESS)
}

fn checks_revision(rev: &str) -> &str {
    match rev.strip_prefix("origin/") {
        Some(tested) if tested.ends_with("@tested") => tested,
        _ => rev,
    }
}

fn format_state(s: CheckState) -> String {
    match s {
        CheckState::Pass => green("pass"),
        CheckState::Fail => red("fail"),
        CheckState::Error => red("error"),
        CheckState::Pending => yellow("pending"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_core::hub::ci::{CheckResult, ChecksResponse, TestedTip};

    #[test]
    fn qualified_tested_revisions_keep_the_live_branch_lookup() {
        assert_eq!(checks_revision("origin/topic/main@tested"), "topic/main@tested");
        assert_eq!(checks_revision("main@tested"), "main@tested");
        assert_eq!(checks_revision("origin/main"), "origin/main");
    }

    #[test]
    fn cli_schema_preserves_hub_fields_and_omissions() {
        fn check<T: Serialize>(schema: &'static str, response: &T) {
            let mut expected = serde_json::to_value(response).unwrap();
            assert!(expected.get("schema").is_none());
            expected["schema"] = schema.into();
            assert_eq!(serde_json::to_value(CiDoc { schema, response }).unwrap(), expected);
        }
        let snapshot = ObjectId::hash(b"test");
        let result = CheckResult {
            snapshot,
            name: "build".into(),
            state: CheckState::Pass,
            summary: String::new(),
            url: None,
            log: None,
            runner: "runner".into(),
            updated_at: 42,
        };
        check("veil.checks.post/1", &result);
        check("veil.checks/1", &ChecksResponse { snapshot, checks: vec![result] });
        check("veil.tested/1", &TestedTip { branch: "main".into(), snapshot });
    }
}
