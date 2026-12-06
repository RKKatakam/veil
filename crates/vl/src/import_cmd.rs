//! `vl import git` — one-way import of a Git repository into Veil.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use anyhow::{anyhow, bail, Context, Result};
use veil_core::{
    git_import::{
        collect_tree_paths, default_dest_name, import_git, load_state, open_git_source, redact_git_url,
        translate_gitignore, GitImportOptions, GitImportReport, GIT_IMPORT_STATE,
    },
    policy::{POLICY_FILE, SYNCED_SECRETS_POLICY},
    remote,
    repo::DEFAULT_WORKSPACE,
    tree::lookup,
    DiskBackend, Repo, StorageBackend, VPath,
};

use crate::{
    cli::ImportCmd,
    ctx::{self, load_identity, save_checkout, user_for, CheckoutState, Ctx},
    hooks, hub, hub_cmd,
    render::{bold, cyan, dim, green, safe, warn, yellow},
};

const POLICY_HEADER: &str = "\
# Veil visibility policy — the last matching rule wins.
#
#   <pattern>          public | public! | cloak [scope] | isolate | ignore
#
#   public    plaintext, synced everywhere (default)
#   public!   public with secret scanning disabled (deliberate exposure)
#   cloak     encrypted for members of a scope (default scope: team)
#   isolate   local-only: never snapshotted, never pushed
#   ignore    not tracked at all
#
# Patterns are globs. Escape * ? [ ] { } # and spaces with \\ to match them
# literally (`vl cloak <existing path>` does this for you).
#
# Access lines name who may see a folder on the Veil server (the last
# matching line wins; everything else is private to admins):
#
#   src/                 public          everyone on Earth may read
#   billing/             finance         the group finance, or a person
#
# Engine-enforced: .env, .env.*, *.pem, *.key, id_rsa, … are secrets and
# cannot be made public by a plain `public` rule. Public files are scanned
# for credentials on every snapshot and quarantined on a hit.

";

pub fn run(repo_arg: Option<&Path>, cmd: &ImportCmd) -> Result<ExitCode> {
    match cmd {
        ImportCmd::Git {
            source,
            dest,
            branches,
            no_tags,
            push,
        } => cmd_import_git(repo_arg, source.as_deref(), dest.as_deref(), branches, !no_tags, push.as_deref()),
    }
}

fn validate_push_target(url: &str) -> Result<()> {
    if let Some(parsed) = hub::HubUrl::parse(url) {
        let parsed = parsed?;
        if parsed.project.is_empty() {
            bail!("--push must name a project: veil://host[:port]/project");
        }
        return Ok(());
    }
    #[cfg(debug_assertions)]
    if crate::test_remotes::enabled() {
        return Ok(());
    }
    bail!(
        "{} is not a Veil server project: --push expects veil://host[:port]/project",
        safe(url)
    );
}

fn dir_is_non_empty(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    if !path.is_dir() {
        return Ok(true);
    }
    let mut rd = std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(rd.next().transpose()?.is_some())
}

fn saved_source_of(root: &Path) -> Result<Option<String>> {
    let identity = load_identity()?;
    let fs = Arc::new(DiskBackend::new(root));
    let repo = Repo::open(fs, Some(identity.clone()), &user_for(&identity))?;
    Ok(load_state(&repo)?.map(|s| s.source).filter(|s| !s.is_empty()))
}

enum ImportTarget {
    Fresh { dir: PathBuf, source: String },
    Existing { root: PathBuf, source: String },
}

fn resolve_target(repo_arg: Option<&Path>, source: Option<&str>, dest: Option<&Path>) -> Result<ImportTarget> {
    if let Some(r) = repo_arg {
        if dest.is_some() {
            bail!("pass either `-R PATH` or `DEST`, not both");
        }
        let root = ctx::find_root(r)
            .ok_or_else(|| anyhow!("no Veil repository found in {} or its parents", r.display()))?;
        let src = match source {
            Some(s) => s.to_string(),
            None => saved_source_of(&root)?.ok_or_else(|| {
                anyhow!("no previous Git import recorded in {}; pass SOURCE explicitly", root.display())
            })?,
        };
        return Ok(ImportTarget::Existing { root, source: src });
    }

    if let Some(d) = dest {
        if d.join(".veil").is_dir() {
            let root = d.canonicalize().with_context(|| format!("opening {}", d.display()))?;
            let src = match source {
                Some(s) => s.to_string(),
                None => saved_source_of(&root)?.ok_or_else(|| {
                    anyhow!("no previous Git import recorded in {}; pass SOURCE explicitly", root.display())
                })?,
            };
            return Ok(ImportTarget::Existing { root, source: src });
        }
        let Some(src) = source else {
            bail!("{} is not an existing Veil repository; pass SOURCE to import a Git repository into it", d.display());
        };
        if dir_is_non_empty(d)? {
            bail!(
                "destination {} already exists and is not an empty directory or Veil repository",
                d.display()
            );
        }
        return Ok(ImportTarget::Fresh {
            dir: d.to_path_buf(),
            source: src.to_string(),
        });
    }

    let cwd = std::env::current_dir()?;
    match source {
        None => {
            let root = ctx::find_root(&cwd).ok_or_else(|| {
                anyhow!("not inside a Veil repository; pass `vl import git <SOURCE> [DEST]` to import a Git repository")
            })?;
            let src = saved_source_of(&root)?.ok_or_else(|| {
                anyhow!(
                    "no previous Git import recorded in {}; pass `vl import git <SOURCE>`",
                    root.display()
                )
            })?;
            Ok(ImportTarget::Existing { root, source: src })
        }
        Some(src) => {
            // Re-running inside a directory that already holds a previously
            // imported Veil repository updates it in place.
            if cwd.join(GIT_IMPORT_STATE).is_file() && cwd.join(".veil").is_dir() {
                let root = cwd.canonicalize()?;
                return Ok(ImportTarget::Existing {
                    root,
                    source: src.to_string(),
                });
            }
            let name = default_dest_name(src).ok_or_else(|| {
                anyhow!("could not derive a destination directory name from '{}'; pass DEST explicitly", safe(&redact_git_url(src)))
            })?;
            let dir = cwd.join(&name);
            if dir.join(".veil").is_dir() {
                bail!(
                    "directory '{}' already holds a Veil repository; pass it as DEST (`vl import git {} {}`) or run `vl import git` inside it to pull new commits",
                    safe(&name),
                    safe(&redact_git_url(src)),
                    safe(&name),
                );
            }
            if dir_is_non_empty(&dir)? {
                bail!("destination '{}' already exists and is not empty", safe(&name));
            }
            Ok(ImportTarget::Fresh {
                dir,
                source: src.to_string(),
            })
        }
    }
}

fn cmd_import_git(
    repo_arg: Option<&Path>,
    source: Option<&str>,
    dest: Option<&Path>,
    branches: &[String],
    import_tags: bool,
    push_url: Option<&str>,
) -> Result<ExitCode> {
    if let Some(url) = push_url {
        validate_push_target(url)?;
    }

    let target = resolve_target(repo_arg, source, dest)?;
    let identity = load_identity()?;
    let user = user_for(&identity);

    let (root, report, is_fresh, gi_rules_count, gi_negations) = match target {
        ImportTarget::Fresh { dir, source } => {
            let git_source = open_git_source(&source)?;
            let existed = dir.exists();
            if !existed {
                std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
            }
            let root = dir.canonicalize().with_context(|| format!("resolving {}", dir.display()))?;
            let fs = Arc::new(DiskBackend::new(&root));

            let init_and_import = || -> Result<(GitImportReport, usize, usize)> {
                let mut repo = Repo::init(fs.clone(), Some(identity.clone()), &user)?;
                let opts = GitImportOptions {
                    branches: branches.to_vec(),
                    import_tags,
                    source_label: Some(git_source.redacted_source().to_string()),
                };
                let report = import_git(&mut repo, git_source.git_dir(), &opts)?;

                let checkout_target = report
                    .default_branch
                    .as_ref()
                    .map(|(_, id)| *id)
                    .or_else(|| {
                        ["main", "trunk", "master"]
                            .iter()
                            .find_map(|t| repo.view().tags.get(*t).map(|tag| tag.target))
                    })
                    .or_else(|| repo.view().tags.values().next().map(|tag| tag.target))
                    .unwrap_or_else(|| repo.root_id());

                let wc = repo
                    .new_change(DEFAULT_WORKSPACE, vec![checkout_target], "")
                    .context("starting working-copy change")?;
                let (co_state, co_report) = repo
                    .check_out_new(&*fs, DEFAULT_WORKSPACE, wc, None)
                    .context("checking out imported tree")?;

                for (p, why) in &co_report.failed {
                    warn(&format!("checkout could not write {}: {}", safe(p.as_str()), safe(why)));
                }

                // Write a default `.veilpolicy` (with translated `.gitignore` rules)
                // when the imported tip tree does not already have one.
                let tip_tree = repo.snapshot(&checkout_target)?.tree;
                let policy_vpath = VPath::new(POLICY_FILE)?;
                let has_policy = lookup(repo.store(), &tip_tree, &policy_vpath)?.is_some();
                let mut gi_count = 0usize;
                let mut gi_negs = 0usize;

                if !has_policy && std::fs::symlink_metadata(root.join(POLICY_FILE)).is_err() {
                    let tracked = collect_tree_paths(repo.store(), &tip_tree)?;
                    let (gi_rules, negs) = match lookup(repo.store(), &tip_tree, &VPath::new(".gitignore")?)? {
                        Some(entry) if entry.kind.is_file_like() => match repo.store().read_entry(&entry) {
                            Ok(bytes) => {
                                let text = String::from_utf8_lossy(&bytes);
                                translate_gitignore(&text, &tracked)
                            }
                            Err(_) => (Vec::new(), 0),
                        },
                        _ => (Vec::new(), 0),
                    };
                    gi_count = gi_rules.len();
                    gi_negs = negs;

                    let mut text = String::from(POLICY_HEADER);
                    let mut wrote_default_ignore = false;
                    let has_tracked_under = |prefix: &str| {
                        tracked.iter().any(|p| p == prefix || p.starts_with(&format!("{prefix}/")))
                    };
                    if !has_tracked_under("target") && !gi_rules.iter().any(|r| r == "target/ ignore") {
                        text.push_str("target/                  ignore\n");
                        wrote_default_ignore = true;
                    }
                    if !has_tracked_under("node_modules") && !gi_rules.iter().any(|r| r == "node_modules/ ignore") {
                        text.push_str("node_modules/            ignore\n");
                        wrote_default_ignore = true;
                    }
                    if wrote_default_ignore {
                        text.push('\n');
                    }
                    if !gi_rules.is_empty() {
                        text.push_str("# Imported from .gitignore\n");
                        for rule in &gi_rules {
                            text.push_str(rule);
                            text.push('\n');
                        }
                        text.push('\n');
                    }
                    text.push_str(SYNCED_SECRETS_POLICY);

                    fs.write(&policy_vpath, text.as_bytes())?;
                    let out = repo.snapshot_workspace(DEFAULT_WORKSPACE, &*fs)?;
                    repo.capture_local_files(&*fs, &out.report)?;
                    save_checkout(&fs, &CheckoutState::new(DEFAULT_WORKSPACE, out.snapshot, co_state.materialised))?;
                }

                Ok((report, gi_count, gi_negs))
            };

            match init_and_import() {
                Ok((report, gi_count, gi_negs)) => (root, report, true, gi_count, gi_negs),
                Err(e) => {
                    if !existed {
                        let _ = std::fs::remove_dir_all(&root);
                    }
                    return Err(e);
                }
            }
        }
        ImportTarget::Existing { root, source } => {
            let git_source = open_git_source(&source)?;
            let fs = Arc::new(DiskBackend::new(&root));
            let mut repo = Repo::open(fs, Some(identity.clone()), &user)?;
            let opts = GitImportOptions {
                branches: branches.to_vec(),
                import_tags,
                source_label: Some(git_source.redacted_source().to_string()),
            };
            let report = import_git(&mut repo, git_source.git_dir(), &opts)?;
            (root, report, false, 0, 0)
        }
    };

    print_report(&root, &report, is_fresh, gi_rules_count, gi_negations);

    if let Some(url) = push_url {
        let mut ctx = Ctx::open(Some(&root), false)?;
        match ctx.repo.config().remotes.get("origin") {
            Some(existing) if existing.url == url => {}
            Some(existing) => {
                bail!(
                    "remote 'origin' already points to {} (expected {}); push manually or update the remote",
                    safe(&existing.url),
                    safe(url)
                );
            }
            None => {
                #[cfg(debug_assertions)]
                if crate::test_remotes::enabled() && hub::HubUrl::parse(url).is_none() {
                    crate::test_remotes::add(&mut ctx, "origin", url, false)?;
                } else {
                    remote::add_remote(&mut ctx.repo, "origin", url)?;
                }
                #[cfg(not(debug_assertions))]
                remote::add_remote(&mut ctx.repo, "origin", url)?;
            }
        }

        let code = {
            #[cfg(debug_assertions)]
            if crate::test_remotes::is_path_remote(&ctx, "origin") {
                crate::test_remotes::push(&mut ctx, "origin", &[], false, &hooks::NoVerifyArgs::default())?
            } else {
                hub_cmd::push(&mut ctx, "origin", &[], false, &hooks::NoVerifyArgs::default())?
            }
            #[cfg(not(debug_assertions))]
            hub_cmd::push(&mut ctx, "origin", &[], false, &hooks::NoVerifyArgs::default())?
        };
        ctx.finish()?;
        return Ok(code);
    }

    Ok(ExitCode::SUCCESS)
}

fn print_report(root: &Path, report: &GitImportReport, is_fresh: bool, gi_rules: usize, gi_negs: usize) {
    if is_fresh {
        println!(
            "Imported Git repository into {} ({} commit(s), {} branch(es), {} tag(s))",
            bold(&safe(&root.display().to_string())),
            report.commits_imported,
            report.branches_updated.len(),
            report.tags_updated.len(),
        );
    } else if report.commits_imported == 0 && report.branches_updated.is_empty() && report.tags_updated.is_empty() {
        println!("Already up to date ({} imported commit(s))", report.commits_reused);
    } else {
        println!(
            "Updated {} from Git ({} new commit(s), {} branch(es), {} tag(s))",
            bold(&safe(&root.display().to_string())),
            report.commits_imported,
            report.branches_updated.len(),
            report.tags_updated.len(),
        );
    }

    if let Some((ref name, id)) = report.default_branch {
        if is_fresh {
            println!("  {} {} ({})", dim("checked out"), cyan(&safe(name)), id.short());
        }
    }
    for (name, id, backwards) in &report.branches_updated {
        let note = if *backwards { " (non-fast-forward)" } else { "" };
        println!("  {} {} → {}{}", green("branch"), cyan(&safe(name)), id.short(), yellow(note));
    }
    for (name, id, annotated) in &report.tags_updated {
        let kind = if *annotated { " (release tag)" } else { "" };
        println!("  {} {} → {}{}", green("tag"), cyan(&safe(name)), id.short(), dim(kind));
    }

    if gi_rules > 0 {
        println!(
            "  {} translated {} rule(s) from .gitignore into .veilpolicy",
            dim("policy:"),
            gi_rules
        );
    }
    if gi_negs > 0 {
        println!(
            "  {} skipped {} negated (`!`) .gitignore pattern(s); review .veilpolicy if needed",
            yellow("note:"),
            gi_negs
        );
    }

    if !report.cloaked.is_empty() {
        println!(
            "  {} {} secret file(s) encrypted:",
            green("cloaked:"),
            report.cloaked.len()
        );
        for (path, scope) in &report.cloaked {
            println!("    {} ({})", safe(path), dim(&safe(scope)));
        }
    }
    if !report.isolated.is_empty() {
        println!(
            "  {} {} personal key / isolated file(s) kept out of Veil history:",
            yellow("isolated:"),
            report.isolated.len()
        );
        for (path, why) in &report.isolated {
            println!("    {} ({})", safe(path), dim(&safe(why)));
        }
    }
    if !report.quarantined.is_empty() {
        println!(
            "  {} {} file(s) quarantined by the secret scanner (not recorded in Veil history):",
            yellow("quarantined:"),
            report.quarantined.len()
        );
        for (path, (rule, excerpt)) in &report.quarantined {
            println!("    {} [{}]: {}", safe(path), safe(rule), dim(&safe(excerpt)));
        }
    }
    if !report.skipped.is_empty() {
        println!("  {} {} entry/entries skipped:", dim("skipped:"), report.skipped.len());
        for (path, why) in &report.skipped {
            println!("    {} ({})", safe(path), dim(&safe(why)));
        }
    }
    for w in &report.warnings {
        warn(w);
    }

    if !is_fresh && !report.branches_updated.is_empty() {
        if let Some((name, _, _)) = report.branches_updated.first() {
            println!(
                "  {} run `vl new {}` or `vl edit {}` to work on an updated branch",
                dim("hint:"),
                safe(name),
                safe(name)
            );
        }
    }
}
