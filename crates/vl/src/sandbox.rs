//! The directories `vl ws exec` runs commands in.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
};

use anyhow::{anyhow, bail, Context, Result};
use veil_core::{
    builder::BuildReport,
    checkout::CheckoutReport,
    policy::{Policy, POLICY_FILE},
    sandbox::{self as core, Loaded, Manifest, Pending, SandboxPaths, SetAside},
    statcache::StatCache,
    tree::TreeView,
    vfs::{private_dir, restrict as restrict_tree, CloneSources, SandboxFs, SandboxLock, SparseSet, SparseView, StorageBackend},
    workspace::SnapshotOptions,
    ObjectId, Repo, VPath,
};

use crate::{
    confine::Confine,
    ctx::{print_checkout_problems, print_working_copy_warnings, Ctx},
    render::{
        dim, left_out, one_line, policy_edit_held_message, print_build_warnings, print_left_out, safe, warn, yellow, LeftOut,
        QUARANTINE_STATUS,
    },
};

/// Hidden first argument that turns `vl` into a sandbox reaper.
pub const REAPER_ARG: &str = "__veil-sandbox-reaper";
const PERSISTENT_ARG: &str = "--persistent";
const KEEP: u8 = b'K';
const INJECTED: u8 = b'I';

const PREFIX: &str = "veil-ws-";

/// `vl ws exec`.
pub struct Exec<'a> {
    pub name: Option<&'a str>,
    pub ephemeral: bool,
    pub rev: &'a str,
    pub message: &'a str,
    pub with_isolated: bool,
    /// `--only`: the paths of a sparse sandbox, as the user gave them.
    pub only: &'a [String],
    /// `--record-only`: record what an earlier run left unrecorded, run nothing.
    pub record_only: bool,
    /// `--mount`: run over a mount of the workspace ([`crate::mount::for_exec`]).
    pub mount: bool,
    /// Confinement and limits ([`crate::confine`]).
    pub confine: &'a crate::confine::ConfineArgs,
    pub command: &'a [String],
}

fn sparse_set(ctx: &Ctx, only: &[String], tree: &ObjectId, what: &str) -> Result<Option<SparseSet>> {
    let mut paths = Vec::new();
    for user in only {
        let p = ctx.repo_path(user).with_context(|| format!("--only {}", safe(user)))?;
        if !p.is_root() && veil_core::tree::lookup(ctx.repo.store(), tree, &p)?.is_none() {
            bail!(
                "--only {}: there is no file or directory {} in {what}",
                safe(user),
                safe(p.as_str())
            );
        }
        paths.push(p);
    }
    Ok(SparseSet::new(paths))
}

fn show_set(set: Option<&SparseSet>) -> String {
    match set {
        Some(s) => s.paths().iter().map(|p| safe(p.as_str()).into_owned()).collect::<Vec<_>>().join(", "),
        None => "the whole tree".into(),
    }
}

fn verbatim(s: &str) -> bool {
    safe(s).as_ref() == s
}

fn shell_word(word: &str) -> String {
    let plain = !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./-@%+:,".contains(&b));
    match plain {
        true => word.to_string(),
        false => format!("'{}'", safe(word).replace('\'', "'\\''")),
    }
}

fn ws_exec_arg(name: &str) -> String {
    match name.starts_with('-') {
        true => format!("--workspace={}", shell_word(name)),
        false => shell_word(name),
    }
}

fn ws_positional(name: &str) -> String {
    if name.starts_with('-') {
        format!("-- {}", shell_word(name))
    } else {
        shell_word(name)
    }
}

fn set_args(set: Option<&SparseSet>) -> String {
    set.map(|s| {
        s.paths()
            .iter()
            .map(|p| {
                let s = p.as_str();
                match s.starts_with('-') {
                    true => shell_word(&format!("./{s}")),
                    false => shell_word(s),
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    })
    .unwrap_or_default()
}

fn path_list(paths: &[VPath]) -> String {
    const SHOWN: usize = 20;
    let mut list: Vec<String> = paths.iter().take(SHOWN).map(|p| safe(p.as_str()).into_owned()).collect();
    if paths.len() > SHOWN {
        list.push(format!("and {} more", paths.len() - SHOWN));
    }
    list.join(", ")
}

fn warn_strays(set: &SparseSet, strays: &[VPath], removed: bool) {
    if strays.is_empty() {
        return;
    }
    warn(&format!(
        "not recorded: {} file(s) written outside --only {}{}: {}",
        strays.len(),
        show_set(Some(set)),
        if removed { " (removed from the sandbox)" } else { "" },
        path_list(strays)
    ));
}

fn warn_unlisted(set: &SparseSet, unlisted: &[(VPath, veil_core::VeilError)], fate: &str) {
    for (dir, e) in unlisted {
        warn(&format!(
            "cannot list {} ({}): whatever the command wrote there, outside --only {}, is not recorded and {fate}",
            safe(dir.as_str()),
            safe(&core::Strays::why(e)),
            show_set(Some(set)),
        ));
    }
}

fn exec_status(code: i32, left: &[LeftOut], hint: &str, until: bool) -> ExitCode {
    if left.is_empty() {
        return ExitCode::from(code.clamp(0, 255) as u8);
    }
    print_left_out(left, "recorded", hint, until && code == 0);
    match code {
        0 => ExitCode::from(QUARANTINE_STATUS),
        c => ExitCode::from(c.clamp(0, 255) as u8),
    }
}

fn persistent_hint(name: &str, paths: &SandboxPaths) -> String {
    format!(
        "they stay in the sandbox of workspace {n} ({}), on this machine only, and are never recorded or pushed. Fix a \
         file there and run again; or, in that workspace (`vl ws switch {w}`), `vl isolate <file>` keeps it local on \
         purpose and, if it is not a secret, `vl expose --force <file>` has the next run record it",
        paths.files.display(),
        n = safe(name),
        w = ws_positional(name)
    )
}

pub fn exec(ctx: &mut Ctx, a: &Exec<'_>) -> Result<ExitCode> {
    let confine = |ctx: &Ctx| match a.record_only {
        true => Ok(None),
        false => Confine::prepare(&ctx.root, a.confine),
    };
    if a.ephemeral {
        let c = confine(ctx)?;
        return exec_ephemeral(ctx, a, c.as_ref());
    }
    let name = a.name.ok_or_else(|| anyhow!("give a workspace name or --ephemeral"))?;
    if name == ctx.ws {
        bail!("workspace '{name}' is attached to the project directory; just run the command");
    }
    ctx.repo.workspace_wc(name)?;
    let c = confine(ctx)?;
    if a.mount {
        match crate::mount::fuse_available() {
            Ok(()) => return exec_mounted(ctx, name, a, c.as_ref()),
            Err(why) => eprintln!(
                "{} no mount here ({why}): the sandbox is checked out instead (in a thin clone, fetched from the server; \
                 `--only PATHS` checks out less)",
                yellow("note:")
            ),
        }
    }
    exec_persistent(ctx, name, a, c.as_ref())
}

fn lock_workspace(ctx: &mut Ctx, name: &str, paths: &SandboxPaths) -> Result<SandboxLock> {
    let base_dir = core::sandboxes_dir(&ctx.root);
    private_dir(&base_dir).with_context(|| format!("creating {}", base_dir.display()))?;
    private_dir(&paths.dir).with_context(|| format!("creating {}", paths.dir.display()))?;
    let lock = SandboxLock::acquire(&paths.lock, || {
        eprintln!(
            "{} another `vl ws exec` is running in workspace {}; waiting for it to finish",
            dim("waiting:"),
            safe(name)
        )
    })
    .with_context(|| format!("locking {}", paths.lock.display()))?;
    ctx.repo.reload()?;
    ctx.repo.workspace_wc(name)?;
    Ok(lock)
}

fn exec_mounted(ctx: &mut Ctx, name: &str, a: &Exec<'_>, confine: Option<&Confine>) -> Result<ExitCode> {
    let paths = SandboxPaths::new(&ctx.root, name);
    let _lock = lock_workspace(ctx, name, &paths)?;
    if let Loaded::Found(m) = paths.load_manifest() {
        if let Some(pending) = &m.pending {
            let what = if pending.recorded.is_some() { "a recorded run awaiting cleanup" } else { "the output of an earlier run that is not recorded" };
            bail!(
                "the sandbox of workspace {n} holds {what}; `vl ws exec {w} --record-only` finishes it first",
                n = safe(name),
                w = ws_exec_arg(name),
            );
        }
    }
    let mount = crate::mount::for_exec(&ctx.root, name)?;
    if mount.recovered {
        mount.record().with_context(|| format!("recording what an earlier run left in the mount of workspace {}", safe(name)))?;
        ctx.repo.reload()?;
        eprintln!(
            "{} the output of an earlier `vl ws exec` in workspace {} that did not finish (vl was killed), from its mount: {}",
            yellow("Recorded"),
            safe(name),
            one_line(&ctx.repo, &ctx.repo.workspace_wc(name)?)
        );
    }
    let before = ctx.repo.workspace_wc(name)?;
    print_running(a.command, &mount.dir, confine);
    let layers_dir = paths.dir.join(crate::confine::layers_dir(core::workspace_id(&ctx.repo, name).as_deref()));
    let server = match crate::ws_socket::Server::start(
        &ctx.root,
        name,
        &mount.dir,
        None,
        Box::new(crate::ws_socket::Mounted {
            root: ctx.root.clone(),
            ws: name.to_string(),
        }),
    ) {
        Ok(s) => s,
        Err(e) => {
            if let Err(f) = mount.finish() {
                warn(&format!("{f:#}"));
            }
            return Err(e);
        }
    };
    let code = run_command(&mount.dir, &paths.dir, a.command, confine, Some(&layers_dir), Some(&server));
    drop(server);
    let (notes, left) = mount.finish()?;
    for n in notes.iter().filter(|n| !n.starts_with("Recorded ")) {
        warn(&format!("mount of workspace {}: {n}", safe(name)));
    }
    ctx.repo.reload()?;
    let after = ctx.repo.workspace_wc(name)?;
    if after == before {
        eprintln!("No changes in {}", one_line(&ctx.repo, &after));
    } else {
        if !a.message.is_empty() {
            if let Err(e) = ctx.repo.describe(after, a.message) {
                warn(&format!("the result was recorded, but could not be described: {e}"));
            }
        }
        eprintln!("Recorded {}", one_line(&ctx.repo, &ctx.repo.workspace_wc(name)?));
    }
    let hint = format!(
        "they stay in the mount of workspace {n}, on this machine only, and are never recorded or pushed. Fix a file \
         there and run again; or, in that workspace (`vl ws switch {w}`), `vl isolate <file>` keeps it local on purpose \
         and, if it is not a secret, `vl expose --force <file>` has the next run record it",
        n = safe(name),
        w = ws_positional(name)
    );
    Ok(exec_status(code?, &left, &hint, true))
}

struct PersistentRun {
    reaper: Option<Child>,
    lock: Option<SandboxLock>,
}

impl PersistentRun {
    fn finish(&mut self) {
        if let Some(mut r) = self.reaper.take() {
            if let Some(mut stdin) = r.stdin.take() {
                let _ = stdin.write_all(&[KEEP]);
            }
            let _ = r.wait();
        }
        self.lock = None;
    }
}

impl Drop for PersistentRun {
    fn drop(&mut self) {
        self.lock = None;
        if let Some(mut r) = self.reaper.take() {
            drop(r.stdin.take());
        }
    }
}

struct PrivateUmask(#[cfg(unix)] libc::mode_t);

impl PrivateUmask {
    fn set() -> PrivateUmask {
        // SAFETY: umask has no preconditions and cannot fail.
        #[cfg(unix)]
        return PrivateUmask(unsafe { libc::umask(0o077) });
        #[cfg(not(unix))]
        PrivateUmask()
    }
}

impl Drop for PrivateUmask {
    fn drop(&mut self) {
        // SAFETY: as above.
        #[cfg(unix)]
        unsafe {
            libc::umask(self.0);
        }
    }
}

fn vault_files(repo: &Repo) -> Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    let mut total = 0usize;
    for (p, hexdata) in repo.vault_load()?.files {
        total = total.saturating_add(hexdata.len() / 2);
        if total > veil_core::builder::MAX_GUARD_BYTES {
            let max_mib = veil_core::builder::MAX_GUARD_BYTES >> 20;
            let mib = total as f64 / (1u64 << 20) as f64;
            bail!(
                "the secret-value guard exceeds the {max_mib} MiB limit ({} brings it to {mib:.1} MiB): \
                 sealed and injected secret files in a mounted or `vl ws exec` workspace may total at most {max_mib} MiB \
                 so every recording can check for copied secrets in bounded memory",
                safe(&p)
            );
        }
        files.push((p, hex::decode(hexdata)?));
    }
    Ok(files)
}

static NOT_RUN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn refused_before_its_command() -> bool {
    NOT_RUN.load(std::sync::atomic::Ordering::SeqCst)
}

fn exec_persistent(ctx: &mut Ctx, name: &str, a: &Exec<'_>, confine: Option<&Confine>) -> Result<ExitCode> {
    sweep_stale(&std::env::temp_dir());
    let started = core::now_ns();
    let paths = SandboxPaths::new(&ctx.root, name);
    let lock = lock_workspace(ctx, name, &paths)?;
    let mut run = PersistentRun { reaper: None, lock: Some(lock) };

    let loaded = paths.load_manifest();
    if dead_run(&loaded) {
        stop_dead_run(&paths.files);
    }
    let (mut m, mut cache, aside) = match core::rebuild_reason(&ctx.repo, &paths, name, &loaded) {
        None => match loaded {
            Loaded::Found(m) => (*m, paths.load_cache(), SetAside::Nothing),
            _ => unreachable!("only a found manifest is reused"),
        },
        Some(why) if a.record_only => {
            let what = match &loaded {
                Loaded::Found(m) if m.pending.is_some() => format!(
                    "it cannot be recorded ({why}); the next run keeps its files aside, whole"
                ),
                Loaded::Corrupt(_) => format!("{why}, so whether it holds an unrecorded run cannot be told; the next run keeps its files aside, whole"),
                _ => "it holds no unrecorded run".to_string(),
            };
            eprintln!("Nothing to record in the sandbox of workspace {}: {what}", safe(name));
            run.finish();
            return Ok(ExitCode::SUCCESS);
        }
        Some(why) => {
            if !why.is_empty() {
                eprintln!("{} the sandbox of workspace {}: {why}", yellow("Rebuilding"), safe(name));
            }
            let target = ctx.repo.snapshot(&ctx.repo.workspace_wc(name)?)?.tree;
            let (aside, not_work) = core::set_aside(&ctx.repo, &paths, name, &loaded, Some(&target))
                .with_context(|| format!("setting the files of {} aside", paths.files.display()))?;
            if !not_work.is_empty() {
                warn(&format!(
                    "not recorded: {} file(s) in a directory a command had made unlistable outside its --only paths (not \
                     brought over to the rebuilt sandbox): {}",
                    not_work.len(),
                    path_list(&not_work)
                ));
            }
            if let SetAside::Kept { dir } = &aside {
                warn(&format!(
                    "the sandbox's previous files may hold work that is in no snapshot (the output of a run that was \
                     interrupted by a restart, files that differ from its snapshot, or a sandbox whose manifest cannot be \
                     read); they were moved, whole, to {}. Copy back what you need, then delete it",
                    dir.display()
                ));
            }
            (Manifest::for_workspace(&ctx.repo, name), StatCache::new(), aside)
        }
    };
    let fs = SandboxFs::new(
        &paths.files,
        Some(CloneSources::new((*ctx.fs).clone(), ctx.stat_cache().clone())),
        true,
    )
    .with_forbidden_targets(std::iter::once(ctx.root.clone()).chain(crate::ctx::veil_private_dirs()));
    let recovered = m.pending.is_some();
    if recovered {
        if m.pending.as_ref().is_some_and(|p| p.recorded.is_some()) {
            eprintln!("Finishing cleanup of an earlier recorded run in workspace {}", safe(name));
        } else {
            eprintln!("{} the output of an earlier run in workspace {}, which was not recorded", yellow("Recording"), safe(name));
        }
        let left = finish(ctx, name, &paths, &mut m, &mut cache, &fs, None, None)?;
        if a.record_only {
            run.finish();
            return Ok(exec_status(0, &left, &persistent_hint(name, &paths), true));
        }
    }
    if a.record_only {
        eprintln!("Nothing to record: the sandbox of workspace {} holds no unrecorded run", safe(name));
        run.finish();
        return Ok(ExitCode::SUCCESS);
    }

    let base = ctx.repo.workspace_wc(name)?;
    let synced = ctx.repo.snapshot(&base)?.tree;
    if let Err(e) = ctx.repo.store().tree(&synced) {
        NOT_RUN.store(veil_core::tree::refused_tree(ctx.repo.store(), &e), std::sync::atomic::Ordering::SeqCst);
        return Err(e.into());
    }
    let set = sparse_set(ctx, a.only, &synced, &format!("workspace '{}'", safe(name)))?;
    m.shut_by_command.retain(|d| VPath::new(&d.dir).is_ok_and(|p| !matches!(fs.metadata(&p), Ok(None))));
    if let Some(shut) = m.shut_by_command.iter().find(|d| d.refuses(set.as_ref())) {
        let only_set = shut.only_set();
        let (d, was) = (&shut.dir, set_args(only_set.as_ref()));
        let at_path = paths.files.join(d);
        let repo_flag = ctx.needs_repo_flag();
        let runnable = std::env::current_dir().is_ok()
            && verbatim(name)
            && verbatim(d)
            && at_path.to_str().is_some_and(verbatim)
            && repo_flag.as_ref().is_none_or(|r| r.to_str().is_some_and(verbatim))
            && only_set.as_ref().is_some_and(|s| s.paths().iter().all(|p| verbatim(p.as_str())));
        if runnable {
            let at_raw = at_path.to_str().expect("checked");
            let at = match at_raw.starts_with('-') {
                true => shell_word(&format!("./{at_raw}")),
                false => shell_word(at_raw),
            };
            let r_opt = match &repo_flag {
                Some(r) => format!("-R={} ", shell_word(r.to_str().expect("checked"))),
                None => String::new(),
            };
            let w = ws_exec_arg(name);
            let cmd_only = only_set
                .as_ref()
                .expect("checked")
                .paths()
                .iter()
                .map(|p| shell_word(&ctx.only_arg(p)))
                .collect::<Vec<_>>()
                .join(" ");
            bail!(
                "the sandbox of workspace '{n}' holds {d}, which a command of an earlier `--only {was}` run made unlistable: what is \
                 in it outside those paths was written outside `--only` and is not the workspace's. Until it is removed, only a \
                 run with exactly those paths at or below {d} starts. Make the directory listable (`chmod u+rwx {at}`) and run \
                 `vl ws exec {r_opt}{w} --only {cmd_only} -- true`, which removes what was written there; or delete the directory. Then run \
                 again",
                n = safe(name),
                d = safe(d),
            );
        }
        bail!(
            "the sandbox of workspace '{n}' holds {d}, which a command of an earlier `--only {was}` run made unlistable: what is \
             in it outside those paths was written outside `--only` and is not the workspace's. Until it is removed, only a \
             run with exactly those paths at or below {d} starts. Make the directory ({at}) listable (`u+rwx`) and run `vl ws exec` \
             in workspace '{n}' with those `--only` paths, passing `true` after `--`, which removes what was written there (no \
             command to paste is printed because a path holds control, bidirectional or non-UTF-8 characters, shown escaped here); \
             or delete the directory. Then run again",
            n = safe(name),
            d = safe(d),
            at = safe(&at_path.display().to_string()),
        );
    }
    let run_id = hex::encode(veil_core::crypto::random_bytes::<8>());
    m.running = Some(run_id.clone());
    m.boot = veil_core::lock::boot_identity();
    paths.save_manifest(&m)?;

    let was = m.tree.map(|_| m.only.clone());
    let (co, kept, injection) = {
        let _umask = PrivateUmask::set();
        private_dir(&paths.files)?;
        prefetch_sync(&ctx.repo, m.tree.as_ref(), &synced, set.as_ref())?;
        let synced_slice = restricted(ctx.repo.store(), &synced, set.as_ref())?;
        let mut guard = paths.load_guard(&ctx.repo)?;
        absorb_into_guard(&ctx.repo, &paths, &mut guard, ctx.repo.store(), &synced_slice, None)?;
        let co = core::sync_to(&ctx.repo, &fs, &mut m, &synced, set.as_ref(), &mut cache)?;
        core::vouch_written(ctx.repo.store(), &fs, &synced, &co, &mut cache, core::VouchWait::IfCheaper)?;
        absorb_into_guard(&ctx.repo, &paths, &mut guard, ctx.repo.store(), &synced_slice, Some(&fs))?;
        if let SetAside::Reimport {
            from,
            paths: keep,
            quarantined,
            keep_whole,
        } = &aside
        {
            // Reimport may remove the last copy in the rebuild directory.
            // Make its quarantine list durable before that can happen.
            m.quarantined = quarantined.clone();
            paths.save_manifest(&m)?;
            let (failed, left) = core::reimport(&fs, from, keep, *keep_whole, &mut cache);
            let shown: Vec<String> = keep.iter().take(10).map(|p| safe(p.as_str()).into_owned()).collect();
            eprintln!(
                "  {} {} file(s) of unrecorded work across the rebuild: {}{}",
                yellow("kept"),
                keep.len() - failed.len(),
                shown.join(", "),
                if keep.len() > 10 { ", …" } else { "" }
            );
            for (p, why) in &failed {
                warn(&format!("{} could not be put back into the rebuilt sandbox ({why})", safe(p.as_str())));
            }
            if let Some(dir) = left {
                let why = match keep_whole {
                    true => "other files of the sandbox differed from its snapshot (hand edits, or files a crash tore)",
                    false => "not everything could be put back",
                };
                warn(&format!(
                    "{why}; the previous files were kept, whole, in {}: copy back what you need, then delete it",
                    dir.display()
                ));
            }
        }
        let kept = match &set {
            Some(s) => {
                let pin = core::PolicyPin::new(&fs, ctx.repo.store(), &synced)?;
                let mut kept = core::strays(&fs, s, &[&Policy::load_or_accepted(&pin, None)?.0])?;
                kept.files.retain(|f| !m.shut_by_command.iter().any(|d| d.covers(f)));
                kept.unlisted.retain(|(u, _)| !m.shut_by_command.iter().any(|d| d.covers(u)));
                kept
            }
            None => core::Strays::default(),
        };
        let injection = match a.with_isolated {
            true => {
                let files = vault_files(&ctx.repo)?;
                let mut inj = core::plan_injection(&fs, &files)?;
                let mut guard = paths.load_guard(&ctx.repo)?.unwrap_or_default();
                guard.try_add(&files)?;
                guard.try_secrets()?;
                guard.injection = Some(inj.to_saved(&run_id));
                paths.save_guard(&ctx.repo, &guard)?;
                run.reaper = spawn_reaper(&[PERSISTENT_ARG.as_ref(), paths.dir.as_os_str(), run_id.as_ref()]);
                if let Some(r) = &mut run.reaper {
                    tell_reaper(r, &inj, &files);
                }
                core::write_injection(&fs, &mut inj, &files);
                Some(inj)
            }
            false => None,
        };
        (co, kept, injection)
    };
    m.pending = Some(Pending {
        run: run_id,
        base,
        message: a.message.to_string(),
        started,
        kept: kept.files.iter().map(|p| p.as_str().to_string()).collect(),
        unlisted: kept.unlisted.iter().map(|(p, _)| p.as_str().to_string()).collect(),
        injected: injection.is_some(),
        recorded: None,
        left_out: Vec::new(),
    });
    m.running = None;
    m.snapshot = Some(base);
    paths.save_manifest(&m)?;
    if was.as_ref() != Some(&m.only) && (set.is_some() || was.is_some()) {
        eprintln!("{} sandbox holds {}", dim("sparse:"), show_set(set.as_ref()));
    }
    print_sync(&co, &fs);
    if let Some(inj) = &injection {
        for (p, why) in &inj.skipped {
            warn(&format!("{} was not injected: {why}", safe(p)));
        }
    }

    print_running(a.command, &paths.files, confine);
    let layers_dir = paths.dir.join(crate::confine::layers_dir(core::workspace_id(&ctx.repo, name).as_deref()));
    let layers = injection.is_none().then_some(layers_dir.as_path());
    if let Err(e) = paths.save_cache(&mut cache) {
        warn(&format!("could not save the sandbox's stat cache: {e}"));
    }
    let server = crate::ws_socket::Server::start(
        &ctx.root,
        name,
        &paths.files,
        set.clone(),
        Box::new(MidRun { root: ctx.root.clone(), name: name.to_string() }),
    )?;
    let code = run_command(&paths.files, &paths.dir, a.command, confine, layers, Some(&server));
    drop(server);
    if let Loaded::Found(saved) = paths.load_manifest() {
        m = *saved;
    }
    cache = paths.load_cache();
    let left = finish(ctx, name, &paths, &mut m, &mut cache, &fs, injection.as_ref(), Some(&kept))?;
    run.finish();
    Ok(exec_status(code?, &left, &persistent_hint(name, &paths), true))
}

struct MidRun {
    root: std::path::PathBuf,
    name: String,
}

impl MidRun {
    fn open(&self) -> Result<(Ctx, SandboxPaths, veil_core::lock::WcLock)> {
        let ctx = Ctx::open(Some(&self.root), false)?;
        let wc = veil_core::lock::WcLock::acquire(&veil_core::repo::state_dir(&self.root), &self.name)?;
        let paths = SandboxPaths::new(&self.root, &self.name);
        Ok((ctx, paths, wc))
    }
}

impl crate::ws_socket::Around for MidRun {
    fn before(&self) -> Result<()> {
        let (mut ctx, paths, _wc) = self.open()?;
        ctx.repo.set_command_workspace(Some(self.name.clone()));
        let Loaded::Found(mut m) = paths.load_manifest() else { bail!("the sandbox's manifest cannot be read") };
        let Some(p) = m.pending.clone() else { return Ok(()) };
        let store = ctx.repo.store().clone();
        let synced = m.tree.ok_or_else(|| anyhow!("the sandbox's manifest names no tree"))?;
        let set = m.only_set()?;
        let mut guard = paths.load_guard(&ctx.repo)?;
        let fs = SandboxFs::new(&paths.files, None, false).with_forbidden_targets(std::iter::once(self.root.clone()).chain(crate::ctx::veil_private_dirs()));
        let synced_slice = restricted(&store, &synced, set.as_ref())?;
        absorb_into_guard(&ctx.repo, &paths, &mut guard, &store, &synced_slice, Some(&fs))?;
        let secrets = guard.as_ref().map(core::Guard::try_secrets).transpose()?;
        let mut cache = paths.load_cache();
        let pin = core::PolicyPin::new(&fs, &store, &synced)?;
        let view = set.as_ref().map(|s| SparseView::new(&pin, store.clone(), synced, s));
        let recorded_fs: &dyn StorageBackend = match &view {
            Some(v) => v,
            None => &pin,
        };
        let out = ctx.repo.snapshot_workspace_with(
            &self.name,
            recorded_fs,
            SnapshotOptions {
                cache: Some(&mut cache),
                injected: secrets.as_ref(),
                materialised: Some(&m.materialised),
                expected_wc: Some(p.base),
                policy_from_command: true,
                ..Default::default()
            },
        )?;
        if out.superseded {
            bail!(
                "workspace '{}' moved outside the sandbox while the command ran; its files are recorded when the command ends",
                safe(&self.name)
            );
        }
        print_build_warnings(&out.report);
        print_working_copy_warnings(&out.report);
        let tree = ctx.repo.snapshot(&out.snapshot)?.tree;
        if let Some(pp) = &mut m.pending {
            pp.base = out.snapshot;
        }
        m.tree = Some(tree);
        m.snapshot = Some(out.snapshot);
        // Checkpoint the new base first. A failed guard update must be retried
        // against this tree before the next socket command or final recording.
        paths.save_manifest(&m)?;
        let recorded_slice = restricted(&store, &tree, set.as_ref())?;
        if absorb_into_guard(&ctx.repo, &paths, &mut guard, &store, &recorded_slice, Some(&fs))
            .context("the snapshot was recorded, but its secret-value guard could not be updated")?
        {
            guard.as_ref().map(core::Guard::try_secrets).transpose()
                .context("the snapshot was recorded, but its secret-value guard could not be built")?;
        }
        let _ = paths.save_cache(&mut cache);
        Ok(())
    }

    fn after(&self) {
        let Ok((ctx, paths, _wc)) = self.open() else { return };
        let Loaded::Found(mut m) = paths.load_manifest() else { return };
        let (Some(p), Some(tree), Ok(wc)) = (m.pending.as_mut(), m.tree, ctx.repo.workspace_wc(&self.name)) else { return };
        if wc != p.base && ctx.repo.snapshot(&wc).is_ok_and(|s| s.tree == tree) {
            p.base = wc;
            m.snapshot = Some(wc);
            let _ = paths.save_manifest(&m);
        }
    }
}

fn restricted(store: &veil_core::store::ObjectStore, tree: &ObjectId, set: Option<&SparseSet>) -> veil_core::Result<ObjectId> {
    match set {
        Some(s) => restrict_tree(store, tree, s),
        None => Ok(*tree),
    }
}

fn prefetch_sync(repo: &Repo, from: Option<&ObjectId>, to: &ObjectId, set: Option<&SparseSet>) -> Result<()> {
    let store = repo.store();
    if !store.is_partial() {
        return Ok(());
    }
    let Some(set) = set else {
        return Ok(store.prefetch_diff(from, to)?);
    };
    let mut files = Vec::new();
    for p in set.paths() {
        let old = match from {
            Some(f) => veil_core::tree::lookup(store, f, p)?,
            None => None,
        };
        match veil_core::tree::lookup(store, to, p)? {
            Some(e) if e.kind == veil_core::object::EntryKind::Dir => {
                let old = old.filter(|o| o.kind == veil_core::object::EntryKind::Dir).map(|o| o.id);
                store.prefetch_diff_below(old.as_ref(), &e.id, to, p)?;
            }
            Some(e) if old.as_ref().map(|o| o.id) != Some(e.id) => files.push((p.clone(), e.id, e.size)),
            _ => {}
        }
    }
    Ok(store.prefetch_at(to, &files)?)
}

fn recording_error(name: &str, paths: &SandboxPaths, p: &Pending, e: impl std::fmt::Display) -> anyhow::Error {
    if p.recorded.is_some() {
        return anyhow!(
            "the run is recorded but cleanup failed: {e}. Run `vl ws exec {} --record-only` to retry",
            ws_exec_arg(name)
        );
    }
    anyhow!(
        "the command's output was not recorded: {e}. It stays in the sandbox ({}); the next `vl ws exec {n}` records it \
         first, or run `vl ws exec {n} --record-only`",
        paths.files.display(),
        n = ws_exec_arg(name)
    )
}

#[allow(clippy::too_many_arguments)]
fn finish(
    ctx: &mut Ctx,
    name: &str,
    paths: &SandboxPaths,
    m: &mut Manifest,
    cache: &mut StatCache,
    fs: &SandboxFs,
    injection: Option<&core::Injection>,
    kept: Option<&core::Strays>,
) -> Result<Vec<LeftOut>> {
    let p = m.pending.clone().expect("a pending run");
    let _wc = veil_core::lock::WcLock::acquire(&veil_core::repo::state_dir(&ctx.root), name)?;
    let attached = ctx.repo.command_workspace().map(str::to_string);
    ctx.repo.set_command_workspace(Some(name.to_string()));
    let res = finish_recording(&mut ctx.repo, name, paths, m, cache, fs, injection, kept, p);
    ctx.repo.set_command_workspace(attached);
    res
}

fn absorb_into_guard(
    repo: &Repo,
    paths: &SandboxPaths,
    guard: &mut Option<core::Guard>,
    store: &veil_core::store::ObjectStore,
    tree: &ObjectId,
    fallback_fs: Option<&dyn StorageBackend>,
) -> veil_core::Result<bool> {
    let mut g = guard.clone().unwrap_or_default();
    let changed = g.absorb_tree(store, tree, fallback_fs)?;
    if !g.files.is_empty() || g.injection.is_some() {
        if changed {
            paths.save_guard(repo, &g)?;
        }
        *guard = Some(g);
    }
    Ok(changed)
}

// Save the quarantine list in the same atomic write as the snapshot id. The
// next attempt skips the builder, so it also needs the diagnostics for this run.
fn checkpoint(
    paths: &SandboxPaths,
    m: &mut Manifest,
    fs: &SandboxFs,
    set: Option<&SparseSet>,
    recorded: (ObjectId, ObjectId),
    report: &BuildReport,
) -> Result<()> {
    m.quarantined.retain(|q| {
        set.is_some_and(|s| VPath::new(q).is_ok_and(|p| !s.contains(&p) && !matches!(fs.metadata(&p), Ok(None))))
    });
    let pending = m.pending.as_mut().expect("a pending run");
    pending.recorded = Some(recorded);
    pending.left_out = left_out(report, true);
    m.quarantined.extend(pending.left_out.iter().map(|f| f.path.as_str().to_owned()));
    m.quarantined.sort();
    m.quarantined.dedup();
    paths.save_manifest(m)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_recording(
    repo: &mut Repo,
    name: &str,
    paths: &SandboxPaths,
    m: &mut Manifest,
    cache: &mut StatCache,
    fs: &SandboxFs,
    injection: Option<&core::Injection>,
    kept: Option<&core::Strays>,
    p: Pending,
) -> Result<Vec<LeftOut>> {
    let store = repo.store().clone();
    let synced = m.tree.ok_or_else(|| anyhow!("the sandbox's manifest names no tree"))?;
    let set = m.only_set()?;
    let mut guard = paths.load_guard(repo).map_err(|e| recording_error(name, paths, &p, e))?;
    let synced_slice = restricted(&store, &synced, set.as_ref())?;
    absorb_into_guard(repo, paths, &mut guard, &store, &synced_slice, Some(fs))
        .map_err(|e| recording_error(name, paths, &p, e))?;
    let mut secrets = guard
        .as_ref()
        .map(core::Guard::try_secrets)
        .transpose()
        .map_err(|e| recording_error(name, paths, &p, e))?;

    let pin = core::PolicyPin::new(fs, &store, &synced)?;
    let (recorded, recorded_tree, report, outcome) = {
        let view = set.as_ref().map(|s| SparseView::new(&pin, store.clone(), synced, s));
        let recorded_fs: &dyn StorageBackend = match &view {
            Some(v) => v,
            None => &pin,
        };
        match p.recorded {
            Some((snap, tree)) => (snap, tree, None, Outcome::Resumed),
            None => {
                let out = repo
                    .snapshot_workspace_with(
                        name,
                        recorded_fs,
                        SnapshotOptions {
                            cache: Some(&mut *cache),
                            injected: secrets.as_ref(),
                            materialised: Some(&m.materialised),
                            expected_wc: Some(p.base),
                            policy_from_command: true,
                            ..Default::default()
                        },
                    )
                    .map_err(|e| recording_error(name, paths, &p, e))?;
                let (recorded, report, outcome) = if out.superseded {
                    let desc = if p.message.is_empty() { "`vl ws exec` result" } else { p.message.as_str() };
                    let (id, report) = repo
                        .commit_fs_as_child_with(p.base, recorded_fs, desc, secrets.as_ref(), Some(&m.materialised), &[], true)
                        .map_err(|e| recording_error(name, paths, &p, e))?;
                    (id, report, Outcome::Saved)
                } else {
                    let outcome = if out.changed { Outcome::Recorded } else { Outcome::Unchanged };
                    (out.snapshot, out.report, outcome)
                };
                let tree = repo.snapshot(&recorded)?.tree;
                checkpoint(paths, m, fs, set.as_ref(), (recorded, tree), &report)?;
                print_build_warnings(&report);
                print_working_copy_warnings(&report);
                let place = format!("the sandbox ({})", paths.files.display());
                if let Some(msg) = policy_edit_held_message(&report, Some((&place, name))) {
                    warn(&msg);
                }
                if outcome == Outcome::Saved {
                    let change = repo.snapshot(&recorded)?.change_id.short();
                    warn(&format!(
                        "workspace '{}' moved while the command ran; its result was saved as change {change} on top of the snapshot it started from, \
                         not into the workspace",
                        safe(name)
                    ));
                } else if !p.message.is_empty() {
                    if let Err(e) = repo.describe(recorded, &p.message) {
                        warn(&format!("the result was recorded, but could not be described: {e}"));
                    }
                }
                (recorded, tree, Some(report), outcome)
            }
        }
    };

    if let Some(why) = &pin.why {
        warn(&format!(
            "{POLICY_FILE} {why} in the sandbox: workspace '{}' keeps its recorded policy (in a sandbox, only a regular, readable \
             {POLICY_FILE} is an edit of it; a deleted or unreadable one never lifts protection)",
            safe(name)
        ));
        if let (true, Some(text)) = (pin.deleted, pin.pinned_text()) {
            let vp = VPath::new(POLICY_FILE)?;
            if !veil_core::checkout::behind_special(fs, &vp)? && fs.metadata(&vp)?.is_none() && fs.write(&vp, text).is_ok() {
                cache.invalidate(&vp);
                eprintln!("  {} {POLICY_FILE} in the sandbox", yellow("put back"));
            }
        }
    }

    let recorded_slice = restricted(&store, &recorded_tree, set.as_ref())?;
    if absorb_into_guard(repo, paths, &mut guard, &store, &recorded_slice, Some(fs))
        .context("the run is recorded, but cleanup is pending because its secret-value guard could not be updated")?
    {
        secrets = guard.as_ref().map(core::Guard::try_secrets).transpose()
            .context("the run is recorded, but cleanup is pending because its secret-value guard could not be built")?;
    }

    let mut scrub: Option<(Vec<VPath>, Vec<String>)> = None;
    if let (Some(g), Some(_)) = (&mut guard, &secrets) {
        let saved;
        let empty = core::Injection::default();
        let inj = match injection {
            Some(i) => i,
            None => match g.injection.as_ref().filter(|s| s.run == p.run) {
                Some(s) => {
                    saved = core::Injection::from_saved(s, Default::default());
                    &saved
                }
                None => &empty,
            },
        };
        let none = BuildReport::default();
        let c = core::remove_injected(&store, fs, &synced, &recorded_tree, inj, report.as_ref().unwrap_or(&none), cache)?;
        if let Some((q, why)) = c.failed.first() {
            bail!(
                "could not take the injected file {} out of the sandbox again ({why}); the run is recorded, and the next \
                 `vl ws exec {n}` (or `vl ws exec {n} --record-only`) tries again",
                safe(q.as_str()),
                n = ws_exec_arg(name)
            );
        }
        let copies: Vec<String> = c
            .removed
            .iter()
            .chain(&c.restored)
            .filter(|q| !inj.paths.contains(q))
            .map(|q| safe(q.as_str()).into_owned())
            .collect();
        scrub = Some((inj.paths.clone(), copies));
        if g.injection.is_some() {
            g.injection = None;
            paths.save_guard(repo, g)?;
        }
    }

    let mut failed_strays = false;
    if let Some(set) = &set {
        let before = Policy::load_or_accepted(&TreeView::new(store.clone(), synced), None)?.0;
        let after = Policy::load_or_accepted(&pin, None)?.0;
        let paths = |l: &[String]| -> Vec<VPath> { l.iter().filter_map(|k| VPath::new(k).ok()).collect() };
        let (kept_before, unlisted_before): (Vec<VPath>, Vec<VPath>) = match kept {
            Some(k) => (k.files.clone(), k.unlisted.iter().map(|(d, _)| d.clone()).collect()),
            None => (paths(&p.kept), paths(&p.unlisted)),
        };
        let found = core::strays(fs, set, &[&before, &after])?;
        let (strays, left): (Vec<VPath>, Vec<VPath>) = found
            .files
            .into_iter()
            .filter(|q| !m.quarantined.iter().any(|x| x == q.as_str()))
            .partition(|q| !kept_before.contains(q) && !unlisted_before.iter().any(|d| q.starts_with(d)));
        if !left.is_empty() {
            let shown: Vec<String> = left.iter().take(20).map(|q| safe(q.as_str()).into_owned()).collect();
            warn(&format!(
                "not recorded: {} file(s) in the sandbox outside --only {} that the command did not write (kept; a run whose paths hold them records them): {}",
                left.len(),
                show_set(Some(set)),
                shown.join(", ")
            ));
        }
        let failed = core::remove_strays(fs, set, &strays, cache);
        failed_strays = !failed.is_empty();
        let failed_paths: std::collections::HashSet<_> = failed.iter().map(|(q, _)| q).collect();
        let by_command: Vec<VPath> = strays
            .into_iter()
            .filter(|q| !failed_paths.contains(q))
            .filter(|q| !injection.is_some_and(|i| i.paths.contains(q)))
            .collect();
        warn_strays(set, &by_command, true);
        warn_unlisted(set, &found.unlisted, "stays in the sandbox");
        m.shut_by_command = found
            .unlisted
            .iter()
            .filter(|(u, _)| !unlisted_before.iter().any(|d| u.starts_with(d)))
            .map(|(u, _)| match m.shut_by_command.iter().find(|d| d.dir == u.as_str()) {
                Some(d) => d.clone(),
                None => core::ShutDir { dir: u.as_str().to_string(), only: set.to_strings() },
            })
            .collect();
        for (q, why) in &failed {
            warn(&format!(
                "could not remove {} from the sandbox ({why}); it is outside --only and is not recorded",
                safe(q.as_str())
            ));
        }
    }
    if let (Some((skip, mut copies)), Some(secrets)) = (scrub, &secrets) {
        let since = m.guard_checked.map_or(p.started, |g| g.min(p.started));
        let found = core::scrub(fs, since, secrets, cache, &skip);
        let c = core::clean_copies(&store, fs, &recorded_tree, secrets, &found.found, cache);
        if let Some((_, why)) = c.failed.first() {
            bail!(
                "could not take a copy of an injected secret out of the sandbox ({why}); the run is recorded, and the next \
                 `vl ws exec {n}` (or `vl ws exec {n} --record-only`) tries again",
                n = ws_exec_arg(name)
            );
        }
        for (q, why) in &found.unchecked {
            warn(&format!(
                "{} in the sandbox could not be checked for copies of injected secrets ({why})",
                safe(&q.to_string_lossy())
            ));
        }
        copies.extend(
            c.removed
                .iter()
                .chain(&c.restored)
                .map(|q| safe(q.as_str()).into_owned()),
        );
        for q in &found.found {
            let is_vp = q
                .to_str()
                .and_then(|s| VPath::new(&s.replace(std::path::MAIN_SEPARATOR, "/")).ok())
                .is_some();
            if !is_vp && !fs.root().join(q).exists() {
                copies.push(safe(&q.to_string_lossy()).into_owned());
            }
        }
        copies.sort();
        copies.dedup();
        if !copies.is_empty() {
            eprintln!(
                "  {} {} (they held an injected secret; taken out of the sandbox)",
                yellow("cleaned"),
                copies.join(", ")
            );
        }
        m.guard_checked = Some(p.started);
    }
    drop(pin);
    if failed_strays {
        bail!(
            "the run is recorded, but cleanup outside --only failed. Fix the permissions and run `vl ws exec {} --record-only` to retry",
            ws_exec_arg(name)
        );
    }

    m.tree = Some(recorded_tree);
    m.snapshot = Some(match outcome {
        Outcome::Saved | Outcome::Resumed => recorded,
        _ => repo.workspace_wc(name)?,
    });
    let left = m.pending.take().expect("a pending run").left_out;
    m.running = None;
    paths.save_manifest(m)?;
    if let Err(e) = paths.save_cache(cache) {
        warn(&format!("could not save the sandbox's stat cache: {e}"));
    }

    match outcome {
        Outcome::Saved => eprintln!("Saved {}", one_line(repo, &recorded)),
        Outcome::Recorded => eprintln!("Recorded {}", one_line(repo, &repo.workspace_wc(name)?)),
        Outcome::Unchanged => eprintln!("No changes in {}", one_line(repo, &repo.workspace_wc(name)?)),
        Outcome::Resumed => eprintln!("Finished cleaning up after the run recorded as {}", one_line(repo, &recorded)),
    }
    Ok(left)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Recorded,
    Unchanged,
    /// Saved as a change of its own (the workspace moved).
    Saved,
    /// Recorded by an earlier attempt; only the cleanup was left.
    Resumed,
}

fn print_sync(r: &CheckoutReport, fs: &SandboxFs) {
    if r.written + r.removed > 0 {
        let (cloned, _) = fs.cloned();
        let clones = if cloned > 0 { format!(" ({cloned} as copy-on-write clones)") } else { String::new() };
        eprintln!("{} sandbox: {} files written{clones}, {} removed", dim("synced"), r.written, r.removed);
    }
    print_checkout_problems(r);
}

/// `vl ws rm`: the workspace's sandbox goes with it. Refused while a `vl ws exec` runs in it, and (without `force`) while it holds files the builder quarantined, which are in no snapshot.
pub fn remove_workspace(ctx: &mut Ctx, name: &str, force: bool) -> Result<bool> {
    let paths = SandboxPaths::new(&ctx.root, name);
    let exists = std::fs::symlink_metadata(&paths.dir).is_ok();
    let lock = if exists {
        match SandboxLock::try_acquire(&paths.lock) {
            Ok(Some(l)) => Some(l),
            Ok(None) => bail!(
                "a `vl ws exec` is running in workspace '{}'; let it finish, then remove the workspace",
                safe(name)
            ),
            Err(e) => bail!("cannot lock the sandbox of workspace '{}': {e}", safe(name)),
        }
    } else {
        None
    };
    if exists {
        let loaded = paths.load_manifest();
        if dead_run(&loaded) {
            stop_dead_run(&paths.files);
        }
        if !force {
            check_removal(name, &paths, &loaded)?;
        }
    }
    ctx.repo.remove_workspace(name)?;
    if exists {
        if let Err(e) = core::remove(&paths) {
            warn(&format!(
                "could not remove the sandbox {}: {e}; delete it with `rm -rf`",
                paths.dir.display()
            ));
            return Ok(false);
        }
    }
    drop(lock);
    Ok(exists)
}

fn check_removal(name: &str, paths: &SandboxPaths, loaded: &Loaded) -> Result<()> {
    let n = safe(name);
    let exec = ws_exec_arg(name);
    let remove = ws_positional(name);
    if let Some(d) = core::kept_dirs(paths).first() {
        bail!(
            "the sandbox of workspace '{n}' holds files a rebuild kept because they may be work that is in no snapshot ({}). \
             Look at them, copy back what you need; `vl ws rm --force {remove}` removes the workspace and them",
            d.display()
        );
    }
    let Loaded::Found(m) = loaded else {
        // If we cannot establish that the files directory is empty, keep it.
        let empty = match std::fs::symlink_metadata(&paths.files) {
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            Ok(md) => md.is_dir() && std::fs::read_dir(&paths.files).is_ok_and(|mut entries| entries.next().is_none()),
        };
        if !empty {
            bail!(
                "the sandbox of workspace '{n}' has a missing or unreadable manifest and may hold unrecorded work ({}). \
                 Copy back what you need; `vl ws rm --force {remove}` removes the workspace and its files",
                paths.files.display()
            );
        }
        return Ok(());
    };
    if let Some(pending) = &m.pending {
        let what = if pending.recorded.is_some() { "a recorded run whose cleanup did not finish" } else { "the output of a run that was not recorded" };
        bail!(
            "the sandbox of workspace '{n}' holds {what}. \
             `vl ws exec {exec} --record-only` finishes it; `vl ws rm --force {remove}` removes the workspace and it"
        );
    }
    if !m.quarantined.is_empty() {
        let shown: Vec<String> = m.quarantined.iter().take(10).map(|p| safe(p).into_owned()).collect();
        bail!(
            "the sandbox of workspace '{n}' holds files that were quarantined (they look like they contain a secret) and are in no snapshot: {}. \
             Look at them with `vl ws exec {exec} -- cat <file>`; `vl ws rm --force {remove}` removes the workspace and them",
            shown.join(", ")
        );
    }
    Ok(())
}

fn print_running(command: &[String], dir: &Path, confine: Option<&Confine>) {
    let how = confine.map(|c| format!(" ({})", safe(&c.describe(dir)))).unwrap_or_default();
    eprintln!("{} {} in {}{how}", dim("running"), safe(&command.join(" ")), safe(&dir.to_string_lossy()));
}

fn run_command(dir: &Path, ceiling: &Path, command: &[String], confine: Option<&Confine>, layers: Option<&Path>, socket: Option<&crate::ws_socket::Server>) -> Result<i32> {
    let mut ceilings = ceiling.as_os_str().to_owned();
    if let Some(old) = std::env::var_os("GIT_CEILING_DIRECTORIES").filter(|v| !v.is_empty()) {
        ceilings.push(":");
        ceilings.push(old);
    }
    if let Some(c) = confine {
        return crate::confine::run(c, dir, command, &[("GIT_CEILING_DIRECTORIES", ceilings)], layers, socket.map(|s| s.path()));
    }
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]).current_dir(dir);
    cmd.env("GIT_CEILING_DIRECTORIES", ceilings);
    match socket {
        Some(s) => cmd.env(crate::ws_socket::ENV, s.path()).env("PATH", s.path_env()),
        None => cmd.env_remove(crate::ws_socket::ENV),
    };
    let interrupts = Interrupts::to_child(&mut cmd);
    let status = cmd
        .spawn()
        .with_context(|| format!("failed to run {}", command[0]))
        .and_then(|mut child| {
            interrupts.started(child.id());
            let s = child.wait().context("waiting for the command");
            interrupts.started(0);
            s
        });
    drop(interrupts);
    Ok(crate::child_exit_code(status?))
}

#[cfg(unix)]
static FORWARD_TO: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
#[cfg(unix)]
static FORWARDED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn forward_signal(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    FORWARDED.store(sig, Ordering::SeqCst);
    let pid = FORWARD_TO.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

struct Interrupts {
    #[cfg(unix)]
    old: Vec<(libc::c_int, libc::sigaction)>,
}

#[cfg(unix)]
const IGNORED: [libc::c_int; 2] = [libc::SIGINT, libc::SIGQUIT];
#[cfg(unix)]
const FORWARDED_SIGNALS: [libc::c_int; 2] = [libc::SIGTERM, libc::SIGHUP];

impl Interrupts {
    fn to_child(cmd: &mut Command) -> Interrupts {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            FORWARDED.store(0, std::sync::atomic::Ordering::SeqCst);
            let mut old = Vec::new();
            let mut restore = Vec::new();
            for sig in IGNORED.into_iter().chain(FORWARDED_SIGNALS) {
                // SAFETY: the mask and disposition are initialized before installation.
                // The handler only uses atomics and kill. Save each previous disposition
                // only after sigaction has successfully initialized it.
                unsafe {
                    let mut new: libc::sigaction = std::mem::zeroed();
                    new.sa_sigaction = if IGNORED.contains(&sig) {
                        libc::SIG_IGN
                    } else {
                        forward_signal as extern "C" fn(libc::c_int) as libc::sighandler_t
                    };
                    new.sa_flags = libc::SA_RESTART;
                    libc::sigemptyset(&mut new.sa_mask);
                    let mut prev: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(sig, &new, &mut prev) == 0 {
                        let child = if prev.sa_sigaction == libc::SIG_IGN { libc::SIG_IGN } else { libc::SIG_DFL };
                        restore.push((sig, child));
                        old.push((sig, prev));
                    }
                }
            }
            // SAFETY: the child only iterates precomputed dispositions and
            // calls the async-signal-safe signal(2), without allocating.
            unsafe {
                cmd.pre_exec(move || {
                    for (sig, disp) in &restore {
                        libc::signal(*sig, *disp);
                    }
                    Ok(())
                });
            }
            Interrupts { old }
        }
        #[cfg(not(unix))]
        {
            let _ = cmd;
            Interrupts {}
        }
    }

    fn started(&self, pid: u32) {
        #[cfg(unix)]
        {
            use std::sync::atomic::Ordering;
            FORWARD_TO.store(pid as i32, Ordering::SeqCst);
            let sig = FORWARDED.load(Ordering::SeqCst);
            if pid > 0 && sig != 0 {
                // SAFETY: signals our own child.
                unsafe {
                    libc::kill(pid as i32, sig);
                }
            }
        }
        #[cfg(not(unix))]
        let _ = pid;
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            FORWARD_TO.store(0, std::sync::atomic::Ordering::SeqCst);
            for (sig, prev) in &self.old {
                // SAFETY: restores the disposition saved above.
                unsafe {
                    libc::sigaction(*sig, prev, std::ptr::null_mut());
                }
            }
        }
    }
}

fn exec_ephemeral(ctx: &mut Ctx, a: &Exec<'_>, confine: Option<&Confine>) -> Result<ExitCode> {
    let base_snapshot = ctx.rev(a.rev)?;
    let tree = ctx.repo.snapshot(&base_snapshot)?.tree;
    let set = sparse_set(ctx, a.only, &tree, &safe(a.rev))?;
    let sb = Sandbox::create("ephemeral")?;
    let dir = sb.path().to_path_buf();
    let sandbox = SandboxFs::new(&dir, None, false).with_forbidden_targets(std::iter::once(ctx.root.clone()).chain(crate::ctx::veil_private_dirs()));
    let mut kept: (Vec<LeftOut>, String) = Default::default();
    let result = (|| -> Result<i32> {
        let to = restricted(ctx.repo.store(), &tree, set.as_ref())?;
        let mut guard = core::Guard::default();
        guard.absorb_tree(ctx.repo.store(), &to, None)?;
        let isolated = match a.with_isolated {
            true => {
                let files = vault_files(&ctx.repo)?;
                guard.try_add(&files)?;
                Some(files)
            }
            false => None,
        };
        let mut injected = (!guard.files.is_empty()).then(|| guard.try_secrets()).transpose()?;
        let mut record = veil_core::checkout::Materialised::default();
        let checked_out = ctx.repo.checkout_tree_recorded(&sandbox, None, &to, &mut record, None)?;
        crate::ctx::print_failed(&checked_out.failed);
        if guard.absorb_tree(ctx.repo.store(), &to, Some(&sandbox))? {
            injected = Some(guard.try_secrets()?);
        }
        if let Some(files) = &isolated {
            for (p, data) in files {
                sandbox.write_secret(&VPath::new(p)?, data, false)?;
            }
        }
        sb.make_private()?;
        print_running(a.command, &dir, confine);
        let code = run_command(&dir, &dir, a.command, confine, None, None)?;
        let pin = core::PolicyPin::new(&sandbox, ctx.repo.store(), &tree)?;
        let view = set.as_ref().map(|s| SparseView::new(&pin, ctx.repo.store().clone(), tree, s));
        let recorded_fs: &dyn StorageBackend = match &view {
            Some(v) => v,
            None => &pin,
        };
        let (id, report) = ctx
            .repo
            .commit_fs_as_child_with(base_snapshot, recorded_fs, a.message, injected.as_ref(), Some(&record), &[], true)?;
        let left = left_out(&report, true);
        if !left.is_empty() {
            kept.1 = keep_left_out(&ctx.root, &dir, &left, &one_line(&ctx.repo, &id));
        }
        kept.0 = left;
        if let Some(why) = &pin.why {
            warn(&format!(
                "{POLICY_FILE} {why} in the sandbox: the recorded policy is kept (in a sandbox, only a regular, readable \
                 {POLICY_FILE} is an edit of it)"
            ));
        }
        if let Some(set) = &set {
            let injected_paths: Vec<VPath> = isolated.iter().flatten().filter_map(|(p, _)| VPath::new(p).ok()).collect();
            let before = Policy::load_or_accepted(&TreeView::new(ctx.repo.store().clone(), tree), None)?.0;
            let after = Policy::load_or_accepted(&pin, None)?.0;
            let found = core::strays(&sandbox, set, &[&before, &after])?;
            let strays: Vec<VPath> = found.files.into_iter().filter(|p| !injected_paths.contains(p)).collect();
            warn_strays(set, &strays, false);
            warn_unlisted(set, &found.unlisted, "goes with the throwaway directory");
        }
        print_build_warnings(&report);
        print_working_copy_warnings(&report);
        if let Some(msg) = policy_edit_held_message(&report, None) {
            warn(&msg);
        }
        eprintln!("Recorded {}", one_line(&ctx.repo, &id));
        Ok(code)
    })();
    drop(sb);
    let (left, hint) = kept;
    match result {
        Ok(code) => Ok(exec_status(code, &left, &hint, false)),
        Err(e) => {
            if !left.is_empty() {
                print_left_out(&left, "recorded", &hint, false);
            }
            Err(e)
        }
    }
}

/// `.veil/local/ephemeral-kept`: the files `--ephemeral` runs left out as secrets, one directory per run (BUG-2171). Local, like the vault: never recorded, synced or pushed; `vl doctor` lists what is there.
pub const EPHEMERAL_KEPT_DIR: &str = ".veil/local/ephemeral-kept";

fn keep_left_out(root: &Path, dir: &Path, left: &[LeftOut], change: &str) -> String {
    const NONE: &str = "no quarantined file was preserved from the throwaway sandbox. Run the command again with `vl ws exec NAME`";
    let base = root.join(EPHEMERAL_KEPT_DIR);
    let to = base.join(format!("{}-{}", veil_core::now_millis(), hex::encode(veil_core::crypto::random_bytes::<2>())));
    // Reserve a fresh destination so a collision cannot overwrite another
    // run's retained files. Refuse a symlink in place of the private directory.
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if let Err(e) = private_dir(&base).and_then(|()| builder.create(&to)) {
        warn(&format!("could not create a directory for quarantined files: {}", safe(&e.to_string())));
        return NONE.into();
    }
    let mut retained = 0;
    let mut failed = Vec::new();
    let mut unsynced = Vec::new();
    for f in left {
        let path = safe(f.path.as_str());
        match keep_one(dir, &to, &f.path) {
            Err(e) => failed.push(format!("{path} ({e})")),
            Ok(sync_error) => {
                retained += 1;
                if let Some(e) = sync_error {
                    unsynced.push(format!("{path} ({e})"));
                }
            }
        }
    }
    if !failed.is_empty() {
        warn(&format!(
            "could not preserve {} before removing the throwaway sandbox. Run the command again in a workspace \
             (`vl ws exec NAME`), whose sandbox keeps such files",
            failed.join(", ")
        ));
    }
    if retained == 0 {
        let _ = std::fs::remove_dir(&to);
        return NONE.into();
    }
    if !unsynced.is_empty() {
        warn(&format!("retained but could not sync {}. A crash may lose these files", unsynced.join(", ")));
    }
    format!(
        "{retained} of {} quarantined file(s) moved out of the throwaway sandbox, with the same permissions, to {}: \
         on this machine only, never recorded or pushed (`vl doctor` lists it until you delete it). \
         The change recorded without them is {change}: to add one, put it in a working copy of that change \
         (`vl edit <change>`), then fix it, `vl isolate` it or, if it is not a secret, `vl expose --force` it",
        left.len(),
        safe(&to.to_string_lossy())
    )
}

// An error after the transfer leaves a file at the destination, even when we
// could not confirm its durability. Return that error separately.
fn keep_one(dir: &Path, to: &Path, path: &VPath) -> std::io::Result<Option<std::io::Error>> {
    let rel: PathBuf = path.as_str().split('/').collect();
    let (from, dest) = (dir.join(&rel), to.join(&rel));
    if !std::fs::symlink_metadata(&from)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let parent = from.parent().map(std::fs::canonicalize).transpose()?;
    if !parent.is_some_and(|p| std::fs::canonicalize(dir).is_ok_and(|d| p.starts_with(d))) {
        return Err(std::io::Error::other("its path leads out of the sandbox"));
    }
    let mut parent = to.to_path_buf();
    for part in rel.parent().expect("a file path").components() {
        parent.push(part);
        private_dir(&parent)?;
    }
    if std::fs::rename(&from, &dest).is_err() {
        std::fs::copy(&from, &dest)?;
    }
    let sync = || -> std::io::Result<()> {
        std::fs::File::open(&dest)?.sync_all()?;
        for d in parent.ancestors() {
            std::fs::File::open(d)?.sync_all()?;
            if Some(d) == to.parent() {
                break;
            }
        }
        Ok(())
    };
    Ok(sync().err())
}

/// The directories of [`EPHEMERAL_KEPT_DIR`] under the project at `root`.
pub fn ephemeral_kept(root: &Path) -> Vec<PathBuf> {
    let mut base = root.to_path_buf();
    base.extend(EPHEMERAL_KEPT_DIR.split('/'));
    let mut out: Vec<PathBuf> = std::fs::read_dir(&base)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    out.sort();
    out
}

/// A throwaway sandbox directory under `$TMPDIR` (`--ephemeral`).
pub struct Sandbox {
    dir: PathBuf,
    reaper: Option<Child>,
}

impl Sandbox {
    pub fn create(label: &str) -> Result<Sandbox> {
        let base = std::env::temp_dir();
        std::fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;
        sweep_stale(&base);
        let dir = base.join(format!(
            "{PREFIX}{label}-{}-{}",
            std::process::id(),
            hex::encode(veil_core::crypto::random_bytes::<4>())
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .with_context(|| format!("creating sandbox {}", dir.display()))?;
        let reaper = spawn_reaper(&[dir.as_os_str()]);
        Ok(Sandbox { dir, reaper })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Restrict everything materialised so far to the current user.
    pub fn make_private(&self) -> Result<()> {
        #[cfg(unix)]
        restrict(&self.dir)?;
        Ok(())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = veil_core::vfs::remove_tree(&self.dir);
        if let Some(mut r) = self.reaper.take() {
            drop(r.stdin.take()); // EOF: the reaper finds nothing left and exits
            let _ = r.wait();
        }
    }
}

#[cfg(unix)]
fn restrict(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let set = |p: &Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).with_context(|| format!("chmod {}", p.display()))
    };
    set(dir, 0o700)?;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            restrict(&path)?;
        } else if meta.is_file() {
            let exec = meta.permissions().mode() & 0o100 != 0;
            set(&path, if exec { 0o700 } else { 0o600 })?;
        }
    }
    Ok(())
}

fn dead_run(loaded: &Loaded) -> bool {
    match loaded {
        Loaded::Found(m) => m.pending.is_some() || m.running.is_some(),
        Loaded::Corrupt(_) => true,
        Loaded::Missing => false,
    }
}

fn stop_dead_run(files: &Path) {
    crate::confine::stop_leftovers(files);
    crate::confine::clear_dead_scopes();
}

fn spawn_reaper(args: &[&std::ffi::OsStr]) -> Option<Child> {
    let exe = std::env::current_exe().ok()?;
    let mut cmd = Command::new(exe);
    cmd.arg(REAPER_ARG)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn().ok()
}

fn sandbox_pid(name: &str) -> Option<u32> {
    let mut parts = name.strip_prefix(PREFIX)?.split('-');
    let (label, pid, suffix) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !matches!(label, "ephemeral" | "home" | "net" | "bisect")
        || suffix.len() != 8
        || !suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || pid.starts_with('0')
        || !pid.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    pid.parse().ok()
}

fn is_sandbox_path(dir: &Path) -> bool {
    dir.parent() == Some(std::env::temp_dir().as_path())
        && dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(sandbox_pid)
            .is_some()
}

fn is_persistent_sandbox(dir: &Path) -> bool {
    let shape = dir.parent().is_some_and(core::is_sandboxes_dir)
        && dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| core::workspace_of(n).is_some());
    if !shape {
        return false;
    }
    match std::fs::symlink_metadata(dir) {
        #[cfg(unix)]
        Ok(m) => {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no preconditions and cannot fail.
            m.is_dir() && m.uid() == unsafe { libc::geteuid() }
        }
        #[cfg(not(unix))]
        Ok(m) => m.is_dir(),
        Err(_) => false,
    }
}

fn tell_reaper(r: &mut Child, inj: &core::Injection, files: &[(String, Vec<u8>)]) {
    let entries: Vec<serde_json::Value> = inj
        .paths
        .iter()
        .filter_map(|p| {
            let (_, data) = files.iter().find(|(f, _)| VPath::new(f).is_ok_and(|q| q == *p))?;
            let stash = inj.stashed(p).map(|(d, x)| serde_json::json!([hex::encode(d), x]));
            Some(serde_json::json!([p.as_str(), veil_core::object::Object::blob_id(data).hex(), stash]))
        })
        .collect();
    if let Some(stdin) = r.stdin.as_mut() {
        let mut line = vec![INJECTED];
        line.extend(serde_json::to_vec(&entries).unwrap_or_default());
        line.push(b'\n');
        let _ = stdin.write_all(&line);
    }
}

fn reaper_entries(line: &[u8]) -> Vec<core::ReaperEntry> {
    let Ok(v) = serde_json::from_slice::<Vec<serde_json::Value>>(line) else { return Vec::new() };
    v.iter()
        .filter_map(|e| {
            let p = VPath::new(e.get(0)?.as_str()?).ok()?;
            let id = ObjectId::from_hex(e.get(1)?.as_str()?).ok()?;
            let stash = match e.get(2) {
                Some(serde_json::Value::Array(s)) => Some((hex::decode(s.first()?.as_str()?).ok()?, s.get(1)?.as_bool()?)),
                _ => None,
            };
            Some((p, id, stash))
        })
        .collect()
}

/// Body of the reaper process: wait for the parent to go away, then clean up unless it said it finished cleanly.
pub fn reaper_main(args: Vec<std::ffi::OsString>) -> ExitCode {
    let mut all = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut all);
    let mut keep = false;
    let mut injected = Vec::new();
    for line in all.split(|b| *b == b'\n') {
        match line.first() {
            Some(&INJECTED) => injected = reaper_entries(&line[1..]),
            Some(_) => keep |= line.contains(&KEEP),
            None => {}
        }
    }
    if keep {
        return ExitCode::SUCCESS;
    }
    match args.as_slice() {
        [mode, dir, run] if mode == PERSISTENT_ARG => {
            let dir = Path::new(dir);
            if is_persistent_sandbox(dir) {
                reap_persistent(dir, &run.to_string_lossy(), &injected);
            }
        }
        [dir] => {
            let dir = Path::new(dir);
            if is_sandbox_path(dir) && std::fs::symlink_metadata(dir).is_ok() {
                stop_dead_run(dir);
                let _ = veil_core::vfs::remove_tree(dir);
            }
        }
        _ => {}
    }
    ExitCode::SUCCESS
}

fn reap_persistent(dir: &Path, run: &str, injected: &[core::ReaperEntry]) {
    let paths = SandboxPaths::at(dir.to_path_buf());
    let Ok(_lock) = SandboxLock::acquire(&paths.lock, || {}) else { return };
    stop_dead_run(&paths.files);
    if injected.is_empty() {
        return;
    }
    if let Loaded::Found(m) = paths.load_manifest() {
        let ours = m.running.as_deref() == Some(run) || m.pending.as_ref().is_some_and(|p| p.run == run);
        if ours && std::fs::symlink_metadata(&paths.files).is_ok_and(|md| md.is_dir()) {
            core::take_out_unchanged(&SandboxFs::new(&paths.files, None, false), injected);
        }
    }
}

/// A throwaway sandbox directory left behind by a `vl` process that no longer runs.
#[derive(Debug)]
pub struct StaleSandbox {
    pub path: PathBuf,
    pub pid: u32,
}

/// Sandboxes in `base` owned by this user whose owning `vl` process is gone (only where that can be told: a Unix with a working pid check).
pub fn stale_sandboxes(base: &Path) -> Vec<StaleSandbox> {
    let mut out = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        let Ok(entries) = std::fs::read_dir(base) else { return out };
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(sandbox_pid) else { continue };
            if pid == std::process::id() || veil_core::lock::process_alive(pid) != Some(false) {
                continue;
            }
            let path = entry.path();
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() && m.uid() == me => out.push(StaleSandbox { path, pid }),
                _ => {}
            }
        }
    }
    #[cfg(not(unix))]
    let _ = base;
    out
}

fn sweep_stale(base: &Path) {
    for s in stale_sandboxes(base) {
        stop_dead_run(&s.path);
        let _ = veil_core::vfs::remove_tree(&s.path);
    }
}

/// Healthy persistent sandbox count and problems for `vl doctor`.
pub fn persistent_status(root: &Path, repo: Option<&Repo>) -> (usize, Vec<String>) {
    let mut fine = 0;
    let mut problems = Vec::new();
    for (ws, paths) in core::list(root) {
        let shown = paths.dir.display();
        let Some(ws) = ws else {
            problems.push(format!("{shown}: not the name of a workspace; delete it with `rm -rf`"));
            continue;
        };
        if repo.is_some_and(|r| !r.view().workspaces.contains_key(&ws)) {
            problems.push(format!(
                "{shown}: sandbox of workspace '{}', which no longer exists; it may hold plaintext of cloaked files. Delete it with `rm -rf`",
                safe(&ws)
            ));
            continue;
        }
        for d in core::kept_dirs(&paths) {
            problems.push(format!(
                "{}: files a rebuild of the sandbox of workspace '{}' kept, because they may be work that is in no snapshot; \
                 copy back what you need, then delete it",
                d.display(),
                safe(&ws)
            ));
        }
        let busy = matches!(SandboxLock::try_acquire(&paths.lock), Ok(None));
        match paths.load_manifest() {
            Loaded::Found(m) if m.pending.is_some() && !busy => {
                let what = match m.pending.and_then(|p| p.recorded) {
                    Some(_) => "cleanup of a recorded run did not finish",
                    None => "holds the output of a run that was not recorded",
                };
                problems.push(format!("{shown}: {what}; `vl ws exec {} --record-only` finishes it", ws_exec_arg(&ws)));
            }
            Loaded::Found(m) if m.running.is_some() && !busy => problems.push(format!(
                "{shown}: a run was interrupted before its command started; the next `vl ws exec {}` rebuilds it \
                 (keeping unrecorded work)",
                ws_exec_arg(&ws)
            )),
            Loaded::Corrupt(why) => problems.push(format!("{shown}: unreadable manifest ({why}); the next run rebuilds it")),
            _ => fine += 1,
        }
    }
    (fine, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_cleanup_keeps_the_quarantine_and_its_exit_status() {
        let temp = tempfile::tempdir().unwrap();
        let paths = SandboxPaths::at(temp.path().to_path_buf());
        private_dir(&paths.files).unwrap();
        let fs = SandboxFs::new(&paths.files, None, false);
        let mut repo = Repo::init(
            std::sync::Arc::new(veil_core::MemoryBackend::new()),
            Some(veil_core::Identity::generate("alice")),
            "alice",
        ).unwrap();
        let name = "default";
        let base = repo.workspace_wc(name).unwrap();
        let tree = repo.snapshot(&base).unwrap().tree;
        let mut m = Manifest::for_workspace(&repo, name);
        let mut cache = StatCache::new();
        core::sync(&repo, &fs, &mut m, &tree, &mut cache).unwrap();
        m.boot = veil_core::lock::boot_identity();
        m.pending = Some(Pending {
            run: "test".into(),
            base,
            message: String::new(),
            started: core::now_ns(),
            kept: vec![],
            unlisted: vec![],
            injected: false,
            recorded: None,
            left_out: vec![],
        });
        let file = VPath::new("leak.js").unwrap();
        let bytes = b"key = 'AKIAIOSFODNN7EXAMPLE'\n";
        fs.write(&file, bytes).unwrap();
        let out = repo.snapshot_workspace_with(name, &fs, SnapshotOptions::default()).unwrap();
        let recorded = (out.snapshot, repo.snapshot(&out.snapshot).unwrap().tree);
        checkpoint(&paths, &mut m, &fs, None, recorded, &out.report).unwrap();

        let Loaded::Found(mut saved) = paths.load_manifest() else { panic!("missing checkpoint") };
        assert_eq!(saved.quarantined, ["leak.js"]);
        let pending = saved.pending.clone().unwrap();
        assert_eq!(pending.recorded, Some(recorded));
        let left = finish_recording(&mut repo, name, &paths, &mut saved, &mut cache, &fs, None, None, pending).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].rule, "aws-access-key-id");
        assert_eq!(exec_status(0, &left, "test", true), ExitCode::from(QUARANTINE_STATUS));
        assert_eq!(fs.read(&file).unwrap(), bytes);
        let loaded = paths.load_manifest();
        assert!(matches!(&loaded, Loaded::Found(m) if m.pending.is_none()));
        let err = check_removal(name, &paths, &loaded).unwrap_err().to_string();
        assert!(err.contains("quarantined") && err.contains("leak.js"), "{err}");

        saved.running = Some("interrupted setup".into());
        paths.save_manifest(&saved).unwrap();
        let err = check_removal("-x", &paths, &paths.load_manifest()).unwrap_err().to_string();
        assert!(err.contains("quarantined") && err.contains("exec --workspace=-x") && err.contains("rm --force -- -x"), "{err}");
        std::fs::write(paths.dir.join("manifest.json"), b"{").unwrap();
        let err = check_removal(name, &paths, &paths.load_manifest()).unwrap_err().to_string();
        assert!(err.contains("unreadable manifest") && err.contains("--force"), "{err}");
        assert_eq!(fs.read(&file).unwrap(), bytes);
    }

    #[test]
    fn stale_names_match_only_throwaway_sandboxes() {
        for label in ["ephemeral", "bisect", "home", "net"] {
            assert_eq!(sandbox_pid(&format!("veil-ws-{label}-123-a1b2c3d4")), Some(123));
        }
        for name in [
            "veil-ws-notes-123-backup", "veil-ws-notes-123-12345678", "veil-ws-home-123-backup",
            "veil-ws-net-123-aabbccddeeff", "veil-ws-fuse-123-aabbccddeeff", "veil-ws-net-+123-aabbccdd",
            "veil-ws-net-123-zzzzzzzz", "veil-ws-net-123-ff00ff00-backup",
        ] {
            assert_eq!(sandbox_pid(name), None, "{name}");
        }
    }

    #[test]
    fn ephemeral_hint_only_promises_files_that_were_transferred() {
        let root = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let kept = root.path().join(EPHEMERAL_KEPT_DIR);
        std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
        std::fs::write(&kept, b"blocked").unwrap();
        let file = LeftOut { path: VPath::new("a").unwrap(), rule: "secret".into(), line: 1, held: false };
        std::fs::write(dir.path().join("a"), b"local").unwrap();
        let hint = keep_left_out(root.path(), dir.path(), std::slice::from_ref(&file), "change");
        assert!(hint.contains("no quarantined file was preserved") && !hint.contains("ephemeral-kept"), "{hint}");
        std::fs::remove_file(kept).unwrap();
        let missing = LeftOut { path: VPath::new("missing").unwrap(), ..file.clone() };
        let hint = keep_left_out(root.path(), dir.path(), &[file, missing], "change");
        assert!(hint.contains("1 of 2") && hint.contains("ephemeral-kept"), "{hint}");
        assert_eq!(std::fs::read(ephemeral_kept(root.path())[0].join("a")).unwrap(), b"local");
    }
}
