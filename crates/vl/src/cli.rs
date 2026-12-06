use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::{attr_cmd, history, hooks, rewrite_cmd, search_cmd, stats_cmd};

/// `vl -V`: version, the commit it was built from and the repository format
/// it reads and writes.
pub const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("VL_GIT_COMMIT"),
    ", repository format ",
    // Kept in step with `veil_core::repo::REPO_FORMAT_VERSION` by a test.
    "10",
    ")"
);

/// `vl --version`.
pub const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\ncommit: ",
    env!("VL_GIT_COMMIT"),
    "\nrepository format: 10",
    "\ntarget: ",
    env!("VL_TARGET"),
);

/// Veil — snapshot-first version control with engine-level secret
/// protection (secret files are encrypted) and virtual workspaces.
///
/// There is no staging area: every `vl` invocation first records the working
/// copy as a snapshot of the current change. Use `vl commit -m` to finish a
/// change, `vl undo` to step back through the operation log.
#[derive(Parser, Debug)]
#[command(name = "vl", version = VERSION, long_version = LONG_VERSION, propagate_version = true, max_term_width = 100)]
pub struct Cli {
    /// Path to the repository (defaults to searching upward from the cwd).
    #[arg(short = 'R', long, global = true, value_name = "PATH")]
    pub repository: Option<PathBuf>,

    /// Do not auto-snapshot the working copy before running the command.
    #[arg(long, global = true)]
    pub no_snapshot: bool,

    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    // ---- setup ------------------------------------------------------------
    /// Create a repository in PATH (default: current directory).
    Init {
        /// Directory to create the repository in (created if missing).
        path: Option<PathBuf>,
    },
    /// Copy a repository (and every tag you can see) into a new directory.
    ///
    /// SOURCE is a Veil server project (`veil://host[:port]/project` or
    /// `https://host[:port]/project`): you receive only what you may see.
    Clone {
        /// The project's server URL: `veil://host[:port]/project`.
        source: String,
        /// Directory to clone into (default: the project's name).
        dest: Option<PathBuf>,
        /// Fetch only this directory's files (the server sends only that
        /// subtree's objects).
        #[arg(long, value_name = "DIR")]
        only: Option<String>,
        /// Fetch every snapshot and object you may see. Without it the
        /// clone is thin: it holds the branch tips and what it checks out,
        /// and fetches the rest from the server when something reads it.
        #[arg(long, conflicts_with = "cache_size")]
        full: bool,
        /// Bound of a thin clone's object cache (bytes, or with K, M or
        /// G; default 4G). What is checked out is never evicted.
        #[arg(long, value_name = "SIZE")]
        cache_size: Option<String>,
    },
    /// Import a project into Veil (one-way).
    #[command(subcommand)]
    Import(ImportCmd),
    /// Sign in to a Veil server with this device's identity key.
    ///
    /// URL is `veil://host[:port]` (a project URL works too). The first
    /// time, give `--name` to register this device as a new person. A
    /// session lasts hours and is renewed with the key without asking.
    Login {
        /// The server: `veil://host[:port]` or `https://host[:port]`.
        url: String,
        /// Register as a new person with this name.
        #[arg(long)]
        name: Option<String>,
        /// Trust this certificate (PEM) for the server: a self-signed one,
        /// for development.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Enroll a browser passkey on a Veil server.
    ///
    /// Prints a short-lived, single-use link to open in the browser. The
    /// browser creates a passkey and its own separate device keys inside a
    /// Web Worker; confirm the fingerprint the browser shows with
    /// `vl identity confirm FINGERPRINT` so secret keys may be shared with it.
    Web {
        /// The server (`veil://host[:port]`), when signed in to several.
        #[arg(long, value_name = "URL")]
        server: Option<String>,
        /// Optional label for this browser device (for example `work-laptop`).
        #[arg(long, value_name = "TEXT")]
        label: Option<String>,
        /// Print the enrollment code and URL as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Groups of people on the Veil server (the origin remote's project).
    #[command(subcommand)]
    Group(GroupCmd),
    /// Admins of the project on the Veil server (the origin remote's project).
    #[command(subcommand)]
    Admin(AdminCmd),
    /// Commit through the Veil server's API, without a checkout (scripts,
    /// CI, agents).
    #[command(subcommand)]
    Change(ChangeCmd),
    /// Invite a person to a group (admins): prints a one-time link to send
    /// them (Slack, email).
    ///
    /// The link holds a secret the server never sees. With it, `vl join`
    /// confirms the person's device and joins them to the group, and their
    /// device receives the keys of the group's folders' secrets from the
    /// next teammate's device that is online. It works once, for 7 days.
    /// `vl group add … --confirm FINGERPRINT` is the other way to confirm a
    /// person's first device.
    Invite {
        /// The person's name on the server (a new name registers them).
        person: String,
        /// The group to join.
        #[arg(long, value_name = "GROUP")]
        to: String,
    },
    /// Join a project with the link `vl invite` printed: signs this device
    /// in (registering the invited name if it is new), confirms it and
    /// joins the group.
    ///
    /// The link also carries the project's fingerprint: `vl join` checks
    /// that the server's key ring for the project is that one, the only one
    /// this device then trusts with secrets. Give `-` to paste the link on
    /// standard input: a link on the command line can be read by other
    /// users of the machine while `vl join` runs.
    Join {
        /// The invite link (`veil://host/project#invite=NAME:SECRET:FINGERPRINT`),
        /// or `-` to read it from standard input (safer on a shared machine).
        link: String,
    },
    /// Sessions on the project's server for agents (`vl session agent`).
    #[command(subcommand)]
    Session(SessionCmd),
    /// One pass of the background key sharing (run by vl itself).
    #[command(hide = true)]
    ShareKeys,
    /// Who may see a path; with WHO, give a group, a person or `public`
    /// access to it.
    ///
    /// `vl access PATH` asks the server who can see PATH and which line of
    /// the accepted `.veilpolicy` decides. `vl access PATH WHO…` writes that
    /// line into `.veilpolicy` (replacing the line for the same path); push
    /// it to apply. Only admins may change access, and the last matching
    /// line wins. Folder access means read and write; `public` means
    /// everyone on Earth may read.
    Access {
        /// A folder (`billing/`) or file, from the project root.
        path: String,
        /// Groups, people, or `public`.
        who: Vec<String>,
    },
    /// PRs and review on the Veil server: a PR is visible only to people
    /// who can see every file it touches; reviews are signed by this
    /// device and stop counting when the files change.
    #[command(subcommand)]
    Pr(PrCmd),

    // ---- inspecting -------------------------------------------------------
    /// Show working-copy changes, local-only files and conflicts.
    #[command(visible_alias = "st")]
    Status {
        #[command(flatten)]
        out: JsonOut,
    },
    /// Show the snapshot graph.
    Log {
        /// Maximum number of snapshots to show.
        #[arg(short = 'n', long)]
        limit: Option<usize>,
        #[command(flatten)]
        filter: history::LogFilterArgs,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Show a snapshot's metadata and diff.
    Show {
        /// Snapshot to show.
        #[arg(default_value = "@")]
        rev: String,
        /// Only list changed paths.
        #[arg(long)]
        stat: bool,
        #[command(flatten)]
        renames: history::RenameArgs,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Show changes in a snapshot, or between two snapshots.
    Diff {
        /// Snapshot whose changes to show (default: @). Not together with
        /// `--from` / `--to`, which compare two snapshots instead.
        #[arg(short, long, conflicts_with_all = ["from", "to"])]
        rev: Option<String>,
        /// Compare from this snapshot (default: @).
        #[arg(long)]
        from: Option<String>,
        /// Compare to this snapshot (default: @).
        #[arg(long)]
        to: Option<String>,
        /// Only list changed paths.
        #[arg(long)]
        stat: bool,
        #[command(flatten)]
        renames: history::RenameArgs,
        #[command(flatten)]
        out: JsonOut,
    },
    /// List the files of a snapshot with their visibility.
    ///
    /// The plain listing of recorded files, kept unchanged for scripts.
    /// `vl ls` shows more: tiers as this reader sees them, and the working
    /// copy's local-only files.
    Files {
        /// Snapshot to list.
        #[arg(short, long, default_value = "@")]
        rev: String,
    },
    /// List a snapshot's files with their tier: who can read each one, and
    /// what never leaves this machine.
    ///
    /// One line per file: tier, size in bytes, path (`*` marks an
    /// executable), and a note in parentheses. Tiers: `public`;
    /// `embargoed` (plain, but an unreleased embargo withholds this version:
    /// no push sends it before the release); `cloaked:<scope>` (a secret file encrypted for a scope you are in);
    /// `redacted` (a secret sealed for someone else, or withheld from this
    /// repository: the note says for whom). For the working copy (`-r @`,
    /// the default) the local-only files are listed too: `isolated` (never
    /// snapshotted or pushed), `quarantined` (a secret was found in it) and,
    /// with `--all`, `ignored`. No content is ever printed.
    Ls {
        /// Files or directories to list (default: all).
        paths: Vec<String>,
        /// Snapshot to list.
        #[arg(short, long, default_value = "@")]
        rev: String,
        /// Also list ignored files and directories (working copy only).
        #[arg(short, long)]
        all: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Print a file's content at a snapshot.
    Cat {
        /// File to print.
        path: String,
        /// Snapshot to read it from.
        #[arg(short, long, default_value = "@")]
        rev: String,
    },
    /// Verify repository integrity: object hashes, reachability, key rings,
    /// embargo records and the operation log. Exits 1 on corruption.
    Fsck {
        /// Also list redacted (expected) objects and notes one by one.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Upgrade the repository to the newest format.
    ///
    /// Existing repositories keep working at their format without this;
    /// upgrading enables what the newer format adds (format 2: binary
    /// trees, which make `vl status` faster). Old objects keep their ids,
    /// nothing is rewritten, and older vl releases can no longer read the
    /// repository afterwards. Runs `fsck` first; resumable after a crash.
    Upgrade {
        /// Show what would happen without changing anything.
        #[arg(long)]
        dry_run: bool,
        /// Upgrade even if fsck reports corruption.
        #[arg(long)]
        force: bool,
        /// Start encrypting and syncing shared secrets (`.env`, `.env.*`,
        /// `.envrc`, Terraform state) under the `team` key, as new
        /// repositories do: lists the files that would start syncing, then
        /// adds the rules to `.veilpolicy` (with --dry-run: only lists).
        /// Personal private keys stay on this device.
        #[arg(long, conflicts_with = "force")]
        sync_secrets: bool,
        /// Give each folder's secrets their own key, instead of one key for
        /// every secret of the project (milestone S1's): lists every secret
        /// with its new key and who will hold it, then rewrites the lines
        /// and sets up the keys (with --dry-run: only lists). Admins of a
        /// Veil server project; commit and push afterwards.
        #[arg(long, conflicts_with_all = ["force", "sync_secrets"])]
        rule_keys: bool,
    },
    /// Show how a change evolved (amends, rewrites, rebases).
    Evolog {
        /// Change whose evolution to show.
        #[arg(short, long, default_value = "@")]
        rev: String,
    },
    /// Show which change last touched each line of a file.
    ///
    /// History is read as you may see it: a secret file sealed for a scope
    /// you are not in is never opened, and lines whose history is sealed
    /// for you are reported unattributed, never guessed. Prints
    /// change ids, never descriptions.
    #[command(visible_alias = "annotate")]
    Blame(history::BlameArgs),
    /// Search the files of a snapshot (never the working copy's local-only
    /// files) for a pattern.
    ///
    /// Searches recorded files only (default `@`, snapshotted first):
    /// isolated, quarantined and ignored files are never searched or
    /// counted. Files you cannot read (secrets sealed for others) are
    /// skipped. Exits 1
    /// when nothing matches.
    Grep(history::GrepArgs),
    /// Search the project on its Veil server: code at a branch tip, ranked,
    /// or file names over all of its history (`--path`).
    ///
    /// The server (`origin`) searches only what you may see: folders you
    /// cannot see are never found, counted or ranked, and secret files are
    /// found by name, never by content. Every word must occur (in any
    /// case). Exits 1 when nothing matches.
    Search(search_cmd::SearchArgs),
    /// Show the project's health on its Veil server (admins only): requests
    /// and refusals, cache hits and how far derived history lags.
    ///
    /// The counts are the server's (`origin`) since it started and over the
    /// last whole minute, for this project only; with several servers, each
    /// counts what it served. Only the project's admins may see them, since
    /// they include work by people and on folders others cannot see.
    Stats(stats_cmd::StatsArgs),
    /// Find the change that introduced a problem by binary search.
    ///
    /// `start` checks out the first candidate (as `vl new` does); mark each
    /// one `good`, `bad` or `skip`; `reset` returns to where you started.
    /// `run` tests every candidate in a throwaway sandbox instead and never
    /// touches the working copy. The state is device-local
    /// (`.veil/local/bisect.json`).
    #[command(subcommand)]
    Bisect(history::BisectCmd),

    // ---- shaping history --------------------------------------------------
    /// Set the description of a change.
    Describe {
        /// Change to describe.
        #[arg(short, long, default_value = "@")]
        rev: String,
        /// The new description.
        #[arg(short, long)]
        message: String,
        #[command(flatten)]
        hooks: hooks::NoVerifyArgs,
    },
    /// Start a new change on top of REVS (default: @). Several = merge.
    ///
    /// Exits 3 (the work done all the same) while the working copy holds
    /// files the secret scanner quarantined, naming each: `vl isolate
    /// FILE` keeps one on this machine on purpose, `vl expose --force FILE`
    /// records one that is not a secret.
    New {
        /// Parents of the new change.
        revs: Vec<String>,
        /// Description of the new change.
        #[arg(short, long, default_value = "")]
        message: String,
    },
    /// Describe the working-copy change and start a new one on top.
    ///
    /// Tags that pointed at the change's parent move to it (`main` follows
    /// your commits).
    ///
    /// Exits 3 (the work done all the same) while the working copy holds
    /// files the secret scanner quarantined, naming each: `vl isolate
    /// FILE` keeps one on this machine on purpose, `vl expose --force FILE`
    /// records one that is not a secret.
    Commit {
        /// Description of the change being committed.
        #[arg(short, long)]
        message: String,
        /// Move no tag, not even those at the parent.
        #[arg(long)]
        no_advance: bool,
        #[command(flatten)]
        hooks: hooks::NoVerifyArgs,
    },
    /// Make REV the working-copy change.
    Edit {
        /// Change to edit.
        rev: String,
    },
    /// Discard a change; descendants are rebased onto its parent.
    Abandon {
        /// Change to abandon.
        #[arg(default_value = "@")]
        rev: String,
    },
    /// Recorded dead ends: keep an abandoned attempt on its change, with
    /// why it failed, instead of erasing it.
    #[command(subcommand)]
    Attempt(AttemptCmd),
    /// Move a change (and its descendants) onto new parents.
    Rebase {
        /// Change to move; its descendants follow.
        #[arg(short, long, visible_short_alias = 'r', default_value = "@")]
        source: String,
        /// New parent (repeat for a merge).
        #[arg(short, long, required = true)]
        destination: Vec<String>,
    },
    /// List unresolved conflicts, or resolve one by keeping one of its
    /// versions.
    ///
    /// With no `--ours`/`--theirs`/`--base`/`--side`, lists the conflicts
    /// of the working copy (or `-r REV`): each version with who can read
    /// it. Otherwise each conflict at or below PATHS in the working copy is
    /// replaced by the version named, exactly as it is recorded: a secret
    /// sealed for a scope stays sealed for that scope, and a version with
    /// no file removes the path. To combine the versions instead, edit the
    /// file: a conflict is resolved once its markers are gone.
    #[command(group(clap::ArgGroup::new("pick").args(["ours", "theirs", "base", "side"])))]
    Resolve {
        /// Conflicted files (or directories) to resolve.
        paths: Vec<String>,
        /// List the conflicts (the default without a version to keep).
        #[arg(short, long, conflicts_with = "pick")]
        list: bool,
        /// Keep the first side: the change merged into (for a rebase, the
        /// new parent).
        #[arg(long)]
        ours: bool,
        /// Keep the other side of a two-sided conflict.
        #[arg(long)]
        theirs: bool,
        /// Keep the base of a two-sided conflict.
        #[arg(long)]
        base: bool,
        /// Keep side N (1-based) of a conflict with any number of sides.
        #[arg(long, value_name = "N")]
        side: Option<usize>,
        /// Snapshot whose conflicts to list.
        #[arg(short, long, default_value = "@", conflicts_with = "pick")]
        rev: String,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Split a change in two: what you choose, then the rest.
    ///
    /// The first change, on the original's parents, holds what you choose:
    /// the changes at PATHS, the hunks named by `--hunks` or `--plan`, or
    /// the hunks you pick with `-i`. It gets a new change id and the
    /// description given with `-m` (none by default). The second change,
    /// its child, holds the rest and stays the change you split: the same
    /// change id, description and files, so its descendants, tags and the
    /// working copy follow it with nothing to rebase. No file changes
    /// visibility: a sealed secret file's hunks stay sealed for its scope
    /// in both halves. Hunks of a file you cannot read, of a binary or conflicted
    /// file, or of a file whose visibility this change alters cannot be
    /// chosen one by one: such a file moves whole. A split that would leave
    /// either change empty is refused.
    Split {
        /// Files or directories whose changes go in the first change (with
        /// `-i`: the files to ask about).
        paths: Vec<String>,
        /// Change to split.
        #[arg(short, long, default_value = "@")]
        rev: String,
        /// Description of the first change.
        #[arg(short, long)]
        message: Option<String>,
        #[command(flatten)]
        pick: PickArgs,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Move a change, or part of it, into its parent or another change.
    ///
    /// With no PATHS and no `-i`, `--hunks` or `--plan`, the whole change
    /// moves and is abandoned, its description joined to the destination's.
    /// Otherwise only what you choose moves; the change keeps the rest (and
    /// its description), and is abandoned only if nothing is left.
    /// Descendants are rebased.
    Squash {
        /// Files or directories whose changes move (with `-i`: the files to
        /// ask about).
        paths: Vec<String>,
        /// Change to fold into its parent (or into `--into`).
        #[arg(short, long, default_value = "@")]
        rev: String,
        /// Move into this change instead of the parent (an ancestor, a
        /// descendant or an unrelated change).
        #[arg(long, value_name = "REV")]
        into: Option<String>,
        #[command(flatten)]
        pick: PickArgs,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Restore paths in the working copy from another snapshot.
    Restore {
        /// Paths to restore (default: every path).
        paths: Vec<String>,
        /// Source snapshot (default: the parent of @; for a merge, its
        /// merged parents, which is what `vl status` compares with).
        #[arg(long)]
        from: Option<String>,
    },
    /// Copy changes onto new parents, as new changes (merges follow
    /// renames; nothing changes audience).
    Duplicate(rewrite_cmd::DuplicateArgs),
    /// Copy changes onto the working copy's parent: `vl duplicate REV… -d
    /// @-`, then the working copy moves on top.
    CherryPick(rewrite_cmd::CherryPickArgs),
    /// Merge REVS into the current line of work.
    Merge {
        /// Snapshots to merge in.
        #[arg(required = true)]
        revs: Vec<String>,
        /// Merge into this snapshot (default: @, or @- if @ is empty).
        #[arg(long)]
        into: Option<String>,
        /// Description of the merge (default: "merge REVS").
        #[arg(short, long)]
        message: Option<String>,
        /// Delayed-visibility merge: the server keeps the merge and the
        /// history it brings in from anyone outside SCOPE until released
        /// (a permission; nothing is encrypted).
        #[arg(long)]
        embargo: bool,
        /// Release automatically at TIME (RFC 3339, YYYY-MM-DD, or +7d/+12h/+30m).
        #[arg(long, value_name = "TIME")]
        until: Option<String>,
        /// Scope that can see the embargoed changes before release.
        #[arg(long, default_value = "team")]
        scope: String,
        /// Server groups that can see the embargoed changes before release
        /// (implies `--embargo`).
        #[arg(long = "embargo-for", value_name = "GROUP", num_args = 1..)]
        embargo_for: Vec<String>,
    },
    /// Manage embargoes created by delayed-visibility merges.
    #[command(subcommand)]
    Embargo(EmbargoCmd),
    /// Manage tags (named pointers into the snapshot graph).
    #[command(subcommand)]
    Tag(TagCmd),

    // ---- visibility ---------------------------------------------------------
    /// Encrypt matching secret files (.env, keys, ...) for a scope (default:
    /// team). Only secret files are ever encrypted; `vl access` decides who
    /// sees everything else.
    Cloak {
        /// Secret files (paths or glob patterns).
        #[arg(required = true)]
        patterns: Vec<String>,
        /// Scope to encrypt for (you must hold its key).
        #[arg(long, default_value = "team")]
        scope: String,
    },
    /// Keep matching paths local-only: never snapshotted, never synced.
    Isolate {
        /// Paths or glob patterns.
        #[arg(required = true)]
        patterns: Vec<String>,
    },
    /// Make matching paths public.
    Expose {
        /// Paths or glob patterns.
        #[arg(required = true)]
        patterns: Vec<String>,
        /// Also allow built-in secret paths and disable secret scanning.
        #[arg(long)]
        force: bool,
    },
    /// Do not track matching paths at all.
    Ignore {
        /// Paths or glob patterns.
        #[arg(required = true)]
        patterns: Vec<String>,
    },
    /// Inspect the visibility policy.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Scan the working copy for secrets that would become public.
    ///
    /// With `--policy-from`, scan as a CI gate on a checkout (no Veil
    /// repository needed): every file counts as public, because a CI
    /// checkout publishes all of them, except what FILE marks `public!`.
    Scan {
        /// CI gate: take the rules from FILE (the base branch's
        /// `.veilpolicy`; an empty file for the
        /// built-in rules only) and disregard the scanned directory's own
        /// `.veilpolicy`, so a pull request cannot switch the scan off.
        #[arg(long, value_name = "FILE")]
        policy_from: Option<PathBuf>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Per-path attributes from `.veilattributes`: line endings, binary
    /// files, diff and merge drivers.
    Attr(attr_cmd::AttrArgs),
    /// Re-record files with the line endings `.veilattributes` asks for now
    /// (changing `.veilattributes` alone never re-records a file). `vl undo`
    /// reverts it.
    Renormalize(attr_cmd::RenormalizeArgs),

    // ---- secrets & identities ---------------------------------------------
    /// Encrypted secrets: the device-local vault, or a scope's team vault
    /// (`--scope`), sealed for the scope's members (it does not sync
    /// through the Veil server yet); and secret files shared from one
    /// member to another (`share`, `unshare`, `shares`).
    #[command(subcommand)]
    Secret(SecretCmd),
    /// Run a command with vault secrets injected as environment variables.
    ///
    /// Loads the team vaults of the chosen scopes first, then the local
    /// vault, whose secrets override a team secret of the same name.
    /// Variables already in the environment are overridden by both. A team
    /// vault never sets variables that decide what the command runs or loads
    /// (PATH, LD_*, BASH_ENV, NODE_OPTIONS, GIT_*, …): any member of the
    /// scope could set them.
    Run {
        /// Load these scopes' team vaults (repeatable). Default: the scopes
        /// chosen with `--remember` on this device, none until then. A name
        /// set in two loaded scopes is an error unless the local vault
        /// overrides it.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Load only the local vault, no team vault.
        #[arg(long, conflicts_with = "scopes")]
        local_only: bool,
        /// Make the given `--scope`s (or, with `--local-only`, no team
        /// vault) this device's default; the command is optional.
        #[arg(long)]
        remember: bool,
        /// Command and arguments (put them after `--`).
        #[arg(trailing_var_arg = true, required_unless_present = "remember", allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Your public-key identity.
    #[command(subcommand)]
    Identity(IdentityCmd),
    /// Key scopes and their members (identity rings).
    #[command(subcommand)]
    Scope(ScopeCmd),

    // ---- workspaces -------------------------------------------------------
    /// Virtual workspaces (replacing worktrees).
    #[command(subcommand, visible_alias = "ws")]
    Workspace(WsCmd),

    // ---- operation log ----------------------------------------------------
    /// Inspect or restore the operation log.
    #[command(subcommand)]
    Op(OpCmd),
    /// Undo the last operation; run again to go further back.
    ///
    /// Automatic snapshots (your unrecorded edits) and earlier undos are
    /// skipped, and the edits on disk are kept. Only commands run in this
    /// workspace (and repository-wide ones: tags, push, pull, remotes) are
    /// undone: what other workspaces did since stays. `vl redo` re-applies
    /// what the latest undos took back.
    Undo {
        /// Undo this operation (id or prefix, from `vl op log`) instead of
        /// the last command; what other operations changed since stays.
        #[arg(long, value_name = "ID")]
        op: Option<String>,
    },
    /// Re-apply what the latest `vl undo` took back.
    ///
    /// Successive redos take back successive undos, newest first. Any other
    /// command after an undo leaves nothing to redo.
    Redo,
    /// Snapshot continuously as files change.
    Watch {
        /// How often to snapshot, in milliseconds.
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
    },

    /// Serve this repository to editors and agents over a local socket.
    ///
    /// `vl serve --local` listens on `.veil/local/sock`, a Unix socket only
    /// you can connect to, and answers newline-delimited JSON-RPC 2.0: one
    /// request per line, one response per line. The read methods (`status`,
    /// `log`, `diff`, `show`, `ws.list`, `tag.list`, `op.log`, `scan`,
    /// `secret.list`) answer with exactly the document their command prints
    /// with `--json`; `snapshot`, `describe`, `new` and `commit` record
    /// operations as the commands do (`vl undo` takes them back); `watch`
    /// sends a notification whenever the operation log moves. The
    /// repository is read afresh for every request, and its lock is taken
    /// only while a request writes. Stop it with Ctrl-C or SIGTERM: the
    /// socket is removed. See docs/reference/json-rpc.md.
    Serve {
        /// Listen on the repository's local socket.
        #[arg(long, required_unless_present = "call", conflicts_with = "call")]
        local: bool,
        /// Client: send one request to the running server and print its
        /// result (for `watch`, then every notification, one per line).
        #[arg(long, value_name = "METHOD")]
        call: Option<String>,
        /// The request's parameters with `--call`: a JSON object, e.g.
        /// '{"limit": 5}'.
        #[arg(value_name = "PARAMS", requires = "call")]
        params: Option<String>,
    },

    // ---- sync -------------------------------------------------------------
    /// Manage remotes: the Veil server projects this repository syncs with.
    #[command(subcommand)]
    Remote(RemoteCmd),
    /// Send tags and their history to the Veil server, which moves each
    /// branch only if nobody moved it meanwhile (and checks your access).
    ///
    /// Exits 3 (the work done all the same) while the working copy holds
    /// files the secret scanner quarantined, naming each: `vl isolate
    /// FILE` keeps one on this machine on purpose, `vl expose --force FILE`
    /// records one that is not a secret.
    Push {
        /// Remote to push to (default: origin).
        remote: Option<String>,
        /// Only push these tags.
        #[arg(short, long)]
        tag: Vec<String>,
        /// Overwrite branches that diverged on the server (admins only).
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        hooks: hooks::NoVerifyArgs,
    },
    /// Land a change on a branch through the server's landing service:
    /// the server puts it on the branch's newest tip when no path it edits
    /// changed there since its base, so you need not pull first.
    ///
    /// REV and the changes under it that the server does not hold yet land
    /// in order, all or none, each as its own snapshot. A protected branch
    /// (`.veilrules`: `[branches.main] protected = true`) moves only this
    /// way, and `vl push` to one lands instead. Waits for the outcome:
    /// landed (your tag follows the change), conflict (the paths that
    /// changed meanwhile: pull, redo the change on the new tip, land again)
    /// or rejected.
    ///
    /// Exits 3 (the work done all the same) while the working copy holds
    /// files the secret scanner quarantined, naming each: `vl isolate
    /// FILE` keeps one on this machine on purpose, `vl expose --force FILE`
    /// records one that is not a secret.
    Land {
        /// The change to land (default: `@-`, the change you last committed).
        rev: Option<String>,
        /// The branch to land on (default: the server's default branch).
        #[arg(long, value_name = "BRANCH")]
        onto: Option<String>,
        /// The remote.
        #[arg(long, default_value = "origin")]
        remote: String,
        /// Answer with the ticket at once, without waiting.
        #[arg(long)]
        no_wait: bool,
        /// Show a submitted landing's outcome (waiting for it, unless
        /// --no-wait).
        #[arg(long, value_name = "TICKET", conflicts_with_all = ["rev", "onto"])]
        status: Option<String>,
        /// Once it landed, delete the branch REV names, on the server and
        /// here, when the server's branch is at REV and its work is all on
        /// --onto then (a subagent's branch merged into its agent's). Never
        /// the default branch, a protected one or an embargo's line.
        #[arg(long, conflicts_with_all = ["no_wait", "status"])]
        delete: bool,
    },
    /// Fetch tags and history from the Veil server: what you may see.
    Pull {
        /// Remote to pull from.
        #[arg(default_value = "origin")]
        remote: String,
    },
    /// Show or record CI check results on a snapshot (`POST / GET …/checks`).
    ///
    /// Without `--state`, lists the checks on REV (default: the server's
    /// default branch) that you can see. With `--name` and `--state`, records
    /// a check result on REV.
    Checks {
        /// Snapshot or revision to inspect or record a check on (default: the
        /// server's default branch).
        #[arg(short, long)]
        rev: Option<String>,
        /// Check name (`ci/build`, `ci/test`), when recording a result.
        #[arg(long, value_name = "CHECK")]
        name: Option<String>,
        /// Check state (`pending`, `pass`, `fail`, or `error`), when recording
        /// a result.
        #[arg(long, value_name = "STATE")]
        state: Option<String>,
        /// Short summary of the check result (at most 1 KiB).
        #[arg(long)]
        summary: Option<String>,
        /// URL to the check run (at most 1 KiB).
        #[arg(long)]
        url: Option<String>,
        /// Log excerpt of the check run (at most 64 KiB).
        #[arg(long)]
        log: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Print the newest tested snapshot on a branch (`<branch>@tested`).
    Tested {
        /// Branch name.
        #[arg(default_value = "main")]
        branch: String,
        #[command(flatten)]
        out: JsonOut,
    },
    /// A thin clone: what it holds, the bound of its object cache, and
    /// fetching everything (`vl partial full`).
    #[command(subcommand)]
    Partial(crate::thin::PartialCmd),
    /// The Veil daemon: one object cache shared by every thin clone on this
    /// machine (it runs by default; `vl daemon stop` turns it off).
    #[command(subcommand)]
    Daemon(crate::daemon::DaemonCmd),

    /// Hooks run before commits and pushes; repository-suggested ones only
    /// once this device trusts them (not implemented yet).
    #[command(subcommand)]
    Hooks(hooks::HooksCmd),

    // ---- maintenance ------------------------------------------------------
    /// Pack objects and delete those no retained operation can reach.
    ///
    /// Unreachable objects are deleted only once they have stayed unreachable
    /// for the grace period (seen by an earlier `vl gc`), so running `vl`
    /// commands are never affected.
    Gc {
        /// Prune operations older than this many days (the current operation
        /// and its parents are always kept). Default: keep the whole op log.
        #[arg(long, value_name = "DAYS")]
        keep_ops_days: Option<f64>,
        /// Minutes an object must have been unreachable before deletion.
        #[arg(long, value_name = "MINUTES", default_value_t = 60.0)]
        grace_minutes: f64,
        /// Delete unreachable objects now (grace period 0). Safe beside
        /// running `vl` commands: gc deletes only while none of them is
        /// recording, and one that reuses a deleted object asks to be run
        /// again.
        #[arg(long)]
        prune_now: bool,
        /// zstd compression level for packed objects.
        #[arg(long, default_value_t = 3)]
        level: i32,
        /// Do not delta-compress successive versions of a file.
        #[arg(long)]
        no_deltas: bool,
        /// Run as background maintenance does (`vl` starts it after a
        /// command when the store needs it; `VEIL_GC_AUTO=0` turns that
        /// off, and so does `CI` unless `VEIL_GC_AUTO=1`): pack loose
        /// objects older than 10 minutes, merge small packs, and prune
        /// only after a week or 10,000 rewritten snapshots. Exits at once
        /// if another gc is running.
        #[arg(long, conflicts_with_all = ["keep_ops_days", "prune_now"])]
        auto: bool,
    },
    /// Check this machine's setup and explain every problem found: identity,
    /// VEIL_HOME, the repository and its lock, the stat cache, the
    /// filesystem (case sensitivity, fsync, network mounts), the clock, the
    /// vault and leftover sandboxes. Exits 1 if anything is broken.
    Doctor,
    /// Print a shell completion script, e.g. `vl completions zsh > ~/.zfunc/_vl`.
    Completions {
        /// Shell to generate the script for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the man page (`vl man | man -l -`), or write one page per
    /// command into DIR.
    Man {
        /// Write `vl.1` and one `vl-<command>.1` page per command here.
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },
}

/// How `vl split` and `vl squash` choose hunks.
#[derive(Args, Debug, Clone, Default)]
pub struct PickArgs {
    /// Choose hunk by hunk: each hunk is shown with a question (y, n, s to
    /// split it, q, a, d, ? for help). Answers are read from standard input,
    /// one per line, so they can be piped in; questions go to standard
    /// error.
    #[arg(short, long)]
    pub interactive: bool,
    /// Choose hunks without asking: PATH:LIST, where LIST is hunk numbers
    /// as `vl diff -r REV --json` lists them (from 1), `N.M` for the M-th
    /// edit of hunk N, or `mode` for the executable bit, separated by
    /// commas (`--hunks src/main.rs:1,3.2`). Repeat for more files.
    #[arg(long, value_name = "PATH:LIST", conflicts_with = "interactive")]
    pub hunks: Vec<String>,
    /// Choose from a JSON plan in FILE (`-` for standard input):
    /// `{"files": [{"path": "src/main.rs", "hunks": [1, "3.2"]}, {"path": "docs"}]}`
    /// with paths relative to the repository root; a file without `hunks`
    /// is taken whole.
    #[arg(long, value_name = "FILE", conflicts_with = "interactive")]
    pub plan: Option<PathBuf>,
}

/// `--json`, on every read command.
#[derive(Args, Debug, Clone, Copy, Default)]
pub struct JsonOut {
    /// Print one JSON document instead of text (its schema is named in its
    /// `schema` field; see docs/reference/json.md). Errors then also print a
    /// `veil.error/1` document.
    #[arg(long)]
    pub json: bool,
}

impl Cmd {
    /// Did the command ask for JSON output?
    pub fn wants_json(&self) -> bool {
        let out = match self {
            Cmd::Status { out }
            | Cmd::Log { out, .. }
            | Cmd::Show { out, .. }
            | Cmd::Diff { out, .. }
            | Cmd::Scan { out, .. }
            | Cmd::Tag(TagCmd::List { out })
            | Cmd::Secret(SecretCmd::List { out, .. })
            | Cmd::Workspace(WsCmd::List { out })
            | Cmd::Op(OpCmd::Log { out, .. })
            | Cmd::Ls { out, .. }
            | Cmd::Resolve { out, .. }
            | Cmd::Split { out, .. }
            | Cmd::Squash { out, .. }
            | Cmd::Blame(history::BlameArgs { out, .. })
            | Cmd::Grep(history::GrepArgs { out, .. })
            | Cmd::Search(search_cmd::SearchArgs { out, .. })
            | Cmd::Stats(stats_cmd::StatsArgs { out })
            | Cmd::Duplicate(rewrite_cmd::DuplicateArgs { out, .. })
            | Cmd::CherryPick(rewrite_cmd::CherryPickArgs { out, .. })
            | Cmd::Checks { out, .. }
            | Cmd::Tested { out, .. }
            | Cmd::Attr(attr_cmd::AttrArgs { cmd: attr_cmd::AttrCmd::Check { out, .. } })
            | Cmd::Pr(
                PrCmd::Create { out, .. }
                | PrCmd::List { out, .. }
                | PrCmd::Show { out, .. }
                | PrCmd::Diff { out, .. }
                | PrCmd::Update { out, .. }
                | PrCmd::Comment { out, .. }
                | PrCmd::Review { out, .. },
            ) => out,
            _ => return false,
        };
        out.json
    }
}

#[derive(Subcommand, Debug)]
pub enum ImportCmd {
    /// One-way import of a Git repository (history, branches and tags) into Veil.
    ///
    /// SOURCE is a local Git repository (working tree, bare repository, or
    /// bundle) or a Git URL (`https://…`, `ssh://…`, `git@…`). When DEST does
    /// not yet hold a Veil repository, a new one is created and its default
    /// branch is checked out (with `.gitignore` rules translated into
    /// `.veilpolicy`). When DEST already holds a Veil repository — or when run
    /// without SOURCE inside a previously imported repository — only newly
    /// added Git commits are imported and branches and tags are updated.
    ///
    /// Veil's secret rules apply during import: personal private keys
    /// (`id_rsa`, `*.pem`, …) stay out of snapshots, shared secrets (`.env`)
    /// are encrypted, and files matching the secret scanner are quarantined.
    Git {
        /// Local Git repository path or remote Git URL (optional when
        /// re-running inside a previously imported Veil repository).
        source: Option<String>,
        /// Destination directory (default: derived from SOURCE, or the current
        /// repository when re-running).
        dest: Option<PathBuf>,
        /// Import only the named Git branch (repeatable; default: all branches).
        #[arg(short = 'b', long = "branch", value_name = "BRANCH")]
        branches: Vec<String>,
        /// Do not import Git tags (`refs/tags/*`).
        #[arg(long)]
        no_tags: bool,
        /// Add `origin` pointing to this Veil server project
        /// (`veil://host[:port]/project`) and push imported branches and tags
        /// after the import finishes.
        #[arg(long, value_name = "URL")]
        push: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum TagCmd {
    /// List tags.
    List {
        #[command(flatten)]
        out: JsonOut,
    },
    /// Create or move a tag.
    Set {
        /// Tag name.
        name: String,
        /// Snapshot the tag points at.
        #[arg(short, long, default_value = "@")]
        rev: String,
        /// Allow moving the tag to a snapshot that is not a descendant.
        #[arg(long)]
        allow_backwards: bool,
        /// Make an annotated release tag: immutable, signed when you have
        /// an identity.
        #[arg(short, long)]
        annotate: bool,
        /// The annotated tag's message (implies `-a`).
        #[arg(short, long)]
        message: Option<String>,
        /// Replace an existing annotated tag (or annotate a plain one). A
        /// release tag moved without `-m` keeps its message.
        #[arg(long)]
        force: bool,
    },
    /// Delete a tag.
    Delete {
        /// Tag name.
        name: String,
    },
    /// Verify an annotated tag's signature: exits 1 unless it is a valid
    /// Veil signature by a key a ring of this repository knows.
    Verify {
        /// Tag name.
        name: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum EmbargoCmd {
    /// List embargoes: pending (with their deadline), released, or
    /// withdrawn (the embargoed merge was undone or abandoned, so nothing
    /// holds the fix back any more).
    List,
    /// Release an embargo: show what becomes public, ask, and release it in
    /// this repository. The next push publishes the release and the
    /// history it withheld; until then `vl undo` takes the release back.
    Release {
        /// Embargo id, from `vl embargo list`.
        id: String,
        /// Do not ask for confirmation (required when stdin is not a terminal).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Switch to an embargo's hidden line (`embargo/<id>`), rebasing it onto
    /// the newest tip of `main` first; with no ID, list and update the
    /// embargoes you are in.
    Follow {
        /// Embargo id, from `vl embargo list`.
        id: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    /// Show all rules, built-in first, and any change not yet accepted.
    Show,
    /// Explain how paths are classified.
    Check {
        /// Paths to classify.
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Apply the working copy's .veilpolicy in full, including changes that
    /// arrived by merge, pull or checkout and weaken the protection of
    /// local files (until now held back on this device).
    Accept {
        /// Record instead the edit of .veilpolicy a command made in this
        /// virtual workspace's `vl ws exec` sandbox or mount, held back
        /// because it weakens the workspace's recorded policy.
        #[arg(long, value_name = "NAME")]
        workspace: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PrCmd {
    /// Open a PR for the stack of changes from the target's tip to REV
    /// (pushed first, with `vl push`).
    Create {
        /// The top change of the stack.
        rev: String,
        /// The branch it is for (default: the project's default branch).
        #[arg(long)]
        onto: Option<String>,
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: Option<String>,
        /// Land an embargoed PR onto its target when the embargo releases, if its review rules are met.
        #[arg(long)]
        land_at_release: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// List the PRs you may see (open ones by default).
    List {
        /// open, closed, landed or all.
        #[arg(long)]
        state: Option<String>,
        /// Every state.
        #[arg(long)]
        all: bool,
        /// Only PRs whose title or body holds this text.
        #[arg(long)]
        search: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Show a PR: its revisions, review and threads.
    Show {
        id: String,
        /// Also show its threads and comments.
        #[arg(long)]
        threads: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Show a PR's diff (the current revision's, or one change's).
    Diff {
        id: String,
        #[arg(long)]
        revision: Option<u32>,
        /// One change of the stack (its change id).
        #[arg(long)]
        change: Option<String>,
        /// Only list changed paths.
        #[arg(long)]
        stat: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Make a new revision of a PR from REV (its changes keep their change
    /// ids; pushed first).
    Update {
        id: String,
        rev: String,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Comment on a PR, on lines of a file it changes, or in a thread.
    Comment {
        id: String,
        #[arg(short, long)]
        message: String,
        /// A file the PR changes.
        #[arg(long)]
        path: Option<String>,
        /// The (first) line, 1-based.
        #[arg(long)]
        line: Option<u32>,
        /// The last line (default: --line).
        #[arg(long)]
        end: Option<u32>,
        /// Lines of the version before the change.
        #[arg(long)]
        old: bool,
        /// The change of the stack (default: the top one that changes the file).
        #[arg(long)]
        change: Option<String>,
        /// Reply in this thread instead.
        #[arg(long)]
        thread: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Resolve a thread (or reopen it).
    Resolve {
        id: String,
        thread: String,
        #[arg(long)]
        reopen: bool,
    },
    /// Approve the PR's current revision, or ask for changes.
    Review {
        id: String,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        request_changes: bool,
        #[arg(short, long)]
        message: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Dismiss a reviewer's request for changes (admins): the only way it
    /// stops holding the PR but that reviewer's own approval.
    Dismiss { id: String, person: String },
    /// Close a PR (its author or an admin).
    Close { id: String },
    /// Land a PR whose review rules are met (or arm landing at embargo release).
    Land {
        id: String,
        /// Arm an embargoed PR to land when its embargo releases.
        #[arg(long)]
        at_release: bool,
        /// Disarm landing at release so the PR becomes an ordinary open PR instead.
        #[arg(long, conflicts_with = "at_release")]
        no_at_release: bool,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
pub enum SecretCmd {
    /// Store a secret (reads VALUE from stdin if omitted).
    Set {
        /// Secret name (the environment variable `vl run` sets).
        name: String,
        /// Secret value (default: read from stdin, which keeps it out of
        /// your shell history).
        value: Option<String>,
        /// Store it in this scope's team vault (sealed for its members)
        /// instead of the local vault.
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
    },
    /// Print a secret's value to stdout.
    Get {
        /// Secret name.
        name: String,
        /// Read it from this scope's team vault.
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
    },
    /// List secret names (never values).
    List {
        /// List this scope's team vault, with who last set each name and when.
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
        /// Only the names MEMBER (public key, member id or name; current or
        /// revoked) could read: the secrets to rotate when they leave.
        #[arg(long, value_name = "MEMBER", requires = "scope")]
        exposed_to: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Delete a secret (in a team vault: a signed deletion that syncs).
    Rm {
        /// Secret name.
        name: String,
        /// Delete it from this scope's team vault.
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
    },
    /// List the vault's backups of isolated files (`.env` & co), including
    /// those of files gone from the working copy (kept 30 days).
    Files,
    /// Write the vault's backup of an isolated file back into the working
    /// copy (never over an existing file).
    Recover {
        /// Path of the isolated file.
        path: String,
    },
    /// Import KEY=VALUE lines from a dotenv file.
    Import {
        /// Dotenv file to read.
        file: PathBuf,
    },
    /// Share one secret file (`.env`, …) with another member of the
    /// project, without an admin.
    ///
    /// A copy of that one file is sealed on this device for the person's
    /// confirmed devices only (confirmed outside the server, as for every
    /// key): it opens nothing else of its folder. Run it again to send a new
    /// version (an edit of the file alone sends nothing); devices they add
    /// receive the current version automatically, until you unshare it.
    /// Admins see that it is shared (who, what path, when), never what it
    /// holds. Their
    /// `vl pull` writes it at the same path, where it stays on their device
    /// (and reaches their agents with `vl ws exec --with-isolated`).
    Share {
        /// The secret file, in the working copy.
        path: String,
        /// The person to share it with.
        #[arg(long, value_name = "PERSON")]
        with: String,
        /// A device fingerprint of theirs you compared with them (needed
        /// when no key ring records a device of theirs yet).
        #[arg(long, value_name = "FINGERPRINT")]
        confirm: Vec<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Stop sharing a secret file with a person: they get no later
    /// version. What they already received stays theirs.
    Unshare {
        /// The secret file.
        path: String,
        /// The person you shared it with.
        #[arg(long, value_name = "PERSON")]
        from: String,
        #[command(flatten)]
        out: JsonOut,
    },
    /// List the secret shares you make and receive (admins: every share of
    /// the project), never their content; receives what is new for you.
    Shares {
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
pub enum IdentityCmd {
    /// Show your identity and public key.
    Show,
    /// Create a new identity (replaces the existing one with --force; the
    /// replaced one is kept so local vaults can be re-keyed).
    New {
        /// Your name (default: $VEIL_USER, then $USER).
        #[arg(long)]
        name: Option<String>,
        /// Replace the existing identity.
        #[arg(long)]
        force: bool,
    },
    /// Re-key this repository's local vault, sealed by an identity that was
    /// replaced, to the current identity.
    RecoverVault {
        /// Identity file to recover from (default: every identity replaced
        /// by `vl identity new --force`).
        #[arg(long)]
        from: Option<std::path::PathBuf>,
    },
    /// Hand the scope admin rights of a replaced identity over to the
    /// current one, in this repository: the replaced identity signs a grant
    /// that makes the current identity an admin. Push to share it.
    RecoverAdmin {
        /// Identity file to recover from (default: every identity replaced
        /// by `vl identity new --force`, newest first).
        #[arg(long)]
        from: Option<std::path::PathBuf>,
        /// Then revoke the replaced identity from those scopes (rotates
        /// their keys). Leave it out while another device still uses it.
        #[arg(long)]
        revoke_old: bool,
    },
    /// Confirm a fingerprint you checked out of band: another device of
    /// yours, or, in a clone, the project's.
    ///
    /// A device: the new device signs in with `vl login URL --name YOU` and
    /// shows its fingerprint. Run this on a device you already use: it signs
    /// that device with this one, and the server lets it sign in. Admins
    /// then grant it the project's secret keys without asking you again.
    ///
    /// A project: a device trusts a project's secret keys only once it knows
    /// the project's fingerprint (an invite link carries it). In a clone
    /// that does not trust them yet, `vl clone` and `vl pull` show the
    /// fingerprint the server claims; compare it with an admin's, or with
    /// `vl identity show` in a clone on another of your devices, then run
    /// this in the clone.
    Confirm {
        /// The new device's fingerprint (`vl identity show` on it), or the
        /// project's.
        fingerprint: String,
        /// The server (`veil://host[:port]`); default: the one this device
        /// is signed in to.
        #[arg(long)]
        server: Option<String>,
    },
    /// List what signs in as you on a Veil server: your `vl` devices, the
    /// devices that wait for you to confirm them, and your passkeys of the
    /// web client (the browsers you enrolled with `vl web`). Remove any of
    /// them with `vl identity remove`.
    List {
        /// The server (`veil://host[:port]`); default: this clone's, or the
        /// one this device is signed in to.
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove a device on a Veil server: a lost laptop, say, or a browser
    /// you enrolled with `vl web` (`vl identity list` shows its passkey's
    /// fingerprint). Run it on
    /// another of your devices to remove it everywhere; an admin may remove
    /// anyone's device from their project only (run it in a clone of the
    /// project).
    ///
    /// Your own device can no longer sign in, and in a clone of a project
    /// the keys of every secret it could open rotate away from it at once
    /// (your other devices, and admins', do the same in your other projects
    /// in the background). A device an admin removes can no longer use that
    /// project, and that project's keys rotate away from it; only its person
    /// removes it everywhere. It keeps what it already had.
    Remove {
        /// The device's fingerprint (`vl identity show` on it, the one
        /// `vl group add` showed, or a passkey's in `vl identity list`).
        fingerprint: String,
        /// The server (`veil://host[:port]`); default: this clone's, or the
        /// one this device is signed in to.
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ChangeCmd {
    /// Make a change from a list of edits on the server: it builds the
    /// change on its own copy of the project, with every check a push gets,
    /// and can move a branch to it at once.
    ///
    /// FILE is a JSON list of edits, paths from the project root:
    /// `[{"path": "src/a.rs", "put": {"text": "…"}}, {"path": "old.rs",
    /// "delete": true}]` (`"executable": true` in a put for an executable
    /// file). Secret files (`.env`) are encrypted here first, which needs a
    /// clone of the project holding their key; anything that looks like a
    /// secret in an ordinary file is refused. With `--onto`, the branch
    /// moves to the change; when it moved since `--base`, the server
    /// applies the edits to its new tip instead, unless a file they edit
    /// changed there (`--expected` moves only from that tip).
    New {
        /// The project, `veil://host[:port]/project` (default: this
        /// clone's origin).
        project: Option<String>,
        /// The edits, as JSON (`-` reads standard input).
        #[arg(long, value_name = "FILE")]
        edits: PathBuf,
        /// The snapshot the edits are on, as the server shows it to you
        /// (default: the tip of `--onto`, or of the default branch).
        #[arg(long, value_name = "ID")]
        base: Option<String>,
        /// The change's description.
        #[arg(short, long)]
        message: Option<String>,
        /// Move this branch to the change.
        #[arg(long, value_name = "BRANCH")]
        onto: Option<String>,
        /// Move the branch only if its tip is still this snapshot id.
        #[arg(long, value_name = "ID", requires = "onto")]
        expected: Option<String>,
        /// Make a new revision of this change of yours (one made with `vl
        /// change new`).
        #[arg(long, value_name = "CHANGE")]
        change: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum GroupCmd {
    /// List the groups you are in or manage (admins: every group).
    List,
    /// Create a group (admins only).
    Create {
        name: String,
    },
    /// Add people to a group (admins and the group's managers). An admin
    /// device also grants them the keys of the project's secrets, on their
    /// confirmed devices only.
    ///
    /// A person's first device must be confirmed by you: `vl` shows
    /// `confirm alice's device: 4F2A-…`; compare it with what `vl identity
    /// show` prints on alice's device, then run the command again with
    /// `--confirm`. Their later devices are confirmed by themselves
    /// (`vl identity confirm`).
    Add {
        group: String,
        #[arg(required = true)]
        people: Vec<String>,
        /// A device fingerprint you have checked with its owner (one
        /// person at a time).
        #[arg(long, value_name = "FINGERPRINT")]
        confirm: Vec<String>,
    },
    /// Remove people from a group (admins and the group's managers).
    Remove {
        group: String,
        #[arg(required = true)]
        people: Vec<String>,
    },
    /// Let people manage a group: add and remove its people (admins only).
    Manager {
        group: String,
        #[arg(required = true)]
        people: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum AdminCmd {
    /// List the project's admins.
    List,
    /// Make people admins of the project (admins only). An admin device
    /// also grants them the keys of the project's secrets, on their
    /// confirmed devices only.
    ///
    /// A person's first device must be confirmed by you: `vl` shows
    /// `confirm alice's device: 4F2A-…`; compare it with what `vl identity
    /// show` prints on alice's device, then run the command again with
    /// `--confirm`. Their later devices are confirmed by themselves
    /// (`vl identity confirm`).
    Add {
        #[arg(required = true)]
        people: Vec<String>,
        /// A device fingerprint you have checked with its owner (one
        /// person at a time).
        #[arg(long, value_name = "FINGERPRINT")]
        confirm: Vec<String>,
    },
    /// Remove people as admins of the project (admins only; never the last
    /// admin).
    Remove {
        #[arg(required = true)]
        people: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ScopeCmd {
    /// List scopes and members.
    List,
    /// Create a scope with you as the only member.
    Create {
        /// Scope name.
        name: String,
    },
    /// Give an identity access to a scope (admins only). Use the full public
    /// key from `vl identity show` so the member's signatures are recognised.
    Grant {
        /// Scope name.
        scope: String,
        /// The member's full public key, from their `vl identity show`.
        public_key: String,
        /// Display name for the member.
        #[arg(long, default_value = "member")]
        name: String,
        /// Make the member an admin (may grant, revoke and rotate).
        #[arg(long)]
        admin: bool,
    },
    /// Remove an identity from a scope and rotate its key (admins only).
    /// Lists the scope's team-vault secrets they could read: rotate them.
    Revoke {
        /// Scope name.
        scope: String,
        /// The member's public key or member id.
        public_key: String,
    },
    /// Start a new key generation for the current members (admins only).
    Rotate {
        /// Scope name.
        scope: String,
    },
    /// Show the signed membership log of a scope.
    Log {
        /// Scope name.
        scope: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum AttemptCmd {
    /// Record REV's content as an abandoned attempt, with its reason, and
    /// start the change again from its parents.
    ///
    /// The attempt stays on the change: `vl show` lists it ("Discarded
    /// attempts"), `vl evolog` shows it, and it is pushed and seen by
    /// exactly the people who see the change, so a later agent or reviewer
    /// sees what was tried and why it failed. It never lands and is never
    /// built on. A change keeps at most 32 attempts, each reason at most
    /// 64 KiB; they go when the change is abandoned.
    Drop {
        /// The change whose attempt to drop.
        #[arg(default_value = "@")]
        rev: String,
        /// Why the attempt failed.
        #[arg(long)]
        reason: String,
    },
}

/// `vl session`.
#[derive(Subcommand, Debug)]
pub enum SessionCmd {
    /// Make an agent session on the project's server (origin), for a
    /// harness, and print it as JSON.
    ///
    /// The session is made from yours: it lasts at most 12 hours (never
    /// past your own session), sees at most what you see in this project,
    /// and with --only less (files are read and written only at or below
    /// those paths; history is yours). Commits through the API with it
    /// carry its attribution, which the server stamps. Nobody stores or
    /// rotates it: make a new one per run. An agent session cannot change
    /// access, devices, invites, key rings or shares, nor make sessions.
    Agent {
        /// Narrow the session to these folders or files (from the project root).
        #[arg(long, value_name = "PATH", num_args = 1..)]
        only: Vec<String>,
        #[command(flatten)]
        attribution: crate::agent::AgentArgs,
    },
    /// Make a CI runner session on the project's server (origin), and print
    /// it as JSON.
    ///
    /// A runner session reads only what its grant allows (narrowed by `--only`
    /// or `[checks.<name>].paths` in `.veilrules`) and writes only CI check
    /// results (`POST /v1/projects/{p}/checks`); it cannot upload objects,
    /// push, create changes, or land anything.
    Ci {
        /// Check name (`ci/build`, `ci/test`); when `--only` is omitted,
        /// narrows to `[checks.<name>].paths` from `.veilrules`.
        #[arg(long, value_name = "CHECK")]
        check: Option<String>,
        /// Narrow the session to these folders or files (from the project root).
        #[arg(long, value_name = "PATH", num_args = 1..)]
        only: Vec<String>,
        #[command(flatten)]
        attribution: crate::agent::AgentArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum WsCmd {
    /// List workspaces.
    List {
        #[command(flatten)]
        out: JsonOut,
    },
    /// Create a virtual workspace (no directory is created).
    New {
        /// Workspace name.
        name: String,
        /// Base revision (default: `main@tested` when origin has one, else the parents of @).
        #[arg(short, long)]
        rev: Option<String>,
    },
    /// Attach the project directory to another workspace.
    Switch {
        /// Workspace name.
        name: String,
    },
    /// Delete a workspace, and its `ws exec` sandbox.
    Rm {
        /// Workspace name.
        name: String,
        /// Also when its sandbox holds quarantined files, which are in no snapshot.
        #[arg(long)]
        force: bool,
    },
    /// Run a command in a workspace's sandbox and record the result.
    ///
    /// Each workspace keeps one sandbox, .veil/local/sandboxes/NAME/files,
    /// between runs: a run rewrites only what changed since the last one
    /// (copy-on-write clones where the filesystem has them), and files the
    /// command leaves that are not recorded (ignored build output) stay for
    /// the next run. A second run in the same workspace waits for the first.
    /// With --ephemeral, a one-shot workspace on REV runs in a throwaway
    /// directory instead.
    ///
    /// With --only, the sandbox holds just the given files and directories
    /// (and .veilpolicy): everything else is recorded exactly as the
    /// workspace has it, and files the command writes elsewhere are not
    /// recorded (a warning lists them) and are removed from the sandbox.
    ///
    /// The command's output is never deleted when something fails: if vl
    /// is killed or the result cannot be recorded (the repository is busy),
    /// it stays in the sandbox, and the next run (or --record-only)
    /// records it first. SIGTERM and SIGHUP are forwarded to the command,
    /// as Ctrl-C is, and vl records what it left.
    ///
    /// On Linux the command runs confined (bubblewrap): the sandbox appears
    /// at the project's real path, starting in the sub-folder you ran vl
    /// from; the computer's tools are read-only; HOME and /tmp are empty
    /// and private (~/.ssh, ~/.gnupg, the Veil identity and other projects
    /// are not there); only the sandbox's own processes are visible. A
    /// read-only allow-list shows toolchains and agent configuration
    /// (~/.cargo, ~/.rustup, ~/.claude, ...; more with --allow or
    /// [exec.confine] allow in .veil/local/config.toml or
    /// $VEIL_HOME/config.toml). When the command exits, everything it
    /// started stops. --memory, --cpus, --cpu-time, --pids and --timeout
    /// limit it ([exec.limits] gives defaults); vl itself stays outside
    /// the limits, so the run is always recorded.
    ///
    /// Exits with the command's status, but 3 for a 0 when the recording
    /// left out files the secret scanner quarantined (the rest recorded
    /// all the same), naming each either way. They stay in the sandbox
    /// (in that workspace, `vl isolate FILE` keeps one on purpose, `vl
    /// expose --force FILE` records one that is not a secret); an
    /// --ephemeral run moves them, with their permissions, to
    /// .veil/local/ephemeral-kept/ (never recorded or pushed; `vl doctor`
    /// lists it) before its directory goes.
    Exec {
        /// Workspace to run in (or use --ephemeral).
        name: Option<String>,
        /// Workspace to run in when its name starts with `-`.
        #[arg(long, value_name = "NAME", allow_hyphen_values = true, conflicts_with_all = ["name", "ephemeral"])]
        workspace: Option<String>,
        /// Run in a one-shot workspace on REV and record the result as a new change on top of it.
        #[arg(long)]
        ephemeral: bool,
        /// Base revision for --ephemeral.
        #[arg(short, long, default_value = "@-")]
        rev: String,
        /// Description to record.
        #[arg(short, long, default_value = "")]
        message: String,
        /// Copy local-only (isolated) files such as .env into the sandbox for this run (they are taken out again afterwards).
        #[arg(long)]
        with_isolated: bool,
        /// Sparse sandbox: hold only these paths (files or directories of the workspace, relative to the current directory).
        #[arg(long, value_name = "PATH", num_args = 1..)]
        only: Vec<String>,
        /// Run nothing: record what an earlier run left unrecorded (vl was killed, or recording failed).
        #[arg(long, conflicts_with_all = ["ephemeral", "with_isolated", "only", "command"])]
        record_only: bool,
        /// Run over a mount of the workspace (FUSE) instead of a checkout: ready at once, and a file is read (in a thin clone, fetched from the server) only when the command reads it. Without FUSE here, the sandbox is checked out as without --mount.
        #[arg(long, conflicts_with_all = ["ephemeral", "with_isolated", "only", "record_only"])]
        mount: bool,
        #[command(flatten)]
        confine: Box<crate::confine::ConfineArgs>,
        #[command(flatten)]
        attribution: crate::agent::AgentArgs,
        /// Command and arguments.
        #[arg(last = true, required_unless_present = "record_only")]
        command: Vec<String>,
    },
    /// Print a file from a workspace.
    Cat {
        /// Workspace name.
        name: String,
        /// File to print.
        path: String,
    },
    /// Write stdin to a file in a workspace (in memory, no checkout).
    Write {
        /// Workspace name.
        name: String,
        /// File to write.
        path: String,
    },
    /// Mount a workspace as a directory (FUSE), without checking it out.
    ///
    /// Reads come from the workspace's tree, as this identity may see it
    /// (secret files it cannot read are absent, as in a checkout). Writes go to an overlay kept in
    /// .veil/local/mounts/NAME and are recorded into the workspace, through
    /// the policy and the secret scanner: by `vl ws unmount`, before every
    /// other vl command, every --record-every seconds, and when the
    /// directory is unmounted from outside. Isolated, ignored and
    /// quarantined files stay in the mount and are never recorded. Without
    /// --foreground a background process serves the mount. Needs FUSE
    /// (/dev/fuse and fusermount3 on Linux; macFUSE and a `--features
    /// macfuse` build on macOS).
    Mount {
        /// Workspace name.
        name: String,
        /// Directory to mount it at: empty, outside the project directory (created if missing).
        dir: PathBuf,
        /// Serve the mount from this process until it is unmounted (Ctrl-C unmounts).
        #[arg(long)]
        foreground: bool,
        /// Also record the mount every SECS seconds while it has changes (0: never on a timer).
        #[arg(long, value_name = "SECS", default_value_t = 60)]
        record_every: u64,
    },
    /// Record a mounted workspace and unmount it (also recovers a mount whose process died).
    Unmount {
        /// Workspace name.
        name: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum OpCmd {
    /// Show the operation log.
    Log {
        /// Number of operations to show.
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Restore the repository to the state after operation ID.
    Restore {
        /// Operation id (or prefix), from `vl op log`.
        id: String,
        /// Restore even though other workspaces recorded work after ID
        /// (it leaves the view, and stays in the op log).
        #[arg(long)]
        force: bool,
    },
    /// List the heads of the operation log (several while concurrent
    /// operations are not merged yet; the next command merges them).
    Heads {
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
pub enum RemoteCmd {
    /// Add a remote: a project on a Veil server
    /// (`veil://host[:port]/project`).
    Add {
        /// Remote name.
        name: String,
        /// The project's server URL.
        url: String,
        /// Test fixture only (debug builds, `VEIL_TEST_PATH_REMOTES`): a
        /// public path remote (`test_remotes.rs`).
        #[cfg(debug_assertions)]
        #[arg(long, hide = true)]
        public: bool,
    },
    /// List remotes.
    List,
    /// Remove a remote.
    Rm {
        /// Remote name.
        name: String,
    },
}

