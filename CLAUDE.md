# Veil

Veil (`vl`) is a **server-centric** version control system in Rust. **It is not Git and not offline-first:** the `vl` client is always connected to the Veil server (the Hub), which stores the code and enforces permissions. Access is the ordinary model in `docs/VISIBILITY.md`; code is plain text on the server, and only secrets are encrypted (embargoes are server-enforced permissions that turn public at a deadline). Read `docs/OVERVIEW.md` first. The built client engine has embargoes, secret scanning, change ids, an undoable op log, workspaces (with `vl ws exec` confined by bubblewrap on Linux) and a BLAKE3 content-addressed store. The server's milestone S1 is built (archived `docs/HUB.md` §13), and `vl` syncs only through it: path and SFTP remotes were removed in the simplification pass, part 1 (debug builds keep path remotes as a test fixture, `crates/vl/src/test_remotes.rs`, active only with `VEIL_TEST_PATH_REMOTES`). Part 2 removed every encryption but that of secret files (repository format 8 onward).

Crates:
- `crates/veil-core`: the engine;
- `crates/vl`: the CLI;
- `crates/veil-server`: the Veil server (axum, sqlx for PostgreSQL/YugabyteDB, S3), not a default workspace member;
- `crates/veil-bench`: the scale benchmark and the OpenScion speed gates, not a default workspace member.

Read `docs/OVERVIEW.md`, `docs/VISIBILITY.md`, `docs/FORMAT.md`, `SECURITY.md` and `docs/BUGS.md`. The historical server design, architecture and original bug log were archived in the simplification pass. Use `git show c75ac931:docs/HUB.md`, `git show c75ac931:docs/ARCHITECTURE.md` or `git show c75ac931:docs/BUGS.md` and filter for the relevant section or bug ID. Check historical guidance against the current implementation.

## Who can see what
**`docs/VISIBILITY.md` is the source of truth. Keep it simple; it's the ordinary permission model:**
- the creator is the admin;
- everything is **private** by default (admins only);
- admins create **groups**, add people, choose **group managers**, and give groups or people access to folders (`vl access billing/ finance`);
- **`public`** folders are visible to everyone on Earth.

Veil automatically **encrypts secrets** (`.env`, keys), which follow the same permissions, and keeps **personal private keys** on the machine. There is no separate company or team tier.

## Invariants (never break these)
- Veil supports only one-way Git → Veil import (`vl import git`) to transfer projects over; no export, bidirectional sync, colocation, submodules, Git file formats or Git-format patches.
- Private, secret and embargoed content never reaches public snapshots, public remotes, logs, JSON or error messages, and nobody receives a file they have no access to. Secrets are only ever stored encrypted. Personal private keys never leave the machine.
- **Only secret files (`.env`, keys) are ever encrypted.** Never encrypt code, descriptions, tags, embargoes, PRs or attribution; they are plain text behind the server's permissions (`docs/VISIBILITY.md`, "What is encrypted").
- Visibility labels are claims; objects are authority (`verify_sealing`).
- Old repository formats stay upgradable. A format change bumps the version and adds a `vl upgrade` path that converts or clearly refuses. This build writes format 10, opens 8–10 (9 requires a thin clone), and upgrades from 6 onward. An upgrade from 6 or 7 refuses repositories holding removed encrypted content. Formats 1–5 require an older intermediate release. See `docs/FORMAT.md` §5.
- **Veil is server-centric** (owner, 2026-11-05): the client is always connected to the Veil server, and the server enforces every permission. There is no offline mode and no plain-file remotes (SFTP); don't design for them. `veil-core` builds for WASM (the server's web client uses it): OS-only code goes behind `#[cfg(feature = "os")]`.

## Checks to run, and show the output of
```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
# The whole check (~5 min): nextest + clippy + rustdoc in parallel, then WASM and ignored BUG tests.
# Prefer this to plain `cargo test --all-targets` (~25 min). It deletes target/ at the end.
bash ~/.cache/veil-orch/verify-fast.sh <name>
# While iterating, one test binary at a time:
cargo test -p vl --test cli_security -- <test name>
VEIL_BLESS_DOCS=1 cargo test -p vl --bin vl reference_is_up_to_date   # after any CLI change
# The server against PostgreSQL, YugabyteDB and MinIO in Docker (~5 min; not in verify-fast):
bash scripts/verify-server.sh
```

## Conventions
- **Never run `cargo fmt`.** The code base is not rustfmt-clean.
- Every bug has a `docs/BUGS.md` row and an `#[ignore = "BUG-NNN: …"]` reproduction until fixed.
- New tests join an existing test binary (`cli_security`, `core_engine`, …).
- In tests, never name a tag that crosses a pull with only the letters k–z, and never substring-match random change ids.
- **Every test asserts that the action under test succeeded** (e.g. `assert_eq!(answer, Landed)`, `assert!(out.status.success())`) before checking anything else. Never guard the assertions behind the outcome (`if ok { … }`, `if let Ok(..)`, `if status == 200`): a test that passes when the action fails tests nothing (BUG-1103's test passed while 2-change stacks were broken, BUG-1110). A test of a refusal asserts the refusal just as exactly.
- Scratch work goes in `.scratch/`, never `rm -rf` outside the worktree, and `target/` is deleted when done.
- Make the smallest change that closes the bug's whole class. Add no flags, options or abstractions the task doesn't need.
- **Don't fight the distributed system, even to save money** (owner, 2026-11-18). When saving storage, requests or machines needs delicate coordination between concurrent writers, servers or the database (fences and gates around writers, online cleanup racing writes, cross-server cache tricks), choose the simpler design that accepts the cost: more storage, more requests, a bigger machine, an offline step. That kind of complexity is where the bugs come from (for this reason v1 has no GC at all: storage is append-only, owner 2026-11-18). Correctness and security are never what's traded; only money and speed are. A design that needs that kind of coordination anyway is the owner's decision.
- Reviews follow the `veil-review` skill (`.claude/skills/veil-review/SKILL.md`).
