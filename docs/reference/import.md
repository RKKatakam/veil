<!-- Generated from the CLI definition by crates/vl/src/docgen.rs. Do not edit:
     regenerate with `VEIL_BLESS_DOCS=1 cargo test -p vl --bin vl reference_is_up_to_date`. -->

# `vl import`

Import a project into Veil (one-way)

Subcommands:

* [`vl import git`](#vl-import-git): One-way import of a Git repository (history, branches and tags) into Veil

## `vl import git`

One-way import of a Git repository (history, branches and tags) into Veil.

SOURCE is a local Git repository (working tree, bare repository, or bundle) or a Git URL (`https://…`, `ssh://…`, `git@…`). When DEST does not yet hold a Veil repository, a new one is created and its default branch is checked out (with `.gitignore` rules translated into `.veilpolicy`). When DEST already holds a Veil repository — or when run without SOURCE inside a previously imported repository — only newly added Git commits are imported and branches and tags are updated.

Veil's secret rules apply during import: personal private keys (`id_rsa`, `*.pem`, …) stay out of snapshots, shared secrets (`.env`) are encrypted, and files matching the secret scanner are quarantined.

```text
vl import git [OPTIONS] [SOURCE] [DEST]
```

Arguments:

| | |
|---|---|
| `<SOURCE>` | Local Git repository path or remote Git URL (optional when re-running inside a previously imported Veil repository) |
| `<DEST>` | Destination directory (default: derived from SOURCE, or the current repository when re-running) |

Options:

| | |
|---|---|
| `-b, --branch <BRANCH>` | Import only the named Git branch (repeatable; default: all branches) |
| `--no-tags` | Do not import Git tags (`refs/tags/*`) |
| `--push <URL>` | Add `origin` pointing to this Veil server project (`veil://host[:port]/project`) and push imported branches and tags after the import finishes |

---

[All commands](README.md) · [User guide](../guide/getting-started.md)
