<!-- Generated from the CLI definition by crates/vl/src/docgen.rs. Do not edit:
     regenerate with `VEIL_BLESS_DOCS=1 cargo test -p vl --bin vl reference_is_up_to_date`. -->

# `vl commit`

Describe the working-copy change and start a new one on top.

Tags that pointed at the change's parent move to it (`main` follows your commits).

Exits 3 (the work done all the same) while the working copy holds files the secret scanner quarantined, naming each: `vl isolate FILE` keeps one on this machine on purpose, `vl expose --force FILE` records one that is not a secret.

```text
vl commit [OPTIONS] --message <MESSAGE>
```

Options:

| | |
|---|---|
| `-m, --message <MESSAGE>` | Description of the change being committed (required) |
| `--no-advance` | Move no tag, not even those at the parent |
| `--no-verify` | Do not run hooks for this command (device-local or `.veilhooks`) |

---

[All commands](README.md) · [User guide](../guide/getting-started.md)
