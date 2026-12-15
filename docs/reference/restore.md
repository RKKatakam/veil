<!-- Generated from the CLI definition by crates/vl/src/docgen.rs. Do not edit:
     regenerate with `VEIL_BLESS_DOCS=1 cargo test -p vl --bin vl reference_is_up_to_date`. -->

# `vl restore`

Restore paths in the working copy from another snapshot

```text
vl restore [OPTIONS] [PATHS]...
```

Arguments:

| | |
|---|---|
| `<PATHS>…` | Paths to restore (default: every path) |

Options:

| | |
|---|---|
| `--from <FROM>` | Source snapshot (default: the parent of @; for a merge, its merged parents, which is what `vl status` compares with) |

---

[All commands](README.md) · [User guide](../guide/getting-started.md)
