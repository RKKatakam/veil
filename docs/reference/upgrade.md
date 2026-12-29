<!-- Generated from the CLI definition by crates/vl/src/docgen.rs. Do not edit:
     regenerate with `VEIL_BLESS_DOCS=1 cargo test -p vl --bin vl reference_is_up_to_date`. -->

# `vl upgrade`

Upgrade the repository to the newest format.

This vl opens formats 8–10. It can upgrade from format 6 or later unless the repository uses removed encryption features. Old objects keep their ids. Older releases that lack support for the new format can no longer read the repository. Runs `fsck` first and can resume after a crash.

```text
vl upgrade [OPTIONS]
```

Options:

| | |
|---|---|
| `--dry-run` | Show what would happen without changing anything |
| `--force` | Upgrade even if fsck reports corruption |
| `--sync-secrets` | Start encrypting and syncing shared secrets (`.env`, `.env.*`, `.envrc`, Terraform state) with the matching access rule's key, falling back to `team`. Lists the files that would start syncing, then adds the rules to `.veilpolicy` (with --dry-run: only lists). Personal private keys stay on this device |
| `--rule-keys` | Give each folder's secrets their own key, instead of one key for every secret of the project (milestone S1's): lists every secret with its new key and who will hold it, then rewrites the lines and sets up the keys (with --dry-run: only lists). Admins of a Veil server project; commit and push afterwards |

---

[All commands](README.md) · [User guide](../guide/getting-started.md)
