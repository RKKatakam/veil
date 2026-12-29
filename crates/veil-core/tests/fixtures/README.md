# Compatibility fixtures

Each set records the bytes written when a repository format was introduced.
**Never regenerate or edit an existing set.** Always open a temporary copy.
The `home-*/identity.json` files contain test-only identities. The example
`.env` contains harmless test data. It was isolated through format 6 and
sealed for the team from format 7 onward.

## Generate a new set

Use a debug `vl` from the same checkout as the `core_format` test executable.
Only debug builds support the local path remotes used here. The script
enables them and runs three ignored tests to write the links and annotated
tags, the member-managed ring and finally the concurrent operations.

To exercise the generator without touching any existing set, run these
commands from the workspace root. Cargo prints the path to the test
executable on the second command. Supply that path when prompted.

```bash
cargo build -p vl
cargo test -p veil-core --test core_format --no-run
read -r -p 'Path to core_format executable: ' test_binary
fixtures=crates/veil-core/tests/fixtures
out=$(mktemp -d)
VEIL_FIXTURE_EXTRAS="$(realpath "$test_binary")" \
  "$fixtures/generate.sh" "${CARGO_TARGET_DIR:-target}/debug/vl" "$out" "$fixtures/format-10"
```

For a new format, use the new `"$fixtures/format-N"` as the output path
and the previous full fixture set as the last argument. Pass its base
path without the archive suffix. The script upgrades a private copy and
stops on unexpected upgrade errors. Only a historical refusal for removed
encryption in formats 6 and 7 skips `upgraded/`.

Run `cargo test -p veil-core --test core_format` to check the sets.
Append new object encodings to `encodings.txt` with
`VEIL_BLESS_ENCODINGS=1` only when introducing a new repository format.
See [FORMAT.md](../../../../docs/FORMAT.md) sections 4 and 6.

## Historical sets

The tests combine the files in `format-N/` with those in `format-N.json.zst`.
Each archive stores a zstd-compressed JSON object mapping relative paths to
`[executable, hex_bytes]`. The files come from the fixture tree at
`c75ac931`. Formats 1 through 8 are fully archived. The format-10 archive
holds only the two remotes and `upgraded/` so the portable tests can still
read Alice's repository and identity directly. The archive reader refuses
path traversal and overwrites.

| Format | Predecessor | Recorded behavior |
| --- | --- | --- |
| 1 | None | vl 0.1.0 at 8aa7a22 wrote JSON trees. |
| 2 | None | Binary trees. |
| 3 | 2 | AES-SIV, HPKE and independent signing keys. Dave uses the previous Carol identity, which was legacy in format 2. |
| 4 | 3 | `conflicted` retains a sealed conflict after resolving the public file. |
| 5 | 4 | `links`, `link-conflict`, `v5.0` and `team-release` cover symlinks, conflicts and signed annotated tags. A pre-release replacement removed Git-only data. |
| 6 | 5 | An amend races a workspace creation. Two concurrent tag operations leave separate heads. |
| 7 | 6 | In `rule-fixture`, Bob joins by invitation, shares with another device, then removes that device. |
| 8 | 7 | Only secret files remain encrypted. Format 7 contains removed features, so this set has no `upgraded/`. |
| 9 | None | Thin clones only. `tests/core_sync/thin.rs` tests upgrade, marker and cache preservation, and subsequent fetching. |
| 10 | 8 | `agent-work` includes attribution and a dropped attempt. Both remotes received it. The upgraded copy keeps a later commit local because `main` includes an unreleased embargo. |

Format 3 used a release binary. Formats 4 onward used debug binaries, with
the engine writers added from format 5. The operation log and tag names in
each archive reflect the original release, including older features that
current builds must refuse.
