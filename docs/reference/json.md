<!-- Handwritten reference. Related tests live in crates/vl/tests/cli_basic/json_cli.rs. -->

# JSON output

Use `--json` with the commands below to get a single JSON document.

| Command | Schema |
|---|---|
| [`vl status`](status.md) | [`veil.status/2`](#veilstatus2) |
| [`vl log`](log.md) | [`veil.log/2`](#veillog2) |
| [`vl diff`](diff.md) | [`veil.diff/2`](#veildiff2) |
| [`vl pr diff`](pr.md#vl-pr-diff) | [`veil.pr.diff/1`](#veilprdiff1) |
| [`vl show`](show.md) | [`veil.show/2`](#veilshow2) |
| [`vl workspace list`](workspace.md#vl-workspace-list) | [`veil.workspace.list/2`](#veilworkspacelist2) |
| [`vl tag list`](tag.md#vl-tag-list) | [`veil.tag.list/2`](#veiltaglist2) |
| [`vl op log`](op.md#vl-op-log), [`vl op heads`](op.md#vl-op-heads) | [`veil.op.log/1`](#veiloplog1) |
| [`vl checks`](checks.md) | [`veil.checks/1`](#veilchecks1) |
| [`vl checks --name NAME --state STATE`](checks.md) | [`veil.checks.post/1`](#veilcheckspost1) |
| [`vl tested`](tested.md) | [`veil.tested/1`](#veiltested1) |
| [`vl scan`](scan.md) | [`veil.scan/1`](#veilscan1) |
| [`vl secret list`](secret.md#vl-secret-list) | [`veil.secret.list/1`](#veilsecretlist1) |
| [`vl secret shares`](secret.md#vl-secret-shares) | [`veil.secret.shares/1`](#veilsecretshares1) |
| [`vl secret share`](secret.md#vl-secret-share), [`vl secret unshare`](secret.md#vl-secret-unshare) (write commands) | [`veil.secret.share/1`](#veilsecretshare1) |
| [`vl ls`](ls.md) | [`veil.ls/2`](#veills2) |
| [`vl resolve --list`](resolve.md) | [`veil.resolve.list/2`](#veilresolvelist2) |
| [`vl split`](split.md) (a write command) | [`veil.split/2`](#veilsplit2) |
| [`vl squash`](squash.md) (a write command) | [`veil.squash/2`](#veilsquash2) |
| [`vl blame`](blame.md) | [`veil.blame/2`](#veilblame2) |
| [`vl grep`](grep.md) | [`veil.grep/2`](#veilgrep2) |
| [`vl search`](search.md) | [`veil.search/1`](#veilsearch1) |
| [`vl stats`](stats.md) | [`veil.health/1`](#veilhealth1) |
| [`vl duplicate`](duplicate.md), [`vl cherry-pick`](cherry-pick.md) (write commands) | [`veil.duplicate/2`](#veilduplicate2) |
| [`vl attr check`](attr.md#vl-attr-check) | [`veil.attr-check/1`](#veilattr-check1) |
| any of them, on failure | [`veil.error/1`](#veilerror1) |

```sh
vl status --json | jq -r '.changes[] | "\(.status) \(.path)"'
vl log -n 20 --json | jq -r '.entries[] | select(.empty | not) | .change_short'
vl diff --json | jq '[.files[].content.hunks[].lines[] | select(.kind == "added")] | length'
```

Every other flag of the command works as without `--json` (`vl log -n 5
--json`, `vl diff --from main --stat --json`), and so do the global ones:
like every command, a read command first snapshots the working copy unless
`--no-snapshot` is given.

## Conventions

* **One document per invocation**, on one line of standard output, followed
  by a newline. Nothing else is written to standard output. Warnings,
  progress and errors still go to standard error, as without `--json`.
* **`schema`** names the document type and version, for example
  `veil.status/2`. Look it up by key. The order of fields can vary.
* **Field names** are `snake_case`. Every field documented here is always
  present; a field that has no value is `null`, and a list with no items is
  `[]`. The exceptions are marked *(optional)*: they were added to an
  existing schema for a new feature (renames, the `vl log` filters) and are
  absent, rather than `null`, when that feature does not apply, so documents
  without it are unchanged.
* **Enumerations** are lower-case strings (`added`, `no_key`, …). A consumer
  should treat a value it does not know as "other": new values may be added
  without a version bump.
* **Ids** are full lower-case hex: 64 digits for snapshot and operation ids
  (`snapshot_id`, `op_id`). Change ids (`change_id`, 32 digits) use Veil's
  reverse-hex alphabet `k`–`z`, exactly as the text output shows them and as
  revisions accept them. Wherever the text output shows a short form, the
  JSON has it too, as `…_short` (8 characters).
* **Times** use RFC 3339 in UTC to the millisecond
  (`2026-11-04T09:24:56.748Z`) unless a field specifies Unix milliseconds.
* **Paths** are relative to the repository root, separated by `/`, with no
  leading `./` or `/`.
* **Strings are the raw data.** The text output escapes control characters in
  names, paths, descriptions and file content (`\x1b`); JSON carries them
  unchanged, and any JSON decoder gives back the original string. On the wire,
  besides what JSON itself escapes, DEL, the C1 control characters and the
  Unicode bidirectional overrides are written as `\uXXXX`, so a document
  printed straight to a terminal cannot drive it. Escape strings yourself
  before showing them to a person.

### Versioning

The version in `schema` changes only when a change could break a consumer:

* **Additive changes keep the version**: a new field in an object, a new
  value of an enumeration, a new kind of document.
* **Anything else bumps it** (`veil.status/2`): removing or renaming a field,
  changing its type or whether it can be `null`, or changing what a value
  means.

Ignore fields you do not know, and check `schema` before reading a document.

**Version 2** (repository format 8, where only secret files are encrypted):
`status`, `log`, `diff`, `show`, `workspace.list`, `tag.list`, `ls`,
`resolve.list`, `snapshot`, `describe`, `new`, `commit`, `blame`, `grep`,
`split`, `squash` and `duplicate` dropped what encrypted descriptions, tags,
lines of work and embargoes needed: `description_hidden` in snapshot
references, `cloak` (workspaces, tags, log and show entries), `embargo` in a
visibility and in `ls` entries, `fallback` (`ls`), blame's `version`, a kept
tag's `scope`, and the visibility kind `embargoed`. The tier `embargoed`
now means a file an unreleased embargo withholds (below), and the file
entries of `diff` and `show` have a `tier` too (an added field, so still
version 2).

### Confidentiality

The same access rules apply to text and JSON output. JSON may include
more detail, such as the full log excerpt of a visible CI check.

* Content you cannot decrypt (a secret sealed for a scope you are not in,
  or withheld by a public remote) is reported as a
  [`redaction`](#redaction): a reason, never the content. Only secret files
  are ever sealed: descriptions, tags and embargoed changes are plain text.
* Isolated files (such as `id_rsa`) are listed by path in `vl status`. Their
  content is never recorded, so it is never in any document.
* `vl secret list --json` lists secret **names**; values are never read into
  the result. `vl scan --json` gives the scanner's redacted excerpt (the
  first four characters and a length), as the text does.

### Exit status and errors

The exit status is the same with and without `--json`: 0 on success, 1 on
failure, and 1 from `vl scan` when a public file contains a secret (its
document is printed all the same, with `clean: false`). `vl commit`, `vl
new`, `vl push` and `vl land` exit 3 when they did their work while the
working copy holds quarantined files, which no snapshot has: each is named
on standard error, and `vl status --json` lists them (`quarantined`) until
they are isolated, exposed or fixed. With `--no-snapshot`, which looks at
no file, they do not check. `vl ws exec` exits with its command's status,
but 3 when the command exited 0 and the recording left out files as
secrets (named the same way); they are a workspace's own, so the main
working copy's commands do not count them.

When a command fails, `error: …` goes to standard error as always and, with
`--json`, a [`veil.error/1`](#veilerror1) document goes to standard output,
so a script that reads standard output always gets one document. Two
exceptions:

* **Usage errors** (an unknown flag, a missing argument) are reported by the
  argument parser before `vl` knows `--json` was asked for: text on standard
  error, exit status 2, nothing on standard output.
* If the command had already printed its document when a later step failed
  (finishing the working-copy checkout), no second document is printed:
  standard error and the exit status tell.

## Common objects

Objects that several documents share.

### Snapshot reference

A snapshot as the text shows it on one line (`kxqpvmkk ee720280 Add the
README`): in `status`, `show` (`parents`), `workspace list`, `tag list`.

| Field | Type | Meaning |
|---|---|---|
| `snapshot_id` | string | Snapshot id, 64 hex digits |
| `snapshot_short` | string | Its first 8 digits |
| `change_id` | string or null | The change id (reverse hex); null if the snapshot is not `available` |
| `change_short` | string or null | Its first 8 characters |
| `available` | bool | False when this repository cannot read the snapshot (never received, or removed by `vl gc`): only its id is known, and every other field is null or false |
| `empty` | bool | The change makes no changes of its own (`(empty)`) |
| `description` | string or null | The full description (`""` if none is set); null if the snapshot is not `available` |

### Visibility

Who can read a file: the `visibility` of a change or diff entry.

| Field | Type | Meaning |
|---|---|---|
| `kind` | string | `public`, or `cloaked` (a sealed secret file) |
| `scope` | string or null | The scope of a `cloaked` file |

### Redaction

Content this reader cannot see, and why. It never carries the content.

| Field | Type | Meaning |
|---|---|---|
| `reason` | string | `no_key`: cloaked for a scope you hold no key for; `withheld`: a public remote never delivered it; `unwritable` (`status` only): readable, but this filesystem could not hold the file; `missing`: a public object absent from the store (damage, not a redaction: run `vl fsck`); `error`: the store could not read it; `no_access` (`ls` and `status`): a folder you no longer have access to (a thin clone: the server refuses its content), kept as recorded |
| `message` | string | The explanation the text output prints (`cloaked:team; no key`) |

### Signature

| Field | Type | Meaning |
|---|---|---|
| `status` | string | `good` (verified member), `server` (verified with the Hub key pinned at sign-in), `unknown` (valid signature from an unknown key), `unverified` (a thin clone has only the Hub's signature metadata), `bad` (signature mismatch) or `unsigned` |
| `signer` | string or null | The verified member's name for `good`, otherwise `null`. A rebase can leave the author and signer different |
| `key` | string or null | The signing public key, in hex; null if unsigned |
| `key_short` | string or null | Its first 16 digits, as `vl show` prints them |

### Change

A changed path, as `vl status` lists it.

| Field | Type | Meaning |
|---|---|---|
| `path` | string | The file (for a rename or copy: its new path) |
| `status` | string | `added`, `deleted`, `modified`, `renamed` or `copied` (`R old -> new` and `C old -> new` in the text; `R087` with the score in `vl diff --stat`) |
| `from` | string *(optional)* | Renamed or copied: the path it came from |
| `score` | number *(optional)* | Renamed or copied: the similarity in percent (100 for an exact move) |
| `visibility` | [visibility](#visibility) | Of the new version (of the old one, for a deletion) |
| `redacted` | bool | The new version is unreadable here |
| `tier` | string | Its [tier](#tier) for this reader: `public`, `cloaked`, `embargoed` or `redacted` (`[redacted]` in the text, followed by the label of whom it is sealed for) |
| `conflict` | [conflict](#conflict) or null | The new version is an unresolved conflict (`[conflict]` in the text); `visibility` and `tier` are then those of the file with markers you are shown |
| `kind` | string | What the new version is (the old one for a deletion): `file`, `symlink` (repository format 5) or `conflict` |
| `old_kind` | string or null | The old version's kind when a modification changed it, e.g. a file replaced by a symlink (`T path (file → symlink)` in the text); null otherwise |

### Conflict

An unresolved conflict recorded as data (repository format 4): the versions
of a file a merge could not combine. It never carries content. Null for a
file, and for a conflict recorded as markers in the file (older formats),
which is resolved by editing the file.

| Field | Type | Meaning |
|---|---|---|
| `sides` | number | Versions being combined (2 for an ordinary conflict) |
| `bases` | number | Base versions (1 for an ordinary conflict) |
| `versions` | array | Every version, sides and bases interleaved (side 1, base 1, side 2, …): `role` (`side` or `base`), `number` (1-based, per role), `visibility` ([visibility](#visibility) or null: null when this version has no file, i.e. added on one side only, or deleted) and `readable` (bool: you can read it) |
| `redacted` | bool | Some version is not shown in the file you are shown: sealed for another audience than that file's, or unreadable here |
| `unreadable_side` | bool | A side cannot be read here: you cannot resolve it (your edits of it are held back) |

### Tier

Where a file stands, for this reader, as `vl ls` shows it and `vl status`
marks it (`[cloaked:team]`; public files carry no mark):

| Tier | Meaning |
|---|---|
| `public` | Plain text. The Hub still checks folder access |
| `cloaked` | A secret file encrypted for a scope you are in (`scope` names it). The Hub receives ciphertext |
| `embargoed` | Plain text under an unreleased embargo. A push can send this version to a hidden branch on the Hub before release. See [embargo permissions and the local fallback](../VISIBILITY.md#hidden-changes-embargoes) |
| `redacted` | Recorded, but sealed for someone else or withheld from this repository: you cannot read it (a [redaction](#redaction) says why) |
| `isolated` | Local only: never snapshotted, never pushed |
| `quarantined` | Kept out of the snapshot because it looks like it contains a secret |
| `ignored` | Not tracked at all |

### File diff

One file of `vl diff` and `vl show`.

| Field | Type | Meaning |
|---|---|---|
| `path` | string | The file (for a rename or copy: its new path) |
| `status` | string | `added`, `deleted`, `modified`, `renamed` or `copied` |
| `from` | string *(optional)* | Renamed or copied: the path it came from; `old` is that file's version |
| `score` | number *(optional)* | Renamed or copied: the similarity in percent |
| `tier` | string | The [tier](#tier) of the new version (of the old one for a deletion); `embargoed` when an unreleased embargo withholds either version, whose lines `content` shows. Each entry's `visibility` says who can read that version, not whether a push sends it |
| `old`, `new` | entry or null | The two versions; `old` is null for an added file, `new` for a deleted one |
| `content` | object or null | The changed lines; null with `--stat` |

An entry (`old`, `new`):

| Field | Type | Meaning |
|---|---|---|
| `visibility` | [visibility](#visibility) | Who can read this version |
| `executable` | bool | The executable bit |
| `mode` | string | `100644` or `100755`, as Git writes it; `120000` for a symlink (repository format 5) |
| `readable` | bool | This reader can materialise this version  |
| `conflict` | [conflict](#conflict) or null | This version is an unresolved conflict; its content (and `visibility`, `executable`, `readable`) is that of the file with markers you are shown (`unresolved conflict` in the text) |
| `kind` | string | `file`, `symlink` (repository format 5) or `conflict` |
| `target` | string or null | A symlink's target (`symlink PATH -> TARGET` in the text, escaped), when you can read it; null for a link sealed for someone else (its target is content) and for anything but a symlink. A symlink's `content` is the diff of its target |

`content`:

| Field | Type | Meaning |
|---|---|---|
| `binary` | bool | Either version is binary: no `hunks` (the text says `binary content differs`) |
| `hidden` | [redaction](#redaction) or null | Either version is unreadable here: no `hunks`, and why |
| `hunks` | array of hunks | The unified diff, 3 lines of context |

A hunk:

| Field | Type | Meaning |
|---|---|---|
| `old_start`, `old_lines` | number | The lines of the old version it covers (start counts from 1; 0 for an empty file) |
| `new_start`, `new_lines` | number | The same, in the new version |
| `lines` | array of lines | In order |

A line:

| Field | Type | Meaning |
|---|---|---|
| `kind` | string | `context`, `added` or `removed` |
| `text` | string | The line without its line break (a `\r` before it is kept) |
| `newline` | bool | False only for a last line that has no line break (`\ No newline at end of file`) |

## `veil.status/2`

`vl status --json`: the working-copy change and what the snapshot taken by
this command found.

```json
{"schema":"veil.status/2","workspace":{"name":"default"},
 "working_copy":{"snapshot_id":"ee72…02c8","snapshot_short":"ee720280","change_id":"kxqp…slxt","change_short":"kxqpvmkk","available":true,"empty":false,"description":""},
 "parents":[{"snapshot_id":"37cd…e8f2","snapshot_short":"37cdc51f","change_id":"pqmv…ynro","change_short":"pqmvvlvm","available":true,"empty":false,"description":"Add the README"}],
 "changes":[{"path":"README.md","status":"modified","visibility":{"kind":"public","scope":null},"redacted":false,"tier":"public"}],
 "isolated":[".netrc"],"quarantined":[],"policy_held_back":[],"nested":[],"redacted":[],"conflicts":[]}
```

(Wrapped and shortened here; the real document is one line.)

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.status/2` |
| `workspace` | object | The workspace the project directory is attached to: `name` (string) |
| `working_copy` | [snapshot reference](#snapshot-reference) | The working-copy change, `@` |
| `parents` | array of [snapshot references](#snapshot-reference) | Its parents (two or more for a merge) |
| `changes` | array of [changes](#change) | What `@` changes, compared with its parents |
| `isolated` | array of strings | Local-only files (isolated): never snapshotted or pushed. Their [tier](#tier) is `isolated` |
| `quarantined` | array | Public files kept out of the snapshot because they look like they contain a secret: `path`; `rule` (string: the first scanner rule that matched) and `line` (number: where); `state`: `never_recorded`, or `held_back` (an edit of a file history already has; history keeps the previous version); `tier`: always `quarantined` |
| `policy_held_back` | array | Local paths that keep the protection you accepted because `.veilpolicy` would weaken it (`vl policy accept` applies it): `path` (with a trailing `/` for a directory), `dir` (bool: a directory held back as a whole), `accepted` and `wanted` (strings: policy keywords such as `isolate`, `cloak ops`, `public!`), `tier` (the [tier](#tier) the accepted classification gives it: `isolated`, `ignored`, `cloaked` or `public`) and `scope` (string or null: of `cloaked`) |
| `nested` | array of strings | Directories that are repositories of their own; nothing in them is recorded here |
| `redacted` | array | Files of `@` that are absent on disk because you cannot read them: `path`, `redaction` (a [redaction](#redaction)) and `tier` (`redacted`, or for `unwritable` the file's own [tier](#tier)) |
| `conflicts` | array | Unresolved conflicts: `path`, `recorded_on` (string or null: the short change id of the parent, a merge, that recorded it with the same version; null if recorded on `@` itself) `conflict` (a [conflict](#conflict), or null for markers in the file), and `kept_edit` (optional, true: your own edit of a version you held before you lost access to its folder, kept when the folder was written back again; the recorded version is newer) |
| `hidden` | array of strings | Omitted when empty. Folders the working-copy change's diff did not compare, as in [`veil.diff/2`](#veildiff2): the server refuses their content |
| `not_recorded` | array of strings | Omitted when empty. Files the working copy holds in a folder you no longer have access to (a thin clone: the folder is kept as recorded, by id): never recorded and never touched |
| `renormalizable` | array of strings | Omitted when empty. Files that still hold their recorded version, but whose line endings `.veilattributes` would now convert: `vl renormalize` re-records them (changing `.veilattributes` alone never does) |

## `veil.log/2`

`vl log --json`: the snapshot graph, children before parents and newest
first among unrelated snapshots, as the text draws it. `-n` limits it.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.log/2` |
| `entries` | array of entries | The snapshots, in log order |
| `truncated` | bool | `-n` cut the log short (the text prints `(more snapshots elided)`) |

An entry:

| Field | Type | Meaning |
|---|---|---|
| `snapshot_id`, `snapshot_short` | string | The snapshot id and its short form |
| `change_id`, `change_short` | string | The change id and its short form |
| `root` | bool | The universal root, `root()`: its `author`, `timestamp` and `signature` are null |
| `current` | bool | The working copy of the current workspace (`@`) |
| `author` | string or null | Who made the change |
| `agent` | [attribution](#attribution) *(optional)* | The agent that produced the content (the `agent: …` line in the text); absent when none is recorded |
| `timestamp` | string or null | When this snapshot was made |
| `signature` | [signature](#signature) or null | Its signature |
| `workspaces` | array of strings | Workspaces whose working copy this is (`name@` in the text) |
| `tags` | array | Local tags pointing here: `name` |
| `remote_tags` | array of strings | Tags last seen on a remote, as `remote/tag` |
| `empty` | bool | The change makes no changes of its own |
| `conflicts` | array of strings | Paths that still have conflict markers (`×` and `(conflict)` in the text) |
| `embargo` | object or null | The embargo this merge introduced: `id` (string) and `released` (bool) |
| `description` | string or null | The full description |
| `parents` | array | The parents, first parent first: `snapshot_id`, `snapshot_short`, `change_short` (string or null) and `withheld` (bool: the parent is not in this repository; its `change_short` is then null) |
| `files` | array of strings *(optional)* | With `-S` or `-G`: the files that matched (every changed file with `--pickaxe-all`) |
| `not_searched` | array of [visibilities](#visibility) *(optional)* | With `--show-skipped`: this snapshot was not searched, because the versions `-S`/`-G` would read are sealed for these audiences |

With a filter (paths, `-r` excepted, `--author`, `--signed-by`, `-S`,
`-G`), the document has *(optional)* `search`: `searched` (number:
snapshots looked at), `skipped` (number: snapshots not searched because
what they change is sealed for you; listed in `entries` only with
`--show-skipped`) and `stopped` (bool: `--max-changes` ended the search).
`truncated` then means that `-n` stopped the search with snapshots left.

## `veil.diff/2`

`vl diff --json`, with `-r`, `--from`, `--to` and `--stat` as without it.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.diff/2` |
| `stat` | bool | `--stat` was given: every file's `content` is null |
| `files` | array of [file diffs](#file-diff) | The changed files, in path order |
| `renames_skipped` | bool *(optional)* | Present (and true) when inexact rename detection was skipped because of its limits (too many files): only exact renames are listed |
| `hidden` | array of strings *(optional)* | Folders not compared, each as its path and `/` (`/` for the root): in a thin clone, the server refuses their content (you no longer have access to them). Nothing inside them is listed. Absent when none |

## `veil.pr.diff/1`

`vl pr diff ID --json` shows the Hub's view of a PR revision or of the
change selected by `--change`. Older CLI builds labeled this result
`veil.diff/2` even though its lines are strings. Use the schema below
when consuming a PR diff.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.pr.diff/1` |
| `pr`, `revision` | string, number | PR id and revision number |
| `from`, `to` | string | Snapshot ids in the reader's view |
| `base`, `merge_bases` | string, array of strings | The comparison starts at `from`. The array contains that same id |
| `policy_version` | number | Accepted policy version used for the view |
| `work` | number *(optional)* | Work reported by the Hub for an ordinary PR diff |
| `stat` | bool | With `--stat`, every file's `content` is null |
| `files` | array | Changed files visible to the reader |
| `truncated` | bool | The response reached its file count limit |
| `renames_skipped` | bool *(optional)* | True when the Hub skipped inexact rename detection |
| `content_truncated` | bool *(optional)* | True when the Hub omitted content to stay within its response budget |

Each file has `path`, `status`, `old`, `new` and `content`. A rename or
copy also has `from` and `score`. An absent side is null. Each present
side has `kind`, `id`, `size`, `executable` and `sealed`.

For text, `content` has `binary: false` and a `hunks` array. Each hunk
has `old_start`, `old_lines`, `new_start`, `new_lines` and `lines`. Each
line is a string with a leading space for context, `+` for an addition
or `-` for a removal. The string includes the line break if present.

Check `binary`, `too_large` and `omitted` before reading `hunks`.
Binary content has `binary: true`. Sealed content also has
`hidden: "sealed"`. A text diff can instead have `binary: false` with
`too_large: true` for a large file or `omitted: true` for the response
budget. All of these cases omit `hunks`.

## `veil.show/2`

`vl show --json`: a snapshot's metadata and its diff against its parents.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.show/2` |
| `snapshot_id`, `snapshot_short` | string | The snapshot id and its short form |
| `change_id`, `change_short` | string | The change id and its short form |
| `root` | bool | The universal root (no signature) |
| `author` | string | Who made the change (empty for the root) |
| `timestamp` | string or null | When this snapshot was made |
| `signature` | [signature](#signature) or null | Its signature; null for the root |
| `parents` | array of [snapshot references](#snapshot-reference) | Its parents (the text lists them only for a merge) |
| `tags` | array of strings | Local tags pointing here |
| `embargo` | object or null | The embargo this merge introduced: `id` (string); `state`: `pending`, `staged` (released here, not pushed yet), `released` or `unknown` (no record of it here); `until` (string or null: when a `pending` embargo is released automatically; null for a manual release) |
| `conflicts` | array of strings | Paths that still have conflict markers |
| `description` | string or null | The full description |
| `agent` | [attribution](#attribution) *(optional)* | The agent that produced the content; absent when none is recorded |
| `abandoned` | string *(optional)* | This version is a recorded dead end (`vl attempt drop`), for this reason |
| `attempts` | array *(optional)* | The change's recorded dead ends, oldest first (`Discarded attempts` in the text); absent when there are none. Each: `snapshot_id`, `snapshot_short`, `reason` (string), `agent` ([attribution](#attribution), *optional*), `timestamp` (string or null), `files` (array of strings: what it changed against its own parents) and `missing` (bool, *optional*: present and true when only its id is here, after `vl gc` or before a fetch) |
| `diff` | object | The snapshot's changes: `stat` (bool), `files` (array of [file diffs](#file-diff)) and `hidden` (optional), as in [`veil.diff/2`](#veildiff2) |

### Attribution

Who produced a snapshot's content (repository format 10): plain text, seen
by exactly the people who see the change, and covered by its signature.

| Field | Type | Meaning |
|---|---|---|
| `agent` | string | The agent, e.g. `claude-code/2.3 opus-5.5` |
| `task` | string *(optional)* | Its task: an id or a title |
| `prompt` | string *(optional)* | A reference to its prompt (a URL, a transcript id, a digest) |
| `run` | string *(optional)* | The harness's run or session id |

## `veil.workspace.list/2`

`vl workspace list --json` (`vl ws list --json`).

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.workspace.list/2` |
| `workspaces` | array | By name: `name`; `current` (bool: the project directory is attached to it); `working_copy` (a [snapshot reference](#snapshot-reference)) |

## `veil.tag.list/2`

`vl tag list --json`.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.tag.list/2` |
| `tags` | array | Local tags, by name: `name`; `target` (a [snapshot reference](#snapshot-reference)); `kind` (`release` for an annotated tag, else `branch`); `annotation` (null for a plain tag, see below) |
| `remote_tags` | array | Tags as last seen on remotes: `name` (`remote/tag`) and `target` |

An `annotation` holds `id` (the hex object id), `kind` (`annotated`),
`tagger` (as recorded), `timestamp`, `message`, `signer`, `verified` and
`status`. The `message` field remains nullable for compatibility. Current
tags store a plain string, which can be empty. Only a valid signature
by a key a local ring knows sets `verified` to true. Then `signer` names
its owner. The `status` text gives the check result, for example
`good signature by …`, `unsigned` or `unverified (name mismatch)`.

## `veil.op.log/1`

`vl op log --json`: the operation log, newest first (merged branches
interleaved by time); `-n` (default 20) limits it. `vl op heads --json`
lists the heads of the log in the same shape.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.op.log/1` |
| `operations` | array | `op_id` and `op_short` (string: pass either to `vl op restore` or `vl undo --op`); `timestamp`; `user`; `description` (what the operation did); `workspace` (string, absent for repository-wide commands and operations written before format 6: the workspace the command was run for); `merges` (array of short operation ids, absent unless the operation merges concurrent ones) |

## `veil.checks/1`

`vl checks --json` lists the CI checks you may see on the requested
revision. Without `--rev`, it uses the Hub's default branch.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.checks/1` |
| `snapshot` | string | Snapshot id in your view of the project |
| `checks` | array | [Check results](#veilcheckspost1) without the per-document `schema` field. Empty when no checks are visible |

## `veil.checks.post/1`

`vl checks --name ci/test --state pass --json` records one result.
The check fields appear at the top level alongside `schema`.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.checks.post/1` |
| `snapshot` | string | Snapshot id in your view of the project |
| `name` | string | Check name |
| `state` | string | `pending`, `pass`, `fail` or `error` |
| `summary` | string *(optional)* | Summary, omitted when empty |
| `url` | string *(optional)* | Link to the check run |
| `log` | string *(optional)* | Log excerpt when available |
| `runner` | string | Name of the account that reported the result |
| `updated_at` | number | Update time in Unix milliseconds |

## `veil.tested/1`

`vl tested [BRANCH] --json` reports the branch's newest tested snapshot.
If the branch has no tested snapshot yet, the command fails with
[`veil.error/1`](#veilerror1).

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.tested/1` |
| `branch` | string | Requested branch (default `main`) |
| `snapshot` | string | Tested snapshot id in your view of the project |

## `veil.scan/1`

`vl scan --json`, and the CI gate `vl scan --policy-from FILE --json`.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.scan/1` |
| `mode` | string | `working_copy` (the repository's own policy), or `gate` (`--policy-from`: every file counts as public) |
| `policy_from` | string or null | The gate's trusted policy file, as given |
| `nested` | array of strings | Nested repositories, not scanned (`working_copy` only) |
| `files` | array | Files that contain secrets, or could not be read (`gate` only), in path order: `path`; `tier` (`public`, `cloaked`, `isolated`, or in a gate also `ignored`: the policy tier) and `scope` (string or null: of a cloaked tier); `protected` (bool: its tier keeps the secret out of public history; always false in a gate, as a Git checkout publishes every file); `findings` (array: `line`, `rule`, and `excerpt`, the scanner's redacted excerpt, never the secret); `error` (string or null: why the file could not be read, in a gate; it then has no findings and counts as exposed) |
| `exposed` | number | Files that would publish a secret (in a gate, unreadable files too) |
| `protected` | number | Cloaked or isolated files that contain secrets (`working_copy` only) |
| `clean` | bool | Nothing is exposed. False makes `vl scan` exit 1 |

## `veil.secret.list/1`

`vl secret list --json`: the names in this repository's local vault. Values
are never part of the document; `vl secret get NAME` prints one.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.secret.list/1` |
| `secrets` | array | By name: `name` (the environment variable `vl run` sets) |

`vl secret list --scope S --json` lists the live names of scope `S`'s team
vault (still never values). The document and its items gain these fields;
the local vault's document has none of them:

| Field | Type | Meaning |
|---|---|---|
| `scope` | string | The scope |
| `exposed_to` | object | Only with `--exposed-to`, which then keeps just the names that member could read: `member_id`; `name` (in the scope's ring); `current` (bool: still a member, so every entry is readable to them) |
| `secrets[].set_by` | string | Name, in the scope's ring, of the member who last set it |
| `secrets[].set_by_id` | string | Their member id |
| `secrets[].timestamp` | string | When (RFC 3339, UTC, the writer's clock) |
| `secrets[].timestamp_ms` | number | The same, in milliseconds since the epoch |
| `secrets[].generation` | number | Key generation the value is sealed under |
| `secrets[].stale_generation` | bool | Sealed under an old generation, after a revocation, by a writer whose key ring was out of date: the revoked member can read it. Set it again |

## `veil.secret.shares/1`

`vl secret shares --json`: the person-to-person secret shares you make and
receive on the project's server (an admin: every share of the project;
`docs/HUB.md` §13.17). Never a share's content. What is delivered to you on
the way is reported on standard error.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.secret.shares/1` |
| `shares` | array | By path, sharer and recipient: `path` (the secret file); `sharer`; `recipient`; `version` (moves on with every new version and at the end); `created_at`, `updated_at` (ms since the epoch, the server's clock); `unshared_at` (number or null: when the sharer ended it); `active` (bool: served to the recipient now); `paused` (string or null: why an unended share is not served, e.g. the sharer may no longer read the path) |

## `veil.secret.share/1`

`vl secret share PATH --with PERSON --json` and `vl secret unshare PATH
--from PERSON --json`: what was done.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.secret.share/1` |
| `action` | string | `shared` or `unshared` |
| `path` | string | The secret file |
| `recipient` | string | The person |
| `version` | number | The share's version now |
| `devices` | array of strings | Fingerprints of the recipient's confirmed devices this version is sealed for (empty for `unshared`) |
| `unconfirmed` | array of strings | Fingerprints of their listed devices nothing confirms: not sealed for (`--confirm` one after comparing it with them) |

## `veil.ls/2`

`vl ls --json`: the files of a snapshot with their [tier](#tier), and for
the working copy its local-only files.

```json
{"schema":"veil.ls/2","snapshot":{"snapshot_id":"ee72…02c8","snapshot_short":"ee720280",…},"working_copy":true,"all":false,
 "entries":[{"path":".netrc","dir":false,"tier":"isolated","scope":null,"recorded":false,"visibility":null,"size":21,"executable":false,"readable":true,"redaction":null,"quarantine":null},
            {"path":"ops/.env.keys","dir":false,"tier":"redacted","scope":"ops","recorded":true,"visibility":{"kind":"cloaked","scope":"ops"},"size":310,"executable":false,"readable":false,"redaction":{"reason":"no_key","message":"cloaked:ops; no key"},"quarantine":null}]}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.ls/2` |
| `snapshot` | [snapshot reference](#snapshot-reference) | The snapshot listed (`-r`, default `@`) |
| `working_copy` | bool | It is the working copy, just snapshotted: local-only files are listed too (false with `--no-snapshot`) |
| `all` | bool | `--all`: ignored paths are listed |
| `entries` | array | In tree order (depth first, by name within a directory), each: |
| `path` | string | The file (an ignored directory: the directory) |
| `dir` | bool | A directory listed as a whole, never descended into: an ignored one (`--all`), or a recorded one you no longer have access to (tier `redacted`, `kind` `dir`, reason `no_access`) |
| `tier` | string | Its [tier](#tier): `public`, `cloaked`, `embargoed`, `redacted`, `isolated`, `quarantined` or `ignored` |
| `scope` | string or null | The scope of a cloaked file (also when `redacted`) |
| `recorded` | bool | In the snapshot; false for local-only files |
| `visibility` | [visibility](#visibility) or null | The recorded entry's label; null when not recorded |
| `size` | number or null | Bytes: the recorded size, or the size on disk of a local-only file; null for a directory |
| `executable` | bool | The executable bit (`*` in the text) |
| `readable` | bool | You can read the content (for a local-only file: it is on disk) |
| `redaction` | [redaction](#redaction) or null | Why a `redacted` file cannot be read. Never content |
| `quarantine` | object or null | A `quarantined` file: `rule` (string), `line` (number) and `state` (`never_recorded`, or `held_back`: history keeps the previous, recorded version) |
| `conflict` | [conflict](#conflict) or null | An unresolved conflict (`conflict: 2 sides` in the text); `tier`, `scope`, `visibility`, `size` and `executable` are those of the file with markers you are shown, `readable` says whether you can read every side |
| `kind` | string | `file`, `symlink` (repository format 5), `conflict`, or `dir` (a directory listed whole: see `dir`) |
| `target` | string or null | A symlink's target (`PATH -> TARGET` in the text, escaped), when you can read it; null for a redacted link (its target is sealed content), a local-only link, and anything but a symlink. `size` is the target's length |

## `veil.resolve.list/2`

`vl resolve --list --json` (also `vl resolve --json`): the unresolved
conflicts of a snapshot (`-r`, default `@`).

```json
{"schema":"veil.resolve.list/2","snapshot":{"snapshot_id":"ee72…02c8",…},
 "conflicts":[{"path":"src/app.rs","conflict":{"sides":2,"bases":1,"versions":[{"role":"side","number":1,"visibility":{"kind":"public","scope":null},"readable":true},…],"redacted":false,"unreadable_side":false}}]}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.resolve.list/2` |
| `snapshot` | [snapshot reference](#snapshot-reference) | The snapshot listed |
| `conflicts` | array | In path order: `path`, and `conflict` (a [conflict](#conflict); null for a conflict recorded as markers in the file, or a file moved aside by a file/directory conflict) |

## `veil.split/2`

`vl split … --json`: the change was split, as one operation (`vl undo`
takes it back). Also the result of the `split` method of
[`vl serve --local`](json-rpc.md).

```json
{"schema":"veil.split/2","first":{"snapshot_id":"ebef…","change_short":"vulponvr","description":"part one",…},
 "second":{"snapshot_id":"4985…","change_short":"xzolylpw",…},
 "chosen":[{"path":"src/config.rs","whole":false,"hunks":["1","3.2"]},{"path":"README.md","whole":true,"hunks":[]}],
 "operation":{"op_id":"9135…","op_short":"9135cd1c"}}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.split/2` |
| `first` | [snapshot reference](#snapshot-reference) | The new change holding what was chosen, on the original's parents (a new change id) |
| `second` | [snapshot reference](#snapshot-reference) | The change that was split, now holding the rest, on top of `first`: the same change id and description, and exactly the same files as before |
| `chosen` | array | What went into `first`, in `vl diff` order: `path`; `whole` (bool: the file's whole change, or a file that can only move whole); `hunks` (array of strings, empty when `whole`: `"N"` for hunk N as `vl diff --json` lists it, from 1, `"N.M"` for the M-th edit of hunk N, `"mode"` for the executable-bit change) |
| `operation` | object | The head of the operation log afterwards: `op_id`, `op_short` |

**Choosing without a terminal.** `--hunks PATH:LIST` names hunks as in
`hunks` above (`src/config.rs:1,3.2,mode`); `--plan FILE` (`-` for standard
input) takes a plan document, whose paths are relative to the repository
root:

```json
{"schema":"veil.plan/1","files":[{"path":"src/config.rs","hunks":[1,"3.2"]},{"path":"docs"}]}
```

`schema` is optional; `files` lists `path` (a file, or a directory for
everything under it) and `hunks` (numbers or strings as above; leave it
out for the whole file). Unknown fields are refused. A path, hunk or edit
the change does not have is an error, so nothing is ever split differently
from what was asked.

## `veil.squash/2`

`vl squash … --json`: what moved, as one operation. Also the result of the
`squash` method of [`vl serve --local`](json-rpc.md).

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.squash/2` |
| `destination` | [snapshot reference](#snapshot-reference) | The destination (the parent, or `--into`) with what moved |
| `source` | [snapshot reference](#snapshot-reference) or null | The source with what stayed (its change id and description); null when everything moved and it was abandoned |
| `source_abandoned` | bool | Everything moved: the source was abandoned and its description joined to the destination's |
| `moved` | array | What moved, as `chosen` in [`veil.split/2`](#veilsplit2) (every changed file, `whole`, for a squash of the whole change) |
| `operation` | object | The head of the operation log afterwards: `op_id`, `op_short` |

## `veil.blame/2`

`vl blame --json` (also `vl annotate`): who introduced each line of a file,
reading every version as you may see it. A version you cannot read is never
guessed through: lines whose history is sealed for you are unattributed.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.blame/2` |
| `path` | string | The file |
| `rev` | [snapshot reference](#snapshot-reference) | The snapshot whose version is annotated (`-r`) |
| `public` | bool | `--public`: annotated as a public mirror sees the history: no secret files, and nothing an unreleased embargo withholds (`vl blame --public` refuses a revision that such an embargo withholds, since a public mirror does not have it) |
| `coarse` | bool | Some two versions differed too much to compare line by line: their differing middle is attributed whole |
| `stopped` | string or null | `max_changes` (`--max-changes` was reached) or `budget` (the work budget was spent); null when the walk finished |
| `visited` | number | Snapshot visits of the walk |
| `unattributed` | number | Lines with no change |
| `lines` | array of lines | One per line (of `-L START,END` only, if given) |
| `changes` | array of [snapshot references](#snapshot-reference) | Every change a line is attributed to, once, newest first  |

A line:

| Field | Type | Meaning |
|---|---|---|
| `line` | number | Its number, from 1 |
| `text` | string | The line, without its line break |
| `change`, `change_short` | string or null | The change that introduced it |
| `snapshot` | string or null | That change's snapshot id |
| `path` | string or null | The file's path there (another name with `--follow`) |
| `author` | string or null | That change's author: a claim, written by whoever made the snapshot |
| `timestamp` | string or null | When that snapshot was made |
| `unattributed` | object or null | Why there is no change: `reason` (`sealed`: the history it would move into is sealed for you; `max_changes`; `budget`) and `sealed_for` ([visibility](#visibility) or null: with `sealed`, for whom) |

## `veil.grep/2`

`vl grep --json`: the matches of a pattern in the files of a snapshot
(`-r`, default `@`, which the command snapshots first). It never searches
the working copy's local-only files (isolated, quarantined, ignored): they
are in no snapshot, and are not counted either. `-l`, `-c` and `-n` change
the text only; the document always lists every match.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.grep/2` |
| `rev` | [snapshot reference](#snapshot-reference) | The snapshot searched |
| `matches` | array | Every matching line, by path then line: `path`, `line` (number, from 1), `text` (the line without its break, cut at 1 MiB), `truncated` (bool: it was cut) and `tier` (below) |
| `files` | array | Every file with a match: `path`, `tier`, `scope` (string or null: of a cloaked file), `count` (number: matching lines, up to `--max-count`), `binary` (bool: its lines are not listed unless `-a`) and `conflict` (bool: an unresolved conflict, searched as the file with markers you are shown) |
| `skipped` | object | What was not searched: `sealed` (files you cannot read), `binary` (binary files that matched, lines not listed), `too_large` (files over 256 MiB), and `hidden_folders` (folders you no longer have access to, in a thin clone; absent when none) |
| `searched` | number | Files of the snapshot considered |

`tier` is `public`, `cloaked` (a sealed secret file, and you hold the
key) or `embargoed` (an unreleased embargo withholds this version).
Members see newer content there.

The exit status is 0 when something matched and 1 when nothing did, with
the document printed either way.

## `veil.search/1`

`vl search --json`: the server's answer to a ranked search
(`GET /v1/projects/{p}/q/search`, `docs/HUB.md` §13.23), as it sent it. It
holds only what you may see: counts, scores and pages are computed over the
files you may read and nothing else.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.search/1` |
| `kind` | string | `code` (content at a branch tip) or `path` (file names over all of the project's history, `--path`) |
| `rev` | string | The branch searched |
| `snapshot_id` | string | Your id of the snapshot whose files were searched (the branch tip the index covers) |
| `tip_id` | string | Your id of the branch's tip now |
| `behind` | bool | The index has not caught up with the tip yet (it is being brought up to date): `snapshot_id` (or, for `path`, the history walked) is older than `tip_id` |
| `query` | string | The words searched for |
| `files` | number | Files that matched, among those read |
| `complete` | bool | Every candidate was read (false: the search hit its bounds, and `files` counts the ones read) |
| `results` | array | The best matches, best first. `code`: `path`, `score`, `size`, `matches` (matching lines), `lines` (the first few: `line`, from 1, and `text`). `path`: `path`, `score`, `at_rev` (bool: the file is at the branch tip) |
| `truncated` | bool | There are more results |
| `next` | string or null | The cursor of the next page |
| `policy_version` | number | The accepted policy the answer was computed under |
| `work` | number | Files (or names) the server read for it |

The exit status is 0 when something matched and 1 when nothing did, with
the document printed either way.

## `veil.health/1`

`vl stats --json`: the server's answer to `GET /v1/projects/{p}/health`
(`docs/HUB.md` §13.25), as it sent it, for the project's admins only. The
counts are this server's, for this project only; nothing in it names a
person, a device, a path or another project.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.health/1` |
| `project` | string | The project |
| `server_started_ms` | number | When the server that answered started (unix milliseconds): its counts start then |
| `since_start` | object | The counts since then (below) |
| `last_minute` | object | The counts of the last whole minute |
| `derive` | object | `branches` (the project's branches) and `branches_behind` (those whose derived history is not at their tip yet) |

The counts:

| Field | Type | Meaning |
|---|---|---|
| `requests` | number | Requests that named the project |
| `rate_limited` | number | Refused for their device's or address's rate (`429`) |
| `busy` | number | Refused `busy` (`503`): shed under load, or the database busy |
| `timeouts` | number | Request bodies that arrived too slowly (`408`) |
| `tips_hits`, `tips_misses` | number | Branch tips answered from the server's cache, or read |
| `permission_hits`, `permission_misses` | number | Permissions answered from the server's cache, or read |

## `veil.duplicate/2`

`vl duplicate --json` and `vl cherry-pick --json` report the copies made
as one operation. Use `vl show` with an id to read the description.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.duplicate/2` |
| `duplicates` | array | One per copy, parents before children (for cherry-pick, in the order applied) |
| `working_copy` | object | Cherry-pick only: where `@` is now (`snapshot_id`, `change_id`) |
| `tags_advanced` | array of strings | Cherry-pick only, omitted when empty: the tags at `@-` that moved to the last copy |
| `operation` | object | The head of the operation log afterwards: `op_id`, `op_short` |

A copy:

| Field | Type | Meaning |
|---|---|---|
| `source` | object | The change copied: `snapshot_id`, `change_id` (reverse hex) |
| `duplicate` | object | The new change: `snapshot_id`, `change_id` |
| `conflicts` | array of strings | Paths that conflicted while applying the change (recorded in the copy) |
| `renames` | array | Renames the copy followed: `from`, `to`, `score` (similarity in percent), `how` (`followed`, `both`, `rename/delete` or `rename/rename`), `other` (string, rename/rename only: the other side's name) and `sealed` (string, omitted when public: the audience the file stays sealed for at its new path) |

## `veil.attr-check/1`

`vl attr check PATH… --json`: the attributes that apply to each path, read
from the working copy's `.veilattributes` files and the device-local
`.veil/local/attributes` (as `git check-attr -a`), and what Veil does with
them. The paths need not exist.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.attr-check/1` |
| `paths` | array | One per path asked about, in order (below) |
| `warnings` | array of strings | Problems with the attributes files (unreadable, larger than 1 MiB, an ignored line) and with this device's driver configuration |

A path:

| Field | Type | Meaning |
|---|---|---|
| `path` | string | The repository path |
| `attributes` | array | Every attribute assigned to it, by name: `name`, `state` (`set`, `unset`, `value` or `unspecified`: reset with `!name`) and `value` (string or null: of `value`). Macros appear expanded (`binary` also lists `diff`, `merge` and `text` unset) |
| `line_endings` | string | `none`, `text-lf`, `text-crlf`, `auto-lf` or `auto-crlf`: what recording (CRLF → LF) and checkout (`-crlf`: LF → CRLF) do; `auto` only for content that looks like text |
| `diff` | string | `text`, `binary`, `driver NAME`, or `text (driver NAME is not defined on this device)` |
| `merge` | string | `text`, `binary`, `union`, `driver NAME`, or `text (driver NAME is not defined on this device)` |
| `unsupported` | array | Assigned attributes Veil does not act on: `name` and `note` (why: `filter`, `ident`, `working-tree-encoding`, `export-ignore`, `linguist-*`, …) |

## `veil.error/1`

Printed instead of a command's document when it fails (see
[Exit status and errors](#exit-status-and-errors)).

```json
{"schema":"veil.error/1","error":{"message":"revision 'nosuch' not found","hint":null}}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `veil.error/1` |
| `error` | object | `message` (string: what standard error shows after `error:`, unescaped) and `hint` (string or null: the `hint:` that follows it, if any) |

---

[All commands](README.md) · [User guide](../guide/getting-started.md)
