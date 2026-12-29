#!/usr/bin/env bash
# Generate a golden fixture set with a given `vl` binary.
#
#   generate.sh <path/to/vl> <output-dir> [<previous-fixture-set>]
#
# Every repository format must have a fixture set produced by the release
# that introduced it (see docs/FORMAT.md, "Compatibility fixtures"). Never
# regenerate an existing set: it records what that release wrote.
#
# Build a debug vl and the matching core_format test executable (see README.md).
# alice/ contains packed and loose objects, a rotated team ring, embargoes,
# secret files, a vault and working-copy state. It pushes to team-remote/
# and public-mirror/ through debug-only path remotes. The ignored writers add
# links, link-conflict, v5.0 and team-release (5), a rule-fixture ring (7)
# and two unmerged operation heads (6, always last).
#
# With a predecessor, Dave uses its Carol identity and receives a team grant.
# upgraded/ holds copies of Alice and the team remote after upgrade unless
# vl refuses the old encryption.
set -euo pipefail
export VEIL_TEST_PATH_REMOTES=1 VEIL_GC_AUTO=0 NO_COLOR=1
unset VEIL_AGENT VEIL_AGENT_TASK VEIL_AGENT_PROMPT VEIL_AGENT_RUN

VL=$(realpath "$1")
FORMAT=$("$VL" --version | sed -n 's/^repository format: //p')
[[ $FORMAT =~ ^[0-9]+$ ]] || { echo "cannot determine the repository format of $VL" >&2; exit 1; }
source_dir=${3:-}
source_dir=${source_dir%/}
if [ "$FORMAT" -ge 5 ] || [ -f "$source_dir.json.zst" ]; then
    : "${VEIL_FIXTURE_EXTRAS:?set VEIL_FIXTURE_EXTRAS to the core_format test binary}"
    EXTRAS=$(realpath "$VEIL_FIXTURE_EXTRAS")
    WRITERS=$("$EXTRAS" --ignored --list)
    for version in 5 6 7; do
        if [ "$FORMAT" -ge "$version" ]; then
            grep -Fxq "format_compat::write_format_${version}_extras: test" <<<"$WRITERS" || {
                echo "missing format $version fixture writer in $EXTRAS" >&2
                exit 1
            }
        fi
    done
fi

OUT=${2%/}
if [ -e "$OUT/alice" ] || [ -e "$OUT.json.zst" ]; then
    echo "refusing to overwrite $OUT" >&2
    exit 1
fi
mkdir -p "$OUT"
OUT=$(realpath "$OUT")

# Even a dry run must only open a private copy of the historical fixture.
PREV=
upgrade_previous=false
if [ -n "$source_dir" ]; then
    PREV=$(mktemp -d "$OUT/.previous.XXXXXXXX")
    trap 'rm -rf -- "$PREV"' EXIT
    for part in alice team-remote home-alice home-bob home-carol; do
        if [ -d "$source_dir/$part" ]; then
            cp -R "$source_dir/$part" "$PREV/"
        fi
    done
    if [ -f "$source_dir.json.zst" ]; then
        grep -Fxq "fixture_archive::unpack_predecessor: test" <<<"$WRITERS" || {
            echo "missing archive reader in $EXTRAS" >&2
            exit 1
        }
        VEIL_FIXTURE_ARCHIVE="$source_dir.json.zst" VEIL_FIXTURE_DIR="$PREV" \
            "$EXTRAS" --ignored --exact fixture_archive::unpack_predecessor
    fi
    for file in alice/.veil/repo.json home-alice/identity.json home-carol/identity.json; do
        test -s "$PREV/$file" || { echo "previous set $source_dir lacks $file" >&2; exit 1; }
    done
    if dry_run=$(VEIL_HOME="$PREV/home-alice" VEIL_USER=alice "$VL" -R "$PREV/alice" upgrade --dry-run 2>&1); then
        upgrade_previous=true
    else
        case "$dry_run" in
            *"Would upgrade this repository from format "[67]" to format "*"The upgrade would be refused: it would have to rewrite the whole history"*)
                echo "skipping upgraded/ because the previous set uses removed encryption" >&2 ;;
            *) echo "$dry_run" >&2; exit 1 ;;
        esac
    fi
fi

as() { # as <user> <args…>   (runs vl in alice/ as that user)
    local who=$1
    shift
    VEIL_HOME="$OUT/home-$who" VEIL_USER=$who "$VL" -R "$OUT/alice" "$@"
}
pubkey() { VEIL_HOME="$OUT/home-$1" VEIL_USER=$1 "$VL" identity show | awk '/^public key/ {print $3}'; }

mkdir -p "$OUT/alice"
cd "$OUT/alice"
BOB=$(pubkey bob)
CAROL=$(pubkey carol)

printf 'Fixture project\n' > README.md
as alice init "$OUT/alice" >/dev/null 2>&1

mkdir -p src/util bin secrets docs
printf 'fn main() {\n    println!("v1");\n}\n' > src/main.rs
printf 'pub fn shout(s: &str) -> String {\n    s.to_uppercase()\n}\n' > src/util/strings.rs
printf '#!/bin/sh\necho run\n' > bin/run.sh
chmod +x bin/run.sh
printf 'team-only notes v1\n' > secrets/.env.notes
for i in $(seq 1 200); do echo "line $i of a long document that compresses well"; done > docs/big.txt
printf 'DB_PASSWORD=fixture-not-a-secret-1234\n' > .env
as alice cloak secrets/.env.notes --scope team >/dev/null
as alice commit -m "initial import" >/dev/null
as alice tag set main -r @- >/dev/null

# Ring: grant bob, grant and revoke carol (generation 1), rotate (generation 2).
as alice scope grant team "$BOB" --name bob >/dev/null
as alice scope grant team "$CAROL" --name carol >/dev/null
if [ -n "$PREV" ]; then
    mkdir -p "$OUT/home-dave"
    cp "$PREV/home-carol/identity.json" "$OUT/home-dave/identity.json"
    DAVE=$(pubkey dave)
    as alice scope grant team "$DAVE" --name dave >/dev/null
fi
as alice scope revoke team "$CAROL" >/dev/null
as alice scope rotate team >/dev/null

# Second commit: new versions (delta candidates), sealed under the new generation.
for i in $(seq 1 200); do echo "line $i of a long document that compresses well (rev 2)"; done > docs/big.txt
printf 'team-only notes v2\n' > secrets/.env.notes
printf 'fn main() {\n    println!("v2");\n}\n' > src/main.rs
as alice commit -m "second: edit docs and notes" >/dev/null
as alice tag set main -r @- >/dev/null

# An abandoned experiment, then pack everything: the experiment stays in
# the pack as gc-pending (grace period), and old operations are pruned.
printf 'experiment\n' > experiment.txt
as alice commit -m "experiment (abandoned)" >/dev/null
as alice abandon @- >/dev/null
as alice gc --keep-ops-days 0 >/dev/null
test -s "$OUT/alice/.veil/objects/gc/pending"
test -s "$OUT/alice/.veil/ops_pruned"

# Released embargo.
as alice ws new fix-a -r main >/dev/null
printf 'pub fn fix_a() {}\n' | as alice ws write fix-a src/fix_a.rs >/dev/null
as alice merge fix-a@ --into main --embargo -m "Fix A (released)" >/dev/null
EA=$(as alice embargo list | awk '/manual release/ {print $1}' | head -1)
as alice embargo release "$EA" --yes >/dev/null  # vl ≥ 1.0 asks without --yes

# Loose objects after the pack.
printf 'fn main() {\n    println!("v3");\n}\n' > src/main.rs
as alice commit -m "third: loose objects" >/dev/null
as alice tag set main -r @- >/dev/null

# Format 4 on: first-class conflicts. A merge of two lines that edit the
# same lines of a public file and of a sealed secret one records conflict
# entries (one side of the secret sealed under the new generation);
# the public one is resolved with `vl resolve --theirs`, the secret one
# stays unresolved at the tag `conflicted`.
if "$VL" resolve --help >/dev/null 2>&1; then
    as alice ws new side-a -r main >/dev/null
    as alice ws new side-b -r main >/dev/null
    printf 'pub fn shout(s: &str) -> String {\n    s.to_uppercase() + "!"\n}\n' | as alice ws write side-a src/util/strings.rs >/dev/null
    printf 'team-only notes (side a)\n' | as alice ws write side-a secrets/.env.notes >/dev/null
    printf 'pub fn shout(s: &str) -> String {\n    s.to_ascii_uppercase()\n}\n' | as alice ws write side-b src/util/strings.rs >/dev/null
    printf 'team-only notes (side b)\n' | as alice ws write side-b secrets/.env.notes >/dev/null
    as alice new side-a@ side-b@ -m "conflicted merge" >/dev/null 2>&1
    as alice resolve src/util/strings.rs --theirs >/dev/null
    as alice commit -m "keep side b's strings.rs" >/dev/null
    as alice tag set conflicted -r @- >/dev/null
    as alice new main >/dev/null
fi

# Format 5 on: links and annotated tags (see the header).
if [ "$FORMAT" -ge 5 ]; then
    VEIL_FIXTURE_DIR="$OUT" "$EXTRAS" --ignored --exact format_compat::write_format_5_extras
    as alice tag verify v5.0 >/dev/null
    as alice tag verify team-release >/dev/null
fi

# Unreleased embargo with a deadline far in the future.
as alice ws new fix-b -r main >/dev/null
printf 'pub fn fix_b() {}\n' | as alice ws write fix-b src/fix_b.rs >/dev/null
as alice merge fix-b@ --into main --embargo --until 2099-01-01 -m "Fix B (embargoed)" >/dev/null

# Format 7 on: a ring of format 4 (an invite, shares by members, a member's
# removal of their own device), pushed with the rest.
if [ "$FORMAT" -ge 7 ]; then
    VEIL_FIXTURE_DIR="$OUT" "$EXTRAS" --ignored --exact format_compat::write_format_7_extras
    test -s "$OUT/alice/.veil/meta/keyrings/rule-fixture.json"
fi

# Format 10 on: a change made by an agent (its attribution from vl's own
# environment) with a recorded attempt (`vl attempt drop`), at the tag
# `agent-work`, pushed with the rest.
if [ "$FORMAT" -ge 10 ]; then
    # On the released fix: `main` builds on the unreleased embargo, which
    # keeps it from the remotes.
    as alice new fix-a@ >/dev/null
    printf 'fn hold_lease() { /* deadlocks */ }\n' > src/lease.rs
    VEIL_AGENT="fixture-agent/1.0" VEIL_AGENT_TASK="lease fix" VEIL_AGENT_RUN="run-10" \
        as alice attempt drop --reason "deadlocks holding the lease across memo_tips" >/dev/null
    printf 'fn take_lease() {}\n' > src/lease.rs
    VEIL_AGENT="fixture-agent/1.0" VEIL_AGENT_TASK="lease fix" VEIL_AGENT_RUN="run-10" \
        as alice commit -m "lease, second try" >/dev/null
    as alice tag set agent-work -r @- >/dev/null
fi

# A tag and a vault secret.
as alice tag set team-only -r fix-a@ >/dev/null
as alice secret set API_TOKEN fixture-value >/dev/null

as alice remote add origin ../team-remote >/dev/null
as alice remote add mirror ../public-mirror --public >/dev/null
as alice push origin >/dev/null
as alice push mirror >/dev/null

# A lock file must not be left behind; the pointer and caches are kept.
test ! -e "$OUT/alice/.veil/lock"
as alice log > "$OUT/alice-log.txt"

# Format 6 on: concurrent operations, last (any later command would merge
# the two heads they leave).
if [ "$FORMAT" -ge 6 ]; then
    VEIL_FIXTURE_DIR="$OUT" "$EXTRAS" --ignored --exact format_compat::write_format_6_extras
    heads=("$OUT/alice/.veil/op_heads/"*)
    test "${#heads[@]}" -eq 2
fi

if [ "$upgrade_previous" = true ]; then
    U="$OUT/upgraded"
    mkdir "$U"
    for part in alice team-remote home-alice home-bob home-carol; do
        mv "$PREV/$part" "$U/$part"
    done
    up() { # up <user> <args…>   (runs vl in upgraded/alice as that user)
        local who=$1
        shift
        VEIL_HOME="$U/home-$who" VEIL_USER=$who "$VL" -R "$U/alice" "$@"
    }
    VEIL_HOME="$U/home-alice" VEIL_USER=alice "$VL" -R "$U/team-remote" upgrade >/dev/null
    up alice upgrade >/dev/null
    # The format-10 set ends on agent-work, on a different line from main.
    up alice new main >/dev/null
    printf 'team-only notes v3 (after the upgrade)\n' > "$U/alice/secrets/.env.notes"
    printf 'after the upgrade\n' > "$U/alice/UPGRADED.md"
    up alice commit -m "fourth: after the upgrade" >/dev/null
    up alice tag set main -r @- >/dev/null
    # Only `main`: the format-6 set's extras amend `links` after its push,
    # so its other tags differ from its remote. From the format-8 set on,
    # `main` builds on the unreleased embargo: the push withholds it (and
    # says so), and the commit stays in alice/ only.
    pushed=$(up alice push origin --tag main 2>&1) || case "$pushed" in
        *"unreleased embargo"*) ;;
        *) echo "$pushed" >&2; exit 1 ;;
    esac
    test ! -e "$U/alice/.veil/lock"
    test ! -e "$U/alice/.veil/upgrade.json"
fi
"$VL" --version > "$OUT/VERSION"
echo "fixture written to $OUT"
