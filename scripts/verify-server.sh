#!/bin/bash
# Verify the Veil server (crates/veil-server) against real services in
# Docker containers (shared between runs by default; see below):
#   PostgreSQL 17, YugabyteDB 2025.2 (Apache-2.0 core image) and MinIO.
#
# Steps: the migrations, once per database; the server's unit tests and
# clippy; the container test suite
# (`--features containers`) on PostgreSQL + MinIO and on YugabyteDB + MinIO,
# then the concurrency tests under load (several copies of the test binary
# at once, as the veil-review skill's lens 3 asks).
#
# Usage: scripts/verify-server.sh            (from anywhere in the repository)
# Kept out of verify-fast.sh, which must stay fast and need no Docker.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only

# docker, or through the docker group when this login session lacks it.
D() {
  local limit=()
  if [[ -n "${PROBE_LIMIT:-}" ]]; then limit=(timeout --kill-after=3 "$PROBE_LIMIT"); fi
  if "${limit[@]}" docker info >/dev/null 2>&1; then
    "${limit[@]}" docker "$@"
  else
    "${limit[@]}" sg docker -c "docker $(printf '%q ' "$@")"
  fi
}

# By default the three services are long-lived containers shared by every
# run on this machine (`veil-shared-*`): each run creates its own databases
# and buckets in them and drops them at the end, and an idle shared
# YugabyteDB container is recreated fresh (~6 s with --ui=false) so catalog
# and dropped-table bloat never accumulates across runs (BUG-2632).
# VEIL_VERIFY_FRESH=1 starts private containers for this run instead, and
# removes them afterwards.
PG_IMAGE=postgres:17-alpine
YB_IMAGE=yugabytedb/yugabyte:2025.2.8.1-b8
# MinIO no longer publishes images on Docker Hub; this is the MinIO server
# binary as Bitnami last packaged it.
S3_IMAGE=bitnamilegacy/minio:latest
RUN=$$
LOGS=${TMPDIR:-/tmp}/veil-server-verify-$RUN
mkdir -p "$LOGS" || exit 1
# The tests' temporary files go in a short directory of this run's own, on
# disk: a worktree's TMPDIR made the daemons' socket paths longer than
# SUN_LEN (108 bytes) and failed the socket tests in every T3 worktree.
# Removed at the end; the logs above stay.
mkdir -p "$HOME/.vt"
VT=$(mktemp -d "$HOME/.vt/XXXXXX") || exit 1
export TMPDIR="$VT"
if [ "${VEIL_VERIFY_FRESH:-0}" = 1 ]; then
  TAG=veil-verify-$RUN SHARED=0
else
  TAG=veil-shared SHARED=1
fi
PG=$TAG-pg YB=$TAG-yb S3=$TAG-minio
PG_DB=veil YB_DB=yugabyte
PG_CLAIMED=0 YB_CLAIMED=0
# YugabyteDB is supported in v1 and runs by default; VEIL_VERIFY_YB=0 skips it.
WITH_YB=${VEIL_VERIFY_YB:-1}
YB_STARTED_NOW=0

ysql() { D exec "$YB" sh -c "bin/ysqlsh -h \$(hostname -i) -c \"$1\""; }
ysql_at() { D exec "$YB" sh -c "bin/ysqlsh -h \$(hostname -i) -tAc \"$1\""; }
# Databases the tests create themselves start with this run's prefix.
export VEIL_TEST_DB_PREFIX=r${RUN}x
# Buckets each run makes in the shared MinIO, named after its pid. MinIO keeps
# one directory per object, so buckets left behind fill the disk's inodes
# (all 244 million, 2026-11-08): each run removes its own, and the next run
# removes those of runs that died first.
BUCKETS="veil-pg veil-yb veil-load-pg veil-load-yb"
remove_buckets() { # names in the shared MinIO's data directory
  [ $# -gt 0 ] && D exec "$S3" sh -c 'cd /bitnami/minio/data && for b; do case "$b" in ""|.*|*/*) continue;; esac; rm -rf -- "$b" ".minio.sys/buckets/$b"; done' sh "$@" >/dev/null 2>&1
}
kill_vt_orphans() { # detached children (`vl share-keys`, `vl daemon`) left under this run's TMPDIR=$VT
  case "$VT" in "$HOME"/.vt/??????) ;; *) return 0 ;; esac
  python3 - "$VT" "$$" <<'PY' 2>/dev/null
import os, signal, sys
vt, me = b'TMPDIR=' + sys.argv[1].encode(), int(sys.argv[2])
for e in os.listdir('/proc'):
    if not e.isdigit() or int(e) in (me, os.getpid()): continue
    try:
        env = open(f'/proc/{e}/environ', 'rb').read().split(b'\0')
        if vt in env:
            os.kill(int(e), signal.SIGTERM)
    except Exception:
        pass
PY
}

# Match only names generated here and by server_hub/support.rs (unique
# appends a hex counter and eight random hex digits). Check again in Bash
# before using a catalog value as an unquoted SQL identifier.
run_db='^veil_run_([1-9][0-9]*)$'
test_db='^r([1-9][0-9]*)xveil_(epochs|index|own_store)_[0-9a-f]{9,}$'
drop_run_databases() { # engine, own or stale
  local engine=$1 which=$2 db pid q
  q="SELECT datname FROM pg_database WHERE datname ~ '$run_db' OR datname ~ '$test_db'"
  local list=() drop=()
  if [ "$engine" = pg ]; then
    list=(D exec "$PG" psql -U veil -d veil -tAc)
    drop=(D exec "$PG" psql -U veil -d veil -c)
  else
    list=(ysql_at)
    drop=(ysql)
  fi
  while IFS= read -r db; do
    [[ "$db" =~ $run_db || "$db" =~ $test_db ]] || continue
    pid=${BASH_REMATCH[1]}
    if [ "$which" = own ]; then
      [ "$pid" = "$RUN" ] || continue
    else
      [ ! -d "/proc/$pid" ] || continue
    fi
    "${drop[@]}" "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1
  done < <("${list[@]}" "$q" 2>/dev/null)
}

cleanup() {
  kill_vt_orphans
  case "$VT" in "$HOME"/.vt/??????) rm -rf -- "$VT" 2>/dev/null ;; esac
  if [ $SHARED = 1 ]; then
    if [ "$PG_CLAIMED" = 1 ]; then
      remove_buckets $(for k in $BUCKETS; do echo "$k-$RUN"; done)
      drop_run_databases pg own
    fi
    if [ "$YB_CLAIMED" = 1 ]; then
      drop_run_databases yb own
    fi
  else
    D rm -fv "$PG" "$YB" "$S3" >/dev/null 2>&1
  fi
}
trap cleanup EXIT

port() { D port "$1" "$2" | head -1 | sed 's/.*://'; }
running() { [ "$(D inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

lift_yb_tablet_limit() {
  # yugabyted (2025.2) sets enforce_tablet_replica_limits=true on the master after
  # the flags above, and a runtime flag is lost when the container restarts: with
  # the limit on, a 3 GiB tserver may hold 438 tablets, three or four of the test
  # databases, and every later CREATE TABLE fails (2026-11-12, after a reboot).
  # Set it at each start; it is idempotent.
  D exec "$YB" sh -c 'H=$(hostname -i); bin/yb-ts-cli --server_address=$H:7100 set_flag --force enforce_tablet_replica_limits false && bin/yb-ts-cli --server_address=$H:7100 set_flag --force tablet_replicas_per_gib_limit 100000' >/dev/null 2>&1 || echo "warning: could not lift YugabyteDB's tablet limit" >&2
}

start_yb() {
  D rm -fv "$YB" >/dev/null 2>&1
  # Memory capped, one tablet per table, no tablet-count limit: a long-lived
  # YugabyteDB otherwise grows toward most of the
  # machine's memory (8 GB seen) while agents build beside it.
  # A one-node database needs no YSQL operation lease; on a busy machine its
  # renewal comes late, and YugabyteDB then kills every connection and
  # restarts (seen on 8-vCPU Boat machines: 370 of 425 tests failed).
  # --ui=false turns off the web UI's `system.metrics` tablet, which otherwise
  # accumulates ~900 MB of SST/WAL even when idle (BUG-2632).
  D run -d --name "$YB" -p 127.0.0.1::5433 "$YB_IMAGE" bin/yugabyted start --background=false --ui=false \
    --tserver_flags=yb_enable_read_committed_isolation=true,memory_limit_hard_bytes=3221225472,ysql_num_shards_per_tserver=1,enable_ysql_operation_lease=false \
    --master_flags=memory_limit_hard_bytes=1073741824,enforce_tablet_replica_limits=false,enable_ysql_operation_lease=false >/dev/null || return 1
  ready_yb
}

wait_for() { # service, seconds, delay, probe...
  local name=$1 end=$((SECONDS + $2)) delay=$3
  shift 3
  while (( SECONDS < end )); do
    PROBE_LIMIT=5 "$@" >/dev/null 2>&1 && return 0
    sleep "$delay"
  done
  echo "$name did not become ready" >&2
  return 1
}

ready_yb() {
  YB_PORT=$(port "$YB" 5433)
  [[ "$YB_PORT" =~ ^[0-9]+$ ]] || return 1
  wait_for YugabyteDB 360 2 ysql "select 1" || return 1
  lift_yb_tablet_limit
}

start_services() {
  # The load step runs 8 copies of the concurrency tests, each with its own
  # servers and connection pools; shared runs can overlap, so allow plenty.
  running "$PG" || { D rm -fv "$PG" >/dev/null 2>&1; D run -d --name "$PG" --shm-size=1g -e POSTGRES_PASSWORD=veil -e POSTGRES_USER=veil -e POSTGRES_DB=veil -p 127.0.0.1::5432 "$PG_IMAGE" -c max_connections=1500 >/dev/null || return 1; }
  running "$S3" || { D rm -fv "$S3" >/dev/null 2>&1; D run -d --name "$S3" -e MINIO_ROOT_USER=veilminio -e MINIO_ROOT_PASSWORD=veilminio-secret -p 127.0.0.1::9000 "$S3_IMAGE" >/dev/null || return 1; }
  PG_PORT=$(port "$PG" 5432) S3_PORT=$(port "$S3" 9000) YB_PORT=-
  [[ "$PG_PORT" =~ ^[0-9]+$ && "$S3_PORT" =~ ^[0-9]+$ ]] || return 1
  # Over TCP: a new container first runs a set-up server on its socket only.
  wait_for PostgreSQL 120 1 D exec "$PG" pg_isready -h 127.0.0.1 -U veil || return 1
  wait_for MinIO 120 1 curl -sf --max-time 5 "http://127.0.0.1:$S3_PORT/minio/health/live" || return 1
  [ "$WITH_YB" = 1 ] || return 0
  if running "$YB"; then
    ready_yb || return 1
  else
    start_yb || return 1
    YB_STARTED_NOW=1
  fi
}

# Databases left by runs that were killed before their cleanup ran: each
# name carries its run's pid (veil_run_PID, or rPIDx… for the tests' own).
drop_dead_runs() {
  [ -d "/proc/$RUN" ] || return 0
  drop_run_databases pg stale
  [ "$WITH_YB" = 1 ] && drop_run_databases yb stale
  local b pid dead=()
  for b in $(D exec "$S3" ls /bitnami/minio/data 2>/dev/null); do
    pid=$(echo "$b" | sed -nE 's/^veil-(pg|yb|opg|oyb|hpg|hyb|load-pg|load-yb)-([0-9]+)$/\2/p')
    [ -n "$pid" ] && [ ! -d "/proc/$pid" ] && dead+=("$b")
  done
  remove_buckets "${dead[@]}"
}

# BUG-2632: a long-lived YugabyteDB container grows slow within hours as
# master sys_catalog outgrows its 256 MB cache and dropped test databases
# leave hundreds of thousands of rocksdb/table-* directories on disk (a
# `docker restart` preserves that disk state). Recreate the shared container
# fresh (~6 s with --ui=false) whenever no other run holds a test database
# or active client session on it.
recreate_yb_if_idle() {
  local live_dbs live_conns
  # Any remaining non-system database, including an unrelated one, vetoes recreation.
  live_dbs=$(ysql_at "SELECT count(*) FROM pg_database WHERE datname NOT IN ('yugabyte', 'postgres', 'template0', 'template1', 'system_platform')" 2>/dev/null) || return 1
  # Exclude yugabyted's own UI collector (which holds an idle connection on
  # `yugabyte` from the container's own IP on pre-`--ui=false` containers).
  live_conns=$(ysql_at "SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type = 'client backend' AND (datname <> 'yugabyte' OR client_addr IS DISTINCT FROM inet_server_addr())" 2>/dev/null) || return 1
  if [ "$live_dbs" = 0 ] && [ "$live_conns" = 0 ]; then
    start_yb || return 1
  fi
}

if [ $SHARED = 1 ]; then
  echo "== shared containers (VEIL_VERIFY_FRESH=1 for private ones)"
  # One run at a time starts, recreates when idle, or claims a run database.
  exec 9>"${XDG_RUNTIME_DIR:-/tmp}/veil-shared-services.lock" || exit 1
  flock 9 || { echo "cannot lock shared services" >&2; exit 1; }
  start_services || { echo "starting containers failed"; exit 1; }
  drop_dead_runs
  if [ "$WITH_YB" = 1 ] && [ "$YB_STARTED_NOW" = 0 ]; then
    recreate_yb_if_idle || { echo "recreating $YB failed"; exit 1; }
  fi
  PG_DB=veil_run_$RUN YB_DB=veil_run_$RUN
  D exec "$PG" psql -U veil -d veil -c "CREATE DATABASE $PG_DB" >/dev/null || { echo "creating $PG_DB failed"; exit 1; }
  PG_CLAIMED=1
  if [ "$WITH_YB" = 1 ]; then
    ysql "CREATE DATABASE $YB_DB" >/dev/null || { echo "creating $YB_DB on YugabyteDB failed"; exit 1; }
    YB_CLAIMED=1
  fi
  exec 9>&-
else
  echo "== starting containers"
  start_services || { echo "starting containers failed"; exit 1; }
fi
echo "   postgres :$PG_PORT/$PG_DB  yugabyte :$YB_PORT/$YB_DB  minio :$S3_PORT"

echo "== building"
artifact() { # cargo JSON file, target kind, target name
  python3 - "$@" <<'PY'
import json, os, sys
path, kind, name = sys.argv[1:]
with open(path) as stream:
    outputs = [m["executable"] for m in map(json.loads, stream)
               if m["reason"] == "compiler-artifact" and m["target"]["name"] == name
               and kind in m["target"]["kind"] and m.get("executable")]
if len(outputs) != 1 or not os.access(outputs[0], os.X_OK):
    sys.exit(f"expected one executable for {kind} {name} in {path}")
print(outputs[0])
PY
}
cargo build -q -p vl -p veil-server --message-format=json-render-diagnostics > "$LOGS/build.jsonl" || exit 1
cargo test -p veil-server --features containers --test server_hub --no-run \
  --message-format=json-render-diagnostics > "$LOGS/tests.jsonl" || exit 1
BIN=$(artifact "$LOGS/tests.jsonl" test server_hub) || exit 1
SERVER=$(artifact "$LOGS/build.jsonl" bin veil-server) || exit 1
VEIL_TEST_VL=$(artifact "$LOGS/build.jsonl" bin vl) || exit 1
export VEIL_TEST_VL
export VEIL_TEST_S3_ENDPOINT=http://127.0.0.1:$S3_PORT VEIL_TEST_S3_KEY=veilminio VEIL_TEST_S3_SECRET=veilminio-secret
PG_URL=postgres://veil:veil@127.0.0.1:$PG_PORT/$PG_DB
YB_URL=postgres://yugabyte@127.0.0.1:$YB_PORT/$YB_DB

# Migrate each database once, before any server starts (BUG-838): servers
# that find the schema current run no DDL, so the suites' many servers
# never change the catalog under one another.
URLS=("$PG_URL"); [ "$WITH_YB" = 1 ] && URLS+=("$YB_URL")
for url in "${URLS[@]}"; do
  timeout 300 "$SERVER" migrate --database-url "$url" || { echo "migrating $url failed"; exit 1; }
done

status=0
# Every step is bounded: a hang fails the run instead of blocking it.
STEP_LIMIT=${STEP_LIMIT:-600}
# BUG-2720: dump process tree, thread wait channels/syscalls, open sockets and
# active database queries once a step passes WATCHDOG_AT (default 300 s) and
# again right before `timeout` kills it, so a hung run never dies silent.
WATCHDOG_AT=${VEIL_WATCHDOG_SECS:-300}
dump_watchdog() { # out_file, root_pid, step_name, elapsed_s
  local out=$1 root=$2 name=$3 elapsed=$4 pids p t tid
  {
    echo "=== watchdog: step=$name elapsed=${elapsed}s $(date -u +%Y-%m-%dT%H:%M:%SZ) load=$(cat /proc/loadavg 2>/dev/null) ==="
    pids=$(python3 - "$root" "$VT" <<'PY' 2>/dev/null
import os, sys
root, vt = int(sys.argv[1]), sys.argv[2].encode()
children, vt_pids = {}, set()
for e in os.listdir('/proc'):
    if not e.isdigit(): continue
    pid = int(e)
    try:
        st = open(f'/proc/{pid}/stat', 'rb').read()
        ppid = int(st[st.rfind(b')')+2:].split()[1])
        children.setdefault(ppid, []).append(pid)
    except Exception:
        pass
    try:
        env = open(f'/proc/{pid}/environ', 'rb').read().split(b'\0')
        if b'TMPDIR=' + vt in env:
            vt_pids.add(pid)
    except Exception:
        pass
seen, stack = set(), [root]
while stack:
    p = stack.pop()
    if p in seen: continue
    seen.add(p)
    stack.extend(children.get(p, []))
seen |= vt_pids
seen.discard(os.getpid())
print(' '.join(str(p) for p in sorted(seen) if os.path.exists(f'/proc/{p}')))
PY
    )
    if [ -n "$pids" ]; then
      ps -o pid,ppid,pgid,stat,etime,pcpu,rss,wchan:28,args -p "$(echo "$pids" | tr ' ' ',')" 2>&1 || true
      for p in $pids; do
        [ -d "/proc/$p/task" ] || continue
        echo "--- threads of pid $p ($(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | cut -c1-160)) ---"
        for t in /proc/$p/task/*; do
          [ -d "$t" ] || continue
          tid=${t##*/}
          echo "  tid=$tid comm=$(cat "$t/comm" 2>/dev/null) wchan=$(cat "$t/wchan" 2>/dev/null) syscall=$(cat "$t/syscall" 2>/dev/null)"
          sed 's/^/    /' "$t/stack" 2>/dev/null || true
        done
      done
      command -v lsof >/dev/null 2>&1 && lsof -nP -a -i -U -p "$(echo "$pids" | tr ' ' ',')" 2>/dev/null | head -120
    else
      echo "(no step processes found)"
    fi
    echo "--- postgres active queries ---"
    D exec "$PG" psql -U veil -d veil -c "SELECT pid, datname, state, wait_event_type, wait_event, now() - query_start AS age, left(query, 160) FROM pg_stat_activity WHERE state <> 'idle' AND pid <> pg_backend_pid()" 2>&1 || true
    if [ "$WITH_YB" = 1 ]; then
      echo "--- yugabyte active queries ---"
      ysql "SELECT pid, datname, state, wait_event_type, wait_event, now() - query_start AS age, left(query, 160) FROM pg_stat_activity WHERE state <> 'idle' AND pid <> pg_backend_pid()" 2>&1 || true
    fi
  } >> "$out" 2>&1
}

step() { # name, command...
  local name=$1; shift
  local t0 rc spid wpid dt extra="" wlog="$LOGS/$name.watchdog.log"
  t0=$(date +%s)
  rm -f "$wlog"
  timeout --kill-after=30 "$STEP_LIMIT" "$@" > "$LOGS/$name.log" 2>&1 &
  spid=$!
  (
    local next=$WATCHDOG_AT pre=$(( STEP_LIMIT > 25 ? STEP_LIMIT - 20 : STEP_LIMIT )) pre_done=0 el
    while kill -0 "$spid" 2>/dev/null; do
      el=$(( $(date +%s) - t0 ))
      if (( el >= next )); then
        dump_watchdog "$wlog" "$spid" "$name" "$el"
        next=$(( el + 120 ))
      elif (( !pre_done && el >= pre )); then
        dump_watchdog "$wlog" "$spid" "$name" "$el"
        pre_done=1
      fi
      sleep 2
    done
  ) &
  wpid=$!
  wait "$spid"; rc=$?
  kill "$wpid" 2>/dev/null; wait "$wpid" 2>/dev/null
  dt=$(( $(date +%s) - t0 ))
  [ -s "$wlog" ] && extra="  (watchdog: $wlog)"
  if [ $rc = 0 ]; then echo "   ok    $name (${dt}s)$extra"
  else echo "   FAIL  $name (${dt}s, exit $rc: 124 is the ${STEP_LIMIT}s limit)  ($LOGS/$name.log)$extra"; status=1; fi
  grep -E '^test result|tests run' "$LOGS/$name.log" | tail -1 | sed 's/^/         /'
}

echo "== unit tests and lints"
step unit env VEIL_TEST_DATABASE_URL="$PG_URL" cargo test --locked -p veil-server --lib --features containers
step clippy cargo clippy -q -p veil-server --all-targets --features containers -- -D warnings

echo "== container suite"
step postgres env VEIL_TEST_DATABASE_URL="$PG_URL" VEIL_TEST_S3_BUCKET=veil-pg-$RUN "$BIN"
[ "$WITH_YB" = 1 ] || echo "   skip  yugabyte (VEIL_VERIFY_YB=0)"
[ "$WITH_YB" = 1 ] && STEP_LIMIT=1800 step yugabyte env VEIL_TEST_DATABASE_URL="$YB_URL" VEIL_TEST_S3_BUCKET=veil-yb-$RUN "$BIN" --test-threads=8

echo "== multitenant & limits load (several copies at once)"
load() { # url, bucket, copies, module
  local pids=() logs=() rc=0 log i
  for ((i=0; i<$3; i++)); do
    log="$LOGS/load-$2-$4-$i.log"
    logs+=("$log")
    timeout --kill-after=30 "$STEP_LIMIT" env VEIL_TEST_DATABASE_URL="$1" VEIL_TEST_S3_BUCKET="$2" \
      "$BIN" "$4::" --color never > "$log" 2>&1 &
    pids+=($!)
  done
  for i in "${!pids[@]}"; do
    if ! wait "${pids[i]}" || ! grep -E '^test result: ok\. [1-9][0-9]* passed' "${logs[i]}"; then
      echo "failed or empty $4 suite: ${logs[i]}"
      rc=1
    fi
  done
  return $rc
}
load_step() { # name, url, bucket, copies, module
  local name=$1 t0 dt; shift
  t0=$(date +%s)
  if load "$@" > "$LOGS/$name.log" 2>&1; then dt=$(( $(date +%s) - t0 )); echo "   ok    $name (${dt}s)"
  else dt=$(( $(date +%s) - t0 )); echo "   FAIL  $name (${dt}s)  ($LOGS/$name.log)"; status=1; fi
  cat "$LOGS/$name.log" | sed 's/^/         /'
}
load_step load-postgres "$PG_URL" veil-load-pg-$RUN 8 tenants
# Each limits copy has its own 64-thread flood. Run two together per backend.
load_step limits-postgres "$PG_URL" veil-load-pg-$RUN 2 limits
if [ "$WITH_YB" = 1 ]; then
  load_step load-yugabyte "$YB_URL" veil-load-yb-$RUN 3 tenants
  load_step limits-yugabyte "$YB_URL" veil-load-yb-$RUN 2 limits
fi

echo "== result"
if [ $status = 0 ]; then echo "verify-server: all green"; else echo "verify-server: FAILED (logs in $LOGS)"; fi
exit $status
