#!/usr/bin/env bash
# The local rehearsal of the multi-machine test (docs/DEPLOY.md §4,
# docs/REPRODUCE.md): the paid topology in Docker Compose on one machine,
# small. Builds the images, brings up three YugabyteDB nodes (or
# PostgreSQL), MinIO (over TLS, as on the paid run's storage droplet), two servers on the one database and bucket and
# HAProxy in front of them, runs every gate of deploy/gates.sh briefly
# (seconds, tens of agents; failover included; the `spaces` gate against
# the MinIO, as no Spaces bucket is at hand) through the balancer, and
# tears down everything of this run (containers, network, volumes).
#
#   deploy/compose/rehearsal.sh [NAME]      # NAME distinguishes concurrent runs (default: the user)
#
# Environment:
#   SKIP_BUILD=1   use the images already built for TAG (deploy/docker/build.sh)
#   TAG=…          the image tag (default: this commit's, as build.sh names it)
#   DB=yb|pg       three YugabyteDB nodes (default) or one PostgreSQL 17
#   GATES="pull failover …"   a subset of deploy/gates.sh's (default: all of them)
#   KEEP=1         leave the stack running (tear down later with the printed `down -v`)
#   LB_PORT        the balancer's port on 127.0.0.1 (default 18443)
#   STEP_LIMIT     seconds allowed per benchmark command (default 1200)
#   LATENCY_MS=…   a fixed round-trip delay, in milliseconds, on every connection to the
#                  database and to MinIO, as when they are machines of their own (default:
#                  none). `tc netem` delays what each of them sends, from a helper container
#                  with NET_ADMIN in its network namespace (no root on the host).
#   the gates' sizes (DURATION, LANDING_AGENTS, …): small defaults below
#
# Memory: every container has a limit (docker-compose.yml); the defaults add
# up to 11.5 GB with YugabyteDB. Results: deploy/compose/results/<name>-<stamp>-<suffix>/,
# one directory per gate laid out as the paid run's (docs/DEPLOY.md §6),
# plus each container's log.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
ROOT=$(cd ../.. && pwd)
[ $# -le 1 ] && [[ "${1:-}" != -* ]] || { echo "rehearsal: usage: rehearsal.sh [NAME]" >&2; exit 2; }
NAME=${1:-${USER:-rehearsal}}
[[ "$NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || { echo "rehearsal: invalid NAME '$NAME'" >&2; exit 2; }
DB=${DB:-yb}
case $DB in yb|pg) ;; *) echo "rehearsal: DB must be yb or pg" >&2; exit 2 ;; esac
LATENCY_MS=${LATENCY_MS:-0}
[[ "$LATENCY_MS" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "rehearsal: LATENCY_MS must be a number of milliseconds" >&2; exit 2; }
PROJECT=veil-dokit-$NAME
STEP_LIMIT=${STEP_LIMIT:-1200}
[[ "$STEP_LIMIT" =~ ^[1-9][0-9]*$ ]] || { echo "rehearsal: STEP_LIMIT must be positive seconds" >&2; exit 2; }
command -v timeout >/dev/null || { echo "rehearsal: GNU timeout is required" >&2; exit 2; }
# The gates' sizes, small (the paid run's are deploy/gates.sh's defaults).
: "${DURATION:=5}" "${WARMUP:=1}"
: "${PULL_CLIENTS:=10,50}" "${PULL_BACKGROUND:=2}" "${LAND_PROJECTS:=1,10}" "${LAND_CLIENTS:=1}"
: "${BRANCH_CLIENTS:=1,10}" "${OBJECT_CLIENTS:=10}" "${OPENSCION_FILES:=1000}" "${OPENSCION_RUNS:=1}"
: "${SCALE_PROFILE:=tiny}" "${SCALE_RUNS:=1}"
: "${LANDING_AGENTS:=40}" "${LANDING_PEOPLE:=4}" "${LANDING_RATE:=50}" "${LANDING_DURATIONS:=10}"
: "${HEADLINE_AGENTS:=10,30}" "${MERGE_EVERY:=5}" "${HEADLINE_DURATION:=10}"
: "${SCALING_SERVERS:=1 2}" "${SCALING_DURATION:=8}" "${SCALING_PULL_CLIENTS:=20}" "${SCALING_BRANCH_CLIENTS:=20}"
: "${SCALING_LANDING_PROJECTS:=4}" "${SCALING_LANDING_CLIENTS:=20}"
: "${AGENTS_COUNTS:=20}" "${AGENTS_DURATION:=10}" "${AGENTS_TIME_SCALE:=600}" "${AGENTS_LAND_EVERY:=4}"
: "${ONEREPO_AGENTS:=20 50}" "${ONEREPO_DURATION:=8}"
: "${YB_SCALE_PROJECTS:=6}" "${YB_SCALE_DURATION:=5}" "${YB_SCALE_PEOPLE:=6}"
: "${YB_SCALE_BRANCH_CLIENTS:=12}" "${YB_SCALE_LANDING_CLIENTS:=12}" "${YB_SCALE_PULL_CLIENTS:=12}"
: "${YB_SCALE_API_CLIENTS:=12}" "${YB_SCALE_LAND_CLIENTS:=12}"
: "${YB_ONEREPO_DURATION:=5}" "${YB_ONEREPO_CLIENTS:=12}" "${YB_ONEREPO_MERGE_CLIENTS:=12}"
: "${SPACES_AGENTS:=10}" "${SPACES_RATE:=5}" "${SPACES_DURATION:=10}"
: "${FAILOVER_AGENTS:=40}" "${FAILOVER_PEOPLE:=4}" "${FAILOVER_RATE:=40}" "${FAILOVER_DURATION:=40}" "${FAILOVER_AFTER:=15}" "${FAILOVER_SETTLE:=60}"
GATES_DIR=$ROOT/deploy
. "$GATES_DIR/gates.sh"
GATES=${GATES:-$GATES_ALL}
. "$ROOT/deploy/versions.env"
mkdir -p "$ROOT/.scratch/tmp" results
export TMPDIR=$ROOT/.scratch/tmp

D() { if docker info >/dev/null 2>&1; then docker "$@"; else sg docker -c "docker $(printf '%q ' "$@")"; fi; }

# 1. Images (TAG: this commit's, or "dev" outside a git checkout).
export TAG=${TAG:-$(cd "$ROOT" && git describe --always --dirty --abbrev=8 2>/dev/null || echo dev)}
COMMIT=$(cd "$ROOT" && git rev-parse HEAD 2>/dev/null || echo unknown)
if [ "${SKIP_BUILD:-0}" != 1 ]; then
    "$ROOT/deploy/docker/build.sh" || { echo "rehearsal: the image build failed"; exit 1; }
fi

# 2. Certificates, the balancer's configuration and the secrets of this run
# (never committed; see .gitignore).
mkdir -p "$HERE/.tls"; chmod 700 "$HERE/.tls"
TLS_DIR=$HERE/.tls/$NAME
"$ROOT/deploy/tls/mkcert.sh" "$TLS_DIR" lb hub1 hub2 minio localhost 127.0.0.1 >/dev/null || exit 1
LB_CFG=$HERE/.tls/$NAME-haproxy.cfg
HAPROXY_DNS=127.0.0.11:53 "$ROOT/deploy/lb/haproxy-cfg.sh" hub1:8443 hub2:8443 > "$LB_CFG"; chmod 644 "$LB_CFG"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=$(mktemp -d "$HERE/results/$NAME-$STAMP-XXXXXXXX")
chmod 1777 results "$OUT"   # the bench runs as uid 10002
ENV_FILE=$HERE/.env.$NAME
DB_PASSWORD=$(openssl rand -hex 16)
if [ "$DB" = yb ]; then
    # Server I connects to node I; the database is the cluster's own.
    DB_URL_1=postgres://yugabyte@yb1:5433/yugabyte DB_URL_2=postgres://yugabyte@yb2:5433/yugabyte
else
    DB_URL_1=postgres://veil:$DB_PASSWORD@postgres:5432/veil DB_URL_2=$DB_URL_1
fi
umask 077
cat > "$ENV_FILE" <<ENV
TAG=$TAG
PG_IMAGE=$PG_IMAGE
YB_IMAGE=$YB_IMAGE
HAPROXY_IMAGE=$HAPROXY_IMAGE
MINIO_IMAGE=$MINIO_IMAGE
MINIO_BIN=$MINIO_BIN
MINIO_ARGS="$MINIO_ARGS"
DB_PASSWORD=$DB_PASSWORD
DB_URL_1=$DB_URL_1
DB_URL_2=$DB_URL_2
S3_KEY=veilminio
S3_SECRET=$(openssl rand -hex 16)
LB_PORT=${LB_PORT:-18443}
TLS_DIR=$TLS_DIR
LB_CFG=$LB_CFG
RESULTS_DIR=$OUT
DB_CONNECTIONS=${DB_CONNECTIONS:-16}
BENCH_MEM=${BENCH_MEM:-2g}
YB_MEM=${YB_MEM:-2304m}
# Small nodes: one tablet per table (the paid run's 16 GB nodes take three:
# docs/DEPLOY.md §2), memory capped, no YSQL operation lease (a busy machine
# renews it late and YugabyteDB then drops every connection).
YB_TSERVER_FLAGS=${YB_TSERVER_FLAGS:-ysql_num_tablets=1,memory_limit_hard_bytes=1342177280,enable_ysql_operation_lease=false}
YB_MASTER_FLAGS=${YB_MASTER_FLAGS:-memory_limit_hard_bytes=402653184,enforce_tablet_replica_limits=false,enable_ysql_operation_lease=false}
ENV
umask 022
set -a; . "$ENV_FILE"; set +a
export COMPOSE_PROFILES=$DB,bench
C() { D compose -p "$PROJECT" --env-file "$ENV_FILE" "$@"; }

cleanup() {
    local status=$? failed=0 filter="label=com.docker.compose.project=$PROJECT" found
    for s in hub1 hub2 lb migrate minio $([ "$DB" = yb ] && echo yb1 yb2 yb3 || echo postgres); do
        C logs --no-color "$s" > "$OUT/$s.log" 2>&1 || true
    done
    if [ "${KEEP:-0}" = 1 ]; then
        echo "rehearsal: stack left running; tear down with: COMPOSE_PROFILES=$COMPOSE_PROFILES docker compose -p $PROJECT --env-file $ENV_FILE down -v --remove-orphans"
        return
    fi
    echo "== tearing down $PROJECT (containers, network, volumes)"
    C down -v --remove-orphans --timeout 20 > "$OUT/down.log" 2>&1 || failed=1
    for kind in containers volumes networks; do
        case "$kind" in
            containers) query=(ps -aq) ;;
            volumes) query=(volume ls -q) ;;
            networks) query=(network ls -q) ;;
        esac
        if ! found=$(D "${query[@]}" --filter "$filter"); then
            echo "rehearsal: could not verify $kind for $PROJECT" >&2; failed=1
        elif [ -n "$found" ]; then
            echo "rehearsal: $kind remain for $PROJECT: $found" >&2; failed=1
        fi
    done
    if [ "$failed" = 1 ]; then
        echo "rehearsal: cleanup incomplete. Retry with COMPOSE_PROFILES=$COMPOSE_PROFILES docker compose -p $PROJECT --env-file $ENV_FILE down -v --remove-orphans (see $OUT/down.log)" >&2
        [ "$status" != 0 ] || status=1
        exit "$status"
    fi
    echo "   nothing of $PROJECT remains (containers, volumes, networks)"
    rm -f "$ENV_FILE"
}
trap cleanup EXIT
# LATENCY_MS: everything SERVICE sends waits that long (so each round trip
# to it does), the helper's qdisc staying in its namespace after the helper.
NETEM_IMAGE=veil-rehearsal-netem:1
delay() { # service...
    [ "$LATENCY_MS" != 0 ] || return 0
    local s id
    D image inspect "$NETEM_IMAGE" >/dev/null 2>&1 || printf '%s\n' "FROM $NETEM_BASE" \
        'RUN apt-get update && apt-get install -y --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*' |
        D build -q -t "$NETEM_IMAGE" - >/dev/null || { echo "rehearsal: building the delay helper failed"; return 1; }
    for s in "$@"; do
        id=$(C ps -q "$s")
        D run --rm --network "container:$id" --cap-add NET_ADMIN "$NETEM_IMAGE" \
            tc qdisc replace dev eth0 root netem delay "${LATENCY_MS}ms" limit 1000000 || { echo "rehearsal: delaying $s failed"; return 1; }
        echo "   $s: every packet it sends waits ${LATENCY_MS} ms"
    done
}
diagnose() { C ps -a; C logs --no-color --tail 30 migrate hub1 hub2 lb 2>&1 | tail -80; }
healthy() { # service: wait until its health check passes
    local id i st=
    id=$(C ps -aq "$1"); for i in $(seq 120); do
        st=$(D inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || echo gone); [ "$st" = healthy ] && return 0; sleep 1
    done
    echo "rehearsal: $1 is $st"; return 1
}

# 3. Up, in order: the database, the object store, the migrations, the first
# server, the second (with the first's keys), the balancer.
echo "== bringing up $PROJECT (tag $TAG, database $DB, balancer on 127.0.0.1:$LB_PORT)"
t_up=$SECONDS
if [ "$DB" = yb ]; then
    # One node at a time: two yugabyted joining at once fail (one was killed
    # mid-start, 2026-11-12). configure.sh joins them one by one as well.
    for y in 1 2 3; do
        C up -d --wait --wait-timeout 600 "yb$y" || { echo "rehearsal: yb$y did not come up"; diagnose; exit 1; }
        for i in $(seq 90); do n=$(C exec -T yb1 bin/ysqlsh -h yb1 -tAc 'select count(*) from yb_servers()' 2>/dev/null || true); [ "$n" = "$y" ] && break; sleep 2; done
    done
    echo "   YugabyteDB nodes in the cluster: $n"; [ "$n" = 3 ] || { diagnose; exit 1; }
    # yugabyted turns the tablet-replica limit on at every start whatever
    # --master_flags says: lift it on every master (docs/DEPLOY.md §2).
    for i in 1 2 3; do C exec -T "yb$i" bin/yb-ts-cli --server_address="yb$i:7100" set_flag --force enforce_tablet_replica_limits false >/dev/null || echo "   warning: could not lift the tablet limit on yb$i"; done
else
    C up -d --wait --wait-timeout 300 postgres || { echo "rehearsal: postgres did not come up"; diagnose; exit 1; }
fi
C up -d --wait --wait-timeout 120 minio || { echo "rehearsal: minio did not come up"; diagnose; exit 1; }
delay $([ "$DB" = yb ] && echo yb1 yb2 yb3 || echo postgres) minio || exit 1
C run --rm --no-deps -T migrate > "$OUT/migrate-run.log" 2>&1 || { echo "rehearsal: the migrations failed"; tail -20 "$OUT/migrate-run.log"; exit 1; }
C up -d --no-deps hub1 && healthy hub1 || { echo "rehearsal: hub1 did not come up"; diagnose; exit 1; }
C run --rm --no-deps -T hub2-keys || { echo "rehearsal: copying the keys failed"; exit 1; }
C up -d --no-deps hub2 && healthy hub2 || { echo "rehearsal: hub2 did not come up"; diagnose; exit 1; }
C up -d --no-deps lb || { echo "rehearsal: the balancer did not start"; diagnose; exit 1; }
echo "   up in $((SECONDS - t_up)) s"
if [ "$LATENCY_MS" != 0 ]; then
    for target in "$([ "$DB" = yb ] && echo yb1:5433 || echo postgres:5432)" minio:9000; do
        echo "   hub1 -> $target: TCP connect $(C exec -T hub1 curl -s -o /dev/null --max-time 2 -w '%{time_connect}' "telnet://$target" </dev/null || true) s"
    done
fi
C ps --format '   {{.Service}}: {{.Status}}'
if [ "$DB" = yb ]; then
    echo "   tablets on yb1: $(C exec -T yb1 bin/ysqlsh -h yb1 -tAc 'select count(*) from yb_local_tablets' 2>/dev/null || echo '?')"
fi
echo "== smoke: the balancer answers HTTPS with the rehearsal certificate"
code=000
for i in $(seq 30); do
    code=$(curl -s --http1.1 -o /dev/null -w '%{http_code}' --max-time 3 --cacert "$TLS_DIR/ca.pem" --resolve "lb:$LB_PORT:127.0.0.1" "https://lb:$LB_PORT/v1/epochs") || code=000
    [[ "$code" =~ ^[1-5][0-9]{2}$ ]] && break; sleep 1
done
echo "   https://lb:$LB_PORT/v1/epochs -> HTTP $code (a 4xx is expected: the route needs a grant)"
case "$code" in [24][0-9][0-9]) ;; *) echo "rehearsal: unexpected HTTPS answer ($code)"; diagnose; exit 1;; esac

# Bound the Compose client and its process group. The daemon can outlive
# the client, so remove only this invocation's one-off container as well.
bounded_bench() {
    local name rc=0
    name="$PROJECT-bench-$(openssl rand -hex 8)" || return 1
    local cmd=(docker compose -p "$PROJECT" --env-file "$ENV_FILE" run --name "$name" --rm -T --no-deps bench "$@")
    if ! docker info >/dev/null 2>&1; then cmd=(sg docker -c "$(printf '%q ' "${cmd[@]}")"); fi
    timeout --kill-after=5 "$STEP_LIMIT" "${cmd[@]}" || rc=$?
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
        if ! D rm -f "$name" >/dev/null 2>&1; then
            local remaining
            if ! remaining=$(D ps -aq --filter "name=^/$name$") || [ -n "$remaining" ]; then
                echo "rehearsal: could not confirm removal of timed-out $name" >&2
                touch "$OUT/cleanup-required"
            fi
        fi
        touch "$G_OUT/timed-out"
        return 124
    fi
    return "$rc"
}

# 4. The gates (deploy/gates.sh), each in its own results directory.
URL=https://lb:8443
SERVERS=2
DRY=0
OWN=(--server /usr/local/bin/veil-server --s3-endpoint https://minio:9000)
OWN_BUCKET=veil-rehearsal
# No Spaces bucket here: the `spaces` gate's flow, against the MinIO.
SPACES_OWN=("${OWN[@]}")
SPACES_BUCKET=veil-rehearsal-spaces
record() { cat > "$G_OUT/$1"; }
bench() { # driver|drivers|hub, label, veil-bench arguments...
    local where=$1 label=$2 a args=(); shift 2
    # One driver container; `@D` is driver 1.
    for a in "$@"; do args+=("${a//@D/@1}"); done
    [ "$where" = drivers ] && label=$label@1
    printf 'bench %s veil-bench %s\n' "$label" "${args[*]}" >> "$G_OUT/commands.txt"
    echo "   [$label] veil-bench ${args[*]}"
    [ ! -e "$OUT/cleanup-required" ] || return 124
    bounded_bench "${args[@]}" > "$G_OUT/$label.log" 2>&1
}
hub_ctl() { # server number, stop|kill|start
    case $2 in
        stop) C stop -t 30 "hub$1" >/dev/null 2>&1 && echo "   server $1 stopped" ;;
        kill) C kill "hub$1" >/dev/null 2>&1 && echo "   server $1 killed" ;;
        start) C start "hub$1" >/dev/null 2>&1 && healthy "hub$1" && echo "   server $1 healthy" ;;
        *) return 2 ;;
    esac
}
hub_stats() { C kill -s USR1 "hub$1" >/dev/null 2>&1; sleep 1; C exec -T "hub$1" cat /var/lib/veil/stats.json 2>/dev/null || true; }
db_sql() {
    if [ "$DB" = yb ]; then C exec -T yb1 bin/ysqlsh -h yb1 -U yugabyte -d yugabyte -X -q -tA -F'|' -v ON_ERROR_STOP=1
    else C exec -T postgres psql -U veil -d veil -X -q -tA -F'|' -v ON_ERROR_STOP=1; fi
}
status=0; summary=()
for GATE in $GATES; do
    G_OUT=$OUT/$GATE; mkdir -p "$G_OUT"; chmod 1777 "$G_OUT"
    R=/work/results/$GATE
    echo "== gate: $GATE"
    { gate_meta "$COMMIT" "$TAG"; echo "rehearsal=$PROJECT"; } > "$G_OUT/run.txt"
    { echo "DB=$DB"; echo "LATENCY_MS=$LATENCY_MS"; echo "SERVERS=2"; echo "DRIVERS=1"; echo "BALANCER=haproxy"; grep -E '^(DB_CONNECTIONS|BENCH_MEM|YB_MEM|YB_TSERVER_FLAGS|YB_MASTER_FLAGS|LB_PORT)=' "$ENV_FILE"; } > "$G_OUT/topology.env"
    {
        for img in "veil-server:$TAG" "veil-bench:$TAG"; do echo "$img $(D image inspect -f '{{.Id}}' "$img")"; done
        echo "PG_IMAGE=$PG_IMAGE"; echo "YB_IMAGE=$YB_IMAGE"; echo "HAPROXY_IMAGE=$HAPROXY_IMAGE"; echo "MINIO_IMAGE=$MINIO_IMAGE"
        C ps --format '{{.Service}} {{.Image}}'
    } > "$G_OUT/images.txt"
    t0=$SECONDS
    # PostgreSQL: the gate's statements, counted from zero (pg_stat_statements,
    # this run's own database).
    [ "$DB" != pg ] || echo 'select pg_stat_statements_reset()' | db_sql >/dev/null || true
    rc=0; run_gate "$GATE" || rc=$?
    [ "$DB" != pg ] || echo "select calls, round(total_exec_time::numeric, 1), round(mean_exec_time::numeric, 4), regexp_replace(left(query, 240), '\s+', ' ', 'g') from pg_stat_statements order by calls desc limit 100" |
        db_sql > "$G_OUT/pg-stat-statements.txt" 2>&1 || true
    for i in 1 2; do hub_stats "$i" > "$G_OUT/hub$i-stats.json" || true; done
    gate_report "$GATE" "$G_OUT" || rc=1
    # A gate is only valid on a store that stayed up (BUG-2432).
    mr=$(D inspect -f '{{.RestartCount}}' "$(C ps -aq minio)" 2>/dev/null || echo '?')
    [ "$mr" = 0 ] || { echo "   MinIO restarted ($mr times so far): the gate's results are not valid"; rc=1; }
    if [ -e "$G_OUT/timed-out" ]; then rc=124; status=124; fi
    if [ $rc = 0 ]; then r=ok; else r="FAIL (exit $rc)"; [ "$status" != 0 ] || status=1; fi
    echo "   $GATE: $r in $((SECONDS - t0)) s ($G_OUT)"
    summary+=("$GATE: $r in $((SECONDS - t0)) s")
    [ ! -e "$OUT/cleanup-required" ] || break
    for md in "$G_OUT"/*.md; do [ -f "$md" ] && sed 's/^/   /' "$md" || true; done
    grep -hiE 'gate missed|error|panick' "$G_OUT"/*.log 2>/dev/null | head -10 | sed 's/^/   | /' || true
done

echo "== rehearsal summary ($OUT)"
printf '   %s\n' "${summary[@]}"
exit $status
