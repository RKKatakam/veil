#!/usr/bin/env bash
# Run one gate against the deployment and fetch its results (docs/DEPLOY.md
# §6; the gates themselves are in deploy/gates.sh, shared with the
# rehearsal). Results land in deploy/results/NAME/<stamp>-<gate>/:
#   run.txt        the commit, the image tag, the gate's settings, the address, and the
#                  object layout the servers ran (object_layout=, as each of them reported it)
#   topology.env   deploy/do/.env's topology, without a single secret
#   images.txt     the image ids on every machine, the pinned third-party digests
#   commands.txt   every veil-bench command line, and on which machine
#   *.json, *.md   the tool's raw results and its tables; LABEL.log its output
#   hub<N>-stats.json, hub<N>-docker-stats.log   each server's counters and samples
#   db<N>-docker-stats.log   each database machine's samples (PostgreSQL's, or YugabyteDB's nodes)
#   minio-docker-stats.log   the MinIO storage droplet's samples (VEIL_DO_OBJECTS=minio)
#   minio-restarts.txt       MinIO's restart count before and after the gate (a change fails it)
#   scaling.md, onerepo.md, yb-scale.md, yb-onerepo.md, failover-verdict.md, failover-*.txt  gate tables and checks
#
#   bench.sh [--approve] GATE [veil-bench flags...]
#
# GATE (deploy/gates.sh): pull land branches onerepo api landing agents scaling yb-scale yb-onerepo failover
#   (drivers, against the one address; set YB_COMPARE_DIR=<3-node results dir> to compare a 6-node yb-scale
#   or yb-onerepo run against a 3-node baseline)   objects openscion scale   (the first server's machine,
#   with a server the tool starts itself)   spaces   (the same, its server on a
#   Spaces bucket, BUCKET-spaces, with /etc/veil/spaces.env's keys, at a rate
#   under the bucket's limit). Sizes come from the environment
#   (DURATION=20, LANDING_AGENTS=10000, ...: docs/REPRODUCE.md); DRIVER=n picks
#   the driver of a one-driver gate; STEP_LIMIT (default 3600 s) bounds each command.
set -euo pipefail
# The steps on the machines are shared with deploy/gcp, which runs this
# script with VEIL_KIT=gcp: then its lib.sh is the one sourced.
case ${VEIL_KIT:-do} in do|gcp) ;; *) echo "invalid VEIL_KIT '${VEIL_KIT:-}' (do or gcp)" >&2; exit 2 ;; esac
. "$(dirname "$0")/../${VEIL_KIT:-do}/lib.sh"
GATES_DIR=$DO_ROOT/deploy
. "$GATES_DIR/gates.sh"
GATE=${1:?gate: one of $GATES_ALL}; shift
case " $GATES_ALL " in *" $GATE "*) ;; *) echo "bench: unknown gate '$GATE' (one of: $GATES_ALL)" >&2; exit 2 ;; esac
[ "$GATE" != failover ] || [ "$HUBS" -ge 2 ] || { echo "bench: failover needs ${ENV_PREFIX}HUBS=2 or 3 (one server cannot fail over)" >&2; exit 2; }
[ "$GATE" != spaces ] || [ "$SPACES_GATE" = 1 ] || { echo "bench: the spaces gate runs on a DigitalOcean Spaces bucket; the $KIT kit has none" >&2; exit 2; }
[ $APPROVED = 1 ] && require_created
# TAG: the one configure.sh saved in the state file, else this commit's.
TAG=${TAG:-$(cd "$DO_ROOT" && git describe --always --dirty --abbrev=8 2>/dev/null || echo dev)}
COMMIT=$(cd "$DO_ROOT" && git rev-parse HEAD 2>/dev/null || echo unknown)
[ -n "$BUCKET" ] || BUCKET="$NAME-objects-DRY"
STEP_LIMIT=${STEP_LIMIT:-3600}
# BENCH_STAMP: the results directory's stamp, when a caller picks it
# (deploy/gcp/bench.sh, to mark a gate a spot reclaim interrupted).
STAMP=${BENCH_STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}
[[ "$STAMP" =~ ^[0-9A-Za-z-]+$ ]] || { echo "bench: invalid BENCH_STAMP '$STAMP'" >&2; exit 2; }
OUT=$DO_ROOT/deploy/results/$NAME/$STAMP-$GATE
if [ -z "${BENCH_STAMP:-}" ] && [ -e "$OUT" ]; then STAMP=$STAMP-$$; OUT=${OUT%/*}/$STAMP-$GATE; fi
DRY=$((1 - APPROVED))
R=/work/results/$STAMP-$GATE
URL=https://$(front_host private):8443
SERVERS=$HUBS
OWN=(--server /usr/local/bin/veil-server --s3-endpoint "$(objects_endpoint)")
OWN_BUCKET=$BUCKET
SPACES_OWN=(--server /usr/local/bin/veil-server --s3-endpoint "${SPACES_ENDPOINT:-}")
SPACES_BUCKET=$BUCKET-spaces
HUB1=$(addr "$NAME-hub")

# VEIL_DATABASE_URL, VEIL_S3_ACCESS_KEY, VEIL_S3_SECRET_KEY and VEIL_S3_CA
# come from /etc/veil/hub.env (the `spaces` gate: /etc/veil/spaces.env)
# through --env-file, never the command line.
BENCH_ENV=/etc/veil/hub.env
bench_cmd() { # veil-bench arguments...
    echo "mkdir -p /srv/bench/results/$STAMP-$GATE; chown -R 10002:10002 /srv/bench; timeout --kill-after=60 $STEP_LIMIT docker run --rm --network host --env-file $BENCH_ENV -v /srv/bench:/work -v /etc/veil/tls:/tls:ro --ulimit nofile=1048576:1048576 veil-bench:$TAG $(printf '%q ' "$@")"
}
record() { # FILE: stdin kept in this gate's results directory
    if [ $APPROVED = 1 ]; then cat > "$OUT/$1"; else cat >/dev/null; echo "would record $1" >&2; fi
}
bench_on() { # host, label, veil-bench arguments...
    local host=$1 label=$2; shift 2
    local a prev=
    for a in "$@"; do
        if [ "$prev" = --out ]; then
            if [ "$APPROVED" = 1 ]; then printf '%s %s\n' "$host" "${a##*/}" >> "$OUT/.expected" || return 1; fi
            break
        fi
        prev=$a
    done
    printf '%s %s veil-bench %s\n' "$host" "$label" "$*" | record_append
    echo "   [$label on $host] veil-bench $*"
    if [ $APPROVED = 1 ]; then remote "$host" "$(bench_cmd "$@")" > "$OUT/$label.log" 2>&1
    else remote "$host" "$(bench_cmd "$@")"; fi
}
record_append() { if [ $APPROVED = 1 ]; then cat >> "$OUT/commands.txt"; else cat >/dev/null; fi; }
bench() { # driver|drivers|hub|spaces, label, veil-bench arguments...
    local where=$1 label=$2; shift 2
    local n a args pids=() rc=0
    case $where in
        hub) bench_on "$HUB1" "$label" "$@" ;;
        spaces) BENCH_ENV=/etc/veil/spaces.env bench_on "$HUB1" "$label" "$@" ;;
        driver)
            n=${DRIVER:-1}
            bench_on "$(addr "$NAME-driver$n")" "$label" "$@" ;;
        drivers)
            for n in $(seq "$DRIVERS"); do
                args=(); for a in "$@"; do args+=("${a//@D/@$n}"); done
                bench_on "$(addr "$NAME-driver$n")" "$label@$n" "${args[@]}" & pids+=($!)
            done
            for n in "${pids[@]}"; do wait "$n" || rc=1; done
            return $rc ;;
        *) echo "bench: unknown place '$where'" >&2; return 2 ;;
    esac
}
hub_ctl() { # server number, stop|kill|start
    local h; h=$(addr "$(hub_name "$1")")
    case $2 in
        # The image stops on SIGINT (deploy/docker/Dockerfile, STOPSIGNAL).
        stop) remote "$h" "docker stop -t 30 veil-server >/dev/null && [ \"\$(docker inspect -f '{{.State.Running}}' veil-server)\" = false ] && echo '   server $1 stopped'" ;;
        # No restart policy while it is down: Docker would bring it back at once.
        kill) remote "$h" "docker update --restart no veil-server >/dev/null && docker kill veil-server >/dev/null && [ \"\$(docker inspect -f '{{.State.Running}}' veil-server)\" = false ] && echo '   server $1 killed'" ;;
        start) remote "$h" "docker update --restart unless-stopped veil-server >/dev/null && docker start veil-server >/dev/null || exit 1; for i in \$(seq 60); do [ \"\$(docker inspect -f '{{.State.Health.Status}}' veil-server)\" = healthy ] && { echo '   server $1 healthy'; exit 0; }; sleep 1; done; docker logs --tail 5 veil-server >&2; exit 1" ;;
        *) echo "bench: unknown server action '$2'" >&2; return 2 ;;
    esac
}
hub_stats() { # server number
    remote "$(addr "$(hub_name "$1")")" 'docker kill -s USR1 veil-server >/dev/null 2>&1; sleep 1; docker exec veil-server cat /var/lib/veil/stats.json' 2>/dev/null || true
}
db_sql() { # SQL on stdin -> rows, | between columns
    if [ $APPROVED = 0 ]; then cat >/dev/null; fi
    if [ "$YB_NODES" -gt 0 ]; then
        remote_stdin "$(addr "$NAME-yb1")" "docker exec -i yb bin/ysqlsh -h $(paddr "$NAME-yb1") -U yugabyte -d $DB_NAME -X -q -tA -F'|' -v ON_ERROR_STOP=1"
    else
        remote_stdin "$(addr "$NAME-db")" "docker exec -i pg psql -U veil -d veil -X -q -tA -F'|' -v ON_ERROR_STOP=1"
    fi
}

# What runs where, and the record of it.
HUB_IPS=(); for i in $(seq "$HUBS"); do HUB_IPS+=("$(addr "$(hub_name "$i")")"); done
DRIVER_IPS=(); for i in $(seq "$DRIVERS"); do DRIVER_IPS+=("$(addr "$NAME-driver$i")"); done
# The object layout the gate runs on (docs/HUB.md §13.42), for its record:
# what every server says it runs (its stats.json), not what the kit asked
# for. A gate is refused, with nothing written, when a server gives none,
# the servers differ, or they are not in the layout the kit set
# (OBJECT_LAYOUT; empty: the server's default, whichever it is).
if [ $APPROVED = 1 ]; then
    LAYOUT=
    for i in $(seq "$HUBS"); do
        l=$(hub_stats "$i" | layout_of)
        [ -n "$l" ] || { echo "bench: server $i reports no object layout (its stats.json; is it running? deploy/$KIT/logs.sh): no gate is run without knowing the layout" >&2; exit 2; }
        [ "$l" = "${LAYOUT:-$l}" ] || { echo "bench: server $i reports object layout '$l', server 1 '$LAYOUT': no gate is run on servers in two layouts (deploy/$KIT/configure.sh --approve starts them all in one)" >&2; exit 2; }
        LAYOUT=$l
    done
    [ -z "$OBJECT_LAYOUT" ] || [ "$LAYOUT" = "$OBJECT_LAYOUT" ] || { echo "bench: the servers report object layout '$LAYOUT', ${ENV_PREFIX}OBJECT_LAYOUT is '$OBJECT_LAYOUT' (deploy/$KIT/configure.sh --approve starts them in it)" >&2; exit 2; }
    mkdir -p "$(dirname "$OUT")"
    mkdir "$OUT"
else
    LAYOUT=${OBJECT_LAYOUT:-SERVERS_OBJECT_LAYOUT}   # a placeholder in a dry run
    echo "would ask every server its object layout (its stats.json) and record it in run.txt" >&2
fi
{ gate_meta "$COMMIT" "$TAG"; echo "object_layout=$LAYOUT"; echo "args=$*"; } | record run.txt
topology | record topology.env
{
    echo "# built here (deploy/docker/build.sh), shipped by configure.sh: the ids are the images' config digests,"
    echo "# revision= the commit each was built from (run.txt's commit= is this checkout's now)"
    for img in veil-server veil-bench; do
        echo "local $img:$TAG $(docker image inspect -f '{{.Id}} revision={{index .Config.Labels "org.opencontainers.image.revision"}}' "$img:$TAG" 2>/dev/null || echo missing)"
    done
    echo "# pinned third-party images (deploy/versions.env)"
    echo "PG_IMAGE=$PG_IMAGE"; echo "YB_IMAGE=$YB_IMAGE"; echo "HAPROXY_IMAGE=$HAPROXY_IMAGE"; echo "MINIO_IMAGE=$MINIO_IMAGE"
} | record images.txt
for h in "${HUB_IPS[@]}" "${DRIVER_IPS[@]}"; do
    if [ $APPROVED = 1 ]; then
        remote "$h" "for i in veil-server:$TAG veil-bench:$TAG; do docker image inspect -f \"$h \$i {{.Id}} revision={{index .Config.Labels \\\"org.opencontainers.image.revision\\\"}}\" \$i 2>/dev/null; done; docker ps --format '$h running {{.Names}} {{.Image}}'" >> "$OUT/images.txt" 2>/dev/null || true
    else remote "$h" "docker image inspect veil-server:$TAG veil-bench:$TAG; docker ps"; fi
done

# Metrics on every server, the database machines (YugabyteDB's nodes or
# PostgreSQL's) and the MinIO droplet while the gate runs: docker stats
# every 5 s, kept as LABEL-docker-stats.log (hub<N>, db<N>, minio).
SAMPLED=("${HUB_IPS[@]}"); LABELS=(); for i in $(seq "$HUBS"); do LABELS+=("hub$i"); done
if [ "$YB_NODES" -gt 0 ]; then for i in $(seq "$YB_NODES"); do SAMPLED+=("$(addr "$NAME-yb$i")"); LABELS+=("db$i"); done
else SAMPLED+=("$(addr "$NAME-db")"); LABELS+=(db1); fi
[ "$OBJECTS" = minio ] && { SAMPLED+=("$(addr "$NAME-minio")"); LABELS+=(minio); }
# One server's vCPUs, for the onerepo gate's sizing (0: unknown).
SERVER_VCPUS=$(vcpus_of "$SIZE_HUB")
for h in "${SAMPLED[@]}"; do
    remote "$h" "mkdir -p /srv/metrics; rm -f /srv/metrics/$STAMP-$GATE.stats; nohup sh -c 'while true; do echo \"\$(date -u +%FT%TZ) \$(docker stats --no-stream --format \"{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}} net={{.NetIO}} blk={{.BlockIO}}\" | tr \"\\n\" \";\")\"; sleep 5; done' > /srv/metrics/$STAMP-$GATE.stats 2>/dev/null & echo \$! > /srv/metrics/$STAMP-$GATE.pid"
done

# MinIO's restarts before and after: a gate is only valid on a store that
# stayed up (BUG-2432: on the first paid run it restarted every 72 s). The
# `spaces` gate's server keeps its objects on Spaces.
WATCH_MINIO=0; [ "$OBJECTS" = minio ] && [ "$GATE" != spaces ] && WATCH_MINIO=1
minio_restarts() { remote "$(addr "$NAME-minio")" "docker inspect -f '{{.RestartCount}}' minio" 2>/dev/null || echo unknown; }
[ $WATCH_MINIO = 0 ] || R0=$(minio_restarts)

echo "== $GATE against $URL ($HUBS server(s), $DRIVERS driver(s)), limit ${STEP_LIMIT}s per command"
rc=0
# The tool is told the layout: its json and tables name it, and a server
# it starts itself (objects, openscion, scale) runs in the deployment's.
run_gate "$GATE" --object-layout "$LAYOUT" "$@" || rc=$?
if [ $WATCH_MINIO = 1 ]; then
    R1=$(minio_restarts)
    [ $APPROVED = 1 ] && echo "before=$R0 after=$R1" > "$OUT/minio-restarts.txt"
    if [ "$APPROVED" = 1 ]; then
        if ! [[ "$R0" =~ ^[0-9]+$ && "$R1" =~ ^[0-9]+$ ]]; then
            echo "bench: MinIO's restart count could not be read (before: $R0, after: $R1): the gate's results are not valid" >&2
        elif [ "$R0" != "$R1" ]; then
            echo "bench: MinIO restarted during the gate (restart count $R0, then $R1): its results are not valid" >&2
        fi
        if ! [[ "$R0" =~ ^[0-9]+$ && "$R0" = "$R1" ]]; then
            echo "result_valid=no (MinIO restart check failed)" >> "$OUT/run.txt"
            rc=1
        fi
    fi
fi

for i in $(seq "${#SAMPLED[@]}"); do
    h=${SAMPLED[$((i - 1))]}; label=${LABELS[$((i - 1))]}
    if [ $APPROVED = 1 ]; then
        [ "$i" -gt "$HUBS" ] || hub_stats "$i" > "$OUT/hub$i-stats.json" || true
        remote "$h" "kill \$(cat /srv/metrics/$STAMP-$GATE.pid) 2>/dev/null" || true
    else [ "$i" -gt "$HUBS" ] || hub_stats "$i"; remote "$h" "kill \$(cat /srv/metrics/$STAMP-$GATE.pid)"; fi
    copy_from "$h" "/srv/metrics/$STAMP-$GATE.stats" "$OUT/$label-docker-stats.log" || true
done
if [ $APPROVED = 1 ]; then
    transfer_failed=0
    if [ ! -s "$OUT/.expected" ]; then
        echo "bench: no benchmark commands recorded" >&2; transfer_failed=1
    else
        # Only drivers actually selected (or the first server) have results.
        while read -r h; do
            copy_from "$h" "/srv/bench/results/$STAMP-$GATE/." "$OUT/" ||
                { echo "bench: could not fetch results from $h" >&2; transfer_failed=1; }
        done < <(awk '!seen[$1]++ {print $1}' "$OUT/.expected")
        while read -r h file; do
            [ -s "$OUT/$file" ] || { echo "bench: missing result $file from $h" >&2; transfer_failed=1; }
        done < "$OUT/.expected"
        rm "$OUT/.expected"
    fi
    if [ "$transfer_failed" = 1 ]; then echo "result_valid=no (missing benchmark results)" >> "$OUT/run.txt"; rc=1; fi
    for md in "$OUT"/*.md; do [ -f "$md" ] && cat "$md" || true; done
    gate_report "$GATE" "$OUT" || rc=1
    echo "== results in $OUT (exit $rc; non-zero: a missed gate or an error, see the *.log files)"
else
    case $GATE in
        objects|openscion|scale|spaces) SRC=("$HUB1") ;;
        scaling|yb-scale) SRC=("${DRIVER_IPS[@]}") ;;
        *) SRC=("$(addr "$NAME-driver${DRIVER:-1}")") ;;
    esac
    for h in "${SRC[@]}"; do copy_from "$h" "/srv/bench/results/$STAMP-$GATE/." "$OUT/"; done
fi
exit $rc
