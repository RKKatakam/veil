#!/usr/bin/env bash
# Collect logs and metrics from every droplet into deploy/results/NAME/logs-<stamp>/
# (docs/DEPLOY.md, "Logs and metrics"): container logs (server, cache,
# database), the server's counters, the docker-stats samples bench.sh
# recorded, memory and disk (MinIO's data on the storage droplet), and the
# kernel's log tail.
set -euo pipefail
# The steps on the machines are shared with deploy/gcp, which runs this
# script with VEIL_KIT=gcp: then its lib.sh is the one sourced.
case ${VEIL_KIT:-do} in do|gcp) ;; *) echo "invalid VEIL_KIT '${VEIL_KIT:-}' (do or gcp)" >&2; exit 2 ;; esac
. "$(dirname "$0")/../${VEIL_KIT:-do}/lib.sh"
[ $# -eq 0 ] || { echo "logs: unknown argument '$1' (usage: logs.sh [--approve|--dry-run])" >&2; exit 2; }
[ $APPROVED = 1 ] && require_created
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=$DO_ROOT/deploy/results/$NAME/logs-$STAMP
[ $APPROVED = 1 ] && mkdir -p "$OUT"
# The storage droplet: the space MinIO's data takes and what is left.
MINIO_DISK='df -h /srv/minio /mnt/minio-data 2>/dev/null; df -i /srv/minio /mnt/minio-data 2>/dev/null; du -sh /srv/minio /mnt/minio-data 2>/dev/null'
capture() { # file, remote command
    if [ "$APPROVED" = 0 ]; then remote "$ip" "$2"
    elif [ "$1" = server-stats.json ]; then remote "$ip" "$2" > "$d/$1" 2>/dev/null || true
    else remote "$ip" "$2" > "$d/$1" 2>&1 || true; fi
}
while read -r role name size; do
    ip=$(addr "$name"); d=$OUT/$name
    [ "$APPROVED" = 0 ] || mkdir -p "$d"
    capture containers.log 'for c in $(docker ps -aq); do n=$(docker inspect -f "{{.Name}}" $c | tr -d /); echo "### $n"; docker logs --tail 5000 $c 2>&1; done'
    capture system.txt 'docker ps -a --no-trunc; echo; free -m; echo; df -h /; echo; uptime; echo; dmesg -T 2>/dev/null | tail -50'
    case $role in
        hub) capture server-stats.json 'docker kill -s USR1 veil-server >/dev/null 2>&1; sleep 1; docker exec veil-server cat /var/lib/veil/stats.json'
             copy_from "$ip" /srv/metrics "$d/" || true ;;
        db)  capture pg-stat-statements.txt 'docker exec pg psql -U veil -d veil -c "select calls, mean_exec_time, left(query,80) q from pg_stat_statements order by calls desc limit 30"' ;;
        yb)  priv=PRIVATE_IP; [ "$APPROVED" = 0 ] || priv=$(priv_of "$name")
             capture yb.txt "docker exec yb bin/ysqlsh -h $priv -c 'select * from yb_servers()' -c 'select count(*) as tablets_here from yb_local_tablets'" ;;
        minio) capture minio-disk.txt "$MINIO_DISK" ;;
    esac
done < <(droplets)
[ $APPROVED = 1 ] && echo "== logs in $OUT" || true
