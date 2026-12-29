# Local tools common to both provider test suites. Each fake ssh records
# commands in FAKE_SSH_LOG. Only copy results from the requested host/run.
install_test_tools() {
    cat > "$1/scp" <<'SCP'
#!/usr/bin/env bash
set -euo pipefail
echo "scp $*" >> "${FAKE_SSH_LOG:?}"
src=${@: -2:1}; dest=${!#}
[[ "$src" == root@*:/srv/bench/results/*/. ]] || exit 0
host=${src%%:*}; run=${src#*/results/}; run=${run%/.}
[ "${FAKE_COPY_ERROR:-0}" = 0 ] || exit 1
while read -r line; do
    [[ "$line" == ssh*" $host "*"timeout --kill-after="*" --out /work/results/$run/"* ]] || continue
    file=${line#* --out /work/results/$run/}; file=${file%% *}
    [[ "$file" != "${FAKE_MISSING_RESULT:-}" && "$file" =~ ^[A-Za-z0-9@-]+\.json$ ]] || continue
    mode=${line#* --mode }; mode=${mode%% *}
    clients=${line#* --clients }; clients=${clients%% *}
    projects=${line#* --projects }; projects=${projects%% *}
    printf '{"runs":[{"mode":"%s","clients":%s,"projects":%s,"ops_per_s":432.0,"errors":0}]}\n' \
        "$mode" "${clients%%,*}" "${projects%%,*}" > "$dest/$file"
done < "$FAKE_SSH_LOG"
SCP
    cat > "$1/docker" <<'DOCKER'
#!/usr/bin/env bash
case "$1" in save) echo "fake image $2" ;; image) echo "sha256:fake revision=fake" ;; esac
exit 0
DOCKER
    printf '#!/usr/bin/env bash\ncat\n' > "$1/zstd"
}
