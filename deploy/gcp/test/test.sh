#!/usr/bin/env bash
# Tests of the Google Cloud kit without Google Cloud (docs/DEPLOY.md §12.8):
# a fake `gcloud` (test/fake-gcloud: a made-up project that remembers what
# was created, stopped and deleted), and fake ssh, scp, docker and curl on
# PATH record what the scripts would do. Optionally set VEIL_GCP_REAL_GCLOUD
# to a gcloud binary for an isolated, unauthenticated syntax check (10).
# Everything runs under a temporary directory inside the worktree's .scratch/.
set -euo pipefail
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
HERE=$(cd "$(dirname "$0")" && pwd); GCP=$(cd "$HERE/.." && pwd); ROOT=$(cd "$GCP/../.." && pwd)
T=$ROOT/.scratch/gcp-test-$$; mkdir -p "$T"
trap '[ "${KEEP_TEST_DIR:-0}" = 1 ] || { [[ -n "${T:-}" && -n "${ROOT:-}" && "$T" == "$ROOT/.scratch/gcp-test-"* ]] && rm -rf -- "$T"; }' EXIT
export FAKE_GCLOUD_DIR=$T/project; mkdir -p "$FAKE_GCLOUD_DIR"
export FAKE_GCLOUD_LOG=$T/gcloud.log FAKE_SSH_LOG=$T/ssh.log FAKE_CURL_LOG=$T/curl.log FAKE_GCLOUD_ARGV=$T/argv.log
: > "$FAKE_GCLOUD_LOG"; : > "$FAKE_SSH_LOG"; : > "$FAKE_CURL_LOG"
mkdir -p "$T/bin"; cp "$HERE/fake-gcloud" "$T/bin/gcloud"
# Also every call's argv, quoted, for the real CLI's syntax check (10).
sed -i 's|^echo "gcloud \$\*" >> "${FAKE_GCLOUD_LOG:?}"|&\nprintf "%q " "$@" >> "$FAKE_GCLOUD_ARGV"; echo >> "$FAKE_GCLOUD_ARGV"|' "$T/bin/gcloud"
cat > "$T/bin/curl" <<'CURL'
#!/usr/bin/env bash
echo "curl $*" >> "${FAKE_CURL_LOG:?}"
if [[ " $* " == *" -K - "* ]]; then
    cfg=$(cat); [[ "$cfg" == *'header = "Authorization: Bearer '* ]] || { echo "fake-curl: no token header on stdin" >&2; exit 1; }
    if [[ "$*" == *pageToken=* ]]; then cat "${FAKE_SKUS2:?}"; else cat "${FAKE_SKUS:?}"; fi
    exit 0
fi
[[ "$*" == *"%{http_code}"* ]] && printf 404
exit 0
CURL
# ssh as the real one: without -n it reads all of stdin. A gate's benchmark
# command can trigger a Spot reclaim: the first name in $FAKE_GCLOUD_DIR/preempt
# is stopped (TERMINATED) and a compute.instances.preempted operation recorded.
cat > "$T/bin/ssh" <<'SSH'
#!/usr/bin/env bash
echo "ssh $*" >> "${FAKE_SSH_LOG:?}"
[[ " $* " == *" -n "* ]] || cat > /dev/null
D=$FAKE_GCLOUD_DIR
if [[ "$*" == *"timeout --kill-after"* ]] && [ -s "$D/preempt" ]; then
    name=$(head -1 "$D/preempt"); sed -i 1d "$D/preempt"
    if [ "${FAKE_SIGNAL:-both}" != operations ]; then
        awk -v n="$name" '$1 == n {$3 = "TERMINATED"} {print}' "$D/instances" > "$D/i.tmp"; mv "$D/i.tmp" "$D/instances"
    fi
    [ "${FAKE_SIGNAL:-both}" = instances ] || echo "op-$(( $(wc -l < "$D/ops") + 1 )) $name 2026-11-14T10:00:00.000-08:00" >> "$D/ops"
fi
# $D/break-lists: gcloud's listings fail from the gate on (fake-gcloud).
if [[ "$*" == *"timeout --kill-after"* ]] && [ -f "$D/break-lists" ]; then cp "$D/break-lists" "$D/lists-broken"; fi
# A server remembers the object layout it was started in, by machine (its
# HostKeyAlias: a restarted VM's address changes), and its stats.json says
# it: the one --object-layout names, else this fake server's default, objects.
alias=$(sed -n 's/.*-o HostKeyAlias=\([^ ]*\) .*/\1/p' <<<"$*")
if [[ "$*" == *"select yb_is_database_colocated()"* ]]; then
    layout=hash; [[ "$*" == *"WITH COLOCATION = true"* ]] && layout=colocated
    [ -e "$D/db-layout" ] || echo "$layout" > "$D/db-layout"
    [ "$layout" = "$(cat "$D/db-layout")" ] || { echo "database exists in another layout" >&2; exit 1; }
fi
if [[ "$*" == *"docker info"* && "$alias" == "${FAKE_UNREADY:-none}" ]]; then exit 1; fi
if [[ "$*" == *"docker run -d --name veil-server "* ]]; then
    l=$(sed -n 's/.* --object-layout \([a-z]*\).*/\1/p' <<<"$*"); echo "${l:-objects}" > "$D/layout-$alias"
fi
case "$*" in
    *"cat /var/lib/veil/hub-"*) echo "fake-server-key-material" ;;
    *"cat /var/lib/veil/stats.json"*) l=$(cat "$D/layout-$alias" 2>/dev/null); echo "{\"landing_batches\": 0${l:+, \"object_layout\": \"$l\"}}" ;;
    *"{{.RestartCount}}' minio"*) [ "${FAKE_BAD_STORE:-0}" = 0 ] || exit 1; echo 0 ;;
esac
exit 0
SSH
. "$ROOT/deploy/test-tools.sh"
install_test_tools "$T/bin"
# No real delays while the fake is deliberately unreachable.
printf '#!/usr/bin/env bash\nexit 0\n' > "$T/bin/sleep"
chmod +x "$T"/bin/*
export PATH=$T/bin:$PATH
# The kit under test, with its state and results under $T.
mkdir -p "$T/kit/"{do,gcp}
cp "$GCP/"*.{sh,py} "$T/kit/gcp/"
cp -r "$GCP/cloud-init" "$T/kit/gcp/"
cp "$GCP/../do/"*.sh "$T/kit/do/"
sed -i "s|^DO_ROOT=.*|DO_ROOT=$ROOT|; s|^STATE=\$GCP_HERE/state/\$NAME|STATE=$T/state/\$NAME|" "$T/kit/gcp/lib.sh"
sed -i "s|OUT=\$DO_ROOT/deploy/results/|OUT=$T/results/|" "$T/kit/do/bench.sh" "$T/kit/do/logs.sh"
sed -i "s|^RESULTS=\$DO_ROOT/deploy/results/\$NAME|RESULTS=$T/results/\$NAME|" "$T/kit/gcp/bench.sh"
K=$T/kit/gcp
export VEIL_GCP_ENV=$T/env
cat > "$VEIL_GCP_ENV" <<ENV
VEIL_GCP_PROJECT=veil-kit-test-1
VEIL_GCP_NAME=veil-kit
VEIL_GCP_OPERATOR_IP=203.0.113.200
VEIL_GCP_DB_PASSWORD=secret-db-pass
ENV
chmod 600 "$VEIL_GCP_ENV"
SA_SECRET=SECRET-SA-KEY-CONTENT-7f3a
printf '{"type": "service_account", "private_key": "%s"}\n' "$SA_SECRET" > "$T/sa.json"; chmod 600 "$T/sa.json"
fail=0; n_ok=0
check() { if eval "$2"; then echo "   ok    $1"; n_ok=$((n_ok + 1)); else echo "   FAIL  $1"; fail=1; fi; }
reset_project() { rm -rf "$FAKE_GCLOUD_DIR"; mkdir -p "$FAKE_GCLOUD_DIR"; : > "$FAKE_GCLOUD_LOG"; }
GATES=$(. "$ROOT/deploy/gates.sh" >/dev/null 2>&1; echo "$GATES_ALL")

echo "== 1. dry runs, .env permissions, flag typos"
chmod 644 "$VEIL_GCP_ENV"
rc=0; out=$("$K/estimate.sh" 2>&1) || rc=$?; check "a world-readable .env is refused" '[ "$rc" != 0 ] && [[ "$out" == *"refusing a group- or world-readable file"* ]]'
chmod 600 "$VEIL_GCP_ENV"
dry_rc=""
for s in preflight estimate configure logs destroy; do "$K/$s.sh" >/dev/null 2>&1 || dry_rc+=" $s"; done
"$K/estimate.sh" --live >/dev/null 2>&1 || dry_rc+=" estimate--live"
"$K/destroy.sh" --check >/dev/null 2>&1 || dry_rc+=" destroy--check"
for g in $GATES; do [ "$g" = spaces ] && continue; "$K/bench.sh" "$g" >/dev/null 2>&1 || dry_rc+=" bench-$g"; done
out=$("$K/create.sh" 2>&1) || dry_rc+=" create"
check "every script's dry run of the full topology exits 0 (failed:${dry_rc:- none})" '[ -z "$dry_rc" ]'
check "create.sh's dry run prints the plan, the estimate and the commands" '[[ "$out" == *"veil-kit-minio       c2d-standard-16  on-demand boot 20 GB, 1 x 375 GB local NVMe SSD"* && "$out" == *"planned 8 hours:"* && "$out" == *"would run: gcloud compute instances create veil-kit-hub --zone=us-central1-a"* ]]'
check "no gcloud, ssh, scp or curl call without --approve" '[ ! -s "$FAKE_GCLOUD_LOG" ] && [ ! -s "$FAKE_SSH_LOG" ] && [ ! -s "$FAKE_CURL_LOG" ]'
check "dry runs touch nothing on disk (no state, no results)" '[ ! -e "$T/state" ] && [ ! -e "$T/results" ]'
check "flag typos and stray arguments are refused" '
    ! "$K/create.sh" --aprove >/dev/null 2>&1 && ! "$K/destroy.sh" --chcek >/dev/null 2>&1 &&
    ! "$K/configure.sh" --aprove >/dev/null 2>&1 && ! "$K/estimate.sh" --lve >/dev/null 2>&1 &&
    ! "$K/logs.sh" --aprove >/dev/null 2>&1 && ! "$K/bench.sh" --aprove pull >/dev/null 2>&1 &&
    ! "$K/preflight.sh" --aprove >/dev/null 2>&1 && ! "$K/bench.sh" nosuchgate >/dev/null 2>&1'
check "invalid settings are refused: a name, a zone of another region, a Spot model, a size, an object layout" '
    ! VEIL_GCP_NAME=Veil_Big "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_ZONE=europe-west1-b "$K/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_GCP_OBJECT_LAYOUT=loose "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_OBJECT_LAYOUT=packs "$K/estimate.sh" >/dev/null 2>&1 && VEIL_GCP_OBJECT_LAYOUT=objects "$K/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_GCP_SPOT=some "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_SIZE_HUB="c2d standard" "$K/estimate.sh" >/dev/null 2>&1'
out=$("$K/bench.sh" spaces 2>&1 || true)
check "the spaces gate (DigitalOcean Spaces) is refused" '[[ "$out" == *"the gcp kit has none"* ]]'
check "still no gcloud call" '[ ! -s "$FAKE_GCLOUD_LOG" ]'

echo "== 2. the approval gate and credentials"
rc=0; out=$(VEIL_GCP_PROJECT= "$K/create.sh" --approve 2>&1) || rc=$?; check "--approve without a project refuses" '[ "$rc" != 0 ] && [[ "$out" == *"needs VEIL_GCP_PROJECT"* ]]'
rc=0; out=$(FAKE_GCLOUD_ACCOUNT= "$K/create.sh" --approve 2>&1) || rc=$?
check "--approve without a key file or an active gcloud account refuses, having only asked gcloud who is logged in" '[ "$rc" != 0 ] && [[ "$out" == *"needs VEIL_GCP_CREDENTIALS"* ]] && [ "$(grep -vc "^gcloud auth list" "$FAKE_GCLOUD_LOG")" = 0 ] && [ ! -e "$T/state" ]'
chmod 644 "$T/sa.json"
rc=0; out=$(VEIL_GCP_CREDENTIALS=$T/sa.json "$K/create.sh" --approve 2>&1) || rc=$?
check "a group- or world-readable key file is refused" '[ "$rc" != 0 ] && [[ "$out" == *"refusing a group- or world-readable file"* ]] && [ ! -e "$T/state" ]'
chmod 600 "$T/sa.json"
echo "VEIL_GCP_CREDENTIALS=$T/sa.json" >> "$VEIL_GCP_ENV"
check "--approve on estimate.sh without --live, or on configure/bench/logs before create.sh, refuses" '
    ! "$K/estimate.sh" --approve >/dev/null 2>&1 && ! "$K/configure.sh" --approve >/dev/null 2>&1 &&
    ! "$K/bench.sh" --approve pull >/dev/null 2>&1 && ! "$K/logs.sh" --approve >/dev/null 2>&1'
rc=0; out=$(VEIL_GCP_OPERATOR_IP=0.0.0.0/0 "$K/create.sh" --approve 2>&1) || rc=$?
check "create.sh refuses a wildcard or CIDR operator address" '[ "$rc" != 0 ] && [[ "$out" == *"invalid VEIL_GCP_OPERATOR_IP"* ]]'
rc=0; out=$(VEIL_GCP_SIZE_OBJECTS=e2-standard-16 "$K/create.sh" --approve 2>&1) || rc=$?
check "create.sh refuses an E2 or shared-core storage machine (no dedicated vCPUs, no local SSD; BUG-2431)" '[ "$rc" != 0 ] && [[ "$out" == *"cannot be the storage machine"* ]]'
refused=0; for t in t2d-standard-16 c3d-standard-16; do
    o=$(VEIL_GCP_SIZE_OBJECTS=$t "$K/estimate.sh" 2>&1) && continue; [[ "$o" == *"cannot be the storage machine"* ]] && refused=$((refused + 1)); done
check "a storage type that cannot take an attached local SSD (T2D, C3D) is refused before anything is made" '[ $refused = 2 ]'
check "no resource command so far" '! grep -qE "^gcloud compute (networks|firewall-rules|instances|disks)" "$FAKE_GCLOUD_LOG"'

echo "== 3. create.sh --approve: the full topology, hybrid Spot"
reset_project
out_c=$("$K/create.sh" --approve 2>&1); rc=$?
S=$T/state/veil-kit
check "create.sh --approve succeeds" '[ $rc = 0 ] && [[ "$out_c" == *"== created."* ]]'
seq_got=$(awk '{print $2, $3, $4}' "$FAKE_GCLOUD_LOG" | tr '\n' ';')
# The three YugabyteDB nodes (the 5th to 7th machines) have a data disk, labelled too.
seq_want="compute networks create;compute networks subnets;compute firewall-rules create;compute firewall-rules create;$(for i in $(seq 10); do printf 'compute instances create;compute disks add-labels;'; case $i in 5|6|7) printf 'compute disks add-labels;' ;; esac; done)compute instances list;"
check "it issues exactly: network, subnet, two firewall rules, ten VMs each with its disk labelled (and each database machine's data disk), one address listing" '[ "$seq_got" = "$seq_want" ]'
check "every call names the project and gets credentials from the key file's path in the environment, prompts off" '[ "$(grep -vc -- "--project=veil-kit-test-1$" "$FAKE_GCLOUD_LOG")" = 0 ] && [ "$(sort -u "$FAKE_GCLOUD_DIR/env.log")" = "cred=$T/sa.json prompts=1" ]'
check "the network is the run's own: a custom subnet in the region" 'grep -q "^gcloud compute networks create veil-kit-net --subnet-mode=custom" "$FAKE_GCLOUD_LOG" && grep -q "^gcloud compute networks subnets create veil-kit-subnet --network=veil-kit-net --region=us-central1 --range=10.42.0.0/24" "$FAKE_GCLOUD_LOG"'
check "from outside only the operator's address, on 22 and 8443; inside, the run's tagged machines" '
    grep -q "^gcloud compute firewall-rules create veil-kit-operator --network=veil-kit-net --direction=INGRESS --action=ALLOW --rules=tcp:22,tcp:8443 --source-ranges=203.0.113.200/32 --target-tags=veil-kit " "$FAKE_GCLOUD_LOG" &&
    grep -q "^gcloud compute firewall-rules create veil-kit-internal --network=veil-kit-net --direction=INGRESS --action=ALLOW --rules=tcp,udp,icmp --source-tags=veil-kit --target-tags=veil-kit " "$FAKE_GCLOUD_LOG" &&
    [ "$(grep -o -- "--source-ranges=[^ ]*" "$FAKE_GCLOUD_LOG" | sort -u)" = "--source-ranges=203.0.113.200/32" ]'
creates=$(grep "^gcloud compute instances create" "$FAKE_GCLOUD_LOG")
check "ten VMs, each labelled veil-run=veil-kit, tagged veil-kit, in the one zone and subnet, no service account" '[ "$(grep -c . <<<"$creates")" = 10 ] && [ "$(grep -c -- "--zone=us-central1-a --machine-type=[^ ]* --subnet=veil-kit-subnet .*--labels=veil-run=veil-kit,veil-role=[a-z]* --tags=veil-kit .*--no-service-account --no-scopes" <<<"$creates")" = 10 ]'
check "Spot exactly for the 3 servers, the balancer and the 2 drivers (stop when reclaimed)" '[ "$(grep -c -- "--provisioning-model=SPOT --instance-termination-action=STOP" <<<"$creates")" = 6 ] && [ "$(grep -- "--provisioning-model=SPOT" <<<"$creates" | awk "{print \$5}" | tr "\n" " ")" = "veil-kit-hub veil-kit-hub2 veil-kit-hub3 veil-kit-lb veil-kit-driver1 veil-kit-driver2 " ]'
check "sizes: c2d-standard-16 servers and storage, e2-standard-4 balancer, c2d-standard-8 YugabyteDB and drivers" 'grep -q "create veil-kit-hub3 --zone=us-central1-a --machine-type=c2d-standard-16" <<<"$creates" && grep -q "create veil-kit-lb --zone=us-central1-a --machine-type=e2-standard-4" <<<"$creates" && grep -q "create veil-kit-yb2 --zone=us-central1-a --machine-type=c2d-standard-8" <<<"$creates" && grep -q "create veil-kit-driver2 --zone=us-central1-a --machine-type=c2d-standard-8" <<<"$creates"'
check "the storage machine is on-demand with one local NVMe SSD; nothing else has one" '[ "$(grep -c -- "--local-ssd=interface=NVME" <<<"$creates")" = 1 ] && grep "create veil-kit-minio " <<<"$creates" | grep -q -- "--local-ssd=interface=NVME" && ! grep "create veil-kit-minio " <<<"$creates" | grep -q SPOT && ! grep "create veil-kit-yb" <<<"$creates" | grep -q SPOT'
check "the metadata: OS Login off, the project's SSH keys blocked, user-data from the run's state; nothing else" '[ "$(grep -o -- "--metadata[^ ]*" <<<"$creates" | sort -u | tr "\n" " ")" = "--metadata-from-file=user-data=$S/user-data.yaml --metadata=enable-oslogin=FALSE,block-project-ssh-keys=TRUE " ]'
pub=$(cat "$S/id_ed25519.pub")
check "user-data is the cloud-init with the run's public key as root's only key, and no private key" 'grep -qxF "      $pub" "$S/user-data.yaml" && [ "$(grep -c "ssh-ed25519" "$S/user-data.yaml")" = 1 ] && ! grep -q "PRIVATE KEY\|@@" "$S/user-data.yaml" && grep -q "^disable_root: false" "$S/user-data.yaml" && grep -q "PermitRootLogin prohibit-password" "$S/user-data.yaml"'
. "$S/state.env"
check "state holds the ten addresses and the bucket; the key, user-data and state are private" '[ "$IP_veil_kit_hub" = 203.0.113.1 ] && [ "$PRIV_veil_kit_minio" = 10.42.0.10 ] && [[ "$BUCKET" == veil-kit-objects-* ]] && [ "$(stat -c %a "$S")" = 700 ] && [ "$(stat -c %a "$S/state.env")" = 600 ] && [ "$(stat -c %a "$S/id_ed25519")" = 600 ] && [ "$(stat -c %a "$S/user-data.yaml")" = 600 ]'
rc=0; out=$("$K/create.sh" --approve 2>&1) || rc=$?; check "a second create.sh refuses while state exists" '[ "$rc" != 0 ] && [ -s "$S/state.env" ] && [[ "$out" == *"destroy.sh first"* ]]'
out=$(VEIL_GCP_SPOT=none VEIL_GCP_NAME=veil-kit-od "$K/create.sh" 2>&1)
check "VEIL_GCP_SPOT=none: no Spot VM; =all: all ten" '! grep -q -- "--provisioning-model=SPOT" <<<"$out" && [ "$(VEIL_GCP_SPOT=all VEIL_GCP_NAME=veil-kit-all "$K/create.sh" 2>&1 | grep -c -- "--provisioning-model=SPOT")" = 10 ]'

echo "== 4. estimate.sh"
out=$("$K/estimate.sh" 2>/dev/null)
check "the hybrid plan: \$3.815 an hour, \$30.52 for 8 hours; the three models priced" '[[ "$out" == *"hourly rate:                 \$3.815"* && "$out" == *"planned 8 hours:            \$30.52"* && "$out" == *"on-demand (VEIL_GCP_SPOT=none)"*"5.460     43.68"* && "$out" == *"all Spot (all; database and storage too)"*"2.820     22.56"* ]]'
check "it prices the local SSD, the boot disks, the addresses, a forgotten month and stopped VMs" '[[ "$out" == *"local SSD (MinIO'"'"'s data)   375 GiB NVMe     on-demand      0.041"* && "$out" == *"boot disks (pd-balanced)   1140 GiB"* && "$out" == *"database data (pd-ssd)     1500 GiB         -              0.349"* && "$out" == *"4 std + 6 spot"* && "$out" == *"a whole month forgotten:     \$2784.64"* && "$out" == *"stopped VMs, a month:        \$369.00"* ]]'
out0=$(VEIL_GCP_DB_DISK_GB=0 "$K/estimate.sh" 2>/dev/null)
check "without data disks (VEIL_GCP_DB_DISK_GB=0) the plan is the boot disks alone: \$3.465 an hour" '[[ "$out0" == *"hourly rate:                 \$3.465"* && "$out0" != *"database data"* && "$out0" == *"stopped VMs, a month:        \$114.00"* ]]'
check "a database disk of another type or size is refused" '! VEIL_GCP_DB_DISK_TYPE=hyperdisk-extreme "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_DB_DISK_GB=5 "$K/estimate.sh" >/dev/null 2>&1 && [[ "$(VEIL_GCP_DB_DISK_TYPE=pd-balanced "$K/estimate.sh" 2>/dev/null)" == *"database data (pd-balanced) 1500 GiB"* ]]'
check "a plan of \$100 or more is refused (27 hours), 26 hours is not; an unknown type is refused" '! VEIL_GCP_HOURS=27 "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_HOURS=27 "$K/create.sh" >/dev/null 2>&1 && VEIL_GCP_HOURS=26 "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_SIZE_HUB=n2-standard-16 "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_SIZE_OBJECTS=e2-standard-8 "$K/estimate.sh" >/dev/null 2>&1'
sku() { printf '{"description":"%s","serviceRegions":["us-central1"],"pricingInfo":[{"pricingExpression":{"tieredRates":[{"unitPrice":{"units":"0","nanos":%s}}]}}]}' "$1" "$2"; }
{ printf '{"skus":['; sku "C2D AMD Instance Core running in Americas" 30000000; printf ,; sku "C2D AMD Instance Ram running in Americas" 4000000; printf ,
  sku "Spot Preemptible C2D AMD Instance Core running in Americas" 10000000; printf ,; sku "Spot Preemptible C2D AMD Instance Ram running in Americas" 1000000; printf ,
  sku "E2 Instance Core running in Americas" 20000000; printf '],"nextPageToken":"page2"}\n'; } > "$T/skus1.json"
{ printf '{"skus":['; sku "E2 Instance Ram running in Americas" 3000000; printf ,; sku "Spot Preemptible E2 Instance Core running in Americas" 10000000; printf ,
  sku "Spot Preemptible E2 Instance Ram running in Americas" 1000000; printf ,; sku "SSD backed Local Storage" 80000000; printf ,
  sku "Balanced PD Capacity" 100000000; printf ,; sku "SSD backed PD Capacity" 200000000; printf ,; sku "External IP Charge on a Standard VM" 5000000; printf ,; sku "External IP Charge on a Spot Preemptible VM" 2500000; printf ']}\n'; } > "$T/skus2.json"
: > "$FAKE_GCLOUD_LOG"
out=$(FAKE_SKUS=$T/skus1.json FAKE_SKUS2=$T/skus2.json "$K/estimate.sh" --live --approve 2>&1); rc=$?
check "--live --approve prices from the Billing Catalog's two pages (\$3.435 an hour with the made-up SKUs, the data disks at their \$0.20 a GiB)" '[ $rc = 0 ] && [[ "$out" == *"hourly rate:                 \$3.435"* && "$out" == *"planned 8 hours:            \$27.48"* && "$out" == *"database data (pd-ssd)     1500 GiB         -              0.411"* ]] && [ "$(grep -c "cloudbilling.googleapis.com/v1/services/6F81-5844-456A/skus" "$FAKE_CURL_LOG")" = 2 ]'
check "the access token went to curl on stdin only: in no command line and no output" '! grep -q "fake-access-token" "$FAKE_CURL_LOG" "$FAKE_GCLOUD_LOG" && [[ "$out" != *"fake-access-token"* ]] && [ "$(grep -c "^gcloud auth print-access-token" "$FAKE_GCLOUD_LOG")" = 1 ]'
rc=0; out=$(FAKE_SKUS=$T/skus2.json FAKE_SKUS2=$T/skus2.json "$K/estimate.sh" --live --approve 2>&1) || rc=$?
check "a live price that is missing (no C2D SKUs) is unknown, and the estimate refuses" '[ "$rc" != 0 ] && [[ "$out" == *"unknown"* && "$out" == *"cannot bound the total cost"* ]]'

for sku in "Balanced PD Capacity" "SSD backed PD Capacity" "External IP Charge on a Spot" "SSD backed Local Storage"; do
    sed "s/$sku/omitted/" "$T/skus2.json" > "$T/incomplete.json"
    rc=0; out=$(FAKE_SKUS=$T/skus1.json FAKE_SKUS2=$T/incomplete.json "$K/estimate.sh" --live --approve 2>&1) || rc=$?
    check "missing $sku is not priced from offline defaults" '[ "$rc" = 1 ] && [[ "$out" == *"unknown disk or IP prices"* ]]'
done

echo "== 5. configure.sh --approve through the shared steps"
: > "$FAKE_SSH_LOG"
g_before=$(wc -l < "$FAKE_GCLOUD_LOG")
out_cfg=$("$K/configure.sh" --approve gcpkit-test 2>&1 </dev/null); rc=$?
check "configure.sh --approve succeeds" '[ $rc = 0 ] && [[ "$out_cfg" == *"== configured."* && "$out_cfg" == *"deploy/gcp/bench.sh --approve"* ]]'
check "it waits for cloud-init on all ten machines, as root with the run's key only" '[ "$(grep -c "cloud-init status --wait" "$FAKE_SSH_LOG")" = 10 ] && [ "$(grep "^ssh" "$FAKE_SSH_LOG" | grep -vc -- "-i $S/id_ed25519 .*-o IdentitiesOnly=yes")" = 0 ]'
check "MinIO's data on the storage machine's local NVMe SSD (a file system made only when it has none, an inode per 4 KiB: BUG-2941)" 'grep "root@203.0.113.10" "$FAKE_SSH_LOG" | grep -q "dev=/dev/disk/by-id/google-local-nvme-ssd-0;.*blkid \$dev >/dev/null 2>&1 || mkfs.ext4 -q -F -i 4096 .*mount -o discard,defaults,noatime \$dev /mnt/minio-data"'
check "MinIO is started directly (the server binary, never the image's setup script), its data on the SSD" 'grep -q "docker run -d --name minio .*-v /mnt/minio-data:/bitnami/minio/data .*--entrypoint /opt/bitnami/minio/bin/minio .* server --certs-dir /certs" "$FAKE_SSH_LOG"'
check "the certificate names the storage machine, and localhost (BUG-2432)" 'openssl x509 -in "$S/tls/server.pem" -noout -text | grep -q "DNS:veil-kit-minio" && openssl x509 -in "$S/tls/server.pem" -noout -text | grep -q "DNS:localhost" && openssl x509 -in "$S/tls/server.pem" -noout -text | grep -q "IP Address:10.42.0.10"'
check "three YugabyteDB nodes, three servers, the balancer; no spaces.env (no Spaces here)" '[ "$(grep -c "bin/yugabyted start" "$FAKE_SSH_LOG")" = 3 ] && [ "$(grep -c "docker run -d --name veil-server" "$FAKE_SSH_LOG")" = 3 ] && grep -q "docker run -d --name veil-lb" "$FAKE_SSH_LOG" && ! grep -q spaces.env "$FAKE_SSH_LOG" && [ ! -e "$S/spaces.env" ]'
check "configure.sh called no gcloud" '[ "$(wc -l < "$FAKE_GCLOUD_LOG")" = "$g_before" ]'
check "without VEIL_GCP_OBJECT_LAYOUT no server is given an object layout: each runs the server's default" '[ "$(grep -c "docker run -d --name veil-server" "$FAKE_SSH_LOG")" = 3 ] && ! grep -q -- "--object-layout" "$FAKE_SSH_LOG"'
out=$(VEIL_GCP_OBJECT_LAYOUT=objects "$K/configure.sh" gcpkit-test 2>&1 </dev/null); rc=$?
check "VEIL_GCP_OBJECT_LAYOUT=objects (dry run): every server would be started with --object-layout objects" '[ $rc = 0 ] && [ "$(grep -c "docker run -d --name veil-server .* --object-layout objects$" <<<"$out")" = 3 ]'
check "each YugabyteDB node keeps its data on its own data disk (a file system made only when it has none)" '[ "$(grep -c "dev=/dev/disk/by-id/google-veil-db-data;.*blkid \$dev >/dev/null 2>&1 || mkfs.ext4 .*mount -o discard,defaults,noatime \$dev /mnt/db-data" "$FAKE_SSH_LOG")" = 3 ] && [ "$(grep -c "docker run -d --name yb .*-v /mnt/db-data/yb:/root/var .*ysql_num_tablets=-1,ysql_num_shards_per_tserver=1 " "$FAKE_SSH_LOG")" = 3 ]'
check "Veil's database veil, colocated by default: made once, its layout checked; the servers' URLs name it" '[ "$(grep -c "CREATE DATABASE veil WITH COLOCATION = true" "$FAKE_SSH_LOG")" = 1 ] && grep -q "select yb_is_database_colocated()" "$FAKE_SSH_LOG" && grep -q "^VEIL_DATABASE_URL=postgres://yugabyte@10.42.0.5:5433/veil$" "$S/hub1.env" && grep -q "^VEIL_DATABASE_URL=postgres://yugabyte@10.42.0.7:5433/veil$" "$S/hub3.env"'
rc=0; out=$(VEIL_GCP_YB_LAYOUT=hash VEIL_GCP_YB_TABLETS=4 "$K/configure.sh" --approve gcpkit-test 2>&1 </dev/null) || rc=$?
check "persistent colocated database refuses hash layout" '[ $rc != 0 ] && [[ "$out" == *"exists in another layout"* ]]'
mv "$FAKE_GCLOUD_DIR/db-layout" "$T/original-layout"
: > "$FAKE_SSH_LOG"
out=$(VEIL_GCP_YB_LAYOUT=hash VEIL_GCP_YB_TABLETS=4 "$K/configure.sh" --approve gcpkit-test 2>&1 </dev/null); rc=$?
check "the hash layout: ysql_num_tablets=-1, VEIL_GCP_YB_TABLETS tablets a table on each node, database without colocation, and post-migrate tablet count assertion" '[ $rc = 0 ] && [ "$(grep -c "ysql_num_tablets=-1,ysql_num_shards_per_tserver=4 " "$FAKE_SSH_LOG")" = 3 ] && grep -q "CREATE DATABASE veil'"'"'" "$FAKE_SSH_LOG" && ! grep -q COLOCATION "$FAKE_SSH_LOG" && grep -q "yb_local_tablets .*expected 12" "$FAKE_SSH_LOG"'
mv "$T/original-layout" "$FAKE_GCLOUD_DIR/db-layout"
check "an unknown layout, invalid YB_NODES, or tablets with a colocated database, is refused" '! VEIL_GCP_YB_LAYOUT=sharded "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_YB_NODES=4 "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_YB_TABLETS=4 "$K/estimate.sh" >/dev/null 2>&1 && ! VEIL_GCP_YB_LAYOUT=hash VEIL_GCP_YB_TABLETS=0 "$K/estimate.sh" >/dev/null 2>&1'
out6_est=$(VEIL_GCP_YB_NODES=6 "$K/estimate.sh" 2>/dev/null)
out6_cfg=$(VEIL_GCP_YB_NODES=6 VEIL_GCP_YB_LAYOUT=hash VEIL_GCP_YB_TABLETS=2 "$K/configure.sh" gcpkit-test 2>&1 </dev/null)
check "6-node YugabyteDB: priced, 6 nodes joined, master flags on 3 masters only, local yb-proxy round-robin on each server, tablet assertion" '[[ "$out6_est" == *"veil-kit-yb6 (yb)"* && "$out6_est" == *"YugabyteDB x6 (VEIL_GCP_YB_NODES=6)"* ]] && [ "$(grep -c "bin/yugabyted start" <<<"$out6_cfg")" = 6 ] && [ "$(grep -c "set_flag --force enforce_tablet_replica_limits false" <<<"$out6_cfg")" = 3 ] && [ "$(grep -c "HAPROXY_BALANCE=roundrobin deploy/lb/haproxy-cfg.sh" <<<"$out6_cfg")" = 3 ] && [ "$(grep -c "docker run -d --name yb-proxy" <<<"$out6_cfg")" = 3 ] && [[ "$out6_cfg" == *"yb_local_tablets"*"expected 12"* ]]'
out=$(VEIL_GCP_YB_NODES=0 "$K/configure.sh" gcpkit-test 2>&1 </dev/null); rc=$?
pg_run=$(grep "docker run -d --name pg " <<<"$out")
check "PostgreSQL (dry run): on its data disk, sized on the machine, connections for the three servers' pools, durability on" '[ $rc = 0 ] && [[ "$out" == *"dev=/dev/disk/by-id/google-veil-db-data;"* ]] && [[ "$pg_run" == *"-v /mnt/db-data/pg:/var/lib/postgresql/data "* && "$pg_run" == *"m=\$(awk '"'"'/MemTotal/"* && "$pg_run" == *"-c max_connections=356 "* && "$pg_run" == *"-c shared_buffers=\$((m / 4))MB "* && "$pg_run" == *"-c shared_preload_libraries=pg_stat_statements "* && "$pg_run" == *"-c synchronous_commit=on -c fsync=on -c full_page_writes=on"* ]] && [[ "$pg_run" != *"=off"* ]]'
MIN_P=$(sed -n 's/^MINIO_ROOT_PASSWORD=//p' "$S/minio.env"); MIN_U=$(sed -n 's/^MINIO_ROOT_USER=//p' "$S/minio.env")

# Preserve every benchmark's evidence before isolated cases clear their state.
archive_results() {
    [ -d "$T/results" ] && [ -n "$(find "$T/results" -name run.txt -size +0c -print -quit)" ] ||
        { echo "no gate evidence to scan" >&2; exit 1; }
    find "$T/results" -type f -exec cat {} + >> "$T/evidence"
    cat "$FAKE_SSH_LOG" "$FAKE_GCLOUD_LOG" "$FAKE_GCLOUD_DIR/env.log" "$S/user-data.yaml" "$S/state.env" >> "$T/evidence"
    printf '%s\n' "$out" >> "$T/evidence"
    rm -rf "$T/results"
}
echo "== 6. bench.sh --approve and Spot reclaims"
res() { ls -d "$T"/results/veil-kit/*-"$1" 2>/dev/null | sort; }
rc=0; out=$("$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
r1=$(res pull)
check "a clean gate: one results directory, run.txt says no Spot VM was reclaimed and the result is valid" '[ $rc = 0 ] && [ "$(grep -c . <<<"$r1")" = 1 ] && grep -qx "spot_reclaimed_during=none" "$r1/run.txt" && grep -qx "result_valid=yes" "$r1/run.txt" && [ -s "$r1/topology.env" ] && grep -qx "SPOT=hybrid" "$r1/topology.env"'
check "its run.txt records the object layout the servers report (objects, this fake server's default), and every benchmark command is told it" 'grep -qx "object_layout=objects" "$r1/run.txt" && [ -s "$r1/commands.txt" ] && [ "$(grep -vc -- " --object-layout objects" "$r1/commands.txt")" = 0 ]'
check "it looked for preemptions in the zone and at the Spot VMs, before and after" '[ "$(grep -c "^gcloud compute operations list --zones=us-central1-a --filter=operationType=compute.instances.preempted" "$FAKE_GCLOUD_LOG")" = 2 ]'
archive_results; : > "$FAKE_GCLOUD_LOG"
echo veil-kit-driver1 > "$FAKE_GCLOUD_DIR/preempt"
rc=0; out=$("$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
mapfile -t rr < <(res pull)
check "a reclaim during the gate: two results directories, the gate rerun once and valid" '[ $rc = 0 ] && [ "${#rr[@]}" = 2 ] && [[ "${rr[1]}" == *-rerun-pull ]]'
check "the first run.txt: reclaimed driver1, result invalid, which directory reran it" 'grep -qx "spot_reclaimed_during=veil-kit-driver1" "${rr[0]}/run.txt" && grep -q "^result_valid=no" "${rr[0]}/run.txt" && grep -qx "rerun=$(basename "${rr[1]}")" "${rr[0]}/run.txt"'
check "the rerun's run.txt: rerun_of the first, nothing reclaimed, valid" 'grep -qx "rerun_of=$(basename "${rr[0]}")" "${rr[1]}/run.txt" && grep -qx "spot_reclaimed_during=none" "${rr[1]}/run.txt" && grep -qx "result_valid=yes" "${rr[1]}/run.txt"'
. "$S/state.env"
check "driver1 was started again, its new public address saved, and the rerun reached it there" 'grep -q "^gcloud compute instances start veil-kit-driver1 --zone=us-central1-a" "$FAKE_GCLOUD_LOG" && [ "$IP_veil_kit_driver1" = 198.51.100.1 ] && grep -q "root@198.51.100.1 .*timeout --kill-after" "$FAKE_SSH_LOG" && [ "$(grep -c "instances start" "$FAKE_GCLOUD_LOG")" = 1 ]'
check "the restarted driver1 is known by its name, not its new address (BUG-2458: an address another machine had earlier), and every ssh and scp pins the key by a machine's name" 'grep "root@198.51.100.1 .*timeout --kill-after" "$FAKE_SSH_LOG" | grep -q -- "-o HostKeyAlias=veil_kit_driver1 " && [ "$(grep -E "^(ssh|scp) " "$FAKE_SSH_LOG" | grep -vc -- "-o HostKeyAlias=veil_kit_[a-z0-9_]* ")" = 0 ]'
archive_results; : > "$FAKE_GCLOUD_LOG"
printf '%s\n' veil-kit-driver1 veil-kit-driver1 > "$FAKE_GCLOUD_DIR/preempt"
rc=0; out=$("$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
mapfile -t rr < <(res pull)
check "reclaimed during the rerun too: exit 3, both results invalid, no third run" '[ $rc = 3 ] && [ "${#rr[@]}" = 2 ] && grep -q "^result_valid=no" "${rr[0]}/run.txt" && grep -q "^result_valid=no" "${rr[1]}/run.txt" && [[ "$out" == *"not run a third time"* ]]'
archive_results; : > "$FAKE_GCLOUD_LOG"
awk '$1 == "veil-kit-driver1" {$3 = "RUNNING"} {print}' "$FAKE_GCLOUD_DIR/instances" > "$T/i"; mv "$T/i" "$FAKE_GCLOUD_DIR/instances"
for signal in operations instances; do
echo "$signal" > "$FAKE_GCLOUD_DIR/break-lists"
rc=0; out=$("$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
rm -f "$FAKE_GCLOUD_DIR/break-lists" "$FAKE_GCLOUD_DIR/lists-broken"
r1=$(res pull)
check "$signal query failing to say whether a Spot VM was reclaimed during the gate: exit 1 and the result is not valid" '[ $rc = 1 ] && [ "$(grep -c . <<<"$r1")" = 1 ] && grep -q "^result_valid=no (Google Cloud did not answer" "$r1/run.txt" && ! grep -q "^result_valid=yes" "$r1/run.txt" && [[ "$out" == *"its result is not valid"* ]]'
archive_results; : > "$FAKE_GCLOUD_LOG"
echo veil-kit-driver2 > "$FAKE_GCLOUD_DIR/preempt"
rc=0; out=$(FAKE_SIGNAL=$signal "$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
mapfile -t rr < <(res pull)
if [ "$signal" = operations ]; then
    check "an already running VM needs no start" '! grep -q "compute instances start" "$FAKE_GCLOUD_LOG"'
fi
check "$signal alone invalidates the first run and reruns once" '[ "$rc" = 0 ] && [ "${#rr[@]}" = 2 ] && grep -q "^result_valid=no" "${rr[0]}/run.txt" && grep -qx result_valid=yes "${rr[1]}/run.txt"'
archive_results; : > "$FAKE_GCLOUD_LOG"
done
rc=0; out=$(FAKE_BAD_STORE=1 "$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
check "failed storage validation is not overwritten by a clean Spot check" '[ "$rc" = 1 ] && grep -q "^result_valid=no" "$(res pull)/run.txt" && ! grep -q "^result_valid=yes" "$(res pull)/run.txt"'
archive_results
for problem in fail missing no-ip down unready; do
    sed -i '/^veil-kit-driver2 /s/RUNNING/TERMINATED/' "$FAKE_GCLOUD_DIR/instances"
    unready=none; [ "$problem" != unready ] || unready=veil_kit_driver2
    rc=0; out=$(FAKE_REFRESH=$problem FAKE_UNREADY=$unready "$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
    check "driver recovery $problem blocks the gate" '[ "$rc" != 0 ] && [ -z "$(res pull)" ]'
done
echo old-pin > "$S/known_hosts"
sed -i '/^veil-kit-lb /s/RUNNING/TERMINATED/' "$FAKE_GCLOUD_DIR/instances"
rc=0; out=$("$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
. "$S/state.env"
check "a new public front renews the certificate and repeats the smoke test without resetting host keys" '[ "$rc" = 0 ] && grep -qx old-pin "$S/known_hosts" && openssl x509 -in "$S/tls/server.pem" -noout -text | grep -q "IP Address:$IP_veil_kit_lb" && grep -Fq "https://$IP_veil_kit_lb:8443/v1/epochs" "$FAKE_CURL_LOG"'
archive_results; : > "$FAKE_GCLOUD_LOG"
awk '$1 == "veil-kit-driver1" {$3 = "RUNNING"} $1 == "veil-kit-hub2" {$3 = "TERMINATED"} {print}' "$FAKE_GCLOUD_DIR/instances" > "$T/i"; mv "$T/i" "$FAKE_GCLOUD_DIR/instances"
: > "$FAKE_SSH_LOG"
rc=0; out=$("$K/bench.sh" --approve land 2>&1 </dev/null) || rc=$?
r1=$(res land)
check "a server stopped between gates is started first and its server brought back healthy; the gate is valid and says so" '[ $rc = 0 ] && [ "$(grep -c . <<<"$r1")" = 1 ] && grep -qx "spot_restarted_before=veil-kit-hub2" "$r1/run.txt" && grep -qx "result_valid=yes" "$r1/run.txt" && grep -q "^gcloud compute instances start veil-kit-hub2" "$FAKE_GCLOUD_LOG" && grep -q "docker start veil-server" "$FAKE_SSH_LOG"'
check "the restart did not reconfigure anything (a server keeps its disk)" '[ "$(grep -c "cloud-init status --wait" "$FAKE_SSH_LOG")" = 1 ] && ! grep -q "docker run -d --name veil-server" "$FAKE_SSH_LOG"'
archive_results; : > "$FAKE_GCLOUD_LOG"; : > "$FAKE_SSH_LOG"
echo veil-kit-minio > "$FAKE_GCLOUD_DIR/preempt"
rc=0; out=$(VEIL_GCP_SPOT=all "$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
mapfile -t rr < <(res pull)
check "VEIL_GCP_SPOT=all, the storage machine reclaimed: configure.sh again (MinIO's SSD is blank), then the rerun" '[ $rc = 0 ] && [ "${#rr[@]}" = 2 ] && grep -qx "spot_reclaimed_during=veil-kit-minio" "${rr[0]}/run.txt" && grep -qx "spot_reconfigured=yes" "${rr[1]}/run.txt" && grep -q "docker run -d --name minio" "$FAKE_SSH_LOG" && grep -qx "result_valid=yes" "${rr[1]}/run.txt"'

# The onerepo gate: one project, 1,000 then 5,000 agents on one driver, the
# database machines sampled, and its table against GitHub's figure.
archive_results; : > "$FAKE_SSH_LOG"
rc=0; out=$("$K/bench.sh" --approve onerepo 2>&1 </dev/null) || rc=$?
r1=$(res onerepo)
check "onerepo: one project, 1,000 and 5,000 agents each on a branch of its own, on one driver; the database machines sampled; its table states the target" '[ $rc = 0 ] && [ "$(grep -c "root@[0-9.]* .*--mode branches --projects 1 --clients 1000 --rates max .*onerepo-1000.json" "$FAKE_SSH_LOG")" = 1 ] && [ "$(grep -c "root@[0-9.]* .*--mode branches --projects 1 --clients 5000 --rates max .*onerepo-5000.json" "$FAKE_SSH_LOG")" = 1 ] && grep -q "/srv/metrics/.*-onerepo.stats .*/db3-docker-stats.log$" "$FAKE_SSH_LOG" && grep -q "/srv/metrics/.*-onerepo.stats .*/minio-docker-stats.log$" "$FAKE_SSH_LOG" && grep -q "against 7,200 pushes a second" "$r1/onerepo.md" && grep -q "GitHub" "$r1/onerepo.md" && grep -Fq "| 5,000 | 432.0 |" "$r1/onerepo.md" && grep -qx "ONEREPO_AGENTS=1000 5000" "$r1/run.txt"'
# The table on made-up results: 3,600 pushes a second, the three servers at
# 9 cores each and the database at 6 inside the window (samples outside it ignored).
mk=$T/onerepo-made; mkdir -p "$mk"
printf '{"profile": "load", "runs": [{"mode": "branches", "clients": 5000, "ops_per_s": 3600.0, "p50_ms": 900, "p99_ms": 2100, "errors": 3, "busy": 7, "db_per_op": 40.1, "db_writes_per_op": 11.0, "db_commits_per_op": 1.02, "load_tool_cores": 5.5, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000120000}]}\n' > "$mk/onerepo-5000.json"
for i in 1 2 3; do printf '2026-11-06T21:19:50Z veil-server cpu=1600.00%% mem=1GiB / 64GiB;\n2026-11-06T21:20:10Z veil-server cpu=900.00%% mem=1GiB / 64GiB;\n2026-11-06T21:21:10Z veil-server cpu=900.00%% mem=1GiB / 64GiB;\n' > "$mk/hub$i-docker-stats.log"; done
printf '2026-11-06T21:20:30Z pg cpu=600.00%% mem=8GiB / 32GiB;\n2026-11-06T21:23:00Z pg cpu=100.00%% mem=8GiB / 32GiB;\n' > "$mk/db1-docker-stats.log"
tab=$(python3 "$ROOT/deploy/onerepo-table.py" --target 7200 --servers 3 --server-vcpus 16 "$mk")
check "onerepo's table: 50.0 % of the target, 27 server cores (7.50 ms a push), 6 database cores (1.67 ms), and what 7,200 a second needs" '[[ "$tab" == *"| 5,000 | 3,600.0 | 50.0 % | 900 / 2,100 | 3 | 7 | 40.1 | 11.0 | 1.02 | 27.0 | 7.50 | 6.0 | 1.67 | 5.5 |"* && "$tab" == *"54 server cores (5 servers of 16 vCPUs at 70% busy)"* && "$tab" == *"12 database cores (at 70% busy: 18)"* && "$tab" == *"288,720 statements a second"* ]]'

sed -i 's/"db_per_op": 40.1/"db_counted": "transactions", "db_per_op": 40.1/' "$mk/onerepo-5000.json"
tab=$(python3 "$ROOT/deploy/onerepo-table.py" "$mk")
check "historical transaction counts cannot become statement costs or projections" '[[ "$tab" == *"| 3 | 7 | – | 11.0 |"* && "$tab" == *"40.1 transactions per push"* && "$tab" != *"288,720 statements a second"* ]]'
rm "$mk/hub2-docker-stats.log"
tab=$(python3 "$ROOT/deploy/onerepo-table.py" --target 8000 --servers 3 "$mk")
check "incomplete server samples suppress projections and a custom target is correctly attributed" '[[ "$tab" == *"operator set"* && "$tab" != *"GitHub"* && "$tab" != *"server cores ("* && "$tab" == *"| 1.02 | – | – | 6.0 |"* ]]'
archive_results
rc=0; out=$(FAKE_MISSING_RESULT=pull.json DRIVER=2 "$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
check "a selected driver returning no result fails even with a successful scp" '[ "$rc" = 1 ] && [[ "$out" == *"missing result pull.json"* ]] && grep -q "^result_valid=no" "$(res pull)/run.txt"'
archive_results
rc=0; out=$(FAKE_COPY_ERROR=1 "$K/bench.sh" --approve pull 2>&1 </dev/null) || rc=$?
check "a failed result transfer fails the gate" '[ "$rc" = 1 ] && [[ "$out" == *"could not fetch results"* ]]'

# The yb-scale (multi-project, 60 projects per driver) and yb-onerepo (single-repo
# many-branch + separate main-merge curve) gates and their 3-vs-6 verdict script.
archive_results; : > "$FAKE_SSH_LOG"
rc=0; out=$("$K/bench.sh" --approve yb-scale 2>&1 </dev/null) || rc=$?
r1=$(res yb-scale)
check "yb-scale: 60 projects across branches, landing, pull, api, land on all drivers; yb-scale.md produced" '[ $rc = 0 ] && [ "$(grep -c -- "--mode branches --projects 60 --clients 300 --rates max .*yb-scale-branches@" "$FAKE_SSH_LOG")" = 2 ] && [ "$(grep -c -- "--mode landing --projects 60 --clients 300 --people 60 --rates max .*yb-scale-landing@" "$FAKE_SSH_LOG")" = 2 ] && [ "$(grep -c -- "--mode pull --projects 60 --clients 300 --background 0 .*yb-scale-pull@" "$FAKE_SSH_LOG")" = 2 ] && [ "$(grep -c -- "--mode api --projects 60 --clients 120 --rates max .*yb-scale-api@" "$FAKE_SSH_LOG")" = 2 ] && [ "$(grep -c -- "--mode land --projects 60 --clients 120 --rates max .*yb-scale-land@" "$FAKE_SSH_LOG")" = 2 ] && grep -Fq "| branches | 864.0 pushes/s" "$r1/yb-scale.md" && grep -qx "YB_SCALE_PROJECTS=60" "$r1/run.txt"'
archive_results; : > "$FAKE_SSH_LOG"
rc=0; out=$("$K/bench.sh" --approve yb-onerepo 2>&1 </dev/null) || rc=$?
r1=$(res yb-onerepo)
check "yb-onerepo: single project many-branch plus separate --merge-every curve on one driver; yb-onerepo.md produced" '[ $rc = 0 ] && [ "$(grep -c -- "--mode branches --projects 1 --clients 300 --rates max .*yb-onerepo-branches.json" "$FAKE_SSH_LOG")" = 1 ] && [ "$(grep -c -- "--mode branches --projects 1 --clients 300 --rates max --merge-every 5 .*yb-onerepo-merge.json" "$FAKE_SSH_LOG")" = 1 ] && grep -Fq "| branches | 432.0 pushes/s" "$r1/yb-onerepo.md" && grep -q "reported separately" "$r1/yb-onerepo.md" && grep -qx "YB_ONEREPO_CLIENTS=300" "$r1/run.txt"'
y3=$T/yb-scale-3; y6=$T/yb-scale-6; y6f=$T/yb-scale-6-fail; mkdir -p "$y3" "$y6" "$y6f"
printf 'YB_NODES=3\nYB_LAYOUT=hash\n' > "$y3/topology.env"
printf 'YB_NODES=6\nYB_LAYOUT=hash\n' > "$y6/topology.env"
printf 'YB_NODES=6\nYB_LAYOUT=hash\n' > "$y6f/topology.env"
for d in "$y3" "$y6" "$y6f"; do echo DRIVERS=2 >> "$d/topology.env"; done
for c in branches landing pull api land; do
    printf '{"runs": [{"mode": "%s", "projects": 60, "clients": 300, "ops_per_s": 500.0, "p50_ms": 20.0, "p99_ms": 50.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' "$c" > "$y3/yb-scale-$c@1.json"
    printf '{"runs": [{"mode": "%s", "projects": 60, "clients": 300, "ops_per_s": 850.0, "p50_ms": 18.0, "p99_ms": 45.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' "$c" > "$y6/yb-scale-$c@1.json"
    printf '{"runs": [{"mode": "%s", "projects": 60, "clients": 300, "ops_per_s": 600.0, "p50_ms": 25.0, "p99_ms": 60.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' "$c" > "$y6f/yb-scale-$c@1.json"
    for d in "$y3" "$y6" "$y6f"; do cp "$d/yb-scale-$c@1.json" "$d/yb-scale-$c@2.json"; done
done
for i in 1 2 3 4 5 6; do printf '2026-11-06T21:20:30Z yb cpu=400.00%% mem=8GiB / 32GiB;\n' > "$y6/db$i-docker-stats.log"; done
rc_pass=0; tab_pass=$(python3 "$ROOT/deploy/yb-scale-table.py" --gate yb-scale --compare "$y3" "$y6") || rc_pass=$?
rc_fail=0; tab_fail=$(python3 "$ROOT/deploy/yb-scale-table.py" --gate yb-scale --compare "$y3" "$y6f") || rc_fail=$?
check "yb-scale-table.py 3-vs-6 multi-project: PASS at 1.70x with balanced 6-node share, FAIL at 1.20x" '[ $rc_pass = 0 ] && [[ "$tab_pass" == *"1.70×"* && "$tab_pass" == *"17%/17%/17%/17%/17%/17%"* && "$tab_pass" == *"**Verdict: PASS**"* ]] && [ $rc_fail = 1 ] && [[ "$tab_fail" == *"1.20×"* && "$tab_fail" == *"**Verdict: FAIL**"* ]]'
compare_yb() { python3 "$ROOT/deploy/yb-scale-table.py" --gate yb-scale --compare "$y3" "$y6"; }
for c in branches landing pull api land; do
    f=$y6/yb-scale-$c@2.json; cp "$f" "$T/saved"
    sed -i 's/850.0/500.0/' "$f"
    rc=0; tab=$(compare_yb) || rc=$?
    check "$c alone misses the ratio" '[ "$rc" = 1 ] && [[ "$tab" == *"$c: ratio"* ]]'
    cp "$T/saved" "$f"
done
for problem in errors missing-errors workload multi missing-driver topology invalid; do
    case $problem in
        errors) sed -i 's/"errors": 0/"errors": 1/' "$f" ;;
        missing-errors) sed -i 's/"errors"/"omitted"/' "$f" ;;
        workload) sed -i 's/"clients": 300/"clients": 400/' "$f" ;;
        multi) sed -i 's/}]}/},{}]}/' "$f" ;;
        missing-driver) mv "$y3/yb-scale-pull@2.json" "$T/pull" ;;
        topology) sed -i 's/NODES=6/NODES=3/' "$y6/topology.env" ;;
        invalid) echo result_valid=no > "$y3/run.txt" ;;
    esac
    rc=0; tab=$(compare_yb) || rc=$?
    check "yb-scale rejects $problem" '[ "$rc" = 1 ] && [[ "$tab" == *"**Verdict: FAIL**"* ]]'
    cp "$T/saved" "$f"; [ ! -e "$T/pull" ] || mv "$T/pull" "$y3/yb-scale-pull@2.json"
    sed -i 's/NODES=3/NODES=6/' "$y6/topology.env"; rm -f "$y3/run.txt"
done
rm "$y6/db2-docker-stats.log"
tab=$(compare_yb)
check "missing node samples suppress CPU shares" '[[ "$tab" != *"20%/20%"* && "$tab" == *"| – | PASS |"* ]]'
o3=$T/yb-onerepo-3; o6=$T/yb-onerepo-6; mkdir -p "$o3" "$o6"
printf 'YB_NODES=3\nYB_LAYOUT=hash\n' > "$o3/topology.env"
printf 'YB_NODES=6\nYB_LAYOUT=hash\n' > "$o6/topology.env"
printf '{"runs": [{"mode": "branches", "projects": 1, "clients": 300, "ops_per_s": 400.0, "p50_ms": 30.0, "p99_ms": 80.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' > "$o3/yb-onerepo-branches.json"
printf '{"runs": [{"mode": "branches", "projects": 1, "clients": 300, "ops_per_s": 700.0, "p50_ms": 22.0, "p99_ms": 60.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' > "$o6/yb-onerepo-branches.json"
printf '{"runs": [{"mode": "branches", "projects": 1, "clients": 300, "ops_per_s": 120.0, "branch_merges": 1440, "p50_ms": 90.0, "p99_ms": 300.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' > "$o3/yb-onerepo-merge.json"
printf '{"runs": [{"mode": "branches", "projects": 1, "clients": 300, "ops_per_s": 130.0, "branch_merges": 1560, "p50_ms": 85.0, "p99_ms": 280.0, "errors": 0, "window_start_unix_ms": 1794000000000, "window_end_unix_ms": 1794000060000}]}\n' > "$o6/yb-onerepo-merge.json"
rc_one=0; tab_one=$(python3 "$ROOT/deploy/yb-scale-table.py" --gate yb-onerepo --compare "$o3" "$o6") || rc_one=$?
check "yb-scale-table.py 3-vs-6 single-repo: PASS when branches >= 1.6x even though serialized main merges are 1.08x (reported separately)" '[ $rc_one = 0 ] && [[ "$tab_one" == *"1.75×"* && "$tab_one" == *"INFO (serialized on main)"* && "$tab_one" == *"24.0 -> 26.0"* && "$tab_one" == *"**Verdict: PASS**"* ]]'

echo "== 6b. the object layout: the setting passed through, the servers' own word recorded"
archive_results; : > "$FAKE_SSH_LOG"
rc=0; out=$(VEIL_GCP_OBJECT_LAYOUT=objects "$K/configure.sh" --approve gcpkit-test 2>&1 </dev/null) || rc=$?
check "VEIL_GCP_OBJECT_LAYOUT=objects: configure.sh starts each of the three servers with --object-layout objects" '[ $rc = 0 ] && [ "$(grep -c "docker run -d --name veil-server .* --object-layout objects$" "$FAKE_SSH_LOG")" = 3 ]'
: > "$FAKE_SSH_LOG"
rc=0; out=$(VEIL_GCP_OBJECT_LAYOUT=objects "$K/bench.sh" --approve land 2>&1 </dev/null) || rc=$?
r1=$(res land)
check "a gate on them is valid, its run.txt says objects and every benchmark command is told objects" '[ $rc = 0 ] && [ "$(grep -c . <<<"$r1")" = 1 ] && grep -qx "object_layout=objects" "$r1/run.txt" && grep -qx "result_valid=yes" "$r1/run.txt" && [ -s "$r1/commands.txt" ] && [ "$(grep -vc -- " --object-layout objects" "$r1/commands.txt")" = 0 ]'
check "all three servers were asked their layout before the gate's first benchmark command" '[ "$(awk "/timeout --kill-after/ {exit} /cat \/var\/lib\/veil\/stats.json/ {n++} END {print n + 0}" "$FAKE_SSH_LOG")" = 3 ]'
archive_results; : > "$FAKE_SSH_LOG"
rc=0; out=$("$K/bench.sh" --approve objects 2>&1 </dev/null) || rc=$?
r1=$(res objects)
check "without the setting the record is still the servers' word (objects), and the objects gate's own server, started by the tool on the first server's machine, is told it" '[ $rc = 0 ] && grep -qx "object_layout=objects" "$r1/run.txt" && grep "HostKeyAlias=veil_kit_hub .*timeout --kill-after" "$FAKE_SSH_LOG" | grep -q -- "--server /usr/local/bin/veil-server --s3-endpoint https://10.42.0.10:9000 --s3-bucket $BUCKET-objects --mode objects .* --object-layout objects"'
archive_results; : > "$FAKE_SSH_LOG"
for a in veil_kit_hub veil_kit_hub2 veil_kit_hub3; do echo packs > "$FAKE_GCLOUD_DIR/layout-$a"; done
rc=0; out=$(VEIL_GCP_OBJECT_LAYOUT=objects "$K/bench.sh" --approve land 2>&1 </dev/null) || rc=$?
check "servers in another layout than the one set: the gate is refused (exit 2) before any benchmark command, and nothing is recorded" '[ $rc = 2 ] && [[ "$out" == *"the servers report object layout '"'"'packs'"'"', VEIL_GCP_OBJECT_LAYOUT is '"'"'objects'"'"'"* ]] && ! grep -q "timeout --kill-after" "$FAKE_SSH_LOG" && [ -z "$(res land)" ]'
echo objects > "$FAKE_GCLOUD_DIR/layout-veil_kit_hub2"
rc=0; out=$("$K/bench.sh" --approve land 2>&1 </dev/null) || rc=$?
check "servers in two layouts: refused the same way, naming the server" '[ $rc = 2 ] && [[ "$out" == *"server 2 reports object layout '"'"'objects'"'"', server 1 '"'"'packs'"'"'"* ]] && ! grep -q "timeout --kill-after" "$FAKE_SSH_LOG" && [ -z "$(res land)" ]'
rm -f "$FAKE_GCLOUD_DIR/layout-veil_kit_hub2"
rc=0; out=$("$K/bench.sh" --approve land 2>&1 </dev/null) || rc=$?
check "a server that reports no layout: refused the same way" '[ $rc = 2 ] && [[ "$out" == *"server 2 reports no object layout"* ]] && ! grep -q "timeout --kill-after" "$FAKE_SSH_LOG" && [ -z "$(res land)" ]'
rc=0; out=$("$K/configure.sh" --approve gcpkit-test 2>&1 </dev/null) || rc=$?
rc2=0; "$K/bench.sh" --approve land >/dev/null 2>&1 </dev/null || rc2=$?
r1=$(res land)
check "configure.sh again without the setting: the servers are back on their default, and the next gate is valid and records it" '[ $rc = 0 ] && [ $rc2 = 0 ] && [ "$(grep -c . <<<"$r1")" = 1 ] && grep -qx "object_layout=objects" "$r1/run.txt" && grep -qx "result_valid=yes" "$r1/run.txt"'
archive_results

echo "== 7. destroy.sh and its check"
awk '$1 == "veil-kit-driver2" {$3 = "TERMINATED"} {print}' "$FAKE_GCLOUD_DIR/instances" > "$T/i"; mv "$T/i" "$FAKE_GCLOUD_DIR/instances"
: > "$FAKE_GCLOUD_LOG"
rc=0; out=$("$K/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check counts every VM, a stopped Spot VM among them, their disks, the firewall rules, subnet and network" '[ "$rc" != 0 ] && [ -s "$S/state.env" ] && [[ "$out" == *"VMs (any state): 10 (of which stopped, e.g. reclaimed Spot VMs, still billing their disks: 1)"* && "$out" == *"disks: 13"* && "$out" == *"firewall rules: 2"* && "$out" == *"subnets: 1"* && "$out" == *"networks: 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'
check "the check only reads" '! grep -qE "^gcloud compute [a-z -]+ (delete|create|start|stop)" "$FAKE_GCLOUD_LOG"'
check "instance fallback requires no conflicting label and exact role syntax" 'grep -Fq "compute instances list --filter=labels.veil-run=veil-kit OR (NOT labels.veil-run:* AND name~'"'"'^veil-kit-(hub[23]?|lb|db|yb[1-6]|driver[1-9]|minio|cache)\$'"'"') --format=value(name,zone.basename(),status)" "$FAKE_GCLOUD_LOG"'
check "the check fails when gcloud itself fails" '! FAKE_GCLOUD_FAIL=1 "$K/destroy.sh" --check --approve >/dev/null 2>&1'
cp "$FAKE_GCLOUD_DIR/instances" "$T/instances.bak"
: > "$FAKE_GCLOUD_LOG"
out=$("$K/destroy.sh" --approve 2>&1); rc=$?
dels=$(grep -E "^gcloud compute .* delete" "$FAKE_GCLOUD_LOG")
check "destroy deletes the ten VMs (the stopped one too) with all their disks, then the rules, subnet and network, in that order" '[ $rc = 0 ] && grep -q "^gcloud compute instances delete veil-kit-hub veil-kit-hub2 veil-kit-hub3 veil-kit-lb veil-kit-yb1 veil-kit-yb2 veil-kit-yb3 veil-kit-driver1 veil-kit-driver2 veil-kit-minio --zone=us-central1-a --keep-disks=all --quiet" <<<"$dels" && [ "$(awk "{print \$3}" <<<"$dels" | tr "\n" " ")" = "instances disks firewall-rules networks networks " ] && grep -q "firewall-rules delete veil-kit-operator veil-kit-internal" <<<"$dels" && grep -q "networks subnets delete veil-kit-subnet --region=us-central1" <<<"$dels" && grep -q "networks delete veil-kit-net --quiet" <<<"$dels"'
check "after it the check passed and removed the state file" '[[ "$out" == *"destroy: nothing left."* ]] && [ ! -f "$S/state.env" ]'
echo "veil-kit-minio us-central1-a" > "$FAKE_GCLOUD_DIR/disks"
echo BUCKET=test > "$S/state.env"
rc=0; out=$("$K/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check fails while a disk is left (a VM deleted without its disks)" '[ "$rc" != 0 ] && [ -s "$S/state.env" ] && [[ "$out" == *"disks: 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'
"$K/destroy.sh" --approve >/dev/null 2>&1; : > "$FAKE_GCLOUD_DIR/disks"
echo "veil-kit-operator" > "$FAKE_GCLOUD_DIR/fw"
echo BUCKET=test > "$S/state.env"
rc=0; out=$("$K/destroy.sh" --check --approve 2>&1) || rc=$?; : > "$FAKE_GCLOUD_DIR/fw"
check "the check fails while a firewall rule is left" '[ "$rc" != 0 ] && [ -s "$S/state.env" ] && [[ "$out" == *"firewall rules: 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'
rc=0; out=$(FAKE_ADDRESSES=veil-kit-lb "$K/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check fails while an external address is left" '[ "$rc" != 0 ] && [ -s "$S/state.env" ] && [[ "$out" == *"external addresses: 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'
out=$("$K/destroy.sh" --check --approve 2>&1); rc=$?
check "with nothing left the check exits 0" '[ $rc = 0 ] && [[ "$out" == *"VMs (any state): 0"* && "$out" == *"destroy: nothing left."* ]]'
# Mixed inventory. Disks have a narrower data suffix than boot disks.
cat > "$T/neighbors" <<'NEIGHBORS'
veil-kit-big-hub us-central1-a RUNNING pub priv veil-kit-big
veil-kit-cache us-central1-a RUNNING pub priv other
veil-kit-yb9 us-central1-a RUNNING pub priv
veil-kit-driver0 us-central1-a RUNNING pub priv
veil-kit-db-data us-central1-a RUNNING pub priv
NEIGHBORS
cp "$T/neighbors" "$FAKE_GCLOUD_DIR/instances"
echo "veil-kit-driver9 us-central1-a RUNNING pub priv" >> "$FAKE_GCLOUD_DIR/instances"
echo "custom-instance us-central1-a RUNNING pub priv veil-kit" >> "$FAKE_GCLOUD_DIR/instances"
printf '%s\n' 'veil-kit-hub-data us-central1-a' 'veil-kit-yb0-data us-central1-a' 'veil-kit-driver9 us-central1-a other' > "$T/disks"
cp "$T/disks" "$FAKE_GCLOUD_DIR/disks"
echo "veil-kit-yb6-data us-central1-a" >> "$FAKE_GCLOUD_DIR/disks"
"$K/destroy.sh" --approve >/dev/null 2>&1
check "owned and valid unlabelled resources removed, neighbors and conflicting labels survive" 'cmp "$T/neighbors" "$FAKE_GCLOUD_DIR/instances" && cmp "$T/disks" "$FAKE_GCLOUD_DIR/disks"'
# A run that died part-way: 4 of 10 VMs; destroy finds them by label without state.
reset_project; rm -rf "$S"; mkdir "$S"; echo old-pin > "$S/known_hosts"
rc=0; FAKE_MAX_INSTANCES=4 "$K/create.sh" --approve >/dev/null 2>&1 || rc=$?
check "a create that fails at the fifth VM leaves state that blocks configure and a second create" '[ $rc != 0 ] && [ ! -f "$S/known_hosts" ] && grep -q "^INSTANCES=veil-kit-hub\\\\ veil-kit-hub2\\\\ veil-kit-hub3\\\\ veil-kit-lb$" "$S/state.env" && ! "$K/configure.sh" --approve >/dev/null 2>&1 && ! "$K/create.sh" --approve >/dev/null 2>&1'
rm -f "$S/state.env"
out=$("$K/destroy.sh" --approve 2>&1); rc=$?
check "destroy without state removes the four VMs, the rules, subnet and network" '[ $rc = 0 ] && [[ "$out" == *"VMs (any state): 0"* && "$out" == *"destroy: nothing left."* ]] && [ ! -s "$FAKE_GCLOUD_DIR/instances" ] && [ ! -s "$FAKE_GCLOUD_DIR/nets" ]'

echo "== 8. preflight.sh"
q() { # metric=limit... -> quota JSON
    local kv out='{"quotas":['
    for kv in "$@"; do out+="{\"metric\":\"${kv%%=*}\",\"limit\":${kv#*=},\"usage\":0},"; done
    echo "${out%,}]}"
}
q CPUS=24 C2D_CPUS=24 PREEMPTIBLE_CPUS=0 LOCAL_SSD_TOTAL_GB=6000 SSD_TOTAL_GB=500 IN_USE_ADDRESSES=8 INSTANCES=24 > "$T/region-short.json"
q CPUS_ALL_REGIONS=32 > "$T/project-short.json"
q CPUS=24 C2D_CPUS=128 PREEMPTIBLE_CPUS=0 LOCAL_SSD_TOTAL_GB=6000 SSD_TOTAL_GB=4096 IN_USE_ADDRESSES=16 INSTANCES=24 > "$T/region-ok.json"
q CPUS_ALL_REGIONS=128 > "$T/project-ok.json"
q CPUS=24 C2D_CPUS=48 PREEMPTIBLE_CPUS=96 LOCAL_SSD_TOTAL_GB=6000 SSD_TOTAL_GB=4096 IN_USE_ADDRESSES=16 INSTANCES=24 > "$T/region-pre.json"
: > "$FAKE_GCLOUD_LOG"
rc=0; out=$(FAKE_REGION_JSON=$T/region-short.json FAKE_PROJECT_JSON=$T/project-short.json "$K/preflight.sh" --approve 2>&1) || rc=$?
check "short quotas: exit 1, and exactly what to request, where" '[ $rc = 1 ] && [[ "$out" == *"- C2D CPUs (C2D_CPUS), region us-central1: new limit >= 104"* && "$out" == *"- Persistent Disk SSD (GB) (SSD_TOTAL_GB), region us-central1: new limit >= 2640"* && "$out" == *"- In-use regional external IPv4 addresses (IN_USE_ADDRESSES), region us-central1: new limit >= 10"* && "$out" == *"- CPUs (all regions) (CPUS_ALL_REGIONS), global: new limit >= 108"* && "$out" == *"IAM & Admin > Quotas & System Limits"* ]] && [[ "$out" != *"(LOCAL_SSD_TOTAL_GB)"* && "$out" != *"(INSTANCES)"* ]]'
check "preflight only reads" '! grep -qE "^gcloud [a-z -]+ (create|delete|start|stop|enable|update|link)" "$FAKE_GCLOUD_LOG"'
rc=0; out=$(FAKE_REGION_JSON=$T/region-ok.json FAKE_PROJECT_JSON=$T/project-ok.json "$K/preflight.sh" --approve 2>&1) || rc=$?
check "enough quota, billing on, the API on, the types offered: ready" '[ $rc = 0 ] && [[ "$out" == *"preflight: ready."* && "$out" == *"C2D_CPUS                   us-central1      128       0     128     104  ok"* ]]'
rc=0; out=$(FAKE_REGION_JSON=$T/region-pre.json FAKE_PROJECT_JSON=$T/project-ok.json "$K/preflight.sh" --approve 2>&1) || rc=$?
check "with PREEMPTIBLE_CPUS granted, the 68 Spot vCPUs count there and C2D_CPUS needs only the 40 on-demand" '[ $rc = 0 ] && [[ "$out" == *"PREEMPTIBLE_CPUS           us-central1       96       0      96      68  ok"* && "$out" == *"C2D_CPUS                   us-central1       48       0      48      40  ok"* ]]'
for problem in FAKE_BILLING=False FAKE_NO_TYPE=c2d-standard-8 FAKE_OSLOGIN_ERROR=1 FAKE_OSLOGIN_ENFORCED=unknown; do
    case $problem in
        FAKE_BILLING*) expected="billing: NOT enabled" ;;
        FAKE_NO_TYPE*) expected="c2d-standard-8: NOT offered in us-central1-a" ;;
        *) expected="could not verify OS Login policy" ;;
    esac
    rc=0; out=$(env "$problem" FAKE_REGION_JSON=$T/region-ok.json FAKE_PROJECT_JSON=$T/project-ok.json "$K/preflight.sh" --approve 2>&1) || rc=$?
    check "$problem alone blocks readiness" '[ $rc = 1 ] && [[ "$out" == *"$expected"* ]]'
done
rc=0; out=$(FAKE_OSLOGIN_ENFORCED=True FAKE_REGION_JSON=$T/region-ok.json FAKE_PROJECT_JSON=$T/project-ok.json "$K/preflight.sh" --approve 2>&1) || rc=$?
check "an organisation policy enforcing OS Login: not ready" '[ $rc = 1 ] && [[ "$out" == *"enforces OS Login"* ]]'

echo "== 9. secrets"
check "the scan covers gate records and the cloud argument log" '[ -s "$T/evidence" ] && grep -q "^gate=pull" "$T/evidence" && [ -s "$FAKE_GCLOUD_ARGV" ]'
everything=$(cat "$T/evidence" "$FAKE_GCLOUD_ARGV" "$FAKE_GCLOUD_LOG" "$FAKE_SSH_LOG" "$FAKE_CURL_LOG" "$FAKE_GCLOUD_DIR/env.log" 2>/dev/null; echo "$out_c $out_cfg"; cat "$S/user-data.yaml")
check "the key file's content, the access token, the database password and the servers' keys appear in no command line, output, user-data, state or result" '[[ "$everything" != *"$SA_SECRET"* && "$everything" != *"fake-access-token"* && "$everything" != *"secret-db-pass"* && "$everything" != *"fake-server-key-material"* ]]'
check "MinIO's credentials (made for the run) appear on no command line or output" '[ -n "$MIN_P" ] && [[ "$everything" != *"$MIN_P"* && "$everything" != *"$MIN_U"* ]]'
check "the key file reached gcloud only as a path, the topology beside results has no project id or secret" '! grep -q "$SA_SECRET" "$FAKE_GCLOUD_DIR/env.log" && grep -q "cred=$T/sa.json" "$FAKE_GCLOUD_DIR/env.log" && ! (cd "$T/kit/gcp" && VEIL_KIT=gcp bash -c ". ./lib.sh; topology" 2>/dev/null | grep -q "veil-kit-test-1\|secret")'

echo "== 10. the real gcloud CLI parses every command shape"
if [ -n "${VEIL_GCP_REAL_GCLOUD:-}" ]; then
    REAL_CFG=$T/real-gcloud-config; mkdir -p "$REAL_CFG"
    bad=""; tried=0
    while IFS= read -r line; do
        eval "set -- $line"
        a=(); for x in "$@"; do [[ "$x" == --metadata-from-file=user-data=* ]] && x=--metadata-from-file=user-data=/etc/hostname; a+=("$x"); done
        # No credentials, no network: an unusable proxy, no metadata server, no update check.
        rc=0; o=$(env -u CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE CLOUDSDK_CONFIG="$REAL_CFG" CLOUDSDK_CORE_CHECK_GCE_METADATA=false \
            CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK=true CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=true CLOUDSDK_CORE_DISABLE_PROMPTS=1 \
            HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 \
            "$VEIL_GCP_REAL_GCLOUD" "${a[@]}" 2>&1) || rc=$?
        tried=$((tried + 1))
        if [ "$rc" = 0 ]; then
            [ "$1 $2" = "auth list" ] || bad+=$'\n'"      $* -> unexpected success"
            continue
        fi
        [[ "$o" == *"do not currently have an active account"* ]] || bad+=$'\n'"      $* -> $(head -1 <<<"$o")"
    done < <(awk '{k=$1" "$2" "$3; for (i=4;i<=NF;i++) if ($i ~ /^--/) { split($i, p, "="); k=k" "p[1] } } !seen[k]++' "$FAKE_GCLOUD_ARGV")
    check "every command shape ($tried) parses and requires an account except auth list${bad}" '[ -z "$bad" ] && [ "$tried" -gt 10 ]'
else
    echo "   skip  (set VEIL_GCP_REAL_GCLOUD to a gcloud binary to check the commands' syntax)"
fi

[ $fail = 0 ] && echo "deploy/gcp/test: all green ($n_ok checks)" || { echo "deploy/gcp/test: FAILED"; exit 1; }
