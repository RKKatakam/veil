#!/usr/bin/env bash
# Tests of the provisioning scripts without DigitalOcean (docs/DEPLOY.md,
# "Testing the kit"): fake `doctl`, `aws` and `curl` on PATH record what the
# scripts would run. SSH, scp and Docker are also fakes.
# Everything runs under a temporary state directory inside the worktree's .scratch/.
set -euo pipefail
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
HERE=$(cd "$(dirname "$0")" && pwd); DO=$(cd "$HERE/.." && pwd); ROOT=$(cd "$DO/../.." && pwd)
T=$ROOT/.scratch/do-test-$$; mkdir -p "$T"
trap '[ "${KEEP_TEST_DIR:-0}" = 1 ] || { [[ -n "${T:-}" && -n "${ROOT:-}" && "$T" == "$ROOT/.scratch/do-test-"* ]] && rm -rf -- "$T"; }' EXIT
export FAKE_DOCTL_LOG=$T/doctl.log; : > "$FAKE_DOCTL_LOG"
export FAKE_AWS_LOG=$T/aws.log; : > "$FAKE_AWS_LOG"
export FAKE_CURL_LOG=$T/curl.log; : > "$FAKE_CURL_LOG"
export FAKE_SSH_LOG=$T/ssh.log; : > "$FAKE_SSH_LOG"
cp "$HERE/fake-doctl" "$T/doctl"; chmod +x "$T/doctl"
cat > "$T/aws" <<'AWS'
#!/usr/bin/env bash
set -euo pipefail
echo "aws $*" >> "${FAKE_AWS_LOG:?}"
AWS
chmod +x "$T/aws"
cat > "$T/curl" <<'CURL'
#!/usr/bin/env bash
set -euo pipefail
echo "curl $*" >> "${FAKE_CURL_LOG:?}"
if [[ " $* " == *" -K - "* ]]; then
    stdin_cfg=$(cat || true)
    [[ "$stdin_cfg" == *"user ="* ]] || { echo "fake-curl: missing user on stdin" >&2; exit 1; }
fi
code=200; body=""
if [[ "$*" == *"-X GET"* ]]; then
    case ${FAKE_INVENTORY:-ok} in
        failure) exit 7 ;;
        denied) code=403 ;;
        malformed) body="<broken>" ;;
        error) body="<Error/>" ;;
        *)
            body='<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets>'
            if [ "${FAKE_SPACES_STATE:-exists}" = exists ]; then
                for b in ${FAKE_BUCKET_NAME:-veil-kit-test-objects-123456}; do body+="<Bucket><Name>$b</Name></Bucket>"; done
            fi
            body+='</Buckets></ListAllMyBucketsResult>' ;;
    esac
elif [ "${FAKE_SPACES_STATE:-exists}" != exists ]; then code=404; fi
[[ " $* " == *" -o /dev/null "* ]] || printf '%s' "$body"
if [[ "$*" == *"%{http_code}"* ]]; then
    [[ "$*" == *'\n%{http_code}'* ]] && printf '\n'
    printf '%s' "$code"
fi
CURL
chmod +x "$T/curl"
# ssh as the real one: without -n it reads all of stdin (and forwards it).
cat > "$T/ssh" <<'SSH'
#!/usr/bin/env bash
echo "ssh $*" >> "${FAKE_SSH_LOG:?}"
[[ " $* " == *" -n "* ]] || cat > /dev/null
if [[ "$*" == *"docker logs --tail 5 veil-server"* && "$*" == *"root@${FAKE_UNHEALTHY:-none} "* ]]; then
    echo "unhealthy server" >&2; exit 1
fi
case "$*" in
    *"cat /var/lib/veil/hub-"*) echo "fake-server-key-material" ;;
    *"cat /var/lib/veil/stats.json"*) echo '{"landing_batches": 0, "object_layout": "objects"}' ;;
    *"{{.RestartCount}}' minio"*)
        [ "${FAKE_MINIO_UNREACHABLE:-0}" = 1 ] && exit 255
        # MinIO's restart count: 0, or one more at every look while it restarts.
        f=${FAKE_SSH_LOG}.restarts; n=$(cat "$f" 2>/dev/null || echo 0)
        [ "${FAKE_MINIO_RESTARTING:-0}" = 1 ] && n=$((n + 1)) && echo "$n" > "$f"
        echo "$n" ;;
esac
exit 0
SSH
. "$ROOT/deploy/test-tools.sh"
install_test_tools "$T"
chmod +x "$T/ssh" "$T/scp" "$T/docker" "$T/zstd"
export PATH=$T:$PATH
export VEIL_DO_ENV=$T/env
cat > "$VEIL_DO_ENV" <<ENV
VEIL_DO_NAME=veil-kit-test
VEIL_DO_OPERATOR_IP=203.0.113.200
VEIL_DO_SPACES_KEY=secret-spaces-key
VEIL_DO_SPACES_SECRET=secret-spaces-val
VEIL_DO_DB_PASSWORD=secret-db-pass
ENV
export FAKE_NAME=veil-kit-test
export FAKE_DROPLETS="veil-kit-test-hub veil-kit-test-db veil-kit-test-driver1 veil-kit-test-driver2 veil-kit-test-minio"
# State and results go under the test directory, never deploy/do/state or deploy/results.
mkdir -p "$T/do"; cp "$DO"/*.sh "$T/do/"; cp -r "$DO/cloud-init" "$T/do/"
sed -i "s|^STATE=\$DO_HERE/state/\$NAME|STATE=$T/state/\$NAME|" "$T/do/lib.sh"
sed -i "s|^DO_ROOT=.*|DO_ROOT=$ROOT|" "$T/do/lib.sh"
sed -i "s|OUT=\$DO_ROOT/deploy/results/|OUT=$T/results/|" "$T/do/bench.sh" "$T/do/logs.sh"
fail=0
check() { if eval "$2"; then echo "   ok    $1"; else echo "   FAIL  $1"; fail=1; fi; }

echo "== 1. .env permissions, dry runs, flag typos, and --approve on the wrong script"
chmod 644 "$VEIL_DO_ENV"
rc=0; out=$("$T/do/estimate.sh" 2>&1) || rc=$?; check "world-readable .env is refused" '[ "$rc" != 0 ] && [[ "$out" == *"refusing a group- or world-readable .env"* ]]'
chmod 600 "$VEIL_DO_ENV"
out=$("$T/do/create.sh" 2>&1); check "create.sh dry run prints the plan" '[[ "$out" == *"would run: doctl compute droplet create veil-kit-test-hub"* ]]'
"$T/do/estimate.sh" >/dev/null 2>&1; "$T/do/estimate.sh" --live >/dev/null 2>&1
"$T/do/destroy.sh" >/dev/null 2>&1; "$T/do/configure.sh" >/dev/null 2>&1
for g in pull land branches api landing agents scaling objects openscion scale spaces; do "$T/do/bench.sh" "$g" >/dev/null 2>&1; done
VEIL_DO_HUBS=3 VEIL_DO_YB_NODES=3 "$T/do/bench.sh" failover >/dev/null 2>&1; VEIL_DO_HUBS=3 VEIL_DO_YB_NODES=3 "$T/do/configure.sh" >/dev/null 2>&1
"$T/do/logs.sh" >/dev/null 2>&1
check "no doctl, aws, curl, ssh or scp call without --approve" '[ ! -s "$FAKE_DOCTL_LOG" ] && [ ! -s "$FAKE_AWS_LOG" ] && [ ! -s "$FAKE_CURL_LOG" ] && [ ! -s "$FAKE_SSH_LOG" ]'
check "dry runs touch nothing on disk (no state dir, no results dir)" '[ ! -e "$T/state" ] && [ ! -e "$T/results" ]'
check "flag typos are refused across every script" '
    ! "$T/do/create.sh" --aprove >/dev/null 2>&1 &&
    ! "$T/do/destroy.sh" --chcek >/dev/null 2>&1 &&
    ! "$T/do/configure.sh" --aprove >/dev/null 2>&1 &&
    ! "$T/do/estimate.sh" --lve >/dev/null 2>&1 &&
    ! "$T/do/logs.sh" --aprove >/dev/null 2>&1 &&
    ! "$T/do/bench.sh" --aprove pull >/dev/null 2>&1 &&
    ! "$ROOT/deploy/docker/build.sh" --approve >/dev/null 2>&1 &&
    ! "$ROOT/deploy/tls/mkcert.sh" --approve >/dev/null 2>&1 &&
    ! "$ROOT/deploy/compose/rehearsal.sh" --approve >/dev/null 2>&1
'
check "still no doctl call after flag typos" '[ ! -s "$FAKE_DOCTL_LOG" ]'

echo "== 2. the approval gate, secrets, and create.sh"
rc=0; out=$("$T/do/create.sh" --approve 2>&1) || rc=$?; check "--approve without a token refuses" '[ "$rc" != 0 ] && [[ "$out" == *"VEIL_DO_TOKEN"* ]]'
check "still no doctl call" '[ ! -s "$FAKE_DOCTL_LOG" ]'
echo "VEIL_DO_TOKEN=dop_v1_fake_secret_token" >> "$VEIL_DO_ENV"
check "--approve on estimate.sh without --live or on configure/bench/logs before create.sh refuses" '
    ! "$T/do/estimate.sh" --approve >/dev/null 2>&1 &&
    ! "$T/do/configure.sh" --approve >/dev/null 2>&1 &&
    ! "$T/do/bench.sh" --approve pull >/dev/null 2>&1 &&
    ! "$T/do/logs.sh" --approve >/dev/null 2>&1 &&
    ! "$T/do/destroy.sh" --chcek --approve >/dev/null 2>&1
'
check "wrong-script --approve made no doctl call" '[ ! -s "$FAKE_DOCTL_LOG" ]'
rc=0; out=$(VEIL_DO_OPERATOR_IP=0.0.0.0/0 "$T/do/create.sh" --approve 2>&1) || rc=$?
check "create.sh refuses a wildcard or CIDR operator IP" '[ "$rc" != 0 ] && [[ "$out" == *"invalid VEIL_DO_OPERATOR_IP"* ]] && [ ! -s "$FAKE_DOCTL_LOG" ]'
for bad_bucket in my_bucket parent/child; do
    rc=0; out=$(VEIL_DO_BUCKET=$bad_bucket "$T/do/create.sh" --approve 2>&1) || rc=$?
    check "invalid bucket $bad_bucket is refused before provisioning" '[ $rc = 2 ] && [[ "$out" == *"invalid VEIL_DO_BUCKET"* ]] && [ ! -s "$FAKE_DOCTL_LOG" ] && [ ! -e "$T/state" ]'
done

out_create=$("$T/do/create.sh" --approve 2>&1)
check "imports an ssh key generated for the run (mode 600)" 'grep -q "compute ssh-key import veil-kit-test --public-key-file" "$FAKE_DOCTL_LOG" && [ "$(stat -c %a "$T/state/veil-kit-test/id_ed25519")" = 600 ]'
check "firewall opens 22 and 8443 to the operator only" 'grep -q "firewall create --name veil-kit-test --tag-names veil-kit-test --inbound-rules protocol:tcp,ports:22,address:203.0.113.200/32 protocol:tcp,ports:8443,address:203.0.113.200/32" "$FAKE_DOCTL_LOG"'
check "creates 5 droplets (the MinIO storage droplet included), all tagged, from cloud-init" '[ "$(grep -c "compute droplet create" "$FAKE_DOCTL_LOG")" = 5 ] && [ "$(grep "compute droplet create" "$FAKE_DOCTL_LOG" | grep -c -- "--tag-names veil-kit-test .*--user-data-file .*docker.yaml")" = 5 ]'
check "sizes as configured" 'grep -q "create veil-kit-test-hub --region nyc3 --size c-16" "$FAKE_DOCTL_LOG" && grep -q "create veil-kit-test-driver2 --region nyc3 --size c-8" "$FAKE_DOCTL_LOG" && grep -q "create veil-kit-test-minio --region nyc3 --size c2-16vcpu-32gb" "$FAKE_DOCTL_LOG" && ! grep -q "volume create" "$FAKE_DOCTL_LOG"'
. "$T/state/veil-kit-test/state.env"
check "state holds the addresses and bucket" '[ "$IP_veil_kit_test_hub" = 203.0.113.1 ] && [ "$PRIV_veil_kit_test_db" = 10.10.0.2 ] && [[ "$BUCKET" == veil-kit-test-objects-* ]] && [ "$FW_ID" = fw-0001 ]'
check "state file and directory are private" '[ "$(stat -c %a "$T/state/veil-kit-test/state.env")" = 600 ] && [ "$(stat -c %a "$T/state/veil-kit-test")" = 700 ]'
rc=0; out=$("$T/do/create.sh" --approve 2>&1) || rc=$?; check "a second create.sh refuses while state exists" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"destroy.sh first"* ]]'
out_cfg=$(VEIL_DO_WITH_CACHE=1 "$T/do/configure.sh" 2>&1)
check "configure.sh dry run points the server at MinIO on the private address of the storage droplet, and at the private DB" '[[ "$out_cfg" == *"--s3-endpoint https://10.10.0.5:9000 --s3-bucket $BUCKET --s3-region us-east-1"* && "$out_cfg" == *"10.10.0.2:5432:5432"* ]]'
out_sp=$(VEIL_DO_OBJECTS=spaces "$T/do/configure.sh" 2>&1)
check "with VEIL_DO_OBJECTS=spaces the server uses Spaces, and no MinIO is started" '[[ "$out_sp" == *"--s3-endpoint https://nyc3.digitaloceanspaces.com --s3-bucket $BUCKET --s3-region nyc3"* && "$out_sp" != *"--name minio"* && "$out_sp" == *"/etc/veil/hub.env (spaces keys"* ]]'
out_pull=$("$T/do/bench.sh" pull 2>&1)
check "bench.sh pull runs on a driver against the hub's private address" '[[ "$out_pull" == *"would run on 203.0.113.3: mkdir -p /srv/bench"* ]] && [[ "$out_pull" == *"--url https://10.10.0.1:8443 --ca /tls/ca.pem"* ]]'
out_os=$("$T/do/bench.sh" openscion 2>&1)
check "bench.sh openscion runs on the hub with its own server" '[[ "$out_os" == *"would run on 203.0.113.1"* && "$out_os" == *"--server /usr/local/bin/veil-server"* ]]'
all_out="$out_create $out $out_cfg $out_sp $out_pull $out_os $(cat "$FAKE_DOCTL_LOG")"
check "no secret ever appears on a command line or in output" '[[ "$all_out" != *"dop_v1_fake_secret_token"* && "$all_out" != *"secret-spaces-key"* && "$all_out" != *"secret-spaces-val"* && "$all_out" != *"secret-db-pass"* ]]'

out=$(VEIL_DO_DB_PASSWORD='a:b?/ %+#@' bash -c '. "$1/do/lib.sh" 2>/dev/null; database_url' _ "$T")
check "only the PostgreSQL password component is URL encoded" '[ "$out" = "postgres://veil:a%3Ab%3F%2F%20%25%2B%23%40@10.10.0.2:5432/veil" ]'
out=$("$T/do/estimate.sh" --live --approve 2>&1)
check "approved live estimate uses all three fake rates" '[[ "$out" == *"hourly rate (droplets):      \$2.200"* && "$out" == *"planned 8 hours + Spaces:    \$22.60"* ]]'
rc=0; out=$(FAKE_MISSING_SIZE=1 "$T/do/estimate.sh" --live --approve 2>&1) || rc=$?
check "missing live price fails even when built in" '[ $rc = 1 ] && [[ "$out" == *"unknown droplet size price"* ]]'

echo "== 3. topology options and cost bounds"
out=$(VEIL_DO_YB_NODES=3 VEIL_DO_WITH_CACHE=1 VEIL_DO_NAME=veil-kit-yb "$T/do/create.sh" 2>&1)
check "YB_NODES=3 replaces the db droplet with three nodes, WITH_CACHE adds a cache" '[ "$(grep -c "would run: doctl compute droplet create veil-kit-yb-yb" <<<"$out")" = 3 ] && [[ "$out" != *"create veil-kit-yb-db "* ]] && [[ "$out" == *"create veil-kit-yb-cache --region nyc3 --size s-4vcpu-8gb"* ]]'
out=$(VEIL_DO_YB_NODES=3 "$T/do/estimate.sh" 2>/dev/null); check "estimate prices the YugabyteDB topology, the storage droplet and Spaces flat fee" '[[ "$out" == *"veil-kit-test-yb3 (yb)"* && "$out" == *"veil-kit-test-minio (minio)"*"c2-16vcpu-32gb"*"0.572"* && "$out" == *"hourly rate (droplets):      \$2.322"* && "$out" == *"planned 8 hours + Spaces:    \$23.58"* && "$out" == *"24 hours left running:       \$60.73"* ]]'
out=$(VEIL_DO_YB_NODES=3 VEIL_DO_OBJECTS=spaces "$T/do/estimate.sh" 2>/dev/null); check "with objects on Spaces there is no storage droplet to price" '[[ "$out" != *"(minio)"* && "$out" == *"hourly rate (droplets):      \$1.750"* && "$out" == *"planned 8 hours + Spaces:    \$19.00"* ]]'
check "estimate and create refuse an unknown droplet size, hours <= 0, or a plan >= \$100" '
    ! VEIL_DO_SIZE_HUB=c-999 "$T/do/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_SIZE_HUB=c-999 "$T/do/create.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_HOURS=0 "$T/do/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_HOURS=0 "$T/do/create.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_HOURS=76 "$T/do/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_HOURS=76 "$T/do/create.sh" >/dev/null 2>&1 &&
    VEIL_DO_HOURS=52 "$T/do/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_HOURS=53 "$T/do/estimate.sh" >/dev/null 2>&1
'

echo "== 4. destroy.sh and partial create recovery"
export FAKE_DOCTL_STATE=created; export FAKE_SPACES_STATE=exists
neighbor=veil-kit-test-big-objects-123456-spaces
export FAKE_BUCKET_NAME="$BUCKET $neighbor veil-kit-test-objects-aabbcc-scale"
rc=0; out=$("$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check detects droplets, firewall, ssh key and all 5 Spaces buckets" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"droplets tagged veil-kit-test: 5"* && "$out" == *"firewalls named veil-kit-test: 1"* && "$out" == *"ssh keys named veil-kit-test: 1"* && "$out" == *"Spaces bucket $BUCKET-scale: HTTP 200"* && "$out" == *"Spaces bucket $BUCKET-spaces: HTTP 200"* && "$out" == *"SOMETHING IS LEFT"* ]]'
: > "$FAKE_DOCTL_LOG"; : > "$FAKE_AWS_LOG"; : > "$FAKE_CURL_LOG"
rc=0; out=$(FAKE_DOCTL_STATE=created FAKE_SPACES_STATE=exists "$T/do/destroy.sh" --approve 2>&1) || rc=$?
check "never deletes another run or an unconfirmed generation" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"unconfirmed Spaces bucket $neighbor"* ]] && ! grep -E "($neighbor|aabbcc)" "$FAKE_AWS_LOG" "$FAKE_CURL_LOG"'
for kind in failure denied malformed error; do
    rc=0; out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone FAKE_INVENTORY=$kind "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
    check "inventory $kind blocks clean teardown even with five 404 responses" '[ "$rc" = 1 ] && [[ "$out" == *"could not verify Spaces inventory"* ]] && [ -f "$T/state/veil-kit-test/state.env" ]'
done
check "destroy deletes droplets by tag, the firewall, the key and the tag" 'grep -q "compute droplet delete --tag-name veil-kit-test --force" "$FAKE_DOCTL_LOG" && grep -q "compute firewall delete fw-0001 --force" "$FAKE_DOCTL_LOG" && grep -q "compute ssh-key delete 4242 --force" "$FAKE_DOCTL_LOG" && grep -q "compute tag delete veil-kit-test --force" "$FAKE_DOCTL_LOG"'
check "destroy empties and deletes all 5 Spaces buckets without secrets on argv" '
    grep -q "s3://$BUCKET --force" "$FAKE_AWS_LOG" &&
    grep -q "s3://$BUCKET-spaces --force" "$FAKE_AWS_LOG" &&
    grep -q "s3://$BUCKET-objects --force" "$FAKE_AWS_LOG" &&
    grep -q "s3://$BUCKET-openscion --force" "$FAKE_AWS_LOG" &&
    grep -q "s3://$BUCKET-scale --force" "$FAKE_AWS_LOG" &&
    ! grep -qE "secret-spaces-(key|val)" "$FAKE_AWS_LOG" "$FAKE_CURL_LOG"
'
rc=0; out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=exists "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check still fails while a Spaces bucket remains" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"SOMETHING IS LEFT"* ]] && [ -f "$T/state/veil-kit-test/state.env" ]'
rc=0; out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone FAKE_VOLUMES="veil-kit-test-vol" "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check fails when a volume remains" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"block volumes named veil-kit-test*: 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'
rc=0; out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone FAKE_RESERVED_IPS="203.0.113.99" "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check fails when an unassigned reserved IP exists" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"reserved IPs in the account"*": 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'
check "the check fails if doctl itself fails" '! FAKE_DOCTL_FAIL=1 "$T/do/destroy.sh" --check --approve >/dev/null 2>&1'
out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --check --approve 2>&1); rc=$?
check "after everything is gone the check exits 0 and removes state.env" '[ $rc = 0 ] && [[ "$out" == *"destroy: nothing left."* ]] && [ ! -f "$T/state/veil-kit-test/state.env" ]'
echo old-pin > "$T/state/veil-kit-test/known_hosts"
# Partial create: fails after 2 droplets; state still blocks a second create/configure, and destroy cleans up.
: > "$FAKE_DOCTL_LOG"
check "partial create saved BUCKET, KEY_ID, FW_ID and the 2 created droplets" '
    ! FAKE_DOCTL_MAX_DROPLETS=2 "$T/do/create.sh" --approve >/dev/null 2>&1 &&
    [ ! -e "$T/state/veil-kit-test/known_hosts" ] &&
    grep -q "^BUCKET=" "$T/state/veil-kit-test/state.env" &&
    grep -q "^KEY_ID=4242" "$T/state/veil-kit-test/state.env" &&
    grep -q "^FW_ID=fw-0001" "$T/state/veil-kit-test/state.env" &&
    grep -q "^DROPLET_IDS=1001\\\\ 1002$" "$T/state/veil-kit-test/state.env" &&
    ! "$T/do/create.sh" --approve >/dev/null 2>&1 &&
    ! "$T/do/configure.sh" --approve >/dev/null 2>&1
'
export FAKE_DOCTL_STATE_FILE=$T/fake-state
echo created > "$FAKE_DOCTL_STATE_FILE"
partial="veil-kit-test-hub veil-kit-test-db"
rc=0; out=$(FAKE_DROPLETS="$partial" FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "both partial droplets remain before destroy" '[ "$rc" = 1 ] && [[ "$out" == *"droplets tagged veil-kit-test: 2"* ]]'
FAKE_DROPLETS="$partial" FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --approve >/dev/null 2>&1
check "destroy after partial create cleans up and removes state.env" '[ ! -f "$T/state/veil-kit-test/state.env" ] && grep -qx destroyed "$FAKE_DOCTL_STATE_FILE" && grep -q "droplet delete --tag-name veil-kit-test --force" "$FAKE_DOCTL_LOG" && grep -q "firewall delete fw-0001" "$FAKE_DOCTL_LOG" && grep -q "ssh-key delete 4242" "$FAKE_DOCTL_LOG"'
unset FAKE_DOCTL_STATE_FILE
for kind in failure denied malformed error; do
    check "stateless inventory $kind fails" '! FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone FAKE_INVENTORY=$kind "$T/do/destroy.sh" --check --approve >/dev/null 2>&1'
done
check "empty stateless inventory succeeds" 'FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --check --approve >/dev/null 2>&1'
# Older creates could save invalid bucket settings. All compute resources
# must still be removed, with no bucket operations or clean teardown claim.
legacy=$T/state/veil-kit-legacy
mkdir -m 700 "$legacy"
printf '%s\n' BUCKET=my_bucket KEY_ID=4242 FW_ID=fw-0001 VOL_ID=vol-0001 > "$legacy/state.env"
: > "$FAKE_DOCTL_LOG"; : > "$FAKE_CURL_LOG"; : > "$FAKE_AWS_LOG"
echo created > "$T/fake-state"
rc=0; out=$(VEIL_DO_NAME=veil-kit-legacy FAKE_DOCTL_STATE_FILE=$T/fake-state FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --approve 2>&1) || rc=$?
check "invalid saved bucket allows compute cleanup but retains state" '
    [ $rc = 1 ] && [[ "$out" == *"invalid bucket name"*"droplets tagged veil-kit-legacy: 0"*"Spaces cleanup unverified"* ]] &&
    grep -qx destroyed "$T/fake-state" && grep -q "droplet delete --tag-name veil-kit-legacy --force" "$FAKE_DOCTL_LOG" &&
    grep -q "volume delete vol-0001" "$FAKE_DOCTL_LOG" && grep -q "firewall delete fw-0001" "$FAKE_DOCTL_LOG" &&
    grep -q "ssh-key delete 4242" "$FAKE_DOCTL_LOG" && grep -q "tag delete veil-kit-legacy" "$FAKE_DOCTL_LOG" &&
    [ ! -s "$FAKE_CURL_LOG" ] && [ ! -s "$FAKE_AWS_LOG" ] && grep -qx BUCKET=my_bucket "$legacy/state.env"'
: > "$FAKE_DOCTL_LOG"
rc=0; out=$(VEIL_DO_NAME=veil-kit-legacy FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "check-only cannot clear invalid saved state even with empty inventories" '[ $rc = 1 ] && ! grep -q " delete " "$FAKE_DOCTL_LOG" && [ ! -s "$FAKE_CURL_LOG" ] && [ ! -s "$FAKE_AWS_LOG" ] && [ -s "$legacy/state.env" ]'
: > "$FAKE_AWS_LOG"
rc=0; out=$(VEIL_DO_BUCKET=custom FAKE_BUCKET_NAME="custom $neighbor" "$T/do/destroy.sh" --approve 2>&1) || rc=$?
check "explicit custom bucket only" '[ "$rc" = 1 ] && grep -q "s3://custom --force" "$FAKE_AWS_LOG" && ! grep -q "$neighbor" "$FAKE_AWS_LOG"'
for kind in missing failure; do
    : > "$FAKE_DOCTL_LOG"
    rc=0; out=$(FAKE_DROPLETS="$partial" FAKE_ADDRESSES_FAIL=$([ "$kind" = failure ] && echo 1 || echo 0) "$T/do/create.sh" --approve 2>&1) || rc=$?
    check "address listing $kind prevents a successful create" '[ "$rc" != 0 ] && [[ "$out" != *"== created."* ]] && [ -s "$T/state/veil-kit-test/state.env" ]'
    FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone "$T/do/destroy.sh" --check --approve >/dev/null 2>&1
done

rc=0; out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone FAKE_LBS="veil-kit-test-lb" "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check fails when a load balancer named after the run remains" '[ "$rc" != 0 ] && [[ "$out" == *"load balancers named veil-kit-test*: 1"* && "$out" == *"SOMETHING IS LEFT"* ]]'

echo "== 5. the full topology: three servers behind the balancer, three YugabyteDB nodes"
: > "$FAKE_DOCTL_LOG"
FULL="VEIL_DO_NAME=veil-kit-full VEIL_DO_HUBS=3 VEIL_DO_YB_NODES=3"
export FAKE_NAME=veil-kit-full FAKE_DOCTL_STATE=created
export FAKE_DROPLETS="veil-kit-full-hub veil-kit-full-hub2 veil-kit-full-hub3 veil-kit-full-lb veil-kit-full-yb1 veil-kit-full-yb2 veil-kit-full-yb3 veil-kit-full-driver1 veil-kit-full-driver2 veil-kit-full-minio"
out_est=$(env $FULL "$T/do/estimate.sh" 2>/dev/null)
check "estimate prices the full topology, a forgotten day and month, and every topology" '[[ "$out_est" == *"veil-kit-full-hub3 (hub)"* && "$out_est" == *"veil-kit-full-lb (lb)"*"c-4"* && "$out_est" == *"veil-kit-full-minio (minio)"* && "$out_est" == *"hourly rate (droplets):      \$3.447"* && "$out_est" == *"planned 8 hours + Spaces:    \$32.58"* && "$out_est" == *"24 hours left running:       \$87.73"* && "$out_est" == *"a whole month forgotten:     \$2321.38"* && "$out_est" == *"three servers + balancer, YugabyteDB x3, MinIO (the full run)"*"3.447"*"32.58"*"87.73"*"2321.38"* && "$out_est" == *"the full run with objects on Spaces (no MinIO)"*"2.875"*"28.00"*"74.00"*"1937.00"* && "$out_est" == *"one server, PostgreSQL, MinIO (the default)"*"1.822"*"19.58"*"48.73"*"1229.38"* ]]'
out_est_sp=$(env $FULL VEIL_DO_OBJECTS=spaces "$T/do/estimate.sh" 2>/dev/null)
check "estimate prices the full topology with objects on Spaces" '[[ "$out_est_sp" != *"(minio)"* && "$out_est_sp" == *"hourly rate (droplets):      \$2.875"* && "$out_est_sp" == *"planned 8 hours + Spaces:    \$28.00"* && "$out_est_sp" == *"a whole month forgotten:     \$1937.00"* ]]'
out_c=$(env $FULL "$T/do/create.sh" --approve 2>&1); rc=$?
check "create.sh makes 10 droplets: 3 servers, the balancer, 3 YugabyteDB nodes, 2 drivers, the MinIO storage droplet" '[ $rc = 0 ] && [ "$(grep -c "compute droplet create" "$FAKE_DOCTL_LOG")" = 10 ] && grep -q "create veil-kit-full-minio --region nyc3 --size c2-16vcpu-32gb" "$FAKE_DOCTL_LOG" && grep -q "create veil-kit-full-hub3 --region nyc3 --size c-16" "$FAKE_DOCTL_LOG" && grep -q "create veil-kit-full-lb --region nyc3 --size c-4" "$FAKE_DOCTL_LOG" && grep -q "create veil-kit-full-yb3 --region nyc3 --size c-8" "$FAKE_DOCTL_LOG" && ! grep -q "create veil-kit-full-db " "$FAKE_DOCTL_LOG"'
out_cfg=$(env $FULL "$T/do/configure.sh" 2>&1)
check "configure.sh starts three YugabyteDB nodes joined to the first, passes ysql_num_tablets=-1, and lifts the tablet limit on each" '[ "$(grep -c "bin/yugabyted start" <<<"$out_cfg")" = 3 ] && [ "$(grep -c "ysql_num_tablets=-1,ysql_num_shards_per_tserver=1" <<<"$out_cfg")" = 3 ] && [ "$(grep -c -- "--join=10.10.0.5" <<<"$out_cfg")" = 2 ] && [ "$(grep -c "set_flag --force enforce_tablet_replica_limits false" <<<"$out_cfg")" = 3 ]'
out6_cfg=$(VEIL_DO_NAME=veil-kit-full VEIL_DO_HUBS=3 VEIL_DO_YB_NODES=6 VEIL_DO_YB_LAYOUT=hash "$T/do/configure.sh" 2>&1)
check "6-node YugabyteDB: priced in estimate, 6 nodes started, 3 masters flagged, yb-proxy on 3 servers, invalid YB_NODES refused" '[[ "$out_est" == *"three servers + balancer, YugabyteDB x6, MinIO"* ]] && [ "$(grep -c "bin/yugabyted start" <<<"$out6_cfg")" = 6 ] && [ "$(grep -c "set_flag --force enforce_tablet_replica_limits false" <<<"$out6_cfg")" = 3 ] && [ "$(grep -c "docker run -d --name yb-proxy" <<<"$out6_cfg")" = 3 ] && [[ "$out6_cfg" == *"yb_local_tablets"*"expected 6"* ]] && ! VEIL_DO_YB_NODES=4 "$T/do/estimate.sh" >/dev/null 2>&1'
check "configure.sh runs the migrations once, then three servers, each on its own YugabyteDB node" '[ "$(grep -c "veil-server:[^ ]* migrate" <<<"$out_cfg")" = 1 ] && [ "$(grep -c "docker run -d --name veil-server" <<<"$out_cfg")" = 3 ] && [[ "$out_cfg" == *"the database URL of server 3) to 203.0.113.3"* ]]'
check "configure.sh copies the first server's keys through private files, never a command line" '[[ "$out_cfg" == *"would fetch the first server'"'"'s identity and keys"* && "$out_cfg" == *"would copy $T/state/veil-kit-full/hubkeys/hub-grant-key to 203.0.113.3:/etc/veil/hubkeys/hub-grant-key"* ]]'
check "configure.sh writes the balancer's configuration for the three servers' private addresses and starts HAProxy" '[[ "$out_cfg" == *"haproxy-cfg.sh 10.10.0.1:8443 10.10.0.2:8443 10.10.0.3:8443"* && "$out_cfg" == *"would run on 203.0.113.4: chmod 644 /etc/veil/haproxy.cfg; docker rm -f veil-lb"*"haproxy:3.0-alpine@sha256:"* && "$out_cfg" == *"would curl https://203.0.113.4:8443/v1/epochs"* ]]'
check "the certificate names every server and the balancer" '[[ "$out_cfg" == *"would run mkcert for 203.0.113.1 10.10.0.1 veil-kit-full-hub 203.0.113.2 10.10.0.2 veil-kit-full-hub2 203.0.113.3 10.10.0.3 veil-kit-full-hub3 203.0.113.4 10.10.0.4 veil-kit-full-lb"* ]]'
: > "$FAKE_SSH_LOG"
all_bench=""
for g in $(. "$ROOT/deploy/gates.sh" >/dev/null 2>&1; echo "$GATES_ALL"); do
    o=$(env $FULL "$T/do/bench.sh" "$g" 2>&1)
    check "$g records run.txt, topology.env, images.txt" '[[ "$o" == *"would record run.txt"*"would record topology.env"*"would record images.txt"* ]]'
    all_bench="$all_bench $o"
    printf -v "bench_${g//-/_}" '%s' "$o"
done
check "all 15 gates ran" '[ "$(grep -c "would record run.txt" <<<"$all_bench")" = 15 ] && [ "$(grep -c "would record topology.env" <<<"$all_bench")" = 15 ]'
check "yb-scale and yb-onerepo run multi-project (60 projects) and single-repo many-branch (+ separate merge) curves" '[[ "$bench_yb_scale" == *"--mode branches --projects 60 --clients 300"* && "$bench_yb_scale" == *"--mode landing --projects 60 --clients 300"* && "$bench_yb_onerepo" == *"--mode branches --projects 1 --clients 300 --rates max --dir /work/yb-onerepo"* && "$bench_yb_onerepo" == *"--merge-every 5"* ]]'
check "the drivers' gates run on a driver against the balancer's private address" '[[ "$bench_landing" == *"would run on 203.0.113.8: mkdir -p /srv/bench"*"--url https://10.10.0.4:8443"*"--mode landing --projects 1 --clients 10000 --people 100 --rates 1000"* ]] && [ "$(grep -c "\[landing-" <<<"$bench_landing")" = 6 ] && [[ "$bench_landing" == *"landing-mix-600s"*"--protected --mix"* ]]'
check "branches runs the cost curve and the headline (300, 1,000 and 3,000 agents merging every 5th push)" '[[ "$bench_branches" == *"[branches on"* && "$bench_branches" == *"--clients 300,1000,3000 --rates max --merge-every 5"* ]]'
check "onerepo runs 1,000 then 5,000 agents on one project from one driver, samples the three YugabyteDB nodes, and asks the database named veil" '[[ "$bench_onerepo" == *"[onerepo-1000 on"*"--mode branches --projects 1 --clients 1000 --rates max"*"[onerepo-5000 on"*"--clients 5000 --rates max"* ]] && [ "$(grep -c "/srv/metrics/.*-onerepo.stats .*/db[123]-docker-stats.log" <<<"$bench_onerepo")" = 3 ] && [[ "$bench_landing" == *"-U yugabyte -d veil -X"* || "$bench_failover" == *"-U yugabyte -d veil -X"* ]]'
check "scaling stops servers 2 and 3, then 3, then starts all, and drives from both drivers" '[[ "$bench_scaling" == *"scaling: 1 of 3 servers running"*"would run on 203.0.113.2: docker stop"*"would run on 203.0.113.3: docker stop"*"scaling: 2 of 3"*"scaling: 3 of 3"* ]] && [[ "$bench_scaling" == *"[scaling-3servers-landing@2 on 203.0.113.9]"*"--out /work/results/"*"scaling-3servers-landing@2.json"* ]]'
check "failover stops the lease holder, then reads the checks and main's line from YugabyteDB through stdin" '[[ "$bench_failover" == *"failover: server 1 holds the lease"*"would run on 203.0.113.1: docker stop -t 30 veil-server"* && "$bench_failover" == *"would run on 203.0.113.5: docker exec -i yb bin/ysqlsh -h 10.10.0.5"* && "$bench_failover" == *"would record failover-check.txt"* && "$bench_failover" == *"would record failover-line.txt"* ]]'
check "objects, openscion and scale run on the first server with a server of their own" '[[ "$bench_objects" == *"[objects on 203.0.113.1]"*"--server /usr/local/bin/veil-server"* && "$bench_openscion" == *"[openscion on 203.0.113.1]"* && "$bench_scale" == *"[scale on 203.0.113.1]"*"--profile 1g"* ]]'
check "failover refuses with one server, and an unknown gate is refused" '! VEIL_DO_NAME=veil-kit-full "$T/do/bench.sh" failover >/dev/null 2>&1 && ! env $FULL "$T/do/bench.sh" nosuchgate >/dev/null 2>&1'
check "the bench dry runs called nothing" '[ "$(grep -vc "compute droplet create\|ssh-key import\|firewall create\|tag create\|droplet get\|droplet list" "$FAKE_DOCTL_LOG")" = 0 ]'
all_out="$out_est $out_c $out_cfg $all_bench $(cat "$FAKE_DOCTL_LOG")"
check "no secret appears anywhere in the full topology's runs" '[[ "$all_out" != *"dop_v1_fake_secret_token"* && "$all_out" != *"secret-spaces-key"* && "$all_out" != *"secret-spaces-val"* && "$all_out" != *"secret-db-pass"* ]]'
topo=$(env $FULL bash -c '. "$1/do/lib.sh" 2>/dev/null; topology' _ "$T")
check "the topology recorded beside results is the settings, without a secret" '[[ "$topo" == *"HUBS=3"* && "$topo" == *"YB_NODES=3"* && "$topo" == *"HAPROXY_IMAGE=haproxy:3.0-alpine@sha256:"* && "$topo" != *"secret"* && "$topo" != *"dop_v1"* ]]'

echo "== 6. configure.sh and bench.sh --approve on the full topology (fake ssh, scp and docker)"
check "the dry runs above reached no droplet" '[ ! -s "$FAKE_SSH_LOG" ]'
: > "$FAKE_SSH_LOG"
rc=0; out=$(FAKE_UNHEALTHY=203.0.113.2 env $FULL "$T/do/configure.sh" --approve dokit-test 2>&1 </dev/null) || rc=$?
check "unhealthy second server blocks configuration before a successful tag is saved" '[ "$rc" != 0 ] && [[ "$out" == *"unhealthy server"* && "$out" != *"== configured."* ]] && ! grep -q "^TAG=" "$T/state/veil-kit-full/state.env"'
: > "$FAKE_SSH_LOG"
out_ac=$(env $FULL "$T/do/configure.sh" --approve dokit-test 2>&1 </dev/null); rc=$?
check "configure.sh --approve succeeds" '[ $rc = 0 ] && [[ "$out_ac" == *"== configured."* ]]'
check "it waits for cloud-init on all 10 droplets and gives each the certificate (ssh in a loop eats no droplet)" '[ "$(grep -c "cloud-init status --wait" "$FAKE_SSH_LOG")" = 10 ] && [ "$(grep -c "/etc/veil/tls/ca.pem$" "$FAKE_SSH_LOG")" = 10 ] && [ "$(grep -c "chmod 755 /etc/veil/tls" "$FAKE_SSH_LOG")" = 10 ]'
check "every server and driver gets its hub.env as a file, and servers 2 and 3 the first one's keys" '[ "$(grep -c "/etc/veil/hub.env$" "$FAKE_SSH_LOG")" = 5 ] && [ "$(grep -c "203.0.113.2:/etc/veil/hubkeys/hub-" "$FAKE_SSH_LOG")" = 4 ] && [ "$(grep -c "203.0.113.3:/etc/veil/hubkeys/hub-" "$FAKE_SSH_LOG")" = 4 ]'
S5=$T/state/veil-kit-full
check "the fetched keys and env files stay private on this machine (in the run's 0700 state directory)" '[ "$(stat -c %a "$S5")" = 700 ] && [ "$(stat -c %a "$S5/hubkeys")" = 700 ] && [ "$(stat -c %a "$S5/hubkeys/hub-grant-key")" = 600 ] && [ "$(stat -c %a "$S5/hub3.env")" = 600 ]'
out_ab=$(env $FULL "$T/do/bench.sh" --approve pull 2>&1 </dev/null); rc=$?
res=$(ls -d "$T"/results/veil-kit-full/*-pull 2>/dev/null | head -1)
check "bench.sh --approve pull succeeds and records run.txt, topology.env, images.txt and commands.txt" '[ $rc = 0 ] && [ -n "$res" ] && [ -s "$res/run.txt" ] && [ -s "$res/topology.env" ] && [ -s "$res/images.txt" ] && [ -s "$res/commands.txt" ] && grep -q "^commit=" "$res/run.txt" && grep -q "revision=" "$res/images.txt"'
leaks=$(cat "$FAKE_SSH_LOG" "$FAKE_DOCTL_LOG" "$FAKE_CURL_LOG"; echo "$out_ac $out_ab"; cat "$res"/* 2>/dev/null)
check "no secret on an ssh or scp command line, in the output or in the results" '[[ "$leaks" != *"dop_v1_fake_secret_token"* && "$leaks" != *"secret-spaces-key"* && "$leaks" != *"secret-spaces-val"* && "$leaks" != *"secret-db-pass"* && "$leaks" != *"fake-server-key-material"* ]]'

# MinIO on the storage droplet (VEIL_DO_OBJECTS=minio, the default).
MIN_U=$(sed -n 's/^MINIO_ROOT_USER=//p' "$S5/minio.env"); MIN_P=$(sed -n 's/^MINIO_ROOT_PASSWORD=//p' "$S5/minio.env")
check "MinIO's credentials are made for the run, into a private file (0600) of the state directory" '[ "$(stat -c %a "$S5/minio.env")" = 600 ] && [[ "$MIN_U" =~ ^veil[0-9a-f]{16}$ ]] && [[ "$MIN_P" =~ ^[0-9a-f]{48}$ ]]'
check "they reach the storage droplet as a file, and MinIO reads them with --env-file, on the private address only, with TLS" 'grep -q "scp .*minio.env root@203.0.113.10:/etc/veil/minio.env$" "$FAKE_SSH_LOG" && grep -q "docker run -d --name minio .*-p 10.10.0.10:9000:9000 --env-file /etc/veil/minio.env .*/etc/veil/tls/server.pem:/certs/public.crt:ro .*bitnamilegacy/minio:latest@sha256:" "$FAKE_SSH_LOG" && grep -q "df --output=avail -BG /srv/minio" "$FAKE_SSH_LOG"'
. "$ROOT/deploy/versions.env"
check "MinIO starts directly (its server binary with TLS from /certs), never through the image setup step, and is checked to stay up (BUG-2432)" '[ "$MINIO_BIN" = /opt/bitnami/minio/bin/minio ] && [[ "$MINIO_ARGS" == "server --certs-dir /certs "* ]] && grep -q -- "docker run -d --name minio .*--entrypoint $MINIO_BIN bitnamilegacy/minio:latest@sha256:[0-9a-f]* $MINIO_ARGS\"\?$" "$FAKE_SSH_LOG" && ! grep -q "/\.mc\|MINIO_SCHEME\|setup finished" "$FAKE_SSH_LOG" && grep -q "{{.RestartCount}} {{.State.Running}}\" minio); \[ \"\$r\" = \"0 true\" \]" "$FAKE_SSH_LOG"'
check "the rehearsal starts MinIO the same way (the same binary and arguments from deploy/versions.env), without the setup client" 'grep -q "entrypoint: \${MINIO_BIN:?" "$ROOT/deploy/compose/docker-compose.yml" && grep -q "command: \${MINIO_ARGS:?" "$ROOT/deploy/compose/docker-compose.yml" && ! grep -q "/\.mc\|MINIO_SCHEME" "$ROOT/deploy/compose/docker-compose.yml" && grep -q "^MINIO_ARGS=\"\$MINIO_ARGS\"$" "$ROOT/deploy/compose/rehearsal.sh"'
check "the servers get MinIO's keys and the run's CA in hub.env (not the Spaces keys); the spaces gate's Spaces keys go to the first server only" 'grep -q "^VEIL_S3_ACCESS_KEY=$MIN_U$" "$S5/hub3.env" && grep -q "^VEIL_S3_CA=/tls/ca.pem$" "$S5/hub3.env" && ! grep -q secret-spaces "$S5/hub3.env" && grep -q "^VEIL_S3_ACCESS_KEY=secret-spaces-key$" "$S5/spaces.env" && [ "$(stat -c %a "$S5/spaces.env")" = 600 ] && [ "$(grep -c "/etc/veil/spaces.env$" "$FAKE_SSH_LOG")" = 1 ] && grep -q "root@203.0.113.1:/etc/veil/spaces.env$" "$FAKE_SSH_LOG"'
check "the certificate names the storage droplet, and every server reaches MinIO over TLS on its private address" 'openssl x509 -in "$S5/tls/server.pem" -noout -text | grep -q "IP Address:10.10.0.10" && openssl x509 -in "$S5/tls/server.pem" -noout -text | grep -q "DNS:veil-kit-full-minio" && grep -q "docker run -d --name veil-server .*--s3-endpoint https://10.10.0.10:9000 --s3-bucket veil-kit-full-objects-[0-9a-f]* --s3-region us-east-1" "$FAKE_SSH_LOG" && [ "$(grep -c "docker run -d --name veil-server .*--s3-endpoint https://10.10.0.10:9000" "$FAKE_SSH_LOG")" = 3 ] && grep -q "^VEIL_S3_CA=" "$S5/hub1.env"'
check "the firewall opens nothing to any address but the operator's (22, 8443, 8444): MinIO only to the run's droplets" '[ "$(grep -o "address:[0-9./]*" <<<"$(grep "firewall create --name veil-kit-full" "$FAKE_DOCTL_LOG" | sed "s/--outbound-rules.*//")" | sort -u)" = "address:203.0.113.200/32" ] && grep -q "firewall create --name veil-kit-full .*protocol:tcp,ports:all,tag:veil-kit-full" "$FAKE_DOCTL_LOG" && grep -q "create veil-kit-full-minio .*--tag-names veil-kit-full" "$FAKE_DOCTL_LOG"'
rc=0; out_asp=$(FAKE_MISSING_RESULT=spaces.json env $FULL "$T/do/bench.sh" --approve spaces 2>&1 </dev/null) || rc=$?
res_sp=$(ls -d "$T"/results/veil-kit-full/*-spaces 2>/dev/null | head -1)
check "bench.sh --approve spaces runs on the first server with spaces.env, and fails without a result to judge" '[ $rc != 0 ] && grep -q "root@203.0.113.1 .*--env-file /etc/veil/spaces.env .*--s3-endpoint https://nyc3.digitaloceanspaces.com --s3-bucket veil-kit-full-objects-[0-9a-f]*-spaces --mode branches" "$FAKE_SSH_LOG" && grep -q "spaces.json | missing" "$res_sp/spaces-verdict.md" && grep -q "root@203.0.113.10:/srv/metrics/.*-spaces.stats .*/minio-docker-stats.log$" "$FAKE_SSH_LOG"'
check "bench.sh records MinIO's restart count before and after a gate" 'grep -q "^before=0 after=0$" "$res/minio-restarts.txt"'
rc=0; out_rs=$(FAKE_MINIO_RESTARTING=1 env $FULL "$T/do/bench.sh" --approve api 2>&1 </dev/null) || rc=$?
res_rs=$(ls -d "$T"/results/veil-kit-full/*-api 2>/dev/null | head -1)
check "a gate during which MinIO restarted fails, as not valid (BUG-2432)" '[ $rc != 0 ] && [[ "$out_rs" == *"MinIO restarted during the gate (restart count 1, then 2)"* ]] && grep -q "^before=1 after=2$" "$res_rs/minio-restarts.txt"'
rc=0; out_un=$(BENCH_STAMP=unreachable FAKE_MINIO_UNREACHABLE=1 env $FULL "$T/do/bench.sh" --approve api 2>&1 </dev/null) || rc=$?
check "a gate whose MinIO restart count cannot be read fails, as not valid" '[ $rc != 0 ] && [[ "$out_un" == *"restart count could not be read (before: unknown, after: unknown)"* ]]'
leaks=$(cat "$FAKE_SSH_LOG" "$FAKE_DOCTL_LOG" "$FAKE_CURL_LOG"; echo "$out_ac $out_ab $out_asp"; cat "$res"/* "$res_sp"/* 2>/dev/null)
check "MinIO's credentials appear on no command line, in no output and in no result" '[ -n "$MIN_P" ] && [[ "$leaks" != *"$MIN_U"* && "$leaks" != *"$MIN_P"* && "$leaks" != *"secret-spaces-key"* && "$leaks" != *"secret-spaces-val"* ]]'

echo "== 7. the failover verdict on made-up results (deploy/checks/failover-verdict.py)"
# A run of 6 tickets: 5 answered `landed`; t6's submit lost its connection
# (no ticket in the log) and t7's was still queued when the tool gave up,
# both landed anyway. Each case below changes one thing of the clean run.
fake_failover() { # DIR CASE: clean | lost | doubled | untold | moved
    mkdir -p "$1"
    printf 't0_us=1\nholder_server=1\nhow=stop\nlease_before=1-aa epoch 1\nstop_us=2\nstopped_by_us=3\nlanded_at_shutdown=4\n' > "$1/failover-run.txt"
    printf 'lease_after=2-bb epoch 2\nunfinished_after_settling=0\ntip_derived=t\n' > "$1/failover-after.txt"
    printf '%s\n' projects\|1 tickets\|7 tickets_landed\|7 tickets_conflict\|0 tickets_rejected\|0 unfinished\|0 landed_changes\|7 \
        landed_without_record\|0 recorded_not_on_main\|0 landed_twice\|0 main_snapshots\|9 main_not_derived\|0 change_twice_on_main\|0 \
        setup_snapshots\|2 main_without_ticket\|0 landings_before_stop\|3 landings_after_stop\|4 first_landing_after_stop_ms\|100 \
        longest_gap_after_stop_ms\|900 longest_gap_before_stop_ms\|300 > "$1/failover-check.txt"
    echo '{"runs":[{"ops":4.0,"errors":2}]}' > "$1/failover.json"
    # Change ids: hex on main's line (as the graph keeps them), the API's
    # letters in the log (z = 0, y = 1, ...: "zy" is 01).
    local i n=0 rl=zyxwvutsrq
    : > "$1/failover-line.txt"; : > "$1/failover.landings.jsonl"
    for i in 7 6 5 4 3 2 1; do
        echo "$n|s$i|0$i|t$i" >> "$1/failover-line.txt"; n=$((n + 1))
        [ "$2" = doubled ] && [ $i = 3 ] && { echo "$n|s3b|03|t3b" >> "$1/failover-line.txt"; n=$((n + 1)); }
    done
    printf '%s\n' "$n|setup1|cs1|" "$((n + 1))|setup0|cs0|" >> "$1/failover-line.txt"
    for i in 1 2 3 4 5; do
        [ "$2" = untold ] && [ $i = 5 ] && continue
        echo "{\"ticket\":\"t$i\",\"change\":\"z${rl:$i:1}\",\"landed\":[\"s$i\"],\"project\":\"p\",\"at_ms\":$i}" >> "$1/failover.landings.jsonl"
    done
    [ "$2" = lost ] && echo '{"ticket":"t8","change":"zr","landed":["s8"],"project":"p","at_ms":8}' >> "$1/failover.landings.jsonl"
    [ "$2" = moved ] && echo '{"ticket":"t9","change":"zx","landed":["s9"],"project":"p","at_ms":9}' >> "$1/failover.landings.jsonl"
    echo '{"failed":"land: connection reset","project":"p","at_ms":6}' >> "$1/failover.landings.jsonl"
    echo '{"failed":"still queued after the server'"'"'s wait","ticket":"t7","project":"p","at_ms":7}' >> "$1/failover.landings.jsonl"
}
V=$ROOT/deploy/checks/failover-verdict.py
declare -A vout vrc
for c in clean lost doubled untold moved; do
    fake_failover "$T/failover-$c" "$c"
    vrc[$c]=0; vout[$c]=$(python3 "$V" "$T/failover-$c" 2>&1) || vrc[$c]=$?
done
check "a clean run passes: 5 told, t7 explained by its ticket, t6 by the one failed submit without a ticket" '[ "${vrc[clean]}" = 0 ] && [[ "${vout[clean]}" == *"failover: every check passed"* ]] && [[ "${vout[clean]}" == *"| 2: 1 / 1 ≤ 1 | pass |"* ]] && [[ "${vout[clean]}" == *"| told landed, not on \`main\` | 0 | pass |"* ]]'
check "a change told landed and missing from main fails as lost" '[ "${vrc[lost]}" = 1 ] && [[ "${vout[lost]}" == *"| told landed, not on \`main\` | 1 | **FAIL** |"*"\`08\`"* ]]'
check "a change told landed and twice on main fails as doubled" '[ "${vrc[doubled]}" = 1 ] && [[ "${vout[doubled]}" == *"| told landed, on \`main\` more than once | 1 | **FAIL** |"*"\`03\`"* ]]'
check "a landing no agent was told about, beyond the failed submits, fails" '[ "${vrc[untold]}" = 1 ] && [[ "${vout[untold]}" == *"| 3: 1 / 2 ≤ 1 | **FAIL** |"* ]]'
check "a change answered twice, once under another ticket, fails" '[ "${vrc[moved]}" = 1 ] && [[ "${vout[moved]}" == *"| changes answered \`landed\` twice | 1 | **FAIL** |"* ]] && [[ "${vout[moved]}" == *"| told landed under another ticket | 1 | **FAIL** |"* ]]'
for c in holder no-progress drained limit over malformed truncated missing-count bad-tool unlogged; do
    d=$T/failover-$c
    fake_failover "$d" "$c"
    case $c in
        holder) sed -i 's/2-bb/1-aa/' "$d/failover-after.txt" ;;
        no-progress) sed -i 's/before_stop|3$/before_stop|7/;s/after_stop|4$/after_stop|0/' "$d/failover-check.txt" ;;
        drained) sed -i 's/at_shutdown=4/at_shutdown=7/' "$d/failover-run.txt" ;;
        limit) sed -i 's/|900$/|2000/' "$d/failover-check.txt" ;;
        over) sed -i 's/|900$/|2001/' "$d/failover-check.txt" ;;
        malformed) echo invalid >> "$d/failover-line.txt" ;;
        truncated) sed -i '$d' "$d/failover-line.txt" ;;
        missing-count) sed -i '/^main_snapshots/d' "$d/failover-check.txt" ;;
        bad-tool) echo '{' > "$d/failover.json" ;;
        unlogged) sed -i 's/4.0/6.0/' "$d/failover.json" ;;
    esac
    rc=0; out=$(python3 "$V" "$d") || rc=$?
    if [ "$c" = limit ]; then check "2000 ms is within the limit" '[ $rc = 0 ]'
    else check "failover rejects $c" '[ $rc = 1 ] && [[ "$out" == *"**FAIL**"* ]]'; fi
done
rm "$T/failover-clean/failover.landings.jsonl"
rc=0; out=$(python3 "$V" "$T/failover-clean" 2>&1) || rc=$?
check "a run without the per-change log fails" '[ $rc = 1 ] && [[ "$out" == *"| missing | **FAIL** |"* ]]'

echo "== 8. the storage droplet's volume, the objects option, and the spaces gate"
: > "$FAKE_DOCTL_LOG"
VOL="VEIL_DO_NAME=veil-kit-vol VEIL_DO_SIZE_OBJECTS=c-8 VEIL_DO_OBJECTS_VOLUME_GB=300"
export FAKE_NAME=veil-kit-vol FAKE_DOCTL_STATE=created
export FAKE_DROPLETS="veil-kit-vol-hub veil-kit-vol-db veil-kit-vol-driver1 veil-kit-vol-driver2 veil-kit-vol-minio"
check "invalid objects settings are refused: an unknown store, a volume under 250 GB, a volume with Spaces" '
    ! VEIL_DO_OBJECTS=s3 "$T/do/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_OBJECTS_VOLUME_GB=100 "$T/do/create.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_OBJECTS=spaces VEIL_DO_OBJECTS_VOLUME_GB=300 "$T/do/create.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_OBJECTS_VOLUME_GB=-1 "$T/do/create.sh" >/dev/null 2>&1 &&
    [ ! -s "$FAKE_DOCTL_LOG" ]'
out_sh=$(VEIL_DO_SIZE_OBJECTS=s-4vcpu-8gb "$T/do/estimate.sh" 2>&1 || true)
check "a shared-CPU storage droplet is refused by estimate.sh and create.sh (BUG-2431), not with objects on Spaces" '
    [[ "$out_sh" == *"VEIL_DO_SIZE_OBJECTS=s-4vcpu-8gb is a shared-CPU"* ]] &&
    ! VEIL_DO_SIZE_OBJECTS=s-4vcpu-8gb "$T/do/estimate.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_SIZE_OBJECTS=s-8vcpu-16gb-amd "$T/do/create.sh" >/dev/null 2>&1 &&
    ! VEIL_DO_TOKEN=dop_v1_fake_secret_token VEIL_DO_SIZE_OBJECTS=s-4vcpu-8gb "$T/do/create.sh" --approve >/dev/null 2>&1 &&
    [ ! -s "$FAKE_DOCTL_LOG" ] &&
    VEIL_DO_OBJECTS=spaces VEIL_DO_SIZE_OBJECTS=s-4vcpu-8gb "$T/do/estimate.sh" >/dev/null 2>&1 &&
    VEIL_DO_SIZE_OBJECTS=c-8 VEIL_DO_OBJECTS_VOLUME_GB=300 "$T/do/estimate.sh" >/dev/null 2>&1'
out_ve=$(env $VOL "$T/do/estimate.sh" 2>/dev/null)
check "estimate prices the volume (300 GB at \$0.10 a month)" '[[ "$out_ve" == *"veil-kit-vol-minio-data (volume)"*"300 GiB"*"0.045"* && "$out_ve" == *"hourly rate (droplets):      \$1.545"* ]]'
out_vc=$(env $VOL "$T/do/create.sh" --approve 2>&1); rc=$?
check "create.sh makes the volume (ext4, tagged) and attaches it to the storage droplet at creation, and saves its id" '[ $rc = 0 ] && grep -q "compute volume create veil-kit-vol-minio-data --region nyc3 --size 300GiB --fs-type ext4 --tag veil-kit-vol" "$FAKE_DOCTL_LOG" && grep -q "droplet create veil-kit-vol-minio --region nyc3 --size c-8 .*--volumes vol-0001" "$FAKE_DOCTL_LOG" && [ "$(grep -c -- "--volumes" "$FAKE_DOCTL_LOG")" = 1 ] && grep -q "^VOL_ID=vol-0001$" "$T/state/veil-kit-vol/state.env"'
out_vcfg=$(env $VOL "$T/do/configure.sh" 2>&1)
check "configure.sh mounts the volume and keeps MinIO's data on it" '[[ "$out_vcfg" == *"dev=/dev/disk/by-id/scsi-0DO_Volume_veil-kit-vol-minio-data"*"mount -o discard,defaults,noatime"*"/mnt/minio-data"* && "$out_vcfg" == *"-v /mnt/minio-data:/bitnami/minio/data"* ]]'
: > "$FAKE_DOCTL_LOG"
rc=0; out=$(FAKE_VOLUMES="veil-kit-vol-minio-data" FAKE_SPACES_STATE=gone env $VOL "$T/do/destroy.sh" --approve 2>&1) || rc=$?
check "destroy.sh deletes the volume (by its saved id and by name) after the droplets" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && grep -q "compute volume delete vol-0001 --force" "$FAKE_DOCTL_LOG" && [ "$(grep -c "compute volume delete" "$FAKE_DOCTL_LOG")" = 1 ] && [ "$(grep -n "droplet delete" "$FAKE_DOCTL_LOG" | cut -d: -f1)" -lt "$(grep -n "volume delete" "$FAKE_DOCTL_LOG" | cut -d: -f1)" ]'
rc=0; out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone FAKE_VOLUMES="veil-kit-vol-minio-data" env $VOL "$T/do/destroy.sh" --check --approve 2>&1) || rc=$?
check "the check fails while the volume remains" '[ "$rc" != 0 ] && [ -s "$T/state/$FAKE_NAME/state.env" ] && [[ "$out" == *"block volumes named veil-kit-vol*: 1"* && "$out" == *"SOMETHING IS LEFT"* ]] && [ -f "$T/state/veil-kit-vol/state.env" ]'
out=$(FAKE_SPACES_STATE=gone env $VOL "$T/do/destroy.sh" --approve 2>&1) && rc=0 || rc=$?
check "saved volume ID suffices without a listed name" '[ "$rc" = 1 ] && [ "$(grep -c "compute volume delete vol-0001" "$FAKE_DOCTL_LOG")" = 2 ]'
out=$(FAKE_DOCTL_STATE=destroyed FAKE_SPACES_STATE=gone env $VOL "$T/do/destroy.sh" --check --approve 2>&1); rc=$?
check "with the volume gone the check passes and removes the state" '[ $rc = 0 ] && [[ "$out" == *"block volumes named veil-kit-vol*: 0"* ]] && [ ! -f "$T/state/veil-kit-vol/state.env" ]'
: > "$FAKE_DOCTL_LOG"
rc=0; out=$(FAKE_SPACES_STATE=gone FAKE_VOLUMES="other veil-kit-vol-minio-data" env $VOL "$T/do/destroy.sh" --approve 2>&1) || rc=$?
check "name recovery without state selects only the correct volume" '[ $rc = 1 ] && grep -q "volume delete vol-0002" "$FAKE_DOCTL_LOG" && ! grep -q "volume delete vol-0001" "$FAKE_DOCTL_LOG"'
out=$(env $VOL "$T/do/destroy.sh" 2>&1)
check "destroy.sh dry run lists the volumes and names the one it would delete" '[[ "$out" == *"would run: doctl compute volume list --format ID,Name"* && "$out" == *"would delete every volume named veil-kit-vol-minio-data"* ]]'
check "bench.sh spaces dry run: the first server, spaces.env, Spaces, the many-branch shape at 20 pushes/s for 5 minutes" '[[ "$bench_spaces" == *"[spaces on 203.0.113.1]"*"load --server /usr/local/bin/veil-server --s3-endpoint https://nyc3.digitaloceanspaces.com --s3-bucket"*"-spaces --mode branches --projects 1 --clients 100 --rates 20 --merge-every 5 --duration 300"* && "$bench_spaces" == *"--env-file /etc/veil/spaces.env"* && "$bench_objects" == *"--env-file /etc/veil/hub.env"* && "$bench_objects" != *"spaces.env"* ]]'
check "in the MinIO topology the same-machine gates keep their objects on MinIO" '[[ "$bench_objects" == *"--s3-endpoint https://10.10.0.10:9000 --s3-bucket"* && "$bench_scale" == *"--s3-endpoint https://10.10.0.10:9000"* ]]'
check "the topology beside results names the object store, without a secret" '[[ "$topo" == *"OBJECTS=minio"* && "$topo" == *"SIZE_OBJECTS=c2-16vcpu-32gb"* && "$topo" == *"MINIO_IMAGE=bitnamilegacy/minio"* ]]'
# The spaces gate's verdict on made-up results.
fake_spaces() { # DIR, errors, gave_up (or null), slow_down
    mkdir -p "$1"
    printf '{"runs":[{"ops":6000,"ops_per_s":19.9,"rate":20,"errors":%s,"first_error":null,"branch_merges":1190,"storage_reads_per_op":8.7,"storage_writes_per_op":11.2,"s3_gave_up":%s,"s3_slow_down":%s,"p50_ms":80,"p99_ms":400}]}\n' "$2" "$3" "$4" > "$1/spaces.json"
}
SV=$ROOT/deploy/checks/spaces-verdict.py
fake_spaces "$T/sp-clean" 0 0 37; rc=0; out=$(python3 "$SV" "$T/sp-clean" 2>&1) || rc=$?
check "a clean spaces run passes and records the 503 answers and the requests a second" '[ $rc = 0 ] && [[ "$out" == *"spaces: every check passed"* && "$out" == *"| \`503 Slow Down\` and 429 answers (every try) | 37 | recorded |"* && "$out" == *"| storage requests a second | 396 | recorded | one bucket allows 800 |"* ]]'
fake_spaces "$T/sp-err" 3 0 0; fake_spaces "$T/sp-gave" 0 2 900; fake_spaces "$T/sp-old" 0 null null; mkdir -p "$T/sp-none"
check "a spaces run fails on agents' errors, a request given up, missing counters, or no result" '
    ! python3 "$SV" "$T/sp-err" >/dev/null && ! python3 "$SV" "$T/sp-gave" >/dev/null &&
    ! python3 "$SV" "$T/sp-old" >/dev/null && ! python3 "$SV" "$T/sp-none" >/dev/null &&
    [[ "$(python3 "$SV" "$T/sp-gave")" == *"| storage requests given up after the retries | 2 | **FAIL** |"* ]]'

for c in push merge slow gave; do
    d=$T/one-$c
    fake_spaces "$d" 0 0 0
    case $c in
        push) sed -i 's/"ops":6000/"ops":0/' "$d/spaces.json"; label="pushes | 0" ;;
        merge) sed -i 's/"branch_merges":1190/"branch_merges":0/' "$d/spaces.json"; label='merges into `main` | 0' ;;
        slow) fake_spaces "$d" 0 0 null; label="429 answers counted | not counted" ;;
        gave) fake_spaces "$d" 0 null 0; label="after the retries | not counted" ;;
    esac
    rc=0; out=$(python3 "$SV" "$d") || rc=$?
    check "Spaces rejects missing $c" '[ $rc = 1 ] && [[ "$out" == *"$label | **FAIL**"* ]]'
done
sed 's/}]}/},{"errors":5}]}/' "$T/sp-clean/spaces.json" > "$T/sp-err/spaces.json"
check "a second result cannot hide a failure" '! python3 "$SV" "$T/sp-err" >/dev/null'

echo "== 9. gate control and database failures"
. "$ROOT/deploy/gates.sh"
DRY=0; SERVERS=3; R=/work/results/test; URL=https://fake
pause() { :; }
hub_ctl() { actions+=" $1-$2"; [ "$1-$2" != "$fault" ]; }
hub_stats() { printf '{"landing_holder":"node%s"}\n' "$1"; }
record() { cat > "$T/$1"; }
bench() {
    if [ "$2" = failover ]; then
        # Remain alive for the second lease poll.
        for _ in $(seq 100); do [ -e "$T/second" ] && break; sleep 0.01; done
    else actions+=" $2"; fi
}
db_sql() {
    local q
    q=$(cat)
    case $q in
        "select (extract"*) [ "$fault" != clock ] || return 1; echo 123 ;;
        *'holder|landed'*)
            if [ -e "$T/first" ]; then touch "$T/second"; echo "node2|3"
            else touch "$T/first"; echo "node2|2"; fi ;;
        *"NOT true OR l.expires_at"*)
            if [ "$fault" = changed ]; then echo "node1 epoch 2"; else echo "node2 epoch 1"; fi ;;
        *"NOT false OR l.expires_at"*) echo "node3 epoch 2" ;;
        *"still waiting to land"*) [ "$fault" = empty ] || echo 0 ;;
        *"SELECT bool_and"*) echo t ;;
        *"WITH RECURSIVE"*) [ "$fault" != sql ] || return 1; echo rows ;;
        *) return 1 ;;
    esac
}
for fault in none changed 2-stop 2-start clock empty sql; do
    actions=""; rm -f "$T/first" "$T/second" "$T/failover-run.txt"
    rc=0; gate_failover >/dev/null 2>&1 || rc=$?
    case $fault in
        none) check "stops the actual second holder and restores it" '[ $rc = 0 ] && [ "$actions" = " 2-stop 2-start" ] && grep -qx holder_server=2 "$T/failover-run.txt"' ;;
        changed|clock) check "$fault blocks the stop" '[ $rc = 1 ] && [ -z "$actions" ]' ;;
        *) check "$fault fails the gate while still attempting restoration" '[ $rc = 1 ] && [ "$actions" = " 2-stop 2-start" ]' ;;
    esac
done
check "invalid failover action is refused" '! FAILOVER_HOW=typo gate_failover >/dev/null 2>&1'
fault=none; actions=""; gate_scaling >/dev/null
check "scaling controls the measured server sets in order and restores every server" '[[ "$actions" == " 1-start 2-stop 3-stop scaling-1servers-pull"*'\
'" 1-start 2-start 3-stop scaling-2servers-pull"*'\
'" 1-start 2-start 3-start scaling-3servers-pull"*"scaling-3servers-landing 1-start 2-start 3-start" ]]'
fault=2-stop; actions=""; rc=0; gate_scaling >/dev/null 2>&1 || rc=$?
check "failed stop prevents measurement and still restores all servers" '[ $rc = 1 ] && [ "$actions" = " 1-start 2-stop 3-stop 1-start 2-start 3-start" ]'
mkdir "$T/points"
echo '{"runs":[{"ops_per_s":300},{"ops_per_s":400}]}' > "$T/points/scaling-1servers-pull@1.json"
check "scaling never adds sequential rates from one driver" '! python3 "$ROOT/deploy/scaling-table.py" "$T/points" >/dev/null 2>&1'

echo "== 10. Compose rehearsal with a fake daemon"
fixture=$T/rehearsal/deploy
mkdir -p "$fixture/compose"
cp "$ROOT/deploy/compose/rehearsal.sh" "$fixture/compose/"
cp "$ROOT/deploy/"{gates.sh,versions.env} "$fixture/"
cp -r "$ROOT/deploy/"{tls,lb} "$fixture/"
export FAKE_COMPOSE_LOG=$T/compose.log
cat > "$T/docker" <<'DOCKER'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_COMPOSE_LOG"
case "$*" in
    "inspect -f {{.State.Health.Status}}"*) echo healthy ;;
    "inspect -f {{.RestartCount}}"*) echo 0 ;;
    compose*" ps -aq "*) echo id ;;
    compose*" run --name "*) if [ "$SCENARIO" = timeout ]; then exec sleep 15; fi ;;
    compose*" down "*) [ "$SCENARIO" != down ] || exit 1 ;;
    "volume ls "*) [ "$SCENARIO" != inventory ] || exit 1 ;;
esac
exit 0
DOCKER
cat > "$T/curl" <<'CURL'
#!/usr/bin/env bash
if [ ! -f "$FAKE_COMPOSE_LOG.first" ]; then touch "$FAKE_COMPOSE_LOG.first"; printf 000; exit 7; fi
printf 404
CURL
for problem in clean down inventory timeout; do
    rc=0; out=$(SCENARIO=$problem GATES=pull DB=pg SKIP_BUILD=1 STEP_LIMIT=1 "$fixture/compose/rehearsal.sh" "$problem" 2>&1) || rc=$?
    case $problem in
        clean) check "HTTPS probe retries after curl prints 000 and fails" '[ $rc = 0 ] && [[ "$out" == *"HTTP 404"* && "$out" == *"nothing of veil-dokit-clean remains"* ]] && [ ! -f "$fixture/compose/.env.clean" ]' ;;
        timeout)
            name=$(awk '/ run --name / {for (i=1; i<=NF; i++) if ($i == "--name") print $(i+1)}' "$FAKE_COMPOSE_LOG" | tail -1)
            check "timeout removes only its named one-off container" '[ $rc = 124 ] && [[ "$name" == veil-dokit-timeout-bench-* ]] && grep -qxF "rm -f $name" "$FAKE_COMPOSE_LOG"' ;;
        *) check "failed $problem retains retry state and never claims success" '[ $rc != 0 ] && [[ "$out" == *"cleanup incomplete"* && "$out" != *"nothing of"* ]] && [ -s "$fixture/compose/.env.$problem" ]' ;;
    esac
done
check "distinct result directories reserved for all rehearsals" '[ "$(find "$fixture/compose/results" -mindepth 1 -maxdepth 1 -type d | wc -l)" = 4 ]'

[ $fail = 0 ] && echo "deploy/do/test: all green" || { echo "deploy/do/test: FAILED"; exit 1; }
