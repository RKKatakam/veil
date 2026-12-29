#!/usr/bin/env bash
# Destroy everything the test created (docs/DEPLOY.md, "Teardown"), then
# check that nothing tagged NAME is left and that the Spaces bucket is gone.
#   destroy.sh            dry run: what would be deleted
#   destroy.sh --approve  delete: droplets, the storage droplet's volume,
#                         firewall, SSH key, tag; empty and delete the Spaces
#                         buckets (needs the Spaces keys). MinIO's objects go
#                         with its droplet (or its volume).
#   destroy.sh --check    only the "nothing left" check (--approve to really query)
# Deleting by tag, not by remembered id, so droplets created by a run that
# died before saving its state are removed too.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
destroy_args "$@"

spaces() { # METHOD, path, extra curl args...: a signed request to Spaces
    local method=$1 path=$2; shift 2
    # The keys reach curl through its config on stdin, never the command line.
    printf 'user = "%s:%s"\n' "${VEIL_DO_SPACES_KEY:?}" "${VEIL_DO_SPACES_SECRET:?}" |
        curl -sS -K - --max-time 15 -X "$method" --aws-sigv4 "aws:amz:$REGION:s3" "$SPACES_ENDPOINT$path" "$@"
}
spaces_code() { # METHOD, path -> HTTP status code (or 000 on network error)
    spaces "$1" "$2" -o /dev/null -w '%{http_code}' || echo 000
}
# Only the saved or explicitly configured bucket and its four derivatives
# belong to this run. A prefix alone is never authority to delete a bucket.
buckets=()
invalid_bucket=0
if [ -n "$BUCKET" ]; then
    if valid_bucket_name "$BUCKET"; then
        buckets=("$BUCKET" "$BUCKET-objects" "$BUCKET-openscion" "$BUCKET-scale" "$BUCKET-spaces")
    else
        invalid_bucket=1
        echo "destroy: invalid bucket name in state or VEIL_DO_BUCKET. Skipping Spaces operations." >&2
    fi
fi
spaces_inventory() {
    # Read the status and body of the same request. A successful HEAD check
    # of known names cannot compensate for an incomplete account listing.
    local response
    response=$(spaces GET / -w '\n%{http_code}') || return 1
    [[ "$response" == *$'\n200' ]] || return 1
    python3 -c '
import re, sys, xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.stdin).getroot()
except ET.ParseError:
    sys.exit("malformed Spaces response")
for node in root.iter():
    node.tag = node.tag.split("}")[-1]
if (root.tag != "ListAllMyBucketsResult" or len(root.findall("Buckets")) != 1
        or root.findtext("IsTruncated", "false").lower() != "false"
        or root.findtext("ContinuationToken") or root.findtext("NextContinuationToken")):
    sys.exit("unexpected or incomplete Spaces listing")
if (root.find("Buckets").text or "").strip():
    sys.exit("malformed Spaces bucket list")
for entry in root.find("Buckets"):
    name = entry.findtext("Name", "")
    if (entry.tag != "Bucket" or len(entry.findall("Name")) != 1 or len(entry.find("Name"))
            or (entry.tail or "").strip() or not re.fullmatch(r"[A-Za-z0-9.-]+", name)):
        sys.exit("invalid Spaces bucket entry")
    print(name)
' <<<"${response%$'\n200'}"
}

if [ $CHECK_ONLY = 0 ]; then
    echo "== destroying everything tagged '$NAME' in the account"
    run_do compute droplet delete --tag-name "$NAME" --force || true
    # The storage droplet's volume (VEIL_DO_OBJECTS_VOLUME_GB): by the id
    # create.sh saved and by its exact name (a run that died before saving
    # it). It detaches when its droplet is deleted, which takes a moment.
    if [ $APPROVED = 1 ]; then
        vol_out=$(run_do compute volume list --format ID,Name --no-header)
        for id in $( { [ -n "${VOL_ID:-}" ] && echo "$VOL_ID"; awk -v n="$VOLUME_NAME" '$2==n{print $1}' <<<"$vol_out"; } | awk 'NF && !seen[$0]++'); do
            gone=0
            for i in $(seq 24); do
                if run_do compute volume delete "$id" --force; then gone=1; break; fi
                sleep 5
            done
            [ $gone = 1 ] || echo "destroy: could not delete the volume $id (still attached?); the check below counts it" >&2
        done
    else
        if [ -n "${VOL_ID:-}" ]; then run_do compute volume delete "$VOL_ID" --force || true; fi
        run_do compute volume list --format ID,Name --no-header
        echo "would delete every volume named $VOLUME_NAME (retrying while it detaches)" >&2
    fi
    if [ -n "${FW_ID:-}" ]; then run_do compute firewall delete "$FW_ID" --force || true; fi
    if [ $APPROVED = 1 ]; then
        fw_out=$(run_do compute firewall list --format ID,Name --no-header)
        for id in $(awk -v n="$NAME" '$2==n{print $1}' <<<"$fw_out"); do run_do compute firewall delete "$id" --force || true; done
    elif [ -z "${FW_ID:-}" ]; then
        run_do compute firewall list --format ID,Name --no-header
    fi
    if [ -n "${KEY_ID:-}" ]; then run_do compute ssh-key delete "$KEY_ID" --force || true; fi
    if [ $APPROVED = 1 ]; then
        key_out=$(run_do compute ssh-key list --format ID,Name --no-header)
        for id in $(awk -v n="$NAME" '$2==n{print $1}' <<<"$key_out"); do run_do compute ssh-key delete "$id" --force || true; done
    elif [ -z "${KEY_ID:-}" ]; then
        run_do compute ssh-key list --format ID,Name --no-header
    fi
    run_do compute tag delete "$NAME" --force || true
    # The Spaces buckets: empty and delete each one (the server's own and
    # bench.sh's -objects, -openscion, -scale). With no bucket left the
    # $5/month Spaces subscription ends.
    if [ "${#buckets[@]}" -gt 0 ]; then
        if [ $APPROVED = 1 ]; then
            for b in "${buckets[@]}"; do
                st=$(spaces_code HEAD "/$b/")
                [ "$st" = 200 ] || continue
                if command -v aws >/dev/null; then
                    AWS_ACCESS_KEY_ID=$VEIL_DO_SPACES_KEY AWS_SECRET_ACCESS_KEY=$VEIL_DO_SPACES_SECRET AWS_DEFAULT_REGION=$REGION \
                        aws --endpoint-url "$SPACES_ENDPOINT" s3 rb "s3://$b" --force || echo "destroy: emptying $b with aws failed; empty and delete it in the control panel (Spaces > $b > Settings > Destroy)" >&2
                else
                    spaces_code DELETE "/$b/" >/dev/null || true
                    echo "destroy: no 'aws' CLI: if $b was not empty, delete it in the control panel (Spaces > $b > Settings > Destroy), or install awscli and re-run" >&2
                fi
            done
        else
            for b in "${buckets[@]}"; do echo "would empty and delete the Spaces bucket $b (aws s3 rb --force)" >&2; done
        fi
    elif [ $APPROVED = 0 ] && [ $invalid_bucket = 0 ]; then
        echo "no saved bucket: would only list Spaces buckets for review (set VEIL_DO_BUCKET to confirm ownership)" >&2
    fi
fi

echo "== check: nothing left running or billing for '$NAME'"
left=0
count_lines() { # grep args..., text in $LAST
    local text=${!#}
    [ -z "$text" ] && { echo 0; return; }
    printf '%s\n' "$text" | grep -c "${@:1:$#-1}" || true
}
out=$(run_do compute droplet list --tag-name "$NAME" --format ID --no-header); n=$(count_lines . "$out")
echo "   droplets tagged $NAME: $n"; [ "$n" = 0 ] || left=1
out=$(run_do compute firewall list --format Name --no-header); n=$(count_lines -x "$NAME" "$out")
echo "   firewalls named $NAME: $n"; [ "$n" = 0 ] || left=1
out=$(run_do compute ssh-key list --format Name --no-header); n=$(count_lines -x "$NAME" "$out")
echo "   ssh keys named $NAME: $n"; [ "$n" = 0 ] || left=1
out=$(run_do compute volume list --format Name --no-header); n=$(count_lines "^$NAME" "$out")
echo "   block volumes named $NAME*: $n"; [ "$n" = 0 ] || left=1
out=$(run_do compute snapshot list --format Name --no-header); n=$(count_lines "^$NAME" "$out")
echo "   snapshots named $NAME*: $n"; [ "$n" = 0 ] || left=1
out=$(run_do compute reserved-ip list --format IP --no-header); n=$(count_lines . "$out")
echo "   reserved IPs in the account (any bills \$4/month when unassigned): $n"; [ "$n" = 0 ] || left=1
out=$(run_do compute load-balancer list --format Name --no-header); n=$(count_lines "^$NAME" "$out")
echo "   load balancers named $NAME*: $n"; [ "$n" = 0 ] || left=1
if [ $invalid_bucket = 1 ]; then
    echo "destroy: Spaces cleanup unverified. Retaining state. Confirm the bucket name and retry." >&2
    exit 1
fi
if [ $APPROVED = 1 ]; then
    if ! inventory=$(spaces_inventory); then
        echo "destroy: could not verify Spaces inventory" >&2
        left=1
    else
        while IFS= read -r b; do
            [ -n "$b" ] || continue
            if [[ " ${buckets[*]} " == *" $b "* ]]; then
                echo "   still listed in Spaces: $b"; left=1
            elif [[ "$b" == "$NAME-"* ]]; then
                echo "   unconfirmed Spaces bucket $b left untouched (review before setting VEIL_DO_BUCKET)" >&2
                # A lost state file may hide an earlier generation of this run.
                if [[ "$b" =~ ^$NAME-objects-[a-f0-9]{6}(-(objects|openscion|scale|spaces))?$ ]]; then left=1; fi
            fi
        done <<<"$inventory"
    fi
else
    echo "   would verify Spaces inventory and report unconfirmed $NAME-* names"
fi
if [ "${#buckets[@]}" -gt 0 ]; then
    for b in "${buckets[@]}"; do
        if [ $APPROVED = 1 ]; then bs=$(spaces_code HEAD "/$b/"); else echo "would HEAD $SPACES_ENDPOINT/$b/" >&2; bs=dry; fi
        echo "   Spaces bucket $b: HTTP $bs (404 = gone)"
        case "$bs" in dry|404) ;; *) left=1 ;; esac
    done
fi
if [ $APPROVED = 1 ]; then
    if [ $left = 0 ]; then echo "destroy: nothing left. Also glance at Billing in the control panel tomorrow."; rm -f "$STATE_FILE"
    else echo "destroy: SOMETHING IS LEFT (above); fix it, then re-run $0 --check --approve" >&2; exit 1; fi
else echo "(dry run: the counts above are of the printed commands, not the account)"; fi
