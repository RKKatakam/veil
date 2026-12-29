# Veil's deployment kit

## Run locally

Use Bash 4+, GNU coreutils (including `timeout`), GNU sed, Python 3.8+,
bc, OpenSSL, and OpenSSH. From the checkout root, run the offline suites
with `bash deploy/do/test/test.sh` and `bash deploy/gcp/test/test.sh`.
They use fake provider, transfer, and Docker commands.

For a small local benchmark, install Docker with Compose v2 and BuildKit.
Run `DB=pg GATES="pull land" deploy/compose/rehearsal.sh local`. This builds
images, starts a disposable stack, runs the gates and tears the stack down.
Omit `DB` and `GATES` for three YugabyteDB nodes and the full rehearsal.
The default local port is 18443. Use a distinct name and `LB_PORT` for
concurrent runs. Find the results in `deploy/compose/results/`.

## Run on a cloud provider

1. Pick `kit=deploy/do` or `kit=deploy/gcp`. Install `doctl` and the AWS CLI
   for DigitalOcean or `gcloud` for Google Cloud. Both need curl and zstd.
   Copy the selected kit's `.env.example` to `.env` with mode 600. Fill in
   the credentials, your operator IPv4 address and a unique run name.
   Keep service account files outside the build context.
2. Review `"$kit/estimate.sh"` and `"$kit/create.sh"`. The cloud scripts
   default to dry runs. For live prices use `"$kit/estimate.sh" --live --approve`.
   On Google Cloud also run `"$kit/preflight.sh" --approve` to check readiness.
3. Build locally with `deploy/docker/build.sh`. When ready to incur charges,
   run `"$kit/create.sh" --approve` and `"$kit/configure.sh" --approve`.
   Use the same checkout, kit, name and settings throughout the run.
4. Run a gate with `"$kit/bench.sh" --approve pull`. Save the result directory
   printed for each gate. It includes the commit, topology, image identifiers,
   command lines and measurements. To repeat the workload, use that commit,
   topology, versions, gate settings and extra flags. To compare YugabyteDB,
   run `yb-scale` or `yb-onerepo` on three nodes and then six, keeping the
   workload and layout fixed. Run `python3 deploy/yb-scale-table.py --compare DIR_3NODE DIR_6NODE`.
   The default `yb-scale` runs 60 projects **per driver** (120 with two drivers).
   `yb-onerepo` uses one driver.
5. Even after a partial create, review `"$kit/destroy.sh"` and tear down with
   `"$kit/destroy.sh" --approve`. Verify with `"$kit/destroy.sh" --check --approve`
   and check billing. If DigitalOcean state was lost, review reported bucket
   names and set `VEIL_DO_BUCKET` only to a confirmed run bucket. Teardown
   can empty that bucket and its `-objects`, `-openscion`, `-scale` and `-spaces`
   derivatives. Keep your state until verification succeeds.

## Files

| Path | What |
|---|---|
| `docker/Dockerfile`, `docker/build.sh` | the `veil-server` and `veil-bench` images (one build stage, two targets; pinned bases; non-root; health check; no secrets) |
| `tls/mkcert.sh` | a private CA and a server certificate for the names and addresses of a deployment |
| `versions.env` | the third-party images (PostgreSQL, YugabyteDB, HAProxy, MinIO), pinned by digest, for both the paid run and the rehearsal (MinIO: the paid run's storage droplet and the rehearsal's store) |
| `gates.sh` | the gates, written once: `pull`, `land`, `api`, `branches` (with the headline: agents on branches merging into `main`), `onerepo` (one busy repository: 1,000 and 5,000 agents pushing to their own branches, against 7,200 pushes a second), `landing`, `agents`, `scaling`, `yb-scale`, `yb-onerepo`, `failover`, `objects`, `openscion`, `scale`, `spaces` (5 minutes on a real Spaces bucket at 20 pushes/s, under its request limit); sourced by `do/bench.sh` and `compose/rehearsal.sh` |
| `checks/` | the failover gate's database checks (`failover*.sql`) and its verdict (`failover-verdict.py`); the `spaces` gate's verdict (`spaces-verdict.py`) |
| `scaling-table.py` | the scaling gate's table: throughput with 1, 2 and 3 servers |
| `yb-scale-table.py` | YugabyteDB summaries and three-to-six-node verdicts |
| `onerepo-table.py` | the onerepo gate's table: pushes a second against the target, statements, commits and CPU per push, and what the target needs |
| `lb/haproxy-cfg.sh` | the balancer's configuration (HAProxy, TLS passed through) in front of several servers |
| `compose/` | the local rehearsal of the multi-machine topology: three YugabyteDB nodes (or PostgreSQL), MinIO over TLS, two servers, HAProxy, one driver; `rehearsal.sh` runs every gate briefly and tears down |
| `do/` | DigitalOcean provisioning as `doctl` scripts: `estimate.sh`, `create.sh`, `configure.sh`, `bench.sh`, `logs.sh`, `destroy.sh`; dry runs unless `--approve`; `test/test.sh` tests them against a fake `doctl`. Objects: `VEIL_DO_OBJECTS=minio` (default: MinIO on a storage droplet of the run, for the speed runs; one Spaces bucket allows about 800 requests/s, the headline needs about 4,900) or `spaces` |
| `gcp/` | Google Cloud provisioning as `gcloud` scripts: `preflight.sh` (project, billing, API, quotas; reads only), `estimate.sh`, `create.sh`, `configure.sh`, `bench.sh` (with the Spot watch: a gate a reclaim interrupted is marked invalid and rerun once), `logs.sh`, `destroy.sh`; hybrid Spot by default (`VEIL_GCP_SPOT`); dry runs unless `--approve`; `test/test.sh` tests them against a fake `gcloud` |
| `kit.sh` | the helpers both cloud kits share (ssh with the run's key only, the state file, addresses); the steps on the machines (`do/configure.sh`, `do/bench.sh`, `do/logs.sh`) are shared too: `gcp/` runs them with `VEIL_KIT=gcp` |
| `results/` (ignored) | `deploy/results/NAME/<stamp>-<gate>/`: each gate's raw results with the commit, image ids, topology and command lines that made them |

Cloud access requires `--approve`. Local builds and rehearsals write files and use Docker directly.
`deploy/do/.env`, `deploy/gcp/.env`, `deploy/do/state/` and
`deploy/gcp/state/` (where each run's keys and MinIO credentials are made),
`deploy/compose/.tls/` and the results directories are ignored by git.
