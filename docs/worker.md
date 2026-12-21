# Run the Probe worker

[Overview](../README.md) · [Standalone](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md) · [Remote enrollment](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/REMOTE.md)

## Installation

In an [OctoConv Standalone](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md) checkout, add `probe` to
`COMPOSE_PROFILES` in `deploy/standalone/.env`. Keep any existing profiles.
Run `docker compose up -d --build` from `deploy/standalone`. The stack configures
the worker certificate and manifest. Use a Linux host or VM with Landlock.

For a remote instance, select `probe` in `REMOTE_WORKERS` and use
`octoconv worker token create --type probe` on the issuer. Follow the linked
enrollment guide for fingerprint verification, key renewal and revocation.

## Build from source

To build this worker separately, switch to the root of the
`octoconv-worker-probe` checkout. Use its [Dockerfile](../Dockerfile).

```bash
docker build -t octoconv-probe-worker .
```

The [manifest](../schema/manifest-probe-sanitize.json) declares `octoconv.sanitize.probe`
version 1. Core must approve it before the worker can receive jobs.

## Runtime requirements

If sandbox initialization or the startup check fails, the worker exits
with status 1. Status 78 belongs to the per-job helper when sandbox setup
fails before it launches the engine.

`gs`, `pdfinfo`, `unzip`, and `file` must be on `PATH`. The default attempt budget
is 600s (`PROBE_ENGINE_TIMEOUT`). The input ceiling is 50 MiB. The assignment
output ceiling is 100 MiB. `PROBE_MAX_PAGES` defaults to 200. Landlock uses the
probe ruleset. `PROBE_SANDBOX_DISABLED=true` turns filesystem confinement off.

## Manual configuration

Use direct file access (`WORKER_FILE_ACCESS=direct` on Core). Provide
signed HTTPS links that work without redirects. File downloads and uploads
carry no session or attempt token, so a gateway that requires those tokens
cannot serve this worker.

The worker needs a writable job directory under `TMPDIR` or, by default,
`/tmp`.

Run the commands below from the `octoconv-worker-probe` root with Go 1.27.3 or later.
Use one approved worker UUID and one matching manifest per process.
Mount credentials read-only. The certificate's worker UUID must match
the approved identity, and the manifest must match the approved bytes.

```bash
go build -o ./bin/probe-worker ./cmd/probe-worker
export PROBE_PROTOCOL_CORE_URL='https://workers.example.org:8443'
export PROBE_PROTOCOL_CLIENT_CERT=/identity/public.crt
export PROBE_PROTOCOL_CLIENT_KEY=/identity/private.key
export PROBE_PROTOCOL_CLIENT_CA=/identity/ca.crt
export PROBE_PROTOCOL_WORKER_ID="$(cat /identity/worker.id)"
export PROBE_PROTOCOL_MANIFEST_PATH=schema/manifest-probe-sanitize.json
./bin/probe-worker
```

Replace the example Core hostname with your installation's DNS name.
Leave `PROBE_WORKER_CONCURRENCY` unset or set it to `1`.
The worker refuses to start with `DATABASE_URL` or `REDIS_ADDR` set.
It pulls one job at a time over [Worker Protocol v2](https://github.com/tileforge/octoconv/blob/main/docs/WORKER-PROTOCOL.md).
The route prefix remains `/worker/v1/`.
