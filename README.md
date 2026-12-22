# 🐙 OctoConv Probe Worker

Rebuild a supported file and return a JSON report alongside the result. Use the
report to review what the sanitizer changed.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/readme/hero-mobile.svg">
    <img src="assets/readme/hero.svg" width="100%"
         alt="A macro-enabled DOCM document yields a DOCX and a JSON report.">
  </picture>
</p>

[Quick start](#quick-start) · [Formats](#formats-and-options) · [Worker setup](docs/worker.md) · [Manifest](schema/manifest-probe-sanitize.json)

## Formats and options

| Source | Rebuilt file |
|---|---|
| DOCM, XLSM, PPTM | DOCX, XLSX, PPTX respectively |
| DOCX, XLSX, PPTX | Same extension |
| PDF, JPG, PNG | Same extension |

The worker accepts one file. Output `primary` is the rebuilt file and
`report` is the JSON artifact at ordinal 1. The operation accepts no options.
Review the [sanitization limits](https://github.com/tileforge/octoconv/blob/main/docs/SANITIZE.md)
before using the result. For a synchronous inspection with no rewrite,
use the Core API's `POST /v1/inspect` route.

## Quick start

In an [OctoConv Standalone](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md) checkout, add `probe` to
`COMPOSE_PROFILES` in `deploy/standalone/.env`. Keep any existing profiles.
Run `docker compose up -d --build` from `deploy/standalone`. The stack configures
the worker certificate and manifest. Use a Linux host or VM with Landlock.

Use a test document named `brief.docm`. Choose the corresponding macro-free extension as the target.

From the input directory, submit the job with Bash and curl. Use a client
key from [Standalone](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#client-access).

```bash
API=http://127.0.0.1:8090
read -rs -p 'OctoConv API key ' OCTOCONV_API_KEY
printf 'Authorization: ApiKey %s\n' "$OCTOCONV_API_KEY" |
  curl -q --noproxy 127.0.0.1 -fsS "$API/v1/jobs" -H @- \
  -F operation=sanitize -F target=docx \
  -F file=@brief.docm
```

Use the returned `job_id` to [check the job](https://github.com/tileforge/octoconv/blob/main/docs/API.md) with the same key.

Once the job is `done`, download the DOCX from `download_url`.
For the JSON report, find the entry with `role` set to `report` in
`outputs` and open its `url`. Both links are signed and expire.
Verify HTTPS with your installation's trusted CA.

## Run a worker

[Setup and runtime limits](docs/worker.md) cover local builds, manual mTLS
configuration and the engine dependencies. For a worker on another machine,
follow [remote enrollment](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/REMOTE.md) with role `probe`.

## Optional resource metrics

Set `OCTOCONV_WORKER_METRICS=1` inside a dedicated container with a private
cgroup v2 namespace to report CPU usage, memory and process uptime to Core.
100% CPU represents one logical CPU. Set `OCTOCONV_WORKER_VERSION` to an
optional build identifier. Unsupported counters are omitted. By default
the worker sends the original protocol v2 heartbeat.

## Development

From the repository root with [mise](https://mise.jdx.dev/), run

```sh
mise install
mise run build
mise run lint
mise run test
```

The worker binary goes into `bin/`. The tasks use Go's existing build,
vet and test commands.

Without mise, use Go 1.27.3 or later.

```bash
go build ./...
go vet ./...
go test ./...
```
