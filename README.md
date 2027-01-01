# 🐙 OctoConv Probe Worker

Remove macros from Office documents, rebuild PDFs or strip image metadata.
A JSON report lists what Probe removed, which features were lost and what it verified.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/readme/hero-mobile.svg">
    <img src="assets/readme/hero.svg" width="100%"
         alt="A macro-enabled DOCM document yields a DOCX and a JSON report.">
  </picture>
</p>

[Quick start](#quick-start) · [Formats](#formats-and-options) · [Example report](#example-report) ·
[Worker setup](docs/worker.md) · [Manifest](schema/manifest-probe-sanitize.json)

## Quick start

**Run the worker** on a Linux host or VM with Landlock.
From the root of a fresh [OctoConv Standalone](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md) checkout, run

```sh
./octoconv install --profiles probe
```

**Existing installation.** Changing profiles can restart Core. During a
maintenance window, stop new submissions, [pause active roles](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#pause-for-maintenance)
and wait for running jobs to finish. Add `probe` to `COMPOSE_PROFILES`
in `deploy/standalone/.env`, keeping the profiles already enabled.
From `deploy/standalone`, run `(unset COMPOSE_PROFILES && docker compose up -d --build)`
so the shell does not override the saved list. Check worker sessions
and resume only the roles you paused.

**Remove macros.** Submit the [test DOCM](internal/convert/testdata/sanitize/macro_enabled.docm)
to remove its macros and get a DOCX. You can upload the fixture directly
without opening it in Word.

From the Probe repository root, use Bash, curl and a
[client key](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#client-access).

```bash
# Use curl 7.76 or later for --fail-with-body.
# Use a trusted host. Before entering a key, check that Core owns the
# loopback port with docker compose ps core in deploy/standalone.
# Set API_PORT to the published port if it differs from 8090.
API="http://127.0.0.1:${API_PORT:-8090}"
read -rs -p 'OctoConv API key ' OCTOCONV_API_KEY
printf 'Authorization: ApiKey %s\n' "$OCTOCONV_API_KEY" |
  curl -q --noproxy 127.0.0.1 -sS --fail-with-body "$API/v1/jobs" -H @- \
  -F operation=sanitize -F target=docx \
  -F file=@internal/convert/testdata/sanitize/macro_enabled.docm
```

Enter the `job_id` from the response to [check the job](https://github.com/tileforge/octoconv/blob/main/docs/API.md).

```bash
read -r -p 'Job ID ' JOB_ID
printf 'Authorization: ApiKey %s\n' "$OCTOCONV_API_KEY" |
  curl -q --noproxy 127.0.0.1 -sS --fail-with-body "$API/v1/jobs/$JOB_ID" -H @-
```

Repeat the status request while the job is `queued` or `active`. If it
fails, check `error_code`. When the status is `done`, get the DOCX from
`download_url`. In `outputs`, follow the `url` of the entry with `role` set
to `report` for the JSON file. Both links expire.
Verify signed downloads with the [installation CA](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#client-access). Send the API key only to Core.

### Example report

This excerpt shows how Probe records the original format and the features
that the DOCX loses.

```json
{
  "format": "docm",
  "lost_capabilities": [
    "vba_macro_functionality",
    "embedded_ole_objects",
    "document_properties"
  ]
}
```

`removed` lists the classes the sanitizer strips. `verified` lists the checks
on the output. The report describes the scope of those checks and makes
no general claim about file safety.

## Formats and options

| Source | Rebuilt file |
|---|---|
| DOCM, XLSM, PPTM | DOCX, XLSX, PPTX respectively |
| DOCX, XLSX, PPTX | Same extension |
| PDF, JPG, PNG | Same extension |

Submit one file up to 50 MiB. The default PDF limit is 200 pages.
Output `primary` is the rebuilt file and
`report` is the JSON artifact at ordinal 1. The operation accepts no options.
Review the [sanitization limits](https://github.com/tileforge/octoconv/blob/main/docs/SANITIZE.md)
before using the result. For a synchronous inspection with no rewrite,
use the Core API's `POST /v1/inspect` route.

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

## License

This repository does not specify a project license.
