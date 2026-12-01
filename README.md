# KubeGuard Preflight

KubeGuard Preflight is an open-source Python CLI and FastAPI dashboard for catching common reliability and security issues in Kubernetes manifests and Dockerfiles, and for turning container/CI log excerpts into actionable root-cause summaries.

It runs locally or in CI. The audit engine reports stable rule IDs, severity, source context, and remediation steps. Log triage reports likely causes, evidence, confidence, and suggested next steps. See [docs/PROBLEM.md](docs/PROBLEM.md) for the problem definition and edge-case behavior.

## Architecture

The CLI and web dashboard call the same framework-independent parsing, audit, and log triage modules. GitHub Actions runs tests and sample audits on pushes, pull requests, and a weekly schedule.

![KubeGuard Preflight architecture](docs/architecture.svg)

## Requirements

- Python 3.11 or newer
- pip

## Install

Clone the repository, create and activate a virtual environment, then install the package and development dependencies:

```sh
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

The editable install registers the `kubeguard` command. Runtime dependencies are FastAPI, Uvicorn, and PyYAML. The `dev` extra adds pytest and httpx for development and API tests.

## CLI

### Audit a manifest or Dockerfile

```sh
kubeguard audit deployment.yaml
kubeguard audit Dockerfile --format json
```

Text output is the default. JSON output includes each source, findings, severity counts, input errors, and empty-input status. Directories are scanned recursively for YAML files and Dockerfiles:

```sh
kubeguard audit ./manifests
kubeguard audit ./manifests --format json
```

The audit command exits with status `1` when any `CRITICAL` or `HIGH` finding is present, status `2` for unreadable input or YAML parse errors, and status `0` when no such findings or input errors are present. `MEDIUM` findings are reported but do not fail the command.

### Triage a container or CI log

```sh
kubeguard triage container.log
kubeguard triage ci-build.log --format json
```

Triage recognizes OOM kills, application out-of-memory failures, restart loops, image pull failures, syntax errors, and common dependency installation/import errors. It marks short or truncated excerpts as partial and redacts recognized credentials from evidence.

## Web Dashboard

Start the local development server from the repository root after installation:

```sh
uvicorn kubeguard.api:app --reload
```

Open <http://127.0.0.1:8000/>. The dashboard has tabs for **Manifest & Dockerfile Audit** and **Container/CI Log Triage**. Paste content or load a sample preset, run the check, review findings and remediation, and export the current result as JSON.

The API endpoints are:

- `GET /health` — service health check.
- `POST /api/audit` — accepts JSON with `content`, optional `filename`, and optional `file_type` (`yaml`, `dockerfile`, or `docker`).
- `POST /api/triage` — accepts JSON with `logs` containing raw log text.

## Audit rules

| ID | Severity | What it checks |
|---|---|---|
| `KG001` | `HIGH` | CPU and memory requests and limits are configured for each workload container. |
| `KG002` | `HIGH` | Kubernetes and Dockerfile images use explicit, non-floating versions rather than an implicit or explicit `latest` tag. Digest-pinned images are accepted. |
| `KG003` | `CRITICAL` | A Kubernetes container does not set `securityContext.privileged: true`. |
| `KG004` | `MEDIUM` | Kubernetes containers define readiness and liveness probes. Slow-starting workloads can use a startup probe. |
| `KG005` | `CRITICAL` | Manifests and Dockerfiles do not contain high-confidence hardcoded credentials. Placeholder values are suppressed, and reported values are redacted. |
| `KG006` | `HIGH` | The final Dockerfile runtime stage selects a non-root user. |

Each finding includes a remediation. Multi-document YAML is evaluated document by document. Malformed documents produce input errors without suppressing findings from valid documents elsewhere in the stream. Empty inputs are reported as empty rather than implying that resources were audited.

## Development and tests

Core parsing, audit rules, and log triage have no FastAPI dependency. Keep new behavior covered by tests before or alongside implementation. Run the complete suite with:

```sh
pytest -v
```

Use a feature branch and submit changes through a pull request. Never add credentials to source, samples, or fixtures. See [AGENTS.md](AGENTS.md) for the project conventions.

## Docker and Render

Build and run the production container locally:

```sh
docker build -t kubeguard-preflight .
docker run --rm -p 8000:8000 kubeguard-preflight
```

The image runs as an unprivileged user, has an HTTP health check on `/health`, and reads the service port from `PORT` (default `8000` locally). Render supplies `PORT` to web services (currently defaulting to `10000`); the container uses that value for both Uvicorn and its health check ([Render port requirements](https://render.com/docs/web-services#port-binding)). For Render, connect the repository as a Docker web service or use the included [`render.yaml`](render.yaml) Blueprint. The deployment health check uses `/health`.

### Stage 7 — Ship: live deployment

The live dashboard is deployed at [https://kubeguard-preflight.onrender.com](https://kubeguard-preflight.onrender.com). The deployment screenshot is [docs/evidence/07-live-deploy.png.jpg](docs/evidence/07-live-deploy.png.jpg).

## Automation

- `.github/workflows/ci.yml` runs tests and audits the sample inputs on every push and pull request.
- `.github/workflows/scheduled-audit.yml` runs weekly and on demand, then uploads a JSON report artifact.
- `.agents/skills/kubeguard-audit/SKILL.md` guides Codex through pre-PR manifest and Dockerfile audits.

## Evidence

The lifecycle record and available screenshots are listed in [docs/EVIDENCE_PACK.md](docs/EVIDENCE_PACK.md).
