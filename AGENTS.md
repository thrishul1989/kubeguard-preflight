# KubeGuard Preflight: Agent Guidance

## Project purpose

Build a Python CLI and FastAPI dashboard that audit Kubernetes YAML and Dockerfiles for reliability, security, and cost issues, and summarize root causes in container and CI logs. Follow the requirements and edge cases in [docs/PROBLEM.md](docs/PROBLEM.md).

## Stack

- Python 3.11+
- FastAPI for the HTTP API and web dashboard
- Uvicorn for local ASGI serving
- PyYAML for YAML parsing
- `pytest` for automated tests

## Module map

- `src/kubeguard/parser.py` — read YAML streams and Dockerfiles; preserve document/source context and report malformed or empty input safely.
- `src/kubeguard/rules.py` — pure audit rules and structured findings with stable identifiers, severity, evidence, and remediation.
- `src/kubeguard/log_triage.py` — pure log parsing and root-cause summaries, including uncertainty for incomplete input.
- `src/kubeguard/cli.py` — command-line interface; orchestrate core modules and format results for terminal users.
- `src/kubeguard/api.py` — FastAPI routes; validate requests, call core modules, and return findings/summaries.
- `src/kubeguard/static/index.html` — static dashboard interface served by the web application.

Keep parsing, rule evaluation, and log triage independent of FastAPI and terminal presentation. The CLI and API should call the same core functions so behavior stays consistent. Keep HTTP concerns and output formatting at the application edges.

## Development commands

Run the test suite from the repository root:

```sh
pytest -v
```

Start the development server from the repository root with the package source path available (for example, after installing the project in editable mode):

```sh
uvicorn kubeguard.api:app --reload
```

## Required engineering practices

1. **Tests accompany every feature.** Write tests before or alongside each feature, including rule behavior, edge cases, and CLI/API integration where applicable. Keep tests deterministic and avoid live cluster or network dependencies.
2. **Keep core logic pure and decoupled from FastAPI.** Core parsers, audit rules, and log triage should accept inputs and return structured results without importing web frameworks, reading global request state, or performing side effects. FastAPI routes are adapters around this logic.
3. **Never commit credentials.** Do not commit API keys, tokens, passwords, private keys, or real secret-bearing fixtures. Use clearly fake placeholders in examples and tests. Never echo a detected secret value in findings or logs.
4. **Use feature branches and pull requests.** Make changes on a focused feature branch and submit them through a PR for review; do not develop directly on the default branch.

## Architecture diagram

See [docs/architecture.svg](docs/architecture.svg) for the component and automation flow.
