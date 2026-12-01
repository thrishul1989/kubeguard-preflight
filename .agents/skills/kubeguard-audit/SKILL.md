---
name: kubeguard-audit
description: Audit Kubernetes YAML manifests and Dockerfiles with the repository's kubeguard CLI before opening a pull request.
---

# KubeGuard pre-PR audit

Use this skill when reviewing Kubernetes YAML or Dockerfiles in this repository before proposing or opening a pull request.

## Workflow

1. From the repository root, identify the changed manifest and Dockerfile paths. If several files changed, audit their containing directory so the CLI checks each supported input.
2. Confirm the `kubeguard` command is available (`kubeguard --help`). If it is not on `PATH`, use the repository virtual environment command (`.venv/bin/kubeguard` on Unix-like systems or `.venv/Scripts/kubeguard.exe` on Windows). If neither exists, install the project in the active environment with `python -m pip install -e .` before auditing.
3. Run the audit in text mode for review and JSON mode when structured details are useful:

   ```sh
   kubeguard audit path/to/manifest.yaml
   kubeguard audit path/to/Dockerfile --format json
   ```

4. Read each finding's rule ID, severity, file/line/resource context, and remediation. Check the source before changing it; distinguish placeholders and false positives from actual credentials. Never copy a secret into a report, comment, sample, or pull request.
5. Treat exit code `1` as completed audit with at least one `CRITICAL` or `HIGH` finding. Treat exit code `2` as an input/read/parse error that must be resolved or clearly reported. A `MEDIUM` finding is still actionable even though it does not make the CLI exit nonzero.
6. Apply appropriate fixes, rerun the audit, and run `pytest -v` before the pull request. Summarize remaining findings and their locations honestly; do not claim a clean audit if an input was empty, malformed, skipped, or unsupported.

The CLI uses the shared pure parser and rules engine. For rule definitions and edge cases, consult [docs/PROBLEM.md](../../../docs/PROBLEM.md). Follow the repository practices in [AGENTS.md](../../../AGENTS.md), including feature branches and pull requests.
