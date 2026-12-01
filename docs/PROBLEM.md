# Problem Definition: KubeGuard Preflight

## Core engineering problem

Kubernetes manifests and Dockerfiles are often reviewed under delivery pressure, while important reliability, security, and cost problems are easy to miss in code review. A small configuration defect can cause unstable scheduling, unexpected resource contention or spend, an avoidable security exposure, or a workload that cannot recover cleanly. Container and CI logs create a related operational problem: they are noisy and fragmented, so the actionable failure and likely root cause take time to find.

`kubeguard-preflight` is a solo-maintained, open-source Python CLI with a FastAPI web dashboard. It should inspect Kubernetes YAML and Dockerfiles, report actionable findings with stable rule identifiers and severity, and parse pasted or supplied container/CI logs into concise root-cause summaries. The tool is a preflight aid: findings should explain evidence and remediation so engineers can decide what to change in their own deployment workflow.

### Target users

- Application developers who author Kubernetes manifests or Dockerfiles but are not Kubernetes security specialists.
- Platform and SRE engineers who want a quick, repeatable check before manifests reach a cluster.
- Small teams and solo operators who need practical configuration feedback without standing up a full policy platform.
- Developers diagnosing container startup and CI failures from raw logs.

## Audit rules

Severity describes the potential impact when the issue is present: `CRITICAL` indicates an immediate security exposure, `HIGH` indicates substantial security or reliability risk, and `MEDIUM` indicates a meaningful reliability or operational gap. Each finding should identify the file and, where available, document/resource and field or line; include evidence; and provide the remediation below.

| ID | Severity | Applies to | Detection and exact remediation |
|---|---|---|---|
| `KG001` | `HIGH` | Kubernetes workload containers and init containers | **Missing CPU or memory requests/limits.** Report a container when either CPU or memory request or limit is absent. Set both `resources.requests.cpu` and `resources.requests.memory`, and both `resources.limits.cpu` and `resources.limits.memory`, to values appropriate for the workload. Validate the values against observed usage and the cluster's scheduling policy before deployment. |
| `KG002` | `HIGH` | Kubernetes container image references and Dockerfile `FROM` references | **Floating `latest` image tag.** Report an image whose explicit tag is `latest` or whose reference has no tag and therefore defaults to `latest` (excluding digest-pinned references). Replace it with an explicit, reviewed version tag; preferably pin the image by immutable digest where reproducibility is required. Update the tag or digest through the normal dependency review process. |
| `KG003` | `CRITICAL` | Kubernetes workload containers and init containers | **Privileged container.** Report `securityContext.privileged: true`. Remove `privileged: true`; grant only the specific Linux capabilities and device access the workload requires, and set `allowPrivilegeEscalation: false` when compatible. Re-test the workload with the reduced permissions. |
| `KG004` | `MEDIUM` | Kubernetes workload containers and init containers | **Missing health probes.** Report a container without a liveness probe, readiness probe, or both. Add a `readinessProbe` that reflects when the container can serve traffic and a `livenessProbe` that detects an unrecoverable stuck process. Configure realistic `initialDelaySeconds`/startup behavior, `periodSeconds`, `timeoutSeconds`, and `failureThreshold`; use a `startupProbe` for slow-starting applications rather than weakening steady-state checks. |
| `KG005` | `CRITICAL` | Kubernetes manifest scalar values and Dockerfile instructions/arguments | **Hardcoded secret-like value.** Report a credential or token matching a high-confidence secret pattern when it appears directly in a manifest or Dockerfile. Remove it from the file and any repository history where feasible, rotate/revoke the exposed credential, and inject a replacement at runtime from an approved secret manager or Kubernetes Secret mechanism. Do not bake secrets into image layers or print them in build/log output. |
| `KG006` | `HIGH` | Dockerfile final runtime stage | **Image runs as root by default.** Report a final stage that does not establish a non-root user with `USER` (or explicitly selects `USER 0`/`USER root`). Create or use a dedicated unprivileged user, ensure it can read required files and write only to required paths, and set `USER <uid-or-name>` after setup instructions in the final stage. Rebuild and verify the application works without root. |

## Input and reporting edge cases

- **Multi-document YAML:** Split a YAML stream on document boundaries (`---`) and analyze each non-empty document independently. Preserve the original file name and document index in findings. A document containing only comments or whitespace between separators is empty and should not produce a rule finding. Do not let one invalid document suppress findings from other valid documents.
- **Malformed YAML:** Catch parser errors and emit a file/document-scoped input error with the parser location and a concise explanation. Do not crash the CLI or web request, and do not report rule findings from the malformed document because its structure is unknown. Continue with later documents when the parser can safely identify their boundaries.
- **Empty files:** Treat a zero-byte or whitespace/comment-only YAML file as having no auditable resources. Return a clear empty-input status (or informational diagnostic), not a successful “no findings” claim that suggests resources were checked. Apply the same principle to empty Dockerfiles and empty log input.
- **Secret-pattern false positives:** A regex match alone is insufficient for low-confidence generic strings such as `password`, `token`, `secret`, or placeholder values. Suppress obvious placeholders (`<...>`, `${NAME}`, `YOUR_*`, `CHANGEME`, `REDACTED`, and common example/test values), and avoid treating key names without a non-placeholder credential value as exposures. Prefer high-confidence formats or contextual key/value evidence; include the matched field/location without echoing the entire secret in reports. Make detections explainable so users can dismiss a false positive without losing the underlying file context.
- **Unrecognized or partial input:** Report unsupported document kinds or incomplete logs as skipped/partial input where useful. A skipped input must not be presented as fully audited.

## Scope boundary

This document defines the problem, first-pass audit rules, and input behavior. It does not specify implementation choices, CLI commands, API routes, configuration formats, or application code. Log parsing should produce a concise summary with the relevant evidence and likely root cause, while making uncertainty clear when the supplied excerpt is incomplete; detailed log taxonomies can be specified separately.
