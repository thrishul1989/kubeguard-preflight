"""Pure audit rule evaluation for Kubernetes YAML and Dockerfiles."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from .parser import DockerInstruction, ParseResult, ParsedDocument, parse_dockerfile, parse_yaml


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    remediation: str
    source: str
    line: int | None = None
    document: int | None = None
    resource: str | None = None
    field: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


REMEDIATIONS = {
    "KG001": "Set CPU and memory under both resources.requests and resources.limits to values appropriate for the workload; validate against observed usage and cluster policy.",
    "KG002": "Replace the floating image reference with an explicit, reviewed version tag; use an immutable digest where reproducibility is required.",
    "KG003": "Remove privileged: true; grant only required Linux capabilities and device access, set allowPrivilegeEscalation: false when compatible, and retest.",
    "KG004": "Add a readinessProbe for traffic readiness and a livenessProbe for stuck processes. Set realistic timing thresholds; use startupProbe for slow starts.",
    "KG005": "Remove the credential, rotate or revoke it, and inject a replacement at runtime from an approved secret manager or Kubernetes Secret mechanism. Do not bake it into image layers or logs.",
    "KG006": "Create/use a dedicated unprivileged user and set USER <uid-or-name> in the final runtime stage after setup; rebuild and verify without root.",
}

_SECRET_KEY = re.compile(r"(?:^|[_-])(?:password|passwd|token|secret|api[_-]?key|private[_-]?key|access[_-]?key)$", re.I)
_PLACEHOLDER = re.compile(r"^(?:<[^>]+>|\$\{[^}]+\}|YOUR_[A-Z0-9_]+|CHANGEME|CHANGE_ME|REDACTED|EXAMPLE|DUMMY|TEST(?:_ONLY)?|FAKE|NONE|null|)$", re.I)
_HIGH_CONFIDENCE = re.compile(r"^(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)$")


def _finding(rule_id: str, severity: str, title: str, message: str, source: str,
             line: int | None = None, document: int | None = None,
             resource: str | None = None, field: str | None = None) -> Finding:
    return Finding(rule_id, severity, title, message, REMEDIATIONS[rule_id], source,
                   line, document, resource, field)


def _line_for(doc: ParsedDocument, needle: str | None = None) -> int:
    if needle:
        for offset, line in enumerate(doc.raw.splitlines()):
            if needle in line:
                return doc.line_start + offset
    return doc.line_start


def _containers(obj: Any):
    if not isinstance(obj, dict):
        return
    kind = obj.get("kind")
    metadata = obj.get("metadata") or {}
    name = metadata.get("name") if isinstance(metadata, dict) else None
    spec = obj.get("spec") or {}
    template = spec.get("template") or {}
    pod_spec = template.get("spec") if isinstance(template, dict) else None
    if kind in {"Pod", "PodTemplate"}:
        pod_spec = spec
    if isinstance(pod_spec, dict):
        for key in ("containers", "initContainers", "ephemeralContainers"):
            items = pod_spec.get(key, [])
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        yield item, name


def _iter_scalars(value: Any, path: str = ""):
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            if isinstance(child, (dict, list)):
                yield from _iter_scalars(child, child_path)
            else:
                yield str(key), child, child_path
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _iter_scalars(child, f"{path}[{index}]")


def _looks_like_secret(key: str, value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    candidate = value.strip().strip("\"'")
    if _PLACEHOLDER.fullmatch(candidate):
        return False
    if _HIGH_CONFIDENCE.fullmatch(candidate):
        return True
    normalized_key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()
    return bool(_SECRET_KEY.search(normalized_key) and len(candidate) >= 8 and not candidate.lower().startswith(("example", "dummy", "test")))


def _audit_doc(doc: ParsedDocument) -> list[Finding]:
    findings: list[Finding] = []
    obj = doc.data
    for container, resource in _containers(obj):
        name = container.get("name") or "unnamed-container"
        resources = container.get("resources") or {}
        requests = resources.get("requests") if isinstance(resources, dict) else None
        limits = resources.get("limits") if isinstance(resources, dict) else None
        missing = [f"{group}.{key}" for group, values in (("requests", requests), ("limits", limits))
                   for key in ("cpu", "memory") if not isinstance(values, dict) or not values.get(key)]
        if missing:
            findings.append(_finding("KG001", "HIGH", "Missing CPU or memory requests/limits",
                f"Container {name!r} is missing: {', '.join(missing)}.", doc.source,
                _line_for(doc, str(name)), doc.document, resource, "resources"))

        image = container.get("image")
        if isinstance(image, str) and image and _is_floating(image):
            findings.append(_finding("KG002", "HIGH", "Floating latest image tag",
                f"Container {name!r} uses floating image reference {image!r}.", doc.source,
                _line_for(doc, image), doc.document, resource, "image"))

        security = container.get("securityContext") or {}
        if isinstance(security, dict) and security.get("privileged") is True:
            findings.append(_finding("KG003", "CRITICAL", "Privileged container",
                f"Container {name!r} sets securityContext.privileged to true.", doc.source,
                _line_for(doc, "privileged"), doc.document, resource, "securityContext.privileged"))

        if not container.get("readinessProbe") or not container.get("livenessProbe"):
            missing_probes = [probe for probe in ("readinessProbe", "livenessProbe") if not container.get(probe)]
            findings.append(_finding("KG004", "MEDIUM", "Missing health probe",
                f"Container {name!r} is missing {', '.join(missing_probes)}.", doc.source,
                _line_for(doc, str(name)), doc.document, resource, "probes"))

        # Kubernetes commonly stores literal environment credentials as
        # {name: DB_PASSWORD, value: ...}; the scalar key alone is just "value".
        env_entries = container.get("env", [])
        if isinstance(env_entries, list):
            for env in env_entries:
                if isinstance(env, dict) and _looks_like_secret(str(env.get("name", "")), env.get("value")):
                    env_name = str(env.get("name", "environment variable"))
                    findings.append(_finding("KG005", "CRITICAL", "Hardcoded secret-like value",
                        f"Container {name!r} has a non-placeholder credential in environment variable {env_name!r}; the value is redacted.",
                        doc.source, _line_for(doc, env_name), doc.document, resource, f"env.{env_name}"))

    for key, value, path in _iter_scalars(obj):
        if _looks_like_secret(key, value):
            findings.append(_finding("KG005", "CRITICAL", "Hardcoded secret-like value",
                f"A non-placeholder value in {path!r} resembles a credential; the value is redacted.", doc.source,
                _line_for(doc, key), doc.document, _resource_name(obj), path))

    return findings


def _resource_name(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    metadata = obj.get("metadata")
    return metadata.get("name") if isinstance(metadata, dict) else None


def _is_floating(image: str) -> bool:
    if "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    return last.rsplit(":", 1)[1].lower() == "latest"


def _audit_dockerfile(content: str, source: str) -> list[Finding]:
    instructions = parse_dockerfile(content, source)
    findings: list[Finding] = []
    stages: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for instruction in instructions:
        if instruction.instruction == "FROM":
            if current is not None:
                stages.append(current)
            image = instruction.value.split()[0] if instruction.value else ""
            current = {"image": image, "line": instruction.line, "user": None}
            if image and _is_floating(image):
                findings.append(_finding("KG002", "HIGH", "Floating latest image tag",
                    f"Dockerfile uses floating base image {image!r}.", source, instruction.line, field="FROM"))
        elif current is not None and instruction.instruction == "USER":
            current["user"] = instruction.value.split()[0] if instruction.value else ""
    if current is not None:
        stages.append(current)
    if stages and (not stages[-1]["user"] or stages[-1]["user"].lower() in {"0", "root"}):
        findings.append(_finding("KG006", "HIGH", "Image runs as root by default",
            "The final Dockerfile stage does not select a non-root user.", source,
            stages[-1]["line"], field="USER"))

    # Scan Dockerfile literal assignments/arguments for credential-like values.
    for inst in instructions:
        if inst.instruction in {"ENV", "ARG"}:
            assignments: list[tuple[str, str]] = []
            if "=" in inst.value:
                for part in re.split(r"\s+", inst.value):
                    if "=" in part:
                        key, value = part.split("=", 1)
                        assignments.append((key, value))
            else:
                # Docker's legacy ENV form is `ENV key value`; ARG can also
                # have a whitespace-delimited default in generated files.
                parts = inst.value.split(None, 1)
                if len(parts) == 2:
                    assignments.append((parts[0], parts[1].strip("\"'")))
            for key, value in assignments:
                if _looks_like_secret(key, value):
                    findings.append(_finding("KG005", "CRITICAL", "Hardcoded secret-like value",
                        f"A non-placeholder value assigned to {key!r} resembles a credential; the value is redacted.",
                        source, inst.line, field=inst.instruction))
    return findings


def audit_yaml(content: str, source: str = "<string>") -> tuple[list[Finding], ParseResult]:
    parsed = parse_yaml(content, source)
    findings = [finding for doc in parsed.documents for finding in _audit_doc(doc)]
    return findings, parsed


def audit_dockerfile(content: str, source: str = "Dockerfile") -> list[Finding]:
    return _audit_dockerfile(content, source)


def audit(content: str, source: str = "<string>", file_type: str | None = None) -> tuple[list[Finding], ParseResult | None]:
    """Audit a YAML manifest or Dockerfile, inferring type from name when omitted."""
    kind = (file_type or ("dockerfile" if source.lower().endswith("dockerfile") else "yaml")).lower()
    if kind in {"dockerfile", "docker"}:
        return audit_dockerfile(content, source), None
    return audit_yaml(content, source)
