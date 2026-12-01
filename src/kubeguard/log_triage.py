"""Heuristic, deterministic root-cause summaries for container and CI logs."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class TriageResult:
    category: str
    summary: str
    likely_cause: str
    next_steps: tuple[str, ...]
    evidence: tuple[str, ...]
    confidence: str
    partial: bool = False

    def to_dict(self) -> dict:
        result = asdict(self)
        result["next_steps"] = list(self.next_steps)
        result["evidence"] = list(self.evidence)
        return result


_PATTERNS = [
    ("OOMKilled", re.compile(r"\bOOMKilled\b|memory cgroup out of memory|out of memory: killed process|killed process .*memory", re.I),
     "The container exceeded its memory limit or the node ran out of memory.",
     ("Inspect container memory usage and limits.", "Increase the memory limit or reduce peak memory use.", "Check node memory pressure and recent workload changes.")),
    ("OutOfMemory", re.compile(r"OutOfMemoryError|Java heap space|out of memory", re.I),
     "The application failed an allocation because its runtime or process could not provide enough memory.",
     ("Inspect the application-level exception and memory profile.", "Check runtime heap settings and container memory limits.", "Reduce peak allocation or increase the appropriate memory budget.")),
    ("CrashLoopBackOff", re.compile(r"\bCrashLoopBackOff\b|back-off restarting failed container", re.I),
     "The container process repeatedly exits, so Kubernetes is backing off restarts.",
     ("Inspect the container's previous logs and exit code.", "Check startup configuration, dependencies, and probes.", "Reproduce the command locally with the same environment.")),
    ("ImagePullBackOff", re.compile(r"\bImagePullBackOff\b|ErrImagePull|failed to pull image|pull access denied", re.I),
     "Kubernetes cannot retrieve the requested container image.",
     ("Verify the image name, tag, and registry availability.", "Check imagePullSecrets and registry permissions.", "Confirm nodes can resolve and reach the registry.")),
    ("SyntaxError", re.compile(r"\bSyntaxError\b|\bparse error\b|unexpected token|invalid syntax", re.I),
     "The application or build input contains invalid syntax.",
     ("Review the file and line named in the error.", "Check language/runtime version compatibility.", "Run the relevant parser or compiler locally.")),
    ("DependencyError", re.compile(r"ModuleNotFoundError|ImportError|No module named|Could not find a version that satisfies|package .* not found|dependency resolution failed", re.I),
     "A required package is missing, incompatible, or unavailable to the build/runtime.",
     ("Confirm the dependency is declared in the project lock or requirements file.", "Check supported Python/runtime and package versions.", "Verify registry access and rebuild from a clean environment.")),
]

_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passwd|token|secret|api[_-]?key|authorization)\b\s*(?:=|:)\s*)(?:Bearer\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_SENSITIVE_TOKEN = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,})\b")


def _redact_evidence(line: str) -> str:
    line = _SENSITIVE_ASSIGNMENT.sub(r"\1[REDACTED]", line)
    return _SENSITIVE_TOKEN.sub("[REDACTED]", line)


def triage_logs(logs: str) -> TriageResult:
    """Classify known failure signatures; preserve short evidence excerpts."""
    if not logs or not logs.strip():
        return TriageResult("EmptyInput", "No log content was provided.",
            "There is not enough input to infer a root cause.",
            ("Provide the relevant container or CI log excerpt, including the first error and nearby context.",),
            (), "low", partial=True)
    lines = [line.strip() for line in logs.splitlines() if line.strip()]
    # Specific underlying errors should win over wrapper symptoms such as
    # CrashLoopBackOff, which often appears alongside the real cause.
    ordered_patterns = sorted(_PATTERNS, key=lambda item: item[0] in {"CrashLoopBackOff", "OOMKilled", "ImagePullBackOff"})
    for category, pattern, cause, steps in ordered_patterns:
        matches = [line for line in lines if pattern.search(line)]
        if matches:
            evidence = tuple(dict.fromkeys(_redact_evidence(line) for line in matches[:3]))
            partial = len(lines) < 3 or any(word in logs.lower() for word in ("truncated", "...", "log snippet"))
            return TriageResult(category, f"Detected {category} in the supplied logs.", cause,
                steps, evidence, "medium" if partial else "high", partial)
    return TriageResult("Unknown", "No supported failure signature was detected.",
        "The supplied excerpt may omit the underlying error or use an unsupported message format.",
        ("Include earlier log lines, the final exit code, and relevant deployment/build events.",),
        tuple(_redact_evidence(line) for line in lines[-3:]), "low", partial=len(lines) < 3)
