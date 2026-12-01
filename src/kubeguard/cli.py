"""Command-line adapter for KubeGuard's pure audit and triage core."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from .log_triage import triage_logs
from .parser import parse_dockerfile
from .rules import audit


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kubeguard", description="Preflight Kubernetes, Dockerfile, and container log checks.")
    commands = parser.add_subparsers(dest="command", required=True)

    audit_cmd = commands.add_parser("audit", help="Audit a YAML manifest, Dockerfile, or directory of inputs.")
    audit_cmd.add_argument("file_or_dir", help="Path to a file or directory to audit")
    audit_cmd.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")

    triage_cmd = commands.add_parser("triage", help="Summarize likely root causes in a container or CI log.")
    triage_cmd.add_argument("logfile", help="Path to a log file")
    triage_cmd.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")
    return parser


def _is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.endswith(".dockerfile") or name.startswith("dockerfile.")


def _inputs(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    allowed = {".yaml", ".yml", ".dockerfile"}
    return sorted((candidate for candidate in path.rglob("*")
                   if candidate.is_file() and (candidate.suffix.lower() in allowed or _is_dockerfile(candidate))),
                  key=lambda item: str(item).lower())


def _audit_one(path: Path) -> dict:
    content = path.read_text(encoding="utf-8", errors="replace")
    kind = "dockerfile" if _is_dockerfile(path) else "yaml"
    findings, parsed = audit(content, str(path), kind)
    errors = [asdict(issue) for issue in parsed.issues] if parsed else []
    empty = not content.strip()
    if kind == "dockerfile":
        empty = not parse_dockerfile(content, str(path))
    elif parsed:
        empty = parsed.empty
    summary = {severity: sum(f.severity == severity for f in findings)
               for severity in ("CRITICAL", "HIGH", "MEDIUM")}
    return {"source": str(path), "findings": [finding.to_dict() for finding in findings],
            "summary": summary, "errors": errors, "empty": empty}


def _print_audit_text(results: list[dict]) -> None:
    if not results:
        print("No supported files found to audit.")
        return
    for result in results:
        print(f"\n{result['source']}")
        if result["empty"]:
            print("  Empty input: no resources or Dockerfile instructions to audit.")
        for issue in result["errors"]:
            location = f":{issue['line']}" if issue.get("line") else ""
            print(f"  ERROR{location}: {issue['message']}")
        for finding in result["findings"]:
            location = f":{finding['line']}" if finding.get("line") else ""
            resource = f" ({finding['resource']})" if finding.get("resource") else ""
            print(f"  [{finding['severity']}] {finding['rule_id']}{location}{resource}: {finding['title']}")
            print(f"    {finding['message']}")
            print(f"    Remediation: {finding['remediation']}")
        if not result["findings"] and not result["errors"] and not result["empty"]:
            print("  No findings.")
        counts = result["summary"]
        print("  Summary: " + ", ".join(f"{key}={value}" for key, value in counts.items()))


def _read_path(path_text: str, label: str) -> tuple[Path | None, str | None]:
    path = Path(path_text)
    if not path.exists():
        return None, f"{label} does not exist: {path}"
    if not path.is_file() and label == "Log file":
        return None, f"{label} is not a file: {path}"
    return path, None


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "audit":
        path, error = _read_path(args.file_or_dir, "Input path")
        if error:
            print(error, file=sys.stderr)
            return 2
        assert path is not None
        paths = [path] if path.is_file() else _inputs(path)
        try:
            results = [_audit_one(candidate) for candidate in paths]
        except OSError as exc:
            print(f"Unable to read audit input: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps({"results": results}, indent=2))
        else:
            _print_audit_text(results)
        if any(finding["severity"] in {"CRITICAL", "HIGH"}
               for result in results for finding in result["findings"]):
            return 1
        if any(result["errors"] for result in results):
            return 2
        return 0

    path, error = _read_path(args.logfile, "Log file")
    if error:
        print(error, file=sys.stderr)
        return 2
    assert path is not None
    try:
        result = triage_logs(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        print(f"Unable to read log file: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"{result.category}: {result.summary}")
        print(f"Likely cause: {result.likely_cause}")
        print(f"Confidence: {result.confidence}" + (" (partial input)" if result.partial else ""))
        if result.evidence:
            print("Evidence:")
            for line in result.evidence:
                print(f"  {line}")
        if result.next_steps:
            print("Next steps:")
            for step in result.next_steps:
                print(f"  - {step}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
