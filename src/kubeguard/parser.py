"""Safe, framework-independent parsers for Kubernetes YAML and Dockerfiles."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

import yaml


@dataclass(frozen=True)
class ParseIssue:
    source: str
    message: str
    line: int | None = None
    document: int | None = None
    kind: str = "error"


@dataclass
class ParsedDocument:
    data: Any
    source: str
    document: int
    line_start: int
    raw: str = field(repr=False)


@dataclass
class ParseResult:
    documents: list[ParsedDocument] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    empty: bool = False


@dataclass(frozen=True)
class DockerInstruction:
    instruction: str
    value: str
    line: int


def _meaningful_yaml(content: str) -> bool:
    """Return whether input has any non-comment YAML content."""
    return any(line.strip() and not line.lstrip().startswith("#") and line.strip() != "---" for line in content.splitlines())


def parse_yaml(content: str, source: str = "<string>") -> ParseResult:
    """Parse a YAML stream one document at a time so errors are isolated."""
    if not content.strip() or not _meaningful_yaml(content):
        return ParseResult(empty=True)

    result = ParseResult()
    lines = content.splitlines(keepends=True)
    # Delimiters are handled as document boundaries only when they are YAML markers.
    starts = [0]
    for i, line in enumerate(lines):
        # YAML document indicators must start in column zero. Do not split on
        # indented `---` content inside block scalars.
        if re.match(r"^---[ \t]*(?:#.*)?(?:\r?\n)?$", line):
            starts.append(i + 1)
    chunks: list[tuple[int, str]] = []
    for idx, start in enumerate(starts):
        end = starts[idx + 1] - 1 if idx + 1 < len(starts) else len(lines)
        chunk = "".join(lines[start:end])
        chunks.append((start + 1, chunk))

    leading_separator = len(starts) > 1 and not _meaningful_yaml(chunks[0][1])
    for raw_doc_number, (line_start, chunk) in enumerate(chunks, start=1):
        # A leading `---` starts document one; it does not create an empty doc zero.
        doc_number = raw_doc_number - 1 if leading_separator else raw_doc_number
        if not _meaningful_yaml(chunk):
            continue
        try:
            # Each chunk is a single document; safe_load rejects extra document markers.
            data = yaml.safe_load(chunk)
            if data is None:
                continue
            result.documents.append(ParsedDocument(data, source, doc_number, line_start, chunk))
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
            line = line_start + mark.line if mark is not None else line_start
            message = getattr(exc, "problem", None) or str(exc).splitlines()[0]
            result.issues.append(ParseIssue(source, f"Malformed YAML: {message}", line, doc_number))

    result.empty = not result.documents and not result.issues
    return result


def parse_dockerfile(content: str, source: str = "Dockerfile") -> list[DockerInstruction]:
    """Parse Dockerfile instructions, joining backslash-continued lines safely."""
    instructions: list[DockerInstruction] = []
    if not content.strip():
        return instructions

    pending = ""
    pending_line = 0
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not pending:
            pending_line = line_number
        fragment = stripped[:-1].rstrip() if stripped.endswith("\\") else stripped
        pending = f"{pending} {fragment}".strip()
        if stripped.endswith("\\"):
            continue
        parts = pending.split(None, 1)
        keyword = parts[0].upper()
        value = parts[1].strip() if len(parts) > 1 else ""
        instructions.append(DockerInstruction(keyword, value, pending_line))
        pending = ""
    if pending:
        parts = pending.split(None, 1)
        instructions.append(DockerInstruction(parts[0].upper(), parts[1].strip() if len(parts) > 1 else "", pending_line))
    return instructions
