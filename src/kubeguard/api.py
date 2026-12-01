"""FastAPI transport adapter for the KubeGuard core engines."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Literal

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .log_triage import triage_logs
from .rules import audit


app = FastAPI(title="KubeGuard Preflight", version="0.1.0")


class AuditRequest(BaseModel):
    content: str
    filename: str = "manifest.yaml"
    file_type: Literal["yaml", "dockerfile", "docker"] | None = None


class TriageRequest(BaseModel):
    logs: str = Field(default="", description="Raw container or CI log text")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "kubeguard"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def dashboard() -> HTMLResponse:
    page = Path(__file__).parent / "static" / "index.html"
    return HTMLResponse(page.read_text(encoding="utf-8"))


@app.post("/api/audit")
def audit_endpoint(request: AuditRequest) -> dict:
    findings, parsed = audit(request.content, request.filename, request.file_type)
    issues = [asdict(issue) for issue in parsed.issues] if parsed else []
    summary = {severity: sum(finding.severity == severity for finding in findings)
               for severity in ("CRITICAL", "HIGH", "MEDIUM")}
    empty = parsed.empty if parsed else not request.content.strip()
    return {
        "source": request.filename,
        "findings": [finding.to_dict() for finding in findings],
        "summary": summary,
        "errors": issues,
        "empty": empty,
    }


@app.post("/api/triage")
def triage_endpoint(request: TriageRequest) -> dict:
    return triage_logs(request.logs).to_dict()
