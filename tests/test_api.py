from fastapi.testclient import TestClient

from kubeguard.api import app


client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "kubeguard"}


def test_dashboard_is_served_at_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "Manifest &amp; Dockerfile Audit" in response.text
    assert "Container/CI Log Triage" in response.text
    for preset in ("sample-yaml", "sample-docker", "sample-oom", "sample-crash"):
        assert f'id="{preset}"' in response.text
    assert "Export JSON" in response.text
    assert all(severity in response.text for severity in ("CRITICAL", "HIGH", "MEDIUM"))


def test_audit_endpoint_returns_severity_summary_remediation_and_line_context():
    response = client.post("/api/audit", json={
        "filename": "pod.yaml",
        "content": """apiVersion: v1
kind: Pod
metadata: {name: api-demo}
spec:
  containers:
    - name: app
      image: example/app:latest
      securityContext: {privileged: true}
""",
    })
    assert response.status_code == 200
    result = response.json()
    assert result["summary"]["CRITICAL"] == 1
    assert result["summary"]["HIGH"] >= 1
    assert {item["rule_id"] for item in result["findings"]} >= {"KG001", "KG002", "KG003", "KG004"}
    assert all(item["line"] for item in result["findings"])
    assert all(item["remediation"] for item in result["findings"])


def test_audit_endpoint_accepts_dockerfile_and_flags_latest_and_root():
    response = client.post("/api/audit", json={
        "filename": "Dockerfile",
        "content": "FROM python:latest\nRUN echo ready\n",
    })
    assert response.status_code == 200
    assert {item["rule_id"] for item in response.json()["findings"]} == {"KG002", "KG006"}


def test_audit_endpoint_reports_malformed_yaml_and_empty_input():
    malformed = client.post("/api/audit", json={"filename": "bad.yaml", "content": "kind: Pod\nmetadata: ["})
    assert malformed.status_code == 200
    assert malformed.json()["errors"][0]["line"] is not None

    empty = client.post("/api/audit", json={"filename": "empty.yaml", "content": "# empty"})
    assert empty.status_code == 200
    assert empty.json()["empty"] is True


def test_audit_endpoint_supports_explicit_file_type_and_rejects_invalid_payload():
    response = client.post("/api/audit", json={
        "filename": "custom.txt",
        "file_type": "dockerfile",
        "content": "FROM alpine\nUSER 10001\n",
    })
    assert response.status_code == 200
    assert {item["rule_id"] for item in response.json()["findings"]} == {"KG002"}

    invalid = client.post("/api/audit", json={"filename": "bad.yaml", "content": 10})
    assert invalid.status_code == 422


def test_triage_endpoint_returns_root_cause_evidence_and_empty_status():
    response = client.post("/api/triage", json={"logs": "CrashLoopBackOff\nModuleNotFoundError: No module named 'demo'\njob failed"})
    assert response.status_code == 200
    assert response.json()["category"] == "DependencyError"
    assert response.json()["likely_cause"]
    assert response.json()["evidence"]

    empty = client.post("/api/triage", json={"logs": ""})
    assert empty.status_code == 200
    assert empty.json()["partial"] is True


def test_triage_endpoint_redacts_secret_evidence():
    response = client.post("/api/triage", json={"logs": "SyntaxError: invalid syntax API_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456\nline 2\nline 3"})
    assert response.status_code == 200
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in response.text
