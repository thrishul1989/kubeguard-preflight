import json
from pathlib import Path

from kubeguard.cli import main


BROKEN_MANIFEST = """apiVersion: v1
kind: Pod
metadata: {name: cli-demo}
spec:
  containers:
    - name: app
      image: example/app:latest
      securityContext: {privileged: true}
"""


def test_audit_text_reports_findings_and_returns_one_for_high_severity(tmp_path, capsys):
    manifest = tmp_path / "pod.yaml"
    manifest.write_text(BROKEN_MANIFEST, encoding="utf-8")

    exit_code = main(["audit", str(manifest), "--format", "text"])

    output = capsys.readouterr().out
    assert exit_code == 1
    assert "KG002" in output
    assert "KG003" in output
    assert "cli-demo" in output


def test_audit_json_is_machine_readable_and_contains_parse_context(tmp_path, capsys):
    manifest = tmp_path / "broken.yaml"
    manifest.write_text("kind: Pod\nmetadata: [broken\n", encoding="utf-8")

    exit_code = main(["audit", str(manifest), "--format", "json"])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 2
    assert payload["results"][0]["source"] == str(manifest)
    assert payload["results"][0]["errors"][0]["line"] is not None


def test_audit_directory_scans_yaml_and_dockerfiles_in_sorted_order(tmp_path, capsys):
    (tmp_path / "b.Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
    (tmp_path / "a.yaml").write_text(BROKEN_MANIFEST, encoding="utf-8")

    exit_code = main(["audit", str(tmp_path), "--format", "json"])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert [Path(item["source"]).name for item in payload["results"]] == ["a.yaml", "b.Dockerfile"]
    assert all(item["findings"] for item in payload["results"])


def test_audit_empty_input_is_reported_clearly_without_high_severity_exit(tmp_path, capsys):
    manifest = tmp_path / "empty.yaml"
    manifest.write_text("  # no resources\n", encoding="utf-8")

    exit_code = main(["audit", str(manifest)])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "empty" in output.lower()


def test_audit_missing_path_returns_input_error(tmp_path, capsys):
    exit_code = main(["audit", str(tmp_path / "missing.yaml")])

    assert exit_code == 2
    assert "does not exist" in capsys.readouterr().err


def test_triage_text_and_json_modes(tmp_path, capsys):
    logfile = tmp_path / "container.log"
    logfile.write_text("Warning: OOMKilled\n", encoding="utf-8")

    text_code = main(["triage", str(logfile)])
    text_output = capsys.readouterr().out
    assert text_code == 0
    assert "OOMKilled" in text_output

    json_code = main(["triage", str(logfile), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert json_code == 0
    assert payload["category"] == "OOMKilled"


def test_triage_empty_log_is_reported_as_partial(tmp_path, capsys):
    logfile = tmp_path / "empty.log"
    logfile.write_text("", encoding="utf-8")

    assert main(["triage", str(logfile), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["category"] == "EmptyInput"

