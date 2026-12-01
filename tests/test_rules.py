from kubeguard.rules import audit_dockerfile, audit_yaml


GOOD_CONTAINER = """apiVersion: v1
kind: Pod
metadata:
  name: sample
spec:
  containers:
    - name: app
      image: example/app:1.2.3
      resources:
        requests: {cpu: 100m, memory: 64Mi}
        limits: {cpu: 500m, memory: 256Mi}
      readinessProbe: {httpGet: {path: /ready, port: 8080}}
      livenessProbe: {httpGet: {path: /health, port: 8080}}
      securityContext: {privileged: false}
"""


def _ids(findings):
    return {finding.rule_id for finding in findings}


def test_clean_pod_has_no_findings():
    findings, parsed = audit_yaml(GOOD_CONTAINER, "pod.yaml")
    assert findings == []
    assert len(parsed.documents) == 1


def test_kg001_through_kg004_have_severity_context_and_remediation():
    content = """apiVersion: v1
kind: Pod
metadata: {name: risky}
spec:
  containers:
    - name: app
      image: demo/app
      securityContext: {privileged: true}
"""
    findings, _ = audit_yaml(content, "risk.yaml")
    assert _ids(findings) == {"KG001", "KG002", "KG003", "KG004"}
    by_id = {item.rule_id: item for item in findings}
    assert by_id["KG001"].severity == "HIGH"
    assert by_id["KG002"].severity == "HIGH"
    assert by_id["KG003"].severity == "CRITICAL"
    assert by_id["KG004"].severity == "MEDIUM"
    for finding in findings:
        assert finding.source == "risk.yaml"
        assert finding.line is not None
        assert finding.document == 1
        assert finding.resource == "risky"
        assert finding.remediation


def test_rules_cover_each_valid_document_independently():
    content = "---\n" + GOOD_CONTAINER.replace("example/app:1.2.3", "example/app:latest") + "---\n" + GOOD_CONTAINER.replace("name: sample", "name: second").replace("example/app:1.2.3", "example/app:latest")
    findings, _ = audit_yaml(content, "two.yaml")
    kg002 = [item for item in findings if item.rule_id == "KG002"]
    assert len(kg002) == 2
    assert [item.document for item in kg002] == [1, 2]
    assert [item.resource for item in kg002] == ["sample", "second"]


def test_malformed_yaml_produces_parse_issue_and_no_rules_for_that_document():
    findings, parsed = audit_yaml("kind: Pod\nmetadata: [broken\n", "bad.yaml")
    assert findings == []
    assert len(parsed.issues) == 1
    assert parsed.issues[0].line is not None


def test_empty_yaml_has_no_findings_and_empty_status():
    findings, parsed = audit_yaml("# nothing to inspect\n", "empty.yaml")
    assert findings == []
    assert parsed.empty


def test_kg005_detects_secret_but_redacts_value_and_ignores_placeholders():
    content = """apiVersion: v1
kind: ConfigMap
metadata: {name: config}
data:
  api_token: ghp_abcdefghijklmnopqrstuvwxyz123456
  password: ${DB_PASSWORD}
  example_secret: CHANGEME
  token_name: demo-token
"""
    findings, _ = audit_yaml(content, "config.yaml")
    secret_findings = [item for item in findings if item.rule_id == "KG005"]
    assert len(secret_findings) == 1
    assert secret_findings[0].severity == "CRITICAL"
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in secret_findings[0].message
    assert secret_findings[0].field == "data.api_token"


def test_image_digest_is_not_treated_as_floating_latest():
    content = GOOD_CONTAINER.replace("example/app:1.2.3", "example/app@sha256:abcdef")
    findings, _ = audit_yaml(content)
    assert "KG002" not in _ids(findings)


def test_kg002_and_kg006_on_dockerfile_final_stage_only():
    dockerfile = """FROM python:latest AS build
RUN make app
FROM python:3.12-slim
COPY --from=build /app /app
"""
    findings = audit_dockerfile(dockerfile, "Dockerfile")
    assert _ids(findings) == {"KG002", "KG006"}
    assert next(item for item in findings if item.rule_id == "KG002").line == 1
    assert next(item for item in findings if item.rule_id == "KG006").line == 3


def test_non_root_user_in_final_stage_avoids_kg006():
    assert "KG006" not in _ids(audit_dockerfile("FROM python:3.12\nUSER 10001\n"))


def test_dockerfile_secret_placeholders_are_ignored_and_real_value_redacted():
    findings = audit_dockerfile("FROM python:3.12\nARG API_TOKEN=CHANGEME\nENV PASSWORD=super-secret-value\nUSER 10001\n")
    secrets = [item for item in findings if item.rule_id == "KG005"]
    assert len(secrets) == 1
    assert "super-secret-value" not in secrets[0].message


def test_kg005_detects_kubernetes_env_credentials_but_ignores_placeholders():
    content = """apiVersion: v1
kind: Pod
metadata: {name: env-demo}
spec:
  containers:
    - name: app
      image: example/app:1.0
      env:
        - name: DB_PASSWORD
          value: super-secret-value
        - name: API_TOKEN
          value: ${API_TOKEN}
"""
    findings, _ = audit_yaml(content)
    secrets = [item for item in findings if item.rule_id == "KG005"]
    assert len(secrets) == 1
    assert secrets[0].field == "env.DB_PASSWORD"
    assert "super-secret-value" not in secrets[0].message


def test_dockerfile_legacy_env_form_is_scanned_and_descriptive_key_is_not_a_secret():
    findings = audit_dockerfile("FROM python:3.12\nENV PASSWORD super-secret-value\nENV TOKEN_NAME demo-token\nUSER 10001\n")
    secrets = [item for item in findings if item.rule_id == "KG005"]
    assert len(secrets) == 1
    assert "super-secret-value" not in secrets[0].message


def test_latest_like_suffix_is_not_reported_as_floating_latest():
    content = GOOD_CONTAINER.replace("example/app:1.2.3", "example/app:latest-debug")
    findings, _ = audit_yaml(content)
    assert "KG002" not in _ids(findings)
