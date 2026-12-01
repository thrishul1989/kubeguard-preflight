import pytest

from kubeguard.log_triage import triage_logs


@pytest.mark.parametrize(
    ("log_line", "category"),
    [
        ("Last State: Terminated; Reason: OOMKilled", "OOMKilled"),
        ("java.lang.OutOfMemoryError: Java heap space", "OutOfMemory"),
        ("Warning BackOff: Back-off restarting failed container", "CrashLoopBackOff"),
        ("Failed to pull image: ErrImagePull; ImagePullBackOff", "ImagePullBackOff"),
        ("SyntaxError: invalid syntax at line 8", "SyntaxError"),
        ("ModuleNotFoundError: No module named 'requests'", "DependencyError"),
        ("Could not find a version that satisfies the requirement fake-package", "DependencyError"),
    ],
)
def test_known_log_failures_include_summary_cause_and_evidence(log_line, category):
    result = triage_logs(f"Starting job\n{log_line}\nProcess exited with status 1\n")
    assert result.category == category
    assert result.summary
    assert result.likely_cause
    assert result.next_steps
    assert any(log_line in evidence for evidence in result.evidence)


def test_empty_logs_report_partial_input_without_crashing():
    result = triage_logs(" \n")
    assert result.category == "EmptyInput"
    assert result.partial is True
    assert result.confidence == "low"


def test_unknown_short_excerpt_explains_uncertainty():
    result = triage_logs("worker exited")
    assert result.category == "Unknown"
    assert result.partial is True
    assert result.confidence == "low"
    assert result.next_steps


def test_truncated_known_logs_lower_confidence():
    result = triage_logs("log snippet (truncated): CrashLoopBackOff")
    assert result.category == "CrashLoopBackOff"
    assert result.partial is True
    assert result.confidence == "medium"


def test_specific_dependency_error_wins_over_crashloop_wrapper():
    result = triage_logs("pod status CrashLoopBackOff\nModuleNotFoundError: No module named 'requests'\ncontainer exited\n")
    assert result.category == "DependencyError"


def test_triage_evidence_redacts_secret_assignments_and_known_tokens():
    result = triage_logs("worker started\nSyntaxError: invalid syntax; API_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456\njob failed\n")
    assert result.category == "SyntaxError"
    assert all("ghp_abcdefghijklmnopqrstuvwxyz123456" not in line for line in result.evidence)
    assert "API_TOKEN=[REDACTED]" in result.evidence[0]


def test_triage_redacts_bearer_authorization_and_quoted_secret_values():
    result = triage_logs('SyntaxError: invalid syntax; authorization: Bearer abc123 password="top secret phrase"\nmore context\njob failed\n')
    evidence = result.evidence[0]
    assert "abc123" not in evidence
    assert "top secret phrase" not in evidence
    assert "authorization: [REDACTED]" in evidence
    assert "password=[REDACTED]" in evidence


def test_ordinary_successful_messages_do_not_match_failure_signatures():
    result = triage_logs("image pull request succeeded\nall dependencies installed\njob completed successfully\n")
    assert result.category == "Unknown"
    assert result.confidence == "low"
