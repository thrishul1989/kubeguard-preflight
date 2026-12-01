import pytest

from kubeguard.log_triage import triage_logs


@pytest.mark.parametrize(
    ("log_line", "category"),
    [
        ("Last State: Terminated; Reason: OOMKilled", "OOMKilled"),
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
