from pathlib import Path

import security_harness.scanner as scanner
from security_harness.models import ScanRequest
from security_harness.scanner import heuristic_scan_file, scan_repo


def test_heuristic_scan_finds_seeded_parser_issue() -> None:
    repo_root = Path(__file__).parent / "fixtures" / "seeded-repo"
    findings = heuristic_scan_file(repo_root, "parser.c")
    assert findings
    assert findings[0].cwe_tags == ["CWE-120"]


def test_scan_repo_uses_heuristics_when_rlm_disabled() -> None:
    repo_root = Path(__file__).parent / "fixtures" / "seeded-repo"
    request = ScanRequest(
        repo_root=str(repo_root),
        git_ref="fixture",
        mode="current",
        file_budget=2,
        use_docker_repl=False,
        focus_paths=[],
    )
    findings, token_usage, timings, failures = scan_repo(
        request,
        roadrunner_endpoint="http://127.0.0.1:8000/v1",
        enable_rlm=False,
    )
    assert findings
    assert "ranking_seconds" in timings
    assert "roadrunner" in token_usage
    assert failures == []


def test_scan_repo_records_rlm_failures_and_falls_back_to_heuristics(monkeypatch) -> None:
    repo_root = Path(__file__).parent / "fixtures" / "seeded-repo"
    request = ScanRequest(
        repo_root=str(repo_root),
        git_ref="fixture",
        mode="current",
        file_budget=1,
        use_docker_repl=True,
        rlm_timeout_seconds=5,
        focus_paths=["parser.c"],
    )

    def fail_rlm(*args, **kwargs):
        raise RuntimeError("docker timeout after 5s for parser.c; local timeout after 5s for parser.c")

    monkeypatch.setattr(scanner, "run_rlm_scan_with_timeout", fail_rlm)

    findings, token_usage, timings, failures = scan_repo(
        request,
        roadrunner_endpoint="http://127.0.0.1:8000/v1",
        enable_rlm=True,
    )

    assert findings
    assert token_usage["roadrunner"] == []
    assert failures
    assert failures[0]["stage"] == "rlm_scan"
    assert "timeout" in failures[0]["error"]
    assert "scan_seconds" in timings
