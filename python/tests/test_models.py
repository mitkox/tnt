"""Tests for security_harness.models data classes."""

from __future__ import annotations

from security_harness.models import (
    Evidence,
    FindingCandidate,
    ScanReport,
    ScanRequest,
    TriagedFinding,
    render_markdown_report,
)


class TestEvidence:
    def test_to_dict_roundtrip(self) -> None:
        evidence = Evidence(path="foo.c", line=42, summary="buffer overflow", snippet="strcpy(buf, input)")
        d = evidence.to_dict()
        assert d["path"] == "foo.c"
        assert d["line"] == 42
        assert d["snippet"] == "strcpy(buf, input)"

    def test_to_dict_null_line(self) -> None:
        evidence = Evidence(path="bar.c", line=None, summary="suspicious call")
        d = evidence.to_dict()
        assert d["line"] is None


class TestFindingCandidate:
    def test_to_dict_preserves_evidence(self) -> None:
        candidate = FindingCandidate(
            id="abc123",
            seed_files=["foo.c"],
            summary="test finding",
            evidence=[Evidence(path="foo.c", line=1, summary="test")],
            cwe_tags=["CWE-120"],
            confidence="medium",
            severity="high",
            verification_status="manual_review_required",
            source="heuristic",
        )
        d = candidate.to_dict()
        assert d["id"] == "abc123"
        assert len(d["evidence"]) == 1
        assert d["evidence"][0]["path"] == "foo.c"


class TestScanRequest:
    def test_to_dict(self) -> None:
        req = ScanRequest(
            repo_root="/tmp/repo",
            git_ref="abc123",
            mode="current",
            file_budget=10,
            use_docker_repl=False,
        )
        d = req.to_dict()
        assert d["repo_root"] == "/tmp/repo"
        assert d["file_budget"] == 10
        assert d["focus_paths"] == []


class TestRenderMarkdownReport:
    def test_basic_report(self) -> None:
        report = ScanReport(
            run_id="scan-test123",
            request=ScanRequest(
                repo_root="/tmp/repo",
                git_ref="abc",
                mode="current",
                file_budget=10,
                use_docker_repl=False,
            ),
            model_endpoints={"roadrunner": "http://localhost:8000/v1"},
            candidates=[],
            triaged_findings=[],
            scan_failures=[],
            suppressed_items=[],
            timings={},
            token_usage={},
        )
        md = render_markdown_report(report)
        assert "scan-test123" in md
        assert "No exploit content generated" in md
        assert "Candidates: `0`" in md

    def test_report_with_findings(self) -> None:
        report = ScanReport(
            run_id="scan-findings",
            request=ScanRequest(
                repo_root="/tmp/repo",
                git_ref="abc",
                mode="current",
                file_budget=10,
                use_docker_repl=False,
                focus_paths=["sys/netinet"],
            ),
            model_endpoints={},
            candidates=[
                FindingCandidate(
                    id="f1",
                    seed_files=["foo.c"],
                    summary="buffer overflow",
                    evidence=[Evidence(path="foo.c", line=10, summary="strcpy use")],
                    cwe_tags=["CWE-120"],
                    confidence="high",
                    severity="high",
                    verification_status="manual_review_required",
                    source="heuristic",
                )
            ],
            triaged_findings=[
                TriagedFinding(
                    candidate_id="f1",
                    decision="needs_human_review",
                    confidence="high",
                    severity="high",
                    rationale="Evidence supports review.",
                )
            ],
            scan_failures=[],
            suppressed_items=[],
            timings={},
            token_usage={},
        )
        md = render_markdown_report(report)
        assert "sys/netinet" in md
        assert "buffer overflow" in md
        assert "needs_human_review" in md
