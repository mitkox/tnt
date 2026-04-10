from __future__ import annotations

"""Core data models for scan requests, findings, and reports."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class ScanRequest:
    """Request parameters for a security scan."""
    repo_root: str
    git_ref: str
    mode: str
    file_budget: int
    use_docker_repl: bool
    rlm_timeout_seconds: int = 90
    focus_paths: list[str] = field(default_factory=list)
    public_case_id: str | None = None
    runtime_root: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Evidence:
    """Evidence supporting a security finding."""
    path: str
    line: int | None
    summary: str
    snippet: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FindingCandidate:
    """A candidate security finding from scan analysis."""
    id: str
    seed_files: list[str]
    summary: str
    evidence: list[Evidence]
    cwe_tags: list[str]
    confidence: str
    severity: str
    verification_status: str
    source: str
    public_case_match: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["evidence"] = [item.to_dict() for item in self.evidence]
        return payload


@dataclass(slots=True)
class TriagedFinding:
    """A triaged security finding with review decision."""
    candidate_id: str
    decision: str
    confidence: str
    severity: str
    rationale: str
    normalized_cwe_tags: list[str] = field(default_factory=list)
    public_case_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PublicCase:
    """A public security case with reproduction steps."""
    case_id: str
    title: str
    advisory_url: str
    fix_commit: str
    vulnerable_parent: str | None
    paths: list[str]
    replay_steps: list[dict[str, Any]]
    expected_oracle: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanReport:
    """Complete security scan report with findings and metadata."""
    run_id: str
    request: ScanRequest
    model_endpoints: dict[str, str]
    candidates: list[FindingCandidate]
    triaged_findings: list[TriagedFinding]
    scan_failures: list[dict[str, Any]]
    suppressed_items: list[str]
    timings: dict[str, float]
    token_usage: dict[str, Any]
    report_paths: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "run_id": self.run_id,
            "request": self.request.to_dict(),
            "model_endpoints": self.model_endpoints,
            "candidates": [item.to_dict() for item in self.candidates],
            "triaged_findings": [item.to_dict() for item in self.triaged_findings],
            "scan_failures": list(self.scan_failures),
            "suppressed_items": list(self.suppressed_items),
            "timings": dict(self.timings),
            "token_usage": dict(self.token_usage),
            "report_paths": dict(self.report_paths),
        }
        return payload


def render_markdown_report(report: ScanReport) -> str:
    """Render a scan report as Markdown."""
    lines: list[str] = []
    lines.append(f"# Security Harness Report: {report.run_id}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Mode: `{report.request.mode}`")
    lines.append(f"- Repo root: `{report.request.repo_root}`")
    lines.append(f"- Git ref: `{report.request.git_ref}`")
    lines.append(f"- Candidates: `{len(report.candidates)}`")
    lines.append(f"- Triaged findings: `{len(report.triaged_findings)}`")
    lines.append(f"- Roadrunner failures: `{len(report.scan_failures)}`")
    lines.append("- No exploit content generated.")
    lines.append("")
    if report.request.focus_paths:
        lines.append("## Focus Paths")
        lines.append("")
        for focus_path in report.request.focus_paths:
            lines.append(f"- `{focus_path}`")
        lines.append("")
    if report.candidates:
        lines.append("## Candidates")
        lines.append("")
        for candidate in report.candidates:
            lines.append(f"### {candidate.id}")
            lines.append("")
            lines.append(f"- Summary: {candidate.summary}")
            lines.append(f"- Severity: `{candidate.severity}`")
            lines.append(f"- Confidence: `{candidate.confidence}`")
            lines.append(f"- Verification: `{candidate.verification_status}`")
            if candidate.public_case_match:
                lines.append(f"- Public case match: `{candidate.public_case_match}`")
            lines.append(f"- Seed files: `{', '.join(candidate.seed_files)}`")
            for evidence in candidate.evidence:
                location = evidence.path
                if evidence.line is not None:
                    location = f"{location}:{evidence.line}"
                lines.append(f"- Evidence: `{location}` {evidence.summary}")
            lines.append("")
    if report.triaged_findings:
        lines.append("## Triage")
        lines.append("")
        for finding in report.triaged_findings:
            lines.append(f"- `{finding.candidate_id}` -> `{finding.decision}`: {finding.rationale}")
        lines.append("")
    if report.scan_failures:
        lines.append("## Roadrunner Failures")
        lines.append("")
        for failure in report.scan_failures:
            lines.append(
                f"- `{failure.get('path', 'unknown')}` via `{failure.get('stage', 'unknown')}`: {failure.get('error', 'unknown error')}"
            )
        lines.append("")
    if report.report_paths:
        lines.append("## Artifacts")
        lines.append("")
        for name, path in sorted(report.report_paths.items()):
            lines.append(f"- `{name}`: `{path}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
