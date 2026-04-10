from __future__ import annotations

"""CLI entry point for the security harness."""

import argparse
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from .models import ScanReport, ScanRequest, TriagedFinding, render_markdown_report
from .paths import ensure_runtime_dirs, resolve_runtime_root
from .public_cases import load_public_case
from .ranking import rank_files
from .repo import get_head
from .scanner import scan_repo
from .verifier import verify_public_case


ROADRUNNER_ENDPOINT = os.getenv("ROADRUNNER_ENDPOINT", "http://127.0.0.1:8000/v1")
COYOTE_ENDPOINT = os.getenv("COYOTE_ENDPOINT", "http://127.0.0.1:8001/v1")
ROADRUNNER_MODEL = os.getenv("ROADRUNNER_MODEL", "Qwen3.5-27B")
COYOTE_MODEL = os.getenv("COYOTE_MODEL", "GLM-5.1")


def build_parser() -> argparse.ArgumentParser:
    """Build and return the CLI argument parser."""
    parser = argparse.ArgumentParser(prog="security-harness")
    parser.add_argument("--json", action="store_true", help="emit JSON only")
    subparsers = parser.add_subparsers(dest="command", required=True)

    rank = subparsers.add_parser("rank-files")
    rank.add_argument("--repo-root", required=True)
    rank.add_argument("--limit", type=int, default=30)
    rank.add_argument("--endpoint", default=ROADRUNNER_ENDPOINT)
    rank.add_argument("--model", default=ROADRUNNER_MODEL)

    scan = subparsers.add_parser("scan")
    scan.add_argument("--repo-root", required=True)
    scan.add_argument("--git-ref", default="")
    scan.add_argument("--mode", default="current", choices=["current", "public-case"])
    scan.add_argument("--file-budget", type=int, default=12)
    scan.add_argument("--rlm-timeout", type=int, default=90)
    scan.add_argument("--focus-path", action="append", dest="focus_paths", default=[])
    scan.add_argument("--public-case-id")
    scan.add_argument("--runtime-root", default="")
    scan.add_argument("--roadrunner-endpoint", default=ROADRUNNER_ENDPOINT)
    scan.add_argument("--roadrunner-model", default=ROADRUNNER_MODEL)
    scan.add_argument("--disable-rlm", action="store_true")
    scan.add_argument("--use-local-repl", action="store_true")

    verify = subparsers.add_parser("verify-public-case")
    verify.add_argument("--repo-root", required=True)
    verify.add_argument("--case-id", required=True)
    verify.add_argument("--runtime-root", default="")

    return parser


def emit(payload: Any, as_json: bool) -> None:
    """Emit output as JSON or pretty-printed format."""
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if isinstance(payload, str):
            print(payload)
        else:
            print(json.dumps(payload, indent=2, sort_keys=True))


def write_report_artifacts(report: ScanReport) -> ScanReport:
    """Write report to JSON and Markdown files, return updated report with paths."""
    runtime_root = resolve_runtime_root(report.request.repo_root, report.request.runtime_root)
    dirs = ensure_runtime_dirs(runtime_root)
    json_path = dirs["reports"] / f"{report.run_id}.json"
    markdown_path = dirs["reports"] / f"{report.run_id}.md"
    report.report_paths = {
        "json": str(json_path),
        "markdown": str(markdown_path),
    }
    json_path.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown_report(report), encoding="utf-8")
    return report


def run_rank_files(args: argparse.Namespace) -> Any:
    """Execute the rank-files command."""
    items = rank_files(
        args.repo_root,
        endpoint=args.endpoint,
        model=args.model,
        limit=args.limit,
    )
    return {"repo_root": str(Path(args.repo_root).resolve()), "items": items}


def run_scan(args: argparse.Namespace) -> Any:
    """Execute the scan command."""
    repo_root = str(Path(args.repo_root).resolve())
    git_ref = args.git_ref or get_head(repo_root)
    request = ScanRequest(
        repo_root=repo_root,
        git_ref=git_ref,
        mode=args.mode,
        file_budget=args.file_budget,
        use_docker_repl=not args.use_local_repl,
        rlm_timeout_seconds=args.rlm_timeout,
        focus_paths=args.focus_paths,
        public_case_id=args.public_case_id,
        runtime_root=args.runtime_root or None,
    )
    candidates, token_usage, timings, failures = scan_repo(
        request,
        roadrunner_endpoint=args.roadrunner_endpoint,
        roadrunner_model=args.roadrunner_model,
        enable_rlm=not args.disable_rlm,
    )
    triage: list[TriagedFinding] = []
    if request.public_case_id:
        triage.append(
            TriagedFinding(
                candidate_id=request.public_case_id,
                decision="needs_human_review",
                confidence="medium",
                severity="medium",
                rationale="Public-case scans are verified by the verifier stage rather than the initial scan stage.",
                public_case_id=request.public_case_id,
            )
        )
    report = ScanReport(
        run_id=f"scan-{uuid.uuid4().hex[:12]}",
        request=request,
        model_endpoints={
            "roadrunner": args.roadrunner_endpoint,
            "will_e_coyote": COYOTE_ENDPOINT,
        },
        candidates=candidates,
        triaged_findings=triage,
        scan_failures=failures,
        suppressed_items=[],
        timings=timings,
        token_usage=token_usage,
    )
    write_report_artifacts(report)
    return report.to_dict()


def run_verify_public_case(args: argparse.Namespace) -> Any:
    """Execute the verify-public-case command."""
    repo_root = str(Path(args.repo_root).resolve())
    runtime_root = resolve_runtime_root(repo_root, args.runtime_root or None)
    dirs = ensure_runtime_dirs(runtime_root)
    case = load_public_case(args.case_id)
    started = time.perf_counter()
    payload = verify_public_case(repo_root, case, dirs["worktrees"])
    finished = time.perf_counter()
    report = ScanReport(
        run_id=f"verify-{uuid.uuid4().hex[:12]}",
        request=ScanRequest(
            repo_root=repo_root,
            git_ref=get_head(repo_root),
            mode="public-case",
            file_budget=0,
            use_docker_repl=False,
            rlm_timeout_seconds=0,
            focus_paths=[],
            public_case_id=case.case_id,
            runtime_root=str(runtime_root),
        ),
        model_endpoints={
            "roadrunner": ROADRUNNER_ENDPOINT,
            "will_e_coyote": COYOTE_ENDPOINT,
        },
        candidates=[],
        triaged_findings=[
            TriagedFinding(
                candidate_id=case.case_id,
                decision=payload["decision"],
                confidence="high" if payload["decision"] == "public_case_reproducible" else "medium",
                severity="high",
                rationale=case.expected_oracle,
                public_case_id=case.case_id,
            )
        ],
        scan_failures=[],
        suppressed_items=[],
        timings={"verification_seconds": round(finished - started, 3)},
        token_usage={},
    )
    write_report_artifacts(report)
    payload["report_paths"] = report.report_paths
    return payload


def main() -> None:
    """Main entry point for the CLI."""
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "rank-files":
        payload = run_rank_files(args)
    elif args.command == "scan":
        payload = run_scan(args)
    elif args.command == "verify-public-case":
        payload = run_verify_public_case(args)
    else:  # pragma: no cover
        raise ValueError(f"unsupported command: {args.command}")
    emit(payload, args.json)


if __name__ == "__main__":  # pragma: no cover
    main()
