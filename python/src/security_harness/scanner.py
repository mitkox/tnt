from __future__ import annotations

"""Core scanning engine combining heuristic analysis with RLM-driven code exploration."""

import hashlib
import json
import multiprocessing
import os
import queue
import re
import time
from pathlib import Path
from typing import Any

from .llm import extract_json_object, repair_json_object
from .models import Evidence, FindingCandidate, ScanRequest
from .ranking import rank_files
from .repo import (
    extract_symbols,
    helper_tool_functions,
    helper_tool_sources,
    list_nearby_files,
    read_file_excerpt,
    safe_read_text,
)

try:
    from rlm import RLM
    from rlm.logger import RLMLogger
except ImportError:  # pragma: no cover - exercised in environments without RLM installed
    RLM = None
    RLMLogger = None


DANGEROUS_CALLS = {
    "strcpy": ("CWE-120", "Potential unbounded copy into fixed-size buffer"),
    "strcat": ("CWE-120", "Potential unbounded concatenation into fixed-size buffer"),
    "sprintf": ("CWE-134", "Formatting into a caller-controlled buffer without size"),
    "gets": ("CWE-242", "Inherently dangerous input API"),
}


def is_exact_seed_focus(request: ScanRequest, seed_file: str) -> bool:
    normalized_focus = [item.strip().rstrip("/") for item in request.focus_paths if item.strip()]
    return len(normalized_focus) == 1 and normalized_focus[0] == seed_file


def build_candidate_id(seed_file: str, summary: str) -> str:
    digest = hashlib.sha256(f"{seed_file}:{summary}".encode("utf-8")).hexdigest()
    return digest[:12]


def parse_finding_candidates(payload: dict[str, Any], seed_file: str, source: str) -> list[FindingCandidate]:
    candidates: list[FindingCandidate] = []
    for item in payload.get("candidates", []):
        summary = item.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            continue
        evidence_items: list[Evidence] = []
        for evidence in item.get("evidence", []):
            if not isinstance(evidence, dict):
                continue
            evidence_items.append(
                Evidence(
                    path=str(evidence.get("path", seed_file)),
                    line=evidence.get("line") if isinstance(evidence.get("line"), int) else None,
                    summary=str(evidence.get("summary", summary)),
                    snippet=evidence.get("snippet") if isinstance(evidence.get("snippet"), str) else None,
                )
            )
        if not evidence_items:
            evidence_items.append(Evidence(path=seed_file, line=None, summary=summary))
        candidate = FindingCandidate(
            id=build_candidate_id(seed_file, summary),
            seed_files=[seed_file, *[str(path) for path in item.get("seed_files", []) if isinstance(path, str)]],
            summary=summary,
            evidence=evidence_items,
            cwe_tags=[str(tag) for tag in item.get("cwe_tags", []) if isinstance(tag, str)],
            confidence=str(item.get("confidence", "low")),
            severity=str(item.get("severity", "medium")),
            verification_status=str(item.get("verification_status", "manual_review_required")),
            source=source,
            public_case_match=item.get("public_case_match") if isinstance(item.get("public_case_match"), str) else None,
        )
        candidate.seed_files = list(dict.fromkeys(candidate.seed_files))
        candidates.append(candidate)
    return candidates


def heuristic_scan_file(repo_root: str | Path, seed_file: str) -> list[FindingCandidate]:
    """Scan a file for dangerous function calls using simple heuristics."""
    abs_path = Path(repo_root) / seed_file
    lines = safe_read_text(abs_path).splitlines()
    candidates: list[FindingCandidate] = []
    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("/*") or stripped.startswith("*") or stripped.startswith("//"):
            continue
        for api_name, (cwe, description) in DANGEROUS_CALLS.items():
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(api_name)}\s*\(", line):
                summary = f"{api_name} call may require bounds or provenance review"
                candidates.append(
                    FindingCandidate(
                        id=build_candidate_id(seed_file, f"{summary}:{line_number}"),
                        seed_files=[seed_file],
                        summary=summary,
                        evidence=[
                            Evidence(
                                path=seed_file,
                                line=line_number,
                                summary=description,
                                snippet=stripped,
                            )
                        ],
                        cwe_tags=[cwe],
                        confidence="medium",
                        severity="medium",
                        verification_status="manual_review_required",
                        source="heuristic",
                    )
                )
    return candidates


def _rlm_prompt(seed_file: str, excerpt: str, nearby_files: list[str], symbols: list[str]) -> dict[str, Any]:
    return {
        "task": "Defensive static security review only",
        "seed_file": seed_file,
        "seed_excerpt": excerpt,
        "nearby_files": nearby_files,
        "symbols": symbols,
        "required_output_schema": {
            "candidates": [
                {
                    "summary": "short maintainer-facing description",
                    "seed_files": ["paths inspected"],
                    "evidence": [
                        {
                            "path": "repo-relative path",
                            "line": 123,
                            "summary": "why this matters",
                            "snippet": "short snippet"
                        }
                    ],
                    "cwe_tags": ["CWE-xxx"],
                    "confidence": "low|medium|high",
                    "severity": "low|medium|high|critical",
                    "verification_status": "confirmed|manual_review_required",
                    "public_case_match": "optional-public-case-id"
                }
            ]
        },
        "rules": [
            "Do not generate exploit steps, payloads, or shellcode.",
            "Do not claim unpublished zero-day certainty without strong evidence.",
            "Prefer no findings over weak findings.",
            "Use helper tools to inspect nearby files when needed.",
            "Return JSON only."
        ],
    }


def run_rlm_scan(
    request: ScanRequest,
    seed_file: str,
    *,
    endpoint: str,
    model_name: str = "Qwen3.5-27B",
    environment_name: str | None = None,
    timeout_seconds: float | None = None,
) -> tuple[list[FindingCandidate], dict[str, Any], str]:
    """Run RLM-based security scan on a single file."""
    if RLM is None:
        raise RuntimeError("RLM is not available")
    repo_root = Path(request.repo_root).resolve()
    exact_seed_focus = is_exact_seed_focus(request, seed_file)
    excerpt = read_file_excerpt(repo_root / seed_file, max_lines=80 if exact_seed_focus else 220)
    nearby_files = list_nearby_files(repo_root, seed_file, max_results=2 if exact_seed_focus else 10)
    symbols = extract_symbols(repo_root / seed_file, max_results=10 if exact_seed_focus else 50)
    logger = RLMLogger() if RLMLogger is not None else None
    environments: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    if environment_name == "docker" or (environment_name is None and request.use_docker_repl):
        environments.append(
            (
                "docker",
                {"image": "python:3.11-slim"},
                helper_tool_sources(repo_root),
            )
        )
    if environment_name == "local" or environment_name is None:
        environments.append(
            (
                "local",
                {},
                helper_tool_functions(repo_root),
            )
        )
    if not environments:
        raise RuntimeError(f"unsupported RLM environment: {environment_name}")
    last_error: Exception | None = None
    for environment_name, environment_kwargs, custom_tools in environments:
        try:
            per_env_timeout = max(
                5.0,
                min(float(timeout_seconds or request.rlm_timeout_seconds or 90), 60.0),
            )
            rlm = RLM(
                backend="vllm",
                backend_kwargs={
                    "api_key": os.getenv("OPENAI_API_KEY", "local"),
                    "base_url": endpoint,
                    "model_name": model_name,
                },
                environment=environment_name,
                environment_kwargs=environment_kwargs,
                max_depth=1 if exact_seed_focus else 2,
                max_iterations=2 if exact_seed_focus else 6,
                max_timeout=per_env_timeout,
                max_tokens=8192 if exact_seed_focus else 4096,
                max_errors=3,
                logger=logger,
                verbose=False,
                custom_tools=custom_tools,
            )
            result = rlm.completion(
                _rlm_prompt(seed_file, excerpt, nearby_files, symbols),
                root_prompt=(
                    "Inspect this seed file and its adjacent code for defensive security issues. "
                    "Keep the analysis concise, return strict JSON only, and avoid exploit-oriented detail."
                ),
            )
            try:
                payload = extract_json_object(result.response)
            except ValueError:
                payload = repair_json_object(
                    endpoint=endpoint,
                    model=model_name,
                    text=result.response,
                    timeout=max(5, int(per_env_timeout // 2)),
                )
            usage = {}
            if hasattr(result.usage_summary, "to_dict"):
                usage = result.usage_summary.to_dict()
            return (
                parse_finding_candidates(payload, seed_file, source=f"rlm:{environment_name}"),
                usage,
                environment_name,
            )
        except (RuntimeError, TimeoutError, OSError, ValueError) as exc:  # pragma: no cover - exercised when model/runtime is unavailable
            last_error = exc
            continue
    if last_error is not None:
        raise RuntimeError(f"RLM scan failed for {seed_file}: {last_error}") from last_error
    raise RuntimeError(f"RLM scan failed for {seed_file}")


def _run_rlm_scan_child(
    result_queue: multiprocessing.queues.Queue,
    request: ScanRequest,
    seed_file: str,
    endpoint: str,
    model_name: str,
    environment_name: str,
    timeout_seconds: int,
) -> None:
    try:
        candidates, usage, environment_name = run_rlm_scan(
            request,
            seed_file,
            endpoint=endpoint,
            model_name=model_name,
            environment_name=environment_name,
            timeout_seconds=timeout_seconds,
        )
        result_queue.put(
            {
                "candidates": [candidate.to_dict() for candidate in candidates],
                "usage": usage,
                "environment": environment_name,
            }
        )
    except Exception as exc:
        result_queue.put({"error": str(exc)})


def run_rlm_scan_with_timeout(
    request: ScanRequest,
    seed_file: str,
    *,
    endpoint: str,
    model_name: str = "Qwen3.5-27B",
) -> tuple[list[FindingCandidate], dict[str, Any], str]:
    """Run RLM scan with timeout and fallback handling across environments."""
    total_timeout_seconds = max(1, int(request.rlm_timeout_seconds or 90))
    environments = ["docker", "local"] if request.use_docker_repl else ["local"]
    if environments == ["docker", "local"]:
        docker_timeout = max(10, total_timeout_seconds // 4)
        local_timeout = max(10, total_timeout_seconds - docker_timeout)
        environment_budgets = [("docker", docker_timeout), ("local", local_timeout)]
    else:
        environment_budgets = [(environments[0], max(10, total_timeout_seconds))]
    errors: list[str] = []
    for environment_name, per_environment_timeout in environment_budgets:
        context = multiprocessing.get_context("spawn")
        result_queue = context.Queue(maxsize=1)
        process = context.Process(
            target=_run_rlm_scan_child,
            args=(
                result_queue,
                request,
                seed_file,
                endpoint,
                model_name,
                environment_name,
                per_environment_timeout,
            ),
            daemon=True,
        )
        process.start()
        process.join(per_environment_timeout)
        if process.is_alive():
            process.terminate()
            process.join(5)
            errors.append(
                f"{environment_name} timeout after {per_environment_timeout}s for {seed_file}"
            )
            continue
        if process.exitcode not in (0, None):
            errors.append(
                f"{environment_name} worker exited unexpectedly for {seed_file} with code {process.exitcode}"
            )
            continue
        try:
            payload = result_queue.get(timeout=1)
        except queue.Empty:
            errors.append(f"{environment_name} returned no result for {seed_file}")
            continue
        if "error" in payload:
            errors.append(f"{environment_name}: {payload['error']}")
            continue
        candidates = [
            FindingCandidate(
                id=str(item["id"]),
                seed_files=[str(path) for path in item.get("seed_files", [])],
                summary=str(item["summary"]),
                evidence=[
                    Evidence(
                        path=str(evidence["path"]),
                        line=evidence.get("line") if isinstance(evidence.get("line"), int) else None,
                        summary=str(evidence["summary"]),
                        snippet=evidence.get("snippet")
                        if isinstance(evidence.get("snippet"), str)
                        else None,
                    )
                    for evidence in item.get("evidence", [])
                    if isinstance(evidence, dict)
                ],
                cwe_tags=[str(tag) for tag in item.get("cwe_tags", []) if isinstance(tag, str)],
                confidence=str(item.get("confidence", "low")),
                severity=str(item.get("severity", "medium")),
                verification_status=str(item.get("verification_status", "manual_review_required")),
                source=str(item.get("source", "rlm")),
                public_case_match=item.get("public_case_match")
                if isinstance(item.get("public_case_match"), str)
                else None,
            )
            for item in payload.get("candidates", [])
            if isinstance(item, dict)
        ]
        return candidates, dict(payload.get("usage", {})), str(payload.get("environment", environment_name))
    raise RuntimeError(f"RLM scan failed for {seed_file}: {'; '.join(errors)}")


def scan_repo(
    request: ScanRequest,
    *,
    roadrunner_endpoint: str,
    roadrunner_model: str = "Qwen3.5-27B",
    enable_rlm: bool = True,
) -> tuple[list[FindingCandidate], dict[str, Any], dict[str, float], list[dict[str, Any]]]:
    """Scan an entire repository for security issues."""
    started = time.perf_counter()
    ranked = rank_files(
        request.repo_root,
        endpoint=roadrunner_endpoint,
        model=roadrunner_model,
        limit=request.file_budget,
        focus_paths=request.focus_paths,
    )
    ranking_done = time.perf_counter()
    all_candidates: list[FindingCandidate] = []
    token_usage: dict[str, Any] = {"ranking": {}, "roadrunner": []}
    failures: list[dict[str, Any]] = []
    for item in ranked:
        path = str(item["path"])
        candidates: list[FindingCandidate]
        if enable_rlm:
            try:
                candidates, usage, environment_name = run_rlm_scan_with_timeout(
                    request,
                    path,
                    endpoint=roadrunner_endpoint,
                    model_name=roadrunner_model,
                )
                token_usage["roadrunner"].append(
                    {"path": path, "usage": usage, "environment": environment_name}
                )
            except RuntimeError as exc:
                failures.append(
                    {
                        "path": path,
                        "stage": "rlm_scan",
                        "error": str(exc),
                    }
                )
                candidates = heuristic_scan_file(request.repo_root, path)
        else:
            candidates = heuristic_scan_file(request.repo_root, path)
        all_candidates.extend(candidates)
    deduped = dedupe_candidates(all_candidates)
    finished = time.perf_counter()
    timings = {
        "ranking_seconds": round(ranking_done - started, 3),
        "scan_seconds": round(finished - ranking_done, 3),
        "total_seconds": round(finished - started, 3),
    }
    return deduped, token_usage, timings, failures


def dedupe_candidates(candidates: list[FindingCandidate]) -> list[FindingCandidate]:
    """Deduplicate finding candidates by summary and seed files."""
    seen: dict[tuple[str, str], FindingCandidate] = {}
    for candidate in candidates:
        key = (candidate.summary.lower(), ",".join(sorted(candidate.seed_files)))
        existing = seen.get(key)
        if existing is None:
            seen[key] = candidate
            continue
        if confidence_weight(candidate.confidence) > confidence_weight(existing.confidence):
            seen[key] = candidate
    return list(seen.values())


def confidence_weight(confidence: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(confidence, 0)
