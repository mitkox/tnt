from __future__ import annotations

"""File ranking for security review prioritization."""

from pathlib import Path
from typing import Any

from .llm import maybe_rank_with_model
from .repo import list_repo_files, read_file_excerpt


PATH_WEIGHTS = {
    "sys/": 3,
    "usr.sbin/": 2,
    "sbin/": 2,
    "lib/": 1,
    "regress/": -2,
}

NAME_WEIGHTS = {
    "parse": 2,
    "input": 2,
    "output": 1,
    "auth": 3,
    "priv": 2,
    "tcp": 2,
    "ip": 1,
    "icmp": 1,
    "rpc": 2,
    "ssl": 2,
    "tls": 2,
    "vm": 2,
    "vmm": 3,
    "malloc": 2,
    "copy": 1,
    "sock": 2,
}

CONTENT_WEIGHTS = {
    "memcpy(": 2,
    "strcpy(": 3,
    "strncpy(": 1,
    "snprintf(": 1,
    "malloc(": 1,
    "mallocarray(": 1,
    "realloc(": 1,
    "copyin(": 2,
    "copyout(": 2,
    "m_copydata(": 2,
    "recvmsg(": 1,
    "sendmsg(": 1,
    "ioctl": 2,
    "setsockopt": 1,
    "getsockopt": 1,
    "th->": 1,
    "mbuf": 1,
}


def heuristic_score(path: str, excerpt: str) -> int:
    """Compute heuristic security relevance score for a file."""
    score = 1
    lowered = path.lower()
    for prefix, weight in PATH_WEIGHTS.items():
        if lowered.startswith(prefix):
            score += weight
    for token, weight in NAME_WEIGHTS.items():
        if token in lowered:
            score += weight
    lowered_excerpt = excerpt.lower()
    for token, weight in CONTENT_WEIGHTS.items():
        if token.lower() in lowered_excerpt:
            score += weight
    return max(1, min(5, score))


def rank_files(
    repo_root: str | Path,
    *,
    endpoint: str | None = None,
    model: str = "Qwen3.5-27B",
    limit: int | None = None,
    focus_paths: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Rank repository files by security review priority."""
    normalized_focus = [item.strip().rstrip("/") for item in (focus_paths or []) if item.strip()]
    exact_focus_files = {
        item for item in normalized_focus if Path(item).suffix.lower() in {".c", ".h", ".cc", ".cpp", ".y", ".l"}
    }
    scored: list[dict[str, Any]] = []
    for rel_path in list_repo_files(repo_root):
        if normalized_focus and not any(
            rel_path == focus or rel_path.startswith(f"{focus}/") for focus in normalized_focus
        ):
            continue
        suffix = Path(rel_path).suffix.lower()
        if suffix not in {".c", ".h", ".cc", ".cpp", ".y", ".l"}:
            continue
        abs_path = Path(repo_root) / rel_path
        excerpt = read_file_excerpt(abs_path, max_lines=80)
        scored.append(
            {
                "path": rel_path,
                "heuristic_score": heuristic_score(rel_path, excerpt),
                "excerpt": excerpt,
            }
        )
    scored.sort(key=lambda item: (item["heuristic_score"], item["path"]), reverse=True)

    should_model_refine = endpoint is not None and bool(scored)
    if exact_focus_files and {item["path"] for item in scored}.issubset(exact_focus_files):
        should_model_refine = False

    if should_model_refine:
        refinement_input = [
            {
                "path": item["path"],
                "heuristic_score": item["heuristic_score"],
                "excerpt": item["excerpt"][:1400],
            }
            for item in scored[: min(30, len(scored))]
        ]
        try:
            refined = maybe_rank_with_model(endpoint=endpoint, model=model, items=refinement_input)
        except RuntimeError:
            refined = {}
        for item in scored:
            if item["path"] in refined:
                item["model_score"] = refined[item["path"]]
                item["score"] = max(item["heuristic_score"], refined[item["path"]])
            else:
                item["model_score"] = None
                item["score"] = item["heuristic_score"]
    else:
        for item in scored:
            item["model_score"] = None
            item["score"] = item["heuristic_score"]

    scored.sort(key=lambda item: (item["score"], item["heuristic_score"], item["path"]), reverse=True)
    if limit is not None:
        return scored[:limit]
    return scored
