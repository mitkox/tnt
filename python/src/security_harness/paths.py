from __future__ import annotations

"""Runtime path resolution and directory provisioning."""

import os
from pathlib import Path


def resolve_runtime_root(repo_root: str | Path, explicit: str | None = None) -> Path:
    """Resolve the runtime root directory for harness artifacts."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_root = os.getenv("HARNESS_RUNTIME_ROOT")
    if env_root:
        return Path(env_root).expanduser().resolve()
    repo_path = Path(repo_root).resolve()
    return repo_path / ".security-harness"


def ensure_runtime_dirs(runtime_root: Path) -> dict[str, Path]:
    """Create runtime directories and return paths dict."""
    reports = runtime_root / "reports"
    worktrees = runtime_root / "worktrees"
    logs = runtime_root / "logs"
    for path in (runtime_root, reports, worktrees, logs):
        path.mkdir(parents=True, exist_ok=True)
    return {
        "runtime_root": runtime_root,
        "reports": reports,
        "worktrees": worktrees,
        "logs": logs,
    }


def project_root_from_python() -> Path:
    """Walk up from this file to find the project root (directory containing pyproject.toml)."""
    current = Path(__file__).resolve().parent
    for parent in (current, *current.parents):
        if (parent / "pyproject.toml").exists():
            # The pyproject.toml lives in python/; the project root is one level up.
            return parent.parent
    # Fallback to the old heuristic if no marker file is found.
    return Path(__file__).resolve().parents[3]
