from __future__ import annotations

"""Git worktree management for historical case verification."""

import shutil
import subprocess
from pathlib import Path

from .repo import git


def resolve_fix_parent(repo_root: str | Path, fix_commit: str) -> str:
    """Resolve the parent commit of a fix commit."""
    return git(["rev-parse", f"{fix_commit}^"], repo_root).strip()


def ensure_worktree(repo_root: str | Path, commit: str, destination: Path) -> Path:
    """Create or update a git worktree at the specified commit."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        try:
            current = git(["rev-parse", "HEAD"], destination).strip()
        except Exception:
            current = ""
        if current == commit:
            return destination
        try:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(destination)],
                cwd=str(Path(repo_root).resolve()),
                check=True,
                text=True,
            )
        except subprocess.CalledProcessError:
            shutil.rmtree(destination, ignore_errors=True)
    subprocess.run(
        ["git", "worktree", "add", "--detach", str(destination), commit],
        cwd=str(Path(repo_root).resolve()),
        check=True,
        text=True,
    )
    return destination
