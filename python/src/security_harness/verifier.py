from __future__ import annotations

"""Public case replay verification against git history."""

import re
import subprocess
from pathlib import Path
from typing import Any

from .gitops import ensure_worktree, resolve_fix_parent
from .models import PublicCase
from .repo import git, safe_read_text


def verify_public_case(
    repo_root: str | Path,
    case: PublicCase,
    worktree_root: str | Path,
) -> dict[str, Any]:
    """Verify a public security case against git history."""
    fix_parent = case.vulnerable_parent or resolve_fix_parent(repo_root, case.fix_commit)
    case_root = Path(worktree_root) / case.case_id
    vulnerable_tree = ensure_worktree(repo_root, fix_parent, case_root)
    results: list[dict[str, Any]] = []
    for step in case.replay_steps:
        step_type = step["type"]
        rel_path = step["path"]
        vulnerable_path = vulnerable_tree / rel_path
        vulnerable_text = safe_read_text(vulnerable_path)
        if step_type == "assert_regex_absent":
            matched = re.search(step["pattern"], vulnerable_text) is not None
            results.append(
                {
                    "step": step_type,
                    "path": rel_path,
                    "pattern": step["pattern"],
                    "ok": not matched,
                    "location": "vulnerable_parent",
                }
            )
        elif step_type == "assert_fix_contains":
            fixed_text = git(["show", f"{case.fix_commit}:{rel_path}"], repo_root)
            matched = re.search(step["pattern"], fixed_text) is not None
            results.append(
                {
                    "step": step_type,
                    "path": rel_path,
                    "pattern": step["pattern"],
                    "ok": matched,
                    "location": case.fix_commit,
                }
            )
        else:
            raise ValueError(f"unsupported replay step: {step_type}")
    succeeded = all(item["ok"] for item in results)
    return {
        "case_id": case.case_id,
        "title": case.title,
        "advisory_url": case.advisory_url,
        "fix_commit": case.fix_commit,
        "vulnerable_parent": fix_parent,
        "worktree": str(vulnerable_tree),
        "expected_oracle": case.expected_oracle,
        "steps": results,
        "decision": "public_case_reproducible" if succeeded else "needs_human_review",
    }
