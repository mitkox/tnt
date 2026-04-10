from __future__ import annotations

"""Loader for checked-in public case manifests."""

import json
from pathlib import Path

from .models import PublicCase
from .paths import project_root_from_python


def public_case_dir() -> Path:
    """Return the path to the public cases directory."""
    return project_root_from_python() / "public-cases"


def load_public_case(case_id: str) -> PublicCase:
    """Load and parse a public case manifest by ID."""
    path = public_case_dir() / f"{case_id}.json"
    if not path.exists():
        raise FileNotFoundError(f"unknown public case: {case_id}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    return PublicCase(
        case_id=payload["case_id"],
        title=payload["title"],
        advisory_url=payload["advisory_url"],
        fix_commit=payload["fix_commit"],
        vulnerable_parent=payload.get("vulnerable_parent"),
        paths=payload["paths"],
        replay_steps=payload["replay_steps"],
        expected_oracle=payload["expected_oracle"],
    )
