"""Tests for security_harness.public_cases."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from security_harness.public_cases import load_public_case


class TestLoadPublicCase:
    def test_missing_case_raises(self) -> None:
        with pytest.raises(FileNotFoundError, match="unknown public case"):
            load_public_case("nonexistent-case-id-that-does-not-exist")

    def test_valid_case_loads(self, tmp_path: Path) -> None:
        case_data = {
            "case_id": "test-case",
            "title": "Test Case",
            "advisory_url": "https://example.com/advisory",
            "fix_commit": "abc123",
            "vulnerable_parent": "def456",
            "paths": ["src/foo.c"],
            "replay_steps": [
                {"type": "assert_regex_absent", "path": "src/foo.c", "pattern": "fix_pattern"}
            ],
            "expected_oracle": "public_case_reproducible",
        }
        case_file = tmp_path / "test-case.json"
        case_file.write_text(json.dumps(case_data), encoding="utf-8")

        with mock.patch("security_harness.public_cases.public_case_dir", return_value=tmp_path):
            case = load_public_case("test-case")

        assert case.case_id == "test-case"
        assert case.title == "Test Case"
        assert case.fix_commit == "abc123"
        assert case.vulnerable_parent == "def456"
        assert len(case.replay_steps) == 1
