"""Tests for security_harness.cli argument parsing."""

from __future__ import annotations

from security_harness.cli import build_parser


class TestBuildParser:
    def test_rank_files_defaults(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["rank-files", "--repo-root", "/tmp/repo"])
        assert args.command == "rank-files"
        assert args.repo_root == "/tmp/repo"
        assert args.limit == 30

    def test_scan_defaults(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["scan", "--repo-root", "/tmp/repo"])
        assert args.command == "scan"
        assert args.mode == "current"
        assert args.file_budget == 12
        assert args.rlm_timeout == 90
        assert args.focus_paths == []

    def test_scan_with_options(self) -> None:
        parser = build_parser()
        args = parser.parse_args([
            "scan",
            "--repo-root", "/tmp/repo",
            "--mode", "public-case",
            "--file-budget", "5",
            "--rlm-timeout", "30",
            "--focus-path", "sys/netinet",
            "--focus-path", "sys/net",
            "--public-case-id", "test-case",
            "--disable-rlm",
        ])
        assert args.mode == "public-case"
        assert args.file_budget == 5
        assert args.rlm_timeout == 30
        assert args.focus_paths == ["sys/netinet", "sys/net"]
        assert args.public_case_id == "test-case"
        assert args.disable_rlm is True

    def test_verify_requires_case_id(self) -> None:
        parser = build_parser()
        args = parser.parse_args([
            "verify-public-case",
            "--repo-root", "/tmp/repo",
            "--case-id", "my-case",
        ])
        assert args.command == "verify-public-case"
        assert args.case_id == "my-case"

    def test_json_flag(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["--json", "rank-files", "--repo-root", "/tmp/repo"])
        assert args.json is True
