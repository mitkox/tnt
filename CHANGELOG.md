# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] - 2026-04-10

### Added

- **Roadrunner scanner** — RLM-driven recursive code exploration with
  heuristic fallback for C/C++ source files.
- **Coyote triage** — LLM-powered deduplication and decision engine
  producing `dismissed`, `needs_human_review`, or `public_case_reproducible`
  verdicts.
- **Public case verification** — safe git-worktree-based replay of
  already-published vulnerability fixes.
- **Pi integration** — slash commands (`/security-scan`, `/security-status`,
  `/coyote-triage`) and tool registrations for interactive workflows.
- **Standalone CLI** — `security-harness rank-files`, `scan`, and
  `verify-public-case` subcommands.
- **Non-interactive verifier** — `scripts/verify-harness.sh` for CI
  pipelines with PASS/FAIL/SKIP summary.
- **Heuristic file ranking** — path, name, and content-based scoring for
  security-relevant file prioritization.
- JSON and Markdown report output with defensive markers.
- OpenBSD example instance with TCP SACK public case manifest.
