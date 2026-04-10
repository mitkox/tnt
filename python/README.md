# Python Package

This package contains the repository scanner, ranking pass, report writer, and
optional public-case verifier used by the Pi extension.

## Commands

```bash
uv sync
uv run security-harness rank-files --repo-root /path/to/repo
uv run security-harness --json scan --repo-root /path/to/repo --mode current
uv run security-harness --json verify-public-case --repo-root /path/to/repo --case-id <public-case-id>
```

## Environment

- `ROADRUNNER_ENDPOINT`
- `ROADRUNNER_MODEL`
- `COYOTE_ENDPOINT`
- `COYOTE_MODEL`
- `HARNESS_RUNTIME_ROOT`
- `OPENAI_API_KEY`

## Notes

- Python 3.12 is required.
- RLM is sourced from `alexzhang13/rlm`.
- Docker REPL is the preferred default when available.
- If an RLM scan fails for a file, the harness records the failure and can fall
  back to deterministic heuristics for that file.
- Public-case verification is optional and should only be used for already-public
  advisories or fixes.
