# Contributing

## Development

Python:

```bash
cd python
uv sync
uv run pytest -q
```

Node:

```bash
cd node
PATH="$(../scripts/ensure-node20.sh --print-bin):$PATH"
npm install
npm test
```

## Pull Requests

- keep the harness defensive-only
- prefer deterministic tests over live endpoint tests
- do not add target-specific secrets, exploit material, or unpublished findings
- document any new environment variables in `README.md`
