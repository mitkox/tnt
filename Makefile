.PHONY: setup test lint verify clean

setup:
	cd python && uv sync
	cd node && npm install

test:
	cd python && uv run pytest -q
	cd node && npm test

lint:
	cd python && uv run ruff check src/ tests/ || true
	cd node && npx tsc --noEmit
	shellcheck scripts/*.sh examples/openbsd/scripts/*.sh || true

verify:
	./scripts/verify-harness.sh

clean:
	rm -rf python/.venv python/.pytest_cache python/.rlm_workspace
	rm -rf node/node_modules
	rm -rf .cache .security-harness
