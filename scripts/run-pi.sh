#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NODE_BIN=$("$ROOT_DIR/scripts/ensure-node20.sh" --print-bin)
export PATH="$NODE_BIN:$PATH"
CALLER_DIR=$(pwd)

if [ ! -e "$CALLER_DIR/.pi" ] && [ "$CALLER_DIR" != "$ROOT_DIR" ]; then
	printf '%s\n' "warning: $CALLER_DIR does not contain .pi; symlink $ROOT_DIR/.pi into the target repo if you want Pi to load the project extension and skill." >&2
fi

cd "$ROOT_DIR/node"

if [ ! -d node_modules ]; then
	npm install
fi

cd "$CALLER_DIR"
exec npx --prefix "$ROOT_DIR/node" @mariozechner/pi-coding-agent "$@"
