#!/bin/sh
# OpenBSD-specific wrapper around the generic verify-harness.sh.
# Supplies the default case-id and focus-paths for the OpenBSD source tree.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HARNESS_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)

CASE_ID="${CASE_ID:-openbsd-tcp-sack-invalid-seq}"
FOCUS_PATHS="${FOCUS_PATHS:-sys/netinet}"

exec "$HARNESS_ROOT/scripts/verify-harness.sh" \
	--case-id "$CASE_ID" \
	--focus-path "$FOCUS_PATHS" \
	"$@"
