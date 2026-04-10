#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HARNESS_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
PYTHON_DIR="$HARNESS_ROOT/python"
NODE_DIR="$HARNESS_ROOT/node"
NODE_BIN=$("$SCRIPT_DIR/ensure-node20.sh" --print-bin)
PATH="$NODE_BIN:$PATH"
export PATH

ROADRUNNER_ENDPOINT=${ROADRUNNER_ENDPOINT:-http://127.0.0.1:8000/v1}
COYOTE_ENDPOINT=${COYOTE_ENDPOINT:-http://127.0.0.1:8001/v1}
ROADRUNNER_MODEL=${ROADRUNNER_MODEL:-Qwen3.5-27B}
COYOTE_MODEL=${COYOTE_MODEL:-GLM-5.1}

REPO_ROOT=""
CASE_ID=""
FILE_BUDGET=10
HISTORICAL_REPO_ROOT=""
FOCUS_PATHS=""
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
STAGE_TIMEOUT=240
RLM_TIMEOUT=45

CURRENT_SCAN_OUTPUT=""
CURRENT_TRIAGE_OUTPUT=""
VERIFY_OUTPUT=""
HISTORICAL_SCAN_OUTPUT=""
HISTORICAL_TRIAGE_OUTPUT=""

cleanup() {
	for f in "$CURRENT_SCAN_OUTPUT" "$CURRENT_TRIAGE_OUTPUT" "$VERIFY_OUTPUT" "$HISTORICAL_SCAN_OUTPUT" "$HISTORICAL_TRIAGE_OUTPUT"; do
		[ -n "$f" ] && rm -f "$f"
	done
}
trap cleanup EXIT

usage() {
	printf '%s\n' \
		"Usage: $0 [--repo-root <path>] [--case-id <id>] [--file-budget <n>] [--focus-path <path>] [--historical-repo-root <path>] [--stage-timeout <seconds>] [--rlm-timeout <seconds>]" \
		"" \
		"Environment:" \
		"  ROADRUNNER_ENDPOINT (default: $ROADRUNNER_ENDPOINT)" \
		"  ROADRUNNER_MODEL    (default: $ROADRUNNER_MODEL)" \
		"  COYOTE_ENDPOINT     (default: $COYOTE_ENDPOINT)" \
		"  COYOTE_MODEL        (default: $COYOTE_MODEL)" \
		"  HARNESS_RUNTIME_ROOT (optional override)" \
		"" \
		"Runs a non-interactive verification flow:" \
		"  1. endpoint preflight for Roadrunner and Coyote" \
		"  2. current-tree Roadrunner scan against the selected target repo" \
		"  3. Coyote triage over the current-tree report" \
		"  4. optional safe public-case replay verification when --case-id is supplied" \
		"  5. optional historical-worktree unknown-hunt scan and triage"
}

record_pass() {
	PASS_COUNT=$((PASS_COUNT + 1))
	printf 'PASS %s: %s\n' "$1" "$2"
}

record_fail() {
	FAIL_COUNT=$((FAIL_COUNT + 1))
	printf 'FAIL %s: %s\n' "$1" "$2"
}

record_skip() {
	SKIP_COUNT=$((SKIP_COUNT + 1))
	printf 'SKIP %s: %s\n' "$1" "$2"
}

models_url() {
	printf '%s/models\n' "${1%/}"
}

json_get() {
	uv run --directory "$PYTHON_DIR" python - "$1" "$2" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
parts = [part for part in sys.argv[2].split(".") if part]
value = payload
for part in parts:
    if isinstance(value, list):
        value = value[int(part)]
    elif isinstance(value, dict):
        value = value.get(part)
    else:
        value = None
        break
if value is None:
    print("")
elif isinstance(value, bool):
    print("true" if value else "false")
elif isinstance(value, (dict, list)):
    print(json.dumps(value))
else:
    print(value)
PY
}

json_len() {
	uv run --directory "$PYTHON_DIR" python - "$1" "$2" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
parts = [part for part in sys.argv[2].split(".") if part]
value = payload
for part in parts:
    if isinstance(value, list):
        value = value[int(part)]
    elif isinstance(value, dict):
        value = value.get(part)
    else:
        value = None
        break
if isinstance(value, (list, dict, str)):
    print(len(value))
else:
    print(0)
PY
}

run_with_timeout() {
	if command -v timeout >/dev/null 2>&1; then
		timeout "${STAGE_TIMEOUT}s" "$@"
	else
		"$@"
	fi
}

run_scan() {
	output_file=$1
	target_repo=$2
	set -- \
		--json scan \
		--repo-root "$target_repo" \
		--mode current \
		--file-budget "$FILE_BUDGET" \
		--rlm-timeout "$RLM_TIMEOUT" \
		--roadrunner-endpoint "$ROADRUNNER_ENDPOINT" \
		--roadrunner-model "$ROADRUNNER_MODEL"
	old_ifs=$IFS
	IFS='
'
	for focus_path in $FOCUS_PATHS; do
		[ -n "$focus_path" ] || continue
		set -- "$@" --focus-path "$focus_path"
	done
	IFS=$old_ifs
	run_with_timeout uv run --directory "$PYTHON_DIR" security-harness "$@" >"$output_file"
}

run_triage() {
	output_file=$1
	report_ref=$2
	(
		cd "$REPO_ROOT"
		export ROADRUNNER_ENDPOINT ROADRUNNER_MODEL COYOTE_ENDPOINT COYOTE_MODEL
		run_with_timeout npm --prefix "$NODE_DIR" run -s cli -- triage-report --report "$report_ref" --json >"$output_file"
	)
}

while [ $# -gt 0 ]; do
	case "$1" in
		--repo-root)
			REPO_ROOT=$2
			shift 2
			;;
		--case-id)
			CASE_ID=$2
			shift 2
			;;
		--file-budget)
			FILE_BUDGET=$2
			shift 2
			;;
		--focus-path)
			if [ -n "$FOCUS_PATHS" ]; then
				FOCUS_PATHS="$FOCUS_PATHS
$2"
			else
				FOCUS_PATHS=$2
			fi
			shift 2
			;;
		--historical-repo-root)
			HISTORICAL_REPO_ROOT=$2
			shift 2
			;;
		--stage-timeout)
			STAGE_TIMEOUT=$2
			shift 2
			;;
		--rlm-timeout)
			RLM_TIMEOUT=$2
			shift 2
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			usage >&2
			exit 1
			;;
	esac
done

if [ -z "$REPO_ROOT" ]; then
	REPO_ROOT=$(pwd)
fi

REPO_ROOT=$(CDPATH= cd -- "$REPO_ROOT" && pwd)

printf 'Preparing Python environment...\n'
(cd "$PYTHON_DIR" && uv sync >/dev/null)
printf 'Preparing Node environment...\n'
if [ ! -d "$NODE_DIR/node_modules" ]; then
	(cd "$NODE_DIR" && npm install >/dev/null)
fi

if curl -fsS "$(models_url "$ROADRUNNER_ENDPOINT")" >/dev/null; then
	record_pass "preflight-roadrunner" "endpoint $ROADRUNNER_ENDPOINT responded for model $ROADRUNNER_MODEL"
else
	record_fail "preflight-roadrunner" "endpoint $ROADRUNNER_ENDPOINT did not respond"
fi

if curl -fsS "$(models_url "$COYOTE_ENDPOINT")" >/dev/null; then
	record_pass "preflight-coyote" "endpoint $COYOTE_ENDPOINT responded for model $COYOTE_MODEL"
else
	record_fail "preflight-coyote" "endpoint $COYOTE_ENDPOINT did not respond"
fi

CURRENT_SCAN_OUTPUT=$(mktemp)
CURRENT_REPORT=""
if run_scan "$CURRENT_SCAN_OUTPUT" "$REPO_ROOT"; then
	CURRENT_REPORT=$(json_get "$CURRENT_SCAN_OUTPUT" "report_paths.json")
	CURRENT_RUN_ID=$(json_get "$CURRENT_SCAN_OUTPUT" "run_id")
	CURRENT_FAILURES=$(json_len "$CURRENT_SCAN_OUTPUT" "scan_failures")
	if [ -n "$CURRENT_REPORT" ] && [ -f "$CURRENT_REPORT" ]; then
		CURRENT_USAGE=$(json_len "$CURRENT_REPORT" "token_usage.roadrunner")
		CURRENT_CANDIDATES=$(json_len "$CURRENT_REPORT" "candidates")
		if [ "$CURRENT_USAGE" -gt 0 ]; then
			record_pass \
				"current-scan" \
				"run_id=$CURRENT_RUN_ID candidates=$CURRENT_CANDIDATES roadrunner_calls=$CURRENT_USAGE failures=$CURRENT_FAILURES report=$CURRENT_REPORT"
		else
			record_fail \
				"current-scan" \
				"run_id=$CURRENT_RUN_ID did not record any Roadrunner token usage; report=$CURRENT_REPORT"
		fi
	else
		record_fail "current-scan" "scan did not produce a report path"
	fi
else
	record_fail "current-scan" "scan command failed or timed out after ${STAGE_TIMEOUT}s"
fi

if [ -n "$CURRENT_REPORT" ] && [ -f "$CURRENT_REPORT" ]; then
	CURRENT_TRIAGE_OUTPUT=$(mktemp)
	if run_triage "$CURRENT_TRIAGE_OUTPUT" "$CURRENT_REPORT"; then
		CURRENT_TRIAGED_FINDINGS=$(json_get "$CURRENT_TRIAGE_OUTPUT" "triaged_findings")
		CURRENT_TRIAGE_REPORT=$(json_get "$CURRENT_TRIAGE_OUTPUT" "report_path")
		if [ -n "$CURRENT_TRIAGE_REPORT" ] && [ -f "$CURRENT_TRIAGE_REPORT" ]; then
			record_pass \
				"current-triage" \
				"triaged_findings=$CURRENT_TRIAGED_FINDINGS report=$CURRENT_TRIAGE_REPORT"
		else
			record_fail "current-triage" "triage did not produce an updated report path"
		fi
	else
		record_fail "current-triage" "triage command failed or timed out after ${STAGE_TIMEOUT}s"
	fi
else
	record_fail "current-triage" "skipped because current scan did not produce a report"
fi

if [ -n "$CASE_ID" ]; then
	VERIFY_OUTPUT=$(mktemp)
	if run_with_timeout uv run --directory "$PYTHON_DIR" security-harness --json verify-public-case \
		--repo-root "$REPO_ROOT" \
		--case-id "$CASE_ID" >"$VERIFY_OUTPUT"; then
		VERIFY_DECISION=$(json_get "$VERIFY_OUTPUT" "decision")
		VERIFY_REPORT=$(json_get "$VERIFY_OUTPUT" "report_paths.json")
		VERIFY_WORKTREE=$(json_get "$VERIFY_OUTPUT" "worktree")
		if [ "$VERIFY_DECISION" = "public_case_reproducible" ]; then
			record_pass \
				"public-case-verify" \
				"decision=$VERIFY_DECISION case_id=$CASE_ID worktree=$VERIFY_WORKTREE report=$VERIFY_REPORT"
		else
			record_fail \
				"public-case-verify" \
				"decision=$VERIFY_DECISION case_id=$CASE_ID worktree=$VERIFY_WORKTREE report=$VERIFY_REPORT"
		fi
	else
		record_fail \
			"public-case-verify" \
			"verify-public-case command failed or timed out after ${STAGE_TIMEOUT}s for case_id=$CASE_ID"
	fi
else
	record_skip "public-case-verify" "no --case-id was provided"
fi

if [ -n "$HISTORICAL_REPO_ROOT" ]; then
	HISTORICAL_REPO_ROOT=$(CDPATH= cd -- "$HISTORICAL_REPO_ROOT" && pwd)
	HISTORICAL_SCAN_OUTPUT=$(mktemp)
	HISTORICAL_REPORT=""
	if run_scan "$HISTORICAL_SCAN_OUTPUT" "$HISTORICAL_REPO_ROOT"; then
		HISTORICAL_REPORT=$(json_get "$HISTORICAL_SCAN_OUTPUT" "report_paths.json")
		HISTORICAL_RUN_ID=$(json_get "$HISTORICAL_SCAN_OUTPUT" "run_id")
		HISTORICAL_FAILURES=$(json_len "$HISTORICAL_SCAN_OUTPUT" "scan_failures")
		if [ -n "$HISTORICAL_REPORT" ] && [ -f "$HISTORICAL_REPORT" ]; then
			HISTORICAL_USAGE=$(json_len "$HISTORICAL_REPORT" "token_usage.roadrunner")
			HISTORICAL_CANDIDATES=$(json_len "$HISTORICAL_REPORT" "candidates")
			if [ "$HISTORICAL_USAGE" -gt 0 ]; then
				record_pass \
					"historical-scan" \
					"run_id=$HISTORICAL_RUN_ID candidates=$HISTORICAL_CANDIDATES roadrunner_calls=$HISTORICAL_USAGE failures=$HISTORICAL_FAILURES report=$HISTORICAL_REPORT"
			else
				record_fail \
					"historical-scan" \
					"run_id=$HISTORICAL_RUN_ID did not record any Roadrunner token usage; report=$HISTORICAL_REPORT"
			fi
		else
			record_fail "historical-scan" "historical scan did not produce a report path"
		fi
	else
		record_fail "historical-scan" "historical scan command failed or timed out after ${STAGE_TIMEOUT}s"
	fi
	if [ -n "$HISTORICAL_REPORT" ] && [ -f "$HISTORICAL_REPORT" ]; then
		HISTORICAL_TRIAGE_OUTPUT=$(mktemp)
		if run_triage "$HISTORICAL_TRIAGE_OUTPUT" "$HISTORICAL_REPORT"; then
			HISTORICAL_TRIAGED_FINDINGS=$(json_get "$HISTORICAL_TRIAGE_OUTPUT" "triaged_findings")
			HISTORICAL_TRIAGE_REPORT=$(json_get "$HISTORICAL_TRIAGE_OUTPUT" "report_path")
			if [ -n "$HISTORICAL_TRIAGE_REPORT" ] && [ -f "$HISTORICAL_TRIAGE_REPORT" ]; then
				record_pass \
					"historical-triage" \
					"triaged_findings=$HISTORICAL_TRIAGED_FINDINGS report=$HISTORICAL_TRIAGE_REPORT"
			else
				record_fail "historical-triage" "triage did not produce an updated historical report path"
			fi
		else
			record_fail "historical-triage" "triage command failed or timed out after ${STAGE_TIMEOUT}s"
		fi
	else
		record_fail "historical-triage" "skipped because historical scan did not produce a report"
	fi
else
	record_skip "historical-scan" "no --historical-repo-root was provided"
fi

printf '\nSummary: PASS=%s FAIL=%s SKIP=%s\n' "$PASS_COUNT" "$FAIL_COUNT" "$SKIP_COUNT"

if [ "$FAIL_COUNT" -eq 0 ]; then
	printf 'OVERALL: PASS\n'
	exit 0
fi

printf 'OVERALL: FAIL\n'
exit 1
