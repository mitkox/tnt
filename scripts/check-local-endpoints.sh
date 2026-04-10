#!/bin/sh
set -eu

ROADRUNNER_ENDPOINT=${ROADRUNNER_ENDPOINT:-http://127.0.0.1:8000/v1}
COYOTE_ENDPOINT=${COYOTE_ENDPOINT:-http://127.0.0.1:8001/v1}
ROADRUNNER_MODEL=${ROADRUNNER_MODEL:-Qwen3.5-27B}
COYOTE_MODEL=${COYOTE_MODEL:-GLM-5.1}

fetch_models() {
	curl -fsS "${1%/}/models"
}

extract_ids() {
	python3 - "$1" <<'PY'
import json
import sys

payload = json.loads(sys.argv[1])
items = payload.get("data")
if not isinstance(items, list):
    items = payload.get("models", [])
ids = []
for item in items:
    if isinstance(item, dict):
        value = item.get("id") or item.get("name") or item.get("model")
        if isinstance(value, str):
            ids.append(value)
print(",".join(ids))
PY
}

print_section() {
	printf '\n[%s]\n' "$1"
	printf 'endpoint=%s\n' "$2"
	printf 'configured_model=%s\n' "$3"
	printf 'advertised_ids=%s\n' "$4"
}

ROADRUNNER_RAW=$(fetch_models "$ROADRUNNER_ENDPOINT") || { echo "ERROR: cannot reach Roadrunner at $ROADRUNNER_ENDPOINT" >&2; exit 1; }
COYOTE_RAW=$(fetch_models "$COYOTE_ENDPOINT") || { echo "ERROR: cannot reach Coyote at $COYOTE_ENDPOINT" >&2; exit 1; }
ROADRUNNER_IDS=$(extract_ids "$ROADRUNNER_RAW")
COYOTE_IDS=$(extract_ids "$COYOTE_RAW")

print_section "roadrunner" "$ROADRUNNER_ENDPOINT" "$ROADRUNNER_MODEL" "$ROADRUNNER_IDS"
print_section "coyote" "$COYOTE_ENDPOINT" "$COYOTE_MODEL" "$COYOTE_IDS"

case ",$ROADRUNNER_IDS," in
	*",$ROADRUNNER_MODEL,"*) echo "PASS roadrunner-model-id-match" ;;
	*) echo "WARN roadrunner-model-id-mismatch: set ROADRUNNER_MODEL to one of [$ROADRUNNER_IDS]" ;;
esac

case ",$COYOTE_IDS," in
	*",$COYOTE_MODEL,"*) echo "PASS coyote-model-id-match" ;;
	*) echo "WARN coyote-model-id-mismatch: set COYOTE_MODEL to one of [$COYOTE_IDS]" ;;
esac

echo
echo "note: the harness uses only these configured local endpoints for scan and triage."
