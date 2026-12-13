#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/build/aura}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

awk -f "$ROOT/tests/generate_stress_fixture.awk" > "$TMP/stress-212k.ndjson"
"$BIN" analyze-export "$TMP/stress-212k.ndjson" --out "$TMP/result"
jq -e '.functions == 1131 and .pcode_operations == 212097 and .analysis_status == "complete"' "$TMP/result/analysis_summary.json" >/dev/null
jq -e '.analysis.python_runtime_used == false' "$TMP/result/findings.json" >/dev/null
printf '212,097 P-code operation stress test passed.\n'
