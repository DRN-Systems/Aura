#!/usr/bin/env bash
set -euo pipefail
AURA="$1"
ROOT="$2"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
"$AURA" analyze-tree "$ROOT/tests/fixtures/scripts" --out "$OUT/out" >/dev/null
jq -e '.script_count == 20 and .script_project_indexed_files == 20 and ([.scripts[].finding_count] | all(. >= 1))' "$OUT/out/firmware_manifest.json" >/dev/null
REPORTS="$(find "$OUT/out/scripts" -name script_findings.json | wc -l)"
SARIFS="$(find "$OUT/out/scripts" -name script_findings.sarif | wc -l)"
[ "$REPORTS" -eq 20 ]
[ "$SARIFS" -eq 20 ]
jq -e '.runs[0].results | length >= 1' "$(find "$OUT/out/scripts" -name script_findings.sarif | head -n1)" >/dev/null
jq -e '.bomFormat == "CycloneDX" and .specVersion == "1.6"' "$OUT/out/bom.cdx.json" >/dev/null
echo "PASS: shell/lua/python script triage, SARIF and CycloneDX exports"

PROJECT_REPORT="$OUT/out/scripts/project/project_main.py/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-PY-001")] | length >= 1)' "$PROJECT_REPORT" >/dev/null

LUA_REPORT="$OUT/out/scripts/project/command_main.lua/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-LUA-001")] | length >= 1)' "$LUA_REPORT" >/dev/null
SHELL_REPORT="$OUT/out/scripts/project/command_main.sh/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-SHELL-001")] | length >= 1)' "$SHELL_REPORT" >/dev/null

RELATIVE_REPORT="$OUT/out/scripts/project/package_a/main.py/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-PY-001")] | length >= 1)' "$RELATIVE_REPORT" >/dev/null

DYNAMIC_IMPORT_REPORT="$OUT/out/scripts/project/dynamic_import_main.py/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-PY-001")] | length >= 1)' "$DYNAMIC_IMPORT_REPORT" >/dev/null

DYNAMIC_MODULE_ALIAS_REPORT="$OUT/out/scripts/project/dynamic_import_module_alias.py/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-PY-001")] | length >= 1)' "$DYNAMIC_MODULE_ALIAS_REPORT" >/dev/null

DYNAMIC_FUNCTION_ALIAS_REPORT="$OUT/out/scripts/project/dynamic_import_function_alias.py/script_findings.json"
jq -e '.project_function_index_used == true and ([.findings[] | select(.rule_id == "SCRIPT-PY-001")] | length >= 1)' "$DYNAMIC_FUNCTION_ALIAS_REPORT" >/dev/null

# Dynamic module names cannot be statically resolved; AURA must report an unresolved import.
jq -e '.script_project_unresolved_imports >= 1' "$OUT/out/firmware_manifest.json" >/dev/null
