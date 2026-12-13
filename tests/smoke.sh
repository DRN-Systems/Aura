#!/usr/bin/env bash
set -euo pipefail
BIN="$1"
ROOT="$2"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Version/help are stable entry points; binary must remain Python-free.
"$BIN" --version | grep -q 'DRN-AURA 0.34.1-native'
"$BIN" --help | grep -q 'native C++ firmware security analyzer'

# File-type dispatch must recognize scripts and must not start Ghidra for them.
printf '#!/bin/sh\necho not-elf\n' > "$TMP/wifi"
"$BIN" identify "$TMP/wifi" | grep -q '^.*: script'
if "$BIN" analyze-elf "$TMP/wifi" --out "$TMP/nonelf" >/dev/null 2>&1; then
  echo "analyze-elf accepted a shell script" >&2
  exit 1
fi
grep -q 'input_validation' "$TMP/nonelf/aura_failure.json"
grep -q 'Not an ELF file' "$TMP/nonelf/aura_failure.json"


# A truncated ELF must be rejected before Ghidra starts.
printf '\177ELF\002\001' > "$TMP/truncated.elf"
if "$BIN" analyze-elf "$TMP/truncated.elf" --out "$TMP/truncated-out" >/dev/null 2>&1; then
  echo "analyze-elf accepted a truncated ELF header" >&2
  exit 1
fi
grep -q 'elf_truncated' "$TMP/truncated-out/aura_failure.json"

# Malformed NDJSON must fail loudly and leave no spool behind.
printf '{"record":"program","name":"broken"}\n{"record":"function_begin","entry":"abc"}\n{"record":"pcode","function_entry":"wrong"}\n' > "$TMP/broken.ndjson"
if "$BIN" analyze-export "$TMP/broken.ndjson" --out "$TMP/broken-out" >/dev/null 2>&1; then
  echo "analyze-export accepted malformed function boundaries" >&2
  exit 1
fi
grep -q 'native_analysis' "$TMP/broken-out/aura_failure.json"
[ ! -e "$TMP/broken-out/.aura_pcode_spool.ndjson" ]

# Unknown record types and inconsistent footer counters must never be accepted.
cat > "$TMP/unknown-record.ndjson" <<'NDJSON'
{"record":"program","schema_version":3,"name":"unknown-record"}
{"record":"function_begin","name":"f","entry":"00004000","analysis_eligible":true,"parameters":[],"calls":[]}
{"record":"mystery_record","function_entry":"00004000"}
{"record":"function_end","entry":"00004000"}
{"record":"summary","export_quality":{"functions_total":1,"functions_analysis_eligible":1,"pcode_ops_exported":0}}
NDJSON
if "$BIN" analyze-export "$TMP/unknown-record.ndjson" --out "$TMP/unknown-record-out" >/dev/null 2>&1; then
  echo "analyze-export accepted an unknown record type" >&2
  exit 1
fi
grep -q 'unknown NDJSON record type' "$TMP/unknown-record-out/aura_failure.json"
cat > "$TMP/count-mismatch.ndjson" <<'NDJSON'
{"record":"program","schema_version":3,"name":"count-mismatch"}
{"record":"function_begin","name":"f","entry":"00005000","analysis_eligible":true,"parameters":[],"calls":[]}
{"record":"function_end","entry":"00005000"}
{"record":"summary","export_quality":{"functions_total":2,"functions_analysis_eligible":1,"pcode_ops_exported":0}}
NDJSON
if "$BIN" analyze-export "$TMP/count-mismatch.ndjson" --out "$TMP/count-mismatch-out" >/dev/null 2>&1; then
  echo "analyze-export accepted inconsistent exporter counters" >&2
  exit 1
fi
grep -q 'function count does not match' "$TMP/count-mismatch-out/aura_failure.json"

# Ghidra must not be considered successful merely because the wrapper exits 0.
# A fake headless launcher reproduces the reported import-failed/exit-code-zero case.
mkdir -p "$TMP/fake-jdk/bin"
printf '#!/bin/sh\nexit 0\n' > "$TMP/fake-jdk/bin/java"
printf '#!/bin/sh\nexit 0\n' > "$TMP/fake-jdk/bin/javac"
chmod +x "$TMP/fake-jdk/bin/java" "$TMP/fake-jdk/bin/javac"
cat > "$TMP/fake-ghidra" <<'FAKE'
#!/bin/sh
echo 'ERROR REPORT: Import failed for file: mock.elf'
exit 0
FAKE
chmod +x "$TMP/fake-ghidra"
if "$BIN" analyze-elf /bin/true --java-home "$TMP/fake-jdk" --ghidra-headless "$TMP/fake-ghidra" --out "$TMP/ghidra-import-failure" >/dev/null 2>&1; then
  echo "AURA accepted a Ghidra import failure with exit code zero" >&2
  exit 1
fi
grep -q 'despite return code 0' "$TMP/ghidra-import-failure/aura_failure.json"
grep -q 'Import failed' "$TMP/ghidra-import-failure/ghidra.log"
[ ! -d "$TMP/ghidra-import-failure/.ghidra-work" ]

# A valid minimal export traverses the complete C++ analyze-elf/report path.
cat > "$TMP/fake-ghidra-success" <<'FAKE'
#!/bin/sh
OUT=''
while [ "$#" -gt 0 ]; do
  if [ "$1" = '-postScript' ]; then
    shift
    shift
    OUT="$1"
    break
  fi
  shift
done
[ -n "$OUT" ] || exit 9
cat > "$OUT" <<'NDJSON'
{"record":"program","schema_version":3,"name":"fake-valid-export","executable_format":"ELF"}
{"record":"function_begin","name":"mock_main","entry":"00001000","analysis_eligible":true,"parameters":[],"calls":[]}
{"record":"basic_block","function_entry":"00001000","id":"B0","start":"00001000","end":"00001003","successors":["B1"]}
{"record":"basic_block","function_entry":"00001000","id":"B1","start":"00001004","end":"00001007","successors":[]}
{"record":"function_end","entry":"00001000"}
{"record":"summary","export_quality":{"functions_total":1,"functions_analysis_eligible":1,"pcode_ops_exported":0}}
NDJSON
exit 0
FAKE
chmod +x "$TMP/fake-ghidra-success"
"$BIN" analyze-elf /bin/true --java-home "$TMP/fake-jdk" --ghidra-headless "$TMP/fake-ghidra-success" --workers 2 --out "$TMP/ghidra-valid" >/dev/null
jq -e '.target == "/bin/true" and (.target_sha256 | length) == 64 and .analysis.analysis_status == "complete"' "$TMP/ghidra-valid/findings.json" >/dev/null
[ ! -d "$TMP/ghidra-valid/.ghidra-work" ]
[ ! -d "$TMP/ghidra-valid/ghidra-work" ]

# Cross-function taint must survive the streaming NDJSON/spool pipeline.
"$BIN" analyze-export "$ROOT/tests/interprocedural_fixture.ndjson" --out "$TMP/interproc" >/dev/null
grep -q 'strcpy' "$TMP/interproc/findings.json"
grep -q 'recv@00001000:00001010' "$TMP/interproc/findings.json"
grep -q 'Interprocedural call edge' "$TMP/interproc/findings.json"
grep -q 'native-cpp-high-pcode-streaming' "$TMP/interproc/findings.json"

# Interprocedural path predicates are carried as a single symbolic state.
# The same variable constrained by x<10 in the caller and 20<x in the callee
# is unsatisfiable; a compatible x<10 and 0<x chain remains reportable.
"$BIN" analyze-export "$ROOT/tests/interprocedural_smt_contradiction_fixture.ndjson" --out "$TMP/path-smt-contradiction" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 0' "$TMP/path-smt-contradiction/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/interprocedural_smt_feasible_fixture.ndjson" --out "$TMP/path-smt-feasible" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 1' "$TMP/path-smt-feasible/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/interprocedural_path_contradiction_fixture.ndjson" --out "$TMP/path-eq-contradiction" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 0' "$TMP/path-eq-contradiction/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/interprocedural_path_feasible_fixture.ndjson" --out "$TMP/path-eq-feasible" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 1' "$TMP/path-eq-feasible/findings.json" >/dev/null


# A callee's returned formal parameter must be rebound to the caller's return
# varnode. The helper proves x<10; caller's x>20 branch to system() is UNSAT.
"$BIN" analyze-export "$ROOT/tests/interprocedural_return_value_symbolic_fixture.ndjson" --out "$TMP/return-value-symbolic" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 0' "$TMP/return-value-symbolic/findings.json" >/dev/null

# Indirect CALLIND with explicit Ghidra call-reference candidates must feed
# the bounded interprocedural summaries without guessing unresolved targets.
"$BIN" analyze-export "$ROOT/tests/indirect_interprocedural_fixture.ndjson" --out "$TMP/indirect-interproc" >/dev/null
grep -q 'strcpy' "$TMP/indirect-interproc/findings.json"
grep -q 'recv@00001000:00001010' "$TMP/indirect-interproc/findings.json"
grep -q 'indirect_call_sites_resolved_by_reference' "$TMP/indirect-interproc/findings.json"

# Direct argument checks and weak-primitive review are callsite-backed.
"$BIN" analyze-export "$ROOT/tests/semantic_fixture.ndjson" --out "$TMP/semantic" >/dev/null
grep -q 'TLS peer/certificate verification may be disabled' "$TMP/semantic/findings.json"
grep -q 'Legacy cryptographic primitive requires usage review' "$TMP/semantic/findings.json"

# A decompiler failure must be exposed as partial analysis, not complete.
cat > "$TMP/partial.ndjson" <<'NDJSON'
{"record":"program","schema_version":3,"name":"partial-export","executable_format":"ELF"}
{"record":"function_begin","name":"problem_function","entry":"00003000","analysis_eligible":true,"decompile_error":"decompiler timeout","parameters":[],"calls":[]}
{"record":"function_end","entry":"00003000"}
{"record":"summary","export_quality":{"functions_total":1,"functions_analysis_eligible":1,"decompile_failed":1,"pcode_ops_exported":0}}
NDJSON
"$BIN" analyze-export "$TMP/partial.ndjson" --out "$TMP/partial-out" >/dev/null
jq -e '.analysis_status == "partial" and .analysis_complete == false' "$TMP/partial-out/analysis_summary.json" >/dev/null

# Many functions and operations are ingested without holding one whole-program
# JSON object in memory. The temporary P-code spool is used and removed.
{
  echo '{"record":"program","schema_version":3,"name":"large-stream-smoke","executable_format":"ELF"}'
  for f in $(seq 1 250); do
    printf '{"record":"function_begin","name":"f%s","entry":"%08x","analysis_eligible":true,"parameters":[],"calls":[]}\n' "$f" "$((4096 + f * 256))"
    for op in $(seq 1 64); do
      printf '{"record":"pcode","function_entry":"%08x","mnemonic":"COPY","address":"%08x","output":{"key":"unique:%x:4","space":"unique","offset":"%x","size":4},"inputs":[{"key":"const:%x:4","space":"const","offset":"%x","size":4,"constant":true}]}\n' "$((4096 + f * 256))" "$((4096 + f * 256 + op))" "$((f * 65536 + op))" "$((f * 65536 + op))" "$op" "$op"
    done
    printf '{"record":"function_end","entry":"%08x"}\n' "$((4096 + f * 256))"
  done
  echo '{"record":"summary","export_quality":{"functions_total":250,"functions_analysis_eligible":250,"pcode_ops_exported":16000}}'
} > "$TMP/large.ndjson"
"$BIN" analyze-export "$TMP/large.ndjson" --out "$TMP/large-out" >/dev/null
jq -e '.functions == 250 and .pcode_operations == 16000' "$TMP/large-out/analysis_summary.json" >/dev/null
[ ! -e "$TMP/large-out/.aura_pcode_spool.ndjson" ]

# Field-sensitive heap slots must distinguish adjacent fields: only the tainted
# field loaded into system() is reported.
"$BIN" analyze-export "$ROOT/tests/field_sensitive_heap_fixture.ndjson" --out "$TMP/field-sensitive" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 1' "$TMP/field-sensitive/findings.json" >/dev/null

# Pointer return summaries must carry source provenance through a helper.
"$BIN" analyze-export "$ROOT/tests/pointer_return_fixture.ndjson" --out "$TMP/pointer-return" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 1' "$TMP/pointer-return/findings.json" >/dev/null
grep -q 'pointer-return summaries' "$TMP/pointer-return/findings.json"

# Custom allocator contracts must apply the configured family and pointer argument index.
"$BIN" analyze-export "$ROOT/tests/ownership_custom_contract_fixture.ndjson" --out "$TMP/custom-allocator-contract" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.cwe | index("CWE-415")))] | length == 1' "$TMP/custom-allocator-contract/findings.json" >/dev/null

# Pointer-return ownership crosses a wrapper boundary: a returned custom-heap
# object retains its allocator family in the caller and repeated release is found.
"$BIN" analyze-export "$ROOT/tests/ownership_returned_wrapper_double_free_fixture.ndjson" --out "$TMP/ownership-return-wrapper" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.cwe | index("CWE-415")))] | length == 1' "$TMP/ownership-return-wrapper/findings.json" >/dev/null
# A wrapper that frees its pointer parameter exports a freed-parameter summary;
# the caller's post-call dereference is therefore recognized as a UAF candidate.
"$BIN" analyze-export "$ROOT/tests/ownership_free_wrapper_uaf_fixture.ndjson" --out "$TMP/ownership-free-wrapper" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.cwe | index("CWE-416")))] | length == 1' "$TMP/ownership-free-wrapper/findings.json" >/dev/null

# Contract-driven concurrency modeling: releasing a buffer before its configured
# async completion API is a candidate race/UAF; a dominating completion barrier
# suppresses the candidate.
"$BIN" analyze-export "$ROOT/tests/ownership_async_pending_fixture.ndjson" --out "$TMP/ownership-async-pending" >/dev/null
jq -e '[.findings[] | select(.category == "async_memory_lifetime" and (.cwe | index("CWE-362")))] | length == 1' "$TMP/ownership-async-pending/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/ownership_async_completed_fixture.ndjson" --out "$TMP/ownership-async-completed" >/dev/null
jq -e '[.findings[] | select(.category == "async_memory_lifetime")] | length == 0' "$TMP/ownership-async-completed/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/ownership_async_wrapper_pending_fixture.ndjson" --out "$TMP/ownership-async-wrapper-pending" >/dev/null
jq -e '[.findings[] | select(.category == "async_memory_lifetime" and (.cwe | index("CWE-362")))] | length == 1' "$TMP/ownership-async-wrapper-pending/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/ownership_async_wrapper_completed_fixture.ndjson" --out "$TMP/ownership-async-wrapper-completed" >/dev/null
jq -e '[.findings[] | select(.category == "async_memory_lifetime")] | length == 0' "$TMP/ownership-async-wrapper-completed/findings.json" >/dev/null

# Bounded pthread race analysis must report concurrent shared global writes.
"$BIN" analyze-export "$ROOT/tests/concurrency_race_fixture.ndjson" --out "$TMP/concurrency-race" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race" and .location.shared_object == "global:28672")] | length == 1' "$TMP/concurrency-race/findings.json" >/dev/null
# Thread-entry and creator call closures are followed transitively.
"$BIN" analyze-export "$ROOT/tests/concurrency_callgraph_fixture.ndjson" --out "$TMP/concurrency-callgraph" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 1' "$TMP/concurrency-callgraph/findings.json" >/dev/null
# An unlock in a disjoint CFG branch must not invalidate a dominating lock.
"$BIN" analyze-export "$ROOT/tests/concurrency_unrelated_unlock_branch_fixture.ndjson" --out "$TMP/concurrency-unrelated-unlock" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 0' "$TMP/concurrency-unrelated-unlock/findings.json" >/dev/null
# An unlock that can reach the access invalidates the must-lock proof.
"$BIN" analyze-export "$ROOT/tests/concurrency_reachable_unlock_branch_fixture.ndjson" --out "$TMP/concurrency-reachable-unlock" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 1' "$TMP/concurrency-reachable-unlock/findings.json" >/dev/null
# Windows CreateThread + an INFINITE WaitForSingleObject is a completion
# barrier, while a finite wait is not a guaranteed thread join.
"$BIN" analyze-export "$ROOT/tests/concurrency_windows_infinite_wait_fixture.ndjson" --out "$TMP/concurrency-win-infinite" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 0' "$TMP/concurrency-win-infinite/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/concurrency_windows_finite_wait_fixture.ndjson" --out "$TMP/concurrency-win-finite" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 1' "$TMP/concurrency-win-finite/findings.json" >/dev/null
# Atomic/atomic accesses are not data races, but a mixed atomic/plain access is.
"$BIN" analyze-export "$ROOT/tests/concurrency_atomic_safe_fixture.ndjson" --out "$TMP/concurrency-atomic-safe" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 0' "$TMP/concurrency-atomic-safe/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/concurrency_atomic_mixed_fixture.ndjson" --out "$TMP/concurrency-atomic-mixed" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 1' "$TMP/concurrency-atomic-mixed/findings.json" >/dev/null

# The same object protected by a common exclusive mutex in both contexts must
# not be reported as a data race candidate.
"$BIN" analyze-export "$ROOT/tests/concurrency_mutex_safe_fixture.ndjson" --out "$TMP/concurrency-mutex-safe" >/dev/null
jq -e '[.findings[] | select(.category == "concurrency_data_race")] | length == 0' "$TMP/concurrency-mutex-safe/findings.json" >/dev/null

# Ownership state must identify a repeated release of one abstract heap object.
"$BIN" analyze-export "$ROOT/tests/ownership_fixture.ndjson" --out "$TMP/ownership" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime")] | length == 1' "$TMP/ownership/findings.json" >/dev/null

# Lifetime findings require a feasible CFG path: mutually exclusive branches
# must not be reported as double-free or use-after-free.
"$BIN" analyze-export "$ROOT/tests/ownership_branch_fixture.ndjson" --out "$TMP/ownership-branches" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime")] | length == 0' "$TMP/ownership-branches/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/ownership_uaf_branch_fixture.ndjson" --out "$TMP/ownership-uaf-branches" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime")] | length == 0' "$TMP/ownership-uaf-branches/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/ownership_uaf_linear_fixture.ndjson" --out "$TMP/ownership-uaf-linear" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.title | contains("used after heap release")))] | length == 1' "$TMP/ownership-uaf-linear/findings.json" >/dev/null
# realloc may invalidate the old aliases on success; report stale-pointer use
# as a possible UAF, never as an unconditional release.
"$BIN" analyze-export "$ROOT/tests/ownership_realloc_stale_fixture.ndjson" --out "$TMP/ownership-realloc" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and ((.title | ascii_downcase | contains("stale realloc pointer"))))] | length == 1' "$TMP/ownership-realloc/findings.json" >/dev/null

# Ownership modelling distinguishes allocator families and API-specific release arguments.
"$BIN" analyze-export "$ROOT/tests/ownership_allocator_family_fixture.ndjson" --out "$TMP/ownership-families" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.title | contains("incompatible allocator family")))] | length == 1' "$TMP/ownership-families/findings.json" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.title | contains("used after heap release")))] | length == 2' "$TMP/ownership-families/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/ownership_return_family_fixture.ndjson" --out "$TMP/ownership-return-family" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.title | contains("incompatible allocator family")))] | length == 1' "$TMP/ownership-return-family/findings.json" >/dev/null
# Extended OS/kernel/EFI allocator families use API-specific release argument indexes.
"$BIN" analyze-export "$ROOT/tests/ownership_allocator_extended_fixture.ndjson" --out "$TMP/ownership-extended" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.title | contains("incompatible allocator family")))] | length == 3' "$TMP/ownership-extended/findings.json" >/dev/null
jq -e '[.findings[] | select(.category == "memory_lifetime" and (.title | contains("used after heap release")))] | length == 1' "$TMP/ownership-extended/findings.json" >/dev/null

# A single oversized NDJSON record is drained and rejected without an
# unbounded std::getline allocation.
printf '{"record":"' > "$TMP/oversized.ndjson"
head -c $((64 * 1024 * 1024 + 1024)) /dev/zero >> "$TMP/oversized.ndjson"
printf '\n' >> "$TMP/oversized.ndjson"
if "$BIN" analyze-export "$TMP/oversized.ndjson" --out "$TMP/oversized-out" >/dev/null 2>&1; then
  echo "analyze-export accepted an oversized NDJSON line" >&2
  exit 1
fi
grep -q 'NDJSON line exceeds 64 MiB' "$TMP/oversized-out/aura_failure.json"

# Tree scan continues after a component failure and skips non-ELF assets.
mkdir -p "$TMP/tree/bin" "$TMP/tree/usr/bin" "$TMP/tree/etc"
cp /bin/true "$TMP/tree/bin/dummy-elf"
cp /bin/true "$TMP/tree/usr/bin/second-elf"
printf 'config=true\n' > "$TMP/tree/etc/config"
if "$BIN" analyze-tree "$TMP/tree" --out "$TMP/tree/aura-output" --ghidra-headless "$TMP/no-such-ghidra" >/dev/null 2>&1; then
  echo "expected per-component failures when Ghidra path is invalid" >&2
  exit 1
fi
jq -e '.elf_count == 2 and .failed == 2 and (.components | length) == 2 and .non_elf_skipped >= 1' "$TMP/tree/aura-output/firmware_manifest.json" >/dev/null

# Call-return path predicates must be merged back into the caller before
# taint findings are materialized. A callee that returns only when env < 10
# cannot flow to a caller sink guarded by env > 20; the compatible env < 20
# variant remains a finding.
"$BIN" analyze-export "$ROOT/tests/interprocedural_return_path_contradiction_fixture.ndjson" --out "$TMP/return-path-contradiction" >/dev/null
jq -e '.findings | length == 0' "$TMP/return-path-contradiction/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/interprocedural_return_path_feasible_fixture.ndjson" --out "$TMP/return-path-feasible" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system" and ([.evidence[] | select(contains("Global interprocedural path-state:") and contains("across 1 call edge"))] | length == 1))] | length == 1' "$TMP/return-path-feasible/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/interprocedural_nested_return_path_contradiction_fixture.ndjson" --out "$TMP/nested-return-path-contradiction" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system")] | length == 0' "$TMP/nested-return-path-contradiction/findings.json" >/dev/null
"$BIN" analyze-export "$ROOT/tests/interprocedural_nested_return_path_feasible_fixture.ndjson" --out "$TMP/nested-return-path-feasible" >/dev/null
jq -e '[.findings[] | select(.category == "pcode_interprocedural_dataflow" and .location.api == "system" and ([.evidence[] | select(contains("across 2 call edge"))] | length == 1))] | length == 1' "$TMP/nested-return-path-feasible/findings.json" >/dev/null

# Runtime links must contain no Python interpreter/library.
if ldd "$BIN" | grep -qi python; then
  echo "native binary unexpectedly links Python" >&2
  exit 1
fi

echo "DRN-AURA native smoke tests passed"
