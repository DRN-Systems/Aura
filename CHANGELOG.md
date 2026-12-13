# DRN-AURA 0.34.1 Native — 2026-12-06

## 0.34.1

- Replaced repeated per-query dominator recomputation with a cached per-function dominator index built using reverse-postorder immediate-dominator analysis.
- Added a bounded multi-core preprocessing pool for CFG dominator indexes, configurable with `--workers N|auto` and memory-aware by default.
- Replaced the hidden Ghidra project work directory `.ghidra-work` with the Ghidra-compatible `ghidra-work` path.
- Fixed `AURAExport.java` function counter scope in all bundled exporter copies so the script compiles and emits its final summary record.
- Kept the interprocedural data-flow fixed-point worklist serial and deterministic; full parallel worklist execution is intentionally deferred until shared-state convergence and deterministic merge semantics are implemented.
- Added smoke coverage for worker-option parsing and CFG-index preprocessing.

# DRN-AURA 0.34.0 Native — 2026-12-05

## 0.34.0

- Isolated UEFI guided-decoder callbacks in restricted Linux child processes; added seccomp syscall denials, closed inherited descriptors, CPU/address-space/core/file limits, a bounded per-callback wall timer, and a guard-page output buffer.
- Added adversarial plugin regressions for output overrun, infinite loop timeout, and file/network/exec syscall denial; parent process remains alive and emits a partial report.
- Extended Python project import handling for `importlib as alias`, `from importlib import import_module as alias`, and literal dynamic module calls; nonliteral dynamic import targets are counted as unresolved instead of silently ignored.
- Added cross-file script fixtures for aliased dynamic imports and unresolved runtime module names.
- Retained bounded context-sensitive interprocedural path contexts and thread/global race candidate analysis; reports keep unresolved callbacks and unsupported language constructs inconclusive.

## Interprocedural path-state and project script analysis

- Carries caller symbolic identities and cumulative predicates through nested direct and explicitly resolved indirect calls; caller continuation contexts are held until an executed internal call has a matching callee-return route.
- Added paired nested-call regressions: an infeasible cross-function predicate chain is rejected while a feasible positive control remains reportable.
- Added bounded cross-file script summary propagation for Python imports (including relative package imports), Lua `require`, and Shell `source`/dot includes. Module keys are language-aware; fixed-point summaries propagate sink and return effects over explicit project edges.
- Added Python three-module and relative-package fixtures, plus separate Lua and Shell cross-file wrapper-chain fixtures.

## Ownership and UEFI extension points

- Preserves freed-parameter and asynchronous retain/completion effects through wrapper boundaries where pointer identities are rebound to caller heap objects.
- Added regression coverage for wrapper-to-caller use-after-free, returned-object double-free, async pending-buffer release, and completion-barrier suppression.
- Added a versioned native decoder-plugin ABI for vendor-specific PI GUID-defined sections. The loader validates ABI metadata and GUID registration, enforces output/decompression budgets, and recursively parses returned PI section streams.
- Added plugin lifecycle documentation and an end-to-end `dlopen` → GUID decode → nested PE32 inventory regression.

## Explicit scope

- Native Shell/Lua/Python AST parsing remains a bounded grammar subset; unsupported syntax is retained as opaque and unresolved imports are surfaced. This is not full language conformance or runtime execution.
- The interprocedural path state is bounded by context/worklist/SMT budgets and depends on exported call-target and return evidence. Unknown indirect targets and unsupported predicates are not guessed.
- Vendor GUID codecs still require an actual vendor codec or a correctly reverse-engineered implementation; native decoder plugins are trusted code and are not sandboxed.

---

# DRN-AURA 0.31.0 Native — 2026-12-05

## Firmware compression and parser hardening

- Added PI `EFI_SECTION_COMPRESSION` type-1 / `PI_STD` decompression using the EFI-standard PBIT=4 Huffman/LZSS variant.
- Validates the nested EDK2 `CompSize` and `OrigSize` envelope against section bounds and PI `UncompressedLength`; parser does not treat Tiano PBIT=5 as the PI standard path.
- Added an independently selectable Tiano PBIT=5 decoder variant and a dedicated libFuzzer target for the EFI/Tiano decompressor.
- Applies a shared 512 MiB firmware-wide live decompression budget across nested EFI/Tiano and EDK2 LZMA layers, alongside 256 MiB per-section output and 64 MiB LZMA dictionary limits.
- TE normalization and nested FV/FFS section recursion remain bounded by per-module and depth limits.

## Ownership and interprocedural evidence

- Added allocator-family summaries for common C, C++, kernel, devm, DMA, mmap, SQLite, GLib and selected custom allocators.
- Added API-specific pointer argument positions for `devm_kfree` and `dma_free_coherent`.
- Carries known allocator-family metadata through pointer-return summaries and reports incompatible release families (CWE-762) conservatively.
- Preserves caller-to-callee callsite addresses as interprocedural route evidence for source-to-sink findings.

## Script parser and regression coverage

- Expanded the native bounded AST front-end with multiline logical statements, explicit continuation, nested list/dictionary/table expressions, and tighter opaque-syntax accounting for Shell, Lua and Python.
- Added allocator mismatch, DMA/devm release position, cross-function pointer-return ownership, malformed compression envelope, EFI/Tiano dialect and decompression parser fuzz regressions.
- Existing field-sensitive heap, path-filtered lifetime, large NDJSON, SARIF and CycloneDX regressions remain enabled.

## Explicit scope

- Script AST remains a bounded grammar subset; it is not full language conformance or a type/scope-aware whole-program script analyzer.
- Interprocedural taint carries per-function feasible path segments and call-edge evidence; it does not merge every predicate into a single whole-program symbolic state.
- EFI/Tiano parsing is bounded static decompression, not firmware execution. Unknown processing-required GUID decoders remain unresolved.

---

# DRN-AURA 0.28.0 Native — 2026-12-05

- Added bounded field-sensitive may-points-to and heap-field slots, including pointer arithmetic, pointer values stored in heap fields, and conservative alias joins.
- Added interprocedural pointer-return, pointer-write/memory-effect and bounded ownership summaries for modeled allocator/release APIs.
- Strengthened interprocedural taint with per-function CFG path-feasibility checks and conservative handling of unsupported/unknown predicates.
- Added bounded native AST construction for Shell, Lua and Python statement/expression subsets; unsupported grammar is explicitly counted as opaque rather than silently accepted.
- Added TE-to-PE normalization and Ghidra handoff for supported TE machine types.
- Added EDK2 LZMA GUID-defined section decompression with output/dictionary/depth limits and recursive nested-section inspection. EFI/Tiano compression type 1 remains separately and explicitly unsupported.
- Replaced unbounded NDJSON line ingestion with a buffered 64 MiB capped reader; oversized lines are drained and rejected without unbounded allocation.
- Added aggregate caps for functions, basic blocks, exported P-code, taint/pointer keys, path checks, SMT queries and findings.
- Disabled the default Ghidra wall-clock deadline (`--timeout 0`); Ctrl-C/SIGTERM terminates the child process group. Explicit timeout remains configurable.
- Added field-sensitive adjacent-field, pointer-return, double-release, oversized-NDJSON, zero-SMT-budget, TE normalization and LZMA nested-section regression coverage.
- GCC Release `-Werror`: 7/7 tests passed. Clang 17 ASan/UBSan/LeakSanitizer: 7/7 passed including 212,097 P-code stress. UEFI and script libFuzzer: 10,000 runs each, no crash.

## Known implementation boundaries

- Pointer/heap and ownership models are bounded abstract interpretations; they are not complete whole-program alias or lifetime proofs.
- Path-sensitive taint checks CFG segments and connects them with interprocedural summaries; a single complete path-predicate state is not propagated through every call and return.
- Symbolic reasoning is bounded CFG/path feasibility, not unrestricted whole-program symbolic execution.
- Shell/Lua/Python front-end is a bounded native AST subset, not full language conformance/type/scope/interprocedural analysis.
- EDK2 LZMA GUID-defined sections are supported when liblzma is available; EFI/Tiano standard compression type 1 and unknown processing-required GUID decoders are not.
- Real Kali/Ghidra and representative firmware integration must be validated by the user in their local environment.

---

# DRN-AURA 0.26.0 Native — 2026-12-05

- Added SARIF 2.1.0 output for native binary and script findings, preserving CWE tags, severity, confidence/review metadata, function/address context, and script line locations.
- Added CycloneDX 1.6 firmware artifact BOM generation with SHA-256 hashes for discovered binaries, scripts, UEFI images, and extracted modules where the inventory provides them.
- BOM entries are file artifacts; package names and versions are not inferred from arbitrary firmware files. Incomplete/failed component scans produce an incomplete composition.
- Hardened JSON, SARIF and BOM output writes with unique temporary files, restrictive file permissions, fsync, and atomic rename.
- Added regression tests for SARIF native/script records, line locations, CycloneDX hashes, extracted UEFI module inclusion, and path traversal rejection.
- Improved script taint precision: simple assignment overwrites clear stale labels, RHS propagation is preserved, quoted string literals/comments are not treated as variable references, and shell double-quoted expansions/Python f-strings remain supported.
- Added SARIF run-level analysis completeness metadata so partial native analyses are not silently represented as clean runs.

# Changelog

## 0.25.0-native — 2026-12-05

- Preserved the C++20-only runtime design; no Python runtime or package dependency is used by the native CLI.
- Ghidra export uses schema-v3 NDJSON with one P-code operation per record; C++ consumes it incrementally.
- Added strict import-log and NDJSON structure checks to prevent exit-code-zero/import-failed false success.
- Added bounded process lifecycle handling, timeout termination, disk-write checks and spool cleanup.
- Added stronger ELF header validation, target SHA-256 and Ghidra environment diagnostics.
- Added recursive firmware inventory for ELF, PE/COFF, Shell/Lua/Python scripts, UEFI FV images and FMP capsule candidates.
- Added per-component failure isolation and output-tree exclusion to firmware-tree analysis.
- Added bounded Shell/Lua/Python lexical triage with assignment-taint heuristics, credential redaction and oversized-line protection.
- Added bounded CFG path reachability, repeated-predicate contradiction checks and optional runtime-loaded Z3 bit-vector path feasibility.
- Added explicit Ghidra indirect-call candidate propagation for every exported reference target; unknown targets remain unresolved.
- Added UEFI FV/FFS1/FFS2/FFS3 recognition, FV header checksum validation, bounded FFS/section traversal, PE32/TE inventory and uncompressed module extraction.
- Added FMP capsule header, payload count and relative offset validation.
- Added selected SPI Flash write/erase/protection/verification API callsite inventory in native binary analysis.
- Added tests with assertions enabled in Release builds.
- Added script analyzer bounded-line regression and secret-redaction regression.
- Added Clang libFuzzer targets for UEFI parsing and script triage; 10,000-run campaigns completed for each target without sanitizer crashes in the recorded run.
- Reproduced the 212,097-operation NDJSON streaming stress test.

## Known implementation boundaries

- CFG/SMT path reasoning is bounded and supports a subset of High-P-code expressions; this is not whole-program symbolic execution.
- Script analysis is lexical and heuristic; no complete Shell/Lua/Python AST, type or interprocedural engine is claimed.
- TE sections are inventoried but not converted/decompiled; compressed and processing-required GUID-defined UEFI sections are reported, not decoded.
- UEFI PE32 modules are handed to Ghidra; actual loader support depends on the installed Ghidra version and processor modules.
- SPI Flash checks are static software callsite analysis only; no physical bus monitor is part of AURA.
- Parser fuzzing is not execution-based firmware fuzzing.

## 0.25.0-native validation refresh — 2026-12-05

- Release CTest: 6/6 passed with assertions enabled.
- Clang ASan/UBSan CTest: 6/6 passed with leak detection enabled.
- GCC `-Werror` Release build: completed; CTest 6/6 passed.
- UEFI parser libFuzzer: 10,000 runs completed without crash/sanitizer finding.
- Script analyzer libFuzzer: 10,000 runs completed without crash/sanitizer finding.
- Added explicit FFS1 acceptance, malformed FMP relative-offset rejection, credential value redaction for quoted values containing spaces, and bounded oversized-script-line regressions.
