# DRN-AURA 0.34.1 Native — Engineering Build

DRN-AURA 0.34.1 Native is a C++20 firmware and binary analysis engine. The main application, NDJSON reader, data-flow engine, CFG/path reasoning, script triage, UEFI parser, and reporting pipeline do not use a Python runtime or Python package.

> **Ghidra integration:** Ghidra's program/decompiler API is Java-based. The package therefore includes `AURAExport.java` as a small Ghidra exporter. This is not a Python component. Real Ghidra import/decompilation must be validated against the Ghidra/JDK installation used by the analyst.

## Build and runtime requirements

Kali/Debian:

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libjson-c-dev libssl-dev liblzma-dev
```

Runtime: `libjson-c5`, OpenSSL runtime libraries and the system zlib dependencies. The UEFI parser can optionally use `liblzma5`, `zlib1g` and `libbrotli1` for EDK2 LZMA, gzip/zlib and Brotli GUID-defined sections. Their corresponding development packages must be present at build time (`liblzma-dev`, `zlib1g-dev`, `libbrotli-dev`); otherwise the corresponding codec remains inventoried but undecoded. CRC32 guided sections are verified by the native implementation and do not need an external codec library. Z3 (`libz3.so.4` or `libz3.so`) is dynamically loaded for optional SMT path checking; the application still runs without it and reports solver availability accurately.

Ghidra-backed analysis additionally requires `support/analyzeHeadless` and a compatible full JDK (`java` and `javac`).

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

The ready-to-run package includes `bin/aura` for Linux x86-64. No Python or pip installation is needed.

```bash
./bin/aura --version
./bin/aura --help
```

## Commands

### Identify an input

```bash
./bin/aura identify /path/to/file
```

### Analyze ELF

```bash
./bin/aura analyze-elf /path/to/program \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --java-home /usr/lib/jvm/java-25-openjdk-amd64 \
  --out "$HOME/aura-results/program"
```

`analyze-elf` deliberately accepts ELF only. PE/COFF is routed through `analyze-binary`.

### Analyze PE/COFF or ELF

```bash
./bin/aura analyze-binary /path/to/image.exe \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --out "$HOME/aura-results/image"
```

### Analyze an extracted firmware tree

```bash
./bin/aura analyze-tree /path/to/extracted-firmware \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --java-home /usr/lib/jvm/java-25-openjdk-amd64 \
  --out "$HOME/aura-results/firmware"
```

Parallel CFG dominator-index preprocessing can be bounded with `--workers N` or selected automatically with `--workers auto` (the default). The worker pool builds immutable per-function CFG dominator indexes in parallel. The interprocedural data-flow fixed-point worklist remains deterministic and serial in this release because it updates shared caller/callee summaries; it is not yet a fully parallel solver.

The tree scanner discovers ELF and PE/COFF binaries, supported Shell/Lua/Python scripts, and UEFI/FMP candidate images. Before script triage it builds a bounded project index linking Python imports (including relative package imports), Lua `require`, and Shell `source`/`.` inclusions. It propagates function parameter-to-sink and return summaries across these explicit module edges; unresolved imports are recorded instead of guessed. Component failures are recorded individually and do not stop the remaining components. The output directory is excluded from recursive input discovery.

### Analyze a UEFI image or capsule

```bash
./bin/aura analyze-uefi /path/to/firmware.fd \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --out "$HOME/aura-results/uefi"
```

The UEFI parser inventories firmware volumes, FFS files, sections and FMP capsules. It validates supported FFS filesystem GUIDs, checks FV header checksums, and extracts PE32/TE image sections with strict bounds checks. TE images are normalized to PE32/PE32+ headers and the normalized modules are sent to Ghidra; the original TE image is preserved. PI `EFI_SECTION_COMPRESSION` type 1 is decoded with the EFI-standard PBIT=4 variant after validating both the PI `UncompressedLength` and the nested EDK2 `CompSize`/`OrigSize` envelope. The Tiano PBIT=5 variant is separately exposed and is not substituted for PI_STD. EDK2 LZMA GUID-defined sections are decoded when liblzma is available. Nested decompression shares a firmware-wide live-memory budget, and nested section streams are recursively inspected. Unknown processing-required GUIDs remain unresolved and are reported.

### Analyze an existing Ghidra NDJSON export

```bash
./bin/aura analyze-export /path/to/ghidra_export.ndjson \
  --out "$HOME/aura-results/export"
```

## Current native analysis engines

### Binary / High-P-code

- Streamed Ghidra High-P-code NDJSON (one P-code operation per record).
- Per-function spool processing to bound memory.
- Modeled source/sink contracts and taint propagation through supported P-code operations.
- Interprocedural argument, pointer-return, pointer-write and memory-effect summaries.
- Field-sensitive bounded may-points-to and heap slots (abstract object + byte offset), with bounded pointer arithmetic, pointer values stored in fields, and alias propagation through supported P-code operations.
- Conservative ownership/lifetime state for modeled allocators and release APIs, including candidate double-release and use-after-release evidence.
- Allocation-family compatibility checks for C/C++ heaps, kernel heap/page/slab families, devm, DMA coherent/pool, mmap, ioremap, SQLite, GLib, Windows heap/local/global allocation and EFI pool/page APIs. API-specific release argument positions (for example `devm_kfree(dev, ptr)`, `kmem_cache_free(cache, ptr)`, `HeapFree(heap, flags, ptr)` and `dma_free_coherent(dev, size, cpu_addr, dma_addr)`) are modeled.
- Pointer-return summaries carry bounded allocator-family ownership metadata to callers. `realloc`/`reallocarray`/`g_realloc` invalidate old aliases on the success outcome while preserving the failure outcome as uncertainty, so stale uses and releases are reported as possible rather than definite. This remains an abstract model; unrecognized custom allocators and concurrent ownership transfers remain unresolved.
- Multiple indirect-call candidates only when Ghidra supplies explicit references; unknown indirect targets are not guessed.
- Selected security-sensitive API checks and SPI Flash mutation callsite inventory.
- CFG reachability and path-sensitive source-to-sink filtering use a cumulative caller-to-callee symbolic state. Formal parameters are mapped to caller symbolic identities, and branch predicates plus SMT clauses are carried through nested helper calls; call-edge addresses and path predicates are retained as evidence.
- Optional dynamically loaded Z3 bit-vector constraints for supported P-code expressions, with a 100 ms per-query timeout and global query budget. Solver results are tri-state (`SAT`, `UNSAT`, `UNKNOWN`); unsupported operations, exhausted budgets or solver uncertainty preserve the path conservatively.

Symbolic reasoning is bounded CFG/path feasibility, not unrestricted whole-program symbolic execution. The shared path state maps formal parameters to caller symbolic identities, carries branch predicates through nested direct and explicitly resolved indirect calls, and defers caller continuation states until an executed internal call has a matching callee-return route. Contradictory nested paths and feasible positive controls are regression-tested. Call patterns without exported target/return evidence, unsupported predicates, recursion beyond the context budget, and concurrent execution remain conservative/inconclusive rather than being guessed safe.

### Script triage

- Native Shell, Lua and Python file discovery; no Python runtime is required.
- A native bounded AST front-end builds statement, call, member/index, unary and binary expression nodes for supported grammar constructs.
- AST-based call/assignment taint checks cover selected input-to-execution patterns, shell expansions, Lua calls and Python f-strings. Bounded function summaries track which formal parameters can reach execution sinks or return taint. `analyze-tree` builds an explicit project/module index and propagates these summaries across Python imports (including relative package imports), Lua `require` aliases, and Shell `source`/dot includes. A bounded fixed point carries effects through cross-file helper chains; language-specific module keys prevent same-stem files in different languages from colliding.
- Unsupported or malformed constructs are retained as opaque nodes and counted; reports expose parser schema, AST counts and unsupported coverage.
- Checks for selected unsafe deserialization, TLS verification settings, archive extraction, permissive file modes, remote-content-to-shell patterns and credential-like assignments.
- Credential-like values are redacted in reports.

The parser joins bracketed and explicit-continuation logical statements (including Python parenthesized expressions and Shell line continuations), represents lists/dictionaries/tables and nested calls/indexes, and preserves unsupported syntax as opaque nodes. Per-file and project summaries are bounded to 4,096 functions per file, 20,000 statements per function, 100,000 total statements, 10,000 indexed files, 128 MiB aggregate script input and 16 project fixed-point rounds. Relative Python package imports resolve from the importing module package. This remains a bounded native grammar subset, not full Bash/POSIX shell, Lua or Python language conformance; complete type inference, dynamic import execution, reflection/metaprogramming and arbitrary runtime-generated module names are not evaluated. Opaque syntax and unresolved imports are exposed in the report and must not be treated as safe.

### UEFI / firmware containers

- UEFI Firmware Volume and FFS1/FFS2/FFS3 filesystem recognition.
- FV header checksum validation.
- FFS and section bounds validation.
- PE32 and TE extraction with TE-to-PE normalization for Ghidra handoff.
- FMP capsule header and payload offset validation.
- PI `EFI_SECTION_COMPRESSION` type 1 / `PI_STD` decoding using the EFI-standard PBIT=4 variant; validates the section's `UncompressedLength` against the EDK2 stream's `CompSize`/`OrigSize` envelope before decoding.
- Bounded Tiano PBIT=5 decoder variant exposed separately; PI compression type 1 intentionally uses EFI PBIT=4 per the PI/EDK2 build path.
- EDK2 LZMA GUID-defined section decoding (liblzma; 64 MiB dictionary cap).
- CRC32 GUID-defined sections are verified before their nested payload is parsed.
- gzip and zlib GUID-defined sections are decoded when zlib support is detected at build time.
- Brotli GUID-defined sections are decoded when libbrotlidec support is detected at build time.
- All nested decompression shares a 512 MiB firmware-wide live-memory budget, with a 256 MiB per-section output cap and nesting-depth cap.
- Unknown processing-required vendor GUID sections can be handled by an explicitly loaded native decoder plugin. The ABI is versioned, GUID registrations and struct sizes are validated, output size is queried before allocation, and the shared decompression budgets are enforced. On Linux, plugin callbacks execute in restricted child processes with seccomp syscall denial, CPU/address-space/wall-clock limits, closed inherited descriptors and guard-page output buffers; crashing, looping, attempting file access or overrunning the advertised output is contained to the child and reported. This is process isolation, not a complete hostile-code sandbox. Unknown proprietary GUIDs still require the correct vendor codec or a correctly reverse-engineered implementation. See `docs/UEFI_GUIDED_DECODER_PLUGINS.md`. Unresolved GUIDs are never silently treated as decoded.

### UEFI decoder plugin isolation (0.34.0)

- Native guided-section decoder callbacks run in separate Linux child processes; non-Linux refuses native plugin callback execution.
- Per-callback wall limit defaults to 35 seconds and can be set with `AURA_UEFI_PLUGIN_TIMEOUT_MS` (100–120000 ms).
- The child receives CPU, address-space, core/file, descriptor and Linux seccomp restrictions. A guard page immediately follows the advertised output buffer.
- Regression plugins deliberately overrun, loop forever and attempt to open `/etc/passwd`; the parent continues and records a partial UEFI report.
- This contains common plugin faults and blocks selected syscalls; it is not a complete security sandbox for hostile native code.

### SPI Flash static analysis

AURA inventories selected SPI Flash write/erase/protection/verification API callsites found in analyzed binaries and can trace selected tainted inputs to modeled sinks. This is software-level static evidence only. It does not electrically observe a physical SPI bus or independently prove the contents of a live Flash chip.

## Reliability and safety behavior

- Ghidra import failure is not treated as success merely because the process exit code is zero.
- Export schema, record type, function boundaries and final counters are validated.
- P-code and NDJSON are streamed/spooled rather than loaded as one monolithic document; a single NDJSON line is capped at 64 MiB and oversized lines are drained without unbounded allocation.
- Ghidra has no wall-clock deadline by default (`--timeout 0`); Ctrl-C/SIGTERM terminates the child process group. An explicit `--timeout 1..604800` can be supplied when desired.
- Per-component failures are isolated in firmware-tree scans.
- Hard ceilings cap function/basic-block/P-code inventory, pointer/taint keys, findings, CFG checks, SMT queries, worklist visits, decompressed section size and aggregate live decompression memory; exceeding a ceiling is reported as partial/inconclusive rather than silently skipped.
- Output writes are atomic where applicable and failures are surfaced.
- Target SHA-256, tool version, analysis status and warnings are recorded.
- No target firmware or binary is executed by the static analyzer.

## Resource and timeout policy

The default `--timeout` is `0`, meaning no wall-clock deadline for Ghidra. Use Ctrl-C to stop an analysis; the native analysis loops stop at safe checkpoints, while an active Ghidra child process group receives SIGTERM and escalates to SIGKILL if necessary. `--timeout SEC` accepts `1..604800` when an explicit deadline is required. This avoids AURA's own fixed timeout terminating large jobs, but cannot prevent an operating-system OOM kill, external supervisor timeout, or an internally stalled third-party Ghidra process.

Current principal hard limits are: 500,000 functions; 2,000,000 total basic blocks (maximum 200,000 per function); 10,000,000 total exported P-code operations (maximum 5,000,000 per function); 64 MiB per NDJSON line; 500,000 taint-value keys; 250,000 pointer keys per function; 2,000,000 interprocedural worklist steps; 50,000,000 P-code operation visits; 25,000 findings; 100,000 CFG path checks; and 512 SMT queries per run. Limits are safety controls, not promises that every input under the ceiling will fit any machine's RAM or finish in fixed time.

## Standards-based exports

- Every native binary analysis emits `findings.sarif` in SARIF 2.1.0. Script analysis emits `script_findings.sarif`, preserving source line numbers, rule IDs, CWE tags, evidence, and review status.
- `analyze-tree` emits `bom.cdx.json` in CycloneDX 1.6. Entries are file-artifact components with SHA-256 hashes and relative-path properties. The BOM deliberately does not invent package names or versions from arbitrary firmware files; its composition is marked incomplete when manifest components failed or were partial.
- JSON/SARIF/BOM writes use unique temporary files, flush file data, and atomically replace the destination. Output files are created with owner-only permissions by default.

## Reports

Depending on the command, output includes:

- `findings.json`, `findings.sarif`, and `report.md` — static findings and evidence.
- `analysis_summary.json` — coverage, counts, analysis status and warnings.
- `api_inventory.json` — navigation inventory; API presence alone is not a vulnerability.
- `ghidra.log`, `ghidra_environment.json`, `ghidra_export.ndjson` — Ghidra diagnostics and streamed export.
- `firmware_manifest.json` — per-component firmware-tree result.
- `bom.cdx.json` — CycloneDX 1.6 hashed firmware artifact inventory.
- `script_findings.sarif` — per-script SARIF export with line-level locations.
- `uefi_inventory.json` — FV/FFS/PE32/TE/FMP inventory and extraction states.
- `script_findings.json` — per-script triage results.
- `aura_failure.json` — failure stage and error details when available.

An analysis marked `partial`, `inconclusive`, `unavailable`, or `unknown` must not be interpreted as a clean result. Absence of findings is not proof that a target is vulnerability-free.

## Test and hardening

Release regression tests:

```bash
ctest --test-dir build --output-on-failure
```

AddressSanitizer/UndefinedBehaviorSanitizer:

```bash
CC=clang CXX=clang++ cmake -S . -B build-asan \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON -DAURA_ENABLE_SANITIZERS=ON
cmake --build build-asan --parallel 2
ctest --test-dir build-asan --output-on-failure
```

LibFuzzer parser campaigns (Clang):

```bash
CC=clang CXX=clang++ cmake -S . -B build-fuzz \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=OFF -DAURA_BUILD_FUZZ_TARGETS=ON
cmake --build build-fuzz --target aura_uefi_parser_fuzz aura_script_analyzer_fuzz --parallel 2
./build-fuzz/aura_uefi_parser_fuzz fuzz-corpus -runs=10000 -max_len=262144 -timeout=2
./build-fuzz/aura_script_analyzer_fuzz fuzz-corpus-script -runs=10000 -max_len=1048576 -timeout=2
```

These fuzz targets exercise AURA's UEFI parser and script-triage parser. They are not a substitute for execution-based fuzzing of a specific firmware target in an emulator or on dedicated test hardware.

## Validation boundary

This is an engineering build, not a blanket claim of complete vulnerability coverage or universal firmware compatibility. PI `EFI_SECTION_COMPRESSION` type 1 / `PI_STD` is decoded with EFI PBIT=4; Tiano PBIT=5 is exposed as a separate decoder variant. Real Ghidra import/decompilation must still be validated with the analyst's actual Ghidra/JDK and representative firmware corpus. Unknown processing-required GUID decoders, full-language AST conformance, whole-program predicate merging across every interprocedural boundary, unrestricted symbolic execution, and execution-based firmware fuzzing remain outside this release. Findings need independent reachability and impact confirmation before being called confirmed vulnerabilities.
