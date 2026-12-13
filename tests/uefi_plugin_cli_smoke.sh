#!/usr/bin/env bash
set -euo pipefail
AURA="$1"
PLUGIN="$2"
FIXTURE_TEST="$3"
OVERRUN_PLUGIN="$4"
HANG_PLUGIN="$5"
OPEN_PLUGIN="$6"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT" /tmp/aura_uefi_parser_test; rm -f /tmp/aura_uefi_seccomp_sentinel' EXIT
AURA_KEEP_UEFI_FIXTURE=1 "$FIXTURE_TEST" >/dev/null
FIRMWARE=/tmp/aura_uefi_parser_test/custom_guid_plugin.bin
[ -s "$FIRMWARE" ]

# Happy path: a correct plugin can still decode in its restricted child.
set +e
"$AURA" analyze-uefi "$FIRMWARE" --out "$OUT/good" --uefi-decoder-plugin "$PLUGIN" >"$OUT/good.stdout" 2>"$OUT/good.stderr"
RC=$?
set -e
jq -e '.custom_guided_sections_decoded == 1 and .custom_guided_decoder_plugins_loaded == 1 and .pe32_modules == 1' "$OUT/good/uefi_inventory.json" >/dev/null
if grep -q 'Cannot load UEFI decoder plugin' "$OUT/good.stderr"; then cat "$OUT/good.stderr"; exit 1; fi

# A decoder overrun must fault only its child; the parent must write a partial report.
set +e
"$AURA" analyze-uefi "$FIRMWARE" --out "$OUT/overrun" --uefi-decoder-plugin "$OVERRUN_PLUGIN" >"$OUT/overrun.stdout" 2>"$OUT/overrun.stderr"
OVERRUN_RC=$?
set -e
jq -e '.analysis_status == "partial" and (.warnings | any(test("decoder plugin process terminated by signal")))' "$OUT/overrun/uefi_inventory.json" >/dev/null

# The per-plugin wall limit is configurable for deterministic timeout tests.
set +e
AURA_UEFI_PLUGIN_TIMEOUT_MS=250 "$AURA" analyze-uefi "$FIRMWARE" --out "$OUT/hang" --uefi-decoder-plugin "$HANG_PLUGIN" >"$OUT/hang.stdout" 2>"$OUT/hang.stderr"
HANG_RC=$?
set -e
jq -e '.analysis_status == "partial" and (.warnings | any(test("wall-clock limit and was terminated")))' "$OUT/hang/uefi_inventory.json" >/dev/null

# File mutation/access, network and exec must be denied inside the decoder process by seccomp.
printf 'preserve-me\n' >/tmp/aura_uefi_seccomp_sentinel
set +e
"$AURA" analyze-uefi "$FIRMWARE" --out "$OUT/open" --uefi-decoder-plugin "$OPEN_PLUGIN" >"$OUT/open.stdout" 2>"$OUT/open.stderr"
OPEN_RC=$?
set -e
jq -e '.analysis_status == "partial" and (.warnings | any(test("filesystem mutation/open, network and exec syscalls blocked by decoder seccomp policy")))' "$OUT/open/uefi_inventory.json" >/dev/null
[ -s /tmp/aura_uefi_seccomp_sentinel ]

printf 'PASS: UEFI decoder child isolation (happy path, guard-page overrun, timeout, seccomp filesystem denial; rc=%s/%s/%s/%s)\n' "$RC" "$OVERRUN_RC" "$HANG_RC" "$OPEN_RC"
