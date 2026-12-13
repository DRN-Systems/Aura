# UEFI GUID-defined section decoder plugins (ABI V1)

AURA can load explicitly selected native shared objects for vendor-specific PI GUID-defined sections whose `PROCESSING_REQUIRED` data encoding is not built into the core parser. The plugin's ABI table is inspected in the parent process, but decoder callbacks are **never called in-process** on Linux.

## Invocation

```bash
./bin/aura analyze-uefi firmware.bin \
  --uefi-decoder-plugin ./vendor_codec.so \
  --out ./aura-results/firmware
```

The option is repeatable. The core parser continues to handle built-in formats itself. A plugin cannot override a built-in GUID, and duplicate GUID registrations are rejected.

## ABI

Include `aura/uefi_decoder_plugin.h`. Export the symbol:

```c
const AuraUefiGuidedDecoderTableV1 *aura_uefi_guided_decoder_plugin_v1(void);
```

The returned table must use `AURA_UEFI_GUIDED_CODEC_ABI_V1`. Each decoder entry supplies a `guid_hex` and callback. GUIDs are exactly 32 lowercase hexadecimal characters in on-disk byte order, not the conventional mixed-endian GUID display string.

The decoder is called twice in separate restricted child processes. First, `output == NULL` and `output_capacity == 0`; it must set the exact required output size and return `AURA_UEFI_CODEC_NEED_OUTPUT`. AURA checks the section and firmware-wide decompression budgets before allocating. Then the callback is called again with a guarded output buffer; it must return `AURA_UEFI_CODEC_OK` and set the exact number of bytes written. The output must be a PI section stream which AURA parses recursively.

## Child-process restrictions

On Linux, each callback runs after `fork()` in a separate process. The parent does not expose its open firmware/report/log descriptors to the callback child. The child receives these limits:

- 35-second default wall-clock deadline per callback. Set `AURA_UEFI_PLUGIN_TIMEOUT_MS` to 100–120000 milliseconds to override it.
- 30-second CPU resource limit and 2 GiB address-space limit.
- Core dumps and file growth disabled.
- Linux seccomp policy denies file opens, sockets/network connection, process creation, `exec`, ptrace, mount, BPF/perf and selected process-memory syscalls.
- The output mapping ends immediately before a `PROT_NONE` guard page, so an overrun at the end of the advertised buffer faults the child rather than the AURA parent.
- Child crashes, signals, denied operations, malformed status records and timeouts become parser warnings; they do not crash the parent analysis process.

The plugin ABI is not a complete hostile-code sandbox. A native plugin can still consume its allowed CPU/memory budget, return crafted data, or exploit an unfiltered kernel interface. Only load codecs from a source you trust and review. Non-Linux builds refuse to execute native decoder callbacks rather than falling back to in-process execution. The seccomp profile is deliberately fail-closed: if it cannot be installed, the callback is not invoked.

## Reporting

`uefi_inventory.json` records the number of custom guided sections decoded and lists unresolved/failed GUID sections. A successful plugin decode means only that the codec returned a bounded PI section stream which the parser accepted; it does not prove the decoded PE/TE image is valid, trusted, or safe to execute.

A vendor GUID still requires a correct vendor codec or a correctly reverse-engineered implementation. There is no generic way to decode an unknown proprietary compression or transformation format.

## Minimal plugin skeleton

```c
#include <aura/uefi_decoder_plugin.h>
#include <string.h>

static int decode_vendor(const uint8_t *input, size_t input_size,
                         uint8_t *output, size_t output_capacity,
                         size_t *output_size, char *error, size_t error_capacity) {
    size_t required = 0;
    /* Parse and validate the vendor header here. Compute required exactly. */
    if (!input || input_size < 4 || !output_size) {
        if (error && error_capacity) { strncpy(error, "invalid vendor section", error_capacity - 1); error[error_capacity - 1] = '\0'; }
        return AURA_UEFI_CODEC_ERROR;
    }
    required = input_size - 4; /* Example only; replace with the actual codec. */
    if (!output) {
        *output_size = required;
        return AURA_UEFI_CODEC_NEED_OUTPUT;
    }
    if (output_capacity < required) return AURA_UEFI_CODEC_ERROR;
    /* Decode into output and set exact bytes written. */
    *output_size = 0;
    return AURA_UEFI_CODEC_ERROR; /* Not a working codec until implemented. */
}

static const AuraUefiGuidedDecoderV1 decoders[] = {
    { sizeof(AuraUefiGuidedDecoderV1), "00112233445566778899aabbccddeeff", decode_vendor }
};
static const AuraUefiGuidedDecoderTableV1 table = {
    AURA_UEFI_GUIDED_CODEC_ABI_V1,
    sizeof(AuraUefiGuidedDecoderTableV1),
    sizeof(decoders) / sizeof(decoders[0]),
    decoders
};
const AuraUefiGuidedDecoderTableV1 *aura_uefi_guided_decoder_plugin_v1(void) { return &table; }
```

Build as a shared library, for example `cc -fPIC -shared -Iinclude vendor_codec.c -o vendor_codec.so`. The sample callback deliberately returns an error on the decode pass; replace it with the vendor-specified codec and add independent format-specific tests before use.
