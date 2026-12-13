#ifndef AURA_UEFI_DECODER_PLUGIN_H
#define AURA_UEFI_DECODER_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AURA_UEFI_GUIDED_CODEC_ABI_V1 1u
#define AURA_UEFI_CODEC_OK 0
#define AURA_UEFI_CODEC_NEED_OUTPUT 1
#define AURA_UEFI_CODEC_ERROR (-1)

/*
 * GUID bytes are represented as 32 lowercase hexadecimal characters in the
 * exact on-disk byte order (not the mixed-endian display form).
 *
 * Decoder protocol:
 *   1) Call with output == NULL and output_capacity == 0. The decoder must
 *      set *output_size and return AURA_UEFI_CODEC_NEED_OUTPUT.
 *   2) AURA validates the requested size against its decompression budgets,
 *      allocates the output, then calls again with that buffer.
 *   3) The decoder must set *output_size to the exact bytes written and return
 *      AURA_UEFI_CODEC_OK. The output must be a PI section stream.
 *
 * The callback must not retain input/output pointers after returning and must
 * not throw exceptions across this C ABI. The host invokes callbacks within a
 * guarded exception boundary, but native plugins are trusted code.
 */
typedef int (*AuraUefiGuidedDecodeFnV1)(
    const uint8_t *input, size_t input_size,
    uint8_t *output, size_t output_capacity, size_t *output_size,
    char *error_message, size_t error_capacity);

typedef struct AuraUefiGuidedDecoderV1 {
    uint32_t struct_size;
    const char *guid_hex;
    AuraUefiGuidedDecodeFnV1 decode;
} AuraUefiGuidedDecoderV1;

typedef struct AuraUefiGuidedDecoderTableV1 {
    uint32_t abi_version;
    uint32_t struct_size;
    size_t decoder_count;
    const AuraUefiGuidedDecoderV1 *decoders;
} AuraUefiGuidedDecoderTableV1;

typedef const AuraUefiGuidedDecoderTableV1 *(*AuraUefiGuidedPluginEntryV1)(void);

/* Required exported symbol: aura_uefi_guided_decoder_plugin_v1 */

#ifdef __cplusplus
}
#endif
#endif
