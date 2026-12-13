#include "aura/uefi_decoder_plugin.h"
#include <algorithm>
#include <cstring>

namespace {
int copy_decoder(const uint8_t* input,size_t input_size,uint8_t* output,
                 size_t output_capacity,size_t* output_size,
                 char* error,size_t error_capacity) {
    if(!output_size || (!input && input_size)) return AURA_UEFI_CODEC_ERROR;
    if(!output) { *output_size=input_size; return AURA_UEFI_CODEC_NEED_OUTPUT; }
    if(output_capacity<input_size) {
        if(error&&error_capacity) {
            constexpr char message[]="fixture plugin output buffer too small";
            const auto n=std::min(error_capacity,sizeof(message));
            std::memcpy(error,message,n);
        }
        return AURA_UEFI_CODEC_ERROR;
    }
    std::copy(input,input+input_size,output);
    *output_size=input_size;
    return AURA_UEFI_CODEC_OK;
}
const AuraUefiGuidedDecoderV1 decoders[] = {
    {sizeof(AuraUefiGuidedDecoderV1),"0123456789abcdef1032547698badcfe",copy_decoder}
};
const AuraUefiGuidedDecoderTableV1 table = {
    AURA_UEFI_GUIDED_CODEC_ABI_V1,
    sizeof(AuraUefiGuidedDecoderTableV1),
    sizeof(decoders)/sizeof(decoders[0]),
    decoders
};
}

extern "C" const AuraUefiGuidedDecoderTableV1* aura_uefi_guided_decoder_plugin_v1(void) {
    return &table;
}
