#include "aura/uefi_decoder_plugin.h"
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
extern char **environ;

#ifndef AURA_PLUGIN_MODE
#define AURA_PLUGIN_MODE 0
#endif

namespace {
int decode(const uint8_t* input, size_t input_size, uint8_t* output,
           size_t output_capacity, size_t* output_size,
           char* error, size_t error_capacity) {
    if (!output_size) return AURA_UEFI_CODEC_ERROR;
    if (!output) {
        *output_size = AURA_PLUGIN_MODE == 0 ? input_size : 1;
        return AURA_UEFI_CODEC_NEED_OUTPUT;
    }
#if AURA_PLUGIN_MODE == 1
    (void)input; (void)input_size; (void)output_capacity;
    output[0] = 0x41;
    output[1] = 0x42; // Must fault on the guard page in the isolated child.
    *output_size = 1;
    return AURA_UEFI_CODEC_OK;
#elif AURA_PLUGIN_MODE == 2
    (void)input; (void)input_size; (void)output; (void)output_capacity;
    for (;;) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#else
        __asm__ __volatile__("" ::: "memory");
#endif
    }
#elif AURA_PLUGIN_MODE == 3
    (void)input; (void)input_size; (void)output; (void)output_capacity;
    if (::unlink("/tmp/aura_uefi_seccomp_sentinel") == 0) {
        if (error && error_capacity) std::snprintf(error, error_capacity, "filesystem mutation was unexpectedly permitted");
        return AURA_UEFI_CODEC_ERROR;
    }
    if (errno != EPERM) {
        if (error && error_capacity) std::snprintf(error, error_capacity, "unlink failed for a reason other than seccomp EPERM: %d", errno);
        return AURA_UEFI_CODEC_ERROR;
    }
    const int fd = ::open("/etc/passwd", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ::close(fd);
        if (error && error_capacity) std::snprintf(error, error_capacity, "filesystem access was unexpectedly permitted");
        return AURA_UEFI_CODEC_ERROR;
    }
    if (errno != EPERM) {
        if (error && error_capacity) std::snprintf(error, error_capacity, "open failed for a reason other than seccomp EPERM: %d", errno);
        return AURA_UEFI_CODEC_ERROR;
    }
    const int network_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (network_fd >= 0) {
        ::close(network_fd);
        if (error && error_capacity) std::snprintf(error, error_capacity, "network socket was unexpectedly permitted");
        return AURA_UEFI_CODEC_ERROR;
    }
    if (errno != EPERM) {
        if (error && error_capacity) std::snprintf(error, error_capacity, "socket failed for a reason other than seccomp EPERM: %d", errno);
        return AURA_UEFI_CODEC_ERROR;
    }
    char executable[] = "/bin/true";
    char* arguments[] = {executable, nullptr};
    ::execve(executable, arguments, environ);
    if (errno != EPERM) {
        if (error && error_capacity) std::snprintf(error, error_capacity, "execve failed for a reason other than seccomp EPERM: %d", errno);
        return AURA_UEFI_CODEC_ERROR;
    }
    if (error && error_capacity) std::snprintf(error, error_capacity, "filesystem mutation/open, network and exec syscalls blocked by decoder seccomp policy");
    return AURA_UEFI_CODEC_ERROR;
#else
    if (output_capacity < input_size) return AURA_UEFI_CODEC_ERROR;
    if (input_size) std::memcpy(output, input, input_size);
    *output_size = input_size;
    return AURA_UEFI_CODEC_OK;
#endif
}

const AuraUefiGuidedDecoderV1 decoders[] = {
    {sizeof(AuraUefiGuidedDecoderV1), "0123456789abcdef1032547698badcfe", decode}
};
const AuraUefiGuidedDecoderTableV1 table = {
    AURA_UEFI_GUIDED_CODEC_ABI_V1,
    sizeof(AuraUefiGuidedDecoderTableV1),
    sizeof(decoders) / sizeof(decoders[0]),
    decoders
};
}

extern "C" const AuraUefiGuidedDecoderTableV1* aura_uefi_guided_decoder_plugin_v1(void) {
    return &table;
}
