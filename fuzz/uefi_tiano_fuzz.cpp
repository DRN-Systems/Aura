#include "aura/uefi_tiano.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (!data || size < 5) return 0;
    const std::size_t payload_size = size - 4;
    const std::uint32_t expected = static_cast<std::uint32_t>(data[payload_size]) |
        (static_cast<std::uint32_t>(data[payload_size + 1]) << 8) |
        (static_cast<std::uint32_t>(data[payload_size + 2]) << 16) |
        (static_cast<std::uint32_t>(data[payload_size + 3]) << 24);
    // Keep fuzz allocation bounded independently from parser production caps.
    if (payload_size > 1024u * 1024u || expected == 0 || expected > 1024u * 1024u) return 0;
    std::vector<std::uint8_t> output;
    std::string algorithm, error;
    (void)aura::decompress_efi_tiano(data, payload_size, expected, output, algorithm, error);
    return 0;
}
