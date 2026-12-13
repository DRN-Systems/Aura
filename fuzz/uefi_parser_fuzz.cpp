#include "aura/uefi_parser.hpp"

#include <cstdint>
#include <cstddef>
#include <exception>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    try {
        // In-memory parse path intentionally disables extraction and filesystem I/O.
        // libFuzzer + ASan/UBSan exercise untrusted FV/FFS/section structures.
        (void)aura::inspect_uefi_buffer(data, size);
    } catch (const std::exception&) {
        // Malformed firmware inputs are expected to be rejected, not crash the fuzzer.
    } catch (...) {
        // Keep the harness exception-safe; sanitizers still report memory/UB defects.
    }
    return 0;
}
