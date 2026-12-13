#include "aura/script_analyzer.hpp"

#include <cstdint>
#include <cstddef>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 16u * 1024u * 1024u) return 0;
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    const auto result = aura::analyze_script_buffer("fuzz_input.py", input);
    if (result.report) json_object_put(result.report);
    return 0;
}
