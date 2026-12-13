#pragma once

#include <filesystem>
#include <string>
#include <cstdint>
#include <cstddef>
#include <vector>
#include "aura/uefi_decoder_plugin.h"

namespace aura {

struct UefiExtractedModule {
    std::string format;             // PE32 or TE
    std::string file_guid;
    std::string ffs_file_type;
    std::string section_type;
    std::uint64_t volume_offset = 0;
    std::uint64_t file_offset = 0;
    std::uint64_t section_offset = 0;
    std::uint64_t size = 0;
    // PE/TE machine metadata. TE is also normalized to a bounded PE image
    // when its machine and section layout can be reconstructed safely.
    std::uint16_t machine = 0;
    std::uint8_t subsystem = 0;
    std::uint8_t number_of_sections = 0;
    std::uint32_t entry_point = 0;
    std::uint64_t image_base = 0;
    std::uint16_t stripped_size = 0;
    std::filesystem::path extracted_path;
    std::filesystem::path normalized_path;
    std::string normalization_status;
    std::string status;
};

struct UefiFmpCapsule {
    std::uint64_t offset = 0;
    std::uint32_t header_size = 0;
    std::uint32_t image_size = 0;
    std::uint32_t flags = 0;
    std::uint32_t version = 0;
    std::uint16_t embedded_driver_count = 0;
    std::uint16_t payload_item_count = 0;
    std::vector<std::uint64_t> item_offsets;
    std::string status;
};

struct UefiParseResult {
    bool recognized = false;
    std::size_t firmware_volumes = 0;
    std::size_t ffs_files = 0;
    std::size_t sections = 0;
    std::size_t pe32_modules = 0;
    std::size_t te_modules = 0;
    std::size_t compressed_sections = 0;
    std::size_t compressed_sections_decoded = 0;
    std::size_t efi_standard_sections_decoded = 0;
    std::size_t decompressed_peak_live_bytes = 0;
    std::size_t guided_sections = 0;
    std::size_t guided_sections_decoded = 0;
    std::size_t tiano_guided_sections_decoded = 0;
    std::size_t crc32_guided_sections_verified = 0;
    std::size_t gzip_guided_sections_decoded = 0;
    std::size_t zlib_guided_sections_decoded = 0;
    std::size_t brotli_guided_sections_decoded = 0;
    std::size_t custom_guided_sections_decoded = 0;
    std::size_t unsupported_filesystem_volumes = 0;
    std::size_t invalid_fv_checksums = 0;
    std::size_t fmp_capsules = 0;
    std::size_t fmp_payload_items = 0;
    std::vector<UefiExtractedModule> modules;
    std::vector<UefiFmpCapsule> capsules;
    std::vector<std::string> warnings;
};

// Bounds-checked UEFI PI FV/FFS/section inventory. Extracts PE32 and TE modules;
// TE images are normalized to PE when their section layout can be reconstructed.
// Supports EDK2 LZMA/Tiano/CRC32 and optional gzip/zlib/Brotli GUID-defined
// sections, plus PI EFI standard compression, with a firmware-wide live budget.
// Registers a decoder entry from a trusted native plugin. GUID text must be
// 32 hexadecimal characters in on-disk byte order. Existing built-ins cannot
// be shadowed; duplicate custom GUIDs are rejected.
bool register_guided_section_decoder(const AuraUefiGuidedDecoderV1* decoder,
                                     std::string& error);
std::size_t registered_guided_section_decoder_count();

UefiParseResult inspect_uefi_image(const std::filesystem::path& input,
                                   const std::filesystem::path& output_dir);
// Fast, side-effect-free candidate probe for firmware-tree dispatch.
bool probe_uefi_image(const std::filesystem::path& input);
UefiParseResult inspect_uefi_buffer(const std::uint8_t* data, std::size_t size);

} // namespace aura
