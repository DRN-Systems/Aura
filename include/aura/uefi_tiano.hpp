#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace aura {

// Decode the PI standard EFI/Tiano compression stream (the 8-byte
// compressed-size/uncompressed-size header followed by the bitstream).
// The decoder is bounded by expected_size and never allocates from an
// untrusted size field without checking the caller-provided policy cap.
bool decompress_efi_tiano_variant(const std::uint8_t* input, std::size_t input_size,
                                  std::size_t expected_size, unsigned p_bits,
                                  std::vector<std::uint8_t>& output,
                                  std::string& error);
bool decompress_efi_tiano(const std::uint8_t* input, std::size_t input_size,
                          std::size_t expected_size,
                          std::vector<std::uint8_t>& output,
                          std::string& algorithm,
                          std::string& error);

} // namespace aura
