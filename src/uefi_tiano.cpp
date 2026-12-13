#include "aura/uefi_tiano.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <new>

namespace aura {
namespace {
constexpr unsigned kBitBufferSize = 32;
constexpr unsigned kMaxMatch = 256;
constexpr unsigned kThreshold = 3;
constexpr unsigned kCodeBits = 16;
constexpr unsigned kNC = 0xff + kMaxMatch + 2 - kThreshold;
constexpr unsigned kCBits = 9;
constexpr unsigned kEfiPBits = 4;
constexpr unsigned kTianoPBits = 5;
constexpr unsigned kMaxPBits = 5;
constexpr unsigned kMaxNP = (1u << kMaxPBits) - 1u;
constexpr unsigned kNT = kCodeBits + 3;
constexpr unsigned kNPT = (kNT > kMaxNP) ? kNT : kMaxNP;
constexpr unsigned kMaxTreeNodes = 2 * kNC - 1;
constexpr std::size_t kMaxSymbols = 256u * 1024u * 1024u;

struct Decoder {
    const std::uint8_t* src = nullptr;
    std::size_t src_size = 0;
    std::size_t src_pos = 0;
    std::vector<std::uint8_t>* dst = nullptr;
    std::size_t out_pos = 0;
    std::uint32_t bit_buf = 0;
    std::uint32_t sub_bit_buf = 0;
    unsigned bit_count = 0;
    std::uint32_t block_size = 0;
    unsigned p_bits = kEfiPBits;
    bool bad = false;
    std::array<std::uint16_t, 17> left{};
    std::array<std::uint16_t, 17> right{};
    std::array<std::uint8_t, kNC> c_len{};
    std::array<std::uint8_t, kNPT> pt_len{};
    std::array<std::uint16_t, 4096> c_table{};
    std::array<std::uint16_t, 256> pt_table{};
    std::array<std::uint16_t, kMaxTreeNodes> tree_left{};
    std::array<std::uint16_t, kMaxTreeNodes> tree_right{};
};

void fill_buf(Decoder& d, unsigned n) {
    if (n > kBitBufferSize) { d.bad = true; return; }
    d.bit_buf = static_cast<std::uint32_t>(static_cast<std::uint64_t>(d.bit_buf) << n);
    unsigned remaining = n;
    while (remaining > d.bit_count) {
        remaining -= d.bit_count;
        d.bit_buf |= static_cast<std::uint32_t>(static_cast<std::uint64_t>(d.sub_bit_buf) << remaining);
        if (d.src_pos < d.src_size) {
            d.sub_bit_buf = d.src[d.src_pos++];
            d.bit_count = 8;
        } else {
            d.sub_bit_buf = 0;
            d.bit_count = 8;
        }
    }
    d.bit_count -= remaining;
    d.bit_buf |= d.sub_bit_buf >> d.bit_count;
}

std::uint32_t get_bits(Decoder& d, unsigned n) {
    if (n == 0) return 0;
    if (n > 16) { d.bad = true; return 0; }
    const auto value = d.bit_buf >> (kBitBufferSize - n);
    fill_buf(d, n);
    return value;
}

bool make_table(Decoder& d, unsigned num_chars, const std::uint8_t* bit_len,
                unsigned table_bits, std::uint16_t* table, std::size_t table_size) {
    if (num_chars == 0 || num_chars > kNC || table_bits == 0 || table_bits > 12 ||
        table_size < (std::size_t(1) << table_bits)) return false;
    std::array<std::uint32_t, 17> count{};
    std::array<std::uint32_t, 18> start{};
    std::array<std::uint32_t, 17> weight{};
    for (unsigned i = 0; i < num_chars; ++i) {
        if (bit_len[i] > 16) return false;
        ++count[bit_len[i]];
    }
    start[1] = 0;
    for (unsigned i = 1; i <= 16; ++i)
        start[i + 1] = start[i] + (count[i] << (16 - i));
    // The reference implementation stores Start[17] in uint16_t, so an
    // exactly complete canonical tree wraps 0x10000 to zero. This port uses
    // uint32_t to avoid arithmetic overflow and checks the mathematical value.
    if (start[17] != (1u << 16)) return false;

    const unsigned adjust = 16 - table_bits;
    const std::uint32_t initial_table_end = start[table_bits + 1] >> adjust;
    if (initial_table_end > (1u << table_bits)) return false;
    if (initial_table_end != 0) {
        std::fill(table + initial_table_end, table + (1u << table_bits), 0);
    }
    for (unsigned i = 1; i <= table_bits; ++i) {
        start[i] >>= adjust;
        weight[i] = 1u << (table_bits - i);
    }
    for (unsigned i = table_bits + 1; i <= 16; ++i)
        weight[i] = 1u << (16 - i);

    std::fill(table, table + (std::size_t(1) << table_bits), 0);
    std::uint32_t avail = num_chars;
    const std::uint32_t mask = 1u << (15 - table_bits);
    const std::uint32_t max_table = 1u << table_bits;
    for (unsigned ch = 0; ch < num_chars; ++ch) {
        const auto len = bit_len[ch];
        if (len == 0) continue;
        const auto next = start[len] + weight[len];
        if (len <= table_bits) {
            if (start[len] >= next || next > max_table) return false;
            for (auto i = start[len]; i < next; ++i) table[i] = static_cast<std::uint16_t>(ch);
        } else {
            std::uint32_t code = start[len];
            std::uint16_t* ptr = &table[code >> adjust];
            for (unsigned depth = len - table_bits; depth > 0; --depth) {
                if (*ptr == 0) {
                    if (avail >= kMaxTreeNodes) return false;
                    d.tree_left[avail] = d.tree_right[avail] = 0;
                    *ptr = static_cast<std::uint16_t>(avail++);
                }
                if (code & mask) ptr = &d.tree_right[*ptr];
                else ptr = &d.tree_left[*ptr];
                code <<= 1;
            }
            if (*ptr != 0) return false;
            *ptr = static_cast<std::uint16_t>(ch);
        }
        start[len] = next;
    }
    return true;
}

bool read_pt_len(Decoder& d, unsigned nn, unsigned nbit, unsigned special) {
    if (nn == 0 || nn > kNPT || nbit > 9) return false;
    const auto number = get_bits(d, nbit);
    if (d.bad || number > nn) return false;
    if (number == 0) {
        const auto ch = get_bits(d, nbit);
        if (d.bad || ch >= kNC) return false;
        std::fill(d.pt_table.begin(), d.pt_table.end(), static_cast<std::uint16_t>(ch));
        std::fill(d.pt_len.begin(), d.pt_len.begin() + nn, 0);
        return true;
    }
    unsigned index = 0;
    while (index < number && index < kNPT) {
        unsigned ch = d.bit_buf >> (kBitBufferSize - 3);
        if (ch == 7) {
            std::uint32_t mask = 1u << (kBitBufferSize - 1 - 3);
            while (mask && (mask & d.bit_buf)) { mask >>= 1; ++ch; }
        }
        if (ch > 16) return false;
        fill_buf(d, ch < 7 ? 3 : ch - 3);
        if (d.bad || ch > 16) return false;
        d.pt_len[index++] = static_cast<std::uint8_t>(ch);
        if (index == special) {
            const auto repeat = get_bits(d, 2);
            if (d.bad) return false;
            for (unsigned r = 0; r < repeat && index < kNPT; ++r) d.pt_len[index++] = 0;
        }
    }
    while (index < nn) d.pt_len[index++] = 0;
    return make_table(d, nn, d.pt_len.data(), 8, d.pt_table.data(), d.pt_table.size());
}

bool read_c_len(Decoder& d) {
    const auto number = get_bits(d, kCBits);
    if (d.bad || number > kNC) return false;
    if (number == 0) {
        const auto ch = get_bits(d, kCBits);
        if (d.bad || ch >= kNC) return false;
        d.c_len.fill(0);
        d.c_table.fill(static_cast<std::uint16_t>(ch));
        return true;
    }
    unsigned index = 0;
    while (index < number) {
        std::uint16_t ch = d.pt_table[d.bit_buf >> (kBitBufferSize - 8)];
        if (ch >= kNT) {
            std::uint32_t mask = 1u << (kBitBufferSize - 1 - 8);
            unsigned steps = 0;
            do {
                if (ch >= kMaxTreeNodes || ++steps > 16) return false;
                ch = (d.bit_buf & mask) ? d.tree_right[ch] : d.tree_left[ch];
                mask >>= 1;
            } while (ch >= kNT);
        }
        if (ch >= kNPT) return false;
        fill_buf(d, d.pt_len[ch]);
        if (d.bad) return false;
        if (ch <= 2) {
            unsigned repeat = 0;
            if (ch == 0) repeat = 1;
            else if (ch == 1) repeat = get_bits(d, 4) + 3;
            else repeat = get_bits(d, kCBits) + 20;
            if (d.bad || repeat > kNC - index) return false;
            std::fill(d.c_len.begin() + index, d.c_len.begin() + index + repeat, 0);
            index += repeat;
        } else {
            if (index >= kNC) return false;
            d.c_len[index++] = static_cast<std::uint8_t>(ch - 2);
        }
    }
    while (index < kNC) d.c_len[index++] = 0;
    return make_table(d, kNC, d.c_len.data(), 12, d.c_table.data(), d.c_table.size());
}

bool decode_p(Decoder& d, std::uint32_t& position) {
    std::uint16_t value = d.pt_table[d.bit_buf >> (kBitBufferSize - 8)];
    if (value >= kMaxNP) {
        std::uint32_t mask = 1u << (kBitBufferSize - 1 - 8);
        unsigned steps = 0;
        do {
            if (value >= kMaxTreeNodes || ++steps > 16) return false;
            value = (d.bit_buf & mask) ? d.tree_right[value] : d.tree_left[value];
            mask >>= 1;
        } while (value >= kMaxNP);
    }
    if (value >= kNPT) return false;
    fill_buf(d, d.pt_len[value]);
    if (d.bad) return false;
    position = value;
    if (value > 1) {
        const unsigned shift = value - 1;
        if (shift >= 32) return false;
        position = (1u << shift) + get_bits(d, shift);
    }
    return !d.bad;
}

bool decode_c(Decoder& d, std::uint16_t& symbol) {
    if (d.block_size == 0) {
        d.block_size = get_bits(d, 16);
        if (d.bad || d.block_size == 0) return false;
        if (!read_pt_len(d, kNT, 5, 3)) return false;
        if (!read_c_len(d)) return false;
        if (!read_pt_len(d, kMaxNP, d.p_bits, std::numeric_limits<unsigned>::max())) return false;
    }
    --d.block_size;
    symbol = d.c_table[d.bit_buf >> (kBitBufferSize - 12)];
    if (symbol >= kNC) {
        std::uint32_t mask = 1u << (kBitBufferSize - 1 - 12);
        unsigned steps = 0;
        do {
            if (symbol >= kMaxTreeNodes || ++steps > 16) return false;
            symbol = (d.bit_buf & mask) ? d.tree_right[symbol] : d.tree_left[symbol];
            mask >>= 1;
        } while (symbol >= kNC);
    }
    if (symbol >= kNC) return false;
    fill_buf(d, d.c_len[symbol]);
    return !d.bad;
}

bool run_decoder(const std::uint8_t* input, std::size_t input_size,
                 std::size_t expected_size, unsigned p_bits,
                 std::vector<std::uint8_t>& output, std::string& error) {
    if (!input || input_size == 0) { error = "EFI/Tiano compressed payload is empty"; return false; }
    if (expected_size == 0 || expected_size > kMaxSymbols) {
        error = "EFI/Tiano destination size is outside the bounded section limit"; return false;
    }
    // The EDK2 EfiCompress payload passed here has already had its internal
    // CompSize/OrigSize envelope removed by unwrap_efi_stream().
    Decoder d;
    d.src = input;
    d.src_size = input_size;
    d.p_bits = p_bits;
    output.assign(expected_size, 0);
    d.dst = &output;
    fill_buf(d, kBitBufferSize);
    if (d.bad) { error = "EFI/Tiano bitstream initialization failed"; return false; }
    std::size_t symbol_steps = 0;
    while (d.out_pos < expected_size) {
        if (++symbol_steps > expected_size + 1) { error = "EFI/Tiano symbol budget exceeded"; return false; }
        std::uint16_t symbol = 0;
        if (!decode_c(d, symbol)) { error = "EFI/Tiano Huffman table or symbol stream is malformed"; return false; }
        if (symbol < 256) {
            output[d.out_pos++] = static_cast<std::uint8_t>(symbol);
            continue;
        }
        const std::uint32_t length = std::uint32_t(symbol) - (0xffu + 1u - kThreshold);
        std::uint32_t distance_code = 0;
        if (!decode_p(d, distance_code)) { error = "EFI/Tiano position code is malformed"; return false; }
        const std::uint64_t distance = std::uint64_t(distance_code) + 1;
        if (distance > d.out_pos || length > expected_size - d.out_pos) {
            error = "EFI/Tiano match points outside the decoded window"; return false;
        }
        for (std::uint32_t i = 0; i < length; ++i) {
            output[d.out_pos] = output[d.out_pos - static_cast<std::size_t>(distance)];
            ++d.out_pos;
        }
    }
    // The reference format permits bit padding in the final byte. It must not
    // require additional source bytes after the output buffer is complete.
    if (d.bad || d.out_pos != expected_size || d.src_pos > d.src_size) {
        error = "EFI/Tiano stream did not terminate at the declared output size"; return false;
    }
    return true;
}
} // namespace

namespace {
std::uint32_t read_u32le(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}
bool unwrap_efi_stream(const std::uint8_t* input, std::size_t input_size,
                       std::size_t expected_size, const std::uint8_t*& bitstream,
                       std::size_t& bitstream_size, std::string& error) {
    if (!input || input_size < 8) { error = "EFI/Tiano stream is shorter than its 8-byte size header"; return false; }
    const std::uint64_t compressed_size = read_u32le(input);
    const std::uint64_t original_size = read_u32le(input + 4);
    if (original_size != expected_size) { error = "EFI/Tiano OrigSize does not match PI UncompressedLength"; return false; }
    if (compressed_size == 0 || compressed_size > input_size - 8) { error = "EFI/Tiano CompSize exceeds the compressed section payload"; return false; }
    const std::size_t trailing = input_size - 8 - static_cast<std::size_t>(compressed_size);
    if (trailing > 3) { error = "EFI/Tiano payload has excessive trailing bytes after CompSize"; return false; }
    for (std::size_t i = 0; i < trailing; ++i) {
        const auto b = input[8 + static_cast<std::size_t>(compressed_size) + i];
        if (b != 0 && b != 0xff) { error = "EFI/Tiano payload has non-padding trailing data"; return false; }
    }
    bitstream = input + 8;
    bitstream_size = static_cast<std::size_t>(compressed_size);
    return true;
}
}

bool decompress_efi_tiano_variant(const std::uint8_t* input, std::size_t input_size,
                                  std::size_t expected_size, unsigned p_bits,
                                  std::vector<std::uint8_t>& output,
                                  std::string& error) {
    output.clear(); error.clear();
    if (expected_size == 0 || expected_size > kMaxSymbols) {
        error = "EFI/Tiano requested output size is outside the 256 MiB safety limit";
        return false;
    }
    if (p_bits != kEfiPBits && p_bits != kTianoPBits) {
        error = "EFI/Tiano PBIT must be 4 (EFI) or 5 (Tiano)";
        return false;
    }
    const std::uint8_t* bitstream = nullptr;
    std::size_t bitstream_size = 0;
    if (!unwrap_efi_stream(input, input_size, expected_size, bitstream, bitstream_size, error)) return false;
    return run_decoder(bitstream, bitstream_size, expected_size, p_bits, output, error);
}

bool decompress_efi_tiano(const std::uint8_t* input, std::size_t input_size,
                          std::size_t expected_size,
                          std::vector<std::uint8_t>& output,
                          std::string& algorithm,
                          std::string& error) {
    output.clear(); algorithm.clear(); error.clear();
    std::string efi_error;
    if (decompress_efi_tiano_variant(input, input_size, expected_size, kEfiPBits, output, efi_error)) {
        algorithm = "EFI-standard"; return true;
    }
    output.clear();
    std::string tiano_error;
    if (decompress_efi_tiano_variant(input, input_size, expected_size, kTianoPBits, output, tiano_error)) {
        algorithm = "Tiano-compatible"; return true;
    }
    output.clear();
    error = "EFI decoder: " + efi_error + "; Tiano decoder: " + tiano_error;
    return false;
}

} // namespace aura
