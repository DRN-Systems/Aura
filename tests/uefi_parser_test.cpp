#include "aura/uefi_parser.hpp"
#include "aura/uefi_tiano.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <filesystem>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <vector>
#ifdef AURA_HAVE_LZMA
#include <lzma.h>
#endif
#ifdef AURA_HAVE_ZLIB
#include <zlib.h>
#endif
#ifdef AURA_HAVE_BROTLI_ENCODER
#include <brotli/encode.h>
#endif

namespace fs=std::filesystem;
static void put16(std::vector<std::uint8_t>& b,std::size_t o,std::uint16_t v){b[o]=v&0xff;b[o+1]=(v>>8)&0xff;}
static void put24(std::vector<std::uint8_t>& b,std::size_t o,std::uint32_t v){b[o]=v&0xff;b[o+1]=(v>>8)&0xff;b[o+2]=(v>>16)&0xff;}
static void put32(std::vector<std::uint8_t>& b,std::size_t o,std::uint32_t v){put24(b,o,v);b[o+3]=(v>>24)&0xff;}
static void put64(std::vector<std::uint8_t>& b,std::size_t o,std::uint64_t v){put32(b,o,static_cast<std::uint32_t>(v));put32(b,o+4,static_cast<std::uint32_t>(v>>32));}


static std::vector<std::uint8_t> make_fv_section(const std::vector<std::uint8_t>& body,std::uint8_t section_type) {
    constexpr std::size_t fv_header=72,ffs_header=24,section_header=4;
    if(body.size()>std::numeric_limits<std::size_t>::max()-ffs_header-section_header-7) return {};
    const std::size_t ffs_size=ffs_header+section_header+body.size();
    const std::size_t aligned=(ffs_size+7)&~std::size_t(7);
    if(aligned>std::numeric_limits<std::size_t>::max()-fv_header || aligned+fv_header>0xffffff) return {};
    const std::size_t fv_size=fv_header+aligned;
    std::vector<std::uint8_t> image(fv_size,0xff);
    if(image.size()<fv_header+ffs_size || image.size()<16) return {};
    const std::uint8_t ffs2_guid[16]={0x78,0xe5,0x8c,0x8c,0x3d,0x8a,0x1c,0x4f,0x99,0x35,0x89,0x61,0x85,0xc3,0x2d,0xd3};
    std::copy(std::begin(ffs2_guid),std::end(ffs2_guid),image.begin()+16);
    put64(image,32,fv_size);put32(image,40,0x4856465f);put32(image,44,0);put16(image,48,fv_header);put16(image,50,0);put16(image,52,0);image[54]=0;image[55]=2;put32(image,56,1);put32(image,60,static_cast<std::uint32_t>(fv_size));put32(image,64,0);put32(image,68,0);
    const std::size_t ffs=fv_header;for(std::size_t i=0;i<16;++i)image[ffs+i]=static_cast<std::uint8_t>(0xb0+i);
    image[ffs+18]=0x07;image[ffs+19]=0;put24(image,ffs+20,static_cast<std::uint32_t>(ffs_size));image[ffs+23]=0x07;
    const std::size_t sec=ffs+ffs_header;put24(image,sec,static_cast<std::uint32_t>(section_header+body.size()));image[sec+3]=section_type;
    std::copy(body.begin(),body.end(),image.begin()+static_cast<std::ptrdiff_t>(sec+section_header));
    std::uint16_t sum=0;for(std::size_t i=0;i<fv_header;i+=2)sum=static_cast<std::uint16_t>(sum+image[i]+(std::uint16_t(image[i+1])<<8));put16(image,50,static_cast<std::uint16_t>(0u-sum));
    return image;
}

static std::vector<std::uint8_t> make_single_literal_efi_tiano(std::uint8_t literal, unsigned pbits) {
    std::vector<unsigned> bits;
    auto put_bits=[&](std::uint32_t value,unsigned count){
        for(unsigned i=0;i<count;++i) bits.push_back((value>>(count-1-i))&1u);
    };
    // One compressed block. Zero-length Huffman tables encode a fixed literal
    // symbol, which is sufficient to exercise both EFI (PBIT=4) and Tiano
    // (PBIT=5) decoder variants with a compact, deterministic valid stream.
    put_bits(1,16);       // block size
    put_bits(0,5);        // PT length count
    put_bits(0,5);        // PT constant symbol
    put_bits(0,9);        // C length count
    put_bits(literal,9);  // fixed literal symbol
    put_bits(0,pbits);    // position length count
    put_bits(0,pbits);    // position constant symbol
    while(bits.size()%8)bits.push_back(0);
    std::vector<std::uint8_t> payload(bits.size()/8,0);
    for(std::size_t i=0;i<bits.size();++i)payload[i/8]|=static_cast<std::uint8_t>(bits[i]<<(7-(i%8)));
    return payload;
}
static std::vector<std::uint8_t> make_literal_pair_match_efi_tiano(unsigned pbits) {
    std::vector<unsigned> bits;
    auto put_bits=[&](std::uint32_t value,unsigned count){
        for(unsigned i=0;i<count;++i) bits.push_back((value>>(count-1-i))&1u);
    };
    put_bits(3,16);       // C symbols: 'A', 'B', then a length-4 match.
    put_bits(5,5);        // PT table uses symbols 0 (zero-run), 3 (C len 1), 4 (C len 2).
    put_bits(1,3);        // PTLen[0] = 1 => code 0.
    put_bits(0,3);        // PTLen[1] = 0.
    put_bits(0,3);        // PTLen[2] = 0.
    put_bits(0,2);        // Special==3 zero-repeat count.
    put_bits(2,3);        // PTLen[3] = 2 => code 10.
    put_bits(2,3);        // PTLen[4] = 2 => code 11.
    put_bits(258,9);      // Describe CLen[0..257].
    for(unsigned i=0;i<258;++i) {
        if(i==65) put_bits(2,2);      // code 10 => CLen 1 for 'A'.
        else if(i==66||i==257) put_bits(3,2); // code 11 => CLen 2 for 'B' and match symbol 257.
        else put_bits(0,1);           // code 0 => one zero CLen entry.
    }
    put_bits(0,pbits);    // Position table count = 0.
    put_bits(1,pbits);    // Constant position symbol 1 => distance 2.
    put_bits(0,1);        // C code 0: literal 'A'.
    put_bits(2,2);        // C code 10: literal 'B'.
    put_bits(3,2);        // C code 11: four-byte back-reference.
    while(bits.size()%8)bits.push_back(0);
    std::vector<std::uint8_t> payload(bits.size()/8,0);
    for(std::size_t i=0;i<bits.size();++i)payload[i/8]|=static_cast<std::uint8_t>(bits[i]<<(7-(i%8)));
    return payload;
}
static std::vector<std::uint8_t> wrap_efi_compressed_stream(const std::vector<std::uint8_t>& bitstream,
                                                            std::uint32_t original_size) {
    // EDK2 EfiCompress terminates the encoded bitstream with a zero byte;
    // CompSize includes that byte before the two size dwords are written.
    std::vector<std::uint8_t> wrapped(8 + bitstream.size() + 1, 0);
    put32(wrapped, 0, static_cast<std::uint32_t>(bitstream.size() + 1));
    put32(wrapped, 4, original_size);
    std::copy(bitstream.begin(), bitstream.end(), wrapped.begin() + 8);
    wrapped.back() = 0;
    return wrapped;
}


#ifdef AURA_HAVE_ZLIB
static std::vector<std::uint8_t> zlib_encode(const std::vector<std::uint8_t>& input) {
    uLongf out_size=compressBound(static_cast<uLong>(input.size()));
    std::vector<std::uint8_t> out(out_size);
    const auto rc=compress2(out.data(),&out_size,input.data(),static_cast<uLong>(input.size()),Z_BEST_COMPRESSION);
    assert(rc==Z_OK);out.resize(out_size);return out;
}
static std::vector<std::uint8_t> gzip_encode(const std::vector<std::uint8_t>& input) {
    z_stream stream{};assert(deflateInit2(&stream,Z_BEST_COMPRESSION,Z_DEFLATED,15+16,8,Z_DEFAULT_STRATEGY)==Z_OK);
    std::vector<std::uint8_t> out(compressBound(static_cast<uLong>(input.size()))+64);
    stream.next_in=const_cast<Bytef*>(input.data());stream.avail_in=static_cast<uInt>(input.size());stream.next_out=out.data();stream.avail_out=static_cast<uInt>(out.size());
    const auto rc=deflate(&stream,Z_FINISH);assert(rc==Z_STREAM_END);out.resize(stream.total_out);deflateEnd(&stream);return out;
}
#endif
#ifdef AURA_HAVE_BROTLI_ENCODER
static std::vector<std::uint8_t> brotli_encode(const std::vector<std::uint8_t>& input) {
    std::size_t out_size=BrotliEncoderMaxCompressedSize(input.size());std::vector<std::uint8_t> out(out_size);
    const auto ok=BrotliEncoderCompress(BROTLI_MAX_QUALITY,BROTLI_DEFAULT_WINDOW,BROTLI_MODE_GENERIC,input.size(),input.data(),&out_size,out.data());
    assert(ok==BROTLI_TRUE);out.resize(out_size);return out;
}
#endif
static std::vector<std::uint8_t> guided_body(const std::array<std::uint8_t,16>& guid,
                                             const std::vector<std::uint8_t>& encoded,
                                             std::uint16_t attributes=1,
                                             std::uint16_t data_offset=24) {
    std::vector<std::uint8_t> body(20+encoded.size(),0);
    std::copy(guid.begin(),guid.end(),body.begin());put16(body,16,data_offset);put16(body,18,attributes);
    std::copy(encoded.begin(),encoded.end(),body.begin()+20);return body;
}

#ifdef AURA_HAVE_LZMA
static std::vector<std::uint8_t> lzma_alone_encode(const std::vector<std::uint8_t>& input) {
    lzma_stream stream=LZMA_STREAM_INIT; lzma_options_lzma options{};assert(!lzma_lzma_preset(&options,LZMA_PRESET_DEFAULT));assert(lzma_alone_encoder(&stream,&options)==LZMA_OK);
    std::vector<std::uint8_t> out(input.size()+65536);stream.next_in=input.data();stream.avail_in=input.size();stream.next_out=out.data();stream.avail_out=out.size();
    const auto rc=lzma_code(&stream,LZMA_FINISH);assert(rc==LZMA_STREAM_END);out.resize(static_cast<std::size_t>(stream.total_out));lzma_end(&stream);return out;
}
#endif

static int test_guided_copy_decoder(const std::uint8_t* input,std::size_t input_size,
                                    std::uint8_t* output,std::size_t output_capacity,
                                    std::size_t* output_size,char* error,std::size_t error_capacity) {
    if(!output_size || (!input && input_size!=0)) return AURA_UEFI_CODEC_ERROR;
    if(!output) { *output_size=input_size; return AURA_UEFI_CODEC_NEED_OUTPUT; }
    if(output_capacity<input_size) {
        if(error&&error_capacity>0) { const char msg[]="output buffer too small"; std::copy(msg,msg+sizeof(msg),error); }
        return AURA_UEFI_CODEC_ERROR;
    }
    std::copy(input,input+input_size,output);*output_size=input_size;return AURA_UEFI_CODEC_OK;
}

int main(){
    const fs::path base=fs::temp_directory_path()/"aura_uefi_parser_test";
    fs::remove_all(base);fs::create_directories(base);
    const fs::path input=base/"synthetic_firmware.bin";
    const fs::path output=base/"out";

    // Minimal synthetic PE image with DOS and PE signatures.
    std::vector<std::uint8_t> pe(0x100,0);
    pe[0]='M';pe[1]='Z';put32(pe,0x3c,0x40);pe[0x40]='P';pe[0x41]='E';pe[0x42]=0;pe[0x43]=0;
    put16(pe,0x44,0x8664);put16(pe,0x46,1);

    const std::size_t fv_header=72;
    const std::size_t ffs_header=24;
    const std::size_t section_header=4;
    const std::size_t file_size=ffs_header+section_header+pe.size();
    const std::size_t fv_size=fv_header+((file_size+7)&~std::size_t(7));
    std::vector<std::uint8_t> image(fv_size,0xff);

    // EFI_FIRMWARE_VOLUME_HEADER.
    // EFI_FIRMWARE_FILE_SYSTEM2_GUID in on-disk GUID byte order.
    const std::uint8_t ffs2_guid[16]={0x78,0xe5,0x8c,0x8c,0x3d,0x8a,0x1c,0x4f,0x99,0x35,0x89,0x61,0x85,0xc3,0x2d,0xd3};
    std::copy(std::begin(ffs2_guid),std::end(ffs2_guid),image.begin()+16);
    put64(image,32,fv_size);put32(image,40,0x4856465f);put32(image,44,0);
    put16(image,48,fv_header);put16(image,50,0);put16(image,52,0);image[54]=0;image[55]=2;
    put32(image,56,1);put32(image,60,static_cast<std::uint32_t>(fv_size));put32(image,64,0);put32(image,68,0);
    std::uint16_t sum=0;for(std::size_t i=0;i<fv_header;i+=2)sum=static_cast<std::uint16_t>(sum+image[i]+(std::uint16_t(image[i+1])<<8));
    put16(image,50,static_cast<std::uint16_t>(0u-sum));

    const std::size_t ffs=fv_header;
    for(std::size_t i=0;i<16;++i)image[ffs+i]=static_cast<std::uint8_t>(0xa0+i);
    image[ffs+18]=0x07;image[ffs+19]=0;put24(image,ffs+20,static_cast<std::uint32_t>(file_size));image[ffs+23]=0x07;
    const std::size_t sec=ffs+ffs_header;put24(image,sec,static_cast<std::uint32_t>(section_header+pe.size()));image[sec+3]=0x10;
    std::copy(pe.begin(),pe.end(),image.begin()+static_cast<std::ptrdiff_t>(sec+section_header));

    {std::ofstream out(input,std::ios::binary);out.write(reinterpret_cast<const char*>(image.data()),static_cast<std::streamsize>(image.size()));}
    auto result=aura::inspect_uefi_image(input,output);
    assert(result.recognized);
    assert(result.firmware_volumes==1);
    assert(result.ffs_files==1);
    assert(result.pe32_modules==1);
    assert(result.te_modules==0);
    assert(result.modules.size()==1);
    assert(fs::is_regular_file(result.modules[0].extracted_path));
    assert(fs::file_size(result.modules[0].extracted_path)==pe.size());

    // TE modules are extracted and normalized into a PE image for downstream Ghidra analysis.
    std::vector<std::uint8_t> te(96,0);
    te[0]='V';te[1]='Z';put16(te,2,0x8664);te[4]=1;te[5]=10;put16(te,6,40);put32(te,8,0x1000);put32(te,12,0x1000);put64(te,16,0x140000000ull);
    const std::size_t sh=40;std::copy_n(".text",5,te.begin()+static_cast<std::ptrdiff_t>(sh));put32(te,sh+8,16);put32(te,sh+12,0x1000);put32(te,sh+16,16);put32(te,sh+20,80);put32(te,sh+36,0x60000020);
    for(std::size_t i=80;i<96;++i)te[i]=0x90;
    const auto te_firmware=make_fv_section(te,0x12);const auto te_path=base/"te_firmware.bin";
    {std::ofstream out(te_path,std::ios::binary);out.write(reinterpret_cast<const char*>(te_firmware.data()),static_cast<std::streamsize>(te_firmware.size()));}
    const auto te_result=aura::inspect_uefi_image(te_path,base/"te_out");
    assert(te_result.recognized&&te_result.te_modules==1&&te_result.modules.size()==1);
    assert(te_result.modules[0].normalization_status=="normalized_for_pe_analysis");
    assert(fs::is_regular_file(te_result.modules[0].normalized_path));
    {std::ifstream normalized(te_result.modules[0].normalized_path,std::ios::binary);char sig[2]{};normalized.read(sig,2);assert(sig[0]=='M'&&sig[1]=='Z');}

    // Exercise both EDK2 dialect variants directly. The one-literal fixture
    // verifies PBIT table parsing for fixed literals. A second fixture below
    // exercises canonical Huffman tables and a real LZSS back-reference.
    for (const unsigned pbits : {4u,5u}) {
        const auto raw=make_single_literal_efi_tiano(0x42,pbits);
        const auto encoded=wrap_efi_compressed_stream(raw,1);
        std::vector<std::uint8_t> decoded;std::string decode_error;
        assert(aura::decompress_efi_tiano_variant(encoded.data(),encoded.size(),1,pbits,decoded,decode_error));
        assert(decoded==std::vector<std::uint8_t>{0x42});
    }
    for (const unsigned pbits : {4u,5u}) {
        const auto raw=make_literal_pair_match_efi_tiano(pbits);
        const auto encoded=wrap_efi_compressed_stream(raw,6);
        std::vector<std::uint8_t> decoded;std::string decode_error;
        assert(aura::decompress_efi_tiano_variant(encoded.data(),encoded.size(),6,pbits,decoded,decode_error));
        assert(decoded==std::vector<std::uint8_t>({'A','B','A','B','A','B'}));
    }
    // PI CompressionType=1 is PI_STD/EFI-standard (PBIT=4), not the
    // Tiano PBIT=5 variant. Its GenSec data has an 8-byte CompSize/OrigSize
    // envelope inside the PI 5-byte compression-specific section header.
    {
        const auto raw=make_single_literal_efi_tiano(0x42,4);
        const auto encoded=wrap_efi_compressed_stream(raw,1);
        std::vector<std::uint8_t> decoded;std::string algorithm,decode_error;
        assert(aura::decompress_efi_tiano(encoded.data(),encoded.size(),1,decoded,algorithm,decode_error));
        assert(decoded==std::vector<std::uint8_t>{0x42}&&algorithm=="EFI-standard");
        std::vector<std::uint8_t> compressed_body(5+encoded.size(),0);
        put32(compressed_body,0,1);compressed_body[4]=1;
        std::copy(encoded.begin(),encoded.end(),compressed_body.begin()+5);
        auto compressed_firmware=make_fv_section(compressed_body,0x01);
        const auto compressed_path=base/"efi_standard_firmware.bin";
        {std::ofstream out(compressed_path,std::ios::binary);out.write(reinterpret_cast<const char*>(compressed_firmware.data()),static_cast<std::streamsize>(compressed_firmware.size()));}
        const auto compressed_result=aura::inspect_uefi_image(compressed_path,base/"efi_standard_out");
        assert(compressed_result.recognized);
        assert(compressed_result.compressed_sections==1);
        assert(compressed_result.compressed_sections_decoded==1);
        assert(compressed_result.efi_standard_sections_decoded==1);
        assert(compressed_result.warnings.empty());
    }
    {
        const auto raw=make_single_literal_efi_tiano(0x42,4);
        auto malformed=wrap_efi_compressed_stream(raw,1);
        put32(malformed,0,static_cast<std::uint32_t>(raw.size()+2));
        std::vector<std::uint8_t> decoded;std::string algorithm,error;
        assert(!aura::decompress_efi_tiano(malformed.data(),malformed.size(),1,decoded,algorithm,error));
        malformed=wrap_efi_compressed_stream(raw,2); // PI OrigSize must agree with the outer length.
        assert(!aura::decompress_efi_tiano(malformed.data(),malformed.size(),1,decoded,algorithm,error));
        assert(!aura::decompress_efi_tiano_variant(nullptr,0,1,4,decoded,error));
    }

    // Known GUID-defined encapsulation formats are decoded only when their
    // advertised processing semantics require a decoder, and all nested images
    // are parsed from the bounded decoded buffer.
    const std::vector<std::uint8_t> nested_pe=[&](){
        std::vector<std::uint8_t> v(4+pe.size());put24(v,0,static_cast<std::uint32_t>(v.size()));v[3]=0x10;
        std::copy(pe.begin(),pe.end(),v.begin()+4);return v;
    }();
    // Unknown PROCESSING_REQUIRED GUIDs become analyzable through an explicit
    // native decoder registration. The plugin receives a PI section stream and
    // is bounded by the host's decompression budget before output allocation.
    {
        const std::array<std::uint8_t,16> vendor_guid{0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe};
        const std::string guid_hex="0123456789abcdef1032547698badcfe";
        AuraUefiGuidedDecoderV1 decoder{sizeof(AuraUefiGuidedDecoderV1),guid_hex.c_str(),test_guided_copy_decoder};
        std::string registration_error;
        assert(aura::register_guided_section_decoder(&decoder,registration_error));
        assert(aura::registered_guided_section_decoder_count()==1);
        assert(!aura::register_guided_section_decoder(&decoder,registration_error)); // duplicate rejected
        const std::string builtin_hex="98584eee143959429d6edc7bd79403cf";
        AuraUefiGuidedDecoderV1 builtin_decoder{sizeof(AuraUefiGuidedDecoderV1),builtin_hex.c_str(),test_guided_copy_decoder};
        assert(!aura::register_guided_section_decoder(&builtin_decoder,registration_error)); // built-ins cannot be shadowed
        auto body=guided_body(vendor_guid,nested_pe,1,24);
        const auto fw=make_fv_section(body,0x02);const auto path=base/"custom_guid_plugin.bin";
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(fw.data()),static_cast<std::streamsize>(fw.size()));}
        const auto parsed=aura::inspect_uefi_image(path,base/"custom_guid_plugin_out");
        if(parsed.custom_guided_sections_decoded!=1) {
            std::fprintf(stderr,"custom GUID decoder regression: decoded=%zu warnings=%zu\n",parsed.custom_guided_sections_decoded,parsed.warnings.size());
            for(const auto& warning:parsed.warnings) std::fprintf(stderr,"  %s\n",warning.c_str());
        }
        assert(parsed.recognized&&parsed.custom_guided_sections_decoded==1);
        assert(parsed.guided_sections_decoded==1&&parsed.pe32_modules==1&&parsed.warnings.empty());
    }
    {
        const std::array<std::uint8_t,16> crc_guid{0xb0,0xcd,0x1b,0xfc,0x31,0x7d,0xaa,0x49,0x93,0x6a,0xa4,0x60,0x0d,0x9d,0xd0,0x83};
        std::vector<std::uint8_t> body(24+nested_pe.size(),0);std::copy(crc_guid.begin(),crc_guid.end(),body.begin());
        put16(body,16,28);put16(body,18,0);put32(body,20,static_cast<std::uint32_t>(crc32(0,nested_pe.data(),static_cast<uInt>(nested_pe.size()))));
        std::copy(nested_pe.begin(),nested_pe.end(),body.begin()+24);
        const auto fw=make_fv_section(body,0x02);const auto path=base/"crc32_guid.bin";
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(fw.data()),static_cast<std::streamsize>(fw.size()));}
        const auto parsed=aura::inspect_uefi_image(path,base/"crc32_guid_out");
        assert(parsed.recognized&&parsed.crc32_guided_sections_verified==1&&parsed.guided_sections_decoded==1);
        assert(parsed.pe32_modules==1&&parsed.modules.size()==1);
        body[20]^=0x80;const auto badfw=make_fv_section(body,0x02);const auto badpath=base/"crc32_guid_bad.bin";
        {std::ofstream out(badpath,std::ios::binary);out.write(reinterpret_cast<const char*>(badfw.data()),static_cast<std::streamsize>(badfw.size()));}
        const auto bad=aura::inspect_uefi_image(badpath,base/"crc32_guid_bad_out");
        assert(bad.crc32_guided_sections_verified==0&&!bad.warnings.empty()&&bad.pe32_modules==0);
    }
    {
        const std::array<std::uint8_t,16> tiano_guid{0xad,0x80,0x12,0xa3,0x1e,0x48,0xb6,0x41,0x95,0xe8,0x12,0x7f,0x4c,0x98,0x47,0x79};
        const auto raw=make_literal_pair_match_efi_tiano(5);const auto encoded=wrap_efi_compressed_stream(raw,6);
        auto body=guided_body(tiano_guid,encoded,1,24);const auto fw=make_fv_section(body,0x02);const auto path=base/"tiano_guid.bin";
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(fw.data()),static_cast<std::streamsize>(fw.size()));}
        const auto parsed=aura::inspect_uefi_image(path,base/"tiano_guid_out");
        assert(parsed.recognized&&parsed.tiano_guided_sections_decoded==1&&parsed.guided_sections_decoded==1);
        assert(parsed.decompressed_peak_live_bytes>=6);
    }
#ifdef AURA_HAVE_ZLIB
    {
        const std::array<std::uint8_t,16> gzip_guid{0xe9,0x1f,0x30,0x1d,0x79,0xbe,0x53,0x43,0x91,0xc2,0xd2,0x3b,0xc9,0x59,0xae,0x0c};
        const auto body=guided_body(gzip_guid,gzip_encode(nested_pe),1,24);const auto fw=make_fv_section(body,0x02);const auto path=base/"gzip_guid.bin";
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(fw.data()),static_cast<std::streamsize>(fw.size()));}
        const auto parsed=aura::inspect_uefi_image(path,base/"gzip_guid_out");
        assert(parsed.recognized&&parsed.gzip_guided_sections_decoded==1&&parsed.pe32_modules==1);
    }
    {
        const std::array<std::uint8_t,16> zlib_guid{0xf5,0x33,0x32,0xce,0xd6,0x2c,0x87,0x4d,0x91,0x52,0x4a,0x23,0x8b,0xb6,0xd1,0xc4};
        const auto body=guided_body(zlib_guid,zlib_encode(nested_pe),1,24);const auto fw=make_fv_section(body,0x02);const auto path=base/"zlib_guid.bin";
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(fw.data()),static_cast<std::streamsize>(fw.size()));}
        const auto parsed=aura::inspect_uefi_image(path,base/"zlib_guid_out");
        assert(parsed.recognized&&parsed.zlib_guided_sections_decoded==1&&parsed.pe32_modules==1);
    }
#endif
#ifdef AURA_HAVE_BROTLI_ENCODER
    {
        const std::array<std::uint8_t,16> brotli_guid{0x50,0x20,0x53,0x3d,0xda,0x5c,0xd0,0x4f,0x87,0x9e,0x0f,0x7f,0x63,0x0d,0x5a,0xfb};
        const auto body=guided_body(brotli_guid,brotli_encode(nested_pe),1,24);const auto fw=make_fv_section(body,0x02);const auto path=base/"brotli_guid.bin";
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(fw.data()),static_cast<std::streamsize>(fw.size()));}
        const auto parsed=aura::inspect_uefi_image(path,base/"brotli_guid_out");
        assert(parsed.recognized&&parsed.brotli_guided_sections_decoded==1&&parsed.pe32_modules==1);
    }
#endif

#ifdef AURA_HAVE_LZMA
    // EDK2 LZMA GUID-defined section expands into a nested PE32 section.
    std::vector<std::uint8_t> nested(4+pe.size());put24(nested,0,static_cast<std::uint32_t>(nested.size()));nested[3]=0x10;std::copy(pe.begin(),pe.end(),nested.begin()+4);
    auto compressed=lzma_alone_encode(nested);
    // The EDK2 LZMA guided-section stream carries the known uncompressed size.
    for(unsigned i=0;i<8;++i)compressed[5+i]=static_cast<std::uint8_t>(nested.size()>>(8*i));
    std::vector<std::uint8_t> guided(20+compressed.size(),0);const std::uint8_t lzma_guid[16]={0x98,0x58,0x4e,0xee,0x14,0x39,0x59,0x42,0x9d,0x6e,0xdc,0x7b,0xd7,0x94,0x03,0xcf};
    std::copy(std::begin(lzma_guid),std::end(lzma_guid),guided.begin());put16(guided,16,24);put16(guided,18,1);std::copy(compressed.begin(),compressed.end(),guided.begin()+20);
    const auto lzma_firmware=make_fv_section(guided,0x02);const auto lzma_path=base/"lzma_guid_firmware.bin";
    {std::ofstream out(lzma_path,std::ios::binary);out.write(reinterpret_cast<const char*>(lzma_firmware.data()),static_cast<std::streamsize>(lzma_firmware.size()));}
    const auto lzma_result=aura::inspect_uefi_image(lzma_path,base/"lzma_out");
    assert(lzma_result.recognized&&lzma_result.guided_sections==1&&lzma_result.compressed_sections_decoded==1);
    assert(lzma_result.pe32_modules==1&&lzma_result.modules.size()==1);
#endif

    // Unknown FV filesystem GUIDs must not be interpreted as PI FFS volumes.
    auto unsupported=image;
    unsupported[16]^=0x01;
    const auto unsupported_path=base/"unsupported_fs.bin";
    {std::ofstream out(unsupported_path,std::ios::binary);out.write(reinterpret_cast<const char*>(unsupported.data()),static_cast<std::streamsize>(unsupported.size()));}
    const auto unsupported_result=aura::inspect_uefi_image(unsupported_path,base/"unsupported_out");
    assert(!unsupported_result.recognized);
    assert(unsupported_result.unsupported_filesystem_volumes==1);
    assert(!unsupported_result.warnings.empty());
    assert(!aura::probe_uefi_image(unsupported_path));

    // FFS1 filesystem volumes are accepted and parsed using the same bounds checks.
    auto ffs1_image=image;
    const std::uint8_t ffs1_guid[16]={0xd9,0x54,0x93,0x7a,0x68,0x04,0x4a,0x44,0x81,0xce,0x0b,0xf6,0x17,0xd8,0x90,0xdf};
    std::copy(std::begin(ffs1_guid),std::end(ffs1_guid),ffs1_image.begin()+16);
    std::uint16_t ffs1_sum=0;for(std::size_t i=0;i<fv_header;i+=2)ffs1_sum=static_cast<std::uint16_t>(ffs1_sum+ffs1_image[i]+(std::uint16_t(ffs1_image[i+1])<<8));
    put16(ffs1_image,50,static_cast<std::uint16_t>(0u-ffs1_sum));
    const auto ffs1_path=base/"ffs1_firmware.bin";
    {std::ofstream out(ffs1_path,std::ios::binary);out.write(reinterpret_cast<const char*>(ffs1_image.data()),static_cast<std::streamsize>(ffs1_image.size()));}
    const auto ffs1_result=aura::inspect_uefi_image(ffs1_path,base/"ffs1_out");
    assert(ffs1_result.recognized);
    assert(ffs1_result.firmware_volumes==1);
    assert(ffs1_result.pe32_modules==1);

    // FV checksum mismatch is retained for forensic review, but marked.
    auto bad_checksum=image;
    bad_checksum[70]^=0x01;
    const auto bad_checksum_path=base/"bad_checksum.bin";
    {std::ofstream out(bad_checksum_path,std::ios::binary);out.write(reinterpret_cast<const char*>(bad_checksum.data()),static_cast<std::streamsize>(bad_checksum.size()));}
    const auto bad_checksum_result=aura::inspect_uefi_image(bad_checksum_path,base/"bad_checksum_out");
    assert(bad_checksum_result.recognized);
    assert(bad_checksum_result.invalid_fv_checksums==1);

    // EFI FMP capsule wrapper with one payload pointing at the synthetic FV.
    const std::size_t capsule_header=28, fmp_header=8, item_list=8;
    const std::size_t payload_offset=capsule_header+fmp_header+item_list;
    std::vector<std::uint8_t> capsule(payload_offset+image.size(),0);
    const std::uint8_t fmp_guid[16]={0xed,0xd5,0xcb,0x6d,0x2d,0xe8,0x44,0x4c,0xbd,0xa1,0x71,0x94,0x19,0x9a,0xd9,0x2a};
    std::copy(std::begin(fmp_guid),std::end(fmp_guid),capsule.begin());
    put32(capsule,16,static_cast<std::uint32_t>(capsule_header));
    put32(capsule,20,0);put32(capsule,24,static_cast<std::uint32_t>(capsule.size()));
    put32(capsule,capsule_header,1);put16(capsule,capsule_header+4,0);put16(capsule,capsule_header+6,1);
    put64(capsule,capsule_header+fmp_header,payload_offset);
    std::copy(image.begin(),image.end(),capsule.begin()+static_cast<std::ptrdiff_t>(payload_offset));
    const auto capsule_path=base/"fmp_capsule.bin";
    {std::ofstream out(capsule_path,std::ios::binary);out.write(reinterpret_cast<const char*>(capsule.data()),static_cast<std::streamsize>(capsule.size()));}
    const auto capsule_result=aura::inspect_uefi_image(capsule_path,base/"capsule_out");
    assert(capsule_result.recognized);
    assert(capsule_result.fmp_capsules==1);
    assert(capsule_result.fmp_payload_items==1);
    assert(capsule_result.capsules.size()==1);
    assert(capsule_result.capsules[0].status=="validated_offsets");
    assert(capsule_result.firmware_volumes==1);
    assert(aura::probe_uefi_image(capsule_path));

    // Malformed relative offsets must not be dereferenced or accepted.
    auto malformed_capsule=capsule;
    put64(malformed_capsule,capsule_header+fmp_header,static_cast<std::uint64_t>(malformed_capsule.size()+0x1000));
    const auto malformed_capsule_path=base/"malformed_fmp_capsule.bin";
    {std::ofstream out(malformed_capsule_path,std::ios::binary);out.write(reinterpret_cast<const char*>(malformed_capsule.data()),static_cast<std::streamsize>(malformed_capsule.size()));}
    const auto malformed_result=aura::inspect_uefi_image(malformed_capsule_path,base/"malformed_capsule_out");
    assert(malformed_result.fmp_capsules==0);
    assert(!malformed_result.warnings.empty());

    const bool keep = std::getenv("AURA_KEEP_UEFI_FIXTURE") != nullptr;
    if (!keep) fs::remove_all(base);
    else std::cout << "UEFI fixture retained at " << input << "\n";
    std::cout<<"UEFI parser test passed\n";
}
