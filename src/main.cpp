#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <thread>
#include <stdexcept>
#include <cctype>
#include <cstdio>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iterator>
#include <limits>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <queue>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <openssl/evp.h>
#include <json-c/json.h>
#include "aura/script_analyzer.hpp"
#include "aura/cfg_analysis.hpp"
#include "aura/uefi_parser.hpp"
#include "aura/report_formats.hpp"

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
static volatile std::sig_atomic_t g_stop_requested = 0;
static void request_stop(int) { g_stop_requested = 1; }

namespace aura {
constexpr const char* VERSION = "0.34.1-native";
constexpr std::size_t MAX_ORIGINS_PER_VALUE = 32;
constexpr std::size_t MAX_LOCAL_FIXPOINT_PASSES = 24;
constexpr std::size_t MAX_GLOBAL_WORKLIST_STEPS = 2'000'000;
constexpr std::size_t MAX_GLOBAL_PCODE_VISITS = 50'000'000;
constexpr std::size_t MAX_FINDINGS = 25'000;
constexpr std::size_t MAX_TRACKED_VALUE_KEYS = 500'000;
constexpr std::size_t MAX_POINTER_VALUE_KEYS = 250'000;
constexpr std::size_t MAX_TOTAL_EXPORTED_PCODE_OPS = 10'000'000;
constexpr std::size_t MAX_TOTAL_BASIC_BLOCKS = 2'000'000;
constexpr std::size_t MAX_NDJSON_LINE_BYTES = 64ull * 1024ull * 1024ull;

struct JsonDeleter { void operator()(json_object* p) const { if (p) json_object_put(p); } };
using Json = std::unique_ptr<json_object, JsonDeleter>;

static json_object* obj_get(json_object* obj, const char* key) {
    json_object* value = nullptr;
    if (obj && json_object_get_type(obj) == json_type_object && json_object_object_get_ex(obj, key, &value)) return value;
    return nullptr;
}
static std::string jstr(json_object* obj, const char* key, const std::string& fallback = "") {
    json_object* v = obj_get(obj, key);
    if (!v || json_object_get_type(v) == json_type_null) return fallback;
    if (json_object_get_type(v) == json_type_string) return json_object_get_string(v);
    return json_object_to_json_string_ext(v, JSON_C_TO_STRING_PLAIN);
}
static bool jbool(json_object* obj, const char* key, bool fallback = false) {
    json_object* v = obj_get(obj, key);
    if (!v) return fallback;
    return json_object_get_boolean(v) != 0;
}
static std::int64_t jint(json_object* obj, const char* key, std::int64_t fallback = 0) {
    json_object* v = obj_get(obj, key);
    if (!v) return fallback;
    if (json_object_get_type(v) == json_type_int) return json_object_get_int64(v);
    if (json_object_get_type(v) == json_type_double) return static_cast<std::int64_t>(json_object_get_double(v));
    if (json_object_get_type(v) == json_type_string) {
        try { return std::stoll(json_object_get_string(v)); } catch (...) { return fallback; }
    }
    return fallback;
}
static std::vector<json_object*> jarray(json_object* obj) {
    std::vector<json_object*> out;
    if (!obj || json_object_get_type(obj) != json_type_array) return out;
    const auto n = json_object_array_length(obj);
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) out.push_back(json_object_array_get_idx(obj, i));
    return out;
}
static std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    return s;
}
static std::string trim(std::string s) {
    auto not_space = [](unsigned char c){ return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}
static bool write_json_atomic(const fs::path& path, json_object* obj) {
    std::error_code ec;
    if (!path.parent_path().empty()) {
        fs::create_directories(path.parent_path(), ec);
        if (ec) return false;
    }
    const char* serialized = json_object_to_json_string_ext(obj,
        JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE);
    if (!serialized) return false;
    std::string pattern = path.string() + ".tmp.XXXXXX";
    std::vector<char> tmp_name(pattern.begin(), pattern.end());
    tmp_name.push_back('\0');
    const int fd = ::mkstemp(tmp_name.data());
    if (fd < 0) return false;
    const fs::path tmp(tmp_name.data());
    (void)::fchmod(fd, 0600);
    const std::string payload(serialized);
    std::size_t offset = 0;
    bool ok = true;
    while (offset < payload.size()) {
        const ssize_t n = ::write(fd, payload.data() + offset, payload.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ok = false; break; }
        offset += static_cast<std::size_t>(n);
    }
    if (ok) {
        const char newline = '\n';
        ssize_t n;
        do { n = ::write(fd, &newline, 1); } while (n < 0 && errno == EINTR);
        ok = n == 1;
    }
    if (ok) ok = ::fsync(fd) == 0;
    const int close_rc = ::close(fd);
    ok = ok && close_rc == 0;
    if (!ok) { fs::remove(tmp, ec); return false; }
    fs::rename(tmp, path, ec);
    if (ec) { fs::remove(tmp, ec); return false; }
    if (!path.parent_path().empty()) {
        const int dirfd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd >= 0) { (void)::fsync(dirfd); ::close(dirfd); }
    }
    return true;
}
class BoundedLineReader {
public:
    explicit BoundedLineReader(std::istream& in):in_(in),buf_(in.rdbuf()){}
    bool next(std::string& line,std::size_t limit,bool& too_long) {
        line.clear();too_long=false;bool saw=false;
        for(;;){
            if(pos_>=used_){
                const auto got=buf_->sgetn(buffer_.data(),static_cast<std::streamsize>(buffer_.size()));
                if(got<=0){in_.setstate(std::ios::eofbit);return saw;}
                pos_=0;used_=static_cast<std::size_t>(got);
            }
            const char* begin=buffer_.data()+pos_;const auto avail=used_-pos_;
            const void* found=std::memchr(begin,'\n',avail);
            const auto count=found?static_cast<std::size_t>(static_cast<const char*>(found)-begin):avail;
            saw=saw||count>0;
            if(line.size()<limit){const auto take=std::min(count,limit-line.size());line.append(begin,take);if(take<count)too_long=true;}else if(count>0)too_long=true;
            pos_+=count;
            if(found){++pos_;return true;}
            if(count==0&&used_==0)return saw;
        }
    }
private:
    std::istream& in_;
    std::streambuf* buf_;
    std::array<char,64*1024> buffer_{};
    std::size_t pos_=0,used_=0;
};

static Json parse_json_line(const std::string& line, std::string* error = nullptr) {
    json_tokener* tok = json_tokener_new();
    if (!tok) { if (error) *error = "could not allocate JSON tokener"; return {}; }
    json_object* value = json_tokener_parse_ex(tok, line.data(), static_cast<int>(line.size()));
    const auto err = json_tokener_get_error(tok);
    if (err != json_tokener_success || !value) {
        if (error) *error = json_tokener_error_desc(err);
        if (value) json_object_put(value);
        json_tokener_free(tok);
        return {};
    }
    json_tokener_free(tok);
    return Json(value);
}
static std::string normalize_api(std::string s) {
    auto ns = s.rfind("::"); if (ns != std::string::npos) s = s.substr(ns + 2);
    auto at = s.find('@'); if (at != std::string::npos) s.resize(at);
    s = lower(s);
    for (const char* suffix_c : {".plt.sec", ".plt", ".got", ".isra.0", ".constprop.0"}) {
        const std::string suffix(suffix_c);
        if (s.size() >= suffix.size() && s.compare(s.size()-suffix.size(), suffix.size(), suffix) == 0) s.resize(s.size()-suffix.size());
    }
    while (!s.empty() && s.front() == '_') s.erase(s.begin());
    return s;
}
static std::optional<std::int64_t> parse_integer(std::string raw, int size_bytes = 0) {
    raw = lower(trim(raw));
    if (raw.empty()) return std::nullopt;
    if (raw.rfind("0x", 0) == 0) raw.erase(0, 2);
    auto colon = raw.find(':'); if (colon != std::string::npos) raw.resize(colon);
    try {
        std::uint64_t u = 0;
        std::size_t consumed = 0;
        u = std::stoull(raw, &consumed, 16);
        if (consumed != raw.size()) {
            consumed = 0;
            u = std::stoull(raw, &consumed, 10);
            if (consumed != raw.size()) return std::nullopt;
        }
        if (size_bytes > 0 && size_bytes <= 8) {
            const unsigned bits = static_cast<unsigned>(size_bytes * 8);
            if (bits < 64) u &= ((std::uint64_t(1) << bits) - 1);
            if (bits < 64 && (u & (std::uint64_t(1) << (bits - 1)))) u |= (~std::uint64_t(0) << bits);
        }
        return static_cast<std::int64_t>(u);
    } catch (...) { return std::nullopt; }
}

struct FileType { std::string kind; bool elf = false; bool executable = false; std::string detail; bool pe = false; bool te = false; };
static FileType detect_file_type(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {"unreadable", false, false, "file cannot be opened"};
    std::array<unsigned char, 64> b{}; f.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(b.size()));
    const auto n = static_cast<std::size_t>(f.gcount());
    if (n >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') {
        if (n < 16) return {"elf_truncated", false, false, "ELF identification header shorter than 16 bytes"};
        if (b[4] != 1 && b[4] != 2) return {"elf_invalid_class", false, false, "invalid ELF class"};
        if (b[5] != 1 && b[5] != 2) return {"elf_invalid_endian", false, false, "invalid ELF byte order"};
        const bool is64 = b[4] == 2;
        const std::size_t min_header = is64 ? 64u : 52u;
        if (n < min_header) return {"elf_truncated", false, false, "ELF header shorter than declared class minimum"};
        const auto read16 = [&](std::size_t at) -> unsigned {
            return b[5] == 1 ? (unsigned(b[at]) | (unsigned(b[at + 1]) << 8))
                             : ((unsigned(b[at]) << 8) | unsigned(b[at + 1]));
        };
        const unsigned e_type = read16(16);
        const unsigned machine = read16(18);
        const unsigned e_version = b[5] == 1
            ? (unsigned(b[20]) | (unsigned(b[21]) << 8) | (unsigned(b[22]) << 16) | (unsigned(b[23]) << 24))
            : ((unsigned(b[20]) << 24) | (unsigned(b[21]) << 16) | (unsigned(b[22]) << 8) | unsigned(b[23]));
        const unsigned e_ehsize = read16(is64 ? 52 : 40);
        if (e_version != 1 || e_ehsize < min_header)
            return {"elf_malformed", false, false, "invalid ELF header version or e_ehsize"};
        const std::string cls = is64 ? "ELF64" : "ELF32";
        const std::string endian = b[5] == 1 ? "little-endian" : "big-endian";
        std::string arch = "machine-" + std::to_string(machine);
        switch (machine) { case 3: arch="x86"; break; case 40: arch="ARM"; break; case 62: arch="x86-64"; break; case 183: arch="AArch64"; break; case 8: arch="MIPS"; break; case 20: arch="PowerPC"; break; case 21: arch="PowerPC64"; break; case 243: arch="RISC-V"; break; }
        const bool exec = e_type == 1 || e_type == 2 || e_type == 3;
        return {"elf", true, exec, cls + " " + endian + " " + arch};
    }
    if (n >= 2 && b[0] == '#' && b[1] == '!') return {"script", false, false, "shebang script"};
    if (n >= 4 && b[0] == 'P' && b[1] == 'K' && (b[2] == 3 || b[2] == 5 || b[2] == 7)) return {"zip", false, false, "ZIP archive"};
    if (n >= 2 && b[0] == 'M' && b[1] == 'Z') {
        // PE signature is located at the DOS e_lfanew offset; do not classify
        // every MZ file as PE without validating the signature and COFF header.
        f.clear(); f.seekg(0x3c, std::ios::beg);
        std::array<unsigned char,4> offbuf{};
        f.read(reinterpret_cast<char*>(offbuf.data()), 4);
        if (f.gcount() == 4) {
            const std::uint32_t peoff = std::uint32_t(offbuf[0]) | (std::uint32_t(offbuf[1])<<8) | (std::uint32_t(offbuf[2])<<16) | (std::uint32_t(offbuf[3])<<24);
            if (peoff <= 64u*1024u*1024u) {
                f.clear(); f.seekg(static_cast<std::streamoff>(peoff), std::ios::beg);
                std::array<unsigned char,6> hdr{}; f.read(reinterpret_cast<char*>(hdr.data()), 6);
                if (f.gcount() == 6 && hdr[0]=='P' && hdr[1]=='E' && hdr[2]==0 && hdr[3]==0) {
                    const unsigned machine = unsigned(hdr[4]) | (unsigned(hdr[5])<<8);
                    return {"pe", false, true, "PE/COFF executable or EFI image; machine="+std::to_string(machine), true, false};
                }
            }
        }
        return {"dos_or_invalid_pe", false, false, "MZ header found but valid PE signature was not found"};
    }
    if (n >= 2 && b[0] == 0x56 && b[1] == 0x5a) return {"te", false, true, "UEFI Terse Executable header candidate", false, true};
    if (n >= 4 && b[0] == 0xfe && b[1] == 0xed && (b[2] == 0xfa || b[2] == 0xce)) return {"macho", false, false, "Mach-O binary"};
    if (n >= 4 && ((b[0] == 0xce && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) || (b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe))) return {"macho", false, false, "Mach-O binary"};
    if (n >= 4 && b[0] == 'U' && b[1] == 'E' && b[2] == 'F' && b[3] == 'I') return {"uefi_capsule", false, false, "UEFI capsule signature candidate"};
    if (n >= 4 && b[0] == 'S' && b[1] == 'Q' && b[2] == 'S' && b[3] == 'H') return {"squashfs", false, false, "SquashFS filesystem"};
    if (n >= 4 && b[0] == 0x1f && b[1] == 0x8b) return {"gzip", false, false, "gzip-compressed data"};
    if (n >= 6 && b[0] == '7' && b[1] == 'z' && b[2] == 0xbc && b[3] == 0xaf && b[4] == 0x27 && b[5] == 0x1c) return {"7z", false, false, "7-Zip archive"};
    if (n >= 4 && b[0] == 0xfd && b[1] == '7' && b[2] == 'z' && b[3] == 'X') return {"xz", false, false, "XZ-compressed data"};
    if (n >= 4 && b[0] == 0x04 && b[1] == 0x22 && b[2] == 0x4d && b[3] == 0x18) return {"lz4", false, false, "LZ4 frame"};
    if (n >= 4 && b[0] == 0x28 && b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd) return {"zstd", false, false, "Zstandard frame"};
    if (n >= 4 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h') return {"bzip2", false, false, "bzip2-compressed data"};
    return {"unknown", false, false, "unrecognized file signature"};
}
static std::string sha256_file(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    EVP_MD_CTX* ctx = EVP_MD_CTX_new(); if (!ctx) return {};
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    std::array<char, 1024 * 1024> buf{};
    while (f) { f.read(buf.data(), buf.size()); auto n=f.gcount(); if(n>0) EVP_DigestUpdate(ctx, buf.data(), static_cast<std::size_t>(n)); }
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned int len=0; EVP_DigestFinal_ex(ctx, md, &len); EVP_MD_CTX_free(ctx);
    std::ostringstream s; s << std::hex << std::setfill('0'); for(unsigned i=0;i<len;i++) s << std::setw(2) << int(md[i]); return s.str();
}
static std::string read_tail(const fs::path& path, std::size_t max_bytes = 16384) {
    std::ifstream f(path, std::ios::binary | std::ios::ate); if (!f) return {};
    auto size = f.tellg(); if (size < 0) return {};
    const auto take = static_cast<std::streamoff>(std::min<std::uint64_t>(static_cast<std::uint64_t>(size), max_bytes));
    f.seekg(size - take); std::string s(static_cast<std::size_t>(take), '\0'); f.read(s.data(), take); return s;
}
static bool contains_import_failure(const fs::path& log_path, std::string* reason = nullptr) {
    std::ifstream f(log_path); if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        auto l = lower(line);
        if (l.find("error report: import failed") != std::string::npos ||
            l.find("could not successfully load file") != std::string::npos ||
            l.find("no load spec found for import file") != std::string::npos) {
            if (reason) *reason = trim(line);
            return true;
        }
    }
    return false;
}

struct Options {
    std::string command;
    fs::path input;
    fs::path out;
    std::string ghidra_headless;
    fs::path java_home;
    fs::path rules;
    std::vector<fs::path> uefi_decoder_plugins;
    unsigned timeout = 0; // zero means no wall-clock deadline; interrupt signals still terminate the child process group
    unsigned workers = 0; // 0 = memory-aware auto
};
static std::vector<void*> g_uefi_decoder_plugin_handles;

static bool load_uefi_decoder_plugin(const fs::path& path,std::string& error) {
    error.clear();
    void* handle=::dlopen(path.c_str(),RTLD_NOW|RTLD_LOCAL);
    if(!handle){const char* e=::dlerror();error=e?e:"dlopen failed";return false;}
    ::dlerror();
    auto entry=reinterpret_cast<AuraUefiGuidedPluginEntryV1>(::dlsym(handle,"aura_uefi_guided_decoder_plugin_v1"));
    const char* symbol_error=::dlerror();
    if(symbol_error||!entry){error=symbol_error?symbol_error:"required entry symbol is missing";::dlclose(handle);return false;}
    const AuraUefiGuidedDecoderTableV1* table=nullptr;
    try { table=entry(); } catch(...) { error="plugin entry point threw an exception";::dlclose(handle);return false; }
    if(!table||table->abi_version!=AURA_UEFI_GUIDED_CODEC_ABI_V1||
       table->struct_size<sizeof(AuraUefiGuidedDecoderTableV1)||
       table->decoder_count==0||table->decoder_count>128||!table->decoders) {
        error="plugin table has an unsupported ABI, invalid structure size, or invalid decoder count";
        ::dlclose(handle);return false;
    }
    // Keep the library mapped before registering its function pointers. If an
    // entry is invalid the process exits immediately, so no dangling callback
    // can be invoked from a partially accepted table.
    g_uefi_decoder_plugin_handles.push_back(handle);
    for(std::size_t i=0;i<table->decoder_count;++i){
        std::string registration_error;
        if(!register_guided_section_decoder(&table->decoders[i],registration_error)){
            error="decoder entry "+std::to_string(i)+" rejected: "+registration_error;
            return false;
        }
    }
    std::cout<<"[AURA] Loaded trusted UEFI decoder plugin "<<path<<" ("<<table->decoder_count<<" GUID codecs)\n";
    return true;
}

static int analyze_uefi(const Options& o,const fs::path& exe,const fs::path& rules);
static std::string find_in_path(const std::string& name) {
    const char* p = std::getenv("PATH"); if (!p) return {};
    std::stringstream ss(p); std::string dir;
    while (std::getline(ss, dir, ':')) { fs::path c = fs::path(dir) / name; if (access(c.c_str(), X_OK) == 0) return c.string(); }
    return {};
}
static fs::path exe_dir(const char* argv0) {
    std::error_code ec; fs::path p = fs::canonical(argv0, ec); if (ec) p = fs::absolute(argv0, ec); return p.parent_path();
}
static fs::path locate_rules(const Options& o, const fs::path& exe) {
    if (!o.rules.empty()) return o.rules;
    if (const char* e = std::getenv("AURA_RULES")) if (*e) return fs::path(e);
    std::vector<fs::path> candidates = {
        exe / "rules/semantic_contracts.json",
        exe.parent_path() / "rules/semantic_contracts.json",
        exe.parent_path() / "share/drn-aura/rules/semantic_contracts.json",
        fs::current_path() / "rules/semantic_contracts.json"
    };
    for (const auto& p : candidates) if (fs::is_regular_file(p)) return p;
    return {};
}
static std::string locate_ghidra(const Options& o) {
    if (!o.ghidra_headless.empty()) return o.ghidra_headless;
    if (const char* e=std::getenv("GHIDRA_HEADLESS")) if(*e) return e;
    for (const char* p : {"/usr/share/ghidra/support/analyzeHeadless", "/opt/ghidra/support/analyzeHeadless"}) if (access(p, X_OK)==0) return p;
    return find_in_path("analyzeHeadless");
}
static fs::path locate_exporter(const fs::path& exe) {
    for (const auto& p : {
        exe / "ghidra_scripts/AURAExport.java",
        exe.parent_path()/"ghidra_scripts/AURAExport.java",
        exe.parent_path()/"share/drn-aura/ghidra_scripts/AURAExport.java",
        fs::current_path()/"ghidra_scripts/AURAExport.java"
    }) if (fs::is_regular_file(p)) return p;
    return {};
}
static std::pair<fs::path, fs::path> find_jdk(const fs::path& requested) {
    auto valid = [](const fs::path& home)->bool {
        return fs::exists(home/"bin/java") && fs::exists(home/"bin/javac") && access((home/"bin/java").c_str(),X_OK)==0 && access((home/"bin/javac").c_str(),X_OK)==0;
    };
    if (!requested.empty() && valid(requested)) return {requested, requested/"bin/java"};
    if (const char* h=std::getenv("JAVA_HOME")) if(*h && valid(fs::path(h))) return {fs::path(h),fs::path(h)/"bin/java"};
    std::string java=find_in_path("java"), javac=find_in_path("javac");
    if (!java.empty() && !javac.empty()) {
        fs::path j=fs::canonical(java); fs::path home=j.parent_path().parent_path(); if(valid(home)) return {home,j};
    }
    return {};
}
static bool run_process(const std::vector<std::string>& argv, const fs::path& log_path, unsigned timeout_s, const fs::path& java_home, int* exit_code, std::string* err) {
    if (argv.empty()) { if(err)*err="empty process command"; return false; }
    std::error_code ec; fs::create_directories(log_path.parent_path(),ec);
    pid_t pid=fork();
    if(pid<0){ if(err)*err="fork failed: "+std::string(std::strerror(errno)); return false; }
    if(pid==0){
        setpgid(0,0);
        int fd=open(log_path.c_str(),O_CREAT|O_TRUNC|O_WRONLY,0600);
        if(fd>=0){dup2(fd,STDOUT_FILENO);dup2(fd,STDERR_FILENO);close(fd);}
        if(!java_home.empty()){
            setenv("JAVA_HOME",java_home.c_str(),1);
            std::string path=(java_home/"bin").string()+":"+(std::getenv("PATH")?std::getenv("PATH"):"");
            setenv("PATH",path.c_str(),1);
        }
        std::vector<char*> args; args.reserve(argv.size()+1);
        for(const auto& a:argv) { args.push_back(const_cast<char*>(a.c_str())); }
        args.push_back(nullptr);
        execv(args[0],args.data());
        _exit(127);
    }
    setpgid(pid,pid);
    const auto start=Clock::now(); int status=0;
    while(true){
        if(g_stop_requested){
            kill(-pid,SIGTERM);const auto stop_deadline=Clock::now()+std::chrono::seconds(2);
            while(Clock::now()<stop_deadline){const pid_t wr=waitpid(pid,&status,WNOHANG);if(wr==pid){if(exit_code)*exit_code=128+SIGTERM;if(err)*err="analysis interrupted; child process group was terminated";return false;}std::this_thread::sleep_for(std::chrono::milliseconds(50));}
            kill(-pid,SIGKILL);while(waitpid(pid,&status,0)<0&&errno==EINTR){}if(exit_code)*exit_code=128+SIGKILL;if(err)*err="analysis interrupted; child process group was killed";return false;
        }
        pid_t r=waitpid(pid,&status,WNOHANG);
        if(r==pid){
            if(WIFEXITED(status)) *exit_code=WEXITSTATUS(status);
            else if(WIFSIGNALED(status)) *exit_code=128+WTERMSIG(status);
            else *exit_code=255;
            return true;
        }
        if(r<0 && errno!=EINTR){if(err)*err="waitpid failed: "+std::string(std::strerror(errno)); return false;}
        if(timeout_s>0 && std::chrono::duration_cast<std::chrono::seconds>(Clock::now()-start).count()>=timeout_s){
            kill(-pid,SIGTERM); std::this_thread::sleep_for(std::chrono::seconds(2));
            if(waitpid(pid,&status,WNOHANG)==0){kill(-pid,SIGKILL);waitpid(pid,&status,0);} *exit_code=124;
            if(err) *err="process exceeded timeout of "+std::to_string(timeout_s)+" seconds";
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

static std::string upper(std::string s);

struct Varnode {
    std::string key, high_name, repr, offset, space;
    int size = 0;
    bool constant = false, unique = false, register_value = false;
    std::optional<std::int64_t> const_value;
};
static Varnode parse_vn(json_object* obj) {
    Varnode v; if(!obj || json_object_get_type(obj)!=json_type_object) return v;
    v.key=jstr(obj,"key"); v.high_name=jstr(obj,"high_name"); v.repr=jstr(obj,"repr"); v.offset=jstr(obj,"offset"); v.space=jstr(obj,"space");
    v.size=static_cast<int>(jint(obj,"size",0)); v.constant=jbool(obj,"constant"); v.unique=jbool(obj,"unique"); v.register_value=jbool(obj,"register");
    if(v.key.empty() && !v.space.empty() && !v.offset.empty() && v.size>0) v.key=v.space+":"+lower(v.offset)+":"+std::to_string(v.size);
    if(v.constant){std::string raw=!v.offset.empty()?v.offset:v.repr;v.const_value=parse_integer(raw,v.size);}
    return v;
}
struct CallInfo {
    bool valid=false, indirect=false, resolved_by_reference=false;
    std::string name,target_entry;
    // Indirect calls can have multiple defensible Ghidra reference targets.
    // Keep the full candidate set; reducing it to a single target loses
    // callback dispatch and can hide caller/callee taint propagation.
    std::vector<std::string> target_candidates;
    std::vector<Varnode> args;
    Varnode result;
};
struct Operation { std::string mnemonic,address,block_id; std::int64_t sequence=0; Varnode output; std::vector<Varnode> inputs; CallInfo call; };
static Operation parse_operation(json_object* row) {
    Operation op; op.mnemonic=upper(jstr(row,"mnemonic")); op.address=jstr(row,"address"); op.block_id=jstr(row,"block_id"); op.sequence=jint(row,"sequence");
    op.output=parse_vn(obj_get(row,"output"));
    for(auto* x:jarray(obj_get(row,"inputs"))) op.inputs.push_back(parse_vn(x));
    json_object* c=obj_get(row,"call");
    if(c){ op.call.valid=true; op.call.indirect=jbool(c,"indirect"); op.call.resolved_by_reference=jbool(c,"resolved_by_reference"); op.call.name=normalize_api(jstr(c,"target_name",jstr(c,"name"))); op.call.target_entry=jstr(c,"target_entry",jstr(c,"entry"));
        for(auto* candidate:jarray(obj_get(c,"target_candidates"))){
            const std::string entry=jstr(candidate,"entry");
            if(!entry.empty())op.call.target_candidates.push_back(entry);
        }
        std::sort(op.call.target_candidates.begin(),op.call.target_candidates.end());
        op.call.target_candidates.erase(std::unique(op.call.target_candidates.begin(),op.call.target_candidates.end()),op.call.target_candidates.end());
        for(auto* x:jarray(obj_get(c,"arguments"))) op.call.args.push_back(parse_vn(x));
        if(op.call.args.empty() && op.inputs.size()>1) for(std::size_t i=1;i<op.inputs.size();++i) op.call.args.push_back(op.inputs[i]);
        op.call.result=parse_vn(obj_get(c,"return_value")); if(op.call.result.key.empty())op.call.result=op.output;
    }
    return op;
}
static std::string upper(std::string s) { std::transform(s.begin(),s.end(),s.begin(),[](unsigned char c){return static_cast<char>(std::toupper(c));}); return s; }

struct InternalCallSite {
    std::string address;
    std::string target_entry;
};
struct FunctionMeta {
    std::string name,entry,signature,calling_convention;
    std::vector<CfgBasicBlock> basic_blocks;
    std::vector<InternalCallSite> internal_call_sites;
    bool external=false,thunk=false,import_stub=false,eligible=false;
    std::vector<std::set<std::string>> param_keys;
    std::vector<std::string> param_names;
    std::vector<std::string> callees;
    std::vector<std::string> strings;
    std::streamoff spool_start=0,spool_end=0;
    std::size_t pcode_count=0;
};

struct DominatorIndex {
    struct AddressRange {
        std::uint64_t start = 0;
        std::uint64_t end = 0;
        std::size_t block = 0;
    };
    std::vector<AddressRange> ranges;
    std::vector<std::size_t> tin;
    std::vector<std::size_t> tout;
    bool ready = false;

    std::optional<std::size_t> find_block(std::uint64_t address) const {
        auto it = std::upper_bound(ranges.begin(), ranges.end(), address,
            [](std::uint64_t value, const AddressRange& range) {
                return value < range.start;
            });
        if (it == ranges.begin()) return std::nullopt;
        --it;
        if (address < it->start || address > it->end) return std::nullopt;
        return it->block;
    }

    bool dominates(std::uint64_t source_address, std::uint64_t target_address) const {
        const auto source = find_block(source_address);
        const auto target = find_block(target_address);
        if (!source || !target || *source >= tin.size() || *target >= tin.size()) return false;
        if (*source == *target) return true;
        constexpr std::size_t invalid = std::numeric_limits<std::size_t>::max();
        if (tin[*source] == invalid || tin[*target] == invalid ||
            tout[*source] == invalid || tout[*target] == invalid) return false;
        return tin[*source] <= tin[*target] && tin[*target] < tout[*source];
    }
};

static std::optional<std::uint64_t> parse_dominator_address(const std::string& raw) {
    if (raw.empty()) return std::nullopt;
    std::string value = raw;
    const auto colon = value.rfind(':');
    if (colon != std::string::npos) value = value.substr(colon + 1);
    if (value.rfind("0x", 0) == 0 || value.rfind("0X", 0) == 0) value = value.substr(2);
    try {
        std::size_t used = 0;
        const auto parsed = std::stoull(value, &used, 16);
        if (used == value.size()) return parsed;
    } catch (...) {}
    try {
        std::size_t used = 0;
        const auto parsed = std::stoull(value, &used, 10);
        if (used == value.size()) return parsed;
    } catch (...) {}
    return std::nullopt;
}

// Build a compact dominator tree once per function. Queries then become O(1)
// after block lookup instead of rebuilding std::map/std::set dominator sets
// for every source/target pair.
static std::unique_ptr<DominatorIndex> build_dominator_index(const FunctionMeta& function) {
    auto result = std::make_unique<DominatorIndex>();
    const std::size_t n = function.basic_blocks.size();
    if (n == 0) return result;

    constexpr std::size_t invalid = std::numeric_limits<std::size_t>::max();
    std::unordered_map<std::string, std::size_t> ids;
    ids.reserve(n * 2);
    result->ranges.reserve(n);

    std::size_t entry = 0;
    std::uint64_t best = std::numeric_limits<std::uint64_t>::max();
    bool have_entry = false;

    for (std::size_t i = 0; i < n; ++i) {
        const auto& block = function.basic_blocks[i];
        const auto lo = parse_dominator_address(block.start);
        const auto hi = parse_dominator_address(block.end);
        if (lo && hi && *hi >= *lo) {
            result->ranges.push_back({*lo, *hi, i});
            if (!have_entry || *lo < best) {
                best = *lo;
                entry = i;
                have_entry = true;
            }
        }
        const std::string key = block.id.empty() ? block.start : block.id;
        if (!key.empty()) ids[key] = i;
    }

    if (!have_entry) return result;
    std::sort(result->ranges.begin(), result->ranges.end(),
        [](const auto& a, const auto& b) {
            if (a.start != b.start) return a.start < b.start;
            return a.end < b.end;
        });

    std::vector<std::vector<std::size_t>> successors(n), predecessors(n);
    for (std::size_t i = 0; i < n; ++i) {
        for (const auto& successor : function.basic_blocks[i].successors) {
            const auto it = ids.find(successor);
            if (it == ids.end()) continue;
            successors[i].push_back(it->second);
            predecessors[it->second].push_back(i);
        }
        auto& succ = successors[i];
        std::sort(succ.begin(), succ.end());
        succ.erase(std::unique(succ.begin(), succ.end()), succ.end());
        auto& pred = predecessors[i];
        std::sort(pred.begin(), pred.end());
        pred.erase(std::unique(pred.begin(), pred.end()), pred.end());
    }

    // Iterative DFS avoids recursion on large or adversarial CFGs.
    std::vector<unsigned char> visited(n, 0);
    std::vector<std::size_t> cursor(n, 0), postorder;
    std::vector<std::size_t> stack;
    stack.reserve(n);
    postorder.reserve(n);
    stack.push_back(entry);
    visited[entry] = 1;
    while (!stack.empty()) {
        const std::size_t node = stack.back();
        if (cursor[node] < successors[node].size()) {
            const std::size_t next = successors[node][cursor[node]++];
            if (!visited[next]) {
                visited[next] = 1;
                stack.push_back(next);
            }
        } else {
            postorder.push_back(node);
            stack.pop_back();
        }
    }
    std::vector<std::size_t> rpo(postorder.rbegin(), postorder.rend());
    if (rpo.empty()) return result;

    std::vector<std::size_t> rpo_number(n, invalid), idom(n, invalid);
    for (std::size_t i = 0; i < rpo.size(); ++i) rpo_number[rpo[i]] = i;
    idom[entry] = entry;

    auto intersect = [&](std::size_t left, std::size_t right) {
        while (left != right) {
            while (rpo_number[left] > rpo_number[right]) left = idom[left];
            while (rpo_number[right] > rpo_number[left]) right = idom[right];
        }
        return left;
    };

    bool changed = true;
    std::size_t rounds = 0;
    const std::size_t max_rounds = rpo.size() + 1;
    while (changed && rounds++ < max_rounds) {
        changed = false;
        for (std::size_t k = 1; k < rpo.size(); ++k) {
            const std::size_t node = rpo[k];
            std::size_t new_idom = invalid;
            for (const std::size_t pred : predecessors[node]) {
                if (idom[pred] == invalid) continue;
                new_idom = new_idom == invalid ? pred : intersect(pred, new_idom);
            }
            if (new_idom != invalid && idom[node] != new_idom) {
                idom[node] = new_idom;
                changed = true;
            }
        }
    }

    std::vector<std::vector<std::size_t>> children(n);
    for (std::size_t node : rpo) {
        if (node != entry && idom[node] != invalid) children[idom[node]].push_back(node);
    }
    result->tin.assign(n, invalid);
    result->tout.assign(n, invalid);

    std::size_t timer = 0;
    std::vector<std::pair<std::size_t, std::size_t>> walk;
    walk.reserve(rpo.size());
    result->tin[entry] = timer++;
    walk.emplace_back(entry, 0);
    while (!walk.empty()) {
        auto& frame = walk.back();
        const std::size_t node = frame.first;
        if (frame.second < children[node].size()) {
            const std::size_t child = children[node][frame.second++];
            result->tin[child] = timer++;
            walk.emplace_back(child, 0);
        } else {
            result->tout[node] = timer;
            walk.pop_back();
        }
    }
    result->ready = true;
    return result;
}

static unsigned resolve_worker_count(unsigned requested, std::size_t tasks,
                                     std::size_t memory_per_worker_mib) {
    if (tasks == 0) return 1;
    const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    unsigned selected = requested;
    if (selected == 0) {
        std::uint64_t available_bytes = 0;
        std::ifstream meminfo("/proc/meminfo");
        std::string key, unit;
        std::uint64_t value = 0;
        while (meminfo >> key >> value >> unit) {
            if (key == "MemAvailable:") {
                available_bytes = value * 1024ull;
                break;
            }
        }
        const std::uint64_t per_worker = std::max<std::uint64_t>(1, memory_per_worker_mib) * 1024ull * 1024ull;
        const unsigned memory_workers = available_bytes == 0
            ? 1u
            : static_cast<unsigned>(std::max<std::uint64_t>(1, available_bytes / per_worker));
        selected = std::min(hw, memory_workers);
        selected = std::min(selected, 8u);
    }
    selected = std::max(1u, std::min(selected, 32u));
    selected = std::min<unsigned>(selected, static_cast<unsigned>(std::min<std::size_t>(tasks, 32)));
    return std::max(1u, selected);
}

struct SourceSpec { bool return_value=false; std::vector<int> memory_args; int memory_args_from=-1; };
struct SinkSpec { std::map<int,std::string> args; std::string title,severity="Medium"; std::vector<std::string> cwe; };
struct AllocatorContract { std::string family; };
struct ReleaseContract { std::string family; std::size_t pointer_arg=0; };
struct AsyncRetainContract { std::vector<std::size_t> pointer_args; std::string completion_api; };
struct AsyncCompletionContract { std::size_t pointer_arg=0; };
struct Contracts {
    std::unordered_map<std::string,SourceSpec> sources;
    std::unordered_map<std::string,SinkSpec> sinks;
    std::unordered_map<std::string,AllocatorContract> allocators;
    std::unordered_map<std::string,ReleaseContract> releases;
    std::unordered_map<std::string,AsyncRetainContract> async_retains;
    std::unordered_map<std::string,AsyncCompletionContract> async_completions;
};
static bool load_contracts(const fs::path& path, Contracts& c, std::string& error) {
    auto root=Json(json_object_from_file(path.c_str())); if(!root){error="cannot parse semantic contracts: "+path.string();return false;}
    json_object* src=obj_get(root.get(),"sources");
    if(src && json_object_get_type(src)==json_type_object){json_object_object_foreach(src,k,v){ SourceSpec x; x.return_value=jbool(v,"return_value"); for(auto* a:jarray(obj_get(v,"memory_args"))) x.memory_args.push_back(json_object_get_int(a)); x.memory_args_from=static_cast<int>(jint(v,"memory_args_from",-1)); c.sources[normalize_api(k)]=std::move(x); }}
    json_object* sinks=obj_get(root.get(),"sinks");
    if(sinks && json_object_get_type(sinks)==json_type_object){json_object_object_foreach(sinks,k,v){ SinkSpec x; x.title=jstr(v,"title","Untrusted input reaches sensitive operation");x.severity=jstr(v,"severity","Medium"); for(auto* a:jarray(obj_get(v,"cwe")))x.cwe.emplace_back(json_object_get_string(a)); json_object* args=obj_get(v,"args"); if(args && json_object_get_type(args)==json_type_object){json_object_object_foreach(args,idx,role){try{x.args[std::stoi(idx)]=json_object_get_string(role);}catch(...){}}} c.sinks[normalize_api(k)]=std::move(x); }}
    json_object* allocators=obj_get(root.get(),"allocators");
    if(allocators && json_object_get_type(allocators)==json_type_object){json_object_object_foreach(allocators,k,v){const auto family=jstr(v,"family");if(!family.empty())c.allocators[normalize_api(k)]={family};}}
    json_object* releases=obj_get(root.get(),"releases");
    if(releases && json_object_get_type(releases)==json_type_object){json_object_object_foreach(releases,k,v){const auto family=jstr(v,"family");const auto arg=jint(v,"pointer_arg",0);if(!family.empty()&&arg>=0&&arg<64)c.releases[normalize_api(k)]={family,static_cast<std::size_t>(arg)};}}
    json_object* async_retains=obj_get(root.get(),"async_retains");
    if(async_retains && json_object_get_type(async_retains)==json_type_object){json_object_object_foreach(async_retains,k,v){AsyncRetainContract contract;contract.completion_api=normalize_api(jstr(v,"completion_api"));for(auto* a:jarray(obj_get(v,"pointer_args"))){const auto arg=json_object_get_int64(a);if(arg>=0&&arg<64)contract.pointer_args.push_back(static_cast<std::size_t>(arg));}std::sort(contract.pointer_args.begin(),contract.pointer_args.end());contract.pointer_args.erase(std::unique(contract.pointer_args.begin(),contract.pointer_args.end()),contract.pointer_args.end());if(!contract.pointer_args.empty()&&!contract.completion_api.empty())c.async_retains[normalize_api(k)]=std::move(contract);}}
    json_object* async_completions=obj_get(root.get(),"async_completions");
    if(async_completions && json_object_get_type(async_completions)==json_type_object){json_object_object_foreach(async_completions,k,v){const auto arg=jint(v,"pointer_arg",0);if(arg>=0&&arg<64)c.async_completions[normalize_api(k)]={static_cast<std::size_t>(arg)};}}
    return !c.sources.empty() && !c.sinks.empty();
}

struct Finding {
    std::string id,title,category,severity,confidence,status="suspected",description,recommendation;
    std::vector<std::string> evidence,cwe;
    std::map<std::string,std::string> location;
};
static std::string finding_key(const Finding& f) {
    auto get=[&](const std::string& k){auto it=f.location.find(k);return it==f.location.end()?std::string{}:it->second;};
    return f.category+"|"+get("entry")+"|"+get("address")+"|"+get("api")+"|"+get("argument_index")+"|"+f.title;
}
struct TaintSet { std::set<std::string> origins; bool add(const std::set<std::string>& x){bool changed=false;for(const auto& s:x){if(origins.size()>=MAX_ORIGINS_PER_VALUE)break;changed|=origins.insert(s).second;}return changed;} bool add(const std::string& x){if(origins.size()>=MAX_ORIGINS_PER_VALUE)return false;return origins.insert(x).second;} };
using TaintMap=std::unordered_map<std::string,TaintSet>;
static std::set<std::string> get_origins(const TaintMap& m,const std::string& key) {auto i=m.find(key);return i==m.end()?std::set<std::string>{}:i->second.origins;}
static bool tainted(const TaintMap& m,const std::string& key){auto i=m.find(key);return i!=m.end()&&!i->second.origins.empty();}
static bool add_origins(TaintMap& m,const std::string& key,const std::set<std::string>& s){if(key.empty()||s.empty())return false;auto it=m.find(key);if(it==m.end()){if(m.size()>=MAX_TRACKED_VALUE_KEYS)return false;it=m.emplace(key,TaintSet{}).first;}return it->second.add(s);}
static bool add_origin(TaintMap& m,const std::string& key,const std::string& s){if(key.empty()||s.empty())return false;auto it=m.find(key);if(it==m.end()){if(m.size()>=MAX_TRACKED_VALUE_KEYS)return false;it=m.emplace(key,TaintSet{}).first;}return it->second.add(s);}
struct ParamState { std::vector<std::set<std::string>> values,memory,points_to; };
struct FunctionSummary {
    std::set<std::string> returns,return_points_to;
    std::map<std::string,std::string> return_families;
    std::set<std::size_t> freed_params,escaped_params;
    std::map<std::size_t,std::string> async_pending_params,async_completed_params;
    std::vector<std::set<std::string>> writes;
};
struct FunctionResult { FunctionSummary summary; std::size_t passes=0,ops=0,sinks=0; bool limited=false; };
struct AsyncPendingInfo { std::string submit_site, completion_api, submit_api; };
struct InterprocCallFrame {
    std::size_t caller_index = 0;
    std::string call_address;
    std::string callee_entry;
    std::string caller_result_key;
    std::string prior_result_symbol;
    bool had_prior_result_symbol=false;
    std::map<std::string, std::string> prior_symbols;
    std::set<std::string> had_prior_symbol;
    // The pre-call state is retained as a conservative bypass context when
    // the callsite does not dominate a later operation in the caller.
    std::map<std::string, bool> prior_constraints;
    std::map<std::string, std::string> prior_context_symbols;
    std::vector<std::string> prior_smt_clauses;
    std::map<std::string, unsigned> prior_smt_variables;
    std::vector<std::string> prior_route;
    std::size_t prior_call_depth = 0;
    bool prior_used_smt = false;
    bool prior_smt_uncertain = false;
};
struct InterprocPathContext {
    std::map<std::string, bool> constraints;
    std::map<std::string, std::string> symbols;
    std::vector<std::string> smt_clauses;
    std::map<std::string, unsigned> smt_variables;
    std::vector<std::string> route;
    std::vector<InterprocCallFrame> call_stack;
    std::string resume_address;
    std::size_t call_depth = 0;
    bool resume_pending = false;
    bool used_smt = false;
    bool smt_uncertain = false;
};
struct FlowCandidate {
    std::size_t function_index = 0;
    Operation operation;
    std::string api;
    int argument_index = -1;
    SinkSpec specification;
    std::set<std::string> origins;
};

class NativeAnalyzer {
public:
    NativeAnalyzer(fs::path export_path,fs::path out,Contracts contracts,
                   fs::path target_override = {}, std::string target_sha256 = {},
                   unsigned workers = 0)
      : export_path_(std::move(export_path)), out_(std::move(out)),
        target_override_(std::move(target_override)), target_sha256_(std::move(target_sha256)),
        contracts_(std::move(contracts)), workers_(workers) {}
    ~NativeAnalyzer() {
        std::error_code ec;
        if (!spool_path_.empty()) fs::remove(spool_path_, ec);
        if (export_quality_) json_object_put(export_quality_);
    }

    bool run(std::string& error) {
        const auto start=Clock::now();
        spool_path_=out_/".aura_pcode_spool.ndjson";
        if(!index_export(error)) return false;
        if(functions_.empty()){error="Ghidra NDJSON contained no function records";return false;}
        build_call_graph();
        build_dominator_indexes();
        analyse_all();
        analyze_concurrency();
        analysis_complete_ = warnings_.empty() && decompile_failed_ == 0;
        if (!write_outputs(error)) return false;
        std::error_code ec;
        fs::remove(spool_path_, ec);
        summary_seconds_=std::chrono::duration<double>(Clock::now()-start).count();
        return true;
    }
    const std::vector<Finding>& findings() const { return findings_; }
    const std::vector<FunctionMeta>& functions() const { return functions_; }
    const std::string& program_name() const { return program_name_; }
    std::size_t pcode_operations() const { return total_pcode_ops_; }
    std::size_t worklist_steps() const { return worklist_steps_; }
    bool analysis_complete() const { return analysis_complete_; }
private:
    fs::path export_path_,out_,spool_path_,target_override_;
    std::string target_sha256_;
    Contracts contracts_;
    unsigned workers_ = 0;
    std::vector<std::unique_ptr<DominatorIndex>> dominator_indexes_;
    std::string program_name_,executable_format_,language_id_,compiler_spec_id_,image_base_,ghidra_version_;
    std::map<std::string,std::size_t> entry_index_;
    std::vector<FunctionMeta> functions_;
    std::vector<std::vector<std::size_t>> callers_;
    std::vector<ParamState> incoming_;
    std::vector<FunctionSummary> summaries_;
    std::vector<std::unordered_map<std::string,std::vector<std::string>>> interproc_routes_;
    // Context-sensitive, origin-keyed path states. Each context carries one
    // feasible caller chain and a formal-to-root symbolic identity map.
    std::vector<std::unordered_map<std::string,std::vector<InterprocPathContext>>> interproc_path_contexts_;
    std::size_t interproc_path_context_count_=0;
    std::map<std::string,FlowCandidate> flow_candidates_;
    std::vector<Finding> findings_;
    std::unordered_set<std::string> emitted_;
    std::unordered_set<std::string> counted_source_sites_, counted_sink_sites_, counted_flash_sites_;
    std::unordered_set<std::string> warning_set_;
    std::unordered_map<std::string,std::size_t> finding_indices_;
    std::map<std::string,std::size_t> api_inventory_;
    std::map<std::string,std::size_t> semantic_counts_;
    std::vector<std::string> warnings_;
    json_object* export_quality_=nullptr;
    std::size_t total_pcode_ops_=0,total_basic_blocks_=0,call_sites_=0,indirect_call_sites_=0,resolved_indirect_=0,worklist_steps_=0,source_calls_=0,sink_calls_=0;
    std::size_t decompile_failed_=0,eligible_functions_=0,findings_taint_=0,findings_direct_=0;
    std::size_t flash_write_calls_=0, flash_erase_calls_=0, flash_protection_calls_=0, flash_verify_calls_=0;
    std::size_t cfg_path_checks_=0, cfg_path_rejections_=0, cfg_smt_queries_=0, cfg_smt_rejections_=0;
    std::size_t concurrency_thread_callbacks_=0, concurrency_unresolved_callbacks_=0, concurrency_shared_globals_=0, concurrency_race_candidates_=0;
    static constexpr std::size_t MAX_CFG_PATH_CHECKS=100000;
    static constexpr std::size_t MAX_CFG_SMT_QUERIES=512;
    bool cfg_smt_available_=false;
    std::string cfg_cache_entry_; std::vector<CfgOperation> cfg_cache_ops_; bool cfg_cache_loaded_=false, cfg_cache_limited_=false;
    std::size_t pcode_visits_=0;
    bool pcode_visit_limit_reached_=false, finding_limit_reached_=false, heap_limit_warned=false;
    double summary_seconds_=0.0;
    bool analysis_complete_=false;

    bool index_export(std::string& error) {
        std::ifstream in(export_path_,std::ios::binary); if(!in){error="cannot open Ghidra NDJSON: "+export_path_.string();return false;}
        std::ofstream spool(spool_path_,std::ios::binary|std::ios::trunc); if(!spool){error="cannot create P-code spool file";return false;}
        std::string line; std::size_t line_no=0; std::optional<std::size_t> active;
        bool program_seen=false, summary_seen=false, line_too_long=false;
        BoundedLineReader line_reader(in);
        while(line_reader.next(line,MAX_NDJSON_LINE_BYTES,line_too_long)){
            if(g_stop_requested){error="analysis interrupted by user while indexing NDJSON";return false;}
            ++line_no;
            if(line_too_long){error="NDJSON line exceeds 64 MiB at line "+std::to_string(line_no)+"; input was drained without unbounded allocation";return false;}
            if(trim(line).empty())continue;
            std::string parse_error; auto row=parse_json_line(line,&parse_error);
            if(!row){error="invalid NDJSON at line "+std::to_string(line_no)+": "+parse_error;return false;}
            std::string rec=jstr(row.get(),"record");
            if (summary_seen) { error="record appears after final summary at line "+std::to_string(line_no); return false; }
            if(rec=="program"){
                if (program_seen || summary_seen || active) { error="duplicate or out-of-order program record at line "+std::to_string(line_no); return false; }
                if(jint(row.get(),"schema_version",0)!=3){error="unsupported or missing Ghidra NDJSON schema_version at line "+std::to_string(line_no)+" (expected 3)";return false;}
                program_seen=true;
                program_name_=jstr(row.get(),"name","unknown");executable_format_=jstr(row.get(),"executable_format");language_id_=jstr(row.get(),"language_id");compiler_spec_id_=jstr(row.get(),"compiler_spec_id");image_base_=jstr(row.get(),"image_base");ghidra_version_=jstr(row.get(),"ghidra_version");
            } else if(rec=="function_begin"){
                if(!program_seen || summary_seen){error="function_begin outside program record sequence at line "+std::to_string(line_no);return false;}
                if(active){error="nested function_begin record at line "+std::to_string(line_no);return false;}
                if(functions_.size()>=500000){error="function inventory reached its 500,000-function safety ceiling";return false;}
                FunctionMeta f; f.name=jstr(row.get(),"name","<unknown>");f.entry=jstr(row.get(),"entry");f.signature=jstr(row.get(),"signature");f.calling_convention=jstr(row.get(),"calling_convention");f.external=jbool(row.get(),"external");f.thunk=jbool(row.get(),"thunk");f.import_stub=jbool(row.get(),"import_stub");f.eligible=jbool(row.get(),"analysis_eligible",!f.external&&!f.thunk&&!f.import_stub);
                for(auto* p:jarray(obj_get(row.get(),"parameters"))){
                    std::set<std::string> keys; f.param_names.push_back(jstr(p,"name"));
                    for(const char* arr:{"storage_varnodes","high_storage_varnodes"}) for(auto* vn:jarray(obj_get(p,arr))){auto v=parse_vn(vn);if(!v.key.empty())keys.insert(v.key);}
                    f.param_keys.push_back(std::move(keys));
                }
                for(auto* r:jarray(obj_get(row.get(),"references"))){
                    std::string s=jstr(r,"target_string");if(!s.empty())f.strings.push_back(std::move(s));
                }
                f.spool_start=static_cast<std::streamoff>(spool.tellp());
                if (f.entry.empty()) { error="function_begin record has no entry address at line "+std::to_string(line_no); return false; }
                if (entry_index_.count(f.entry)) { error="duplicate function entry "+f.entry+" at line "+std::to_string(line_no); return false; }
                auto index=functions_.size(); entry_index_[f.entry]=index; functions_.push_back(std::move(f)); active=index;
                if(jstr(row.get(),"decompile_error").size() && functions_.back().eligible) ++decompile_failed_;
                if(functions_.back().eligible) ++eligible_functions_;
                analyse_reference_strings(functions_.back());
            } else if(rec=="reference"){
                if(!active || summary_seen){error="reference record outside a function at line "+std::to_string(line_no);return false;}
                if(jstr(row.get(),"function_entry")!=functions_[*active].entry){error="reference function entry mismatch at line "+std::to_string(line_no);return false;}
                std::string s=jstr(row.get(),"target_string");if(!s.empty())functions_[*active].strings.push_back(std::move(s));
            } else if(rec=="basic_block"){
                if(!active || summary_seen){error="basic_block record outside a function at line "+std::to_string(line_no);return false;}
                if(jstr(row.get(),"function_entry")!=functions_[*active].entry){error="basic block function entry mismatch at line "+std::to_string(line_no);return false;}
                CfgBasicBlock block; block.id=jstr(row.get(),"id"); block.start=jstr(row.get(),"start"); block.end=jstr(row.get(),"end");
                for(auto* successor:jarray(obj_get(row.get(),"successors"))){ if(json_object_get_type(successor)==json_type_string) block.successors.emplace_back(json_object_get_string(successor)); }
                if(block.id.empty()||block.start.empty()||block.end.empty()){error="basic_block record is missing id/start/end at line "+std::to_string(line_no);return false;}
                if(functions_[*active].basic_blocks.size()>=200000){error="basic-block count exceeded 200,000 for function "+functions_[*active].entry;return false;}
                if(total_basic_blocks_>=MAX_TOTAL_BASIC_BLOCKS){error="global basic-block inventory reached the 2,000,000-block safety ceiling";return false;}
                functions_[*active].basic_blocks.push_back(std::move(block));
                ++total_basic_blocks_;
            } else if(rec=="pcode"){
                if(!active || summary_seen){error="P-code record outside a function at line "+std::to_string(line_no);return false;}
                auto& f=functions_[*active];
                if(jstr(row.get(),"function_entry")!=f.entry){error="P-code function entry mismatch at line "+std::to_string(line_no);return false;}
                if(f.pcode_count>=5'000'000){error="per-function P-code count exceeded the 5,000,000-operation safety ceiling for "+f.entry;return false;}
                if(total_pcode_ops_>=MAX_TOTAL_EXPORTED_PCODE_OPS){error="global exported P-code inventory reached the 10,000,000-operation safety ceiling";return false;}
                spool.write(line.data(),static_cast<std::streamsize>(line.size()));spool.put('\n');
                if (!spool) { error="P-code spool write failed (disk full or filesystem error) at NDJSON line "+std::to_string(line_no); return false; }
                ++f.pcode_count;++total_pcode_ops_;
                auto op=parse_operation(row.get());
                if(op.call.valid){
                    if(op.call.indirect){++indirect_call_sites_;if(op.call.resolved_by_reference&&!op.call.target_candidates.empty())++resolved_indirect_;}
                    else ++call_sites_;
                    if(!op.call.name.empty())++api_inventory_[op.call.name];
                    if(!op.call.indirect&&!op.call.target_entry.empty()) {
                        f.callees.push_back(op.call.target_entry);
                        f.internal_call_sites.push_back({op.address,op.call.target_entry});
                    } else if(op.call.indirect&&op.call.resolved_by_reference){
                        f.callees.insert(f.callees.end(),op.call.target_candidates.begin(),op.call.target_candidates.end());
                        if(op.call.target_candidates.empty()&&!op.call.target_entry.empty()) {
                            f.callees.push_back(op.call.target_entry);
                            f.internal_call_sites.push_back({op.address,op.call.target_entry});
                        } else for(const auto& candidate:op.call.target_candidates)
                            f.internal_call_sites.push_back({op.address,candidate});
                    }
                }
            } else if(rec=="function_end"){
                if(!active || summary_seen){error="function_end without function_begin at line "+std::to_string(line_no);return false;}
                if(jstr(row.get(),"entry")!=functions_[*active].entry){error="function_end entry mismatch at line "+std::to_string(line_no);return false;}
                functions_[*active].spool_end=static_cast<std::streamoff>(spool.tellp()); active.reset();
            } else if(rec=="summary"){
                if(!program_seen || active || summary_seen){error="duplicate or misplaced summary record at line "+std::to_string(line_no);return false;}
                summary_seen=true;
                if(export_quality_)json_object_put(export_quality_);
                export_quality_=obj_get(row.get(),"export_quality");if(export_quality_)json_object_get(export_quality_);
            } else {
                error="unknown NDJSON record type '"+rec+"' at line "+std::to_string(line_no);return false;
            }
        }
        spool.flush();
        if (!spool) { error="P-code spool flush failed (disk full or filesystem error)"; return false; }
        if(!in.eof()){error="error reading NDJSON stream";return false;}
        if(active){error="unterminated function record at end of NDJSON";return false;}
        if(!program_seen || program_name_.empty()){error="NDJSON program header is missing";return false;}
        if(!summary_seen || !export_quality_){error="NDJSON export footer is missing; refusing to report a partial export as completed";return false;}
        const auto expected_functions=jint(export_quality_,"functions_total",-1);
        const auto expected_eligible=jint(export_quality_,"functions_analysis_eligible",-1);
        const auto expected_pcode=jint(export_quality_,"pcode_ops_exported",-1);
        if(expected_functions<0 || expected_eligible<0 || expected_pcode<0){error="Ghidra export footer is missing required consistency counters";return false;}
        if(static_cast<std::size_t>(expected_functions)!=functions_.size()) {
            error="Ghidra export footer function count does not match streamed function records";return false;
        }
        if(static_cast<std::size_t>(expected_eligible)!=eligible_functions_) {
            error="Ghidra export footer eligible-function count does not match streamed function records";return false;
        }
        if(static_cast<std::size_t>(expected_pcode)!=total_pcode_ops_) {
            error="Ghidra export footer P-code count does not match streamed P-code records";return false;
        }
        return true;
    }
    void analyse_reference_strings(const FunctionMeta& f) {
        static const std::regex secret_re("(password|passwd|pwd|api[_-]?key|access[_-]?token|secret|private[_-]?key|authorization|bearer)[=: ]",std::regex::icase);
        for(const auto& text:f.strings){
            if(std::regex_search(text,secret_re)){
                Finding x; x.title="Potential hard-coded credential or secret string";x.category="embedded_secret_candidate";x.severity="Medium";x.confidence="low";x.status="informational";
                x.description="A referenced string resembles a credential, token, or secret assignment. String content alone does not prove that the value is active or sensitive; the value is redacted in this report.";
                x.evidence={"Function: "+f.name+"@"+f.entry,"Referenced string matched a credential-like keyword pattern; value redacted.","Evidence source: Ghidra data reference string metadata."};
                x.recommendation="Check whether the referenced value is a live credential. Replace embedded secrets with per-device provisioning and rotation; remove unused test credentials.";
                x.location={{"function",f.name},{"entry",f.entry},{"api","string-reference"}};x.cwe={"CWE-798"};emit(std::move(x));
            }
        }
    }
    void build_call_graph(){
        callers_.resize(functions_.size());incoming_.resize(functions_.size());summaries_.resize(functions_.size());
        interproc_routes_.resize(functions_.size());
        interproc_path_contexts_.resize(functions_.size());
        for(std::size_t i=0;i<functions_.size();++i){
            for(const auto& entry:functions_[i].callees){auto it=entry_index_.find(entry);if(it!=entry_index_.end()&&functions_[it->second].eligible)callers_[it->second].push_back(i);}
            incoming_[i].values.resize(functions_[i].param_keys.size());incoming_[i].memory.resize(functions_[i].param_keys.size());
            incoming_[i].points_to.resize(functions_[i].param_keys.size());
            summaries_[i].writes.resize(functions_[i].param_keys.size());
        }
        for(auto& v:callers_){std::sort(v.begin(),v.end());v.erase(std::unique(v.begin(),v.end()),v.end());}
    }
    void add_warning(const std::string& warning) {
        if (warning_set_.insert(warning).second) warnings_.push_back(warning);
    }
    bool emit(Finding x){
        if(findings_.size()>=MAX_FINDINGS){
            if(!finding_limit_reached_){finding_limit_reached_=true;add_warning("Finding output reached the hard safety limit of "+std::to_string(MAX_FINDINGS)+" unique records; further findings were suppressed.");}
            return false;
        }
        auto k=finding_key(x);
        if(!emitted_.insert(k).second)return false;
        finding_indices_[k]=findings_.size();
        findings_.push_back(std::move(x));
        return true;
    }
    bool update_param_state(std::size_t callee,std::size_t arg,
                            const std::set<std::string>& val,const std::set<std::string>& mem,
                            const std::set<std::string>& pts,const std::vector<std::string>& route){
        if(arg>=incoming_[callee].values.size()) return false;
        bool c=false;
        for(const auto& s:val) if(incoming_[callee].values[arg].size()<MAX_ORIGINS_PER_VALUE)c|=incoming_[callee].values[arg].insert(s).second;
        for(const auto& s:mem) if(incoming_[callee].memory[arg].size()<MAX_ORIGINS_PER_VALUE)c|=incoming_[callee].memory[arg].insert(s).second;
        for(const auto& s:pts) if(incoming_[callee].points_to[arg].size()<64)c|=incoming_[callee].points_to[arg].insert(s).second;
        for(const auto& origin:val) { auto& r=interproc_routes_[callee][origin]; for(const auto& part:route) if(r.size()<32 && std::find(r.begin(),r.end(),part)==r.end()) r.push_back(part); }
        for(const auto& origin:mem) { auto& r=interproc_routes_[callee][origin]; for(const auto& part:route) if(r.size()<32 && std::find(r.begin(),r.end(),part)==r.end()) r.push_back(part); }
        return c;
    }
    static std::string location_base(const std::string& loc) { const auto p=loc.find("::"); return p==std::string::npos?loc:loc.substr(0,p); }
    static std::string location_field(const std::string& loc) { const auto p=loc.find("::"); return p==std::string::npos?"*":loc.substr(p+2); }
    static std::string location_key(const std::string& object,const std::string& field) { return object+"::"+(field.empty()?"0":field); }
    std::string allocator_family(const std::string& api) const {
        const auto custom=contracts_.allocators.find(api);
        if(custom!=contracts_.allocators.end())return custom->second.family;
        static const std::unordered_map<std::string,std::string> families={
            {"malloc","c-heap"},{"calloc","c-heap"},{"realloc","c-heap"},{"reallocarray","c-heap"},
            {"aligned_alloc","c-heap"},{"memalign","c-heap"},{"valloc","c-heap"},{"pvalloc","c-heap"},
            {"strdup","c-heap"},{"strndup","c-heap"},
            {"operator_new","cpp-new"},{"operator new","cpp-new"},{"_Znwm","cpp-new"},{"_Znwj","cpp-new"},
            {"operator_new_array","cpp-new-array"},{"operator new[]","cpp-new-array"},{"_Znam","cpp-new-array"},{"_Znaj","cpp-new-array"},
            {"kmalloc","kernel-heap"},{"kzalloc","kernel-heap"},{"vmalloc","kernel-heap"},{"vzalloc","kernel-heap"},{"kcalloc","kernel-heap"},
            {"kvzalloc","kernel-heap"},{"kvmalloc","kernel-heap"},{"kmalloc_array","kernel-heap"},{"kcalloc_node","kernel-heap"},{"kvcalloc","kernel-heap"},{"kvmalloc_array","kernel-heap"},{"vmalloc_user","kernel-heap"},{"vmalloc_exec","kernel-heap"},{"memdup_user","kernel-heap"},{"vmemdup_user","kernel-heap"},{"kmemdup","kernel-heap"},{"kstrdup","kernel-heap"},{"alloc_pages","kernel-page"},{"alloc_page","kernel-page"},{"get_zeroed_page","kernel-page"},{"__get_free_pages","kernel-page"},
            {"kmem_cache_alloc","kernel-slab"},{"kmem_cache_zalloc","kernel-slab"},{"kmem_cache_alloc_node","kernel-slab"},{"kmem_cache_alloc_trace","kernel-slab"},
            {"devm_kmalloc","devm-heap"},{"devm_kzalloc","devm-heap"},{"devm_kmalloc_array","devm-heap"},{"devm_kmemdup","devm-heap"},{"devm_kstrdup","devm-heap"},
            {"dma_alloc_coherent","dma-heap"},{"dma_alloc_attrs","dma-heap"},{"dma_pool_alloc","dma-pool"},{"mmap","mmap"},
            {"ioremap","ioremap"},{"ioremap_wc","ioremap"},{"ioremap_cache","ioremap"},{"ioremap_prot","ioremap"},
            {"heapalloc","windows-heap"},{"rtlallocateheap","windows-heap"},{"localalloc","windows-local"},{"globalalloc","windows-global"},
            {"allocatepool","efi-pool"},{"allocatepages","efi-pages"},
            {"sqlite3_malloc","sqlite-heap"},{"sqlite3_malloc64","sqlite-heap"},
            {"g_malloc","glib-heap"},{"g_malloc0","glib-heap"},{"g_try_malloc","glib-heap"},
            {"g_realloc","glib-heap"},{"xfalloc","xf-heap"}
        };
        const auto it=families.find(api);return it==families.end()?std::string{}:it->second;
    }
    bool is_heap_allocator(const std::string& api) const { return !allocator_family(api).empty(); }
    std::string release_family(const std::string& api) const {
        const auto custom=contracts_.releases.find(api);
        if(custom!=contracts_.releases.end())return custom->second.family;
        static const std::unordered_map<std::string,std::string> families={
            {"free","c-heap"},{"cfree","c-heap"},
            {"operator_delete","cpp-new"},{"operator delete","cpp-new"},{"_ZdlPv","cpp-new"},{"_ZdaPv","cpp-new-array"},{"operator_delete_array","cpp-new-array"},{"operator delete[]","cpp-new-array"},
            {"kfree","kernel-heap"},{"kfree_sensitive","kernel-heap"},{"vfree","kernel-heap"},{"kvfree","kernel-heap"},{"kvfree_sensitive","kernel-heap"},{"__free_pages","kernel-page"},{"__free_page","kernel-page"},{"free_pages","kernel-page"},{"free_page","kernel-page"},{"put_page","kernel-page"},
            {"kmem_cache_free","kernel-slab"},{"devm_kfree","devm-heap"},{"dma_free_coherent","dma-heap"},{"dma_free_attrs","dma-heap"},{"dma_pool_free","dma-pool"},{"munmap","mmap"},
            {"iounmap","ioremap"},{"heapfree","windows-heap"},{"rtlfreeheap","windows-heap"},{"localfree","windows-local"},{"globalfree","windows-global"},
            {"freepool","efi-pool"},{"freepages","efi-pages"},
            {"sqlite3_free","sqlite-heap"},{"g_free","glib-heap"},{"xfree","xf-heap"}
        };
        const auto it=families.find(api);return it==families.end()?std::string{}:it->second;
    }
    bool is_release_api(const std::string& api) const { return !release_family(api).empty(); }
    std::size_t release_pointer_argument(const std::string& api) const {
        const auto custom=contracts_.releases.find(api);
        if(custom!=contracts_.releases.end())return custom->second.pointer_arg;
        if(api=="devm_kfree") return 1;       // devm_kfree(dev, ptr)
        if(api=="dma_free_coherent"||api=="dma_free_attrs") return 2; // dma_free_*(dev, size, cpu_addr, ...)
        if(api=="dma_pool_free"||api=="kmem_cache_free") return 1;
        if(api=="heapfree"||api=="rtlfreeheap") return 2; // HeapFree(heap, flags, ptr)
        return 0;
    }
    static std::string field_suffix(const std::string& loc) {
        const auto p=loc.find("::"); return p==std::string::npos?std::string{}:loc.substr(p);
    }
    static std::string add_field_offset(const std::string& object,std::optional<std::int64_t> offset) {
        const std::string base=location_base(object);
        if(!offset) return base+"::*";
        std::int64_t prior=0; const auto suffix=field_suffix(object);
        if(suffix.size()>2 && suffix!="::*") {
            try { prior=std::stoll(suffix.substr(2),nullptr,0); } catch(...) { return base+"::*"; }
        }
        std::int64_t combined=0;
        if(__builtin_add_overflow(prior,*offset,&combined)) return base+"::*";
        return base+"::"+std::to_string(combined);
    }
    static std::set<std::string> pointer_targets(const std::unordered_map<std::string,std::set<std::string>>& map,const std::string& key) {
        const auto it=map.find(key); return it==map.end()?std::set<std::string>{}:it->second;
    }
    static std::string pointer_field_for(const Operation& op) {
        if(op.mnemonic=="PTRSUB" && op.inputs.size()>1 && op.inputs[1].const_value)
            return std::to_string(*op.inputs[1].const_value);
        if(op.mnemonic=="PTRADD" && op.inputs.size()>2 && op.inputs[1].const_value && op.inputs[2].const_value) {
            std::int64_t scaled=0;if(__builtin_mul_overflow(*op.inputs[1].const_value,*op.inputs[2].const_value,&scaled))return {};
            return std::to_string(scaled);
        }
        if((op.mnemonic=="INT_ADD"||op.mnemonic=="INT_SUB") && op.inputs.size()>1) {
            if(op.inputs[1].const_value) { if(op.mnemonic=="INT_SUB"&&*op.inputs[1].const_value==std::numeric_limits<std::int64_t>::min())return {};return std::to_string((op.mnemonic=="INT_SUB"?-1:1)*(*op.inputs[1].const_value)); }
            if(op.inputs[0].const_value) { if(op.mnemonic=="INT_SUB"&&*op.inputs[0].const_value==std::numeric_limits<std::int64_t>::min())return {};return std::to_string((op.mnemonic=="INT_SUB"?-1:1)*(*op.inputs[0].const_value)); }
        }
        return {};
    }
    std::set<std::string> resolve_pointer_slots(const std::string& key,
        const std::unordered_map<std::string,std::set<std::string>>& points_to,
        const std::unordered_map<std::string,std::set<std::size_t>>& aliases) const {
        auto slots=pointer_targets(points_to,key);
        if(slots.empty()) {
            const auto a=aliases.find(key);
            if(a!=aliases.end()) for(auto p:a->second) slots.insert("param:"+std::to_string(p));
        }
        if(slots.empty()&&!key.empty()) slots.insert("vn:"+key);
        return slots;
    }
    static std::string path_symbol(const Varnode& value) {
        if(value.constant || value.space=="const" || value.space=="constaddr")
            return "CONST:"+value.offset+":"+std::to_string(value.size);
        return value.key;
    }
    std::string root_symbol_for(const FunctionMeta& f,const InterprocPathContext& context,
                                const Varnode& value) const {
        if(value.constant || value.space=="const" || value.space=="constaddr")
            return path_symbol(value);
        const auto it=context.symbols.find(value.key);
        return it==context.symbols.end()?(f.entry+"::"+value.key):it->second;
    }
    static std::optional<std::uint64_t> address_u64(const std::string& raw) {
        if(raw.empty()) return std::nullopt;
        std::string value=raw;
        const auto colon=value.rfind(':'); if(colon!=std::string::npos) value=value.substr(colon+1);
        if(value.rfind("0x",0)==0||value.rfind("0X",0)==0)value=value.substr(2);
        try { std::size_t used=0; const auto parsed=std::stoull(value,&used,16); if(used==value.size())return parsed; } catch(...) {}
        try { std::size_t used=0; const auto parsed=std::stoull(value,&used,10); if(used==value.size())return parsed; } catch(...) {}
        return std::nullopt;
    }
    void build_dominator_indexes() {
        dominator_indexes_.clear();
        dominator_indexes_.resize(functions_.size());
        std::size_t candidates = 0;
        for (const auto& function : functions_) if (!function.basic_blocks.empty()) ++candidates;
        if (candidates == 0) return;

        const unsigned jobs = resolve_worker_count(workers_, candidates, 128);
        std::cout << "[AURA] Precomputing CFG dominator indexes for " << candidates
                  << " functions using " << jobs << " worker(s).\n";

        std::atomic<std::size_t> next{0};
        std::vector<std::string> errors(functions_.size());
        std::vector<std::thread> pool;
        pool.reserve(jobs);
        for (unsigned worker = 0; worker < jobs; ++worker) {
            pool.emplace_back([&]() {
                for (;;) {
                    const std::size_t index = next.fetch_add(1, std::memory_order_relaxed);
                    if (index >= functions_.size()) break;
                    if (functions_[index].basic_blocks.empty()) continue;
                    try {
                        dominator_indexes_[index] = build_dominator_index(functions_[index]);
                    } catch (const std::exception& ex) {
                        errors[index] = ex.what();
                    } catch (...) {
                        errors[index] = "unknown dominator-index construction error";
                    }
                }
            });
        }
        for (auto& thread : pool) thread.join();

        std::size_t built = 0, failed = 0;
        for (std::size_t i = 0; i < dominator_indexes_.size(); ++i) {
            if (dominator_indexes_[i] && dominator_indexes_[i]->ready) ++built;
            if (!errors[i].empty()) {
                ++failed;
                add_warning("Dominator index could not be cached for " + functions_[i].name +
                            "@" + functions_[i].entry + ": " + errors[i] +
                            "; dominance queries will conservatively return false.");
            }
        }
        std::cout << "[AURA] CFG dominator indexes ready: " << built
                  << " functions; " << failed << " failed.\\n";
    }

    bool block_dominates_address(const FunctionMeta& f,const std::string& dominator_address,
                                 const std::string& target_address) const {
        const auto da = address_u64(dominator_address);
        const auto ta = address_u64(target_address);
        if (!da || !ta || *da >= *ta || f.basic_blocks.empty()) return false;
        const auto found = entry_index_.find(f.entry);
        if (found == entry_index_.end() || found->second >= dominator_indexes_.size()) return false;
        const auto& index = dominator_indexes_[found->second];
        return index && index->ready && index->dominates(*da, *ta);
    }
    std::vector<InterprocPathContext> path_contexts_at(const FunctionMeta& f,const Operation& op,
        const std::string& origin,std::vector<std::string>* evidence=nullptr) {
        const auto at=origin.find('@'); const auto sep=origin.rfind(':');
        if(at==std::string::npos||sep==std::string::npos||sep<=at) {
            InterprocPathContext context; return {std::move(context)};
        }
        const std::string source_entry=origin.substr(at+1,sep-at-1);
        const std::string source_address=origin.substr(sep+1);
        const std::string start=source_entry==f.entry?source_address:
            (f.basic_blocks.empty()?std::string{}:f.basic_blocks.front().start);
        const auto fi=entry_index_.find(f.entry);
        std::vector<InterprocPathContext> incoming;
        if(fi!=entry_index_.end()) {
            const auto found=interproc_path_contexts_[fi->second].find(origin);
            if(found!=interproc_path_contexts_[fi->second].end()) incoming=found->second;
            const auto ri=interproc_routes_[fi->second].find(origin);
            if(source_entry!=f.entry && ri!=interproc_routes_[fi->second].end() && evidence)
                evidence->insert(evidence->end(),ri->second.begin(),ri->second.end());
        }
        if(incoming.empty()) incoming.emplace_back();
        // If a returned callsite dominates this instruction, every CFG path
        // to the instruction executes that callee. In that case the pre-call
        // bypass snapshot is not a valid alternative and must not erase the
        // callee's path predicates. For non-dominating calls we retain both
        // the returned and bypass contexts conservatively.
        bool mandatory_return_context=false;
        for(const auto& context:incoming)if(context.resume_pending&&
            block_dominates_address(f,context.resume_address,op.address))mandatory_return_context=true;
        if(mandatory_return_context){
            incoming.erase(std::remove_if(incoming.begin(),incoming.end(),[&](const auto& context){
                return !context.resume_pending||!block_dominates_address(f,context.resume_address,op.address);
            }),incoming.end());
        }
        std::vector<InterprocPathContext> surviving;
        surviving.reserve(incoming.size());
        for(auto context:incoming) {
            std::string segment_start=start;
            if(context.resume_pending){
                if(context.resume_address==op.address)continue; // a return is after the call instruction
                segment_start=context.resume_address;
            }
            if(segment_start.empty() || f.basic_blocks.empty()) {
                if(evidence)evidence->push_back("Interprocedural path-state unavailable for "+origin+" in "+f.entry+"; origin retained conservatively");
                surviving.push_back(std::move(context));
                continue;
            }
            const auto path=path_check(f,segment_start,op.address,&context); ++cfg_path_checks_;
            context.resume_pending=false;context.resume_address.clear();
            cfg_smt_available_=cfg_smt_available_||path.smt_available; cfg_smt_queries_+=path.smt_queries; cfg_smt_rejections_+=path.smt_rejections;
            if(path.status=="unreachable"||path.status=="infeasible_known") { ++cfg_path_rejections_; continue; }
            if(path.status=="reachable" && !f.internal_call_sites.empty() && origin.rfind("lifetime@",0)!=0) {
                std::set<std::string> path_blocks(path.blocks.begin(),path.blocks.end());
                bool awaiting_internal_return=false;
                for(const auto& callsite:f.internal_call_sites) {
                    const auto call_address=address_u64(callsite.address);
                    const auto operation_address=address_u64(op.address);
                    if(!call_address||!operation_address||*call_address>=*operation_address)continue;
                    const auto callee=entry_index_.find(callsite.target_entry);
                    if(callee==entry_index_.end()||!functions_[callee->second].eligible)continue;
                    std::string block_id;
                    for(const auto& block:f.basic_blocks) {
                        const auto lo=address_u64(block.start),hi=address_u64(block.end);
                        if(lo&&hi&&*call_address>=*lo&&*call_address<=*hi) {
                            block_id=block.id.empty()?block.start:block.id;break;
                        }
                    }
                    if(block_id.empty()||!path_blocks.count(block_id))continue;
                    const std::string expected_edge="Interprocedural call edge: "+f.entry+"@"+callsite.address+" -> "+callsite.target_entry;
                    if(std::find(context.route.begin(),context.route.end(),expected_edge)==context.route.end()) {
                        awaiting_internal_return=true;
                        if(evidence)evidence->push_back("Path context deferred: internal call "+callsite.address+" -> "+callsite.target_entry+" lies on the CFG path, but its matching callee-return state has not reached this origin yet.");
                        break;
                    }
                }
                if(awaiting_internal_return)continue;
            }
            if(evidence) {
                if(path.status=="reachable") {
                    std::string chain; for(const auto& b:path.blocks){if(!chain.empty())chain+=" -> ";chain+=b;}
                    evidence->push_back("Path segment "+f.entry+": "+segment_start+" -> "+op.address+" reachable; blocks="+chain+"; feasibility="+path.feasibility);
                    for(const auto& c:path.branch_conditions)evidence->push_back("Path predicate: "+c);
                } else evidence->push_back("Path segment inconclusive in "+f.entry+": "+path.status+" ("+path.reason+")");
            }
            if(path.status=="reachable") {
                bool contradiction=false;
                for(const auto& [atom,required]:path.path_constraints) {
                    auto existing=context.constraints.find(atom);
                    if(existing!=context.constraints.end() && existing->second!=required) { contradiction=true; break; }
                    context.constraints[atom]=required;
                }
                if(contradiction) { ++cfg_path_rejections_; continue; }
                context.smt_clauses=path.path_smt_clauses;
                context.smt_variables.clear();
                for(const auto& item:path.path_smt_variables)context.smt_variables[item.first]=item.second;
                context.used_smt=context.used_smt || path.feasibility=="smt_sat";
                context.smt_uncertain=context.smt_uncertain || path.feasibility=="smt_unknown_conservative";
                if(evidence) evidence->push_back("Global interprocedural path-state: "+std::to_string(context.constraints.size())+
                    " canonical predicate(s), "+std::to_string(context.smt_clauses.size())+
                    " SMT clause(s) across "+std::to_string(context.call_depth)+" call edge(s)");
            }
            surviving.push_back(std::move(context));
        }
        if(surviving.empty()&&evidence)evidence->push_back("Interprocedural path-state rejected: caller/callee branch predicates are contradictory or SMT-unsatisfiable for origin "+origin);
        return surviving;
    }
    void propagate_path_contexts(std::size_t callee,const std::string& origin,
                                 const FunctionMeta& caller,const Operation& call,
                                 const std::vector<std::string>& route) {
        if(callee>=functions_.size())return;
        std::vector<std::string> ignored;
        auto contexts=path_contexts_at(caller,call,origin,&ignored);
        if(contexts.empty())return;
        const auto& target=functions_[callee];
        const auto caller_it=entry_index_.find(caller.entry);
        if(caller_it==entry_index_.end())return;
        auto& destination=interproc_path_contexts_[callee][origin];
        for(auto& context:contexts) {
            if(context.call_stack.size()>=64){add_warning("Interprocedural return-state call-stack limit reached; deeper contexts remain inconclusive.");continue;}
            InterprocCallFrame frame;frame.caller_index=caller_it->second;frame.call_address=call.address;frame.callee_entry=target.entry;
            frame.caller_result_key=call.call.result.key;
            if(!frame.caller_result_key.empty()) { const auto prior_result=context.symbols.find(frame.caller_result_key); if(prior_result!=context.symbols.end()){frame.had_prior_result_symbol=true;frame.prior_result_symbol=prior_result->second;} }
            frame.prior_constraints=context.constraints;frame.prior_context_symbols=context.symbols;
            frame.prior_smt_clauses=context.smt_clauses;frame.prior_smt_variables=context.smt_variables;
            frame.prior_route=context.route;frame.prior_call_depth=context.call_depth;
            frame.prior_used_smt=context.used_smt;frame.prior_smt_uncertain=context.smt_uncertain;
            for(std::size_t p=0;p<target.param_keys.size() && p<call.call.args.size();++p) {
                const auto root=root_symbol_for(caller,context,call.call.args[p]);
                for(const auto& formal:target.param_keys[p]) {
                    auto prior=context.symbols.find(formal);
                    if(prior!=context.symbols.end()){frame.had_prior_symbol.insert(formal);frame.prior_symbols[formal]=prior->second;}
                    context.symbols[formal]=root;
                }
            }
            context.call_stack.push_back(std::move(frame));
            context.resume_pending=false;context.resume_address.clear();
            if(context.call_depth<256) ++context.call_depth;
            for(const auto& edge:route) if(context.route.size()<32 && std::find(context.route.begin(),context.route.end(),edge)==context.route.end())context.route.push_back(edge);
            const bool duplicate=std::any_of(destination.begin(),destination.end(),[&](const auto& old){
                if(old.constraints!=context.constraints||old.symbols!=context.symbols||old.smt_clauses!=context.smt_clauses||old.call_stack.size()!=context.call_stack.size())return false;
                for(std::size_t i=0;i<old.call_stack.size();++i)if(old.call_stack[i].caller_index!=context.call_stack[i].caller_index||old.call_stack[i].call_address!=context.call_stack[i].call_address)return false;
                return true;
            });
            if(duplicate)continue;
            if(destination.size()>=16 || interproc_path_context_count_>=100000) {
                add_warning("Interprocedural symbolic path-context budget reached; additional caller contexts are retained as inconclusive rather than merged unsafely.");
                continue;
            }
            destination.push_back(std::move(context));++interproc_path_context_count_;
        }
    }
    std::set<std::string> filter_path_origins(const FunctionMeta& f,const Operation& op,
        const std::set<std::string>& origins,std::vector<std::string>* evidence=nullptr) {
        std::set<std::string> kept;
        for(const auto& origin:origins) {
            auto contexts=path_contexts_at(f,op,origin,evidence);
            if(!contexts.empty()) kept.insert(origin);
        }
        return kept;
    }
    bool ownership_event_reaches(const FunctionMeta& f,const Operation& use,
                                 const std::string& event_address,
                                 std::vector<std::string>* evidence=nullptr) {
        if(event_address.empty()) return true; // unknown lifetime origin: retain conservatively
        const std::string synthetic_origin="lifetime@"+f.entry+":"+event_address;
        return !filter_path_origins(f,use,{synthetic_origin},evidence).empty();
    }
    std::vector<std::string> path_checked_origins(const FunctionMeta& f,const Operation& op,const std::set<std::string>& origins) {
        std::vector<std::string> evidence;
        (void)filter_path_origins(f,op,origins,&evidence);
        return evidence;
    }
    std::string origin_for(const FunctionMeta& f,const Operation& op,const std::string& api){return api+"@"+f.entry+":"+op.address;}
    bool is_cfg_expression_op(const std::string& m) const {
        static const std::unordered_set<std::string> supported={"COPY","BOOL_NEGATE","BOOL_AND","BOOL_OR","BOOL_XOR","INT_EQUAL","INT_NOTEQUAL","INT_LESS","INT_LESSEQUAL","INT_SLESS","INT_SLESSEQUAL","INT_ADD","INT_SUB","INT_MULT","INT_AND","INT_OR","INT_XOR","INT_LEFT","INT_RIGHT","INT_SRIGHT","INT_2COMP","INT_NEGATE"};
        return supported.count(m)>0;
    }
    void load_cfg_context(const FunctionMeta& f) {
        if(cfg_cache_loaded_ && cfg_cache_entry_==f.entry) return;
        cfg_cache_entry_=f.entry; cfg_cache_ops_.clear(); cfg_cache_loaded_=true; cfg_cache_limited_=false;
        if(f.basic_blocks.empty() || f.pcode_count>500000){cfg_cache_limited_=f.pcode_count>500000;return;}
        std::ifstream spool(spool_path_,std::ios::binary); if(!spool){cfg_cache_limited_=true;return;}
        spool.seekg(f.spool_start);std::string line;std::size_t captured=0;
        while(static_cast<std::streamoff>(spool.tellg())<f.spool_end && std::getline(spool,line)){
            if (line.empty()) continue;
            auto row = parse_json_line(line);
            if (!row) continue;
            auto op=parse_operation(row.get());
            if(op.mnemonic!="CBRANCH" && !is_cfg_expression_op(op.mnemonic)) continue;
            CfgOperation c;c.mnemonic=op.mnemonic;c.address=op.address;c.block_id=op.block_id;
            auto convert=[](const Varnode& v){CfgVarnode x;x.key=v.key;x.offset=v.offset;x.space=v.space;x.size=v.size;x.constant=v.constant;return x;};
            c.output=convert(op.output);for(const auto& v:op.inputs)c.inputs.push_back(convert(v));
            cfg_cache_ops_.push_back(std::move(c));
            if(++captured>250000){cfg_cache_ops_.clear();cfg_cache_limited_=true;break;}
        }
    }
    CfgPathResult path_check(const FunctionMeta& f,const std::string& start,const std::string& end,
                             const InterprocPathContext* context=nullptr) {
        if(cfg_path_checks_>=MAX_CFG_PATH_CHECKS){CfgPathResult r;r.status="inconclusive_limit";r.reason="global CFG path-check budget exhausted";return r;}
        load_cfg_context(f);
        if(cfg_cache_limited_){CfgPathResult r;r.status="inconclusive_limit";r.reason="CFG symbolic-operation capture reached its safety limit";return r;}
        const auto remaining=cfg_smt_queries_>=MAX_CFG_SMT_QUERIES?0:MAX_CFG_SMT_QUERIES-cfg_smt_queries_;
        std::vector<CfgOperation> normalized;
        normalized.reserve(cfg_cache_ops_.size());
        for(auto op:cfg_cache_ops_) {
            auto normalize=[&](CfgVarnode& value) {
                if(value.constant||value.space=="const"||value.space=="constaddr"||value.key.empty())return;
                if(context) {
                    const auto mapped=context->symbols.find(value.key);
                    if(mapped!=context->symbols.end()) { value.key=mapped->second; return; }
                }
                if(value.key.rfind(f.entry+"::",0)!=0)value.key=f.entry+"::"+value.key;
            };
            normalize(op.output); for(auto& input:op.inputs)normalize(input);
            normalized.push_back(std::move(op));
        }
        CfgPathSeed seed;
        if(context) {
            seed.path_constraints.assign(context->constraints.begin(),context->constraints.end());
            seed.smt_clauses=context->smt_clauses;
            seed.smt_variables.assign(context->smt_variables.begin(),context->smt_variables.end());
            seed.used_smt=context->used_smt;seed.smt_uncertain=context->smt_uncertain;
        }
        return analyze_cfg_path(f.basic_blocks,normalized,start,end,4096,remaining,seed);
    }
    void add_flow_finding(const FunctionMeta& f,const Operation& op,const std::string& api,int arg_index,const SinkSpec& spec,const std::set<std::string>& origins){
        if(origins.empty())return;
        const auto fi=entry_index_.find(f.entry);if(fi==entry_index_.end())return;
        const std::string key=f.entry+"|"+op.address+"|"+api+"|"+std::to_string(arg_index);
        auto it=flow_candidates_.find(key);
        if(it==flow_candidates_.end()){
            if(flow_candidates_.size()>=MAX_FINDINGS){
                if(!finding_limit_reached_){finding_limit_reached_=true;add_warning("Taint sink candidate collection reached the hard safety limit of "+std::to_string(MAX_FINDINGS)+" unique callsites; further candidates were suppressed.");}
                return;
            }
            FlowCandidate candidate;candidate.function_index=fi->second;candidate.operation=op;candidate.api=api;candidate.argument_index=arg_index;candidate.specification=spec;candidate.origins=origins;
            flow_candidates_.emplace(key,std::move(candidate));
        } else it->second.origins.insert(origins.begin(),origins.end());
    }
    void finalize_flow_findings(){
        for(const auto& [key,candidate]:flow_candidates_){
            (void)key;
            if(candidate.function_index>=functions_.size())continue;
            const auto& f=functions_[candidate.function_index];
            std::vector<std::string> path_evidence;
            const auto surviving_origins=filter_path_origins(f,candidate.operation,candidate.origins,&path_evidence);
            if(surviving_origins.empty())continue;
            bool uncertain=false;for(const auto& e:path_evidence)if(e.find("inconclusive")!=std::string::npos||e.find("unavailable")!=std::string::npos)uncertain=true;
            Finding x;x.title=candidate.specification.title;x.category="pcode_interprocedural_dataflow";x.severity=candidate.specification.severity;x.confidence=uncertain?"medium":"high";x.status="suspected";
            x.description="The native P-code engine connected modeled input data to a security-sensitive call argument. Path predicates are evaluated after the interprocedural data-flow and call-return state worklist reaches its fixed point. This remains a static candidate; destination bounds, validation, ABI details, and runtime behavior require review.";
            x.evidence={"Sink: "+candidate.api+"() at "+candidate.operation.address+" in "+f.name+" ("+f.entry+")","Tainted sink argument index: "+std::to_string(candidate.argument_index)};
            std::string joined;for(const auto& origin:surviving_origins){if(!joined.empty())joined+=", ";joined+=origin;}if(!joined.empty())x.evidence.push_back("Source origins: "+joined);
            for(const auto& e:path_evidence)x.evidence.push_back(e);
            const auto fi=entry_index_.find(f.entry);
            if(fi!=entry_index_.end())for(const auto& origin:surviving_origins){auto it=interproc_routes_[fi->second].find(origin);if(it!=interproc_routes_[fi->second].end())for(const auto& route:it->second)x.evidence.push_back("Interprocedural transfer: "+route);}
            x.evidence.push_back("Propagation: field-sensitive bounded points-to/heap slots, formal parameter and pointer-return summaries, and path-checked CFG transfer segments including call-return state.");
            x.recommendation="Review the callsite and source-to-sink path in Ghidra. Verify input validation, destination capacity, path feasibility, object ownership, and runtime reachability in an isolated test environment.";
            x.location={{"function",f.name},{"entry",f.entry},{"address",candidate.operation.address},{"api",candidate.api},{"argument_index",std::to_string(candidate.argument_index)}};x.cwe=candidate.specification.cwe;
            auto k=finding_key(x);auto found=finding_indices_.find(k);
            if(found!=finding_indices_.end()){
                auto& existing=findings_[found->second];std::string add="Additional source origins: ";bool any=false;
                for(const auto& origin:surviving_origins){bool present=false;for(const auto& e:existing.evidence)if(e.find(origin)!=std::string::npos){present=true;break;}if(!present){if(any)add+=", ";add+=origin;any=true;}}
                if(any)existing.evidence.push_back(add);
                continue;
            }
            if(emit(std::move(x)))++findings_taint_;
        }
    }
    void emit_direct(const FunctionMeta& f,const Operation& op,const std::string& api,std::string title,std::string category,std::string severity,std::string confidence,std::vector<std::string> cwe,std::string desc,std::vector<std::string> evidence,std::string remediation){
        Finding x;x.title=std::move(title);x.category=std::move(category);x.severity=std::move(severity);x.confidence=std::move(confidence);x.status=(x.severity=="Info"?"informational":"suspected");x.description=std::move(desc);x.recommendation=std::move(remediation);x.cwe=std::move(cwe);x.evidence.push_back("Callsite: "+f.name+"@"+f.entry+" at "+op.address);x.evidence.push_back("API: "+api+"()");for(auto& e:evidence)x.evidence.push_back(std::move(e));x.location={{"function",f.name},{"entry",f.entry},{"address",op.address},{"api",api}};const std::string count_category=x.category;if(emit(std::move(x))){++findings_direct_;semantic_counts_[count_category]++;}
    }
    void direct_call_checks(const FunctionMeta& f,const Operation& op,const std::string& api,const TaintMap& value_map){
        const auto& a=op.call.args;
        if(api=="gets") emit_direct(f,op,api,"Unbounded input API used","dangerous_input_api","High","high",{"CWE-242","CWE-120"},"gets() reads an arbitrary-length input without a destination-size parameter. The call establishes an unbounded write primitive; attacker reachability still needs validation.",{"Destination is argument[0]; API has no capacity argument."},"Replace gets() with a bounded input routine and enforce a maximum accepted length.");
        else if(api=="mktemp"||api=="tmpnam"||api=="tmpnam_r"||api=="tempnam") emit_direct(f,op,api,"Insecure temporary-name generation API","insecure_temporary_file","Medium","medium",{"CWE-377"},api+"() generates a temporary pathname without atomic creation guarantees. Race impact depends on subsequent use.",{"Direct P-code callsite; follow the returned pathname to its open/create operation."},"Use mkstemp()/mkostemp() or another atomic create primitive and retain the file descriptor.");
        else if((api=="chmod"||api=="fchmod")&&a.size()>1&&a[1].const_value&&((*a[1].const_value)&2)) emit_direct(f,op,api,"World-writable file mode configured","insecure_file_permissions","Medium","medium",{"CWE-732"},"The callsite supplies a mode containing the world-write bit. The effective mode and file ownership still require runtime review.",{"Mode argument contains octal 0002."},"Avoid world-writable permissions; use least-privilege ownership and an appropriate umask.");
        else if(api=="fchmodat"&&a.size()>2&&a[2].const_value&&((*a[2].const_value)&2)) emit_direct(f,op,api,"World-writable file mode configured","insecure_file_permissions","Medium","medium",{"CWE-732"},"The callsite supplies a mode containing the world-write bit.",{"Mode argument contains octal 0002."},"Avoid world-writable permissions; use least-privilege ownership and an appropriate umask.");
        else if((api=="ssl_ctx_set_verify"||api=="ssl_set_verify"||api=="wolfssl_ctx_set_verify"||api=="wolfssl_set_verify"||api=="mbedtls_ssl_conf_authmode")&&a.size()>1&&a[1].const_value&&*a[1].const_value==0) emit_direct(f,op,api,"TLS peer/certificate verification may be disabled","tls_configuration","High","medium",{"CWE-295"},"The call passes constant zero as the verification mode. Exact library semantics and the affected TLS context must be validated.",{"P-code argument[1] is constant zero."},"Enable peer and hostname verification and validate the trust chain.");
        else if(api=="curl_easy_setopt"&&a.size()>2&&a[1].const_value&&a[2].const_value){auto option=*a[1].const_value,setting=*a[2].const_value;if((option==64||option==81)&&setting==0)emit_direct(f,op,api,"curl TLS certificate/hostname verification disabled","tls_configuration","High","medium",{"CWE-295"},"curl_easy_setopt() receives zero for CURLOPT_SSL_VERIFYPEER or CURLOPT_SSL_VERIFYHOST.",{"Option argument[1]="+std::to_string(option)+", value argument[2]=0."},"Enable peer verification and hostname verification and configure a trusted CA bundle.");}
        static const std::unordered_set<std::string> weak_crypto={"md2","md4","md5","md5_init","md5_update","md5_final","evp_md5","sha1","sha1_init","sha1_update","sha1_final","evp_sha1","ripemd160","evp_ripemd160","rc4","evp_rc4","des_ecb_encrypt","des_cbc_encrypt","des_set_key","evp_des_ecb","evp_des_cbc","bf_ecb_encrypt","bf_set_key","idea_ecb_encrypt","rc2_ecb_encrypt"};
        static const std::unordered_set<std::string> weak_random={"rand","rand_r","random","random_r","lrand48","nrand48","drand48","erand48","srand","srandom","seed48","initstate"};
        static const std::unordered_set<std::string> old_tls={"sslv2_client_method","sslv2_server_method","sslv3_client_method","sslv3_server_method","tlsv1_client_method","tlsv1_server_method","tlsv1_1_client_method","tlsv1_1_server_method"};
        if(weak_crypto.count(api)) emit_direct(f,op,api,"Legacy cryptographic primitive requires usage review: "+api,"cryptographic_primitive_review","Info","high",{},"A direct call to a legacy cryptographic primitive was found. Presence alone does not prove a vulnerability; determine whether it protects credentials, authentication, signatures, or compatibility data.",{"Direct P-code callsite; semantic purpose is not inferred."},"Migrate security-sensitive uses to modern authenticated cryptographic constructions and approved hash/KDF algorithms.");
        else if(weak_random.count(api)) emit_direct(f,op,api,"Non-cryptographic PRNG requires security-context review: "+api,"noncryptographic_randomness_review","Info","high",{},"A general-purpose PRNG call was found. It is unsuitable as the sole source for cryptographic keys, tokens, or authentication challenges.",{"Direct P-code callsite; usage context remains unknown."},"Use an OS CSPRNG or vetted cryptographic random generator for security-sensitive values.");
        else if(old_tls.count(api)) emit_direct(f,op,api,"Legacy SSL/TLS method requires protocol review: "+api,"legacy_tls_protocol_review","Info","high",{},"An obsolete SSL/TLS method family is selected. The negotiated protocol and library build configuration require validation.",{"Direct P-code callsite."},"Remove obsolete methods and enforce a modern minimum TLS version.");
        // Attacker-controlled allocation and copy lengths deserve a separate
        // classification from tainted data buffers.
        auto size_tainted=[&](int i){return i>=0&&static_cast<std::size_t>(i)<a.size()&&tainted(value_map,a[i].key);};
        bool alloc_size_tainted = api=="malloc" ? size_tainted(0) : ((api=="calloc"||api=="reallocarray"||api=="kcalloc"||api=="kmalloc_array"||api=="kvcalloc") ? (size_tainted(0)||size_tainted(1)) : ((api=="realloc"||api=="g_realloc") ? size_tainted(1) : false));
        if(alloc_size_tainted) emit_direct(f,op,api,"Untrusted data influences allocation size","tainted_allocation_size","Medium","low",{"CWE-190","CWE-789"},"A modeled input source influences an allocation-size argument. Integer range, multiplication overflow, and allocation failure handling require review.",{"Tainted size argument reaches allocation API."},"Validate size ranges, check multiplication overflow, and impose application-specific allocation limits.");
        if((api=="memcpy"||api=="memmove")&&size_tainted(2)) emit_direct(f,op,api,"Untrusted data influences memory-copy length","tainted_copy_length","Medium","low",{"CWE-190","CWE-122"},"A modeled input source influences the byte-count argument of a memory-copy routine. Destination capacity and bounds checks require review.",{"Tainted length argument[2] reaches "+api+"()."},"Validate copy lengths against both source and destination capacities; use checked-size wrappers.");

        static const std::unordered_set<std::string> flash_write={"spi_flash_write","spi_nor_write","flash_write","flashrom_program","flashrom_write","mtd_write","nor_flash_write","write_flash","spi_mem_write","fspi_write"};
        static const std::unordered_set<std::string> flash_erase={"spi_flash_erase","spi_nor_erase","flash_erase","flashrom_erase","mtd_erase","nor_flash_erase","erase_flash","fspi_erase"};
        static const std::unordered_set<std::string> flash_protect={"spi_flash_lock","spi_nor_lock","flash_lock","lock_flash","set_write_protect","write_protect_enable","wp_enable","flash_wp_set","spi_flash_wp_enable","bioswe_lock_enable","bios_cntl_lock","flash_protect","lockdown_flash"};
        static const std::unordered_set<std::string> flash_verify={"spi_flash_verify","flash_verify","flashrom_verify","verify_firmware","verify_image","verify_signature","validate_firmware","check_firmware_signature","secure_boot_verify","verify_manifest"};
        const bool is_flash_write=flash_write.count(api)>0;
        const bool is_flash_erase=flash_erase.count(api)>0;
        if(is_flash_write||is_flash_erase||flash_protect.count(api)||flash_verify.count(api)){
            const std::string site=f.entry+":"+op.address+":"+api;
            if(counted_flash_sites_.insert(site).second){
                if(is_flash_write) ++flash_write_calls_;
                else if(is_flash_erase) ++flash_erase_calls_;
                else if(flash_protect.count(api)) ++flash_protection_calls_;
                else if(flash_verify.count(api)) ++flash_verify_calls_;
            }
            if(is_flash_write||is_flash_erase){
                std::vector<std::string> tainted_args;
                for(std::size_t i=0;i<a.size();++i) if(tainted(value_map,a[i].key)) tainted_args.push_back("argument["+std::to_string(i)+"]");
                if(!tainted_args.empty()){
                    std::string joined;for(const auto& x:tainted_args){if(!joined.empty())joined+=", ";joined+=x;}
                    emit_direct(f,op,api,"Untrusted data influences a firmware flash mutation operation","tainted_flash_mutation","High","medium",{"CWE-20","CWE-693"},"A modeled external-input origin reaches one or more parameters of a SPI/NOR flash write or erase API. The exact parameter semantics, authorization policy, address bounds, and update state machine must be verified.",{"Tainted parameters: "+joined,"Mutation class: "+std::string(is_flash_write?"write/program":"erase")},"Validate address and length against the flash layout, require authenticated update authorization, enforce protected-region policy, and verify the resulting image before boot.");
                } else {
                    emit_direct(f,op,api,"Firmware flash mutation path requires authorization and integrity review","spi_flash_mutation_review","Info","high",{},"A flash write/erase operation was identified. This is an inventory/review item, not a vulnerability by itself. Confirm authenticated authorization, address bounds, write-protect state, update sequencing, rollback policy, and post-write verification.",{"Mutation class: "+std::string(is_flash_write?"write/program":"erase"),"No modeled source-to-parameter flow was established by this rule."},"Review the complete caller chain and hardware protection state; require signed update metadata and verify the complete post-update image.");
                }
            }
        }
    }
    bool process_function(std::size_t index,std::queue<std::size_t>& queue,std::vector<bool>& queued){
        const auto& f=functions_[index]; if(!f.eligible||f.pcode_count==0)return false;
        TaintMap values,memory,heap_memory;
        std::unordered_map<std::string,std::set<std::string>> points_to,heap_pointer_values;
        std::unordered_map<std::string,std::string> ownership_state;
        std::unordered_map<std::string,std::string> ownership_release_site;
        std::unordered_map<std::string,std::string> ownership_family;
        std::unordered_map<std::string,AsyncPendingInfo> async_pending;
        std::unordered_map<std::string,std::vector<std::pair<std::string,std::string>>> async_completion_sites;
        std::unordered_map<std::string,std::set<std::size_t>> pointer_aliases;
        bool pointer_limit_warned=false;
        auto add_points_to=[&](const std::string& key,const std::string& target)->bool {
            if(key.empty()||target.empty())return false;
            auto it=points_to.find(key);
            if(it==points_to.end()){if(points_to.size()>=MAX_POINTER_VALUE_KEYS){if(!pointer_limit_warned){pointer_limit_warned=true;add_warning("Per-function points-to key budget reached 250,000; additional pointer aliases are omitted conservatively.");}return false;}it=points_to.emplace(key,std::set<std::string>{}).first;}
            if (it->second.size() >= 64) return false;
            return it->second.insert(target).second;
        };
        auto add_pointer_alias=[&](const std::string& key,std::size_t param)->bool {
            if (key.empty()) return false;
            auto it = pointer_aliases.find(key);
            if(it==pointer_aliases.end()){if(pointer_aliases.size()>=MAX_POINTER_VALUE_KEYS)return false;it=pointer_aliases.emplace(key,std::set<std::size_t>{}).first;}
            return it->second.insert(param).second;
        };
        const auto& in=incoming_[index];
        for(std::size_t p=0;p<f.param_keys.size();++p) for(const auto& key:f.param_keys[p]){
            add_pointer_alias(key,p);
            if(p<in.values.size())add_origins(values,key,in.values[p]);
            if(p<in.memory.size())add_origins(memory,key,in.memory[p]);
            if(p<in.points_to.size()&&!in.points_to[p].empty())for(const auto& target:in.points_to[p])add_points_to(key,target);
            else add_points_to(key,"param:"+std::to_string(p));
            if(p==1&&(lower(f.name)=="main"||lower(f.name)=="wmain")&&key.size()) add_origin(memory,key,"process-argv@"+f.entry);
        }
        FunctionResult result;result.summary.writes.resize(f.param_keys.size());
        for(std::size_t pass=0;pass<MAX_LOCAL_FIXPOINT_PASSES;++pass){
            // Ownership is a path/order state, not a monotone summary. Rebuild
            // it per linear P-code pass so fixed-point replays cannot invent a
            // double-free merely by revisiting the same release instruction.
            ownership_state.clear();ownership_release_site.clear();ownership_family.clear();
            async_pending.clear();async_completion_sites.clear();
            result.summary.async_pending_params.clear();result.summary.async_completed_params.clear();
            bool changed=false; result.passes=pass+1;
            std::ifstream spool(spool_path_,std::ios::binary);if(!spool){add_warning("Could not reopen P-code spool for "+f.name);return false;}
            spool.seekg(f.spool_start);std::string line;
            bool interrupted=false;
            auto propagate_path_alias=[&](const Operation& alias_op) {
                if(alias_op.output.key.empty() || alias_op.inputs.empty()) return;
                std::string source_symbol;
                bool same_source=true;
                for(const auto& input:alias_op.inputs) {
                    std::string candidate;
                    if(input.constant || input.space=="const" || input.space=="constaddr") candidate=path_symbol(input);
                    else candidate="nonconstant";
                    if(!candidate.empty()) {
                        if(source_symbol.empty()) source_symbol=candidate;
                        else if(source_symbol!=candidate) same_source=false;
                    }
                }
                if(!same_source || alias_op.inputs.size()>1) return;
                std::vector<std::string> origins;
                for(const auto& item:interproc_path_contexts_[index]) origins.push_back(item.first);
                for(const auto& origin:origins) {
                    auto contexts=path_contexts_at(f,alias_op,origin,nullptr);
                    auto& destination=interproc_path_contexts_[index][origin];
                    for(auto& context:contexts) {
                        const auto symbol=root_symbol_for(f,context,alias_op.inputs.front());
                        if(symbol.empty()) continue;
                        context.symbols[alias_op.output.key]=symbol;
                        const auto same=[&](const InterprocPathContext& old) {
                            return old.constraints==context.constraints && old.symbols==context.symbols && old.smt_clauses==context.smt_clauses && old.call_stack.size()==context.call_stack.size() && old.resume_pending==context.resume_pending && old.resume_address==context.resume_address;
                        };
                        if(std::none_of(destination.begin(),destination.end(),same) && destination.size()<16 && interproc_path_context_count_<100000) {
                            destination.push_back(std::move(context)); ++interproc_path_context_count_;
                        }
                    }
                }
            };
            while(static_cast<std::streamoff>(spool.tellg())<f.spool_end&&std::getline(spool,line)){
                if(g_stop_requested){interrupted=true;result.limited=true;add_warning("Analysis interrupted by user during P-code processing; remaining operations were not analyzed.");break;}
                if(pcode_visits_>=MAX_GLOBAL_PCODE_VISITS){pcode_visit_limit_reached_=true;result.limited=true;break;}
                ++pcode_visits_;
                if(line.empty()) continue;
                auto row=parse_json_line(line);
                if(!row) continue;
                auto op=parse_operation(row.get());++result.ops;
                if((op.mnemonic=="COPY" || op.mnemonic=="CAST" || op.mnemonic=="INDIRECT") && op.inputs.size()==1)
                    propagate_path_alias(op);
                if(op.call.valid){
                    const std::string& api=op.call.name;
                    if(!api.empty()){
                        auto src=contracts_.sources.find(api);
                        if(src!=contracts_.sources.end()){
                            const std::string site=f.entry+":"+op.address+":"+api;
                            if (counted_source_sites_.insert(site).second) ++source_calls_;
                            std::string origin=origin_for(f,op,api);
                            if(src->second.return_value)changed|=add_origin(values,op.call.result.key,origin);
                            std::vector<int> indexes=src->second.memory_args;
                            if(src->second.memory_args_from>=0) for(std::size_t k=static_cast<std::size_t>(src->second.memory_args_from);k<op.call.args.size();++k)indexes.push_back(static_cast<int>(k));
                            for(int ai:indexes)if(ai>=0&&static_cast<std::size_t>(ai)<op.call.args.size()){
                                const auto& arg=op.call.args[ai];changed|=add_origin(memory,arg.key,origin);
                                auto aliases=pointer_aliases.find(arg.key);
                                if(aliases!=pointer_aliases.end())for(auto p:aliases->second)if(p<result.summary.writes.size())if(result.summary.writes[p].size()<MAX_ORIGINS_PER_VALUE)result.summary.writes[p].insert(origin);
                            }
                        }
                        auto sink=contracts_.sinks.find(api);
                        if(sink!=contracts_.sinks.end()){
                            const std::string site=f.entry+":"+op.address+":"+api;
                            if (counted_sink_sites_.insert(site).second) ++sink_calls_;
                            for(const auto& [ai,role]:sink->second.args){if(ai<0||static_cast<std::size_t>(ai)>=op.call.args.size())continue;const auto& arg=op.call.args[ai];std::set<std::string> origins;
                                auto v=get_origins(values,arg.key);origins.insert(v.begin(),v.end());
                                if(role=="content"){auto m=get_origins(memory,arg.key);origins.insert(m.begin(),m.end());}
                                if(!origins.empty())add_flow_finding(f,op,api,ai,sink->second,origins);
                            }
                        }
                        direct_call_checks(f,op,api,values);
                    }
                    // Propagate interprocedural arguments only to Ghidra-resolved
                    // direct calls or callsites resolved by explicit XREF evidence.
                    // Propagate through all explicitly evidenced indirect-call
                    // candidates. Candidate union is conservative: every
                    // target is possible until value-set/path evidence narrows
                    // the dispatch. Unresolved CALLINDs are not guessed.
                    std::vector<std::string> targets;
                    if(!op.call.indirect){if(!op.call.target_entry.empty())targets.push_back(op.call.target_entry);}
                    else if(op.call.resolved_by_reference){
                        targets=op.call.target_candidates;
                        if(targets.empty()&&!op.call.target_entry.empty())targets.push_back(op.call.target_entry);
                    }
                    for(const auto& target_entry:targets){
                        auto callee_it=entry_index_.find(target_entry);
                        if(callee_it==entry_index_.end()||!functions_[callee_it->second].eligible)continue;
                        const auto ci=callee_it->second;
                        std::vector<std::string> call_route;
                        call_route.push_back("Interprocedural call edge: "+f.entry+"@"+op.address+" -> "+target_entry);
                        for(std::size_t ai=0;ai<op.call.args.size();++ai){
                            auto val=get_origins(values,op.call.args[ai].key);auto mem=get_origins(memory,op.call.args[ai].key);
                            auto all=val;all.insert(mem.begin(),mem.end());
                            const auto allowed=filter_path_origins(f,op,all,&call_route);
                            for(const auto& origin:allowed) propagate_path_contexts(ci,origin,f,op,call_route);
                            std::set<std::string> val_ok,mem_ok;
                            std::set_intersection(val.begin(),val.end(),allowed.begin(),allowed.end(),std::inserter(val_ok,val_ok.end()));
                            std::set_intersection(mem.begin(),mem.end(),allowed.begin(),allowed.end(),std::inserter(mem_ok,mem_ok.end()));
                            auto pts=pointer_targets(points_to,op.call.args[ai].key);
                            if(update_param_state(ci,ai,val_ok,mem_ok,pts,call_route)&&!queued[ci]){queue.push(ci);queued[ci]=true;}
                        }
                        const auto& sm=summaries_[ci];
                        if(!sm.returns.empty())changed|=add_origins(values,op.call.result.key,sm.returns);
                        if(!sm.return_points_to.empty()){
                            for(const auto& ref:sm.return_points_to){
                                if(ref.rfind("param:",0)==0){
                                    const auto sep=ref.find("::");
                                    const auto stop=sep==std::string::npos?ref.size():sep;
                                    std::size_t pi=0;try{pi=static_cast<std::size_t>(std::stoull(ref.substr(6,stop-6)));}catch(...){continue;}
                                    if(pi<op.call.args.size()){
                                        auto actual=pointer_targets(points_to,op.call.args[pi].key);
                                        if(actual.empty())actual.insert("param:"+std::to_string(pi));
                                        const std::string suffix=sep==std::string::npos?std::string{}:ref.substr(sep);
                                        for(const auto& target:actual) changed|=add_points_to(op.call.result.key,target+suffix);
                                    }
                                } else {
                                    changed|=add_points_to(op.call.result.key,ref);
                                    const auto family=sm.return_families.find(ref);
                                    if(family!=sm.return_families.end()) {
                                        const auto object=location_base(ref);
                                        ownership_state[object]="owned";
                                        ownership_family[object]=family->second;
                                    }
                                }
                            }
                        }
                        for(std::size_t pi=0;pi<sm.writes.size()&&pi<op.call.args.size();++pi)if(!sm.writes[pi].empty()){
                            changed|=add_origins(memory,op.call.args[pi].key,sm.writes[pi]);
                            auto aliases=pointer_aliases.find(op.call.args[pi].key);if(aliases!=pointer_aliases.end())for(auto p:aliases->second)if(p<result.summary.writes.size())for(const auto& origin:sm.writes[pi])if(result.summary.writes[p].size()<MAX_ORIGINS_PER_VALUE)result.summary.writes[p].insert(origin);
                        }
                        for(auto pi:sm.freed_params) if(pi<op.call.args.size()) {
                            const auto arg_targets=resolve_pointer_slots(op.call.args[pi].key,points_to,pointer_aliases);
                            for(const auto& target:arg_targets) { const auto object=location_base(target); ownership_state[object]="released"; ownership_release_site[object]=op.address; }
                        }
                        for(auto pi:sm.escaped_params) if(pi<op.call.args.size()) {
                            const auto arg_targets=resolve_pointer_slots(op.call.args[pi].key,points_to,pointer_aliases);
                            for(const auto& target:arg_targets) if(ownership_state[location_base(target)]=="owned") ownership_state[location_base(target)]="escaped";
                        }
                        for(const auto& [pi,completion_api]:sm.async_pending_params) if(pi<op.call.args.size()) {
                            const auto arg_targets=resolve_pointer_slots(op.call.args[pi].key,points_to,pointer_aliases);
                            for(const auto& target:arg_targets) async_pending[location_base(target)]={op.address,completion_api,"callee:"+target_entry};
                        }
                        for(const auto& [pi,completion_api]:sm.async_completed_params) if(pi<op.call.args.size() && !sm.async_pending_params.contains(pi)) {
                            const auto arg_targets=resolve_pointer_slots(op.call.args[pi].key,points_to,pointer_aliases);
                            for(const auto& target:arg_targets) async_completion_sites[location_base(target)].push_back({completion_api,op.address});
                        }
                    }
                    // Explicit API contracts model asynchronous pointer borrowing.
                    // A completion barrier is accepted only when it dominates the
                    // eventual release/use site; a nearby wait on another CFG path
                    // does not silently clear the pending borrow.
                    const auto retain_contract=contracts_.async_retains.find(api);
                    if(retain_contract!=contracts_.async_retains.end()) {
                        for(const auto arg_index:retain_contract->second.pointer_args) if(arg_index<op.call.args.size()) {
                            const auto formal_aliases=pointer_aliases.find(op.call.args[arg_index].key);
                            if(formal_aliases!=pointer_aliases.end()) {
                                for(const auto formal_index:formal_aliases->second)
                                    result.summary.async_pending_params[formal_index]=retain_contract->second.completion_api;
                            }
                            const auto async_targets=resolve_pointer_slots(op.call.args[arg_index].key,points_to,pointer_aliases);
                            for(const auto& target:async_targets) {
                                const auto object=location_base(target);
                                if(object.rfind("param:",0)==0) {
                                    try { const auto pi=static_cast<std::size_t>(std::stoull(object.substr(6))); result.summary.async_pending_params[pi]=retain_contract->second.completion_api; } catch(...) {}
                                    async_pending[object]={op.address,retain_contract->second.completion_api,api};
                                } else if(object.rfind("vn:",0)!=0) {
                                    async_pending[object]={op.address,retain_contract->second.completion_api,api};
                                }
                            }
                        }
                    }
                    const auto completion_contract=contracts_.async_completions.find(api);
                    if(completion_contract!=contracts_.async_completions.end() && completion_contract->second.pointer_arg<op.call.args.size()) {
                        const auto formal_aliases=pointer_aliases.find(op.call.args[completion_contract->second.pointer_arg].key);
                        if(formal_aliases!=pointer_aliases.end()) {
                            for(const auto formal_index:formal_aliases->second)
                                result.summary.async_completed_params[formal_index]=api;
                        }
                        const auto completion_targets=resolve_pointer_slots(op.call.args[completion_contract->second.pointer_arg].key,points_to,pointer_aliases);
                        for(const auto& target:completion_targets) {
                            const auto object=location_base(target);
                            if(object.rfind("param:",0)==0) {
                                try { const auto pi=static_cast<std::size_t>(std::stoull(object.substr(6))); result.summary.async_completed_params[pi]=api; } catch(...) {}
                            } else async_completion_sites[object].push_back({api,op.address});
                        }
                    }
                    // realloc/reallocarray/g_realloc have a two-outcome lifetime:
                    // on success the old object is released, on failure it remains
                    // valid. Preserve that uncertainty instead of treating the old
                    // pointer as definitely live or definitely freed.
                    if((api=="realloc"||api=="reallocarray"||api=="g_realloc")&&!op.call.args.empty()) {
                        const auto old_targets=resolve_pointer_slots(op.call.args[0].key,points_to,pointer_aliases);
                        for(const auto& target:old_targets) {
                            if(target.rfind("vn:",0)==0) continue;
                            const auto object=location_base(target);
                            const auto state=ownership_state.find(object);
                            if(state!=ownership_state.end()&&(state->second=="owned"||state->second=="escaped")) {
                                ownership_state[object]="maybe_released";
                                ownership_release_site[object]=op.address;
                            }
                        }
                    }
                    // Heap object and ownership summaries. Unknown allocator and
                    // release APIs remain conservative; object identity is bounded
                    // to a function/callsite and never guessed from raw integers.
                    if(is_heap_allocator(api) && !op.call.result.key.empty()) {
                        const std::string object="heap:"+f.entry+":"+op.address;
                        if(ownership_state.size()<MAX_POINTER_VALUE_KEYS || ownership_state.find(object)!=ownership_state.end()) {
                            changed|=add_points_to(op.call.result.key,object);
                            ownership_state[object]="owned";
                            ownership_family[object]=allocator_family(api);
                        } else if(!pointer_limit_warned){pointer_limit_warned=true;add_warning("Per-function heap ownership budget reached 250,000 abstract objects; later allocations are not tracked.");}
                    }
                    if(is_release_api(api)) {
                        const auto release_arg=release_pointer_argument(api);
                        if(release_arg<op.call.args.size()) {
                            // A callee may receive the caller's concrete heap object
                            // in its points-to set. Preserve the formal-parameter
                            // relation separately so the caller receives a freed-param
                            // summary even when the object identity is no longer
                            // represented as `param:<index>` inside the callee.
                            const auto formal_aliases=pointer_aliases.find(op.call.args[release_arg].key);
                            if(formal_aliases!=pointer_aliases.end()) {
                                for(const auto formal_index:formal_aliases->second)
                                    result.summary.freed_params.insert(formal_index);
                            }
                            const auto released_targets=resolve_pointer_slots(op.call.args[release_arg].key,points_to,pointer_aliases);
                            const auto expected_family=release_family(api);
                            for(const auto& target:released_targets) {
                                if(target.rfind("vn:",0)==0) continue; // unknown integer/pointer identity is not an ownership proof
                                const auto object=location_base(target); const auto state=ownership_state.find(object);
                                const auto async_it=async_pending.find(object);
                                if(async_it!=async_pending.end()) {
                                    bool completed_before_release=false;
                                    const auto completion_it=async_completion_sites.find(object);
                                    if(completion_it!=async_completion_sites.end()) {
                                        for(const auto& [completion_api,completion_site]:completion_it->second) {
                                            const auto completion_addr=address_u64(completion_site);
                                            const auto submit_addr=address_u64(async_it->second.submit_site);
                                            const auto release_addr=address_u64(op.address);
                                            if(completion_api==async_it->second.completion_api && completion_addr && release_addr &&
                                               (!submit_addr || *completion_addr>*submit_addr) &&
                                               block_dominates_address(f,completion_site,op.address)) {
                                                completed_before_release=true;break;
                                            }
                                        }
                                    }
                                    std::vector<std::string> async_path;
                                    if(!completed_before_release && ownership_event_reaches(f,op,async_it->second.submit_site,&async_path)) {
                                        std::vector<std::string> evidence={"Object: "+object,"Asynchronous submit API: "+async_it->second.submit_api,
                                            "Submit site: "+async_it->second.submit_site,"Required completion API: "+async_it->second.completion_api,
                                            "Release API: "+api,"Release site: "+op.address,
                                            "No matching completion call was proven to dominate this release."};
                                        evidence.insert(evidence.end(),async_path.begin(),async_path.end());
                                        emit_direct(f,op,api,"Heap object may be released while an asynchronous operation still borrows it","async_memory_lifetime","High","medium",{"CWE-416","CWE-362"},
                                            "A configured asynchronous API retains or borrows this pointer until its completion API runs. A release is reachable without a matching completion barrier dominating it; this is a concurrency-sensitive use-after-free candidate.",
                                            std::move(evidence),"Wait for the operation's completion before releasing the buffer, or transfer ownership using the API's documented completion contract.");
                                    }
                                }
                                const auto family_it=ownership_family.find(object);
                                const std::string actual_family=family_it==ownership_family.end()?std::string{}:family_it->second;
                                if(!actual_family.empty() && actual_family!=expected_family) {
                                    std::vector<std::string> evidence={"Object: "+object,"Allocated by family: "+actual_family,"Released by family: "+expected_family,"Release argument index: "+std::to_string(release_arg),"Release site: "+op.address};
                                    emit_direct(f,op,api,"Heap object may be released by an incompatible allocator family","memory_lifetime","High","medium",{"CWE-762"},"The abstract allocation family and release API family do not match. This can invoke undefined behavior or corrupt allocator metadata; custom wrappers and platform-specific aliases may require an explicit contract.",std::move(evidence),"Pair each allocation API with its documented release API; model custom allocator wrappers explicitly.");
                                    continue; // a mismatched release is not assumed to have freed the object
                                }
                                if(state!=ownership_state.end() && (state->second=="released"||state->second=="maybe_released")) {
                                    const bool prior_maybe=state->second=="maybe_released";
                                    std::vector<std::string> path_evidence;
                                    const auto previous=ownership_release_site.find(object);
                                    const std::string previous_site=previous==ownership_release_site.end()?std::string{}:previous->second;
                                    if(ownership_event_reaches(f,op,previous_site,&path_evidence)) {
                                        std::vector<std::string> evidence={"Object: "+object,"Allocator family: "+(actual_family.empty()?std::string("unknown"):actual_family),"Previous release: "+(previous_site.empty()?std::string("unknown"):previous_site),"Current release: "+op.address};
                                        evidence.insert(evidence.end(),path_evidence.begin(),path_evidence.end());
                                        emit_direct(f,op,api,prior_maybe?"Heap object may be released more than once after realloc":"Heap object may be released more than once","memory_lifetime","Medium",previous_site.empty()?"low":"medium",{"CWE-415"},prior_maybe?"The object was passed to realloc-family API. A successful realloc releases the old allocation while failure preserves it; a subsequent release through the old pointer may therefore double-release on the success path.":"A release operation may target an abstract heap object that was already released on a feasible path. Mutually exclusive release paths are filtered using the function CFG.",std::move(evidence),"Use only the pointer returned by realloc; handle allocation failure without freeing or dereferencing stale aliases.");
                                    }
                                } else if(object.rfind("param:",0)==0) {
                                    try { result.summary.freed_params.insert(static_cast<std::size_t>(std::stoull(object.substr(6)))); } catch(...) {}
                                }
                                ownership_state[object]="released";
                                ownership_release_site[object]=op.address;
                            }
                        }
                    }
                    // Non-local pointer escape: a pointer passed to an unresolved
                    // external call may be retained. Only summarized as escaped,
                    // never treated as transferred ownership without evidence.
                    if(!op.call.name.empty()) for(const auto& arg:op.call.args) {
                        const auto escaped_targets=resolve_pointer_slots(arg.key,points_to,pointer_aliases);
                        for(const auto& target:escaped_targets) if(location_base(target).rfind("param:",0)==0 && !is_release_api(api)) {
                            try { result.summary.escaped_params.insert(static_cast<std::size_t>(std::stoull(location_base(target).substr(6)))); } catch(...) {}
                        }
                    }
                } else {
                    // Field-sensitive heap memory: object identity is derived
                    // from pointer points-to sets; byte offsets distinguish fields.
                    if(op.mnemonic=="STORE"&&op.inputs.size()>=3){
                        const auto address=op.inputs[1].key;
                        auto origins=get_origins(values,op.inputs[2].key);auto more=get_origins(memory,op.inputs[2].key);origins.insert(more.begin(),more.end());
                        const auto slots=resolve_pointer_slots(address,points_to,pointer_aliases);
                        for(const auto& slot:slots){
                            const auto key=location_base(slot)+(field_suffix(slot).empty()?"::0":field_suffix(slot));
                            if(heap_memory.size()<250000 || heap_memory.find(key)!=heap_memory.end()) changed|=add_origins(heap_memory,key,origins);
                            else if(!heap_limit_warned){heap_limit_warned=true;add_warning("Per-function field-sensitive heap map reached 250,000 abstract slots; additional fields are conservatively omitted.");}
                            changed|=add_origins(memory,address,origins);
                            auto aliases=pointer_aliases.find(address);if(aliases!=pointer_aliases.end())for(auto p:aliases->second)if(p<result.summary.writes.size())for(const auto& origin:origins)if(result.summary.writes[p].size()<MAX_ORIGINS_PER_VALUE)result.summary.writes[p].insert(origin);
                            auto pval=pointer_targets(points_to,op.inputs[2].key);
                            if(!pval.empty() && (heap_pointer_values.size()<250000||heap_pointer_values.find(key)!=heap_pointer_values.end())) for(const auto& ptr:pval) if(heap_pointer_values[key].size()<64) changed|=heap_pointer_values[key].insert(ptr).second;
                            if(slot.rfind("param:",0)==0) { try { result.summary.escaped_params.insert(static_cast<std::size_t>(std::stoull(slot.substr(6)))); } catch(...) {} }
                        }
                    }
                    else if(op.mnemonic=="LOAD"&&op.inputs.size()>=2){
                        const auto slots=resolve_pointer_slots(op.inputs[1].key,points_to,pointer_aliases);
                        std::set<std::string> origins,loaded_ptrs;
                        for(const auto& slot:slots){
                            const auto key=location_base(slot)+(field_suffix(slot).empty()?"::*":field_suffix(slot));
                            auto exact=get_origins(heap_memory,key); origins.insert(exact.begin(),exact.end());
                            auto wildcard=get_origins(heap_memory,location_base(slot)+"::*"); origins.insert(wildcard.begin(),wildcard.end());
                            auto all=get_origins(heap_memory,location_base(slot)+"::0"); origins.insert(all.begin(),all.end());
                            const auto pit=heap_pointer_values.find(key);if(pit!=heap_pointer_values.end())loaded_ptrs.insert(pit->second.begin(),pit->second.end());
                        }
                        auto fallback=get_origins(memory,op.inputs[1].key);origins.insert(fallback.begin(),fallback.end());
                        changed|=add_origins(values,op.output.key,origins);
                        if(op.output.size>=static_cast<int>(sizeof(void*)))changed|=add_origins(memory,op.output.key,origins);
                        if(!loaded_ptrs.empty()) for(const auto& target:loaded_ptrs) changed|=add_points_to(op.output.key,target);
                        for(const auto& slot:slots) {
                            const auto state=ownership_state.find(location_base(slot));
                            if(state!=ownership_state.end()&&(state->second=="released"||state->second=="maybe_released")) {
                                const bool maybe_released=state->second=="maybe_released";
                                const auto release=ownership_release_site.find(location_base(slot));
                                const std::string release_site=release==ownership_release_site.end()?std::string{}:release->second;
                                std::vector<std::string> path_evidence;
                                if(ownership_event_reaches(f,op,release_site,&path_evidence)) {
                                    std::vector<std::string> evidence={"Object: "+location_base(slot),"Field: "+location_field(slot),"Release site: "+(release_site.empty()?std::string("unknown"):release_site)};
                                    evidence.insert(evidence.end(),path_evidence.begin(),path_evidence.end());
                                    emit_direct(f,op,"LOAD",maybe_released?"Heap field may be read through a stale realloc pointer":"Heap field may be read after release","memory_lifetime",maybe_released?"Medium":"High",release_site.empty()?"low":"medium",{"CWE-416"},maybe_released?"The pointer was passed to realloc-family API. On successful reallocation the old object is invalidated; on failure it remains valid. A field access through an old alias is therefore a possible use-after-free.":"A field-sensitive pointer target resolves to an object released on a feasible path. Mutually exclusive release/use paths are filtered using the function CFG; alias precision and allocator semantics still require validation.",std::move(evidence),"Use the pointer returned by realloc and update or invalidate every stale alias.");
                                }
                            }
                        }
                    }
                    else if(!op.output.key.empty()){
                        std::set<std::string> origins,mem_origins,aliases;
                        for(const auto& vn:op.inputs){auto v=get_origins(values,vn.key);origins.insert(v.begin(),v.end());auto m=get_origins(memory,vn.key);mem_origins.insert(m.begin(),m.end());auto al=pointer_targets(points_to,vn.key);aliases.insert(al.begin(),al.end());}
                        changed|=add_origins(values,op.output.key,origins);
                        if(op.mnemonic=="COPY"||op.mnemonic=="CAST"||op.mnemonic=="PTRSUB"||op.mnemonic=="PTRADD"||op.mnemonic=="INT_ADD"||op.mnemonic=="INT_SUB"||op.mnemonic=="MULTIEQUAL"||op.mnemonic=="INDIRECT") {
                            changed|=add_origins(memory,op.output.key,mem_origins);
                            const std::string field=pointer_field_for(op);
                            for(const auto& target:aliases) {
                                std::string adjusted=target;
                                if(op.mnemonic=="PTRSUB"||op.mnemonic=="PTRADD"||op.mnemonic=="INT_ADD"||op.mnemonic=="INT_SUB") adjusted=add_field_offset(target,field.empty()?std::optional<std::int64_t>{}:std::optional<std::int64_t>{parse_integer(field).value_or(0)});
                                changed|=add_points_to(op.output.key,adjusted);
                            }
                            for(const auto& vn:op.inputs){auto al=pointer_aliases.find(vn.key);if(al!=pointer_aliases.end())for(const auto p:al->second)add_pointer_alias(op.output.key,p);}
                        }
                    }
                }
                // LOAD has a more precise field-sensitive lifetime check above.
                // Avoid emitting a second generic pointer-use finding for the
                // same dereference instruction.
                if(op.mnemonic!="CALL"&&op.mnemonic!="CALLIND"&&op.mnemonic!="LOAD"){
                    for(const auto& vn:op.inputs){
                        const auto use_targets=resolve_pointer_slots(vn.key,points_to,pointer_aliases);
                        for(const auto& target:use_targets){const auto object=location_base(target);const auto it=ownership_state.find(object);
                            if(it!=ownership_state.end()&&(it->second=="released"||it->second=="maybe_released")) {
                                const bool maybe_released=it->second=="maybe_released";
                                const auto release=ownership_release_site.find(object);
                                const std::string release_site=release==ownership_release_site.end()?std::string{}:release->second;
                                std::vector<std::string> path_evidence;
                                if(ownership_event_reaches(f,op,release_site,&path_evidence)) {
                                    std::vector<std::string> evidence={"Object: "+object,"Operation: "+op.mnemonic+" at "+op.address,"Release site: "+(release_site.empty()?std::string("unknown"):release_site)};
                                    evidence.insert(evidence.end(),path_evidence.begin(),path_evidence.end());
                                    emit_direct(f,op,op.mnemonic,maybe_released?"Stale realloc pointer may be used after reallocation":"Pointer may be used after heap release","memory_lifetime",maybe_released?"Medium":"High",release_site.empty()?"low":"medium",{"CWE-416"},maybe_released?"This pointer aliases the pre-realloc object. A successful realloc invalidates it, while allocation failure leaves it valid; this is a conservative possible-use-after-free candidate.":"An input operand aliases an abstract heap object released on a feasible path. Mutually exclusive release/use paths are filtered using the function CFG.",std::move(evidence),"Use the pointer returned by realloc and do not dereference aliases to the original object.");
                                }
                            }
                        }
                    }
                }
                if(op.mnemonic=="RETURN"){
                    // Merge the path predicates observed on each return edge
                    // back into its immediate caller. The pre-call snapshot is
                    // also restored as a bypass context for non-dominating calls.
                    const auto path_index=entry_index_.find(f.entry);
                    if(path_index!=entry_index_.end()){
                        std::vector<std::string> active_origins;
                        for(const auto& item:interproc_path_contexts_[path_index->second])active_origins.push_back(item.first);
                        for(const auto& origin:active_origins){
                            std::vector<std::string> ignored_evidence;
                            auto returned=path_contexts_at(f,op,origin,&ignored_evidence);
                            for(auto& context:returned){
                                if(context.call_stack.empty())continue;
                                std::string returned_symbol;
                                if(!op.inputs.empty()) {
                                    const auto mapped_return=context.symbols.find(op.inputs.back().key);
                                    if(mapped_return!=context.symbols.end()) returned_symbol=mapped_return->second;
                                    else if(op.inputs.back().constant || op.inputs.back().space=="const" || op.inputs.back().space=="constaddr") returned_symbol=path_symbol(op.inputs.back());
                                }
                                auto frame=std::move(context.call_stack.back());context.call_stack.pop_back();
                                for(const auto& formal:functions_[index].param_keys){
                                    for(const auto& key:formal){
                                        const auto prior=frame.prior_symbols.find(key);
                                        if(frame.had_prior_symbol.count(key)&&prior!=frame.prior_symbols.end())context.symbols[key]=prior->second;
                                        else context.symbols.erase(key);
                                    }
                                }
                                if(!frame.caller_result_key.empty()) {
                                    if(!returned_symbol.empty()) context.symbols[frame.caller_result_key]=returned_symbol;
                                    else if(frame.had_prior_result_symbol) context.symbols[frame.caller_result_key]=frame.prior_result_symbol;
                                    else context.symbols.erase(frame.caller_result_key);
                                }
                                // Keep call_depth as provenance depth even after
                                // the active stack frame is popped; reports should
                                // explain that this path crossed a call/return edge.
                                context.resume_pending=true;context.resume_address=frame.call_address;
                                if(frame.caller_index>=interproc_path_contexts_.size())continue;
                                auto& destination=interproc_path_contexts_[frame.caller_index][origin];
                                const auto same=[&](const InterprocPathContext& old){
                                    if(old.resume_pending!=context.resume_pending||old.resume_address!=context.resume_address||old.constraints!=context.constraints||old.symbols!=context.symbols||old.smt_clauses!=context.smt_clauses||old.call_stack.size()!=context.call_stack.size())return false;
                                    for(std::size_t i=0;i<old.call_stack.size();++i)if(old.call_stack[i].caller_index!=context.call_stack[i].caller_index||old.call_stack[i].call_address!=context.call_stack[i].call_address)return false;
                                    return true;
                                };
                                if(!std::any_of(destination.begin(),destination.end(),same)&&destination.size()<16&&interproc_path_context_count_<100000){
                                    destination.push_back(context);++interproc_path_context_count_;
                                    const auto caller_index=frame.caller_index;
                                    if(caller_index<queued.size()&&!queued[caller_index]){queue.push(caller_index);queued[caller_index]=true;}
                                }
                                // Preserve the state before entering the callee.
                                // It represents a possible CFG route which bypasses
                                // a non-dominating callsite.
                                InterprocPathContext bypass=context;
                                bypass.constraints=std::move(frame.prior_constraints);
                                bypass.symbols=std::move(frame.prior_context_symbols);
                                bypass.smt_clauses=std::move(frame.prior_smt_clauses);
                                bypass.smt_variables=std::move(frame.prior_smt_variables);
                                bypass.route=std::move(frame.prior_route);
                                bypass.call_depth=frame.prior_call_depth;
                                bypass.used_smt=frame.prior_used_smt;bypass.smt_uncertain=frame.prior_smt_uncertain;
                                bypass.resume_pending=false;bypass.resume_address.clear();
                                auto& bypass_destination=interproc_path_contexts_[frame.caller_index][origin];
                                const auto bypass_same=[&](const InterprocPathContext& old){return !old.resume_pending&&old.constraints==bypass.constraints&&old.symbols==bypass.symbols&&old.smt_clauses==bypass.smt_clauses&&old.call_stack.size()==bypass.call_stack.size();};
                                if(frame.caller_index<interproc_path_contexts_.size()&&!std::any_of(bypass_destination.begin(),bypass_destination.end(),bypass_same)&&bypass_destination.size()<16&&interproc_path_context_count_<100000){
                                    bypass_destination.push_back(std::move(bypass));++interproc_path_context_count_;
                                }
                            }
                        }
                    }
                    if(!op.inputs.empty()){
                    const auto& ret=op.inputs.back();auto origins=get_origins(values,ret.key);auto mem=get_origins(memory,ret.key);origins.insert(mem.begin(),mem.end());result.summary.returns.insert(origins.begin(),origins.end());
                    const auto refs=pointer_targets(points_to,ret.key);
                    for(const auto& ref:refs){
                        if(result.summary.return_points_to.size()<64)result.summary.return_points_to.insert(ref);
                        const auto family=ownership_family.find(location_base(ref));
                        if(family!=ownership_family.end() && result.summary.return_families.size()<64) result.summary.return_families[ref]=family->second;
                        if(ref.rfind("param:",0)==0){try{result.summary.escaped_params.insert(static_cast<std::size_t>(std::stoull(location_base(ref).substr(6))));}catch(...){}}
                    }
                    }
                }
            }
            if(interrupted)break;
            if(pcode_visit_limit_reached_) break;
            if(!changed)break;
            if(pass+1==MAX_LOCAL_FIXPOINT_PASSES)result.limited=true;
        }
        result.passes=std::max<std::size_t>(1,result.passes);
        // Keep the latest, monotonic summaries. When they grow, callers must be
        // reprocessed to observe new return values and pointer write effects.
        bool summary_changed=false;
        for(const auto& x:result.summary.returns)summary_changed|=summaries_[index].returns.insert(x).second;
        for(const auto& x:result.summary.return_points_to)summary_changed|=summaries_[index].return_points_to.insert(x).second;
        for(const auto& [object,family]:result.summary.return_families){auto it=summaries_[index].return_families.find(object);if(it==summaries_[index].return_families.end()){summaries_[index].return_families.emplace(object,family);summary_changed=true;}}
        for(auto x:result.summary.freed_params)summary_changed|=summaries_[index].freed_params.insert(x).second;
        for(auto x:result.summary.escaped_params)summary_changed|=summaries_[index].escaped_params.insert(x).second;
        if(summaries_[index].async_pending_params!=result.summary.async_pending_params){summaries_[index].async_pending_params=result.summary.async_pending_params;summary_changed=true;}
        if(summaries_[index].async_completed_params!=result.summary.async_completed_params){summaries_[index].async_completed_params=result.summary.async_completed_params;summary_changed=true;}
        for(std::size_t p=0;p<result.summary.writes.size();++p)for(const auto& x:result.summary.writes[p])summary_changed|=summaries_[index].writes[p].insert(x).second;
        if(summary_changed) for(auto caller:callers_[index])if(!queued[caller]){queue.push(caller);queued[caller]=true;}
        if(result.limited && !pcode_visit_limit_reached_) add_warning("Local P-code fixed point reached its "+std::to_string(MAX_LOCAL_FIXPOINT_PASSES)+"-pass safety limit in "+f.name+"@"+f.entry+"; some loop-carried flows may remain unresolved.");
        return summary_changed;
    }
    void analyse_all(){
        std::queue<std::size_t> q;std::vector<bool> queued(functions_.size(),false);
        for(std::size_t i=0;i<functions_.size();++i)if(functions_[i].eligible&&functions_[i].pcode_count){q.push(i);queued[i]=true;}
        while(!q.empty()&&worklist_steps_<MAX_GLOBAL_WORKLIST_STEPS){
            if(g_stop_requested){add_warning("Analysis interrupted by user; results are partial and remaining functions were not analyzed.");break;}
            auto i=q.front();q.pop();queued[i]=false;++worklist_steps_;process_function(i,q,queued);
            if(g_stop_requested){add_warning("Analysis interrupted by user; results are partial and remaining functions were not analyzed.");break;}
            if(pcode_visit_limit_reached_){add_warning("Global P-code analysis reached its hard safety ceiling of "+std::to_string(MAX_GLOBAL_PCODE_VISITS)+" operation visits; remaining functions and passes were not analyzed.");break;}
        }
        if(!q.empty()&&worklist_steps_>=MAX_GLOBAL_WORKLIST_STEPS)add_warning("Interprocedural worklist reached its hard safety ceiling; remaining functions are listed as incomplete.");
        // Materialize findings only after data-flow and call-return path states
        // stabilize. This avoids preserving early-pass sink candidates that a
        // later callee return predicate proves infeasible.
        finalize_flow_findings();
    }
    void analyze_concurrency() {
        struct LockEvent { std::string key, address; bool acquire=false, exclusive=true; };
        struct MemoryEvent {
            std::size_t function_index=0;
            std::string object,address;
            bool write=false,atomic=false;
            std::map<std::string,bool> must_locks;
        };
        struct SpawnEvent {
            std::size_t parent=0,child=0;
            std::string address,handle_key,api,join_address;
        };
        struct JoinEvent { std::string handle_key,address,api; bool completion_barrier=true; };
        std::vector<std::vector<MemoryEvent>> accesses(functions_.size());
        std::vector<SpawnEvent> spawns;
        std::unordered_map<std::uint64_t,std::size_t> function_by_address;
        for(std::size_t i=0;i<functions_.size();++i)
            if(const auto value=address_u64(functions_[i].entry)) function_by_address[*value]=i;

        auto thread_start_index=[](const std::string& api)->std::optional<std::size_t> {
            if(api=="pthread_create") return 2;
            if(api=="thrd_create") return 1;
            if(api=="createthread" || api=="beginthreadex") return 2;
            if(api=="createremotethread") return 3;
            if(api=="xtaskcreate" || api=="xtaskcreatestatic" || api=="kthread_create" || api=="kthread_run") return 0;
            return std::nullopt;
        };
        auto thread_join_api=[](const std::string& api) {
            return api=="pthread_join" || api=="thrd_join" || api=="waitforsingleobject" ||
                   api=="kthread_stop";
        };
        auto thread_handle_arg=[](const std::string& api)->std::size_t {
            if(api=="pthread_join" || api=="thrd_join" || api=="waitforsingleobject" || api=="kthread_stop") return 0;
            return 0;
        };
        auto lock_kind=[](const std::string& api)->std::optional<std::pair<bool,bool>> {
            // pair = (is_lock, exclusive). Try-lock calls are intentionally
            // omitted: without proving their success branch they cannot guard.
            static const std::unordered_map<std::string,std::pair<bool,bool>> kinds={
                {"pthread_mutex_lock",{true,true}},
                {"pthread_mutex_unlock",{false,true}},
                {"mutex_lock",{true,true}},{"mutex_unlock",{false,true}},
                {"mtx_lock",{true,true}},{"mtx_unlock",{false,true}},
                {"pthread_rwlock_rdlock",{true,false}},{"pthread_rwlock_wrlock",{true,true}},
                {"pthread_rwlock_unlock",{false,true}},
                {"pthread_spin_lock",{true,true}},{"pthread_spin_unlock",{false,true}},
                {"raw_spin_lock",{true,true}},{"raw_spin_unlock",{false,true}},
                {"spin_lock",{true,true}},{"spin_unlock",{false,true}},
                {"spin_lock_bh",{true,true}},{"spin_unlock_bh",{false,true}},
                {"spin_lock_irqsave",{true,true}},{"spin_unlock_irqrestore",{false,true}},
                {"entercriticalsection",{true,true}},{"leavecriticalsection",{false,true}},
                {"acquiresrwlockexclusive",{true,true}},{"releasesrwlockexclusive",{false,true}},
                {"acquiresrwlockshared",{true,false}},{"releasesrwlockshared",{false,false}},
                {"os_unfair_lock_lock",{true,true}},{"os_unfair_lock_unlock",{false,true}}
            };
            const auto it=kinds.find(api); if(it==kinds.end()) return std::nullopt; return it->second;
        };
        auto atomic_call_kind=[](const std::string& api)->std::optional<bool> {
            // Return whether the atomic primitive writes. Atomic-vs-atomic
            // accesses are not C/C++ data races; mixed atomic/plain accesses are.
            if(api.rfind("atomic_load",0)==0 || api=="atomic_read") return false;
            if(api.rfind("atomic_store",0)==0 || api=="atomic_set") return true;
            if(api.rfind("atomic_exchange",0)==0 || api.rfind("atomic_compare_exchange",0)==0 ||
               api.rfind("sync_",0)==0 || api.rfind("interlocked",0)==0 ||
               api.rfind("atomic_fetch_",0)==0) return true;
            return std::nullopt;
        };

        std::size_t scanned_operations=0;
        constexpr std::size_t kMaxConcurrencyOps=5'000'000;
        constexpr std::size_t kMaxConcurrencySpawns=100'000;
        constexpr std::size_t kMaxConcurrencyEvents=2'000'000;
        for(std::size_t fi=0;fi<functions_.size();++fi) {
            const auto& f=functions_[fi];
            if(!f.eligible || f.pcode_count==0) continue;
            std::ifstream spool(spool_path_,std::ios::binary);
            if(!spool) { add_warning("Concurrency pass could not reopen the P-code spool; race analysis is incomplete."); return; }
            spool.seekg(f.spool_start);
            std::string line;
            std::vector<LockEvent> lock_events;
            std::vector<JoinEvent> joins;
            std::unordered_map<std::string,std::string> value_aliases;
            std::unordered_map<std::string,std::uint64_t> address_values;
            std::unordered_map<std::string,std::string> loaded_thread_handles;

            auto resolve_alias=[&](std::string key) {
                std::set<std::string> seen;
                for(unsigned depth=0;depth<16 && !key.empty() && seen.insert(key).second;++depth) {
                    const auto it=value_aliases.find(key); if(it==value_aliases.end()) break; key=it->second;
                }
                return key;
            };
            auto pointer_identity=[&](const Varnode& v) {
                if(v.const_value) return std::string("global:")+std::to_string(static_cast<std::uint64_t>(*v.const_value));
                const auto key=resolve_alias(v.key);
                if(key.rfind("const:",0)==0) {
                    const auto end=key.find(':',6);
                    try { return std::string("global:")+std::to_string(std::stoull(key.substr(6,end==std::string::npos?std::string::npos:end-6),nullptr,16)); } catch(...) {}
                }
                const auto it=address_values.find(key);
                if(it!=address_values.end()) return std::string("global:")+std::to_string(it->second);
                return key;
            };
            auto pointer_object=[&](const Varnode& v)->std::optional<std::string> {
                if(v.const_value && (v.space=="const" || v.space=="constaddr"))
                    return std::string("global:")+std::to_string(static_cast<std::uint64_t>(*v.const_value));
                if(v.space=="ram") {
                    if(const auto address=address_u64(v.offset)) return std::string("global:")+std::to_string(*address);
                }
                const auto key=pointer_identity(v);
                if(key.rfind("global:",0)==0) return key;
                const auto it=address_values.find(key);
                if(it!=address_values.end()) return std::string("global:")+std::to_string(it->second);
                return std::nullopt;
            };

            while(static_cast<std::streamoff>(spool.tellg())<f.spool_end && std::getline(spool,line)) {
                if(g_stop_requested) { add_warning("Concurrency pass interrupted; remaining thread/global access events were not analyzed."); return; }
                if(++scanned_operations>kMaxConcurrencyOps) { add_warning("Concurrency pass reached its 5,000,000-operation ceiling; remaining events are inconclusive."); return; }
                if(line.empty()) continue;
                auto row=parse_json_line(line); if(!row) continue;
                const auto op=parse_operation(row.get());

                // Propagate only exact or constant-preserving aliases. Unknown
                // pointer arithmetic remains unresolved rather than guessed.
                if(!op.output.key.empty() && !op.inputs.empty() &&
                   (op.mnemonic=="COPY" || op.mnemonic=="CAST" || op.mnemonic=="INDIRECT")) {
                    value_aliases[op.output.key]=pointer_identity(op.inputs[0]);
                    if(const auto object=pointer_object(op.inputs[0])) {
                        const auto colon=object->find(':');
                        if(colon!=std::string::npos) try { address_values[op.output.key]=std::stoull(object->substr(colon+1)); } catch(...) {}
                    }
                } else if(!op.output.key.empty() && op.mnemonic=="MULTIEQUAL" && !op.inputs.empty()) {
                    const auto first=pointer_identity(op.inputs.front());
                    bool same=true; for(const auto& input:op.inputs) same &= pointer_identity(input)==first;
                    if(same) value_aliases[op.output.key]=first;
                    std::optional<std::uint64_t> same_address;
                    for(const auto& input:op.inputs) {
                        const auto object=pointer_object(input);
                        if(!object) { same_address.reset(); break; }
                        const auto colon=object->find(':'); if(colon==std::string::npos) { same_address.reset(); break; }
                        try { const auto value=std::stoull(object->substr(colon+1)); if(same_address && *same_address!=value) { same_address.reset(); break; } same_address=value; } catch(...) { same_address.reset(); break; }
                    }
                    if(same_address) address_values[op.output.key]=*same_address;
                }

                if(op.call.valid) {
                    const auto& api=op.call.name;
                    if(const auto kind=lock_kind(api); kind && !op.call.args.empty()) {
                        const auto key=pointer_identity(op.call.args[0]);
                        if(!key.empty()) lock_events.push_back({key,op.address,kind->first,kind->second});
                    }
                    // pthread_cond_wait/timedwait atomically release mutex arg[1]
                    // while sleeping. Treat this as an unlock without assuming
                    // a successful reacquisition; this can add a false positive,
                    // but cannot incorrectly suppress a race candidate.
                    if((api=="pthread_cond_wait" || api=="pthread_cond_timedwait") && op.call.args.size()>1) {
                        const auto key=pointer_identity(op.call.args[1]);
                        if(!key.empty()) lock_events.push_back({key,op.address,false,true});
                    }
                    if(const auto start_index=thread_start_index(api)) {
                        const auto entry_arg=*start_index;
                        if(entry_arg<op.call.args.size() && op.call.args[entry_arg].const_value) {
                            const auto target=static_cast<std::uint64_t>(*op.call.args[entry_arg].const_value);
                            const auto found=function_by_address.find(target);
                            if(found!=function_by_address.end() && functions_[found->second].eligible && spawns.size()<kMaxConcurrencySpawns) {
                                std::string handle;
                                if(api=="pthread_create" || api=="thrd_create") {
                                    if(!op.call.args.empty()) handle=pointer_identity(op.call.args[0]);
                                } else if((api=="xtaskcreate" || api=="xtaskcreatestatic") && op.call.args.size()>4) {
                                    handle=pointer_identity(op.call.args[4]);
                                } else handle=resolve_alias(op.call.result.key);
                                spawns.push_back({fi,found->second,op.address,handle,api,{}});
                                ++concurrency_thread_callbacks_;
                            } else ++concurrency_unresolved_callbacks_;
                        } else ++concurrency_unresolved_callbacks_;
                    }
                    if(thread_join_api(api) && thread_handle_arg(api)<op.call.args.size()) {
                        bool barrier=true;
                        if(api=="waitforsingleobject") {
                            barrier=op.call.args.size()>1 && op.call.args[1].const_value &&
                                    static_cast<std::uint32_t>(*op.call.args[1].const_value)==0xffffffffU;
                        }
                        joins.push_back({pointer_identity(op.call.args[thread_handle_arg(api)]),op.address,api,barrier});
                    }
                    if(const auto writes=atomic_call_kind(api); writes && !op.call.args.empty()) {
                        const auto object=pointer_object(op.call.args[0]);
                        if(object) {
                            MemoryEvent event;event.function_index=fi;event.object=*object;event.address=op.address;event.write=*writes;event.atomic=true;
                            accesses[fi].push_back(std::move(event));
                        }
                    }
                }

                if(op.mnemonic=="LOAD" && op.inputs.size()>=2 && !op.output.key.empty()) {
                    const auto& pointer=op.inputs[1];
                    const auto key=pointer_identity(pointer);
                    if(!key.empty()) loaded_thread_handles[key]=op.output.key;
                }
                bool is_write=false; const Varnode* address=nullptr;
                if(op.mnemonic=="LOAD" && op.inputs.size()>=2) address=&op.inputs[1];
                else if(op.mnemonic=="STORE" && op.inputs.size()>=3) { address=&op.inputs[1]; is_write=true; }
                if(address) {
                    const auto object=pointer_object(*address);
                    if(object) {
                        MemoryEvent event;event.function_index=fi;event.object=*object;event.address=op.address;event.write=is_write;
                        accesses[fi].push_back(std::move(event));
                    }
                }
                if(lock_events.size()+accesses[fi].size()>kMaxConcurrencyEvents) {
                    add_warning("Concurrency event inventory exceeded its 2,000,000-event ceiling in "+f.name+"; remaining events are inconclusive.");
                    return;
                }
            }
            // Join barriers are attached after the full function scan so COPY
            // and LOAD-derived thread handles resolve independent of record order.
            for(const auto& join:joins) {
                for(auto& spawn:spawns) if(spawn.parent==fi) {
                    const auto spawn_handle=spawn.handle_key;
                    const auto join_handle=join.handle_key;
                    bool matches=!spawn_handle.empty() && spawn_handle==join_handle;
                    if(!matches && loaded_thread_handles.contains(spawn_handle))
                        matches=resolve_alias(loaded_thread_handles[spawn_handle])==join_handle;
                    if(matches) {
                        const auto spawn_addr=address_u64(spawn.address),join_addr=address_u64(join.address);
                        if(spawn_addr&&join_addr&&*join_addr>*spawn_addr && join.completion_barrier) {
                            if(spawn.join_address.empty() || (address_u64(spawn.join_address) && *join_addr<*address_u64(spawn.join_address)))
                                spawn.join_address=join.address;
                        }
                    }
                }
            }

            // Derive must-lock sets from CFG dominance and path reachability.
            // An unlock suppresses a lock only when it can lie on a path from
            // that acquisition to the memory access. A lexically earlier unlock
            // on a disjoint branch cannot invalidate the protection proof.
            std::map<std::string,std::size_t> block_ids;
            for(std::size_t bi=0;bi<f.basic_blocks.size();++bi)
                block_ids[f.basic_blocks[bi].id.empty()?f.basic_blocks[bi].start:f.basic_blocks[bi].id]=bi;
            auto block_for=[&](const std::string& raw)->std::optional<std::size_t> {
                const auto value=address_u64(raw); if(!value) return std::nullopt;
                for(std::size_t bi=0;bi<f.basic_blocks.size();++bi) {
                    const auto lo=address_u64(f.basic_blocks[bi].start),hi=address_u64(f.basic_blocks[bi].end);
                    if(lo&&hi&&*value>=*lo&&*value<=*hi) return bi;
                }
                return std::nullopt;
            };
            std::map<std::pair<std::string,std::string>,bool> reach_cache;
            auto can_reach=[&](const std::string& from,const std::string& to) {
                const auto cache_key=std::make_pair(from,to); const auto cached=reach_cache.find(cache_key);
                if(cached!=reach_cache.end()) return cached->second;
                const auto from_address=address_u64(from),to_address=address_u64(to);
                const auto source=block_for(from),target=block_for(to);
                bool result=false;
                if(from_address&&to_address&&source&&target) {
                    if(*source==*target) result=*from_address<*to_address;
                    else {
                        std::vector<bool> visited(f.basic_blocks.size(),false);
                        std::queue<std::size_t> pending; pending.push(*source);visited[*source]=true;
                        while(!pending.empty()&&!result) {
                            const auto current=pending.front();pending.pop();
                            for(const auto& successor:f.basic_blocks[current].successors) {
                                const auto it=block_ids.find(successor);if(it==block_ids.end()) continue;
                                if(it->second==*target) { result=true;break; }
                                if(!visited[it->second]) { visited[it->second]=true;pending.push(it->second); }
                            }
                        }
                    }
                }
                reach_cache.emplace(cache_key,result); return result;
            };
            for(auto& event:accesses[fi]) {
                for(const auto& lock:lock_events) {
                    if(!lock.acquire || lock.key.empty() || !block_dominates_address(f,lock.address,event.address)) continue;
                    bool released_on_path=false;
                    for(const auto& release:lock_events) {
                        if(release.acquire || release.key!=lock.key) continue;
                        if(block_dominates_address(f,lock.address,release.address) && can_reach(release.address,event.address)) {
                            released_on_path=true;break;
                        }
                    }
                    if(!released_on_path) event.must_locks[lock.key]=lock.exclusive;
                }
            }
        }
        if(concurrency_unresolved_callbacks_>0)
            add_warning(std::to_string(concurrency_unresolved_callbacks_)+" thread creation call(s) had unresolved callback targets; their race behavior remains inconclusive.");

        auto reachable_functions=[&](const std::vector<std::size_t>& roots) {
            std::vector<bool> reached(functions_.size(),false);
            std::vector<std::size_t> pending=roots;
            while(!pending.empty()) {
                const auto current=pending.back();pending.pop_back();
                if(current>=functions_.size() || reached[current]) continue;
                reached[current]=true;
                for(const auto& callee:functions_[current].callees) {
                    const auto it=entry_index_.find(callee);
                    if(it!=entry_index_.end() && functions_[it->second].eligible && !reached[it->second]) pending.push_back(it->second);
                }
            }
            return reached;
        };
        std::set<std::string> emitted_objects;
        for(const auto& spawn:spawns) {
            const auto create_addr=address_u64(spawn.address); if(!create_addr) continue;
            const auto join_addr=address_u64(spawn.join_address);
            // The creator's own accesses are restricted to the interval
            // [thread-create, join). Synchronous callees entered in that
            // interval are included transitively; thread-entry callees are
            // included from the start routine's full reachable closure.
            std::vector<std::size_t> parent_roots;
            for(const auto& site:functions_[spawn.parent].internal_call_sites) {
                const auto call_addr=address_u64(site.address);
                if(!call_addr || *call_addr<=*create_addr || (join_addr && *call_addr>=*join_addr)) continue;
                const auto it=entry_index_.find(site.target_entry);
                if(it!=entry_index_.end() && functions_[it->second].eligible) parent_roots.push_back(it->second);
            }
            const auto parent_closure=reachable_functions(parent_roots);
            const auto child_closure=reachable_functions({spawn.child});
            std::vector<const MemoryEvent*> parent_events,child_events;
            for(std::size_t fi=0;fi<functions_.size();++fi) {
                for(const auto& event:accesses[fi]) {
                    if(fi==spawn.parent) {
                        const auto at=address_u64(event.address);
                        if(at && *at>*create_addr && (!join_addr || *at<*join_addr)) parent_events.push_back(&event);
                    } else if(parent_closure[fi]) parent_events.push_back(&event);
                    if(child_closure[fi]) child_events.push_back(&event);
                }
            }
            for(const auto* parent_ptr:parent_events) {
                const auto& parent=*parent_ptr;
                for(const auto* child_ptr:child_events) {
                    const auto& child=*child_ptr;
                    if(parent.object!=child.object || (!parent.write && !child.write)) continue;
                    ++concurrency_shared_globals_;
                    if(parent.atomic && child.atomic) continue;
                    bool protected_by_common_lock=false;
                    for(const auto& [key,parent_exclusive]:parent.must_locks) {
                        const auto it=child.must_locks.find(key);
                        if(it!=child.must_locks.end() && (parent_exclusive || it->second)) { protected_by_common_lock=true;break; }
                    }
                    if(protected_by_common_lock) continue;
                    const std::string dedup=functions_[spawn.parent].entry+"|"+functions_[spawn.child].entry+"|"+parent.object;
                    if(!emitted_objects.insert(dedup).second) continue;
                    Finding finding;
                    finding.title="Unsynchronized shared-memory access across a thread boundary";
                    finding.category="concurrency_data_race";
                    finding.severity="High";
                    finding.confidence="medium";
                    finding.status="suspected";
                    finding.description="The thread creator's post-spawn execution closure and a statically resolved thread-entry closure access the same absolute global object, with at least one write, and no common dominating exclusive mutex/critical-section protocol was proven. This bounded data-race candidate does not prove runtime overlap; atomic ABI semantics, pointer aliases, callback dispatch, scheduler behavior, and lock return values require validation.";
                    finding.recommendation="Protect the shared object with the same exclusive mutex/critical section or a documented atomic protocol across both execution contexts. Verify lock success, lock ordering, interrupt context, and lifetime of the shared object.";
                    finding.cwe={"CWE-362","CWE-667"};
                    finding.evidence={
                        "Thread creator: "+functions_[spawn.parent].name+"@"+functions_[spawn.parent].entry,
                        "Thread entry: "+functions_[spawn.child].name+"@"+functions_[spawn.child].entry,
                        "Creation API: "+spawn.api+" at "+spawn.address,
                        "Shared object: "+parent.object,
                        "Creator execution function: "+functions_[parent.function_index].name+"@"+functions_[parent.function_index].entry,
                        "Thread execution function: "+functions_[child.function_index].name+"@"+functions_[child.function_index].entry,
                        std::string("Creator access: ")+(parent.write?"STORE":"LOAD")+(parent.atomic?" (atomic)":" (plain)")+" at "+parent.address,
                        std::string("Thread access: ")+(child.write?"STORE":"LOAD")+(child.atomic?" (atomic)":" (plain)")+" at "+child.address,
                        "No common lock proven to protect both observed access sites. A common lock suppresses only when it is exclusive in at least one context and no matching unlock can reach either access.",
                        join_addr?"A matching blocking thread-completion barrier was found; creator access occurs before that barrier.":"No matching blocking thread-completion barrier was proven for this handle."
                    };
                    finding.location={{"function",functions_[parent.function_index].name},{"entry",functions_[parent.function_index].entry},{"address",parent.address},{"thread_entry",functions_[spawn.child].entry},{"shared_object",parent.object}};
                    if(emit(std::move(finding))) { ++findings_direct_; ++concurrency_race_candidates_; ++semantic_counts_["concurrency_data_race"]; }
                }
            }
        }
    }
    bool write_outputs(std::string& error){
        const fs::path report_target = target_override_.empty() ? export_path_ : target_override_;
        json_object* findings_arr=json_object_new_array();
        for(std::size_t i=0;i<findings_.size();++i){auto& f=findings_[i];f.id="AURA-NATIVE-"+std::to_string(i+1);json_object* o=json_object_new_object();
            json_object_object_add(o,"finding_id",json_object_new_string(f.id.c_str()));json_object_object_add(o,"title",json_object_new_string(f.title.c_str()));json_object_object_add(o,"category",json_object_new_string(f.category.c_str()));json_object_object_add(o,"severity",json_object_new_string(f.severity.c_str()));json_object_object_add(o,"confidence",json_object_new_string(f.confidence.c_str()));json_object_object_add(o,"status",json_object_new_string(f.status.c_str()));json_object_object_add(o,"description",json_object_new_string(f.description.c_str()));json_object_object_add(o,"recommendation",json_object_new_string(f.recommendation.c_str()));
            json_object* ev=json_object_new_array();for(auto& e:f.evidence)json_object_array_add(ev,json_object_new_string(e.c_str()));json_object_object_add(o,"evidence",ev);
            json_object* cwe=json_object_new_array();for(auto& e:f.cwe)json_object_array_add(cwe,json_object_new_string(e.c_str()));json_object_object_add(o,"cwe",cwe);
            json_object* loc=json_object_new_object();for(auto& [k,v]:f.location)json_object_object_add(loc,k.c_str(),json_object_new_string(v.c_str()));json_object_object_add(o,"location",loc);json_object_array_add(findings_arr,o);
        }
        json_object* root=json_object_new_object();json_object_object_add(root,"tool",json_object_new_string("DRN-AURA"));json_object_object_add(root,"version",json_object_new_string(VERSION));
        json_object_object_add(root,"target",json_object_new_string(report_target.string().c_str()));
        if (!target_sha256_.empty()) json_object_object_add(root,"target_sha256",json_object_new_string(target_sha256_.c_str()));
        json_object_object_add(root,"program",json_object_new_string(program_name_.c_str()));json_object_object_add(root,"findings",findings_arr);
        json_object* sum=json_object_new_object();json_object_object_add(sum,"engine",json_object_new_string("native-cpp-high-pcode-streaming"));json_object_object_add(sum,"functions_total",json_object_new_int64(functions_.size()));json_object_object_add(sum,"functions_eligible",json_object_new_int64(eligible_functions_));json_object_object_add(sum,"pcode_operations",json_object_new_int64(total_pcode_ops_));json_object_object_add(sum,"pcode_inventory_limit",json_object_new_int64(MAX_TOTAL_EXPORTED_PCODE_OPS));json_object_object_add(sum,"basic_blocks",json_object_new_int64(total_basic_blocks_));json_object_object_add(sum,"basic_block_inventory_limit",json_object_new_int64(MAX_TOTAL_BASIC_BLOCKS));json_object_object_add(sum,"call_sites",json_object_new_int64(call_sites_));json_object_object_add(sum,"indirect_call_sites",json_object_new_int64(indirect_call_sites_));json_object_object_add(sum,"indirect_call_sites_resolved_by_reference",json_object_new_int64(resolved_indirect_));json_object_object_add(sum,"worklist_steps",json_object_new_int64(worklist_steps_));json_object_object_add(sum,"pcode_operation_visits",json_object_new_int64(pcode_visits_));json_object_object_add(sum,"pcode_operation_visit_limit",json_object_new_int64(MAX_GLOBAL_PCODE_VISITS));json_object_object_add(sum,"finding_limit",json_object_new_int64(MAX_FINDINGS));json_object_object_add(sum,"tracked_value_key_limit",json_object_new_int64(MAX_TRACKED_VALUE_KEYS));json_object_object_add(sum,"pointer_key_limit",json_object_new_int64(MAX_POINTER_VALUE_KEYS));json_object_object_add(sum,"modeled_source_calls",json_object_new_int64(source_calls_));json_object_object_add(sum,"modeled_sink_calls",json_object_new_int64(sink_calls_));json_object_object_add(sum,"taint_findings",json_object_new_int64(findings_taint_));json_object_object_add(sum,"direct_review_findings",json_object_new_int64(findings_direct_));json_object_object_add(sum,"decompile_failed",json_object_new_int64(decompile_failed_));json_object_object_add(sum,"spi_flash_write_calls",json_object_new_int64(flash_write_calls_));json_object_object_add(sum,"spi_flash_erase_calls",json_object_new_int64(flash_erase_calls_));json_object_object_add(sum,"spi_flash_protection_calls",json_object_new_int64(flash_protection_calls_));json_object_object_add(sum,"spi_flash_verification_calls",json_object_new_int64(flash_verify_calls_));json_object_object_add(sum,"cfg_path_checks",json_object_new_int64(cfg_path_checks_));json_object_object_add(sum,"cfg_path_rejections",json_object_new_int64(cfg_path_rejections_));json_object_object_add(sum,"cfg_smt_available",json_object_new_boolean(cfg_smt_available_));json_object_object_add(sum,"cfg_smt_queries",json_object_new_int64(cfg_smt_queries_));json_object_object_add(sum,"cfg_smt_rejections",json_object_new_int64(cfg_smt_rejections_));json_object_object_add(sum,"cfg_path_check_limit",json_object_new_int64(MAX_CFG_PATH_CHECKS));json_object_object_add(sum,"cfg_smt_query_limit",json_object_new_int64(MAX_CFG_SMT_QUERIES));json_object_object_add(sum,"concurrency_thread_callbacks_resolved",json_object_new_int64(concurrency_thread_callbacks_));json_object_object_add(sum,"concurrency_thread_callbacks_unresolved",json_object_new_int64(concurrency_unresolved_callbacks_));json_object_object_add(sum,"concurrency_shared_global_pairs",json_object_new_int64(concurrency_shared_globals_));json_object_object_add(sum,"concurrency_race_candidates",json_object_new_int64(concurrency_race_candidates_));
        json_object_object_add(sum,"analysis_complete",json_object_new_boolean(analysis_complete_));
        json_object_object_add(sum,"analysis_status",json_object_new_string(analysis_complete_?"complete":"partial"));
        json_object_object_add(sum,"target_execution_performed",json_object_new_boolean(false));json_object_object_add(sum,"python_runtime_used",json_object_new_boolean(false));
        json_object_object_add(sum,"capability_scope",json_object_new_string("Native 0.34.1 includes streamed High-P-code analysis, bounded field-sensitive may-points-to/heap slots, pointer-return and allocator-family ownership summaries (including realloc uncertainty and contract-driven asynchronous borrow/completion checks), caller-to-callee cumulative path constraints with shared symbolic identities, bounded symbolic CFG/bit-vector solving, native bounded Shell/Lua/Python AST review with project-indexed static imports, literal Python dynamic-import aliases, unresolved nonliteral import accounting and bounded function sink/return summaries, UEFI FV/FFS parsing with EFI/Tiano/EDK2-LZMA/CRC32 and optional gzip/zlib/Brotli guided-section decoding, and TE normalization, and bounded pthread/thrd/Windows/RTOS thread-entry versus global LOAD/STORE race candidates with transitive callee closure, path-aware lockset and join-barrier checks; vendor UEFI decoder plugins execute in restricted Linux child processes with seccomp syscall denial, guard-page output and per-callback timeouts. Unsupported grammar, unknown processing-required GUID codecs, unresolved dynamic imports/callbacks, cross-thread synchronization outside the modeled API set and unmodeled symbolic expressions remain explicitly inconclusive; no target code is executed."));
        json_object_object_add(sum,"analysis_boundary",json_object_new_string("This version does not claim complete symbolic execution, full AST/dataflow for script languages, physical SPI hardware observation, complete UEFI compression decoding, or firmware runtime fuzzing. Findings remain review candidates until validated."));
        if (export_quality_) { json_object* quality_copy=json_object_get(export_quality_); json_object_object_add(sum,"ghidra_export_quality",quality_copy); }
        json_object_object_add(root,"analysis",sum);
        const bool findings_ok=write_json_atomic(out_/"findings.json",root);
        json_object_put(root);
        if (!findings_ok) { error="failed to write findings.json (disk space or output permissions)"; return false; }
        std::string sarif_error;
        if (!write_sarif_report(out_/"findings.json", out_/"findings.sarif", sarif_error)) {
            error = "failed to write SARIF report: " + sarif_error;
            return false;
        }
        // Compact API inventory. API names are navigation data, never findings by themselves.
        json_object* inv=json_object_new_object();json_object_object_add(inv,"api_count",json_object_new_int64(api_inventory_.size()));json_object* apis=json_object_new_array();for(auto&[k,v]:api_inventory_){json_object* a=json_object_new_object();json_object_object_add(a,"name",json_object_new_string(k.c_str()));json_object_object_add(a,"call_sites",json_object_new_int64(v));json_object_array_add(apis,a);}json_object_object_add(inv,"apis",apis);const bool inventory_ok=write_json_atomic(out_/"api_inventory.json",inv);json_object_put(inv);
        if (!inventory_ok) { error="failed to write api_inventory.json"; return false; }
        // Summary and run quality.
        json_object* q=json_object_new_object();json_object_object_add(q,"schema_version",json_object_new_int(1));
        json_object_object_add(q,"functions",json_object_new_int64(functions_.size()));
        json_object_object_add(q,"pcode_operations",json_object_new_int64(total_pcode_ops_));
        json_object_object_add(q,"finding_count",json_object_new_int64(findings_.size()));
        json_object_object_add(q,"engine",json_object_new_string("C++ native, NDJSON streaming"));
        json_object_object_add(q,"analysis_complete",json_object_new_boolean(analysis_complete_));
        json_object_object_add(q,"analysis_status",json_object_new_string(analysis_complete_?"complete":"partial"));
        json_object_object_add(q,"target",json_object_new_string(report_target.string().c_str()));
        if (!target_sha256_.empty()) json_object_object_add(q,"target_sha256",json_object_new_string(target_sha256_.c_str()));
        if (export_quality_) json_object_object_add(q,"ghidra_export_quality",json_object_get(export_quality_));
        json_object* warns=json_object_new_array();for(auto&w:warnings_)json_object_array_add(warns,json_object_new_string(w.c_str()));json_object_object_add(q,"warnings",warns);const bool summary_ok=write_json_atomic(out_/"analysis_summary.json",q);json_object_put(q);
        if (!summary_ok) { error="failed to write analysis_summary.json"; return false; }
        std::ofstream md(out_/"report.md");
        md<<"# DRN-AURA Native Analysis Report\n\n"<<"- Program: `"<<program_name_<<"`\n- Analysis status: **"<<(analysis_complete_?"complete":"partial — review warnings")<<"**\n- Engine: C++ native streaming P-code\n- Functions: "<<functions_.size()<<" ("<<eligible_functions_<<" eligible)\n- P-code operations: "<<total_pcode_ops_<<"\n- Findings: "<<findings_.size()<<"\n- Interprocedural worklist steps: "<<worklist_steps_<<"\n";
        md<<"- Target: `"<<report_target.string()<<"`\n";
        if (!target_sha256_.empty()) md<<"- SHA-256: `"<<target_sha256_<<"`\n";
        md<<"\n";
        md<<"> Findings are static-analysis candidates. AURA does not execute the target. Confirm reachability, input control, and impact independently before assigning confirmed vulnerability status.\n\n";
        if(!warnings_.empty()){md<<"## Analysis warnings\n\n";for(auto&w:warnings_)md<<"- "<<w<<"\n";md<<"\n";}
        md<<"## Findings\n\n";if(findings_.empty())md<<"No findings were emitted by the enabled native detectors. This is not proof that the program is vulnerability-free. Review analysis coverage and unresolved calls.\n";
        for(auto& f:findings_){md<<"### "<<f.id<<" — "<<f.title<<"\n\n"<<"- Severity: **"<<f.severity<<"**\n- Confidence: "<<f.confidence<<"\n- Status: "<<f.status<<"\n- Function: `"<<f.location["function"]<<"` @ `"<<f.location["address"]<<"`\n";if(!f.cwe.empty()){md<<"- CWE: ";for(std::size_t i=0;i<f.cwe.size();++i){if(i)md<<", ";md<<f.cwe[i];}md<<"\n";}md<<"\n"<<f.description<<"\n\n**Evidence**\n\n";for(auto&e:f.evidence)md<<"- "<<e<<"\n";md<<"\n**Recommendation:** "<<f.recommendation<<"\n\n";}
        md<<"## API inventory\n\n"<<api_inventory_.size()<<" distinct resolved API names were observed. Their presence is not counted as a vulnerability.\n";
        md.close();
        if (!md) { error="failed to write report.md (disk space or output permissions)"; return false; }
        // Preserve the most important native-engine run metadata without
        // duplicating the potentially huge operation stream in another JSON tree.
        return true;
    }
};

static bool validate_ndjson(const fs::path& path,std::string& error){
    std::ifstream f(path,std::ios::binary);
    if(!f){error="NDJSON export is missing";return false;}
    std::string line;bool program=false,summary=false,active=false,line_too_long=false;
    std::string active_entry;std::size_t begins=0,ends=0,n=0;BoundedLineReader reader(f);
    while(reader.next(line,MAX_NDJSON_LINE_BYTES,line_too_long)){
        ++n;
        if(line_too_long){error="NDJSON line exceeds 64 MiB at line "+std::to_string(n);return false;}
        if(trim(line).empty())continue;
        std::string e;auto j=parse_json_line(line,&e);
        if(!j){error="invalid NDJSON at line "+std::to_string(n)+": "+e;return false;}
        const auto rec=jstr(j.get(),"record");
        if(rec=="program"){
            if(program||active||summary){error="duplicate or misplaced program record at line "+std::to_string(n);return false;}
            if(jint(j.get(),"schema_version",0)!=3){error="unsupported or missing Ghidra NDJSON schema_version at line "+std::to_string(n)+" (expected 3)";return false;}
            program=true;
        } else if(rec=="function_begin"){
            if(!program||active||summary){error="misplaced/nested function_begin at line "+std::to_string(n);return false;}
            active=true;active_entry=jstr(j.get(),"entry");
            if(active_entry.empty()){error="function_begin has no entry address at line "+std::to_string(n);return false;}
            ++begins;
        } else if(rec=="pcode"||rec=="reference"||rec=="basic_block"){
            if(!active||summary){error=rec+" record outside active function at line "+std::to_string(n);return false;}
            if(jstr(j.get(),"function_entry")!=active_entry){error=rec+" record references the wrong function at line "+std::to_string(n);return false;}
        } else if(rec=="function_end"){
            if(!active||summary||jstr(j.get(),"entry")!=active_entry){error="misplaced/mismatched function_end at line "+std::to_string(n);return false;}
            active=false;active_entry.clear();++ends;
        } else if(rec=="summary"){
            if(!program||active||summary){error="duplicate or misplaced summary record at line "+std::to_string(n);return false;}
            summary=true;
        } else {
            error="unknown NDJSON record type '"+rec+"' at line "+std::to_string(n);return false;
        }
    }
    if(!f.eof()){error="I/O error while validating NDJSON";return false;}
    if(!program||!summary||active||begins!=ends){error="incomplete Ghidra NDJSON (program="+std::to_string(program)+", function begins="+std::to_string(begins)+", ends="+std::to_string(ends)+", summary="+std::to_string(summary)+", active="+std::to_string(active)+")";return false;}
    return true;
}
static bool run_ghidra(const Options& o,const fs::path& out,const fs::path& exe,std::string& error){
    const auto type=detect_file_type(o.input);
    if(!type.elf && !type.pe){error="input is neither a supported ELF nor PE/COFF binary (detected: "+type.kind+"; "+type.detail+"). TE/UEFI images must be extracted/normalized before Ghidra import.";return false;}
    auto headless=locate_ghidra(o);
    if (headless.find('/') == std::string::npos) headless=find_in_path(headless);
    if(headless.empty()||access(headless.c_str(),X_OK)!=0){error="Ghidra analyzeHeadless was not found or is not executable; pass --ghidra-headless or set GHIDRA_HEADLESS";return false;}
    std::error_code ec;
    headless=fs::canonical(headless,ec).string();
    if(ec){error="could not resolve Ghidra path: "+ec.message();return false;}
    auto script=locate_exporter(exe);if(script.empty()){error="AURAExport.java was not found beside the native package; expected ghidra_scripts/AURAExport.java";return false;}
    script=fs::canonical(script,ec);if(ec){error="could not resolve AURAExport.java: "+ec.message();return false;}
    auto [java_home,java_bin]=find_jdk(o.java_home);if(java_home.empty()){error="A full JDK (executable java and javac) was not found. Set JAVA_HOME or pass --java-home.";return false;}
    fs::create_directories(out,ec);if(ec){error="could not create output directory: "+ec.message();return false;}
    fs::remove(out/"ghidra_export.ndjson",ec);ec.clear();
    fs::path temp=out/"ghidra-work";fs::remove_all(temp,ec);ec.clear();fs::create_directories(temp/"project",ec);
    if(ec){error="could not create Ghidra work directory: "+ec.message();return false;}
    fs::path export_file=temp/"ghidra_export.ndjson";fs::path log_path=out/"ghidra.log";
    json_object* env=json_object_new_object();
    json_object_object_add(env,"ghidra_headless",json_object_new_string(headless.c_str()));
    json_object_object_add(env,"java_home",json_object_new_string(java_home.string().c_str()));
    json_object_object_add(env,"java",json_object_new_string(java_bin.string().c_str()));
    json_object_object_add(env,"input",json_object_new_string(fs::absolute(o.input).string().c_str()));
    json_object_object_add(env,"input_sha256",json_object_new_string(sha256_file(o.input).c_str()));
    json_object_object_add(env,"timeout_seconds",json_object_new_int(o.timeout));
    json_object_object_add(env,"export_format",json_object_new_string("NDJSON schema v3; one P-code operation per record"));
    const bool env_ok=write_json_atomic(out/"ghidra_environment.json",env);json_object_put(env);
    if(!env_ok){fs::remove_all(temp,ec);error="could not write Ghidra environment diagnostics";return false;}
    std::vector<std::string> cmd={headless,(temp/"project").string(),"AURA_Project","-import",fs::absolute(o.input).string(),"-overwrite","-scriptPath",script.parent_path().string(),"-postScript",script.filename().string(),export_file.string(),"-deleteProject"};
    int rc=-1;std::string run_error;
    std::cout<<"[AURA] Ghidra import + streaming P-code export: "<<o.input<<std::endl;
    bool started=run_process(cmd,log_path,o.timeout,java_home,&rc,&run_error);
    if(!started){fs::remove_all(temp,ec);error="Ghidra did not complete: "+run_error+". See "+log_path.string();return false;}
    if(rc!=0){fs::remove_all(temp,ec);error="Ghidra exited with status "+std::to_string(rc)+". See "+log_path.string()+"\n"+read_tail(log_path);return false;}
    std::string import_error;if(contains_import_failure(log_path,&import_error)){fs::remove_all(temp,ec);error="Ghidra reported an import failure despite return code 0: "+import_error+". See "+log_path.string();return false;}
    std::string validation_error;if(!validate_ndjson(export_file,validation_error)){fs::remove_all(temp,ec);error="Ghidra returned success but did not produce a complete, valid AURA export: "+validation_error+". See "+log_path.string();return false;}
    fs::path final_export=out/"ghidra_export.ndjson";fs::rename(export_file,final_export,ec);if(ec){ec.clear();fs::copy_file(export_file,final_export,fs::copy_options::overwrite_existing,ec);if(ec){fs::remove_all(temp,ec);error="could not move validated Ghidra export: "+ec.message();return false;}}
    fs::remove_all(temp,ec);return true;
}
static int analyze_export(const fs::path& export_path,const fs::path& out,const fs::path& rules,
                          const fs::path& target_override = {}, const std::string& target_sha256 = {},
                          unsigned workers = 0){
    std::error_code ec;fs::create_directories(out,ec);fs::remove(out/"aura_failure.json",ec);
    std::string err;Contracts c;if(!load_contracts(rules,c,err)){
        json_object* f=json_object_new_object();json_object_object_add(f,"status",json_object_new_string("failed"));json_object_object_add(f,"stage",json_object_new_string("configuration"));json_object_object_add(f,"error",json_object_new_string(err.c_str()));write_json_atomic(out/"aura_failure.json",f);json_object_put(f);
        std::cerr<<"[AURA] ERROR: "<<err<<"\n";return 2;}
    NativeAnalyzer analyzer(export_path,out,std::move(c),target_override,target_sha256,workers);
    if(!analyzer.run(err)){json_object* f=json_object_new_object();json_object_object_add(f,"status",json_object_new_string("failed"));json_object_object_add(f,"stage",json_object_new_string("native_analysis"));json_object_object_add(f,"error",json_object_new_string(err.c_str()));write_json_atomic(out/"aura_failure.json",f);json_object_put(f);std::cerr<<"[AURA] FAILED: "<<err<<"\n";return 2;}
    fs::remove(out/"aura_failure.json",ec);
    std::cout<<"[AURA] Native analysis completed: "<<analyzer.program_name()<<"\n";
    std::cout<<"[AURA] Functions: "<<analyzer.functions().size()<<" | P-code operations: "<<analyzer.pcode_operations()<<" | Findings: "<<analyzer.findings().size()<<" | Worklist steps: "<<analyzer.worklist_steps()<<"\n";
    if (!analyzer.analysis_complete()) std::cout<<"[AURA] PARTIAL: decompilation or analysis limits were encountered; review analysis_summary.json warnings.\n";
    else std::cout<<"[AURA] Analysis quality checks: complete.\n";
    return 0;
}
static int analyze_binary(const Options& o,const fs::path& exe,const fs::path& rules){
    std::error_code ec;fs::create_directories(o.out,ec);fs::remove(o.out/"aura_failure.json",ec);
    const auto type=detect_file_type(o.input);
    if(!type.elf && !type.pe){json_object* f=json_object_new_object();json_object_object_add(f,"status",json_object_new_string("failed"));json_object_object_add(f,"stage",json_object_new_string("input_validation"));json_object_object_add(f,"error",json_object_new_string(("Unsupported Ghidra input: "+type.kind+" — "+type.detail).c_str()));write_json_atomic(o.out/"aura_failure.json",f);json_object_put(f);std::cerr<<"[AURA] ERROR: unsupported Ghidra input ("<<type.kind<<", "<<type.detail<<").\n";return 2;}
    std::string err;if(!run_ghidra(o,o.out,exe,err)){json_object* f=json_object_new_object();json_object_object_add(f,"status",json_object_new_string("failed"));json_object_object_add(f,"stage",json_object_new_string("ghidra_export"));json_object_object_add(f,"error",json_object_new_string(err.c_str()));json_object_object_add(f,"target",json_object_new_string(fs::absolute(o.input).string().c_str()));write_json_atomic(o.out/"aura_failure.json",f);json_object_put(f);std::cerr<<"[AURA] FAILED: "<<err<<"\n";return 2;}
    const std::string target_hash=sha256_file(o.input);
    std::cout<<"[AURA] Target SHA-256: "<<target_hash<<"\n";
    return analyze_export(o.out/"ghidra_export.ndjson",o.out,rules,fs::absolute(o.input),target_hash,o.workers);
}
static int analyze_elf(const Options& o,const fs::path& exe,const fs::path& rules){
    const auto type=detect_file_type(o.input);
    if(!type.elf){std::error_code ec;fs::create_directories(o.out,ec);json_object* f=json_object_new_object();json_object_object_add(f,"status",json_object_new_string("failed"));json_object_object_add(f,"stage",json_object_new_string("input_validation"));json_object_object_add(f,"error",json_object_new_string(("Not an ELF file: "+type.kind+" — "+type.detail).c_str()));write_json_atomic(o.out/"aura_failure.json",f);json_object_put(f);std::cerr<<"[AURA] ERROR: Not an ELF file ("<<type.kind<<", "<<type.detail<<"). No Ghidra process was started.\n";return 2;}
    return analyze_binary(o,exe,rules);
}
static std::string safe_rel(const fs::path& p) {
    std::string result;
    for (unsigned char c : p.generic_string()) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '/') result.push_back(static_cast<char>(c));
        else {
            static constexpr char hex[] = "0123456789ABCDEF";
            result.push_back('_'); result.push_back(hex[c >> 4]); result.push_back(hex[c & 0x0f]);
        }
    }
    return result;
}
static bool path_is_within(const fs::path& child, const fs::path& parent) {
    auto rel = child.lexically_relative(parent);
    if (rel.empty()) return child == parent;
    auto first = *rel.begin();
    return first != ".." && !rel.is_absolute();
}
static int analyze_tree(const Options& o,const fs::path& exe,const fs::path& rules){
    if(!fs::is_directory(o.input)){std::cerr<<"[AURA] analyze-tree expects an already extracted firmware directory.\n";return 2;}
    std::error_code ec;
    const fs::path root=fs::weakly_canonical(o.input,ec);
    if(ec){std::cerr<<"[AURA] Cannot resolve firmware root: "<<ec.message()<<"\n";return 2;}
    fs::path output=fs::absolute(o.out,ec).lexically_normal();
    if(ec){std::cerr<<"[AURA] Cannot resolve output directory: "<<ec.message()<<"\n";return 2;}
    if(output==root){std::cerr<<"[AURA] Output directory cannot be the firmware root itself. Choose a sibling or child output directory.\n";return 2;}
    fs::create_directories(output,ec);
    if(ec){std::cerr<<"[AURA] Cannot create output directory: "<<ec.message()<<"\n";return 2;}
    const fs::path output_canonical=fs::weakly_canonical(output,ec);
    if(ec){std::cerr<<"[AURA] Cannot resolve output directory: "<<ec.message()<<"\n";return 2;}

    std::vector<fs::path> binaries;
    std::vector<fs::path> scripts;
    std::vector<fs::path> uefi_images;
    std::size_t non_elf=0, unreadable=0;
    fs::recursive_directory_iterator it(root,fs::directory_options::skip_permission_denied,ec),end;
    for(;it!=end;it.increment(ec)){
        if(ec){++unreadable;ec.clear();continue;}
        const auto current=it->path();
        if(it->is_symlink(ec)) { if(it->is_directory(ec)) it.disable_recursion_pending(); continue; }
        if(it->is_directory(ec)) {
            const auto absolute_current=fs::weakly_canonical(current,ec);
            if(!ec && path_is_within(absolute_current,output_canonical)) it.disable_recursion_pending();
            ec.clear();
            continue;
        }
        if(!it->is_regular_file(ec)){if(ec){++unreadable;ec.clear();}continue;}
        const auto absolute_current=fs::weakly_canonical(current,ec);
        if(!ec && path_is_within(absolute_current,output_canonical)){ec.clear();continue;}
        ec.clear();
        auto t=detect_file_type(current);
        if(t.elf || t.pe) binaries.push_back(current);
        else if (is_supported_script(current)) scripts.push_back(current);
        else {
            const auto ext=lower(current.extension().string());
            static const std::unordered_set<std::string> firmware_extensions={".bin",".cap",".fd",".rom",".bios",".fw",".img"};
            if(firmware_extensions.count(ext)&&probe_uefi_image(current))uefi_images.push_back(current);
            else ++non_elf;
        }
    }
    std::sort(binaries.begin(),binaries.end());
    std::sort(scripts.begin(),scripts.end());
    std::sort(uefi_images.begin(),uefi_images.end());
    json_object* manifest=json_object_new_object();
    json_object_object_add(manifest,"tool_version",json_object_new_string(VERSION));
    json_object_object_add(manifest,"firmware_root",json_object_new_string(root.string().c_str()));
    json_object* arr=json_object_new_array();
    std::size_t ok=0,partial=0,failed=0;
    json_object* script_arr=json_object_new_array();
    json_object* uefi_arr=json_object_new_array();
    std::size_t uefi_completed=0,uefi_partial=0,uefi_failed=0;
    std::size_t scripts_with_findings=0, scripts_clean=0, scripts_truncated=0;
    const auto script_project=build_script_project_index(scripts);
    std::cout<<"[AURA] Firmware inventory: "<<binaries.size()<<" ELF/PE binaries, "<<uefi_images.size()<<" UEFI images/capsules, "<<scripts.size()<<" scripts, "<<non_elf<<" unsupported files, "<<unreadable<<" unreadable entries.\n";
    std::cout<<"[AURA] Script project index: "<<script_project.indexed_files<<" files, "<<script_project.unresolved_imports<<" unresolved imports, "<<script_project.ambiguous_modules<<" ambiguous module stems.\n";
    for(std::size_t i=0;i<binaries.size();++i){
        auto rel=binaries[i].lexically_relative(root);
        std::string component=safe_rel(rel);
        fs::path item_out=output/"components"/component;
        std::cout<<"[AURA] ["<<i+1<<"/"<<binaries.size()<<"] "<<rel<<std::endl;
        Options child=o;child.input=binaries[i];child.out=item_out;
        int rc=analyze_binary(child,exe,rules);
        std::string component_status="failed";
        if(rc==0){
            Json component_summary(json_object_from_file((item_out/"analysis_summary.json").c_str()));
            if(component_summary && jstr(component_summary.get(),"analysis_status")=="partial") { ++partial; component_status="partial"; }
            else { ++ok; component_status="completed"; }
        } else ++failed;
        json_object* item=json_object_new_object();
        json_object_object_add(item,"path",json_object_new_string(rel.generic_string().c_str()));
        json_object_object_add(item,"status",json_object_new_string(component_status.c_str()));
        json_object_object_add(item,"output",json_object_new_string(item_out.string().c_str()));
        json_object_object_add(item,"sha256",json_object_new_string(sha256_file(binaries[i]).c_str()));
        const auto detected = detect_file_type(binaries[i]);
        json_object_object_add(item,"format",json_object_new_string(detected.kind.c_str()));
        json_object_array_add(arr,item);
    }
    for (std::size_t i=0; i<scripts.size(); ++i) {
        const auto rel = scripts[i].lexically_relative(root);
        const auto component = safe_rel(rel);
        const fs::path script_out = output/"scripts"/component;
        fs::create_directories(script_out, ec);
        if (ec) { ++failed; ec.clear(); continue; }
        std::cout << "[AURA] [script " << i+1 << "/" << scripts.size() << "] " << rel << std::endl;
        auto result = analyze_script_file(scripts[i], &script_project);
        if (!result.report) { ++failed; continue; }
        const bool written = write_json_atomic(script_out/"script_findings.json", result.report);
        json_object_put(result.report);
        if (!written) { ++failed; continue; }
        std::string script_sarif_error;
        if (!write_sarif_report(script_out/"script_findings.json", script_out/"script_findings.sarif", script_sarif_error)) {
            std::cerr << "[AURA] Script SARIF export failed for " << rel << ": " << script_sarif_error << "\n";
            ++failed;
            continue;
        }
        if (result.findings) ++scripts_with_findings; else ++scripts_clean;
        if (result.truncated) ++scripts_truncated;
        json_object* item = json_object_new_object();
        json_object_object_add(item,"path",json_object_new_string(rel.generic_string().c_str()));
        json_object_object_add(item,"language",json_object_new_string(result.language.c_str()));
        json_object_object_add(item,"lines_scanned",json_object_new_int64(static_cast<std::int64_t>(result.lines)));
        json_object_object_add(item,"finding_count",json_object_new_int64(static_cast<std::int64_t>(result.findings)));
        json_object_object_add(item,"status",json_object_new_string(result.truncated?"partial":(result.findings?"review_required":"no_candidates")));
        json_object_object_add(item,"output",json_object_new_string((script_out/"script_findings.json").string().c_str()));
        json_object_array_add(script_arr,item);
    }
    for(std::size_t i=0;i<uefi_images.size();++i){
        const auto rel=uefi_images[i].lexically_relative(root);
        const auto component=safe_rel(rel);
        const fs::path item_out=output/"uefi"/component;
        std::cout<<"[AURA] [UEFI "<<i+1<<"/"<<uefi_images.size()<<"] "<<rel<<std::endl;
        Options child=o;child.command="analyze-uefi";child.input=uefi_images[i];child.out=item_out;
        const int rc=analyze_uefi(child,exe,rules);
        std::string status="failed";
        if(rc==0){++uefi_completed;status="completed";}
        else if(rc==1){++uefi_partial;status="partial";}
        else ++uefi_failed;
        json_object* item=json_object_new_object();
        json_object_object_add(item,"path",json_object_new_string(rel.generic_string().c_str()));
        json_object_object_add(item,"status",json_object_new_string(status.c_str()));
        json_object_object_add(item,"output",json_object_new_string((item_out/"uefi_inventory.json").string().c_str()));
        json_object_object_add(item,"sha256",json_object_new_string(sha256_file(uefi_images[i]).c_str()));
        json_object_array_add(uefi_arr,item);
    }
    std::size_t manifest_elf_count=0, manifest_pe_count=0;
    for (const auto& binary : binaries) { const auto detected=detect_file_type(binary); if (detected.elf) ++manifest_elf_count; if (detected.pe) ++manifest_pe_count; }
    json_object_object_add(manifest,"binary_count",json_object_new_int64(binaries.size()));
    json_object_object_add(manifest,"elf_count",json_object_new_int64(manifest_elf_count));
    json_object_object_add(manifest,"pe_count",json_object_new_int64(manifest_pe_count));
    json_object_object_add(manifest,"script_count",json_object_new_int64(scripts.size()));
    json_object_object_add(manifest,"uefi_image_count",json_object_new_int64(uefi_images.size()));
    json_object_object_add(manifest,"uefi_completed",json_object_new_int64(uefi_completed));
    json_object_object_add(manifest,"uefi_partial",json_object_new_int64(uefi_partial));
    json_object_object_add(manifest,"uefi_failed",json_object_new_int64(uefi_failed));
    json_object_object_add(manifest,"uefi_images",uefi_arr);
    json_object_object_add(manifest,"scripts_with_findings",json_object_new_int64(scripts_with_findings));
    json_object_object_add(manifest,"scripts_clean",json_object_new_int64(scripts_clean));
    json_object_object_add(manifest,"scripts_truncated",json_object_new_int64(scripts_truncated));
    json_object_object_add(manifest,"script_project_indexed_files",json_object_new_int64(script_project.indexed_files));
    json_object_object_add(manifest,"script_project_unresolved_imports",json_object_new_int64(script_project.unresolved_imports));
    json_object_object_add(manifest,"script_project_ambiguous_modules",json_object_new_int64(script_project.ambiguous_modules));
    json_object_object_add(manifest,"scripts",script_arr);
    json_object_object_add(manifest,"non_elf_skipped",json_object_new_int64(non_elf));
    json_object_object_add(manifest,"unreadable_entries",json_object_new_int64(unreadable));
    json_object_object_add(manifest,"completed",json_object_new_int64(ok));
    json_object_object_add(manifest,"partial",json_object_new_int64(partial));
    json_object_object_add(manifest,"failed",json_object_new_int64(failed));
    json_object_object_add(manifest,"components",arr);
    const bool manifest_ok=write_json_atomic(output/"firmware_manifest.json",manifest);
    json_object_put(manifest);
    if(!manifest_ok){std::cerr<<"[AURA] Could not write firmware_manifest.json\n";return 2;}
    std::string bom_error;
    if (!write_cyclonedx_bom(root, output/"firmware_manifest.json", output/"bom.cdx.json", bom_error)) {
        std::cerr << "[AURA] CycloneDX BOM export failed: " << bom_error << "\n";
        return 2;
    }
    std::cout << "[AURA] CycloneDX firmware artifact BOM: " << (output/"bom.cdx.json") << "\n";
    std::cout<<"[AURA] Firmware tree complete: "<<ok<<" binaries completed, "<<partial<<" binaries partial, "<<uefi_completed<<" UEFI complete, "<<uefi_partial<<" UEFI partial, "<<scripts.size()<<" scripts analyzed ("<<scripts_with_findings<<" with review candidates), "<<failed+uefi_failed<<" failed. Individual failures did not stop the scan.\n";
    return (failed||uefi_failed)?1:0;
}
static int analyze_uefi(const Options& o,const fs::path& exe,const fs::path& rules){
    std::error_code ec;
    fs::create_directories(o.out,ec);
    if(ec){std::cerr<<"[AURA] Cannot create output directory: "<<ec.message()<<"\n";return 2;}
    fs::remove(o.out/"aura_failure.json",ec);
    UefiParseResult parsed;
    try {
        parsed=inspect_uefi_image(o.input,o.out/"extracted_modules");
    } catch(const std::exception& e) {
        json_object* f=json_object_new_object();
        json_object_object_add(f,"status",json_object_new_string("failed"));
        json_object_object_add(f,"stage",json_object_new_string("uefi_parse"));
        json_object_object_add(f,"error",json_object_new_string(e.what()));
        write_json_atomic(o.out/"aura_failure.json",f);json_object_put(f);
        std::cerr<<"[AURA] UEFI parser failed: "<<e.what()<<"\n";return 2;
    }
    if(!parsed.recognized){
        json_object* f=json_object_new_object();
        json_object_object_add(f,"status",json_object_new_string("failed"));
        json_object_object_add(f,"stage",json_object_new_string("format_detection"));
        json_object_object_add(f,"error",json_object_new_string("No valid UEFI Firmware Volume header was found."));
        write_json_atomic(o.out/"aura_failure.json",f);json_object_put(f);
        std::cerr<<"[AURA] No valid UEFI Firmware Volume header was found.\n";return 2;
    }
    json_object* root=json_object_new_object();
    json_object_object_add(root,"tool_version",json_object_new_string(VERSION));
    json_object_object_add(root,"input",json_object_new_string(fs::absolute(o.input).string().c_str()));
    json_object_object_add(root,"input_sha256",json_object_new_string(sha256_file(o.input).c_str()));
    json_object_object_add(root,"recognized_uefi",json_object_new_boolean(parsed.recognized));
    json_object_object_add(root,"firmware_volumes",json_object_new_int64(parsed.firmware_volumes));
    json_object_object_add(root,"ffs_files",json_object_new_int64(parsed.ffs_files));
    json_object_object_add(root,"sections",json_object_new_int64(parsed.sections));
    json_object_object_add(root,"pe32_modules",json_object_new_int64(parsed.pe32_modules));
    json_object_object_add(root,"te_modules",json_object_new_int64(parsed.te_modules));
    json_object_object_add(root,"compressed_sections",json_object_new_int64(parsed.compressed_sections));
    json_object_object_add(root,"compressed_sections_decoded",json_object_new_int64(parsed.compressed_sections_decoded));
    json_object_object_add(root,"efi_standard_sections_decoded",json_object_new_int64(parsed.efi_standard_sections_decoded));
    json_object_object_add(root,"decompressed_peak_live_bytes",json_object_new_int64(parsed.decompressed_peak_live_bytes));
    json_object_object_add(root,"guided_sections",json_object_new_int64(parsed.guided_sections));
    json_object_object_add(root,"guided_sections_decoded",json_object_new_int64(parsed.guided_sections_decoded));
    json_object_object_add(root,"tiano_guided_sections_decoded",json_object_new_int64(parsed.tiano_guided_sections_decoded));
    json_object_object_add(root,"crc32_guided_sections_verified",json_object_new_int64(parsed.crc32_guided_sections_verified));
    json_object_object_add(root,"gzip_guided_sections_decoded",json_object_new_int64(parsed.gzip_guided_sections_decoded));
    json_object_object_add(root,"zlib_guided_sections_decoded",json_object_new_int64(parsed.zlib_guided_sections_decoded));
    json_object_object_add(root,"brotli_guided_sections_decoded",json_object_new_int64(parsed.brotli_guided_sections_decoded));
    json_object_object_add(root,"custom_guided_sections_decoded",json_object_new_int64(parsed.custom_guided_sections_decoded));
    json_object_object_add(root,"custom_guided_decoder_plugins_loaded",json_object_new_uint64(registered_guided_section_decoder_count()));
    json_object_object_add(root,"unsupported_filesystem_volumes",json_object_new_int64(parsed.unsupported_filesystem_volumes));
    json_object_object_add(root,"invalid_fv_checksums",json_object_new_int64(parsed.invalid_fv_checksums));
    json_object_object_add(root,"fmp_capsules",json_object_new_int64(parsed.fmp_capsules));
    json_object_object_add(root,"fmp_payload_items",json_object_new_int64(parsed.fmp_payload_items));
    json_object* capsules=json_object_new_array();
    for(const auto& capsule:parsed.capsules){
        json_object* c=json_object_new_object();
        json_object_object_add(c,"offset",json_object_new_int64(static_cast<std::int64_t>(capsule.offset)));
        json_object_object_add(c,"header_size",json_object_new_int64(capsule.header_size));
        json_object_object_add(c,"image_size",json_object_new_int64(capsule.image_size));
        json_object_object_add(c,"flags",json_object_new_int64(capsule.flags));
        json_object_object_add(c,"fmp_version",json_object_new_int64(capsule.version));
        json_object_object_add(c,"embedded_driver_count",json_object_new_int(capsule.embedded_driver_count));
        json_object_object_add(c,"payload_item_count",json_object_new_int(capsule.payload_item_count));
        json_object* offsets=json_object_new_array();
        for(const auto offset:capsule.item_offsets)json_object_array_add(offsets,json_object_new_int64(static_cast<std::int64_t>(offset)));
        json_object_object_add(c,"item_offsets",offsets);
        json_object_object_add(c,"status",json_object_new_string(capsule.status.c_str()));
        json_object_array_add(capsules,c);
    }
    json_object_object_add(root,"capsules",capsules);
    json_object* modules=json_object_new_array();
    std::size_t analyzed=0,failed=0,partial=0,te_unanalyzed=0,te_analyzed=0;
    for(std::size_t i=0;i<parsed.modules.size();++i){
        const auto& m=parsed.modules[i];
        std::string status=m.status;
        fs::path analysis_dir=o.out/"module_analysis"/(std::to_string(i+1)+"_"+m.file_guid);
        const bool ready_pe=m.format=="PE32"&&m.status=="extracted";
        const bool ready_te=m.format=="TE"&&m.status=="extracted"&&!m.normalized_path.empty()&&fs::is_regular_file(m.normalized_path);
        if(ready_pe||ready_te){
            std::cout<<"[AURA] UEFI module ["<<i+1<<"/"<<parsed.modules.size()<<"] "<<m.file_guid<<" ("<<m.format<<")\n";
            Options child=o;child.command="analyze-binary";child.input=ready_te?m.normalized_path:m.extracted_path;child.out=analysis_dir;
            const int rc=analyze_binary(child,exe,rules);
            if(rc==0){Json summary(json_object_from_file((analysis_dir/"analysis_summary.json").c_str()));if(summary&&jstr(summary.get(),"analysis_status")=="partial"){status="analysis_partial";++partial;}else{status=ready_te?"te_normalized_and_analyzed":"analyzed";++analyzed;if(ready_te)++te_analyzed;}}
            else{status="analysis_failed";++failed;}
        } else if(m.format=="TE"&&m.status=="extracted") { status=m.normalization_status.empty()?"te_normalization_unavailable":m.normalization_status; ++te_unanalyzed; }
        else ++failed;
        json_object* item=json_object_new_object();
        json_object_object_add(item,"format",json_object_new_string(m.format.c_str()));
        json_object_object_add(item,"file_guid",json_object_new_string(m.file_guid.c_str()));
        json_object_object_add(item,"ffs_file_type",json_object_new_string(m.ffs_file_type.c_str()));
        json_object_object_add(item,"section_type",json_object_new_string(m.section_type.c_str()));
        json_object_object_add(item,"volume_offset",json_object_new_int64(static_cast<std::int64_t>(m.volume_offset)));
        json_object_object_add(item,"file_offset",json_object_new_int64(static_cast<std::int64_t>(m.file_offset)));
        json_object_object_add(item,"section_offset",json_object_new_int64(static_cast<std::int64_t>(m.section_offset)));
        json_object_object_add(item,"size",json_object_new_int64(static_cast<std::int64_t>(m.size)));
        json_object_object_add(item,"machine",json_object_new_int(m.machine));
        json_object_object_add(item,"subsystem",json_object_new_int(m.subsystem));
        json_object_object_add(item,"number_of_sections",json_object_new_int(m.number_of_sections));
        json_object_object_add(item,"entry_point",json_object_new_int64(m.entry_point));
        json_object_object_add(item,"image_base",json_object_new_int64(static_cast<std::int64_t>(m.image_base)));
        json_object_object_add(item,"stripped_size",json_object_new_int(m.stripped_size));
        json_object_object_add(item,"extracted_path",json_object_new_string(m.extracted_path.string().c_str()));
        json_object_object_add(item,"normalized_path",json_object_new_string(m.normalized_path.string().c_str()));
        json_object_object_add(item,"normalization_status",json_object_new_string(m.normalization_status.c_str()));
        json_object_object_add(item,"status",json_object_new_string(status.c_str()));
        if((ready_pe||ready_te)&&fs::exists(analysis_dir/"analysis_summary.json"))json_object_object_add(item,"analysis_summary",json_object_new_string((analysis_dir/"analysis_summary.json").string().c_str()));
        json_object_array_add(modules,item);
    }
    json_object_object_add(root,"modules",modules);
    json_object* warnings=json_object_new_array();
    for(const auto& w:parsed.warnings)json_object_array_add(warnings,json_object_new_string(w.c_str()));
    json_object_object_add(root,"warnings",warnings);
    const bool incomplete=!parsed.warnings.empty()||te_unanalyzed>0||failed>0||partial>0||parsed.pe32_modules==0;
    json_object_object_add(root,"analysis_status",json_object_new_string(incomplete?"partial":"completed"));
    json_object_object_add(root,"pe32_modules_analyzed",json_object_new_int64(analyzed-te_analyzed));
    json_object_object_add(root,"te_modules_analyzed",json_object_new_int64(te_analyzed));
    json_object_object_add(root,"modules_failed",json_object_new_int64(failed));
    json_object_object_add(root,"modules_partial",json_object_new_int64(partial));
    json_object_object_add(root,"te_modules_not_decompiled",json_object_new_int64(te_unanalyzed));
    const bool written=write_json_atomic(o.out/"uefi_inventory.json",root);
    json_object_put(root);
    if(!written){std::cerr<<"[AURA] Could not write uefi_inventory.json\n";return 2;}
    std::cout<<"[AURA] UEFI inventory complete: "<<parsed.firmware_volumes<<" FV, "<<parsed.ffs_files<<" FFS files, "<<parsed.pe32_modules<<" PE32, "<<parsed.te_modules<<" TE; "<<analyzed-te_analyzed<<" PE32 and "<<te_analyzed<<" normalized TE modules analyzed.\n";
    if(incomplete){std::cout<<"[AURA] UEFI analysis is PARTIAL. Review uefi_inventory.json warnings and module statuses.\n";return 1;}
    return 0;
}

static void usage(const char* exe){
    std::cout<<"DRN-AURA "<<VERSION<<" — native C++ firmware security analyzer\n\n"
      <<"Usage:\n"
      <<"  "<<exe<<" analyze-elf <ELF> --out <DIR> [--ghidra-headless <PATH>] [--java-home <DIR>] [--timeout SEC] [--workers N|auto]\n"
      <<"  "<<exe<<" analyze-binary <ELF-or-PE> --out <DIR> [--ghidra-headless <PATH>] [--java-home <DIR>] [--timeout SEC] [--workers N|auto]\n"
      <<"  "<<exe<<" analyze-export <Ghidra-NDJSON> --out <DIR> [--rules <JSON>] [--workers N|auto]\n"
      <<"  "<<exe<<" analyze-tree <EXTRACTED-FIRMWARE-DIR> --out <DIR> [--ghidra-headless <PATH>] [--java-home <DIR>] [--timeout SEC] [--workers N|auto]\n"
      <<"  "<<exe<<" analyze-uefi <FIRMWARE-IMAGE> --out <DIR> [--ghidra-headless <PATH>] [--java-home <DIR>] [--timeout SEC] [--uefi-decoder-plugin <PLUGIN.so>] [--workers N|auto]\n"
      <<"      --timeout defaults to 0 (no wall-clock deadline); Ctrl-C stops the active analysis; 1..604800 sets a deadline\n"
      <<"      --workers defaults to memory-aware auto; N caps parallel CFG dominator-index preprocessing\n"
      <<"  "<<exe<<" identify <FILE>\n\n"
      <<"Notes: analyze-tree emits firmware_manifest.json and CycloneDX bom.cdx.json. Binary and script analyses emit SARIF 2.1.0 findings.sarif.\n"
      <<"       analyze-elf accepts ELF only. analyze-uefi inventories FV/FFS and analyzes extracted PE32 modules.\n"
      <<"       --uefi-decoder-plugin may be repeated; callbacks run in restricted Linux child processes (35s default per callback).\n"
      <<"       AURA_UEFI_PLUGIN_TIMEOUT_MS may set the per-callback wall limit (100..120000 ms).\n"
      <<"The native application has no Python runtime dependency. Ghidra's own extension API requires the included Java exporter script.\n";
}
static bool parse_options(int argc,char**argv,Options& o){
    if(argc<2) return false;
    o.command=argv[1];
    if(o.command=="identify"){if(argc<3)return false;o.input=argv[2];return true;}
    if(o.command!="analyze-elf"&&o.command!="analyze-binary"&&o.command!="analyze-export"&&o.command!="analyze-tree"&&o.command!="analyze-uefi")return false;
    if(argc<3) return false;
    o.input=argv[2];
    for(int i=3;i<argc;i++){
        std::string a=argv[i];auto value=[&]()->std::string{if(i+1>=argc)throw std::runtime_error("missing value for "+a);return argv[++i];};
        try{
            if(a=="--out")o.out=value();else if(a=="--ghidra-headless")o.ghidra_headless=value();else if(a=="--java-home")o.java_home=value();else if(a=="--rules")o.rules=value();else if(a=="--uefi-decoder-plugin")o.uefi_decoder_plugins.emplace_back(value());else if(a=="--timeout"){auto v=std::stoul(value());if(v>604800)throw std::runtime_error("timeout must be 0..604800 seconds (0 disables the deadline)");o.timeout=static_cast<unsigned>(v);}else if(a=="--workers"){const auto v=value();if(v=="auto")o.workers=0;else{const auto n=std::stoul(v);if(n<1||n>32)throw std::runtime_error("workers must be auto or an integer in 1..32");o.workers=static_cast<unsigned>(n);}}else throw std::runtime_error("unknown option: "+a);
        }catch(const std::exception&e){std::cerr<<"[AURA] "<<e.what()<<"\n";return false;}
    }
    if(o.out.empty()){std::cerr<<"[AURA] --out is required\n";return false;}return true;
}
} // namespace aura

int main(int argc,char**argv){
    using namespace aura;
    struct sigaction action{};action.sa_handler=request_stop;sigemptyset(&action.sa_mask);action.sa_flags=0;
    sigaction(SIGINT,&action,nullptr);sigaction(SIGTERM,&action,nullptr);
    try {
        if (argc == 2 && (std::string(argv[1]) == "--version" || std::string(argv[1]) == "-V")) {
            std::cout << "DRN-AURA " << VERSION << "\n";
            return 0;
        }
        if (argc == 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) {
            usage(argv[0]);
            return 0;
        }
        Options o;if(!parse_options(argc,argv,o)){usage(argv[0]);return 2;}
        for(const auto& plugin:o.uefi_decoder_plugins){std::string error;if(!load_uefi_decoder_plugin(plugin,error)){std::cerr<<"[AURA] Cannot load UEFI decoder plugin "<<plugin<<": "<<error<<"\n";return 2;}}
        auto exe=exe_dir(argv[0]);auto rules=locate_rules(o,exe);
        if(o.command=="identify"){auto t=detect_file_type(o.input);std::cout<<o.input<<": "<<t.kind<<" — "<<t.detail;if(t.elf)std::cout<<" ("<<t.executable<<")";std::cout<<"\n";return 0;}
        if(o.command=="analyze-export")return analyze_export(o.input,o.out,rules,{}, {},o.workers);
        if(o.command=="analyze-elf")return analyze_elf(o,exe,rules);
        if(o.command=="analyze-binary")return analyze_binary(o,exe,rules);
        if(o.command=="analyze-tree")return analyze_tree(o,exe,rules);
        if(o.command=="analyze-uefi")return analyze_uefi(o,exe,rules);
        return 2;
    } catch (const std::bad_alloc&) {
        std::cerr << "[AURA] FATAL: memory allocation failed; analysis stopped safely. Free disk/RAM or split the firmware and retry.\n";
        return 70;
    } catch (const std::exception& e) {
        std::cerr << "[AURA] FATAL: " << e.what() << "\n";
        return 70;
    } catch (...) {
        std::cerr << "[AURA] FATAL: unknown native exception\n";
        return 70;
    }
}
