#include "aura/uefi_parser.hpp"
#include "aura/uefi_tiano.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <iterator>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#ifdef AURA_HAVE_ZLIB
#include <zlib.h>
#endif
#ifdef AURA_HAVE_BROTLI
#include <brotli/decode.h>
#endif
#ifdef AURA_HAVE_LZMA
#include <lzma.h>
#endif

namespace aura {
namespace {
constexpr std::uint64_t kMaxVolumes = 4096;
constexpr std::uint64_t kMaxFfsFilesPerVolume = 1'000'000;
constexpr std::uint64_t kMaxSectionsPerFile = 100'000;
constexpr std::uint64_t kMaxModuleBytes = 256ull * 1024ull * 1024ull;
constexpr std::uint64_t kMaxDecompressedBytes = 256ull * 1024ull * 1024ull;
constexpr std::uint64_t kMaxLiveDecompressedBytesPerImage = 512ull * 1024ull * 1024ull;
constexpr std::array<std::uint8_t, 16> kEdk2LzmaGuid{0x98,0x58,0x4e,0xee,0x14,0x39,0x59,0x42,0x9d,0x6e,0xdc,0x7b,0xd7,0x94,0x03,0xcf};
constexpr std::array<std::uint8_t, 16> kTianoGuid{0xad,0x80,0x12,0xa3,0x1e,0x48,0xb6,0x41,0x95,0xe8,0x12,0x7f,0x4c,0x98,0x47,0x79};
constexpr std::array<std::uint8_t, 16> kCrc32Guid{0xb0,0xcd,0x1b,0xfc,0x31,0x7d,0xaa,0x49,0x93,0x6a,0xa4,0x60,0x0d,0x9d,0xd0,0x83};
constexpr std::array<std::uint8_t, 16> kGzipGuid{0xe9,0x1f,0x30,0x1d,0x79,0xbe,0x53,0x43,0x91,0xc2,0xd2,0x3b,0xc9,0x59,0xae,0x0c};
constexpr std::array<std::uint8_t, 16> kZlibAmdGuid{0xf5,0x33,0x32,0xce,0xd6,0x2c,0x87,0x4d,0x91,0x52,0x4a,0x23,0x8b,0xb6,0xd1,0xc4};
constexpr std::array<std::uint8_t, 16> kZlibAmd2Guid{0xc0,0xfa,0x1e,0x99,0x60,0xe2,0x6b,0x41,0xa4,0xb8,0x3b,0x15,0x30,0x72,0xb8,0x04};
constexpr std::array<std::uint8_t, 16> kBrotliGuid{0x50,0x20,0x53,0x3d,0xda,0x5c,0xd0,0x4f,0x87,0x9e,0x0f,0x7f,0x63,0x0d,0x5a,0xfb};
constexpr std::uint32_t kFvSignature = 0x4856465fu; // bytes: _FVH
constexpr std::array<std::uint8_t, 16> kFfs2Guid{
    0x78,0xe5,0x8c,0x8c,0x3d,0x8a,0x1c,0x4f,0x99,0x35,0x89,0x61,0x85,0xc3,0x2d,0xd3};
constexpr std::array<std::uint8_t, 16> kFfs1Guid{
    0xd9,0x54,0x93,0x7a,0x68,0x04,0x4a,0x44,0x81,0xce,0x0b,0xf6,0x17,0xd8,0x90,0xdf};
constexpr std::array<std::uint8_t, 16> kFfs3Guid{
    0x7a,0xc0,0x73,0x54,0xcb,0x3d,0xca,0x4d,0xbd,0x6f,0x1e,0x96,0x89,0xe7,0x34,0x9a};
constexpr std::array<std::uint8_t, 16> kFmpCapsuleGuid{
    0xed,0xd5,0xcb,0x6d,0x2d,0xe8,0x44,0x4c,0xbd,0xa1,0x71,0x94,0x19,0x9a,0xd9,0x2a};

struct Mapping {
    int fd = -1;
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;
    explicit Mapping(const std::filesystem::path& path) {
        fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) throw std::runtime_error("open failed: " + std::string(std::strerror(errno)));
        struct stat st{};
        if (::fstat(fd, &st) != 0 || st.st_size < 0) {
            const auto e = std::string(std::strerror(errno)); ::close(fd); fd=-1;
            throw std::runtime_error("stat failed: " + e);
        }
        if (static_cast<std::uint64_t>(st.st_size) > std::numeric_limits<std::size_t>::max()) {
            ::close(fd); fd=-1; throw std::runtime_error("input is too large for this process address space");
        }
        size = static_cast<std::size_t>(st.st_size);
        if (size == 0) { ::close(fd); fd=-1; throw std::runtime_error("empty input"); }
        void* p = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (p == MAP_FAILED) { const auto e=std::string(std::strerror(errno)); ::close(fd); fd=-1; throw std::runtime_error("mmap failed: "+e); }
        data = static_cast<const std::uint8_t*>(p);
    }
    ~Mapping() { if (data) ::munmap(const_cast<std::uint8_t*>(data), size); if (fd>=0) ::close(fd); }
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;
    bool has(std::uint64_t off, std::uint64_t len) const {
        return off <= size && len <= static_cast<std::uint64_t>(size) - off;
    }
};
struct ImageView {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;
    bool has(std::uint64_t off, std::uint64_t len) const {
        return data && off <= size && len <= static_cast<std::uint64_t>(size) - off;
    }
};

std::uint16_t u16(const std::uint8_t* p) { return static_cast<std::uint16_t>(p[0] | (std::uint16_t(p[1])<<8)); }
std::uint32_t u24(const std::uint8_t* p) { return std::uint32_t(p[0]) | (std::uint32_t(p[1])<<8) | (std::uint32_t(p[2])<<16); }
std::uint32_t u32(const std::uint8_t* p) { return u24(p) | (std::uint32_t(p[3])<<24); }
std::uint64_t u64(const std::uint8_t* p) { return std::uint64_t(u32(p)) | (std::uint64_t(u32(p+4))<<32); }
std::uint64_t align_up(std::uint64_t n, std::uint64_t a) {
    if (a == 0 || n > std::numeric_limits<std::uint64_t>::max() - (a-1)) return std::numeric_limits<std::uint64_t>::max();
    return (n + (a-1)) & ~(a-1);
}
std::string hex_bytes(const std::uint8_t* p, std::size_t n) {
    static constexpr char h[]="0123456789abcdef"; std::string s; s.reserve(n*2);
    for (std::size_t i=0;i<n;++i) { s.push_back(h[p[i]>>4]); s.push_back(h[p[i]&15]); }
    return s;
}

struct RegisteredGuidedDecoder {
    std::string guid_hex;
    AuraUefiGuidedDecodeFnV1 decode = nullptr;
};
std::mutex g_guided_decoder_mutex;
std::unordered_map<std::string, RegisteredGuidedDecoder> g_guided_decoders;

bool is_builtin_guid(const std::string& guid) {
    return guid == hex_bytes(kEdk2LzmaGuid.data(), kEdk2LzmaGuid.size()) ||
           guid == hex_bytes(kTianoGuid.data(), kTianoGuid.size()) ||
           guid == hex_bytes(kCrc32Guid.data(), kCrc32Guid.size()) ||
           guid == hex_bytes(kGzipGuid.data(), kGzipGuid.size()) ||
           guid == hex_bytes(kZlibAmdGuid.data(), kZlibAmdGuid.size()) ||
           guid == hex_bytes(kZlibAmd2Guid.data(), kZlibAmd2Guid.size()) ||
           guid == hex_bytes(kBrotliGuid.data(), kBrotliGuid.size());
}

bool lookup_guided_decoder(const std::string& guid, RegisteredGuidedDecoder& decoder) {
    std::lock_guard<std::mutex> lock(g_guided_decoder_mutex);
    const auto it = g_guided_decoders.find(guid);
    if (it == g_guided_decoders.end()) return false;
    decoder = it->second;
    return true;
}

struct GuidedDecoderChildResult {
    int rc = AURA_UEFI_CODEC_ERROR;
    std::uint64_t required = 0;
    std::uint64_t written = 0;
    char message[512]{};
};

#ifdef __linux__
bool install_guided_decoder_seccomp() {
#if defined(__x86_64__)
    constexpr std::uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    constexpr std::uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#else
    return false;
#endif
    std::vector<sock_filter> filter;
    filter.reserve(96);
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0));
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#if defined(__x86_64__) && defined(__X32_SYSCALL_BIT)
    filter.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, __X32_SYSCALL_BIT));
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#endif
    auto deny = [&](int nr) {
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr), 0, 1));
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)));
    };
#ifdef SYS_open
    deny(SYS_open);
#endif
#ifdef SYS_openat
    deny(SYS_openat);
#endif
#ifdef SYS_openat2
    deny(SYS_openat2);
#endif
#ifdef SYS_creat
    deny(SYS_creat);
#endif
#ifdef SYS_unlink
    deny(SYS_unlink);
#endif
#ifdef SYS_unlinkat
    deny(SYS_unlinkat);
#endif
#ifdef SYS_rename
    deny(SYS_rename);
#endif
#ifdef SYS_renameat
    deny(SYS_renameat);
#endif
#ifdef SYS_renameat2
    deny(SYS_renameat2);
#endif
#ifdef SYS_mkdir
    deny(SYS_mkdir);
#endif
#ifdef SYS_mkdirat
    deny(SYS_mkdirat);
#endif
#ifdef SYS_rmdir
    deny(SYS_rmdir);
#endif
#ifdef SYS_chmod
    deny(SYS_chmod);
#endif
#ifdef SYS_fchmod
    deny(SYS_fchmod);
#endif
#ifdef SYS_fchmodat
    deny(SYS_fchmodat);
#endif
#ifdef SYS_chown
    deny(SYS_chown);
#endif
#ifdef SYS_lchown
    deny(SYS_lchown);
#endif
#ifdef SYS_fchown
    deny(SYS_fchown);
#endif
#ifdef SYS_fchownat
    deny(SYS_fchownat);
#endif
#ifdef SYS_truncate
    deny(SYS_truncate);
#endif
#ifdef SYS_symlink
    deny(SYS_symlink);
#endif
#ifdef SYS_symlinkat
    deny(SYS_symlinkat);
#endif
#ifdef SYS_link
    deny(SYS_link);
#endif
#ifdef SYS_linkat
    deny(SYS_linkat);
#endif
#ifdef SYS_mknod
    deny(SYS_mknod);
#endif
#ifdef SYS_mknodat
    deny(SYS_mknodat);
#endif
#ifdef SYS_unshare
    deny(SYS_unshare);
#endif
#ifdef SYS_setns
    deny(SYS_setns);
#endif
#ifdef SYS_chroot
    deny(SYS_chroot);
#endif
#ifdef SYS_pivot_root
    deny(SYS_pivot_root);
#endif
#ifdef SYS_userfaultfd
    deny(SYS_userfaultfd);
#endif
#ifdef SYS_pidfd_send_signal
    deny(SYS_pidfd_send_signal);
#endif
#ifdef SYS_rt_sigqueueinfo
    deny(SYS_rt_sigqueueinfo);
#endif
#ifdef SYS_rt_tgsigqueueinfo
    deny(SYS_rt_tgsigqueueinfo);
#endif
#ifdef SYS_socket
    deny(SYS_socket);
#endif
#ifdef SYS_socketpair
    deny(SYS_socketpair);
#endif
#ifdef SYS_connect
    deny(SYS_connect);
#endif
#ifdef SYS_bind
    deny(SYS_bind);
#endif
#ifdef SYS_listen
    deny(SYS_listen);
#endif
#ifdef SYS_accept
    deny(SYS_accept);
#endif
#ifdef SYS_accept4
    deny(SYS_accept4);
#endif
#ifdef SYS_execve
    deny(SYS_execve);
#endif
#ifdef SYS_execveat
    deny(SYS_execveat);
#endif
#ifdef SYS_ptrace
    deny(SYS_ptrace);
#endif
#ifdef SYS_kill
    deny(SYS_kill);
#endif
#ifdef SYS_tkill
    deny(SYS_tkill);
#endif
#ifdef SYS_tgkill
    deny(SYS_tgkill);
#endif
#ifdef SYS_clone
    deny(SYS_clone);
#endif
#ifdef SYS_clone3
    deny(SYS_clone3);
#endif
#ifdef SYS_fork
    deny(SYS_fork);
#endif
#ifdef SYS_vfork
    deny(SYS_vfork);
#endif
#ifdef SYS_mount
    deny(SYS_mount);
#endif
#ifdef SYS_umount2
    deny(SYS_umount2);
#endif
#ifdef SYS_reboot
    deny(SYS_reboot);
#endif
#ifdef SYS_bpf
    deny(SYS_bpf);
#endif
#ifdef SYS_perf_event_open
    deny(SYS_perf_event_open);
#endif
#ifdef SYS_process_vm_writev
    deny(SYS_process_vm_writev);
#endif
#ifdef SYS_pidfd_getfd
    deny(SYS_pidfd_getfd);
#endif
#ifdef SYS_io_uring_setup
    deny(SYS_io_uring_setup);
#endif
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    struct sock_fprog program {
        static_cast<unsigned short>(filter.size()), filter.data()
    };
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}
#endif

std::uint64_t current_virtual_address_space_bytes() {
#ifdef __linux__
    const int fd = ::open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buffer[128]{};
        const auto n = ::read(fd, buffer, sizeof(buffer) - 1);
        ::close(fd);
        if (n > 0) {
            char* end = nullptr;
            errno = 0;
            const auto pages = std::strtoull(buffer, &end, 10);
            const long page = ::sysconf(_SC_PAGESIZE);
            if (errno == 0 && end != buffer && page > 0 &&
                pages <= std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(page))
                return pages * static_cast<std::uint64_t>(page);
        }
    }
#endif
    return 0;
}

bool write_child_result(int fd, const GuidedDecoderChildResult& result) {
    const auto* bytes = reinterpret_cast<const char*>(&result);
    std::size_t remaining = sizeof(result);
    while (remaining) {
        const auto written = ::write(fd, bytes + (sizeof(result) - remaining), remaining);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        remaining -= static_cast<std::size_t>(written);
    }
    return true;
}

bool invoke_guided_decoder_isolated(const RegisteredGuidedDecoder& decoder,
                                   const std::uint8_t* input, std::size_t input_size,
                                   std::uint8_t* output, std::size_t output_capacity,
                                   GuidedDecoderChildResult& result,
                                   std::string& error) {
#ifndef __linux__
    (void)decoder; (void)input; (void)input_size; (void)output; (void)output_capacity; (void)result;
    error = "native guided decoder plugins require Linux process isolation; refusing in-process execution";
    return false;
#else
    int status_pipe[2]{};
    if (::pipe2(status_pipe, O_CLOEXEC) != 0) {
        error = "cannot create isolated decoder status pipe: " + std::string(std::strerror(errno));
        return false;
    }
    const long page_value = ::sysconf(_SC_PAGESIZE);
    if (page_value <= 0) {
        ::close(status_pipe[0]); ::close(status_pipe[1]);
        error = "cannot determine system page size for decoder guard buffer";
        return false;
    }
    const auto page = static_cast<std::size_t>(page_value);
    void* mapping = MAP_FAILED;
    std::uint8_t* guarded_output = nullptr;
    std::size_t mapped_size = 0;
    if (output_capacity) {
        if (output_capacity > std::numeric_limits<std::size_t>::max() - page) {
            ::close(status_pipe[0]); ::close(status_pipe[1]);
            error = "decoder output capacity overflows address-space size";
            return false;
        }
        const auto rounded = ((output_capacity + page - 1) / page) * page;
        if (rounded > std::numeric_limits<std::size_t>::max() - page) {
            ::close(status_pipe[0]); ::close(status_pipe[1]);
            error = "decoder guard mapping size overflows";
            return false;
        }
        mapped_size = rounded + page;
        mapping = ::mmap(nullptr, mapped_size, PROT_NONE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (mapping == MAP_FAILED || ::mprotect(mapping, rounded, PROT_READ | PROT_WRITE) != 0) {
            if (mapping != MAP_FAILED) ::munmap(mapping, mapped_size);
            ::close(status_pipe[0]); ::close(status_pipe[1]);
            error = "cannot allocate guarded decoder output buffer";
            return false;
        }
        guarded_output = static_cast<std::uint8_t*>(mapping) + rounded - output_capacity;
    }
    const pid_t child = ::fork();
    if (child < 0) {
        if (mapping != MAP_FAILED) ::munmap(mapping, mapped_size);
        ::close(status_pipe[0]); ::close(status_pipe[1]);
        error = "cannot fork isolated decoder process: " + std::string(std::strerror(errno));
        return false;
    }
    if (child == 0) {
        ::close(status_pipe[0]);
        if (status_pipe[1] != 3) {
            if (::dup2(status_pipe[1], 3) < 0) _exit(120);
            ::close(status_pipe[1]);
        }
        // Close inherited host descriptors so the codec cannot reuse AURA's
        // open firmware, report, log, or socket handles from the child.
#ifdef SYS_close_range
        if (::syscall(SYS_close_range, 4u, ~0u, 0u) != 0) {
#endif
            const long max_fd = std::min<long>(::sysconf(_SC_OPEN_MAX), 65536);
            for (int fd = 4; fd < max_fd; ++fd) ::close(fd);
#ifdef SYS_close_range
        }
#endif
        ::close(STDIN_FILENO); ::close(STDOUT_FILENO); ::close(STDERR_FILENO);
        struct rlimit cpu_limit{30, 31};
        struct rlimit core_limit{0, 0};
        struct rlimit file_limit{0, 0};
        constexpr std::uint64_t plugin_extra_address_budget = 2ull * 1024ull * 1024ull * 1024ull;
        const auto inherited_address_space = current_virtual_address_space_bytes();
        const auto address_cap = inherited_address_space > std::numeric_limits<std::uint64_t>::max() - plugin_extra_address_budget
            ? std::numeric_limits<rlim_t>::max()
            : static_cast<rlim_t>(inherited_address_space + plugin_extra_address_budget);
        struct rlimit address_limit{address_cap, address_cap};
        if (::setrlimit(RLIMIT_CPU, &cpu_limit) != 0 ||
            ::setrlimit(RLIMIT_CORE, &core_limit) != 0 ||
            ::setrlimit(RLIMIT_FSIZE, &file_limit) != 0 ||
            ::setrlimit(RLIMIT_AS, &address_limit) != 0) _exit(121);
        if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
            ::prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) _exit(121);
        if (::getppid() == 1) _exit(121);
        if (!install_guided_decoder_seccomp()) _exit(122);
        GuidedDecoderChildResult child_result{};
        try {
            std::size_t required_or_written = 0;
            child_result.rc = decoder.decode(input, input_size, guarded_output,
                output_capacity, &required_or_written, child_result.message,
                sizeof(child_result.message));
            if (output_capacity == 0) child_result.required = required_or_written;
            else child_result.written = required_or_written;
        } catch (...) {
            child_result.rc = AURA_UEFI_CODEC_ERROR;
            std::strncpy(child_result.message, "decoder plugin threw an exception", sizeof(child_result.message)-1);
        }
        const bool sent = write_child_result(3, child_result);
        _exit(sent ? 0 : 123);
    }
    ::close(status_pipe[1]);
    unsigned timeout_ms = 35000;
    if (const char* configured = std::getenv("AURA_UEFI_PLUGIN_TIMEOUT_MS")) {
        char* end = nullptr;
        errno = 0;
        const auto parsed = std::strtoul(configured, &end, 10);
        if (errno == 0 && end != configured && *end == '\0')
            timeout_ms = static_cast<unsigned>(std::clamp<unsigned long>(parsed, 100ul, 120000ul));
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    int wait_status = 0;
    bool exited = false;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto waited = ::waitpid(child, &wait_status, WNOHANG);
        if (waited == child) { exited = true; break; }
        if (waited < 0 && errno != EINTR) break;
        struct timespec pause{0, 10'000'000};
        while (::nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    if (!exited) {
        ::kill(child, SIGKILL);
        while (::waitpid(child, &wait_status, 0) < 0 && errno == EINTR) {}
        ::close(status_pipe[0]);
        if (mapping != MAP_FAILED) ::munmap(mapping, mapped_size);
        error = "decoder plugin exceeded its " + std::to_string(timeout_ms) + " ms wall-clock limit and was terminated";
        return false;
    }
    GuidedDecoderChildResult child_result{};
    std::size_t received = 0;
    auto* bytes = reinterpret_cast<char*>(&child_result);
    while (received < sizeof(child_result)) {
        const auto n = ::read(status_pipe[0], bytes + received, sizeof(child_result) - received);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        received += static_cast<std::size_t>(n);
    }
    ::close(status_pipe[0]);
    if (mapping != MAP_FAILED && output && output_capacity) {
        if (WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 0 && received == sizeof(child_result) &&
            child_result.rc == AURA_UEFI_CODEC_OK && child_result.written == output_capacity) {
            std::memcpy(output, guarded_output, output_capacity);
        }
        ::munmap(mapping, mapped_size);
    }
    if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0) {
        if (WIFSIGNALED(wait_status)) error = "decoder plugin process terminated by signal " + std::to_string(WTERMSIG(wait_status));
        else if (WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 122) error = "decoder plugin seccomp policy could not be installed; plugin was not executed";
        else error = "decoder plugin child process failed (exit " + std::to_string(WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : -1) + ")";
        return false;
    }
    if (received != sizeof(child_result)) {
        error = "decoder plugin child exited without a complete status record";
        return false;
    }
    result = child_result;
    return true;
#endif
}

bool query_guided_decoder_size(const RegisteredGuidedDecoder& decoder,
                               const std::uint8_t* input, std::size_t input_size,
                               std::size_t& required, std::string& error) {
    GuidedDecoderChildResult result{};
    if (!invoke_guided_decoder_isolated(decoder,input,input_size,nullptr,0,result,error)) return false;
    required = static_cast<std::size_t>(result.required);
    if (result.rc != AURA_UEFI_CODEC_NEED_OUTPUT || required == 0 || required > kMaxDecompressedBytes) {
        error = result.message[0] ? result.message : "decoder plugin returned an invalid output size";
        return false;
    }
    return true;
}

bool run_guided_decoder(const RegisteredGuidedDecoder& decoder,
                        const std::uint8_t* input, std::size_t input_size,
                        std::vector<std::uint8_t>& output, std::string& error) {
    GuidedDecoderChildResult result{};
    if (!invoke_guided_decoder_isolated(decoder,input,input_size,output.data(),output.size(),result,error)) {
        output.clear(); return false;
    }
    if (result.rc != AURA_UEFI_CODEC_OK || result.written == 0 || result.written != output.size()) {
        output.clear();
        error = result.message[0] ? result.message : "decoder plugin failed or returned an inconsistent output length";
        return false;
    }
    return true;
}

std::string ffs_type_name(std::uint8_t t) {
    switch(t) {
        case 0x01:return "RAW"; case 0x02:return "FREEFORM"; case 0x03:return "SECURITY_CORE";
        case 0x04:return "PEI_CORE"; case 0x05:return "DXE_CORE"; case 0x06:return "PEIM";
        case 0x07:return "DRIVER"; case 0x08:return "COMBINED_PEIM_DRIVER"; case 0x09:return "APPLICATION";
        case 0x0a:return "SMM"; case 0x0b:return "FIRMWARE_VOLUME_IMAGE"; case 0x0d:return "SMM_CORE";
        case 0x0e:return "MM_STANDALONE"; case 0x10:return "DXE_MM_DRIVER"; case 0xf0:return "PAD";
        default:return "TYPE_0x"+hex_bytes(&t,1);
    }
}
std::string section_type_name(std::uint8_t t) {
    switch(t) { case 0x01:return "COMPRESSION"; case 0x02:return "GUID_DEFINED"; case 0x10:return "PE32"; case 0x11:return "PIC"; case 0x12:return "TE"; case 0x17:return "FIRMWARE_VOLUME_IMAGE"; case 0x19:return "RAW"; default:return "SECTION_0x"+hex_bytes(&t,1); }
}
bool valid_pe(const std::uint8_t* p, std::uint64_t n) {
    if (n < 0x40 || p[0]!='M' || p[1]!='Z') return false;
    const auto off=u32(p+0x3c);
    if (off > n || n-off < 24) return false;
    return p[off]=='P'&&p[off+1]=='E'&&p[off+2]==0&&p[off+3]==0;
}
bool valid_te(const std::uint8_t* p, std::uint64_t n) {
    if (n < 40 || p[0]!='V' || p[1]!='Z') return false;
    const auto sections=p[4]; const auto stripped=u16(p+6);
    if (sections==0 || stripped<40 || stripped>n) return false;
    const std::uint64_t table=40;
    return std::uint64_t(sections) <= (n-table)/40;
}
bool supported_ffs_guid(const std::uint8_t* p) {
    return std::equal(kFfs1Guid.begin(), kFfs1Guid.end(), p) ||
           std::equal(kFfs2Guid.begin(), kFfs2Guid.end(), p) ||
           std::equal(kFfs3Guid.begin(), kFfs3Guid.end(), p);
}
std::uint16_t fv_header_word_sum(const std::uint8_t* p, std::size_t length) {
    std::uint32_t sum=0;
    for(std::size_t i=0;i+1<length;i+=2) sum+=u16(p+i);
    return static_cast<std::uint16_t>(sum & 0xffffu);
}
std::uint32_t crc32_ieee(const std::uint8_t* data, std::size_t size) {
    std::uint32_t crc=0xffffffffu;
    for(std::size_t i=0;i<size;++i) {
        crc ^= data[i];
        for(unsigned bit=0;bit<8;++bit) crc=(crc>>1) ^ (0xedb88320u & (0u-(crc&1u)));
    }
    return crc ^ 0xffffffffu;
}
#ifdef AURA_HAVE_ZLIB
bool decompress_zlib_payload(const std::uint8_t* data,std::size_t size,bool gzip,
                             std::vector<std::uint8_t>& output,std::string& error) {
    output.clear();error.clear();
    if(!data||size==0||size>std::numeric_limits<uInt>::max()) { error="zlib/gzip input length is invalid"; return false; }
    z_stream stream{};
    const int window_bits=gzip?15+16:15;
    if(inflateInit2(&stream,window_bits)!=Z_OK) { error="zlib/gzip decoder initialization failed"; return false; }
    stream.next_in=const_cast<Bytef*>(reinterpret_cast<const Bytef*>(data));
    stream.avail_in=static_cast<uInt>(size);
    std::array<std::uint8_t,65536> chunk{};
    int rc=Z_OK;
    while(rc==Z_OK) {
        stream.next_out=chunk.data();stream.avail_out=static_cast<uInt>(chunk.size());
        rc=inflate(&stream,Z_NO_FLUSH);
        const auto produced=chunk.size()-stream.avail_out;
        if(produced>kMaxDecompressedBytes-output.size()) { error="zlib/gzip output exceeds the 256 MiB section limit"; inflateEnd(&stream); output.clear(); return false; }
        output.insert(output.end(),chunk.data(),chunk.data()+produced);
        if(rc==Z_BUF_ERROR && stream.avail_in==0) break;
        if(rc==Z_OK && produced==0 && stream.avail_in==0) break;
    }
    const auto remaining=stream.avail_in;
    const auto* trailing=stream.next_in;
    bool padding_ok=remaining<=3;
    for(uInt i=0;i<remaining && padding_ok;++i) padding_ok=(trailing[i]==0 || trailing[i]==0xff);
    inflateEnd(&stream);
    if(rc!=Z_STREAM_END || !padding_ok || output.empty()) { error="zlib/gzip stream is truncated, malformed, has unsupported trailing data, or produced no output"; output.clear(); return false; }
    return true;
}
#endif
#ifdef AURA_HAVE_BROTLI
bool decompress_brotli_payload(const std::uint8_t* data,std::size_t size,
                               std::vector<std::uint8_t>& output,std::string& error) {
    output.clear();error.clear();
    if(!data||size==0) { error="Brotli input is empty"; return false; }
    BrotliDecoderState* state=BrotliDecoderCreateInstance(nullptr,nullptr,nullptr);
    if(!state) { error="Brotli decoder allocation failed"; return false; }
    const std::uint8_t* next_in=data;std::size_t avail_in=size;
    std::array<std::uint8_t,65536> chunk{};BrotliDecoderResult rc=BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT;
    while(rc==BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT || rc==BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT) {
        std::uint8_t* next_out=chunk.data();std::size_t avail_out=chunk.size();
        const auto before_in=avail_in;
        rc=BrotliDecoderDecompressStream(state,&avail_in,&next_in,&avail_out,&next_out,nullptr);
        const auto produced=chunk.size()-avail_out;
        if(produced>kMaxDecompressedBytes-output.size()) { error="Brotli output exceeds the 256 MiB section limit"; BrotliDecoderDestroyInstance(state); output.clear(); return false; }
        output.insert(output.end(),chunk.data(),chunk.data()+produced);
        if(rc==BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT && avail_in==0) break;
        if(rc==BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT && produced==0) break;
        if(before_in==avail_in && produced==0 && rc!=BROTLI_DECODER_RESULT_SUCCESS) break;
    }
    const bool complete=rc==BROTLI_DECODER_RESULT_SUCCESS && avail_in==0 && !output.empty();
    BrotliDecoderDestroyInstance(state);
    if(!complete) { error="Brotli stream is incomplete, malformed, or has trailing bytes"; output.clear(); return false; }
    return true;
}
#endif
bool write_range(const ImageView& map, std::uint64_t off, std::uint64_t len,
                 const std::filesystem::path& path, std::string& error) {
    if (!map.has(off,len) || len > kMaxModuleBytes) { error="module range is invalid or exceeds extraction size cap"; return false; }
    std::error_code ec; std::filesystem::create_directories(path.parent_path(),ec);
    if(ec){error="cannot create extraction directory: "+ec.message();return false;}
    const auto tmp=path.string()+".tmp";
    int fd=::open(tmp.c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0){error="cannot create extracted module: "+std::string(std::strerror(errno));return false;}
    std::uint64_t done=0;
    while(done<len){const auto remain=static_cast<std::size_t>(std::min<std::uint64_t>(len-done,1u<<20));const auto n=::write(fd,map.data+off+done,remain);if(n<0){if(errno==EINTR)continue;error="write extracted module failed: "+std::string(std::strerror(errno));::close(fd);::unlink(tmp.c_str());return false;}if(n==0){error="short write while extracting module";::close(fd);::unlink(tmp.c_str());return false;}done+=static_cast<std::uint64_t>(n);}
    if(::fsync(fd)!=0){error="fsync extracted module failed: "+std::string(std::strerror(errno));::close(fd);::unlink(tmp.c_str());return false;}
    if(::close(fd)!=0){error="close extracted module failed: "+std::string(std::strerror(errno));::unlink(tmp.c_str());return false;}
    if(::rename(tmp.c_str(),path.c_str())!=0){error="atomic rename failed: "+std::string(std::strerror(errno));::unlink(tmp.c_str());return false;}
    return true;
}


bool write_bytes_atomic(const std::vector<std::uint8_t>& bytes, const std::filesystem::path& path, std::string& error) {
    if(bytes.empty() || bytes.size()>kMaxModuleBytes){error="normalized image is empty or exceeds the 256 MiB cap";return false;}
    std::error_code ec;std::filesystem::create_directories(path.parent_path(),ec);
    if(ec){error="cannot create normalized module directory: "+ec.message();return false;}
    const auto tmp=path.string()+".tmp";
    int fd=::open(tmp.c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0){error="cannot create normalized module: "+std::string(std::strerror(errno));return false;}
    std::size_t done=0;
    while(done<bytes.size()){
        const auto n=::write(fd,bytes.data()+done,std::min<std::size_t>(bytes.size()-done,1u<<20));
        if(n<0){if(errno==EINTR)continue;error="normalized module write failed: "+std::string(std::strerror(errno));::close(fd);::unlink(tmp.c_str());return false;}
        if(n==0){error="short write while creating normalized module";::close(fd);::unlink(tmp.c_str());return false;}
        done+=static_cast<std::size_t>(n);
    }
    if(::fsync(fd)!=0){error="normalized module fsync failed";::close(fd);::unlink(tmp.c_str());return false;}
    if(::close(fd)!=0){error="normalized module close failed";::unlink(tmp.c_str());return false;}
    if(::rename(tmp.c_str(),path.c_str())!=0){error="normalized module rename failed: "+std::string(std::strerror(errno));::unlink(tmp.c_str());return false;}
    return true;
}

bool normalize_te_to_pe(const std::uint8_t* te,std::uint64_t n,std::vector<std::uint8_t>& pe,std::string& error) {
    if(!valid_te(te,n)){error="invalid TE header or section table";return false;}
    const std::uint16_t machine=u16(te+2);const std::uint8_t count=te[4],subsystem=te[5];
    const std::uint16_t stripped=u16(te+6);const std::uint32_t entry=u32(te+8),base_code=u32(te+12);
    const std::uint64_t image_base=u64(te+16);const std::uint32_t reloc_rva=u32(te+24),reloc_size=u32(te+28),debug_rva=u32(te+32),debug_size=u32(te+36);
    const bool is64=(machine==0x8664||machine==0xaa64||machine==0x0200||machine==0x5064);
    const bool supported=is64||machine==0x014c||machine==0x01c0||machine==0x01c2||machine==0x01c4||machine==0x01c5;
    if(!supported){error="unsupported TE machine type 0x"+hex_bytes(te+2,2);return false;}
    const std::uint16_t opt_size=is64?0xF0:0xE0;
    constexpr std::uint64_t pe_off=0x80;
    const std::uint64_t headers_end=pe_off+4+20+opt_size+std::uint64_t(count)*40;
    const std::uint64_t size_headers=align_up(headers_end,0x200);
    if(size_headers==std::numeric_limits<std::uint64_t>::max()||size_headers>kMaxModuleBytes){error="TE header conversion overflow";return false;}
    const std::uint64_t stripped_adjust=std::uint64_t(stripped)-40;
    std::uint64_t file_size=size_headers,max_image=0x1000;
    for(std::uint64_t i=0;i<count;++i){
        const auto* sh=te+40+i*40;const std::uint32_t virtual_size=u32(sh+8),virtual_address=u32(sh+12),raw_size=u32(sh+16),raw_ptr=u32(sh+20);
        const std::uint64_t source=std::uint64_t(raw_ptr)+stripped_adjust;
        if(raw_size && (source>n||raw_size>n-source)){error="TE section raw range is out of bounds after StrippedSize adjustment";return false;}
        const auto aligned_raw=align_up(raw_size,0x200);if(aligned_raw==std::numeric_limits<std::uint64_t>::max()||file_size>kMaxModuleBytes-aligned_raw){error="TE normalized image exceeds size cap";return false;}
        file_size+=aligned_raw;
        const auto span=std::max<std::uint64_t>(virtual_size,raw_size);
        if(virtual_address>std::numeric_limits<std::uint64_t>::max()-span){error="TE virtual section range overflow";return false;}
        max_image=std::max(max_image,align_up(std::uint64_t(virtual_address)+span,0x1000));
    }
    if(file_size>kMaxModuleBytes){error="TE normalized image exceeds size cap";return false;}
    pe.assign(static_cast<std::size_t>(file_size),0);
    pe[0]='M';pe[1]='Z';
    auto put16v=[&](std::size_t o,std::uint16_t v){pe[o]=static_cast<std::uint8_t>(v);pe[o+1]=static_cast<std::uint8_t>(v>>8);};
    auto put32v=[&](std::size_t o,std::uint32_t v){for(unsigned j=0;j<4;++j)pe[o+j]=static_cast<std::uint8_t>(v>>(8*j));};
    auto put64v=[&](std::size_t o,std::uint64_t v){put32v(o,static_cast<std::uint32_t>(v));put32v(o+4,static_cast<std::uint32_t>(v>>32));};
    put32v(0x3c,static_cast<std::uint32_t>(pe_off));
    const auto coff=static_cast<std::size_t>(pe_off)+4;pe[pe_off]='P';pe[pe_off+1]='E';
    put16v(coff,machine);put16v(coff+2,count);put16v(coff+16,opt_size);put16v(coff+18,0x0102);
    const auto opt=coff+20;put16v(opt,is64?0x20b:0x10b);pe[opt+2]=0;pe[opt+3]=0;
    put32v(opt+16,entry);put32v(opt+20,base_code);
    if(is64)put64v(opt+24,image_base);else put32v(opt+28,static_cast<std::uint32_t>(image_base));
    put32v(opt+(is64?32:28),0x1000);put32v(opt+(is64?36:32),0x200);
    put16v(opt+40,6);put16v(opt+48,6);put16v(opt+68,subsystem);put16v(opt+70,0x0140);
    if(is64)put64v(opt+72,0x100000);else put32v(opt+72,0x100000);
    if(is64)put64v(opt+80,0x1000);else put32v(opt+76,0x1000);
    put32v(opt+56,static_cast<std::uint32_t>(max_image));put32v(opt+60,static_cast<std::uint32_t>(size_headers));
    put32v(opt+(is64?108:92),16);
    const auto dirs=opt+(is64?112:96);put32v(dirs+5*8,reloc_rva);put32v(dirs+5*8+4,reloc_size);put32v(dirs+6*8,debug_rva);put32v(dirs+6*8+4,debug_size);
    std::uint64_t dest=size_headers;const auto section_table=opt+opt_size;
    for(std::uint64_t i=0;i<count;++i){
        const auto* src=te+40+i*40;const auto dst=section_table+i*40;std::copy(src,src+40,pe.begin()+static_cast<std::ptrdiff_t>(dst));
        const std::uint32_t raw_size=u32(src+16),raw_ptr=u32(src+20);const std::uint64_t source=std::uint64_t(raw_ptr)+stripped_adjust;
        put32v(dst+20,raw_size?static_cast<std::uint32_t>(dest):0);
        if(raw_size){std::copy(te+source,te+source+raw_size,pe.begin()+static_cast<std::ptrdiff_t>(dest));dest+=align_up(raw_size,0x200);}
    }
    return true;
}

struct Parser {
    const ImageView& map;
    std::filesystem::path out;
    bool extract = true;
    UefiParseResult result;
    std::set<std::uint64_t> seen_volumes;
    std::size_t module_index=0;
    std::shared_ptr<std::uint64_t> live_decompressed_bytes = std::make_shared<std::uint64_t>(0);

    bool reserve_decompressed(std::uint64_t bytes) {
        if (!live_decompressed_bytes || bytes > kMaxLiveDecompressedBytesPerImage ||
            *live_decompressed_bytes > kMaxLiveDecompressedBytesPerImage - bytes) return false;
        *live_decompressed_bytes += bytes;
        result.decompressed_peak_live_bytes = std::max<std::size_t>(result.decompressed_peak_live_bytes,
            static_cast<std::size_t>(*live_decompressed_bytes));
        return true;
    }
    void release_decompressed(std::uint64_t bytes) {
        if (live_decompressed_bytes && *live_decompressed_bytes >= bytes) *live_decompressed_bytes -= bytes;
    }
    void merge_nested(Parser& nested) {
        result.sections+=nested.result.sections;result.pe32_modules+=nested.result.pe32_modules;result.te_modules+=nested.result.te_modules;
        result.compressed_sections+=nested.result.compressed_sections;result.guided_sections+=nested.result.guided_sections;
        result.compressed_sections_decoded+=nested.result.compressed_sections_decoded;
        result.efi_standard_sections_decoded+=nested.result.efi_standard_sections_decoded;
        result.guided_sections_decoded+=nested.result.guided_sections_decoded;
        result.tiano_guided_sections_decoded+=nested.result.tiano_guided_sections_decoded;
        result.crc32_guided_sections_verified+=nested.result.crc32_guided_sections_verified;
        result.gzip_guided_sections_decoded+=nested.result.gzip_guided_sections_decoded;
        result.zlib_guided_sections_decoded+=nested.result.zlib_guided_sections_decoded;
        result.brotli_guided_sections_decoded+=nested.result.brotli_guided_sections_decoded;
        result.custom_guided_sections_decoded+=nested.result.custom_guided_sections_decoded;
        result.decompressed_peak_live_bytes=std::max(result.decompressed_peak_live_bytes,nested.result.decompressed_peak_live_bytes);
        result.modules.insert(result.modules.end(),std::make_move_iterator(nested.result.modules.begin()),std::make_move_iterator(nested.result.modules.end()));
        result.warnings.insert(result.warnings.end(),nested.result.warnings.begin(),nested.result.warnings.end());
        module_index=nested.module_index;
    }
    void parse_nested_sections(const std::vector<std::uint8_t>& decoded,std::uint64_t fv_off,
                               std::uint64_t ffs_off,const std::string& guid,
                               const std::string& ffs_type,unsigned depth) {
        ImageView decoded_view{decoded.data(),decoded.size()};
        Parser nested{decoded_view,out,extract,{}, {},module_index};
        nested.live_decompressed_bytes=live_decompressed_bytes;
        nested.parse_sections(0,decoded_view.size,fv_off,ffs_off,guid,ffs_type,depth+1);
        merge_nested(nested);
    }
    bool parse_guided_tiano(const std::uint8_t* data,std::size_t size,std::uint64_t fv_off,
                            std::uint64_t ffs_off,const std::string& guid,
                            const std::string& ffs_type,unsigned depth) {
        if(size<8) { result.warnings.push_back("Tiano GUID-defined section is shorter than the 8-byte stream header"); return false; }
        const auto expected=u32(data+4);
        if(expected==0 || expected>kMaxDecompressedBytes) { result.warnings.push_back("Tiano GUID-defined section declares an invalid or oversized output"); return false; }
        if(!reserve_decompressed(expected)) { result.warnings.push_back("firmware-wide live decompression budget (512 MiB) would be exceeded by Tiano GUID section"); return false; }
        struct Charge { Parser* owner; std::uint64_t bytes; ~Charge(){owner->release_decompressed(bytes);} } charge{this,expected};
        std::vector<std::uint8_t> decoded;std::string algorithm,error;
        if(!decompress_efi_tiano(data,size,expected,decoded,algorithm,error)) { result.warnings.push_back("Tiano GUID-defined decompression failed: "+error); return false; }
        parse_nested_sections(decoded,fv_off,ffs_off,guid,ffs_type,depth);
        ++result.guided_sections_decoded;++result.tiano_guided_sections_decoded;
        return true;
    }
    bool parse_guided_custom(const std::uint8_t* data,std::size_t size,
                             std::uint64_t fv_off,std::uint64_t ffs_off,
                             const std::string& guid,const std::string& ffs_type,
                             unsigned depth) {
        RegisteredGuidedDecoder decoder;
        std::size_t expected_size = 0;
        std::string error;
        if (!lookup_guided_decoder(guid,decoder) ||
            !query_guided_decoder_size(decoder,data,size,expected_size,error)) {
            result.warnings.push_back("custom guided-section decoder failed for GUID " + guid + ": " +
                (error.empty() ? "no decoder is registered" : error));
            return false;
        }
        const auto expected = static_cast<std::uint64_t>(expected_size);
        if (!reserve_decompressed(expected)) {
            result.warnings.push_back("firmware-wide live decompression budget (512 MiB) would be exceeded by custom GUID section " + guid);
            return false;
        }
        struct Charge { Parser* owner; std::uint64_t bytes; ~Charge(){ owner->release_decompressed(bytes); } } charge{this,expected};
        std::vector<std::uint8_t> decoded(expected_size,0);
        if (!run_guided_decoder(decoder,data,size,decoded,error)) {
            result.warnings.push_back("custom guided-section decoder failed for GUID " + guid + ": " + error);
            return false;
        }
        parse_nested_sections(decoded,fv_off,ffs_off,guid,ffs_type,depth);
        ++result.guided_sections_decoded;
        ++result.custom_guided_sections_decoded;
        return true;
    }

    bool parse_guided_zlib(const std::uint8_t* data,std::size_t size,bool gzip,
                           std::uint64_t fv_off,std::uint64_t ffs_off,const std::string& guid,
                           const std::string& ffs_type,unsigned depth) {
#ifdef AURA_HAVE_ZLIB
        std::vector<std::uint8_t> decoded;std::string error;
        if(!decompress_zlib_payload(data,size,gzip,decoded,error)) { result.warnings.push_back(std::string(gzip?"gzip":"zlib")+" GUID-defined decompression failed: "+error); return false; }
        const auto expected=decoded.size();
        if(!reserve_decompressed(expected)) { result.warnings.push_back("firmware-wide live decompression budget (512 MiB) would be exceeded by zlib/gzip GUID section"); return false; }
        struct Charge { Parser* owner; std::uint64_t bytes; ~Charge(){owner->release_decompressed(bytes);} } charge{this,expected};
        parse_nested_sections(decoded,fv_off,ffs_off,guid,ffs_type,depth);
        ++result.guided_sections_decoded;
        if(gzip)++result.gzip_guided_sections_decoded;else ++result.zlib_guided_sections_decoded;
        return true;
#else
        (void)data;(void)size;(void)fv_off;(void)ffs_off;(void)guid;(void)ffs_type;(void)depth;
        result.warnings.push_back(std::string(gzip?"gzip":"zlib")+" GUID section not decoded: build has no zlib support");
        return false;
#endif
    }
    bool parse_guided_brotli(const std::uint8_t* data,std::size_t size,std::uint64_t fv_off,
                             std::uint64_t ffs_off,const std::string& guid,
                             const std::string& ffs_type,unsigned depth) {
#ifdef AURA_HAVE_BROTLI
        std::vector<std::uint8_t> decoded;std::string error;
        if(!decompress_brotli_payload(data,size,decoded,error)) { result.warnings.push_back("Brotli GUID-defined decompression failed: "+error); return false; }
        const auto expected=decoded.size();
        if(!reserve_decompressed(expected)) { result.warnings.push_back("firmware-wide live decompression budget (512 MiB) would be exceeded by Brotli GUID section"); return false; }
        struct Charge { Parser* owner; std::uint64_t bytes; ~Charge(){owner->release_decompressed(bytes);} } charge{this,expected};
        parse_nested_sections(decoded,fv_off,ffs_off,guid,ffs_type,depth);
        ++result.guided_sections_decoded;++result.brotli_guided_sections_decoded;
        return true;
#else
        (void)data;(void)size;(void)fv_off;(void)ffs_off;(void)guid;(void)ffs_type;(void)depth;
        result.warnings.push_back("Brotli GUID section not decoded: build has no Brotli decoder support");
        return false;
#endif
    }

    void scan_fmp_capsules() {
        // EFI_CAPSULE_HEADER is 28 bytes. We recognize the standard FMP GUID,
        // then validate all variable-length FMP offsets before recording them.
        constexpr std::uint64_t kCapsuleHeaderSize=28;
        for(std::uint64_t off=0;map.has(off,kCapsuleHeaderSize);++off) {
            if(!std::equal(kFmpCapsuleGuid.begin(),kFmpCapsuleGuid.end(),map.data+off))continue;
            UefiFmpCapsule c;c.offset=off;
            c.header_size=u32(map.data+off+16);c.flags=u32(map.data+off+20);c.image_size=u32(map.data+off+24);
            if(c.header_size<kCapsuleHeaderSize||c.image_size<c.header_size||!map.has(off,c.image_size)) {
                c.status="invalid_capsule_header_bounds";
                result.warnings.push_back("FMP capsule has invalid header/image size at offset "+std::to_string(off));
                result.capsules.push_back(std::move(c));
                continue;
            }
            if(c.image_size-c.header_size<8||!map.has(off+c.header_size,8)) {
                c.status="truncated_fmp_header";
                result.warnings.push_back("FMP capsule header is truncated at offset "+std::to_string(off));
                result.capsules.push_back(std::move(c));
                continue;
            }
            const auto fmp=off+c.header_size;
            c.version=u32(map.data+fmp);c.embedded_driver_count=u16(map.data+fmp+4);c.payload_item_count=u16(map.data+fmp+6);
            const std::uint64_t count=std::uint64_t(c.embedded_driver_count)+c.payload_item_count;
            if(c.version!=1||count>65536||count>(c.image_size-c.header_size-8)/8) {
                c.status="invalid_fmp_header_or_offset_count";
                result.warnings.push_back("FMP capsule has unsupported version or invalid item count at offset "+std::to_string(off));
                result.capsules.push_back(std::move(c));
                continue;
            }
            bool offsets_valid=true;
            const std::uint64_t list=fmp+8;
            for(std::uint64_t i=0;i<count;++i) {
                const auto rel=u64(map.data+list+i*8);
                if(rel<c.header_size+8+count*8||rel>=c.image_size) {offsets_valid=false;break;}
                c.item_offsets.push_back(rel);
            }
            c.status=offsets_valid?"validated_offsets":"invalid_item_offset";
            if(!offsets_valid) {
                c.item_offsets.clear();
                result.warnings.push_back("FMP capsule contains out-of-range payload offsets at offset "+std::to_string(off));
            } else {
                result.fmp_payload_items+=c.payload_item_count;
                ++result.fmp_capsules;
                result.recognized=true;
            }
            result.capsules.push_back(std::move(c));
        }
    }

    bool parse_edk2_lzma(const std::uint8_t* data,std::size_t size,std::uint64_t fv_off,std::uint64_t ffs_off,const std::string& guid,const std::string& ffs_type,unsigned depth) {
#ifdef AURA_HAVE_LZMA
        if(size<13){result.warnings.push_back("EDK2 LZMA section is shorter than an LZMA-alone header");return false;}
        const auto expected=u64(data+5);
        if(expected==0||expected==std::numeric_limits<std::uint64_t>::max()||expected>kMaxDecompressedBytes){result.warnings.push_back("EDK2 LZMA declared output exceeds the 256 MiB safety cap");return false;}
        if (!reserve_decompressed(expected)) { result.warnings.push_back("firmware-wide live decompression budget (512 MiB) would be exceeded by this LZMA section"); return false; }
        struct Charge { Parser* owner; std::uint64_t bytes; ~Charge(){ owner->release_decompressed(bytes); } } charge{this, expected};
        std::vector<std::uint8_t> decoded(static_cast<std::size_t>(expected));
        lzma_stream stream=LZMA_STREAM_INIT;
        const auto init=lzma_alone_decoder(&stream,64ull*1024ull*1024ull);
        if(init!=LZMA_OK){result.warnings.push_back("liblzma could not initialize a bounded LZMA-alone decoder");return false;}
        stream.next_in=data;stream.avail_in=size;stream.next_out=decoded.data();stream.avail_out=decoded.size();
        const auto rc=lzma_code(&stream,LZMA_FINISH);
        const auto out_bytes=stream.total_out;
        const auto in_left=stream.avail_in;
        const auto* trailing=stream.next_in;
        bool trailing_padding_ok=in_left<=3;
        for(std::size_t i=0;i<in_left && trailing_padding_ok;++i) trailing_padding_ok=(trailing[i]==0);
        lzma_end(&stream);
        if(rc!=LZMA_STREAM_END || out_bytes!=expected || !trailing_padding_ok){
            result.warnings.push_back("EDK2 LZMA decompression did not reach a complete stream end, had non-padding trailing bytes, or output length mismatched");
            return false;
        }
        parse_nested_sections(decoded,fv_off,ffs_off,guid,ffs_type,depth);
        ++result.compressed_sections_decoded;++result.guided_sections_decoded;
        return true;
#else
        (void)data;(void)size;(void)fv_off;(void)ffs_off;(void)guid;(void)ffs_type;(void)depth;
        result.warnings.push_back("EDK2 LZMA GUID section not decoded: this build has no liblzma support");
        return false;
#endif
    }

    void parse_sections(std::uint64_t begin,std::uint64_t end,std::uint64_t fv_off,
                        std::uint64_t ffs_off,const std::string& guid,const std::string& ffs_type,
                        unsigned depth=0) {
        if(depth>8){result.warnings.push_back("nested section depth limit reached at offset "+std::to_string(begin));return;}
        std::uint64_t pos=begin;std::size_t count=0;
        while(pos+4<=end && map.has(pos,4) && count++<kMaxSectionsPerFile){
            const auto size24=u24(map.data+pos);const auto type=map.data[pos+3];
            std::uint64_t header=4,total=size24;
            if(size24==0xffffff){if(pos+8>end||!map.has(pos,8)){result.warnings.push_back("truncated extended section header at offset "+std::to_string(pos));return;}total=u32(map.data+pos+4);header=8;}
            if(total<header||total>end-pos){result.warnings.push_back("invalid section size at offset "+std::to_string(pos));return;}
            ++result.sections;
            const std::uint64_t body=pos+header, body_len=total-header;
            if(type==0x10||type==0x12){
                const bool pe=type==0x10&&valid_pe(map.data+body,body_len);
                const bool te=type==0x12&&valid_te(map.data+body,body_len);
                if(pe||te){
                    UefiExtractedModule m;m.format=pe?"PE32":"TE";m.file_guid=guid;m.ffs_file_type=ffs_type;m.section_type=section_type_name(type);m.volume_offset=fv_off;m.file_offset=ffs_off;m.section_offset=pos;m.size=body_len;
                    if(te) {
                        // EFI_TE_IMAGE_HEADER is 40 bytes. Preserve its metadata
                        // rather than misrepresenting it as a normal PE image.
                        m.machine=u16(map.data+body+2);
                        m.number_of_sections=map.data[body+4];
                        m.subsystem=map.data[body+5];
                        m.stripped_size=u16(map.data+body+6);
                        m.entry_point=u32(map.data+body+8);
                        m.image_base=u64(map.data+body+16);
                    } else {
                        const auto peoff=u32(map.data+body+0x3c);
                        m.machine=u16(map.data+body+peoff+4);
                    }
                    const auto name="module_"+std::to_string(++module_index)+"_"+guid+(pe?".efi":".te");m.extracted_path=out/name;
                    if (extract) {
                        std::string err;
                        if(write_range(map,body,body_len,m.extracted_path,err))m.status="extracted";
                        else {m.status="extraction_failed";result.warnings.push_back(err+" at offset "+std::to_string(body));}
                    } else m.status="validated_in_memory";
                    if(te && extract && m.status=="extracted") {
                        std::vector<std::uint8_t> normalized;std::string norm_error;
                        if(normalize_te_to_pe(map.data+body,body_len,normalized,norm_error)) {
                            m.normalized_path=out/("module_"+std::to_string(module_index)+"_"+guid+".te.normalized.efi");
                            if(write_bytes_atomic(normalized,m.normalized_path,norm_error))m.normalization_status="normalized_for_pe_analysis";
                            else {m.normalization_status="normalization_write_failed";result.warnings.push_back(norm_error);}
                        } else {m.normalization_status="normalization_failed";result.warnings.push_back("TE normalization failed at offset "+std::to_string(body)+": "+norm_error);}
                    }
                    if(pe)++result.pe32_modules;else ++result.te_modules;
                    result.modules.push_back(std::move(m));
                } else result.warnings.push_back(section_type_name(type)+" section has an invalid or unsupported image header at offset "+std::to_string(pos));
            } else if(type==0x01){
                ++result.compressed_sections;
                if(body_len>=5){const auto uncompressed=u32(map.data+body);const auto compression=map.data[body+4];
                    if(compression==0 && uncompressed<=kMaxDecompressedBytes){
                        parse_sections(body+5,body+body_len,fv_off,ffs_off,guid,ffs_type,depth+1);
                    } else if(compression==1 && uncompressed>0 && uncompressed<=kMaxDecompressedBytes) {
                        if(!reserve_decompressed(uncompressed)) {
                            result.warnings.push_back("firmware-wide live decompression budget (512 MiB) would be exceeded by EFI/Tiano section at offset "+std::to_string(pos));
                        } else {
                            struct Charge { Parser* owner; std::uint64_t bytes; ~Charge(){ owner->release_decompressed(bytes); } } charge{this, uncompressed};
                            std::vector<std::uint8_t> decoded;std::string algorithm,decode_error;
                            const auto compressed_off=body+5;
                            if(decompress_efi_tiano_variant(map.data+compressed_off,static_cast<std::size_t>(body_len-5),uncompressed,4,decoded,decode_error)) {
                                algorithm="EFI-standard";
                                ImageView decoded_view{decoded.data(),decoded.size()};Parser nested{decoded_view,out,extract,{}, {},module_index};
                                nested.live_decompressed_bytes=live_decompressed_bytes;
                                nested.parse_sections(0,decoded_view.size,fv_off,ffs_off,guid,ffs_type,depth+1);
                                result.sections+=nested.result.sections;result.pe32_modules+=nested.result.pe32_modules;result.te_modules+=nested.result.te_modules;
                                result.compressed_sections+=nested.result.compressed_sections;result.guided_sections+=nested.result.guided_sections;
                                result.compressed_sections_decoded+=nested.result.compressed_sections_decoded;
                                result.efi_standard_sections_decoded+=nested.result.efi_standard_sections_decoded;
                                result.decompressed_peak_live_bytes=std::max(result.decompressed_peak_live_bytes,nested.result.decompressed_peak_live_bytes);
                                result.modules.insert(result.modules.end(),std::make_move_iterator(nested.result.modules.begin()),std::make_move_iterator(nested.result.modules.end()));
                                result.warnings.insert(result.warnings.end(),nested.result.warnings.begin(),nested.result.warnings.end());
                                module_index=nested.module_index;++result.compressed_sections_decoded;++result.efi_standard_sections_decoded;
                            } else result.warnings.push_back("EFI/Tiano section decompression failed at offset "+std::to_string(pos)+": "+decode_error);
                        }
                    } else result.warnings.push_back("EFI_SECTION_COMPRESSION type="+std::to_string(compression)+" not decoded or declared output exceeds 256 MiB (declared output="+std::to_string(uncompressed)+") at offset "+std::to_string(pos));
                }else result.warnings.push_back("truncated compression section at offset "+std::to_string(pos));
            } else if(type==0x02){
                ++result.guided_sections;
                if(total>=header+20){
                    const auto data_off=u16(map.data+pos+header+16);
                    const auto attributes=u16(map.data+pos+header+18);
                    const bool processing=(attributes&1u)!=0;
                    const auto* guid_bytes=map.data+pos+header;
                    if(data_off>=header+20&&data_off<=total) {
                        const auto* payload=map.data+pos+data_off;
                        const auto payload_size=static_cast<std::size_t>(total-data_off);
                        if(std::equal(kEdk2LzmaGuid.begin(),kEdk2LzmaGuid.end(),guid_bytes)) {
                            if(!processing) result.warnings.push_back("EDK2 LZMA GUID section has PROCESSING_REQUIRED cleared; refusing to treat compressed bytes as a section stream");
                            else if(!parse_edk2_lzma(payload,payload_size,fv_off,ffs_off,guid,ffs_type,depth))result.warnings.push_back("EDK2 LZMA GUID-defined section remains unavailable for deeper analysis at offset "+std::to_string(pos));
                        } else if(std::equal(kTianoGuid.begin(),kTianoGuid.end(),guid_bytes)) {
                            if(!processing) result.warnings.push_back("Tiano GUID section has PROCESSING_REQUIRED cleared; refusing to treat compressed bytes as a section stream");
                            else (void)parse_guided_tiano(payload,payload_size,fv_off,ffs_off,guid,ffs_type,depth);
                        } else if(std::equal(kCrc32Guid.begin(),kCrc32Guid.end(),guid_bytes)) {
                            // EDK2 GenSec emits EFI_GUID_DEFINED_SECTION + a UINT32
                            // CRC32 field; DataOffset points after the checksum.
                            const auto crc_field=pos+header+20;
                            if(data_off<header+24 || !map.has(crc_field,4)) {
                                result.warnings.push_back("CRC32 GUID section has a truncated checksum header at offset "+std::to_string(pos));
                            } else {
                                const auto expected_crc=u32(map.data+crc_field);
                                const auto actual_crc=crc32_ieee(payload,payload_size);
                                if(actual_crc!=expected_crc) result.warnings.push_back("CRC32 GUID section checksum mismatch at offset "+std::to_string(pos));
                                else {
                                    ++result.crc32_guided_sections_verified;++result.guided_sections_decoded;
                                    // CRC32 encapsulation leaves the inner section
                                    // stream uncompressed and uses DataOffset after CRC.
                                    parse_sections(pos+data_off,pos+total,fv_off,ffs_off,guid,ffs_type,depth+1);
                                }
                            }
                        } else if(std::equal(kGzipGuid.begin(),kGzipGuid.end(),guid_bytes)) {
                            if(!processing) parse_sections(pos+data_off,pos+total,fv_off,ffs_off,guid,ffs_type,depth+1);
                            else (void)parse_guided_zlib(payload,payload_size,true,fv_off,ffs_off,guid,ffs_type,depth);
                        } else if(std::equal(kZlibAmdGuid.begin(),kZlibAmdGuid.end(),guid_bytes) ||
                                  std::equal(kZlibAmd2Guid.begin(),kZlibAmd2Guid.end(),guid_bytes)) {
                            if(!processing) parse_sections(pos+data_off,pos+total,fv_off,ffs_off,guid,ffs_type,depth+1);
                            else (void)parse_guided_zlib(payload,payload_size,false,fv_off,ffs_off,guid,ffs_type,depth);
                        } else if(std::equal(kBrotliGuid.begin(),kBrotliGuid.end(),guid_bytes)) {
                            if(!processing) parse_sections(pos+data_off,pos+total,fv_off,ffs_off,guid,ffs_type,depth+1);
                            else (void)parse_guided_brotli(payload,payload_size,fv_off,ffs_off,guid,ffs_type,depth);
                        } else if(!processing) {
                            // PI explicitly permits unprocessed encapsulation
                            // streams to be read from DataOffset without a decoder.
                            parse_sections(pos+data_off,pos+total,fv_off,ffs_off,guid,ffs_type,depth+1);
                        } else {
                            const auto custom_guid = hex_bytes(guid_bytes,16);
                            if (!parse_guided_custom(payload,payload_size,fv_off,ffs_off,custom_guid,ffs_type,depth))
                                result.warnings.push_back("processing-required GUID-defined section has no usable decoder for GUID "+custom_guid+" at offset "+std::to_string(pos));
                        }
                    } else result.warnings.push_back("GUID-defined section has invalid data offset at offset "+std::to_string(pos));
                }else result.warnings.push_back("truncated GUID-defined section at offset "+std::to_string(pos));
            }
            const auto next=align_up(pos+total,4);if(next<=pos||next>end)return;pos=next;
        }
        if(count>=kMaxSectionsPerFile)result.warnings.push_back("section count limit reached for FFS file at offset "+std::to_string(ffs_off));
    }

    void parse_volume(std::uint64_t fv_off) {
        if(seen_volumes.count(fv_off))return;
        if(seen_volumes.size()>=kMaxVolumes){result.warnings.push_back("firmware-volume count limit reached");return;}
        if(!map.has(fv_off,56)||u32(map.data+fv_off+40)!=kFvSignature)return;
        const auto fv_len=u64(map.data+fv_off+32);const auto header_len=u16(map.data+fv_off+48);
        if(fv_len<64||!map.has(fv_off,fv_len)||header_len<56||header_len>fv_len||header_len%2!=0){result.warnings.push_back("invalid FV header/length at offset "+std::to_string(fv_off));return;}
        if(!supported_ffs_guid(map.data+fv_off+16)) {
            ++result.unsupported_filesystem_volumes;
            result.warnings.push_back("unsupported FV filesystem GUID "+hex_bytes(map.data+fv_off+16,16)+" at offset "+std::to_string(fv_off));
            return;
        }
        if(fv_header_word_sum(map.data+fv_off,header_len)!=0) {
            ++result.invalid_fv_checksums;
            result.warnings.push_back("FV header checksum mismatch at offset "+std::to_string(fv_off));
            // Continue inventory for forensic usefulness, but never silently
            // treat a checksum-invalid volume as fully validated.
        }
        seen_volumes.insert(fv_off);result.recognized=true;++result.firmware_volumes;
        std::uint64_t pos=align_up(fv_off+header_len,8),fv_end=fv_off+fv_len;std::uint64_t files=0;
        while(pos+24<=fv_end&&map.has(pos,24)&&files++<kMaxFfsFilesPerVolume){
            const auto type=map.data[pos+18];const auto attrs=map.data[pos+19];
            std::uint64_t file_size=u24(map.data+pos+20);std::uint64_t header=24;
            if(file_size==0xffffff){if(!(attrs&0x01)||pos+32>fv_end||!map.has(pos,32)){result.warnings.push_back("invalid large-file FFS header at offset "+std::to_string(pos));break;}file_size=u64(map.data+pos+24);header=32;}
            if(file_size<header||file_size>fv_end-pos){
                // Empty/erased FV padding is normal; stop without treating it as a valid FFS file.
                bool erased=true;for(unsigned i=0;i<24;++i)if(map.data[pos+i]!=0xff&&map.data[pos+i]!=0x00){erased=false;break;}
                if(!erased)result.warnings.push_back("invalid FFS file size at offset "+std::to_string(pos));
                break;
            }
            ++result.ffs_files;const auto guid=hex_bytes(map.data+pos,16);const auto type_name=ffs_type_name(type);
            parse_sections(pos+header,pos+file_size,fv_off,pos,guid,type_name);
            const auto next=align_up(pos+file_size,8);if(next<=pos||next>fv_end)break;pos=next;
        }
        if(files>=kMaxFfsFilesPerVolume)result.warnings.push_back("FFS file count limit reached for FV at offset "+std::to_string(fv_off));
    }
};
} // namespace

bool register_guided_section_decoder(const AuraUefiGuidedDecoderV1* decoder,
                                     std::string& error) {
    error.clear();
    if (!decoder || decoder->struct_size < sizeof(AuraUefiGuidedDecoderV1) ||
        !decoder->guid_hex || !decoder->decode) {
        error = "decoder entry has an invalid structure size, GUID, or callback";
        return false;
    }
    std::string guid(decoder->guid_hex);
    if (guid.size() != 32) {
        error = "decoder GUID must contain exactly 32 hexadecimal characters";
        return false;
    }
    for (char& ch : guid) {
        const auto byte = static_cast<unsigned char>(ch);
        if (!std::isxdigit(byte)) { error = "decoder GUID contains a non-hexadecimal character"; return false; }
        ch = static_cast<char>(std::tolower(byte));
    }
    if (is_builtin_guid(guid)) {
        error = "a custom decoder cannot override a built-in GUID codec";
        return false;
    }
    std::lock_guard<std::mutex> lock(g_guided_decoder_mutex);
    if (g_guided_decoders.size() >= 128) {
        error = "custom guided decoder registry is full (128 entries)";
        return false;
    }
    if (g_guided_decoders.contains(guid)) {
        error = "a decoder is already registered for GUID " + guid;
        return false;
    }
    g_guided_decoders.emplace(guid, RegisteredGuidedDecoder{guid, decoder->decode});
    return true;
}

std::size_t registered_guided_section_decoder_count() {
    std::lock_guard<std::mutex> lock(g_guided_decoder_mutex);
    return g_guided_decoders.size();
}

UefiParseResult inspect_uefi_image(const std::filesystem::path& input,const std::filesystem::path& output_dir) {
    Mapping mapping(input);
    ImageView view{mapping.data, mapping.size};
    Parser p{view, output_dir, true, {}, {}, 0};
    p.scan_fmp_capsules();
    constexpr std::array<std::uint8_t,4> sig{0x5f,0x46,0x56,0x48};
    // Linear scan over the read-only mapping; no whole-image heap copy is made.
    for(std::size_t i=40;i+4<=view.size;++i){
        if(view.data[i]==sig[0]&&view.data[i+1]==sig[1]&&view.data[i+2]==sig[2]&&view.data[i+3]==sig[3])p.parse_volume(static_cast<std::uint64_t>(i-40));
    }
    p.result.warnings.shrink_to_fit();
    return p.result;
}

bool probe_uefi_image(const std::filesystem::path& input) {
    try {
        Mapping mapping(input);
        ImageView view{mapping.data, mapping.size};
        Parser p{view, {}, false, {}, {}, 0};
        p.scan_fmp_capsules();
        constexpr std::array<std::uint8_t,4> sig{0x5f,0x46,0x56,0x48};
        for(std::size_t i=40;i+4<=view.size;++i){
            if(view.data[i]==sig[0]&&view.data[i+1]==sig[1]&&view.data[i+2]==sig[2]&&view.data[i+3]==sig[3])
                p.parse_volume(static_cast<std::uint64_t>(i-40));
        }
        return p.result.recognized;
    } catch (...) {
        return false;
    }
}

UefiParseResult inspect_uefi_buffer(const std::uint8_t* data, std::size_t size) {
    if (!data || size == 0) return {};
    ImageView view{data, size};
    Parser p{view, {}, false, {}, {}, 0};
    p.scan_fmp_capsules();
    constexpr std::array<std::uint8_t,4> sig{0x5f,0x46,0x56,0x48};
    for(std::size_t i=40;i+4<=view.size;++i){
        if(view.data[i]==sig[0]&&view.data[i+1]==sig[1]&&view.data[i+2]==sig[2]&&view.data[i+3]==sig[3])p.parse_volume(static_cast<std::uint64_t>(i-40));
    }
    return p.result;
}

} // namespace aura
