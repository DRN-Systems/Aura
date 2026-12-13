#include "aura/report_formats.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <memory>
#include <map>
#include <cstring>
#include <sys/stat.h>
#include <sstream>
#include <string_view>
#include <system_error>
#include <vector>
#include <unordered_set>
#include <atomic>
#include <chrono>
#include <ctime>
#include <fcntl.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <json-c/json.h>

namespace aura {
namespace {
struct JsonDeleter { void operator()(json_object* p) const { if (p) json_object_put(p); } };
using Json = std::unique_ptr<json_object, JsonDeleter>;

json_object* get(json_object* o, const char* key) {
    json_object* v = nullptr;
    if (o && json_object_get_type(o) == json_type_object && json_object_object_get_ex(o, key, &v)) return v;
    return nullptr;
}
std::string str(json_object* o, const char* key, const std::string& fallback = {}) {
    auto* v = get(o, key);
    if (!v || json_object_get_type(v) == json_type_null) return fallback;
    if (json_object_get_type(v) == json_type_string) return json_object_get_string(v);
    return fallback;
}
std::int64_t integer(json_object* o, const char* key, std::int64_t fallback = 0) {
    auto* v = get(o, key);
    if (!v || json_object_get_type(v) != json_type_int) return fallback;
    return json_object_get_int64(v);
}
bool boolean(json_object* o, const char* key, bool fallback = false) {
    auto* v = get(o, key);
    if (!v || (json_object_get_type(v) != json_type_boolean && json_object_get_type(v) != json_type_int)) return fallback;
    return json_object_get_boolean(v) != 0;
}
std::vector<json_object*> array(json_object* o) {
    std::vector<json_object*> values;
    if (!o || json_object_get_type(o) != json_type_array) return values;
    const auto n = json_object_array_length(o);
    values.reserve(n);
    for (std::size_t i = 0; i < n; ++i) values.push_back(json_object_array_get_idx(o, i));
    return values;
}
Json read_json(const std::filesystem::path& path, std::string& error) {
    json_object* root = json_object_from_file(path.c_str());
    if (!root) error = "cannot parse JSON input: " + path.string();
    return Json(root);
}
bool write_json(const std::filesystem::path& path, json_object* root, std::string& error) {
    std::error_code ec;
    if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) { error = "cannot create report directory: " + ec.message(); return false; }
    const char* serialized = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE);
    if (!serialized) { error = "json-c serialization failed"; return false; }
    std::string pattern = path.string() + ".tmp.XXXXXX";
    std::vector<char> name(pattern.begin(), pattern.end());
    name.push_back('\0');
    const int fd = ::mkstemp(name.data());
    if (fd < 0) { error = "cannot create unique report temporary file: " + std::string(std::strerror(errno)); return false; }
    const std::filesystem::path tmp(name.data());
    (void)::fchmod(fd, 0600);
    const std::string payload(serialized);
    std::size_t written = 0;
    bool ok = true;
    while (written < payload.size()) {
        const ssize_t n = ::write(fd, payload.data() + written, payload.size() - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ok = false; break; }
        written += static_cast<std::size_t>(n);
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
    if (!ok) {
        error = "failed writing/fsyncing report: " + tmp.string() + ": " + std::string(std::strerror(errno));
        std::filesystem::remove(tmp, ec);
        return false;
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) { error = "cannot atomically replace report: " + ec.message(); std::filesystem::remove(tmp, ec); return false; }
    if (!path.parent_path().empty()) {
        const int dirfd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd >= 0) { (void)::fsync(dirfd); ::close(dirfd); }
    }
    return true;
}
std::string level_for(const std::string& severity) {
    std::string s = severity;
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "critical" || s == "high" || s == "error") return "error";
    if (s == "medium" || s == "warning") return "warning";
    return "note";
}
void add_string(json_object* object, const char* key, const std::string& value) {
    json_object_object_add(object, key, json_object_new_string(value.c_str()));
}
void add_property(json_object* properties, const char* key, const std::string& value) {
    if (!value.empty()) add_string(properties, key, value);
}
std::string sha256_file(const std::filesystem::path& path, std::string& error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { error = "cannot open component for SHA-256: " + path.string(); return {}; }
    EVP_MD_CTX* raw = EVP_MD_CTX_new();
    if (!raw) { error = "cannot allocate SHA-256 context"; return {}; }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) { error = "SHA-256 initialization failed"; return {}; }
    std::array<char, 1024 * 1024> buffer{};
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto got = in.gcount();
        if (got > 0 && EVP_DigestUpdate(ctx.get(), buffer.data(), static_cast<std::size_t>(got)) != 1) {
            error = "SHA-256 update failed for " + path.string(); return {};
        }
    }
    if (!in.eof()) { error = "I/O error hashing component: " + path.string(); return {}; }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &length) != 1 || length != 32) {
        error = "SHA-256 finalization failed for " + path.string(); return {};
    }
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < length; ++i) out << std::setw(2) << static_cast<unsigned>(digest[i]);
    return out.str();
}
std::string uri_escape(const std::string& input) {
    std::ostringstream out;
    out << std::uppercase << std::hex;
    for (unsigned char c : input) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '-' || c == '_' || c == '.' || c == '~') out << static_cast<char>(c);
        else out << '%' << std::setw(2) << std::setfill('0') << static_cast<unsigned>(c);
    }
    return out.str();
}
bool add_file_component(json_object* components, const std::filesystem::path& root,
                        const std::filesystem::path& input, const std::string& kind,
                        const std::string& format, std::size_t ordinal,
                        std::unordered_set<std::string>& seen, std::string& error) {
    std::error_code ec;
    const auto full = std::filesystem::weakly_canonical(input, ec);
    if (ec || !std::filesystem::is_regular_file(full, ec) || ec) {
        error = "manifest component is missing or not a regular file: " + input.string();
        return false;
    }
    const auto root_canonical = std::filesystem::weakly_canonical(root, ec);
    if (ec) { error = "cannot resolve firmware root: " + ec.message(); return false; }
    auto relative = std::filesystem::relative(full, root_canonical, ec);
    if (ec || relative.empty() || relative.is_absolute() || *relative.begin() == "..") {
        error = "component path escapes firmware root: " + input.string(); return false;
    }
    const std::string digest = sha256_file(full, error);
    if (digest.empty()) return false;
    const std::string rel = relative.generic_string();
    const std::string identity = rel + "|" + digest;
    if (!seen.insert(identity).second) return true;

    json_object* component = json_object_new_object();
    add_string(component, "type", "file");
    add_string(component, "bom-ref", "urn:drn-aura:file:" + digest + ":" + std::to_string(ordinal));
    add_string(component, "name", full.filename().string());
    add_string(component, "description", "Firmware artifact inventoried by DRN-AURA; package identity/version not inferred.");
    json_object* hashes = json_object_new_array();
    json_object* hash = json_object_new_object();
    add_string(hash, "alg", "SHA-256"); add_string(hash, "content", digest);
    json_object_array_add(hashes, hash); json_object_object_add(component, "hashes", hashes);
    json_object* properties = json_object_new_array();
    auto prop = [&](const char* name, const std::string& value) {
        json_object* p = json_object_new_object(); add_string(p, "name", name); add_string(p, "value", value); json_object_array_add(properties, p);
    };
    prop("drn-aura:path", rel); prop("drn-aura:kind", kind); prop("drn-aura:format", format);
    json_object_object_add(component, "properties", properties);
    json_object_array_add(components, component);
    return true;
}
} // namespace

bool write_sarif_report(const std::filesystem::path& findings_json,
                        const std::filesystem::path& output_sarif,
                        std::string& error) {
    auto source = read_json(findings_json, error);
    if (!source) return false;
    auto* findings = get(source.get(), "findings");
    if (!findings || json_object_get_type(findings) != json_type_array) {
        error = "findings.json has no findings array"; return false;
    }
    const auto items = array(findings);
    for (auto* finding : items) {
        if (!finding || json_object_get_type(finding) != json_type_object) {
            error = "findings array contains a non-object entry"; return false;
        }
        const std::string id = str(finding, "category", str(finding, "rule_id", "AURA-GENERAL"));
        if (id.empty()) { error = "finding has no rule/category identifier"; return false; }
    }
    json_object* root = json_object_new_object();
    add_string(root, "$schema", "https://json.schemastore.org/sarif-2.1.0.json");
    json_object_object_add(root, "version", json_object_new_string("2.1.0"));
    json_object* runs = json_object_new_array();
    json_object* run = json_object_new_object();
    json_object* tool = json_object_new_object();
    json_object* driver = json_object_new_object();
    add_string(driver, "name", "DRN-AURA");
    add_string(driver, "semanticVersion", str(source.get(), "version", "0.34.1-native"));

    std::map<std::string, json_object*> rule_map;
    std::vector<std::unique_ptr<json_object, JsonDeleter>> rule_owners;
    for (auto* finding : items) {
        const std::string id = str(finding, "category", str(finding, "rule_id", "AURA-GENERAL"));
        if (rule_map.count(id)) continue;
        json_object* rule = json_object_new_object();
        add_string(rule, "id", id);
        json_object* short_desc = json_object_new_object();
        add_string(short_desc, "text", str(finding, "title", id));
        json_object_object_add(rule, "shortDescription", short_desc);
        json_object* full_desc = json_object_new_object();
        add_string(full_desc, "text", str(finding, "description", "Static analysis finding requiring review."));
        json_object_object_add(rule, "fullDescription", full_desc);
        json_object* help = json_object_new_object();
        add_string(help, "text", str(finding, "recommendation", "Review the finding and validate reachability and impact."));
        json_object_object_add(rule, "help", help);
        json_object* properties = json_object_new_object();
        add_string(properties, "precision", "medium");
        json_object* tags = json_object_new_array();
        for (auto* cwe : array(get(finding, "cwe"))) {
            if (json_object_get_type(cwe) != json_type_string) continue;
            const std::string tag = json_object_get_string(cwe);
            json_object_array_add(tags, json_object_new_string(tag.c_str()));
        }
        json_object_array_add(tags, json_object_new_string("security"));
        json_object_object_add(properties, "tags", tags);
        json_object_object_add(rule, "properties", properties);
        rule_map.emplace(id, rule);
        rule_owners.emplace_back(rule);
    }
    json_object* rules = json_object_new_array();
    for (const auto& [_, rule] : rule_map) json_object_array_add(rules, json_object_get(rule));
    json_object_object_add(driver, "rules", rules);
    json_object_object_add(tool, "driver", driver);
    json_object_object_add(run, "tool", tool);
    json_object* run_properties = json_object_new_object();
    if (auto* analysis = get(source.get(), "analysis")) {
        add_property(run_properties, "analysisStatus", str(analysis, "analysis_status", "unknown"));
        add_property(run_properties, "engine", str(analysis, "engine"));
        json_object_object_add(run_properties, "analysisComplete", json_object_new_boolean(boolean(analysis, "analysis_complete", false)));
    } else {
        add_property(run_properties, "analysisStatus", boolean(source.get(), "truncated", false) ? "partial" : "complete");
        json_object_object_add(run_properties, "analysisComplete", json_object_new_boolean(!boolean(source.get(), "truncated", false)));
    }
    add_property(run_properties, "targetSha256", str(source.get(), "target_sha256"));
    json_object_object_add(run, "properties", run_properties);
    json_object* results = json_object_new_array();
    const std::string target = str(source.get(), "target");
    for (auto* finding : items) {
        json_object* result = json_object_new_object();
        const std::string rule_id = str(finding, "category", str(finding, "rule_id", "AURA-GENERAL"));
        add_string(result, "ruleId", rule_id);
        const std::string title = str(finding, "title", rule_id);
        json_object* message = json_object_new_object();
        add_string(message, "text", title + ": " + str(finding, "description", "Review required."));
        json_object_object_add(result, "message", message);
        add_string(result, "level", level_for(str(finding, "severity", "Info")));
        json_object* locations = json_object_new_array();
        json_object* location = json_object_new_object();
        json_object* physical = json_object_new_object();
        json_object* artifact = json_object_new_object();
        std::error_code uri_ec;
        const auto abs_target = std::filesystem::absolute(target, uri_ec);
        const std::string target_uri = !uri_ec && abs_target.is_absolute()
            ? "file://" + uri_escape(abs_target.generic_string()) : uri_escape(target);
        add_string(artifact, "uri", target_uri);
        json_object_object_add(physical, "artifactLocation", artifact);
        json_object_object_add(location, "physicalLocation", physical);
        const auto function = str(get(finding, "location"), "function");
        const auto entry = str(get(finding, "location"), "entry");
        const auto address = str(get(finding, "location"), "address");
        const auto line = integer(finding, "line", 0);
        if (line > 0) {
            json_object* region = json_object_new_object();
            json_object_object_add(region, "startLine", json_object_new_int64(line));
            json_object_object_add(physical, "region", region);
        }
        if (!function.empty()) {
            json_object* logicals = json_object_new_array();
            json_object* logical = json_object_new_object();
            add_string(logical, "name", function);
            add_string(logical, "fullyQualifiedName", function + (entry.empty() ? "" : " @ " + entry));
            add_string(logical, "kind", "function");
            json_object_array_add(logicals, logical);
            json_object_object_add(location, "logicalLocations", logicals);
        }
        json_object_array_add(locations, location);
        json_object_object_add(result, "locations", locations);
        json_object* properties = json_object_new_object();
        add_property(properties, "findingId", str(finding, "finding_id"));
        add_property(properties, "category", str(finding, "category"));
        add_property(properties, "confidence", str(finding, "confidence"));
        add_property(properties, "reviewStatus", str(finding, "status"));
        add_property(properties, "recommendation", str(finding, "recommendation"));
        add_property(properties, "taintedSource", str(finding, "tainted_source"));
        add_property(properties, "function", function);
        add_property(properties, "entryAddress", entry);
        add_property(properties, "virtualAddress", address);
        json_object* evidence = json_object_new_array();
        for (auto* e : array(get(finding, "evidence"))) if (json_object_get_type(e) == json_type_string) json_object_array_add(evidence, json_object_get(e));
        json_object_object_add(properties, "evidence", evidence);
        json_object_object_add(result, "properties", properties);
        json_object_array_add(results, result);
    }
    json_object_object_add(run, "results", results);
    json_object_array_add(runs, run);
    json_object_object_add(root, "runs", runs);
    const bool ok = write_json(output_sarif, root, error);
    json_object_put(root);
    return ok;
}

bool write_cyclonedx_bom(const std::filesystem::path& firmware_root,
                         const std::filesystem::path& firmware_manifest,
                         const std::filesystem::path& output_bom,
                         std::string& error) {
    auto manifest = read_json(firmware_manifest, error);
    if (!manifest) return false;
    const std::string root_path = str(manifest.get(), "firmware_root", firmware_root.string());
    const std::filesystem::path root(root_path);
    if (!std::filesystem::is_directory(root)) { error = "firmware_root in manifest is not a directory"; return false; }
    json_object* bom = json_object_new_object();
    add_string(bom, "bomFormat", "CycloneDX");
    add_string(bom, "specVersion", "1.6");
    json_object_object_add(bom, "version", json_object_new_int(1));
    json_object* metadata = json_object_new_object();
    const auto now = std::chrono::system_clock::now();
    const std::time_t now_time = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
    gmtime_r(&now_time, &utc);
    std::ostringstream timestamp_text;
    timestamp_text << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    json_object* timestamp = json_object_new_string(timestamp_text.str().c_str());
    json_object_object_add(metadata, "timestamp", timestamp);
    json_object* tools = json_object_new_array();
    json_object* tool = json_object_new_object();
    add_string(tool, "vendor", "DRN Systems"); add_string(tool, "name", "DRN-AURA"); add_string(tool, "version", "0.34.1-native");
    json_object_array_add(tools, tool); json_object_object_add(metadata, "tools", tools);
    json_object* root_component = json_object_new_object();
    add_string(root_component, "type", "firmware");
    add_string(root_component, "bom-ref", "urn:drn-aura:firmware-root");
    add_string(root_component, "name", root.filename().string());
    add_string(root_component, "description", "Firmware tree analyzed by DRN-AURA. Child entries are file artifacts, not inferred package identities.");
    json_object_object_add(metadata, "component", root_component);
    json_object* metadata_properties = json_object_new_array();
    auto metadata_prop = [&](const char* name, const std::string& value) {
        json_object* p = json_object_new_object(); add_string(p, "name", name); add_string(p, "value", value); json_object_array_add(metadata_properties, p);
    };
    metadata_prop("drn-aura:inventory-scope", "recognized-binary-script-and-UEFI-artifacts");
    metadata_prop("drn-aura:non-ELF-skipped", std::to_string(integer(manifest.get(), "non_elf_skipped")));
    metadata_prop("drn-aura:unreadable-entries", std::to_string(integer(manifest.get(), "unreadable_entries")));
    json_object_object_add(metadata, "properties", metadata_properties);
    json_object_object_add(bom, "metadata", metadata);

    json_object* components = json_object_new_array();
    json_object_object_add(bom, "components", components); // Attach immediately so every early-return path releases it.
    std::unordered_set<std::string> seen;
    std::size_t ordinal = 0;
    auto add_manifest_array = [&](const char* key, const char* kind, const char* path_key, const char* format_key) -> bool {
        for (auto* entry : array(get(manifest.get(), key))) {
            const auto rel = str(entry, path_key);
            if (rel.empty()) continue;
            const auto format = format_key ? str(entry, format_key, kind) : kind;
            if (!add_file_component(components, root, root / rel, kind, format, ++ordinal, seen, error)) return false;
        }
        return true;
    };
    if (!add_manifest_array("components", "binary", "path", "format") ||
        !add_manifest_array("scripts", "script", "path", "language") ||
        !add_manifest_array("uefi_images", "uefi-image", "path", nullptr)) {
        json_object_put(bom); return false;
    }
    // Add extracted UEFI PE32/TE modules from per-image inventories as child artifacts.
    for (auto* image : array(get(manifest.get(), "uefi_images"))) {
        const auto inventory_path = str(image, "output");
        const auto image_status = str(image, "status");
        if (inventory_path.empty()) {
            if (image_status == "completed" || image_status == "partial") {
                json_object_put(bom); error = "UEFI inventory output path is missing for a completed/partial image"; return false;
            }
            continue;
        }
        std::filesystem::path p = inventory_path;
        if (std::filesystem::is_directory(p)) p /= "uefi_inventory.json";
        std::error_code path_ec;
        const auto output_root = std::filesystem::weakly_canonical(firmware_manifest.parent_path(), path_ec);
        if (path_ec) { json_object_put(bom); error = "cannot resolve BOM output root: " + path_ec.message(); return false; }
        const auto inventory_canonical = std::filesystem::weakly_canonical(p, path_ec);
        if (path_ec) { json_object_put(bom); error = "cannot resolve UEFI inventory path: " + p.string(); return false; }
        const auto inventory_relative = std::filesystem::relative(inventory_canonical, output_root, path_ec);
        if (path_ec || inventory_relative.empty() || inventory_relative.is_absolute() || *inventory_relative.begin() == "..") {
            json_object_put(bom); error = "UEFI inventory path escapes the report output directory: " + p.string(); return false;
        }
        std::string ignored;
        auto inventory = read_json(p, ignored);
        if (!inventory) {
            if (image_status == "completed" || image_status == "partial") {
                json_object_put(bom); error = "UEFI inventory is missing or invalid for a completed/partial image: " + p.string(); return false;
            }
            continue; // A failed UEFI component remains visible in the manifest.
        }
        for (auto* module : array(get(inventory.get(), "modules"))) {
            const auto extracted = str(module, "extracted_path");
            if (extracted.empty()) continue;
            const auto format = str(module, "format", "firmware-module");
            if (!add_file_component(components, firmware_manifest.parent_path(), extracted, "uefi-module", format, ++ordinal, seen, error)) {
                json_object_put(bom); return false;
            }
        }
    }
    json_object* composition = json_object_new_array();
    json_object* aggregate = json_object_new_object();
    const bool composition_complete = integer(manifest.get(), "failed") == 0 &&
        integer(manifest.get(), "partial") == 0 && integer(manifest.get(), "uefi_failed") == 0 &&
        integer(manifest.get(), "uefi_partial") == 0 && integer(manifest.get(), "scripts_truncated") == 0 &&
        integer(manifest.get(), "unreadable_entries") == 0;
    add_string(aggregate, "aggregate", composition_complete ? "complete" : "incomplete");
    add_string(aggregate, "bom-ref", "urn:drn-aura:firmware-root");
    json_object* assemblies = json_object_new_array();
    json_object_array_add(assemblies, json_object_new_string("urn:drn-aura:firmware-root"));
    json_object_object_add(aggregate, "assemblies", assemblies);
    json_object_array_add(composition, aggregate);
    json_object_object_add(bom, "compositions", composition);
    const bool ok = write_json(output_bom, bom, error);
    json_object_put(bom);
    return ok;
}

} // namespace aura
