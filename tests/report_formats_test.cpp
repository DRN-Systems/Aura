#include "aura/report_formats.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <string>
#include <cstdio>
#include <unistd.h>
#include <json-c/json.h>

namespace fs = std::filesystem;

static void put(json_object* o, const char* k, const std::string& v) {
    json_object_object_add(o, k, json_object_new_string(v.c_str()));
}
static json_object* read_json(const fs::path& p) {
    return json_object_from_file(p.c_str());
}
static bool has_object_string(json_object* object, const std::string& name, const std::string& expected) {
    json_object* value = nullptr;
    return object && json_object_get_type(object) == json_type_object &&
           json_object_object_get_ex(object, name.c_str(), &value) &&
           json_object_get_type(value) == json_type_string && expected == json_object_get_string(value);
}
int main() {
    const fs::path base = fs::temp_directory_path() / ("aura-report-test-" + std::to_string(::getpid()));
    std::error_code ec; fs::remove_all(base, ec); fs::create_directories(base);
    const fs::path findings_path = base / "findings.json";
    const fs::path sarif_path = base / "findings.sarif";

    json_object* input = json_object_new_object();
    put(input, "tool", "DRN-AURA"); put(input, "version", "0.34.1-native");
    put(input, "target", (base / "firmware.elf").string());
    json_object* analysis = json_object_new_object(); put(analysis, "analysis_status", "partial");
    json_object_object_add(analysis, "analysis_complete", json_object_new_boolean(false));
    put(analysis, "engine", "test-engine"); json_object_object_add(input, "analysis", analysis);
    json_object* list = json_object_new_array();
    json_object* f = json_object_new_object();
    put(f, "finding_id", "AURA-NATIVE-1"); put(f, "category", "pcode_interprocedural_dataflow");
    put(f, "title", "Untrusted input reaches strcpy"); put(f, "severity", "High");
    put(f, "confidence", "medium"); put(f, "status", "suspected");
    put(f, "description", "A tainted value may reach a copy sink.");
    put(f, "recommendation", "Validate length and destination capacity.");
    json_object* cwe = json_object_new_array(); json_object_array_add(cwe, json_object_new_string("CWE-120"));
    json_object_object_add(f, "cwe", cwe);
    json_object* evidence = json_object_new_array(); json_object_array_add(evidence, json_object_new_string("recv -> strcpy"));
    json_object_object_add(f, "evidence", evidence);
    json_object* loc = json_object_new_object(); put(loc, "function", "copy_handler"); put(loc, "entry", "00401000"); put(loc, "address", "0040103a");
    json_object_object_add(f, "location", loc); json_object_array_add(list, f);
    json_object_object_add(input, "findings", list);
    assert(json_object_to_file_ext(findings_path.c_str(), input, JSON_C_TO_STRING_PLAIN) == 0);
    json_object_put(input);

    std::string error;
    assert(aura::write_sarif_report(findings_path, sarif_path, error));
    json_object* sarif = read_json(sarif_path); assert(sarif);
    json_object* version = nullptr; assert(json_object_object_get_ex(sarif, "version", &version));
    assert(std::string(json_object_get_string(version)) == "2.1.0");
    json_object* runs = nullptr; assert(json_object_object_get_ex(sarif, "runs", &runs)); assert(json_object_array_length(runs) == 1);
    json_object* run = json_object_array_get_idx(runs, 0); json_object* results = nullptr; json_object* props = nullptr;
    assert(json_object_object_get_ex(run, "properties", &props) == 1);
    json_object* analysis_complete = nullptr;
    assert(json_object_object_get_ex(props, "analysisComplete", &analysis_complete));
    assert(json_object_get_boolean(analysis_complete) == 0); // Missing completeness is never reported as a clean run.
    assert(json_object_object_get_ex(run, "results", &results)); assert(json_object_array_length(results) == 1);
    json_object* result = json_object_array_get_idx(results, 0); json_object* level = nullptr;
    assert(json_object_object_get_ex(result, "level", &level)); assert(std::string(json_object_get_string(level)) == "error");
    json_object* locations = nullptr; assert(json_object_object_get_ex(result, "locations", &locations));
    props = nullptr; assert(json_object_object_get_ex(result, "properties", &props));
    assert(has_object_string(props, "function", "copy_handler"));
    json_object* location = json_object_array_get_idx(locations, 0); json_object* logical = nullptr;
    assert(json_object_object_get_ex(location, "logicalLocations", &logical)); assert(json_object_array_length(logical) == 1);
    json_object_put(sarif);

    // Script SARIF mapping preserves source line numbers and language-rule IDs.
    const fs::path script_json = base / "script_findings.json";
    json_object* script = json_object_new_object(); put(script, "path", (base / "rootfs/etc/init.d/service").string());
    json_object* script_findings = json_object_new_array(); json_object* sf = json_object_new_object();
    put(sf, "rule_id", "SCRIPT-SHELL-001"); put(sf, "title", "Untrusted data reaches shell execution");
    put(sf, "severity", "High"); put(sf, "confidence", "medium"); put(sf, "status", "review_required");
    put(sf, "description", "A command may consume external input."); put(sf, "recommendation", "Avoid shell evaluation.");
    put(sf, "tainted_source", "external input at line 4");
    json_object_object_add(sf, "line", json_object_new_int(9));
    json_object* scwe = json_object_new_array(); json_object_array_add(scwe, json_object_new_string("CWE-78"));
    json_object_object_add(sf, "cwe", scwe);
    json_object* sev = json_object_new_array(); json_object_array_add(sev, json_object_new_string("eval $input"));
    json_object_object_add(sf, "evidence", sev); json_object_array_add(script_findings, sf);
    json_object_object_add(script, "findings", script_findings);
    assert(json_object_to_file_ext(script_json.c_str(), script, JSON_C_TO_STRING_PLAIN) == 0); json_object_put(script);
    const fs::path script_sarif = base / "script.sarif";
    assert(aura::write_sarif_report(script_json, script_sarif, error));
    sarif = read_json(script_sarif); assert(sarif);
    runs = nullptr; assert(json_object_object_get_ex(sarif, "runs", &runs));
    run = json_object_array_get_idx(runs, 0); results = nullptr; assert(json_object_object_get_ex(run, "results", &results));
    result = json_object_array_get_idx(results, 0);
    json_object* script_rule_id = nullptr; assert(json_object_object_get_ex(result, "ruleId", &script_rule_id));
    assert(std::string(json_object_get_string(script_rule_id)) == "SCRIPT-SHELL-001");
    locations = nullptr; assert(json_object_object_get_ex(result, "locations", &locations));
    location = json_object_array_get_idx(locations, 0); json_object* physical = nullptr; json_object* region = nullptr;
    assert(json_object_object_get_ex(location, "physicalLocation", &physical));
    assert(json_object_object_get_ex(physical, "region", &region)); json_object* line = nullptr;
    assert(json_object_object_get_ex(region, "startLine", &line)); assert(json_object_get_int(line) == 9);
    json_object_put(sarif);

    // CycloneDX lists discovered binary and script artifacts with SHA-256.
    const fs::path fw = base / "firmware"; fs::create_directories(fw / "bin"); fs::create_directories(fw / "etc");
    { std::ofstream out(fw / "bin" / "app.elf", std::ios::binary); out << "ELF-fixture-data"; }
    { std::ofstream out(fw / "etc" / "init.sh", std::ios::binary); out << "#!/bin/sh\\necho ok\\n"; }
    const fs::path manifest = base / "firmware_manifest.json";
    json_object* m = json_object_new_object(); put(m, "firmware_root", fw.string());
    json_object* binaries = json_object_new_array(); json_object* b = json_object_new_object();
    put(b, "path", "bin/app.elf"); put(b, "format", "ELF"); json_object_array_add(binaries, b);
    json_object_object_add(m, "components", binaries);
    json_object* scripts = json_object_new_array(); json_object* sh = json_object_new_object();
    put(sh, "path", "etc/init.sh"); put(sh, "language", "shell"); json_object_array_add(scripts, sh);
    json_object_object_add(m, "scripts", scripts);
    const fs::path uefi_output = base / "out" / "uefi" / "image";
    fs::create_directories(uefi_output / "extracted_modules");
    const fs::path extracted_module = uefi_output / "extracted_modules" / "module.efi";
    { std::ofstream out(extracted_module, std::ios::binary); out << "PE32-module-fixture"; }
    { std::ofstream out(fw / "firmware.fd", std::ios::binary); out << "UEFI-container-fixture"; }
    const fs::path inventory_path = uefi_output / "uefi_inventory.json";
    json_object* inventory = json_object_new_object(); json_object* modules = json_object_new_array();
    json_object* module = json_object_new_object(); put(module, "format", "PE32");
    put(module, "extracted_path", extracted_module.string()); put(module, "status", "analyzed");
    json_object_array_add(modules, module); json_object_object_add(inventory, "modules", modules);
    assert(json_object_to_file_ext(inventory_path.c_str(), inventory, JSON_C_TO_STRING_PLAIN) == 0); json_object_put(inventory);
    json_object* uefi_images = json_object_new_array(); json_object* image = json_object_new_object();
    put(image, "path", "firmware.fd"); put(image, "output", inventory_path.string());
    json_object_array_add(uefi_images, image); json_object_object_add(m, "uefi_images", uefi_images);
    json_object_object_add(m, "failed", json_object_new_int(0)); json_object_object_add(m, "partial", json_object_new_int(0));
    json_object_object_add(m, "uefi_failed", json_object_new_int(0)); json_object_object_add(m, "uefi_partial", json_object_new_int(0));
    json_object_object_add(m, "scripts_truncated", json_object_new_int(0)); json_object_object_add(m, "unreadable_entries", json_object_new_int(0));
    assert(json_object_to_file_ext(manifest.c_str(), m, JSON_C_TO_STRING_PLAIN) == 0); json_object_put(m);
    const fs::path bom_path = base / "bom.cdx.json";
    if (!aura::write_cyclonedx_bom(fw, manifest, bom_path, error)) {
        std::fprintf(stderr, "CycloneDX export failure: %s\n", error.c_str());
        assert(false);
    }
    json_object* bom = read_json(bom_path); assert(bom);
    json_object* spec = nullptr; assert(json_object_object_get_ex(bom, "specVersion", &spec));
    assert(std::string(json_object_get_string(spec)) == "1.6");
    json_object* components = nullptr; assert(json_object_object_get_ex(bom, "components", &components));
    assert(json_object_array_length(components) == 4);
    auto* first = json_object_array_get_idx(components, 0); json_object* hashes = nullptr;
    assert(json_object_object_get_ex(first, "hashes", &hashes)); assert(json_object_array_length(hashes) == 1);
    json_object_put(bom);

    // Reject manifest traversal outside the firmware root.
    json_object* bad = json_object_new_object(); put(bad, "firmware_root", fw.string());
    json_object* bad_bins = json_object_new_array(); json_object* escape = json_object_new_object();
    put(escape, "path", "../outside.bin"); json_object_array_add(bad_bins, escape);
    json_object_object_add(bad, "components", bad_bins); json_object_object_add(bad, "scripts", json_object_new_array());
    json_object_object_add(bad, "uefi_images", json_object_new_array());
    const fs::path bad_manifest = base / "bad_manifest.json";
    assert(json_object_to_file_ext(bad_manifest.c_str(), bad, JSON_C_TO_STRING_PLAIN) == 0); json_object_put(bad);
    assert(!aura::write_cyclonedx_bom(fw, bad_manifest, base / "bad.bom.json", error));
    assert(!fs::exists(base / "bad.bom.json"));

    // A completed UEFI image may only reference an inventory under this report's output root.
    const fs::path outside_inventory = base.parent_path() / (base.filename().string() + "-outside-inventory.json");
    { std::ofstream out(outside_inventory); out << "{\"modules\":[]}"; }
    json_object* outside_manifest_obj = json_object_new_object(); put(outside_manifest_obj, "firmware_root", fw.string());
    json_object* no_bins = json_object_new_array(); json_object_object_add(outside_manifest_obj, "components", no_bins);
    json_object_object_add(outside_manifest_obj, "scripts", json_object_new_array());
    json_object* outside_images = json_object_new_array(); json_object* outside_image = json_object_new_object();
    put(outside_image, "path", "firmware.fd"); put(outside_image, "status", "completed"); put(outside_image, "output", outside_inventory.string());
    json_object_array_add(outside_images, outside_image); json_object_object_add(outside_manifest_obj, "uefi_images", outside_images);
    const fs::path outside_manifest = base / "outside_manifest.json";
    assert(json_object_to_file_ext(outside_manifest.c_str(), outside_manifest_obj, JSON_C_TO_STRING_PLAIN) == 0);
    json_object_put(outside_manifest_obj);
    assert(!aura::write_cyclonedx_bom(fw, outside_manifest, base / "outside.bom.json", error));
    assert(!fs::exists(base / "outside.bom.json"));

    fs::remove(outside_inventory, ec);
    fs::remove_all(base, ec);
    return 0;
}
