#pragma once
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <json-c/json.h>

namespace aura {
struct ScriptAnalysisResult {
    std::string language;
    std::size_t lines = 0;
    std::size_t findings = 0;
    bool truncated = false;
    json_object* report = nullptr; // caller owns one reference
};

// Bounded function-effect summaries are deliberately language-neutral. They
// describe which formal parameters can reach a command/code-execution sink or
// flow into the function's return value.
struct ScriptFunctionSummary {
    std::vector<std::string> parameters;
    std::unordered_set<std::size_t> sink_params;
    std::unordered_set<std::size_t> return_params;
};
using ScriptFunctionSummaryMap = std::unordered_map<std::string, ScriptFunctionSummary>;

// Per-file project summaries are built only from explicitly linked modules:
// Python imports, Lua require aliases, and Shell source/dot includes. This
// avoids treating every same-named helper in a firmware tree as globally
// interchangeable. The index is bounded and does not execute any script.
struct ScriptProjectIndex {
    std::unordered_map<std::string, ScriptFunctionSummaryMap> by_file;
    std::size_t indexed_files = 0;
    std::size_t unresolved_imports = 0;
    std::size_t ambiguous_modules = 0;
};

bool is_supported_script(const std::filesystem::path& path);
ScriptProjectIndex build_script_project_index(const std::vector<std::filesystem::path>& paths);
ScriptAnalysisResult analyze_script_file(const std::filesystem::path& path,
                                         const ScriptProjectIndex* project = nullptr);
// In-memory entry point used by regression tests and libFuzzer; no interpreter
// or Python runtime is loaded by the native analyzer.
ScriptAnalysisResult analyze_script_buffer(const std::filesystem::path& path,
                                           std::string_view content);
}
