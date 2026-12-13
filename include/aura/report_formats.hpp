#pragma once

#include <filesystem>
#include <string>

namespace aura {

// Export native findings.json to SARIF 2.1.0 for code-scanning/SAST ingestion.
bool write_sarif_report(const std::filesystem::path& findings_json,
                        const std::filesystem::path& output_sarif,
                        std::string& error);

// Build a CycloneDX 1.6 artifact inventory from analyze-tree's manifest.
// Entries are file components with SHA-256 hashes; this is not a claim that
// every file is a separately versioned software package.
bool write_cyclonedx_bom(const std::filesystem::path& firmware_root,
                         const std::filesystem::path& firmware_manifest,
                         const std::filesystem::path& output_bom,
                         std::string& error);

} // namespace aura
