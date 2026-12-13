#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace aura {
struct CfgVarnode {
    std::string key;
    std::string offset;
    std::string space;
    int size = 0;
    bool constant = false;
};
struct CfgOperation {
    std::string mnemonic;
    std::string address;
    std::string block_id;
    CfgVarnode output;
    std::vector<CfgVarnode> inputs;
};
struct CfgBasicBlock {
    std::string id;
    std::string start;
    std::string end;
    std::vector<std::string> successors;
};
struct CfgPathSeed {
    // Constraints accumulated by earlier caller/callee segments. All variable
    // identities must already be normalized into the same interprocedural namespace.
    std::vector<std::pair<std::string, bool>> path_constraints;
    std::vector<std::string> smt_clauses;
    std::vector<std::pair<std::string, unsigned>> smt_variables;
    bool smt_uncertain = false;
    bool used_smt = false;
};
struct CfgPathResult {
    // Canonical symbolic predicates accumulated on the selected feasible path.
    // Keys are normalized expressions (including varnode identities); values
    // express the required truth value for that expression.
    std::vector<std::pair<std::string, bool>> path_constraints;
    // The bit-vector clauses and declarations are carried forward so the next
    // function segment is checked in the same solver state.
    std::vector<std::string> path_smt_clauses;
    std::vector<std::pair<std::string, unsigned>> path_smt_variables;
    std::string status = "unavailable";
    std::string reason;
    std::string feasibility = "unknown";
    std::vector<std::string> blocks;
    std::vector<std::string> branch_conditions;
    std::size_t states_explored = 0;
    std::size_t rejected_paths = 0;
    std::size_t smt_queries = 0;
    std::size_t smt_rejections = 0;
    bool smt_available = false;
};
CfgPathResult analyze_cfg_path(const std::vector<CfgBasicBlock>& blocks,
                               const std::vector<CfgOperation>& operations,
                               const std::string& start_address,
                               const std::string& end_address,
                               std::size_t max_states = 4096,
                               std::size_t max_smt_queries = 128,
                               const CfgPathSeed& seed = CfgPathSeed{});
}
