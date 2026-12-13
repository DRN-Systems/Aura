#include "aura/cfg_analysis.hpp"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

using namespace aura;

static CfgVarnode constant(std::string offset) {
    CfgVarnode v; v.offset=std::move(offset); v.space="const"; v.size=4; v.constant=true; return v;
}
static CfgVarnode variable(std::string key) {
    CfgVarnode v; v.key=std::move(key); v.offset="0"; v.space="unique"; v.size=4; return v;
}
static CfgOperation branch(std::string address, std::string target, CfgVarnode condition) {
    CfgOperation op; op.mnemonic="CBRANCH"; op.address=std::move(address); op.inputs.push_back(constant(std::move(target))); op.inputs.push_back(std::move(condition)); return op;
}
static CfgBasicBlock block(std::string id, std::string start, std::string end,
                           std::vector<std::string> successors) {
    CfgBasicBlock b; b.id=std::move(id); b.start=std::move(start); b.end=std::move(end); b.successors=std::move(successors); return b;
}

int main() {
    // Constant false condition: the conditional target must be unreachable.
    {
        std::vector<CfgBasicBlock> blocks{
            block("1000","1000","100f",{"1010","1020"}),
            block("1010","1010","101f",{}),
            block("1020","1020","102f",{})
        };
        auto cbranch=branch("1008","1010",constant("0"));
        auto rejected=analyze_cfg_path(blocks,{cbranch},"1004","1014");
        assert(rejected.status=="infeasible_known");
        auto allowed=analyze_cfg_path(blocks,{cbranch},"1004","1024");
        assert(allowed.status=="reachable");
    }

    // The same symbolic predicate cannot be true and false along one path.
    {
        std::vector<CfgBasicBlock> blocks{
            block("1000","1000","100f",{"1010","1020"}),
            block("1010","1010","101f",{"1030","1040"}),
            block("1020","1020","102f",{}),
            block("1030","1030","103f",{}),
            block("1040","1040","104f",{})
        };
        CfgOperation cmp; cmp.mnemonic="INT_EQUAL"; cmp.address="1004"; cmp.output=variable("cond0");
        cmp.inputs={variable("input_x"),constant("0")};
        auto first=branch("1008","1010",variable("cond0"));
        auto second=branch("1018","1030",variable("cond0"));
        auto rejected=analyze_cfg_path(blocks,{cmp,first,second},"1004","1044");
        assert(rejected.status=="infeasible_known");
        auto allowed=analyze_cfg_path(blocks,{cmp,first,second},"1004","1034");
        assert(allowed.status=="reachable");
        assert(allowed.feasibility=="symbolic_constraints_consistent" || allowed.feasibility=="smt_sat" || allowed.feasibility=="smt_unknown_conservative");
        assert(!allowed.path_constraints.empty());
        if(allowed.smt_available) { assert(!allowed.path_smt_clauses.empty()); assert(!allowed.path_smt_variables.empty()); }
    }


    // SMT-backed path reasoning: x < 10 and 20 < x cannot both hold.
    {
        std::vector<CfgBasicBlock> blocks{
            block("1000","1000","100f",{"1010","1020"}),
            block("1010","1010","101f",{"1030","1040"}),
            block("1020","1020","102f",{}),
            block("1030","1030","103f",{}),
            block("1040","1040","104f",{})
        };
        CfgOperation cmp1; cmp1.mnemonic="INT_SLESS"; cmp1.address="1004"; cmp1.output=variable("less10");
        cmp1.inputs={variable("input_x"),constant("a")};
        CfgOperation cmp2; cmp2.mnemonic="INT_SLESS"; cmp2.address="1014"; cmp2.output=variable("greater20");
        cmp2.inputs={constant("14"),variable("input_x")};
        auto first=branch("1008","1010",variable("less10"));
        auto second=branch("1018","1030",variable("greater20"));
        auto impossible=analyze_cfg_path(blocks,{cmp1,cmp2,first,second},"1004","1034");
        if (impossible.smt_available) {
            assert(impossible.smt_queries > 0);
            assert(impossible.smt_rejections > 0);
            assert(impossible.status == "infeasible_known");
        }
        // A zero global SMT budget must retain uncertain paths conservatively.
        auto bounded=analyze_cfg_path(blocks,{cmp1,cmp2,first,second},"1004","1034",4096,0);
        assert(bounded.smt_queries == 0);
        assert(bounded.status == "reachable");
        assert(bounded.feasibility == "smt_unknown_conservative");
        // Carry the first function-segment's solver state into the next segment.
        auto first_segment=analyze_cfg_path(blocks,{cmp1,cmp2,first,second},"1004","1014");
        assert(first_segment.status=="reachable");
        CfgPathSeed seed;seed.path_constraints=first_segment.path_constraints;seed.smt_clauses=first_segment.path_smt_clauses;seed.smt_variables=first_segment.path_smt_variables;seed.used_smt=first_segment.feasibility=="smt_sat";
        auto second_segment=analyze_cfg_path(blocks,{cmp1,cmp2,first,second},"1014","1034",4096,128,seed);
        if(first_segment.smt_available) assert(second_segment.status=="infeasible_known");

    }

    // Missing CFG metadata must be explicit, never interpreted as safe.
    {
        auto unavailable=analyze_cfg_path({}, {}, "1000", "2000");
        assert(unavailable.status=="unavailable");
    }

    std::cout << "CFG path tests passed\n";
    return 0;
}
