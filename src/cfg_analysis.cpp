#include "aura/cfg_analysis.hpp"
#include <algorithm>
#include <dlfcn.h>
#include <cstdint>
#include <functional>
#include <deque>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace aura {
namespace {
std::optional<std::uint64_t> addr_value(const std::string& raw) {
    if (raw.empty()) return std::nullopt;
    std::string s=raw;
    auto colon=s.rfind(':'); if(colon!=std::string::npos) s=s.substr(colon+1);
    if(s.rfind("0x",0)==0||s.rfind("0X",0)==0) s=s.substr(2);
    try { std::size_t n=0; auto v=std::stoull(s,&n,16); if(n==s.size()) return v; } catch(...) {}
    try { std::size_t n=0; auto v=std::stoull(s,&n,10); if(n==s.size()) return v; } catch(...) {}
    return std::nullopt;
}
struct Range { std::uint64_t start=0,end=0; std::string id; };
std::vector<Range> make_ranges(const std::vector<CfgBasicBlock>& blocks) {
    std::vector<Range> out;
    for(const auto& b:blocks){auto s=addr_value(b.start),e=addr_value(b.end);if(s&&e&&*e>=*s)out.push_back({*s,*e,b.id.empty()?b.start:b.id});}
    std::sort(out.begin(),out.end(),[](const auto&a,const auto&b){return a.start<b.start;});
    return out;
}
std::optional<std::string> block_for(const std::string& address,const std::vector<Range>& ranges){
    auto v=addr_value(address);if(!v)return std::nullopt;
    auto it=std::upper_bound(ranges.begin(),ranges.end(),*v,[](auto value,const Range&r){return value<r.start;});
    if (it == ranges.begin()) return std::nullopt;
    --it;
    if (*v >= it->start && *v <= it->end) return it->id;
    return std::nullopt;
}
struct Expr {
    std::string op;
    std::string var;
    std::int64_t value=0;
    int width=0;
    std::vector<Expr> args;
    bool is_const=false;
};
const std::unordered_set<std::string> kSupported={
 "COPY","BOOL_NEGATE","BOOL_AND","BOOL_OR","BOOL_XOR",
 "INT_EQUAL","INT_NOTEQUAL","INT_LESS","INT_LESSEQUAL","INT_SLESS","INT_SLESSEQUAL",
 "INT_ZEXT","INT_SEXT","INT_ADD","INT_SUB","INT_MULT","INT_DIV","INT_SDIV","INT_REM","INT_SREM","INT_AND","INT_OR","INT_XOR","INT_LEFT","INT_RIGHT","INT_SRIGHT","INT_2COMP","INT_NEGATE"
};
Expr make_expr(const CfgVarnode& vn,const std::unordered_map<std::string,CfgOperation>& defs,
               std::unordered_set<std::string>& seen,unsigned depth=0){
    Expr e; e.width=vn.size>0?vn.size*8:0;
    if(vn.constant || vn.space=="const" || vn.space=="constaddr"){
        auto val=addr_value(vn.offset);if(val){e.is_const=true;e.value=static_cast<std::int64_t>(*val);e.op="const";return e;}
    }
    if(vn.key.empty()){e.op="unknown";e.var=vn.offset;return e;}
    if(depth>=10||seen.count(vn.key)){e.op="var";e.var=vn.key;return e;}
    auto it=defs.find(vn.key);if(it==defs.end()){e.op="var";e.var=vn.key;return e;}
    const auto& op=it->second;if(!kSupported.count(op.mnemonic)){e.op="var";e.var=vn.key;return e;}
    seen.insert(vn.key);e.op=op.mnemonic;
    for(const auto& input:op.inputs)e.args.push_back(make_expr(input,defs,seen,depth+1));
    seen.erase(vn.key);
    return e;
}
std::optional<std::int64_t> eval_const(const Expr& e){
    if(e.is_const)return e.value;
    std::vector<std::int64_t> v;for(const auto& a:e.args){auto x=eval_const(a);if(!x)return std::nullopt;v.push_back(*x);}
    if(e.op=="COPY"&&v.size()==1)return v[0];
    if(e.op=="BOOL_NEGATE"&&v.size()==1)return !v[0];
    if(v.size()==2){auto a=v[0],b=v[1];
        if(e.op=="BOOL_AND")return (a!=0)&&(b!=0);
        if(e.op=="BOOL_OR")return (a!=0)||(b!=0);
        if(e.op=="BOOL_XOR")return (a!=0)^(b!=0);
        if(e.op=="INT_EQUAL")return a==b;
        if(e.op=="INT_NOTEQUAL")return a!=b;
        if(e.op=="INT_LESS")return static_cast<std::uint64_t>(a)<static_cast<std::uint64_t>(b);
        if(e.op=="INT_LESSEQUAL")return static_cast<std::uint64_t>(a)<=static_cast<std::uint64_t>(b);
        if(e.op=="INT_SLESS")return a<b;
        if(e.op=="INT_SLESSEQUAL")return a<=b;
        const auto ua=static_cast<std::uint64_t>(a),ub=static_cast<std::uint64_t>(b);
        if(e.op=="INT_ADD")return static_cast<std::int64_t>(ua+ub);
        if(e.op=="INT_SUB")return static_cast<std::int64_t>(ua-ub);
        if(e.op=="INT_MULT")return static_cast<std::int64_t>(ua*ub);
        if((e.op=="INT_DIV"||e.op=="INT_SDIV")&&ub!=0)return e.op=="INT_DIV"?static_cast<std::int64_t>(ua/ub):a/b;
        if((e.op=="INT_REM"||e.op=="INT_SREM")&&ub!=0)return e.op=="INT_REM"?static_cast<std::int64_t>(ua%ub):a%b;
        if(e.op=="INT_AND")return static_cast<std::int64_t>(ua&ub);
        if(e.op=="INT_OR")return static_cast<std::int64_t>(ua|ub);
        if(e.op=="INT_XOR")return static_cast<std::int64_t>(ua^ub);
        if(e.op=="INT_LEFT"&&ub<64)return static_cast<std::int64_t>(ua<<ub);
        if(e.op=="INT_RIGHT"&&ub<64)return static_cast<std::int64_t>(ua>>ub);
        if(e.op=="INT_SRIGHT"&&ub<64)return a>>ub;
    }
    if(v.size()==1&&e.op=="INT_2COMP")return static_cast<std::int64_t>(0ull-static_cast<std::uint64_t>(v[0]));
    if(v.size()==1&&e.op=="INT_NEGATE")return static_cast<std::int64_t>(~static_cast<std::uint64_t>(v[0]));
    return std::nullopt;
}
std::string render(const Expr&e){
    if(e.is_const)return "C"+std::to_string(e.value)+":"+std::to_string(e.width);
    if(e.op=="var")return "V{"+e.var+"}";
    std::string s=e.op+"(";for(std::size_t i=0;i<e.args.size();++i){if(i)s+=",";s+=render(e.args[i]);}return s+")";
}
std::pair<std::string,bool> canonical_predicate(const Expr&e,bool expected){
    if((e.op=="COPY"||e.op=="BOOL_NEGATE")&&e.args.size()==1)return canonical_predicate(e.args[0],e.op=="BOOL_NEGATE"?!expected:expected);
    if((e.op=="INT_EQUAL"||e.op=="INT_NOTEQUAL")&&e.args.size()==2){auto a=render(e.args[0]),b=render(e.args[1]);if(b<a)std::swap(a,b);const bool req=(e.op=="INT_EQUAL")?expected:!expected;return {"EQ("+a+","+b+")",req};}
    return {render(e),expected};
}
struct Branch {std::string address;std::string target_block;Expr condition;bool has_condition=false;std::optional<bool> constant;};
struct SmtTerm { std::string text; unsigned width=64; bool boolean=false; bool valid=false; };
using VarDecls = std::map<std::string, unsigned>;
unsigned safe_width(int width) { return width > 0 && width <= 64 ? static_cast<unsigned>(width) : 64u; }
std::string var_symbol(const std::string& key, unsigned width) {
    std::ostringstream os; os << "v_" << std::hex << std::hash<std::string>{}(key) << "_" << std::dec << width; return os.str();
}
std::string bv_const(std::int64_t value, unsigned width) {
    std::uint64_t v=static_cast<std::uint64_t>(value);
    if(width<64) v &= ((std::uint64_t(1)<<width)-1);
    return "(_ bv"+std::to_string(v)+" "+std::to_string(width)+")";
}
SmtTerm as_bool(SmtTerm t) {
    if(!t.valid) return t;
    if(!t.boolean) { t.text="(not (= "+t.text+" "+bv_const(0,t.width)+"))"; t.boolean=true; }
    return t;
}
SmtTerm make_smt_term(const Expr& e, VarDecls& vars) {
    SmtTerm out; out.width=safe_width(e.width);
    if(e.is_const){out.text=bv_const(e.value,out.width);out.valid=true;return out;}
    if(e.op=="var"||e.op=="unknown"){
        const std::string key=e.var.empty()?"unknown_var":e.var;
        const std::string sym=var_symbol(key,out.width);vars[sym]=out.width;out.text=sym;out.valid=true;return out;
    }
    std::vector<SmtTerm> a;for(const auto& child:e.args){auto t=make_smt_term(child,vars);if(!t.valid)return out;a.push_back(std::move(t));}
    auto bv_pair=[&](){if(a.size()!=2)return false;const unsigned width=std::max(a[0].width,a[1].width);for(auto& t:a){if(t.boolean)return false;if(t.width<width)t.text="((_ zero_extend "+std::to_string(width-t.width)+") "+t.text+")";t.width=width;}out.width=width;return true;};
    if(e.op=="COPY"&&a.size()==1)return a[0];
    if((e.op=="INT_ZEXT"||e.op=="INT_SEXT")&&a.size()==1&&!a[0].boolean){
        if(out.width<a[0].width)return out;
        const unsigned extra=out.width-a[0].width;
        out.text=extra?"((_ "+std::string(e.op=="INT_ZEXT"?"zero_extend":"sign_extend")+" "+std::to_string(extra)+") "+a[0].text+")":a[0].text;
        out.boolean=false;out.valid=true;return out;
    }
    if(e.op=="BOOL_NEGATE"&&a.size()==1){auto x=as_bool(a[0]);out.text="(not "+x.text+")";out.boolean=true;out.valid=true;return out;}
    if((e.op=="BOOL_AND"||e.op=="BOOL_OR"||e.op=="BOOL_XOR")&&a.size()==2){auto x=as_bool(a[0]),y=as_bool(a[1]);const char* op=e.op=="BOOL_AND"?"and":(e.op=="BOOL_OR"?"or":"xor");out.text="("+std::string(op)+" "+x.text+" "+y.text+")";out.boolean=true;out.valid=true;return out;}
    if(!bv_pair())return out;
    const auto& x=a[0].text;const auto& y=a[1].text;
    if(e.op=="INT_EQUAL"||e.op=="INT_NOTEQUAL"){out.text="(="+std::string(" ")+x+" "+y+")";if(e.op=="INT_NOTEQUAL")out.text="(not "+out.text+")";out.boolean=true;out.valid=true;return out;}
    std::string op;
    if(e.op=="INT_LESS")op="bvult";else if(e.op=="INT_LESSEQUAL")op="bvule";else if(e.op=="INT_SLESS")op="bvslt";else if(e.op=="INT_SLESSEQUAL")op="bvsle";
    else if(e.op=="INT_ADD")op="bvadd";else if(e.op=="INT_SUB")op="bvsub";else if(e.op=="INT_MULT")op="bvmul";else if(e.op=="INT_DIV")op="bvudiv";else if(e.op=="INT_SDIV")op="bvsdiv";else if(e.op=="INT_REM")op="bvurem";else if(e.op=="INT_SREM")op="bvsrem";else if(e.op=="INT_AND")op="bvand";else if(e.op=="INT_OR")op="bvor";else if(e.op=="INT_XOR")op="bvxor";else if(e.op=="INT_LEFT")op="bvshl";else if(e.op=="INT_RIGHT")op="bvlshr";else if(e.op=="INT_SRIGHT")op="bvashr";
    if(!op.empty()){
        out.text="("+op+" "+x+" "+y+")";
        out.boolean=(e.op=="INT_LESS"||e.op=="INT_LESSEQUAL"||e.op=="INT_SLESS"||e.op=="INT_SLESSEQUAL");
        out.valid=true;return out;
    }
    if(a.size()==1&&(e.op=="INT_2COMP"||e.op=="INT_NEGATE")){out.text="("+std::string(e.op=="INT_2COMP"?"bvneg":"bvnot")+" "+a[0].text+")";out.width=a[0].width;out.valid=true;return out;}
    return out;
}
class Z3Api {
public:
    using Config=void*;using Context=void*;
    using MkConfig=Config(*)();using MkContext=Context(*)(Config);using DelConfig=void(*)(Config);using DelContext=void(*)(Context);using Eval=const char*(*)(Context,const char*);
    void* handle=nullptr;MkConfig mk_config=nullptr;MkContext mk_context=nullptr;DelConfig del_config=nullptr;DelContext del_context=nullptr;Eval eval=nullptr;
    Z3Api(){handle=::dlopen("libz3.so.4",RTLD_LAZY|RTLD_LOCAL);if(!handle)handle=::dlopen("libz3.so",RTLD_LAZY|RTLD_LOCAL);if(!handle)return;mk_config=reinterpret_cast<MkConfig>(::dlsym(handle,"Z3_mk_config"));mk_context=reinterpret_cast<MkContext>(::dlsym(handle,"Z3_mk_context"));del_config=reinterpret_cast<DelConfig>(::dlsym(handle,"Z3_del_config"));del_context=reinterpret_cast<DelContext>(::dlsym(handle,"Z3_del_context"));eval=reinterpret_cast<Eval>(::dlsym(handle,"Z3_eval_smtlib2_string"));if(!mk_config||!mk_context||!del_config||!del_context||!eval){::dlclose(handle);handle=nullptr;}}
    ~Z3Api(){if(handle)::dlclose(handle);}
    bool available()const{return handle!=nullptr;}
    std::string check(const VarDecls& vars,const std::vector<std::string>& clauses)const{
        if (!available()) return "unavailable";
        Config cfg = mk_config();
        if (!cfg) return "unknown";
        Context ctx = mk_context(cfg);
        if (!ctx) { del_config(cfg); return "unknown"; }
        std::string input="(set-option :timeout 100)\n(set-logic QF_BV)\n";
        for(const auto&[name,width]:vars)input+="(declare-fun "+name+" () (_ BitVec "+std::to_string(width)+"))\n";
        for(const auto& clause:clauses)input+="(assert "+clause+")\n";
        input+="(check-sat)\n";
        const char* raw=eval(ctx,input.c_str());std::string answer=raw?raw:"unknown";del_context(ctx);del_config(cfg);
        if (answer.rfind("unsat", 0) == 0) return "unsat";
        if (answer.rfind("sat", 0) == 0) return "sat";
        return "unknown";
    }
};
Z3Api& z3_api(){static Z3Api api;return api;}
struct State {std::string block;std::vector<std::string> path;std::map<std::string,bool> constraints;std::vector<std::string> evidence;std::vector<std::string> smt_clauses;VarDecls smt_vars;bool used_smt=false;bool smt_uncertain=false;};
std::string state_key(const State&s){std::string k=s.block;for(const auto&[x,y]:s.constraints)k+="|"+x+"="+(y?"1":"0");for(const auto&x:s.smt_clauses)k+="|SMT:"+x;return k;}
}

CfgPathResult analyze_cfg_path(const std::vector<CfgBasicBlock>& blocks,const std::vector<CfgOperation>& operations,
                               const std::string& start_address,const std::string& end_address,std::size_t max_states,std::size_t max_smt_queries,
                               const CfgPathSeed& seed){
    CfgPathResult result;
    if(blocks.empty()){result.reason="CFG basic blocks were not exported";return result;}
    const auto ranges=make_ranges(blocks);auto start=block_for(start_address,ranges),end=block_for(end_address,ranges);
    if(!start||!end){result.reason="source or destination address could not be mapped to an exported basic block";return result;}
    if(*start==*end){auto a=addr_value(start_address),b=addr_value(end_address);if(a&&b&&*b<*a){result.status="unreachable";result.reason="destination precedes source in the same basic block";result.feasibility="no_structural_path";return result;}result.status="reachable";result.reason="source and destination share a basic block";result.feasibility=seed.smt_uncertain?"smt_unknown_conservative":(seed.used_smt?"smt_sat":"no_branch_constraints");result.blocks={*start};result.states_explored=1;result.path_constraints=seed.path_constraints;result.path_smt_clauses=seed.smt_clauses;result.path_smt_variables=seed.smt_variables;return result;}
    std::unordered_map<std::string,const CfgBasicBlock*> by_id;for(const auto&b:blocks)by_id[b.id.empty()?b.start:b.id]=&b;
    std::unordered_map<std::string,std::vector<Branch>> branches;
    std::unordered_map<std::string,CfgOperation> defs;
    for(const auto&op:operations){if(!op.output.key.empty()&&kSupported.count(op.mnemonic))defs[op.output.key]=op;}
    for(const auto&op:operations){if(op.mnemonic!="CBRANCH"||op.inputs.size()<2)continue;const auto block=op.block_id.empty()?block_for(op.address,ranges).value_or(""):op.block_id;if(block.empty())continue;Branch b;b.address=op.address;
        if(op.inputs[0].constant||op.inputs[0].space=="const"){auto target=block_for(op.inputs[0].offset,ranges);if(target)b.target_block=*target;}
        std::unordered_set<std::string> seen;b.condition=make_expr(op.inputs[1],defs,seen);b.has_condition=true;auto cv=eval_const(b.condition);if(cv)b.constant=(*cv!=0);branches[block].push_back(std::move(b));}
    result.smt_available=z3_api().available();
    State initial;initial.block=*start;initial.path={*start};
    for(const auto& item:seed.path_constraints)initial.constraints[item.first]=item.second;
    initial.smt_clauses=seed.smt_clauses;
    for(const auto& item:seed.smt_variables)initial.smt_vars[item.first]=item.second;
    initial.used_smt=seed.used_smt;initial.smt_uncertain=seed.smt_uncertain;
    std::deque<State> queue;queue.push_back(std::move(initial));std::unordered_set<std::string> visited;
    while(!queue.empty()&&result.states_explored<max_states){State state=std::move(queue.front());queue.pop_front();auto key=state_key(state);if(!visited.insert(key).second)continue;++result.states_explored;
        if(state.block==*end){result.status="reachable";result.reason="CFG route exists and no supported branch contradiction was found";result.feasibility=state.smt_uncertain?"smt_unknown_conservative":(state.used_smt?"smt_sat":(state.evidence.empty()?"no_branch_constraints":"symbolic_constraints_consistent"));result.blocks=std::move(state.path);result.branch_conditions=std::move(state.evidence);
            result.path_constraints.assign(state.constraints.begin(),state.constraints.end());
            result.path_smt_clauses=std::move(state.smt_clauses);
            result.path_smt_variables.assign(state.smt_vars.begin(),state.smt_vars.end());return result;}
        auto bit=by_id.find(state.block);if(bit==by_id.end())continue;const auto& succ=bit->second->successors;
        for(const auto& next:succ){if(!by_id.count(next))continue;State ns=state;ns.block=next;ns.path.push_back(next);bool reject=false;
            auto br=branches.find(state.block);
            if(br!=branches.end()&&!br->second.empty()){
                // The final CBRANCH in a block determines the block's outgoing conditional edge.
                const auto& b=br->second.back();if(!b.target_block.empty()&&b.has_condition){std::optional<bool> expected;
                    if(next==b.target_block)expected=true;else if(succ.size()==2||succ.size()==1)expected=false;
                    if(expected){std::ostringstream ev;ev<<"branch "<<b.address<<" to successor "<<next<<" expects condition="<<(*expected?"true":"false");
                        if(b.constant&&*b.constant!=*expected){ev<<" rejected: constant condition mismatch";ns.evidence.push_back(ev.str());reject=true;}
                        else if(!b.constant){
                            auto [atom,required]=canonical_predicate(b.condition,*expected);
                            bool contradicted=false;
                            if(z3_api().available()){
                                VarDecls new_vars;auto term=make_smt_term(b.condition,new_vars);auto condition=as_bool(term);
                                if(condition.valid){
                                    ns.smt_vars.insert(new_vars.begin(),new_vars.end());
                                    ns.smt_clauses.push_back(*expected?condition.text:"(not "+condition.text+")");
                                    if(result.smt_queries<max_smt_queries){
                                        ++result.smt_queries;
                                        const auto solver=z3_api().check(ns.smt_vars,ns.smt_clauses);
                                        if(solver=="unsat"){++result.smt_rejections;ev<<" rejected: SMT solver proved path constraints UNSAT";ns.evidence.push_back(ev.str());reject=true;contradicted=true;}
                                        else if(solver=="sat"){ns.used_smt=true;ns.evidence.push_back("SMT solver: SAT for accumulated branch constraints");}
                                        else {ns.smt_uncertain=true;ns.evidence.push_back("SMT solver returned UNKNOWN; conservative path retained");}
                                    } else {ns.smt_uncertain=true;ns.evidence.push_back("SMT query budget exhausted; branch retained conservatively");}
                                }
                            }
                            if(!reject){
                                auto old=ns.constraints.find(atom);
                                if(old!=ns.constraints.end()&&old->second!=required){ev<<" rejected: contradictory predicate requirement";ns.evidence.push_back(ev.str());reject=true;contradicted=true;}
                                else{ns.constraints[atom]=required; if(!ns.used_smt)ns.evidence.push_back(ev.str());}
                            }
                            (void)contradicted;
                        }
                    }
                }
            }
            if(reject){++result.rejected_paths;continue;}queue.push_back(std::move(ns));
        }
    }
    if(!queue.empty()||result.states_explored>=max_states){result.status="inconclusive_limit";result.reason="bounded CFG path search reached its state budget";result.feasibility="unknown";return result;}
    if(result.rejected_paths){result.status="infeasible_known";result.reason="all discovered routes were rejected by supported constant or repeated-predicate contradictions";result.feasibility="contradicted_by_known_constraints";return result;}
    result.status="unreachable";result.reason="no structural CFG path connects the mapped blocks";result.feasibility="no_structural_path";return result;
}
}
