#include "aura/script_analyzer.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <regex>
#include <set>
#include <sstream>
#include <string_view>
#include <optional>
#include <unordered_set>
#include <unordered_map>
#include <memory>
#include <vector>
#include <functional>

namespace aura {
namespace {
constexpr std::size_t MAX_SCRIPT_BYTES = 16u * 1024u * 1024u;
constexpr std::size_t MAX_SCRIPT_LINE = 1024u * 1024u;
constexpr std::size_t MAX_SCRIPT_FINDINGS = 2000;

std::string lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
std::string trim_copy(std::string s) {
    auto ws=[](unsigned char c){ return std::isspace(c)!=0; };
    while (!s.empty() && ws(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && ws(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}
bool has_any(const std::string& s, std::initializer_list<const char*> tokens) {
    for (const char* token : tokens) if (s.find(token) != std::string::npos) return true;
    return false;
}
std::string language_for(const std::filesystem::path& p, const std::string& first) {
    const auto ext = lower_copy(p.extension().string());
    if (ext == ".py" || ext == ".pyw") return "python";
    if (ext == ".lua") return "lua";
    if (ext == ".sh" || ext == ".ash" || ext == ".bash" || ext == ".ksh") return "shell";
    if (first.rfind("#!", 0) == 0) {
        const auto l = lower_copy(first);
        if (l.find("python") != std::string::npos) return "python";
        if (l.find("lua") != std::string::npos) return "lua";
        if (l.find("bash") != std::string::npos || l.find("/sh") != std::string::npos) return "shell";
    }
    return "unknown";
}
std::string redact_line(std::string line) {
    // Keep code context useful without copying likely secret literals into reports.
    static const std::regex secret_assignment(
        R"((password|passwd|token|secret|api[_-]?key|private[_-]?key)\s*([=:])\s*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+))",
        std::regex::icase);
    return std::regex_replace(line, secret_assignment, "$1$2[REDACTED]");
}
// Bounded line reader: std::getline can allocate an unbounded string for a
// malicious or corrupted firmware script containing a single enormous line.
bool read_bounded_line(std::istream& in, std::string& line, std::size_t limit, bool& too_long) {
    line.clear();
    too_long = false;
    bool saw_any = false;
    char ch = 0;
    while (in.get(ch)) {
        saw_any = true;
        if (ch == '\n') break;
        if (line.size() < limit) line.push_back(ch);
        else too_long = true; // Drain to newline without growing memory.
    }
    return saw_any;
}
// A bounded native AST front-end. It builds expression trees for calls,
// member/index access and operators, then attaches them to statement nodes.
// The parser intentionally keeps unsupported statements as opaque nodes so
// that a partial parse never silently becomes a clean result.
enum class TokenKind { Identifier, String, Number, Operator };
struct Token { TokenKind kind; std::string text; std::size_t column=0; };
struct AstExpr {
    enum class Kind { Identifier, String, Number, Call, Member, Index, Binary, Unary, Group, Container, Opaque };
    Kind kind=Kind::Opaque;
    std::string value;
    std::vector<std::unique_ptr<AstExpr>> children;
};
struct AstStatement {
    enum class Kind { Assignment, CallStatement, ShellCommand, Control, Function, Return, Opaque };
    Kind kind=Kind::Opaque;
    std::string lhs, command, text, function_name;
    std::size_t line=0;
    std::unique_ptr<AstExpr> expression;
    std::vector<std::string> identifiers, call_names, string_literals, function_params;
    bool parse_partial=false;
};

std::vector<Token> lex_statement(const std::string& line, const std::string& language,
                                 std::size_t& syntax_errors) {
    std::vector<Token> out; out.reserve(std::min<std::size_t>(line.size()/2+1,8192));
    for(std::size_t i=0;i<line.size();) {
        const unsigned char c=static_cast<unsigned char>(line[i]);
        if(std::isspace(c)){++i;continue;}
        if(c=='#' || (language=="lua" && c=='-' && i+1<line.size() && line[i+1]=='-')) {
            while(i<line.size() && line[i]!='\n') ++i;
            continue;
        }
        if(language=="shell" && c=='$') {
            const auto begin=i++;
            if(i<line.size() && line[i]=='{') {
                ++i; const auto name=i; while(i<line.size() && (std::isalnum(static_cast<unsigned char>(line[i]))||line[i]=='_'))++i;
                if(i<line.size() && line[i]=='}')++i; else ++syntax_errors;
                if(i>name) out.push_back({TokenKind::Identifier,line.substr(name,i-name-(i>name&&line[i-1]=='}'?1:0)),begin});
            } else if(i<line.size() && (std::isalpha(static_cast<unsigned char>(line[i]))||line[i]=='_')) {
                const auto name=i++;while(i<line.size()&&(std::isalnum(static_cast<unsigned char>(line[i]))||line[i]=='_'))++i;
                out.push_back({TokenKind::Identifier,line.substr(name,i-name),begin});
            } else if(i<line.size() && (line[i]=='@'||line[i]=='*'||std::isdigit(static_cast<unsigned char>(line[i])))) {
                ++i;while(i<line.size()&&(std::isalnum(static_cast<unsigned char>(line[i]))||line[i]=='_'||line[i]=='@'||line[i]=='*'))++i;
                out.push_back({TokenKind::Identifier,line.substr(begin,i-begin),begin});
            } else out.push_back({TokenKind::Operator,"$",begin});
            continue;
        }
        if(std::isalpha(c)||c=='_') {
            const auto begin=i++;while(i<line.size()&&(std::isalnum(static_cast<unsigned char>(line[i]))||line[i]=='_'))++i;
            // Prefixes used by Python strings are retained as a distinct token.
            if(language=="python" && i<line.size() && (line[i]=='\''||line[i]=='"') && i-begin<=2) {
                std::string prefix=line.substr(begin,i-begin); char q=line[i]; const bool triple=i+2<line.size()&&line[i+1]==q&&line[i+2]==q;
                i+=triple?3:1; bool closed=false;
                while(i<line.size()) { if(line[i]=='\\'){i=std::min(line.size(),i+2);continue;} if(line[i]==q){if(!triple){++i;closed=true;break;} if(i+2<line.size()&&line[i+1]==q&&line[i+2]==q){i+=3;closed=true;break;}} ++i; }
                if(!closed)++syntax_errors;
                out.push_back({TokenKind::String,prefix+line.substr(begin+prefix.size(),i-(begin+prefix.size())),begin});
                continue;
            }
            out.push_back({TokenKind::Identifier,line.substr(begin,i-begin),begin});continue;
        }
        if(std::isdigit(c)) {
            const auto begin=i++;while(i<line.size()&&(std::isalnum(static_cast<unsigned char>(line[i]))||line[i]=='.'||line[i]=='_'))++i;
            out.push_back({TokenKind::Number,line.substr(begin,i-begin),begin});continue;
        }
        if(c=='\''||c=='"'||(language=="shell"&&c=='`')) {
            const auto begin=i;const char q=line[i++];const bool triple=language=="python"&&i+1<line.size()&&line[i]==q&&line[i+1]==q;if(triple)i+=2;
            bool closed=false;while(i<line.size()){if(line[i]=='\\'){i=std::min(line.size(),i+2);continue;}if(line[i]==q){if(!triple){++i;closed=true;break;}if(i+2<line.size()&&line[i+1]==q&&line[i+2]==q){i+=3;closed=true;break;}}++i;}
            if(!closed) ++syntax_errors;
            out.push_back({TokenKind::String,line.substr(begin,i-begin),begin});
            continue;
        }
        static const char* multi[]={"==","!=","<=",">=","+=","-=","*=","/=","//=","**=",":=","<<",">>","&&","||","|>","->","..","::","**","//"};
        bool matched=false;for(const auto* op:multi){const std::string x(op);if(line.compare(i,x.size(),x)==0){out.push_back({TokenKind::Operator,x,i});i+=x.size();matched=true;break;}}
        if(matched)continue;
        out.push_back({TokenKind::Operator,std::string(1,static_cast<char>(c)),i});++i;
    }
    return out;
}

class ExpressionAstParser {
public:
    explicit ExpressionAstParser(const std::vector<Token>& tokens,const std::string& language):t_(tokens),language_(language){}
    std::unique_ptr<AstExpr> parse() { return parse_binary(0); }
    bool consumed_all() const { return pos_>=t_.size(); }
    bool valid() const { return valid_; }
private:
    const std::vector<Token>& t_; const std::string& language_; std::size_t pos_=0; bool valid_=true;
    static int precedence(const std::string& op) {
        if(op=="or"||op=="||") return 1;
        if(op=="and"||op=="&&") return 2;
        if(op=="=="||op=="!="||op=="<"||op==">"||op=="<="||op==">="||op=="in"||op=="is"||op=="not") return 3;
        if(op=="|"||op=="^"||op=="&") return 4;
        if(op=="<<"||op==">>") return 5;
        if(op=="+"||op=="-"||op=="..") return 6;
        if(op=="*"||op=="/"||op=="//"||op=="%") return 7;
        if(op=="**") return 8;
        return -1;
    }
    std::unique_ptr<AstExpr> parse_binary(int minp) {
        auto left=parse_postfix();if(!left)return {};
        while(pos_<t_.size()) {
            const auto op=t_[pos_].text;const auto prec=precedence(op);if(prec<minp)break;
            ++pos_;
            if(op=="is" && pos_<t_.size() && t_[pos_].text=="not") ++pos_;
            if(op=="not" && pos_<t_.size() && t_[pos_].text=="in") ++pos_;
            auto right=parse_binary(prec+(op=="**"?0:1));
            if(!right){valid_=false;break;}
            auto n=std::make_unique<AstExpr>();n->kind=AstExpr::Kind::Binary;n->value=op;n->children.push_back(std::move(left));n->children.push_back(std::move(right));left=std::move(n);
        }
        return left;
    }
    std::unique_ptr<AstExpr> parse_primary() {
        if(pos_>=t_.size())return {};
        const auto tok=t_[pos_++];auto n=std::make_unique<AstExpr>();n->value=tok.text;
        if(tok.text=="not"||tok.text=="!"||tok.text=="~"||tok.text=="-"||tok.text=="+"||tok.text=="await"||tok.text=="#") {
            n->kind=AstExpr::Kind::Unary;auto c=parse_primary();if(c)n->children.push_back(std::move(c));else valid_=false;return n;
        }
        if(tok.text=="("||tok.text=="["||tok.text=="{") {
            const std::string close=tok.text=="("?")":(tok.text=="["?"]":"}");
            n->kind=tok.text=="("?AstExpr::Kind::Group:AstExpr::Kind::Container;
            while(pos_<t_.size()&&t_[pos_].text!=close) {
                if(t_[pos_].text==","||t_[pos_].text==":"||t_[pos_].text=="=") {++pos_;continue;}
                const auto before=pos_;auto child=parse_binary(0);
                if(child)n->children.push_back(std::move(child));
                if(pos_==before){valid_=false;++pos_;}
                if(pos_<t_.size()&&t_[pos_].text==",")++pos_;
                else if(pos_<t_.size()&&t_[pos_].text==close)break;
                else if(pos_<t_.size()&&(t_[pos_].text==":"||t_[pos_].text=="="))++pos_;
                else if(pos_<t_.size()&&pos_>before) { valid_=false; ++pos_; }
            }
            if(pos_<t_.size()&&t_[pos_].text==close)++pos_;else valid_=false;
            return n;
        }
        if(tok.kind==TokenKind::Identifier)n->kind=AstExpr::Kind::Identifier;
        else if(tok.kind==TokenKind::String)n->kind=AstExpr::Kind::String;
        else if(tok.kind==TokenKind::Number)n->kind=AstExpr::Kind::Number;
        else {n->kind=AstExpr::Kind::Opaque;valid_=false;}
        return n;
    }
    std::unique_ptr<AstExpr> parse_postfix() {
        auto node=parse_primary();if(!node)return {};
        while(pos_<t_.size()) {
            if(t_[pos_].text=="." || (language_=="lua" && t_[pos_].text==":")) {++pos_;if(pos_>=t_.size()){valid_=false;break;}auto member=std::make_unique<AstExpr>();member->kind=AstExpr::Kind::Member;member->value=t_[pos_++].text;member->children.push_back(std::move(node));node=std::move(member);continue;}
            if(t_[pos_].text=="[") {++pos_;auto index=parse_binary(0);auto n=std::make_unique<AstExpr>();n->kind=AstExpr::Kind::Index;if(index)n->children.push_back(std::move(index));if(pos_<t_.size()&&t_[pos_].text=="]")++pos_;n->children.insert(n->children.begin(),std::move(node));node=std::move(n);continue;}
            if(t_[pos_].text=="(") {++pos_;auto call=std::make_unique<AstExpr>();call->kind=AstExpr::Kind::Call;call->children.push_back(std::move(node));while(pos_<t_.size()&&t_[pos_].text!=")"){const auto before=pos_;auto arg=parse_binary(0);if(arg)call->children.push_back(std::move(arg));if(pos_<t_.size()&&t_[pos_].text==","){++pos_;continue;}if(pos_==before){++pos_;break;}if(pos_<t_.size()&&t_[pos_].text!=")")break;}if(pos_<t_.size()&&t_[pos_].text==")")++pos_;node=std::move(call);continue;}
            break;
        }
        return node;
    }
};

std::string ast_name(const AstExpr* e) {
    if(!e) return {};
    if(e->kind==AstExpr::Kind::Identifier||e->kind==AstExpr::Kind::String) return e->value;
    if(e->kind==AstExpr::Kind::Member&&!e->children.empty()){auto base=ast_name(e->children[0].get());return base.empty()?e->value:base+"."+e->value;}
    if(e->kind==AstExpr::Kind::Index&&!e->children.empty())return ast_name(e->children[0].get())+"[]";
    return {};
}
void walk_ast(const AstExpr* e, std::vector<std::string>& ids, std::vector<std::string>& calls,
              std::vector<std::string>& strings, std::size_t& nodes) {
    if(!e) return;
    ++nodes;
    if(e->kind==AstExpr::Kind::Identifier)ids.push_back(e->value);
    if(e->kind==AstExpr::Kind::String)strings.push_back(e->value);
    if(e->kind==AstExpr::Kind::Call){const auto name=ast_name(e->children.empty()?nullptr:e->children[0].get());if(!name.empty())calls.push_back(name);}
    if(e->kind==AstExpr::Kind::String && e->value.size()>2 && (e->value[0]=='f'||e->value[0]=='F')) {
        const auto& raw=e->value;for(std::size_t i=0;i<raw.size();++i)if(raw[i]=='{'){std::size_t j=i+1;while(j<raw.size()&&(std::isalnum(static_cast<unsigned char>(raw[j]))||raw[j]=='_'))++j;if(j>i+1)ids.push_back(raw.substr(i+1,j-i-1));i=j;}
    }
    for(const auto& c:e->children)walk_ast(c.get(),ids,calls,strings,nodes);
}
AstStatement build_statement_ast(const std::string& line,const std::string& language,std::size_t line_no,
                                 std::size_t& syntax_errors,std::size_t& expr_nodes) {
    AstStatement st;st.line=line_no;st.text=line;auto tokens=lex_statement(line,language,syntax_errors);
    if(tokens.empty())return st;
    std::size_t start=0;
    while(start<tokens.size() && (tokens[start].text=="local"||tokens[start].text=="export"||tokens[start].text=="readonly"))++start;
    if(start<tokens.size()&&(tokens[start].text=="if"||tokens[start].text=="elif"||tokens[start].text=="elseif"||tokens[start].text=="else"||tokens[start].text=="for"||tokens[start].text=="while"||tokens[start].text=="repeat"||tokens[start].text=="until"||tokens[start].text=="try"||tokens[start].text=="except"||tokens[start].text=="with"||tokens[start].text=="switch"))st.kind=AstStatement::Kind::Control;
    else if(start<tokens.size()&&(tokens[start].text=="def"||tokens[start].text=="function"))st.kind=AstStatement::Kind::Function;
    else if(language=="python"&&start+1<tokens.size()&&tokens[start].text=="async"&&tokens[start+1].text=="def"){st.kind=AstStatement::Kind::Function;++start;}
    else if(language=="shell"&&start+2<tokens.size()&&tokens[start].kind==TokenKind::Identifier&&tokens[start+1].text=="("&&tokens[start+2].text==")")st.kind=AstStatement::Kind::Function;
    else if(start<tokens.size()&&tokens[start].text=="return")st.kind=AstStatement::Kind::Return;
    else if(language=="shell")st.kind=AstStatement::Kind::ShellCommand;
    std::size_t assign=tokens.size();int depth=0;
    for(std::size_t i=start;i<tokens.size();++i){const auto& x=tokens[i].text;if(x=="("||x=="["||x=="{")++depth;else if(x==")"||x=="]"||x=="}")depth=std::max(0,depth-1);else if(depth==0&&(x=="="||x=="+="||x=="-="||x=="*="||x=="/=")){if(i+1<tokens.size()&&tokens[i+1].text=="=")continue;if(i>start){assign=i;break;}}}
    std::vector<Token> expr_tokens;
    if(assign<tokens.size()){
        if(tokens[start].kind==TokenKind::Identifier)st.lhs=tokens[start].text;
        if(!st.lhs.empty()){st.kind=AstStatement::Kind::Assignment;expr_tokens.assign(tokens.begin()+static_cast<std::ptrdiff_t>(assign+1),tokens.end());}
    } else if(st.kind==AstStatement::Kind::ShellCommand) {
        if(start<tokens.size())st.command=tokens[start].text;
        expr_tokens.assign(tokens.begin()+static_cast<std::ptrdiff_t>(start),tokens.end());
    } else if(st.kind==AstStatement::Kind::Function||st.kind==AstStatement::Kind::Control) {
        // Function headers are parsed as call-shaped nodes so formal parameters
        // remain available to the bounded interprocedural summary pass.
        const auto header_start=(st.kind==AstStatement::Kind::Function &&
            (tokens[start].text=="def"||tokens[start].text=="function"))?std::min(start+1,tokens.size()):start;
        expr_tokens.assign(tokens.begin()+static_cast<std::ptrdiff_t>(header_start),tokens.end());
        while(!expr_tokens.empty()&&((language=="python"&&expr_tokens.back().text==":")||
              (language=="shell"&&expr_tokens.back().text=="{")))expr_tokens.pop_back();
    } else if(st.kind==AstStatement::Kind::Return) {
        if(start+1<tokens.size()) expr_tokens.assign(tokens.begin()+static_cast<std::ptrdiff_t>(start+1),tokens.end());
    } else expr_tokens=tokens;
    if(!expr_tokens.empty()){ExpressionAstParser parser(expr_tokens,language);st.expression=parser.parse();if(!parser.consumed_all()||!parser.valid())st.parse_partial=true;}
    if(st.kind==AstStatement::Kind::Function) {
        if(st.expression&&st.expression->kind==AstExpr::Kind::Call&&!st.expression->children.empty()) {
            st.function_name=ast_name(st.expression->children[0].get());
            for(std::size_t i=1;i<st.expression->children.size();++i) {
                const auto* arg=st.expression->children[i].get();
                if(arg&&arg->kind==AstExpr::Kind::Identifier)st.function_params.push_back(arg->value);
            }
        } else if(start<tokens.size()) {
            const std::size_t name_index=(tokens[start].text=="def"||tokens[start].text=="function")?start+1:start;
            if(name_index<tokens.size()&&tokens[name_index].kind==TokenKind::Identifier)st.function_name=tokens[name_index].text;
        }
    }
    if(st.expression)walk_ast(st.expression.get(),st.identifiers,st.call_names,st.string_literals,expr_nodes);
    if(language=="shell") {
        // Expand variables inside double quotes/backticks, never single quotes.
        for(const auto& token:tokens) {
            if(token.kind!=TokenKind::String || token.text.size()<2) continue;
            const char quote=token.text.front();
            if(quote!='"' && quote!='`') continue;
            for(std::size_t i=1;i+1<token.text.size();++i) {
                if(token.text[i]!='$') continue;
                ++i;
                if(i+1<token.text.size() && token.text[i]=='{') {
                    ++i; const auto begin=i;
                    while(i+1<token.text.size() && (std::isalnum(static_cast<unsigned char>(token.text[i]))||token.text[i]=='_')) ++i;
                    if(i>begin) st.identifiers.push_back(token.text.substr(begin,i-begin));
                    while(i+1<token.text.size() && token.text[i]!='}') ++i;
                } else if(i+1<token.text.size() && (std::isalpha(static_cast<unsigned char>(token.text[i]))||token.text[i]=='_')) {
                    const auto begin=i++;
                    while(i+1<token.text.size() && (std::isalnum(static_cast<unsigned char>(token.text[i]))||token.text[i]=='_')) ++i;
                    st.identifiers.push_back(token.text.substr(begin,i-begin));
                } else if(i+1<token.text.size() && (token.text[i]=='@'||token.text[i]=='*'||std::isdigit(static_cast<unsigned char>(token.text[i])))) {
                    st.identifiers.push_back(std::string(1,token.text[i]));
                }
            }
        }
    }
    if(st.kind==AstStatement::Kind::ShellCommand){for(const auto& t:tokens)if(t.kind==TokenKind::Identifier)st.identifiers.push_back(t.text);}
    if(st.kind==AstStatement::Kind::Opaque)st.parse_partial=true;
    return st;
}

struct LogicalContinuation {
    int delimiters=0;
    char quote=0;
    bool triple=false;
    bool escape=false;
};

bool update_logical_continuation(const std::string& line,const std::string& language,LogicalContinuation& state) {
    bool explicit_join=false;
    for(std::size_t i=0;i<line.size();++i) {
        const char c=line[i];
        if(state.quote) {
            if(state.escape){state.escape=false;continue;}
            if(c=='\\'){state.escape=true;continue;}
            if(c==state.quote) {
                if(state.triple) {
                    if(i+2<line.size()&&line[i+1]==state.quote&&line[i+2]==state.quote){i+=2;state.quote=0;state.triple=false;}
                } else state.quote=0;
            }
            continue;
        }
        if(c=='#' && language!="lua") break;
        if(language=="lua"&&c=='-'&&i+1<line.size()&&line[i+1]=='-')break;
        if((language=="python"||language=="lua")&&(c=='\''||c=='"')) {
            state.quote=c;
            state.triple=language=="python"&&i+2<line.size()&&line[i+1]==c&&line[i+2]==c;
            if(state.triple)i+=2;
            continue;
        }
        if(language=="shell"&&(c=='\''||c=='"'||c=='`')){state.quote=c;state.triple=false;continue;}
        if(c=='('||c=='['||c=='{')++state.delimiters;
        else if(c==')'||c==']'||c=='}')state.delimiters=std::max(0,state.delimiters-1);
    }
    if(state.quote&&!state.triple&&state.escape) {
        explicit_join=true;state.escape=false;
    } else if(state.quote&&!state.triple) {
        // An unterminated ordinary quote is not a legal implicit continuation.
        state.quote=0;
    } else if(!state.quote) {
        std::size_t end=line.size();while(end>0&&std::isspace(static_cast<unsigned char>(line[end-1])))--end;
        if(end>0&&line[end-1]=='\\'&&(language=="python"||language=="shell"))explicit_join=true;
    }
    return state.delimiters>0||state.triple||explicit_join;
}

bool is_source_call(const std::string& name,const std::string& language) {
    const auto n=lower_copy(name);
    if(language=="python")return n=="input"||n=="sys.argv[]"||n=="sys.stdin.read"||n=="os.getenv"||n=="os.environ.get"||n=="request.args.get"||n=="request.form.get"||n=="request.values.get"||n=="cgi.fieldstorage";
    if(language=="lua")return n=="io.read"||n=="ngx.var"||n=="luci.http.formvalue"||n=="http.formvalue"||n=="request.get";
    return false;
}
bool is_sink_call(const std::string& name,const std::string& language) {
    const auto n=lower_copy(name);
    if(language=="python")return n=="os.system"||n=="os.popen"||n.rfind("subprocess.",0)==0||n=="eval"||n=="exec";
    if(language=="lua")return n=="os.execute"||n=="io.popen"||n=="load"||n=="loadstring";
    return n=="eval"||n=="sh-c"||n=="bash-c";
}

using UserFunctionSummary = ScriptFunctionSummary;
struct UserFunctionBody {
    std::string name;
    UserFunctionSummary summary;
    std::vector<AstStatement> statements;
};
bool ast_expression_tainted(const AstExpr* e,const std::unordered_set<std::string>& tainted,
                            const std::string& language) {
    if(!e)return false;
    if(e->kind==AstExpr::Kind::Identifier&&tainted.count(e->value))return true;
    if(e->kind==AstExpr::Kind::String&&e->value.size()>2&&
       (e->value[0]=='f'||e->value[0]=='F')) {
        for(const auto& id:tainted)if(e->value.find("{"+id+"}")!=std::string::npos)return true;
    }
    if(e->kind==AstExpr::Kind::Call) {
        const auto name=ast_name(e->children.empty()?nullptr:e->children[0].get());
        if(is_source_call(name,language))return true;
        for(std::size_t i=1;i<e->children.size();++i)
            if(ast_expression_tainted(e->children[i].get(),tainted,language))return true;
        return false;
    }
    for(const auto& child:e->children)if(ast_expression_tainted(child.get(),tainted,language))return true;
    return false;
}
void ast_user_call_effects(const AstExpr* e,const std::unordered_set<std::string>& tainted,
                           const std::string& language,
                           const std::unordered_map<std::string,UserFunctionSummary>& summaries,
                           bool& reaches_sink,bool& returns_taint) {
    if(!e)return;
    if(e->kind==AstExpr::Kind::Call&&!e->children.empty()) {
        const auto name=ast_name(e->children[0].get());
        const auto found=summaries.find(name);
        if(found!=summaries.end()) {
            for(std::size_t i=1;i<e->children.size();++i) {
                if(!ast_expression_tainted(e->children[i].get(),tainted,language))continue;
                if(found->second.sink_params.count(i-1))reaches_sink=true;
                if(found->second.return_params.count(i-1))returns_taint=true;
            }
        }
        for(std::size_t i=1;i<e->children.size();++i)
            ast_user_call_effects(e->children[i].get(),tainted,language,summaries,reaches_sink,returns_taint);
        return;
    }
    for(const auto& child:e->children)
        ast_user_call_effects(child.get(),tainted,language,summaries,reaches_sink,returns_taint);
}
void shell_user_call_effects(const AstStatement& statement,
                             const std::unordered_set<std::string>& tainted,
                             const std::unordered_map<std::string,UserFunctionSummary>& summaries,
                             bool& reaches_sink,bool& returns_taint,
                             std::size_t& syntax_errors) {
    if(statement.command.empty()) return;
    const auto found=summaries.find(statement.command);
    if(found==summaries.end()) return;
    const auto tokens=lex_statement(statement.text,"shell",syntax_errors);
    std::size_t argument_index=0;
    for(std::size_t i=1;i<tokens.size()&&argument_index<found->second.parameters.size();++i,++argument_index) {
        bool argument_tainted=false;
        const auto& token=tokens[i];
        if(token.kind==TokenKind::Identifier) {
            argument_tainted=tainted.count(token.text)>0;
        } else if(token.kind==TokenKind::String && token.text.size()>=2) {
            for(std::size_t j=1;j+1<token.text.size();++j) {
                if(token.text[j]!='$') continue;
                ++j;
                if(j+1<token.text.size()&&token.text[j]=='{') ++j;
                const auto begin=j;
                while(j+1<token.text.size()&&(std::isalnum(static_cast<unsigned char>(token.text[j]))||token.text[j]=='_')) ++j;
                if(j>begin&&tainted.count(token.text.substr(begin,j-begin))) argument_tainted=true;
            }
        }
        if(argument_tainted) {
            if(found->second.sink_params.count(argument_index)) reaches_sink=true;
            if(found->second.return_params.count(argument_index)) returns_taint=true;
        }
    }
}

ScriptFunctionSummaryMap collect_user_function_summaries(
    std::istream& in,const std::string& language,
    const ScriptFunctionSummaryMap* imported = nullptr) {
    // Bounded, intrafile summaries. This is deliberately not a full parser for
    // the host language; opaque syntax is ignored for summaries, never treated
    // as proof that a value is safe.
    constexpr std::size_t kMaxSummaryFunctions=4096;
    constexpr std::size_t kMaxStatementsPerFunction=20000;
    constexpr std::size_t kMaxTotalStatements=100000;
    struct Active { std::size_t index=0, indent=0, depth=1; };
    std::vector<UserFunctionBody> functions;
    std::vector<Active> stack;
    in.clear();
    in.seekg(0,std::ios::beg);
    std::string line;
    std::size_t bytes=0,line_no=0,expr_nodes=0,syntax=0,total_statements=0;
    bool too_long=false;

    auto count_shell_braces=[&](const std::string& text) {
        std::size_t opens=0,closes=0;
        const auto tokens=lex_statement(text,language,syntax);
        for(const auto& token:tokens) {
            if(token.kind!=TokenKind::Operator) continue;
            if(token.text=="{") ++opens;
            else if(token.text=="}") ++closes;
        }
        return std::pair{opens,closes};
    };
    auto lua_block_delta=[&](const AstStatement& st,const std::string& text) {
        const auto tokens=lex_statement(text,language,syntax);
        std::size_t opens=0,closes=0;
        if(!tokens.empty()) {
            const auto& first=tokens.front().text;
            if(first=="function"||first=="if"||first=="for"||first=="while"||first=="repeat") ++opens;
            // `do` on a for/while line is part of that construct, not another
            // block. A standalone do creates its own block.
            if(first=="do") ++opens;
            for(const auto& token:tokens) if(token.text=="end"||token.text=="until") ++closes;
        }
        (void)st;
        return std::pair{opens,closes};
    };

    while(read_bounded_line(in,line,MAX_SCRIPT_LINE,too_long)) {
        ++line_no;
        bytes+=line.size()+1;
        if(too_long||bytes>MAX_SCRIPT_BYTES) break;
        const auto trimmed=trim_copy(line);
        if(trimmed.empty()) continue;
        std::size_t indent=0;
        while(indent<line.size()&&(line[indent]==' '||line[indent]=='\t'))
            indent+=line[indent]=='\t'?4:1;
        if(language=="python") {
            while(!stack.empty()&&indent<=stack.back().indent) stack.pop_back();
        }

        AstStatement st=build_statement_ast(line,language,line_no,syntax,expr_nodes);
        const bool is_function=st.kind==AstStatement::Kind::Function&&!st.function_name.empty();
        if(!stack.empty()) {
            auto& body=functions[stack.back().index].statements;
            if(body.size()>=kMaxStatementsPerFunction||total_statements>=kMaxTotalStatements) break;
            if(!is_function) {
                body.push_back(std::move(st));
                ++total_statements;
            }
        }

        if(is_function&&functions.size()<kMaxSummaryFunctions) {
            UserFunctionBody body;
            body.name=st.function_name;
            body.summary.parameters=st.function_params;
            if(language=="shell"&&body.summary.parameters.empty())
                for(unsigned i=1;i<=9;++i) body.summary.parameters.push_back(std::to_string(i));
            functions.push_back(std::move(body));
            if(language=="python") stack.push_back({functions.size()-1,indent,1});
            else if(language=="lua") stack.push_back({functions.size()-1,indent,1});
            else if(language=="shell") {
                const auto [opens,closes]=count_shell_braces(line);
                stack.push_back({functions.size()-1,indent,opens>closes?opens-closes:1});
            }
            continue;
        }

        if(language=="lua"&&!stack.empty()) {
            const auto [opens,closes]=lua_block_delta(st,line);
            auto& depth=stack.back().depth;
            depth+=opens;
            if(closes>=depth) stack.pop_back();
            else depth-=closes;
        } else if(language=="shell"&&!stack.empty()) {
            const auto [opens,closes]=count_shell_braces(line);
            auto& depth=stack.back().depth;
            depth+=opens;
            if(closes>=depth) stack.pop_back();
            else depth-=closes;
        }
    }

    ScriptFunctionSummaryMap summaries;
    if(imported) summaries=*imported;
    for(const auto& fn:functions) {
        if(!fn.name.empty()) summaries[fn.name]=fn.summary;
    }
    // Fixed-point propagation lets wrappers around wrappers inherit sink and
    // return effects. A small iteration cap avoids unbounded recursive analysis.
    for(unsigned round=0;round<16;++round) {
        bool changed=false;
        for(const auto& fn:functions) {
            auto it_summary=summaries.find(fn.name);
            if(it_summary==summaries.end()) continue;
            auto& summary=it_summary->second;
            for(std::size_t pi=0;pi<summary.parameters.size();++pi) {
                std::unordered_set<std::string> tainted{summary.parameters[pi]};
                for(const auto& st:fn.statements) {
                    bool user_sink=false,user_return=false;
                    ast_user_call_effects(st.expression.get(),tainted,language,summaries,user_sink,user_return);
                    bool direct_sink=false;
                    std::function<void(const AstExpr*)> visit=[&](const AstExpr* e) {
                        if(!e) return;
                        if(e->kind==AstExpr::Kind::Call&&!e->children.empty()) {
                            const auto name=ast_name(e->children[0].get());
                            if(is_sink_call(name,language)) {
                                for(std::size_t ai=1;ai<e->children.size();++ai)
                                    if(ast_expression_tainted(e->children[ai].get(),tainted,language)) direct_sink=true;
                            }
                        }
                        for(const auto& child:e->children) visit(child.get());
                    };
                    visit(st.expression.get());
                    if(language=="shell"&&st.command=="eval")
                        for(const auto& id:st.identifiers) if(tainted.count(id)) direct_sink=true;
                    if(direct_sink||user_sink) changed|=summary.sink_params.insert(pi).second;

                    const bool expression_tainted=ast_expression_tainted(st.expression.get(),tainted,language)||user_return;
                    if(st.kind==AstStatement::Kind::Return&&expression_tainted)
                        changed|=summary.return_params.insert(pi).second;
                    if(st.kind==AstStatement::Kind::Assignment&&!st.lhs.empty()) {
                        if(expression_tainted) tainted.insert(st.lhs);
                        else tainted.erase(st.lhs);
                    }
                }
            }
        }
        if(!changed) break;
    }
    return summaries;
}

struct Rule {
    const char* id;
    const char* title;
    const char* severity;
    const char* cwe;
    const char* description;
    const char* remediation;
};
void add_finding(json_object* arr, std::size_t line_no, const Rule& rule,
                 const std::string& source, const std::string& evidence, std::size_t& count) {
    if (count >= MAX_SCRIPT_FINDINGS) return;
    json_object* f = json_object_new_object();
    json_object_object_add(f, "rule_id", json_object_new_string(rule.id));
    json_object_object_add(f, "title", json_object_new_string(rule.title));
    json_object_object_add(f, "severity", json_object_new_string(rule.severity));
    json_object_object_add(f, "confidence", json_object_new_string("medium"));
    json_object_object_add(f, "status", json_object_new_string("review_required"));
    json_object_object_add(f, "cwe", json_object_new_string(rule.cwe));
    json_object_object_add(f, "line", json_object_new_int64(static_cast<std::int64_t>(line_no)));
    json_object_object_add(f, "evidence", json_object_new_string(redact_line(evidence).c_str()));
    json_object_object_add(f, "tainted_source", json_object_new_string(source.c_str()));
    json_object_object_add(f, "description", json_object_new_string(rule.description));
    json_object_object_add(f, "recommendation", json_object_new_string(rule.remediation));
    json_object_array_add(arr, f);
    ++count;
}
}

bool is_supported_script(const std::filesystem::path& path) {
    const auto ext = lower_copy(path.extension().string());
    if (ext == ".py" || ext == ".pyw" || ext == ".lua" || ext == ".sh" || ext == ".ash" || ext == ".bash" || ext == ".ksh") return true;
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string first;
    bool too_long = false;
    read_bounded_line(in, first, 512, too_long);
    return language_for(path, first) != "unknown";
}

static ScriptAnalysisResult analyze_script_stream(const std::filesystem::path& path, std::istream& in,
                                                   const ScriptFunctionSummaryMap* project_summaries = nullptr) {
    ScriptAnalysisResult result;
    if (!in.good()) return result;
    std::string first;
    bool first_too_long = false;
    read_bounded_line(in, first, 512, first_too_long);
    result.language = language_for(path, first);
    in.clear();
    in.seekg(0, std::ios::beg);
    json_object* root = json_object_new_object();
    json_object* findings = json_object_new_array();
    std::unordered_set<std::string> tainted_vars;
    const auto user_function_summaries=project_summaries ? *project_summaries : collect_user_function_summaries(in,result.language);
    in.clear();
    in.seekg(0,std::ios::beg);
    std::size_t user_functions_with_sink_summaries=0;
    for(const auto& item:user_function_summaries) if(!item.second.sink_params.empty()) ++user_functions_with_sink_summaries;
    std::string line;
    std::size_t bytes = 0;
    std::string source_context = "external/user-controlled input";
    bool has_truncation = false;

    static const Rule shell_exec{"SCRIPT-SHELL-001", "Untrusted data may reach a shell execution sink", "High", "CWE-78",
        "A value associated with external input appears to reach eval, sh -c, or another shell execution primitive. This lexical/dataflow candidate does not prove exploitability.",
        "Avoid shell construction; use fixed executable paths and argument-vector APIs, strict allowlists, and context-appropriate validation."};
    static const Rule shell_pipe{"SCRIPT-SHELL-002", "Remote content is piped directly to a shell", "High", "CWE-494",
        "A download command appears to pipe remote content directly into a shell interpreter.",
        "Download to a controlled file, verify a trusted signature or digest, inspect the payload, and only then execute under least privilege."};
    static const Rule shell_perm{"SCRIPT-SHELL-003", "Overly permissive filesystem mode requested", "Medium", "CWE-732",
        "A script contains chmod 777 or an equivalent world-writable mode request.",
        "Use least-privilege owner/group permissions and avoid world-writable executable or configuration files."};
    static const Rule py_exec{"SCRIPT-PY-001", "Dynamic code execution may consume untrusted input", "High", "CWE-94",
        "Python eval/exec or subprocess shell execution appears to use externally influenced data.",
        "Avoid eval/exec and shell=True with untrusted values; use structured APIs, explicit argument arrays, and allowlists."};
    static const Rule py_pickle{"SCRIPT-PY-002", "Unsafe deserialization primitive present", "High", "CWE-502",
        "pickle.loads/load is present. Deserializing attacker-controlled pickle data can execute arbitrary code.",
        "Do not deserialize untrusted pickle data. Use a data-only format with strict schema validation."};
    static const Rule py_tls{"SCRIPT-PY-003", "TLS certificate verification may be disabled", "High", "CWE-295",
        "verify=False or CERT_NONE appears in the script.",
        "Enable certificate and hostname verification and use a trusted CA bundle."};
    static const Rule py_tar{"SCRIPT-PY-004", "Archive extraction requires traversal validation", "Medium", "CWE-22",
        "Archive extractall is present. Risk depends on whether archive member paths are validated before extraction.",
        "Reject absolute paths and traversal components after canonicalization; extract into a dedicated directory."};
    static const Rule lua_exec{"SCRIPT-LUA-001", "Dynamic Lua execution or shell execution may consume untrusted data", "High", "CWE-78",
        "os.execute, io.popen, load, or loadstring appears to receive externally influenced content.",
        "Avoid shell-string concatenation and dynamic code loading; use fixed operations and strict input validation."};
    static const std::regex credential_assignment(R"((password|passwd|token|secret|api[_-]?key|private[_-]?key)\s*([=:])\s*)", std::regex::icase);
    static const Rule credential{"SCRIPT-CRED-001", "Potential hard-coded credential in script", "Medium", "CWE-798",
        "A credential-like assignment was found. The literal is redacted; presence does not prove that the value is active.",
        "Use per-device provisioning, secret storage, and rotation; remove test credentials from release firmware."};

    std::size_t syntax_errors=0,ast_statements=0,ast_expression_nodes=0,ast_calls=0,opaque_statements=0;
    bool line_too_long = false;
    constexpr std::size_t MAX_LOGICAL_STATEMENT=1024u*1024u;
    while (read_bounded_line(in, line, MAX_SCRIPT_LINE, line_too_long)) {
        ++result.lines;
        bytes += line.size() + 1;
        if (line_too_long || bytes > MAX_SCRIPT_BYTES) { has_truncation = true; break; }
        const std::size_t statement_line=result.lines;
        std::string logical=line;
        LogicalContinuation continuation;
        bool join=update_logical_continuation(line,result.language,continuation);
        while(join) {
            std::string next;bool next_too_long=false;
            if(!read_bounded_line(in,next,MAX_SCRIPT_LINE,next_too_long))break;
            ++result.lines;bytes+=next.size()+1;
            if(next_too_long||bytes>MAX_SCRIPT_BYTES||logical.size()+next.size()+1>MAX_LOGICAL_STATEMENT){has_truncation=true;break;}
            std::size_t end=logical.size();while(end>0&&std::isspace(static_cast<unsigned char>(logical[end-1])))--end;
            if(end>0&&logical[end-1]=='\\'&&(result.language=="python"||result.language=="shell"))logical.erase(end-1);
            logical+='\n';logical+=next;
            join=update_logical_continuation(next,result.language,continuation);
        }
        if(has_truncation)break;
        line=logical;
        const auto st=build_statement_ast(line,result.language,statement_line,syntax_errors,ast_expression_nodes);
        if(st.kind==AstStatement::Kind::Opaque && !trim_copy(line).empty())++opaque_statements;
        if(st.kind!=AstStatement::Kind::Opaque || !trim_copy(line).empty())++ast_statements;
        ast_calls+=st.call_names.size();
        const std::string t=trim_copy(line),l=lower_copy(t);
        if(t.empty())continue;
        const bool shell_read=result.language=="shell"&&st.command=="read";
        bool external_source=shell_read;
        for(const auto& call:st.call_names)if(is_source_call(call,result.language))external_source=true;
        if(result.language=="python") {
            for(const auto& id:st.identifiers)if(id=="argv"||id=="stdin")external_source=true;
            if(l.find("request.args")!=std::string::npos||l.find("request.form")!=std::string::npos||l.find("request.values")!=std::string::npos)external_source=true;
        } else if(result.language=="lua") {
            for(const auto& id:st.identifiers)if(id=="arg")external_source=true;
        } else if(result.language=="shell") {
            for(const auto& id:st.identifiers)if(id=="@"||id=="*"||id=="1"||id=="query_string"||id=="remote_addr")external_source=true;
        }
        if(external_source){source_context="external input at line "+std::to_string(result.lines);if(!st.lhs.empty())tainted_vars.insert(st.lhs);}
        bool expression_tainted=external_source;
        for(const auto& id:st.identifiers)if(tainted_vars.count(id))expression_tainted=true;
        for(const auto& call:st.call_names)if(is_source_call(call,result.language))expression_tainted=true;
        bool sink_tainted=false,user_call_sink=false,user_call_return=false;
        ast_user_call_effects(st.expression.get(),tainted_vars,result.language,user_function_summaries,user_call_sink,user_call_return);
        if(result.language=="shell") shell_user_call_effects(st,tainted_vars,user_function_summaries,user_call_sink,user_call_return,syntax_errors);
        for(const auto& call:st.call_names)if(is_sink_call(call,result.language)&&expression_tainted)sink_tainted=true;
        sink_tainted=sink_tainted||user_call_sink;
        if(result.language=="shell") {
            const bool shell_eval=(st.command=="eval") || ((st.command=="sh"||st.command=="bash"||st.command=="busybox")&&l.find("-c")!=std::string::npos);
            if((shell_eval&&expression_tainted)||user_call_sink)add_finding(findings,result.lines,shell_exec,source_context,t,result.findings);
        } else if(sink_tainted) {
            if(result.language=="python")add_finding(findings,result.lines,py_exec,source_context,t,result.findings);
            else if(result.language=="lua")add_finding(findings,result.lines,lua_exec,source_context,t,result.findings);
        }
        if(result.language=="shell"&&has_any(l,{"curl ","wget "})&&(l.find("| sh")!=std::string::npos||l.find("|sh")!=std::string::npos||l.find("| bash")!=std::string::npos||l.find("|bash")!=std::string::npos))
            add_finding(findings,result.lines,shell_pipe,"remote content",t,result.findings);
        if(result.language=="shell"&&has_any(l,{"chmod 777","chmod -r 777","chmod a+rwx"}))add_finding(findings,result.lines,shell_perm,"constant",t,result.findings);
        for(const auto& call:st.call_names){const auto name=lower_copy(call);
            if(result.language=="python"&&(name=="pickle.loads"||name=="pickle.load"))add_finding(findings,result.lines,py_pickle,"deserialization input; provenance requires review",t,result.findings);
            if(result.language=="python"&&(name=="tarfile.extractall"||name=="extractall"))add_finding(findings,result.lines,py_tar,"archive member names",t,result.findings);
        }
        if(result.language=="python"&&has_any(l,{"verify=false","cert_none","_create_unverified_context"}))add_finding(findings,result.lines,py_tls,"TLS configuration",t,result.findings);
        if(std::regex_search(t,credential_assignment))add_finding(findings,result.lines,credential,"hard-coded literal candidate",t,result.findings);
        // AST dataflow: assignment target receives taint if any RHS identifier is
        // tainted or a source expression occurs. Full overwrite kills old taint.
        if(st.kind==AstStatement::Kind::Assignment&&!st.lhs.empty()){
            bool rhs_tainted=external_source||user_call_return;
            for(const auto& id:st.identifiers)if(tainted_vars.count(id))rhs_tainted=true;
            for(const auto& call:st.call_names)if(is_source_call(call,result.language))rhs_tainted=true;
            if(t.find("+=")!=std::string::npos&&tainted_vars.count(st.lhs))rhs_tainted=true;
            if(rhs_tainted)tainted_vars.insert(st.lhs);else tainted_vars.erase(st.lhs);
        }
        if(result.language=="shell"&&st.command=="read")for(const auto& id:st.identifiers)if(id!="read")tainted_vars.insert(id);
        if(st.parse_partial)++syntax_errors;
    }
    result.truncated = has_truncation || first_too_long;
    json_object_object_add(root, "schema_version", json_object_new_int(4));
    json_object_object_add(root, "parser_engine", json_object_new_string("native-bounded-ast-v4-project-function-summaries"));
    json_object_object_add(root, "ast_statement_nodes", json_object_new_int64(static_cast<std::int64_t>(ast_statements)));
    json_object_object_add(root, "ast_expression_nodes", json_object_new_int64(static_cast<std::int64_t>(ast_expression_nodes)));
    json_object_object_add(root, "ast_call_nodes", json_object_new_int64(static_cast<std::int64_t>(ast_calls)));
    json_object_object_add(root, "opaque_statements", json_object_new_int64(static_cast<std::int64_t>(opaque_statements)));
    json_object_object_add(root, "syntax_errors_or_unsupported", json_object_new_int64(static_cast<std::int64_t>(syntax_errors)));
    json_object_object_add(root, "path", json_object_new_string(path.string().c_str()));
    json_object_object_add(root, "language", json_object_new_string(result.language.c_str()));
    json_object_object_add(root, "lines_scanned", json_object_new_int64(static_cast<std::int64_t>(result.lines)));
    json_object_object_add(root, "truncated", json_object_new_boolean(result.truncated));
    json_object_object_add(root, "tainted_variables", json_object_new_int64(static_cast<std::int64_t>(tainted_vars.size())));
    json_object_object_add(root, "user_function_summary_count", json_object_new_int64(static_cast<std::int64_t>(user_function_summaries.size())));
    json_object_object_add(root, "project_function_index_used", json_object_new_boolean(project_summaries != nullptr));
    json_object_object_add(root, "user_functions_with_sink_summaries", json_object_new_int64(static_cast<std::int64_t>(user_functions_with_sink_summaries)));
    json_object_object_add(root, "finding_count", json_object_new_int64(static_cast<std::int64_t>(result.findings)));
    json_object_object_add(root, "findings", findings);
    json_object_object_add(root, "analysis_note", json_object_new_string("Native bounded AST with multiline statement assembly, call/member/index and container expressions, conservative assignment-taint review, and bounded function-parameter sink/return summaries. analyze-tree can link summaries across explicit Python imports, Lua require aliases, and Shell source/dot includes. Unsupported grammar remains opaque and increments syntax_errors_or_unsupported; this is not a full CPython/Bash/Lua grammar implementation or type proof."));
    result.report = root;
    return result;
}


namespace {
struct ProjectScriptUnit {
    std::filesystem::path path;
    std::string key, language, module, content;
    ScriptFunctionSummaryMap summaries;
};

std::string module_stem(std::string name) {
    while(!name.empty() && name.front()=='.') name.erase(name.begin());
    std::replace(name.begin(),name.end(),'.','/');
    const auto slash=name.find_last_of('/');
    if(slash!=std::string::npos) name=name.substr(slash+1);
    return name;
}

std::string module_key_from_path(const std::filesystem::path& path,
                                 const std::filesystem::path& root) {
    auto relative=path.lexically_relative(root);
    if(relative.empty()) relative=path.filename();
    if(relative.extension()==".py" || relative.extension()==".lua" || relative.extension()==".sh")
        relative.replace_extension();
    if(relative.filename()=="__init__") relative=relative.parent_path();
    auto key=relative.generic_string();
    std::replace(key.begin(),key.end(),'/','.');
    while(key.rfind(".",0)==0)key.erase(key.begin());
    return key;
}

bool path_has_prefix(const std::filesystem::path& path,const std::filesystem::path& prefix) {
    auto p=path.begin(),q=prefix.begin();
    for(;q!=prefix.end();++p,++q)if(p==path.end()||*p!=*q)return false;
    return true;
}

bool summaries_equal(const ScriptFunctionSummaryMap& a,const ScriptFunctionSummaryMap& b) {
    if(a.size()!=b.size()) return false;
    for(const auto& [name,left]:a) {
        const auto it=b.find(name);
        if(it==b.end() || left.parameters!=it->second.parameters ||
           left.sink_params!=it->second.sink_params || left.return_params!=it->second.return_params)
            return false;
    }
    return true;
}

std::string strip_shell_word(std::string value) {
    value=trim_copy(std::move(value));
    if(value.size()>=2 && ((value.front()=='"'&&value.back()=='"') ||
                           (value.front()=='\''&&value.back()=='\'')))
        value=value.substr(1,value.size()-2);
    return value;
}

std::string strip_python_comment_line(const std::string& line) {
    char quote = 0;
    bool escaped = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char ch = line[i];
        if (quote) {
            if (escaped) { escaped = false; continue; }
            if (ch == '\\') { escaped = true; continue; }
            if (ch == quote) quote = 0;
            continue;
        }
        if (ch == '\'' || ch == '"') { quote = ch; continue; }
        if (ch == '#') return line.substr(0, i);
    }
    return line;
}
}

ScriptProjectIndex build_script_project_index(const std::vector<std::filesystem::path>& paths) {
    constexpr std::size_t kMaxProjectFiles=10000;
    constexpr std::size_t kMaxProjectBytes=128u*1024u*1024u;
    constexpr unsigned kMaxProjectRounds=16;
    ScriptProjectIndex index;
    std::vector<ProjectScriptUnit> units;
    std::unordered_map<std::string,std::size_t> by_path;
    std::unordered_map<std::string,std::vector<std::size_t>> by_module;
    std::unordered_map<std::string,std::vector<std::size_t>> by_stem;
    std::set<std::string> unresolved_sites;
    std::filesystem::path project_root;
    for(const auto& raw_path:paths) {
        std::error_code root_ec;
        auto parent=std::filesystem::absolute(raw_path,root_ec).parent_path();
        if(root_ec)continue;
        if(project_root.empty())project_root=parent;
        else while(!project_root.empty()&&!path_has_prefix(parent,project_root))project_root=project_root.parent_path();
    }
    if(project_root.empty())project_root=std::filesystem::current_path();
    std::size_t total_bytes=0;
    for(const auto& raw_path:paths) {
        if(units.size()>=kMaxProjectFiles || total_bytes>=kMaxProjectBytes) break;
        std::error_code ec;
        if(!std::filesystem::is_regular_file(raw_path,ec) || ec) continue;
        const auto size=std::filesystem::file_size(raw_path,ec);
        if(ec || size>MAX_SCRIPT_BYTES || size>kMaxProjectBytes-total_bytes) continue;
        std::ifstream input(raw_path,std::ios::binary);
        if(!input) continue;
        std::string content((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
        if(content.size()!=size) continue;
        std::istringstream first_stream(content);
        std::string first; bool too_long=false;
        read_bounded_line(first_stream,first,512,too_long);
        ProjectScriptUnit unit;
        unit.path=raw_path;
        unit.key=std::filesystem::absolute(raw_path).lexically_normal().string();
        unit.language=language_for(raw_path,first);
        if(unit.language=="unknown") continue;
        unit.module=module_key_from_path(std::filesystem::absolute(raw_path).lexically_normal(),project_root);
        unit.content=std::move(content);
        std::istringstream summary_stream(unit.content);
        unit.summaries=collect_user_function_summaries(summary_stream,unit.language);
        const auto idx=units.size();
        by_path[unit.key]=idx;
        if(!unit.module.empty())by_module[unit.module].push_back(idx);
        by_stem[raw_path.stem().string()].push_back(idx);
        total_bytes+=size;
        units.push_back(std::move(unit));
    }
    // A shared stem across Python/Lua/Shell is not ambiguous once imports
    // are language-filtered. Count only duplicate module keys within a
    // single language namespace.
    for(const auto& [module,items]:by_module) {
        (void)module;
        std::unordered_map<std::string,std::size_t> per_language;
        for(const auto idx:items) ++per_language[units[idx].language];
        if(std::any_of(per_language.begin(),per_language.end(),[](const auto& item){return item.second>1;}))
            ++index.ambiguous_modules;
    }
    auto module_target=[&](const std::string& name,const std::string& language,
                           const std::filesystem::path& importer)->std::optional<std::size_t> {
        std::string key=name;
        std::replace(key.begin(),key.end(),'\\','.');
        if(key.size()>3 && key.substr(key.size()-3)==".py")key.resize(key.size()-3);
        if(language=="python" && !key.empty() && key.front()=='.') {
            std::size_t level=0;while(level<key.size()&&key[level]=='.')++level;
            const auto absolute_importer=std::filesystem::absolute(importer).lexically_normal();
            const std::string importer_module=module_key_from_path(absolute_importer,project_root);
            const auto last_dot=importer_module.find_last_of('.');
            std::string package=last_dot==std::string::npos?std::string{}:importer_module.substr(0,last_dot);
            for(std::size_t up=1;up<level;++up) {
                const auto parent=package.find_last_of('.');
                package=parent==std::string::npos?std::string{}:package.substr(0,parent);
            }
            key.erase(0,level);
            if(!package.empty())key=package+(key.empty()?std::string{}:"."+key);
        }
        while(key.rfind(".",0)==0)key.erase(key.begin());
        const auto expected_extension=language=="python"?".py":(language=="lua"?".lua":".sh");
        const auto exact=by_module.find(key);
        if(exact!=by_module.end()) {
            std::optional<std::size_t> match;
            for(const auto idx:exact->second) if(units[idx].language==language) {
                if(match)return std::nullopt;
                match=idx;
            }
            if(match)return match;
        }
        const auto stem=by_stem.find(module_stem(name));
        if(stem==by_stem.end())return std::nullopt;
        std::optional<std::size_t> match;
        for(const auto idx:stem->second) {
            if(units[idx].language!=language || units[idx].path.extension()!=expected_extension)continue;
            if(match)return std::nullopt;
            match=idx;
        }
        return match;
    };
    auto mark_unresolved=[&](const ProjectScriptUnit& caller,std::size_t line_no) {
        unresolved_sites.insert(caller.key+":"+std::to_string(line_no));
        index.unresolved_imports=unresolved_sites.size();
    };
    auto import_summaries=[&](const ProjectScriptUnit& caller)->ScriptFunctionSummaryMap {
        ScriptFunctionSummaryMap imported;
        std::istringstream lines(caller.content);
        std::string line;
        bool too_long=false;
        std::size_t scanned=0;
        std::set<std::string> importlib_functions{"importlib.import_module"};
        std::set<std::string> importlib_modules{"importlib"};
        static const std::regex py_from(R"(^\s*from\s+([\.A-Za-z0-9_]+)\s+import\s+(.+?)\s*(?:#.*)?$)");
        static const std::regex py_import(R"(^\s*import\s+([A-Za-z0-9_\.]+)(?:\s+as\s+([A-Za-z0-9_]+))?.*$)");
        static const std::regex py_importlib_alias(R"(^\s*from\s+importlib\s+import\s+import_module(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?.*$)");
        static const std::regex py_dynamic_import(R"((?:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?((?:[A-Za-z_][A-Za-z0-9_]*\.)?import_module|importlib\.import_module|__import__|[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*['\"]([^'\"]+)['\"]\s*\))");
        static const std::regex py_dynamic_import_nonliteral(R"((importlib\.import_module|__import__|[A-Za-z_][A-Za-z0-9_]*\.import_module|[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?!['\"]))");
        static const std::regex lua_require(R"(^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*require\s*\(?\s*["']([^"']+)["']\s*\)?.*$)");
        static const std::regex shell_source(R"(^\s*(?:source|\.)\s+([^;]+).*$)");
        while(read_bounded_line(lines,line,MAX_SCRIPT_LINE,too_long) && scanned++<100000) {
            std::smatch match;
            const std::string code_line = caller.language=="python" ? strip_python_comment_line(line) : line;
            if(caller.language=="python" && std::regex_match(code_line,match,py_from)) {
                const auto imported_module=match[1].str();
                if(imported_module=="importlib") {
                    std::stringstream names(match[2].str()); std::string item;
                    while(std::getline(names,item,',')) {
                        item=trim_copy(item);
                        if(item.empty()) continue;
                        const auto as_pos=item.find(" as ");
                        const std::string original=trim_copy(item.substr(0,as_pos));
                        const std::string alias=as_pos==std::string::npos?original:trim_copy(item.substr(as_pos+4));
                        if(original=="import_module") importlib_functions.insert(alias);
                    }
                    continue;
                }
                auto target=module_target(imported_module,"python",caller.path);
                if(!target) { mark_unresolved(caller,scanned); continue; }
                const auto& exports=units[*target].summaries;
                std::stringstream names(match[2].str()); std::string item;
                while(std::getline(names,item,',')) {
                    item=trim_copy(item);
                    if(item.empty()) continue;
                    const auto as_pos=item.find(" as ");
                    const std::string original=trim_copy(item.substr(0,as_pos));
                    const std::string alias=as_pos==std::string::npos?original:trim_copy(item.substr(as_pos+4));
                    if(original=="*") {
                        for(const auto& [name,summary]:exports) imported.emplace(name,summary);
                    } else {
                        const auto found=exports.find(original);
                        if(found!=exports.end()) imported[alias]=found->second;
                    }
                }
            } else if(caller.language=="python" && std::regex_match(code_line,match,py_import)) {
                const auto module=match[1].str();
                const auto alias=match[2].matched?match[2].str():module;
                if(module=="importlib") { importlib_modules.insert(alias); continue; }
                auto target=module_target(module,"python",caller.path);
                if(!target) { mark_unresolved(caller,scanned); continue; }
                for(const auto& [name,summary]:units[*target].summaries) {
                    const auto dot=name.find_last_of('.');
                    const auto short_name=dot==std::string::npos?name:name.substr(dot+1);
                    imported[alias+"."+short_name]=summary;
                }
            } else if(caller.language=="python" && std::regex_match(code_line,match,py_importlib_alias)) {
                importlib_functions.insert(match[1].matched?match[1].str():"import_module");
            } else if(caller.language=="python" && std::regex_search(code_line,match,py_dynamic_import)) {
                const std::string callee=match[2].str();
                bool is_importlib_call = callee=="importlib.import_module" || importlib_functions.contains(callee);
                for(const auto& module_alias:importlib_modules)
                    if(callee==module_alias+".import_module") is_importlib_call=true;
                if(callee!="__import__" && !is_importlib_call) continue;
                const auto target=module_target(match[3].str(),"python",caller.path);
                if(!target) { mark_unresolved(caller,scanned); continue; }
                const std::string module=match[3].str();
                std::string alias=match[1].matched?match[1].str():module;
                // importlib.import_module returns the requested module;
                // __import__ returns the top-level package for dotted names.
                if(callee=="__import__") {
                    const auto dot=module.find('.');
                    const std::string root=dot==std::string::npos?module:module.substr(0,dot);
                    const std::string nested=dot==std::string::npos?std::string{}:module.substr(dot+1);
                    if(!match[1].matched) alias=root;
                    for(const auto& [name,summary]:units[*target].summaries) {
                        const auto sep=name.find_last_of('.');
                        const auto short_name=sep==std::string::npos?name:name.substr(sep+1);
                        imported[alias+(nested.empty()?std::string{}:"."+nested)+"."+short_name]=summary;
                    }
                } else {
                    for(const auto& [name,summary]:units[*target].summaries) {
                        const auto sep=name.find_last_of('.');
                        const auto short_name=sep==std::string::npos?name:name.substr(sep+1);
                        imported[alias+"."+short_name]=summary;
                    }
                }
            } else if(caller.language=="python" && std::regex_search(code_line,match,py_dynamic_import_nonliteral)) {
                const std::string callee=match[1].str();
                bool is_importlib_call = callee=="importlib.import_module" || importlib_functions.contains(callee);
                for(const auto& module_alias:importlib_modules)
                    if(callee==module_alias+".import_module") is_importlib_call=true;
                if(callee=="__import__" || is_importlib_call) mark_unresolved(caller,scanned);
            } else if(caller.language=="lua" && std::regex_match(line,match,lua_require)) {
                auto target=module_target(match[2].str(),"lua",caller.path);
                if(!target) { mark_unresolved(caller,scanned); continue; }
                const auto alias=match[1].str();
                for(const auto& [name,summary]:units[*target].summaries) {
                    const auto dot=name.find_last_of('.');
                    const auto short_name=dot==std::string::npos?name:name.substr(dot+1);
                    imported[alias+"."+short_name]=summary;
                }
            } else if(caller.language=="shell" && std::regex_match(line,match,shell_source)) {
                const auto word=strip_shell_word(match[1].str());
                if(word.empty() || word.find('$')!=std::string::npos || word.find('`')!=std::string::npos) {
                    mark_unresolved(caller,scanned); continue;
                }
                std::filesystem::path target_path=caller.path.parent_path()/word;
                const auto target_key=std::filesystem::absolute(target_path).lexically_normal().string();
                const auto found_path=by_path.find(target_key);
                if(found_path==by_path.end()) { mark_unresolved(caller,scanned); continue; }
                for(const auto& [name,summary]:units[found_path->second].summaries) imported[name]=summary;
            }
        }
        return imported;
    };

    // Cross-file wrapper chains can span several modules (A imports B, B imports
    // C). Recompute bounded summaries until the project reaches a fixed point.
    for(unsigned round=0;round<kMaxProjectRounds;++round) {
        bool changed=false;
        std::vector<ScriptFunctionSummaryMap> next;
        next.reserve(units.size());
        for(const auto& unit:units) {
            auto imported=import_summaries(unit);
            std::istringstream source(unit.content);
            auto combined=collect_user_function_summaries(source,unit.language,&imported);
            if(!summaries_equal(combined,unit.summaries)) changed=true;
            next.push_back(std::move(combined));
        }
        for(std::size_t i=0;i<units.size();++i) units[i].summaries=std::move(next[i]);
        if(!changed) break;
    }
    for(const auto& unit:units) index.by_file.emplace(unit.key,unit.summaries);
    index.indexed_files=index.by_file.size();
    return index;
}

ScriptAnalysisResult analyze_script_file(const std::filesystem::path& path, const ScriptProjectIndex* project) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    if(project) {
        const auto key=std::filesystem::absolute(path).lexically_normal().string();
        const auto found=project->by_file.find(key);
        if(found!=project->by_file.end()) return analyze_script_stream(path,in,&found->second);
    }
    return analyze_script_stream(path, in);
}

ScriptAnalysisResult analyze_script_buffer(const std::filesystem::path& path, std::string_view content) {
    std::istringstream in{std::string(content)};
    return analyze_script_stream(path, in);
}
}
