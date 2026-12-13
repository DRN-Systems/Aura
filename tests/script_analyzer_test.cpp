#include "aura/script_analyzer.hpp"
#include <cassert>
#include <string>

int main() {
    const std::string sample =
        "import os\n"
        "import sys\n"
        "cmd = input()\n"
        "os.system(cmd)\n"
        "password = 'do not print this secret'\n";
    auto result = aura::analyze_script_buffer("fixture.py", sample);
    assert(result.language == "python");
    assert(result.lines == 5);
    assert(result.findings >= 2);
    assert(result.report != nullptr);
    const char* json = json_object_to_json_string_ext(result.report, JSON_C_TO_STRING_PLAIN);
    assert(json != nullptr);
    assert(std::string(json).find("do not print this secret") == std::string::npos);
    assert(std::string(json).find("[REDACTED]") != std::string::npos);
    json_object_put(result.report);

    // Taint propagates through a simple assignment chain.
    auto propagated = aura::analyze_script_buffer("propagated.py",
        "raw = request.args.get('cmd')\n"
        "command = raw\n"
        "os.system(command)\n");
    assert(propagated.report != nullptr);
    assert(propagated.findings >= 1);
    json_object_put(propagated.report);

    // A full overwrite with an unrelated constant kills the stale taint label.
    auto overwritten = aura::analyze_script_buffer("overwritten.py",
        "command = input()\n"
        "command = 'fixed-command'\n"
        "os.system(command)\n");
    assert(overwritten.report != nullptr);
    assert(overwritten.findings == 0);
    json_object_put(overwritten.report);

    // Text inside ordinary string literals/comments must not be mistaken for a variable reference.
    auto literal_only = aura::analyze_script_buffer("literal_only.py",
        "command = input()\n"
        "os.system('command')\n"
        "# os.system(command)\n");
    assert(literal_only.report != nullptr);
    assert(literal_only.findings == 0);
    json_object_put(literal_only.report);

    // Shell expansion inside double quotes remains a tainted variable use.
    auto shell_expansion = aura::analyze_script_buffer("shell_expansion.sh",
        "#!/bin/sh\n"
        "read -r command\n"
        "eval \"$command\"\n");
    assert(shell_expansion.report != nullptr);
    assert(shell_expansion.findings >= 1);
    json_object_put(shell_expansion.report);

    // Python f-string interpolation remains visible to taint tracking.
    auto fstring = aura::analyze_script_buffer("fstring.py",
        "command = input()\n"
        "os.system(f\"{command}\")\n");
    assert(fstring.report != nullptr);
    assert(fstring.findings >= 1);
    json_object_put(fstring.report);


    // Multiline Python expressions are assembled as one logical AST statement;
    // taint must survive newlines and nested list/call argument nodes.
    auto multiline = aura::analyze_script_buffer("multiline.py",
        "command = (\n"
        "    input()\n"
        ")\n"
        "subprocess.run([\n"
        "    \"/bin/sh\", \"-c\", command\n"
        "], shell=True)\n");
    assert(multiline.report != nullptr);
    assert(multiline.findings >= 1);
    json_object_put(multiline.report);

    // Python container literals and dictionary values are traversed by the AST.
    auto containers = aura::analyze_script_buffer("containers.py",
        "payload = request.args.get('cmd')\n"
        "options = {\n"
        "  'command': [payload],\n"
        "}\n"
        "os.system(options['command'][0])\n");
    assert(containers.report != nullptr);
    assert(containers.findings >= 1);
    json_object_put(containers.report);

    // Shell backslash continuation is one command, and variable expansion in
    // the continued command remains visible to the AST taint walk.
    auto shell_multiline = aura::analyze_script_buffer("multiline.sh",
        "#!/bin/sh\n"
        "read -r command\n"
        "eval " "\\" "\n"
        "  \"$command\"\n");
    assert(shell_multiline.report != nullptr);
    assert(shell_multiline.findings >= 1);
    json_object_put(shell_multiline.report);

    // Bounded intrafile function summaries propagate taint through multiple wrappers.
    auto function_chain = aura::analyze_script_buffer("function_chain.py",
        "import os\n"
        "import sys\n"
        "def execute(command):\n"
        "    os.system(command)\n"
        "def wrapper(value):\n"
        "    execute(value)\n"
        "def outer(payload):\n"
        "    wrapper(payload)\n"
        "command = input()\n"
        "outer(command)\n");
    assert(function_chain.report != nullptr);
    assert(function_chain.findings >= 1);
    const char* function_json = json_object_to_json_string_ext(function_chain.report, JSON_C_TO_STRING_PLAIN);
    assert(function_json != nullptr);
    assert(std::string(function_json).find("user_function_summary_count") != std::string::npos);
    assert(std::string(function_json).find("user_functions_with_sink_summaries") != std::string::npos);
    json_object_put(function_chain.report);

    // Return summaries carry taint back into the caller assignment.
    auto function_return = aura::analyze_script_buffer("function_return.py",
        "import os\n"
        "def identity(value):\n"
        "    return value\n"
        "command = identity(input())\n"
        "os.system(command)\n");
    assert(function_return.report != nullptr);
    assert(function_return.findings >= 1);
    json_object_put(function_return.report);

    // Shell function summaries propagate positional-parameter taint through eval.
    auto shell_function = aura::analyze_script_buffer("function.sh",
        "#!/bin/sh\n"
        "run_command() {\n"
        "  eval \"$1\"\n"
        "}\n"
        "read -r command\n"
        "run_command \"$command\"\n");
    assert(shell_function.report != nullptr);
    assert(shell_function.findings >= 1);
    json_object_put(shell_function.report);

    // Lua helper functions receive parameter taint through their summaries.
    auto lua_function = aura::analyze_script_buffer("function.lua",
        "function execute(command)\n"
        "  os.execute(command)\n"
        "end\n"
        "local command = io.read()\n"
        "execute(command)\n");
    assert(lua_function.report != nullptr);
    assert(lua_function.findings >= 1);
    json_object_put(lua_function.report);

    // A single oversized line must be bounded and reported as truncated.
    std::string oversized(2u * 1024u * 1024u, 'A');
    auto bounded = aura::analyze_script_buffer("oversized.py", oversized);
    assert(bounded.report != nullptr);
    assert(bounded.truncated);
    assert(bounded.lines == 1);
    json_object_put(bounded.report);
}
