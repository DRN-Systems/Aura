// DRN-AURA 0.34.1 Native - bounded, streaming Ghidra export layer.
// Exports only executable, analyzable function bodies; preserves thunk/import metadata;
// captures Ghidra-resolved call references and decompiler-derived parameter storage.

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Symbol;

public class AURAExport extends GhidraScript {

    private int functionIndex = 0;
    private int exportedPcodeOps = 0;
    private int skippedNonExecutableOps = 0;
    private int decompileSuccess = 0;
    private int decompileFailed = 0;
    private int externalFunctions = 0;
    private int thunkFunctions = 0;
    private int importStubFunctions = 0;
    private int eligibleFunctions = 0;
    private int resolvedCallReferenceSites = 0;
    private int linkageStubNameMatches = 0;
    private final Set<String> externalFunctionNames = new HashSet<String>();
    private final Set<String> linkageStubEntries = new HashSet<String>();

    private String q(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\b': out.append("\\b"); break;
                case '\f': out.append("\\f"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) out.append(String.format("\\u%04x", (int)c));
                    else out.append(c);
            }
        }
        out.append('"');
        return out.toString();
    }

    private String bool(boolean value) { return value ? "true" : "false"; }

    private String varnodeJson(Varnode vn) {
        if (vn == null) return "null";
        String spaceName = vn.getAddress() == null ? "unknown" : vn.getAddress().getAddressSpace().getName();
        String key = spaceName + ":" + Long.toHexString(vn.getOffset()) + ":" + vn.getSize();
        String highName = null;
        try {
            if (vn.getHigh() != null) highName = vn.getHigh().getName();
        } catch (Exception ignored) { }
        StringBuilder out = new StringBuilder("{");
        out.append("\"repr\": ").append(q(vn.toString()));
        out.append(", \"key\": ").append(q(key));
        out.append(", \"space\": ").append(q(spaceName));
        out.append(", \"offset\": ").append(q(Long.toHexString(vn.getOffset())));
        out.append(", \"high_name\": ").append(q(highName));
        out.append(", \"size\": ").append(vn.getSize());
        out.append(", \"address\": ").append(q(vn.getAddress() == null ? null : vn.getAddress().toString()));
        out.append(", \"constant\": ").append(bool(vn.isConstant()));
        out.append(", \"input\": ").append(bool(vn.isInput()));
        out.append(", \"register\": ").append(bool(vn.isRegister()));
        out.append(", \"unique\": ").append(bool(vn.isUnique()));
        out.append(", \"address_tied\": ").append(bool(vn.isAddrTied()));
        out.append("}");
        return out.toString();
    }

    private MemoryBlock executableBlock(Address address) {
        if (address == null) return null;
        try {
            if (address.getAddressSpace() != null
                    && "EXTERNAL".equalsIgnoreCase(address.getAddressSpace().getName())) return null;
            MemoryBlock block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isExecute()) return null;
            String name = block.getName() == null ? "" : block.getName().toLowerCase();
            if (name.equals("external") || name.contains("externals")) return null;
            return block;
        } catch (Exception ignored) {
            return null;
        }
    }

    private String normalizeSymbolName(String value) {
        if (value == null) return "";
        String name = value.trim().toLowerCase();
        int plt = name.indexOf("@plt");
        if (plt > 0) name = name.substring(0, plt);
        int at = name.lastIndexOf('@');
        if (at > 0 && at + 1 < name.length()) {
            String suffix = name.substring(at + 1);
            if (suffix.matches("[0-9a-f]+") || suffix.matches("glibc_[0-9.]+")) {
                name = name.substring(0, at);
            }
        }
        return name;
    }

    private void collectExternalFunctionNames() {
        try {
            ExternalManager manager = currentProgram.getExternalManager();
            String[] libraries = manager.getExternalLibraryNames();
            for (String library : libraries) {
                ExternalLocationIterator locations = manager.getExternalLocations(library);
                while (locations.hasNext()) {
                    ExternalLocation location = locations.next();
                    if (location == null || !location.isFunction()) continue;
                    String label = normalizeSymbolName(location.getLabel());
                    String original = normalizeSymbolName(location.getOriginalImportedName());
                    if (!label.isEmpty()) externalFunctionNames.add(label);
                    if (!original.isEmpty()) externalFunctionNames.add(original);
                }
            }
        } catch (Exception error) {
            println("AURA: external symbol inventory unavailable: " + error.getMessage());
        }
    }

    private boolean isImportStub(Function function) {
        if (function == null) return false;
        try { if (function.isExternal() || function.isThunk()) return true; }
        catch (Exception ignored) { }

        MemoryBlock block = executableBlock(function.getEntryPoint());
        String blockName = block == null || block.getName() == null ? "" : block.getName().toLowerCase();
        String fn = function.getName() == null ? "" : function.getName().toLowerCase();
        if (blockName.contains(".plt") || blockName.contains("plt_") || blockName.contains(".mips.stubs")
                || blockName.contains(".iplt") || fn.endsWith("@plt") || fn.contains("@plt.")
                || fn.equals("__plt_head") || fn.startsWith("__plt_") || fn.startsWith("plt_")) {
            return true;
        }

        // Stripped ELF files may have no section names for the PLT/stub area.
        // In that case use the loader's external-symbol catalogue plus a strict
        // small-body heuristic. A same-named substantial application function
        // is not discarded as an import stub.
        String normalized = normalizeSymbolName(function.getName());
        if (!normalized.isEmpty() && externalFunctionNames.contains(normalized)) {
            try {
                long bodyBytes = function.getBody().getNumAddresses();
                if (bodyBytes <= 64) {
                    if (function.getEntryPoint() != null) {
                        linkageStubEntries.add(function.getEntryPoint().toString());
                    }
                    return true;
                }
            } catch (Exception ignored) { }
        }
        return false;
    }

    private boolean isAnalyzable(Function function) {
        return function != null && !function.isExternal() && !function.isThunk()
            && executableBlock(function.getEntryPoint()) != null;
    }

    private String parameterJson(Function function, HighFunction highFunction) {
        Parameter[] dbParams = function.getParameters();
        FunctionPrototype prototype = highFunction == null ? null : highFunction.getFunctionPrototype();
        int highCount = 0;
        try { if (prototype != null) highCount = prototype.getNumParams(); } catch (Exception ignored) { }
        int count = Math.max(dbParams.length, highCount);
        StringBuilder out = new StringBuilder("[");
        for (int i = 0; i < count; i++) {
            if (i > 0) out.append(",");
            Parameter parameter = i < dbParams.length ? dbParams[i] : null;
            HighSymbol highParameter = null;
            try { if (prototype != null && i < prototype.getNumParams()) highParameter = prototype.getParam(i); }
            catch (Exception ignored) { }

            String name = parameter != null ? parameter.getName() : null;
            if ((name == null || name.isEmpty()) && highParameter != null) name = highParameter.getName();
            String type = parameter != null && parameter.getDataType() != null ? parameter.getDataType().getName() : null;
            if ((type == null || type.isEmpty()) && highParameter != null && highParameter.getDataType() != null) {
                type = highParameter.getDataType().getName();
            }
            out.append("{\"index\": ").append(i);
            out.append(", \"name\": ").append(q(name == null ? "param_" + i : name));
            out.append(", \"type\": ").append(q(type == null ? "unknown" : type));
            out.append(", \"storage_varnodes\": [");
            boolean first = true;
            try {
                VariableStorage storage = parameter == null ? null : parameter.getVariableStorage();
                Varnode[] vars = storage == null ? new Varnode[0] : storage.getVarnodes();
                for (Varnode vn : vars) {
                    if (!first) out.append(",");
                    first = false;
                    out.append(varnodeJson(vn));
                }
            } catch (Exception ignored) { }
            out.append("], \"high_storage_varnodes\": [");
            first = true;
            try {
                VariableStorage storage = highParameter == null ? null : highParameter.getStorage();
                Varnode[] vars = storage == null ? new Varnode[0] : storage.getVarnodes();
                for (Varnode vn : vars) {
                    if (!first) out.append(",");
                    first = false;
                    out.append(varnodeJson(vn));
                }
            } catch (Exception ignored) { }
            out.append("], \"high_symbol_name\": ").append(q(highParameter == null ? null : highParameter.getName()));
            out.append(", \"high_pc_address\": ").append(q(highParameter == null || highParameter.getPCAddress() == null ? null : highParameter.getPCAddress().toString()));
            out.append("}");
        }
        out.append("]");
        return out.toString();
    }

    private Function resolveAddressFunction(Address address) {
        if (address == null) return null;
        try {
            Function function = currentProgram.getFunctionManager().getFunctionAt(address);
            if (function != null) return function;
            return currentProgram.getFunctionManager().getFunctionContaining(address);
        } catch (Exception ignored) {
            return null;
        }
    }

    private List<Function> callReferenceTargets(PcodeOpAST op) {
        List<Function> targets = new ArrayList<Function>();
        try {
            Reference[] references = currentProgram.getReferenceManager().getReferencesFrom(op.getSeqnum().getTarget());
            for (Reference reference : references) {
                if (reference == null || !reference.getReferenceType().isCall()) continue;
                Function target = resolveAddressFunction(reference.getToAddress());
                if (target == null) continue;
                boolean duplicate = false;
                for (Function old : targets) {
                    if (old.getEntryPoint().equals(target.getEntryPoint())) { duplicate = true; break; }
                }
                if (!duplicate) targets.add(target);
            }
        } catch (Exception ignored) { }
        Collections.sort(targets, new Comparator<Function>() {
            @Override public int compare(Function a, Function b) {
                return a.getEntryPoint().toString().compareTo(b.getEntryPoint().toString());
            }
        });
        return targets;
    }

    private Function resolveCallTarget(PcodeOpAST op, List<Function> callees) {
        List<Function> referenceTargets = callReferenceTargets(op);
        if (referenceTargets.size() == 1) return referenceTargets.get(0);
        if ("CALLIND".equals(op.getMnemonic()) || op.getNumInputs() == 0) return null;
        Varnode target = op.getInput(0);
        if (!target.isConstant()) return null;
        try {
            Function found = resolveAddressFunction(toAddr(target.getOffset()));
            if (found != null) return found;
        } catch (Exception ignored) { }
        for (Function callee : callees) {
            if (callee.getEntryPoint().getOffset() == target.getOffset()) return callee;
        }
        return null;
    }

    private Function resolveSemanticTarget(Function directTarget) {
        if (directTarget == null) return null;
        try {
            if (directTarget.isThunk()) {
                Function thunked = directTarget.getThunkedFunction(true);
                if (thunked != null) return thunked;
            }
        } catch (Exception ignored) { }
        return directTarget;
    }

    private List<CodeBlock> collectBasicBlocks(Function function, BasicBlockModel model) throws Exception {
        List<CodeBlock> blocks = new ArrayList<CodeBlock>();
        CodeBlockIterator iterator = model.getCodeBlocksContaining(function.getBody(), monitor);
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            CodeBlock block = iterator.next();
            if (executableBlock(block.getFirstStartAddress()) != null) blocks.add(block);
        }
        Collections.sort(blocks, new Comparator<CodeBlock>() {
            @Override public int compare(CodeBlock a, CodeBlock b) {
                return a.getMinAddress().compareTo(b.getMinAddress());
            }
        });
        return blocks;
    }

    private String blockIdForAddress(List<CodeBlock> blocks, Address address) {
        if (address == null || blocks.isEmpty()) return null;
        int low = 0;
        int high = blocks.size() - 1;
        while (low <= high) {
            int mid = (low + high) >>> 1;
            CodeBlock block = blocks.get(mid);
            if (address.compareTo(block.getMinAddress()) < 0) {
                high = mid - 1;
            } else if (address.compareTo(block.getMaxAddress()) > 0) {
                low = mid + 1;
            } else {
                return block.getFirstStartAddress().toString();
            }
        }
        return null;
    }

    private String callJson(PcodeOpAST op, List<Function> callees) {
        String mnemonic = op.getMnemonic();
        if (!("CALL".equals(mnemonic) || "CALLIND".equals(mnemonic))) return null;
        List<Function> refs = callReferenceTargets(op);
        Function directTarget = refs.size() == 1 ? refs.get(0) : resolveCallTarget(op, callees);
        Function semanticTarget = resolveSemanticTarget(directTarget);
        StringBuilder out = new StringBuilder("{");
        out.append("\"indirect\": ").append(bool("CALLIND".equals(mnemonic)));
        out.append(", \"resolved_by_reference\": ").append(bool(!refs.isEmpty()));
        out.append(", \"target_repr\": ").append(op.getNumInputs() > 0 ? q(op.getInput(0).toString()) : "null");
        out.append(", \"target_name\": ").append(q(semanticTarget == null ? null : semanticTarget.getName()));
        out.append(", \"target_entry\": ").append(q(directTarget == null ? null : directTarget.getEntryPoint().toString()));
        out.append(", \"semantic_target_entry\": ").append(q(semanticTarget == null ? null : semanticTarget.getEntryPoint().toString()));
        boolean semanticImportStub = semanticTarget != null && isImportStub(semanticTarget);
        boolean semanticExternal = semanticTarget != null && (semanticTarget.isExternal() || semanticImportStub);
        out.append(", \"target_thunk\": ").append(bool(directTarget != null && directTarget.isThunk()));
        out.append(", \"target_import_stub\": ").append(bool(semanticImportStub));
        out.append(", \"target_external\": ").append(bool(semanticExternal));
        out.append(", \"target_candidates\": [");
        for (int r = 0; r < refs.size(); r++) {
            if (r > 0) out.append(",");
            Function target = resolveSemanticTarget(refs.get(r));
            out.append("{\"name\": ").append(q(target == null ? refs.get(r).getName() : target.getName()));
            out.append(", \"entry\": ").append(q(refs.get(r).getEntryPoint().toString()));
            boolean importStub = target != null && isImportStub(target);
            boolean externalTarget = target != null && (target.isExternal() || importStub);
            out.append(", \"external\": ").append(bool(externalTarget));
            out.append(", \"thunk\": ").append(bool(refs.get(r).isThunk()));
            out.append(", \"import_stub\": ").append(bool(importStub));
            out.append(", \"resolution\": \"ghidra_call_reference\", \"confidence\": ")
                .append(q(refs.size() == 1 ? "high" : "medium")).append("}");
        }
        out.append("], \"arguments\": [");
        for (int i = 1; i < op.getNumInputs(); i++) {
            if (i > 1) out.append(",");
            out.append(varnodeJson(op.getInput(i)));
        }
        out.append("], \"return_value\": ").append(varnodeJson(op.getOutput()));
        out.append("}");
        if (!refs.isEmpty()) resolvedCallReferenceSites++;
        return out.toString();
    }

    // Stream P-code one operation per NDJSON record.  This bounds the export
    // buffer to a single operation instead of materializing an entire program
    // or even a very large function as one StringBuilder.
    private void writePcodeNdjson(BufferedWriter writer, Function function,
                                  HighFunction highFunction,
                                  List<CodeBlock> blocks,
                                  List<Function> callees) throws Exception {
        if (highFunction == null) return;
        java.util.Iterator<PcodeOpAST> ops = highFunction.getPcodeOps();
        while (ops.hasNext()) {
            monitor.checkCancelled();
            PcodeOpAST op = ops.next();
            Address opAddress = op.getSeqnum().getTarget();
            if (!function.getBody().contains(opAddress) || executableBlock(opAddress) == null) {
                skippedNonExecutableOps++;
                continue;
            }
            StringBuilder out = new StringBuilder(512);
            out.append("{\"record\":\"pcode\",\"function_entry\":")
               .append(q(function.getEntryPoint().toString()));
            out.append(",\"mnemonic\":").append(q(op.getMnemonic()));
            out.append(",\"address\":").append(q(opAddress.toString()));
            out.append(",\"sequence\":").append(op.getSeqnum().getTime());
            out.append(",\"block_id\":").append(q(blockIdForAddress(blocks, opAddress)));
            out.append(",\"dead\":").append(bool(op.isDead()));
            out.append(",\"output\":").append(varnodeJson(op.getOutput()));
            out.append(",\"inputs\":[");
            for (int in = 0; in < op.getNumInputs(); in++) {
                if (in > 0) out.append(",");
                out.append(varnodeJson(op.getInput(in)));
            }
            out.append("]");
            String callInfo = callJson(op, callees);
            if (callInfo != null) out.append(",\"call\":").append(callInfo);
            out.append("}");
            writer.write(out.toString());
            writer.newLine();
            exportedPcodeOps++;
        }
    }


    private void writeBasicBlocksNdjson(BufferedWriter writer, Function function,
                                        List<CodeBlock> blocks) throws Exception {
        for (CodeBlock block : blocks) {
            monitor.checkCancelled();
            StringBuilder out = new StringBuilder(256);
            out.append("{\"record\":\"basic_block\",\"function_entry\":")
               .append(q(function.getEntryPoint().toString()));
            out.append(",\"id\":").append(q(block.getFirstStartAddress().toString()));
            out.append(",\"start\":").append(q(block.getMinAddress().toString()));
            out.append(",\"end\":").append(q(block.getMaxAddress().toString()));
            out.append(",\"successors\":[");
            CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
            boolean first = true;
            while (destinations.hasNext()) {
                CodeBlockReference destination = destinations.next();
                String destinationId = blockIdForAddress(blocks, destination.getDestinationAddress());
                if (destinationId != null) {
                    if (!first) out.append(",");
                    first = false;
                    out.append(q(destinationId));
                }
            }
            out.append("]}");
            writer.write(out.toString());
            writer.newLine();
        }
    }

    private void writeReferencesNdjson(BufferedWriter writer, Function function) throws Exception {
        InstructionIterator instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            Address from = instruction.getAddress();
            Reference[] references = currentProgram.getReferenceManager().getReferencesFrom(from);
            for (Reference reference : references) {
                if (reference == null || reference.getToAddress() == null) continue;
                Address to = reference.getToAddress();
                StringBuilder out = new StringBuilder(512);
                out.append("{\"record\":\"reference\",\"function_entry\":")
                   .append(q(function.getEntryPoint().toString()));
                out.append(",\"from\":").append(q(from.toString()));
                out.append(",\"to\":").append(q(to.toString()));
                out.append(",\"type\":").append(q(reference.getReferenceType().toString()));
                out.append(",\"is_call\":").append(bool(reference.getReferenceType().isCall()));
                out.append(",\"operand_index\":").append(reference.getOperandIndex());
                Symbol symbol = null;
                try { symbol = currentProgram.getSymbolTable().getPrimarySymbol(to); }
                catch (Exception ignored) { }
                out.append(",\"target_symbol\":").append(q(symbol == null ? null : symbol.getName()));
                Function target = resolveAddressFunction(to);
                Function semantic = resolveSemanticTarget(target);
                out.append(",\"target_function\":").append(q(semantic == null ? null : semantic.getName()));
                out.append(",\"target_entry\":").append(q(target == null ? null : target.getEntryPoint().toString()));
                boolean targetExternal = semantic != null && (semantic.isExternal() || isImportStub(semantic));
                out.append(",\"target_external\":").append(bool(targetExternal));
                out.append(",\"target_thunk\":").append(bool(target != null && target.isThunk()));
                Data data = null;
                try { data = currentProgram.getListing().getDataContaining(to); }
                catch (Exception ignored) { }
                String dataType = null, stringValue = null;
                if (data != null) {
                    try { dataType = data.getDataType() == null ? null : data.getDataType().getName(); }
                    catch (Exception ignored) { }
                    try {
                        if (data.hasStringValue()) {
                            stringValue = data.getDefaultValueRepresentation();
                            if (stringValue != null && stringValue.length() > 512) {
                                stringValue = stringValue.substring(0, 512);
                            }
                        }
                    } catch (Exception ignored) { }
                }
                out.append(",\"target_data_type\":").append(q(dataType));
                out.append(",\"target_string\":").append(q(stringValue));
                out.append("}");
                writer.write(out.toString());
                writer.newLine();
            }
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length < 1) {
            printerr("AURAExport requires an output NDJSON path argument.");
            throw new Exception("Missing NDJSON output path.");
        }

        File output = new File(args[0]).getAbsoluteFile();
        File parent = output.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new Exception("Could not create export directory: " + parent);
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(false);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            decompiler.dispose();
            throw new Exception("Decompiler could not open the current program.");
        }
        BasicBlockModel blockModel = new BasicBlockModel(currentProgram);
        collectExternalFunctionNames();
        FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);

        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(output), StandardCharsets.UTF_8), 1024 * 1024)) {
            writer.write("{\"record\":\"program\",\"schema_version\":3,\"name\":" + q(currentProgram.getName())
                + ",\"executable_format\":" + q(currentProgram.getExecutableFormat())
                + ",\"language_id\":" + q(currentProgram.getLanguageID().getIdAsString())
                + ",\"compiler_spec_id\":" + q(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString())
                + ",\"image_base\":" + q(currentProgram.getImageBase().toString())
                + ",\"ghidra_version\":" + q(getGhidraVersion()) + "}");
            writer.newLine();

            functionIndex = 0;
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                Function function = iterator.next();
                functionIndex++;
                boolean external = function.isExternal();
                boolean thunk = false;
                try { thunk = function.isThunk(); } catch (Exception ignored) { }
                boolean importStub = isImportStub(function);
                boolean eligible = isAnalyzable(function) && !importStub;
                if (external) externalFunctions++;
                if (thunk) thunkFunctions++;
                if (importStub && !external && !thunk) importStubFunctions++;
                if (eligible) eligibleFunctions++;

                DecompileResults result = null;
                HighFunction highFunction = null;
                String decompileError = null;
                if (eligible) {
                    monitor.setMessage("AURA decompiling function " + functionIndex + ": " + function.getName());
                    try {
                        result = decompiler.decompileFunction(function, 60, monitor);
                        HighFunction candidateHigh = result == null ? null : result.getHighFunction();
                        if (result != null && result.decompileCompleted() && candidateHigh != null) {
                            highFunction = candidateHigh;
                            decompileSuccess++;
                        } else {
                            decompileFailed++;
                            decompileError = result == null ? "no decompiler result" : result.getErrorMessage();
                        }
                    } catch (Exception decompileException) {
                        decompileFailed++;
                        decompileError = decompileException.toString();
                    }
                } else {
                    decompileError = external ? "external function" : (thunk || importStub ? "import/thunk stub excluded from dataflow analysis" : "entry is not in executable memory");
                }

                List<Function> callees = new ArrayList<Function>();
                try {
                    Set<Function> called = function.getCalledFunctions(monitor);
                    callees.addAll(called);
                } catch (Exception callError) {
                    println("AURA: call graph lookup warning at " + function.getEntryPoint() + ": " + callError.getMessage());
                }
                Collections.sort(callees, new Comparator<Function>() {
                    @Override public int compare(Function a, Function b) {
                        return a.getEntryPoint().toString().compareTo(b.getEntryPoint().toString());
                    }
                });

                List<CodeBlock> functionBlocks = new ArrayList<CodeBlock>();
                if (eligible) {
                    try { functionBlocks = collectBasicBlocks(function, blockModel); }
                    catch (Exception blockError) {
                        println("AURA: CFG export warning at " + function.getEntryPoint() + ": " + blockError.getMessage());
                    }
                }

                StringBuilder begin = new StringBuilder(4096);
                begin.append("{\"record\":\"function_begin\",\"name\":").append(q(function.getName()));
                begin.append(",\"entry\":").append(q(function.getEntryPoint().toString()));
                begin.append(",\"signature\":").append(q(function.getPrototypeString(true, true)));
                begin.append(",\"calling_convention\":").append(q(function.getCallingConventionName()));
                begin.append(",\"body_size\":").append(function.getBody().getNumAddresses());
                begin.append(",\"external\":").append(bool(external));
                begin.append(",\"thunk\":").append(bool(thunk));
                begin.append(",\"import_stub\":").append(bool(importStub));
                begin.append(",\"analysis_eligible\":").append(bool(eligible));
                begin.append(",\"parameters\":").append(parameterJson(function, highFunction));
                begin.append(",\"calls\":[");
                for (int c = 0; c < callees.size(); c++) {
                    if (c > 0) begin.append(",");
                    Function callee = callees.get(c);
                    Function semantic = resolveSemanticTarget(callee);
                    boolean calleeImportStub = semantic != null && isImportStub(semantic);
                    begin.append("{\"name\":").append(q(semantic == null ? callee.getName() : semantic.getName()));
                    begin.append(",\"entry\":").append(q(callee.getEntryPoint().toString()));
                    begin.append(",\"external\":").append(bool(semantic != null && (semantic.isExternal() || calleeImportStub)));
                    begin.append(",\"thunk\":").append(bool(callee.isThunk()));
                    begin.append(",\"import_stub\":").append(bool(calleeImportStub)).append("}");
                }
                begin.append("]");
                begin.append(",\"decompile_error\":").append(q(decompileError));
                begin.append("}");
                writer.write(begin.toString());
                writer.newLine();
                if (eligible) {
                    writeBasicBlocksNdjson(writer, function, functionBlocks);
                    writeReferencesNdjson(writer, function);
                }
                writePcodeNdjson(writer, function, highFunction, functionBlocks, callees);
                writer.write("{\"record\":\"function_end\",\"entry\":" + q(function.getEntryPoint().toString()) + "}");
                writer.newLine();
                writer.flush();
                // Release references to the decompiler graph between functions.
                highFunction = null;
                result = null;
            }

            writer.write("{\"record\":\"summary\",\"export_quality\":{");
            writer.write("\"functions_total\":" + functionIndex);
            writer.write(",\"functions_analysis_eligible\":" + eligibleFunctions);
            writer.write(",\"functions_external\":" + externalFunctions);
            writer.write(",\"functions_thunk\":" + thunkFunctions);
            writer.write(",\"functions_import_stub\":" + importStubFunctions);
            writer.write(",\"decompile_success\":" + decompileSuccess);
            writer.write(",\"decompile_failed\":" + decompileFailed);
            writer.write(",\"pcode_ops_exported\":" + exportedPcodeOps);
            writer.write(",\"pcode_ops_skipped_non_executable\":" + skippedNonExecutableOps);
            writer.write(",\"call_sites_resolved_by_reference\":" + resolvedCallReferenceSites);
            writer.write(",\"external_function_names_collected\":" + externalFunctionNames.size());
            writer.write(",\"linkage_stubs_matched_by_external_name\":" + linkageStubEntries.size());
            writer.write(",\"architecture_neutral_parameter_storage\":true}}");
            writer.newLine();
            writer.flush();
        } finally {
            decompiler.dispose();
        }
        println("AURA: streamed " + functionIndex + " functions to " + output + " (P-code ops=" + exportedPcodeOps + ", eligible=" + eligibleFunctions + ", import-stubs=" + importStubFunctions + ", external-symbols=" + externalFunctionNames.size() + ")");
    }
}
