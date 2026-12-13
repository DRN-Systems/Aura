# Generate a deterministic 212,097-operation NDJSON input without Python.
BEGIN {
    function_count = 1131
    total_ops = 212097
    base = int(total_ops / function_count)
    remainder = total_ops % function_count
    print "{\"record\":\"program\",\"schema_version\":3,\"name\":\"stress-212k\",\"executable_format\":\"ELF\"}"
    for (f = 0; f < function_count; f++) {
        entry_num = 1048576 + f * 4096
        printf "{\"record\":\"function_begin\",\"name\":\"fn_%d\",\"entry\":\"%08x\",\"analysis_eligible\":true,\"parameters\":[],\"calls\":[]}\n", f, entry_num
        count = base + (f < remainder ? 1 : 0)
        for (op = 0; op < count; op++) {
            offset = f * 65536 + op
            address = entry_num + op
            printf "{\"record\":\"pcode\",\"function_entry\":\"%08x\",\"mnemonic\":\"COPY\",\"address\":\"%08x\",\"output\":{\"key\":\"unique:%x:4\",\"space\":\"unique\",\"offset\":\"%x\",\"size\":4},\"inputs\":[{\"key\":\"const:%x:4\",\"space\":\"const\",\"offset\":\"%x\",\"size\":4,\"constant\":true}]}\n", entry_num, address, offset, offset, op, op
        }
        printf "{\"record\":\"function_end\",\"entry\":\"%08x\"}\n", entry_num
    }
    printf "{\"record\":\"summary\",\"export_quality\":{\"functions_total\":%d,\"functions_analysis_eligible\":%d,\"pcode_ops_exported\":%d}}\n", function_count, function_count, total_ops
}
