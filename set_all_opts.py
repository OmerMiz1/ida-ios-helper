import ida_auto, ida_registry, idc
ida_auto.auto_wait()
for k in ("SWIFT_APPLY_FUNCTION_TYPES","SWIFT_APPLY_VARIABLE_TYPES","SWIFT_ENUMS","SWIFT_STRUCTS","SWIFT_GROUP_FUNCTIONS"):
    try:
        ida_registry.reg_write_int(k, 0)
        print(f"[opt] {k} = {ida_registry.reg_read_int(k, -1)}")
    except Exception as e:
        print(f"[opt] {k} failed {e!r}")
idc.qexit(0)
