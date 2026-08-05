import os
import ida_auto, ida_registry, idc
ida_auto.auto_wait()
key = os.environ.get("KEY", "SWIFT_APPLY_FUNCTION_TYPES")
val = int(os.environ.get("VAL", "0"))
try:
    print(f"[opt] before: {ida_registry.reg_read_int(key, -1)}")
except Exception as e:
    print(f"[opt] read failed: {e}")
try:
    ida_registry.reg_write_int(key, val)
    print(f"[opt] wrote {key}={val}, now {ida_registry.reg_read_int(key, -1)}")
except Exception as e:
    print(f"[opt] write failed: {e}")
idc.qexit(0)
