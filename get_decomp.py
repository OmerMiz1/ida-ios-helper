import os
import ida_auto, ida_hexrays, idc
ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()
ea = int(os.environ["EA"], 16)
print(f"[gd] on reopen, before decompile: {idc.get_type(ea)!r}")
try:
    ida_hexrays.decompile(ea)
except Exception as e:
    print(f"[gd] decompile raised: {e}")
print(f"[gd] on reopen, after decompile : {idc.get_type(ea)!r}")
idc.qexit(0)
