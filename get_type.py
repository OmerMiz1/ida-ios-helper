import os
import ida_auto, idc
ida_auto.auto_wait()
ea = int(os.environ["EA"], 16)
print(f"[get] {ea:#x} -> {idc.get_type(ea)!r}")
idc.qexit(0)
