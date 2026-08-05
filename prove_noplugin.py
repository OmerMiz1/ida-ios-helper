import sys
import ida_auto, idc
ida_auto.auto_wait()
mods = sorted(m for m in sys.modules if "ioshelper" in m or "idahelper" in m)
print(f"[proof] ioshelper/idahelper modules imported: {mods if mods else 'NONE'}")
import __main__
print(f"[proof] __main__.ioshelper attr present: {hasattr(__main__, 'ioshelper')}")
ea = idc.get_name_ea(idc.BADADDR, "_swift_once")
print(f"[proof] swift_once type: {idc.get_type(ea)!r}")
idc.qexit(0)
