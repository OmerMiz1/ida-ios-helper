import os, sys
import ida_auto, ida_hexrays, idautils, idc
ida_auto.auto_wait(); ida_hexrays.init_hexrays_plugin()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
import __main__
from ioshelper.ida_plugin import PLUGIN_ENTRY
p = PLUGIN_ENTRY(); p.init(); setattr(__main__, "ioshelper", p); p.core.load(); p.core.mount()
SYM = "_$sSo17OS_dispatch_queueC8DispatchE4sync7executexxyKXE_tKlF"
ea = idc.get_name_ea(idc.BADADDR, SYM)
rows = []
for xr in idautils.XrefsTo(ea):
    f = idc.get_func_attr(xr.frm, idc.FUNCATTR_START)
    if f != idc.BADADDR:
        rows.append((xr.frm, f))
rows.sort()
print(f"[x] {len(rows)} xrefs inside functions, sorted by call site")
for frm, f in rows:
    t = idc.get_type(f)
    n = -1
    if t and "(" in t:
        inner = t[t.find("(")+1:t.rfind(")")]
        n = 0 if not inner.strip() else len([a for a in inner.split(",") if a.strip()])
    print(f"[x] call@{frm:#x} -> func {f:#x} {(idc.get_name(f,0) or '')[:44]:44} params={n} {t!r}")
idc.qexit(0)
