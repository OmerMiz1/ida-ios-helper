"""The user's exact steps: jump to OS_dispatch_queue.sync<A>(execute:), take the
first xref, mark that caller's 3rd parameter __unused, save, reopen, look again.

STEP=find : report the target, its first xref, and that caller's current type
STEP=set  : mark the caller's 3rd parameter __unused (flip FAI_UNUSED on that one
            argument, which is what editing the prototype does), then save
STEP=get  : report the caller's type, then decompile and report again
"""

import os
import sys

import ida_auto
import ida_hexrays
import ida_loader
import ida_nalt
import ida_typeinf
import idautils
import idc

ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()

STEP = os.environ.get("STEP", "find")
WANT_PLUGIN = os.environ.get("WANT_PLUGIN", "1") == "1"
SYM = "_$sSo17OS_dispatch_queueC8DispatchE4sync7executexxyKXE_tKlF"

if WANT_PLUGIN:
    sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
    try:
        import __main__

        plug = getattr(__main__, "ioshelper", None)
        if plug is None:
            from ioshelper.ida_plugin import PLUGIN_ENTRY

            plug = PLUGIN_ENTRY()
            plug.init()
            setattr(__main__, "ioshelper", plug)
        plug.core.load()
        plug.core.mount()
        print(f"[u] plugin loaded={plug.core.loaded} mounted={plug.core.mounted}")
    except Exception as exc:
        print(f"[u] plugin load failed: {exc!r}")
else:
    print("[u] running WITHOUT ioshelper")


def find_caller():
    ea = idc.get_name_ea(idc.BADADDR, SYM)
    if ea == idc.BADADDR:
        ea = idc.get_name_ea(idc.BADADDR, SYM[1:])
    if ea == idc.BADADDR:
        return None, None
    for xr in idautils.XrefsTo(ea):
        f = idc.get_func_attr(xr.frm, idc.FUNCATTR_START)
        if f != idc.BADADDR:
            return ea, f
    return ea, None


target, caller = find_caller()
if target is None:
    print("[u] symbol not found")
    idc.qexit(2)
print(f"[u] sync(execute:) @ {target:#x}")
if caller is None:
    print("[u] no xref inside a function")
    idc.qexit(2)
print(f"[u] first xref caller @ {caller:#x} {idc.get_name(caller, 0) or ''}")
print(f"[u] caller type: {idc.get_type(caller)!r}")

if os.environ.get('TARGET_SELF') == '1':
    caller = target
    print(f'[u] retargeting edit to the import itself @ {caller:#x} -> {idc.get_type(caller)!r}')

if STEP == "find":
    idc.qexit(0)

if STEP == "set":
    ti = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(ti, caller) or not ti.is_func():
        cf = ida_hexrays.decompile(caller)
        if cf is None or not cf.get_func_type(ti):
            print("[u] could not obtain a function type to edit")
            idc.qexit(2)
    fti = ida_typeinf.func_type_data_t()
    if not ti.get_func_details(fti):
        print("[u] get_func_details failed")
        idc.qexit(2)
    print(f"[u] {fti.size()} parameters before edit")
    idx = min(2, fti.size() - 1)
    if idx < 0:
        print("[u] no parameters to mark")
        idc.qexit(2)
    print(f"[u] marking parameter #{idx} __unused")
    fti[idx].flags |= ida_typeinf.FAI_UNUSED
    new_ti = ida_typeinf.tinfo_t()
    if not new_ti.create_func(fti):
        print("[u] create_func failed")
        idc.qexit(2)
    ok = ida_typeinf.apply_tinfo(caller, new_ti, ida_typeinf.TINFO_DEFINITE)
    print(f"[u] applied={ok} -> {idc.get_type(caller)!r}")
    try:
        ida_hexrays.decompile(caller)
    except Exception as exc:
        print(f"[u] decompile raised {exc!r}")
    print(f"[u] after F5      : {idc.get_type(caller)!r}")
    print(f"[u] saved={ida_loader.save_database(None, 0)}")
    idc.qexit(0)

got = idc.get_type(caller)
print(f"[u] on reopen     : {got!r}")
try:
    ida_hexrays.decompile(caller)
except Exception as exc:
    print(f"[u] decompile raised {exc!r}")
after = idc.get_type(caller)
print(f"[u] after F5      : {after!r}")
print(f"[u] {'PASS - __unused survived' if after and '__unused' in after else 'FAIL - __unused gone'}")
idc.qexit(0)
