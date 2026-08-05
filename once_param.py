import os, sys
import ida_auto, ida_hexrays, ida_loader, ida_nalt, ida_typeinf, idc
ida_auto.auto_wait(); ida_hexrays.init_hexrays_plugin()
STEP = os.environ.get("STEP", "find")
if os.environ.get("WANT_PLUGIN", "1") == "1":
    sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
    try:
        import __main__
        from ioshelper.ida_plugin import PLUGIN_ENTRY
        p = getattr(__main__, "ioshelper", None) or PLUGIN_ENTRY()
        p.init(); setattr(__main__, "ioshelper", p); p.core.load(); p.core.mount()
        import ioshelper.plugins.swift.swift_types.swift_types as m
        print(f"[o] plugin from {m.__file__}")
    except Exception as e:
        print(f"[o] plugin load failed {e!r}")
else:
    print("[o] NO ioshelper")
ea = idc.get_name_ea(idc.BADADDR, "_swift_once")
if ea == idc.BADADDR: ea = idc.get_name_ea(idc.BADADDR, "swift_once")
print(f"[o] swift_once @ {ea:#x}")
print(f"[o] type: {idc.get_type(ea)!r}")
if STEP == "find": idc.qexit(0)
if STEP == "set":
    ti = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(ti, ea) or not ti.is_func():
        print("[o] no stored func type"); idc.qexit(2)
    fti = ida_typeinf.func_type_data_t(); ti.get_func_details(fti)
    print(f"[o] params={fti.size()}")
    fti[2].flags |= ida_typeinf.FAI_UNUSED
    nt = ida_typeinf.tinfo_t(); nt.create_func(fti)
    print(f"[o] applied={ida_typeinf.apply_tinfo(ea, nt, ida_typeinf.TINFO_DEFINITE)} -> {idc.get_type(ea)!r}")
    print(f"[o] saved={ida_loader.save_database(None, 0)}")
    idc.qexit(0)
got = idc.get_type(ea)
print(f"[o] on reopen: {got!r}")
print(f"[o] {'PASS - __unused survived' if got and '__unused' in got else 'FAIL - __unused gone'}")
idc.qexit(0)
