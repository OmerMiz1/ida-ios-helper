import os
import ida_auto, ida_hexrays, ida_loader, ida_typeinf, idc
ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()
ea = int(os.environ["EA"], 16)
decl = os.environ.get("DECL", "int __fastcall byhand(int a, int __unused b);")
ti = ida_typeinf.tinfo_t()
ida_typeinf.parse_decl(ti, None, decl, ida_typeinf.PT_SIL)
print(f"[sd] applied={ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE)}")
print(f"[sd] before decompile: {idc.get_type(ea)!r}")
try:
    cf = ida_hexrays.decompile(ea)
    print(f"[sd] decompiled ok={cf is not None}")
except Exception as e:
    print(f"[sd] decompile raised: {e}")
print(f"[sd] after decompile : {idc.get_type(ea)!r}")
print(f"[sd] saved={ida_loader.save_database(None, 0)}")
idc.qexit(0)
