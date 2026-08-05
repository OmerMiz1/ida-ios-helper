import os
import ida_auto, ida_loader, ida_typeinf, idc
ida_auto.auto_wait()
ea = int(os.environ["EA"], 16)
decl = os.environ.get("DECL", "int __fastcall byhand(int a, int __unused b);")
ti = ida_typeinf.tinfo_t()
if ida_typeinf.parse_decl(ti, None, decl, ida_typeinf.PT_SIL) is None:
    print("[set] parse FAILED"); idc.qexit(2)
ok = ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE)
print(f"[set] applied={ok} at {ea:#x} -> {idc.get_type(ea)!r}")
print(f"[set] saved={ida_loader.save_database(None, 0)}")
idc.qexit(0)
