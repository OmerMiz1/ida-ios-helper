import os
import ida_auto, ida_loader, ida_name, ida_typeinf, idc
ida_auto.auto_wait()
ea = int(os.environ["EA"], 16)
new_name = os.environ.get("RENAME", "")
decl = os.environ["DECL"]
if new_name:
    ok = ida_name.set_name(ea, new_name, ida_name.SN_FORCE)
    print(f"[sr] renamed -> {new_name} ok={ok} now={idc.get_name(ea,0)!r}")
ti = ida_typeinf.tinfo_t()
ida_typeinf.parse_decl(ti, None, decl, ida_typeinf.PT_SIL)
print(f"[sr] applied={ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE)} -> {idc.get_type(ea)!r}")
print(f"[sr] saved={ida_loader.save_database(None, 0)}")
idc.qexit(0)
