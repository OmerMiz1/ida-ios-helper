import ida_auto, ida_funcs, idautils, idc
ida_auto.auto_wait()
out = []
for ea in idautils.Functions():
    nm = idc.get_name(ea, 0) or ""
    if nm.startswith(("_$s", "$s")):
        f = ida_funcs.get_func(ea)
        if f and (f.end_ea - f.start_ea) > 16:
            out.append((ea, nm, idc.get_type(ea)))
print(f"[find] {len(out)} swift-mangled real functions")
for ea, nm, t in out[:6]:
    print(f"[find] {ea:#x} {nm[:56]}\n[find]     type={t!r}")
