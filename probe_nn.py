import ida_auto, ida_netnode, idc
ida_auto.auto_wait()
for key in ("$ ioshelper.func_type_provenance", "$ ioshelper.func_type_ownership"):
    ex = ida_netnode.netnode.exist(key)
    n = ida_netnode.netnode(key, 0, False)
    idx = n.index()
    c = 0
    if ex:
        ea = n.supfirst()
        while ea != ida_netnode.BADNODE:
            c += 1; ea = n.supnext(ea)
    print(f"[nn] {key!r}: exist={ex} index={idx:#x} badnode={idx==ida_netnode.BADNODE} records={c}")
idc.qexit(0)
