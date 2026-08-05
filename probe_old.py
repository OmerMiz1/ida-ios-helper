import os, sys
import ida_auto, ida_loader, ida_netnode, idc
ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
from ioshelper.plugins.swift.swift_types import swift_types as m
from ioshelper.plugins.swift.swift_types import type_provenance as tp
print(f"[old] plugin  = {m.__file__}")
print(f"[old] netnode = {tp._NETNODE!r}")
print(f"[old] exist BEFORE = {ida_netnode.netnode.exist(tp._NETNODE)}")
m.fix_swift_types()
print(f"[old] exist AFTER  = {ida_netnode.netnode.exist(tp._NETNODE)}")
n = tp._node()
print(f"[old] node index   = {n.index():#x}")
c, ea = 0, n.supfirst()
while ea != ida_netnode.BADNODE:
    c += 1; ea = n.supnext(ea)
print(f"[old] records      = {c}")
print(f"[old] save None    = {ida_loader.save_database(None, 0)}")
idc.qexit(0)
