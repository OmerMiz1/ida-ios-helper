"""One step of the migration test. STEP=old sets the scene, STEP=new checks it.

STEP=old : run fix_swift_types with whichever build is on sys.path, then type a
           prototype by hand at the target. Report which netnode keys exist.
STEP=new : run fix_swift_types again (new build) and report the type at the target.
           If the migration worked, the user-defined one is still there.
"""

import os
import sys

import ida_auto
import ida_netnode
import ida_typeinf
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import swift_types as m  # noqa: E402

TARGET = "_$sSo17OS_dispatch_queueC8DispatchE4sync7executexxyKXE_tKlF"
HAND_TYPED = "char *__fastcall byhand(int, int, int, int, int, int, int);"
OLD = "$ ioshelper.func_type_provenance"
NEW = "$ ioshelper.func_type_ownership"
STEP = os.environ.get("STEP", "old")


def count(key):
    if not ida_netnode.netnode.exist(key):
        return None
    n = ida_netnode.netnode(key, 0, False)
    c, ea = 0, n.supfirst()
    while ea != ida_netnode.BADNODE:
        c += 1
        ea = n.supnext(ea)
    return c


print(f"[mig:{STEP}] loaded plugin from {m.__file__}")
m.fix_swift_types()

ea = idc.get_name_ea(idc.BADADDR, TARGET)
if ea == idc.BADADDR:
    print(f"[mig:{STEP}] target not found")
    idc.qexit(2)

if STEP == "old":
    ti = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(ti, None, HAND_TYPED, ida_typeinf.PT_SIL)
    ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE)
    print(f"[mig:old] defined by the user at {ea:#x}: {idc.get_type(ea)}")
    import ida_loader
    print(f"[mig:old] saved={ida_loader.save_database(None, 0)}")
else:
    got = idc.get_type(ea)
    want = "char *__fastcall(int, int, int, int, int, int, int)"
    print(f"[mig:new] type at {ea:#x}: {got}")
    print(f"[mig:new] {'PASS — the user-defined type survived' if got == want else 'FAIL — was overwritten'}")

print(f"[mig:{STEP}] records under old key={count(OLD)} new key={count(NEW)}")
idc.qexit(0)
