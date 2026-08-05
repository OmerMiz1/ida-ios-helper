"""Upgrading from the older build must not overwrite a type the user typed by hand.

Reproduces the real situation: a database the previous build already wrote to has
saved copies of the types it applied, but no claim marker, because that build had
no concept of one. If the new build reads that as "never been here", it applies its
whole table over the top and the user's hand-typed prototype is gone.

Steps, mirroring close-IDA-and-reopen:

1. full run (this build marks the database as claimed)
2. delete the marker, keeping the saved copies -> now looks exactly like a database
   written by the older build
3. type a prototype by hand at the target
4. full run again
5. the hand-typed prototype must still be there
"""

import os
import sys

import ida_auto
import ida_netnode
import ida_typeinf
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import func_type_ownership as tp  # noqa: E402
from ioshelper.plugins.swift.swift_types.swift_types import fix_swift_types  # noqa: E402

TARGET = "_$sSo17OS_dispatch_queueC8DispatchE4sync7executexxyKXE_tKlF"
HAND_TYPED = "char *__fastcall byhand(int, int, int, int, int, int, int);"

fix_swift_types()

ea = idc.get_name_ea(idc.BADADDR, TARGET)
if ea == idc.BADADDR:
    print("[upgrade] SKIP — target symbol not in this binary")
    idc.qexit(0)

# Step 2: make it look like the older build wrote this database.
node = ida_netnode.netnode(tp._NETNODE, 0, True)
node.hashdel(tp._CLAIM_KEY)
n = 0
i = node.supfirst()
while i != ida_netnode.BADNODE:
    n += 1
    i = node.supnext(i)
print(f"[upgrade] marker removed; {n} saved copies kept -> looks like the older build")
if tp._is_claimed():
    print("[upgrade] _is_claimed() still True (recognised by saved copies)")
else:
    print("[upgrade] _is_claimed() False -> new build thinks this database is fresh")

# Step 3: type it by hand, the way a person does (stored type changes, name does not).
ti = ida_typeinf.tinfo_t()
if ida_typeinf.parse_decl(ti, None, HAND_TYPED, ida_typeinf.PT_SIL) is None:
    print("[upgrade] FAIL — could not parse the stand-in declaration")
    idc.qexit(1)
if not ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE):
    print("[upgrade] FAIL — could not apply the stand-in declaration")
    idc.qexit(1)
mine = idc.get_type(ea)
print(f"[upgrade] typed by hand at {ea:#x}: {mine}")

# Step 4/5: reopen-equivalent.
fix_swift_types()
after = idc.get_type(ea)
if after == mine:
    print(f"[upgrade] PASS — survived: {after}")
    idc.qexit(0)
print("[upgrade] FAIL — overwritten")
print(f"[upgrade]   was: {mine}")
print(f"[upgrade]   now: {after}")
idc.qexit(1)
