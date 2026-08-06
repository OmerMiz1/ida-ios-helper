"""Run this in IDA (File > Script file...) with the cursor on the function that
keeps losing your edit. It reports which code is actually loaded and what the
ownership check says about that function.

Paste the output back.
"""

import ida_funcs
import ida_kernwin
import ida_netnode
import idc

print("=" * 68)

# 1. Which copy of the plugin is in memory?
try:
    import ioshelper.plugins.swift.swift_types.swift_types as m

    print(f"swift_types.py   : {m.__file__}")
except Exception as exc:
    print(f"swift_types.py   : IMPORT FAILED {exc!r}")

# 2. Renamed module - if this fails, IDA is running pre-rename code.
own = None
try:
    from ioshelper.plugins.swift.swift_types import func_type_ownership as own

    print(f"ownership module : {own.__file__}")
    print(f"netnode key      : {own._NETNODE}")
    print(f"_initial_run_done: {own._initial_run_done}   (None = no run started yet)")
except Exception as exc:
    print(f"ownership module : IMPORT FAILED -> you are running OLD code. {exc!r}")

# 3. Is the old module still around from a previous session?
try:
    from ioshelper.plugins.swift.swift_types import type_provenance  # noqa: F401

    print("OLD type_provenance module is ALSO importable -> stale checkout or stale process")
except Exception:
    print("old type_provenance     : gone (good)")

# 4. What do the stores in this database look like?
for key in ("$ ioshelper.func_type_ownership", "$ ioshelper.func_type_provenance"):
    if ida_netnode.netnode.exist(key):
        n = ida_netnode.netnode(key, 0, False)
        c, ea = 0, n.supfirst()
        while ea != ida_netnode.BADNODE:
            c += 1
            ea = n.supnext(ea)
        print(f"store {key!r}: {c} record(s)")
    else:
        print(f"store {key!r}: absent")

# 5. The function under the cursor.
ea = ida_kernwin.get_screen_ea()
f = ida_funcs.get_func(ea)
fea = f.start_ea if f else ea
print("-" * 68)
print(f"cursor function  : {fea:#x} {idc.get_name(fea, 0) or ''}")
print(f"stored type      : {idc.get_type(fea)!r}")
if own is not None:
    n = own._node()
    print(f"our recorded type: {n.supstr(fea)!r}")
    print(f"may_apply(ea)    : {own.may_apply(fea)}   (False = we will leave it alone)")
print("=" * 68)
