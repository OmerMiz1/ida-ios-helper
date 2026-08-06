"""General invariant: when fix_swift_types() finishes, every type it recorded must
still match the type actually stored at that address.

If a later pass rewrites a prototype an earlier pass recorded, that record is stale
the moment the run ends. Next time the plugin looks at that function it sees a type
it doesn't recognise, assumes you wrote it, and never touches it again.

This walks every recorded type rather than just the signature table, so it covers
the throws pass (which targets every Swift mangled symbol, including local
functions with real prologs) and not only the imported stubs.
"""

import os
import sys

import ida_auto
import ida_netnode
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import func_type_ownership as tp  # noqa: E402
from ioshelper.plugins.swift.swift_types.swift_types import fix_swift_types  # noqa: E402

fix_swift_types()

node = ida_netnode.netnode(tp._NETNODE, 0, True)
stale, total = [], 0
ea = node.supfirst()
while ea != ida_netnode.BADNODE:
    saved = node.supstr(ea)
    if saved:
        total += 1
        current = idc.get_type(ea)
        if tp._norm(current) != tp._norm(saved):
            stale.append((ea, saved, current))
    ea = node.supnext(ea)

print(f"[stale] {total} types recorded")
if stale:
    print(f"[stale] FAIL — {len(stale)} are already out of date at end of run:")
    for ea, saved, current in stale[:6]:
        print(f"[stale]   {ea:#x} {idc.get_name(ea, 0) or ''}")
        print(f"[stale]     saved  : {saved}")
        print(f"[stale]     stored : {current}")
    idc.qexit(1)
print("[stale] PASS — every recorded type matches what is stored")
idc.qexit(0)
