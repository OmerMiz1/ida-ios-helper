"""Probe for the self-lockout: after one full `fix_swift_types()`, is the plugin
still allowed to touch its own prototypes?

`fix_swift_types` runs four passes. The `FUNCTIONS_SIGNATURES` loop and the throws
pass snapshot what they write; the class-call pass runs LAST and rewrites
prototypes too. If it doesn't re-snapshot, that snapshot is stale the moment the
run ends, and on the next database open `may_apply` reads the plugin's own output
back as an analyst edit — refusing to touch it ever again.

Reports how many signature EAs the plugin has locked itself out of. Expected: 0.

    idat -A -Scheck_no_selflockout.py -Llog <binary>
"""

import os
import sys

import ida_auto
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import func_type_ownership  # noqa: E402
from ioshelper.plugins.swift.swift_types.swift_types import (  # noqa: E402
    _HAS_NATIVE_SWIFT_ABI,
    FUNCTIONS_SIGNATURES,
    _adapt_sig_to_ida_version,
    fix_swift_types,
)

fix_swift_types()

locked, checked = [], 0
for name, sig in FUNCTIONS_SIGNATURES.items():
    if name == "___chkstk_darwin" and _HAS_NATIVE_SWIFT_ABI:
        # The plugin skips this one by design on 9.4 — IDA's native sig is better.
        # Not a lockout, so don't count it as one.
        continue
    ea = idc.get_name_ea(idc.BADADDR, name)
    if ea == idc.BADADDR or idc.get_type(ea) is None:
        continue
    checked += 1
    decl = _adapt_sig_to_ida_version(sig)
    # Exactly the question the next database open will ask.
    if not func_type_ownership.may_apply(ea, decl):
        locked.append((ea, name, idc.get_type(ea)))

print(f"[lockout] checked {checked} typed signature functions")
if locked:
    print(f"[lockout] FAIL — plugin locked itself out of {len(locked)}:")
    for ea, name, proto in locked[:8]:
        print(f"[lockout]   {ea:#x} {name}\n[lockout]     stored: {proto}")
    idc.qexit(1)
print("[lockout] PASS — no self-lockout; every prototype is still claimable")
idc.qexit(0)
