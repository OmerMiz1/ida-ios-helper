"""Can this binary even exercise the pass-ordering hazard?

The hazard needs a function that BOTH the throws pass targets (a Swift mangled
symbol whose demangling says `throws`) AND the class-call pass rewrites (a real
function whose prolog uses x20 before the first call). If the intersection is
empty, a passing freshness check on this binary proves nothing about the hazard.
"""

import os
import sys

import ida_auto
import ida_funcs
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from idahelper import memory  # noqa: E402

from ioshelper.plugins.swift.swift_types.swift_types import (  # noqa: E402
    _uses_x20_before_first_call,
    _xcrun_swift_demangle_batch,
)

pairs = [(ea, nm) for ea, nm in memory.names() if nm.startswith(("_$s", "$s"))]
dem = _xcrun_swift_demangle_batch([nm for _, nm in pairs]) or {}

throws = [(ea, nm) for ea, nm in pairs if " throws " in dem.get(nm, "") or dem.get(nm, "").endswith(" throws")]

real_func = 0
x20 = 0
for ea, nm in throws:
    f = ida_funcs.get_func(ea)
    if f is None or f.start_ea != ea:
        continue
    real_func += 1
    try:
        if _uses_x20_before_first_call(f):
            x20 += 1
    except Exception:
        pass

print(f"[overlap] swift mangled symbols      : {len(pairs)}")
print(f"[overlap] of those, `throws`          : {len(throws)}")
print(f"[overlap] of those, real functions    : {real_func}   <- rest are imported stubs")
print(f"[overlap] of those, x20 prolog        : {x20}   <- the hazard's intersection")
if x20 == 0:
    print("[overlap] => this binary CANNOT exercise the hazard; a PASS here is not evidence")
else:
    print("[overlap] => this binary CAN exercise the hazard")
idc.qexit(0)
