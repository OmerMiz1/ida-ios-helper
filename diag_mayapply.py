"""Why does `may_apply` say no? Print the decision path per EA."""

import os
import sys

import ida_auto
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import type_provenance as tp  # noqa: E402
from ioshelper.plugins.swift.swift_types.swift_types import (  # noqa: E402
    FUNCTIONS_SIGNATURES,
    _adapt_sig_to_ida_version,
    fix_swift_types,
)

fix_swift_types()

shown = 0
for name, sig in FUNCTIONS_SIGNATURES.items():
    ea = idc.get_name_ea(idc.BADADDR, name)
    if ea == idc.BADADDR or idc.get_type(ea) is None:
        continue
    decl = _adapt_sig_to_ida_version(sig)
    if tp.may_apply(ea, decl):
        continue

    current = idc.get_type(ea)
    recorded = tp._node().supstr(ea)
    print(f"[diag] {ea:#x} {name}")
    print(f"[diag]   is_userti   = {tp._is_user_type(ea)}")
    print(f"[diag]   recorded    = {recorded!r}")
    print(f"[diag]   current     = {current!r}")
    print(f"[diag]   snap_match  = {bool(recorded) and tp._norm(current) == tp._norm(recorded)}")
    print(f"[diag]   would_prod  = {tp._would_produce(ea, decl)}")
    print(f"[diag]   decl        = {decl!r}")
    shown += 1
    if shown >= 4:
        break

idc.qexit(0)
