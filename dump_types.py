"""Dump `name -> stored prototype` for every resolving FUNCTIONS_SIGNATURES entry,
after one `fix_swift_types()`. Diff two branches' output to see exactly which
prototypes a change stops applying.
"""

import json
import os
import sys

import ida_auto
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types.swift_types import (  # noqa: E402
    FUNCTIONS_SIGNATURES,
    fix_swift_types,
)

fix_swift_types()

out = {}
for name in FUNCTIONS_SIGNATURES:
    ea = idc.get_name_ea(idc.BADADDR, name)
    if ea != idc.BADADDR:
        out[name] = idc.get_type(ea)

dest = os.environ.get("DUMP_OUT", "/tmp/types_dump.json")
with open(dest, "w") as fh:
    json.dump(out, fh, indent=1, sort_keys=True)
print(f"[dump] wrote {len(out)} entries to {dest}")
idc.qexit(0)
