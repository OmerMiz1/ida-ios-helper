"""A run that died partway must be re-attempted, not treated as finished.

`mark_initial_run_complete()` is called only when `fix_swift_types()` reaches the
end. So a run that raised somewhere in the middle leaves the database in a
distinctive state: records for the addresses it got to, no marker.

`_is_initial_run_complete()` must read that as "not finished". If it instead
infers completion from the records being there — which an earlier revision did,
via `supfirst() != BADNODE` — every address the dead run never reached is recorded
nowhere, so `may_apply` reads all of them as the user's and refuses them from then
on. Silently, and with no way back except `reset()`. That is the same failure as
trusting IDA's `userti` bit: 52 of 74 signature entries left unwritten, some with
no arguments at all.

This is the regression test for that. Steps:

1. full run — establishes the plugin's prototypes, their records, and the marker
2. note what the plugin produced at each signature address
3. delete the marker, and delete the records for half the addresses. That is the
   shape a run leaves when it dies partway: some written and recorded, the rest
   untouched
4. full run again
5. every address must come back to what step 2 saw — including the half whose
   records were removed

If the saved-records inference is ever reintroduced, step 5 fails on exactly that
half: no record, and a stored type that no longer matches the raw table entry
because the throws and class-call passes have since rewritten it.

Note what this does NOT claim. In that window a type the user defined is not
protected either — the free pass cannot tell it from anything else. Closing that
needs the run to distinguish "meant to write this and could not" from "the
user's", which is possible because `FUNCTIONS_SIGNATURES` is static, but is not
what this build does.

A database written by a genuinely older build is a different case, handled by
`migrate_func_type_ownership.py` — it has records under the *previous* netnode
name, which this build does not read at all.
"""

import os
import sys

import ida_auto
import ida_netnode
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import func_type_ownership as own  # noqa: E402
from ioshelper.plugins.swift.swift_types.swift_types import (  # noqa: E402
    FUNCTIONS_SIGNATURES,
    fix_swift_types,
)

# Step 1.
fix_swift_types()

resolved = {}
for name in FUNCTIONS_SIGNATURES:
    ea = idc.get_name_ea(idc.BADADDR, name)
    if ea != idc.BADADDR and idc.get_type(ea) is not None:
        resolved[ea] = name

if len(resolved) < 2:
    print(f"[partial] SKIP — only {len(resolved)} signature symbols resolve and are typed here")
    idc.qexit(0)

# Step 2.
expected = {ea: idc.get_type(ea) for ea in resolved}
print(f"[partial] {len(expected)} signature addresses typed by the full run")

# Step 3: the state a run leaves when it dies partway.
node = ida_netnode.netnode(own._NETNODE, 0, True)
node.hashdel(own._INITIAL_RUN_KEY)

eas = sorted(expected)
dropped = eas[len(eas) // 2 :]
for ea in dropped:
    node.supdel(ea)
print(f"[partial] marker removed, {len(dropped)} of {len(eas)} records deleted")

if own._is_initial_run_complete():
    print("[partial] FAIL — records alone still read as a finished run")
    print("[partial]   the saved-records inference is back; addresses the dead run")
    print("[partial]   never reached would be locked out permanently")
    idc.qexit(1)
print("[partial] _is_initial_run_complete() False — the run will start over, correct")

# Step 4.
fix_swift_types()

# Step 5.
stranded = [(ea, resolved[ea], expected[ea], idc.get_type(ea)) for ea in eas if idc.get_type(ea) != expected[ea]]
if stranded:
    print(f"[partial] FAIL — {len(stranded)} address(es) did not come back:")
    for ea, name, want, got in stranded[:8]:
        print(f"[partial]   {ea:#x} {name}")
        print(f"[partial]     expected: {want}")
        print(f"[partial]     got     : {got}")
    idc.qexit(1)

if not own._is_initial_run_complete():
    print("[partial] FAIL — second run finished but left no marker")
    idc.qexit(1)

print(f"[partial] PASS — all {len(eas)} addresses re-adopted, including the {len(dropped)} without records")
idc.qexit(0)
