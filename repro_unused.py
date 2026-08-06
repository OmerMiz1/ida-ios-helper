"""Reproduce: a user-defined prototype with an __unused parameter does not stick.

Hypothesis: apply_swift_class_call_to_all_functions -> _apply_swift_class_call_signature
writes types with idc.SetType and has NO ownership check. It fires on any function whose
prolog uses x20 before the first call and whose stored type does not already contain
__swiftself / __swiftClassCall. A user-defined prototype using __unused contains neither,
so it gets string-spliced and rewritten on every run.

Prints, per candidate function: the type before, whether each pass would touch it, and
the type after fix_swift_types().
"""

import os
import sys

import ida_auto
import ida_funcs
import ida_typeinf
import idautils
import idc

ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from ioshelper.plugins.swift.swift_types import func_type_ownership as own  # noqa: E402
from ioshelper.plugins.swift.swift_types import swift_types as m  # noqa: E402

# Settle the database first so the "before" state is what a real session would show.
m.fix_swift_types()

# Find functions the class-call pass is interested in.
cands = []
for fea in idautils.Functions():
    f = ida_funcs.get_func(fea)
    if f is None:
        continue
    try:
        if m._uses_x20_before_first_call(f):
            cands.append(fea)
    except Exception:
        pass
    if len(cands) >= 400:
        break
print(f"[repro] {len(cands)} functions have an x20 prolog (capped at 400)")

HAND = "int __fastcall byhand(int a, int __unused b);"
ti = ida_typeinf.tinfo_t()
if ida_typeinf.parse_decl(ti, None, HAND, ida_typeinf.PT_SIL) is None:
    print(f"[repro] ABORT — IDA will not parse {HAND!r}")
    idc.qexit(2)
print(f"[repro] hand type parses as: {ti.dstr()}")

tested = 0
for fea in cands:
    if not ida_typeinf.apply_tinfo(fea, ti, ida_typeinf.TINFO_DEFINITE):
        continue
    before = idc.get_type(fea)
    if before is None or "__unused" not in before:
        # IDA itself did not keep __unused - that is a separate problem, note it once.
        if tested == 0:
            print(f"[repro] NOTE: IDA stored it as {before!r} (no __unused) at {fea:#x}")
        continue

    own.begin_run()
    gate = own.may_apply(fea)
    m.fix_swift_types()
    after = idc.get_type(fea)

    verdict = "KEPT" if after == before else "OVERWRITTEN"
    print(f"[repro] {fea:#x} {idc.get_name(fea, 0) or ''}")
    print(f"[repro]   may_apply said : {gate}")
    print(f"[repro]   before         : {before}")
    print(f"[repro]   after          : {after}")
    print(f"[repro]   -> {verdict}")
    tested += 1
    if tested >= 3:
        break

if tested == 0:
    print("[repro] could not set up the case on this binary")
idc.qexit(0)
