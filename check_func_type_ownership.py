"""Regression check: `fix_swift_types` must not overwrite a prototype the
analyst set by hand.

The bug this guards against: the plugin applied its prototypes with
`TINFO_DEFINITE`, which is also how IDA stores a prototype a human typed. With
no record of which was which, the startup pass re-applied its hardcoded
signature over hand-written ones on every database open that could resolve the
Swift mangled symbol.

Two cases, sharing two `fix_swift_types()` runs:

1. `preserves-analyst-prototype` — a prototype applied outside the plugin
   survives a second pass. This is the regression proper.
2. `applies-to-untyped-function` — a function with no stored prototype still
   gets one. Without this, a guard that simply blocked every apply would let
   case 1 pass while breaking the plugin entirely.

Case 1 only means something while the mangled symbol still resolves to the
target — that lookup is how the pass finds the function at all. The check
asserts that precondition and fails loudly rather than passing vacuously.

Run via the companion wrapper:

    check_func_type_ownership.sh <binary_or_idb>

Exits non-zero if any case fails.
"""

import os
import sys

import ida_auto
import ida_nalt
import ida_typeinf
import idc

# The symbol from the original report. Any other entry in FUNCTIONS_SIGNATURES
# exercises the same code path, so the check falls back to whatever resolves if
# this binary doesn't import dispatch's `sync(execute:)`.
_PREFERRED_TARGET = "_$sSo17OS_dispatch_queueC8DispatchE4sync7executexxyKXE_tKlF"

# Stand-in for "a human edited this prototype". Deliberately nothing like what
# the plugin emits — unmistakable return type and arity — so a surviving copy
# can't be confused with plugin output. Applied with `apply_tinfo` rather than
# `idc.SetType` because `SetType` also applies the name in the declaration:
# renaming the function off its mangled symbol would hide it from the pass under
# test and make case 1 pass for the wrong reason.
_ANALYST_DECL = "char *__fastcall analyst(int, int, int, int, int, int, int);"

_FAILURES: list[str] = []


def _ok(name: str, detail: str = "") -> None:
    print(f"[check] PASS {name}" + (f" — {detail}" if detail else ""))


def _fail(name: str, detail: str) -> None:
    _FAILURES.append(name)
    print(f"[check] FAIL {name} — {detail}")


def _apply_analyst_type(ea: int) -> str | None:
    """Apply `_ANALYST_DECL` at `ea` the way a human edit lands: the stored type
    changes, the name does not, and nothing records it as plugin-authored."""
    ti = ida_typeinf.tinfo_t()
    if ida_typeinf.parse_decl(ti, None, _ANALYST_DECL, ida_typeinf.PT_SIL) is None:
        return None
    if not ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE):
        return None
    return idc.get_type(ea)


def _resolve_targets(signatures: dict) -> tuple[int | None, str, dict[int, str]]:
    """Return (target ea, target mangled name, {ea: name} for all that resolve)."""
    resolved = {}
    for name in signatures:
        ea = idc.get_name_ea(idc.BADADDR, name)
        if ea != idc.BADADDR:
            resolved[ea] = name

    if not resolved:
        return None, "", resolved

    preferred_ea = idc.get_name_ea(idc.BADADDR, _PREFERRED_TARGET)
    if preferred_ea != idc.BADADDR:
        return preferred_ea, _PREFERRED_TARGET, resolved

    ea = next(iter(resolved))
    return ea, resolved[ea], resolved


def _check_preserves_analyst_prototype(ea: int, name: str, fix_swift_types) -> None:
    analyst_type = _apply_analyst_type(ea)
    if analyst_type is None:
        _fail("preserves-analyst-prototype", f"couldn't apply the stand-in prototype at {ea:#x}")
        return

    # The pass finds its targets by mangled-symbol lookup. If the name no longer
    # resolves here, nothing would touch this prototype regardless of the fix and
    # a PASS would prove nothing.
    if idc.get_name_ea(idc.BADADDR, name) != ea:
        _fail(
            "preserves-analyst-prototype",
            f"{name} no longer resolves to {ea:#x} — the check can't reach the code path it targets",
        )
        return

    fix_swift_types()

    after = idc.get_type(ea)
    if after == analyst_type:
        _ok("preserves-analyst-prototype", f"{analyst_type} held at {ea:#x}")
    else:
        _fail("preserves-analyst-prototype", f"at {ea:#x} expected {analyst_type!r}, got {after!r}")


def _check_applies_to_untyped(ea: int, name: str) -> None:
    after = idc.get_type(ea)
    if after is not None:
        _ok("applies-to-untyped-function", f"{after} applied at {ea:#x}")
    else:
        _fail(
            "applies-to-untyped-function",
            f"nothing applied to {name} at {ea:#x} — the ownership guard is blocking the plugin's own work",
        )


def main() -> None:
    ida_auto.auto_wait()
    here = os.path.dirname(os.path.abspath(__file__))
    repo_src = os.path.normpath(os.path.join(here, ".."))
    if repo_src not in sys.path:
        sys.path.insert(0, repo_src)

    from ioshelper.plugins.swift.swift_types.swift_types import FUNCTIONS_SIGNATURES, fix_swift_types
    # Optional so the same script runs on master, where the module doesn't exist —
    # that's how you confirm the check actually detects the bug rather than just
    # agreeing with the fix.
    try:
        from ioshelper.plugins.swift.swift_types import func_type_ownership
    except ImportError:
        func_type_ownership = None
        print("[check] no func_type_ownership module — running against unfixed code")

    def forget(ea: int) -> None:
        """Drop one EA's snapshot. Lives here rather than in the plugin: only this
        check needs it, so it isn't worth a public function in `func_type_ownership`."""
        if func_type_ownership is not None:
            func_type_ownership._node().supdel(ea)

    # Pass one: establishes the plugin's own prototypes and their snapshots.
    fix_swift_types()

    target_ea, target_name, resolved = _resolve_targets(FUNCTIONS_SIGNATURES)
    if target_ea is None:
        _fail("resolve-targets", "no FUNCTIONS_SIGNATURES symbol resolves in this database")
        _report()
        return
    print(f"[check] target={target_name} @ {target_ea:#x} ({len(resolved)} signature symbols resolved)")

    # Strip a second symbol back to untyped so case 2 has something the plugin is
    # expected to re-claim. It has to be a Swift mangled symbol that pass one
    # actually typed: `___chkstk_darwin` is skipped by design on IDA 9.4+, and
    # some declarations IDA rejects outright (unknown return type such as
    # `Swift.Error`), either of which would fail the case for unrelated reasons.
    untyped_ea, untyped_name = next(
        (
            (ea, nm)
            for ea, nm in resolved.items()
            if ea != target_ea and nm.startswith("_$s") and idc.get_type(ea) is not None
        ),
        (None, ""),
    )
    if untyped_ea is not None:
        ida_nalt.del_tinfo(untyped_ea)
        forget(untyped_ea)
        print(f"[check] stripped {untyped_name} @ {untyped_ea:#x} back to untyped")

    # Pass two runs inside case 1, which sets up the analyst prototype first.
    _check_preserves_analyst_prototype(target_ea, target_name, fix_swift_types)

    if untyped_ea is not None:
        _check_applies_to_untyped(untyped_ea, untyped_name)
    else:
        _ok("applies-to-untyped-function", "skipped: no Swift signature symbol available in this database")

    _report()


def _report() -> None:
    print()
    if _FAILURES:
        print(f"[check] {len(_FAILURES)} FAILED: {', '.join(_FAILURES)}")
        idc.qexit(1)
    print("[check] all cases passed")
    idc.qexit(0)


main()
