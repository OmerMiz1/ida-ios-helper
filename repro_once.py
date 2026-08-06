"""Reproduce: user-defined prototype on a swift_once / closure body gets rewritten.

Two places in prolog_rewrite write a BODY function's prototype with no ownership
check, both appending `captures@<X20>` and forcing __usercall:

  _apply_captures_arg_to_body     - trampoline-sized bodies, during the CALLER's decompile
  _type_closure_body_x20_lvar:822 - the body's own decompile

Phase 1: decompile every caller of swift_once, logging which bodies get stamped.
Phase 2: type one by hand, decompile again, report whether it held.
"""

import os
import sys

import ida_auto
import ida_hexrays
import ida_typeinf
import idautils
import idc

ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))


def load_plugin():
    import __main__

    plug = getattr(__main__, "ioshelper", None)
    if plug is None:
        from ioshelper.ida_plugin import PLUGIN_ENTRY

        plug = PLUGIN_ENTRY()
        plug.init()
        setattr(__main__, "ioshelper", plug)
    plug.core.load()
    plug.core.mount()


load_plugin()

from ioshelper.plugins.swift.swift_types import prolog_rewrite as pr  # noqa: E402

written = []
_orig = pr._apply_captures_arg_to_body


def _spy(body_ea, struct_name):
    written.append(body_ea)
    return _orig(body_ea, struct_name)


pr._apply_captures_arg_to_body = _spy

once = idc.get_name_ea(idc.BADADDR, "_swift_once")
if once == idc.BADADDR:
    once = idc.get_name_ea(idc.BADADDR, "swift_once")
print(f"[once] _swift_once @ {once:#x} type={idc.get_type(once)!r}")

callers = sorted(
    {f for xr in idautils.XrefsTo(once) if (f := idc.get_func_attr(xr.frm, idc.FUNCATTR_START)) != idc.BADADDR}
)
print(f"[once] {len(callers)} caller(s) of swift_once")

for c in callers[:60]:
    try:
        ida_hexrays.decompile(c)
    except Exception:
        pass

bodies = sorted(set(written))
print(f"[once] plugin stamped {len(bodies)} body prototype(s) via _apply_captures_arg_to_body")
for b in bodies[:5]:
    print(f"[once]   {b:#x} {idc.get_name(b, 0) or ''} -> {idc.get_type(b)!r}")

if not bodies:
    print("[once] not reached on this binary via swift_once callers")
    idc.qexit(0)

target = bodies[0]
ti = ida_typeinf.tinfo_t()
ida_typeinf.parse_decl(ti, None, "int __fastcall byhand(int a, int __unused b);", ida_typeinf.PT_SIL)
ok = ida_typeinf.apply_tinfo(target, ti, ida_typeinf.TINFO_DEFINITE)
before = idc.get_type(target)
print(f"\n[once] user-defined {target:#x} ok={ok} -> {before!r}")

written.clear()
for c in callers[:60]:
    try:
        ida_hexrays.decompile(c)
    except Exception:
        pass
try:
    ida_hexrays.decompile(target)
except Exception:
    pass

after = idc.get_type(target)
print(f"[once] after re-decompile : {after!r}")
print(f"[once] write attempts     : {len(written)}")
print(f"[once] {'KEPT' if after == before else 'OVERWRITTEN'}")
idc.qexit(0)
