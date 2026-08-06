"""Load the plugin for real, the way the GUI does, then test the reported bug.

The plugin defers loading until `UI_Hooks.ready_to_run()`, which never fires under
headless `idat`. So every earlier test here only ever called `fix_swift_types()`
by hand — the plugin's own startup sequence and its hex-rays hooks never ran.
This forces the deferred load, so the hooks are live.

STEP=set : load plugin, type a prototype by hand at $EA, decompile, save
STEP=get : load plugin, read the type, decompile, read again
"""

import os
import sys

import ida_auto
import ida_hexrays
import ida_loader
import ida_typeinf
import idaapi
import idc

ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()

EA = int(os.environ["EA"], 16)
DECL = os.environ.get("DECL", "int __fastcall byhand(int a, int __unused b);")
STEP = os.environ.get("STEP", "set")


def load_plugin():
    """Do what `UI_Hooks.ready_to_run` would have done."""
    import __main__

    plug = getattr(__main__, "ioshelper", None)
    if plug is None:
        sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
        from ioshelper.ida_plugin import PLUGIN_ENTRY

        plug = PLUGIN_ENTRY()
        plug.init()
        setattr(__main__, "ioshelper", plug)
    core = plug.core
    core.load()
    core.mount()
    print(f"[real] loaded={core.loaded} mounted={core.mounted}")
    import ioshelper.plugins.swift.swift_types.swift_types as m

    print(f"[real] module = {m.__file__}")
    return core


load_plugin()

if STEP == "set":
    ti = ida_typeinf.tinfo_t()
    if ida_typeinf.parse_decl(ti, None, DECL, ida_typeinf.PT_SIL) is None:
        print("[real] parse failed")
        idc.qexit(2)
    print(f"[real] applied={ida_typeinf.apply_tinfo(EA, ti, ida_typeinf.TINFO_DEFINITE)}")
    print(f"[real] defined by the user : {idc.get_type(EA)!r}")
    try:
        ida_hexrays.decompile(EA)
    except Exception as e:
        print(f"[real] decompile raised: {e}")
    print(f"[real] after decompile    : {idc.get_type(EA)!r}")
    print(f"[real] saved={ida_loader.save_database(None, 0)}")
else:
    print(f"[real] on reopen          : {idc.get_type(EA)!r}")
    try:
        ida_hexrays.decompile(EA)
    except Exception as e:
        print(f"[real] decompile raised: {e}")
    got = idc.get_type(EA)
    print(f"[real] after decompile    : {got!r}")
    print(f"[real] {'PASS — survived' if got and '__unused' in got else 'FAIL — __unused gone'}")

idaapi.qexit(0) if False else idc.qexit(0)
