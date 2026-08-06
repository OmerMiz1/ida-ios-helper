import os, sys
import ida_auto, ida_netnode, idc
ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
from ioshelper.plugins.swift.swift_types import func_type_ownership as o
from ioshelper.plugins.swift.swift_types.swift_types import FUNCTIONS_SIGNATURES, _adapt_sig_to_ida_version

T = "_$sSo17OS_dispatch_queueC8DispatchE4sync7executexxyKXE_tKlF"
ea = idc.get_name_ea(idc.BADADDR, T)
decl = _adapt_sig_to_ida_version(FUNCTIONS_SIGNATURES[T])
n = o._node()
print(f"[d] ea            = {ea:#x}")
print(f"[d] current       = {idc.get_type(ea)!r}")
print(f"[d] recorded      = {n.supstr(ea)!r}")
print(f"[d] hashval_long  = {n.hashval_long(o._INITIAL_RUN_KEY)!r}  (expect {o._COMPLETE})")
print(f"[d] supfirst!=BAD = {n.supfirst() != ida_netnode.BADNODE}")
print(f"[d] _is_init_run  = {o._is_initial_run_complete()}")
o.begin_run()
print(f"[d] _init_run_done= {o._initial_run_done}")
print(f"[d] may_apply(decl)= {o.may_apply(ea, decl)}")
print(f"[d] may_apply()    = {o.may_apply(ea)}")
idc.qexit(0)
