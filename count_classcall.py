import os, sys
import ida_auto, idc
ida_auto.auto_wait()
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
from ioshelper.plugins.swift.swift_types import swift_types as m
n = m.apply_swift_class_call_to_all_functions.__wrapped__ if hasattr(m.apply_swift_class_call_to_all_functions, '__wrapped__') else None
# fresh database: run the whole pipeline and report how many the class-call pass typed
m.fix_swift_types()
import idautils, ida_funcs
typed = sum(1 for ea in idautils.Functions()
            if (t := idc.get_type(ea)) and ("__swiftself" in t or "__swiftClassCall" in t))
print(f"[cc] functions carrying __swiftself/__swiftClassCall after a full run: {typed}")
idc.qexit(0)
