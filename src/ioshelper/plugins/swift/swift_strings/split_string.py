"""Reassemble a `Swift::String` that hex-rays split across two 8-byte slots.

`Swift::String` is a 16-byte struct — `{ _countAndFlagsBits, _object }` — so it
travels in a register *pair* and is stored to memory with a single `STP`… when
the compiler is willing to pair it. It often isn't: whenever the string is one
field of a larger aggregate (a closure capture context, a tuple, a struct
literal) the compiler pairs whatever is cheapest, not whatever belongs together.
In `+[OSACrashReport observedMTECrashWithProcessName:]`:

    STP  X25, X21, [X29,#var_60]   ; queue  + string._countAndFlagsBits
    STUR X24,      [X29,#var_50]   ; string._object

The `STP` straddles the struct boundary. Hex-rays sizes stack lvars from the
store widths it observes, so it produces three unrelated 8-byte slots:

    v15 = v11;                    // queue
    v16 = countAndFlagsBits;      // half a string
    v17 = object;                 // the other half

Nothing downstream can tell `v16`/`v17` are one value: the literal decoder in
`swift_string_fixup` matches `<var>.<member> = <const>`, and there is no `<var>`
here whose members these are.

This pass supplies the missing type. It looks for two writes to adjacent 8-byte
destinations whose values are the two halves of one `Swift::String` — either
propagated out of a real `Swift::String`, or a constant `(bits, object)` pair
that decodes as a literal — and types the low slot `Swift::String`. Hex-rays'
lvar allocator then absorbs the high slot into it and the pair renders as

    capturedStr._countAndFlagsBits = countAndFlagsBits;
    capturedStr._object = object;

which for literals is exactly the shape `SwiftStringVisitor` collapses into
`__SwiftStr("…")`, so this pass feeds it for free.
"""

__all__ = ["merge_split_swift_strings"]

from dataclasses import dataclass
from itertools import pairwise

import ida_hexrays
from ida_hexrays import cexpr_t, cfunc_t
from idahelper import tif

from .swift_string import decode as decode_swift_string
from .swift_string import is_encoded_string

# Member offsets inside `Swift::String`.
_OFF_BITS = 0
_OFF_OBJECT = 8
_STRING_SIZE = 16

_SWIFT_STRING_TYPE_NAME = "Swift::String"

# How far apart the two halves may be written. A split string comes out of one
# store burst (an `STP` plus the neighbouring `STR`), so the two assignments sit
# within a couple of instructions of each other. Requiring that is what keeps
# unrelated writes to the same slots — a stack slot reused across the function —
# from being mistaken for one string.
_MAX_HALF_DISTANCE = 0x40


@dataclass(frozen=True)
class _SlotWrite:
    """One 8-byte write that could be half of a split `Swift::String`.

    `container` says which writes may legally merge with which: stack lvars all
    share the frame and merge by stack offset, while writes into an array lvar
    merge only with writes into that same lvar.
    """

    container: tuple
    offset: int
    lvar_idx: int
    ea: int
    # Identity of the `Swift::String` this half was read out of, or None when
    # the half is a constant.
    source: object
    member_off: int
    value: int | None


def _is_swift_string_type(t) -> bool:
    return t is not None and str(t) == _SWIFT_STRING_TYPE_NAME


def _expr_identity(e: cexpr_t):
    """A stable identity for the expression a string half was read out of.

    Only local variables get one — that is what hex-rays copy-propagates the
    halves out of, and it keeps the comparison exact and cheap. Anything else
    counts as unidentifiable, which simply means no merge.
    """
    if e is not None and e.op == ida_hexrays.cot_var:
        return ("lvar", e.v.idx)
    return None


def _half_source(e: cexpr_t, cfunc: cfunc_t, aliases: dict[int, tuple]) -> tuple | None:
    """If `e` evaluates to one half of a `Swift::String`, return
    `(source identity, member offset)`; otherwise None.

    Two forms count: a direct `<string>._countAndFlagsBits` / `<string>._object`
    member read, and a local variable previously assigned one — hex-rays
    routinely hoists both halves into their own lvars before the store.
    """
    if e is None:
        return None
    if e.op == ida_hexrays.cot_var:
        return aliases.get(e.v.idx)
    if e.op == ida_hexrays.cot_memref and e.m in (_OFF_BITS, _OFF_OBJECT):
        base = e.x
        if base is None or base.op != ida_hexrays.cot_var:
            return None
        if not _is_swift_string_type(cfunc.get_lvars()[base.v.idx].type()):
            return None
        identity = _expr_identity(base)
        return None if identity is None else (identity, e.m)
    return None


def _write_destination(e: cexpr_t, cfunc: cfunc_t) -> tuple[tuple, int, int] | None:
    """Resolve an assignment target to `(container, byte offset, lvar index)`,
    or None if it isn't an 8-byte slot this pass knows how to merge."""
    lvars = cfunc.get_lvars()

    # `v16 = …` — a whole stack lvar, merging with the lvar 8 bytes above it.
    if e.op == ida_hexrays.cot_var:
        idx = e.v.idx
        if idx >= lvars.size():
            return None
        lv = lvars[idx]
        if not lv.is_stk_var() or lv.width != 8:
            return None
        return (("frame",), lv.get_stkoff(), idx)

    # `v8[0] = …` — a slot of an array lvar that is really an unrecognised
    # aggregate, merging only with another write into that same lvar.
    if (
        e.op == ida_hexrays.cot_idx
        and e.x is not None
        and e.y is not None
        and e.x.op == ida_hexrays.cot_var
        and e.y.op == ida_hexrays.cot_num
    ):
        idx = e.x.v.idx
        if idx >= lvars.size():
            return None
        array_type = lvars[idx].type()
        if not array_type.is_array():
            return None
        elem = array_type.get_array_element()
        if elem is None or elem.get_size() != 8:
            return None
        return (("lvar", idx), e.y.numval() * _OFF_OBJECT, idx)

    return None


def _collect_slot_writes(cfunc: cfunc_t) -> list[_SlotWrite]:
    """Every 8-byte write in `cfunc` that could be half of a split string, in
    the order hex-rays lays them out."""
    writes: list[_SlotWrite] = []
    # lvar index -> (source identity, member offset), for halves hex-rays
    # hoisted into their own variable before storing them.
    aliases: dict[int, tuple] = {}

    class Visitor(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super().__init__(ida_hexrays.CV_FAST)

        def visit_expr(self, e: cexpr_t) -> int:
            if e.op != ida_hexrays.cot_asg:
                return 0
            lhs, rhs = e.x, e.y

            # Record `tmp = <string>.<half>` so a later `slot = tmp` resolves.
            if lhs.op == ida_hexrays.cot_var and rhs.op == ida_hexrays.cot_memref:
                half = _half_source(rhs, cfunc, aliases)
                if half is not None:
                    aliases[lhs.v.idx] = half
                    return 0

            dest = _write_destination(lhs, cfunc)
            if dest is None:
                return 0
            container, offset, lvar_idx = dest

            half = _half_source(rhs, cfunc, aliases)
            if half is not None:
                writes.append(_SlotWrite(container, offset, lvar_idx, e.ea, half[0], half[1], None))
            elif rhs.op == ida_hexrays.cot_num:
                # Which member a constant is only becomes clear from its
                # neighbour, so leave the member offset open until pairing.
                writes.append(_SlotWrite(container, offset, lvar_idx, e.ea, None, -1, rhs.numval()))
            return 0

    Visitor().apply_to(cfunc.body, None)
    return writes


def _is_string_literal_pair(bits: int, obj: int) -> bool:
    """Whether a constant `(bits, object)` pair is really a string literal.

    Beyond the layout nibble `is_encoded_string` checks, the decoded text has to
    be non-empty and free of embedded NULs — `bits = 0` next to a plausible
    `_object` constant otherwise decodes to a run of NULs and would let any
    zeroed slot masquerade as an empty string.
    """
    if not is_encoded_string(bits, obj):
        return False
    decoded = decode_swift_string(bits, obj, escape=False)
    return bool(decoded) and "\x00" not in decoded


def _find_split_pairs(writes: list[_SlotWrite]) -> list[tuple[_SlotWrite, _SlotWrite]]:
    """Pair up writes that together form one `Swift::String`.

    Writes to a candidate slot pair are considered in program order, and only
    immediate neighbours in that order are paired: a low write followed by the
    high write of the same store burst. Anything writing either slot in between
    breaks the pair, which is what stops a reused stack slot from producing
    phantom strings.
    """
    slots: dict[tuple[tuple, int], list[_SlotWrite]] = {}
    for w in writes:
        slots.setdefault((w.container, w.offset), []).append(w)

    pairs: list[tuple[_SlotWrite, _SlotWrite]] = []
    for (container, offset), low_writes in slots.items():
        high_writes = slots.get((container, offset + _OFF_OBJECT))
        if not high_writes:
            continue

        # Interleave both slots' writes back into program order, then look at
        # consecutive entries only.
        ordered = sorted(
            [(w, True) for w in low_writes] + [(w, False) for w in high_writes],
            key=lambda item: item[0].ea,
        )
        for (first, first_is_low), (second, second_is_low) in pairwise(ordered):
            if first_is_low == second_is_low:
                continue
            low, high = (first, second) if first_is_low else (second, first)
            if abs(second.ea - first.ea) > _MAX_HALF_DISTANCE:
                continue
            if low.source is not None and high.source is not None:
                if low.source == high.source and (low.member_off, high.member_off) == (_OFF_BITS, _OFF_OBJECT):
                    pairs.append((low, high))
            elif low.value is not None and high.value is not None and _is_string_literal_pair(low.value, high.value):
                pairs.append((low, high))
    return pairs


def _address_taken_lvars(cfunc: cfunc_t) -> set[int]:
    """Indices of lvars the function takes the address of.

    A slot handed out by address is a buffer whose layout something else already
    depends on — an out-parameter, a byref capture. Merging two of those into
    one 16-byte lvar changes the frame under code that was reading it as
    something else, so this pass leaves them alone.
    """
    taken: set[int] = set()

    class Visitor(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super().__init__(ida_hexrays.CV_FAST)

        def visit_expr(self, e: cexpr_t) -> int:
            if e.op == ida_hexrays.cot_ref and e.x is not None and e.x.op == ida_hexrays.cot_var:
                taken.add(e.x.v.idx)
            return 0

    Visitor().apply_to(cfunc.body, None)
    return taken


def _retype_aggregate_lvar(cfunc: cfunc_t, lvar_idx: int, string_ti) -> bool:
    """Both halves land in one 16-byte lvar hex-rays typed as a raw array. The
    size already matches, so an in-memory retype is enough: no IDB write, and it
    takes effect in this very decompilation."""
    lv = cfunc.get_lvars()[lvar_idx]
    if lv.has_user_type or lv.type().get_size() != _STRING_SIZE:
        return False
    return lv.set_lvar_type(string_ti)


def _has_user_lvar_setting(func_ea: int, stkoff: int) -> bool:
    """Whether the IDB already stores an lvar setting for this stack offset.

    Any setting counts, including one this pass wrote on an earlier run:
    re-applying it would be pointless, and overwriting one the user has since
    adjusted would be worse. Leaving it be makes the pass idempotent and keeps
    it from fighting the user.
    """
    lvinf = ida_hexrays.lvar_uservec_t()
    if not ida_hexrays.restore_user_lvar_settings(lvinf, func_ea):
        return False
    for i in range(lvinf.lvvec.size()):
        location = lvinf.lvvec[i].ll.location
        if location.is_stkoff() and location.stkoff() == stkoff:
            return True
    return False


def _retype_stack_slot(cfunc: cfunc_t, lvar_idx: int, string_ti) -> bool:
    """The halves are two separate 8-byte stack lvars. Growing the low one to 16
    bytes means re-running hex-rays' lvar allocator so it absorbs the high one,
    and the only supported way to influence that is a saved lvar setting in the
    IDB. The caller invalidates the cfunc so the next pass picks it up."""
    func_ea = cfunc.entry_ea
    lv = cfunc.get_lvars()[lvar_idx]
    stkoff = lv.get_stkoff()
    if lv.has_user_type or _has_user_lvar_setting(func_ea, stkoff):
        return False

    saved = ida_hexrays.lvar_saved_info_t()
    saved.ll = ida_hexrays.lvar_locator_t()
    saved.ll.location = lv.location
    saved.ll.defea = lv.defea
    saved.type = string_ti
    return ida_hexrays.modify_user_lvar_info(func_ea, ida_hexrays.MLI_TYPE, saved)


def merge_split_swift_strings(cfunc: cfunc_t) -> int:
    """Type the low slot of every split `Swift::String` in `cfunc`.

    Returns how many slots need a re-decompilation to take effect (the stack
    pair case). The single-lvar case applies in place and isn't counted, so the
    caller doesn't invalidate the cfunc for nothing.
    """
    string_ti = tif.from_c_type(_SWIFT_STRING_TYPE_NAME)
    if string_ti is None:
        return 0

    pairs = _find_split_pairs(_collect_slot_writes(cfunc))
    if not pairs:
        return 0

    address_taken = None
    pending = 0
    done: set[tuple[tuple, int]] = set()
    for low, high in pairs:
        key = (low.container, low.offset)
        if key in done:
            continue
        if low.lvar_idx == high.lvar_idx:
            if _retype_aggregate_lvar(cfunc, low.lvar_idx, string_ti):
                done.add(key)
            continue
        if address_taken is None:
            address_taken = _address_taken_lvars(cfunc)
        if low.lvar_idx in address_taken or high.lvar_idx in address_taken:
            continue
        if _retype_stack_slot(cfunc, low.lvar_idx, string_ti):
            done.add(key)
            pending += 1
    return pending
