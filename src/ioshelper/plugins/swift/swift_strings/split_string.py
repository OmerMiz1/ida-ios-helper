"""Reassemble a `Swift::String` that hex-rays split across two 8-byte slots.

`Swift::String` is 16 bytes — `{ _countAndFlagsBits, _object }` — so it travels
in a register *pair* and is stored to memory with a single `STP`… when the
compiler is willing to pair it. It often isn't: whenever the string is one field
of a larger aggregate (a closure capture context, a tuple, a struct literal) the
compiler pairs whatever is cheapest, not whatever belongs together. In
`+[OSACrashReport observedMTECrashWithProcessName:]`:

    STP  X25, X21, [X29,#var_60]   ; queue + string._countAndFlagsBits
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

Merging is a guess, so it is made conservatively: the two writes have to be
neighbours with nothing else touching either slot in between, the slots must not
be handed out by address, and any slot the user has already named or typed is
left alone. A stack slot that a function reuses for something unrelated is the
thing this is guarding against.
"""

__all__ = ["has_unapplied_merge", "merge_split_swift_strings"]

from dataclasses import dataclass
from itertools import pairwise

import ida_hexrays
import idaapi
from ida_hexrays import cexpr_t, cfunc_t
from idahelper import tif

from .swift_string import decode as decode_swift_string

# Member offsets inside `Swift::String`, and the width of one slot.
_OFF_BITS = 0
_OFF_OBJECT = 8
_SLOT_SIZE = 8
_STRING_SIZE = 16

_SWIFT_STRING_TYPE_NAME = "Swift::String"

# Layout discriminators in the top nibble: `_countAndFlagsBits` for a
# pointer-backed string, `_object` for a small immediate one.
_LARGE_STRING_NIBBLE = 0xD
_SMALL_STRING_NIBBLE = 0xE

# How far apart the two halves may be written. A split string comes out of one
# store burst — an `STP` plus the neighbouring `STR` — so its two assignments sit
# within a couple of instructions of each other.
_MAX_HALF_DISTANCE = 0x40

# What a write puts into a slot.
_HALF = "half"  # one half of an identifiable Swift::String
_CONST = "const"  # a constant, possibly half of a string literal
_OPAQUE = "opaque"  # anything else — recorded only so it can break a pair


@dataclass(frozen=True)
class _SlotWrite:
    """One 8-byte write to a slot that could take part in a merge.

    `container` says which writes may legally merge with which: stack lvars all
    share the frame and merge by stack offset, while writes into an array lvar
    merge only with writes into that same lvar. `seq` is the position in
    hex-rays' walk of the body, which is the only ordering that holds when
    synthesized expressions carry no address.
    """

    container: tuple
    offset: int
    lvar_idx: int
    seq: int
    ea: int
    kind: str
    # Identity of the `Swift::String` this half came out of (`_HALF` only).
    source: object = None
    member_off: int = -1
    # The stored constant (`_CONST` only).
    value: int | None = None


def _is_swift_string_type(t) -> bool:
    return t is not None and str(t) == _SWIFT_STRING_TYPE_NAME


def _strip_casts(e: cexpr_t) -> cexpr_t:
    while e is not None and e.op == ida_hexrays.cot_cast:
        e = e.x
    return e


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
    member read, and a local variable currently holding one — hex-rays routinely
    hoists both halves into their own lvars before the store.
    """
    e = _strip_casts(e)
    if e is None:
        return None
    if e.op == ida_hexrays.cot_var:
        return aliases.get(e.v.idx)
    if e.op == ida_hexrays.cot_memref and e.m in (_OFF_BITS, _OFF_OBJECT):
        base = e.x
        if base is None or base.op != ida_hexrays.cot_var or base.v.idx >= cfunc.get_lvars().size():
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
        if not lv.is_stk_var() or lv.width != _SLOT_SIZE:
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
        if elem is None or elem.get_size() != _SLOT_SIZE:
            return None
        return (("lvar", idx), e.y.numval() * _SLOT_SIZE, idx)

    return None


def _collect_slot_writes(cfunc: cfunc_t) -> list[_SlotWrite]:
    """Every 8-byte write in `cfunc` that lands in a slot a merge could involve.

    Writes whose value isn't a string half are recorded too, as `_OPAQUE`: a
    merge is only safe when nothing else wrote either slot in between, and a
    write that isn't recorded can't be seen to intervene.
    """
    writes: list[_SlotWrite] = []
    # lvar index -> (source identity, member offset), for halves hex-rays
    # hoisted into their own variable before storing them.
    aliases: dict[int, tuple] = {}

    class Visitor(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super().__init__(ida_hexrays.CV_FAST)
            self.seq = 0

        def visit_expr(self, e: cexpr_t) -> int:
            self.seq += 1
            if e.op != ida_hexrays.cot_asg:
                return 0
            lhs, rhs = e.x, e.y

            half = _half_source(rhs, cfunc, aliases)

            # Any assignment to a temp invalidates what it used to hold, so the
            # alias table tracks the current value rather than every value the
            # variable ever had.
            if lhs.op == ida_hexrays.cot_var:
                aliases.pop(lhs.v.idx, None)
                if half is not None:
                    aliases[lhs.v.idx] = half

            dest = _write_destination(lhs, cfunc)
            if dest is None:
                return 0
            container, offset, lvar_idx = dest

            if half is not None:
                writes.append(
                    _SlotWrite(container, offset, lvar_idx, self.seq, e.ea, _HALF, source=half[0], member_off=half[1])
                )
            elif rhs.op == ida_hexrays.cot_num:
                # Which member a constant is only becomes clear from its
                # neighbour, so leave the member offset open until pairing.
                writes.append(_SlotWrite(container, offset, lvar_idx, self.seq, e.ea, _CONST, value=rhs.numval()))
            else:
                writes.append(_SlotWrite(container, offset, lvar_idx, self.seq, e.ea, _OPAQUE))
            return 0

    Visitor().apply_to(cfunc.body, None)
    return writes


def _is_string_literal_pair(bits: int, obj: int) -> bool:
    """Whether a constant `(bits, object)` pair really is a string literal.

    Both halves have to agree on one layout — checking either nibble alone would
    let any `0xD…` constant next to any pointer-shaped one through, and both are
    everywhere in an arm64e image. The decoded text then has to be non-empty and
    free of embedded NULs, which rules out a zeroed slot decoding as a run of
    NUL bytes.
    """
    large = (bits >> 60) & 0xF == _LARGE_STRING_NIBBLE
    small = (obj >> 60) & 0xF == _SMALL_STRING_NIBBLE
    if large == small:
        # Neither layout claims the pair, or both do — ambiguous either way.
        return False
    if small and (obj >> 56) & 0xF == 0:
        # A small string of length zero: nothing distinguishes it from padding.
        return False
    decoded = decode_swift_string(bits, obj, escape=False)
    return bool(decoded) and "\x00" not in decoded


def _pair_is_one_string(low: _SlotWrite, high: _SlotWrite) -> bool:
    """Whether these two writes carry the halves of a single `Swift::String`."""
    if low.kind == _HALF and high.kind == _HALF:
        return low.source == high.source and (low.member_off, high.member_off) == (_OFF_BITS, _OFF_OBJECT)
    if low.kind == _CONST and high.kind == _CONST:
        return _is_string_literal_pair(low.value, high.value)
    return False


def _find_split_pairs(writes: list[_SlotWrite]) -> list[tuple[_SlotWrite, _SlotWrite]]:
    """Pair up writes that together form one `Swift::String`.

    Writes to a candidate slot pair are put back into program order and only
    immediate neighbours are considered, so anything else writing either slot in
    between breaks the pair. That is what keeps a stack slot the function reuses
    for something unrelated from producing a phantom string.
    """
    slots: dict[tuple[tuple, int], list[_SlotWrite]] = {}
    for w in writes:
        slots.setdefault((w.container, w.offset), []).append(w)

    pairs: list[tuple[_SlotWrite, _SlotWrite]] = []
    for (container, offset), low_writes in slots.items():
        high_writes = slots.get((container, offset + _SLOT_SIZE))
        if not high_writes:
            continue

        ordered = sorted(
            [(w, True) for w in low_writes] + [(w, False) for w in high_writes],
            key=lambda item: item[0].seq,
        )
        for (first, first_is_low), (second, second_is_low) in pairwise(ordered):
            if first_is_low == second_is_low:
                continue
            if not _within_one_store_burst(first, second):
                continue
            low, high = (first, second) if first_is_low else (second, first)
            if _pair_is_one_string(low, high):
                pairs.append((low, high))
    return pairs


def _within_one_store_burst(first: _SlotWrite, second: _SlotWrite) -> bool:
    """Whether two writes plausibly come from the same store sequence.

    Hex-rays leaves `BADADDR` on expressions it synthesized rather than lifted;
    there is no address to compare then, and adjacency in program order is all
    the evidence there is.
    """
    if idaapi.BADADDR in (first.ea, second.ea):
        return True
    return abs(second.ea - first.ea) <= _MAX_HALF_DISTANCE


def _address_taken_lvars(cfunc: cfunc_t) -> set[int]:
    """Indices of lvars the function takes the address of.

    A slot handed out by address is a buffer something else already reads
    through a layout of its own — an out-parameter, a byref capture — and writes
    through that pointer are invisible to this pass. Merging two of those is a
    guess made on incomplete information, so it isn't made.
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


def _is_user_owned(lv) -> bool:
    """Whether the user has already said something about this variable."""
    return lv.has_user_type or lv.has_user_name or bool(lv.cmt)


def _retype_aggregate_lvar(cfunc: cfunc_t, lvar_idx: int, string_ti) -> bool:
    """Both halves land in one 16-byte lvar hex-rays typed as a raw array. The
    size already matches, so an in-memory retype is enough: no IDB write, and it
    takes effect in this very decompilation.

    No address-taken check here — unlike the stack-pair case this doesn't move
    anything, it just names the 16 bytes that were already one variable.
    """
    lv = cfunc.get_lvars()[lvar_idx]
    if _is_user_owned(lv) or lv.type().get_size() != _STRING_SIZE or not lv.accepts_type(string_ti):
        return False
    if not lv.set_lvar_type(string_ti, True):
        return False
    # Otherwise type derivation is free to undo this before CMAT_FINAL, and this
    # path deliberately doesn't ask for another decompilation.
    lv.set_user_type()
    return True


def _saved_stack_offsets(func_ea: int, string_only: bool = False) -> set[int]:
    """Stack offsets the IDB already stores an lvar setting for.

    For deciding whether to touch a slot, any setting counts — including one
    this pass wrote on an earlier run. Re-applying it would be pointless, and
    overwriting one the user has since adjusted would be worse; leaving them be
    makes the pass idempotent and keeps it from fighting the user. Pass
    `string_only` to narrow it to the `Swift::String` settings this pass writes.
    """
    lvinf = ida_hexrays.lvar_uservec_t()
    if not ida_hexrays.restore_user_lvar_settings(lvinf, func_ea):
        return set()
    # Saved offsets are recorded in IDA's frame terms and `lvar_t.get_stkoff()`
    # reports hex-rays' own; `stkoff_delta` converts between them, and is 0
    # unless something resized the frame. Report both readings — over-reporting
    # only makes the caller skip a slot, which is the safe direction.
    delta = lvinf.stkoff_delta
    saved = set()
    for i in range(lvinf.lvvec.size()):
        info = lvinf.lvvec[i]
        if not info.ll.location.is_stkoff():
            continue
        if string_only and not _is_swift_string_type(info.type):
            continue
        saved.add(info.ll.location.stkoff())
        saved.add(info.ll.location.stkoff() + delta)
    return saved


def _retype_stack_slot(cfunc: cfunc_t, low_idx: int, high_idx: int, string_ti) -> bool:
    """The halves are two separate 8-byte stack lvars. Growing the low one to 16
    bytes means re-running hex-rays' lvar allocator so it absorbs the high one,
    and the only supported way to influence that is a saved lvar setting in the
    IDB. The caller invalidates the cfunc so the next pass picks it up.

    The high slot is about to stop existing, so anything the user attached to it
    would be lost — its settings are checked as carefully as the low one's.
    """
    func_ea = cfunc.entry_ea
    lvars = cfunc.get_lvars()
    low, high = lvars[low_idx], lvars[high_idx]
    if _is_user_owned(low) or _is_user_owned(high) or not low.accepts_type(string_ti):
        return False
    saved = _saved_stack_offsets(func_ea)
    if low.get_stkoff() in saved or high.get_stkoff() in saved:
        return False

    info = ida_hexrays.lvar_saved_info_t()
    info.ll = low  # `lvar_t` is a `lvar_locator_t`: keeps location and defea
    info.type = string_ti
    info.size = _STRING_SIZE
    ida_hexrays.modify_user_lvar_info(func_ea, ida_hexrays.MLI_TYPE, info)
    # `modify_user_lvar_info` only reports whether the flags were valid, so
    # confirm the setting actually landed before promising a re-decompilation.
    return low.get_stkoff() in _saved_stack_offsets(func_ea)


def has_unapplied_merge(cfunc: cfunc_t) -> bool:
    """Whether this cfunc predates a merge that is already saved in the IDB.

    A saved `Swift::String` setting whose slot still shows up as an 8-byte lvar
    means the lvar allocator hasn't seen it yet, so the cfunc is out of date.
    Deriving this from the IDB and the cfunc in hand keeps it correct however
    many decompilations happened in between.
    """
    saved = _saved_stack_offsets(cfunc.entry_ea, string_only=True)
    if not saved:
        return False
    lvars = cfunc.get_lvars()
    return any(
        lvars[i].is_stk_var() and lvars[i].width == _SLOT_SIZE and lvars[i].get_stkoff() in saved
        for i in range(lvars.size())
    )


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

    address_taken = _address_taken_lvars(cfunc)
    pending = 0
    # Offsets already spoken for. A merge claims 16 bytes, so the slot above and
    # the slot below it can no longer be the low half of another pair — two
    # overlapping 16-byte types on the same frame bytes is not something
    # hex-rays can resolve.
    claimed: set[tuple[tuple, int]] = set()

    for low, high in pairs:
        if (low.container, low.offset) in claimed or (high.container, high.offset) in claimed:
            continue
        if not _apply_merge(cfunc, low, high, string_ti, address_taken):
            continue
        for delta in (-_SLOT_SIZE, 0, _SLOT_SIZE):
            claimed.add((low.container, low.offset + delta))
        if low.lvar_idx != high.lvar_idx:
            pending += 1
    return pending


def _apply_merge(cfunc: cfunc_t, low: _SlotWrite, high: _SlotWrite, string_ti, address_taken: set[int]) -> bool:
    """Type the slot(s) this pair occupies as `Swift::String`."""
    if low.lvar_idx == high.lvar_idx:
        return _retype_aggregate_lvar(cfunc, low.lvar_idx, string_ti)
    if low.lvar_idx in address_taken or high.lvar_idx in address_taken:
        return False
    return _retype_stack_slot(cfunc, low.lvar_idx, high.lvar_idx, string_ti)
