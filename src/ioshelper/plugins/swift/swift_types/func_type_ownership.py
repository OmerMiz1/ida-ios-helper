"""Keep track of which function types this plugin wrote, so a later run can tell
its own past output apart from a type the user typed by hand.

The plugin writes types with `TINFO_DEFINITE`, which is also how IDA stores a
type a person typed. Once saved, the two look identical — so the unconditional
re-apply in `fix_swift_types` destroyed hand-written types every time the
database was opened, as long as the Swift mangled symbol still resolved. This,
typed by hand:

    Swift::Void* __swiftcall __swiftthrows OS_dispatch_queue_sync_A__execute__(...)

went back to the `_QWORD *` version from `FUNCTIONS_SIGNATURES` on every open.

So before writing anything we ask whether the type already there is ours to
replace, cheapest question first:

1. We have never written to this database → write, and save a copy of everything
   we write. Nothing here can be the user's work yet.
2. No type stored at this address → nothing to lose, write.
3. Stored type matches the copy we saved last time → still ours, write. This is
   also how a newer build rolls out a changed signature.
4. Stored type is what we are about to write anyway → ours from a build that
   predated this bookkeeping. Adopt it and write.

Anything else is the user's, and we leave it alone.
"""

__all__ = ["begin_pass", "mark_claimed", "may_apply", "record", "reset"]

import re

import ida_nalt
import ida_netnode
import ida_typeinf
import idc

# Databases are keyed on this exact string. Changing it makes every existing one
# look untouched, so the next run would overwrite the types their users typed by
# hand. If it ever has to change again, ship a migration that copies the old node
# across first.
_NETNODE = "$ ioshelper.func_type_ownership"

# Hash key, not a supval index — supvals are keyed by EA and this must not collide.
_CLAIM_KEY = "claimed"
_CLAIMED = 1

# Argument locations (`@<X0>`, `@<X8>`) are filled in by IDA when it stores a
# type and are absent from the declarations we hand to `SetType`, so they have to
# come out before comparing a declaration against a stored type.
_ARGLOC_PAT = re.compile(r"@<[^>]*>")
_WS_PAT = re.compile(r"\s+")


def _node() -> ida_netnode.netnode:
    """Open our store in this IDB, creating it if there isn't one yet."""
    return ida_netnode.netnode(_NETNODE, 0, True)


def _norm(decl: str | None) -> str:
    """Comparison form: no whitespace, no argument locations. Both are cosmetic
    and neither should read as a human edit."""
    return _WS_PAT.sub("", _ARGLOC_PAT.sub("", decl or ""))


def _is_claimed() -> bool:
    """True if this plugin has already written types to this database.

    Two ways to qualify. The marker is the normal one. The second covers a
    database the *previous* build already wrote to: those carry saved copies but no
    marker, and reading them as untouched would overwrite the prototypes the user
    typed by hand in them — the exact bug this module exists to stop.
    """
    node = _node()
    # An absent key reads back as 0 (or BADNODE), never as _CLAIMED.
    if node.hashval_long(_CLAIM_KEY) == _CLAIMED:
        return True
    return node.supfirst() != ida_netnode.BADNODE


# Answered once per run by `begin_pass`. None means no run is in progress.
_was_claimed: bool | None = None


def begin_pass() -> None:
    """Work out whether we have written to this database before, before we change it.

    `may_apply` needs an answer that stays put for the whole run. Asking the
    database directly does not: the first type we save makes it look claimed to
    every later question in the same run, so only the first function would get
    applied and the rest would be treated as the user's.
    """
    global _was_claimed
    _was_claimed = _is_claimed()


def mark_claimed() -> None:
    """Note that we have now written to this database.

    Call at the end of `fix_swift_types`, once every type it meant to write is in
    place and copied. Deliberately not called on a half-finished run: if the run
    dies partway, the next one starts fresh rather than treating whatever it
    managed to write as final.

    This also flips the in-memory answer, and that part is load-bearing. The
    hex-rays hooks call `may_apply` long after the run has finished, in the same
    session. Without this they would keep seeing the "never been here" answer that
    was true when the run *started*, and wave through every write for the rest of
    the session — including over a type the user typed a moment ago.
    """
    global _was_claimed
    _node().hashset_idx(_CLAIM_KEY, _CLAIMED)
    _was_claimed = True


def _would_produce(ea: int, decl: str) -> bool:
    """True if the type stored at `ea` is what `decl` renders to.

    Both sides go through `tinfo_t.dstr()` so the comparison is between two IDA
    renderings rather than between a source declaration and a rendering.
    """
    want = ida_typeinf.tinfo_t()
    text = decl if decl.rstrip().endswith(";") else f"{decl};"
    if ida_typeinf.parse_decl(want, None, text, ida_typeinf.PT_SIL) is None:
        return False

    have = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(have, ea):
        return False

    return _norm(want.dstr()) == _norm(have.dstr())


def may_apply(ea: int, expected_decl: str | None = None) -> bool:
    """True if the plugin may write a prototype at `ea`.

    `expected_decl` is what we are about to write. Passing it lets us adopt a
    type an older build already wrote instead of refusing to touch it; leaving it
    out means we rely on the saved copies alone.
    """
    if _was_claimed is False:
        # First run on this database: whatever is here came from IDA, not from the
        # user, so there is nothing to protect yet. `None` means we are being
        # called outside a run and cannot tell — fall through and play it safe.
        return True

    current = idc.get_type(ea)
    if current is None:
        # Also the case for a prototype hex-rays merely *guessed*, which was
        # never written to the IDB and is fine to overwrite.
        return True

    recorded = _node().supstr(ea)
    if recorded and _norm(current) == _norm(recorded):
        return True

    return expected_decl is not None and _would_produce(ea, expected_decl)


def record(ea: int) -> None:
    """Save a copy of the type now stored at `ea`, marking it as ours.

    Call after a successful write. A later pass that changes the same type saves
    its own copy, so what we keep always matches what the run finished with.
    """
    current = idc.get_type(ea)
    if current is not None:
        _node().supset(ea, current)


def reset() -> None:
    """Forget everything we know about this database.

    The way out when the plugin has wrongly decided a type is the user's and
    stopped touching it — upgrading IDA can change how a stored type is printed,
    which reads as an edit. Clearing this makes the next run adopt whatever it
    finds and start over.
    """
    _node().kill()
