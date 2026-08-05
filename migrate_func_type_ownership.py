"""One-off: move this database's saved function-type records to the new name.

The module that tracks which function types the plugin wrote was renamed from
`type_provenance` to `func_type_ownership`, and its netnode key changed with it:

    old:  $ ioshelper.func_type_provenance
    new:  $ ioshelper.func_type_ownership

Databases written by the older build store their records under the old key. The
new build doesn't look there, so it reads the database as one it has never
touched — and on its first run it writes its whole signature table over the top,
including any function type you set by hand.

This copies the records across so that doesn't happen. Standalone: imports only
`ida_netnode`, so it does not need the plugin installed or importable.

WHEN TO RUN IT

Run it BEFORE you first open the database with the new build, because the plugin
runs at startup and by then the overwrite has already happened. In practice:

    1. open the database on the OLD build (or with the plugin disabled)
    2. run this script
    3. close, switch to the new build, reopen

Running it afterwards is not useless — it still restores the records — but a type
you had typed by hand may already have been overwritten once, and you would need
to retype it.

HOW TO RUN IT

In IDA:  File > Script file...   (or Alt+F7, or paste into the Python console:
         exec(open("migrate_func_type_ownership.py").read())

Headless:
         idat -A -Smigrate_func_type_ownership.py -Lmig.log <database.i64>

Safe to run more than once. Records already under the new key are left as they
are — they are newer than anything the old key holds. The old node is left in
place; nothing reads it after this, and keeping it means you can re-run.
"""

import ida_loader
import ida_netnode

OLD = "$ ioshelper.func_type_provenance"
NEW = "$ ioshelper.func_type_ownership"
CLAIM_KEY = "claimed"
CLAIMED = 1


def migrate() -> int:
    """Copy records from the old key to the new one. Returns the number copied."""
    # `netnode.exist(name)` is the existence test. Constructing a netnode with
    # do_create=True would make one on the spot, which is not what we want here.
    if not ida_netnode.netnode.exist(OLD):
        print(f"[migrate] nothing to do — this database has no '{OLD}'")
        return 0

    old = ida_netnode.netnode(OLD, 0, False)
    new = ida_netnode.netnode(NEW, 0, True)

    copied = kept = 0
    ea = old.supfirst()
    while ea != ida_netnode.BADNODE:
        saved = old.supstr(ea)
        if saved:
            if new.supstr(ea) is not None:
                # The new build already recorded this address; its copy is the
                # current one, so don't overwrite it with the older record.
                kept += 1
            else:
                new.supset(ea, saved)
                copied += 1
        ea = old.supnext(ea)

    # Mark the database as one we have written to. `_is_claimed()` also infers
    # this from the records themselves, so this is belt-and-braces — it matters
    # only if the old node held the marker but no records.
    new.hashset_idx(CLAIM_KEY, CLAIMED)

    total = copied + kept
    print(f"[migrate] {total} record(s) found under the old key")
    print(f"[migrate]   copied across : {copied}")
    if kept:
        print(f"[migrate]   already newer : {kept} (left alone)")
    print(f"[migrate] marked '{NEW}' as written-to")

    # Netnode writes only reach disk when the database is saved, and a headless
    # `idat -S` run exits without saving. Save here so the migration sticks either
    # way; in the GUI this is the same as File > Save.
    if ida_loader.save_database(None, 0):
        print("[migrate] database saved")
    else:
        print("[migrate] WARNING: could not save — save manually or the copy is lost")

    print("[migrate] done — the plugin will now leave your hand-typed types alone")
    return copied


if __name__ == "__main__":
    migrate()
