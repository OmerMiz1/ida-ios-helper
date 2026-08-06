# IDA test harness — function-type ownership work

Scripts used to verify the `bugfix/preserve-user-func-prototypes` branch of
`ida-ios-helper` against a real IDA 9.4. **This branch is not part of the plugin
and must never be merged** — it exists so the harness can be moved between
machines.

---

## The work these scripts verify

Two branches, both against `yoavst/ida-ios-helper`:

| Branch | SHA | State |
|---|---|---|
| `bugfix/preserve-user-func-prototypes` ("A") | `e2f0c50` | squashed to one commit, force-pushed to the fork |
| `feature/prefer-native-swift-throws-abi` ("B") | `dbf94f3` | on the *pre-squash* A, **needs rebasing onto `e2f0c50`** |

**A** stops the plugin overwriting function types the user defined. It
records every type it writes in a netnode (`$ ioshelper.func_type_ownership`)
and checks that record before writing again. New file
`swift_types/func_type_ownership.py`; `may_apply()` is the whole decision.

**B** makes the plugin emit IDA 9.4's native `__swiftcall __swiftthrows` instead
of the pre-9.4 `__usercall __spoils<X21>` downgrade. B contains A.

PR order: A against `master`, then B against A; retarget B to `master` after A
merges.

---

## Setup on a new machine

1. **IDA 9.4.** `idat` is at
   `/Applications/IDA Professional 9.4.app/Contents/MacOS/idat` (no `idat64` on
   macOS, and it is not on `$PATH` — export `$IDAT`).
2. **An editable install** of the repo, so IDA imports the working tree rather
   than a released copy. Check with the snippet in *Traps* below before trusting
   any result.
3. **A test binary.** `/System/Library/CoreServices/ReportCrash` exists on macOS
   and imports ~74 `FUNCTIONS_SIGNATURES` symbols including
   `OS_dispatch_queue.sync<A>(execute:)`. It is **universal** — take the arm64e
   slice or every ARM64-specific pass is skipped:

   ```bash
   lipo -thin arm64e /System/Library/CoreServices/ReportCrash -output /tmp/rc-arm64e
   ```

   Work on a copy outside any repo; `idat` drops `.i64/.id0/.id1/.nam/.til` next
   to the binary.

---

## Running the checks

```bash
export IDAT="/Applications/IDA Professional 9.4.app/Contents/MacOS/idat"
export PYTHONPATH=/path/to/ida-ios-helper/src      # the checkout under test
BIN=/tmp/rc-arm64e

# always start from a clean database - netnodes persist inside the IDB
rm -f "$BIN".{i64,id0,id1,id2,nam,til}

# 1. does the branch change any prototype vs master?  expect 0 of 74
DUMP_OUT=/tmp/types.json "$IDAT" -A -S dump_types.py -L/tmp/l "$BIN"
#    compare against types_master.json in this directory

# 2. the regression proper: a user-defined prototype survives a second run
bash check_func_type_ownership.sh "$BIN"

# 3. does the plugin lock itself out of its own functions?
"$IDAT" -A -Scheck_no_selflockout.py -L/tmp/l "$BIN"

# 4. are the recorded types still accurate when a run ends?
"$IDAT" -A -Scheck_snapshots_fresh.py -L/tmp/l "$BIN"

# 5. a run that died partway must start over, not lock itself out
"$IDAT" -A -Scheck_partial_run_recovery.py -L/tmp/l "$BIN"

# 6. THE IMPORTANT ONE - real plugin load, hooks live, save + reopen
EA=0x100002efc STEP=set "$IDAT" -A -Sreal_load.py -L/tmp/l "$BIN"
EA=0x100002efc STEP=get "$IDAT" -A -Sreal_load.py -L/tmp/l "$BIN".i64
```

Expected on A: 0 of 74 differ, every check PASS, class-call coverage 68 (same as
master).

---

## Traps that will cost you hours

**1. The plugin does not load under headless `idat`.** It defers to
`UI_Hooks.ready_to_run()`, which never fires without a GUI:

```python
class UIHooks(UI_Hooks):
    def ready_to_run(self):
        perform_load()
if defer_load:
    self._startup_hooks.hook()
```

So a script that merely calls `fix_swift_types()` tests *that function only* —
the startup sequence and all three hex-rays hooks are invisible to it. Two real
bugs hid behind this. `real_load.py` forces the load; use it for anything that
matters, and check its `loaded=True mounted=True` line.

**2. Confirm which copy of the plugin is loaded.** An editable install and
`PYTHONPATH` can point at different checkouts, and you will silently test the
wrong branch:

```python
import ioshelper.plugins.swift.swift_types.swift_types as m; print(m.__file__)
```

A `__swiftthrows` prototype in the output means you are on **B**, not A.

**3. Always control your tests.** Run master too. If master passes as well, your
test is not exercising anything.

**4. `idat -L` logs append** across runs. Use a fresh `mktemp` per invocation or
you will read stale output.

**5. Netnodes live inside the IDB.** Delete the database between runs or the
previous run's state leaks into the next.

**6. `ida_loader.save_database(None, 0)`** — passing `""` returns False and the
write is silently lost. `idc.qexit()` does **not** save.

**7. `ida_netnode.netnode.exist(name)`** is the existence test.
`netnode(name).index()` is not, and `netnode(name, 0, True)` creates one.

---

## Files

| File | What it does |
|---|---|
| `real_load.py` | Forces the deferred plugin load so hooks are live, then set/read a type across a save+reopen. **Start here.** |
| `check_func_type_ownership.{py,sh}` | Two cases: a user-defined prototype survives; an untyped function still gets typed. Runs on master too (prints "running against unfixed code") so it can prove it detects the bug. |
| `check_no_selflockout.py` | After a full run, is the plugin still allowed to touch its own signature functions? |
| `check_snapshots_fresh.py` | Invariant: every recorded type still matches what is stored when the run ends. Catches later passes clobbering earlier ones. |
| `check_partial_run_recovery.py` | Simulates a run that died partway (records, no marker) and checks the next run re-adopts every address instead of locking itself out. Regression test for the removed saved-records inference. |
| `migrate_func_type_ownership.py` | One-off: copies records from the old netnode key to the new one. Verified against a control. |
| `whats_running.py` | Run in the IDA GUI with the cursor on a function: reports which module is loaded, store contents, and the `may_apply` verdict for that function. |
| `once_param.py` | Marks `swift_once`'s 3rd parameter `__unused` and checks it across a reopen. |
| `dump_types.py` / `types_master.json` | Dumps every resolving `FUNCTIONS_SIGNATURES` prototype; the JSON is master's baseline for diffing. |
| `count_classcall.py` | Counts functions carrying `__swiftself`/`__swiftClassCall` — guards against a check that blocks too much. |
| `repro_unused.py`, `repro_once.py`, `repro_user.py` | Targeted reproductions. |

---

## Open decisions

**Whether to gate the closure-body writes in `prolog_rewrite.py`** —
`_apply_captures_arg_to_body` (`:738`, `:757`) and `:822`. Same bug class as A:
they append `captures@<X20>` and force `CM_CC_SPECIAL` over whatever is stored,
with only an "already has an X20 arg" idempotency check, not an ownership one.
Neither ReportCrash reaches them, so there is no demonstrated need.
Recommendation was to leave them out of A and note them in the PR text. If they
do go in, they need **both** a `may_apply` gate and a `record()` after a
successful write, or closure bodies get locked out.

**Whether to push B.** Ready and rebased, deliberately held back.

---

## Parked finding — not our bug

IDA's own `plugins/swift.dylib` re-derives function types from Swift mangled
names on **every database load** and overwrites hand edits. Proven with
ioshelper completely absent (clean `$HOME`, no plugins directory, `sys.modules`
asserted free of `ioshelper`). The log line is:

```
SWIFT: known-runtime-symbols: applied 195 new (195 total), ...
```

Setting all five `SWIFT_*` registry options to `0` does **not** stop it — that
pass is not gated by any exposed option. The working fix is to rename the
function off its mangled symbol (`N` in IDA), after which the pass no longer
matches it and the type sticks. Verified on `swift_once`. Worth reporting to
Hex-Rays; a user's definite type should not lose to an automatic pass.

Do not spend time trying to fix this inside the plugin unless asked — the user
has decided to live with it.

---

## Working with this user

- **Plain language.** Say "the user", not "the analyst". Avoid words like
  "provenance". This applies to comments and docstrings as much as to chat.
- **Minimal diffs.** Do not add code whose necessity you cannot demonstrate. If
  you cannot trigger the failure a guard prevents, say so plainly and let them
  decide rather than shipping it quietly.
- **Measure, don't infer.** Several confident claims in this work turned out to
  be wrong — including one in the previous session's handoff that said a
  mechanism was "verified redundant" when it was load-bearing. Run the control.
