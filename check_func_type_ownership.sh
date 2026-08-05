#!/usr/bin/env bash
# Regression check: `fix_swift_types` must not overwrite a prototype the analyst
# set by hand. See check_func_type_ownership.py for the cases and the rationale.
#
# Usage:
#     scripts/check_func_type_ownership.sh <binary_or_idb>
#
# Environment:
#     IDAT       path to `idat` / `idat64`. Falls back to $PATH.
#
# Exits non-zero if any case fails.

set -euo pipefail

[[ $# -lt 1 ]] && { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check_func_type_ownership.py"

IDAT_BIN="${IDAT:-$(command -v idat64 || command -v idat || true)}"
[[ -n "$IDAT_BIN" && -x "$IDAT_BIN" ]] || {
    echo "couldn't find idat — set \$IDAT to its absolute path" >&2
    exit 3
}

# Put the working tree ahead of site-packages. IDA imports the plugin during its
# own startup, before any `-S` script can adjust `sys.path`, so without this the
# check exercises whatever release is pip-installed instead of these sources.
export PYTHONPATH="$(cd "$SCRIPT_DIR/.." && pwd)${PYTHONPATH:+:$PYTHONPATH}"

LOG="$(mktemp -t idat_check.XXXXXX)"
trap 'rm -f "$LOG"' EXIT

set +e
"$IDAT_BIN" -A -S"$CHECK" -L"$LOG" "$1" >/dev/null 2>&1
status=$?
set -e

# The check's own lines are tagged `[check]`; idat's progress noise is not.
grep -E '^\[check\]' "$LOG" || cat "$LOG"

exit "$status"
