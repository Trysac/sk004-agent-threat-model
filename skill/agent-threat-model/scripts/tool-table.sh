#!/bin/sh
# Print one row per tool from a model: name, access, approval, credential.
# Usage: tool-table.sh <model.yaml>. Reads the canonical layout only.
set -eu
[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: tool-table.sh <model.yaml>" >&2; exit 2; }
LC_ALL=C awk '
function val(s) { sub(/^[^:]*:[ ]*/, "", s); gsub(/[ ]*$/, "", s); return s }
function flush() { if (name != "") printf "| %s | %s | %s | %s |\n", name, acc, apr, cred; name = ""; acc = "-"; apr = "-"; cred = "-" }
BEGIN { print "| Tool | Access | Approval | Credential |"; print "|---|---|---|---|"; acc = "-"; apr = "-"; cred = "-" }
/^tools:/ { in_tools = 1; next }
/^[a-z]/ { if (in_tools) { flush(); in_tools = 0 } }
in_tools && /^  - name:/ { flush(); name = val($0); next }
in_tools && /^    access:/ { acc = val($0); next }
in_tools && /^    approval:/ { apr = val($0); next }
in_tools && /^    credential:/ { cred = val($0); next }
END { flush() }
' "$1"
