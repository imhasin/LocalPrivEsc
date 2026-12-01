#!/bin/sh
# run_tool.sh IMAGE TOOLNAME SCRIPT OUTFILE [args...]  -> runs SCRIPT as 'lowpriv' in a fresh container
# Extra args are passed to the tool as separate argv entries (never re-parsed by a shell).
set -eu
img=$1; name=$2; script=$3; out=$4; shift 4
s=$(date +%s.%N)
docker run --rm -e TERM=xterm -v "$script":/tmp/tool.sh:ro "$img" \
  sh -c 'cd /tmp && exec bash /tmp/tool.sh "$@"' tool "$@" > "$out" 2>/dev/null || true
e=$(date +%s.%N)
printf '%s\t%s\t%.1f\t%s\n' "$img" "$name" "$(echo "$e - $s" | bc)" "$(wc -l < "$out")"
