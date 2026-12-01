#!/bin/sh
# run_tool.sh IMAGE TOOLNAME SCRIPT OUTFILE [args...]  -> runs SCRIPT as 'lowpriv' in a fresh container
img=$1; name=$2; script=$3; out=$4; shift 4
s=$(date +%s.%N)
docker run --rm -e TERM=xterm -v "$script":/tmp/tool.sh:ro "$img" sh -c "cd /tmp && bash /tmp/tool.sh $*" > "$out" 2>/dev/null
e=$(date +%s.%N)
printf '%s\t%s\t%.1f\t%s\n' "$img" "$name" "$(echo "$e - $s" | bc)" "$(wc -l < "$out")"
