#!/bin/sh
# run_lab.sh IMAGE OUTDIR LINPEAS_PATH : start the lab (root init), run linPEAS and privchk as lowpriv
set -eu
img=$1; out=$2; lp=$3; repo=$(cd "$(dirname "$0")/../.." && pwd); tag=${img#*:}
mkdir -p "$out"
cid=$(docker run -d --rm -e TERM=xterm -v "$lp":/tmp/linpeas.sh:ro -v "$repo/privchk-linux.sh":/tmp/privchk.sh:ro "$img")
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
sleep 5
docker exec -u lowpriv -w /tmp "$cid" bash /tmp/privchk.sh -n > "$out/privchk.$tag.txt" 2>/dev/null || true
docker exec -u lowpriv -w /tmp "$cid" bash /tmp/linpeas.sh > "$out/linpeas.$tag.txt" 2>/dev/null || true
wc -l "$out/privchk.$tag.txt" "$out/linpeas.$tag.txt"
