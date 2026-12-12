#!/bin/sh
# Reproduce the privchk-linux benchmark end to end. Needs: docker, curl, python3, bc.
#   sh bench/run_bench.sh            (from the repo root)
# Third-party tools are fetched at the versions benchmarked and checked against pinned SHA-256s.
# A newer upstream build changes the hash: re-pin deliberately (THIRDPARTY_NOVERIFY=1) and say so.
set -eu
cd "$(dirname "$0")"
REPO=$(cd .. && pwd); TP=$(pwd)/thirdparty; mkdir -p "$TP" raw
fetch() { # name url sha256
  [ -f "$TP/$1" ] || curl -fsSL -o "$TP/$1" "$2"
  if [ "${THIRDPARTY_NOVERIFY:-0}" != 1 ]; then echo "$3  $TP/$1" | sha256sum -c - >/dev/null || { echo "hash mismatch: $1 (upstream changed?)" >&2; exit 1; }; fi
}
fetch linpeas.sh https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh 558ee01c7315cf0cc58c063ee0f02da411d6702d57c7ca6d21bdcc4b150db3bc
fetch LinEnum.sh https://raw.githubusercontent.com/rebootuser/LinEnum/master/LinEnum.sh bdefadb0a866f3e289711afccb46fa2fa1081ccfa3e89c22fdddbd57e48dda5b
fetch lse.sh https://raw.githubusercontent.com/diego-treitos/linux-smart-enumeration/master/lse.sh a0c526f560189c81bc66303b81e828edabc68deed7e7bd28aed55a792c6d25c3

docker build -q -t privlab:seeded --build-arg VECTORS=1 lab >/dev/null
docker build -q -t privlab:clean  --build-arg VECTORS=0 lab >/dev/null
: > timings.tsv
for img in seeded clean; do
  ./run_tool.sh privlab:$img privchk "$REPO/privchk-linux.sh" raw/privchk.$img.txt -n >> timings.tsv
  ./run_tool.sh privlab:$img linpeas "$TP/linpeas.sh"        raw/linpeas.$img.txt    >> timings.tsv
  ./run_tool.sh privlab:$img linenum "$TP/LinEnum.sh"        raw/linenum.$img.txt    >> timings.tsv
  ./run_tool.sh privlab:$img lse     "$TP/lse.sh"            raw/lse.$img.txt -i     >> timings.tsv
done
python3 score.py raw timings.tsv > results.json
echo "wrote bench/results.json"
