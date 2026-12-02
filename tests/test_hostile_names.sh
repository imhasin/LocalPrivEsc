#!/bin/sh
# Adversarial test for privchk-linux.sh, no docker and no system changes needed. It plants
# hostile file names and file contents in a throwaway directory under $HOME, then runs the
# checker as the current user. Every planted path sits in the user's own home, which the
# checker scans for keys and history.
#
# Asserts:
#   - names holding $(...) or backticks are never executed
#   - terminal escape sequences (ESC, BEL) from names or contents never reach the output
#   - -j output stays schema-valid JSON when names contain quotes, backslashes and escapes
#   - a private key whose name doesn't start with id_ (root_id_rsa) is still found (bench V12)
#
#   sh tests/test_hostile_names.sh
set -eu
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd "$HERE/.." && pwd)
command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not available"; exit 0; }
LAB=$(mktemp -d "$HOME/.privchk-hostile.XXXXXX")
RUN=$(mktemp -d)
trap 'rm -rf "$LAB" "$RUN"' EXIT INT TERM
fail=0

python3 - "$LAB" <<'PY'
import os, sys
lab = sys.argv[1]
key = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
os.makedirs(os.path.join(lab, "keys"))
names = ["root_id_rsa",
         "id_rsa$(touch PWNED_subst)`touch PWNED_bt`\"q'\\\x1b]0;pwn\x07\x1b[2J",
         "id_rsa_nl\ninj",
         "id_rsa; touch PWNED_semi"]
for n in names:
    with open(os.path.join(lab, "keys", n), "w") as fh:
        fh.write(key)
PY

cd "$RUN"   # any command substitution that did run would drop PWNED_* here
sh "$ROOT/privchk-linux.sh" -j -n >"$RUN/out.json" 2>"$RUN/err.txt" || true
sh "$ROOT/privchk-linux.sh" -n >"$RUN/out.txt" 2>&1 || true

echo "[*] no planted command ran:"
if ls "$RUN"/PWNED_* "$HOME"/PWNED_* "$LAB"/PWNED_* >/dev/null 2>&1; then echo "  FAIL: a file name was executed"; fail=1; else echo "  ok"; fi

echo "[*] no terminal escapes in text or JSON output:"
ESC=$(printf '\033'); BEL=$(printf '\007')
if grep -q "[$ESC$BEL]" "$RUN/out.txt" "$RUN/out.json" "$RUN/err.txt"; then echo "  FAIL: ESC/BEL reached the output"; fail=1; else echo "  ok"; fi

echo "[*] -j output is schema-valid:"
if python3 "$HERE/validate_schema.py" "$RUN/out.json" privchk-linux; then echo "  ok"; else fail=1; fi

echo "[*] key backup with a non-id_ name is found (bench V12):"
if grep -q "Readable private key: $LAB/keys/root_id_rsa" "$RUN/out.txt"; then echo "  ok"; else echo "  FAIL: root_id_rsa not reported"; fail=1; fi

echo "[*] hostile-named key is still reported (escapes stripped):"
if grep -q 'Readable private key: .*id_rsa\$(touch PWNED_subst)' "$RUN/out.txt"; then echo "  ok"; else echo "  FAIL"; fail=1; fi

[ "$fail" -eq 0 ] && echo "PASSED" || { echo "FAILED"; exit 1; }
