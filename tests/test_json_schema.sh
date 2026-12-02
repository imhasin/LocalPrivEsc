#!/bin/sh
# No-docker schema check for the -j/--json and -r/--report flags: runs privchk-linux.sh against
# THIS host (whatever it is) and validates the -j output against the shared imhasin finding
# schema with validate_schema.py, and sanity-checks the -r Markdown output. Complements the
# seeded-lab checks in run_integration.sh (needs docker); this one doesn't, so it also runs in
# environments without a docker daemon available.
#   sh tests/test_json_schema.sh
set -eu
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd "$HERE/.." && pwd)
fail=0

command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not available (test-only dependency, not required by the scripts themselves)"; exit 0; }

echo "[*] privchk-linux.sh -j produces schema-valid JSON on a plain run:"
if OUT=$(sh "$ROOT/privchk-linux.sh" -j -n 2>/tmp/privchk_json_test.err); then
  if printf '%s\n' "$OUT" | python3 "$HERE/validate_schema.py" - privchk-linux; then
    echo "  ok"
  else
    echo "  FAIL: schema validation failed"; fail=1
  fi
else
  echo "  FAIL: privchk-linux.sh -j exited non-zero"; cat /tmp/privchk_json_test.err >&2; fail=1
fi
rm -f /tmp/privchk_json_test.err

echo "[*] privchk-linux.sh -j output has no stray non-JSON lines on stdout:"
# section/banner lines go to stderr (checked above is combined 2>&1 only for the error path) -
# re-run capturing stdout alone and confirm it parses as exactly one JSON document, nothing else
if sh "$ROOT/privchk-linux.sh" -j -n 2>/dev/null | python3 -c "import json,sys; json.load(sys.stdin)" >/dev/null 2>&1; then
  echo "  ok   stdout is pure JSON"
else
  echo "  FAIL unexpected: stdout is not pure JSON"; fail=1
fi

echo "[*] --json long-opt form behaves the same as -j:"
A=$(sh "$ROOT/privchk-linux.sh" -j -n 2>/dev/null)
B=$(sh "$ROOT/privchk-linux.sh" --json -n 2>/dev/null)
# both are valid JSON (content may differ slightly run-to-run, e.g. timestamps/transient files)
if printf '%s' "$A" | python3 -c "import json,sys; json.load(sys.stdin)" >/dev/null 2>&1 && \
   printf '%s' "$B" | python3 -c "import json,sys; json.load(sys.stdin)" >/dev/null 2>&1; then
  echo "  ok"
else
  echo "  FAIL: -j/--json output is not both valid JSON"; fail=1
fi

echo "[*] privchk-linux.sh -r produces a Markdown report with a top-level heading:"
OUT=$(sh "$ROOT/privchk-linux.sh" -r -n 2>/dev/null)
if printf '%s\n' "$OUT" | grep -q '^# privchk-linux findings'; then
  echo "  ok"
else
  echo "  FAIL: no '# privchk-linux findings' heading found"; fail=1
fi

echo "[*] -j and -o together: file on disk matches stdout and is saved 0600:"
TMPOUT=$(mktemp)
sh "$ROOT/privchk-linux.sh" -j -n -o "$TMPOUT" > "$TMPOUT.stdout" 2>/dev/null
if diff -q "$TMPOUT" "$TMPOUT.stdout" >/dev/null && python3 "$HERE/validate_schema.py" "$TMPOUT" privchk-linux >/dev/null; then
  MODE=$(stat -c '%a' "$TMPOUT" 2>/dev/null || stat -f '%Lp' "$TMPOUT" 2>/dev/null || echo '?')
  if [ "$MODE" = "600" ]; then echo "  ok   file matches stdout, schema-valid, mode 0600"; else echo "  FAIL: mode=$MODE"; fail=1; fi
else
  echo "  FAIL: -o file doesn't match stdout or isn't schema-valid JSON"; fail=1
fi
rm -f "$TMPOUT" "$TMPOUT.stdout"

echo
if [ "$fail" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
