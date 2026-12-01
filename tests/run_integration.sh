#!/bin/sh
# End-to-end test for privchk-linux.sh against the misconfigured box in tests/Dockerfile.
# Runs the checker as an unprivileged user and asserts the planted vectors are reported
# and the masked-unit (/dev/null) false positives are NOT. Needs docker.
#   sh tests/run_integration.sh
set -eu
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd "$HERE/.." && pwd)
IMG=privchk-lab
CNT=privchk-lab-$$
fail=0

echo "[*] building lab image..."
docker build -q -t "$IMG" "$HERE" >/dev/null
docker rm -f "$CNT" >/dev/null 2>&1 || true
docker run -d --name "$CNT" "$IMG" >/dev/null
trap 'docker rm -f "$CNT" >/dev/null 2>&1 || true' EXIT
docker cp "$ROOT/privchk-linux.sh" "$CNT:/tmp/privchk-linux.sh"

OUT=$(docker exec -u neel "$CNT" sh /tmp/privchk-linux.sh -n 2>&1)

check()   { if printf '%s' "$OUT" | grep -qiE "$1"; then echo "  ok   present: $2"; else echo "  FAIL missing: $2"; fail=1; fi; }
absent()  { if printf '%s' "$OUT" | grep -qiE "$1"; then echo "  FAIL unexpected: $2"; fail=1; else echo "  ok   absent: $2"; fi; }

echo "[*] planted vectors must be reported:"
check 'nopasswd: /usr/bin/find is a GTFOBins'        "sudo NOPASSWD find (GTFOBins)"
check 'nopasswd: /usr/bin/vim is a GTFOBins'         "sudo NOPASSWD vim (GTFOBins)"
check 'SUID /usr/bin/find .* is a GTFOBins'          "SUID find"
check 'cap_setuid=ep on GTFOBins binary /usr/bin/python' "cap_setuid python"
check '/etc/passwd is WRITABLE'                      "writable /etc/passwd"
check 'Cron .*/opt/backup.sh which YOU can write'    "writable root cron script"
check 'Inside a Docker container'                    "container detection"
check 'CVE-2025-32463'                               "sudo chroot CVE"

echo "[*] masked systemd units (symlinks to /dev/null) must NOT be reported writable:"
absent 'systemd unit /(usr/)?lib/systemd/system/[a-z0-9_.-]*\.service is WRITABLE' "masked-unit false positive"

echo "[*] a genuinely writable unit IS still caught:"
docker exec "$CNT" sh -c 'printf "[Service]\nExecStart=/bin/true\n" > /etc/systemd/system/evil.service; chmod 666 /etc/systemd/system/evil.service'
OUT2=$(docker exec -u neel "$CNT" sh /tmp/privchk-linux.sh -n 2>&1)
if printf '%s' "$OUT2" | grep -qi 'systemd unit /etc/systemd/system/evil.service is WRITABLE'; then
  echo "  ok   present: real writable unit evil.service"
else
  echo "  FAIL missing: real writable unit evil.service"; fail=1
fi

echo "[*] report file is created 0600:"
docker exec "$CNT" sh /tmp/privchk-linux.sh -n -o /tmp/rep.txt >/dev/null 2>&1
MODE=$(docker exec "$CNT" stat -c '%a' /tmp/rep.txt 2>/dev/null || echo "?")
if [ "$MODE" = "600" ]; then echo "  ok   report is 0600"; else echo "  FAIL report mode=$MODE"; fail=1; fi

echo
if [ "$fail" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit $fail
