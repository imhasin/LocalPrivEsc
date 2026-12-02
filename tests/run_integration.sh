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
# OSCP-solve corpus: the credential/PATH blind spots that the live-lab eval exposed.
check 'credential-like content: /var/www/html/wordpress/wp-config.php' "PHP define() DB password in wp-config"
check 'Credentials in a git remote URL: /var/www/dev/.git/config'      "creds in .git remote URL"
check "Cron script /usr/local/sbin/db_backup.sh .*cleartext credential" "cleartext password in readable root cron script"
check "Cron .*runs relative command 'overwrite.sh'"                     "relative command in root cron (PATH hijack)"
check 'own mail spool mentions credentials: /var/mail/neel'            "own mail spool carrying a password"

echo "[*] credential findings must not leak into the clean-control-style noise (no FP on stock scripts):"
absent "Cron script /sbin/e2scrub_all .*cleartext credential" "stock e2scrub_all misread as a credential"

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

echo "[*] -j on the seeded lab is schema-valid JSON and carries the planted vectors:"
JOUT=$(docker exec -u neel "$CNT" sh /tmp/privchk-linux.sh -j -n 2>/dev/null)
if printf '%s\n' "$JOUT" | python3 "$HERE/validate_schema.py" - privchk-linux; then
  echo "  ok   schema-valid"
else
  echo "  FAIL schema validation failed on seeded-lab -j output"; fail=1
fi
checkj() { if printf '%s' "$JOUT" | grep -qiE "$1"; then echo "  ok   present: $2"; else echo "  FAIL missing: $2"; fail=1; fi; }
checkj '"finding_type": *"sudo-gtfobins"'            "-j: sudo NOPASSWD GTFOBins finding_type"
checkj '"finding_type": *"passwd-writable"'          "-j: writable /etc/passwd finding_type"
checkj '"severity": *"critical"'                     "-j: at least one critical severity"

echo "[*] -r on the seeded lab is a non-empty Markdown report:"
ROUT=$(docker exec -u neel "$CNT" sh /tmp/privchk-linux.sh -r -n 2>/dev/null)
if printf '%s\n' "$ROUT" | grep -q '^# privchk-linux findings'; then
  echo "  ok   present: Markdown top-level heading"
else
  echo "  FAIL missing: Markdown top-level heading"; fail=1
fi

echo
if [ "$fail" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit $fail
