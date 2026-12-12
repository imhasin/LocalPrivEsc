#!/usr/bin/env python3
"""Validate a privchk `--json`/`-j` document against the shared imhasin finding schema
(schema_version "1.0", the same shape used by privchk-linux, privchk-windows and sibling tools).

Usage:
    validate_schema.py <file|-> [expected-tool-name]

Exits 0 and prints a one-line summary on success. Exits 1 and prints "FAIL: ..." on the first
problem found. Not a runtime dependency of either script - this is test-only tooling (same role
as bench/score.py already playing in this repo).
"""
import json
import sys

REQUIRED_TOP = ("schema_version", "tool", "tool_version", "target", "generated_at", "findings")
REQUIRED_FINDING = (
    "target", "finding_type", "severity", "evidence", "timestamp",
    "description", "recommendation", "metadata",
)
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    sys.exit(1)


def main():
    if len(sys.argv) < 2:
        fail("usage: validate_schema.py <file|-> [expected-tool-name]")
    path = sys.argv[1]
    expected_tool = sys.argv[2] if len(sys.argv) > 2 else None

    raw = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        fail("not valid JSON: %s" % e)
        return

    if not isinstance(doc, dict):
        fail("top-level document is not a JSON object")
    for k in REQUIRED_TOP:
        if k not in doc:
            fail("missing top-level key: %s" % k)

    if doc.get("schema_version") != "1.0":
        fail("unexpected schema_version: %r" % doc.get("schema_version"))
    if expected_tool and doc.get("tool") != expected_tool:
        fail("tool mismatch: expected %r, got %r" % (expected_tool, doc.get("tool")))
    if not isinstance(doc.get("tool_version"), str) or not doc["tool_version"]:
        fail("tool_version is missing/empty")
    if not isinstance(doc.get("target"), str) or not doc["target"]:
        fail("target is missing/empty")
    if not isinstance(doc.get("generated_at"), str) or not doc["generated_at"]:
        fail("generated_at is missing/empty")

    findings = doc.get("findings")
    if not isinstance(findings, list):
        fail("findings is not an array")

    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            fail("findings[%d] is not an object" % i)
        for k in REQUIRED_FINDING:
            if k not in f:
                fail("findings[%d] missing key: %s" % (i, k))
        if f.get("severity") not in VALID_SEVERITIES:
            fail("findings[%d] has invalid severity: %r" % (i, f.get("severity")))
        if not f.get("finding_type"):
            fail("findings[%d] has an empty finding_type" % i)
        if not isinstance(f.get("metadata"), dict):
            fail("findings[%d].metadata is not an object" % i)
        if "section" not in f["metadata"]:
            fail("findings[%d].metadata is missing 'section'" % i)

    print(
        "OK: schema_version=%s tool=%s tool_version=%s target=%s findings=%d"
        % (doc["schema_version"], doc["tool"], doc["tool_version"], doc["target"], len(findings))
    )


if __name__ == "__main__":
    main()
