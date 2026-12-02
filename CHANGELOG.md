# Changelog

All notable changes to privchk are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/) and
[Semantic Versioning](https://semver.org/); newest first.

## [Unreleased]

### Added (privchk-linux.sh)
A live-lab evaluation against OSCP-style privesc writeups found privchk strong on
sudo/SUID/caps/groups/sockets but blind to file-based credential discovery and PATH/process
vectors. Closing those blind spots (all low-noise — verified no new findings on a clean control):
- **Credentials in a `.git` remote URL** — `.git` is a directory, so the old `-type f` config
  scan never saw it; repos are now scanned separately and `https://user:pass@host` is pulled out
  of `.git/config` (`git-remote-url-credentials`).
- **PHP `define()` / `,` / `=>` credential forms** — the config-file secret grep only matched
  `key=value`/`key: value`, so `define('DB_PASSWORD', '...')` in `wp-config.php` and YAML/array
  `KEY => value` slipped past. The separator class now covers them.
- **Cleartext password on a command line inside a readable root cron script** —
  `mysqldump -p…`, `PGPASSWORD=…`, `sshpass -p`, `curl -u u:p` in a cron-run script are surfaced
  even when the script is only readable (`cron-script-cleartext-credential`). The flag-matcher is
  anchored so long options like `--path` on stock scripts (e2scrub_all) are not misread.
- **Relative command in a root cron** — a bare command name run by root cron resolves through the
  cron `PATH`; this is now flagged (`cron-relative-command`), pairing with the existing writable-
  cron-PATH-dir check to spot PATH hijacks. (Replaces a block that computed the value and discarded it.)
- **Your own mail spool** — `/var/mail/$USER` is now read when it mentions a credential (temp
  password / reset mail is a classic lab step), instead of being skipped (`own-mail-credential`).

### Added (benchmark)
- `bench/oscp-lab/` + `bench/oscp-vectors.tsv` — the 30-vector OSCP-style live lab (Docker,
  seeded + clean control) used for the evaluation above; the canonical corpus for these checks.

## [2.2.0] - 2026-12-02

Minor release. New output formats and fixes; every existing flag and the default human table
behave as before. Both scripts now report version 2.2.0 (they were 2.1 and 2.2).

### Added
- **Shared finding-schema JSON** — `-j`/`--json` (Linux) and `-Json`/`-j` (Windows) emit ONE JSON
  document (`schema_version "1.0"`) on stdout instead of the human table: `tool`, `tool_version`,
  `target`, `generated_at`, and a `findings[]` array (`target`/`finding_type`/`severity`/
  `evidence`/`timestamp`/`description`/`recommendation`/`metadata`). This is the shape shared
  verbatim across imhasin's `privchk-*`/companion tools, so output can be piped/chained. Every
  check still runs regardless - this only changes the output format, same as `-v`. Linux: pure
  POSIX `sh`/`awk` (a small hand-written JSON-string-escaping helper, `json_esc()` - no `jq`/
  `python` dependency, keeping the "no dependencies" promise). Windows: built from an array of
  `[ordered]` hashtables serialised with the built-in `ConvertTo-Json` (needs PowerShell 3.0+;
  every other flag, including `-Report`, still works on 2.0). Both scripts derive a
  `finding_type` slug per finding (e.g. `sudo-nopasswd-all`, `suid-gtfobins`, `cron-writable`,
  `writable-service-binary`) from the check that fired, falling back to a generic slug of the
  finding's title when nothing more specific matches.
- **Markdown findings report** — `-r`/`--report` (Linux) and `-Report`/`-r` (Windows) emit the
  same findings as Markdown instead of the human table, grouped by severity with one heading per
  finding (target/section/severity/type/evidence/recommendation/reference) - meant to be pasted
  directly into a SysReptor finding or an Obsidian vault note.
- **Noise/visibility guidance** — `-h`/`-?` on both scripts, and `docs/linux.md`/`docs/windows.md`/
  README, now flag which checks are quiet (plain reads of normal files) vs. more likely to trip
  host-based logging/EDR (any `sudo`/`whoami /priv` invocation, reading `/etc/shadow`/registry
  hives, the full-disk SUID/capability or broad ACL/service walk, `-d`/`-Deep`'s recursive
  content grep, `-w`'s repeated process-polling). Documentation only - no new throttling/blocking
  logic, these are local enumeration scripts, not network tools.
- `tests/validate_schema.py` and `tests/test_json_schema.sh` - no-docker schema-shape checks for
  `-j`/`--json` output; `tests/run_integration.sh` additionally validates `-j`/`-r` against the
  seeded Docker lab's planted vectors.
- **Benchmark harness** (`bench/`) — a reproducible, seeded privesc lab (`bench/lab/`: Ubuntu
  22.04 with 15 planted vectors + a clean control) plus a runner (`run_bench.sh`), a tier-aware
  scorer (`score.py`) and committed results (`results.json`, `raw/`). `privchk-linux.sh` is scored
  head-to-head against linPEAS, LinEnum and lse at each tool's own severity tier.
- **Documentation site** — MkDocs + Material source (`docs/`, `mkdocs.yml`), auto-deployed to
  GitHub Pages via `.github/workflows/deploy.yml`. Pages: Linux manual, Windows manual, a
  task-grouped recipes cheat-sheet, methodology/flow, and the benchmark write-up.
- `.PARAMETER NoColor` entry in `privchk-windows.ps1`'s comment-based help (previously undocumented
  in `-?`).
- CI (`.github/workflows/ci.yml`):
  - shellcheck lint
  - a POSIX shell matrix (dash, `bash --posix`, busybox, Alpine) that validates `-j` output
  - the seeded Docker lab
  - a seeded Windows runner under PowerShell 5.1 and 7, with PSScriptAnalyzer
  - a dispatchable benchmark job
- `tests/test_hostile_names.sh`: hostile file names and contents (`$(...)`, backticks, quotes,
  ESC/BEL, newlines) must never execute, never reach the terminal, and never break the JSON.
- `tests/windows/run_integration.ps1`: plants 7 Windows privesc vectors on a disposable host,
  asserts each is reported in schema-valid `-Json` output, then cleans up.

### Changed
- README trimmed to install, how it works, why it exists and a docs link; flag tables,
  methodology, benchmark and limits live on the docs site.
- Both scripts carry one release version, `2.2.0`, matching the git tag.

### Fixed
- Private keys whose name doesn't *start* with `id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519` were
  never checked, for example a `root_id_rsa` backup. This was the one vector every tool missed in
  the benchmark (V12).
- **`privchk-windows.ps1 -Json` never produced JSON.** The document was assigned to `$json`,
  and PowerShell variables are case-insensitive, so that wrote into the `[switch]$Json`
  parameter. Both stdout and `-OutFile` got the string `True`. The new Windows CI test caught
  it.
- `privchk-windows.ps1 -Json -OutFile` wrote a UTF-8 BOM under Windows PowerShell 5.1, which
  Python's `json` and `jq` reject. It's now written BOM-free, and a relative path resolves
  against the PowerShell location.
- `privchk-linux.sh`'s internal findings record was tab-delimited and read back with `IFS="\t"`/
  `awk -F'\t'`; POSIX `read`/`awk` treat a run of IFS-*whitespace* characters (space/tab/newline)
  as a single delimiter and silently drop empty fields between them, so any finding with an
  empty field (e.g. no hint) ahead of a non-empty one (e.g. an auto-derived CVE link) could
  misalign that row's columns. Switched the record delimiter to the ASCII Unit Separator
  (0x1F) - not whitespace, and already guaranteed absent from every field since `scrub()`
  deletes it - which preserves empty fields correctly. No change to the human-readable table's
  output.

### Security
- `tests/test_hostile_names.sh` locks in that hostile file names and contents are never
  executed and never reach the terminal unscrubbed.
- Docs deploy: `actions/upload-pages-artifact` moved to v4 (v3 is retired); the workflow keeps
  `contents: read` by default with Pages write only on the deploy job.

## [2.1.0] - 2026-12-01

Initial public release (`privchk-linux.sh` 2.1, `privchk-windows.ps1` 2.2).

### Added
- `privchk-linux.sh` — POSIX `/bin/sh` report-only privesc enumeration across 11 sections
  (identity/kernel, sudo/doas, SUID/SGID + capabilities, sensitive files, cron, systemd/services,
  network, credentials, containers/cloud, installed software, advanced edge cases). Flagged-only
  default view prioritised by exploitability, with GTFOBins/CVE references as offline links.
- `privchk-windows.ps1` — PowerShell 2.0+ report-only privesc enumeration across 10 sections
  (identity/UAC, token privileges, services, scheduled tasks/AlwaysInstallElevated, stored
  credentials, filesystem/registry ACLs, network, software/drivers, misc, advanced edge cases).
- Security hardening: terminal-escape scrubbing of enumerated data, safe temp-dir creation, and a
  known-password `sudo -l` path via `PRIVCHK_SUDOPASS`.

[Unreleased]: https://github.com/imhasin/LocalPrivEsc/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/imhasin/LocalPrivEsc/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/imhasin/LocalPrivEsc/releases/tag/v2.1.0
