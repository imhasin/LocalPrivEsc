# Changelog

All notable changes to privchk are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/); newest first.

## [Unreleased]

### Added
- **Benchmark harness** (`bench/`) — a reproducible, seeded privesc lab (`bench/lab/`: Ubuntu
  22.04 with 15 planted vectors + a clean control) plus a runner (`run_bench.sh`), a tier-aware
  scorer (`score.py`) and committed results (`results.json`, `raw/`). `privchk-linux.sh` is scored
  head-to-head against linPEAS, LinEnum and lse at each tool's own severity tier.
- **Documentation site** — MkDocs + Material source (`docs/`, `mkdocs.yml`), auto-deployed to
  GitHub Pages via `.github/workflows/deploy.yml`. Pages: Linux manual, Windows manual, a
  task-grouped recipes cheat-sheet, methodology/flow, and the benchmark write-up.
- `.PARAMETER NoColor` entry in `privchk-windows.ps1`'s comment-based help (previously undocumented
  in `-?`).

### Changed
- README rewritten as a four-part front door: what-it-is-and-why, benchmark, a compact manual
  (full per-flag reference with worked examples moved to the docs site), and methodology/flow.

## [2.1] — initial public release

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
