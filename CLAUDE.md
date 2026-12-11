# CLAUDE.md — LocalPrivEsc (privchk)

Two standalone, report-only privilege-escalation enumeration scripts: `privchk-linux.sh` (POSIX `/bin/sh`) and `privchk-windows.ps1` (PowerShell 2.0+). Read local config and report likely privesc vectors by exploitability. Nothing is modified or exploited; no network from the target.

## Commands

```bash
shellcheck -s sh -S error privchk-linux.sh tests/*.sh bench/*.sh bench/lab/seed.sh   # lint (CI)
sh tests/test_hostile_names.sh     # hostile filenames/content; no docker or root needed
sh tests/test_json_schema.sh       # JSON output vs schema (tests/validate_schema.py)
sh tests/run_integration.sh        # Docker lab with planted vectors; needs docker
sh bench/run_bench.sh              # benchmark (CI)
PRIVCHK_LAB_HOST=1 pwsh ./tests/windows/run_integration.ps1 -Shell pwsh   # DISPOSABLE Windows host only
pip install -r requirements.txt && mkdocs build --strict   # docs (CI)
```

CI also runs the Linux script under `dash` and `busybox sh`, and the Windows test under PowerShell 5.1 and 7.

## Layout

- `privchk-linux.sh`, `privchk-windows.ps1` — the two deliverables, each one self-contained file
- `tests/` — shell tests, `Dockerfile` lab, `validate_schema.py`, `windows/run_integration.ps1`
- `bench/` — lab, vectors, scoring (`score.py`), results
- `docs/` + `mkdocs.yml`; CI: `.github/workflows/ci.yml`, `deploy.yml`

## Conventions

- `main` is protected by a ruleset (PR required, `Analyze (python)` check, signed commits, restricted updates). Work on a branch and open a PR; imhasin merges. Never push to `main` directly.
- Scripts stay single-file, dependency-free, POSIX sh / PowerShell 2.0 compatible (no bashisms).
- Report-only: never write, modify or exploit on the target; no network calls.
- Filenames and file contents on the target are hostile: quote everything, never `eval`, strip terminal escapes, keep JSON valid.
- Windows integration test plants vectors; never run it outside a throwaway VM.
- Record user-visible changes in `CHANGELOG.md`.

## Standing rules

- **Sync first.** `git fetch origin && git status` before any edit, test or push. Remote `main` wins: drop stale local commits and reapply on top of `origin/main`. Never push from a stale clone.
- **Single source of truth.** This repo is the canonical copy. No authoritative copies in threads, chat or local files; supersede and remove stale duplicates.
- **Secure-code review on every code change**, before reporting done or pushing. Patch findings first. Threat model:
  - command/code injection; unsafe subprocess/shell use (argv lists only, no `shell=True`, no string-built commands)
  - path traversal and zip-slip on any archive or path taken from input
  - unsafe deserialization (pickle, `yaml.load`, XML entities)
  - TLS and LDAP certificate verification (never silently disabled)
  - secrets in argv, logs or world-readable files (temp files `0600`, masked output)
  - ReDoS in regexes run over untrusted text
  - resource exhaustion (size/depth/count caps on input, archives, decompression)
  - crash-safety on hostile input (malformed files, hostile servers, terminal escapes in output)
  - Preserve the tool's intended offensive-security functionality; harden it, don't remove it.
- **No secrets committed.** No credentials, tokens, keys, client/lab identifiers or personal data in code, tests, fixtures, docs or CI. Test data is synthetic.
- **Least privilege.** Read-only by default; write/push only when the task needs it. Keep GitHub Actions `permissions:` minimal; review CI secrets and file modes. Never weaken branch protection or a ruleset to get work through; surface it instead.
- **Commits.** Keep the `Co-Authored-By: Claude ...` trailer for AI-use disclosure. Never add a `Claude-Session:` trailer.
- **No public trace without explicit per-action approval** on any repo, project or tracker not owned by imhasin: no PRs (incl. drafts), issues, comments, reviews, reactions, stars, forks. Applies indirectly too: no external issue/PR numbers, `owner/repo#N` refs or issue/PR URLs in commit messages, branch names, PR text or docs here (GitHub auto-posts backlinks). Write external refs as plain text or omit them. Approval for one step does not carry to the next.

## Workflow (Superpowers loop)

1. `brainstorming` then `writing-plans`: commit the plan to the repo (e.g. `docs/plans/`) so work resumes from it instead of being re-derived.
2. `executing-plans` / `subagent-driven-development` to implement; `test-driven-development` for every feature and fix.
3. `systematic-debugging` for any bug or failing test before proposing a fix.
4. `requesting-code-review` plus the secure-code review above before any push; patch findings first.

Token discipline: targeted `grep` / `gh api` / partial reads over whole-file reads; delegate sweeps to lighter subagents and keep only conclusions; re-run only failing tests while fixing.
