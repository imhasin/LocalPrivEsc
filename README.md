# privchk — Linux & Windows privesc enumeration

📖 **Documentation: https://imhasin.github.io/LocalPrivEsc/** — [Linux manual](https://imhasin.github.io/LocalPrivEsc/linux/) · [Windows manual](https://imhasin.github.io/LocalPrivEsc/windows/) · [Recipes cheat-sheet](https://imhasin.github.io/LocalPrivEsc/recipes/) · [Methodology](https://imhasin.github.io/LocalPrivEsc/methodology/)

Two standalone, **report-only** privilege-escalation enumeration scripts — `privchk-linux.sh`
(POSIX `/bin/sh`) and `privchk-windows.ps1` (PowerShell 2.0+) — that read local config, list
what they find, and flag the likely privesc vectors with a severity and a "why / what to try"
pointer for each hit. Where linPEAS, LinEnum, lse, winPEAS, PowerUp and Seatbelt dump
everything and leave the triage to you, privchk's default view is **flagged-only**: a single
prioritised findings table (CRIT > HIGH > MED > LOW > INFO) where severity reflects
*exploitability*, not just "this is unusual". Each is one self-contained file with no install,
no dependencies and **no network calls from the target** (every CVE/GTFOBins reference is a
plain-text URL to look up from your own box), so it drops onto a locked-down or air-gapped host
and runs as-is. Nothing is ever modified or exploited — picking and firing the vector stays a
manual step.

## Benchmark

privchk-linux was measured against linPEAS, LinEnum and lse on a reproducible lab: an Ubuntu
22.04 image with **15 seeded privesc vectors** (sudo NOPASSWD/GTFOBins, LD_PRELOAD env_keep,
SUID/cap_setuid binaries, writable cron/systemd, readable `/etc/shadow`, docker group,
`no_root_squash`, creds in history/web config, …) plus an identical **clean control** to measure
false-positive noise. Every tool ran in the same container; a vector counts as caught only at
the tool's **own** top/flagged severity tier, not merely "the string appears somewhere". Full
harness, inputs and scores are in [`bench/`](bench/) — rebuild with `sh bench/run_bench.sh` and
read [`bench/results.json`](bench/results.json).

| Tool (seeded lab) | Flagged at CRIT/HIGH | Surfaced | Clean-box noise | Runtime | Output |
|---|---:|---:|---:|---:|---:|
| **privchk-linux** | **13 / 15** | 14 / 15 | **6** | **2.6 s** | **86 lines** |
| linPEAS (ng) | 14 / 15 | 14 / 15 | 208 | 52.7 s | 1,508 lines |
| lse 4.14 | 11 / 15 | 11 / 15 | 9 | 63.4 s | 228 lines |
| LinEnum 0.982 | 5 / 15 | 11 / 15 | 2 | 3.1 s | 496 lines |

The takeaway is **signal-to-noise, not raw recall**: privchk matches linPEAS to within one
vector while printing ~18× fewer lines, running ~20× faster, and raising a fraction of the
noise on a clean box (6 flagged lines vs linPEAS's 208). It is *not* the highest-recall scanner —
linPEAS edges it by one (both tie on the hardest cases, and one vector, a readable root SSH-key
backup, was missed by all four). Caveats: the lab is synthetic and Linux-only. `privchk-windows.ps1`
has **no** head-to-head here. It is now exercised end to end against a seeded Windows runner in
CI (see Testing), but its coverage hasn't been compared with winPEAS or Seatbelt.

**Update:** the SSH-key-backup miss is fixed. The key search only matched names *starting* with
`id_rsa`, so `/opt/keys/root_id_rsa` slipped through. It now matches `*id_rsa*` (and the
dsa/ecdsa/ed25519 variants), and `tests/test_hostile_names.sh` guards it. The table above still
shows the original run. Re-running the head-to-head needs docker (`sh bench/run_bench.sh`, or the
`benchmark` input on the CI workflow); with this fix, privchk should surface 15/15.

## Install

No install. Copy the one file you need onto the target and run it.

```sh
sh privchk-linux.sh                     # flagged-only report (default)
```
```powershell
powershell -ep bypass -f .\privchk-windows.ps1
```

## Manual

Full per-flag reference, every check-section, worked examples and sample output live in the docs
site: **https://imhasin.github.io/LocalPrivEsc/** ([Linux](https://imhasin.github.io/LocalPrivEsc/linux/)
· [Windows](https://imhasin.github.io/LocalPrivEsc/windows/) · [recipes](https://imhasin.github.io/LocalPrivEsc/recipes/)).
The flag summary below is enough for day-to-day use.

### Linux — `privchk-linux.sh`

```sh
sh privchk-linux.sh [-h] [-n] [-c] [-d] [-F] [-v] [-w SECS] [-o FILE] [-j] [-r]
```

| Flag | Effect |
|---|---|
| `-h`, `--help` | Help and exit |
| `-v` | Verbose: also print the full per-section raw enumeration (default is flagged-only) |
| `-d` | Deep: also grep config/web/home dirs for password-like strings (slower) |
| `-w SECS` | Watch processes for SECS seconds (pspy-style; catches cron/timer jobs) |
| `-F` | Full: don't truncate long lists (default caps each list at 150 lines) |
| `-n` | No colour (default: colour only when stdout is a terminal) |
| `-c` | Force colour (use when piping, e.g. `... \| less -R`) |
| `-o FILE` | Also save the report to FILE (colour stripped) |
| `-j`, `--json` | Emit the shared finding-schema JSON (see below) instead of the human table |
| `-r`, `--report` | Emit a Markdown findings report (SysReptor/Obsidian-paste friendly) instead of the human table |

Environment: `PRIVCHK_SUDOPASS='password'` runs `sudo -l` with a known password.

### Windows — `privchk-windows.ps1`

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 [-v] [-Deep] [-Full] [-NoColor] [-OutFile <path>] [-Json] [-Report]
```

| Flag | Effect |
|---|---|
| `-v` / `-Verbose2` | Verbose: also print the full per-section raw enumeration (default is flagged-only). `-v` is the short form; named `Verbose2` because `-Verbose` is a reserved parameter |
| `-Deep` | Recursive password-like string grep over Users/inetpub/ProgramData/ProgramFiles (slower) |
| `-Full` | Don't truncate long lists |
| `-NoColor` | Disable colour |
| `-OutFile <path>` | Also save the report to a file |
| `-Json` / `-j` | Emit the shared finding-schema JSON (see below) instead of the human table. Needs PowerShell 3.0+ |
| `-Report` / `-r` | Emit a Markdown findings report (SysReptor/Obsidian-paste friendly) instead of the human table |

By default you get only the prioritised findings table. Every check still runs regardless of
verbosity — `-v` only adds the full raw per-section detail on top, it never changes what's
collected.

### Shared finding-schema JSON (`-j` / `-Json`)

Both scripts can emit ONE JSON document — `schema_version "1.0"` — shared verbatim across
imhasin's `privchk-*`/companion tools, so output can be piped into `jq`, saved as a scan
artifact, or chained into another tool:

```json
{
  "schema_version": "1.0",
  "tool": "privchk-linux",
  "tool_version": "2.1",
  "target": "host01",
  "generated_at": "2026-01-01T00:00:00Z",
  "findings": [
    {
      "target": "host01",
      "finding_type": "sudo-nopasswd-all",
      "severity": "critical",
      "evidence": "(ALL) NOPASSWD: ALL",
      "timestamp": "2026-01-01T00:00:00Z",
      "description": "sudo: (ALL) NOPASSWD: ALL",
      "recommendation": "sudo su -  /  sudo /bin/bash  -> root immediately",
      "metadata": { "section": "2. Sudo / doas rights", "reference": "" }
    }
  ]
}
```

`-r` / `-Report` emits the same findings as Markdown instead, grouped by severity, for pasting
into a SysReptor finding or an Obsidian note. Full field reference: [docs/linux.md](https://imhasin.github.io/LocalPrivEsc/linux/)
/ [docs/windows.md](https://imhasin.github.io/LocalPrivEsc/windows/).

### Noise / visibility

Both scripts run entirely locally (in a shell/session you already have) — "noise" here means
**host-based logging/EDR**, not network IDS. Most checks are quiet (plain reads of normal
files/registry keys). Likely to show up in host logs: any `sudo`/`whoami /priv` invocation,
reading `/etc/shadow` or the SAM/live-registry hives, the full-disk SUID/capability walk or
broad ACL/service enumeration, `-d`/`-Deep`'s recursive content grep, and `-w`'s repeated
process-polling. `-h` / `--help` on either script prints the full breakdown.

### What it checks

<details>
<summary><b>Linux (11 sections)</b></summary>

1. **System / identity / kernel** — `id`, OS release, dangerous group membership (docker, lxd,
   disk, shadow, sudo/wheel…), kernel & sudo/pkexec/screen versions against known local-root CVE
   ranges, GameOver(lay) precondition (CVE-2023-2640/32629), hardening sysctls, secret-looking
   env vars, available tooling.
2. **Sudo / doas** — parses `sudo -l` rule by rule: `NOPASSWD`/`SETENV`/wildcards, GTFOBins match
   on every allowed binary, writable target binaries/scripts/dirs, `env_keep`/`!authenticate`
   Defaults, sudoers readability/writability.
3. **SUID/SGID & capabilities** — every SUID/SGID file (filtered against a stock-OS allowlist),
   GTFOBins match, owner mismatches, `getcap -r /` with per-capability severity.
4. **Sensitive files & permissions** — `/etc/passwd`/`shadow`/`group` read/writability, extra
   UID-0 accounts, world-writable files under `/etc`, NFS `no_root_squash`, writable sockets
   (docker.sock, root tmux/screen), PATH hygiene, PAM `nullok`, interpreter search-path hijack.
5. **Cron & scheduled execution** — cron files parsed for writable targets, writable `PATH=`
   dirs, wildcard-injection patterns, systemd timers, `at` queue, optional process-watch.
6. **systemd / init / services / processes** — writable unit files and their `ExecStart=`
   targets, writable init scripts, root processes with a writable binary, secrets on command
   lines, readable `/proc/<pid>/environ` of other users.
7. **Network** — interfaces/routes/ARP, listening sockets, loopback-only services flagged as
   pivot targets, active no-auth checks against local MySQL/PostgreSQL/Redis.
8. **Credentials & interesting files** — history files, SSH/TLS private keys, writable
   `authorized_keys`, hijackable ssh-agent sockets, credential-shaped config files, backups,
   optional deep grep.
9. **Containers / virtualisation / cloud** — Docker/LXC/K8s indicators, reachable `docker.sock`,
   service-account tokens, `NoNewPrivs`/seccomp status, cloud CLI configs.
10. **Installed software** — privesc-relevant package versions, `/opt` and `/usr/local` custom
    binaries for follow-up.
11. **Advanced / edge cases** — `core_pattern` pipe abuse, `modprobe_path`, writable
    `binfmt_misc`, cgroup-v1 `release_agent` escape, polkit CVE-2021-3560, `needrestart`,
    `sudoedit` CVE-2023-22809, `runc` CVE-2024-21626, AppArmor/SELinux state, writable
    udev/dbus/polkit rule dirs.

</details>

<details>
<summary><b>Windows (10 sections)</b></summary>

1. **System / identity / OS** — `whoami /all`, OS build, UAC state, local Administrators check,
   process integrity level + split-token detection, installed hotfixes (listed for manual WES-NG
   cross-check), secret env vars.
2. **Token privileges** — parses `whoami /priv` and flags each abusable privilege:
   `SeImpersonate`/`SeAssignPrimaryToken` (potato-family, OS-build-aware), `SeBackup`/`SeRestore`/
   `SeTakeOwnership`/`SeDebug`/`SeLoadDriver`.
3. **Services** — unquoted service paths with a writable prefix, writable service binaries/dirs
   (DLL sideload), writable service registry keys, per-service and SCM-wide SDDL scan, writable
   PATH dirs.
4. **Scheduled tasks, startup & AlwaysInstallElevated** — SYSTEM/Admin tasks with writable
   actions, writable Run/RunOnce keys and Startup folders, `AlwaysInstallElevated` in HKLM and
   HKCU (CRIT only when both set).
5. **Stored credentials & secrets** — unattend/sysprep, SAM/SYSTEM backups, HiveNightmare
   (CVE-2021-36934), DPAPI master keys, PuTTY/RDP sessions, Wi-Fi keys, browser login-data,
   Windows Vault, GPP `cpassword` (MS14-025), connection strings, PowerShell history,
   `AutoAdminLogon`.
6. **Filesystem & registry permissions** — writable privileged dirs, other users' profiles,
   writable PATH entries, writable HKLM subtrees, WDigest/LSA hardening state.
7. **Network** — IP config, listening ports, loopback-only services as pivot targets, firewall
   state.
8. **Installed software & drivers** — installed programs, SCCM client, running kernel drivers
   with a writable file, name-match against third-party agents with local-privesc CVE history.
9. **Misc** — registered AV/EDR, writable SMB share backing paths, WSL, clipboard credentials.
10. **Advanced / edge cases** — Print Spooler vs. PrintNightmare policy, WebClient/WebDAV,
    WSUS over HTTP, writable Defender exclusions, LAPS, writable system-drive root, writable
    task-definition folder, `AppInit_DLLs`, drivers matched against known BYOVD names.

</details>

### Output format

```
──────────────────────────────────────────────────────────────────
  privchk-<os> vX.Y  -  user@host  -  date
──────────────────────────────────────────────────────────────────
 PRIORITY SUMMARY   CRIT n | HIGH n | MED n | LOW n | INFO n
──────────────────────────────────────────────────────────────────
[CRIT] <section>: <finding title>
        -> <why it matters / what to try>
           search: <auto NVD link, or GTFOBins technique link>
...
(run with -v for full per-section detail)
```

CVE mentions auto-generate an NVD link; GTFOBins hits link straight to the right technique page.
With `-v`/`-Verbose2` a second **FULL DETAIL** block is appended — every section's raw
enumeration, each ending with a `Next:` line pointing at the manual follow-up.

## Methodology & flow

- **First look at an unfamiliar box** → run with no flags. Read the priority summary top-down and
  act on the CRIT/HIGH lines first; severity is exploitability, so a CRIT is a near-certain vector,
  not just "unusual".
- **A flagged section looks interesting and you want the raw data behind it** → re-run with `-v`.
  Nothing extra is collected, so it's cheap to add.
- **Hunting for credentials in files** → add `-d` (Linux) / `-Deep` (Windows). Skip it on a first
  pass; it's the slowest part.
- **You suspect a cron / systemd-timer job is doing something** → `-w 60` (Linux) snapshots
  processes and diffs them, catching short-lived scheduled runs (pspy-style).
- **You know the user's password** → `PRIVCHK_SUDOPASS=...` (Linux) so `sudo -l` actually parses
  the rules instead of stopping at a prompt.
- **Saving / piping to `less`** → `-o file` / `-OutFile file`; add `-c` (Linux) to force colour
  through a pipe.
- **A list got truncated and you need all of it** → `-F` / `-Full`.

## Testing

```sh
sh tests/test_json_schema.sh      # -j/-r output is schema-valid on this host (no docker)
sh tests/test_hostile_names.sh    # hostile file names/contents: no execution, no escapes, valid JSON
sh tests/run_integration.sh       # seeded Ubuntu lab (docker): planted vectors found, masked-unit FP absent
# Windows, on a DISPOSABLE host only (it plants real misconfigurations, then removes them):
$env:PRIVCHK_LAB_HOST=1; .\tests\windows\run_integration.ps1 -Shell powershell
```

CI runs on every push and PR:

| Job | What it checks |
|---|---|
| lint | `shellcheck` at error level on every shell script |
| linux-shells | `-j` output is schema-valid under dash, `bash --posix`, busybox `sh`, and Alpine's busybox userland. Also runs the hostile-name suite |
| linux-lab | `tests/run_integration.sh` against the seeded Docker lab |
| windows | PSScriptAnalyzer (errors only), then a runner seeded with AlwaysInstallElevated, WDigest, an AutoAdminLogon password, unquoted and writable service paths, `Unattend.xml`, and PSReadLine history. The test passes only if all 7 vectors are reported and the JSON is schema-valid. Runs under both Windows PowerShell 5.1 and PowerShell 7 |
| benchmark | manual (`workflow_dispatch`): `bench/run_bench.sh` vs linPEAS/LinEnum/lse, results uploaded as an artifact |

## Known limits

- Severity is a heuristic — always sanity-check a CRIT/HIGH manually; a LOW/INFO is lower
  confidence, not "safe".
- GTFOBins / potato-family / CVE-range lists are hand-maintained and will drift — cross-check
  anything load-bearing against the source.
- Kernel/package CVE-range checks are version heuristics; distro backports fix a CVE while keeping
  an old-looking version, so a HIGH there is a strong *lead*, not a confirmed vuln.
- Windows ACL checks match the current token's SIDs plus well-known broad principals; an exotic
  nested-group grant could be missed — `accesschk.exe -w` is the authoritative cross-check.
- No exploitation, no payload generation, no process injection — by design.

## License

MIT — see [LICENSE](LICENSE).
