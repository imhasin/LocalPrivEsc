# privchk — Linux & Windows privesc enumeration checkers

Two standalone, **report-only** enumeration scripts that read local config, list what
they find, and flag likely privilege-escalation vectors with a severity and a
"why / what to try" pointer for each hit.

- `privchk-linux.sh` — POSIX `/bin/sh` (tested on `dash` and `bash`), stdlib tools only.
- `privchk-windows.ps1` — Windows PowerShell 5.1 / 2.0 or `pwsh` 7+, no external modules.

**Neither script modifies the system, writes outside a temp dir (or an explicit
`-o`/`-OutFile`), or runs an exploit.** They enumerate and report; picking and running the
vector is a manual step. Each is a single self-contained file — copy it onto the box,
run it, no install, no dependencies, no network calls at runtime.

## Quick start

```sh
sh privchk-linux.sh                 # flagged-only report (default)
sh privchk-linux.sh -v               # + full per-section raw detail
sh privchk-linux.sh -n -o report.txt # no colour, also save to a file
```

```powershell
powershell -ep bypass -f .\privchk-windows.ps1        # flagged-only (default)
powershell -ep bypass -f .\privchk-windows.ps1 -v     # + full per-section raw detail
powershell -ep bypass -f .\privchk-windows.ps1 -Deep -OutFile report.txt
```

By default you get only the prioritised findings table. Every check still runs regardless
of verbosity — `-v` only adds the full raw per-section detail on top, it never changes
what's collected.

## Options

### Linux — `privchk-linux.sh`

| Flag | Effect |
|---|---|
| `-h` | Help and exit |
| `-v` | Verbose: also print the full per-section raw enumeration (default is flagged-only) |
| `-d` | Deep: also grep config/web/home dirs for password-like strings (slower) |
| `-w SECS` | Watch processes for SECS seconds (pspy-style; catches cron/timer jobs) |
| `-F` | Full: don't truncate long lists (default caps each list at 150 lines) |
| `-n` | No colour (default: colour only when stdout is a terminal) |
| `-c` | Force colour (use when piping, e.g. `... \| less -R`) |
| `-o FILE` | Also save the report to FILE (colour stripped) |

Environment: `PRIVCHK_SUDOPASS='password'` runs `sudo -l` with a known password.

### Windows — `privchk-windows.ps1`

| Flag | Effect |
|---|---|
| `-v` / `-Verbose2` | Verbose: also print the full per-section raw enumeration (default is flagged-only). `-v` is the short form; named `Verbose2` because `-Verbose` is a reserved parameter |
| `-Deep` | Recursive password-like string grep over Users/inetpub/ProgramData/ProgramFiles (slower) |
| `-Full` | Don't truncate long lists |
| `-NoColor` | Disable colour |
| `-OutFile <path>` | Also save the report to a file |

## Which flags, when

- **First look at an unfamiliar box** → run with no flags. Read the priority summary,
  act on the CRIT/HIGH lines first.
- **A section looks interesting and you want the raw data behind it** → re-run with `-v`.
  Nothing extra is collected, so it's cheap to add.
- **Hunting for credentials in files** → add `-d` (Linux) / `-Deep` (Windows). Skip it on
  a first pass; it's the slowest part.
- **You suspect a cron/systemd-timer job is doing something** → `-w 60` (Linux) snapshots
  processes and diffs them, catching short-lived scheduled runs.
- **You know the user's password** → `PRIVCHK_SUDOPASS=...` (Linux) so `sudo -l` actually
  parses the rules instead of stopping at a password prompt.
- **Saving output / piping to `less`** → `-o file` / `-OutFile file` to keep a copy; add
  `-c` (Linux) to force colour through a pipe.
- **A list got truncated and you need all of it** → `-F` / `-Full`.

## What it checks

### Linux (11 sections)
1. **System / identity / kernel** — `id`, OS release, dangerous group membership (docker,
   lxd, disk, shadow, sudo/wheel…), kernel & sudo/pkexec/screen versions against known
   local-root CVE ranges, GameOver(lay) precondition (CVE-2023-2640/32629), hardening
   sysctls, secret-looking env vars, available tooling.
2. **Sudo / doas** — parses `sudo -l` rule by rule: `NOPASSWD`/`SETENV`/wildcards,
   GTFOBins match on every allowed binary, writable target binaries/scripts/dirs,
   `env_keep`/`!authenticate` Defaults, sudoers readability/writability.
3. **SUID/SGID & capabilities** — every SUID/SGID file (filtered against a stock-OS
   allowlist so `mount`/`ping`/`passwd` don't drown out real hits), GTFOBins match, owner
   mismatches, `getcap -r /` with per-capability severity.
4. **Sensitive files & permissions** — `/etc/passwd`/`shadow`/`group` read/writability,
   extra UID-0 accounts, world-writable files under `/etc`, NFS `no_root_squash`, writable
   sockets (docker.sock, root tmux/screen), PATH hygiene, PAM `nullok`, interpreter
   search-path hijack (`PYTHONPATH`/`PERL5LIB`/…).
5. **Cron & scheduled execution** — cron files parsed for writable targets, writable
   `PATH=` dirs, wildcard-injection patterns, systemd timers, `at` queue, optional
   process-watch.
6. **systemd / init / services / processes** — writable unit files and their `ExecStart=`
   targets, writable init scripts, root processes with a writable binary, secrets on
   command lines, readable `/proc/<pid>/environ` of other users.
7. **Network** — interfaces/routes/ARP, listening sockets (`ss`/`netstat`/`proc` fallback),
   loopback-only services flagged as pivot targets, active no-auth checks against local
   MySQL/PostgreSQL/Redis when their clients are present.
8. **Credentials & interesting files** — history files, SSH/TLS private keys (public certs
   filtered out), writable `authorized_keys`, hijackable ssh-agent sockets, a broad list of
   app/credential config files checked for credential-shaped content, backups, optional
   deep grep.
9. **Containers / virtualisation / cloud** — Docker/LXC/K8s indicators, reachable
   `docker.sock`, service-account tokens, `NoNewPrivs`/seccomp status, cloud CLI configs.
10. **Installed software** — privesc-relevant package versions, `/opt` and `/usr/local`
    custom binaries for follow-up.
11. **Advanced / edge cases** — `core_pattern` pipe abuse, `modprobe_path`, writable
    `binfmt_misc`, cgroup-v1 `release_agent` escape, polkit CVE-2021-3560, `needrestart`,
    `sudoedit` CVE-2023-22809, `runc` CVE-2024-21626, AppArmor/SELinux state, writable
    udev/dbus/polkit rule dirs.

### Windows (10 sections)
1. **System / identity / OS** — `whoami /all`, OS build, UAC state, local Administrators
   check, process integrity level + split-token detection (auto-elevate bypass surface),
   installed hotfixes (listed for manual WES-NG cross-check, not auto-matched), secret env
   vars.
2. **Token privileges** — parses `whoami /priv` and flags each abusable privilege:
   `SeImpersonate`/`SeAssignPrimaryToken` (potato-family, with an OS-build-aware note on
   which variant works), `SeBackup`/`SeRestore`/`SeTakeOwnership`/`SeDebug`/`SeLoadDriver`.
3. **Services** — unquoted service paths with a writable prefix, writable service
   binaries/dirs (DLL sideload), writable service registry keys, per-service and SCM-wide
   SDDL scan, writable PATH dirs.
4. **Scheduled tasks, startup & AlwaysInstallElevated** — SYSTEM/Admin tasks with writable
   actions, writable Run/RunOnce keys and Startup folders, `AlwaysInstallElevated` in HKLM
   and HKCU (CRIT only when both set).
5. **Stored credentials & secrets** — unattend/sysprep files, SAM/SYSTEM backups,
   HiveNightmare (CVE-2021-36934) live-hive ACL check, DPAPI master keys, PuTTY/RDP saved
   sessions, Wi-Fi keys, third-party cred files, browser login-data presence, Windows
   Vault / Credential Manager, GPP `cpassword` (MS14-025), connection strings, PowerShell
   history, `AutoAdminLogon`.
6. **Filesystem & registry permissions** — writable privileged dirs and per-app subdirs,
   other users' writable/listable profiles, writable PATH entries, writable HKLM subtrees,
   WDigest/LSA hardening state.
7. **Network** — IP config, listening ports (`netstat` fallback), loopback-only services as
   pivot targets, firewall state.
8. **Installed software & drivers** — installed programs for manual advisory lookup, SCCM
   client presence, running kernel drivers with a writable file, a curated name-match
   against third-party agents with local-privesc CVE history (version shown, no hardcoded
   "vulnerable if < X").
9. **Misc** — registered AV/EDR, writable SMB share backing paths, WSL presence, clipboard
   credential content.
10. **Advanced / edge cases** — Print Spooler vs. PrintNightmare policy, WebClient/WebDAV
    (UNC coercion), WSUS over HTTP, writable Defender exclusion paths, LAPS presence,
    writable system-drive root, writable task-definition folder, `AppInit_DLLs`, drivers
    matched against known BYOVD names.

## Output format

```
──────────────────────────────────────────────────────────────────
  privchk-<os> vX.Y  -  user@host  -  date
──────────────────────────────────────────────────────────────────
Report-only: nothing was modified or exploited. Severity = how directly usable it is.
Legend: [CRIT] near-certain  [HIGH] strong lead  [MED] worth a look  [LOW] context  [INFO] fact

 PRIORITY SUMMARY   CRIT n | HIGH n | MED n | LOW n | INFO n
──────────────────────────────────────────────────────────────────
[CRIT] <section>: <finding title>
        -> <why it matters / what to try>
           search: <auto NVD link, or GTFOBins-style link inline>
...
(run with -v for full per-section detail)
```

Severity reflects **exploitability**, not just "is this unusual": a root-owned SUID
GTFOBins binary is CRIT; a non-default owner on an unlisted binary is still HIGH. CVE
mentions auto-generate an NVD link; GTFOBins hits link straight to the right technique page
(`#suid`/`#sudo`/`#capabilities`). Colour is on when stdout is a terminal (`-n`/`-NoColor`
off, `-c` forces it through a pipe): CRIT bold white-on-red, HIGH red, MED yellow, LOW
cyan, INFO green, links underlined.

With `-v`/`-Verbose2` a second **FULL DETAIL** block is appended after the summary — every
section's raw enumeration, each ending with a `Next:` line pointing at the manual
follow-up worth doing for that section (searchsploit cross-ref, `accesschk.exe -w`, etc.).

## Built for unattended, time-boxed runs

- **No network calls from the target, ever.** Every CVE/GTFOBins/loldrivers reference is a
  plain-text URL to look up from your own machine — nothing is fetched at runtime.
- **Stall prevention.** Linux: full-disk `find` prunes network mounts and is wrapped with
  `timeout`; `arp -an` (no reverse DNS). Windows: no `Win32_Product` (triggers MSI repair),
  SysVol GPP check only on a domain-joined box.
- **Old-target tolerance.** Linux is POSIX `sh` with every non-core tool feature-detected
  and given a fallback. Windows falls back from `Get-CimInstance` to `Get-WmiObject` (runs
  on PowerShell 2.0 / Windows 7), with `netstat`/`ipconfig`/`netsh` fallbacks for the
  Win8+ net cmdlets.
- **Prioritisation matched to real-world frequency.** sudo NOPASSWD/GTFOBins, docker-group
  membership, writable cron/service/SUID targets, readable `/etc/shadow` are CRIT on Linux;
  `AlwaysInstallElevated`, unquoted service paths, `SeImpersonate`-class privileges are
  CRIT/HIGH on Windows — surfaced first by the default view.

## Known limits

- Severity is a heuristic — always sanity-check a CRIT/HIGH manually; a LOW/INFO is lower
  confidence, not "safe".
- GTFOBins / potato-family / CVE-range lists are hand-maintained and will drift — cross-check
  anything load-bearing against the source.
- Kernel/package CVE-range checks are version heuristics; distro backports fix a CVE while
  keeping an old-looking version, so a HIGH there is a strong *lead*, not a confirmed vuln.
- Windows ACL checks match the current token's SIDs plus well-known broad principals; an
  exotic nested-group grant could be missed — `accesschk.exe -w` is the authoritative
  cross-check.
- No exploitation, no payload generation, no process injection — by design. Both scripts
  only read, list, and flag.

## License

MIT — see [LICENSE](LICENSE).
