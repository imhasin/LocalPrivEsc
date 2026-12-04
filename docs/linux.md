# Linux manual — `privchk-linux.sh`

POSIX `/bin/sh`, standard tools only (`find`/`grep`/`awk`/`sed`/`ps`/`id`/`uname`…). No install,
no dependencies, no network calls at runtime. Default output is **flagged-only**; every check
always runs regardless of verbosity — `-v` only changes what is *printed*, never what is collected.

```sh
sh privchk-linux.sh [-h] [-n] [-c] [-d] [-F] [-v] [-w SECS] [-o FILE] [-j] [-r]
```

## Flags

### `-h` — help

```sh
sh privchk-linux.sh -h
```

Prints the usage block (every flag, the `PRIVCHK_SUDOPASS` env var, and the severity legend) and
exits without running any check.

### `-v` — verbose (full per-section detail)

```sh
sh privchk-linux.sh -v
```

Appends a **FULL DETAIL** block after the priority summary: every section's raw enumeration, each
ending with a `Next:` line pointing at the manual follow-up for that section. Cheap to add — the
data was already collected for the default run.

### `-d` — deep credential grep

```sh
sh privchk-linux.sh -d
```

Also greps config / web-root / home directories for password-like strings. The slowest part of a
run; skip it on a first pass and add it once you want to hunt credentials in files.

### `-w SECS` — watch for short-lived processes

```sh
sh privchk-linux.sh -w 60
```

Polls `ps` for `SECS` seconds and diffs the process list, catching short-lived cron/systemd-timer
jobs (pspy-style) that a one-shot snapshot would miss. Use it when a finding suggests a scheduled
job is doing something.

### `-F` — full (no truncation)

```sh
sh privchk-linux.sh -F
```

Long lists are capped at 150 lines each by default; `-F` prints them in full. Use it when a list
you care about was truncated.

### `-n` / `-c` — colour control

```sh
sh privchk-linux.sh -n                 # force no colour (e.g. saving to a file)
sh privchk-linux.sh -c | less -R       # force colour through a pipe
```

Colour is auto (on only when stdout is a terminal). `-n` disables it; `-c` forces it on so it
survives a pipe to `less -R`.

### `-o FILE` — save a copy

```sh
sh privchk-linux.sh -o /tmp/privchk.txt
```

Writes the report to `FILE` as well as stdout, with colour stripped.

### `-j` / `--json` — shared finding-schema JSON

```sh
sh privchk-linux.sh -j
sh privchk-linux.sh --json -o findings.json
```

Emits ONE JSON document on stdout instead of the human table: `schema_version`, `tool`,
`tool_version`, `target`, `generated_at`, and a `findings` array — one object per finding with
`target`/`finding_type`/`severity`/`evidence`/`timestamp`/`description`/`recommendation`/
`metadata`. This is the same shape shared across imhasin's tools, so output can be piped/chained
into another one of them. Severity tiers map to lowercase: `CRIT→critical`, `HIGH→high`,
`MED→medium`, `LOW→low`, `INFO→info`. No `jq`/`python` dependency — pure POSIX `sh`/`awk`, same
"no dependencies" promise as the rest of the script. `-o FILE` saves the same JSON to `FILE`
(mode 0600, same as the text report). If both `-j` and `-r` are given, `-j` wins.

Example document (the Windows script emits the same shape):

```json
{
  "schema_version": "1.0",
  "tool": "privchk-linux",
  "tool_version": "2.2.0",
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

### `-r` / `--report` — Markdown findings report

```sh
sh privchk-linux.sh -r
sh privchk-linux.sh --report -o findings.md
```

Emits Markdown on stdout instead of the human table — one `###` heading per finding, grouped
under a `##` heading per severity tier, with target/section/severity/type/evidence/
recommendation/reference bullet points. Meant to be pasted straight into a SysReptor finding or
an Obsidian vault note.

### `PRIVCHK_SUDOPASS` — known-password `sudo -l`

```sh
PRIVCHK_SUDOPASS='hunter2' sh privchk-linux.sh
```

If you already know the user's password, the sudo section runs `sudo -l` with it and parses the
rules, instead of stopping at a password prompt.

## Example output

```
----------------------------------------------------------------------
  privchk-linux v2.2.0  -  lowpriv@host  -  Tue Dec  1 18:14:57 UTC 2026
----------------------------------------------------------------------
Report-only: nothing was modified or exploited. Severity = how directly usable the finding is.
Legend: [CRIT] near-certain  [HIGH] strong lead  [MED ] worth a look  [LOW ] context  [INFO] fact

 PRIORITY SUMMARY   CRIT 11 | HIGH 13 | MED 10 | LOW 1 | INFO 1
----------------------------------------------------------------------
[CRIT] 1. System, identity, kernel: User is in group 'docker'
        -> docker run -v /:/mnt --rm -it alpine chroot /mnt sh  == root on host [GTFOBins docker]
[CRIT] 2. Sudo / doas rights: sudo (root) NOPASSWD: /usr/bin/find is a GTFOBins binary (find)
        -> sudo /usr/bin/find ... -> shell/file read/write (https://gtfobins.github.io/gtfobins/find/#sudo)
[CRIT] 3. SUID/SGID & capabilities: SUID /usr/local/bin/python3 (owner root) is a GTFOBins binary
        -> https://gtfobins.github.io/gtfobins/python3/#suid  e.g. python3 -c 'import os;os.setuid(0);...'
[CRIT] 4. Sensitive files & permissions: /etc/shadow is READABLE
        -> Crack: hashcat -m 1800 (sha512crypt) ... ; john --wordlist=rockyou
...
(run with -v for full per-section detail)
```

## Check-sections

| # | Section | What it flags |
|---|---|---|
| 1 | System / identity / kernel | `id`, OS release, dangerous group membership (docker, lxd, disk, shadow, sudo/wheel…), kernel & sudo/pkexec/screen CVE-range versions, GameOver(lay) precondition, hardening sysctls, secret env vars, tooling |
| 2 | Sudo / doas | `sudo -l` parsed rule by rule: `NOPASSWD`/`SETENV`/wildcards, GTFOBins match on each allowed binary, writable targets, `env_keep`/`!authenticate`, sudoers read/writability |
| 3 | SUID/SGID & capabilities | every SUID/SGID file (stock-OS allowlist filtered), GTFOBins match, owner mismatch, `getcap -r /` with per-capability severity |
| 4 | Sensitive files & permissions | `/etc/passwd`/`shadow`/`group` read/writability, extra UID-0 accounts, world-writable `/etc`, NFS `no_root_squash`, writable sockets, PATH hygiene, PAM `nullok`, interpreter search-path hijack |
| 5 | Cron & scheduled execution | cron files parsed for writable targets, writable `PATH=` dirs, wildcard-injection patterns, systemd timers, `at` queue, optional process-watch |
| 6 | systemd / init / services / processes | writable unit files + their `ExecStart=` targets, writable init scripts, root processes with a writable binary, secrets on command lines, readable `/proc/<pid>/environ` |
| 7 | Network | interfaces/routes/ARP, listening sockets, loopback-only pivot targets, active no-auth checks against local MySQL/PostgreSQL/Redis |
| 8 | Credentials & interesting files | history files, SSH/TLS private keys, writable `authorized_keys`, hijackable ssh-agent sockets, credential-shaped config files, backups, optional deep grep |
| 9 | Containers / virtualisation / cloud | Docker/LXC/K8s indicators, reachable `docker.sock`, service-account tokens, `NoNewPrivs`/seccomp, cloud CLI configs |
| 10 | Installed software | privesc-relevant package versions, `/opt` and `/usr/local` custom binaries |
| 11 | Advanced / edge cases | `core_pattern` pipe abuse, `modprobe_path`, writable `binfmt_misc`, cgroup-v1 `release_agent`, polkit CVE-2021-3560, `needrestart`, `sudoedit` CVE-2023-22809, `runc` CVE-2024-21626, AppArmor/SELinux, writable udev/dbus/polkit rule dirs |

## Noise / visibility

This runs locally in whatever shell you already have — "noise" here means host-based
logging/EDR, not network IDS:

- **Quiet** (plain reads of normal files/paths): most of sections 1, 3, 4, 6, 7, 9, 10, 11.
- **Likely to show up in host logs/EDR**: any `sudo`/`sudo -l` invocation (section 2 — sudo
  command auditing, auth logs), reading `/etc/shadow` or other account-DB files, the broad
  SUID/capability filesystem walk (`find /` across the whole disk — section 3), `-d`'s recursive
  grep across home/web/config dirs (section 8 — a burst of file-open events), and `-w SECS`
  (section 5 — repeated `ps` polling every second looks like process-monitoring behaviour to an
  EDR, not a one-shot enumeration).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Normal completion (run finished, or `-h`/`--help` printed usage) |
| `1` | Could not create a working temp directory |
| `2` | Bad arguments — unknown flag, or `-w` given a non-numeric value |
| `130` | Interrupted (`SIGINT`/`SIGTERM`, e.g. Ctrl-C) |

## Robustness

- Full-disk `find` prunes network mounts and is wrapped with `timeout`; `arp -an` avoids reverse DNS — no stalls.
- POSIX `sh` with every non-core tool feature-detected and given a fallback, so it runs on old targets.
- Control/escape characters are stripped from enumerated data (file names, cron lines, history) so a hostile filename can't inject terminal escapes.
