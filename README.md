# privchk — Linux & Windows privesc enumeration checkers

Two standalone, report-only enumeration scripts: `privchk-linux.sh` and
`privchk-windows.ps1`. They read local configuration, list what they find, and flag
likely privilege-escalation vectors with a severity and a "why / what to try" pointer
for each finding. **Neither script modifies the system, writes outside a
temp dir (or an explicit `-o`/`-OutFile`), or runs an exploit.** They enumerate and
report only — picking the right vector and exploiting it is still a manual step.

**Built for running cold and unattended on an unfamiliar box** — see "Design for
unattended, time-boxed runs" below for what that means concretely (no internet/
exploit-DB calls from the target, old-PowerShell/old-coreutils tolerance, stall
prevention, and prioritisation tuned to what actually matters).

## Why not just use linPEAS/winPEAS as-is

Took the structure and idea from the usual tools, kept here as design notes:

- **linPEAS / winPEAS**: huge, unsectioned walls of colour-coded text. Extremely
  thorough but the signal is buried — you still have to read hundreds/thousands of
  lines to find the 3 things that matter. No severity grouping, no "what to try"
  pointer, color is the only priority signal and it's easy to miss on a long line.
- **LinEnum**: similar wall-of-text problem, dated, no capability/GTFOBins awareness.
- **linux-smart-enumeration (lse)**: good level system (0-3), but still prints in
  fixed section order rather than by actual severity, and the "high value" bar is
  binary rather than graded.
- **PowerUp / Seatbelt / PrivescCheck**: solid individual checks but each tool only
  covers part of the surface (PowerUp = services/paths/creds, Seatbelt = broad but
  verbose non-prioritised dump, PrivescCheck = good breadth, still mostly flat output).
- Common gap across all of them: they tell you *what* is wrong but rarely connect it
  back to *why it matters* or *what the next command is* in one line.

### What this pair does differently
1. **Flagged-only by default** — only the prioritised findings table prints unless you
   pass `-v` (Linux) / `-v`/`-Verbose2` (Windows). Every check still runs regardless;
   `-v` only adds the full per-section raw-enumeration detail on top.
2. **Every finding carries a search/reference link**, not just a hint sentence: a CVE
   mention auto-generates an NVD link (`https://nvd.nist.gov/vuln/detail/CVE-...`), and
   GTFOBins findings link straight to the right technique page
   (`https://gtfobins.github.io/gtfobins/<bin>/#suid`, `#sudo`, `#capabilities`, etc.).
3. **Severity reflects exploitability, not just "is this unusual"**: e.g. a SUID
   GTFOBins binary owned by root is CRIT; the same binary with a non-default owner is
   still HIGH even if it's not on the GTFOBins list, because owner mismatch alone is
   often enough. Default-OS SUID binaries (mount, passwd, ping, ...) are filtered down
   so they don't drown out the three that matter.
4. **Each finding carries a direct next step**: a GTFOBins link with the right
   technique (`#suid`, `#sudo`, `#capabilities`), the exact `sudo`/`sc`/registry path
   to use, or a pointer to the specific manual check/tool that confirms it.
5. **Cross-checks version ranges** for a handful of high-value, easy-to-miss local
   root CVEs (Dirty COW, Dirty Pipe, Baron Samedit sudo, PwnKit, sudo chroot
   CVE-2025-32463) instead of leaving every kernel/package version as inert text.
6. **Explicit writable-path and ACL testing**, not just "is this file owned by root":
   cron/systemd/services/scheduled tasks/autoruns are all checked for whether *this
   user* can actually write the binary, its directory, or the unit/task/registry
   object that points at it — the GTFOBins-style one-liner is only shown when it's
   actually reachable.
7. Known gaps carried over honestly (see "Limits" below) rather than pretending full
   coverage — same approach the peas-triage tool in this project already takes.

## privchk-linux.sh

POSIX `/bin/sh` (tested on `dash` and `bash`), standard tools only — nothing to
install, runs on a bare target or Kali as-is.

```
sh privchk-linux.sh                 # flagged-only report (default), colour if a terminal
sh privchk-linux.sh -v               # + full per-section detail (raw enumeration)
sh privchk-linux.sh -n -o report.txt   # no colour, also save to a file
sh privchk-linux.sh -d               # + deep recursive credential grep (slower)
sh privchk-linux.sh -w 30            # + watch processes for 30s (pspy-style, cron/timer catcher)
PRIVCHK_SUDOPASS='mypassword' sh privchk-linux.sh   # run sudo -l with a known password
```

Flags: `-h` help, `-n` force no colour, `-c` force colour, `-d` deep grep, `-F` don't
truncate long lists, `-v` verbose (also print full detail — **default is flagged-only**),
`-w SECS` process watch, `-o FILE` save report.

### What it checks (11 sections)
1. **System / identity / kernel** — `id`, OS release, dangerous group membership
   (docker, lxd, disk, shadow, sudo/wheel, adm, staff...), kernel & sudo/pkexec/screen
   version ranges against known local-root CVEs, GameOver(lay) precondition check
   (overlayfs + unprivileged user namespaces on Ubuntu, CVE-2023-2640/32629),
   hardening sysctls, secret-looking env vars, available tooling (compilers, transfer
   tools).
2. **Sudo / doas** — parses `sudo -l` rule by rule: `NOPASSWD`/`SETENV`/wildcards,
   GTFOBins matching on every allowed binary, writable target binaries/scripts/dirs,
   `env_keep`/`!env_reset`/`!authenticate` Defaults, sudoers/sudoers.d/doas.conf
   readability and writability.
3. **SUID/SGID & capabilities** — every SUID/SGID file, filtered against a
   default-OS-binary allowlist so stock `mount`/`ping`/`passwd` don't crowd out real
   findings, GTFOBins matching, owner mismatches, `getcap -r /` with per-capability
   severity (`cap_setuid`/`cap_dac_override`/etc.).
4. **Sensitive files & permissions** — `/etc/passwd`/`shadow`/`group` read/writability,
   extra UID-0 accounts, password hashes in passwd, world-writable files/dirs under
   `/etc` (including `modprobe.d`/`modules-load.d`), `cron.*`, `systemd`, `init.d`,
   `sudoers.d`, NFS `no_root_squash`, fstab/mount credentials, writable sockets
   (docker.sock, root tmux/screen), other users' homes, PATH hygiene (empty/`.`/writable
   entries), PAM `nullok`/`pam_permit.so` misconfig, interpreter search-path hijack
   (writable dirs in `PYTHONPATH`/`PERL5LIB`/`RUBYLIB`/`NODE_PATH`/`GEM_PATH`).
5. **Cron & scheduled execution** — every cron file/dir parsed for writable targets,
   writable `PATH=` dirs, wildcard-injection patterns (`tar`/`rsync`/`chown`/`chmod`),
   periodic `cron.{hourly,daily,...}` writability, systemd timers, `at` queue, optional
   process-watch for short-lived (cron/timer) processes.
6. **systemd/init/services/processes** — writable unit files and their
   `ExecStart*=` targets, writable init.d scripts, root processes with a writable
   binary/script, secrets on command lines, readable `/proc/<pid>/environ` of other
   users' processes, interesting root-owned services (DB/web/etc. for version lookup).
7. **Network** — interfaces/routes/ARP, listening sockets (via `ss`/`netstat`, with a
   `/proc/net/tcp` fallback when neither exists), loopback-only services flagged as a
   tunnelling target, established connections, active no-auth checks against local
   MySQL/MariaDB (`root`, no password), PostgreSQL (`postgres`, no password), and Redis
   (unauthenticated `PING`) when their client binaries are present.
8. **Credentials & interesting files** — shell/tool history files, SSH/TLS private
   keys (vs. public certs, which are filtered out), writable `authorized_keys`/`.ssh`,
   accessible ssh-agent sockets belonging to another user (signing-without-the-key
   hijack), a broad list of app/credential config files (`.env`, `wp-config.php`, `.git-
   credentials`, `.my.cnf`, kube/cloud configs, etc.) checked for actual
   credential-shaped content, backups/archives/dumps, mail spool, sqlite DBs, optional
   deep recursive grep.
9. **Containers/virtualisation/cloud** — Docker/LXC/K8s indicators, reachable
   `docker.sock`, service-account tokens, `NoNewPrivs`/seccomp status, cloud CLI
   configs.
10. **Installed software** — privesc-relevant package versions (dpkg/rpm), `/opt` and
    `/usr/local` custom binaries for manual follow-up.
11. **Advanced / edge-case checks** — `core_pattern` pipe-abuse (writable handler or
    writable sysctl itself), `modprobe_path` pointing at or being a writable binary,
    writable `binfmt_misc/register` (custom interpreter registration), cgroup v1
    `release_agent`/`notify_on_release` container escape, polkit/accountsservice
    `CVE-2021-3560` pointer, `needrestart` <3.8
    (`CVE-2024-48990/48991/48992`), `sudoedit` arbitrary-file-write range
    (`CVE-2023-22809`, sudo 1.8.0–1.9.12p1), `runc` <1.1.12 (`CVE-2024-21626`),
    AppArmor/SELinux enforcement state, writable `limits.conf`/`limits.d`, writable
    udev/dbus/polkit rules directories (root-trusted, same pattern as cron/systemd).

## privchk-windows.ps1

PowerShell (Windows PowerShell 5.1 or `pwsh` 7+), no external modules — pure
.NET/WMI/registry/native-cmdlet calls, degrades gracefully when a cmdlet (e.g.
`Get-ScheduledTask`, `Get-LocalGroupMember`) isn't present by falling back to the
classic `net`/`schtasks`/`sc.exe` tools.

```
powershell -ep bypass -f .\privchk-windows.ps1                       # flagged-only (default)
powershell -ep bypass -f .\privchk-windows.ps1 -v                    # + full per-section detail
powershell -ep bypass -f .\privchk-windows.ps1 -Deep -OutFile report.txt
powershell -ep bypass -f .\privchk-windows.ps1 -Full -NoColor
```

Flags: `-Deep` (recursive password-like string grep over Users/inetpub/ProgramData/
ProgramFiles — slower), `-Full` (don't truncate lists), `-v` / `-Verbose2` (also print
full detail — **default is flagged-only**; named `Verbose2` because `-Verbose` is a
reserved common parameter, `-v` is the short form), `-NoColor`, `-OutFile <path>`.

### What it checks (10 sections)
1. **System / identity / OS** — `whoami /all`, OS build, UAC state
   (`EnableLUA`/`ConsentPromptBehaviorAdmin`), local Administrators membership check
   against the current user, process integrity level and UAC split-token detection
   (Administrators member running at Medium/Low — the registry-hijack auto-elevate
   bypasses via fodhelper/computerdefaults/sdclt/eventvwr apply here), installed
   hotfixes (for manual WES-NG cross-check —
   deliberately *not* auto-matched against CVEs, to avoid false "vulnerable" claims
   without a precise KB diff), secret-looking environment variables.
2. **Token privileges** — parses `whoami /priv` and flags every privilege with a
   known abuse path: `SeImpersonate`/`SeAssignPrimaryToken` (potato-family CRIT, with
   an OS-build-aware note on which Potato variant actually works — classic JuicyPotato
   is patched from 1809/Server 2019 on, PrintSpoofer/GodPotato/RoguePotato needed
   after that), `SeBackup`/`SeRestore`/`SeTakeOwnership`/`SeDebug`/`SeLoadDriver`/
   `SeTcb` (HIGH).
3. **Services** — unquoted service paths with a space (and whether a writable
   prefix directory actually exists for it), writable service binaries/script targets,
   writable service binary directories (DLL sideload), writable service registry keys,
   a heuristic SDDL scan (`sc sdshow`) per-service and SCM-wide (`sc sdshow scmanager`)
   for broad write/config grants, writable PATH dirs.
4. **Scheduled tasks, startup & AlwaysInstallElevated** — SYSTEM/Admin/highest-
   run-level scheduled tasks with writable action binaries or directories, writable
   Run/RunOnce registry keys and their target binaries, writable Startup folders,
   `AlwaysInstallElevated` in both HKLM and HKCU (both required to be exploitable —
   flagged MED if only one is set, CRIT if both are).
5. **Stored credentials & secrets** — unattended/sysprep install files, SAM/SYSTEM
   hive backup locations, live-hive ACL anomaly check (`CVE-2021-36934`/HiveNightmare —
   Everyone/Users able to read `SAM`/`SYSTEM`/`SECURITY` directly), DPAPI master-key
   file presence under the user and system Protect folders, PuTTY saved sessions,
   saved RDP connection targets/`.rdp` files with a username set, non-core named pipes
   worth a manual ACL check, Wi-Fi profiles with a recoverable stored key, third-party
   credential/config files (mRemoteNG, FileZilla, KeePass config, Pidgin), saved
   Chrome/Edge/Firefox login-data presence, Windows Vault stored credential/web
   credential entries (`vaultcmd`), Credential Manager target list,
   Group Policy Preferences `cpassword` (MS14-025, decrypts with the fixed public AES
   key), web.config/appsettings connection strings, PowerShell history for typed
   credentials, plaintext `AutoAdminLogon` registry password, optional deep recursive
   grep.
6. **Filesystem & registry permissions** — top-level privileged directories
   (`Program Files`, `ProgramData`, `%SystemRoot%`) and per-app subdirectories writable
   by the current user, other users' profile directories that are writable or whose
   Desktop/Documents/Downloads are listable, writable PATH entries, writable HKLM
   subtrees, WDigest/LSA protection hardening state (context).
7. **Network** — IP config, listening TCP ports (with a `netstat -ano` fallback),
   loopback-only services flagged as a tunnelling target, firewall profile state.
8. **Installed software & drivers** — installed-program list for manual
   searchsploit/advisory lookup, SCCM client presence (local policy-execution/NAA
   credential abuse surface), running kernel drivers with a writable file
   (kernel-mode code execution on next load), a curated name-match against
   third-party agents/management tools with a documented history of local-privesc
   CVEs (Veeam, Lansweeper, Druva inSync, Checkmk Agent, Docker Desktop, PDF24,
   Ivanti, SolarWinds, ManageEngine, etc. — version shown for you to confirm against
   the advisory yourself, no hardcoded "vulnerable if < X" logic).
9. **Misc** — registered AV/EDR products, SMB shares with a writable backing path,
   WSL presence, clipboard credential-looking content.
10. **Advanced / edge-case checks** — Print Spooler state vs. PrintNightmare policy
    (`CVE-2021-34527`), WebClient/WebDAV service (UNC-coercion enabler), WSUS over
    plain HTTP (WSUSpendu/PyWSUS-style trojaned-update risk), Windows Defender
    exclusion paths that are themselves writable, cached-domain-logon count, LAPS
    presence, writable system-drive root, writable Scheduled Tasks definition folder
    (plant a raw task XML directly), `AppInit_DLLs` global DLL injection, loaded
    drivers matched against known BYOVD-abused names (verify against loldrivers.io).

## Output format (both scripts)

```
──────────────────────────────────────────────────────────────────
  privchk-<os> vX.Y  -  user@host  -  date
──────────────────────────────────────────────────────────────────
Report-only: nothing was modified or exploited. Severity = how directly usable the finding is.
Legend: [CRIT] near-certain  [HIGH] strong lead  [MED] worth a look  [LOW] context  [INFO] fact  (underlined) link to copy out

 PRIORITY SUMMARY   CRIT n | HIGH n | MED n | LOW n | INFO n
──────────────────────────────────────────────────────────────────
[CRIT] <section>: <finding title>
        -> <why it matters / what to try, often tied to notes §x>
           search: <auto-generated NVD link, or a GTFOBins-style link inline in the hint>
...
(run with -v to also print the full per-section detail / raw enumeration)
──────────────────────────────────────────────────────────────────
Done (Ns). Manual follow-ups: ...
```

Colour (on by default when stdout is a terminal; `-n`/`-NoColor` turns it off, `-c`
forces it even when piping to `less -R`): CRIT is bold white-on-red, HIGH bold red, MED
bold yellow, LOW cyan, INFO green, section/banner bars are a blue block, and every
search/reference link is underlined so it reads as something to copy, not just text.

With `-v` (Linux) / `-v`/`-Verbose2` (Windows), a second section is appended after the
summary:

```
 FULL DETAIL (everything enumerated, by section)
──────────────────────────────────────────────────────────────────
 1. <section title>
  <sub-block label>
    <raw enumerated data, truncated at 150 lines unless -F/-Full>
  [SEV ] <finding, repeated inline where it occurred>
        -> <hint>
           search: <link>
...
```

The summary is a *filtered view*, not a separate pass — every check still runs and
every raw result still lands in the detail section; `-v` only changes what's printed,
never what's collected. Default (no `-v`) is flagged-only, matching how you'd actually
triage under time pressure: read the summary first, drop to `-v` only for a section you
need to dig into.

Each section's full-detail block also ends with a **`Next:`** line — the manual
follow-up, tool, or resource worth checking for that section (e.g. "cross-reference
versions against searchsploit", "run `accesschk.exe -w` for an authoritative ACL
check"). It's gated behind `-v`/`-Verbose2` the same as everything else in the detail
section, and it's there to point at what to dig into next, not to repeat what's
already in the findings above it.

## Verification performed

- **Linux (`privchk-linux.sh`)**
  - `sh -n privchk-linux.sh` — POSIX syntax check: clean.
  - `shellcheck -s sh privchk-linux.sh` — zero errors; a handful of `info`-level style
    notes (`SC2012` ls-vs-find, `SC2009` ps-vs-pgrep, `SC2086` word-splitting on an
    already-controlled variable) plus two `SC2043` warnings on intentional
    single-item `for` loops (used for readability/symmetry with the multi-item loops
    beside them) — all reviewed and left as-is since none affect correctness.
  - Actually executed end-to-end under both `bash` and `dash` on a live Linux
    container, as root and with default sandbox tooling (`getcap`, no `ss`/`netstat`
    fallback path exercised, etc.) — exit code 0, all 11 sections completed
    (including the new edge-case section), no runtime errors, both the default
    flagged-only mode and `-v` (full detail) exercised.
  - Re-ran after adding the v2 additions (search links, `-v` flag, section 11):
    `sh -n` clean, `shellcheck` still zero errors (info-level count: 14, same
    categories as before), confirmed the auto NVD link renders correctly for a live
    CVE-tagged finding (`sudo` chroot CVE-2025-32463 in this container).
  - Re-ran again after the unattended-run hardening pass (NFS/CIFS mount pruning,
    `timeout` wrapping, elapsed-time footer): `sh -n` clean, `shellcheck` still zero errors
    (info-level count: 15, plus the two pre-existing `SC2043` warnings noted above),
    full run completed in ~11s under `bash` and ~5s under `dash` with no stderr
    output, confirmed the `Done (Ns)` timing line prints correctly.
  - Re-ran once more after the colour/cosmetic pass (box-drawn banners, colour legend,
    distinct link colour): `sh -n` clean, `shellcheck` unchanged (zero errors, same
    info/warning notes), full run exit 0 with `-n` (no colour) and `-c` (forced colour,
    confirmed the ANSI codes and box-drawing characters render as expected via
    `cat -v`).
  - Found and fixed a real signal-to-noise bug during testing: public CA certificate
    bundles (`cacert.pem`, `ssl-cert-snakeoil.pem`) were being flagged as "credential
    containers" purely by file extension; now content-checked (`BEGIN CERTIFICATE`
    without `PRIVATE KEY` is skipped as non-secret).
  - Not exercised live: the writable-path/ACL findings require a genuinely
    misconfigured low-privilege account to trigger (running as root makes every `-w`
    test trivially true, so those branches are intentionally skipped with an INFO note
    when `uid=0`). Verified instead by code reading: `wr()` wraps the standard `-w`
    test and is used consistently everywhere a "can I write this" decision is made.
  - The `-w` process-watch (pspy-style) flag was smoke-tested for a few seconds to
    confirm it diffs process snapshots without erroring.
  - Latest pass (v2.1): added the GameOver(lay) precondition check (Ubuntu +
    overlayfs + unprivileged userns), PAM `nullok`/`pam_permit.so` detection,
    interpreter search-path hijack checks (`PYTHONPATH`/`PERL5LIB`/`RUBYLIB`/
    `NODE_PATH`/`GEM_PATH`), ssh-agent socket hijack detection, active no-auth checks
    against local MySQL/PostgreSQL/Redis, `modprobe_path`/`binfmt_misc` writable
    checks, an expanded GTFOBins list (`nvim`, `irb`/`pry`, `zypper`, `yarn`, and a
    handful of others), and a per-section `Next:` pointer. Verified with
    `apt-get install shellcheck` (zero errors), `sh -n` clean, and a full live run
    under both `bash` and `dash` on a live container — confirmed the PAM `nullok` and
    GameOver(lay)-precondition findings both fire genuinely against that container's
    own config, and confirmed `Next:` lines only appear with `-v` (same gating as the
    rest of the detail section).

- **Windows (`privchk-windows.ps1`)**
  - This sandbox is Linux-only and this session's execution policy does not allow
    running a freshly-downloaded `pwsh` binary (or installing one via a new apt
    repository) even for a harmless `--version`/parse check — both were blocked by
    the environment's own safety controls. **The script was therefore not executed
    live.** This is a real limitation worth knowing before relying on it unmodified.
  - What was done instead:
    - Full manual line-by-line read-through of all 9 check functions plus the
      report renderer.
    - Automated brace/paren/bracket/quote balance check (Python, state-machine that
      tracks PowerShell single/double-quote strings including `` `" `` and doubled
      `''`/`""` escapes, and skips `#` comments and `<# #>` blocks) — balanced before
      and after every edit.
    - Found and fixed two real bugs this way:
      1. `Test-Path "...wsl.exe" -or (Get-Command ...)` — `-or` was being passed as
         if it were a `Test-Path` parameter instead of combining two boolean
         expressions; wrapped in parens.
      2. A UNC path built as `"\\\\$env:USERDNSDOMAIN\SysVol"` had four backslashes
         where PowerShell double-quoted strings (no backslash escaping) needed two —
         fixed to `"\\$env:USERDNSDOMAIN\SysVol"`.
    - Removed dead code found during review (an unused `GBase` helper function and
      two assigned-but-never-read variables).
    - Checked every `-match`/regex pattern against representative strings by hand
      (e.g. confirmed the unquoted-service-path regex does *not* false-positive on
      `C:\Windows\System32\svchost.exe -k netsvcs`, and does correctly fire on
      `C:\Program Files\Vendor\App\app.exe` run unquoted).
  - The v2 additions (`-v`/`Verbose2` flag, `Get-AutoLink` CVE-to-NVD helper, and the
    new `Chk-EdgeCases` section) went through the same two checks after being added:
    brace/paren/bracket balance re-confirmed (451/451, 254/254, 113/113), and a fresh
    manual read for quoting issues — in particular the embedded doubled single-quote
    (`host''s`) and literal double quotes inside a single-quoted `-Hint` string, and
    the `"$env:SystemDrive\"` trailing-backslash case (backslash is not an escape
    character in PowerShell double-quoted strings, so this is literally `C:\`, which
    is what's intended).
  - The unattended-run hardening pass (PS2/old-Windows compatibility, stall guards) went through
    the same balance check again (460/460 parens, 277/277 braces, 117/117 brackets at
    that point) plus a correctness-focused re-read specifically for: (a) every place a
    PS3+-only cmdlet/parameter was called without a `try/catch` that would actually
    catch a "command not recognized" error on an older host — found and fixed three
    (`Get-NetIPAddress`, `Get-NetTCPConnection`, `Get-NetFirewallProfile` all had only
    `-ErrorAction SilentlyContinue`, which does not suppress that specific error; and
    two `Get-ChildItem -File`/`-Directory` calls, PS3+ switches, replaced with the
    PS2-safe `PSIsContainer` filter); (b) the `Get-WmiOrCim` fallback's one real type
    hazard, `Win32_OperatingSystem.InstallDate` coming back as a raw DMTF string from
    `Get-WmiObject` instead of a `DateTime` from `Get-CimInstance` — added
    `ConvertFrom-WmiDate` and fixed the one place that subtracted it from `Get-Date`
    (would otherwise have thrown on the WMI fallback path specifically).
  - **Recommendation**: run it once on a disposable VM or lab target before relying on
    it for anything that matters, exactly as you'd sanity-check any new tool.
    Everything above constitutes careful static review, not a live execution
    confirmation.
  - Earlier pass (v2.1): surveyed the real winPEAS (PEASS-ng) C# source to check for
    high-value categories this script was missing, then wrote original PowerShell
    logic for the ones that fit a standalone-host scope — saved RDP connection
    targets/`.rdp` files, non-core named pipe enumeration, recoverable Wi-Fi stored
    keys, a broader third-party credential/config file sweep (mRemoteNG, FileZilla,
    KeePass, Pidgin), and a curated vendor-name match for agents with a history of
    local-privesc CVEs. Re-ran the balance check after (357/357 parens, 295/295
    braces, 90/90 brackets) plus a manual read of each new block. Deliberately left
    out of scope: Active Directory-specific checks (a standalone box isn't
    domain-joined), cloud/IMDS metadata checks (no cloud targets here), and full
    DPAPI master-key decryption (report-only tool — presence is noted, decryption is
    a manual follow-up step by design).
  - Latest pass (v2.2): added UAC split-token / auto-elevate-bypass-precondition
    detection, an OS-build-aware Potato-variant hint, an SCM-wide DACL check (`sc
    sdshow scmanager`, matched only on the unambiguous `GA`/`GW` generic rights —
    deliberately not matching a specific SCM access-mask bit that couldn't be
    confirmed against an authoritative source), a live-hive ACL anomaly check for
    HiveNightmare (`CVE-2021-36934`), DPAPI master-key presence listing, saved
    Chrome/Edge/Firefox login-data presence, a Windows Vault check, an other-users'-
    profile writability/listability check, an SCCM client presence check, and a
    per-section `Next:` pointer. Also found and fixed a real word-boundary bug in the
    existing `Test-AclWritable` helper (and its new `Test-AclReadable` sibling): an
    unanchored `Write`/`Read` in the rights regex was matching inside
    `WriteAttributes`/`ReadAttributes`/`*ExtendedAttributes`, which are metadata-only
    grants, not actual content access — both now use a word-boundaried pattern.
    Verified with the same brace/paren/bracket/quote balance check as every previous
    pass (clean before and after), plus a manual read of every new block; no live
    PowerShell execution, for the same reason noted above.

## Known limits (both tools, stated up front rather than discovered the hard way)

- Severity is a heuristic, same as every tool in this category (linPEAS included) —
  always sanity-check a CRIT/HIGH manually before relying on it; a LOW/INFO is not
  "safe", just lower-confidence.
- GTFOBins/potato-family/CVE-range lists are maintained by hand in the script and will
  drift out of date — cross-check anything load-bearing against gtfobins.github.io /
  the CVE advisory directly.
- Kernel/package CVE-range checks are version-number heuristics; distro backports
  routinely fix a CVE while keeping an old-looking version string, so a HIGH kernel/
  sudo/pkexec finding is a strong *lead*, not a confirmed vulnerability — the hint text
  says so explicitly.
- Neither script replaces manual follow-up: GTFOBins for the exact technique,
  searchsploit/WES-NG for version-matched exploits, accesschk.exe for authoritative ACL
  confirmation on Windows.
- Windows ACL checks (`Test-AclWritable`) match on the *current* token's SID and group
  SIDs plus a few well-known broad principals (Everyone/Users/Authenticated Users) by
  name; a more exotic nested-group grant could be missed — `accesschk.exe -w` is the
  authoritative cross-check mentioned in the script's own notes.
- No exploitation, no payload generation, no process injection — by design. Both
  scripts only read, list, and flag.

## Design for unattended, time-boxed runs

Both scripts were reviewed and changed with one specific target in mind: running them
cold and unattended on an unfamiliar box, with no internet from the target and no time
to debug a crash. Concretely:

- **No network calls from the target, ever.** Every CVE/GTFOBins/loldrivers reference
  is printed as a plain-text URL to copy out and look up from your own machine — nothing
  is fetched, resolved, or reached out to at runtime. (The only exception is each
  script's own local enumeration, e.g. reading `/proc/net/tcp` or calling
  `Get-NetTCPConnection` — information *about* the network, not a call *out* to it.)
- **Stall prevention**, since a hung script with the clock running is worse than a
  script that misses something:
  - Linux: every full-disk `find` now prunes network filesystem mount points
    (NFS/CIFS/FUSE-remote/etc., detected live from `/proc/mounts`) in addition to the
    existing pseudo-fs/container exclusions, and is wrapped with `timeout 25` when
    `timeout` exists — a stale/slow mount can no longer hang the whole run. `arp -a`
    changed to `arp -an` (no reverse-DNS lookups that can stall on an isolated network).
  - Windows: dropped `Win32_Product` for the installed-software list — enumerating it
    triggers an MSI consistency/repair check on every package as a side effect, which
    is a well-documented multi-second-to-multi-minute stall; switched to the uninstall
    registry keys (same data, effectively instant, what winPEAS/PowerUp use too). Guarded
    the Group Policy Preferences SysVol check so it's only attempted on an actually
    domain-joined box (`$env:USERDNSDOMAIN` set) — most standalone targets aren't
    domain-joined, and `Test-Path` on an unreachable/malformed UNC path can hang
    waiting on a network timeout instead of failing fast.
  - Both scripts now print an elapsed-time line (`Done (Ns)`) at the end, so you can see
    at a glance that it actually finished and roughly how long it took.
- **Old-target tolerance:**
  - Linux: POSIX `/bin/sh`, tested on both `bash` and `dash`; every non-core tool
    (`ss`, `getcap`, `systemctl`, `crontab`, `aa-status`, `getenforce`, etc.) is
    feature-detected with `has()` and has a fallback or is skipped with a note — nothing
    assumes a modern/full distro.
  - Windows: replaced every `Get-CimInstance` call with a `Get-WmiOrCim` helper that
    falls back to `Get-WmiObject`, so the script still runs on Windows PowerShell 2.0
    (e.g. an unpatched Windows 7 / Server 2008 R2 box) where `Get-CimInstance` doesn't
    exist at all. Replaced the PS3+-only `-File`/`-Directory` switches on
    `Get-ChildItem` with the PS2-safe `PSIsContainer` filter. Wrapped
    `Get-NetIPAddress`/`Get-NetTCPConnection`/`Get-NetFirewallProfile` in `try/catch`
    with `netstat`/`ipconfig`/`netsh` fallbacks — these are Windows 8/Server 2012+
    cmdlets, and a bare `-ErrorAction SilentlyContinue` does **not** stop a "command not
    recognized" error from crashing the whole run on an older target; only `try/catch`
    does. `Get-SmbShare` (Win8+) now falls back to `Win32_Share` (works on very old
    Windows) the same way.
  - Both are single self-contained files — `scp`/paste onto the box, no dependencies,
    no setup.
- **Prioritisation matched to real-world frequency**: sudo NOPASSWD/GTFOBins,
  Docker-group membership, writable cron/service/SUID targets, and readable
  `/etc/shadow` are CRIT; AlwaysInstallElevated, unquoted service paths, and
  `SeImpersonate`-class privileges are CRIT/HIGH on Windows — these are the vectors
  that show up most often in practice, surfaced first by the default-flagged-only
  view so the highest-value findings are what you see first without scrolling.
