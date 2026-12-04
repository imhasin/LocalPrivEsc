# Windows manual — `privchk-windows.ps1`

Windows PowerShell 5.1 / 2.0 or `pwsh` 7+, no external modules (pure .NET / WMI / registry /
native cmdlets). Falls back from `Get-CimInstance` to `Get-WmiObject` so it runs on PowerShell 2.0
/ Windows 7, with `netstat`/`ipconfig`/`netsh` fallbacks for the Win8+ net cmdlets. Default output
is **flagged-only**; every check runs regardless of verbosity.

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 [-v] [-Deep] [-Full] [-NoColor] [-OutFile <path>] [-Json] [-Report]
```

## Flags

### `-v` / `-Verbose2` — verbose (full per-section detail)

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -v
```

Appends the full per-section raw enumeration after the priority summary. `-v` is the short form;
the parameter is named `Verbose2` because `-Verbose` is a reserved common parameter under
`[CmdletBinding()]`.

### `-Deep` — recursive credential grep

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -Deep
```

Recursively greps `Users` / `inetpub` / `ProgramData` / `ProgramFiles` for password-like strings.
Slower — add it when hunting credentials in files, not on a first pass.

### `-Full` — no truncation

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -Full
```

Prints long lists in full instead of capping them at 150 lines.

### `-NoColor` — disable colour

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -NoColor -OutFile report.txt
```

Disables coloured output — useful when piping or saving to a file.

### `-OutFile <path>` — save a copy

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -OutFile C:\Temp\privchk.txt
```

Writes a plain-text copy of the report to `<path>` as well as to the console.

### `-Json` / `-j` — shared finding-schema JSON

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -Json
powershell -ep bypass -f .\privchk-windows.ps1 -Json -OutFile findings.json
```

Emits ONE JSON document on stdout instead of the human table, in the same `schema_version
"1.0"` shape shared across imhasin's tools (`schema_version`/`tool`/`tool_version`/`target`/
`generated_at`/`findings[]`, each finding carrying `target`/`finding_type`/`severity`/
`evidence`/`timestamp`/`description`/`recommendation`/`metadata`) — see
[the Linux manual](linux.md) for the full field reference, it's identical. Built with the
built-in `ConvertTo-Json` (no extra module), which
needs **PowerShell 3.0+**; every other flag, including `-Report`, still works on PowerShell
2.0. If both `-Json` and `-Report` are given, `-Json` wins.

### `-Report` / `-r` — Markdown findings report

```powershell
powershell -ep bypass -f .\privchk-windows.ps1 -Report
powershell -ep bypass -f .\privchk-windows.ps1 -Report -OutFile findings.md
```

Emits Markdown on stdout instead of the human table — one `###` heading per finding, grouped
under a `##` heading per severity tier. Paste-in friendly for a SysReptor finding or an Obsidian
vault note. Works on PowerShell 2.0+ (no `ConvertTo-Json` dependency).

## Example output

```
──────────────────────────────────────────────────────────────────
  privchk-windows v2.2.0  -  CORP\user@HOST  -  date
──────────────────────────────────────────────────────────────────
 PRIORITY SUMMARY   CRIT 3 | HIGH 7 | MED 5 | LOW 2 | INFO 9
──────────────────────────────────────────────────────────────────
[CRIT] 4. Tasks/startup/AlwaysInstallElevated: AlwaysInstallElevated set in BOTH HKLM and HKCU
        -> msfvenom -f msi -> msiexec /quiet /i evil.msi  == SYSTEM
[HIGH] 2. Token privileges: SeImpersonatePrivilege is enabled
        -> potato-family (PrintSpoofer / GodPotato on this build) -> SYSTEM
[HIGH] 3. Services: unquoted service path with a writable prefix: C:\Program Files\...
        -> drop C:\Program.exe  (accesschk.exe -w to confirm)
...
(run with -v for full per-section detail)
```

## Check-sections

| # | Section | What it flags |
|---|---|---|
| 1 | System / identity / OS | `whoami /all`, OS build, UAC state, local-Administrators check, process integrity level + split-token detection, hotfixes (for WES-NG cross-check), secret env vars |
| 2 | Token privileges | `whoami /priv` parsed: `SeImpersonate`/`SeAssignPrimaryToken` (potato-family, OS-build-aware), `SeBackup`/`SeRestore`/`SeTakeOwnership`/`SeDebug`/`SeLoadDriver` |
| 3 | Services | unquoted service paths with a writable prefix, writable service binaries/dirs (DLL sideload), writable service registry keys, per-service + SCM-wide SDDL scan, writable PATH dirs |
| 4 | Scheduled tasks / startup / AlwaysInstallElevated | SYSTEM/Admin tasks with writable actions, writable Run/RunOnce keys + Startup folders, `AlwaysInstallElevated` HKLM+HKCU (CRIT only when both set) |
| 5 | Stored credentials & secrets | unattend/sysprep, SAM/SYSTEM backups, HiveNightmare (CVE-2021-36934), DPAPI master keys, PuTTY/RDP sessions, Wi-Fi keys, browser login-data, Windows Vault, GPP `cpassword` (MS14-025), connection strings, PowerShell history, `AutoAdminLogon` |
| 6 | Filesystem & registry permissions | writable privileged dirs/subdirs, other users' profiles, writable PATH entries, writable HKLM subtrees, WDigest/LSA hardening state |
| 7 | Network | IP config, listening ports, loopback-only services as pivot targets, firewall state |
| 8 | Installed software & drivers | installed programs, SCCM client, running kernel drivers with a writable file, name-match against third-party agents with local-privesc CVE history |
| 9 | Misc | registered AV/EDR, writable SMB share backing paths, WSL, clipboard credentials |
| 10 | Advanced / edge cases | Print Spooler vs. PrintNightmare policy, WebClient/WebDAV (UNC coercion), WSUS over HTTP, writable Defender exclusions, LAPS, writable system-drive root, writable task-definition folder, `AppInit_DLLs`, drivers matched against known BYOVD names |

## Noise / visibility

This runs locally in the current PowerShell session — "noise" here means host-based
logging/EDR, not network IDS. Most checks are quiet (plain reads of normal files/registry
keys). More likely to show up in host logs/EDR/AMSI: `whoami /priv` and `whoami /groups`
(common attacker-tooling signatures), `sc.exe sdshow`/ACL enumeration across every service
(section 3), reading LSA/WDigest and the live-hive ACL check (section 5 — looks like
credential-access tooling), `netsh wlan show profile ... key=clear` (reveals a Wi-Fi key —
very signature-able), and `-Deep`'s recursive content scan of Users/inetpub/ProgramData/
ProgramFiles (section 5 — a burst of file-open events).

## Exit codes

The script has no explicit exit-code logic: it always runs to completion and exits `0`.
PowerShell itself returns a non-zero exit code if an unknown parameter is passed (parameter
binding fails before the script body runs) or if the session is interrupted (Ctrl-C). There
is no `-h`/`-Help` switch — use `Get-Help .\privchk-windows.ps1 -Full` for the built-in
comment-based help instead.

## Robustness

- No `Win32_Product` (which triggers MSI repair); SysVol GPP check only on a domain-joined box.
- `Get-CimInstance` → `Get-WmiObject` fallback for PowerShell 2.0 / Windows 7.
- ACL checks match the current token's SIDs plus well-known broad principals; `accesschk.exe -w`
  is the authoritative cross-check for an exotic nested-group grant.

!!! warning "No head-to-head benchmark"
    The [benchmark](benchmark.md) covers `privchk-linux.sh` only. CI runs `privchk-windows.ps1`
    against a seeded Windows runner (see [Development](development.md)), which tests detection,
    but its coverage has not been compared with winPEAS, Seatbelt or PrivescCheck.
