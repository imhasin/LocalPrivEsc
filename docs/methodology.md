# Methodology & flow

How privchk fits into a real engagement, and which flag to reach for in which situation.

## The default is the whole point

Run it with **no flags** first. The default view is the prioritised findings table only — not a
dump — so you read top-down and act on the CRIT/HIGH lines immediately. Severity is
*exploitability*:

- **CRIT** — directly usable / near-certain vector (sudo NOPASSWD on a GTFOBins binary, docker
  group, writable cron/service/SUID target, readable `/etc/shadow`, `AlwaysInstallElevated`
  both-set, a `SeImpersonate`-class token).
- **HIGH** — strong lead that usually needs one more step or a confirmation.
- **MED / LOW / INFO** — context. Lower confidence, not "safe".

Every CVE mention auto-generates an NVD link and every GTFOBins hit links to the exact technique
page, so the next move is one click away — and nothing is fetched from the target to produce them.

## Which flag, when

| Situation | Reach for |
|---|---|
| First look at an unfamiliar box | no flags — read the summary, act on CRIT/HIGH |
| A flagged section looks interesting, you want the raw data | `-v` / `-Verbose2` (cheap — nothing extra is collected) |
| Hunting for credentials in files | `-d` (Linux) / `-Deep` (Windows) — slowest part, skip on the first pass |
| You suspect a cron / systemd-timer job | `-w 60` (Linux) — pspy-style process diff |
| You know the user's password | `PRIVCHK_SUDOPASS=...` (Linux) so `sudo -l` parses the rules |
| A list got truncated | `-F` / `-Full` |
| Saving a copy / piping to a pager | `-o` / `-OutFile`; add `-c` (Linux) to force colour through a pipe |

## A typical Linux pass

1. `sh privchk-linux.sh` — read the priority summary. Chase the top CRIT first.
2. For the section that CRIT came from, `sh privchk-linux.sh -v` to read the raw enumeration and
   confirm the finding by hand (a HIGH is a lead, not proof).
3. If nothing lands and you suspect a scheduled job, `sh privchk-linux.sh -w 60`.
4. If you're after password reuse, `sh privchk-linux.sh -d` and feed anything found into the
   sudo / SSH / service paths above.
5. Keep a copy with `-o report.txt` for the write-up.

## A typical Windows pass

1. `powershell -ep bypass -f .\privchk-windows.ps1` — read the summary; `SeImpersonate`,
   `AlwaysInstallElevated`, unquoted service paths and writable service binaries are the usual
   first wins.
2. `-v` on the service / token sections to read the raw detail, then confirm writability with
   `accesschk.exe -w` (the authoritative cross-check; privchk matches the current token's SIDs
   plus broad principals, so it can miss an exotic nested-group grant).
3. `-Deep` when you want to sweep user/web/ProgramData directories for stored secrets.

## What it will not do

No exploitation, no payload generation, no process injection, no changes to the system. privchk
reads, lists and flags — selecting and firing the vector stays a deliberate manual step.
