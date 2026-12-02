# privchk

Two standalone, **report-only** privilege-escalation enumeration scripts:

- **`privchk-linux.sh`** — POSIX `/bin/sh` (tested on `dash` and `bash`), stdlib tools only.
- **`privchk-windows.ps1`** — Windows PowerShell 5.1 / 2.0 or `pwsh` 7+, no external modules.

Neither script modifies the system, writes outside a temp dir (or an explicit `-o`/`-OutFile`),
or runs an exploit. They enumerate and report, prioritised by **exploitability**
(CRIT > HIGH > MED > LOW > INFO). The default view is **flagged-only** — the prioritised
findings table, nothing else — so you act on the top of the list instead of scrolling a dump.

!!! note "No network from the target, ever"
    Every CVE/GTFOBins/loldrivers reference is a plain-text URL you look up from your own
    machine. Nothing is fetched at runtime, so the scripts are safe on an isolated/air-gapped
    host.

## Get it onto the box

No install, no dependencies. Copy the single file you need and run it.

=== "Linux"

    ```sh
    # scp / wget / paste — one file, no deps
    sh privchk-linux.sh                     # flagged-only report (default)
    sh privchk-linux.sh -v                  # + full per-section raw detail
    sh privchk-linux.sh -n -o report.txt    # no colour, also save to a file
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1          # flagged-only (default)
    powershell -ep bypass -f .\privchk-windows.ps1 -v       # + full per-section raw detail
    powershell -ep bypass -f .\privchk-windows.ps1 -Deep -OutFile report.txt
    ```

## Where to go next

- **[Linux manual](linux.md)** — every flag with a worked example and sample output, plus all 11 check-sections.
- **[Windows manual](windows.md)** — every flag + 10 check-sections.
- **[Recipes](recipes.md)** — copy-paste one-liners grouped by engagement task.
- **[Methodology](methodology.md)** — which flag when, and how the scripts fit a real engagement.
- **[Benchmark](benchmark.md)** — how privchk-linux scores against linPEAS / LinEnum / lse.
- **[Output format](output.md)** — the findings table, the full-detail block, JSON and Markdown.
- **[Known limits](limits.md)** — what the severity ratings and CVE checks can and cannot tell you.
- **[Development](development.md)** — tests and CI.
- **[Changelog](https://github.com/imhasin/LocalPrivEsc/blob/main/CHANGELOG.md)** — every release and what changed.

## Reading the output

```
──────────────────────────────────────────────────────────────────
  privchk-linux v2.2.0  -  lowpriv@host  -  date
──────────────────────────────────────────────────────────────────
 PRIORITY SUMMARY   CRIT 11 | HIGH 13 | MED 10 | LOW 1 | INFO 1
──────────────────────────────────────────────────────────────────
[CRIT] 2. Sudo / doas rights: sudo (root) NOPASSWD: /usr/bin/find is a GTFOBins binary
        -> sudo /usr/bin/find ... -> shell  (https://gtfobins.github.io/gtfobins/find/#sudo)
...
```

Severity reflects **how directly usable** a finding is: a root-owned SUID GTFOBins binary is
CRIT; a non-default owner on an unlisted binary is HIGH. A CRIT/HIGH is still a *lead* — sanity-check
it before relying on it.
