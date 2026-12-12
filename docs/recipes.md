# Recipes

Copy-paste one-liners grouped by what you're actually trying to do. All are **report-only** — they
enumerate and flag, they never exploit.

## First look at a box

=== "Linux"

    ```sh
    sh privchk-linux.sh                       # flagged-only priority summary — act on CRIT/HIGH first
    curl -s http://you/privchk-linux.sh | sh  # no file touched disk
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1
    iex (iwr http://you/privchk-windows.ps1 -UseBasicParsing).Content   # run from memory
    ```

## See the raw data behind a flagged section

=== "Linux"

    ```sh
    sh privchk-linux.sh -v                    # full per-section detail after the summary
    sh privchk-linux.sh -v | less -R          # note: add -c if colour is lost in the pipe
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1 -v
    ```

## Hunt credentials in files

=== "Linux"

    ```sh
    sh privchk-linux.sh -d                    # deep grep of config/web/home for password-like strings
    sh privchk-linux.sh -d -F                 # ... and don't truncate the hits
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1 -Deep
    ```

## Catch a cron / scheduled job in the act

```sh
sh privchk-linux.sh -w 60                     # pspy-style: diff the process list for 60s
sh privchk-linux.sh -w 120 -v                 # ... with full detail for the cron/timer section
```

## Known-password sudo enumeration

```sh
PRIVCHK_SUDOPASS='hunter2' sh privchk-linux.sh        # sudo -l actually parses the rules
PRIVCHK_SUDOPASS="$PW" sh privchk-linux.sh -v         # ... plus the raw sudo section
```

## Save / pipe the report

=== "Linux"

    ```sh
    sh privchk-linux.sh -o report.txt         # save (colour stripped) + print
    sh privchk-linux.sh -n -o report.txt      # no colour at all
    sh privchk-linux.sh -c | less -R          # keep colour through a pager
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1 -OutFile report.txt
    powershell -ep bypass -f .\privchk-windows.ps1 -NoColor -OutFile report.txt
    ```

## Pipe into a report or another tool

=== "Linux"

    ```sh
    sh privchk-linux.sh -j | jq .                 # shared finding-schema JSON (schema_version "1.0")
    sh privchk-linux.sh -j -o findings.json       # same, also saved to a file (0600)
    sh privchk-linux.sh -r -o findings.md         # Markdown, paste into SysReptor/Obsidian
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1 -Json -OutFile findings.json
    powershell -ep bypass -f .\privchk-windows.ps1 -Report -OutFile findings.md
    ```

## Everything, nothing truncated

=== "Linux"

    ```sh
    sh privchk-linux.sh -v -d -F -w 60 -o full.txt    # the full monty, saved
    ```

=== "Windows"

    ```powershell
    powershell -ep bypass -f .\privchk-windows.ps1 -v -Deep -Full -OutFile full.txt
    ```
