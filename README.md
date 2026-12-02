# privchk

Two standalone, report-only privilege-escalation enumeration scripts: `privchk-linux.sh` (POSIX `/bin/sh`) and `privchk-windows.ps1` (PowerShell 2.0+). They read local config and report the likely privesc vectors, prioritised by exploitability. Nothing is modified or exploited, and nothing touches the network from the target.

**Docs: https://imhasin.github.io/LocalPrivEsc/** · [Changelog](CHANGELOG.md)

## Install

There is no pipx package. Each script is one self-contained file with no dependencies: copy the one you need onto the target and run it.

```sh
sh privchk-linux.sh                     # flagged-only report (default)
```
```powershell
powershell -ep bypass -f .\privchk-windows.ps1
```

## How it works

Each script runs its checks locally (11 sections on Linux, 10 on Windows), reading config files, permissions, registry keys and process state. It prints only a prioritised findings table (CRIT > HIGH > MED > LOW > INFO), where severity reflects how directly usable a finding is. Each hit carries a "why / what to try" pointer, with CVE and GTFOBins references as plain-text URLs you look up from your own machine. `-v` adds the raw per-section detail, and `-j` and `-r` emit JSON in the shared finding schema or a Markdown report.

## Why it exists

linPEAS, LinEnum, lse, winPEAS, PowerUp and Seatbelt dump everything and leave the triage to you. privchk's default view is flagged-only, and it needs no install and makes no network calls, so it runs as-is on a locked-down or air-gapped host. On a seeded 15-vector Linux lab, privchk-linux flagged 13 of 15 at CRIT/HIGH against linPEAS's 14, in about 18 times fewer lines; the [full write-up](https://imhasin.github.io/LocalPrivEsc/benchmark/) has the method, the table and the caveats.

## Documentation

The [docs site](https://imhasin.github.io/LocalPrivEsc/) has the [Linux manual](https://imhasin.github.io/LocalPrivEsc/linux/), the [Windows manual](https://imhasin.github.io/LocalPrivEsc/windows/), [recipes](https://imhasin.github.io/LocalPrivEsc/recipes/), [methodology](https://imhasin.github.io/LocalPrivEsc/methodology/), the [benchmark](https://imhasin.github.io/LocalPrivEsc/benchmark/), the [output format](https://imhasin.github.io/LocalPrivEsc/output/), [known limits](https://imhasin.github.io/LocalPrivEsc/limits/) and [development](https://imhasin.github.io/LocalPrivEsc/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT, see [LICENSE](LICENSE).
