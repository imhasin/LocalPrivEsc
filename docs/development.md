# Development

## Tests

```sh
sh tests/test_json_schema.sh      # -j/-r output is schema-valid on this host (no docker)
sh tests/test_hostile_names.sh    # hostile file names/contents: no execution, no escapes, valid JSON
sh tests/run_integration.sh       # seeded Ubuntu lab (docker): planted vectors found, masked-unit FP absent
```

On Windows, run the integration test on a **disposable** host only. It plants real
misconfigurations and then removes them:

```powershell
$env:PRIVCHK_LAB_HOST=1; .\tests\windows\run_integration.ps1 -Shell powershell
```

## CI

CI runs on every push and PR:

| Job | What it checks |
|---|---|
| lint | `shellcheck` at error level on every shell script |
| linux-shells | `-j` output is schema-valid under dash, `bash --posix`, busybox `sh`, and Alpine's busybox userland. Also runs the hostile-name suite |
| linux-lab | `tests/run_integration.sh` against the seeded Docker lab |
| windows | PSScriptAnalyzer (errors only), then a runner seeded with AlwaysInstallElevated, WDigest, an AutoAdminLogon password, unquoted and writable service paths, `Unattend.xml`, and PSReadLine history. The test passes only if all 7 vectors are reported and the JSON is schema-valid. Runs under both Windows PowerShell 5.1 and PowerShell 7 |
| benchmark | manual (`workflow_dispatch`): `bench/run_bench.sh` vs linPEAS/LinEnum/lse, results uploaded as an artifact |

## Docs

The docs are built with MkDocs Material from `docs/` and deployed to GitHub Pages from `main`.
To preview locally:

```sh
pip install -r requirements.txt
mkdocs serve
```
