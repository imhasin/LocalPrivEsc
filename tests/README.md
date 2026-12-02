# Tests

`run_integration.sh` builds the misconfigured Ubuntu box in `Dockerfile`, runs
`privchk-linux.sh` as an unprivileged user inside it, and asserts that every
planted privesc vector is reported and that the masked systemd units Ubuntu
ships (symlinks to `/dev/null`) are **not** reported writable — the regression
that the symlink-resolution fix addresses.

```sh
sh tests/run_integration.sh
```

Needs docker.

`test_hostile_names.sh` doesn't need docker or root. It plants hostile file names and contents
under `$HOME` and checks that nothing executes, no terminal escapes get through, the JSON stays
valid, and a `root_id_rsa` key backup is found.

`windows/run_integration.ps1` plants 7 privesc vectors on a **disposable** Windows host, runs
`privchk-windows.ps1 -Json`, and asserts each one is reported. It refuses to run unless
`PRIVCHK_LAB_HOST=1` is set. CI runs it on a `windows-latest` runner under PowerShell 5.1 and 7.
