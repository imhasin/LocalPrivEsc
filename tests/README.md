# Tests

`run_integration.sh` builds the misconfigured Ubuntu box in `Dockerfile`, runs
`privchk-linux.sh` as an unprivileged user inside it, and asserts that every
planted privesc vector is reported and that the masked systemd units Ubuntu
ships (symlinks to `/dev/null`) are **not** reported writable — the regression
that the symlink-resolution fix addresses.

```sh
sh tests/run_integration.sh
```

Needs docker. The Windows checker (`privchk-windows.ps1`) is not covered: no
Windows host is available in this environment, so it has not been run end to end.
