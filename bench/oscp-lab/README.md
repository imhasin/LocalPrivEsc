# OSCP-solve lab (privchk evaluation corpus)

A throwaway Ubuntu 22.04 Docker lab seeded with 30 privilege-escalation vectors modeled on the
shape of public OSCP-style HTB/PG/VulnHub walkthroughs (`../oscp-vectors.tsv` lists each id, what
it is, and the evidence regex that marks it "surfaced"). It's the corpus behind the credential/PATH
detection work in privchk-linux.sh — spread across vector *types* (SUID, sudo, doas, cron, caps,
groups, sockets, creds-in-files, writable paths), not stacked on one category.

All seeded secrets are obviously-fake lab values. The container starts as root so the runtime
vectors (a root process loop, a loopback service, a root tmux session) are live; the tools then run
as the unprivileged `lowpriv` user.

## Build & run

```sh
docker build -t oscplab:seeded --build-arg VECTORS=1 .   # 30 vectors
docker build -t oscplab:clean  --build-arg VECTORS=0 .   # same packages, no vectors (noise control)
./run_lab.sh oscplab:seeded ./out /path/to/linpeas.sh    # runs privchk + linPEAS as lowpriv
```

`run_lab.sh IMAGE OUTDIR LINPEAS_PATH` writes `privchk.<tag>.txt` and `linpeas.<tag>.txt` into
`OUTDIR`. Compare seeded vs clean to measure both recall and noise.

## Files
| file | what |
|---|---|
| `Dockerfile` | two-stage build; compiles `suidhelper.c` into the seeded SUID helper |
| `seed.sh` | one block per vector, ids matching `../oscp-vectors.tsv` |
| `start.sh` | root-side runtime vectors (process loop, loopback service, tmux socket) |
| `suidhelper.c` | custom SUID binary that calls a relative command (PATH-hijack vector O01) |
| `run_lab.sh` | runs privchk + linPEAS in a fresh container as `lowpriv` |
