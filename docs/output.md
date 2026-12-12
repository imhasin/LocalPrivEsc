# Output format

By default both scripts print the prioritised findings table and nothing else:

```
──────────────────────────────────────────────────────────────────
  privchk-<os> vX.Y  -  user@host  -  date
──────────────────────────────────────────────────────────────────
 PRIORITY SUMMARY   CRIT n | HIGH n | MED n | LOW n | INFO n
──────────────────────────────────────────────────────────────────
[CRIT] <section>: <finding title>
        -> <why it matters / what to try>
           search: <auto NVD link, or GTFOBins technique link>
...
(run with -v for full per-section detail)
```

CVE mentions auto-generate an NVD link, and GTFOBins hits link straight to the right technique
page. With `-v` / `-Verbose2` a second **FULL DETAIL** block is appended: every section's raw
enumeration, each ending with a `Next:` line pointing at the manual follow-up.

Both scripts can also emit the same findings as JSON (`-j` / `-Json`, the shared finding schema,
documented with an example in the [Linux manual](linux.md)) or as Markdown (`-r` / `-Report`),
grouped by severity, for pasting into a SysReptor finding or an Obsidian note. The
[recipes](recipes.md) show how to pipe either into other tools.
