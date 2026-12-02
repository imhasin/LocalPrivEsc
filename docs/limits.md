# Known limits

- Severity is a heuristic. Always sanity-check a CRIT or HIGH manually; a LOW or INFO is lower
  confidence, not "safe".
- The GTFOBins, potato-family and CVE-range lists are hand-maintained and will drift. Cross-check
  anything load-bearing against the source.
- Kernel and package CVE-range checks are version heuristics. Distro backports fix a CVE while
  keeping an old-looking version, so a HIGH there is a strong lead, not a confirmed vulnerability.
- Windows ACL checks match the current token's SIDs plus well-known broad principals, so an exotic
  nested-group grant could be missed. `accesschk.exe -w` is the authoritative cross-check.
- No exploitation, no payload generation, no process injection, by design.
