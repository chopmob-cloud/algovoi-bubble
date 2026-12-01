# Foreign-host hash pass (G5)

Claim: the tree on a worker VM is **byte-identical** to the committed tree on the Windows host —
not "it copies over", not "the tests pass there", but every tracked file hashes the same.

## Method

1. The manifest is the commit itself: `git ls-files` at `84716d9` (447 files). 52 PNGs under
   `evidence/level-shots/` are excluded from the stream — they are screenshots, 17 MB of the 20 MB,
   and nothing in the code path reads them. **This is the one deviation from "full"**: the pass
   covers 395 of 447 tracked files, all text/code/config.
2. `tar czf` those 395 files from the working tree; sha256 the archive locally
   (`2262787ad0cd216e5ad1342327f5ded3332b832ef25edb5958cc5be1bbf3a018`).
3. Stream it into each VM with `qm guest exec` + base64, 18 000 base64 chars per round-trip
   (`work/g5/push.py`). The guest recomputes `sha256sum` on the received file: **MATCH** is proof the
   bytes that arrived are the bytes that left.
4. Extract to `/opt/dot239-g5`, then a verifier (`work/g5/verify.py`, shipped as a file) walks the
   manifest and recomputes sha256 per path.

## Why not HTTP

The workers cannot reach this workstation: `curl` to `192.168.5.162:8765` times out from both VMs
(Windows firewall), so a served tarball was not available without an inbound firewall rule — a host
change for a verification step. The chunked channel needs nothing new.

## Why 18 000 chars

`pve_deploy.guest()` base64-wraps the **whole command** again, so a 26 000-char chunk becomes a
34 000-char command line and Windows refuses it:
`FileNotFoundError: [WinError 206] The filename or extension is too long`. 18 000 → ~24 000 wrapped,
comfortably inside 32 767. Payload is then ~13.5 KB per round-trip, 3.07 MB in 228 calls, 210 s.

## Result

| host | archive sha256 | files | missing | mismatch |
|---|---|---|---|---|
| 8020 | MATCH | 395 | 0 | 0 |
| 8021 | MATCH | 395 | 0 | 0 |

§ full test suite on the extracted tree: `443 tests, OK (skipped=1)` on **both** 8020 and 8021
(the four Windows-only skips are absent there). So the copy is not merely hash-identical, it runs.

§ Daily use: `work/g5/push.py` + `work/g5/verify.py` are the reusable pair — push a new commit's
tarball, then verify. They are excluded from git (work/), which is correct: they are the measuring
instrument, not the estate.
