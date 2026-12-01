# Phase G — pin it, hand it over, pack it nightly

F1 custody, F2 attribution and F3 shard sealing are done and green on three hosts. What is left is
not new cryptography; it is making the existing guarantees *repeatable* and *checkable by someone who
is not in this session*.

## Batch

| id | deliverable | who | gate | why |
|---|---|---|---|---|
| G1 | `sats_kat.py` — known-answer vectors over canon, domain framing, GF(256), shard commitment, limits, KDF cost | .239 lane | `test_sats_kat.py` (7 tests, incl. a negative-control that proves the KAT re-derives rather than caches) | a primitive that silently changes under us is the failure no other test catches |
| G2 | `pack_bubble.py` — build a nightly pack: copy the tree, hash every file into a manifest, seal a bubble of it, verify the copy, prune old packs | .239 lane | `test_pack_bubble.py` (9 tests) | the "packing strand": one reproducible artefact per night that can be verified without the source tree |
| G3 | wiring + scheduler: `nightly_pack.py` entry point, Windows scheduled task writing to `C:\bubble\nightly\`, retention | me | task runs once, produces a pack, second run prunes correctly | infra is the orchestrator's side of the line |
| G4 | `docs/claims.md` — every security claim mapped to the test that proves it and the residual risk it does not cover | me | review: no claim without a test, no test claiming more than it proves | F3 changed what is true; the claim table is where that gets written down |
| G5 | restore rehearsal: take last night's pack on 8020, restore the key from shards, verify the pack | me + 8020 | pack verifies on a host that never saw the source tree | the pack is only worth what a restore proves |

Order: G1 and G2 build in parallel on the lane (one job at a time per lane), G3 and G4 are mine and
run while the lane works, G5 last because it needs a real pack from G3.

## What "nightly packing strand" means here

A scheduled job that, once a night:

1. copies `C:\bubble` (excluding `work/`, `results/`, `__pycache__`, `.git`, `.tmp.driveupload`) into
   `C:\bubble\nightly\<YYYY-MM-DD>\tree\`;
2. hashes every copied file into `manifest.json` (sha256, size, relative path) and signs the manifest
   with the operator key;
3. seals a bubble of the manifest and verifies it immediately — a pack that does not verify is moved
   to `nightly/<date>.failed/` and the task exits non-zero;
4. keeps the last 14 packs and deletes older ones only after the new pack verifies.

The point is not backup — the tree is small and already copied. The point is a *dated, signed,
self-verifying* statement of what the project was on that night, so a claim made later can be checked
against the artefact rather than against memory.

## Results (2026-12-01)

| id | outcome |
|---|---|
| G1 | **PASS** — `sats_kat.py`, 7/7 gate. Lane took 3 attempts: my gate first pinned `tag_for("manifest")` as hex when it returns the kind bytes, then the lane bound primitives with `from … import …` so the negative control could not see the swap. Both were contract errors, both now stated explicitly in `task.md`. |
| G2 | **PASS** — `pack_bubble.py`, 10/10 gate, first attempt after `sats_custody.py` was added to `support_files` (the first dispatch failed 10/10 on `ModuleNotFoundError: sats_custody`). |
| G3 | **PASS** — `nightly_pack.py` (4-test guard), `C:\bubble\run_nightly.cmd`, task **Bubble Nightly Pack** daily 02:15, next run 02/12/2026 02:15. First real pack: 1622 files, 34,774,059 bytes, `ok: true`. |
| G4 | **PASS** — `docs/claims.md`: 13 claims, 6 residual risks, banned language. |
| G5 | **PARTIAL** — the pack's manifest signature verifies on 8020, a host that never saw the tree (`ok: true`, `file_count 1622`). The per-file hash pass was recomputed locally only; streaming the 34 MB tree to 8020 for a full foreign-host hash check is still open. |
| — | 325 tests green on CG66, 8020 and 8021. |

## Rules carried forward
- The operator key never enters the tree or a pack; packs carry the public key only.
- A pack that fails verification is never pruned-over: it stays as `<date>.failed/` for inspection.
- Retention deletes only directories whose own manifest verifies — never an unverified pack.
- Every lane job gets `## Provided files` with exact signatures; the last batch cost four attempts to
  a missing `k` argument.
