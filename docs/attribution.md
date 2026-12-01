# F2 — attribution

A sealed bubble now says who issued it, when, under which epoch, and which root it belongs to.
The manifest is signed by `bubble_sign`, so every field below is covered by that signature.

## Manifest v2

| field | value |
|---|---|
| `issued_at` | `YYYY-MM-DDTHH:MM:SSZ`, UTC, at seal time |
| `epoch` | int >= 1, from the `epoch` argument or `SATS_EPOCH` (default 1) |
| `signer` | sha256 hex of the emitted `key.pub.pem` — same derivation as `bubble._fingerprint_pubkey` |
| `algo` | `ML-DSA-87` |
| `root_sha256` | sha256 hex of the root bytes when `root_path` is given, else `""` |

`emit(ledger_path, out_dir, root_path=None, epoch=None, issued_at=None)`. A caller that asks to bind
a root that does not exist gets `ValueError`; a bad `SATS_EPOCH` gets `ValueError` rather than a
silent 1. An unbound bubble is legal and says so — `root_sha256: ""`, `describe()["attributed"] == False`.

`describe(out_dir)` returns a flat record:

```json
{"algo": "ML-DSA-87", "artifacts": 7, "attributed": false, "blocks": 7, "epoch": 1,
 "issued_at": "2026-12-01T13:08:46Z",
 "ledger_sha256": "74642332dfa03702cc2e29e2eb18c63b10ccbc350713d026681bab76be591327",
 "root_sha256": "", "signer": "4ac1e5a25a8ddc45b765a0c269702b1c2a5b642829df7ffadd45d8c85d92037b",
 "version": 2}
```

`verify_bubble` requires all five fields for `version >= 2`, naming any that are missing or
malformed; `version == 1` verifies exactly as before, so the archived bubbles still pass.

## Evidence

- Gate: 15 tests. Against the previous `seal_bubble.py` **14 of 15 failed** (the one that passed is
  v1 back-compat), so the gate is not vacuous.
- Lane built it in one attempt; I re-ran the gate myself against the delivered file — 15/15 — before
  accepting it, and kept the old 263-line module at `cache/seal_bubble_v1_263.py`.
- Full suite **281 tests** on CG66, 8020 and 8021. Archive `2026-12-01` PASS on all three: v1
  bubbles written before this change keep verifying.
- `datetime.utcnow()` replaced with `datetime.now(timezone.utc)`; the gate passes under
  `-W error::DeprecationWarning` on Python 3.14 on all three hosts.

## What it buys and what it does not

It buys separation: two bubbles sealed by different keys, epochs or roots are now distinguishable,
and editing `epoch` after signing breaks the signature (tested). It does not buy freshness — nothing
rejects an old bubble replayed today; that needs a caller-side floor on `epoch`/`issued_at`, which is
F4 claim-table work, not something the manifest can assert about itself.
