# Constellation — root bubble + shard devices

Phase A of SATS. The root bubble publishes only what is safe to publish: the public key, the shard
commitments, the threshold, and the device map. The private key exists solely as shards on separate
machines.

## Live evidence, 2026-12-01

Key created on 8021, split 3‑of‑2, one shard carried to 8020 and back:

    PUBLISH         ok=True  root_sha=5957656902229362
    ONE-DEVICE      ok=False present=1 distinct=1
    held on 8020    device=8020
    TWO-DEVICE      ok=True  present=2 distinct=2
    RECONSTRUCT     seq=1 k=2 devices=8021,8020 shards=[1,0] erase=True fp=9a87c9a6fabd4449 ms=2
    KEY-ERASED      True
    AUDIT           ok=True records=1
    AUDIT-TAMPER    ok=False reasons=['record 1 hash mismatch']

Full suite on both workers: **74/74** (`test_ops, test_margin, test_bubble, test_seal, test_repro,
test_shards, test_constellation`).

## What the gate enforces

- `publish` refuses a device map with fewer distinct devices than `k` — a constellation that cannot
  supply k machines is not publishable.
- `verify` counts shards and distinct devices separately; **k shards on one box is one shard**.
- A foreign shard, a mismatched commitment, or a shard whose `device.txt` contradicts the signed map
  is excluded and reported, never silently dropped.
- `reconstruct` refuses below k, refuses duplicate devices, checks the rebuilt key against the
  root's public key, **erases it before returning**, and appends a hash-chained audit record
  (`seq, ts, operator, reason, k, shards, devices, key_fingerprint, duration_ms, erase, prev, hash`).
- Any edit to any audit record breaks the chain.
- `key_fingerprint` is `sha256(root["pub_pem"].encode("utf-8"))` — public material only, never
  derived from the key.

## Known limitation, stated plainly

`device.txt` is an **assertion**, not a proof of location. In the demo the shard genuinely travelled
to 8020 and back, but the code cannot tell a shard that came from 8020 from one copied onto 8021
alongside a file claiming to be from 8020. Closing that needs a device-signed nonce challenge: each
device holds its own key, signs `(constellation_id, nonce, shard_commitment)` on request, and the
signature travels with the shard. That is Phase C work, and until it exists the device check raises
the cost of capture without eliminating the co-location shortcut.

The second residual: during `reconstruct` the whole key exists in memory/on disk for the duration
(measured: 2 ms here). Threshold signing would remove it; ML‑DSA has no standardised scheme.
