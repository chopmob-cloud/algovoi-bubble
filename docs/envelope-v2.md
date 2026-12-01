# Envelope v2 and the freshness floor (H3)

Two thin points, one change. Both were "the format records something nobody checks".

## 1. The shard envelope is now self-describing

Before: one envelope version, the byte `b"\x01"`, and scrypt N fixed by a module constant at 2^14
(16 MiB). An offline attack on a copied shard set therefore had a permanent cost, and a parameter
change had nowhere to live: the version byte claimed a versioning scheme that did not exist.

Now:

    v1:  \x01 | salt(16) | nonce(12) | ciphertext+tag          (legacy, implies N = 2**14)
    v2:  \x02 | log2(kdf_n)(1) | salt(16) | nonce(12) | ciphertext+tag

| name | value |
|---|---|
| `KDF_VERSION` | `2` |
| `KDF_N` | `2 ** 16` (64 MiB) |
| `LEGACY_KDF_N` | `2 ** 14` |
| `LOG2_MIN` / `LOG2_MAX` | `10` / `18` |

- The blob's version byte is authoritative at restore time. v1 implies 2^14; v2 reads its own
  `log2` and derives accordingly. A caller-supplied `kdf_n` that contradicts the blob is a
  `SealError` — a caller that believes it is at 2^14 never silently gets 2^16, and a v2 blob cannot
  be downgraded to a cheap derivation.
- `log2` is range-checked **before** any derivation runs, so a crafted blob cannot ask restore for a
  1 GiB scrypt.
- Existing callers that pass `kdf_n` explicitly (2^10 in the drill fixture, 2^14 elsewhere) keep
  working: v2 records what they asked for.

### The trap that made this non-obvious

OpenSSL caps `hashlib.scrypt` at 32 MiB by default, so N=2^16 with r=8 (64 MiB) raises
`[digital envelope routines] memory limit exceeded`. The new envelope can never be sealed until
`_derive_kek` passes an explicit `maxmem`. First calibration run failed on exactly this.

## 2. A freshness floor

```python
seal_bubble.verify_bubble(out_dir, *, min_epoch=None)
pack_bubble.verify_pack(pack_dir, pub_key, *, min_epoch=None)
pack_bubble.build_pack(..., epoch=None)
```

- No floor → verdict unchanged.
- With a floor → the manifest's `epoch` must be an int `>= min_epoch`, else `ok: False` and a reason
  naming `epoch`.
- A pack with **no** epoch, verified under a floor, is refused: missing metadata is never evidence
  of freshness.
- A nonsense floor (`0`, `-1`, `"2"`, `2.5`) is a verdict, not a traceback.

`nightly_pack` now stamps the epoch the custody chain vouches for (`verify_chain_of_custody` →
max epoch), so every nightly pack says which key epoch signed it. No chain → no epoch → the pack is
honest about claiming nothing.

## Evidence (2026-12-01)

- Gate `test_envelope_v2.py`: **21 tests**, red 17/21 on the pristine tree, green on the reference.
- Full local suite: **443 tests, OK (5 skipped)**; KAT re-pinned to
  `kdf_n=65536 / kdf_legacy_n=16384 / envelope_version=2`.
- Live nightly pack into `work/packs-live`:
  `{"date": "2026-12-01", "epoch": 2, "file_count": 1665, "total_bytes": 35630460, "verified": true}` —
  epoch 2 read from the real `sats/custody-chain`.
- Floor against that real pack: `min_epoch=None → ok`, `min_epoch=2 → ok`,
  `min_epoch=3 → ok=False  "epoch 2 is below the required floor 3"`.
- Foreign hosts 8020 / 8021: gate + six suites via `/opt/sats-h3` (see run log).

## Lane outcome

Three dispatch attempts, all `accept rc=1`. Attempt 0 rewrote `seal_bubble.py` wholesale and lost
`emit`; attempts 1–2 patched only `shard_seal.py`, so the tree stayed broken. The reference
(`cache/h3_ref/`) was promoted, as with H2 — the lane's failure mode is "rewrite a file it does not
understand", which a tighter contract does not fix.

## Residual

- The envelope protects a shard set against offline attack **up to the passphrase's entropy**. 2^16
  buys a one-off 64 MiB cost per guess; it does not make a weak passphrase strong.
- The floor is only as good as the manifest's epoch, which is only as good as the key that signed it.
  A verifier must pin the public key it trusts, which is what the chain gives it.
