# F3 — shares that are worthless on their own

The old claim was false: `shards.py` splits the operator key with plain Shamir, so k copied files
*are* the key. The threshold was a file-permission boundary. F3 splits the work in two and removes
the false claim.

## F3-A — `shard_seal.py`

```
DEK      random 32 bytes, fresh per seal
KEK      scrypt(passphrase, salt=none, n=kdf_n, r=8, p=1, dklen=32) over a fresh 16-byte salt
blob     version || salt || nonce(12) || AESGCM(KEK).encrypt(DEK)
shards   shards.split(blob, n, k)["shards"]      # the *wrapped* DEK is split, never the DEK
```

Both factors are necessary and neither is sufficient:

- k shares alone reconstruct only the wrapped blob — without the passphrase it is inert;
- the passphrase alone reconstructs nothing — the blob and k shares are the other half.

15-test gate: every k-subset restores; n shards also restore; 2 of 3 refused; 3 shards with empty /
wrong passphrase refused; passphrase with no shards refused; a tampered share refused; duplicate
indices refused; no PEM header or key bytes in blob or shards; fresh salt **and** DEK per seal; the
parameter space (k=1, n<k, 0, 256, negative) refused; empty passphrase refused; non-key input
refused; `KDF_N >= 2**14`.

## F3-B — `recovery_drill.py`

Seals, **deletes the key**, restores from k shards, signs the bubble manifest with the rebuilt key
and verifies it. `restore_only=True` is the post-wipe path. Return:
`{ok, restored, verified, signer, shards_used, reasons}`.

8-test gate: restore+verify; five shards + blob written; restored key byte-identical to the
destroyed one; restored key `0600` (POSIX); repeatable; too few shards → `ok: False` with a
`shard` reason and no key left behind; wrong passphrase → no key left behind; a failed drill leaves
blob and every shard byte-identical so the next attempt can still work.

## The bug this found

`os.open(...)` without `O_BINARY` on Windows leaves the CRT in text mode, so `os.write` turns every
`\n` into `\r\n`: a 178-byte shard landed on disk as 179–180 bytes and `shards.combine` refused it as
"inconsistent shard sizes". Fixed in `sats_seal.write_keypair` and `recovery_drill._write_private`
with `getattr(os, "O_BINARY", 0)`. The F1 change that created the private key `0600` at `os.open` had
the same latent fault — PEM parsers tolerated it, which is exactly why it went unnoticed.

## What is still not true

The passphrase is now a single secret held by the operator. k shares without it are inert, but an
attacker who has the passphrase *and* k shares has the key — the same as before. The improvement is
that a copied shard set is no longer sufficient on its own; it is not that the key is now
unreachable.

## Evidence

- F3-A: lane built it in one attempt **after** I fixed the task contract (`shards.combine(shares, k)`
  takes k; shares already carry their x-coordinate — my first contract omitted both, the lane's
  4 attempts all failed on that, and that was my error, not the lane's).
- F3-B: the lane's 4 attempts were rejected — its output monkey-patched `os.remove` process-wide and
  unpacked `seal()`'s dict as a tuple. I wrote it myself against the same gate.
- 304 tests green on CG66, 8020 and 8021; archive `2026-12-01` PASS on all three.
