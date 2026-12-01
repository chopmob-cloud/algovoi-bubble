# Device identity — from assertion to proof

Phase C, c0. Written by the .239 lane (`gpt-oss:120b`), verified on 8020 and 8021.

## The hole

A shard directory carried `device.txt`: one line naming the device that holds it. The verifier read
that line and believed it. Copy `shard-0` off a machine, write `8021` into the file, and the
constellation reports a shard on a device it never touched. Every device claim in the model was
self-asserted, which means the k-of-n property was really "k-of-n claims".

## The fix

`device_nonce.py` — challenge/response over the same ML-DSA-87 keys the root already trusts:

| step | who | what |
|---|---|---|
| `challenge(rootdir, shard_dir, ttl_s=300)` | verifier | writes a 32-byte random nonce, bound to the constellation id (sha256 of `root.json`) and to *this shard's* commitment, stamped with an issue time and a lifetime |
| `respond(shard_dir, priv, name)` | device | signs the canonical `{constellation, commitment, nonce}` with its own key, writes `device.sig` + `device.txt` |
| `verify_proof(rootdir, shard_dir, now=None)` | verifier | looks the name up in `root["device_keys"]` (enrolled by the operator, inside the signed root) and verifies the signature with **that** key; also re-hashes the shard bytes, checks the constellation id, and enforces the lifetime |

`device.txt` is now the claim. The signature under an enrolled key is the proof, and the two must
agree. A device that was never enrolled cannot produce a passing proof no matter what it writes.

## Evidence

- Gate: 11 tests — challenge freshness/binding/uniqueness, honest device accepted and re-verified,
  and seven refusals: unsigned `device.txt`, name swapped after signing, wrong enrolled key, device
  never enrolled, challenge rewritten after signing, proof replayed an hour late, and a valid proof
  presented against another shard's bytes.
- Discrimination proven before dispatch: my reference passes **11/11**; the old "trust `device.txt`"
  model fails **6** of the 11 (`unsigned`, `forged`, `wrong key`, `tampered challenge`, `stale`,
  `commitment rebinding`).
- Live, after dispatch: **11/11** on 8020, **11/11** on 8021, full suite **93/93** on both and on
  this workstation. The lane took three attempts (81 s total).

## Honest limits

- The nonce is checked for age on the verifier's clock only; there is no challenge registry, so a
  device that answers and then *withholds* the response is invisible. Bounded by `ttl_s`.
- The device's private key is a file (`key.priv.pem`) — on a compromised host it is copyable, so the
  proof shows key possession, not physical presence. That needs hardware binding to go further.
- `verify_proof` is not yet wired into `constellation.verify`; that integration is mine to do, and it
  must keep a shard without a proof from counting toward k. Until then the adversary harness still
  exercises the old path.
