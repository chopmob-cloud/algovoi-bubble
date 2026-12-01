# Attested restore (H2 / H2b)

The estate had two halves of one story and they never met.

- `device_binding.verify_shards(rootdir, dirs, now=…)` proves that k **distinct, unrevoked devices**
  each hold a share whose bytes hash to an enrolled commitment, with a live ML-DSA proof.
- `shard_seal.restore(shards, passphrase, blob)` turns k sealed shares plus the passphrase back into
  the operator key.

`recovery_drill.run` called only the second. So anyone holding the shard set and the passphrase could
rebuild the operator key, and the device layer was decoration — property P5 (containment) was stated
in the plan and enforced nowhere. H2 is the join; H2b is the drill that uses it.

## The join — `sats/attested_restore.py`

```python
restore_attested(rootdir, blob_path, device_dirs, passphrase, *, now=None, kdf_n=2**12) -> dict
```

Order is the point:

1. `device_binding.verify_shards` — refuse before touching any shard bytes if the device quorum is
   not met.
2. Collect `shard.bin` **only** from directories that individually pass: enrolled commitment, bytes
   hash to that commitment, `device_nonce.verify_proof(rootdir, dir, now=…)` ok, device not revoked,
   device not already counted. A directory whose proof fails contributes **no** bytes even when the
   run still reaches k without it.
3. `shard_seal.restore(...)`.
4. Fingerprint the recovered public half over DER and compare it with the fingerprint of
   `root["pub_pem"]`. A restore that yields some other key is refused.
5. **Only after success**, rename each used directory's `challenge.json` to `challenge.json.used`.
   `device_nonce.verify_proof` does not consume its nonce, so without this one signature authorises
   unlimited restores until its TTL lapses.

A refused restore leaves every `challenge.json` in place, so a wrong passphrase costs a retry, not a
key ceremony.

## The wire — `sats/recovery_drill.py`

`run()` gains `rootdir=None, device_dirs=None`:

| arguments | behaviour |
|---|---|
| neither | unchanged, byte for byte |
| `rootdir` only / `device_dirs` only | refused with a reason naming what is missing; nothing written |
| both | reconstructs through `restore_attested`; an `AttestationError` is a refused drill |

Nothing is written to `<vault>/key.priv.pem` until the key has been reconstructed and checked, which
is the discipline the drill already had.

## Evidence

| gate | result |
|---|---|
| `test_attested_restore.py` (new module) | 13/13, 2.4 s |
| `test_recovery_attested.py` (the wire) | 6/6 |
| `test_recovery_drill.py` (existing behaviour) | 8/8, 1 POSIX-only skip |
| full local suite | 420 tests, 5 skips, OK |
| workers 8020 / 8021 | deploy PASS (byte-identical), targeted gate PASS, full suite OK on both |

### The gate has teeth — measured, not asserted

Each weakened build was run against the same gate:

| weakening | test that fails |
|---|---|
| skip `verify_shards` entirely (restore from whatever dirs are handed over) | `test_shares_without_enough_proven_devices_are_refused`, `test_two_copies_of_one_device_are_one_device` |
| allow unproven directories to contribute bytes | `test_an_unproven_shard_does_not_contribute_bytes` |
| consume the proof before the restore succeeds | `test_a_wrong_passphrase_fails_without_burning_the_proof` |
| drop the recovered-key/root match | `test_a_restore_that_yields_the_wrong_key_is_refused` |
| drill accepts the arguments but restores from the vault anyway | `test_a_successful_attested_drill_consumes_the_proofs`, `test_an_attested_drill_restores_and_verifies`, `test_insufficient_devices_refuse_the_drill` |
| drill skips the argument pairing checks | `test_a_root_without_device_directories_is_refused` |

The wire gate was also run against the **untouched** `recovery_drill.py` before integration: 5 of its
6 new tests fail there, so the gate is red on the old code and green on the new.

## How it was built — and where the lane stopped

The module and the wire were both offered to the `.239` lane (`gpt-oss:120b`). Both failed twice and
were promoted from a calibrated reference instead:

- **H2** — 4 attempts. Attempts 1–3 were a **harness fault of mine**: `constellation.publish` reaches
  `sats_custody`, which was not in `support_files`, so every test errored in `setUp` and the lane
  spent its repairs editing `constellation.py` against a restored file. The gate then froze its own
  root (`write_root`) so a fixture can never depend on where it is run from — `publish` refuses any
  operator key under the parent of the running module, which made the fixture's *location* decide the
  result.
- **H2b** — 3 attempts. Attempt 0 was close; attempts 1–2 wrote a `verify_manifest.py` that does not
  exist in the tree, and the build refused `["key.blob missing"]` because it checked for the blob
  before the seal step that creates it.

Two contract gaps were mine and are now written into the task files: `device_nonce.verify_proof`
takes the **directory**, not just the root; and the blob check must come after the seal.

## What this does not prove

- Nothing forces the estate to *use* the attested path. A drill invoked without `rootdir` still
  restores from shares in the vault. Closing that means wiring `rootdir` into every scripted
  recovery, and that is a separate, smaller change.
- `restore_attested` is a function, not a policy: it cannot stop a caller with write access to the
  root from enrolling a device the operator never approved.
- The device proofs are bound to a nonce with a TTL, not to a monotonic counter; a replay inside the
  TTL is a spent-nonce question, not a time question.
