# Errata

Corrections to the public record of Bubble v1.0.0. The committed evidence files are
unchanged and describe the code as released on 2026-12-19. The 2026-12-22 in-place update
of v1.0.0 changes the code for E1: era keys created with `EpochStore.create()` cannot be
rederived from any seed or other era key.

**Addendum 2026-12-24.** Main adds `era_destroy.py`, a custodian-bound era store that
keeps era keys inside an `EraDestroyCustodian` and writes only a store id and tombstones
to the store directory. It is not part of the v1.0.0 wheel or tag. Its terminal
destruction claim holds only with a real non-exportable custodian that has no restorable
key backup; the module's `ReferenceCustodian` is a test double. See README and the
module docstring for the stated limits.

## E1. In v1.0.0 as first released, shredding does not revoke an era from someone who kept the seed or a key

Shredding removes the stored copy of an era key, and the era store then refuses that era.
It does not stop a retained root seed, an earlier era key or a previously copied key from
opening the data. An earlier era key derives every later era key, so one captured key
exposes that era and all later ones.

The earlier explainer video said the payload had "no recovery path" and could be
"permanently destroyed", and showed later eras as untouched by a leak. Those statements
were too strong. See [docs/ERA-VS-KEYS.md](docs/ERA-VS-KEYS.md).

**Since the 2026-12-22 update:** use `EpochStore.create()` and `EpochStore.destroy()`. Data sealed under
derived keys before then is still exposed until re-sealed and the seed destroyed. A copied
key, or a backup of the store with its vault key, still opens a destroyed era.

## E2. The 533x rotation figure compares two different outcomes

The figure compares one ratchet step with re-encrypting 1,000 stored blobs. Re-encryption
protects existing data under a new key. A ratchet step does not: it re-encrypts nothing,
and whoever holds an earlier key can follow it. It is not a like-for-like speed-up.

Deriving a key from the root seed also takes longer as era numbers grow, because the
ratchet is walked one step at a time.

## E3. The `bubble-verify` path uses no KEM and no signature

`bubble-verify` demonstrates HKDF and AES-256-GCM with the era store. It does not exercise
ML-KEM-768 or any signature, so it is not evidence of post-quantum key establishment or
authentication.

## E4. Chain binding on the seal path is in the authenticated data

`bubble_life.seal` authenticates the era number and habitat alongside the ciphertext.
Keys from the ratchet are not themselves specific to a habitat. The binding of suite, era
and habitat into the key applies to `era_kdf.derive_era_key`.

## E5. Documentation drift

- `docs/claims.md` names 15 test files that are not in this repository. Its preamble
  treats such rows as historical claims that are not re-proved here.
- `docs/claims.md` cites the r12 clean-room log
  `evidence/cleanroom-v1.0.0-20261222-r12.txt` and the F4/F5 retest
  (`evidence/cleanroom-v1.0.0-20261222-f4f5.txt`: 1480 passed, 12 skipped). The r12
  log records 1479 passed before the added provenance test.
- The README primitive list omits ML-DSA-87, which `src/sats_seal.py` uses.
- The earlier explainer video listed ML-KEM-1024. The library's KEM is ML-KEM-768; the
  ML-KEM-1024 measurements belong to the historical private SATS/1 substrate.

## E6. Who has checked this

The tests, mutation results and red-team rounds are internal. Bubble has not been
independently audited and is not used in production.
