# Era keys vs stored keys — the argument, with measured numbers

Every figure on this page is read from the committed JSON
[`evidence/bench-era-vs-key-20261208.json`](../evidence/bench-era-vs-key-20261208.json),
produced by the shipped harness [`tools/bench_era_vs_key.py`](../tools/bench_era_vs_key.py)
against tree `ac091f1` on 2026-12-08 (Python 3.12.3, Linux-6.8.0-149-generic, 8 CPUs,
`cryptography` 51.0.1). Nothing here is typed from memory, and every measurement ships
with a control that can fail. Reproduce:

```bash
PYTHONPATH=src python tools/bench_era_vs_key.py     # measure, write the JSON, exit 0 only on PASS
PYTHONPATH=src python tools/bench_era_vs_key.py --check evidence/bench-era-vs-key-20261208.json
```

Exit code is 2 on FAIL; `--check` refuses a tampered or out-of-control JSON.

## The two models

- **Stored keys (the baseline).** Each era's content is sealed under a key that is
  stored and reused. The benchmark measures the raw AES-256-GCM path with a held key,
  and the rotation cost as re-encrypting `k` stored blobs under a new key.
- **Era keys (Bubble).** One 32-byte root secret per chain in the derivation model;
  each era key is derived (HKDF-SHA256, `derive_era_key`) and bound to a *habitat*, a
  digest of the chain it belongs to, plus the suite id, the era number, an ML-KEM-768
  ciphertext digest and a purpose string. Advancement is a ratchet step
  (`ratchet_step`), not a new stored secret. A captured root seed opens every era,
  and a captured earlier era key derives every later era key. The operational
  `EpochStore` also stores retrieved era keys encrypted under a vault key for the
  retained window; shredding removes that stored copy and records a tombstone, but it
  does not protect against a retained seed or a previously copied key or ciphertext.

## The security case

| property | era keys | stored keys | measured |
|---|---|---|---|
| keys at rest (derivation model) | one 32 B root seed per chain; the operational `EpochStore` also holds retained era keys encrypted under the vault key | a stored key per chain-era: 116 × 1025 × 32 B = 3,804,800 B | ratio **118,900** for the derivation model only |
| blast radius of a captured key | root seed opens every era on that chain; an earlier era key derives every later era | opens every era sealed under it, until rotated | no one-era bound; forward ratchet only |
| rotation | O(1): one ratchet step, **3.239 µs** | O(k): re-encrypt k blobs, **1.727 ms** at k=1000 | **533.3×** faster, and the gap grows linearly with k |
| revocation (stored copy) | shred: **0.1042 ms**, stored copy removed, open refused via tombstone, 2 receipts, no restore API in the measured path | revoke = re-key or re-encrypt everything; a copied blob stays readable | copy removal only; a retained seed or copied material is not revoked |
| cross-chain binding | a key sealed for chain A is refused on chain B | a stored key opens anything it was used for | **13340/13340** foreign opens refused (116×115 matrix, 12.29 ms) |
| wrong-era binding | era n+1 cannot open era n material | n/a — the stored key has no era | **116/116** wrong-era refusals |
| ratchet invertibility | no exported inverse; era n−1 and n+1 keys both refused against an era-n seal | the stored key *is* the inverse of every era under it | control `ratchet_no_inverse`: fired |
| input guards | type coercion, era ceiling (1025-era space) and field caps all enforced | none of these exist as concepts | **3/3** guards fired |
| field collision | length-prefixed field encoding: (a\|b, c) ≠ (a, b\|c) | — | control `field_collision_fix`: fired |
| determinism | same inputs → same key, auditable and reproducible | — | control `determinism`: fired |

> **Erratum:** the rotation row compares different outcomes. See [ERRATA.md](../ERRATA.md), E2.

The structural point: in the stored-keys model the secret *is* the storage problem —
every era's key is a standing compromise target, and rotation moves data. In the era
model the root seed is the single point of protection; if that seed is retained, a
shredded era remains derivable. The operational `EpochStore` also holds retained era
keys encrypted under the vault key, so the 32 B figure is the derivation model rather
than the whole at-rest state. Eras are computed and refused when foreign; deleting the
stored copy makes the normal store refuse the era, not the retained seed rederive it.

## The performance case

| measurement | result |
|---|---|
| era-key derivation | median **4.991 µs**, **195,835 ops/s** (n=2000) |
| ratchet step | median **3.246 µs**, **297,258 ops/s** (n=2000) |
| 200-step ratchet chain | 3.2901 µs/step, scaling ratio **0.659** (sub-linear per step) |
| seal+open, 4 KiB, era path | median 3.546 µs, **275,338 ops/s** (n=20000) |
| seal+open, 4 KiB, raw static path | median 3.119 µs, 314,417 ops/s |
| binding overhead of the era path over raw AES-GCM | **13.69%** |
| AEAD throughput, 1 MiB | **11,733.9 MB/s** encrypt, **12,004.9 MB/s** decrypt (n=200) |

Reading: the era model's binding work (habitat digest, era, KEM digest, purpose) costs
about **14%** over a raw stored-key AES-GCM path at 4 KiB — and in exchange buys the
refusal properties in the table above. Derivation itself runs at ~196k ops/s, so key
material is never the bottleneck; the AEAD path runs at ~11.8 GB/s, so payload size is
never the bottleneck either. Rotation is where the models diverge by orders of
magnitude: **533×** at k=1000 blobs, linearly worse for the stored-keys model as k grows.

## Why this is validation, not assertion

A benchmark that cannot fail is not evidence. Every measurement above is paired with a
can-fail control, and the JSON carries all seven:

1. `determinism` — same inputs produce the same key.
2. `distinct_keys` — 1025 eras produce 1025 distinct keys (no degeneracy).
3. `ratchet_no_inverse` — era n−1 and era n+1 keys are both refused against an era-n seal.
4. `shred_irreversible` (historical control name in the committed JSON) — after
   `execute_destroy`, the stored copy is gone and open is refused. The control does not
   test non-rederivability from a retained seed; that limitation is pinned by
   `tests/test_era_characterisation.py`.
5. `cross_refusals_complete` — all 13340 foreign-chain opens refused, not a sample.
6. `wrong_era_complete` — all 116 chains refuse the wrong era.
7. `guards_fired` — type coercion, era ceiling and field caps all refuse.

If any control does not fire, the verdict is FAIL and the exit code is 2. The committed
JSON is gated in-repo by [`tests/test_bench_era_vs_key.py`](../tests/test_bench_era_vs_key.py),
which refuses tampered copies (7 tamper classes), requires a quick in-process run to
PASS with every control fired, and requires the CLI `--check` to agree. The demo itself
([`src/bubble_demo.py`](../src/bubble_demo.py), 174/174 checks) exercises the same
refusals end to end, and [`tests/test_demo_mainnet_sweep.py`](../tests/test_demo_mainnet_sweep.py)
pins it to the shipped chain table with two can-fail controls.

## What this does not claim

- **No one-era blast radius and no irreversible shred against a retained seed.** The
  forward ratchet lets an earlier era key derive every later key, and a retained seed
  rederives an era after the stored copy is removed. See
  `tests/test_era_characterisation.py`.
- **No end-to-end PQC encryption claim.** `derive_era_key` takes a caller-supplied
  secret and binds an ML-KEM-768 ciphertext digest; it does not perform a KEM
  operation, and `bubble-verify` uses `bubble_life.key_at` rather than
  `era_kdf.derive_era_key`.
- **Not a production deployment measurement.** Single-host lab run on VM 101; numbers
  move with hardware. The *structure* of the comparison (O(1) vs O(k) rotation, 32 B vs
  3.8 MB at rest, computable-vs-stored keys) is what generalises, not the exact µs.
- **Not a new hardness assumption.** HKDF-SHA256 and AES-256-GCM are standard primitives;
  the contribution is the composition and the binding. Nothing here is quantum-proof, and
  the habitat binds a ML-KEM-768 ciphertext *digest* — the KEM itself is out of sandbox scope.
- **The static baseline is the stored-keys model, not a KMS.** A deployment with a hardware
  root of trust changes the at-rest numbers; it does not change the rotation complexity
  class or the refusal properties.
- **The 13.69% binding overhead is real.** It is paid, and it is small next to what it buys.
- **M04 (verdict-string flip) was a documented mutation survivor** until the constant-pin
  test was added; the harness reports no survivors (63 killed in the
  clean-room gate image after the 2026-12-17 HSM01 and HSM02 additions and the
  2026-12-18 liboqs builder stage; GitHub CI without liboqs reports 62 killed
  + 1 unproven).