# Benchmarks

SATS/1 measured 2026-12-03. Bubble re-measured 2026-12-04 after the ratchet-scaling fix
described below. Every figure is read from the committed JSON in `evidence/`, not typed.
The harness that produced those files, and the check that keeps these tables equal to them,
were kept in the earlier private estate under `sats/`; this page can be checked against the
shipped JSON but not regenerated from this repository.

> **What is shipped.** The recorded JSON in `evidence/` is shipped, and every figure below is
> read from it. The harnesses that produced it (`sats/bench_bubble.py`, `sats/bench_sats.py`,
> `sats/test_benchmarks_doc.py`) are not shipped, so the *Reproduce* commands require that
> earlier tree; the v0.5.0 operational core itself ships in `src/`.

## Platform

| field | value |
|---|---|
| Python | 3.12.16 |
| platform | Linux-6.8.0-149-generic-x86_64-with-glibc2.41 |
| CPU count | 8 |
| `cryptography` | 50.0.1 |
| tree | `git archive` of the staged index, extracted into a fresh root |
| container | `python:3.12-slim`, offline install closure from `requirements.lock` |

The host identifier in the raw JSON is an ephemeral container ID, not a machine name.

## SATS/1 primitives and protocol

Source: `evidence/bench-sats-20261203.json`, produced by `sats/bench_sats.py`.

> **Parameter note.** These rows measure the historical private SATS/1 substrate, which ran ML-KEM-1024 /
> ML-DSA-87 (NIST Level 5) and so the operation names carry `1024` / `87`. The modules this public
> repository ships (`suite_providers.py`, `era_kdf.py`) use **ML-KEM-768 / ML-DSA-65 (Level 3)**.
> The figures below are faithful to the committed JSON and describe that substrate configuration,
> not the shipped suite's parameters; do not read the `1024` names as the public edition's KEM.

| operation | n | median ms | mean ms | p95 ms | ops/s |
|---|---|---|---|---|---|
| `mlkem1024_keygen` | 50 | 0.095 | 0.1 | 0.117 | 10008.9 |
| `mlkem1024_encapsulate` | 50 | 0.044 | 0.049 | 0.067 | 20446.7 |
| `mlkem1024_decapsulate` | 50 | 0.032 | 0.033 | 0.04 | 30017.8 |
| `mldsa87_keygen` | 50 | 0.208 | 0.212 | 0.238 | 4712.3 |
| `mldsa87_sign_64B` | 50 | 0.597 | 0.768 | 1.343 | 1301.9 |
| `mldsa87_verify_64B` | 50 | 0.215 | 0.217 | 0.235 | 4608.5 |
| `x448_exchange` | 200 | 0.108 | 0.11 | 0.121 | 9110.1 |
| `hkdf_derive` | 500 | 0.002 | 0.003 | 0.003 | 382073.1 |
| `full_handshake` | 30 | 0.923 | 0.953 | 1.266 | 1048.9 |
| `envelope_encode_256B` | 1000 | 0.002 | 0.002 | 0.002 | 535316.1 |
| `envelope_decode_256B` | 1000 | 0.003 | 0.003 | 0.003 | 337862.3 |
| `sign_verify_transaction` | 100 | 0.92 | 1.069 | 2.408 | 935.9 |

| operation | MB/s | median ms |
|---|---|---|
| `aesgcm_1MiB_encrypt` | 8065.0 | 0.12 |
| `aesgcm_1MiB_decrypt` | 12660.1 | 0.08 |

Full handshake: **1048.9 handshakes/s**, median 0.923 ms, p95 1.266 ms (n=30).

## Bubble seal / open / ratchet

Source: `evidence/bench-bubble-20261204.json`, produced by `sats/bench_bubble.py`.

| metric | value |
|---|---|
| `seal_per_s` | 291852.1 |
| `open_per_s` | 309202.2 |
| `ratchet_per_s` | 250846.0 |
| `aead_mb_per_s` | 8582.1 |
| ratchet steps | 200 |
| ratchet per-step µs | 3.9865 |
| ratchet scaling ratio | 4.13 |
| `header_bytes` | 110 |
| `sealed_bytes` | 1048604 |
| `payload_bytes` | 1048576 |
| `aead_overhead` | 28 |
| seal samples | 58373 |
| open samples | 61841 |
| AEAD samples | 1717 |
| bounded (finished inside the declared budget) | True |

### What these rates do and do not cover

`seal_per_s` and `open_per_s` time `bubble_life.seal` and `bubble_life.open_`, which are
AES-256-GCM over the payload with the epoch and habitat bound into the AAD. **That path
contains no ML-KEM and no ML-DSA.** The post-quantum work is in the handshake, reported
separately in the SATS/1 table above (`full_handshake`, 1048.9/s). A reader who wants the
cost of establishing a bubble keyspace must use the handshake figure, not the seal figure.

Seal and open rates use a 4 KiB payload; the AEAD throughput figure uses 1 MiB.
`aead_overhead` is `len(sealed) - len(payload)` and equals 28 bytes: a 12-byte nonce
plus a 16-byte tag. The header is 110 bytes and is unsecret and unsigned. It states
claims, it does not prove them.

The two AEAD figures measure nearly the same work and now agree: `bench_sats` times raw
AES-GCM over 1 MiB (8065.0 MB/s) and `bench_bubble` times the seal path over 1 MiB
(8582.1 MB/s), averaged over 1717 seals. They are separate runs on the same container,
so the small difference is run-to-run variation, not a property of the seal path.

### What the ratchet figures measure

`ratchet_cost(steps)` is the time to derive era `steps` from a fresh seed, which is one
`bubble_life.key_at` call and therefore `steps - 1` ratchet operations. `ratchet_per_s`
and per-step µs are computed from that single derivation, so they describe the marginal
cost of advancing the chain.

Random access is a different operation and is not what these two figures report.
`key_at(seed, n)` walks forward from the seed, so reaching an arbitrary era costs n-1
steps; deriving every era 1..n in turn costs n(n-1)/2. Advancing statefully is the
cheap path, and re-deriving from the seed is the expensive one.

## Method and caveats

- Fixed payload sizes; the rate loops run for a fixed wall-clock budget and report their
  sample counts. No absolute throughput assertion anywhere in the harness. It measures,
  it does not promise.
- The ratchet must scale linearly and must not fake it by caching. Both halves are
  asserted by `test_bench_bubble.py` (14 tests): the 800/200 timing ratio must fall inside
  `bench_bubble.LINEAR_BAND` = (2.5, 6.5), and the number of ratchet operations performed
  must equal `steps - 1` exactly. The count is what catches a faked linear cost, which a
  timing ratio alone cannot distinguish from honest work.
- The gate re-runs this benchmark on every run, so the log in `evidence/` and the JSON
  tabulated above are two measurements of the same code, not one. The four figures both
  artefacts report (`per_step_us`, `ratchet_per_s`, `aead_mb_per_s`, `scaling_ratio`) must
  agree to within 10% across those two runs; `sats/test_benchmarks_doc.py` recomputes every
  delta from the two committed files, prints them, and fails if the bound is broken (D7).
  That test prints the exact per-figure deltas on every run, and they are recorded in the
  gate's own suite log. They are deliberately not transcribed into prose here, because the
  gate re-runs the benchmark each time and the deltas move with host load. The table quotes
  `evidence/bench-bubble-20261204.json` and nothing else.
- These are single-host, single-process figures on one container. They are not a
  capacity plan, not a multi-host result, and not a comparison against any other
  implementation.
- An earlier benchmark set (Python 3.14.7 on Windows) is
  retained in the tree. It was measured on a different interpreter and a different
  OS, so its numbers are not interchangeable with the ones above.

### Superseded: the 2026-12-03 bubble figures

`evidence/bench-bubble-20261203.json` is retained as history and is not the current
result. In that run `ratchet_cost` derived every era 1..n instead of era n, so it
performed n(n-1)/2 ratchet operations. The consequences were:

- `scaling_ratio` 15.37, the quadratic signature, while the job spec
  (`jobs/campaign/bench-bubble.md`, line 31) required roughly 4x for 4x the steps;
- per-step µs 314.24 and `ratchet_per_s` 3182.3, both computed by dividing by n rather
  than by the work actually performed, overstating the marginal step cost by (n-1)/2;
- `aead_mb_per_s` 876.7 from a single cold 1 MiB seal, a latency sample rather than a
  throughput figure, which is why it read lower than the warm 4 KiB loop implied.

The test suite at that time accepted any ratio from 1.5 to 40 and attributed the
superlinearity to machine noise. It was structural. The corrected harness, the tightened
assertions and the re-measured figures above are one change.

## Reproduce

```bash
cd sats
python -W ignore bench_sats.py
python -W ignore -c "import json,bench_bubble;print(json.dumps(bench_bubble.run(),indent=2))"
python -W ignore -m unittest test_bench_bubble
python -W ignore -m unittest test_benchmarks_doc
```

## Era vs stored keys (alignment lane, 2026-12-08)

Source: `evidence/bench-era-vs-key-20261208.json`, produced by
`tools/bench_era_vs_key.py` — **shipped in this repository**, so unlike the tables above
this section is reproducible from a clean clone:

```bash
PYTHONPATH=src python tools/bench_era_vs_key.py     # measure, write the JSON; exit 0 only on PASS
PYTHONPATH=src python tools/bench_era_vs_key.py --check evidence/bench-era-vs-key-20261208.json
```

Environment: Python 3.12.3, Linux-6.8.0-149-generic-x86_64, 8 CPUs, `cryptography`
51.0.1, tree `ac091f1`. Single-host lab measurement; not a production deployment.

| measurement | value |
|---|---|
| era-key derivation | median 4.991 µs, 195,834.6 ops/s (n=2000) |
| ratchet step | median 3.246 µs, 297,258.0 ops/s (n=2000) |
| 200-step ratchet chain | 3.2901 µs/step, scaling ratio 0.659 |
| seal+open 4 KiB, era path | median 3.546 µs, 275,337.9 ops/s (n=20000) |
| seal+open 4 KiB, raw static path | median 3.119 µs, 314,417.2 ops/s |
| binding overhead | 13.69% over raw AES-GCM |
| AEAD 1 MiB | 11,733.9 MB/s encrypt, 12,004.9 MB/s decrypt (n=200) |
| rotation | era 3.239 µs (O(1)) vs static 1.727 ms at k=1000 (O(k)) — ratio 533.3 |
| shredding (stored copy) | 0.1042 ms, stored copy removed, open refused via tombstone, 2 receipts, no restore API; a retained seed rederives a legacy derived key; `EpochStore.create()` keys are random and not seed-rederivable |
| cross-chain refusals | 13340/13340 (116×115 matrix, 12.29 ms) |
| wrong-era refusals | 116/116 |
| guards | 3/3 fired (type coercion, era ceiling, field cap) |
| keys at rest (derivation model) | 32 B vs 3,804,800 B — ratio 118,900; `EpochStore` also holds retained era keys encrypted under the vault key |
| blast radius | for legacy derived keys: root seed opens every legacy era; earlier era key derives every later era; no one-era bound. `EpochStore.create()` keys are independent and not seed-derivable |
| verdict | **PASS**, 7/7 controls fired, bounded |

> **Erratum:** the rotation row compares different outcomes. See [ERRATA.md](../ERRATA.md), E2.

Every measurement ships with a can-fail control; a control that does not fire forces
verdict FAIL (exit code 2), and `--check` refuses a tampered JSON (7 tamper classes,
gated in `tests/test_bench_era_vs_key.py`).

The full argument — why era keys beat stored keys on security and performance, and what
the numbers do not claim — is in [`docs/ERA-VS-KEYS.md`](ERA-VS-KEYS.md).