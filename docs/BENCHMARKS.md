# Benchmarks

SATS/1 measured 2026-12-03. Bubble re-measured 2026-12-04 after the ratchet-scaling fix
described below. Every figure is read from the committed JSON in `evidence/`, not typed,
and `sats/test_benchmarks_doc.py` asserts that the tables here still match those files.
Reproduce with the commands at the foot of this page.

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
| `seal_per_s` | 310738.2 |
| `open_per_s` | 332439.9 |
| `ratchet_per_s` | 337377.9 |
| `aead_mb_per_s` | 8644.8 |
| ratchet steps | 200 |
| ratchet per-step µs | 2.9640 |
| ratchet scaling ratio | 3.7 |
| `header_bytes` | 110 |
| `sealed_bytes` | 1048604 |
| `payload_bytes` | 1048576 |
| `aead_overhead` | 28 |
| seal samples | 62148 |
| open samples | 66488 |
| AEAD samples | 1729 |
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

The two AEAD figures measure nearly the same work and are close: `bench_sats` times raw
AES-GCM over 1 MiB (8065.0 MB/s) and `bench_bubble` times the seal path over 1 MiB
(8644.8 MB/s), averaged over 1729 seals. They are separate measurements on the same
container. The gap is small and is **not attributed here**: it could be the extra work in
the seal path, host load, or both, and cross-run variance on this host is unmeasured, so
calling it noise would be a claim without a measurement behind it.

### What the ratchet figures measure

`ratchet_cost(steps)` is the time to derive era `steps` from a fresh seed, which is one
`bubble_life.key_at` call and therefore `steps - 1` ratchet operations. `ratchet_per_s`
and per-step µs are computed from the **median of five** such derivations, so they describe
the marginal cost of advancing the chain without letting one scheduling hiccup decide it.

Random access is a different operation and is not what these two figures report.
`key_at(seed, n)` walks forward from the seed, so reaching an arbitrary era costs n-1
steps; deriving every era 1..n in turn costs n(n-1)/2. Advancing statefully is the
cheap path, and re-deriving from the seed is the expensive one.

## Method and caveats

- Fixed payload sizes; the rate loops run for a fixed wall-clock budget and report their
  sample counts. No absolute throughput assertion anywhere in the harness. It measures,
  it does not promise.
- The ratchet must scale linearly and must not fake it by caching. Both halves are
  asserted by `test_bench_bubble.py` (17 tests): the 800/200 timing ratio must fall inside
  `bench_bubble.LINEAR_BAND` = (2.5, 6.5), and the number of ratchet operations performed
  must equal `steps - 1` exactly. The count is what catches a faked linear cost, which a
  timing ratio alone cannot distinguish from honest work. Each depth is timed as the
  **median of five blocks**: a single sub-millisecond sample let one scheduling hiccup
  report a ratio of 6.99 against the 6.5 upper bound on a gate run, and the band was not
  widened to absorb it. `RatchetInstrumentTests` proves the median rejects that spike and
  still reports genuinely quadratic work as quadratic.
- The gate writes `evidence/bench-bubble-20261204.json` from one `bench_bubble.run()` call,
  then prints the benchmark block in the gate log by **reading that same JSON back**. That
  block is in `evidence/cleanroom-public-20261204.txt` (`scaling_ratio`, `per_step_us`,
  `ratchet_per_s`, `aead_mb_per_s`). The cleanroom harness that does this is not part of
  the published tree, so the readback step is reported from the run and is not reproducible
  from this repo alone. The two committed artefacts are therefore one measurement and its
  readback, not two independent runs. What D7 asserts is that they are **paired**:
  the four figures both carry (`per_step_us`, `ratchet_per_s`, `aead_mb_per_s`,
  `scaling_ratio`) must agree to within 10%, a tolerance that absorbs the log's rounding
  (4 decimal places on `per_step_us`, 1 on the rates). Refreshing one artefact without the
  other breaks the bound and reddens the gate; mutating the committed JSON's `per_step_us`
  by +25% produced `19.999… not less than 10.0`.
  **This is not a host-load variance measurement.** An earlier version of this page and of
  the test's docstring described it as one, which was wrong: when both artefacts come from
  the same gate run the deltas are 0.00% by construction, and the non-zero deltas previously
  reported here came from a JSON and a log committed from *different* gates. Genuine
  run-to-run variance on this host is **unmeasured** — one container, one benchmark execution
  per gate — and establishing it is the next phase's N-run task, not a claim made here.
  The table quotes `evidence/bench-bubble-20261204.json` and nothing else.
- These are single-host, single-process figures on one container. They are not a
  capacity plan, not a multi-host result, and not a comparison against any other
  implementation.
- An earlier benchmark set (`sats/bench-cg66.json`, Python 3.14.7 on Windows) is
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
