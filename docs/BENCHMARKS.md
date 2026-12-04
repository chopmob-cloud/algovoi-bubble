# Benchmarks

Measured 2026-12-03. Every figure below is read from the committed JSON in
`evidence/`, not typed. Reproduce with the commands at the foot of this page.

> **Reading this document in the public bundle.** Source, test and script filenames cited below
> live in the **private source tree** and are not shipped here. The figures this document quotes
> are re-proved by the files in `evidence/`, which are shipped.

## Platform

| field | value |
|---|---|
| Python | 3.12.16 |
| platform | Linux-6.8.0-149-generic-x86_64-with-glibc2.41 |
| CPU count | 8 |
| `cryptography` | 50.0.1 |
| tree | `git archive` of the committed HEAD, extracted into a fresh root |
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

Source: `evidence/bench-bubble-20261203.json`, produced by `sats/bench_bubble.py`.

| metric | value |
|---|---|
| `seal_per_s` | 308872.1 |
| `open_per_s` | 326200.0 |
| `ratchet_per_s` | 3182.3 |
| `aead_mb_per_s` | 876.7 |
| ratchet steps | 200 |
| ratchet per-step µs | 314.24 |
| ratchet scaling ratio | 15.37 |
| `header_bytes` | 110 |
| `sealed_bytes` | 1048604 |
| `payload_bytes` | 1048576 |
| `aead_overhead` | 28 |
| bounded (finished inside the declared budget) | True |

Seal and open rates use a 4 KiB payload; the AEAD throughput figure uses 1 MiB.
`aead_overhead` is `len(sealed) - len(payload)` and equals 28 bytes: a 12-byte nonce
plus a 16-byte tag. The header is 110 bytes and is unsecret and unsigned — it states
claims, it does not prove them.

The two AEAD figures are not comparable: `bench_sats` times raw AES-GCM over 1 MiB,
while `bench_bubble` times the seal path. They measure different work.

## Method and caveats

- Fixed payload sizes and fixed iteration counts; no absolute throughput assertion
  anywhere in the harness. It measures, it does not promise.
- The ratchet must scale linearly and must not fake it by caching;
  `test_bench_bubble.py` (9 tests) enforces the harness contract.
- These are single-host, single-process figures on one container. They are not a
  capacity plan, not a multi-host result, and not a comparison against any other
  implementation.
- An earlier benchmark set (Python 3.14.7 on Windows) is
  retained in the tree. It was measured on a different interpreter and a different
  OS, so its numbers are not interchangeable with the ones above.

## Reproduce

```bash
cd sats
python -W ignore bench_sats.py
python -W ignore -c "import json,bench_bubble;print(json.dumps(bench_bubble.run(),indent=2))"
python -W ignore -m unittest test_bench_bubble
```
