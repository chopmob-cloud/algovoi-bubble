# Bubble

**Self-verifying seals that merge, compound, and can be permanently destroyed.**

Bubble is a composition of standard cryptographic primitives — an HKDF era ratchet,
AES-256-GCM, ML-KEM-1024, ML-DSA-87, X448, and a Shamir threshold split — arranged so that
risk is carried per *era* rather than per key, and so that a seal can be made to expire,
to require several independent devices, and to die permanently when its era is shredded.

It introduces **no new hardness assumption**. Every primitive is already standard and
already deployed elsewhere; what Bubble contributes is a composition law and a policy
interface. TLS 1.3, MLS and Signal's double ratchet are likewise compositions, and nobody
would trust them if they were new mathematics.

SATS/1 (`sats/1`) is the sealed handshake and transaction protocol underneath it.

---

## What a bubble is

A bubble is one device's complete, self-verifying seal: its own keypair, its own signed
ledger, its own gate logs and its own artefacts. **It verifies alone, with nothing but its
public key.**

A bubble is a *bundle*, not a file — `ledger.jsonl`, `key.pub.pem`, `logs/`, and the stage
artefacts. Shipping the ledger alone moves a claim without its evidence, and fails
verification.

**Bubbles merge.** A merged bubble records, for each child, the path to its ledger, that
ledger's SHA-256, the child's key fingerprint, leaf count and hosts, and signs that manifest
with a new key. Verification walks the children on disk and re-verifies each one, so the
merged object is a *view over living evidence*, not a copy of it.

Strength is `reproductions × distinct hosts × leaves`. A merge is strictly stronger than any
child on both counters, and nesting is associative: `(A+B)+C` and `A+B+C` report identical
leaves, hosts, reproductions and score.

**Threshold `k` is the point.** A merged bubble is valid only while at least `k` children
still verify. Capture of fewer than `k` degrades it; capture of `k` ends it.

**Custody.** The root bubble holds the public key and the shard commitments. It holds no
secret, so capturing it buys nothing. The private key is never stored: it is split k-of-n
over GF(2^8), and each shard lives in its own hardened bubble with its own commitment.

---

## What is proven, and what is not

Every claim this project makes names the test that would fail if it stopped being true, and
what the claim does **not** cover. That register is [`docs/claims.md`](docs/claims.md)
(C1–C24, residual risks R1–R7). A claim with no test does not belong in a README.

The invariants that must survive every change are in
[`docs/BUBBLE-INVARIANTS.md`](docs/BUBBLE-INVARIANTS.md), each naming the code that enforces
it and the check that fails if it is removed.

### Current validation state

Measured 2026-12-04 on a clean-room Linux x86_64 host, Python 3.12.16,
`cryptography` 50.0.1, from a `git archive` of the committed tree — not from a working
checkout.

| gate | result |
|---|---|
| Full test suite, run twice | **1086 / 1087** passed, 0 failed, 0 errored, **1 skipped**, **0 excluded** |
| Deterministic attack harness | **32 attacks, 32 blocked, 0 landed, 0 wrong-type** |
| Honest positive controls | **6 / 6** succeeded |
| Mutation controls (guard removed → attack must land) | **4 / 4** teeth proven, 0 vacuous |
| Docs-gate mutation matrix | **7 / 7** mutants each re-reddened their own test |
| Secret sweep | 316 files at gate time, planted control fired; 5 hits, every one attributed (2 test fixtures, 2 scanner pattern literals, 1 planted control literal) |
| `release_test.py` | rc=0, 5 / 5 checks ok ([raw JSON](evidence/release-test-public-20261204.json)) |
| Independent model review | two reviewers **clean** on the change, both **block** a fail-open mutant |

The single skip is `test_custody.LocationTests.test_windows_case_variants_of_the_tree_are_not_a_bypass`:
it asserts a Windows filesystem property and cannot run on the Linux gate host. `worker_gate.py`
counts skips separately from passes and prints each one with its reason, so the pass figure above
is never inflated by a test that did not run.

Details, the full attack catalogue and reproduction commands:
[`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md).
Throughput and latency figures: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).
Raw machine-readable results: [`evidence/`](evidence/).

A blocked attack is only counted when the harness also proves the guard has teeth: removing
that guard alone must let the same attack land. An attack that "fails" because the artefact
went missing is not a catch, and the gate rejects it.

**One timing instrument, measured and then made robust.** `test_timing` asserts that
`hmac.compare_digest` stays within 5% between an equal pair and a differing-last-byte pair
at 1 KiB. On 2026-12-04 three consecutive clean-room gate runs failed that bound (12.8%,
5.4%, 5.6%), while a quiet window on the same host measured at most 4.49% across 12 trials.
The cause is arithmetic rather than the property: one scheduler interruption inside a ~26 ms
sampling window adds about 20 ns per call, about 4% of a 0.5 us operation, and a single mean
lets that one hiccup decide the result. The instrument now takes the median of five
independent blocks. The 5% bound is unchanged. A deterministic fake-clock test proves the
difference (a single mean reports 1.0 us, the median reports 0.5 us against a known 0.5 us
cost), and a second test proves the robust instrument still sees a real early exit, so
rejecting noise has not blinded it. The static checks, `compare_digest` present in both
finish paths, carry the security weight regardless of the clock.

---

## Design rule

> No new hardness assumption enters the system.

| bubble property | primitive it composes | assumption inherited | what Bubble adds |
|---|---|---|---|
| per-era key | HKDF-SHA256 ratchet from a seed | PRF security of HMAC-SHA256 | one direction, one era at a time |
| confidentiality | AES-256-GCM | IND-CPA + INT-CTXT | era and habitat bound into the AAD |
| era key custody | ML-KEM-1024 wrap / Shamir split | IND-CCA2 / threshold secrecy | *where* the only copy lives |
| habitat binding | SHA-256 commitment | collision resistance | the commitment sits inside the AAD, so it is enforced |
| freshness | monotone epoch over an HMAC chain | chain unforgeability | the counter gates decryption, not just logging |
| permanent destruction | key erasure (crypto-shredding) | — | a shredded era never returns, on either side of a merge |

Full reduction and permanence analysis: [`docs/bubble-composition.md`](docs/bubble-composition.md).

---

## Residual risks — stated, not hidden

- **Key capture.** Everything rests on the operator key and passphrase. An attacker who
  reads process memory on the signing host, or obtains both factors, owns every bubble.
  Custody, file modes and shard sealing raise the cost; none make capture impossible.
- **The passphrase is one secret.** k-of-n sharing protects against a copied shard *set*,
  not against the passphrase leaking. Attested restore adds a second factor, but only when
  the caller passes a root and device directories.
- **No freshness by default.** Nothing rejects an old bubble replayed today. A consumer
  that needs freshness must impose its own floor on `epoch` / `issued_at`.
- **Copy is lossless.** A bubble is JSON and bytes. Copying it changes nothing. The security
  question is always who holds the key.
- **The ratchet does not expire material already captured.** It bounds *future* exposure.
- **Third-party ML-DSA.** Post-quantum hardness is inherited from the implementation. This
  project neither verifies nor reimplements it.
- **Rotating the signing key does not re-key the envelope.** A copied shard set stays
  attackable at the same offline cost until the envelope is re-sealed.
- **Reconstruction window.** Combining k shards puts the whole key in one process's memory
  for the signing window. Threshold *signing* would remove that; ML-DSA has no standardised
  scheme for it. Until then the window is the exposure.

## Language this project does not use

"quantum-proof", "unbreakable", "the bubble cannot be squashed", "harder to forge",
"k-of-n protects the key" (true only for a copied shard set, and only with the passphrase
risk attached). The claims register does not support any of them.

---

## Reproducing the evidence

```bash
# full suite and the named-exclusion gate
cd sats
python -W ignore -m unittest discover -s . -p 'test_*.py'
python worker_gate.py         # reports passed / failed / errored / skipped / excluded
cd ..

# deterministic attack harness and its mutation controls, from the repository root
python validation/redteam.py .
python validation/redteam_controls.py .
python validation/secret_sweep.py .

# the whole security stage, scored from its own JSON
SRC=. sh validation/secvalidate.sh

# benchmarks
cd sats
python bench_sats.py          # writes bench-<host>.json
python -c "import json,bench_bubble;print(json.dumps(bench_bubble.run(),indent=2))"
```

The offline install closure is pinned in `sats/requirements.lock`. The gate's prepared
environment satisfies it (`pip check` passes), but installing that lock with
`--require-hashes` into a **fresh** virtual environment fails: the gate log records
`FINDING lockfile --require-hashes in a FRESH venv rc=1`. That pin gap is open, not
fixed, so a reader cannot reproduce the install from the lock alone. The `cffi` and
`pycparser` pins are single-hash and therefore specific to the Linux/x86_64/cp312 wheels
the gate stages; `cryptography` carries nine platform hashes. No wheel is committed to
this repository.

---

## Layout

| path | contents | in the public edition |
|---|---|---|
| `sats/` | protocol, bubble lifecycle, custody, gates, benchmarks, tests | no |
| `docs/` | design notes, claims register, invariants, threat model, validation reports | six notes |
| `evidence/` | machine-readable benchmark and red-team results | yes |
| `validation/` | the deterministic attack harness, its mutation controls, the secret sweep | no |
| `MANIFEST.md` | byte-and-path manifest of the estate | no |

### Two editions, one source of truth

The implementation is private. The public edition of this repository publishes
documentation and evidence only: the README, six notes under `docs/`, the `evidence/`
artefacts they quote, and the explainer video under `media/`. No protocol source, no
test source and no harness source is published. The whole work is licensed under
Apache 2.0 (see `LICENSE` and `NOTICE`); that licence covers the published edition
too, and declaring it does not publish the implementation.

Every figure in the public notes is read from a committed `evidence/` artefact, and the
gates that enforce that (`sats/test_benchmarks_doc.py`, `sats/test_doc_suite_counts.py`)
run in the private tree before anything is published. The reproduction commands above
therefore run against the private implementation; they are printed so a reader can see
exactly what was run, not as an invitation to run them on a checkout that lacks the
source.

Because the source is absent, most `.py` names cited in the notes do not resolve in the
public edition. `docs/REFERENCED-FILES.md` lists every one of them with its disposition,
so a dead reference reads as *not published* rather than *does not exist*. Its contents
differ by edition; its job does not: say where a cited file lives.

## Licence

**Apache License 2.0.** The full text is committed at the repository root as
`LICENSE`, byte-identical to the canonical text published by the Apache Software
Foundation (11,358 bytes, SHA-256
`cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`). `NOTICE`
carries the copyright and the third-party position.

Copyright 2026 Chris Hopley <chris@algovoi.co.uk> (AlgoVoi, www.algovoi.co.uk).

**What this covers.** The work in this repository is licensed under Apache 2.0 and
may be reused under its terms, including the patent grant in section 3 and the
redistribution and attribution conditions in section 4. In the public edition that
grant covers the documentation, the evidence files and the media.

**What it does not cover.** The public edition does not include the implementation,
its tests, its gates or the attack harness. No permission to reuse that code is
granted or implied by the public notice. Declaring the licence does not publish the
implementation.

**What a reader can verify, and what they cannot.** Every figure quoted in the
public notes is measured on the private tree and is attributable to a raw log
committed under `evidence/`; a reader can check that the figure matches the log. A
reader cannot re-run the suite, the attack harness or the gates from the public
edition, because the code that produces them is not there. These are measurements
reported by us, not results reproducible from that edition. That limit is stated
rather than left for the reader to discover.

**Not a warranty.** Sections 7 and 8 disclaim warranty and limit liability. The
benchmark figures in `docs/BENCHMARKS.md` are measurements on one host, not
performance promises.
