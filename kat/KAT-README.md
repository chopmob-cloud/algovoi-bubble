# KAT (Known Answer Tests) - NIST ACVP-Server / CAVP fixtures

This directory contains the machinery for self-testing Bubble's ML-DSA-65 and ML-KEM-768
implementations against published NIST ACVP-Server / CAVP test vectors.

**These are library self-tests, not CAVP validation.** Bubble is not CAVP-validated,
CAVP-certified or CMVP-certified. Passing these vectors confirms the underlying library
is wired correctly; it is not a validation certificate or an endorsement by NIST.

## Provenance

The 8 CAVP files in `cavp/` were sourced **once** from the official NIST ACVP-Server
repository:

- **Repository:** https://github.com/usnistgov/ACVP-Server
- **Commit:** `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (master branch, 2026-12-05)
- **Files:** 8 JSON files covering ML-DSA-65 keyGen, sigVer and ML-KEM-768 keyGen, encapDecap

These files are **vendored** into this repository (total ~5 MB) so that test runs are
fully offline and reproducible without network access. The commit hash above is the
provenance anchor; the files have not been modified since download.

## Usage

### Running the KAT gate

```bash
# With vendored files (default)
python -m unittest tests.test_kat -v

# With owner-supplied copies (override)
KAT_CAVP_DIR=/path/to/owner/cavp python -m unittest tests.test_kat -v
```

The `KAT_CAVP_DIR` environment variable allows the owner to substitute their own
offline copies of the NIST CAVP vectors. If set, the test runner uses that directory
instead of the vendored `cavp/`.

### What the KAT gate validates

| Primitive | Test | Vectors | Expected |
|---|---|---|---|
| ML-DSA-65 | keyGen | 25 | 25/25 PASS |
| ML-DSA-65 | sigVer (pure/mu) | 15 | 15/15 PASS |
| ML-KEM-768 | keyGen | 25 | 25/25 PASS |
| ML-KEM-768 | encapDecap (VAL/AFT/negative) | 55 | with liboqs: 10/55 matched, 45 unreachable, 0 failed; without liboqs: 0/55 matched, 55 unreachable, 0 failed |

### Failure classification (`mlkem_encapdecap`)

The `mlkem_encapdecap` family reports three outcomes: `matched`, `unreachable`, and `failed`.

- `matched`: a VAL decapsulation vector (`{c, dk, tcId}`) was attempted with liboqs and `decap_secret(c)` reproduced the expected `k`.
- `failed`: a VAL decapsulation vector was attempted with liboqs and either returned a wrong `k` or raised an exception during decapsulation. Any `failed > 0` makes `summarise` print `FAIL` (showing the failed count) and makes `_gate_ok` return `False` (CLI exit 1); a failure is never folded into `unreachable`.
- `unreachable`: AFT vectors (25), negative key-check vectors (20), and all VAL vectors when liboqs is absent. These remain documented unreachable.

Measured counts (55 ML-KEM-768 encapDecap vectors total):

| Environment | Matched | Unreachable | Failed | Total |
|---|---|---|---|---|
| liboqs present | 10 | 45 | 0 | 55 |
| liboqs absent | 0 | 55 | 0 | 55 |

### Documented unreachable cases (machine-checked)

The following CAVP test groups are **not exercisable** through Bubble's public API
and are explicitly marked `DOCUMENTED_UNREACHABLE` in `bubble_kat.py`:

- ML-DSA `sk` (secret key): expected 4032 B, but only 32 B seed / 54 B PKCS8 available
- ML-DSA `sigVer` preHash / noCtx: tgId 4/10 TRUE cases (52/55/58, 136/137/144): 12/15 across all routes
- ML-KEM `dk` (decapsulation key): expected 2400 B, but keyGen exposes only the 64 B seed; the expanded fixture `dk` is used only for VAL decapsulation via liboqs-python when present
- ML-KEM `encapDecap` VAL: reachable via liboqs-python dk injection (10/55 matched with liboqs; 0/55 documented-unreachable without liboqs)
- ML-KEM `encapDecap` AFT (25 vectors) and negative key-check vectors (20 vectors): unreachable (`encapsulate()` takes no coin argument; fixture-author semantics for the negative cases are undocumented)

These are not test failures; they are **honest ceilings** documented in
`docs/claims.md` (C12, C24).

## Reproducibility

- The vendored CAVP files are frozen at the commit above
- Test runs make **no network calls** at runtime
- Owner may substitute their own copies via `KAT_CAVP_DIR`; hashes recorded in handover register entry 45
- All results are cross-version reproducible (Rule 3: frozen seeds/verdicts)

## Reference

- NIST FIPS 204 (ML-DSA-65)
- NIST FIPS 203 (ML-KEM-768)
- ACVP-Server: https://github.com/usnistgov/ACVP-Server