# Security validation

## Assurance scope and terminology (2026-12-19)

- **Internal adversarial review, not an independent audit.** The v0.9.1 and
  v1.0.0 red-team rounds, including w7r3 (PASS, 0 findings; F1/F2 fixed), were
  internal adversarial review. They were not a named independent third-party
  audit, laboratory report, certification or endorsement. See
  `evidence/internal-red-team-w7r3-20261219.md`.
- **KAT fixtures, not CAVP validation.** The 7 KAT families use NIST-published
  ACVP-Server/CAVP fixtures as library self-tests. Bubble is not CAVP-validated,
  CAVP-certified or CMVP-certified; passing the vectors confirms wiring, not
  certification.
- **Custody evidence is software-token evidence.** PKCS#11 was exercised with
  software tokens (SoftHSM2, softhsm2pqc, Kryoptic and NSS softoken) and AWS KMS
  with a fake client; no hardware HSM or production KMS was tested in the
  v1.0.0 evidence. Software tokens are portability evidence, not hardware custody.
- **X448 is a separate research profile.** X448 + ML-KEM-768 is not the
  X25519MLKEM768 hybrid TLS codepoint; no interoperability claim is made against
  that codepoint. `BubbleCA`/`BubCert` is a custom reference format, not X.509
  composite PKI.
- **Key authority.** `secp256k1/ECDSA` (in the chain-specific classical suites
  `bubble-evm-classical-v1` and `bubble-btc-classical-v1`) and ECDSA P-256 are
  classical compatibility or HSM profiles, not PQ-authoritative signing keys.
- **No production adoption or independent certification.** This is a reference
  implementation and evaluation record; Stage 4 live issuance is outside scope.

## v1.0.0 final public build validation record (2026-12-19, historical)

This dated record describes the 2026-12-19 v1.0.0 build. It is retained as
history and is superseded by the r12 in-place update and the F4/F5 core fixes;
current figures are in `README.md` and
`evidence/cleanroom-v1.0.0-20261222-r12.txt` (1,479 passed before the added F4/F5
test; 1,480 in the follow-up retest,
`evidence/cleanroom-v1.0.0-20261222-f4f5.txt`).

Terminal public build. Adds HMAC-SHA256 chained BreathJournal v2 records
with a MAC-authenticated legacy migration checkpoint that pins the exact
legacy prefix digest, a domain-separated journal MAC, an anchored legacy
prefix and empty-breath refusal, `KeyRef`/`CustodyPolicy`/
`CustodyStatement`, the allowlisted external custody plugin API v1 with
distribution/value provenance pinning, an open-time sign/verify probe and a
public TCK, the local broker protocol v1, and the packaged author kit and
template. Core ERA modules, built-in custody rungs and the seal format are
unchanged; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned. The broker
protocol ships as an in-process test adapter only: no out-of-process broker or
caller authentication is included in v1.0.0.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) on
2026-12-19 against the v1.0.0 release tree. Raw log:
`evidence/cleanroom-v1.0.0-20261219-r7.txt`.

In-place v1.0.0 hardening update: `epoch_store.EpochStore` now reloads the
on-disk index under a per-root thread lock and an OS file lock (fcntl on POSIX,
retrying msvcrt byte lock on Windows) for `eras`, `put`, `get` and `prune`. A
stale handle cannot resurrect a destroyed era or list or decrypt a restored
destroyed file, and concurrent puts allow exactly one writer. The private-core
mutation battery grows to P84-P86 (84/84 killed). A separate break harness
(18 probes, 14 holds, 4 documented limits, 0 breaks) and a 900-second prolonged
soak run (4 workers: 300,990 stale-handle rounds, 300,990 thread contention
rounds, 43,001 crash/pending retry rounds, 300,990 fuzz rounds and 26,690
cross-process contention rounds; zero failures) were executed on the updated
tree; details are in the r4 evidence record.

The in-place software custody slice adds `era_share_vault.py`,
`era_custody_topology.py`, `era_action_policy.py` and `era_pending_intent.py`.
It adds 59 tests (24 vault/topology, 35 action policy/pending intent) and two
mutation batteries (17/17 vault and topology, 16/16 action policy and pending
journal). Destruction keeps the existing I9 path with no veto; issuance is not
an action class in this slice and Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

| measure | result |
|---|---|
| test suite | 1471 passed, 12 skipped, 150 subtests passed (1,483 collected) |
| unittest | rc=0 |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | rc=0, `ok: true` |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 84 / 84 killed |
| PKI mutation battery | 41 / 41 caught |
| CRL mutation battery | 8 / 8 caught |
| custody mutation battery | 17 / 17 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| era custody mutation battery | 7 / 7 caught |
| era quorum mutation battery | 40 / 40 caught |
| era share vault mutation battery | 17 / 17 caught |
| era action policy mutation battery | 16 / 16 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| internal adversarial review (w7r3) | PASS, 0 findings; F1 and F2 fixed; residuals R1-R3 plus observation R4 | `evidence/internal-red-team-w7r3-20261219.md` |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | installed version 1.0.0; 56 py files including the 2-module `bubble_author_kit` package; size and sha256 recorded in the evidence log |
| external-author dry run | example plugin installed outside the repository against the built wheel; TCK 6 passed/0 skipped; allowlisted open succeeded |
| live software token (softhsm2pqc 0.1.6) | PKCS#11 provider suite 53 passed; live `pkcs11-software` and `pkcs11-enterprise` ladder round trips passed with ML-DSA-65 (3309 B) and Ed25519 (64 B), and missing enterprise profile and bad module paths were refused | `evidence/software-token-v1.0.0-20261219.md` |

Each mutation battery restored its mutated source byte-identically after the run.

Disclosed boundaries and residual limits, unchanged by the validation above:
the journal `mac_key` is a caller-managed software key outside the custody
ladder; rollback to an earlier valid prefix, first-use caller-clock trust and
restoring deleted records require an external checkpoint or protected storage;
legacy migration requires an external checkpoint plus the journal key and
refuses empty breath lists; an in-process plugin has host privileges and the
allowlist is a provenance pin, not a signature or process boundary; descriptor
`hardware`/`production`/`attestation` labels are publisher claims; the local
broker protocol has no caller authentication or rate limit and no
out-of-process server ships; the PKCS#11 live check used a software token
(softhsm2pqc), not a hardware HSM; AWS KMS is exercised with a fake client;
Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned. Each is a stated deployment
limit rather than an unvalidated claim.


## v0.9.1 release validation record (2026-12-19)

Patch release addressing the internal red-team findings on v0.9.0 without
changing the ERA core, `shred_intent.py`, the seal format or the crypto
primitives. `era_quorum.py` gains atomic-snapshot journal appends and explicit
`recover_torn_tail()` recovery (F1; timestamped checkpoint values are required
for counters and epoch high-water marks on every call; non-JSON tails dropped,
JSON tails refused unless explicitly accepted with matching checkpoint values
and explicit tail epoch fields; a missing journal is refused), journal `chain_epoch`/`now_epoch` metadata
with rollback refusal (F3), a runtime I9 winner cross-check using
`shred_intent._parse` and the activation-cap record by exact reason strings
(F2), pre-verification refusal of oversized (count or 16 KiB encoded size),
duplicate, unregistered and below-threshold requests (F6), key-role tests (F5),
and a Windows concurrency test with a CI Windows job (F4).
First-use caller-clock trust, journal rollback, per-path single use and bounded
hybrid-verification CPU cost remain disclosed deployment limits. Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) on
2026-12-19 against the v0.9.1 release tree. Raw log:
`evidence/cleanroom-v0.9.1-20261219.txt`.

| measure | result |
|---|---|
| test suite | 1378 passed, 12 skipped, 150 subtests passed (1,390 collected) |
| unittest | Ran 1262 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | rc=0, `ok: true` |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 41 / 41 caught |
| CRL mutation battery | 8 / 8 caught |
| custody mutation battery | 7 / 7 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| era custody mutation battery | 7 / 7 caught |
| era quorum mutation battery | 30 / 30 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | installed version 0.9.1; 47 py files; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.9.0 release validation record (2026-12-18)

Additive ERA overlay release: `era_custody.py` adds threshold root custody over
the unchanged `shamir_split.py`, and `era_quorum.py` adds the Perishable Habitat
Quorum. The core modules (`era_kdf`, `bubble_life`, `EpochStore`,
`destroy_order`, `shred_intent`) and the seal format are unchanged; no new
cryptographic primitive is added. Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned. The docs state the honest limits, including that software threshold
custody is not hardware non-exportability, that the journal has no MAC or hash
chain and is not rollback-resistant, and that the quorum is a software policy
rather than AI-proof prevention.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) on 2026-12-18
against the v0.9.0 release tree, two runs with `GATE_EXIT=0`. Raw log:
`evidence/cleanroom-v0.9.0-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1370 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1254 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | rc=0, `ok: true` |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 41 / 41 caught |
| CRL mutation battery | 8 / 8 caught |
| custody mutation battery | 7 / 7 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| era custody mutation battery | 7 / 7 caught |
| era quorum mutation battery | 22 / 22 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.9.0; 47 py files; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.8.5 release validation record (2026-12-18)

Patch release for the KMS orphan cleanup: when `AwsKmsHsm.generate_key` creates a
key and the post-create read-back fails, the adapter clears its label/ARN caches
and calls `ScheduleKeyDeletion` with the minimum seven-day pending window for that
key. If that cleanup call also fails, the refusal and warning report both
failures and state that the key is orphaned. The KMS suite covers both outcomes
and `tools/custody_mutation_check.py` adds CUST7, taking the custody battery to
7/7. ERA and the custody ladder are otherwise unchanged; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) on 2026-12-18
against the v0.8.5 release tree, two runs with `GATE_EXIT=0`. Raw log:
`evidence/cleanroom-v0.8.5-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1328 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1212 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | rc=0, `ok: true` |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 41 / 41 caught |
| CRL mutation battery | 8 / 8 caught |
| custody mutation battery | 7 / 7 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.8.5; 45 py files; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.8.4 release validation record (2026-12-18)

Custody ladder release: `bubble_custody.py` and the `bubble-custody` console
script add the user-selectable authority-key ladder (software, software
PKCS#11, AWS KMS and enterprise PKCS#11 HSM, with HSM as the ultimate option);
`bubble_hsm_kms.py` adds the AWS KMS provider; `sign_binding` adds the
`SigningHalf` seam. `BubbleCA` and `BubCRL` refuse signing halves that do not
match the certificate's committed keys; `RoutedHsm.capabilities()` omits
ambiguous routes; and `AwsKmsHsm.generate_key` clears its cache and raises an
orphaned-key warning if post-create read-back fails. ERA claims are corrected
to match the unchanged core: a retained root seed rederives any era, an earlier
era key derives later eras, and shredding removes the stored copy only; these
properties are pinned by `tests/test_era_characterisation.py`. HSM custody is
optional; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) against
the v0.8.4 release tree. Raw log:
`evidence/cleanroom-v0.8.4-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1327 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1211 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | rc=0, `ok: true` |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 41 / 41 caught |
| CRL mutation battery | 8 / 8 caught |
| custody mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.8.4; 45 py files; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.8.3 release validation record (2026-12-18)

Patch release fixing Ed25519 key generation on PKCS#11 tokens that require
`CKA_EC_PARAMS`: `bubble_hsm_pkcs11` now pins the DER-encoded id-Ed25519 OID
(1.3.101.112, `06 03 2b 65 70`) on `EC_EDWARDS_KEY_PAIR_GEN`. Found by
third-party software-token testing against
`effectivesecurity/softhsm2pqc:0.1.6`, where the old template failed with
`TemplateIncomplete`; ML-DSA-65 live keygen/sign/verify passed on the same
token. One new unit test in `tests/test_bubble_hsm_pkcs11.py` reproduces the
refusal; live token suite `tests/test_bubble_hsm_pkcs11.py` +
`tests/test_bubble_hsm_mldsa.py` passes 53/53 against `softhsm2pqc:0.1.6`
(Python 3.12, `python-pkcs11` 0.10.1, `cryptography` 51.0.1).

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) against
the v0.8.3 release tree. Raw log:
`evidence/cleanroom-v0.8.3-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1287 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1171 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | 4 / 4 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.8.3; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

Software-token validation matrix (post-release, 2026-12-18): see
`evidence/software-token-validation-20261218.md` for the four PKCS#11 software
tokens exercised against the v0.8.3 tree (SoftHSM2 2.6.1, softhsm2pqc 0.1.6,
Kryoptic 1.5.5 and NSS softoken 3.135.0) and the token-side findings.

## v0.8.2 release validation record (2026-12-18)

ERA front door release: `era_verify.py` adds the `bubble-verify` console
script, which seals a message under an era key held in `EpochStore`, shows it
open while the era is present, shreds the era through `EpochStore.prune`, and
shows the same seal refused with `era has been destroyed`. 14 new tests and
five mutants in `mutation_harness.py` (ERA01-ERA05) cover the new checks.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) against
the v0.8.2 release tree. Raw log:
`evidence/cleanroom-v0.8.2-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1286 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1171 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| bubble-verify front door (installed wheel) | 4 / 4 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 63 mutants: 63 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.8.2; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.8.1 release validation record (2026-12-18)

Patch release fixing two X448 exception-contract edges: released `memoryview`
inputs and lone-surrogate `suite` labels now raise `X448ValidationError`
instead of raw `ValueError` / `UnicodeEncodeError`. Two new mutants
(X44806, X44807) and two tests in `tests/test_x448_agility.py` cover them.

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) against
the v0.8.1 release tree. Raw log:
`evidence/cleanroom-v0.8.1-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1272 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1157 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 58 mutants: 58 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.8.1; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.8.0 release validation record (2026-12-18)

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0, `python-pkcs11` 0.10.1,
liboqs 0.17.0 built into the gate image with `liboqs-python` 0.17.0) against
the v0.8.0 release tree. Raw log:
`evidence/cleanroom-v0.8.0-20261218.txt`.

| measure | result |
|---|---|
| test suite | 1270 passed, 12 skipped, 150 subtests passed |
| unittest | Ran 1155 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases; ML-KEM-768 VAL 10/55 matched, 45 unreachable, 0 failed |
| `mutation_harness.py` | 56 mutants: 56 killed, 0 survived, 0 unproven, 0 errors, score 100.0% |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; installed version 0.8.0; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## v0.5.0 release validation record (2026-12-17)

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0) against the v0.5.0 release
tree. Raw log:
[`evidence/cleanroom-v0.5.0-20261217.txt`](../evidence/cleanroom-v0.5.0-20261217.txt).

| measure | result |
|---|---|
| test suite | 1178 passed, 4 skipped, 131 subtests passed |
| unittest | Ran 1122 tests, OK (skipped=4) |
| demo (module and documented path) | 174 / 174 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families passed with documented unreachable cases |
| `mutation_harness.py` | 43 mutants: 42 killed, 0 survived, 1 unproven (FALCON01, liboqs absent), 0 errors |
| private-core mutation battery | 81 / 81 killed, 0 survived, 0 unproven |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| wheel build / install / import | RC_wheel=0, RC_wheel_install=0, RC_wheel_import=0; size and sha256 recorded in the evidence log |

Each mutation battery restored its mutated source byte-identically after the run.

## Migration-window validation record (2026-12-16, historical)

Run in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0) against tree
`5875da0f8a953ca7799b442ff2b1da27b9a4aa68` (commit
`caf727408292a59e171ac35381450e36fd0ce724`). Raw log:
[`evidence/cleanroom-migration-window-20261216.txt`](../evidence/cleanroom-migration-window-20261216.txt).

| measure | result |
|---|---|
| test suite | 773 passed, 54 subtests passed |
| unittest | Ran 713 tests, OK |
| demo (module and documented path) | 174 / 174 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 PASS lanes (liboqs absent in the clean room) |
| `mutation_harness.py` | 43 mutants: 42 killed, 0 survived, 1 unproven (FALCON01), 0 errors, score 97.7%; MW02-closed-window-constructor-bypass KILLED |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| generated-document checks | `gen_chain_table.py --check` and `gen_chain_catalogue.py --check` unchanged; benchmark CHECK-OK |

Each mutation battery restored its mutated source byte-identically after the run.

## Audit-remediation validation record (2026-12-15)

Run in a fresh VM2 clean-room container (`bubble-cleanroom-592eb9c`, `python:3.12-slim`,
Python 3.12.16, `cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0) against tree
`dd0ff418fe4503710ead72a02ec2005289454bfb` (commit `592eb9ccabb9b57e789b32d1ac8b83f02c90cdaf`).
Raw log: [`evidence/cleanroom-remediation-20261215.txt`](../evidence/cleanroom-remediation-20261215.txt).

| measure | result |
|---|---|
| test suite | 771 passed, 54 subtests passed |
| unittest | Ran 711 tests, OK |
| demo (module and documented path) | 174 / 174 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 PASS lanes (ML-KEM encapDecap 0/55 matched, 55 unreachable, 0 failed without liboqs; 10/55 matched, 45 unreachable, 0 failed on a liboqs host) |
| `mutation_harness.py` | 42 mutants: 41 killed, 0 survived, 1 unproven (FALCON01), 0 errors, score 97.6% |
| PKI mutation battery | 39 / 39 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 7 / 7 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| KEM binding mutation battery | 18 / 18 killed |
| merge gate mutation battery | 47 / 47 caught |
| PKI red-team battery | checks=46 sound=46 bypass=0 error=0 fail=0 |
| fault injection | certificate 100, CRL 60, authority proof 40, KEM implicit 50; 0 allowed, 0 unexpected |
| generated-document checks | `gen_chain_table.py --check` and `gen_chain_catalogue.py --check` unchanged; benchmark CHECK-OK |

Each mutation battery restored its mutated source byte-identically after the run.

## Secret-scanning and supply-chain record (2026-12-16)

Scans of commit `3aa03ba937fe5df0ae5cde707156f962614f65d0` with `gitleaks` 8.24.3 and the `.gitleaks.toml` it ships (that is the security-change commit, parent of the commit adding this record; its tree does not contain this evidence file):

| scan | scope | findings |
|---|---|---|
| working tree | `gitleaks detect --no-git --source . --config .gitleaks.toml` | 0 |
| HEAD commit diff (what CI's gitleaks-action scans on a push) | `gitleaks detect --log-opts=-1 --config .gitleaks.toml` | 0 |
| full history | `gitleaks detect --log-opts=--all --config .gitleaks.toml` | 5 |

Raw outputs: [`evidence/gitleaks-scans-20261216.txt`](../evidence/gitleaks-scans-20261216.txt), with the redacted JSON reports in [`evidence/gitleaks-reports-20261216/`](../evidence/gitleaks-reports-20261216) and the API readbacks in [`evidence/repo-automated-security-fixes-20261216.json`](../evidence/repo-automated-security-fixes-20261216.json), [`evidence/repo-vulnerability-alerts-status-20261216.json`](../evidence/repo-vulnerability-alerts-status-20261216.json) and [`evidence/repo-secret-scanning-alerts-20261216.json`](../evidence/repo-secret-scanning-alerts-20261216.json) and [`evidence/action-tag-refs-20261216.json`](../evidence/action-tag-refs-20261216.json). `tools/check_gitleaks_config.py`, run in CI, checks the allowlist rewrite one-to-one against the base64 sample-key fixture and refuses literal key shapes in `.gitleaks.toml`; `--upstream` replay against the pinned gitleaks v8.24.3 config is recorded in the evidence file.

The five historical hits were reviewed and are not credentials: four are demo era
keys in `evidence/cleanroom-public-20261207.txt` (commit `f03a53c0f9`; redacted in
the current file), and one is a `generic-api-key` false positive on the test
expectation string `"KEM-05-bad-private-key-type"` in
`tools/pki_redteam_battery.py` at commit `6091505eea` (the expected message was
changed in a later commit). A planted fake credential in a working-tree copy still
fires **1** finding.

The 16 open GitHub secret-scanning alerts (all `google_api_key`) were all on
`.gitleaks.toml` and matched the 16 sample-key literals in the vendored upstream
gitleaks v8.24.3 `gcp-api-key` allowlist byte for byte (verified against upstream
`config/gitleaks.toml`). They are not credentials. The literals were rewritten as
equivalent character-class regexes (`AIz[a]...`), which match the same strings
without matching GitHub's key shape, and alerts 1-16 were resolved as false
positives with that explanation. gitleaks with the edited config gave the same
counts (working tree 0, HEAD 0, full history 5).

Supply chain:

- Every `uses:` reference in `.github/workflows/ci.yml` is pinned to a full commit
  SHA: `actions/checkout` v4.4.0 (`11d5960a326750d5838078e36cf38b85af677262`),
  `actions/setup-python` v5.6.0 (`a26af69be951a213d495a4c3e4e4022e16d87065`),
  `gitleaks/gitleaks-action` v2.3.9 (`ff98106e4c7b2bc287b24eaf42907196329070c7`) and
  `actions/upload-artifact` v4.6.2 (`ea165f8d65b6e75b540449e92b4886f43607fa02`).
- `.github/dependabot.yml` enables weekly Dependabot version updates for
  `github-actions` and `pip`.
- Repository settings (API readback in the evidence file): Dependabot vulnerability
  alerts and automated security fixes are enabled, and secret-scanning alerts 1-16
  are resolved as false positives.
- Still open: `pyproject.toml` keeps unbounded dependency floors (`cryptography>=50`,
  `cbor2>=5`), CI installs without hashes, and the build backend (`setuptools>=77`)
  is a floor.

## v0.4.1 validation record (2026-12-15, historical)

Run in a fresh VM2 clean-room container (`bubble-v041-fresh`, `python:3.12-slim`,
Python 3.12.16, `cryptography` 51.0.1, pytest 9.2.0) against the committed tree
`d2a5ddf` (the tree of commit `eab4d0a`; later `v0.4.1` commits are docs, evidence,
tools, CI and one post-gate hardening change in `src/composite_authority.py`, which
adds one test: suite 726). Raw log:
[`evidence/cleanroom-public-20261215.txt`](../evidence/cleanroom-public-20261215.txt).

| measure | result |
|---|---|
| test suite | 725 passed, 50 subtests passed |
| unittest | Ran 690 tests, OK |
| demo (module and documented path) | 174 / 174 checks passed |
| conformance vectors | 86 / 86 matched, overall PASS |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 PASS lanes |
| `mutation_harness.py` | 42 mutants: 41 killed, 0 survived, 1 unproven (FALCON01), 0 errors, score 97.6% |
| PKI mutation battery | 36 / 36 caught |
| CRL mutation battery | 6 / 6 caught |
| CRL fetch mutation battery | 6 / 6 caught |
| root custody mutation battery | 6 / 6 caught |
| composite authority mutation battery | 14 / 14 caught |
| merge gate mutation battery | 47 / 47 caught |
| wheel installed in a clean venv | 125,978 B, sha256 `e414ee92…8977be`; `bubble-demo` 174/174; 10 modules import; installed `composite_authority` carries the narrowed except — `evidence/cleanroom-wheel-20261215.txt` |
| red-team battery (WAF `redteam/battery.py`, 26 attacks) | 26 / 26 SOUND, 0 bypass, 0 error, 0 fail; honest baselines SOUND |

Each mutation battery restored its mutated source byte-identically after the run.

Additional v0.4.1 checks:

- **PKI red-team battery (2026-12-15).** `tools/pki_redteam_battery.py`: 46/46
  SOUND (checks=46 sound=46 bypass=0 error=0 fail=0), covering certificate
  chain, CRL, CRL fetch, composite authority, root custody and KEM binding;
  every denial row must also match its expected refusal reason, so a right
  class exception from the wrong guard scores ERROR. Log:
  `evidence/pki-redteam-20261215.txt`.
- **liboqs-host mutation record (2026-12-15, `bubble-v041-falcon`).** liboqs
  0.18.0-dev built from source with oqs-python 0.17.0 (293 enabled signature
  schemes, Falcon-512 present): `mutation_harness.py` **42/42 killed**, 0
  unproven, score 100.0% (`FALCON01-verify-fail-open KILLED`);
  `tests/test_falcon_agility.py` 6 passed; full suite 725 passed + 50 subtests.
  Log: `evidence/cleanroom-liboqs-20261215.txt`. In the liboqs-less pinned
  clean room FALCON01 is still classified unproven, never a pass.
- **Fault injection and timing smoke check (2026-12-15).**
  `tools/pki_sidechannel_fault_check.py`: honest controls (verify_chain,
  crl.verify_issuer, authority.authorize, kem.roundtrip) pass first; then
  single-bit flips: certificate 100/100 refusal exceptions, CRL 60/60,
  authority proof 40/40, KEM ciphertext 50/50 ML-KEM implicit-rejection
  disagreements (a different 32-byte secret, not an exception); 0 allowed,
  0 unexpected. Timing medians (us, n=120, interleaved per iteration):
  verify_chain valid 1118.99 vs tampered 409.02; decapsulate valid 40.91 vs
  random 43.06. Log: `evidence/pki-sidechannel-fault-20261215.txt`.
- **Post-gate authority hardening (2026-12-15).** In a fresh container
  `bubble-authority-fix` (same pins) the tree plus a narrowed
  `CompositeAuthority._verify` (catches only `ValueError`/`TypeError`) and the
  new test `test_unexpected_verifier_crash_is_not_a_refusal`: the new test fails
  on the pre-fix source (`AuthorityError`) and passes after; suite 726 passed +
  50 subtests; six mutation batteries 36/36, 6/6, 6/6, 6/6, 14/14, 47/47;
  `mutation_harness.py` 41 killed + 1 unproven (97.6%); PKI red-team 46/46;
  fault gate PASS (controls PASS).

Coverage and limits:

- The two tools listed above were added in commits after `eab4d0a` and run
  against the `d2a5ddf` source tree.
- The WAF red-team battery exercises the WAF PQC enforcement core (`algovoi_waf`
  `pqc_decision`, `payment`, `behaviour`, `pqc_payment`); the PKI layer's own
  battery is listed above.
- Timing measurement is Python-level and a smoke check only; it does not prove
  constant-time behaviour.
- No cryptographic break or side-channel analysis of `cryptography` itself was
  attempted; hardness is inherited from `cryptography` and its ML-KEM / ML-DSA
  implementations. No live wiring was exercised.

---

## Earlier validation record (2026-12-04)

The material below is the validation record of the previous composition-and-test
edition. Some paths it names (`sats/`, `validation/`) are in the private estate and
are not shipped in this repository. It is kept as history.

Run 2026-12-04 in a clean room on Linux x86_64, Python 3.12.16, `cryptography` 50.0.1,
against a `git archive` of the committed tree. Raw results:
`evidence/cleanroom-public-20261204.txt` and
`evidence/secvalidate-public-20261204.txt`. The red-team JSON from the earlier
2026-12-03 run is retained at `evidence/redteam-cleanroom-20261203.json` and
`evidence/redteam-controls-cleanroom-20261203.json`; the suite count it reports
(1049) predates the benchmark fix and is not the current figure.

> **Scope.** This repository publishes the reference modules and their tests, and the evidence
> below. The attack harness, its mutation controls and the secret sweep live in the private
> estate under `validation/`, so the commands in *Reproduce* require access to that tree. The
> scored JSON and the raw logs are shipped so the results can be scrutinised without it.

## Headline

| measure | result |
|---|---|
| attacks | 32 |
| blocked | 32 |
| landed | 0 |
| wrong exception type / crash | 0 |
| honest positive controls | 6 / 6 |
| mutation controls with teeth | 4 / 4 |
| full suite (run twice) | 1065 / 1066, 0 failed, 0 errored, 1 skipped, 0 excluded |
| docs-gate mutation matrix | 7 / 7 |
| benchmark scaling controls (NC3 quadratic, NC4 faked cost) | 2 / 2 re-reddened their own tests |
| benchmark-document controls (D1-D5) | 5 / 5 re-reddened their own tests |
| suite-count gate (D6) | `test_doc_suite_counts` re-reddened when `test_pack_verify` was quoted as 23 instead of 32 |
| run-to-run variance gate (D7) | `test_benchmarks_doc` re-reddened when the quoted largest delta was planted below the value the two committed artefacts give |
| secret sweep | 299 files, planted control fired, 5 hits (all attributed below) |
| `release_test.py` (5 checks) | rc=0, 5/5 ok (`evidence/release-test-public-20261204.json`) |

**Suite row corrected, raw log preserved.** `evidence/cleanroom-public-20261204.txt`
records `Ran 1066 tests` with `OK (skipped=1)`, but its `WORKER GATE` line reports
`1066/1066 passed ... 0 excluded`. That tally counted the skip as a pass. The
corrected row is arithmetic on the published log, not a claim about private code:
1066 collected minus 1 skipped is 1065 passed. The log is kept unedited because it
is the evidence. The same correction is applied in `README.md`.

The retained history log `evidence/cleanroom-public-20261203.txt` carries the same
defect: `Ran 1049 tests`, `OK (skipped=1)`, and a `WORKER GATE` line reading
`1049/1049 passed ... 0 excluded`. Its correct reading is **1048 passed, 1 skipped**.
Both logs predate the tally correction, which we report was made in the
implementation's `worker_gate.py`. That correction is a self-report and is not
evidenced in this edition; neither raw log has been edited, and no figure quoted
here depends on the self-report.

A wrong exception type counts as a **failure**, not a block: fail-closed behaviour
means the documented refusal, not an accidental `TypeError`.

## Secret sweep, with every hit attributed

The file count is of the staged tree at gate time, including the run's own log directory. It is
not an invariant: run artefacts written into the tree change it, and an earlier gate run counted
289 before that directory existed, and 292 before the benchmark-document gate and its evidence
file were added. The current explicit-`WORK` log counts **299**.
The bare-invocation comparison is from the 2026-12-03 run and is dated here so it is not read
as a current measurement: `sh validation/secvalidate.sh` with no environment set counted
**293** there, beside an explicit count of **292** in the same run, because the bare invocation
writes its own `validation-logs/` directory inside the tree. Both scored identically
(32/32, 6/6, 4/4); the bare log is `evidence/secvalidate-clone-20261203.txt` and the explicit
one is `evidence/secvalidate-public-20261203.txt`. The one-file difference is the mechanism;
it has not been re-measured on the current tree.

The clean-room log also reports two carriage-return counts, and they are meant to differ:
`CR bytes in LIVE .py (must be 0): 0` and `CR bytes in archive/ (235 expected…): 235`.
`.gitattributes` marks `archive/** -text` because the seal's hashes incorporate those exact CRLF
bytes, so archive CR is correct and must be preserved. Only the live tree must be LF. An earlier
revision of the harness printed a single combined count under a "must be 0" label, which made a
correct archive look like a violated invariant; the log shipped here is from the corrected harness.


The scanner reports `file:line:pattern`. A scanner that cannot find a planted secret is
not evidence of absence, so a synthetic key is planted, detected, and removed; the
control fired and the hit count returned to baseline.

| hit | what it actually is |
|---|---|
| `sats/test_custody.py:194` | PEM private-key **test fixture** |
| `sats/test_ops.py:55` | PEM private-key **test fixture** |
| `validation/secret_sweep.py:15` (×2) | the scanner's **own detection patterns**, which match themselves |
| `validation/secret_sweep.py:60` | the **planted control key** literal, present in the source by design |

No hit is a live credential. The three `validation/` hits are self-matches: the scanner
is not excluded from its own scan, because excluding it would let a secret hide there.

## Attack catalogue

Every row is the verifier's own stated reason for refusing.

| # | attack | verdict | exception | detail |
|---|---|---|---|---|
| 1 | era swap: open era-3 blob as era 2 | blocked | LifeError | decryption failed |
| 2 | habitat swap | blocked | LifeError | decryption failed |
| 3 | habitat prefix truncation | blocked | LifeError | decryption failed |
| 4 | wrong seed, same era | blocked | LifeError | decryption failed |
| 5 | era-1 blob opened at era 5 | blocked | LifeError | decryption failed |
| 6 | bit-flip sweep (87 positions) | blocked | — | 87/87 refused; landed=[] |
| 7 | truncation sweep (87 lengths) | blocked | — | landed=[] |
| 8 | nonce reuse across 500 seals | blocked | — | 500 distinct nonces of 500 |
| 9 | forged strand token: era field 5, era-1 key | blocked | LifeError | decryption failed |
| 10 | strand token one byte short | blocked | StrandError | token must be exactly 40 bytes |
| 11 | resurrect a destroyed era | blocked | StoreError | cannot resurrect a destroyed era |
| 12 | read a destroyed era | blocked | StoreError | era has been destroyed |
| 13 | read with the wrong vault key | blocked | StoreError | decryption failed |
| 14 | tamper the stored era ciphertext | blocked | StoreError | decryption failed |
| 15 | replay of an accepted sequence | blocked | — | second accept(7) returned False |
| 16 | negative sequence | blocked | — | accept(-1) |
| 17 | bool sequence | blocked | — | accept(True) |
| 18 | sequence beyond u64 (2**64) | blocked | — | accept(2**64) = False; the wire carries u64 only |
| 19 | idempotency: same id as bytearray | blocked | — | returned False |
| 20 | idempotency: same id as memoryview | blocked | — | returned False |
| 21 | idempotency: same id as str | blocked | TypeError | bytes-only contract |
| 22 | suite downgrade: client sats/0 vs server sats/1 | blocked | DowngradeError | No common suite |
| 23 | client hello declaring 4 GiB of suites | blocked | DecodeError | Invalid suites encoding (took 0.000s) |
| 24 | AEAD with a different AAD | blocked | AuthError | AEAD authentication failed |
| 25 | server confirm tag flipped | blocked | AuthError | Server confirm tag mismatch |
| 26 | client finish confirm flipped | blocked | AuthError | Client confirm tag mismatch |
| 27 | finish from a different session | blocked | AuthError | Client confirm tag mismatch |
| 28 | payload substituted after signing | blocked | AuthError | Signature verification failed |
| 29 | recipient substituted after signing | blocked | AuthError | Signature verification failed |
| 30 | seq substituted after signing | blocked | AuthError | Signature verification failed |
| 31 | wrong public key | blocked | AuthError | Signature verification failed |
| 32 | signature bit flipped | blocked | AuthError | Signature verification failed |

## Honest positive controls

A harness that blocks everything is broken, not secure. Each control must succeed.

| control | ok |
|---|---|
| honest open at era 3 / same habitat | True |
| honest store round-trip | True |
| fresh sequence accepted | True |
| honest AEAD round-trip | True |
| honest handshake completes | True |
| honest transaction verifies | True |

## Mutation controls — proving the guards have teeth

Each guard was removed **alone**, the same attack re-run, and the tree restored
byte-identical. An attack that lands without its guard proves the guard was doing
the work; a guard whose removal changes nothing is decoration.

| guard removed | attack lands without it | observed |
|---|---|---|
| habitat swap with habitat dropped from AAD | True | opened under a different habitat: b'control plaintext' |
| era swap with epoch dropped from AAD | True | era-3 blob opened as era 2: b'control plaintext' |
| resurrect destroyed era with put guard removed | True | era file written again: True; get still refuses (era has been destroyed) -- the destroyed set is a second guard |
| sequence 2**64 with the u64 bound removed | True | window accepted=True; u64 packing: NOT encodable: 'Q' format requires 0 <= number <= 18446744073709551615 |

Note the third row: removing the `put` guard let the era file be written again, but
`get` still refused because the destroyed set is a second, independent guard. That is
reported as observed rather than smoothed into a cleaner story.

## Docs-gate mutation matrix

Seven mutants of `sats/test_docs_references.py`, each removed alone. Every one
re-reddened its own test; every restore was byte-identical (`MUTATION_MATRIX_PASS`).

| mutant | what it breaks | result |
|---|---|---|
| M1 | existence assert made fail-open | TEETH |
| M2 | local/foreign split inverted | TEETH |
| M3 | `WIN_ABS` removed | TEETH |
| M4 | undispositioned-foreign guard removed | TEETH |
| M5 | opt-in made unconditional | TEETH |
| M6 | parser re-narrowed to `.py` | TEETH |
| M7 | "key material" disposition removed | TEETH |

## Independent review

Two independent models reviewed the same bytes (post-image sha256
`66b9dd7a24241dd3…`, diff 23,011 bytes). Each was also sent a fail-open mutant in
which the existence assertion was replaced by `assertIsInstance(broken, dict)`,
which can never fail.

| reviewer | real change | fail-open mutant |
|---|---|---|
| Claude (sonnet) | clean | block — names the trivial assert |
| `zai-glm-5-3-flash`, served through the Mistral endpoint | clean | block — names the same assert |

The second lane is named by the model that actually answered, not by the endpoint it was sent to.

No split. Both were shown able to fail before their clean verdicts were counted.
A reviewer that clears the mutant is not used.

## Earlier red-team runs, reported honestly

Two earlier **model-driven** runs, `redteam-8020.json` and `redteam-8021.json`, are distinct from the
deterministic harness above and are weaker evidence. They are retained in the **private source tree**
and are not shipped in this bundle; they are summarised here because deleting an inconvenient result
is not validation:

- `redteam-8020.json`: `passed: true`, 12 rows — 10 blocked, **2 vacuous**. A vacuous
  row did not exercise the guard, so it is not counted as a catch.
- `redteam-8021.json`: **`passed: false`**, 6 rows, all `unparsable`. The model did not
  produce usable attacks. This is a failed harness run and is **not** evidence that
  the protocol resisted anything.

The deterministic 32-attack harness is the security evidence of record, and it is the one whose raw
JSON ships in `evidence/`.

## What this does not prove

- No cryptographic break of the underlying primitives was attempted; hardness is
  inherited from `cryptography` and its ML-KEM / ML-DSA implementations.
- No side-channel, timing or fault-injection analysis was performed.
- No end-to-end deployment path was exercised: the AI-gated dispatch path is unproven,
  because no deployment was run as part of this validation.
- The suite was run on Linux/3.12.16 with `cryptography` 50.0.1. Two `test_supply`
  cases fail on the authoring host under Python 3.14.9 / `cryptography` 50.0.2;
  attribution to the interpreter and dependency mismatch is **unproven** and would be
  settled by a 3.14 venv with the locked versions.
- One test was a host timing-resolution assertion and was noise-sensitive. It failed
  2 of 12 isolated trials, and in an interleaved A/B over 20 trials each in the same time
  window the pristine pre-change tree failed 2 and this tree failed 1
  (`evidence/suite-stability-20261203.json`). On 2026-12-04 it then failed three
  consecutive clean-room gate runs (12.8%, 5.4%, 5.6%). The instrument was root-caused
  and fixed rather than the bound relaxed; see "Suite stability, measured" below.

## Suite stability, measured

The full suite is 1066 tests. One of them is a host timing-resolution assertion,
`test_timing.InstrumentTests.test_compare_digest_is_not_separated_by_a_differing_last_byte`,
which requires `hmac.compare_digest` to stay within 5% between an equal pair and a
differing-last-byte pair at 1 KiB. It is noise-sensitive by construction.

Measured, not assumed:

| measurement | result |
|---|---|
| six consecutive full-suite runs on this tree | 5 pass, 1 fail |
| the single test, 12 trials on this tree | 10 pass, 2 fail |
| **interleaved A/B, 20 trials each, same time window** | pristine pre-fix tree **18/20**, this tree **19/20** |

Those measurements are from 2026-12-03, when `sats/test_timing.py` was byte-identical
between the two trees (sha256 `3931db0ce36e3f5c…`). They established that the flake was
pre-existing host timing noise rather than a property of the change.

### Root cause and fix, 2026-12-04

The flake then failed three consecutive clean-room gate runs on the current tree:

| gate run | stage that failed | measured gap | equal / differing |
|---|---|---|---|
| `/work-fixP` | full suite, run 1 | 12.8% | 0.520 us / 0.597 us |
| `/work-fixQ` | full suite, run 1 | 5.4% | 0.520 us / 0.550 us |
| `/work-fixR` | full suite, run 2 | 5.6% | 0.560 us / 0.528 us |

A quiet window on the same host, at the test's real sample count of 50 000, measured
12 trials with a maximum gap of 4.49% and a median of 1.45%, none over the bound.

The cause is arithmetic. One scheduler interruption inside a ~26 ms sampling window adds
about 1 ms to a total spread over 50 000 calls: about 20 ns per call, about 4% of a 0.5 us
operation. A single mean lets one hiccup decide the result.

`sats/test_timing.py` now takes the **median of five independent blocks**. The 5% bound is
unchanged, and the sample count per block is unchanged. Two tests were added first and shown
red against the single-mean implementation:

| control | result |
|---|---|
| deterministic fake clock, known 0.5 us cost, one 1 ms hiccup | single mean reports **1.0 us**; median reports **0.5 us** |
| the robust instrument must still see a real early exit | passes, so rejecting noise has not blinded the clock |

Removing the median alone re-reddens the fake-clock test; restoring it returns the suite to
green. The static checks, `compare_digest` present in both finish paths, carry the security
weight regardless of the clock.

## Raw logs

The scored JSON above is derived from these run logs, which are committed alongside it:

| file | what it is |
|---|---|
| `evidence/cleanroom-public-20261204.txt` | the current build/test gate: identity, compileall, offline lock closure, suite twice, worker gate, negative controls, byte-identical restore, the re-measured benchmark and its two scaling controls |
| `evidence/cleanroom-public-20261203.txt` | the previous gate run, retained as history (1049 tests, before the ratchet-scaling fix) |
| `evidence/secvalidate-public-20261204.txt` | the current security stage: sweep, attack pass, mutation controls, each scored from its own JSON |
| `evidence/secret-sweep-public-20261204.txt` | the current sweep: every hit as `file:line:pattern`, plus the planted-control result |
| `evidence/secvalidate-public-20261203.txt` | the previous security stage, retained as history |
| `evidence/secret-sweep-public-20261203.txt` | every sweep hit as `file:line:pattern`, plus the planted-control result |
| `evidence/release-test-public-20261204.json` | the five release checks from the current run, with their argv, rc and expectations |
| `evidence/release-test-public-20261203.json` | the same five checks from the previous run, retained as history |
| `evidence/suite-stability-20261203.json` | the flake measurements quoted above |
| `evidence/secvalidate-clone-20261203.txt` | the same security stage run as a bare clone invocation, with no environment variables set |

## Reproduce

These commands run against the **private estate**, which contains `validation/` and `sats/`.
They are recorded here so the procedure is auditable; they cannot be run from this
repository, which ships the reference modules, their tests, the vectors and the evidence.

```bash
# from the repository root
python validation/redteam.py .            # 32 attacks + 6 honest controls
python validation/redteam_controls.py .  # 4 mutation controls, each guard removed alone
python validation/secret_sweep.py .      # planted-secret control must fire

# the whole security stage, scored from its own JSON
SRC=. sh validation/secvalidate.sh

# the repo's own gates
cd sats
python -W ignore worker_gate.py          # named-exclusion suite gate
python -W ignore release_test.py --root ..
```
