# External Audit Brief — algovoi-bubble v0.6.1 (HSM custody path)

Status: DRAFT for founder approval before any external firm is approached.
Prepared: 2026-12-17. Rev. 2: line citations and two wording items corrected
after an independent revalidation lane. Author: C. Hopley (AlgoVoi), www.algovoi.co.uk

## 1. What we are asking an auditor to test

The HSM custody path of algovoi-bubble v0.6.1: the claim that a private key
generated inside a PKCS#11 token never leaves the token in usable form, that
destroy_key really destroys, and that a token which ignores our template is
refused rather than trusted.

Scope for the auditor, in priority order:

1. `src/bubble_hsm_pkcs11.py` (540 lines) — the PKCS#11 provider:
   generate_key template enforcement and read-back (F3), destroy_key
   completeness guard (F1), constructor login handling (F2).
2. `src/bubble_hsm.py` — the provider interface and exception hierarchy.
3. The PKI layer above it (`src/bubble_pki.py`) and the ERA control layer —
   AlgoVoi's positioned differentiator; the auditor should test its
   custody-relevant behaviour, not its positioning.
4. Live-token behaviour on SoftHSM2 (VM2 roundtrip already passed; an auditor
   should attempt to break the roundtrip claim, not repeat it).

## 2. What is already proven (the auditor's starting point, not their conclusion)

- Wheel v0.6.1: 175,947 bytes, sha256
  58a3c44d88214455fe534c9277c684b45e69e59cccab892671890ec1bf66876f
  https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v0.6.1/algovoi_bubble-0.6.1-py3-none-any.whl
  (fetched live 2026-12-17, HTTP 200, sha verified).
- Clean-room gate on VM2, python:3.12-slim: pytest 1204 passed, 11 skipped,
  131 subtests. Mutation harness: 43 mutants, 42 killed, score 97.7% (the one
  unproven mutant, FALCON01-verify-fail-open, is unproven because the Falcon
  backend is absent, not because it survived). Batteries 39/39, 6/6, 7/7, 6/6,
  14/14, 18/18, 47/47. Fault gate PASS. KAT: mldsa_sigver_pure 15/15 and
  mlkem_keygen_ek 25/25 matched; mlkem_encapdecap's 55 vectors were
  unreachable (backend absent — the harness counts unreachable as skipped
  and reports overall PASS). Conformance 86/86 vectors.
- Direction proof: against the pre-fix provider (sha256 8daedc36bcc587e536c5b4f1e5a4ff8711e747cca1bc59dc5d32849330195613)
  the new tests ran 5 failed / 2 passed / 11 deselected — the two passes are
  the positive controls, which must pass in both directions by design;
  against the shipped provider (sha256
  a15214bc5cabc51159b374d8121d9a58543c2a1ae897eaecac206b27801f2afa) all
  seven pass.
- Three independent AI review lanes, each run on identical bytes (mutant
  control and real file): Claude Code (block on mutant / clean on real),
  Mistral lane (validate_with_mistral.py driver, default model, no --cache;
  block rc=1 / clean), DeepSeek deepseek-v4.1-flash (block on mutant /
  clean on real). One DeepSeek test-coverage block produced a new negative
  test; that re-ask ran on the changed tree, not on identical bytes. AI
  cross-validation is not a substitute for a professional audit; it is the
  strong cross-check the auditor inherits.
- SoftHSM2 live roundtrip PASS on VM2 for ecdsa-p256-sha256 (token
  bubble-stage4, slot 638017775); Ed25519 is not covered on SoftHSM2
  (open item 2).

## 3. Known open items (disclosed, not hidden)

1. `_verify_custody_attributes` catches only `pkcs11.PKCS11Error`, while
   `_get_key_object` can raise `HsmError`/`KeyNotFound`. On those paths a
   public object could linger instead of being destroyed. Our assessment:
   not an extractability bypass; candidate for v0.6.2. The auditor should
   decide whether that assessment holds.
2. Ed25519 on SoftHSM2 fails with TemplateIncomplete against the Ed25519
   key template in src/bubble_hsm_pkcs11.py (template branch starts at
   line 407); the live path currently covers
   ecdsa-p256-sha256. Whether this is a SoftHSM2 template limitation is
   unproven and worth an auditor's hour.
3. ML-DSA-65 has no HSM provider; it runs on the pure-Python path only.

## 4. Reproduction instructions for the auditor

Environment: Docker python:3.12-slim; pip install pytest==9.2.0
cryptography==51.0.1 cbor2==6.3.0 build.

    pip install <the v0.6.1 wheel above>
    python -c "import bubble_hsm_pkcs11; print('ok')"   # import check
    python -m bubble_demo                               # 174 checks, expect 174/174

From the repo (PYTHONPATH=src):

    pytest tests/test_bubble_hsm_pkcs11.py -q    # 18 tests, expect 11 passed 7 skipped
    pytest tests/ -q                             # full suite, expect 1204 passed, 11 skipped, 131 subtests
    python mutation_harness.py                   # 43 mutants, expect 42 killed

Live HSM path: SoftHSM2 2.6.x, token label bubble-stage4, PKCS#11 module
/usr/lib/softhsm/libsofthsm2.so. Credentials are supplied at test time and
are never in the repo or the wheel (gitleaks clean on the full tree, planted
control verified firing).

## 5. What a good engagement looks like

- One named auditor or firm, fixed scope (section 1), fixed window.
- Deliverable: a written verdict on the custody claim, with any break
  reproduced against the published wheel sha, plus a mutation report if they
  run the harness.
- We provide: the wheel, the gate logs, the lane transcripts, VM2 access for
  live-token work, and same-day answers to questions.
- We do not provide: credentials beyond a test-token PIN issued for the
  engagement, and no production systems are in scope.

## 6. Candidate firms (founder to pick or replace)

Not yet approached. The founder decides whether to engage a commercial firm,
an academic group, or individual researchers from the IETF/GitHub community
(see OUTREACH_DRAFTS.md).