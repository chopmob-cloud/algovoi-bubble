# External Audit Brief: algovoi-bubble v1.0.1

Status: DRAFT for owner approval before any external reviewer or firm is approached.
Prepared: 2026-12-26. Rev. 5: refreshed from the 2026-12-22 r12 brief
to the v1.0.1 release (custodian-bound `era_destroy` path). Author: C. Hopley (AlgoVoi), www.algovoi.co.uk.

This brief supersedes the v0.6.1 HSM-only brief and the v1.0.0 r12 brief. v1.0.1 is
the current public reference build of the custody ladder and plugin surface, adding
the custodian-bound terminal `era_destroy` path. It is pre-production code with no
production adoption to date and no independent third-party audit.

## 1. What we are asking an auditor to test

We want an external reviewer to attempt to break the security properties claimed
for algovoi-bubble v1.0.1, not to review its positioning or repeat its own
tests. The central questions are:

1. Does the shipped cryptographic composition enforce every claimed binding,
   signature component, domain and lifecycle rule, and refuse algorithm
   downgrade or partial verification?
2. Do the software-only ERA threshold custody controls and the custodian-bound
   `era_destroy` path provide the stated reduction in single-host trust against
   share theft, verifier coercion, replay, equivocation and crash recovery,
   within their disclosed limits?
3. Do the PKI, CRL, plugin, broker and custody adapter layers fail closed at
   their boundaries, especially where a provider is software-only or a test
   double?
4. Does the design hold up against the agent-payment and post-quantum threats
   named in `docs/AGENT-PAYMENT-THREAT-MODEL.md`, `docs/BUBBLE-THREAT-MODEL.md`
   and `docs/PKI-THREAT-MODEL.md`, and where does it honestly stop short?

A useful deliverable is a written report that separates confirmed breaks with
reproducers, unreproduced concerns, and tested non-findings. A clean verdict is
useful only if it is specific about what was tested.

## 2. Scope for the auditor, in priority order

The shipped wheel is the boundary of the release. The auditor should test the
wheel's observable behaviour and the source in `src/` that produces it.

1. **Cryptographic composition and signature binding.** `bubble_sign.py`,
   `suite_registry.py`, `suite_providers.py`, `falcon_agility.py`,
   `x448_agility.py`, `shamir_split.py`, `kem_binding.py`, `sign_binding.py`,
   `chain_context.py`, `rng_policy.py`. Test hybrid component enforcement,
   downgrade refusal, domain and habitat binding, fail-closed verification,
   canonicalisation, nonce handling, and the Falcon-1024 optional path.
2. **ERA threshold custody, terminal destruction and AI-era controls.**
   `era_custody.py`, `era_quorum.py`, `era_share_vault.py`,
   `era_custody_topology.py`, `era_action_policy.py`, `era_pending_intent.py`,
   `era_kdf.py`, `era_destroy.py`, `era_verify.py`. Test share-vault envelope
   handling (Argon2id + AES-256-GCM), topology and threshold refusal,
   action-class pending certificates and veto windows, journal authentication,
   anchoring, recovery and torn-tail rules, and the `era_destroy` custodian
   contract (the tree ships only `ReferenceCustodian`, a test double).
3. **Operational core and lifecycle.** `epoch_store.py`, `destroy_order.py`,
   `gate_run.py`, `pack_verify.py`, `bubble_life.py`, `bubble_merge.py`,
   `sats_canon.py`, `sats_custody.py`, `sats_domain.py`, `sats_limits.py`,
   `sats_seal.py`, `ledger_key.py`, `exposure.py`, `exposure_report.py`,
   `shred_intent.py`, `migration_window.py`. Test state resurrection after
   destruction, locking and concurrency, seal and pack verification, rollback
   and replay, and the lifecycle invariants in `docs/BUBBLE-INVARIANTS.md`.
4. **PKI, CRL and SCITT.** `bubble_pki.py`, `bubble_crl.py`, `crl_fetch.py`,
   `root_custody.py`, `composite_authority.py`, `scitt_binding.py`. Test
   BubbleCA and BubCert behaviour, duplicate-issuance and shredded-suite guards,
   CRL fetch and freshness checks, root custody, and the SCITT statement and
   receipt binding. BubbleCA/BubCert is a custom reference certificate format,
   not X.509 composite PKI.
5. **Custody adapters, plugin API and broker.** `bubble_custody.py`,
   `bubble_custody_plugins.py`, `bubble_custody_broker.py`,
   `custody_plugin_tck.py`, `bubble_hsm.py`, `bubble_hsm_pkcs11.py`,
   `bubble_hsm_kms.py`, `bubble_hsm_mldsa.py`. Test PKCS#11 template
   enforcement and read-back, destroy completeness, login handling, plugin
   allowlisting and duplicate refusal, broker policy checks on every request,
   and the adapter boundary. Prior evidence exercised software tokens only.

Out of scope for this engagement: Stage 4 live issuance and live wiring
(adopter-owned), production CA operation, procurement or certification of
hardware HSMs, chain smart contracts, production network deployment, and
organisational key ceremonies. Those may be separate engagements.

## 3. What is already proven (the auditor's starting point, not their conclusion)

- Release: `v1.0.1`, signed annotated tag (SSH-signed; tag-signature authenticity
  still needs a trusted/published signer key) at commit
  `c6ee5bac64cd466317650e0c80614005a11085db`, tree
  `604074f22145d1e28fd05377e213a45cfabd380c`. The published wheel was built from
  code commit `da3bfef`; the tag points at the docs commit on top of that code
  commit. `main` at `0ffef46` is docs-only past the tag: `src/`, `tests/` and
  `tools/` are unchanged from `v1.0.1`.
- Wheel: `algovoi_bubble-1.0.1-py3-none-any.whl`, 267,158 bytes, sha256
  `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`, 57 `.py`
  files, built in the Linux gate with `SOURCE_DATE_EPOCH=1798120574`.
  https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v1.0.1/algovoi_bubble-1.0.1-py3-none-any.whl
- v1.0.1 release clean-room red-team (2026-12-24, VM2, tag archive at `c6ee5ba`):
  1,520 passed, 12 skipped, 150 subtests passed; demo 174/174; core mutation
  harness 67/67 killed; terminal `era_destroy` probe 62/62; targeted terminal
  mutants 4/4 killed. Result: 0 blocking findings and 1 packaging advisory: the
  tag-tree rebuild differs from the published wheel only in `METADATA` and
  `RECORD` (the public `README.md` records this advisory; the raw result sheet
  is in the private red-team results archive, not in this repository).
- Two further internal clean-room gate runs on 2026-12-25 on the `728a51e` tree
  (a docs-only descendant of the `v1.0.1` tag; `src/`, `tests/`, `tools/`
  byte-identical) returned `GATE_EXIT=0`: 1,528 passed, 4 skipped, 150 subtests
  passed; module mutants 67/67, private-core 84/84, PKI 41/41, merge gate 47/47,
  KEM 18/18; PKI red-team 46/46; fault injection passed; terminal `era_destroy`
  probe 62/62. Both gate rebuilds produced a 268,640-byte wheel with sha256
  `7dc8ea00492fbdf6678dc08bd5d0963eb9c930ca148d5d6b06b2d7fd5d0ba58c`; this is
  not the published 267,158-byte asset. The 2026-12-25 runs added SoftHSM2 2.6.1
  so the live-token PKCS#11 lane ran instead of being skipped; relative to the
  2026-12-24 tag-archive run (1,520 passed, 12 skipped) that is eight additional
  passes and eight fewer skips. The handover's separate Python 3.13.18 /
  cryptography 50.0.1 no-token baseline was 1,519 passed, 13 skipped (nine
  fewer passes and nine more skips than its 1,528/4 token run); pass and skip
  totals are environment-dependent. Raw logs and image exports are in the
  private archive.
- Independent security assurance and validation handover
  (`docs/SECURITY-HANDOVER-20261225.md`, repository record dated 2026-12-25):
  partial independent validation, **not** a completed audit. It records 1,532
  tests -> 1,528 passed, 4 skipped (no token: 1,519 passed, 13 skipped); 371
  mutants re-run -> 370 killed, 1 unproven (the liboqs-dependent FALCON01 mutant,
  with liboqs absent); PKI red-team 46/46; fault injection 0 allowed and 0
  unexpected.
- The v0.9.1 and v1.0.0 red-team rounds and the AI model review lanes are
  internal adversarial review. They are not an independent audit and are not a
  substitute for this engagement.
- KAT: 7 families, 0 failed; the ML-KEM-768 VAL family matched 10/55 with 45
  unreachable. `docs/SECURITY-VALIDATION.md` records the other documented
  unreachable cases; NIST CAVP KAT fixtures are library self-test inputs, not
  CAVP validation or CMVP certification.
- The IETF Internet-Draft `draft-av-bubble-pqc` revision `01` is live (posted
  2026-12-19, expires 2027-06-22). It is an Independent Submission, not an IETF
  standard.

## 4. Known limits and open questions (disclosed, not hidden)

- **No external audit yet.** This is pre-production reference code with no named
  third-party audit and no production adoption to date.
- **Terminal destruction custodian (F-CUST-1 open).** `src/era_destroy.py` on
  `v1.0.1` ships `ReferenceCustodian`, a software test double. No production-grade
  non-exportable custodian is in the tree. Terminal destruction still requires an
  adopter-supplied hardware/KMS custodian with no restorable key backup.
- **Software custody, not hardware custody.** PKCS#11 evidence used software
  tokens (SoftHSM2, softhsm2pqc, Kryoptic and NSS softoken); AWS KMS evidence used
  a fake client. No hardware HSM or production KMS was tested. HSM support is
  optional and the core ERA element remains software.
- **No live issuance or live wiring.** Stage 4 live issuance and live wiring are
  outside the v1.0.1 scope and adopter-owned. Bubble does not ship, approve,
  operate or supervise production issuance.
- **No claim of AI-proof or quantum-proof security.** The software custody overlays
  reduce single-host trust and add coercion and recovery controls. They are not
  hardware non-exportability, tamper resistance or AI-proof prevention. The X448
  + ML-KEM-768 profile is a separate research profile, not the X25519MLKEM768
  hybrid TLS codepoint.
- **Classical compatibility paths.** secp256k1/ECDSA and ECDSA P-256 are
  chain-specific or classical compatibility profiles, not PQ-authoritative keys.
  BubbleCA/BubCert is not X.509 composite PKI.
- **Falcon dependency.** The release clean-room gate builds liboqs 0.17.0 from
  the commit pinned in `Dockerfile`
  (`ARG LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`) and kills the
  FALCON01 mutant (67/67). In an image without liboqs the same mutant is reported
  unproven, as recorded in the handover. An auditor should test the Falcon optional
  path directly.
- **Release provenance remaining.** The annotated tag signature block is present,
  but authenticity is unverified until checked against a trusted/published signer
  key.
- **Residual risks.** `docs/claims.md` states what each claim does not cover.
  Freshness, custody and deployment assumptions remain for the adopter.

### Disposition of the v0.6.1 brief's open items

- **Custody-attribute exception coverage.** The current source catches
  `(pkcs11.PKCS11Error, HsmError)` in `_verify_custody_attributes`
  (`src/bubble_hsm_pkcs11.py:473-486`), and `tests/test_bubble_hsm_pkcs11.py`
  covers the KeyNotFound and ambiguous-label paths plus refusal when a
  template-violating key cannot be destroyed. The auditor should verify the
  current behaviour.
- **Ed25519 on SoftHSM2-based tokens.** Resolved in v0.8.3 by pinning
  `CKA_EC_PARAMS` to the DER id-Ed25519 OID (`06 03 2b 65 70`) in
  `EC_EDWARDS_KEY_PAIR_GEN`. `evidence/software-token-validation-20261218.md`
  records 53/53 after the fix on softhsm2pqc and standard SoftHSM2; NSS
  softoken's Ed25519 `C_Sign` failure is the token's own bug (NSS 2075850) and
  Bubble fails closed. The auditor should verify.
- **ML-DSA-65 HSM path.** Added as `src/bubble_hsm_mldsa.py`; live software
  token results are in `evidence/software-token-validation-20261218.md` and
  `evidence/software-token-v1.0.0-20261219.md`. No hardware HSM was tested.

## 5. Reproduction instructions for the auditor

Use the repository `Dockerfile` or an equivalent Linux Python 3.12 image. The
v1.0.1 gate image pins cryptography 51.0.1, cbor2 6.3.0, pytest 9.2.0, build
1.6.1, setuptools 80.9.0, wheel 0.47.0, python-pkcs11 0.10.1, liboqs-python 0.17.0
and liboqs 0.17.0 (commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`, pinned in
`Dockerfile`). From a clean checkout of the `v1.0.1` release tag:

    cid=$(docker build -q --build-arg SOURCE_DATE_EPOCH=1798120574 .)
    docker run --rm "$cid" sh scripts/gate.sh

Expected outcome: `GATE PASS`, `GATE_EXIT=0`, 67/67 public mutants killed in the
liboqs gate image, demo 174/174, and the mutation, conformance and KAT stages
passing (use the run's own log for their counts). `WHEEL_SHA256` is printed for
comparison with the run record. Pass/skip counts depend on whether the live
PKCS#11 token is present: the pinned Dockerfile alone has no SoftHSM2 and the
v1.0.1 clean room recorded 1,520 passed, 12 skipped; installing SoftHSM2 2.6.1
and configuring the live token (as in the 2026-12-25 record) gave 1,528 passed,
4 skipped. Both gate rebuilds on the `728a51e` tree were 268,640 bytes with
sha256 `7dc8ea00492fbdf6678dc08bd5d0963eb9c930ca148d5d6b06b2d7fd5d0ba58c`; the
published asset is 267,158 bytes with sha256
`c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147` (built from
`da3bfef`). The public `README.md` records the tag-tree rebuild advisory as
metadata/`RECORD` only; it does not record a byte/hash size for the tag-tree
rebuild.

To test the published wheel directly:

    pip install https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v1.0.1/algovoi_bubble-1.0.1-py3-none-any.whl
    python -c "import bubble_sign; print('ok')"
    python -m bubble_demo

Live software-token work can use a clean-room Linux host with SoftHSM2 2.6.x or
the pinned software token. Test-token PINs are issued for the engagement and never
committed. No production systems are in scope.

## 6. What a good engagement looks like

- A named lead, a fixed scope from section 2, a fixed window and a written
  verdict tied to the wheel sha256 pinned in the `v1.0.1` annotated tag message
  and recorded in `README.md` and `docs/SECURITY-HANDOVER-20261225.md`.
- A report that separates confirmed breaks, unreproduced concerns and tested
  non-findings; a clean report should say what was tested and what was not.
- Any break includes a minimal reproducer or exact steps against the published
  wheel or source commit.
- We provide the wheel, gate logs, evidence files, source, test vectors, a
  clean-room Linux environment and test-token PINs for live software-token
  work, with same-day answers to scope questions.
- We do not provide credentials beyond those test PINs, production systems or
  hardware HSM acquisition.

## 7. Decision needed before procurement

The owner decides:

1. Reviewer type: specialist cryptography/PQC firm, academic group, or named
   individual researchers from the IETF/GitHub community.
2. Budget band and engagement window.
3. Confidentiality and publication terms; whether the report is published in
   full, summarised, or kept private.
4. Whether the scope is the full v1.0.1 release (recommended) or a narrower
   cryptographic and custody slice first.

No firm, group or individual has been approached. This brief is the scope
statement for an RFQ once the owner makes these choices.
