# External Audit Brief: algovoi-bubble v1.0.0 (r12)

Status: DRAFT for owner approval before any external reviewer or firm is approached.
Prepared: 2026-12-22. Rev. 4: refreshed from the 2026-12-20 r11 brief
to the v1.0.0 r12 release with the F4/F5 core fixes. Author: C. Hopley (AlgoVoi), www.algovoi.co.uk.

This brief supersedes the v0.6.1 HSM-only brief. v1.0.0 is the terminal public
reference build of the custody ladder and plugin surface. It is pre-production
code with no production adoption to date and no independent third-party audit.

## 1. What we are asking an auditor to test

We want an external reviewer to attempt to break the security properties claimed
for algovoi-bubble v1.0.0, not to review its positioning or repeat its own
tests. The central questions are:

1. Does the shipped cryptographic composition enforce every claimed binding,
   signature component, domain and lifecycle rule, and refuse algorithm
   downgrade or partial verification?
2. Do the software-only ERA threshold custody controls provide the stated
   reduction in single-host trust against share theft, verifier coercion,
   replay, equivocation and crash recovery, within their disclosed limits?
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
2. **ERA threshold custody and AI-era controls.** `era_custody.py`,
   `era_quorum.py`, `era_share_vault.py`, `era_custody_topology.py`,
   `era_action_policy.py`, `era_pending_intent.py`, `era_kdf.py`,
   `era_verify.py`. Test share-vault envelope handling (Argon2id + AES-256-GCM),
   topology and threshold refusal, action-class pending certificates and veto
   windows, journal authentication, anchoring, recovery and torn-tail rules.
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

- Release: `v1.0.0`, current in-place revision r12 with the F4/F5 core fixes. The source commit and
  annotated `v1.0.0` tag object are on the release page and `main`; the gated
  source tree, wheel size and wheel sha256 are in
  `evidence/cleanroom-v1.0.0-20261222-final.txt` and on the release page.
- Wheel: `algovoi_bubble-1.0.0-py3-none-any.whl`.
  https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v1.0.0/algovoi_bubble-1.0.0-py3-none-any.whl
- Clean-room records: the current tree is
  `evidence/cleanroom-v1.0.0-20261222-final.txt` (1,480 passed, 12 skipped,
  150 subtests; wheel 261,180 B, sha256
  `4a8be00c7d7309dad47aa25250caa87419e78fed144e2b9d38dba6a4b3cf9d1a`,
  `SOURCE_DATE_EPOCH=1767225600`). The r12 log is
  `evidence/cleanroom-v1.0.0-20261222-r12.txt` (1,479 passed before the F4/F5
  provenance test; `SOURCE_DATE_EPOCH=1797932798`) and the F4/F5 retest record is
  `evidence/cleanroom-v1.0.0-20261222-f4f5.txt` (1,480 passed on `ed4b7da`), with
  r11 in `evidence/cleanroom-v1.0.0-20261220-r11.txt`, r10 in
  `evidence/cleanroom-v1.0.0-20261220-r10.txt` and r9 in
  `evidence/cleanroom-v1.0.0-20261219-r9.txt`.
- Measured gate figures from the r12 record and F4/F5 retest: 1,480 passed, 12 skipped,
  150 subtests passed; public mutation harness 67/67 killed; private-core 84/84
  (`evidence/cleanroom-v1.0.0-20261222-f4f5.txt`); PKI 41/41; CRL 8/8;
  CRL fetch 7/7; root custody 6/6; composite authority 14/14; custody 17/17;
  ERA custody 7/7; era quorum 40/40; era share vault 17/17; era action policy
  16/16; KEM 18/18; merge gate 47/47; PKI red-team battery 46/46 sound with
  0 bypass; fault injection 0 allowed and 0 unexpected; demo 174/174;
  conformance 86/86 matched; KAT PASS across 7 families; wheel 56 py files.
- KAT detail is not hidden behind the overall PASS: `mlkem_encapdecap` matched
  10/55 with 45 unreachable, `mldsa_sigver_noctx` matched 12/15 with 3
  unreachable, and `mldsa_sigver_prehash` matched 12/15 with 3 unreachable;
  unreachable vectors were counted as unreachable, not as failures.
- The changelog records the fixes. Reproducing before-and-after pairs, where
  relevant, is part of the auditor's work; the mutation batteries and
  fault-injection gate are intended to show that the tests detect planted
  failures.
- The v0.9.1 and v1.0.0 red-team rounds and the AI model review lanes are
  internal adversarial review. They are not an independent audit and are not a
  substitute for this engagement.
- NIST CAVP KAT fixtures are library self-test inputs. They are not CAVP
  validation or CMVP certification.
- The IETF Internet-Draft `draft-av-bubble-pqc` revision `01` is live
  (posted 2026-12-19, expires 2027-06-22). It is an Independent Submission,
  not an IETF standard.

## 4. Known limits and open questions (disclosed, not hidden)

- **No external audit yet.** This is pre-production reference code with no
  named third-party audit and no production adoption to date.
- **Software custody, not hardware custody.** PKCS#11 evidence used software
  tokens (SoftHSM2, softhsm2pqc, Kryoptic and NSS softoken); AWS KMS evidence
  used a fake client. No hardware HSM or production KMS was tested. HSM support
  is optional and the core ERA element remains software.
- **No live issuance or live wiring.** Stage 4 live issuance and live wiring are
  outside the v1.0.0 scope and adopter-owned. Bubble does not ship, approve,
  operate or supervise production issuance.
- **No claim of AI-proof or quantum-proof security.** The software custody
  overlays reduce single-host trust and add coercion and recovery controls.
  They are not hardware non-exportability, tamper resistance or AI-proof
  prevention. The X448 + ML-KEM-768 profile is a separate research profile, not
  the X25519MLKEM768 hybrid TLS codepoint.
- **Classical compatibility paths.** secp256k1/ECDSA and ECDSA P-256 are
  chain-specific or classical compatibility profiles, not PQ-authoritative
  keys. BubbleCA/BubCert is not X.509 composite PKI.
- **Falcon dependency.** FALCON01 mutation is killed in the public
  r12 gate image, which builds liboqs 0.17.0 from the commit
  pinned in `Dockerfile` (`ARG LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`). In an image without liboqs the same mutant is reported unproven, not
  killed. An auditor should test the Falcon optional path directly.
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
r12 gate image pins cryptography 51.0.1, cbor2 6.3.0, pytest 9.2.0, build
1.6.1, setuptools 80.9.0, wheel 0.47.0, python-pkcs11 0.10.1, liboqs-python
0.17.0 and liboqs 0.17.0 (commit
`53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`, pinned in `Dockerfile`). From a
clean checkout of the r12 release commit on `main`:

    cid=$(docker build -q --build-arg SOURCE_DATE_EPOCH=1767225600 .)
    docker run --rm "$cid" sh scripts/gate.sh

Expected headline: `GATE PASS`, `GATE_EXIT=0`, 1,480 passed and 12 skipped,
67/67 public mutants killed, 14 mutation batteries gated, demo 174/174,
conformance 86/86, KAT PASS with the unreachable counts above. The gate rebuilds
the wheel and prints `WHEEL_SHA256`; compare it with the final record, or pass
`EXPECTED_WHEEL_SHA256=<sha>` to make the gate fail on a mismatch.

To test the published wheel directly:

    pip install https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v1.0.0/algovoi_bubble-1.0.0-py3-none-any.whl
    python -c "import bubble_sign; print('ok')"
    python -m bubble_demo

Live software-token work can use a clean-room Linux host with SoftHSM2 2.6.x
or the pinned software token. Test-token PINs are issued for the engagement
and never committed. No production systems are in scope.

## 6. What a good engagement looks like

- A named lead, a fixed scope from section 2, a fixed window and a written
  verdict tied to the wheel sha256 recorded in the final evidence file and on the release page.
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
4. Whether the scope is the full v1.0.0 release (recommended) or a narrower
   cryptographic and custody slice first.

No firm, group or individual has been approached. This brief is the scope
statement for an RFQ once the owner makes these choices.
