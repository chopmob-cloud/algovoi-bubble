# Bubble Framework Charter

Version 0.3 (v0.9.0 edition). Status: DRAFT for owner sign-off. This document
grants no capability and authorises no live change. Live wiring remains behind
the server-enforced operator approval gate, unchanged.

This edition of the charter covers the reference implementation shipped in
this repository, including the operational core (sealing, custody, ledger/key
anchoring, epoch storage, lifecycle, signing, pack verification,
canonicalisation, domain separation, limits and gate logging), X448 key
agreement (`x448_agility.py`), the Shamir threshold split (`shamir_split.py`),
the optional authority-key custody ladder (`bubble_custody.py`,
`bubble_hsm_kms.py`), and the additive ERA threshold custody and Perishable
Habitat Quorum overlays (`era_custody.py`, `era_quorum.py`). Production HSM deployment and Stage 4 live wiring are outside the v1.0.0 scope and adopter-owned.

## 0. The sentence an owner would sign

Bubble is a perishable, hybrid post-quantum data-envelope reference framework:
an HKDF-SHA256 era ratchet, habitat-bound AES-256-GCM sealing, ML-KEM-768 and
ML-DSA-65 hybrid signing, migration-window negotiation, intent shredding, a
SCITT statement and receipt adapter, chain-bound era keys, and the operational
sealing/custody/ledger/lifecycle/pack layer, specified here as a reproducible,
conformance-tested and mutation-proven reference pattern that introduces no
new hardness assumption and never collapses into a standard model under a new
name.

## 0.1 Origin and vocabulary

Bubble is described as a biological envelope: an era is the unit of risk, a
habitat is a digest of the chain a seal is bound to, the ratchet lets the key
scheme evolve rather than freeze, and fusion requires a proven shared root.
An earlier formulation — *a bubble is a free mass floating in the breeze, not
bound by mathematics, not bound by the standard model, only bound to those who
have the key* — is origin framing, not a security claim, and is withdrawn:
software cannot make a copied key unreadable (see `ERRATA.md` E1). In this
document the source docstrings write ERA in capitals where the era is named as
the anchor; I3, I4 and I5 keep the limits: fusion never extends a lifetime, only
bubbles with a proven shared root may fuse, and only a shared era requires both
parents' keys.

This section records the origin of the vocabulary. The invariants in §1 and
their checks are the normative content; where analogy and invariant differ, the
invariant text governs.

This edition ships key derivation, era management, algorithm migration, intent
shredding, sign binding, SCITT binding, chain context, the PKI layer and the
operational core (sealing, custody, ledger/key anchoring, epoch storage,
lifecycle, signing, pack verification, canonicalisation, domain separation,
limits and gate logging), X448 key agreement, the Shamir threshold split and the additive ERA threshold
custody and Perishable Habitat Quorum overlays, with their test suite, golden
conformance vectors, NIST CAVP KAT fixtures, mutation harness, and evidence logs. Stage 4 live wiring is outside the v1.0.0 scope and adopter-owned.

## 0.5 Assumptions and non-goals

Assumed: an adversary who stores ciphertext and waits; a network adversary who
can replay, drop, and reorder; device theft with the device's keys; operator
compromise of one shard below the threshold; a future CRQC breaking classical
primitives but not ML-KEM-768 or ML-DSA-65 at their stated categories.

Explicitly NOT covered: a compromised endpoint where the plaintext already
exists; an adversary holding k of n shards plus the passphrase (that is the
owner); a weak or compromised RNG; supply-chain compromise of the crypto
library; any claim that the ratchet makes traffic analysis harder.

## 1. The invariants

The shipped invariants are I1 through I10, published verbatim in
`docs/BUBBLE-INVARIANTS.md`. Each is bound to a failing test that proves the
guard, not merely to a passing happy path.

I1: the era is the unit of risk; a destroyed era is refused by the store and never resurrected by storage or merge. A retained seed can still rederive a legacy derived era key; keys made by `EpochStore.create()` are random and not seed-rederivable; see `docs/ERA-VS-KEYS.md`.
I2: the store exposes only retained eras; the legacy derivation model still lets a retained root seed or an earlier era key derive later eras, so it has no one-era bound; `EpochStore.create()` keys are independent and not derivable from them.
I3: fusion never extends a lifetime.
I4: fusion requires a proven key relationship.
I5: a shared era needs both parents' keys.
I6: the envelope evolves; it is not a fixed algorithm.
I7: evidence, not confidence.
I8: do not collapse bubble into the standard model.
I9: destruction is deliberate, quorum-gated, and never automated by a single signal.
I10: a host without the primitive refuses; it does not pass quietly.

## 2. Measured state

Every figure below is read from a committed log or a live run against this
tree. Nothing is typed from memory.

| measure | result | source |
|---|---|---|
| test suite | 1480 passed, 12 skipped, 150 subtests passed (v1.0.0 in-place software custody slice clean room with the F4/F5 provenance test; r12 log records 1479 before it; 1378 passed in v0.9.1) | `evidence/cleanroom-v1.0.0-20261222-f4f5.txt`, `evidence/cleanroom-v1.0.0-20261222-r12.txt` |
| v0.9.1 red-team patch | journal atomic snapshot and torn-tail recovery; journal epoch metadata rollback refusal; I9 winner runtime cross-check; pre-verification refusal of oversized (count or bytes), duplicate, unregistered and short requests; key-role and Windows concurrency tests | `tests/test_era_quorum.py`, `docs/ERA-THRESHOLD-CUSTODY.md` |
| v1.0.0 final public build | HMAC-SHA256 chained journal v2 records with a domain-separated MAC, a MAC-authenticated legacy migration checkpoint and an anchored legacy prefix; KeyRef/CustodyPolicy/CustodyStatement; allowlisted external plugin API v1 with provenance pin, open-time sign/verify probe and TCK; local broker protocol v1; packaged author kit and template; 56 py files; software custody slice (`era_share_vault.py`, `era_custody_topology.py`, `era_action_policy.py`, `era_pending_intent.py`) with 59 tests and 33 mutants; 34 quorum tests and 40/40 quorum mutants | `src/era_quorum.py`, `src/bubble_custody_plugins.py`, `src/bubble_custody_broker.py`, `src/bubble_author_kit/`, `src/era_share_vault.py`, `src/era_custody_topology.py`, `src/era_action_policy.py`, `src/era_pending_intent.py`, `tests/test_bubble_custody_plugins.py`, `tests/test_bubble_custody_broker.py`, `tests/test_era_share_vault.py`, `tests/test_era_custody_topology.py`, `tests/test_era_action_policy.py`, `tests/test_era_pending_intent.py`, `tools/era_quorum_mutation_check.py`, `tools/era_share_vault_mutation_check.py`, `tools/era_action_policy_mutation_check.py`, `docs/CUSTODY-PLUGIN-API.md`, `docs/CUSTODY-MITIGATION.md` |
| conformance vectors | 86/86, 11 families | CI and clean room, `tests/test_bubble_conform.py` |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | 7 families, documented unreachable cases | CI and clean room |
| mutation harness | 67 single-point mutants; 67 killed in the clean-room gate image (liboqs 0.17.0 built in), GitHub CI without liboqs leaves FALCON01 unproven, never counted as killed or a pass; private-core mutation 84/84 killed; plus 41 PKI mutants (41/41 killed), 47 merge-gate mutants (47/47 killed), 7 CRL-fetch (7/7), 8 CRL (8/8), 17 custody (17/17), 6 root-custody (6/6), 14 composite-authority (14/14),  18 KEM-binding (18/18), 7 era-custody (7/7), 40 era-quorum (40/40), 17 era-share-vault/topology (17/17) and 16 era-action-policy/pending-intent (16/16) mutants in v1.0.0 (30/30 in v0.9.1) (22 in v0.9.0) | `mutation_harness.py`, `tools/private_core_mutation_check.py`, `tools/pki_mutation_check.py`, `tools/merge_gate_mutation_check.py`, `tools/crl_fetch_mutation_check.py`, `tools/crl_mutation_check.py`, `tools/custody_mutation_check.py`, `tools/root_custody_mutation_check.py`, `tools/authority_mutation_check.py`, `conformance/kem_mutation_check.py`, `tools/era_custody_mutation_check.py`, `tools/era_quorum_mutation_check.py`, `tools/era_share_vault_mutation_check.py`, `tools/era_action_policy_mutation_check.py` |
| rotation (one ratchet step) | 3.239 us | `evidence/bench-era-vs-key-20261208.json` |
| era shred | 0.1042 ms, stored copy removed and open refused via tombstone; not irreversible for a legacy derived key against a retained seed or copied material; `EpochStore.create()` keys are random and not seed-rederivable | same |
| rotation | O(1), 533.3x faster than re-encrypting 1000 stored blobs | same |
| cross-chain binding | 13340/13340 foreign opens refused (116 x 115 matrix) | same |
| security validation | 2026-12-15 fresh-container gate: 725 tests + 50 subtests, six mutation batteries all caught, WAF red-team 26/26 sound; PKI red-team 46/46 sound; fault injection 0 allowed / 0 unexpected; liboqs-host FALCON01 killed (42/42) | `evidence/cleanroom-public-20261215.txt`, `evidence/pki-redteam-20261215.txt`, `evidence/pki-sidechannel-fault-20261215.txt`, `evidence/cleanroom-liboqs-20261215.txt`, `docs/SECURITY-VALIDATION.md` |
| security validation (v0.5.0 release) | 2026-12-17 fresh-container gate: 1178 passed, 4 skipped, 131 subtests; conformance 86/86; demo 174/174 twice; KAT passed with documented unreachable cases; public mutation 43 (42 killed + 1 unproven FALCON01, liboqs absent); private-core mutation 81/81; PKI mutation 39/39; CRL 6/6; CRL fetch 7/7; root custody 6/6; composite authority 14/14; KEM binding 18/18; merge gate 47/47; PKI red-team 46/46; fault injection 0 allowed / 0 unexpected; wheel build/install/import passed | `evidence/cleanroom-v0.5.0-20261217.txt` |
| audit-remediation re-gate (historical) | 2026-12-15 clean-room: 771 passed + 54 subtests, conformance 86/86, demo 174/174, KAT 7 families (0 failed), mutation 41 killed + 1 unproven, batteries 39/39 PKI, 6/6 CRL, 7/7 CRL fetch, 6/6 root custody, 14/14 composite authority, 18/18 KEM binding, 47/47 merge gate, PKI red-team 46/46, fault 0 allowed / 0 unexpected | `evidence/cleanroom-remediation-20261215.txt` |
| migration-window re-gate (historical) | 2026-12-16 clean-room: 773 passed + 54 subtests, conformance 86/86, demo 174/174, KAT 7 families (0 failed), mutation 42 killed + 1 unproven, batteries 39/39 PKI, 6/6 CRL, 7/7 CRL fetch, 6/6 root custody, 14/14 composite authority, 18/18 KEM binding, 47/47 merge gate, PKI red-team 46/46, fault 0 allowed / 0 unexpected | `evidence/cleanroom-migration-window-20261216.txt` |

## 3. Boundary

No live wiring. Stage 4 issuance is outside the v1.0.0 scope and adopter-owned. No destructive
capability is granted by this edition. Licensed Apache-2.0.

The threat model for this edition is `docs/BUBBLE-THREAT-MODEL.md`: the
adversary model, the non-goals, and the attack-to-guard map.

The figures quoted here are measurements taken on this published
implementation. Each is attributable to a raw log committed under `evidence/`
or to a reproducible command, and a reader can check that the figure matches
the log.
