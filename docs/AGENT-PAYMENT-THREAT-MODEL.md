# Agent-payment threat model for Bubble v1.0.0

Scope: this note maps the shipped Bubble v1.0.0 controls to the threats that
matter when Brain/agent payments use Bubble seals, PKI objects and quorum
authority. It is a reference-implementation threat model, not a certification
or a claim of production payment-rail readiness.

## Assets and trust boundaries

- **Payment mandate or authorization object:** the seal or signed record that
  authorises an agent action. Its era key, habitat binding and policy class
  are the primary protection target.
- **Root seed and share material:** the threshold root can rederive legacy derived era keys; `EpochStore.create()` keys are random and not seed-derivable;
  the retained-seed boundary is disclosed in `docs/ERA-VS-KEYS.md` and
  `docs/ERA-THRESHOLD-CUSTODY.md`.
- **Quorum verifiers and their live breaths:** independent verifiers that
  certify a proposed action for a bounded freshness window.
- **Issuance and revocation path:** `BubbleCA`/`BubCert`, CRLs and CRL fetch.
- **Off-chain host and operator controls:** Python processes, files, clocks,
  journals and any HSM/KMS adapter. Host compromise is outside most software
  guarantees.

## Threats, shipped controls and limits

| Threat | Shipped control | What remains open or deployment-owned |
|---|---|---|
| **Harvest-now-decrypt-later (HNDL)** against long-lived payment objects | Hybrid ML-DSA-65 + Ed25519 signatures with AND verification; ML-KEM-768 envelopes and hybrid X448 + ML-KEM-768 agreement; AES-256-GCM; HKDF-SHA256 era ratchet | Hybrid confidentiality protects the envelope payload, not metadata or endpoints. `secp256k1/ECDSA` is a chain-specific classical suite, not a PQ-authoritative path. A retained root seed can rederive legacy derived era keys; keys made by `EpochStore.create()` are random and not seed-rederivable. |
| **Cross-era replay or old-era reuse** | Era-bounded keys and habitat binding; seals carry era and suite context; era store refuses a destroyed era and reloads its index under a lock (`epoch_store.py`) | A restored old era file is refused by the current store, but a rollback of both journal and anchor to an old matching pair is not detected (R2). An external checkpoint is required. |
| **Double-spend or repeated authorisation** | Pending certificates and the append-only HMAC-chained journal (`era_action_policy.py`, `era_pending_intent.py`); policy thresholds and veto windows for drift and routine rotation; destruction stays on the unchanged I9 path | The layer does not provide chain consensus or a ledger. The caller must bind the payment's unique identifier and enforce single use. Journal rollback and caller-clock trust remain deployment responsibilities. |
| **Quorum equivocation or split-brain** | Breaths bind suite, era, habitat, chain epoch, expiry, purpose, custody domain, key lineage and counter; strict field validation; atomic-snapshot journal with HMAC-SHA256 v2 records; membership drift only at the next era | Coerced live verifiers can pass within one freshness window if they control every channel; the quorum's coerced-verifier bound is a disclosed threshold limit (see `docs/ERA-THRESHOLD-CUSTODY.md`). There is no BFT consensus guarantee and no external settlement of competing authorizations. |
| **Coerced verifiers or coercion of the operator** | Per-class thresholds, fresh nonce, pending window and veto; `era_custody_topology` refuses declared-topology separation failures; veto is never available for destruction | The veto is software policy, not a hardware trust anchor. An operator key compromise or a host that can rewrite both journal and anchor is outside the guarantee. |
| **Key substitution, algorithm confusion or downgrade** | Suite and key-role pinning; hybrid AND verification; explicit length and small-order checks; fail-closed provider selection; `era_verify` cross-verifier front door | No side-channel or constant-time claim is made for Python reference code. `secp256k1/ECDSA` and ECDSA P-256 are classical compatibility/HSM profiles and must not be treated as PQ authority. |
| **Shred failure or root reconstruction** | Shamir k-of-n split with commitments; `RootCustody` best-effort wipe and closed-state refusal; retained-seed and k-collusion limits are documented | Shamir split is not threshold signing: reconstruction puts the whole root in one process. A retained root seed can rederive a legacy derived era key (`EpochStore.create()` keys are not seed-rederivable), and a compromised reconstruction host is outside the guarantee. |
| **PKI issuance or revocation abuse** | Hybrid-signed certificates and CRLs; duplicate-issuance guard (F15); shredded-suite guard (F22); transparency backend requirement for a production CA; CRL fetch checks | `BubbleCA` is a custom reference certificate format, not X.509 composite PKI. Stage 4 live issuance and live wiring are outside the v1.0.0 scope and adopter-owned. No hardware HSM or production KMS was tested in the v1.0.0 evidence. |
| **Software-token or broker compromise** | Key references, custody policy and statements; allowlisted plugin API with provenance pinning and open-time probe; local test broker checks key identity, algorithm and message digest | The caller-held journal MAC key, host memory, debugger/root access, swap and VM snapshots are outside software custody. Software custody is not hardware custody. |
| **Supply-chain and evidence overclaim** | Clean-room gate, pinned toolchain, pinned wheel build with recorded size and sha256, public conformance runner, mutation batteries and an internal adversarial review | There is no named independent third-party audit or production adoption. NIST CAVP KAT fixtures are library self-tests, not CAVP validation or CMVP certification. X448 + ML-KEM-768 is a separate research profile, not the X25519MLKEM768 hybrid TLS codepoint. |

## Deployment guidance

- Use a production payment rail only with a separate root-of-trust design:
  hardware-backed or threshold signing for the root, protected external
  checkpoint storage, an explicit authority model and a named security review.
- Treat the Python reference modules as a specification and evaluation
  implementation. They are not constant-time, not hardware-rooted, and not a
  substitute for a hardened signer or an audited production CA.
- Keep `secp256k1/ECDSA` and ECDSA P-256 out of the authoritative signing path
  for any PQ-protected payment object; use them only where a chain or legacy
  profile requires a classical signature.
- Do not treat an IETF Independent Submission or this threat model as a standard,
  certification or third-party endorsement.

## Evidence and related limits

- `docs/ERA-THRESHOLD-CUSTODY.md` — threshold custody, quorum limits and
  retained-seed boundaries.
- `docs/CUSTODY-MITIGATION.md` — software custody slice and residual register.
- `docs/PKI-THREAT-MODEL.md` and `docs/HSM-CUSTODY-DESIGN.md` — PKI and custody
  design limits.
- `docs/SECURITY-VALIDATION.md` — clean-room results and assurance terminology.
- `evidence/internal-red-team-w7r3-20261219.md` — internal adversarial review
  summary; not an independent audit.
