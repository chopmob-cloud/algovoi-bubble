# HSM-Backed Custody for Bubble — Design Document

**Status:** design only (research + architecture). No code, no stub, no key
material, no wiring change. Stage 4 live wiring and live issuance are outside the v1.0.0 scope and adopter-owned (Bubble Charter v0.2 §3; `PKI-THREAT-MODEL.md`).

**Target tree:** Bubble v0.5.0 (`C:/algo/algovoi-enterprise-waf/bubble`), which
ships the operational core alongside the PKI layer. The standalone
`C:/algo/algovoi-bubble` checkout lags it.

**Research date:** 2026-12-17. Every external fact cited in §8 was read on that
date; HSM roadmaps move quickly and must be re-checked before implementation.

---

## 0. Executive summary

- **The gap.** `docs/ROOT-KEY-CUSTODY-DESIGN.md` §2 explicitly leaves
  hardware/HSM custody of lineage keys out of scope, and
  `docs/PRIVATE-CORE-INTERFACE.md` says HSM custody is outside the v1.0.0 scope.
  Today every long-lived key is a live `cryptography` object loaded from a
  PKCS#8 PEM file on the app host: the operator key (ML-DSA-87,
  `sats_seal.py`), the CA hybrid key (ML-DSA-65 + Ed25519,
  `bubble_pki.py`), and the composite-authority lineage keys
  (`composite_authority.py`).
- **What an HSM should hold in v1.** Only keys whose operation can actually
  run inside the hardware and whose lifetime is long: the operator ML-DSA-87
  key, the PKI root/intermediate hybrid keys (ML-DSA-65 + Ed25519), and the
  authority lineage keys (ML-DSA-65 + Ed25519). Optionally an HSM KEK can wrap
  the symmetric vault key. Shreddable era keys stay **outside** the HSM in v1.
- **Reality check (17 Dec 2026).** Among hyperscaler HSM services, only AWS
  CloudHSM documents ML-DSA inside the HSM (vendor-defined PKCS#11 mechanisms,
  `hsm2m.medium`, FIPS mode from 1 Sep 2026); ML-KEM is not listed in its
  PKCS#11 mechanisms. AWS KMS offers ML-DSA and ML-KEM in FIPS 140-3 Level 3
  HSMs through its API, not PKCS#11. Thales Luna 7.9+ and Entrust nShield 5
  support ML-DSA and ML-KEM; Azure Cloud HSM / Azure Key Vault Managed HSM
  and GCP Cloud HSM / Cloud EKM document no PQC in HSM at survey date; Azure
  Dedicated HSM is retiring (support to 31 Jul 2028, no new onboardings); GCP
  PQC keys are software-protection-level only.
- **Recommended shape.** A narrow `CustodyBackend` port plus a separate
  **custody broker** process that owns every PKCS#11/KMS session, PIN, policy
  and audit record. Bubble's app process never loads a vendor PKCS#11 C
  library. Threshold root/authority acts continue to use `CompositeAuthority`
  k-of-n, with each lineage in a distinct HSM (ideally across vendors or
  accounts). Certificate issuance uses an offline root and online,
  HSM-backed intermediate CAs.
- **Wire compatibility.** `BubCert`, `SignatureBundle`, manifests, ledgers
  and era formats do not change. HSM handles never enter signed data;
  verifiers stay offline and HSM-independent. HSM custody is evidenced by a
  separate, non-authoritative `CustodyStatement`.
- **Honest limits.** An HSM is a signing oracle, not a policy engine: it signs
  whatever bytes a valid credential asks for, so Bubble's domain separation
  and authority checks stay where they are. HSM backups mean `C_DestroyObject`
  is not a cryptographic-shred claim, so shreddable era keys must not live in
  backed-up HSM storage. HSM-backed keys do not make Bubble's whole stack
  FIPS-validated.

---

## 1. Scope, constraints and invariants

### 1.1 In scope

- Architecture for hardware-backed key custody for Bubble's long-lived keys:
  provider abstraction, key hierarchy, lifecycle, failure semantics, policy,
  audit, threat-model delta, deployment topologies and validation gates.
- PKCS#11 as the primary interface, with honest treatment of cloud KMS/EKM
  APIs that are not PKCS#11.
- Integration seams against the existing modules and without wire changes.

### 1.2 Out of scope

- Implementation, stubs or wiring; live key material; contract negotiations;
  HSM procurement.
- Stage 4 live issuance / live wiring (outside the v1.0.0 scope, adopter-owned).
- HSM-internal threshold signing. Bubble's threshold remains
  `CompositeAuthority`'s k-of-n over distinct lineages.
- Making the HKDF era ratchet or the life seed run inside an HSM; making
  era-key destruction depend on HSM key deletion.
- Any claim of end-to-end FIPS validation for the Bubble Python stack.

### 1.3 Invariants this design must preserve

| Invariant / rule | Consequence for this design |
|---|---|
| **I10 — refuse, never degrade** | A missing HSM mechanism, unavailable backend or failed session raises a custody error. No software-key fallback, no smaller parameter set, no classical-only substitute. Probed at startup and before first use. |
| **P6 / Rule 3 — CSPRNG keys only** | Production keys are generated inside the HSM (or KMS) from its approved TRNG; no seed-derived production keys. Deterministic test keys only in vectors. |
| **F8 — no raw secret bytes in the API** | The new port accepts key references and returns signatures; it never accepts or returns raw private-key bytes. |
| **F11 — transparency backend required for production CA** | HSM custody does not change issuance recording; `BubbleCA` still requires a transparency backend unless `sandbox=True`. |
| **I1 / I9 — a shredded era never returns; destruction is deliberate and quorum-gated** | Era shredding stays in `EpochStore`/`shred_intent`/`destroy_order`. HSM destruction must not be used as, or claimed to be, era shredding. |
| **Distinct keys, not labels** | Lineage uniqueness and threshold counting stay in `CompositeAuthority`; HSM key objects are one key per role, one role per key. |
| **No new crypto surface** | No new primitive, context string, KDF or signature scheme. HSM only performs operations that `cryptography` already verifies today. |
| **Verification is offline** | `verify_chain`, `verify_manifest`, ledger resolution and CRL/SCITT verification must not call an HSM. |

---

## 2. What Bubble actually needs an HSM to do

### 2.1 Key inventory in the v0.5.0 tree

| Key / role | Code today | Algorithm / parameter set | Operation Bubble performs | Bytes handed to the key | Proposed custody |
|---|---|---|---|---|---|
| **Operator signing key** | `sats_seal.write_keypair`, `load_priv_bytes`, `load_priv`; `bubble_sign.load_operator_key`; `sats_domain.sign` | **ML-DSA-87** (PKCS#8 PEM, unencrypted, 0600 outside tree) | Signs domain-framed manifests, roots, blocks and nonces (`MAGIC \|\| len \|\| tag \|\| canonical`) | Arbitrary framed bytes; a manifest can exceed 4 KB; `priv_key.sign(data)` | **Tier 0 HSM**: one HSM key per active operator root. Rotation via `ledger_key.resolve` candidate list + dual-signed handover (C14 precedent). |
| **PKI CA hybrid key** (root and intermediates) | `bubble_pki.BubbleCA.__init__`, `self_sign`, `issue`, `_sign` → `sign_binding.bundle_for` | **ML-DSA-65 + Ed25519** | AND-signature over `_message = context_string(suite_id, era) \|\| sha256(payload)` | ~50–120 bytes. Pure ML-DSA with empty FIPS 204 context; pure Ed25519. | **Tier 0 HSM**: offline root in a dedicated HSM; online issuing intermediates in HSM(s). Optional quorum-gated issuance. |
| **Authority lineage keys** | `composite_authority.Lineage`, `AuthorityProof`; `root_custody.approve_rotation` | Per lineage **ML-DSA-65 + Ed25519** | AND-signature over the authority challenge (`suite_id="bubble-authority-v1"`, current era) | Challenge bytes (short) | **Tier 0 HSM**: one lineage per HSM/account/vendor; k-of-n (e.g. 2-of-3). |
| **CRL issuer key** | `bubble_crl` (issuer-signed CRLs) | Issuer's hybrid CA key | CRL signature | CRL TBS | Same HSM key as the issuing CA. |
| **ML-KEM-768 decapsulation keys** | `kem_binding.encapsulate`, `decapsulate` | **ML-KEM-768** | Decapsulate ciphertext to shared secret | Ciphertext (1088 B) | **Not in HSM in v1.** No surveyed hyperscaler PKCS#11 service lists ML-KEM; Luna 7.9+/nShield 5 capability-gated later. Keep era keys out of HSM backups. |
| **Vault key** (`epoch_store`) | `EpochStore.put/get(..., vault_key)` | AES-256-GCM key (32 B) | Encrypts era keys at rest in the era store | n/a | **Optional Tier 1**: an HSM KEK wraps/unwraps the vault key, or HSM AES-GCM performs `put`/`get`. Default v1: existing file/OS custody. |
| **Life seed / ratchet** | `bubble_life.ratchet`, `key_at`, `seal`, `open_` | HKDF-SHA256 seed → AES-256-GCM | Derives per-epoch key and seals/opens | n/a | **Out of HSM scope in v1.** Deriving in the HSM then exporting would be key release, not key use; host-side `seal`/`open` remains the implementation. |
| **Era keys** | `era_kdf.derive_era_key`, `EpochStore` | HKDF-SHA256 era keys | Derive / store / destroy per era | n/a | **Not HSM.** Must remain shreddable (I1/I9); see §4.12. |
| **Chain-signing keys** (optional) | `scitt_binding` (ES256 / EdDSA), `suite_providers` (secp256k1 ECDSA) | P-256, secp256k1, Ed25519 | Optional transaction / SCITT signatures | Chain-specific | Separate, optional chain-signer profile; capability-gated; never mixed with root roles. |

### 2.2 Signature semantics that constrain HSM choice

1. **ML-DSA-65 in PKI/authority is pure ML-DSA with an empty FIPS 204 context.**
   `sign_binding._message` is `"bubble-sig-v1|suite|era=N" || sha256(payload)`.
   The suite/era binding lives inside the message, not in the ML-DSA context
   field. The HSM equivalent of the standard mechanism is `CKM_ML_DSA` with
   `CK_SIGN_ADDITIONAL_CONTEXT` carrying an empty context (hedged or
   deterministic is not pinned). Using HashML-DSA/prehash, or a non-empty FIPS
   context, produces signatures the existing verifier rejects.
2. **Operator signing is pure ML-DSA-87 over the framed bytes**, and those
   bytes can be larger than 4 KB. AWS KMS supports `RAW` messages up to 4 KB
   and `EXTERNAL_MU` for larger messages, and states the externally computed
   μ signature equals the RAW signature for the same message and key. Any
   external-μ path must be proven byte-equivalent through Bubble's verifier
   and NIST KATs before it is admitted; otherwise the backend must refuse the
   oversized message.
3. **Ed25519 must be pure RFC 8032** — no prehash, no context. Ed25519ph or
   DER-style ECDSA encodings fail `sign_binding.verify`.
4. **Key handles, labels, slot IDs and serial numbers never enter signed data
   or wire formats.** `BubCert` keeps carrying raw `dsa_pk`, `ed_pk` and
   optional `kem_pk`; HSM identity is out-of-band custody evidence only.
5. **ML-DSA is randomized/hedged.** Never assert deterministic signatures
   across retries or backends, and never force
   `CKH_DETERMINISTIC_REQUIRED`.

### 2.3 What must not change

- `BubCert.encode` / `cert_digest`, `_tbs_map`, `sign_binding.context_string`
  and `_message`, `era_kdf` fields, `CompositeAuthority` threshold and verify
  logic, `root_custody.propose_rotation` framing, ledger/manifest formats, and
  `verify_chain`'s independence from any network or HSM.
- No new mandatory dependency in `pyproject.toml` (currently
  `cryptography>=50`, `cbor2>=5`). HSM support is an optional extra; with the
  broker design, the core package needs no PKCS#11 binding at all.
- The package is a flat `py-modules` layout: any new `src/` module must be
  added to `[tool.setuptools].py-modules` or the wheel omits it.

---

## 3. Research findings

### 3.1 PKCS#11 as the interface

PKCS#11 ("Cryptoki") is the OASIS C API for cryptographic tokens: load a
vendor shared library, open a slot/token, open a session, log in, find or
create objects by attributes, then invoke mechanisms. The essential model and
hazards:

- **Versions and post-quantum support.** PKCS#11 v3.2 was approved as an OASIS
  Standard on 3 June 2026. It defines ML-DSA and ML-KEM key types, key-pair
  generation and signature/encapsulation mechanisms, adds
  `C_EncapsulateKey` / `C_DecapsulateKey`, and also covers SLH-DSA, Hash-ML-DSA
  and XMSS (LMS/HSS arrived in v3.1). ML-DSA uses `CKM_ML_DSA_KEY_PAIR_GEN`,
  `CKM_ML_DSA` and `CKM_HASH_ML_DSA_*`, with `CK_SIGN_ADDITIONAL_CONTEXT`
  (hedge variant plus NIST context string). ML-KEM adds encapsulate/decapsulate
  key functions and (optional) `CKA_SEED` for seed-based key backup. The
  PKCS#11 technical committee took the position that v3.2 will not expose
  external-μ signing; vendors have shipped their own mechanisms instead (e.g.
  AWS CloudHSM's `CKM_CLOUDHSM_EXT_MU_ML_DSA`).
- **Vendor reality beats the version number.** Many HSM vendors shipped
  ML-DSA/ML-KEM while v3.2 was a draft, using vendor-defined constants and
  headers. AWS CloudHSM's PKCS#11 library is compliant with **v2.40** yet adds
  vendor-defined ML-DSA mechanisms
  (`CKM_CLOUDHSM_ML_DSA_KEY_PAIR_GEN`, `CKM_CLOUDHSM_ML_DSA`,
  `CKM_CLOUDHSM_EXT_MU_ML_DSA`) and `CKA_CLOUDHSM_PARAMETER_SET`
  (ML-DSA-44/65/87). Portability therefore requires runtime capability probing
  and per-vendor adapters, not a version check.
- **Security lives in attributes.** `CKA_SENSITIVE`, `CKA_EXTRACTABLE`,
  `CKA_NEVER_EXTRACTABLE`, `CKA_MODIFIABLE`, `CKA_SIGN`/`CKA_VERIFY`,
  `CKA_DECRYPT`/`CKA_ENCRYPT`, `CKA_WRAP`/`CKA_UNWRAP`, `CKA_TRUSTED`,
  `CKA_WRAP_WITH_TRUSTED`, and wrap/unwrap templates decide what a key can do.
  Research presented at ACM CCS 2010 found 9 of 17 commercial tokens
  vulnerable to API-level attacks, mostly wrong attribute policy (a key
  permitted to both wrap and decrypt could be used to recover an
  "extractable=false" key). Docker/CloudHSM documentation shows the same
  pattern today: **AWS CloudHSM keys are extractable by default**; non-
  extractable is a choice, and trusted wrapping restricts wrap targets.
- **Credential handling.** Login is by PIN (CloudHSM's PKCS#11 PIN format is
  `<crypto-user>:<password>`); the application should run as a per-role crypto
  user (CU), never the security officer. PINs must not be in argv, logs or
  source. Failed logins can lock out a CU — an availability risk the broker
  must absorb without a retry storm.
- **Process hazards.** `C_Initialize` is process-global for a loaded module;
  sessions and thread-safety are the library's contract; forking after
  initialization is unsafe; `C_Finalize` tears down module state. Loading two
  vendors' PKCS#11 libraries in one process is a common source of conflicts.
  This is the main reason for the broker recommendation in §4.6.
- **Object lookup.** `CKA_LABEL` is not unique and can be changed; use an
  implementation-unique `CKA_ID` plus a byte-exact public-key comparison, and
  treat the CK_OBJECT_HANDLE as session-scoped. RFC 7512 `pkcs11:` URIs are a
  reasonable configuration notation for token/slot/object identity, not a
  secret store.
- **Test tokens are not evidence.** SoftHSM is useful for CI and for
  exercising code paths, but it is a software token; passing against it does
  not establish that a production HSM enforces attributes, FIPS behaviour or
  mechanism semantics.
- **Software-token validation matrix (2026-12-18).** Four independent PKCS#11
  software implementations were exercised against the v0.8.3 provider:
  standard SoftHSM2 2.6.1, softhsm2pqc 0.1.6, Kryoptic 1.5.5 and NSS softoken
  3.135.0. SoftHSM2, softhsm2pqc and Kryoptic pass the live suite; NSS passes
  ECDSA and ML-DSA-65 but its Ed25519 `C_Sign` is broken (NSS bug 2075850) and
  Bubble fails closed. Details and commands:
  `evidence/software-token-validation-20261218.md`.

### 3.2 Cloud HSM and external-key services (surveyed 17 Dec 2026)

| Service | Tenancy / control | Interface | Validation | PQC in HSM at survey date | Relevance to Bubble |
|---|---|---|---|---|---|
| **AWS CloudHSM** (`hsm2m.medium`) | Single-tenant, in your VPC via ENIs; cluster 1–28 HSMs; customer manages CUs/keys | PKCS#11 (v2.40 + vendor ML-DSA), JCE, OpenSSL, CNG/KSP; Client SDK 5 | FIPS 140-3 L3 (`hsm2m.medium`); `hsm1.medium` is FIPS 140-2 L3 and no new clusters | **ML-DSA-44/65/87** generation, pure and external-μ signing; **available in FIPS mode on `hsm2m.medium` from 1 Sep 2026**. ML-KEM not listed in PKCS#11 mechanisms. Ed25519 supported. | **Primary candidate** for HSM-held ML-DSA-65/87 + Ed25519. PKCS#11 adapter plus vendor profile. |
| **AWS KMS** (not an HSM cluster; HSM-backed keys) | Managed, multi-tenant HSMs; API and IAM/key policies | REST/API, SDKs; no PKCS#11 | FIPS 140-3 L3 HSMs | **ML-DSA-44/65/87**, **ML-KEM-512/768/1024** (Encapsulate/Decapsulate), Ed25519 (`ECC_NIST_EDWARDS25519`), plus RSA/ECC | Secondary API backend: RAW ML-DSA ≤ 4 KB else EXTERNAL_MU; only surveyed cloud API with ML-KEM decapsulation. Not PKCS#11-portable. |
| **Azure Dedicated HSM** | Single-tenant Thales Luna 7 A790 attached to your VNet | PKCS#11, JCE, CNG, OpenSSL | FIPS 140-2 L3 (documented firmware 7.0.3) | Not targeted — **service is being retired**: full support to **31 Jul 2028**, no new onboardings. Successors are Azure Cloud HSM / Managed HSM. | **Do not design to.** |
| **Azure Cloud HSM** | Single-tenant, 3-HSM cluster, private endpoint; customer admin; Marvell LiquidSecurity hardware | PKCS#11, JCE, OpenSSL; client daemon | FIPS 140-3 L3 | **No PQC algorithms documented** in the overview/FAQ at survey date. | Classical-only backend; cannot alone satisfy a hybrid PQC lineage. |
| **Azure Key Vault Managed HSM / Key Vault** | Managed; REST control plane | REST/Azure SDKs; not direct PKCS#11 HSM control | FIPS-validated HSMs (service-scoped) | Key-type documentation lists RSA/EC/AES only; no PQC documented (third-party tracker dated 3 Dec 2026 agrees). | Not a candidate for PQC custody today. |
| **GCP Cloud HSM / Cloud KMS** | Multi-tenant Cloud HSM behind Cloud KMS; Single-tenant Cloud HSM option | Cloud KMS API (gRPC/REST); a PKCS#11 library/provider for Cloud KMS exists, but it is a client shim, not direct HSM sessions | FIPS-validated HSMs behind Cloud KMS; check certificate | **PQC algorithms (ML-DSA-44/65/87, SLH-DSA, ML-KEM-768/1024, X-Wing) are listed for the software protection level only**; no PQC at HSM, single-tenant HSM or External levels (survey 3–4 Dec 2026). | Not a candidate for hardware-backed PQC today. |
| **GCP Cloud EKM** | External keys in a partner EKM; key material never enters Google | Google-side EKM connection; Google calls the partner's EKM (gRPC; internet or VPC); key reference is a key URI/path | Depends on external HSM; Cloud KMS-side validation separate | No PQC algorithm at the External protection level; asymmetric signing limited to a subset of Cloud KMS algorithms, algorithm immutable, signed on the data field. | Not qualifying for hybrid PQC lineages. Partner-side PQC may exist but is outside what Cloud KMS documents; don't claim it. |
| **Thales Luna Network HSM (self-managed / Luna Cloud HSM)** | Your appliance/partition; PKCS#11 etc. | PKCS#11, JCE, CNG/KSP, OpenSSL | Luna 7 firmware validations (check specific cert) | **ML-DSA and ML-KEM from Luna HSM firmware 7.9.0**, with clone/backup/HA support. | Primary multi-vendor / on-prem candidate; covers ML-KEM too. |
| **Entrust nShield 5** | Your appliance / nShield as a Service | PKCS#11 etc. | nShield 5 FIPS 140-3; CAVP validation reported for ML-DSA, ML-KEM, SLH-DSA | PQC supported (vendor-reported CAVP). | Alternate multi-vendor/on-prem candidate. |
| **SoftHSM 2** | Software token | PKCS#11 | None (software) | No (unless emulator build). | **Test/CI only**, explicitly labelled sandbox. |

Supporting details that matter to the design:

- **AWS CloudHSM quotas and keys.** Default quotas include 4 clusters and 6
  HSMs per Region (adjustable), 28 HSMs per cluster, 1,024 PKCS#11 sessions
  per application, 900 client connections per cluster, 16,666 total keys per
  `hsm2m.medium` cluster (3,333 asymmetric). Keys are synchronised across the
  cluster; cluster backups are part of normal operation. A cost reference
  from the survey: list price about **$1.60/h per `hsm2m.medium`** (US East),
  i.e. roughly $2.3k/month for a two-HSM HA pair before data transfer.
- **AWS CloudHSM ML-DSA is FIPS-mode gated.** The documentation states ML-DSA
  is available in FIPS mode for `hsm2m.medium` clusters from 1 Sep 2026;
  `hsm1.medium` is legacy. Vendor-defined mechanisms require including
  `cloudhsm_pkcs11_vendor_defs.h` / `pkcs11t.h` when compiling; a Python
  adapter must carry those constants and probe them.
- **Azure path is in transition.** Azure Dedicated HSM (Thales Luna 7) is
  explicitly winding down with no new onboardings; Azure Cloud HSM is the
  successor but uses Marvell LiquidSecurity hardware and documents no PQC.
  Designing to Dedicated HSM today would target a retiring service and a
  firmware generation below the ML-DSA/ML-KEM 7.9 line.
- **GCP PQC is software-only in KMS.** As of 3 Dec 2026 Cloud KMS lists
  ML-DSA/SLH-DSA/ML-KEM only at protection level `SOFTWARE`; no PQC at `HSM`,
  `HSM_SINGLE_TENANT` or `EXTERNAL`. Cloud EKM external signing is limited to
  a subset of algorithms and signs on the data field; key rotation must be
  mirrored on both sides (or coordinated through an EKM connection).
- **Validation nuance.** A FIPS certificate for an HSM model/firmware does
  not automatically mean the PQC mechanism is inside the validated boundary.
  Ask for the certificate and security policy, check the firmware version, and
  prefer FIPS 140-3 over legacy 140-2 certificates (Dedicated HSM's documented
  L3 was 140-2). Bubble itself is Python + `cryptography`, so HSM validation
  covers only the key operation, not the end-to-end product.

### 3.3 How blockchain projects integrate HSMs

| Project / stack | Integration seam | Pattern | Lesson for Bubble |
|---|---|---|---|
| **Hyperledger Fabric** | BCCSP `PKCS11` provider in `core.yaml` / `orderer.yaml` (`Library`, `Pin`, `Label`, `hash`, `security`, `Immutable`, `AltID`) | PKCS#11 loaded in-process by peer/orderer; identity keys in HSM; TLS keys remain file-based; AWS CloudHSM needs `AltID`; Docker images built with `GO_TAGS=pkcs11` | In-process works but couples the app binary/image to a vendor C library and its quirks (`Immutable`, `AltID`). A capability layer and a broker avoid baking those knobs into Bubble. |
| **Bitcoin Core** | `-signer=<cmd>` external signer (HWI, hardware wallets), PSBT, descriptor wallets with `disable_private_keys=true external_signer=true` | Node never holds the key; it builds a PSBT, the external signer signs, node finalises/broadcasts | The external-signer seam is the closest analogue to Bubble's "sign canonical bytes, verify locally". Keep the codec and policy in Bubble, not in the HSM adapter. |
| **Cosmos / Tendermint** | `tmkms` remote signer (YubiHSM 2, Ledger, Fortanix DSM; double-sign detection); Cosmos Ledger Security 2026.1 ships `cosmos/kms` v0.1.0 with native KMS/HSM signing, ML-DSA keys and zero-downtime validator rotation | Dedicated signing service; HSM protects key; signer/chain owns double-sign safety and rotation | A remote signer daemon is the mature pattern. HSM protects only the key; replay and double-sign checks stay outside it. Newer chain-native KMS paths confirm demand for rotation without downtime. |
| **Ethereum** | Web3Signer remote signer (EIP-3030): keys in HashiCorp Vault, Azure Key Vault, AWS KMS/Secrets Manager, GCP Secret Manager; validator clients connect remotely | Remote signing API; signing policy/slashing protection in signer | Documentation warns that some vault paths (Eth2) load keys into memory. "KMS-backed" does not always mean "operation inside HSM" — Bubble must distinguish key storage from key use. |
| **Tezos** | ECAD Labs Signatory remote signer (AWS KMS, Azure Key Vault, GCP KMS, YubiHSM, CloudHSM); Octez remote signer | Protocol-aware signer with policy and metrics | Signatory's maintenance stopped after funding ended (Jan 2026). Keep the Bubble adapter thin and the broker independently testable so no single abandoned daemon becomes a dependency. |
| **Algorand** | Intermezzo: Vault Transit-backed accounts (Ed25519 per user), manager policy signs; transaction-level controls in middleware (spend limits, allowlists, simulation) | Signing service signs bytes, not transactions; policy in front of it | Exact algorithm matters: Algorand needs raw Ed25519 over `TX`-prefixed msgpack, rejecting Ed25519ph/ECDSA/DER. Bubble's pure ML-DSA/Ed25519 requirement is the same class of constraint. |
| **XRPL** | SimpleXRPL `ExternalSignerPort`: consumer supplies only "give me public key" and "sign this digest"; SDK owns XRPL encoding; external connector for KMS/HSM (PKCS#11, CloudHSM) | Narrow two-method port; connector per provider | The port shape Bubble should copy: public-key fetch + sign exact bytes. Transaction/statement encoding never moves into the HSM layer. |
| **Solana** | Keychain backend abstraction (local keypair vs cloud KMS/HSM vs managed signing); production guidance covers separation of duties, least privilege, rotation, transport security, monitoring, audit | Pluggable backend plus operational controls | Backend abstraction is necessary but not sufficient: rotation, access control and monitoring are first-class design surface. |
| **Institutional custodians** (Fireblocks, BitGo, Coinbase) | HSM plus MPC/threshold and policy/approval engines | HSM protects shares/keys; MPC and policy distribute trust | Bubble's equivalent of MPC is `CompositeAuthority` k-of-n over distinct HSM lineages. One HSM is one share; it is not automatically a threshold. |

### 3.4 What this means for Bubble

1. **PKCS#11 is the right port, but only a capability-probed subset.** Bubble
   needs pure ML-DSA-65, pure ML-DSA-87, pure Ed25519 and (optionally)
   ML-KEM-768 decapsulation — nothing else. A small enumerated capability set
   is safer than a general PKCS#11 binding.
2. **Hardware PQC is available today, unevenly.** AWS CloudHSM can hold
   ML-DSA-65/87 and Ed25519 now; Thales Luna 7.9+/Entrust nShield 5 can hold
   ML-DSA and ML-KEM; AWS KMS can hold ML-DSA and ML-KEM via API; Azure and GCP
   native services cannot yet host PQC keys in HSM by their own documentation.
3. **Do not put shreddable era keys in HSM backup.** Cloud HSM HA and backup
   replicate keys by design; that conflicts with Bubble's irreversible era
   destruction.
4. **Threshold across distinct HSM lineages is the Bubble-native answer** to
   single-vendor/firmware trust, using existing `CompositeAuthority` rather
   than inventing HSM-internal threshold signing.
5. **Remote signer/broker beats loading a vendor C library into the app.** All
   surveyed mature blockchain integrations that survive operations use a
   narrow signing service; in-process PKCS#11 is the simpler but more coupled
   pattern.

---

## 4. Architecture

### 4.1 Design principles

1. **Key use, not key storage.** HSM custody means the private key never leaves
   the HSM and the signature operation runs there. A key encrypted at rest in
   a cloud service and fetched into the process is not HSM custody.
2. **Refuse, never degrade (I10).** Missing mechanism, wrong parameter set,
   unavailable session, mismatched key: refuse. Never fall back to software,
   never lower ML-DSA-65 to ML-DSA-44, never emit a classical-only bundle.
3. **One key, one role.** No key reuse across roles, algorithms, habitats or
   eras. Lineage/key uniqueness remains enforced at the Bubble layer.
4. **Public keys are the trust anchor; handles are not.** No HSM identifier
   enters a certificate, TBS or ledger.
5. **Threshold over distinct providers.** Root and authority security come
   from `CompositeAuthority` over HSM-borne lineages in separate
   vendors/accounts/regions, not from one HSM.
6. **Honest destruction.** HSM-held keys are long-lived, rotatable keys.
   Shreddable material never goes into backed-up HSM storage.
7. **Policy precedes the oracle.** Enforce typed payloads, domain separation,
   era/habitat and authority checks in Bubble and the broker before an HSM
   signs; the HSM cannot know what a byte string means.
8. **No new crypto.** Every HSM output must verify under the existing
   verifiers with no format change.

### 4.2 Component view

```
┌──────────────────────── Bubble app host (bubble/) ─────────────────────────┐
│  bubble_pki.BubbleCA   composite_authority   root_custody   sats_seal /    │
│  bubble_sign           (existing verification and threshold logic)         │
│          │                                                               │
│          │  SigningHalf / HsmSigner interfaces; pinned KeyRef;            │
│          │  verify-after-sign against public key                          │
│          ▼                                                               │
│  hsm_custody.py  (new, optional, stdlib-only client)                      │
│    KeyRole, Alg, KeyRef, Capabilities, CustodyBackend protocol            │
│    RemoteBrokerBackend  ── Unix socket / mTLS RPC ──┐                     │
│    LoopbackTestBackend (sandbox only)               │                     │
└─────────────────────────────────────────────────────┼─────────────────────┘
                                                      │
                              ┌───────────────────────▼─────────────────────┐
                              │ bubble-custody broker (separate process(es))│
                              │  - owns PINs, sessions, V provider libs     │
                              │  - one process per PKCS#11 module / backend │
                              │  - role+alg+size+rate allowlist; audit log  │
                              │  - optional dual approval for root ops      │
                              │  - never returns private material           │
                              │                                             │
                              │  Pkcs11Backend ── AwsCloudHsmProfile         │
                              │                ├─ ThalesLunaProfile          │
                              │                └─ EntrustNshieldProfile      │
                              │  AwsKmsBackend (API, optional)               │
                              │  GcpEkmBackend (documented as non-qualifying)│
                              └───────────────────────┬─────────────────────┘
                                                      │
              ┌───────────────────────────────────────┴─────────────────────────┐
              │ AWS CloudHSM cluster (2× hsm2m.medium, 2 AZs, ML-DSA + Ed25519)│
              │ Multi-vendor second HSM: Thales Luna 7.9+ / Entrust nShield 5  │
              │ (lineage keys, optional ML-KEM; classical-only Azure Cloud HSM)│
              └────────────────────────────────────────────────────────────────┘
```

### 4.3 Trust zones and key hierarchy

| Tier | What lives there | HSM? | Backup / HA | Rotation | Destruction |
|---|---|---|---|---|---|
| **Tier 0a — PKI root** | Root CA hybrid key (ML-DSA-65 + Ed25519) | Dedicated HSM, offline for ceremony; root key non-exportable, `CKA_EXTRACTABLE=false` | Vendor HSM backup; optionally HSM HA group; backup access separated from app CU | New root via `root_custody` + `CompositeAuthority` approval; old root retained for verification history | Destroy only after all descendants expire; backups are acknowledged copies |
| **Tier 0b — issuing CA** | Intermediate CA hybrid key(s), one per HSM/vendor | Online HSM(s); one key pair per `BubbleCA` | HSM HA cluster; backups | Re-issue intermediate from root; revoke old by CRL | Destroy after CRL/overlap expiry |
| **Tier 0c — authority lineages** | Per-lineage ML-DSA-65 + Ed25519 keys, `k` of `n` | Separate HSM per lineage, ideally ≥2 vendors/accounts/regions | Per-lineage vendor backup; no single location holds `k` | Add/replace lineage via threshold-approved registry update | Destroy after retirement + grace |
| **Tier 0d — operator key** | ML-DSA-87 manifest/ledger signing key | HSM, non-exportable | HSM backup; candidate public keys staged for rotation | New HSM key; dual-signed handover; `ledger_key.resolve` candidate list | Retire old key after handover window |
| **Tier 1 — symmetric roots** (optional) | Vault key (`epoch_store`) wrapped by HSM KEK; possibly life seed | HSM KEK; plaintext exists briefly in host memory unless `put`/`get` itself runs in HSM AES-GCM | HSM backup of KEK; wrapped blob in existing config | Re-wrap under new KEK; era re-encryption not needed if KEK wraps vault key | Destroy wrapped blob + KEK (but backups exist) |
| **Tier 2 — eras** | Era keys, per-epoch keys, ML-KEM session/era keys | **No** (v1) | n/a | `era_kdf` ratchet / `EpochStore` | Existing `shred_intent`/`epoch_store`/`destroy_order` semantics |

**Why the active issuing key is one hybrid pair.** `BubbleCA` signs a
certificate with one ML-DSA-65 key and one Ed25519 key. `CompositeAuthority`
thresholds *authority acts* (rotation), not every certificate signature.
Hardware redundancy for issuance comes from running multiple `BubbleCA`
intermediates, each with its own HSM key and root-signed certificate; the
verifier already accepts any chain terminating at the root. If issuance itself
must be quorum-gated, add an optional pre-sign `CompositeAuthority` approval
over the TBS; the CA signature remains one HSM key.

**Root and lineage separation.** The root CA key and the rotation-authority
lineage keys are different keys in different HSMs. Authorisation to rotate is
k-of-n; the actual new-root self-signature is made by the new root key. A
compromise of one HSM yields at most one lineage vote or one key, not both
authority and root.

### 4.4 Provider abstraction and capability model

Proposed module: `hsm_custody.py` (name is a proposal; design only). It holds
**no cryptographic logic** and imports no vendor library at module import.
Types:

- `Alg` enum: `ML_DSA_65`, `ML_DSA_87`, `ED25519`, `ML_KEM_768`,
  `P256_ES256`, `SECP256K1_ECDSA`.
- `KeyRole` enum: `PKI_ROOT_PQC`, `PKI_ROOT_CLASSICAL`, `PKI_ISSUING_PQC`,
  `PKI_ISSUING_CLASSICAL`, `AUTHORITY_PQC`, `AUTHORITY_CLASSICAL`,
  `OPERATOR_MLDSA87`, `VAULT_KEK`, optional chain roles. Role is part of every
  request; backends cannot map a role to a different algorithm.
- `Capability` flags (probed, not assumed): `ML_DSA_65_PURE`,
  `ML_DSA_87_PURE`, `ED25519_PURE`, `ML_KEM_768_DECAPSULATE`, `AES_GCM`,
  `KEY_WRAP`, `KEY_ATTESTATION`, `EXTERNAL_MU_EQUIVALENT` (the last one
  admitted only after KAT proof).
- `BackendInfo`: `backend_id`, kind (`pkcs11` / `kms` / `ekm`), vendor,
  product, firmware, `fips` (standard, level, certificate id, mechanism
  scope), tenancy, region, token/slot or key namespace, cluster id.
- `KeySpec`: role, algorithm, parameter set, label, token/session, usage
  (`sign`, `verify`, `wrap`, `unwrap`), extractable always `False` for
  long-lived keys.
- `KeyRef`: `key_id` (opaque backend reference, e.g. PKCS#11 `CKA_ID` plus
  token label, or KMS key ARN), `role`, `alg`, `parameter_set`, `backend_id`,
  `public_key` (raw bytes), `public_key_sha256`, `attributes` snapshot,
  `origin` (`generated`/`imported`), `created_era`, `attestation_ref`,
  `policy_version`.
- `CustodyBackend` protocol (all operations, no secret export):
  - `info() -> BackendInfo`
  - `capabilities() -> frozenset[Capability]`
  - `generate(spec: KeySpec) -> KeyRef`
  - `public_key(ref: KeyRef) -> bytes`
  - `sign(ref: KeyRef, algorithm: Alg, message: bytes) -> bytes`
  - `decapsulate(ref: KeyRef, ciphertext: bytes) -> bytes` (only with
    `ML_KEM_768_DECAPSULATE`)
  - `wrap(ref: KeyRef, plaintext: bytes) -> bytes` /
    `unwrap(ref: KeyRef, wrapped: bytes) -> bytes` (only for KEK roles)
  - `destroy(ref: KeyRef, scope: DestroyScope) -> DestroyEvidence`
  - `attest(ref: KeyRef) -> Attestation | None`

**Contract rules (each is a future test, not a hope):**

1. **No digest parameter on `sign`.** It takes the exact message bytes that
   today's code passes to `priv_key.sign(...)`. There is no `sign_digest`, no
   pre-hash flag, no context override. The only admitted exception is ML-DSA
   external-μ behind `EXTERNAL_MU_EQUIVALENT`, where the caller passes a
   message and a 64-byte μ computed by a vetted FIPS 204 implementation and
   the adapter is proven to produce signatures identical to raw signing.
2. **Algorithm is explicit and exact.** No "default" algorithm; parameter set
   comes from `KeyRef` and is checked against the capability and against the
   key's public-key length (ML-DSA-65 1952 B, ML-DSA-87 2592 B, Ed25519 32 B,
   ML-KEM-768 1184 B).
3. **Public-key pinning.** Every `public_key()`/`sign()` call compares the
   backend's public key bytes to `KeyRef.public_key`; a mismatch is a
   `CustodyIntegrityError`, not a retry. The caller also pins
   `KeyRef.public_key` in the trust configuration. This defeats label/handle
   collisions and unintended key replacement.
4. **Verify-after-sign.** After every HSM signature, verify it with the public
   key using the matching verifier (`sign_binding.verify` for Ed25519;
   ML-DSA verify for PQC; both halves for hybrid). A mismatch means the HSM
   or adapter produced the wrong algorithm/message; refuse and alert.
5. **Fail-closed errors.** `CustodyUnavailable` (backend down, mechanism
   missing, login failed, session exhausted), `CustodyRefused` (role/algorithm/
   size/policy violation), `CustodyIntegrityError` (key mismatch, bad
   signature). Nothing in the library catches these and retries with a
   software key. Production paths have no `fallback` argument; the only
   software path is an explicit test/sandbox backend.
6. **Messages are bounded.** Each backend advertises `max_message_bytes` per
   algorithm; a larger message is refused unless the proven external-μ path is
   enabled for that backend and algorithm. PKI/authority messages are
   ~50–120 bytes and never approach the limit; operator manifests may.
7. **Startup probe.** Constructing a signing stack probes every required
   capability (at the broker and again at the client from broker metadata)
   and refuses to start if any required algorithm is absent, even if that
   key is not used on the first request.

### 4.5 Backend adapters

#### 4.5.1 Generic PKCS#11 adapter

- Config: module path (or already-loaded library), token label/slot, CU name,
  PIN source (environment/secret file, never argv), optional PKCS#11 URI.
  Module path and token settings are operator-owned broker config; a sign
  request cannot supply them.
- Probe: open slots, find token, enumerate mechanisms with
  `C_GetMechanismInfo`; build `Capabilities`. Map vendor constants into
  canonical `Alg`; unknown mechanisms are ignored unless explicitly mapped.
- Key generation templates (private signing key):
  - `CKA_TOKEN = true`, `CKA_PRIVATE = true`, `CKA_SENSITIVE = true`,
    `CKA_EXTRACTABLE = false`, `CKA_NEVER_EXTRACTABLE = true` where supported,
    `CKA_MODIFIABLE = false` after generation (or admin-only),
    `CKA_SIGN = true`, `CKA_VERIFY = false` on private,
    `CKA_DERIVE = false`, `CKA_WRAP = false`, `CKA_UNWRAP = false`,
    `CKA_DECRYPT = false`, `CKA_ENCRYPT = false`.
  - Restrict `CKA_ALLOWED_MECHANISMS` to the exact mechanism(s) for the role
    where the vendor supports it.
  - Label/ID: `bubble:<role>:<alg>:<habitat-sha256-prefix>:<era>` as label,
    random/unique `CKA_ID`; label is not used for lookup alone.
  - Public key: `CKA_TOKEN = true`, `CKA_VERIFY = true`.
- Never grant wrap/unwrap to signing keys. Wrap/unwrap belongs only to a
  dedicated non-extractable KEK, with `CKA_WRAP_WITH_TRUSTED = true` and
  `CKA_TRUSTED` on wrapping keys where supported. This closes the known
  wrap-and-decrypt attribute attack path.
- Signing: single-part `C_SignInit`/`C_Sign` with the exact mechanism. For
  ML-DSA, standard `CKM_ML_DSA` with empty context on v3.2 tokens, or the
  vendor's pure mechanism (e.g. `CKM_CLOUDHSM_ML_DSA`) on pre-3.2 vendor
  tokens. Reject HashML-DSA and non-empty context. For Ed25519 use the
  vendor's EdDSA mechanism with pure Ed25519 parameters (no prehash/context).
- Session management: serialized per-thread sessions from a bounded pool;
  re-login on session loss only within retry budget; never initialize/fork
  after use; process exit calls `C_Finalize` only in the broker, not shared
  with app code.
- Public-key retrieval: `C_FindObjects` by `CKA_ID`, read `CKA_VALUE`/EC point
  public material, compare against `KeyRef.public_key`.

#### 4.5.2 AWS CloudHSM profile

- Use AWS CloudHSM Client SDK 5 PKCS#11 library (documented compliant with
  PKCS#11 v2.40) plus the vendor header for ML-DSA constants.
- ML-DSA key generation: `CKM_CLOUDHSM_ML_DSA_KEY_PAIR_GEN` with
  `CKA_CLOUDHSM_PARAMETER_SET` = `CKP_CLOUDHSM_ML_DSA_65` or `_87`; signing:
  `CKM_CLOUDHSM_ML_DSA` (pure). `CKM_CLOUDHSM_EXT_MU_ML_DSA` stays disabled
  until the equivalence gate passes. Ed25519 uses the SDK's EdDSA mechanism.
- Login: PIN is `<crypto-user>:<password>`; one CU per role (e.g. separate CUs
  for issuing CA, operator key, lineage key), no security officer in the app.
  Keys are owned/shared per CU; plan CUs so a compromised app role cannot use
  another role's key.
- ML-DSA availability is FIPS-mode-gated on `hsm2m.medium` from 1 Sep 2026;
  record whether the cluster is in FIPS mode and prefer `hsm2m.medium`
  (`hsm1.medium` is legacy and no new clusters).
- **Set `CKA_EXTRACTABLE=false` explicitly**: CloudHSM keys default to
  extractable. Treat the HSM attribute snapshot as part of admission.
- ML-KEM is not in the documented PKCS#11 mechanism list at survey date;
  probe and, when absent, mark `ML_KEM_768_DECAPSULATE` unavailable. Do not use
  an undocumented vendor mechanism.
- Cluster: at least two HSMs in separate AZs for production; keys synchronise
  across the cluster; backups are cluster-level. Up to 1,024 PKCS#11 sessions
  per application and 900 client connections per cluster — the broker is one
  application connection, so session bounds are ample; still cap concurrency
  and pool sessions.
- Cost/scale check before deployment: list ~$1.60/h per `hsm2m.medium` (US
  East, Dec 2026); two HSMs ≈ $2.3k/month plus data transfer.

#### 4.5.3 AWS KMS adapter (optional, non-PKCS#11)

- Supports ML-DSA-44/65/87, ML-KEM-512/768/1024, Ed25519 and classical
  ECC/RSA key specs; keys and operations are in FIPS 140-3 L3 HSMs; access is
  IAM/key policy with CloudTrail.
- ML-DSA `Sign` with `MessageType=RAW` accepts messages up to 4 KB;
  `EXTERNAL_MU` covers larger messages and AWS states equivalence to RAW for
  the same message/key. Operator manifests may exceed 4 KB, so this path
  requires the external-μ gate or a manifest-size bound.
- `GetPublicKey` fetches the public key; `Encapsulate`/`Decapsulate` support
  ML-KEM in KMS. This makes KMS the only surveyed hyperscaler API with
  HSM-backed ML-KEM decapsulation.
- It is not PKCS#11 and not portable; keep it as an explicit backend choice,
  not an automatic fallback for CloudHSM. Check the KMS key spec and, if a
  custom key store is considered, confirm which key types it supports before
  relying on it.
- Key creation fails closed on a post-create read-back failure: the adapter
  clears its label caches, then calls `ScheduleKeyDeletion` with the minimum
  seven-day pending window for the key it just created. If that cleanup call
  also fails, the refusal and warning report the key as orphaned and name the
  cleanup failure; the error is never silently downgraded.

#### 4.5.4 Thales Luna and Entrust nShield profiles

- Luna 7 firmware 7.9.0+ documents ML-DSA and ML-KEM (including clone,
  backup, restore and HA group support); Entrust reports CAVP validation for
  ML-DSA, ML-KEM and SLH-DSA on nShield 5.
- Use the generic PKCS#11 adapter with a vendor profile for parameter-set
  attributes and mechanism names; probe every mechanism at startup. Confirm
  Ed25519 support and the exact FIPS certificate scope with the vendor.
- These are the multi-vendor second lineage and optional ML-KEM candidates,
  on-prem or via Luna Cloud HSM / nShield as a Service.

#### 4.5.5 GCP EKM and other cloud-KMS adapters

- GCP Cloud EKM is not a PKCS#11 HSM custody path for Bubble. It keeps key
  material in a partner EKM, stores a key URI/path in Cloud KMS, and limits
  external asymmetric signing to a subset of Cloud KMS algorithms with the
  algorithm fixed at creation; as of 3–4 Dec 2026 no PQC algorithm is listed at
  the External protection level.
- GCP Cloud HSM looks attractive for price and managed operations but its PQC
  algorithms are software-protection-level only; a `verify_custody_statement`
  must never label such a key "HSM PQC".
- Azure Cloud HSM (Marvell, FIPS 140-3 L3, PKCS#11) can be a classical-only
  backend; Azure Dedicated HSM is retiring; Azure Key Vault/Managed HSM have
  no documented PQC key types. None qualifies for a hybrid PQC lineage today.
- Conclusion: a Bubble deployment hosted on Azure or GCP that requires
  hardware PQC custody must connect (via the broker) to an external/on-prem
  qualified HSM (Luna/nShield or AWS CloudHSM) rather than claim its cloud's
  native HSM meets the requirement.

#### 4.5.6 Test backend

- `LoopbackTestBackend` using SoftHSM 2 or deterministic in-memory fakes,
  selected only with an explicit `sandbox=True` flag. It is refused by the
  production key policy (`custody_policy` contains an allowlist of backend
  kinds/vendors; `softhsm`/`fake` are not in it). CI may run the full suite
  against it, but the test label must remain visible in every result; no
  claim of production HSM behaviour is derived from it.

### 4.6 Custody broker versus in-process PKCS#11

**Recommendation: production uses a custody broker.** The broker is a small
operator-owned service (one process per PKCS#11 module; one module per
vendor), exposing a narrow RPC (`info`, `capabilities`, `public_key`, `sign`,
`decapsulate`, `wrap`, `unwrap`, `destroy`, `attest`). It never returns private
material and never accepts module configuration from requests.

| Concern | In-process PKCS#11 | Broker |
|---|---|---|
| Native library in trusted process | Vendor C library + config/PIN inside app | Native library isolated to broker host |
| Multi-vendor | Multiple modules in one Python process can conflict (global `C_Initialize`, fork/thread rules) | One process/module per vendor; easy multi-vendor |
| Credential handling | App must hold HSM PIN | Broker holds PINs; app holds only broker identity |
| Policy/rate/audit | Must be reimplemented in each app | Central, per role/key, one audit point |
| Language/process | Python ctypes binding to complicated C API | Stdlib Unix socket/mTLS client; app has no PKCS#11 dependency |
| Latency | Lowest (no hop) | One local IPC hop; negligible relative to HSM sign |
| Failure domain | App crash/redeploy takes HSM sessions with it | Broker HA sidecar/daemonset; app retries idempotently |

In-process PKCS#11 is acceptable only for sandbox tests and for an explicitly
accepted single-vendor minimal deployment; even then the same `KeyRef`,
capability and verify-after-sign logic applies. The broker can also expose an
HTTP/mTLS interface for cross-host use, but the default is a local Unix socket
with filesystem permissions plus peer credentials (or mTLS where the OS lacks
them). If Bubble is packaged as a wheel, it ships only `hsm_custody.py` (client
+ protocols); the broker is a deployment artifact, not a package dependency.

### 4.7 Integration seams in Bubble

#### 4.7.1 `sign_binding` and `BubbleCA`

- Add a `SigningHalf` protocol: `public_key_bytes() -> bytes` and
  `sign(message: bytes) -> bytes`. Implement `SoftwareSigningHalf` wrapping
  the existing `MLDSA65PrivateKey` / `Ed25519PrivateKey`, and
  `HsmSigningHalf(KeyRef, CustodyBackend)` that calls `backend.sign` with
  the exact message and algorithm. Raw bytes are still rejected (F8): the
  object must be a signer, not a byte string.
- `sign_binding.bundle_for` keeps its exact message construction and remains
  the only place that knows `context_string`. Add an internal `bundle_from_halves`
  that takes two `SigningHalf`s and produces the same `SignatureBundle`. No
  change to `verify` or `SignatureBundle`.
- `BubbleCA.__init__` replaces the two `isinstance(..., ML*PrivateKey)` checks
  with `SigningHalf` checks (and keeps the `HYBRID_PQC_AVAILABLE` guard for
  local verification support). `_dsa_pub`/`_ed_pub` call
  `public_key_bytes()`; `_sign` calls `bundle_from_halves` with the existing
  TBS and `signed_at` era. `self_sign`/`issue`/`verify_chain` behaviour and
  outputs are unchanged for software signers.
- Key generation: the HSM generates the ML-DSA-65 and Ed25519 keys; the
  adapter reads public keys; `BubbleCA` is constructed from the two
  `HsmSigningHalf`s. No private bytes ever exist on the host.
- `bubble_crl.BubCRL.issue` repeats the same pattern: it currently enforces
  `isinstance(ml_dsa_private_key, MLDSA65PrivateKey)` /
  `(ed25519_private_key, Ed25519PrivateKey)` and calls
  `sign_binding.bundle_for` over the CRL TBS with its own `SIG_SUITE`. It
  takes the same two `SigningHalf`s and `bundle_from_halves`, with no change to
  the CRL TBS, suite string or `verify_issuer`.
- Type-level test parity: existing `test_bubble_pki.py`,
  `test_bubble_crl.py` and the PKI mutation battery must pass unchanged with
  `SoftwareSigningHalf`; new tests cover the HSM adapter contract and are
  counted separately.

#### 4.7.2 `composite_authority` and `root_custody`

- `Lineage` already stores only public key bytes, and `AuthorityProof` only
  signatures. Nothing in verification changes.
- Add a small builder (in `hsm_custody.py` or `root_custody.py`) that, given
  a lineage's two `HsmSigningHalf`s, the challenge, the current era and
  `suite_id=AUTHORITY_SUITE`, produces `AuthorityProof(lineage_id,
  classical_sig, pqc_sig)` using the same `sign_binding` message construction
  as a software lineage. It contains no threshold logic.
- `root_custody.propose_rotation` and `approve_rotation` remain unchanged;
  HSM keys supply the new public keys to the proposal and the proofs to
  `approve_rotation`. `CompositeAuthority.authorize` still counts distinct
  valid lineages and refuses unregistered, duplicate-key and stale-era proofs.
- Recommended production topology: `n=3`, `k=2` lineages in three distinct
  HSMs, no more than one lineage per vendor/account/region where feasible;
  threshold policy configuration is operator-owned, not hardcoded.
- Compromise response: revoke the affected lineage via a threshold-approved
  registry update (or raise `k` if the remaining set cannot be trusted),
  generate a replacement lineage in a new HSM, and rotate the root if the
  compromise could have authorized a rotation. There is no in-place trust
  repair beyond what `CompositeAuthority` already offers.

#### 4.7.3 `sats_seal`, `sats_domain`, `bubble_sign` (operator key)

- Add `HsmMlDsa87Signer` exposing `.sign(data: bytes) -> bytes` and
  `.public_key()` (with `public_bytes_raw()`), backed by an HSM `KeyRef` and
  the verify-after-sign contract. Existing call sites (`sats_domain.sign`,
  `sats_seal` manifest/stage signing, `bubble_sign.sign_manifest`) pass this
  object where they previously passed an `MLDSA87PrivateKey`. The exact framed
  bytes are unchanged.
- `bubble_sign.load_operator_key` chooses the signer from an explicit operator
  configuration (`SATS_CUSTODY=hsm` with a broker key reference) instead of
  `SATS_KEY_PATH`; the existing file-custody path remains the software mode.
  `sats_custody.load_signing_key` and `assert_operator_key` stay as the
  file-mode custody checks. In HSM mode, startup refuses if a PEM private key
  is present at the expected custody path (or if `scan_for_key_material`
  finds one in the tree), so a misconfiguration cannot silently keep using
  the old key.
- `sats_seal.write_keypair` must refuse in HSM mode; generation happens in the
  HSM. `rng_policy`'s "generator fails → refuse" principle applies to the HSM
  RNG: a key-generation failure is `CustodyUnavailable`, never a host-side
  generated replacement.
- `load_pub`/`verify_manifest` still use the public key path; the operator
  public key is pinned in the deployment's trust configuration and can be
  staged as multiple candidates for rotation (`ledger_key.resolve` already
  accepts a candidate list).

#### 4.7.4 `epoch_store` and `bubble_life` (optional Tier 1)

- `EpochStore` stores per-era keys under a symmetric `vault_key`
  (AES-256-GCM with era AAD). Two increasing-assurance options:
  1. **HSM-wrapped vault key (recommended if Tier 1 is adopted).** A
     non-extractable HSM KEK wraps the vault key; the wrapped blob is stored
     where the vault key is kept today. On process start the broker unwraps it
     into locked memory for the operation; the KEK never leaves the HSM.
     This is at-rest protection, not in-use isolation — state that honestly.
  2. **HSM AES-GCM.** The vault key is generated in the HSM and `put`/`get`
     encrypt/decrypt era keys inside the HSM (`CKM_AES_GCM`). This gives in-use
     isolation but makes every era read/write HSM-dependent and couples era
     availability to HSM availability. Not recommended for v1.
- `bubble_life` runs an HKDF-SHA256 ratchet from a seed; deriving inside the
  HSM and exporting epoch keys would be key release, not key use. Keep the
  seed and ratchet outside the HSM in v1. Do not claim hardware isolation for
  life sealing.
- No change to on-disk era format, AAD or `destroy_order` semantics.

#### 4.7.5 Other modules

- `exposure` / `exposure_report`: optionally annotate the custody mode of the
  key(s) protecting an era (`hsm`, `hsm-wrapped`, `software`) so a report can
  distinguish hardware-protected roots from derived era keys. The exposure
  computation itself is unchanged; a custody claim in configuration that does
  not match the backend capability is a configuration error.
- `shred_intent` / `destroy_order`: unchanged. Explicitly prohibit using HSM
  `destroy` as a substitute for era destruction; tests should assert that the
  shred path never calls the custody backend.
- `scitt_binding` / chain suites: optional, separate roles (`CHAIN_SIGNER_*`)
  with their own capability requirements. Never reuse a root/authority/operator
  key for chain signing.

### 4.8 `KeyRef` registry and custody statement

- A deployment keeps a small **public** registry of `KeyRef` entries (JSON or
  config; no secrets), signed by the operator/authority key or protected by
  deployment integrity controls. Each entry pins `public_key` and
  `public_key_sha256`.
- A **`CustodyStatement`** (design only; not part of `BubCert`) records, for a
  role/public key: version; public-key digests (both halves for hybrid); role;
  algorithm and parameter set; backend vendor/product/model/firmware;
  FIPS standard/level/certificate id and mechanism scope; key origin
  (`generated` in HSM, or imported-wrapped); attributes snapshot
  (`token=true`, `private=true`, `sensitive=true`, `extractable=false`,
  `modifiable=false`, sign-only, no wrap/unwrap/derive); label/ID alias;
  generation era/time; attestation reference; policy version; and an
  operator/administrator signature over the statement.
- `verify_custody_statement(statement, public_key)` checks the public-key
  digest match, algorithm/mode (`HSM` vs `software`), forbidden attributes
  (extractable/wrap/decrypt) and statement signature. It is **advisory** and
  **not** an input to `verify_chain` or any trust decision: Bubble's trust
  anchors remain the certificate chain; the statement helps auditors and
  operators detect misconfiguration. Vendor FIPS/attestation claims rest on
  the vendor certificate and attestation quote, not on this signature.
- Where attestation exists (vendor key attestation, signed quote, or
  certificate chain from the HSM), store a reference/hash; do not require it
  as a cryptographic dependency in v1 because PKCS#11 attestation support
  varies by vendor and firmware.

### 4.9 Main flows

1. **Root and lineage ceremony (offline).**
   - On a controlled host with the broker, generate in each selected HSM:
     the root CA's ML-DSA-65 and Ed25519 keys (in the root HSM), and one
     ML-DSA-65 + Ed25519 pair per authority lineage (in separate HSMs).
   - Read back public keys, compare lengths and byte-exact values, and build
     `Lineage` records. Configure `CompositeAuthority` threshold `k` of `n`.
   - Build the self-signed root `BubCert` (`BubbleCA.self_sign`) using the root
     HSM signer; publish the root cert as trust anchor via the existing
     out-of-band process (trust-anchor distribution remains an existing gap,
     unchanged by this design).
2. **Issuing CA setup.** Generate the intermediate's ML-DSA-65 + Ed25519 in
   an online HSM; root HSM signs the intermediate certificate; construct the
   issuing `BubbleCA` with the HSM halves and a transparency backend. Repeat
   per HSM/vendor to create redundant issuers.
3. **Certificate issuance.** `BubbleCA.issue` builds TBS exactly as today →
   `HsmHybridSigner` sends the ~50–120 byte `_message` to the broker →
   broker checks role/algorithm/size/caller → HSM signs both halves → broker
   returns signatures → adapter verifies both against the public keys →
   `BubCert` assembled and recorded to transparency exactly as today.
4. **Operator manifest signing.** `bubble_sign.sign_manifest` builds framed
   bytes as today → broker → HSM pure ML-DSA-87 sign (or proven external-μ
   for >4 KB on a KMS backend) → verify with operator public key → write
   `manifest.sig` as today.
5. **Authority proof and rotation.** `propose_rotation` builds the challenge
   unchanged. Each HSM lineage builder signs the challenge for the current era
   and returns `AuthorityProof`; `approve_rotation`/`CompositeAuthority`
   validates k-of-n. New root/intermediate keys are generated in HSMs before
   the proposal, so their public keys commit in the challenge. After approval,
   new root/intermediate certificates are issued, trust anchors are updated
   out-of-band, and old keys retire after overlap.
6. **Failure.** HSM/broker unreachable → `CustodyUnavailable`; issuance and
   manifest signing stop; already-issued certs still verify offline. HA
   failover is the broker/HSM cluster's job. All replicas lost → no key
   recovery from Bubble; rotate from surviving authority/root copies. Missing
   mechanism → refused at admission, never at first signature.
7. **Destruction.** `destroy(ref, scope)` on HSM returns evidence that records
   whether vendor backups/HA copies exist and are outside the scope. This is
   never called for era shredding.

### 4.10 Failure and error semantics

- `CustodyUnavailable`: mechanism not offered, login failure/lockout, token
  absent, HSM cluster unreachable, session exhausted, key-generation failure.
- `CustodyRefused`: role/algorithm mismatch, message above bound, policy
  refusal, sandbox backend in production, missing FIPS/attribute compliance.
- `CustodyIntegrityError`: public key does not match pinned `KeyRef`,
  verify-after-sign fails, signature length/shape wrong.
- Existing exceptions (Bubble `BubCertError`, `AuthorityError`, `SealError`,
  `ValueError` for malformed input) keep their meanings; custody errors
  propagate distinctly so a caller cannot confuse "HSM down" with "bad
  certificate". No retry loop that switches algorithm or key.
- Test hooks: fault injection at the backend boundary (unavailable mechanism,
  wrong key returned, bad signature returned, malformed signature length) must
  each produce the right error and no fallback, mirroring the existing fault
  injection discipline.

### 4.11 Deployment topologies and HA

| Topology | Components | When |
|---|---|---|
| **Sandbox/CI** | `LoopbackTestBackend` (SoftHSM 2 or deterministic fake), `sandbox=True`, explicit per-test label | Development only; never admitted by production policy |
| **AWS production** | CloudHSM cluster with ≥2 `hsm2m.medium` in two AZs; broker on ≥2 instances in the VPC (one CU per role); KMS optional for ML-KEM decapsulation; backups via CloudHSM | Primary recommended cloud deployment |
| **Multi-vendor/on-prem** | Luna 7.9+ (or nShield 5) HA group as second lineage; AWS CloudHSM as first; or all on-prem; broker per vendor | Highest assurance; satisfies k-of-n across vendors |
| **Azure/GCP-hosted Bubble** | Native cloud HSM only for classical roles; broker connects out to qualified external/on-prem HSM for hybrid PQC | Required if hardware PQC custody is mandatory; do not label native cloud HSM as PQC-capable |
| **Single-vendor minimal** | One CloudHSM cluster, 2 HSMs; in-process PKCS#11 or broker | Only with explicit risk acceptance; still no software fallback |

- HA: HSM cluster spans AZs; broker replicas behind a local socket/load
  balancer or one per app host with an idempotent retry contract; sign
  requests are idempotent from the caller's perspective (a retry may yield a
  different valid ML-DSA signature, which is fine because signatures are not
  compared for equality, only verified).
- Quotas: monitor CloudHSM sessions/connections/keys, KMS request rates,
  HSM login failures. Keep broker concurrency below documented limits.
- Backup/restore drills: restore into an isolated cluster/partition and prove
  the public key matches; record that restored keys include previously
  "destroyed" objects, which is why shreddable material is not in HSM.

### 4.12 Lifecycle: generation, backup, rotation, destruction, migration

- **Generation.** In HSM/KMS only. `CKA_TOKEN=true`, non-extractable,
  sign-only; origin recorded as generated. Reject imported plaintext keys in
  production (if a wrapped import path is ever required, it is a separate
  operator ceremony with quorum-wrapped transfer and is out of scope for v1).
- **Backup.** Vendor backup/HA is required for availability of long-lived
  roots/operator keys; backup access is a separate role (crypto officer /
  cloud break-glass), not the application CU. A backup is a copy of the key:
  compromise of backup credentials is key compromise, covered by threshold for
  authority keys and by offline handling for the root.
- **Rotation.**
  - Root/CA: via `root_custody` threshold and a new root/intermediate key;
    overlap as long as old chains must verify; old issuer key disabled from
    signing then retained for verification only.
  - Operator: new ML-DSA-87 HSM key; dual-signed handover following the
    ledger/key-rotation precedent (C14); candidate public keys staged with
    `ledger_key.resolve`.
  - Lineage: threshold-approved registry update; old lineage retired.
  - Firmware/vendor migration: generate new keys in the new HSM, rotate, never
    export. Withdrawal of an HSM vendor or retirement of a service (the Azure
    Dedicated HSM case) is handled by the same rotation, not by key export.
- **Destruction.** `destroy` removes the live object and returns evidence with
  backup scope. Physical erasure claims require vendor confirmation that no
  backup/HA copy remains; otherwise the statement says "live object destroyed;
  backup copies remain". Never use for eras.
- **Validation during upgrades.** Re-probe capabilities after every HSM
  firmware/client library change; re-run signature parity/KAT before
  re-admitting the backend. A firmware update that drops or changes a vendor
  mechanism must fail closed.

### 4.13 Policies, audit and separation of duties

- **Role separation:** crypto officer (creates tokens/users, holds SO
  credentials, manages backups), application CUs (sign only, one per role),
  cloud IAM administrators (network/policy), and HSM operators are distinct
  identities. The app never holds SO credentials.
- **Broker policy per key/role:** allowed algorithms, max message bytes,
  caller identities, rate limits, and whether dual approval is required for
  root CA or rotation-key operations. Deny by default.
- **Audit:** broker logs every request: timestamp, caller, role, key id
  (public fingerprint), algorithm, message digest (not raw sensitive data
  where avoidable), outcome, duration. Cloud-side logs: CloudTrail/KMS audit,
  CloudHSM client logs, Azure/GCP audit logs as applicable. Forward to the
  existing transparency/audit pipeline; keep independent of `verify_chain`.
- **No secrets in logs/config:** PINs from secret manager/env; never log
  message plaintext by default; no PIN in process listing.
- **Change control:** policy/config changes are versioned; `CustodyStatement`
  carries `policy_version`; capability snapshots recorded at startup.

### 4.14 Performance and capacity

- HSM signing is milliseconds per operation, orders of magnitude slower than
  the 3.2 µs in-process HKDF ratchet. Never place per-message or per-era
  operations in the HSM; use it only per certificate, manifest, rotation
  proof, or explicit chain signature.
- PKI/authority messages are tiny; the only size risk is operator manifest
  signing (>4 KB → KMS external-μ path or backend-specific limit).
- Session pooling: one broker connection per app/process; pre-open sessions for
  signing roles; forbid unbounded session creation; backpressure/queue with
  bounded wait; fail fast with `CustodyUnavailable` rather than starving.
- Benchmark gates: ML-DSA-65 hybrid sign, ML-DSA-87 sign, Ed25519 sign, and
  verification overhead per backend; record firmware/cluster size; reject
  configurations that cannot meet issuance rate.

---

## 5. Threat-model delta

| Threat | Asset / path | Mitigation in this design | Check to add when built |
|---|---|---|---|
| Compromise of one HSM vendor firmware or vendor insider | Root/authority keys on that HSM | Threshold across ≥2 vendors/accounts/regions; separate root and lineage HSMs; rotation | Threshold-authority tests; ceremony runbook; vendor firmware review |
| Cloud account/IAM/API compromise | KMS/CloudHSM control plane; broker auth | Least-privilege key policies, separate accounts, broker identity, quorum for sensitive ops, non-extractable keys, CloudTrail; Key Access Justifications where applicable | IAM/key-policy review; deny-by-default test; audit alerting |
| Compromised broker (signing oracle) | Any key the broker can use | Role-scoped allowlist, no arbitrary raw sign across roles, message-size bound, rate limit, dual approval for root ops, separate broker per vendor, verify-after-sign; residual risk accepted (must be stated) | Fault-injection and policy tests; red-team "sign unexpected role" refusal |
| Leaked HSM PIN / CU credential | Key use | Secret manager/env only, per-role CU, no SO in app, rotation, lockout alarms, broker-only credential access | Secret scan; no PIN in logs test; permission test |
| Key handle/label swap or key replacement | Signing with wrong key | `CKA_ID` uniqueness, pinned `KeyRef.public_key`, byte-exact comparison, verify-after-sign | Mutant removing public-key comparison must fail a test |
| Algorithm confusion (HashML-DSA, prehash, Ed25519ph, wrong parameter set/context) | Invalid signatures / verifier rejection | Explicit `Alg`, exact message bytes, empty ML-DSA context, capability set, KAT + conformance parity | Known-answer sign/verify tests through HSM; mutation flipping helper to prehash must be killed |
| Downgrade/fallback when HSM fails | Signing with software key | I10: `CustodyUnavailable`; no fallback path; sandbox flag explicit | Fault injection for missing mechanism/unavailable backend must produce refusal, no signature |
| Replay / stale-era authority proof | Root rotation misuse | Existing `sign_binding` era context, `CompositeAuthority` current-era check, mandatory nonce in `propose_rotation`; HSM does not bypass | Existing authority/root-custody batteries remain green through HSM adapter |
| Backup resurrection / false destruction claim | Era permanence claim C24/I1/I9 | Shreddable keys never in HSM backups; HSM destroy evidence states backup scope; no HSM destroy in shred path | Test asserting shred path never calls custody backend; destroy evidence format test |
| Availability loss / login lockout | Issuance and manifest signing halt | HA cluster, broker replicas, bounded retry, alerting; verification stays offline; runbooks | Failover drill; lockout simulation with no retry storm; verify offline test |
| Malicious or vulnerable PKCS#11 native library | Host process | Broker isolation, pinned vendor library hashes, minimal host, no request-supplied module path; vendor updates | Hash pin check; module-path injection test |
| Vendor retirement / lock-in | Operational continuity (e.g. Azure Dedicated HSM) | Backend abstraction, rotation-based migration, no export dependency | Migration drill; backend swap test with KeyRef registry |
| Side-channel leakage | Key material | HSM boundary reduces host exposure; no constant-time claim; shared-tenant and firmware risk documented | Do not claim; review vendor advisories |
| Over-claiming FIPS compliance | Audit/compliance | Scope statement: HSM module validation only; Python stack is not FIPS-validated; check mechanism is within certificate scope | Custody statement scope fields; review against vendor certificate |

---

## 6. Non-goals and open decisions

**Non-goals (explicit):**

- Implementing HSM support, a broker, or any wiring in this design.
- HSM-backed PQC on Azure Cloud HSM / Key Vault Managed HSM or GCP Cloud
  HSM / Cloud EKM at survey date; those services document no PQC in HSM.
- ML-KEM-768 decapsulation inside AWS CloudHSM PKCS#11 (not listed); use
  AWS KMS decapsulation or a qualified Luna/nShield backend if required.
- Moving the `bubble_life` HKDF ratchet or `era_kdf` derivation into the HSM.
- HSM-internal threshold/MPC signing; `CompositeAuthority` remains the
  threshold.
- Key export, escrow, cross-vendor backup portability, or wrapped import in
  v1.
- Changing `BubCert`, `SignatureBundle`, ledger, manifest, era on-disk formats,
  or making verification depend on any network/HSM.
- Providing Stage 4 live wiring or claiming production readiness.

**Open decisions (owner):**

| # | Decision | Default in this document | Owner |
|---|---|---|---|
| D1 | Which HSM vendors/accounts form the k-of-n lineage set | 2-of-3 across AWS CloudHSM + Thales Luna 7.9+ (or nShield 5) + a third independent HSM | Owner / security |
| D2 | Whether Tier 1 vault-key wrapping is in v1 | Deferred to v1.1; v1 protects signing keys only | Owner |
| D3 | Whether the operator ML-DSA-87 key must be HSM on day one | Yes for any production deployment; file mode remains sandbox/legacy | Owner |
| D4 | Whether issuance requires quorum pre-approval in addition to CA key | No for v1; optional `CompositeAuthority` pre-sign gate later | Owner / PKI |
| D5 | Where the broker lives and who operates it | Operator-owned sidecar, separate process per vendor; not shipped in the wheel | Owner / ops |
| D6 | Trust-anchor distribution process for rotated roots | Existing gap, unchanged; must be solved before live wiring | Owner |
| D7 | Stage 4 live wiring | Outside the v1.0.0 scope; adopter-owned; no AlgoVoi approval; this design does not include it | Owner / adopter |

---

## 7. Validation plan (for when implementation is authorised)

These are admission gates for any `CustodyBackend`, not just unit tests.

1. **Capability refusal (I10).** Inject a toolchain/backend missing ML-DSA-65,
   ML-DSA-87, Ed25519 or ML-KEM-768; construction and first use must raise
   `CustodyUnavailable` before any signature. No software fallback path may be
   reachable with production configuration.
2. **Public-key pinning.** Backend/key returns a different public key than
   `KeyRef`; every call path refuses with `CustodyIntegrityError`.
3. **Signature parity.**
   - Fixed Bubble vectors signed through the backend verify under
     `sign_binding.verify` (Ed25519 and ML-DSA-65), `BubbleCA` chain verify
     and CRL verify.
   - Operator framed messages (including a >4 KB manifest vector) signed
     through the backend verify under `sats_domain.verify`/`sats_seal.verify`.
   - NIST CAVP ML-DSA-65/87 and Ed25519 known-answer tests run with keys
     inside the HSM where the tooling allows; at minimum, self-generated HSM
     keys are cross-verified against `cryptography` and the public vectors.
   - Conformance corpus (86/86) and the full test suite pass unchanged with
     software signers; HSM-mode tests add parity cases.
   - External-μ (if enabled) is proven to produce verifier-identical output to
     RAW signing for the same key/message; otherwise the capability stays off.
4. **Attribute audit.** Read back private key attributes from the backend:
   `token`, `private`, `sensitive`, `extractable=false`, sign-only, no
   wrap/unwrap/derive; reject any key failing the audit. Verify CloudHSM does
   not leave `extractable=true`.
5. **Verify-after-sign fault injection.** Adapter receives a bad signature or
   wrong-length signature from a stub backend; it must raise
   `CustodyIntegrityError`, not return it.
6. **Existing proof re-run.** `tools/authority_mutation_check.py`,
   `tools/root_custody_mutation_check.py`, `tools/pki_mutation_check.py`,
   private-core and merge-gate batteries stay green; add new mutation entries
   for the custody guards (removing public-key pin, fallback, attribute
   check, algorithm map).
7. **Sandbox label.** CI may exercise the SoftHSM/test backend, but every run
   is tagged sandbox; production policy refuses that backend kind.
8. **Staging matrix (real HSMs, recorded firmware/FIPS certificate):**
   - AWS CloudHSM `hsm2m.medium`, FIPS mode: ML-DSA-65, ML-DSA-87, Ed25519,
     sign/verify parity, HA failover, backup/restore drill.
   - A second vendor (Thales Luna 7.9+ or Entrust nShield 5): ML-DSA-65,
     ML-DSA-87 or Ed25519 as applicable; ML-KEM decapsulation if used.
   - Optional AWS KMS: ML-DSA-65/87 RAW + external-μ >4 KB, ML-KEM-768
     decapsulation; verify via Bubble verifiers.
   - Azure Cloud HSM (if used for classical roles): confirm it is explicitly
     marked classical-only and not admitted for hybrid lineages.
9. **Operational drills.** HSM unavailable during manifest sign; broker
   restart with session re-establishment; HSM login lockout; backup restore
   into an isolated cluster showing old keys reappear (proving why shreddable
   keys stay out).
10. **Docs/claims discipline.** Update `README`, `docs/claims.md`,
    `docs/PKI-THREAT-MODEL.md`, `docs/PRIVATE-CORE-INTERFACE.md` and the
    charter in the same change that adds a guarantee, with the named test or
    mutation behind each claim; do not claim hardware custody for anything
    that has not passed §7.

---

## 8. Sources (all accessed 2026-12-17)

1. OASIS, *PKCS #11 Specification Version 3.2* —
   <https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html>
   (ML-DSA/ML-KEM objects, `C_EncapsulateKey`/`C_DecapsulateKey`,
   `CK_SIGN_ADDITIONAL_CONTEXT`).
2. Safeguard, *PKCS #11 Explained: Slots, Sessions, Mechanisms and Key
   Attributes* (25 Oct 2026) —
   <https://safeguard.sh/resources/blog/pkcs-11-explained-the-cryptoki-api-for-hsms-and-tokens-slots-sessions-mechanisms-and-key-attribute-pitfalls>
   (v3.2 approval date 3 Jun 2026; attribute pitfalls; CCS 2010 wrap/decrypt
   research; RFC 7512; SoftHSM caveat).
3. Quantum Network, *PKCS#11 3.2 ML-KEM HSM: what changes for your PKI?* —
   <https://quantumnetwork.ch/knowledge-base/key-management-pki/pkcs11-3-2-ml-kem-hsm-what-changes-for-your-pki>
   (v3.2 PQC scope, no external mu in standard, optional `CKA_SEED`).
4. AWS, *Supported mechanisms for the PKCS #11 library for AWS CloudHSM
   Client SDK 5* —
   <https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html>
   (v2.40 compliance; vendor-defined ML-DSA mechanisms; EdDSA; ML-KEM not
   listed).
5. AWS, *Generate a signature with the ML-DSA mechanism in CloudHSM CLI* —
   <https://docs.aws.amazon.com/cloudhsm/latest/userguide/cloudhsm_cli-crypto-sign-mldsa.html>
   (FIPS mode availability for `hsm2m.medium` from 1 Sep 2026).
6. AWS, *Supported key types for the PKCS #11 library for AWS CloudHSM
   Client SDK 5* —
   <https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-key-types.html>
   (ML-DSA-44/65/87).
7. AWS, *HSM types in AWS CloudHSM* —
   <https://docs.aws.amazon.com/cloudhsm/latest/userguide/hsm-types.html>
   (`hsm2m.medium` FIPS 140-3 L3; key capacity; `hsm1.medium` legacy).
8. AWS, *AWS CloudHSM quotas* —
   <https://docs.aws.amazon.com/cloudhsm/latest/userguide/limits.html>
   (clusters, HSMs, sessions, clients, keys).
9. AWS, *AWS CloudHSM cluster architecture* —
   <https://docs.aws.amazon.com/cloudhsm/latest/userguide/cluster-architecture.html>
   (HSMs in your VPC via ENIs; client instances).
10. AWS, *Authenticate to the PKCS #11 library for AWS CloudHSM Client SDK 5*
    — <https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-pin.html>
    (`CU:password` PIN format).
11. AWS, *AWS CloudHSM key management best practices* —
    <https://docs.aws.amazon.com/cloudhsm/latest/userguide/bp-hsm-key-management.html>
    (keys extractable by default; non-extractable; trusted wrapping).
12. AWS, *Post-quantum keys in AWS KMS* —
    <https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html>
    (ML-DSA in FIPS 140-3 L3 HSMs, 4 KB RAW / EXTERNAL_MU; ML-KEM
    Encapsulate/Decapsulate).
13. AWS, *Key spec reference* —
    <https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html>
    (`ECC_NIST_EDWARDS25519`, ML-DSA and ML-KEM key specs).
14. Microsoft Learn, *Frequently asked questions - Azure Dedicated HSM* —
    <https://learn.microsoft.com/en-us/azure/dedicated-hsm/faq>
    (Thales Luna 7 A790; FIPS 140-2 L3 firmware 7.0.3; PKCS#11).
15. Microsoft Learn, *What is Dedicated HSM?* and *Migrate from Azure
    Dedicated HSM* —
    <https://learn.microsoft.com/en-us/azure/dedicated-hsm/overview>;
    <https://learn.microsoft.com/en-us/azure/dedicated-hsm/migration-guide>
    (retiring; support to 31 Jul 2028; no new onboardings).
16. Microsoft Learn, *Overview of Azure Cloud HSM* and *FAQ* —
    <https://learn.microsoft.com/en-us/azure/cloud-hsm/overview>;
    <https://learn.microsoft.com/en-us/azure/cloud-hsm/faq>
    (FIPS 140-3 L3, Marvell LiquidSecurity, 3-HSM cluster, PKCS#11, client
    daemon; no PQC listed).
17. Microsoft Learn, *Overview of key management in Azure* —
    <https://learn.microsoft.com/en-us/azure/security/fundamentals/key-management>
    (Azure Cloud HSM successor; service landscape).
18. Google Cloud, *Cloud External Key Manager* —
    <https://docs.cloud.google.com/kms/docs/ekm> (external key URI/path;
    signing on data field; limited asymmetric algorithm subset; no PQC at
    External level; manual/coordinated key lifecycle).
19. Google Cloud, *Key purposes and algorithms* and *Cloud HSM* —
    <https://docs.cloud.google.com/kms/docs/algorithms>;
    <https://docs.cloud.google.com/kms/docs/hsm> (Cloud HSM protection levels;
    algorithm tables).
20. DeployOpen, *Google Cloud KMS post-quantum signatures and key types*
    (updated 3 Dec 2026) —
    <https://deployopen.com/post-quantum/readiness/google-cloud-services/google-cloud-kms/signatures-and-certificates>
    (PQC only at software protection level).
21. DeployOpen, *Azure Key Vault post-quantum support status* (3 Dec 2026) —
    <https://deployopen.com/post-quantum/readiness/microsoft-azure-services/azure-key-vault/support-status>.
22. Post Quantum Field, *Cloud HSM Services Compared: AWS CloudHSM, Azure
    Cloud HSM, Google Cloud HSM and Thales Luna* (4 Dec 2026) —
    <https://www.postquantumfield.com/blog/cloud-hsm-services-compared/>
    (survey comparison, pricing and PQC availability).
23. Thales, *Post Quantum Algorithms — Luna Network HSM 7* —
    <https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/extensions/pqc/post_quantum_algorithms.htm>
    (ML-DSA and ML-KEM from Luna HSM firmware 7.9.0; clone/backup/HA).
24. Entrust, *nShield 5s* and *nShield 5 HSMs Post-Quantum Algorithm Support
    Now CAVP Certified* —
    <https://entrust.com/products/hsm/nshield-5s>;
    <https://entrust.com/blog/2025/09/entrust-nshield-5-hsms-post-quantum-algorithm-support-now-cavp-certified>.
25. Hyperledger Fabric, *Using a Hardware Security Module (HSM)* —
    <https://hyperledger-fabric.readthedocs.io/en/latest/hsm.html>
    (BCCSP PKCS#11 config; `Immutable`; `AltID`; TLS keys file-based; Docker
    build tags).
26. Bitcoin Core, *External signer* —
    <https://github.com/bitcoin/bitcoin/blob/master/doc/external-signer.md>
    (`-signer`, HWI, PSBT, external-signer wallet).
27. iqlusion, *tmkms — Tendermint KMS* —
    <https://github.com/iqlusioninc/tmkms> (HSM backends, double-signing
    detection, softsign warning).
28. Cosmos, *Post-Quantum Ledger Security 2026.1* —
    <https://cosmos.network/blog/post-quantum-ledger-security-20261>
    (native KMS/HSM signing, ML-DSA keys, zero-downtime rotation,
    `cosmos/kms` v0.1.0).
29. Consensys, *Web3Signer — Store signing keys* —
    <https://docs.web3signer.consensys.com/how-to/store-keys> (vault/KMS
    backends; Eth1 vs Eth2 in-memory caveat).
30. ECAD Labs, *Signatory* —
    <https://github.com/ecadlabs/signatory>; <https://signatory.io/docs/start>
    (Tezos remote signer, HSM/KMS backends, maintenance ended Jan 2026).
31. Algorand Developer Portal, *Intermezzo Concepts* —
    <https://dev.algorand.co/resources/intermezzo-concepts> (Vault
    Transit-backed Ed25519 accounts; raw Ed25519 over `TX`-prefixed msgpack;
    transaction-level controls in middleware).
32. XRPL, *Implement a PKCS#11 HSM Signer* —
    <https://opensource.ripple.com/docs/simplexrpl/tutorials/implement-pkcs11-signer>
    and *External* connector —
    <https://opensource.ripple.com/docs/simplexrpl/references/connectors/external>
    (narrow `ExternalSignerPort`; KMS/HSM connectors).
33. Solana, *Signing in Production* —
    <https://solana.com/docs/core/transactions/signing-in-production>, and
    Keychain *Choosing a backend* / *Production best practices* —
    <https://solana.com/developers/docs/tools/keychain/choosing-a-backend>;
    <https://solana.com/developers/docs/tools/keychain/production-best-practices>.
34. Bubble source and docs in this repository: `src/bubble_pki.py`,
    `src/sign_binding.py`, `src/composite_authority.py`,
    `src/root_custody.py`, `src/sats_seal.py`, `src/sats_domain.py`,
    `src/bubble_sign.py`, `src/sats_custody.py`, `src/epoch_store.py`,
    `src/bubble_life.py`, `src/era_kdf.py`, `src/kem_binding.py`,
    `src/suite_registry.py`, `src/suite_providers.py`;
    `docs/ROOT-KEY-CUSTODY-DESIGN.md`, `docs/PRIVATE-CORE-INTERFACE.md`,
    `docs/PKI-THREAT-MODEL.md`, `docs/BUBBLE-CHARTER.md`,
    `docs/BUBBLE-INVARIANTS.md`, `docs/claims.md`.
