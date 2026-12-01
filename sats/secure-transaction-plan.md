# SecureAI Transaction Suite – Plan Document
**Working name:** SecureAI Transact  
**Suite identifier:** SecureAI/1  

---

## 1. Context and threat model
### 1.1 Overview
SecureAI Transact is a protocol suite enabling autonomous AI agents to exchange value and data without human per‑message involvement. Agents are identified by **machine identity** objects that are attested by a root of trust owned by the orchestrating model and .239 (gpt‑oss‑120b). All cryptographic operations are performed automatically by the agents, with policy‑level oversight provided only by human owners.

### 1.2 Adversary classes
| Class | Capabilities | Typical goals |
|-------|--------------|---------------|
| Opportunistic | Low‑cost commodity compute, passive network eavesdropping | Harvest traffic for later decryption |
| AI‑augmented classical | Large‑scale AI‑driven cryptanalysis, GPU/TPU farms | Reduce classical security margins |
| Quantum (harvest‑now‑decrypt‑later) | Access to future quantum computers, long‑term data collection | Break post‑quantum primitives after deployment |
| Nation‑state | Decades‑long collection, supply‑chain infiltration, laboratory side‑channel facilities | Full compromise of high‑value transactions |
| Insider | Authorized personnel with privileged access to key material | Exfiltration or misuse of secrets |
| Physical / side‑channel | Direct hardware access, fault injection, EM/Power analysis | Extract secret keys from accelerators |
| Compromised agent | Stolen private keys, tampered model weights, injected instructions | Impersonate or misuse the agent’s authority |
| Agent‑specific threats | Prompt injection, impersonation, unauthorized delegation, replay of actions | Subvert transaction logic or gain unauthorized capabilities |

### 1.3 Assets
- **Session keys** for confidentiality and integrity of each transaction.
- **Agent private keys** (post‑quantum and classical halves) used for authentication and signing.
- **Delegation tokens** that encode scoped authority.
- **Audit logs** that can be verified by other agents.
- **Policy configuration** stored in immutable, signed manifests.

### 1.4 Out‑of‑scope
- Human‑in‑the‑loop transaction approval per message.
- Development of new cryptographic primitives.
- Non‑AI agents (e.g., legacy IoT devices) that cannot meet the performance or attestation requirements.

### 1.5 Why a home‑brew primitive is excluded
Creating a novel primitive would violate the hard constraint that **"No new cryptographic primitive will be designed or deployed; our own contribution is the protocol and its composition of standard primitives."** Moreover, a new primitive cannot be independently validated against the owner’s security bar and would introduce unknown attack surfaces.

### 1.6 Status of ML‑KEM (2026‑11‑29)
**There is no public, practical break of ML‑KEM at standard parameters as of 2026-11-29.**

### 1.7 What this plan can and cannot guarantee
#### What this plan can guarantee
- All cryptographic choices are **NIST category 5** (ML‑KEM‑1024, ML‑DSA‑87, SLH‑DSA‑256s, AES‑256‑GCM, SHA‑384/512, SHAKE‑256) and are combined in a hybrid fashion, so that breaking one half does not immediately compromise confidentiality or integrity.
- The protocol is **algorithm‑agile**: suites are versioned, negotiated, and can be replaced without redesign.
- Forward secrecy, least‑authority delegation, and auditability are built‑in.

#### What this plan cannot guarantee
- **cannot guarantee** that a future, publicly known attack will never appear against the named parameters; the claim is limited to “no *publicly known* attack at the named parameters by any actor, including nation‑states.”
- Endpoint compromise, supply‑chain infiltration, or implementation bugs are outside the scope of cryptography and must be mitigated by operational controls.
- Absolute secrecy against a sufficiently powerful adversary with unlimited resources; the design mitigates realistic threats as defined above.

---

## 2. Design principles
1. **Hybrid by default** – Every key establishment combines a classical component (X448 or P‑384) with a post‑quantum component (ML‑KEM‑1024). The classical half is at least 192‑bit security; the 128‑bit X25519MLKEM768 suite is retained only for compatibility and is explicitly marked as weaker.
2. **Algorithm agility** – Suites are identified by `SecureAI/<major>` (e.g., `SecureAI/1`). Negotiation follows a TLS‑1.3‑style extension list; new suites can be added without protocol changes.
3. **Fail‑closed** – Any failure in either half of the hybrid KEM aborts the session; partial success does not fall back to a single half.
4. **Minimise trust** – No single component holds the entire session key; both halves must be compromised simultaneously.
5. **Forward secrecy** – Ephemeral key pairs are generated per session; HKDF‑SHA‑512 derives traffic keys from the hybrid shared secret.
6. **Domain separation** – Distinct label strings are used for KEM, signatures, and AEAD to avoid cross‑protocol collisions.
7. **Constant‑time by default** – All cryptographic primitives are invoked through constant‑time wrappers; any deviation (e.g., early abort on decapsulation failure) is logged and triggers a session abort.
8. **Least authority for agents** – Delegation tokens encode exact capability scopes; agents cannot exceed the authority granted by the token chain.

> **The primitive layer is standard and unmodified.**

---

## 3. Cryptographic building blocks
| Component | Standard | Parameter set | Why chosen | What breaks it |
|-----------|----------|---------------|------------|----------------|
| Key Encapsulation Mechanism (KEM) | FIPS 203 (ML‑KEM) | ML‑KEM‑1024 | Category 5 post‑quantum security; large security margin | Side‑channel (Adams Bridge) or fault (Keyber) attacks on implementations |
| Classical KEM | RFC 7748 (X448) or FIPS 186‑5 (P‑384) | X448 / P‑384 | ≥192‑bit classical security; widely vetted | Classical lattice/number‑theory breakthroughs (unlikely) |
| Signature | FIPS 204 (ML‑DSA) | ML‑DSA‑87 | Category 5 post‑quantum signatures | Implementation side‑channels |
| Classical signature | FIPS 186‑5 (ECDSA‑P‑384) | P‑384 | Complementary classical assurance | Same as classical KEM |
| Authenticated Encryption | AES‑256‑GCM (FIPS 197) | 256‑bit key | Proven confidentiality & integrity, hardware acceleration | Key leakage, nonce reuse |
| Hash / KDF | FIPS 202 (SHA‑3/SHAKE) & SHA‑384/512 | SHA‑384, SHA‑512, SHAKE‑256 | Strong collision resistance, domain separation | Length‑extension attacks mitigated by HKDF |
| RNG | NIST SP 800‑90B/90C compliant DRBG | AES‑CTR‑DRBG, HMAC‑DRBG | Required for key material generation | Entropy source compromise |

All components are used in a hybrid fashion where applicable; the classical half provides a safety net if a future quantum attack succeeds, and the post‑quantum half protects against quantum breakthroughs.

---

## 4. Transaction protocol
### 4.1 Message flow (high‑level)
1. **Agent A → Agent B**: `ClientHello` containing supported suite list, attested machine identity certificate, and a fresh **client nonce**.
2. **Agent B → Agent A**: `ServerHello` selects suite, returns its attested certificate, and a **server nonce**.
3. **Key exchange**: Both agents perform hybrid KEM:
   - Classical DH (X448/P‑384) → `Kc`
   - Post‑quantum ML‑KEM → `Kp`
   - Shared secret `Ks = Kc || Kp`
4. **Derive traffic keys**: `HKDF‑SHA‑512(Ks, "SecureAI/1") → (EncKey, DecKey, MACKey)`.
5. **Delegation token**: Agent A sends a signed, scoped delegation token `D` (ML‑DSA‑87) bound to the transaction ID and includes a **replay window** identifier.
6. **Transaction payload**: Encrypted with AES‑256‑GCM using `EncKey`; includes:
   - `tx_id`, `nonce`, `seq_no`
   - `transcript_hash` (running hash of all prior messages)
   - `idempotency_key`
   - `authorisation_signature` (ML‑DSA‑87 over payload + transcript)
7. **Audit record**: Both agents append a signed audit entry to a verifiable log (e.g., append‑only Merkle tree) using their machine identity keys.
8. **Confirmation**: Agent B replies with an encrypted `ACK` containing a **key confirmation** MAC and the next expected `seq_no`.

### 4.2 ASCII sequence diagram
```
A                                 B
|--- ClientHello ---------------->|
|                                 |
|<-- ServerHello -----------------|
|                                 |
|--- Hybrid KEM (X448+ML-KEM) --->|
|<-- Hybrid KEM (X448+ML-KEM) ----|
|                                 |
|--- Delegation token (signed) -->|
|                                 |
|--- Encrypted Tx payload ------->|
|                                 |
|<-- Encrypted ACK ---------------|
|                                 |
|--- Audit entry (signed) ------->|
|<-- Audit entry (signed) --------|
```

### 4.3 Replay and idempotency
- Each transaction carries a **replay window** (e.g., 64‑bit timestamp) and an **idempotency key** (hash of the transaction intent). Agents reject any message outside the window or with a previously seen idempotency key.

### 4.4 Authorization
- The payload includes an **authorisation signature** generated with the agent’s ML‑DSA‑87 private key, covering the payload and the cumulative transcript hash. Verification ensures that the transaction was approved by the holder of the delegated authority.

---

## 5. Communication and transport
SecureAI Transact reuses **TLS 1.3** (RFC 8446) as the transport layer, extended with a **HybridKeyShare** extension that carries both classical and post‑quantum key shares. Key points:

| Feature | Implementation |
|---------|----------------|
| Mutual authentication | mTLS with X.509 certificates bound to attested machine identities |
| Certificate strategy | Certificates contain a hash of the agent’s ML‑DSA public key; chain of trust anchored in the owner’s root CA |
| Pinning | Agents pin the hash of the peer’s certificate and the suite identifier; any change triggers a full renegotiation |
| Downgrade protection | TLS 1.3’s downgrade sentinel plus explicit suite negotiation; fallback to a weaker suite is prohibited |
| Failure handling | If the PQ half fails (e.g., decapsulation error), the session is aborted; the classical half alone does not continue. Conversely, if the classical half fails, the session aborts as well. This preserves the hybrid security guarantee. |
| Operational monitoring | Agents log suite negotiation outcomes; any deviation from the expected suite (`SecureAI/1`) raises an alert. |

---

## 6. Key management lifecycle
1. **Generation** – All long‑term keys (ML‑KEM, ML‑DSA, X448/P‑384) are generated inside an HSM or TPM with FIPS‑validated DRBG. The generation process is logged and the public material is published to a signed manifest.
2. **Storage** – Private keys are stored encrypted at rest using AES‑256‑GCM with a master key derived from the HSM’s unique seed. Access is limited to the agent runtime via secure enclaves.
3. **Rotation** – Keys are rotated every 90 days (or sooner on compromise). Rotation is automated: a new key pair is generated, a new certificate is issued, and the old key is marked for graceful retirement (30‑day overlap).
4. **Separation of duties** – The orchestrating model can trigger rotation but cannot directly read private keys; the HSM enforces that only the agent process can perform cryptographic operations.
5. **Recovery** – In the event of HSM failure, a sealed backup (encrypted with a split‑knowledge key held by two independent owner services) can be restored. Recovery requires multi‑party approval from the orchestrating model and a human owner.
6. **Destruction** – Upon retirement, private keys are zeroized in hardware and the corresponding certificate is revoked via OCSP.
7. **Compromise response** – Immediate revocation of the compromised certificate, forced rotation of all dependent keys, and audit log replay to identify affected transactions.

All steps are orchestrated by machine principals; human owners only approve policy changes (e.g., rotation interval).

---

## 7. Implementation and side‑channel hardening
- **Constant‑time wrappers** for all scalar multiplications, KEM encapsulation/decapsulation, and signature operations.  
- **Masked arithmetic** for lattice operations in ML‑KEM to reduce leakage.  
- **Complete FO comparison** for ciphertexts – the wolfSSL bug that leaked 98 % of secret coefficients from 400 ciphertexts is explicitly mitigated by always performing full byte‑wise comparison before any early exit.  
- **Decapsulation failure handling** – any failure returns a uniformly random shared secret and aborts the session; no error‑based timing differences are observable.  
- **Fault‑injection testing** – the “Keyber” attack demonstrated recovery of a full secret key after a single fault and up to 30 000 inequalities. Our test harness injects single‑bit faults during KEM generation and verifies that the implementation either detects the fault or produces indistinguishable output.  
- **Leakage assessment** – TVLA (Test Vector Leakage Assessment) is run on every build; thresholds are set to detect leakage equivalent to the “Adams Bridge” result (18 580 traces / 49.5 minutes).  
- **Fuzzing** – AFL++ is used on the KEM, signature, and AEAD APIs with corpus mutation to uncover edge‑case bugs.  
- **Reproducible builds** – All source is compiled with deterministic flags; build artifacts are signed and stored in an immutable artifact registry.  
- **Dependency pinning** – Third‑party libraries (e.g., liboqs, OpenSSL) are pinned to specific commit hashes verified against known‑good signatures.  
- **Hardware‑accelerator testing** – Side‑channel evaluations are performed on any ML‑KEM accelerator; the “Adams Bridge” result (full key recovery in 18 580 traces / 49.5 minutes) is used as a benchmark to ensure our countermeasures raise the required trace count beyond feasible limits.  
- **Supply‑chain integrity** – All binaries are signed with the owner’s root key; agents verify signatures before loading any module.

---

## 8. Phased delivery plan
| Phase | Scope | Deliverables | Exit criteria |
|-------|-------|--------------|----------------|
| **Phase 0** | Research & baseline | Threat model, reference implementation, test vectors | **Exit criteria:** All baseline test vectors pass; security review sign‑off |
| **Phase 1** | Core hybrid KEM & signature integration | Working TLS 1.3 handshake with HybridKeyShare, machine‑identity certificates | **Exit criteria:** Successful end‑to‑end encrypted transaction in a lab environment; no side‑channel leakage detected in TVLA |
| **Phase 2** | Delegation & audit log | Delegation token format, immutable audit log API, replay protection | **Exit criteria:** Auditable transaction flow with verified signatures; replay attacks rejected |
| **Phase 3** | Automated key lifecycle | HSM‑backed key generation, rotation scheduler, recovery workflow | **Exit criteria:** Rotation completes without service interruption; recovery test passes |
| **Phase 4** | Production hardening | Full side‑channel testing on accelerators, fault‑injection suite, fuzzing campaign | **Exit criteria:** No critical vulnerabilities found; quantitative leakage below 1 % of “Adams Bridge” benchmark |
| **Phase 5** | Deployment & monitoring | Roll‑out to production agents, monitoring dashboards, incident response playbooks | **Exit criteria:** All agents report suite `SecureAI/1`; operational alerts below defined thresholds for 30 days |

---

## 9. Risk register
| Risk | Likelihood | Impact | Mitigation | Revisit trigger |
|------|------------|--------|------------|-----------------|
| Break of ML‑KEM‑1024 via future quantum attack | Medium | High (confidentiality loss) | Hybrid with X448/P‑384; algorithm agility to switch KEM | Publication of a practical quantum break |
| Side‑channel leakage on hardware accelerator | High (given past attacks) | Medium | Masked implementations, TVLA, regular side‑channel testing | New side‑channel class discovered |
| Supply‑chain compromise of HSM firmware | Low | High | Signed firmware, reproducible builds, attestation | Detection of unsigned firmware in the field |
| Insider misuse of delegation tokens | Medium | Medium | Least‑authority token scopes, audit logs, automated revocation | Anomalous token usage pattern |
| Fault‑injection attack (Keyber) on KEM generation | Medium | High | Fault detection circuitry, continuous self‑tests | Release of a more efficient fault attack |
| Protocol downgrade due to misconfiguration | Low | Medium | Downgrade protection, strict suite negotiation | Mis‑negotiated suite observed in logs |
| Human policy error (e.g., too long rotation interval) | Low | Medium | Policy approval workflow, automated alerts on interval drift | Policy change request |
| Unexpected implementation bug causing nonce reuse | Low | High | Formal verification of nonce generation, runtime checks | Crash reports indicating nonce reuse |

---

## 10. What would change this plan
1. **Practical break of ML‑KEM‑1024** – If a public, practical attack at the named parameters is published, the hybrid KEM must be re‑negotiated to a stronger post‑quantum scheme (e.g., ML‑KEM‑768) while retaining the classical half. The rest of the protocol remains unchanged.
2. **Cheaper lattice estimate** – A significant reduction in the estimated security level of ML‑KEM‑1024 (e.g., new lattice reduction algorithms) would trigger an upgrade to the next‑generation suite (`SecureAI/2`) with larger parameters, but the hybrid design stays intact.
3. **New side‑channel class** – Discovery of a side‑channel that defeats current masking would require updated countermeasures and possibly a temporary suspension of hardware acceleration until mitigations are verified.
4. **Standard revision** – If FIPS 203 or FIPS 204 is revised, the suite identifier is incremented (e.g., `SecureAI/2`) and the negotiation list updated; legacy agents can be phased out.
5. **Agent‑identity compromise at scale** – Mass revocation of a compromised machine‑identity certificate forces a rapid rotation of all affected keys; the hybrid nature ensures that even if the post‑quantum half is compromised, the classical half still protects confidentiality.

In all cases, the **hybrid architecture** ensures that the surviving half continues to provide security, limiting the damage until a full migration is completed.

---

## 11. Open questions for the owner
1. **Rotation interval policy** – Do you prefer a fixed 90‑day rotation or a risk‑based adaptive schedule?
2. **Delegation token granularity** – What maximum depth of delegation chains is acceptable before requiring re‑attestation?
3. **Audit log retention** – How long must verifiable audit records be retained for compliance purposes?
4. **Hardware acceleration policy** – Should we mandate use of certified accelerators only, or allow software fallback in constrained environments?
5. **Incident response authority** – What level of automated response (e.g., immediate revocation) is permissible without human sign‑off?

--- 

*End of SecureAI Transaction Suite – Plan Document*
