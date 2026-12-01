# Advisory to .239: what AI actually breaks, and what SATS must do about it

**Audience:** the .239 build lane. **Scope:** SATS/1, its handshake, its seal, and the way we ship both.
**Date:** 2026-12-01. Sources are listed at the end; nothing here is a claim about our own code that a
gate does not already test.

## 1. The honest threat model: AI does not break the mathematics

No published result shows an LLM breaking ML-KEM-1024, ML-DSA-87, X448, AES-256-GCM or SHA-256.
Benchmarks of models against classical ciphers (CipherBank, ACL 2025) show most frontier models
scoring in the single digits to low tens on real cipher tasks; the failures are structural, not
effort-related. Treat any claim that "an AI cracked the PQC" as unsupported unless it arrives with a
recovered key and a transcript.

What AI changes is the **cost of everything around the mathematics**:

1. **Implementation bug discovery.** LLM agents write parsers, fuzz harnesses, differential tests and
   exploit scripts at near-zero marginal cost. Our own campaign is an example: `sats_fuzz.py` found a
   `struct.error` escape in the hello parser within minutes of existing.
2. **Side-channel automation.** GPT-4 and successors have been shown to generate working correlation
   power analysis and timing attacks semi-autonomously (Waligóra, IJET 2025), and SCA-GPT reports
   90–95 % success on standard-conformant side-channel assessments across 13 datasets with three
   LLMs (IACR ePrint 2025/1643). The barrier is no longer expertise; it is access to the target.
3. **Attack orchestration.** ARTEX is the clearest case: a Go multi-agent harness that turns a
   natural-language goal into recon, exploitation and lateral movement, model-agnostic (Claude, GPT,
   DeepSeek, GLM, Grok, Kimi), with an asset graph, a per-tool-call guard and a traffic-noise
   governor. The FBI's FLASH-20261113-001 records use since August 2026 across financial services,
   government, technology, defence and telecoms, with time-to-privileged-access under three hours in
   some intrusions, and Microsoft has linked six tracked groups to it. It ships no model and no
   crypto capability — it accelerates **operational** compromise: exposed consoles, default
   credentials, unpatched services, stolen keys, supply-chain footholds.
4. **Key and prompt leakage.** The Amazon-reported case is the one that matters most to us: agents
   stole model API keys and used them to pay for more inference. Secrets that live in prompts,
   environment variables, logs or transcripts are the actual attack surface.

**Conclusion for SATS:** the cipher is not the weak link. The parser, the timing, the key handling,
the deployment and the transcript are. Every countermeasure below targets one of those five.

## 2. What this means concretely for SATS

| Attack class AI makes cheap | Does it apply to SATS? | Why / why not |
|---|---|---|
| Cipher cryptanalysis | No | Standard primitives, NIST category 5 parameters; no new primitive was designed |
| Parser fuzzing / malformed input | **Yes** | Found one real defect already (`struct.error` on 9–11 byte hello) |
| Timing / oracle attacks on tag compare | **Yes** | Only if the confirm-tag comparison or error paths are non-uniform |
| Downgrade / suite confusion | **Yes** | Negotiation logic is ours, not the library's |
| Nonce reuse / RNG weakness | **Yes** | Random 12-byte nonces; birthday bound at high volume |
| Key material in logs/transcripts/prompts | **Yes** | The seal stores hashes, but the harness could regress that |
| Supply chain (dependency substitution) | **Yes** | `cryptography` wheel is the trust anchor on three hosts |
| Network exploitation of the SATS hosts | **Yes, operationally** | ARTEX-class tooling, not cryptography |
| Quantum attack on X448 alone | Out of model | X448 is hybrid-wrapped by ML-KEM-1024; both must fall |

## 3. Countermeasures, in the order they should be built

**C1 — Uniform failure surface.** Every rejection returns the same error class with the same
observable work: no early exit on tag mismatch, no distinct message for "bad tag" vs "bad length",
no timing difference between "wrong key" and "corrupt ciphertext". Gates: timing distribution test
(20 000 samples, mean difference < 5 %), and a test that the same mutated input returns identical
exception text regardless of which check fires.

**C2 — Nonce discipline.** Random 96-bit nonces are fine only while the volume is bounded; state the
bound explicitly (2^32 messages per key gives a ~2^-33 collision probability) and enforce a rekey or
counter-nonce path above it. Gate: a test that the documented bound exists in code, and a monitor
that counts encryptions per key.

**C3 — Secrets never enter text.** No key, seed or private scalar in a prompt, log, transcript,
exception message, or ledger field. The seal already stores hashes only; make that a gate: scan every
transcript and ledger line for anything that decodes to key material or matches a key-format
heuristic.

**C4 — Make the attacker cheap to run and the gate impossible to fool.** AI's advantage is volume of
candidate attacks. Our counter is that each candidate is one command against a deterministic gate
that includes positive controls. Keep `--check-red` mandatory: a gate that cannot fail is not a gate.

**C5 — Model-diverse red team, deterministic judge.** Use the local models on 8020/8021 (phi3,
bonsai-2:9b) and gpt-oss on .239 as *candidate generators* only. They propose attacks; the gate
decides. This is the direct counter to "a cheaper model found something we did not test for": three
different models proposing, one fixed predicate judging.

**C6 — Supply-chain pinning.** Pin `cryptography==50.0.1` with a wheel hash, verify it on every host
before any gate runs, and fail closed if it differs. Reproduce the artifact on all three hosts and
compare sha256; a build that differs is not the artifact we tested.

**C7 — Operational containment (the ARTEX lesson).** Nothing in `/opt/sats` should listen on a
socket. No SATS service, no debug port, no admin console. The PVE `qm guest exec` lane is root-only
and not reachable from the lab network. If a console must exist, it gets authentication, rate
limiting, egress control and an audit log *before* it gets a feature. Assume an agent will fingerprint
it and try default credentials within minutes of it appearing.

**C8 — Prove the primitives are untouched.** Known-answer tests for everything we call: HKDF-SHA256,
SHA-256/512, AES-256-GCM, ML-KEM-1024, ML-DSA-87 against published vectors. If a model ever "helpfully
optimises" a primitive, the KAT breaks before the seal does.

**C9 — Keep the seal honest about AI's role.** No stage may pass because a model said so. Stage
verdicts come from exit codes and hashes; model output is an artifact under test, never a judge.

## 4. What I am asking .239 to build (next tranches)

- **T13 `sats_redteam.py`** — ten deterministic protocol attacks (nonce reuse, cross-session key
  reuse, transcript substitution, field swap, downgrade, replay, truncation, unknown suite,
  confirm-tag oracle, key-length confusion). Every attack must be blocked; a deliberately vulnerable
  variant must be broken by the same harness (positive control).
- **T14 `test_ops.py`** — operational exposure: assert no SATS process listens on a socket, no key
  material appears in any artifact or transcript, and the dependency pin matches on all three hosts.
- **T9 timing** (already planned) is the gate that backs C1.

## 5. What this advisory does *not* claim

- That SATS is unbreakable. It is not, and no test here would show that.
- That ARTEX targets us. There is no evidence of that; it is used here as the shape of the threat.
- That LLMs are close to breaking PQC. The published evidence says the opposite.

## 6. The capture model: when the key leaves the bubble

Everything above still assumes the key stays where it was generated. Drop that assumption and the
argument changes shape, not merely strength.

**The reduction is void.** A stolen ML-DSA-87 key produces signatures that verify perfectly. No
check inside the protocol can separate the owner from the thief, because the check *is* the
signature. Once the device is in an adversary's hands, "unforgeable under EUF-CMA" describes an
adversary who does not have the key — precisely the adversary we no longer have.

**So the concern gets stronger, in three specific ways:**

1. **Capture turns yesterday's traffic into tomorrow's plaintext.** A long-lived key taken today
   retroactively opens everything it ever protected. This is why SATS/1 derives every session key
   ephemerally and erases the ephemeral: capture must buy the future only, never the past. The
   harvest-now-decrypt-later argument that motivates PQC is the same argument, one layer down.
2. **Nothing is provable any more, so assurance has to be bounded and measured.** The honest
   question is not "is it secure" but "what does capture of one device buy?" The answer must be
   small, quantified and enforced: one bubble, subsequent sessions only, detectably.
3. **PQC enlarges the physical target while it removes the mathematical one.** ML-KEM-1024
   ciphertexts (~1.6 kB) and ML-DSA-87 signatures (~4.6 kB) put more key-dependent data through
   more bus cycles per handshake than the classical suites they replace. Side-channel and fault
   adversaries get a bigger sample, not a smaller one. An AI-driven harness needs more traces than a
   human would — but it can take them.

**The structural answer is k-of-n, not a stronger primitive.** Bubbles are independent seals, each
with its own key and its own evidence. Merging them yields an object that is only valid while at
least k children still verify. Capture of fewer than k costs the attacker a bounded amount and is
recorded; capture of k ends the model — that limit is stated, not hidden. Rotation bounds future
exposure; forward secrecy bounds past exposure; re-attestation turns silent capture into a visible
discontinuity.

**What remains true:** the accepted assurance rests on standard primitives (ML-KEM-1024, ML-DSA-87,
X448, SHAKE-256, HKDF-SHA-256). We design no new cryptographic primitive; our own contribution is
the protocol and its composition.

## Sources

- FBI FLASH-20261113-001 on ARTEX, as reported by PlayCISO (17 Nov 2026) and Decrypt (25 Nov 2026).
- "Inside ARTEX: a technical teardown", Exaforce, 26 Nov 2026 (architecture, guard, egress, agent roles).
- Waligóra, "Large Language Models in Side-Channel Cryptanalysis", IJET vol. 71 no. 2, 2025.
- SCA-GPT, IACR ePrint 2025/1643 (LLM agent for standard-conformant side-channel evaluation).
- CipherBank, Findings of ACL 2025 (LLM performance on classical ciphers).
- "Wiretapping LLMs", IACR ePrint 2025/167 (network side channels in LLM services).
