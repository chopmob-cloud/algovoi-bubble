# SATS‑SEAL — the algorithm that secures the process

SATS‑SEAL binds every stage of the pipeline (plan → build → test → validate → security → hack → bench)
into a **signed, hash‑chained evidence ledger** whose acceptance is a single computed boolean. No stage
is trusted because a model says it passed; it is trusted because the predicate recomputes from bytes on disk.

No new primitive is invented. The construction is standard composition: ML‑DSA‑87 signatures, SHA‑512
chaining, SHA‑256 subject hashing, and one arithmetic risk functional.

## 1. Claim

Each stage emits a claim over exactly these fields:

    c_i = (index, prev_hash, stage, artifact_path, subject_sha256,
           gate_cmd, gate_rc, gate_log_path, gate_log_sha256,
           model_id, host, ts, residual_risk)

canonical bytes: `json.dumps(c_i, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.

## 2. Binding

    σ_i = Sign_MLDSA87(sk, canonical(c_i))
    b_i = SHA512( bytes(prev_hash_i) ‖ canonical(c_i) ‖ bytes(σ_i) )

with `prev_hash_0 = 0^128` and `prev_hash_i = b_{i-1}`. A block is therefore bound to its content,
its signature and every block before it.

## 3. Acceptance predicate

    A(L) = ⋀_i  [ prev_hash_i = b_{i-1} ]                 (link)
              ∧ [ b_i recomputes exactly ]                (integrity)
              ∧ [ Verify(pk, canonical(c_i), σ_i) ]       (authenticity)
              ∧ [ SHA256(artifact_path_i) = subject_sha256_i ]   (artifact unchanged NOW)
              ∧ [ gate_rc_i = 0 ]                         (gate actually passed)
              ∧ [ gate_log_path_i = ∅ ∨ ( SHA256(log_i) = gate_log_sha256_i
                                          ∧ |log_i| > 0 ) ]  (transcript unchanged, and not empty)
          ∧ [ stages = (plan, build, test, validate, security, hack, bench) exactly, in order ]
          ∧ [ ρ ≤ τ ]

Any single failure flips `ok` to False and names the reason. Deleting a block breaks the link;
reordering breaks stage order and links; editing a claim breaks the signature; swapping an artifact
breaks the subject hash; rewriting a transcript breaks the log hash.

## 4. Risk functional

Each stage declares its residual risk p_i ∈ [0,1] (what the gate did *not* prove). The ledger's
cumulative risk is the probability that at least one residual failure is present:

    ρ = 1 − Π_i (1 − p_i)

Accept iff ρ ≤ τ (τ = 0.05). Current ledger: 7 stages, ρ = 0.0442 → PASS.

## 5. Why this is the "AI mathematics" part

The model is an untrusted prover. The algorithm is a total function

    A : Evidence* → {PASS, FAIL} × Reasons

computed from signed bytes, so an AI cannot self‑certify: its only agency is to produce evidence that
survives `A`. Where the model is weakest — plausible‑looking but unverified output — the predicate
has no notion of plausibility at all, only recomputation.

## 6. Independent reproduction (v1.1) and transcript binding (v1.2)

A single host sealing its own work proves only that host's word. Each stage therefore carries
**reproduction** blocks: `kind=reproduction`, `stage`, `subject_block` (the stage block it confirms),
`host`, `verdict`, `transcript_sha256`, `transcript_path`, chained and signed exactly like stage blocks.

`verify(..., require_reproductions=True, min_reproductions=k)` additionally requires, for every stage,
at least k PASS reproductions from a host **different** from the stage's own host, with the transcript
file on disk still hashing to the recorded value. Tampering with a worker's transcript drops that
stage's independent count and fails the ledger.

Current ledger: 7 stages on `cg66`, reproduced on both GPU workers (8020, 8021), k=2.

**Correction (2026-12-01):** that k=2 verdict does not re-prove from the shipped bundle. The
ledger verifies under its sealing key (epoch 1, fingerprint `a20dc3ec…`) for all 21 block
signatures, but two of the fourteen reproduction transcripts no longer hash to their recorded
values, so `verify(require_reproductions=True, min_reproductions=2)` returns False with
`stage 'test' has 0 independent reproduction(s); need 2`. The ledger also contains one gate
log that records zero bytes (the security stage), which the predicate now refuses. Both are
set out with their hashes in `LEDGER-EVIDENCE.md`, together with why neither can be repaired
without the destroyed epoch-1 private key.

## 7. Known limits (honest)

- A host that holds the signing key can seal bad work. The reproduction layer is the mitigation and is
  now wired and exercised (8020/8021), but k‑of‑n is only as strong as the independence of the hosts;
  all three share the same operator and network.
- `ρ` is only as honest as the `p_i` declared per stage. The values are policy, not measurement.
- The seal proves *what ran and what it produced*, not that the tests are sufficient.
- `transcript_path` in the ledger is an absolute host-local path, so the ledger currently re-verifies
  on the host that wrote it; making the ledger portable across hosts needs relative paths (v1.3).
- This secures the process; it does not make SATS/1 production cryptography.

## 8. Measured (2026-12-01, same frozen core `b928eab45b429c2f`)

| host | full handshake/s | ML‑KEM decap/s | ML‑DSA sign/s | AES‑GCM enc MB/s |
|---|---|---|---|---|
| cg66 (Windows, CPU) | 433 | 11.9k | 811 | 2.4k |
| 8020 (VM, 6 vCPU) | 1068 | 28.6k | 1024 | 7.3k |
| 8021 (VM, 6 vCPU) | 885 | 22.9k | 892 | 3.5k |

