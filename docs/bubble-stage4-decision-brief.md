# BUBBLE STAGE 4 — OWNER DECISION BRIEF

Date: 2026-12-05. Author: orchestrator session. Status: DECISION REQUESTED —
no live change has been made and none will be without an owner-minted approval.

## What Stage 3 closed

Reference implementation hardened and externally reviewed; verdict PASS
ACCEPTED by owner spot-check (register entry 40, chain head 0ed095e65c3b).
Sandbox surface: 136 unit tests + 75 frozen golden vectors, green on three
toolchains; parallel 5-lane re-verification in 18.6 s wall; ratchet cost
measured 5.02 s < 15 s budget; I10 negative control refuses without PQC.
Entry 41 adds the P6 failed-RNG conformance case (charter gap closed).

## What Stage 4 would be (charter v0.2 §5)

Live wiring, three strands, each owner-minted approval only:
1. Nightly refresh strand — scheduled era-key refresh on lab VMs.
2. Pack encryption — envelope/pack encryption in the live estate services.
3. Estate-service adoption — services adopt the Bubble suite under the
   migration-window rules (conformance-gated close, no silent swaps).

## What the owner issues, and what does not change

- Issuance: an HMAC-signed approval via the server control plane
  (operator key /etc/christine/operator-approval.key lane). Chat text does
  NOT issue it (charter §8); a verbal or chat "go" is recorded as intent only.
- Unchanged: server-side gates, retry boundary, singleton guards, evidence
  binding, the two-key split (worker key may only PASS/FAIL/BLOCKED an
  in-progress milestone; only the operator key moves a task out of
  COMPLETE/BLOCKED).
- Christine is not involved: her permissions remain removed per owner
  decision; Stage 4 wiring is estate work, not actor work.

## Risk notes

- Live wiring touches production-adjacent services (8020/8021 co-host the
  embedding load-balancer pair); any strand must keep short-burst load and
  health re-checks (T8 pattern).
- Destructive capability: shred/destroy paths remain sandbox-only until a
  separate, explicit owner approval names them. Stage 4 approval should NOT
  be read as granting destruction.
- Rollback: each strand should be individually revertible (feature-flag or
  config revert), per the owner's standing rule that operator access is
  never locked out.

## The decision

Approve Stage 4 (all three strands), approve a subset (name the strands),
or hold. If approved, the owner mints the approval through the control
plane; the orchestrator will then produce a per-strand execution plan with
acceptance criteria before any live change.

Recommendation: HOLD until the owner has read this brief; the sandbox work
is complete and stable, and there is no time pressure forcing Stage 4.