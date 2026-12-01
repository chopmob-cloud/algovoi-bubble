# Phase E — plan, and what a hostile reviewer will go for first

Written after checking the live tree, not from the design story. Three facts from the code shape the
whole phase; they are listed first because they reorder the roadmap.

| check | result |
|---|---|
| operator private key | `sats/keys/key.priv.pem`, mode **0644**, inside the working directory |
| signature domain separation | **none** — every call is `priv.sign(canonical)` with no context tag (`sats_seal.py:272,365`, `constellation.py:44`, `bubble_sign.py:29`, `device_nonce.py:76`) |
| freshness | manifest carries only a constant `"version": 1` — no epoch, no `issued_at`, no `not_after` |

## 1. What they will attack, in the order they will attack it

Ordered by "how fast a competent reviewer kills the claim", not by effort.

### Tier 1 — structural, and we would lose today

**A1. The private key is a plaintext file beside the code, world-readable.**
Any reviewer starts here, because everything else is downstream of it. One `cp` owns the root of
trust. The whole k-of-n shard story protects a *different* key (the material being sharded) while the
operator key that signs roots, manifests and blocks sits at 0644. Our own honest answer today is: the
custody model covers the sharded secret and not the signing key.

**A2. No domain separation.**
ML-DSA-87 takes a context string; we pass none. So a valid signature over a manifest, a root bubble, a
ledger block and a device nonce all authenticate the same way. The attack is not "forge a signature" —
it is "get a signature the operator will produce anyway, over bytes you control, and present it as a
different artefact". Whether it lands depends on whether two artefact types can be made to produce
identical canonical bytes. That is a *canonicalisation* question, and it is a collision we get to choose
whether to risk. Cheap to close, fatal to leave.

**A3. Rotation does not invalidate anything.**
`rotation.py` bumps `new_root["version"]`, but no bubble records which root version sealed it and no
verifier knows which root is current. So a bubble sealed before a device was revoked verifies forever,
and an adversary holding a pre-revocation root is indistinguishable from an honest peer. "Revocation"
currently means "a second root file exists". A reviewer will call this cosmetic, and be right.

**A4. The root is signed by one key.**
`constellation.publish` signs the root with the operator key alone. The root is the artefact that
declares `k` and `n`. So the operator key can issue a root saying `k=1, n=1` over the real public key —
a legitimate-looking threshold downgrade that every verifier will accept, because the signature is
valid. The defence cannot be "the operator would not do that"; it has to be structural: a root is only
valid with k shard attestations, or the downgrade is detectable because the previous root is pinned.

### Tier 2 — protocol composition, needs work to be sure

**B1. Canonicalisation ambiguity.** The chain hashes `json.dumps(sort_keys=True)` output. Any field
with two legal encodings (`1` vs `1.0`, `"\u00e9"` vs the literal, duplicate keys, `NaN`, `-0.0`)
gives two ledgers with one parse. Our fuzzer mutates bytes; it does not mutate *structure*.

**B2. Reconstruction is a single-process window.** If `k` shards are combined in one process, the full
private key exists in RAM on one host for that window: core dump, swap, crash reporter, memory
scavenging. Our claim has to be "an attacker needs k devices, or one successful capture of the
reconstruction host at the right moment", and that second clause needs a control (mlocked memory,
no-core, audited ceremony, immediate erase) and a test.

**B3. Replay and rollback of the archive.** No `issued_at`, no monotonic epoch, no transparency anchor.
An old bubble re-inserted into `archive/` passes the daily check. Freshness is currently
operator-enforced, not verifiable — that is a legitimate design choice, but it must be *stated*, and
`verify_all` should at least report the newest and oldest stamp it saw.

**B4. Resource exhaustion.** A hostile bubble with a million blocks or a 2 GB artefact is a DoS on the
daily check. No limits today.

**B5. Path handling inside bubbles.** We closed the transcript hole; the class is not closed. `*_path`
with `..`, absolute paths, symlinks, UNC, drive-relative, and Windows case-collisions all need a
property test, not another hand-written case.

### Tier 3 — the claims themselves

**C1. "NIST category 5" is a classification of primitives, not of the system.** ML-DSA-87 and
ML-KEM-1024 are category 5; a protocol built from them has no NIST category. A reviewer will read our
document as claiming otherwise. The fix is wording, and it costs us nothing to be precise.

**C2. Residual risk arithmetic.** `1 − ∏(1 − rᵢ)` is a bookkeeping convention, not an estimate of the
probability of compromise. Presenting it as a number invites a calibration question we cannot answer.
Frame it as a budget the operator sets, not a measurement.

**C3. "Capture invalidates the mathematical security model."** True and useful, but it must be spelled
out: capture of one device removes one shard; capture of k removes the secret; the system buys time and
detectability, not immunity. Vague invocations of capture read as hand-waving.

**C4. The human shard.** The strongest technical control loses to an operator who is asked to approve
"one routine reconstruction" by a persuasive model. A jailbroken model is a persuasion engine, so the
approval gate must be structurally separate from the conversational channel — which is the same rule
the Christine contract already enforces server-side.

## 2. Phase E work packages

Each is a gate plus a lane job plus live evidence on 8020/8021, same as Phases A–D. Ordering is
deliberate: E1 first because it is the cheapest real improvement to the actual security of the thing.

| id | work | gate (what must be red first) | lane | evidence |
|---|---|---|---|---|
| **E1** | **Key custody.** Move `key.priv.pem` out of the repo to a custody dir (0600, ACL, outside working tree); refuse to seal if the signing key resolves inside the tree; refuse if mode is group/world-readable; scan that no key material is in the archive or any bubble | seal/bubble_sign/constellation **refuse** an in-tree key; refuse a 0644 key; a scan finds zero PEM private keys under the working tree | orchestrator | red on today's tree, green after |
| **E2** | **Domain separation.** Tag every signature (`sats1/root`, `sats1/manifest`, `sats1/block`, `sats1/nonce`) via ML-DSA `ctx` or a length-prefixed prefix inside the signed bytes; verify rejects a tag mismatch | all 12 ordered cross-type transplants fail; a block signature presented as a manifest signature is rejected | .239 | 12/12 transplants caught |
| **E3** | **Canonicalisation hardening.** One canonical encoder (`sort_keys`, fixed separators, `allow_nan=False`, integer-only numerics, NFC strings, duplicate-key rejection) used by hash and signature paths alike | structural fuzz: 1 000 generated ledgers with alternate-but-equivalent encodings must all verify identically or be rejected; no two encodings may hash differently while parsing the same | .239 | 1 000 cases, 0 divergences |
| **E4** | **Root binding + downgrade.** Root valid only with k shard attestations (or a pinned previous root); root must commit `k`, `n`, device ids, threshold, and the public key | attacker-signed `k=1` root for the real public key is rejected; root missing any commitment field is rejected; k-downgrade and root-substitution both caught | .239 | live attack on 8020 |
| **E5** | **Freshness + epoch.** Manifest carries `root_version` and `issued_at`; `verify_all` reports newest/oldest and flags a bubble sealed under a superseded root; archive records the current root | replaying a pre-revocation bubble is **reported** (STALE/FAIL, per your decision below), not silently PASS | .239 + your policy call | replay demo |
| **E6** | **Resource limits + path property tests.** Caps on blocks/artefact size/path depth; 10 000 generated hostile names | every hostile name is refused; an oversized bubble is refused, not processed | .239 | 10 000/10 000 |
| **E7** | **Claim table and reviewer brief.** "What we claim / what we don't / what a capture does", with the category-5 wording corrected, residual-risk reframed as a budget, and one runnable script per row | every row of the table has a command that demonstrates it | orchestrator | the document itself |

`d1f` (bench + advisory v2) folds into E7 as the evidence section — bench numbers belong in the brief,
not in a separate artefact.

## 3. Three decisions I need before starting

1. **Where does the signing key live once it leaves the tree?** Options: a custody directory outside
   `local/` with a passphrase-wrapped PEM; the OS keystore; or a YubiKey-style external token (largest
   change, strongest answer). This decides whether E1 is a morning or a week.
2. **Freshness policy:** should a bubble sealed under a superseded root be a FAIL or a reported STALE?
   FAIL is simpler and harsher (old evidence stops verifying the moment you rotate); STALE keeps the
   archive verifiable and puts the judgement on the operator.
3. **Does the root become threshold-signed (E4)?** If yes, `constellation.publish` needs k shards
   present at root-issue time, which changes the ceremony. If no, we must say plainly that the operator
   key alone can author a threshold downgrade, and that the control is the pinned previous root.

## 4. What I would not do yet

- No new primitives, no threshold signature scheme of our own. Threshold ML-DSA is an active research
  area; composing a home-made one would be exactly the mistake the design rule forbids.
- No transparency log. It is the right answer to A3/E5 at scale, but it is a service with its own
  availability problem, and it should not be built to satisfy a review.
- No hardening of the .239 lane itself in this phase. Its failure modes are visible (truncation,
  fabrication) and gated; they are not the thing standing between us and a defensible design.
