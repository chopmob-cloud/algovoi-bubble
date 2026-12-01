# Where the bubble fits in chopmob-cloud — and where it must not go

Read from the repositories themselves (README of each repo under `chopmob-cloud`, fetched 2026-12-01):
`avm-proofpack`, `avm-mesh`, `avm-ac2`, `ap2-pq-conformance`, `algovoi-substrate`, `algovoi-waf`,
`algovoi-vcs`, `algovoi-secure-hub`, `algovoi-verify-it-yourself`, `avm-effectproof`,
`avm-algovoi-falcon`, `algovoi-rfc9421-signer`.

The estate there is already strong at the things the bubble is weak at: byte-parity across languages,
offline verification, post-quantum primitives, fail-closed archives. The bubble is not a competitor to
any of it. It contributes one axis none of those repos has: **time and habitat inside the artifact**.

## The line that decides everything

| | authority | evidence |
|---|---|---|
| examples | AC2 consent, AP2 mandate, x402 payment authorisation, session grant | proofpack bundle, mesh settlement receipt, VCS archived record |
| lifetime | must end | must never end |
| portability | must not travel | must travel |
| bubble treatment | epoch-sealed, habitat-bound, refused past a window | sealed, **no epoch, no habitat** |

Put the ratchet on evidence and you have destroyed the product: a proofpack that expires is a
proofpack nobody can audit in five years, and *"re-check it forever"* is the sentence the whole repo
is built on. Put no ratchet on authority and you have the replay class the WAF already fights with
regex and clocks. Two subsystems, one boundary, enforced in code (the probe asserts that
`open_evidence` has no epoch parameter at all).

## Four real fits, ranked

### 1. A provable capture deadline — `avm-proofpack`

The README states the operational reality plainly:

> Non-archival nodes serve proof material for roughly the most recent 1,000 rounds only. Evidence must
> therefore be captured near settlement time and stored; it cannot be fetched years later on demand.

and then asks the operator to *"Capture promptly."* That is a convention. Nothing in the bundle proves
the capture happened inside the window, so a bundle assembled late — by a witness that was offline, or
by a party who reconstructed the round from an archival node months afterwards — is
indistinguishable from an honest one.

An epoch stamp fixes exactly this: the custody chain records that era *e* was live during rounds
*[a, b]*, the bundle carries *e* under signature, and any verifier can check *e* against the pinned
chain. "Captured in time" becomes a fact instead of a promise, and a late capture becomes detectable
rather than merely unlikely. This is a new capability, not a port.

### 2. Freshness that survives leaving the path — `algovoi-waf` + AP2 + x402

The WAF's payment controls are the closest thing in the estate to the bubble's `min_epoch` floor:

> **freshness** — `issuedAt` within `max_payment_age_seconds`, and not future-dated beyond
> `payment_clock_skew_seconds` (replay / pre-signing defence, both `REJECT_PAYMENT_EXPIRED`);
> **binding** — the reference must match the terms the task demands: same merchant (`payTo`), `network`,
> `asset`, and an amount that covers the demand.

Three structural limits, none of them the WAF's fault:

- the verifier must trust its **own clock** (hence the skew allowance, hence the window);
- freshness exists only **while the WAF is in the path** — the same authorisation presented elsewhere
  is judged by whatever that elsewhere does;
- the authorisation is **not self-describing**: nothing in the artifact says "good until era e+30".

An epoch-sealed authority has none of those properties. Expiry is intrinsic to the bytes, checked by
`open_authority(..., current_epoch, window)` against a signed chain rather than a wall clock, and it
holds wherever the artifact is presented. The WAF's check becomes defence in depth instead of the only
defence. This is the highest-value overlap in the list, because it is a class of bug the WAF can only
patch at the edge.

### 3. Consent that cannot be lifted to another chain — `avm-ac2`

AC2 already distinguishes what a consent *establishes* from what it does not
(`consent_present` → `sender_bound` → `consensus_bound`), which is the same honesty discipline as our
claims table. What the consent block cannot do today is refuse to be used elsewhere: it is verified
against a settlement's canonical payload, but the artifact itself has no opinion about which chain,
anchor or caller it belongs to.

Sealing the consent with a habitat of `{chain, anchor, caller}` makes cross-chain and cross-tenant
reuse a cryptographic refusal — the AAD will not open — rather than a check somebody has to remember to
run. It is the `REJECT_TENANCY` class, prevented at the artifact instead of masked at the gateway.

### 4. Retention and destruction you can prove — `algovoi-vcs`

VCS already seals records with ML-KEM-1024, signs with Falcon-1024/ML-DSA-65, timestamps with RFC 3161
and archives write-once. What it has no primitive for is **cryptographic erasure**: retention is a
storage policy, and "we deleted the rows" is a weak answer to a DSAR or an erasure order, because the
bytes may survive in a backup.

A rolling era store changes that: destroy the era key, and everything sealed under that era is
unreadable everywhere it was copied — with a tombstone that proves the destruction happened and blocks
resurrection. Two hard rules for a compliance product: a legal hold must be able to **block** a
prune (policy input, not a crypto detail), and the erasure claim must stay honest — filesystem delete
is logical, so if physical erasure is promised, the era keys belong in an HSM/KMS that supports destroy.

## Where the bubble does not help

- **It is not a timestamp.** RFC 3161 gives an external, trusted "this existed at T". An epoch proves
  ordering and liveness inside *our* chain, which is a different claim. VCS needs both.
- **It is not confidentiality.** ML-KEM sealing already answers that. The bubble adds who/where/when,
  not secrecy.
- **It does not make a receipt true.** The trust root stays the genesis hash you pin — mesh says it
  correctly.
- **It must not touch evidence.** Restated because it is the one mistake that would be expensive.

## What is being built now

| job | lane | artefact | state |
|---|---|---|---|
| retained-era store (`epoch_store.py`) | .239 **8020** | 91 eras sealed under a vault key, rolling destroy, tombstones | dispatched behind a 15-test gate |
| overlap probe (`overlap_probe.py`) | .239 **8021** | authority vs evidence on AlgoVoi shapes, 12-test gate incl. a signature check on `open_evidence` | dispatched behind a 12-test gate |

Both dry-run against references before dispatch, per the usual contract.
