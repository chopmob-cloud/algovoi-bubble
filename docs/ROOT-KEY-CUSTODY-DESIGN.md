# Root-Key Custody + Crypto-Agility Wiring — Design Note

Status: **design only**. No code, no stub, no key material, no wiring
changes this session. This is item 10 of the overnight plan, descoped to
its own documented fallback ("ship the design section alone... do NOT ship
a half-wired `root_custody.py`"). Nothing in this note is implemented;
every reference to a function below is a proposed name, not existing code.

## 0. Correcting the brief's "Shamir" framing — now with full context

Confirmed again this session (`grep -rli shamir bubble/`): no Shamir
secret-sharing code exists anywhere in `bubble/src/`. There are exactly two
hits in the whole `bubble/` tree, and both explain the discrepancy:

- `bubble/README.md:10` — the product description says Bubble composes "an
  HKDF era ratchet, AES-256-GCM, ML-KEM-768, ML-DSA-65, X448 **and a Shamir
  threshold split**", but the same README states plainly: "This repository
  publishes the **composition-and-test half** of Bubble... The **operational
  core (sealing, custody, ledger, envelope, rotation, pack verification) is
  private and not shipped**."
- `docs/VIDEO-TRANSCRIPT.md:86` — "Shamir split" appears in a product demo
  transcript describing that same private core.

So the brief's "existing Shamir scheme" is real, but it lives in the
**private, unshipped custody module**, not in this public repository. Any
design written here must stand on what is actually present in
`bubble/src/` today — it must not assume, import, or depend on that private
module. This is why the design below is built entirely on
`composite_authority.py` and `shred_intent.py`, both of which ARE in this
repo and already mutation-proven.

## 1. Part A — crypto-agility wiring: `suite_registry.Registry` → `bubble_pki`

### Current state (as of this session, after F18)

- `bubble_pki.py` commits each cert's `alg` into the signed TBS (`_tbs_map`'s
  `"alg"` field) — the wire format already supports more than one algorithm
  string per cert; only the *registry of known ones* is a single-entry
  dict today: `_ALG_SUITE_MAP = {ALG: SIG_SUITE}` (`src/bubble_pki.py`).
- `_suite_for_alg(alg)` (F18, shipped this session) is the single lookup
  both signing (`BubbleCA._sign`) and verification (`_verify_cert_signature`)
  go through. **This function already generalises to N suites with zero
  further code changes** — adding a second `{alg: suite_id}` entry to
  `_ALG_SUITE_MAP` is sufficient on its own. This was the point of shipping
  F18 ahead of this item: the verification side of agility is DONE.
- `suite_registry.py`'s `Registry.negotiate(era) -> Suite` already models
  the missing half: *which* suite is in service for a given era, with
  `adopt()`/`shred()` lifecycle and `ResurrectionRefused` (a shredded suite
  can never come back). It has no notion of `bubble_pki.BubCert` at all
  today — the two modules do not import each other.

### What is still missing (not implemented, described only)

1. **Issuance-side suite selection.** `BubbleCA.issue()`/`self_sign()`
   hardcode `alg=ALG`. A wired version would accept an optional
   `suite_registry: Optional[suite_registry.Registry]` and, when given,
   call `registry.negotiate(era_start)` to obtain the in-service `Suite`,
   then resolve `Suite.suite_id` to the concrete `(alg, dsa_pk_len,
   kem_pk_len, ed_pk_len)` tuple that suite implies. This resolution table
   does not exist yet — `_ALG_SUITE_MAP` today maps `alg -> suite_id` for
   verification; issuance needs the *reverse* direction plus the primitive
   shape, which is a new, small lookup, not a reuse of `_ALG_SUITE_MAP` as-is.
2. **A second real suite to resolve to.** No second suite is defined
   anywhere in this repo today. `falcon_agility.py`'s
   `bubble-agility-falcon-v1` is explicitly demoted and isolated from the
   gated mutation matrix per this plan's item 9 — it must NOT be the second
   suite this wiring reaches for without the founder revisiting that
   isolation decision first. A hypothetical second suite for this design
   would have to be a second ML-DSA-65-compatible pairing (e.g. a future
   suite id over the same primitive family), not Falcon.
3. **Suite-shredded-but-still-issuing guard.** `Registry.shred()` is
   permanent, but nothing today stops `BubbleCA.issue()` from continuing to
   mint certs under a suite an operator shredded by mistake, once (1) and
   (2) exist. This would be a new guard (tentatively "F22") in a future
   item — not scoped here.

### Why this is safe to leave undone tonight

Every guard shipped this session (F16-F21) works today with exactly one
suite, and F18's lookup already carries the seam for a second suite without
needing to be touched again. Wiring (1)-(3) is additive, not corrective.

## 2. Part B — root-key custody on `composite_authority.py` + `shred_intent.py`

### The gap

`BubbleCA.__init__` takes a single `ml_dsa_private_key`/`ed25519_private_key`
pair directly from whoever calls it. There is no concept in `bubble_pki.py`
of "the" root being rotated — a rotation today is just "mint an entirely new
self-signed root and get it into `trust_anchors` by whatever process already
manages that list." Nothing stops a single compromised key from unilaterally
producing a new "root" that looks legitimate if an operator naively adds it.

### The design

A root key rotation is modelled as a **composite-authority act**, exactly as
the plan frames it: not a single CA self-operation, but a k-of-n lineage
co-sign, using `composite_authority.CompositeAuthority` **by direct delegation**,
not reimplementation.

- `propose_rotation(old_root_cert, new_classical_pk, new_pqc_pk, *, nonce)`
  (proposed name, not implemented) would build a challenge binding
  `old_root_cert.cert_digest()`, the two new public keys, and a
  caller-supplied nonce. The nonce is not optional: `composite_authority.py`'s
  own docstring states the replay bound is the challenge itself ("a caller
  that reuses the same challenge leaves proofs replayable for the life of
  that era"), so a rotation-proposal helper that forgot the nonce would be
  building an unaudited weakness on top of an audited primitive.
- `approve_rotation(authority: CompositeAuthority, challenge: bytes,
  proofs: Iterable[AuthorityProof])` (proposed name) would do nothing but
  call `authority.authorize(challenge, proofs)` and propagate its result or
  its `AuthorityError` verbatim. **Zero cryptographic logic of its own** —
  threshold counting, era-binding, distinct-lineage dedup, and hybrid
  signature verification are 100% `CompositeAuthority`'s job, already
  mutation-proven by `tools/authority_mutation_check.py` (14/14 this
  session). A future `root_custody.py` built this way inherits that proof
  by composition — its own test would demonstrate the call-through, not
  re-derive the guarantee.
- Each stakeholder required to co-sign a rotation (e.g. one `Lineage` per
  integration officer or custody device) registers exactly as
  `CompositeAuthority.__init__` already requires: a classical + PQC key
  pair, with duplicate-lineage-id and duplicate-key refusal already
  enforced (`AUTH-duplicate-lineage-id`, `AUTH-shared-classical-key`,
  `AUTH-shared-pqc-key` — all already mutation-proven).

### Why `shred_intent.py` is cited, and how (precedent, not a dependency)

The plan names `shred_intent.py`'s "quorum-of-distinct-keys pattern"
alongside `composite_authority.py`. Reading both confirms they independently
arrived at the **same principle**: count distinct KEYS, not distinct labels.

- `shred_intent.evaluate()`: "I9 independence counts DISTINCT KEYS, not
  distinct labels... two verifier ids sharing one key are one independent
  voice, not two" — implemented via
  `verifiers.add(vpub.public_bytes_raw())`.
- `composite_authority.CompositeAuthority.__init__`: refuses registering a
  lineage whose `classical_pk` or `pqc_pk` is already registered under a
  different `lineage_id` (`seen_classical`/`seen_pqc`).

This is the SAME discipline, independently audited in two different
domains (era destruction vs. authority acts). Root-key custody's k-of-n
should inherit it via `CompositeAuthority`, which already implements it for
exactly this domain (authority acts) — `shred_intent.py`'s own functions
(`evaluate`, `sign_signal`, the verifier registry) are **not** called by
this design; its domain is era destruction, not key rotation. It is cited
here as the precedent that makes "distinct keys, not distinct labels" an
established, intentional, twice-audited principle in this codebase, so a
future `root_custody.py` has a second independent confirmation that this is
the right rule, not a novel one invented for root custody alone.

### No new crypto surface

`propose_rotation`/`approve_rotation` would do no signing or verification of
their own; they shape a challenge and hand it to `CompositeAuthority`, which
uses only `sign_binding` (already audited, already KAT-covered). A future
implementation's own acceptance check is a grep for any new import of a
signature primitive outside `sign_binding` in `root_custody.py` — this note
predicts that grep returns nothing, because the design has nothing to import.

### Explicitly out of scope for this design

- **Where the new root cert actually reaches every verifier's
  `trust_anchors` list** after a rotation is authorized. `bubble_pki.py` has
  no concept of a managed, distributed `trust_anchors` set — each caller
  passes its own list into `verify_chain()`. Propagating a rotation is a
  distribution/consensus problem with no existing primitive in this repo to
  build on, and is not addressed here.
- **Hardware/HSM custody of the lineage keys themselves.** Out of scope per
  the sandbox-reference-model boundary (Stage 4 HOLD), same as everywhere
  else in this repo.
- **The private Shamir-based custody module** referenced in the README/demo
  transcript. This design does not assume its existence, its API, or its
  availability, and does not attempt to reconcile with it.

## 3. What this note explicitly does NOT do

No file under `bubble/src/` was created or modified for this item. No
`root_custody.py`, no `test_root_custody.py`. Per the plan's own fallback:
an absent stub is safer than a half-wired one that imports
`composite_authority` but doesn't call through correctly. This note is the
full deliverable for item 10 this session.
