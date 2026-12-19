# Root-Key Custody + Crypto-Agility Wiring — Design Note

Status: **sandbox implementation shipped; live custody unshipped.** This note
began as item 10 of the overnight plan, descoped to its own documented fallback
("ship the design section alone... do NOT ship a half-wired `root_custody.py`").
The sandbox reference model now ships: `src/root_custody.py` implements
`propose_rotation`/`approve_rotation` and `tests/test_root_custody.py` covers it
(root-custody mutation battery 6/6, `tools/root_custody_mutation_check.py`).
Part A's crypto-agility wiring also ships in `src/bubble_pki.py` with the F22
shredded-suite guard. The operational core also ships in `src/` as of v0.5.0.
As of v0.8.0, plain Shamir and X448 ship in `shamir_split.py` and
`x448_agility.py`, and the HSM adapters exist (v0.7.0); HSM-backed live custody and Stage 4 issuance are outside the v1.0.0 scope and adopter-owned; no live key material or live wiring is included.

## 0. Correcting the brief's "Shamir" framing — now with full context

At the time of writing (before v0.8.0), no Shamir secret-sharing code existed
in `src/` (`grep -rnE "X448|Shamir" src` returned no hits), and the README
stated that X448 and the Shamir threshold split were not shipped in this
edition; `docs/VIDEO-TRANSCRIPT.md:86` is a verbatim product-demo transcript
describing the wider unshipped custody design. As of v0.8.0 the public edition
ships plain Shamir in `shamir_split.py` and X448 in `x448_agility.py`; the
design below still does not depend on them.

So the brief's "existing Shamir scheme" is real, but it lives in an
**unshipped custody module**, not in this repository. The design below stands
on what is present in `src/` today — it does not assume, import, or depend on
that unshipped module. This is why it is built entirely on
`composite_authority.py` and `shred_intent.py`, both of which ARE in this
repo and already mutation-proven.

## 1. Part A — crypto-agility wiring: `suite_registry.Registry` → `bubble_pki`

### State when this note was written (after F18)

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
  can never come back). It has no notion of `bubble_pki.BubCert`; at the time
  of writing the two modules did not import each other (since G3,
  `bubble_pki.py` imports `suite_registry`, as described below).

### Implemented since this note was written (G3, 2026-12-14)

1. **Issuance-side suite selection is wired.** `BubbleCA.issue()` and
   `self_sign()` accept an optional `suite_registry: Optional[Registry]`;
   when supplied they negotiate the in-service suite for `era_start`, resolve
   its declared shape via `_resolve_suite_shape`, and validate key lengths
   with `_check_against_shape` (`src/bubble_pki.py`). The no-registry default
   path is byte-identical to the old hardcoded-alg path.
2. **A second suite id exists within the same primitive family.**
   `SIG_SUITE_V2 = "bubble-pki-v2"` resolves to the same ML-DSA-65 + Ed25519
   shape as `bubble-pki-v1`; `_SUITE_SHAPE` maps both. Falcon-512 stays
   excluded from `_KNOWN_ALGS` and demoted per the plan's item 9.
3. **The shredded-suite issuance guard (F22) is shipped.** `_negotiate_suite`
   refuses a suite whose status is `"shredded"` with `ResurrectionRefused`;
   `tests/test_crypto_agility.py` covers the refusal and the real-registry
   shred-then-issue path.

The original sequencing remains accurate: F16-F18's single lookup was the
seam, and wiring (1)-(3) was additive rather than corrective.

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
  (implemented in `src/root_custody.py`) builds a challenge binding
  `old_root_cert.cert_digest()`, the two new public keys, and a
  caller-supplied nonce. The nonce is not optional: `composite_authority.py`'s
  own docstring states the replay bound is the challenge itself ("a caller
  that reuses the same challenge leaves proofs replayable for the life of
  that era"), so a rotation-proposal helper that forgot the nonce would be
  building an unaudited weakness on top of an audited primitive.
- `approve_rotation(authority: CompositeAuthority, challenge: bytes,
  proofs: Iterable[AuthorityProof])` (implemented in `src/root_custody.py`)
  does nothing but call `authority.authorize(challenge, proofs)` and
  propagate its result or its `AuthorityError` verbatim. **Zero cryptographic
  logic of its own** — threshold counting, era-binding, distinct-lineage dedup,
  and hybrid signature verification are 100% `CompositeAuthority`'s job,
  already mutation-proven by `tools/authority_mutation_check.py` (14/14).
  `src/root_custody.py` inherits that proof by composition; its test
  `tests/test_root_custody.py` demonstrates the call-through, and
  `tools/root_custody_mutation_check.py` reports 6/6.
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
established, intentional, twice-audited principle in this codebase, so
`root_custody.py` has a second independent confirmation that this is
the right rule, not a novel one invented for root custody alone.

### No new crypto surface

`propose_rotation`/`approve_rotation` do no signing or verification of their
own; they shape a challenge and hand it to `CompositeAuthority`, which uses
only `sign_binding` (already audited, already KAT-covered). Apart from
`from __future__ import annotations`, the module imports only `hashlib`,
`typing` and `composite_authority`; it imports no signature primitive, so a
grep for one outside `sign_binding` in `root_custody.py` returns nothing.

### Explicitly out of scope for this design

- **Where the new root cert actually reaches every verifier's
  `trust_anchors` list** after a rotation is authorized. `bubble_pki.py` has
  no concept of a managed, distributed `trust_anchors` set — each caller
  passes its own list into `verify_chain()`. Propagating a rotation is a
  distribution/consensus problem with no existing primitive in this repo to
  build on, and is not addressed here.
- **Hardware/HSM custody of the lineage keys themselves.** Out of scope per
  the sandbox-reference-model boundary (Stage 4 outside the v1.0.0 scope), same as everywhere
  else in this repo.
- **The Shamir-based custody module** named in the README and in the demo
  transcript. Plain Shamir now ships in `shamir_split.py` (v0.8.0), but the
  passphrase-wrapped shard custody of the wider estate is still not in this
  edition; this design does not assume its existence, its API, or its
  availability, and does not attempt to reconcile with it.

## 3. Implementation status

This note scoped item 10 as design-only when first written. The sandbox
implementation followed: `src/root_custody.py` and `tests/test_root_custody.py`
ship (root-custody mutation battery 6/6), and the crypto-agility wiring ships
in `src/bubble_pki.py` with the F22 shredded-suite guard
(`tests/test_crypto_agility.py`). From v0.8.0, X448 and the Shamir threshold
split also ship (`x448_agility.py`, `shamir_split.py`); HSM-backed live custody is outside the v1.0.0 scope and adopter-owned; no live key material or live wiring is included.
