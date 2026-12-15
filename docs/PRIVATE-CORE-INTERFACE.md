# Private-Core Interface Contract

Status: documentation only. This document adds no code, no imports and
no runtime dependency on any private module. It exists because the open
half of Bubble makes assumptions about the private operational core,
and those assumptions should be stated, bounded and checkable from
outside. The boundary itself is a founder product decision (set
2026-06-14) and stands unchanged: the operational core (sealing,
custody, ledger, envelope, rotation, pack verification) is private and
not shipped, as the README states.

## 1. Why a contract

Two halves share a product but not a codebase. Without a written
contract, each half's assumptions about the other stay implicit, and
implicit assumptions drift silently. This document states, per
capability area, (a) what the private core must guarantee and (b) the
external check the open half can run today to catch a violation on its
own side. A guarantee with no external check is marked as such and is
not claimed as proven.

Rule: the open half must never assume, import, or depend on a private
module at runtime (ROOT-KEY-CUSTODY-DESIGN.md §0). Every check below
runs against this repository's own artefacts: tests, mutation
batteries, KAT vectors.

## 2. Guarantees and their external checks

### Sealing

Guarantee: sealed output is bound to habitat, era and suite; plaintext
key material never crosses the boundary in either direction. Era keys
derive only through the published HKDF-SHA256 construction
(`era_kdf.py`: length-prefixed info fields, one step per era, no
exported inverse).

External check: E3 conformance is testable here (flipping any info
field must change the output). Because the construction is published, a
private reimplementation that deviates fails the same conformance
tests. F8 (mutation-proven, `tools/pki_mutation_check.py`) refuses raw
secret bytes at custody entry points, so the open half cannot be handed
raw material through its own API.

### Custody

Guarantee: custody operations (signing, KEM encapsulation) run against
live key objects held inside the private core. Threshold semantics
survive: a shredded authority can never return
(`suite_registry.ResurrectionRefused`), and shred semantics are
distinct-keys-not-labels (`shred_intent.py` precedent).

External check: `tools/authority_mutation_check.py` (14 entries,
mutation-proven), `tools/root_custody_mutation_check.py` (6 entries
covering the mandatory nonce, fail-closed approve, and old-digest and
wrong-new-key refusal at rotation), `tools/pki_mutation_check.py` (F8).
HSM custody of lineage keys remains Stage 4 HOLD; no claim is made
about hardware.

### Ledger

Guarantee: the issuance ledger is an audit record, never a trust
input. Revocation is carried by issuer-signed CRLs with an
era-staleness bound, not by the ledger.

External check: the transparency backend (F11, `scitt_binding.py`)
records issuance but `verify_chain` does not consult it
(PKI-THREAT-MODEL.md §2), so a private ledger cannot become a
verification dependency by accident. CRL staleness is bounded and
mutation-proven (`tools/crl_fetch_mutation_check.py`, 6 entries;
`tools/crl_mutation_check.py`, 6 entries).

### Envelope

Guarantee: the envelope and wire formats are versioned and
self-describing; decoding refuses malformed, truncated or out-of-range
input rather than guessing.

External check: KAT decode fixtures (`tests/test_kat.py`, 14 tests
over 8 CAVP vectors), F6 (era-window coherence), F7 (key-material
shape), F12 (identity-string hygiene), and `bubble_conform.py`
output-length checks. All are mutation-proven or KAT-pinned in this
repository.

### Rotation

Guarantee: rotation is a threshold decision with a replay bound:
proposals carry a mandatory nonce, a rotated-out root cannot sign
again, and a shredded suite can never come back.

External check: `composite_authority.py`'s mandatory nonce and k-of-n
via `CompositeAuthority.authorize()` (authority battery, 14 entries),
`tools/root_custody_mutation_check.py` (6 entries), and the shipped
crypto-agility guard refusing issuance under a shredded suite
(`ResurrectionRefused`; mutation entry `G3-shredded-suite-refused` in
`tools/pki_mutation_check.py`, proven live against a duck-typed fake
negotiator because the real `Registry.negotiate()` filters on
`status == "active"` and can never hand back a shredded suite).

### Pack verification

Guarantee: a pack verifies against published fixtures alone; no
private state, and no secret input beyond the keys the pack itself
carries.

External check: `tests/test_kat.py` (14 passed across 8 CAVP fixtures)
is the reference, and `src/make_bubble_vectors.py` regenerates the
vectors deterministically from fixed seed constants embedded in the
script. A private pack verifier that disagrees with the published
fixtures is a defect, not a variant.

## 3. What the open half promises in return

- It never imports, calls, or assumes the existence of a private
  module at runtime (ROOT-KEY-CUSTODY-DESIGN.md §0).
- Every guard it enforces is paired with a named test or mutation
  entry (PKI-THREAT-MODEL.md §6).
- Primitive-level correctness is pinned to published CAVP vectors, not
  to any private implementation's behaviour.

## 4. Explicit non-goals

- No claim that the private core is audited, constant-time or HSM-backed.
  Timing posture: PKI-THREAT-MODEL.md §9.
- No naming of the private repository, module or path. The founder
  default stands: describe guarantees, not locations.
- No new code, imports or runtime dependency on the private module.
- Stage 4 (live issuance) remains HOLD; nothing here unblocks it.

## 5. Drift rule

Any guarantee above whose external check fails (a battery count drops,
the KAT hold breaks, an F8 refusal is removed) invalidates the
corresponding guarantee until fixed. The checks are named per
guarantee so a reader can re-run them; a guarantee that cannot be
re-checked from outside is not a guarantee and is marked as such in
§2.

## 6. Status

Documentation only, written 2026-12-14 as the G5 item of the
remediation plan. No code, no stub, no wiring change. It ships after
the G1 (root custody), G3 (crypto agility) and G4 (CRL fetch) items
merged, so the battery counts cited above are final.