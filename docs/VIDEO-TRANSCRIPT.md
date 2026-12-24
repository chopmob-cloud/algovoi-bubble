# Video on-screen text: Bubble (withdrawn)

**Withdrawn 2026-12-24.** The explainer video is no longer served. Its statements that data
could be "permanently destroyed" and had "no recovery path" were wrong for software-only keys;
`ERRATA.md` E1 corrects them. The on-screen text below is kept only as a historical record of
the withdrawn video (93.5 s, silent).

## Opening
- Bubble
- sealing data under keys that have a lifetime

## The problem
- Usually one key protects years of data.
- If it leaks, everything it sealed is exposed.

## What Bubble is
- An open-source Python reference library.
- Data is sealed in eras, each with its own key.
- Diagram: root seed, then era 1 to era 4, each with its key
- Keys only move forward, one era at a time.
- A later key cannot recover an earlier one.
- An earlier key, or the seed, can derive later ones.

## 1 / 3: Creation
- A bubble is an era-bound envelope.
- Each era has its own key.
- The key is bound: suite · era · habitat.
- Labels: payload, sealed, era 1, key 1

## 2 / 3: Merge
- Two bubbles share a root fingerprint.
- Destruction wins: merged, era 2 stays refused.
- A shared era needs both keys.
- Retention takes the minimum window.
- lineage.json written

## 3 / 3: Destruction
- Shred the era key.
- Payload is unreadable without the era key.
- receipt: retained store; receipt: envelope
- The stored copy is gone. The store refuses that era.
- Limit: a retained root seed can still rederive the key.

## What is in v1.0.0
- seal: AES-256-GCM, era ratchet, chain binding, era store
- trust: certificates, revocation lists, hybrid signatures, SCITT receipts
- custody: k-of-n key shares, quorum approval, HSM / KMS adapters, custody plugins
- Standard algorithms. The composition is the new part.
- HSM and KMS adapters are tested in software only.

## Where it is now
- v1.0.0, frozen: public reference release, 19 December 2026
- production controls (deployment checks, broker, audit + witness, key rotation):
  private, in development, not released
- New work is added around v1.0.0, not inside it.

## Why Bubble
- Retire by era: Shred an era and the store refuses it.
- Bound to its chain: 116 habitats. A key for one will not open another.
- Built to hand over: k-of-n shares, quorum, HSM and KMS adapters.
- Open to inspect: Apache-2.0 code and an IETF Internet-Draft.

## Do not take our word for it
- 1,471 tests passed; 63 / 63 seeded mutants caught; 174 / 174 demo checks
- Run the whole gate yourself: sh scripts/reproduce.sh
- Internal results (12 tests skipped). Not yet independently audited or used in production.

## Close
- algovoi-bubble
- Try it. Break it. Review it.
- github.com/chopmob-cloud/algovoi-bubble
