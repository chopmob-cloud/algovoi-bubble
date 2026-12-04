# The bubble is a composition, not a new mathematics

The question was: stop reinventing the wheel — take the mathematics that already exists and turn it
into the bubble. That is the correct engineering position, and it is what the code already does. It
also has a consequence that has to be stated plainly rather than hidden, so this document does both.

## The rule

**No new hardness assumption enters the system.** Every primitive the bubble uses is standard and
already present in this estate. The bubble contributes a *composition law* and a *policy interface* —
how existing primitives are arranged in time and space — not a new problem for an attacker to solve.

That is not a compromise; it is the only defensible way to ship. TLS 1.3, MLS, Signal's double ratchet
and crypto-shredding are all compositions of primitives older than themselves. Nothing there is new
mathematics, and nobody would trust it if it were.

## The reduction table

| bubble property | existing primitive (in this estate already) | assumption it inherits | what the bubble adds |
|---|---|---|---|
| per-era key | HKDF-SHA256 ratchet from a seed | PRF security of HMAC-SHA256 | one direction, one era at a time |
| confidentiality | AES-256-GCM (as `shard_seal` already uses) | IND-CPA + INT-CTXT of AES-GCM | AAD binding era + habitat into the tag |
| era key custody | ML-KEM-1024 wrap / Shamir-Feldman split | IND-CCA2 of ML-KEM / threshold secrecy | *where* the only copy lives |
| habitat binding | SHA-256 commitment over `chain｜anchor｜caller` | collision resistance | the commitment is inside the AAD, so it is enforced |
| freshness | monotone epoch counter over the HMAC hash chain | unforgeability of the chain | the counter gates decryption, not just logging |
| permanent destruction | key erasure (crypto-shredding) | **none against key recovery** — a break of the bulk cipher itself still exposes the ciphertext | a tombstone that proves it happened |
| durability of evidence | ML-DSA-65 / Falcon-1024 signatures + RFC 3161 | EUF-CMA of the signature scheme | evidence is exempted from the ratchet |
| re-seal cadence | arithmetic | nothing | turns a policy into a refusal |

Note the row with no assumption under it. Every other row inherits its strength from mathematics and
fails when mathematics fails. Destruction does not: **a key that no longer exists cannot be broken by a
quantum computer or by a model, because there is nothing left to attack.** That asymmetry is the whole
of the bubble's resilience story, and it is the reason the answer to "what if the standard model
breaks" is not "then we lose" but "then we lose exactly the retained window, provably".

## The consequence he named

If the standard model breaks, the bubble breaks with it — for anything still sealed. Composition
cannot outrun its base. Measured on 365 real eras with the real ratchet (`work/permanence/permanence.py`):

| capture class | eras readable when the maths holds | eras readable when it falls |
|---|---|---|
| ciphertext only | 0 / 365 | 0 / 365 — the key is not in the ciphertext |
| host capture (seed held) | 166 / 365, all forward | 365 / 365 |
| host capture + era store on the same host | 256 / 365 | 365 / 365 |
| host capture after a re-seed | 1 / 365 | 1 / 365 |
| destroyed eras with the only key copy in the store | 0 | **0** |

Two lines do not move, and they are the ones that matter: ciphertext-only captures stay dead, and
destroyed eras stay dead. Everything else degrades to "exposed" — which is exactly what the standard
model does today, except that the standard model has no idea *which* of its history was lost.

## What the bubble can still claim after a break

1. **Proof of what was lost.** Header + chain + tombstones make the exposure enumerable: `exposure.py`
   partitions every era into permanently-safe and exposed for a given break kind. A school can tell a
   regulator, a parent or an insurer which days of history are gone and which are still secret. No
   standard-model deployment can do that; it can only say "everything".
2. **The destroyed fraction is permanent against key recovery.** No wrap remains to unwrap, so no
   amount of computation recovers the era key. That is not a claim about the bulk cipher: if AES-GCM
   itself falls, destroyed-era ciphertext is exposed like any other ciphertext. It is the strongest
   permanence property in the system, so the design rule follows: keep the retained window short, destroy aggressively, and make
   sure the only copy of an era key lives in the store.
3. **Authority survives too.** Expiry, habitat and scope are enforced by *refusal*, not by secrecy. A
   broken cipher does not re-enable an authorisation that the verifier refuses.

## The trap the gates now catch

Crypto-shredding is frequently claimed and frequently false. If each pack carries its own wrapped era
key, then a KEM break unwraps every "destroyed" era too — the store deleted its copy, but the
ciphertext carried another. The `exposure` gate fails any implementation that treats a
`destroyed=True, wrap_in_pack=True` era as safe under a KEM break, and the report emits a finding
naming it. Design consequence: **the era store holds the only copy; packs carry no wrap.**

## The claim, stated so it survives scrutiny

> Bubble does not make data unbreakable. It makes the loss measurable and bounded: a short retained
> window that is exposed if the mathematics falls, a destroyed history that stays secret under any
> compute, and an authority boundary that holds because it refuses rather than because it hides.
