# Frontier work: what AI and quantum force, and what was built for it

The standard model's one belief: encrypt once, it stays safe. Two adversaries break that belief from
opposite ends.

- **Quantum** breaks the *later*. Shor removes the hard problem; Grover halves the symmetric margin.
  But the deepest damage is the asymmetry — harvest now, decrypt later — which makes **permanence
  itself** the vulnerability. Swapping in ML-KEM/ML-DSA/Falcon (already in `avm-algovoi-falcon`,
  `ap2-pq-conformance`) is necessary and is still the standard model.
- **AI** breaks the *now* and the *who*. It guesses human passphrases far better than a dictionary
  (the entropy budget of a memorable secret is now near zero), it reads the source (so any habitat
  string the caller supplies is forgeable), and it attacks through an agent that holds **valid
  credentials** — where every cryptographic check passes.

Both collapse the same assumption. So the bubble's claim is not "unbreakable"; it is **bounded time,
bounded place, bounded blast radius** — and each bound is now a module with a gate.

## Built

| module | lane | what it enforces | gate |
|---|---|---|---|
| `cadence.py` | **8020**, first attempt, 15 s | the re-seal interval is a security parameter: `epoch_days = horizon × (1 − margin)`; past the deadline the bubble is **refused**, and the refusal quotes its own arithmetic | 15 tests |
| `bubble_header.py` | **8021**, first attempt, 29 s | the artifact describes itself — version, era, window, policy, habitat digest, chain anchor — parseable by a stranger with no key and none of our code; refuses downgrade, truncation, trailing bytes, and names the fact that failed | 15 tests |
| `epoch_store.py` | **8020**, first attempt | the 91 retained eras of `dormancy(30,90)` sealed under a vault key, destroyed on a rolling window, tombstoned against resurrection | 15 tests |
| `overlap_probe.py` | **8021**, first attempt | authority vs evidence on AlgoVoi shapes: an authority is habitat-bound and expires; evidence has **no epoch parameter at all** | 12 tests |

Two lanes went 4-for-4 on first attempt once each job was sized to one file and one law. The
counter-example is instructive: the same lanes failed 3/3 on an open-ended evaluator, and 8021's
`open_evidence` signature is now asserted by the gate precisely because a lane will "helpfully" add a
window parameter if you let it.

## Validated: the permanence test (`work/permanence/permanence.py`)

365 real sealed eras, real ratchet, real AEAD, capture at day 200, retained window 90:

| capture class | eras readable | note |
|---|---|---|
| C1 — ciphertext only | **0 / 365** | the ratchet does its job |
| C2 — host capture (packs + live seed) | **166 / 365** | eras 200–365: everything from capture forward |
| C2 + era store (vault key also on the host) | **256 / 365** | eras 110–365: the retained window adds 90 |
| C2 after a re-seed on day 200 | **1 / 365** | reach collapses to the single captured era |
| C3 — k shares + a device, no passphrase | **0 / 365** | |

**The finding that changes the roadmap: the ratchet bounds the past, never the future.** Whoever holds
the seed derives every era after it, so a host capture is *not* bounded by the seal interval, and no
amount of cadence tightening fixes it. Only a **re-seed** does — new seed, fresh split, distributed to
devices. Re-seeding is therefore a mandatory, separate action on any suspected compromise, distinct
from the nightly ratchet, and it belongs in the incident runbook rather than in the schedule.

Second finding: putting the era store's vault key on the same host as the packs converts a 166-era leak
into a 256-era leak. The vault key must not live where the ciphertext lives — in production that means
the shard-derived KEK, usable only under drill.

## What this does not do

- No hardware attestation. Habitat is still a string we *compute* and now a digest a stranger can
  *check*, but nothing proves the claim came from a real device. TPM/enclave attestation remains the
  largest honest gap, and it is why "AI reads the source" is still a valid attack today.
- No quantum-resistance of our own. We use the estate's Falcon/ML-DSA/ML-KEM material; we do not
  replace it. The bubble contributes lifetime control over it.
- No answer to the insider. An agent with valid credentials and a stolen session is bounded, not
  stopped: authority expires, habitat refuses, and the blast radius is measurable — that is the claim,
  not prevention.

## Next, in the order the permanence test implies

1. **Re-seed path** — `reseed.py`: new seed, fresh shard split, re-seal forward, old seed destroyed,
   with a gate proving the captured seed cannot derive past the boundary. This is the highest-value
   item because the permanence test shows it is the only thing that bounds a host capture.
2. **Off-host vault key** — wire `epoch_store` behind the shard-derived KEK so a host capture does not
   become a 256-era leak.
3. **Attested habitat** — device-signed habitat claims; refuse unsigned ones. Closes the "AI reads the
   source" path.
4. **Re-seal, not copy** — the nightly strand performs ratchet + re-split + header + sign, decoupled
   from the pack copy.
