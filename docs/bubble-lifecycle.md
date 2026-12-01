# The bubble's life cycle — what we build on, and why

The estate had encryption with no **time** and no **habitat**. The only clock anywhere was a 300-second
device nonce; `shard_seal` carried no AAD, no epoch and no root, so a blob opened anywhere its
passphrase and shares went. A locked box stays locked forever, which means a copy taken today is
still worth attacking in ten years. That is the exposure the bubble has to close, and no amount of
KDF tightening closes it.

Three mechanisms, built and gated:

| mechanism | what it does | failure it removes |
|---|---|---|
| **ratchet** | `key_at(seed, e)` walks one HKDF-SHA256 step per epoch; no inverse | yesterday's key cannot open today's blob, and a captured key does not reach forward |
| **habitat** | AAD binds `epoch` + habitat (root fp, device ids, pack id) + habitat length | material copied out of its environment does not decrypt |
| **policy** | pure functions over `days_idle`, `blob_epoch`, `current_epoch` | the bubble can age, starve and die — and say so |

## What was tested

Two candidate life cycles, decided by measurement rather than preference:

- **death** — no dormant tail. Past the stale window the bubble is gone.
- **dormancy** — a bounded tail. `starving` is recoverable by drill (k devices + passphrase), `dead` is not.

The gate (`sats/test_bubble_life.py`, 27 tests) fixes the mechanism; the evaluator
(`sats/test_lifecycle_eval.py`, 9 tests) decides between policies and carries two **negative controls**
— a module with a no-op ratchet and a module that ignores the habitat. An evaluator that cannot see
those fakes would bless a rock, so it is not allowed to pass without catching them.

## The measurement

Operator availability, computed:

| days idle | death(2) | death(7) | dormancy(7,30) | dormancy(14,60) | dormancy(30,90) |
|---|---|---|---|---|---|
| 0–2 | open | open | open | open | open |
| 3 | **LOST** | open | open | open | open |
| 7 | LOST | open | open | open | open |
| 14 | LOST | **LOST** | starving, open | open | open |
| 30 | LOST | LOST | starving, open | starving, open | open |
| 31–60 | LOST | LOST | **LOST** | starving, open | starving, open |
| 90 | LOST | LOST | LOST | **LOST** | starving, open |
| 91–365 | LOST | LOST | LOST | LOST | **LOST** |

Catastrophic-loss probability — the nightly refresh can fail, and the bubble dies on a run of
consecutive failures (`N` consecutive nights kill it):

| policy | kill after | per-night fail 1% | 5% | 10% | 20% |
|---|---|---|---|---|---|
| death(2) | 3 nights | 3.6e-4/yr | **4.3e-2/yr** | 3.3e-1/yr | 2.3/yr |
| death(7) | 8 nights | 3.6e-14 | 1.4e-8 | 3.3e-6 | 7.5e-4 |
| dormancy(7,30) | 31 nights | 3.6e-60 | 1.6e-38 | 3.3e-29 | 6.3e-20 |
| dormancy(14,60) | 61 nights | 3.6e-120 | 1.5e-77 | 3.3e-59 | 6.7e-41 |
| dormancy(30,90) | 91 nights | 3.6e-180 | 1.4e-116 | 3.3e-89 | 7.2e-62 |

Those tail numbers are the wrong model for the risk that actually matters. Nightly failures are
**correlated**, not independent: a fire, a dead workstation, a hospital stay, a school holiday. That
is one outage of 20–90 nights, not ninety coin flips. Under that model `death(2)` loses the estate to
a bad week, `death(7)` loses it to a fortnight, and only dormancy survives a term.

Attacker reach — what a ratchet does and does not buy:

- an attacker who captured epoch *e* cannot derive epoch *e+1*, and cannot derive *e-1* either (one-way);
- **but** what they already hold stays readable forever. The ratchet bounds future exposure; it does
  not retroactively un-read history. Perishability is about the *estate's* copies, not the attacker's;
- the operator side retains: **1** key era under `death`, **91** under `dormancy(30,90)`. That is
  dormancy's real price, and it is only acceptable if retained eras are sealed under the shard set so
  a drill (k devices + passphrase) is required to use them.

Cost: 400 ratchet steps take 2.9 ms (0.007 ms per nightly epoch); opening a 4 KiB blob takes 0.01 ms.
The life cycle is free.

## The decision

**`dormancy(stale_after_days=30, destroy_after_days=90)`.**

- A month of neglect costs nothing but a health warning.
- A term of neglect is recoverable by drill.
- A quarter of silence is death — the tail is genuinely destroyed, not merely labelled.

`death` is rejected on the dominant risk, not on elegance: the operator is one person, and the
failure mode of `death(2)` is *"he was ill for a week"*. `death(7)` is defensible on random failures
and still loses to a fortnight's absence, which is the same person's realistic bad month.

## Implementation notes

- Built by **.239 8020** from the gate: `sats/bubble_life.py`, first attempt, 26/26, now 27/27 with the
  nonce test added afterwards. Its random per-seal nonce is **better than the reference's** deterministic
  nonce, which would reuse a nonce the moment two packs were sealed in the same epoch. The reference in
  `cache/life_ref/` keeps the weaker choice deliberately, as the fallback of record.
- The evaluator was **delegated to 8021 and failed three attempts** (rows came back `None`); the
  reference `sats/lifecycle_eval.py` was promoted, as with H2 and H3. Two independent cores
  (lane and reference) produce identical verdicts on all 26 evaluated rows: 13 operator-open, 0 leaks,
  0 habitat breaches, 0 inconclusive.
- Nothing in `bubble_life.py` reads a clock or a file. Time is an argument, so the same code runs in a
  test, in the nightly strand, and in a year-long simulation.

## Not yet wired

This is the mechanism and the decision. Still open, and the next real step:

1. the retained-era store — 91 old epoch keys, sealed under the shard set, destroyed on a rolling window;
2. `shard_seal`/attested restore calling `openable()` before deriving anything, with `starving` requiring
   the drill;
3. the nightly strand becoming the refresh (ratchet + re-split + re-sign), **decoupled from the pack
   copy** so a copy failure does not age the bubble;
4. the pack itself is still plaintext — the largest remaining exposure, unaffected by any of the above.
