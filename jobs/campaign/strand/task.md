# The stateful strand (worker 8020)

The bubble's ratchet exists and is correct: `bubble_life.ratchet(dek, epoch)` derives one era from the
last, and `bubble_life.key_at(seed, epoch)` walks from the seed to any era. What does not exist is
anything that *carries* the current era between runs. So every nightly job that wants era 200 re-derives
all 199 steps from the seed, and the measurement in `docs/bubble-diagnostic-2026-12-01.md` says that cost
scales superlinearly (16.5× at 200 steps) — meaning the cost of ageing grows as the year goes on, which
is backwards.

Write `strand.py`: an era that remembers where it is. It holds the current era and the current key, steps
forward one era at a time by calling the estate's own ratchet, and can be written to bytes and resumed so
tomorrow night starts from last night's era instead of from the seed.

`bubble_life.py` is in your working directory, read-only. **Do not re-implement the chain** — call
`bubble_life.ratchet`. If your strand and `key_at` disagree at any era, the strand is wrong.

## Interface, exactly

```python
class StrandError(ValueError): ...

class Strand:
    era: int          # 1-based, the era this strand currently holds
    key: bytes        # the 32-byte key for that era

    @classmethod
    def start(cls, seed: bytes) -> "Strand"          # era 1, key == seed
    def advance_to(self, era: int) -> "Strand"       # step forward to `era`, return self
    def export(self) -> bytes                        # ">Q" era || key  (40 bytes)
    @classmethod
    def resume(cls, token: bytes) -> "Strand"
    def steps_taken(self) -> int                     # ratchet steps this strand has performed
```

Rules, all asserted:

- `start(seed)` is era 1 and its key **is** the seed. A seed that is not 32 bytes raises
  `bubble_life.LifeError` (from the ratchet's own check, not from a copy of it).
- `advance_to(n)` for `n > era` steps the ratchet exactly `n - era` times — once per era crossed, no
  more. `advance_to(era)` is a no-op that returns self and takes no steps. Calling `advance_to` twice
  with the same target is idempotent: same key, no extra steps.
- `advance_to(n)` for `n < era` raises `StrandError`: an era cannot go backwards. This is the clock
  rollback (T15) in miniature, and the strand is where it must be refused.
- `steps_taken()` counts ratchet calls made by this strand since `start`/`resume`, not the era number.
  A resumed strand starts at 0 steps — it inherits the era, not the history.
- `export()` is exactly 40 bytes: an 8-byte big-endian era, then the 32-byte key. It is **plaintext key
  material**; say so in the docstring, because a caller who mistakes it for a sealed blob would ship a
  key to disk unencrypted.
- `resume(token)` accepts exactly those 40 bytes. A token of the wrong length, an era below 1, or a
  non-bytes token raises `StrandError`. `resume(export())` round-trips era and key, and a resumed strand
  can continue the chain: `resume(export at era 5).advance_to(6).key == bubble_life.key_at(seed, 6)`.
- Errors you raise for your own rules are `StrandError`. Errors that come from `bubble_life` propagate
  unchanged — do not catch and re-wrap them.

## Constraints

- Python 3.9+, standard library plus `bubble_life`. No file or network I/O, no printing, no clocks.
- `test_strand.py` (17 tests) asserts every rule above, including a spy that proves `advance_to` calls
  `bubble_life.ratchet` once per era crossed rather than deriving from the seed. Hit the whole file or it
  comes back with the failing tail.

## Acceptance

`python -W ignore -m unittest test_strand`
