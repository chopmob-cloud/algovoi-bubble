# Server-side suite floor (worker 8020)

Tonight's downgrade gate (T8) proved that only a suite both sides offered can be selected, and that a
stripped hello makes the *client* reject the confirm. It also recorded a residual: **the client's order
decides and the server has no floor.** A client that offers only `sats/0` negotiates `sats/0` against a
server that is perfectly happy to serve it, and nothing in the protocol says the operator might not want
that.

Write `suite_floor.py`: the policy half of that decision, as a pure function. Selection itself is not
yours to reimplement — it is injected, so the policy can be tested without a handshake and wired into
`sats_core.select_suite` later without moving any of these rules.

## Interface, exactly

```python
SUITE_ORDER: tuple[str, ...] = ("sats/0", "sats/1")     # weakest first, strongest last

class FloorError(ValueError): ...        # the policy refused a selection
class NoCommonSuite(ValueError): ...     # the default selector found nothing in common

def rank(suite: str) -> int
def select_with_floor(client_suites, server_suites, *, floor=None, selector=None) -> str
```

- `rank` returns the index in `SUITE_ORDER`. Any name not in `SUITE_ORDER` — including `"SATS/1"`,
  `" sats/1"`, `"sats/1-legacy"`, `"sats/9"` — raises `ValueError`. Matching is exact; there is no
  normalisation, because a near-miss that normalises into a match is how a downgrade gets in.
- `selector` defaults to an internal function implementing the documented rule *first client suite that
  the server also offers, else raise `NoCommonSuite`*. It is called exactly once, with the two lists as
  given (not copies, not filtered), and its return value is returned unchanged when policy allows it.
  Exceptions raised by an injected selector propagate unchanged.
- `floor=None` means **no policy**: the selector's answer is returned as-is.
- `floor=""` is **not** `None` and is not a valid suite name: `ValueError`. A blank floor must never
  silently mean "no floor".
- An unknown `floor` is refused with a plain `ValueError` — **not** `FloorError`, which is reserved
  for a policy refusal — and refused *before* the selector is called — a typo'd floor that permits everything
  is the failure this module exists to prevent.
- If the selection ranks **at or above** the floor, return it. If it ranks **below** the floor, raise
  `FloorError` whose message names both the selection and the floor (an operator reading a log needs to
  know what was refused and why, in the same line).
- The two input lists are never mutated.

## Constraints

- Python 3.9+, standard library only, no file or network I/O, no printing.
- Keep the module small. Every rule above is asserted by `test_suite_floor.py` (16 tests); hit the whole
  file or it will come back to you with the failing tail.
- Docstrings: say *why* a blank floor is refused and *why* unknown names are refused before selection.

## Acceptance

`python -W ignore -m unittest test_suite_floor`
