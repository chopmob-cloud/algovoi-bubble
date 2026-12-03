# Byte budget for the suite vector (worker 8021)

The campaign's T5 row bounds the *number* of suites a hello may carry and nothing bounds their *size*.
That is the gap: a suite list is a comma-joined UTF-8 string behind a 4-byte big-endian length prefix, and
a peer that sends two thousand entries of a hundred bytes each is inside the count limit and outside any
memory limit the server has. The count cap was never the whole budget.

Write `byte_budget.py`: the encoding and its budget, as pure functions. Nothing here decides whether a
handshake may continue — that is `sats_core`'s business. This module answers two questions only: what
bytes go on the wire for a given list, and whether they fit.

## Interface, exactly

```python
class LengthBudgetError(ValueError): ...    # the vector does not fit the budget

def encoded_suites(suites: Sequence[str]) -> bytes
def enforce(suites: Sequence[str], *, max_bytes: int) -> bytes
```

- The wire form is `struct.pack(">I", n) + raw`, where `raw = ",".join(suites).encode("utf-8")` and `n` is
  the number of bytes in `raw` — the prefix counts the vector, not itself. This must match what
  `sats_core.client_hello` writes, byte for byte.
- `enforce` returns `encoded_suites(suites)` when its length is `<= max_bytes`, and raises
  `LengthBudgetError` otherwise. The message names the actual size and the budget, so an operator reading
  one log line knows how much over the peer was.
- `max_bytes` must be a positive `int`. `bool` is an `int` in Python and is **not** an acceptable budget —
  `True` would silently mean one byte. Floats are refused. Zero and negatives are refused.
- A budget above `2**31 - 1` is refused: the length prefix is unsigned 32-bit, so a larger vector could
  never be framed. Refuse it as a caller error rather than letting `struct` raise later.
- Suite names must be `str`, non-empty, and must not contain `","` — the vector is comma-joined, so a name
  containing a comma is ambiguous and cannot round-trip.
- Non-ASCII counts as **bytes, not characters**: `"sats/1€"` is nine bytes, not seven. The budget is a
  wire budget.
- The input sequence is never mutated. An empty list is a legal encoding (`b"\x00\x00\x00\x00"`) — whether
  a hello with no suites may proceed is not this module's decision and must not be made here.

## Constraints

- Python 3.9+, standard library only, no file or network I/O, no printing.
- `test_byte_budget.py` (16 tests) asserts every rule above, including that the length prefix counts the
  vector and that a 65 536-byte name is refused without the budget check being bypassed. Hit the whole
  file or it comes back with the failing tail.

## Acceptance

`python -W ignore -m unittest test_byte_budget`
