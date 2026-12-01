# Benchmark harness (8021)

Produce `bench_bubble.py` so `test_bench_bubble.py` passes (9 tests). One editable file.
Support files `bubble_life.py` and `bubble_header.py` are read-only — import them, do not edit them.

    ratchet_cost(steps: int) -> float        # seconds to derive era `steps` from a fresh seed
    run() -> dict with keys: host, python, ops{seal_per_s, open_per_s, ratchet_per_s, aead_mb_per_s},
             ratchet{steps, per_step_us}, sizes{header_bytes, sealed_bytes, payload_bytes, aead_overhead},
             bounded: bool

The support module's exact API — call it, do not guess it:

    bubble_life.key_at(seed: bytes, epoch: int) -> bytes
    bubble_life.seal(key: bytes, plaintext: bytes, *, epoch: int, habitat: bytes) -> bytes
    bubble_life.open_(key: bytes, blob: bytes, *, epoch: int, habitat: bytes) -> bytes
    bubble_header.Header(version, epoch, window, policy, habitat_digest, chain_anchor, issued_day)
    bubble_header.encode(header) -> bytes

Common failure, already observed twice on this job: `Header.habitat_digest` and `Header.chain_anchor`
are hex **strings** (`"00"`), not `bytes`. Passing `b"00"` makes `bubble_header.encode` raise
`TypeError: Object of type bytes is not JSON serializable`. Use `"00"` and `"00"`.

Rules:
- the report is data, not objects: every value is `str`, `int`, `float` or `bool` — **no `bytes`**
  anywhere in `run()`'s return value, so `json.dumps(run())` succeeds

- fixed payload (4 KiB for the rate loop, 1 MiB for the AEAD throughput), fixed iteration count;
- `aead_overhead` is `len(sealed) - len(payload)` and must equal 28 (12-byte nonce + 16-byte tag);
- `bounded` is True only if the whole run finished inside your declared budget (<= 8 s);
- no absolute throughput assertions anywhere — you are measuring, not promising;
- the ratchet must show linear scaling: 4x the steps costs roughly 4x, and the harness must not fake it
  by caching.

Acceptance: `python -W ignore -m unittest test_bench_bubble` -> `OK (9 tests)`.
