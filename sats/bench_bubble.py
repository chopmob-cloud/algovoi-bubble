import os
import platform
import statistics
import sys
import time
from typing import Dict, Any

import bubble_life
import bubble_header

# The scaling band the job spec requires: jobs/campaign/bench-bubble.md line 31, "4x the steps costs
# roughly 4x". Wide enough to survive a busy host, narrow enough to reject quadratic work (16x).
# Exported so the suite asserts the same band the published document quotes.
LINEAR_BAND = (2.5, 6.5)

# ----------------------------------------------------------------------
# Helper: measure how many operations per second can be performed.
# ----------------------------------------------------------------------
def _measure_ops(func, *args, target_seconds: float = 0.2, **kwargs):
    """Run *func* repeatedly until at least *target_seconds* have elapsed.

    Return (operations per second, sample count, last result). The count is reported so a reader can
    tell an averaged rate from a single cold sample, which is not a throughput measurement.
    """
    count = 0
    last: Any = None
    start = time.perf_counter()
    elapsed = 0.0
    while elapsed < target_seconds:
        last = func(*args, **kwargs)
        count += 1
        elapsed = time.perf_counter() - start
    # Guard against division by zero (should never happen)
    return (count / elapsed if elapsed > 0 else 0.0), count, last

# ----------------------------------------------------------------------
# Ratchet cost measurement
# ----------------------------------------------------------------------
def ratchet_cost(steps: int) -> float:
    """Seconds to derive era *steps* from a fresh seed (jobs/campaign/bench-bubble.md line 6).

    One `key_at` call, so the cost is linear in *steps* and the harness performs exactly steps-1
    ratchet operations. Deriving every era 1..steps instead performs steps(steps-1)/2 of them: that
    measures repeated random access from the seed, not the ratchet, and it is what made the reported
    scaling ratio quadratic while the spec required linear.
    """
    if steps < 1:
        raise ValueError("steps must be >= 1")
    seed = os.urandom(32)
    start = time.perf_counter()
    bubble_life.key_at(seed, steps)
    return time.perf_counter() - start


def ratchet_cost_median(steps: int, blocks: int = 5) -> float:
    """Median of *blocks* independent timings of `ratchet_cost(steps)`.

    A single call at 200 steps is under a millisecond, so one scheduling hiccup dominates it
    and the 800/200 quotient built from two such calls is not a stable measurement: a gate
    run reported 6.99 against the asserted upper bound of 6.5. The median rejects a spiked
    block without relaxing `LINEAR_BAND`, and it still reports genuinely quadratic work as
    quadratic because every block is then slow. Both halves are asserted in
    `test_bench_bubble.RatchetInstrumentTests`.
    """
    if blocks < 1:
        raise ValueError("blocks must be >= 1")
    return statistics.median(ratchet_cost(steps) for _ in range(blocks))

# ----------------------------------------------------------------------
# Main benchmark harness
# ----------------------------------------------------------------------
def run() -> Dict[str, Any]:
    """Execute the benchmark and return a report dictionary."""
    overall_start = time.perf_counter()

    # ------------------------------------------------------------------
    # Static information
    # ------------------------------------------------------------------
    host = platform.node()
    python = sys.version.splitlines()[0]

    # ------------------------------------------------------------------
    # Prepare cryptographic primitives
    # ------------------------------------------------------------------
    seed = os.urandom(32)
    epoch = 1                     # first valid epoch for key derivation
    key = bubble_life.key_at(seed, epoch)
    habitat = b"habitat"

    # ------------------------------------------------------------------
    # Header size (must be < 512 bytes)
    # ------------------------------------------------------------------
    header = bubble_header.Header(
        version=1,
        epoch=0,
        window=0,
        policy=0,
        habitat_digest="00",   # hex string, not bytes
        chain_anchor="00",     # hex string, not bytes
        issued_day=0,
    )
    header_bytes = bubble_header.encode(header)
    header_len = len(header_bytes)

    # ------------------------------------------------------------------
    # Payload sizes
    # ------------------------------------------------------------------
    payload_rate = 4 * 1024          # 4 KiB for per‑second rate loop
    payload_aead = 1 * 1024 * 1024   # 1 MiB for AEAD throughput measurement

    # ------------------------------------------------------------------
    # Seal / Open rate (4 KiB payload)
    # ------------------------------------------------------------------
    seal_rate, seal_samples, _ = _measure_ops(
        bubble_life.seal,
        key,
        b"a" * payload_rate,
        epoch=epoch,
        habitat=habitat,
    )

    # Prepare a sealed blob for the open benchmark (use the same payload)
    sealed_blob = bubble_life.seal(
        key,
        b"a" * payload_rate,
        epoch=epoch,
        habitat=habitat,
    )

    open_rate, open_samples, _ = _measure_ops(
        bubble_life.open_,
        key,
        sealed_blob,
        epoch=epoch,
        habitat=habitat,
    )

    # ------------------------------------------------------------------
    # Ratchet measurement (use 200 steps as baseline)
    # ------------------------------------------------------------------
    ratchet_steps = 200
    ratchet_seconds = ratchet_cost_median(ratchet_steps)
    ratchet_per_s = ratchet_steps / ratchet_seconds if ratchet_seconds > 0 else 0.0
    per_step_us = (ratchet_seconds / ratchet_steps) * 1_000_000 if ratchet_steps else 0.0

    # ------------------------------------------------------------------
    # AEAD throughput (1 MiB payload)
    # ------------------------------------------------------------------
    # Averaged over repeated seals of the same fixed payload. One cold 1 MiB seal is a latency
    # sample: first-touch page faults and key-schedule setup dominate it, which is why n=1 reported
    # less throughput than the warm 4 KiB loop implied.
    aead_ops_per_s, aead_samples, sealed_large = _measure_ops(
        bubble_life.seal,
        key,
        b"a" * payload_aead,
        epoch=epoch,
        habitat=habitat,
    )

    # Verify overhead is exactly 28 bytes (tests will assert this)
    aead_overhead = len(sealed_large) - payload_aead

    aead_mb_per_s = aead_ops_per_s * (payload_aead / (1024 * 1024))

    # ------------------------------------------------------------------
    # Assemble report
    # ------------------------------------------------------------------
    report: Dict[str, Any] = {
        "host": host,
        "python": python,
        "ops": {
            "seal_per_s": seal_rate,
            "open_per_s": open_rate,
            "ratchet_per_s": ratchet_per_s,
            "aead_mb_per_s": aead_mb_per_s,
        },
        "ratchet": {
            "scaling_ratio": round(ratchet_cost_median(800) / max(ratchet_cost_median(200), 1e-9), 2),
            "steps": ratchet_steps,
            "per_step_us": per_step_us,
        },
        "samples": {
            "seal": seal_samples,
            "open": open_samples,
            "aead": aead_samples,
        },
        "sizes": {
            "header_bytes": header_len,
            "sealed_bytes": len(sealed_large),
            "payload_bytes": payload_aead,
            "aead_overhead": aead_overhead,
        },
        "bounded": (time.perf_counter() - overall_start) <= 8.0,
    }

    return report
