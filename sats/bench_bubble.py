import os
import platform
import sys
import time
from typing import Dict, Any

import bubble_life
import bubble_header

# ----------------------------------------------------------------------
# Helper: measure how many operations per second can be performed.
# ----------------------------------------------------------------------
def _measure_ops(func, *args, target_seconds: float = 0.2, **kwargs) -> float:
    """Run *func* repeatedly until at least *target_seconds* have elapsed.
    Return the number of operations per second."""
    count = 0
    start = time.perf_counter()
    elapsed = 0.0
    while elapsed < target_seconds:
        func(*args, **kwargs)
        count += 1
        elapsed = time.perf_counter() - start
    # Guard against division by zero (should never happen)
    return count / elapsed if elapsed > 0 else 0.0

# ----------------------------------------------------------------------
# Ratchet cost measurement
# ----------------------------------------------------------------------
def ratchet_cost(steps: int) -> float:
    """Return the time (in seconds) required to derive *steps* keys from a fresh seed.
    Derivation starts at epoch 1 (the first valid epoch)."""
    seed = os.urandom(32)
    start = time.perf_counter()
    # Derive keys for epochs 1 .. steps (inclusive)
    for i in range(1, steps + 1):
        bubble_life.key_at(seed, i)
    return time.perf_counter() - start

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
    seal_rate = _measure_ops(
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

    open_rate = _measure_ops(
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
    ratchet_seconds = ratchet_cost(ratchet_steps)
    ratchet_per_s = ratchet_steps / ratchet_seconds if ratchet_seconds > 0 else 0.0
    per_step_us = (ratchet_seconds / ratchet_steps) * 1_000_000 if ratchet_steps else 0.0

    # ------------------------------------------------------------------
    # AEAD throughput (1 MiB payload)
    # ------------------------------------------------------------------
    # Measure seal time for the large payload
    start_seal = time.perf_counter()
    sealed_large = bubble_life.seal(
        key,
        b"a" * payload_aead,
        epoch=epoch,
        habitat=habitat,
    )
    seal_elapsed = time.perf_counter() - start_seal

    # Verify overhead is exactly 28 bytes (tests will assert this)
    aead_overhead = len(sealed_large) - payload_aead

    aead_mb_per_s = (
        (payload_aead / (1024 * 1024)) / seal_elapsed
        if seal_elapsed > 0 else 0.0
    )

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
        "scaling_ratio": round(ratchet_cost(800) / max(ratchet_cost(200), 1e-9), 2),
            "steps": ratchet_steps,
            "per_step_us": per_step_us,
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
