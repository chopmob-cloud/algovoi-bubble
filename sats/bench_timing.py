import argparse
import json
import sys
import time
import math

import sats_core as C

# ----------------------------------------------------------------------
# Prepare objects that are reused across benchmark runs
# ----------------------------------------------------------------------
# Fixed envelope dict matching the required schema
_ENVELOPE = {
    "version": 1,
    "suite": "sats/1",
    "sender": b"\x11" * 16,
    "recipient": b"\x22" * 16,
    "seq": 1,
    "timestamp": 1700000000,
    "txn_id": b"\x01" * 16,
    "payload": b"hello SATS",
    "sig": b"\x00" * 64,
}

# Pre‑encoded blob for the decode benchmark
_ENCODED_ENVELOPE = C.encode_envelope(_ENVELOPE)

# AEAD parameters
_AEAD_KEY = b"\x00" * 32  # 32‑byte key
_AEAD_PLAINTEXT = b"\x00" * 4096  # 4 KiB of data
_AEAD_AAD = b"aad"

# ----------------------------------------------------------------------
# Benchmark operation implementations
# ----------------------------------------------------------------------
def _handshake():
    """Perform a full SATS four‑message handshake."""
    client_state, client_blob = C.client_hello(["sats/1"])
    server_state, server_blob = C.server_hello(client_blob, ["sats/1"])
    client_state2, fin_blob = C.client_finish(client_state, server_blob)
    C.server_finish(server_state, fin_blob)


def _envelope_encode():
    """Encode the fixed envelope."""
    C.encode_envelope(_ENVELOPE)


def _envelope_decode():
    """Decode the pre‑encoded envelope."""
    C.decode_envelope(_ENCODED_ENVELOPE)


def _aead_seal():
    """Seal (encrypt) a 4 KiB payload with AEAD."""
    C.aead_encrypt(_AEAD_KEY, _AEAD_PLAINTEXT, _AEAD_AAD)


# ----------------------------------------------------------------------
# Public benchmark map
# ----------------------------------------------------------------------
BENCH_OPS = {
    "handshake": (_handshake, 2000.0),
    "envelope_encode": (_envelope_encode, 20.0),
    "envelope_decode": (_envelope_decode, 20.0),
    "aead_seal": (_aead_seal, 50.0),
}


# ----------------------------------------------------------------------
# Helper utilities
# ----------------------------------------------------------------------
def _fmt_error(exc: Exception) -> str:
    """Return the error string in the required ``<ExceptionType: message>`` format."""
    return f"<{type(exc).__name__}: {exc}>"


def _median(sorted_vals):
    """Return the lower‑median of a sorted list."""
    n = len(sorted_vals)
    return sorted_vals[(n - 1) // 2]


def _p95(sorted_vals):
    """Return the 95th percentile using the nearest‑rank method."""
    n = len(sorted_vals)
    rank = math.ceil(0.95 * n)
    return sorted_vals[rank - 1]


# ----------------------------------------------------------------------
# Benchmark harness
# ----------------------------------------------------------------------
def bench(ops=None, n=5):
    """
    Run the supplied benchmark operations ``n`` times each.

    Returns a dict ``{"ok": bool, "results": {...}}`` as described in the
    specification.
    """
    if ops is None:
        ops = BENCH_OPS

    results = {}
    overall_ok = True

    for name, (func, ceiling_ms) in ops.items():
        timings = []
        error_info = None
        attempts = 0

        for _ in range(n):
            attempts += 1
            start = time.perf_counter()
            try:
                func()
            except Exception as exc:  # capture any exception
                error_info = _fmt_error(exc)
                # Stop further attempts for this operation
                break
            else:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                timings.append(elapsed_ms)

        if error_info is not None:
            # Record the error row
            results[name] = {
                "n": attempts,
                "ceiling_ms": ceiling_ms,
                "error": error_info,
            }
            overall_ok = False
            continue

        # No errors – compute statistics
        timings.sort()
        median_ms = _median(timings)
        p95_ms = _p95(timings)
        over_ceiling = median_ms > ceiling_ms

        results[name] = {
            "median_ms": median_ms,
            "p95_ms": p95_ms,
            "n": attempts,
            "ceiling_ms": ceiling_ms,
            "over_ceiling": over_ceiling,
        }

        if over_ceiling:
            overall_ok = False

    return {"ok": overall_ok, "results": results}


# ----------------------------------------------------------------------
# Command‑line entry point
# ----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Run SATS benchmark suite")
    parser.add_argument(
        "--n",
        type=int,
        default=5,
        help="Number of iterations per operation (default: 5)",
    )
    args = parser.parse_args()

    report = bench(n=args.n)
    print(json.dumps(report, sort_keys=True, indent=1))

    sys.exit(0 if report.get("ok") else 1)


if __name__ == "__main__":
    main()
