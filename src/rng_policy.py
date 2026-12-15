# SPDX-License-Identifier: Apache-2.0
"""rng_policy.py — executable model of charter v0.2 P6 (E11).

P6 requires: key material comes only from the OS CSPRNG through the
library, never from time, pid or a caller-supplied seed; and RNG
failure REFUSES rather than degrading. Conformance includes a
failed-RNG case.

This module models the failure semantics: `generate(factory)` calls the
library's own generator (Ed25519PrivateKey.generate(), MLKEM768.generate(),
...) and on ANY exception raises RNGFailureRefused. There is deliberately
no fallback path: a degraded, deterministic or caller-seeded key produced
after an RNG failure is exactly the degradation P6 forbids.

Sandbox reference model only; no live keys are handled here.
"""

class RNGFailureRefused(Exception):
    """The library's CSPRNG-backed generation failed; refuse, never degrade."""


def generate(factory, *args, **kwargs):
    """Call a library key generator; refuse on failure, never fall back.

    `factory` is the library's own generator (e.g.
    Ed25519PrivateKey.generate). Any exception from it — including a
    deliberately injected failure in the conformance case — becomes
    RNGFailureRefused. No seed, no time, no pid, no retry-with-weaker-key:
    the only outcomes are a library key or a refusal.
    """
    try:
        return factory(*args, **kwargs)
    except Exception as e:  # fail closed: refusal, never degradation
        raise RNGFailureRefused(
            "key generation failed; refusing rather than degrading "
            f"({type(e).__name__})") from e
