TIERS = [1e12, 1e18, 1e24, 1e30]

SECONDS_PER_YEAR = 365.25 * 24 * 3600


def _years(bits: int, rate: float) -> float:
    """Convert a security bit‑level into years given an adversary rate."""
    return (2 ** bits) / rate / SECONDS_PER_YEAR


def table(rate: float) -> dict:
    """
    Return a margin table for the given adversary guess rate (guesses per second).

    The table contains, for each primitive, the security bits, the time in years
    required to exhaust the search space at the supplied rate, and a short
    textual description of the underlying security assumption.
    """
    # Primitive security bits (as defined by the specification)
    mlkem_bits = 256          # NIST category‑5 estimate for ML‑KEM‑1024
    x448_bits = 224           # Pollard‑rho on a 448‑bit curve
    mldsa_bits = 256          # NIST category‑5 estimate for ML‑DSA‑87
    aead_tag_bits = 128       # 128‑bit authentication tag

    # Build the result dictionary
    result = {
        "mlkem1024": {
            "bits": mlkem_bits,
            "years": _years(mlkem_bits, rate),
            "assumptions": (
                "Core‑SVP classical gate estimate, NIST category 5 parameters"
            ),
        },
        "x448": {
            "bits": x448_bits,
            "years": _years(x448_bits, rate),
            "assumptions": (
                "Pollard‑rho on a 448‑bit curve, ~2**224 group operations"
            ),
        },
        "mldsa87": {
            "bits": mldsa_bits,
            "years": _years(mldsa_bits, rate),
            "assumptions": (
                "NIST category 5 security estimate for ML‑DSA‑87"
            ),
        },
        "aead_tag": {
            "bits": aead_tag_bits,
            "years": _years(aead_tag_bits, rate),
            "assumptions": (
                "Forgery bound: 128‑bit tag, 2**128 attempts for ~50 % chance"
            ),
        },
        "nonce_collision": {
            # Birthday bound for a 96‑bit random nonce with collision probability ≈2⁻³³
            "messages": (2 ** 96 * 2 ** 33) ** 0.5,
            "assumptions": (
                "Birthday bound for 96‑bit nonce, volume limit before rekey"
            ),
        },
    }

    return result


def crossover() -> dict:
    """
    Determine the first tier at which any primitive’s margin drops below 1 billion years.

    Returns a dictionary with the primitive name and the tier value.
    """
    for tier in TIERS:
        margins = table(tier)
        for primitive, data in margins.items():
            # Only primitives that have a "years" entry are relevant for the crossover.
            if "years" in data and data["years"] < 1e9:
                return {"primitive": primitive, "tier": tier}
    # If none drop below the threshold (should not happen with the given data),
    # return an empty dict.
    return {}
