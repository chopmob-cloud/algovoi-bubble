# SPDX-License-Identifier: Apache-2.0
"""falcon_agility.py — side project B: Falcon-512 side support.

SANDBOX REFERENCE MODEL ONLY. No live keys are handled here.

Falcon-512 is not a FIPS standard (the standardised successor is FN-DSA /
FIPS 206, still in progress at the time of writing). This module exists
as an AGILITY TEST: adopting a new family must go through the same
suite-binding, fail-closed (I10) contract as the standard families — and
must NEVER degrade to a stand-in when the family is unreachable.

Falcon is reachable only via liboqs (oqs-python). Every surface where
liboqs is absent, or where Falcon-512 is not among the enabled schemes,
MUST refuse at bind time (PrimitiveUnavailable). There is no fallback
path, by design.
"""

FALCON_SUITE = "bubble-agility-falcon-v1"
FALCON_SCHEME = "Falcon-512"


class PrimitiveUnavailable(Exception):
    """I10: the toolchain lacks the required primitive — refuse, never degrade."""


try:
    import oqs as _oqs
except Exception:  # liboqs absent or unloadable on this surface
    _oqs = None


def oqs_importable() -> bool:
    return _oqs is not None


def _enabled_sig() -> list:
    """Enabled signature scheme names, across oqs-python API renames."""
    if _oqs is None:
        return []
    for name in ("get_enabled_sig_scheme_names", "get_enabled_sig_mechanisms"):
        fn = getattr(_oqs, name, None)
        if callable(fn):
            try:
                return list(fn())
            except Exception:
                return []
    return []


def falcon_enabled() -> bool:
    """True only when liboqs imported AND Falcon-512 is an enabled scheme."""
    return FALCON_SCHEME in _enabled_sig()


def enabled_schemes() -> list:
    return sorted(_enabled_sig())


class FalconProvider:
    """Suite-bound Falcon-512 provider: binds or refuses (I10); never degrades.

    Falcon keygen via liboqs is randomised and exposes no seeded constructor,
    so a `seed` argument can never be honoured — it is refused (Rule 3: no
    invented vectors; a seed that cannot be honoured must not be accepted).
    """

    suite_id = FALCON_SUITE
    roles = ["sig"]

    def __init__(self, seed=None):
        if not falcon_enabled():
            raise PrimitiveUnavailable(
                "Falcon-512 is unreachable on this surface (liboqs absent or "
                "scheme not enabled); refusing rather than degrading to a "
                "classical or PQC stand-in (I10)")
        if seed is not None:
            raise ValueError(
                "Falcon-512 keygen is randomised via liboqs and has no seeded "
                "constructor; refusing a seed that cannot be honoured (Rule 3)")
        try:
            self._signer = _oqs.Signature(FALCON_SCHEME)
            self._public = self._signer.generate_keypair()
        except Exception as exc:
            raise PrimitiveUnavailable(
                f"Falcon-512 keygen failed during bind ({exc!r}); refusing "
                "rather than degrading (I10)") from exc
        # oqs-python 0.16: verify(message, signature, public_key) is an
        # instance method; the verifier instance holds no key material.
        self._verifier = _oqs.Signature(FALCON_SCHEME)

    def sign(self, msg: bytes) -> bytes:
        return self._signer.sign(msg)

    def verify(self, sig: bytes, msg: bytes) -> bool:
        try:
            return bool(self._verifier.verify(msg, sig, self._public))
        except Exception:
            return False  # fail closed: bad signature, bad type, bad length

    def public_key_bytes(self) -> bytes:
        return self._public

    def scheme_name(self) -> str:
        return FALCON_SCHEME