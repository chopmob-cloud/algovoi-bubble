# SPDX-License-Identifier: Apache-2.0
"""crl_fetch.py — CRL revocation transport with era-staleness bound (G4).

Fetches an issuer's CRL (``bubble_crl.BubCRL``) from a distribution point
over an injected transport, caches it, and refuses to trust a fetched or
cached CRL that fails bubble_crl's own signature/issuer-binding checks or
the caller's freshness policy.

No new format, no new cryptographic primitive: a fetched CRL is decoded and
verified exclusively through ``bubble_crl.BubCRL.decode`` /
``.verify_issuer`` — the same hybrid (ML-DSA-65 + Ed25519) verification
``bubble_pki.verify_chain``'s F20 opt-in already relies on. This module adds
transport, caching and a staleness bound around that existing verification;
it signs, verifies or hashes nothing of its own.

Transport is injected, mirroring ``bubble_pki.ScittTransparencyBackend`` /
``scitt_binding.ScrapiTransport``: ``http`` has the signature

    http(method, url, *, headers, body, timeout) -> (status, headers, body)

so a test double stands in for the live service and no network call is made
by this module itself.

Freshness is caller-supplied, in the same explicit-opt-in style as F20's
``crl`` parameter on ``bubble_pki.verify_chain``: this module invents no
default notion of "fresh". ``freshness_policy`` is a callable
``(era: int) -> bool`` the caller re-evaluates however it likes (a fixed
floor, a live epoch source, a sliding window) — a cached CRL is re-checked
against it on every call to :meth:`CRLFetcher.fetch`, not just once at
cache-fill time, so a CRL that goes stale while sitting in the cache is
never served past that point.

Security properties enforced, each covering by
tools/crl_fetch_mutation_check.py:

  T1  A cache hit is still re-checked against the freshness policy before
      being served; a CRL that has gone stale in cache is refetched, not
      returned (closes a "stale cache outlives a new revocation" gap).
  T2  A freshly fetched CRL is bound to the issuer cert the caller asked
      for via BubCRL.verify_issuer (fail-closed C1/C3/C4) before anything
      else trusts it; a CRL for the wrong issuer is refused as an
      unchanged bubble_crl.BubCRLError.
  T3  A freshly fetched CRL whose own era fails the freshness policy is
      refused and never cached.
  T4  A transport failure (exception or non-200 status) is refused
      (CRLFetchError); it never degrades to "no CRL" / fail-open.
  T5  A fetched CRL whose era is older than the latest accepted era for
      that issuer is refused (CRLFetchError): a refetch can never roll the
      cache back to an older revocation list, even one the freshness
      policy would still accept.

Sandbox reference model only. No live wiring; Stage 4 (live issuance/fetch) is outside the v1.0.0 scope and adopter-owned, the same boundary as bubble_crl.py and bubble_pki.py.
"""

from __future__ import annotations

from typing import Callable, Dict, Optional, Tuple

from bubble_crl import BubCRL, BubCRLError  # noqa: F401 - re-exported for callers

__all__ = ["CRLFetcher", "CRLFetchError"]


class CRLFetchError(Exception):
    """Raised for any transport, caching or staleness failure in CRLFetcher.

    Never raised for a verification failure on fetched bytes — those
    propagate as ``bubble_crl.BubCRLError``, unchanged, so a caller already
    catching ``BubCRLError`` for bubble_crl keeps working against this
    module too (T2).
    """


class CRLFetcher:
    """Fetch, cache and freshness-gate CRLs by distribution point.

    ``http`` is a mandatory injected transport callable (see module
    docstring); there is no built-in default, so a caller cannot
    accidentally make a real network call it did not explicitly wire up.

    ``freshness_policy`` is a mandatory caller-supplied callable
    ``(era: int) -> bool``. It is evaluated fresh on every call to
    :meth:`fetch`, including cache hits (T1).

    ``bubble_pki.verify_chain`` binds a CRL to the epoch being verified
    (``crl.era == epoch``), so a floor or sliding-window policy is suited
    only to fetching/caching: when the fetched CRL is handed to
    ``verify_chain`` at a different epoch the verifier refuses it
    fail-closed.  Use an equality policy against the live epoch for that
    pairing.
    """

    def __init__(self, http: Callable, *, freshness_policy: Callable[[int], bool],
                 timeout: Optional[float] = None) -> None:
        if http is None:
            raise CRLFetchError("an injected http callable is required")
        if freshness_policy is None:
            raise CRLFetchError("a freshness_policy callable is required")
        self._http = http
        self._freshness_policy = freshness_policy
        self._timeout = timeout
        # Cache keyed by issuer certificate digest + era (the CRL's own era
        # field); keying by the digest, not subject_id, stops two CAs that
        # share a name from cross-serving each other's CRLs.  A pointer per
        # issuer digest tracks which era is the latest accepted one, since
        # era is only known once a CRL has actually been fetched.
        self._cache: Dict[Tuple[bytes, int], BubCRL] = {}
        self._latest_era: Dict[bytes, int] = {}

    def fetch(self, issuer_cert, distribution_point: str) -> BubCRL:
        """Return a CRL for ``issuer_cert``, verified and fresh.

        Fetches from ``distribution_point`` over the injected transport on a
        cache miss or once a cached entry's era fails the freshness policy
        (T1). Raises ``CRLFetchError`` on any transport or staleness
        failure, and propagates ``bubble_crl.BubCRLError`` unchanged on any
        verification failure (T2) — never fails open (T4).
        """
        issuer_id = issuer_cert.subject_id
        issuer_key = issuer_cert.cert_digest()

        latest_era = self._latest_era.get(issuer_key)
        if latest_era is not None and self._freshness_policy(latest_era):
            return self._cache[(issuer_key, latest_era)]
        # T1: either no cache yet, or the cached entry has gone stale since
        # it was fetched — either way, fall through and fetch/refetch below
        # rather than keep serving a cached CRL the policy no longer trusts.

        try:
            status, _headers, body = self._http(
                "GET", distribution_point, headers={}, body=None,
                timeout=self._timeout,
            )
        except Exception as exc:  # noqa: BLE001 - any transport fault is a refusal
            raise CRLFetchError(f"CRL transport failed: {exc}") from exc
        if status != 200:
            raise CRLFetchError(
                f"CRL transport returned non-200 status: {status!r}"
            )

        crl = BubCRL.decode(body)
        crl.verify_issuer(issuer_cert)  # T2: propagates BubCRLError unchanged

        if not self._freshness_policy(crl.era):
            raise CRLFetchError(f"fetched CRL is stale: era={crl.era}")  # T3

        # T5: a fetched CRL may never roll the cache back to an older era.
        # Anything below the latest accepted era for this issuer is refused
        # before it is cached; the newer entry stays the one served.
        previous = self._latest_era.get(issuer_key)
        if previous is not None and crl.era < previous:
            raise CRLFetchError(
                f"fetched CRL era {crl.era} is older than the latest accepted "
                f"era {previous} for issuer {issuer_id!r}; refusing a rollback")

        self._cache[(issuer_key, crl.era)] = crl
        self._latest_era[issuer_key] = crl.era
        return crl
