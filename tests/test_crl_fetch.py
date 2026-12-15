# SPDX-License-Identifier: Apache-2.0
"""test_crl_fetch.py — security tests for the CRL fetch/cache layer (crl_fetch.py).

Mirrors test_bubble_crl.py's style: one class per security property
(T1-T4), plus a round-trip happy path. crl_fetch.py adds no new format or
primitive of its own — these tests prove the transport, cache and
staleness bound around bubble_crl's existing verification behave, not the
verification itself (that is bubble_crl.py's own test file's job).
"""

import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa

import chain_context
import bubble_pki as PKI
from bubble_pki import BubbleCA
from bubble_crl import BubCRL, BubCRLError
from crl_fetch import CRLFetcher, CRLFetchError

HAB_A = chain_context.ALGORAND_MAINNET_HABITAT
HAB_B = chain_context.VOI_MAINNET_HABITAT

_PQC = PKI.HYBRID_PQC_AVAILABLE


def _keys():
    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.generate()
    return ed, ml, ml.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()


def _root_ca(habitat=HAB_A, era=(0, 1000)):
    ed, ml, _, _ = _keys()
    ca = BubbleCA("root", ml, ed, habitat, sandbox=True)
    cert = ca.self_sign(era)
    return ca, cert, ml, ed


def _issue(cert, ml, ed, era, revoked=()):
    digests = [hashlib.sha256(x).digest() if len(x) != 32 else x for x in revoked]
    return BubCRL.issue(issuer_cert=cert, ml_dsa_private_key=ml,
                         ed25519_private_key=ed, era=era, revoked=digests).encode()


class _FakeTransport:
    """Records every call; serves queued (status, body) responses in order,
    or raises if told to simulate an outage."""

    def __init__(self, responses=None, raise_exc=None):
        self.calls = []
        self._responses = list(responses or [])
        self._raise_exc = raise_exc

    def __call__(self, method, url, *, headers, body, timeout):
        self.calls.append({"method": method, "url": url, "headers": headers,
                            "body": body, "timeout": timeout})
        if self._raise_exc is not None:
            raise self._raise_exc
        status, resp_body = self._responses.pop(0)
        return status, {}, resp_body


DP = "https://crl.example/root.crl"


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class TransportCallTests(unittest.TestCase):
    def test_transport_is_called_with_the_distribution_point(self):
        _, cert, ml, ed = _root_ca()
        body = _issue(cert, ml, ed, era=5, revoked=[])
        transport = _FakeTransport(responses=[(200, body)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        fetcher.fetch(cert, DP)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(transport.calls[0]["url"], DP)
        self.assertEqual(transport.calls[0]["method"], "GET")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class T1CacheTests(unittest.TestCase):
    def test_cache_hit_avoids_a_second_fetch(self):
        _, cert, ml, ed = _root_ca()
        body = _issue(cert, ml, ed, era=5, revoked=[])
        transport = _FakeTransport(responses=[(200, body)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        first = fetcher.fetch(cert, DP)
        second = fetcher.fetch(cert, DP)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(first.era, second.era)

    def test_stale_cache_is_refetched_and_picks_up_a_new_revocation(self):
        _, cert, ml, ed = _root_ca()
        digest = hashlib.sha256(b"newly-revoked-cert").digest()
        body_old = _issue(cert, ml, ed, era=0, revoked=[])
        body_new = _issue(cert, ml, ed, era=1, revoked=[digest])
        transport = _FakeTransport(responses=[(200, body_old), (200, body_new)])

        # Policy starts by trusting era 0; advances to require era >= 1,
        # simulating time/era moving on after the first fetch was cached.
        min_era = {"value": 0}
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= min_era["value"])

        first = fetcher.fetch(cert, DP)
        self.assertFalse(first.is_revoked(digest))
        self.assertEqual(len(transport.calls), 1)

        min_era["value"] = 1  # the cached era-0 entry is now stale
        second = fetcher.fetch(cert, DP)
        self.assertEqual(len(transport.calls), 2)  # T1: must have refetched
        self.assertTrue(second.is_revoked(digest))


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class T2IssuerBindingTests(unittest.TestCase):
    def test_wrong_issuer_crl_is_refused_as_unchanged_bubcrlerror(self):
        _, cert_a, ml_a, ed_a = _root_ca(habitat=HAB_A)
        _, cert_b, ml_b, ed_b = _root_ca(habitat=HAB_B)
        # The distribution point serves a CRL genuinely issued by cert_b,
        # but the caller is asking to fetch cert_a's CRL.
        body = _issue(cert_b, ml_b, ed_b, era=0, revoked=[])
        transport = _FakeTransport(responses=[(200, body)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        with self.assertRaisesRegex(BubCRLError, "habitat|issuer_id"):
            fetcher.fetch(cert_a, DP)

    def test_verification_failure_on_fetched_bytes_propagates_unchanged(self):
        _, cert, ml, ed = _root_ca()
        good = BubCRL.issue(issuer_cert=cert, ml_dsa_private_key=ml,
                             ed25519_private_key=ed, era=0,
                             revoked=[hashlib.sha256(b"a").digest()])
        import cbor2
        d = cbor2.loads(good.encode())
        d["rev"] = [hashlib.sha256(b"b").digest()]  # tamper after signing
        tampered_bytes = cbor2.dumps(d, canonical=True)
        transport = _FakeTransport(responses=[(200, tampered_bytes)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        with self.assertRaisesRegex(BubCRLError, "signature verification failed"):
            fetcher.fetch(cert, DP)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class T3StalenessTests(unittest.TestCase):
    def test_stale_era_crl_is_refused_per_freshness_policy(self):
        _, cert, ml, ed = _root_ca()
        body = _issue(cert, ml, ed, era=1, revoked=[])
        transport = _FakeTransport(responses=[(200, body)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 5)
        with self.assertRaisesRegex(CRLFetchError, "stale"):
            fetcher.fetch(cert, DP)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class T5RollbackTests(unittest.TestCase):
    def test_a_lower_era_refetch_cannot_roll_the_cache_back(self):
        """After a newer CRL era is accepted, a refetch that returns an older
        (even policy-fresh) CRL is refused and the newer one keeps being served."""
        _, cert, ml, ed = _root_ca()
        newer = _issue(cert, ml, ed, era=900, revoked=[b"compromised-key"])
        older = _issue(cert, ml, ed, era=100, revoked=[])
        transport = _FakeTransport(responses=[(200, newer), (200, older)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 50)
        self.assertEqual(fetcher.fetch(cert, DP).era, 900)

        # The cached 900 goes stale, forcing a refetch that answers with the
        # older era 100, which still satisfies the freshness policy.
        fetcher._freshness_policy = lambda era: era >= 50 and era != 900
        with self.assertRaises(CRLFetchError) as ctx:
            fetcher.fetch(cert, DP)
        self.assertIn("rollback", str(ctx.exception))
        self.assertEqual(len(transport.calls), 2)

        # The newer revocation is still what the cache serves, with no refetch.
        fetcher._freshness_policy = lambda era: era >= 50
        served = fetcher.fetch(cert, DP)
        self.assertEqual(served.era, 900)
        self.assertTrue(served.is_revoked(hashlib.sha256(b"compromised-key").digest()))
        self.assertEqual(len(transport.calls), 2)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class T4TransportFailureTests(unittest.TestCase):
    def test_transport_exception_does_not_fail_open(self):
        _, cert, ml, ed = _root_ca()
        transport = _FakeTransport(raise_exc=ConnectionError("boom"))
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        with self.assertRaisesRegex(CRLFetchError, "transport failed"):
            fetcher.fetch(cert, DP)

    def test_transport_non_200_does_not_fail_open(self):
        _, cert, ml, ed = _root_ca()
        transport = _FakeTransport(responses=[(404, b"")])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        with self.assertRaisesRegex(CRLFetchError, "non-200"):
            fetcher.fetch(cert, DP)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class T6CacheKeyTests(unittest.TestCase):
    def test_two_cas_sharing_subject_id_do_not_cross_serve_crls(self):
        """M3: two CAs both named 'root' but with different keys/habitats must
        not share cache or anti-rollback state keyed by subject_id alone."""
        _, cert_a, ml_a, ed_a = _root_ca(habitat=HAB_A)
        _, cert_b, ml_b, ed_b = _root_ca(habitat=HAB_B)
        self.assertEqual(cert_a.subject_id, cert_b.subject_id)
        digest_a = hashlib.sha256(b"revoked-under-a").digest()
        digest_b = hashlib.sha256(b"revoked-under-b").digest()
        body_a = _issue(cert_a, ml_a, ed_a, era=5, revoked=[digest_a])
        body_b = _issue(cert_b, ml_b, ed_b, era=5, revoked=[digest_b])
        transport = _FakeTransport(responses=[(200, body_a), (200, body_b)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)

        crl_a = fetcher.fetch(cert_a, "https://a.example/root.crl")
        crl_b = fetcher.fetch(cert_b, "https://b.example/root.crl")
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(transport.calls[0]["url"], "https://a.example/root.crl")
        self.assertEqual(transport.calls[1]["url"], "https://b.example/root.crl")
        self.assertEqual(crl_a.habitat, HAB_A)
        self.assertEqual(crl_b.habitat, HAB_B)
        self.assertTrue(crl_b.is_revoked(digest_b))
        self.assertFalse(crl_b.is_revoked(digest_a))

        # A's cached entry still serves A with no additional fetch.
        again_a = fetcher.fetch(cert_a, "https://a.example/root.crl")
        self.assertEqual(len(transport.calls), 2)
        self.assertTrue(again_a.is_revoked(digest_a))
        self.assertEqual(again_a.habitat, HAB_A)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class RoundTripTests(unittest.TestCase):
    def test_fresh_fetch_returns_verified_crl_with_revocations(self):
        _, cert, ml, ed = _root_ca()
        digest = hashlib.sha256(b"revoked-cert").digest()
        body = _issue(cert, ml, ed, era=3, revoked=[digest])
        transport = _FakeTransport(responses=[(200, body)])
        fetcher = CRLFetcher(transport, freshness_policy=lambda era: era >= 0)
        crl = fetcher.fetch(cert, DP)
        self.assertEqual(crl.era, 3)
        self.assertTrue(crl.is_revoked(digest))
        self.assertFalse(crl.is_revoked(b"\x00" * 32))

    def test_constructor_requires_http_and_freshness_policy(self):
        with self.assertRaisesRegex(CRLFetchError, "http"):
            CRLFetcher(None, freshness_policy=lambda era: True)
        with self.assertRaisesRegex(CRLFetchError, "freshness_policy"):
            CRLFetcher(lambda *a, **k: (200, {}, b""), freshness_policy=None)


if __name__ == "__main__":
    unittest.main()
