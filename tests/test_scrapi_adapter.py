# SPDX-License-Identifier: Apache-2.0
"""Tests for the live SCRAPI adapter (ScrapiTransport).

The adapter must make no network call of its own: everything is driven
through an injected ``http`` callable, so every path here is exercised
against a scripted double rather than a real Transparency Service. The
honest caveat is that the async operation shape is per the draft and has
not been run against a reference TS implementation; these tests pin the
behaviour the adapter *will* exhibit when it is.
"""
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scitt_binding import (
    QueuedTransport,
    RegistrationRejected,
    ScittVerificationError,
    ScrapiTransport,
    TransportUnavailable,
    make_statement,
    register,
)


class ScriptedHttp:
    """An http callable that returns responses from a script in call order
    and records every call for inspection."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, *, headers, body=b"", timeout=None):
        self.calls.append((method, url, dict(headers), body, timeout))
        return self.responses.pop(0)


class TestScrapiTransport(unittest.TestCase):
    def test_sync_registration_returns_receipt(self):
        receipt = b"\xd2receipt"
        http = ScriptedHttp([(201, {"content-type": "application/cose"}, receipt)])
        t = ScrapiTransport("https://ts.example", http, token="tok")
        self.assertEqual(t.submit(b"statement"), receipt)
        method, url, headers, body, _timeout = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://ts.example/entries")
        self.assertEqual(body, b"statement")
        self.assertEqual(headers["Authorization"], "Bearer tok")
        self.assertEqual(headers["Content-Type"], "application/cose")

    def test_async_registration_polls_receipt_resource(self):
        http = ScriptedHttp([
            (202, {"location": "/entries/e1"}, b""),
            (204, {"retry-after": "0"}, b""),
            (200, {"content-type": "application/cose"}, b"receipt-bytes"),
        ])
        t = ScrapiTransport("https://ts.example", http,
                            poll_interval=0, max_attempts=10)
        self.assertEqual(t.submit(b"stmt"), b"receipt-bytes")
        self.assertEqual([c[0] for c in http.calls], ["POST", "GET", "GET"])
        self.assertEqual(http.calls[1][1], "https://ts.example/entries/e1")
        self.assertEqual(http.calls[2][1], "https://ts.example/entries/e1")

    def test_network_error_raises_transport_unavailable(self):
        def boom(method, url, *, headers, body=b"", timeout=None):
            raise OSError("connection refused")

        t = ScrapiTransport("https://ts.example", boom)
        with self.assertRaises(TransportUnavailable):
            t.submit(b"stmt")

    def test_rejection_raises_registration_rejected(self):
        http = ScriptedHttp([(403, {}, b"forbidden")])
        t = ScrapiTransport("https://ts.example", http)
        with self.assertRaises(RegistrationRejected):
            t.submit(b"stmt")

    def test_no_token_sends_no_auth_header(self):
        http = ScriptedHttp([(201, {}, b"r")])
        t = ScrapiTransport("https://ts.example", http)
        t.submit(b"stmt")
        self.assertNotIn("Authorization", http.calls[0][2])

    def test_202_without_location_fails_closed(self):
        http = ScriptedHttp([(202, {}, b"")])
        t = ScrapiTransport("https://ts.example", http)
        with self.assertRaises(ScittVerificationError):
            t.submit(b"stmt")

    def test_201_without_body_or_location_fails_closed(self):
        # A 201 that returns neither a receipt nor a Location is malformed:
        # returning None here would conflate it with the queued-unavailable
        # sentinel register() uses, so it must refuse instead.
        http = ScriptedHttp([(201, {}, b"")])
        t = ScrapiTransport("https://ts.example", http)
        with self.assertRaises(ScittVerificationError):
            t.submit(b"stmt")

    def test_poll_timeout_raises_transport_unavailable(self):
        http = ScriptedHttp(
            [(202, {"location": "/entries/e1"}, b"")]
            + [(204, {}, b"")] * 5)
        t = ScrapiTransport("https://ts.example", http,
                            poll_interval=0, max_attempts=3)
        with self.assertRaises(TransportUnavailable):
            t.submit(b"stmt")

    def test_poll_404_raises_registration_rejected(self):
        http = ScriptedHttp([
            (202, {"location": "/entries/e1"}, b""),
            (404, {}, b""),
        ])
        t = ScrapiTransport("https://ts.example", http, poll_interval=0)
        with self.assertRaises(RegistrationRejected):
            t.submit(b"stmt")

    def test_queued_transport_buffers_on_unavailable(self):
        def boom(method, url, *, headers, body=b"", timeout=None):
            raise OSError("down")

        inner = ScrapiTransport("https://ts.example", boom)
        q = QueuedTransport(inner)
        self.assertIsNone(q.submit(b"stmt"))
        self.assertEqual(len(q.queue), 1)

    def test_construction_requires_base_url_and_http(self):
        with self.assertRaises(ValueError):
            ScrapiTransport("", lambda *a, **k: (0, {}, b""))
        with self.assertRaises(ValueError):
            ScrapiTransport("https://ts.example", None)

    def test_register_integration_returns_receipt(self):
        # register() signs a statement and submits the COSE_Sign1 wire to the
        # transport, which returns the receipt it was handed.
        priv = Ed25519PrivateKey.generate()
        stmt = make_statement("checkpoint", iss="urn:bubble:issuer", era=1,
                              ts=1700000000, suite_id="urn:bubble:suite",
                              era_head_digest="a" * 64, chain_len=1)
        http = ScriptedHttp([(201, {}, b"receipt")])
        t = ScrapiTransport("https://ts.example", http)
        self.assertEqual(register(priv, stmt, "kid", t), b"receipt")
        method, url, _headers, body, _timeout = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://ts.example/entries")
        self.assertEqual(body[0], 0xD2)  # CBOR tag 18 = COSE_Sign1


class TestScrapiLocationOrigin(unittest.TestCase):
    """M4: receipt Location headers must stay on the configured base origin,
    and the bearer token must never be sent anywhere else."""

    def test_cross_origin_absolute_location_refused_without_get(self):
        http = ScriptedHttp([
            (202, {"location": "https://evil.example/steal"}, b""),
            (200, {}, b"leaked"),
        ])
        t = ScrapiTransport("https://ts.example", http,
                            token="secret-token", poll_interval=0)
        with self.assertRaises(ScittVerificationError):
            t.submit(b"stmt")
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(http.calls[0][0], "POST")
        self.assertEqual(http.calls[0][1], "https://ts.example/entries")
        self.assertTrue(all("evil.example" not in c[1] for c in http.calls))

    def test_https_base_rejects_http_downgrade_location(self):
        http = ScriptedHttp([
            (202, {"location": "http://ts.example/entries/e1"}, b""),
            (200, {}, b"leaked"),
        ])
        t = ScrapiTransport("https://ts.example", http,
                            token="secret-token", poll_interval=0)
        with self.assertRaises(ScittVerificationError):
            t.submit(b"stmt")
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(http.calls[0][1], "https://ts.example/entries")

    def test_same_origin_absolute_location_is_followed(self):
        loc = "https://ts.example:443/entries/e1"  # default port normalised
        http = ScriptedHttp([
            (202, {"location": loc}, b""),
            (200, {}, b"receipt-bytes"),
        ])
        t = ScrapiTransport("https://ts.example", http,
                            token="secret-token", poll_interval=0)
        self.assertEqual(t.submit(b"stmt"), b"receipt-bytes")
        self.assertEqual([c[0] for c in http.calls], ["POST", "GET"])
        self.assertEqual(http.calls[1][1], loc)
        self.assertEqual(http.calls[1][2]["Authorization"], "Bearer secret-token")

    def test_same_origin_protocol_relative_location_is_followed(self):
        loc = "//ts.example/entries/e1"  # inherits the https base scheme
        http = ScriptedHttp([
            (202, {"location": loc}, b""),
            (200, {}, b"receipt-bytes"),
        ])
        t = ScrapiTransport("https://ts.example", http,
                            token="secret-token", poll_interval=0)
        self.assertEqual(t.submit(b"stmt"), b"receipt-bytes")
        self.assertEqual(http.calls[1][1], "https://ts.example/entries/e1")

    def test_bearer_token_never_reaches_non_base_origin(self):
        for loc in ("https://evil.example/r",
                    "https://ts.example.evil.example/r",
                    "https://ts.example:8443/r",
                    "//evil.example/r"):
            with self.subTest(location=loc):
                http = ScriptedHttp([
                    (202, {"location": loc}, b""),
                    (200, {}, b"leaked"),
                ])
                t = ScrapiTransport("https://ts.example", http,
                                    token="secret-token", poll_interval=0)
                with self.assertRaises(ScittVerificationError):
                    t.submit(b"stmt")
                self.assertEqual(len(http.calls), 1)
                method, url, headers, _body, _timeout = http.calls[0]
                self.assertEqual(method, "POST")
                self.assertEqual(url, "https://ts.example/entries")
                self.assertEqual(headers["Authorization"], "Bearer secret-token")


if __name__ == "__main__":
    unittest.main()
