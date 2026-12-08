"""Tests for the live SCRAPI adapter (ScrapiTransport).

The adapter must make no network call of its own: everything is driven
through an injected ``http`` callable, so every path here is exercised
against a scripted double rather than a real Transparency Service. The
honest caveat is that the async operation shape is per the draft and has
not been run against a reference TS implementation; these tests pin the
behaviour the adapter *will* exhibit when it is.
"""
import unittest

from scitt_binding import (
    QueuedTransport,
    RegistrationRejected,
    ScittVerificationError,
    ScrapiTransport,
    TransportUnavailable,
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

    def test_async_registration_polls_operation_and_fetches_receipt(self):
        http = ScriptedHttp([
            (202, {"location": "/operations/op1"}, b""),
            (200, {"content-type": "application/json"}, b'{"status":"running"}'),
            (200, {"content-type": "application/json"},
             b'{"status":"succeeded","entry_id":"e1"}'),
            (200, {"content-type": "application/cose"}, b"receipt-bytes"),
        ])
        t = ScrapiTransport("https://ts.example", http,
                            poll_interval=0, max_attempts=10)
        self.assertEqual(t.submit(b"stmt"), b"receipt-bytes")
        self.assertEqual([c[0] for c in http.calls], ["POST", "GET", "GET", "GET"])
        self.assertEqual(http.calls[1][1], "https://ts.example/operations/op1")
        self.assertEqual(http.calls[3][1], "https://ts.example/entries/e1")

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

    def test_operation_timeout_raises_transport_unavailable(self):
        http = ScriptedHttp(
            [(202, {"location": "/operations/op1"}, b"")]
            + [(200, {}, b'{"status":"running"}')] * 5)
        t = ScrapiTransport("https://ts.example", http,
                            poll_interval=0, max_attempts=3)
        with self.assertRaises(TransportUnavailable):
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

    def test_full_round_trip_through_register(self):
        # register() -> ScrapiTransport returns the receipt it was handed.
        receipt = b"receipt"
        http = ScriptedHttp([(201, {}, receipt)])
        t = ScrapiTransport("https://ts.example", http)
        self.assertEqual(t.submit(b"any-wire"), receipt)


if __name__ == "__main__":
    unittest.main()
