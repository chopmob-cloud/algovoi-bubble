"""T5: resource bounds on the wire.

The campaign matrix asks four things of the codec: a 1 MiB+ payload, a 4 GiB length prefix, a
100-deep nesting and a 10 000-suite hello must each be handled in bounded time and bounded
allocation. Measured on 2026-12-02, three of the four already hold and the fourth does not: a
server accepts a hello naming ten thousand suites.

So the gate is not "the codec refuses big things" in general. Each case states the property that
makes the refusal safe, and the hello case is the one this gate exists to make red:

- a length prefix beyond the buffer is refused *before* slicing, so a 4 GiB claim costs nothing;
- a payload over the cap is refused on its declared length, not after copying a megabyte;
- nesting is opaque: the decoder does not recurse, so 100 levels cost the same as 1;
- a hello is bounded by the number of suites it names, because every suite is parsed, compared
  and echoed before any crypto runs — ten thousand of them is 60 kB of work an unauthenticated
  peer chose for the server.

`MAX_SUITES` is the contract. It is small on purpose: a real client offers a handful.
"""

import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_core as C  # noqa: E402


def envelope(**over):
    base = dict(suite="sats-v1", sender=b"s" * 16, recipient=b"r" * 16, seq=1,
                timestamp=1, txn_id=b"t" * 16, payload=b"a" * 64, sig=b"b" * 64)
    base.update(over)
    return C.encode_envelope(base)


class BoundsTests(unittest.TestCase):
    def timed(self, fn):
        start = time.perf_counter()
        try:
            result = fn()
            outcome = ("ok", result)
        except Exception as exc:            # the refusal is the point; the type is asserted below
            outcome = ("raised", exc)
        return outcome, (time.perf_counter() - start) * 1000.0

    def test_a_4gib_length_prefix_is_refused_before_slicing(self):
        blob = b"\x01" + b"\xff\xff\xff\xff" + b"x" * 16
        (kind, value), ms = self.timed(lambda: C.decode_envelope(blob))
        self.assertEqual(kind, "raised")
        self.assertIsInstance(value, C.DecodeError)
        self.assertIn("Truncated", str(value))
        self.assertLess(ms, 50.0, f"a 4 GiB claim took {ms:.1f} ms")

    def test_a_payload_over_the_cap_is_refused_on_its_length(self):
        (kind, value), ms = self.timed(lambda: C.decode_envelope(envelope(payload=b"a" * (C._MAX_PAYLOAD + 1))))
        self.assertEqual(kind, "raised")
        self.assertIsInstance(value, C.DecodeError)
        self.assertIn("too large", str(value).lower())
        self.assertLess(ms, 50.0, f"an oversized payload took {ms:.1f} ms")

    def test_nesting_is_opaque_so_depth_does_not_cost(self):
        inner = b"x"
        for _ in range(100):
            inner = envelope(payload=inner)
        (kind, value), ms = self.timed(lambda: C.decode_envelope(inner))
        self.assertEqual(kind, "ok", f"the decoder must not follow payload nesting: {value!r}")
        self.assertIsInstance(value["payload"], bytes)
        self.assertLess(ms, 50.0, f"100-deep nesting took {ms:.1f} ms")

    def test_a_normal_hello_still_works(self):
        """The cap must not break the handshake it is protecting."""
        state, blob = C.client_hello(["sats-v1", "x25519", "ml-kem-768"])
        self.assertIn("x448_priv", state)
        server_state, _sh = C.server_hello(blob, ["sats-v1", "x25519", "ml-kem-768"])
        self.assertEqual(server_state["suite"], "sats-v1")

    def test_the_cap_admits_exactly_what_it_declares(self):
        cap = C.MAX_SUITES
        self.assertIsInstance(cap, int)
        self.assertGreater(cap, 0)
        self.assertLessEqual(cap, 256, "a suite cap above 256 is not a bound")
        offered = [f"suite-{i}" for i in range(cap)]
        state, blob = C.client_hello(offered)
        self.assertIn("x448_priv", state)
        C.server_hello(blob, offered)          # at the cap: still a handshake

    def test_ten_thousand_suites_are_refused_client_side(self):
        (kind, value), ms = self.timed(lambda: C.client_hello([f"suite-{i}" for i in range(10000)]))
        self.assertEqual(kind, "raised", "a client offering 10 000 suites must be refused, not served")
        self.assertIn("suite", str(value).lower())
        self.assertLess(ms, 50.0, f"10 000 suites took {ms:.1f} ms")

    def test_ten_thousand_suites_are_refused_at_the_server(self):
        """The peer chooses this number, so the server is the side that must not honour it.

        The hello names a supported suite as well, so "no common suite" cannot be the reason it is
        refused — the only difference from a legitimate offer is that it names ten thousand others.
        """
        hostile = self._hello_with_n_suites(10000, first="sats-v1")
        (kind, value), ms = self.timed(lambda: C.server_hello(hostile, ["sats-v1"]))
        self.assertEqual(kind, "raised", f"the server accepted a 10 000-suite hello ({value!r})")
        self.assertIn("suite", str(value).lower())
        self.assertLess(ms, 50.0, f"10 000 suites took {ms:.1f} ms")

    def _hello_with_n_suites(self, n, first=None):
        """A hello framed exactly as `_parse_client_hello` reads one, naming *n* suites."""
        names = [f"s{i}" for i in range(n)]
        if first:
            names[0] = first
        suites = ",".join(names).encode()
        return b"SATS-CH|" + len(suites).to_bytes(4, "big") + suites + b"x" * 56 + b"k" * 1568 + b"n" * 32


if __name__ == "__main__":
    unittest.main()
