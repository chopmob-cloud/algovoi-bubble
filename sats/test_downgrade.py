"""T8: downgrade — a peer cannot end up below what it asked for, and a stripper cannot hide.

The matrix asks for downgrade resistance. There are two different claims under that word and only one
of them is structural, so this gate keeps them apart:

- **Selection**: `select_suite` can only return a suite that appears in *both* offers, refuses to
  guess when nothing overlaps, and matches exactly — no case folding, no trimming, no prefix, so
  "sats/1 " and "SATS/1" are not "sats/1".
- **Binding**: the suite vector is part of the transcript, so a peer that removes a suite from a
  hello changes the key schedule. The end-to-end test strips the strongest suite out of a real hello,
  watches the server negotiate the weaker one, and then requires the *original* client to reject the
  server's confirm. That is the property that matters; without it, selection is decoration.

What this gate deliberately does **not** claim: that the server dictates the suite. `select_suite`
takes the client's order, so a client can pick the weakest suite the server still admits. That is a
policy choice with a residual (T40), not a bug this test fixes by fiat — and the transcript binding
is what stops a third party from making that choice on the client's behalf.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_core as C  # noqa: E402

STRONG = "sats/1"
WEAK = "sats/1-legacy"


def replace_suites(ch_blob: bytes, suites):
    """Rebuild a client hello with a different suite vector, keeping every other byte."""
    assert ch_blob.startswith(b"SATS-CH|")
    length = int.from_bytes(ch_blob[8:12], "big")
    rest = ch_blob[12 + length:]
    vector = ",".join(suites).encode()
    return b"SATS-CH|" + len(vector).to_bytes(4, "big") + vector + rest


class SelectionTests(unittest.TestCase):
    def test_only_a_suite_both_sides_offered_can_be_chosen(self):
        matrix = [([STRONG, WEAK], [WEAK], WEAK),
                  ([WEAK], [STRONG, WEAK], WEAK),
                  ([STRONG], [STRONG], STRONG)]
        for client, server, expected in matrix:
            self.assertEqual(C.select_suite(client, server), expected, (client, server))

    def test_a_suite_the_client_never_offered_is_never_returned(self):
        for client in ([STRONG], [WEAK], [STRONG, WEAK], [WEAK, STRONG]):
            chosen = C.select_suite(client, [STRONG, WEAK])
            self.assertIn(chosen, client)

    def test_no_overlap_is_refused_rather_than_defaulted(self):
        for client, server in (([STRONG], [WEAK]), ([], [STRONG]), ([STRONG], []), ([], [])):
            with self.assertRaises(C.DowngradeError, msg=f"{client} / {server}"):
                C.select_suite(client, server)

    def test_matching_is_exact(self):
        """Every one of these is a different string, and none of them is the suite we hold."""
        near_misses = ["SATS/1", "sats/1 ", " sats/1", "sats/1-legacy", "sats", "sats/01",
                       "sats/1\x00", "sats/1\u00a0", "sats/1\n"]
        for candidate in near_misses:
            with self.assertRaises(C.DowngradeError, msg=repr(candidate)):
                C.select_suite([candidate], [STRONG])

    def test_the_documented_rule_is_the_client_order(self):
        """Stated so it is a decision on the record, not an accident nobody wrote down."""
        self.assertEqual(C.select_suite([WEAK, STRONG], [STRONG, WEAK]), WEAK)
        self.assertEqual(C.select_suite([STRONG, WEAK], [STRONG, WEAK]), STRONG)


class BindingTests(unittest.TestCase):
    def test_the_suite_vector_reaches_the_key_schedule(self):
        """Two hellos that differ only in the order of the same suites must not derive one key."""
        a_state, a_blob = C.client_hello([STRONG, WEAK])
        b_state, b_blob = C.client_hello([WEAK, STRONG])
        self.assertNotEqual(a_blob, b_blob)
        _a_srv, a_sh = C.server_hello(a_blob, [STRONG, WEAK])
        _b_srv, b_sh = C.server_hello(b_blob, [STRONG, WEAK])
        a_master = C.confirm_tag(C.combine_secrets(b"\x01" * 56, b"\x02" * 32,
                                                  C.transcript_hash([a_blob])), C.transcript_hash([a_blob]))
        b_master = C.confirm_tag(C.combine_secrets(b"\x01" * 56, b"\x02" * 32,
                                                  C.transcript_hash([b_blob])), C.transcript_hash([b_blob]))
        self.assertNotEqual(a_master, b_master)
        self.assertNotEqual(a_sh[:40], b_sh[:40])

    def test_a_stripped_hello_cannot_complete_with_the_original_client(self):
        """The attack this gate exists for: remove the strong suite on the wire."""
        state, blob = C.client_hello([STRONG, WEAK])
        stripped = replace_suites(blob, [WEAK])

        srv_state, sh_blob = C.server_hello(stripped, [STRONG, WEAK])
        self.assertEqual(srv_state["suite"], WEAK, "the server should honour what it was handed")

        with self.assertRaises(C.SatsError, msg="the client accepted a hello it did not ask for"):
            C.client_finish(state, sh_blob)

    def test_the_same_handshake_without_the_strip_completes(self):
        """Positive control: the rejection above is caused by the strip, not by a broken client."""
        state, blob = C.client_hello([STRONG, WEAK])
        _srv_state, sh_blob = C.server_hello(blob, [STRONG, WEAK])
        finished, fin_blob = C.client_finish(state, sh_blob)
        self.assertEqual(len(finished["tx"]), 32)
        self.assertEqual(len(finished["rx"]), 32)
        self.assertTrue(fin_blob)

    def test_a_hello_cannot_ask_for_more_than_it_offers(self):
        """The server's list is its own; a client naming a suite the server lacks gets the other."""
        _state, blob = C.client_hello([WEAK, "sats/9-imaginary"])
        srv_state, _sh = C.server_hello(blob, [STRONG, WEAK])
        self.assertEqual(srv_state["suite"], WEAK)


if __name__ == "__main__":
    unittest.main()
