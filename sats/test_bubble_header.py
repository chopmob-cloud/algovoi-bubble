"""Gate for the self-describing bubble header: an artifact a stranger can judge without our code.

In ten years the code is gone and the keys may be. What must survive is the artifact's own account of
itself: what version it is, which era it belongs to, how long it was meant to live, which habitat it
was sealed in and which chain anchor vouches for it — in a frame that anyone can parse and check,
with no secret and no library of ours.

Three properties the gate fixes:

- **parse strictly** — wrong magic, unknown version, truncation, trailing bytes are all refusals; a
  header is never guessed into existence;
- **refuse to be downgraded** — the version is inside the framed bytes, so relabelling an artifact is a
  parse failure, not a policy choice;
- **judge freshness without keys** — `verify` compares the header against the current era, the policy
  window, the habitat digest and the chain anchor, and refuses each mismatch separately so a failure
  says which fact was wrong.
"""

from __future__ import annotations

import unittest

import bubble_header as BH

HAB = "9f2c1a"          # habitat digest: hex, computed by the sealer over chain|anchor|caller
ANCHOR = "3f9a0c8b"


def hdr(**kw):
    base = dict(version=1, epoch=10, window=30, policy="dormancy", habitat_digest=HAB,
                chain_anchor=ANCHOR, issued_day=1000)
    base.update(kw)
    return BH.Header(**base)


class RoundTripTests(unittest.TestCase):
    def test_a_header_round_trips(self) -> None:
        blob = BH.encode(hdr())
        self.assertEqual(BH.decode(blob), hdr())

    def test_encoding_is_deterministic(self) -> None:
        self.assertEqual(BH.encode(hdr()), BH.encode(hdr()))

    def test_the_version_is_inside_the_frame(self) -> None:
        self.assertTrue(BH.encode(hdr()).startswith(BH.MAGIC))
        self.assertIn(b'"version":1', BH.encode(hdr()))

    def test_a_header_is_small(self) -> None:
        self.assertLess(len(BH.encode(hdr())), 512, "a header that bloats is a header nobody checks")


class ParseTests(unittest.TestCase):
    def test_wrong_magic_is_refused(self) -> None:
        blob = bytearray(BH.encode(hdr())); blob[0] ^= 0xFF
        with self.assertRaises(BH.HeaderError):
            BH.decode(bytes(blob))

    def test_an_unknown_version_is_refused_not_guessed(self) -> None:
        blob = BH.encode(hdr()).replace(b'"version":1', b'"version":9')
        with self.assertRaises(BH.HeaderError):
            BH.decode(blob)

    def test_truncation_is_refused(self) -> None:
        blob = BH.encode(hdr())
        with self.assertRaises(BH.HeaderError):
            BH.decode(blob[: len(blob) // 2])

    def test_trailing_bytes_are_refused(self) -> None:
        with self.assertRaises(BH.HeaderError):
            BH.decode(BH.encode(hdr()) + b"extra")

    def test_an_empty_blob_is_refused(self) -> None:
        with self.assertRaises(BH.HeaderError):
            BH.decode(b"")

    def test_a_header_with_a_missing_field_is_refused(self) -> None:
        import json
        framed = BH.encode(hdr())
        body = json.loads(framed[len(BH.MAGIC) + 4:].decode())
        body.pop("chain_anchor")
        with self.assertRaises(BH.HeaderError):
            BH.decode(BH.MAGIC + len(json.dumps(body)).to_bytes(4, "big") + json.dumps(body).encode())


class VerifyTests(unittest.TestCase):
    def test_a_matching_artifact_verifies(self) -> None:
        BH.verify(BH.encode(hdr()), current_epoch=10, policy_window=30,
                  habitat_digest=HAB, chain_anchor=ANCHOR)

    def test_an_expired_era_is_refused(self) -> None:
        with self.assertRaises(BH.HeaderError):
            BH.verify(BH.encode(hdr()), current_epoch=41, policy_window=30,
                      habitat_digest=HAB, chain_anchor=ANCHOR)

    def test_a_different_habitat_is_refused(self) -> None:
        with self.assertRaises(BH.HeaderError):
            BH.verify(BH.encode(hdr()), current_epoch=10, policy_window=30,
                      habitat_digest="000000", chain_anchor=ANCHOR)

    def test_a_different_chain_is_refused(self) -> None:
        with self.assertRaises(BH.HeaderError):
            BH.verify(BH.encode(hdr()), current_epoch=10, policy_window=30,
                      habitat_digest=HAB, chain_anchor="deadbeef")

    def test_the_refusal_names_the_fact_that_failed(self) -> None:
        with self.assertRaises(BH.HeaderError) as ctx:
            BH.verify(BH.encode(hdr()), current_epoch=10, policy_window=30,
                      habitat_digest="000000", chain_anchor=ANCHOR)
        self.assertIn("habitat", str(ctx.exception).lower())
