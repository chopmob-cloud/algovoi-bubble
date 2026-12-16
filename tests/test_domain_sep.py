# SPDX-License-Identifier: Apache-2.0
"""Gate for E2: every signature is bound to the artefact type it is meant for.

Today every call site is `priv.sign(canonical)` with no domain tag, so a signature the operator
produced for one artefact authenticates any other artefact whose canonical bytes can be made to
match. This gate fixes the contract for a new module, `sats_domain.py`, and does not touch the
existing call sites (that wiring is the orchestrator's, and it must keep verifying the legacy
archive).

Required public surface of `sats_domain.py`:

    MAGIC: bytes                      # b"SATSD1"
    TAGS: dict[str, str]             # keys exactly {"root","manifest","block","nonce"}
    class DomainTagError(ValueError)
    def tag_for(kind: str) -> bytes                 # raises DomainTagError for unknown kind
    def sign(priv_key, kind: str, canonical: bytes) -> bytes
    def verify(pub_key, kind: str, canonical: bytes, signature: bytes) -> bool

Signed bytes are MAGIC + a length-prefixed tag + canonical, so a signature made under one tag can
never verify under another, and no tag can be a prefix of another's framing.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

import sats_seal as L
import sats_domain as D

KINDS = ["root", "manifest", "block", "nonce"]


class DomainSeparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="domain-")
        priv_path, pub_path = L.write_keypair(os.path.join(cls.tmp, "keys"))
        cls.priv = L.load_priv(priv_path)
        cls.pub = L.load_pub(pub_path)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- surface ------------------------------------------------------------------------
    def test_tags_cover_exactly_the_four_artefact_types(self):
        self.assertEqual(set(D.TAGS), set(KINDS))
        for kind in KINDS:
            self.assertIsInstance(D.TAGS[kind], str)
            self.assertTrue(D.TAGS[kind].strip(), f"{kind} has an empty tag")

    def test_tags_are_distinct(self):
        values = list(D.TAGS.values())
        self.assertEqual(len(set(values)), len(values), f"duplicate tags: {D.TAGS}")
        for a in values:
            for b in values:
                if a != b:
                    self.assertFalse(a.startswith(b), f"{b!r} is a prefix of {a!r}")

    def test_unknown_kind_raises(self):
        with self.assertRaises(D.DomainTagError):
            D.tag_for("not-a-kind")
        with self.assertRaises(D.DomainTagError):
            D.sign(self.priv, "not-a-kind", b"payload")

    # ---- the property that matters ------------------------------------------------------
    def test_same_kind_round_trips(self):
        for kind in KINDS:
            payload = f"payload-for-{kind}".encode()
            sig = D.sign(self.priv, kind, payload)
            self.assertTrue(D.verify(self.pub, kind, payload, sig), f"{kind} did not verify itself")

    def test_every_cross_kind_transplant_fails(self):
        """12 ordered pairs: a signature made as A must never verify as B."""
        accepted = []
        for a in KINDS:
            payload = b"identical-canonical-bytes"
            sig = D.sign(self.priv, a, payload)
            for b in KINDS:
                if a == b:
                    continue
                if D.verify(self.pub, b, payload, sig):
                    accepted.append((a, b))
        self.assertEqual(accepted, [], f"transplants accepted: {accepted}")

    def test_empty_payload_is_still_domain_separated(self):
        sig = D.sign(self.priv, "block", b"")
        for b in KINDS:
            if b == "block":
                self.assertTrue(D.verify(self.pub, b, b"", sig))
            else:
                self.assertFalse(D.verify(self.pub, b, b"", sig), f"empty payload crossed {b}")

    def test_tampered_payload_is_rejected(self):
        sig = D.sign(self.priv, "manifest", b'{"a":1}')
        self.assertFalse(D.verify(self.pub, "manifest", b'{"a":2}', sig))

    def test_claiming_a_different_kind_in_the_record_fails(self):
        """The failure mode this module exists for: a record that relabels its own signature."""
        payload = b'{"stage":"plan"}'
        sig = D.sign(self.priv, "block", payload)
        self.assertTrue(D.verify(self.pub, "block", payload, sig))
        self.assertFalse(D.verify(self.pub, "root", payload, sig),
                         "a block signature verified as a root signature")

    # ---- framing ------------------------------------------------------------------------
    def test_framing_is_not_ambiguous(self):
        """Tag boundaries must be unambiguous: concatenating tag and payload without a length
        would let `root`+`x` collide with `rootx`."""
        a = D.sign(self.priv, "root", b"manifest-payload")
        b = D.sign(self.priv, "root", b"manifest-payload-2")
        self.assertNotEqual(a, b)
        self.assertFalse(D.verify(self.pub, "root", b"manifest-payload-2", a))

    def test_signature_verifies_with_a_freshly_loaded_key(self):
        priv_path = os.path.join(self.tmp, "keys", "key.priv.pem")
        pub_path = os.path.join(self.tmp, "keys", "key.pub.pem")
        fresh_priv = L.load_priv(priv_path)
        fresh_pub = L.load_pub(pub_path)
        sig = D.sign(fresh_priv, "nonce", b"device-nonce")
        self.assertIsInstance(sig, bytes)
        self.assertGreater(len(sig), 32)
        self.assertTrue(D.verify(fresh_pub, "nonce", b"device-nonce", sig))
        self.assertFalse(D.verify(fresh_pub, "root", b"device-nonce", sig))

    def test_framing_length_prefix_prevents_tag_prefix_collisions(self):
        original = dict(D.TAGS)
        try:
            D.TAGS["root"] = "a"
            D.TAGS["manifest"] = "ab"
            sig = D.sign(self.priv, "root", b"bX")
            # Without a length prefix, MAGIC+"a"+"bX" equals MAGIC+"ab"+"X".
            self.assertFalse(D.verify(self.pub, "manifest", b"X", sig))
            self.assertNotEqual(D._framed_data("root", b"bX"),
                                D._framed_data("manifest", b"X"))
        finally:
            D.TAGS.clear()
            D.TAGS.update(original)


if __name__ == "__main__":
    unittest.main()
