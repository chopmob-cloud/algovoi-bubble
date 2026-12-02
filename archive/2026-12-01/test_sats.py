"""Acceptance gate for the SATS/1 reference core (build + test stage).

Runs against the model-authored sats_core.py. Real primitives only:
cryptography 50.0.1 provides mlkem, mldsa, x448, AESGCM, HKDF.
Every assertion below is an externally checkable behaviour, not a code shape.
"""
from __future__ import annotations

import os
import re
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

import sats_core as S


def lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


class Primitives(unittest.TestCase):
    def test_suite(self) -> None:
        self.assertEqual(S.SUITE, "sats/1")

    def test_lp(self) -> None:
        self.assertEqual(S.lp(b"abc"), b"\x00\x00\x00\x03abc")
        self.assertEqual(S.lp(b""), b"\x00\x00\x00\x00")

    def test_transcript_order_sensitive(self) -> None:
        self.assertNotEqual(S.transcript_hash([b"ab", b"c"]), S.transcript_hash([b"a", b"bc"]))
        self.assertEqual(S.transcript_hash([b"ab", b"c"]), S.transcript_hash([b"ab", b"c"]))
        self.assertEqual(len(S.transcript_hash([b"x"])), 48)

    def test_combine_kat(self) -> None:
        ss1, ss2, tr = b"\x01" * 56, b"\x02" * 32, b"\x03" * 48
        got = S.combine_secrets(ss1, ss2, tr)
        want = HKDF(algorithm=hashes.SHA512(), length=32, salt=tr,
                    info=b"sats/1 kdf").derive(lp(ss1) + lp(ss2))
        self.assertEqual(got, want)
        self.assertEqual(len(got), 32)
        self.assertNotEqual(got, S.combine_secrets(ss2, ss1, tr))
        self.assertNotEqual(got, S.combine_secrets(ss1, ss2, tr + b"x"))
        self.assertNotEqual(got, S.combine_secrets(ss1, ss2, tr, suite="sats/2"))

    def test_derive_key_kat(self) -> None:
        sk = b"\x07" * 32
        got = S.derive_key(sk, "c2s")
        want = HKDFExpand(algorithm=hashes.SHA512(), length=32, info=b"c2s").derive(sk)
        self.assertEqual(got, want)
        self.assertNotEqual(got, S.derive_key(sk, "s2c"))
        self.assertEqual(len(S.derive_key(sk, "x", length=64)), 64)

    def test_aead_roundtrip_and_tamper(self) -> None:
        k = os.urandom(32)
        blob = S.aead_encrypt(k, b"payload", b"aad")
        self.assertGreaterEqual(len(blob), 28)
        self.assertEqual(S.aead_decrypt(k, blob, b"aad"), b"payload")
        with self.assertRaises(S.SatsError):
            S.aead_decrypt(os.urandom(32), blob, b"aad")
        with self.assertRaises(S.SatsError):
            S.aead_decrypt(k, blob, b"other")
        bad = bytearray(blob); bad[-1] ^= 0x01
        with self.assertRaises(S.SatsError):
            S.aead_decrypt(k, bytes(bad), b"aad")
        with self.assertRaises(S.DecodeError):
            S.aead_decrypt(k, b"short", b"aad")

    def test_nonces_unique(self) -> None:
        k = os.urandom(32)
        a = S.aead_encrypt(k, b"x", b"")
        b = S.aead_encrypt(k, b"x", b"")
        self.assertNotEqual(a[:12], b[:12], "AEAD nonce reuse")


class State(unittest.TestCase):
    def test_replay_window(self) -> None:
        w = S.ReplayWindow(capacity=8)
        self.assertTrue(w.accept(1))
        self.assertFalse(w.accept(1))
        self.assertTrue(w.accept(2))
        self.assertTrue(w.accept(9))
        self.assertTrue(w.accept(3))      # out of order, inside window
        self.assertFalse(w.accept(3))
        self.assertFalse(w.accept(0))     # <= highest - capacity (9-8=1 -> 0 old, 1 is boundary)
        self.assertFalse(w.accept(1))

    def test_idempotency(self) -> None:
        s = S.IdempotencyStore()
        self.assertTrue(s.check_and_set(b"k1"))
        self.assertFalse(s.check_and_set(b"k1"))
        self.assertTrue(s.check_and_set(b"k2"))


class Wire(unittest.TestCase):
    def fields(self, **kw):
        f = dict(version=1, suite="sats/1", sender=b"A" * 16, recipient=b"B" * 16,
                 seq=7, timestamp=1796080000, txn_id=b"T" * 16,
                 payload=b"hello", sig=b"S" * 64)
        f.update(kw)
        return f

    def test_roundtrip(self) -> None:
        blob = S.encode_envelope(self.fields())
        self.assertEqual(S.decode_envelope(blob), self.fields())

    def test_trailing_and_truncation(self) -> None:
        blob = S.encode_envelope(self.fields())
        with self.assertRaises(S.DecodeError):
            S.decode_envelope(blob + b"x")
        with self.assertRaises(S.DecodeError):
            S.decode_envelope(blob[:-1])

    def test_wrong_version(self) -> None:
        blob = bytearray(S.encode_envelope(self.fields()))
        blob[0] = 2
        with self.assertRaises(S.DecodeError):
            S.decode_envelope(bytes(blob))

    def test_oversize_claim(self) -> None:
        hdr = (b"\x01" + lp(b"sats/1") + b"\x00" * 16 + b"\x00" * 16
               + (1).to_bytes(8, "big") + (0).to_bytes(8, "big") + b"\x00" * 16
               + (2 ** 20 + 1).to_bytes(4, "big") + b"x" * 4 + lp(b""))
        with self.assertRaises(S.DecodeError):
            S.decode_envelope(hdr)

    def test_missing_field(self) -> None:
        f = self.fields(); del f["txn_id"]
        with self.assertRaises(S.DecodeError):
            S.encode_envelope(f)


class Handshake(unittest.TestCase):
    def full(self, suites=("sats/1",)):
        cs, ch = S.client_hello(list(suites))
        ss, sh = S.server_hello(ch, list(suites))
        cs, fin = S.client_finish(cs, sh)
        ss = S.server_finish(ss, fin)
        return cs, ss, ch, sh, fin

    def test_handshake_keys_agree(self) -> None:
        cs, ss, *_ = self.full()
        self.assertEqual(set(("suite", "tx", "rx", "transcript")) - set(cs), set())
        self.assertEqual(cs["suite"], "sats/1")
        self.assertEqual(cs["tx"], ss["rx"])
        self.assertEqual(cs["rx"], ss["tx"])
        self.assertNotEqual(cs["tx"], cs["rx"], "directional keys must differ")
        self.assertEqual(len(cs["tx"]), 32)
        self.assertEqual(cs["transcript"], ss["transcript"])

    def test_sessions_unique(self) -> None:
        a = self.full()[0]
        b = self.full()[0]
        self.assertNotEqual(a["tx"], b["tx"])

    def test_tampered_server_hello(self) -> None:
        cs, ch = S.client_hello(["sats/1"])
        ss, sh = S.server_hello(ch, ["sats/1"])
        bad = bytearray(sh); bad[len(bad) // 2] ^= 0x01
        with self.assertRaises(S.SatsError):
            S.client_finish(cs, bytes(bad))

    def test_truncated_server_hello(self) -> None:
        cs, ch = S.client_hello(["sats/1"])
        ss, sh = S.server_hello(ch, ["sats/1"])
        with self.assertRaises(S.SatsError):
            S.client_finish(cs, sh[:-10])

    def test_unoffered_suite_rejected(self) -> None:
        cs, ch = S.client_hello(["sats/1"])
        ss, sh = S.server_hello(ch, ["sats/1"])
        self.assertIn(b"sats/1", sh)
        bad = sh.replace(b"sats/1", b"sats/0")
        with self.assertRaises(S.DowngradeError):
            S.client_finish(cs, bad)

    def test_downgrade_from_higher_suite(self) -> None:
        cs, ch = S.client_hello(["sats/2", "sats/1"])
        ss, sh = S.server_hello(ch, ["sats/2", "sats/1"])
        self.assertIn(b"sats/2", sh)
        bad = sh.replace(b"sats/2", b"sats/1")
        with self.assertRaises(S.SatsError):
            S.client_finish(cs, bad)

    def test_no_common_suite(self) -> None:
        cs, ch = S.client_hello(["sats/9"])
        with self.assertRaises(S.DowngradeError):
            S.server_hello(ch, ["sats/1"])

    def test_select_suite_preference(self) -> None:
        self.assertEqual(S.select_suite(["sats/2", "sats/1"], ["sats/1", "sats/2"]), "sats/2")
        with self.assertRaises(S.DowngradeError):
            S.select_suite(["a"], ["b"])


class Transactions(unittest.TestCase):
    def test_sign_verify(self) -> None:
        sk = mldsa.MLDSA87PrivateKey.generate()
        fields = dict(version=1, suite="sats/1", sender=b"A" * 16, recipient=b"B" * 16,
                      seq=1, timestamp=2, txn_id=b"T" * 16, payload=b"pay")
        sig = S.sign_transaction(sk, fields)
        S.verify_transaction(sk.public_key(), fields, sig)
        with self.assertRaises(S.AuthError):
            S.verify_transaction(sk.public_key(), {**fields, "payload": b"PAY"}, sig)

    def test_wrong_key_rejected(self) -> None:
        sk = mldsa.MLDSA87PrivateKey.generate()
        other = mldsa.MLDSA87PrivateKey.generate()
        fields = dict(version=1, suite="sats/1", sender=b"A" * 16, recipient=b"B" * 16,
                      seq=1, timestamp=2, txn_id=b"T" * 16, payload=b"pay")
        sig = S.sign_transaction(sk, fields)
        with self.assertRaises(S.AuthError):
            S.verify_transaction(other.public_key(), fields, sig)


class TamperErrors(unittest.TestCase):
    """Malformed input must surface as a protocol error, never a Python codec error."""

    def test_invalid_utf8_suite_raises_protocol_error(self) -> None:
        cs, ch = S.client_hello(["sats/1"])
        bad = bytearray(ch)
        bad[8 + 4 + 1] ^= 0xFF
        with self.assertRaises(S.SatsError):
            S.server_hello(bytes(bad), ["sats/1"])
        ss, sh = S.server_hello(S.client_hello(["sats/1"])[1], ["sats/1"])
        bad2 = bytearray(sh)
        bad2[8 + 4 + 1] ^= 0xFF
        with self.assertRaises(S.SatsError):
            S.client_finish(cs, bytes(bad2))


if __name__ == "__main__":
    unittest.main(verbosity=1)
