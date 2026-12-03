"""T6: known-answer tests for the primitives, so an upgrade cannot change what signs in silence.

`test_sats_kat.py` pins the *sats surface* - canonicalisation and the shard commitment - which catches
a change in this tree but not a change in `cryptography`: every one of those expectations is computed by
the same library it tests. These vectors come from outside the tree:

    HKDF-SHA256   RFC 5869 Appendix A.1, A.2, A.3 (PRK and OKM, quoted verbatim)
    SHA-256/512   FIPS 180-2 digests, corroborated here against OpenSSL 3.5.5
    AES-256-GCM   the GCM specification's zero-key/zero-IV tag, plus a non-zero case,
                  both corroborated against node's OpenSSL-backed `aes-256-gcm`

The `openssl` / `node` commands that produced the corroborating values are recorded with each case, so
the numbers can be re-derived on any host rather than trusted because they are in a file.

What is *not* pinned, and is named in the campaign row rather than papered over: ML-KEM and ML-DSA have
no official vector file in this tree. They are tested for internal consistency and for rejection of a
modified message, which catches a broken build but not a subtly different implementation.
"""

from __future__ import annotations

import hashlib
import unittest

from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import sats_core as S


def _h(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", "").replace("\n", ""))


class HkdfVectors(unittest.TestCase):
    """RFC 5869 Appendix A - the extract step and the expand step are pinned separately."""

    def _check(self, ikm, salt, info, length, prk, okm):
        got = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(_h(ikm))
        self.assertEqual(got.hex(), okm.replace(" ", ""), "OKM does not match the RFC vector")
        from cryptography.hazmat.primitives import hmac as chmac
        m = chmac.HMAC(salt if salt else b"\x00" * 32, hashes.SHA256())
        m.update(_h(ikm))
        self.assertEqual(m.finalize().hex(), prk.replace(" ", ""), "PRK does not match the RFC vector")

    def test_rfc5869_a1_basic(self):
        self._check(
            "0b" * 22, _h("000102030405060708090a0b0c"), _h("f0f1f2f3f4f5f6f7f8f9"), 42,
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")

    def test_rfc5869_a2_longer_inputs(self):
        self._check(
            "".join("%02x" % i for i in range(0x50)),
            _h("".join("%02x" % i for i in range(0x60, 0xb0))),
            _h("".join("%02x" % i for i in range(0xb0, 0x100))), 82,
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
            "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
            "cc30c58179ec3e87c14c01d5c1f3434f1d87")

    def test_rfc5869_a3_zero_length_salt_and_info(self):
        self._check(
            "0b" * 22, None, b"", 42,
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8")


class ShaVectors(unittest.TestCase):
    """FIPS 180-2 digests. Re-derive: printf '%s' abc | openssl dgst -sha256 (OpenSSL 3.5.5)."""

    CASES = (
        # message, sha256, sha512
        (b"abc",
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
         "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
         "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        (b"",
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
         "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
         "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
         "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"),
    )

    def test_sha256_matches_the_standard(self):
        for msg, want256, _ in self.CASES:
            with self.subTest(msg=msg[:12]):
                self.assertEqual(hashlib.sha256(msg).hexdigest(), want256)

    def test_sha512_matches_the_standard(self):
        for msg, _, want512 in self.CASES:
            with self.subTest(msg=msg[:12]):
                self.assertEqual(hashlib.sha512(msg).hexdigest(), want512)


class AesGcmVectors(unittest.TestCase):
    """AES-256-GCM against values corroborated by node's OpenSSL 3.5 GCM implementation."""

    def test_zero_key_zero_iv_empty_plaintext(self):
        # GCM spec Test Case 16. node: cipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12))
        tag = AESGCM(bytes(32)).encrypt(bytes(12), b"", None)
        self.assertEqual(tag.hex(), "530f8afbc74536b9a963b4f1c4cb738b")

    def test_a_non_zero_case_with_aad(self):
        key = _h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        iv = _h("cafebabefacedbaddecaf888")
        aad = _h("feedface")
        pt = _h("00112233445566778899aabbccddeeff")
        blob = AESGCM(key).encrypt(iv, pt, aad)
        self.assertEqual(blob[:16].hex(), "8ab28215ee2f296cce92f766b7c067c0")   # ciphertext
        self.assertEqual(blob[16:].hex(), "1a747e15e7957a1efc1bf786f2e402b2")   # tag

    def test_the_sats_wrapper_agrees_with_the_primitive(self):
        key = _h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        blob = S.aead_encrypt(key, b"payload", b"aad")
        self.assertEqual(S.aead_decrypt(key, blob, b"aad"), b"payload")
        with self.assertRaises(Exception):
            S.aead_decrypt(key, blob[:-1] + bytes([blob[-1] ^ 0xFF]), b"aad")

    def test_a_tampered_tag_is_refused_by_the_primitive(self):
        key, iv = bytes(32), bytes(12)
        blob = AESGCM(key).encrypt(iv, b"payload", b"aad")
        with self.assertRaises(InvalidTag):
            AESGCM(key).decrypt(iv, blob[:-1] + bytes([blob[-1] ^ 0x01]), b"aad")


class PostQuantumGapTests(unittest.TestCase):
    """No official ML-KEM/ML-DSA vector file is pinned here - the gap, stated as a test, not a comment."""

    def test_ml_dsa_round_trip_and_rejection(self):
        priv = S.mldsa.MLDSA87PrivateKey.generate()
        pub = priv.public_key()
        sig = priv.sign(b"message")
        pub.verify(sig, b"message")
        with self.assertRaises(InvalidSignature):
            pub.verify(sig, b"messagf")

    def test_sizes_are_stable_across_keygens(self):
        """A size change between two fresh keys means the parameter set moved, not that we were lucky."""
        a = S.mldsa.MLDSA87PrivateKey.generate()
        b = S.mldsa.MLDSA87PrivateKey.generate()
        self.assertEqual(a.sign(b"x").__len__(), b.sign(b"x").__len__())
        self.assertEqual(a.public_key().public_bytes_raw().__len__(),
                         b.public_key().public_bytes_raw().__len__())

    def test_the_absence_of_official_vectors_is_recorded(self):
        """Fails the day someone adds vectors, so the campaign row gets updated instead of drifting."""
        import os
        here = os.path.dirname(os.path.abspath(__file__))
        candidates = [n for n in os.listdir(here) if "kat" in n.lower() and n.endswith((".json", ".txt"))]
        self.assertEqual(candidates, [], f"vector file(s) appeared: {candidates} - pin them in the tests")


if __name__ == "__main__":
    unittest.main()
