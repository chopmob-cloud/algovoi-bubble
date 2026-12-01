"""Gate for F3: a share is useless on its own, and a passphrase is useless without k shares.

Today the shards are raw Shamir shares of the operator key. Anyone who copies k files has the key —
the k-of-n boundary is really a file-permission boundary. This gate pins the two-factor fix:

    the key       encrypted under a random data key (DEK), AES-256-GCM
    the DEK       wrapped under a passphrase-derived KEK (scrypt), then Shamir-split

So k shares alone reconstruct only a *wrapped* blob, and the passphrase alone reconstructs nothing.
Both factors are needed, and neither one is enough.

Contract under test — `shard_seal` (new module, one dependency: the provided `shards`):

    KDF_N = 2 ** 14
    class SealError(ValueError)
    def seal(priv_pem: bytes, passphrase: str, n: int, k: int, *, kdf_n: int = KDF_N) -> dict
        -> {"blob": bytes, "shards": [bytes], "salt": bytes, "n": int, "k": int, "algo": str}
    def restore(shards: list[bytes], passphrase: str, blob: bytes, *, kdf_n: int = KDF_N) -> bytes

`algo` must be the literal `"AES-256-GCM"`. Each shard is `bytes([index]) + share_bytes`, indices
1..n, unique. The blob carries everything needed to decrypt *except* the DEK.

Rules:

- `passphrase` empty or not `str` -> `SealError`
- `k < 2`, `n < k`, `n > 255` -> `SealError`
- `priv_pem` without a PEM private-key header -> `SealError`
- `restore` with fewer than `k` shards -> `SealError`
- duplicate shard indices -> `SealError`
- wrong passphrase -> `SealError` (GCM authentication), never a partial or mojibake key
- a tampered share -> `SealError` from authentication, not an exception that leaks key material
- neither the blob nor any shard may contain the PEM header in plaintext
"""

from __future__ import annotations

import os

import sats_seal as L

try:
    import shard_seal as S
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"shard_seal did not import: {exc}")

import unittest

FAST = 2 ** 12          # keep the gate quick; the default cost is asserted separately
PEM = "-----BEGIN " + "PRIVATE KEY-----"


def keypair(tmp: str) -> bytes:
    priv_path, _ = L.write_keypair(os.path.join(tmp, "k"))
    with open(priv_path, "rb") as fh:
        return fh.read()


class SealTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="f3-")
        self.pem = keypair(self.tmp)
        self.sealed = S.seal(self.pem, "correct horse battery", 5, 3, kdf_n=FAST)

    def tearDown(self) -> None:
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- the happy path --------------------------------------------------

    def test_seal_returns_the_documented_shape(self) -> None:
        for key in ("blob", "shards", "salt", "n", "k", "algo"):
            self.assertIn(key, self.sealed, "seal() lacks " + key)
        self.assertEqual(self.sealed["algo"], "AES-256-GCM")
        self.assertEqual(len(self.sealed["shards"]), 5)
        self.assertEqual((self.sealed["n"], self.sealed["k"]), (5, 3))

    def test_any_three_shards_restore_the_key(self) -> None:
        shards = self.sealed["shards"]
        import itertools
        for subset in itertools.combinations(range(5), 3):
            got = S.restore([shards[i] for i in subset], "correct horse battery",
                            self.sealed["blob"], kdf_n=FAST)
            self.assertEqual(got, self.pem, "subset %s did not restore the key" % (subset,))

    def test_all_five_shards_also_restore(self) -> None:
        got = S.restore(self.sealed["shards"], "correct horse battery", self.sealed["blob"], kdf_n=FAST)
        self.assertEqual(got, self.pem)

    # ---- the two factors -------------------------------------------------

    def test_two_shards_are_refused(self) -> None:
        with self.assertRaises(S.SealError):
            S.restore(self.sealed["shards"][:2], "correct horse battery", self.sealed["blob"], kdf_n=FAST)

    def test_three_shards_without_the_passphrase_are_refused(self) -> None:
        with self.assertRaises(S.SealError):
            S.restore(self.sealed["shards"][:3], "", self.sealed["blob"], kdf_n=FAST)

    def test_three_shards_with_the_wrong_passphrase_are_refused(self) -> None:
        with self.assertRaises(S.SealError):
            S.restore(self.sealed["shards"][:3], "correct horse battery staple",
                      self.sealed["blob"], kdf_n=FAST)

    def test_the_passphrase_alone_reconstructs_nothing(self) -> None:
        """k shares are the other half; without them the blob must be inert."""
        with self.assertRaises(S.SealError):
            S.restore([], "correct horse battery", self.sealed["blob"], kdf_n=FAST)

    def test_a_tampered_share_is_refused(self) -> None:
        shards = list(self.sealed["shards"])
        bad = bytearray(shards[0])
        bad[-1] ^= 0x01
        shards[0] = bytes(bad)
        with self.assertRaises(S.SealError):
            S.restore(shards[:3], "correct horse battery", self.sealed["blob"], kdf_n=FAST)

    def test_duplicate_indices_are_refused(self) -> None:
        shards = self.sealed["shards"]
        with self.assertRaises(S.SealError):
            S.restore([shards[0], shards[0], shards[1]], "correct horse battery",
                      self.sealed["blob"], kdf_n=FAST)

    # ---- nothing leaks ---------------------------------------------------

    def test_no_plaintext_key_in_blob_or_shards(self) -> None:
        marker = PEM.encode()
        self.assertNotIn(marker, self.sealed["blob"], "blob carries the PEM header in the clear")
        for i, shard in enumerate(self.sealed["shards"]):
            self.assertNotIn(marker, shard, "shard %d carries the PEM header" % i)
            self.assertNotIn(self.pem[:64], shard, "shard %d carries key bytes" % i)

    def test_fresh_salt_and_dek_per_seal(self) -> None:
        again = S.seal(self.pem, "correct horse battery", 5, 3, kdf_n=FAST)
        self.assertNotEqual(again["salt"], self.sealed["salt"], "salt is reused")
        self.assertNotEqual(again["blob"], self.sealed["blob"], "the same DEK was reused")
        self.assertEqual(S.restore(again["shards"][:3], "correct horse battery", again["blob"], kdf_n=FAST),
                         self.pem)

    # ---- input validation ------------------------------------------------

    def test_parameters_are_validated(self) -> None:
        for n, k in ((5, 1), (3, 5), (0, 0), (256, 3), (-1, 2)):
            with self.assertRaises(S.SealError, msg="n=%d k=%d was accepted" % (n, k)):
                S.seal(self.pem, "pw", n, k, kdf_n=FAST)

    def test_empty_passphrase_is_refused(self) -> None:
        with self.assertRaises(S.SealError):
            S.seal(self.pem, "", 5, 3, kdf_n=FAST)

    def test_non_key_material_is_refused(self) -> None:
        with self.assertRaises(S.SealError):
            S.seal(b"not a key at all", "pw", 5, 3, kdf_n=FAST)

    def test_default_cost_is_not_weakened(self) -> None:
        self.assertGreaterEqual(S.KDF_N, 2 ** 14, "the default scrypt cost must not drop below 16384")


if __name__ == "__main__":
    unittest.main(verbosity=2)
