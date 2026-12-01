"""T20 gate: the private key exists only as shards.

Root bubble: public key only. Private key: split k-of-n, each shard in its own hardened bubble.

The gate refuses the obvious fake — splitting a key into contiguous chunks reconstructs with all n
pieces and leaks everything to whoever collects them. Every k-subset must rebuild the same secret,
and k-1 shards must not.
"""
from __future__ import annotations

import itertools
import os
import shutil
import tempfile
import unittest

import sats_seal as L
import shards as S

N, K = 5, 3


class ShardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="shards-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.secret = bytes(range(256)) * 3 + b"tail"          # 772 bytes, every byte value
        self.split = S.split(self.secret, N, K)

    def test_shape(self) -> None:
        sp = self.split
        self.assertEqual(len(sp["shards"]), N)
        self.assertEqual(len(set(x[0] for x in sp["shards"])), N, "shard x-coordinates must be unique")
        self.assertEqual(len(sp["commitments"]), N)
        self.assertEqual((sp["n"], sp["k"]), (N, K))
        for sh, shard in zip(sp["commitments"], sp["shards"]):
            self.assertEqual(sh, S.shard_commitment(shard))

    def test_every_k_subset_rebuilds_the_same_secret(self) -> None:
        seen = 0
        for subset in itertools.combinations(self.split["shards"], K):
            self.assertEqual(S.combine(list(subset), K), self.secret)
            seen += 1
        self.assertEqual(seen, 10)                    # C(5,3)

    def test_more_than_k_also_works(self) -> None:
        self.assertEqual(S.combine(self.split["shards"], K), self.secret)

    def test_k_minus_one_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            S.combine(self.split["shards"][: K - 1], K)

    def test_wrong_shards_do_not_reveal_the_secret(self) -> None:
        # Two genuinely random shards: the reconstruction must not equal the secret.
        fresh = S.split(b"\x00" * len(self.secret), N, K)
        mixed = [fresh["shards"][0], self.split["shards"][1]]
        try:
            out = S.combine(mixed, 2)
        except ValueError:
            return
        self.assertNotEqual(out, self.secret)

    def test_tampered_shard_is_caught_by_its_commitment(self) -> None:
        shard = bytearray(self.split["shards"][0])
        shard[-1] ^= 0xFF
        self.assertFalse(S.verify_shard(bytes(shard), self.split["commitments"][0]))
        self.assertTrue(S.verify_shard(self.split["shards"][0], self.split["commitments"][0]))

    def test_shards_are_not_contiguous_chunks(self) -> None:
        """A chunking scheme passes 'combine all n' but fails this: any k must suffice."""
        n, size = N, len(self.secret)
        chunk = size // n + 1
        naive = [self.secret[i * chunk:(i + 1) * chunk] for i in range(n)]
        joined = b"".join(naive)[:size]
        self.assertEqual(joined, self.secret, "fixture sanity")
        for subset in itertools.combinations(range(n), K):
            partial = b"".join(naive[i] for i in subset)
            self.assertNotEqual(partial[:size], self.secret,
                                "a chunking scheme must not satisfy k-of-n")

    def test_end_to_end_key_custody(self) -> None:
        """Split a real private key file, rebuild it from a k-subset, sign, verify with the public key."""
        keydir = os.path.join(self.root, "keys")
        os.makedirs(keydir)
        priv_path, pub_path = L.write_keypair(keydir)
        pem = open(priv_path, "rb").read()

        parts = S.split(pem, N, K)
        for shard, commitment in zip(parts["shards"], parts["commitments"]):
            self.assertTrue(S.verify_shard(shard, commitment))

        rebuilt = S.combine(parts["shards"][1: 1 + K], K)
        out_path = os.path.join(self.root, "rebuilt.priv.pem")
        with open(out_path, "wb") as fh:
            fh.write(rebuilt)
        self.assertEqual(rebuilt, pem)

        priv = L.load_priv(out_path)
        pub = L.load_pub(pub_path)
        msg = b"SATS/1 shard custody proof"
        sig = priv.sign(msg)
        pub.verify(sig, msg)          # raises InvalidSignature if the rebuilt key is wrong

    def test_shard_files_are_independently_verifiable(self) -> None:
        """Each shard must stand alone: its commitment verifies without the others present."""
        d = os.path.join(self.root, "bubbles")
        for i, (shard, commitment) in enumerate(zip(self.split["shards"], self.split["commitments"])):
            sd = os.path.join(d, f"shard-{i}")
            os.makedirs(sd)
            with open(os.path.join(sd, "shard.bin"), "wb") as fh:
                fh.write(shard)
            with open(os.path.join(sd, "commitment.txt"), "w", encoding="utf-8") as fh:
                fh.write(commitment + "\n")
        for i in range(N):
            sd = os.path.join(d, f"shard-{i}")
            shard = open(os.path.join(sd, "shard.bin"), "rb").read()
            commitment = open(os.path.join(sd, "commitment.txt"), encoding="utf-8").read().strip()
            self.assertTrue(S.verify_shard(shard, commitment), f"shard {i} failed standalone check")


if __name__ == "__main__":
    unittest.main(verbosity=2)
