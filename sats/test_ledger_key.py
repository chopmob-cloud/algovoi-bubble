"""Gate for ledger_key: resolve which operator key sealed a ledger.

The estate ships two operator keys: the live one (`sats/keys/key.pub.pem`,
fingerprint 1a06f904...), and the retired epoch-1 key preserved at
`custody-chain/v1/operator.pub.pem` (fingerprint a20dc3ec...). The shipped
`sats/ledger.jsonl` was sealed before the rotation, so verifying it against the
live key reports every signature as forged. A verifier has to be able to say
which key a ledger belongs to, and say it from the custody chain rather than
from a note.
"""

import os
import shutil
import tempfile
import unittest

import sats_seal as L
import ledger_key as LK

STAGES = ("plan", "build", "test", "validate", "security", "hack", "bench")


def _seal_all(ledger: str, priv, root: str) -> None:
    """Seal one complete stage sequence into *ledger* under *priv*."""
    os.makedirs(os.path.join(root, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)
    for i, stage in enumerate(STAGES):
        art = os.path.join(root, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} {i}\n")
        log = os.path.join(root, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(
            ledger,
            priv,
            stage=stage,
            artifact_path=art,
            gate_cmd=f"gate-{stage}",
            gate_rc=0,
            gate_log_path=log,
            model_id="fixture",
            host="fixture",
            residual_risk=0.005,
        )


class LedgerKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.root = os.path.join(self.dir, "work")
        os.makedirs(self.root, exist_ok=True)

    # -- helpers -----------------------------------------------------------
    def _keypair(self, name: str) -> str:
        d = os.path.join(self.dir, name)
        priv, _pub = L.write_keypair(d)
        return priv

    def _chain_from(self, epochs) -> str:
        """Build a chain directory: v1/ per key, each holding operator.pub.pem."""
        chain = os.path.join(self.dir, "custody-chain")
        for epoch, pub_path in enumerate(epochs, start=1):
            vdir = os.path.join(chain, f"v{epoch}")
            os.makedirs(vdir, exist_ok=True)
            shutil.copy2(pub_path, os.path.join(vdir, "operator.pub.pem"))
        return chain

    def _mint(self, name: str):
        d = os.path.join(self.dir, name)
        priv_path, pub_path = L.write_keypair(d)
        return L.load_priv(priv_path), pub_path

    # -- the shipped bundle, pinned ---------------------------------------
    def test_shipped_ledger_resolves_to_epoch_one(self) -> None:
        """The shipped ledger predates the rotation: epoch 1, key a20dc3ec."""
        here = os.path.dirname(os.path.abspath(__file__))
        res = LK.resolve(
            os.path.join(here, "ledger.jsonl"),
            os.path.join(here, "custody-chain"),
        )
        self.assertEqual(res.epoch, 1)
        self.assertTrue(res.fingerprint.startswith("a20dc3ec"),
                        f"resolved fingerprint {res.fingerprint!r}")
        # every block's signature verifies under the sealing key
        self.assertEqual(res.signatures_verified, res.blocks_total)
        self.assertEqual(res.blocks_total, 21)
        # and the full predicate still fails, for the reason recorded in
        # LEDGER-EVIDENCE.md: two reproduction transcripts do not re-hash
        self.assertFalse(res.ok)
        self.assertTrue(any("transcript hash mismatch" in r for r in res.reasons),
                        res.reasons)

    def test_live_key_alone_reports_the_false_negative(self) -> None:
        """Guard the defect this module exists to remove."""
        here = os.path.dirname(os.path.abspath(__file__))
        pub = L.load_pub(os.path.join(here, "keys", "key.pub.pem"))
        r = L.verify(os.path.join(here, "ledger.jsonl"), pub)
        self.assertFalse(r["ok"])
        sig_fails = [x for x in r["reasons"] if "signature verification failed" in x]
        self.assertEqual(len(sig_fails), 21, r["reasons"])
        # the recorded, empty security transcript is refused separately
        self.assertTrue(any("gate log is empty" in x for x in r["reasons"]), r["reasons"])

    # -- resolution against a chain that carries several epochs ------------
    def test_newest_epoch_is_resolved_when_it_signed(self) -> None:
        priv2, pub2 = self._mint("e2")
        priv1, pub1 = self._mint("e1")
        chain = self._chain_from([pub1, pub2])
        ledger = os.path.join(self.root, "ledger.jsonl")
        _seal_all(ledger, priv2, self.root)
        res = LK.resolve(ledger, chain)
        self.assertEqual(res.epoch, 2)
        self.assertTrue(res.ok, res.reasons)

    def test_older_epoch_is_resolved_when_it_signed(self) -> None:
        """The discriminating case: 'newest key' is the wrong answer here."""
        priv2, pub2 = self._mint("e2")
        priv1, pub1 = self._mint("e1")
        chain = self._chain_from([pub1, pub2])
        ledger = os.path.join(self.root, "ledger.jsonl")
        _seal_all(ledger, priv1, self.root)
        res = LK.resolve(ledger, chain)
        self.assertEqual(res.epoch, 1)
        self.assertTrue(res.ok, res.reasons)

    def test_prev_operator_copy_is_a_candidate(self) -> None:
        """v2/operator.prev.pub.pem is the epoch-1 key: it must be tried."""
        priv2, pub2 = self._mint("e2")
        priv1, pub1 = self._mint("e1")
        chain = os.path.join(self.dir, "chain-prev")
        os.makedirs(os.path.join(chain, "v1"), exist_ok=True)
        os.makedirs(os.path.join(chain, "v2"), exist_ok=True)
        shutil.copy2(pub1, os.path.join(chain, "v1", "operator.pub.pem"))
        shutil.copy2(pub2, os.path.join(chain, "v2", "operator.pub.pem"))
        shutil.copy2(pub1, os.path.join(chain, "v2", "operator.prev.pub.pem"))
        ledger = os.path.join(self.root, "ledger.jsonl")
        _seal_all(ledger, priv1, self.root)
        res = LK.resolve(ledger, chain)
        self.assertEqual(res.epoch, 1)
        self.assertTrue(res.ok, res.reasons)

    def test_prev_key_uses_its_own_epoch_not_the_directory(self) -> None:
        """A skipped version: v3 replaced a key two versions back.

        The epoch is a property of the key, not of the directory holding a copy of it.
        Here v3/operator.prev.pub.pem is the *epoch 1* key, so a ledger sealed by it
        must resolve to epoch 1; labelling it from its directory would say epoch 2.
        """
        priv1, pub1 = self._mint("e1")
        priv2, pub2 = self._mint("e2")
        priv3, pub3 = self._mint("e3")
        chain = os.path.join(self.dir, "chain-skip")
        for i, pub in enumerate((pub1, pub2, pub3), start=1):
            os.makedirs(os.path.join(chain, f"v{i}"), exist_ok=True)
            shutil.copy2(pub, os.path.join(chain, f"v{i}", "operator.pub.pem"))
        shutil.copy2(pub1, os.path.join(chain, "v3", "operator.prev.pub.pem"))
        ledger = os.path.join(self.root, "ledger.jsonl")
        _seal_all(ledger, priv1, self.root)
        res = LK.resolve(ledger, chain)
        self.assertEqual(res.epoch, 1)
        self.assertTrue(res.ok, res.reasons)

    def test_oversized_ledger_is_refused_before_reading(self) -> None:
        """Resolution tries every candidate key, so the file is size-checked first."""
        import sats_limits as LIM

        _priv, pub = self._mint("e1")
        chain = self._chain_from([pub])
        ledger = os.path.join(self.root, "oversized.jsonl")
        with open(ledger, "w", encoding="utf-8") as fh:
            fh.write("{}\n" * 10)
        previous = LIM.MAX_LEDGER_BYTES
        LIM.MAX_LEDGER_BYTES = 5
        try:
            with self.assertRaises(LIM.LimitError):
                LK.resolve(ledger, chain)
        finally:
            LIM.MAX_LEDGER_BYTES = previous

    def test_unknown_signer_is_refused_with_the_fingerprints_tried(self) -> None:
        priv2, pub2 = self._mint("e2")
        _stranger, pubx = self._mint("stranger")
        chain = self._chain_from([pubx])
        ledger = os.path.join(self.root, "ledger.jsonl")
        _seal_all(ledger, priv2, self.root)
        with self.assertRaises(LK.LedgerKeyError) as ctx:
            LK.resolve(ledger, chain)
        msg = str(ctx.exception)
        self.assertIn("no custody-chain key verifies", msg.lower())
        # it must name what it tried, so a reader can go and find the key
        self.assertRegex(msg, r"[0-9a-f]{16}")

    def test_missing_chain_is_refused(self) -> None:
        ledger = os.path.join(self.root, "ledger.jsonl")
        priv, _pub = self._mint("e1")
        _seal_all(ledger, priv, self.root)
        with self.assertRaises(LK.LedgerKeyError) as ctx:
            LK.resolve(ledger, os.path.join(self.dir, "does-not-exist"))
        self.assertIn("custody chain", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
