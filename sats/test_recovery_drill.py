"""Gate for F3-B: the recovery drill — wipe the key, rebuild it from shares, verify the bubble.

F3-A makes a share inert on its own. This gate pins the operation that proves the whole thing works
when it matters: take a sealed bubble, destroy the operator key, rebuild it from k shares and a
passphrase, then sign and verify the bubble with the reconstructed key.

Contract under test — `recovery_drill` (new module):

    class DrillError(ValueError)
    def run(bubble_dir: str, vault_dir: str, passphrase: str, *,
            n: int = 5, k: int = 3, kdf_n: int = 2 ** 12, restore_only: bool = False) -> dict

`run` does, in order:

1. load the operator private key from `<vault_dir>/key.priv.pem`;
2. `shard_seal.seal(key_bytes, passphrase, n, k, kdf_n=kdf_n)` and write the shards to
   `<vault_dir>/shards/NN.share` and the blob to `<vault_dir>/key.blob`;
3. delete `<vault_dir>/key.priv.pem` — the drill is not a drill if the key is still there;
4. restore the key from `k` of the shards;
5. write it back to `<vault_dir>/key.priv.pem` (0600 on POSIX);
6. `bubble_sign.sign_manifest(bubble_dir, restored_key)` then `verify_manifest(bubble_dir, pub)`.

Returns:

    {"ok": bool, "restored": bool, "verified": bool, "signer": str,
     "shards_used": int, "reasons": [str, ...]}

`signer` is the sha256 hex of the restored key's public half. With `restore_only=True`, steps 1-3 are skipped and the drill restores from the material already in
`<vault_dir>` — that is how a real recovery after a wipe runs, and how the failure cases are tested.

`ok` is True only when the restored
bytes equal the original, the signature verifies, and no reason was recorded.

Failure rules — each one is a test:

- with only `k-1` shards available, `run` returns `ok: False`, `restored: False`, and a reason
  containing `"shard"`; it must NOT raise, and it must NOT leave a private key behind;
- with the wrong passphrase, `ok: False` with a reason containing `"passphrase"` or `"seal"`, and
  again no private key left on disk;
- a drill that fails must still leave the original key recoverable: `<vault_dir>/key.blob` and the
  shard files must be present and untouched after the failed run.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest

import sats_seal as L
import seal_bubble as E
import test_manifest_attribution as FIX   # build(base) -> (bubble_dir, priv_path, pub_path)

try:
    import recovery_drill as R
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"recovery_drill did not import: {exc}")


PASS = "amber lantern quay"


def setup(base: str):
    """A sealed bubble and a vault holding the operator key. Returns (bubble, vault, pub)."""
    bubble, priv_path, pub_path = FIX.build(base)
    vault = os.path.join(base, "vault")
    os.makedirs(vault, exist_ok=True)
    shutil.copyfile(priv_path, os.path.join(vault, "key.priv.pem"))
    return bubble, vault, pub_path


class DrillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="f3b-")
        self.bubble, self.vault, self.pub = setup(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def shard_files(self) -> list[str]:
        d = os.path.join(self.vault, "shards")
        return sorted(os.path.join(d, f) for f in os.listdir(d))

    # ---- the drill -------------------------------------------------------

    def test_drill_restores_and_verifies(self) -> None:
        res = R.run(self.bubble, self.vault, PASS)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertTrue(res["restored"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["shards_used"], 3)
        self.assertEqual(res["signer"], hashlib.sha256(open(self.pub, "rb").read()).hexdigest())

    def test_drill_writes_five_shards_and_a_blob(self) -> None:
        R.run(self.bubble, self.vault, PASS)
        self.assertEqual(len(self.shard_files()), 5, "n=5 shards were not written")
        self.assertTrue(os.path.isfile(os.path.join(self.vault, "key.blob")))

    def test_the_key_survives_destruction(self) -> None:
        """The restored key must be byte-identical to the one that was destroyed."""
        with open(os.path.join(self.vault, "key.priv.pem"), "rb") as fh:
            before = fh.read()
        R.run(self.bubble, self.vault, PASS)
        with open(os.path.join(self.vault, "key.priv.pem"), "rb") as fh:
            after = fh.read()
        self.assertEqual(before, after, "the drill did not restore the original key")

    def test_restored_key_is_not_world_readable(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX mode bits only")
        R.run(self.bubble, self.vault, PASS)
        mode = os.stat(os.path.join(self.vault, "key.priv.pem")).st_mode & 0o777
        self.assertEqual(mode, 0o600, "restored key has mode %o" % mode)

    def test_drill_is_repeatable(self) -> None:
        first = R.run(self.bubble, self.vault, PASS)
        second = R.run(self.bubble, self.vault, PASS)
        self.assertTrue(first["ok"] and second["ok"], (first["reasons"], second["reasons"]))

    # ---- the failures that matter ---------------------------------------

    def test_too_few_shards_fail_cleanly(self) -> None:
        R.run(self.bubble, self.vault, PASS)          # produce the shards
        os.remove(os.path.join(self.vault, "key.priv.pem"))
        keep = self.shard_files()[:2]
        for path in self.shard_files()[2:]:
            os.remove(path)
        self.assertEqual(len(keep), 2)
        res = R.run(self.bubble, self.vault, PASS, k=5, restore_only=True)  # k=5, 2 shards on disk
        self.assertFalse(res["ok"])
        self.assertFalse(res["restored"])
        self.assertTrue(any("shard" in r.lower() for r in res["reasons"]), res["reasons"])

    def test_wrong_passphrase_fails_and_leaves_no_key(self) -> None:
        R.run(self.bubble, self.vault, PASS)
        os.remove(os.path.join(self.vault, "key.priv.pem"))
        res = R.run(self.bubble, self.vault, "not the passphrase", restore_only=True)
        self.assertFalse(res["ok"])
        self.assertFalse(res["restored"])
        self.assertTrue(any(("passphrase" in r.lower() or "seal" in r.lower()) for r in res["reasons"]),
                        res["reasons"])
        self.assertFalse(os.path.exists(os.path.join(self.vault, "key.priv.pem")),
                         "a failed drill left the private key on disk")

    def test_a_failed_drill_keeps_the_recovery_material(self) -> None:
        R.run(self.bubble, self.vault, PASS)
        os.remove(os.path.join(self.vault, "key.priv.pem"))
        before = [os.path.getsize(p) for p in self.shard_files()]
        blob_before = os.path.getsize(os.path.join(self.vault, "key.blob"))
        res = R.run(self.bubble, self.vault, "wrong", restore_only=True)
        self.assertFalse(res["ok"])
        self.assertEqual([os.path.getsize(p) for p in self.shard_files()], before,
                         "a failed drill damaged the shards")
        self.assertEqual(os.path.getsize(os.path.join(self.vault, "key.blob")), blob_before,
                         "a failed drill damaged the blob")


if __name__ == "__main__":
    unittest.main(verbosity=2)
