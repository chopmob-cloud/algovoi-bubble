"""Gate for H2b: the recovery drill must be able to demand devices, not just shares.

`attested_restore.restore_attested` exists (H2) and proves k distinct, unrevoked devices before it
will reconstruct the operator key. Nothing calls it. `recovery_drill.run` still restores from
whatever share files it finds in the vault, so the estate's actual drill — the one an operator runs
after a wipe — ignores the second factor entirely.

Contract under test — `recovery_drill.run` gains two keyword arguments:

    def run(bubble_dir, vault_dir, passphrase, *, n=5, k=3, kdf_n=2 ** 12,
            restore_only=False, rootdir: str | None = None,
            device_dirs: list[str] | None = None) -> dict

Rules:

1. Neither argument given → today's behaviour, byte for byte. Every existing drill test must still
   pass.
2. `rootdir` given but `device_dirs` empty/absent (or the reverse) → `ok: False`, `restored: False`,
   a reason naming what is missing. Never raise.
3. Both given → the key is reconstructed through `attested_restore.restore_attested(rootdir,
   <vault>/key.blob, device_dirs, passphrase, kdf_n=kdf_n)`, **not** through
   `shard_seal.restore` directly. A refusal from attestation is a refused drill: `ok: False`,
   `restored: False`, no private key written to the vault, and the reason carries the attestation
   reason.
4. A successful attested drill consumes the device proofs — `challenge.json` becomes
   `challenge.json.used` in every used device directory. This is how the gate tells a real wiring
   from a drill that merely accepts the arguments and then restores from the vault anyway.
5. A refused attested drill leaves the vault's recovery material untouched (`key.blob` and any
   shares still present).

The drill keeps its existing discipline: nothing is written to `<vault>/key.priv.pem` until the key
has been reconstructed and checked.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest

import device_nonce as DN
import sats_canon as CANON
import sats_domain as D
import sats_seal as L
import test_manifest_attribution as FIX
import test_recovery_drill as DRILL

try:
    import recovery_drill as R
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"recovery_drill did not import: {exc}")

PASS = "amber lantern quay"
DEVICES = ("8020", "8021", "workstation")


class AttestedDrillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="h2b-")
        self.bubble, self.vault, self.pub = DRILL.setup(self.tmp)
        self.rootdir = os.path.join(self.tmp, "root")
        with open(os.path.join(self.vault, "key.priv.pem"), "rb") as fh:
            self.original = fh.read()

        # Seal with the drill itself so the shard files are exactly what the estate produces.
        sealed_vault = os.path.join(self.tmp, "seal")
        os.makedirs(sealed_vault, exist_ok=True)
        shutil.copyfile(os.path.join(self.vault, "key.priv.pem"),
                        os.path.join(sealed_vault, "key.priv.pem"))
        verdict = R.run(self.bubble, sealed_vault, PASS, n=3, k=2, kdf_n=2 ** 10)
        self.assertTrue(verdict.get("ok"), verdict.get("reasons"))

        self.blob = os.path.join(self.vault, "key.blob")
        shutil.copyfile(os.path.join(sealed_vault, "key.blob"), self.blob)

        self.device_priv = {}
        self.device_dirs = {}
        commitments = []
        shares = sorted(f for f in os.listdir(os.path.join(sealed_vault, "shards")) if f.endswith(".share"))
        self.assertEqual(len(shares), 3)
        for share_name, dev in zip(shares, DEVICES):
            priv, pub = L.write_keypair(os.path.join(self.tmp, "devices", dev))
            self.device_priv[dev] = priv
            d = os.path.join(self.tmp, "hold", dev)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(sealed_vault, "shards", share_name), "rb") as fh:
                share = fh.read()
            with open(os.path.join(d, "shard.bin"), "wb") as fh:
                fh.write(share)
            commitment = hashlib.sha256(share).hexdigest()
            commitments.append(commitment)
            with open(os.path.join(d, "commitment.txt"), "w", encoding="utf-8") as fh:
                fh.write(commitment)
            with open(os.path.join(d, "device.txt"), "w", encoding="utf-8") as fh:
                fh.write(dev)
            self.device_dirs[dev] = d

        self.device_pubs = {dev: os.path.join(self.tmp, "devices", dev, "key.pub.pem") for dev in DEVICES}
        root = {
            "version": 1, "epoch": 1, "k": 2, "n": 3,
            "devices": list(DEVICES),
            "device_keys": {dev: open(self.device_pubs[dev], encoding="utf-8").read() for dev in DEVICES},
            "commitments": commitments,
            "revoked": [],
            "pub_pem": open(self.pub, encoding="utf-8").read(),
        }
        os.makedirs(self.rootdir, exist_ok=True)
        raw = CANON.canonical_bytes(root)
        with open(os.path.join(self.rootdir, "root.json"), "wb") as fh:
            fh.write(raw)
        with open(os.path.join(self.rootdir, "root.sig"), "w", encoding="utf-8") as fh:
            fh.write(D.sign(L.load_priv(os.path.join(self.tmp, "seal", "key.priv.pem")), "root", raw).hex())

        # The drill's own copy of the key is gone: this is a recovery, not a happy path.
        os.remove(os.path.join(self.vault, "key.priv.pem"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def prove(self, *devs):
        for dev in devs:
            DN.challenge(self.rootdir, self.device_dirs[dev])
            DN.respond(self.device_dirs[dev], self.device_priv[dev], dev)

    def dirs(self, *devs):
        return [self.device_dirs[dev] for dev in devs]

    def drill(self, **kwargs):
        return R.run(self.bubble, self.vault, PASS, n=3, k=2, kdf_n=2 ** 10, **kwargs)

    # ---- the wire --------------------------------------------------------

    def test_an_attested_drill_restores_and_verifies(self) -> None:
        self.prove("8020", "8021")
        verdict = self.drill(restore_only=True, rootdir=self.rootdir, device_dirs=self.dirs("8020", "8021"))
        self.assertTrue(verdict["ok"], verdict["reasons"])
        self.assertTrue(verdict["restored"])
        self.assertTrue(verdict["verified"])
        with open(os.path.join(self.vault, "key.priv.pem"), "rb") as fh:
            self.assertEqual(fh.read(), self.original, "the attested drill restored something else")

    def test_a_successful_attested_drill_consumes_the_proofs(self) -> None:
        self.prove("8020", "8021")
        self.drill(restore_only=True, rootdir=self.rootdir, device_dirs=self.dirs("8020", "8021"))
        for dev in ("8020", "8021"):
            d = self.device_dirs[dev]
            self.assertFalse(os.path.isfile(os.path.join(d, "challenge.json")),
                             "the drill did not go through attested_restore — proof still unspent")
            self.assertTrue(os.path.isfile(os.path.join(d, "challenge.json.used")))

    def test_insufficient_devices_refuse_the_drill(self) -> None:
        self.prove("8020")
        verdict = self.drill(restore_only=True, rootdir=self.rootdir,
                             device_dirs=self.dirs("8020", "8021"))
        self.assertFalse(verdict["ok"])
        self.assertFalse(verdict["restored"])
        self.assertTrue(verdict["reasons"])
        self.assertFalse(os.path.exists(os.path.join(self.vault, "key.priv.pem")),
                         "a refused drill wrote a private key")
        self.assertTrue(os.path.isfile(os.path.join(self.vault, "key.blob")),
                        "a refused drill destroyed recovery material")

    def test_a_root_without_device_directories_is_refused(self) -> None:
        verdict = self.drill(restore_only=True, rootdir=self.rootdir)
        self.assertFalse(verdict["ok"])
        self.assertFalse(verdict["restored"])
        self.assertTrue(any("device" in r.lower() for r in verdict["reasons"]), verdict["reasons"])

    def test_device_directories_without_a_root_are_refused(self) -> None:
        self.prove("8020", "8021")
        verdict = self.drill(restore_only=True, device_dirs=self.dirs("8020", "8021"))
        self.assertFalse(verdict["ok"])
        self.assertFalse(verdict["restored"])
        self.assertTrue(any("root" in r.lower() for r in verdict["reasons"]), verdict["reasons"])

    def test_without_attestation_arguments_the_drill_is_unchanged(self) -> None:
        shares = os.path.join(self.vault, "shards")
        os.makedirs(shares, exist_ok=True)
        for name in sorted(f for f in os.listdir(os.path.join(self.tmp, "seal", "shards")) if f.endswith(".share")):
            shutil.copyfile(os.path.join(self.tmp, "seal", "shards", name), os.path.join(shares, name))
        verdict = self.drill(restore_only=True)
        self.assertTrue(verdict["ok"], verdict["reasons"])
        with open(os.path.join(self.vault, "key.priv.pem"), "rb") as fh:
            self.assertEqual(fh.read(), self.original)


if __name__ == "__main__":
    unittest.main(verbosity=2)
