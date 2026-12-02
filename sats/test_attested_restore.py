"""Gate for H2: restore that needs k shares **and** k live devices.

Today the two halves of the recovery story do not meet. `device_binding.verify_shards` can prove that
k distinct, unrevoked devices hold enrolled shards, and `shard_seal.restore` can turn k sealed shares
plus a passphrase back into the operator private key — but `recovery_drill` calls the second without
ever calling the first, so a copy of the shares in a bucket restores the key. This gate is for the
module that joins them.

Contract under test — `attested_restore` (new module):

    class AttestationError(ValueError)

    def restore_attested(rootdir: str, blob_path: str, device_dirs: list[str],
                         passphrase: str, *, now: float | None = None,
                         kdf_n: int = 2 ** 12) -> dict

`rootdir` is a constellation root (`root.json`, `operator.pub.pem`, `device_keys`, `commitments`, `k`,
`revoked`). Each entry of `device_dirs` is one device's holding directory:

    commitment.txt   hex sha256 of shard.bin (must be enrolled in root["commitments"])
    shard.bin        a sealed share from shard_seal.seal(...)["shards"]
    device.txt       the device's name (must be in root["device_keys"])
    challenge.json   issued by device_nonce.challenge(rootdir, dir)
    device.sig       hex signature from device_nonce.respond(dir, device_priv, name)

`blob_path` holds `shard_seal.seal(...)["blob"]` — identical for every share.

Behaviour, in this order:

1. `device_binding.verify_shards(rootdir, device_dirs, now=now)`. If `ok` is false, raise
   `AttestationError` whose message contains the first reason verbatim (e.g. `present shards 1 less
   than required k=2`). Never raise an I/O error for a verification failure.
2. Collect `shard.bin` from the directories that individually pass — enrolled commitment, bytes
   matching that commitment, `device_nonce.verify_proof` ok, device not in `root["revoked"]` — and
   from no other directory. A shard whose device proof fails must not contribute bytes even when the
   run as a whole reaches k without it.
3. `shard_seal.restore(shard_bytes, passphrase, blob, kdf_n=kdf_n)`.
4. The recovered key must be the key the root vouches for: fingerprint the public half over **DER**
   (`public_bytes(DER, SubjectPublicKeyInfo)`) and compare with the same fingerprint of
   `root["pub_pem"]`. A mismatch raises `AttestationError` — a restore that yields *a* key is not a
   restore that yields *the* key.
5. Only after success, consume the proof: rename each used directory's `challenge.json` to
   `challenge.json.used`, so the same signature cannot authorise a second restore.
6. Return `{"ok": True, "priv_pem": bytes, "signer": str, "devices": [str], "used_dirs": [str],
   "shards_used": int, "k": int}`.

A failed restore — wrong passphrase, failed attestation, key mismatch — must leave every
`challenge.json` in place so the operator can retry with the correct material. Consuming on failure
would destroy the only evidence of what happened.

Nothing here needs the network, a sleep, or a real clock: every timestamp is passed in through `now`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest

import device_nonce as DN
import sats_canon as CANON
import sats_domain as D
import sats_seal as L
import shard_seal as SS

try:
    import attested_restore as AR
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"attested_restore did not import: {exc}")

DEVICES = ("8020", "8021", "workstation")
PASS = "correct horse battery staple"
KDF_N = 2 ** 10  # cheap on purpose: this gate tests wiring, not KDF cost


def fingerprint_of_private_key_pem(pem: bytes) -> str:
    """The recovered key arrives as PEM bytes; sats_seal loads from a path, so round-trip it."""
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(pem)
        with open(path, "rb") as fh:
            self_check = fh.read()
        assert self_check == pem
        return der_fingerprint(L.load_priv(path).public_key())
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def der_fingerprint(pub) -> str:
    return hashlib.sha256(pub.public_bytes(
        encoding=L.ser.Encoding.DER,
        format=L.ser.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


class AttestedRestoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="h2-")
        self.rootdir = os.path.join(self.tmp, "root")
        self.vault = os.path.join(self.tmp, "vault")
        os.makedirs(self.vault, exist_ok=True)
        self.blob_path = os.path.join(self.vault, "key.blob")

        # The key that gets sealed, and the devices that will hold its shares.
        self.op_priv_path, self.op_pub_path = L.write_keypair(os.path.join(self.tmp, "operator"))
        with open(self.op_priv_path, "rb") as fh:
            self.original = fh.read()

        self.device_priv = {}
        self.device_pub = {}
        for dev in DEVICES:
            priv, pub = L.write_keypair(os.path.join(self.tmp, "devices", dev))
            self.device_priv[dev] = priv
            self.device_pub[dev] = pub

        self.sealed = SS.seal(self.original, PASS, 3, 2, kdf_n=KDF_N)
        with open(self.blob_path, "wb") as fh:
            fh.write(self.sealed["blob"])

        self.dirs = {}
        for i, (share, dev) in enumerate(zip(self.sealed["shards"], DEVICES)):
            d = os.path.join(self.tmp, "hold", dev)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "shard.bin"), "wb") as fh:
                fh.write(share)
            with open(os.path.join(d, "commitment.txt"), "w", encoding="utf-8") as fh:
                fh.write(hashlib.sha256(share).hexdigest())
            with open(os.path.join(d, "device.txt"), "w", encoding="utf-8") as fh:
                fh.write(dev)
            self.dirs[dev] = d

        self.commitments = [hashlib.sha256(s).hexdigest() for s in self.sealed["shards"]]
        self.publish_root()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- fixture helpers -------------------------------------------------

    def publish_root(self, *, pub_pem=None, revoked=None, commitments=None) -> None:
        root = {
            "version": 1,
            "epoch": 1,
            "k": 2,
            "n": 3,
            "devices": list(DEVICES),
            "device_keys": {dev: open(self.device_pub[dev], encoding="utf-8").read() for dev in DEVICES},
            "commitments": commitments if commitments is not None else self.commitments,
            "revoked": list(revoked or []),
            "pub_pem": pub_pem if pub_pem is not None else open(self.op_pub_path, encoding="utf-8").read(),
        }
        shutil.rmtree(self.rootdir, ignore_errors=True)
        self.write_root(root)

    def write_root(self, root: dict) -> None:
        """Write a signed root directly.

        The root is *input* to this module, so the fixture signs it with the same primitives
        `constellation.publish` uses — canonical bytes under domain kind "root" — without going
        through the publish path and its custody rules. A gate must not depend on where it is run
        from: `constellation.publish` refuses any operator key that sits under the parent directory
        of the running module, which makes the fixture's location decide the result.
        """
        os.makedirs(self.rootdir, exist_ok=True)
        raw = CANON.canonical_bytes(root)
        with open(os.path.join(self.rootdir, "root.json"), "wb") as fh:
            fh.write(raw)
        sig = D.sign(L.load_priv(self.op_priv_path), "root", raw)
        with open(os.path.join(self.rootdir, "root.sig"), "w", encoding="utf-8") as fh:
            fh.write(sig.hex())

    def prove(self, dev, ttl_s=300):
        d = self.dirs[dev]
        ch = DN.challenge(self.rootdir, d, ttl_s=ttl_s)
        DN.respond(d, self.device_priv[dev], dev)
        return ch

    def proven(self, *devs):
        for dev in devs:
            self.prove(dev)
        return [self.dirs[dev] for dev in devs]

    def restore(self, dirs, passphrase=PASS, now=None):
        return AR.restore_attested(self.rootdir, self.blob_path, dirs, passphrase,
                                   now=now, kdf_n=KDF_N)

    def assert_refusal(self, fn, *fragments, excuse="the restore was refused"):
        """Each fragment is either a string or a tuple of acceptable alternatives.

        A refusal may legitimately report either "present shards 1 less than required k=2" or
        "distinct devices 1 less than required k=2" for the same run — both are true of two
        directories claiming one device. The gate pins that *a* count-based reason was given, not
        which of two equally honest sentences the implementation chose.
        """
        try:
            fn()
        except AR.AttestationError as exc:
            msg = str(exc)
            self.assertTrue(msg.strip(), "AttestationError carried no message")
            for frag in fragments:
                options = (frag,) if isinstance(frag, str) else frag
                self.assertTrue(any(o in msg for o in options),
                                f"{excuse}: none of {options} appeared in {msg!r}")
            return msg
        except Exception as exc:  # noqa: BLE001
            self.fail(f"raised {type(exc).__name__} instead of AttestationError: {exc}")
        self.fail("restore succeeded where it should have been refused")

    # ---- the happy path --------------------------------------------------

    def test_k_attested_devices_restore_the_original_key(self) -> None:
        res = self.restore(self.proven("8020", "8021"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["priv_pem"], self.original, "restored bytes are not the sealed key")
        self.assertEqual(res["shards_used"], 2)
        self.assertEqual(res["k"], 2)

    def test_the_restored_key_is_the_one_the_root_vouches_for(self) -> None:
        res = self.restore(self.proven("8020", "8021"))
        expected = der_fingerprint(L.load_pub(self.op_pub_path))
        self.assertEqual(res["signer"], expected)
        self.assertEqual(fingerprint_of_private_key_pem(res["priv_pem"]), expected)

    def test_every_device_contributes_at_most_one_share(self) -> None:
        res = self.restore(self.proven("8020", "8021", "workstation"))
        self.assertEqual(sorted(res["devices"]), sorted(DEVICES))
        self.assertEqual(res["shards_used"], 3)

    # ---- the second factor is real ---------------------------------------

    def test_an_unproven_shard_does_not_contribute_bytes(self) -> None:
        dirs = self.proven("8020", "8021")
        bad = self.dirs["workstation"]
        self.prove("workstation")
        with open(os.path.join(bad, "device.sig"), "w", encoding="utf-8") as fh:
            fh.write("00" * 64)  # a signature that verifies nothing
        res = self.restore(dirs + [bad])
        self.assertTrue(res["ok"], "a run with k proven devices must still restore")
        self.assertNotIn(bad, res["used_dirs"], "a shard with a failed device proof was used")
        self.assertEqual(res["shards_used"], 2)

    def test_shares_without_enough_proven_devices_are_refused(self) -> None:
        self.prove("8020")
        bad = self.dirs["8021"]
        DN.challenge(self.rootdir, bad)
        with open(os.path.join(bad, "device.sig"), "w", encoding="utf-8") as fh:
            fh.write("00" * 64)
        self.assert_refusal(lambda: self.restore([self.dirs["8020"], bad]),
                            "less than required k")

    def test_a_revoked_device_does_not_count(self) -> None:
        self.publish_root(revoked=["8020"])
        dirs = self.proven("8020", "8021")
        self.assert_refusal(lambda: self.restore(dirs), "revoked")

    def test_two_copies_of_one_device_are_one_device(self) -> None:
        twin = os.path.join(self.tmp, "hold", "twin")
        shutil.copytree(self.dirs["8020"], twin)
        self.prove("8020")
        DN.challenge(self.rootdir, twin)
        DN.respond(twin, self.device_priv["8020"], "8020")
        self.assert_refusal(lambda: self.restore([self.dirs["8020"], twin]),
                            ("distinct devices", "less than required k"))

    def test_a_stale_proof_is_refused(self) -> None:
        ch = self.prove("8020")
        self.prove("8021")
        stale = float(ch["issued"] + ch["ttl_s"] + 30)
        self.assert_refusal(lambda: self.restore([self.dirs["8020"], self.dirs["8021"]], now=stale))

    def test_a_missing_proof_is_refused(self) -> None:
        self.prove("8020")
        self.prove("8021")
        os.remove(os.path.join(self.dirs["8021"], "challenge.json"))
        self.assert_refusal(lambda: self.restore([self.dirs["8020"], self.dirs["8021"]]))

    def test_a_tampered_share_is_refused_on_integrity(self) -> None:
        dirs = self.proven("8020", "8021")
        with open(os.path.join(dirs[0], "shard.bin"), "r+b") as fh:
            blob = bytearray(fh.read())
            blob[-1] ^= 0xFF
            fh.seek(0)
            fh.write(bytes(blob))
        msg = self.assert_refusal(lambda: self.restore(dirs))
        self.assertNotIn("Traceback", msg)

    # ---- replay and failure handling -------------------------------------

    def test_a_used_proof_cannot_authorise_a_second_restore(self) -> None:
        dirs = self.proven("8020", "8021")
        self.restore(dirs)
        self.assert_refusal(lambda: self.restore(dirs))

    def test_a_wrong_passphrase_fails_without_burning_the_proof(self) -> None:
        dirs = self.proven("8020", "8021")
        self.assert_refusal(lambda: self.restore(dirs, passphrase="wrong passphrase entirely"))
        for d in dirs:
            self.assertTrue(os.path.isfile(os.path.join(d, "challenge.json")),
                            "a failed restore consumed the challenge — the operator cannot retry")
        res = self.restore(dirs)
        self.assertEqual(res["priv_pem"], self.original)

    def test_a_restore_that_yields_the_wrong_key_is_refused(self) -> None:
        other_priv, other_pub = L.write_keypair(os.path.join(self.tmp, "impostor"))
        with open(other_pub, encoding="utf-8") as fh:
            self.publish_root(pub_pem=fh.read())
        self.assert_refusal(lambda: self.restore(self.proven("8020", "8021")), "root")


if __name__ == "__main__":
    unittest.main(verbosity=2)


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
