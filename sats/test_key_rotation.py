"""Gate for H1: real key rotation — the signing key changes, and the change is provable.

`rotation.py` already exists and does **not** rotate the key: it re-shares the same secret. This gate
is for a new module that rotates the *signing key* and leaves a chain a stranger can walk.

Contract under test — `key_rotation` (new module):

    class RotationError(ValueError)

    def rotate_key(rootdir: str, old_priv_path: str, out_dir: str, new_keydir: str) -> dict
    def verify_chain_of_custody(chain_dir: str) -> dict

`rotate_key` reads `rootdir/{root.json,root.sig,operator.pub.pem}`, refuses unless `root.sig` verifies
over the exact `root.json` bytes under domain kind `"root"` with `operator.pub.pem`, then writes into
`out_dir`:

    root.json               canonical JSON: version+1, epoch+1, prev_signer, pub_pem, rotated_at
    root.sig                hex ML-DSA-87 signature by the NEW key over root.json bytes, kind "root"
    root.prev.sig           hex ML-DSA-87 signature by the OLD key over the SAME bytes, kind "root"
    operator.pub.pem        the NEW public key (PEM)
    operator.prev.pub.pem   the OLD public key (PEM)

`prev_signer` is exactly `hashlib.sha256(<old operator.pub.pem text>.encode("utf-8")).hexdigest()`.
The new keypair is written by `sats_seal.write_keypair(new_keydir)`; the private key must never be
written inside `out_dir` or `rootdir` (RotationError), and `out_dir` must be empty or absent.

`verify_chain_of_custody(chain_dir)` walks `<chain>/v<version>/` directories in version order and
returns `{"ok": bool, "epochs": [int], "versions": [int], "reasons": [str]}` — never raising on a bad
chain. It must catch: non-canonical root.json, a broken own-signature, a broken prev-signature, a
`prev_signer` that is not the previous key's fingerprint, a missing link, and a version/epoch that
does not increase by exactly one.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest

import constellation as C
import sats_canon as CANON
import sats_domain as D
import sats_seal as L

try:
    import key_rotation as KR
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"key_rotation did not import: {exc}")

DOMAIN = "root"


def fingerprint(pub_pem_path: str) -> str:
    """Over DER, never PEM text — PEM carries the writer's line endings (CRLF on Windows)."""
    pub = L.load_pub(pub_pem_path)
    der = pub.public_bytes(encoding=L.ser.Encoding.DER,
                           format=L.ser.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


class RotationChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="h1-")
        self.chain = os.path.join(self.tmp, "chain")
        self.keys = os.path.join(self.tmp, "keys")
        self.old_priv, self.old_pub = L.write_keypair(self.keys)
        self.v1 = os.path.join(self.chain, "v1")
        self.root = {
            "version": 1,
            "epoch": 1,
            "k": 2,
            "n": 3,
            "devices": ["8020", "8021", "workstation"],
            "commitments": ["c0", "c1", "c2"],
            "revoked": [],
            "pub_pem": self.pub_text(self.old_pub),
        }
        C.publish(self.v1, self.root, self.old_priv)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ---------------------------------------------------------

    def pub_text(self, path: str) -> str:
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def read_bytes(self, path: str) -> bytes:
        with open(path, "rb") as fh:
            return fh.read()

    def sig_of(self, path: str) -> bytes:
        return bytes.fromhex(self.read_bytes(path).decode("utf-8").strip())

    def rotate(self, rootdir: str, priv: str, out_dir: str) -> dict:
        return KR.rotate_key(rootdir, priv, out_dir, os.path.join(self.tmp, "keys-" + os.path.basename(out_dir)))

    def rewrite_root(self, rootdir: str, mutate) -> bytes:
        """Parse → modify → dump. Returns the new bytes, asserting they actually changed."""
        path = os.path.join(rootdir, "root.json")
        before = self.read_bytes(path)
        root = json.loads(before.decode("utf-8"))
        mutate(root)
        after = CANON.canonical_bytes(root)
        with open(path, "wb") as fh:
            fh.write(after)
        self.assertNotEqual(before, after, "the mutation did not change the file — the test would prove nothing")
        return after

    # ---- rotation --------------------------------------------------------

    def test_rotation_bumps_version_and_epoch(self) -> None:
        out = os.path.join(self.chain, "v2")
        res = self.rotate(self.v1, self.old_priv, out)
        self.assertTrue(res["ok"])
        self.assertEqual(res["version"], 2)
        self.assertEqual(res["epoch"], 2)
        new_root = json.loads(self.read_bytes(os.path.join(out, "root.json")).decode("utf-8"))
        self.assertEqual(new_root["version"], 2)
        self.assertEqual(new_root["epoch"], 2)
        self.assertIn("rotated_at", new_root)

    def test_prev_signer_is_the_old_key_fingerprint(self) -> None:
        out = os.path.join(self.chain, "v2")
        res = self.rotate(self.v1, self.old_priv, out)
        expected = fingerprint(self.old_pub)
        self.assertEqual(res["prev_signer"], expected)
        new_root = json.loads(self.read_bytes(os.path.join(out, "root.json")).decode("utf-8"))
        self.assertEqual(new_root["prev_signer"], expected)
        self.assertNotEqual(new_root["prev_signer"], fingerprint(os.path.join(out, "operator.pub.pem")),
                            "prev_signer equals the new signer — nothing was rotated")

    def test_the_fingerprint_does_not_depend_on_pem_line_endings(self) -> None:
        """The same key written LF and CRLF must fingerprint identically — a platform-neutral identity."""
        LF = chr(10)
        CRLF = chr(13) + chr(10)
        lf = os.path.join(self.tmp, "lf.pem")
        crlf = os.path.join(self.tmp, "crlf.pem")
        text = self.pub_text(self.old_pub).replace(CRLF, LF)
        with open(lf, "wb") as fh:
            fh.write(text.encode("utf-8"))
        with open(crlf, "wb") as fh:
            fh.write(text.replace(LF, CRLF).encode("utf-8"))
        self.assertNotEqual(os.path.getsize(lf), os.path.getsize(crlf), "the fixtures are not distinguishable")
        self.assertEqual(fingerprint(lf), fingerprint(crlf))

    def test_the_new_root_is_signed_by_both_keys(self) -> None:
        out = os.path.join(self.chain, "v2")
        self.rotate(self.v1, self.old_priv, out)
        root_bytes = self.read_bytes(os.path.join(out, "root.json"))
        new_pub = L.load_pub(os.path.join(out, "operator.pub.pem"))
        old_pub = L.load_pub(os.path.join(out, "operator.prev.pub.pem"))
        self.assertTrue(D.verify(new_pub, DOMAIN, root_bytes, self.sig_of(os.path.join(out, "root.sig"))),
                        "the new key did not sign the new root")
        self.assertTrue(D.verify(old_pub, DOMAIN, root_bytes, self.sig_of(os.path.join(out, "root.prev.sig"))),
                        "the old key did not co-sign the new root — continuity is unprovable")

    def test_the_private_key_never_lands_in_the_chain(self) -> None:
        out = os.path.join(self.chain, "v2")
        self.rotate(self.v1, self.old_priv, out)
        for dirpath, _dirs, names in os.walk(self.chain):
            for name in names:
                blob = self.read_bytes(os.path.join(dirpath, name))
                self.assertNotIn(b"PRIVATE KEY", blob, "private key material in " + name)

    @unittest.skipIf(os.name == "nt", "POSIX mode bits")
    def test_the_new_private_key_is_0600(self) -> None:
        out = os.path.join(self.chain, "v2")
        res = self.rotate(self.v1, self.old_priv, out)
        self.assertEqual(os.stat(res["new_priv"]).st_mode & 0o777, 0o600)

    def test_rotation_refuses_an_occupied_output(self) -> None:
        out = os.path.join(self.chain, "v2")
        self.rotate(self.v1, self.old_priv, out)
        with self.assertRaises(KR.RotationError):
            self.rotate(self.v1, self.old_priv, out)

    def test_rotation_refuses_to_write_the_new_key_into_the_output(self) -> None:
        out = os.path.join(self.chain, "v2")
        with self.assertRaises(KR.RotationError):
            KR.rotate_key(self.v1, self.old_priv, out, os.path.join(out, "keys"))

    def test_rotation_refuses_when_the_current_root_does_not_verify(self) -> None:
        self.rewrite_root(self.v1, lambda r: r.__setitem__("k", 1))
        with self.assertRaises(KR.RotationError):
            self.rotate(self.v1, self.old_priv, os.path.join(self.chain, "v2"))

    def test_history_still_verifies_under_the_old_key_after_rotation(self) -> None:
        old_key = L.load_priv(self.old_priv)
        payload = CANON.canonical_bytes({"epoch": 1, "kind": "manifest", "n": 1})
        historical = D.sign(old_key, "manifest", payload)
        out = os.path.join(self.chain, "v2")
        self.rotate(self.v1, self.old_priv, out)
        old_pub = L.load_pub(os.path.join(out, "operator.prev.pub.pem"))
        self.assertTrue(D.verify(old_pub, "manifest", payload, historical),
                        "rotation invalidated evidence signed before it")

    # ---- the chain -------------------------------------------------------

    def build_chain(self, depth: int = 2) -> list[str]:
        dirs = [self.v1]
        priv = self.old_priv
        for i in range(2, depth + 2):
            out = os.path.join(self.chain, "v%d" % i)
            res = self.rotate(dirs[-1], priv, out)
            priv = res["new_priv"]
            dirs.append(out)
        return dirs

    def test_a_sound_chain_verifies(self) -> None:
        self.build_chain(2)
        res = KR.verify_chain_of_custody(self.chain)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(res["versions"], [1, 2, 3])
        self.assertEqual(res["epochs"], [1, 2, 3])
        self.assertEqual(res["reasons"], [])

    def test_a_dropped_version_is_reported(self) -> None:
        self.build_chain(2)
        shutil.rmtree(os.path.join(self.chain, "v2"))
        res = KR.verify_chain_of_custody(self.chain)
        self.assertFalse(res["ok"], "a chain with a missing version verified")
        self.assertTrue(res["reasons"], "no reason given for a broken chain")

    def test_an_edited_prev_signer_is_caught(self) -> None:
        self.build_chain(1)
        self.rewrite_root(os.path.join(self.chain, "v2"), lambda r: r.__setitem__("prev_signer", "0" * 64))
        res = KR.verify_chain_of_custody(self.chain)
        self.assertFalse(res["ok"], "an edited prev_signer verified")
        self.assertTrue(any("prev_signer" in r for r in res["reasons"]), res["reasons"])

    def test_a_zeroed_prev_signature_is_caught(self) -> None:
        self.build_chain(1)
        path = os.path.join(self.chain, "v2", "root.prev.sig")
        original = self.read_bytes(path)
        self.assertGreater(len(original), 100)
        with open(path, "wb") as fh:
            fh.write(b"00" * (len(original.strip()) // 2))
        res = KR.verify_chain_of_custody(self.chain)
        self.assertFalse(res["ok"], "a zeroed prev-signature verified")
        self.assertTrue(any("prev.sig" in r or "prev_sig" in r for r in res["reasons"]), res["reasons"])

    def test_a_non_canonical_root_is_caught(self) -> None:
        self.build_chain(1)
        path = os.path.join(self.chain, "v2", "root.json")
        root = json.loads(self.read_bytes(path).decode("utf-8"))
        pretty = json.dumps(root, indent=2).encode("utf-8")
        with open(path, "wb") as fh:
            fh.write(pretty)
        res = KR.verify_chain_of_custody(self.chain)
        self.assertFalse(res["ok"], "a re-serialised root verified")

    def test_an_empty_chain_directory_is_not_a_pass(self) -> None:
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty, exist_ok=True)
        res = KR.verify_chain_of_custody(empty)
        self.assertFalse(res["ok"], "an empty directory verified as a chain")
        self.assertTrue(res["reasons"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
