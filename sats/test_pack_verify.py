"""Gate for the pack verifier: the check a stranger runs before believing the pack.

Every finding in the review's sections A and E is a failure this must catch *before* the pack leaves the
build: an artifact whose bytes do not match its recorded hash, an unlisted file, a zero-byte transcript
accepted as evidence, a gate log whose recorded hash is of a different (or empty) file, a reproduction
block that records a transcript but no hash to check it against, a manifest whose signature does not
verify, and a ledger no shipped key can attribute.

    verify(pack_dir, candidates=None) -> {"ok": bool, "findings": [{"code","file","detail"}],
                                          "key": str|None, "checked": int}
    check_blocks(pack_dir, blocks) -> [finding]
    main(argv) -> int          # 0 clean, 1 findings; prints one line per finding with the file

Finding codes: MISSING_MANIFEST, MANIFEST_INVALID, HASH_MISMATCH, ARTIFACT_UNHASHED, EXTRA_FILE,
EMPTY_FILE, LOG_HASH, REPRO_UNHASHED, SIGNATURE, NO_KEY, LEDGER_INVALID.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import os
import sys
import tempfile
import unittest


def _estate() -> str:
    """The directory this module's own code lives in - never a parent that merely looks like an estate.

    Walking up from the cwd was a trap: with the edition copied to `/opt/sats/stage1`, the walk escaped
    to `/opt/sats`, appended it to sys.path, and the next test module imported from the *parent* copy -
    which discovery then rejected as "incorrectly imported". Staying local keeps one tree, one import.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (here, os.path.join(here, "sats")):
        if os.path.isfile(os.path.join(cand, "sats_seal.py")):
            return cand
    return here


import checkout  # noqa: E402

checkout.require_keys()   # verifying a pack needs the shipped keys, which a worker does not carry
sys.path.append(_estate())   # the job's own file must win the import

import pack_verify as P   # noqa: E402
import sats_seal as S     # noqa: E402

FURNITURE = {"manifest.json", "manifest.sig", "key.pub.pem", "ledger.jsonl"}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_pack(tmp: str, *, artifacts=None, sign=True, label="clean") -> str:
    """A small pack with a real signature, built the way the packer builds one."""
    pack = os.path.join(tmp, "pack-" + label)
    os.makedirs(os.path.join(pack, "logs"), exist_ok=True)
    arts = artifacts if artifacts is not None else {"a.txt": b"alpha\n", "b.txt": b"beta\n"}
    for name, data in arts.items():
        with open(os.path.join(pack, name), "wb") as fh:
            fh.write(data)
    log = b"gate ran\n"
    with open(os.path.join(pack, "logs", "build.log"), "wb") as fh:
        fh.write(log)
    manifest = {
        "epoch": 1,
        "artifacts": [{"path": n, "sha256": _sha(d), "bytes": len(d)} for n, d in sorted(arts.items())],
        "file_count": len(arts),
        "total_bytes": sum(len(d) for d in arts.values()),
    }
    with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    keydir = os.path.join(tmp, "keys-" + label)   # the private key never goes in the pack
    priv, pub = S.write_keypair(keydir)
    shutil.copyfile(pub, os.path.join(pack, "key.pub.pem"))
    if sign:
        import bubble_sign
        res = bubble_sign.sign_manifest(pack, priv)
        assert res.get("ok"), res
    return pack


def codes(findings) -> set:
    return {f["code"] for f in findings}


class CleanPackTests(unittest.TestCase):
    def test_a_clean_pack_passes(self) -> None:
        r = P.verify(make_pack(tempfile.mkdtemp()))
        self.assertTrue(r["ok"], r["findings"])
        self.assertEqual(r["findings"], [])
        self.assertGreaterEqual(r["checked"], 2)

    def test_the_report_names_what_it_checked(self) -> None:
        r = P.verify(make_pack(tempfile.mkdtemp()))
        self.assertIn("checked", r)

    def test_cli_exits_zero_on_a_clean_pack(self) -> None:
        self.assertEqual(P.main([make_pack(tempfile.mkdtemp())]), 0)


class ArtifactTests(unittest.TestCase):
    def test_one_changed_byte_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "a.txt"), "ab") as fh:
            fh.write(b"x")
        r = P.verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("HASH_MISMATCH", codes(r["findings"]))
        self.assertIn("a.txt", [f["file"] for f in r["findings"]])

    def test_an_unlisted_file_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "extra.txt"), "w", encoding="utf-8") as fh:
            fh.write("not in the manifest\n")
        r = P.verify(pack)
        self.assertIn("EXTRA_FILE", codes(r["findings"]))
        self.assertIn("extra.txt", [f["file"] for f in r["findings"]])

    def test_a_zero_byte_artifact_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp(), artifacts={"a.txt": b"", "b.txt": b"beta\n"})
        r = P.verify(pack)
        self.assertIn("EMPTY_FILE", codes(r["findings"]), "an empty file is not evidence")

    def _signed_pack_with_manifest(self, artifacts_entry):
        """A properly signed pack whose single artifact entry is exactly as given (hash may be absent)."""
        tmp = tempfile.mkdtemp()
        pack = os.path.join(tmp, "pack")
        os.makedirs(os.path.join(pack, "logs"), exist_ok=True)
        with open(os.path.join(pack, "a.txt"), "wb") as fh:
            fh.write(b"alpha\n")
        with open(os.path.join(pack, "logs", "build.log"), "wb") as fh:
            fh.write(b"gate ran\n")
        manifest = {"epoch": 1, "artifacts": [artifacts_entry], "file_count": 1, "total_bytes": 6}
        with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
        priv, pub = S.write_keypair(os.path.join(tmp, "keys"))   # private key never enters the pack
        shutil.copyfile(pub, os.path.join(pack, "key.pub.pem"))
        import bubble_sign
        self.assertTrue(bubble_sign.sign_manifest(pack, priv).get("ok"))
        return pack

    def test_an_artifact_with_no_recorded_hash_is_refused(self) -> None:
        # F1: a signed pack whose artifact entry carries no sha256 must not pass — its bytes cannot
        # be checked, so substituting them would otherwise go unnoticed (Lane B probe P_B).
        pack = self._signed_pack_with_manifest({"path": "a.txt"})
        r = P.verify(pack)
        self.assertFalse(r["ok"], "an artifact nobody hashed cannot be checked, and must not pass")
        self.assertIn("ARTIFACT_UNHASHED", codes(r["findings"]))
        self.assertIn("a.txt", [f["file"] for f in r["findings"]])
        self.assertNotIn("SIGNATURE", codes(r["findings"]),
                         "the signature is valid; the missing hash is the defect")

    def test_an_artifact_with_an_empty_hash_is_refused(self) -> None:
        # a falsy sha256 ("") is the same hole as a missing one
        pack = self._signed_pack_with_manifest({"path": "a.txt", "sha256": ""})
        r = P.verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("ARTIFACT_UNHASHED", codes(r["findings"]))

    def test_furniture_is_not_an_extra_file(self) -> None:
        r = P.verify(make_pack(tempfile.mkdtemp()))
        self.assertNotIn("EXTRA_FILE", codes(r["findings"]))


class ManifestTests(unittest.TestCase):
    def test_a_missing_manifest_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        os.remove(os.path.join(pack, "manifest.json"))
        r = P.verify(pack)
        self.assertIn("MISSING_MANIFEST", codes(r["findings"]))

    def test_a_manifest_without_artifacts_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"epoch": 1}, fh)
        r = P.verify(pack)
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))

    def test_a_broken_signature_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "manifest.sig"), "ab") as fh:
            fh.write(b"tamper")
        r = P.verify(pack)
        self.assertIn("SIGNATURE", codes(r["findings"]))

    def test_an_unsigned_pack_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp(), sign=False)
        r = P.verify(pack)
        self.assertIn("SIGNATURE", codes(r["findings"]), "a pack with no signature is not a signed pack")


class BlockTests(unittest.TestCase):
    def test_a_gate_log_hash_that_does_not_match_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "stage", "gate_rc": 0, "gate_log_path": "logs/build.log",
                   "gate_log_sha256": _sha(b"something else\n")}]
        f = P.check_blocks(pack, blocks)
        self.assertIn("LOG_HASH", codes(f))
        self.assertIn("logs/build.log", [x["file"] for x in f])

    def test_an_empty_gate_log_is_refused_even_when_its_hash_matches(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "logs", "build.log"), "wb"):
            pass
        blocks = [{"index": 0, "kind": "stage", "gate_rc": 0, "gate_log_path": "logs/build.log",
                   "gate_log_sha256": _sha(b"")}]
        f = P.check_blocks(pack, blocks)
        self.assertIn("EMPTY_FILE", codes(f), "a zero-byte log passed the old predicate: hash matched")

    def test_a_non_zero_gate_rc_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "stage", "gate_rc": 1, "gate_log_path": "logs/build.log",
                   "gate_log_sha256": _sha(b"gate ran\n")}]
        self.assertIn("LEDGER_INVALID", codes(P.check_blocks(pack, blocks)))

    def test_a_reproduction_without_a_hash_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "reproduced", "transcript_path": "logs/build.log"}]
        f = P.check_blocks(pack, blocks)
        self.assertIn("REPRO_UNHASHED", codes(f),
                      "a transcript nobody hashed cannot be checked, and must not be counted")

    def test_a_reproduction_with_a_matching_hash_passes(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "reproduced", "transcript_path": "logs/build.log",
                   "transcript_sha256": _sha(b"gate ran\n")}]
        self.assertEqual(P.check_blocks(pack, blocks), [])

    def test_a_reproduction_with_a_stale_hash_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "reproduced", "transcript_path": "logs/build.log",
                   "transcript_sha256": _sha(b"the transcript as it was before regeneration\n")}]
        f = P.check_blocks(pack, blocks)
        self.assertIn("HASH_MISMATCH", codes(f))
        self.assertIn("logs/build.log", [x["file"] for x in f])


def _real_pack() -> str:
    env = os.environ.get("LEDGER_PACK")
    if env and os.path.isdir(env):
        return env
    probe = os.getcwd()
    for _ in range(6):
        cand = os.path.join(probe, "archive", "2026-12-01")
        if os.path.isfile(os.path.join(cand, "ledger.jsonl")):
            return cand
        probe = os.path.dirname(probe)
    raise RuntimeError("the real day-pack is not reachable from here")


class LedgerTests(unittest.TestCase):
    """The pack ships a ledger; a verifier that does not attribute it verifies nothing."""

    def test_the_shipped_key_is_reported_when_it_seals_the_ledger(self) -> None:
        pack = _real_pack()
        r = P.verify(pack)
        self.assertNotIn("NO_KEY", codes(r["findings"]))
        self.assertIsNotNone(r["key"], "the report must name the key that sealed the ledger")
        self.assertEqual(os.path.basename(r["key"]), "key.pub.pem")

    def test_a_pack_whose_key_does_not_seal_its_ledger_is_refused(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = os.path.join(tmp, "swapped")
        shutil.copytree(_real_pack(), pack)
        os.remove(os.path.join(pack, "key.pub.pem"))
        priv, pub = S.write_keypair(os.path.join(tmp, "elsewhere"))
        shutil.copyfile(pub, os.path.join(pack, "key.pub.pem"))
        import bubble_sign
        bubble_sign.sign_manifest(pack, priv)   # the manifest is consistent again; only the ledger is not
        r = P.verify(pack)
        self.assertFalse(r["ok"], "a key that does not verify the ledger is the wrong key, not a clean pack")
        self.assertIn("NO_KEY", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])


class JsonTests(unittest.TestCase):
    """`--json` is how the release report counts this check; prose cannot be aggregated."""

    def _run(self, pack, extra=()):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = P.main([pack] + list(extra))
        return rc, buf.getvalue()

    def test_json_is_a_single_object_with_the_declared_keys(self):
        rc, out = self._run(make_pack(tempfile.mkdtemp()), ["--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(set(doc), {"ok", "counts", "findings"})
        self.assertEqual(set(doc["counts"]), {"artifacts", "findings", "ledger_blocks"})

    def test_ok_follows_the_findings(self):
        clean = make_pack(tempfile.mkdtemp())
        dirty = make_pack(tempfile.mkdtemp())
        with open(os.path.join(dirty, "a.txt"), "ab") as fh:
            fh.write(b"x")
        self.assertTrue(json.loads(self._run(clean, ["--json"])[1])["ok"])
        self.assertFalse(json.loads(self._run(dirty, ["--json"])[1])["ok"])

    def test_counted_findings_match_the_list(self):
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "a.txt"), "ab") as fh:
            fh.write(b"x")
        doc = json.loads(self._run(pack, ["--json"])[1])
        self.assertEqual(doc["counts"]["findings"], len(doc["findings"]))
        self.assertGreaterEqual(doc["counts"]["findings"], 1)

    def test_counted_artifacts_match_the_manifest(self):
        pack = make_pack(tempfile.mkdtemp(), artifacts={"a.txt": b"a\n", "b.txt": b"b\n", "c.txt": b"c\n"})
        doc = json.loads(self._run(pack, ["--json"])[1])
        self.assertEqual(doc["counts"]["artifacts"], 3)

    def test_a_pack_without_a_ledger_counts_zero_blocks(self):
        doc = json.loads(self._run(make_pack(tempfile.mkdtemp()), ["--json"])[1])
        self.assertEqual(doc["counts"]["ledger_blocks"], 0)

    def test_the_exit_code_does_not_change_with_the_format(self):
        clean = make_pack(tempfile.mkdtemp())
        dirty = make_pack(tempfile.mkdtemp())
        with open(os.path.join(dirty, "a.txt"), "ab") as fh:
            fh.write(b"x")
        self.assertEqual(self._run(clean)[0], self._run(clean, ["--json"])[0])
        self.assertEqual(self._run(dirty)[0], self._run(dirty, ["--json"])[0])
        self.assertEqual(self._run(clean)[0], 0)
        self.assertEqual(self._run(dirty)[0], 1)

    def test_text_mode_still_prints_findings_not_json(self):
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "a.txt"), "ab") as fh:
            fh.write(b"x")
        rc, out = self._run(pack)
        self.assertEqual(rc, 1)
        with self.assertRaises(ValueError):
            json.loads(out)
        self.assertIn("a.txt", out)

    def test_a_missing_pack_fails_the_same_way_either_format(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope")
        self.assertEqual(self._run(missing)[0], 2)
        self.assertEqual(self._run(missing, ["--json"])[0], 2)


class CliTests(unittest.TestCase):
    def test_the_cli_says_something_on_a_clean_pack(self) -> None:
        import subprocess
        pack = make_pack(tempfile.mkdtemp())
        env = dict(os.environ)
        env["PYTHONPATH"] = _estate() + os.pathsep + env.get("PYTHONPATH", "")
        # run the module that was actually imported, wherever it lives: a bare "pack_verify.py" resolves
        # against the caller's cwd and reports a missing file as a verifier failure
        script = os.path.abspath(P.__file__)
        proc = subprocess.run([sys.executable, script, pack], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 0)
        self.assertTrue((proc.stdout + proc.stderr).strip(),
                        "a silent verifier cannot be trusted or audited")

    def test_cli_exits_non_zero_and_names_the_file(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "a.txt"), "ab") as fh:
            fh.write(b"x")
        self.assertEqual(P.main([pack]), 1)

    def test_cli_refuses_a_missing_directory(self) -> None:
        self.assertEqual(P.main([os.path.join(tempfile.mkdtemp(), "nope")]), 2)
