# SPDX-License-Identifier: Apache-2.0
"""Gate for the pack verifier: the check a stranger runs before believing the pack.

Every finding in the review's sections A and E is a failure this must catch *before* the pack leaves the
build: an artifact whose bytes do not match its recorded hash, an unlisted file, a zero-byte transcript
accepted as evidence, a gate log whose recorded hash is of a different (or empty) file, a reproduction
block that records a transcript but no hash to check it against, a manifest whose signature does not
verify, and a ledger no shipped key can attribute.

    verify(pack_dir, *, trusted_pub_path=None, candidates=None) -> {"ok": bool, "findings": [{"code","file","detail"}],
                                          "anchor": str|None, "checked": int}
    check_blocks(pack_dir, blocks) -> [finding]
    main(argv) -> int          # 0 clean, 1 findings, 2 usage/not a directory; prints one line per finding

Finding codes: MISSING_MANIFEST, MANIFEST_INVALID, HASH_MISMATCH, ARTIFACT_UNHASHED, EXTRA_FILE,
EMPTY_FILE, LOG_HASH, REPRO_UNHASHED, SIGNATURE, NO_TRUST_ANCHOR, NO_KEY, LIMIT, LEDGER_INVALID,
UNREADABLE.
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


sys.path.insert(0, _estate())   # the job's own file must win the import

import pack_verify as P   # noqa: E402
import sats_seal as S     # noqa: E402

STAGES = ["plan", "build", "test", "validate", "security", "hack", "bench"]


def _verify(pack, **kw):
    """Verify with the caller-supplied trusted key (never a key discovered only inside the pack)."""
    return P.verify(pack, trusted_pub_path=os.path.join(pack, "key.pub.pem"), **kw)


def _main(argv):
    args = [argv[0], "--key", os.path.join(argv[0], "key.pub.pem")] + list(argv[1:])
    return P.main(args)

FURNITURE = {"manifest.json", "manifest.sig", "key.pub.pem", "ledger.jsonl"}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_pack(tmp: str, *, artifacts=None, sign=True, label="clean", stages=None) -> str:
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
    entries = [{"path": n, "sha256": _sha(d), "bytes": len(d)} for n, d in sorted(arts.items())]
    entries.append({"path": "logs/build.log", "sha256": _sha(log), "bytes": len(log)})
    manifest = {
        "epoch": 1,
        "artifacts": entries,
        "file_count": len(entries),
        "total_bytes": sum(e["bytes"] for e in entries),
    }
    with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    keydir = os.path.join(tmp, "keys-" + label)   # the private key never goes in the pack
    priv, pub = S.write_keypair(keydir)
    shutil.copyfile(pub, os.path.join(pack, "key.pub.pem"))
    stage_artifact = os.path.join(pack, "a.txt") if "a.txt" in arts else os.path.join(pack, "logs", "build.log")
    for stage_name in (S.REQUIRED_STAGES if stages is None else stages):
        S.add_stage(
            os.path.join(pack, "ledger.jsonl"), S.load_priv(priv), stage=stage_name,
            artifact_path=stage_artifact, gate_cmd="gate-" + stage_name, gate_rc=0,
            gate_log_path=os.path.join(pack, "logs", "build.log"),
            model_id="fixture", host="fixture", residual_risk=0.001,
        )
    if sign:
        import bubble_sign
        res = bubble_sign.sign_manifest(pack, priv)
        assert res.get("ok"), res
    return pack


def codes(findings) -> set:
    return {f["code"] for f in findings}


class CleanPackTests(unittest.TestCase):
    def test_a_clean_pack_passes(self) -> None:
        r = _verify(make_pack(tempfile.mkdtemp()))
        self.assertTrue(r["ok"], r["findings"])
        self.assertEqual(r["findings"], [])
        self.assertGreaterEqual(r["checked"], 2)

    def test_the_report_names_what_it_checked(self) -> None:
        r = _verify(make_pack(tempfile.mkdtemp()))
        self.assertIn("checked", r)

    def test_cli_exits_zero_on_a_clean_pack(self) -> None:
        self.assertEqual(_main([make_pack(tempfile.mkdtemp())]), 0)


class ArtifactTests(unittest.TestCase):
    def test_one_changed_byte_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "a.txt"), "ab") as fh:
            fh.write(b"x")
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("HASH_MISMATCH", codes(r["findings"]))
        self.assertIn("a.txt", [f["file"] for f in r["findings"]])

    def test_an_unlisted_file_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "extra.txt"), "w", encoding="utf-8") as fh:
            fh.write("not in the manifest\n")
        r = _verify(pack)
        self.assertIn("EXTRA_FILE", codes(r["findings"]))
        self.assertIn("extra.txt", [f["file"] for f in r["findings"]])

    def test_a_zero_byte_artifact_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp(), artifacts={"a.txt": b"", "b.txt": b"beta\n"})
        r = _verify(pack)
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
        r = _verify(pack)
        self.assertFalse(r["ok"], "an artifact nobody hashed cannot be checked, and must not pass")
        self.assertIn("ARTIFACT_UNHASHED", codes(r["findings"]))
        self.assertIn("a.txt", [f["file"] for f in r["findings"]])
        self.assertNotIn("SIGNATURE", codes(r["findings"]),
                         "the signature is valid; the missing hash is the defect")

    def test_an_artifact_with_an_empty_hash_is_refused(self) -> None:
        # a falsy sha256 ("") is the same hole as a missing one
        pack = self._signed_pack_with_manifest({"path": "a.txt", "sha256": ""})
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("ARTIFACT_UNHASHED", codes(r["findings"]))

    def test_furniture_is_not_an_extra_file(self) -> None:
        r = _verify(make_pack(tempfile.mkdtemp()))
        self.assertNotIn("EXTRA_FILE", codes(r["findings"]))

    def test_an_unlisted_file_under_logs_is_an_extra_file(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "logs", "smuggled.bin"), "wb") as fh:
            fh.write(b"not in the manifest or ledger\n")
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("EXTRA_FILE", codes(r["findings"]))
        self.assertIn("logs/smuggled.bin", [f["file"] for f in r["findings"]])


class ManifestTests(unittest.TestCase):
    def test_a_missing_manifest_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        os.remove(os.path.join(pack, "manifest.json"))
        r = _verify(pack)
        self.assertIn("MISSING_MANIFEST", codes(r["findings"]))

    def test_a_manifest_without_artifacts_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"epoch": 1}, fh)
        r = _verify(pack)
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))

    def test_a_manifest_with_an_empty_artifacts_list_is_refused(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = make_pack(tmp)
        manifest_path = os.path.join(pack, "manifest.json")
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        manifest["artifacts"] = []
        manifest["file_count"] = 0
        manifest["total_bytes"] = 0
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
        import bubble_sign
        self.assertTrue(bubble_sign.sign_manifest(
            pack, os.path.join(tmp, "keys-clean", "key.priv.pem")).get("ok"))
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))

    def test_a_ledger_with_only_a_subset_of_stages_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp(), stages=S.REQUIRED_STAGES[:1])
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("NO_KEY", codes(r["findings"]))

    def test_a_broken_signature_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "manifest.sig"), "ab") as fh:
            fh.write(b"tamper")
        r = _verify(pack)
        self.assertIn("SIGNATURE", codes(r["findings"]))

    def test_an_unsigned_pack_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp(), sign=False)
        r = _verify(pack)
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

    def test_a_stage_block_without_gate_log_evidence_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        for block in (
            {"index": 0, "kind": "stage", "gate_rc": 0},
            {"index": 0, "kind": "stage", "gate_rc": 0, "gate_log_path": "logs/build.log"},
            {"index": 0, "kind": "stage", "gate_rc": 0, "gate_log_sha256": _sha(b"gate ran\n")},
        ):
            with self.subTest(block=block):
                self.assertIn("LEDGER_INVALID", codes(P.check_blocks(pack, [block])))
        # A missing path with a recorded hash must be refused for the missing path itself,
        # not merely fall through to a path-check error.
        findings = P.check_blocks(pack, [{
            "index": 0, "kind": "stage", "gate_rc": 0,
            "gate_log_sha256": _sha(b"gate ran\n")}])
        self.assertTrue(any("records no gate log" in f["detail"] for f in findings), findings)

    def test_a_bool_gate_rc_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "stage", "gate_rc": False,
                   "gate_log_path": "logs/build.log", "gate_log_sha256": _sha(b"gate ran\n")}]
        self.assertIn("LEDGER_INVALID", codes(P.check_blocks(pack, blocks)))

    def test_a_stage_block_without_gate_rc_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "stage", "gate_log_path": "logs/build.log",
                   "gate_log_sha256": _sha(b"gate ran\n")}]
        found = P.check_blocks(pack, blocks)
        self.assertIn("LEDGER_INVALID", codes(found))
        self.assertTrue(any("gate_rc" in f["detail"] for f in found), found)

    def test_an_unknown_block_kind_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        found = P.check_blocks(pack, [{"index": 0, "kind": "forged"}])
        self.assertIn("LEDGER_INVALID", codes(found))
        self.assertTrue(any("unrecognised kind" in f["detail"] for f in found), found)

    def test_a_referenced_transcript_outside_logs_is_not_an_extra_file(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = make_ledger_pack(tmp)
        priv = S.load_priv(os.path.join(tmp, "ledger-keys", "key.priv.pem"))
        tr_dir = os.path.join(pack, "transcripts")
        os.makedirs(tr_dir, exist_ok=True)
        tr = os.path.join(tr_dir, "plan.json")
        with open(tr, "wb") as fh:
            fh.write(b'{"stage": "plan"}\n')
        S.add_reproduction(
            os.path.join(pack, "ledger.jsonl"), priv, stage="plan", host="8020",
            verdict="PASS", transcript_sha256=_sha(b'{"stage": "plan"}\n'),
            transcript_path=tr, model_id="fixture",
        )
        r = _verify(pack)
        self.assertTrue(r["ok"], r["findings"])
        self.assertNotIn("EXTRA_FILE", codes(r["findings"]))
        self.assertNotIn("transcripts/plan.json", [f["file"] for f in r["findings"]])

    def test_a_reproduction_without_a_hash_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "PASS", "transcript_path": "logs/build.log"}]
        f = P.check_blocks(pack, blocks)
        self.assertIn("REPRO_UNHASHED", codes(f),
                      "a transcript nobody hashed cannot be checked, and must not be counted")

    def test_a_reproduction_with_a_matching_hash_passes(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "PASS", "transcript_path": "logs/build.log",
                   "transcript_sha256": _sha(b"gate ran\n")}]
        self.assertEqual(P.check_blocks(pack, blocks), [])

    def test_a_reproduction_with_a_non_pass_verdict_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        for verdict in (None, "FAIL", "reproduced"):
            block = {"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                     "transcript_path": "logs/build.log",
                     "transcript_sha256": _sha(b"gate ran\n")}
            if verdict is not None:
                block["verdict"] = verdict
            with self.subTest(verdict=verdict):
                f = P.check_blocks(pack, [block])
                self.assertIn("LEDGER_INVALID", codes(f))
                self.assertTrue(any("verdict" in x["detail"] for x in f), f)

    def test_a_reproduction_with_a_stale_hash_is_named(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "PASS", "transcript_path": "logs/build.log",
                   "transcript_sha256": _sha(b"the transcript as it was before regeneration\n")}]
        f = P.check_blocks(pack, blocks)
        self.assertIn("HASH_MISMATCH", codes(f))
        self.assertIn("logs/build.log", [x["file"] for x in f])

    def test_a_reproduction_path_that_is_not_a_string_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        for block, expected in (
            ({"index": 0, "kind": "reproduction", "verdict": "PASS",
              "transcript_path": 7, "transcript_sha256": "0" * 64}, "LEDGER_INVALID"),
            ({"index": 0, "kind": "reproduction", "verdict": "PASS",
              "transcript_path": 7}, "REPRO_UNHASHED"),
        ):
            with self.subTest(expected=expected):
                found = P.check_blocks(pack, [block])
                self.assertIn(expected, codes(found))
                self.assertTrue(all(isinstance(f["file"], str) for f in found), found)
                self.assertTrue(any(f["file"] == "ledger.jsonl" for f in found), found)
                if expected == "LEDGER_INVALID":
                    self.assertTrue(any("names no transcript" in f["detail"] for f in found), found)
                else:
                    self.assertTrue(any("no transcript hash" in f["detail"] for f in found), found)

    def test_an_unused_ledger_path_does_not_exempt_an_extra_file(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "smuggled.txt"), "wb") as fh:
            fh.write(b"not in the manifest\n")
        block = {"index": 0, "kind": "stage", "gate_rc": 0,
                 "gate_log_path": "logs/build.log", "gate_log_sha256": _sha(b"gate ran\n"),
                 "transcript_path": "smuggled.txt"}
        with open(os.path.join(pack, "ledger.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(block) + "\n")
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("EXTRA_FILE", codes(r["findings"]))
        self.assertIn("smuggled.txt", [f["file"] for f in r["findings"]])

    def test_an_unreadable_directory_is_a_finding(self) -> None:
        from unittest import mock
        pack = make_pack(tempfile.mkdtemp())
        real_walk = os.walk

        def fake_walk(top, onerror=None, *args, **kwargs):
            if onerror is not None:
                onerror(PermissionError(13, "Permission denied", os.path.join(top, "secret")))
            return real_walk(top, *args, **kwargs)

        with mock.patch("pack_verify.os.walk", side_effect=fake_walk):
            r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("UNREADABLE", codes(r["findings"]))
        unreadable = [f for f in r["findings"] if f["code"] == "UNREADABLE"]
        self.assertTrue(any("cannot list directory" in f["detail"] for f in unreadable), unreadable)

    def test_an_oversized_reproduction_transcript_is_a_limit_finding(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [{"index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
                   "verdict": "PASS", "transcript_path": "logs/build.log",
                   "transcript_sha256": _sha(b"gate ran\n")}]
        old = P.LIM.MAX_ARTEFACT_BYTES
        P.LIM.MAX_ARTEFACT_BYTES = 4
        try:
            f = P.check_blocks(pack, blocks)
        finally:
            P.LIM.MAX_ARTEFACT_BYTES = old
        self.assertIn("LIMIT", codes(f))
        self.assertIn("logs/build.log", [x["file"] for x in f])


def make_ledger_pack(tmp: str) -> str:
    """A complete pack with a real signed seven-stage ledger and a manifest signed by the same key."""
    pack = os.path.join(tmp, "ledger-pack")
    os.makedirs(os.path.join(pack, "logs"), exist_ok=True)
    priv_path, pub_path = S.write_keypair(os.path.join(tmp, "ledger-keys"))
    priv = S.load_priv(priv_path)
    shutil.copyfile(pub_path, os.path.join(pack, "key.pub.pem"))
    artifacts = {}
    for i, stage in enumerate(STAGES):
        rel = f"{stage}.txt"
        data = f"artifact for {stage} {i}\n".encode()
        with open(os.path.join(pack, rel), "wb") as fh:
            fh.write(data)
        artifacts[rel] = data
        log_rel = f"logs/{stage}.log"
        with open(os.path.join(pack, log_rel), "wb") as fh:
            fh.write(f"{stage}: ok\n".encode())
        S.add_stage(
            os.path.join(pack, "ledger.jsonl"), priv, stage=stage,
            artifact_path=os.path.join(pack, rel), gate_cmd=f"gate-{stage}", gate_rc=0,
            gate_log_path=os.path.join(pack, log_rel), model_id="fixture", host="fixture",
            residual_risk=0.001,
        )
    manifest = {
        "epoch": 1,
        "artifacts": [{"path": n, "sha256": _sha(d), "bytes": len(d)} for n, d in sorted(artifacts.items())],
        "file_count": len(artifacts),
        "total_bytes": sum(len(d) for d in artifacts.values()),
    }
    with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    import bubble_sign
    res = bubble_sign.sign_manifest(pack, priv_path)
    assert res.get("ok"), res
    return pack


class LedgerTests(unittest.TestCase):
    """The pack ships a ledger; a verifier that does not attribute it verifies nothing."""

    def test_the_trusted_key_is_reported_when_it_seals_the_ledger(self) -> None:
        r = _verify(make_ledger_pack(tempfile.mkdtemp()))
        self.assertTrue(r["ok"], r["findings"])
        self.assertNotIn("NO_KEY", codes(r["findings"]))
        self.assertIsNotNone(r["anchor"], "the report must name the key that sealed the ledger")
        self.assertEqual(os.path.basename(r["anchor"]), "key.pub.pem")

    def test_verify_refuses_an_oversized_ledger(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "ledger.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("x" * 100 + "\n")
        old = P.LIM.MAX_LEDGER_BYTES
        P.LIM.MAX_LEDGER_BYTES = 10
        try:
            r = _verify(pack)
        finally:
            P.LIM.MAX_LEDGER_BYTES = old
        self.assertFalse(r["ok"])
        self.assertIn("LIMIT", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])

    def test_a_pack_whose_key_does_not_seal_its_ledger_is_refused(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = os.path.join(tmp, "swapped")
        shutil.copytree(make_ledger_pack(tmp), pack)
        os.remove(os.path.join(pack, "key.pub.pem"))
        priv, pub = S.write_keypair(os.path.join(tmp, "elsewhere"))
        shutil.copyfile(pub, os.path.join(pack, "key.pub.pem"))
        import bubble_sign
        bubble_sign.sign_manifest(pack, priv)   # the manifest is consistent again; only the ledger is not
        r = _verify(pack)
        self.assertFalse(r["ok"], "a key that does not verify the ledger is the wrong key, not a clean pack")
        self.assertIn("NO_KEY", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])

    def test_a_pack_verified_with_a_different_trusted_key_is_refused(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = make_ledger_pack(tmp)
        _other_priv, other_pub = S.write_keypair(os.path.join(tmp, "other"))
        r = P.verify(pack, trusted_pub_path=other_pub)
        self.assertFalse(r["ok"])
        self.assertIn("SIGNATURE", codes(r["findings"]))

    def test_an_attacker_pack_with_its_own_key_is_refused_by_the_trusted_key(self) -> None:
        tmp = tempfile.mkdtemp()
        attacker = make_ledger_pack(os.path.join(tmp, "attacker"))
        legitimate = make_ledger_pack(os.path.join(tmp, "legitimate"))
        r = P.verify(attacker, trusted_pub_path=os.path.join(legitimate, "key.pub.pem"))
        self.assertFalse(r["ok"])
        self.assertIn("SIGNATURE", codes(r["findings"]))
        self.assertIn("NO_KEY", codes(r["findings"]))

    def test_a_recorded_failed_reproduction_fails_pack_verification(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = make_ledger_pack(tmp)
        priv = S.load_priv(os.path.join(tmp, "ledger-keys", "key.priv.pem"))
        tr_dir = os.path.join(pack, "transcripts")
        os.makedirs(tr_dir, exist_ok=True)
        tr = os.path.join(tr_dir, "fail.txt")
        with open(tr, "wb") as fh:
            fh.write(b"reproduction failed\n")
        S.add_reproduction(
            os.path.join(pack, "ledger.jsonl"), priv, stage="plan", host="other",
            verdict="FAIL", transcript_sha256=_sha(b"reproduction failed\n"),
            transcript_path=tr, model_id="fixture",
        )
        r = _verify(pack)
        self.assertFalse(r["ok"], "a pack recording a failed reproduction verified clean")
        self.assertIn("LEDGER_INVALID", codes(r["findings"]))


class TrustAnchorTests(unittest.TestCase):
    def test_a_pack_without_a_trusted_key_is_refused(self) -> None:
        r = P.verify(make_pack(tempfile.mkdtemp()))
        self.assertFalse(r["ok"])
        self.assertIn("NO_TRUST_ANCHOR", codes(r["findings"]))

    def test_a_missing_trusted_key_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        r = P.verify(pack, trusted_pub_path=os.path.join(pack, "missing.pub.pem"))
        self.assertFalse(r["ok"])
        self.assertIn("NO_TRUST_ANCHOR", codes(r["findings"]))

    def test_cli_requires_a_key(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        self.assertEqual(P.main([pack]), 2)


class PathTraversalTests(unittest.TestCase):
    def test_manifest_artifact_path_escaping_the_pack_is_refused(self) -> None:
        pack = self_helper = None
        tmp = tempfile.mkdtemp()
        pack = os.path.join(tmp, "pack")
        os.makedirs(os.path.join(pack, "logs"), exist_ok=True)
        with open(os.path.join(tmp, "outside.txt"), "wb") as fh:
            fh.write(b"outside\n")
        with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"epoch": 1, "artifacts": [
                {"path": "../outside.txt", "sha256": _sha(b"outside\n"), "bytes": 8}
            ], "file_count": 1, "total_bytes": 8}, fh)
        priv, pub = S.write_keypair(os.path.join(tmp, "keys"))
        shutil.copyfile(pub, os.path.join(pack, "key.pub.pem"))
        import bubble_sign
        bubble_sign.sign_manifest(pack, priv)
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))
        self.assertTrue(any("artifact path escapes the pack" in f["detail"] for f in r["findings"]), r["findings"])

    def test_gate_log_path_escaping_the_pack_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        tmp = os.path.dirname(pack)
        with open(os.path.join(tmp, "outside.log"), "wb") as fh:
            fh.write(b"outside\n")
        f = P.check_blocks(pack, [{
            "index": 0, "kind": "stage", "gate_rc": 0,
            "gate_log_path": "../outside.log", "gate_log_sha256": _sha(b"outside\n"),
        }])
        self.assertIn("LEDGER_INVALID", codes(f))

    def test_transcript_path_escaping_the_pack_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        tmp = os.path.dirname(pack)
        with open(os.path.join(tmp, "outside.log"), "wb") as fh:
            fh.write(b"outside\n")
        f = P.check_blocks(pack, [{
            "index": 0, "kind": "reproduction", "stage": "build", "host": "8020",
            "verdict": "PASS", "transcript_path": "../outside.log",
            "transcript_sha256": _sha(b"outside\n"),
        }])
        self.assertIn("LEDGER_INVALID", codes(f))


    def test_symlink_directory_in_the_pack_is_an_extra_file(self) -> None:
        if os.name != "posix":
            self.skipTest("symlink test runs on POSIX")
        tmp = tempfile.mkdtemp()
        pack = make_pack(tmp)
        outside_dir = os.path.join(tmp, "outside-dir")
        os.makedirs(outside_dir, exist_ok=True)
        with open(os.path.join(outside_dir, "secret.txt"), "w", encoding="utf-8") as fh:
            fh.write("outside\n")
        try:
            os.symlink(outside_dir, os.path.join(pack, "linked-dir"))
        except OSError as exc:
            self.skipTest("symlink unavailable: %s" % exc)
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("EXTRA_FILE", codes(r["findings"]))
        self.assertIn("linked-dir", [f["file"] for f in r["findings"]])

    def test_symlinked_furniture_escaping_the_pack_is_refused(self) -> None:
        if os.name != "posix":
            self.skipTest("symlink test runs on POSIX")
        tmp = tempfile.mkdtemp()
        pack = make_pack(tmp)
        outside = os.path.join(tmp, "outside-manifest.json")
        shutil.move(os.path.join(pack, "manifest.json"), outside)
        try:
            os.symlink(outside, os.path.join(pack, "manifest.json"))
        except (OSError, NotImplementedError) as exc:
            self.skipTest("symlink unavailable: %s" % exc)
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))
        self.assertTrue(any("escapes the pack" in f["detail"] for f in r["findings"]))

    def test_symlink_artifact_escaping_the_pack_is_refused(self) -> None:
        if os.name != "posix":
            self.skipTest("symlink test runs on POSIX")
        tmp = tempfile.mkdtemp()
        pack = make_pack(tmp)
        outside = os.path.join(tmp, "outside-link-target.txt")
        with open(outside, "wb") as fh:
            fh.write(b"outside target\n")
        link = os.path.join(pack, "link.txt")
        try:
            os.symlink(outside, link)
        except OSError as exc:
            self.skipTest("symlink unavailable: %s" % exc)
        with open(os.path.join(pack, "manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        manifest["artifacts"].append({"path": "link.txt", "sha256": _sha(b"outside target\n"),
                                      "bytes": len(b"outside target\n")})
        manifest["file_count"] = len(manifest["artifacts"])
        manifest["total_bytes"] = sum(a["bytes"] for a in manifest["artifacts"])
        with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
        import bubble_sign
        bubble_sign.sign_manifest(pack, os.path.join(tmp, "keys-clean", "key.priv.pem"))
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))
        self.assertTrue(any(f["file"] == "link.txt" and "escapes the pack" in f["detail"]
                            for f in r["findings"]), r["findings"])


class EmptyLedgerTests(unittest.TestCase):
    def test_an_existing_empty_ledger_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        open(os.path.join(pack, "ledger.jsonl"), "w").close()
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("LEDGER_INVALID", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])

    def test_a_whitespace_only_ledger_is_refused_as_empty(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "ledger.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("\n   \n\t\n")
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("LEDGER_INVALID", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])
        self.assertTrue(any("ledger is empty" in f["detail"] for f in r["findings"]), r["findings"])

    def test_a_missing_ledger_is_refused_instead_of_treated_as_absent(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        os.remove(os.path.join(pack, "ledger.jsonl"))
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("LEDGER_INVALID", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])

    def test_a_ledger_that_is_not_a_regular_file_is_refused(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        ledger = os.path.join(pack, "ledger.jsonl")
        os.remove(ledger)
        os.makedirs(ledger)
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("LEDGER_INVALID", codes(r["findings"]))
        self.assertIn("ledger.jsonl", [f["file"] for f in r["findings"]])


class PathKeyTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "backslash is a filename character only on POSIX")
    def test_a_backslash_filename_is_not_collapsed_with_a_slash_path(self) -> None:
        tmp = tempfile.mkdtemp()
        pack = make_pack(tmp)
        os.makedirs(os.path.join(pack, "a"), exist_ok=True)
        with open(os.path.join(pack, "a", "b.txt"), "wb") as fh:
            fh.write(b"slash\n")
        with open(os.path.join(pack, "a\\b.txt"), "wb") as fh:
            fh.write(b"backslash\n")
        manifest_path = os.path.join(pack, "manifest.json")
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        manifest["artifacts"].append({"path": "a/b.txt", "sha256": _sha(b"slash\n"), "bytes": 6})
        manifest["file_count"] = len(manifest["artifacts"])
        manifest["total_bytes"] = sum(a["bytes"] for a in manifest["artifacts"])
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
        import bubble_sign
        bubble_sign.sign_manifest(pack, os.path.join(tmp, "keys-clean", "key.priv.pem"))
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("a\\b.txt", [f["file"] for f in r["findings"]])


class ManifestShapeTests(unittest.TestCase):
    def test_non_object_artifact_entry_is_a_finding_not_a_crash(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"epoch": 1, "artifacts": ["a.txt"]}, fh)
        r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("MANIFEST_INVALID", codes(r["findings"]))


class JsonTests(unittest.TestCase):
    """`--json` is how the release report counts this check; prose cannot be aggregated."""

    def _run(self, pack, extra=()):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = _main([pack] + list(extra))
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
        self.assertEqual(doc["counts"]["artifacts"], 4)

    def test_a_pack_without_a_ledger_counts_zero_blocks(self):
        pack = make_pack(tempfile.mkdtemp())
        os.remove(os.path.join(pack, "ledger.jsonl"))
        doc = json.loads(self._run(pack, ["--json"])[1])
        self.assertEqual(doc["counts"]["ledger_blocks"], 0)

    def test_block_count_does_not_scan_an_oversized_ledger(self):
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "ledger.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("x" * 100 + "\n")
        old = P.LIM.MAX_LEDGER_BYTES
        P.LIM.MAX_LEDGER_BYTES = 10
        try:
            self.assertEqual(P._ledger_blocks(pack), 0)
        finally:
            P.LIM.MAX_LEDGER_BYTES = old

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


class UnreadableFileTests(unittest.TestCase):
    def _deny_open_for(self, name):
        from unittest import mock
        real_open = open

        def deny(path, *args, **kwargs):
            if os.path.normcase(os.path.basename(str(path))) == os.path.normcase(name):
                raise PermissionError("simulated unreadable file")
            return real_open(path, *args, **kwargs)

        return mock.patch("builtins.open", side_effect=deny)

    def test_an_unreadable_artifact_is_a_finding(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with self._deny_open_for("a.txt"):
            r = _verify(pack)
        self.assertFalse(r["ok"])
        self.assertIn("UNREADABLE", codes(r["findings"]))
        self.assertIn("a.txt", [f["file"] for f in r["findings"]])

    def test_an_unreadable_gate_log_or_transcript_is_a_finding(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        blocks = [
            {"index": 0, "kind": "stage", "gate_rc": 0, "gate_log_path": "logs/build.log",
             "gate_log_sha256": "0" * 64},
            {"index": 1, "kind": "reproduction", "verdict": "PASS",
             "transcript_path": "logs/build.log", "transcript_sha256": "0" * 64},
        ]
        with self._deny_open_for("build.log"):
            out = P.check_blocks(pack, blocks)
        self.assertEqual([f["code"] for f in out], ["UNREADABLE", "UNREADABLE"])
        self.assertTrue(all(f["detail"].startswith("cannot read") for f in out))

    def test_invalid_utf8_ledger_still_prints_json_in_json_mode(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "ledger.jsonl"), "wb") as fh:
            fh.write(b"\xff\xfe\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = _main([pack, "--json"])
        self.assertEqual(rc, 1)
        doc = json.loads(buf.getvalue())
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["counts"]["ledger_blocks"], 0)
        self.assertIn("LEDGER_INVALID", codes(doc["findings"]))


class CliTests(unittest.TestCase):
    def test_the_cli_says_something_on_a_clean_pack(self) -> None:
        import subprocess
        pack = make_pack(tempfile.mkdtemp())
        env = dict(os.environ)
        env["PYTHONPATH"] = _estate() + os.pathsep + env.get("PYTHONPATH", "")
        # run the module that was actually imported, wherever it lives: a bare "pack_verify.py" resolves
        # against the caller's cwd and reports a missing file as a verifier failure
        script = os.path.abspath(P.__file__)
        proc = subprocess.run([sys.executable, script, pack, "--key", os.path.join(pack, "key.pub.pem")], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 0)
        self.assertTrue((proc.stdout + proc.stderr).strip(),
                        "a silent verifier cannot be trusted or audited")

    def test_cli_exits_non_zero_and_names_the_file(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        with open(os.path.join(pack, "a.txt"), "ab") as fh:
            fh.write(b"x")
        self.assertEqual(_main([pack]), 1)

    def test_cli_refuses_a_missing_directory(self) -> None:
        self.assertEqual(_main([os.path.join(tempfile.mkdtemp(), "nope")]), 2)

    def test_pack_directory_named_like_a_script_is_not_swallowed(self) -> None:
        pack = make_pack(tempfile.mkdtemp())
        renamed = pack + ".py"
        os.rename(pack, renamed)
        self.assertEqual(_main([renamed]), 0)
