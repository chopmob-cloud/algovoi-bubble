"""Gate for d1b: verify every bubble under a root, and fail loudly.

Sealed evidence accumulates as directories. Nothing today walks them, so "is the archive still good?"
is answered by hand, one bubble at a time, and a broken bubble is discovered when it is needed.

The module under test is `verify_all`, usable as a module and as a CLI:

    scan(root, operator_pub_path) -> dict
    main(argv) -> int          # argv = ["<root>", "--pub", "<key.pub.pem>"]
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

import bubble_sign as B
import sats_seal as L
import seal_bubble as E

try:
    import verify_all as V
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"verify_all did not import: {exc}")


STAGES = list(L.REQUIRED_STAGES)


def make_bubble(base: str, name: str, priv, priv_path: str, pub_path: str) -> str:
    """Build a sealed, signed bubble in base/name. Returns its directory."""
    src = os.path.join(base, "_src_" + name)
    os.makedirs(os.path.join(src, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(src, "logs"), exist_ok=True)
    os.makedirs(os.path.join(src, "keys"), exist_ok=True)
    shutil.copy2(pub_path, os.path.join(src, "keys", "key.pub.pem"))
    ledger = os.path.join(src, "ledger.jsonl")
    for i, stage in enumerate(STAGES):
        art = os.path.join(src, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} {name} {i}\n")
        log = os.path.join(src, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(ledger, priv, stage=stage, artifact_path=art, gate_cmd=f"gate-{stage}",
                    gate_rc=0, gate_log_path=log, model_id="fixture", host="fixture",
                    residual_risk=0.0)
    out = os.path.join(base, name)
    E.emit(ledger, out)
    B.sign_manifest(out, priv_path)
    return out


class VerifyAllTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vall-")
        self.priv_path, self.pub_path = L.write_keypair(os.path.join(self.tmp, "op"))
        self.priv = L.load_priv(self.priv_path)
        self.archive = os.path.join(self.tmp, "archive")
        os.makedirs(self.archive, exist_ok=True)
        self.b1 = make_bubble(self.archive, "b1", self.priv, self.priv_path, self.pub_path)
        self.b2 = make_bubble(self.archive, "b2", self.priv, self.priv_path, self.pub_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- scanning --------------------------------------------------------------------
    def test_every_healthy_bubble_passes(self):
        res = V.scan(self.archive, self.pub_path)
        self.assertTrue(res["ok"], f"healthy archive rejected: {res.get('reasons')}")
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["failed"], 0)

    def test_nested_bubbles_are_found(self):
        deep = os.path.join(self.archive, "2026", "11", "30")
        os.makedirs(deep, exist_ok=True)
        make_bubble(deep, "nightly", self.priv, self.priv_path, self.pub_path)
        res = V.scan(self.archive, self.pub_path)
        self.assertEqual(res["count"], 3, f"nested bubble missed: {[b['path'] for b in res['bubbles']]}")

    def test_results_are_deterministic(self):
        first = [b["path"] for b in V.scan(self.archive, self.pub_path)["bubbles"]]
        second = [b["path"] for b in V.scan(self.archive, self.pub_path)["bubbles"]]
        self.assertEqual(first, second)
        self.assertEqual(first, sorted(first), "bubble list is not ordered")

    def test_empty_archive_is_not_success(self):
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty, exist_ok=True)
        res = V.scan(empty, self.pub_path)
        self.assertFalse(res["ok"], "an empty archive reported success")
        self.assertEqual(res["count"], 0)
        self.assertEqual(V.main([empty, "--pub", self.pub_path]), 2)

    # ---- failures ---------------------------------------------------------------------
    def test_one_tampered_bubble_fails_the_scan(self):
        victim = os.path.join(self.b2, "artifacts", f"{STAGES[0]}.txt")
        with open(victim, "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        res = V.scan(self.archive, self.pub_path)
        self.assertFalse(res["ok"])
        self.assertEqual(res["failed"], 1)
        self.assertEqual(res["count"], 2, "a failed bubble was dropped from the count")
        self.assertEqual(V.main([self.archive, "--pub", self.pub_path]), 1)

    def test_unsigned_bubble_is_a_failure(self):
        os.remove(os.path.join(self.b1, "manifest.sig"))
        res = V.scan(self.archive, self.pub_path)
        self.assertFalse(res["ok"])
        self.assertEqual(res["failed"], 1)
        bad = [b for b in res["bubbles"] if not b["ok"]][0]
        self.assertTrue(any("sign" in r.lower() for r in bad["reasons"]),
                        f"no signature mentioned: {bad['reasons']}")

    def test_wrong_operator_key_fails_every_bubble(self):
        _, other_pub = L.write_keypair(os.path.join(self.tmp, "other"))
        res = V.scan(self.archive, other_pub)
        self.assertFalse(res["ok"])
        self.assertEqual(res["failed"], 2)

    def test_broken_directory_is_reported_not_crashed(self):
        broken = os.path.join(self.archive, "broken")
        os.makedirs(broken, exist_ok=True)
        with open(os.path.join(broken, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "artifacts": []}, fh)
        res = V.scan(self.archive, self.pub_path)
        self.assertFalse(res["ok"])
        self.assertEqual(res["count"], 3, "a manifest-only directory was not counted as a bubble")
        self.assertEqual(res["failed"], 1)

    def test_cli_reports_each_bubble(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = V.main([self.archive, "--pub", self.pub_path])
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("b1", text, f"bubble b1 not reported:\n{text}")
        self.assertIn("b2", text)


if __name__ == "__main__":
    unittest.main()


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
