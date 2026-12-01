"""Gate for F2: the sealed manifest must say who issued it, when, under which epoch and root.

A bubble today records what it contains and nothing about provenance: two bubbles sealed by
different operators, a week apart, under different roots are indistinguishable, and a replayed
bubble cannot be told from a fresh one. The manifest is signed (bubble_sign), so fields placed
in it are covered by the signature — attribution here is real, not decorative.

Contract under test — `seal_bubble`:

    emit(ledger_path, out_dir, root_path=None, epoch=None, issued_at=None) -> dict
    describe(out_dir) -> dict
    verify_bubble(out_dir) -> {"ok": bool, "reasons": [...], ...}

Manifest version 2 adds exactly these fields:

    issued_at   "YYYY-MM-DDTHH:MM:SSZ", UTC, generated at seal time
    epoch       int >= 1, from the epoch argument or SATS_EPOCH (default 1)
    signer      sha256 hex of the emitted key.pub.pem bytes — the same derivation
                bubble._fingerprint_pubkey uses
    algo        "ML-DSA-87"
    root_sha256 sha256 hex of the root.json bytes when root_path is given, else ""
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest
from datetime import datetime

import sats_seal as L
import seal_bubble as E

try:
    import bubble_sign as B
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"bubble_sign did not import: {exc}")


STAGES = list(L.REQUIRED_STAGES)
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
NL = chr(10)


def build(base: str) -> tuple[str, str, str]:
    """A sealed bubble in base/bubble. Returns (bubble_dir, priv_path, pub_path)."""
    src = os.path.join(base, "src")
    os.makedirs(os.path.join(src, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(src, "logs"), exist_ok=True)
    priv_path, pub_path = L.write_keypair(os.path.join(src, "keys"))
    priv = L.load_priv(priv_path)
    ledger = os.path.join(src, "ledger.jsonl")
    for stage in STAGES:
        art = os.path.join(src, "artifacts", stage + ".txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(stage + " artifact" + NL)
        log = os.path.join(src, "logs", stage + ".log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(stage + ": ok" + NL)
        L.add_stage(ledger, priv, stage=stage, artifact_path=art, gate_cmd="gate-" + stage,
                    gate_rc=0, gate_log_path=log, model_id="fixture", host="fixture",
                    residual_risk=0.0)
    out = os.path.join(base, "bubble")
    res = E.emit(ledger, out)
    assert res.get("ok"), res
    return out, priv_path, pub_path


def manifest_of(bubble: str) -> dict:
    with open(os.path.join(bubble, "manifest.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def rewrite(bubble: str, manifest: dict) -> None:
    with open(os.path.join(bubble, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)


class AttributionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="f2-")
        self.bubble, self.priv, self.pub = build(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)
        os.environ.pop("SATS_EPOCH", None)

    # ---- the five fields -------------------------------------------------

    def test_manifest_is_version_two(self) -> None:
        self.assertEqual(manifest_of(self.bubble).get("version"), 2,
                         "a bubble sealed now must declare version 2")

    def test_every_attribution_field_is_present(self) -> None:
        m = manifest_of(self.bubble)
        for field in ("issued_at", "epoch", "signer", "algo", "root_sha256"):
            self.assertIn(field, m, "manifest lacks " + field)

    def test_issued_at_is_iso8601_utc(self) -> None:
        stamp = manifest_of(self.bubble)["issued_at"]
        self.assertTrue(ISO.match(stamp), "issued_at is not YYYY-MM-DDTHH:MM:SSZ: %r" % (stamp,))
        datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")

    def test_signer_is_sha256_of_the_public_key(self) -> None:
        with open(self.pub, "rb") as fh:
            expected = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(manifest_of(self.bubble)["signer"], expected,
                         "signer must be sha256 of key.pub.pem bytes, as bubble._fingerprint_pubkey does")

    def test_algo_names_the_signature_scheme(self) -> None:
        self.assertEqual(manifest_of(self.bubble)["algo"], "ML-DSA-87")

    def test_epoch_defaults_to_one(self) -> None:
        self.assertEqual(manifest_of(self.bubble)["epoch"], 1)

    def test_epoch_honours_the_environment(self) -> None:
        os.environ["SATS_EPOCH"] = "7"
        bubble, _, _ = build(os.path.join(self.tmp, "ep"))
        self.assertEqual(manifest_of(bubble)["epoch"], 7,
                         "SATS_EPOCH must reach the manifest; a fixed 1 makes epoch decorative")

    def test_epoch_rejects_a_non_integer(self) -> None:
        os.environ["SATS_EPOCH"] = "soon"
        with self.assertRaises((ValueError, SystemExit)):
            build(os.path.join(self.tmp, "bad"))

    # ---- root binding ----------------------------------------------------

    def test_root_is_bound_by_hash(self) -> None:
        root = os.path.join(self.tmp, "root.json")
        with open(root, "w", encoding="utf-8") as fh:
            json.dump({"k": 2, "n": 3, "epoch": 1}, fh, sort_keys=True)
        ledger = os.path.join(self.tmp, "src", "ledger.jsonl")
        out = os.path.join(self.tmp, "bubble-root")
        res = E.emit(ledger, out, root_path=root)
        self.assertTrue(res.get("ok"), res)
        with open(root, "rb") as fh:
            expected = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(manifest_of(out)["root_sha256"], expected)

    def test_unbound_bubble_declares_it(self) -> None:
        self.assertEqual(manifest_of(self.bubble)["root_sha256"], "",
                         "a bubble with no root must say so with an empty string, not invent one")
        self.assertFalse(E.describe(self.bubble)["attributed"])

    # ---- describe --------------------------------------------------------

    def test_describe_reports_attribution(self) -> None:
        d = E.describe(self.bubble)
        for field in ("version", "issued_at", "epoch", "signer", "algo", "root_sha256",
                      "attributed", "blocks", "artifacts", "ledger_sha256"):
            self.assertIn(field, d, "describe() lacks " + field)
        self.assertEqual(d["version"], 2)
        self.assertEqual(d["blocks"], len(STAGES))

    # ---- verification ----------------------------------------------------

    def test_missing_field_is_refused(self) -> None:
        m = manifest_of(self.bubble)
        m.pop("signer")
        rewrite(self.bubble, m)
        res = E.verify_bubble(self.bubble)
        self.assertFalse(res["ok"], "a v2 manifest without signer must not verify")
        self.assertTrue(any("signer" in r for r in res["reasons"]), res["reasons"])

    def test_unparseable_issued_at_is_refused(self) -> None:
        m = manifest_of(self.bubble)
        m["issued_at"] = "last tuesday"
        rewrite(self.bubble, m)
        res = E.verify_bubble(self.bubble)
        self.assertFalse(res["ok"], "an unparseable issued_at must not verify")
        self.assertTrue(any("issued_at" in r for r in res["reasons"]), res["reasons"])

    def test_attribution_is_covered_by_the_signature(self) -> None:
        sig = B.sign_manifest(self.bubble, self.priv)
        self.assertTrue(sig["ok"], sig)
        self.assertTrue(B.verify_manifest(self.bubble, self.pub)["ok"], "clean manifest must verify")
        m = manifest_of(self.bubble)
        m["epoch"] = 99
        rewrite(self.bubble, m)
        res = B.verify_manifest(self.bubble, self.pub)
        self.assertFalse(res["ok"], "editing epoch after signing must break the signature")

    def test_version_one_bubbles_still_verify(self) -> None:
        m = manifest_of(self.bubble)
        for field in ("issued_at", "epoch", "signer", "algo", "root_sha256"):
            m.pop(field)
        m["version"] = 1
        rewrite(self.bubble, m)
        res = E.verify_bubble(self.bubble)
        self.assertTrue(res["ok"], "an existing v1 bubble must keep verifying: %s" % (res["reasons"],))


if __name__ == "__main__":
    unittest.main(verbosity=2)
