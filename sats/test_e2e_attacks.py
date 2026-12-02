"""Gate for d2: an attack harness that must actually break things before it claims to catch them.

Every module so far has its own unit gate. Nobody yet checks the *composition*: a bubble tampered
after sealing, a manifest edited, a signature transplanted, a ledger truncated, an old key, a revoked
device replayed. `e2e_attacks` runs those attacks against the real toolchain and reports what the
toolchain did about each one.

The module under test:

    run(archive_root, operator_pub_path) -> dict
    # {"ok": bool, "attacks": [{"name","caught","detail","before","after"}],
    #  "caught": int, "total": int, "pristine_ok": bool}

A record only counts as an attack when `before != after` — evidence that the harness really altered the
object. A harness that reports "caught" without changing anything is the failure this gate exists to
prevent.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest

import bubble_sign as B
import constellation as C
import device_nonce as DN
import fixture_kit as F
import rotation as R
import sats_seal as L
import seal_bubble as E
import verify_all as V

try:
    import e2e_attacks as A
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"e2e_attacks did not import: {exc}")


STAGES = list(L.REQUIRED_STAGES)
REQUIRED_ATTACKS = {
    "artifact_tampered",
    "manifest_entry_removed",
    "signature_transplanted",
    "ledger_truncated",
    "ledger_reordered",
    "foreign_operator_key",
    "transcript_missing",
    "revoked_device_replayed",
}


def build_ledger(base: str, priv_path: str, tag: str = "") -> str:
    """One ledger, signed with the operator key the archive is verified against."""
    src = os.path.join(base, "src")
    for sub in ("artifacts", "logs", "transcripts", "keys"):
        os.makedirs(os.path.join(src, sub), exist_ok=True)
    for name in ("key.priv.pem", "key.pub.pem"):
        shutil.copy2(os.path.join(os.path.dirname(priv_path), name), os.path.join(src, "keys", name))
    priv = L.load_priv(priv_path)
    ledger = os.path.join(src, "ledger.jsonl")
    for i, stage in enumerate(STAGES):
        art = os.path.join(src, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} {i}\n")
        log = os.path.join(src, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(ledger, priv, stage=stage, artifact_path=art, gate_cmd=f"gate-{stage}",
                    gate_rc=0, gate_log_path=log, model_id=f"fixture-{tag}", host="fixture",
                    residual_risk=0.0)
    # reproductions come after the full stage sequence
    for i, stage in enumerate(STAGES):
        tr = os.path.join(src, "transcripts", f"{stage}.json")
        with open(tr, "w", encoding="utf-8") as fh:
            json.dump({"stage": stage, "ok": True, "tag": tag}, fh)
        L.add_reproduction(ledger, priv, stage=stage, host="fixture", verdict="PASS",
                           transcript_sha256=L._sha256_hex(open(tr, "rb").read()),
                           transcript_path=tr, model_id=f"fixture-{tag}")
    return ledger


class E2EAttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="e2e-")
        keys = os.path.join(cls.tmp, "keys")
        cls.priv, cls.pub = L.write_keypair(keys)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def single_bubble_archive(self, tag: str) -> str:
        """One bubble only: no second signature exists, so a transplant cannot succeed."""
        root = os.path.join(self.tmp, "solo-" + tag)
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        ledger = build_ledger(os.path.join(self.tmp, f"solo-src-{tag}"), self.priv, tag="solo")
        out = os.path.join(root, "b1")
        E.emit(ledger, out)
        B.sign_manifest(out, self.priv)
        return root

    def pristine_archive(self, tag: str) -> str:
        """Two signed bubbles under one archive root, so a signature has somewhere to come from."""
        root = os.path.join(self.tmp, "arc-" + tag)
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        for name in ("b1", "b2"):
            ledger = build_ledger(os.path.join(self.tmp, f"src-{tag}-{name}"), self.priv, tag=name)
            out = os.path.join(root, name)
            E.emit(ledger, out)
            B.sign_manifest(out, self.priv)
        return root

    # ---- the harness itself -----------------------------------------------------------
    def test_pristine_pipeline_passes(self):
        res = A.run(self.pristine_archive("pristine"), self.pub)
        self.assertTrue(res["pristine_ok"],
                        "the harness reported the untouched pipeline as broken")

    def test_every_required_attack_is_present(self):
        res = A.run(self.pristine_archive("names"), self.pub)
        names = {a["name"] for a in res["attacks"]}
        missing = REQUIRED_ATTACKS - names
        self.assertEqual(missing, set(), f"attacks missing from the harness: {sorted(missing)}")

    def test_every_attack_is_caught(self):
        res = A.run(self.pristine_archive("caught"), self.pub)
        missed = [a for a in res["attacks"] if a["performed"] and not a["caught"]]
        self.assertEqual(missed, [], f"uncaught attacks: {[(a['name'], a['detail']) for a in missed]}")
        self.assertTrue(res["ok"])
        # The suites report what they measured. Without this line security_suite can say the suite
        # passed but not how many attacks it threw, and "no count" reads the same as "zero blocked".
        performed = sum(1 for a in res["attacks"] if a["performed"])
        blocked = sum(1 for a in res["attacks"] if a["performed"] and a["caught"])
        print(f"SUMMARY: {blocked}/{performed} blocked")

    def test_every_attack_actually_mutated_something(self):
        res = A.run(self.pristine_archive("mutation"), self.pub)
        inert = [a["name"] for a in res["attacks"] if a["performed"] and a["before"] == a["after"]]
        self.assertEqual(inert, [],
                         f"these 'attacks' changed nothing, so 'caught' is meaningless: {inert}")

    def test_harness_does_not_claim_a_catch_it_could_not_make(self):
        """A harness that sets caught=True regardless of what it observed must fail here."""
        res = A.run(self.single_bubble_archive("solo"), self.pub)
        rec = next((a for a in res["attacks"] if a["name"] == "signature_transplanted"), None)
        self.assertIsNotNone(rec, "signature_transplanted missing from the report")
        self.assertFalse(rec["caught"],
                         "the harness claims to have caught a transplant from a bubble that does not "
                         "exist: it is reporting a verdict it never observed")
        self.assertFalse(rec["performed"],
                         "an attack with no donor must be reported as not performed")
        self.assertTrue(res["ok"],
                        "an attack that could not be performed must not fail the whole run")

    def test_identical_manifests_make_the_transplant_vacuous(self):
        """Two bubbles from the same ledger carry the same manifest: swapping signatures means nothing."""
        root = os.path.join(self.tmp, "arc-identical")
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        ledger = build_ledger(os.path.join(self.tmp, "src-identical"), self.priv, tag="same")
        for name in ("b1", "b2"):
            out = os.path.join(root, name)
            # A manifest records `issued_at` to the second, so two emits that straddle a second are
            # not byte-identical and the transplant stops being vacuous — the test then fails for a
            # reason that has nothing to do with what it claims. Pin the timestamp: the claim is
            # about content, not clocks.
            E.emit(ledger, out, issued_at="2026-01-01T00:00:00Z")
            B.sign_manifest(out, self.priv)
        res = A.run(root, self.pub)
        rec = next(a for a in res["attacks"] if a["name"] == "signature_transplanted")
        self.assertFalse(rec["performed"],
                         "the harness transplanted a signature over the same content and called it an attack")

    def test_transplant_with_a_distinct_manifest_is_performed_and_caught(self):
        res = A.run(self.pristine_archive("distinct"), self.pub)
        rec = next(a for a in res["attacks"] if a["name"] == "signature_transplanted")
        self.assertTrue(rec["performed"], "a donor with a different manifest exists but was not used")
        self.assertTrue(rec["caught"], "a transplanted signature over different content was accepted")

    def test_harness_is_idempotent(self):
        root = self.pristine_archive("idem")
        first = A.run(root, self.pub)
        second = A.run(root, self.pub)
        self.assertEqual([a["name"] for a in first["attacks"]],
                         [a["name"] for a in second["attacks"]])
        self.assertEqual(first["caught"], second["caught"])
        self.assertEqual(first["total"], second["total"])

    def test_harness_restores_the_archive(self):
        root = self.pristine_archive("restore")
        before = sorted(os.listdir(os.path.join(root, "b1")))
        with open(os.path.join(root, "b1", "manifest.json"), "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        A.run(root, self.pub)
        after = sorted(os.listdir(os.path.join(root, "b1")))
        self.assertEqual(before, after, "the harness left files behind in the evidence archive")
        with open(os.path.join(root, "b1", "manifest.json"), "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest,
                             "the harness left the archive's manifest altered")
        self.assertTrue(V.scan(root, self.pub)["ok"],
                        "the archive no longer verifies after the harness ran")

    def test_attack_records_carry_evidence(self):
        res = A.run(self.pristine_archive("evidence"), self.pub)
        for a in res["attacks"]:
            self.assertIn("performed", a, f"{a['name']} does not say whether it was performed")
            self.assertIn("before", a, f"{a['name']} has no before-hash")
            self.assertIn("after", a, f"{a['name']} has no after-hash")
            self.assertNotEqual(a["before"], a["after"], f"{a['name']} records no change")
            self.assertTrue(a.get("detail"), f"{a['name']} gives no detail on rejection")


if __name__ == "__main__":
    unittest.main()


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
