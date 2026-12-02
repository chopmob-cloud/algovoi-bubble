"""T19 gate: bubbles — independent seals that merge into something stronger.

A bubble is a complete, self-verifying seal. Bubbles merge by cross-recording each other's digest
under a new key, so a merged bubble is strictly stronger than either child (more hosts, more
independent reproductions), nesting is associative over the leaves, and tampering with any leaf
breaks the merge.

The gate's job is to prove a concatenation-only merge cannot pass.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest

import sats_seal as L
import bubble as B

STAGES = ["plan", "build", "test", "validate", "security", "hack", "bench"]


def _sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def make_bubble(root: str, hosts: tuple) -> str:
    """A complete bubble: 7 signed stages, one reproduction per host (two hosts = k=2)."""
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)
    priv_path, _ = L.write_keypair(root)
    priv = L.load_priv(priv_path)
    ledger = os.path.join(root, "ledger.jsonl")
    for st in STAGES:
        art = os.path.join(root, f"{st}.bin")
        with open(art, "wb") as fh:
            fh.write((st + "".join(hosts)).encode() * 4)
        log = os.path.join(root, "logs", f"{st}-{hosts[0]}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"gate {st} on {hosts[0]}\nOK\n")
        L.add_stage(ledger, priv, stage=st, artifact_path=art, gate_cmd=f"gate-{st}",
                    gate_rc=0, gate_log_path=log, model_id="gpt-oss:120b", host=hosts[0],
                    residual_risk=0.005)
    for st in STAGES:
        for h in hosts:
            log = os.path.join(root, "logs", f"{st}-{h}.log")
            if not os.path.exists(log):
                with open(log, "w", encoding="utf-8") as fh:
                    fh.write(f"gate {st} on {h}\nOK\n")
            L.add_reproduction(ledger, priv, stage=st, host=h, verdict="PASS",
                               transcript_sha256=_sha(log), transcript_path=log,
                               model_id="gpt-oss:120b")
    return ledger


def merged_ledger(path: str) -> str:
    return os.path.join(path, "ledger.jsonl") if os.path.isdir(path) else path


class BubbleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="bubble-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.a = os.path.join(self.root, "bubble-a")
        self.b = os.path.join(self.root, "bubble-b")
        self.c = os.path.join(self.root, "bubble-c")
        self.led_a = make_bubble(self.a, ("8020", "8021", "cg66"))
        self.led_b = make_bubble(self.b, ("8021", "8020", "cg66"))
        self.led_c = make_bubble(self.c, ("cg66", "8020", "8021"))
        self.priv, self.pub = L.write_keypair(os.path.join(self.root, "merge"))

    def _merge(self, children: list, out: str) -> dict:
        return B.merge(children, self.priv, out)

    def _verify(self, out: str) -> dict:
        if os.path.isdir(out):
            return B.verify(os.path.join(out, "ledger.jsonl"),
                            os.path.join(out, "key.pub.pem"))
        return B.verify(out, self.pub)

    def test_children_verify_alone(self) -> None:
        for led in (self.led_a, self.led_b, self.led_c):
            pub = L.load_pub(os.path.join(os.path.dirname(led), "key.pub.pem"))
            r = L.verify(led, pub, require_reproductions=True, min_reproductions=2)
            self.assertTrue(r["ok"], r["reasons"])

    def test_merge_verifies_and_records_children(self) -> None:
        out = os.path.join(self.root, "m-ab")
        self._merge([self.a, self.b], out)
        r = self._verify(out)
        self.assertTrue(r["ok"], r["reasons"])
        self.assertEqual(r["leaves"], 2)
        self.assertEqual(set(r["hosts"]), {"8020", "8021", "cg66"})

    def test_merged_is_strictly_stronger(self) -> None:
        out = os.path.join(self.root, "m-ab")
        self._merge([self.a, self.b], out)
        merged = B.strength(merged_ledger(out))
        single = B.strength(self.led_a)
        self.assertGreater(merged["score"], single["score"])
        self.assertGreaterEqual(merged["reproductions"], 2 * single["reproductions"])
        self.assertEqual(merged["leaves"], 2)
        self.assertGreaterEqual(len(merged["hosts"]), len(single["hosts"]))
        self.assertGreater(len(merged["keys"]), len(single["keys"]))

    def test_child_tamper_breaks_merge(self) -> None:
        out = os.path.join(self.root, "m-ab")
        self._merge([self.a, self.b], out)
        with open(os.path.join(self.b, "logs", "hack-8021.log"), "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        r = self._verify(out)
        self.assertFalse(r["ok"], "merge verified after a child was tampered with")

    def test_nested_merge_equals_flat_merge(self) -> None:
        m1 = os.path.join(self.root, "m-ab")
        m2 = os.path.join(self.root, "m-ab-c")
        flat = os.path.join(self.root, "m-flat")
        self._merge([self.a, self.b], m1)
        self._merge([m1, self.c], m2)
        self._merge([self.a, self.b, self.c], flat)
        s2 = B.strength(merged_ledger(m2))
        sf = B.strength(merged_ledger(flat))
        self.assertEqual(s2["leaves"], 3)
        self.assertEqual(set(s2["hosts"]), set(sf["hosts"]))
        self.assertEqual(s2["reproductions"], sf["reproductions"])
        self.assertEqual(s2["score"], sf["score"])

    def test_merge_rejects_a_bubble_with_no_reproductions(self) -> None:
        naked = os.path.join(self.root, "bubble-naked")
        os.makedirs(naked)
        priv_path, _ = L.write_keypair(naked)
        priv = L.load_priv(priv_path)
        ledger = os.path.join(naked, "ledger.jsonl")
        for st in STAGES:
            art = os.path.join(naked, f"{st}.bin")
            with open(art, "wb") as fh:
                fh.write(b"x")
            L.add_stage(ledger, priv, stage=st, artifact_path=art, gate_cmd="true",
                        gate_rc=0, gate_log_path=None, model_id="x", host="ghost",
                        residual_risk=0.005)
        with self.assertRaises(Exception):
            self._merge([self.a, naked], os.path.join(self.root, "m-bad"))

    def test_threshold_requires_k_of_n(self) -> None:
        """A captured bubble is a bubble whose key the attacker holds. It is not a broken merge,
        but it must count for at most one of k - so removing children must break the merge exactly
        when fewer than k remain."""
        out = os.path.join(self.root, "m-abc")
        self._merge([self.a, self.b, self.c], out)
        s = B.strength(merged_ledger(out))
        self.assertEqual(s["threshold"], 2)
        self.assertEqual(s["verified"], 3)
        shutil.rmtree(self.c)                      # one device captured
        r = self._verify(out)
        self.assertTrue(r["ok"], r["reasons"])
        self.assertEqual(r["verified"], 2)
        shutil.rmtree(self.b)                      # a second device captured
        r = self._verify(out)
        self.assertFalse(r["ok"], "merge survived with fewer than k independent bubbles")

    def test_one_bubble_cannot_satisfy_the_threshold(self) -> None:
        with self.assertRaises(Exception):
            B.merge([self.a], self.priv, os.path.join(self.root, "m-single"), threshold=2)

    def test_merge_is_portable(self) -> None:
        out = os.path.join(self.root, "m-ab")
        self._merge([self.a, self.b], out)
        moved = os.path.join(self.root, "moved")
        shutil.move(out, moved)
        r = self._verify(moved)
        self.assertTrue(r["ok"], r["reasons"])


if __name__ == "__main__":
    unittest.main(verbosity=2)


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
